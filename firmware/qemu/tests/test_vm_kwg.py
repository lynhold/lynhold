"""真固件上的内核 WireGuard 和 AmneziaWG（L8，D137，DESIGN.md §9"AmneziaWG 和内核 WireGuard 的做法"）。
模拟环境的内核没有 WireGuard，这些只能在虚拟机里测：
- 普通 WireGuard 单跳（群组里只有它一个节点）：privd 建 mwg1（编号 AmneziaWG 在前），引擎绑定它，网段走快速通道
  （表 141）；网站看到 VPS-A（TCP、UDP）；上联口上只有发往 VPS-A:51820 的 UDP；审计在有流量时照常通过；计数器在走
- AmneziaWG 单跳：服务端是 VPS-A 网络命名空间里的 amneziawg-go（sim/build-awg.sh 编的，宿主的内核没有这个模块），
  privd 建 mwg0（amneziawg 模块按需载入）；上联口上只有发往 VPS-A:51830 的 UDP，握手前有垃圾包、握手包前面有 S1 的填充
- 锁定：接口、快速通道的表马上删掉，客户端断网；解锁以后恢复
- 出问题时：引擎被 kill -9（接口跟着删、重新建）；privd 被 kill -9（引擎跟着死，接口留着，这几秒里客户端只能经隧道
  出去；procd 重新启动 privd 时删掉留下的接口和表，口令模式下锁着）；紧急断网（guard 被改，接口马上删）；清除、
  胁迫口令（接口删掉，模块卸载）。每一项都在客户端一直访问的时候抓上联口的包，核对没有泄漏
- 对端停了（VPS-A 上挡住 AmneziaWG 的端口）：客户端只按 IP 访问、流量都走快速通道时也查得出线路断了（发现 75），
  状态是断网保护中，放开以后自己恢复
- 不走快速通道的：两个成员的 WireGuard 群组由引擎跑（没有 mwg 接口，用户态 WireGuard 的覆盖）；AmneziaWG 第一跳
  加代理第二跳（mwg0 在，表 140 是空的，没有 fast_lines，出口是 VPS-B）
- 日志：AmneziaWG 线路用过以后，系统日志和内核日志里没有端点、端口、密钥、隧道地址、AmneziaWG 参数
- 给设备指定线路（D148）：指定了线路的手机从自己的线路出去、不进快速通道，别的设备照旧走快速通道
- 重新启动时设备上用不了 AmneziaWG（盖住 awg）：断网保护中，原因 awg_unavailable
- 上联口断开再接上、上联 MAC 重新生成（新的 DHCP 地址）：快速通道照常，没有泄漏，新 MAC 不带着旧地址发东西（发现 76）
"""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
import threading
import time
from pathlib import Path

import pytest

from conftest import ENGINE_PID, PASSWORD, REPO, RUN_DIR, assert_no_leak_across_mac, ensure_dhcp, simconf, vm_model

A = "198.51.100.10"
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
WG = {(A, "udp", 51820)}
AWG = {(A, "udp", 51830)}
AWG_BIN = REPO / "sim" / "bin"
# 路由器这一侧的普通 WireGuard 节点（VPS-A 的 sing-box 的 51820，sim/conf/vps-a.json；和 test_vm_tailscale.py 的一样）
WG_NODE = {
    "id": "vpsa-wg", "name": "VPS-A（WireGuard）", "addresses": [A], "port": 51820, "protocol": "wireguard",
    "private_key": "iLYZ9rZ8o+gAN7JCdWdqmGPrIeatYcOIWEzicxRlg10=",
    "peer_public_key": "9JkY8pzJ2wE/PBzRbo8PiW/havKcGnajjAn3sSIDhB4=",
    "pre_shared_key": "CXoBi0guauQRSfgtfRvKrJ98OQg2x7k9vskKOBzZLOc=",
    "local_address": ["10.7.0.2/32"],
}
# AmneziaWG 的参数：两边一样（S1–S4、H1–H4）；Jc、Jmin、Jmax 和 I1 只由发起握手的一方（路由器）用
AWG_PARAMS = {"jc": 4, "jmin": 40, "jmax": 70, "s1": 52, "s2": 31, "s3": 17, "s4": 9,
              "h1": "100000-100100", "h2": "200000-200100", "h3": "300000-300100", "h4": "400000-400100"}
AWG_I1 = "<b 0x474554202f20485454502f312e310d0a><r 16><t><c>"
AWG_PORT = 51830
AWG_NET = "10.66.0"
EXIT_MULTI = "192.0.2.20"  # VPS-B
# VPS-B 上的 WireGuard 对端（sim/conf/vps-b.json；和 sim/tests/test_lines.py 的 WG_EXIT_NODE 一样）
WG_B_NODE = {
    "id": "vpsb-wg", "name": "VPS-B（WireGuard）", "addresses": [EXIT_MULTI], "port": 51820, "protocol": "wireguard",
    "private_key": "kHh/OfWn+iJRKJTaXViu+If0GXLZSL0FV3kQoaVJJ0A=",
    "peer_public_key": "I5JOecxUVsH7jOCfCxZEs1AvwDacnNrlu92G0HLYOCc=",
    "pre_shared_key": "LbwtFb0Du+BF1qNiy7WuxriWbJEoAh+f15b6QMIsD3M=",
    "local_address": ["10.8.0.2/32"],
}
WG_B = {(EXIT_MULTI, "udp", 51820)}
DURESS = "vm-kwg-duress-otter-7"
INIT_SCRIPT = "/etc/init.d/privd"


def awg(*args: str, input: str | None = None) -> str:
    return subprocess.run([str(AWG_BIN / "awg"), *args], input=input, capture_output=True, text=True,
                          check=True).stdout.strip()


def vpsa(cmd: str, check: bool = True) -> str:
    r = subprocess.run(["ip", "netns", "exec", "ms-vpsa", "sh", "-c", cmd], capture_output=True, text=True, timeout=60)
    if check and r.returncode:
        raise AssertionError(f"ms-vpsa: {cmd}: {r.stdout}{r.stderr}")
    return r.stdout


class AwgServer:
    """VPS-A 上的 AmneziaWG 服务端：amneziawg-go 的接口 awgs0（10.66.0.1/24），客户端出去时换成 VPS-A 的地址"""

    def __init__(self) -> None:
        for b in ("amneziawg-go", "awg"):
            if not (AWG_BIN / b).is_file():
                pytest.fail(f"没有 sim/bin/{b}：先运行 sim/build-awg.sh")
        self.server_key = awg("genkey")
        self.server_pub = awg("pubkey", input=self.server_key)
        self.client_key = awg("genkey")
        self.client_pub = awg("pubkey", input=self.client_key)
        self.forward = vpsa("sysctl -n net.ipv4.ip_forward").strip()
        self.log = open(RUN_DIR / "awgs0.log", "w")
        self.proc = subprocess.Popen(["ip", "netns", "exec", "ms-vpsa", str(AWG_BIN / "amneziawg-go"), "-f", "awgs0"],
                                     stdout=self.log, stderr=subprocess.STDOUT)
        assert simconf.wait_until(lambda: "awgs0" in vpsa("ip -br link", check=False), timeout=10)
        conf = RUN_DIR / "awgs0.conf"
        conf.write_text(f"[Interface]\nPrivateKey = {self.server_key}\nListenPort = {AWG_PORT}\n"
                        + "".join(f"{k.capitalize()} = {v}\n" for k, v in AWG_PARAMS.items())
                        + f"\n[Peer]\nPublicKey = {self.client_pub}\nAllowedIPs = {AWG_NET}.2/32\n")
        conf.chmod(0o600)
        vpsa(f"{AWG_BIN / 'awg'} setconf awgs0 {conf} && ip addr add {AWG_NET}.1/24 dev awgs0 && ip link set awgs0 up")
        conf.unlink()
        vpsa("sysctl -qw net.ipv4.ip_forward=1 && nft add table ip awgnat && nft add chain ip awgnat post "
             f"'{{ type nat hook postrouting priority 100; }}' && nft add rule ip awgnat post ip saddr {AWG_NET}.0/24 "
             "masquerade")

    def node(self) -> dict:
        return {"id": "vpsa-awg", "name": "VPS-A（AmneziaWG）", "addresses": [A], "port": AWG_PORT,
                "protocol": "wireguard", "private_key": self.client_key, "peer_public_key": self.server_pub,
                "local_address": [f"{AWG_NET}.2/32"], "awg": {**AWG_PARAMS, "i1": AWG_I1}}

    def stop(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()
        vpsa("nft delete table ip awgnat; ip link del awgs0", check=False)
        vpsa(f"sysctl -qw net.ipv4.ip_forward={self.forward}", check=False)


def userspace_model(server: AwgServer) -> dict:
    """kwg_model 去掉 c5 和它的群组：普通 WireGuard 节点只在两个成员的群组（c7）里，都由引擎跑"""
    m = kwg_model(server)
    m["groups"] = [g for g in m["groups"] if g["id"] != "g-entry-wg"]
    m["chains"] = [c for c in m["chains"] if c["id"] != "c5"]
    return m


def kwg_model(server: AwgServer) -> dict:
    """基线配置加上 c5（普通 WireGuard 单跳）、c6（AmneziaWG 单跳）、c7（两个 WireGuard 成员的群组）、
    c8（AmneziaWG → VPS-B 的 Shadowsocks），还在 c2"""
    m = vm_model()
    m["nodes"] += [dict(WG_NODE), server.node(), dict(WG_B_NODE)]
    m["groups"] += [{"id": "g-entry-wg", "name": "WireGuard", "members": ["vpsa-wg"], "policy": "failover"},
                    {"id": "g-awg", "name": "AmneziaWG", "members": ["vpsa-awg"], "policy": "failover"},
                    {"id": "g-wg2", "name": "WireGuard 两个", "members": ["vpsa-wg", "vpsb-wg"],
                     "policy": "failover"}]
    m["chains"] += [{"id": "c5", "name": "WireGuard 单跳", "hops": ["g-entry-wg"]},
                    {"id": "c6", "name": "AmneziaWG 单跳", "hops": ["g-awg"]},
                    {"id": "c7", "name": "WireGuard 两个成员", "hops": ["g-wg2"]},
                    {"id": "c8", "name": "AmneziaWG → VPS-B", "hops": ["g-awg", "g-exit"]}]
    return m


def capture(vm, allowed):
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    return simconf.uplink_capture(allowed=allowed, router_mac=vm.wan_mac, router_ips=ips)


def apply(vm, m: dict) -> None:
    vm.put("/tmp/model.json", json.dumps(m))
    try:
        r = vm.ctl("apply", "/tmp/model.json", check=False, timeout=600)
    finally:
        vm.rc("rm -f /tmp/model.json")
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=300)


def switch(vm, line: str) -> None:
    r = vm.ctl("switch-line", line, timeout=240)
    assert r.get("ok"), r
    st = vm.status()
    assert (st["line"], st["state"]) == (line, "protected"), st


def wait_exit(ip: str, timeout: float = 90) -> None:
    assert simconf.wait_until(lambda: simconf.client_http() == ip, timeout=timeout, interval=1), simconf.client_http()


def links(vm) -> list[str]:
    return sorted(re.findall(r"^(mwg\S+?)(?:@\S+)?\s", vm.sh("ip -br link"), re.M))


def fast_tables(vm) -> str:
    """表 140–147 里的路由（两族）"""
    out = []
    for fam in ("-4", "-6"):
        out += [ln for ln in vm.sh(f"ip {fam} route show table all").splitlines()
                if re.search(r"\btable 14[0-7]\b", ln)]
    return "\n".join(out)


def counter(vm, name: str) -> int:
    m = re.search(r"bytes (\d+)", vm.sh(f"nft list counter inet guard {name}"))
    assert m, name
    return int(m.group(1))


def tun_tx(vm) -> int:
    """tun-out 发出的包数（/proc/net/dev 的第 10 列）"""
    for ln in vm.sh("cat /proc/net/dev").splitlines():
        name, _, rest = ln.partition(":")
        if name.strip() == "tun-out":
            return int(rest.split()[9])
    raise AssertionError("没有 tun-out")


@contextlib.contextmanager
def plain_wg_server_quiet():
    """前面的测试用过普通 WireGuard 线路（mwg1）时，VPS-A 上 sing-box 的 WireGuard 服务端（51820）还有发给 10.7.0.2
    的包：服务端 gVisor 里的 TCP 连接按退避重传，最长十几分钟，每重传一次服务端就重新握手 90 秒（每 5 秒一次），发往
    路由器上已经关掉的端口，路由器的内核回"端口不可达"，经 tun-out 发出（I5 的验收里记过，和发现 24 同类）。
    这段时间在 VPS-A 上丢掉 51820 发出的包（这时的线路都不用 51820）"""
    vpsa("nft add table inet wgquiet && nft add chain inet wgquiet out "
         "'{ type filter hook output priority -10; }' && nft add rule inet wgquiet out udp sport 51820 counter drop")
    try:
        yield
    finally:
        # 丢了几个：大于 0 说明测量期间确实有这类包（记录里按这个下结论）
        m = re.search(r"counter packets (\d+)", vpsa("nft list table inet wgquiet", check=False))
        print(f"VPS-A 丢掉的 51820 发出的包：{m.group(1) if m else '读不到'}")
        vpsa("nft delete table inet wgquiet", check=False)


def quiet_tun(vm, secs: float = 12, timeout: float = 150) -> int:
    """等 tun-out 连续 secs 秒没有发包，返回这时的包数（VPS-A 上旧的 WireGuard 会话见 plain_wg_server_quiet）"""
    last, since, t0 = tun_tx(vm), time.monotonic(), time.monotonic()
    while time.monotonic() - since < secs:
        if time.monotonic() - t0 >= timeout:
            # 谁在往 tun-out 发：ICMP 的发送计数（"端口不可达"）、连接跟踪表、本机的 UDP 套接字，隔 10 秒各取两次
            cmd = ("ip -s link show tun-out; grep -A1 '^Icmp:' /proc/net/snmp; "
                   "grep -w udp /proc/net/nf_conntrack 2>/dev/null | grep -v ' dport=53 ' | head -30; "
                   "grep -v ' dport=53 ' /proc/net/nf_conntrack 2>/dev/null | grep -v TIME_WAIT | head -30")
            diag = [vm.sh(cmd) + vpsa("nft list table inet wgquiet 2>&1; ss -uanp", check=False)]
            time.sleep(10)
            diag.append(vm.sh(cmd) + vpsa("nft list table inet wgquiet 2>&1", check=False))
            raise AssertionError("tun-out 一直在发包：\n" + "\n----- 10 秒以后 -----\n".join(diag))
        time.sleep(1)
        now = tun_tx(vm)
        if now != last:
            last, since = now, time.monotonic()
    return last


def privd_log(vm, n: int = 200) -> str:
    return vm.sh(f"logread | grep -a privd | tail -{n}")


def audited_under_traffic(vm, seconds: float = 10) -> None:
    """审计每 3 秒一次：有流量的这段时间里状态一直是已保护"""
    end = time.time() + seconds
    while time.time() < end:
        assert simconf.client_http() == A
        st = vm.status()
        assert st["state"] == "protected", st
        time.sleep(1)


@contextlib.contextmanager
def traffic(host: str = simconf.WEB):
    """客户端一直在访问（按 IP，不查 DNS：单跳的内核节点线路上都走快速通道），每 0.5 秒一次，记下每一次看到的出口
    （不通是 None）"""
    stop = threading.Event()
    seen: list[str | None] = []

    def run() -> None:
        while not stop.is_set():
            seen.append(simconf.client_http(host, timeout=2))
            stop.wait(0.5)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        yield seen
    finally:
        stop.set()
        t.join(timeout=15)


def ifindex(vm, dev: str) -> int:
    m = re.match(r"(\d+):", vm.sh(f"ip -o link show dev {dev}"))
    assert m, dev
    return int(m.group(1))


def gone(vm, timeout: float = 10) -> None:
    """内核节点和快速通道都没了：接口、表 140–147 里的路由、amneziawg 模块，状态里没有 fast_lines（状态先变，
    接口随后删，等一会儿）"""
    simconf.wait_until(lambda: not links(vm) and not fast_tables(vm) and "amneziawg" not in vm.sh("lsmod"),
                       timeout=timeout, interval=0.5)
    assert links(vm) == [], vm.sh("ip -br link")
    assert fast_tables(vm) == ""
    assert "amneziawg" not in vm.sh("lsmod")
    assert "fast_lines" not in vm.status()


def ready(vm, server: AwgServer) -> None:
    """口令模式、已解锁、配置是 kwg_model：前一项清除过的话重新设置"""
    vm.rc("nft delete table inet rogue")
    st = vm.status()
    if st["state"] == "emergency":
        vm.ctl("recover", check=False)
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    ensure_dhcp(vm)
    chains = {c["id"] for c in vm.ctl("model")["model"]["chains"]}
    if chains != {c["id"] for c in kwg_model(server)["chains"]}:
        apply(vm, kwg_model(server))
    vm.wan_mac = vm.mac()


def privd_pid(vm) -> str:
    return vm.sh("pidof privd; true").strip()


def wait_new_privd(vm, old: str) -> None:
    """procd 重新启动了 privd（新的进程、控制接口回答了）"""
    assert simconf.wait_until(lambda: (p := privd_pid(vm)) and p != old, timeout=60, interval=1), \
        vm.sh("logread | grep -a privd | tail -20")
    assert simconf.wait_until(lambda: "status" in vm.ctl("status", check=False), timeout=60, interval=1)


@contextlib.contextmanager
def quick_line_checks(vm):
    """privd 每 10 秒查一次线路、查到不通后每 5 秒（镜像里是 180、30 秒）：改启动脚本、重新启动 privd、解锁；
    出来时换回原来的脚本，再重新启动、解锁"""
    vm.sh(f"cp {INIT_SCRIPT} /tmp/privd.init && sed -i 's|--ip-country /usr/share/mask/ipcountry.bin|& "
          f"--line-check-secs 10 --line-recheck-secs 5|' {INIT_SCRIPT}")
    assert "--line-check-secs 10" in vm.sh(f"cat {INIT_SCRIPT}")

    def restart() -> None:
        old = privd_pid(vm)
        vm.sh(f"{INIT_SCRIPT} restart")
        wait_new_privd(vm, old)
        if vm.status()["state"] == "locked":
            vm.ctl("unlock", input=PASSWORD)
        vm.wait_state("protected", timeout=180)

    try:
        restart()
        assert "--line-check-secs" in vm.sh(f"cat /proc/{privd_pid(vm)}/cmdline | tr '\\0' ' '")
        yield
    finally:
        vm.sh(f"cp /tmp/privd.init {INIT_SCRIPT} && rm -f /tmp/privd.init")
        restart()


@pytest.fixture(scope="module")
def kvm(vm):
    """口令模式、已解锁，基线配置加上 c5–c8，VPS-A 上有 AmneziaWG 服务端（vm.awg）"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    ensure_dhcp(vm)
    server = AwgServer()
    vm.awg = server
    try:
        apply(vm, kwg_model(server))
        yield vm
    finally:
        vpsa("nft delete table inet awgblk", check=False)
        if vm.rc("[ -f /tmp/privd.init ]") == 0:
            vm.sh(f"cp /tmp/privd.init {INIT_SCRIPT} && rm -f /tmp/privd.init && {INIT_SCRIPT} restart")
            vm.wait_privd()
        vm.rc("nft delete table inet rogue")
        if vm.status()["state"] == "emergency":
            vm.ctl("recover", check=False)
        if vm.status()["unlock_method"] is None:
            vm.ctl("init", "passphrase", input=PASSWORD)
        if vm.status()["state"] == "locked":
            vm.ctl("unlock", input=PASSWORD)
        vm.ctl("duress-clear", input=PASSWORD, check=False)
        vm.apply(vm_model(), check=False)
        vm.wait_state("protected", timeout=180)
        server.stop()
    assert links(vm) == [], "换回没有内核节点的配置以后接口应该都删掉"
    assert fast_tables(vm) == ""
    # 最后一个 AmneziaWG 接口删掉以后模块卸载（D137（1））
    assert "amneziawg" not in vm.sh("lsmod")
    assert "fast_lines" not in vm.status()


def test_plain_wireguard_line_runs_in_the_kernel(kvm):
    vm = kvm
    with capture(vm, WG | SS) as cap:
        switch(vm, "c5")
        wait_exit(A)
        assert simconf.client_udp() == A
        before = counter(vm, "fast_up"), counter(vm, "fast_down")
        audited_under_traffic(vm)
    simconf.assert_no_leak(cap)
    assert links(vm) == ["mwg1"], vm.sh("ip -br link")
    assert "wireguard" in vm.sh("ip -d link show mwg1")
    hs = vm.sh("wg show mwg1 latest-handshakes").split()
    assert len(hs) == 2 and int(hs[1]) > 0, "没有握手"
    t = fast_tables(vm)
    assert "throw 198.18.0.0/15 table 141" in t and "default dev mwg1 table 141" in t, t
    assert "lookup 141" in vm.sh("ip rule show pref 1161")
    after = counter(vm, "fast_up"), counter(vm, "fast_down")
    assert after[0] > before[0] and after[1] > before[1], (before, after)
    assert "内核节点：1 个接口，1 个网段走快速通道" in privd_log(vm)
    # 总览在这条线路旁边显示"快速通道"（完整的状态里有，公开的状态里没有）
    assert vm.status()["fast_lines"] == ["c5"]
    # 隧道地址只是 /32，main 表里没有 mwg 的路由（链路本地的也没有：接口上关了 IPv6）
    assert "mwg" not in vm.sh("ip -4 route show table main") + vm.sh("ip -6 route show table main")


def test_amneziawg_line_runs_in_the_kernel(kvm):
    vm = kvm
    with capture(vm, AWG | SS) as cap:
        switch(vm, "c6")
        wait_exit(A)
        assert simconf.client_udp() == A
        audited_under_traffic(vm, 6)
    simconf.assert_no_leak(cap)
    assert links(vm) == ["mwg0"], vm.sh("ip -br link")
    assert "amneziawg" in vm.sh("ip -d link show mwg0")
    assert "amneziawg" in vm.sh("lsmod")
    from scapy.all import IP, UDP

    sizes = [len(p[UDP].payload) for p in cap.from_router()
             if p.haslayer(UDP) and p[IP].dst == A and p[UDP].dport == AWG_PORT]
    # 握手前的垃圾包（Jmin–Jmax 字节）和前面加了 S1 字节填充的握手包（148 + 52）
    assert any(AWG_PARAMS["jmin"] <= s <= AWG_PARAMS["jmax"] for s in sizes), sizes[:20]
    assert 148 + AWG_PARAMS["s1"] in sizes, sizes[:20]
    t = fast_tables(vm)
    assert "default dev mwg0 table 140" in t and "mwg1" not in t, t
    assert vm.status()["fast_lines"] == ["c6"]


def test_lock_removes_the_kernel_interfaces(kvm):
    vm = kvm
    switch(vm, "c6")
    wait_exit(A)
    # 锁定的过程中 mwg0 删掉以前，隧道里还在路上的包照常发往 VPS-A:51830（和紧急清除、紧急状态那几项一样放行）
    with capture(vm, AWG | SS) as cap:
        vm.ctl("lock")
        vm.wait_state("locked")
        assert links(vm) == [], vm.sh("ip -br link")
        assert fast_tables(vm) == ""
        assert "amneziawg" not in vm.sh("lsmod")
    simconf.assert_no_leak(cap)
    # 锁定以后上联口上一个包都没有，发往 VPS-A 的也没有
    with capture(vm, set()) as cap:
        assert simconf.client_http(timeout=3) is None
        time.sleep(3)
    simconf.assert_no_leak(cap)
    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    wait_exit(A)
    assert links(vm) == ["mwg0"]


def offline_now(seen: list) -> None:
    """接下来的 3 秒里客户端一次都连不上"""
    n = len(seen)
    time.sleep(3)
    assert len(seen) > n and all(x is None for x in seen[n:]), seen[n:]


def log_mark(vm) -> str:
    """在系统日志里记一个记号，之后只看它后面的行"""
    token = f"masktest-{time.time_ns()}"
    vm.sh(f"logger -t masktest {token}")
    return token


def privd_lines_since(vm, token: str) -> list[str]:
    """记号以后 privd 记的行（只留"privd[pid]: "后面的内容）"""
    out = []
    for x in vm.sh(f"logread | sed -n '/{token}/,$p'").splitlines():
        m = re.search(r".*\bprivd(?:\[\d+\])?: (.*)$", x)
        if m:
            out.append(m.group(1).strip())
    return out


def test_engine_kill_rebuilds_the_kernel_interfaces(kvm):
    """kill -9 引擎：privd 删掉内核接口和快速通道的表，重新启动引擎时重新建（新的接口）；客户端一直在访问，
    上联口上只有发往 VPS-A 的"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c5")
    wait_exit(A)
    idx = ifindex(vm, "mwg1")
    restarts = vm.status()["engine_restarts"]
    with capture(vm, WG | SS) as cap, traffic() as seen:
        vm.sh(f"kill -9 $(cat {ENGINE_PID})")
        assert simconf.wait_until(lambda: vm.status()["engine_restarts"] > restarts, timeout=30, interval=0.5)
        vm.wait_state("protected", timeout=120)
        wait_exit(A)
        time.sleep(2)
    simconf.assert_no_leak(cap)
    assert set(seen) <= {A, None} and seen[-1] == A, seen
    assert links(vm) == ["mwg1"] and ifindex(vm, "mwg1") != idx, "接口删掉以后重新建过"
    assert vm.status()["fast_lines"] == ["c5"]


def test_privd_kill_leaves_only_the_tunnel(kvm):
    """kill -9 privd：引擎跟着死（PDEATHSIG），内核接口和表留着，procd 重新启动 privd 之前客户端只能经隧道出去；
    新的 privd 一启动就删掉留下的接口和表（日志里只有个数），口令模式下锁着、客户端断网；解锁以后重新建"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c5")
    wait_exit(A)
    old = privd_pid(vm)
    mark = log_mark(vm)
    with capture(vm, WG | SS) as cap, traffic() as seen:
        vm.sh(f"kill -9 {old}")
        wait_new_privd(vm, old)
        vm.wait_state("locked", timeout=60)
        gone(vm)
        offline_now(seen)
    simconf.assert_no_leak(cap)
    assert set(seen) <= {A, None}, seen
    lines = privd_lines_since(vm, mark)
    assert any(re.search(r"删掉了上次留下的 1 个内核接口、\d+ 张快速通道的表", x) for x in lines), lines
    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    wait_exit(A)
    assert links(vm) == ["mwg1"]


def test_emergency_removes_the_kernel_interfaces(kvm):
    """guard 被改（多了一张表）：审计进入紧急状态，内核接口、表马上删掉，amneziawg 模块卸载，客户端断网，没有泄漏；
    恢复以后重新建"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c6")
    wait_exit(A)
    assert links(vm) == ["mwg0"]
    with capture(vm, AWG | SS) as cap, traffic() as seen:
        vm.sh("nft add table inet rogue")
        st = vm.wait_state("emergency", timeout=30)
        assert st["reason"] == "guard_unknown_table: inet rogue", st
        gone(vm)
        offline_now(seen)
    simconf.assert_no_leak(cap)
    vm.sh("nft delete table inet rogue")
    r = vm.ctl("recover", check=False)
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    wait_exit(A)
    assert links(vm) == ["mwg0"] and vm.status()["fast_lines"] == ["c6"]


def test_amneziawg_peer_down_is_noticed_on_the_fast_path(kvm):
    """发现 75：客户端只按 IP 访问、流量都走快速通道（不经 tun-out）时，VPS-A 上挡住 AmneziaWG 的端口，privd 照样查出
    线路断了（断网保护中），接口不删，上联口上只有发往 VPS-A:51830 的包；放开以后不用人管恢复"""
    vm = kvm
    ready(vm, vm.awg)
    with quick_line_checks(vm):
        switch(vm, "c6")
        wait_exit(A)
        with capture(vm, AWG | SS) as cap, traffic() as seen, plain_wg_server_quiet():
            # 先让引擎刚启动时的那一次检查（tun-out 是新的，计数和上次不同）过去：两个检查间隔；再等 tun-out 安静下来
            time.sleep(25)
            tun0, fast0 = quiet_tun(vm), counter(vm, "fast_up")
            vpsa("nft add table inet awgblk && nft add chain inet awgblk in "
                 f"'{{ type filter hook input priority -10; }}' && nft add rule inet awgblk in udp dport {AWG_PORT} drop")
            try:
                st = simconf.wait_until(lambda: (x := vm.status())["state"] == "fail_closed" and x,
                                        timeout=90, interval=1)
                assert st and st["reason"] in ("line_down", "pinned_line_down"), vm.status()
                # 查出来靠的是快速通道的计数器：这段时间 tun-out 一个包都没有发（不然这项测的不是发现 75）
                assert tun_tx(vm) == tun0, ("tun-out 发过包", tun0, vm.sh(
                    "ip -s link show tun-out; cat /proc/net/nf_conntrack 2>/dev/null | grep -v ' dport=53 ' | head -80"))
                assert counter(vm, "fast_up") > fast0
                assert links(vm) == ["mwg0"], "对端停了不删接口"
            finally:
                vpsa("nft delete table inet awgblk", check=False)
            vm.wait_state("protected", timeout=90)
            wait_exit(A)
        simconf.assert_no_leak(cap)
        assert None in seen and set(seen) <= {A, None}, seen
        assert "线路又通了" in privd_log(vm)


def test_two_wireguard_members_stay_in_the_engine(kvm):
    """两个 WireGuard 成员的群组（故障切换，选第一个）：不在内核里跑，没有 mwg 接口、表是空的、没有 fast_lines；
    经引擎里的 WireGuard 照常出去（TCP、UDP），审计在有流量时照常通过（用户态 WireGuard 的覆盖）"""
    vm = kvm
    ready(vm, vm.awg)
    try:
        apply(vm, userspace_model(vm.awg))
        switch(vm, "c7")
        with capture(vm, WG | WG_B | SS) as cap:
            wait_exit(A)
            assert simconf.client_udp() == A
            audited_under_traffic(vm, 6)
        simconf.assert_no_leak(cap)
        gone(vm)
    finally:
        apply(vm, kwg_model(vm.awg))


def test_amneziawg_first_hop_before_a_proxy(kvm):
    """AmneziaWG 第一跳、VPS-B 的 Shadowsocks 第二跳：mwg0 在（引擎经它连 VPS-B），两跳的线路不走快速通道（表是空的、
    没有 fast_lines）；出口是 VPS-B，上联口上只有发往 VPS-A:51830 的（VPS-B 在隧道里）"""
    from scapy.all import IP

    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c8")
    with capture(vm, AWG | SS) as cap:
        wait_exit(EXIT_MULTI)
        assert simconf.client_udp() == EXIT_MULTI
    simconf.assert_no_leak(cap)
    assert not [p for p in cap.from_router() if p.haslayer(IP) and p[IP].dst == EXIT_MULTI]
    assert links(vm) == ["mwg0"]
    assert fast_tables(vm) == "", "两跳的线路不走快速通道"
    assert "fast_lines" not in vm.status()


def test_logs_keep_the_kernel_nodes_private(kvm):
    """用过 AmneziaWG 和普通 WireGuard 的快速通道以后：系统日志（privd、内核模块……）和内核日志里没有端点地址和端口、
    密钥、隧道地址、AmneziaWG 参数"""
    vm = kvm
    ready(vm, vm.awg)
    for line in ("c6", "c5"):
        switch(vm, line)
        wait_exit(A)
    s = vm.awg
    secrets = [A, f":{AWG_PORT}", f"port {AWG_PORT}", ":51820", s.client_key, s.server_pub, s.client_pub,
               WG_NODE["private_key"], WG_NODE["peer_public_key"], WG_NODE["pre_shared_key"],
               f"{AWG_NET}.", "10.7.0.2", AWG_PARAMS["h1"], AWG_PARAMS["h4"], "474554202f"]
    logs = vm.sh("logread; dmesg", timeout=120)
    found = [x for x in secrets if x in logs]
    assert not found, (found, [ln for ln in logs.splitlines() if any(x in ln for x in found)][:10])


def test_split_rule_after_the_fast_path_matches_cached_addresses(kvm):
    """快速通道上客户端查到的是真实地址（AAAA 是空的，发现 74 的那两条规则）；加上分流规则以后快速通道关掉，
    客户端照样用缓存的真实地址连：引擎从 HTTP 里认出名字，照分流规则走 VPS-B（§9"快速通道"）"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c5")
    wait_exit(A)
    assert simconf.dig("client", "www.site.test") == [simconf.WEB]
    assert simconf.dig("client", "www.site.test", "AAAA") == []
    try:
        m = kwg_model(vm.awg)
        m["exit_mode"]["active"] = "c5"
        m["split_rules"] = [{"id": "rule-1", "name": "网站", "chain": "c2", "suffixes": ["site.test"]}]
        apply(vm, m)
        assert "fast_lines" not in vm.status() and fast_tables(vm) == ""
        assert links(vm) == ["mwg1"], "节点照样在内核里，只是不走快速通道"
        r = simconf.ns("client", "curl", "-sS", "-m", "5", "--resolve", f"www.site.test:80:{simconf.WEB}",
                       "http://www.site.test/", timeout=10)
        assert r.stdout.strip() == EXIT_MULTI, (r.stdout, r.stderr)
        assert simconf.client_http() == A, "按 IP、没有名字的照常走当前线路"
    finally:
        apply(vm, kwg_model(vm.awg))


PC = "10.88.1.150"
PC_UDP = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(4)\n"
          f"s.sendto(b'ping',('{simconf.WEB}',9999));print(s.recv(99).decode().strip())")


@pytest.fixture
def pc(kvm):
    """第二台客户端：ms-wired 接在客户端口的交换机上（和手机同一个口），固定地址 10.88.1.150"""
    def router(*args, check=True):
        return simconf.sh("ip", "netns", "exec", "ms-router", "ip", "link", "set", "lan1", *args, check=check)

    router("master", "br-vtap0")
    router("up")
    simconf.ns("wired", "ip", "addr", "flush", "dev", "w0", check=True)
    simconf.ns("wired", "ip", "link", "set", "w0", "up", check=True)
    simconf.ns("wired", "ip", "addr", "add", f"{PC}/24", "dev", "w0", check=True)
    simconf.ns("wired", "ip", "route", "replace", "default", "via", "10.88.1.1", check=True)

    def http(host: str = simconf.WEB) -> str | None:
        r = simconf.ns("wired", "curl", "-sS", "-m", "4", f"http://{host}/", timeout=9)
        return r.stdout.strip() if r.returncode == 0 else None

    def udp() -> str | None:
        r = simconf.ns("wired", "python3", "-c", PC_UDP, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else None

    http.udp = udp
    yield http
    simconf.ns("wired", "ip", "addr", "flush", "dev", "w0", check=False)
    router("nomaster", check=False)


def test_device_line_on_the_real_firmware(kvm, pc):
    """给设备指定线路（D148，§8.7）在真固件的内核和 nft 上（发现 96：规则在代替品上对、在真的 TUN 上不对）。当前线路是
    走快速通道的 c5：手机指定 c2 以后，按地址、按名字、UDP 都从 VPS-B 出去，一个包都不进快速通道；电脑照旧从 VPS-A
    出去、照旧走快速通道。手机指定的就是 c5 时经引擎走（不进快速通道）。改回跟随以后重新走快速通道"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c5")
    wait_exit(A)
    mac = simconf.link_mac("client", "c0")

    def assign(*chain: str) -> None:
        r = vm.ctl("device-line", mac, *chain, timeout=300)
        assert r.get("ok"), r
        vm.wait_state("protected", timeout=180)

    def phone(want: str) -> None:
        wait_exit(want)
        assert simconf.client_http("www.site.test") == want, "按名字（经 FakeIP）"
        assert simconf.client_udp() == want

    def fast_used(act) -> bool:
        """act 期间有没有包走快速通道（网段 → wg 接口）"""
        before = counter(vm, "fast_up")
        act()
        return counter(vm, "fast_up") > before

    try:
        assert simconf.wait_until(lambda: pc() == A, timeout=60, interval=1), "电脑上不了网"
        with capture(vm, WG | SS) as cap:
            assign("c2")
            dev = next(d for d in vm.ctl("model")["model"]["devices"] if d["mac"] == mac)
            assert dev["line"] == {"chain": "c2", "slot": 1}, dev
            assert vm.status()["fast_lines"] == ["c5"], "别的设备照旧走快速通道"
            phone(EXIT_MULTI)
            time.sleep(3)  # 电脑刚才的连接收尾
            assert not fast_used(lambda: phone(EXIT_MULTI)), "手机的包进了快速通道"
            assert fast_used(lambda: pc()) and pc() == A and pc("www.site.test") == A and pc.udp() == A
            audited = time.time() + 7  # 审计每 3 秒把集合写一遍
            while time.time() < audited:
                assert (simconf.client_http(), pc()) == (EXIT_MULTI, A)
                assert vm.status()["state"] == "protected"
            assign("c5")
            phone(A)
            time.sleep(3)
            assert not fast_used(lambda: phone(A)), "指定的是当前线路时也经引擎走"
            assert pc() == A
            assign()
            phone(A)
            assert fast_used(lambda: simconf.client_http()), "改回跟随以后走快速通道"
        simconf.assert_no_leak(cap)
    finally:
        vm.ctl("device-line", mac, check=False, timeout=300)
        vm.ctl("device-set", mac, check=False)
        vm.wait_state("protected", timeout=180)


def test_wipe_removes_the_kernel_interfaces(kvm):
    """快速通道上紧急清除：接口、表删掉（里面有私钥），客户端断网，没有泄漏；没有"TPM 里的设备密钥没能删掉"，
    给 wg 的临时配置文件也不在"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c5")
    wait_exit(A)
    mark = log_mark(vm)
    with capture(vm, WG | SS) as cap, traffic() as seen:
        st = vm.ctl("wipe", input=PASSWORD)["status"]
        assert st["unlock_method"] is None, st
        gone(vm)
        offline_now(seen)
    simconf.assert_no_leak(cap)
    lines = privd_lines_since(vm, mark)
    assert not [x for x in lines if "TPM 里的设备密钥没能删掉" in x], lines
    assert vm.rc("ls /var/run/privd/run/kwg-setconf.conf") != 0


def test_duress_removes_the_kernel_interfaces(kvm):
    """AmneziaWG 快速通道上输入胁迫口令：回复和口令不对一样；接着在后台清除，接口、表删掉，amneziawg 模块卸载，
    客户端断网，没有泄漏；日志里只有"紧急清除"一行"""
    vm = kvm
    ready(vm, vm.awg)
    assert vm.ctl("duress-set", input=[PASSWORD, DURESS])["ok"]
    switch(vm, "c6")
    wait_exit(A)
    mark = log_mark(vm)
    with capture(vm, AWG | SS) as cap, traffic() as seen:
        r = vm.ctl("wipe", input=DURESS, check=False)
        assert r.get("ok") is False and r.get("error") == "auth_failed", r
        assert simconf.wait_until(lambda: vm.status()["unlock_method"] is None, timeout=30, interval=1)
        gone(vm)
        offline_now(seen)
    simconf.assert_no_leak(cap)
    lines = privd_lines_since(vm, mark)
    wiped = [x for x in lines if "清除" in x or "胁迫" in x or "duress" in x.lower()]
    assert wiped == ["紧急清除"], lines
    assert not [x for x in lines if "TPM 里的设备密钥没能删掉" in x], lines


def test_amneziawg_unavailable_after_restart_fails_closed(kvm):
    """配置里用着 AmneziaWG 线路，privd 重新启动时设备上用不了（固件不带 amneziawg 模块或 awg 时的样子：这里拿 BusyBox
    盖住 /usr/bin/awg，`awg --version` 失败）：解锁以后引擎不启动，断网保护中、原因 awg_unavailable，没有 mwg 接口，
    客户端断着，上联口上没有泄漏；拿掉以后 privd 再重新启动、解锁，照常"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c6")
    wait_exit(A)

    def restart() -> None:
        old = privd_pid(vm)
        vm.sh(f"{INIT_SCRIPT} restart")
        wait_new_privd(vm, old)
        if vm.status()["state"] == "locked":
            vm.ctl("unlock", input=PASSWORD)

    mark = log_mark(vm)
    try:
        vm.sh("mount -o bind /bin/busybox /usr/bin/awg")
        assert vm.rc("/usr/bin/awg --version") != 0
        # 重新启动以前 AmneziaWG 线路还在用：抓包里有发往 VPS-A:51830 的包；断网保护中以后一个都不该有
        with capture(vm, AWG | SS) as cap, traffic() as seen:
            restart()
            st = simconf.wait_until(lambda: (x := vm.status())["state"] == "fail_closed" and x, timeout=120, interval=1)
            closed = time.time()
            assert st and st["reason"] == "awg_unavailable", vm.status()
            gone(vm)
            offline_now(seen)
        simconf.assert_no_leak(cap)
        from scapy.all import UDP

        late = [p.summary() for p in cap.from_router()
                if float(p.time) > closed and p.haslayer(UDP) and p[UDP].dport == AWG_PORT]
        assert not late, late[:5]
        assert "AmneziaWG：这台设备上用不了" in privd_lines_since(vm, mark), privd_lines_since(vm, mark)
    finally:
        vm.sh("umount /usr/bin/awg; true")
        restart()
    vm.wait_state("protected", timeout=180)
    wait_exit(A)
    assert links(vm) == ["mwg0"], vm.sh("ip -br link")


def test_uplink_replug_and_new_address_keep_the_fast_path(kvm):
    """快速通道上：上联口断开再接上（ifdown、ifup），客户端恢复，不用人管；上联 MAC 重新生成（ISP 给一个新地址），
    客户端恢复。两段都在客户端一直访问时抓包，旧、新 MAC 发出的帧都没有泄漏"""
    vm = kvm
    ready(vm, vm.awg)
    switch(vm, "c5")
    wait_exit(A)
    with capture(vm, WG | SS) as cap, traffic() as seen:
        vm.sh("ifdown wan; sleep 3; ifup wan")
        assert simconf.wait_until(lambda: seen and seen[-1] == A and vm.status()["state"] == "protected",
                                  timeout=120, interval=1), (seen[-5:], vm.status())
    simconf.assert_no_leak(cap)
    assert None in seen and set(seen) <= {A, None}, seen
    assert links(vm) == ["mwg1"]
    old_ip = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    old = vm.wan_mac.lower()
    with capture(vm, WG | SS) as cap, traffic() as seen:
        r = vm.ctl("uplink-mac-renew", timeout=150)
        assert r.get("ok"), r
        new = vm.mac().lower()
        wait_exit(A)
    assert_no_leak_across_mac(cap, old, new)
    vm.wan_mac = new
    new_ip = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    assert new_ip and new_ip != old_ip, (old_ip, new_ip)
    assert set(seen) <= {A, None}, seen
    assert links(vm) == ["mwg1"] and vm.status()["fast_lines"] == ["c5"]
