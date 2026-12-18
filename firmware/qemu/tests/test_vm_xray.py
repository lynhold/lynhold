"""真固件上的 Xray 插件（L7，D124，DESIGN.md §9"Xray 插件的做法"）。

镜像里的 /usr/bin/xray 是 sim/build-xray.sh 原样编的上游 Xray-core，/etc/init.d/privd 带 --xray。服务端和模拟环境一样
（VPS-A 上的 sim/conf/xray-a.json，VPS-B 上的 xray-b.json）。这里要在 OpenWrt 的内核和 nft 上看的是：
- guard 的 Xray 规则（xr_entry、回环端口段、ct direction reply）在镜像的 nft 上加载、生效：Xray 的线路通，xray 用户
  （uid 1002）连不了入口以外的地址、本机的控制面和 Clash API（从这段端口绑源端口去连、UDP 的情形在模拟环境里测，
  镜像里的 busybox nc 做不到）
- Xray 进程：以 xray 用户运行，文件描述符的上限是 65536（privd 开机时把自己的硬上限提到 65536，Xray 继承）
- 和引擎一套监管：kill -9 Xray，手机和路由器本机立刻断网、上联口没有明文，privd 两个一起重启
- 锁定以后 Xray 停下、它的配置和日志擦掉
- 规模：一个群组里 300、1000、2994 个 Xray 节点（加上别的 6 个 Xray 成员正好是入站的上限 3000）时 apply 成功、全部入站
  都在听，系统可用的内存还有总量的四分之一以上；记下 apply 的时间、Xray 开始监听的时间、内存和文件描述符数。
  多一个（3001 个）时 apply 被拒绝（`xray_too_many`），原来的配置照常
- 从 mKCP 的线路直接切到别的 Xray 线路：切换完成以后上联口上只有新线路的入口
"""

from __future__ import annotations

import json
import re
import shlex
import time

import pytest

from conftest import PASSWORD, REPO, ensure_dhcp, simconf, vm_model

A = "198.51.100.10"
B = simconf.EXIT_MULTI
WEB = simconf.WEB
RUN = "/var/run/privd/run"
CERTS = REPO / "sim" / "conf" / "certs"
CERT = (CERTS / "l1.test.crt").read_text()
VL = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
VM_UUID = "0b7d5e43-91c2-4f6a-b8e1-2d3c4b5a6978"
XHTTP_TLS = {"protocol": "vless", "uuid": VL, "tls": {"server_name": "l1.test", "certificate": CERT, "alpn": ["h2"]}}
REALITY = {"protocol": "vless-reality", "uuid": VL, "server_name": "www.site.test",
           "public_key": "Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE", "short_id": "86569f7fe55c8725"}
ENCRYPTION = "mlkem768x25519plus.native.0rtt.XhDy0xPvuRCJjy8BalPxFZW1nCaUbOLCHmnWEGIIv3s"
SS = {(A, "tcp", 8388), (A, "udp", 8388)}

# 节点、VPS-A 上的端口和传输层协议（和 sim/tests/test_l7_xray.py 的同名节点一样）
NODES = {
    "xhttp-h2": ({**XHTTP_TLS, "transport": {"type": "xhttp", "path": "/xh"}}, 9480, "tcp"),
    "reality-xhttp": ({**REALITY, "transport": {"type": "xhttp", "path": "/xr"}}, 9483, "tcp"),
    "vmess-kcp": ({"protocol": "vmess", "uuid": VM_UUID,
                   "transport": {"type": "kcp", "masks": [{"type": "header-wechat"},
                                                          {"type": "mkcp-aes128gcm", "password": "kcp-sim-seed"}]}},
                  9485, "udp"),
    "enc-vision": ({"protocol": "vless", "uuid": VL, "flow": "xtls-rprx-vision", "encryption": ENCRYPTION}, 9487, "tcp"),
}
XRAY_B = {"id": "n-b-xhttp", "name": "VPS-B（XHTTP）", "addresses": [B], "port": 9480, **XHTTP_TLS,
          "transport": {"type": "xhttp", "path": "/xb"}}


def xray_model(scale: int = 0) -> dict:
    """基线配置加上每种 Xray 节点一个（各自的群组），线路 x-<名字>：这个节点 → VPS-B；x-xx：XHTTP → VPS-B 的 XHTTP；
    x-ss：VPS-A 的 Shadowsocks → VPS-B 的 XHTTP。scale：另加一个群组，里面 scale 个 VMess + TCP 的 HTTP 头伪装节点
    （VPS-A 的 9486，都连得上；每个节点一个 Xray 成员），线路 x-scale 用这个群组做第一跳。用这种节点是因为它最短：
    2994 个时 `privd ctl apply` 发出的请求约 763 KB，在控制接口 1 MiB 的上限以内（同样多的 XHTTP + 证书哈希的节点约
    1.07 MB，超了；2026-12-15 量的）"""
    m = vm_model()
    for k, (proto, port, _) in NODES.items():
        m["nodes"].append({"id": f"n-{k}", "name": f"VPS-A（{k}）", "addresses": [A], "port": port, **proto})
        m["groups"].append({"id": f"g-{k}", "name": k, "members": [f"n-{k}"], "policy": "failover"})
        m["chains"].append({"id": f"x-{k}", "name": k, "hops": [f"g-{k}", "g-exit"]})
    m["nodes"].append(XRAY_B)
    m["groups"].append({"id": "g-b-xhttp", "name": "VPS-B（XHTTP）", "members": ["n-b-xhttp"], "policy": "failover"})
    m["chains"].append({"id": "x-xx", "name": "XHTTP → XHTTP", "hops": ["g-xhttp-h2", "g-b-xhttp"]})
    m["chains"].append({"id": "x-ss", "name": "Shadowsocks → XHTTP", "hops": ["g-entry", "g-b-xhttp"]})
    if scale:
        proto = {"protocol": "vmess", "uuid": VM_UUID, "security": "aes-128-gcm",
                 "transport": {"type": "tcp_http", "path": ["/th"], "host": ["th.test"]}}
        ids = [f"s{i}" for i in range(scale)]
        m["nodes"] += [{"id": i, "name": i, "addresses": [A], "port": 9486, **proto} for i in ids]
        m["groups"].append({"id": "g-scale", "name": "scale", "members": ids, "policy": "failover"})
        m["chains"].append({"id": "x-scale", "name": "scale", "hops": ["g-scale", "g-exit"]})
    return m


def entries(*names: str) -> set:
    return {(A, NODES[k][2], NODES[k][1]) for k in names}


def capture(vm, allowed):
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    return simconf.uplink_capture(allowed=allowed, router_mac=vm.wan_mac, router_ips=ips)


def apply(vm, m: dict, timeout: float = 600) -> dict:
    vm.put("/tmp/model.json", json.dumps(m))
    try:
        r = vm.ctl("apply", "/tmp/model.json", check=False, timeout=timeout)
    finally:
        vm.rc("rm -f /tmp/model.json")
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=300)
    return r


def switch(vm, line: str) -> None:
    r = vm.ctl("switch-line", line, timeout=240)
    assert r.get("ok"), r
    st = vm.status()
    assert (st["line"], st["state"]) == (line, "protected"), st


def wait_exit(ip: str, timeout: float = 90) -> None:
    assert simconf.wait_until(lambda: simconf.client_http() == ip, timeout=timeout, interval=1), simconf.client_http()


def sent_to(cap) -> set:
    """路由器从上联口发出的 TCP、UDP 包的去向（地址、协议、端口）"""
    from scapy.all import IP, TCP, UDP

    out = set()
    for p in cap.from_router():
        if p.haslayer(IP) and p.haslayer(TCP):
            out.add((p[IP].dst, "tcp", p[TCP].dport))
        elif p.haslayer(IP) and p.haslayer(UDP):
            out.add((p[IP].dst, "udp", p[UDP].dport))
    return out


def xray_pid(vm) -> int | None:
    """以 xray 用户（1002）运行的那个进程（没有时 None，不止一个时失败）"""
    out = vm.sh("for p in /proc/[0-9]*; do u=$(awk '/^Uid:/{print $2}' $p/status 2>/dev/null); "
                "s=$(awk '/^State:/{print $2}' $p/status 2>/dev/null); "
                "[ \"$u\" = 1002 ] && [ \"$s\" != Z ] && echo ${p#/proc/}; done; true")
    pids = [int(x) for x in out.split()]
    assert len(pids) <= 1, f"xray 用户的进程不止一个：{pids}"
    return pids[0] if pids else None


def privd_log(vm, n: int = 400) -> str:
    return vm.sh(f"logread | grep -a privd | tail -{n}")


# tcp_probe 在虚拟机里跑的脚本（$1 主机，$2 端口）。经串口敲进去的一行最多 510 个字符，所以先放成文件
_PROBE = r"""f=/tmp/.probe.$$; rm -f $f; mkfifo $f
nc "$1" "$2" <$f 2>&1 >/dev/null & p=$!
exec 3>$f; sleep 2
if kill -0 $p 2>/dev/null; then
  i=$(ls -l /proc/$p/fd 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p' | head -1)
  st=$(awk -v i="$i" '$10 == i {print $4}' /proc/net/tcp /proc/net/tcp6 2>/dev/null | head -1)
  case "$st" in 01) echo open ;; 02) echo syn-sent ;; *) echo "state=$st" ;; esac
  kill $p
else
  wait $p && echo closed
fi
exec 3>&-; rm -f $f; true
"""


def tcp_probe(vm, host: str, port: int, user: str | None = None) -> str:
    """经 TCP 连 host:port（user：换成这个用户，busybox 的 start-stop-daemon -c）。镜像里的 busybox nc 没有 -z、-w，也没有
    timeout：nc 放到后台，2 秒以后还在，就从 /proc 看它那个套接字的状态："open"（ESTABLISHED）、"syn-sent"（SYN 没有
    回应）。nc 已经退出的：正常退出（连上了、对方又关了，比如隧道程序接住的 DNS）是 "closed"，否则是它的错误
    （Connection refused 等）。
    guard 在 output 链丢掉的 SYN 不会让 connect 立刻失败：TCP 不把这个错误报给 connect，一直重传，停在 SYN_SENT；
    所以挡住的是 "syn-sent"，调用的一方另外抓上联口的包，核对没有发出去。
    nc 的标准输入是一个一直开着写端的命名管道：给 /dev/null 的话 nc 读到结束就半关连接，TLS 的服务端（Xray 的 9480）
    收到 EOF 马上关，nc 跟着退出，连上了也像没连上"""
    vm.put("/tmp/.tcp-probe.sh", _PROBE)
    vm.sh("chmod 755 /tmp/.tcp-probe.sh")
    if user is None:
        return vm.sh(f"/bin/sh /tmp/.tcp-probe.sh {host} {port}", timeout=30)
    # -p 给一个不存在的 pid 文件：不然 start-stop-daemon 看到已经有 /bin/sh 在运行就不启动
    return vm.sh(f"start-stop-daemon -S -p /tmp/.no-such.pid -c {user}:{user} -x /bin/sh -- /tmp/.tcp-probe.sh {host} {port}",
                 timeout=30)


@pytest.fixture(scope="module")
def xvm(vm):
    """口令模式、已解锁，基线配置加上 Xray 的节点和线路，已保护（还在 c2）"""
    vm.boot()
    vm.wait_privd()
    # 前面的模块可能留下手工启动的 privd（不带 --xray，例如引擎升级那个模块）：换回镜像里 init 脚本启动的
    cmd = vm.sh("for p in $(pidof privd); do tr '\\0' ' ' < /proc/$p/cmdline; echo; done")
    if "--xray /usr/bin/xray" not in cmd:
        vm.sh("start-stop-daemon -K -q -p /var/run/privd-test.pid 2>/dev/null || true; rm -f /var/run/privd-test.pid")
        vm.sh("/etc/init.d/privd stop; for p in $(pidof privd); do kill $p; done; true")
        assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
        vm.sh("rm -f /var/run/privd.sock; /etc/init.d/privd start")
        vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    ensure_dhcp(vm)
    apply(vm, xray_model())
    yield vm
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.apply(vm_model(), check=False)
    vm.wait_state("protected", timeout=180)
    assert xray_pid(vm) is None, "换回没有 Xray 节点的配置以后 Xray 应该停下"


def test_xray_process_on_the_image(xvm):
    """Xray 以 xray 用户运行 /usr/bin/xray，文件描述符的上限 65536；guard 的 xr_entry 里是当前线路的 Xray 入口"""
    vm = xvm
    pid = xray_pid(vm)
    assert pid, privd_log(vm, 40)
    assert vm.sh(f"readlink /proc/{pid}/exe") == "/usr/bin/xray"
    lim = vm.sh(f"grep 'Max open files' /proc/{pid}/limits").split()
    assert lim[3:5] == ["65536", "65536"], lim
    privd = vm.sh("pidof privd").split()[0]
    assert vm.sh(f"grep 'Max open files' /proc/{privd}/limits").split()[4] == "65536"
    # 白名单只有当前线路的第一跳（§7.2）：在 c2（Shadowsocks）上时 xr_entry 是空的，换到 Xray 的线路以后只有它的入口
    assert "elements" not in vm.sh("nft list set inet guard xr_entry")
    switch(vm, "x-xhttp-h2")
    xr = vm.sh("nft list set inet guard xr_entry")
    assert re.search(rf"elements = {{ {re.escape(A)} \. tcp \. 9480 }}", xr), xr
    assert re.search(rf"{re.escape(A)} \. tcp \. 9480", vm.sh("nft list set netdev guard_nd nd_entry")), "网卡层的并集"
    switch(vm, "c2")
    assert "elements" not in vm.sh("nft list set inet guard xr_entry")
    # Xray 的配置、日志只在内存盘里，只有 root 和 xray 用户读得到
    ls = vm.sh(f"ls -ln {RUN} | grep -i xray")
    assert re.search(r"-rw-r----- +1 +0 +1002 .* xray\.json", ls), ls
    assert re.search(r"-rw------- +1 +0 +0 .* xray\.log", ls), ls
    assert all(re.match(r"-rw-r----- +1 +0 +1002 |-rw------- +1 +0 +0 ", ln) for ln in ls.splitlines()), ls
    assert "Xray 启动" in privd_log(vm)


@pytest.mark.parametrize("line,allowed,exit_ip", [
    ("x-xhttp-h2", entries("xhttp-h2"), B),
    ("x-reality-xhttp", entries("reality-xhttp"), B),
    ("x-vmess-kcp", entries("vmess-kcp"), B),
    ("x-enc-vision", entries("enc-vision"), B),
    ("x-xx", entries("xhttp-h2"), B),
    ("x-ss", SS, B),
])
def test_xray_lines_on_the_image(xvm, line, allowed, exit_ip):
    """每种线路都通（TCP、UDP），上联口上只有这条线路的入口（和切换之前的 c2 的 Shadowsocks），没有明文。
    先换回 c2 再开始抓包：上一条线路的连接（例如 mKCP 的会话）在切换完成以前还会发包"""
    vm = xvm
    switch(vm, "c2")
    with capture(vm, allowed | SS) as cap:
        switch(vm, line)
        wait_exit(exit_ip)
        assert simconf.client_udp() == exit_ip
        assert vm.sh(f"wget -q -T 10 -O - http://{WEB}/").strip() == exit_ip
    simconf.assert_no_leak(cap)
    assert sent_to(cap) & allowed, f"上联口上没有发往这条线路入口的包：{sent_to(cap)}"


def test_xray_direct_switch_from_kcp_leaves_only_the_new_entry(xvm):
    """从 mKCP 的线路直接切到 VLESS Encryption 的线路（中间不回 c2）：切换完成以后上联口上只有新线路的入口（TCP 9487），
    没有发往 mKCP 入口（UDP 9485）的包：xr_entry 已经换成新的入口，mKCP 的会话还在发的包由 guard 丢掉"""
    vm = xvm
    switch(vm, "x-vmess-kcp")
    wait_exit(B)
    assert simconf.client_udp() == B
    switch(vm, "x-enc-vision")
    try:
        with capture(vm, entries("enc-vision")) as cap:
            wait_exit(B)
            assert simconf.client_udp() == B
            assert vm.sh(f"wget -q -T 10 -O - http://{WEB}/").strip() == B
            time.sleep(5)  # mKCP 的会话关掉以前还会发包：多看几秒
        simconf.assert_no_leak(cap)
        assert (A, "udp", 9485) not in sent_to(cap), sent_to(cap)
        assert sent_to(cap) & entries("enc-vision"), sent_to(cap)
    finally:
        switch(vm, "c2")


def test_xray_uid_reaches_only_its_entries(xvm):
    """xray 用户：当前线路的入口（VPS-A:9480）连得上；网站、VPS-A 的别的端口（隧道程序的入口、别的线路的 Xray 入口）、
    本机的 Clash API、控制面 SOCKS、DNS 都被 guard 挡住：连接停在 SYN_SENT（见 tcp_probe），上联口上只有发往当前入口的包。
    本机的几项 root 连得上（对照）"""
    vm = xvm
    switch(vm, "x-xhttp-h2")
    try:
        with capture(vm, entries("xhttp-h2")) as cap:
            assert tcp_probe(vm, A, 9480, "xray") == "open"
            for host, port in ((WEB, 80), (A, 8388), (A, 9483), (B, 9480)):
                assert tcp_probe(vm, host, port, "xray") == "syn-sent", (host, port)
            for host, port in (("127.0.0.1", 9090), ("127.0.0.1", 24000), ("192.168.1.1", 53), ("127.0.0.1", 53)):
                assert tcp_probe(vm, host, port) in ("open", "closed"), ("root 应该连得上", host, port)
                assert tcp_probe(vm, host, port, "xray") == "syn-sent", (host, port)
        simconf.assert_no_leak(cap)
    finally:
        switch(vm, "c2")


def test_xray_killed_fails_closed_on_the_image(xvm):
    """kill -9 Xray：手机和路由器本机都断网，上联口没有明文；privd 把 Xray 和引擎一起重启，恢复"""
    vm = xvm
    switch(vm, "x-xhttp-h2")
    wait_exit(B)
    restarts = vm.status()["engine_restarts"]
    pid = xray_pid(vm)
    with capture(vm, entries("xhttp-h2")) as cap:
        vm.sh(f"kill -9 {pid}")
        assert simconf.client_http(timeout=3) is None
        assert vm.rc(f"wget -q -T 2 -O - http://{WEB}/") != 0
        assert simconf.wait_until(lambda: vm.status()["engine_restarts"] > restarts, timeout=30, interval=0.5)
        vm.wait_state("protected", timeout=180)
        wait_exit(B)
    simconf.assert_no_leak(cap)
    new = xray_pid(vm)
    assert new and new != pid


def test_lock_stops_xray_on_the_image(xvm):
    """锁定：Xray 停下，它的配置和日志擦掉；解锁以后回来"""
    vm = xvm
    vm.ctl("lock")
    vm.wait_state("locked")
    assert simconf.wait_until(lambda: xray_pid(vm) is None, timeout=15, interval=0.5)
    assert vm.rc(f"ls {RUN} | grep -qi xray") != 0, vm.sh(f"ls {RUN}")
    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    assert simconf.wait_until(lambda: xray_pid(vm) is not None, timeout=60, interval=1)


def test_xray_log_is_emptied_past_the_cap_on_the_image(xvm):
    """xray.log 超过 2 MiB 以后，下一次起 Xray 时先清空（发现 62）：放 3 MiB 进去，kill -9 Xray，privd 重启它以后
    日志只有这次启动写的，仍是 root 0600"""
    vm = xvm
    log = f"{RUN}/xray.log"
    vm.sh(f"dd if=/dev/zero bs=1024 count=3072 2>/dev/null | tr '\\0' x >> {log}")
    assert int(vm.sh(f"wc -c < {log}")) > 3 * 1024 * 1024
    restarts = vm.status()["engine_restarts"]
    vm.sh(f"kill -9 {xray_pid(vm)}")
    assert simconf.wait_until(lambda: vm.status()["engine_restarts"] > restarts, timeout=30, interval=0.5)
    vm.wait_state("protected", timeout=180)
    size = lambda: int(vm.sh(f"wc -c < {log}"))
    assert simconf.wait_until(lambda: 0 < size() < 1024 * 1024, timeout=30, interval=1), size()
    assert vm.rc(f"grep -q xxxxxxxx {log}") != 0
    assert vm.sh(f"ls -ln {log}").split()[:4] == ["-rw-------", "1", "0", "0"]


SCALE = {}


# 入站的上限（privd 的 xray::INBOUND_PORT_COUNT）；规模群组以外的 Xray 成员：四种节点各一个，x-xx 和 x-ss 的第二跳
# （VPS-B 的 XHTTP）各一个（第二跳以后的成员按线路分开）
XRAY_LIMIT = 3000
OTHER_SLOTS = len(NODES) + 2


@pytest.mark.parametrize("n", [300, 1000, XRAY_LIMIT - OTHER_SLOTS])
def test_xray_scale_on_the_image(xvm, n):
    """一个群组里 n 个 Xray 成员（节点的地址，见 xray_model）：apply 成功，privd 记下的
    "Xray 启动 N 毫秒以后 M 个入站都在听"里 M 对；系统可用的内存还有总量的四分之一以上；线路 x-scale 通。
    apply 的时间只算 `privd ctl apply` 到"已保护"（配置文件经串口传进去要几分钟，不算）。记下 Xray 的内存（VmRSS）、
    打开的文件描述符数和日志的大小"""
    vm = xvm
    switch(vm, "x-xhttp-h2")
    vm.put("/tmp/model.json", json.dumps(xray_model(scale=n)))
    try:
        t0 = time.monotonic()
        r = vm.ctl("apply", "/tmp/model.json", check=False, timeout=600)
        assert r.get("ok"), r
        vm.wait_state("protected", timeout=300)
        took = time.monotonic() - t0
    finally:
        vm.rc("rm -f /tmp/model.json")
    pid = xray_pid(vm)
    assert pid
    want = n + OTHER_SLOTS  # 每个 Xray 成员一个入站
    lines = re.findall(r"Xray 启动 (\d+) 毫秒以后 (\d+) 个入站都在听", privd_log(vm, 200))
    assert lines, privd_log(vm, 40)
    ms, count = map(int, lines[-1])
    assert count == want, (count, want)
    rss = vm.sh(f"awk '/^VmRSS:/{{print $2}}' /proc/{pid}/status")
    fds = vm.sh(f"ls /proc/{pid}/fd | wc -l")
    total = int(vm.sh("awk '/^MemTotal:/{print $2}' /proc/meminfo"))
    free = int(vm.sh("awk '/^MemAvailable:/{print $2}' /proc/meminfo"))
    log_kb = vm.sh(f"du -k {RUN}/xray.log | cut -f1")
    SCALE[n] = dict(apply_s=round(took, 1), listen_ms=ms, inbounds=count, rss_kb=int(rss), fds=int(fds),
                    mem_available_kb=free, mem_total_kb=total, xray_log_kb=int(log_kb))
    print(f"\n[Xray 规模] {n} 个成员：{SCALE[n]}", flush=True)
    assert free > total // 4, SCALE[n]
    switch(vm, "x-scale")
    wait_exit(B, timeout=180)


def test_xray_over_the_limit_is_refused_on_the_image(xvm):
    """Xray 成员比入站的上限多一个：apply 被拒绝（xray_too_many），原来的配置和线路照常"""
    vm = xvm
    before = vm.status()["line"]
    vm.put("/tmp/model.json", json.dumps(xray_model(scale=XRAY_LIMIT - OTHER_SLOTS + 1)))
    try:
        r = vm.ctl("apply", "/tmp/model.json", check=False, timeout=600)
    finally:
        vm.rc("rm -f /tmp/model.json")
    assert r.get("ok") is False and "xray_too_many" in json.dumps(r), r
    st = vm.status()
    assert (st["line"], st["state"]) == (before, "protected"), st
