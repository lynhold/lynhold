"""真固件上的 Tailscale 和 WireGuard 线路（DESIGN.md §9、D86；docs/sim-findings.md 发现 27）。

镜像里的引擎是 sim/build-singbox.sh 编的静态版（四个补丁都在）。这里要在 OpenWrt 的内核上看的是：
- 配置里有 Tailscale、WireGuard 这类按流处理的端点时，sing-box 给预先建好的 TUN 打开 GSO（virtio-net 头、offload），
  客户端的流量照常；换回没有这类端点的配置以后，留下的 offload 被清掉，TCP 照常
- 主路由表里没有默认路由、默认路由只在 uplink 表（netifd 配的）：sing-box 从 uplink 表认出默认网卡，WireGuard 不暂停
- Tailscale 放在 REALITY 后面、经 tailnet 的出口节点出去：上联口上只有 REALITY 的入口，VPS-A 替路由器连的只有
  协调服务器（也是 DERP）、解析器和 REALITY 的握手目标

协调服务器（模拟世界的 Headscale，hs.ts.test）的证书由模拟环境的对时 CA 签发：privd 换成手工启动、信任模拟环境的 CA
的那个（和 test_vm_time.py 一样；privd 把这个 CA 经 SSL_CERT_FILE 交给引擎），其余参数和 /etc/init.d/privd 一样。
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from conftest import PASSWORD, RUN_DIR, ensure_dhcp, sim_ca, simconf, vm_model

A = "198.51.100.10"
REALITY = {(A, "tcp", 443)}
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
WG = {(A, "udp", 51820)}
HS_IP = "203.0.113.10"
TS_EXIT_IP = "203.0.113.14"
EXIT_MULTI = "192.0.2.20"

PRIVD_TS = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --default-echo-url http://93.184.216.34/ \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time \\
  2>> /tmp/privd-ts.log
"""


# 路由器这一侧的 WireGuard 节点，和 sim/tests/test_lines.py 的 WG_NODE 一样（VPS-A 那一侧见 sim/conf/vps-a.json）
WG_NODE = {
    "id": "vpsa-wg", "name": "VPS-A（WireGuard）", "addresses": [A], "port": 51820, "protocol": "wireguard",
    "private_key": "iLYZ9rZ8o+gAN7JCdWdqmGPrIeatYcOIWEzicxRlg10=",
    "peer_public_key": "9JkY8pzJ2wE/PBzRbo8PiW/havKcGnajjAn3sSIDhB4=",
    "pre_shared_key": "CXoBi0guauQRSfgtfRvKrJ98OQg2x7k9vskKOBzZLOc=",
    "local_address": ["10.7.0.2/32"],
}


@contextlib.contextmanager
def vpsa_capture():
    """在 VPS-A 的出口抓全部的包（和 sim/tests/test_tailscale.py 的 ns_capture 一样），退出后是 scapy 的包"""
    fd, path = tempfile.mkstemp(suffix=".pcap", dir=str(RUN_DIR))
    os.close(fd)
    os.chmod(path, 0o666)
    proc = subprocess.Popen(["ip", "netns", "exec", "ms-vpsa", "tcpdump", "-i", "eth0", "--immediate-mode", "-U", "-n",
                             "-w", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    assert proc.stderr is not None
    seen = []
    while "listening" not in (line := proc.stderr.readline()):
        seen.append(line)
        assert line and len(seen) < 20, "tcpdump 没有开始监听：" + "".join(seen)
    got: list = []
    try:
        yield got
    finally:
        time.sleep(1.0)
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)
        from scapy.all import rdpcap

        got.extend(rdpcap(path) if Path(path).stat().st_size > 24 else [])


def initiated_by(packets, src: str, service_ports: set[int]) -> set[tuple[str, str, int]]:
    """src 主动发起的连接和 UDP 流：TCP 的 SYN（不带 ACK），和源端口不是它自己服务端口的 UDP"""
    from scapy.all import IP, TCP, UDP

    out = set()
    for p in packets:
        if not p.haslayer(IP) or p[IP].src != src:
            continue
        if p.haslayer(TCP) and p[TCP].flags & 0x12 == 0x02:
            out.add((p[IP].dst, "tcp", p[TCP].dport))
        elif p.haslayer(UDP) and p[UDP].sport not in service_ports:
            out.add((p[IP].dst, "udp", p[UDP].dport))
    return out


def capture(vm, allowed):
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    return simconf.uplink_capture(allowed=allowed, router_mac=vm.wan_mac, router_ips=ips)


def ctl_stdin(vm, args: str, data: str) -> dict:
    """privd ctl，标准输入是 data（经内存盘里的一个临时文件，用完就删）"""
    vm.put("/tmp/ctl-in.json", data)
    try:
        out, rc = vm.con.run(f"privd ctl {args} < /tmp/ctl-in.json", 240)
    finally:
        vm.rc("rm -f /tmp/ctl-in.json")
    start = out.find("{")
    r = json.JSONDecoder().raw_decode(out[start:])[0] if start >= 0 else {"raw": out}
    assert rc == 0 and r.get("ok"), f"privd ctl {args} 失败：{out}"
    return r


def switch(vm, line: str) -> None:
    vm.ctl("switch-line", line, timeout=240)
    st = vm.status()
    assert st["line"] == line and st["state"] == "protected", st


def wait_exit(ip: str, timeout: float = 90) -> None:
    assert simconf.wait_until(lambda: simconf.client_http() == ip, timeout=timeout, interval=1), simconf.client_http()


@pytest.fixture(scope="module")
def tsvm(vm):
    """手工启动的 privd（信任模拟环境的 CA），口令模式，基线配置，已保护"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-ts.sh", PRIVD_TS)
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-ts.pid -x /bin/sh -- /tmp/privd-ts.sh")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wan_mac = vm.mac()
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    yield vm
    vm.rc("kill $(cat /var/run/privd-ts.pid)")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock /var/run/privd-ts.pid")
    vm.sh("/etc/init.d/privd start")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.apply(vm_model(), check=False)
    vm.wait_state("protected", timeout=180)


def test_wireguard_line_on_the_image(tsvm):
    """WireGuard 单跳：通（TCP、UDP），上联口上只有发往 VPS-A:51820 的 UDP；配置里有它时 c2 照常；
    换回基线配置以后（TUN 的 offload 清掉）TCP 照常。主路由表里没有默认路由（只在 uplink 表）"""
    vm = tsvm
    assert "default" not in vm.sh("ip route show table main"), "主路由表里不该有默认路由"
    assert "default" in vm.sh("ip route show table 100")
    m = vm_model()
    m["nodes"].append(dict(WG_NODE))
    m["groups"].append({"id": "g-entry-wg", "name": "WireGuard", "members": ["vpsa-wg"], "policy": "failover"})
    m["chains"].append({"id": "c5", "name": "WireGuard 单跳", "hops": ["g-entry-wg"]})
    assert vm.apply(m).get("ok")
    vm.wait_state("protected", timeout=180)
    with capture(vm, SS) as cap:
        wait_exit(EXIT_MULTI)
        assert simconf.client_udp() == EXIT_MULTI
    simconf.assert_no_leak(cap)
    with capture(vm, WG | SS) as cap:
        switch(vm, "c5")
        wait_exit(A)
        assert simconf.client_udp() == A
    simconf.assert_no_leak(cap)
    from scapy.all import UDP

    assert any(p.haslayer(UDP) and p[UDP].dport == 51820 for p in cap.from_router())
    switch(vm, "c2")
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    wait_exit(EXIT_MULTI, timeout=30)
    assert simconf.client_udp() == EXIT_MULTI


def test_tailscale_behind_reality_on_the_image(tsvm):
    """REALITY → Tailscale（出口节点）：网站看到出口节点（TCP、UDP）；全程上联口上只有 REALITY 和切换之前的 c2；
    VPS-A 替路由器连的只有协调服务器（也是 DERP）、解析器、REALITY 的握手目标、c2 的出口和测量用的两个地址；预授权密钥不在视图和日志里；
    之后 c2 照常、换回基线配置以后 TCP 照常"""
    vm = tsvm
    key = (RUN_DIR / "headscale" / "router-key").read_text().strip()
    node = {"control_url": "https://hs.ts.test", "auth_key": key, "exit_node": "sim-exit", "hostname": "vm-router"}
    with vpsa_capture() as vpsa, capture(vm, REALITY | SS) as cap:
        p = ctl_stdin(vm, "tailscale-add --apply", json.dumps(node))["import"]
        line = vm.ctl("chain-put", "REALITY → Tailscale", "g-entry-reality", p["group"], timeout=240)["id"]
        switch(vm, line)
        wait_exit(TS_EXIT_IP)
        assert simconf.client_udp() == TS_EXIT_IP
    simconf.assert_no_leak(cap)
    made = initiated_by(vpsa, A, {443, 8388, 8443, 51820})
    assert (HS_IP, "tcp", 443) in made, made
    # 协调服务器的 80 端口：Tailscale 连协调服务器时同时试 80 和 443（controlhttp）。
    # 测量除外（D102）：每一跳的延迟（D129）经这一跳访问检测地址（cp.cloudflare.com，93.184.216.45 的 TCP 443）；
    # 实测出口（D127 (3)）经 REALITY 这一个节点访问回显地址（--default-echo-url，93.184.216.34 的 TCP 80）
    allowed = {(HS_IP, "tcp", 443), (HS_IP, "tcp", 80), ("8.8.8.8", "udp", 53), ("93.184.216.34", "tcp", 443),
               (EXIT_MULTI, "tcp", 8388), (EXIT_MULTI, "udp", 8388), ("93.184.216.45", "tcp", 443),
               ("93.184.216.34", "tcp", 80)}
    assert made <= allowed, made - allowed
    # 引擎的环境：只经 DERP；预授权密钥不在视图、日志里
    env = vm.sh("tr '\\0' '\\n' < /proc/$(cat /var/run/privd/engine.pid)/environ")
    assert "TS_DEBUG_ALWAYS_USE_DERP=true" in env and "SING_TUN_DEFAULT_ROUTE_TABLE=100" in env, env
    for cmd in ("privd ctl view", "privd ctl status", "cat /tmp/privd-ts.log", "logread",
                "cat /var/run/privd/run/engine.log"):
        out, _ = vm.con.run(f"{cmd} | grep -cF -- {shlex.quote(key[-24:])}", 60)
        assert out.strip().splitlines()[-1] == "0", f"{cmd} 里出现了预授权密钥"
    # 有 Tailscale 端点时 c2 照常；去掉它以后 TCP 照常
    switch(vm, "c2")
    wait_exit(EXIT_MULTI, timeout=30)
    assert simconf.client_udp() == EXIT_MULTI
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    wait_exit(EXIT_MULTI, timeout=30)
    assert vm.rc("ls -d /var/run/privd/run/engine/tailscale-* 2>/dev/null") != 0, "去掉节点以后状态目录应该删掉"
