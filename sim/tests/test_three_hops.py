"""三跳线路：VPS-A（Shadowsocks-2022）→ VPS-B（Shadowsocks-2022）→ VPS-C（Shadowsocks-2022）。

一条线路可以有 1 到 8 跳（privd 的 MAX_HOPS、check.rs 的 chain_too_long）。路由器逐层加密（§8.2、D48）：第 k 跳的
出站经第 k−1 跳的群组连过去，所以每多一跳就多一层，跳数不同用的是同一套生成逻辑。这里验证到 3 跳：
- TCP、UDP、按域名访问都从第三跳 VPS-C 出去
- 上联口上只有第一跳 VPS-A 的入口
- 每一跳只和相邻的两方打交道：VPS-A 替路由器只连 VPS-B；VPS-B 收不到路由器的包，只连 VPS-C；
  VPS-C 的服务端口只收到 VPS-B 的连接，收不到路由器和 VPS-A 的包
- 第三跳断了：断网保护（line_down），不会退回成两跳从 VPS-B 出去，也不会直连；恢复以后自己回到已保护
"""

import json
import subprocess
import time

import pytest
from conftest import (
    ENTRY,
    EXIT_MULTI,
    EXIT_SINGLE,
    HOME_PUBLIC,
    PROBE_IP,
    RUN_DIR,
    SIM_DIR,
    THIRD_HOP,
    WEB,
    assert_no_leak,
    client_http,
    client_udp,
    ctl,
    privd_status,
    sim,
    uplink_capture,
    wait_until,
)
from test_tailscale import initiated_by, ns_capture

pytestmark = pytest.mark.usefixtures("healthy")

A, B, C = ENTRY[0], EXIT_MULTI, THIRD_HOP
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
# 各台 VPS 自己的服务端口：从这些端口发出的 UDP 是回包，不算它主动发起的（initiated_by）
A_PORTS = {443, 8388, 8443, 51820} | set(range(20000, 20101))
B_PORTS = {8388, 51820}
C_PORTS = {8388}
# 测量（每一跳的延迟，D129）经这一跳访问检测地址：客户端的流量不会这样走，各跳替路由器连的只有它（D102）
PROBE = {(PROBE_IP, "tcp", 443)}

# 路由器这一侧的 VPS-C 节点（只给模拟环境用的测试密钥；服务端见 sim/conf/vps-c.json）
VPSC_NODE = {
    "id": "vpsc", "name": "VPS-C", "addresses": [C], "port": 8388, "protocol": "shadowsocks",
    "method": "2022-blake3-aes-128-gcm", "password": "34tR69f1PcOmGwGb6ZKaHg==",
}


def with_three_hops() -> None:
    """基线配置加上 VPS-C 节点、它的群组，和线路 c8（入口 → 出口 → 第三跳）；当前线路还是 c2"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["nodes"].append(VPSC_NODE)
    m["groups"].append({"id": "g-third", "name": "第三跳", "members": ["vpsc"], "policy": "failover"})
    m["chains"].append({"id": "c8", "name": "三跳", "hops": ["g-entry", "g-exit", "g-third"]})
    path = RUN_DIR / "three-hop-model.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]


def three_hop_line() -> None:
    with_three_hops()
    sim("switch-line", "c8")
    assert privd_status()["line"] == "c8", privd_status()
    assert wait_until(lambda: client_http() == C, timeout=15), privd_status()


def sources_to(packets, dst: str, port: int) -> set[str]:
    """发往 dst 某个端口（TCP 或 UDP）的包的源地址"""
    from scapy.all import IP, TCP, UDP

    out = set()
    for p in packets:
        if p.haslayer(IP) and p[IP].dst == dst:
            layer = TCP if p.haslayer(TCP) else UDP if p.haslayer(UDP) else None
            if layer and p[layer].dport == port:
                out.add(p[IP].src)
    return out


def peers(packets, host: str) -> set[str]:
    """和 host 交换过包的所有地址"""
    from scapy.all import IP

    out = set()
    for p in packets:
        if p.haslayer(IP):
            if p[IP].src == host:
                out.add(p[IP].dst)
            elif p[IP].dst == host:
                out.add(p[IP].src)
    return out


def test_three_hops_every_hop_sees_only_its_neighbours():
    """三跳都通（TCP、UDP、按域名）；上联口上只有 VPS-A；每一跳只和前后相邻的一方打交道"""
    three_hop_line()
    # 线路已经切过来、连通以后再抓：切换之前在用的 c2（VPS-A → VPS-B → 网站）不混进来
    with ns_capture("ms-vpsa") as pa, ns_capture("ms-vpsb") as pb, ns_capture("ms-vpsc") as pc, \
            uplink_capture(allowed=SS) as cap:
        assert client_http() == C
        assert client_udp() == C
        # 按域名访问：客户端拿到 FakeIP，引擎经这条线路解析（§8.4），查询从第三跳出去
        assert client_http("www.site.test") == C
    assert_no_leak(cap)

    a_made = initiated_by(pa, A, A_PORTS)
    assert (B, "tcp", 8388) in a_made, a_made
    assert a_made <= {(B, "tcp", 8388), (B, "udp", 8388)} | PROBE, f"VPS-A 替路由器连了 VPS-B 以外的地方：{a_made}"

    b_made = initiated_by(pb, B, B_PORTS)
    assert (C, "tcp", 8388) in b_made, b_made
    assert b_made <= {(C, "tcp", 8388), (C, "udp", 8388)} | PROBE, f"VPS-B 连了 VPS-C 以外的地方：{b_made}"
    assert HOME_PUBLIC not in peers(pb, B), "VPS-B 不该和家里的地址直接打交道"
    assert sources_to(pb, B, 8388) == {A}, sources_to(pb, B, 8388)

    c_made = initiated_by(pc, C, C_PORTS)
    assert (WEB, "tcp", 80) in c_made, c_made
    assert not {d for d, _, _ in c_made} & {A, B, HOME_PUBLIC}, c_made
    assert sources_to(pc, C, 8388) == {B}, sources_to(pc, C, 8388)
    assert not peers(pc, C) & {A, HOME_PUBLIC}, "VPS-C 不该和 VPS-A、家里的地址打交道"


def test_third_hop_down_fails_closed_then_recovers():
    """第三跳停了：断网保护中（line_down），客户端什么都拿不到，上联口只有 VPS-A；VPS-B 没有替你直接出去，
    网站看不到 VPS-B、VPS-A 和家里的地址。VPS-C 恢复以后不用人管，自己回到已保护、从 VPS-C 出去"""
    three_hop_line()
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsc.pid").read_text().strip()], check=True)
    before = (RUN_DIR / "web.log").read_text()
    with ns_capture("ms-vpsb") as pb, uplink_capture(allowed=SS) as cap:
        def down():
            client_http(timeout=1)  # 客户端一直在试（tun-out 有流量，检查才会做）
            st = privd_status()
            return st["state"] == "fail_closed" and st
        st = wait_until(down, timeout=30, interval=0.5)
        assert st, privd_status()
        assert st["reason"] == "line_down" and st["exit_ip"] is None, st
        assert client_http(timeout=3) is None
        assert client_udp(timeout=2) is None
    assert_no_leak(cap)
    b_made = initiated_by(pb, B, B_PORTS)
    # 第三跳停掉之前查通的那一次检查以后接着测每一跳的延迟（D129），经第 2 跳的那一次可能落在停掉以后：是测量，不是客户端的流量
    assert b_made <= {(C, "tcp", 8388), (C, "udp", 8388)} | PROBE, f"第三跳断了，VPS-B 不该替你连别处：{b_made}"
    new = "\n".join(ln for ln in (RUN_DIR / "web.log").read_text()[len(before):].splitlines() if not ln.startswith("probe "))
    for ip in (B, EXIT_SINGLE, HOME_PUBLIC):
        assert ip not in new, f"网站不应该看到 {ip}：{new}"

    sim("start-vps", "c")
    t0 = time.monotonic()
    st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s, timeout=30)
    assert st, privd_status()
    assert wait_until(lambda: client_http() == C, timeout=15), privd_status()
    assert time.monotonic() - t0 < 30
