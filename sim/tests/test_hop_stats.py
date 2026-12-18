"""总览上每一跳的延迟和当前吞吐（DESIGN.md §12.2、D129）。

模拟环境的群组都是故障切换，引擎不测它们的成员：每一跳的延迟由 privd 测（引擎核对通过以后、切换线路以后各一次；
之后线路检查因为客户端流量查通了，接着测）。测的是这一跳现在用的出站访问 probe_url（默认的
https://cp.cloudflare.com/generate_204，假网站扮演它，记下 probe 和连上来的地址）：经第 1 跳的从 VPS-A 出去，
经第 2 跳的先经第 1 跳、从 VPS-B 出去。模拟环境有回显地址，健康检查不访问 probe_url，所以这里的 probe 都是测每一跳的延迟。
"""

import os

import pytest

from conftest import (
    EXIT_MULTI, EXIT_SINGLE, RUN_DIR, WEB, assert_no_leak, client_http, ctl, ns, privd_status, sim, uplink_capture,
    wait_state, wait_until,
)
from test_linewatch import _tun_packets, _tun_tx, _wait_tun_quiet
from test_measure import WG_NODE, apply, base
from test_privweb import call

pytestmark = pytest.mark.usefixtures("healthy")


def probes() -> list[str]:
    log = RUN_DIR / "web.log"
    return [ln.split()[1] for ln in log.read_text().splitlines() if ln.startswith("probe ")] if log.exists() else []


def hop_latency(chain: str = "c2") -> list:
    """线路每一跳现在用的节点的延迟（总览上显示的那个数）"""
    v = ctl("view")["view"]
    hops = next(c for c in v["chains"] if c["id"] == chain)["hops"]
    out = []
    for h in hops:
        g = next(x for x in v["groups"] if x["id"] == h["group"])
        n = next((x for x in g["nodes"] if h["selected"] and x["id"] == h["selected"]["id"]), None)
        out.append(n and n["latency_ms"])
    return out


def measured(chain: str = "c2") -> bool:
    return all(x is not None for x in hop_latency(chain))


def test_each_hop_gets_a_latency_through_the_hops_before_it():
    """引擎重启、核对通过以后，两跳都有延迟（不等客户端流量）；第 1 跳的测试从 VPS-A 出去，第 2 跳的从 VPS-B"""
    n = len(probes())
    ctl("engine", "restart")
    wait_state("protected", timeout=60)
    assert wait_until(measured, timeout=30), hop_latency()
    new = probes()[n:]
    assert EXIT_SINGLE in new and EXIT_MULTI in new, new


def test_switching_lines_measures_the_new_hops_without_traffic():
    """切换线路（不重启引擎，经 Clash API 换选择器）：新线路的两跳在核对通过以后就测，不等客户端流量"""
    n = len(probes())
    sim("switch-line", "c3")
    try:
        assert wait_until(lambda: measured("c3"), timeout=15), hop_latency("c3")
        new = probes()[n:]
        assert EXIT_SINGLE in new and EXIT_MULTI in new, new
    finally:
        sim("switch-line", "c2")


def test_no_latency_test_while_idle_and_again_with_traffic():
    """没有客户端流量时不测；有了就在下一次线路检查查通以后测"""
    wait_state("protected", timeout=60)
    assert wait_until(measured, timeout=30), hop_latency()
    # 模拟环境每 3 秒一次线路检查：tun-out 一个包都没发的 12 秒里，一个都不测。安静要等一阵：前面的连接内核还会
    # 重传一阵 FIN、RST（发现 24）；前面的测试用过 WireGuard 时，VPS-A 每 5 秒重新握手一次（最多 90 秒），路由器
    # 回的"端口不可达"也经 tun-out 发出（test_measure.py 的空闲那项一样）。窗口里 tun-out 发过包就换一个窗口
    noise = []
    for _ in range(3):
        _wait_tun_quiet(secs=12, timeout=150)
        n, tx0 = len(probes()), _tun_tx()
        pkts = _tun_packets(12)
        if _tun_tx() == tx0:
            assert len(probes()) == n, probes()[n:]
            break
        noise.append(f"{_tun_tx() - tx0} 个包 {pkts[:3]}")
    else:
        pytest.fail("tun-out 在 3 个窗口里都发过包，证明不了空闲时不测：" + "、".join(noise))
    n = len(probes())
    assert client_http() == EXIT_MULTI
    assert wait_until(lambda: len(probes()) > n, timeout=15, interval=0.5), "有客户端流量以后应该测每一跳的延迟"


def test_wireguard_hop_is_measured_through_the_tunnel():
    """第 1 跳是 WireGuard（三层的节点）：引擎经它访问 probe_url，名字经系统线路解析（引擎 DNS 的 final）。
    上联口上只有 WireGuard 的入口，没有解析 probe_url 的明文 DNS"""
    m = base()
    m["nodes"].append(WG_NODE)
    m["groups"].append({"id": "g-entry-wg", "name": "入口（WireGuard）", "members": ["vpsa-wg"], "policy": "failover"})
    m["chains"].append({"id": "c6", "name": "WireGuard 多跳", "hops": ["g-entry-wg", "g-exit"]})
    m["exit_mode"]["active"] = "c6"
    m["system_chain"] = "c6"
    apply(m)
    n = len(probes())
    with uplink_capture(allowed={(EXIT_SINGLE, "udp", 51820)}) as cap:
        ctl("engine", "restart")
        wait_state("protected", timeout=60)
        assert wait_until(lambda: measured("c6"), timeout=30), hop_latency("c6")
    assert_no_leak(cap)
    new = probes()[n:]
    assert EXIT_SINGLE in new and EXIT_MULTI in new, new
    apply(base())  # 失败时 healthy 恢复基线配置（多了群组）


def test_tunnel_bytes_count_a_download():
    """完整的状态里有经隧道收发的累计字节数：客户端下载 2 MB 以后收到的至少多了 2 MB，发出的远少于它；
    公开的状态里没有"""
    blob = RUN_DIR / "release" / "hopstats-blob.bin"
    blob.parent.mkdir(exist_ok=True)
    blob.write_bytes(os.urandom(2_000_000))
    try:
        a = privd_status()["tun_bytes"]
        r = ns("client", "curl", "-sS", "-m", "30", "-o", "/dev/null", "-w", "%{size_download}",
               f"http://{WEB}/release/{blob.name}", timeout=40)
        assert r.stdout.strip() == "2000000", (r.stdout, r.stderr)
        b = privd_status()["tun_bytes"]
    finally:
        blob.unlink(missing_ok=True)
    down, up = b["down"] - a["down"], b["up"] - a["up"]
    assert down >= 2_000_000 and up < down / 10 and b["at_ms"] > a["at_ms"], (a, b)
    assert "tun_bytes" not in call("/api/status")["json"]["public_status"]
