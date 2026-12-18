"""内核 WireGuard 和 AmneziaWG 在模拟环境里（L8，D137，DESIGN.md §9"AmneziaWG 和内核 WireGuard 的做法"）。
宿主的内核没有 wireguard、amneziawg 模块，这里测的是设备上用不了内核节点时的样子：
- 线路里用到 AmneziaWG 节点的配置事务不通过（awg_unavailable），原来的配置、线路照常，客户端照常连得上；
  模块只试一次（这次运行里记住），没有留下试用的接口
- 只导入、没有用在线路里的 AmneziaWG 节点不建接口，配置照常生效
- 普通 WireGuard 单跳由引擎跑：没有 mwg 接口，快速通道的表是空的，状态里没有 fast_lines
内核节点的数据面、断网保护、锁定、清除这些在虚拟机里测（firmware/qemu/tests/test_vm_kwg.py）
"""

import json
import re

import pytest

from conftest import (
    EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, client_http, ctl, log_lines, ns, privd_status, sim, wait_until,
)
from test_lines import WG_NODE, with_wireguard

pytestmark = pytest.mark.usefixtures("healthy")

PROBE_LOG = "AmneziaWG：这台设备上用不了"
# 只给模拟环境用的测试密钥（不会握手：线路用不上）
AWG_NODE = {
    "id": "vpsa-awg", "name": "VPS-A（AmneziaWG）", "addresses": ["198.51.100.10"], "port": 51830,
    "protocol": "wireguard",
    "private_key": "eEo6RIsj0+LKCVxSIuf5i/zGfjL0Xqn0pyYqv8VdSVg=",
    "peer_public_key": "Dl1yrMsxyw9e1MbzAdvVZJfCeNOAP6p5XJbUjsTxLgk=",
    "local_address": ["10.66.0.2/32"],
    "awg": {"jc": 4, "jmin": 40, "jmax": 70, "s1": 52, "s2": 31, "s3": 17, "s4": 9,
            "h1": "100000-100100", "h2": "200000-200100", "h3": "300000-300100", "h4": "400000-400100"},
}


def awg_model(line: bool) -> dict:
    """基线配置加上 AmneziaWG 节点和它的群组；line 时再加一条用它的单跳线路 c8（当前线路还是 c2）"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["nodes"].append(dict(AWG_NODE))
    m["groups"].append({"id": "g-awg", "name": "AmneziaWG", "members": ["vpsa-awg"], "policy": "failover"})
    if line:
        m["chains"].append({"id": "c8", "name": "AmneziaWG 单跳", "hops": ["g-awg"]})
    return m


def apply(m: dict) -> dict:
    path = RUN_DIR / "awg-model.json"
    path.write_text(json.dumps(m))
    return ctl("apply", str(path), check=False)


def router(*args: str) -> str:
    return ns("router", *args).stdout


def kernel_links() -> list[str]:
    return re.findall(r"^(mwg\S*?)(?:@\S+)?\s", router("ip", "-br", "link"), re.M)


def fast_routes() -> list[str]:
    return [ln for ln in router("ip", "-4", "route", "show", "table", "all").splitlines()
            if re.search(r"\btable 14[0-7]\b", ln)]


def test_amneziawg_line_needs_the_module():
    """线路里用到 AmneziaWG 节点、设备上没有 amneziawg 模块：配置事务不通过，码是 awg_unavailable；配置、线路、
    引擎都是原来的，客户端照常从 VPS-B 出去。再试一次还是这样，模块只在第一次用到时试（这次运行里记住）"""
    pid0 = privd_status()["engine_pid"]
    before = log_lines(PROBE_LOG)
    for _ in range(2):
        r = apply(awg_model(line=True))
        assert r.get("ok") is False and r.get("error") == "awg_unavailable", r
        assert not r.get("rolled_back"), r
    assert log_lines(PROBE_LOG) - before <= 1, "模块只试一次"
    st = privd_status()
    assert (st["state"], st["line"], st["engine_pid"]) == ("protected", "c2", pid0), st
    assert "fast_lines" not in st
    assert "vpsa-awg" not in {n["id"] for n in ctl("model")["model"]["nodes"]}
    assert client_http() == EXIT_MULTI
    assert kernel_links() == [], "试用的接口删掉了"
    assert fast_routes() == []


def test_amneziawg_node_outside_lines_is_accepted():
    """只导入、没有用在线路里的 AmneziaWG 节点：不建接口、不试模块，配置照常生效，线路照常"""
    before = log_lines(PROBE_LOG)
    r = apply(awg_model(line=False))
    assert r.get("ok"), r
    st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s, timeout=60)
    assert st and st["line"] == "c2", privd_status()
    assert "vpsa-awg" in {n["id"] for n in ctl("model")["model"]["nodes"]}
    assert log_lines(PROBE_LOG) == before
    assert client_http() == EXIT_MULTI
    assert kernel_links() == []


def test_plain_wireguard_stays_in_the_engine():
    """设备上没有 wireguard 模块：普通 WireGuard 单跳（群组里只有它一个节点，本来可以走快速通道）由引擎跑，
    照常连得上；没有 mwg 接口，表 140–147 是空的，状态里没有 fast_lines"""
    assert WG_NODE["protocol"] == "wireguard"
    with_wireguard()
    sim("switch-line", "c5")
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=20), client_http()
    st = privd_status()
    assert (st["state"], st["line"]) == ("protected", "c5"), st
    assert "fast_lines" not in st
    assert kernel_links() == []
    assert fast_routes() == []
