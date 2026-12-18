"""群组的节点：看每个节点通不通、多快，固定用一个节点或者改回自动（DESIGN.md §11.4、§12.3，路线图 R2）。

- 视图里每个节点有引擎测出来的通不通和延迟（只读引擎已有的测速结果，不多测），每个群组有现在在用的节点；
- group_select 固定用一个节点：上联口只出现这个节点的入口，网站看到这个出口；只换节点时经 Clash API
  切换、不重启引擎；固定的选择在引擎重启、privd 重启以后都还在，引擎被绕过改掉了，审计改回来；
- 固定的节点断了：断网保护中，状态里写明原因，不会悄悄换成别的节点；节点恢复了自己好；
- 改回自动：最低延迟，引擎自己挑。
"""

import copy
import json
import subprocess
import time

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, WEB, assert_no_leak, clash_select, client_http, ctl,
    pid_alive, privd_status, selector_now, sim, uplink_capture, wait_state, wait_until,
)
from test_vault import _restart_privd
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

BASE = json.loads((SIM_DIR / "model.json").read_text())
SS = {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}
REALITY = {(ENTRY[0], "tcp", 443)}


def _model() -> dict:
    """两个群组都有两个节点、都是自动（最低延迟）：入口是 VPS-A 上的 Shadowsocks 和 REALITY，出口是
    VPS-B，或者再经 VPS-A 自己出去（网站看到 VPS-A 的地址）。测延迟的地址用模拟环境里的网站。
    只留一条线路，别的线路的测速不会出现在抓包里。"""
    m = copy.deepcopy(BASE)
    groups = {g["id"]: g for g in m["groups"]}
    groups["g-entry"].update(members=["vpsa", "vpsa-reality"], policy="latency")
    groups["g-exit"].update(members=["vpsb", "vpsa"], policy="latency")
    m["groups"] = [groups["g-entry"], groups["g-exit"]]
    m["chains"] = [c for c in m["chains"] if c["id"] == "c2"]
    m["nodes"] = [n for n in m["nodes"] if n["id"] in ("vpsa", "vpsa-reality", "vpsb")]
    m["probe_url"] = f"http://{WEB}/"
    return m


def _apply(m: dict) -> None:
    path = RUN_DIR / "groups-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path), check=False)
    assert r.get("ok"), r


@pytest.fixture
def groups():
    _apply(_model())
    wait_state("protected", timeout=60)
    yield login()
    if not pid_alive(RUN_DIR / "vpsb.pid"):
        sim("start-vps", "b")
    _apply(BASE)


def _view(s: str) -> dict:
    return web({"cmd": "view"}, session=s)["view"]


def _group(v: dict, gid: str) -> dict:
    return next(g for g in v["groups"] if g["id"] == gid)


def _select(s: str, gid: str, node: str | None = None) -> dict:
    req = {"cmd": "group_select", "id": gid}
    if node is not None:
        req["node"] = node
    return web(req, session=s)


def test_view_shows_latency_and_the_node_in_use(groups):
    """最低延迟群组：引擎每一轮测全部成员，视图里有每个节点通不通、多少毫秒，和现在在用的节点。"""
    s = groups

    def tested():
        v = _view(s)
        # 延迟 0 是不到 1 毫秒（模拟环境里 REALITY 握手以后的那次请求常常这么快，以前被当成"不通"）
        return all(n["alive"] is True and n["latency_ms"] is not None for g in v["groups"] for n in g["nodes"]) and v

    v = wait_until(tested, timeout=30)
    assert v, f"引擎的测速结果没有出现在视图里：{_view(s)['groups']}"
    for gid, members in (("g-entry", {"vpsa", "vpsa-reality"}), ("g-exit", {"vpsb", "vpsa"})):
        g = _group(v, gid)
        assert g["policy"] == "latency" and g["pinned"] is None
        assert g["in_use"]["id"] in members, g
    hops = next(c for c in v["chains"] if c["id"] == "c2")["hops"]
    assert [h["selected"]["id"] for h in hops] == [_group(v, "g-entry")["in_use"]["id"], _group(v, "g-exit")["in_use"]["id"]]


def test_pinning_a_node_uses_exactly_that_node(groups):
    """固定出口和入口：网站看到固定的出口，上联口只出现固定的入口。只换节点时不重启引擎。"""
    s = groups
    # 自动 → 固定：选择器换了类型，要重启引擎
    assert _select(s, "g-exit", "vpsa")["ok"]
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15), "固定经 VPS-A 出去"
    g = _group(_view(s), "g-exit")
    assert (g["policy"], g["pinned"]["id"], g["in_use"]["id"]) == ("manual", "vpsa", "vpsa")

    # 固定的换成另一个：经 Clash API 切换，引擎不重启，旧连接被中断（手动群组，§11.4）
    pid = privd_status()["engine_pid"]
    slow = subprocess.Popen(
        ["ip", "netns", "exec", "ms-client", "curl", "-sS", "-N", "-m", "50", f"http://{WEB}/slow"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(3)
        assert slow.poll() is None
        assert _select(s, "g-exit", "vpsb")["ok"]
        slow.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pytest.fail("换固定的节点时旧连接没有被中断")
    finally:
        if slow.poll() is None:
            slow.kill()
    assert privd_status()["engine_pid"] == pid, "只换节点不重启引擎"
    assert selector_now("c2.h2") == "c2.h2.vpsb"
    assert client_http() == EXIT_MULTI

    # 入口：固定哪个，上联口就只有哪个（白名单里两个都有，抓包只允许固定的那个）
    assert _select(s, "g-entry", "vpsa-reality")["ok"]
    with uplink_capture(allowed=REALITY) as cap:
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
        for _ in range(3):
            assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    assert _select(s, "g-entry", "vpsa")["ok"]
    with uplink_capture(allowed=SS) as cap:
        for _ in range(3):
            assert client_http() == EXIT_MULTI
    assert_no_leak(cap)

    # 改回自动：最低延迟，引擎自己挑
    assert _select(s, "g-entry")["ok"]
    g = _group(_view(s), "g-entry")
    assert (g["policy"], g["pinned"]) == ("latency", None)
    assert client_http() == EXIT_MULTI


def test_pin_survives_restarts_and_audit_enforces_it(groups):
    """固定的选择存在配置里：引擎重启、privd 重启以后还是它。绕过 privd 改引擎的选择器，审计改回来。"""
    s = groups
    assert _select(s, "g-exit", "vpsa")["ok"]
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)

    clash_select("c2.h2", "c2.h2.vpsb")
    assert wait_until(lambda: selector_now("c2.h2") == "c2.h2.vpsa", timeout=10), "审计应该把固定的节点改回来"

    pid = privd_status()["engine_pid"]
    ctl("engine", "restart")
    assert wait_until(lambda: (st := privd_status())["engine_pid"] not in (None, pid) and st["state"] == "protected",
                      timeout=60), privd_status()
    assert selector_now("c2.h2") == "c2.h2.vpsa" and client_http() == EXIT_SINGLE

    _restart_privd(unlock=True)
    wait_state("protected", timeout=60)
    s = login()
    g = _group(_view(s), "g-exit")
    assert (g["policy"], g["pinned"]["id"], g["in_use"]["id"]) == ("manual", "vpsa", "vpsa")
    assert client_http() == EXIT_SINGLE


def test_refused_selections_change_nothing(groups):
    s = groups
    before = ctl("model")["model"]
    pid = privd_status()["engine_pid"]
    r = _select(s, "nope", "vpsa")
    assert (r["ok"], r["error"]) == (False, "no_such_group"), r
    r = _select(s, "g-exit", "vpsa-reality")
    assert (r["ok"], r["error"], r["refs"]) == (False, "node_not_in_group", [{"kind": "group", "id": "g-exit"}]), r
    assert ctl("model")["model"] == before and privd_status()["engine_pid"] == pid
    # 只有一个节点的群组没有可挑的：不能"改回自动"
    _apply(BASE)
    wait_state("protected", timeout=60)
    r = _select(s, "g-exit")
    assert (r["ok"], r["error"]) == (False, "group_single_node"), r
    # 固定用的节点不能删
    _apply(_model())
    wait_state("protected", timeout=60)
    assert _select(s, "g-exit", "vpsa")["ok"]
    r = web({"cmd": "node_delete", "id": "vpsa"}, session=s)
    assert (r["error"], r["refs"]) == ("node_pinned", [{"kind": "group", "id": "g-exit"}]), r
    r = web({"cmd": "node_delete", "id": "vpsb"}, session=s)
    assert r["ok"], "没固定的节点可以删"


def test_pinned_node_down_fails_closed_and_says_so(groups):
    """固定的出口断了：断网保护中，原因写明是固定的节点所在的线路不通；不会悄悄换到另一个出口
    （VPS-A 能用，但用户固定了 VPS-B）；上联口只有入口的包。出口恢复后自己回到已保护。"""
    s = groups
    assert _select(s, "g-entry", "vpsa")["ok"]
    assert _select(s, "g-exit", "vpsb")["ok"]
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    with uplink_capture(allowed=SS) as cap:
        st = wait_state("fail_closed", timeout=45)
        assert st["reason"] == "pinned_line_down" and st["exit_ip"] is None, st
        assert client_http(timeout=3) is None
    assert_no_leak(cap)
    assert selector_now("c2.h2") == "c2.h2.vpsb", "不能悄悄换成别的节点"
    v = _view(s)
    assert v["status"]["state"] == "fail_closed" and v["status"]["reason"] == "pinned_line_down"
    g = _group(v, "g-exit")
    assert (g["pinned"]["id"], g["in_use"]["id"]) == ("vpsb", "vpsb")
    # 改名不重启引擎，也不会把状态改回已保护
    assert web({"cmd": "group_rename", "id": "g-exit", "name": "出口们"}, session=s)["ok"]
    assert privd_status()["state"] == "fail_closed"

    sim("start-vps", "b")
    wait_state("protected", timeout=45)
    assert client_http() == EXIT_MULTI
