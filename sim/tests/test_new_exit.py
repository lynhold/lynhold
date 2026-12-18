"""换个出口 IP（I8，DESIGN.md D130，§12.2 总览）。

- 出口群组（当前线路最后一跳的群组）有两个节点：换到另一个，网站看到新的出口，群组固定在新节点上；再换一次回到原来的；
- 换的时候正在进行的连接中断（固定节点的选择器换选择时中断旧连接）；
- 下一个节点连不上：事务回滚，接着试再下一个；
- 节点的出口 IP 和现在一样（同一台服务器的两个节点）：不算换成了，群组回到原来的样子，回 no_other_exit_ip；
- 出口群组只有一个节点：no_other_exit，什么都不动。
- 紧急断网开着时也能换：紧急断网只挡客户端，线路照常查得通；换了以后客户端照样断着。
"""

import copy
import json
import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, WEB, client_http, ctl, privd_status, wait_state, wait_until,
)
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

BASE = json.loads((SIM_DIR / "model.json").read_text())


def _model(exit_members: list[str], policy: str = "latency", selected: str | None = None) -> dict:
    """只留线路 c2（入口 VPS-A，出口群组 g-exit）。exit_members 里可以有：vpsb（网站看到 VPS-B）、
    vpsa（再经 VPS-A 自己出去，网站看到 VPS-A）、vpsb-twin（VPS-B 的另一个节点：同一台服务器，出口 IP 一样）、
    vpsb-dead（VPS-B 上没有服务的端口：连不上）"""
    m = copy.deepcopy(BASE)
    vpsb = next(n for n in m["nodes"] if n["id"] == "vpsb")
    m["nodes"].append({**vpsb, "id": "vpsb-twin", "name": "VPS-B twin"})
    m["nodes"].append({**vpsb, "id": "vpsb-dead", "name": "VPS-B dead", "port": 8399})
    groups = {g["id"]: g for g in m["groups"]}
    groups["g-exit"].update(members=exit_members, policy=policy)
    if selected:
        groups["g-exit"]["selected"] = selected
    m["groups"] = [groups["g-entry"], groups["g-exit"]]
    m["chains"] = [c for c in m["chains"] if c["id"] == "c2"]
    m["exit_mode"] = {"mode": "global", "active": "c2"}
    # 测延迟的地址用模拟环境里的网站（和 test_groups.py 一样），最低延迟群组测得出谁通
    m["probe_url"] = f"http://{WEB}/"
    used = {n for g in m["groups"] for n in g["members"]}
    m["nodes"] = [n for n in m["nodes"] if n["id"] in used]
    return m


def _apply(m: dict) -> None:
    path = RUN_DIR / "newexit-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path), check=False)
    assert r.get("ok"), r
    wait_state("protected", timeout=60)


@pytest.fixture
def session():
    yield login()
    _apply(BASE)


def _group(s: str) -> dict:
    v = web({"cmd": "view"}, session=s)["view"]
    return next(g for g in v["groups"] if g["id"] == "g-exit")


def _new_exit(s: str) -> dict:
    return web({"cmd": "new_exit"}, session=s)


def test_changes_to_the_other_node_and_back(session):
    """最低延迟的出口群组有两个节点：换到另一个，出口 IP 换了，群组固定在新节点上；再换回到原来的"""
    s = session
    _apply(_model(["vpsb", "vpsa"]))
    before = privd_status()["exit_ip"]
    assert before in (EXIT_MULTI, EXIT_SINGLE)
    other, other_node = (EXIT_SINGLE, "vpsa") if before == EXIT_MULTI else (EXIT_MULTI, "vpsb")
    r = _new_exit(s)
    assert r["ok"], r
    assert privd_status()["exit_ip"] == other
    assert client_http() == other
    g = _group(s)
    assert (g["policy"], g["pinned"]["id"]) == ("manual", other_node)
    # 再换一次：回到原来的节点（固定节点的群组只切选择器）
    pid = privd_status()["engine_pid"]
    r = _new_exit(s)
    assert r["ok"], r
    assert privd_status()["exit_ip"] == before
    assert client_http() == before
    assert privd_status()["engine_pid"] == pid, "固定节点之间换不重启引擎"
    assert _group(s)["pinned"]["id"] != other_node


def test_open_connections_are_cut(session):
    """换出口时正在进行的连接中断（D130）：长下载不会接着从原来的出口出去"""
    s = session
    _apply(_model(["vpsb", "vpsa"], policy="manual", selected="vpsb"))
    slow = subprocess.Popen(
        ["ip", "netns", "exec", "ms-client", "curl", "-sS", "-N", "-m", "50", f"http://{WEB}/slow"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(3)
        assert slow.poll() is None
        assert _new_exit(s)["ok"]
        slow.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pytest.fail("换出口时旧连接没有被中断")
    finally:
        if slow.poll() is None:
            slow.kill()
    assert client_http() == EXIT_SINGLE


def test_a_node_that_does_not_connect_is_skipped(session):
    """下一个节点连不上：这一次事务回滚（出口不变），接着试再下一个"""
    s = session
    _apply(_model(["vpsb", "vpsb-dead", "vpsa"], policy="manual", selected="vpsb"))
    r = _new_exit(s)
    assert r["ok"], r
    assert privd_status()["exit_ip"] == EXIT_SINGLE
    assert _group(s)["pinned"]["id"] == "vpsa"


def test_same_exit_ip_is_refused_and_the_group_restored(session):
    """另一个节点的出口 IP 和现在一样：不算换成了；群组回到原来的样子（最低延迟、没有固定的节点）"""
    s = session
    _apply(_model(["vpsb", "vpsb-twin"]))
    r = _new_exit(s)
    assert not r["ok"] and r["error"] == "no_other_exit_ip", r
    g = _group(s)
    assert (g["policy"], g["pinned"]) == ("latency", None)
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI


def test_single_node_exit_group_has_no_other_exit(session):
    """出口群组只有一个节点：no_other_exit，配置不动"""
    s = session
    _apply(BASE)
    model = ctl("model")
    r = _new_exit(s)
    assert not r["ok"] and r["error"] == "no_other_exit", r
    assert ctl("model") == model
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=10)


def test_works_during_lockdown_and_clients_stay_cut_off(session):
    """紧急断网开着时也能换（D130）：紧急断网只挡客户端，线路照常查得通；换了以后客户端照样断着、紧急断网还开着，
    关了以后从新的出口出去"""
    s = session
    _apply(_model(["vpsb", "vpsa"]))
    before = privd_status()["exit_ip"]
    ctl("lockdown", "on")
    try:
        assert client_http(timeout=3) is None
        r = _new_exit(s)
        assert r["ok"], r
        st = privd_status()
        assert st["locked"] is True and st["exit_ip"] not in (None, before), st
        assert client_http(timeout=3) is None, "换了出口以后客户端应该照样断着"
    finally:
        ctl("lockdown", "off")
    wait_state("protected", timeout=60)
    assert client_http() == st["exit_ip"]
