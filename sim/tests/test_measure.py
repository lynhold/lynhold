"""节点的实测出口（DESIGN.md §11.6"出口所属国家的做法"、D49、D127，privd/src/daemon/measure.rs）。

模拟环境默认不测（sim.sh 的 MEASURE_EVERY_MS 是一天）：这里缩短间隔重启 privd（每秒测一个、最近 8 秒有客户端
流量才测、没测通的 5 秒后再试、结果每 2 秒最多写一次；按国家重新挑成员等 3 秒没有客户端流量、两次至少隔 1 秒），
模块结束时换回默认值重启。
基线配置里引擎会用到的线路只有 c2（VPS-A → VPS-B）：VPS-A 的节点 vpsa（出口就是 VPS-A，离线库里算 JP）、VPS-B 的
节点 vpsb（经 VPS-A 出去，出口 VPS-B，算 DE）。vpsa-reality、vpsa-hy2 只在没用到的线路上，不测。
实测结果按节点 id 记：要"没测过"的节点时，这里给节点换 id（fresh），测完换回基线配置。
"""

import copy
import json
import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, ctl, pid_alive, privd_status, sim,
    uplink_capture, wait_state, wait_until,
)
from test_linewatch import _tun_packets, _tun_tx, _wait_tun_quiet
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

TIMING = {"MEASURE_EVERY_MS": "1000", "MEASURE_TRAFFIC_MS": "8000", "MEASURE_RETRY_MS": "5000",
          "MEASURE_FLUSH_MS": "2000", "MEASURE_IDLE_MS": "3000", "MEASURE_REGROUP_MS": "1000"}
TRACE_CTL = RUN_DIR / "timehosts" / "www.cloudflare.com" / "trace"
MEASURED = RUN_DIR / "state" / "measured"
LOG = RUN_DIR / "privd.log"
# 路由器这一侧的 WireGuard 节点（和 test_lines.py 的同一个，只给模拟环境用的测试密钥；VPS-A 那一侧见 sim/conf/vps-a.json）
WG_NODE = {
    "id": "vpsa-wg", "name": "VPS-A（WireGuard）", "addresses": [EXIT_SINGLE], "port": 51820, "protocol": "wireguard",
    "private_key": "iLYZ9rZ8o+gAN7JCdWdqmGPrIeatYcOIWEzicxRlg10=",
    "peer_public_key": "9JkY8pzJ2wE/PBzRbo8PiW/havKcGnajjAn3sSIDhB4=",
    "pre_shared_key": "CXoBi0guauQRSfgtfRvKrJ98OQg2x7k9vskKOBzZLOc=",
    "local_address": ["10.7.0.2/32"],
}


def restart_privd(env: dict | None = None) -> None:
    pid = RUN_DIR / "privd.pid"
    if pid_alive(pid):
        subprocess.run(["kill", "-9", pid.read_text().strip()], check=False)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
    sim("start-privd", env=env)
    wait_state("protected", timeout=60)


@pytest.fixture(scope="module", autouse=True)
def measuring():
    restart_privd(TIMING)
    yield
    TRACE_CTL.unlink(missing_ok=True)
    apply(base())
    restart_privd()


def base() -> dict:
    return json.loads((SIM_DIR / "model.json").read_text())


def apply(model: dict) -> None:
    path = RUN_DIR / "measure-model.json"
    path.write_text(json.dumps(model))
    r = ctl("apply", str(path), check=False)
    assert r.get("ok"), r
    wait_state("protected", timeout=60)


def fresh(m: dict, tag: str) -> dict:
    """节点换成新的 id（`<原来的>-<tag>`）：实测结果按 id 记，新 id 是没测过的"""
    m = copy.deepcopy(m)
    ids = {n["id"]: f"{n['id']}-{tag}" for n in m["nodes"]}
    for n in m["nodes"]:
        n["id"] = ids[n["id"]]
    for g in m["groups"]:
        g["members"] = [ids[x] for x in g["members"]]
        if g.get("selected"):
            g["selected"] = ids[g["selected"]]
    return m


def no_echo(m: dict) -> dict:
    m = copy.deepcopy(m)
    m.pop("echo_url", None)
    m.pop("probe_url", None)
    return m


def nodes() -> dict:
    v = ctl("view")["view"]
    return {n["id"]: n for g in v["groups"] for n in g["nodes"]}


def exits(*ids: str) -> list:
    ns = nodes()
    return [(ns[i]["exit_ip"], ns[i]["exit_country"], ns[i]["exit_failed"]) for i in ids]


def measured_with_traffic(pred, timeout: float = 40):
    """一边有客户端流量（测量只在最近有流量时做）一边等"""
    return wait_until(lambda: client_http() is not None and pred(), timeout=timeout, interval=0.5)


def logged(kind: str) -> list[str]:
    log = RUN_DIR / "web.log"
    return [ln.split()[1] for ln in log.read_text().splitlines() if ln.startswith(kind + " ")] if log.exists() else []


def log_since(start: int) -> str:
    with LOG.open() as f:
        f.seek(start)
        return f.read()


def assert_log_clean(text: str) -> None:
    # 日志里只有数量（§11.1）：没有出口 IP、国家、节点名。EXIT_SINGLE 同时是入口的地址，只查出口 VPS-B 的
    for word in (EXIT_MULTI, "\"DE\"", " DE", "\"JP\"", " JP", "VPS-A", "VPS-B", "vpsb"):
        assert word not in text, f"日志里不该有 {word!r}"


def test_nodes_on_used_lines_are_measured_with_echo():
    """有回显地址：每个用到的节点经 probe 选择器测一次，出口和国家对得上；没用到的线路上的节点不测；上联口上
    只有本来就在白名单里的入口；结果写进加密的 measured（没有明文）；日志只有数量"""
    start = LOG.stat().st_size
    apply(fresh(base(), "e1"))
    a, b = "vpsa-e1", "vpsb-e1"
    with uplink_capture() as cap:
        assert measured_with_traffic(lambda: exits(a, b) == [(EXIT_SINGLE, "JP", False), (EXIT_MULTI, "DE", False)]), \
            exits(a, b)
    assert_no_leak(cap)
    ns = nodes()
    assert ns[a]["measured_at"] and ns[b]["measured_at"]
    for other in ("vpsa-reality-e1", "vpsa-hy2-e1"):
        assert (ns[other]["exit_ip"], ns[other]["measured_at"], ns[other]["exit_failed"]) == (None, None, False), \
            "没用到的线路上的节点不测"
    # 写进存储（每 2 秒最多一次）：加密的，里面没有出口 IP
    assert wait_until(lambda: MEASURED.exists() and "出口实测：测了" in log_since(start), timeout=10), log_since(start)[-1500:]
    raw = MEASURED.read_bytes()
    assert raw.startswith(b"PRIVMEA1") and EXIT_MULTI.encode() not in raw and b"vpsb" not in raw
    assert_log_clean(log_since(start))
    # 健康检查、出口照旧
    assert privd_status()["state"] == "protected" and client_http() == EXIT_MULTI


def test_no_echo_measures_through_trace_and_retries_failures():
    """没有回显地址（D47）：经 privparse 取 Cloudflare 的 trace。取不到时记成没测通（线路照旧是已保护），过一会儿
    再试，能取到了就补上"""
    TRACE_CTL.write_text("fail")
    start = LOG.stat().st_size
    apply(no_echo(fresh(base(), "t1")))
    a, b = "vpsa-t1", "vpsb-t1"
    assert measured_with_traffic(lambda: [e[2] for e in exits(a, b)] == [True, True]), exits(a, b)
    assert exits(a, b) == [(None, None, True), (None, None, True)]
    assert privd_status()["state"] == "protected", "测不通只是节点的记录，不影响线路"
    n = len(logged("trace"))
    TRACE_CTL.unlink()
    assert measured_with_traffic(lambda: exits(a, b) == [(EXIT_SINGLE, "JP", False), (EXIT_MULTI, "DE", False)]), \
        exits(a, b)
    new = logged("trace")[n:]
    assert EXIT_SINGLE in new and EXIT_MULTI in new, new
    text = log_since(start)
    assert "测了" in text and "没测通" in text
    assert_log_clean(text)


def test_l3_nodes_go_through_probe_l3():
    """三层的节点（WireGuard）在 probe-l3 里：经它取 trace（域名先经它选的节点解析）；后一跳的代理节点经
    WireGuard 出去，在 probe 里。上联口上只有 WireGuard 的入口"""
    m = no_echo(fresh(base(), "w1"))
    m["nodes"].append(WG_NODE | {"id": "vpsa-wg-w1"})
    m["groups"].append({"id": "g-entry-wg", "name": "入口（WireGuard）", "members": ["vpsa-wg-w1"], "policy": "failover"})
    m["chains"].append({"id": "c6", "name": "WireGuard 多跳", "hops": ["g-entry-wg", "g-exit"]})
    m["exit_mode"]["active"] = "c6"
    m["system_chain"] = "c6"
    apply(m)
    wg, b = "vpsa-wg-w1", "vpsb-w1"
    with uplink_capture(allowed={(EXIT_SINGLE, "udp", 51820)}) as cap:
        assert measured_with_traffic(lambda: exits(wg, b) == [(EXIT_SINGLE, "JP", False), (EXIT_MULTI, "DE", False)]), \
            exits(wg, b)
    assert_no_leak(cap)
    # vpsa 只在没用到的 c1、c2 上（c2 不再是当前线路）
    assert nodes()["vpsa-w1"]["measured_at"] is None


def test_idle_router_does_not_measure():
    """最近没有客户端流量（8 秒）就不测，有了流量再测（§11.4"空闲时不查"）。用两个没测通、5 秒后该再试的节点看：
    测了就有新的 trace 请求，结果有变化时日志里每 2 秒最多一行"出口实测：测了 N 个节点" """
    TRACE_CTL.write_text("fail")
    apply(no_echo(fresh(base(), "i1")))
    a, b = "vpsa-i1", "vpsb-i1"
    assert measured_with_traffic(lambda: [e[2] for e in exits(a, b)] == [True, True]), exits(a, b)
    # 不再有客户端流量：等 tun-out 安静 12 秒（过了 8 秒的窗口和最后一次写日志），再看 10 秒（期间早该再试了）。
    # 安静要等一阵：前面的连接内核还会重传一阵 FIN、RST（发现 24）；前面的测试用过 WireGuard 时，VPS-A 还有没送出的
    # 包，每 5 秒重新握手一次（最多 90 秒），路由器上那个端口已经关了，内核回"端口不可达"（这个包以前经 tun-out 发出，
    # 现在 guard 按源地址丢掉，发现 85）。
    # 窗口里 tun-out 发过包就换一个窗口
    noise = []
    for _ in range(3):
        _wait_tun_quiet(secs=12, timeout=150)
        n, lines, tx0 = len(logged("trace")), LOG.read_text().count("出口实测：测了"), _tun_tx()
        pkts = _tun_packets(10)
        if _tun_tx() == tx0:
            assert len(logged("trace")) == n, "没有客户端流量时不该经隧道取 trace"
            assert LOG.read_text().count("出口实测：测了") == lines, "没有客户端流量时不该测"
            break
        noise.append(f"{_tun_tx() - tx0} 个包 {pkts[:3]}")
    else:
        pytest.fail("tun-out 在 3 个窗口里都发过包，证明不了空闲时不测：" + "、".join(noise))
    assert measured_with_traffic(lambda: LOG.read_text().count("出口实测：测了") > lines, timeout=20), \
        "有了客户端流量应该接着测"


def test_results_survive_lock_and_restart():
    """锁定之前写进存储，解锁、privd 重启以后读回来（没再测，时间不变）；锁着时界面上没有"""
    apply(fresh(base(), "l1"))
    a, b = "vpsa-l1", "vpsb-l1"
    assert measured_with_traffic(lambda: all(e[0] for e in exits(a, b))), exits(a, b)
    before = {i: (nodes()[i]["exit_ip"], nodes()[i]["measured_at"]) for i in (a, b)}
    assert ctl("lock")["status"]["state"] == "locked"
    assert MEASURED.exists()
    sim("unlock")
    wait_state("protected", timeout=60)
    assert {i: (nodes()[i]["exit_ip"], nodes()[i]["measured_at"]) for i in (a, b)} == before
    restart_privd(TIMING)
    assert {i: (nodes()[i]["exit_ip"], nodes()[i]["measured_at"]) for i in (a, b)} == before


def engine_members(tag: str) -> list[str]:
    """引擎配置里一个群组（线路的一跳）的成员"""
    cfg = json.loads((RUN_DIR / "privd" / "engine.json").read_text())
    return next(o for o in cfg["outbounds"] if o["tag"] == tag)["outbounds"]


def test_groups_pick_members_by_exit_country():
    """按国家挑节点（§11.6"按国家挑节点"）：出口群组有 VPS-B 的节点（DE）和经 VPS-A 自己出去的 vpsa（JP），最低延迟。
    没测到时设国家限制不通过（group_no_country_match，配置不变）；测到以后只选 DE 时客户端从 VPS-B 出去、只选 JP 时
    从 VPS-A 出去，引擎配置里群组只有符合的成员（全部成员的出站照旧）。新加一个没测过的 DE 节点先暂时停用，测到以后
    等没有客户端流量时重新挑上（引擎重启，日志只有群组的个数）"""
    start = LOG.stat().st_size
    m = fresh(base(), "x1")
    a, b = "vpsa-x1", "vpsb-x1"
    gx = next(g for g in m["groups"] if g["id"] == "g-exit")
    gx.update(members=[b, a], policy="latency")
    gx.pop("selected", None)
    m["probe_url"] = f"http://{WEB}/"
    apply(m)
    s = login()
    before = ctl("model")["model"]
    r = web({"cmd": "group_countries", "id": "g-exit", "countries": ["DE"]}, session=s)
    assert (r["ok"], r.get("error")) == (False, "group_no_country_match"), r
    assert ctl("model")["model"] == before and privd_status()["state"] == "protected"

    assert measured_with_traffic(lambda: exits(a, b) == [(EXIT_SINGLE, "JP", False), (EXIT_MULTI, "DE", False)]), \
        exits(a, b)
    for want, exit_ip, node in (("DE", EXIT_MULTI, b), ("JP", EXIT_SINGLE, a)):
        r = web({"cmd": "group_countries", "id": "g-exit", "countries": [want.lower()]}, session=s)
        assert r["ok"], r
        wait_state("protected", timeout=60)
        g = next(g for g in ctl("view")["view"]["groups"] if g["id"] == "g-exit")
        assert g["exit_countries"] == [want]
        assert all(t.startswith(f"c2.h2.{node}") for t in engine_members("c2.h2")), engine_members("c2.h2")
        cfg = (RUN_DIR / "privd" / "engine.json").read_text()
        assert f"c2.h2.{a}" in cfg and f"c2.h2.{b}" in cfg, "不符合的成员出站照旧生成"
        assert wait_until(lambda: client_http() == exit_ip, timeout=20), client_http()

    # 新加一个没测过的 DE 节点：先暂时停用，测到以后等没有客户端流量时重新挑上
    m2 = ctl("model")["model"]
    b2 = copy.deepcopy(next(n for n in m2["nodes"] if n["id"] == b)) | {"id": "vpsb2-x1", "name": "VPS-B 2"}
    m2["nodes"].append(b2)
    gx = next(g for g in m2["groups"] if g["id"] == "g-exit")
    gx.update(members=[b, "vpsb2-x1", a], exit_countries=["DE"])
    apply(m2)
    assert all(t.startswith(f"c2.h2.{b}") for t in engine_members("c2.h2")), engine_members("c2.h2")
    assert measured_with_traffic(lambda: exits("vpsb2-x1")[0][1] == "DE"), exits("vpsb2-x1")
    assert wait_until(lambda: any(t.startswith("c2.h2.vpsb2-x1") for t in engine_members("c2.h2")), timeout=40), \
        engine_members("c2.h2")
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI
    text = log_since(start)
    assert "按出口国家重新挑了 1 个群组的节点" in text, text[-1500:]
    assert_log_clean(text)


def test_no_country_match_fails_closed_until_the_limit_is_removed():
    """一个都不符合时不放宽（D127 (4)）：实测结果丢了（这里锁着时删掉存储里的文件），解锁以后引擎按国家挑不到成员，
    断网保护、原因 group_no_country_match；去掉这个群组的出口国家限制（界面上断网保护的下一步）就恢复"""
    start = LOG.stat().st_size
    m = fresh(base(), "x2")
    a, b = "vpsa-x2", "vpsb-x2"
    gx = next(g for g in m["groups"] if g["id"] == "g-exit")
    gx.update(members=[b, a], policy="latency")
    gx.pop("selected", None)
    m["probe_url"] = f"http://{WEB}/"
    apply(m)
    assert measured_with_traffic(lambda: exits(b)[0][1] == "DE"), exits(b)
    s = login()
    assert web({"cmd": "group_countries", "id": "g-exit", "countries": ["DE"]}, session=s)["ok"]
    wait_state("protected", timeout=60)

    assert ctl("lock")["status"]["state"] == "locked"
    MEASURED.unlink()
    # sim.sh 的 unlock 要等到已保护：这里应该是断网保护，直接解锁
    assert ctl("unlock", input=f"{SIM_PASSWORD}\n").get("ok")
    wait_state("fail_closed", timeout=60)
    assert privd_status()["reason"] == "group_no_country_match", privd_status()
    assert client_http() is None
    g = next(g for g in ctl("view")["view"]["groups"] if g["id"] == "g-exit")
    assert g["exit_countries"] == ["DE"] and not any(n["exit_country"] for n in g["nodes"])

    s = login()
    r = web({"cmd": "group_countries", "id": "g-exit", "countries": []}, session=s)
    assert r["ok"], r
    wait_state("protected", timeout=60)
    assert client_http() in (EXIT_SINGLE, EXIT_MULTI)
    assert_log_clean(log_since(start))


@pytest.mark.sub_update
def test_subscription_update_without_country_match_keeps_the_old_nodes():
    """订阅更新把节点全换成了没测过的，群组又设了出口国家：配置事务不通过，原有节点保留（kept，码
    group_no_country_match），线路照常。新节点要等去掉限制、用上以后才测得到（使用说明里写了）"""
    from test_sub_update import check, import_sub, live, reality

    live(reality("R1"), reality("R2", fp="firefox"))
    try:
        sid = import_sub()
        gid = next(g["id"] for g in ctl("view")["view"]["groups"] if (g["subscription"] or {}).get("id") == sid)
        group = lambda: next(g for g in ctl("model")["model"]["groups"] if g["id"] == gid)  # noqa: E731
        ids = group()["members"]
        assert measured_with_traffic(lambda: all(e[1] == "JP" for e in exits(*ids))), exits(*ids)
        s = login()
        assert web({"cmd": "group_countries", "id": gid, "countries": ["JP"]}, session=s)["ok"]
        wait_state("protected", timeout=60)

        live(reality("R3", fp="safari"))
        r = check(sid)
        assert (r["outcome"], r["codes"]) == ("kept", ["group_no_country_match"]), r
        assert group()["members"] == ids and group()["exit_countries"] == ["JP"]
        wait_state("protected", timeout=60)
        assert client_http() == EXIT_SINGLE
    finally:
        live()
