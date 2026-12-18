"""引擎正在启动或重启时切换线路、换固定的节点（docs/sim-findings.md 发现 29，DESIGN.md §8.3）。

以前切换线路不看引擎在不在、核对完了没有，直接经 Clash API 切选择器：引擎正在重启时切换被拒绝、回滚，
进入断网保护；切换"成功"时，监管线程按重启那一刻的旧模型核对，把选择器又改回旧线路，于是状态说新线路、
流量走旧线路，入口不同时白名单里只有新入口，断网保护一直解除不了。

这里按引擎所处的阶段（不靠固定的延迟）触发：
- restart_pending：要求重启引擎，马上切换（旧引擎还没退出，或者新引擎正在起来）；
- old_engine_frozen：先冻住旧引擎再要求重启，切换（有待做的重启、旧引擎还在的那 3 秒）；
- crash_backoff：kill -9 引擎，privd 发现以后、退避重启之前切换（这期间没有引擎）；
- verify_in_flight：重启引擎，新引擎一起来就 SIGSTOP 它（监管线程的核对停在半路），切换，1 秒后 SIGCONT。

每一种都切到 c1（和 c2 共用入口，出口 IP 分得出走的是哪条）和 c3（入口不同，白名单分得出）。要求在有限的
时间里：切换成功，回复里和之后的状态都是已保护、是新线路；数据模型、engine.json、引擎实际选中的（每个
选择器经 Clash API 查）都是新线路；网站看到新线路的出口；上联口上只有两条线路的入口。
"""

import json
import os
import signal
import socket
import subprocess
import threading
import time

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, assert_no_leak, client_http, ctl, privd_status, selector_now, sim,
    uplink_capture, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
REALITY = {(A, "tcp", 443)}
TAG = {"c1": "c1.h1", "c2": "c2.h2", "c3": "c3.h2"}
EXIT = {"c1": EXIT_SINGLE, "c2": EXIT_MULTI, "c3": EXIT_MULTI}
# privd 等一次引擎启动核对完的上限（ENGINE_VERIFY_TIMEOUT），加上余量
BOUND = 45
PIDFILE = RUN_DIR / "router-singbox.pid"


def privd_req(req: dict, timeout: float = 120) -> dict:
    """直接连 privd 的 socket（root），发一行请求、读一行回复：比经 sim.sh 少几十毫秒"""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(str(RUN_DIR / "privd.sock"))
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf)


class Request(threading.Thread):
    """在后台发一个请求（切换要等引擎，会阻塞），记下回复和用时"""

    def __init__(self, req: dict):
        super().__init__(daemon=True)
        self.req, self.resp, self.secs = req, None, None
        self.start()

    def run(self):
        t0 = time.monotonic()
        self.resp = privd_req(self.req, timeout=BOUND * 2 + 30)
        self.secs = time.monotonic() - t0

    def result(self) -> dict:
        self.join(timeout=BOUND * 2 + 40)
        assert self.resp is not None, f"{self.req} 没有回复"
        return self.resp


def engine_json_default(sel: str) -> str | None:
    cfg = json.loads((RUN_DIR / "privd" / "engine.json").read_text())
    return next((o.get("default") for o in cfg["outbounds"] if o.get("tag") == sel), None)


def assert_on_line(line: str) -> None:
    """privd 的状态、数据模型、engine.json、引擎实际选中的全是这条线路，网站看到它的出口"""
    st = privd_status()
    assert (st["state"], st["line"]) == ("protected", line), st
    assert ctl("model")["model"]["exit_mode"]["active"] == line
    for sel in ("seg1", "system"):
        assert selector_now(sel) == TAG[line], (sel, selector_now(sel), st)
        assert engine_json_default(sel) == TAG[line], (sel, engine_json_default(sel))
    assert wait_until(lambda: client_http() == EXIT[line], timeout=10), (client_http(), privd_status())


def engine_pid() -> int | None:
    try:
        return int(PIDFILE.read_text().strip())
    except (FileNotFoundError, ValueError):
        return None


def restart_pending(req: dict) -> Request:
    privd_req({"cmd": "engine", "action": "restart"})
    return Request(req)


def old_engine_frozen(req: dict) -> Request:
    """有待做的重启、旧引擎还没退出：先冻住（SIGSTOP）旧引擎再要求重启。privd 给它 SIGTERM，等 3 秒才 SIGKILL，
    这 3 秒里旧引擎的进程还在、核对是通过的，只是有一个待做的重启（restart_pending 碰上的是这几十毫秒）"""
    os.kill(privd_status()["engine_pid"], signal.SIGSTOP)
    privd_req({"cmd": "engine", "action": "restart"})
    return Request(req)


def crash_backoff(req: dict) -> Request:
    pid = privd_status()["engine_pid"]
    os.kill(pid, signal.SIGKILL)
    # privd 发现引擎退出（监管线程每 200 毫秒看一次），在退避（2 秒起）之后才重启：这期间没有引擎
    st = wait_until(lambda: (s := privd_status())["engine_pid"] is None and s, timeout=5, interval=0.05)
    assert st and st["state"] == "fail_closed" and st["reason"].startswith("engine_exited"), st
    return Request(req)


def verify_in_flight(req: dict) -> Request:
    for _ in range(3):
        old = privd_status()["engine_pid"]
        privd_req({"cmd": "engine", "action": "restart"})
        new = wait_until(lambda: (p := engine_pid()) not in (None, old) and p, timeout=15, interval=0.005)
        assert new, "引擎应该重启"
        os.kill(new, signal.SIGSTOP)
        if privd_status()["state"] == "starting":  # 核对停在半路（新引擎没有回应）
            break
        os.kill(new, signal.SIGCONT)  # 停得太晚，核对已经做完：再来一次
        assert wait_until(lambda: privd_status()["state"] == "protected", timeout=30)
    else:
        pytest.fail("没能在核对做完之前停住新引擎")
    try:
        r = Request(req)
        time.sleep(1)
        assert r.is_alive(), f"切换应该等引擎核对完：{r.resp}"
    finally:
        os.kill(new, signal.SIGCONT)
    return r


ANCHORS = {"restart_pending": restart_pending, "old_engine_frozen": old_engine_frozen, "crash_backoff": crash_backoff,
           "verify_in_flight": verify_in_flight}


@pytest.mark.parametrize("target", ["c1", "c3"])
@pytest.mark.parametrize("anchor", list(ANCHORS))
def test_switch_while_engine_restarts(anchor, target):
    with uplink_capture(allowed=SS | REALITY) as cap:
        r = ANCHORS[anchor]({"cmd": "switch_line", "chain": target})
        resp = r.result()
        assert resp.get("ok"), resp
        assert r.secs < BOUND, r.secs
        assert (resp["status"]["state"], resp["status"]["line"]) == ("protected", target), resp["status"]
        assert_on_line(target)
        # 过几轮审计（模拟环境 1 秒一轮）、线路检查以后照样是新线路：没有谁按旧模型把选择器改回去
        time.sleep(3)
        assert_on_line(target)
    assert_no_leak(cap)


def test_switch_on_a_settled_engine_keeps_it():
    """对照：引擎核对完、没有待做的重启时照旧只经 Clash API 切选择器（§8.3）：引擎的进程号不变，privd 的日志里
    没有"用新线路重启引擎"，网站看到新线路的出口。不然上面那些测试在每次切换都重启引擎的 privd 上照样通过"""
    pid = privd_status()["engine_pid"]
    log = RUN_DIR / "privd.log"
    off = log.stat().st_size
    for line in ("c1", "c2", "c3", "c2"):
        resp = privd_req({"cmd": "switch_line", "chain": line})
        assert resp.get("ok") and resp["status"]["state"] == "protected", resp
        assert privd_status()["engine_pid"] == pid, "切换线路不应该重启引擎"
        assert_on_line(line)
    new = log.read_bytes()[off:].decode(errors="replace")
    assert "用新线路" not in new and "切不回去" not in new, new


def test_switch_away_from_a_dead_line_while_the_engine_restarts():
    """当前线路 c2 的出口停了，引擎正在重启（这一次的核对注定失败），用户切到通的 c1：切换成功、已保护"""
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    r = restart_pending({"cmd": "switch_line", "chain": "c1"})
    resp = r.result()
    assert resp.get("ok") and resp["status"]["state"] == "protected", resp
    assert r.secs < BOUND, r.secs
    assert_on_line("c1")


def test_switch_after_the_engine_started_on_a_dead_line():
    """引擎启动时线路就不通（断网保护中，line_down），之后切到通的线路：已保护。以前切换成功了，状态却一直是
    断网保护中（原因为空），流量其实照常走新线路：切换没有把这一次启动记成核对过，线路检查也不再查"""
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    privd_req({"cmd": "engine", "action": "restart"})
    st = wait_until(lambda: (s := privd_status())["reason"] == "line_down" and s, timeout=60)
    assert st and st["state"] == "fail_closed", privd_status()
    resp = privd_req({"cmd": "switch_line", "chain": "c1"})
    assert resp.get("ok") and resp["status"]["state"] == "protected", resp
    assert_on_line("c1")


def test_switch_after_the_engine_check_failed_before_the_line_check():
    """这一次启动的核对在线路检查之前就失败了：新引擎一起来就被停住（SIGSTOP），Clash API 10 秒没有回应
    （clash_api_unreachable），引擎进程还在。这时切到 c1：不经 Clash API 切（切不动），用新线路重启引擎：
    成功、已保护。只把"核对完"算成通过了或者线路查不通（验收时补上）；把所有核对失败都算成核对完的话，
    这里经 Clash API 切不动，回滚到 c2"""
    for _ in range(3):
        old = privd_status()["engine_pid"]
        privd_req({"cmd": "engine", "action": "restart"})
        new = wait_until(lambda: (p := engine_pid()) not in (None, old) and p, timeout=15, interval=0.005)
        assert new, "引擎应该重启"
        os.kill(new, signal.SIGSTOP)
        st = wait_until(lambda: (s := privd_status())["state"] != "starting" and s, timeout=30)
        if st and st["reason"].startswith("clash_api_unreachable"):
            break
        os.kill(new, signal.SIGCONT)  # 停得太晚，Clash API 已经回应了：再来一次
        assert wait_until(lambda: privd_status()["state"] == "protected", timeout=60)
    else:
        pytest.fail("没能在 Clash API 回应之前停住新引擎")
    try:
        assert st["state"] == "fail_closed" and privd_status()["engine_pid"] == new, privd_status()
        r = Request({"cmd": "switch_line", "chain": "c1"})
        resp = r.result()
    finally:
        try:
            os.kill(new, signal.SIGCONT)
        except ProcessLookupError:
            pass
    assert resp.get("ok"), resp
    assert r.secs < BOUND, r.secs
    assert (resp["status"]["state"], resp["status"]["line"]) == ("protected", "c1"), resp["status"]
    assert_on_line("c1")


def test_switch_to_a_dead_line_while_the_engine_restarts_rolls_back():
    """真的失败（新线路 c2 的出口停了）：回滚到原来的 c1，状态、模型、选择器、出口都是 c1，已保护"""
    sim("switch-line", "c1")
    assert_on_line("c1")
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    r = restart_pending({"cmd": "switch_line", "chain": "c2"})
    resp = r.result()
    assert not resp.get("ok") and resp.get("rolled_back"), resp
    assert resp["error"] == "health_check_failed", resp
    assert r.secs < 2 * BOUND, r.secs
    assert (resp["status"]["state"], resp["status"]["line"]) == ("protected", "c1"), resp["status"]
    assert_on_line("c1")


def test_switch_while_the_engine_is_stopped_is_refused():
    """引擎被管理员停着（privd ctl engine stop）：切换被拒绝（engine_stopped），什么都不变，引擎照样停着"""
    sim("stop-singbox")
    resp = privd_req({"cmd": "switch_line", "chain": "c1"})
    assert (resp.get("ok"), resp.get("error"), resp.get("rolled_back", False)) == (False, "engine_stopped", False), resp
    st = privd_status()
    assert (st["state"], st["reason"], st["line"], st["engine_pid"]) == ("fail_closed", "engine_stopped", "c2", None), st
    assert ctl("model")["model"]["exit_mode"]["active"] == "c2"
    assert engine_json_default("seg1") == "c2.h2"


def test_pin_another_node_while_the_engine_restarts():
    """固定的节点换成另一个（只切选择器的配置事务，§11.3）也一样：有待做的重启时换，不再经 Clash API 切
    正在退出的引擎，改成跟着这次重启用新的选择启动"""
    from test_groups import BASE, _apply, _model

    _apply(_model())
    try:
        assert ctl("group-select", "g-exit", "vpsb")["ok"]
        assert wait_until(lambda: privd_status()["state"] == "protected", timeout=60)
        r = old_engine_frozen({"cmd": "group_select", "id": "g-exit", "node": "vpsa"})
        resp = r.result()
        assert resp.get("ok") and resp["status"]["state"] == "protected", resp
        assert selector_now("c2.h2") == "c2.h2.vpsa"
        assert engine_json_default("c2.h2") == "c2.h2.vpsa"
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=10), privd_status()
        time.sleep(3)
        assert selector_now("c2.h2") == "c2.h2.vpsa" and privd_status()["state"] == "protected"
    finally:
        _apply(BASE)
