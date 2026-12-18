"""引擎启动的核对在线路检查之前失败以后，privd 自己重启引擎（docs/sim-findings.md 发现 30，DESIGN.md §8.2）。

以前：新起来的引擎 10 秒里 Clash API 没有回应（clash_api_unreachable），监管线程把状态设成断网保护中，就去等引擎
退出。引擎进程照样在，线路检查和审计都不碰没有核对过的引擎，没有任何东西会再查它、重启它，要等用户切换线路或者
改配置；界面却写着"设备将自动重试"。开机时引擎慢一点打开 Clash API，路由器就一直断网。

现在：在线路检查之前失败的（Clash API 没有回应、回的不对、选择器改不过来），监管线程等一段退避（和崩溃以后的
退避是同一个：2 秒起，连着失败一次翻倍，最多 30 秒）。到点时 Clash API 回应了（引擎只是起来得慢），就地核对这个引擎，
通过了就留着它；还没有回应，才停下它、重启。这期间状态一直是断网保护中、原因不变；有配置事务在进行时让着它
（事务自己会要求重启）。

怎么让引擎没有回应：新引擎一起来（pid 文件一出现）就 SIGSTOP 它，Clash API 永远不回应（test_switch_restart.py
的做法）。触发都按引擎所处的阶段，不靠固定的延迟；时间是从 privd 的日志行出现的时刻量的。
"""

import contextlib
import os
import re
import signal
import subprocess
import threading
import time

import pytest

from conftest import RUN_DIR, assert_no_leak, client_http, ctl, privd_status, uplink_capture, wait_until
from test_switch_restart import BOUND, SS, Request, assert_on_line, engine_pid, privd_req

pytestmark = pytest.mark.usefixtures("healthy")

# 模拟环境的退避（sim.sh 的 ENGINE_BACKOFF_MS）、privd 等 Clash API 的时间（CLASH_API_WAIT）、停下引擎时
# SIGTERM 以后最多等多久才 SIGKILL（停住的引擎收不到 SIGTERM，总要等满）
BACKOFF = 2.0
CLASH_API_WAIT = 10.0
STOP_GRACE = 3.0
# 核对失败以后多久内要回到已保护：退避、停下引擎、新引擎完整的一次核对（最多 CLASH_API_WAIT），再加 5 秒余量
RECOVER_BOUND = BACKOFF + STOP_GRACE + CLASH_API_WAIT + 5
# 退避到点时 privd 问一次 Clash API 最多等多久（DEADLINE_PROBE）
DEADLINE_PROBE = 2.0
# "核对没有通过、N 秒以后……"（5448e10 写的是"N 秒以后重启引擎"，两种都认）
RETRY_LINE = re.compile(r"引擎的核对没有通过（(clash_api_unreachable[^）]*)）：([0-9.]+) 秒以后")
IN_PLACE_LINE = re.compile(r"退避到点，引擎启动 (\d+) 毫秒以后 Clash API 回应了：就地核对这个引擎")
NO_ANSWER_LINE = re.compile(r"退避到点（引擎启动 \d+ 秒），Clash API 还没有回应：重启引擎")


class LogTail(threading.Thread):
    """在后台读 privd 的日志，给每一行记下出现的时刻（只用来量时间，不拿来触发）"""

    def __init__(self):
        super().__init__(daemon=True)
        self.path = RUN_DIR / "privd.log"
        self.off = self.path.stat().st_size
        self.lines: list[tuple[float, str]] = []
        self.done = threading.Event()

    def run(self):
        buf = b""
        while not self.done.is_set():
            with open(self.path, "rb") as f:
                f.seek(self.off)
                chunk = f.read()
            if chunk:
                now = time.monotonic()
                self.off += len(chunk)
                buf += chunk
                *full, buf = buf.split(b"\n")
                self.lines += [(now, ln.decode(errors="replace")) for ln in full]
            time.sleep(0.005)

    def retries(self) -> list[tuple[float, str, float]]:
        """每次"核对没有通过、N 秒以后重启"：（时刻，原因，退避）"""
        return [(t, m[1], float(m[2])) for t, ln in list(self.lines) if (m := RETRY_LINE.search(ln))]

    def matches(self, pat: re.Pattern) -> list[tuple[float, re.Match]]:
        return [(t, m) for t, ln in list(self.lines) if (m := pat.search(ln))]

    def text(self) -> str:
        return "\n".join(ln for _, ln in list(self.lines))


class Freezer(threading.Thread):
    """每个新起来的引擎（pid 文件里换了进程号）马上 SIGSTOP（`active` 为假时只记不停）。记下每个引擎出现的时刻。
    `thaw_after`：停住的引擎在出现以后这么多秒放开（SIGCONT），当作每次都起来得很慢的引擎"""

    def __init__(self, thaw_after: float | None = None):
        super().__init__(daemon=True)
        self.active = True
        self.thaw_after = thaw_after
        self.spawns: list[tuple[float, int, bool]] = []
        self.thawed: list[tuple[float, int]] = []
        self.done = threading.Event()
        self.last = engine_pid()

    def run(self):
        while not self.done.is_set():
            p = engine_pid()
            if p and p != self.last:
                t = time.monotonic()
                frozen = self.active
                if frozen:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(p, signal.SIGSTOP)
                self.spawns.append((t, p, frozen))
                self.last = p
            if self.thaw_after is not None:
                done = {q for _, q in self.thawed}
                for t, q, f in list(self.spawns):
                    if f and q not in done and time.monotonic() >= t + self.thaw_after:
                        with contextlib.suppress(ProcessLookupError):
                            os.kill(q, signal.SIGCONT)
                        self.thawed.append((time.monotonic(), q))
            time.sleep(0.002)

    def frozen(self) -> list[int]:
        return [p for _, p, f in self.spawns if f]


@contextlib.contextmanager
def watching(freezer: bool, thaw_after: float | None = None):
    """在后台读日志（和停住新引擎）；结束时停住的引擎都放开，privd 没有回到已保护就要求重启一次引擎，
    不让这里失败的测试连累后面的测试（修正以前的 privd 会一直停在断网保护中）"""
    log = LogTail()
    fz = Freezer(thaw_after) if freezer else None
    log.start()
    if fz:
        fz.start()
    try:
        yield log, fz
    finally:
        for th in (log, fz):
            if th:
                th.done.set()
                th.join(timeout=2)
        for p in fz.frozen() if fz else []:
            with contextlib.suppress(ProcessLookupError):
                os.kill(p, signal.SIGCONT)
        if privd_status()["state"] != "protected":
            privd_req({"cmd": "engine", "action": "restart"})


def freeze_next_start() -> tuple[int, dict]:
    """要求重启引擎，新引擎一起来就停住，等这一次的核对在 Clash API 那一步失败。返回（停住的引擎，状态）"""
    for _ in range(3):
        old = privd_status()["engine_pid"]
        privd_req({"cmd": "engine", "action": "restart"})
        new = wait_until(lambda: (p := engine_pid()) not in (None, old) and p, timeout=15, interval=0.002)
        assert new, "引擎应该重启"
        os.kill(new, signal.SIGSTOP)
        st = wait_until(lambda: (s := privd_status())["state"] != "starting" and s, timeout=CLASH_API_WAIT + 10,
                        interval=0.05)
        if st and st["reason"].startswith("clash_api_unreachable"):
            assert st["state"] == "fail_closed" and st["engine_pid"] == new, st
            return new, st
        os.kill(new, signal.SIGCONT)  # 停得太晚，Clash API 已经回应了：再来一次
        assert wait_until(lambda: privd_status()["state"] == "protected", timeout=60)
    pytest.fail("没能在 Clash API 回应之前停住新引擎")


def model_on(line: str) -> dict:
    """现在的配置，当前线路换成 `line`：在停住引擎之前先读好，事务的请求在核对失败以后马上就能发出去"""
    m = ctl("model")["model"]
    m["exit_mode"]["active"] = line
    return m


@pytest.mark.parametrize("then", ["resume", "kill"])
def test_slow_engine_recovers_on_its_own(then):
    """新引擎一次没回应（停住 10 秒以上），之后放开（SIGCONT）或者死掉（SIGKILL）：核对失败以后 RECOVER_BOUND（20 秒）
    内回到已保护，还是原来的线路，上联口上只有入口。

    放开的那种：退避到点时它的 Clash API 回应了，privd 就地核对、留下它：同一个引擎（进程号不变），没有重启
    （`engine_restarts` 不变）。死掉的那种走崩溃以后的退避（修正以前也是这样）：换了引擎，`engine_restarts` 加 1，
    这里确认核对失败以后等着的那段时间里引擎崩溃了照样处理"""
    restarts = privd_status()["engine_restarts"]
    with uplink_capture(allowed=SS) as cap, watching(freezer=False) as (log, _):
        new, st = freeze_next_start()
        t_fail = time.monotonic()
        os.kill(new, signal.SIGCONT if then == "resume" else signal.SIGKILL)
        st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s, timeout=RECOVER_BOUND,
                        interval=0.1)
        assert st, f"核对失败以后 {RECOVER_BOUND} 秒内应该回到已保护：{privd_status()}\n{log.text()}"
        took = time.monotonic() - t_fail
        if then == "resume":
            assert (st["engine_pid"], st["engine_restarts"]) == (new, restarts), \
                f"放开以后回应了的引擎应该就地核对、留下：{st}\n{log.text()}"
            assert len(log.matches(IN_PLACE_LINE)) == 1, log.text()
        else:
            assert st["engine_pid"] not in (None, new), st
            assert st["engine_restarts"] == restarts + 1, (restarts, st)
        assert_on_line("c2")
    assert_no_leak(cap)
    print(f"{then}：核对失败以后 {took:.1f} 秒回到已保护")


@pytest.mark.parametrize("slow,kills", [(11, 0), (13, 1)])
def test_engine_slow_on_every_start_recovers_in_place(slow, kills):
    """每次启动都慢的引擎：每个新引擎一起来就停住，出现以后 `slow` 秒才放开（10 秒的核对已经失败，退避还没到点），
    放开以后几百毫秒就回应。privd 退避到点时看到 Clash API 回应了，就地核对、留下这个引擎，没有停下它。

    - slow=11：第一个引擎就留下（能等 10 秒加 2 秒的退避）：一直是这一个引擎，`engine_restarts` 不变。
    - slow=13：第一个引擎到点（12 秒）时还没回应，被重启；第二个能等 10 秒加 4 秒，留下：`engine_restarts` 加 1。

    修正以前（88ab537）引擎回应了也没有人再核对它，一直断网保护中；只会重启的那一版（5448e10）每个引擎都在回应之前
    被停下，也一直断网保护中"""
    restarts = privd_status()["engine_restarts"]
    # 被重启的引擎：一次核对、这一次的退避、停下它（放开以后收得到 SIGTERM，最多 STOP_GRACE），再多 1 秒起新引擎；
    # 留下的那个：核对、退避、问一次 Clash API，再多 5 秒做核对
    bound = sum(CLASH_API_WAIT + BACKOFF * 2**k + STOP_GRACE + 1 for k in range(kills)) \
        + CLASH_API_WAIT + BACKOFF * 2**kills + DEADLINE_PROBE + 5
    with uplink_capture(allowed=SS) as cap, watching(freezer=True, thaw_after=slow) as (log, fz):
        privd_req({"cmd": "engine", "action": "restart"})
        # 先等第一个新引擎起来（停住）：要求重启以后状态要过一会儿才离开已保护
        assert wait_until(lambda: fz.spawns, timeout=15, interval=0.01), "引擎应该重启"
        st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s, timeout=bound, interval=0.1)
        assert st, f"每次都要 {slow} 秒才回应的引擎应该在 {bound:.0f} 秒内被留下、回到已保护：引擎 {fz.spawns}，" \
                   f"放开 {fz.thawed}\n{privd_status()}\n{log.text()}"
        spawns = list(fz.spawns)
        assert len(spawns) == kills + 1 and all(f for _, _, f in spawns), spawns
        assert (st["engine_pid"], st["engine_restarts"]) == (spawns[-1][1], restarts + kills), (st, spawns)
        # 留下的是最后那个引擎：它在出现以后 slow 秒才回应，privd 就地核对过它
        (t, m), = log.matches(IN_PLACE_LINE)
        assert int(m[1]) >= slow * 1000 - 50, m[0]
        assert len(log.matches(NO_ANSWER_LINE)) == kills, log.text()
        assert_on_line("c2")
        # 留下以后再看一个退避加停下引擎的时间：没有谁再停下它
        time.sleep(BACKOFF + STOP_GRACE + 1)
        st = privd_status()
        assert (st["state"], st["engine_pid"], st["engine_restarts"]) == \
            ("protected", spawns[-1][1], restarts + kills), st
    assert_no_leak(cap)
    print(f"slow={slow}：引擎出现以后 {int(m[1])} 毫秒 Clash API 回应、就地核对留下；重启了 {kills} 次")


def test_unresponsive_engine_backs_off_and_stays_fail_closed():
    """引擎接连几次都没有回应（每个新引擎一起来就停住）：每次退避到点时 privd 问一次 Clash API，没有回应，就停下、
    重启它，两次之间的退避 2、4、8 秒越来越长，不会原地打转；这期间一直是断网保护中、原因一直是 clash_api_unreachable（重启时也不改成"启动中"），手机上不了网，
    上联口上只有入口。第 4 个引擎不再停住：核对通过，回到已保护"""
    restarts = privd_status()["engine_restarts"]
    samples: list[tuple[float, dict]] = []
    with uplink_capture(allowed=SS) as cap, watching(freezer=True) as (log, fz):
        privd_req({"cmd": "engine", "action": "restart"})
        deadline = time.monotonic() + 3 * (CLASH_API_WAIT + 2) + (2 + 4) * BACKOFF + 3 * STOP_GRACE + 30
        probed = 0.0
        # 等到第 3 个停住的引擎核对失败（privd 打算 8 秒以后重启它）
        while len(log.retries()) < 3:
            assert time.monotonic() < deadline, \
                f"privd 应该自己重启核对失败的引擎：引擎 {fz.spawns}\n{privd_status()}\n{log.text()}"
            samples.append((time.monotonic(), privd_status()))
            if time.monotonic() - probed > 5:
                assert client_http(timeout=2) is None, "引擎没有核对过、停着：手机不该上得了网"
                probed = time.monotonic()
            time.sleep(0.1)
        fz.active = False  # 下一个（第 4 个）引擎不停住
        st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s,
                        timeout=4 * BACKOFF + STOP_GRACE + CLASH_API_WAIT + 5, interval=0.1)
        assert st, f"第 4 个引擎应该核对通过：{privd_status()}\n{log.text()}"
        assert_on_line("c2")
    assert_no_leak(cap)

    spawns, retries = fz.spawns, log.retries()
    assert [f for _, _, f in spawns] == [True, True, True, False], spawns
    assert len(retries) == 3, retries
    assert [b for _, _, b in retries] == [BACKOFF, 2 * BACKOFF, 4 * BACKOFF], retries
    assert all(r == "clash_api_unreachable" for _, r, _ in retries), retries
    assert st["engine_restarts"] == restarts + 3, (restarts, st)
    gaps, checks = [], []
    for k in range(3):
        check = retries[k][0] - spawns[k][0]
        checks.append(check)
        # 停住的引擎：Clash API 10 秒没有回应（停在开始监听之后的话，最后一次请求还要等 2 秒超时）
        assert CLASH_API_WAIT - 0.1 <= check <= CLASH_API_WAIT + 2.5, (k, check)
        # 核对失败到下一个引擎起来：这一次的退避，加上停下停住的引擎（SIGTERM 收不到，3 秒以后 SIGKILL）
        gap = spawns[k + 1][0] - retries[k][0]
        gaps.append(gap)
        want = retries[k][2] + STOP_GRACE
        # 下限是真正要看的：等满这一次的退避才动它。上限多留一次问 Clash API 的时间（停住时它还没开始监听，
        # 连接马上被拒绝；开始监听以后才停住的话要等满 DEADLINE_PROBE）
        assert want - 0.2 <= gap <= want + 1.5 + DEADLINE_PROBE, (k, gap, want, spawns, retries)
    assert gaps[0] < gaps[1] < gaps[2], gaps
    # 每次到点都问过一次 Clash API：没有回应，重启；一次就地核对都没有
    assert len(log.matches(NO_ANSWER_LINE)) == 3 and not log.matches(IN_PLACE_LINE), log.text()
    # 断网保护的状态和原因：第一次核对失败以后、第 4 个引擎核对完以前，每一次查都是断网保护中、clash_api_unreachable
    between = [s for t, s in samples if retries[0][0] + 0.3 < t]
    assert between and all(s["state"] == "fail_closed" and s["reason"] == "clash_api_unreachable" for s in between), \
        [(s["state"], s["reason"]) for s in between if (s["state"], s["reason"]) != ("fail_closed", "clash_api_unreachable")]
    print(f"引擎起来到核对失败：{[round(c, 2) for c in checks]} 秒；核对失败到下一个引擎起来：{[round(g, 2) for g in gaps]} 秒")


def test_config_change_while_the_check_failed_replaces_the_retry():
    """核对在 Clash API 那一步失败、privd 正等着重启引擎时开始一次配置事务（换成 c1）：事务的重启就是那一次重启，
    事务成功、已保护在 c1。privd 不再自己另外重启一次（重启次数不变，事务结束后引擎的进程号不变），
    两边不会抢着重启。（修正以前这一项也通过：事务本来就要求重启，发现 29；这里确认自动重启没有和它打架）"""
    restarts = privd_status()["engine_restarts"]
    m = model_on("c1")
    with uplink_capture(allowed=SS) as cap, watching(freezer=False) as (log, _):
        new, _ = freeze_next_start()
        r = Request({"cmd": "apply", "model": m})
        resp = r.result()
        assert resp.get("ok"), resp
        assert (resp["status"]["state"], resp["status"]["line"]) == ("protected", "c1"), resp["status"]
        pid = privd_status()["engine_pid"]
        assert pid not in (None, new)
        # 原来打算的自动重启（核对失败以后 2 秒）早就过了：再看一个退避加停下引擎的时间，引擎没有被换掉
        time.sleep(BACKOFF + STOP_GRACE + 1)
        st = privd_status()
        assert (st["state"], st["engine_pid"], st["engine_restarts"]) == ("protected", pid, restarts), st
        assert_on_line("c1")
        assert not log.retries()[1:], log.text()
    assert_no_leak(cap)


@pytest.mark.parametrize("then", ["resume", "frozen"])
def test_retry_resumes_after_a_rolled_back_config_change(then):
    """引擎没有回应时开始一次配置事务（换成 c1），事务的新引擎、回滚用的引擎也都没有回应：事务回滚
    （`health_check_failed`、`rolled_back`），这期间只有这两次重启（privd 让着事务，不自己另外重启）。事务结束以后
    privd 接着管回滚用的那个引擎，RECOVER_BOUND 内回到已保护，在原来的 c2：

    - resume：事务一结束就放开它。退避到点时它回应了，就地核对、留下（进程号不变，`engine_restarts` 不变）。
    - frozen：它一直停着。退避到点时没有回应，停下、重启（`engine_restarts` 加 1）。

    修正以前回滚以后就一直停在断网保护中"""
    restarts = privd_status()["engine_restarts"]
    m = model_on("c1")
    with uplink_capture(allowed=SS) as cap, watching(freezer=False) as (log, _):
        freeze_next_start()
        fz = Freezer()
        fz.start()
        try:
            r = Request({"cmd": "apply", "model": m})
            resp = r.result()
        finally:
            fz.done.set()
            fz.join(timeout=2)
            for p in fz.frozen() if then == "resume" else []:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(p, signal.SIGCONT)
        t_end = time.monotonic()
        assert (resp.get("ok"), resp.get("error"), resp.get("rolled_back")) == (False, "health_check_failed", True), resp
        assert resp["status"]["state"] == "fail_closed", resp["status"]
        assert [f for _, _, f in fz.spawns] == [True, True], f"事务期间应该只有事务和回滚的两次重启：{fz.spawns}"
        rollback_engine = fz.spawns[-1][1]
        try:
            # 回滚用的那个引擎进程还在（停在核对失败那里）
            st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s, timeout=RECOVER_BOUND,
                            interval=0.1)
            assert st, f"事务结束以后 {RECOVER_BOUND} 秒内应该回到已保护：{privd_status()}\n{log.text()}"
            assert time.monotonic() - t_end < RECOVER_BOUND
            if then == "resume":
                assert (st["engine_pid"], st["engine_restarts"]) == (rollback_engine, restarts), (st, fz.spawns)
            else:
                assert st["engine_pid"] not in (None, rollback_engine), (st, fz.spawns)
                assert st["engine_restarts"] == restarts + 1, (restarts, st)
            assert_on_line("c2")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.kill(rollback_engine, signal.SIGCONT)
    assert_no_leak(cap)


def test_switch_after_a_dead_line_start_and_a_check_that_failed_before_the_line_check():
    """`line_down` 按每一次核对的结果重新记：引擎在线路不通时启动过（c2 的出口停了，断网保护中、`line_down`），下一次启动
    的核对在 Clash API 那一步就失败了（新引擎停住）。这时切到通的 c1：引擎没有核对过（Restarting），用 c1 重启引擎，
    切换成功、已保护。修正以前上一次的 `line_down` 留着，privd 当成"只是线路查不通"，经停住的引擎的 Clash API 去切，
    切不动就回滚"""
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    privd_req({"cmd": "engine", "action": "restart"})
    st = wait_until(lambda: (s := privd_status())["reason"] == "line_down" and s, timeout=60)
    assert st and st["state"] == "fail_closed", privd_status()
    with uplink_capture(allowed=SS) as cap, watching(freezer=False) as (log, _):
        new, _ = freeze_next_start()
        r = Request({"cmd": "switch_line", "chain": "c1"})
        resp = r.result()
        assert resp.get("ok"), f"{resp}\n{log.text()}"
        assert r.secs < BOUND, r.secs
        assert (resp["status"]["state"], resp["status"]["line"]) == ("protected", "c1"), resp["status"]
        assert privd_status()["engine_pid"] not in (None, new)
        assert_on_line("c1")
    assert_no_leak(cap)


@pytest.mark.parametrize("action", ["stop", "restart"])
def test_admin_engine_control_during_the_retry_wait(action):
    """核对失败、privd 正等着重启引擎时，root 用 `privd ctl engine stop` 或 `restart`：stop 停下引擎，之后一直停着
    （`engine_stopped`），自动重启取消，`engine start` 以后照常回到已保护；restart 马上换一个新引擎，这就是那一次重启。
    两种都只有这一次重启：自动重启的次数不变，之后引擎的进程号不变。（修正以前这两项也通过：这里确认自动重启听管理员的）"""
    restarts = privd_status()["engine_restarts"]
    with uplink_capture(allowed=SS) as cap, watching(freezer=False) as (log, _):
        new, _ = freeze_next_start()
        privd_req({"cmd": "engine", "action": action})
        if action == "stop":
            st = wait_until(lambda: (s := privd_status())["engine_pid"] is None and s, timeout=STOP_GRACE + 2,
                            interval=0.05)
            assert st and (st["state"], st["reason"]) == ("fail_closed", "engine_stopped"), st
            # 原来打算的自动重启（核对失败以后 2 秒）早就过了：引擎照样停着
            time.sleep(BACKOFF + STOP_GRACE + 1)
            st = privd_status()
            assert (st["state"], st["reason"], st["engine_pid"], st["engine_restarts"]) == \
                ("fail_closed", "engine_stopped", None, restarts), st
            assert client_http(timeout=2) is None
            privd_req({"cmd": "engine", "action": "start"})
        st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s,
                        timeout=STOP_GRACE + CLASH_API_WAIT + 5, interval=0.1)
        assert st, f"{privd_status()}\n{log.text()}"
        pid = st["engine_pid"]
        assert pid not in (None, new)
        time.sleep(BACKOFF + STOP_GRACE + 1)
        st = privd_status()
        assert (st["state"], st["engine_pid"], st["engine_restarts"]) == ("protected", pid, restarts), st
        assert_on_line("c2")
        assert not log.retries()[1:], log.text()
    assert_no_leak(cap)
