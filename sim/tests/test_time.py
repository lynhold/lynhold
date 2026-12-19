"""时间（DESIGN.md §6.6、D85）：经隧道问几个大网站的 Date 头，按多数规则调时钟；时钟的下限；按浏览器校准。

模拟环境和宿主机共用一个时钟，绝不能真的去调它：测试构建的 privd 用测试时钟（真实时间加上
$RUN_DIR/privd/test-clock-offset 里的偏移，毫秒），"调时钟"就是改这个偏移，证书也按它核对。
真的调时钟（clock_settime、RTC）在虚拟机里测（firmware/qemu/tests/test_vm_time.py）。

对时主机（www.cloudflare.com 这些，和固件里的名字一样）由网站命名空间里的 fakenet.py 扮演，
$RUN_DIR/timehosts/<主机>/ 里的 skew（钟快几秒）、down（连上就断）、cert（ok、narrow、wrongname、untrusted）控制它们。

基线配置设了自己的回显地址，设了时对时只问它（D136，test_time_echo.py）。这个文件测公共的对时主机：回显服务的
回答不带 Date（$RUN_DIR/timehosts/echo/nodate），每一轮都改问公共的对时主机。
"""

import copy
import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_DIR, assert_no_leak, client_http, ctl, pid_alive, privd_status, sim, uplink_capture,
    wait_state, wait_until,
)
from test_privweb import call, login

pytestmark = pytest.mark.usefixtures("healthy")

HOSTS = ["www.cloudflare.com", "www.google.com", "www.apple.com", "www.microsoft.com"]
CTL = RUN_DIR / "timehosts"
OFFSET = RUN_DIR / "privd" / "test-clock-offset"
STATE = RUN_DIR / "privd" / "clock-state"
SAVED = RUN_DIR / "saved-time"
WEB_LOG = RUN_DIR / "web.log"
PRIVD_LOG = RUN_DIR / "privd.log"
YEAR = 365 * 86_400_000
MIN = 60_000
PRIVD = Path(os.environ.get("PRIVD", SIM_DIR.parent / "target" / "debug" / "privd"))


@pytest.fixture(autouse=True, scope="module")
def public_hosts():
    """回显服务的回答不带 Date：每一轮都改问公共的对时主机（D136）"""
    d = CTL / "echo"
    d.mkdir(parents=True, exist_ok=True)
    (d / "nodate").write_text("")
    yield
    (d / "nodate").unlink(missing_ok=True)


def build_ms() -> int:
    """privd 编进去的构建时间（build-info）"""
    out = subprocess.run([str(PRIVD), "build-info"], capture_output=True, text=True, check=True).stdout
    return int(re.search(r"^build-time=(\d+)$", out, re.M).group(1)) * 1000


def real_ms() -> int:
    return int(time.time() * 1000)


def offset() -> int:
    return int(OFFSET.read_text().strip()) if OFFSET.exists() else 0


def set_offset(ms: int) -> None:
    OFFSET.write_text(f"{ms}\n")


def host(name: str, *, skew: float | None = None, down: bool = False, cert: str | None = None) -> None:
    d = CTL / name
    d.mkdir(parents=True, exist_ok=True)
    for f in ("skew", "down", "cert"):
        (d / f).unlink(missing_ok=True)
    if skew is not None:
        (d / "skew").write_text(str(skew))
    if down:
        (d / "down").write_text("")
    if cert:
        (d / "cert").write_text(cert)


def reset_hosts() -> None:
    for h in HOSTS:
        host(h)


def saved() -> tuple[int | None, int | None]:
    """保存的时间（毫秒）：最近一次保存的，最近一次经隧道对上时保存的（第二行 "tunnel <秒>"）"""
    lines = SAVED.read_text().splitlines() if SAVED.exists() else []
    latest = int(lines[0]) * 1000 if lines else None
    tunnel = next((int(ln.split()[1]) * 1000 for ln in lines[1:] if ln.startswith("tunnel ")), None)
    return latest, tunnel


def clock() -> dict:
    return privd_status()["clock"]


def skew_ms() -> int:
    """privd 的时钟比真实时间快多少"""
    c = clock()
    return c["now"] - real_ms()


def sync() -> dict:
    return ctl("time-sync", check=False)


def wait_synced(timeout: float = 30) -> dict:
    c = wait_until(lambda: (c := clock())["state"] == "synced" and abs(c["now"] - real_ms()) < 3000 and c,
                   timeout=timeout, interval=0.5)
    assert c, f"时钟没有经隧道对上：{clock()}，偏移 {offset()}"
    return c


def log_since(path, mark: int) -> str:
    return path.read_text()[mark:] if path.exists() else ""


def size(path) -> int:
    return len(path.read_text()) if path.exists() else 0


def unsynced(off_ms: int) -> None:
    """对时主机都连不上、时钟被改了：privd 看出来，回到未校准，对时失败"""
    for h in HOSTS:
        host(h, down=True)
    set_offset(off_ms)
    assert wait_until(lambda: clock()["state"] == "unsynced", timeout=15), clock()


@pytest.fixture
def clean():
    reset_hosts()
    yield
    reset_hosts()
    if OFFSET.exists():
        OFFSET.unlink()
    # 收尾：时钟回到对上的状态（偏移变了 privd 自己会重新对；保险起见再对一次）
    if privd_status()["state"] == "protected":
        sync()
        wait_synced(60)


def test_years_behind_recovered_through_the_tunnel(clean):
    """时钟慢了 3 年（开着的时候被改的）：privd 看出时钟被改过，经隧道对时，证书都还没生效（按服务器说的时间核对，
    self_dated），三个主机一致，时钟调回来。请求只从出口出去：上联口上只有入口的包，网站看到的是出口 IP；
    名字在出口解析，8.8.8.8 看不到这几个名字"""
    web, dns, plog = size(WEB_LOG), size(RUN_DIR / "dns-8888.log"), size(PRIVD_LOG)
    with uplink_capture() as cap:
        set_offset(-3 * YEAR)
        wait_synced()
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    seen = [ln.split() for ln in log_since(WEB_LOG, web).splitlines() if ln.startswith("time ")]
    assert len(seen) >= 3 and {s[1] for s in seen} == {EXIT_MULTI}, seen
    assert {s[2] for s in seen} <= set(HOSTS)
    assert not any(h in log_since(RUN_DIR / "dns-8888.log", dns) for h in HOSTS)
    text = log_since(PRIVD_LOG, plog)
    assert "时钟被别人改过" in text and "按服务器的时间核对证书" in text, text
    # 对上以后保存了时间（两个值：最近一次保存的、最近一次经隧道对上时保存的）
    latest, tunnel = saved()
    assert abs(latest - real_ms()) < 5000 and abs(tunnel - real_ms()) < 5000, SAVED.read_text()


def test_years_ahead_recovered_backwards(clean):
    """时钟快了 3 年：同样的多数规则下往回调（D63：错的未来时间不能把设备锁死）"""
    set_offset(3 * YEAR)
    wait_synced()
    assert abs(offset()) < 3000


def test_one_liar_among_three(clean):
    """一个主机的钟快了 1 小时（或者在说谎）：另外两个一致，按它们调；说谎的那个不影响结果"""
    host("www.apple.com", skew=3600)
    set_offset(-10 * MIN)
    wait_synced()
    liar_seen = False
    for _ in range(12):
        r = sync()
        assert r["ok"] and r["time"]["result"] == "synced", r
        assert abs(r["time"]["offset_ms"]) < 2000, r
        liar = [s for s in r["time"]["samples"] if s["host"] == "www.apple.com"]
        if liar:
            assert abs(liar[0]["offset_ms"] - 3_600_000) < 3000, liar
            liar_seen = True
            break
    assert liar_seen, "12 次都没挑到说谎的主机"
    assert abs(skew_ms()) < 3000


def test_two_disagreeing_answers_change_nothing(clean):
    """只有两个回答、而且不一致：时钟不动，状态里标出 disagree；主机恢复以后对上，disagree 消失"""
    host("www.cloudflare.com", down=True)
    host("www.google.com", down=True)
    host("www.microsoft.com", skew=3600)
    set_offset(-10 * MIN)
    for _ in range(20):
        r = sync()
        assert not r["ok"], r
        if r["error"] == "time_disagree":
            assert len([s for s in r["time"]["samples"] if "offset_ms" in s]) == 2, r
            break
        assert r["error"] == "time_too_few", r
    else:
        pytest.fail("20 次都没同时挑到那两个主机")
    c = clock()
    assert c["disagree"] is True and c["state"] == "unsynced", c
    assert offset() == -10 * MIN, "时钟没有动"
    reset_hosts()
    r = sync()
    assert r["ok"], r
    c = wait_synced()
    assert c["disagree"] is False


def test_unreachable_hosts_change_nothing_and_retry(clean):
    """对时主机都连不上：时钟不动，过一会儿重试（退避），主机恢复以后自己对上"""
    mark = size(WEB_LOG)
    unsynced(-10 * MIN)
    # 重试：一轮问 3 个主机；测试环境里退避从 2 秒开始
    assert wait_until(lambda: log_since(WEB_LOG, mark).count("timedown ") >= 9, timeout=40), log_since(WEB_LOG, mark)
    assert offset() == -10 * MIN and clock()["state"] == "unsynced"
    reset_hosts()
    wait_synced(60)


def test_browser_calibration_before_the_clock_thread_notices_still_syncs(clean):
    """发现 88：时钟被改了、时钟线程（5 秒看一次）还没看出来，管理员就按浏览器校准了。校准换了基准，这次改动再也
    看不出来；之前经隧道对上过的话"需要对时"还是假的，下一次对时要等定期的间隔（第十二轮的 CI 上，线路恢复以后
    几分钟都没有对上）。现在按浏览器校准以后总是尽快经隧道再对一次"""
    sync()
    wait_synced(60)
    for h in HOSTS:
        host(h, down=True)
    set_offset(-45 * MIN)
    r = ctl("set-time", str(real_ms()), check=False)  # 紧接着校准：时钟线程还没看过这次改动
    assert r["ok"], r
    assert clock()["state"] == "browser", clock()
    mark = size(PRIVD_LOG)
    reset_hosts()
    OFFSET.unlink(missing_ok=True)  # 校准已经把偏移调回 0 附近，去掉它不算改时钟
    c = wait_synced(30)
    assert "时钟被别人改过" not in log_since(PRIVD_LOG, mark), log_since(PRIVD_LOG, mark)
    assert c["state"] == "synced"


def apply_model(m: dict) -> None:
    path = RUN_DIR / "candidate.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path), check=False)
    assert r.get("ok"), r


@pytest.fixture
def no_echo():
    """没有自己的回显地址（只用机场订阅的大多数用户，D47）：健康检查是默认的 probe_url"""
    base = ctl("model")["model"]
    m = copy.deepcopy(base)
    m.pop("echo_url", None)
    m.pop("probe_url", None)
    apply_model(m)
    wait_state("protected", timeout=60)
    yield
    apply_model(base)
    wait_state("protected", timeout=60)


def test_sync_tried_while_the_line_is_down_then_at_once_when_it_returns(no_echo, clean):
    """没有回显地址的设备，线路真断了（出口 VPS-B 停了）、开机以来还没经隧道对上（时钟被改过）：线路查不通时也试着
    经隧道对时（D128、发现 64：没有回显地址时健康检查按设备的时钟核对证书，时钟错着时好的线路也查不通），这时只是
    失败、按退避重试（2 秒起翻倍）。线路恢复以后马上对上，不等断着时攒下的退避。设了回显地址时线路断着的情况在
    test_time_echo.py"""
    mark = size(PRIVD_LOG)
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)

    def down():
        client_http(timeout=1)
        return privd_status()["state"] == "fail_closed"

    assert wait_until(down, timeout=30, interval=0.5), privd_status()
    set_offset(-10 * MIN)
    assert wait_until(lambda: clock()["state"] == "unsynced", timeout=15), clock()
    # 断着时也试：5 轮（2、4、8、16 秒的退避以后），一个样本也没有，没有采用；下一次要等 32 秒
    tried = lambda: log_since(PRIVD_LOG, mark).count("没有采用（time_too_few）")  # noqa: E731
    assert wait_until(lambda: tried() >= 5, timeout=60), log_since(PRIVD_LOG, mark)[-2000:]
    assert clock()["state"] == "unsynced" and "time_disagree" not in log_since(PRIVD_LOG, mark)
    sim("start-vps", "b")

    def back():
        client_http(timeout=1)
        return privd_status()["state"] == "protected"

    assert wait_until(back, timeout=30, interval=0.5), privd_status()
    t0 = time.monotonic()
    wait_synced(20)
    assert time.monotonic() - t0 < 15, "线路恢复以后应该马上对时，不等断着时的退避"
    assert client_http() == EXIT_MULTI

def test_result_before_build_time_is_refused(clean):
    """几个主机一致地说现在是 5 年前（早于固件构建时间）：不接受，时钟不动"""
    for h in HOSTS:
        host(h, skew=-5 * 365 * 86400)
    before = offset()
    r = sync()
    assert (r["ok"], r["error"]) == (False, "time_before_build"), r
    assert offset() == before


def test_bad_certificates_are_rejected_even_when_self_dated_would_apply(clean):
    """时钟慢了 3 年，证书都要按服务器的时间核对（self_dated）：名字不对的、不可信的 CA 签的证书照样拒绝，
    不因为在核对时间上放宽就放过；另外两个主机连不上，时钟不动。对照：换成正常的证书，同样的情况下对得上"""
    host("www.cloudflare.com", cert="wrongname")
    host("www.google.com", cert="untrusted")
    host("www.apple.com", down=True)
    host("www.microsoft.com", down=True)
    set_offset(-3 * YEAR)
    rejected = set()
    for _ in range(12):
        r = sync()
        assert not r["ok"] and r["error"] == "time_too_few", r
        for s in r["time"]["samples"]:
            if s["host"] in ("www.cloudflare.com", "www.google.com"):
                assert s.get("error") == "time_cert_invalid", s
                rejected.add(s["host"])
        if len(rejected) == 2:
            break
    assert rejected == {"www.cloudflare.com", "www.google.com"}, rejected
    assert offset() == -3 * YEAR, "时钟没有动"
    reset_hosts()
    r = sync()
    assert r["ok"], r
    assert all(s["self_dated"] for s in r["time"]["samples"] if "offset_ms" in s), r
    assert abs(skew_ms()) < 3000


def test_self_dated_only_when_nothing_verifies_at_the_local_clock(clean):
    """时钟慢了 2 天：一个主机的证书 1 小时前才生效（按本机时钟核对不过，只能 self_dated），另外几个照常核对得过：
    只用照常核对得过的样本"""
    host("www.apple.com", cert="narrow")
    set_offset(-2 * 86_400_000)
    wait_synced()
    for _ in range(12):
        set_offset(-2 * 86_400_000)
        time.sleep(0.5)
        r = sync()
        assert r["ok"], r
        narrow = [s for s in r["time"]["samples"] if s["host"] == "www.apple.com"]
        others = [s for s in r["time"]["samples"] if s["host"] != "www.apple.com"]
        assert all(not s.get("self_dated") for s in others), r
        if narrow:
            assert narrow[0]["self_dated"] is True, r
            break
    else:
        pytest.fail("12 次都没挑到证书刚生效的主机")


def test_browser_calibration(clean):
    """开机以来没经隧道对上时，管理界面可以按浏览器的时间校准（D85）；范围以外的时间不接受；
    经隧道对上以后不再接受。时钟只在登录以后的状态里，公开的状态里没有"""
    unsynced(-60 * MIN)
    sid = login()
    cookie = sid
    st = call("/api/status", cookie=cookie)["json"]["status"]
    assert st["clock"]["state"] == "unsynced" and abs(st["clock"]["now"] - real_ms() + 60 * MIN) < 5000, st["clock"]
    assert "clock" not in call("/api/status")["json"]["public_status"], "公开的状态里没有时钟"
    build = build_ms()
    for bad in (build - 86_400_000, build + 11 * YEAR):
        r = call("/api/set_time", "POST", {"unix_ms": bad}, cookie=cookie)
        assert (r["status"], r["json"]["error"]) == (422, "time_out_of_range"), r
    # 没登录不行
    assert call("/api/set_time", "POST", {"unix_ms": real_ms()})["json"]["error"] == "auth_required"
    tunnel0 = saved()[1]
    r = call("/api/set_time", "POST", {"unix_ms": real_ms()}, cookie=cookie)
    assert r["status"] == 200 and r["json"]["ok"], r
    c = r["json"]["status"]["clock"]
    assert c["state"] == "browser" and abs(c["now"] - real_ms()) < 3000, c
    # 按浏览器校准过也保存时间，但只是"最近一次保存的"，经隧道对上时的那个原样留着
    latest, tunnel = saved()
    assert abs(latest - real_ms()) < 5000 and tunnel == tunnel0 and tunnel0 is not None, SAVED.read_text()
    # 经隧道对上以后：不再接受浏览器的时间
    reset_hosts()
    assert sync()["ok"]
    wait_synced()
    r = call("/api/set_time", "POST", {"unix_ms": real_ms() + 3 * MIN}, cookie=cookie)
    assert (r["status"], r["json"]["error"]) == (422, "time_already_synced"), r
    assert abs(skew_ms()) < 3000


def test_a_wrong_future_browser_time_does_not_block_tunnel_sync(clean):
    """开机以来没经隧道对上时，一个钟快了 5 年的浏览器校准了设备（还在构建时间 + 10 年以内），这个时间也保存了。
    之后经隧道对时：诚实的对时主机的证书按设备的时钟已经过期，要按服务器说的时间核对；服务器说的真实时间早于
    按浏览器保存的时间，但核对样本的下限只用最近一次经隧道对上时保存的时间，照样对得上，时钟调回来（D63、D85）"""
    wait_synced()
    tunnel0 = saved()[1]
    assert tunnel0 is not None
    unsynced(-60 * MIN)
    r = ctl("set-time", str(real_ms() + 5 * YEAR), check=False)
    assert r["ok"], r
    c = clock()
    assert c["state"] == "browser" and abs(c["now"] - real_ms() - 5 * YEAR) < 5000, c
    latest, tunnel = saved()
    assert abs(latest - real_ms() - 5 * YEAR) < 5000 and tunnel == tunnel0, "浏览器的时间只进\"最近一次保存的\""
    mark = size(PRIVD_LOG)
    reset_hosts()
    r = sync()
    assert r["ok"], r
    wait_synced()
    text = log_since(PRIVD_LOG, mark)
    assert "按服务器的时间核对证书" in text, text
    latest, tunnel = saved()
    assert abs(latest - real_ms()) < 5000 and abs(tunnel - real_ms()) < 5000, SAVED.read_text()


def test_self_dated_sample_below_the_last_tunnel_time_is_refused(clean):
    """按服务器说的时间核对证书时，服务器说的时间早于最近一次经隧道对上时保存的时间：这个样本不算，时钟不动。
    对照：保存的时间不比现在晚时照样对得上"""
    wait_synced()
    unsynced(-3 * YEAR)
    later = (real_ms() + 2 * 86_400_000) // 1000
    SAVED.write_text(f"{later}\ntunnel {later}\n")
    reset_hosts()
    r = sync()
    assert (r["ok"], r["error"]) == (False, "time_too_few"), r
    assert all(s.get("error") == "time_cert_invalid" for s in r["time"]["samples"]), r
    assert offset() == -3 * YEAR, "时钟没有动"
    # 只有"最近一次保存的"比现在晚（例如按浏览器校准过），经隧道对上时的不晚：不挡经隧道的样本
    now_s = real_ms() // 1000
    SAVED.write_text(f"{later}\ntunnel {now_s - 3600}\n")
    r = sync()
    assert r["ok"], r
    assert abs(skew_ms()) < 3000


def restart_privd(**env) -> None:
    pid = RUN_DIR / "privd.pid"
    if pid_alive(pid):
        subprocess.run(["kill", "-9", pid.read_text().strip()], check=False)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
    sim("start-privd", env={k: str(v) for k, v in env.items()} or None)
    wait_state("protected", timeout=60)


def test_floor_at_start(clean):
    """privd 启动时时钟早于下限（构建时间和上次保存的时间里大的那个）就调到下限；
    保存的时间超过"构建时间 + 10 年"的算损坏，不用"""
    for h in HOSTS:
        host(h, down=True)
    saved = real_ms() // 1000 - 3600
    for value, want in ((saved, saved * 1000), (None, None)):
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=False)
        assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=10)
        STATE.unlink(missing_ok=True)
        build = build_ms()
        SAVED.write_text(f"{value if value is not None else build // 1000 + 11 * 366 * 86400}\n")
        set_offset(-3 * YEAR)
        sim("start-privd")
        c = clock()
        target = max(want, build) if want is not None else build
        assert c["state"] == "unsynced" and abs(c["now"] - target) < 10_000, (c, target)
        text = PRIVD_LOG.read_text()
        assert "早于下限" in text
        if value is None:
            assert "当作损坏" in text
    reset_hosts()
    wait_synced(60)


def test_saved_on_shutdown_only_when_synced(clean):
    """关机（SIGTERM）时保存时间；时钟没对过（或者被别人改过）时不保存"""
    wait_synced()
    SAVED.write_text("1700000000\n")
    pid = (RUN_DIR / "privd.pid").read_text().strip()
    subprocess.run(["kill", "-TERM", pid], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=10), "privd 收到 SIGTERM 应该退出"
    assert abs(saved()[0] - real_ms()) < 5000, SAVED.read_text()
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10), "引擎跟着退出"
    sim("start-privd")
    wait_state("protected", timeout=60)
    unsynced(-30 * MIN)
    SAVED.write_text("1700000000\n")
    subprocess.run(["kill", "-TERM", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=10)
    assert SAVED.read_text().strip() == "1700000000", "没对过的时间不保存"
    reset_hosts()
    OFFSET.unlink()
    sim("start-privd")
    wait_state("protected", timeout=60)
    wait_synced(60)


def test_sync_after_unlock_and_nothing_while_locked(clean):
    """锁着的时候不发任何对时请求；解锁、引擎核对通过以后对一次"""
    wait_synced()
    ctl("lock")
    mark = size(WEB_LOG)
    set_offset(-10 * MIN)
    time.sleep(12)
    assert "time" not in log_since(WEB_LOG, mark), "锁着的时候不对时"
    assert offset() == -10 * MIN
    sim("unlock")
    wait_synced(60)
    assert "time " in log_since(WEB_LOG, mark)


def test_periodic_sync():
    """对上以后按间隔定期再对（真机 12 小时，这里 4 秒）"""
    try:
        restart_privd(TIME_SYNC_SECS=4)
        wait_synced()
        mark = size(WEB_LOG)
        assert wait_until(lambda: log_since(WEB_LOG, mark).count("time ") >= 6, timeout=30), log_since(WEB_LOG, mark)
    finally:
        restart_privd()

