"""自己服务器的时间源（DESIGN.md §6.6、D136）：设了回显地址时对时只问它，读它回答里的 Date 头。

模拟环境的基线配置设了回显地址（网站 93.184.216.34 上的 fakenet.py）。回显服务的 Date 头由
$RUN_DIR/timehosts/echo/ 里的控制文件控制：skew（钟快几秒）、nodate（不带 Date）。时钟是测试时钟（test_time.py 的说明）。

- 只问回显地址：网站看不到对时主机的请求，回显服务看到的来源是出口；时间源是 echo；日志不写回显地址
- 回显服务的钟快了或者慢了：设备跟着它（只有一个样本，直接采用）；范围以外的（早于构建时间）不接受
- 经回显地址对上的不抬高核对样本的下限：一次伪造的未来时间之后，诚实的回答照样能把时钟调回来
- 回答里没有 Date：这一轮改问公共的对时主机
- 线路断了：回显地址连接失败，这一轮失败，不改问公共的对时主机；线路恢复以后经回显地址对上
- 系统页的"自己的服务器"（/api/set_echo、privd ctl set-echo）：地址的样子不对、经线路拿不到出口 IP 的都不保存；
  清空以后改问公共的对时主机，再设回去又只问它
"""

import subprocess

import pytest

from conftest import EXIT_MULTI, RUN_DIR, client_http, ctl, privd_status, sim, wait_state, wait_until
from test_privweb import call, login
from test_time import (
    CTL, MIN, PRIVD_LOG, WEB_LOG, YEAR, build_ms, clock, log_since, offset, real_ms, reset_hosts, saved, set_offset,
    size, skew_ms, sync, wait_synced,
)

pytestmark = pytest.mark.usefixtures("healthy")

ECHO = CTL / "echo"
ECHO_URL = "http://93.184.216.34/"


def echo(*, skew: float | None = None, nodate: bool = False) -> None:
    ECHO.mkdir(parents=True, exist_ok=True)
    for f in ("skew", "nodate"):
        (ECHO / f).unlink(missing_ok=True)
    if skew is not None:
        (ECHO / "skew").write_text(str(skew))
    if nodate:
        (ECHO / "nodate").write_text("")


@pytest.fixture
def clean():
    echo()
    reset_hosts()
    yield
    echo()
    reset_hosts()
    if ctl("model")["model"].get("echo_url") != ECHO_URL:
        ctl("set-echo", ECHO_URL)
    set_offset(0)
    if privd_status()["state"] == "protected":
        sync()
        wait_synced(60)


def test_only_the_echo_is_asked(clean):
    """时钟慢了 3 年：只问回显地址，网站上没有对时主机的请求（"time "），回显服务看到的来源是出口；时间源是 echo；
    日志写"自己的服务器"，不写回显地址。经回显地址对上的只更新"最近一次保存的"，不动经隧道对上时保存的那个（下限）"""
    wait_synced()
    tunnel0 = saved()[1]
    web, plog = size(WEB_LOG), size(PRIVD_LOG)
    set_offset(-3 * YEAR)
    c = wait_synced()
    assert c["source"] == "echo", c
    assert client_http() == EXIT_MULTI
    seen = log_since(WEB_LOG, web).splitlines()
    assert not [ln for ln in seen if ln.startswith(("time ", "timedown "))], seen
    assert f"http {EXIT_MULTI}" in seen, seen
    text = log_since(PRIVD_LOG, plog)
    assert "自己的服务器" in text and "93.184.216.34" not in text, text
    r = sync()
    assert r["ok"] and [s["host"] for s in r["time"]["samples"]] == ["echo"], r
    latest, tunnel = saved()
    assert abs(latest - real_ms()) < 5000 and tunnel == tunnel0, (saved(), tunnel0)


def test_the_device_follows_the_echo_and_comes_back(clean):
    """回显服务的钟快了 2 天（钟错了，或者在出口之后被改了）：设备跟着它。只有一个明文的回答，不抬高下限：
    回显服务的钟改好以后，设备照样调回来"""
    wait_synced()
    echo(skew=2 * 86400)
    r = sync()
    assert r["ok"] and abs(r["time"]["offset_ms"] - 2 * 86_400_000) < 3000, r
    assert abs(skew_ms() - 2 * 86_400_000) < 3000
    assert clock()["source"] == "echo"
    # 慢 30 秒：下限是"经隧道对上时保存的时间 − 60 秒"，前面的测试刚经公共主机对上过时（保存的就是现在），
    # 慢得比 60 秒多就该拒绝（单独跑这个文件时碰不到）
    echo(skew=-30)
    r = sync()
    assert r["ok"], r
    assert abs(skew_ms() + 30_000) < 3000, "调回来，而且照样跟着它（慢 30 秒）"
    echo()
    assert sync()["ok"]
    wait_synced()


def test_echo_time_before_build_is_refused(clean):
    """回显服务说现在是 5 年前（早于固件构建时间）：不接受，时钟不动"""
    wait_synced()
    echo(skew=-5 * 365 * 86400)
    before = offset()
    r = sync()
    assert (r["ok"], r["error"]) == (False, "time_before_build"), r
    assert offset() == before
    assert real_ms() - 5 * YEAR < build_ms()


def test_no_date_falls_back_to_the_public_hosts(clean):
    """回显服务的回答里没有 Date：这一轮改问公共的对时主机，按多数规则对上，时间源是 hosts"""
    echo(nodate=True)
    web, plog = size(WEB_LOG), size(PRIVD_LOG)
    set_offset(-10 * MIN)
    c = wait_synced()
    assert c["source"] == "hosts", c
    assert [ln for ln in log_since(WEB_LOG, web).splitlines() if ln.startswith("time ")]
    assert "没有时间（Date），这一轮改问公共的对时主机" in log_since(PRIVD_LOG, plog)
    r = sync()
    assert r["ok"] and "echo" not in [s["host"] for s in r["time"]["samples"]], r


def test_line_down_fails_without_asking_the_public_hosts(clean):
    """线路断了（出口 VPS-B 停了）：回显地址连接失败，这一轮失败（time_unreachable），按退避重试，不改问公共的
    对时主机。线路恢复以后经回显地址对上"""
    wait_synced()
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)

    def down():
        client_http(timeout=1)
        return privd_status()["state"] == "fail_closed"

    assert wait_until(down, timeout=30, interval=0.5), privd_status()
    web, plog = size(WEB_LOG), size(PRIVD_LOG)
    set_offset(-10 * MIN)
    assert wait_until(lambda: clock()["state"] == "unsynced", timeout=15), clock()
    tried = lambda: log_since(PRIVD_LOG, plog).count("自己的服务器没有回答")  # noqa: E731
    assert wait_until(lambda: tried() >= 3, timeout=40), log_since(PRIVD_LOG, plog)[-2000:]
    r = sync()
    assert (r["ok"], r["error"]) == (False, "time_unreachable"), r
    assert "time_too_few" not in log_since(PRIVD_LOG, plog)
    assert not [ln for ln in log_since(WEB_LOG, web).splitlines() if ln.startswith(("time ", "timedown "))]
    sim("start-vps", "b")

    def back():
        client_http(timeout=1)
        return privd_status()["state"] == "protected"

    assert wait_until(back, timeout=30, interval=0.5), privd_status()
    c = wait_synced(30)
    assert c["source"] == "echo", c


def test_own_server_setting(clean):
    """系统页的"自己的服务器"：地址的样子不对（https、带空格、换行）不保存；经线路拿不到出口 IP（端口上没有服务）
    不保存；清空以后对时改问公共的对时主机，视图里 echo 是 false；再设回去，只问它。视图、状态、日志里都没有地址"""
    s = login()
    assert call("/api/view", cookie=s)["json"]["view"]["echo"] is True
    for bad in ("https://93.184.216.34/", "http://93.184.216.34/ a", "http://93.184.216.34/\r\nHost: x", "93.184.216.34"):
        r = call("/api/set_echo", "POST", {"url": bad}, cookie=s)
        assert (r["status"], r["json"].get("error")) == (422, "echo_url_invalid"), (bad, r)
    plog = size(PRIVD_LOG)
    r = call("/api/set_echo", "POST", {"url": "http://93.184.216.34:81/ip"}, cookie=s)
    assert (r["status"], r["json"].get("error")) == (422, "echo_unreachable"), r
    assert ctl("model")["model"]["echo_url"] == ECHO_URL, "什么都没改"
    # 清空
    r = call("/api/set_echo", "POST", {}, cookie=s)
    assert r["status"] == 200 and r["json"]["ok"], r
    assert ctl("model")["model"].get("echo_url") is None
    wait_state("protected", timeout=60)
    assert call("/api/view", cookie=s)["json"]["view"]["echo"] is False
    set_offset(-10 * MIN)
    c = wait_synced()
    assert c["source"] == "hosts", c
    # 设回去（privd ctl 也可以）
    r = ctl("set-echo", ECHO_URL, check=False)
    assert r["ok"], r
    assert call("/api/view", cookie=s)["json"]["view"]["echo"] is True
    set_offset(-10 * MIN)
    c = wait_synced()
    assert c["source"] == "echo", c
    text = log_since(PRIVD_LOG, plog)
    assert "设了自己的回显地址" in text and "清除了自己的回显地址" in text, text
    assert "93.184.216.34" not in text, text
    for body in (call("/api/view", cookie=s)["body"], call("/api/status", cookie=s)["body"]):
        assert "93.184.216.34" not in body
