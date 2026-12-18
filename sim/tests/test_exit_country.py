"""出口 IP 和它所属的国家（DESIGN.md §11.6"出口所属国家的做法"、D47、D127）。

模拟环境的离线库来自 sim/conf/ipcountry.txt（privd-gen ipdb 生成，sim.sh 的 start_privd）：出口 VPS-B（192.0.2.20）
算 DE，VPS-A（198.51.100.10）算 JP。www.cloudflare.com 是假网站上的对时主机，它也回答 /cdn-cgi/trace
（sim/fakenet.py），ip= 是连上来的地址；控制文件 timehosts/www.cloudflare.com/trace 是 fail 时回 503。
没有回显地址时健康检查用默认的 probe_url（https://cp.cloudflare.com/generate_204），假网站也扮演它，记下 probe。
"""

import copy
import json

import pytest

from conftest import (
    EXIT_MULTI, EXIT_SINGLE, RUN_DIR, clash, clash_select, client_http, ctl, privd_status, selector_now, sim,
    wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

TRACE_CTL = RUN_DIR / "timehosts" / "www.cloudflare.com" / "trace"


def logged(kind: str) -> list[str]:
    """假网站记下的某一类请求（连上来的地址）"""
    log = RUN_DIR / "web.log"
    return [ln.split()[1] for ln in log.read_text().splitlines() if ln.startswith(kind + " ")] if log.exists() else []


def traces() -> list[str]:
    """取 Cloudflare trace 的请求"""
    return logged("trace")


def probes() -> list[str]:
    """健康检查访问默认 probe_url 的请求（没有回显地址时）"""
    return logged("probe")


def apply(model: dict) -> None:
    path = RUN_DIR / "candidate.json"
    path.write_text(json.dumps(model))
    r = ctl("apply", str(path), check=False)
    assert r.get("ok"), r


def members(selector: str) -> list[str]:
    return json.loads(clash("GET", f"/proxies/{selector}").stdout)["all"]


def without_echo(m: dict) -> dict:
    """没有自己的回显地址（只用机场订阅的大多数用户，D47）：健康检查只做延迟测试，地址是默认的 probe_url，
    和设备上一样"""
    m = copy.deepcopy(m)
    m.pop("echo_url", None)
    m.pop("probe_url", None)
    return m


@pytest.fixture
def no_echo():
    TRACE_CTL.unlink(missing_ok=True)
    base = ctl("model")["model"]
    apply(without_echo(base))
    wait_state("protected", timeout=60)
    yield base
    TRACE_CTL.unlink(missing_ok=True)
    apply(base)
    wait_state("protected", timeout=60)


def test_echo_users_get_the_country_without_trace():
    """有回显地址：出口 IP 来自健康检查，国家由设备上的库查，不去取 trace"""
    before = len(traces())
    st = privd_status()
    assert (st["exit_ip"], st["exit_country"]) == (EXIT_MULTI, "DE"), st
    sim("switch-line", "c1")
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_SINGLE, timeout=20), privd_status()
    assert privd_status()["exit_country"] == "JP"
    assert client_http() == EXIT_SINGLE
    assert len(traces()) == before, "有回显地址时不该去取 Cloudflare 的 trace"


def test_trace_gives_exit_ip_and_country_without_echo(no_echo):
    """没有回显地址：配置事务结束以后经隧道取 trace，出口 IP 和国家都有；trace 是从出口 VPS 来的。
    去掉回显地址的那次事务（no_echo）本身也要取一次（发现：事务开始时还是旧模型，曾经把要取的标记清掉）"""
    assert wait_until(lambda: traces() and privd_status()["exit_ip"] == EXIT_MULTI, timeout=20), privd_status()
    st = privd_status()
    assert st["state"] == "protected" and st["exit_country"] == "DE", st
    assert traces()[-1] == EXIT_MULTI, traces()[-3:]
    # 换线路（事务）：马上重新取，出口换成单跳的 VPS-A
    n = len(traces())
    sim("switch-line", "c1")
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_SINGLE, timeout=20), privd_status()
    assert privd_status()["exit_country"] == "JP"
    assert len(traces()) > n and traces()[-1] == EXIT_SINGLE
    # 换线路事务的健康检查经新线路访问了默认的 probe_url（从 VPS-A 来）
    assert probes() and probes()[-1] == EXIT_SINGLE, probes()[-5:]
    assert client_http() == EXIT_SINGLE


def test_hop_member_change_without_a_transaction_is_traced(no_echo):
    """群组自己换了成员（例如最低延迟群组换了节点，没有配置事务）：有客户端流量时，下一次 line_check 看到
    线路各跳用的成员变了，重新取。这里出口群组有 VPS-B 和"经 VPS-A 自己出去"两个成员，直接在引擎里换"""
    m = without_echo(no_echo)
    g = next(g for g in m["groups"] if g["id"] == "g-exit")
    g["members"] = ["vpsb", "vpsa"]
    apply(m)
    wait_state("protected", timeout=60)
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_MULTI, timeout=20), privd_status()
    now = selector_now("c2.h2")
    other = next(t for t in members("c2.h2") if t != now and ".vpsa" in t)
    n = len(traces())
    clash_select("c2.h2", other)
    # 客户端流量（tun-out 发出包）让 line_check 去看
    assert wait_until(lambda: client_http() == EXIT_SINGLE and privd_status()["exit_ip"] == EXIT_SINGLE, timeout=30), \
        privd_status()
    assert privd_status()["exit_country"] == "JP" and len(traces()) > n


def test_failed_trace_leaves_the_line_up_and_the_ip_unknown(no_echo):
    """取不到 trace：出口 IP 和国家是未知（null），状态照旧是已保护；能取到以后补上"""
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_MULTI, timeout=20)
    TRACE_CTL.write_text("fail")
    n = len(traces())
    sim("switch-line", "c1")
    assert wait_until(lambda: len(traces()) > n, timeout=20)
    assert wait_until(lambda: privd_status()["state"] == "protected", timeout=10)
    st = privd_status()
    assert st["exit_ip"] is None and st["exit_country"] is None, st
    assert client_http() == EXIT_SINGLE
    TRACE_CTL.unlink()
    sim("switch-line", "c2")
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_MULTI, timeout=20), privd_status()
    assert privd_status()["exit_country"] == "DE"


def test_logs_have_no_exit_address_or_country(no_echo):
    """日志里没有出口 IP 和国家（§11.1、D127）：取得到、取不到都一样；取不到只记错误码"""
    log = RUN_DIR / "privd.log"
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_MULTI, timeout=20)
    start = log.stat().st_size
    TRACE_CTL.write_text("fail")
    sim("switch-line", "c1")

    def new() -> str:
        with log.open() as f:
            f.seek(start)
            return f.read()

    assert wait_until(lambda: "经隧道取出口 IP 没有成功" in new(), timeout=20), new()[-2000:]
    TRACE_CTL.unlink()
    sim("switch-line", "c2")
    assert wait_until(lambda: privd_status()["exit_ip"] == EXIT_MULTI, timeout=20)
    text = new()
    fail = [ln for ln in text.splitlines() if "经隧道取出口 IP 没有成功" in ln]
    assert fail and all(ln.rstrip().endswith("http_status:503") for ln in fail), fail
    # EXIT_SINGLE 同时是入口的地址（VPS-A），这里只查出口 VPS-B 的地址和国家
    for word in (EXIT_MULTI, "ip=", "\"DE\"", " DE", "\"JP\"", " JP"):
        assert word not in text, f"日志里不该有 {word!r}"


PROBE_DELAY = RUN_DIR / "timehosts" / "cp.cloudflare.com" / "delay"


def test_slow_probe_is_not_a_failure(no_echo):
    """发现 65：经整条线路访问检测地址要 3 秒（假网站晚 3 秒回答）时，换线路的配置事务的健康检查照样通过：privd 等
    引擎测完（最多 5 秒）再读回复，不按 Clash API 通用的 2 秒算成不通"""
    PROBE_DELAY.parent.mkdir(parents=True, exist_ok=True)
    PROBE_DELAY.write_text("3")
    try:
        n = len(probes())
        r = ctl("switch-line", "c1", check=False)
        assert r.get("ok"), r
        wait_state("protected", timeout=60)
        assert client_http() == EXIT_SINGLE
        assert len(probes()) > n
    finally:
        PROBE_DELAY.unlink(missing_ok=True)
