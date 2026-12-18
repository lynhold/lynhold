"""需要网页登录的上联（D114，DESIGN.md §6.9）：检测这一半。

断网保护中（线路不通、上联口有地址）privd 自己检测一轮：以 privportal 用户（uid 1008）经上游 DHCP 给的 DNS
解析 captive.apple.com，向解析出的地址的 TCP 80 发固定的检测请求；再查 connectivitycheck.gstatic.com。guard 每一步
只放这一步要用的一项，几秒后清空。模拟环境的 ISP 把两个检测地址解析到网站命名空间里的 93.184.216.80，它回"成功"，
所以结论是"不需要登录"。同一个上联地址 10 分钟内最多开始一轮；已保护时不检测。

上联口抓包对检测按固定的样子放行（conftest.Capture.portal_kind）：只能是发给 ISP 的 DNS 的这两个名字的 A 记录查询、
发往检测地址 TCP 80 的这两个请求，别的照样算泄漏。
"""

import subprocess
import time

import pytest

from conftest import (
    CAPTIVE_IP, HAVE_V6, HOME_PUBLIC, ISP_DNS, RUN_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, ctl, ns,
    pid_alive, privd_status, sim, uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

LOG = RUN_DIR / "privd.log"
CAPTIVE_LOG = RUN_DIR / "web-captive.log"
ROUND = ["dns apple", "http apple", "dns google", "http google"]
AS_PORTAL = ["setpriv", "--reuid=1008", "--regid=1008", "--clear-groups"]


def _read(p) -> str:
    return p.read_text(errors="replace") if p.exists() else ""


def _portal_state() -> str | None:
    p = privd_status().get("portal")
    return p and p["state"]


def _portal_sets_empty() -> bool:
    for s in ("portal_probe", "portal_clients", "portal_ips"):
        if "elements" in ns("router", "nft", "list", "set", "inet", "guard", s, check=True).stdout:
            return False
    return "elements" not in ns("router", "nft", "list", "map", "inet", "guard", "portal_dns", check=True).stdout


def _restart_privd() -> None:
    """重启 privd（检测的状态从头来：前面的测试可能刚在这个上联地址上检测过，10 分钟内不会再来一轮）"""
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd", "none")
    ctl("unlock", input=f"{SIM_PASSWORD}\n")


def test_detection_runs_once_when_the_line_is_down():
    """线路不通（出口 VPS-B 停了）：断网保护中，privd 检测一轮，四步按顺序各一次，检测地址看到的是家里的公网地址；
    结论"不需要登录"写进状态和日志（日志里没有地址）。之后 guard 里网页登录的集合都是空的；同一次断网保护中不再检测，
    线路恢复再断（10 分钟以内）也不再检测；已保护时一次都没有"""
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    seen = len(_read(CAPTIVE_LOG))
    try:
        with uplink_capture() as cap:
            _restart_privd()
            wait_state("fail_closed", timeout=60)
            assert wait_until(lambda: _portal_state() == "none", timeout=40), privd_status().get("portal")
            time.sleep(8)  # 同一次断网保护中不该再来一轮
        assert_no_leak(cap)
        assert [k for _, k in cap.portal_probes()] == ROUND, cap.portal_probes()
        assert _read(CAPTIVE_LOG)[seen:].splitlines() == [f"captive apple {HOME_PUBLIC}", f"captive google {HOME_PUBLIC}"]
        log = _read(LOG)  # privd 重启时清空了它
        assert "网页登录检测：不需要登录" in log, log[-2000:]
        assert CAPTIVE_IP not in log and ISP_DNS not in log, "日志里不该有检测用的地址"
        assert _portal_sets_empty()
        assert client_http(timeout=2) is None

        # 线路恢复：已保护时不检测
        sim("start-vps", "b")
        assert wait_until(lambda: (client_http(timeout=1), privd_status()["state"] == "protected")[1], timeout=30)
        with uplink_capture() as cap:
            assert wait_until(lambda: client_http() is not None, timeout=10)
            time.sleep(6)
        assert_no_leak(cap)
        assert not cap.portal_probes(), cap.portal_probes()

        # 10 分钟以内又断：不再检测（上一轮的结论作废，到时间再查）
        subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
        with uplink_capture() as cap:
            assert wait_until(lambda: (client_http(timeout=1), privd_status()["state"] == "fail_closed")[1],
                              timeout=40, interval=0.5)
            time.sleep(8)
        assert_no_leak(cap)
        assert not cap.portal_probes(), cap.portal_probes()
        assert _portal_state() is None
    finally:
        if not pid_alive(RUN_DIR / "vpsb.pid"):
            sim("start-vps", "b")
    assert wait_until(lambda: (client_http(timeout=1), privd_status()["state"] == "protected")[1], timeout=30)
    # 已保护时状态里还留着上一次的结论，但不是"需要登录"：界面不提示
    assert _portal_state() in (None, "none")


ODD_LOG = {
    "dns_loopback": "网页登录检测：上联口没有上游给的 DNS，跳过",
    "own_address": "网页登录检测：检测地址解析到路由器自己用的地址段，按没有回应处理",
    "reset": "网页登录检测：没有回应",
    "timeout": "网页登录检测：没有回应",
}


@pytest.mark.parametrize("case", list(ODD_LOG))
def test_odd_upstream_answers_count_as_no_answer(case):
    """上游的回答不对劲时按"没有回应"处理，不当成需要登录，也不放行上游指的地方（§6.9"怎么检测"）：
    - dns_loopback：DHCP 给的 DNS 是 127.0.0.1：不用它，一个检测的包都不发；
    - own_address：ISP 的 DNS 把两个检测地址都解析到路由器自己的网段网关 10.88.1.1（privportal 连过去就是管理界面）：
      只发了两个 DNS 查询，不向这个地址发请求；
    - reset、timeout：检测地址的 TCP 80 被上游重置、不回应：两个检测地址都试过（只有握手），结论是没有回应。
    四种都是：状态里是 unknown，guard 里网页登录的集合都是空的，日志里没有检测用的地址"""
    up = RUN_DIR / "upstream-dns" / "eth0"
    odd = None
    # 链名不能用 fwd（nft 的关键字）
    rules = {
        "own_address": ("pre", "type nat hook prerouting priority dstnat - 1; policy accept;",
                        'iifname "lan0" udp dport 53 redirect to :5353'),
        "reset": ("gate", "type filter hook forward priority filter - 1; policy accept;",
                  f'iifname "lan0" ip daddr {CAPTIVE_IP} tcp dport 80 reject with tcp reset'),
        "timeout": ("gate", "type filter hook forward priority filter - 1; policy accept;",
                    f'iifname "lan0" ip daddr {CAPTIVE_IP} tcp dport 80 drop'),
    }
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    try:
        if case == "dns_loopback":
            up.write_text("127.0.0.1\n")
        else:
            chain, hook, rule = rules[case]
            text = f"table ip oddans {{\n  chain {chain} {{\n    {hook}\n    {rule}\n  }}\n}}\n"
            r = subprocess.run(["ip", "netns", "exec", "ms-isp", "nft", "-f", "-"], text=True, capture_output=True,
                               check=False, input=text)
            assert r.returncode == 0, r.stderr
        if case == "own_address":
            # 第二个 DNS：两个检测地址都解析到 10.88.1.1。ISP 的 DNS 端口 53 被转到它（上联口上看到的仍是 ISP 的 DNS）
            odd = subprocess.Popen(
                ["ip", "netns", "exec", "ms-isp", "dnsmasq", "--keep-in-foreground", "--no-resolv", "--no-hosts",
                 "--bind-interfaces", "--listen-address=192.168.1.1", "--port=5353", "--pid-file=", "--user=root",
                 "--address=/captive.apple.com/10.88.1.1", "--address=/connectivitycheck.gstatic.com/10.88.1.1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert wait_until(lambda: ns("isp", "dig", "+short", "+time=1", "+tries=1", "-p", "5353", "@192.168.1.1",
                                         "captive.apple.com").stdout.strip() == "10.88.1.1", timeout=10)
        seen = len(_read(CAPTIVE_LOG))
        with uplink_capture() as cap:
            _restart_privd()
            wait_state("fail_closed", timeout=60)
            assert wait_until(lambda: _portal_state() == "unknown", timeout=60), privd_status().get("portal")
        assert_no_leak(cap)
        kinds = [k for _, k in cap.portal_probes()]
        assert kinds == ([] if case == "dns_loopback" else ["dns apple", "dns google"]), cap.portal_probes()
        tcp = [p for p in cap.from_router() if cap.portal_kind(p) == "tcp"]
        assert bool(tcp) == (case in ("reset", "timeout")), len(tcp)
        assert _read(CAPTIVE_LOG)[seen:] == "", "检测地址不该收到请求"
        log = _read(LOG)
        assert ODD_LOG[case] in log, log[-2000:]
        assert "需要网页登录" not in log
        assert CAPTIVE_IP not in log and ISP_DNS not in log and "10.88.1.1" not in log, "日志里不该有检测用的地址"
        assert _portal_sets_empty()
    finally:
        if odd:
            odd.kill()
            odd.wait()
        subprocess.run(["ip", "netns", "exec", "ms-isp", "nft", "delete", "table", "ip", "oddans"],
                       capture_output=True, check=False)
        up.write_text(f"{ISP_DNS}\n")
        if not pid_alive(RUN_DIR / "vpsb.pid"):
            sim("start-vps", "b")
    assert wait_until(lambda: (client_http(timeout=1), privd_status()["state"] == "protected")[1], timeout=30)


def test_privportal_reaches_nothing_outside_a_probe():
    """检测以外的时候 privportal 哪里都连不上：检测地址的 TCP 80、ISP 的 DNS、网站都不行（guard 的 output 链丢掉），
    IPv6 一律不可达（1151 号规则）；上联口上一个它的包都没有"""
    assert _portal_sets_empty()
    with uplink_capture() as cap:
        for url in (f"http://{CAPTIVE_IP}/hotspot-detect.html", f"http://{WEB}/"):
            r = ns("router", *AS_PORTAL, "curl", "--noproxy", "*", "-sS", "-m", "3", "-o", "/dev/null", url)
            assert r.returncode != 0, (url, r.stdout, r.stderr)
        r = ns("router", *AS_PORTAL, "dig", "+tries=1", "+time=2", f"@{ISP_DNS}", "captive.apple.com", "A")
        assert "status: NOERROR" not in r.stdout, r.stdout
    assert_no_leak(cap)
    assert not cap.portal_probes(), cap.portal_probes()
    if HAVE_V6:
        r = ns("router", "ip", "-6", "route", "get", "2001:db8::1", "uid", "1008")
        assert r.returncode != 0 or "unreachable" in r.stdout, r.stdout + r.stderr
