"""策略路由的再读（DESIGN.md §6.3、§7.1 第 6 步；docs/sim-findings.md 发现 31）。

OpenWrt 的 netifd 每次重新加载网络配置（netcfg、WiFi 的平台脚本），都把它按 UCI 安装的规则（1000、1100–1107、
1150–1152、1160–1167、1200）逐条删掉再装回，每条缺几毫秒。审计读到只缺这类规则时，在 1 秒的窗口里再读，读到一次完整的就算过、
记一笔；过了窗口还缺着、或者有重新加载产生不了的问题（多出来的规则、tunnel 表没有兜底、main 表有默认路由），
照旧按 guard 被改动处理。模拟环境里没有 netifd：这里用 ip rule 删掉一条规则、隔一会儿再装回，模拟那个空档。

这些测试换上一个审计间隔短的 privd（AUDIT_MS=100）：模拟环境里一轮审计（等 100 毫秒，加上一轮本身）比规则缺着的
HOLD（0.6 秒）短得多（修正以后的 privd 第一次读到空档都在删掉规则以后 0.2 秒之内），所以缺着的时候审计一定读到
至少一次；HOLD 又比窗口短得多。所以修正之前的 privd 每次都紧急断网，修正以后的每次都保持已保护，而且日志里有那一行
（它也证明审计确实读到了空档）。
"""

import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, HAVE_V6, RUN_DIR, assert_no_leak, client_http, ctl, ns, pid_alive, privd_status, sim, uplink_capture,
    wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("fast_audit", "healthy")

AUDIT_MS = 100
HOLD = 0.6     # 规则缺着的时间：一轮审计的好几倍，比窗口（1 秒）短
WINDOW = 1.0   # privd 的 ROUTING_REREAD_WINDOW
LOG = RUN_DIR / "privd.log"


def _restart_privd(env: dict | None) -> None:
    if pid_alive(RUN_DIR / "privd.pid"):
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    sim("start-privd", env=env)


@pytest.fixture(scope="module")
def fast_audit():
    """审计间隔 100 毫秒的 privd；结束后换回模拟环境默认的（1 秒）"""
    _restart_privd({"AUDIT_MS": str(AUDIT_MS)})
    yield
    _restart_privd(None)


def _log_from(offset: int) -> str:
    return LOG.read_bytes()[offset:].decode(errors="replace")


def _hold(remove: str, restore: str) -> None:
    """在路由器上执行 remove，HOLD 秒以后执行 restore（同一个 shell 里，时间准）"""
    ns("router", "sh", "-ec", f"{remove}; sleep {HOLD}; {restore}", check=True)


# netifd 重新加载时会删掉再装回的规则：删掉、HOLD 秒以后原样装回
GAPS = {
    "v4-1000": ("ip rule del pref 1000", "ip rule add pref 1000 lookup main suppress_prefixlength 0",
                ["v4 1000: from all lookup main suppress_prefixlength 0"]),
    "v4-1150": ("ip rule del pref 1150", "ip rule add pref 1150 uidrange 1001-1006 unreachable",
                ["v4 1150: from all uidrange 1001-1006 unreachable"]),
    "v4-1106": ("ip rule del pref 1106", "ip rule add pref 1106 fwmark 0x4d50 lookup 100",
                ["v4 1106: from all fwmark 0x4d50 lookup 100"]),
    "v4-1200": ("ip rule del pref 1200", "ip rule add pref 1200 lookup 200", ["v4 1200: from all lookup 200"]),
    # 内核里的 WireGuard 的两条和快速通道的一条（D137）
    "v4-1107-and-1152": ("ip rule del pref 1107; ip rule del pref 1152",
                         "ip rule add pref 1152 fwmark 0x4d57 unreachable; ip rule add pref 1107 fwmark 0x4d57 lookup 100",
                         ["v4 1107: from all fwmark 0x4d57 lookup 100", "v4 1152: from all fwmark 0x4d57 unreachable"]),
    "v4-1163": ("ip rule del pref 1163", "ip rule add pref 1163 fwmark 0x4d63 lookup 143",
                ["v4 1163: from all fwmark 0x4d63 lookup 143"]),
    "v6-1160": ("ip -6 rule del pref 1160", "ip -6 rule add pref 1160 fwmark 0x4d60 lookup 140",
                ["v6 1160: from all fwmark 0x4d60 lookup 140"]),
    "v4-1000-and-1200": ("ip rule del pref 1000; ip rule del pref 1200",
                         "ip rule add pref 1200 lookup 200; ip rule add pref 1000 lookup main suppress_prefixlength 0",
                         ["v4 1000: from all lookup main suppress_prefixlength 0", "v4 1200: from all lookup 200"]),
    "v6-1200": ("ip -6 rule del pref 1200", "ip -6 rule add pref 1200 lookup 200", ["v6 1200: from all lookup 200"]),
}


@pytest.mark.parametrize("case", sorted(GAPS))
def test_reload_gap_is_reread_not_an_emergency(case):
    """netifd 重新加载时的空档：规则缺 0.6 秒再装回，审计读到了（日志里有），再读到完整的就算过：不紧急断网，
    上联口没有泄漏，客户端照常。修正之前每次都紧急断网（routing_missing_rule）"""
    if case.startswith("v6") and not HAVE_V6:
        pytest.skip("内核没有 IPv6（ipv6.disable=1）")
    remove, restore, missing = GAPS[case]
    offset = LOG.stat().st_size
    with uplink_capture() as cap:
        _hold(remove, restore)
        seen = wait_until(lambda: "审计：策略路由暂时不完整" in _log_from(offset)
                          or privd_status()["state"] == "emergency", timeout=5, interval=0.1)
        st = privd_status()
        assert st["state"] == "protected", f"规则只缺了 {HOLD} 秒，不该紧急断网：{st}"
        assert seen, f"审计没有读到规则缺着（{HOLD} 秒）的时候：\n{_log_from(offset)}"
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    line = next((ln for ln in _log_from(offset).splitlines() if "审计：策略路由暂时不完整" in ln), "")
    print(line)
    for m in missing:
        assert f"routing_missing_rule: {m}" in line, line
    # 缺着的时间：从第一次读到不完整到读到完整，不超过缺着的时间加上一次再读
    ms = int(line.split("第一次之后 ")[1].split(" 毫秒")[0])
    assert ms < (HOLD + 0.3) * 1000, line


def test_rule_that_stays_missing_triggers_emergency_one_window_later():
    """规则一直不在（真被改了）：照样紧急断网，最多晚一个窗口：删掉以后 AUDIT_MS + 一轮审计 + 窗口 + 一次再读之内，
    这里给 3 秒。日志里记下缺了多久（不短于窗口）。规则恢复以后才能恢复（发现 14 的测试在 test_privd.py）"""
    offset = LOG.stat().st_size
    t0 = time.monotonic()
    ns("router", "ip", "rule", "del", "pref", "1200", check=True)
    try:
        with uplink_capture() as cap:
            st = wait_until(lambda: (s := privd_status())["state"] == "emergency" and s, timeout=10, interval=0.05)
            took = time.monotonic() - t0
            assert st, f"规则一直不在，privd 没有紧急断网：{privd_status()}"
            assert st["reason"] == "routing_missing_rule: v4 1200: from all lookup 200", st
            assert took < 3.0, f"删掉 1200 号规则 {took:.2f} 秒以后才紧急断网"
            assert client_http(timeout=2) is None
        assert_no_leak(cap)
        line = next((ln for ln in _log_from(offset).splitlines() if "审计：策略路由" in ln and "一直不完整" in ln), "")
        assert line, f"日志里没有记下规则缺了多久：\n{_log_from(offset)}"
        assert int(line.split("策略路由 ")[1].split(" 毫秒")[0]) >= WINDOW * 1000, line
        assert ctl("recover", check=False).get("ok") is False, "规则没恢复，不能恢复"
    finally:
        ns("router", "ip", "rule", "add", "pref", "1200", "lookup", "200", check=True)
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI


# 重新加载产生不了的：缺着的时间比窗口短，照样一读到就紧急断网
IMMEDIATE = {
    "extra-rule": ("ip rule add pref 500 lookup 100", "ip rule del pref 500", "routing_unexpected_rule: v4 500:"),
    "rule-changed-in-place": ("ip rule del pref 1200; ip rule add pref 1200 lookup 100",
                              "ip rule del pref 1200; ip rule add pref 1200 lookup 200",
                              "routing_unexpected_rule: v4 1200: from all lookup 100"),
    "no-fallback": ("ip route del unreachable default metric 4096 table 200",
                    "ip route add unreachable default metric 4096 table 200", "routing_no_fallback: v4 table 200"),
    "main-default": ("ip route add default via 192.168.1.1 dev eth0 metric 5", "ip route del default metric 5",
                     "routing_unexpected_route: v4 table main: default via 192.168.1.1"),
    # 快速通道的表（D137）：privd 没有让哪个网段走快速通道时表 140–147 都是空的，IPv6 的一直是空的
    "fast-table": ("ip route add default dev eth0 table 140", "ip route del default table 140",
                   "routing_unexpected_route: v4 table 140: default dev eth0"),
    "v6-fast-table": ("ip -6 route add throw fc00::/18 table 141", "ip -6 route del throw fc00::/18 table 141",
                      "routing_unexpected_route: v6 table 141: throw fc00::/18"),
}


@pytest.mark.parametrize("case", sorted(IMMEDIATE))
def test_changes_a_reload_never_makes_stay_immediate(case):
    """多出来的规则、原地改掉的规则、tunnel 表没有兜底、main 表的默认路由：重新加载不会产生，只出现 0.6 秒（比窗口短）
    也马上紧急断网，不再读"""
    if case.startswith("v6") and not HAVE_V6:
        pytest.skip("内核没有 IPv6（ipv6.disable=1）")
    change, undo, reason = IMMEDIATE[case]
    with uplink_capture() as cap:
        try:
            ns("router", "sh", "-ec", f"{change}; sleep {HOLD}", check=True)
        finally:
            # 不查结果：紧急断网关掉上联口时，内核已经删掉了经它的默认路由
            ns("router", "sh", "-c", undo)
        st = wait_state("emergency", timeout=5)
        assert st["reason"].startswith(reason), st
        assert client_http(timeout=2) is None
    assert_no_leak(cap)
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)


def test_recover_during_a_reload_gap_succeeds():
    """用户点"恢复"时正好碰上 netifd 重新加载的空档：恢复和审计一样再读，读到完整的就恢复。修正之前这一次恢复失败
    （routing_missing_rule），要用户再点一次"""
    ns("router", "nft", "add", "table", "inet", "evil", check=True)
    try:
        wait_state("emergency", timeout=10)
    finally:
        ns("router", "nft", "delete", "table", "inet", "evil", check=True)
    offset = LOG.stat().st_size
    gap = subprocess.Popen(["ip", "netns", "exec", "ms-router", "sh", "-ec",
                            f"ip rule del pref 1000; sleep {HOLD}; "
                            "ip rule add pref 1000 lookup main suppress_prefixlength 0"])
    try:
        assert wait_until(lambda: "\n1000:" not in "\n" + ns("router", "ip", "rule", "show").stdout,
                          timeout=2, interval=0.02), "1000 号规则没有删掉"
        r = ctl("recover", check=False)
    finally:
        assert gap.wait(timeout=10) == 0
    assert r.get("ok") is True, f"恢复时规则只缺了 {HOLD} 秒，不该失败：{r}"
    assert "恢复：策略路由暂时不完整（routing_missing_rule: v4 1000:" in _log_from(offset), _log_from(offset)
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI
