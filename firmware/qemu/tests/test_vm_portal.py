"""真固件上需要网页登录的上联（D114，DESIGN.md §6.9）。

ISP 一侧装上模拟环境的登录网关（`sim.sh portal on`，sim/portal.py）：没登录过的 MAC 发往任何地方的 TCP 80 都被转到
登录页，别的转发一律不通。线路因此不通，privd 在断网保护中检测，查出需要登录；给手机开登录窗口，手机经 ISP 的 DNS
解析检测地址、看到登录页、登录；下一次检测成功，窗口关掉，线路恢复。

模拟环境（sim/tests/test_portal*.py）把逻辑测全了。这里看只有真固件才有的几样：
- OpenWrt 的 6.12 内核上，guard 在出口按标记换源地址（窗口里手机的包离开上联口时源地址是上联口自己的）；
- 策略路由 1105、1106 和 1151（/etc/init.d/guard 装的）；
- udhcpc 的钩子记下的上游 DNS（/var/run/mask/upstream-dns），窗口里手机的 DNS 转给它；
- 检测用户 privportal（uid 1008）和它的规则，固件里的 privd 带的参数。
"""

from __future__ import annotations

import re

import pytest

from conftest import PASSWORD, RUN_DIR, ensure_dhcp, simconf, vm_model

CAPTIVE_IP = simconf.CAPTIVE_IP
ISP_DNS = simconf.ISP_DNS
SS = {(simconf.ENTRY[0], "tcp", simconf.ENTRY[1]), (simconf.ENTRY[0], "udp", simconf.ENTRY[1])}
# 窗口里经上联口出去的：检测地址的 TCP 80（登录页）、ISP 的 DNS；检测本身也是这两样
WINDOW = SS | {(CAPTIVE_IP, "tcp", 80), (ISP_DNS, "udp", 53)}
PORTAL_LOG = RUN_DIR / "portal.log"


def _client_ip() -> str:
    out = simconf.ns("client", "ip", "-4", "-o", "addr", "show", check=True).stdout
    return next(ln.split()[3].split("/")[0] for ln in out.splitlines() if " 10.88.1." in ln)


def _addrs(vm, dev: str) -> set[str]:
    out = vm.con.run(f"ip -4 -o addr show dev {dev}")[0]
    return {ln.split()[3].split("/")[0] for ln in out.splitlines() if " inet " in ln}


def _portal(vm) -> dict:
    return vm.status().get("portal") or {}


def _curl(*args: str, timeout: float = 8):
    return simconf.ns("client", "curl", "--noproxy", "*", "-sS", "-m", str(timeout), *args, timeout=timeout + 5)


def _privd_log(vm) -> str:
    return vm.sh("logread | grep -E 'privd' | tail -40")


def enter_portal(vm) -> None:
    """ISP 一侧装上登录网关；privd 重启（检测从头来；口令模式时解锁），等到查出需要登录"""
    simconf.sim("portal", "on")
    old = vm.sh("pidof privd").split()
    vm.sh("/etc/init.d/privd restart")
    # procd 发了信号就返回，旧的 privd 退出前还要保存时间（D136），这一两秒里它还在回答：先等它退出
    gone = lambda: all(vm.rc(f"[ -d /proc/{p} ]") != 0 for p in old)  # noqa: E731
    assert simconf.wait_until(gone, timeout=60, interval=1), vm.sh("logread | grep -E 'privd' | tail -20")
    # 套接字文件在重启时还是旧的那个：等到新的 privd 回答
    st = simconf.wait_until(lambda: vm.ctl("status", check=False).get("status"), timeout=90, interval=1)
    assert st, vm.sh("logread | grep -E 'privd|guard' | tail -20")
    if st["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)

    def required():
        simconf.client_http(timeout=1)  # 有客户端流量，线路检查才做
        return _portal(vm).get("state") == "required"

    assert simconf.wait_until(required, timeout=180, interval=2), (vm.ctl("status", check=False), _privd_log(vm))
    assert vm.status()["state"] == "fail_closed"


def leave_portal(vm) -> None:
    """拆掉登录网关、关掉窗口，等线路恢复"""
    simconf.sim("portal", "off")
    vm.ctl("portal-done", check=False)
    def protected():
        simconf.client_http(timeout=1)
        return (vm.ctl("status", check=False).get("status") or {}).get("state") == "protected"

    assert simconf.wait_until(protected, timeout=180, interval=2), vm.ctl("status", check=False)


def login_window(vm, dev: str, mac: str) -> None:
    """已经查出需要登录（上联口 dev，MAC 是 mac）：给手机开窗口 → 手机经 ISP 的 DNS 解析检测地址、看到登录页、登录 →
    下一次检测成功，窗口自己关掉，线路恢复。整个过程上联口上只有入口、检测地址的 TCP 80 和 ISP 的 DNS，源地址都是
    上联口自己的（真内核上的出口换源地址），没有一个网段地址、FakeIP；日志里没有手机的地址和 MAC"""
    client = _client_ip()
    assert _portal(vm)["host"] == "captive.apple.com"
    rules = vm.sh("ip rule show")
    assert "1105:" in rules and "1106:" in rules and "1151:" in rules, rules
    assert vm.rc(f"[ -s /var/run/mask/upstream-dns/{dev} ]") == 0, vm.sh("ls -l /var/run/mask/upstream-dns/")
    own = _addrs(vm, dev)
    seen = len(PORTAL_LOG.read_text()) if PORTAL_LOG.exists() else 0
    with simconf.uplink_capture(allowed=WINDOW, router_mac=mac, router_ips=own) as cap:
        r = vm.ctl("portal-open", client)
        assert r.get("ok"), r
        p = _portal(vm)
        assert p["window_ip"] == client and p["window_secs"] > 0, p
        sets = vm.sh("nft list set inet guard portal_clients; nft list map inet guard portal_dns")
        assert client in sets and ISP_DNS in sets, sets

        assert simconf.dig("client", "@10.88.1.1", "captive.apple.com") == [CAPTIVE_IP]
        page = _curl("http://captive.apple.com/")
        assert page.returncode == 0 and "Hotel WiFi" in page.stdout, (page.returncode, page.stderr)
        done = _curl("-d", "agree=1", "http://captive.apple.com/login")
        assert done.returncode == 0 and "You are online" in done.stdout, (done.returncode, done.stderr)

        # 窗口开着时手机的 TCP 本来就直接出去：先不发别的，等窗口里的检测查到登录完成、关掉窗口
        assert simconf.wait_until(lambda: "window_secs" not in _portal(vm), timeout=60, interval=1), \
            (vm.ctl("status", check=False), _privd_log(vm))
        # 状态里窗口没了的时候，guard 已经不放行这台手机（docs/sim-findings.md 发现 48：以前状态先变、集合后写，
        # 中间手机的连接仍直接出去）。先马上发一个客户端请求（那一次泄漏就是这样触发的，抓包查它），再看集合
        simconf.client_http(timeout=1)
        clients = vm.sh("nft list set inet guard portal_clients")
        assert "elements" not in clients, clients

        def back():
            simconf.client_http(timeout=1)  # 有客户端流量，线路检查才做
            return _portal(vm).get("state") == "none" and vm.status()["state"] == "protected"

        assert simconf.wait_until(back, timeout=120, interval=2), (vm.ctl("status", check=False), _privd_log(vm))
    simconf.assert_no_leak(cap)
    from scapy.all import IP

    assert not [q for q in cap.from_router() if q.haslayer(IP) and q[IP].dst.startswith("198.1")], "FakeIP 出了上联口"
    assert PORTAL_LOG.read_text()[seen:].split()[-2:] == ["login", next(iter(own))], PORTAL_LOG.read_text()[seen:]
    sets = vm.sh("nft list set inet guard portal_clients; nft list set inet guard portal_ips; "
                 "nft list set inet guard portal_probe; nft list map inet guard portal_dns")
    assert "elements" not in sets, sets
    assert simconf.wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2)
    phone_mac = simconf.ns("client", "cat", "/sys/class/net/c0/address", check=True).stdout.strip().lower()
    log = vm.sh("logread | grep -E 'privd' | tail -300")
    assert "登录窗口打开" in log and re.search(r"登录窗口关闭：(登录完成|已保护)", log), log
    assert client not in log and phone_mac not in log.lower(), "日志里不该有手机的地址和 MAC"


@pytest.fixture
def pvm(vm):
    """已保护的虚拟机（口令模式、模拟环境的标准配置），经网线上联；已经查出需要登录。收尾时拆掉网关、等线路恢复"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    try:
        enter_portal(vm)
        yield vm
    finally:
        leave_portal(vm)


def test_login_window_over_the_wired_uplink(pvm):
    """网线上联（eth1）。WiFi 上联的一遍在 test_wifi_hwsim.py 的 test_wifi_uplink 里"""
    login_window(pvm, "eth1", pvm.wan_mac)
