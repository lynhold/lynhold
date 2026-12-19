"""需要网页登录的上联（D114，DESIGN.md §6.9）：登录窗口。

`sim.sh portal on` 在 ISP 一侧装上登录网关（sim/portal.py）：没登录过的 MAC 发往任何地方的 TCP 80 都被转到登录页，
别的转发一律不通（TCP 443 回 RST，`drop` 时不回）。路由器的线路因此不通（断网保护中），检测查出"需要登录"。
用户点"在这台设备上登录"以后，只有那台设备（IPv4 地址 + MAC）的 TCP 和 DNS 直接经上联口出去，换成上联口的源地址；
登录页把路由器上联口的 MAC 记为已登录，下一次检测回"成功"，窗口关掉，线路恢复。

模拟环境里窗口只开 30 秒（`--portal-window-secs`，真机 10 分钟）。
"""

import re
import subprocess
import time

import pytest

from conftest import (
    CAPTIVE_IP, ENTRY, EXIT_MULTI, HOME_PUBLIC, ISP_DNS, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak,
    client_http, client_udp, ctl, dig, ns, pid_alive, privd_status, sim, uplink_capture, wait_state, wait_until,
)
from test_privweb import call, login

pytestmark = pytest.mark.usefixtures("healthy")

CLIENT = "10.88.1.100"
UPLINK_IP = "192.168.1.50"
PORTAL_LOG = RUN_DIR / "portal.log"
WEB_LOG = RUN_DIR / "web.log"
SS = {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}
OTHER = "10.88.1.101"  # 手机临时加的第二个地址：不在窗口里
# 窗口里那台设备经上联口出去的：检测地址（登录页）的 TCP 80、ISP 的 DNS、网站的 443（被登录网关重置）、
# 上联网段里登录页的 8080（非 80 端口的 TCP 也直接出去）
WINDOW = SS | {(CAPTIVE_IP, "tcp", 80), (ISP_DNS, "udp", 53), (WEB, "tcp", 443), (ISP_DNS, "tcp", 8080)}
# 手机上的一个长连接（网站的 /slow 每秒发一行）：收到第一块以后等标准输入的一行，再往连接里写一个字节，读到结束，
# 打印结局（reset：被重置；eof：对方关了；timeout：一直没动静）
LONG_CONN = r"""
import socket, sys
s = socket.create_connection((sys.argv[1], 80), timeout=5)
s.sendall(b"GET /slow HTTP/1.0\r\nHost: x\r\n\r\n")
print("first", len(s.recv(4096)), flush=True)
sys.stdin.readline()
try:
    s.sendall(b"x")
    s.settimeout(8)
    while s.recv(4096):
        pass
    print("eof", flush=True)
except ConnectionResetError:
    print("reset", flush=True)
except socket.timeout:
    print("timeout", flush=True)
"""


def _read(p) -> str:
    return p.read_text(errors="replace") if p.exists() else ""


def _portal() -> dict:
    return privd_status().get("portal") or {}


def _set_text(kind: str, name: str) -> str:
    return ns("router", "nft", "list", kind, "inet", "guard", name, check=True).stdout


def _portal_sets_empty() -> bool:
    return all("elements" not in _set_text("set", s) for s in ("portal_probe", "portal_clients", "portal_ips")) and \
        "elements" not in _set_text("map", "portal_dns")


def _curl(*args: str, timeout: float = 6) -> subprocess.CompletedProcess:
    return ns("client", "curl", "--noproxy", "*", "-sS", "-m", str(timeout), *args, timeout=timeout + 5)


def _restart_privd() -> None:
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd", "none")
    ctl("unlock", input=f"{SIM_PASSWORD}\n")


def start_captive(*args: str) -> dict:
    """ISP 一侧装上登录网关；privd 重启过（检测从头来），等到查出"需要登录"。返回 status.portal"""
    sim("portal", "on", *args)
    _restart_privd()

    def required():
        client_http(timeout=1)  # 有客户端流量，线路检查才做
        return _portal().get("state") == "required"

    assert wait_until(required, timeout=90, interval=1), (privd_status(), _read(RUN_DIR / "privd.log")[-3000:])
    assert privd_status()["state"] == "fail_closed"
    assert _portal()["host"] == "captive.apple.com"
    return _portal()


def stop_captive() -> None:
    """拆掉登录网关、关掉窗口，等线路恢复"""
    sim("portal", "off")
    ctl("portal-done", check=False)
    assert wait_until(lambda: (client_http(timeout=1), privd_status()["state"] == "protected")[1], timeout=60)


@pytest.fixture
def captive(request):
    """ISP 一侧开着登录网关，已经查出"需要登录"（start_captive）。收尾时拆掉网关、等线路恢复"""
    try:
        start_captive(*getattr(request, "param", ()))
        yield
    finally:
        stop_captive()


def test_login_window_end_to_end(captive):
    """查出要登录 → 给手机开窗口 → 手机经 ISP 的 DNS 解析检测地址、看到登录页、登录 → 下一次检测回"成功"，窗口自己关掉，
    线路恢复。窗口里：上联口上的包源地址都是上联口自己的；网站的 443 被登录网关重置；手机缓存的 FakeIP 被路由器重置，
    一个包都不出上联口；UDP（DNS 以外）不通"""
    _login_window_end_to_end(WINDOW)


def _login_window_end_to_end(allowed):
    assert client_http(timeout=2) is None
    fake = dig("client", "@10.88.1.1", "www.site.test")
    assert fake and fake[0].startswith("198.1"), fake
    # FakeIP 的 TTL 是 1 秒：窗口打开以后设备很快重新解析，拿到上游的真实地址
    ans = ns("client", "dig", "+noall", "+answer", "+time=2", "+tries=1", "@10.88.1.1", "www.site.test", "A",
             check=True).stdout.split()
    assert ans[1] == "1" and ans[4].startswith("198.1"), ans
    seen_portal, seen_web = len(_read(PORTAL_LOG)), len(_read(WEB_LOG))
    with uplink_capture(allowed=allowed) as cap:
        r = ctl("portal-open", CLIENT)
        assert r["ok"], r
        p = _portal()
        assert p["window_ip"] == CLIENT and 0 < p["window_secs"] <= 30, p
        mac = ns("client", "cat", "/sys/class/net/c0/address", check=True).stdout.strip().lower()
        assert f"{CLIENT} . {mac}" in _set_text("set", "portal_clients")
        assert CLIENT in _set_text("set", "portal_ips")
        assert ISP_DNS in _set_text("map", "portal_dns")

        # DNS 经 ISP 的 DNS（真实地址，不是 FakeIP）；登录页
        assert dig("client", "@10.88.1.1", "captive.apple.com") == [CAPTIVE_IP]
        page = _curl("http://captive.apple.com/hotspot-detect.html")
        assert page.returncode == 0 and "Hotel WiFi" in page.stdout, page.stdout + page.stderr
        # 手机缓存的 FakeIP：路由器回 RST，马上失败
        t0 = time.monotonic()
        r = _curl(f"http://{fake[0]}/", timeout=5)
        assert r.returncode == 7 and time.monotonic() - t0 < 2, (r.returncode, r.stderr)
        # 网站的 HTTPS：登录网关重置
        r = _curl(f"https://{WEB}/", "-k", timeout=5)
        assert r.returncode != 0
        # 窗口里重新解析网站的名字：经 ISP 的 DNS 拿到真实地址
        assert dig("client", "@10.88.1.1", "www.site.test") == [WEB]
        # DNS 以外的 UDP 不通（QUIC 的 443 也不通，浏览器退回 TCP）
        assert client_udp(timeout=2) is None
        assert client_udp(port=443, timeout=2) is None
        # 非 80 端口的 TCP 也直接出去（上联网段里登录页自己的 8080）
        r = _curl(f"http://{ISP_DNS}:8080/")
        assert r.returncode == 0 and "Hotel WiFi" in r.stdout, r.stdout + r.stderr
        # 窗口只认那台设备的地址加 MAC：同一块网卡上的另一个地址照旧只经隧道（线路不通）
        ns("client", "ip", "addr", "add", f"{OTHER}/24", "dev", "c0", check=True)
        try:
            r = _curl("--interface", OTHER, f"http://{CAPTIVE_IP}/", timeout=4)
            assert r.returncode != 0, r.stdout
        finally:
            ns("client", "ip", "addr", "del", f"{OTHER}/24", "dev", "c0")

        # 登录
        r = _curl("-d", "agree=1", "http://captive.apple.com/login")
        assert r.returncode == 0 and "online" in r.stdout, r.stdout + r.stderr
        assert wait_until(lambda: not _portal().get("window_secs"), timeout=15), _portal()

        def back():
            client_http(timeout=1)
            return privd_status()["state"] == "protected"

        assert wait_until(back, timeout=30, interval=0.5), privd_status()
    assert_no_leak(cap)
    from scapy.all import IP

    assert not [p for p in cap.from_router() if p.haslayer(IP) and p[IP].dst.startswith("198.1")], "FakeIP 出了上联口"
    assert _read(PORTAL_LOG)[seen_portal:].splitlines()[-1] == f"login {UPLINK_IP}"
    assert _portal()["state"] == "none"
    assert _portal_sets_empty()
    assert client_http() == EXIT_MULTI
    assert f"http {HOME_PUBLIC}" not in _read(WEB_LOG)[seen_web:], "网站只该看到出口的地址"
    # 窗口由窗口里的检测（"登录完成"）或者先查通的线路检查（"已保护"）关掉，看哪个先到；两种结局一样
    log = _read(RUN_DIR / "privd.log")
    assert "登录窗口打开" in log and re.search(r"登录窗口关闭：(登录完成|已保护)", log), log[-2000:]
    assert CLIENT not in log and mac not in log, "日志里不该有设备的地址和 MAC"


@pytest.fixture
def own_line():
    """手机指定了线路 c3（D148）。在登录网关装上之前指定，收尾时在它拆掉以后改回去"""
    mac = ns("client", "cat", "/sys/class/net/c0/address", check=True).stdout.strip().lower()
    ctl("device-line", mac, "c3")
    yield mac
    ctl("device-line", mac)


def test_login_window_for_a_device_with_its_own_line(own_line, captive):
    """指定了线路的手机（D148）照样能用登录窗口：窗口里它的包按登录的规则走上联口，不进隧道、不换内部地址；窗口关掉以后
    回到它的线路"""
    assert own_line.replace(":", "").lstrip("0") in _set_text("set", "line_macs")
    # 指定的线路 c3 的入口（REALITY，443）也在白名单里
    _login_window_end_to_end(WINDOW | {(ENTRY[0], "tcp", 443)})
    assert own_line.replace(":", "").lstrip("0") in _set_text("map", "line_src")


@pytest.mark.parametrize("captive", [("sticky",)], indirect=True)
def test_connections_opened_in_the_window_are_reset_after_it_closes(captive):
    """登录网关一直拦着检测地址（检测总回登录页，窗口不会因为检测回"成功"而关）。手机登录以后在窗口里直接连网站、
    开着一个长连接；窗口关掉（用户点"完成"，或者线路先恢复、已保护时自己关）以后，这个连接上手机再发的包被路由器重置，
    一个都不经上联口出去；新连接走加密线路。出口 VPS-B 先停着：登录以后线路也不通，窗口只能由"完成"关掉"""
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    assert ctl("portal-open", CLIENT)["ok"]
    assert wait_until(lambda: dig("client", "@10.88.1.1", "captive.apple.com") == [CAPTIVE_IP], timeout=5)
    r = _curl("-d", "agree=1", "http://captive.apple.com/login")
    assert r.returncode == 0, r.stderr
    conn = subprocess.Popen(["ip", "netns", "exec", "ms-client", "python3", "-I", "-c", LONG_CONN, WEB],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert conn.stdout is not None and conn.stdout.readline().startswith("first"), conn.stderr
        ctl("portal-done")
        assert wait_until(lambda: not _portal().get("window_secs"), timeout=5)
        assert "elements" not in _set_text("set", "portal_clients")
        with uplink_capture() as cap:
            out, err = conn.communicate("go\n", timeout=20)
        assert_no_leak(cap)
    finally:
        if conn.poll() is None:
            conn.kill()
        if not pid_alive(RUN_DIR / "vpsb.pid"):
            sim("start-vps", "b")
    assert out.strip() == "reset", (out, err)

    def back():
        client_http(timeout=1)
        return privd_status()["state"] == "protected"

    assert wait_until(back, timeout=30, interval=0.5), privd_status()
    assert client_http() == EXIT_MULTI


def test_connections_from_before_the_window_are_reset():
    """线路通的时候手机经加密线路开着一个长连接；之后上游要求网页登录（登录网关装上，privd 重启），窗口打开。这个连接上
    手机再发的包带上了登录标记，可它不是在窗口里经上联口建的（没换过源地址）：路由器回重置，一个包都不经上联口出去
    （否则会带着网段的源地址出现在上游的网络上）"""
    conn = subprocess.Popen(["ip", "netns", "exec", "ms-client", "python3", "-I", "-c", LONG_CONN, WEB],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert conn.stdout is not None and conn.stdout.readline().startswith("first"), conn.stderr
        start_captive()
        assert ctl("portal-open", CLIENT)["ok"]
        with uplink_capture(allowed=WINDOW) as cap:
            out, err = conn.communicate("go\n", timeout=20)
        assert_no_leak(cap)
    finally:
        if conn.poll() is None:
            conn.kill()
        stop_captive()
    assert out.strip() == "reset", (out, err)


@pytest.mark.parametrize("captive", [("sticky",)], indirect=True)
def test_window_closes_at_the_deadline(captive):
    """登录网关一直拦着检测地址，窗口里的检测总回登录页。到点（模拟环境 30 秒，真机 10 分钟）窗口自己关掉，
    手机又连不上；状态照旧是需要登录"""
    t0 = time.monotonic()
    assert ctl("portal-open", CLIENT)["ok"]
    assert _curl("http://captive.apple.com/").returncode == 0
    assert wait_until(lambda: not _portal().get("window_secs"), timeout=45, interval=0.5)
    assert 28 < time.monotonic() - t0 < 40
    assert wait_until(lambda: "到时间了" in _read(RUN_DIR / "privd.log"), timeout=10)
    assert wait_until(_portal_sets_empty, timeout=5)
    assert _portal()["state"] == "required" and privd_status()["state"] == "fail_closed"
    r = _curl("http://captive.apple.com/", timeout=4)
    assert r.returncode != 0, r.stdout


def test_window_refused_when_protected_or_without_a_session():
    """线路通（已保护）时开不了窗口（portal_not_needed）；管理界面没有会话时开不了（auth_required）；集合一直是空的"""
    ns("client", "ping", "-c", "1", "-W", "1", "10.88.1.1")
    r = ctl("portal-open", CLIENT, check=False)
    assert r["error"] == "portal_not_needed", r
    r = call("/api/portal_open", "POST", {})
    assert (r["status"], r["json"]) == (401, {"ok": False, "error": "auth_required"}), r
    r = call("/api/portal_open", "POST", {}, cookie=login())
    assert (r["status"], r["json"]["error"]) == (422, "portal_not_needed"), r
    assert _portal_sets_empty()


def test_window_expires_without_privd(captive):
    """privd 死了：集合里的元素带超时，窗口到原定的时间自己消失，手机又连不上了"""
    ctl("portal-open", CLIENT)
    t0 = time.monotonic()
    assert "expires" in _set_text("set", "portal_clients")
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert _curl("http://captive.apple.com/").returncode == 0
    assert wait_until(lambda: "elements" not in _set_text("set", "portal_clients"), timeout=40, interval=1)
    assert time.monotonic() - t0 < 35
    assert "elements" not in _set_text("set", "portal_ips")
    r = _curl("http://captive.apple.com/", timeout=4)
    assert r.returncode != 0, r.stdout
    sim("start-privd", "none")
    ctl("unlock", input=f"{SIM_PASSWORD}\n")


@pytest.mark.parametrize("captive", [("drop",)], indirect=True)
def test_window_refused_for_unknown_devices_and_states(captive):
    """登录网关对 443 不回应（drop）时检测照样查出要登录。邻居表里没有的地址、上联口一侧的地址都开不了窗口"""
    r = ctl("portal-open", "10.88.1.222", check=False)
    assert r["error"] == "portal_no_ipv4", r
    r = ctl("portal-open", "192.168.1.1", check=False)
    assert r["error"] == "portal_no_ipv4", r
    assert _portal_sets_empty()


@pytest.fixture
def unconfigured():
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
    assert privd_status()["state"] == "unconfigured"
    yield
    if privd_status()["unlock_method"] is not None:
        ctl("wipe", input=f"{SIM_PASSWORD}\n")


def test_wizard_asks_for_login_instead_of_plain_dns(unconfigured):
    """首次配置的引导解析：加密 DNS 被登录网关挡着，检测查出要登录，导入返回 portal_login_required，不退回明文 DNS
    （上联口上没有节点名字的查询）。开窗口、登录以后再导入一次：加密 DNS 能用了，照常完成"""
    link = (SIM_DIR / "conf" / "subs" / "domain.txt").read_text().strip()  # vps-a.test:8388
    sim("portal", "on")
    try:
        with uplink_capture(allowed={("9.9.9.9", "tcp", 443), ("149.112.112.112", "tcp", 443)}) as cap:
            r = ctl("import", "--apply", "--bootstrap", link, check=False)
            assert r["error"] == "portal_login_required", r
        assert_no_leak(cap)
        assert [k for _, k in cap.portal_probes()] == ["dns apple", "http apple"], cap.portal_probes()
        from scapy.all import DNSQR

        names = {p[DNSQR].qname for p in cap.from_router() if p.haslayer(DNSQR)}
        assert names == {b"captive.apple.com."}, names
        assert _portal() == {"state": "required", "host": "captive.apple.com"}

        ns("client", "ping", "-c", "1", "-W", "1", "10.88.1.1")  # 手机刚和路由器说过话（打开管理界面就是这样）
        assert ctl("portal-open", CLIENT)["ok"]
        r = _curl("-d", "agree=1", "http://captive.apple.com/login")
        assert r.returncode == 0, r.stderr
        assert wait_until(lambda: _portal().get("state") == "none" and not _portal().get("window_secs"), timeout=15)
        r = ctl("import", "--apply", "--bootstrap", link, check=False)
        assert r["ok"], r
        assert r["import"]["bootstrap"]["method"] == "doh", r
        wait_state("protected", timeout=60)
    finally:
        sim("portal", "off")
