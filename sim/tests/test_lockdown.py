"""紧急断网（DESIGN.md §12.2、§7.2）：手机什么都出不去、什么都查不到，但还能拿到地址、打开管理界面，
好把它关掉；它是用户的意思，privd 重启以后照样开着，而且在任何客户端流量能通过之前就生效。

模拟环境的路由器平时不发 DHCP（手机是固定地址）：这里临时在网段 1 上起一个 dnsmasq 的 DHCP，
从手机的命名空间用 scapy 发一个 DISCOVER，看能不能收到 OFFER。
"""

import subprocess
import time

import pytest
import webclient

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_PASSWORD, assert_no_leak, client_http, dig, pid_alive, privd_status, sim, uplink_capture,
    wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

CERT = RUN_DIR / "privweb" / "cert.pem"

DISCOVER = r"""
import sys
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, get_if_hwaddr, mac2str, srp1
conf.checkIPaddr = False
mac = get_if_hwaddr("c0")
p = (Ether(dst="ff:ff:ff:ff:ff:ff", src=mac) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
     / BOOTP(chaddr=mac2str(mac), xid=0x5a5a1234, flags=0x8000) / DHCP(options=[("message-type", "discover"), "end"]))
a = srp1(p, iface="c0", timeout=6, verbose=0)
print("offer" if a is not None and a.haslayer(DHCP) and ("message-type", 2) in a[DHCP].options else "none")
"""


def call(path, method="GET", body=None, cookie=None, **kw):
    return webclient.call(path, method, body, cookie=cookie, pin=webclient.fingerprint(CERT.read_text()), **kw)


def login() -> str:
    r = call("/api/login", "POST", {"password": SIM_PASSWORD})
    assert r["status"] == 200, r
    return r["cookies"][0].split(";")[0].split("=", 1)[1]


def dhcp_offer() -> bool:
    r = subprocess.run(["ip", "netns", "exec", "ms-client", "python3", "-c", DISCOVER], capture_output=True, text=True,
                       timeout=30)
    return r.stdout.strip() == "offer"


@pytest.fixture
def seg1_dhcp():
    """网段 1 上临时的 DHCP 服务器（真机上是 dnsmasq，一直在）"""
    p = subprocess.Popen(["ip", "netns", "exec", "ms-router", "dnsmasq", "--keep-in-foreground", "--port=0",
                          "--no-resolv", "--no-hosts", "--bind-interfaces", "--interface=seg1",
                          "--dhcp-range=10.88.1.150,10.88.1.160,1h", f"--dhcp-leasefile={RUN_DIR}/seg1.leases",
                          "--user=root", "--log-facility=-"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    yield
    p.kill()
    p.wait()


@pytest.fixture
def lockdown_off():
    yield
    if privd_status()["locked"]:
        sim("ctl", "lockdown", "off")


def test_lockdown_keeps_dhcp_and_the_management_page(seg1_dhcp, lockdown_off):
    s = login()
    assert dhcp_offer(), "对照：平时拿得到地址"
    r = call("/api/lockdown", "POST", {"on": True}, cookie=s)
    assert r["status"] == 200, r
    with uplink_capture() as cap:
        assert client_http(timeout=3) is None, "手机出不去"
        assert dig("client", "site.test") == [] and dig("client", "@8.8.8.8", "site.test") == [], "也查不到"
        assert subprocess.run(["ip", "netns", "exec", "ms-client", "ping", "-c", "1", "-W", "1", "10.88.1.1"],
                              capture_output=True).returncode != 0, "路由器本身也 ping 不通"
        assert dhcp_offer(), "还能拿到地址"
        page = call("/")
        assert page["status"] == 200 and "<title>" in page["body"], "还能打开管理界面"
        st = call("/api/status", cookie=s)["json"]["status"]
        assert st["locked"] is True
        assert call("/api/lockdown", "POST", {"on": False}, cookie=s)["status"] == 200, "在页面上关掉"
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    # 断网期间上联口上只有引擎发往入口的包（白名单），没有任何客户端的东西
    assert_no_leak(cap)


def test_lockdown_survives_privd_restart(lockdown_off):
    s = login()
    assert call("/api/lockdown", "POST", {"on": True}, cookie=s)["status"] == 200
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    with uplink_capture() as cap:
        sim("start-privd")
        st = privd_status()
        assert st["locked"] is True, "紧急断网重启以后还开着"
        assert client_http(timeout=3) is None
        s = login()
        assert call("/api/lockdown", "POST", {"on": False}, cookie=s)["status"] == 200
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    assert_no_leak(cap)
    # 关掉也记下来了：再重启一次是开着的网
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd")
    assert privd_status()["locked"] is False and client_http() == EXIT_MULTI
