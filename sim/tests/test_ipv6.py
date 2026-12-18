"""IPv6（DESIGN.md §6.2、§6.4）。需要内核开着 IPv6；开发机关了 IPv6 时整个文件跳过。"""

import pytest

from conftest import HAVE_V6, assert_no_leak, client_http, ns, uplink_capture

pytestmark = [
    pytest.mark.skipif(not HAVE_V6, reason="内核没有 IPv6（ipv6.disable=1）"),
    pytest.mark.usefixtures("healthy"),
]


def test_uplink_has_no_ipv6():
    """上联口完全关闭 IPv6：没有地址，不接受路由通告（§6.2）。"""
    out = ns("router", "ip", "-6", "addr", "show", "dev", "eth0").stdout
    assert "inet6" not in out
    assert ns("router", "sysctl", "-n", "net.ipv6.conf.eth0.disable_ipv6").stdout.strip() == "1"


def test_client_gets_ula_and_tunnel_has_ipv6():
    """客户端网段有 ULA，tun-out 也有 IPv6 地址（否则客户端 IPv6 进不了隧道）。"""
    assert "fdaa:bbbb:cccc:1::100" in ns("client", "ip", "-6", "addr").stdout
    assert "fdfe:dcba:9876::1" in ns("router", "ip", "-6", "addr", "show", "dev", "tun-out").stdout


def test_ipv6_rejected_fast_when_line_has_no_ipv6():
    """线路不提供 IPv6 时，客户端的 IPv6 立刻被拒绝（不卡在超时），也不会从上联口出去（§6.4）。"""
    with uplink_capture() as cap:
        r = ns("client", "curl", "-6", "-sS", "-m", "3", "http://[2001:db8::34]/")
        assert r.returncode != 0
        assert "timed out" not in r.stderr, f"应该立刻失败，而不是超时：{r.stderr}"
        assert client_http() is not None, "IPv4 仍然正常"
    assert_no_leak(cap)


def test_ipv6_dns_listener_is_hijacked():
    """客户端用网关的 ULA 地址查 DNS，同样得到 FakeIP。"""
    r = ns("client", "dig", "+short", "+time=2", "+tries=1", "@fdaa:bbbb:cccc:1::1", "site.test")
    assert r.stdout.strip().startswith("198.1"), r.stdout
