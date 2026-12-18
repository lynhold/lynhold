"""privd 守护进程（DESIGN.md §11.1、§11.3、§8.2、§7.1 第 6 步）。"""

import copy
import json
import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_DIR, assert_no_leak, clash_select, client_http, ctl, ns, pid_alive, privd_status,
    selector_now, sim, uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

BASE = json.loads((SIM_DIR / "model.json").read_text())


def _apply(model: dict) -> dict:
    path = RUN_DIR / "candidate.json"
    path.write_text(json.dumps(model))
    return ctl("apply", str(path), check=False)


def test_status_reports_protected_line_and_exit_ip():
    """总览要回答三件事（§12.1）：安全吗、通吗、从哪出去。"""
    st = privd_status()
    assert st["state"] == "protected"
    assert st["line"] == "c2"
    assert st["exit_ip"] == EXIT_MULTI, "出口 IP 校验（§8.2）应该看到出口 VPS"


def test_tun_device_only_for_engine_group():
    """/dev/net/tun 只给引擎的组读写（发现 15）：引擎能接上 tun-out，其他服务用户（例如 privparse）打不开。"""
    import os
    import stat

    st = os.stat("/dev/net/tun")
    assert stat.S_IMODE(st.st_mode) == 0o660 and st.st_gid == 1001 and st.st_uid == 0, oct(st.st_mode)
    probe = "import sys\ntry:\n open('/dev/net/tun','rb+')\nexcept PermissionError:\n sys.exit(3)\n"
    r = subprocess.run(["setpriv", "--reuid=1005", "--regid=1005", "--clear-groups", "python3", "-I", "-c", probe],
                       capture_output=True, text=True)
    assert r.returncode == 3, f"privparse 的用户不应该能打开 /dev/net/tun：{r.stdout}{r.stderr}"


def test_uplink_address_modes():
    """上联口的地址方式（D75）：手动地址生效前先用 ARP 探测，被占用就拒绝、什么都不改；
    配置里的上联口必须是这个平台上的。"""
    try:
        m = copy.deepcopy(BASE)
        m["uplink_addr"] = {"eth0": {"mode": "static", "address": "192.168.1.1/24", "gateway": "192.168.1.254"}}
        with uplink_capture() as cap:
            r = _apply(m)
            assert r["ok"] is False and r["error"].startswith("uplink_address_in_use"), r
            assert not r.get("rolled_back") and r["status"]["state"] == "protected"
            assert client_http() == EXIT_MULTI
        assert_no_leak(cap)  # 探测只发 ARP
        # 自己正在用的地址不算冲突
        m["uplink_addr"] = {"eth0": {"mode": "static", "address": "192.168.1.50/24", "gateway": "192.168.1.1"}}
        assert _apply(m)["ok"] is True
        assert ctl("model")["model"]["uplink_addr"]["eth0"]["mode"] == "static"

        m["uplink_addr"] = {"eth0": {"mode": "static", "address": "192.168.1.50/24", "gateway": "10.0.0.1"}}
        r = _apply(m)
        assert r["error"] == "invalid_model" and "uplink_static_invalid" in {i["code"] for i in r["issues"]}
        m = copy.deepcopy(BASE)
        m["uplinks"] = ["eth7"]
        assert _apply(m)["error"].startswith("uplink_not_on_platform")
    finally:
        assert _apply(BASE)["ok"] is True
    assert "uplink_addr" not in ctl("model")["model"]
    assert privd_status()["uplink_up"] is True


PPPOE_FRAMES = r"""
import errno, json, struct
from scapy.all import Ether, IP, IPv6, IPOption, TCP, UDP, Raw, sendp, conf, get_if_hwaddr
conf.verb = 0
ENTRY, WEB = "198.51.100.10", "93.184.216.34"
PPP = "100.64.1.2"  # ppp-eth0 的地址（测试自己建的那个网卡）
MAC = get_if_hwaddr("eth0")

def sess(proto, payload):
    body = struct.pack("!H", proto) + bytes(payload)
    return Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff", type=0x8864) / Raw(struct.pack("!BBHH", 0x11, 0, 0x11, len(body)) + body)

frames = {
    "discovery": Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff", type=0x8863) / Raw(struct.pack("!BBHH", 0x11, 0x09, 0, 0)),
    "lcp": sess(0xc021, b"\x09\x01\x00\x08abcd"),
    "entry_tcp": sess(0x0021, IP(src=PPP, dst=ENTRY) / TCP(dport=8388, flags="S")),
    "entry_udp": sess(0x0021, IP(src=PPP, dst=ENTRY) / UDP(dport=8388) / b"x"),
    "web": sess(0x0021, IP(src=PPP, dst=WEB) / TCP(dport=80, flags="S")),
    "entry_other_port": sess(0x0021, IP(src=PPP, dst=ENTRY) / TCP(dport=22, flags="S")),
    "ip_options": sess(0x0021, IP(src=PPP, dst=ENTRY, options=[IPOption(b"\x01\x01\x01\x01")]) / TCP(dport=8388, flags="S")),
    "fragment": sess(0x0021, IP(src=PPP, dst=ENTRY, frag=10, proto=6) / Raw(bytes(TCP(dport=8388)))),
    # 源地址不是 ppp 网卡的（发现 26）：tun-out 的、物理口自己的（它不属于这个拨号会话）
    "entry_tun_src": sess(0x0021, IP(src="172.19.0.1", dst=ENTRY) / TCP(dport=8388, flags="S")),
    "entry_eth_src": sess(0x0021, IP(src="192.168.1.50", dst=ENTRY) / TCP(dport=8388, flags="S")),
    "ipv6": sess(0x0057, IPv6(dst="2001:db8::1") / UDP(dport=8388)),
    "compressed_proto": Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff", type=0x8864)
        / Raw(struct.pack("!BBHH", 0x11, 0, 0x11, 41) + b"\x21" + bytes(IP(dst=ENTRY) / TCP(dport=8388, flags="S"))),
}
out = {}
for name, f in frames.items():
    try:
        sendp(f, iface="eth0")
        out[name] = "sent"
    except OSError as e:
        assert e.errno == errno.ENOBUFS, e
        out[name] = "blocked"
print(json.dumps(out))
"""


def test_pppoe_frames_filtered_at_nic():
    """拨号时网卡层要放行 PPPoE 帧，但按帧里面的目的地址、协议、端口和源地址过滤（D75、§7.4、发现 26）。
    root 用原始套接字自己拼 PPPoE 帧：只有发现阶段、链路控制、从 ppp 网卡的地址发往入口的 IPv4 能出去；
    别的目的地、别的端口、带选项的 IP 头、分片、IPv6、压缩了协议号的帧，源地址是 tun-out 或物理口自己的
    都被丢弃。不拨号时一个都出不去。模拟环境没有拨号：测试自己建一个叫 ppp-eth0 的网卡、给它一个地址，
    privd 把它当作拨号拿到的地址。"""
    def send() -> dict:
        r = ns("router", "python3", "-c", PPPOE_FRAMES, timeout=60)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    allowed = {"discovery", "lcp", "entry_tcp", "entry_udp"}
    try:
        m = copy.deepcopy(BASE)
        m["uplink_addr"] = {"eth0": {"mode": "pppoe", "username": "u", "password": "p"}}
        assert _apply(m)["ok"] is True  # 模拟环境没有拨号脚本：只是集合按拨号填好
        assert '"eth0"' in ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_pppoe").stdout
        assert "ppp-eth0" in ns("router", "nft", "list", "set", "inet", "guard", "uplink_ifaces").stdout
        ns("router", "ip", "link", "add", "ppp-eth0", "type", "veth", "peer", "name", "ppp-peer", check=True)
        ns("router", "ip", "addr", "add", "100.64.1.2/32", "dev", "ppp-eth0", check=True)
        ns("router", "ip", "link", "set", "ppp-eth0", "up", check=True)
        nd_pppoe_src = lambda: ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_pppoe_src").stdout
        assert wait_until(lambda: '0x64400102 . "eth0"' in nd_pppoe_src(), timeout=10), nd_pppoe_src()
        assert "100.64.1.2" not in ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_src").stdout
        with uplink_capture(pppoe=True, router_ips={"192.168.1.50", "100.64.1.2"}) as cap:
            got = send()
        assert {k for k, v in got.items() if v == "sent"} == allowed, got
        assert_no_leak(cap)
        seen = [p for p in cap.from_router() if p.type in (0x8863, 0x8864)]
        assert len(seen) == len(allowed), [p.summary() for p in seen]
    finally:
        ns("router", "ip", "link", "del", "ppp-eth0")
        assert _apply(BASE)["ok"] is True
    assert wait_until(lambda: "elements" not in ns("router", "nft", "list", "set", "netdev", "guard_nd",
                                                   "nd_pppoe_src").stdout, timeout=10)
    # 不拨号：集合是空的，PPPoE 帧一个都出不去
    assert "elements" not in ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_pppoe").stdout
    with uplink_capture() as cap:
        got = send()
    assert set(got.values()) == {"blocked"}, got
    assert_no_leak(cap)


def test_route_that_bypasses_tunnel_triggers_emergency():
    """路由被改（复核发现）：tunnel 表里多一条经上联口的路由、main 表里出现默认路由、0 号优先级上多一条规则，
    审计都按 guard 被改动处理。"""
    cases = [
        (["ip", "route", "add", "8.8.4.4", "via", "192.168.1.1", "dev", "eth0", "table", "200"],
         ["ip", "route", "del", "8.8.4.4", "table", "200"], "routing_unexpected_route"),
        (["ip", "route", "add", "default", "via", "192.168.1.1", "dev", "eth0", "metric", "5"],
         ["ip", "route", "del", "default", "metric", "5"], "routing_unexpected_route"),
        (["ip", "rule", "add", "pref", "0", "lookup", "100"],
         ["ip", "rule", "del", "pref", "0", "lookup", "100"], "routing_unexpected_rule"),
    ]
    for add, undo, code in cases:
        ns("router", *add, check=True)
        try:
            with uplink_capture() as cap:
                st = wait_state("emergency", timeout=10)
                assert st["reason"].startswith(code), (add, st)
                assert client_http(timeout=2) is None
            assert_no_leak(cap)
        finally:
            ns("router", *undo)
        assert ctl("recover")["ok"] is True
        wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI


def test_invalid_model_is_rejected_without_changes():
    """非法的数据模型在第 1 步就被拒绝，返回错误码；当前配置和网络不受影响。"""
    bad = copy.deepcopy(BASE)
    bad["exit_mode"]["active"] = "missing"
    bad["nodes"][0]["addresses"] = ["127.0.0.1"]
    r = _apply(bad)
    assert r["ok"] is False and r["error"] == "invalid_model"
    codes = {i["code"] for i in r["issues"]}
    assert {"active_chain_missing", "node_address_invalid"} <= codes
    assert ctl("model")["model"] == ctl("model")["model"]  # 读得出来
    assert ctl("model")["model"]["exit_mode"]["active"] == "c2"
    assert client_http() == EXIT_MULTI


def test_broken_line_rolls_back():
    """新配置让线路不通（出口 VPS 的密码错了）：健康检查失败，自动回滚到原来的配置（§11.3 第 7 步）。
    整个过程中上联口没有明文，回滚后照常可用，磁盘上的配置没有变。"""
    broken = copy.deepcopy(BASE)
    vpsb = next(n for n in broken["nodes"] if n["id"] == "vpsb")
    vpsb["password"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    before = (RUN_DIR / "state" / "config.enc").read_bytes()
    with uplink_capture() as cap:
        r = _apply(broken)
        assert r["ok"] is False and r["error"] == "health_check_failed" and r["rolled_back"] is True, r
        assert r["status"]["state"] == "protected", r
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    assert (RUN_DIR / "state" / "config.enc").read_bytes() == before, "回滚后磁盘上的配置不应该变"


def test_applied_model_persists_across_privd_restart():
    """应用成功的配置加密写进磁盘（保留上一代）；privd 重启并解锁后载入它。"""
    new = copy.deepcopy(BASE)
    new["exit_mode"]["active"] = "c3"
    r = _apply(new)
    assert r["ok"] is True, r
    assert r["status"]["line"] == "c3"
    state = RUN_DIR / "state"
    assert (state / "config.enc").exists() and (state / "config.enc.1").exists()
    try:
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
        sim("start-privd")
        st = privd_status()
        assert st["line"] == "c3" and st["state"] == "protected"
        assert client_http() == EXIT_MULTI
    finally:
        assert _apply(BASE)["ok"] is True


def test_engine_dies_with_privd():
    """privd 死了，引擎也跟着停（没有人看管的引擎不该继续跑），客户端断网；privd 重启后恢复。"""
    engine = (RUN_DIR / "router-singbox.pid").read_text().strip()
    with uplink_capture() as cap:
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
        assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5), \
            f"引擎 {engine} 应该随 privd 一起退出"
        assert client_http(timeout=2) is None
        sim("start-privd")
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)


def test_tampered_selector_is_restored():
    """有人绕过 privd 改了引擎的选择器：审计发现后改回来（§8.2）。"""
    clash_select("seg1", "c1.h1")
    assert wait_until(lambda: selector_now("seg1") == "c2.h2", timeout=10)
    assert privd_status()["state"] == "protected"


def test_unknown_nft_table_triggers_emergency():
    """出现不认识的 nft 表（§7.1 第 6 步）：privd 断网，直到人工恢复。"""
    ns("router", "nft", "add", "table", "inet", "evil", check=True)
    try:
        with uplink_capture() as cap:
            st = wait_state("emergency", timeout=10)
            assert st["reason"].startswith("guard_unknown_table"), st
            assert client_http(timeout=2) is None
            assert privd_status()["engine_pid"] is None, "紧急状态下引擎应该停掉"
        assert_no_leak(cap)
        assert ctl("recover", check=False).get("ok") is False, "陌生的表还在，不能恢复"
    finally:
        ns("router", "nft", "delete", "table", "inet", "evil")
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI


def test_missing_policy_rule_triggers_emergency():
    """策略路由被改（例如 OpenWrt 的 netifd 重启时清空了规则，docs/sim-findings.md 发现 14）：
    privd 按 guard 被改动处理，断网，规则恢复后才能恢复。"""
    ns("router", "ip", "rule", "del", "pref", "1200", check=True)
    try:
        with uplink_capture() as cap:
            st = wait_state("emergency", timeout=10)
            assert st["reason"].startswith("routing_missing_rule"), st
            assert client_http(timeout=2) is None
        assert_no_leak(cap)
        assert ctl("recover", check=False).get("ok") is False, "规则没恢复，不能恢复"
    finally:
        ns("router", "ip", "rule", "add", "pref", "1200", "lookup", "200", check=True)
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI
    # 多出来的规则同样不行：把所有流量送进 uplink 表
    ns("router", "ip", "rule", "add", "pref", "500", "lookup", "100", check=True)
    try:
        st = wait_state("emergency", timeout=10)
        assert st["reason"].startswith("routing_unexpected_rule"), st
        assert client_http(timeout=2) is None
    finally:
        ns("router", "ip", "rule", "del", "pref", "500", check=True)
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)


def test_audit_restores_tampered_whitelist():
    """有人往白名单里加了一条：审计按期望状态重新下发集合，把它去掉。"""
    ns("router", "nft", "add", "element", "inet", "guard", "sb_entry", "{ 93.184.216.34 . tcp . 80 }", check=True)
    assert wait_until(
        lambda: "93.184.216.34" not in ns("router", "nft", "list", "set", "inet", "guard", "sb_entry").stdout,
        timeout=10,
    )
