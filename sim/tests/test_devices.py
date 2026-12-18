"""设备页：在线设备、流量、按 MAC 拉黑（I4，DESIGN.md D131，§7.3、§12.2）。

手机是 ms-client（c0 ↔ 路由器的 wl0，WiFi），电脑是 ms-wired（w0 ↔ 路由器的有线客户端口 lan1）。要验证的是：

- 在线设备、连接方式（WiFi、网线）、IPv4 地址、流量都来自 guard 二层表的动态集合；"当前设备"按请求的对端认；
  视图里只有个数，设备列表（带 MAC）只在 devices 请求里；
- 拉黑：这台设备上不了网、到不了路由器、拿不到 DHCP 地址，同一网段别的设备也到不了它；别的设备照常，引擎不重启；
  取消拉黑马上恢复；
- 不能拉黑正在打开管理界面的设备（device_self，privweb 按 TCP 连接的对端填）；格式不对的条目 device_invalid；
- 名字和拉黑名单加密保存（磁盘上没有明文）、重启以后还在；配置锁着时 blocked_macs 是空的，解锁以后马上写回；
- 审计把被清空的 blocked_macs 写回；在线、流量的集合被清空不算 guard 被改动；
- 日志里没有设备的 MAC、地址、名字。
"""

import json
import subprocess
import time

import pytest
import test_lockdown
import test_wired
from conftest import (
    RUN_DIR,
    SIM_PASSWORD,
    WEB,
    client_http,
    ctl,
    link_mac,
    ns,
    privd_status,
    sim,
    wait_state,
    wait_until,
)
from test_lockdown import call as web_call
from test_lockdown import login as web_login
from test_vault import STATE, _restart_privd
from test_web import login, web
from test_wired import PC, PHONE, as_pc

pytestmark = pytest.mark.usefixtures("healthy")

# 别的测试文件里的 fixture：电脑接在有线客户端口上、口是放开的；网段 1 上临时的 DHCP 服务器
wired = test_wired.wired
seg1_dhcp = test_lockdown.seg1_dhcp

NAME = "Study PC"

DISCOVER = r"""
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, get_if_hwaddr, mac2str, srp1
conf.checkIPaddr = False
mac = get_if_hwaddr("w0")
p = (Ether(dst="ff:ff:ff:ff:ff:ff", src=mac) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
     / BOOTP(chaddr=mac2str(mac), xid=0x5a5a7777, flags=0x8000) / DHCP(options=[("message-type", "discover"), "end"]))
a = srp1(p, iface="w0", timeout=6, verbose=0)
print("offer" if a is not None and a.haslayer(DHCP) and ("message-type", 2) in a[DHCP].options else "none")
"""


def _pc_http(timeout: float = 4) -> str | None:
    r = ns("wired", "curl", "-sS", "-m", str(timeout), f"http://{WEB}/", timeout=timeout + 5)
    return r.stdout.strip() if r.returncode == 0 else None


def _pc_dhcp_offer() -> bool:
    r = ns("wired", "python3", "-W", "ignore", "-c", DISCOVER, timeout=30)
    return r.stdout.strip().splitlines()[-1:] == ["offer"]


def _set(name: str) -> str:
    return ns("router", "nft", "list", "set", "bridge", "guard_br", name).stdout


def _devices(s: str, peer: str | None = PHONE) -> dict:
    req = {"cmd": "devices"}
    if peer:
        req["peer"] = peer
    r = web(req, session=s)
    assert r["ok"], r
    return r["devices"]


def _online(s: str) -> dict:
    return {d["mac"]: d for d in _devices(s)["online"]}


def _device_set(s: str, mac: str, name: str | None = None, blocked: bool = False, peer: str | None = PHONE) -> dict:
    req = {"cmd": "device_set", "mac": mac, "blocked": blocked}
    if name is not None:
        req["name"] = name
    if peer:
        req["peer"] = peer
    return web(req, session=s)


def _clear_devices() -> None:
    for d in ctl("model")["model"].get("devices", []):
        ctl("device-set", d["mac"])
    assert "devices" not in ctl("model")["model"]


@pytest.fixture
def session():
    _clear_devices()
    yield login()
    _clear_devices()


def _log_size() -> int:
    return (RUN_DIR / "privd.log").stat().st_size


def _log_since(offset: int) -> str:
    return (RUN_DIR / "privd.log").read_bytes()[offset:].decode(errors="replace")


@pytest.mark.usefixtures("wired")
def test_online_devices_show_link_address_and_traffic(session):
    """手机（WiFi）和电脑（网线）都在线：连接方式、IPv4 地址、流量；发请求的手机标"当前设备"；流量随着上网增加。
    视图里只有个数"""
    s = session
    phone, pc = link_mac("client", "c0"), link_mac("wired", "w0")
    as_pc()
    assert client_http() is not None
    assert _pc_http() is not None
    on = wait_until(lambda: (x := _online(s)) and {phone, pc} <= set(x) and x, timeout=5)
    assert on, _devices(s)
    assert on[phone]["link"] == "wifi" and on[phone]["ipv4"] == PHONE and on[phone]["this"] is True, on[phone]
    assert on[pc]["link"] == "wired" and on[pc]["ipv4"] == PC and "this" not in on[pc], on[pc]
    assert on[phone]["up"] > 0 and on[phone]["down"] > 0, on[phone]
    before = on[pc]
    for _ in range(3):
        assert _pc_http() is not None
    after = _online(s)[pc]
    assert after["up"] > before["up"] and after["down"] > before["down"], (before, after)
    # 本机管理员（privd ctl）没有对端：没有"当前设备"
    assert all("this" not in d for d in ctl("devices")["devices"]["online"])
    view = ctl("view")["view"]
    assert view["devices_online"] >= 2, view["devices_online"]
    text = json.dumps(view).lower()
    assert phone not in text and pc not in text, "视图里不该有设备的 MAC"


@pytest.mark.usefixtures("wired", "seg1_dhcp")
def test_block_cuts_off_only_that_device_and_unblock_restores(session):
    """拉黑电脑：它上不了网、到不了路由器、拿不到 DHCP 地址，手机也到不了它；手机照常，引擎不重启。
    取消拉黑马上恢复，名字留着；名字也清掉时整条去掉。日志里只有"拉黑了一台"，没有 MAC、地址、名字"""
    s = session
    phone, pc = link_mac("client", "c0"), link_mac("wired", "w0")
    assert _pc_dhcp_offer(), "拉黑以前应该拿得到 DHCP 地址"
    as_pc()
    assert _pc_http() is not None
    assert ns("client", "ping", "-c1", "-W1", PC).returncode == 0
    pid = privd_status()["engine_pid"]
    log0 = _log_size()

    r = _device_set(s, pc.upper(), NAME, blocked=True)
    assert r["ok"], r
    assert pc in _set("blocked_macs")
    assert _pc_http(timeout=3) is None
    assert ns("wired", "ping", "-c1", "-W1", "10.88.1.1").returncode != 0
    assert ns("client", "ping", "-c1", "-W1", PC).returncode != 0
    assert not _pc_dhcp_offer(), "拉黑以后不该拿到 DHCP 地址"
    assert client_http() is not None
    st = privd_status()
    assert st["state"] == "protected" and st["engine_pid"] == pid, st
    d = _devices(s)
    assert pc not in {o["mac"] for o in d["online"]}
    assert d["blocked"] == [{"mac": pc, "name": NAME}], d["blocked"]
    assert phone in {o["mac"] for o in d["online"]}

    r = _device_set(s, pc, NAME, blocked=False)
    assert r["ok"], r
    assert "elements" not in _set("blocked_macs")
    assert wait_until(lambda: _pc_http() is not None, timeout=5)
    assert ns("client", "ping", "-c1", "-W1", PC).returncode == 0
    assert wait_until(lambda: _online(s).get(pc, {}).get("name") == NAME, timeout=5)
    assert ctl("model")["model"]["devices"] == [{"mac": pc, "name": NAME}]
    assert _devices(s)["blocked"] == []
    # 名字也清掉：整条去掉
    assert _device_set(s, pc)["ok"]
    assert "devices" not in ctl("model")["model"]
    assert privd_status()["engine_pid"] == pid

    log = _log_since(log0)
    assert "设备：拉黑了一台" in log and "设备：取消拉黑一台" in log, log
    for secret in (pc, pc.upper(), pc.replace(":", ""), NAME, PC, phone):
        assert secret not in log, f"日志里有 {secret}"


def test_refuses_blocking_the_admin_device_and_bad_entries(session):
    """经 privweb 的请求按 TCP 连接的对端认"当前设备"：标出来，拉黑它回 device_self。格式不对的回 device_invalid"""
    s = session
    phone = link_mac("client", "c0")
    assert client_http() is not None
    r = _device_set(s, phone, blocked=True)
    assert r["error"] == "device_self", r
    ck = web_login()
    r = web_call("/api/devices", "POST", {}, cookie=ck)
    assert r["status"] == 200, r
    me = [d for d in r["json"]["devices"]["online"] if d.get("this")]
    assert [d["mac"] for d in me] == [phone], r["json"]
    r = web_call("/api/device_set", "POST", {"mac": phone, "blocked": True}, cookie=ck)
    assert (r["status"], r["json"]["error"]) == (422, "device_self"), r
    # 改名不受限制（只有拉黑自己不行）
    r = web_call("/api/device_set", "POST", {"mac": phone, "name": "Phone"}, cookie=ck)
    assert r["status"] == 200 and r["json"]["ok"], r
    assert _online(s)[phone]["name"] == "Phone"
    # 请求体严格：多一个字段（例如自己填的 peer）就拒绝
    r = web_call("/api/device_set", "POST", {"mac": phone, "blocked": False, "peer": "10.88.1.5"}, cookie=ck)
    assert r["status"] == 400, r
    for mac in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "00:00:00:00:00:00", "02:00:00:00:00", "zz:00:00:00:00:01"):
        assert _device_set(s, mac, blocked=True)["error"] == "device_invalid", mac
    for name in ("x" * 65, "a\nb"):
        assert _device_set(s, "02:00:00:00:00:99", name)["error"] == "device_invalid", name
    assert ctl("model")["model"]["devices"] == [{"mac": phone, "name": "Phone"}]
    # 不在线的设备也可以先起名字、拉黑（privd ctl，本机管理员）
    r = ctl("device-set", "02:00:00:00:00:99", "--name", "Old tablet", "--blocked")
    assert r["ok"], r
    assert "02:00:00:00:00:99" in _set("blocked_macs")
    assert _devices(s)["blocked"] == [{"mac": "02:00:00:00:00:99", "name": "Old tablet"}]


@pytest.mark.usefixtures("wired")
def test_block_list_is_encrypted_kept_and_empty_while_locked(session):
    """名字和拉黑名单加密保存，磁盘上找不到明文；锁定时 blocked_macs 是空的（客户端本来就上不了网），
    解锁、重启以后写回"""
    s = session
    pc = link_mac("wired", "w0")
    as_pc()
    assert _device_set(s, pc, NAME, blocked=True)["ok"]
    blob = b"".join(p.read_bytes() for p in STATE.rglob("*") if p.is_file())
    for secret in (pc, pc.upper(), pc.replace(":", ""), NAME):
        assert secret.encode() not in blob, f"磁盘上有明文 {secret}"

    ctl("lock")
    wait_state("locked", timeout=10)
    assert wait_until(lambda: "elements" not in _set("blocked_macs"), timeout=5), _set("blocked_macs")
    ctl("unlock", input=f"{SIM_PASSWORD}\n")
    wait_state("protected", timeout=60)
    assert pc in _set("blocked_macs")
    assert _pc_http(timeout=3) is None

    _restart_privd(unlock=True)
    wait_state("protected", timeout=60)
    assert pc in _set("blocked_macs")
    assert _pc_http(timeout=3) is None
    assert ctl("model")["model"]["devices"] == [{"mac": pc, "name": NAME, "blocked": True}]


@pytest.mark.usefixtures("wired")
def test_audit_restores_the_block_list_and_ignores_the_device_sets(session):
    """有人绕过 privd 清空 blocked_macs：审计写回。在线、流量的集合由内核增删，被清空不算 guard 被改动，下一帧重新记上"""
    s = session
    phone, pc = link_mac("client", "c0"), link_mac("wired", "w0")
    as_pc()
    assert _device_set(s, pc, blocked=True)["ok"]
    ns("router", "nft", "flush", "set", "bridge", "guard_br", "blocked_macs", check=True)
    assert wait_until(lambda: pc in _set("blocked_macs"), timeout=5), _set("blocked_macs")
    assert _pc_http(timeout=3) is None

    assert client_http() is not None
    for name in ("dev_seen", "dev_up", "dev_down"):
        ns("router", "nft", "flush", "set", "bridge", "guard_br", name, check=True)
    assert client_http() is not None
    assert wait_until(lambda: phone in _online(s), timeout=5)
    # 审计跑过几轮，状态照旧
    time.sleep(3)
    assert privd_status()["state"] == "protected"


@pytest.mark.parametrize("state", ["line_down", "lockdown", "uplink_down"])
def test_block_and_rename_only_save_in_any_state(session, state):
    """线路断着、紧急断网开着、上联断着时拉黑、改名照样成功：只改了设备的修改只保存、写集合，
    不重启引擎、不做健康检查，状态不变（不会因为线路断着而回滚）"""
    s = session
    mac = "02:00:00:00:00:77"
    route = None
    if state == "line_down":
        subprocess.run(["kill", "-9", (RUN_DIR / "vpsa.pid").read_text().strip()], check=True)

        def down():
            client_http(timeout=1)
            st = privd_status()
            return st["state"] == "fail_closed" and st

        assert wait_until(down, timeout=30, interval=0.5), privd_status()
    elif state == "lockdown":
        ctl("lockdown", "on")
    else:
        route = ns("router", "ip", "route", "show", "table", "100", "default").stdout.strip()
        assert route.startswith("default"), route
        ns("router", "ip", "route", "del", "default", "table", "100", check=True)
        assert wait_until(lambda: not privd_status()["uplink_up"], timeout=30), privd_status()
    try:
        before = privd_status()
        r = _device_set(s, mac, "Tablet", blocked=True)
        assert r["ok"], r
        assert mac in _set("blocked_macs")
        r = _device_set(s, mac, "Tablet 2", blocked=True)
        assert r["ok"], r
        after = privd_status()
        keys = ("state", "reason", "locked", "engine_pid")
        assert [after[k] for k in keys] == [before[k] for k in keys], (before, after)
        assert ctl("model")["model"]["devices"] == [{"mac": mac, "name": "Tablet 2", "blocked": True}]
    finally:
        if state == "line_down":
            sim("start-vps", "a")
        elif state == "lockdown":
            ctl("lockdown", "off")
        elif route:
            ns("router", "ip", "route", "replace", *route.split(), "table", "100")
    wait_state("protected", timeout=60)
