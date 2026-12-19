"""真固件上的核心测试（§15）：上联口全程抓包，覆盖首次开机、写入配置、DNS 接管、
引擎被 kill -9、DHCP 续租、重启后锁定、设备绑定模式、手动地址、拨号（PPPoE）、guard 文件损坏、
登录和会话的边界（§12.3）、紧急清除之后首次配置的引导解析（D76）、设备密钥在 TPM 里（D81，TIS 和 CRB 两种接口，D82）。
按文件里的顺序执行，共用一台虚拟机。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time

import pytest

from conftest import (
    CLIENT_PORT, DEVICE_KEY_SLOTS, ENGINE_PID, FACTORY_WAN_MAC, HAS_TPM, PASSWORD, PHONE_NET_SEEN, REPO, VM_DIR,
    assert_no_leak_across_mac, ensure_dhcp, isp_leases, needs_tpm, sim_ca, simconf,
    tpm_inspect, tpm_nv_indices, vm_model, wait_phone_addrs_settle,
)
import importlib.util

# 经真的 TLS 访问管理界面的小客户端（和模拟环境的测试共用）
_spec = importlib.util.spec_from_file_location("webclient", REPO / "sim" / "tests" / "webclient.py")
webclient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webclient)
# 在手机的浏览器里跑管理界面的流程（和模拟环境的 test_ui_e2e.py 共用）
_spec = importlib.util.spec_from_file_location("ui_runner", REPO / "sim" / "tests" / "ui_runner.py")
ui_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ui_runner)

EXIT_MULTI = simconf.EXIT_MULTI
HOME_PUBLIC = simconf.HOME_PUBLIC
WEB = simconf.WEB
RUN_DIR = simconf.RUN_DIR
client_http = simconf.client_http
dig = simconf.dig
wait_until = simconf.wait_until
assert_no_leak = simconf.assert_no_leak


def uplink_ips(vm) -> set[str]:
    """虚拟机上联口（eth1，拨号时还有 ppp-eth1）此刻的 IPv4 地址。关着机时没有（开机以后从 DHCPACK 认出来）"""
    if vm.con is None:
        return set()
    out = vm.con.run("ip -4 -o addr show dev eth1; ip -4 -o addr show dev ppp-eth1 2>/dev/null")[0]
    return {ln.split()[3].split("/")[0] for ln in out.splitlines() if " inet " in ln}


def capture(vm, allowed=None, pppoe=False, also=()):
    """上联口抓包。源地址按抓包开始时上联口的地址查，之后 ISP 用 DHCP 或 IPCP 给的新地址从抓包里认出来；
    手动地址这种抓包里看不出来的，由测试用 also 给出"""
    return simconf.uplink_capture(allowed=allowed, router_mac=vm.wan_mac, pppoe=pppoe,
                                  router_ips=uplink_ips(vm) | set(also))


def dhcp_requests(cap) -> list:
    from scapy.all import BOOTP, DHCP

    return [p for p in cap.from_router() if p.haslayer(BOOTP) and p.haslayer(DHCP)]


def dhcp_option_names(pkt) -> set[str]:
    from scapy.all import DHCP

    return {o[0] for o in pkt[DHCP].options if isinstance(o, tuple)}


ULA_SEG1 = "fdaa:bbbb:cccc:1::1/64"  # sim/model.json 的 ula_prefix 下网段 1 的网关地址


def assert_dhcp_clean(cap) -> None:
    """DHCP 请求不带主机名（option 12）和 vendor class（option 60）（§6.2、§15）；
    client id（option 61）就是 MAC 本身，不是另外保存的固定标识（D74）。"""
    from scapy.all import DHCP

    reqs = dhcp_requests(cap)
    assert reqs, "抓包里没有虚拟机的 DHCP 请求"
    for p in reqs:
        names = dhcp_option_names(p)
        assert "hostname" not in names, f"DHCP 请求带了主机名：{p[0].show(dump=True)}"
        assert "vendor_class_id" not in names, f"DHCP 请求带了 vendor class：{p[0].show(dump=True)}"
        cid = next((o[1] for o in p[DHCP].options if isinstance(o, tuple) and o[0] == "client_id"), None)
        want = b"\x01" + bytes.fromhex(p.src.replace(":", ""))
        assert cid in (None, want), f"client id 应该跟着 MAC 走：{cid!r}"


def assert_no_identifiers_stored(vm) -> None:
    """存储里没有上联 MAC、DUID、ULA 前缀这些固定标识（D74）。"""
    assert vm.rc("uci -q get network.wanmac.macaddr") == 1
    assert vm.rc("uci -q get network.globals.dhcp_default_duid") == 1
    assert vm.rc("grep -q ula_prefix /etc/config/network") == 1
    assert vm.sh("uci get network.wan.sendclientid") == "hardware"
    mac = vm.mac()
    for pat in (mac, mac.replace(":", "")):
        assert not vm.stored(pat), f"存储里找到了上联 MAC {pat}"


def non_isp_frames(cap) -> list:
    """ISP 路由器以外的任何设备发出的帧（不管源 MAC 是什么）。"""
    return [p for p in cap.packets if p.src.lower() != cap.isp_mac]


# ---------------- 首次开机 ----------------

def test_first_boot_wire(vm):
    """从上电开始：上联口上只有 ARP 和 DHCP，第一个包起就是随机 MAC，DHCP 不带主机名和 vendor class。"""
    cap = vm.boot_capture
    srcs = {p.src.lower() for p in cap.packets}
    assert FACTORY_WAN_MAC not in srcs, "出厂 MAC 出现在了上联口上"
    first = int(vm.wan_mac.split(":")[0], 16)
    assert first & 0x02 and not first & 0x01, f"上联口 MAC 应该是本地管理的单播地址：{vm.wan_mac}"
    assert_no_leak(cap)  # 白名单为空：除了 ARP、DHCP，什么都不许出现
    assert_dhcp_clean(cap)
    assert vm.wan_mac in isp_leases()


def test_first_boot_state(vm):
    """guard 按顺序加载、策略路由就位、默认路由只在 uplink 表、不需要的服务没起来、privd 等待初始化。"""
    tables = vm.sh("nft list tables")
    for t in ("table inet guard", "table netdev guard_nd", "table bridge guard_br"):
        assert t in tables, tables
    assert "guard_boot" not in tables and "fw4" not in tables, tables
    # 物理口（§7.3）：上联口 eth1 从不放进网桥的放开集合；有线客户端口 eth0 检测通过以后放开（wait_privd 等过），
    # 两张表的集合一致；网段的地址范围在二层表里
    for table, name in (("bridge guard_br", "client_ports"), ("netdev guard_nd", "nd_client_ports")):
        out = vm.sh(f"nft list set {table} {name}")
        assert f'"{CLIENT_PORT}"' in out and '"eth1"' not in out, out
    assert "10.88.1.0/24" in vm.sh("nft list set bridge guard_br seg_v4")
    assert "fe80::/10" in vm.sh("nft list set bridge guard_br seg_v6")
    assert '"eth1"' in vm.sh("nft list set netdev guard_nd nd_uplinks")
    port = next(p for p in vm.ctl("view")["view"]["ports"] if p["dev"] == CLIENT_PORT)
    assert port["state"] == "open", port
    assert {p["dev"]: p["state"] for p in vm.ctl("view")["view"]["ports"]}["eth1"] == "uplink"
    assert vm.rc("[ ! -e /var/run/guard/failed ]") == 0
    # IPv6 的规则和 IPv4 完全一样（D115，§6.10）：IPv6 关着时 uplink 表里没有 IPv6 路由，服务用户停在 1150、1151
    rules = vm.sh("ip rule")
    rules6 = vm.sh("ip -6 rule")
    for pref in ("1000:", "1100:", "1101:", "1102:", "1103:", "1104:", "1200:"):
        assert pref in rules, rules
        assert pref in rules6, rules6
    # 网页登录（D114）：检测的用户查 uplink 表；窗口里那台设备的包按标记查 uplink 表（netifd 按 UCI 的 mark 装的样子）
    for r in ("1105:\tfrom all uidrange 1008-1008 lookup 100", "1106:\tfrom all fwmark 0x4d50 lookup 100"):
        assert r in rules, rules
        assert r in rules6, rules6
    # 服务用户在 uplink 表里查不到路由就到此为止（发现 26），IPv4、IPv6 都有；privportal 单独一条（D114）
    for r in ("1150:\tfrom all uidrange 1001-1006 unreachable", "1151:\tfrom all uidrange 1008-1008 unreachable"):
        assert r in rules, rules
        assert r in rules6, rules6
    # 源地址的检查（发现 26）：镜像里的 nft 1.1.6 列得出 fib 那一条；网卡层的源地址集合是上联口此刻的地址
    out = vm.sh("nft list chain inet guard output")
    assert "oifname @uplink_ifaces fib saddr . oif type != local drop" in out, out
    wan_ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 addr show dev eth1")).group(1)
    assert f'{wan_ip} . "eth1"' in vm.sh("nft list set netdev guard_nd nd_src")
    assert vm.rc("nft list ruleset >/dev/null") == 0
    for key, want in (("arp_announce", "2"), ("arp_ignore", "1")):
        assert vm.sh(f"cat /proc/sys/net/ipv4/conf/all/{key}") == want, key
    assert "default via 192.168.1.1 dev eth1" in vm.sh("ip route show table 100")
    assert "default" not in vm.sh("ip route show table main")
    assert "unreachable default" in vm.sh("ip route show table 200")
    assert vm.sh("cat /proc/sys/net/ipv6/conf/eth1/disable_ipv6") == "1"
    # 上联口不做反向路径过滤（§6.3，发现 19）：all、default、eth1 都是 0
    for dev in ("all", "default", "eth1"):
        assert vm.sh(f"cat /proc/sys/net/ipv4/conf/{dev}/rp_filter") == "0", dev
    for proc in ("dropbear", "ntpd", "odhcp6c"):
        assert vm.rc(f"pidof {proc}") != 0, f"{proc} 不应该在运行"
    # 没有 SSH 服务端（D126）。从带 dropbear 的旧镜像升级上来时，sysupgrade 带过来的 10_disable_services 里有停用它的
    # 一行：照它的样子（每个服务一行 disable，最后 exit 0）跑一遍，找不到文件也以 0 退出，sysntpd 照旧停用
    assert vm.rc("[ -e /usr/sbin/dropbear ] || [ -e /etc/init.d/dropbear ]") != 0
    vm.sh("printf '#!/bin/sh\\n\\n/etc/init.d/dropbear disable\\n/etc/init.d/sysntpd disable\\n\\nexit 0\\n' > /tmp/.ds")
    assert vm.rc("sh /tmp/.ds") == 0
    assert vm.rc("/etc/init.d/sysntpd enabled") != 0
    vm.sh("rm -f /tmp/.ds")
    assert vm.status()["state"] == "unconfigured"
    assert_no_identifiers_stored(vm)
    # TPM（第一次开机接的是 TIS 接口）：驱动开机早期就载入、接上了，privd 看得到，设备绑定可用（D81、D82）
    if HAS_TPM:
        assert _tpm_driver(vm) == "tpm_tis", vm.sh("dmesg | grep -i tpm | tail")
        assert vm.rc("[ -c /dev/tpmrm0 ]") == 0
        assert vm.status()["device_unlock_available"] is True
    else:
        st = vm.status()
        assert (st["device_unlock_available"], st["device_unlock_reason"]) == (False, "tpm_absent"), st
    assert vm.seg1_ula() == [], "没有配置时网段上不该有 ULA"
    # 管理界面（privweb）：只在网段 1 的网关地址上听 443 和 80；guard 只对管理网段开这两个端口；privd 不听任何端口
    assert "elements = { 80, 443 }" in vm.sh("nft list set inet guard mgmt_ports")
    assert '"seg1"' in vm.sh("nft list set inet guard mgmt_ifaces"), "没有配置时网段 1 要能打开首次启动向导"
    listen = vm.sh("netstat -ltnup")
    web = sorted(ln.split()[3] for ln in listen.splitlines() if "/privweb" in ln)
    assert web == ["10.88.1.1:443", "10.88.1.1:80"], listen
    assert "/privd" not in listen, listen
    # 还没有配置：手机经 HTTPS 就能看到首次启动的状态
    r = webclient.call("/api/status", pin=webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem")))
    assert r["status"] == 200 and r["json"]["public_status"]["state"] == "unconfigured", r


def test_unconfigured_is_offline(vm):
    """还没有配置：客户端完全断网，DNS 也不通，从 ISP 一侧扫不到开放端口。"""
    wan_ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 addr show dev eth1")).group(1)
    with capture(vm, allowed=set()) as cap:
        assert client_http(timeout=3) is None
        assert dig("client", "site.test") == []
        assert dig("client", "@8.8.8.8", "site.test") == []
        # 从 ISP 路由器扫上联口：没有任何端口应答，ping 也不回
        for port in (22, 53, 80, 443, 1053, 9090, 20000, 23000, 24000):
            r = simconf.ns("isp", "nc", "-z", "-w", "1", wan_ip, str(port), timeout=5)
            assert r.returncode != 0, f"上联口 {wan_ip}:{port} 不应该能连上"
        assert simconf.ns("isp", "ping", "-c", "1", "-W", "1", wan_ip, timeout=5).returncode != 0
    assert_no_leak(cap)
    # 回环端口（Xray 的入站 20000–22999、给 Xray 的回环入站 23000–23999、控制面 SOCKS 24000–24999，D124）都在
    # 临时端口段以下，本机别的连接不会先占上
    lo, hi = map(int, vm.sh("cat /proc/sys/net/ipv4/ip_local_port_range").split())
    assert lo > 24999 and hi >= lo, (lo, hi)


# ---------------- 首次配置 ----------------

def test_first_config(vm):
    """初始化口令、写入配置：建立隧道期间上联口只有白名单里的入口；手机从出口 VPS 出去。"""
    with capture(vm) as cap:
        vm.ctl("init", "passphrase", input=PASSWORD)
        vm.apply(vm_model())
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30), "手机应该从出口 VPS 出去"
    assert_no_leak(cap)
    # 解密出来的引擎配置只在 tmpfs 里
    assert vm.rc("ls /etc/privd/state | grep -q engine") != 0
    # ULA 前缀来自数据模型，解锁后设到网段上，不写进存储（D74）
    assert wait_until(lambda: vm.seg1_ula() == [ULA_SEG1], timeout=30, interval=1), vm.seg1_ula()
    assert_no_identifiers_stored(vm)
    assert not vm.stored("fdaa:bbbb:cccc"), "ULA 前缀不该写进存储"
    assert vm.status()["uplink_up"] is True


def test_dns_hijacked(vm):
    """网关 DNS 返回 FakeIP；写死 8.8.8.8 的查询（UDP、TCP）也被接管，8.8.8.8 只看到出口 IP。"""
    log = RUN_DIR / "dns-8888.log"
    before = log.read_text() if log.exists() else ""
    with capture(vm) as cap:
        answers = dig("client", "site.test")
        assert answers and all(a.startswith("198.18.") or a.startswith("198.19.") for a in answers), answers
        for extra in ([], ["+tcp"]):
            answers = dig("client", "@8.8.8.8", "site.test", *extra)
            assert answers and answers[0].startswith("198.1"), (extra, answers)
        dig("client", "@8.8.8.8", "site.test", "TXT")
        assert client_http("site.test") == EXIT_MULTI
    assert_no_leak(cap)
    new = (log.read_text() if log.exists() else "")[len(before):]
    sources = set(re.findall(r" from ([0-9.]+)", new))
    assert HOME_PUBLIC not in sources, new
    assert sources <= {EXIT_MULTI}, f"8.8.8.8 只应该看到出口 IP，实际：{sources}"


def test_router_traffic_uses_tunnel(vm):
    """路由器本机（root）的流量走系统线路，不直连。"""
    with capture(vm) as cap:
        out = vm.sh(f"wget -q -T 5 -O - http://{WEB}/")
        assert out.strip() == EXIT_MULTI, out
    assert_no_leak(cap)


# ---------------- 出问题时只能断网 ----------------

def test_engine_killed_fails_closed(vm):
    """kill -9 引擎（mask-tunnel）：手机和路由器本机都立刻断网，上联口没有明文；privd 重启引擎后恢复。"""
    restarts = vm.status()["engine_restarts"]
    with capture(vm) as cap:
        vm.sh(f"kill -9 $(cat {ENGINE_PID})")
        t0 = time.monotonic()
        assert client_http(timeout=3) is None
        assert time.monotonic() - t0 < 2, "引擎不在时客户端应该立刻失败"
        assert vm.rc(f"wget -q -T 2 -O - http://{WEB}/") != 0
        assert wait_until(lambda: vm.status()["engine_restarts"] > restarts, timeout=15, interval=0.5)
        vm.wait_state("protected", timeout=120)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)


def test_switch_on_a_settled_engine_keeps_it(vm):
    """引擎核对完以后切换线路只经 Clash API 切选择器、不重启引擎（§8.3）；只有引擎正在重启时才改成用新线路重启
    （docs/sim-findings.md 发现 29）。真固件上 privd 经 /proc 看引擎的进程还在不在：跑着的引擎不能被当成没了"""
    vm.wait_state("protected", timeout=120)
    pid = vm.status()["engine_pid"]
    for line, exit_ip in (("c1", simconf.EXIT_SINGLE), ("c2", EXIT_MULTI)):
        r = vm.ctl("switch-line", line, timeout=120)
        assert r["ok"] and (r["status"]["state"], r["status"]["line"]) == ("protected", line), r
        assert vm.status()["engine_pid"] == pid, "切换线路不应该重启引擎"
        assert wait_until(lambda: client_http() == exit_ip, timeout=30), vm.status()
    log = vm.sh("logread | grep privd | tail -60")
    assert "用新线路" not in log and "切不回去" not in log, log


def test_dhcp_unicast_renew(vm):
    """§6.2 的 P0 问题：root 的 DHCP 单播续租会不会被送进 tun-out？
    udhcpc 续租时把套接字绑在 eth1 上，策略路由查不到路由时内核按"目的在链路上"直接从 eth1 发出；
    guard 只放行 68 -> 67。续租应该成功，上联口上只有 DHCP。"""
    from scapy.all import IP

    log = RUN_DIR / "isp-dhcp.log"
    before = log.read_text()
    with capture(vm) as cap:
        vm.sh("kill -USR1 $(pidof udhcpc)")
        assert wait_until(lambda: f"DHCPACK(lan0)" in log.read_text()[len(before):], timeout=30, interval=1), \
            "续租没有成功：\n" + vm.sh("logread | grep udhcpc | tail -5")
    assert_no_leak(cap)
    assert_dhcp_clean(cap)
    unicast = [p for p in dhcp_requests(cap) if p.haslayer(IP) and p[IP].dst == "192.168.1.1"]
    assert unicast, "续租应该是发给 ISP 路由器的单播"
    assert vm.status()["state"] == "protected"


def test_switch_ports_are_isolated_by_netifd(vm):
    """交换芯片上的客户端口靠网桥口的 isolated 不互相直接转发（D153、§4.5）：90-mask 首次开机时按平台文件写进 UCI，netifd 照着设。
    arm64 的测试平台把 eth0 写成交换芯片上的，首次开机以后就该是隔离的；x86 没有这样的口，这里拿镜像里 90-mask 的那一段
    给 eth0 跑一遍（只是 UCI 的临时改动，下一项重启以后就没有了）。两种情况下手机都照样经隧道上网"""
    path = f"/sys/class/net/{CLIENT_PORT}/brport/isolated"
    if CLIENT_PORT not in vm.sh(". /etc/guard/platform.sh; echo $SWITCH_PORT_DEVS").split():
        assert vm.sh(f"cat {path}") == "0"
        assert vm.rc("uci -q show network | grep isolate") != 0
        vm.sh("sed -n '/^for d in \\$SWITCH_PORT_DEVS/,/^done/p' /rom/etc/uci-defaults/90-mask > /tmp/isolate")
        assert vm.sh("grep -c isolate= /tmp/isolate") == "1"
        vm.sh(f"SWITCH_PORT_DEVS={CLIENT_PORT}; . /tmp/isolate; rm /tmp/isolate; /etc/init.d/network reload")
    assert vm.sh(f"uci get network.port_{CLIENT_PORT}.isolate") == "1"
    assert wait_until(lambda: vm.rc(f"[ \"$(cat {path})\" = 1 ]") == 0, timeout=20, interval=1), \
        vm.sh("logread | grep netifd | tail -10")
    vm.wait_client_port()
    vm.wait_state("protected", timeout=120)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30), vm.status()
    assert vm.sh(f"cat {path}") == "1"


# ---------------- 重启 ----------------

def test_reboot_locked_until_unlock(vm):
    """口令模式下重启：换了新的随机 MAC；解锁前上联口只有 ARP 和 DHCP，手机断网，网段上没有 ULA；
    解锁后恢复（D74）。"""
    from scapy.all import IP

    old_mac = vm.wan_mac
    vm.restart()
    with simconf.uplink_capture(router_mac="") as cap:
        vm.boot()
        vm.wait_privd()
        vm.wan_mac = vm.mac()
        st = vm.wait_state("locked", timeout=60)
        assert st["unlock_method"] == "passphrase"
        # DHCP 拿到地址之前 uplink 表还不存在
        assert wait_until(lambda: "default via" in vm.con.run("ip route show table 100")[0], timeout=90, interval=1)
        assert client_http(timeout=3) is None
        assert vm.seg1_ula() == [], "锁定期间网段上不该有 ULA"
    cap.router_mac = vm.wan_mac
    assert vm.wan_mac != old_mac, "口令模式下每次开机应该换新的 MAC"
    assert old_mac not in {p.src.lower() for p in cap.packets}, "新系统不该再用上次的 MAC"
    assert_no_leak(cap)
    assert_dhcp_clean(cap)
    # 锁定期间只有 ARP 和 DHCP：入口的包一个都没有
    assert not [p for p in cap.from_router() if p.haslayer(IP) and p[IP].dst == simconf.ENTRY[0]]
    assert_no_identifiers_stored(vm)

    with capture(vm) as cap:
        vm.ctl("unlock", input=PASSWORD)
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    assert wait_until(lambda: vm.seg1_ula() == [ULA_SEG1], timeout=30, interval=1)


@needs_tpm
def test_device_mode_keeps_mac(vm):
    """换成设备绑定模式：记下现在的 MAC（加密保存，存储里查不到明文），重启后自动解锁、MAC 不变；
    换回口令模式就不再保存（D74）。"""
    vm.ctl("rekey", "device", input=[PASSWORD, PASSWORD])
    mac = vm.wan_mac
    assert vm.ctl("model")["model"]["uplink_macs"] == {"eth1": mac}
    vm.restart()
    with capture(vm) as cap:
        vm.boot()
        vm.wait_privd()
        assert vm.mac() == mac, "设备绑定模式下 MAC 应该一直不变"
        st = vm.wait_state("protected", timeout=180)
        assert st["unlock_method"] == "device"
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    assert_dhcp_clean(cap)
    assert_no_identifiers_stored(vm)
    vm.ctl("rekey", "passphrase", input=[PASSWORD, PASSWORD])
    assert "uplink_macs" not in vm.ctl("model")["model"]


def _local_unicast(mac: str) -> bool:
    first = int(mac.split(":")[0], 16)
    return bool(first & 0x02) and not first & 0x01


def test_uplink_mac_renew(vm):
    """上联 MAC 重新生成（D130），口令模式：换一个新的随机 MAC（本地管理的单播地址）。换的时候上联口上只有旧、新两个 MAC，
    新 MAC 的第一帧之后旧 MAC 再也不出现，新 MAC 不带着旧地址发任何东西（DHCP 的 release、找网关的 ARP，发现 76）；之后的 DHCP 请求的 client id 是新 MAC、不带主机名，ISP 的租约记的是新 MAC；
    线路照常、上联口没有泄漏；配置里没有记下它（口令模式不保存，D74），存储、privd 的日志、视图里都没有新旧 MAC"""
    ensure_dhcp(vm)
    old = vm.mac()
    with capture(vm) as cap:
        r = vm.ctl("uplink-mac-renew", timeout=150)
        assert r.get("ok"), r
        new = vm.mac()
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert new != old and _local_unicast(new), (old, new)
    seen = [(float(p.time), p.src.lower()) for p in cap.packets if p.src.lower() != cap.isp_mac]
    assert {m for _, m in seen} <= {old, new}, f"上联口出现了别的 MAC：{ {m for _, m in seen} }"
    first_new = min(t for t, m in seen if m == new)
    assert all(t < first_new for t, m in seen if m == old), "新 MAC 出现以后旧 MAC 又出现了"
    assert_no_leak_across_mac(cap, old, new)
    # 换 MAC 以前等了 DHCP 客户端退出：旧租约的 release 是旧 MAC 发的（不等的话来不及发，或者从新 MAC 发出）
    from scapy.all import DHCP

    released = [p for p in cap.packets if p.src.lower() == old and p.haslayer(DHCP)
                and ("message-type", 7) in [o for o in p[DHCP].options if isinstance(o, tuple)]]
    assert released, "旧 MAC 下没有发出 DHCP 的 release"
    assert wait_until(lambda: new in isp_leases(), timeout=30, interval=1), "ISP 的租约里没有新 MAC"
    vm.wan_mac = new
    # 续租一次：请求从新 MAC 发出，client id 跟着新 MAC，没有主机名
    with capture(vm) as cap:
        vm.sh("ubus call network.interface.wan renew")
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
        time.sleep(3)
    assert_no_leak(cap)
    assert_dhcp_clean(cap)
    assert dhcp_requests(cap), "续租时没有 DHCP 请求"
    assert not any(p.src.lower() == old for p in cap.packets)
    assert "uplink_macs" not in vm.ctl("model")["model"]
    view = json.dumps(vm.ctl("view"))
    logs = vm.sh("logread -e privd")
    for mac in (old, new):
        for pat in (mac, mac.replace(":", "")):
            assert not vm.stored(pat), f"存储里找到了 MAC {pat}"
            assert pat not in view and pat not in logs.lower(), f"视图或日志里有 MAC {pat}"


@needs_tpm
def test_uplink_mac_renew_device_mode_is_kept(vm):
    """设备绑定模式下（D130）：新 MAC 核对通过以后才保存（配置里的 uplink_macs 是新的），重启以后还是它"""
    ensure_dhcp(vm)
    vm.ctl("rekey", "device", input=[PASSWORD, PASSWORD])
    try:
        old = vm.mac()
        assert vm.ctl("model")["model"]["uplink_macs"] == {"eth1": old}
        r = vm.ctl("uplink-mac-renew", timeout=150)
        assert r.get("ok"), r
        new = vm.mac()
        assert new != old and _local_unicast(new)
        assert vm.ctl("model")["model"]["uplink_macs"] == {"eth1": new}
        vm.wan_mac = new
        vm.restart()
        with capture(vm) as cap:
            vm.boot()
            vm.wait_privd()
            assert vm.mac() == new, "设备绑定模式下重新生成的 MAC 重启以后应该还在"
            vm.wait_state("protected", timeout=180)
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
        assert_no_leak(cap)
        assert not any(p.src.lower() == old for p in cap.packets)
        assert_no_identifiers_stored(vm)
    finally:
        vm.ctl("rekey", "passphrase", input=[PASSWORD, PASSWORD])


def test_uplink_mac_renew_restores_the_old_mac_when_the_line_fails(vm):
    """新 MAC 下线路查不通（这里让入口 VPS 停着）：换回原来的 MAC，回 uplink_mac_failed；入口回来以后照常"""
    ensure_dhcp(vm)
    old = vm.mac()
    pid = (RUN_DIR / "vpsa.pid").read_text().strip()
    subprocess.run(["kill", pid], check=True)
    assert wait_until(lambda: not simconf.pid_alive(RUN_DIR / "vpsa.pid"), timeout=10)
    try:
        with capture(vm) as cap:
            r = vm.ctl("uplink-mac-renew", timeout=240, check=False)
            assert not r.get("ok") and r.get("error") == "uplink_mac_failed", r
            assert vm.mac() == old, "没查通时应该换回原来的 MAC"
    finally:
        simconf.sim("start-vps", "a")
    # 换过去、再换回来：两个方向都不带着对方的地址发东西（发现 76）
    news = {p.src.lower() for p in cap.packets} - {old, cap.isp_mac}
    assert len(news) == 1, news
    assert_no_leak_across_mac(cap, old, news.pop())
    vm.wait_state("protected", timeout=180)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert old in isp_leases()


def test_uplink_mac_renew_during_lockdown_keeps_clients_cut_off(vm):
    """紧急断网开着时也能换（D130）：紧急断网只挡客户端，线路照常查得通。经管理界面（用户点的就是它）换，
    换了以后手机照样断着、紧急断网还开着；ISP 的租约记的是新 MAC。关了以后照常"""
    ensure_dhcp(vm)
    old = vm.mac()
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    sid = _web_login(pin)
    assert webclient.call("/api/lockdown", "POST", {"on": True}, cookie=sid, pin=pin)["status"] == 200
    try:
        assert client_http(timeout=3) is None
        r = webclient.call("/api/uplink_mac_renew", "POST", {}, cookie=sid, pin=pin, timeout=240)
        assert r["status"] == 200 and r["json"].get("ok"), r
        new = vm.mac()
        assert new != old
        vm.wan_mac = new  # 后面的抓包按新的 MAC 认路由器（漏了这一行时，后面的测试把路由器自己的帧当成未知设备）
        assert vm.status()["locked"] is True and client_http(timeout=3) is None, "换了 MAC 以后手机应该照样断着"
        assert new in isp_leases()
    finally:
        vm.ctl("lockdown", "off")
    vm.wait_state("protected", timeout=180)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)


def _web_login(pin: str) -> str:
    r = webclient.call("/api/login", "POST", {"password": PASSWORD}, pin=pin)
    assert r["status"] == 200, r
    return r["cookies"][0].split(";")[0].split("=", 1)[1]




def test_devices_and_block_on_the_real_image(vm):
    """设备页（D131）在真镜像上：手机接在有线客户端口上，在线、连接方式是网线、IPv4、流量；经管理界面看标"当前设备"、
    拉黑自己回 device_self。本机管理员按 MAC 拉黑以后手机上不了网、到不了路由器，引擎不重启；取消以后恢复。
    日志里没有手机的 MAC 和名字"""
    vm.wait_state("protected", timeout=180)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    phone = simconf.link_mac("client", "c0")
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    sid = _web_login(pin)
    r = webclient.call("/api/devices", "POST", {}, cookie=sid, pin=pin)
    assert r["status"] == 200, r
    me = [d for d in r["json"]["devices"]["online"] if d["mac"] == phone]
    # 设备上的 nftables 不带 JSON（nftables-nojson）：privd 读集合的文本输出。读不出来时把原文带上
    assert me and me[0]["link"] == "wired" and me[0].get("this") is True, (
        r["json"], vm.sh("nft list set bridge guard_br dev_seen; nft list set bridge guard_br dev_up"))
    assert me[0]["ipv4"] == "10.88.1.100" and me[0]["up"] > 0 and me[0]["down"] > 0, me
    assert vm.ctl("view")["view"]["devices_online"] >= 1
    r = webclient.call("/api/device_set", "POST", {"mac": phone, "blocked": True}, cookie=sid, pin=pin)
    assert (r["status"], r["json"]["error"]) == (422, "device_self"), r
    pid = vm.status()["engine_pid"]
    vm.ctl("device-set", phone, "--name", "Phone-I4", "--blocked")
    try:
        assert phone in vm.sh("nft list set bridge guard_br blocked_macs")
        assert client_http(timeout=3) is None
        assert simconf.ns("client", "ping", "-c1", "-W1", "10.88.1.1").returncode != 0
        st = vm.status()
        assert st["state"] == "protected" and st["engine_pid"] == pid, st
    finally:
        vm.ctl("device-set", phone)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert "devices" not in vm.ctl("model")["model"]
    log = vm.sh("logread | grep privd")
    assert phone not in log and phone.upper() not in log and "Phone-I4" not in log


@needs_tpm
def test_lockdown_survives_cold_boot(vm):
    """紧急断网是用户的意思，断电重启以后还在（H1）：设备绑定模式（开机自动解锁、引擎自己起来）下开着紧急断网
    关机再上电。从上电起手机一直在试，一次都没出去过，上联口上没有手机的包；起来以后还是断着、查不到名字，
    管理页面照样经 HTTPS 打得开，在页面上关掉以后恢复。"""
    ensure_dhcp(vm)
    vm.ctl("rekey", "device", input=[PASSWORD, PASSWORD])
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    try:
        sid = _web_login(pin)
        assert webclient.call("/api/lockdown", "POST", {"on": True}, cookie=sid, pin=pin)["status"] == 200
        assert vm.status()["locked"] is True and client_http(timeout=3) is None
        vm.restart()
        got, tries, stop = [], [], threading.Event()

        def phone():
            while not stop.is_set():
                tries.append(1)
                if r := client_http(timeout=2):
                    got.append(r)
                time.sleep(0.3)

        th = threading.Thread(target=phone, daemon=True)
        th.start()
        try:
            with capture(vm) as cap:  # 设备绑定模式下 MAC 不变
                vm.boot()
                vm.wait_privd()
                st = vm.wait_state("protected", timeout=180)
                assert st["locked"] is True and st["unlock_method"] == "device", st
                assert st["engine_pid"], "引擎照常起来（断网不靠停引擎）"
                time.sleep(5)
                assert dig("client", "site.test") == [], "断网时查不到名字"
                page = webclient.call("/", pin=pin)
                assert page["status"] == 200 and 'type="module"' in page["body"], "管理页面照样打得开（编译好的界面）"
        finally:
            stop.set()
            th.join(timeout=10)
        # 手机从上电起一直在试（KVM 上开机很快，只来得及试十来次；不按次数多少算）
        assert len(tries) >= 5 and not got, f"重启过程中手机出去过：{got}（试了 {len(tries)} 次）"
        assert_no_leak(cap)
        sid = _web_login(pin)  # 重启以后会话都没了
        assert webclient.call("/api/lockdown", "POST", {"on": False}, cookie=sid, pin=pin)["status"] == 200
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    finally:
        if vm.status()["locked"]:
            vm.ctl("lockdown", "off")
        vm.ctl("rekey", "passphrase", input=[PASSWORD, PASSWORD])


@needs_tpm
def test_engine_up_before_the_uplink_has_an_address(vm):
    """开机时引擎先起来、上联口还没拿到 DHCP 租约（CI 上 KVM 跑得快时就是这个顺序，docs/sim-findings.md
    发现 26）：设备绑定模式（自动解锁）下关机，ISP 的 DHCP 先停着，开机、等引擎起来试了一阵，再给租约。
    上联口上从上电起每一个包的源地址都是上联口自己的地址（拿到租约之前只有 0.0.0.0 的 DHCP 请求和地址探测），
    ARP 的发送方也是；拿到租约以后手机照常上网。"""
    ensure_dhcp(vm)
    vm.ctl("rekey", "device", input=[PASSWORD, PASSWORD])
    try:
        vm.restart()
        simconf.sim("isp-dhcp", "stop")
        with simconf.uplink_capture(router_mac=vm.wan_mac, router_ips=set()) as cap:  # 设备绑定模式下 MAC 不变
            vm.boot()
            vm.wait_privd()
            assert wait_until(lambda: vm.status().get("engine_pid"), timeout=120, interval=1), vm.status()
            for _ in range(10):  # 引擎在没有路由的时候试了一阵，手机也在试
                client_http(timeout=1)
            assert "default" not in vm.con.run("ip route show table 100")[0], "这时上联口还不该有默认路由"
            simconf.sim("isp-dhcp", "start")
            vm.wait_state("protected", timeout=180)
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60)
            time.sleep(5)
        assert_no_leak(cap)
    finally:
        simconf.sim("isp-dhcp", "start")
        vm.ctl("rekey", "passphrase", input=[PASSWORD, PASSWORD])


def _flush_paused(vm, name: str) -> None:
    """审计已经暂停时清空网卡层的一个集合。暂停以前已经开始的那一轮审计还可能恢复它一次：恢复集合的脚本在暂停以前
    准备好，中间查几个集合要一会儿，暂停返回以后才执行（privd 没有改，见 docs/sim-findings.md"L8 之后的整体重跑"）；
    之后的各轮一开头就看到暂停了。所以清空、等 2 秒，又有元素就再清空一次"""
    vm.sh(f"nft flush set netdev guard_nd {name}")
    time.sleep(2)
    out = vm.sh(f"nft list set netdev guard_nd {name}")
    if "elements" in out:
        print(f"{name}：暂停以前开始的那一轮审计恢复了一次，再清空")
        vm.sh(f"nft flush set netdev guard_nd {name}")
        time.sleep(2)
        out = vm.sh(f"nft list set netdev guard_nd {name}")
    assert "elements" not in out, out


def test_wrong_source_dropped_on_the_real_image(vm):
    """源地址的两道检查在真固件上（发现 26）。三层：uplink 表里发往入口的路由带上 src 172.19.0.1，引擎新建的
    连接就用这个源地址，output 链的 fib 检查把它们丢掉，上联口上一个这样的包都没有。网卡层：暂停审计、清空
    nd_src，源地址对的包也出不去；审计恢复它以后照常上网。"""
    from scapy.all import IP

    ensure_dhcp(vm)
    entry = simconf.ENTRY[0]
    try:
        with capture(vm) as cap:
            vm.sh(f"ip route replace {entry}/32 via 192.168.1.1 dev eth1 src 172.19.0.1 table 100")
            vm.sh(f"kill -9 $(cat {ENGINE_PID})")  # 新的连接一定按这条路由选源地址
            time.sleep(8)
            assert client_http(timeout=3) is None
            vm.sh(f"ip route del {entry}/32 table 100")
            vm.wait_state("protected", timeout=120)
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=90)
        assert_no_leak(cap)
    finally:
        vm.con.run(f"ip route del {entry}/32 table 100 2>/dev/null")

    vm.ctl("audit", "pause")
    try:
        _flush_paused(vm, "nd_src")
        with capture(vm) as cap:
            assert client_http(timeout=4) is None
            time.sleep(2)
        assert not [p for p in cap.from_router() if p.haslayer(IP) and p[IP].dst == entry], \
            "nd_src 清空以后不该有发往入口的包"
        assert_no_leak(cap)
    finally:
        vm.ctl("audit", "resume")
    assert wait_until(lambda: '. "eth1"' in vm.con.run("nft list set netdev guard_nd nd_src")[0], timeout=15)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60)


# ---------------- 上游不给 DHCP（D75） ----------------

STATIC = {"mode": "static", "address": "192.168.1.60/24", "gateway": "192.168.1.1"}
PPPOE_USER, PPPOE_PASS = "075512345678@isp", "isp-secret-Pw9"  # 和 sim.sh 的 ISP_PPPOE_* 一致


def test_static_uplink(vm):
    """上游不发 DHCP，用户手动填地址：被占用的地址被拒绝；生效后照常工作；地址不写进存储；
    重启后解锁前上联口一个帧都不发（连 DHCP 都没有），解锁后恢复。"""
    # 起点：DHCP 上联、已保护（前面的模块可能换过上联）
    ensure_dhcp(vm)
    simconf.sim("isp-dhcp", "stop")
    # ISP 路由器自己的地址：ARP 探测发现有人在用，拒绝，什么都不改
    taken = {"mode": "static", "address": "192.168.1.1/24", "gateway": "192.168.1.2"}
    r = vm.apply(vm_model(taken), check=False)
    assert r["ok"] is False and r["error"].startswith("uplink_address_in_use"), r
    assert client_http() == EXIT_MULTI

    static_ip = STATIC["address"].split("/")[0]
    with capture(vm, also={static_ip}) as cap:
        r = vm.apply(vm_model(STATIC))
        assert r["ok"] is True, r
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    assert "192.168.1.60/24" in vm.sh("ip -4 addr show dev eth1")
    assert "default via 192.168.1.1 dev eth1" in vm.sh("ip route show table 100")
    assert "eth1" not in vm.sh("ip route show table main")
    # 存储里只知道"不是 DHCP"，地址只在内存里
    assert vm.rc("grep -q \"option proto 'none'\" /etc/config/network") == 0
    assert not vm.stored("192.168.1.60")

    vm.restart()
    with simconf.uplink_capture(allowed=set(), router_mac="") as cap:
        vm.boot()
        vm.wait_privd()
        vm.wan_mac = vm.mac()
        vm.wait_state("locked", timeout=60)
        # 上联口连着、一直没有 IPv4 地址：等过打开 IPv6 的 20 秒（D115，§6.10），锁定时照样不该打开
        time.sleep(25)
        assert client_http(timeout=3) is None
        assert "eth1" not in vm.sh("nft list set netdev guard_nd nd_v6")
    assert not non_isp_frames(cap), "锁定期间手动地址的上联口不该发任何帧：\n" + \
        "\n".join(p.summary() for p in non_isp_frames(cap)[:10])

    with capture(vm, also={static_ip}) as cap:
        vm.ctl("unlock", input=PASSWORD)
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    assert not dhcp_requests(cap), "手动地址时不该发 DHCP"


def test_pppoe_uplink(vm):
    """拨号上网：账号密码只在内存里；IP 包都装在 PPPoE 帧里，里面的目的地址照样只有入口；
    网卡层按帧里面的地址过滤（清空那个集合，白名单里的入口也出不去）；引擎被杀照样断网；
    重新生成上联 MAC（D130、发现 76）：pppd 在旧 MAC 下收尾（旧会话的 PADT 是旧 MAC 发的），新 MAC 重新拨号，
    只用 ISP 给它的会话，不带着旧会话、旧地址发东西。"""
    from scapy.all import IP, PPPoE

    simconf.sim("isp-pppoe", "start")
    pppoe = {"mode": "pppoe", "username": PPPOE_USER, "password": PPPOE_PASS}
    with capture(vm, pppoe=True) as cap:
        r = vm.apply(vm_model(pppoe))
        assert r["ok"] is True, (r, vm.sh("logread | grep -i ppp | tail -15"))
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    assert "auth ok" in (RUN_DIR / "isp-pppoe.log").read_text()
    # 换成拨号以前上联口是 DHCP 时（只跑这一项、前面没有固定地址那一项），udhcpc 退出时在原来的地址上发 release：
    # 源地址的检查在 assert_no_leak 里，这里不算它
    from scapy.all import UDP

    ip_frames = [p for p in cap.from_router() if p.haslayer(IP)
                 and not (p.haslayer(UDP) and (p[UDP].sport, p[UDP].dport) == (68, 67) and not p.haslayer(PPPoE))]
    assert ip_frames and all(p.haslayer(PPPoE) for p in ip_frames), "IP 包应该都装在 PPPoE 帧里"
    assert re.search(r"^default .*dev ppp-eth1", vm.sh("ip route show table 100"), re.M)
    assert vm.status()["uplink_up"] is True
    # 账号密码：不在存储里，不在 UCI 里，不在任何进程的命令行里（引擎被攻破也读不到）
    for secret in (PPPOE_USER, PPPOE_PASS):
        assert not vm.stored(secret), "宽带账号密码不该写进存储"
        assert vm.rc(f"uci show network | grep -qF {secret}") == 1
        # 模式里加一对方括号：grep 自己的命令行就不会匹配上
        pat = secret[:-1] + "[" + secret[-1] + "]"
        assert vm.rc(f"cat /proc/[0-9]*/cmdline | grep -aq '{pat}'") == 1, "账号密码出现在进程的命令行里"
    assert re.match(r"-rw------- +1 root ", vm.sh("ls -l /var/run/mask/ppp-eth1.opts")), "选项文件只有 root 能读"

    # 网卡层：清空 PPPoE 的白名单（三层的白名单不动），发往入口的包在物理口上被丢掉
    vm.ctl("audit", "pause")
    try:
        assert "0x" in vm.sh("nft list set netdev guard_nd nd_pppoe_entry")
        _flush_paused(vm, "nd_pppoe_entry")
        with capture(vm, pppoe=True) as cap:
            assert client_http(timeout=4) is None
            time.sleep(2)
        assert not [p for p in cap.from_router() if p.haslayer(IP)], "PPPoE 白名单清空后不该有 IP 包出去"
    finally:
        vm.ctl("audit", "resume")
    assert wait_until(lambda: "0x" in vm.con.run("nft list set netdev guard_nd nd_pppoe_entry")[0], timeout=15)
    vm.wait_state("protected", timeout=120)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60)

    # 网卡层的源地址（发现 26）：nd_pppoe_src 是 ppp 网卡的地址 . 物理口；清空它，帧里面的源地址就对不上，
    # 发往入口的包同样出不去
    ppp_ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 addr show dev ppp-eth1")).group(1)
    want = "0x" + "".join(f"{int(x):02x}" for x in ppp_ip.split(".")) + ' . "eth1"'
    assert want in vm.sh("nft list set netdev guard_nd nd_pppoe_src"), vm.sh("nft list set netdev guard_nd nd_pppoe_src")
    assert ppp_ip not in vm.sh("nft list set netdev guard_nd nd_src")
    vm.ctl("audit", "pause")
    try:
        _flush_paused(vm, "nd_pppoe_src")
        with capture(vm, pppoe=True) as cap:
            assert client_http(timeout=4) is None
            time.sleep(2)
        assert not [p for p in cap.from_router() if p.haslayer(IP)], "nd_pppoe_src 清空后不该有 IP 包出去"
    finally:
        vm.ctl("audit", "resume")
    assert wait_until(lambda: want in vm.con.run("nft list set netdev guard_nd nd_pppoe_src")[0], timeout=15)
    vm.wait_state("protected", timeout=120)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60)

    with capture(vm, pppoe=True) as cap:
        vm.sh(f"kill -9 $(cat {ENGINE_PID})")
        assert client_http(timeout=3) is None
        vm.wait_state("protected", timeout=120)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)

    # 重新生成上联 MAC：PPPoE 的发现阶段是以太类型 0x8863（PADS 0x65 给会话号、PADT 0xa7 结束会话），会话阶段是 0x8864
    from scapy.all import Ether

    old = vm.mac()
    with capture(vm, pppoe=True) as cap:
        r = vm.ctl("uplink-mac-renew", timeout=150)
        assert r.get("ok"), (r, vm.sh("logread | grep -i ppp | tail -15"))
        new = vm.mac()
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60)
    assert new != old and _local_unicast(new), (old, new)
    assert_no_leak_across_mac(cap, old, new)
    disc = [p for p in cap.packets if p.haslayer(Ether) and p[Ether].type == 0x8863]
    sess = [p for p in cap.packets if p.haslayer(Ether) and p[Ether].type == 0x8864]
    padt_old = [p for p in disc if p.src.lower() == old and bytes(p[Ether].payload)[1] == 0xA7]
    assert padt_old, "旧 MAC 下没有发出 PADT（pppd 没有在旧 MAC 下收尾）"
    # 先后：新 MAC 的第一帧以后旧 MAC 不再出现；新 MAC 在 ISP 发给它 PADS 以前不发会话帧、不发 PADT
    # （ISP 可能把同一个会话号再给新 MAC，光比会话号证明不了它没有接着用旧会话）
    first_new = min(float(p.time) for p in cap.packets if p.src.lower() == new)
    assert all(float(p.time) < first_new for p in cap.packets if p.src.lower() == old), "新 MAC 出现以后旧 MAC 又出现了"
    pads_new = [float(p.time) for p in disc if p.dst.lower() == new and bytes(p[Ether].payload)[1] == 0x65]
    assert pads_new, "ISP 没有给新 MAC 发 PADS"
    early = [p.summary() for p in sess + disc if p.src.lower() == new and float(p.time) < min(pads_new)
             and (p[Ether].type == 0x8864 or bytes(p[Ether].payload)[1] == 0xA7)]
    assert not early, f"新 MAC 在拿到会话以前发了会话帧或 PADT：{early}"

    def sid(p) -> int:
        return int.from_bytes(bytes(p[Ether].payload)[2:4], "big")

    given = {sid(p) for p in disc if p.dst.lower() == new and bytes(p[Ether].payload)[1] == 0x65}
    used = {sid(p) for p in sess if p.src.lower() == new}
    used |= {sid(p) for p in disc if p.src.lower() == new and bytes(p[Ether].payload)[1] == 0xA7}
    # ISP 可能把同一个会话号再给新 MAC，所以只查"新 MAC 用的都是给它的"
    assert given and used and used <= given, f"新 MAC 用了 ISP 没给它的会话：给的 {given}，用的 {used}"
    vm.wan_mac = new
    assert re.search(r"^default .*dev ppp-eth1", vm.sh("ip route show table 100"), re.M)

    # 锁定：拨号断开，账号密码文件删掉
    vm.ctl("lock")
    assert wait_until(lambda: vm.rc("[ -e /sys/class/net/ppp-eth1 ]") != 0, timeout=30, interval=1)
    assert vm.rc("ls /var/run/mask/ppp-eth1.opts") != 0
    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)

    # 换回上游自动分配
    simconf.sim("isp-pppoe", "stop")
    simconf.sim("isp-dhcp", "start")
    with capture(vm, pppoe=True) as cap:
        assert vm.apply(vm_model())["ok"] is True
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    assert vm.rc("grep -q \"option proto 'dhcp'\" /etc/config/network") == 0
    assert vm.sh("nft list set netdev guard_nd nd_pppoe").count("eth1") == 0


def test_corrupt_guard_keeps_network_down(vm):
    """guard 文件损坏：网络照常启动但发不出任何帧（连 DHCP 都没有），privd 不启动；修好后恢复。"""
    ensure_dhcp(vm)
    vm.sh("cp /etc/guard/guard.nft /etc/guard/guard.nft.good")
    vm.sh("echo 'this is not nftables' >> /etc/guard/guard.nft")
    try:
        # 先等旧系统关完再抓包：旧系统关机时 udhcpc 会发 DHCP RELEASE，那是正常的
        vm.restart()
        with simconf.uplink_capture(allowed=set(), router_mac="") as cap:
            vm.boot()
            assert wait_until(lambda: vm.rc("[ -e /var/run/guard/failed ]") == 0, timeout=180, interval=1)
            # 等 netifd 起来，再留够它在上联口上折腾的时间
            assert wait_until(lambda: vm.rc("pidof netifd") == 0, timeout=60, interval=1)
            time.sleep(12)
            assert vm.rc("pidof privd") != 0, "guard 没加载时 privd 不应该启动"
            assert client_http(timeout=3) is None
            # 两层都在：网卡层的丢弃链，和不靠 nft 的那一层（上联口的接口不做 DHCP）
            assert "drop_eth1" in vm.sh("nft list table netdev guard_failed")
            assert vm.sh("uci get network.wan.proto") == "none"
            assert vm.rc("pidof udhcpc") != 0
            # 上联口换过 MAC 了（最先做的一步），不是出厂 MAC
            assert vm.mac() != FACTORY_WAN_MAC
        # 不按源 MAC 过滤：这次开机的 MAC 是新的
        assert not non_isp_frames(cap), "guard 失败时上联口不应该发出任何帧：\n" + \
            "\n".join(p.summary() for p in non_isp_frames(cap)[:10])
    finally:
        vm.sh("mv /etc/guard/guard.nft.good /etc/guard/guard.nft")
    vm.reboot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    assert vm.sh("uci get network.wan.proto") == "dhcp", "临时改动不该留到下次开机"
    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)


# ---------------- 登录和会话（§12.3） ----------------

def as_user(user: str, *args: str, env: str = "") -> str:
    """以 user 的身份运行 privd ctl：busybox 没有 setpriv 和 su，用 start-stop-daemon 的 -c 换用户。
    -p 给一个不存在的 pid 文件，它就不会把正在跑的 privd 守护进程当成"已经在运行"。"""
    return f"{env} start-stop-daemon -S -p /tmp/.no-such.pid -c {user} -x /usr/sbin/privd -- ctl " + " ".join(args)


def test_web_peer_needs_session(vm):
    """真固件上的边界：privd 的 socket 是 root:privweb 0660；privweb 的身份没登录只能查公开的状态，
    别的请求 auth_required，audit 永远 forbidden；登录以后才有完整的访问；别的用户连都连不上。"""
    import json

    ensure_dhcp(vm)
    assert re.match(r"privweb:x:1007:1007:", vm.sh("grep ^privweb: /etc/passwd")), "应该有 privweb 用户"
    ls = vm.sh("ls -ln /var/run/privd.sock").split()
    assert (ls[0], ls[2], ls[3]) == ("srw-rw----", "0", "1007"), ls

    def run(cmd: str, timeout: float = 120) -> tuple[dict, int]:
        out, rc = vm.con.run(cmd, timeout)
        start = out.find("{")
        return (json.JSONDecoder().raw_decode(out[start:])[0] if start >= 0 else {"raw": out}), rc

    r, rc = run(as_user("privweb", "status"))
    assert rc == 0 and "status" not in r and r["public_status"]["state"] == "protected", r
    assert "exit_ip" not in json.dumps(r)
    for args, code in ((("view",), "auth_required"), (("lockdown", "on"), "auth_required"),
                       (("node-rename", "vpsa", "x"), "auth_required"), (("audit", "pause"), "forbidden"),
                       (("model",), "forbidden")):
        r, rc = run(as_user("privweb", *args))
        assert rc != 0 and r == {"ok": False, "error": code}, (args, r)
    r, rc = run("printf '%s\\n' wrong-password | " + as_user("privweb", "login"))
    assert r["error"] == "auth_failed" and "session" not in r, r
    r, rc = run(f"printf '%s\\n' {PASSWORD} | " + as_user("privweb", "login"))
    token = r["session"]
    assert rc == 0 and re.fullmatch(r"[0-9a-f]{64}", token), r
    sess = f"PRIVD_SESSION={token}"
    r, rc = run(as_user("privweb", "status", env=sess))
    assert r["status"]["exit_ip"] == EXIT_MULTI, r
    for args in (("audit", "pause"), ("model",)):
        r, rc = run(as_user("privweb", *args, env=sess))
        assert r == {"ok": False, "error": "forbidden"}, (args, r)
    # 给界面的视图（§12.3）：有线路、群组、上联口，没有凭据
    r, rc = run(as_user("privweb", "view", env=sess))
    v = r["view"]
    assert rc == 0 and v["active_chain"] == "c2" and v["uplinks"][0]["dev"] == "eth1", r
    assert [h["selected"]["id"] for h in next(c for c in v["chains"] if c["id"] == "c2")["hops"]] == ["vpsa", "vpsb"]
    model = vm_model()
    for n in model["nodes"]:
        for k in ("password", "uuid", "public_key", "short_id", "obfs_password"):
            if n.get(k):
                assert n[k] not in json.dumps(v), f"视图里有 {n['id']} 的 {k}"
    # 一个窄修改：改节点的名字，是一次配置事务
    with capture(vm) as cap:
        r, rc = run(as_user("privweb", "node-rename", "vpsa", "Entry-A", env=sess), timeout=300)
        assert rc == 0 and r["ok"], r
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    assert_no_leak(cap)
    r, rc = run(as_user("privweb", "view", env=sess))
    assert next(n for g in r["view"]["groups"] for n in g["nodes"] if n["id"] == "vpsa")["name"] == "Entry-A"
    r, rc = run(as_user("privweb", "group-delete", "g-entry", env=sess))
    assert r["error"] == "group_in_use" and {"kind": "chain", "id": "c2"} in r["refs"], r
    assert run(as_user("privweb", "logout", env=f"PRIVD_SESSION={token}"))[1] == 0
    r, rc = run(as_user("privweb", "view", env=f"PRIVD_SESSION={token}"))
    assert r == {"ok": False, "error": "auth_required"}, r
    # 别的用户：socket 的权限就不让连
    out, rc = vm.con.run(as_user("nobody", "status"))
    assert rc != 0 and "Permission denied" in out, out
    assert not vm.stored(token), "令牌不该写进存储"
    assert vm.status()["state"] == "protected"


def test_privweb_over_https(vm):
    """真固件上的管理界面：privweb 以 uid 1007 运行、没有能力；手机经 HTTPS（证书按指纹钉住）登录、读视图；
    80 端口只跳转；上联口那一侧连不上 443 和 80。"""
    ensure_dhcp(vm)
    pid = vm.sh("pidof privweb")
    status = vm.sh(f"cat /proc/{pid}/status")
    assert re.search(r"^Uid:\s+1007\s+1007\s+1007\s+1007$", status, re.M), status
    for cap in ("CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert re.search(rf"^{cap}:\s+0+$", status, re.M), (cap, status)
    assert vm.sh("ls -ln /etc/privweb/key.pem").split()[:4] == ["-rw-------", "1", "1007", "1007"]
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    r = webclient.call("/api/status", pin=pin)
    assert r["tls"] == "TLSv1.3" and r["status"] == 200 and "exit_ip" not in r["body"], r
    assert r["h"]["cache-control"] == "no-store" and "frame-ancestors 'none'" in r["h"]["content-security-policy"]
    r = webclient.call("/api/login", "POST", {"password": PASSWORD}, pin=pin)
    assert r["status"] == 200 and "HttpOnly" in r["cookies"][0], r
    sid = r["cookies"][0].split(";")[0].split("=", 1)[1]
    v = webclient.call("/api/view", cookie=sid, pin=pin)["json"]["view"]
    assert v["configured"] and v["status"]["state"] == "protected" and v["uplinks"][0]["dev"] == "eth1", v
    assert webclient.call("/api/model", cookie=sid, pin=pin)["status"] == 404, "只有 root 能做的请求没有路由"
    r = webclient.call("/", port=80)
    assert r["status"] == 308 and r["h"]["location"] == "https://10.88.1.1/", r
    wan_ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 addr show dev eth1")).group(1)
    with capture(vm) as cap:
        for port in ("443", "80"):
            assert simconf.ns("isp", "nc", "-z", "-w", "2", wan_ip, port, timeout=10).returncode != 0, port
    assert_no_leak(cap)
    assert webclient.call("/api/logout", "POST", {}, cookie=sid, pin=pin)["status"] == 200


def test_wifi_on_a_device_without_radio(vm):
    """WiFi 的设置（wifi.rs）在真固件上：镜像里有 hostapd（wpad）、主平台的网卡驱动、设置用 WiFi 和平台脚本，
    没有测试用的模拟射频；这台虚拟机没有射频，视图里如实说没有，wifi_set 拒绝，什么都不改。"""
    import json

    ensure_dhcp(vm)
    assert vm.rc("[ -x /usr/sbin/hostapd ] && [ -x /usr/libexec/mask/wifi ]") == 0
    assert vm.rc("find /lib/modules -name 'mt7915e.ko' | grep -q .") == 0, "应该带 MT7915/MT7916 的驱动"
    assert vm.rc("find /lib/modules -name 'mac80211_hwsim.ko' | grep -q .") != 0, "正式镜像里不该有模拟射频"
    assert vm.sh("ls -ln /etc/mask/setup-wifi").split()[:4] == ["-rw-------", "1", "0", "0"], "设置用 WiFi 只有 root 能读"
    assert vm.sh("/usr/libexec/mask/wifi status").splitlines()[0] == "radio=0"
    out, _ = vm.con.run(f"printf '%s\\n' {PASSWORD} | " + as_user("privweb", "login"))
    token = json.JSONDecoder().raw_decode(out[out.find("{"):])[0]["session"]
    sess = f"PRIVD_SESSION={token}"
    out, _ = vm.con.run(as_user("privweb", "view", env=sess))
    wifi = json.JSONDecoder().raw_decode(out[out.find("{"):])[0]["view"]["wifi"]
    assert wifi["radio"] is False and wifi["awaiting_confirm"] is False, wifi
    conf = vm.sh("uci -q show wireless; echo end")
    out, rc = vm.con.run("printf '%s\\n' new-wifi-pass | " + as_user("privweb", "wifi-set", "Home_nomap", env=sess))
    r = json.JSONDecoder().raw_decode(out[out.find("{"):])[0]
    assert rc != 0 and (r["ok"], r["error"]) == (False, "wifi_no_radio"), r
    assert vm.sh("uci -q show wireless; echo end") == conf
    assert not vm.stored("new-wifi-pass")


# ---------------- 首次配置的引导解析（D76） ----------------

PRIVD_TEST = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --bootstrap-doh https://9.9.9.9/dns-query --default-echo-url http://93.184.216.34/ \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb \\
  2>> /tmp/privd-test.log
"""


def test_bootstrap_first_config(vm):
    """紧急清除之后从头走一遍首次配置：粘贴订阅地址，没有同意时什么都不发；同意引导解析后已保护。
    真固件上验证：udhcpc 的钩子把上游给的 DNS 记在内存盘里；privboot 的策略路由规则由 netifd 装好；
    上联口上只出现 DoH 服务器、订阅服务器，之后是入口；结束后 boot_entry 为空。

    模拟的外部世界里没有真的 Quad9，所以 privd 换成手工启动：DoH 用模拟环境的 9.9.9.9、信任模拟环境的 CA、
    健康检查用模拟的回显地址；其余参数和 /etc/init.d/privd 一样。这是最后一项，不再恢复。"""
    from scapy.all import IP

    ensure_dhcp(vm)
    assert vm.sh("cat /var/run/mask/upstream-dns/eth1") == "192.168.1.1", "udhcpc 的钩子应该记下上游给的 DNS"
    assert re.search(r"^1104:\s+from all uidrange 1006-1006 lookup 100", vm.sh("ip rule"), re.M), vm.sh("ip rule")
    assert "elements" not in vm.sh("nft list set inet guard boot_entry")

    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-test.sh", PRIVD_TEST)
    vm.sh("/etc/init.d/privd stop")
    assert wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    assert vm.wait_state("locked", timeout=60)["unlock_method"] == "passphrase"

    # 紧急清除：管理界面的证书也换了一张（privweb 自己没重启，privd 还换成了手工启动的这个）
    pin0 = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    vm.ctl("wipe", input=PASSWORD)
    assert vm.status()["state"] == "unconfigured"
    assert wait_until(lambda: vm.rc("[ -s /etc/privweb/cert.pem ]") == 0 and
                      webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem")) != pin0, timeout=10, interval=1)
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    # 首次启动经 HTTPS 初始化（手机上的首次启动向导）
    r = webclient.call("/api/init", "POST", {"method": "passphrase", "password": PASSWORD}, pin=pin)
    assert r["status"] == 200 and r["cookies"], r
    sub = "https://www.site.test/sub/domain"
    doh_log, isp_log = RUN_DIR / "doh.log", RUN_DIR / "dns-isp.log"
    doh0, isp0 = doh_log.read_text(), isp_log.read_text()

    with capture(vm, allowed=set()) as cap:
        r = vm.ctl("import", "--apply", sub, check=False)
        assert r["error"] == "bootstrap_required", r
        plan = r["bootstrap"]
        assert (plan["names"], plan["doh"], plan["plain_dns"]) == (["www.site.test"], ["9.9.9.9"], ["192.168.1.1"]), plan
        time.sleep(2)
    assert_no_leak(cap)
    assert doh_log.read_text() == doh0

    allowed = {("9.9.9.9", "tcp", 443), (WEB, "tcp", 443), ("198.51.100.10", "tcp", 8388),
               ("198.51.100.10", "udp", 8388)}
    with capture(vm, allowed=allowed) as cap:
        r = vm.ctl("import", "--apply", "--bootstrap", sub, check=False, timeout=300)
        assert r["ok"], (r, vm.sh("tail -20 /tmp/privd-test.log"))
        vm.wait_state("protected", timeout=180)
        assert wait_until(lambda: client_http() == simconf.EXIT_SINGLE, timeout=30)
    assert_no_leak(cap)
    assert {p[IP].dst for p in cap.from_router() if p.haslayer(IP)} >= {"9.9.9.9", WEB, "198.51.100.10"}
    rep = r["import"]["bootstrap"]
    assert rep["method"] == "doh" and {x["name"] for x in rep["resolved"]} == {"www.site.test", "vps-a.test"}, rep
    queries = [ln.split() for ln in doh_log.read_text()[len(doh0):].splitlines()]
    assert {q[3] for q in queries} == {"www.site.test", "vps-a.test"} and {q[2] for q in queries} == {HOME_PUBLIC}
    assert isp_log.read_text() == isp0, "DoH 能用时不该用明文 DNS"
    assert "elements" not in vm.sh("nft list set inet guard boot_entry")
    assert "9.9.9.9" not in vm.sh("nft list set netdev guard_nd nd_entry")
    # 2>/dev/null：列出 /proc 以后、读之前退出的进程，awk 会报"没有这个文件"（不算 privboot 的进程）
    procs = vm.con.run("awk '/^Uid:/ && $2 == 1006 { print FILENAME }' /proc/[0-9]*/status 2>/dev/null")[0].strip()
    assert not procs, f"引导解析结束后不该还有 privboot 的进程：{procs}"
    # 订阅地址随配置加密保存，存储里没有明文
    assert vm.ctl("model")["model"]["subscriptions"][0]["url"] == sub
    assert not vm.stored("www.site.test")
    assert_no_identifiers_stored(vm)


# ---------------- 管理界面（R3b） ----------------

BOOT_ALLOWED = {("9.9.9.9", "tcp", 443), (WEB, "tcp", 443), ("198.51.100.10", "tcp", 8388),
                ("198.51.100.10", "udp", 8388)}


class VMHost:
    """ui_e2e.js 在虚拟机这边要做的事：抓上联口、看手机能不能上网"""

    def __init__(self, vm):
        self.vm, self.caps, self._cap = vm, [], None

    def client_http(self):
        return client_http(timeout=3)

    def status(self):
        return self.vm.status()

    def cap(self, what, kind=None):
        if what == "start":
            # reality：节点地址是 IP 的 VLESS + REALITY 分享链接，只连入口的 TCP 443
            allowed = {("198.51.100.10", "tcp", 443)} if kind == "reality" else BOOT_ALLOWED
            cm = capture(self.vm, allowed=allowed)
            self._cap = (cm, cm.__enter__())
        else:
            cm, cap = self._cap
            cm.__exit__(None, None, None)
            self.caps.append(cap)
            self._cap = None
        return True

    def finish(self):
        if self._cap:
            self.cap("stop")


@needs_tpm
def test_browser_wizard_on_the_real_image(vm):
    """真固件上的管理界面（编进 privweb 的前端）：清除以后在手机的浏览器（Chromium）里走一遍首次启动向导——
    密码、WiFi（没有射频，跳过）、订阅链接、同意首次联网、自检——页面上显示出口 IP，手机从出口出去；
    上联口上只有 DoH、订阅服务器和入口。页面只请求自己、没有 CSP 违规、浏览器存储全空（ui_runner.py）。
    privd 是上一项手工启动的那个（信任模拟环境的 CA，见 test_bootstrap_first_config），privweb 是镜像里的。"""
    import pytest

    if not ui_runner.HAVE:
        if os.environ.get("CI"):
            pytest.fail("CI 上应该有 Playwright（Node 版）")
        pytest.skip("没有 Playwright（Node 版）")
    ensure_dhcp(vm)
    vm.ctl("wipe", input=PASSWORD)
    assert vm.status()["state"] == "unconfigured"
    wait_phone_addrs_settle()
    host = VMHost(vm)
    env = {"PASSWORD": PASSWORD, "UI_LANG": "zh", "SUB_DOMAIN": "https://www.site.test/sub/domain",
           "EXIT_SINGLE": simconf.EXIT_SINGLE}
    r = ui_runner.run_flow("vm_wizard", host, env, timeout=900)
    PHONE_NET_SEEN.extend(n for n in r["notes"] if "ERR_NETWORK_CHANGED" in n)
    assert len(host.caps) == 1
    assert_no_leak(host.caps[0])
    assert r["phone"] == simconf.EXIT_SINGLE and r["exit_ip"] == simconf.EXIT_SINGLE, r
    st = vm.status()
    assert (st["state"], st["unlock_method"], st["language"]) == ("protected", "device", "zh"), st


# ---------------- 设备密钥在 TPM 里（D81） ----------------
# 虚拟机带一块软件 TPM 2.0（swtpm，QEMU 的 tpm-tis）。上一项（浏览器里的向导）结束时是设备绑定模式、已保护


def _ui(flow: str, env: dict, host=None) -> dict:
    """在手机的浏览器里跑一个流程；没有 Playwright 时跳过这一步（CI 上必须有）"""
    import pytest

    if not ui_runner.HAVE:
        if os.environ.get("CI"):
            pytest.fail("CI 上应该有 Playwright（Node 版）")
        return {}
    return ui_runner.run_flow(flow, host or VMHost(vm_holder[0]), {"PASSWORD": PASSWORD, **env}, timeout=600)


vm_holder: list = []


def _device_mode(vm) -> str:
    """设备绑定模式、已保护（上联口是 DHCP）。返回手机现在从哪个地址出去（上一项向导导入的是单跳线路），
    重启以后拿它对照"""
    vm_holder[:] = [vm]
    _power_on(vm)
    ensure_dhcp(vm)
    if vm.status()["unlock_method"] != "device":
        vm.ctl("rekey", "device", input=[PASSWORD, PASSWORD])
    exit_ip = wait_until(lambda: client_http(timeout=3), timeout=60)
    assert exit_ip in (EXIT_MULTI, simconf.EXIT_SINGLE), exit_ip
    return exit_ip


# 设备密钥的测试在两种接口上各跑一遍（D82）：tis（独立 TPM 芯片）、crb（Intel PTT 一类的固件 TPM，驱动是
# firmware/build-kmods.sh 自己编的 tpm_crb.ko）。同一块软件 TPM，换接口要关机再开
TPM_IFACES = pytest.mark.parametrize("iface", ["tis", "crb"])
TPM_DRIVER = {"tis": "tpm_tis", "crb": "tpm_crb"}


def _power_on(vm) -> None:
    """设备密钥的测试会关机从外面看 TPM：前一项失败在关着的时候，这一项先开机，不跟着失败"""
    if vm.con is None:
        vm.boot()
        vm.wait_privd()


def _use_iface(vm, iface: str) -> None:
    _power_on(vm)
    if vm.tpm_iface == iface:
        return
    # 前面的测试失败时可能停在没初始化、口令模式：先回到起点，不然重启以后等不到已保护
    st = vm.status()
    if (st["state"], st["unlock_method"]) != ("protected", "device"):
        _device_mode(vm)
    vm.restart()
    vm.tpm_iface = iface
    vm.boot()
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)


def _tpm_driver(vm) -> str:
    """接着 /dev/tpm0 的是哪个驱动"""
    return vm.sh("basename $(readlink /sys/class/tpm/tpm0/device/driver)").strip()


@needs_tpm
@TPM_IFACES
def test_tpm_driver_and_device_key_backend(vm, iface):
    """镜像里有 TPM 驱动（两种接口），开机早期就载入（/etc/modules-boot.d），/dev/tpmrm0 只有 root 能用；
    privd 看得到 TPM、设备绑定可用、设备密钥的后端是 tpm；设备上的 privd 没有测试用的文件后端（不认识那个参数，D81）。"""
    _use_iface(vm, iface)
    _device_mode(vm)
    assert vm.rc("[ -c /dev/tpmrm0 ]") == 0, vm.sh("ls -l /dev/tpm* 2>&1; dmesg | grep -i tpm | tail")
    assert _tpm_driver(vm) == TPM_DRIVER[iface], vm.sh("dmesg | grep -i tpm | tail")
    boot = vm.sh("cat /etc/modules-boot.d/*")
    assert "tpm_tis" in boot.split() and "tpm_crb" in boot.split(), boot
    # 只有 root 能打开（镜像里的 busybox 没有 stat，看 ls -l）
    for ln in vm.sh("ls -l /dev/tpm0 /dev/tpmrm0").splitlines():
        perm, _links, user, group = ln.split()[:4]
        assert (perm, user, group) == ("crw-------", "root", "root"), ln
    st = vm.status()
    assert (st["device_unlock_available"], st["device_key_backend"]) == (True, "tpm"), st
    info = vm.sh("privd build-info").split()
    assert "insecure-test-backend=off" in info and "test-hooks=off" in info, info
    out, rc = vm.con.run("privd daemon --state-dir /tmp/x --run-dir /tmp/x --engine /bin/false "
                         "--insecure-test-device-key-dir /tmp/x 2>&1 | head -1")
    assert out.strip().startswith("用法"), out


@needs_tpm
@TPM_IFACES
def test_device_key_lives_only_in_the_tpm(vm, iface):
    """设备绑定模式下设备密钥只在 TPM 里：关机以后从外面读出 TPM 里的那把密钥，整块盘（转成原始镜像）里找不到它的
    原始字节，也找不到十六进制写法；keystore 里只有包裹后的数据密钥。再开机：自动解锁、已保护，上联口只有入口。"""
    _use_iface(vm, iface)
    exit_ip = _device_mode(vm)
    vm.restart()
    present = tpm_nv_indices() & set(DEVICE_KEY_SLOTS)
    assert len(present) == 1, present
    idx = present.pop()
    keyfile = RUN_DIR / "tpm-key.bin"
    out = tpm_inspect(["tpm2_nvread", idx, "-C", idx, "-s", "32", "-o", str(keyfile)],
                      ["tpm2_nvreadpublic", idx])
    assert not out[0].startswith("ERROR"), out[0]
    key = keyfile.read_bytes()
    keyfile.unlink()
    assert len(key) == 32 and len(set(key)) > 8, "读出来的不像随机密钥"
    for a in ("authread", "authwrite", "writedefine", "no_da", "written", "writelocked"):
        assert a in out[1], out[1]
    assert "policyread" not in out[1] and "authpolicy: 0x\n" not in out[1].replace(" ", "")
    raw = RUN_DIR / "vm-disk.raw"
    subprocess.run(["qemu-img", "convert", "-O", "raw", str(VM_DIR / "disk.qcow2"), str(raw)], check=True)
    try:
        import mmap

        with open(raw, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            for needle in (key, key.hex().encode(), key.hex().upper().encode()):
                assert m.find(needle) < 0, "设备密钥出现在存储上"
            assert m.find(b'"wrapped_dek"') >= 0, "对照：keystore 在这块盘上（找得到它的字段名）"
    finally:
        raw.unlink()
    cm = simconf.uplink_capture(router_mac=vm.wan_mac, router_ips=set())
    cap = cm.__enter__()
    try:
        vm.boot()
        vm.wait_privd()
        st = vm.wait_state("protected", timeout=240)
        assert st["unlock_method"] == "device", st
        assert wait_until(lambda: client_http() == exit_ip, timeout=60)
    finally:
        cm.__exit__(None, None, None)
    assert_no_leak(cap)


@needs_tpm
@TPM_IFACES
def test_rekey_replaces_the_device_key(vm, iface):
    """设备绑定下换口令（rekey）：新的设备密钥放进另一个槽，旧槽删掉（从外面看 TPM）；冷启动照样自动解锁。"""
    _use_iface(vm, iface)
    exit_ip = _device_mode(vm)
    vm.restart()
    before = tpm_nv_indices() & set(DEVICE_KEY_SLOTS)
    vm.boot()
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)
    vm.ctl("rekey", "device", input=[PASSWORD, PASSWORD])
    vm.restart()
    after = tpm_nv_indices() & set(DEVICE_KEY_SLOTS)
    assert len(before) == 1 and len(after) == 1 and before != after, (before, after)
    vm.boot()
    vm.wait_privd()
    assert vm.wait_state("protected", timeout=240)["unlock_method"] == "device"
    assert wait_until(lambda: client_http() == exit_ip, timeout=60)


@needs_tpm
@TPM_IFACES
def test_fresh_tpm_keeps_the_device_locked(vm, iface):
    """同一块盘、换一块新的 TPM（TPM 被清除、换了主板）：开机停在锁定状态（device_key_missing），不自动解锁，
    上联口上只有 ARP、DHCP（MAC 也换了：存着的那个在加密配置里，解不开），手机连不出去；手机的浏览器里是
    "自动解锁失败"那一页。换回原来那块 TPM，一切照旧。"""
    import shutil

    _use_iface(vm, iface)
    exit_ip = _device_mode(vm)
    vm.restart()
    saved = RUN_DIR / "tpm-saved"
    shutil.rmtree(saved, ignore_errors=True)
    shutil.copytree(VM_DIR / "tpm", saved)
    try:
        cm = simconf.uplink_capture(allowed=set(), router_mac="")
        cap = cm.__enter__()
        try:
            vm.boot(tpm="newtpm")
            vm.wait_privd()
            time.sleep(10)
            st = vm.status()
            assert (st["state"], st["reason"], st["unlock_method"]) == ("locked", "device_key_missing", "device"), st
            assert client_http(timeout=3) is None
            r = vm.ctl("unlock", input=PASSWORD, check=False)
            assert r.get("error") == "device_key_missing", r
            pub = webclient.call("/api/status", pin=webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem")))
            assert pub["json"]["public_status"]["reason"] == "device_key_missing", pub
            r = _ui("device_key_fail", {"UI_LANG": "zh", "WIPE": "0"})
            if r:
                assert "自动解锁失败" in r["page_text"], r["page_text"]
        finally:
            cm.__exit__(None, None, None)
            cap.router_mac = vm.mac()
        assert_no_leak(cap)
    finally:
        vm.restart()
        shutil.rmtree(VM_DIR / "tpm", ignore_errors=True)
        shutil.copytree(saved, VM_DIR / "tpm")
        shutil.rmtree(saved, ignore_errors=True)
    vm.boot()
    vm.wait_privd()
    assert vm.wait_state("protected", timeout=240)["unlock_method"] == "device"
    assert wait_until(lambda: client_http() == exit_ip, timeout=60)


@needs_tpm
@TPM_IFACES
def test_wipe_destroys_the_device_key(vm, iface):
    """紧急清除先删 TPM 里的设备密钥：清除之前拷走的 keystore 和加密配置放回去，同一块 TPM 也解不开了
    （device_key_missing）；从外面看 TPM，两个槽都没有了。清除删两遍设备密钥（S-1），第二遍碰到已经删掉的槽不算失败：
    日志里没有"TPM 里的设备密钥没能删掉"。"""
    _use_iface(vm, iface)
    _device_mode(vm)
    vm.sh("rm -rf /tmp/state-old && cp -a /etc/privd/state /tmp/state-old")
    mark = _log_mark(vm)
    vm.ctl("wipe", input=PASSWORD)
    st = vm.status()
    assert (st["state"], st["unlock_method"], st.get("device_key_remaining", False)) == ("unconfigured", None, False), st
    time.sleep(2)  # privd 的标准错误经 procd 进 logd，留一点时间
    lines = _privd_lines_since(vm, mark)
    assert "紧急清除" in lines and not [x for x in lines if "没能删掉" in x], lines
    vm.sh("cp -a /tmp/state-old/. /etc/privd/state/ && rm -rf /tmp/state-old")
    vm.restart_privd()
    st = vm.wait_state("locked", timeout=60)
    assert (st["reason"], st["unlock_method"]) == ("device_key_missing", "device"), st
    vm.restart()
    assert not (tpm_nv_indices() & set(DEVICE_KEY_SLOTS)), tpm_nv_indices()
    vm.boot()
    vm.wait_privd()
    assert vm.wait_state("locked", timeout=60)["reason"] == "device_key_missing"
    # 收尾：清掉放回去的那份，重新配置成设备绑定（另一种接口还要再跑一遍）
    vm.ctl("wipe", input=PASSWORD)
    assert vm.status()["state"] == "unconfigured"
    vm.ctl("init", "device", input=PASSWORD)
    vm.apply(vm_model())
    vm.wait_state("protected", timeout=180)
    assert vm.status()["unlock_method"] == "device"


DURESS = "vm-tpm-duress-heron-3"


def _log_mark(vm) -> str:
    """在系统日志里记一个记号，之后只看它后面的行"""
    token = f"masktest-{time.time_ns()}"
    vm.sh(f"logger -t masktest {token}")
    return token


def _privd_lines_since(vm, token: str) -> list[str]:
    """记号以后 privd 记的行（只留"privd[pid]: "后面的内容）"""
    out = []
    for x in vm.sh(f"logread | sed -n '/{token}/,$p'").splitlines():
        m = re.search(r".*\bprivd(?:\[\d+\])?: (.*)$", x)
        if m:
            out.append(m.group(1).strip())
    return out


@needs_tpm
def test_duress_login_in_emergency_destroys_the_device_key(vm):
    """胁迫口令（S-1，D134）在真固件、软件 TPM 上：设备绑定模式、设了胁迫口令，guard 被改动进入紧急状态以后，在登录页
    输入胁迫口令：回复和口令不对一样（401、auth_failed）；之后在后台清除，仍是紧急状态、回到未初始化；日志里和清除有关的
    只有"紧急清除"一行，没有"TPM 里的设备密钥没能删掉"；关机以后从外面看 TPM，两个设备密钥的槽都没有了。
    恢复以后照常是首次启动，重新配置成设备绑定"""
    _device_mode(vm)
    assert vm.ctl("duress-set", input=[PASSWORD, DURESS])["ok"]
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    mark = _log_mark(vm)
    vm.sh("nft add table inet rogue")
    try:
        st = vm.wait_state("emergency", timeout=30)
        assert st["reason"] == "guard_unknown_table: inet rogue", st
        # 每次失败之前先成功登录一次（限速器复位）：两次失败都是第一次失败，延迟和回复一样
        _web_login(pin)
        wrong = webclient.call("/api/login", "POST", {"password": "not-the-password-77"}, pin=pin, timeout=60)
        _web_login(pin)
        r = webclient.call("/api/login", "POST", {"password": DURESS}, pin=pin, timeout=60)
        assert (wrong["status"], wrong["json"].get("error")) == (401, "auth_failed"), wrong
        assert (r["status"], r["json"].get("error")) == (401, "auth_failed"), r
        assert r["json"] == wrong["json"], (r, wrong)
        st = wait_until(lambda: (x := vm.status())["unlock_method"] is None and x, timeout=60, interval=1)
        assert st and st["state"] == "emergency" and not st.get("device_key_remaining", False), vm.status()
        time.sleep(2)  # privd 的标准错误经 procd 进 logd，留一点时间
        lines = _privd_lines_since(vm, mark)
        wiped = [x for x in lines if "清除" in x or "胁迫" in x or "duress" in x.lower()]
        assert wiped == ["紧急清除"], lines
        assert not [x for x in lines if "没能删掉" in x], lines
    finally:
        vm.rc("nft delete table inet rogue")
        if vm.status()["state"] == "emergency":
            vm.ctl("recover", check=False)
    vm.wait_state("unconfigured", timeout=60)
    vm.restart()
    assert not (tpm_nv_indices() & set(DEVICE_KEY_SLOTS)), tpm_nv_indices()
    vm.boot()
    vm.wait_privd()
    assert vm.status()["state"] == "unconfigured"
    vm.ctl("init", "device", input=PASSWORD)
    vm.apply(vm_model())
    vm.wait_state("protected", timeout=180)
    assert vm.status()["unlock_method"] == "device"


@needs_tpm
def test_first_boot_with_a_crb_tpm(vm):
    """新盘、接 CRB 接口的 TPM（Intel PTT 那种），第一次开机：tpm_crb 在开机早期载入、接上了 TPM，/dev/tpmrm0
    只有 root 能用，privd 说设备绑定可用（向导会用默认的设备绑定，D77、D82）；开机过程中上联口只有 ARP、DHCP。"""
    vm.restart()
    vm.tpm_iface = "crb"
    cm = simconf.uplink_capture(allowed=set(), router_mac="")
    cap = cm.__enter__()
    try:
        simconf.sim("vm-start", "fresh", "tpm", "crb")
        vm.boot()
        vm.wait_privd()
        vm.wan_mac = vm.mac()
    finally:
        cm.__exit__(None, None, None)
        cap.router_mac = vm.wan_mac
    assert_no_leak(cap)
    assert _tpm_driver(vm) == "tpm_crb", vm.sh("dmesg | grep -i tpm | tail")
    for ln in vm.sh("ls -l /dev/tpm0 /dev/tpmrm0").splitlines():
        assert ln.split()[:4] == ["crw-------", "1", "root", "root"], ln
    st = vm.status()
    assert (st["state"], st["device_unlock_available"], st["device_key_backend"]) == ("unconfigured", True, "tpm"), st
    assert "device_unlock_reason" not in st, st


def test_no_tpm_wizard_falls_back_to_password(vm):
    """没有 TPM 的设备（新盘、不接 TPM）：privd 说设备绑定不可用（tpm_absent）；手机的浏览器里走向导，第 1 步说明
    改用密码解锁、断电后要输入管理员密码，初始化成口令模式，导入一个 IP 的分享链接以后已保护；上联口只有入口。
    断电重启以后停在锁定状态，输入管理员密码才恢复（D81）。"""
    import pytest

    vm.restart()
    cm = simconf.uplink_capture(allowed=set(), router_mac="")
    cap = cm.__enter__()
    try:
        simconf.sim("vm-start", "fresh", "notpm")
        vm.boot()
        vm.wait_privd()
        vm.wan_mac = vm.mac()
    finally:
        cm.__exit__(None, None, None)
        cap.router_mac = vm.wan_mac
    assert_no_leak(cap)
    assert wait_until(lambda: vm.status()["uplink_up"], timeout=120, interval=1), vm.status()
    st = vm.status()
    assert (st["device_unlock_available"], st["device_unlock_reason"], st["unlock_method"]) == \
        (False, "tpm_absent", None), st
    assert vm.rc("[ -e /dev/tpmrm0 ]") != 0
    # 第一份配置的健康检查要用模拟环境里的检测地址（镜像默认的是互联网上的）：换成手工启动、带测试参数的 privd，
    # 和 test_bootstrap_first_config 一样。它同样找不到 TPM。断电重启以后又是镜像里的 privd（检测地址已经在配置里）
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-test.sh", PRIVD_TEST)
    vm.sh("/etc/init.d/privd stop")
    assert wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-test.pid -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    assert vm.status()["device_unlock_reason"] == "tpm_absent"
    r = vm.ctl("init", "device", input=PASSWORD, check=False)
    assert r.get("error") == "device_unlock_unavailable: tpm_absent", r
    if not ui_runner.HAVE:
        if os.environ.get("CI"):
            pytest.fail("CI 上应该有 Playwright（Node 版）")
        pytest.skip("没有 Playwright（Node 版）")
    vm_holder[:] = [vm]
    host = VMHost(vm)
    link = (REPO / "sim" / "conf" / "subs" / "links.txt").read_text().split()[0]
    r = ui_runner.run_flow("notpm_wizard", host, {"PASSWORD": PASSWORD, "UI_LANG": "zh", "IMPORT_LINK": link,
                                                  "IMPORT_CAP": "reality", "EXIT_SINGLE": simconf.EXIT_SINGLE},
                           timeout=900)
    assert r["method"] == "passphrase" and r["phone"] == simconf.EXIT_SINGLE, r
    assert r["device_radio_disabled"] is True
    for c in host.caps:
        assert_no_leak(c)
    vm.restart()
    vm.boot(tpm="notpm")
    vm.wait_privd()
    st = vm.wait_state("locked", timeout=60)
    assert (st["unlock_method"], st["reason"]) == ("passphrase", ""), st
    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=240)
