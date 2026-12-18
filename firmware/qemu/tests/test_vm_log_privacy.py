"""真固件上的"设备上不留痕"（DESIGN.md §1.1 原则 6、§11.1；sim/tests/test_log_privacy.py 的虚拟机版）。

镜像里的 privd 是正式构建，由 /etc/init.d/privd 启动（procd 把它的标准错误交给 syslog），引擎的输出在
/var/run/privd/run/engine.log（内存盘）。记号和客户端的访问和模拟环境一样（sim/tests/logprivacy.py）：
- 线路 c2、入口断了（VPS-A 停了）、WireGuard 线路三段访问；
- 带令牌的订阅地址：导入、手动更新、按定时更新的规则检查（D89），拉不到的。镜像里的 privd 不信任模拟环境的 CA，
  能拉到的订阅用明文 http（和 test_vm_sub_update.py 一样），https 的那个拉不到（证书不认），也算一种失败；
- 客户端的 DHCP：手机的命名空间里用 scapy 做一次完整的 DHCP（DISCOVER、OFFER、REQUEST、ACK），报一个带记号的主机名
  （家里设备的名字），再发一个要错网段地址的 REQUEST（dnsmasq 回 NAK，这是它出错时也会记的那一类），最后释放。
每一段之后（logread 是个不大的环形缓冲区，不等到最后）在设备上扫：logread（syslog：privd、privweb、dnsmasq、netifd……）、
dmesg（内核日志）、/tmp 下（/var/run 就是 /tmp/run）所有的文件（日志、租约、运行时文件）、引擎的日志、`privd ctl status`
和 `view`，还有存储（/overlay/upper，日志不落盘）。
DHCP 另外查：dnsmasq 不记例行的那几行（DHCPDISCOVER、DHCPOFFER、DHCPREQUEST、DHCPACK）；租约文件（/tmp/dhcp.leases，
不是日志，但在设备上）里也没有主机名（dnsmasq 不用客户端报的名字，§6.1）。
"""

from __future__ import annotations

import importlib.util
import json
import re
import shlex
import subprocess
import sys

import pytest

from conftest import PASSWORD, REPO, RUN_DIR, ensure_dhcp, simconf, vm_model

_spec = importlib.util.spec_from_file_location("logprivacy", REPO / "sim" / "tests" / "logprivacy.py")
lp = importlib.util.module_from_spec(_spec)
sys.modules["logprivacy"] = lp
_spec.loader.exec_module(lp)

A = "198.51.100.10"
EXIT_MULTI = "192.0.2.20"
ENGINE_LOG = "/var/run/privd/run/engine.log"
# 设备上的日志（每一项是一条命令，输出经 grep 只留下含记号的行）
SINKS = (
    ("logread", "logread"),
    ("dmesg", "dmesg"),
    ("引擎的日志", f"cat {ENGINE_LOG}"),
    ("privd ctl status", "privd ctl status"),
    ("privd ctl view", "privd ctl view"),
)
# 和 test_vm_tailscale.py 一样的 WireGuard 节点（VPS-A 那一侧见 sim/conf/vps-a.json）
WG_NODE = {
    "id": "vpsa-wg", "name": "VPS-A（WireGuard）", "addresses": [A], "port": 51820, "protocol": "wireguard",
    "private_key": "iLYZ9rZ8o+gAN7JCdWdqmGPrIeatYcOIWEzicxRlg10=",
    "peer_public_key": "9JkY8pzJ2wE/PBzRbo8PiW/havKcGnajjAn3sSIDhB4=",
    "pre_shared_key": "CXoBi0guauQRSfgtfRvKrJ98OQg2x7k9vskKOBzZLOc=",
    "local_address": ["10.7.0.2/32"],
}
ROUTINE_DHCP = ("DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPACK", "DHCPRELEASE")

# 手机的命名空间里跑的 DHCP 客户端（scapy）：lease 做一次完整的 DHCP，nak 要一个错网段的地址，release 释放
DHCP_CLIENT = r"""
import json, random, sys
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, sendp, srp1
conf.verb = 0
conf.checkIPaddr = False
iface, mac, name, mode = sys.argv[1:5]
hw = bytes.fromhex(mac.replace(":", "")) + b"\0" * 10
xid = random.randrange(1 << 32)
def pkt(opts, src="0.0.0.0", dst="255.255.255.255", ciaddr="0.0.0.0", edst="ff:ff:ff:ff:ff:ff"):
    return (Ether(src=mac, dst=edst) / IP(src=src, dst=dst) / UDP(sport=68, dport=67)
            / BOOTP(chaddr=hw, xid=xid, flags=0x8000, ciaddr=ciaddr) / DHCP(options=opts + ["end"]))
def opts(p):
    return {o[0]: o[1] for o in p[DHCP].options if isinstance(o, tuple)} if p is not None and p.haslayer(DHCP) else {}
types = {1: "discover", 2: "offer", 3: "request", 5: "ack", 6: "nak"}
out = {}
if mode == "lease":
    o = srp1(pkt([("message-type", "discover"), ("hostname", name), ("param_req_list", [1, 3, 6])]), iface=iface,
             timeout=15)
    oo = opts(o)
    out["offer"] = o[BOOTP].yiaddr if oo.get("message-type") == 2 else None
    if out["offer"]:
        a = srp1(pkt([("message-type", "request"), ("server_id", oo["server_id"]), ("requested_addr", out["offer"]),
                      ("hostname", name), ("param_req_list", [1, 3, 6])]), iface=iface, timeout=15)
        ao = opts(a)
        out["reply"] = types.get(ao.get("message-type"))
        out["addr"] = a[BOOTP].yiaddr if a is not None else None
        out["server"] = oo["server_id"]
elif mode == "nak":
    r = srp1(pkt([("message-type", "request"), ("requested_addr", "10.99.99.99"), ("hostname", name)]), iface=iface,
             timeout=15)
    out["reply"] = types.get(opts(r).get("message-type"))
elif mode == "release":
    addr, server = sys.argv[5:7]
    sendp(pkt([("message-type", "release"), ("server_id", server)], src=addr, dst=server, ciaddr=addr), iface=iface)
    out["sent"] = True
print(json.dumps(out))
"""


def dhcp(m, mode: str, *extra: str) -> dict:
    r = subprocess.run(["ip", "netns", "exec", "ms-client", "python3", "-I", "-c", DHCP_CLIENT, "c0", m.mac,
                        m.hostname, mode, *extra], capture_output=True, text=True, timeout=90, check=False)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def vm_texts(vm, m) -> dict[str, str]:
    """设备上每个日志里含记号的行（grep 在虚拟机里做，经串口只传回这几行）"""
    pat = " ".join(f"-e {shlex.quote(n)}" for n in m.needles())
    out = {}
    for where, cmd in SINKS:
        o, _ = vm.con.run(f"{cmd} 2>/dev/null | grep -aF {pat} | cut -c1-400", timeout=180)
        out[where] = o
    # /tmp 下所有的文件（/var/run 就是 /tmp/run）：日志文件、租约、运行时文件。不算的两个是测试自己的：/tmp/.con.out
    # （控制台工具放上一条命令的输出），/tmp/.busybox_ash_history（串口控制台的 shell 记下测试敲的命令，里面有这些记号）
    o, _ = vm.con.run("find /tmp -type f ! -path /tmp/.con.out ! -path /tmp/.busybox_ash_history | xargs grep -aHF "
                      f"{pat} 2>/dev/null | cut -c1-400", timeout=180)
    out["/tmp 下的文件"] = o
    # 存储（可写层）：日志不落盘
    o, _ = vm.con.run(f"find /overlay/upper -type f | xargs grep -aHF {pat} 2>/dev/null | cut -c1-400", timeout=180)
    out["存储（/overlay/upper）"] = o
    return out


def scan(vm, m, phase: str) -> None:
    m.scan(vm_texts(vm, m), phase)


def assert_no_leaks(m) -> None:
    seen, out = set(), []
    for h in m.found:
        key = h.split("] ", 1)[-1]
        if key not in seen:
            seen.add(key)
            out.append(h)
    assert not out, f"设备的日志里出现了这一次的记号（{len(out)} 行）：\n" + "\n".join(out[:80])


@pytest.fixture(scope="module")
def ready(vm):
    """/etc/init.d/privd 启动的 privd、口令模式、上联口是 DHCP、模拟环境的标准配置"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    yield vm
    vm.apply(vm_model(), check=False)
    vm.wait_state("protected", timeout=180)


@pytest.fixture
def m():
    mk = lp.Markers.new()
    w = lp.World(mk)
    w.up()
    yield mk
    w.down()


def wait_exit(ip: str, timeout: float = 90) -> None:
    assert simconf.wait_until(lambda: simconf.client_http() == ip, timeout=timeout, interval=1), simconf.client_http()


def test_client_traffic_and_dhcp_leave_no_trace_on_the_image(ready, m):
    """c2、入口断了、WireGuard 三段客户端访问和一次带主机名的 DHCP 以后，设备的日志里没有访问的名字、地址和主机名"""
    vm = ready
    level = vm.sh("jsonfilter -i /var/run/privd/run/engine.json -e '@.log.level'")
    print("引擎日志的级别：", level)
    assert vm.rc(f"[ -f {ENGINE_LOG} ]") == 0, "引擎的日志就在这里（扫的是对的文件）"
    assert vm.rc("uci -q get system.@system[0].log_file") != 0, "syslog 不写文件（只在内存里）"
    assert vm.rc("uci -q get system.@system[0].log_ip") != 0, "syslog 不往外发"

    # 客户端的 DHCP
    lease = dhcp(m, "lease")
    print("DHCP：", lease)
    assert lease.get("reply") == "ack" and re.fullmatch(r"10\.88\.1\.\d+", lease.get("addr") or ""), lease
    leases = vm.sh("cat /tmp/dhcp.leases")
    print("租约：", leases)
    assert m.mac in leases, "租约记下了（DHCP 照常工作）"
    m.scan({"/tmp/dhcp.leases（租约，不是日志）": leases}, "DHCP")
    nak = dhcp(m, "nak")
    print("DHCP（错网段）：", nak)
    assert nak.get("reply") == "nak", nak
    dhcp(m, "release", lease["addr"], lease["server"])
    mac_lines = vm.con.run(f"logread | grep -aiF {shlex.quote(m.mac)}", 60)[0]
    print("logread 里带这个 MAC 的行：\n" + mac_lines)
    routine = [ln for ln in mac_lines.splitlines() if any(k in ln for k in ROUTINE_DHCP)]
    m.found.extend(f"[DHCP] logread（例行的 DHCP 行）: {ln.strip()}" for ln in routine)
    scan(vm, m, "DHCP")

    # c2
    got = lp.traffic(m, "ss")
    print("c2：", got)
    lp.check_traffic(got, EXIT_MULTI)
    lp.assert_reached_world(m, "ss")
    scan(vm, m, "c2")

    # 入口断了
    pid = (RUN_DIR / "vpsa.pid").read_text().strip()
    subprocess.run(["kill", pid], check=True)
    assert simconf.wait_until(lambda: not simconf.pid_alive(RUN_DIR / "vpsa.pid"), timeout=10)
    try:
        got = lp.traffic(m, "down")
        print("入口断了：", got)
        lp.check_traffic(got, None)
        scan(vm, m, "入口断了")
    finally:
        simconf.sim("start-vps", "a")
    vm.wait_state("protected", timeout=180)
    wait_exit(EXIT_MULTI)

    # WireGuard
    model = vm_model()
    model["nodes"].append(dict(WG_NODE))
    model["groups"].append({"id": "g-entry-wg", "name": "WireGuard", "members": ["vpsa-wg"], "policy": "failover"})
    model["chains"].append({"id": "c5", "name": "WireGuard 单跳", "hops": ["g-entry-wg"]})
    assert vm.apply(model).get("ok")
    vm.wait_state("protected", timeout=180)
    vm.ctl("switch-line", "c5", timeout=240)
    wait_exit(A)
    got = lp.traffic(m, "wg")
    print("WireGuard：", got)
    lp.check_traffic(got, A)
    lp.assert_reached_world(m, "wg")
    scan(vm, m, "WireGuard")
    vm.ctl("switch-line", "c2", timeout=240)
    print("引擎的日志：", vm.sh(f"wc -c < {ENGINE_LOG}").strip(), "字节")
    assert_no_leaks(m)
    assert level == "fatal", "镜像里的 privd 按设备上的设置生成引擎配置"


@pytest.mark.sub_update
def test_subscription_address_is_not_logged_on_the_image(ready, m):
    """带令牌的订阅地址（明文 http，镜像里的 privd 不信任模拟环境的 CA）：导入、手动更新、按定时更新的规则检查一次，
    拉不到的（404、https 的证书不认）；设备的日志里没有令牌"""
    vm = ready
    url = m.sub_url(scheme="http")
    r = vm.ctl("import", url, check=False, timeout=300)
    assert r.get("ok"), r
    r = vm.ctl("import", "--apply", url, check=False, timeout=300)
    assert r.get("ok") and r["import"]["applied"], r
    sid = r["import"]["subscription"]
    assert vm.ctl("update-subscription", sid, check=False, timeout=300).get("ok")
    assert vm.ctl("update-subscription", sid, "--apply", check=False, timeout=300).get("ok")
    r = vm.ctl("subscription-check", sid, check=False, timeout=900)
    assert r.get("ok") and r["sub_check"][0]["outcome"] == "unchanged", r
    for bad in (m.sub_url(scheme="http", kind="gone"), m.sub_url()):
        r = vm.ctl("import", bad, check=False, timeout=300)
        assert not r.get("ok"), r
    assert f"sub tok_{m.sub_path}" in (RUN_DIR / "web.log").read_text(), "对照：网站收到了带令牌的订阅请求"
    scan(vm, m, "订阅")
    assert_no_leaks(m)
