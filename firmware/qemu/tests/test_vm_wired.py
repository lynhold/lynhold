"""真固件上的有线客户端口和插错线的保护（DESIGN.md §6.7、§7.3，D107）。

虚拟机的 eth0 是有线客户端口。sim.sh vm-world 把它的另一头（tap 口 vtap0）和手机 ms-client 接在 ms-router 里的
网桥 br-vtap0 上，相当于路由器的客户端口插着一台交换机。这里再把 ms-wired（ms-router 的 lan1 的另一头）接到这台
交换机上，让它演光猫插错了口、交换机上还挂着另一台路由器；拔插网线用 QEMU 监视器的 set_link。

和模拟环境的 test_wired.py 比，这里验证的是真内核（6.12）、真 nft 1.1.6 和真 OpenWrt 网桥上的表现，用的是镜像里
的检测时间（检测 8 秒，隔离中的口每 60 秒重新检测一次）：

- 拔掉网线马上隔离（哪怕很快又插上），插回去先检测、通过以后放开，手机经隧道上网，上联口没有泄漏；
- 口上接着会发地址的路由器：一直隔离，视图里看得到原因；那台路由器只收得到隔离检测的 DHCP 探测（随机 MAC），
  看不到路由器的 MAC 和我们的任何报文；拿走以后下一次重新检测放开；
- 放开以后才出声的路由器（路由通告，真内核的 IPv6 路径）：马上隔离；路由器生存时间为 0 的通告不算。
- 二层表的转发规则（不靠检测的那一道）：虚拟机的 seg1 平时只有 eth0 一个口，网桥不在口之间转发。这一项热插第二块
  网卡挂到 seg1 下（和 WiFi 接口一样不在 PORT_DEVS 里），另一台路由器接在它后面：它的 DHCP、路由通告转发不到 eth0
  后面的手机，手机配了它的网段也通不到它；网段内部的单播、受限广播照常转发（对照）。
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, ICMPv6ND_RA, rdpcap

from conftest import CLIENT_PORT, CLIENT_PORT_MAC, PASSWORD, RUN_DIR, ensure_dhcp, monitor, simconf, vm_model

EXIT_MULTI = simconf.EXIT_MULTI
client_http = simconf.client_http
wait_until = simconf.wait_until
ns = simconf.ns
link_mac = simconf.link_mac

ROGUE = "192.168.77.1"
# 镜像里的检测时间（privd 的默认值）
CHECK = 8
RECHECK = 60
# 经串口问一次状态大约一秒；纯软件模拟下再多留一些
SLACK = 15

# ms-wired 在 w0 上直接发 DHCP OFFER 和/或路由通告（和 sim/tests/test_wired.py 的一样）
SEND = r"""
import sys, time
from scapy.all import BOOTP, DHCP, IP, IPv6, UDP, Ether, ICMPv6ND_RA, ICMPv6NDOptPrefixInfo, get_if_hwaddr, sendp
kind, life, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
mac = get_if_hwaddr("w0")
pkts = []
if kind in ("dhcp", "both"):
    pkts.append(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="192.168.77.1", dst="255.255.255.255")
                / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr="192.168.77.123", siaddr="192.168.77.1",
                                                  chaddr=b"\x02\x00\x00\x00\x00\x42", xid=0x1234)
                / DHCP(options=[("message-type", "offer"), ("server_id", "192.168.77.1"), ("router", "192.168.77.1"),
                                ("subnet_mask", "255.255.255.0"), "end"]))
if kind in ("ra", "both"):
    pkts.append(Ether(src=mac, dst="33:33:00:00:00:01") / IPv6(src="fe80::77", dst="ff02::1")
                / ICMPv6ND_RA(routerlifetime=life) / ICMPv6NDOptPrefixInfo(prefix="fd77::", prefixlen=64))
for _ in range(count):
    sendp(pkts, iface="w0", verbose=0)
    time.sleep(0.5)
"""


def port(vm) -> dict:
    return next(p for p in vm.ctl("view")["view"]["ports"] if p["dev"] == CLIENT_PORT)


def wait_port(vm, state: str, timeout: float) -> dict:
    p = wait_until(lambda: (q := port(vm))["state"] == state and q, timeout=timeout, interval=1)
    assert p, f"{CLIENT_PORT} 没有变成 {state}：{port(vm)}"
    return p


def unplug(vm) -> None:
    monitor("set_link lan off")
    assert wait_until(lambda: vm.rc(f"grep -q 0 /sys/class/net/{CLIENT_PORT}/carrier") == 0, timeout=10, interval=0.5)


def plug() -> None:
    monitor("set_link lan on")


def stop_rogue() -> None:
    with contextlib.suppress(FileNotFoundError, ValueError, ProcessLookupError):
        os.kill(int((RUN_DIR / "rogue-dhcp.pid").read_text()), signal.SIGTERM)
    (RUN_DIR / "rogue-dhcp.pid").unlink(missing_ok=True)
    ns("wired", "ip", "addr", "flush", "dev", "w0")


def start_rogue() -> None:
    """插错了口的光猫或 ISP 路由器：192.168.77.1，DHCP 服务器"""
    ns("wired", "ip", "addr", "add", f"{ROGUE}/24", "dev", "w0", check=True)
    subprocess.Popen(
        ["ip", "netns", "exec", "ms-wired", "dnsmasq", "--keep-in-foreground", "--no-resolv", "--no-hosts", "--port=0",
         "--bind-interfaces", "--interface=w0", "--dhcp-range=192.168.77.100,192.168.77.200,1h",
         "--dhcp-option=3,192.168.77.1", f"--dhcp-leasefile={RUN_DIR}/rogue.leases",
         f"--pid-file={RUN_DIR}/rogue-dhcp.pid", "--user=root"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait_until(lambda: (RUN_DIR / "rogue-dhcp.pid").exists(), timeout=5)


def send_from_wired(kind: str, life: int = 1800, count: int = 8) -> None:
    r = ns("wired", "python3", "-W", "ignore", "-c", SEND, kind, str(life), str(count), timeout=90)
    assert r.returncode == 0, r.stderr


@contextlib.contextmanager
def capture(nsname: str, iface: str):
    """在某个命名空间的网卡上抓全部帧，退出时读出来放进列表"""
    fd, path = tempfile.mkstemp(suffix=".pcap", dir=str(RUN_DIR))
    os.close(fd)
    Path(path).chmod(0o666)
    proc = subprocess.Popen(["ip", "netns", "exec", f"ms-{nsname}", "tcpdump", "-i", iface, "--immediate-mode",
                             "-U", "-n", "-w", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    assert proc.stderr is not None
    for _ in range(20):
        if "listening" in proc.stderr.readline():
            break
    frames: list = []
    try:
        yield frames
    finally:
        time.sleep(0.5)
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)
        frames.extend(rdpcap(path))


@pytest.fixture(scope="module")
def wvm(vm):
    """已保护的虚拟机（口令模式、模拟环境的标准配置），ms-wired 接在客户端口的交换机上"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    simconf.sh("ip", "netns", "exec", "ms-router", "ip", "link", "set", "lan1", "master", "br-vtap0")
    simconf.sh("ip", "netns", "exec", "ms-router", "ip", "link", "set", "lan1", "up")
    ns("wired", "ip", "link", "set", "w0", "up", check=True)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60)
    yield vm
    stop_rogue()
    plug()
    simconf.sh("ip", "netns", "exec", "ms-router", "ip", "link", "set", "lan1", "nomaster", check=False)
    vm.wait_client_port(timeout=RECHECK + CHECK + SLACK)


@pytest.fixture
def wired(wvm):
    """每项从"交换机上只有手机、口是放开的"开始，结束后恢复"""
    vm = wvm
    stop_rogue()
    plug()
    if not vm.client_port_open():
        vm.wait_client_port(timeout=RECHECK + CHECK + SLACK)
    yield vm
    stop_rogue()
    plug()
    vm.wait_client_port(timeout=RECHECK + CHECK + SLACK)


def test_replug_quarantines_then_detects(wired):
    """拔掉网线马上隔离；插回去先检测（手机这时连路由器都够不到），过了检测窗口放开，手机经隧道上网，上联口没有泄漏"""
    vm = wired
    assert port(vm)["state"] == "open"
    unplug(vm)
    assert wait_until(lambda: not vm.client_port_open(), timeout=5, interval=0.5), \
        vm.sh("nft list set bridge guard_br client_ports")
    assert port(vm)["state"] == "idle"
    plug()
    t = time.monotonic()
    wait_port(vm, "checking", timeout=10)
    assert not vm.client_port_open()
    assert client_http(timeout=2) is None, "检测期间手机经有线口出去了"
    wait_port(vm, "open", timeout=CHECK + SLACK)
    assert time.monotonic() - t >= CHECK - 3, "没等检测窗口过完就放开了"
    for table, name in (("bridge guard_br", "client_ports"), ("netdev guard_nd", "nd_client_ports")):
        assert f'"{CLIENT_PORT}"' in vm.sh(f"nft list set {table} {name}")
    with simconf.uplink_capture(router_mac=vm.wan_mac, router_ips=uplink_ips(vm)) as cap:
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    simconf.assert_no_leak(cap)


def test_isp_router_on_client_port_stays_quarantined(wired):
    """§15"把 ISP 的线插到客户端口"：口一直隔离、视图里看得到原因；ISP 路由器只收到隔离检测的探测，
    没有路由器的 MAC（客户端口、网段、上联口的都没有）和别的报文；拿走以后下一次重新检测放开"""
    vm = wired
    start_rogue()
    rogue_mac = link_mac("wired", "w0")
    phone_mac = link_mac("client", "c0")
    router_macs = {CLIENT_PORT_MAC, vm.wan_mac.lower(),
                   vm.sh(f"cat /sys/class/net/{CLIENT_PORT}/address").lower(),
                   vm.sh("cat /sys/class/net/seg1/address").lower()}
    # 从拔掉网线以后开始抓：之前口是放开的，路由器发到网段里的广播本来就会到交换机上
    unplug(vm)
    with capture("wired", "w0") as at_rogue:
        plug()
        p = wait_port(vm, "held", timeout=CHECK + SLACK)
        assert p["signal"] == "dhcp_server", p
        assert not vm.client_port_open()
        # 手机和 ISP 路由器在同一台交换机上，这台交换机整个被隔离：手机连不上路由器
        assert client_http(timeout=3) is None
        # 过了一次重新检测，ISP 路由器还在：照样隔离
        time.sleep(RECHECK + CHECK)
        assert port(vm)["state"] in ("held", "checking"), port(vm)
        assert not vm.client_port_open()
    got = [f for f in at_rogue if f.haslayer(Ether) and f[Ether].src.lower() not in (rogue_mac, phone_mac)]
    probes = [f for f in got if f.haslayer(BOOTP) and f[IP].src == "0.0.0.0" and f[UDP].dport == 67
              and f[BOOTP].op == 1]
    # 每次检测最多 3 个探测，看到 DHCP 服务器就停：插上时一次、重新检测一次，至少各一个
    assert len(probes) >= 2, f"两次检测都应该有探测：{len(probes)}"
    others = [f.summary() for f in got if f not in probes]
    assert not others, f"ISP 一侧收到了探测以外的帧：{others[:10]}"
    for f in probes:
        src = f[Ether].src.lower()
        assert src not in router_macs, f"探测用了路由器的 MAC：{src}"
        assert int(src.split(":")[0], 16) & 0x02, f"探测的 MAC 不是本地管理的：{src}"
        assert f[BOOTP].chaddr[:6] == bytes.fromhex(src.replace(":", "")), "探测的 chaddr 和源 MAC 不一致"
        opts = {o[0] for o in f[DHCP].options if isinstance(o, tuple)}
        assert not opts & {"hostname", "client_id", "vendor_class_id"}, opts
    assert len({f[Ether].src.lower() for f in probes}) == 1, "privd 这一次运行里的探测应该都用同一个随机 MAC"
    # 拿走 ISP 路由器：下一次重新检测放开，手机照常上网
    stop_rogue()
    wait_port(vm, "open", timeout=RECHECK + CHECK + SLACK)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)


def test_router_advert_after_release_is_caught(wired):
    """交换机上的路由器在检测期间不出声，放开以后才发路由通告：privd 看到以后把口放回隔离（真内核的 IPv6
    收包路径）；网段网桥不把通告交给路由器自己，路由器没有学到经它的默认路由"""
    vm = wired
    assert port(vm)["state"] == "open"
    send_from_wired("ra", life=1800, count=6)
    p = wait_port(vm, "held", timeout=SLACK)
    assert p["signal"] == "router_advert", p
    assert not vm.client_port_open()
    assert "fe80::77" not in vm.sh("ip -6 route show; ip -6 neigh show")
    wait_port(vm, "open", timeout=RECHECK + CHECK + SLACK)


def test_dhcp_offer_after_release_is_caught(wired):
    """放开以后才出现的 DHCP 服务器（交换机上的路由器开机慢）：马上隔离"""
    vm = wired
    assert port(vm)["state"] == "open"
    send_from_wired("dhcp", count=6)
    p = wait_port(vm, "held", timeout=SLACK)
    assert p["signal"] == "dhcp_server", p
    wait_port(vm, "open", timeout=RECHECK + CHECK + SLACK)


def test_route_only_advert_does_not_hold(wired):
    """路由器生存时间为 0 的路由通告（Thread 边界路由器一类，只通告路由）不算另一台路由器：口照常放开"""
    vm = wired
    unplug(vm)
    plug()
    wait_port(vm, "checking", timeout=10)
    send_from_wired("ra", life=0, count=2 * (CHECK + 4))
    p = wait_port(vm, "open", timeout=SLACK)
    assert p.get("signal") is None, p


def uplink_ips(vm) -> set[str]:
    out = vm.con.run("ip -4 -o addr show dev eth1")[0]
    return {ln.split()[3].split("/")[0] for ln in out.splitlines() if " inet " in ln}


# ---------------- 网段里的第二个口：二层表的转发规则 ----------------

SECOND_MAC = "52:54:00:4d:41:0a"


def ms_router(*args: str, check: bool = True):
    return simconf.sh("ip", "netns", "exec", "ms-router", *args, check=check)


@pytest.fixture
def second_port(wired):
    """热插一块网卡（tap 口 vtap2，在 ms-router 里和 ms-wired 接在网桥 br-vtap2 上），挂到 seg1 下；收尾时拔掉。
    ms-wired 这时只接在它后面，不在 eth0 的交换机上"""
    vm = wired
    ms_router("ip", "link", "set", "lan1", "nomaster")
    ms_router("ip", "tuntap", "add", "vtap2", "mode", "tap")
    ms_router("ip", "link", "add", "br-vtap2", "type", "bridge", "stp_state", "0", "forward_delay", "0",
              "mcast_snooping", "0")
    for i in ("vtap2", "lan1"):
        ms_router("ip", "link", "set", i, "master", "br-vtap2")
    for i in ("vtap2", "lan1", "br-vtap2"):
        ms_router("ip", "link", "set", i, "up")
    before = set(vm.sh("ls /sys/class/net").split())
    monitor("netdev_add tap,id=p2net,ifname=vtap2,script=no,downscript=no")
    monitor(f"device_add virtio-net-pci,netdev=p2net,id=p2nic,mac={SECOND_MAC}")
    dev = wait_until(lambda: next(iter(set(vm.sh("ls /sys/class/net").split()) - before), None), timeout=30, interval=1)
    try:
        assert dev, "热插的网卡没有出现"
        vm.sh(f"ip link set {dev} master seg1; ip link set {dev} up")
        assert wait_until(lambda: vm.rc(f"grep -q 1 /sys/class/net/{dev}/carrier") == 0, timeout=10, interval=0.5)
        yield vm, dev
    finally:
        if dev:
            vm.rc(f"ip link set {dev} nomaster; ip link set {dev} down")
        monitor("device_del p2nic")
        if dev:
            wait_until(lambda: vm.rc(f"[ -e /sys/class/net/{dev} ]") != 0, timeout=30, interval=1)
        monitor("netdev_del p2net")
        ms_router("ip", "link", "del", "br-vtap2", check=False)
        ms_router("ip", "link", "del", "vtap2", check=False)
        ms_router("ip", "link", "set", "lan1", "master", "br-vtap0", check=False)
        ns("client", "ip", "addr", "del", "192.168.77.50/24", "dev", "c0", check=False)
        ns("wired", "ip", "addr", "flush", "dev", "w0", check=False)
        vm.wait_state("protected", timeout=180)


def test_bridge_forwards_only_segment_traffic_between_ports(second_port):
    """另一台路由器接在网段的第二个口后面（相当于一个 WiFi 客户端是路由器）：它的 DHCP OFFER、路由通告到不了 eth0
    后面的手机；手机配了它的网段也 ping 不通它。对照：它用网段的地址时和手机互通，受限广播也过得来"""
    vm, _ = second_port
    rogue_mac = link_mac("wired", "w0")
    assert port(vm)["state"] == "open"
    with capture("client", "c0") as at_phone:
        send_from_wired("both", count=6)
    leaked = [f.summary() for f in at_phone if f.haslayer(Ether) and f[Ether].src.lower() == rogue_mac
              and ((f.haslayer(UDP) and f[UDP].sport in (67, 547)) or f.haslayer(ICMPv6ND_RA))]
    assert not leaked, f"另一台路由器的 DHCP、路由通告转发到了手机：{leaked[:5]}"
    # 不在网段里的地址之间不转发
    ns("wired", "ip", "addr", "add", f"{ROGUE}/24", "dev", "w0", check=True)
    ns("client", "ip", "addr", "add", "192.168.77.50/24", "dev", "c0", check=True)
    assert ns("client", "ping", "-c2", "-W1", ROGUE).returncode != 0, "手机直接通到了另一台路由器"
    ns("client", "ip", "addr", "del", "192.168.77.50/24", "dev", "c0", check=True)
    ns("wired", "ip", "addr", "flush", "dev", "w0", check=True)
    # 对照：网段内部的单播转发得过去，所以上面的不通是规则挡的
    ns("wired", "ip", "addr", "add", "10.88.1.150/24", "dev", "w0", check=True)
    assert ns("wired", "ping", "-c3", "-W2", "10.88.1.100").returncode == 0, "网段内部两个口之间不通"
    assert "fe80::77" not in vm.sh("ip -6 route show; ip -6 neigh show")
    assert vm.status()["state"] == "protected"
