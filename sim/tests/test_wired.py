"""有线客户端口和插错线的保护（DESIGN.md §6.7、§7.3、§7.4，D107）。

路由器的 lan1 挂在网段网桥 seg1 下面（和手机的 wl0 一样），另一头是 ms-wired 的 w0。测试让 w0 演不同的东西：
一台普通的电脑；插错了口的光猫或 ISP 路由器（DHCP 服务器、路由通告）；交换机上另一台检测时不出声、
之后才发 DHCP 和路由通告的路由器。要验证的是：

- 物理口默认隔离，privd 检测通过后才放开；网线拔掉马上隔离；
- 口上接着别的路由器时一直隔离，视图里能看到；它那一侧只收得到隔离检测的 DHCP 探测（随机 MAC），
  看不到路由器的 MAC、我们的任何报文和手机的任何帧；
- 不靠检测的静态规则：别的路由器的 DHCP 和路由通告到不了手机，手机手工配了它的网段也通不到它；
- guard 刚加载、privd 还没起来时口是隔离的。
"""

import contextlib
import os
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest
from scapy.all import BOOTP, DHCP, ICMPv6ND_RA, IP, UDP, Ether, rdpcap

from conftest import (
    EXIT_MULTI, HAVE_V6, RUN_DIR, SIM_DIR, WEB, assert_no_leak, ctl, link_mac, ns, sim, uplink_capture, wait_state,
    wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

PORT = "lan1"
PC = "10.88.1.150"
PHONE = "10.88.1.100"
ROGUE = "192.168.77.1"
ROGUE6 = "fd77::1"
# 模拟环境的检测时间（sim.sh 的 PORT_CHECK_MS、PORT_RECHECK_SECS）
CHECK = 5
RECHECK = 3


def port() -> dict:
    ports = ctl("view")["view"]["ports"]
    return next(p for p in ports if p["dev"] == PORT)


def open_ports() -> str:
    return ns("router", "nft", "list", "set", "bridge", "guard_br", "client_ports").stdout + \
        ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_client_ports").stdout


def wait_port(state: str, timeout: float = CHECK + 6) -> dict:
    p = wait_until(lambda: (q := port())["state"] == state and q, timeout=timeout)
    assert p, f"{PORT} 没有变成 {state}：{port()}"
    return p


def replug() -> None:
    """拔掉网线再插上（网卡 down 的时候内核删掉经它的路由：是电脑的话把默认路由加回来）"""
    ns("wired", "ip", "link", "set", "w0", "down", check=True)
    time.sleep(0.3)
    ns("wired", "ip", "link", "set", "w0", "up", check=True)
    if PC in ns("wired", "ip", "-4", "addr", "show", "dev", "w0").stdout:
        ns("wired", "ip", "route", "replace", "default", "via", "10.88.1.1", check=True)


def reset_wired() -> None:
    for name in ("rogue-dhcp", "rogue-send"):
        with contextlib.suppress(FileNotFoundError, ValueError, ProcessLookupError):
            pid = int((RUN_DIR / f"{name}.pid").read_text())
            subprocess.run(["kill", str(pid)], check=False)
        (RUN_DIR / f"{name}.pid").unlink(missing_ok=True)
    ns("wired", "ip", "addr", "flush", "dev", "w0")
    ns("wired", "ip", "-6", "addr", "flush", "dev", "w0")
    ns("wired", "ip", "link", "set", "w0", "up")
    for a in (f"{ROGUE}/24", "192.168.77.50/24"):
        ns("client", "ip", "addr", "del", a, "dev", "c0")


@pytest.fixture
def wired():
    """每个测试从"口上接着一台没有地址的设备、口是放开的"开始，结束后恢复"""
    reset_wired()
    if port()["state"] != "open":
        replug()
        wait_port("open", timeout=CHECK + RECHECK + 8)
    yield
    reset_wired()
    replug()
    wait_port("open", timeout=CHECK + RECHECK + 8)


def as_pc() -> None:
    ns("wired", "ip", "addr", "add", f"{PC}/24", "dev", "w0", check=True)
    ns("wired", "ip", "route", "replace", "default", "via", "10.88.1.1", check=True)


def start_rogue(ra: bool = True) -> None:
    """插错了口的光猫或 ISP 路由器：192.168.77.1，DHCP 服务器；有 IPv6 时还发路由通告、做 DHCPv6"""
    ns("wired", "ip", "addr", "add", f"{ROGUE}/24", "dev", "w0", check=True)
    args = ["dnsmasq", "--keep-in-foreground", "--no-resolv", "--no-hosts", "--port=0", "--bind-interfaces",
            "--interface=w0", "--dhcp-range=192.168.77.100,192.168.77.200,1h", "--dhcp-option=3,192.168.77.1",
            f"--dhcp-leasefile={RUN_DIR}/rogue.leases", f"--pid-file={RUN_DIR}/rogue-dhcp.pid", "--user=root"]
    if ra and HAVE_V6:
        ns("wired", "ip", "-6", "addr", "add", f"{ROGUE6}/64", "dev", "w0", "nodad", check=True)
        args += ["--enable-ra", "--dhcp-range=fd77::100,fd77::1ff,64,1h", "--ra-param=w0,3"]
    subprocess.Popen(["ip", "netns", "exec", "ms-wired", *args], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)
    assert wait_until(lambda: (RUN_DIR / "rogue-dhcp.pid").exists(), timeout=5)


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
    time.sleep(0.25)
"""


def send_from_wired(kind: str, life: int = 1800, count: int = 8) -> None:
    """w0 上直接发 DHCP OFFER（广播）和/或路由通告（路由器生存时间 life）"""
    r = ns("wired", "python3", "-W", "ignore", "-c", SEND, kind, str(life), str(count), timeout=60)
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


DISCOVER = r"""
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, get_if_hwaddr, mac2str, srp
conf.checkIPaddr = False
mac = get_if_hwaddr("c0")
p = (Ether(dst="ff:ff:ff:ff:ff:ff", src=mac) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
     / BOOTP(chaddr=mac2str(mac), xid=0x5a5a4321, flags=0x8000) / DHCP(options=[("message-type", "discover"), "end"]))
ans, _ = srp(p, iface="c0", timeout=5, multi=True, verbose=0)
print(len([r for _, r in ans if r.haslayer(BOOTP) and r[BOOTP].xid == 0x5a5a4321]))
"""


def phone_offers() -> int:
    """手机在 WiFi（c0）上发 DHCP DISCOVER，收到几个 OFFER（模拟路由器自己不发 DHCP，收到的都是别人的）"""
    r = ns("client", "python3", "-W", "ignore", "-c", DISCOVER, timeout=30)
    assert r.returncode == 0, r.stderr
    return int(r.stdout.strip().splitlines()[-1])


def from_mac(frames, mac: str) -> list:
    return [f for f in frames if f.haslayer(Ether) and f[Ether].src.lower() == mac]


def dhcp_or_ra(frames) -> list:
    return [f for f in frames if (f.haslayer(UDP) and f[UDP].sport in (67, 547)) or f.haslayer(ICMPv6ND_RA)]


# ---------------- 普通的电脑 ----------------

def test_clean_port_opens_after_detection(wired):
    """插上网线先隔离，检测通过后放开：电脑经隧道上网、和同网段的手机互通，上联口没有泄漏"""
    as_pc()
    replug()
    # 刚插上：隔离着（两个集合里都没有它），电脑连路由器都够不到
    assert wait_until(lambda: port()["state"] in ("checking", "idle"), timeout=2), port()
    assert PORT not in open_ports()
    assert ns("wired", "ping", "-c1", "-W1", "10.88.1.1").returncode != 0
    t = time.monotonic()
    wait_port("open")
    assert time.monotonic() - t >= CHECK - 2.5, "没等检测窗口过完就放开了"
    assert f'"{PORT}"' in open_ports()
    with uplink_capture() as cap:
        r = ns("wired", "curl", "-sS", "-m", "6", f"http://{WEB}/", timeout=15)
        assert r.stdout.strip() == EXIT_MULTI, r.stdout + r.stderr
    assert_no_leak(cap)
    assert ns("wired", "ping", "-c2", "-W1", PHONE).returncode == 0, "有线的电脑和同网段的手机不通"


def test_unplug_quarantines_at_once(wired):
    """网线一拔马上隔离（不等检测、不等审计），插回去重新检测"""
    assert port()["state"] == "open"
    ns("wired", "ip", "link", "set", "w0", "down", check=True)
    assert wait_until(lambda: PORT not in open_ports(), timeout=1.5), open_ports()
    assert port()["state"] == "idle"
    ns("wired", "ip", "link", "set", "w0", "up", check=True)
    wait_port("checking", timeout=3)
    wait_port("open")


def test_open_port_survives_config_changes(wired):
    """放开的口不随配置变：换线路（引擎重启）、锁定再解锁的全程一直在两个集合里，privd 不重新检测它（日志里
    没有新的"有线口"行），口上的电脑不断。重新检测只跟着网线拔插、口出网桥和 privd 重启"""
    as_pc()
    log = RUN_DIR / "privd.log"
    before = log.read_text().count("有线口")
    samples: list[bool] = []
    stop = threading.Event()

    def watch() -> None:
        while not stop.is_set():
            samples.append(f'"{PORT}"' in open_ports())
            time.sleep(0.1)

    t = threading.Thread(target=watch, daemon=True)
    t.start()
    try:
        sim("switch-line", "c1")
        wait_state("protected", timeout=60)
        ctl("lock")
        sim("unlock")
        wait_state("protected", timeout=60)
        sim("switch-line", "c2")
        wait_state("protected", timeout=60)
    finally:
        stop.set()
        t.join()
    assert samples and all(samples), f"口被收回过：{samples.count(False)}/{len(samples)} 次采样不在集合里"
    assert log.read_text().count("有线口") == before, log.read_text()[-800:]
    assert port()["state"] == "open", port()
    assert ns("wired", "ping", "-c2", "-W1", PHONE).returncode == 0


BCAST = r"""
import sys, time
from scapy.all import IP, UDP, Ether, Raw, get_if_hwaddr, sendp
mac = get_if_hwaddr("w0")
pkts = [Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=sys.argv[1], dst="255.255.255.255") / UDP(sport=40000, dport=9)
        / Raw(b"bcast-seg"),
        Ether(src=mac, dst="01:00:5e:01:02:03") / IP(src=sys.argv[1], dst="239.1.2.3", ttl=1) / UDP(sport=40000, dport=5000)
        / Raw(b"mcast-seg"),
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="192.168.77.1", dst="255.255.255.255") / UDP(sport=40000, dport=9)
        / Raw(b"bcast-other")]
for _ in range(3):
    sendp(pkts, iface="w0", verbose=0)
    time.sleep(0.3)
"""


def test_segment_broadcast_and_multicast_cross_ports(wired):
    """网段内部的受限广播（255.255.255.255：网络唤醒、局域网游戏）和组播在有线口和 WiFi 之间照常转发；
    源地址不在网段里的同样的广播不转发"""
    as_pc()
    with capture("client", "c0") as at_phone:
        r = ns("wired", "python3", "-W", "ignore", "-c", BCAST, PC, timeout=60)
        assert r.returncode == 0, r.stderr
    got = {bytes(f[UDP].payload) for f in at_phone if f.haslayer(UDP) and f[UDP].sport == 40000}
    assert got == {b"bcast-seg", b"mcast-seg"}, got


# ---------------- 光猫或 ISP 路由器插到了客户端口 ----------------

def test_isp_router_on_client_port_stays_quarantined(wired):
    """§15"把 ISP 的线插到客户端口"：口一直隔离、视图里看得到；ISP 那一侧只收到隔离检测的探测；
    同网段的手机拿不到 ISP 的地址和路由通告"""
    start_rogue()
    router_macs = {link_mac("router", PORT), link_mac("router", "seg1"), link_mac("router", "wl0")}
    phone_mac = link_mac("client", "c0")
    rogue_mac = link_mac("wired", "w0")
    with capture("wired", "w0") as at_rogue, capture("client", "c0") as at_phone:
        replug()
        p = wait_port("held")
        assert p["signal"] in ("dhcp_server", "router_advert"), p
        assert PORT not in open_ports()
        # 隔离期间手机照常发广播、ARP、组播，还主动要地址
        assert phone_offers() == 0, "手机拿到了 ISP 的地址"
        ns("client", "ping", "-c2", "-W1", "-b", "10.88.1.255")
        ns("client", "ip", "addr", "add", "192.168.77.50/24", "dev", "c0", check=True)
        assert ns("client", "ping", "-c2", "-W1", ROGUE).returncode != 0, "手机直接通到了 ISP 路由器"
        # 过了重新检测的时间，ISP 路由器还在：照样隔离
        time.sleep(RECHECK + CHECK + 1)
        assert port()["state"] in ("held", "checking"), port()
        assert PORT not in open_ports()
    # ISP 一侧收到的帧（它自己发的不算）只有隔离检测的 DHCP DISCOVER：源地址 0.0.0.0、随机的 MAC，
    # 没有路由器的 MAC，没有手机的帧，没有我们的 DHCP、RA
    got = [f for f in at_rogue if f.haslayer(Ether) and f[Ether].src.lower() != rogue_mac]
    probes = [f for f in got if f.haslayer(BOOTP) and f[IP].src == "0.0.0.0" and f[UDP].dport == 67
              and f[BOOTP].op == 1]
    assert probes, "ISP 一侧没看到隔离检测的探测"
    others = [f.summary() for f in got if f not in probes]
    assert not others, f"ISP 一侧收到了探测以外的帧：{others[:10]}"
    for f in probes:
        src = f[Ether].src.lower()
        assert src not in router_macs and src != phone_mac, f"探测用了路由器或手机的 MAC：{src}"
        assert int(src.split(":")[0], 16) & 0x02, "探测的 MAC 不是本地管理的"
        opts = {o[0] for o in f[DHCP].options if isinstance(o, tuple)}
        assert not opts & {"hostname", "client_id", "vendor_class_id"}, opts
    # 手机这一侧：ISP 路由器的帧一个都没过来
    assert not from_mac(at_phone, rogue_mac), [f.summary() for f in from_mac(at_phone, rogue_mac)][:5]
    # 拿走 ISP 路由器：下一次重新检测放开
    reset_wired()
    wait_port("open", timeout=RECHECK + CHECK + 6)


def test_router_advert_only_is_detected(wired):
    """只发路由通告、不做 DHCP 的路由器（IPv6 上联的光猫一类）也认得出来"""
    if not HAVE_V6:
        pytest.skip("内核没有 IPv6")
    replug()
    wait_port("checking", timeout=3)
    # 隔离只停 RECHECK 秒，之后重新检测；测试发完才开始看，所以只发 1 秒（12 个要 3 秒，运行机慢时看不到隔离）
    send_from_wired("ra", life=1800, count=4)
    p = wait_port("held", timeout=CHECK + 4)
    assert p["signal"] == "router_advert", p


def test_route_only_advert_does_not_hold(wired):
    """路由器生存时间为 0 的路由通告（Thread 边界路由器一类，只通告路由）不算另一台路由器：口照常放开；
    网桥照样不把它转发给手机"""
    if not HAVE_V6:
        pytest.skip("内核没有 IPv6")
    rogue_mac = link_mac("wired", "w0")
    with capture("client", "c0") as at_phone:
        replug()
        wait_port("checking", timeout=3)
        send_from_wired("ra", life=0, count=4 * (CHECK + 1))
        wait_port("open", timeout=2)
    assert not dhcp_or_ra(from_mac(at_phone, rogue_mac))


# ---------------- 交换机上还挂着别的路由器 ----------------

def test_router_silent_during_detection_is_caught_by_static_rules(wired):
    """§15：交换机上的路由器在检测期间不出声，放开以后才发 DHCP 和路由通告。网桥照样丢掉它们（手机收不到），
    privd 看到以后把口放回隔离"""
    as_pc()
    replug()
    wait_port("open")
    rogue_mac = link_mac("wired", "w0")
    with capture("client", "c0") as at_phone:
        send_from_wired("both" if HAVE_V6 else "dhcp", count=6)
        # 隔离 RECHECK 秒以后就转入重新检测：先看状态，再停抓包、看帧
        p = wait_port("held", timeout=3)
        assert PORT not in open_ports()
    leaked = dhcp_or_ra(from_mac(at_phone, rogue_mac))
    assert not leaked, [f.summary() for f in leaked]
    assert p["signal"] in ("dhcp_server", "router_advert"), p
    # 它不再出声：重新检测后放开
    wait_port("open", timeout=RECHECK + CHECK + 6)


def test_phone_with_isp_address_cannot_reach_router_on_port(wired):
    """不靠检测：口放开着、那边的路由器一直不出声，手机手工配了它的网段，帧也转发不过去
    （网桥只转发本网段内部的流量）"""
    ns("wired", "ip", "addr", "add", f"{ROGUE}/24", "dev", "w0", check=True)
    assert port()["state"] == "open"
    ns("client", "ip", "addr", "add", "192.168.77.50/24", "dev", "c0", check=True)
    assert ns("client", "ping", "-c2", "-W1", ROGUE).returncode != 0
    assert ns("wired", "ping", "-c2", "-W1", "192.168.77.50").returncode != 0
    assert port()["state"] == "open"


# ---------------- privd 不在时 ----------------

def test_quarantined_while_privd_is_not_running(wired):
    """guard 刚加载、privd 还没起来：口是隔离的（集合空着），电脑和手机不通；privd 起来后检测、放开"""
    as_pc()
    assert ns("wired", "ping", "-c1", "-W1", PHONE).returncode == 0
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    guard = SIM_DIR.parent / "guard"
    r = ns("router", "nft", "-I", str(guard), "-f", str(guard / "guard.nft"))
    assert r.returncode == 0, r.stderr
    assert PORT not in open_ports()
    assert ns("wired", "ping", "-c2", "-W1", PHONE).returncode != 0, "privd 不在时有线口照样转发"
    assert ns("wired", "ping", "-c1", "-W1", "10.88.1.1").returncode != 0
    sim("start-privd")
    wait_port("open", timeout=CHECK + 8)
    assert ns("wired", "ping", "-c2", "-W1", PHONE).returncode == 0


# ---------------- 审计 ----------------

def test_switch_port_is_isolated_before_it_opens(wired):
    """平台写明接在交换芯片上的口（D153）：netifd 没有设成互相隔离时 privd 先补上再放开，放开以后被改掉也补回来；
    隔离只在这些口之间，电脑和手机、和网关照常通，照常经隧道上网。口平时（不在交换芯片上）不设"""
    isolated = lambda: ns("router", "cat", f"/sys/class/net/{PORT}/brport/isolated").stdout.strip()
    as_pc()
    assert isolated() == "0"
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    try:
        sim("start-privd", env={**os.environ, "SIM_SWITCH_PORTS": PORT})
        wait_port("open", timeout=CHECK + 8)
        assert isolated() == "1"
        assert ns("wired", "ping", "-c2", "-W1", PHONE).returncode == 0
        assert ns("wired", "ping", "-c1", "-W1", "10.88.1.1").returncode == 0
        ns("router", "ip", "link", "set", "dev", PORT, "type", "bridge_slave", "isolated", "off", check=True)
        assert wait_until(lambda: isolated() == "1", timeout=5), "放开的口不再隔离，privd 没有补上"
        assert port()["state"] == "open"
    finally:
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
        ns("router", "ip", "link", "set", "dev", PORT, "type", "bridge_slave", "isolated", "off", check=True)
        sim("start-privd")
    wait_port("open", timeout=CHECK + 8)
    assert isolated() == "0"


def test_audit_guards_the_bridge_table(wired):
    """有人绕过 privd 把隔离中的口加进放开的集合：审计改回来。二层表被删掉：按 guard 被改动处理，断网"""
    start_rogue(ra=False)
    replug()
    wait_port("held")
    for table, name in (("bridge guard_br", "client_ports"), ("netdev guard_nd", "nd_client_ports")):
        ns("router", "nft", "add", "element", *table.split(), name, f'{{ "{PORT}" }}', check=True)
    assert wait_until(lambda: PORT not in open_ports(), timeout=5), open_ports()
    reset_wired()
    ns("router", "nft", "delete", "table", "bridge", "guard_br", check=True)
    try:
        st = wait_until(lambda: (s := ctl("status")["status"])["state"] == "emergency" and s, timeout=10)
        assert st and st["reason"].startswith("guard_missing: bridge guard_br"), st
    finally:
        sim("reload-guard")
    wait_port("open", timeout=RECHECK + CHECK + 8)
