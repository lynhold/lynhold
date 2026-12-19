"""只给 IPv6 的上联（D115，DESIGN.md §6.10）在真固件上。

`sim.sh isp6 on` 把路由器的上联口从模拟环境的 ISP 换到一台"只给 IPv6 的运营商"（firmware/qemu/isp6）：路由通告带
PREF64（2001:db8:64::/96）、DHCPv6、DNS64（unbound，2001:db8:6::1）、NAT64（tayga，翻译出来的包经模拟环境的 ISP
出去）、一个原生 IPv6 的入口 [2001:db8:7::10]:8388（另一个网段，经默认路由连）。没有 DHCPv4。宿主机的内核关了 IPv6，这些只能在虚拟机里测。

看的是：
- 上联口连着、20 秒拿不到 IPv4 地址后打开 IPv6，从 PREF64 知道前缀，入口经 NAT64 连，手机照常上网；
- 原生 IPv6 的入口；
- PREF64 没了以后马上按 RFC 7050 经 DNS64 查到同一个前缀，引擎不重启；
- 换回给 IPv4 的 ISP 以后关掉 IPv6，引擎改用 IPv4；
- 首次配置的引导解析经 NAT64 导入带域名的订阅；
- 路由器和这台运营商之间全程只有允许的包；日志里没有上联口的 IPv6 地址和 NAT64 前缀。
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
import tempfile
import time
import warnings
from pathlib import Path

import pytest

from conftest import PASSWORD, REPO, RUN_DIR, WAN6_SEEN, ensure_dhcp, sim_ca, simconf, vm_model
from console import Console

wait_until = simconf.wait_until
client_http = simconf.client_http

ISP6_NET = ipaddress.ip_network("2001:db8:6::/64")
ISP6_DNS = "2001:db8:6::1"
NATIVE = "2001:db8:7::10"
# 不写死 OpenWrt 的版本（以前写死，换了版本、路径对不上时整个模块会悄悄跳过）：和 sim/sim.sh 一样从
# firmware/build.sh 读，sim.sh 开的就是这个文件
_OWRT_VER = os.environ.get("OWRT_VERSION") or re.search(
    r'^VER="\$\{OWRT_VERSION:-(.*)\}"$', (REPO / "firmware/build.sh").read_text(), re.M).group(1)
ISP6_IMAGE = Path(os.environ.get(
    "ISP6_IMAGE", REPO / f"firmware/out-isp6/openwrt-{_OWRT_VER}-isp6-x86-64-generic-squashfs-combined.img.gz"))

# CI 上（firmware.yml 每次都出这个镜像）找不到就不跳过：让测试报错，免得这些测试悄悄不跑
pytestmark = pytest.mark.skipif(not ISP6_IMAGE.exists() and not os.environ.get("CI"),
                                reason=f"没有只给 IPv6 的运营商的镜像 {ISP6_IMAGE}（firmware/qemu/isp6/build.sh）")


def nat64(v4: str) -> str:
    """模拟环境里的 IPv4 地址经这台运营商的 NAT64 前缀（2001:db8:64::/96，RFC 6052）换算成的地址"""
    return str(ipaddress.IPv6Address(int(ipaddress.IPv6Address("2001:db8:64::")) | int(ipaddress.IPv4Address(v4))))


VPSA6 = nat64(simconf.ENTRY[0])
ENTRY_NAT64 = {(VPSA6, "tcp", 8388), (VPSA6, "udp", 8388)}
ENTRY_V4 = {(simconf.ENTRY[0], "tcp", 8388), (simconf.ENTRY[0], "udp", 8388)}
ENTRY_NATIVE = {(NATIVE, "tcp", 8388), (NATIVE, "udp", 8388)}
V6_NODE = {"id": "vps6", "name": "VPS-6", "addresses": [NATIVE], "port": 8388, "protocol": "shadowsocks",
           "method": "2022-blake3-aes-128-gcm", "password": "Z3b6Hk0n3aRQd9f1VYyWkA=="}


def model6() -> dict:
    """模拟环境的标准配置，加一条只有原生 IPv6 地址的单跳线路（c6）"""
    m = vm_model()
    m["nodes"].append(V6_NODE)
    m["groups"].append({"id": "g-v6", "name": "IPv6 入口", "members": ["vps6"], "policy": "failover"})
    m["chains"].append({"id": "c6", "name": "IPv6 单跳", "hops": ["g-v6"]})
    return m


_isp6_con: Console | None = None


def isp6(state: str) -> None:
    """换上联的运营商。它是一台纯软件模拟的虚拟机，开机要一两分钟，比 simconf.sim 的超时长"""
    global _isp6_con
    if _isp6_con is not None:
        _isp6_con.s.close()
        _isp6_con = None
    simconf.sh("bash", simconf.SIM, "isp6", state, timeout=400)


def isp6_console() -> Console:
    """这台运营商的控制台。QEMU 的串口同时只服务一个连接，所以一直用同一个：测试失败时 pytest 留着报错里的局部变量，
    连接不关，另开的连接收不到任何输出，后面的测试都等不到提示符。虚拟机重新开过、连接断了时重新连"""
    global _isp6_con
    if _isp6_con is not None:
        try:
            _isp6_con.login(30)
            return _isp6_con
        except (OSError, TimeoutError):
            _isp6_con.s.close()
            _isp6_con = None
    c = Console(str(RUN_DIR / "isp6.serial"))
    c.login(180)
    _isp6_con = c
    return c


def family(vm) -> str | None:
    st = vm.ctl("status", check=False).get("status") or {}
    return st.get("uplink_family")


def privd_log(vm, n: int = 400) -> str:
    return vm.sh(f"logread | grep privd | tail -{n}")


def log_mark(vm) -> str:
    """在系统日志里记一个记号，之后只看它后面的行"""
    token = f"masktest-{time.time_ns()}"
    vm.sh(f"logger -t masktest {token}")
    return token


def privd_log_since(vm, token: str) -> str:
    return vm.sh(f"logread | sed -n '/{token}/,$p' | grep privd || true")


def uplink_settled(vm, quiet: float = 15) -> None:
    """上联口的地址 `quiet` 秒里没有变过，而且已保护。只给 IPv6 的上联刚接通几秒后拿到 DHCPv6 的租约，上联口多一个
    地址（docs/sim-findings.md 发现 86：改了以后 wan6 不再掉、引擎不再重启，由 test_wan6_comes_up_once 管着）：
    要比较引擎进程号、看地址的测试先等过这一下"""
    def calm() -> bool:
        mark = log_mark(vm)
        time.sleep(quiet)
        return "上联口的地址" not in privd_log_since(vm, mark)

    assert wait_until(calm, timeout=90, interval=0), privd_log(vm, 40)
    wait_v6(vm)


def nd_v6(vm) -> str:
    return vm.sh("nft list set netdev guard_nd nd_v6")


@contextlib.contextmanager
def v6_capture(bpf: str | None = None):
    """抓路由器上联口和这台运营商之间的全部帧（ms-router 里的 vtap6l；`bpf` 给了就只抓这些）。模拟环境的
    uplink_capture 抓的是 ISP 那一头，isp6 on 以后那里只看得到这台运营商自己"""
    fd, path = tempfile.mkstemp(suffix=".pcap", dir=str(RUN_DIR))
    os.close(fd)
    os.chmod(path, 0o666)
    proc = subprocess.Popen(
        ["ip", "netns", "exec", "ms-router", "tcpdump", "-i", "vtap6l", "--immediate-mode", "-U", "-n", "-w", path,
         *([bpf] if bpf else [])],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    assert proc.stderr is not None
    seen = []
    while True:
        line = proc.stderr.readline()
        seen.append(line)
        if "listening" in line:
            break
        assert line and len(seen) < 20, "tcpdump 没有开始监听：" + "".join(seen)
    try:
        yield Path(path)
    finally:
        time.sleep(1.0)
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)


def v6_violations(path: Path, mac: str, allowed: set[tuple[str, str, int]],
                  old_ipv4: set[tuple[str, str, int]] = frozenset()) -> tuple[list[str], set[str]]:
    """路由器发出的帧里不该有的（§6.10 "线上的样子"）：IPv4 只有 DHCP 的请求（换网络时 udhcpc 发 release 之前可能先
    问一次 ARP，不算）；IPv6 的源地址只能是 ::、链路本地、
    这台运营商给的网段；ICMPv6 只有路由请求、邻居请求和通告、组播侦听报告；DHCPv6 只发往 547；别的 TCP、UDP 只能去
    allowed。返回（违规的帧，见过的 TCP、UDP 目的地址）。
    old_ipv4：抓包从旧的 IPv4 地址还在的时候开始时用（发现 99）。换地址的顺序是 udhcpc 发 release、netifd 撤掉地址、
    新的 udhcpc 从 0.0.0.0 重新请求；这个请求以前，从释放的那个地址发往这些目的地的不算（引擎那时照常用它连入口）。
    请求以后的、抓包里没有 release 或者没有重新请求的照样算"""
    from scapy.all import BOOTP, DHCP, IP, TCP, UDP, ARP, Ether, IPv6, rdpcap
    from scapy.layers.inet6 import ICMPv6MLReport2, ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6ND_RS

    bad, dsts = [], set()
    waiting: list[tuple[str, str]] = []  # 换地址以前的：（源地址，帧）
    released, gone = None, False  # release 的是哪个地址；已经从 0.0.0.0 重新请求了
    for p in rdpcap(str(path)):
        if not p.haslayer(Ether) or p[Ether].src.lower() != mac:
            continue
        if p.haslayer(ARP):
            pass
        elif p.haslayer(IP):
            l4 = p[TCP] if p.haslayer(TCP) else p[UDP] if p.haslayer(UDP) else None
            if p.haslayer(UDP) and (l4.sport, l4.dport) == (68, 67):
                if p.haslayer(DHCP) and ("message-type", 7) in p[DHCP].options:
                    released = released or p[BOOTP].ciaddr
                elif released and not gone and p[IP].src == "0.0.0.0":
                    gone = True
                    waiting = [(src, f) for src, f in waiting if src != released]
            elif not gone and l4 and (p[IP].dst, "tcp" if p.haslayer(TCP) else "udp", l4.dport) in old_ipv4:
                waiting.append((p[IP].src, "IPv4 " + p.summary()))
            else:
                bad.append("IPv4 " + p.summary())
        elif p.haslayer(IPv6):
            src = ipaddress.ip_address(p[IPv6].src)
            if not (src.is_unspecified or src.is_link_local or src in ISP6_NET):
                bad.append(f"源地址 {src}：" + p.summary())
            elif any(p.haslayer(c) for c in (ICMPv6ND_RS, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6MLReport2)):
                pass
            elif p.haslayer(UDP) and (p[UDP].sport, p[UDP].dport) == (546, 547):
                pass
            elif p.haslayer(TCP) or p.haslayer(UDP):
                l4 = p[TCP] if p.haslayer(TCP) else p[UDP]
                key = (p[IPv6].dst, "tcp" if p.haslayer(TCP) else "udp", l4.dport)
                dsts.add(p[IPv6].dst)
                if key not in allowed:
                    bad.append(f"{key}：" + p.summary())
            else:
                bad.append(p.summary())
        else:
            bad.append(p.summary())
    return bad + [f for _, f in waiting], dsts


def assert_clean(path: Path, vm, allowed: set, old_ipv4: set = frozenset()) -> set[str]:
    bad, dsts = v6_violations(path, vm.wan_mac, allowed, old_ipv4)
    assert not bad, "上联口上不该有的帧：\n" + "\n".join(bad[:20])
    return dsts


def assert_log_private(vm) -> None:
    """日志只记打开了 IPv6、前缀的来源，不记上联口的 IPv6 地址和 NAT64 前缀（§6.10、承诺 6）"""
    log = privd_log(vm, 2000)
    own = vm.sh("ip -6 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1").split()
    assert own, "上联口应该有 IPv6 地址"
    for a in own + ["2001:db8:64::/96", "2001:db8:64::/"]:
        assert a not in log, f"日志里不该有 {a}"


def wait_v6(vm, want: str = "ipv6_nat64", timeout: float = 240) -> None:
    def ok():
        st = vm.ctl("status", check=False).get("status") or {}
        if st.get("uplink_family") != want:
            return False
        client_http(timeout=1)  # 有客户端流量，线路检查才做
        return st.get("state") == "protected"

    assert wait_until(ok, timeout=timeout, interval=2), (vm.ctl("status", check=False), privd_log(vm, 60))


# 发现 86 的线索，只在测试里加：odhcp6c 每个事件以后，dhcpv6.script 在子 shell 里 source /etc/odhcp6c.user.d/ 下的
# 文件（$1 网卡，$2 事件，$ADDRESSES、$RA_ADDRESSES、$PREFIXES 是这时的地址）。这个文件把事件名和地址记进系统日志
# （tag odhcp6c-event），看 wan6 掉一下的那一刻是哪个事件、地址变了什么。地址是模拟运营商的 2001:db8::/32；镜像里没有
# 这个文件，v6vm 收尾时删掉。privd 的日志（assert_log_private 查的）不带这一行
EVENT_HOOK = "/etc/odhcp6c.user.d/99-test-events"
EVENT_LINE = 'logger -t odhcp6c-event "$1 $2 addr=$ADDRESSES ra=$RA_ADDRESSES pfx=$PREFIXES"'
# 同样是发现 86 的线索：v6vm 期间一直抓路由器和这台运营商之间的路由请求、路由通告和 DHCPv6（宿主机这一侧），
# 看掉一下的那一刻有没有重新开始 DHCPv6（RELEASE、SOLICIT）、前面有没有收到路由通告。镜像里的 odhcp6c 默认的日志
# 级别不记这些，wan6 又是 netcfg 临时建的，测试改不了它的日志级别
CTRL_BPF = "(icmp6 and (ip6[40] == 133 or ip6[40] == 134)) or udp port 546 or udp port 547"
CTRL: dict[str, Path] = {}


def ctrl_summary(path: Path, router_mac: str, limit: int = 60, span: float = 60) -> list[str]:
    """抓到的路由请求、通告和 DHCPv6，从第一个算起 `span` 秒里的，一行一个：宿主机的 UTC 时间、谁发的、什么报文、
    通告的标志和前缀数、DHCPv6 的地址的两个生存期（不打印地址）"""
    import datetime

    from scapy.all import UDP, Ether, ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6NDOptPrefixInfo, rdpcap
    from scapy.layers.dhcp6 import DHCP6OptIAAddress

    out: list[str] = []
    t0 = None
    for p in rdpcap(str(path)):
        t = float(p.time)
        t0 = t if t0 is None else t0
        if t - t0 > span or len(out) >= limit:
            break
        who = "路由器" if p.haslayer(Ether) and p[Ether].src.lower() == router_mac.lower() else "运营商"
        when = datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3]
        if p.haslayer(ICMPv6ND_RS):
            what = "RS"
        elif p.haslayer(ICMPv6ND_RA):
            ra = p[ICMPv6ND_RA]
            n, q = 0, p
            while q is not None and q.haslayer(ICMPv6NDOptPrefixInfo):
                n += 1
                q = q[ICMPv6NDOptPrefixInfo].payload
            what = f"RA M={ra.M} O={ra.O} 生存期 {ra.routerlifetime} 前缀 {n} 个"
        elif p.haslayer(UDP):
            what = type(p[UDP].payload).__name__
            q = p
            lft = []
            while q is not None and q.haslayer(DHCP6OptIAAddress):
                a = q[DHCP6OptIAAddress]
                lft.append(f"{a.preflft}/{a.validlft}")
                q = a.payload
            if lft:
                what += " 地址生存期 " + " ".join(lft)
        else:
            continue
        out.append(f"{when} {who} {what}")
    return out


def _clock(ln: str) -> str:
    """logread 一行里的时间（时:分:秒）"""
    m = re.search(r"\d\d:\d\d:\d\d", ln)
    return m.group(0) if m else "?"


def _v6_count(side: str) -> str:
    """privd 的"上联口的地址：A → B"里一边的 IPv6 地址个数；只有 IPv4 地址时是 IPv4（不打印地址）"""
    m = re.search(r"IPv6 地址 (\d+) 个", side)
    if m:
        return m.group(1)
    return "0" if side.strip() == "无" else "IPv4"


def wan6_summary(win: list[str], restarts: int) -> list[str]:
    """窗口里 odhcp6c 的事件、privd 看到的上联口地址（只有个数）和重启引擎的次数，几行字（不打印地址）。
    D147 以后应该是 ra-updated（1 → 2）、bound（2 → 3），重启引擎一次（从 IPv4 换到 IPv6 那次）"""
    events = [f"{_clock(ln)} {ev}" for ln in win if (ev := _event(ln)) is not None]
    addrs = []
    for ln in win:
        if "privd" in ln and "上联口的地址：" in ln:
            a, _, b = ln.split("上联口的地址：", 1)[1].partition(" → ")
            addrs.append(f"{_clock(ln)} {_v6_count(a)} → {_v6_count(b)}")
    bound = any(e.endswith(" bound") for e in events)
    return [
        f"{os.environ.get('PYTEST_CURRENT_TEST', '?')}",
        "  odhcp6c 的事件：" + ("，".join(events) or "无"),
        "  privd 看到的上联口的 IPv6 地址个数：" + ("，".join(addrs) or "无"),
        f"  重启引擎 {restarts} 次；" + ("窗口里有 bound" if bound else "窗口里没有 bound（看不出拿到租约时怎样）"),
    ]


WAN6_UP = "Interface 'wan6' is now up"


def wan6_window(vm) -> list[str]:
    """wan6 第一次起来之前 15 行起（odhcp6c 发 RS、SOLICIT 失败的那些）的日志，odhcp6c、netifd 的全留，privd 的只留
    和上联有关的，最多 90 行。日志里没有 wan6 起来时是空的"""
    lines = vm.sh("logread | grep -E 'odhcp6c|netifd|privd' | tail -n 1500").splitlines()
    first = next((i for i, ln in enumerate(lines) if WAN6_UP in ln), None)
    if first is None:
        return []
    return [ln for ln in lines[max(0, first - 15):] if "privd" not in ln or "上联" in ln][:90]


def _event(ln: str) -> str | None:
    """odhcp6c 的事件钩子记的一行里的事件名（ra-updated、bound、unbound……），别的行是 None"""
    if "odhcp6c-event" not in ln:
        return None
    parts = ln.split("odhcp6c-event", 1)[1].lstrip(":[]0123456789 ").split()
    return parts[1] if len(parts) > 1 else "?"


def wan6_restarts(win: list[str]) -> int:
    return sum("上联口换了地址，重启引擎" in ln for ln in win)


def wan6_verdict(win: list[str]) -> tuple[str, str]:
    """发现 86 的判定，只看日志（CI 第十八、十九、二十轮的日志都判成 fail，第二十二轮的判成 ok）。返回
    ("ok" | "warn" | "fail", 为什么)：
    - 日志里没有 wan6 起来，或者窗口里没有 `bound`（没拿到租约，看不出拿到时怎样）：fail，免得白白通过。
    - odhcp6c 起来时 RS 或 SOLICIT 发不出去（链路本地地址还在做重复地址检测）：privd 记了"等不到"（超过 3 秒，
      机器慢）是 warn；没记，说明 D145 等的那一步没起作用：fail。
    - wan6 起来以后掉过（"lost the connection"），或者 privd 第二次因为上联口的地址变了重启引擎（第一次是从 IPv4
      换到 IPv6）：wan6 起来以后 odhcp6c 发过 `unbound`（重新开始 DHCPv6：路由通告比整个 DHCPv6 交换还慢，
      D145 写过这时照样掉一下，是网络的时序）而 RS、SOLICIT 都发得出去时是 warn，别的都是 fail。"""
    first = next((i for i, ln in enumerate(win) if WAN6_UP in ln), None)
    if first is None:
        return "fail", "日志里没有 wan6 起来"
    events = [_event(ln) for ln in win]
    if "bound" not in events:
        return "fail", "wan6 起来以后的日志里没有 bound（没拿到 DHCPv6 的租约，看不出拿到时 wan6 和地址怎样）"
    send_failed = any("Failed to send RS" in ln or "Failed to send SOLICIT" in ln for ln in win)
    ll_slow = any("的链路本地地址" in ln and "还不能用" in ln for ln in win)
    if send_failed and not ll_slow:
        return "fail", "odhcp6c 起来时 RS 或 SOLICIT 发不出去，privd 却没有记链路本地地址等不到（D145 没起作用）"
    lost = any("wan6" in ln and "has lost the connection" in ln for ln in win)
    restarts = wan6_restarts(win)
    if lost or restarts >= 2:
        why = ("wan6 起来以后掉过又起来" if lost
               else f"privd 因为上联口的地址变了重启了 {restarts} 次引擎（从 IPv4 换到 IPv6 以后不该再有）")
        if "unbound" in events[first + 1:] and not send_failed:
            return "warn", why + "；odhcp6c 重新开始过 DHCPv6（路由通告比租约慢，网络的时序）"
        return "fail", why
    if send_failed:
        return "warn", "odhcp6c 起来时 RS 或 SOLICIT 发不出去：privd 等链路本地地址超过 3 秒（机器慢），这次没掉"
    return "ok", ""


def wan6_details(vm, win: list[str], why: str) -> str:
    """判定不是 ok 时的信息：为什么、窗口里的日志、内核和 netifd 各自的 wan6 地址、路由请求、通告和 DHCPv6"""
    msg = f"发现 86：{why}，日志：\n" + "\n".join(win)
    try:
        msg += "\n内核里的地址：\n" + vm.sh("ip -6 -o addr show dev eth1")
        msg += "\nnetifd 的 wan6：\n" + vm.sh("ifstatus wan6 | jsonfilter -e '@[\"ipv6-address\"]'")
    except Exception as e:  # noqa: BLE001 只是线索
        msg += f"\n读地址失败：{e!r}"
    if "pcap" in CTRL:
        try:
            msg += "\n路由请求、通告和 DHCPv6（宿主机的 UTC 时间）：\n" + "\n".join(
                ctrl_summary(CTRL["pcap"], vm.wan_mac))
        except Exception as e:  # noqa: BLE001 只是线索
            msg += f"\n读抓包失败：{e!r}"
    return msg


def leave_isp6(vm) -> None:
    """换回给 IPv4 的 ISP，等上联口重新拿到 IPv4 地址（相当于换了一根网线：ifup 让 udhcpc 马上重新请求）"""
    isp6("off")
    # 已经是 IPv4（例如前面的测试断电重启过，开机时从给 IPv4 的 ISP 拿到了租约）：不再 ifup。ifup 让 udhcpc
    # 放掉租约重新请求，马上返回，这时状态还是"已保护"；后面的测试（例如 test_static_uplink 先停掉 ISP 的 DHCP）
    # 赶在新租约之前开始的话，上联口一直没有地址
    if family(vm) != "ipv4":
        vm.rc("ifup wan")
    # 等拿到 IPv4 地址、回到已保护再交给后面的测试
    assert wait_until(lambda: family(vm) == "ipv4" and vm.status()["state"] == "protected", timeout=180, interval=2), \
        (vm.ctl("status", check=False), privd_log(vm, 40))


@pytest.fixture(scope="module")
def v6vm(vm):
    """已保护的虚拟机（口令模式、标准配置加一条原生 IPv6 的线路），上联口接在只给 IPv6 的运营商上，已经经 NAT64 恢复。
    收尾时换回给 IPv4 的 ISP"""
    vm.boot()
    vm.wait_privd()
    if vm.rc("pgrep -f /tmp/privd-test.sh") == 0:
        # 前面的模块留下的手工启动的 privd（test_vm.py 的引导解析）：断电重启，回到镜像里的
        vm.reboot()
        vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    r = vm.apply(model6())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    assert family(vm) == "ipv4"
    assert "elements" not in nd_v6(vm), "只用 IPv4 的上联不该打开 IPv6"
    vm.sh(f"printf '%s\\n' {shlex.quote(EVENT_LINE)} > {EVENT_HOOK}")
    try:
        isp6("on")
        with v6_capture(CTRL_BPF) as ctrl:
            CTRL["pcap"] = ctrl
            yield vm
    finally:
        CTRL.pop("pcap", None)
        vm.rc(f"rm -f {EVENT_HOOK}")
        leave_isp6(vm)


def test_ipv6_only_uplink_over_nat64(v6vm):
    """拿不到 IPv4 地址 20 秒后打开 IPv6；前缀来自路由通告的 PREF64；入口（只有 IPv4 地址）经 NAT64 连"""
    vm = v6vm
    t0 = time.monotonic()
    with v6_capture() as cap:
        vm.sh("ifup wan")  # 换了网络：udhcpc 重新请求，拿不到 IPv4 地址
        assert wait_until(lambda: "eth1" in nd_v6(vm), timeout=120, interval=2), privd_log(vm, 40)
        opened = time.monotonic() - t0
        assert opened >= 18, f"{opened:.0f} 秒就打开了 IPv6，应该先等 20 秒 IPv4"
        wait_v6(vm)
        assert wait_until(lambda: client_http() == simconf.EXIT_MULTI, timeout=60, interval=2)
    dsts = assert_clean(cap, vm, ENTRY_NAT64, old_ipv4=ENTRY_V4)  # 抓包从 ifup 之前开始，旧地址还在
    assert VPSA6 in dsts, f"入口应该经 NAT64 连：{dsts}"
    sets = vm.sh("nft list set inet guard uplink6_ifaces; nft list set inet guard sb_entry6")
    assert "eth1" in sets and VPSA6 in sets, sets
    assert "elements" not in vm.sh("nft list set inet guard boot_entry6; nft list set inet guard portal_probe6")
    log = privd_log(vm)
    assert "打开 IPv6" in log and "前缀来自路由通告里的 PREF64" in log, log
    assert vm.status()["state"] == "protected"
    assert_log_private(vm)
    # 测试环境自己：这台运营商的路由通告一直稳定（同一网段里有两个地址时 odhcpd 在它们之间来回认，每次都改一下
    # 网段的生存期，路由器的地址和默认路由跟着掉一下）
    con = isp6_console()
    assert "rfc9096: eth0: changed" not in con.run("logread | grep odhcpd", timeout=30)[0]


def test_wan6_comes_up_once(v6vm):
    """发现 86（D145、D146、D147）：只给 IPv6 的上联先按路由通告起来，几秒后拿到 DHCPv6 的租约。拿到时 wan6 不掉，
    privd 也不因为上联口的地址变了再重启引擎（只有从 IPv4 换到 IPv6 那一次）。紧接着上一项（v6vm 第一次起来），
    在后面的测试有意让 wan6 掉之前。判定见 wan6_verdict；会话末尾打印事件、地址个数和重启次数（通过时也打印）"""
    vm = v6vm
    # 先等拿到租约（上一项结束时多半还没到），再等上联口的地址 15 秒没变过；等不到 bound 也往下走，由判定报出来
    wait_until(lambda: "bound" in [_event(ln) for ln in wan6_window(vm)], timeout=60, interval=2)
    uplink_settled(vm)
    win = wan6_window(vm)
    WAN6_SEEN.append(wan6_summary(win, wan6_restarts(win)))
    verdict, why = wan6_verdict(win)
    if verdict == "warn":
        warnings.warn(wan6_details(vm, win, why), stacklevel=1)
    elif verdict == "fail":
        pytest.fail(wan6_details(vm, win, why))


def test_native_ipv6_entry(v6vm):
    """只有原生 IPv6 地址的节点：经上联口的 IPv6 直接连；网站看到的是这台运营商经模拟 ISP 出去的地址"""
    vm = v6vm
    with v6_capture() as cap:
        assert vm.ctl("switch-line", "c6", timeout=180)["ok"]
        assert wait_until(lambda: client_http() == simconf.HOME_PUBLIC, timeout=90, interval=2), \
            (vm.ctl("status", check=False), privd_log(vm, 40))
    dsts = assert_clean(cap, vm, ENTRY_NAT64 | ENTRY_NATIVE)
    assert NATIVE in dsts, dsts
    assert NATIVE in vm.sh("nft list set inet guard sb_entry6")
    assert vm.ctl("switch-line", "c2", timeout=180)["ok"]
    assert wait_until(lambda: client_http() == simconf.EXIT_MULTI, timeout=90, interval=2)


def isp6_dns_state(con: Console) -> str:
    """按 RFC 7050 查不到前缀时运营商这一侧的样子：unbound 在不在、它的日志、在它自己上面问 ipv4only.arpa"""
    parts = []
    for cmd in ("ps | grep '[u]nbound' || echo 'unbound 没在运行'", "logread | grep -i unbound | tail -n 8",
                "ip -6 addr show dev eth0", "nslookup -type=AAAA ipv4only.arpa 2001:db8:6::1 2>&1 | tail -n 4"):
        try:
            out, _ = con.run(cmd, timeout=30)
        except (OSError, TimeoutError) as e:
            out = f"（没有运行：{e}）"
        parts.append(f"$ {cmd}\n{out}")
    return "\n".join(parts)


def test_dns64_when_pref64_goes_away(v6vm):
    """运营商不再通告 PREF64：前缀过期时 privd 马上按 RFC 7050 经 DNS64 查（只查 ipv4only.arpa），查到同一个前缀，
    这期间照用原来的，引擎不重启"""
    vm = v6vm
    con = isp6_console()
    uplink_settled(vm)
    mark = log_mark(vm)
    pid = vm.sh("cat /var/run/privd/engine.pid")
    try:
        with v6_capture() as cap:
            # reload（SIGHUP）：restart 的话 odhcpd 退出时会通告路由器生存期 0，默认路由掉一下
            con.run("uci -q delete dhcp.lan6.ra_pref64; uci commit dhcp; /etc/init.d/odhcpd reload", timeout=60)
            found = wait_until(lambda: "按 RFC 7050 查到了 NAT64 前缀" in privd_log(vm), timeout=360, interval=5)
            assert found, privd_log(vm, 40) + "\n---- 运营商这一侧 ----\n" + isp6_dns_state(con)
            assert family(vm) == "ipv6_nat64"
            assert wait_until(lambda: client_http() == simconf.EXIT_MULTI, timeout=30, interval=2)
        since = privd_log_since(vm, mark)
        assert "上联的地址族变了" not in since, since
        assert vm.sh("cat /var/run/privd/engine.pid") == pid, "前缀没变，引擎不该重启\n" + since
        assert_clean(cap, vm, ENTRY_NAT64 | {(ISP6_DNS, "udp", 53)})
        assert "elements" not in vm.sh("nft list set inet guard portal_probe6")
        assert_log_private(vm)
    finally:
        con.run("uci set dhcp.lan6.ra_pref64=2001:db8:64::/96; uci commit dhcp; /etc/init.d/odhcpd reload", timeout=60)


def probes_seen(path: Path, mac: str) -> tuple[set[str], set[tuple[str, int]], set[tuple[str, int]]]:
    """这台运营商（不是路由器）发出去的探测：ping 的目的地址，TCP、UDP 的（目的地址，端口）。确认探测真的到了线上"""
    from scapy.all import TCP, UDP, Ether, IPv6, rdpcap
    from scapy.layers.inet6 import ICMPv6EchoRequest

    pings, tcp, udp = set(), set(), set()
    for p in rdpcap(str(path)):
        if not p.haslayer(Ether) or p[Ether].src.lower() == mac or not p.haslayer(IPv6):
            continue
        dst = p[IPv6].dst
        if p.haslayer(ICMPv6EchoRequest):
            pings.add(dst)
        elif p.haslayer(TCP):
            tcp.add((dst, p[TCP].dport))
        elif p.haslayer(UDP):
            udp.add((dst, p[UDP].dport))
    return pings, tcp, udp


def test_isp_side_gets_no_answer(v6vm):
    """这台运营商把网段的 ULA、tun-out 的网段路由到路由器上联口的链路本地地址，再去问：网段和 tun-out 上路由器自己的
    地址、网段里别的地址（要经路由器转发）、上联口自己的地址。ping、DNS、网页都得不到回答，上联口不发出任何回应，
    要转发的包在路由器上没有走到邻居发现（§6.10"线上的样子"）"""
    vm = v6vm
    wait_v6(vm)
    con = isp6_console()
    ll = vm.sh("ip -6 -o addr show dev eth1 scope link | awk '{print $4}' | cut -d/ -f1").split()[0]
    own = vm.sh("ip -6 -o addr show dev eth1 scope global | awk '{print $4}' | cut -d/ -f1").split()
    inner = [ipaddress.ip_interface(a) for a in
             vm.sh("ip -6 -o addr show scope global | awk '$2 != \"eth1\" {print $4}'").split()]
    assert own, "上联口应该有全局地址"
    ula = [i for i in inner if i.network.prefixlen <= 64]
    assert ula and any(i.network == ipaddress.ip_network("fdfe:dcba:9876::/126") for i in inner), inner
    nets = sorted({str(i.network) for i in inner})
    forwarded = [str(i.network.network_address + 0x99) for i in ula]
    targets = [str(i.ip) for i in inner] + forwarded + own
    try:
        with v6_capture() as cap:
            for n in nets:
                out, rc = con.run(f"ip -6 route replace {n} via {ll} dev eth0")
                assert rc == 0, out
            for a in targets + [f"{ll}%eth0"]:
                out, rc = con.run(f"ping -c 2 -W 2 {a}", timeout=30)
                assert rc != 0, f"{a} 回应了 ping：{out}"
            for a in [str(i.ip) for i in ula] + own[:1]:
                for port in (80, 443):
                    out, rc = con.run(f"uclient-fetch -q -T 3 -O /dev/null 'http://[{a}]:{port}/'", timeout=30)
                    assert rc != 0, f"[{a}]:{port} 回应了：{out}"
                # busybox 的 nslookup 只在收到答案时打印 "Name:"；有没有回应以抓包为准（下面的 assert_clean）
                out, _ = con.run(f"nslookup site.test {a}", timeout=60)
                assert "Name:" not in out, f"{a} 回答了 DNS：{out}"
        pings, tcp, udp = probes_seen(cap, vm.wan_mac)
        missing = [a for a in targets + [ll] if a not in pings]
        assert not missing, f"这些 ping 没到线上（探测本身没发出去）：{missing}"
        for a in [str(i.ip) for i in ula] + own[:1]:
            assert {(a, 80), (a, 443)} <= tcp and (a, 53) in udp, (a, tcp, udp)
        # PREF64 在时不按 RFC 7050 查；放进白名单只是免得碰上前缀刚过期的那一刻
        assert_clean(cap, vm, ENTRY_NAT64 | {(ISP6_DNS, "udp", 53)})
        for a in forwarded:
            assert a not in vm.sh(f"ip -6 neigh show to {a}"), f"路由器为了转发去问了 {a} 的邻居"
        assert vm.status()["state"] == "protected"
    finally:
        for n in nets:
            con.run(f"ip -6 route del {n} via {ll} dev eth0")


def test_locked_router_keeps_ipv6_closed(v6vm):
    """锁定以后上联口只做 DHCPv4（D75）：接在只给 IPv6 的运营商上、拿不到 IPv4 地址，过了 20 秒照样不打开 IPv6，
    线上没有路由器发出的任何 IPv6 帧；解锁以后 20 秒打开，经 NAT64 回到已保护（§6.10"什么时候打开"）"""
    from scapy.all import Ether, IPv6, rdpcap

    vm = v6vm
    wait_v6(vm)
    vm.ctl("lock")
    # 关的时候 odhcp6c 先发 DHCPv6 的 release（链路本地地址）：关完了再开始抓
    assert wait_until(lambda: "elements" not in nd_v6(vm), timeout=30, interval=1), nd_v6(vm)
    assert wait_until(lambda: vm.sh("cat /proc/sys/net/ipv6/conf/eth1/disable_ipv6") == "1", timeout=10, interval=1)
    time.sleep(3)
    with v6_capture() as cap:
        vm.sh("ifup wan")  # 换了网络：udhcpc 重新请求，拿不到 IPv4 地址
        time.sleep(35)
        assert "elements" not in nd_v6(vm), "锁定时不该打开 IPv6"
    v6 = [p.summary() for p in rdpcap(str(cap))
          if p.haslayer(Ether) and p[Ether].src.lower() == vm.wan_mac and p.haslayer(IPv6)]
    assert not v6, "锁定时上联口发出了 IPv6：\n" + "\n".join(v6[:20])
    t0 = time.monotonic()
    vm.ctl("unlock", input=PASSWORD)
    assert wait_until(lambda: "eth1" in nd_v6(vm), timeout=120, interval=2), privd_log(vm, 40)
    assert time.monotonic() - t0 >= 15, "解锁以后应该先等 IPv4"
    wait_v6(vm)
    assert wait_until(lambda: client_http() == simconf.EXIT_MULTI, timeout=60, interval=2)


def test_router_lifetime_zero_fails_closed_and_comes_back(v6vm):
    """这台运营商停掉路由通告和 DHCPv6（odhcpd 退出时通告路由器生存期 0）：默认路由没了，地址随后过期。这期间是
    断网保护中，IPv6 照样开着，上联口只有允许的包，审计不报警；运营商恢复以后自己回到已保护（§6.10"测试"）"""
    vm = v6vm
    wait_v6(vm)
    con = isp6_console()
    mark = int(vm.sh("logread | grep -c privd"))

    def globals_() -> list[str]:
        return vm.sh("ip -6 -o addr show dev eth1 scope global").splitlines()

    try:
        with v6_capture() as cap:
            con.run("/etc/init.d/odhcpd stop", timeout=60)
            assert wait_until(lambda: "default" not in vm.sh("ip -6 route show table 100"), timeout=90, interval=2), \
                vm.sh("ip -6 route show table 100")
            # 断着时线路检查只在有客户端流量时按时查（§11.4）：等的时候手机一直在试着上网
            assert wait_until(lambda: (client_http(timeout=2), vm.status()["state"] == "fail_closed")[1],
                              timeout=480, interval=3), (vm.ctl("status", check=False), privd_log(vm, 40))
            assert wait_until(lambda: not globals_(), timeout=420, interval=5), globals_()
            assert vm.status()["state"] == "fail_closed"
            assert "eth1" in nd_v6(vm), "连着、没有 IPv4 地址：IPv6 照样开着"
            assert client_http(timeout=3) is None
            con.run("/etc/init.d/odhcpd start", timeout=60)
            wait_v6(vm, timeout=420)
            assert wait_until(lambda: client_http() == simconf.EXIT_MULTI, timeout=60, interval=2)
        assert_clean(cap, vm, ENTRY_NAT64 | {(ISP6_DNS, "udp", 53)})
        since = vm.sh(f"logread | grep privd | tail -n +{mark + 1}")
        assert "紧急断网" not in since, since
        assert_log_private(vm)
    finally:
        con.run("/etc/init.d/odhcpd start", timeout=60)


def test_back_to_ipv4_closes_ipv6(v6vm):
    """换回给 IPv4 的 ISP：拿到 IPv4 地址马上关掉 IPv6（DHCPv6 的 release 之后），引擎改回 IPv4"""
    vm = v6vm
    leave_isp6(vm)
    assert wait_until(lambda: family(vm) == "ipv4", timeout=120, interval=2), privd_log(vm, 40)
    assert wait_until(lambda: "elements" not in nd_v6(vm), timeout=30, interval=1), nd_v6(vm)
    assert vm.sh("cat /proc/sys/net/ipv6/conf/eth1/disable_ipv6") == "1"
    assert vm.rc("uci -q get network.wan6") != 0, "临时的 dhcpv6 接口应该撤掉了"
    wait_v6(vm, "ipv4")
    assert wait_until(lambda: client_http() == simconf.EXIT_MULTI, timeout=60, interval=2)
    assert "拿到了 IPv4 地址" in privd_log(vm)
    assert "elements" not in vm.sh("nft list set inet guard sb_entry6; nft list set inet guard uplink6_ifaces")


# ---------------- 首次配置的引导解析经 NAT64（D76、§6.10） ----------------

def test_bootstrap_over_nat64(vm):
    """紧急清除以后接在只给 IPv6 的运营商上走首次配置：没有同意时什么都不发；DoH（模拟环境的 9.9.9.9）经 NAT64 连，
    证书照样按 9.9.9.9 校验；订阅服务器经 NAT64；导入的节点是原来的 IPv4 地址。privd 手工启动（信任模拟环境的 CA），
    和 test_vm.py 的 test_bootstrap_first_config 一样。收尾时断电重启、换回 IPv4 的 ISP、恢复标准配置"""
    from test_vm import PRIVD_TEST

    sub = "https://www.site.test/sub/domain"
    doh6, web6 = nat64("9.9.9.9"), nat64(simconf.WEB)
    isp6("off")  # 上一项没走完时可能还接着
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-test.sh", PRIVD_TEST)
    vm.sh("/etc/init.d/privd stop")
    vm.rc("killall privd")
    assert wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    vm.wait_state("locked", timeout=60)
    # 发现 86 的线索（和 v6vm 一样）：odhcp6c 的事件进系统日志，宿主机这一侧抓路由请求、通告和 DHCPv6。第十九轮这一项
    # 失败（引导解析退回了明文 DNS），断言的信息是元组，pytest 截短了，引导解析的报告和 privd 的日志都没留下
    ctrl_stack = contextlib.ExitStack()
    try:
        vm.sh(f"printf '%s\\n' {shlex.quote(EVENT_LINE)} > {EVENT_HOOK}")
        isp6("on")
        # 抓包的网卡（vtap6l）isp6 on 以后才有（第二十轮先抓后开，tcpdump 找不到网卡）
        ctrl = ctrl_stack.enter_context(v6_capture(CTRL_BPF))
        vm.ctl("wipe", input=PASSWORD)
        assert vm.status()["state"] == "unconfigured"
        vm.ctl("init", "passphrase", input=PASSWORD)
        # 换了网络（相当于换了一根网线）：udhcpc 重新请求，拿不到 IPv4 地址。清除以后上联口本来就是 DHCP，
        # netcfg reset 没有改它的配置，netifd 不会重启它，原来的租约还在；向导里同样在 20 秒后打开 IPv6
        vm.rc("ifup wan")
        # 手工启动的 privd 的日志在 /tmp/privd-test.log（不进 logread）
        assert wait_until(lambda: family(vm) == "ipv6_nat64", timeout=180, interval=2), \
            (vm.ctl("status", check=False), vm.sh("tail -60 /tmp/privd-test.log; ip -6 addr; ip -6 route show table all"))

        with v6_capture() as cap:
            r = vm.ctl("import", "--apply", sub, check=False)
            assert r["error"] == "bootstrap_required", r
            plan = r["bootstrap"]
            assert (plan["doh"], plan["plain_dns"], plan["ipv6_only"]) == (["9.9.9.9"], [ISP6_DNS], True), plan
            time.sleep(2)
        assert_clean(cap, vm, set())

        allowed = {(doh6, "tcp", 443), (web6, "tcp", 443)} | ENTRY_NAT64
        with v6_capture() as cap:
            r = vm.ctl("import", "--apply", "--bootstrap", sub, check=False, timeout=300)
            assert r["ok"], (r, vm.sh("tail -20 /tmp/privd-test.log"))
            vm.wait_state("protected", timeout=180)
            assert wait_until(lambda: client_http() == simconf.EXIT_SINGLE, timeout=60, interval=2)
        bad, dsts = v6_violations(cap, vm.wan_mac, allowed)
        # 手工启动的 privd 的日志收尾重启以后就没了：失败时连同引导解析的报告、wan6 的事件、路由通告和 DHCPv6 一起
        # 留下。信息写成一个字符串（元组会被 pytest 截短）
        if bad:
            ctrl_stack.close()
            try:
                summary = ctrl_summary(ctrl, vm.wan_mac, limit=80, span=600)
            except Exception as e:  # noqa: BLE001 只是线索
                summary = [f"读抓包失败：{e!r}"]
            pytest.fail("\n".join([
                "上联口上不该有的帧：", *bad[:20],
                "引导解析的报告：" + json.dumps(r["import"].get("bootstrap"), ensure_ascii=False),
                "privd（/tmp/privd-test.log 末尾）：", vm.sh("tail -n 80 /tmp/privd-test.log"),
                "odhcp6c、netifd：", vm.sh("logread | grep -E 'odhcp6c|netifd' | tail -n 40"),
                "路由请求、通告和 DHCPv6（宿主机的 UTC 时间）：", *summary,
            ]))
        assert {doh6, web6, VPSA6} <= dsts, dsts
        rep = r["import"]["bootstrap"]
        assert rep["method"] == "doh" and {x["name"] for x in rep["resolved"]} == {"www.site.test", "vps-a.test"}, rep
        # 写进配置的是原来的 IPv4 地址，不是只在这个网络里有效的换算地址
        nodes = vm.ctl("model")["model"]["nodes"]
        addrs = {a for n in nodes for a in n["addresses"]}
        assert simconf.ENTRY[0] in addrs and not any(a.startswith("2001:db8:64") for a in addrs), addrs
        assert "elements" not in vm.sh("nft list set inet guard boot_entry6; nft list set inet guard boot_entry")
    finally:
        ctrl_stack.close()
        vm.rc(f"rm -f {EVENT_HOOK}")
        isp6("off")
        # 回到镜像里的 privd 和标准配置，后面的模块照常
        vm.reboot()
        vm.wait_privd()
        vm.wan_mac = vm.mac()
        vm.wait_state("locked", timeout=120)
        vm.ctl("unlock", input=PASSWORD)
        r = vm.apply(vm_model(), check=False)
        assert r.get("ok"), r
        vm.wait_state("protected", timeout=180)
