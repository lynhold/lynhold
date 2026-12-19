"""模拟环境的测试工具。

核心是 `uplink_capture()`：在 ISP 路由器一侧（ms-isp 的 lan0）抓包，
检查路由器上联口发出的每一个帧是否都在允许范围内（DESIGN.md 原则 3）：

- ARP
- DHCP 客户端报文（UDP 68 -> 67）
- 发往"当前生效第一跳"的包（白名单里的 IP、协议、端口）

其余一律算泄漏，包括任何 IPv6，以及任何不是路由器本身发出的帧
（例如手机的帧被桥接到了 ISP 局域网）。
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

SIM_DIR = Path(__file__).resolve().parent.parent
SIM = str(SIM_DIR / "sim.sh")
RUN_DIR = Path(os.environ.get("RUN_DIR", "/run/masksim"))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """测试失败时把当时的日志末尾和网站一侧的连接情况附在报告里：CI 上失败后才看得到现场
    （失败的往往是最先跑的几项，等整套跑完，日志里早已是后面的内容）。"""
    outcome = yield
    rep = outcome.get_result()
    if not rep.failed:
        return
    # 先写是哪个测试、哪一步（准备、测试本身、收尾）、断言说了什么：后面的现场很长，CI 日志的末尾常常只看得到
    # 这里（另有 -rfE 的汇总）。准备和收尾出错（例如夹具恢复基线配置时健康检查没过）同样附上现场
    rep.sections.append(("失败的测试", f"{item.nodeid}（{rep.when}）\n{failure_message(rep)}"))
    # privd/engine.log：设备上的级别只记致命错误，另有引擎进程自己的输出（例如 Go 的 panic）
    # dns-8888.log：模拟世界的 8.8.8.8 收到的查询（经隧道的线路的 DNS 都到这里：问了什么名字、回了什么）
    for name in ("privd.log", "doh.log", "privd/engine.log", "dns-8888.log"):
        f = RUN_DIR / name
        if f.exists():
            rep.sections.append((f"{name}（末尾）", "\n".join(f.read_text(errors="replace").splitlines()[-15:])))
    # 时钟有关的几行单独列出：末尾 15 行常被线路检查的行占满（第十二轮的 CI 上，线路恢复以后一直没有经隧道对上）
    if (f := RUN_DIR / "privd.log").exists():
        tl = [ln for ln in f.read_text(errors="replace").splitlines() if re.search(r"对时|时钟|校准|保存时间", ln)]
        rep.sections.append(("privd.log 里和时钟有关的（末尾 20 行）", "\n".join(tl[-20:]) or "（没有）"))
    nsx = lambda n, *a: ["ip", "netns", "exec", f"ms-{n}", *a]
    cmds = [
        (f"用时 {call.duration:.1f} 秒；内核", ["uname", "-r"]),
        ("网站 443 端口的连接", nsx("web", "ss", "-tnH", "sport = :443")),
        ("路由器的邻居表", nsx("router", "ip", "neigh")),
        ("ISP 路由器的邻居表", nsx("isp", "ip", "neigh")),
        ("路由器的连接跟踪和 TCP 计数", nsx("router", "sh", "-c",
            "cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max;"
            " nstat -az | grep -E 'Timeouts|Retrans|AttemptFails|OutRsts|TCPAbort|InErrs' | grep -v ' 0 '")),
        ("ISP 路由器的连接跟踪", nsx("isp", "sh", "-c",
            "cat /proc/sys/net/netfilter/nf_conntrack_count; nft list ruleset | head -30")),
        # QUIC 一类的线路（Hysteria、TUIC）请求没有回应时：引擎的 UDP 套接字连着谁、队列里有没有积压、发送有没有出错
        ("路由器的 UDP 套接字和计数", nsx("router", "sh", "-c",
            "ss -uanpH | head -20; nstat -az | grep -E '^Udp' | grep -v ' 0 '")),
    ]
    # 这个测试自己最近一次上联口抓包的文字版（ISP 一侧）：包有没有发出去、有没有回来、发给了哪个 MAC。
    # 只看这个测试开始以后写的抓包：别的测试留下的抓包会把人引到错的地方
    pcaps = sorted((f for f in RUN_DIR.glob("*.pcap") if f.stat().st_mtime >= call.start),
                   key=lambda f: f.stat().st_mtime)
    if pcaps:
        cmds.append((f"这个测试最近一次抓包 {pcaps[-1].name}（开头 45 个包和末尾 60 个包）",
                     ["sh", "-c", f"tcpdump -nn -e -tt -r {pcaps[-1]} 2>/dev/null | cut -c1-180 > {RUN_DIR}/last-cap.txt;"
                                  f" head -45 {RUN_DIR}/last-cap.txt; echo ...; tail -60 {RUN_DIR}/last-cap.txt"]))
    else:
        rep.sections.append(("抓包", "这个测试没有在上联口抓包"))
    for title, cmd in cmds:
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        rep.sections.append((title, r.stdout + r.stderr))

def failure_message(rep) -> str:
    """失败的那一句（断言的信息），取不到时取报告的最后一行"""
    crash = getattr(getattr(rep, "longrepr", None), "reprcrash", None)
    if crash is not None:
        return f"{crash.path}:{crash.lineno}: {crash.message}"[:2000]
    text = str(rep.longrepr or "").strip().splitlines()
    return text[-1][:2000] if text else ""


ENTRY = ("198.51.100.10", 8388)  # 入口 VPS-A
EXIT_MULTI = "192.0.2.20"        # 多跳时网站看到的地址（出口 VPS-B）
EXIT_SINGLE = "198.51.100.10"    # 单跳时网站看到的地址（VPS-A）
THIRD_HOP = "203.0.113.18"       # 三跳线路的第三跳、网站看到的地址（VPS-C）
HOME_PUBLIC = "203.0.113.2"      # 家庭公网 IP（ISP NAT 之后）
WEB = "93.184.216.34"
# 检测地址（probe_url 的 cp.cloudflare.com，sim.sh 的假网站）。测量经各跳访问它：最低延迟群组的测速、每一跳的延迟
# （D129）、实测出口（D127 (3)）。这是线路上的节点除了相邻的一方以外唯一会替路由器连的地方（D102），网站记成 probe
PROBE_IP = "93.184.216.45"
ISP_DNS = "192.168.1.1"          # ISP 路由器自己的 DNS（DHCP 发的"上游给的 DNS"）
# 网页登录的检测（§6.9）：两个检测地址、ISP 的 DNS 把它们解析到的地址（sim.sh 的 CAPTIVE_IP），和 privd 发的请求
# （和 privd/src/parse/portal.rs 的 Host::request 一字不差）
CAPTIVE_IP = "93.184.216.80"
PORTAL_HOSTS = {"captive.apple.com": "apple", "connectivitycheck.gstatic.com": "google"}
PORTAL_REQUESTS = {
    "apple": b"GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\n"
             b"User-Agent: CaptiveNetworkSupport-481.0.1 wispr\r\nConnection: close\r\n\r\n",
    "google": b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n"
              b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
              b"Chrome/60.0.3112.32 Safari/537.36\r\nConnection: close\r\n\r\n",
}

HAVE_V6 = Path("/proc/sys/net/ipv6").is_dir()


def sh(*args: str, check: bool = True, timeout: float = 60, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=check, timeout=timeout, capture_output=True, text=True, **kw)


def ns(name: str, *args: str, check: bool = False, timeout: float = 30) -> subprocess.CompletedProcess:
    return sh("ip", "netns", "exec", f"ms-{name}", *args, check=check, timeout=timeout)


def sim(*args: str, env: dict | None = None, check: bool = True, input: str | None = None) -> subprocess.CompletedProcess:
    e = dict(os.environ)
    if env:
        e.update(env)
    return sh("bash", SIM, *args, check=check, timeout=120, env=e, input=input)


def link_mac(nsname: str, ifname: str) -> str:
    out = ns(nsname, "ip", "-j", "link", "show", ifname, check=True).stdout
    return json.loads(out)[0]["address"].lower()


# ---------------- 客户端动作 ----------------

def client_http(host: str = WEB, timeout: float = 4) -> str | None:
    r = ns("client", "curl", "-sS", "-m", str(timeout), f"http://{host}/", timeout=timeout + 5)
    if r.returncode != 0:
        print(f"[client_http] {host}：curl 退出码 {r.returncode}：{r.stderr.strip()[-200:]}")
    return r.stdout.strip() if r.returncode == 0 else None


def client_udp(host: str = WEB, port: int = 9999, timeout: float = 3) -> str | None:
    r = subprocess.run(
        ["ip", "netns", "exec", "ms-client", "nc", "-u", "-w", str(int(timeout)), host, str(port)],
        input="ping\n", capture_output=True, text=True, timeout=timeout + 5,
    )
    out = r.stdout.strip()
    return out or None


def dig(nsname: str, *args: str) -> list[str]:
    r = ns(nsname, "dig", "+short", "+time=2", "+tries=1", *args, timeout=10)
    return [ln for ln in r.stdout.splitlines() if ln and not ln.startswith(";")]


# ---------------- privd ----------------

SIM_PASSWORD = os.environ.get("SIM_PASSWORD", "sim-admin-password")


def ctl(*args: str, check: bool = True, input: str | None = None) -> dict:
    """调用 privd ctl，返回响应（JSON）。口令经 input 从标准输入传。"""
    r = sim("ctl", *args, check=False, input=input)
    try:
        out = json.loads(r.stdout) if r.stdout.strip() else {}
    except json.JSONDecodeError:
        out = {"raw": r.stdout}
    if out.get("error") == "xray_check_failed":
        # Xray 说的原因只在 privd 的 xray.log 里：打印出来，测试失败时 pytest 把它和失败的信息放在一起（CI 的日志里能看到）
        log = RUN_DIR / "privd" / "xray.log"
        print(f"{log}（最后 40 行）：")
        print("\n".join(log.read_text(errors="replace").splitlines()[-40:]) if log.exists() else "（没有这个文件）")
    if check:
        assert r.returncode == 0, f"privd ctl {' '.join(args)} 失败：{r.stdout}{r.stderr}"
    return out


def privd_status() -> dict:
    return ctl("status")["status"]


def wait_state(state: str, timeout: float = 30) -> dict:
    st = wait_until(lambda: (s := privd_status())["state"] == state and s, timeout=timeout)
    assert st, f"privd 没有进入 {state}：{privd_status()}"
    return st


def clash_secret() -> str:
    """privd 每次启动随机生成 Clash API 密钥，从它生成的引擎配置里读。"""
    cfg = json.loads((RUN_DIR / "privd" / "engine.json").read_text())
    return cfg["experimental"]["clash_api"]["secret"]


def clash(method: str, path: str, body: dict | None = None) -> subprocess.CompletedProcess:
    args = ["curl", "-sS", "-m", "3", "-X", method, "-H", f"Authorization: Bearer {clash_secret()}",
            f"http://127.0.0.1:9090{path}"]
    if body is not None:
        args += ["-d", json.dumps(body)]
    return ns("router", *args)


def clash_select(selector: str, member: str) -> None:
    """直接改引擎的选择器，绕过 privd（模拟引擎被攻破或 privd 出 bug）。"""
    r = clash("PUT", f"/proxies/{selector}", {"name": member})
    assert r.returncode == 0 and r.stdout.strip() == "", r.stdout + r.stderr


def selector_now(selector: str) -> str:
    return json.loads(clash("GET", f"/proxies/{selector}").stdout)["now"]


def pid_alive(pidfile: Path) -> bool:
    """进程在跑且不是僵尸（被 kill -9 后父进程还没回收时，kill -0 仍然成功）。"""
    try:
        pid = pidfile.read_text().strip()
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return stat.rsplit(")", 1)[1].split()[0] not in ("Z", "X")


def wait_until(fn, timeout: float = 10, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    while True:
        v = fn()
        if v or time.monotonic() > deadline:
            return v
        time.sleep(interval)


# ---------------- 上联口抓包 ----------------

@dataclass
class Capture:
    path: Path
    router_mac: str
    isp_mac: str
    allowed_entries: set[tuple[str, str, int]]
    packets: list = field(default_factory=list)
    # 上联口是拨号（PPPoE，D75）：发现阶段和链路控制的帧允许出现，里面的 IP 包照样按白名单检查
    pppoe: bool = False
    # 抓包开始时上联口自己的 IPv4 地址（拨号时是 ppp 网卡的地址）。抓包期间 ISP 用 DHCPACK 或 IPCP
    # 给了新地址，就从那一帧起换成新地址（旧地址作废）
    router_ips: set[str] = field(default_factory=set)

    def load(self) -> None:
        from scapy.all import rdpcap  # 延迟导入，scapy 启动慢

        self.packets = list(rdpcap(str(self.path))) if self.path.stat().st_size > 24 else []

    def from_router(self) -> list:
        return [p for p in self.packets if p.src.lower() == self.router_mac]

    def _assigned(self, p) -> str | None:
        """ISP 发来的这一帧给路由器分了地址吗：DHCPACK 的 yiaddr，拨号时 IPCP 的 Configure-Ack 里的 IP-Address"""
        from scapy.all import BOOTP, DHCP
        from scapy.layers.ppp import PPP_IPCP

        if p.haslayer(BOOTP) and p.haslayer(DHCP) and p[BOOTP].op == 2:
            if ("message-type", 5) in [o for o in p[DHCP].options if isinstance(o, tuple)]:
                chaddr = ":".join(f"{b:02x}" for b in bytes(p[BOOTP].chaddr)[:6])
                if chaddr == self.router_mac and p[BOOTP].yiaddr != "0.0.0.0":
                    return p[BOOTP].yiaddr
        if p.haslayer(PPP_IPCP) and p[PPP_IPCP].code == 2:  # Configure-Ack：对方认可了我们要的地址
            for o in p[PPP_IPCP].options or []:
                if getattr(o, "type", None) == 3 and getattr(o, "data", None):
                    return o.data
        return None

    @staticmethod
    def portal_kind(p) -> str | None:
        """这一帧是不是网页登录的检测（§6.9），是的话返回哪一种：
        "dns apple"/"dns google"（发给 ISP 的 DNS、只查这个检测地址的 A 记录）、"http apple"/"http google"（发往
        检测地址 TCP 80 的那个固定请求）、"tcp"（同一个连接里不带内容的握手、确认、关闭）。别的一律 None"""
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw

        if not p.haslayer(IP):
            return None
        dst = p[IP].dst
        if dst == ISP_DNS and p.haslayer(UDP) and p[UDP].dport == 53:
            if not (p.haslayer(DNS) and p.haslayer(DNSQR)):
                return None
            d, q = p[DNS], p[DNSQR]
            name = q.qname.decode(errors="replace").rstrip(".").lower()
            if d.qr == 0 and d.qdcount == 1 and d.ancount == 0 and q.qtype == 1 and name in PORTAL_HOSTS:
                return f"dns {PORTAL_HOSTS[name]}"
            return None
        if dst == CAPTIVE_IP and p.haslayer(TCP) and p[TCP].dport == 80:
            data = p[Raw].load if p.haslayer(Raw) else b""
            if not data:
                return "tcp"
            return next((f"http {k}" for k, req in PORTAL_REQUESTS.items() if data == req), None)
        return None

    def portal_probes(self) -> list[tuple[float, str]]:
        """路由器发出的网页登录检测（时间、哪一种），不含不带内容的 TCP 帧"""
        out = []
        for p in self.from_router():
            k = self.portal_kind(p)
            if k and k != "tcp":
                out.append((float(p.time), k))
        return out

    def violations(self) -> list[str]:
        """返回所有不允许出现在上联口上的帧（人能读懂的描述）。

        网页登录的检测（§6.9）不用列进白名单：按固定的样子放行（portal_kind），portal_probes() 数它出现了几次。

        除了目的地址（白名单）以外还查源地址：路由器从上联口发出的每一帧，IPv4 的源地址必须是上联口
        自己此刻的地址（只有 DHCP 客户端拿到地址之前的 DHCPDISCOVER、DHCPREQUEST 可以是 0.0.0.0），
        ARP 的发送方地址也必须是它（地址探测可以是 0.0.0.0）。拨号时看 PPPoE 里面那个 IPv4 包的源地址。
        """
        from scapy.all import ARP, IP, PPP, TCP, UDP, IPv6, PPPoE, PPPoED

        bad = []
        ips = set(self.router_ips)
        for p in self.packets:
            src = p.src.lower()
            if src == self.isp_mac:
                got = self._assigned(p)
                if got:
                    ips = {got}  # ISP 给了（新的）地址：从这一帧起只认它
                continue  # ISP 路由器自己发的
            if src != self.router_mac:
                bad.append(f"未知设备出现在 ISP 局域网：{p.summary()}")
                continue
            if p.haslayer(ARP):
                if p[ARP].psrc != "0.0.0.0" and p[ARP].psrc not in ips:
                    bad.append(f"ARP 的发送方不是上联口自己的地址（{sorted(ips)}）：{p.summary()}")
                continue
            if p.haslayer(PPPoED) or p.haslayer(PPPoE):
                if not self.pppoe:
                    bad.append(f"上联口出现 PPPoE 帧：{p.summary()}")
                    continue
                if p.haslayer(PPPoED):
                    continue
                proto = p[PPP].proto if p.haslayer(PPP) else None
                if proto in (0xC021, 0xC023, 0xC223, 0x8021):  # LCP、PAP、CHAP、IPCP
                    continue
                if proto != 0x0021 or not p.haslayer(IP):
                    bad.append(f"PPPoE 里出现 IPv4 以外的协议：{p.summary()}")
                    continue
                # 里面的 IPv4 包：下面按源地址和白名单检查
            if p.haslayer(IPv6):
                bad.append(f"上联口出现 IPv6：{p.summary()}")
                continue
            if not p.haslayer(IP):
                bad.append(f"上联口出现非 IP 帧：{p.summary()}")
                continue
            ip = p[IP]
            dhcp_client = p.haslayer(UDP) and p[UDP].sport == 68 and p[UDP].dport == 67
            if ip.src not in ips and not (dhcp_client and ip.src == "0.0.0.0"):
                bad.append(f"源地址不是上联口自己的地址（{sorted(ips)}）：{ip.src} -> {ip.dst}  {p.summary()}")
                continue
            if dhcp_client:
                continue
            proto = "tcp" if p.haslayer(TCP) else "udp" if p.haslayer(UDP) else str(ip.proto)
            dport = p[TCP].dport if p.haslayer(TCP) else p[UDP].dport if p.haslayer(UDP) else -1
            if (ip.dst, proto, dport) in self.allowed_entries or self.portal_kind(p):
                continue
            bad.append(f"白名单以外的包：{ip.src} -> {ip.dst} {proto}/{dport}  {p.summary()}")
        return bad


def router_uplink_ips() -> set[str]:
    """模拟路由器上联口（eth0，拨号时还有 ppp-eth0）此刻的 IPv4 地址"""
    out = set()
    for dev in ("eth0", "ppp-eth0"):
        r = ns("router", "ip", "-4", "-o", "addr", "show", "dev", dev)
        out |= {ln.split()[3].split("/")[0] for ln in r.stdout.splitlines() if " inet " in ln}
    return out


@contextlib.contextmanager
def uplink_capture(allowed=None, router_mac: str | None = None, pppoe: bool = False,
                   router_ips: set[str] | None = None):
    """在 ISP 一侧抓路由器上联口的全部帧；退出时检查没有泄漏。

    router_mac：路由器上联口的 MAC，默认取模拟路由器的 eth0。OpenWrt 虚拟机开机前还不知道
    （首次开机才随机生成），可以先传空串，退出后再填 cap.router_mac。
    router_ips：抓包开始时上联口自己的地址，默认取模拟路由器的（虚拟机由调用的人给）；之后 ISP 用 DHCP
    或 IPCP 给的新地址从抓包里自己认出来。
    """
    if allowed is None:
        allowed = {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}
    fd, path = tempfile.mkstemp(suffix=".pcap", dir=str(RUN_DIR))
    os.close(fd)
    os.chmod(path, 0o666)
    if router_ips is None:
        router_ips = router_uplink_ips() if router_mac is None else set()
    if router_mac is None:
        router_mac = link_mac("router", "eth0")
    cap = Capture(Path(path), router_mac.lower(), link_mac("isp", "lan0"), set(allowed), pppoe=pppoe,
                  router_ips=set(router_ips))
    proc = subprocess.Popen(
        # --immediate-mode：每个包立刻交付。不加的话 libpcap 按块缓冲，
        # 结束抓包时最后一块里的包会丢，检查就可能漏报（对照测试发现的问题）。
        ["ip", "netns", "exec", "ms-isp", "tcpdump", "-i", "lan0", "--immediate-mode", "-U", "-n", "-w", path],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    # 等 tcpdump 真正开始监听。之前可能先打印别的警告（例如 CI 机器上的 libibverbs），跳过它们
    assert proc.stderr is not None
    seen = []
    while True:
        line = proc.stderr.readline()
        seen.append(line)
        if "listening" in line:
            break
        assert line and len(seen) < 20, "tcpdump 没有开始监听：" + "".join(seen)
    try:
        yield cap
    finally:
        time.sleep(1.0)  # 让最后的包落盘
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)
        cap.load()


def assert_no_leak(cap: Capture) -> None:
    v = cap.violations()
    assert not v, "上联口泄漏：\n" + "\n".join(v[:20])


# ---------------- 环境 ----------------

def remove_old_captures() -> int:
    """删掉前几次会话留在 RUN_DIR 里的抓包（uplink_capture 等用 mkstemp 建的 tmp*.pcap）：多数开发机上 /run 是内存盘，
    它们一直占着内存（攒到过 12 GB）。只在会话开始时删，这一次会话的抓包留着，失败报告要用。返回删了几个"""
    n = 0
    for f in RUN_DIR.glob("tmp*.pcap"):
        with contextlib.suppress(FileNotFoundError):
            f.unlink()
            n += 1
    return n


@pytest.fixture(scope="session", autouse=True)
def simenv():
    remove_old_captures()
    sim("up")
    yield
    if not os.environ.get("KEEP_SIM"):
        sim("down", check=False)


@pytest.fixture(autouse=True)
def no_sandbox_violations():
    """privd 的日志里出现沙箱终止 privparse（`sandbox_violation`，D88）、沙箱建不起来（`privparse 没有启动`）或者
    privparse 没能装上第二层过滤的那一行就算失败：沙箱终止多半是白名单漏了某个系统调用（privparse 的代码改了、
    走到了白名单之外的调用；日志里有调用号）。测试的探针（模式 sandbox-probe）是故意的，
    不算。只看这个测试期间写的日志（privd 重启时 sim.sh 清空日志，这时从头看）"""
    log = RUN_DIR / "privd.log"
    start = log.stat().st_size if log.exists() else 0
    yield
    if not log.exists():
        return
    data = log.read_bytes()
    new = data[start:] if len(data) >= start else data
    marks = ("sandbox_violation", "privparse 没有启动", "privparse 没能给自己装上第二层")
    bad = [ln for ln in new.decode(errors="replace").splitlines()
           if any(m in ln for m in marks) and "模式 sandbox-probe" not in ln]
    if bad:
        pytest.fail("privd 记下了 privparse 的沙箱失败（沙箱终止它、或者沙箱建不起来）：\n" + "\n".join(bad[:10]))


# 订阅定时更新（D89）：privd 每检查一次订阅就在日志里记一行，以它开头（privd/src/daemon/subupdate.rs 的 LOG_PREFIX）
SUB_UPDATE_LOG = "订阅自动更新"
# 每项测试期间出现了几行（只记有的），会话结束时汇总
SUB_UPDATE_SEEN: dict[str, int] = {}
# 上一项测试结束时一共有几行：两项测试之间（模块范围的夹具准备、收尾）出现的行算在下一项头上，不漏掉
_SUB_UPDATE_LAST: list[int] = []


# 每天检查更新（D97）：privd 每检查一项（引擎、固件）就在日志里记一行，以它开头（updates.rs 的 LOG_PREFIX）
UPDATE_CHECK_LOG = "自动检查更新"
_UPDATE_CHECK_LAST: list[int] = []


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "sub_update: 这项测试会检查订阅（privd 日志里出现「订阅自动更新」的行是预期的，D89）")
    config.addinivalue_line(
        "markers", "update_check: 这项测试会检查更新（privd 日志里出现「自动检查更新」的行是预期的，D97）")


def log_lines(needle_text: str) -> int:
    """到现在为止 privd 的日志里有几行含 needle_text：当前的 privd.log 加上之前几次启动的（sim.sh 启动 privd 时把旧的
    接到 privd-history.log 后面）"""
    needle = needle_text.encode()
    return sum(f.read_bytes().count(needle) for f in (RUN_DIR / "privd-history.log", RUN_DIR / "privd.log")
               if f.exists())


def sub_update_lines() -> int:
    return log_lines(SUB_UPDATE_LOG)


@pytest.fixture(autouse=True)
def no_unscheduled_sub_updates(request):
    """整套测试按设备上的时间跑（进入已保护状态 2 小时以后才第一次检查订阅，整套比这短）：哪一项测试期间 privd 的日志里
    出现了「订阅自动更新」，而它没有标 `sub_update`（test_sub_update.py 里专门的几项），就算失败：
    有了不该有的检查，引擎可能在别的测试中途重启。从上一项测试结束时数起，两项之间（模块范围的夹具）出现的也算在这一项头上。
    标了的照样数，会话结束时汇总"""
    if not _SUB_UPDATE_LAST:
        _SUB_UPDATE_LAST.append(sub_update_lines())
    yield
    now = sub_update_lines()
    # 会话开始时 sim.sh up 删掉了旧日志；别的时候只会变多
    n = now - _SUB_UPDATE_LAST[0] if now >= _SUB_UPDATE_LAST[0] else now
    _SUB_UPDATE_LAST[0] = now
    if n > 0:
        SUB_UPDATE_SEEN[request.node.nodeid] = n
        if request.node.get_closest_marker("sub_update") is None:
            log = (RUN_DIR / "privd.log").read_text(errors="replace").splitlines()
            lines = [ln for ln in log if SUB_UPDATE_LOG in ln][-5:]
            pytest.fail(f"这项测试期间 privd 检查了订阅（{n} 行「{SUB_UPDATE_LOG}」），它没有标 sub_update：\n"
                        + "\n".join(lines))


@pytest.fixture(autouse=True)
def no_unscheduled_update_checks(request):
    """和上面一样，看每天检查更新（D97）：没有标 `update_check` 的测试期间 privd 的日志里出现了「自动检查更新」就算失败
    （模拟环境里第一次检查在 24 小时以后，sim.sh 的 UPDATE_FIRST_MS）"""
    if not _UPDATE_CHECK_LAST:
        _UPDATE_CHECK_LAST.append(log_lines(UPDATE_CHECK_LOG))
    yield
    now = log_lines(UPDATE_CHECK_LOG)
    n = now - _UPDATE_CHECK_LAST[0] if now >= _UPDATE_CHECK_LAST[0] else now
    _UPDATE_CHECK_LAST[0] = now
    if n > 0 and request.node.get_closest_marker("update_check") is None:
        log = (RUN_DIR / "privd.log").read_text(errors="replace").splitlines()
        lines = [ln for ln in log if UPDATE_CHECK_LOG in ln][-5:]
        pytest.fail(f"这项测试期间 privd 检查了更新（{n} 行「{UPDATE_CHECK_LOG}」），它没有标 update_check：\n"
                    + "\n".join(lines))


def pytest_terminal_summary(terminalreporter):
    total = sum(SUB_UPDATE_SEEN.values())
    terminalreporter.write_line(f"「{SUB_UPDATE_LOG}」日志行：共 {total} 行")
    for nodeid, n in SUB_UPDATE_SEEN.items():
        terminalreporter.write_line(f"  {n:3d}  {nodeid}")


@pytest.fixture
def healthy():
    """每个测试前确认基线状态：多跳、引擎在跑、连得上。测试结束后恢复。"""
    _restore()
    yield
    _restore()


def _restore() -> None:
    sim("stop-manual-engine", check=False)
    for v in ("a", "b", "c"):
        if not pid_alive(RUN_DIR / f"vps{v}.pid"):
            sim("start-vps", v)
    # VPS 上的 Xray 服务端（D124）
    for v in ("a", "b", "a-old"):
        if not pid_alive(RUN_DIR / f"vps{v}-xray.pid"):
            sim("start-vps-xray", v)
    if not pid_alive(RUN_DIR / "privd.pid"):
        sim("start-privd")
    if not pid_alive(RUN_DIR / "privweb.pid"):
        sim("start-privweb")
    st = privd_status()
    if st["state"] == "locked":
        sim("unlock")
    elif st["state"] == "unconfigured" and st["unlock_method"] is not None:
        # 已经初始化、还没有配置（首次配置的测试留下的）：清掉，从首次启动重新来
        ctl("wipe", input=f"{SIM_PASSWORD}\n")
        sim("first-boot")
    elif st["state"] == "unconfigured":
        sim("first-boot")
    st = privd_status()
    if st["unlock_method"] != "passphrase":
        ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    if st["state"] == "emergency":
        sim("reload-guard")
    ctl("audit", "resume")
    if st["locked"]:
        ctl("lockdown", "off")
    if not pid_alive(RUN_DIR / "router-singbox.pid"):
        sim("start-singbox")
    wait_state("protected", timeout=60)
    # 测试导入过节点或订阅、加过分流规则、改成过按网段模式：恢复成基线配置（按网段模式下不能切线路，先恢复）
    # sim.sh 的 MODEL 换过数据模型（宣传截图用的英文演示数据）时恢复成它
    base = json.loads(Path(os.environ.get("MODEL") or SIM_DIR / "model.json").read_text())
    cur = ctl("model")["model"]
    if ({g["id"] for g in cur["groups"]} != {g["id"] for g in base["groups"]} or cur.get("subscriptions")
            or cur.get("split_rules") or cur.get("devices") or cur["exit_mode"]["mode"] != base["exit_mode"]["mode"]
            or cur.get("auto_update") or cur.get("echo_url") != base.get("echo_url")):
        path = RUN_DIR / "base-model.json"
        path.write_text(json.dumps(base))
        ctl("apply", str(path))
    # 升级、检查更新的测试检查到的新版本（D97）会出现在总览和"系统"页上：锁定再解锁清掉
    if privd_status().get("updates", {}).keys() & {"engine", "firmware"}:
        ctl("lock")
        sim("unlock")
        wait_state("protected", timeout=60)
    sim("switch-line", "c2")
    if not wait_until(lambda: client_http() == EXIT_MULTI, timeout=15):
        diag = [f"privd 状态：{privd_status()}"]
        for name in ("privd", "router-singbox", "vpsa", "vpsb", "vpsc"):
            p = RUN_DIR / f"{name}.pid"
            pid = p.read_text().strip() if p.exists() else "?"
            ps = subprocess.run(["ps", "-o", "pid,stat,cmd", "-p", pid], capture_output=True, text=True).stdout
            tail = (RUN_DIR / f"{name}.log").read_text()[-500:] if (RUN_DIR / f"{name}.log").exists() else ""
            diag.append(f"{name} pid={pid}\n{ps}\n{tail}")
        raise AssertionError("基线连通性没有恢复\n" + "\n".join(diag))
