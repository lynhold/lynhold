"""日志里不留痕（DESIGN.md §1.1 原则 6、§11.1）的测试共用的部分：模拟环境（sim/tests/test_log_privacy.py）和
虚拟机（firmware/qemu/tests/test_vm_log_privacy.py）都用。

每次运行生成一组只有这一次才有的记号：客户端访问的名字（都带同一个随机的标签）、网站一侧临时加上的地址、
订阅地址路径和参数里的令牌、DHCP 里的主机名。客户端照着它们访问（成功的、经隧道失败的、隧道断了的），
之后在设备的每个日志里找这些记号：找到一个就是泄漏。

对照：同样的记号在外部世界的日志里必须找得到（出口的解析器 dns-8888.log、网站的日志），证明流量确实发生了，
扫描本身也认得出这些记号。

这个模块不依赖任何一个 conftest（两边的 conftest 不一样），自己调命令。
"""

from __future__ import annotations

import json
import os
import random
import re
import secrets
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

SIM_DIR = Path(__file__).resolve().parent.parent
RUN_DIR = Path(os.environ.get("RUN_DIR", "/run/masksim"))

# 外部世界（不是设备）的日志：扫描时跳过，当对照用。RUN_DIR 里别的 *.log 都算设备的
WORLD_LOGS = {
    "web.log", "web-far.log", "web-captive.log", "web-logprivacy.log", "dns-8888.log", "doh.log", "dns-isp.log",
    "vpsa.log", "vpsb.log", "headscale.log", "tsexit.log", "fakenet.log", "fakenet-far.log", "fakenet-captive.log",
    "isp-dhcp.log", "isp-dns.log", "isp-pppoe.log", "isp-portal.log", "portal.log", "swtpm.log", "vm.log",
    "vm-serial.log", "vpsa-xray.log", "vpsb-xray.log",
    "vpsa-old-xray.log", "web-big.log", "fakenet-big.log",
}

# 网站上一个假的 QUIC Initial（长包头、版本 1、8 字节的连接号，补到 1200 字节）：引擎不嗅探，当普通 UDP 转发
QUIC_INITIAL = (bytes([0xC3]) + (1).to_bytes(4, "big") + bytes([8]) + secrets.token_bytes(8) + bytes([0, 0])
                + bytes([0x44, 0xD0]) + secrets.token_bytes(4)).ljust(1200, b"\0")


def run(*args: str, timeout: float = 30, input: str | bytes | None = None, text: bool = True,
        check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=text, timeout=timeout, input=input, check=check)


def nsx(ns: str, *args: str, **kw) -> subprocess.CompletedProcess:
    return run("ip", "netns", "exec", ns, *args, **kw)


@dataclass
class Markers:
    """这一次运行的记号"""

    tag: str
    ok_ip: str          # 网站一侧临时加的地址，上面有 HTTP 和 UDP 回显：按 IP 访问成功
    refused_ip: str     # 网站一侧临时加的地址，什么都不监听：连接被拒绝
    blackhole_ip: str   # 骨干网把它丢进黑洞：连接超时
    sub_path: str       # 订阅地址路径里的令牌
    sub_query: str      # 订阅地址参数里的令牌
    mac: str            # DHCP 客户端的 MAC（虚拟机）
    found: list[str] = field(default_factory=list)  # 扫描到的泄漏（哪个日志：哪一行）

    @classmethod
    def new(cls) -> Markers:
        r = random.SystemRandom()
        a, b = r.sample(range(100, 250), 2)
        mac = "02:" + ":".join(f"{r.randrange(256):02x}" for _ in range(5))
        return cls(tag=secrets.token_hex(5), ok_ip=f"93.184.216.{a}", refused_ip=f"93.184.216.{b}",
                   blackhole_ip=f"198.18.{r.randrange(100, 250)}.{r.randrange(100, 250)}",
                   sub_path=secrets.token_hex(8), sub_query=secrets.token_hex(8), mac=mac)

    def name(self, kind: str, phase: str, zone: str = "site.test") -> str:
        """客户端访问的名字：site.test 下的都解析成网站；nx.test 下的是 NXDOMAIN；fail.test 出口的解析器不认识（REFUSED）"""
        return f"{kind}-{phase}-{self.tag}.{zone}"

    @property
    def hostname(self) -> str:
        """DHCP 里报的主机名（家里设备的名字）"""
        return f"Alices-iPhone-{self.tag}"

    def sub_url(self, scheme: str = "https", host: str = "www.site.test", kind: str = "tok") -> str:
        return f"{scheme}://{host}/sub/{kind}/{self.sub_path}?token={self.sub_query}&flag=1"

    def needles(self) -> list[str]:
        """在日志里找的字符串：名字都带 tag，主机名也是；地址另外按边界匹配（matches）"""
        return [self.tag, self.sub_path, self.sub_query, self.ok_ip, self.refused_ip, self.blackhole_ip]

    def _ip_re(self) -> re.Pattern:
        ips = "|".join(re.escape(i) for i in (self.ok_ip, self.refused_ip, self.blackhole_ip))
        return re.compile(rf"(?<![\d.])(?:{ips})(?![\d])")

    def matches(self, line: str) -> bool:
        return (self.tag in line or self.sub_path in line or self.sub_query in line
                or bool(self._ip_re().search(line)))

    def scan(self, texts: dict[str, str], phase: str = "") -> list[str]:
        """texts（哪里 -> 内容）里含记号的行；记进 found，返回这一次的"""
        hits = []
        for where, text in texts.items():
            for ln in text.splitlines():
                if self.matches(ln):
                    hits.append(f"[{phase}] {where}: {ln.strip()[:400]}" if phase else f"{where}: {ln.strip()[:400]}")
        self.found.extend(h for h in hits if h not in self.found)
        return hits


# ---------------- 外部世界：临时的地址、网站、黑洞 ----------------

class World:
    """网站命名空间里临时加两个地址（ok_ip 上跑一个 fakenet.py：HTTP 80 回来源地址、UDP 9999 回显；refused_ip 上什么都
    不监听），骨干网把 blackhole_ip 丢进黑洞（不回 ICMP，连接只能超时）。只动外部世界，不动设备"""

    def __init__(self, m: Markers):
        self.m = m
        self.proc: subprocess.Popen | None = None
        self.log = RUN_DIR / "web-logprivacy.log"

    def up(self) -> None:
        m = self.m
        self.down()
        nsx("ms-web", "ip", "addr", "add", f"{m.ok_ip}/32", "dev", "eth0", check=True)
        nsx("ms-web", "ip", "addr", "add", f"{m.refused_ip}/32", "dev", "eth0", check=True)
        nsx("ms-core", "ip", "route", "add", "blackhole", f"{m.blackhole_ip}/32", check=True)
        self.log.write_text("")
        self.proc = subprocess.Popen(
            ["ip", "netns", "exec", "ms-web", "python3", "-I", str(SIM_DIR / "fakenet.py"), "--addr", m.ok_ip,
             "--log", str(self.log)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        assert "fakenet ready" in line, f"临时的网站没有启动：{line}"

    def down(self) -> None:
        if self.proc is not None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
        m = self.m
        nsx("ms-web", "ip", "addr", "del", f"{m.ok_ip}/32", "dev", "eth0")
        nsx("ms-web", "ip", "addr", "del", f"{m.refused_ip}/32", "dev", "eth0")
        nsx("ms-core", "ip", "route", "del", "blackhole", f"{m.blackhole_ip}/32")


def world_logs() -> str:
    """外部世界的日志（对照用：记号应该在这里出现）"""
    out = []
    for name in sorted(WORLD_LOGS):
        f = RUN_DIR / name
        if f.exists():
            out.append(f.read_text(errors="replace"))
    return "\n".join(out)


# ---------------- 客户端（手机的命名空间） ----------------

def curl(url: str, timeout: float = 6) -> str | None:
    """经路由器访问 url；成功时返回内容（网站回的是它看到的来源地址）。不经宿主机的代理"""
    r = nsx("ms-client", "curl", "-sS", "-k", "--noproxy", "*", "-m", str(timeout), url, timeout=timeout + 10)
    return r.stdout.strip() if r.returncode == 0 else None


_UDP = r"""
import socket, sys
host, port, timeout, data = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), bytes.fromhex(sys.argv[4])
try:
    addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(data, addr)
    print(s.recvfrom(2048)[0].decode(errors="replace").strip())
except OSError as e:
    print(f"error {e.__class__.__name__}", file=sys.stderr)
"""


def udp(host: str, port: int, data: bytes = b"ping\n", timeout: float = 3) -> str | None:
    """发一个 UDP 包（名字经路由器解析），等回答；没有回答返回 None"""
    r = nsx("ms-client", "python3", "-I", "-c", _UDP, host, str(port), str(timeout), data.hex(), timeout=timeout + 10)
    return r.stdout.strip() or None


def dig(qtype: str, name: str) -> str:
    """向路由器问 qtype 类型的记录，返回状态（NOERROR、NXDOMAIN、REFUSED、SERVFAIL；没有回答是 timeout）"""
    r = nsx("ms-client", "dig", "+time=3", "+tries=1", qtype, name, timeout=15)
    m = re.search(r"status: (\w+)", r.stdout)
    return m.group(1) if m else "timeout"


def traffic(m: Markers, phase: str) -> dict[str, str | None]:
    """客户端的一组访问：能成功的（按名字、按 IP；TCP、TLS、UDP）、经隧道失败的（黑洞、端口拒绝、NXDOMAIN、出口解析失败、
    像 QUIC 的 UDP），和不是 A/AAAA 的 DNS 查询（经线路交给出口侧的解析器）。返回每一项的结果"""
    n = lambda kind, zone="site.test": m.name(kind, phase, zone)
    return {
        # 能成功的
        "tcp-name": curl(f"http://{n('ok')}/"),
        "tls-name": curl(f"https://{n('tls')}/"),
        "tcp-ip": curl(f"http://{m.ok_ip}/"),
        "udp-ip": udp(m.ok_ip, 9999),
        "udp-name": udp(n("udp"), 9999),
        "dns-txt": dig("TXT", n("txt")),
        # 经隧道失败的
        "tcp-blackhole": curl(f"http://{m.blackhole_ip}/"),
        "tcp-refused": curl(f"http://{m.refused_ip}:81/"),
        "tcp-nxdomain": curl(f"http://{n('nx', 'nx.test')}/"),
        "tcp-resolve-fails": curl(f"http://{n('fail', 'fail.test')}/"),
        "quic-blackhole": udp(m.blackhole_ip, 443, QUIC_INITIAL),
        "quic-name": udp(n("quic"), 443, QUIC_INITIAL),
        "udp-refused": udp(m.refused_ip, 9999),
        "dns-txt-nxdomain": dig("TXT", n("nxq", "nx.test")),
        "dns-https-fails": dig("HTTPS", n("failq", "fail.test")),
    }


SUCCESS = ("tcp-name", "tls-name", "tcp-ip", "udp-ip", "udp-name")
FAILURE = ("tcp-blackhole", "tcp-refused", "tcp-nxdomain", "tcp-resolve-fails", "quic-blackhole", "quic-name",
           "udp-refused")


def check_traffic(got: dict, exit_ip: str | None) -> None:
    """exit_ip：线路通时网站看到的出口地址（能成功的那几项都得是它）；None：线路断了，什么都不该成功"""
    if exit_ip is None:
        ok = [k for k, v in got.items() if not k.startswith("dns-") and v is not None]
        assert not ok, f"线路断了还有访问成功：{ok} {got}"
        return
    bad = {k: got[k] for k in SUCCESS if got[k] != exit_ip}
    assert not bad, f"应该成功的访问没有成功（出口应该是 {exit_ip}）：{bad}；全部：{got}"
    bad = {k: got[k] for k in FAILURE if got[k] is not None}
    assert not bad, f"应该失败的访问成功了：{bad}"
    assert got["dns-txt-nxdomain"] == "NXDOMAIN", got
    assert got["dns-https-fails"] != "NOERROR", got


def assert_reached_world(m: Markers, phase: str) -> None:
    """对照：这一阶段的名字到了出口的解析器（dns-8888.log）。按 IP 的访问到了临时的网站：check_traffic 已经要求
    它回了出口的地址"""
    dns = (RUN_DIR / "dns-8888.log").read_text(errors="replace")
    for kind in ("ok", "nx", "fail"):
        assert f"{kind}-{phase}-{m.tag}" in dns, f"对照：{kind}-{phase}-{m.tag} 应该出现在出口的解析器的日志里"


def to_text(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def wait_until(fn, timeout: float = 10, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    while True:
        v = fn()
        if v or time.monotonic() > deadline:
            return v
        time.sleep(interval)
