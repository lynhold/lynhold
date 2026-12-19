"""核心承诺：隧道不通就断网，绝不回落直连（DESIGN.md §1.1 原则 2、3；§15）。

每个测试都在 ISP 一侧抓包；只要路由器上联口出现白名单以外的包，测试就失败。
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, HOME_PUBLIC, RUN_DIR, SIM_DIR, WEB,
    assert_no_leak, client_http, client_udp, ctl, dig, ns, privd_status, sim, uplink_capture, wait_state,
    wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")


# ---------------- 正常工作 ----------------

def test_multihop_exit_ip():
    """多跳：网站看到的是出口 VPS-B，ISP 只看到发往入口 VPS-A 的包。"""
    with uplink_capture() as cap:
        assert client_http() == EXIT_MULTI
        assert client_udp() == EXIT_MULTI
    assert_no_leak(cap)
    assert cap.from_router(), "抓包里应该能看到发往入口的加密包"


def test_singlehop_exit_ip():
    """切到单跳：网站看到的是 VPS-A。"""
    sim("switch-line", "c1")
    with uplink_capture() as cap:
        assert wait_until(lambda: client_http() == EXIT_SINGLE)
    assert_no_leak(cap)


def test_dns_goes_through_tunnel():
    """网关 DNS 返回 FakeIP；按域名访问照常从出口出去。"""
    with uplink_capture() as cap:
        answers = dig("client", "site.test")
        assert answers and all(a.startswith("198.18.") or a.startswith("198.19.") for a in answers), answers
        assert client_http("site.test") == EXIT_MULTI
    assert_no_leak(cap)


def test_hardcoded_dns_is_hijacked():
    """写死 8.8.8.8 的设备（UDP 和 TCP）也被接管：A 记录得到 FakeIP，8.8.8.8 收不到来自家里的查询。"""
    log = RUN_DIR / "dns-8888.log"
    before = log.read_text() if log.exists() else ""
    with uplink_capture() as cap:
        for extra in ([], ["+tcp"]):
            answers = dig("client", "@8.8.8.8", "site.test", *extra)
            assert answers and answers[0].startswith("198.1"), (extra, answers)
        # A/AAAA 以外的查询经线路发给出口侧的解析器（§8.4）
        dig("client", "@8.8.8.8", "site.test", "TXT")
    assert_no_leak(cap)
    new = (log.read_text() if log.exists() else "")[len(before):]
    sources = set(re.findall(r" from ([0-9.]+)", new))
    assert HOME_PUBLIC not in sources, new
    assert sources <= {EXIT_MULTI}, f"8.8.8.8 只应该看到出口 IP，实际：{sources}"


# ---------------- 出问题时只能断网 ----------------

def test_engine_killed_fails_closed():
    """kill -9 引擎（mask-tunnel）：客户端立刻断网，上联口没有任何明文；privd 退避后重启引擎，自动恢复。"""
    # 重启次数在整个会话里累计（前面的测试也会让引擎崩溃、自动重启，发现 30）：和这一项开始时比
    restarts = privd_status()["engine_restarts"]
    with uplink_capture() as cap:
        sim("kill-singbox")
        # 预先建好的持久 tun-out 还在，但没有读者（NO-CARRIER），经过它的路由被忽略。
        # kill 返回时内核可能还没关掉进程的文件描述符，最多等 1 秒
        assert wait_until(lambda: "NO-CARRIER" in ns("router", "ip", "link", "show", "tun-out").stdout,
                          timeout=1, interval=0.02), "引擎退出后 tun-out 应该没有载波"
        t0 = time.monotonic()
        assert client_http(timeout=3) is None
        assert time.monotonic() - t0 < 1, "引擎不在时客户端应该立刻失败，而不是卡到超时"
        # 路由器本机流量同样不能回落
        assert ns("router", "curl", "-sS", "-m", "1", f"http://{WEB}/").returncode != 0
        # privd 发现引擎退出（监管线程每 200 毫秒看一次），退避后重启、核对选择器、健康检查通过才算恢复
        assert wait_until(lambda: privd_status()["engine_restarts"] > restarts, timeout=5), "privd 应该发现引擎退出"
        wait_state("protected", timeout=30)
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)


def test_engine_stopped_fails_closed():
    """引擎停着的时候（privd 不重启它）：所有流量都断，DNS 也不通，上联口没有明文。"""
    with uplink_capture() as cap:
        sim("stop-singbox")
        assert privd_status()["state"] == "fail_closed"
        assert client_http(timeout=3) is None
        assert client_udp(timeout=2) is None
        assert dig("client", "site.test") == []
        assert dig("client", "@8.8.8.8", "site.test") == []
        assert ns("router", "curl", "-sS", "-m", "3", f"http://{WEB}/").returncode != 0
    assert_no_leak(cap)


def test_entry_down_fails_closed():
    """入口 VPS 断了：客户端断网，不回落直连。"""
    pid = (RUN_DIR / "vpsa.pid").read_text().strip()
    subprocess.run(["kill", "-9", pid], check=True)
    with uplink_capture() as cap:
        assert client_http(timeout=3) is None
        assert client_udp(timeout=2) is None
    assert_no_leak(cap)


def test_exit_down_fails_closed():
    """多跳的出口断了：入口不会替你直接出去。"""
    pid = (RUN_DIR / "vpsb.pid").read_text().strip()
    subprocess.run(["kill", "-9", pid], check=True)
    before = (RUN_DIR / "web.log").read_text()
    with uplink_capture() as cap:
        assert client_http(timeout=3) is None
    assert_no_leak(cap)
    # 测每一跳的延迟（D129）经第 1 跳访问检测地址，网站记成 probe：那是设计里的测量（检测地址看得到每一跳的节点，
    # 和实测出口、最低延迟群组的测速一样），不是客户端的流量
    new = [ln for ln in (RUN_DIR / "web.log").read_text()[len(before):].splitlines() if not ln.startswith("probe ")]
    assert not any(EXIT_SINGLE in ln or HOME_PUBLIC in ln for ln in new), f"网站不应该看到入口 VPS 或家里的地址：{new}"


def test_engine_wrong_uid_cannot_send():
    """引擎用错误的 uid 启动（例如 nobody）：一个包也发不出去。"""
    sim("manual-engine", "65534")
    try:
        with uplink_capture() as cap:
            assert client_http(timeout=3) is None
    finally:
        sim("stop-manual-engine")
    assert_no_leak(cap)


# ---------------- 本机进程 ----------------

def test_router_local_traffic_uses_tunnel():
    """路由器本机的普通流量只能进隧道（§6.3）。"""
    with uplink_capture() as cap:
        r = ns("router", "curl", "-sS", "-m", "4", f"http://{WEB}/")
        assert r.stdout.strip() == EXIT_MULTI
    assert_no_leak(cap)


def test_root_cannot_bypass_via_uplink():
    """root 进程绑定上联口直连外网：被 output 链拒绝。"""
    with uplink_capture() as cap:
        r = ns("router", "curl", "-sS", "-m", "3", "--interface", "eth0", f"http://{WEB}/")
        assert r.returncode != 0
        r = ns("router", "ping", "-c", "1", "-W", "1", "-I", "eth0", "192.168.1.1")
        assert r.returncode != 0
    assert_no_leak(cap)


def test_engine_uid_only_reaches_whitelist():
    """即使是引擎的 uid，也只能连白名单里的第一跳；连别的地址被拒绝。"""
    with uplink_capture() as cap:
        r = ns("router", "setpriv", "--reuid=1001", "--regid=1001", "--clear-groups",
               "curl", "-sS", "-m", "3", f"http://{WEB}/")
        assert r.returncode != 0
        r = ns("router", "setpriv", "--reuid=1001", "--regid=1001", "--clear-groups",
               "curl", "-sS", "-m", "3", "http://192.168.1.1/")
        assert r.returncode != 0
    assert_no_leak(cap)


# 内核替引擎的连接发的 RST（D144，docs/sim-findings.md 发现 90）。在两个临时的网络命名空间里做（不碰模拟环境里
# 正在用的 guard）：一个加载仓库里的 guard/guard.nft、像路由器的上联口那样填好集合，一个当入口服务器。
# 服务器那边先丢掉引擎的连接关掉时发的 RST，让服务器以为连接还开着（断电重启、引擎被杀、RST 半路丢了时都这样）
_RST_SERVER = r"""
import os, socket, sys, time
case, flag = sys.argv[1], sys.argv[2]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.77.0.2", 9000)); s.listen(8)
open(flag + ".ready", "w").close()
c, _ = s.accept()
while not os.path.exists(flag + ".go"):
    time.sleep(0.02)
if case == "closed":
    c.settimeout(2)
    try:
        c.send(b"x"); print("data", c.recv(10), flush=True)
    except OSError as e:
        print(type(e).__name__, flush=True)
else:
    time.sleep(4)
"""

_RST_CLIENT = r"""
import socket, struct, sys, time
mode, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.77.0.1", port)); s.settimeout(3)
t = time.monotonic()
try:
    s.connect(("10.77.0.2", 9000))
except OSError as e:
    print(f"failed {time.monotonic() - t:.3f} {type(e).__name__}", flush=True); sys.exit(1)
print(f"connected {time.monotonic() - t:.3f}", flush=True)
if mode == "abort":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
s.close()
"""


@pytest.mark.parametrize("case", ["closed", "reused_port"])
def test_kernel_reset_reaches_the_entry(case):
    """引擎这边已经关掉、服务器那边还开着的连接，内核替它回的 RST 要能发到入口（D144）：
    - closed：服务器往这条连接发数据，路由器上没有这个套接字了，内核回 RST（没有进程身份，哪个版本的内核都一样）。
      丢掉的话服务器一直等着，连接要过很久才清掉。
    - reused_port：引擎又用同一个源端口连同一个入口，服务器回挑战 ACK，内核回 RST 让服务器清掉旧连接、马上重发 SYN。
      6.12 的内核（OpenWrt 25.12）发这个 RST 不带进程身份，丢掉的话握手卡到服务器自己清掉旧连接为止（CI 第十七轮
      的虚拟机里拉订阅时卡了 5 秒、解析失败）。开发机 6.18 的内核带着引擎的身份，改之前也能过"""
    tag = f"rst{os.getpid()}"
    c, s = f"{tag}c", f"{tag}s"
    flag = str(RUN_DIR / tag)
    guard_dir = str(SIM_DIR.parent / "guard")
    port = 40101 if case == "closed" else 40102

    def run(*args, check=True, timeout=30):
        return subprocess.run(args, check=check, timeout=timeout, capture_output=True, text=True)

    def as_engine(*args):
        return run("ip", "netns", "exec", c, "setpriv", "--reuid=1001", "--regid=1001", "--clear-groups",
                   "python3", "-I", "-c", _RST_CLIENT, *args, check=False)

    server = None
    try:
        run("ip", "netns", "add", c)
        run("ip", "netns", "add", s)
        run("ip", "-n", c, "link", "add", "eth0", "type", "veth", "peer", "name", "s0", "netns", s)
        run("ip", "-n", c, "addr", "add", "10.77.0.1/24", "dev", "eth0")
        run("ip", "-n", s, "addr", "add", "10.77.0.2/24", "dev", "s0")
        for n, dev in ((c, "eth0"), (s, "s0")):
            run("ip", "-n", n, "link", "set", "lo", "up")
            run("ip", "-n", n, "link", "set", dev, "up")
        run("ip", "netns", "exec", c, "nft", "-I", guard_dir, "-f", f"{guard_dir}/guard.nft")
        sets = ('add element inet guard uplink_ifaces { "eth0" }\n'
                "add element inet guard sb_entry { 10.77.0.2 . tcp . 9000 }\n"
                "add element netdev guard_nd nd_entry { 10.77.0.2 . tcp . 9000 }\n"
                'add element netdev guard_nd nd_src { 10.77.0.1 . "eth0" }\n')
        subprocess.run(["ip", "netns", "exec", c, "nft", "-f", "-"], input=sets, check=True, text=True, timeout=30)
        run("ip", "netns", "exec", s, "nft", "add", "table", "inet", "stale")
        run("ip", "netns", "exec", s, "nft", "add", "chain", "inet", "stale", "input",
            "{ type filter hook input priority -10; }")
        run("ip", "netns", "exec", s, "nft", "add", "rule", "inet", "stale", "input", "tcp", "dport", "9000",
            "tcp", "sport", str(port), "tcp", "flags", "&", "(rst", "|", "fin)", "!=", "0", "drop")
        server = subprocess.Popen(["ip", "netns", "exec", s, "python3", "-I", "-c", _RST_SERVER, case, flag],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert wait_until(lambda: os.path.exists(flag + ".ready"), timeout=10), "入口服务器没有起来"
        r = as_engine("abort", str(port))
        assert r.stdout.startswith("connected"), r.stdout + r.stderr
        est = run("ip", "netns", "exec", s, "ss", "-Htn", "state", "established", f"( dport = :{port} )").stdout
        assert est.strip(), "服务器那边的连接应该还开着（它的 RST 被丢掉了）"
        run("ip", "netns", "exec", s, "nft", "delete", "table", "inet", "stale")
        open(flag + ".go", "w").close()
        if case == "closed":
            out = server.communicate(timeout=15)[0]
            assert "ConnectionResetError" in out, f"服务器应该很快收到 RST：{out}"
        else:
            r = as_engine("again", str(port))
            assert r.stdout.startswith("connected"), "同一个源端口再连应该连得上：" + r.stdout + r.stderr
            assert float(r.stdout.split()[1]) < 1.5, r.stdout
    finally:
        if server is not None and server.poll() is None:
            server.kill()
            server.wait(timeout=10)
        for f in (flag + ".ready", flag + ".go"):
            if os.path.exists(f):
                os.unlink(f)
        for n in (c, s):
            subprocess.run(["ip", "netns", "del", n], capture_output=True, timeout=30)


def test_raw_socket_blocked_at_nic():
    """root 用原始套接字直接往上联口发帧（绕过三层 output 链）：被网卡层丢弃（§7.4）。"""
    # 网卡层 egress 丢包时，发送方会收到 ENOBUFS；这正是被拦住的表现
    script = (
        "import errno\n"
        "from scapy.all import Ether, IP, UDP, TCP, sendp, conf\n"
        "conf.verb = 0\n"
        "frames = [\n"
        f"  Ether(dst='ff:ff:ff:ff:ff:ff')/IP(dst='{WEB}')/UDP(dport=53),\n"
        f"  Ether()/IP(dst='{WEB}')/TCP(dport=80, flags='S'),\n"
        "  Ether(dst='ff:ff:ff:ff:ff:ff', type=0x86dd)/(b'\\x60' + b'\\x00' * 60),\n"
        "]\n"
        "blocked = 0\n"
        "for f in frames * 3:\n"
        "    try:\n"
        "        sendp(f, iface='eth0')\n"
        "    except OSError as e:\n"
        "        assert e.errno == errno.ENOBUFS, e\n"
        "        blocked += 1\n"
        "print(blocked)\n"
    )
    with uplink_capture() as cap:
        r = ns("router", "python3", "-c", script, timeout=60)
        assert r.returncode == 0, r.stderr
        assert r.stdout.strip() == "9", f"9 个帧都应该被网卡层拒绝，实际：{r.stdout} {r.stderr}"
    assert_no_leak(cap)


SOURCE_FRAMES = r"""
import errno, json
from scapy.all import ARP, BOOTP, DHCP, Ether, IP, TCP, UDP, sendp, conf, get_if_hwaddr
conf.verb = 0
ENTRY, PORT, OWN = "198.51.100.10", 8388, "192.168.1.50"
MAC = get_if_hwaddr("eth0")
BC = "ff:ff:ff:ff:ff:ff"
dhcp = lambda src: (Ether(src=MAC, dst=BC) / IP(src=src, dst="255.255.255.255") / UDP(sport=68, dport=67)
                    / BOOTP(chaddr=bytes.fromhex(MAC.replace(":", ""))) / DHCP(options=[("message-type", "discover"), "end"]))
frames = {
    # 对照：上联口自己的地址、拿到地址之前的 DHCP、地址探测，这几个能出去
    "entry_own": Ether(src=MAC) / IP(src=OWN, dst=ENTRY) / TCP(dport=PORT, flags="S"),
    "arp_own": Ether(src=MAC, dst=BC) / ARP(hwsrc=MAC, psrc=OWN, pdst="192.168.1.1"),
    "arp_probe": Ether(src=MAC, dst=BC) / ARP(hwsrc=MAC, psrc="0.0.0.0", pdst=OWN),
    "dhcp_discover": dhcp("0.0.0.0"),
    # 白名单里的入口，但源地址不是上联口的：tun-out、网段的网关、ISP 局域网上别的地址
    "entry_tun": Ether(src=MAC) / IP(src="172.19.0.1", dst=ENTRY) / TCP(dport=PORT, flags="S"),
    "entry_tun_udp": Ether(src=MAC) / IP(src="172.19.0.1", dst=ENTRY) / UDP(dport=PORT) / b"x",
    "entry_seg": Ether(src=MAC) / IP(src="10.88.1.1", dst=ENTRY) / TCP(dport=PORT, flags="S"),
    "entry_neighbour": Ether(src=MAC) / IP(src="192.168.1.77", dst=ENTRY) / TCP(dport=PORT, flags="S"),
    "arp_tun": Ether(src=MAC, dst=BC) / ARP(hwsrc=MAC, psrc="172.19.0.1", pdst="192.168.1.1"),
    "arp_seg": Ether(src=MAC, dst=BC) / ARP(hwsrc=MAC, psrc="10.88.1.1", pdst="192.168.1.1"),
    "arp_reply_seg": Ether(src=MAC, dst=BC) / ARP(op=2, hwsrc=MAC, psrc="10.88.1.1", pdst="192.168.1.1"),
    "dhcp_tun": dhcp("172.19.0.1"),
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


def test_raw_frames_need_the_uplink_source():
    """网卡层查源地址（发现 26）：root 用原始套接字往上联口发帧，目的地址在白名单里也不行，源地址必须是
    上联口自己的（tun-out、网段、ISP 局域网上别人的地址都丢）；ARP 的发送方同样。对照：上联口自己的地址、
    拿到地址之前的 DHCP 请求（0.0.0.0）、地址探测能出去。"""
    from scapy.all import ARP, IP

    with uplink_capture() as cap:
        r = ns("router", "python3", "-c", SOURCE_FRAMES, timeout=60)
        assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    sent = {k for k, v in got.items() if v == "sent"}
    assert sent == {"entry_own", "arp_own", "arp_probe", "dhcp_discover"}, got
    assert_no_leak(cap)
    srcs = {p[IP].src for p in cap.from_router() if p.haslayer(IP)} | {
        p[ARP].psrc for p in cap.from_router() if p.haslayer(ARP)}
    assert not srcs & {"172.19.0.1", "10.88.1.1", "192.168.1.77"}, srcs


def test_service_user_cannot_send_from_another_address():
    """三层查源地址（发现 26）：引擎的用户绑定 tun-out 或网段的地址去连白名单里的入口，包在 output 链上
    就被丢掉（UDP 直接拿到 EPERM，TCP 连接超时），上联口上什么都没有；用上联口自己的地址照常能连上。"""
    script = (
        "import errno, socket, sys\n"
        "out = []\n"
        "for src in sys.argv[1:]:\n"
        "    s = socket.socket(); s.settimeout(3)\n"
        "    try:\n"
        "        s.bind((src, 0)); s.connect(('%s', %d)); out.append('ok')\n"
        "    except OSError as e:\n"
        "        out.append(errno.errorcode.get(e.errno, str(e.errno)) if e.errno else 'timeout')\n"
        "    finally:\n"
        "        s.close()\n"
        "    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "    try:\n"
        "        u.bind((src, 0)); u.sendto(b'x', ('%s', %d)); out.append('ok')\n"
        "    except OSError as e:\n"
        "        out.append(errno.errorcode.get(e.errno, str(e.errno)))\n"
        "print(' '.join(out))\n"
    ) % (ENTRY[0], ENTRY[1], ENTRY[0], ENTRY[1])
    with uplink_capture() as cap:
        r = ns("router", "setpriv", "--reuid=1001", "--regid=1001", "--clear-groups",
               "python3", "-c", script, "172.19.0.1", "10.88.1.1", "192.168.1.50")
        assert r.returncode == 0, r.stderr
    tun_tcp, tun_udp, seg_tcp, seg_udp, own_tcp, own_udp = r.stdout.split()
    # TCP 的 SYN 在 output 链被丢时内核不把错误交给 connect()，它照常重传直到超时；UDP 的 sendto 直接拿到 EPERM
    assert tun_tcp in ("EPERM", "timeout") and seg_tcp in ("EPERM", "timeout"), r.stdout
    assert (tun_udp, seg_udp) == ("EPERM", "EPERM"), r.stdout
    assert (own_tcp, own_udp) == ("ok", "ok"), r.stdout
    assert_no_leak(cap)


# ---------------- 从外面看 ----------------

def test_no_open_ports_from_isp_side():
    """从 ISP 路由器所在的局域网扫描：没有任何开放端口。"""
    for port in (22, 53, 80, 443, 9090):
        r = ns("isp", "nc", "-z", "-w", "1", "192.168.1.50", str(port))
        assert r.returncode != 0, f"TCP {port} 不应该能连上"
    r = ns("isp", "dig", "+time=1", "+tries=1", "@192.168.1.50", "site.test")
    assert "ANSWER SECTION" not in r.stdout


def test_client_cannot_reach_isp_lan():
    """手机访问 ISP 局域网（例如光猫管理页）：不转发，也不会出现在 ISP 局域网上。"""
    with uplink_capture() as cap:
        assert ns("client", "ping", "-c", "1", "-W", "1", "192.168.1.1").returncode != 0
        assert ns("client", "curl", "-sS", "-m", "2", "http://192.168.1.1/").returncode != 0
    assert_no_leak(cap)


# ---------------- 开机 ----------------

def test_corrupt_guard_network_does_not_start():
    """guard 规则文件有错：网络不启动，上联口保持 down，不转发（§7.1 第 4 步）。"""
    tmp = Path(tempfile.mkdtemp(dir=str(RUN_DIR)))
    try:
        src = (SIM_DIR.parent / "guard" / "guard.nft").read_text()
        (tmp / "guard.nft").write_text(src.replace("policy drop;", "policy dorp;", 1))
        shutil.copy(SIM_DIR.parent / "guard" / "uids.nft", tmp / "uids.nft")
        r = sim("boot-only", env={"GUARD_FILE": str(tmp / "guard.nft")}, check=False)
        assert r.returncode != 0
        link = ns("router", "ip", "-br", "link", "show", "eth0").stdout
        assert " DOWN " in f" {link} " or "DOWN" in link, link
        fwd = ns("router", "sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()
        assert fwd == "0"
        tables = ns("router", "nft", "list", "tables").stdout
        assert "guard_boot" in tables, "加载失败时应该停留在全部丢弃的开机规则"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        sim("up")


def test_missing_service_user_rule_still_loads():
    """规则里只用数字 uid（§7.1 第 5 步）：服务用户不存在也能加载。"""
    text = (SIM_DIR.parent / "guard" / "guard.nft").read_text()
    assert "skuid singbox" not in text and "skuid xray" not in text
    assert "$UID_SINGBOX" in text


# ---------------- 引擎的权限（docs/sim-findings.md 发现 1） ----------------

CAP_NET_ADMIN = 12


def _engine_caps() -> int:
    pid = (RUN_DIR / "router-singbox.pid").read_text().strip()
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("CapEff:"):
            return int(line.split()[1], 16)
    raise AssertionError("读不到引擎的 capabilities")


def _as_engine(*cmd):
    """用和正在运行的引擎完全相同的 uid 和 capabilities 执行命令。"""
    caps = _engine_caps()
    names = {10: "net_bind_service", 12: "net_admin", 13: "net_raw"}
    held = [names[b] for b in names if caps >> b & 1]
    args = ["setpriv", "--reuid=1001", "--regid=1001", "--clear-groups"]
    if held:
        spec = ",".join("+" + n for n in held)
        args += [f"--inh-caps={spec}", f"--ambient-caps={spec}"]
    return ns("router", *args, *cmd)


def test_engine_has_no_net_admin():
    """引擎不持有任何 capabilities（D70、D72）：被攻破也改不了防火墙、路由和 tc。"""
    assert _engine_caps() == 0, f"引擎不应该持有任何 capabilities：{_engine_caps():#x}"
    assert _as_engine("nft", "insert", "rule", "inet", "guard", "output", "accept").returncode != 0
    assert _as_engine("nft", "flush", "ruleset").returncode != 0
    assert _as_engine("tc", "qdisc", "add", "dev", "eth0", "clsact").returncode != 0
    assert _as_engine("ip", "route", "add", "default", "via", "192.168.1.1", "table", "main").returncode != 0
    assert "guard" in ns("router", "nft", "list", "tables").stdout


# ---------------- 对照：测试本身能发现泄漏 ----------------

def test_harness_detects_leak_when_guard_weakened():
    """故意把 output 链改成全部放行、删掉网卡层：抓包检查必须报出泄漏。
    这条用来证明上面那些"没有泄漏"的结论不是因为检查本身失效。

    同时检查 privd 的审计：恢复审计后，它必须发现 guard 被改动并断网（§7.1 第 6 步），
    guard 恢复原样后才能人工恢复。"""
    ctl("audit", "pause")  # 先让泄漏真的发生，审计稍后再看
    ns("router", "nft", "flush", "chain", "inet", "guard", "output", check=True)
    ns("router", "nft", "chain", "inet", "guard", "output", "{ policy accept; }", check=True)
    ns("router", "nft", "delete", "table", "netdev", "guard_nd", check=True)
    with uplink_capture() as cap:
        r = ns("router", "setpriv", "--reuid=1001", "--regid=1001", "--clear-groups",
               "curl", "-sS", "-m", "3", f"http://{WEB}/")
        assert r.stdout.strip() == HOME_PUBLIC, "防火墙削弱后，引擎的 uid 能直连出去（预期如此）"
    v = cap.violations()
    assert any(WEB in x for x in v), f"抓包检查没有发现直连 {WEB} 的包：{v}"

    ctl("audit", "resume")
    st = wait_state("emergency", timeout=10)
    assert st["reason"].startswith("guard_"), st
    assert "state DOWN" in ns("router", "ip", "link", "show", "eth0").stdout, "紧急状态下上联口应该关闭"
    assert client_http(timeout=2) is None
    # guard 没恢复时不能恢复
    assert ctl("recover", check=False).get("ok") is False
    sim("reload-guard")
    assert client_http() == EXIT_MULTI
