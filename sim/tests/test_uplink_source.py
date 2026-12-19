"""上联口上的源地址（docs/sim-findings.md 发现 26）：路由器从上联口发出的每一个包，源地址都必须是上联口
自己此刻的地址；ARP 的发送方也是。

上联口的默认路由不在的时候（开机时 DHCP 还没拿到地址、租约丢了、拨号重拨、拔插网线），引擎的套接字
曾经查不到 uplink 表、落到 tunnel 表，从 tun-out（172.19.0.1）出去，自己绕回自己；路由一回来，这些连接
带着 172.19.0.1 的源地址从上联口出去，ISP 局域网上看得见。guard 只查目的地址，没拦住；抓包检查只查目的
地址，也没发现。

这里在客户端一直有流量的时候，把上联口的路由拿掉、地址拿掉、网卡关掉、地址换掉，再恢复，全程在 ISP 一侧
抓包，用严格的检查（源地址、ARP 发送方）。再反复折腾几轮。
"""

import contextlib
import os
import random
import re
import signal
import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, WEB, assert_no_leak, client_http, ns, privd_status, router_uplink_ips, uplink_capture,
    wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

UPLINK = "192.168.1.50/24"
OTHER = "192.168.1.51/24"
GW = "192.168.1.1"


@contextlib.contextmanager
def client_load():
    """手机一直在上网（TCP 和 UDP），引擎就一直在开新连接"""
    p = subprocess.Popen(
        ["ip", "netns", "exec", "ms-client", "sh", "-c",
         f"while :; do curl -s -m 2 http://{WEB}/ >/dev/null; echo x | nc -u -w 1 {WEB} 9999 >/dev/null; done"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield
    finally:
        p.kill()
        p.wait()


def _route(*args: str) -> None:
    ns("router", "ip", "route", *args, "table", "100", check=True)


def _nd_src() -> str:
    return ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_src").stdout


def _restore(addr: str = UPLINK) -> None:
    """上联口回到正常的样子：地址、链路、uplink 表的默认路由。

    地址换回来了（上联口原来是另一个地址）时 privd 要重启引擎：等它认出新地址（nd_src）、换掉引擎、回到已保护
    再返回。不等的话，调用的人马上能上网（旧引擎还在），接着切换线路时 privd 正在重启引擎（docs/sim-findings.md
    发现 29）。只拿掉过路由、地址或者网卡时地址没变，privd 不重启引擎，也就不等"""
    ns("router", "ip", "link", "set", "eth0", "up")
    have = ns("router", "ip", "-4", "-o", "addr", "show", "dev", "eth0").stdout
    changed = any(f" {other} " in have for other in (UPLINK, OTHER) if other != addr)
    if changed:
        # 上一次换地址的重启还没做完时先等它做完，下面记下的才是这一次要换掉的引擎
        wait_until(lambda: privd_status()["state"] == "protected", timeout=30)
        pid = privd_status()["engine_pid"]
    for other in (UPLINK, OTHER):
        if other != addr and f" {other} " in have:
            ns("router", "ip", "addr", "del", other, "dev", "eth0")
    if f" {addr} " not in have:
        ns("router", "ip", "addr", "add", addr, "dev", "eth0", check=True)
    _route("replace", "default", "via", GW, "dev", "eth0")
    ns("router", "ip", "route", "del", "198.51.100.10/32", "table", "100")  # 测试加的带错源地址的路由
    if changed:
        ip = addr.split("/")[0]
        assert wait_until(lambda: f'{ip} . "eth0"' in _nd_src(), timeout=10), _nd_src()
        assert wait_until(lambda: (s := privd_status())["engine_pid"] not in (None, pid) and s["state"] == "protected",
                          timeout=60), ("privd 应该换了地址以后重启引擎", pid, privd_status())


@pytest.fixture
def uplink_back():
    yield
    _restore()
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60), privd_status()


def _break(how: str) -> None:
    if how == "route":
        _route("del", "default")
    elif how == "address":
        ns("router", "ip", "addr", "del", UPLINK, "dev", "eth0", check=True)
    elif how == "link":
        ns("router", "ip", "link", "set", "eth0", "down", check=True)


@pytest.mark.parametrize("how", ["route", "address", "link"])
def test_uplink_gone_and_back_under_load(uplink_back, how):
    """上联口没了几秒（默认路由、地址或者整个网卡），手机一直在上网，再恢复：上联口上只有上联口自己的地址
    发出的包；恢复以后照常能上网。"""
    with client_load():
        with uplink_capture() as cap:
            _break(how)
            time.sleep(8)  # 这期间引擎一直在试着连入口、手机一直在试
            _restore()
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60), privd_status()
            time.sleep(3)
    assert_no_leak(cap)
    assert cap.from_router(), "抓包里应该有路由器的包（对照）"


def test_uplink_address_changes_under_load(uplink_back):
    """上联口的地址换了（换了一个租约）：用旧地址建的连接不能接着发，privd 重启引擎让它们马上断掉，新连接用
    新地址；很快恢复上网。网卡层的 nd_src 跟着换成新地址。"""
    nd_src = lambda: ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_src").stdout
    with client_load():
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
        pid = privd_status()["engine_pid"]
        ns("router", "ip", "addr", "del", UPLINK, "dev", "eth0", check=True)
        ns("router", "ip", "addr", "add", OTHER, "dev", "eth0", check=True)
        _route("replace", "default", "via", GW, "dev", "eth0")
        with uplink_capture(router_ips={OTHER.split("/")[0]}) as cap:
            assert wait_until(lambda: '192.168.1.51 . "eth0"' in nd_src(), timeout=5), nd_src()
            assert wait_until(lambda: (p := privd_status()["engine_pid"]) and p != pid, timeout=30), "引擎应该重启"
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60), privd_status()
            time.sleep(5)
    assert_no_leak(cap)
    assert "192.168.1.50" not in nd_src()


def test_uplink_flaps_repeatedly_under_load(uplink_back):
    """反复折腾（性质测试）：随机挑 8 轮，每轮从"拿掉路由""拿掉地址""关网卡""换地址"里选一种，
    间隔 1–6 秒，手机一直在上网；每一轮都全程抓包检查，恢复后都要能上网。种子可以用 SIM_FLAP_SEED 指定，
    失败时报告里有种子和这一轮做了什么，照着就能重现。"""
    seed = int(os.environ.get("SIM_FLAP_SEED") or random.randrange(1 << 30))
    rng = random.Random(seed)
    rounds = [(rng.choice(["route", "address", "link", "change"]), rng.randint(1, 6)) for _ in range(8)]
    own = {UPLINK.split("/")[0], OTHER.split("/")[0]}
    with client_load():
        for i, (how, secs) in enumerate(rounds):
            # 换地址的一轮里两个地址先后都是上联口自己的
            with uplink_capture(router_ips=own if how == "change" else {UPLINK.split("/")[0]}) as cap:
                if how == "change":
                    ns("router", "ip", "addr", "del", UPLINK, "dev", "eth0", check=True)
                    ns("router", "ip", "addr", "add", OTHER, "dev", "eth0", check=True)
                    _route("replace", "default", "via", GW, "dev", "eth0")
                    time.sleep(secs)
                else:
                    _break(how)
                    time.sleep(secs)
                _restore()
                assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=60), (seed, i, how, privd_status())
            v = cap.violations()
            assert not v, f"种子 {seed} 第 {i} 轮（{how}，{secs} 秒）：\n" + "\n".join(v[:20])


def test_losing_the_last_uplink_address_fails_closed_at_once(uplink_back):
    """上联口一个地址都没有了（网线拔了、上游的 WiFi 断了）：不等线路检查两次查不通（平时最长 3 分钟多），马上是断网
    保护中（line_down）；地址回来了，线路检查马上查一次，回到已保护（§11.4）"""
    with client_load():
        assert wait_until(lambda: privd_status()["state"] == "protected", timeout=30), privd_status()
        _break("address")
        # 模拟环境的线路检查每 3 秒、复查 2 秒：查两次不通至少 5 秒，这里 2.5 秒以内就要到
        st = wait_until(lambda: (x := privd_status())["state"] == "fail_closed" and x, timeout=2.5)
        assert st and st["reason"] == "line_down", privd_status()
        time.sleep(3)
        _restore()
        assert wait_until(lambda: privd_status()["state"] == "protected", timeout=20), privd_status()
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30), privd_status()


def test_engine_started_before_the_uplink_has_a_route(uplink_back):
    """开机的顺序（CI 上的虚拟机正是这样）：引擎先起来、uplink 表里还没有默认路由，过一会儿 DHCP 才拿到。
    这里重启引擎时把路由拿掉，等引擎起来、试了一阵，再把路由放回去。"""
    with client_load():
        with uplink_capture(router_ips={UPLINK.split("/")[0]}) as cap:
            _route("del", "default")
            pid = privd_status()["engine_pid"]
            subprocess.run(["kill", "-9", str(pid)], check=True)
            assert wait_until(lambda: (p := privd_status()["engine_pid"]) and p != pid, timeout=30)
            time.sleep(8)
            _restore()
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=90), privd_status()
            time.sleep(3)
    assert_no_leak(cap)


@contextlib.contextmanager
def router_capture(port: int, iface: str = "any", flt: str | None = None, where: str = "router"):
    """在路由器上所有网卡（含 tun-out）抓发往某个端口的 TCP、UDP（`flt` 给了就按它抓，`iface` 只抓一个网卡，
    `where` 换一个命名空间抓）。退出后 got 是抓到的几行（tcpdump 的文字输出）"""
    got: list[str] = []
    proc = subprocess.Popen(
        ["ip", "netns", "exec", f"ms-{where}", "tcpdump", "-i", iface, "-n", "-l", "--immediate-mode",
         flt or f"(tcp or udp) and dst port {port}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert proc.stderr is not None and proc.stdout is not None
    seen = []
    while "listening" not in (line := proc.stderr.readline()):
        seen.append(line)
        assert line and len(seen) < 20, "tcpdump 没有开始监听：" + "".join(seen)
    try:
        yield got
    finally:
        time.sleep(1.0)
        proc.send_signal(signal.SIGINT)
        out, _ = proc.communicate(timeout=10)
        got.extend(ln for ln in out.splitlines() if ln.strip())


def test_service_users_get_unreachable_without_an_uplink_route(uplink_back):
    """1150 号规则（§6.3）：uplink 表里没有默认路由时，服务用户的连接立刻失败（ENETUNREACH），
    不会落到 tunnel 表、从 tun-out 出去：在路由器所有网卡上（含 tun-out）抓发往这个端口的包，一个都没有。
    端口是这个测试专用的，别的流量不会混进来。对照：root 不受 1150 号规则约束，它的包落进 tunnel 表，
    在 tun-out 上抓得到（证明这个抓包看得见 tun-out）。"""
    port = 47211
    script = (
        "import errno, socket\n"
        "out = []\n"
        "s = socket.socket(); s.settimeout(3)\n"
        "try:\n"
        f"    s.connect(('198.51.100.10', {port})); out.append('ok')\n"
        "except OSError as e:\n"
        "    out.append(errno.errorcode.get(e.errno, 'timeout'))\n"
        "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "try:\n"
        f"    u.sendto(b'x', ('198.51.100.10', {port})); out.append('ok')\n"
        "except OSError as e:\n"
        "    out.append(errno.errorcode.get(e.errno, str(e.errno)))\n"
        "print(' '.join(out))\n"
    )
    with uplink_capture() as cap:
        _route("del", "default")
        with router_capture(port) as got:
            for uid in (1001, 1002, 1003, 1004, 1006):
                r = ns("router", "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
                       "python3", "-c", script)
                assert r.stdout.split() == ["ENETUNREACH", "ENETUNREACH"], (uid, r.stdout, r.stderr)
        assert not got, "服务用户的包出现在路由器的网卡上：\n" + "\n".join(got[:10])
        # 对照：root 的包进 tunnel 表、从 tun-out 出去，抓包看得见
        with router_capture(port) as ctl:
            ns("router", "python3", "-c", script)
        assert any("tun-out" in ln for ln in ctl), f"对照：root 的包应该在 tun-out 上抓得到：{ctl}"
        _restore()
    assert_no_leak(cap)


def test_wrong_source_route_is_stopped_at_l3(uplink_back):
    """路由给错了源地址（uplink 表里的路由带着 src 172.19.0.1）：引擎去连入口的包在三层的 output 链就被
    fib 检查丢掉，上联口上一个这样的包都没有；路由改回来以后恢复上网。"""
    with client_load():
        with uplink_capture(router_ips={UPLINK.split("/")[0]}) as cap:
            _route("replace", "198.51.100.10/32", "via", GW, "dev", "eth0", "src", "172.19.0.1")
            pid = privd_status()["engine_pid"]
            subprocess.run(["kill", "-9", str(pid)], check=True)  # 新的连接一定按这条路由选源地址
            assert wait_until(lambda: (p := privd_status()["engine_pid"]) and p != pid, timeout=30)
            time.sleep(6)
            assert client_http(timeout=3) is None
            _route("del", "198.51.100.10/32")
            assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=90), privd_status()
    assert_no_leak(cap)
    drops = ns("router", "nft", "list", "chain", "inet", "guard", "output").stdout
    assert "fib saddr . oif type != local drop" in drops, drops


def test_reply_to_a_late_packet_stays_out_of_the_tunnel(uplink_back):
    """进隧道的包，源地址也只能是 tun-out 自己的（发现 85）。入口回来的 UDP 包到得晚了，引擎那个套接字已经关掉，
    内核回"端口不可达"；这个 ICMP 包查默认路由进 tun-out，源地址是上联口的地址。guard 的 output 链按 fib 查源地址
    把它丢掉，tun-out 上一个都没有（CI 上它让断着的线路停止了退避：privd 按 tun-out 发出的包数判断有没有人在用）。
    UdpNoPorts 增加，说明晚到的包确实到了 UDP 这一层、内核要回 ICMP；没有这条规则时 tun-out 上抓得到这个 ICMP。

    做法：以引擎的用户从一个端口给入口发一个 UDP 包再关掉套接字，再从入口那台 VPS 照这条流回一个包：发往 ISP
    路由器换过的地址和端口，ISP 换回来交给路由器，和真的晚到的回复走一样的路"""
    sets = ns("router", "nft", "list", "set", "inet", "guard", "sb_entry").stdout
    m = re.search(r"(\d+\.\d+\.\d+\.\d+) \. udp \. (\d+)", sets)
    assert m, f"guard 里没有 UDP 入口：{sets}"
    entry, eport, port = m.group(1), int(m.group(2)), random.randint(38000, 38999)
    vps = next((n for n in ("vpsa", "vpsb", "vpsc") if f" {entry}/" in ns(n, "ip", "-4", "-o", "addr").stdout), None)
    assert vps, f"找不到入口 {entry} 在哪台 VPS 上"
    send = (
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        f"s.bind(('0.0.0.0', {port})); s.sendto(b'x', ('{entry}', {eport})); s.close()\n"
    )
    # ISP 路由器换过的地址和端口：在入口那台 VPS 上看这个包从哪里来（UDP 长度 9：8 字节的头加 1 字节，和引擎自己的包分开）
    with router_capture(eport, flt=f"udp and dst host {entry} and dst port {eport} and udp[4:2] = 9", where=vps) as seen:
        r = ns("router", "setpriv", "--reuid=1001", "--regid=1001", "--clear-groups", "python3", "-c", send)
        assert r.returncode == 0, r.stderr
    m = next((x for ln in seen if (x := re.search(rf"IP ([\d.]+)\.(\d+) > {re.escape(entry)}\.{eport}:", ln))), None)
    assert m, f"入口那台 VPS 上没有看到这个包：{seen}"
    wan, wport = m.group(1), int(m.group(2))
    # 入口那台 VPS 回的包：原始套接字自己拼 IP 和 UDP 头（入口的端口被服务端占着；UDP 校验和写 0，IPv4 里表示不校验）
    reply = (
        "import socket, struct\n"
        "def csum(b):\n"
        "    s = sum(struct.unpack('!10H', b)); s = (s >> 16) + (s & 0xffff); s += s >> 16\n"
        "    return ~s & 0xffff\n"
        f"udp = struct.pack('!HHHH', {eport}, {wport}, 12, 0) + b'late'\n"
        f"ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 32, 0, 0, 64, 17, 0, socket.inet_aton('{entry}'),"
        f" socket.inet_aton('{wan}'))\n"
        "ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]\n"
        f"socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW).sendto(ip + udp, ('{wan}', 0))\n"
    )

    def noports() -> int:
        out = ns("router", "nstat", "-az", "UdpNoPorts").stdout
        return int(re.search(r"UdpNoPorts\s+(\d+)", out).group(1))

    before = noports()
    with router_capture(port, iface="tun-out", flt="icmp") as got:
        r = ns(vps, "python3", "-c", reply)
        assert r.returncode == 0, r.stderr
        time.sleep(1)
    assert noports() > before, "晚到的包没有到 UDP 这一层，这个测试没有测到东西"
    assert not got, "本机回的 ICMP 进了 tun-out：\n" + "\n".join(got[:10])


def test_uplink_ips_helper_sees_the_sim_address():
    assert router_uplink_ips() == {UPLINK.split("/")[0]}
    assert RUN_DIR.exists()
