"""给设备指定线路（DESIGN.md D148，§8.7）：按 MAC 给一台设备单独选线路，别的设备照旧走当前线路。

手机是 ms-client（c0，指定线路的一般是它），电脑是 ms-wired（w0）。当前线路是 c1（网站看到 VPS-A），指定的线路是
c3（REALITY → VPS-B，网站看到 VPS-B）。要验证的是：

- TCP、UDP、按名字和按地址、A 以外的 DNS 查询都走指定的线路；切换当前线路不影响它；改回跟随马上恢复；
- 指定之前就有的连接：TCP 马上重置，一直用同一个端口发的 UDP 几秒内走上新线路，中间没有一个包从错的出口出去；
- 只看帧里的 MAC：设备换了地址、路由器的邻居表还是旧的（那个地址刚才是另一台设备的），照样走对；别的设备冒用内部
  地址出不去；
- 流量不停的时候对调两台设备的线路、内部地址：没有一个包走错；
- 最后一跳是 WireGuard 的线路、只有 TCP 的线路；网站的规则在设备的线路之前；
- 指定的线路断了：这台设备上不了网、不改走别的线路，别的设备照常，状态仍是已保护；
- 锁定、重启以后还在；用着的线路不能删；这台设备照样能打开管理界面；日志里没有它的 MAC。
"""

import json
import re
import subprocess
import time

import pytest
import test_wired
from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, HAVE_V6, RUN_DIR, SIM_DIR, WEB, assert_no_leak, client_http, client_udp, ctl, dig,
    link_mac, ns, pid_alive, privd_status, sim, uplink_capture, wait_state, wait_until,
)
from test_l4_protocols import stls, with_l4
from test_lines import with_wireguard, with_wireguard_exit
from test_split import dns_queries, split_set
from test_web import login, web
from test_wired import PC, PHONE, as_pc

pytestmark = pytest.mark.usefixtures("healthy", "wired", "clean")

wired = test_wired.wired

A = ENTRY[0]
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
REALITY = {(A, "tcp", 443)}
UDP_ECHO = 9999
SINK = 9777

ECHO_LOOP = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", int(sys.argv[2]))); s.settimeout(0.2)
end = time.time() + float(sys.argv[1]); n = 0
while time.time() < end:
    n += 1
    try:
        s.sendto(sys.argv[3].encode() + b" %d" % n, (sys.argv[4], int(sys.argv[5])))
    except OSError:
        pass
    time.sleep(0.02)
"""

# 一个一直在发数据的 TCP 连接（请求头发个没完）；被重置就打印出来
TCP_LOOP = """
import socket, sys, time
s = socket.create_connection((sys.argv[1], 80), 5)
s.sendall(b"GET / HTTP/1.1\\r\\nHost: x\\r\\n")
try:
    for _ in range(150):
        s.sendall(b"X-A: b\\r\\n")
        time.sleep(0.1)
    print("open")
except ConnectionResetError:
    print("reset")
"""

SINK_PY = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    d, a = s.recvfrom(999); print(a[0], d.decode(), flush=True)
"""


def phone_mac() -> str:
    return link_mac("client", "c0").lower()


def pc_mac() -> str:
    return link_mac("wired", "w0").lower()


def assign(mac: str, chain: str | None) -> None:
    r = ctl("device-line", mac, *([chain] if chain else []), check=False)
    assert r["ok"], r
    assert privd_status()["state"] == "protected"


def saved() -> dict:
    """配置里记着的设备：MAC → （线路，内部地址的最后一段）"""
    devs = ctl("model")["model"].get("devices", [])
    return {d["mac"]: (d["line"]["chain"], d["line"]["slot"]) for d in devs if "line" in d}


@pytest.fixture
def clean():
    """当前线路 c1，没有指定过线路的设备；收尾清掉"""
    def clear():
        for d in ctl("model")["model"].get("devices", []):
            ctl("device-line", d["mac"])
            ctl("device-set", d["mac"])
        assert "devices" not in ctl("model")["model"]
    clear()
    sim("switch-line", "c1")
    yield
    clear()


@pytest.fixture
def sink():
    """网站上收 UDP 的程序：记下每个包从哪个出口来、里面写着谁发的"""
    path = RUN_DIR / "device-line-sink.log"
    with open(path, "w", encoding="utf-8") as f:
        p = subprocess.Popen(["ip", "netns", "exec", "ms-web", "python3", "-c", SINK_PY, WEB, str(SINK)], stdout=f)
    time.sleep(0.5)

    def exits(who: str, merge: bool = True) -> list[str]:
        """这台设备的包依次从哪些出口来；merge：连着一样的合成一个"""
        out: list[str] = []
        for ln in path.read_text().splitlines():
            ip, name = ln.split()[:2]
            if name == who and not (merge and out[-1:] == [ip]):
                out.append(ip)
        return out
    yield exits
    p.kill()
    p.wait()


def stream(nsname: str, who: str, secs: float) -> subprocess.Popen:
    """这台设备一直从同一个端口发 UDP（每 20 毫秒一个）"""
    return subprocess.Popen(["ip", "netns", "exec", f"ms-{nsname}", "python3", "-c", ECHO_LOOP, str(secs), "5555", who, WEB,
                             str(SINK)])


def pc_http(host: str = WEB) -> str | None:
    r = ns("wired", "curl", "-sS", "-m", "4", f"http://{host}/", timeout=9)
    return r.stdout.strip() if r.returncode == 0 else None


def pc_udp() -> str | None:
    code = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)\n"
            f"s.sendto(b'x',('{WEB}',{UDP_ECHO}));print(s.recv(99).decode().strip())")
    r = ns("wired", "python3", "-c", code)
    return r.stdout.strip() if r.returncode == 0 else None


def txt_exits(nsname: str, name: str, server: str = "10.88.1.1") -> list[str]:
    """问一次 TXT，8.8.8.8 看到它从哪个出口来"""
    mark = (RUN_DIR / "dns-8888.log").stat().st_size
    dig(nsname, f"@{server}", "TXT", name)
    wait_until(lambda: [q for q in dns_queries(mark) if q[1] == name], timeout=5)
    return sorted({q[2] for q in dns_queries(mark) if q[1] == name})


def phone_exits() -> dict:
    return {"name": client_http("www.site.test"), "ip": client_http(WEB), "udp": client_udp()}


def all_from(ip: str) -> dict:
    return {"name": ip, "ip": ip, "udp": ip}


def test_only_the_assigned_device_uses_its_line():
    """手机指定 c3：按名字、按地址、UDP、TXT 都从 VPS-B 出去，电脑照旧从 VPS-A 出去；A 查询照旧是 FakeIP；白名单是两条
    线路入口的并集，上联口上只有这两个入口。切换当前线路不影响手机；换成 c1 再改回跟随，都马上生效"""
    as_pc()
    mac = phone_mac()
    assign(mac, "c3")
    assert saved() == {mac: ("c3", 1)}
    with uplink_capture(allowed=SS | REALITY) as cap:
        assert phone_exits() == all_from(EXIT_MULTI)
        assert (pc_http("www.site.test"), pc_http(), pc_udp()) == (EXIT_SINGLE,) * 3
        assert txt_exits("client", "phone.plain.test") == [EXIT_MULTI]
        assert txt_exits("wired", "pc.plain.test") == [EXIT_SINGLE]
        for tcp in ([], ["+tcp"]):
            fake = dig("client", "@10.88.1.1", *tcp, "www.site.test")
            assert fake and fake[0].startswith(("198.18.", "198.19.")), fake
        # 手机写死了别的 DNS 服务器，也一样接管
        assert dig("client", "@8.8.8.8", "www.site.test")[0].startswith("198.1")
    assert_no_leak(cap)
    sim("switch-line", "c4")
    assert phone_exits() == all_from(EXIT_MULTI) and pc_http() == EXIT_MULTI
    assign(mac, "c1")
    assert saved() == {mac: ("c1", 1)}
    assert phone_exits() == all_from(EXIT_SINGLE) and pc_http() == EXIT_MULTI
    assert txt_exits("client", "phone2.plain.test") == [EXIT_SINGLE]
    assign(mac, None)
    assert saved() == {}
    assert phone_exits() == all_from(EXIT_MULTI)
    sets = [ns("router", "nft", "list", *s, check=True).stdout for s in (
        ["set", "inet", "guard", "line_macs"], ["map", "inet", "guard", "line_src"], ["set", "inet", "guard", "line_pairs"])]
    assert not [s for s in sets if "elements" in s], sets


def test_connections_from_before_move_to_the_new_line(sink):
    """指定之前就开着、还在发数据的 TCP 连接马上重置（应用重连就走新线路；只收不发的要等应用自己发现，和别的配置改动
    一样）；一直从同一个端口发的 UDP（固定端口的 VPN、游戏）几秒内走上新线路。改回跟随也一样。整个过程里包只从旧的
    出口、再从新的出口来，没有来回"""
    mac = phone_mac()
    for chain, want in (("c3", [EXIT_SINGLE, EXIT_MULTI]), (None, [EXIT_SINGLE, EXIT_MULTI, EXIT_SINGLE])):
        tcp = subprocess.Popen(["ip", "netns", "exec", "ms-client", "python3", "-c", TCP_LOOP, WEB],
                               stdout=subprocess.PIPE, text=True)
        p = stream("client", "phone", 9)
        time.sleep(2)
        t0 = time.monotonic()
        assign(mac, chain)
        assert tcp.communicate(timeout=20)[0].strip() == "reset" and time.monotonic() - t0 < 8
        assert wait_until(lambda want=want: sink("phone") == want, timeout=5), sink("phone")
        p.wait()
        assert sink("phone") == want


def test_the_line_follows_the_mac_not_the_address(sink):
    """手机换成电脑刚才的地址，路由器的邻居表里那个地址还是电脑的（手机没有发过 ARP）：手机的包照样走手机的线路。
    电脑换成手机的地址也一样，走当前线路"""
    as_pc()
    phone, pc = phone_mac(), pc_mac()
    assign(phone, "c3")
    assert pc_http() == EXIT_SINGLE and client_http() == EXIT_MULTI
    gw = link_mac("router", "seg1")
    neigh = ns("router", "ip", "-4", "neigh", "show", "dev", "seg1").stdout.lower()
    assert re.search(rf"{re.escape(PC)} .*{pc}", neigh) and re.search(rf"{re.escape(PHONE)} .*{phone}", neigh), neigh
    # 路由器这一侧钉住旧的对应关系，两台设备这一侧钉住网关：谁都不用 ARP，路由器学不到变化
    for ip, m in ((PC, pc), (PHONE, phone)):
        ns("router", "ip", "neigh", "replace", ip, "lladdr", m, "nud", "permanent", "dev", "seg1", check=True)
    try:
        for n, dev, old, new in (("client", "c0", PHONE, PC), ("wired", "w0", PC, PHONE)):
            # 只清 IPv4：手机的 IPv6 地址是 sim.sh 配的，清掉就没有了，后面的测试还要用
            ns(n, "ip", "-4", "addr", "flush", "dev", dev, check=True)
            ns(n, "ip", "addr", "add", f"{new}/24", "dev", dev, "noprefixroute", check=True)
            ns(n, "ip", "route", "replace", "10.88.1.0/24", "dev", dev, check=True)
            ns(n, "ip", "neigh", "replace", "10.88.1.1", "lladdr", gw, "nud", "permanent", "dev", dev, check=True)
            ns(n, "ip", "route", "replace", "default", "via", "10.88.1.1", "src", new, check=True)
        for p in [stream("client", "phone", 3), stream("wired", "pc", 3)]:
            p.wait()
        assert wait_until(lambda: sink("phone") and sink("pc"), timeout=5), (sink("phone"), sink("pc"))
        assert (sink("phone"), sink("pc")) == ([EXIT_MULTI], [EXIT_SINGLE])
    finally:
        for n, dev, ip in (("client", "c0", PHONE), ("wired", "w0", PC)):
            ns(n, "ip", "-4", "addr", "flush", "dev", dev)
            ns(n, "ip", "neigh", "flush", "all", "dev", dev, "nud", "permanent")
            ns(n, "ip", "addr", "add", f"{ip}/24", "dev", dev)
            ns(n, "ip", "route", "replace", "default", "via", "10.88.1.1")
            ns("router", "ip", "neigh", "del", ip, "dev", "seg1")
    assert wait_until(lambda: client_http() == EXIT_MULTI and pc_http() == EXIT_SINGLE, timeout=10)


def test_other_devices_cannot_use_an_internal_address(sink):
    """电脑把自己的地址写成手机的内部地址，或者没分配的内部地址：包停在路由器里，网站一个都收不到"""
    as_pc()
    assign(phone_mac(), "c3")
    for ip in ("172.19.1.1", "172.19.1.77"):
        ns("wired", "ip", "addr", "add", f"{ip}/32", "dev", "w0", check=True)
        code = ("import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                f"s.bind(('{ip}',0))\nfor _ in range(20): s.sendto(b'fake 1',('{WEB}',{SINK})); time.sleep(.02)")
        ns("wired", "python3", "-c", code, check=True)
        ns("wired", "ip", "addr", "del", f"{ip}/32", "dev", "w0", check=True)
    p = stream("wired", "pc", 1)
    p.wait()
    assert wait_until(lambda: sink("pc"), timeout=5) and sink("pc") == [EXIT_SINGLE]
    assert sink("fake") == []


def test_swapping_lines_and_slots_under_traffic(sink):
    """两台设备一直在发包，对调它们的线路：各自先是旧出口、再是新出口，没有来回。再只对调内部地址（线路不变，恢复备份时
    可能这样）：配置事务进行中两台都上不了网，没有一个包从对方的出口出去"""
    as_pc()
    phone, pc = phone_mac(), pc_mac()
    assign(phone, "c1")
    assign(pc, "c3")
    assert saved() == {phone: ("c1", 1), pc: ("c3", 2)}
    sim("switch-line", "c4")

    def apply(lines: dict) -> None:
        m = ctl("model")["model"]
        m["devices"] = [{"mac": k, "line": {"chain": c, "slot": n}} for k, (c, n) in lines.items()]
        path = RUN_DIR / "device-line-model.json"
        path.write_text(json.dumps(m))
        r = ctl("apply", str(path), check=False)
        assert r["ok"], r
        assert saved() == lines

    # 一直发到查完为止：机器慢的时候两次配置事务就要十几秒
    ps = [stream("client", "phone", 120), stream("wired", "pc", 120)]
    try:
        assert wait_until(lambda: sink("phone") == [EXIT_SINGLE] and sink("pc") == [EXIT_MULTI], timeout=5), (
            sink("phone"), sink("pc"))
        apply({phone: ("c3", 1), pc: ("c1", 2)})
        a, b = [EXIT_SINGLE, EXIT_MULTI], [EXIT_MULTI, EXIT_SINGLE]
        assert wait_until(lambda: sink("phone") == a and sink("pc") == b, timeout=5), (sink("phone"), sink("pc"))
        time.sleep(1)
        apply({phone: ("c3", 2), pc: ("c1", 1)})
        before = [len(sink(w, merge=False)) for w in ("phone", "pc")]
        # 一直开着的 UDP 也恢复：旧的连接跟踪条目换的是旧的内部地址，不能一直用它
        assert wait_until(lambda: all(len(sink(w, merge=False)) > n + 20 for w, n in zip(("phone", "pc"), before)),
                          timeout=5)
        assert client_http() == EXIT_MULTI and pc_http() == EXIT_SINGLE
    finally:
        for p in ps:
            p.kill()
            p.wait()
    assert (sink("phone"), sink("pc")) == (a, b)


@pytest.mark.parametrize("setup,chain,want", [(with_wireguard, "c5", EXIT_SINGLE), (with_wireguard_exit, "c7", EXIT_MULTI)])
def test_line_ending_in_wireguard(setup, chain, want):
    """最后一跳是 WireGuard（三层，域名要先经这条线路解析）：按名字、按地址、UDP、TXT 都通，从它的出口出去"""
    setup()
    sim("switch-line", "c4" if want == EXIT_SINGLE else "c1")
    other = client_http()
    assert other and other != want
    assign(phone_mac(), chain)
    assert phone_exits() == all_from(want)
    assert txt_exits("client", "wg.plain.test") == [want]


def test_udp_follows_the_devices_own_line():
    """指定的线路只有 TCP：这台设备的 UDP 马上被拒绝，TCP、DNS 照常，别的设备的 UDP 不受影响。反过来，当前线路只有 TCP、
    指定的线路有 UDP：这台设备的 UDP 照样通"""
    as_pc()
    with_l4({"shadowtls-noudp": (stls(None), {("tcp", 9462)}, None)})
    sim("switch-line", "c1")
    assign(phone_mac(), "l4-shadowtls-noudp")
    assert (client_http("www.site.test"), client_udp()) == (EXIT_MULTI, None)
    assert dig("client", "@10.88.1.1", "www.site.test")[0].startswith("198.1")
    assert pc_udp() == EXIT_SINGLE
    sim("switch-line", "l4-shadowtls-noudp")
    assign(phone_mac(), "c1")
    assert phone_exits() == all_from(EXIT_SINGLE)
    assert (pc_http(), pc_udp()) == (EXIT_MULTI, None)


def test_site_rules_come_before_the_devices_line():
    """网站的规则（D99）在设备的线路之前：手机指定 c3，规则把一个网站交给 c1，手机访问它从 VPS-A 出去，别的从 VPS-B。
    A 以外的查询也按规则走"""
    assign(phone_mac(), "c3")
    assert split_set([{"name": "规则", "chain": "c1", "suffixes": ["rule.site.test"], "cidrs": ["93.184.216.50"]}])["ok"]
    try:
        assert client_http("rule.site.test") == EXIT_SINGLE
        assert client_http("93.184.216.50") == EXIT_SINGLE
        assert phone_exits() == all_from(EXIT_MULTI)
        assert txt_exits("client", "a.rule.site.test") == [EXIT_SINGLE]
        assert txt_exits("client", "b.plain.test") == [EXIT_MULTI]
    finally:
        split_set([])


def test_line_down_stops_only_the_assigned_device():
    """指定的线路断了：手机上不了网，不改走当前线路（上联口上只有两个入口），电脑照常；状态仍是已保护，split_down 里是
    这条线路。出口回来以后自己恢复"""
    as_pc()
    assign(phone_mac(), "c3")
    assert client_http() == EXIT_MULTI
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "vpsb.pid"), timeout=10)
    with uplink_capture(allowed=SS | REALITY) as cap:
        def seen():
            client_http(timeout=1)
            return privd_status().get("split_down") == ["c3"]
        assert wait_until(seen, timeout=30, interval=0.5), privd_status()
        assert client_http(timeout=3) is None and client_udp(timeout=2) is None
        assert pc_http() == EXIT_SINGLE
        st = privd_status()
        assert st["state"] == "protected" and st["exit_ip"] == EXIT_SINGLE, st
    assert_no_leak(cap)
    sim("start-vps", "b")

    def back():
        return client_http(timeout=2) == EXIT_MULTI and not privd_status().get("split_down")
    assert wait_until(back, timeout=30, interval=0.5), privd_status()


def test_cut_off_states_cover_the_assigned_device(sink):
    """断网的几种状态对指定了线路的设备一样有效（它在转发链里走单独的一段规则）。紧急断网：手机一直在发的 UDP 马上停，
    HTTP、两种 DNS 都不通；引擎停着：同样；有人改了核对源地址的那条链：审计发现，进紧急状态。每一种恢复以后手机都还在
    自己的线路上，中间网站没有收到过从别的出口来的包"""
    def nothing():
        assert client_http(timeout=2) is None and client_udp(timeout=2) is None
        assert dig("client", "@10.88.1.1", "site.test") == [] and dig("client", "@8.8.8.8", "site.test") == []

    def on_its_line() -> bool:
        return wait_until(lambda: client_http(timeout=2) == EXIT_MULTI, timeout=30, interval=0.5)

    assign(phone_mac(), "c3")
    p = stream("client", "phone", 50)
    try:
        assert wait_until(lambda: sink("phone") == [EXIT_MULTI], timeout=10), sink("phone")
        with uplink_capture(allowed=SS | REALITY) as cap:
            assert ctl("lockdown", "on")["ok"]
            try:
                time.sleep(0.5)  # 已经在路上的包
                n = len(sink("phone", merge=False))
                nothing()
                assert len(sink("phone", merge=False)) == n, "紧急断网以后网站还收到手机的包"
            finally:
                assert ctl("lockdown", "off")["ok"]
            assert on_its_line()

            sim("stop-singbox")
            time.sleep(0.5)
            n = len(sink("phone", merge=False))
            nothing()
            assert len(sink("phone", merge=False)) == n, "引擎停着网站还收到手机的包"
            sim("start-singbox")
            wait_state("protected", timeout=30)
            assert on_its_line()
        assert_no_leak(cap)
        assert sink("phone") == [EXIT_MULTI], sink("phone")
    finally:
        p.kill()
        p.wait()

    ns("router", "nft", "flush", "chain", "inet", "guard", "postrouting_line", check=True)
    try:
        st = wait_state("emergency", timeout=10)
        assert st["reason"].startswith("guard_"), st
        assert client_http(timeout=2) is None
    finally:
        sim("reload-guard")
    assert on_its_line()


def test_assignment_is_kept_shown_and_protects_its_line():
    """经管理界面指定、改名、列出来；锁定解锁、privd 重启以后还在；用着的线路不能删（chain_in_device，写着设备的名字）；
    不存在的线路、不合格的 MAC 被拒绝。手机照样能打开管理界面。日志里没有它的 MAC、内部地址"""
    mac = phone_mac()
    log, old = ((RUN_DIR / f).stat().st_size if (RUN_DIR / f).exists() else 0 for f in ("privd.log", "privd-history.log"))
    s = login()
    assert web({"cmd": "device_line", "mac": mac, "chain": "c3"}, session=s)["ok"]
    assert web({"cmd": "device_set", "mac": mac, "name": "Pixel", "peer": PHONE}, session=s)["ok"]
    assert saved() == {mac: ("c3", 1)}, "改名不动线路"
    assert client_http() == EXIT_MULTI
    v = web({"cmd": "devices", "peer": PHONE}, session=s)["devices"]
    me = next(d for d in v["online"] if d["mac"] == mac)
    assert (me["chain"], me["name"], me["this"]) == ("c3", "Pixel", True) and v["assigned"] == []
    ghost = "02:00:00:00:77:01"
    assert web({"cmd": "device_line", "mac": ghost, "chain": "c1"}, session=s)["ok"]
    assert web({"cmd": "devices"}, session=s)["devices"]["assigned"] == [{"mac": ghost, "chain": "c1"}]
    chains = {c["id"]: c.get("devices", 0) for c in ctl("view")["view"]["chains"]}
    assert (chains["c1"], chains["c3"], chains["c2"]) == (1, 1, 0)
    r = ctl("chain-delete", "c3", check=False)
    assert (r["error"], r["refs"]) == ("chain_in_device", [{"kind": "device", "id": "Pixel"}]), r
    for args, code in (([mac, "nope"], "no_such_chain"), (["01:00:5e:00:00:01", "c1"], "device_invalid")):
        r = ctl("device-line", *args, check=False)
        assert (r["ok"], r["error"]) == (False, code), r
    page = ns("client", "curl", "-sS", "-k", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "https://10.88.1.1/")
    assert page.stdout == "200", page.stdout + page.stderr
    want = {mac: ("c3", 1), ghost: ("c1", 2)}
    ctl("lock")
    sim("unlock")
    assert saved() == want and wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd")
    wait_state("protected", timeout=60)
    assert saved() == want and wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    # 重启时 privd.log 接到 privd-history.log 后面、从头写
    text = (RUN_DIR / "privd-history.log").read_bytes()[old + log:] + (RUN_DIR / "privd.log").read_bytes()
    text = text.decode(errors="replace")
    assert "给一台指定了线路 c3" in text
    assert not [x for x in (mac, mac.replace(":", ""), ghost, "Pixel", "172.19.1.") if x in text]


# ---- IPv6：开发机的内核没有，只在 CI 里跑 ----

PC6 = "fdaa:bbbb:cccc:1::150"
GW6 = "fdaa:bbbb:cccc:1::1"


def http6(nsname: str) -> str | None:
    """经 FakeIP 的 IPv6 地址访问（出口按名字再解析，VPS 不用有 IPv6）"""
    r = ns(nsname, "curl", "-6", "-sS", "-m", "5", "http://www.site.test/", timeout=10)
    return r.stdout.strip() if r.returncode == 0 else None


def with_ipv6(exits: tuple[str, ...]) -> None:
    """基线配置，这几个群组的节点标成出口有 IPv6"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    ids = {n for g in m["groups"] if g["id"] in exits for n in g["members"]}
    for n in m["nodes"]:
        n["exit_ipv6"] = n["id"] in ids
    path = RUN_DIR / "device-line-v6.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]
    sim("switch-line", "c1")


@pytest.fixture
def pc6():
    as_pc()
    ns("wired", "ip", "-6", "addr", "add", f"{PC6}/64", "dev", "w0", "nodad", check=True)
    ns("wired", "ip", "-6", "route", "replace", "default", "via", GW6, "dev", "w0", check=True)
    etc = ns("wired", "cat", "/etc/resolv.conf").stdout
    assert "10.88.1.1" in etc, "电脑的 DNS 是路由器"
    yield
    ns("wired", "ip", "-6", "addr", "del", f"{PC6}/64", "dev", "w0")
    path = RUN_DIR / "device-line-base.json"
    path.write_text((SIM_DIR / "model.json").read_text())
    ctl("apply", str(path))


@pytest.mark.skipif(not HAVE_V6, reason="内核没有 IPv6（ipv6.disable=1）")
def test_ipv6_uses_the_devices_line(pc6):
    """两条线路都有 IPv6：手机的 IPv6 走指定的线路，电脑的走当前线路；用网关的 IPv6 地址查 DNS 也一样；电脑冒用 IPv6 的
    内部地址出不去"""
    with_ipv6(("g-entry", "g-exit"))
    assert (http6("client"), http6("wired")) == (EXIT_SINGLE, EXIT_SINGLE)
    assign(phone_mac(), "c3")
    assert (http6("client"), http6("wired")) == (EXIT_MULTI, EXIT_SINGLE)
    assert txt_exits("client", "six.plain.test", GW6) == [EXIT_MULTI]
    assert txt_exits("wired", "six-pc.plain.test", GW6) == [EXIT_SINGLE]
    fake = "fdfe:dcba:9876:1::1"
    ns("wired", "ip", "-6", "addr", "add", f"{fake}/128", "dev", "w0", "nodad", check=True)
    r = ns("wired", "curl", "-6", "-sS", "-m", "3", "--interface", fake, "http://www.site.test/")
    ns("wired", "ip", "-6", "addr", "del", f"{fake}/128", "dev", "w0")
    assert r.returncode != 0, r.stdout
    assign(phone_mac(), None)
    assert http6("client") == EXIT_SINGLE


@pytest.mark.skipif(not HAVE_V6, reason="内核没有 IPv6（ipv6.disable=1）")
def test_ipv6_is_refused_when_only_the_devices_line_lacks_it(pc6):
    """当前线路有 IPv6、指定的线路没有：手机的 IPv6 马上被拒绝（不从当前线路出去），IPv4 照常；电脑的 IPv6 照常。
    反过来也按设备自己的线路"""
    with_ipv6(("g-entry",))
    assign(phone_mac(), "c3")
    with uplink_capture(allowed=SS | REALITY) as cap:
        r = ns("client", "curl", "-6", "-sS", "-m", "4", "http://www.site.test/")
        assert r.returncode != 0 and "timed out" not in r.stderr, r.stdout + r.stderr
        assert client_http("www.site.test") == EXIT_MULTI and http6("wired") == EXIT_SINGLE
    assert_no_leak(cap)
    with_ipv6(("g-exit",))
    assign(phone_mac(), "c3")
    assert http6("client") == EXIT_MULTI and http6("wired") is None
