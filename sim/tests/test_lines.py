"""线路：REALITY、Hysteria2 第一跳，以及按 §8.3 切换线路。

线路 c2：VPS-A（Shadowsocks-2022）→ VPS-B
线路 c3：VPS-A（VLESS + REALITY，借用 www.site.test 的 TLS 握手）→ VPS-B
线路 c4：VPS-A（Hysteria2，Salamander 混淆，端口跳跃 20000-20100）→ VPS-B
WireGuard（测试里加进配置）：VPS-A 上的 sing-box 是 WireGuard 的对端（UDP 51820），单跳和 → VPS-B 两条；
VPS-B 上也有一个 WireGuard 对端，做 REALITY（VPS-A）后面的最后一跳（自己的服务器 → 商业 VPN 的 WireGuard 配置）
"""

import contextlib
import json
import random
import subprocess
import time

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, HOME_PUBLIC, RUN_DIR, SIM_DIR, WEB, assert_no_leak, clash_select, client_http,
    client_udp, ctl, dig, ns, privd_status, selector_now, sim, uplink_capture, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
REALITY = {(A, "tcp", 443)}
HY2 = {(A, "udp", 8443)} | {(A, "udp", p) for p in range(20000, 20101)}
WG = {(A, "udp", 51820)}

# 路由器这一侧的 WireGuard 节点（只给模拟环境用的测试密钥；VPS-A 那一侧见 sim/conf/vps-a.json）
WG_NODE = {
    "id": "vpsa-wg", "name": "VPS-A（WireGuard）", "addresses": [A], "port": 51820, "protocol": "wireguard",
    "private_key": "iLYZ9rZ8o+gAN7JCdWdqmGPrIeatYcOIWEzicxRlg10=",
    "peer_public_key": "9JkY8pzJ2wE/PBzRbo8PiW/havKcGnajjAn3sSIDhB4=",
    "pre_shared_key": "CXoBi0guauQRSfgtfRvKrJ98OQg2x7k9vskKOBzZLOc=",
    "local_address": ["10.7.0.2/32"],
}


# VPS-B 上的 WireGuard 对端（sim/conf/vps-b.json），做最后一跳：经第一跳的隧道连过去，上联口上看不到它
WG_EXIT_NODE = {
    "id": "vpsb-wg", "name": "VPS-B（WireGuard）", "addresses": [EXIT_MULTI], "port": 51820, "protocol": "wireguard",
    "private_key": "kHh/OfWn+iJRKJTaXViu+If0GXLZSL0FV3kQoaVJJ0A=",
    "peer_public_key": "I5JOecxUVsH7jOCfCxZEs1AvwDacnNrlu92G0HLYOCc=",
    "pre_shared_key": "LbwtFb0Du+BF1qNiy7WuxriWbJEoAh+f15b6QMIsD3M=",
    "local_address": ["10.8.0.2/32"],
}


def wg_exit(ip: str, host: str = WEB) -> None:
    """经 WireGuard 线路连得上：第一次就要通（刚启动、刚切过去时也一样，docs/sim-findings.md 发现 28）"""
    got = client_http(host)
    assert got == ip, (privd_status(), got)


def with_wireguard() -> None:
    """基线配置加上 WireGuard 节点、它的群组，和线路 c5（单跳）、c6（→ VPS-B）；当前线路还是 c2"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["nodes"].append(WG_NODE)
    m["groups"].append({"id": "g-entry-wg", "name": "入口（WireGuard）", "members": ["vpsa-wg"], "policy": "failover"})
    m["chains"] += [{"id": "c5", "name": "WireGuard 单跳", "hops": ["g-entry-wg"]},
                    {"id": "c6", "name": "WireGuard 多跳", "hops": ["g-entry-wg", "g-exit"]}]
    path = RUN_DIR / "wg-model.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]


def with_wireguard_exit() -> None:
    """基线配置加上 VPS-B 的 WireGuard 节点、它的群组，和线路 c7（REALITY → WireGuard）；当前线路还是 c2"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["nodes"].append(WG_EXIT_NODE)
    m["groups"].append({"id": "g-exit-wg", "name": "出口（WireGuard）", "members": ["vpsb-wg"], "policy": "failover"})
    m["chains"].append({"id": "c7", "name": "REALITY → WireGuard", "hops": ["g-entry-reality", "g-exit-wg"]})
    path = RUN_DIR / "wg-exit-model.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]


def _payloads(cap, proto):
    from scapy.all import IP, TCP, UDP, Raw

    layer = TCP if proto == "tcp" else UDP
    for p in cap.from_router():
        if p.haslayer(IP) and p.haslayer(layer) and p.haslayer(Raw):
            yield p[layer].dport, bytes(p[Raw].load)


def test_reality_entry():
    """REALITY 第一跳：ISP 只看到发往 VPS-A:443 的 TLS，SNI 是借用的 www.site.test。"""
    sim("switch-line", "c3")
    with uplink_capture(allowed=REALITY) as cap:
        assert client_http() == EXIT_MULTI
        assert client_udp() == EXIT_MULTI  # UDP 封装在 VLESS 里
    assert_no_leak(cap)
    payloads = list(_payloads(cap, "tcp"))
    assert payloads, "应该能看到发往入口的 TLS"
    assert any(b"www.site.test" in data for _, data in payloads), "ClientHello 里应该是借用的 SNI"


def test_hysteria2_entry_with_obfs_and_port_hopping():
    """Hysteria2 第一跳：全是发往 VPS-A 的 UDP，端口在跳跃范围内；混淆后看不到明文 SNI。"""
    sim("switch-line", "c4")
    with uplink_capture(allowed=HY2) as cap:
        assert client_http() == EXIT_MULTI
        assert client_udp() == EXIT_MULTI
    assert_no_leak(cap)
    payloads = list(_payloads(cap, "udp"))
    assert payloads, "应该能看到发往入口的 QUIC"
    assert any(20000 <= port <= 20100 for port, _ in payloads), "应该用到端口跳跃范围里的端口"
    assert not any(b"hy2.test" in data for _, data in payloads), "混淆后不应该出现明文 SNI"


def test_wireguard_entry():
    """WireGuard 第一跳（发现 27：以前配置里一有 WireGuard 端点，所有线路的客户端流量都停了，WireGuard 自己也一直
    是 down 的）：单跳、多跳都通（TCP 和 UDP），上联口上只有发往 VPS-A:51820 的 UDP；配置里有它时别的线路照常；
    换回没有它的配置以后也照常（TUN 的 offload 清掉了）"""
    with_wireguard()
    with uplink_capture(allowed=SS) as cap:
        assert client_http() == EXIT_MULTI, "配置里有 WireGuard 端点时，c2 照常"
        assert client_udp() == EXIT_MULTI
    assert_no_leak(cap)
    with uplink_capture(allowed=WG) as cap:
        sim("switch-line", "c6")
        assert privd_status()["line"] == "c6", privd_status()
        wg_exit(EXIT_MULTI)
        assert client_udp() == EXIT_MULTI
        sim("switch-line", "c5")
        assert privd_status()["line"] == "c5", privd_status()
        wg_exit(EXIT_SINGLE)
        assert client_udp() == EXIT_SINGLE
        # 按域名访问：客户端拿到的是 FakeIP，最后一跳是 WireGuard 时引擎先经这条线路解析（§8.4）
        wg_exit(EXIT_SINGLE, "www.site.test")
    assert_no_leak(cap)
    from scapy.all import UDP

    assert any(p.haslayer(UDP) and p[UDP].dport == 51820 for p in cap.from_router())
    # 回到基线配置（没有 WireGuard 端点、引擎重启）：TCP 照常
    sim("switch-line", "c2")
    path = RUN_DIR / "base-model.json"
    path.write_text((SIM_DIR / "model.json").read_text())
    assert ctl("apply", str(path))["ok"]
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15), privd_status()
    assert client_udp() == EXIT_MULTI


def _dns_queries(mark: int) -> list[tuple[str, str]]:
    """8.8.8.8 从第 mark 个字节以后收到的查询：（名字，来源）"""
    import re

    text = (RUN_DIR / "dns-8888.log").read_text(errors="replace")[mark:]
    return re.findall(r"query\[\w+\] (\S+) from (\S+)", text)


def _switch(chain: str) -> int:
    """切到这条线路，返回引擎的进程号（切换完、已保护以后）"""
    sim("switch-line", chain)
    st = privd_status()
    assert st["line"] == chain and st["state"] == "protected", st
    return st["engine_pid"]


def test_wireguard_exit_behind_a_proxy_entry():
    """REALITY（VPS-A）第一跳 → WireGuard（VPS-B）最后一跳：用户指南推荐的"自己的服务器 → 商业 VPN 的 WireGuard
    配置"。客户端的 TCP、UDP 从 VPS-B 出去；按域名访问照常（最后一跳是三层的端点：引擎先经这条线路解析，singbox.rs 的
    ends_in_l3，发现 27）；客户端名字的解析经这条线路，8.8.8.8 只看到 VPS-B，上联口上没有发往 8.8.8.8 的查询；
    上联口上只有 VPS-A 的 REALITY 入口（WireGuard 的包在隧道里）。切过去、切回没有 WireGuard 的线路（c3，同一个
    REALITY 入口）、再切过去都是完整的配置事务（引擎重启，§8.3 的例外）；最后回到没有 WireGuard 端点的基线配置"""
    with_wireguard_exit()
    with uplink_capture(allowed=SS) as cap:
        assert client_http() == EXIT_MULTI, "配置里有 WireGuard 端点时，c2 照常"
        assert client_udp() == EXIT_MULTI
    assert_no_leak(cap)
    pid0 = privd_status()["engine_pid"]
    log = RUN_DIR / "dns-8888.log"
    with uplink_capture(allowed=REALITY) as cap:
        mark = log.stat().st_size
        pid1 = _switch("c7")
        assert pid1 != pid0, "切到最后一跳是 WireGuard 的线路：重启引擎"
        wg_exit(EXIT_MULTI)
        assert client_udp() == EXIT_MULTI
        # 按域名：手机拿到 FakeIP，引擎经这条线路解析出真的地址再交给 WireGuard 端点
        answers = dig("client", "www.site.test")
        assert answers and all(a.startswith("198.18.") or a.startswith("198.19.") for a in answers), answers
        wg_exit(EXIT_MULTI, "www.site.test")
        queries = _dns_queries(mark)
        assert ("www.site.test", EXIT_MULTI) in queries, queries
        assert {src for _, src in queries} <= {EXIT_MULTI}, f"8.8.8.8 只应该看到 VPS-B：{queries}"
        # 切回没有 WireGuard 的线路（最后一跳是代理）：也是完整的配置事务
        pid2 = _switch("c3")
        assert pid2 != pid1, "切回最后一跳是代理的线路：重启引擎"
        assert client_http() == EXIT_MULTI and client_udp() == EXIT_MULTI
        assert client_http("www.site.test") == EXIT_MULTI
        pid3 = _switch("c7")
        assert pid3 != pid2
        wg_exit(EXIT_MULTI, "www.site.test")
        assert client_udp() == EXIT_MULTI
    assert_no_leak(cap)
    tcp = [(p, d) for p, d in _payloads(cap, "tcp") if p == 443]
    assert tcp, "上联口上应该有发往 VPS-A:443 的 REALITY"
    assert _dns_queries(mark) and HOME_PUBLIC not in {src for _, src in _dns_queries(mark)}
    # 回到基线配置（没有 WireGuard 端点、引擎重启）：TCP、UDP 照常
    sim("switch-line", "c2")
    path = RUN_DIR / "base-model.json"
    path.write_text((SIM_DIR / "model.json").read_text())
    assert ctl("apply", str(path))["ok"]
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15), privd_status()
    assert client_udp() == EXIT_MULTI


# 另一台网站：路由器自己不连它（健康检查、对时、DNS 都不是它），sim/sim.sh 搭的
FAR_IP, FAR_HOST = "93.184.216.50", "far.test"


def fresh_ports(n: int) -> list[int]:
    """手机这一侧 n 个最近没用过的源端口（49152 以下）"""
    base = random.randrange(33000, 47000, 2)
    return list(range(base, base + 2 * n, 2))


def first_try(ports: list[int], ip: str) -> list[tuple[int, str, str | None]]:
    """用这些源端口各连一次 far.test（按 IP、按域名交替），每一次都只试一次；返回没通的（端口，目标，结果）。
    按 IP 的按"流"转发、用选择器；按域名的要先解析，交给按连接处理的那条路（docs/sim-findings.md 发现 89），
    经端点自己的协议栈拨号：两条路在引擎刚重启时都要第一次就通。
    只用 IPv4（-4）：c5 这条线路没有 IPv6，手机的 IPv6 连接按设计立刻被拒绝（test_ipv6.py），curl 接着用同一个
    固定的源端口试 IPv4，前一个 IPv6 套接字还占着这个端口，就报 7（"bind failed with errno 98"）。有 IPv6 的
    运行机上（GitHub）按域名连的每一次都会这样。
    curl 在手机这一侧绑不上源端口（EADDRINUSE：手机自己前一个连接还在 TIME_WAIT 里）时，换一个没用过的
    源端口再连这一次：真的手机这时也会换端口，这一次还是"第一次就要通"，算在结果里。绑不上本身和路由器无关"""
    bad = []
    for i, port in enumerate(ports):
        host = FAR_IP if i % 2 == 0 else FAR_HOST
        for p in [port] + fresh_ports(3):
            r = ns("client", "curl", "-4", "-sS", "-m", "3", "--local-port", str(p), f"http://{host}/", timeout=10)
            if r.returncode != 45 and "bind failed with errno 98" not in r.stderr:
                break
            print(f"手机这一侧绑不上源端口 {p}（curl 退出码 {r.returncode}）：换一个源端口再连这一次")
        got = r.stdout.strip() if r.returncode == 0 else None
        if got != ip:
            bad.append((p, host, got or r.stderr.strip()[-80:]))
    return bad


def test_wireguard_new_connections_right_after_engine_restart():
    """发现 28：经 WireGuard 端点按"流"转发的 TCP 连接，源地址换成端点的地址，源端口换成一个"选择器"。原来选择器每次
    引擎启动都从 49153 数起，新引擎的头几个连接用上了前一个引擎几秒前刚用过的四元组；对端（VPS-A 上 sing-box 的
    WireGuard 端点，gVisor）还把它们留在 TIME_WAIT 里，60 秒内不回应新的 SYN，连接只有去程。现在 TCP 的选择器在
    49152–65535 里随机地取，不看手机的源端口。
    重启引擎前后，手机用同一组源端口（49152 以下）各连 6 次 far.test（按 IP 的 3 次经选择器）：重启以前都要第一次就通；重启以后最多一次不通
    （随机取的选择器碰上前一个引擎刚用过的那 6 个之一，概率约 0.2%）。原来的引擎在重启以后 6 次都不通"""
    with_wireguard()
    sim("switch-line", "c5")
    wg_exit(EXIT_SINGLE)
    ports = fresh_ports(6)
    assert not first_try(ports, EXIT_SINGLE)
    pid = privd_status()["engine_pid"]
    ctl("engine", "restart")
    assert wait_until(lambda: (st := privd_status())["engine_pid"] not in (None, pid) and st["state"] == "protected",
                      timeout=60), privd_status()
    bad = first_try(ports, EXIT_SINGLE)
    assert len(bad) <= 1, f"引擎重启以后新连接没有通：{bad}"


@contextlib.contextmanager
def resolver_silent():
    """模拟世界的 8.8.8.8 不回答：在网站的命名空间里丢掉发往它 53 端口的包（只改解析器那一侧，路由器不动）"""
    ns("web", "nft", "add", "table", "inet", "mute8888", check=True)
    try:
        ns("web", "nft", "add", "chain", "inet", "mute8888", "in", "{ type filter hook input priority -10; }",
           check=True)
        ns("web", "nft", "add", "rule", "inet", "mute8888", "in", "ip", "daddr", "8.8.8.8", "meta", "l4proto",
           "{ tcp, udp }", "th", "dport", "53", "drop", check=True)
        yield
    finally:
        ns("web", "nft", "delete", "table", "inet", "mute8888")


def test_unanswered_lookup_leaves_other_traffic_alone():
    """发现 89：最后一跳是三层端点（WireGuard）的线路上，按名字的新连接要先经这条线路解析。上游在读 TUN 的循环里
    同步解析，解析器不回答时所有客户端都停住，最长到 DNS 超时（约 10 秒）。现在按名字的连接在自己的 goroutine 里
    解析：8.8.8.8 不回答时，一个新名字的请求失败；同一段时间里手机按地址的 TCP、UDP 照常，每次都在 2 秒以内。
    TCP 最多允许一次不通，而且同时的 UDP、马上再连的一次都要通：换线路重启了引擎，随机取的选择器可能碰上前一个引擎刚用过的
    （发现 28，概率约千分之几），这时只有那一个连接不通。引擎停住时 UDP 和再连的一次也不通
    解析器回来以后，另一个新名字照样经这条线路解析（8.8.8.8 只看到 VPS-A），上联口上只有发往 VPS-A:51820 的 UDP"""
    with_wireguard()
    sim("switch-line", "c5")
    wg_exit(EXIT_SINGLE)
    with uplink_capture(allowed=WG) as cap:
        with resolver_silent():
            name = f"x{random.randrange(10**9)}.site.test"
            waiting = subprocess.Popen(
                ["ip", "netns", "exec", "ms-client", "curl", "-4", "-sS", "-m", "20", f"http://{name}/"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            time.sleep(1)
            slow, collided = [], []
            end = time.monotonic() + 8
            while time.monotonic() < end:
                t0 = time.monotonic()
                tcp = client_http(timeout=2)
                again = client_http(timeout=2) if tcp is None else tcp
                udp = client_udp(timeout=2)
                row = (round(t0 - end + 9, 1), tcp, again, udp, round(time.monotonic() - t0, 1))
                if again != EXIT_SINGLE or udp != EXIT_SINGLE:
                    slow.append(row)
                elif tcp is None:
                    collided.append(row)
                time.sleep(0.5)
            out = waiting.communicate(timeout=30)[0]
        assert not slow and len(collided) <= 1, (
            f"解析器不回答时按地址的请求不通（开始后几秒、TCP、再连一次、UDP、用时）：{slow}；只有第一次不通的：{collided}")
        assert waiting.returncode != 0, f"8.8.8.8 不回答时 {name} 应该解析不了：{out}"
        mark = (RUN_DIR / "dns-8888.log").stat().st_size
        fresh = f"y{random.randrange(10**9)}.site.test"
        wg_exit(EXIT_SINGLE, fresh)
    assert_no_leak(cap)
    queries = _dns_queries(mark)
    assert any(q == fresh for q, _ in queries), queries
    assert {src for _, src in queries} <= {EXIT_SINGLE}, f"8.8.8.8 只应该看到 VPS-A：{queries}"


def test_wireguard_line_without_an_uplink_route_sends_nothing():
    """uplink 表没有默认路由时（sing-box 从这张表认默认网卡，D86）：WireGuard 线路在上联口和 tun-out 上都没有包
    （1150 号规则照旧）；路由回来以后恢复"""
    from test_uplink_source import GW, router_capture

    with_wireguard()
    sim("switch-line", "c5")
    wg_exit(EXIT_SINGLE)
    try:
        ns("router", "ip", "route", "del", "default", "table", "100", check=True)
        time.sleep(1)
        with uplink_capture(allowed=set()) as cap, router_capture(51820) as got:
            load = subprocess.Popen(["ip", "netns", "exec", "ms-client", "sh", "-c",
                                     f"for i in 1 2 3 4 5 6; do curl -s -m 1 http://{WEB}/; "
                                     f"echo x | nc -u -w 1 {WEB} 9999; done"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            load.wait(timeout=60)
            time.sleep(3)
        assert not got, "没有路由时 WireGuard 的包出现在路由器的网卡上：\n" + "\n".join(got[:10])
    finally:
        ns("router", "ip", "route", "replace", "default", "via", GW, "dev", "eth0", "table", "100")
    assert_no_leak(cap)
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=90), privd_status()


def test_switching_lines_is_leak_free():
    """连续切换线路（§8.3），整个过程中上联口只出现各条线路入口的包。"""
    with uplink_capture(allowed=SS | REALITY | HY2) as cap:
        for chain in ("c3", "c4", "c2", "c4", "c3", "c2"):
            sim("switch-line", chain)
            assert client_http() == EXIT_MULTI, f"切到 {chain} 后应该能连通"
    assert_no_leak(cap)


def test_switch_ends_with_only_new_entry_whitelisted():
    """切换完成后，白名单里只剩新线路的入口（§8.3 第 7 步）。"""
    sim("switch-line", "c3")
    out = ns("router", "nft", "list", "set", "inet", "guard", "sb_entry", check=True).stdout
    assert f"{A} . tcp . 443" in out
    assert "8388" not in out and "8443" not in out


def test_switching_interrupts_existing_connections():
    """切换线路时旧连接被中断（§15），不会继续走旧线路。"""
    proc = subprocess.Popen(
        ["ip", "netns", "exec", "ms-client", "curl", "-sS", "-N", "-m", "50", f"http://{WEB}/slow"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(3)
        assert proc.poll() is None, "慢速连接应该还在进行"
        sim("switch-line", "c3")
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pytest.fail("切换线路后旧连接没有被中断")
    finally:
        if proc.poll() is None:
            proc.kill()
    lines = proc.stdout.read().split()
    assert len(lines) < 60, "旧连接不应该完整传完"


def test_engine_switching_to_unwhitelisted_line_is_blocked():
    """引擎自己切到一条入口不在白名单里的线路（比如被攻破，或 privd 出 bug）：连不通，也不会发出任何包。
    恢复审计后，privd 发现选择器被改动，把它改回来。"""
    ctl("audit", "pause")
    clash_select("seg1", "c3.h2")  # 只改引擎，不改白名单
    with uplink_capture(allowed=SS) as cap:
        assert client_http(timeout=3) is None
    assert_no_leak(cap)
    assert not any(port == 443 for port, _ in _payloads(cap, "tcp")), "发往 443 的包不应该出现在上联口"
    ctl("audit", "resume")
    assert wait_until(lambda: selector_now("seg1") == "c2.h2", timeout=10), "privd 应该把选择器改回来"
    assert client_http() == EXIT_MULTI


def test_lockdown_cuts_segment_immediately():
    """紧急断网（§12.2）：网段放进 lockdown 后立刻断网，移出后恢复。"""
    ctl("lockdown", "on")
    try:
        with uplink_capture(allowed=SS) as cap:
            assert client_http(timeout=2) is None
            assert ns("client", "ping", "-c", "1", "-W", "1", "10.88.1.1").returncode != 0
        assert_no_leak(cap)
        # 审计每秒重新下发集合，不能把紧急断网弄丢
        time.sleep(2.5)
        assert client_http(timeout=2) is None
    finally:
        ctl("lockdown", "off")
    assert client_http() == EXIT_MULTI
