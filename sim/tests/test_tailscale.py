"""Tailscale / Headscale 节点（DESIGN.md §9、D83、D86，T1）。

模拟环境的外部世界里有一个自建的 Headscale（hs.ts.test = 203.0.113.10，带内置的 DERP、STUN）和一个出口节点
（sim-exit，203.0.113.14，sing-box 的 tailscale 端点，宣布自己是出口节点），见 sim/sim.sh 的 start_tailscale_world。
经出口节点出去的流量，网站看到的是 203.0.113.14。

- 内层（默认的用法）：REALITY → Tailscale。上联口上只有 REALITY 的入口；协调服务器、DERP 的连接和它们的 DNS
  全都从前一跳（VPS-A）出去：在 VPS-A 的出口抓包，它替路由器连的只有协调服务器（也是 DERP）、解析器，
  和 REALITY 借用的握手目标；8.8.8.8 的查询记录里没有 Tailscale 自己的服务的名字。
- 第一跳（声明了固定地址）：上联口上只有声明的地址和端口；没声明的不能做第一跳。
- 一个引擎只能有一个 Tailscale 端点；有它时别的线路照常（tun 的 GSO，docs/sim-findings.md 发现 27）。
- 预授权密钥、节点的私钥不进视图、状态、回复和日志；紧急清除以后什么都不留；引擎还是没有任何 capabilities。
- uplink 表没有默认路由时，Tailscale 第一跳在上联口和 tun-out 上都没有包（1150 号规则照旧）。
"""

import base64
import contextlib
import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, PROBE_IP, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, client_udp, ctl, ns,
    privd_status, sim, uplink_capture, wait_until,
)
from test_uplink_source import GW, router_capture
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

TS_HOST = "hs.ts.test"
HS_IP = "203.0.113.10"
TS_EXIT_IP = "203.0.113.14"
TS_EXIT = "sim-exit"
A = ENTRY[0]
REALITY = {(A, "tcp", 443)}
SS = {(A, "tcp", 8388), (A, "udp", 8388)}  # c2 的入口：切到 Tailscale 线路之前在用
HS_DIR = RUN_DIR / "headscale"
ENGINE_DIR = RUN_DIR / "privd" / "engine"
DECLARED = [{"host": TS_HOST, "address": HS_IP, "tcp_port": 443, "stun_port": 3478}]
FIRST_HOP = {(HS_IP, "tcp", 443), (HS_IP, "udp", 3478)}
# 查询记录里不该出现的名字：Tailscale 自己的服务（协调、日志、DERP 表、更新检查）
TS_INFRA = re.compile(r"tailscale\.(com|io|net)|\.ts\.net\b|log\.tailscale|derp\d*\.", re.I)


def router_key() -> str:
    return (HS_DIR / "router-key").read_text().strip()


def ts_add(servers=None, **extra) -> dict:
    """加一个 Tailscale 节点（经 privd ctl，和管理界面的表单是同一个请求），返回预览"""
    node = {"control_url": f"https://{TS_HOST}", "auth_key": router_key(), "exit_node": TS_EXIT,
            "hostname": "sim-router", **extra}
    if servers:
        node["servers"] = servers
    r = ctl("tailscale-add", "--apply", input=json.dumps(node))
    assert r["ok"] and r["import"]["applied"], r
    return r["import"]


def chain_put(name: str, *hops: str, check: bool = True) -> dict:
    r = ctl("chain-put", name, *hops, check=False)
    if check:
        assert r["ok"], r
    return r


def switch(line: str) -> None:
    sim("switch-line", line)
    st = privd_status()
    assert st["line"] == line and st["state"] == "protected", st


def inner_line() -> str:
    """REALITY → Tailscale（出口节点）的线路，切过去"""
    g = ts_add()["group"]
    line = chain_put("REALITY → Tailscale", "g-entry-reality", g)["id"]
    switch(line)
    return line


def wait_exit(ip: str, timeout: float = 40) -> None:
    assert wait_until(lambda: client_http() == ip, timeout=timeout), (privd_status(), client_http())


@contextlib.contextmanager
def ns_capture(nsname: str, iface: str = "eth0"):
    """在某个命名空间的网卡上抓全部的包（pcap），退出后返回 scapy 读出来的包"""
    fd, path = tempfile.mkstemp(suffix=".pcap", dir=str(RUN_DIR))
    os.close(fd)
    os.chmod(path, 0o666)
    proc = subprocess.Popen(["ip", "netns", "exec", nsname, "tcpdump", "-i", iface, "--immediate-mode", "-U", "-n",
                             "-w", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    assert proc.stderr is not None
    seen = []
    while "listening" not in (line := proc.stderr.readline()):
        seen.append(line)
        assert line and len(seen) < 20, "tcpdump 没有开始监听：" + "".join(seen)
    got: list = []
    try:
        yield got
    finally:
        time.sleep(1.0)
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)
        from scapy.all import rdpcap

        got.extend(rdpcap(path) if Path(path).stat().st_size > 24 else [])


def initiated_by(packets, src: str, service_ports: set[int]) -> set[tuple[str, str, int]]:
    """src 主动发起的连接和 UDP 流：TCP 的 SYN（不带 ACK），和源端口不是它自己服务端口的 UDP"""
    from scapy.all import IP, TCP, UDP

    out = set()
    for p in packets:
        if not p.haslayer(IP) or p[IP].src != src:
            continue
        if p.haslayer(TCP) and p[TCP].flags & 0x12 == 0x02:
            out.add((p[IP].dst, "tcp", p[TCP].dport))
        elif p.haslayer(UDP) and p[UDP].sport not in service_ports:
            out.add((p[IP].dst, "udp", p[UDP].dport))
    return out


def dns_queries_since(mark: int) -> list[tuple[str, str]]:
    """8.8.8.8（模拟的解析器）从 mark 行以后收到的查询：（名字，从哪里来）"""
    lines = (RUN_DIR / "dns-8888.log").read_text(errors="replace").splitlines()[mark:]
    return re.findall(r"query\[\w+\] (\S+) from (\S+)", "\n".join(lines))


def dns_mark() -> int:
    return len((RUN_DIR / "dns-8888.log").read_text(errors="replace").splitlines())


def engine_pid() -> int:
    return int(privd_status()["engine_pid"])


def node_private_keys() -> list[str]:
    """引擎的 Tailscale 状态里的私钥（机器密钥、节点密钥）的十六进制：它们同样不该出现在视图和日志里"""
    out = []
    for f in ENGINE_DIR.glob("tailscale-*/tailscaled.state"):
        for v in json.loads(f.read_text()).values():
            out += re.findall(r"privkey:([0-9a-f]{64})", base64.b64decode(v).decode(errors="replace"))
    return [k for k in out if k.strip("0")]  # 全零的是"没有旧的节点密钥"


def test_inner_hop_everything_leaves_through_the_previous_hop():
    """REALITY → Tailscale：客户端从出口节点出去（TCP 和 UDP）；上联口上只有 REALITY 的入口；VPS-A 替路由器连的只有
    协调服务器（同时是 DERP）、解析器和 REALITY 借用的握手目标；查询记录里只有协调服务器的名字，没有 Tailscale 的服务"""
    mark = dns_mark()
    # 抓包从加节点之前开始：Tailscale 端点在引擎重启时就开始经 REALITY 注册，那时 c2 还在用（它的入口也在白名单里）。
    # 协调服务器、DERP 的地址一直不在允许的范围里
    with ns_capture("ms-vpsa") as vpsa, uplink_capture(allowed=REALITY | SS) as cap:
        inner_line()
        wait_exit(TS_EXIT_IP)
        assert client_udp() == TS_EXIT_IP
        # 按域名访问（FakeIP）：引擎经这条线路解析，查询从出口节点出去（§8.4）
        assert client_http("www.site.test") == TS_EXIT_IP
    assert_no_leak(cap)
    # VPS-A 的服务端口：REALITY、Shadowsocks、Hysteria2（8443 和经 nftables 转到它的跳跃端口 20000–20100）、WireGuard。
    # 前面的测试切走的 Hysteria2 线路（test_lines.py 的 c4），服务端还会从跳跃端口向路由器重发一段时间，那是旧会话的
    # 回包；从跳跃端口发出的 UDP 只能是 8443 服务的回包（发现 43）
    made = initiated_by(vpsa, A, {443, 8388, 8443, 51820} | set(range(20000, 20101)))
    assert (HS_IP, "tcp", 443) in made, made
    # REALITY 借用的握手目标；切换之前在用的 c2（VPS-A → VPS-B）。Tailscale 端点在加进来、引擎重启时就开始经
    # REALITY 注册，那时 c2 还在用
    # 协调服务器的 80 端口：Tailscale 连协调服务器时同时试 80 和 443（controlhttp），同一台主机。做第一跳时 80 不在白名单里，
    # 被 guard 丢掉，用 443
    allowed = {(HS_IP, "tcp", 443), (HS_IP, "tcp", 80), ("8.8.8.8", "udp", 53), (WEB, "tcp", 443),
               (EXIT_MULTI, "tcp", 8388), (EXIT_MULTI, "udp", 8388), (PROBE_IP, "tcp", 443)}
    assert made <= allowed, f"VPS-A 替路由器连了别的地方：{made - allowed}"
    names = dns_queries_since(mark)
    assert (TS_HOST, A) in names, names
    assert ("www.site.test", TS_EXIT_IP) in names and ("www.site.test", A) not in names, names
    bad = [n for n in names if TS_INFRA.search(n[0])]
    assert not bad, f"查询了 Tailscale 自己的服务：{bad}"
    # 出口节点、DERP 都只经协调服务器所在的那台：VPS-A 没有直接连出口节点（没有点对点）
    assert not any(d == TS_EXIT_IP for d, _, _ in made)


def test_first_hop_with_declared_addresses_only_reaches_them():
    """声明了固定地址的 Tailscale 节点做第一跳：白名单正好是声明的地址和端口，上联口上只有它们；
    引擎自己不发 DNS 查询（名字只按声明的地址解析）；引擎的环境里关掉了点对点（D86）"""
    p = ts_add(servers=DECLARED)
    assert p["chain"], p
    mark = dns_mark()
    switch(p["chain"])
    time.sleep(1)  # 切换之前那条线路（c2）的包到此为止
    with uplink_capture(allowed=FIRST_HOP) as cap:
        # 引擎重启一次：注册、连 DERP 的全过程都在抓包里
        subprocess.run(["kill", "-9", str(engine_pid())], check=True)
        wait_exit(TS_EXIT_IP, timeout=60)
        assert client_udp() == TS_EXIT_IP
    assert_no_leak(cap)
    from scapy.all import IP, TCP

    assert any(pk.haslayer(TCP) and pk[IP].dst == HS_IP for pk in cap.from_router() if pk.haslayer(IP))
    sets = ns("router", "nft", "list", "set", "inet", "guard", "sb_entry").stdout
    assert f"{HS_IP} . tcp . 443" in sets and f"{HS_IP} . udp . 3478" in sets and A not in sets, sets
    assert not [n for n in dns_queries_since(mark) if n[0] == TS_HOST], "第一跳上不该有对协调服务器名字的查询"
    env = Path(f"/proc/{engine_pid()}/environ").read_bytes().split(b"\0")
    for want in (b"TS_DEBUG_ALWAYS_USE_DERP=true", b"TS_DEBUG_NEVER_DIRECT_UDP=true", b"TS_NO_LOGS_NO_SUPPORT=true",
                 b"SING_TUN_DEFAULT_ROUTE_TABLE=100"):
        assert want in env, env


def router_tailnet_ip() -> str:
    """路由器在 tailnet 里的 IPv4（Headscale 那边看；之前注册过的临时节点已经下线）"""
    out = ns("hs", str(SIM_DIR / "bin" / "headscale"), "-c", str(HS_DIR / "config.yaml"), "nodes", "list", "-o", "json",
             check=True).stdout
    ips = [n["ip_addresses"][0] for n in json.loads(out) if n.get("given_name") != TS_EXIT and n.get("online")]
    assert ips, out
    return ips[-1]


def peer_get(url: str, *extra: str) -> tuple[int, str]:
    """以同一个 Headscale 用户下的另一个节点（出口节点）的身份，经 tailnet 发一个 HTTP 请求（出口节点上只在
    ms-tsx 本机监听的 SOCKS 入口，sim.sh 的 start_tailscale_world）。返回（curl 的退出码，响应内容）"""
    r = ns("tsx", "curl", "-sS", "-m", "5", "-x", "socks5h://127.0.0.1:1080", "--noproxy", "", *extra, url, timeout=20)
    return r.returncode, r.stdout


def peerapi_port(ip: str) -> int:
    """Tailscale 的 peerapi 在 netstack 模式下用的端口（ipnlocal/peerapi.go：按地址末三个字节算，失败才换）"""
    import ipaddress
    import zlib

    return 32768 | (zlib.crc32(ipaddress.ip_address(ip).packed[-3:]) & 0xFFFF)


def run_dir_bytes() -> int:
    return sum(p.stat().st_size for p in (RUN_DIR / "privd").rglob("*") if p.is_file())


def test_tailnet_peers_reach_no_service_on_the_router():
    """路由器上没有任何对 tailnet 开放的服务（D86）：引擎里没有 peerapi 的服务端（编译时去掉了），同一个用户的别的
    节点推不了 Taildrop 的文件、读不到调试信息、用不了 DNS 代理；敲 peerapi 的端口和常见端口，TCP 连上了（证明
    经 tailnet 到得了路由器），马上被关掉，一个字节的回复都没有（curl 52：empty reply）；内存盘上的运行目录没有变大，
    Taildrop 的目录是空的；设备上也没有 peerapi 开的监听所有地址的套接字。路由器经出口节点照常上网"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    ip = router_tailnet_ip()
    port = peerapi_port(ip)
    size = run_dir_bytes()
    blob = RUN_DIR / "probe-1m.bin"
    blob.write_bytes(b"x" * (1 << 20))
    probes = [(f"http://{ip}:{port}/v0/put/probe.txt", ["-X", "PUT", "--data-binary", f"@{blob}"])]
    probes += [(f"http://{ip}:{port}{p}", []) for p in
               ("/v0/env", "/v0/goroutines", "/v0/metrics", "/v0/dnsfwd", "/v0/interfaces",
                "/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB")]
    probes += [(f"http://{ip}:{p}/", []) for p in (22, 53, 80, 443, 5252, 8080, 41641)]
    for url, extra in probes:
        rc, body = peer_get(url, *extra)
        assert body == "" and rc in (52, 56), (url, rc, body)
    blob.unlink()
    assert run_dir_bytes() <= size + 256 * 1024, (size, run_dir_bytes())
    assert not list(ENGINE_DIR.glob("tailscale-*/taildrop/*"))
    # 引擎在设备上只听本机和 tun-out 的地址（DNS 的 1053 除外，guard 的 input 链只让网段进来）
    listening = ns("router", "ss", "-ltnH").stdout
    assert f":{port} " not in listening, listening
    assert client_http() == TS_EXIT_IP


def hostinfo(ipv4: str | None = None, name: str | None = None) -> dict | None:
    """Headscale 存下的一个节点的 Hostinfo（节点报给协调服务器的，协调服务器再发给 tailnet 里的别的节点）：
    只读打开 Headscale 的数据库，按 tailnet 地址或节点名找"""
    import sqlite3

    db = sqlite3.connect(f"file:{HS_DIR / 'db.sqlite'}?mode=ro", uri=True)
    try:
        rows = db.execute("select ipv4, given_name, host_info from nodes where deleted_at is null").fetchall()
    finally:
        db.close()
    for ip, given, info in rows:
        if (ipv4 and ip == ipv4 or name and given == name) and info:
            return json.loads(info)
    return None


def test_hostinfo_does_not_name_the_program():
    """D95：引擎报给协调服务器的 Hostinfo（tailnet 里别的节点也看得到）不带程序的名字和版本：IPNVersion 只是
    Tailscale 的版本号（sing-box-name.patch；原来是 "1.102.1-0-(sing-box 1.14.4-mask)"），整个 Hostinfo 里没有
    sing-box、mask 的字样。主机名是表单里给的（没给时 privd 用 "router"；上游在没给时用 "sing-box"）。
    模拟世界的出口节点用的是同一个引擎，也一样"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    ip = router_tailnet_ip()
    router = wait_until(lambda: hostinfo(ipv4=ip), timeout=30)
    assert router, ip
    exit_node = hostinfo(name=TS_EXIT)
    assert exit_node
    for hi in (router, exit_node):
        assert re.fullmatch(r"\d+\.\d+\.\d+", hi.get("IPNVersion", "")), hi.get("IPNVersion")
        text = json.dumps(hi)
        assert not re.search(r"sing-?box|mask", text, re.I), text
    assert router["Hostname"] == "sim-router", router.get("Hostname")
    # 有 Tailscale 端点时引擎的日志里也没有（Tailscale 分支里还有 "disabled by sing-box" 一类的日志，设备上的级别不记）
    log = (RUN_DIR / "privd" / "engine.log").read_text(errors="replace")
    assert not re.search(r"sing-?box", log, re.I), log[-2000:]


def test_engine_stays_unprivileged_with_tailscale():
    """有 Tailscale 端点时引擎照旧：引擎用户、没有任何 capabilities、no_new_privs；不建自己的 TUN 网卡"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    status = Path(f"/proc/{engine_pid()}/status").read_text()
    fields = dict(ln.split(":", 1) for ln in status.splitlines() if ":" in ln)
    assert fields["Uid"].split()[0] == "1001", fields["Uid"]
    for cap in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        assert int(fields[cap], 16) == 0, (cap, fields[cap])
    assert fields["NoNewPrivs"].strip() == "1"
    links = ns("router", "ip", "-o", "link").stdout
    assert "tailscale" not in links, links


def test_first_hop_without_declared_addresses_is_refused():
    """没声明固定地址的 Tailscale 节点不能做第一跳：建线路被拒绝，带着 ts_first_hop_undeclared；配置不变"""
    g = ts_add()["group"]
    before = ctl("model")["model"]
    r = chain_put("Tailscale 单跳", g, check=False)
    assert r["ok"] is False and r["error"] == "invalid_model", r
    assert any(i["code"] == "ts_first_hop_undeclared" for i in r["issues"]), r
    assert ctl("model")["model"] == before


def test_one_tailscale_endpoint_per_engine():
    """同一个引擎里只能有一个 Tailscale 端点（sing-box 里两个都不通）：第二条用到它的线路被拒绝"""
    g = ts_add()["group"]
    chain_put("REALITY → Tailscale", "g-entry-reality", g)
    r = chain_put("SS → Tailscale", "g-entry", g, check=False)
    assert r["ok"] is False and any(i["code"] == "ts_one_endpoint" for i in r["issues"]), r


def test_other_lines_keep_working_with_a_tailscale_endpoint():
    """配置里有 Tailscale 端点时 sing-box 给 tun 打开 GSO；别的线路照常（发现 27：以前所有客户端流量都停了）"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    switch("c2")
    time.sleep(1)
    with uplink_capture() as cap:
        assert client_http() == EXIT_MULTI
        assert client_udp() == EXIT_MULTI
    assert_no_leak(cap)


def test_keys_never_reach_the_view_status_replies_or_logs():
    """预授权密钥、节点的私钥：不在视图、状态、加节点的回复里，不在 privd、privweb、引擎的日志里。
    对照：密钥在 root 读到的配置里，节点私钥在内存盘里引擎自己的状态里（引擎用户 0700）"""
    key = router_key()
    s = login()
    node = {"control_url": f"https://{TS_HOST}", "auth_key": key, "exit_node": TS_EXIT}
    r = web({"cmd": "tailscale_add", "node": node, "apply": True}, session=s)
    assert r["ok"], r
    replies = json.dumps(r)
    line = chain_put("REALITY → Tailscale", "g-entry-reality", r["import"]["group"])["id"]
    switch(line)
    wait_exit(TS_EXIT_IP)
    privkeys = node_private_keys()
    assert privkeys, "对照：引擎的 Tailscale 状态里有私钥"
    assert key in json.dumps(ctl("model")["model"]), "对照：密钥在整份配置里"
    for d in ENGINE_DIR.glob("tailscale-*"):
        st = d.stat()
        assert st.st_uid == 1001 and st.st_mode & 0o077 == 0, (d, oct(st.st_mode))
    cfg = RUN_DIR / "privd" / "engine.json"
    assert cfg.stat().st_mode & 0o777 == 0o640 and cfg.stat().st_uid == 0
    texts = {
        "view": json.dumps(web({"cmd": "view"}, session=s)),
        "status": json.dumps(web({"cmd": "status"}, session=s)) + json.dumps(ctl("status")),
        "replies": replies,
    }
    for f in ("privd.log", "privweb.log", "privd/engine.log", "router-singbox.log"):
        if (RUN_DIR / f).exists():
            texts[f] = (RUN_DIR / f).read_text(errors="replace")
    for where, text in texts.items():
        assert key not in text and key[-24:] not in text, f"{where} 里出现了预授权密钥"
        leaked = [k for k in privkeys if k in text]
        assert not leaked, f"{where} 里出现了节点的私钥"


def test_wipe_leaves_no_tailscale_state():
    """紧急清除以后：内存盘里没有 Tailscale 的状态目录，run 目录、state 目录里哪里都没有密钥和节点私钥"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    key, privkeys = router_key(), node_private_keys()
    assert privkeys and list(ENGINE_DIR.glob("tailscale-*"))
    st = ctl("wipe", input=f"{SIM_PASSWORD}\n")["status"]
    assert st["state"] == "unconfigured"
    assert not list(ENGINE_DIR.glob("tailscale-*")), list(ENGINE_DIR.iterdir())
    for root in (RUN_DIR / "privd", RUN_DIR / "state"):
        for f in (p for p in root.rglob("*") if p.is_file()):
            data = f.read_bytes()
            assert key.encode() not in data, f
            assert not [k for k in privkeys if k.encode() in data], f


def test_restart_registers_again_with_the_key():
    """privd 重启（相当于开机）：上一次的 Tailscale 状态删掉，用预授权密钥重新注册成一个新的临时节点，线路照常"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    old = node_private_keys()
    from test_vault import _restart_privd

    _restart_privd(unlock=True)
    assert wait_until(lambda: privd_status()["state"] == "protected", timeout=60), privd_status()
    wait_exit(TS_EXIT_IP, timeout=60)
    new = node_private_keys()
    assert new and not set(new) & set(old), "重启以后应该是新的节点密钥（状态只在内存盘里，开机重新注册）"


def test_slow_coordination_server_still_switches():
    """协调服务器回得很慢（这里让 Headscale 停住 20 秒，Tailscale 端点在引擎重启以后要等它才拿得到 tailnet 地址）：
    切换照样成功，用了二十几秒，仍在验证的 40 秒之内（健康检查一直查到通了为止，§11.3）。以前固定查 12 秒，
    这时已经回滚了"""
    g = ts_add()["group"]
    line = chain_put("REALITY → Tailscale", "g-entry-reality", g)["id"]
    hs = int((RUN_DIR / "headscale.pid").read_text().strip())
    resume = threading.Timer(20, lambda: os.kill(hs, signal.SIGCONT))
    try:
        os.kill(hs, signal.SIGSTOP)
        resume.start()
        t0 = time.monotonic()
        r = ctl("switch-line", line, check=False)
        took = time.monotonic() - t0
    finally:
        resume.cancel()
        os.kill(hs, signal.SIGCONT)
    assert r.get("ok"), r
    assert 18 < took < 40, took
    st = privd_status()
    assert st["line"] == line and st["state"] == "protected", st
    wait_exit(TS_EXIT_IP)


def test_engine_restart_does_not_mark_the_line_down():
    """引擎重启以后 Tailscale 端点要重新注册几秒：这期间线路检查不把线路记成断了（验证等它，§11.3），
    状态一直不是 line_down，之后照常从出口节点出去"""
    inner_line()
    wait_exit(TS_EXIT_IP)
    pid = engine_pid()
    subprocess.run(["kill", "-9", str(pid)], check=True)
    seen = set()
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        st = privd_status()
        seen.add((st["state"], st["reason"]))
        if st["engine_pid"] not in (None, pid) and st["state"] == "protected" and client_http(timeout=3) == TS_EXIT_IP:
            break
        time.sleep(0.5)
    else:
        pytest.fail(f"引擎重启以后线路没有恢复：{privd_status()}")
    assert not [s for s in seen if s[1] in ("line_down", "pinned_line_down")], seen


def kernel_reset(line: str) -> bool:
    """内核替已经关掉的连接回的 RST（tcpdump 的一行）：没有进程身份，不受 1150 号规则约束"""
    return "Flags [R]" in line


def test_tailscale_first_hop_without_an_uplink_route_sends_nothing():
    """uplink 表没有默认路由时（D86 的补丁让 sing-box 从这张表认默认网卡）：Tailscale 第一跳在上联口上一个包都没有，
    引擎也没有包进 tun-out（1150 号规则照旧）；路由回来以后恢复。

    tun-out 上看得到的只有内核回的 RST：协调服务器、DERP 还在往上联口回包，连接在引擎那一头已经关了，内核替它回 RST；
    这个 RST 没有进程身份，按 1200 号规则进 tunnel 表、交给引擎自己的 TUN 入站，引擎按路由规则拒绝，出不了设备
    （任何 TCP 的第一跳都一样，和 Tailscale、补丁无关；docs/sim-findings.md 发现 27）"""
    p = ts_add(servers=DECLARED)
    switch(p["chain"])
    wait_exit(TS_EXIT_IP)
    try:
        ns("router", "ip", "route", "del", "default", "table", "100", check=True)
        time.sleep(1)
        with uplink_capture(allowed=set()) as cap:
            with router_capture(443) as got443, router_capture(3478) as got3478:
                time.sleep(12)  # DERP、协调服务器断开、重连几轮
                assert client_http(timeout=3) is None
            hs = [ln for ln in got443 + got3478 if HS_IP in ln and not kernel_reset(ln)]
            assert not hs, "没有路由时 Tailscale 的包出现在路由器的网卡上：\n" + "\n".join(hs[:10])
    finally:
        ns("router", "ip", "route", "replace", "default", "via", GW, "dev", "eth0", "table", "100")
    assert_no_leak(cap)
    wait_exit(TS_EXIT_IP, timeout=60)
