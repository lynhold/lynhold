"""握手的时延差：网站和 ISP 能不能从 TCP、TLS 往返时间的差别看出中间有代理（docs/sim-findings.md 发现 98、DESIGN.md D149）。
重复测量用的工具，平时跳过；设了 RTT_GAP=<每条线路连几次> 才运行，例如

    RTT_GAP=20 RTT_GAP_OUT=/tmp/rtt python3 -m pytest sim/tests/test_rtt_gap.py -s -p no:cacheprovider

要内核带 sch_netem（给各段路加延迟）和 wireguard（内核转发的服务端），还要 wg 命令；缺了就跳过。

每条线路连两遍：按 IP（ip）和按域名（name，浏览器都这样连）。最后一跳是 WireGuard 时两种走的路不一样：按 IP 的由引擎按"流"
转发，按域名的由引擎先解析、再经端点拨号（发现 89）。按域名的只跑 none、base 两个场景。

做法：每台机器到骨干网的那一段各加一个延迟（只加在 ms-core 的出口方向，两台机器之间的往返时间就是两段之和，两个抓包点
量到的都是完整的往返）。手机逐条线路连一台只给这个测量用的 TLS 1.3 网站（路由器自己不连它），在网站和 ISP 路由器的外网口抓包。
- 网站一侧，每条连接：TCP = 发出 SYN-ACK 到收到 ACK；TLS = 发出服务器的握手消息到收到客户端的下一段数据；ping = ping 出口 IP
- ISP 一侧，第一跳是 TCP 的线路：一段上行的数据，服务器的 TCP 确认先回来，回应的数据后回来，差多少（取这次连接里最大的一次）；
  REALITY 另外看握手：TLS 的第一次往返比 TCP 的握手慢多少（服务器要先去连被借用的网站）
- ISP 一侧，第一跳是 Hysteria2（QUIC）：没有明文的确认，按大小认：一批上行的大包以后，第一个 50 字节以内的小包和第一个
  200 字节以上的包各用多久
对照（direct）：从 ISP 路由器直接连这台网站，中间没有代理。

RTT_GAP_SCENES 只跑其中几个场景（none 总要跑：别的场景都减掉它）。RTT_GAP_OUT 里留下抓包和 runs.jsonl；重新算一遍：python3 sim/tests/test_rtt_gap.py <目录>
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

import pytest

N = int(os.environ.get("RTT_GAP", "0") or 0)
OUT = Path(os.environ.get("RTT_GAP_OUT", "/tmp/rtt-gap"))
SITE, NAME = "93.184.216.50", "far.test"  # 路由器自己不连它（sim.sh），443 端口空着
A, B = "198.51.100.10", "192.0.2.20"

# 每一段的延迟（毫秒）：家、VPS-A、VPS-B、网站。两台机器之间的往返时间是两段之和
SCENES = {
    "none": (0, 0, 0, 0),  # 不加延迟：测量本身（加解密、调度）占多少
    "base": (20, 60, 40, 20),
    "far-site": (20, 60, 40, 80),  # 只把网站放远
    "near-a": (20, 10, 40, 20),  # 只把第一跳放近
    "far-b": (20, 60, 100, 20),  # 只把第二跳放远
}
LEGS = ("c-isp", "c-vpsa", "c-vpsb", "c-web")
# 线路：经过哪几台，出口的服务器是不是代为应答 TCP 握手
LINES = {
    "direct": ("", False),
    "c1": ("A", True),  # Shadowsocks 单跳
    "c3": ("AB", True),  # REALITY → Shadowsocks
    "c4": ("AB", True),  # Hysteria2 → Shadowsocks
    "c5": ("A", True),  # WireGuard 单跳，服务端是 sing-box（用户态的网络栈）
    "c7": ("AB", True),  # REALITY → WireGuard，服务端是 sing-box
    "k1": ("A", False),  # WireGuard 单跳，服务端是内核
    "k2": ("AB", False),  # REALITY → WireGuard，服务端是内核
}


def path_rtt(scene: str, hops: str) -> float:
    """从家经过这几台、到最后一台的往返时间（毫秒）"""
    home, a, b, _ = SCENES[scene]
    legs = [home] + [{"A": a, "B": b}[h] for h in hops]
    return sum(x + y for x, y in zip(legs, legs[1:]))


# ---------------- 分析 ----------------

HOME = "203.0.113.2"  # ISP 路由器的外网地址


def packets(pcap: Path) -> list[tuple]:
    """(时间, 协议, 源, 源端口, 目的, 目的端口, 标志, 载荷长度, seq, ack)"""
    from scapy.all import IP, TCP, UDP, rdpcap
    out = []
    for p in rdpcap(str(pcap)):
        if IP not in p:
            continue
        i = p[IP]
        if TCP in p:
            t = p[TCP]
            out.append((float(p.time), "tcp", i.src, t.sport, i.dst, t.dport, str(t.flags),
                        i.len - i.ihl * 4 - t.dataofs * 4, t.seq, t.ack))
        elif UDP in p:
            out.append((float(p.time), "udp", i.src, p[UDP].sport, i.dst, p[UDP].dport, "", p[UDP].len - 8, 0, 0))
    return out


def site_flows(pk: list[tuple]) -> dict:
    """网站一侧的 TCP 连接：{(客户端, 端口): [(时间, 上行吗, 标志, 载荷长度)]}"""
    out: dict = {}
    for t, _, src, sport, dst, dport, flags, n, _, _ in pk:
        up = dst == SITE
        out.setdefault((src, sport) if up else (dst, dport), []).append((t, up, flags, n))
    return out


def site_sample(pk: list) -> tuple[float, float, float] | None:
    """网站看到的一条连接：（开始的时间，TCP 往返，TLS 往返），毫秒"""
    synack = [t for t, up, f, _ in pk if not up and "S" in f]
    ack = [t for t, up, f, _ in pk if up and "S" not in f]
    first = next((t for t, up, _, n in pk if not up and n > 0), None)  # 服务器的握手消息
    if len(synack) != 1 or not ack or first is None:  # 重传过的不要
        return None
    reply = next((t for t, up, _, n in pk if up and n > 0 and t > first), None)
    if reply is None:
        return None
    sent = max(t for t, up, _, n in pk if not up and n > 0 and t < reply)
    return synack[0], (ack[0] - synack[0]) * 1e3, (reply - sent) * 1e3


def outer_flows(pk: list[tuple], server: str) -> dict:
    """ISP 一侧到第一跳的 TCP 连接，按路由器的端口：[(时间, 上行吗, 标志, 载荷长度, seq, ack)]"""
    out: dict = {}
    for t, proto, src, sport, dst, dport, flags, n, seq, ack in pk:
        if proto == "tcp" and server in (src, dst):
            up = src == HOME
            out.setdefault(sport if up else dport, []).append((t, up, flags, n, seq, ack))
    return out


def answers(flow: list) -> list[tuple[float, float]]:
    """每一段上行的数据：（发出的时间，回应的数据比 TCP 确认晚多少毫秒）。确认和数据在同一个包里就是 0"""
    out, last = [], None  # last = [发出的时间, 数据的末尾, 收到确认的时间]
    for t, up, _, n, seq, ack in flow:
        if up and n > 0:
            last = [t, (seq + n) % 2**32, None]
        elif not up and last:
            if last[2] is None and (ack - last[1]) % 2**32 < 2**31:
                last[2] = t
            if n > 0:
                if last[2] is not None:
                    out.append((last[0], (t - last[2]) * 1e3))
                last = None
    return out


def handshake_extra(flow: list) -> float | None:
    """新的外层连接：第一次数据往返比 TCP 握手慢多少毫秒"""
    syn = [t for t, up, f, *_ in flow if up and "S" in f]
    synack = [t for t, up, f, *_ in flow if not up and "S" in f]
    hello = next((t for t, up, _, n, *_ in flow if up and n > 0), None)
    reply = next((t for t, up, _, n, *_ in flow if not up and n > 0), None)
    if len(syn) != 1 or not synack or hello is None or reply is None:
        return None
    return ((reply - hello) - (synack[0] - syn[0])) * 1e3


def quic_answers(pk: list[tuple], t0: float, t1: float) -> tuple[float, float] | None:
    """Hysteria2：窗口里第一批上行的大包（1000 字节以上）之后，第一个小包、第一个大包各用多久（毫秒）"""
    udp = [(t, src == HOME, n) for t, proto, src, _, dst, _, _, n, _, _ in pk if proto == "udp" and A in (src, dst) and t0 <= t <= t1]
    sent = next((t for t, up, n in udp if up and n >= 1000), None)
    if sent is None:
        return None
    small = next((t for t, up, n in udp if not up and n <= 50 and t > sent + 0.001), None)
    big = next((t for t, up, n in udp if not up and n >= 200 and t > sent + 0.001), None)
    return ((small - sent) * 1e3, (big - sent) * 1e3) if small and big else None


def spread(v: list[float]) -> str:
    if not v:
        return "-"
    q = statistics.quantiles(v, n=10, method="inclusive") if len(v) > 1 else [v[0]] * 9
    return f"{statistics.median(v):.0f} [{q[0]:.0f}–{q[8]:.0f}]"


def analyse(out: Path) -> list[dict]:
    rows = []
    for run in map(json.loads, (out / "runs.jsonl").read_text().splitlines()):
        scene, line, windows = run["scene"], run["line"], run["windows"]
        stem = f"{scene}-{line}-{run['by']}"
        hops = LINES[line][0]
        site = [s for f in site_flows(packets(out / f"{stem}-web.pcap")).values() if (s := site_sample(f))]
        site = [s for s in site if s[0] >= windows[0][0]]  # 第一次用来建好隧道，不算
        pk = packets(out / f"{stem}-isp.pcap")
        outer = outer_flows(pk, A if hops else SITE)
        every = [x for f in outer.values() for x in answers(f)]
        late = [max(v) for t0, t1 in windows if (v := [ms for t, ms in every if t0 <= t <= t1])]
        extra = [x for f in outer.values() if (x := handshake_extra(f)) is not None]
        rows.append({
            "scene": scene, "line": line, "by": run["by"], "exit": run["exit"], "ping": statistics.median(run["ping"]),
            "tcp": [s[1] for s in site], "tls": [s[2] for s in site], "gap": [s[2] - s[1] for s in site],
            "path": path_rtt(scene, hops) if hops else 0,
            "late": late, "extra": extra if line in ("direct", "c3") else [],
            "quic": [q for t0, t1 in windows if (q := quic_answers(pk, t0, t1))] if line == "c4" else [],
        })
    return rows


def report(rows: list[dict]) -> str:
    out = ["网站一侧（毫秒，中位数 [10%–90%]）", "场景 线路 怎么连 次数 | ping 出口 | TCP | TLS | TLS−TCP | TCP−ping | 家到出口的往返"]
    for r in rows:
        out.append(f"{r['scene']:9} {r['line']:7} {r['by']:4} {len(r['gap']):3} | {r['ping']:.0f} | {spread(r['tcp'])} | {spread(r['tls'])} | "
                   f"{spread(r['gap'])} | {statistics.median(r['tcp']) - r['ping']:.0f} | {r['path']:.0f}")
    out += ["", "ISP 一侧，第一跳是 TCP（毫秒）", "场景 线路 怎么连 次数 | 回应的数据比确认晚（每次连接里最大的） | TLS 第一次往返比 TCP 握手慢（条数）"]
    for r in rows:
        if r["late"]:
            out.append(f"{r['scene']:9} {r['line']:7} {r['by']:4} {len(r['late']):3} | {spread(r['late'])} | {spread(r['extra'])}（{len(r['extra'])}）")
    out += ["", "ISP 一侧，第一跳是 Hysteria2（毫秒）", "场景 怎么连 次数 | 第一个小包 | 第一个大包"]
    for r in rows:
        if r["quic"]:
            out.append(f"{r['scene']:9} {r['by']:4} {len(r['quic']):3} | {spread([q[0] for q in r['quic']])} | {spread([q[1] for q in r['quic']])}")
    return "\n".join(out)


if __name__ == "__main__":
    print(report(analyse(Path(sys.argv[1]))))
    sys.exit()

# ---------------- 测量 ----------------

from conftest import RUN_DIR, SIM_DIR, ctl, ns, privd_status, sim, wait_state, wait_until  # noqa: E402
from test_lines import WG_EXIT_NODE, WG_NODE  # noqa: E402

pytestmark = [pytest.mark.skipif(N == 0, reason="重复测量：设 RTT_GAP=<次数> 才运行"), pytest.mark.usefixtures("healthy")]


def keypair() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
    return base64.b64encode(priv).decode(), base64.b64encode(k.public_key().public_bytes_raw()).decode()


def kernel_peer(vps: str, ip: str, net: str) -> dict:
    """在一台 VPS 上建内核 WireGuard 的服务端（转发、出口地址转换），返回路由器这一侧的节点"""
    (srv, srv_pub), (cli, cli_pub) = keypair(), keypair()
    key = RUN_DIR / f"{vps}-wgk.key"
    key.write_text(srv)
    run = lambda *a: ns(vps, *a, check=True)  # noqa: E731
    run("ip", "link", "add", "wgk", "type", "wireguard")
    run("wg", "set", "wgk", "listen-port", "51821", "private-key", str(key), "peer", cli_pub, "allowed-ips", f"{net}.2/32")
    key.unlink()
    run("ip", "addr", "add", f"{net}.1/24", "dev", "wgk")
    run("ip", "link", "set", "wgk", "up")
    run("sysctl", "-qw", "net.ipv4.ip_forward=1")
    run("nft", f"add table ip wgk; add chain ip wgk post {{ type nat hook postrouting priority srcnat; }}; "
               f"add rule ip wgk post ip saddr {net}.0/24 oifname eth0 masquerade")
    return {"id": f"{vps}-wgk", "name": f"{vps}（内核 WireGuard）", "addresses": [ip], "port": 51821, "protocol": "wireguard",
            "private_key": cli, "peer_public_key": srv_pub, "local_address": [f"{net}.2/32"]}


def set_delays(scene: str) -> None:
    for dev, ms in zip(LEGS, SCENES[scene]):
        ns("core", "tc", "qdisc", "replace", "dev", dev, "root", "netem", "delay", f"{ms}ms", check=True)


def sniff(where: str, dev: str, path: Path, *expr: str) -> subprocess.Popen:
    p = subprocess.Popen(["ip", "netns", "exec", f"ms-{where}", "tcpdump", "-n", "-s", "128", "--immediate-mode", "-U", "-i", dev,
                          "-w", str(path), *expr], stderr=subprocess.PIPE, text=True)
    assert any("listening on" in ln for ln in p.stderr), path
    return p


# 手机这一侧：一个进程连着连很多次（每次新的 TCP、新的 TLS 会话），不把启动程序的时间算进去。第一次用来建好隧道，不算
CLIENT = """
import socket, ssl, sys, time
host, n = sys.argv[1], int(sys.argv[2])
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
for i in range(n + 1):
    addr = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4]
    t0 = time.time()
    with socket.create_connection(addr, 15) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(s) as c:
            c.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n")
            while c.recv(65536):
                pass
    if i:
        print(t0, time.time(), flush=True)
    time.sleep(0.4)
"""


def measure(scene: str, line: str, by: str) -> dict:
    where = "isp" if line == "direct" else "client"
    if line != "direct":
        sim("switch-line", line)
        assert privd_status()["line"] == line, privd_status()
    caps = [sniff("web", "eth0", OUT / f"{scene}-{line}-{by}-web.pcap", "tcp port 443 and host", SITE),
            sniff("isp", "wan0", OUT / f"{scene}-{line}-{by}-isp.pcap", "tcp or udp")]
    try:
        r = ns(where, "python3", "-c", CLIENT, SITE if by == "ip" else NAME, str(N), timeout=N * 20 + 60)
        assert r.returncode == 0, r.stderr
        time.sleep(0.5)
    finally:
        for c in caps:
            c.terminate()
            c.wait()
    peers = {k[0] for k in site_flows(packets(OUT / f"{scene}-{line}-{by}-web.pcap"))}
    assert len(peers) == 1, peers
    exit_ip = peers.pop()
    ping = ns("web", "ping", "-n", "-c", "10", "-i", "0.3", exit_ip, check=True).stdout
    return {"scene": scene, "line": line, "by": by, "windows": [list(map(float, ln.split())) for ln in r.stdout.splitlines()],
            "exit": exit_ip, "ping": [float(x) for x in re.findall(r"time=([\d.]+)", ping)]}


def test_rtt_gap():
    if not shutil.which("wg") or ns("core", "tc", "qdisc", "replace", "dev", "c-tsx", "root", "netem", "delay", "0ms").returncode:
        pytest.skip("要 wg 命令和带 sch_netem 的内核")
    OUT.mkdir(parents=True, exist_ok=True)
    scenes = [s for s in SCENES if s == "none" or s in os.environ.get("RTT_GAP_SCENES", " ".join(SCENES)).split()]
    m = json.loads((SIM_DIR / "model.json").read_text())
    certs = SIM_DIR / "conf" / "certs"
    site = None
    try:
        nodes = [WG_NODE, WG_EXIT_NODE, kernel_peer("vpsa", A, "10.17.0"), kernel_peer("vpsb", B, "10.18.0")]
        m["nodes"] += nodes
        m["groups"] += [{"id": f"g-{n['id']}", "name": n["name"], "members": [n["id"]], "policy": "failover"} for n in nodes]
        m["chains"] += [{"id": i, "name": i, "hops": h} for i, h in (
            ("c5", ["g-vpsa-wg"]), ("c7", ["g-entry-reality", "g-vpsb-wg"]),
            ("k1", ["g-vpsa-wgk"]), ("k2", ["g-entry-reality", "g-vpsb-wgk"]))]
        path = RUN_DIR / "rtt-model.json"
        path.write_text(json.dumps(m))
        assert ctl("apply", str(path))["ok"]

        site = subprocess.Popen(
            ["ip", "netns", "exec", "ms-web", "openssl", "s_server", "-accept", f"{SITE}:443", "-www", "-quiet", "-tls1_3",
             "-cert", str(certs / "www.site.test.crt"), "-key", str(certs / "www.site.test.key")],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert wait_until(lambda: f"{SITE}:443" in ns("web", "ss", "-Hltn").stdout)

        with (OUT / "runs.jsonl").open("w") as log:
            for scene in scenes:
                set_delays(scene)
                wait_state("protected", timeout=60)
                for line in LINES:
                    for by in ("ip", "name") if scene in ("none", "base") else ("ip",):
                        log.write(json.dumps(measure(scene, line, by)) + "\n")
                        log.flush()
                        print(f"[rtt] {scene} {line} {by}", flush=True)
    finally:
        for dev in (*LEGS, "c-tsx"):
            ns("core", "tc", "qdisc", "del", "dev", dev, "root")
        sim("switch-line", "c2", check=False)  # 先离开内核 WireGuard 的线路，再拆它的服务端
        if site:
            site.kill()
            site.wait()
        for vps in ("vpsa", "vpsb"):
            ns(vps, "ip", "link", "del", "wgk")
            ns(vps, "nft", "delete", "table", "ip", "wgk")

    rows = analyse(OUT)
    text = report(rows)
    (OUT / "report.txt").write_text(text + "\n")
    print("\n" + text)
    med = statistics.median
    noise = {(r["line"], r["by"]): r for r in rows if r["scene"] == "none"}
    for r in rows:
        assert len(r["gap"]) >= N * 0.8, r
        if r["scene"] == "none":
            continue
        # 出口的服务器代为握手：TLS 比 TCP 慢的正好是出口到手机这一段，ping 和 TCP 一样。只转发、直连：TLS 和 TCP 没有差别，
        # 只转发时 TCP 比 ping 慢的是出口到手机这一段
        base, answers_itself = noise[r["line"], r["by"]], LINES[r["line"]][1]
        gap = med(r["gap"]) - med(base["gap"])
        ping = med(r["tcp"]) - r["ping"] - (med(base["tcp"]) - base["ping"])
        want = (r["path"], 0) if answers_itself else (0, r["path"])
        assert abs(gap - want[0]) <= 20 and abs(ping - want[1]) <= 20, (r["scene"], r["line"], r["by"], gap, ping, want)
