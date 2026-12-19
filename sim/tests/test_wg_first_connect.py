"""WireGuard 线路上引擎刚启动、刚切到 WireGuard 成员时新连接建不起来（DESIGN.md §17、docs/sim-findings.md 发现 27、28）：
重复测量用的工具。平时跳过（整套测试照旧很快）；设了 WG_REPEAT=<轮数> 才运行，例如

    WG_REPEAT=20 python3 -m pytest sim/tests/test_wg_first_connect.py -s -p no:cacheprovider

每一轮：触发一次（见 WG_REPEAT_MODE），等 privd 回到"已保护"，马上从手机连 M 次（按 IP、按域名交替），记下每一次的
结果、手机这一侧的源端口、离引擎启动多久；轮与轮之间空闲 WG_REPEAT_GAP 秒。结果逐条写进 JSONL，最后打印汇总。
按域名的连接从发现 89 起不按"流"转发（先在连接自己的 goroutine 里解析，再经端点拨号），所以只有按 IP 的那一半
量的是流转发和选择器。

环境变量：
- WG_REPEAT：轮数（0 或不设就跳过）
- WG_REPEAT_M：每轮连几次（默认 10，按 IP、按域名交替）
- WG_REPEAT_MODE：restart（重启引擎，线路 c5），select（重启引擎时固定在 Shadowsocks 成员上，之后经选择器切到
  WireGuard 成员，不重启），select-norestart（只在两个成员之间切，不重启引擎），steady（线路 c5，什么都不触发，
  引擎一直在跑：拿来和固定源端口一起用），ts-restart（REALITY → Tailscale 出口节点的线路，重启引擎；
  Tailscale 端点经同一套"流"转发，出口节点那一头也是 gVisor）
- WG_REPEAT_GAP：一轮连完到下一次触发之间空闲几秒（默认 2）
- WG_REPEAT_TIMEOUT：每次连接的时限（秒，默认 3）
- WG_REPEAT_LPORT：手机的源端口。auto（内核选，默认）；fixed:<起点>（每轮第 i 次都用 起点+i，故意让每轮重复同样的
  端口）；fresh:<起点>（每次都用一个没用过的端口）
- WG_REPEAT_VPSA_RESTART=1：每轮触发之前重启 VPS-A 的 sing-box（清掉它那一头的连接状态）
- WG_REPEAT_VPSA_LOG：VPS-A 的日志级别（例如 debug、info；不设就照原来的配置）
- WG_REPEAT_VPSA_BIN：VPS-A 用的 sing-box（默认和模拟环境一样）
- WG_REPEAT_CAPTURE=1：整段抓包（路由器的 tun-out、路由器上联口上的 WireGuard、VPS-A 的网卡），写在 JSONL 旁边
- WG_REPEAT_OUT：JSONL 的路径（默认 $RUN_DIR/wg-repeat-<时间>.jsonl）
- WG_REPEAT_MAX_FAIL：失败超过这么多次就算测试失败（不设：只测量）
- WG_REPEAT_TARGET：手机连哪台网站。site（默认，93.184.216.34 和 www.site.test，也是路由器健康检查连的那台）；
  far（93.184.216.50 和 far.test：路由器自己不连它，量的只是客户端的连接）
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from conftest import EXIT_SINGLE, RUN_DIR, SIM_DIR, WEB, ctl, pid_alive, sim, wait_state, wait_until
from test_lines import WG_NODE, with_wireguard

pytestmark = pytest.mark.usefixtures("healthy")

N = int(os.environ.get("WG_REPEAT", "0") or 0)
M = int(os.environ.get("WG_REPEAT_M", "10"))
MODE = os.environ.get("WG_REPEAT_MODE", "restart")
GAP = float(os.environ.get("WG_REPEAT_GAP", "2"))
TIMEOUT = float(os.environ.get("WG_REPEAT_TIMEOUT", "3"))
LPORT = os.environ.get("WG_REPEAT_LPORT", "auto")
VPSA_RESTART = os.environ.get("WG_REPEAT_VPSA_RESTART") == "1"
VPSA_LOG = os.environ.get("WG_REPEAT_VPSA_LOG", "")
VPSA_BIN = os.environ.get("WG_REPEAT_VPSA_BIN", "")
CAPTURE = os.environ.get("WG_REPEAT_CAPTURE") == "1"
MAX_FAIL = os.environ.get("WG_REPEAT_MAX_FAIL")
TARGET = os.environ.get("WG_REPEAT_TARGET", "site")
HOST_IP, DOMAIN = {"site": (WEB, "www.site.test"), "far": ("93.184.216.50", "far.test")}[TARGET]
SINGBOX = os.environ.get("SINGBOX", str(SIM_DIR / "bin" / "mask-tunnel"))
CLK_TCK = os.sysconf("SC_CLK_TCK")


def _btime() -> float:
    for ln in Path("/proc/stat").read_text().splitlines():
        if ln.startswith("btime "):
            return float(ln.split()[1])
    raise RuntimeError("no btime")


BTIME = _btime()


def proc_start(pid: int) -> float:
    """进程的启动时间（Unix 秒，精度 1/CLK_TCK）"""
    st = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return BTIME + int(st[19]) / CLK_TCK


def engine_pid() -> int:
    return int((RUN_DIR / "router-singbox.pid").read_text().strip())


# 手机上的一个最小的 HTTP 客户端：和 curl 一样由内核选源端口，但连不上时也报得出用的是哪个端口
CLIENT = r"""
import json, os, select, socket, sys, time
host, timeout, lport = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
r = {"local_port": 0, "ip": "", "time_connect": 0.0, "body": "", "err": ""}
t0 = time.monotonic()
left = lambda: max(0.05, timeout - (time.monotonic() - t0))
try:
    ip = socket.getaddrinfo(host, 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    r["ip"] = ip
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if lport:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", lport))
    s.setblocking(False)
    s.connect_ex((ip, 80))
    r["local_port"] = s.getsockname()[1]
    if not select.select([], [s], [], left())[1]:
        raise TimeoutError("connect timed out")
    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if err:
        raise OSError(err, os.strerror(err))
    r["time_connect"] = time.monotonic() - t0
    s.setblocking(True)
    s.sendall(("GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % host).encode())
    data = b""
    while time.monotonic() - t0 < timeout:
        s.settimeout(max(0.1, timeout - (time.monotonic() - t0)))
        b = s.recv(4096)
        if not b:
            break
        data += b
    r["body"] = data.split(b"\r\n\r\n", 1)[-1].decode(errors="replace").strip()
except Exception as e:
    r["err"] = "%s: %s" % (type(e).__name__, e)
r["time_total"] = time.monotonic() - t0
print(json.dumps(r))
"""


def attempt(target: str, lport: int | None) -> dict:
    """手机连一次 http://<target>/：成功时 body 是网站看到的地址"""
    t0 = time.time()
    r = subprocess.run(["ip", "netns", "exec", "ms-client", "python3", "-c", CLIENT, target, str(TIMEOUT),
                        str(lport or 0)], capture_output=True, text=True, timeout=TIMEOUT + 10)
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        out = {"local_port": 0, "ip": "", "time_connect": 0.0, "body": "", "err": r.stderr.strip()[:200],
               "time_total": time.time() - t0}
    out.update(t=t0, target=target, lport_req=lport, rc=0 if not out["err"] else 1)
    return out


def vpsa_conf() -> Path:
    """VPS-A 的配置：原样，或者改了日志级别的临时副本"""
    src = SIM_DIR / "conf" / "vps-a.json"
    if not VPSA_LOG:
        return src
    c = json.loads(src.read_text())
    c["log"] = {"level": VPSA_LOG, "timestamp": True}
    dst = RUN_DIR / "vps-a-repeat.json"
    dst.write_text(json.dumps(c))
    return dst


def restart_vpsa(conf: Path) -> None:
    """重启 VPS-A 的 sing-box（和 sim.sh start-vps 一样写 pid 和日志），等它的 WireGuard 端口开起来"""
    pidf = RUN_DIR / "vpsa.pid"
    if pid_alive(pidf):
        os.kill(int(pidf.read_text().strip()), signal.SIGKILL)
        assert wait_until(lambda: not pid_alive(pidf), timeout=10)
    pidf.unlink(missing_ok=True)
    log = open(RUN_DIR / "vpsa.log", "ab")
    subprocess.Popen(["ip", "netns", "exec", "ms-vpsa", "sh", "-c", 'echo $$ > "$1"; shift; exec "$@"', "sh",
                      str(pidf), VPSA_BIN or SINGBOX, "run", "-c", str(conf), "-D", str(SIM_DIR / "conf")],
                     stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    assert wait_until(lambda: pid_alive(pidf), timeout=10)

    def listening():
        out = subprocess.run(["ip", "netns", "exec", "ms-vpsa", "ss", "-Hlun"], capture_output=True, text=True).stdout
        return ":51820 " in out

    assert wait_until(listening, timeout=10), "VPS-A 的 WireGuard 端口没开"


def tailnet_nodes() -> list[tuple[str, str, bool]]:
    """Headscale 上除出口节点以外的节点：（名字，tailnet IPv4，在线）"""
    from test_tailscale import HS_DIR, TS_EXIT

    out = subprocess.run(["ip", "netns", "exec", "ms-hs", str(SIM_DIR / "bin" / "headscale"), "-c",
                          str(HS_DIR / "config.yaml"), "nodes", "list", "-o", "json"],
                         capture_output=True, text=True).stdout
    return [(n.get("given_name"), n["ip_addresses"][0], bool(n.get("online"))) for n in json.loads(out or "[]")
            if n.get("given_name") != TS_EXIT]


def mixed_model() -> dict:
    """基线配置加上一个固定（手动）的入口群组：VPS-A 的 Shadowsocks 和 WireGuard 两个成员，单跳线路 c7"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["nodes"].append(copy.deepcopy(WG_NODE))
    m["groups"].append({"id": "g-mix", "name": "入口（混合）", "members": ["vpsa", "vpsa-wg"], "policy": "failover"})
    m["chains"].append({"id": "c7", "name": "混合单跳", "hops": ["g-mix"]})
    return m


def select(node: str) -> None:
    r = ctl("group-select", "g-mix", node, check=False)
    assert r.get("ok"), r


def wait_protected_after(old_pid: int | None) -> int:
    """等引擎换成新进程（old_pid 不为空时）、privd 回到已保护；返回引擎的 pid"""
    if old_pid is not None:
        assert wait_until(lambda: pid_alive(RUN_DIR / "router-singbox.pid") and engine_pid() != old_pid, timeout=60)
    wait_state("protected", timeout=90)
    return engine_pid()


def lport_for(cycle: int, i: int, used: list[int]) -> int | None:
    if LPORT == "auto":
        return None
    kind, _, base = LPORT.partition(":")
    if kind == "fixed":
        return int(base) + i
    if kind == "fresh":
        p = int(base) + len(used)
        used.append(p)
        return p
    raise ValueError(LPORT)


def captures(out: Path) -> list[subprocess.Popen]:
    specs = [("router", "tun-out", "tcp"), ("router", "eth0", "udp port 51820"),
             ("vpsa", "eth0", "udp port 51820 or tcp port 80")]
    procs = []
    for nsname, dev, flt in specs:
        pcap = out.with_name(f"{out.stem}-{nsname}-{dev}.pcap")
        procs.append(subprocess.Popen(["ip", "netns", "exec", f"ms-{nsname}", "tcpdump", "-i", dev, "-n", "-U", "-s",
                                       "200", "-w", str(pcap), flt], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL))
    time.sleep(1)
    return procs


def summary(rows: list[dict]) -> str:
    att = [r for r in rows if r["kind"] == "attempt"]
    fail = [r for r in att if not r["ok"]]
    lines = [f"模式 {MODE}，{N} 轮 × {M} 次，空闲 {GAP} 秒，时限 {TIMEOUT} 秒，源端口 {LPORT}，"
             f"每轮重启 VPS-A：{VPSA_RESTART}，目标 {HOST_IP}/{DOMAIN}，引擎 {SINGBOX}"]
    lines.append(f"失败 {len(fail)} / {len(att)}（按 IP {sum(1 for r in fail if r['target'] != DOMAIN)} / "
                 f"{sum(1 for r in att if r['target'] != DOMAIN)}，按域名 {sum(1 for r in fail if r['target'] == DOMAIN)} / "
                 f"{sum(1 for r in att if r['target'] == DOMAIN)}）")
    cycles = sorted({r["cycle"] for r in fail})
    lines.append(f"有失败的轮：{len(cycles)} / {N}：{cycles}")
    by_idx = [sum(1 for r in fail if r["i"] == i) for i in range(M)]
    lines.append(f"按每轮第几次：{by_idx}")
    hi = [r for r in att if r["local_port"] >= 49152]
    lo = [r for r in att if 0 < r["local_port"] < 49152]
    lines.append(f"源端口 ≥ 49152：失败 {sum(1 for r in hi if not r['ok'])} / {len(hi)}；< 49152：失败 "
                 f"{sum(1 for r in lo if not r['ok'])} / {len(lo)}；端口未知（0）：{sum(1 for r in att if r['local_port'] == 0)}")
    if fail:
        ages = sorted(round(r["age"], 1) for r in fail)
        lines.append(f"失败时离引擎启动（秒）：{ages}")
    return "\n".join(lines)


@pytest.mark.skipif(N <= 0, reason="重复测量：设 WG_REPEAT=<轮数> 才运行")
def test_wireguard_first_connections_repeat():
    out = Path(os.environ.get("WG_REPEAT_OUT", str(RUN_DIR / f"wg-repeat-{int(time.time())}.jsonl")))
    rows: list[dict] = []
    conf = vpsa_conf()
    if VPSA_LOG or VPSA_BIN:
        restart_vpsa(conf)
    if MODE in ("restart", "steady"):
        with_wireguard()
        sim("switch-line", "c5")
        expect = EXIT_SINGLE
    elif MODE == "ts-restart":
        from test_tailscale import TS_EXIT_IP, inner_line

        inner_line()
        expect = TS_EXIT_IP
    elif MODE in ("select", "select-norestart"):
        path = RUN_DIR / "wg-mix-model.json"
        path.write_text(json.dumps(mixed_model()))
        assert ctl("apply", str(path))["ok"]
        sim("switch-line", "c7")
        select("vpsa")
        expect = EXIT_SINGLE  # VPS-A 单跳：Shadowsocks、WireGuard 两个成员出去的地址都是 VPS-A
    else:
        raise ValueError(MODE)
    wait_state("protected", timeout=90)
    procs = captures(out) if CAPTURE else []
    used: list[int] = []
    last_end = time.time()
    try:
        with out.open("w") as f:
            def put(row: dict) -> None:
                rows.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()

            put({"kind": "params", "mode": MODE, "n": N, "m": M, "gap": GAP, "timeout": TIMEOUT, "lport": LPORT,
                 "vpsa_restart": VPSA_RESTART, "vpsa_log": VPSA_LOG, "vpsa_bin": VPSA_BIN or SINGBOX, "target": TARGET,
                 "engine": SINGBOX})
            for c in range(N):
                time.sleep(max(0.0, GAP - (time.time() - last_end)))
                if VPSA_RESTART:
                    restart_vpsa(conf)
                t_trigger = time.time()
                if MODE in ("restart", "ts-restart"):
                    old = engine_pid()
                    ctl("engine", "restart")
                    pid = wait_protected_after(old)
                elif MODE == "steady":
                    pid = engine_pid()
                elif MODE == "select":
                    old = engine_pid()
                    ctl("engine", "restart")
                    pid = wait_protected_after(old)
                    select("vpsa-wg")
                else:
                    select("vpsa-wg")
                    pid = engine_pid()
                t_ready = time.time()
                start = proc_start(pid)
                cyc = {"kind": "cycle", "cycle": c, "pid": pid, "engine_start": start, "t_trigger": t_trigger,
                       "t_ready": t_ready, "idle_before": t_trigger - last_end}
                if MODE == "ts-restart":
                    cyc["tailnet"] = tailnet_nodes()
                put(cyc)
                for i in range(M):
                    target = HOST_IP if i % 2 == 0 else DOMAIN
                    a = attempt(target, lport_for(c, i, used))
                    a.update(kind="attempt", cycle=c, i=i, ok=a["rc"] == 0 and a["body"] == expect,
                             age=a["t"] - start, since_ready=a["t"] - t_ready)
                    put(a)
                last_end = time.time()
                if MODE.startswith("select"):
                    select("vpsa")
    finally:
        for p in procs:
            p.send_signal(signal.SIGINT)
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        if VPSA_LOG or VPSA_BIN or VPSA_RESTART:
            # sim.sh start-vps 会清空 vpsa.log：先留一份
            shutil.copy(RUN_DIR / "vpsa.log", out.with_name(f"{out.stem}-vpsa.log"))
            restore_vpsa()
        # 基线配置由 healthy 夹具在测试结束后恢复（群组和基线不一样时重新应用）
    text = summary(rows)
    print("\n" + text + f"\n结果：{out}")
    (out.with_suffix(".txt")).write_text(text + "\n")
    if MAX_FAIL is not None:
        nfail = sum(1 for r in rows if r["kind"] == "attempt" and not r["ok"])
        assert nfail <= int(MAX_FAIL), text


def restore_vpsa() -> None:
    """换回模拟环境原来的 VPS-A（原来的配置、原来的 sing-box，sim.sh start-vps）"""
    pidf = RUN_DIR / "vpsa.pid"
    if pid_alive(pidf):
        os.kill(int(pidf.read_text().strip()), signal.SIGKILL)
        assert wait_until(lambda: not pid_alive(pidf), timeout=10)
    sim("start-vps", "a")
