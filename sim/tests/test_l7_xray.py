"""Xray 插件（L7，D124，DESIGN.md §9"Xray 插件的做法"）：XHTTP、mKCP、TCP 的 HTTP 伪装、VLESS Encryption、
证书哈希（pcs）、按名字核对证书（vcn）这些交给 Xray 的节点。

服务端是 VPS-A 上的 Xray（sim/conf/xray-a.json，198.51.100.10 的 9480-9489、9492、9493），以 root 运行；VPS-A 上另有一个旧版
（v25）Xray（xray-a-old.json，9490、9491），VPS-B 上一个 Xray（xray-b.json，192.0.2.20:9480）做第二跳。证书是自签的 l1.test，
节点里固定这张证书（或者它的哈希）；9492 出示 pin.test 和签发它的 CA，节点按 CA 的哈希固定。每条线路都是"这个节点 → VPS-B"两跳：路由器上的 Xray（uid 1002）连第一跳，
隧道程序经 Xray 的本机 SOCKS 入站连 VPS-B。
"""

import base64
import hashlib
import json
import os
import secrets
import signal
import ssl
import subprocess
import time
import urllib.parse
from pathlib import Path

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, client_udp, ctl, ns,
    pid_alive, privd_status, sim, uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
B = EXIT_MULTI
UID_XRAY = 1002
PRIVD_RUN = RUN_DIR / "privd"
CERTS = SIM_DIR / "conf/certs"
CERT = (CERTS / "l1.test.crt").read_text()
CDN_CERT = (CERTS / "cdn.test.crt").read_text()
# l1.test 证书 DER 的 SHA-256（链接里的 pcs）
L1_SHA256 = "5419975eadfb6ed64837927355946db514850f95947988a2f26bc0ad3fed0c19"
# VPS-A 上 vless-xhttp-ech-in 的 ECH 配置：和 VPS-A 上 sing-box 的 cdn-ech-in 用同一对密钥（公共名称 cdn-ech.test）
ECH_CONFIG = "".join((CERTS / "cdn-ech.configs").read_text().split("-----")[2].split())
TLS = {"server_name": "l1.test", "certificate": CERT}
VL = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
VM = "0b7d5e43-91c2-4f6a-b8e1-2d3c4b5a6978"
REALITY = {"protocol": "vless-reality", "uuid": VL, "server_name": "www.site.test",
           "public_key": "Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE", "short_id": "86569f7fe55c8725"}
# VPS-A 上 reality-xhttp-mldsa65-in 的 mldsa65Seed 对应的公钥（xray mldsa65 -i 从种子算出）
MLDSA65_SEED = json.loads((SIM_DIR / "conf/xray-a.json").read_text())["inbounds"][4]["streamSettings"][
    "realitySettings"]["mldsa65Seed"]
MLDSA65_VERIFY = subprocess.run([str(SIM_DIR / "bin/xray"), "mldsa65", "-i", MLDSA65_SEED], capture_output=True,
                                text=True, check=True).stdout.split("Verify:")[1].strip()
# VPS-A 上 vless-enc-*-in 的 decryption 对应的 encryption（xray vlessenc 生成，X25519 认证）
ENCRYPTION = "mlkem768x25519plus.native.0rtt.XhDy0xPvuRCJjy8BalPxFZW1nCaUbOLCHmnWEGIIv3s"
XHTTP_TLS = {"protocol": "vless", "uuid": VL, "tls": {**TLS, "alpn": ["h2"]}}

# 节点的协议部分、VPS-A 上的端口和传输层协议、ISP 看到的明文（TCP 的载荷里必须有的、必须没有的）
NODES = {
    "vless-xhttp-h2": ({**XHTTP_TLS, "transport": {"type": "xhttp", "path": "/xh"}}, 9480, "tcp", [b"l1.test"], []),
    "vless-xhttp-h3": ({"protocol": "vless", "uuid": VL, "tls": {**TLS, "alpn": ["h3"]},
                        "transport": {"type": "xhttp", "path": "/x3"}}, 9481, "udp", [], []),
    # ECH：ClientHello 外层只有公共名称 cdn-ech.test，真正的名字在加密的内层
    "vless-xhttp-ech": ({"protocol": "vless", "uuid": VL,
                         "tls": {"server_name": "hidden.cdn.test", "certificate": CDN_CERT, "alpn": ["h2"],
                                 "fingerprint": "chrome", "ech": {"config": ECH_CONFIG}},
                         "transport": {"type": "xhttp", "path": "/xe"}}, 9482, "tcp", [b"cdn-ech.test"],
                        [b"hidden.cdn.test"]),
    "reality-xhttp": ({**REALITY, "transport": {"type": "xhttp", "path": "/xr"}}, 9483, "tcp", [b"www.site.test"], []),
    "reality-xhttp-mldsa65": ({**REALITY, "mldsa65_verify": MLDSA65_VERIFY, "transport": {"type": "xhttp", "path": "/xm"}},
                              9484, "tcp", [b"www.site.test"], []),
    "vmess-kcp": ({"protocol": "vmess", "uuid": VM,
                   "transport": {"type": "kcp", "masks": [{"type": "header-wechat"},
                                                          {"type": "mkcp-aes128gcm", "password": "kcp-sim-seed"}]}},
                  9485, "udp", [], []),
    # TCP 的 HTTP 伪装：请求头是明文（所以检查提示第一跳可识别），内容靠 VMess 自己加密
    "vmess-tcp-http": ({"protocol": "vmess", "uuid": VM, "security": "aes-128-gcm",
                        "transport": {"type": "tcp_http", "path": ["/th"], "host": ["th.test"]}},
                       9486, "tcp", [b"GET /th HTTP/1.1", b"th.test"], []),
    "vless-enc-vision": ({"protocol": "vless", "uuid": VL, "flow": "xtls-rprx-vision", "encryption": ENCRYPTION},
                         9487, "tcp", [], []),
    "vless-enc-xhttp": ({"protocol": "vless", "uuid": VL, "encryption": ENCRYPTION,
                         "transport": {"type": "xhttp", "path": "/xx"}}, 9489, "tcp", [b"/xx"], []),
    # 证书哈希代替固定证书（pcs）：只核对哈希
    "trojan-pcs": ({"protocol": "trojan", "password": "trojan-xray-password",
                    "tls": {"server_name": "l1.test", "cert_sha256": [L1_SHA256]}}, 9488, "tcp", [b"l1.test"], []),
    # 按名字核对证书（vcn）：SNI 写别的名字，证书按 l1.test 核对
    "trojan-vcn": ({"protocol": "trojan", "password": "trojan-xray-password",
                    "tls": {**TLS, "server_name": "front.test", "verify_names": ["l1.test"]}}, 9488, "tcp",
                   [b"front.test"], []),
    # WebSocket + 证书哈希：交给 Xray，服务端是 VPS-A 上的 sing-box（vless-ws-in）
    "vless-ws-pcs": ({"protocol": "vless", "uuid": VL, "tls": {"server_name": "l1.test", "cert_sha256": [L1_SHA256]},
                      "transport": {"type": "ws", "path": "/vl"}}, 9444, "tcp", [b"l1.test"], []),
    # 旧版服务端（v25）：mKCP 的旧写法（wechat-video 头、seed）换算成的两层伪装；XHTTP
    "vmess-kcp-v25": ({"protocol": "vmess", "uuid": VM,
                       "transport": {"type": "kcp", "masks": [{"type": "header-wechat"},
                                                              {"type": "mkcp-aes128gcm", "password": "kcp-old-seed"}]}},
                      9490, "udp", [], []),
    "vless-xhttp-v25": ({**XHTTP_TLS, "transport": {"type": "xhttp", "path": "/xo"}}, 9491, "tcp", [b"l1.test"], []),
}

# VPS-B 上的 Xray（VLESS + XHTTP + TLS），做第二跳
XRAY_B = {"id": "n-b-xhttp", "name": "VPS-B（XHTTP）", "addresses": [B], "port": 9480, **XHTTP_TLS,
          "transport": {"type": "xhttp", "path": "/xb"}}


def with_l7(nodes: dict | None = None) -> dict:
    """基线配置加上每种 Xray 节点一个（各自的群组），线路 l7-<名字>：这个节点 → VPS-B；另有 VPS-B 上的 Xray 节点
    （群组 g-b-xhttp）和三条线路：l7-xray-xray（XHTTP → VPS-B 的 XHTTP）、l7-ss-xray（VPS-A 的 Shadowsocks →
    VPS-B 的 XHTTP）、l7-xray-kcp（XHTTP → VPS-A 的 mKCP，第二跳经 UDP 连服务端）。返回 apply 的结果"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    for k, (proto, port, *_) in (nodes or NODES).items():
        m["nodes"].append({"id": f"n-{k}", "name": f"VPS-A（{k}）", "addresses": [A], "port": port, **proto})
        m["groups"].append({"id": f"g-{k}", "name": k, "members": [f"n-{k}"], "policy": "failover"})
        m["chains"].append({"id": f"l7-{k}", "name": k, "hops": [f"g-{k}", "g-exit"]})
    if nodes is None:
        m["nodes"].append(XRAY_B)
        m["groups"].append({"id": "g-b-xhttp", "name": "VPS-B（XHTTP）", "members": ["n-b-xhttp"], "policy": "failover"})
        m["chains"].append({"id": "l7-xray-xray", "name": "XHTTP → XHTTP", "hops": ["g-vless-xhttp-h2", "g-b-xhttp"]})
        m["chains"].append({"id": "l7-ss-xray", "name": "Shadowsocks → XHTTP", "hops": ["g-entry", "g-b-xhttp"]})
        m["chains"].append({"id": "l7-xray-kcp", "name": "XHTTP → mKCP", "hops": ["g-vless-xhttp-h2", "g-vmess-kcp"]})
    path = RUN_DIR / "l7-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path))
    assert r["ok"], r
    return r


def xray_pids() -> list[int]:
    """路由器上以 uid 1002 运行的进程（各命名空间共用进程号空间；VPS 上的 Xray 服务端以 root 运行，不在里面）"""
    pids = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            status = (d / "status").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        uid = next((ln.split()[1] for ln in status.splitlines() if ln.startswith("Uid:")), None)
        state = next((ln.split()[1] for ln in status.splitlines() if ln.startswith("State:")), "")
        if uid == str(UID_XRAY) and state not in ("Z", "X"):
            pids.append(int(d.name))
    return pids


def one_xray() -> int:
    pids = xray_pids()
    assert len(pids) == 1, f"路由器上应该正好有一个 Xray：{pids}"
    return pids[0]


def engine_pid() -> int:
    return int((RUN_DIR / "router-singbox.pid").read_text().strip())


def xr_entry() -> str:
    return ns("router", "nft", "list", "set", "inet", "guard", "xr_entry", check=True).stdout


def _payloads(cap, l4: str, port: int):
    from scapy.all import IP, TCP, UDP, Raw

    layer = TCP if l4 == "tcp" else UDP
    for p in cap.from_router():
        if p.haslayer(IP) and p.haslayer(layer) and p.haslayer(Raw) and p[layer].dport == port:
            yield bytes(p[Raw].load)


@pytest.mark.parametrize("key", list(NODES))
def test_xray_entry(key):
    """交给 Xray 的节点做第一跳：ISP 只看到发往 VPS-A 这个端口的连接；TCP 和 UDP 都经它到 VPS-B；
    内层的 HTTP 请求在上联口上看不到，该看到的明文（SNI、HTTP 伪装的请求头）看得到，不该看到的（ECH 内层的名字）没有"""
    _, port, l4, seen, hidden = NODES[key]
    with_l7()
    with uplink_capture(allowed=set()) as hello:
        sim("switch-line", f"l7-{key}")
    with uplink_capture(allowed={(A, l4, port)}) as cap:
        assert client_http() == B
        assert client_udp() == B
    assert_no_leak(cap)
    blob = b"".join(list(_payloads(hello, l4, port)) + list(_payloads(cap, l4, port)))
    assert blob, "应该能看到发往入口的连接"
    assert b"Host: 93.184.216.34" not in blob
    for s in seen:
        assert s in blob, s
    for s in hidden:
        assert s not in blob, s


def test_xray_as_the_second_hop():
    """Xray 做第二跳：VPS-B 上的 XHTTP，第一跳是交给 Xray 的 XHTTP（Xray 经 Xray），或者隧道程序的 Shadowsocks（隧道程序
    经本机的 VLESS 入站交给 Xray）；VPS-A 上的 mKCP，第一跳是 XHTTP（第二跳的 UDP 在回环 VLESS 入站的 TCP 连接里传，
    guard 只让 Xray 用 TCP 连这段回环端口）。ISP 只看到发往 VPS-A 第一跳端口的连接，网站看到第二跳的服务器"""
    with_l7()
    for line, allowed, exit_ip, second in (
            ("l7-xray-xray", {(A, "tcp", 9480)}, B, f"{B} . tcp"),
            ("l7-ss-xray", {(A, "tcp", ENTRY[1]), (A, "udp", ENTRY[1])}, B, f"{B} . tcp"),
            ("l7-xray-kcp", {(A, "tcp", 9480)}, A, "udp . 9485")):
        sim("switch-line", line)
        with uplink_capture(allowed=allowed) as cap:
            assert client_http() == exit_ip, line
            assert client_udp() == exit_ip, line
        assert_no_leak(cap)
        assert second not in xr_entry(), "第二跳不在 xr_entry 里：路由器的 Xray 不直接连它"


@pytest.mark.parametrize("key,tls", [
    ("wrong-pcs", {"server_name": "l1.test", "cert_sha256": ["00" * 32]}),
    ("wrong-vcn", {**TLS, "server_name": "front.test", "verify_names": ["other.test"]}),
    ("wrong-cert", {"server_name": "l1.test", "certificate": (CERTS / "hy2.test.crt").read_text()}),
])
def test_xray_rejects_the_wrong_certificate(key, tls):
    """证书对不上（哈希不对、名字不对、固定的是别的证书）：切换时健康检查不过，切换被拒绝，原来的线路照常；
    上联口上只有发往两个入口的连接"""
    node = {"protocol": "trojan", "password": "trojan-xray-password", "tls": tls}
    with_l7({key: (node, 9488)})
    allowed = {(A, "tcp", 9488), (A, "tcp", ENTRY[1]), (A, "udp", ENTRY[1])}
    with uplink_capture(allowed=allowed) as cap:
        r = ctl("switch-line", f"l7-{key}", check=False)
        assert r.get("ok") is False and "health_check_failed" in json.dumps(r), r
        assert client_http() == B
    assert_no_leak(cap)
    assert privd_status()["state"] == "protected"


def _pin_ca_sha256() -> str:
    """certs/pin.test.crt 里第二张（签发 pin.test 的 CA）DER 的 SHA-256"""
    pem = (CERTS / "pin.test.crt").read_text()
    blocks = ["-----BEGIN CERTIFICATE-----" + b for b in pem.split("-----BEGIN CERTIFICATE-----")[1:]]
    assert len(blocks) == 2, "pin.test.crt 应该是 pin.test 和签发它的 CA 两张"
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(blocks[1])).hexdigest()


def test_xray_pins_a_ca_by_hash_and_checks_the_name():
    """证书哈希（pcs）是 CA 的哈希（GO-2026-6651）：服务器出示 pin.test 和签发它的 CA（VPS-A 的 9492）。服务器名对得上时
    线路能用；服务器名是别的名字时，Xray 按固定的 CA 核对名字不通过，健康检查不过、切换被拒绝，原来的线路照常。
    服务器名写 fromMitm（Xray 把它当成空的服务器名）的节点 privd 直接不接"""
    ca = _pin_ca_sha256()
    node = lambda sni: {"protocol": "trojan", "password": "trojan-xray-password",
                        "tls": {"server_name": sni, "cert_sha256": [ca]}}
    with_l7({"pin-ca": (node("pin.test"), 9492), "pin-ca-other": (node("other.test"), 9492)})
    allowed = {(A, "tcp", 9492), (A, "tcp", ENTRY[1]), (A, "udp", ENTRY[1])}
    with uplink_capture(allowed=allowed) as cap:
        r = ctl("switch-line", "l7-pin-ca-other", check=False)
        assert r.get("ok") is False and "health_check_failed" in json.dumps(r), r
        assert client_http() == B
        sim("switch-line", "l7-pin-ca")
        assert client_http() == B
        assert client_udp() == B
    assert_no_leak(cap)
    assert privd_status()["state"] == "protected"
    for sni in ("fromMitm", "FROMMITM"):
        m = json.loads((SIM_DIR / "model.json").read_text())
        m["nodes"].append({"id": "n-mitm", "name": "mitm", "addresses": [A], "port": 9492, **node(sni)})
        m["groups"].append({"id": "g-mitm", "name": "mitm", "members": ["n-mitm"], "policy": "failover"})
        path = RUN_DIR / "l7-mitm.json"
        path.write_text(json.dumps(m))
        r = ctl("apply", str(path), check=False)
        assert r.get("ok") is False and "from_mitm" in json.dumps(r), r


def test_reality_with_the_wrong_mldsa65_key_is_rejected():
    """REALITY 带 ML-DSA-65：节点里的公钥和服务端的种子对不上（换一个种子算出的公钥），健康检查不过，切换被拒绝"""
    out = subprocess.run([str(SIM_DIR / "bin/xray"), "mldsa65"], capture_output=True, text=True, check=True).stdout
    other = out.split("Verify:")[1].strip()
    assert other != MLDSA65_VERIFY
    node = {**REALITY, "mldsa65_verify": other, "transport": {"type": "xhttp", "path": "/xm"}}
    with_l7({"wrong-mldsa65": (node, 9484)})
    allowed = {(A, "tcp", 9484), (A, "tcp", ENTRY[1]), (A, "udp", ENTRY[1])}
    with uplink_capture(allowed=allowed) as cap:
        r = ctl("switch-line", "l7-wrong-mldsa65", check=False)
        assert r.get("ok") is False and "health_check_failed" in json.dumps(r), r
        assert client_http() == B
    assert_no_leak(cap)


def test_xray_process_and_guard():
    """有 Xray 节点时：路由器上有一个 uid 1002 的 Xray，打开文件数的上限提到了 privd 的硬上限；第一跳的地址和端口在 xr_entry 里；
    几轮审计以后仍是"已保护"。去掉 Xray 节点以后 Xray 退出、配置文件删掉、xr_entry 清空"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    # 打开文件数：privd 启动时把低于 65536 的硬上限提到 65536（已经更高时不动，GitHub 的运行机上是 1048576；容器里
    # 没有 CAP_SYS_RESOURCE 时保持原样，模拟环境是 20000）。Xray 继承这个硬上限，软上限至少到 min(65536, 硬上限)
    # （Go 程序启动时还会自己把软上限提到硬上限）
    hard = _nofile(int((RUN_DIR / "privd.pid").read_text()))[1]
    soft_x, hard_x = _nofile(one_xray())
    assert hard_x == hard and soft_x >= min(65536, hard), (soft_x, hard_x, hard)
    assert f"{A} . tcp . 9480" in xr_entry()
    assert (PRIVD_RUN / "xray.json").exists()
    assert oct((PRIVD_RUN / "xray.json").stat().st_mode & 0o777) == "0o640"
    # 审计每秒一次（AUDIT_MS）：过几轮仍是已保护（审计认得 xr_entry 里的地址）
    time.sleep(3.5)
    assert privd_status()["state"] == "protected"
    assert client_http() == B
    # 回到基线配置（没有 Xray 节点）
    ctl("apply", str(_base_model()))
    wait_state("protected", timeout=30)
    assert wait_until(lambda: not xray_pids(), timeout=5), "没有 Xray 节点时不应该运行 Xray"
    assert not (PRIVD_RUN / "xray.json").exists()
    assert f"{A} . tcp" not in xr_entry()


def _nofile(pid: int) -> tuple[int, int]:
    line = next(ln for ln in Path(f"/proc/{pid}/limits").read_text().splitlines() if ln.startswith("Max open files"))
    soft, hard = line.split()[3:5]
    return int(soft), int(hard)


def _base_model() -> Path:
    path = RUN_DIR / "base-model.json"
    path.write_text((SIM_DIR / "model.json").read_text())
    return path


def test_xray_killed_fails_closed():
    """kill -9 路由器上的 Xray：客户端断网，上联口没有明文；privd 把隧道程序也停下、退避后两个一起重启，自动恢复"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    assert client_http() == B
    restarts = privd_status()["engine_restarts"]
    old_engine = engine_pid()
    with uplink_capture(allowed={(A, "tcp", 9480)}) as cap:
        os.kill(one_xray(), signal.SIGKILL)
        assert wait_until(lambda: privd_status()["engine_restarts"] > restarts, timeout=5), "privd 应该发现 Xray 退出"
        assert client_http(timeout=2) is None
        wait_state("protected", timeout=30)
        assert engine_pid() != old_engine, "Xray 退出时隧道程序一起重启"
        assert wait_until(lambda: client_http() == B, timeout=10)
    assert_no_leak(cap)
    one_xray()


def test_engine_killed_takes_xray_down():
    """kill -9 隧道程序：Xray 跟着停下，没有留下的 uid 1002 进程；重启以后各一个"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    old = one_xray()
    restarts = privd_status()["engine_restarts"]
    sim("kill-singbox")
    assert wait_until(lambda: privd_status()["engine_restarts"] > restarts, timeout=5)
    assert wait_until(lambda: old not in xray_pids(), timeout=5), "隧道程序退出时 Xray 也要停下"
    wait_state("protected", timeout=30)
    assert one_xray() != old
    assert wait_until(lambda: client_http() == B, timeout=10)


def test_lock_stops_xray_and_removes_its_files():
    """锁定：Xray 停下，它的配置和日志都删掉；解锁以后照常"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    one_xray()
    ctl("lock")
    assert wait_until(lambda: not xray_pids(), timeout=5), "锁定以后不应该有 Xray"
    for name in ("xray.json", "xray.next.json", "xray.log"):
        assert not (PRIVD_RUN / name).exists(), name
    sim("unlock")
    wait_state("protected", timeout=60)
    one_xray()
    assert wait_until(lambda: client_http() == B, timeout=10)


def test_privd_killed_takes_xray_down_and_leftovers_are_cleared():
    """kill -9 privd：Xray 跟着退出，没有留下 uid 1002 的进程。另有遗留的 uid 1002 进程（这里放一个 sleep）时，
    privd 启动时清掉它、记一行；之后照常"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    one_xray()
    os.kill(int((RUN_DIR / "privd.pid").read_text().strip()), signal.SIGKILL)
    assert wait_until(lambda: not xray_pids(), timeout=5), "privd 退出时 Xray 也要退出"
    planted = subprocess.Popen(["ip", "netns", "exec", "ms-router", "setpriv", "--reuid=1002", "--regid=1002",
                                "--clear-groups", "sleep", "600"])
    try:
        assert wait_until(lambda: planted.pid in xray_pids(), timeout=5)
        sim("start-privd")
        assert planted.wait(timeout=10) == -signal.SIGKILL
    finally:
        if planted.poll() is None:
            planted.kill()
    assert "停下了上次留下的 1 个 Xray 进程" in (RUN_DIR / "privd.log").read_text()
    wait_state("protected", timeout=60)
    assert wait_until(lambda: len(xray_pids()) == 1, timeout=10)
    assert wait_until(lambda: client_http() == B, timeout=15)


def test_emergency_and_engine_stop_take_xray_down():
    """紧急断网（这里加一条多余的策略路由规则）、停引擎：Xray 都跟着停下；恢复、启动引擎以后各一个，线路照常"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    one_xray()
    ns("router", "ip", "rule", "add", "pref", "0", "lookup", "100", check=True)
    try:
        wait_state("emergency", timeout=10)
        assert wait_until(lambda: not xray_pids(), timeout=5), "紧急断网时不应该有 Xray"
    finally:
        ns("router", "ip", "rule", "del", "pref", "0", "lookup", "100")
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)
    one_xray()
    assert wait_until(lambda: client_http() == B, timeout=15)
    sim("stop-singbox")
    assert wait_until(lambda: not xray_pids(), timeout=5), "引擎停着时不应该有 Xray"
    assert privd_status()["state"] == "fail_closed"
    sim("start-singbox")
    one_xray()
    assert wait_until(lambda: client_http() == B, timeout=15)


def test_wipe_stops_xray_and_removes_its_files():
    """紧急清除：Xray 停下，它的配置和日志都删掉"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    one_xray()
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert wait_until(lambda: not xray_pids(), timeout=5)
    for name in ("xray.json", "xray.next.json", "xray.log"):
        assert not (PRIVD_RUN / name).exists(), name


def test_switch_between_xray_and_engine_lines():
    """在交给 Xray 的线路和隧道程序自己的线路之间切换：每次都通，网站看到 VPS-B"""
    with_l7()
    for line in ("l7-vless-xhttp-h2", "c2", "l7-vless-xhttp-h2", "c3"):
        sim("switch-line", line)
        assert wait_until(lambda: client_http() == B, timeout=10), line
    assert privd_status()["state"] == "protected"


def test_xray_uid_reaches_only_its_entries():
    """路由器上 uid 1002（Xray 的用户）只能连 xr_entry 里的第一跳：网站、VPS-B 上的 Xray（第二跳，由隧道经第一跳去连）、
    本机的 Clash API 和 DNS 都连不上"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    as_xray = ("setpriv", "--reuid=1002", "--regid=1002", "--clear-groups")
    with uplink_capture(allowed={(A, "tcp", 9480)}) as cap:
        assert ns("router", *as_xray, "python3", "-c", _CONNECT, A, "9480", "tcp").returncode == 0, "第一跳应该连得上"
        for host, port, proto in ((WEB, "80", "tcp"), (B, "9480", "tcp"), (A, "9480", "udp"),
                                  ("127.0.0.1", "9090", "tcp"), ("127.0.0.1", "24000", "tcp"),
                                  ("127.0.0.1", "53", "udp"), ("192.168.1.1", "53", "udp")):
            r = ns("router", *as_xray, "python3", "-c", _CONNECT, host, port, proto)
            assert r.returncode != 0, (host, port, proto, r.stdout)
            # 源端口绑在 Xray 的入站端口段里（20000–22999）：回环上只认连接跟踪里回复方向的包，主动连出去照样不行
            sport = str(22900 + secrets.randbelow(90))
            r = ns("router", *as_xray, "python3", "-c", _CONNECT, host, port, proto, sport)
            assert r.returncode != 0, (host, port, proto, sport, r.stdout)
        # 回环 VLESS 入站那段端口只放 TCP：Xray 在这段端口上自己开 UDP、自己发过去，建不起连接跟踪的状态，
        # 也就借不到"回复方向"的放行
        port = str(23900 + secrets.randbelow(90))
        r = ns("router", *as_xray, "python3", "-c", _SELF_UDP, port)
        assert r.returncode != 0, (port, r.stdout)
    assert_no_leak(cap)


# 连 host:port（tcp：建立连接；udp：发一个 DNS 查询、等回答），可以指定源端口。成功时退出码 0
_CONNECT = """
import socket, sys
host, port, proto = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
s.settimeout(3)
if len(sys.argv) > 4:
    s.bind(("0.0.0.0" if not host.startswith("127.") else "127.0.0.1", int(sys.argv[4])))
if proto == "tcp":
    s.connect((host, port))
else:
    s.sendto(bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001"), (host, port))
    s.recvfrom(2048)
print("connected")
"""

# 以 Xray 的用户在 127.0.0.1:端口 上开一个 UDP 套接字，从另一个套接字发一个包过去，再从这个端口往回发一个。
# 任何一个方向收到了就退出码 0
_SELF_UDP = """
import socket, sys
port = int(sys.argv[1])
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r.bind(("127.0.0.1", port))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
for x in (r, s):
    x.settimeout(2)
def through(src, dst):
    try:
        src.sendto(b"x", dst.getsockname())
        dst.recvfrom(64)
        return True
    except OSError:
        return False
there, back = through(s, r), through(r, s)
print(there, back)
sys.exit(0 if there or back else 1)
"""


def test_xray_logs_keep_no_destinations():
    """经 Xray 的线路访问只有这一次才有的名字（成功的、不存在的）：出口的解析器看到了它（对照），设备的日志里
    （privd、隧道程序、Xray）都没有"""
    with_l7()
    sim("switch-line", "l7-vless-xhttp-h2")
    label = "xr" + secrets.token_hex(6)
    r = ns("client", "curl", "-sS", "-m", "6", f"http://{label}.site.test/", timeout=15)
    assert r.stdout.strip() == B, r.stdout + r.stderr
    ns("client", "curl", "-sS", "-m", "6", f"http://{label}.nx.test/", timeout=15)
    assert wait_until(lambda: label in (RUN_DIR / "dns-8888.log").read_text(errors="replace"), timeout=5), \
        "出口的解析器应该看到这个名字（对照）"
    for f in (RUN_DIR / "privd.log", PRIVD_RUN / "engine.log", PRIVD_RUN / "xray.log"):
        assert f.exists(), f
        assert label not in f.read_text(errors="replace"), f


# ---------------- 导入 ----------------

XHTTP_LINK = (f"vless://{VL}@{A}:9480?security=tls&sni=l1.test&alpn=h2&type=xhttp&path=%2Fxh&mode=auto"
              f"&pcs={L1_SHA256}#XH")
# 旧写法的 mKCP（v2rayN：type 是头的类型，path 是 seed），连旧版服务端
KCP_LEGACY_LINK = "vmess://" + base64.b64encode(json.dumps({
    "v": "2", "ps": "KCP-OLD", "add": A, "port": "9490", "id": VM, "aid": "0", "scy": "auto", "net": "kcp",
    "type": "wechat-video", "path": "kcp-old-seed", "tls": ""}).encode()).decode()
ENC_LINK = f"vless://{VL}@{A}:9487?encryption={ENCRYPTION}&flow=xtls-rprx-vision&security=none&type=tcp#ENC"
# v26.11.9 写法的 mKCP：`fm` 原样取自 VPS-A 上 9493 入站的 finalmask（mkcp-legacy，最后一层在最外面）
_FM = next(i for i in json.loads((SIM_DIR / "conf/xray-a.json").read_text())["inbounds"] if i["port"] == 9493)[
    "streamSettings"]["finalmask"]
FM_LINK = (f"vless://{VL}@{A}:9493?encryption={ENCRYPTION}&security=none&type=kcp"
           f"&fm={urllib.parse.quote(json.dumps(_FM), safe='')}#KCP-FM")


def test_import_xray_links_and_use_them():
    """分享链接导入交给 Xray 的节点（XHTTP + 证书哈希、旧写法的 mKCP、VLESS Encryption + Vision、v26.11.9 写法的
    mKCP）：逐个固定，上联口上只有发往 VPS-A 这几个端口的流量，网站看到 VPS-A"""
    r = ctl("import", "--apply", input="\n".join([XHTTP_LINK, KCP_LEGACY_LINK, ENC_LINK, FM_LINK]), check=False)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [("XH", "vless"), ("KCP-OLD", "vmess"),
                                                                 ("ENC", "vless"), ("KCP-FM", "vless")], p
    assert p["skipped"] == [], p
    sim("switch-line", p["chain"])
    allowed = {(A, "tcp", 9480), (A, "udp", 9490), (A, "tcp", 9487), (A, "udp", 9493)}
    for a in p["added"]:
        assert ctl("group-select", p["group"], a["id"])["ok"], a
        with uplink_capture(allowed=allowed) as cap:
            assert wait_until(lambda: client_http() == A, timeout=10), a["name"]
            assert client_udp() == A, a["name"]
        assert_no_leak(cap)
    nodes = {n["name"]: n for n in ctl("model")["model"]["nodes"]}
    assert nodes["KCP-OLD"]["transport"]["masks"] == [
        {"type": "header-wechat"}, {"type": "mkcp-aes128gcm", "password": "kcp-old-seed"}]
    # 节点里外层在前，和旧写法换算出来的一样
    assert nodes["KCP-FM"]["transport"]["masks"] == [
        {"type": "header-wechat"}, {"type": "mkcp-aes128gcm", "password": "kcp-fm-seed"}]
    assert nodes["XH"]["tls"]["cert_sha256"] == [L1_SHA256]


def test_import_skips_nodes_the_engines_refuse():
    """发现 93：订阅里混着写错的节点（Xray 不认的 XHTTP 选项、两个引擎都不认的 REALITY short_id 和公钥、TUIC 的 UUID）。
    两个引擎遇到一个这样的节点就拒绝整份配置，所以导入时逐个跳过、写明原因，好的节点照常导入、能用"""
    extra = urllib.parse.quote(json.dumps({"xPaddingPlacement": "nowhere"}))
    real = f"vless://{VL}@{A}:9483?security=reality&sni=www.site.test&fp=chrome&type=tcp&pbk="
    bad = [
        XHTTP_LINK.replace("#XH", f"&extra={extra}#BAD-XHTTP"),
        f"{real}{REALITY['public_key']}&sid=012#BAD-SID",
        f"{real}{REALITY['public_key']}&sid=0123456789abcdef01#LONG-SID",
        f"{real}abc&sid=01#BAD-PBK",
        f"tuic://not-a-uuid:pw@{A}:443?sni=a.example&alpn=h3#BAD-TUIC",
    ]
    r = ctl("import", "--apply", input="\n".join([*bad, XHTTP_LINK]), check=False)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [a["name"] for a in p["added"]] == ["XH"], p
    assert {s["name"]: s["reason"] for s in p["skipped"]} == {
        "BAD-XHTTP": "xhttp_option_unsupported:xPaddingPlacement", "BAD-SID": "credential_invalid",
        "LONG-SID": "credential_invalid", "BAD-PBK": "credential_invalid", "BAD-TUIC": "credential_invalid"}, p
    sim("switch-line", p["chain"])
    assert wait_until(lambda: client_http() == A, timeout=10)


def restart_privd(env: dict | None = None) -> None:
    pid = RUN_DIR / "privd.pid"
    if pid_alive(pid):
        os.kill(int(pid.read_text().strip()), signal.SIGKILL)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
    sim("start-privd", env=env)
    wait_state("protected", timeout=60)


def test_without_xray_its_nodes_are_skipped_and_refused():
    """设备上没有 Xray（privd 不带 --xray）：导入时跳过交给 Xray 的节点（xray_missing），别的照常导入；
    带这种节点的配置不能保存，原来的线路照常"""
    restart_privd({"SIM_NO_XRAY": "1"})
    try:
        plain = f"vless://{VL}@{A}:9450?security=none&type=tcp#VL-plain"
        r = ctl("import", input="\n".join([XHTTP_LINK, plain]), check=False)
        assert r["ok"], r
        p = r["import"]
        assert [a["name"] for a in p["added"]] == ["VL-plain"], p
        assert {s["name"]: s["reason"] for s in p["skipped"]} == {"XH": "xray_missing"}, p
        with pytest.raises(AssertionError, match="xray_missing"):
            with_l7({"vless-xhttp-h2": NODES["vless-xhttp-h2"]})
        assert privd_status()["state"] == "protected"
        assert client_http() == B
        assert not xray_pids()
    finally:
        restart_privd()
