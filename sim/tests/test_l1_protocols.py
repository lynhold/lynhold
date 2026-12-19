"""第一批协议（L1，D116，DESIGN.md §9"第一批协议的做法"）：Trojan、VMess、VLESS 和它们的传输。

服务端在 VPS-A 上（sim/conf/vps-a.json，198.51.100.10 的 9443-9449 端口；9494 是同一台上的
Xray，sim/conf/xray-a.json），证书是自签的 l1.test
（sim/conf/certs/l1.test.crt），节点里固定这张证书（tls.certificate）。每条线路都是"这个节点 → VPS-B"两跳。
另有一条 REALITY → VPS-B 上的 Trojan + WebSocket（sim/conf/vps-b.json），Trojan 做最后一跳。
"""

import base64
import json

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, RUN_DIR, SIM_DIR, assert_no_leak, client_http, client_udp, ctl, sim, uplink_capture,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
B = EXIT_MULTI
CERT = (SIM_DIR / "conf/certs/l1.test.crt").read_text()
TLS = {"server_name": "l1.test", "certificate": CERT}
# VPS-A 上 VLESS + WebSocket 的服务端 ALPN 里有 h2（经 CDN 时常见）；节点照抄链接里常见的 "h2,http/1.1"，
# 隧道程序的配置里不写它（WebSocket 只能走 http/1.1，D116）
TLS_ALPN = {**TLS, "alpn": ["h2", "http/1.1"]}
VL = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
VM = "0b7d5e43-91c2-4f6a-b8e1-2d3c4b5a6978"

# 节点的协议部分、VPS-A 上的端口、ISP 在 ClientHello 里看到的 SNI（None：没有 TLS）
NODES = {
    "trojan-tcp": ({"protocol": "trojan", "password": "trojan-sim-password", "tls": TLS}, 9443, b"l1.test"),
    "vless-ws-ed": ({"protocol": "vless", "uuid": VL, "tls": TLS_ALPN,
                     "transport": {"type": "ws", "path": "/vl", "early_data": 2048}}, 9444, b"l1.test"),
    "vmess-ws": ({"protocol": "vmess", "uuid": VM, "transport": {"type": "ws", "path": "/vm"}}, 9445, None),
    # 服务端是 VPS-A 上的 Xray，其余的是 sing-box。加密方式不写（auto）：带 TLS 时 sing-box 的 auto 是 zero，
    # 新版的 Xray 服务端不认（发现 102）
    "vmess-ws-tls": ({"protocol": "vmess", "uuid": VM, "tls": TLS, "transport": {"type": "ws", "path": "/vx"}}, 9494,
                     b"l1.test"),
    "vless-grpc": ({"protocol": "vless", "uuid": VL, "tls": TLS,
                    "transport": {"type": "grpc", "service_name": "l1grpc"}}, 9446, b"l1.test"),
    "trojan-httpupgrade": ({"protocol": "trojan", "password": "trojan-sim-password", "tls": TLS,
                            "transport": {"type": "httpupgrade", "path": "/up"}}, 9447, b"l1.test"),
    "reality-grpc": ({"protocol": "vless-reality", "uuid": "c278aae8-8cbe-4688-a79e-3e7786a7fe9e",
                      "server_name": "www.site.test", "public_key": "Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE",
                      "short_id": "86569f7fe55c8725", "transport": {"type": "grpc", "service_name": "rg"}},
                     9448, b"www.site.test"),
    "vless-vision": ({"protocol": "vless", "uuid": VL, "flow": "xtls-rprx-vision", "tls": TLS}, 9449, b"l1.test"),
}

# VPS-B 上的 Trojan + WebSocket，做 REALITY 后面的最后一跳
TROJAN_EXIT = {"id": "vpsb-trojan", "name": "VPS-B（Trojan）", "addresses": [B], "port": 9443, "protocol": "trojan",
               "password": "trojan-sim-password-b", "tls": TLS, "transport": {"type": "ws", "path": "/tb"}}


def with_l1() -> dict:
    """基线配置加上每种协议一个节点（各自的群组），线路 l1-<名字>：这个节点 → VPS-B；再加 REALITY → Trojan。
    返回 apply 的结果"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    for k, (proto, port, _) in NODES.items():
        m["nodes"].append({"id": f"n-{k}", "name": f"VPS-A（{k}）", "addresses": [A], "port": port, **proto})
        m["groups"].append({"id": f"g-{k}", "name": k, "members": [f"n-{k}"], "policy": "failover"})
        m["chains"].append({"id": f"l1-{k}", "name": k, "hops": [f"g-{k}", "g-exit"]})
    m["nodes"].append(TROJAN_EXIT)
    m["groups"].append({"id": "g-exit-trojan", "name": "出口（Trojan）", "members": ["vpsb-trojan"],
                        "policy": "failover"})
    m["chains"].append({"id": "l1-exit-trojan", "name": "REALITY → Trojan",
                        "hops": ["g-entry-reality", "g-exit-trojan"]})
    path = RUN_DIR / "l1-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path))
    assert r["ok"], r
    return r


def _tcp_payloads(cap):
    from scapy.all import IP, TCP, Raw

    for p in cap.from_router():
        if p.haslayer(IP) and p.haslayer(TCP) and p.haslayer(Raw):
            yield p[TCP].dport, bytes(p[Raw].load)


@pytest.mark.parametrize("key", list(NODES))
def test_l1_entry(key):
    """每种协议做第一跳：ISP 只看到发往 VPS-A 这个端口的 TCP；TCP 和 UDP 都经它到 VPS-B；
    内层的 HTTP 请求在上联口上看不到"""
    _, port, sni = NODES[key]
    with_l1()
    # 切换线路时就可能连上入口：gRPC 把之后的请求都放进这一条连接（HTTP/2），ClientHello 只在这时出现。
    # 这一段也抓下来，只用来看 SNI 和握手；切换时旧线路的连接要收尾，不在这里查泄漏
    with uplink_capture(allowed=set()) as hello:
        sim("switch-line", f"l1-{key}")
    with uplink_capture(allowed={(A, "tcp", port)}) as cap:
        assert client_http() == B
        assert client_udp() == B
    assert_no_leak(cap)
    payloads = [d for p, d in _tcp_payloads(cap) if p == port]
    assert payloads, "应该能看到发往入口的连接"
    blob = b"".join([d for p, d in _tcp_payloads(hello) if p == port] + payloads)
    # 网站的 HTTP 请求（Host 头是网站的 IP）只在隧道里
    assert b"Host: 93.184.216.34" not in blob
    if sni is not None:
        assert sni in blob, "ClientHello 里的 SNI"
    else:
        # 不带 TLS 的 VMess + WebSocket：握手是明文的 HTTP，路径看得到（所以检查提示第一跳可识别，S1）；
        # 内容靠 VMess 自己加密
        assert b"GET /vm HTTP/1.1" in blob


def test_vmess_without_tls_entry_is_flagged():
    """不带 TLS 的 VMess 做第一跳：检查提示协议可识别（S1），照样能保存"""
    with_l1()
    chains = {c["id"]: c for c in ctl("view")["view"]["chains"]}
    codes = {i["code"] for i in chains["l1-vmess-ws"]["issues"]}
    assert "entry_protocol_identifiable" in codes, chains["l1-vmess-ws"]
    # 第一跳带 TLS 的线路没有这条提示
    assert "entry_protocol_identifiable" not in {i["code"] for i in chains["l1-trojan-tcp"]["issues"]}


def test_trojan_as_the_last_hop():
    """REALITY → VPS-B 上的 Trojan + WebSocket：上联口上只有发往 VPS-A:443 的 TLS，网站看到的是 VPS-B"""
    with_l1()
    sim("switch-line", "l1-exit-trojan")
    with uplink_capture(allowed={(A, "tcp", 443)}) as cap:
        assert client_http() == B
        assert client_udp() == B
    assert_no_leak(cap)
    assert not any(b"l1.test" in d for _, d in _tcp_payloads(cap)), "最后一跳的 TLS 在第一跳的隧道里"


# ---------------- 经导入（privparse 沙箱 → 重新校验 → 预览 → 应用） ----------------

def _import(*args: str, input: str | None = None) -> dict:
    return ctl("import", *args, check=False, input=input)


def test_share_links_preview_names_plaintext_and_insecure():
    """分享链接：带 TLS 的 VLESS + WebSocket（不校验证书）、不带 TLS 的 VLESS 和 VMess。预览列出三种协议，
    提示整条线路是明文、第一跳可识别、不校验证书；预览不改配置"""
    vmess = {"v": "2", "ps": "VM", "add": A, "port": "9445", "id": VM, "aid": "0", "scy": "auto", "net": "ws",
             "path": "/vm", "tls": ""}
    links = "\n".join([
        f"vless://{VL}@{A}:9444?security=tls&sni=l1.test&type=ws&path=%2Fvl%3Fed%3D2048&allowInsecure=1#VL-WS",
        f"vless://{VL}@{A}:9450?security=none&type=tcp#VL-plain",
        "vmess://" + base64.b64encode(json.dumps(vmess).encode()).decode(),
    ])
    before = ctl("model")["model"]
    r = _import(links)
    assert r["ok"], r
    p = r["import"]
    assert sorted(a["protocol"] for a in p["added"]) == ["vless", "vless", "vmess"], p
    codes = {i["code"] for i in p["issues"]}
    assert {"chain_plaintext_all", "entry_protocol_identifiable", "tls_insecure"} <= codes, codes
    assert ctl("model")["model"] == before, "预览不应该改配置"


def test_pasted_singbox_config_imports_every_l1_kind_and_carries_traffic():
    """粘贴 sing-box 格式的配置（能带固定的证书）：七种节点都导入，建群组和单跳线路；切过去，
    上联口上只有发往 VPS-A 这几个端口的 TCP，网站看到 VPS-A"""
    tls = {"enabled": True, "server_name": "l1.test", "certificate": CERT}
    out = [
        {"type": "trojan", "tag": "T-TCP", "server": A, "server_port": 9443, "password": "trojan-sim-password",
         "tls": tls},
        {"type": "vless", "tag": "VL-WS", "server": A, "server_port": 9444, "uuid": VL,
         "tls": {**tls, "alpn": ["h2", "http/1.1"]},
         "transport": {"type": "ws", "path": "/vl", "max_early_data": 2048,
                       "early_data_header_name": "Sec-WebSocket-Protocol"}},
        {"type": "vmess", "tag": "VM-WS", "server": A, "server_port": 9445, "uuid": VM, "security": "auto",
         "transport": {"type": "ws", "path": "/vm"}},
        {"type": "vless", "tag": "VL-gRPC", "server": A, "server_port": 9446, "uuid": VL, "tls": tls,
         "transport": {"type": "grpc", "service_name": "l1grpc"}},
        {"type": "trojan", "tag": "T-UP", "server": A, "server_port": 9447, "password": "trojan-sim-password",
         "tls": tls, "transport": {"type": "httpupgrade", "path": "/up"}},
        {"type": "vless", "tag": "R-gRPC", "server": A, "server_port": 9448,
         "uuid": "c278aae8-8cbe-4688-a79e-3e7786a7fe9e",
         "tls": {"enabled": True, "server_name": "www.site.test",
                 "utls": {"enabled": True, "fingerprint": "chrome"},
                 "reality": {"enabled": True, "public_key": "Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE",
                             "short_id": "86569f7fe55c8725"}},
         "transport": {"type": "grpc", "service_name": "rg"}},
        {"type": "vless", "tag": "VL-Vision", "server": A, "server_port": 9449, "uuid": VL,
         "flow": "xtls-rprx-vision", "tls": tls},
    ]
    r = _import("--apply", input=json.dumps({"outbounds": out}))
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [a["name"] for a in p["added"]] == [o["tag"] for o in out], p
    assert p["skipped"] == [], p
    ports = {(A, "tcp", port) for port in range(9443, 9450)}
    sim("switch-line", p["chain"])
    with uplink_capture(allowed=ports) as cap:
        assert client_http() == A
        assert client_udp() == A
    assert_no_leak(cap)
