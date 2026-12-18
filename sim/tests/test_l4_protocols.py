"""第二批协议（L4，D120，DESIGN.md §9"第二批协议的做法"）：TUIC、AnyTLS、Hysteria v1、Snell、
Shadowsocks 的 simple-obfs、v2ray-plugin、ShadowTLS。

服务端在 VPS-A 上（sim/conf/vps-a.json，198.51.100.10 的 9460-9467 端口），证书是自签的 l1.test，节点里固定它。
simple-obfs、v2ray-plugin 的服务端是 Ubuntu 的 obfs-server、ss-v2ray-plugin（sim.sh 在 VPS-A 上启动）：插件收 TCP，
UDP 由同一端口上的 Shadowsocks 直接收。ShadowTLS 的握手服务器是 VPS-A 上 9443 的 TLS 服务（l1.test）。
每条线路都是"这个节点 → VPS-B"两跳。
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
VL = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
STLS_KEY = "c2ltLXNoYWRvd3Rscy0xNg=="


def stls(uot):
    return {"protocol": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": STLS_KEY,
            "shadow_tls": {"password": "stls-sim-password", "server_name": "l1.test", "certificate": CERT},
            **({"udp_over_tcp": uot} if uot else {})}


# 节点的协议部分、上联口上允许的 (协议, 端口)、ISP 在第一个包里能看到的特征（None：不查）
NODES = {
    "tuic": ({"protocol": "tuic", "uuid": VL, "password": "tuic-sim-password", "server_name": "l1.test",
              "congestion_control": "bbr", "certificate": CERT}, {("udp", 9460)}, None),
    "anytls": ({"protocol": "anytls", "password": "anytls-sim-password",
                "tls": {"server_name": "l1.test", "certificate": CERT}}, {("tcp", 9461)}, b"l1.test"),
    "shadowtls": (stls(2), {("tcp", 9462)}, b"l1.test"),
    "hysteria": ({"protocol": "hysteria", "auth": "hy1-sim-auth", "server_name": "l1.test", "obfs": "hy1-sim-obfs",
                  "certificate": CERT}, {("udp", 9463)}, None),
    # Snell v5 的服务端，客户端按 v4 连（D120）
    "snell4": ({"protocol": "snell", "version": 4, "psk": "snell-sim-psk-v5", "obfs": "http",
                "obfs_host": "www.bing.com"}, {("tcp", 9464)}, b"Host: www.bing.com"),
    "snell6": ({"protocol": "snell", "version": 6, "psk": "snell-sim-psk-v6"}, {("tcp", 9465)}, None),
    "ss-obfs": ({"protocol": "shadowsocks", "method": "aes-128-gcm", "password": "obfs-sim-password",
                 "plugin": {"type": "obfs", "mode": "http", "host": "www.bing.com"}},
                {("tcp", 9466), ("udp", 9466)}, b"Host: www.bing.com"),
    "ss-v2ray": ({"protocol": "shadowsocks", "method": "aes-128-gcm", "password": "v2-sim-password",
                  "plugin": {"type": "v2ray", "tls": True, "host": "l1.test", "path": "/ss", "certificate": CERT}},
                 {("tcp", 9467), ("udp", 9467)}, b"l1.test"),
}


def with_l4(extra: dict | None = None) -> dict:
    """基线配置加上每种协议一个节点（各自的群组），线路 l4-<名字>：这个节点 → VPS-B。返回 apply 的结果"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    for k, (proto, ports, _) in {**NODES, **(extra or {})}.items():
        port = min(p for _, p in ports)
        m["nodes"].append({"id": f"n4-{k}", "name": f"VPS-A（{k}）", "addresses": [A], "port": port, **proto})
        m["groups"].append({"id": f"g4-{k}", "name": k, "members": [f"n4-{k}"], "policy": "failover"})
        m["chains"].append({"id": f"l4-{k}", "name": k, "hops": [f"g4-{k}", "g-exit"]})
    path = RUN_DIR / "l4-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path))
    assert r["ok"], r
    return r


def _payloads(cap, l4):
    from scapy.all import IP, TCP, UDP, Raw

    layer = TCP if l4 == "tcp" else UDP
    for p in cap.from_router():
        if p.haslayer(IP) and p.haslayer(layer) and p.haslayer(Raw):
            yield p[layer].dport, bytes(p[Raw].load)


@pytest.mark.parametrize("key", list(NODES))
def test_l4_entry(key):
    """每种协议做第一跳：ISP 只看到发往 VPS-A 这个端口的流量；TCP 和 UDP 都经它到 VPS-B；
    内层的 HTTP 请求在上联口上看不到"""
    _, ports, mark = NODES[key]
    with_l4()
    with uplink_capture(allowed=set()) as hello:
        sim("switch-line", f"l4-{key}")
    with uplink_capture(allowed={(A, l4, p) for l4, p in ports}) as cap:
        assert client_http() == B
        assert client_udp() == B
    assert_no_leak(cap)
    seen = [(l4, d) for c in (hello, cap) for l4, _ in ports for p, d in _payloads(c, l4) if (l4, p) in ports]
    assert seen, "应该能看到发往入口的流量"
    blob = b"".join(d for _, d in seen)
    # 网站的 HTTP 请求（Host 头是网站的 IP）只在隧道里
    assert b"Host: 93.184.216.34" not in blob
    if mark is not None:
        assert mark in blob, f"上联口上应该看到 {mark!r}"


def test_shadowtls_without_udp_over_tcp_refuses_client_udp():
    """ShadowTLS 只有 TCP（D120、§8.5）：没开 UDP over TCP 的线路提示 chain_tcp_only，客户端的 UDP 被拒绝，
    TCP 照常；上联口上没有发往入口的 UDP"""
    with_l4({"shadowtls-noudp": (stls(None), {("tcp", 9462)}, None)})
    chains = {c["id"]: c for c in ctl("view")["view"]["chains"]}
    assert "chain_tcp_only" in {i["code"] for i in chains["l4-shadowtls-noudp"]["issues"]}
    assert "chain_tcp_only" not in {i["code"] for i in chains["l4-shadowtls"]["issues"]}
    sim("switch-line", "l4-shadowtls-noudp")
    with uplink_capture(allowed={(A, "tcp", 9462)}) as cap:
        assert client_http() == B
        assert client_udp() is None
    assert_no_leak(cap)


def test_l4_entry_hints():
    """第一跳提示（S1）：TUIC、带 simple-obfs 的 Shadowsocks 可识别；AnyTLS、ShadowTLS、混淆过的 Snell v4 不提示"""
    with_l4()
    chains = {c["id"]: c for c in ctl("view")["view"]["chains"]}
    codes = {k: {i["code"] for i in chains[f"l4-{k}"]["issues"]} for k in NODES}
    for k in ["tuic", "ss-obfs", "ss-v2ray"]:
        assert "entry_protocol_identifiable" in codes[k], (k, codes[k])
    for k in ["anytls", "shadowtls", "snell4", "snell6", "hysteria"]:
        assert "entry_protocol_identifiable" not in codes[k], (k, codes[k])


# ---------------- 经导入（privparse 沙箱 → 重新校验 → 预览 → 应用） ----------------

def _import(*args: str, input: str | None = None) -> dict:
    return ctl("import", *args, check=False, input=input)


def _ss_userinfo(method: str, password: str) -> str:
    return base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")


def test_share_links_preview():
    """分享链接：五种协议的链接、链接里的插件；TUIC v4、Hysteria 的 faketcp、Snell v2、kcptun 插件跳过并写明原因。
    预览列出协议和提示，不改配置"""
    links = "\n".join([
        f"tuic://{VL}:tuic-sim-password@{A}:9460?sni=l1.test&alpn=h3&congestion_control=bbr&allow_insecure=1#TU",
        f"tuic://tok@{A}:9460?token=tok#TU4",
        f"anytls://anytls-sim-password@{A}:9461?sni=l1.test&insecure=1#AT",
        f"hysteria://{A}:9463?protocol=udp&auth=hy1-sim-auth&peer=l1.test&upmbps=10&downmbps=50"
        f"&obfsParam=hy1-sim-obfs&insecure=1#HY",
        f"hysteria://{A}:9463?protocol=faketcp&auth=x&peer=l1.test#HYF",
        f"snell://snell-sim-psk-v5@{A}:9464?version=5&obfs=http&obfs-host=www.bing.com#SN",
        f"snell://snell-sim-psk-v5@{A}:9464?version=2#SN2",
        f"ss://{_ss_userinfo('aes-128-gcm', 'obfs-sim-password')}@{A}:9466"
        "?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.bing.com#OB",
        f"ss://{_ss_userinfo('aes-128-gcm', 'x')}@{A}:9466?plugin=kcptun%3Bkey%3Dx#KC",
    ])
    before = ctl("model")["model"]
    r = _import(links)
    assert r["ok"], r
    p = r["import"]
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [
        ("TU", "tuic"), ("AT", "anytls"), ("HY", "hysteria"), ("SN", "snell"), ("OB", "shadowsocks")], p
    reasons = {s["name"]: s["reason"] for s in p["skipped"]}
    assert reasons["TU4"] == "tuic_v4_unsupported", reasons
    assert reasons["HYF"].startswith("hy1_protocol_unsupported"), reasons
    assert reasons["SN2"].startswith("snell_version_unsupported"), reasons
    assert reasons["KC"] == "ss_plugin_unsupported:kcptun", reasons
    assert {"tls_insecure", "single_hop_sees_both"} <= {i["code"] for i in p["issues"]}, p["issues"]
    assert ctl("model")["model"] == before, "预览不应该改配置"


def _members_carry_traffic(p: dict, allowed: set) -> None:
    """导入建的群组里逐个固定每个节点：上联口上只有发往 VPS-A 这些端口的流量，TCP 和 UDP 都到 VPS-A"""
    sim("switch-line", p["chain"])
    for a in p["added"]:
        assert ctl("group-select", p["group"], a["id"])["ok"], a
        with uplink_capture(allowed=allowed) as cap:
            assert client_http() == A, a["name"]
            assert client_udp() == A, a["name"]
        assert_no_leak(cap)


def test_pasted_singbox_config_imports_every_l4_kind_and_carries_traffic():
    """粘贴 sing-box 格式的配置（能带固定的证书）：八种节点都导入（shadowtls 和经它的 shadowsocks 合成一个节点），
    逐个固定，都能用"""
    tls = {"enabled": True, "server_name": "l1.test", "certificate": CERT}
    cert_raw = "".join(ln for ln in CERT.splitlines() if not ln.startswith("-----")).replace("=", "\\=")
    out = [
        {"type": "tuic", "tag": "TU", "server": A, "server_port": 9460, "uuid": VL, "password": "tuic-sim-password",
         "congestion_control": "bbr", "tls": {**tls, "alpn": ["h3"]}},
        {"type": "anytls", "tag": "AT", "server": A, "server_port": 9461, "password": "anytls-sim-password",
         "tls": tls},
        {"type": "hysteria", "tag": "HY", "server": A, "server_port": 9463, "auth_str": "hy1-sim-auth",
         "obfs": "hy1-sim-obfs", "up_mbps": 10, "down_mbps": 50, "tls": {**tls, "alpn": ["hysteria"]}},
        {"type": "snell", "tag": "SN4", "server": A, "server_port": 9464, "version": 4, "psk": "snell-sim-psk-v5",
         "obfs_mode": "http", "obfs_host": "www.bing.com"},
        {"type": "snell", "tag": "SN6", "server": A, "server_port": 9465, "version": 6, "psk": "snell-sim-psk-v6"},
        {"type": "shadowsocks", "tag": "OB", "server": A, "server_port": 9466, "method": "aes-128-gcm",
         "password": "obfs-sim-password", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=www.bing.com"},
        {"type": "shadowsocks", "tag": "V2", "server": A, "server_port": 9467, "method": "aes-128-gcm",
         "password": "v2-sim-password", "plugin": "v2ray-plugin",
         "plugin_opts": f"tls;host=l1.test;path=/ss;certRaw={cert_raw}"},
        {"type": "shadowsocks", "tag": "ST", "method": "2022-blake3-aes-128-gcm", "password": STLS_KEY,
         "detour": "ST-tls", "udp_over_tcp": True},
        {"type": "shadowtls", "tag": "ST-tls", "server": A, "server_port": 9462, "version": 3,
         "password": "stls-sim-password", "tls": {**tls, "utls": {"enabled": True, "fingerprint": "chrome"}}},
    ]
    r = _import("--apply", input=json.dumps({"outbounds": out}))
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [
        ("TU", "tuic"), ("AT", "anytls"), ("HY", "hysteria"), ("SN4", "snell"), ("SN6", "snell"),
        ("OB", "shadowsocks"), ("V2", "shadowsocks"), ("ST", "shadowsocks")], p
    assert p["skipped"] == [], p
    ports = {(A, "udp", 9460), (A, "tcp", 9461), (A, "udp", 9463), (A, "tcp", 9464), (A, "tcp", 9465),
             (A, "tcp", 9466), (A, "udp", 9466), (A, "tcp", 9467), (A, "udp", 9467), (A, "tcp", 9462)}
    _members_carry_traffic(p, ports)


def test_clash_config_imports_l4_kinds_and_carries_traffic():
    """Clash（mihomo）格式：TUIC、AnyTLS、Hysteria 不能固定证书，用 skip-cert-verify（提示 tls_insecure）；
    Snell v4 的 obfs-opts、Shadowsocks 的 simple-obfs。逐个固定，都能用"""
    yaml = f"""
proxies:
  - {{name: TU, type: tuic, server: {A}, port: 9460, uuid: {VL}, password: tuic-sim-password, sni: l1.test,
      alpn: [h3], congestion-controller: bbr, skip-cert-verify: true}}
  - {{name: AT, type: anytls, server: {A}, port: 9461, password: anytls-sim-password, sni: l1.test,
      skip-cert-verify: true}}
  - {{name: HY, type: hysteria, server: {A}, port: 9463, auth-str: hy1-sim-auth, obfs: hy1-sim-obfs,
      up: "10 Mbps", down: "50 Mbps", sni: l1.test, alpn: [hysteria], skip-cert-verify: true}}
  - {{name: SN, type: snell, server: {A}, port: 9464, psk: snell-sim-psk-v5, version: 4,
      obfs-opts: {{mode: http, host: www.bing.com}}}}
  - {{name: OB, type: ss, server: {A}, port: 9466, cipher: aes-128-gcm, password: obfs-sim-password,
      plugin: obfs, plugin-opts: {{mode: http, host: www.bing.com}}}}
"""
    r = _import("--apply", input=yaml)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [
        ("TU", "tuic"), ("AT", "anytls"), ("HY", "hysteria"), ("SN", "snell"), ("OB", "shadowsocks")], p
    assert "tls_insecure" in {i["code"] for i in p["issues"]}, p["issues"]
    ports = {(A, "udp", 9460), (A, "tcp", 9461), (A, "udp", 9463), (A, "tcp", 9464), (A, "tcp", 9466),
             (A, "udp", 9466)}
    _members_carry_traffic(p, ports)
