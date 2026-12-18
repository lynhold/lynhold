"""经 CDN 中转加 ECH（L2，D117，DESIGN.md §9"经 CDN 中转加 ECH 的做法"）。

像 CDN 的节点：地址是 VPS-A 的 IP，端口 9451（sim/conf/vps-a.json 的 cdn-ech-in：VLESS + TLS + WebSocket，开着 ECH），
SNI 和 Host 是 hidden.cdn.test；证书是自签的（sim/conf/certs/cdn.test.crt，同时写 hidden.cdn.test 和 ECH 的公共名称
cdn-ech.test），节点里固定它。ECH 的密钥在 certs/cdn-ech.keys，对应的配置（certs/cdn-ech.configs）由 8.8.8.8 经
HTTPS 记录给出（sim.sh 把它放进 $RUN_DIR/https-rr/hidden.cdn.test，网站命名空间里的 fakenet.py 回答，测试改这个目录
马上生效）。

核对：真正的域名 hidden.cdn.test 在上联口的抓包里一次都不出现，外层 SNI 是 cdn-ech.test；配置导入时经隧道查到；
服务端换了密钥、设备上的配置过期时连接失败（sing-box 的服务端不给重试配置），抓包里同样没有真正的域名，
刷新以后恢复；查不到配置、REALITY 带
ECH、Hysteria2 带 ECH 的节点跳过并写明原因；单跳的线路提示 CDN 能看到目的地（D27）。
"""

import json
import os
import re
import signal
import subprocess
from pathlib import Path

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, RUN_DIR, SIM_DIR, assert_no_leak, client_http, ctl, pid_alive, privd_status, sim,
    uplink_capture, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
B = EXIT_MULTI
PORT = 9451
VL = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
CERT = (SIM_DIR / "conf/certs/cdn.test.crt").read_text()
# VPS-A 现在用的密钥对应的配置（ECHConfigList，base64）
CURRENT = "".join(line.strip() for line in (SIM_DIR / "conf/certs/cdn-ech.configs").read_text().splitlines()
                  if not line.startswith("-----"))
# 另一对密钥的配置，VPS-A 不认识：相当于服务端换了密钥以后设备上存的旧配置
OLD = "AEf+DQBDAAAgACDIrMtZFxq88n1Gooox64WGh2P5nj7u/Rwl9mslvqbpIgAMAAEAAQABAAIAAQADAAxjZG4tZWNoLnRlc3QAAA=="
HIDDEN = b"hidden.cdn.test"
PUBLIC = b"cdn-ech.test"
RR = RUN_DIR / "https-rr"
DNS_LOG = RUN_DIR / "dns-8888.log"
SINGBOX = os.environ.get("SINGBOX", str(SIM_DIR / "bin" / "mask-tunnel"))


def cdn_node(config: str) -> dict:
    return {"id": "n-cdn", "name": "CDN（ECH）", "addresses": [A], "port": PORT, "protocol": "vless", "uuid": VL,
            "tls": {"server_name": "hidden.cdn.test", "fingerprint": "chrome", "certificate": CERT,
                    "ech": {"config": config}},
            "transport": {"type": "ws", "path": "/cdn", "host": "hidden.cdn.test"}}


def with_cdn(config: str) -> None:
    """基线配置加上这个节点（群组 g-cdn）和两条线路：cdn（单跳）、cdn-b（这个节点 → VPS-B）"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["nodes"].append(cdn_node(config))
    m["groups"].append({"id": "g-cdn", "name": "CDN", "members": ["n-cdn"], "policy": "failover"})
    m["chains"].append({"id": "cdn", "name": "CDN", "hops": ["g-cdn"]})
    m["chains"].append({"id": "cdn-b", "name": "CDN → VPS-B", "hops": ["g-cdn", "g-exit"]})
    path = RUN_DIR / "l2-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path))
    assert r["ok"], r


def node_ech(node_id: str = "n-cdn") -> dict | None:
    n = next(n for n in ctl("model")["model"]["nodes"] if n["id"] == node_id)
    return (n.get("tls") or {}).get("ech")


def payloads(cap) -> bytes:
    """路由器发往这个节点端口的 TCP 内容"""
    from scapy.all import IP, TCP, Raw

    return b"".join(bytes(p[Raw].load) for p in cap.from_router()
                    if p.haslayer(IP) and p.haslayer(TCP) and p.haslayer(Raw) and p[TCP].dport == PORT)


def assert_name_hidden(*caps) -> None:
    """抓包文件的全部字节里（两个方向、所有帧）都没有真正的域名；路由器发往节点的内容里有公共名称（外层 SNI）"""
    for cap in caps:
        assert HIDDEN not in cap.path.read_bytes(), "真正的域名出现在上联口上"
    assert PUBLIC in b"".join(payloads(c) for c in caps), "ClientHello 的外层 SNI 应该是 ECH 配置里的公共名称"


def dns_mark() -> int:
    return len(DNS_LOG.read_text(errors="replace"))


def dns_since(mark: int) -> str:
    return DNS_LOG.read_text(errors="replace")[mark:]


def https_queries(text: str) -> list[str]:
    """dnsmasq 日志里 hidden.cdn.test 的 HTTPS 记录（类型 65）查询的来源"""
    return re.findall(r"query\[(?:HTTPS|type=65)\] hidden\.cdn\.test from ([0-9.]+)", text)


def test_ech_hides_the_real_name_and_cdn_last_hop_is_flagged():
    """配置里写好 ECH 的节点做第一跳：切换和访问的全程抓包，真正的域名一次都不出现，外层 SNI 是公共名称；
    运行时不查 DNS。单跳线路提示 CDN 能看到目的地（D27），后面再接一跳的线路没有这条提示"""
    with_cdn(CURRENT)
    issues = {c["id"]: {i["code"] for i in c["issues"]} for c in ctl("view")["view"]["chains"]}
    assert "cdn_sees_traffic" in issues["cdn"], issues["cdn"]
    assert "cdn_sees_traffic" not in issues["cdn-b"], issues["cdn-b"]
    nodes = {n["id"]: n for g in ctl("view")["view"]["groups"] for n in g["nodes"]}
    assert nodes["n-cdn"]["ech"] == "cdn-ech.test", nodes["n-cdn"]
    mark = dns_mark()
    allowed = {(A, "tcp", PORT)}
    with uplink_capture(allowed=allowed) as hello:
        sim("switch-line", "cdn")
    with uplink_capture(allowed=allowed) as cap:
        assert client_http() == A
    assert_no_leak(cap)
    with uplink_capture(allowed=allowed) as hello_b:
        sim("switch-line", "cdn-b")
    with uplink_capture(allowed=allowed) as cap_b:
        assert client_http() == B
    assert_no_leak(cap_b)
    assert_name_hidden(hello, cap, hello_b, cap_b)
    assert https_queries(dns_since(mark)) == [], "开着 ECH 的节点运行时不查 HTTPS 记录"


def test_import_fetches_the_ech_config_through_the_tunnel():
    """粘贴 sing-box 格式的节点（开着 ECH、没给配置，固定证书）：导入时经隧道查 HTTPS 记录，8.8.8.8 只看到出口 VPS-B；
    预览写明 ECH 的公共名称；存下的是查到的配置；切过去，真正的域名不出现"""
    out = [{"type": "vless", "tag": "CDN-ECH", "server": A, "server_port": PORT, "uuid": VL,
            "tls": {"enabled": True, "server_name": "hidden.cdn.test", "certificate": CERT,
                    "utls": {"enabled": True, "fingerprint": "firefox"}, "ech": {"enabled": True}},
            "transport": {"type": "ws", "path": "/cdn", "headers": {"Host": "hidden.cdn.test"}}}]
    mark = dns_mark()
    with uplink_capture() as during:
        r = ctl("import", "--apply", check=False, input=json.dumps({"outbounds": out}))
    assert_no_leak(during)
    assert HIDDEN not in during.path.read_bytes()
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["name"], a.get("ech")) for a in p["added"]] == [("CDN-ECH", "cdn-ech.test")], p
    sources = https_queries(dns_since(mark))
    assert sources and set(sources) <= {B}, dns_since(mark)
    node_id = p["added"][0]["id"]
    assert node_ech(node_id) == {"config": CURRENT}, node_ech(node_id)
    sim("switch-line", p["chain"])
    with uplink_capture(allowed={(A, "tcp", PORT)}) as cap:
        assert client_http() == A
    assert_no_leak(cap)
    assert_name_hidden(cap)


def test_share_links_skip_what_cannot_use_ech():
    """分享链接（预览）：ech 参数是"域名+DNS 服务器"的写法时经隧道查这个域名，链接里的 DNS 服务器不用；查不到配置的、
    REALITY 带 ECH 的、Hysteria2 带 ECH 的跳过，写明原因；开着 ECH 时不能用的指纹改成 chrome"""
    links = "\n".join([
        f"vless://{VL}@{A}:{PORT}?security=tls&sni=hidden.cdn.test&type=ws&host=hidden.cdn.test&path=%2Fcdn"
        "&fp=safari&ech=hidden.cdn.test+udp://1.1.1.1#ECH-OK",
        f"vless://{VL}@{A}:{PORT}?security=tls&sni=nothing.cdn.test&type=ws&path=%2Fcdn&ech=1#ECH-NONE",
        "vless://c278aae8-8cbe-4688-a79e-3e7786a7fe9e@198.51.100.10:443?security=reality&sni=www.site.test"
        "&pbk=Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE&sid=86569f7fe55c8725&fp=chrome&type=tcp"
        f"&ech={CURRENT.replace('+', '%2B').replace('/', '%2F').replace('=', '%3D')}#REALITY-ECH",
        "hysteria2://pw@198.51.100.10:8443/?sni=hy2.test&ech=1#HY2-ECH",
    ])
    mark = dns_mark()
    before = ctl("model")["model"]
    r = ctl("import", links, check=False)
    assert r["ok"], r
    p = r["import"]
    assert [(a["name"], a.get("ech")) for a in p["added"]] == [("ECH-OK", "cdn-ech.test")], p
    reasons = {s["name"]: s["reason"].split(":")[0] for s in p["skipped"]}
    assert reasons == {"ECH-NONE": "ech_config_unavailable", "REALITY-ECH": "reality_ech_conflict",
                       "HY2-ECH": "ech_unsupported"}, p["skipped"]
    assert ctl("model")["model"] == before, "预览不应该改配置"
    new = dns_since(mark)
    assert set(https_queries(new)) <= {B} and https_queries(new), new
    assert "1.1.1.1" not in new
    # 照常导入以后看指纹
    r = ctl("import", "--apply", links.splitlines()[0], check=False)
    assert r["ok"] and r["import"]["applied"], r
    n = next(n for n in ctl("model")["model"]["nodes"] if n["id"] == r["import"]["added"][0]["id"])
    assert n["tls"]["fingerprint"] == "chrome" and n["tls"]["ech"] == {"config": CURRENT, "query_name":
                                                                      "hidden.cdn.test"}, n["tls"]


def test_switching_to_a_line_with_a_stale_config_is_refused():
    """节点存的配置是服务端不认识的密钥的：切换到这条线路时健康检查不过，切换被拒绝、原来的线路照常；
    抓包里没有真正的域名"""
    with_cdn(OLD)
    allowed = {(A, "tcp", PORT), (A, "tcp", ENTRY[1]), (A, "udp", ENTRY[1])}
    with uplink_capture(allowed=allowed) as cap:
        r = ctl("switch-line", "cdn", check=False)
        assert r.get("ok") is False and "health_check_failed" in json.dumps(r), r
        assert client_http() == B
    assert_no_leak(cap)
    assert_name_hidden(cap)


def run_vpsa(conf: Path | None = None) -> None:
    """重启 VPS-A 的隧道程序：conf 是 None 时用 sim/conf/vps-a.json（sim.sh start-vps a），否则用这份配置；
    等 cdn-ech-in 的端口开起来"""
    pidf = RUN_DIR / "vpsa.pid"
    if pid_alive(pidf):
        os.kill(int(pidf.read_text().strip()), signal.SIGKILL)
        assert wait_until(lambda: not pid_alive(pidf), timeout=10)
    pidf.unlink(missing_ok=True)
    if conf is None:
        sim("start-vps", "a")
    else:
        with open(RUN_DIR / "vpsa.log", "ab") as log:
            subprocess.Popen(["ip", "netns", "exec", "ms-vpsa", "sh", "-c", 'echo $$ > "$1"; shift; exec "$@"', "sh",
                              str(pidf), SINGBOX, "run", "-c", str(conf), "-D", str(SIM_DIR / "conf")],
                             stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    assert wait_until(lambda: pid_alive(pidf), timeout=10)

    def listening():
        out = subprocess.run(["ip", "netns", "exec", "ms-vpsa", "ss", "-Hltn"], capture_output=True, text=True).stdout
        return f":{PORT} " in out

    assert wait_until(listening, timeout=10), "VPS-A 的 cdn-ech-in 没开"


def rotate_vpsa_keys() -> str:
    """VPS-A 换一对新的 ECH 密钥（像 CDN 定期换密钥），HTTPS 记录跟着换成新的配置。返回新的配置（base64）"""
    out = subprocess.run([SINGBOX, "generate", "ech-keypair", "cdn-ech.test"], capture_output=True, text=True,
                         check=True).stdout
    keys = re.search(r"-----BEGIN ECH KEYS-----.*?-----END ECH KEYS-----\n?", out, re.S).group(0)
    config = re.search(r"-----BEGIN ECH CONFIGS-----(.*?)-----END ECH CONFIGS-----", out, re.S).group(1)
    config = "".join(config.split())
    (RUN_DIR / "vpsa-ech-rotated.keys").write_text(keys)
    c = json.loads((SIM_DIR / "conf/vps-a.json").read_text())
    inbound = next(i for i in c["inbounds"] if i["tag"] == "cdn-ech-in")
    inbound["tls"]["ech"]["key_path"] = str(RUN_DIR / "vpsa-ech-rotated.keys")
    conf = RUN_DIR / "vps-a-ech-rotated.json"
    conf.write_text(json.dumps(c))
    run_vpsa(conf)
    (RR / "hidden.cdn.test").write_text(config)
    return config


def test_rotated_server_keys_fail_closed_and_the_refresh_recovers():
    """线路正在用的时候 VPS-A 换了 ECH 密钥（HTTPS 记录跟着换）：设备上存的配置过期，服务端拒绝 ECH，sing-box 的服务端
    不给重试配置，连接失败，断网保护中（line_down）；全程抓包里没有真正的域名。断网保护中粘贴带新配置的节点、导入后
    立即使用就通了（只有这一条线路时的办法）。换到别的线路，刷新 ECH 配置
    （和订阅的定时检查同一个入口，`~ech`），存下新的配置，切回来就通了。再刷新一次没有变化；HTTPS 记录没了，保留原来的配置"""
    with_cdn(CURRENT)
    allowed = {(A, "tcp", PORT)}
    sim("switch-line", "cdn")
    assert wait_until(lambda: client_http() == A, timeout=15)
    try:
        with uplink_capture(allowed=allowed | {(A, "tcp", ENTRY[1])}) as cap:
            new = rotate_vpsa_keys()

            def down():
                client_http(timeout=1)
                st = privd_status()
                return st["state"] == "fail_closed" and st
            st = wait_until(down, timeout=40, interval=0.5)
            assert st and st["reason"] == "line_down", privd_status()
            assert client_http(timeout=3) is None
        assert_no_leak(cap)
        assert_name_hidden(cap)
        assert new != CURRENT
        # 只有这一条线路时的办法：粘贴带新配置的节点，导入后立即使用（--use，和界面上一样：导入和改用新线路在同一个
        # 事务里，核对的是新线路，发现 46）。导入不用联网，断网保护中照样能导入
        out = [{"type": "vless", "tag": "CDN-NEW", "server": A, "server_port": PORT, "uuid": VL,
                "tls": {"enabled": True, "server_name": "hidden.cdn.test", "certificate": CERT,
                        "ech": {"enabled": True,
                                "config": f"-----BEGIN ECH CONFIGS-----\n{new}\n-----END ECH CONFIGS-----\n"}},
                "transport": {"type": "ws", "path": "/cdn", "headers": {"Host": "hidden.cdn.test"}}}]
        with uplink_capture(allowed=allowed) as cap:
            r = ctl("import", "--apply", "--use", check=False, input=json.dumps({"outbounds": out}))
            assert r["ok"] and r["import"]["applied"], r
            p = r["import"]
            assert [(a["name"], a.get("ech")) for a in p["added"]] == [("CDN-NEW", "cdn-ech.test")], p
            assert node_ech(p["added"][0]["id"]) == {"config": new}
            assert ctl("model")["model"]["exit_mode"]["active"] == p["chain"]
            assert wait_until(lambda: client_http() == A, timeout=30)
        assert_no_leak(cap)
        assert_name_hidden(cap)
        sim("switch-line", "c2")
        assert wait_until(lambda: client_http() == B, timeout=30)
        r = ctl("subscription-check", "~ech")
        assert r["ok"] and [(c["id"], c["outcome"]) for c in r["sub_check"]] == [("~ech", "applied")], r
        assert node_ech() == {"config": new}
        # 再查一次：没有变化
        r = ctl("subscription-check", "~ech")
        assert [(c["id"], c["outcome"]) for c in r["sub_check"]] == [("~ech", "unchanged")], r
        # 记录没了：保留原来的配置
        (RR / "hidden.cdn.test").unlink()
        r = ctl("subscription-check", "~ech")
        assert [(c["id"], c["outcome"], c["codes"]) for c in r["sub_check"]] == [
            ("~ech", "kept", ["ech_config_unavailable"])], r
        assert node_ech() == {"config": new}
        with uplink_capture(allowed=allowed) as hello:
            sim("switch-line", "cdn")
        with uplink_capture(allowed=allowed) as cap:
            assert client_http() == A
        assert_no_leak(cap)
        assert_name_hidden(hello, cap)
        # 订阅的列表里没有这个入口
        assert all((g["subscription"] or {}).get("id") != "~ech" for g in ctl("view")["view"]["groups"])
    finally:
        (RR / "hidden.cdn.test").write_text(CURRENT)
        run_vpsa()
