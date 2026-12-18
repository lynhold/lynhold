"""第三批协议（L9，D121、D122，DESIGN.md §9"第三批协议的做法"）：OpenVPN、OpenConnect（AnyConnect），
只能放在第 2 跳及以后的 SOCKS5、HTTP、SSH。

服务端（sim.sh 的 start_l9_world，证书、密钥、口令每次 up 时重新生成，放在 RUN_DIR/l9）：
- VPS-A 198.51.100.10（名字 vpn.l9.test）：OpenVPN UDP 1194（客户端证书、tls-crypt、`comp-lzo no`），OpenVPN TCP 1195
  （账号 alice、tls-auth、`compress stub-v2`），OpenVPN UDP 1197（客户端证书、tls-crypt-v2、只用 AES-256-CBC 和 SHA256），
  ocserv TCP/UDP 4443（开着 TLS 1.3）和 4444（默认设置），账号 bob、自签证书 vpn.l9.test。VPS-A 自己转发、做地址转换，网站看到
  VPS-A。三个 OpenVPN 都不开 duplicate-cn（同一个身份的新会话把旧的挤下线），ocserv 的 max-same-clients 是 1
- VPS-B 192.0.2.20：sshd 22（只接密钥），SOCKS5 1080、HTTP 8080（sim/conf/vps-b.json 的入站，带账号）
"""

import contextlib
import json
import re
import subprocess
import time

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, RUN_DIR, assert_no_leak, client_http, client_udp, ctl, ns, sim, uplink_capture, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
B = EXIT_MULTI
L9 = RUN_DIR / "l9"
SS = {(A, "tcp", ENTRY[1]), (A, "udp", ENTRY[1])}


def _f(name: str) -> str:
    return (L9 / name).read_text()


def _block(tag: str, body: str) -> str:
    return f"<{tag}>\n{body.strip()}\n</{tag}>\n"


def udp_ovpn() -> str:
    """客户端证书、tls-crypt、UDP 的 .ovpn（像服务商给的那样，证书都内嵌）"""
    return ("client\ndev tun\nproto udp\nremote 198.51.100.10 1194\nremote-cert-tls server\nnobind\ncomp-lzo no\n"
            "verb 3\n" + _block("ca", _f("ca.crt")) + _block("cert", _f("client.crt")) + _block("key", _f("client.key"))
            + _block("tls-crypt", _f("tc.key")))


def tcp_ovpn() -> str:
    """账号、tls-auth、TCP 的 .ovpn：第一个入口（1196）没有服务、第二个（1195）才是；第三个是别的主机（导入时跳过）"""
    return ("client\ndev tun\nremote 198.51.100.10 1196 tcp-client\nremote 198.51.100.10 1195 tcp-client\n"
            "remote 192.0.2.20 1195 tcp-client\nremote-random\nremote-cert-tls server\nauth-user-pass\n"
            "compress stub-v2\nkey-direction 1\n" + _block("ca", _f("ca.crt")) + _block("tls-auth", _f("ta.key")))


def v2_ovpn() -> str:
    """服务器写成名字、tls-crypt-v2、只用 AES-256-CBC 和 SHA256 的 .ovpn"""
    return ("client\ndev tun\nproto udp\nremote vpn.l9.test 1197\nremote-cert-tls server\nnobind\n"
            "data-ciphers AES-256-CBC\ncipher AES-256-CBC\nauth SHA256\n" + _block("ca", _f("ca.crt"))
            + _block("cert", _f("client.crt")) + _block("key", _f("client.key"))
            + _block("tls-crypt-v2", _f("tc2-client.key")))


def _secrets_absent(*secrets: str) -> None:
    """机密不在视图里，也不在 privd 的日志里"""
    view = json.dumps(ctl("view"))
    log = (RUN_DIR / "privd.log").read_text(errors="replace")
    for x in secrets:
        assert x and x not in view and x not in log, x[:12]


def _name_not_logged(*names: str) -> None:
    """域名不进 privd 的日志（日志隐私）"""
    log = (RUN_DIR / "privd.log").read_text(errors="replace")
    for x in names:
        assert x not in log, x


def _key_body(pem: str) -> str:
    """PEM 里密钥本身最长的一行（去掉 ----- 开头的首尾行和注释）"""
    return max((ln for ln in pem.strip().splitlines() if ln and not ln.startswith(("-----", "#"))), key=len)


@contextlib.contextmanager
def _vpsa_drop(rule: str):
    """VPS-A 上丢掉某些进来的包，没有任何回应（被过滤的网络）"""
    nft = ["ip", "netns", "exec", "ms-vpsa", "nft"]
    subprocess.run([*nft, "add", "table", "inet", "l9drop"], check=True)
    subprocess.run([*nft, "add", "chain", "inet", "l9drop", "in", "{ type filter hook input priority 0; }"], check=True)
    subprocess.run([*nft, "add", "rule", "inet", "l9drop", "in", *rule.split(), "drop"], check=True)
    try:
        yield
    finally:
        subprocess.run([*nft, "delete", "table", "inet", "l9drop"], check=False)


def _switch_then_only(chain: str, allowed: set, udp: bool = True) -> None:
    """切换到 chain：切换期间旧线路（基线 c2，入口 VPS-A 8388）上正在收尾的隧道流量也可能出现，允许新旧两个入口；
    切换以后上联口上只有新线路的入口，网页（和 UDP）从 VPS-A 出去"""
    with uplink_capture(allowed=allowed | SS) as sw:
        sim("switch-line", chain)
    assert_no_leak(sw)
    # 切换完成以后旧入口已经不在白名单里：之后发往它的包出不了上联口，8388 只可能在切换期间出现
    entry = ns("router", "nft", "list", "set", "inet", "guard", "sb_entry", check=True).stdout
    assert f"{A} . tcp . 8388" not in entry and f"{A} . udp . 8388" not in entry, entry
    with uplink_capture(allowed=allowed) as cap:
        assert client_http() == A
        if udp:
            assert client_udp() == A
    assert_no_leak(cap)


def _import(*args: str, input: str | None = None) -> dict:
    return ctl("import", *args, check=False, input=input)


def _issues(chain: str) -> set[str]:
    return {i["code"] for c in ctl("view")["view"]["chains"] if c["id"] == chain for i in c["issues"]}


def ovpn_clients(status: str) -> list[str]:
    """OpenVPN 状态文件（--status-version 2，每秒写一次）里的会话：每行 CLIENT_LIST 的通用名"""
    text = (L9 / status).read_text(errors="replace")
    return [ln.split(",")[1] for ln in text.splitlines() if ln.startswith("CLIENT_LIST,")]


def oc_users(oc: str) -> list[tuple[str, str]]:
    """ocserv 上已连上的会话：(用户名, DTLS 的算法；没有 DTLS 时是空的)"""
    r = subprocess.run(["occtl", "-s", str(L9 / f"occtl-{oc}.sock"), "-j", "show", "users"],
                       capture_output=True, text=True, timeout=10, check=False)
    assert r.returncode == 0, r.stderr
    return [(u.get("Username"), u.get("DTLS cipher", "")) for u in json.loads(r.stdout or "[]")
            if u.get("State") == "connected"]


def oc_pin() -> str:
    """ocserv 自签证书的公钥指纹（pin-sha256:<base64>，和 openconnect --servercert 一样）"""
    r = subprocess.run(
        ["sh", "-c", f"openssl x509 -in {L9}/oc.crt -pubkey -noout | openssl pkey -pubin -outform der"
                     " | openssl dgst -sha256 -binary | base64"],
        capture_output=True, text=True, check=True)
    return "pin-sha256:" + r.stdout.strip()


def _session_stays_single(count) -> None:
    """切换过去以后同一个账号只有一个会话，过一会儿仍然只有一个（没有两个端点互相挤）"""
    assert wait_until(lambda: count() == 1, timeout=10), count()
    for _ in range(6):
        assert count() == 1, count()
        time.sleep(1)


def test_openvpn_udp_certificate_line():
    """客户端证书的 .ovpn（UDP）：导入、切换过去，上联口只有发往 VPS-A 1194 的 UDP；TCP 和 UDP 都经它出去；
    服务器上只有一个会话。OpenVPN 的特征明显，提示可识别"""
    r = _import("--apply", "--name", "ovpn-udp", input=udp_ovpn())
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [(A, "openvpn")], p
    assert p["skipped"] == [], p
    assert {"entry_protocol_identifiable", "single_hop_sees_both"} <= _issues(p["chain"])
    _switch_then_only(p["chain"], {(A, "udp", 1194)})
    _session_stays_single(lambda: len(ovpn_clients("ovpn-udp.status")))
    assert ovpn_clients("ovpn-udp.status") == ["client"]


def test_openvpn_account_line_needs_account_and_tries_next_entry():
    """要账号的 .ovpn（TCP、tls-auth、compress stub-v2）：没填账号时不导入并写明原因；别的主机的 remote 跳过。
    填了账号：一个节点，入口按 .ovpn 的顺序（1196 连不上，换 1195）；上联口只有发往这两个入口的 TCP；
    客户端的 UDP 也经它（OpenVPN 隧道里承载）；服务器上只有一个 alice 的会话"""
    r = _import(input=tcp_ovpn())
    assert not r["ok"] and r["error"] == "no_usable_nodes", r
    reasons = {s["reason"] for s in r["skipped"]}
    assert {"ovpn_credentials_required", "ovpn_remote_unused"} <= reasons, r
    account = f"alice\n{_f('ovpn-password')}\n"
    r = _import("--apply", "--account", "--name", "ovpn-tcp", tcp_ovpn(), input=account)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [(A, "openvpn")], p
    _switch_then_only(p["chain"], {(A, "tcp", 1196), (A, "tcp", 1195)})
    _session_stays_single(lambda: len(ovpn_clients("ovpn-tcp.status")))
    assert ovpn_clients("ovpn-tcp.status") == ["alice"]
    # 账号、tls-auth 的密钥是机密：不进视图和日志
    _secrets_absent(_f("ovpn-password"), _key_body(_f("ta.key")))


def test_openvpn_wrong_password_rolls_back():
    """账号错了：切换过去健康检查不通（等足够久，OpenVPN 握手要几秒），回滚到原来的线路，原来的线路照常能用"""
    r = _import("--apply", "--account", "--name", "ovpn-bad", tcp_ovpn(), input="alice\nwrong-password\n")
    assert r["ok"] and r["import"]["applied"], r
    before = ctl("model")["model"]["exit_mode"]["active"]
    r = ctl("switch-line", r["import"]["chain"], check=False)
    assert not r["ok"] and r["error"] == "health_check_failed" and r.get("rolled_back"), r
    assert ctl("model")["model"]["exit_mode"]["active"] == before
    with uplink_capture(allowed=SS) as cap:
        assert client_http() == B
    assert_no_leak(cap)


@pytest.mark.parametrize("oc,port", [("dtls", 4443), ("cstp", 4444)])
def test_openconnect_line(oc, port):
    """OpenConnect（ocserv，自签证书按指纹固定）：从表单加节点并建线路；切换过去，上联口只有发往 VPS-A 这个端口的
    TCP 和 UDP；TCP、UDP 都经它出去；服务器上只有一个 bob 的会话。4443 的服务器开着 TLS 1.3，数据走 DTLS；4444 用
    ocserv 默认的设置（不开 TLS 1.3），DTLS 起不来，数据都走 CSTP（TCP），照样能用"""
    node = {"server": f"{A}:{port}", "username": "bob", "password": _f("oc-password"), "pin": oc_pin(), "name": oc}
    r = ctl("openconnect-add", "--apply", input=json.dumps(node))
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [a["protocol"] for a in p["added"]] == ["openconnect"], p
    _switch_then_only(p["chain"], {(A, "tcp", port), (A, "udp", port)})
    _session_stays_single(lambda: len(oc_users(oc)))
    [(user, dtls)] = oc_users(oc)
    assert user == "bob"
    assert bool(dtls) == (oc == "dtls"), dtls
    _secrets_absent(_f("oc-password"))


def test_openconnect_wrong_pin_rolls_back():
    """证书指纹对不上：连不上，切换时健康检查不通，回滚到原来的线路"""
    node = {"server": f"{A}:4443", "username": "bob", "password": _f("oc-password"),
            "pin": "pin-sha256:" + "A" * 43 + "=", "name": "oc-bad"}
    r = ctl("openconnect-add", "--apply", input=json.dumps(node))
    assert r["ok"] and r["import"]["applied"], r
    before = ctl("model")["model"]["exit_mode"]["active"]
    r = ctl("switch-line", r["import"]["chain"], check=False)
    assert not r["ok"] and r["error"] == "health_check_failed" and r.get("rolled_back"), r
    assert ctl("model")["model"]["exit_mode"]["active"] == before
    assert oc_users("dtls") == []


# ---------------- 只能放在第 2 跳及以后：SOCKS5、HTTP、SSH ----------------

def _clash_inner() -> str:
    key = "\n".join("      " + ln for ln in _f("ssh_client").strip().splitlines())
    host_key = " ".join(_f("ssh_host_ed25519_key.pub").split()[:2])
    return f"""proxies:
  - {{name: HP, type: http, server: {B}, port: 8080, username: l9, password: http-sim-password}}
  - name: SH
    type: ssh
    server: {B}
    port: 22
    username: root
    private-key: |
{key}
    host-key: ["{host_key}"]
"""


def _chain_after_entry(group: str, cid: str) -> None:
    """建一条线路：VPS-A（基线的第一跳群组）→ 这个群组"""
    m = ctl("model")["model"]
    m["chains"].append({"id": cid, "name": cid, "hops": ["g-entry", group]})
    path = RUN_DIR / "l9-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path))
    assert r["ok"], r


def test_socks5_link_is_inner_only_and_carries_tcp_and_udp():
    """SOCKS5 链接：导入成只能做第 2 跳的节点（不建线路，提示 inner_only_added）；接在 VPS-A 后面：
    上联口只有发往 VPS-A 的流量，网站看到 VPS-B；UDP 经 UDP ASSOCIATE 也通"""
    r = _import("--apply", input=f"socks5://l9:socks-sim-password@{B}:1080#S5")
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert p["notice"] == "inner_only_added" and not p.get("chain"), p
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [("S5", "socks")], p
    _chain_after_entry(p["group"], "l9-socks")
    with uplink_capture(allowed=SS) as cap:
        sim("switch-line", "l9-socks")
        assert client_http() == B
        assert client_udp() == B
    assert_no_leak(cap)
    _secrets_absent("socks-sim-password")


def test_http_and_ssh_from_clash_are_inner_only_and_tcp_only():
    """Clash 格式的 HTTP 代理、SSH（私钥、固定主机公钥）：只能做第 2 跳；接在 VPS-A 后面，TCP 经它们到 VPS-B；
    它们不承载 UDP（提示 chain_tcp_only，客户端的 UDP 被拒绝）。上联口只有发往 VPS-A 的流量"""
    r = _import("--apply", input=_clash_inner())
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert p["notice"] == "inner_only_added", p
    assert [(a["name"], a["protocol"]) for a in p["added"]] == [("HP", "http"), ("SH", "ssh")], p
    assert p["skipped"] == [], p
    _chain_after_entry(p["group"], "l9-inner")
    assert "chain_tcp_only" in _issues("l9-inner")
    sim("switch-line", "l9-inner")
    for a in p["added"]:
        assert ctl("group-select", p["group"], a["id"])["ok"], a
        with uplink_capture(allowed=SS) as cap:
            assert client_http() == B, a["name"]
            assert client_udp() is None, a["name"]
        assert_no_leak(cap)
    _secrets_absent("http-sim-password", _key_body(_f("ssh_client")))


def test_ssh_host_key_mismatch_fails():
    """SSH 的主机公钥对不上：连不上（不接受陌生的主机）"""
    yaml = re.sub(r'host-key: \["[^"]+"\]', 'host-key: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKk0bQYfTl8EorvFwDsU3E'
                  'VnD3oz0UPmUu7GBYbCh2Z9"]', _clash_inner())
    r = _import("--apply", input=yaml)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    _chain_after_entry(p["group"], "l9-badkey")
    ssh = next(a for a in p["added"] if a["protocol"] == "ssh")
    assert ctl("group-select", p["group"], ssh["id"])["ok"]
    r = ctl("switch-line", "l9-badkey", check=False)
    assert not r["ok"] and r["error"] == "health_check_failed", r


def test_vpn_node_in_two_lines_is_flagged():
    """同一个 VPN 节点用在两条线路上（每条线路一个会话，服务器只让一个账号有一个会话时会互相挤）：提示
    vpn_multiple_sessions"""
    r = _import("--apply", "--name", "ovpn-udp", input=udp_ovpn())
    assert r["ok"], r
    p = r["import"]
    assert "vpn_multiple_sessions" not in _issues(p["chain"])
    m = ctl("model")["model"]
    m["chains"].append({"id": "l9-twice", "name": "twice", "hops": [p["group"], "g-exit"]})
    path = RUN_DIR / "l9-model.json"
    path.write_text(json.dumps(m))
    r = ctl("apply", str(path))
    assert r["ok"], r
    assert "vpn_multiple_sessions" in _issues(p["chain"]) | _issues("l9-twice")


# ---------------- 服务器写成名字；第一个入口被过滤 ----------------

def test_openvpn_by_name_with_tls_crypt_v2_and_cbc():
    """服务器写成名字（vpn.l9.test，导入时经隧道解析）、tls-crypt-v2、只用 AES-256-CBC 和 SHA256 的 .ovpn：节点的主机
    是名字；切换过去，上联口只有发往 VPS-A 1197 的 UDP，TCP 和 UDP 都经它出去；服务器的数据通道是 AES-256-CBC"""
    with uplink_capture(allowed=SS) as cap:  # 名字经当前线路（隧道）解析
        r = _import("--apply", "--name", "ovpn-v2", input=v2_ovpn())
    assert_no_leak(cap)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["host"], a["protocol"], a["port"]) for a in p["added"]] == [("vpn.l9.test", "openvpn", 1197)], p
    _switch_then_only(p["chain"], {(A, "udp", 1197)})
    _session_stays_single(lambda: len(ovpn_clients("ovpn-v2.status")))
    log = (RUN_DIR / "vpsa-ovpn-v2.log").read_text(errors="replace")
    assert re.search(r"Data Channel: cipher 'AES-256-CBC', auth 'SHA256'", log), log[-2000:]
    _secrets_absent(_key_body(_f("tc2-client.key")), _key_body(_f("client.key")))
    _name_not_logged("vpn.l9.test")


def test_openconnect_by_name():
    """OpenConnect 的服务器写成名字：已经有配置时经系统线路解析；引擎连解析出的地址，SNI 和证书校验用名字
    （证书是 vpn.l9.test 的）；切换过去能用"""
    node = {"server": "vpn.l9.test:4443", "username": "bob", "password": _f("oc-password"), "pin": oc_pin(),
            "name": "oc-name"}
    with uplink_capture(allowed=SS) as cap:  # 名字经当前线路（隧道）解析
        r = ctl("openconnect-add", "--apply", input=json.dumps(node))
    assert_no_leak(cap)
    assert r["ok"] and r["import"]["applied"], r
    p = r["import"]
    assert [(a["host"], a["protocol"]) for a in p["added"]] == [("vpn.l9.test", "openconnect")], p
    _switch_then_only(p["chain"], {(A, "tcp", 4443), (A, "udp", 4443)}, udp=False)
    eng = json.loads((RUN_DIR / "privd" / "engine.json").read_text())
    [ep] = [e for e in eng["endpoints"] if e["type"] == "openconnect"]
    assert (ep["server"], ep["tls"].get("server_name")) == (f"https://{A}:4443", "vpn.l9.test"), ep["tls"]
    assert [u for u, _ in oc_users("dtls")] == ["bob"]
    _name_not_logged("vpn.l9.test")


def test_names_that_do_not_resolve():
    """服务器的名字解析不出来（NXDOMAIN）：.ovpn 不导入（`resolve_failed` 略过，没有可用的节点），OpenConnect 不加
    （`resolve_failed`）；解析经隧道，上联口上只有入口；名字不进日志"""
    with uplink_capture(allowed=SS) as cap:
        r = _import("--apply", "--name", "ovpn-nx", input=v2_ovpn().replace("vpn.l9.test", "gone.nx.test"))
        node = {"server": "away.nx.test:4443", "username": "bob", "password": "x", "pin": oc_pin()}
        r2 = ctl("openconnect-add", "--apply", input=json.dumps(node), check=False)
    assert_no_leak(cap)
    assert not r["ok"] and r["error"] == "no_usable_nodes", r
    assert r["skipped"] == [{"name": "gone.nx.test", "reason": "resolve_failed"}], r["skipped"]
    assert not r2["ok"] and r2["error"] == "resolve_failed", r2
    _name_not_logged("gone.nx.test", "away.nx.test", "nx.test")


def _timed_switch(chain: str) -> tuple[dict, float]:
    t = time.monotonic()
    r = ctl("switch-line", chain, check=False)
    return r, time.monotonic() - t


def test_openvpn_first_tcp_entry_filtered():
    """第一个入口（TCP 1196）的包被丢掉、没有回应：引擎等这次连接超时再换 1195。切换仍在健康检查的等待时间
    （28 秒）里完成"""
    r = _import("--apply", "--account", "--name", "ovpn-tcp", tcp_ovpn(), input=f"alice\n{_f('ovpn-password')}\n")
    assert r["ok"] and r["import"]["applied"], r
    with _vpsa_drop("tcp dport 1196"):
        r, took = _timed_switch(r["import"]["chain"])
        print(f"第一个 TCP 入口被过滤时切换用了 {took:.1f} 秒")
        assert r["ok"], (took, r)
        assert client_http() == A


def test_openvpn_first_udp_entry_filtered():
    """第一个入口（UDP 1198）的包被丢掉、没有回应，第二个是 UDP 1194：引擎等握手超时再换。切换仍在健康检查的等待
    时间里完成"""
    text = udp_ovpn().replace("remote 198.51.100.10 1194\n", "remote 198.51.100.10 1198\nremote 198.51.100.10 1194\n")
    r = _import("--apply", "--name", "ovpn-udp2", input=text)
    assert r["ok"] and r["import"]["applied"], r
    with _vpsa_drop("udp dport 1198"):
        r, took = _timed_switch(r["import"]["chain"])
        print(f"第一个 UDP 入口被过滤时切换用了 {took:.1f} 秒")
        assert r["ok"], (took, r)
        assert client_http() == A


def test_switch_to_vpn_line_already_routed_keeps_the_engine():
    """VPN 线路已经被分流规则用着（端点连着服务器）时，切换到它只换选择器，引擎不重启（D122 的例外只管没在用的
    线路）；当前线路也以三层端点结尾，两边一样，不会因为这个重启"""
    node = {"server": f"{A}:4443", "username": "bob", "password": _f("oc-password"), "pin": oc_pin(), "name": "dtls"}
    r = ctl("openconnect-add", "--apply", input=json.dumps(node))
    assert r["ok"] and r["import"]["applied"], r
    oc_chain = r["import"]["chain"]
    r = _import("--apply", "--name", "ovpn-udp", input=udp_ovpn())
    assert r["ok"] and r["import"]["applied"], r
    ovpn_chain = r["import"]["chain"]
    sim("switch-line", oc_chain)
    assert client_http() == A
    rules = [{"id": "rule-1", "name": "VPN", "chain": ovpn_chain, "suffixes": ["other.site.test"]}]
    r = ctl("split-set", input=json.dumps(rules), check=False)
    assert r["ok"], r
    assert wait_until(lambda: len(ovpn_clients("ovpn-udp.status")) == 1, timeout=30)
    pid = ctl("status")["status"]["engine_pid"]
    r, took = _timed_switch(ovpn_chain)
    assert r["ok"], r
    assert ctl("status")["status"]["engine_pid"] == pid
    assert client_http() == A and client_udp() == A
    assert [u for u, _ in oc_users("dtls")] == ["bob"]
    _session_stays_single(lambda: len(ovpn_clients("ovpn-udp.status")))
    print(f"切换到已在用的 VPN 线路用了 {took:.1f} 秒")
