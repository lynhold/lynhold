"""导入节点和订阅（DESIGN.md §11.5、D41、D53）。

privparse 以 uid 1005 运行，网络只能经线路的控制面 SOCKS 入站；订阅从隧道拉取。
"""

import base64
import json
import re

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, HOME_PUBLIC, RUN_DIR, SIM_DIR, WEB, assert_no_leak, client_http, ctl, ns,
    privd_status, sim, uplink_capture, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

REALITY_LINK = (SIM_DIR / "conf" / "subs" / "links.txt").read_text().splitlines()[0]


def _import(*args: str, input: str | None = None) -> dict:
    return ctl("import", *args, check=False, input=input)


def _groups() -> set[str]:
    return {g["id"] for g in ctl("model")["model"]["groups"]}


def test_share_link_preview_then_apply():
    """一键导入一条分享链接：先预览（配置不变），确认后建群组和单跳线路，切过去能用。"""
    before = _groups()
    r = _import(REALITY_LINK)
    assert r["ok"], r
    p = r["import"]
    assert (p["format"], p["group"], p["chain"], p["applied"]) == ("share_links", "imp-1", "imp-1-c", False)
    assert [a["protocol"] for a in p["added"]] == ["vless-reality"]
    assert _groups() == before, "预览不应该改配置"

    r = _import("--apply", "--name", "我的节点", REALITY_LINK)
    assert r["ok"] and r["import"]["applied"], r
    m = ctl("model")["model"]
    assert next(g for g in m["groups"] if g["id"] == "imp-1")["name"] == "我的节点"
    sim("switch-line", "imp-1-c")
    assert client_http() == EXIT_SINGLE


def test_import_and_use_while_the_line_is_down():
    """断网保护中导入别的节点（总览的建议"导入其他节点"，发现 46）。当前线路是 REALITY 多跳（c3），骨干网丢掉发往
    VPS-A 的 TCP 443，它断了。只导入、不改用：事务核对的是断着的当前线路，回滚，什么都没加。`--use` 在同一个事务里
    改用导入的线路，核对的是它：连不上的节点整个回退、什么都没加、仍是断网保护中；走 UDP 的 Hysteria2 节点导入以后
    就用上它"""
    links = (SIM_DIR / "conf" / "subs" / "links.txt").read_text().splitlines()
    hy2 = next(x for x in links if x.startswith("hy2://"))
    dead = f"ss://YWVzLTI1Ni1nY206eA@{ENTRY[0]}:9#DEAD"
    base = SIM_DIR / "model.json"
    assert ctl("apply", str(base))["ok"]
    sim("switch-line", "c3")
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    before = _groups()
    ns("core", "nft", "add", "table", "ip", "imp_block", check=True)
    try:
        ns("core", "nft", "add", "chain", "ip", "imp_block", "f", "{ type filter hook forward priority 0; }",
           check=True)
        ns("core", "nft", "add", "rule", "ip", "imp_block", "f", "ip", "daddr", ENTRY[0], "tcp", "dport", "443",
           "drop", check=True)

        def down():
            client_http(timeout=1)
            st = privd_status()
            return st["state"] == "fail_closed" and st
        st = wait_until(down, timeout=60, interval=0.5)
        assert st and st["reason"] == "line_down", privd_status()

        r = _import("--apply", hy2)
        assert (r["ok"], r.get("rolled_back"), r.get("error")) == (False, True, "health_check_failed"), r
        assert _groups() == before
        r = _import("--apply", "--use", dead)
        assert (r["ok"], r.get("rolled_back"), r.get("error")) == (False, True, "health_check_failed"), r
        assert _groups() == before
        assert privd_status()["state"] == "fail_closed"
        assert ctl("model")["model"]["exit_mode"]["active"] == "c3"

        r = _import("--apply", "--use", hy2)
        assert r["ok"] and r["import"]["applied"], r
        p = r["import"]
        assert _groups() == before | {p["group"]}
        assert ctl("model")["model"]["exit_mode"]["active"] == p["chain"]
        assert privd_status()["state"] == "protected"
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    finally:
        ns("core", "nft", "delete", "table", "ip", "imp_block")
        assert ctl("apply", str(base))["ok"]


def test_subscription_is_fetched_through_the_tunnel():
    """拉订阅走隧道（§11.5）：网站只看到出口 IP，上联口只有当前线路入口的包；
    不支持的协议和占位节点列为跳过；流量和到期时间显示出来。"""
    log = RUN_DIR / "web.log"
    before = log.read_text()
    with uplink_capture() as cap:
        r = _import("--apply", "https://www.site.test/sub/base64")
    assert_no_leak(cap)
    assert r["ok"], r
    p = r["import"]
    assert p["format"] == "base64" and p["subscription"] == "sub-1"
    assert sorted(a["protocol"] for a in p["added"]) == ["hysteria2", "vless-reality"]
    assert {(s["name"], s["reason"]) for s in p["skipped"]} == {
        ("订阅-NAIVE", "protocol_unsupported:naive+https"),
        ("剩余流量：100GB", "placeholder"),
    }
    assert p["userinfo"]["total"] == 107374182400
    assert "tls_insecure" in {i["code"] for i in p["issues"]}, "不校验证书的节点应该有提示"
    new = log.read_text()[len(before):]
    assert HOME_PUBLIC not in new and EXIT_MULTI in new, f"订阅请求应该从出口发出：{new}"
    # 订阅地址随配置一起加密保存
    assert ctl("model")["model"]["subscriptions"][0]["url"] == "https://www.site.test/sub/base64"
    sim("switch-line", "sub-1-c")
    assert client_http() == EXIT_SINGLE


def test_clash_subscription():
    r = _import("--apply", "http://www.site.test/sub/clash")
    assert r["ok"], r
    assert r["import"]["format"] == "clash"
    assert [a["name"] for a in r["import"]["added"]] == ["Clash-REALITY", "Clash-SS"]
    # 明文 http 的订阅：出口之后的网络能看到和篡改节点列表，提示但不阻止
    assert "subscription_plain_http" in {i["code"] for i in r["import"]["issues"]}


def test_subscription_update_shows_diff_and_applies_on_confirm():
    """更新订阅：先显示差异，确认后才生效（§11.5）。"""
    live = RUN_DIR / "live-sub.txt"
    links = (SIM_DIR / "conf" / "subs" / "links.txt").read_text().splitlines()
    live.write_text(base64.b64encode("\n".join(links[:2]).encode()).decode())
    assert _import("--apply", "https://www.site.test/sub/live")["ok"]
    # 机场换了节点：去掉 Hysteria2，加一个 Shadowsocks
    ss = "ss://2022-blake3-aes-128-gcm:FDKK41s5QDHiFBfdDFmyCA%3D%3D@198.51.100.10:8388#新节点"
    live.write_text(base64.b64encode("\n".join([links[0], ss]).encode()).decode())
    r = ctl("update-subscription", "sub-1", check=False)
    assert r["ok"], r
    p = r["import"]
    assert ([a["name"] for a in p["added"]], [x["name"] for x in p["removed"]], p["unchanged"]) == (["新节点"], ["订阅-HY2"], 1)
    members = lambda: next(g for g in ctl("model")["model"]["groups"] if g["id"] == "sub-1")["members"]
    assert len(members()) == 2 and "订阅-HY2" in {n["name"] for n in ctl("model")["model"]["nodes"]}, "预览不应该改配置"
    assert ctl("update-subscription", "sub-1", "--apply")["import"]["applied"]
    names = {n["name"] for n in ctl("model")["model"]["nodes"] if n["id"].startswith("sub-1-")}
    assert names == {"订阅-REALITY", "新节点"}


def test_domain_nodes_are_resolved_through_the_tunnel():
    """节点地址是域名：经隧道里的 DNS 解析（§11.5），8.8.8.8 只看到出口 IP。"""
    dns_log = RUN_DIR / "dns-8888.log"
    before = dns_log.read_text()
    r = _import("--apply", "http://www.site.test/sub/domain")
    assert r["ok"], r
    node = next(n for n in ctl("model")["model"]["nodes"] if n["id"] == "sub-1-1")
    assert (node["host"], node["addresses"]) == ("vps-a.test", ["198.51.100.10"])
    new = dns_log.read_text()[len(before):]
    assert "vps-a.test" in new
    assert set(re.findall(r" from ([0-9.]+)", new)) <= {EXIT_MULTI}


@pytest.mark.parametrize("url,error", [
    ("http://www.site.test/sub/redirect-local", "fetch_blocked_address"),
    ("https://www.site.test/sub/redirect-downgrade", "redirect_downgrade"),
    ("http://127.0.0.1:9090/proxies", "fetch_blocked_address"),
    ("http://192.168.1.1/", "fetch_blocked_address"),
    ("http://www.site.test/sub/garbage", "unknown_format"),
])
def test_unsafe_or_bad_subscriptions_are_rejected(url, error):
    """订阅跳转到回环、局域网地址，https 降级到 http，内容是乱码：都拒绝，配置不变（§15）。"""
    before = _groups()
    r = _import(url)
    assert r["ok"] is False and r["error"] == error, r
    assert _groups() == before
    assert privd_status()["state"] == "protected"


def test_redirect_within_the_same_site_is_followed():
    r = _import("http://www.site.test/sub/redirect-ok")
    assert r["ok"], r


def test_malformed_input_is_harmless():
    """喂给 privparse 各种畸形输入（§15）：最多是这次导入失败，privd 和当前线路不受影响。"""
    for bad in ["", "garbage", "{\"outbounds\": 5}", "proxies: [", "vmess://!!!", "ss://@:/#", "x" * (5 << 20)]:
        r = _import(input=bad)
        assert r["ok"] is False, (bad[:20], r)
    r = _import("naive+https://x:y@1.2.3.4:443#only-unsupported")
    assert r["ok"] is False and r["error"] == "no_usable_nodes"
    assert r["skipped"] == [{"name": "only-unsupported", "reason": "protocol_unsupported:naive+https"}], "要告诉用户为什么"
    assert privd_status()["state"] == "protected"
    assert client_http() == EXIT_MULTI


def _ctl_ports() -> tuple[int, int, str]:
    """(某条线路的控制面端口, 网段选择器的控制面端口, 口令)"""
    cfg = json.loads((RUN_DIR / "privd" / "engine.json").read_text())
    ib = {i["tag"]: i for i in cfg["inbounds"]}
    return ib["ctl-c2"]["listen_port"], ib["ctl-seg1"]["listen_port"], ib["ctl-c2"]["users"][0]["password"]


def test_privparse_network_is_confined():
    """privparse 的用户（uid 1005）只能连线路的控制面入站（guard 的 ctl_socks，§7.2）：
    直连外网、连 Clash API、连网段选择器的入站都不行；也读不到加密配置和解密后的引擎配置。"""
    line_port, seg_port, pw = _ctl_ports()
    as_pp = ["setpriv", "--reuid=1005", "--regid=1005", "--clear-groups"]
    with uplink_capture() as cap:
        assert ns("router", *as_pp, "curl", "-sS", "-m", "3", f"http://{WEB}/").returncode != 0
        assert ns("router", *as_pp, "curl", "-sS", "-m", "3", "http://127.0.0.1:9090/version").returncode != 0
        via = lambda port: ns("router", *as_pp, "curl", "-sS", "-m", "5", "--proxy", f"socks5h://privd:{pw}@127.0.0.1:{port}", f"http://{WEB}/")
        assert via(seg_port).returncode != 0, "网段选择器的入站不在 ctl_socks 里"
        assert via(line_port).stdout.strip() == EXIT_MULTI, "线路的入站可以用，而且从出口出去"
    assert_no_leak(cap)
    for path in ["state/keystore.json", "state/config.enc", "privd/engine.json"]:
        r = ns("router", *as_pp, "cat", str(RUN_DIR / path))
        assert r.returncode != 0, f"privparse 不应该能读 {path}"
