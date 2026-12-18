"""首次配置：还没有任何配置时导入第一个节点（DESIGN.md §11.5、D76）。

- 全是 IP 的分享链接：privd 自己建第一份配置，上联口上除了入口什么都不多。
- 订阅地址、带域名的节点：没有同意时返回 bootstrap_required 和要联系谁，什么都不发；
  同意后做一次引导解析：先用加密 DNS（DoH，按 IP 访问），都连不上才退回上游给的 DNS（明文）；
  订阅只用 HTTPS、只连刚解析出的地址。guard 的 boot_entry 每一步只放这一步要连的几项，
  只有 privboot 的用户（uid 1006）能用，最长 60 秒，结束就清空。
- 首次配置之前设的上联口方式（D75）并进第一份配置。

模拟环境里有两个 DoH 服务器：149.112.112.112 的证书里没有这个 IP（按 IP 校验必须失败，对照），
9.9.9.9 是正常的。ISP 路由器 192.168.1.1 上有它自己的 DNS（"上游给的 DNS"）。
"""

import json
import time

import pytest

from conftest import (
    ENTRY, EXIT_SINGLE, HOME_PUBLIC, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, ctl, ns,
    privd_status, uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

LINKS = (SIM_DIR / "conf" / "subs" / "links.txt").read_text().splitlines()
REALITY_LINK = LINKS[0]  # 198.51.100.10:443，按 IP
DOMAIN_LINK = (SIM_DIR / "conf" / "subs" / "domain.txt").read_text().strip()  # vps-a.test:8388
SUB = "https://www.site.test/sub/domain"  # 订阅里只有一个带域名的节点 vps-a.test

DOH_GOOD, DOH_BAD = "9.9.9.9", "149.112.112.112"
ISP_DNS = "192.168.1.1"
DOH = {(DOH_BAD, "tcp", 443), (DOH_GOOD, "tcp", 443)}
SUB_SERVER = {(WEB, "tcp", 443)}
SS_ENTRY = {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}
AS_BOOT = ["setpriv", "--reuid=1006", "--regid=1006", "--clear-groups"]
# 不经任何代理：开发机上设了 https_proxy 时，curl https:// 会先去连本机的代理，"连不上"就成了白测
CURL = ["curl", "--noproxy", "*"]


def _import(*args: str) -> dict:
    return ctl("import", *args, check=False)


def _log(name: str) -> str:
    p = RUN_DIR / name
    return p.read_text() if p.exists() else ""


def _boot_entry_empty() -> bool:
    out = ns("router", "nft", "list", "set", "inet", "guard", "boot_entry", check=True).stdout
    return "elements" not in out


def _privboot_procs() -> str:
    return ns("router", "pgrep", "-u", "1006", "-a").stdout.strip()


@pytest.fixture
def unconfigured():
    """紧急清除，再初始化口令：已解锁、还没有配置（首次启动向导走到导入这一步）。
    收尾时再清除一次（连同首次配置之前设的上联口方式），healthy 从首次启动重新来。"""
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
    st = privd_status()
    assert st["state"] == "unconfigured" and st["unlock_method"] == "passphrase", st
    yield
    if privd_status()["unlock_method"] is not None:
        ctl("wipe", input=f"{SIM_PASSWORD}\n")


def test_ip_only_link_creates_first_model(unconfigured):
    """全是 IP 的分享链接：不需要同意，privd 自己建第一份配置（一个网段、平台的上联口、单跳线路、
    全局模式）并按配置事务应用。上联口上只有入口，没有 DNS、DoH 或别的任何东西。"""
    doh, isp = _log("doh.log"), _log("dns-isp.log")
    with uplink_capture(allowed={(ENTRY[0], "tcp", 443)}) as cap:
        r = _import("--apply", REALITY_LINK)
        assert r["ok"] and r["import"]["applied"], r
        assert "bootstrap" not in r["import"], "全是 IP 时不需要引导解析"
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert_no_leak(cap)
    assert _log("doh.log") == doh and _log("dns-isp.log") == isp
    m = ctl("model")["model"]
    assert [(s["index"], s["mgmt"]) for s in m["segments"]] == [(1, True)]
    assert m["uplinks"] == ["eth0"]
    assert m["exit_mode"] == {"mode": "global", "active": "imp-1-c"} and m["system_chain"] == "imp-1-c"
    assert [c["hops"] for c in m["chains"]] == [["imp-1"]]
    assert m["ula_prefix"].startswith("fd"), "ULA 前缀由 privd 生成（D74）"


def test_network_input_needs_consent(unconfigured):
    """订阅地址、带域名的节点：没有同意就返回 bootstrap_required 和要联系谁，上联口上除了 ARP 和 DHCP
    一个帧都没有；什么都不改，boot_entry 是空的。"""
    logs = {f: _log(f) for f in ("doh.log", "dns-isp.log", "web.log")}
    with uplink_capture(allowed=set()) as cap:
        r = _import("--apply", SUB)
        assert r["ok"] is False and r["error"] == "bootstrap_required", r
        plan = r["bootstrap"]
        assert plan["names"] == ["www.site.test"] and plan["fetch"] == {"host": "www.site.test", "port": 443}
        assert plan["resolve_subscription_hosts"] is True
        assert plan["doh"] == [DOH_BAD, DOH_GOOD] and plan["plain_dns"] == [ISP_DNS], plan
        assert plan["window_secs"] == 60

        r = _import("--apply", DOMAIN_LINK)
        assert r["error"] == "bootstrap_required", r
        assert r["bootstrap"]["names"] == ["vps-a.test"] and r["bootstrap"]["fetch"] is None
        time.sleep(2)
    assert_no_leak(cap)
    assert {f: _log(f) for f in logs} == logs, "没有同意时不该联系任何服务器"
    assert privd_status()["state"] == "unconfigured" and ctl("model").get("model") is None
    assert _boot_entry_empty()


def test_bootstrap_subscription_with_consent(unconfigured):
    """同意后的引导解析（D76）：上联口上只出现 DoH 服务器、订阅服务器，之后是线路的入口。
    证书里没有这个 IP 的 DoH 服务器被拒绝（对照）；订阅里带域名的节点同样经 DoH 解析；没有用到明文 DNS。
    结束后 boot_entry 是空的，privboot 的用户哪里都连不上；手机从出口出去。"""
    doh, isp, web = _log("doh.log"), _log("dns-isp.log"), _log("web.log")
    with uplink_capture(allowed=DOH | SUB_SERVER | SS_ENTRY) as cap:
        r = _import("--apply", "--bootstrap", SUB)
        assert r["ok"] and r["import"]["applied"], r
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert_no_leak(cap)
    from scapy.all import IP

    dsts = {p[IP].dst for p in cap.from_router() if p.haslayer(IP)}
    assert {DOH_BAD, DOH_GOOD, WEB, ENTRY[0]} <= dsts, dsts

    rep = r["import"]["bootstrap"]
    assert rep["method"] == "doh", rep
    assert {(x["name"], x["method"], x["resolver"]) for x in rep["resolved"]} == {
        ("www.site.test", "doh", DOH_GOOD), ("vps-a.test", "doh", DOH_GOOD)}
    assert {tuple(a.split()) for a in rep["allowed"]} <= {(a, p, str(n)) for a, p, n in DOH | SUB_SERVER}
    # DoH：证书不对的那个连 HTTP 请求都没收到；正常的那个收到两个名字的查询，来自家里
    new = [ln.split() for ln in _log("doh.log")[len(doh):].splitlines()]
    assert new and all(f[1] == DOH_GOOD and f[2] == HOME_PUBLIC for f in new), new
    assert {f[3] for f in new} == {"www.site.test", "vps-a.test"}
    assert _log("dns-isp.log") == isp, "DoH 能用时不该用明文 DNS"
    assert f"http {HOME_PUBLIC}" in _log("web.log")[len(web):], "订阅是直接拉的（用户同意过）"

    m = ctl("model")["model"]
    node = next(n for n in m["nodes"] if n["id"] == "sub-1-1")
    assert (node["host"], node["addresses"]) == ("vps-a.test", [ENTRY[0]])
    assert m["subscriptions"][0]["url"] == SUB and m["system_chain"] == "sub-1-c"

    # 窗口关上了：boot_entry 是空的，网卡层只剩入口；privboot 的用户连 DoH、订阅服务器、上游 DNS 都不行
    assert _boot_entry_empty()
    nd = ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_entry").stdout
    assert DOH_GOOD not in nd and WEB not in nd and ENTRY[0] in nd, nd
    assert not _privboot_procs()
    with uplink_capture() as cap:
        for url in (f"https://{DOH_GOOD}/dns-query", f"https://{WEB}/", f"http://{WEB}/"):
            assert ns("router", *AS_BOOT, *CURL, "-sSk", "-m", "3", url).returncode != 0, url
        out = ns("router", *AS_BOOT, "dig", "+time=1", "+tries=1", f"@{ISP_DNS}", "www.site.test").stdout
        assert "ANSWER SECTION" not in out
    assert_no_leak(cap)
    assert not [p for p in cap.from_router() if p.haslayer(IP) and p[IP].dst != ENTRY[0]]


def test_plain_dns_fallback_when_doh_unreachable(unconfigured):
    """DoH 服务器都连不上（这里在骨干网上丢掉发往它们的包，像审查地区的黑洞）：退回上游给的 DNS（明文），
    只发给 ISP 路由器，结果里写明用的是明文。DoH 服务器是同时连的：几个都连不上也只等一次超时
    （约 5 秒），不是每个各等一次。退回明文之前先做一轮网页登录的检测（§6.9）：模拟环境的检测地址回"成功"，
    所以照常退回明文。"""
    ns("core", "nft", "add", "table", "ip", "blockdoh", check=True)
    ns("core", "nft", "add", "chain", "ip", "blockdoh", "f", "{ type filter hook forward priority 0; }", check=True)
    ns("core", "nft", "add", "rule", "ip", "blockdoh", "f", "ip", "daddr", f"{{ {DOH_GOOD}, {DOH_BAD} }}", "drop",
       check=True)
    doh, isp = _log("doh.log"), _log("dns-isp.log")
    try:
        with uplink_capture(allowed=DOH | {(ISP_DNS, "udp", 53)} | SS_ENTRY) as cap:
            t0 = time.monotonic()
            r = _import("--apply", "--bootstrap", DOMAIN_LINK)
            took = time.monotonic() - t0
            assert r["ok"], r
            wait_state("protected", timeout=60)
            assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
        assert_no_leak(cap)
    finally:
        ns("core", "nft", "delete", "table", "ip", "blockdoh")
    from scapy.all import DNSQR, IP, TCP, UDP

    first = lambda pred: min((float(p.time) for p in cap.from_router() if p.haslayer(IP) and pred(p)), default=None)
    syn = {d: first(lambda p, d=d: p[IP].dst == d and p.haslayer(TCP)) for d in (DOH_BAD, DOH_GOOD)}
    plain = first(lambda p: p[IP].dst == ISP_DNS and p.haslayer(UDP) and p[UDP].dport == 53)
    assert None not in syn.values() and plain is not None, (syn, plain)
    # 第一个发给 ISP 的 DNS 的包是检测的查询；检测的四步都在解析节点名字之前
    probes = cap.portal_probes()
    assert [k for _, k in probes] == ["dns apple", "http apple", "dns google", "http google"], probes
    assert plain == probes[0][0]
    node_q = first(lambda p: p.haslayer(DNSQR) and p[DNSQR].qname.rstrip(b".") == b"vps-a.test")
    assert node_q is not None and probes[-1][0] < node_q, (probes, node_q)
    assert abs(syn[DOH_BAD] - syn[DOH_GOOD]) < 1, f"两个 DoH 服务器应该同时连：{syn}"
    assert 4 < plain - min(syn.values()) < 7, f"DoH 这一步应该只等一次超时：{plain - min(syn.values()):.1f} 秒"
    assert took < 15, f"整个导入（含建第一份配置）用了 {took:.1f} 秒"
    rep = r["import"]["bootstrap"]
    assert rep["method"] == "plain", rep
    assert [(x["name"], x["method"], x["resolver"]) for x in rep["resolved"]] == [("vps-a.test", "plain", ISP_DNS)]
    assert _log("doh.log") == doh
    q = _log("dns-isp.log")[len(isp):]
    assert "vps-a.test" in q and "192.168.1.50" in q, q
    assert _boot_entry_empty()


def test_servfail_for_one_name_does_not_fall_back_to_plain_dns(unconfigured):
    """D76（docs/sim-findings.md 发现 39）：DoH 服务器好好地回答了，只是一个名字 SERVFAIL（像 DNSSEC 坏了的名字，
    模拟环境的 DoH 对 servfail.test 下的名字都这样回）：这是"这个名字查不到"，不是 DoH 服务器坏了。别的名字照样经
    DoH 解析，那个节点跳过（resolve_failed）；不退回上游给的 DNS：上联口上没有明文 DNS，ISP 的 DNS 一个查询都没收到"""
    broken = DOMAIN_LINK.split("#")[0].replace("vps-a.test", "dnssec.servfail.test") + "#dnssec-broken"
    doh, isp = _log("doh.log"), _log("dns-isp.log")
    with uplink_capture(allowed=DOH | SS_ENTRY) as cap:
        r = _import("--apply", "--bootstrap", f"{DOMAIN_LINK}\n{broken}")
        assert r["ok"] and r["import"]["applied"], r
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert_no_leak(cap)
    from scapy.all import UDP

    assert not [p for p in cap.from_router() if p.haslayer(UDP) and p[UDP].dport == 53], "上联口上不该有明文 DNS"
    assert _log("dns-isp.log") == isp, "DoH 能用时不该用明文 DNS"
    rep = r["import"]["bootstrap"]
    assert rep["method"] == "doh", rep
    assert {(x["name"], x["method"], x["resolver"], len(x["addresses"])) for x in rep["resolved"]} == {
        ("vps-a.test", "doh", DOH_GOOD, 1), ("dnssec.servfail.test", "doh", DOH_GOOD, 0)}, rep
    assert ("dnssec-broken", "resolve_failed") in {(s["name"], s["reason"]) for s in r["import"]["skipped"]}, r
    new = [ln.split() for ln in _log("doh.log")[len(doh):].splitlines()]
    assert new and all(f[1] == DOH_GOOD for f in new), new
    assert {f[3] for f in new} == {"vps-a.test", "dnssec.servfail.test"}, new
    assert _boot_entry_empty()


def test_doh_that_answered_earlier_never_falls_back_to_plain_dns(unconfigured):
    """D76（docs/sim-findings.md 发现 47）：同一次首次联网里 DoH 已经解析过订阅服务器的名字，解析订阅里节点的名字时
    没有回答（模拟环境的 DoH 对 vps-a.test 不回答、断开连接，和慢网络上的超时一样）。privd 再试一次，仍不行就停下，
    返回 bootstrap_timeout，不退回上游给的 DNS（明文）：代理服务器的域名没有交给上游，上联口上没有明文 DNS，
    什么都没改。DoH 恢复以后再导入一次就成"""
    drop = RUN_DIR / "doh.log.drop"
    doh, isp = _log("doh.log"), _log("dns-isp.log")
    drop.write_text("vps-a.test\n")
    try:
        with uplink_capture(allowed=DOH | SUB_SERVER) as cap:
            r = _import("--apply", "--bootstrap", SUB)
        assert (r["ok"], r.get("error")) == (False, "bootstrap_timeout"), r
    finally:
        drop.unlink(missing_ok=True)
    assert_no_leak(cap)
    from scapy.all import UDP

    assert not [p for p in cap.from_router() if p.haslayer(UDP) and p[UDP].dport == 53], "上联口上不该有明文 DNS"
    assert _log("dns-isp.log") == isp, "DoH 用过以后不该退回明文 DNS"
    new = [ln.split() for ln in _log("doh.log")[len(doh):].splitlines()]
    assert ("doh", "www.site.test") in {(f[0], f[3]) for f in new}, new
    assert [f[0] for f in new if f[3] == "vps-a.test"].count("dohdrop") >= 2, f"应该再试过一次：{new}"
    assert privd_status()["state"] == "unconfigured" and ctl("model").get("model") is None
    assert _boot_entry_empty() and not _privboot_procs()

    r = _import("--apply", "--bootstrap", SUB)
    assert r["ok"] and r["import"]["applied"], r
    assert r["import"]["bootstrap"]["method"] == "doh", r["import"]["bootstrap"]
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)


@pytest.mark.parametrize("url,consent,error", [
    ("http://www.site.test/sub/base64", False, "bootstrap_https_only"),
    ("http://www.site.test/sub/base64", True, "bootstrap_https_only"),
    ("https://192.168.1.1/sub", True, "fetch_blocked_address"),
])
def test_refused_without_any_traffic(unconfigured, url, consent, error):
    """不经隧道时只用 HTTPS（D76）；局域网地址不碰。被拒绝时上联口上什么都没有。"""
    with uplink_capture(allowed=set()) as cap:
        r = _import("--apply", *(["--bootstrap"] if consent else []), url)
        assert r["ok"] is False and r["error"] == error, r
    assert_no_leak(cap)
    assert privd_status()["state"] == "unconfigured"


def test_bootstrap_not_allowed_when_configured():
    """已经有配置：同意也不行（bootstrap_not_allowed），什么都不发；订阅照样只经隧道拉。"""
    doh = _log("doh.log")
    with uplink_capture() as cap:
        r = _import("--apply", "--bootstrap", SUB)
        assert r["ok"] is False and r["error"] == "bootstrap_not_allowed", r
    assert_no_leak(cap)
    assert _log("doh.log") == doh
    assert privd_status()["state"] == "protected"


def test_redirect_to_another_host_is_refused(unconfigured):
    """订阅跳转到别的主机：拒绝（只放行过这个订阅服务器），别的主机连解析都没解析；窗口关上，回到未配置。"""
    doh = _log("doh.log")
    with uplink_capture(allowed=DOH | SUB_SERVER) as cap:
        r = _import("--apply", "--bootstrap", "https://www.site.test/sub/redirect-other")
        assert r["ok"] is False and r["error"] == "bootstrap_redirect_refused", r
    assert_no_leak(cap)
    names = {ln.split()[3] for ln in _log("doh.log")[len(doh):].splitlines()}
    assert names == {"www.site.test"}, names
    assert privd_status()["state"] == "unconfigured" and _boot_entry_empty()
    # 同一个主机上的跳转照常跟
    r = _import("--bootstrap", "https://www.site.test/sub/redirect-ok")
    assert r["ok"] and r["import"]["applied"] is False, r
    assert ctl("model").get("model") is None, "只预览，不改配置"


def test_window_is_time_limited(unconfigured):
    """订阅服务器一直不发完（每秒一个字节，单次读不会超时）：60 秒一到 privd 杀掉联网的那一步，
    清空 boot_entry，回到未配置；不留下任何进程和文件。

    窗口开着的时候（拉订阅这一步）其余一切照旧：privboot 的用户只连得上这一步放行的订阅服务器，
    连不上别的端口、上一步的 DoH 服务器；平时的 privparse 用户、root 都连不上它；手机没有网络。"""
    import threading

    before = sorted(p.name for p in (RUN_DIR / "privd").iterdir())
    result = {}

    def run() -> None:
        t0 = time.monotonic()
        result["r"] = _import("--apply", "--bootstrap", "https://www.site.test/sub/trickle")
        result["took"] = time.monotonic() - t0

    with uplink_capture(allowed=DOH | SUB_SERVER) as cap:
        th = threading.Thread(target=run)
        th.start()
        try:
            boot = lambda: ns("router", "nft", "list", "set", "inet", "guard", "boot_entry").stdout
            assert wait_until(lambda: f"{WEB} . tcp . 443" in boot(), timeout=30), "没等到拉订阅这一步"
            assert privd_status()["bootstrap"] is True
            curl = lambda who, url: ns("router", *who, *CURL, "-sSk", "-o", "/dev/null", "-m", "3", url).returncode
            assert curl(AS_BOOT, f"https://{WEB}/") == 0, "这一步放行的订阅服务器连得上"
            assert curl(AS_BOOT, f"http://{WEB}/") != 0, "别的端口不行"
            assert curl(AS_BOOT, f"https://{DOH_GOOD}/dns-query") != 0, "上一步的 DoH 服务器已经不放行了"
            assert curl(["setpriv", "--reuid=1005", "--regid=1005", "--clear-groups"], f"https://{WEB}/") != 0
            assert curl([], f"https://{WEB}/") != 0, "root 也不行"
            assert client_http(timeout=2) is None, "手机在第一条线路通之前没有网络"
        finally:
            th.join(timeout=120)
    assert_no_leak(cap)
    r = result["r"]
    assert r["ok"] is False and r["error"] == "bootstrap_timeout", r
    assert 55 < result["took"] < 80, result["took"]
    assert _boot_entry_empty()
    assert not _privboot_procs()
    st = privd_status()
    assert st["state"] == "unconfigured" and st["bootstrap"] is False, st
    assert sorted(p.name for p in (RUN_DIR / "privd").iterdir()) == before, "tmpfs 里不该留下东西"


def _rp(dev: str) -> str:
    return ns("router", "cat", f"/proc/sys/net/ipv4/conf/{dev}/rp_filter").stdout.strip()


def test_reverse_path_filter_is_kept_off(unconfigured):
    """上联口的反向路径过滤必须关着（§6.3，docs/sim-findings.md 发现 19）：策略路由按 uid 选路，进来的包没有 uid，
    没有引擎时反查只能落到 tunnel 表的 unreachable。对照：开着 rp_filter 时，从 ISP 局域网外面来的包过不了反查
    （ISP 局域网里的地址有直连路由，过得去：所以 CI 上明文 DNS 能用、DoH 和拉订阅不能用）。
    privd 不依赖平台的默认值：审计把它改回 0、记一笔，不断网；开引导解析的窗口之前也会确认一次。"""
    route_get = lambda src: ns("router", "ip", "route", "get", "192.168.1.50", "from", src, "iif", "eth0")
    # 引擎刚停时 tun-out 还有载波，tunnel 表里那条默认路由还算数，宽松模式的反查能过：等它真的没了
    tunnel = lambda: ns("router", "ip", "route", "show", "table", "200").stdout
    assert wait_until(lambda: "linkdown" in tunnel() or "tun-out" not in tunnel(), timeout=10), tunnel()
    ctl("audit", "pause")
    try:
        ns("router", "sysctl", "-qw", "net.ipv4.conf.eth0.rp_filter=2", check=True)
        assert route_get(DOH_GOOD).returncode != 0, "rp_filter 开着时，ISP 局域网外面回来的包应该过不了反查"
        assert route_get(ISP_DNS).returncode == 0
    finally:
        ctl("audit", "resume")
    assert wait_until(lambda: _rp("eth0") == "0", timeout=5), "审计应该把它改回 0"
    assert route_get(DOH_GOOD).returncode == 0
    assert "eth0 的 rp_filter 是 2，改回 0" in (RUN_DIR / "privd.log").read_text()
    assert privd_status()["state"] == "unconfigured", "只改回来，不断网"
    # 刚改成开着（all 也开）就开始引导解析：照样成功
    ns("router", "sysctl", "-qw", "net.ipv4.conf.eth0.rp_filter=2", check=True)
    ns("router", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=1", check=True)
    with uplink_capture(allowed=DOH | SUB_SERVER | SS_ENTRY) as cap:
        r = _import("--apply", "--bootstrap", SUB)
        assert r["ok"], r
        wait_state("protected", timeout=60)
    assert_no_leak(cap)
    assert (_rp("all"), _rp("default"), _rp("eth0")) == ("0", "0", "0")


def test_harness_https_survives_a_stalled_client():
    """模拟环境自己的检查：一个连上网站 443 却不握手的连接（REALITY 的握手目标就是这个网站，半截连接会留下）
    不能挡住别的 HTTPS 连接。以前网站在 accept() 里做 TLS 握手、没有超时，会这样卡死
    （docs/sim-findings.md 发现 19）。"""
    import threading

    done = threading.Event()

    def stall() -> None:
        r = ns("isp", "python3", "-I", "-c",
               "import socket,time\ns=socket.create_connection(('93.184.216.34',443))\ntime.sleep(8)", timeout=20)
        done.set()
        assert r.returncode == 0, r.stderr

    th = threading.Thread(target=stall)
    th.start()
    time.sleep(1)
    try:
        for host in (WEB, DOH_GOOD):
            r = ns("isp", *CURL, "-sk", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", f"https://{host}/")
            assert r.returncode == 0, f"{host}：{r.stdout}{r.stderr}"
        assert not done.is_set(), "卡着的连接应该还在"
    finally:
        th.join()


def _trickle_until_fetching() -> tuple:
    """在后台开始一次拉不完的引导解析，等到拉订阅那一步。返回（线程, 结果）。"""
    import threading

    result = {}

    def run() -> None:
        t0 = time.monotonic()
        result["r"] = _import("--apply", "--bootstrap", "https://www.site.test/sub/trickle")
        result["took"] = time.monotonic() - t0

    th = threading.Thread(target=run)
    th.start()
    boot = lambda: ns("router", "nft", "list", "set", "inet", "guard", "boot_entry").stdout
    assert wait_until(lambda: f"{WEB} . tcp . 443" in boot(), timeout=30), "没等到拉订阅这一步"
    assert wait_until(lambda: _privboot_procs(), timeout=5), "拉订阅的那一步应该在跑"
    return th, result


def _after(cap, t: float) -> list:
    """t 之后路由器发出的、ARP 和 DHCP 以外的帧"""
    from scapy.all import ARP, BOOTP

    return [p for p in cap.from_router() if float(p.time) > t and not p.haslayer(ARP) and not p.haslayer(BOOTP)]


def test_wipe_cuts_bootstrap_short(unconfigured):
    """引导解析进行中按了紧急清除：boot_entry 和网卡层的镜像在同一次集合更新里清空，联网的那一步马上被杀掉，
    导入返回 bootstrap_aborted；清除之后上联口上除了 ARP 和 DHCP 什么都没有。"""
    th, result = _trickle_until_fetching()
    try:
        with uplink_capture(allowed=DOH | SUB_SERVER) as cap:
            time.sleep(2)  # 订阅的字节在流（路由器回 ACK）
            t0 = time.monotonic()
            ctl("wipe", input=f"{SIM_PASSWORD}\n")
            wiped = time.time()
            assert wait_until(lambda: _boot_entry_empty() and not _privboot_procs(), timeout=2, interval=0.05), \
                (_privboot_procs(), ns("router", "nft", "list", "set", "inet", "guard", "boot_entry").stdout)
            assert time.monotonic() - t0 < 3
            nd = ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_entry").stdout
            assert WEB not in nd, nd
            th.join(timeout=30)
            time.sleep(3)
    finally:
        th.join(timeout=90)
    assert_no_leak(cap)
    from scapy.all import IP

    assert [p for p in cap.from_router() if p.haslayer(IP) and p[IP].dst == WEB and float(p.time) < wiped], \
        "清除之前订阅的连接应该在走（对照：不然下面的检查是空的）"
    late = _after(cap, wiped)
    assert not late, "清除之后上联口上还有帧：\n" + "\n".join(p.summary() for p in late[:10])
    r = result["r"]
    assert r["ok"] is False and r["error"] == "bootstrap_aborted", r
    assert result["took"] < 30, result["took"]
    st = privd_status()
    assert st["state"] == "unconfigured" and st["unlock_method"] is None and st["bootstrap"] is False, st


def test_emergency_cuts_bootstrap_short(unconfigured):
    """引导解析进行中进入紧急断网（这里是出现了陌生的 nft 表）：同样立刻关窗口，导入返回 bootstrap_aborted。"""
    th, result = _trickle_until_fetching()
    try:
        ns("router", "nft", "add", "table", "inet", "evil", check=True)
        try:
            st = wait_state("emergency", timeout=10)
            assert st["reason"].startswith("guard_unknown_table"), st
            assert wait_until(lambda: _boot_entry_empty() and not _privboot_procs(), timeout=2, interval=0.05)
            th.join(timeout=30)
        finally:
            ns("router", "nft", "delete", "table", "inet", "evil")
    finally:
        th.join(timeout=90)
    r = result["r"]
    assert r["ok"] is False and r["error"] == "bootstrap_aborted", r
    assert ctl("recover")["ok"] is True
    st = privd_status()
    assert st["state"] == "unconfigured" and st["bootstrap"] is False, st


def test_boot_entry_outside_bootstrap_trips_audit():
    """有人绕过 privd 往 boot_entry 里加了一项（引导解析之外它必须是空的）：审计按 guard 被改动处理，断网。
    对照：审计暂停时这一项真的让 privboot 的用户连了出去，抓包检查能发现。"""
    ctl("audit", "pause")
    try:
        ns("router", "nft", "add", "element", "inet", "guard", "boot_entry", f"{{ {WEB} . tcp . 80 }}", check=True)
        ns("router", "nft", "add", "element", "netdev", "guard_nd", "nd_entry", f"{{ {WEB} . tcp . 80 }}", check=True)
        with uplink_capture() as cap:
            r = ns("router", *AS_BOOT, *CURL, "-sS", "-m", "3", f"http://{WEB}/")
            assert r.stdout.strip() == HOME_PUBLIC, "boot_entry 里的一项对 privboot 的用户有效（预期如此）"
        v = cap.violations()
        assert any(WEB in x for x in v), f"抓包检查没有发现发往 {WEB} 的包：{v}"
    finally:
        ctl("audit", "resume")
    st = wait_state("emergency", timeout=10)
    assert st["reason"] == "guard_boot_entry_unexpected", st
    assert client_http(timeout=2) is None
    assert ctl("recover")["ok"] is True
    wait_state("protected", timeout=60)
    assert _boot_entry_empty(), "恢复时集合按期望状态重写"
    nd = ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_entry").stdout
    assert f"{WEB} . tcp . 80" not in nd


def test_pending_uplink_mode_goes_into_first_model(unconfigured):
    """还没有配置时设手动地址（D75）：先记在内存里、立刻生效，第一份配置建好时并进去。
    被占用的地址照样被拒绝；手动地址没有上游给的 DNS，引导解析没有明文的退路。"""
    r = ctl("set-uplink", "static", "192.168.1.1/24", "192.168.1.254", check=False)
    assert r["ok"] is False and r["error"].startswith("uplink_address_in_use"), r
    assert ctl("set-uplink", "static", "192.168.1.50/24", "192.168.1.1")["status"]["state"] == "unconfigured"
    assert ctl("model").get("model") is None
    plan = _import("--apply", DOMAIN_LINK)["bootstrap"]
    assert plan["plain_dns"] == [], plan
    # 拨号：账号密码从标准输入读；网卡层马上按拨号放行 PPPoE 帧，ppp 网卡算上联口（模拟环境没有拨号脚本）
    assert ctl("set-uplink", "pppoe", input="user@isp\nisp-pw\n")["ok"] is True
    assert '"eth0"' in ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_pppoe").stdout
    assert "ppp-eth0" in ns("router", "nft", "list", "set", "inet", "guard", "uplink_ifaces").stdout
    assert ctl("set-uplink", "static", "192.168.1.50/24", "192.168.1.1")["ok"] is True
    assert "elements" not in ns("router", "nft", "list", "set", "netdev", "guard_nd", "nd_pppoe").stdout
    assert _import("--apply", REALITY_LINK)["ok"]
    wait_state("protected", timeout=60)
    m = ctl("model")["model"]
    assert m["uplink_addr"] == {"eth0": {"mode": "static", "address": "192.168.1.50/24", "gateway": "192.168.1.1"}}
    assert client_http() == EXIT_SINGLE
    # 有了配置以后，设上联口就是普通的配置事务
    assert ctl("set-uplink", "dhcp")["ok"] is True
    assert "uplink_addr" not in ctl("model")["model"]


# 经 CDN 中转加 ECH 的节点（D117，sim/tests/test_l2_ech.py 开头有完整的说明）：VPS-A 的 9451 端口，固定自签证书。
# ECH 的配置在 HTTPS 记录里，DoH 服务器和 8.8.8.8 都能查到
CDN_PORT = 9451
CDN_UUID = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
CDN_CERT = (SIM_DIR / "conf/certs/cdn.test.crt").read_text()
CDN_ECH = "".join(ln.strip() for ln in (SIM_DIR / "conf/certs/cdn-ech.configs").read_text().splitlines()
                  if not ln.startswith("-----"))
HIDDEN = b"hidden.cdn.test"
CDN_JSON = json.dumps({"outbounds": [{
    "type": "vless", "tag": "CDN-ECH", "server": ENTRY[0], "server_port": CDN_PORT, "uuid": CDN_UUID,
    "tls": {"enabled": True, "server_name": "hidden.cdn.test", "certificate": CDN_CERT, "ech": {"enabled": True}},
    "transport": {"type": "ws", "path": "/cdn", "headers": {"Host": "hidden.cdn.test"}}}]})
CDN_LINK = (f"vless://{CDN_UUID}@{ENTRY[0]}:{CDN_PORT}?security=tls&sni=hidden.cdn.test&type=ws&host=hidden.cdn.test"
            "&path=%2Fcdn&ech=hidden.cdn.test+udp://1.1.1.1#CDN-ECH")
# 地址是域名、带着 ECH 配置的节点：地址只经 DoH 解析
CDN_NAME_LINK = (f"vless://{CDN_UUID}@hidden.cdn.test:{CDN_PORT}?security=tls&sni=hidden.cdn.test&type=ws"
                 "&host=hidden.cdn.test&path=%2Fcdn&ech="
                 + CDN_ECH.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D") + "#CDN-ECH-NAME")


def _no_ech_names_in_log(since: str) -> None:
    new = _log("privd.log")[len(since):]
    assert "hidden.cdn.test" not in new and "cdn-ech.test" not in new, "日志里不该有节点的域名和 ECH 的公共名称"


def test_ech_config_over_doh_at_first_setup(unconfigured):
    """全是 IP、开着 ECH 但没给配置的节点（D117）：没有同意时返回 bootstrap_required，计划里写明要查 ECH 配置的名字，
    上联口上什么都不发。同意后只经 DoH 查 HTTPS 记录（这时还没有隧道），查到的配置存进节点；第一份配置建好，线路能用。
    上游给的明文 DNS 没有用到，全程抓包里没有真正的域名。"""
    logs = {f: _log(f) for f in ("doh.log", "dns-isp.log")}
    plog = _log("privd.log")
    with uplink_capture(allowed=set()) as cap:
        r = ctl("import", "--apply", input=CDN_JSON, check=False)
        assert r["ok"] is False and r["error"] == "bootstrap_required", r
        plan = r["bootstrap"]
        assert (plan["names"], plan["fetch"], plan["ech_names"]) == ([], None, ["hidden.cdn.test"]), plan
        assert plan["doh"] == [DOH_BAD, DOH_GOOD], plan
        time.sleep(2)
    assert_no_leak(cap)
    assert {f: _log(f) for f in logs} == logs, "没有同意时不该联系任何服务器"
    assert privd_status()["state"] == "unconfigured" and _boot_entry_empty()

    with uplink_capture(allowed=DOH | {(ENTRY[0], "tcp", CDN_PORT)}) as cap:
        r = ctl("import", "--apply", "--bootstrap", input=CDN_JSON, check=False)
        assert r["ok"] and r["import"]["applied"], r
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert_no_leak(cap)
    assert HIDDEN not in cap.path.read_bytes(), "真正的域名不该出现在上联口上"
    p = r["import"]
    assert [(a["name"], a.get("ech")) for a in p["added"]] == [("CDN-ECH", "cdn-ech.test")], p
    rep = p["bootstrap"]
    assert (rep["method"], rep["resolved"]) == ("doh", []), rep
    assert rep["ech"] == [{"name": "hidden.cdn.test", "resolver": DOH_GOOD, "found": True}], rep
    new = [ln.split() for ln in _log("doh.log")[len(logs["doh.log"]):].splitlines()]
    assert [f[1:5] for f in new] == [[DOH_GOOD, HOME_PUBLIC, "hidden.cdn.test", "65"]], new
    assert _log("dns-isp.log") == logs["dns-isp.log"], "ECH 配置只经 DoH 查"
    node = ctl("model")["model"]["nodes"][0]
    assert node["tls"]["ech"] == {"config": CDN_ECH}, node
    assert _boot_entry_empty() and not _privboot_procs()
    _no_ech_names_in_log(plog)


def test_ech_without_doh_skips_the_node_and_sends_no_plain_query(unconfigured):
    """DoH 服务器都连不上：开着 ECH 的节点，要查的名字（ECH 配置、域名地址）不经上游的明文 DNS 发出，也不为它们做
    网页登录的检测。没给配置的跳过（ech_config_unavailable），地址是域名的跳过（ech_doh_unreachable）。
    同一次粘贴里全是 IP 的节点照常建第一份配置。"""
    ns("core", "nft", "add", "table", "ip", "blockdoh", check=True)
    ns("core", "nft", "add", "chain", "ip", "blockdoh", "f", "{ type filter hook forward priority 0; }", check=True)
    ns("core", "nft", "add", "rule", "ip", "blockdoh", "f", "ip", "daddr", f"{{ {DOH_GOOD}, {DOH_BAD} }}", "drop",
       check=True)
    doh, isp, plog = _log("doh.log"), _log("dns-isp.log"), _log("privd.log")
    try:
        with uplink_capture(allowed=DOH | {(ENTRY[0], "tcp", 443)}) as cap:
            text = f"{REALITY_LINK}\n{CDN_LINK}\n{CDN_NAME_LINK}\n"
            r = ctl("import", "--apply", "--bootstrap", input=text, check=False)
            assert r["ok"] and r["import"]["applied"], r
            wait_state("protected", timeout=60)
            assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
        assert_no_leak(cap)
    finally:
        ns("core", "nft", "delete", "table", "ip", "blockdoh")
    from scapy.all import IP, UDP

    p = r["import"]
    assert len(p["added"]) == 1 and p["added"][0].get("ech") is None, p
    reasons = {s["name"]: s["reason"].split(":")[0] for s in p["skipped"]}
    assert reasons == {"CDN-ECH": "ech_config_unavailable", "CDN-ECH-NAME": "ech_doh_unreachable"}, p
    rep = p["bootstrap"]
    assert (rep["method"], rep["resolved"]) == ("doh", []), rep
    assert rep["ech"] == [{"name": "hidden.cdn.test", "resolver": None, "found": False}], rep
    assert _log("doh.log") == doh and _log("dns-isp.log") == isp
    assert not [q for q in cap.from_router() if q.haslayer(UDP) and q[UDP].dport == 53], "不该有明文 DNS"
    assert not cap.portal_probes()
    assert HIDDEN not in cap.path.read_bytes()
    assert {q[IP].dst for q in cap.from_router() if q.haslayer(IP)} <= {DOH_GOOD, DOH_BAD, ENTRY[0]}
    assert _boot_entry_empty()
    _no_ech_names_in_log(plog)
