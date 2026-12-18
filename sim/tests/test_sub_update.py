"""订阅定时更新（DESIGN.md §11.5、D89）：privd 按时间表经系统线路拉取订阅，按节点的身份对应前后两次的节点，然后
- 没有变化：只保存流量、到期信息和节点名，引擎不重启（引擎的进程号、生成的引擎配置、guard 的集合都不变）；
- 有变化：经配置事务应用；健康检查不过回退、原有节点保留；固定用的节点不在了改回自动；
- 拉取失败、没有可用节点、校验有错误：原有节点保留；
- 出现这个订阅以前没有的提示、明文 http 的订阅有变化：等用户确认（手动更新的预览和确认）；
- 关着定时更新的订阅不拉；拉取期间配置被改过不应用、稍后重试；拉取期间锁定、紧急清除、紧急断网：中止，结果丢弃。

机场由网站命名空间里的 fakenet.py 扮演：/sub/live（和 /sub/live-b）每次现读 $RUN_DIR/live-sub.txt，测试改它；旁边的
.delay、.status、.userinfo 让它慢、失败、带上流量信息；每次拉取在 web.log 里记一行 "sub live <来源>"。带域名的节点
由 8.8.8.8 的 dnsmasq 解析（$RUN_DIR/dns-hosts 里的 hosts 文件，改了马上生效）。

大多数项用 `privd ctl subscription-check`（和定时检查同一套规则），privd 按设备上的时间跑（第一次检查在 2 小时以后，
这期间不会自己检查）；最后几项用缩短的时间重启 privd，看真的定时器。每一项都标了 sub_update：conftest 只许这些测试的
privd 日志里出现「订阅自动更新」。
"""

from __future__ import annotations

import base64
import json
import subprocess
import threading
import time
import urllib.parse

import pytest

from conftest import (
    EXIT_SINGLE, HOME_PUBLIC, RUN_DIR, SIM_DIR, SIM_PASSWORD, assert_no_leak, client_http, ctl, ns, pid_alive,
    privd_status, sim, uplink_capture, wait_state, wait_until,
)

from test_web import login, web

pytestmark = [pytest.mark.usefixtures("healthy"), pytest.mark.sub_update]

LIVE = RUN_DIR / "live-sub.txt"
LIVE_B = RUN_DIR / "live-sub-b.txt"
WEB_LOG = RUN_DIR / "web.log"
DNS_LOG = RUN_DIR / "dns-8888.log"
DNS_HOSTS = RUN_DIR / "dns-hosts" / "live"
PRIVD_LOG = RUN_DIR / "privd.log"
SUB = "https://www.site.test/sub/live"
SUB_B = "https://www.site.test/sub/live-b"
PLAIN = "http://www.site.test/sub/live"
REALITY_ENTRY = {("198.51.100.10", "tcp", 443)}

_REALITY = (SIM_DIR / "conf" / "subs" / "links.txt").read_text().splitlines()[0]
_HY2 = (SIM_DIR / "conf" / "subs" / "links.txt").read_text().splitlines()[1]


def reality(name: str, host: str = "198.51.100.10", port: int = 443, fp: str = "chrome") -> str:
    """VPS-A 上的 REALITY（模拟环境里真的连得上）；fp（uTLS 指纹）不同就是另一个节点"""
    link = _REALITY.split("#")[0].replace("@198.51.100.10:443", f"@{host}:{port}").replace("fp=chrome", f"fp={fp}")
    return f"{link}#{urllib.parse.quote(name)}"


def hy2(name: str, port: int = 8443) -> str:
    """不校验证书的 Hysteria2（tls_insecure）"""
    return _HY2.split("#")[0].replace(":8443/", f":{port}/") + "#" + urllib.parse.quote(name)


def ss(name: str, ip: str = "198.51.100.10") -> str:
    return f"ss://2022-blake3-aes-128-gcm:FDKK41s5QDHiFBfdDFmyCA%3D%3D@{ip}:8388#{urllib.parse.quote(name)}"


def live(*links: str, path=LIVE, userinfo: str | None = None, status: int | None = None,
         delay: float | None = None) -> None:
    """机场这一刻给的订阅（base64 的链接列表）和它的行为"""
    path.write_text(base64.b64encode("\n".join(links).encode()).decode())
    for ext, v in (("userinfo", userinfo), ("status", status), ("delay", delay)):
        f = path.with_name(path.name + "." + ext)
        if v is None:
            f.unlink(missing_ok=True)
        else:
            f.write_text(str(v))


def check(sub: str = "sub-1", ok: bool = True) -> dict:
    """privd ctl subscription-check <sub>：这一次的结果"""
    r = ctl("subscription-check", sub, check=False)
    if ok:
        assert r.get("ok") and len(r["sub_check"]) == 1, r
        return r["sub_check"][0]
    return r


def model() -> dict:
    return ctl("model")["model"]


def group(m: dict, gid: str = "sub-1") -> dict:
    return next(g for g in m["groups"] if g["id"] == gid)


def nodes(m: dict, gid: str = "sub-1") -> list[dict]:
    by_id = {n["id"]: n for n in m["nodes"]}
    return [by_id[i] for i in group(m, gid)["members"]]


def sub_view(sid: str = "sub-1") -> dict:
    return next(g["subscription"] for g in ctl("view")["view"]["groups"] if (g["subscription"] or {}).get("id") == sid)


# 设备页的三个集合（guard_br 的 dev_seen、dev_up、dev_down）：内核随手机的流量更新（超时、字节数），和订阅更新无关。
# 有 IPv6 时手机隔一会儿就发邻居发现的包，两次快照之间总会变
DEVICE_SETS = {("bridge", "guard_br", n) for n in ("dev_seen", "dev_up", "dev_down")}


def guard_sets() -> dict:
    """guard 的全部集合和里面的元素（三层、网卡层、网桥层），设备页的三个集合除外"""
    out = json.loads(ns("router", "nft", "-j", "list", "ruleset", check=True).stdout)["nftables"]
    return {(s["family"], s["table"], s["name"]): json.dumps(s.get("elem", []), sort_keys=True)
            for s in (x["set"] for x in out if "set" in x) if (s["family"], s["table"], s["name"]) not in DEVICE_SETS}


def ports_settled() -> None:
    """有线口的隔离检测（privd 启动或网线插上以后约 8 秒）做完时改 guard 的 client_ports、nd_client_ports，和订阅
    更新无关：拍快照前等每个口都过了"检测中"，免得前面的测试重启 privd 以后的检测落在两次快照之间（test_split 里重启以后的两个测试加起来不到 5 秒）"""
    ports = lambda: ctl("view")["view"].get("ports", [])  # noqa: E731
    assert wait_until(lambda: all(p["state"] != "checking" for p in ports()), timeout=20), f"有线口还在检测：{ports()}"


def engine() -> dict:
    """引擎此刻的样子：进程号和它启动的时刻（进程号被重用也认得出）、生成的引擎配置、guard 的集合"""
    ports_settled()
    pid = privd_status()["engine_pid"]
    start = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[19]
    return {"pid": pid, "start": start, "config": (RUN_DIR / "privd" / "engine.json").read_bytes(), "sets": guard_sets(),
            "restarts": privd_status()["engine_restarts"]}


def assert_engine_untouched(before: dict, what: str) -> None:
    after = engine()
    assert (after["pid"], after["start"]) == (before["pid"], before["start"]), f"{what}：引擎重启了"
    assert after["restarts"] == before["restarts"], what
    assert after["config"] == before["config"], f"{what}：引擎配置变了"
    changed = [k for k in before["sets"] if before["sets"][k] != after["sets"].get(k)]
    assert not changed and after["sets"].keys() == before["sets"].keys(), f"{what}：guard 的集合变了：{changed}"


def size(f) -> int:
    return f.stat().st_size if f.exists() else 0


def since(f, at: int) -> str:
    return f.read_bytes()[at:].decode(errors="replace") if f.exists() else ""


def fetches(text: str, name: str = "live") -> list[str]:
    """web.log 里这段时间对 /sub/<name> 的请求的来源"""
    return [ln.split()[2] for ln in text.splitlines() if ln.startswith(f"sub {name} ")]


def outcome_lines(text: str, sid: str = "sub-1") -> list[str]:
    return [ln for ln in text.splitlines() if f"订阅自动更新（{sid}）：" in ln]


def import_sub(url: str = SUB, *links: str, switch: bool = True, name: str | None = None) -> str:
    """导入一个订阅（建同名的单跳线路），switch 时全局切到这条线路：订阅的群组就是当前线路（也是系统线路）的第一跳，
    引擎配置和 guard 的白名单里都有它的节点。返回订阅的 id"""
    args = ["import", "--apply"] + (["--name", name] if name else []) + [url]
    r = ctl(*args, check=False)
    assert r.get("ok"), r
    sid = r["import"]["subscription"]
    if switch:
        assert ctl("switch-line", r["import"]["chain"])["ok"]
        wait_state("protected", timeout=60)
        assert client_http() == EXIT_SINGLE
    return sid


@pytest.fixture
def sub():
    """订阅 sub-1（https，两个 REALITY 节点：指纹 chrome、firefox），当前线路 sub-1-c 的第一跳"""
    live(reality("R1"), reality("R2", fp="firefox"))
    assert import_sub(SUB) == "sub-1"
    yield
    live()


# ---------------- 没有变化：引擎不重启 ----------------

def test_unchanged_results_keep_the_engine(sub):
    """(a) 一模一样的回答；(b) 同样的节点换了顺序；(d) 只改了节点名和流量、到期信息：都只保存，引擎的进程号、生成的
    引擎配置、guard 的集合都不变。流量信息、节点名照样保存；成员和先后不变"""
    members = group(model())["members"]
    base = engine()
    for what, links, info in [
        ("(a) 一模一样", [reality("R1"), reality("R2", fp="firefox")], None),
        ("(b) 换了顺序", [reality("R2", fp="firefox"), reality("R1")], None),
        ("(d) 只改名字和流量", [reality("R1 改名"), reality("R2", fp="firefox")],
         "upload=5; download=6; total=107374182400; expire=1924992000"),
    ]:
        live(*links, userinfo=info)
        r = check()
        assert (r["outcome"], r.get("codes")) == ("unchanged", None), (what, r)
        assert not r["preview"].get("changed") and r["preview"]["unchanged"] == 2, (what, r["preview"])
        assert_engine_untouched(base, what)
        m = model()
        assert group(m)["members"] == members, what
    assert [n["name"] for n in nodes(m)] == ["R1 改名", "R2"], "节点名保存了"
    assert m["subscriptions"][0]["userinfo"] == {"upload": 5, "download": 6, "total": 107374182400,
                                                 "expire": 1924992000}, "流量、到期信息保存了"
    log = PRIVD_LOG.read_text()
    assert len(outcome_lines(log)) >= 3 and all("：unchanged：" in ln for ln in outcome_lines(log)[-3:]), log[-2000:]
    v = sub_view()
    assert v["auto_update"] is True and v["check"]["outcome"] == "unchanged" and v["check"]["held"] is False, v
    assert client_http() == EXIT_SINGLE


def test_unchanged_domain_node_keeps_its_addresses():
    """(c) 带域名的节点（live-a.test）：重新解析出的地址变了（多了一个），和原来的有交集，沿用原来的地址：
    引擎不重启、guard 的白名单不变。对照：没有交集时换成新的地址，这是变化，经配置事务应用"""
    DNS_HOSTS.write_text("198.51.100.10 live-a.test\n")
    try:
        live(reality("D", host="live-a.test"))
        import_sub(SUB)
        assert nodes(model())[0]["addresses"] == ["198.51.100.10"] and nodes(model())[0]["host"] == "live-a.test"
        base = engine()
        DNS_HOSTS.write_text("198.51.100.10 live-a.test\n198.51.100.77 live-a.test\n")
        mark = size(DNS_LOG)
        r = check()
        assert "198.51.100.77" in since(DNS_LOG, mark), "8.8.8.8 真的给了新的解析结果：\n" + since(DNS_LOG, mark)
        assert r["outcome"] == "unchanged" and not r["preview"].get("readdressed") and not r["preview"].get("changed"), r
        assert_engine_untouched(base, "(c) 解析结果有交集")
        assert nodes(model())[0]["addresses"] == ["198.51.100.10"], "沿用原来的地址"
        # 对照：解析结果和原来的没有交集（只剩一个不通的地址）：有变化，经配置事务应用（健康检查不过就回退）
        DNS_HOSTS.write_text("198.51.100.77 live-a.test\n")
        r = check()
        assert r["outcome"] == "rolled_back" and r["preview"]["readdressed"][0]["host"] == "live-a.test", r
        assert nodes(model())[0]["addresses"] == ["198.51.100.10"], "回退：原来的地址留着"
    finally:
        DNS_HOSTS.write_text("")
        live()


# ---------------- 用户的修改保留 ----------------

def test_user_renamed_node_keeps_its_name(sub):
    """用户给订阅的节点改了名：之后同样的订阅（机场给的名字没变）是没有变化，名字还是用户的，引擎不动"""
    assert ctl("node-rename", "sub-1-1", "我的入口")["ok"]
    before = engine()
    live(reality("R1"), reality("R2", fp="firefox"))
    r = check()
    assert r["outcome"] == "unchanged", r
    assert_engine_untouched(before, "改过名的节点")
    n = nodes(model())[0]
    assert (n["name"], n.get("renamed")) == ("我的入口", True), n


def test_user_deleted_node_stays_deleted(sub):
    """用户删掉了订阅里的一个节点：之后同样的订阅不再把它加回来（没有变化，引擎不动），预览里写明它保持删除"""
    assert ctl("node-delete", "sub-1-2")["ok"]
    wait_state("protected", timeout=60)
    before = engine()
    live(reality("R1"), reality("R2", fp="firefox"))
    r = check()
    assert r["outcome"] == "unchanged" and not r["preview"]["added"], r
    assert r["preview"]["still_deleted"] == 1, r["preview"]
    assert_engine_untouched(before, "删掉的节点")
    m = model()
    assert group(m)["members"] == ["sub-1-1"] and len(m["subscriptions"][0]["dropped"]) == 1, m["subscriptions"]
    assert ctl("update-subscription", "sub-1")["import"]["still_deleted"] == 1, "手动更新的预览里也写明"


# ---------------- 有变化 ----------------

def test_real_change_is_applied_through_the_tunnel(sub):
    """机场多给了一个节点：经配置事务应用（引擎重启），新节点在群组里、排在原来的后面；线路照常；
    拉订阅从隧道出去（网站看到的是出口），整个过程上联口只有当前线路的入口"""
    old = group(model())["members"]
    before = engine()
    web = size(WEB_LOG)
    live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"))
    with uplink_capture(allowed=REALITY_ENTRY) as cap:
        r = check()
        assert r["outcome"] == "applied", r
        wait_state("protected", timeout=60)
        assert client_http() == EXIT_SINGLE
    assert_no_leak(cap)
    m = model()
    assert group(m)["members"][:2] == old and len(group(m)["members"]) == 3, group(m)
    assert nodes(m)[2]["name"] == "R3" and nodes(m)[2]["id"] == "sub-1-3"
    assert [a["name"] for a in r["preview"]["added"]] == ["R3"] and r["preview"]["unchanged"] == 2
    assert engine()["pid"] != before["pid"], "有变化：引擎重启"
    src = fetches(since(WEB_LOG, web))
    assert src and set(src) == {EXIT_SINGLE}, f"订阅从隧道出口拉取：{src}"
    assert HOME_PUBLIC not in since(WEB_LOG, web)
    assert "：applied：已经配置事务应用：新增 1 个" in PRIVD_LOG.read_text()
    assert sub_view()["check"]["outcome"] == "applied"


@pytest.mark.parametrize("case", ["fetch_failed", "no_usable_nodes", "invalid"])
def test_failures_keep_the_old_nodes(sub, case):
    """拉取失败（机场回 500）、没有可用节点（只有不支持的协议）、节点校验有错误（地址是组播地址）：
    原有节点保留，引擎不动。校验有错误的节点在逐个检查时跳过（import.rs 的 to_nodes），
    这里只剩它一个，所以和只有不支持的协议一样是"没有可用节点"。只有 IPv6 地址的入口只是提示，不算错误（D115）"""
    before, members = engine(), group(model())["members"]
    if case == "fetch_failed":
        live(reality("R1"), status=500)
        want = ["http_status"]
    elif case == "no_usable_nodes":
        live("naive+https://x:y@1.2.3.4:443#T")
        want = ["no_usable_nodes"]
    else:
        live(reality("MC", host="224.0.0.10"))
        want = ["no_usable_nodes"]
    r = check()
    assert (r["outcome"], r["codes"]) == ("kept", want), r
    assert group(model())["members"] == members
    assert_engine_untouched(before, case)
    assert sub_view()["check"]["codes"] == want
    assert f"：kept：原有节点保留（{'，'.join(want)}）" in PRIVD_LOG.read_text()


def _held_then_confirmed(links: list[str], codes: list[str]) -> None:
    """这次的变更等确认：原有节点保留、引擎不动，节点页显示等待确认；用户走手动更新的预览（写明为什么）和确认，应用了"""
    before, members = engine(), group(model())["members"]
    live(*links)
    r = check()
    assert (r["outcome"], r["codes"]) == ("held", codes), r
    assert group(model())["members"] == members, "原有节点保留"
    assert_engine_untouched(before, "等待确认")
    v = sub_view()
    assert v["check"]["held"] is True and v["check"]["codes"] == codes, v
    # 手动更新：预览里有新节点和提示，确认以后应用
    p = ctl("update-subscription", "sub-1")["import"]
    assert p.get("changed") and {i["code"] for i in p["issues"]} >= set(codes), p
    r = ctl("update-subscription", "sub-1", "--apply")
    assert r["ok"] and r["import"]["applied"], r
    wait_state("protected", timeout=60)
    assert len(group(model())["members"]) == len(members) + 1
    assert sub_view()["check"]["held"] is False, "确认以后不再等待"
    assert client_http() == EXIT_SINGLE


def test_new_identifiable_first_hop_is_held(sub):
    """第一跳的群组里以前只有 REALITY，这次多了一个 Shadowsocks（第一跳可识别的协议，§9）"""
    _held_then_confirmed([reality("R1"), reality("R2", fp="firefox"), ss("SS")], ["entry_protocol_identifiable"])


def test_new_lan_address_node_is_held(sub):
    """多了一个局域网地址的节点（D61）"""
    _held_then_confirmed([reality("R1"), reality("R2", fp="firefox"), reality("LAN", host="192.168.1.20")],
                         ["node_address_local"])


def test_new_insecure_node_is_held_unless_the_group_had_one(sub):
    """多了一个不校验证书的节点：群组里以前没有，等确认；确认以后群组里有了，再来一个不校验证书的节点照常应用"""
    _held_then_confirmed([reality("R1"), reality("R2", fp="firefox"), hy2("HY2")], ["tls_insecure"])
    live(reality("R1"), reality("R2", fp="firefox"), hy2("HY2"), hy2("HY2-2", port=8444))
    r = check()
    assert r["outcome"] == "applied" and [a["name"] for a in r["preview"]["added"]] == ["HY2-2"], r
    wait_state("protected", timeout=60)


def test_first_batch_nodes_join_on_the_next_update(sub):
    """升级以前订阅里被跳过的 Trojan、VMess 等节点（L1，§9"第一批协议的做法"的订阅自动更新）：下一次更新时加入群组。
    带 TLS 的 Trojan 没有带来新的提示，直接应用；不带 TLS 的 VMess 放在第一跳可识别（S1），等用户确认"""
    trojan = "trojan://trojan-sim-password@198.51.100.10:9443?security=tls&sni=l1.test#T"
    vmess = {"v": "2", "ps": "VM", "add": "198.51.100.10", "port": "9445", "id": "0b7d5e43-91c2-4f6a-b8e1-2d3c4b5a6978",
             "aid": "0", "scy": "auto", "net": "ws", "path": "/vm", "tls": ""}
    live(reality("R1"), reality("R2", fp="firefox"), trojan)
    r = check()
    assert r["outcome"] == "applied" and [a["protocol"] for a in r["preview"]["added"]] == ["trojan"], json.dumps(r, ensure_ascii=False)
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_SINGLE
    _held_then_confirmed([reality("R1"), reality("R2", fp="firefox"), trojan,
                          "vmess://" + base64.b64encode(json.dumps(vmess).encode()).decode()],
                         ["entry_protocol_identifiable"])


def test_plain_http_subscription_changes_are_held():
    """明文 http 的订阅（D73：响应在隧道出口之后可能被篡改）：没有变化照样只保存；有变化一律等确认"""
    live(reality("R1"), reality("R2", fp="firefox"))
    import_sub(PLAIN)
    before = engine()
    live(reality("R1 改名"), reality("R2", fp="firefox"))
    assert check()["outcome"] == "unchanged"
    assert_engine_untouched(before, "明文 http、没有变化")
    assert nodes(model())[0]["name"] == "R1 改名"
    _held_then_confirmed([reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari")],
                         ["subscription_plain_http"])
    live()


def test_removed_pinned_node_reverts_to_automatic(sub):
    """固定用的节点不在新的订阅里了：群组改回自动（和手动更新一样），记成 unpinned"""
    assert ctl("group-select", "sub-1", "sub-1-2")["ok"]
    wait_state("protected", timeout=60)
    live(reality("R1"), reality("R3", fp="safari"))
    r = check()
    assert r["outcome"] == "unpinned" and r["preview"]["unpinned"], r
    g = group(model())
    assert g.get("selected") is None and g["policy"] == "latency" and g["members"] == ["sub-1-1", "sub-1-3"], g
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_SINGLE
    assert "：unpinned：" in PRIVD_LOG.read_text()


def test_update_that_breaks_the_line_is_rolled_back(sub):
    """机场把节点都换成了连不上的（端口上没有服务）：健康检查不过，回退，原有节点保留，线路照常"""
    members = group(model())["members"]
    live(reality("坏的", port=4443))
    r = check()
    assert (r["outcome"], r["codes"]) == ("rolled_back", ["health_check_failed"]), r
    assert group(model())["members"] == members
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_SINGLE
    assert sub_view()["check"]["outcome"] == "rolled_back"


# ---------------- 手动更新：确认的就是应用的（管理界面） ----------------

def _web_update(s: str, apply: bool) -> dict:
    """管理界面的手动更新（以 privweb 的身份、带会话）"""
    return web({"cmd": "update_subscription", "id": "sub-1", "apply": apply}, session=s)


FEED_A = (reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"))
FEED_B = (reality("R1"), reality("R2", fp="firefox"), reality("LAN", host="192.168.1.20"), reality("R4", fp="ios"))


def test_web_confirmation_applies_exactly_what_was_previewed(sub):
    """用户在管理界面看的预览是 A（多一个 R3）；看完以后机场换成了 B（多一个局域网地址的节点和 R4），用户按"应用"：
    应用的是预览过的 A，不再拉取（明文 http 的订阅尤其要紧：两次拉取之间内容可能被出口之后的网络改掉）"""
    s = login()
    live(*FEED_A)
    web0 = size(WEB_LOG)
    p = _web_update(s, False)
    assert p["ok"] and [a["name"] for a in p["import"]["added"]] == ["R3"], p
    live(*FEED_B)
    r = _web_update(s, True)
    assert r["ok"] and r["import"]["applied"], r
    wait_state("protected", timeout=60)
    names = [n["name"] for n in nodes(model())]
    assert names == ["R1", "R2", "R3"], f"应用的不是预览过的内容：{names}"
    assert len(fetches(since(WEB_LOG, web0))) == 1, "应用时不再拉取：" + since(WEB_LOG, web0)
    live()


def test_web_confirmation_after_a_config_change_is_a_conflict(sub):
    """预览以后配置被改过（这里：给一个节点改了名）：按"应用"是 conflict，什么都不应用"""
    s = login()
    live(*FEED_A)
    assert _web_update(s, False)["ok"]
    assert ctl("node-rename", "vpsa", "改了名的入口")["ok"]
    r = _web_update(s, True)
    assert (r["ok"], r.get("error")) == (False, "conflict"), r
    assert len(group(model())["members"]) == 2, "什么都没有应用"
    live()


def test_web_confirmation_after_lock_shows_a_fresh_preview(sub):
    """预览以后锁定、解锁（预览随之作废）：按"应用"不会拉了就应用，而是重新拉取、给出新的预览（refetched），不应用；
    用户再确认一次，应用的就是这一份"""
    s = login()
    live(*FEED_A)
    assert _web_update(s, False)["ok"]
    ctl("lock")
    sim("unlock")
    s = login()
    web0 = size(WEB_LOG)
    r = _web_update(s, True)
    assert r["ok"] and not r["import"]["applied"] and r["import"].get("refetched"), r
    assert [a["name"] for a in r["import"]["added"]] == ["R3"]
    assert len(group(model())["members"]) == 2, "没有应用"
    assert len(fetches(since(WEB_LOG, web0))) == 1, "重新拉取了一次"
    r = _web_update(s, True)
    assert r["ok"] and r["import"]["applied"], r
    wait_state("protected", timeout=60)
    assert [n["name"] for n in nodes(model())] == ["R1", "R2", "R3"]
    live()


# ---------------- 中止 ----------------

def _abort_during_fetch(action, why: str) -> float:
    """机场回答得慢（20 秒）；拉取期间做 action：这一次检查中止、结果丢弃（新节点没有应用）。
    返回 action 以后多久这次检查结束（秒）"""
    live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"), delay=20)
    web, plog = size(WEB_LOG), size(PRIVD_LOG)
    out: dict = {}
    t = threading.Thread(target=lambda: out.setdefault("r", ctl("subscription-check", "sub-1", check=False)))
    t.start()
    try:
        assert wait_until(lambda: fetches(since(WEB_LOG, web)), timeout=30), "拉取没有开始"
        acted = time.monotonic()
        action()
    finally:
        t.join(timeout=120)
        took = time.monotonic() - acted
        live()
    assert not t.is_alive()
    r = out["r"]
    assert r.get("ok") and r["sub_check"][0]["outcome"] == "aborted", r
    assert f"订阅更新：正在进行的拉取已中止（{why}）" in since(PRIVD_LOG, plog)
    return took


def test_lock_during_fetch_aborts_and_applies_nothing(sub):
    _abort_during_fetch(lambda: ctl("lock"), "锁定")
    sim("unlock")
    assert len(group(model())["members"]) == 2, "什么都没有应用"


def test_lockdown_during_fetch_aborts(sub):
    """紧急断网时引擎照常在跑（只封客户端的网段）、拉取的连接没有断：中止靠的是中止标志，privd 马上杀掉 privparse，
    不等机场那 20 秒"""
    took = _abort_during_fetch(lambda: ctl("lockdown", "on"), "紧急断网")
    assert took < 8, f"紧急断网以后 {took:.1f} 秒检查才结束：拉取没有被中止"
    ctl("lockdown", "off")
    assert len(group(model())["members"]) == 2


def test_wipe_during_fetch_aborts(sub):
    _abort_during_fetch(lambda: ctl("wipe", input=f"{SIM_PASSWORD}\n"), "紧急清除")
    assert privd_status()["state"] == "unconfigured"


@pytest.mark.parametrize("state", ["lockdown_on", "not_protected", "locked"])
def test_no_fetch_while_the_conditions_are_not_met(sub, state):
    """条件不满足（紧急断网开着、引擎停了不在已保护状态、锁着）：不拉取，什么都不记，返回原因（定时检查就顺延）"""
    live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"))
    web, plog = size(WEB_LOG), size(PRIVD_LOG)
    if state == "lockdown_on":
        ctl("lockdown", "on")
    elif state == "not_protected":
        ctl("engine", "stop")
        wait_state("fail_closed", timeout=30)
    else:
        ctl("lock")
    try:
        r = check(ok=False)
        assert (r.get("ok"), r.get("error")) == (False, state), r
    finally:
        if state == "lockdown_on":
            ctl("lockdown", "off")
        elif state == "not_protected":
            ctl("engine", "start")
            wait_state("protected", timeout=60)
        else:
            sim("unlock")
        live()
    assert fetches(since(WEB_LOG, web)) == [], "条件不满足时不拉取"
    assert outcome_lines(since(PRIVD_LOG, plog)) == []
    assert len(group(model())["members"]) == 2 and sub_view()["check"] is None


# ---------------- 定时器（缩短的时间） ----------------

FAST = {"SUB_UPDATE_FIRST_MS": "4000", "SUB_UPDATE_INTERVAL_MS": "600000", "SUB_UPDATE_RETRY_MS": "2000",
        "SUB_UPDATE_GAP_MS": "300", "SUB_UPDATE_SHORT_MS": "3000"}


def _restart_privd(env: dict | None = None) -> float:
    """重启 privd（口令模式：解锁，等到已保护）。返回已保护的那一刻（单调时钟）"""
    if pid_alive(RUN_DIR / "privd.pid"):
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
        assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
    sim("start-privd", env=env)
    return time.monotonic()


@pytest.fixture
def fast_privd():
    """测试里用 restart() 换成缩短了定时更新时间的 privd（第一次检查在已保护以后 4–6 秒，订阅之间 0.3–1.5 秒，
    配置被改过 3 秒后重试，之后 10 分钟一次）。测试结束（失败也一样）换回设备上的时间"""
    yield lambda: _restart_privd(FAST)
    _restart_privd()


def test_timer_checks_after_start_and_skips_subscriptions_with_auto_update_off(fast_privd):
    """真的定时器：启动、解锁、进入已保护状态以后 4–6 秒（缩短的 2–3 小时）第一次检查；关着定时更新的订阅不拉
    （网站的日志里没有它的请求），同一时刻开着的那个照常拉"""
    live(reality("R1"), reality("R2", fp="firefox"))
    live(reality("B1"), path=LIVE_B)
    import_sub(SUB, switch=False)
    import_sub(SUB_B, switch=False)
    assert ctl("subscription-set", "sub-2", "off")["ok"]
    assert [s.get("auto_update", True) for s in model()["subscriptions"]] == [True, False]
    assert sub_view("sub-2")["auto_update"] is False and sub_view("sub-1")["check"] is None
    # 定时器从启动（解锁）以后算
    web = size(WEB_LOG)
    protected = fast_privd()
    assert wait_until(lambda: outcome_lines(PRIVD_LOG.read_text()), timeout=30), "定时器没有检查订阅"
    elapsed = time.monotonic() - protected
    assert 3.5 <= elapsed <= 20, f"第一次检查在已保护以后 4–6 秒（另有最多 5 秒的检查间隔和拉取）：{elapsed:.1f} 秒"
    time.sleep(4)  # 订阅之间最多 1.5 秒：sub-2 要是开着，这时早就拉过了
    new = since(WEB_LOG, web)
    assert fetches(new, "live") and not fetches(new, "live-b"), new
    assert outcome_lines(PRIVD_LOG.read_text(), "sub-2") == []
    assert "：unchanged：" in outcome_lines(PRIVD_LOG.read_text())[0]
    assert sub_view("sub-1")["check"]["outcome"] == "unchanged" and sub_view("sub-2")["check"] is None
    live()


def test_conflict_is_not_applied_and_retried_soon(fast_privd):
    """拉取期间配置被改过（这里：用户给一个节点改了名）：这次不应用（conflict），3 秒后（缩短的 5 分钟）定时器重试，应用了"""
    live(reality("R1"), reality("R2", fp="firefox"))
    import_sub(SUB)
    fast_privd()
    assert wait_until(lambda: outcome_lines(PRIVD_LOG.read_text()), timeout=30), "第一次定时检查"
    live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"), delay=4)
    web, plog = size(WEB_LOG), size(PRIVD_LOG)
    out: dict = {}
    t = threading.Thread(target=lambda: out.setdefault("r", ctl("subscription-check", "sub-1", check=False)))
    t.start()
    try:
        assert wait_until(lambda: fetches(since(WEB_LOG, web)), timeout=30), "拉取没有开始"
        assert ctl("node-rename", "vpsa", "改了名的入口")["ok"]
    finally:
        t.join(timeout=120)
        # 重试的时候机场照常回答
        live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"))
    r = out["r"]["sub_check"][0]
    assert r["outcome"] == "conflict", r
    assert len(group(model())["members"]) == 2, "这一次没有应用"
    assert "：conflict：拉取期间配置已被修改" in since(PRIVD_LOG, plog)
    assert wait_until(lambda: "：applied：" in since(PRIVD_LOG, plog), timeout=30), since(PRIVD_LOG, plog)
    wait_state("protected", timeout=60)
    m = model()
    assert len(group(m)["members"]) == 3 and m["nodes"][0]["name"] == "改了名的入口", "重试时在改过的配置上应用"
    live()


def test_timer_defers_while_emergency_cut_off_is_on(fast_privd):
    """到点时紧急断网开着：不检查（不拉取），顺延；关掉以后马上检查"""
    live(reality("R1"), reality("R2", fp="firefox"))
    import_sub(SUB)
    web = size(WEB_LOG)
    fast_privd()
    ctl("lockdown", "on")
    try:
        time.sleep(12)  # 第一次检查的时刻（已保护以后 4–6 秒）早就过了
        assert fetches(since(WEB_LOG, web)) == [] and outcome_lines(PRIVD_LOG.read_text()) == [], "紧急断网时不拉取"
    finally:
        ctl("lockdown", "off")
    assert wait_until(lambda: outcome_lines(PRIVD_LOG.read_text()), timeout=20), "关掉紧急断网以后应该检查"
    assert fetches(since(WEB_LOG, web)) and "：unchanged：" in outcome_lines(PRIVD_LOG.read_text())[0]
    live()
