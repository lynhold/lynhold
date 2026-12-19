"""分流（D99，DESIGN.md §8.6）：按规则把一部分客户端流量交给另一条加密线路，没命中的照旧走当前线路。

当前线路是 c1（Shadowsocks 单跳，网站看到 VPS-A），规则线路是 c3（REALITY → VPS-B，网站看到 VPS-B）：两条线路的入口
不一样（VPS-A 的 8388 和 443），白名单要是两条线路入口的并集。模拟环境的解析器把 *.site.test 都解析成网站。

- 域名规则：后缀（这个名字和它下面的，不含只是字面上相似的 xsfx.site.test）、完整域名、关键字；
- IP 段规则：只管客户端直接按地址发起的连接（经本设备解析的连接目的地址是 FakeIP，按域名匹配）；
- 嗅探：客户端绕开本设备的解析、直接按地址连，HTTP 的 Host、TLS 的服务器名是规则里的域名，同样命中（浏览器自己的
  加密 DNS 时就是这样）；经本设备解析的连接只按客户端问的名字匹配，Host 写别的名字也不让它绕开规则；
- A/AAAA 以外的查询：命中规则的名字经规则线路的出口解析；
- 规则线路断了（VPS-B 停了）：命中的连接失败、不改走别的线路，没命中的照常；状态仍是已保护，status.split_down 里有它；
  上联口上只有两个入口的包；VPS-B 回来以后自己恢复；
- 规则在锁定、重启以后还在；规则用着的线路不能删；清空规则以后白名单只剩当前线路的入口；
- 按网段模式下同样生效；整张表经管理界面提交，最大的表也在请求体的上限以内。
"""

import json
import subprocess

import pytest
import webclient

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, ctl, dig, ns,
    pid_alive, privd_status, sim, uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
SS = {(A, "tcp", 8388), (A, "udp", 8388)}
REALITY = {(A, "tcp", 443)}
FAR_IP = "93.184.216.50"
CERT = RUN_DIR / "privweb" / "cert.pem"


def split_set(rules: list) -> dict:
    return ctl("split-set", input=json.dumps(rules), check=False)


def with_rules(rules: list, line: str = "c1") -> list:
    """当前线路切到 line，再换上这张规则表；返回 privd 保存下来的规则"""
    sim("switch-line", line)
    r = split_set(rules)
    assert r["ok"], r
    wait_state("protected", timeout=60)
    return ctl("model")["model"].get("split_rules", [])


def http_host(target: str, host: str, timeout: float = 4) -> str | None:
    """客户端连 target（地址：直接连；名字：经本设备解析），HTTP 的 Host 写 host"""
    r = ns("client", "curl", "--noproxy", "*", "-sS", "-m", str(timeout), "-H", f"Host: {host}", f"http://{target}/", timeout=timeout + 5)
    return r.stdout.strip() if r.returncode == 0 else None


def https_direct(name: str, ip: str, timeout: float = 6) -> str | None:
    """客户端绕开本设备的解析，直接连 ip 的 443，TLS 的服务器名是 name（浏览器自己的加密 DNS 时的样子）"""
    r = ns("client", "curl", "--noproxy", "*", "-sS", "-k", "-m", str(timeout), "--resolve", f"{name}:443:{ip}", f"https://{name}/",
           timeout=timeout + 5)
    return r.stdout.strip() if r.returncode == 0 else None


def sb_entry() -> str:
    return ns("router", "nft", "list", "set", "inet", "guard", "sb_entry", check=True).stdout


def dns_queries(mark: int) -> list[tuple[str, str, str]]:
    """8.8.8.8 从第 mark 个字节以后收到的查询：（类型，名字，来源）"""
    import re

    text = (RUN_DIR / "dns-8888.log").read_text(errors="replace")[mark:]
    return re.findall(r"query\[(\w+)\] (\S+) from (\S+)", text)


def test_names_match_suffix_full_domain_and_keyword():
    """后缀匹配这个名字和它下面的（字面上相似的 xsfx 不算）；完整域名只匹配它自己；关键字匹配含有它的。没命中的、按 IP
    访问的走当前线路。上联口上只有两条线路的入口；白名单是两个入口的并集，清空规则以后只剩当前线路的"""
    with_rules([{"name": "视频", "chain": "c3", "suffixes": ["sfx.site.test"], "domains": ["full.site.test"],
                 "keywords": ["kwmatch"]}])
    want = {
        "sfx.site.test": EXIT_MULTI, "a.sfx.site.test": EXIT_MULTI, "xsfx.site.test": EXIT_SINGLE,
        "full.site.test": EXIT_MULTI, "a.full.site.test": EXIT_SINGLE, "a-kwmatch-b.site.test": EXIT_MULTI,
        "www.site.test": EXIT_SINGLE, WEB: EXIT_SINGLE,
    }
    with uplink_capture(allowed=SS | REALITY) as cap:
        got = {h: client_http(h) for h in want}
    assert got == want
    assert_no_leak(cap)
    out = sb_entry()
    assert f"{A} . tcp . 8388" in out and f"{A} . tcp . 443" in out, out
    assert split_set([])["ok"]
    wait_state("protected", timeout=60)
    out = sb_entry()
    assert f"{A} . tcp . 8388" in out and f"{A} . tcp . 443" not in out, "没有规则以后规则线路的入口不在白名单里"
    assert client_http("sfx.site.test") == EXIT_SINGLE


def test_ip_rules_only_match_direct_connections_and_sniffed_names_match():
    """IP 段规则只管客户端直接按地址的连接：按名字访问同一个地址（FakeIP）不命中。客户端绕开本设备的解析、直接按地址连，
    HTTP 的 Host、TLS 的服务器名是规则的域名：引擎从连接里认出名字，规则照样命中。经本设备解析的连接只按客户端问的
    名字匹配：Host 写别的名字（ECH 的外层名字也是这样）不让它绕开规则，Host 写规则的名字也不让别的名字命中"""
    with_rules([{"name": "按地址", "chain": "c3", "cidrs": [FAR_IP]},
                {"name": "按名字", "chain": "c3", "suffixes": ["sniff.site.test"]}])
    with uplink_capture(allowed=SS | REALITY) as cap:
        assert client_http(FAR_IP) == EXIT_MULTI
        assert client_http("far.test") == EXIT_SINGLE, "经本设备解析的连接按域名匹配"
        assert client_http(WEB) == EXIT_SINGLE
        assert http_host(WEB, "sniff.site.test") == EXIT_MULTI, "嗅探出的 Host 命中规则"
        assert http_host(WEB, "other.site.test") == EXIT_SINGLE
        assert https_direct("a.sniff.site.test", WEB) == EXIT_MULTI, "嗅探出的服务器名命中规则"
        assert https_direct("www.site.test", WEB) == EXIT_SINGLE
        assert http_host("sniff.site.test", "other.site.test") == EXIT_MULTI, "经本设备解析的按问的名字，Host 盖不掉"
        assert http_host("www.site.test", "sniff.site.test") == EXIT_SINGLE
    assert_no_leak(cap)


def test_names_ending_in_a_dot_match():
    """名字末尾带点（完整写法，"a.dot.site.test."）和不带点的是同一个名字，三种域名规则都照样命中：经本设备解析的；直接按
    地址连、从 HTTP 的 Host 认出来的。sing-box 1.14.11 及以前，后一种遇到后缀和完整域名的规则不命中，连接从当前线路
    出去（发现 100）。TLS 的服务器名规范不许带点（RFC 6066），引擎认不出这种，不测"""
    with_rules([{"name": "带点", "chain": "c3", "suffixes": ["dot.site.test"], "domains": ["fulldot.site.test"],
                 "keywords": ["kwdot.site"]}])
    names = ("a.dot.site.test.", "fulldot.site.test.", "x.kwdot.site.test.")
    with uplink_capture(allowed=SS | REALITY) as cap:
        got = {(how, n): f(n) for n in (*names, "www.site.test.") for how, f in (
            ("解析", client_http), ("Host", lambda n: http_host(WEB, n)))}
    assert got == {(how, n): EXIT_MULTI if n in names else EXIT_SINGLE for how, n in got}
    assert_no_leak(cap)


def test_other_queries_for_rule_names_leave_through_the_rule_line():
    """A/AAAA 照旧是 FakeIP；TXT 这类查询，命中规则的名字从规则线路的出口发出（8.8.8.8 看到 VPS-B），没命中的从当前线路
    的出口发出（VPS-A）。上联口上没有发往 8.8.8.8 的查询"""
    with_rules([{"name": "查询", "chain": "c3", "suffixes": ["txtq.site.test"]}])
    log = RUN_DIR / "dns-8888.log"
    with uplink_capture(allowed=SS | REALITY) as cap:
        mark = log.stat().st_size
        answers = dig("client", "a.txtq.site.test")
        assert answers and all(a.startswith("198.18.") or a.startswith("198.19.") for a in answers), answers
        dig("client", "TXT", "a.txtq.site.test")
        dig("client", "TXT", "b.plain.site.test")
        assert wait_until(lambda: len([q for q in dns_queries(mark) if q[0] == "TXT"]) >= 2, timeout=10), dns_queries(mark)
    assert_no_leak(cap)
    q = dns_queries(mark)
    assert ("TXT", "a.txtq.site.test", EXIT_MULTI) in q, q
    assert ("TXT", "b.plain.site.test", EXIT_SINGLE) in q, q
    assert not [x for x in q if x[1] == "a.txtq.site.test" and x[2] != EXIT_MULTI], q


def test_rule_line_down_blocks_only_matching_sites_and_recovers():
    """规则线路的出口停了：命中的连接失败、不改走当前线路；没命中的照常；状态仍是已保护，split_down 里是这条线路。
    上联口上只有两个入口的包。出口回来以后不用人管，split_down 清掉，命中的又从 VPS-B 出去"""
    with_rules([{"name": "出口", "chain": "c3", "suffixes": ["down.site.test"]}])
    assert client_http("down.site.test") == EXIT_MULTI
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "vpsb.pid"), timeout=10)
    with uplink_capture(allowed=SS | REALITY) as cap:
        def seen():
            client_http("down.site.test", timeout=1)
            st = privd_status()
            return st.get("split_down") == ["c3"] and st
        st = wait_until(seen, timeout=30, interval=0.5)
        assert st, privd_status()
        assert st["state"] == "protected" and st["exit_ip"] == EXIT_SINGLE, st
        assert client_http("down.site.test", timeout=3) is None, "命中的连接不改走别的线路"
        assert client_http("www.site.test") == EXIT_SINGLE
    assert_no_leak(cap)
    sim("start-vps", "b")

    def back():
        client_http("down.site.test", timeout=2)
        st = privd_status()
        return not st.get("split_down") and st
    assert wait_until(back, timeout=30, interval=0.5), privd_status()
    assert client_http("down.site.test") == EXIT_MULTI
    assert privd_status()["state"] == "protected"


def test_rules_survive_lock_and_restart_and_block_deleting_their_line():
    """规则随配置加密保存：锁定解锁、privd 重启以后还在、照样生效。规则用着的线路不能删（只有规则用着：chain_in_split）"""
    rules = with_rules([{"name": "保留", "chain": "c3", "suffixes": ["keep.site.test"]}])
    assert [r["name"] for r in rules] == ["保留"] and rules[0]["id"]
    r = ctl("chain-delete", "c3", check=False)
    assert (r["ok"], r["error"], r["refs"]) == (False, "chain_in_split", [{"kind": "split", "id": rules[0]["id"]}]), r
    ctl("lock")
    assert privd_status()["state"] == "locked"
    sim("unlock")
    assert ctl("model")["model"]["split_rules"] == rules
    assert client_http("keep.site.test") == EXIT_MULTI
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd")
    wait_state("protected", timeout=60)
    assert ctl("model")["model"]["split_rules"] == rules
    assert wait_until(lambda: client_http("keep.site.test") == EXIT_MULTI, timeout=15)
    assert client_http("www.site.test") == EXIT_SINGLE
    # 不合格的整张表被拒绝，原来的规则不动
    r = split_set([{"name": "坏的", "chain": "c3", "suffixes": ["bad name.test"]}])
    assert (r["ok"], r["error"]) == (False, "invalid_model"), r
    assert [(i["code"], i["detail"]) for i in r["issues"] if i["code"].startswith("split_")] == [
        ("split_domain_invalid", "suffixes[0]")], r
    assert ctl("model")["model"]["split_rules"] == rules


def test_per_segment_mode():
    """按网段模式（网段绑着 c1）：规则同样生效"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["exit_mode"] = {"mode": "per-segment", "active": "c2"}
    m["segments"][0]["chain"] = "c1"
    m["system_chain"] = "c1"
    m["split_rules"] = [{"id": "rule-1", "name": "按网段", "chain": "c3", "suffixes": ["seg.site.test"]}]
    path = RUN_DIR / "split-model.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http("www.site.test") == EXIT_SINGLE, timeout=15)
    assert client_http("seg.site.test") == EXIT_MULTI


def test_largest_table_goes_through_the_web_interface():
    """整张表经管理界面（privweb）提交：条目合计到上限（1000 个、64 KiB 以内）照样保存、生效；多一个被拒绝"""
    pin = webclient.fingerprint(CERT.read_text())
    r = webclient.call("/api/login", "POST", {"password": SIM_PASSWORD}, pin=pin)
    assert r["status"] == 200, r
    s = r["cookies"][0].split(";")[0].split("=", 1)[1]
    sim("switch-line", "c1")
    names = [f"n{i:04d}-{'x' * 40}.site.test" for i in range(999)] + ["big.site.test"]
    rules = [{"name": f"规则 {i}", "chain": "c3", "suffixes": names[i * 25:(i + 1) * 25]} for i in range(40)]
    body = json.dumps({"rules": rules}, ensure_ascii=False)
    assert 50_000 < sum(map(len, names)) <= 64 * 1024 and len(body.encode()) < 256 * 1024, len(body.encode())
    r = webclient.call("/api/split_set", "POST", {"rules": rules}, cookie=s, pin=pin, timeout=120)
    assert r["status"] == 200 and r["json"]["ok"], r
    wait_state("protected", timeout=60)
    assert client_http("big.site.test") == EXIT_MULTI
    assert client_http("www.site.test") == EXIT_SINGLE
    rules[-1]["suffixes"].append("one-more.site.test")
    r = webclient.call("/api/split_set", "POST", {"rules": rules}, cookie=s, pin=pin, timeout=120)
    assert r["json"]["error"] == "invalid_model", r
    assert "split_too_large" in [i["code"] for i in r["json"]["issues"]], r
    view = webclient.call("/api/view", cookie=s, pin=pin)["json"]["view"]
    assert len(view["split_rules"]) == 40
