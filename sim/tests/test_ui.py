"""给管理界面的接口（DESIGN.md §12.3，路线图 R2）：视图和窄修改，都以 privweb（uid 1007）的身份调用。

- privweb 读不到整份配置（model 只有 root 能读），也不能整份换掉（apply 只有 root）；
- 视图里只有允许给的字段：没有任何节点的凭据、订阅地址的路径和参数、拨号密码、MAC、ULA 前缀；
- 改名、删节点和群组、建或改线路、删线路：参数不对、被引用的东西都直接拒绝，什么都不改；
  合格的照常走配置事务，健康检查不过就回滚。改线路的整个过程上联口只有入口的包。
"""

import json
import subprocess
import time

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, WEB, assert_no_leak, client_http, ctl, privd_status,
    uplink_capture, wait_state, wait_until,
)
from test_bootstrap import REALITY_LINK, unconfigured  # noqa: F401（unconfigured 是夹具）
from test_vault import _restart_privd
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

BASE = json.loads((SIM_DIR / "model.json").read_text())
SS_ENTRY = {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}
REALITY = {(ENTRY[0], "tcp", 443)}
SS_B = {(EXIT_MULTI, "tcp", 8388), (EXIT_MULTI, "udp", 8388)}
# VPS-B 上的 Shadowsocks（sim/conf/vps-b.json），做单跳线路时网站看到的是 VPS-B 的地址
SS_B_LINK = f"ss://2022-blake3-aes-128-gcm:V94bJiCg9fZfqQWuwHbPwg%3D%3D@{EXIT_MULTI}:8388#VPS-B"
SUB_TOKEN = "tok3n5ecret0a9z8y7"
SUB = f"https://www.site.test/sub/base64?token={SUB_TOKEN}"


SECRET_KEYS = ("password", "uuid", "public_key", "short_id", "obfs_password", "certificate", "private_key",
               "peer_public_key", "pre_shared_key")


def _secrets(model: dict) -> list[str]:
    """数据模型里所有不该给界面看的东西（每一行至少 8 个字符的片段；证书按行拆开）"""
    out = [SUB_TOKEN]
    for n in model["nodes"]:
        out += [str(n[k]) for k in SECRET_KEYS if n.get(k)]
    for mode in model.get("uplink_addr", {}).values():
        if mode.get("password"):
            out.append(mode["password"])
    out += list(model.get("uplink_macs", {}).values())
    if model.get("ula_prefix"):
        out.append(model["ula_prefix"].split("::")[0])
    return [ln for s in out for ln in s.splitlines() if len(ln) >= 8 and "-----" not in ln]


def _call(req: dict, s: str) -> dict:
    return web(req, session=s)


def test_web_peer_cannot_read_or_replace_the_whole_config():
    s = login()
    assert web({"cmd": "model"}, session=s) == {"ok": False, "error": "forbidden"}
    assert web({"cmd": "apply", "model": BASE}, session=s) == {"ok": False, "error": "forbidden"}
    assert ctl("model")["model"]["exit_mode"]["active"] == "c2", "root 照样能读"


def test_view_has_what_the_pages_need_and_no_secrets():
    """视图：状态、当前线路、每条线路每一跳的群组和现在选中的节点、群组和节点（只有名字、协议、主机、端口）、
    订阅只有主机名、上联口。整份配置里的凭据一个都没有（对照：它们都在 root 读到的配置里）。"""
    assert ctl("import", "--apply", "--no-chain", SUB)["ok"], "经隧道导入一个带令牌参数的订阅"
    s = login()
    v = _call({"cmd": "view"}, s)["view"]
    text = json.dumps(v, ensure_ascii=False)
    full = ctl("model")["model"]
    secrets = _secrets(full)
    assert len(secrets) > 10 and all(x in json.dumps(full) for x in secrets), "对照：机密都在整份配置里"
    leaked = [x for x in secrets if x in text]
    assert not leaked, f"视图里出现了机密：{leaked}"
    assert v["status"]["exit_ip"] == EXIT_MULTI and v["active_chain"] == "c2" and v["mode"] == "global"
    c2 = next(c for c in v["chains"] if c["id"] == "c2")
    assert [h["group"] for h in c2["hops"]] == ["g-entry", "g-exit"]
    assert [h["selected"]["id"] for h in c2["hops"]] == ["vpsa", "vpsb"], "每一跳现在选中的节点"
    sub = next(g for g in v["groups"] if g["subscription"])
    assert sub["subscription"]["host"] == "www.site.test" and sub["subscription"]["updated"] > 0
    assert sub["subscription"]["userinfo"]["total"] == 107374182400
    assert {n["protocol"] for n in sub["nodes"]} == {"vless-reality", "hysteria2"}
    assert v["uplinks"] == [{"dev": "eth0", "mode": "dhcp", "address": None, "gateway": None, "username": None,
                             "up": True}]
    assert [s_["index"] for s_ in v["segments"]] == [1]
    node = next(n for g in v["groups"] for n in g["nodes"] if n["id"] == "vpsa")
    assert set(node) == {"id", "name", "protocol", "host", "port", "alive", "latency_ms", "exit_ip", "exit_country",
                         "measured_at", "exit_failed"}
    assert set(sub) == {"id", "name", "policy", "pinned", "in_use", "nodes", "subscription", "exit_countries"}


def test_refused_mutations_change_nothing():
    """被引用的、不存在的、参数不对的：直接拒绝，带上谁在用它；配置和存储都不变。"""
    s = login()
    before = ctl("model")["model"]
    enc = (RUN_DIR / "state" / "config.enc").read_bytes()
    cases = [
        ({"cmd": "group_delete", "id": "g-entry"}, "group_in_use", [{"kind": "chain", "id": "c1"}, {"kind": "chain", "id": "c2"}]),
        ({"cmd": "chain_delete", "id": "c2"}, "chain_in_use", [{"kind": "active", "id": "c2"}, {"kind": "system", "id": "c2"}]),
        ({"cmd": "node_delete", "id": "vpsb"}, "node_last_in_group", None),
        ({"cmd": "chain_put", "name": "x", "hops": ["g-entry", "nope"]}, "no_such_group", [{"kind": "group", "id": "nope"}]),
        ({"cmd": "chain_put", "name": "x", "hops": []}, "chain_hops_invalid", None),
        ({"cmd": "chain_put", "id": "nope", "name": "x", "hops": ["g-entry"]}, "no_such_chain", None),
        ({"cmd": "node_rename", "id": "vpsa", "name": "  "}, "name_invalid", None),
        ({"cmd": "node_rename", "id": "nope", "name": "x"}, "no_such_node", None),
        ({"cmd": "group_rename", "id": "nope", "name": "x"}, "no_such_group", None),
    ]
    for req, code, refs in cases:
        r = _call(req, s)
        assert r["ok"] is False and r["error"] == code, (req, r)
        if refs is not None:
            assert r["refs"] == refs, (req, r)
        assert not r.get("rolled_back"), req
    assert _call({"cmd": "node_delete", "id": "vpsb"}, s)["refs"][0] == {"kind": "group", "id": "g-exit"}
    assert ctl("model")["model"] == before
    assert (RUN_DIR / "state" / "config.enc").read_bytes() == enc, "被拒绝的修改不碰存储"
    assert client_http() == EXIT_MULTI


def test_chain_edits_are_transactions_and_leak_free():
    """建线路、切过去、换掉它的跳、删线路、改名：每个都是配置事务；上联口全程只有用到的入口。"""
    s = login()
    with uplink_capture(allowed=SS_ENTRY | REALITY) as cap:
        r = _call({"cmd": "chain_put", "name": "REALITY 单跳", "hops": ["g-entry-reality"]}, s)
        assert r["ok"] and r["id"] == "line-1", r
        assert "single_hop_sees_both" in {i["code"] for i in r["issues"]}
        assert _call({"cmd": "switch_line", "chain": "line-1"}, s)["ok"]
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
        # 换掉当前线路的跳：照常走事务，切成多跳以后从出口出去
        r = _call({"cmd": "chain_put", "id": "line-1", "name": "REALITY 多跳", "hops": ["g-entry-reality", "g-exit"]}, s)
        assert r["ok"] and r["id"] == "line-1", r
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
        assert _call({"cmd": "chain_delete", "id": "line-1"}, s)["error"] == "chain_in_use"
        assert _call({"cmd": "switch_line", "chain": "c2"}, s)["ok"]
        assert _call({"cmd": "chain_delete", "id": "line-1"}, s)["ok"]
        assert _call({"cmd": "node_rename", "id": "vpsa", "name": "入口 A"}, s)["ok"]
        assert _call({"cmd": "group_rename", "id": "g-exit", "name": "出口 B"}, s)["ok"]
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    v = _call({"cmd": "view"}, s)["view"]
    assert "line-1" not in {c["id"] for c in v["chains"]}
    assert next(g for g in v["groups"] if g["id"] == "g-exit")["name"] == "出口 B"
    assert next(n for g in v["groups"] for n in g["nodes"] if n["id"] == "vpsa")["name"] == "入口 A"


def test_first_setup_line_can_be_deleted_after_a_switch(unconfigured):
    """首次配置建的线路（当前线路，首次配置时也记作 system_chain）：导入第二个节点、切到它以后，第一条线路和它的群组
    都能删。全局模式下系统线路就是当前线路（§8.2）；以前 system_chain 一直指着第一条线路，这条线路和它的群组永远删不掉
    （chain_in_use，system），视图里的系统线路也是它。整个过程状态都是已保护，上联口上只有两个入口"""
    with uplink_capture(allowed=REALITY | SS_B) as cap:
        r = ctl("import", "--apply", REALITY_LINK)
        assert r["ok"] and r["import"]["applied"], r
        first, first_group = r["import"]["chain"], r["import"]["group"]
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
        m = ctl("model")["model"]
        assert m["exit_mode"] == {"mode": "global", "active": first} and m["system_chain"] == first, m["exit_mode"]
        r = ctl("import", "--apply", SS_B_LINK)
        assert r["ok"] and r["import"]["applied"], r
        second, second_group = r["import"]["chain"], r["import"]["group"]
        s = login()
        assert _call({"cmd": "switch_line", "chain": second}, s)["ok"]
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15), "单跳到 VPS-B：网站看到 VPS-B 的地址"
        v = _call({"cmd": "view"}, s)["view"]
        assert (v["active_chain"], v["system_chain"]) == (second, second), "系统线路跟着当前线路"
        r = _call({"cmd": "chain_delete", "id": first}, s)
        assert r["ok"], r
        r = _call({"cmd": "group_delete", "id": first_group}, s)
        assert r["ok"], r
        assert wait_state("protected", timeout=60)["line"] == second
        assert client_http() == EXIT_MULTI
        # 现在的线路照样删不掉（它是当前线路，也是系统线路）
        r = _call({"cmd": "chain_delete", "id": second}, s)
        assert r["error"] == "chain_in_use" and r["refs"] == [{"kind": "active", "id": second},
                                                              {"kind": "system", "id": second}], r
    assert_no_leak(cap)
    m = ctl("model")["model"]
    assert [c["id"] for c in m["chains"]] == [second] and [g["id"] for g in m["groups"]] == [second_group]
    assert m["system_chain"] == second, "留下的 system_chain 指向现在的线路，配置照样合格"


def test_failed_health_check_rolls_back():
    """把当前线路的入口换成一个连不通的群组（密码错的节点）：健康检查不过，回滚，配置和连通性都不变。
    群组不再被线路用以后可以删，连同它的节点。"""
    bad = "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@198.51.100.10:8388#坏节点"
    r = ctl("import", "--apply", "--no-chain", bad)
    assert r["ok"], r
    group = r["import"]["group"]
    s = login()
    before = ctl("model")["model"]
    with uplink_capture(allowed=SS_ENTRY) as cap:
        r = _call({"cmd": "chain_put", "id": "c2", "name": "多跳", "hops": [group, "g-exit"]}, s)
        assert r["ok"] is False and r["error"] == "health_check_failed" and r["rolled_back"] is True, r
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
    assert_no_leak(cap)
    assert ctl("model")["model"] == before
    r = _call({"cmd": "group_delete", "id": group}, s)
    assert r["ok"], r
    m = ctl("model")["model"]
    assert group not in {g["id"] for g in m["groups"]} and "坏节点" not in {n["name"] for n in m["nodes"]}


def _slow_stream() -> subprocess.Popen:
    """客户端经隧道开一条一分钟的慢速连接（每秒一行）"""
    proc = subprocess.Popen(
        ["ip", "netns", "exec", "ms-client", "curl", "-sS", "-N", "-m", "50", f"http://{WEB}/slow"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    time.sleep(3)
    assert proc.poll() is None, "慢速连接应该还在进行"
    return proc


def _names(v: dict) -> tuple[dict, dict]:
    return ({n["id"]: n["name"] for g in v["groups"] for n in g["nodes"]}, {g["id"]: g["name"] for g in v["groups"]})


def test_edits_the_engine_cannot_see_do_not_restart_it():
    """改名不改变引擎配置：不重启引擎、不打断连接（§11.3），保存下来，privd 重启以后还在。
    对照：改了引擎配置的修改照常重启引擎。"""
    s = login()
    pid = privd_status()["engine_pid"]
    proc = _slow_stream()
    try:
        assert _call({"cmd": "node_rename", "id": "vpsa", "name": "入口甲"}, s)["ok"]
        assert _call({"cmd": "group_rename", "id": "g-exit", "name": "出口乙"}, s)["ok"]
        time.sleep(2)
        assert proc.poll() is None, "改名不该打断正在进行的连接"
        st = privd_status()
        assert st["engine_pid"] == pid and st["state"] == "protected", st
    finally:
        proc.kill()
    out = proc.stdout.read().split()
    assert len(out) >= 4, f"连接一直在传：{out}"
    nodes, groups = _names(_call({"cmd": "view"}, s)["view"])
    assert nodes["vpsa"] == "入口甲" and groups["g-exit"] == "出口乙"

    _restart_privd(unlock=True)
    wait_state("protected", timeout=60)
    nodes, groups = _names(web({"cmd": "view"}, session=login())["view"])
    assert nodes["vpsa"] == "入口甲" and groups["g-exit"] == "出口乙", "改名存下来了"

    # 对照：新建线路改变了引擎配置，引擎照常重启
    s = login()
    pid = privd_status()["engine_pid"]
    r = _call({"cmd": "chain_put", "name": "对照", "hops": ["g-entry"]}, s)
    assert r["ok"], r
    assert privd_status()["engine_pid"] != pid, "引擎配置变了就重启"
    assert _call({"cmd": "chain_delete", "id": r["id"]}, s)["ok"]
    assert client_http() == EXIT_MULTI


def test_failed_save_fails_the_transaction():
    """存储写不进去（这里用一个挡路的目录模拟）：不重启的修改和重启的修改都失败，配置不变。
    挡的是保存时先写的 `.config.enc.new` 本身（换名到目录上失败）：临时文件名是随机的（sys::write_atomic），
    挡以前固定的临时文件名 `..config.enc.new.tmp` 挡不住，保存照样成功（docs/sim-findings.md 发现 39 的 A2）"""
    s = login()
    before = ctl("model")["model"]
    pid = privd_status()["engine_pid"]
    blocker = RUN_DIR / "state" / ".config.enc.new"
    blocker.mkdir()
    try:
        r = _call({"cmd": "node_rename", "id": "vpsa", "name": "存不下"}, s)
        assert r["ok"] is False and r["error"] == "save_failed" and r["rolled_back"] is True, r
        assert privd_status()["engine_pid"] == pid, "不重启的修改失败了也不碰引擎"
        r = _call({"cmd": "chain_put", "name": "存不下", "hops": ["g-entry"]}, s)
        assert r["ok"] is False and r["error"] == "save_failed" and r["rolled_back"] is True, r
    finally:
        blocker.rmdir()
    assert ctl("model")["model"] == before
    nodes, _ = _names(_call({"cmd": "view"}, s)["view"])
    assert nodes["vpsa"] == next(n["name"] for n in before["nodes"] if n["id"] == "vpsa")
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)
