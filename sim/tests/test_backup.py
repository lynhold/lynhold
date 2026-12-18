"""配置备份和恢复（S-2，DESIGN.md D133，§12.2"配置备份的做法"、§12.4）。

经真的管理界面（手机命名空间里的 TLS 客户端 → privweb → privd）。要验证的是：

- 导出要管理员口令；文件是加密的（开头是格式标记，里面找不到任何明文的配置）；
- 口令错、文件被改过、不是备份文件：什么都不改，错误分开报；
- 先看摘要（数量），确认以后才恢复；紧急清除以后在首次启动向导里恢复，线路这时断着也保留下来（断网保护中），
  线路回来以后自己恢复，节点、线路、设备的名字都回来了；
- 本设备自己的设置（ULA 前缀、紧急断网）以本设备此刻的为准；发请求的这台设备不会被备份里的拉黑名单关在外面；
- 大的请求体只有恢复这一条路由收，而且有上限；
- 日志里只有"已导出""已恢复"两行，没有内容。
"""

import base64
import json
import os
import subprocess
import time

import pytest
from conftest import (
    EXIT_MULTI,
    EXIT_SINGLE,
    RUN_DIR,
    SIM_DIR,
    SIM_PASSWORD,
    assert_no_leak,
    client_http,
    ctl,
    link_mac,
    pid_alive,
    privd_status,
    sim,
    uplink_capture,
    wait_state,
    wait_until,
)
from test_privweb import call, login, session_of
from test_vault import _secrets
from test_web import login as socket_login
from test_web import web

pytestmark = pytest.mark.usefixtures("healthy")

LOG = RUN_DIR / "privd.log"
BASE = json.loads((SIM_DIR / "model.json").read_text())
OTHER_ULA = "fdaa:bbbb:dddd::/48"


def _export(cookie: str, password: str = SIM_PASSWORD) -> dict:
    return call("/api/backup_export", "POST", {"password": password}, cookie=cookie)


def _restore(cookie: str | None, data: str, password: str = SIM_PASSWORD, apply: bool = False, **kw) -> dict:
    return call("/api/backup_restore", "POST", {"data": data, "password": password, "apply": apply}, cookie=cookie,
                timeout=kw.pop("timeout", 120), **kw)


def _apply(model: dict) -> None:
    path = RUN_DIR / "backup-test-model.json"
    path.write_text(json.dumps(model))
    ctl("apply", str(path))


def _model() -> dict:
    return ctl("model")["model"]


def _log_from(offset: int) -> str:
    with open(LOG, "rb") as f:
        f.seek(offset)
        return f.read().decode("utf-8", "replace")


@pytest.fixture
def base_after():
    """测试改过 ULA 前缀、设备名单，或者从清除以后恢复（新的随机 ULA）：结束后换回基线配置"""
    yield
    if privd_status()["state"] not in ("unconfigured", "locked"):
        _apply(BASE)


def test_export_needs_the_password_and_is_encrypted():
    """导出：口令错误是 auth_failed（和登录同一个限速器）；文件开头是 MASKBAK1，里面没有任何明文的配置"""
    s = login()
    r = _export(s, "wrong-password")
    assert (r["status"], r["json"]["error"]) == (401, "auth_failed"), r
    start = LOG.stat().st_size
    r = _export(s)
    assert r["status"] == 200 and r["json"]["ok"], r
    assert r["h"]["cache-control"] == "no-store", r["h"]
    raw = base64.b64decode(r["json"]["backup"])
    assert raw[:8] == b"MASKBAK1" and len(raw) < 2 << 20, raw[:16]
    leaked = [x for x in _secrets() if x.encode() in raw]
    assert not leaked, f"备份里出现了明文：{leaked}"
    # 两次导出盐不同：文件不同
    assert base64.b64decode(_export(s)["json"]["backup"]) != raw
    new = _log_from(start)
    assert new.count("配置：已导出备份") == 2, new


def test_wrong_password_or_broken_files_change_nothing():
    """恢复：口令错误 backup_auth_failed；文件里任何一个字节被改过也是它（认证加密）；不是备份文件 backup_invalid。
    这几种都不改配置"""
    s = login()
    data = _export(s)["json"]["backup"]
    raw = bytearray(base64.b64decode(data))
    before = _model()

    def err(d: str, password: str = SIM_PASSWORD, apply: bool = True) -> tuple:
        r = _restore(s, d, password, apply)
        return r["status"], (r["json"] or {}).get("error")

    assert err(data, "wrong-password-1") == (422, "backup_auth_failed")
    flipped = bytearray(raw)
    flipped[len(raw) // 2] ^= 1
    assert err(base64.b64encode(bytes(flipped)).decode()) == (422, "backup_auth_failed")
    salt = bytearray(raw)
    salt[30] ^= 1  # 文件头里的盐（文件头也是认证数据）
    assert err(base64.b64encode(bytes(salt)).decode()) == (422, "backup_auth_failed")
    magic = bytearray(raw)
    magic[0] ^= 1
    assert err(base64.b64encode(bytes(magic)).decode()) == (422, "backup_invalid")
    assert err(base64.b64encode(os.urandom(500)).decode()) == (422, "backup_invalid")
    assert err("this is not base64 !!") == (422, "backup_invalid")
    assert err(base64.b64encode(raw[:60]).decode()) == (422, "backup_invalid")
    assert _model() == before
    assert privd_status()["state"] == "protected"


@pytest.mark.usefixtures("base_after")
def test_restore_after_emergency_wipe_with_the_line_down():
    """先看摘要（只有数量，不改配置）。紧急清除，首次启动向导里设好管理员密码，从备份恢复：这时出口 VPS 停着，
    配置照样保存（断网保护中，上联口上只有发往入口的包）；VPS 回来以后自己回到已保护，节点、线路、设备的名字都在"""
    phone = link_mac("client", "c0")
    s = login()
    r = call("/api/device_set", "POST", {"mac": phone, "name": "Backup Phone"}, cookie=s)
    assert r["status"] == 200, r
    data = _export(s)["json"]["backup"]
    before = _model()
    r = _restore(s, data)
    assert r["status"] == 200, r
    assert r["json"]["backup_summary"] == {"nodes": len(BASE["nodes"]), "chains": len(BASE["chains"]),
                                           "subscriptions": 0, "split_rules": 0, "devices": 1}, r["json"]
    assert _model() == before, "只看摘要不改配置"

    r = call("/api/wipe", "POST", {}, cookie=s)
    assert r["status"] == 200, r
    assert privd_status()["state"] == "unconfigured"
    r = call("/api/init", "POST", {"method": "passphrase", "password": SIM_PASSWORD})
    assert r["status"] == 200, r
    s = session_of(r)
    start = LOG.stat().st_size
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    try:
        with uplink_capture() as cap:
            r = _restore(s, data, apply=True, timeout=200)
            assert r["status"] == 200 and r["json"]["backup_summary"]["nodes"] == len(BASE["nodes"]), r
            st = wait_until(lambda: (x := privd_status())["state"] == "fail_closed" and x, timeout=60)
            assert st and st["reason"] == "line_down", privd_status()
            assert client_http(timeout=2) is None
    finally:
        sim("start-vps", "b")
    assert_no_leak(cap)

    def back():
        client_http(timeout=1)  # 有人在试：每 LINE_RECHECK_SECS 查一次
        return privd_status()["state"] == "protected"

    assert wait_until(back, timeout=60, interval=0.5), privd_status()
    assert client_http() == EXIT_MULTI
    m = _model()
    assert [n["id"] for n in m["nodes"]] == [n["id"] for n in BASE["nodes"]]
    assert [c["id"] for c in m["chains"]] == [c["id"] for c in BASE["chains"]]
    assert m["devices"] == [{"mac": phone, "name": "Backup Phone"}]
    assert m["uplinks"] == BASE["uplinks"]
    assert m["ula_prefix"] and m["ula_prefix"] != BASE["ula_prefix"], "还没有配置时 ULA 前缀是这台设备新生成的"
    new = _log_from(start)
    assert "配置：已从备份恢复" in new
    for x in ("Backup Phone", phone, *_secrets()):
        assert x not in new, f"日志里出现了 {x}"


@pytest.mark.usefixtures("base_after")
def test_restore_keeps_this_device_settings_and_never_blocks_the_requester():
    """备份里这台手机是拉黑的（名字叫 Backup Phone），另有一台没名字的拉黑设备。恢复前本设备换了 ULA 前缀、开着紧急断网：
    恢复以后 ULA 前缀和紧急断网照旧；发请求的手机不拉黑（名字留着），另一台照样拉黑"""
    phone = link_mac("client", "c0")
    other = "02:00:00:00:00:99"
    m = _model()
    m["devices"] = [{"mac": phone, "name": "Backup Phone", "blocked": True}, {"mac": other, "blocked": True}]
    _apply(m)
    assert client_http(timeout=2) is None, "拉黑的手机上不了网"
    data = web({"cmd": "backup_export", "password": SIM_PASSWORD}, session=socket_login())["backup"]

    _apply({**BASE, "ula_prefix": OTHER_ULA})
    ctl("lockdown", "on")
    s = login()
    r = _restore(s, data, apply=True)
    assert r["status"] == 200 and r["json"]["backup_summary"]["devices"] == 2, r
    m = _model()
    assert m["devices"] == [{"mac": phone, "name": "Backup Phone"}, {"mac": other, "blocked": True}], m["devices"]
    assert m["ula_prefix"] == OTHER_ULA
    assert privd_status()["locked"] is True, "紧急断网以本设备此刻的为准"
    ctl("lockdown", "off")
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15), "发请求的手机没有被拉黑"


def test_only_the_restore_route_takes_a_big_body():
    """别的路由请求体上限 256 KiB；恢复这一条 3 MiB（privweb），privd 按备份的上限再查一次（backup_too_large）。
    没登录照样先读完再拒绝（401），读的人数有上限（每个地址一个、总共两个）"""
    s = login()
    big = "A" * (400 * 1024)
    assert call("/api/login", "POST", {"password": big})["status"] == 413
    assert call("/api/import", "POST", {"input": big}, cookie=s)["status"] == 413
    r = _restore(s, big)
    assert (r["status"], r["json"]["error"]) == (422, "backup_invalid"), r
    r = _restore(None, big)
    assert (r["status"], r["json"]["error"]) == (401, "auth_required"), r
    r = _restore(s, "A" * (2900 * 1024))
    assert (r["status"], r["json"]["error"]) == (422, "backup_too_large"), r
    # 超过 3 MiB：先回 413，再读掉还在发的请求体，对方收得到这个回复（finding 71）
    r = _restore(s, "A" * (3 << 20))
    assert r.get("status") == 413, r
    assert privd_status()["state"] == "protected"
    assert pid_alive(RUN_DIR / "privweb.pid")


def test_one_big_upload_per_address_at_a_time():
    """读大的请求体之前先拿名额（每个地址 1 个）：手机上一个恢复的请求体还在慢慢发，第二个大的请求回 429
    （界面上是"稍后再试"，不是"内容太大"）；第一个发完照常处理，名额还回去以后第二个也照常处理"""
    import threading

    s = login()
    big = "A" * (400 * 1024)
    body = json.dumps({"data": big, "password": "x", "apply": False})
    head = ("POST /api/backup_restore HTTP/1.1\r\nHost: 10.88.1.1\r\nContent-Type: application/json\r\nX-CSRF: 1\r\n"
            f"Origin: https://10.88.1.1\r\nCookie: __Host-sid={s}\r\nContent-Length: {len(body)}\r\n\r\n")
    slow = {}
    t = threading.Thread(target=lambda: slow.update(call("/api/backup_restore", "POST", slow=[head + body[:1000], body[1000:]],
                                                          gap=5)))
    t.start()
    time.sleep(2)
    r = _restore(s, big)
    assert (r["status"], r["json"]["error"], r["h"].get("retry-after")) == (429, "too_many_requests", "1"), r
    t.join(timeout=30)
    assert (slow["status"], slow["json"]["error"]) == (422, "backup_invalid"), slow
    r = _restore(s, big)
    assert (r["status"], r["json"]["error"]) == (422, "backup_invalid"), r


@pytest.mark.usefixtures("base_after")
def test_restore_a_subscription_with_a_hostname_node():
    """备份里的订阅和写成域名的节点（首次配置时经引导解析、用户同意直连一次，D76）：清除以后恢复，不再解析、
    不再直连订阅服务器，上联口上只有发往入口的包（地址随配置保存）；出口照旧，订阅还在"""
    from test_privweb import SUB

    s = login()
    assert call("/api/wipe", "POST", {}, cookie=s)["status"] == 200
    s = session_of(call("/api/init", "POST", {"method": "passphrase", "password": SIM_PASSWORD}))
    r = call("/api/import", "POST", {"input": SUB, "apply": True, "bootstrap": True}, cookie=s, timeout=120)
    assert r["status"] == 200 and r["json"]["import"]["applied"], r
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    data = _export(s)["json"]["backup"]
    summary = _restore(s, data)["json"]["backup_summary"]
    assert summary["subscriptions"] == 1, summary

    assert call("/api/wipe", "POST", {}, cookie=s)["status"] == 200
    s = session_of(call("/api/init", "POST", {"method": "passphrase", "password": SIM_PASSWORD}))
    with uplink_capture() as cap:
        r = _restore(s, data, apply=True)
        assert r["status"] == 200, r
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert_no_leak(cap)
    assert len(_model()["subscriptions"]) == 1
