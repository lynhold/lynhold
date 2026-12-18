"""胁迫口令（D37、D134，DESIGN.md §11.7）。

在要管理员口令的地方输入胁迫口令：回复和口令不对一模一样（状态码、头、正文、耗时、计入限速），回复发出之前密钥、
keystore、加密配置已经删掉，回复发出以后才做看得见的那一半（停引擎、回到首次启动、WiFi 回到设置用的、换证书）。
设没设看不出来：存储里的格式一样，状态、视图、日志里都没有。
"""

import json
import subprocess
import time

import pytest
from conftest import (
    RUN_DIR,
    SIM_PASSWORD,
    assert_no_leak,
    client_http,
    ctl,
    log_lines,
    pid_alive,
    privd_status,
    sim,
    uplink_capture,
    wait_state,
    wait_until,
)
from test_emergency import _wifi_log, rogue  # noqa: F401  （rogue 是夹具）
from test_privweb import CERT, call, login, session_of

pytestmark = pytest.mark.usefixtures("healthy")

STATE = RUN_DIR / "state"
DEVKEY = RUN_DIR / "devkey"
DURESS = "duress-horse-42"
WRONG = "wrong-horse-17"
LOG = RUN_DIR / "privd.log"


def _set(duress: str = DURESS, password: str = SIM_PASSWORD) -> dict:
    return ctl("duress-set", check=False, input=f"{password}\n{duress}\n")


def _clear() -> None:
    """healthy 收尾时换口令会把胁迫口令原样带过去：没触发清除的测试自己删掉"""
    if privd_status().get("unlock_method"):
        ctl("duress-clear", check=False, input=f"{SIM_PASSWORD}\n")


def _keystore() -> dict:
    return json.loads((STATE / "keystore.json").read_text())


def _shape(ks: dict) -> list:
    return sorted((k, len(v) if isinstance(v, str) else json.dumps(v)) for k, v in ks.items())


def _secret_files() -> list[str]:
    """能解开配置的东西：keystore、各代加密配置、实测结果、TPM 测试后端的槽"""
    names = {"keystore.json", "config.enc", "config.enc.1", "config.enc.2", "measured"}
    out = [p.name for p in STATE.iterdir() if p.name in names] if STATE.exists() else []
    return out + [p.name for p in DEVKEY.glob("slot*")]


def _log_from(offset: int) -> list[str]:
    return LOG.read_bytes()[offset:].decode(errors="replace").splitlines()


def _timed(path: str, body: dict, **kw) -> tuple[dict, float]:
    t0 = time.monotonic()
    r = call(path, "POST", body, **kw)
    return r, time.monotonic() - t0


def _same_reply(a: dict, b: dict) -> None:
    """两个回复一模一样：状态码、全部的头（顺序也一样）、正文"""
    assert (a["status"], a.get("headers"), a.get("body")) == (b["status"], b.get("headers"), b.get("body")), (a, b)


def _wait_wiped(timeout: float = 30) -> dict:
    st = wait_state("unconfigured", timeout=timeout)
    assert st["unlock_method"] is None, st
    # 清除删掉了管理页面的证书；privweb 在下一个连接时生成新的（普通的清除经 privweb 时马上换，胁迫口令的清除
    # 在后台做）。测试的客户端按证书文件比指纹，先不比指纹连一次，让新证书生成出来
    _cert_ready()
    return st


def _cert_ready() -> None:
    """清除换了证书以后，privweb 在下一个连接时才生成新的：先不比指纹连一次，等证书文件出来"""
    assert wait_until(lambda: call("/api/status", pin=False).get("status") == 200 and CERT.exists(), timeout=10)


def test_setting_rules_and_no_trace():
    """设置要管理员口令；和管理员口令太像（一样、只差大小写、多一个字符、改两个字符以内）、太短都拒绝；
    设了和没设存储里的格式一样，状态、视图、日志里都没有；新的管理员口令不能是胁迫口令；换口令时原样带过去"""
    before = _keystore()
    offset = LOG.stat().st_size
    s = login()
    try:
        for d in (SIM_PASSWORD, SIM_PASSWORD.upper(), SIM_PASSWORD + "1", SIM_PASSWORD[:-2] + "zz"):
            r = call("/api/duress_set", "POST", {"password": SIM_PASSWORD, "duress": d}, cookie=s)
            assert (r["status"], r["json"]["error"]) == (422, "duress_same"), (d, r)
        r = call("/api/duress_set", "POST", {"password": SIM_PASSWORD, "duress": "short"}, cookie=s)
        assert r["json"]["error"] == "password_too_short", r
        r = call("/api/duress_set", "POST", {"password": WRONG, "duress": DURESS}, cookie=s)
        assert (r["status"], r["json"]["error"]) == (401, "auth_failed"), r
        assert _keystore() == before, "什么都没改"
        r = call("/api/duress_set", "POST", {"password": SIM_PASSWORD, "duress": DURESS}, cookie=s)
        assert r["status"] == 200, r
        after = _keystore()
        assert _shape(after) == _shape(before), "设了和没设，存储里一样的字段、一样的长度"
        assert {k: after[k] for k in after if not k.startswith("duress_")} == \
            {k: before[k] for k in before if not k.startswith("duress_")}, "只换了胁迫口令的位置"
        st = call("/api/status", cookie=s)["body"]
        view = call("/api/view", cookie=s)["body"]
        assert "duress" not in st and "duress" not in view, "状态、视图里都没有"
        # 新的管理员口令不能是胁迫口令；换口令时胁迫口令原样带过去
        r = ctl("rekey", "passphrase", check=False, input=f"{SIM_PASSWORD}\n{DURESS}\n")
        assert (r["ok"], r["error"]) == (False, "password_is_duress"), r
        duress_fields = {k: v for k, v in _keystore().items() if k.startswith("duress_")}
        ctl("rekey", "device", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
        ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
        assert {k: v for k, v in _keystore().items() if k.startswith("duress_")} == duress_fields
        # 删掉：换成新的随机占位，格式照旧
        s = login()
        r = call("/api/duress_clear", "POST", {"password": SIM_PASSWORD}, cookie=s)
        assert r["status"] == 200, r
        assert _shape(_keystore()) == _shape(before)
        assert {k: v for k, v in _keystore().items() if k.startswith("duress_")} != duress_fields
        # 删掉以后它就是普通的错误口令：什么都不清除
        r = call("/api/login", "POST", {"password": DURESS})
        assert (r["status"], r["json"]["error"]) == (401, "auth_failed"), r
        time.sleep(3)
        assert privd_status()["state"] == "protected" and (STATE / "keystore.json").exists()
        login()
    finally:
        _clear()
    text = "\n".join(_log_from(offset))
    assert "胁迫" not in text and "duress" not in text.lower(), "日志里看不出设没设过"


def test_duress_at_login_looks_like_a_wrong_password_and_wipes():
    """登录页输入胁迫口令：回复和口令不对一模一样（状态码、头、正文、耗时）；回复到的时候密钥和加密配置已经删掉，
    状态还是已保护；回复以后才回到首次启动。期间上联口上只有发往入口的包；再登录一次（管理员口令）也只是口令不对。
    日志里和普通的紧急清除一样只有一行"紧急清除\""""
    assert _set()["ok"]
    login()  # 限速器复位：两次失败都是第一次失败，延迟一样
    wrong, t_wrong = _timed("/api/login", {"password": WRONG})
    assert (wrong["status"], wrong["json"]["error"]) == (401, "auth_failed"), wrong
    login()
    offset = LOG.stat().st_size
    fp_before = call("/api/certificate")["body"]
    with uplink_capture() as cap:
        duress, t_duress = _timed("/api/login", {"password": DURESS})
        left = _secret_files()
        st = privd_status()
        _same_reply(duress, wrong)
        assert abs(t_duress - t_wrong) < 0.4, (t_duress, t_wrong)
        assert left == [], f"回复到的时候还有 {left}"
        assert (st["state"], st["unlock_method"]) == ("protected", "passphrase"), "看得见的那一半还没做"
        again = call("/api/login", "POST", {"password": SIM_PASSWORD})
        assert (again["status"], again["json"]["error"]) == (401, "auth_failed"), again
        _wait_wiped()
        assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
        assert client_http(timeout=2) is None
    assert_no_leak(cap)
    assert call("/api/certificate")["body"] != fp_before, "管理页面的证书换了"
    assert not (STATE / "wiping").exists()
    lines = [x for x in _log_from(offset) if "清除" in x or "胁迫" in x or "duress" in x.lower()]
    assert lines == ["privd: 紧急清除"], lines


def test_duress_at_unlock_while_locked():
    """口令模式锁定以后（内存里没有数据密钥）在解锁页输入胁迫口令：和解锁口令不对一样，照样清除"""
    assert _set()["ok"]
    ctl("lock")
    wait_state("locked")
    login()
    wrong, t_wrong = _timed("/api/unlock", {"password": WRONG})
    login()
    duress, t_duress = _timed("/api/unlock", {"password": DURESS})
    left = _secret_files()
    _same_reply(duress, wrong)
    assert abs(t_duress - t_wrong) < 0.4, (t_duress, t_wrong)
    assert left == [], left
    assert privd_status()["state"] == "locked"
    _wait_wiped()


def test_duress_in_device_mode_destroys_the_device_key_first():
    """设备绑定模式：已登录时在"下载备份"里输入胁迫口令。回复（带完整的状态）和口令不对一样，回复到的时候
    TPM 里的设备密钥（测试后端的槽）已经删掉"""
    ctl("rekey", "device", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert _set()["ok"]
    assert list(DEVKEY.glob("slot*"))
    s = login()
    wrong = call("/api/backup_export", "POST", {"password": WRONG}, cookie=s)
    s = login()
    duress = call("/api/backup_export", "POST", {"password": DURESS}, cookie=s)
    left = _secret_files()
    assert (duress["status"], duress["json"]["error"]) == (401, "auth_failed"), duress
    st_w, st_d = wrong["json"].pop("status"), duress["json"].pop("status")
    assert duress["json"] == wrong["json"] and duress.get("headers") == wrong.get("headers")
    # 完整的状态：和口令不对时的一样（除了随时间变的计数）
    volatile = {"clock", "traffic", "uplink_up", "latency", "hops"}
    assert {k: v for k, v in st_d.items() if k not in volatile} == {k: v for k, v in st_w.items() if k not in volatile}
    assert st_d["unlock_method"] == "device" and st_d["state"] == "protected"
    assert left == [], left
    _wait_wiped()
    assert not list(DEVKEY.glob("slot*"))


def test_duress_on_other_password_prompts():
    """其余要管理员口令的地方（换口令、设置胁迫口令、root 不带会话的 privd ctl wipe）输入胁迫口令也清除；
    回复和口令不对一样。管理界面上的紧急清除要会话、不要口令（按住 3 秒），没有口令可认"""
    for path, body in (
        ("/api/rekey", {"new_password": "brand-new-horse", "method": "passphrase"}),
        ("/api/duress_set", {"duress": "yet-another-one"}),
    ):
        assert _set()["ok"], path
        wrong = call(path, "POST", {**body, "password": WRONG}, cookie=login())
        duress = call(path, "POST", {**body, "password": DURESS}, cookie=login())
        assert (duress["status"], duress["json"]["error"]) == (401, "auth_failed"), (path, duress)
        assert (wrong["status"], wrong["json"]["error"]) == (401, "auth_failed"), (path, wrong)
        assert _secret_files() == [], path
        _wait_wiped()
        sim("first-boot")
        wait_state("protected", timeout=60)
    # 没有会话时的 privd ctl wipe 要口令
    assert _set()["ok"]
    wrong = ctl("wipe", check=False, input=WRONG + "\n")
    duress = ctl("wipe", check=False, input=DURESS + "\n")
    # 回复里还带着完整的状态（有时钟），比错误码和状态里不随时间变的部分
    volatile = {"clock", "traffic", "uplink_up", "latency", "hops"}
    st_w, st_d = wrong.pop("status", {}), duress.pop("status", {})
    assert wrong == duress == {"ok": False, "error": "auth_failed"}, (wrong, duress)
    assert {k: v for k, v in st_d.items() if k not in volatile} == {k: v for k, v in st_w.items() if k not in volatile}
    assert _secret_files() == []
    _wait_wiped()
    sim("first-boot")
    wait_state("protected", timeout=60)


def test_restoring_a_backup_never_takes_the_duress_password():
    """恢复备份时输入的是备份文件的口令，不是本设备的：输入胁迫口令只是"打不开"，什么都不清除"""
    assert _set()["ok"]
    try:
        s = login()
        backup = call("/api/backup_export", "POST", {"password": SIM_PASSWORD}, cookie=s)["json"]["backup"]
        r = call("/api/backup_restore", "POST", {"data": backup, "password": DURESS, "apply": False}, cookie=s,
                 timeout=120)
        assert (r["status"], r["json"]["error"]) == (422, "backup_auth_failed"), r
        time.sleep(3)
        assert privd_status()["state"] == "protected" and (STATE / "keystore.json").exists()
    finally:
        _clear()


def test_interrupted_wipe_finishes_at_start():
    """清除开了头就断电（开头的标记还在）：privd 下次启动先做完清除，再载入"""
    (STATE / "wiping").write_text("")
    before = log_lines("紧急清除：上次没有做完，接着做完")
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd", "none")
    _wait_wiped()
    assert _secret_files() == [] and not (STATE / "wiping").exists()
    # sim.sh 重启 privd 时把旧的 privd.log 挪进 privd-history.log，按行数数
    assert log_lines("紧急清除：上次没有做完，接着做完") == before + 1
    assert session_of(call("/api/init", "POST", {"method": "passphrase", "password": SIM_PASSWORD}))


def test_power_cut_between_the_two_phases():
    """胁迫口令：第一步做完（keystore 已经删掉、标记在）、第二步还没开始时断电（privd 被 kill -9）：再启动时按标记
    做完清除，回到首次启动，WiFi 回到设置用的，管理页面换了证书，标记删了"""
    assert _set()["ok"]
    _cert_ready()  # 前一个测试收尾时 healthy 清除过一次，证书在下一个连接时才生成
    login()  # 限速器复位：延迟是第一次失败的 1 秒，第二步在回复以后再过约 2 秒
    fp_before = call("/api/certificate")["body"]
    r = call("/api/login", "POST", {"password": DURESS})
    assert (r["status"], r["json"]["error"]) == (401, "auth_failed"), r
    assert not (STATE / "keystore.json").exists() and (STATE / "wiping").exists(), "第一步做完、第二步还没开始"
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    n = len(_wifi_log())
    time.sleep(3)
    assert not [x for x in _wifi_log()[n:] if x.startswith("reset")], "privd 停了，第二步（WiFi 回到设置用的）没做"
    before = log_lines("紧急清除：上次没有做完，接着做完")
    sim("start-privd", "none")
    _wait_wiped()
    assert _secret_files() == [] and not (STATE / "wiping").exists()
    assert log_lines("紧急清除：上次没有做完，接着做完") == before + 1
    assert [x for x in _wifi_log()[n:] if x.startswith("reset")], "WiFi 回到设置用 WiFi"
    assert call("/api/certificate")["body"] != fp_before, "管理页面的证书换了"


def test_duress_in_emergency_state(rogue):  # noqa: F811
    """紧急状态（guard 被改动）下：换口令、设置胁迫口令先回 emergency，不检查口令，所以不清除；登录照样认胁迫口令
    并清除（紧急状态照旧挡着出口）"""
    assert _set()["ok"]
    rogue.enter()
    s = login()
    for path, body in (
        ("/api/rekey", {"new_password": "brand-new-horse", "method": "passphrase"}),
        ("/api/duress_set", {"duress": "yet-another-one"}),
    ):
        r = call(path, "POST", {**body, "password": DURESS}, cookie=s)
        assert r["json"]["error"] == "emergency", (path, r)
        assert (STATE / "keystore.json").exists(), path
    r = call("/api/login", "POST", {"password": DURESS})
    assert (r["status"], r["json"]["error"]) == (401, "auth_failed"), r
    assert _secret_files() == []
    st = wait_until(lambda: (x := privd_status())["unlock_method"] is None and x, timeout=30)
    assert st and st["state"] == "emergency", st
