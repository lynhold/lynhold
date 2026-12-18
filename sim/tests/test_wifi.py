"""WiFi 的设置（DESIGN.md §6.5、§11.7、§12.2，路线图 R2）：wifi_set 和视图里的 WiFi。

模拟环境没有射频：平台脚本是一个桩（sim/wifi-hook.sh），把收到的设置记在 $RUN_DIR/wifi 里。这里检查 privd
这一边：参数检查、不进数据模型和存储、视图里没有密码、先回复后生效、没人从新 WiFi 连上来就改回去
（模拟环境把等待时间设成 WIFI_CONFIRM_SECS=6 秒，真机 5 分钟）、紧急清除回到设置用 WiFi。
固件升级要带过去的 WiFi（D101，桩里的 kept，固件里的 /etc/mask/wifi）：确认时记下，等确认、改回去的不记，privd 启动时
（整机在确认期里重启过）按现在的设置记，回到设置用 WiFi、紧急清除时删掉。
"""

import json
import subprocess
import time

import pytest

from conftest import RUN_DIR, SIM_PASSWORD, ctl, pid_alive, sim, wait_until
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

W = RUN_DIR / "wifi"
SETUP = ("mask-setup_nomap", "setup-wifi-pw-0")
CONFIRM = 6
# 设置用 WiFi 是公开的（D93）：模拟环境里的标记（固件里是镜像的 /usr/share/mask/setup-wifi-public）
PUBLIC = RUN_DIR / "setup-wifi-public"


def _now() -> tuple[str, str]:
    return (W / "ssid").read_text(), (W / "password").read_text()


def _enc() -> str:
    return (W / "encryption").read_text()


def _log() -> list[str]:
    return (W / "log").read_text().split()


KEPT = W / "kept"


def _kept() -> tuple[str, ...] | None:
    """升级要带过去的 WiFi（SSID、密码、加密方式），没有就是 None"""
    return tuple(KEPT.read_text().split("\n")[:3]) if KEPT.exists() else None


def _root_wifi() -> dict:
    """root 看视图（没有会话，所以不算"有人连上来了"）"""
    return ctl("view")["view"]["wifi"]


@pytest.fixture
def setup_wifi():
    """每个测试从设置用 WiFi 开始"""
    (W / "no-radio").unlink(missing_ok=True)
    # 上一个测试留下的修改可能正在改回去（busy）：等它做完再改
    assert wait_until(lambda: ctl("wifi-set", SETUP[0], input=SETUP[1] + "\n", check=False).get("ok"), timeout=15)
    assert wait_until(lambda: not _root_wifi()["applying"], timeout=10)
    s = login()  # 登录也算确认
    assert wait_until(lambda: _now() == SETUP and not _root_wifi()["awaiting_confirm"], timeout=10)
    assert _kept() is None, "回到设置用 WiFi：不再有升级要带过去的 WiFi"
    yield s


def test_view_has_wifi_but_never_the_password(setup_wifi):
    s = setup_wifi
    v = web({"cmd": "view"}, session=s)["view"]
    # 国家代码、射频（W1、W2）的细节在 test_wifi_radio.py
    w = {k: x for k, x in v["wifi"].items() if k not in ("country", "countries", "radios")}
    assert w == {"radio": True, "ssid": SETUP[0], "setup": True, "setup_wifi_public": PUBLIC.exists(),
                 "compat": False, "applying": False, "awaiting_confirm": False, "notice": None}, v["wifi"]
    assert set(v["wifi"]) - set(w) == {"country", "countries", "radios"}, v["wifi"]
    assert web({"cmd": "wifi_set", "ssid": "家里_nomap", "password": "pw-at-home-42"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("家里_nomap", "pw-at-home-42"), timeout=10)
    v = web({"cmd": "view"}, session=s)["view"]
    text = json.dumps(v, ensure_ascii=False)
    assert "pw-at-home-42" not in text and SETUP[1] not in text, "视图里不能有 WiFi 密码"
    assert v["wifi"]["ssid"] == "家里_nomap" and v["wifi"]["setup"] is False
    # 不进数据模型、不进加密存储以外的地方：配置里没有，存储目录里也没有明文
    assert "pw-at-home-42" not in json.dumps(ctl("model")["model"])
    blob = b"".join(p.read_bytes() for p in (RUN_DIR / "state").rglob("*") if p.is_file())
    assert b"pw-at-home-42" not in blob and "家里".encode() not in blob


def test_bad_settings_are_refused_and_touch_nothing(setup_wifi):
    s = setup_wifi
    before = _log()
    cases = [
        ({"ssid": "", "password": "12345678"}, "wifi_ssid_invalid"),
        ({"ssid": "x" * 33, "password": "12345678"}, "wifi_ssid_invalid"),
        ({"ssid": "网" * 11, "password": "12345678"}, "wifi_ssid_invalid"),  # 33 字节
        ({"ssid": "a\nradio=0", "password": "12345678"}, "wifi_ssid_invalid"),
        ({"ssid": "tab\there", "password": "12345678"}, "wifi_ssid_invalid"),
        ({"ssid": "ok", "password": "1234567"}, "wifi_password_invalid"),
        ({"ssid": "ok", "password": "p" * 64}, "wifi_password_invalid"),
        ({"ssid": "ok", "password": "密码密码密码密码"}, "wifi_password_invalid"),
        ({"ssid": "ok", "password": "line\nbreak!"}, "wifi_password_invalid"),
    ]
    for args, code in cases:
        r = web({"cmd": "wifi_set", **args}, session=s)
        assert (r["ok"], r["error"]) == (False, code), (args, r)
    # 平台脚本只被问过状态（status），没有收到任何设置
    assert set(_log()[len(before):]) <= {"status"}
    assert _now() == SETUP
    # 没有射频的平台
    (W / "no-radio").touch()
    try:
        r = web({"cmd": "wifi_set", "ssid": "ok", "password": "12345678"}, session=s)
        assert (r["ok"], r["error"]) == (False, "wifi_no_radio"), r
        assert web({"cmd": "view"}, session=s)["view"]["wifi"]["radio"] is False
    finally:
        (W / "no-radio").unlink()


def test_change_applies_after_the_reply_and_sticks_when_someone_comes_back(setup_wifi):
    """先回复后生效；生效以后有一个已登录的管理请求（用户从新 WiFi 连上来，界面发的），就确认、不再改回去。"""
    s = setup_wifi
    r = web({"cmd": "wifi_set", "ssid": "Home_nomap", "password": "new-password-1"}, session=s)
    assert r["ok"] and r["wifi"] == {"applies_in_secs": 2, "confirm_within_secs": CONFIRM}, r
    assert _now() == SETUP and _root_wifi()["applying"], "回复的时候还没生效（回复送得到旧 WiFi 上的浏览器）"
    assert wait_until(lambda: _now() == ("Home_nomap", "new-password-1"), timeout=10)
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=5)
    assert _kept() is None, "等确认的修改不记成升级要带过去的"
    assert web({"cmd": "view"}, session=s)["ok"]
    assert "confirm" in _log() and not _root_wifi()["awaiting_confirm"]
    assert _kept() == ("Home_nomap", "new-password-1", "sae"), "确认以后记下（D101）"
    assert (KEPT.stat().st_mode & 0o777) == 0o600
    time.sleep(CONFIRM + 2)
    assert _now() == ("Home_nomap", "new-password-1"), "确认过了就不改回去"


def test_change_reverts_when_nobody_comes_back(setup_wifi):
    """生效以后一直没有已登录的请求（新 WiFi 的密码输错了、连不上）：到点改回原来的 WiFi，视图里说一声。"""
    s = setup_wifi
    assert web({"cmd": "wifi_set", "ssid": "Typo_nomap", "password": "wrong-pass-9"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Typo_nomap", "wrong-pass-9"), timeout=10)
    assert wait_until(lambda: _now() == SETUP, timeout=CONFIRM + 5), "没人连上来，应该改回去"
    assert "revert" in _log()
    assert _kept() is None, "改回去的修改没有记下来"
    # 提示在读好改回去以后的现状之后才出现：有提示的时候 SSID 一定已经是原来的
    w = wait_until(lambda: (x := _root_wifi())["notice"] == "wifi_reverted" and x, timeout=5)
    assert w, _root_wifi()
    assert (w["ssid"], w["setup"], w["awaiting_confirm"], w["applying"]) == (SETUP[0], True, False, False), w


def test_compat_mode_and_exact_revert(setup_wifi):
    """兼容老设备（WPA2/WPA3 过渡模式，§6.5）是可选项，默认只用 WPA3。改回去的时候三项（SSID、密码、
    加密方式）原样恢复；紧急清除回到设置用 WiFi 的加密方式。"""
    s = setup_wifi
    assert _enc() == "sae"
    r = web({"cmd": "wifi_set", "ssid": "Old_nomap", "password": "old-devices-1", "compat": True}, session=s)
    assert r["ok"], r
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=10)
    assert _now() == ("Old_nomap", "old-devices-1") and _enc() == "sae-mixed"
    v = web({"cmd": "view"}, session=s)["view"]["wifi"]  # 确认
    assert v["compat"] is True and v["setup"] is False, v
    # 改成只用 WPA3，没人连上来：改回去的是过渡模式，不是 WPA3
    assert web({"cmd": "wifi_set", "ssid": "New_nomap", "password": "new-devices-2"}, session=s)["ok"]
    assert wait_until(lambda: _enc() == "sae" and _now()[0] == "New_nomap", timeout=10)
    assert _kept() == ("Old_nomap", "old-devices-1", "sae-mixed"), "等确认的时候记着的还是上一次确认过的"
    assert wait_until(lambda: _now() == ("Old_nomap", "old-devices-1"), timeout=CONFIRM + 5)
    w = wait_until(lambda: (x := _root_wifi())["notice"] == "wifi_reverted" and x, timeout=5)
    assert _enc() == "sae-mixed" and w and w["compat"] is True and w["ssid"] == "Old_nomap", w
    assert _kept() == ("Old_nomap", "old-devices-1", "sae-mixed"), "改回去以后不变"
    # 设置用 WiFi 是只用 WPA3
    ctl("wifi-set", SETUP[0], input=SETUP[1] + "\n")
    assert wait_until(lambda: _now() == SETUP and _enc() == "sae", timeout=10)


def test_second_change_confirms_the_first(setup_wifi):
    """改了一次、还没确认就又经界面改一次：第二个请求本身说明第一次的 WiFi 连得上，先确认它；
    第二次没人连上来时改回的是第一次的设置，不是更早的。"""
    s = setup_wifi
    assert web({"cmd": "wifi_set", "ssid": "First_nomap", "password": "first-pass-1"}, session=s)["ok"]
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=10)
    assert web({"cmd": "wifi_set", "ssid": "Second_nomap", "password": "second-pass-2"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Second_nomap", "second-pass-2"), timeout=10)
    assert wait_until(lambda: _now() == ("First_nomap", "first-pass-1"), timeout=CONFIRM + 5), _now()


def test_pending_change_survives_privd_restart(setup_wifi):
    """等确认的时候 privd 重启了：从平台脚本那里看到还有没确认的修改，重新计时，照样改回去。"""
    s = setup_wifi
    assert web({"cmd": "wifi_set", "ssid": "Restart_nomap", "password": "restart-pw-1"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Restart_nomap", "restart-pw-1"), timeout=10)
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd")
    assert _root_wifi()["awaiting_confirm"] is True
    assert _kept() is None, "privd 重启时还在等确认：不记"
    assert wait_until(lambda: _now() == SETUP, timeout=CONFIRM + 5), "重启以后照样到点改回去"


def test_reboot_during_the_confirm_window_keeps_the_new_wifi_for_upgrades(setup_wifi):
    """D101：整机在确认期里重启了，内存盘里的备份（桩里的 prev-*）没了，那次修改留下来、不会再改回去。重启以后 privd
    启动时让平台脚本按现在的设置记一次：以后的升级带它，不带更早的（这里是设置用 WiFi）"""
    s = setup_wifi
    assert web({"cmd": "wifi_set", "ssid": "Reboot_nomap", "password": "reboot-pass-1"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Reboot_nomap", "reboot-pass-1"), timeout=10)
    assert _kept() is None
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    for f in W.glob("prev-*"):  # 整机重启：内存盘里的备份没了
        f.unlink()
    sim("start-privd")
    w = _root_wifi()
    assert (w["awaiting_confirm"], w["ssid"]) == (False, "Reboot_nomap"), w
    assert _kept() == ("Reboot_nomap", "reboot-pass-1", "sae")
    time.sleep(CONFIRM + 2)
    assert _now() == ("Reboot_nomap", "reboot-pass-1"), "没有可以改回去的备份"


def test_wipe_restores_the_setup_wifi_and_the_wizard_can_set_it():
    """紧急清除：WiFi 回到设置用 WiFi（§11.7）。首次启动向导（还没有配置）里就能改 WiFi（第 2 步）。"""
    s = login()
    assert web({"cmd": "wifi_set", "ssid": "Mine_nomap", "password": "mine-password"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Mine_nomap", "mine-password"), timeout=10)
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=5)
    assert web({"cmd": "view"}, session=s)["ok"]  # 确认
    assert _kept() == ("Mine_nomap", "mine-password", "sae")
    assert web({"cmd": "wipe"}, session=s)["ok"]
    assert _now() == SETUP and "reset" in _log()
    assert _kept() is None, "紧急清除删掉升级要带过去的 WiFi（D101）"
    r = web({"cmd": "init", "method": "passphrase", "password": SIM_PASSWORD})
    assert r["ok"], r
    s = r["session"]
    v = web({"cmd": "view"}, session=s)["view"]
    assert not v["configured"] and v["wifi"]["setup"] is True
    assert web({"cmd": "wifi_set", "ssid": "Wizard_nomap", "password": "wizard-pass"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Wizard_nomap", "wizard-pass"), timeout=10)
    assert web({"cmd": "view"}, session=s)["view"]["wifi"]["setup"] is False


@pytest.fixture
def public_marker():
    """测完恢复标记原来的样子（模拟环境默认没有它）"""
    had = PUBLIC.read_bytes() if PUBLIC.exists() else None
    yield PUBLIC
    if had is None:
        PUBLIC.unlink(missing_ok=True)
    else:
        PUBLIC.write_bytes(had)


def test_public_setup_wifi_marker(setup_wifi, public_marker):
    """设置用 WiFi 是公开的（D93）：视图里的 setup_wifi_public 如实给出镜像里的标记（privd 每次给视图时读）；换掉 WiFi
    以后照样是真的（是镜像的属性），紧急清除、回到设置用 WiFi 以后也是。privd 不因此拒绝任何请求：改回设置用 WiFi 的
    那一组照样接受（界面上的默认做法，不是安全边界）。内容不对的标记不算。"""
    s = setup_wifi
    public_marker.unlink(missing_ok=True)
    w = web({"cmd": "view"}, session=s)["view"]["wifi"]
    assert (w["setup"], w["setup_wifi_public"]) == (True, False), w
    public_marker.write_text("public\n")
    w = web({"cmd": "view"}, session=s)["view"]["wifi"]
    assert (w["setup"], w["setup_wifi_public"]) == (True, True), w
    assert _root_wifi()["setup_wifi_public"] is True, "root 的视图里一样"
    # 换掉：已经不是设置用 WiFi，镜像还是那个镜像
    assert web({"cmd": "wifi_set", "ssid": "Pub-E2E_nomap", "password": "pub-e2e-pass"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Pub-E2E_nomap", "pub-e2e-pass"), timeout=10)
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=5)
    w = web({"cmd": "view"}, session=s)["view"]["wifi"]
    assert (w["setup"], w["setup_wifi_public"]) == (False, True), w
    # privd 不拒绝换回设置用 WiFi 的那一组
    assert _kept() == ("Pub-E2E_nomap", "pub-e2e-pass", "sae")
    r = web({"cmd": "wifi_set", "ssid": SETUP[0], "password": SETUP[1]}, session=s)
    assert r["ok"], r
    assert wait_until(lambda: _now() == SETUP, timeout=10)
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=5)
    assert web({"cmd": "view"}, session=s)["ok"]  # 确认
    assert _kept() is None, "换回设置用 WiFi：不带（新固件用它自己的设置用 WiFi）"
    # 紧急清除：回到设置用 WiFi，标记照样在；首次启动的向导看到的也是它
    assert web({"cmd": "wipe"}, session=s)["ok"]
    assert _now() == SETUP
    r = web({"cmd": "init", "method": "passphrase", "password": SIM_PASSWORD})
    assert r["ok"], r
    w = web({"cmd": "view"}, session=r["session"])["view"]["wifi"]
    assert (w["setup"], w["setup_wifi_public"]) == (True, True), w
    for bad in ("0\n", "", "publicx\n", "private\n"):
        public_marker.write_text(bad)
        assert web({"cmd": "view"}, session=r["session"])["view"]["wifi"]["setup_wifi_public"] is False, bad
    # 再清除一次、回到首次启动（收尾的 healthy 照常建基线，不用再清除），等 privweb 换好新证书（2 秒内）：
    # 后面的测试按指纹连 privweb
    assert web({"cmd": "wipe"}, session=r["session"])["ok"]
    assert wait_until(lambda: (RUN_DIR / "privweb" / "cert.pem").exists(), timeout=10)
