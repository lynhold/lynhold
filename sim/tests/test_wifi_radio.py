"""WiFi 的国家代码、频段和信道、加入 WiFi 的二维码（W1、W2、W4；DESIGN.md §6.5、D125）。

模拟环境没有射频：平台脚本的桩（sim/wifi-hook.sh）假装有 radio0（2.4 GHz）和 radio1（5 GHz），国家代码出厂是 US，
可选的信道按国家代码给（不是真的监管数据）。这里检查 privd 这一边：视图里的国家、可选的国家、射频；wifi_set 只改国家
或射频时名称、密码、加密方式不变；国家代码变了信道一律自动；参数不对时拒绝、不碰平台脚本；没人连回来时射频和名称
一起改回去；确认时射频的设置记下来带进新固件（桩里的 kept-radio，固件里的 /etc/mask/wifi-radio），紧急清除不删它、
不改射频；wifi_join 给现在的名称和密码（要会话，test_web.py 的 SESSION_ONLY），privd 的日志里没有它们，也没有
国家代码和信道。
"""

import json
import re

import pytest

from conftest import RUN_DIR, SIM_PASSWORD, ctl, wait_until
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

W = RUN_DIR / "wifi"
SETUP = ("mask-setup_nomap", "setup-wifi-pw-0")
CONFIRM = 6
PRIVD_LOG = RUN_DIR / "privd.log"
KEPT_RADIO = W / "kept-radio"
# 桩里出厂的射频：radio0 开着、自动、20 MHz；radio1 开着、自动、80 MHz
FACTORY = {"country": "US\n", "radio0": "1 auto 20\n", "radio1": "1 auto 80\n"}
FULL_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
         149, 153, 157, 161, 165]
DFS = [52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144]


def _now() -> tuple[str, str, str]:
    return (W / "ssid").read_text(), (W / "password").read_text(), (W / "encryption").read_text()


def _radio_files() -> dict[str, str]:
    return {f: (W / f).read_text() for f in FACTORY}


def _log() -> list[str]:
    return (W / "log").read_text().splitlines()


def _root_wifi() -> dict:
    return ctl("view")["view"]["wifi"]


def _last_radio() -> str:
    """privd 最近一次 apply 交给平台脚本的射频那几行（桩记下的）"""
    return (W / "last-radio").read_text()


def _privd_log() -> str:
    return PRIVD_LOG.read_text(errors="replace") if PRIVD_LOG.exists() else ""


@pytest.fixture
def radios():
    """每个测试从设置用 WiFi、出厂的射频开始；升级要带过去的射频设置先删掉"""
    (W / "no-radio").unlink(missing_ok=True)
    assert wait_until(lambda: ctl("wifi-set", SETUP[0], input=SETUP[1] + "\n", check=False).get("ok"), timeout=15)
    assert wait_until(lambda: not _root_wifi()["applying"], timeout=10)
    s = login()  # 登录也算确认
    assert wait_until(lambda: _now()[:2] == SETUP and not _root_wifi()["awaiting_confirm"], timeout=10)
    for f, v in FACTORY.items():
        (W / f).write_text(v)
    KEPT_RADIO.unlink(missing_ok=True)
    (W / "last-radio").unlink(missing_ok=True)
    # privd 视图里的是上一次问到的现状：问一次（wifi_join 先读状态）
    assert web({"cmd": "wifi_join"}, session=s)["ok"]
    yield s
    # 射频的设置也换回出厂的：紧急清除不动它们（D125），留着别的国家，后面向导的测试按浏览器的时区猜出美国，
    # 和设备上的不一样，"保留当前设置"就成了改国家、切换 WiFi。privd 下一次读现状（紧急清除、改 WiFi）时生效
    for f, v in FACTORY.items():
        (W / f).write_text(v)
    KEPT_RADIO.unlink(missing_ok=True)
    (W / "last-radio").unlink(missing_ok=True)


def _confirm(s: str) -> None:
    """等修改生效，再发一个已登录的请求（用户从新 WiFi 连回来了）"""
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=10)
    n = len(_log())
    assert web({"cmd": "view"}, session=s)["ok"]
    assert "confirm" in _log()[n:] and not _root_wifi()["awaiting_confirm"], _log()[n:]


def test_view_lists_country_and_radios(radios):
    s = radios
    w = web({"cmd": "view"}, session=s)["view"]["wifi"]
    assert w["country"] == "US", w
    assert len(w["countries"]) == 181 and "US" in w["countries"] and "00" not in w["countries"], w["countries"][:5]
    assert w["countries"] == sorted(w["countries"])
    assert w["radios"] == [
        {"name": "radio0", "band": "2g", "on": True, "channel": None, "width": 20, "widths": [20, 40],
         "channels": list(range(1, 12)), "dfs": []},
        {"name": "radio1", "band": "5g", "on": True, "channel": None, "width": 80, "widths": [20, 40, 80],
         "channels": FULL_5G, "dfs": DFS},
    ], w["radios"]
    assert SETUP[1] not in json.dumps(w), "视图里不能有 WiFi 密码"


def test_country_only_keeps_name_password_and_encryption(radios):
    """只改国家代码（向导"保留当前设置"时国家和设备的不一样）：名称、密码、加密方式不变，信道一律自动；新国家的信道
    清单生效以后出现在视图里。确认时记下射频的设置（还是设置用 WiFi 也记），升级带过去"""
    s = radios
    (W / "radio0").write_text("1 6 40\n")
    assert web({"cmd": "wifi_join"}, session=s)["ok"]
    assert _root_wifi()["radios"][0]["channel"] == 6
    r = web({"cmd": "wifi_set", "country": "DE"}, session=s)
    assert r["ok"] and r["wifi"] == {"applies_in_secs": 2, "confirm_within_secs": CONFIRM}, r
    assert wait_until(lambda: (W / "last-radio").exists(), timeout=10)
    assert _last_radio() == "country=DE\ndevice=radio0 1 auto 40\ndevice=radio1 1 auto 80\n"
    assert _now() == (*SETUP, "sae"), "名称、密码、加密方式照现在的"
    assert wait_until(lambda: (w := _root_wifi())["country"] == "DE" and w["radios"][0]["channels"] == list(range(1, 14)),
                      timeout=4), _root_wifi()
    assert not KEPT_RADIO.exists(), "等确认的修改不记"
    _confirm(s)
    assert KEPT_RADIO.read_text() == "country=DE\n2g 1 auto 40\n5g 1 auto 80\n"
    assert not (W / "kept").exists(), "还是设置用 WiFi：名称和密码不带"


def test_channel_width_and_off_then_revert(radios):
    """选信道、频宽、关掉一个射频；没人连回来时射频和国家代码跟名称、密码一起改回去"""
    s = radios
    body = {"cmd": "wifi_set", "ssid": "Bands_nomap", "password": "bands-pass-1",
            "radios": [{"name": "radio1", "on": True, "channel": 100, "width": 40},
                       {"name": "radio0", "on": False, "channel": None, "width": 20}]}
    assert web(body, session=s)["ok"]
    assert wait_until(lambda: _now()[0] == "Bands_nomap", timeout=10)
    assert _last_radio() == "country=US\ndevice=radio0 0 auto 20\ndevice=radio1 1 100 40\n"
    # 视图在生效的过程中（applying）还是原来的射频，机器忙的时候要多等一会
    def _bands() -> list[tuple]:
        return [(r["on"], r["channel"], r["width"]) for r in _root_wifi()["radios"]]
    assert wait_until(lambda: _bands() == [(False, None, 20), (True, 100, 40)], timeout=4), _root_wifi()
    assert wait_until(lambda: _now()[0] == SETUP[0], timeout=CONFIRM + 5), "没人连上来，应该改回去"
    # 桩按 ssid、password、encryption、country、radio0、radio1 的顺序一个个复制回去
    assert wait_until(lambda: _radio_files() == FACTORY, timeout=5), ("射频也改回去", _radio_files())
    w = wait_until(lambda: (x := _root_wifi())["notice"] == "wifi_reverted" and x, timeout=5)
    assert w and [(r["on"], r["channel"]) for r in w["radios"]] == [(True, None), (True, None)], w
    assert not KEPT_RADIO.exists()


def test_changing_country_sets_every_channel_to_auto(radios):
    """国家代码和信道一起给：信道不用（新国家的信道清单要等生效以后才知道），一律自动；频宽、开关照给的"""
    s = radios
    (W / "radio1").write_text("1 100 80\n")
    assert web({"cmd": "wifi_join"}, session=s)["ok"]
    body = {"cmd": "wifi_set", "country": "JP", "radios": [{"name": "radio0", "on": True, "channel": 11, "width": 40}]}
    assert web(body, session=s)["ok"]
    assert wait_until(lambda: (W / "last-radio").exists(), timeout=10)
    assert _last_radio() == "country=JP\ndevice=radio0 1 auto 40\ndevice=radio1 1 auto 80\n"
    _confirm(s)
    w = _root_wifi()
    assert w["country"] == "JP" and 165 not in w["radios"][1]["channels"] and 13 in w["radios"][0]["channels"], w


def test_bad_settings_are_refused_and_touch_nothing(radios):
    s = radios
    before = len(_log())
    cases = [
        ({"country": "XX"}, "wifi_country_invalid"),
        ({"country": "de"}, "wifi_country_invalid"),
        ({"country": "00"}, "wifi_country_invalid"),
        ({"country": "DE\ndevice=radio0 0 auto 20"}, "wifi_country_invalid"),
        ({"radios": [{"name": "radio9", "on": True, "channel": None, "width": 20}]}, "wifi_radio_unknown"),
        ({"radios": [{"name": "radio0", "on": True, "channel": 14, "width": 20}]}, "wifi_channel_invalid"),
        ({"radios": [{"name": "radio1", "on": True, "channel": 37, "width": 80}]}, "wifi_channel_invalid"),
        ({"radios": [{"name": "radio0", "on": True, "channel": None, "width": 80}]}, "wifi_width_invalid"),
        ({"radios": [{"name": "radio0", "on": False, "channel": None, "width": 20},
                     {"name": "radio1", "on": False, "channel": None, "width": 80}]}, "wifi_all_off"),
        ({"ssid": "ok", "country": "DE", "password": "short"}, "wifi_password_invalid"),
    ]
    for args, code in cases:
        r = web({"cmd": "wifi_set", **args}, session=s)
        assert (r["ok"], r["error"]) == (False, code), (args, r)
    # 平台脚本只被问过状态（status），没有收到任何设置
    assert set(_log()[before:]) <= {"status"}, _log()[before:]
    assert _radio_files() == FACTORY and _now()[:2] == SETUP
    # 格式不对的直接被 privd 拒绝（serde），也不碰平台脚本
    for bad in ({"radios": [{"name": "radio0", "on": True, "channel": -1, "width": 20}]},
                {"radios": [{"name": "radio0", "on": True, "channel": None}]},
                {"radios": "radio0"}):
        r = web({"cmd": "wifi_set", **bad}, session=s)
        assert r.get("ok") is not True, (bad, r)
    assert set(_log()[before:]) <= {"status"}, _log()[before:]


def test_rename_without_password_and_compat_kept(radios):
    """"系统"页密码留空：只改名称，密码照现在的；兼容模式不给时照现在的（只给国家代码、射频时也是）"""
    s = radios
    assert web({"cmd": "wifi_set", "ssid": "Old_nomap", "password": "old-devices-1", "compat": True}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Old_nomap", "old-devices-1", "sae-mixed"), timeout=10)
    _confirm(s)
    assert web({"cmd": "wifi_set", "ssid": "Renamed_nomap"}, session=s)["ok"]
    assert wait_until(lambda: _now() == ("Renamed_nomap", "old-devices-1", "sae-mixed"), timeout=10)
    _confirm(s)
    assert web({"cmd": "wifi_set", "country": "FR"}, session=s)["ok"]
    assert wait_until(lambda: _root_wifi()["country"] == "FR", timeout=10)
    assert _now() == ("Renamed_nomap", "old-devices-1", "sae-mixed")
    _confirm(s)
    # 兼容模式明着给 false：改成只用 WPA3，名称和密码照现在的
    assert web({"cmd": "wifi_set", "compat": False}, session=s)["ok"]
    assert wait_until(lambda: _now()[2] == "sae", timeout=10)
    assert _now()[:2] == ("Renamed_nomap", "old-devices-1")
    _confirm(s)
    assert (W / "kept").read_text().splitlines() == ["Renamed_nomap", "old-devices-1", "sae"]
    assert KEPT_RADIO.read_text() == "country=FR\n2g 1 auto 20\n5g 1 auto 80\n"


def test_join_gives_the_current_wifi_and_nothing_is_logged(radios):
    """wifi_join：现在的名称、密码、加密方式（二维码在浏览器里生成）。privd 的日志里没有名称、密码，也没有国家代码和
    信道；没有射频时拒绝"""
    s = radios
    log_before = len(_privd_log())
    body = {"cmd": "wifi_set", "ssid": "QR;Home:\"x\"_nomap", "password": "qr,pass\\word;1", "country": "NZ",
            "radios": [{"name": "radio0", "on": True, "channel": 11, "width": 40}]}
    assert web(body, session=s)["ok"]
    assert wait_until(lambda: _now()[0] == body["ssid"], timeout=10)
    _confirm(s)
    r = web({"cmd": "wifi_join"}, session=s)
    assert r["ok"] and r["wifi_join"] == {"ssid": body["ssid"], "password": body["password"], "encryption": "sae"}, r
    assert "join" in _log()[-2:]
    new = _privd_log()[log_before:]
    for secret in (body["ssid"], body["password"], "QR;Home"):
        assert secret not in new, secret
    assert not re.search(r"\bNZ\b|country=|device=", new), new
    (W / "no-radio").touch()
    try:
        r = web({"cmd": "wifi_join"}, session=s)
        assert (r["ok"], r["error"]) == (False, "wifi_no_radio"), r
    finally:
        (W / "no-radio").unlink()


def test_wipe_keeps_the_radio_settings(radios):
    """紧急清除：名称、密码回到设置用 WiFi，射频的设置（国家代码、信道）不动，带进新固件的那份也不删（D125）"""
    s = radios
    body = {"cmd": "wifi_set", "ssid": "Wipe_nomap", "password": "wipe-pass-1", "country": "DE",
            "radios": [{"name": "radio1", "on": False, "channel": None, "width": 80}]}
    assert web(body, session=s)["ok"]
    assert wait_until(lambda: _now()[0] == "Wipe_nomap", timeout=10)
    _confirm(s)
    kept = KEPT_RADIO.read_text()
    assert kept == "country=DE\n2g 1 auto 20\n5g 0 auto 80\n"
    radio = _radio_files()
    assert web({"cmd": "wipe"}, session=s)["ok"]
    assert _now()[:2] == SETUP and "reset" in _log()
    assert _radio_files() == radio and KEPT_RADIO.read_text() == kept
    assert not (W / "kept").exists()
    r = web({"cmd": "init", "method": "passphrase", "password": SIM_PASSWORD})
    assert r["ok"], r
    w = web({"cmd": "view"}, session=r["session"])["view"]["wifi"]
    assert w["country"] == "DE" and [x["on"] for x in w["radios"]] == [True, False], w
    # 回到首次启动（收尾的 healthy 照常建基线），等 privweb 换好新证书
    assert web({"cmd": "wipe"}, session=r["session"])["ok"]
    assert wait_until(lambda: (RUN_DIR / "privweb" / "cert.pem").exists(), timeout=10)
