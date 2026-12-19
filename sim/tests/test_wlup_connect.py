"""WiFi 上联：扫描、连接、连不上时回滚、断了换一个记住的网络、忘记、锁定（DESIGN.md §6.8，privd/src/daemon/wlup.rs）。

模拟环境没有射频。这个文件的测试让 privd 带上网络配置的平台脚本启动（SIM_NET_HOOK=1，桩 sim/net-hook.sh）：
它把 WiFi 上联的几行写进 $RUN_DIR/wlup/conf，WiFi 的桩（sim/wlup-hook.sh）按测试写的 aps（能连上的网络和密码）
"连上"——给测试建的 veth wlup0 配地址、在 uplink 表里加一条经它的默认路由。veth 的另一头在 ISP 的命名空间里，
经 ISP 的 NAT 出去：用 WiFi 上联时 net-hook.sh 撤掉 eth0 的地址和路由（固件里是 proto none），线路真的经 wlup0 走。
扫描结果是测试写的 scan（iw scan dump 的格式）。
"""

import json
import re
import subprocess
import threading

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_PASSWORD, client_http, ctl, ns, pid_alive, privd_status, sim, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

DEV = "wlup0"
# veth 的另一头：ISP 的命名空间里扮演上游 WiFi 的 AP（10.77.0.1/24）
PEER = "wlisp0"
D = RUN_DIR / "wlup"
LOBBY, LOBBY_KEY = "Hotel Lobby", "lobby-pass-1"
OFFICE, OFFICE_KEY = "Office 5G", "office-pass-1"
CAFE = "Cafe Free"


def bss(mac: str, freq: int, signal: int, ssid: str, auth: str | None) -> str:
    out = f"BSS {mac}(on wlscan1)\n\tfreq: {freq}.0\n"
    out += f"\tcapability: ESS {'Privacy ' if auth else ''}(0x0011)\n\tsignal: {signal}.00 dBm\n\tSSID: {ssid}\n"
    if auth:
        out += f"\tRSN:\t * Version: 1\n\t\t * Authentication suites: {auth}\n"
    return out


def set_air(*nets: str) -> None:
    """附近有哪些网络（扫描结果）、哪些连得上（aps：名称和密码）"""
    scan = {
        LOBBY: ("radio0", bss("02:00:00:00:00:01", 2437, -40, LOBBY, "PSK")),
        CAFE: ("radio0", bss("02:00:00:00:00:02", 2412, -60, CAFE, None)),
        OFFICE: ("radio1", bss("02:00:00:00:00:03", 5180, -50, OFFICE, "SAE")),
    }
    keys = {LOBBY: LOBBY_KEY, CAFE: "", OFFICE: OFFICE_KEY}
    text = ""
    for radio, band in (("radio0", "2g"), ("radio1", "5g")):
        text += f"radio {radio} {band}\n" + "".join(scan[n][1] for n in nets if scan[n][0] == radio)
    (D / "scan").write_text(text)
    (D / "aps").write_text("".join(f"{n}\t{keys[n]}\n" for n in nets))


def wlup() -> dict:
    return ctl("view")["view"]["wlup"]


def model() -> dict:
    return ctl("model")["model"]


def conf() -> list[str] | None:
    p = D / "conf"
    return p.read_text().splitlines() if p.exists() else None


def connect(ssid: str, key: str | None, timeout: float = 60) -> dict:
    """界面的"连接"：先回复、后台连；等到视图里有这一次的结果"""
    args = ["wlup-connect", "--open", ssid] if key is None else ["wlup-connect", ssid]
    r = ctl(*args, input=None if key is None else key + "\n", check=False)
    assert r["ok"] is True, r
    w = wait_until(lambda: (x := wlup())["connecting"] is None and x["last"] and x, timeout=timeout)
    assert w, wlup()
    return w["last"]


def wait_protected(timeout: float = 90) -> None:
    """等回到已保护。断着时线路检查只在有客户端流量时按时查（§11.4）：等的时候手机一直在试着上网"""
    ok = wait_until(lambda: (client_http(timeout=2), privd_status()["state"] == "protected")[1], timeout=timeout)
    assert ok, privd_status()


def wired_back() -> None:
    """eth0 回到模拟环境开机时的样子（测试中途失败、net-hook.sh 撤掉过它的地址时，后面的测试照常）"""
    ns("router", "ip", "addr", "replace", "192.168.1.50/24", "dev", "eth0")
    ns("router", "ip", "route", "replace", "default", "via", "192.168.1.1", "dev", "eth0", "table", "100")


def restart_privd(net_hook: bool) -> None:
    pid = RUN_DIR / "privd.pid"
    if pid_alive(pid):
        subprocess.run(["kill", "-9", pid.read_text().strip()], check=False)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
    sim("start-privd", env={"SIM_NET_HOOK": "1" if net_hook else ""})
    wait_state("protected", timeout=60)


@pytest.fixture(scope="module", autouse=True)
def wifi_world():
    D.mkdir(exist_ok=True)
    for f in ("conf", "scan", "aps", "ap-down", "scan-delay", "dhcp-delay", "assoc-at", "attach-fail"):
        (D / f).unlink(missing_ok=True)
    ns("router", "ip", "link", "del", DEV)
    ns("router", "ip", "link", "add", DEV, "type", "veth", "peer", "name", PEER, "netns", "ms-isp", check=True)
    ns("router", "sysctl", "-qw", f"net.ipv6.conf.{DEV}.disable_ipv6=1")
    ns("isp", "sysctl", "-qw", f"net.ipv6.conf.{PEER}.disable_ipv6=1")
    ns("isp", "ip", "addr", "add", "10.77.0.1/24", "dev", PEER, check=True)
    ns("isp", "ip", "link", "set", PEER, "up", check=True)
    set_air(LOBBY, CAFE, OFFICE)
    restart_privd(net_hook=True)
    yield
    # 换回网线上联、忘记记住的网络，privd 照旧不带网络配置的平台脚本
    if ctl("model").get("model") is not None:
        if DEV in model()["uplinks"]:
            assert ctl("set-uplink", "dhcp", check=False)["ok"] is True
        for n in model().get("wifi_networks", []):
            ctl("wlup-forget", n["ssid"], check=False)
    restart_privd(net_hook=False)
    ns("router", "ip", "link", "del", DEV)
    wired_back()
    for f in ("conf", "scan", "aps", "ap-down", "scan-delay", "dhcp-delay", "assoc-at"):
        (D / f).unlink(missing_ok=True)


@pytest.fixture
def wired():
    """每个测试从网线上联、什么都没记住开始"""
    def reset():
        set_air(LOBBY, CAFE, OFFICE)
        if ctl("model").get("model") is None:
            # 首次配置的测试清除过：healthy 从首次启动重新来
            return
        if DEV in model()["uplinks"]:
            assert ctl("set-uplink", "dhcp", check=False)["ok"] is True
        for n in model().get("wifi_networks", []):
            assert ctl("wlup-forget", n["ssid"], check=False)["ok"] is True
        assert wait_until(lambda: conf() is None, timeout=10)
    reset()
    yield
    reset()


def test_scan_lists_nearby_networks(wired):
    r = ctl("wlup-scan")
    nets = [(n["ssid"], n["security"], n["supported"], n["bands"]) for n in r["wlup_scan"]]
    assert nets == [(LOBBY, "psk", True, ["2g"]), (OFFICE, "sae", True, ["5g"]), (CAFE, "open", True, ["2g"])]
    w = wlup()
    assert w["available"] is True and w["in_use"] is False and w["networks"] == []


def test_connect_switches_the_uplink_to_wifi_and_back(wired):
    assert connect(LOBBY, LOBBY_KEY) == {"ssid": LOBBY, "error": None}
    m = model()
    assert m["uplinks"] == [DEV]
    # 口令模式：配置里不存 MAC（每次开机按名称现算）
    assert m["wifi_networks"] == [{"ssid": LOBBY, "key": LOBBY_KEY}]
    c = conf()
    assert c[:4] == ["radio0", LOBBY, LOBBY_KEY, ""] and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", c[4]), c
    assert int(c[4][:2], 16) & 3 == 2, "本地管理的单播地址"
    # 不用的有线上联口关掉：eth0 上没有地址，手机的流量只能经 WiFi 上联出去
    assert "uplink eth0 off" in (D / "netcfg.last").read_text()
    assert "inet " not in ns("router", "ip", "-4", "addr", "show", "eth0").stdout
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)
    w = wait_until(lambda: (x := wlup())["connected"] and x, timeout=15)
    assert w and w["in_use"] and w["current"] == LOBBY and w["band"] == "2g" and w["signal"] == -42, wlup()
    assert w["networks"] == [{"ssid": LOBBY, "hidden": False, "open": False}]
    # 系统页的上联口一栏：有线上联口列着（换回网线时按原来的方式），这时没有接通
    assert [(u["dev"], u["mode"], u["up"]) for u in ctl("view")["view"]["uplinks"]] == [("eth0", "dhcp", False)]

    # 换回网线：WiFi 撤掉，记住的网络留着
    assert ctl("set-uplink", "dhcp")["ok"] is True
    m = model()
    assert m["uplinks"] == ["eth0"] and [n["ssid"] for n in m["wifi_networks"]] == [LOBBY]
    assert conf() is None
    w = wlup()
    assert not w["in_use"] and w["current"] is None and not w["connected"]
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)

    # 再连一次记住的网络（不用再填密码）：MAC 还是同一个（同一次开机里同一个网络）
    assert connect(LOBBY, None)["error"] is None
    assert conf()[4] == c[4]


def test_wrong_password_rolls_back(wired):
    before = model()
    last = connect(OFFICE, "wrong-pass-1")
    assert last == {"ssid": OFFICE, "error": "wifi_auth_failed"}
    after = model()
    assert after["uplinks"] == ["eth0"] and after.get("wifi_networks", []) == before.get("wifi_networks", [])
    assert conf() is None
    wait_state("protected", timeout=60)


def test_unreachable_networks_are_explained_before_anything_changes(wired):
    calls = (D / "netcfg.log").read_text().count("\n")
    assert connect("Nowhere", "some-pass-1")["error"] == "wifi_not_found"
    assert connect(CAFE, "some-pass-1")["error"] == "wifi_key_not_needed"
    assert connect(LOBBY, None)["error"] == "wifi_key_required"
    assert (D / "netcfg.log").read_text().count("\n") == calls, "挑不出来的网络不动网络配置"
    assert model()["uplinks"] == ["eth0"]
    # 密码格式不对：直接拒绝
    r = ctl("wlup-connect", LOBBY, input="short\n", check=False)
    assert r["ok"] is False and r["error"] == "invalid_model", r
    assert privd_status()["state"] == "protected"


def test_a_lost_network_is_replaced_by_another_remembered_one(wired):
    assert connect(CAFE, None)["error"] is None
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    assert conf()[1] == LOBBY
    assert [n["ssid"] for n in model()["wifi_networks"]] == [CAFE, LOBBY]
    # Hotel Lobby 不在范围内了：30 秒以后换成 Cafe Free（开放网络）
    set_air(CAFE, OFFICE)
    assert wait_until(lambda: (c := conf()) and c[1] == CAFE, timeout=60), conf()
    assert conf()[2] == "", "开放网络没有密码"
    w = wait_until(lambda: (x := wlup())["connected"] and x, timeout=15)
    assert w and w["current"] == CAFE, wlup()
    wait_protected()
    assert client_http() == EXIT_MULTI
    log = (RUN_DIR / "privd.log").read_text()
    assert "WiFi 上联改连一个记住的网络" in log
    for secret in (LOBBY, CAFE, LOBBY_KEY):
        assert secret not in log, f"日志里有 {secret}"


@pytest.mark.parametrize("dhcp_delay", [0, 4], ids=["lease_with_association", "lease_after_association"])
def test_network_back_during_a_rescan_stays_connected(wired, dhcp_delay):
    """要连的网络断了 30 秒，privd 扫描、准备换网络。扫描的结果是网络回来以前的（里面没有它），扫描期间它回来了、
    客户端接口又连上了：留着它，不断开（发现 87：CI 第 11 轮的 WiFi 测试里，上游 AP 回来 3 秒以后上联被断开，
    还记了一次失败，2 分钟里没有再连）。第二种：扫描回来时关联上了、DHCP 还没拿到地址（真机上要一两秒），同样留着
    （CI 第 14 轮：只认"关联上而且有默认路由"时照旧被断开）"""
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    wait_protected()
    log_at = len((RUN_DIR / "privd.log").read_text())
    calls_at = len((D / "log").read_text().splitlines())
    try:
        if dhcp_delay:
            (D / "dhcp-delay").write_text(str(dhcp_delay))
        (D / "scan-delay").write_text("8")
        set_air()  # 附近什么都没有：Hotel Lobby 断了，之后的扫描结果里也没有它
        started = wait_until(lambda: "scan" in (D / "log").read_text().splitlines()[calls_at:], timeout=60)
        assert started, "断了 30 秒以后 privd 应该扫描"
        # 扫描还没回来：网络回来了（扫描的结果照旧是空的）
        (D / "aps").write_text(f"{LOBBY}\t{LOBBY_KEY}\n")
        # 扫描回来以后二选一：留着连上的（"扫描期间……连上了"），或者照扫描的结果断开（"先断开"）
        assert wait_until(lambda: re.search("扫描期间 WiFi 上联|先断开", (RUN_DIR / "privd.log").read_text()[log_at:]),
                          timeout=30), (RUN_DIR / "privd.log").read_text()[log_at:]
    finally:
        (D / "scan-delay").unlink(missing_ok=True)
        (D / "dhcp-delay").unlink(missing_ok=True)
    log = (RUN_DIR / "privd.log").read_text()[log_at:]
    assert "先断开" not in log and "改连" not in log, log
    assert ("等它拿到地址" in log) == bool(dhcp_delay), log
    assert conf() and conf()[1] == LOBBY, conf()
    wait_protected()
    assert wlup()["connected"] and wlup()["current"] == LOBBY, wlup()
    assert client_http() == EXIT_MULTI


def test_forget(wired):
    assert connect(CAFE, None)["error"] is None
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    # 忘记一个没在用的：照旧连着
    assert ctl("wlup-forget", CAFE)["ok"] is True
    assert [n["ssid"] for n in model()["wifi_networks"]] == [LOBBY] and conf()[1] == LOBBY
    # 忘记正在用的最后一个：换回网线上联
    assert ctl("wlup-forget", LOBBY)["ok"] is True
    m = model()
    assert m["uplinks"] == ["eth0"] and not m.get("wifi_networks")
    assert conf() is None
    wait_state("protected", timeout=60)
    assert ctl("wlup-forget", LOBBY, check=False)["error"] == "not_found"


def test_forgetting_the_network_in_use_moves_to_another(wired):
    assert connect(CAFE, None)["error"] is None
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    assert ctl("wlup-forget", LOBBY)["ok"] is True
    assert model()["uplinks"] == [DEV]
    # 监视线程下一轮扫描、改连还记着的 Cafe Free；线路查通以后自己回到已保护
    assert wait_until(lambda: (c := conf()) and c[1] == CAFE, timeout=20), conf()
    wait_protected()
    assert client_http() == EXIT_MULTI


def test_lock_removes_the_wifi_settings_and_unlock_restores_them(wired):
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    mac = conf()[4]
    assert ctl("lock")["ok"] is True
    assert wait_until(lambda: conf() is None, timeout=10), "锁定以后不该留着上游网络的密码"
    sim("unlock")
    c = wait_until(conf, timeout=20)
    assert c and c[1] == LOBBY and c[4] == mac, c
    wait_state("protected", timeout=60)


@pytest.mark.parametrize("action", ["lock", "wipe"])
def test_lock_or_wipe_while_unlock_is_still_setting_up_wins(wired, action):
    """解锁以后还在设上联口（用 WiFi 上联时要先扫描几秒）的时候锁定、紧急清除：以后来的为准。解锁的那一边不能把已经
    卸下的配置（上游网络的名称和密码、白名单、引擎）再装回去（docs/sim-findings.md 发现 92）"""
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    assert ctl("lock")["ok"] is True
    assert wait_until(lambda: conf() is None, timeout=10)
    reply = {}
    t = threading.Thread(target=lambda: reply.update(ctl("unlock", check=False, input=f"{SIM_PASSWORD}\n")))
    (D / "scan-delay").write_text("8")
    try:
        t.start()
        # 口令对了、配置载入了，接着在扫描
        assert wait_until(lambda: privd_status()["state"] != "locked", timeout=10), privd_status()
        args = {"input": f"{SIM_PASSWORD}\n"} if action == "wipe" else {}
        assert ctl(action, **args)["ok"] is True
        t.join(timeout=60)
        assert not t.is_alive()
    finally:
        (D / "scan-delay").unlink(missing_ok=True)
        t.join(timeout=60)
    assert reply["ok"] is False and reply["error"] == "session_invalidated", reply
    st = privd_status()
    assert st["state"] == ("locked" if action == "lock" else "unconfigured"), st
    assert st["engine_pid"] is None, st
    assert conf() is None, "上游网络的名称和密码不该又写回来"
    assert LOBBY not in (D / "netcfg.last").read_text()
    assert "elements" not in ns("router", "nft", "list", "set", "inet", "guard", "sb_entry").stdout
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    if action == "lock":
        sim("unlock")
        assert wait_until(conf, timeout=20)
        wait_state("protected", timeout=60)


def test_own_wifi_down_on_the_same_radio_triggers_a_reassociation(wired):
    assert connect(LOBBY, LOBBY_KEY)["error"] is None
    n = (D / "log").read_text().count("reassoc")
    (D / "ap-down").write_text("")
    assert wait_until(lambda: (D / "log").read_text().count("reassoc") > n, timeout=20)
    assert not (D / "ap-down").exists()
    assert json.loads(json.dumps(wlup()))["current"] == LOBBY


def test_wizard_connects_wifi_before_the_first_node(wired):
    """首次启动向导（已初始化、还没有配置）：连的 WiFi 先只在内存里、立刻生效；导入第一个节点时并进第一份配置，
    MAC 不变（不重新连）"""
    from test_bootstrap import REALITY_LINK, _import
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
    try:
        assert privd_status()["state"] == "unconfigured"
        assert connect(LOBBY, LOBBY_KEY)["error"] is None
        c = conf()
        assert c and c[1] == LOBBY, c
        w = wlup()
        assert w["in_use"] and w["networks"] == [{"ssid": LOBBY, "hidden": False, "open": False}], w
        assert ctl("model").get("model") is None
        r = _import("--apply", REALITY_LINK)
        assert r["ok"] and r["import"]["applied"], r
        wait_state("protected", timeout=60)
        m = model()
        assert m["uplinks"] == [DEV] and m["wifi_networks"] == [{"ssid": LOBBY, "key": LOBBY_KEY}], m["uplinks"]
        assert conf()[4] == c[4], "第一份配置沿用向导里连 WiFi 时的 MAC"
    finally:
        if privd_status()["unlock_method"] is not None:
            ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert wait_until(lambda: conf() is None, timeout=10), "清除以后不该留着上游网络的密码"


def test_system_page_scan_connect_back_to_cable_and_forget(wired):
    """界面（真的 Chromium）：系统页的上联方式切到 WiFi、扫描、密码错时说明原因、密码对时连上、换回网线、忘记"""
    import ui_runner
    if not ui_runner.HAVE:
        pytest.skip("没有 Playwright（Node 版）")
    from test_ui_e2e import run_flow, tr
    r, _ = run_flow("wlup_system", "zh", extra={"WL_SECURE": LOBBY, "WL_KEY": LOBBY_KEY})
    assert r["nets"] == [LOBBY, OFFICE, CAFE], r["nets"]
    assert tr("zh", "code.wifi_auth_failed") in r["wrong"], r["wrong"]
    assert not r["after_wrong"]["in_use"] and r["after_wrong"]["networks"] == [], r["after_wrong"]
    assert r["current"].strip() == LOBBY
    assert tr("zh", "uplink.wifi_value", ssid=LOBBY) in r["row"], r["row"]
    assert not r["wired"]["in_use"] and r["wired"]["networks"] == [{"ssid": LOBBY, "hidden": False, "open": False}]
    assert r["forgot"] == []
    assert model()["uplinks"] == ["eth0"]


def _ui():
    import ui_runner
    if not ui_runner.HAVE:
        pytest.skip("没有 Playwright（Node 版）")
    from test_ui_e2e import run_flow, tr
    return run_flow, tr


def test_overview_explains_a_wifi_uplink_that_is_down(wired):
    """界面（真的 Chromium）：网线拿不到地址时总览给"改用 WiFi 上联"，点了是系统页上联方式的 WiFi 一栏；用 WiFi 上联、
    记住的网络不在附近时，总览按 WiFi 说明（网线的检查项、手动地址都不出现），网络回到附近以后自己连上"""
    run_flow, tr = _ui()
    r, _ = run_flow("wlup_overview", "zh", timeout=900, extra={"WL_SECURE": LOBBY, "WL_KEY": LOBBY_KEY})
    assert tr("zh", "nouplink.check1") in r["wired_checks"], r["wired_checks"]
    assert r["alt_tab"] == "true" and r["pick_tab"] == "true", r
    assert r["wifi_text"] == tr("zh", "nouplink.wifi_text"), r["wifi_text"]
    assert tr("zh", "nouplink.wifi_check1") in r["wifi_checks"], r["wifi_checks"]
    assert tr("zh", "nouplink.check1") not in r["wifi_checks"], r["wifi_checks"]
    assert r["manual_shown"] is False
    w = r["after"]
    assert w["in_use"] and w["current"] == LOBBY and w["connected"], w


def test_wizard_offers_wifi_when_the_cable_gets_no_address(wired):
    """界面（真的 Chromium）：首次启动向导里网线拿不到地址，上联这一步切到 WiFi、连上以后自己进入导入这一步；
    网线一栏的手动设置只有手动地址和拨号上网"""
    run_flow, tr = _ui()
    (RUN_DIR / "wifi" / "no-radio").unlink(missing_ok=True)
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    try:
        r, _ = run_flow("wlup_wizard", "zh", timeout=900, extra={"WL_SECURE": LOBBY, "WL_KEY": LOBBY_KEY})
        assert (r["manual_dhcp"], r["manual_static"]) == (False, True), r
        assert r["wlup"]["in_use"] and r["wlup"]["current"] == LOBBY, r["wlup"]
        # 向导按 uplink_up 往下走；视图里的 connected 由监视线程下一轮更新
        w = wait_until(lambda: (x := wlup())["connected"] and x, timeout=15)
        assert w and w["current"] == LOBBY, wlup()
        assert privd_status()["state"] == "unconfigured"
    finally:
        if privd_status()["unlock_method"] is not None:
            ctl("wipe", input=f"{SIM_PASSWORD}\n")
        wired_back()
    assert wait_until(lambda: conf() is None, timeout=10), "清除以后不该留着上游网络的密码"
