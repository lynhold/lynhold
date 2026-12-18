"""紧急状态下的锁定、紧急清除、首次启动和 WiFi（DESIGN.md §7.1 第 6 步、§11.7、§6.5；docs/sim-findings.md 发现 39）。

紧急状态（审计发现 guard 被改动，这里往路由器里加一张陌生的 nft 表）挡着一切出口：上联口关着，引擎停着。
在这期间：
- 紧急清除照样把东西清干净（H2）：WiFi 回到设置用 WiFi（固件升级要带过去的那一组也删掉，D101），上联口回到 DHCP、
  宽带账号的选项文件删掉。紧急状态下平台脚本
  带 `--no-reload`：只改配置，不让 netifd 重新加载（重新加载会把关掉的上联口重新拉起来），恢复时再重新加载。
  模拟环境没有网络配置的平台脚本（netcfg），宽带账号、上联口的那一半在虚拟机里测（test_vm_emergency.py）；
- 清除以后能初始化（M2），向导拿得到会话、按得了恢复；解锁照样拒绝（不在 guard 被改过的时候把配置解密到内存里）；
- 能锁定（M1）：丢掉数据密钥是防守的一步；
- 等确认的 WiFi 修改照样到点改回去（M3），只是恢复以后才生效；
- 紧急清除连紧急断网的开关一起清掉（L1），清除以后向导的引导解析不被拒绝。
"""

import json

import pytest

from conftest import (
    ENTRY, EXIT_SINGLE, RUN_DIR, SIM_DIR, SIM_PASSWORD, client_http, ctl, ns, privd_status, wait_state, wait_until,
)
from test_web import login, web

pytestmark = pytest.mark.usefixtures("healthy")

W = RUN_DIR / "wifi"
SETUP = ("mask-setup_nomap", "setup-wifi-pw-0")
CONFIRM = 6
DOMAIN_LINK = (SIM_DIR / "conf" / "subs" / "domain.txt").read_text().strip()  # vps-a.test:8388


def _wifi() -> tuple[str, str]:
    return (W / "ssid").read_text(), (W / "password").read_text()


def _wifi_log() -> list[str]:
    """WiFi 平台脚本（桩）每次被调用的动作和参数，一次一行"""
    return (W / "log").read_text().splitlines()


def _root_wifi() -> dict:
    return ctl("view")["view"]["wifi"]


def _uplink_down() -> bool:
    return "state DOWN" in ns("router", "ip", "link", "show", "eth0").stdout


class Rogue:
    """往路由器里加一张陌生的 nft 表：审计一轮之内断网；拿掉以后才恢复得了"""

    def enter(self) -> dict:
        ns("router", "nft", "add", "table", "inet", "rogue", check=True)
        st = wait_state("emergency", timeout=15)
        assert st["reason"] == "guard_unknown_table: inet rogue", st
        return st

    def leave(self) -> None:
        ns("router", "nft", "delete", "table", "inet", "rogue")


@pytest.fixture
def rogue():
    """收尾：拿掉陌生的表、恢复（之后 healthy 按状态收拾：解锁、重新走首次启动）"""
    r = Rogue()
    yield r
    r.leave()
    if privd_status()["state"] == "emergency":
        ctl("recover", check=False)
    assert wait_until(lambda: not _root_wifi()["applying"], timeout=10)


def test_wipe_in_emergency_resets_wifi_and_the_wizard_can_recover(rogue):
    """H2、M2：紧急状态下紧急清除，WiFi 照样回到设置用 WiFi（只改配置：平台脚本带 --no-reload），上联口照样关着；
    清除以后首次启动的初始化照样可以，拿到的会话能恢复；恢复以后平台脚本重新加载一次，改好的配置生效"""
    s = login()
    assert web({"cmd": "wifi_set", "ssid": "Mine_nomap", "password": "mine-password"}, session=s)["ok"]
    assert wait_until(lambda: _wifi() == ("Mine_nomap", "mine-password"), timeout=10)
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=5)
    assert web({"cmd": "view"}, session=s)["ok"]  # 确认
    assert (W / "kept").read_text() == "Mine_nomap\nmine-password\nsae\n", "确认过的 WiFi 记成升级要带过去的（D101）"
    rogue.enter()
    n = len(_wifi_log())
    st = ctl("wipe", input=f"{SIM_PASSWORD}\n")["status"]
    assert st["state"] == "emergency" and st["unlock_method"] is None, st
    assert _wifi() == SETUP, "紧急状态下清除，WiFi 也要回到设置用 WiFi"
    assert not (W / "kept").exists(), "紧急状态下清除，升级要带过去的 WiFi 也删掉"
    assert "reset --no-reload" in _wifi_log()[n:], _wifi_log()[n:]
    assert "reload" not in _wifi_log()[n:], "紧急状态下不重新加载"
    assert not [p for p in (RUN_DIR / "state").iterdir()], "存储里什么都不留"
    assert _uplink_down() and client_http(timeout=2) is None, "紧急状态照样挡着"

    # 首次启动的初始化（向导第 1 步）：紧急状态下也可以，拿到会话；能出去的事照样被拒绝
    r = web({"cmd": "init", "method": "passphrase", "password": SIM_PASSWORD})
    assert r["ok"], r
    s = r["session"]
    st = privd_status()
    assert st["state"] == "emergency" and st["unlock_method"] == "passphrase", st
    assert web({"cmd": "wifi_set", "ssid": "Wiz_nomap", "password": "wizard-pass"}, session=s)["error"] == "emergency"
    r = ctl("import", "--apply", "--bootstrap", DOMAIN_LINK, check=False)
    assert r["ok"] is False and r["error"] == "bootstrap_not_allowed", r
    assert web({"cmd": "recover"}, session=s)["ok"] is False, "guard 还被改着：恢复不了"
    assert "reload" not in _wifi_log()[n:], "恢复失败时不重新加载（A5），留到真正恢复时"
    rogue.leave()
    r = web({"cmd": "recover"}, session=s)
    assert r["ok"], r
    st = privd_status()
    assert st["state"] == "unconfigured", st
    log = _wifi_log()[n:]
    assert "reload" in log, "恢复以后让紧急状态下改好的 WiFi 生效"
    # A5：先重新加载、再拉起上联口（真固件上反过来时 netifd 按旧的配置起上联口，test_vm_emergency.py）
    assert log[log.index("reload") + 1] == "uplink-down", log
    assert not _uplink_down(), "恢复以后上联口开着"
    # 向导接着往下走
    assert web({"cmd": "wifi_set", "ssid": "Wiz_nomap", "password": "wizard-pass"}, session=s)["ok"]
    assert wait_until(lambda: _wifi() == ("Wiz_nomap", "wizard-pass"), timeout=10)
    assert web({"cmd": "view"}, session=s)["ok"]  # 确认


def test_lock_in_emergency_drops_the_key(rogue):
    """M1：紧急状态下可以锁定（丢掉数据密钥是防守的一步），配置从内存里卸下；解锁照样拒绝（login 能拿会话去恢复）。
    恢复以后是锁定状态，解锁以后照常"""
    rogue.enter()
    s = login()  # 紧急断网清掉了所有会话：重新登录
    assert web({"cmd": "lock"}, session=s)["ok"]
    st = privd_status()
    assert st["state"] == "emergency", st
    assert ctl("model").get("model") is None, "锁定以后配置不在内存里"
    assert not (RUN_DIR / "privd" / "engine.json").exists()
    r = ctl("unlock", input=f"{SIM_PASSWORD}\n", check=False)
    assert r["ok"] is False and r["error"] == "emergency", r
    s = login()
    rogue.leave()
    assert web({"cmd": "recover"}, session=s)["ok"]
    assert privd_status()["state"] == "locked"
    ctl("unlock", input=f"{SIM_PASSWORD}\n")
    wait_state("protected", timeout=60)


def test_pending_wifi_change_reverts_in_emergency(rogue):
    """M3：改了 WiFi、没人从新 WiFi 连上来，这期间进了紧急状态：照样到点改回去（只改配置：--no-reload），视图里说一声；
    恢复以后重新加载、生效。改错了的人重启设备就能用原来的 WiFi 连上来，不会被关在外面"""
    ctl("wifi-set", SETUP[0], input=SETUP[1] + "\n")
    assert wait_until(lambda: _wifi() == SETUP and not _root_wifi()["applying"], timeout=10)
    login()  # 确认
    s = login()
    assert web({"cmd": "wifi_set", "ssid": "Typo_nomap", "password": "wrong-pass-9"}, session=s)["ok"]
    assert wait_until(lambda: _root_wifi()["awaiting_confirm"], timeout=10)
    n = len(_wifi_log())
    rogue.enter()
    assert wait_until(lambda: _wifi() == SETUP, timeout=CONFIRM + 5), "紧急状态下也要到点改回去"
    assert "revert --no-reload" in _wifi_log()[n:], _wifi_log()[n:]
    w = wait_until(lambda: (x := _root_wifi())["notice"] == "wifi_reverted" and x, timeout=5)
    assert w and not w["awaiting_confirm"] and w["setup"], _root_wifi()
    assert _uplink_down()
    rogue.leave()
    ctl("recover")
    assert "reload" in _wifi_log()[n:]
    wait_state("protected", timeout=60)


def test_wipe_clears_lockdown_so_the_wizard_can_bootstrap():
    """L1：紧急断网开着的时候紧急清除，开关一起回到出厂（关）：网段 1 不在 lockdown 集合里，向导的引导解析不被拒绝"""
    ctl("lockdown", "on")
    assert privd_status()["locked"] is True
    st = ctl("wipe", input=f"{SIM_PASSWORD}\n")["status"]
    assert st["locked"] is False and st["state"] == "unconfigured", st
    out = ns("router", "nft", "list", "set", "inet", "guard", "lockdown", check=True).stdout
    assert "seg1" not in out, out
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
    r = ctl("import", "--apply", "--bootstrap", DOMAIN_LINK, check=False)
    assert r["ok"] and r["import"]["applied"], r
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert ENTRY[0] in json.dumps(ctl("model")["model"])
    # 收尾：清除，healthy 从首次启动重新来（导入的是单跳线路，不是基线配置）
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
