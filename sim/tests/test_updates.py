"""每天检查更新、安全更新自动安装（DESIGN.md §14.3、D97）：模拟世界里的网站（www.site.test）的发布目录里放签好名的
引擎和固件的清单，看 privd 的检查怎么做：

- 检查和手动的"检查更新"同一条路径：只经隧道（系统线路），上联口上只有入口的包，发布服务器只看到出口 IP
- 结果写进状态的 updates（只给登录了的界面），每一项最近一次检查多久以前、出错时的码也在里面；公开的状态里没有
- "安全更新自动安装"默认关：安全更新只提示，引擎不动
- 打开以后：引擎的安全更新照手动安装一样装（engine_upgrade.auto）；普通的新版本只提示；固件的安全更新也只提示
  （sysupgrade 的桩从来没被调用）
- 没通过检查（换回了原来的引擎）的安全更新不再自动装
- 开关存在加密的配置里：锁定再解锁、privd 被杀掉重启以后还在
- 定时检查（缩短的时间）：锁定、紧急断网、断网保护期间顺延，恢复以后接着检查
- 管理界面能改开关，不能触发检查（update_check 只有 root）

大多数项用 `privd ctl update-check`（和定时检查同一套规则）；模拟环境里第一次定时检查在 24 小时以后（sim.sh 的
UPDATE_FIRST_MS），定时的那一项用缩短的时间重启 privd。每一项都标了 update_check：conftest 只许这些测试的 privd 日志里
出现「自动检查更新」。
"""

import json
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, UPDATE_CHECK_LOG, assert_no_leak, client_http, ctl, log_lines, pid_alive, privd_status, sim,
    uplink_capture, wait_state, wait_until,
)
from test_firmware_upgrade import BASE as FW_BASE, calls as sysupgrade_calls, publish as publish_firmware
from test_upgrade import (
    BASELINE, ENGINES, SINGBOX, TOOL, TEST_KEY, current, engine_version, reset_engines, restart_privd, script_engine,
    wait_upgrade,
)
from test_web import login, web

pytestmark = [pytest.mark.usefixtures("healthy"), pytest.mark.update_check]

RELEASE = RUN_DIR / "release"
WEB_LOG = RUN_DIR / "web.log"
NEXT = SINGBOX.with_name("mask-tunnel-next")


def publish_engine(binary: Path, counter: int, version: str | None = None, security: bool = False) -> dict:
    """往发布目录里放一个引擎版本（不动目录里的固件清单）：清单、签名、引擎文件"""
    RELEASE.mkdir(parents=True, exist_ok=True)
    version = version or engine_version(binary)
    name = f"mask-tunnel-{version}-{platform.machine()}"
    sec = ["--security"] if security else []
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--version", version, "--counter", str(counter), "--min-privd", "0.1.0", *sec,
         "--file", name, str(binary)], capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json").write_text(manifest)
    sig = subprocess.run([str(TOOL), "sign", "--key", str(TEST_KEY), str(RELEASE / "mask-tunnel.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json.sig").write_text(sig)
    shutil.copy(binary, RELEASE / name)
    (RELEASE / name).chmod(0o644)
    return json.loads(manifest)


def update_check() -> dict[str, dict]:
    """privd ctl update-check：每一项的报告，按 kind"""
    r = ctl("update-check")
    assert r["ok"], r
    return {x["kind"]: x for x in r["update_check"]}


def updates() -> dict:
    return privd_status().get("updates", {})


def auto_setting() -> bool:
    return ctl("view")["view"]["auto_update"]["security"]


def check_lines(kind: str = "") -> int:
    return log_lines(f"{UPDATE_CHECK_LOG}（{kind}" if kind else UPDATE_CHECK_LOG)


def release_ips(before: int) -> list[str]:
    text = WEB_LOG.read_text() if WEB_LOG.exists() else ""
    return [ln.split()[1] for ln in text[before:].splitlines() if ln.startswith("release ")]


def web_log_size() -> int:
    return len(WEB_LOG.read_text()) if WEB_LOG.exists() else 0


def fresh_privd() -> None:
    """回到固件自带的引擎，并且重启 privd：自动安装试过几次只记在 privd 的内存里（每个序号最多 3 次），测试重复跑、
    用同一个序号时从头算"""
    shutil.rmtree(ENGINES, ignore_errors=True)
    restart_privd()


@pytest.fixture
def clean():
    fresh_privd()
    shutil.rmtree(RELEASE, ignore_errors=True)
    if auto_setting():
        ctl("set-auto-update", "off")
    yield
    shutil.rmtree(RELEASE, ignore_errors=True)
    if pid_alive(RUN_DIR / "privd.pid") and privd_status()["state"] != "locked" and auto_setting():
        ctl("set-auto-update", "off")
    reset_engines()


def test_security_release_is_only_reported_by_default(clean, tmp_path):
    """开关默认关：检查到引擎和固件的安全更新，状态里标出来（只给登录了的界面），引擎不动；每一项最近一次检查记下来。
    日志里每一项一行：结果、版本、序号、安全更新，没有访问目标"""
    assert auto_setting() is False
    assert "auto_update" not in ctl("model")["model"], "默认值不写进配置"
    publish_firmware(tmp_path, FW_BASE + 1, security=True)
    m = publish_engine(NEXT, BASELINE + 1, security=True)
    pid = privd_status()["engine_pid"]
    before = web_log_size()
    got = update_check()
    assert got["engine"] == {"kind": "engine", "outcome": "available", "version": m["version"],
                             "counter": BASELINE + 1, "security": True}, got
    assert (got["firmware"]["outcome"], got["firmware"]["counter"], got["firmware"]["security"]) == \
        ("available", FW_BASE + 1, True), got
    u = updates()
    assert u["engine"] == {"version": m["version"], "counter": BASELINE + 1,
                           "size": m["artifacts"][platform.machine()]["size"], "security": True}, u
    assert (u["firmware"]["counter"], u["firmware"]["security"]) == (FW_BASE + 1, True), u
    assert set(u["checks"]) == {"engine", "firmware"} and all("error" not in c for c in u["checks"].values()), u
    assert all(c["ago_secs"] < 60 for c in u["checks"].values()), u
    st = privd_status()
    assert st["engine_pid"] == pid and not st.get("engine_upgrade"), st
    assert current()["counter"] == BASELINE
    assert sysupgrade_calls() == []
    # 经隧道：发布服务器只看到出口 IP
    assert set(release_ips(before)) == {EXIT_MULTI}, release_ips(before)
    log = (RUN_DIR / "privd.log").read_text()
    assert f"{UPDATE_CHECK_LOG}（engine）：available：{m['version']} 序号 {BASELINE + 1}，安全更新" in log, log[-2000:]
    assert f"{UPDATE_CHECK_LOG}（firmware）：available：" in log
    assert "www.site.test" not in "".join(ln for ln in log.splitlines() if UPDATE_CHECK_LOG in ln)
    # 发布目录拿掉：检查失败，保留上次检查到的版本，最近一次检查带上错误码
    shutil.rmtree(RELEASE)
    got = update_check()
    assert got["engine"]["outcome"] == "failed" and got["engine"]["error"], got
    u = updates()
    assert u["engine"]["counter"] == BASELINE + 1 and u["checks"]["engine"]["error"] == got["engine"]["error"], u


def test_switch_on_installs_engine_security_releases_only(clean, tmp_path):
    """打开开关：只保存配置（引擎不重启）。普通的新版本只提示；引擎的安全更新照手动安装一样装，结束后在用新版本、
    状态里不再提示；固件的安全更新只提示（sysupgrade 的桩没被调用）。开关锁定再解锁、privd 被杀掉重启以后还在"""
    pid = privd_status()["engine_pid"]
    assert ctl("set-auto-update", "on")["ok"]
    assert auto_setting() is True and ctl("model")["model"]["auto_update"] == {"security": True}
    assert privd_status()["engine_pid"] == pid, "只保存配置，引擎没有重启"
    # 普通的新版本：只提示
    publish_firmware(tmp_path, FW_BASE + 1, security=True)
    publish_engine(NEXT, BASELINE + 1)
    got = update_check()
    assert (got["engine"]["outcome"], got["engine"].get("security", False)) == ("available", False), got
    assert got["firmware"]["outcome"] == "available" and got["firmware"]["security"], got
    assert privd_status()["engine_pid"] == pid and current()["counter"] == BASELINE
    # 安全更新：自动装
    m = publish_engine(NEXT, BASELINE + 2, security=True)
    with uplink_capture() as cap:
        got = update_check()
        assert got["engine"]["outcome"] == "auto_install" and got["engine"]["counter"] == BASELINE + 2, got
        u = wait_upgrade()
        assert (u["state"], u["auto"], u["counter"]) == ("done", True, BASELINE + 2), u
        assert wait_state("protected", timeout=60)
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    e = current()
    assert (e["version"], e["counter"], e["bundled"]) == (m["version"], BASELINE + 2, False), e
    assert "engine" not in updates(), updates()
    assert updates()["firmware"]["security"] is True
    assert sysupgrade_calls() == [], "固件从不自动装"
    assert not privd_status().get("firmware_upgrade")
    # 开关在加密的配置里
    assert ctl("lock")["status"]["state"] == "locked"
    assert "updates" not in privd_status(), "锁着时没有检查到的结果"
    sim("unlock")
    wait_state("protected", timeout=60)
    assert auto_setting() is True
    restart_privd()
    assert auto_setting() is True


def test_security_release_that_fails_its_checks_is_not_retried(clean, tmp_path):
    """开关开着，安全更新起来了但健康检查不过：自动换回原来的引擎，连通性恢复；再检查时只提示，不再装（安装的状态
    和引擎都不变）；总览据状态里的安全更新提示用户"""
    assert ctl("set-auto-update", "on")["ok"]
    base = current()["version"]
    hang = script_engine(tmp_path, "hang", "1.98-mask", "exec sleep 600")
    publish_engine(hang, BASELINE + 1, version="1.98-mask", security=True)
    got = update_check()
    assert got["engine"]["outcome"] == "auto_install", got
    u = wait_upgrade()
    assert (u["state"], u["error"], u["auto"]) == ("rolled_back", "health_check_failed", True), u
    st = wait_state("protected", timeout=90)
    assert st["engine"]["version"] == base and st["engine"]["bundled"] is True, st
    assert client_http() == EXIT_MULTI
    assert "自动安装没有完成（rolled_back）：health_check_failed" in (RUN_DIR / "privd.log").read_text()
    before = privd_status()
    got = update_check()
    assert (got["engine"]["outcome"], got["engine"]["security"]) == ("available", True), got
    after = privd_status()
    assert after["engine_upgrade"] == before["engine_upgrade"], (before["engine_upgrade"], after["engine_upgrade"])
    assert after["engine_pid"] == before["engine_pid"]
    assert after["updates"]["engine"]["security"] is True and after["updates"]["engine"]["counter"] == BASELINE + 1


def test_web_can_switch_the_setting_but_not_trigger_checks(clean, tmp_path):
    """管理界面：开关要会话；update_check 只有 root（带着会话也 forbidden）；检查到的结果只在登录以后的状态里"""
    publish_engine(NEXT, BASELINE + 1, security=True)
    assert update_check()["engine"]["outcome"] == "available"
    assert web({"cmd": "set_auto_update", "security": True}) == {"ok": False, "error": "auth_required"}
    pub = web({"cmd": "status"})
    assert "updates" not in json.dumps(pub), pub
    s = login()
    assert web({"cmd": "update_check"}, session=s) == {"ok": False, "error": "forbidden"}
    r = web({"cmd": "set_auto_update", "security": True}, session=s)
    assert r["ok"] and r["status"]["updates"]["engine"]["security"] is True, r
    assert web({"cmd": "view"}, session=s)["view"]["auto_update"] == {"security": True}
    r = web({"cmd": "set_auto_update", "security": False}, session=s)
    assert r["ok"] and auto_setting() is False
    assert current()["counter"] == BASELINE, "改开关不会装更新"


def test_scheduled_checks_wait_for_protection_and_use_the_tunnel(clean, tmp_path):
    """缩短的时间：第一次检查在已保护以后 8–12 秒，之后每 24 秒左右。紧急断网、断网保护、锁定期间不检查；恢复以后
    接着检查。检查期间上联口上只有入口的包，发布服务器只看到出口 IP"""
    publish_firmware(tmp_path, FW_BASE + 1)
    publish_engine(NEXT, BASELINE + 1)
    env = {"UPDATE_FIRST_MS": "8000", "UPDATE_INTERVAL_MS": "24000", "UPDATE_RETRY_MS": "5000",
           "UPDATE_GAP_MS": "1000"}
    try:
        restart_privd(env)
        # 紧急断网：到点也不检查
        assert ctl("lockdown", "on")["ok"]
        n = check_lines()
        assert not wait_until(lambda: check_lines() > n, timeout=16), "紧急断网期间检查了更新"
        before = web_log_size()
        e0, f0 = check_lines("engine"), check_lines("firmware")
        with uplink_capture() as cap:
            assert ctl("lockdown", "off")["ok"]
            wait_state("protected", timeout=60)
            assert wait_until(lambda: check_lines("engine") > e0 and check_lines("firmware") > f0, timeout=40), \
                "紧急断网关掉以后没有接着检查"
        assert_no_leak(cap)
        assert release_ips(before) and set(release_ips(before)) == {EXIT_MULTI}, release_ips(before)
        u = updates()
        assert u["engine"]["counter"] == BASELINE + 1 and u["firmware"]["counter"] == FW_BASE + 1, u
        assert current()["counter"] == BASELINE, "开关关着：只提示"
        # 断网保护：系统线路的出口挂了。线路的健康检查只在客户端经隧道有过流量以后才做（§11.4，空闲时不查），
        # 客户端一直访问，直到进入断网保护
        subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
        assert wait_until(lambda: client_http(timeout=2) is None and privd_status()["state"] == "fail_closed",
                          timeout=60), f"privd 没有进入 fail_closed：{privd_status()}"
        n = check_lines()
        assert not wait_until(lambda: check_lines() > n, timeout=35), "断网保护期间检查了更新"
        sim("start-vps", "b")
        wait_state("protected", timeout=90)
        assert wait_until(lambda: check_lines() > n, timeout=40), "线路恢复以后没有接着检查"
        # 锁定：结果清掉，不检查；解锁以后从头来（已保护以后 8–12 秒）
        assert ctl("lock")["ok"]
        assert "updates" not in privd_status()
        n = check_lines()
        assert not wait_until(lambda: check_lines() > n, timeout=30), "锁着时检查了更新"
        sim("unlock")
        wait_state("protected", timeout=60)
        assert wait_until(lambda: check_lines() > n, timeout=30), "解锁以后没有接着检查"
    finally:
        if not pid_alive(RUN_DIR / "vpsb.pid"):
            sim("start-vps", "b")
        restart_privd()
