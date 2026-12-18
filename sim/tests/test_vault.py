"""配置静态加密、锁定、解锁、换口令、紧急清除（DESIGN.md §11.7、§15）。"""

import json
import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, client_http, ctl, link_mac, ns, pid_alive,
    privd_status, sim, uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

STATE = RUN_DIR / "state"
MODEL = json.loads((SIM_DIR / "model.json").read_text())


def _secrets() -> list[str]:
    """数据模型里所有不该以明文出现在磁盘上的东西。"""
    out = {SIM_PASSWORD, "BEGIN CERTIFICATE"}
    for n in MODEL["nodes"]:
        out |= {n["id"], n["name"], *n["addresses"]}
        for k in ("password", "uuid", "public_key", "short_id", "obfs_password", "server_name"):
            if n.get(k):
                out.add(n[k])
    out |= {c["name"] for c in MODEL["chains"]} | {s["name"] for s in MODEL["segments"]}
    return sorted(out)


def _restart_privd(unlock: bool) -> None:
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd", "auto" if unlock else "none")


def test_no_plaintext_config_on_disk():
    """取出存储检查（§15）：找不到任何明文的节点地址、凭据、线路和网段名、口令。"""
    files = [p for p in STATE.rglob("*") if p.is_file()]
    # language：界面语言（zh、en），不是机密，不加密（§12.1）；measured：节点的实测出口（D127），加密
    assert {p.name for p in files} <= {"keystore.json", "config.enc", "config.enc.1", "config.enc.2", "language",
                                       "measured"}, files
    blob = b"".join(p.read_bytes() for p in files)
    leaked = [s for s in _secrets() if s.encode() in blob]
    assert not leaked, f"磁盘上出现了明文：{leaked}"


def test_restart_comes_up_locked_and_fails_closed():
    """口令解锁模式下重启（§15）：解锁前上联口上除了 ARP 和 DHCP 什么都没有，客户端没有网络。
    口令错误不能解锁；正确口令解锁后恢复。"""
    with uplink_capture(allowed=set()) as cap:
        _restart_privd(unlock=False)
        st = wait_state("locked", timeout=10)
        assert st["engine_pid"] is None
        assert client_http(timeout=2) is None
        assert ns("router", "curl", "-sS", "-m", "2", f"http://{WEB}/").returncode != 0
        assert "elements" not in ns("router", "nft", "list", "set", "inet", "guard", "sb_entry").stdout, \
            "锁定时白名单应该是空的"
    assert_no_leak(cap)

    r = ctl("unlock", check=False, input="wrong-password\n")
    assert r["ok"] is False and r["error"] == "auth_failed"
    assert privd_status()["state"] == "locked"
    assert ctl("unlock", input=f"{SIM_PASSWORD}\n")["ok"] is True
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI


def test_lock_now_scrubs_decrypted_config():
    """立即锁定：停引擎、清空白名单、擦掉 tmpfs 里解密出来的引擎配置。"""
    assert (RUN_DIR / "privd" / "engine.json").exists()
    assert ctl("lock")["status"]["state"] == "locked"
    assert not (RUN_DIR / "privd" / "engine.json").exists()
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    assert client_http(timeout=2) is None
    sim("unlock")
    assert client_http() == EXIT_MULTI


def test_rekey_uses_new_key_and_device_mode_auto_unlocks():
    """换解锁方式会换新的数据密钥、擦掉旧的几代（§11.7）；设备绑定模式重启后不需要口令。"""
    sim("switch-line", "c3")
    sim("switch-line", "c2")
    assert (STATE / "config.enc.1").exists()
    old_ks = json.loads((STATE / "keystore.json").read_text())

    r = ctl("rekey", "device", check=False, input=f"wrong-password\n{SIM_PASSWORD}\n")
    assert r["ok"] is False and r["error"] == "auth_failed"
    assert ctl("rekey", "device", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")["status"]["unlock_method"] == "device"
    new_ks = json.loads((STATE / "keystore.json").read_text())
    assert new_ks["key_id"] != old_ks["key_id"] and new_ks["wrapped_dek"] != old_ks["wrapped_dek"]
    assert not (STATE / "config.enc.1").exists(), "旧数据密钥加密的几代应该被擦掉"

    _restart_privd(unlock=False)
    st = wait_state("protected", timeout=60)
    assert st["unlock_method"] == "device"
    assert client_http() == EXIT_MULTI

    # 换回口令模式：设备密钥删掉（模拟环境的测试后端里两个槽都没了），重启后又是锁定的
    ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert not list((RUN_DIR / "devkey").glob("slot*"))
    _restart_privd(unlock=False)
    wait_state("locked", timeout=10)
    sim("unlock")


def _boot_mac() -> str:
    """开机时 guard 的 init 脚本会给上联口设的 MAC（D74）。"""
    privd = SIM_DIR.parent / "target" / "debug" / "privd"
    r = subprocess.run([str(privd), "uplink-mac", "--state-dir", str(STATE),
                        "--insecure-test-device-key-dir", str(RUN_DIR / "devkey"), "eth0"],
                       capture_output=True, text=True, check=True)
    dev, mac = r.stdout.split()
    assert dev == "eth0"
    first = int(mac.split(":")[0], 16)
    assert first & 0x03 == 0x02, f"应该是本地管理的单播 MAC：{mac}"
    return mac


def test_uplink_mac_kept_only_in_device_mode():
    """口令模式：每次开机都是新的随机 MAC，配置里不存。设备绑定模式：记下当前的 MAC、加密保存，
    开机时一直用它；换回口令模式就不再保存（D74）。"""
    assert "uplink_macs" not in ctl("model")["model"]
    assert _boot_mac() != _boot_mac()

    ctl("rekey", "device", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    current = link_mac("router", "eth0")
    assert ctl("model")["model"]["uplink_macs"] == {"eth0": current}
    assert _boot_mac() == current and _boot_mac() == current
    for f in STATE.iterdir():
        data = f.read_bytes()
        assert current.encode() not in data and current.replace(":", "").encode() not in data, f"{f.name} 里有明文 MAC"
    # 用户写入的配置里没有这个字段：照样保留
    path = RUN_DIR / "candidate.json"
    path.write_text((SIM_DIR / "model.json").read_text())
    assert ctl("apply", str(path))["ok"] is True
    assert ctl("model")["model"]["uplink_macs"] == {"eth0": current}

    ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert "uplink_macs" not in ctl("model")["model"]
    assert _boot_mac() != current


def test_uplink_mac_renew_needs_the_network_hook():
    """重新生成上联 MAC（D130）经设备的网络脚本换网卡的 MAC。模拟环境的上联由 sim.sh 管，没有这个脚本：视图里没有
    这一项（mac_renew 是 false），请求回 uplink_mac_unsupported，配置和网卡的 MAC 都不动"""
    assert ctl("view")["view"]["mac_renew"] is False
    before, mac = ctl("model")["model"], link_mac("router", "eth0")
    r = ctl("uplink-mac-renew", check=False)
    assert not r.get("ok") and r.get("error") == "uplink_mac_unsupported", r
    assert ctl("model")["model"] == before and link_mac("router", "eth0") == mac


def test_corrupt_latest_generation_falls_back():
    """最新一代加密配置损坏（例如写到一半断电，§15）：解锁后用上一代。"""
    sim("switch-line", "c3")
    sim("switch-line", "c2")
    p = STATE / "config.enc"
    b = bytearray(p.read_bytes())
    b[-1] ^= 1
    p.write_bytes(bytes(b))
    _restart_privd(unlock=True)
    st = privd_status()
    assert st["state"] == "protected" and st["line"] == "c3", st
    assert "第 0 代加密配置解不开" in (RUN_DIR / "privd.log").read_text()


def test_short_password_rejected():
    r = ctl("rekey", "passphrase", check=False, input=f"{SIM_PASSWORD}\nshort\n")
    assert r["ok"] is False and r["error"] == "password_too_short"


def test_wipe_returns_to_first_boot():
    """紧急清除（S7、§15）：密钥和配置都擦掉，设备回到首次启动状态，客户端没有网络。"""
    r = ctl("wipe", check=False, input="wrong-password\n")
    assert r["ok"] is False and r["error"] == "auth_failed"
    assert (STATE / "keystore.json").exists(), "口令错误时不能清除"

    # 清除的第一步（D134）外面看不出来，引擎照常跑到第二步才停：这期间隧道里的包照常发往入口（和胁迫口令那项一样
    # 放行入口）；停下以后上联口上一个包都没有，发往入口的也没有
    with uplink_capture() as cap:
        st = ctl("wipe", input=f"{SIM_PASSWORD}\n")["status"]
        assert st["state"] == "unconfigured" and st["unlock_method"] is None
        assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    assert_no_leak(cap)
    with uplink_capture(allowed=set()) as cap:
        assert client_http(timeout=2) is None
        time.sleep(2)
    assert_no_leak(cap)
    assert [p.name for p in STATE.iterdir()] == [], "state 目录应该空了"
    assert not (RUN_DIR / "privd" / "engine.json").exists()
    # 没有配置就不能解锁或写配置
    assert ctl("unlock", check=False, input=f"{SIM_PASSWORD}\n")["error"] == "not_initialized"
    # 第一份配置就不通（出口密码错）：回滚到"没有配置"，tmpfs 里不留解密出来的引擎配置
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
    broken = json.loads((SIM_DIR / "model.json").read_text())
    next(n for n in broken["nodes"] if n["id"] == "vpsb")["password"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    path = RUN_DIR / "candidate.json"
    path.write_text(json.dumps(broken))
    r = ctl("apply", str(path), check=False)
    assert r["error"] == "health_check_failed" and r["status"]["state"] == "unconfigured", r
    for f in ("engine.json", "engine.next.json", "engine.log"):
        assert not (RUN_DIR / "privd" / f).exists(), f"回滚到没有配置后 {f} 应该被擦掉"
    # 首次启动向导重新来一遍（healthy 收尾也会做）
    ctl("apply", str(SIM_DIR / "model.json"))
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI


def test_device_key_backend_is_the_loud_test_one():
    """模拟环境没有 TPM：设备密钥用 privd 测试构建才有的文件后端，状态里写明，日志里大声说（D81）。
    真机上的 privd 不带这个后端（firmware/build.sh 检查，虚拟机测试再查一遍）"""
    st = privd_status()
    assert st["device_key_backend"] == "insecure-test-dir" and st["device_unlock_available"] is True, st
    assert "设备密钥用的是测试后端" in (RUN_DIR / "privd.log").read_text()
    privd = SIM_DIR.parent / "target" / "debug" / "privd"
    info = subprocess.run([str(privd), "build-info"], capture_output=True, text=True).stdout.split()
    assert "insecure-test-backend=on" in info, info


def test_device_key_back_again_unlocks_with_the_password():
    """设备绑定模式开机时一时读不到设备密钥（例如 TPM 暂时出错）：停在锁定状态（device_key_missing）。
    设备密钥又读得到以后，用管理员密码解锁会再读一次 TPM，直接恢复（界面上"自动解锁失败"那一页先这样试，D81）；
    密码错了照样是口令错误，不会去读 TPM。最后换回口令模式"""
    devkey = RUN_DIR / "devkey"
    ctl("rekey", "device", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    (slot,) = devkey.glob("slot*")
    aside = RUN_DIR / "devkey-aside"
    slot.rename(aside)
    try:
        _restart_privd(unlock=False)
        st = wait_state("locked", timeout=10)
        assert (st["reason"], st["unlock_method"]) == ("device_key_missing", "device"), st
        r = ctl("unlock", check=False, input="wrong-password\n")
        assert r["ok"] is False and r["error"] == "auth_failed", r
    finally:
        aside.rename(slot)
    r = ctl("unlock", input=f"{SIM_PASSWORD}\n")
    assert r["status"]["unlock_method"] == "device"
    st = wait_state("protected", timeout=60)
    assert st["reason"] == "", st
    assert client_http() == EXIT_MULTI
    ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert not list(devkey.glob("slot*"))
