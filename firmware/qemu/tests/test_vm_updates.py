"""真固件上的每天检查更新、安全更新自动安装（DESIGN.md §14.3、D97）。

全部规则在模拟环境里测（sim/tests/test_updates.py）；这里在镜像上核对定时器和自动安装这条路径：

- 手工启动、带发布地址和缩短时间的 privd（和 test_vm_firmware_upgrade.py 的一样，另加 `--update-*`）：进入已保护以后
  按时检查引擎和固件，经隧道（上联口全程只有入口的包，发布服务器只看到出口 IP），结果写进状态的 updates
- "安全更新自动安装"打开时：引擎的安全更新照手动安装一样装进 /etc/mask/engines，引擎进程是新文件；固件的安全更新
  只提示：没有开始安装（状态里没有 firmware_upgrade，sysupgrade 从来没被调用，环境块和引导分区没动，固件的序号不变）
- 冷启动以后是镜像里的 privd（/etc/init.d/privd 启动的）：开关还在（加密配置里），用的是升级装的引擎；它不带缩短时间的
  参数，按设备上的时间（进入已保护 2–3 小时以后）第一次检查，这一项期间日志里没有「自动检查更新」

固件的发布用虚拟机自己的镜像（firmware/out，序号写成 N+1、标成安全更新）：只检查、不安装，用不到第二个镜像。
镜像要用 TEST_RELEASE_KEY=1 firmware/build.sh 编（privd 里编进测试公钥）。sysupgrade 换成一个只记录调用的桩，
自动安装真的走到写入那一步时测试看得出来，虚拟机也不会被刷掉。

每一项都标了 update_check：conftest 只许这些测试期间 privd 的日志里出现「自动检查更新」。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import (
    _UPDATE_CHECK_PAT,
    PASSWORD,
    UPDATE_CHECK_LOG,
    VM_ARCH,
    ensure_dhcp,
    sim_ca,
    simconf,
    vm_model,
)
from test_vm_firmware_upgrade import ENGINE_KEY, ENTRY, OUT, OWRT, RELEASE, TOOL
from test_vm_firmware_upgrade import publish as publish_firmware

pytestmark = pytest.mark.update_check

RUN_DIR = simconf.RUN_DIR
# 镜像里固件自带引擎的发布序号（firmware/build.sh 的 ENGINE_COUNTER，默认 1）
BASELINE = int(os.environ.get("ENGINE_COUNTER", "1"))
SYSUPGRADE_CALLS = "/tmp/sysupgrade-calls"
SYSUPGRADE_STUB = f"#!/bin/sh\necho \"$*\" >> {SYSUPGRADE_CALLS}\nexit 1\n"
# 缩短的时间：进入已保护以后 15 秒左右第一次检查，两项相隔 2 秒左右；下一轮在一小时以后（这一项里只有一轮）
TIMING = {"first-delay": 15000, "interval": 3600000, "retry": 20000, "gap": 2000}


def privd_script(timing: dict | None) -> str:
    """手工启动的 privd：和 test_vm_firmware_upgrade.py 的 PRIVD_TEST 一样（发布地址指向模拟世界、信任模拟环境的 CA），
    sysupgrade 换成桩；timing 给了就加上缩短时间的参数"""
    extra = "".join(f" --update-{k}-ms {v}" for k, v in (timing or {}).items())
    return f""". /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --release-url https://www.site.test/release/ \\
  --firmware-info /usr/share/mask --firmware-highest /etc/mask/firmware-highest \\
  --sysupgrade /tmp/sysupgrade-stub --firmware-boot-dir /boot --firmware-slots auto \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --default-echo-url http://93.184.216.34/ \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time{extra} \\
  2>> /tmp/privd-test.log
"""


def start_test_privd(vm, timing: dict | None = None) -> None:
    """换成手工启动的 privd（脚本、CA、sysupgrade 的桩在内存盘里，冷启动以后要重新放）；锁着就解锁"""
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-test.sh", privd_script(timing))
    vm.put("/tmp/sysupgrade-stub", SYSUPGRADE_STUB)
    vm.sh("start-stop-daemon -K -q -p /var/run/privd-test.pid 2>/dev/null || true; rm -f /var/run/privd-test.pid")
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt; chmod 755 /tmp/sysupgrade-stub")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-test.pid -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wan_mac = vm.mac()


def publish_engine(binary: Path, counter: int) -> dict:
    """往发布目录里放一个标成安全更新的引擎版本（不动目录里的固件）"""
    RELEASE.mkdir(parents=True, exist_ok=True)
    version = subprocess.run([str(binary), "version"], capture_output=True, text=True, check=True).stdout.split()[2]
    name = f"mask-tunnel-{version}-{VM_ARCH}"
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--version", version, "--counter", str(counter), "--min-privd", "0.1.0", "--arch", VM_ARCH, "--security",
         "--file", name, str(binary)], capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json").write_text(manifest)
    sig = subprocess.run([str(TOOL), "sign", "--key", str(ENGINE_KEY), str(RELEASE / "mask-tunnel.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json.sig").write_text(sig)
    shutil.copy(binary, RELEASE / name)
    (RELEASE / name).chmod(0o644)
    return json.loads(manifest)


def check_lines(vm, kind: str) -> list[str]:
    """这次开机以来 privd 的日志里「自动检查更新（<kind>）」的行（logread 和手工启动的 privd 的日志）"""
    out, _ = vm.con.run("{ logread; cat /tmp/privd-*.log; } 2>/dev/null | "
                        f"grep -F -e \"$(printf '{_UPDATE_CHECK_PAT}')\"", timeout=30)
    return [ln for ln in out.splitlines() if f"{UPDATE_CHECK_LOG}（{kind}）" in ln]


def auto_setting(vm) -> bool:
    return vm.ctl("view")["view"]["auto_update"]["security"]


def sysupgrade_calls(vm) -> str:
    return vm.sh(f"cat {SYSUPGRADE_CALLS} 2>/dev/null; true").strip()


@pytest.fixture(scope="module")
def updatable(vm):
    """镜像带测试公钥；口令模式、基线配置、已保护，固件自带的引擎；手工启动的 privd（设备上的时间）。发布目录里有
    固件（序号 N+1）和引擎（序号 BASELINE+1）的安全更新；"安全更新自动安装"打开。结束时关掉开关，回到固件自带的引擎"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if "test-release-key=on" not in vm.sh("privd build-info").split():
        if os.environ.get("CI"):
            pytest.fail("CI 上的镜像应该用 TEST_RELEASE_KEY=1 编")
        pytest.skip("镜像里没有测试公钥（TEST_RELEASE_KEY=1 firmware/build.sh）")
    assert (OWRT / "out" / "mask-tunnel-next").exists(), "firmware/build.sh 会编 mask-tunnel-next"
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    vm.sh("rm -rf /etc/mask/engines")
    vm.sh(f"rm -f {SYSUPGRADE_CALLS}")
    start_test_privd(vm)
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    n = int(vm.sh("cat /usr/share/mask/firmware-counter"))
    fw = publish_firmware(OUT, n + 1, security=True)
    eng = publish_engine(OWRT / "out" / "mask-tunnel-next", BASELINE + 1)
    if not auto_setting(vm):
        pid = vm.status()["engine_pid"]
        assert vm.ctl("set-auto-update", "on")["ok"]
        assert vm.status()["engine_pid"] == pid, "只保存配置，引擎没有重启"
    assert auto_setting(vm) is True
    yield {"n": n, "fw": fw, "engine": eng}
    shutil.rmtree(RELEASE, ignore_errors=True)
    # 回到镜像里的 privd、固件自带的引擎、开关关着（后面的模块从这里开始）：先停 privd 再删升级装的引擎，
    # 不在 privd 还用着它的时候删
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    if auto_setting(vm):
        vm.ctl("set-auto-update", "off")
    vm.sh("start-stop-daemon -K -q -p /var/run/privd-test.pid 2>/dev/null || true; rm -f /var/run/privd-test.pid")
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -rf /etc/mask/engines; rm -f /var/run/privd.sock")
    vm.sh("/etc/init.d/privd start")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    st = vm.wait_state("protected", timeout=240)
    assert st["engine"]["bundled"] and auto_setting(vm) is False, st["engine"]


def test_scheduled_check_installs_only_the_engine_security_release(vm, updatable):
    """缩短时间的 privd：进入已保护以后按时检查两项，经隧道。引擎的安全更新自动装上（engine_upgrade.auto），进程是
    /etc/mask/engines 里的新文件；固件的安全更新只提示（没有 firmware_upgrade，sysupgrade 的桩没被调用，序号不变）"""
    n, fw, eng = updatable["n"], updatable["fw"], updatable["engine"]
    base = vm.status()["engine"]
    assert (base["bundled"], base["counter"]) == (True, BASELINE), base
    # 镜像自带的就是 firmware/build.sh 这次编的引擎（$OWRT/out/mask-tunnel）
    built = subprocess.run([str(OWRT / "out" / "mask-tunnel"), "version"], capture_output=True, text=True,
                           check=True).stdout.split()[2]
    assert base["version"] == built, (base, built)
    web_log = RUN_DIR / "web.log"
    web_before = len(web_log.read_text()) if web_log.exists() else 0
    e0, f0 = len(check_lines(vm, "engine")), len(check_lines(vm, "firmware"))
    # 抓包从手工启动的 privd 换成缩短时间的那一刻开始：解锁、引擎起来、两项检查、自动安装、切换引擎，全程只有入口的包
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    with simconf.uplink_capture(allowed=ENTRY, router_mac=vm.wan_mac, router_ips=ips) as cap:
        start_test_privd(vm, TIMING)
        vm.wait_state("protected", timeout=240)
        # 先等引擎这一项（自动安装在进行时固件这一项顺延），再等安装结束，最后等固件这一项
        assert simconf.wait_until(lambda: len(check_lines(vm, "engine")) > e0, timeout=300, interval=5), \
            "进入已保护以后没有按时检查：\n" + vm.sh("tail -30 /tmp/privd-test.log")
        u = simconf.wait_until(
            lambda: (x := vm.status().get("engine_upgrade") or {}).get("state") in ("done", "rolled_back", "failed")
            and x, timeout=600, interval=3)
        assert u, f"自动安装没有结束：{vm.status().get('engine_upgrade')}"
        assert (u["state"], u.get("auto"), u["counter"], u["version"]) == \
            ("done", True, BASELINE + 1, eng["version"]), u
        assert simconf.wait_until(lambda: len(check_lines(vm, "firmware")) > f0, timeout=300, interval=5), \
            "安装结束以后没有接着检查固件：\n" + vm.sh("tail -30 /tmp/privd-test.log")
        st = vm.wait_state("protected", timeout=180)
        assert simconf.wait_until(lambda: simconf.client_http(timeout=3) == simconf.EXIT_MULTI, timeout=90)
    simconf.assert_no_leak(cap)
    # 日志：引擎这一项是自动安装，固件这一项只是有新版本（安全更新）；没有访问目标
    eng_lines, fw_lines = check_lines(vm, "engine")[e0:], check_lines(vm, "firmware")[f0:]
    assert any(f"auto_install：{eng['version']} 序号 {BASELINE + 1}，安全更新" in ln for ln in eng_lines), eng_lines
    assert any(f"available：{fw['version']} 序号 {n + 1}，安全更新" in ln for ln in fw_lines), fw_lines
    assert not any("www.site.test" in ln for ln in eng_lines + fw_lines)
    # 引擎：升级装的新文件
    assert (st["engine"]["version"], st["engine"]["counter"], st["engine"]["bundled"]) == \
        (eng["version"], BASELINE + 1, False), st["engine"]
    exe = vm.sh(f"readlink /proc/{st['engine_pid']}/exe").strip()
    assert exe.startswith("/etc/mask/engines/releases/") and exe.endswith("/mask-tunnel"), exe
    assert vm.sh("cat /etc/mask/engines/highest").strip() == str(BASELINE + 1)
    # 固件：只提示
    upd = st.get("updates") or {}
    assert "engine" not in upd, upd
    assert (upd["firmware"]["counter"], upd["firmware"]["security"]) == (n + 1, True), upd
    assert set(upd["checks"]) == {"engine", "firmware"} and all("error" not in c for c in upd["checks"].values()), upd
    assert st.get("firmware_upgrade") is None, st.get("firmware_upgrade")
    assert sysupgrade_calls(vm) == "", "固件从不自动装"
    # 两个根分区都没动：环境块只有 slot（§14.5），引导分区上只有正在运行的系统的内核
    env = {k: v for ln in vm.sh("cat /boot/grub/grubenv").splitlines() if not ln.startswith("#") and "=" in ln
           for k, v in [ln.split("=", 1)] if v}
    assert list(env) == ["slot"], env
    assert sorted(vm.sh("ls -A /boot").split()) == ["grub", f"vmlinuz-{env['slot']}"]
    assert vm.sh("cat /usr/share/mask/firmware-counter").strip() == str(n)
    # 经隧道：发布服务器只看到出口 IP
    log = web_log.read_text()[web_before:].splitlines()
    ips_seen = {ln.split()[1] for ln in log if ln.startswith("release ")}
    assert ips_seen == {simconf.EXIT_MULTI}, log


def test_image_privd_keeps_the_setting_and_uses_device_timing(vm, updatable):
    """冷启动：镜像里的 privd（/etc/init.d/privd）解锁以后开关还在、用的是升级装的引擎；它的命令行里没有缩短时间的
    参数，已保护以后这段时间里没有检查（真机是 2–3 小时以后）"""
    eng = updatable["engine"]
    vm.restart()
    vm.boot()
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    st = vm.wait_state("protected", timeout=240)
    assert (st["engine"]["version"], st["engine"]["bundled"]) == (eng["version"], False), st["engine"]
    assert auto_setting(vm) is True
    pid = vm.sh("pidof privd").split()
    assert len(pid) == 1, pid
    cmdline = vm.sh(f"tr '\\0' ' ' < /proc/{pid[0]}/cmdline")
    assert "--update-" not in cmdline and "--release-url" in cmdline, cmdline
    assert vm.rc("[ -e /var/run/privd-test.pid ]") != 0, "这是镜像里的 privd，不是手工启动的"
    # 已保护以后等过缩短时间的第一次检查（15 秒）好几倍，没有检查
    assert not simconf.wait_until(lambda: check_lines(vm, "engine") or check_lines(vm, "firmware"),
                                  timeout=60, interval=5), "镜像里的 privd 已保护一分钟内就检查了更新"
    assert "updates" not in vm.status() or not vm.status()["updates"].get("checks"), vm.status().get("updates")
