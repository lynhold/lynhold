"""真固件上的引擎升级（DESIGN.md §14.1、D84），在手机的浏览器里点：检查更新、安装，一次成功升级、一次自动换回。

镜像要用 TEST_RELEASE_KEY=1 firmware/build.sh 编（privd 里编进测试公钥）；新版本的引擎是 firmware/build.sh 顺带编的
静态 mask-tunnel-next（$OWRT/out/；D95：本项目编的 sing-box 叫 mask-tunnel），测试用 sim/conf/release/ 里的测试私钥
签名，放在模拟世界网站（www.site.test）的发布目录里。privd 是手工启动、带测试参数的那个（和 test_vm.py 的引导解析
一样：信任模拟环境的 CA，发布地址指向模拟世界）；冷启动以后是镜像里的 privd，它照样认升级装的引擎。上联口全程抓包：
只有入口的包，发布服务器看到的是出口 IP。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import PASSWORD, REPO, VM_ARCH, ensure_dhcp, sim_ca, simconf, vm_model

import importlib.util

_spec = importlib.util.spec_from_file_location("ui_runner", REPO / "sim" / "tests" / "ui_runner.py")
ui_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ui_runner)

RUN_DIR = simconf.RUN_DIR
OWRT = Path(os.environ.get("OWRT", "/root/owrt"))
TOOL = REPO / "target" / "debug" / "privd-release"
TEST_KEY = REPO / "sim" / "conf" / "release" / "test-ed25519.pk8"
RELEASE = RUN_DIR / "release"
# 镜像里固件自带引擎的发布序号（firmware/build.sh 的 ENGINE_COUNTER，默认 1）
BASELINE = int(os.environ.get("ENGINE_COUNTER", "1"))
ENTRY_TCP = {("198.51.100.10", "tcp", 8388), ("198.51.100.10", "udp", 8388)}

PRIVD_UPGRADE = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --release-url https://www.site.test/release/ \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --default-echo-url http://93.184.216.34/ \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time \\
  2>> /tmp/privd-test.log
"""


def publish(binary: Path, counter: int, version: str) -> dict:
    """往模拟世界网站的发布目录里放一个签好名的版本"""
    import json

    shutil.rmtree(RELEASE, ignore_errors=True)
    RELEASE.mkdir(parents=True)
    name = f"mask-tunnel-{version}-{VM_ARCH}"
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--version", version, "--counter", str(counter), "--min-privd", "0.1.0", "--arch", VM_ARCH, "--file",
         name, str(binary)], capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json").write_text(manifest)
    sig = subprocess.run([str(TOOL), "sign", "--key", str(TEST_KEY), str(RELEASE / "mask-tunnel.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json.sig").write_text(sig)
    shutil.copy(binary, RELEASE / name)
    (RELEASE / name).chmod(0o644)
    return json.loads(manifest)


def start_test_privd(vm) -> None:
    """换成手工启动、带发布地址的 privd（证书和脚本在内存盘里，冷启动以后要重新放）；锁着就解锁"""
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-upgrade.sh", PRIVD_UPGRADE)
    # 停掉之前可能由手工启动留下的 privd（procd 的 init 脚本管不到它）
    vm.sh("start-stop-daemon -K -q -p /var/run/privd-test.pid 2>/dev/null || true; rm -f /var/run/privd-test.pid")
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-test.pid -x /bin/sh -- /tmp/privd-upgrade.sh")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    # 口令模式下每次开机换一个上联口 MAC（D74）：抓包按现在的认
    vm.wan_mac = vm.mac()


def engine_version(binary: Path) -> str:
    return subprocess.run([str(binary), "version"], capture_output=True, text=True).stdout.split()[2]


class Host:
    """ui_e2e.js 在虚拟机这边要做的事"""

    def __init__(self, vm):
        self.vm, self.caps, self._cap = vm, [], None

    def client_http(self):
        return simconf.client_http(timeout=3)

    def status(self):
        return self.vm.status()

    def cap(self, what, kind=None):
        if what == "start":
            # 源地址按抓包开始时上联口的地址查（和 test_vm.py 的 capture 一样）
            ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", self.vm.sh("ip -4 -o addr show dev eth1")))
            cm = simconf.uplink_capture(allowed=ENTRY_TCP, router_mac=self.vm.wan_mac, router_ips=ips)
            self._cap = (cm, cm.__enter__())
        else:
            cm, cap = self._cap
            cm.__exit__(None, None, None)
            self.caps.append(cap)
            self._cap = None
        return True

    def finish(self):
        if self._cap:
            self.cap("stop")


@pytest.fixture(scope="module")
def upgradable(vm):
    """镜像带测试公钥；换成带发布地址的 privd，口令模式、基线配置、已保护"""
    if "test-release-key=on" not in vm.sh("privd build-info").split():
        if os.environ.get("CI"):
            pytest.fail("CI 上的镜像应该用 TEST_RELEASE_KEY=1 编")
        pytest.skip("镜像里没有测试公钥（TEST_RELEASE_KEY=1 firmware/build.sh）")
    if not ui_runner.HAVE:
        if os.environ.get("CI"):
            pytest.fail("CI 上应该有 Playwright（Node 版）")
        pytest.skip("没有 Playwright（Node 版）")
    for f in ("mask-tunnel-next", "mask-tunnel"):
        assert (OWRT / "out" / f).exists(), f"{OWRT / 'out' / f} 不存在（firmware/build.sh 会编它）"
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    vm.sh("rm -rf /etc/mask/engines")
    start_test_privd(vm)
    # 基线配置（多跳 c2，系统线路也是它）：上联口只该有入口 198.51.100.10:8388，发布服务器看到出口 VPS-B
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    yield vm
    shutil.rmtree(RELEASE, ignore_errors=True)


def test_engine_upgrade_in_the_browser(upgradable):
    """浏览器里：系统 → 隧道程序 → 检查更新（经隧道）→ 安装 → 下载、校验、安装、切换 → 已更新。上联口只有入口的包；
    引擎进程是 /etc/mask/engines 里的新文件；冷启动以后镜像里的 privd 照样用新引擎、已保护"""
    vm = upgradable
    base = vm.status()["engine"]
    assert (base["bundled"], base["counter"]) == (True, BASELINE), base
    # 可写分区放得下安装过程中的三个版本（每个约 45 MB，§14.1）
    free_kb = int(vm.sh("df -k /etc/mask | tail -1").split()[3])
    assert free_kb > 160 * 1024, vm.sh("df -h /overlay /etc/mask")
    nxt = OWRT / "out" / "mask-tunnel-next"
    m = publish(nxt, BASELINE + 1, engine_version(nxt))
    host = Host(vm)
    r = ui_runner.run_flow("engine_upgrade", host, {"PASSWORD": PASSWORD, "UI_LANG": "zh", "EXPECT": "done"},
                           timeout=900)
    assert r["result"] == "done" and r["new_version"] == m["version"], r
    steps = ["downloading", "verifying", "installing", "switching"]
    assert r["states"] and set(r["states"]) <= set(steps), r["states"]
    assert r["states"] == sorted(r["states"], key=steps.index), r["states"]
    for c in host.caps:
        simconf.assert_no_leak(c)
    st = vm.status()
    assert (st["engine"]["version"], st["engine"]["bundled"]) == (m["version"], False), st
    pid = st["engine_pid"]
    exe = vm.sh(f"readlink /proc/{pid}/exe").strip()
    assert exe.startswith("/etc/mask/engines/releases/") and exe.endswith("/mask-tunnel"), exe
    # 进程名也是 mask-tunnel（D95），不是 sing-box
    assert vm.sh(f"cat /proc/{pid}/comm").strip() == "mask-tunnel"
    assert vm.rc("pidof sing-box") != 0 and str(pid) in vm.sh("pidof mask-tunnel").split()
    assert vm.sh("cat /etc/mask/engines/highest").strip() == str(BASELINE + 1)
    # 发布服务器只看到出口 IP
    log = (RUN_DIR / "web.log").read_text().splitlines()
    assert {ln.split()[1] for ln in log if ln.startswith("release ")} == {simconf.EXIT_MULTI}
    # 冷启动：镜像里的 privd（不是手工启动的这个）也用升级装的引擎
    vm.restart()
    vm.boot()
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    st = vm.wait_state("protected", timeout=240)
    assert st["engine"]["version"] == m["version"], st


def test_engine_rollback_in_the_browser(upgradable):
    """新版本起来了但健康检查不过（一个只会睡觉的"引擎"）：浏览器里看到切换以后"已恢复到"原来的版本和原因；
    之后连通性正常、引擎还是原来的那个"""
    vm = upgradable
    # 上一项冷启动以后是镜像里的 privd（没有发布地址）：换回带发布地址的
    start_test_privd(vm)
    before = vm.wait_state("protected", timeout=240)["engine"]
    script = RUN_DIR / "hang-engine"
    version = "9.9.9-hang"
    # version：镜像里的引擎报的那一段（编译标签齐全，privd 安装时核对，§14.1），只换掉第一行的版本
    script.write_text('#!/bin/sh\ncase "$1" in\n'
                      '  version) /usr/bin/mask-tunnel version | sed "1s/.*/mask-tunnel version ' + version + '/" ;;\n'
                      '  check) exec /usr/bin/mask-tunnel "$@" ;;\n  run) exec sleep 600 ;;\nesac\n')
    publish(script, before["counter"] + 1, version)
    host = Host(vm)
    r = ui_runner.run_flow("engine_upgrade", host, {"PASSWORD": PASSWORD, "UI_LANG": "en", "EXPECT": "rolled_back"},
                           timeout=900)
    assert r["result"] == "rolled_back" and "switching" in r["states"], r
    for c in host.caps:
        simconf.assert_no_leak(c)
    st = vm.wait_state("protected", timeout=120)
    assert st["engine"]["version"] == before["version"], st
    assert st["engine_upgrade"]["error"] == "health_check_failed", st
    assert simconf.wait_until(lambda: simconf.client_http(timeout=3) is not None, timeout=60)
