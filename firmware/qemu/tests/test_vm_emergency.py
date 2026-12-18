"""真固件上的紧急状态和网段里多出来的网卡（docs/sim-findings.md 发现 39 的 H2、M4）。

- 紧急状态下紧急清除（H2，§11.7）：宽带账号的选项文件删掉，上联口回到 DHCP（存储里的 proto），UCI 的临时改动（ULA 前缀、
  拨号）丢掉；但不让 netifd 重新加载（netcfg --no-reload），上联口照样关着。恢复以后重新加载，上联口用 DHCP 拿到地址。
  模拟环境没有 netcfg，WiFi 的那一半在 sim/tests/test_emergency.py 里测。
- 恢复的先后（发现 39 的 A5）：恢复时先让 netifd 读到改好的配置，上联口才有载波。反过来的话 netifd 一看到载波就按内存里
  旧的配置（拨号）起 wan，pppd 找不到已经删掉的选项文件、以选项错误退出，OpenWrt 的 ppp.sh 把 wan 停用（autostart
  变 false），重新加载以后也不再起来。两项都核对：日志里 privd 的"恢复：让…生效"在 netifd 的"link is up"之前；没有
  "Can't open options file"、没有"Interface 'wan' is disabled"，wan 的 autostart 是 true。紧急状态下锁定（M1，拨号的
  设置被 lock 撤掉）是同一个窗口，单独一项。
- 插进网段 1 的第二块网卡（M4，§6.3）：经 QEMU 的监视器热插一块虚拟网卡，挂到 seg1 下、打开 IPv6，内核给它加一条
  fe80::/64 的直连路由；审计不当它是陌生网卡（不紧急断网）。对照：同一块网卡不挂在网段网桥下，同样的路由就是陌生网卡的，
  紧急断网。
"""

from __future__ import annotations

import json
import re
import time

import pytest

from conftest import PASSWORD, ensure_dhcp, monitor, simconf, vm_model

PPPOE_USER, PPPOE_PASS = "075512345678@isp", "isp-secret-Pw9"  # 和 sim.sh 的 ISP_PPPOE_* 一致
wait_until = simconf.wait_until


# privd 恢复时让 netifd 重新加载之前记的那一行（privd/src/daemon/mod.rs 的 reload_deferred）
RECOVER_RELOAD = "恢复：让紧急状态下改好的网络、WiFi 配置生效"
# pppd 带着删掉的选项文件起来（以选项错误退出，ppp.sh 随后停用 wan）。"Interface 'wan' is disabled" 不能当标志：
# 配置变了的接口重新加载时 netifd 也记一行 disabled、紧接着 enabled；停用看 ifstatus 的 autostart
UPLINK_BLOCKED = ("Can't open options file",)


def log_mark(vm) -> str:
    """在系统日志里记一个记号，之后只看它后面的行"""
    token = f"masktest-{time.time_ns()}"
    vm.sh(f"logger -t masktest {token}")
    return token


def log_since(vm, token: str) -> list[str]:
    return vm.sh(f"logread | sed -n '/{token}/,$p'").splitlines()


def assert_reload_before_link_up(vm, token: str, dev: str = "eth1") -> None:
    """A5：恢复时 netifd 先读到改好的配置（privd 记的那一行），上联口后有载波（netifd 记的 link is up）"""
    up = f"Network device '{dev}' link is up"

    def seen() -> list[str] | None:
        ls = log_since(vm, token)
        return ls if any(up in x for x in ls) else None

    lines = wait_until(seen, timeout=60, interval=1)
    assert lines, f"恢复以后 {dev} 一直没有载波：\n" + "\n".join(log_since(vm, token))
    i_up = next(i for i, x in enumerate(lines) if up in x)
    i_reload = next((i for i, x in enumerate(lines) if RECOVER_RELOAD in x), None)
    assert i_reload is not None and i_reload < i_up, \
        "netifd 要先重新加载、上联口后有载波：\n" + "\n".join(lines)


def assert_uplink_not_blocked(vm, token: str) -> None:
    """A5：pppd 没有因为找不到选项文件退出，netifd 没有停用 wan"""
    lines = log_since(vm, token)
    assert lines and token in lines[0], "日志里找不到记号（被挤出去了？）"
    bad = [x for x in lines if any(b in x for b in UPLINK_BLOCKED)]
    assert not bad, "\n".join(lines)
    assert sum(RECOVER_RELOAD in x for x in lines) == 1, "恢复时只重新加载一次：\n" + "\n".join(lines)
    assert json.loads(vm.sh("ifstatus wan"))["autostart"] is True, vm.sh("ifstatus wan")


def link_up(vm, dev: str) -> bool:
    """网卡是不是管理上打开着（flags 里有 UP）"""
    out = vm.con.run(f"ip -o link show dev {dev}")[0]
    m = re.search(r"<([^>]*)>", out)
    return bool(m) and "UP" in m.group(1).split(",")


def configured(vm) -> None:
    """口令模式、已保护、模拟环境的标准配置（上联口 DHCP）。每项测试自己调用：前一项紧急清除过的话，这里重新设置"""
    vm.rc("nft delete table inet rogue")
    if vm.status()["state"] == "emergency":
        vm.ctl("recover", check=False)
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)


@pytest.fixture(scope="module")
def evm(vm):
    """收尾时回到口令模式、已保护、标准配置"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    configured(vm)
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    yield vm
    configured(vm)


def enter_emergency(vm) -> None:
    vm.sh("nft add table inet rogue")
    st = vm.wait_state("emergency", timeout=30)
    assert st["reason"] == "guard_unknown_table: inet rogue", st


def test_wipe_in_emergency_scrubs_the_uplink_without_bringing_it_up(evm):
    """H2：拨号上网时紧急断网，再紧急清除：选项文件删掉、上联口在存储里回到 DHCP、临时改动丢掉，上联口照样关着
    （没有重新加载）；恢复以后 netifd 重新加载，上联口用 DHCP 拿到地址，拨号不再有"""
    vm = evm
    configured(vm)
    simconf.sim("isp-pppoe", "start")
    r = vm.apply(vm_model({"mode": "pppoe", "username": PPPOE_USER, "password": PPPOE_PASS}))
    assert r.get("ok"), (r, vm.sh("logread | grep -i ppp | tail -15"))
    vm.wait_state("protected", timeout=180)
    assert vm.rc("[ -s /var/run/mask/ppp-eth1.opts ]") == 0
    assert vm.sh("uci changes network"), "拨号和 ULA 前缀是 UCI 的临时改动"
    enter_emergency(vm)
    assert not link_up(vm, "eth1"), "紧急状态下上联口关着"

    st = vm.ctl("wipe", input=PASSWORD)["status"]
    assert st["state"] == "emergency" and st["unlock_method"] is None, st
    assert vm.rc("ls /var/run/mask/ppp-*.opts") != 0, "宽带账号的选项文件要删掉"
    assert vm.rc("grep -q \"option proto 'dhcp'\" /etc/config/network") == 0, "存储里上联口回到 DHCP"
    assert vm.sh("uci changes network") == "", "UCI 的临时改动（拨号、ULA 前缀）丢掉"
    assert vm.rc(f"grep -rqF {PPPOE_PASS} /etc/config /var/run/mask") != 0
    time.sleep(5)
    assert not link_up(vm, "eth1"), "紧急状态下不重新加载：上联口照样关着"
    assert vm.status()["state"] == "emergency"

    simconf.sim("isp-pppoe", "stop")
    simconf.sim("isp-dhcp", "start")
    vm.sh("rm -f /var/run/mask/upstream-dns/eth1")
    vm.sh("nft delete table inet rogue")
    mark = log_mark(vm)
    r = vm.ctl("recover", check=False)
    assert r.get("ok"), r
    assert vm.status()["state"] == "unconfigured"
    assert_reload_before_link_up(vm, mark)
    assert wait_until(lambda: vm.rc("[ -s /var/run/mask/upstream-dns/eth1 ]") == 0, timeout=90, interval=1), \
        "恢复以后上联口应该用 DHCP 拿到地址：\n" + vm.sh("uci show network.wan; ip -4 addr show dev eth1; logread | tail -20")
    assert wait_until(lambda: vm.rc("pidof pppd") != 0, timeout=30, interval=1), "拨号不该还在"
    assert_uplink_not_blocked(vm, mark)


def test_lock_in_emergency_then_recover_keeps_the_pppoe_uplink_usable(evm):
    """M1 和 A5：拨号上网时紧急断网，再锁定：选项文件删掉、UCI 的临时改动丢掉、存储里上联口是 none（锁定期间不拨号），
    上联口照样关着。恢复：netifd 先读到撤掉拨号的配置，上联口才有载波，pppd 不会带着删掉的选项文件起来、wan 不被停用；
    解锁以后照常拨号、已保护"""
    vm = evm
    configured(vm)
    simconf.sim("isp-pppoe", "start")
    r = vm.apply(vm_model({"mode": "pppoe", "username": PPPOE_USER, "password": PPPOE_PASS}))
    assert r.get("ok"), (r, vm.sh("logread | grep -i ppp | tail -15"))
    vm.wait_state("protected", timeout=180)
    assert vm.rc("[ -s /var/run/mask/ppp-eth1.opts ]") == 0
    enter_emergency(vm)

    vm.ctl("lock")
    st = vm.status()
    assert st["state"] == "emergency" and st["unlock_method"] == "passphrase", st
    assert vm.rc("ls /var/run/mask/ppp-*.opts") != 0, "宽带账号的选项文件要删掉"
    assert vm.sh("uci changes network") == "", "UCI 的临时改动（拨号、ULA 前缀）丢掉"
    assert vm.sh("uci -q get network.wan.proto") == "none", "锁定期间拨号的口什么都不发"
    time.sleep(5)
    assert not link_up(vm, "eth1"), "紧急状态下不重新加载：上联口照样关着"

    vm.sh("nft delete table inet rogue")
    mark = log_mark(vm)
    r = vm.ctl("recover", check=False)
    assert r.get("ok"), r
    assert vm.status()["state"] == "locked"
    assert_reload_before_link_up(vm, mark)
    time.sleep(5)
    assert vm.rc("pidof pppd") != 0, "锁定时不拨号"
    assert_uplink_not_blocked(vm, mark)

    vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    assert wait_until(lambda: re.search(r"^default .*dev ppp-eth1", vm.con.run("ip route show table 100")[0], re.M),
                      timeout=60, interval=1), "解锁以后拨号应该照常：\n" + vm.sh("ifstatus wan; logread | tail -20")
    assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60)
    assert_uplink_not_blocked(vm, mark)


# ---------------- 网段里多出来的网卡（M4） ----------------

EXTRA_MAC = "52:54:00:4d:41:09"


@pytest.fixture
def extra_nic(evm):
    """热插一块虚拟网卡（连在一个空的 hub 上：有载波，什么都收不到），返回它在虚拟机里的名字；收尾时拔掉"""
    vm = evm
    configured(vm)  # 前一项（H2）紧急清除过
    before = set(vm.sh("ls /sys/class/net").split())
    monitor("netdev_add hubport,id=m4net,hubid=39")
    monitor(f"device_add virtio-net-pci,netdev=m4net,id=m4nic,mac={EXTRA_MAC}")
    dev = wait_until(lambda: next(iter(set(vm.sh("ls /sys/class/net").split()) - before), None), timeout=30, interval=1)
    if not dev:
        monitor("device_del m4nic")
        monitor("netdev_del m4net")
        pytest.skip("这个镜像的内核不认热插的 PCI 网卡")
    yield dev
    vm.rc(f"ip link set {dev} nomaster; sysctl -qw net.ipv6.conf.{dev}.disable_ipv6=1; ip link set {dev} down")
    monitor("device_del m4nic")
    wait_until(lambda: vm.rc(f"[ -e /sys/class/net/{dev} ]") != 0, timeout=30, interval=1)
    monitor("netdev_del m4net")
    vm.rc("nft delete table inet rogue")
    if vm.status()["state"] == "emergency":
        vm.ctl("recover", check=False)
    vm.wait_state("protected", timeout=180)


def test_extra_nic_bridged_into_a_segment_keeps_protection(evm, extra_nic):
    """M4：挂在 seg1 下面、开着 IPv6 的第二块网卡，有一条 fe80::/64 的直连路由：审计照常，不紧急断网，手机照常上网。
    对照：同一块网卡从网桥上拿下来，同样的路由在陌生网卡上，紧急断网（routing_unexpected_route）"""
    vm, dev = evm, extra_nic
    vm.sh(f"ip link set {dev} master seg1")
    vm.sh(f"sysctl -qw net.ipv6.conf.{dev}.disable_ipv6=0")
    vm.sh(f"ip link set {dev} up")
    assert wait_until(lambda: f"fe80::/64 dev {dev}" in vm.con.run("ip -6 route show table main")[0], timeout=30,
                      interval=1), vm.sh("ip -6 route show table main; ip -o link show")
    time.sleep(10)  # 审计每 3 秒一轮
    st = vm.status()
    assert st["state"] == "protected", st
    assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=30)

    # 对照：不在网段网桥下面的网卡
    vm.sh(f"ip link set {dev} nomaster")
    vm.sh(f"ip link set {dev} up")
    assert wait_until(lambda: f"fe80::/64 dev {dev}" in vm.con.run("ip -6 route show table main")[0], timeout=30,
                      interval=1)
    st = vm.wait_state("emergency", timeout=30)
    assert st["reason"].startswith("routing_unexpected_route: v6 table main") and dev in st["reason"], st
    vm.sh(f"sysctl -qw net.ipv6.conf.{dev}.disable_ipv6=1")
    assert wait_until(lambda: vm.ctl("recover", check=False).get("ok"), timeout=30, interval=2)
    vm.wait_state("protected", timeout=180)
