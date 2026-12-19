"""真固件上的固件升级（DESIGN.md §14.2、§14.5、D96、D135）：在手机的浏览器里点检查更新、安装、确认，privd 把新固件的根文件系统
写进不在用的那个根分区、内核和备份放进引导分区、改环境块让 GRUB 下次试一次新系统，然后重启；新系统确认以后清零原来的
（口令模式等第一次解锁）。重启以后核对保留和重置的数据。再试一遍各种该拒绝的情况，原来的系统照常；最后在真的 GRUB 和
磁盘上试新系统起不来、写到一半断电、胁迫口令。

WiFi（D101）：升级带过去的是用户确认过的名称、密码、加密方式（/etc/mask/wifi），不是整个 /etc/config/wireless。虚拟机
没有射频：按 OpenWrt 生成的样子放一个 AP 接口，经固件里真的平台脚本（/usr/libexec/mask/wifi）改、确认、改回去、恢复成
设置用 WiFi，核对这个文件；升级以后核对带过去的文件，新系统生成无线配置的那一步（restore）用的是它。射频上真的发出来、
手机连得上，在 WiFi 测试变体上测（test_wifi_hwsim.py）。

要三个镜像（firmware/build.sh 的注释）：序号 N 的在 firmware/out/（虚拟机从它开机），N+1 的在 firmware/out-next/
（FIRMWARE_NEXT_DIR 可以换），N+2 的在 firmware/out-next2/（FIRMWARE_NEXT2_DIR 可以换，只有最后一项用），都用
TEST_RELEASE_KEY=1 编（privd 里编进固件的测试公钥）：

    TEST_RELEASE_KEY=1 firmware/build.sh
    TEST_RELEASE_KEY=1 FIRMWARE_COUNTER=2 OUT_DIR=firmware/out-next firmware/build.sh
    TEST_RELEASE_KEY=1 FIRMWARE_COUNTER=3 OUT_DIR=firmware/out-next2 firmware/build.sh

发布用 sim/conf/release/ 里固件的测试私钥签名，放在模拟世界网站（www.site.test）的发布目录里（和引擎的发布同一个目录）。
privd 是手工启动、带测试参数的那个（和 test_vm_upgrade.py 一样：信任模拟环境的 CA，发布地址指向模拟世界，日志在
/tmp/privd-test.log；重启用 /tmp/vm-reboot，先跑测试放的钩子再真的重启）；重启以后是新镜像里的 privd。检查和下载期间
上联口全程抓包：只有入口的包。

BIOS 和 UEFI 各跑一遍（VM_BOOT=efi，见 sim.sh；UEFI 下引导分区是 FAT，检查它要装 dosfstools）。CI 只跑 BIOS 的。结束时虚拟机重新从 N 的镜像、新的 TPM 开机
（和会话开始时一样），后面的测试模块照常从那里开始。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from conftest import PASSWORD, REPO, VM_ARCH, ensure_dhcp, isp_leases, monitor, sim_ca, simconf, vm_model

_spec = importlib.util.spec_from_file_location("ui_runner", REPO / "sim" / "tests" / "ui_runner.py")
ui_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ui_runner)
_spec = importlib.util.spec_from_file_location("webclient", REPO / "sim" / "tests" / "webclient.py")
webclient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webclient)

RUN_DIR = simconf.RUN_DIR
OWRT = Path(os.environ.get("OWRT", "/root/owrt"))
TOOL = REPO / "target" / "debug" / "privd-release"
FW_KEY = REPO / "sim" / "conf" / "release" / "test-firmware-ed25519.pk8"
ENGINE_KEY = REPO / "sim" / "conf" / "release" / "test-ed25519.pk8"
RELEASE = RUN_DIR / "release"
# 虚拟机从这个目录的镜像开机（sim.sh 的 VM_IMAGE，默认 firmware/out）
OUT = Path(os.environ["VM_IMAGE"]).parent if os.environ.get("VM_IMAGE") else REPO / "firmware" / "out"
NEXT = Path(os.environ.get("FIRMWARE_NEXT_DIR", REPO / "firmware" / "out-next"))
NEXT2 = Path(os.environ.get("FIRMWARE_NEXT2_DIR", REPO / "firmware" / "out-next2"))
ENTRY = {("198.51.100.10", "tcp", 8388), ("198.51.100.10", "udp", 8388)}
# 发布里的两个文件（§14.5）：内核和根文件系统
KERNEL = "kernel.bin"
ROOTFS = "rootfs.squashfs"
# 两个根分区（virtio 盘上的第 2、3 个分区）
PART = {"a": "/dev/vda2", "b": "/dev/vda3"}
# privd 的内存盘目录里放镜像和备份的地方
WORK = "/var/run/privd/run/firmware"

PRIVD_TEST = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --release-url https://www.site.test/release/ \\
  --firmware-info /usr/share/mask --firmware-highest /etc/mask/firmware-highest \\
  --sysupgrade /sbin/sysupgrade --firmware-boot-dir /boot --firmware-slots auto --reboot /tmp/vm-reboot \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --default-echo-url http://93.184.216.34/ \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time \\
  2>> /tmp/privd-test.log
"""

# privd 写好新系统、改好环境块以后调用的重启（--reboot）：先跑测试放的 /tmp/reboot-hook（在 privd 的检查都做完以后
# 弄坏东西，或者停在那里等测试"断电"），再真的重启。调用的时间记在 /tmp/reboot-calls
REBOOT = """#!/bin/sh
date +%s >> /tmp/reboot-calls
[ -x /tmp/reboot-hook ] && /tmp/reboot-hook
exec /sbin/reboot
"""

# 升级以前放在 OpenWrt 自带的保留清单会带上的地方（§14：升级以后都该重置）：WiFi、网络、DHCP、系统的 UCI 配置，
# dropbear 的目录，crontab，旧固件的 udhcpc 脚本，root 的家目录
MARKER = "mask-fw-marker"
PLANTED = ["/etc/config/wireless", "/etc/config/network", "/etc/config/dhcp", "/etc/config/system",
           "/etc/udhcpc.user.d/50-mask-upstream-dns"]
PLANTED_FILES = ["/etc/dropbear/mask-fw-marker", "/etc/crontabs/root", "/root/mask-fw-marker", "/etc/mask-fw-marker.log"]
# sysupgrade -l 只能列出这些（/lib/upgrade/keep.d/mask）
KEEP = ("/etc/privd/state/keystore.json", "/etc/privd/state/config.enc", "/etc/privd/state/config.enc.1",
        "/etc/privd/state/config.enc.2", "/etc/privd/state/language", "/etc/privd/state/measured",
        "/etc/privweb/cert.pem", "/etc/privweb/key.pem",
        "/etc/mask/engines/", "/etc/mask/firmware-highest", "/etc/mask/time", "/etc/mask/wifi")
# 用户的 WiFi（D101）：SSID 里有单引号，密码里有空格、$、&、单引号（都只经 uci set，不经 uci batch）；兼容模式
USER_WIFI = ("Mask's Home_nomap", "pw with $pace & 'q'", "sae-mixed")
KEPT = "/etc/mask/wifi"
WIFI = "/usr/libexec/mask/wifi"
# 虚拟机里代替 OpenWrt 生成的 AP 接口的 UCI 段
AP = "wireless.mask_test_ap"


def kept_bytes(w: tuple[str, str, str]) -> bytes:
    return ("\n".join(w) + "\n").encode()


def setup_wifi(vm) -> tuple[str, str, str]:
    """镜像的设置用 WiFi（/etc/mask/setup-wifi，构建时定的；加密方式省略时是 sae）"""
    lines = vm.sh("cat /etc/mask/setup-wifi").split("\n")
    return lines[0], lines[1], (lines[2] if len(lines) > 2 and lines[2] else "sae")


def plant_ap(vm, w: tuple[str, str, str]) -> None:
    """放一个 AP 接口（就像 OpenWrt 按 board.json 的默认值生成的），SSID、密码、加密方式是 w"""
    # 分两条：控制台一行最多 511 个字符（firmware/qemu/console.py）
    vm.sh(f"uci -q delete {AP}; uci set {AP}=wifi-iface; uci set {AP}.device=radio0; uci set {AP}.mode=ap; "
          f"uci set {AP}.network=lan")
    vm.sh(f"uci set {shlex.quote(AP + '.ssid=' + w[0])}; uci set {shlex.quote(AP + '.key=' + w[1])}; "
          f"uci set {AP}.encryption={w[2]}; uci commit wireless")


def ap_now(vm) -> tuple[str, str, str]:
    return tuple(vm.sh(f"uci -q get {AP}.{o}") for o in ("ssid", "key", "encryption"))


def wifi_hook(vm, action: str, w: tuple[str, str, str] | None = None) -> None:
    """固件里的平台脚本（不让 netifd 重新加载：虚拟机里没有射频，重新加载只会动网络）"""
    if w:
        vm.put("/tmp/wifi-in", "\n".join(w) + "\n")
        vm.sh(f"{WIFI} {action} --no-reload < /tmp/wifi-in; rm -f /tmp/wifi-in")
    else:
        vm.sh(f"{WIFI} {action} --no-reload")


def kept_now(vm) -> bytes | None:
    """/etc/mask/wifi 的内容（没有就是 None）；有的话核对只有 root 能读写"""
    if vm.rc(f"[ -e {KEPT} ]") != 0:
        return None
    mode, _, uid, gid = vm.sh(f"ls -ln {KEPT}").split()[:4]
    assert (mode, uid, gid) == ("-rw-------", "0", "0"), vm.sh(f"ls -ln {KEPT}")
    data = vm.sh(f"hexdump -v -e '1/1 \"%02x \"' {KEPT}").split()
    return bytes(int(x, 16) for x in data)


def env_of(d: Path) -> dict:
    f = d / "firmware.env"
    assert f.exists(), f"{f} 不存在（firmware/build.sh 写它）"
    return dict(ln.split("=", 1) for ln in f.read_text().split())


def image(d: Path, kind: str) -> Path:
    """d 里这一种镜像（正式的或 WiFi 测试变体的，输出目录各自只有一种；两种都有时用正式的）"""
    found = list(d.glob(f"openwrt-*-{kind}"))
    if len(found) > 1:
        found = [p for p in found if "wifitest" not in p.name]
    assert len(found) == 1, (d, kind, found)
    return found[0]


def sign(manifest: Path, key: Path = FW_KEY) -> str:
    return subprocess.run([str(TOOL), "sign", "--kind", "firmware", "--key", str(key), str(manifest)],
                          capture_output=True, text=True, check=True).stdout


def publish(d: Path, counter: int | None = None, *, platform: str | None = None, key: Path = FW_KEY,
            security: bool = False, tamper: str | None = None, broken: str | None = None) -> dict:
    """往模拟世界网站的发布目录里放 d 里的固件（清单、签名、内核和根文件系统）。
    tamper（kernel、rootfs）：清单写好以后，放上去的这个文件改掉一个字节（哈希对不上）。
    broken（kernel、rootfs）：签名、哈希都对，文件本身坏了（清单照着改过的文件写）：内核的启动协议版本改成 2.00、
    开头的 PE 标记（MZ）清掉（setup 头和 0x55AA 都在，privd 的检查认它；GRUB 只启动 2.03 及以上的，UEFI 下也不能当
    EFI 程序启动它，这一项失败，接着启动另一个系统）；
    根文件系统的数据块清零（超级块和后面的各个表都在，能挂上；读不出任何程序，内核找不到 init，崩溃重启）"""
    e = env_of(d)
    shutil.rmtree(RELEASE, ignore_errors=True)
    RELEASE.mkdir(parents=True)
    files = {"kernel": image(d, KERNEL), "rootfs": image(d, ROOTFS)}
    for src in files.values():
        dst = RELEASE / src.name
        shutil.copy(src, dst)
        dst.chmod(0o644)
    if broken == "kernel":
        f = RELEASE / files["kernel"].name
        data = bytearray(f.read_bytes())
        assert data[510:512] == b"\x55\xaa" and data[0x202:0x206] == b"HdrS", "不是 bzImage"
        data[0x206:0x208] = (0x0200).to_bytes(2, "little")
        data[0:2] = b"\0\0"
        f.write_bytes(bytes(data))
    elif broken == "rootfs":
        f = RELEASE / files["rootfs"].name
        data = bytearray(f.read_bytes())
        inodes = int.from_bytes(data[64:72], "little")
        assert data[:4] == b"hsqs" and 4096 < inodes < len(data), "不是 squashfs"
        data[4096:inodes] = bytes(inodes - 4096)
        f.write_bytes(bytes(data))
    else:
        assert broken is None, broken
    counter = counter or int(e["FIRMWARE_COUNTER"])
    ver = e["FIRMWARE_VERSION"] if counter == int(e["FIRMWARE_COUNTER"]) else re.sub(r"\d+$", str(counter),
                                                                                     e["FIRMWARE_VERSION"])
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--kind", "firmware", "--version", ver, "--counter", str(counter), "--platform",
         platform or e["FIRMWARE_PLATFORM"], *(["--security"] if security else []),
         *[a for kind, src in files.items() for a in ("--image", f"{kind}={RELEASE / src.name}")]],
        capture_output=True, text=True, check=True).stdout
    (RELEASE / "firmware.json").write_text(manifest)
    (RELEASE / "firmware.json.sig").write_text(sign(RELEASE / "firmware.json", key))
    if tamper:
        f = RELEASE / files[tamper].name
        data = bytearray(f.read_bytes())
        data[len(data) // 2] ^= 0xFF
        f.write_bytes(bytes(data))
    return json.loads(manifest)


def publish_engine(binary: Path, counter: int) -> dict:
    """引擎的发布（和 test_vm_upgrade.py 一样），升级以前装一个，看固件升级以后它还在"""
    for f in ("mask-tunnel.json", "mask-tunnel.json.sig"):
        (RELEASE / f).unlink(missing_ok=True)
    RELEASE.mkdir(parents=True, exist_ok=True)
    version = subprocess.run([str(binary), "version"], capture_output=True, text=True).stdout.split()[2]
    name = f"mask-tunnel-{version}-{VM_ARCH}"
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--version", version, "--counter", str(counter), "--min-privd", "0.1.0", "--arch", VM_ARCH, "--file",
         name, str(binary)], capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json").write_text(manifest)
    sig = subprocess.run([str(TOOL), "sign", "--key", str(ENGINE_KEY), str(RELEASE / "mask-tunnel.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json.sig").write_text(sig)
    shutil.copy(binary, RELEASE / name)
    (RELEASE / name).chmod(0o644)
    return json.loads(manifest)


def start_test_privd(vm) -> None:
    """换成手工启动、带发布地址的 privd（脚本和 CA 在内存盘里，重启以后要重新放）；锁着就解锁"""
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-test.sh", PRIVD_TEST)
    vm.put("/tmp/vm-reboot", REBOOT)
    vm.sh("chmod 755 /tmp/vm-reboot; rm -f /tmp/reboot-hook")
    # 停掉之前手工启动、可能还在的 privd（procd 的 init 脚本管不到它；和 test_vm_upgrade.py 一样）
    vm.sh("start-stop-daemon -K -q -p /var/run/privd-test.pid 2>/dev/null || true; rm -f /var/run/privd-test.pid")
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-test.pid -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wan_mac = vm.mac()


def install_via_privd(vm, version: str, counter: int, timeout: float = 900) -> list[str]:
    """经 privd 安装（root 的命令行，ctl firmware-install，和管理界面的安装是同一个命令），等到开始写入（installing）。
    返回经过的状态。写入以后 privd 马上重启设备，问状态的命令可能碰上关机、没有回应：这时按已经开始写入处理
    （之后等 QEMU 退出，wait_guest_reboot）"""
    vm.ctl("firmware-install", version, str(counter))
    seen: list[str] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            u = vm.ctl("status", check=False, timeout=30).get("status", {}).get("firmware_upgrade") or {}
        except TimeoutError:
            seen.append("(串口没有回应)")
            break
        state = u.get("state")
        if state and (not seen or seen[-1] != state):
            seen.append(state)
        assert state != "failed", f"固件安装失败：{u}"
        if state == "installing":
            break
        time.sleep(2)
    else:
        raise AssertionError(f"{timeout} 秒内没有开始写入：{seen}")
    steps = ["downloading", "verifying", "checking", "installing"]
    states = [x for x in seen if x in steps]
    assert states == sorted(states, key=steps.index), seen
    return seen


def require_images(vm) -> int:
    """镜像带测试公钥、有 N+1 的镜像（序号比虚拟机里的大一）、有 Playwright；返回虚拟机里固件的序号 N。
    缺了就跳过（CI 上算失败）"""
    if "test-release-key=on" not in vm.sh("privd build-info").split():
        if os.environ.get("CI"):
            pytest.fail("CI 上的镜像应该用 TEST_RELEASE_KEY=1 编")
        pytest.skip("镜像里没有测试公钥（TEST_RELEASE_KEY=1 firmware/build.sh）")
    if not (NEXT / "firmware.env").exists():
        if os.environ.get("CI"):
            pytest.fail(f"没有第二个镜像（{NEXT}）")
        pytest.skip(f"没有第二个镜像：TEST_RELEASE_KEY=1 FIRMWARE_COUNTER=<N+1> OUT_DIR={NEXT} firmware/build.sh")
    if not ui_runner.HAVE:
        if os.environ.get("CI"):
            pytest.fail("CI 上应该有 Playwright（Node 版）")
        pytest.skip("没有 Playwright（Node 版）")
    if vm.rc("[ -s /usr/share/mask/firmware-counter ]") != 0:
        if os.environ.get("CI"):
            pytest.fail("镜像里没有固件的发布序号（/usr/share/mask/firmware-counter）")
        pytest.skip("镜像早于固件升级（D96）：重新编 firmware/build.sh")
    n = int(vm.sh("cat /usr/share/mask/firmware-counter"))
    assert n == int(env_of(OUT)["FIRMWARE_COUNTER"]), f"虚拟机里的镜像不是 {OUT} 的"
    assert int(env_of(NEXT)["FIRMWARE_COUNTER"]) == n + 1, "第二个镜像的序号要是 N+1"
    return n


def fresh_vm(vm) -> None:
    """关机，新盘（N 的镜像，刷完以后第一次开机）、新的 TPM 开机，等 privd 和 ISP 发的地址"""
    vm.restart()
    simconf.sim("vm-start", "fresh", "newtpm", vm.tpm_iface)
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    assert simconf.wait_until(lambda: vm.wan_mac in isp_leases(), timeout=90, interval=1), "ISP 路由器没有给虚拟机发地址"


def wait_job(vm, until=("failed", "installing"), timeout: float = 900) -> dict:
    u = simconf.wait_until(lambda: (x := vm.status().get("firmware_upgrade") or {}).get("state") in until and x,
                           timeout=timeout, interval=2)
    assert u, f"固件安装没有到 {until}：{vm.status().get('firmware_upgrade')}"
    return u


def saved_tunnel(vm) -> int | None:
    """/etc/mask/time 里经隧道对上的那个时间（秒，`tunnel <秒>` 那一行）；没有就是 None"""
    m = re.search(r"^tunnel (\d+)$", vm.sh("cat /etc/mask/time 2>/dev/null; true"), re.M)
    return int(m.group(1)) if m else None


def saved_latest(vm) -> int | None:
    """/etc/mask/time 的第一行：最近一次保存的时间（秒）。经自己的回显地址对上时（D136）只更新这一行，`tunnel` 那一行
    只在经公共对时主机对上时写；没有文件就是 None"""
    m = re.match(r"(\d+)$", vm.sh("head -n1 /etc/mask/time 2>/dev/null; true").strip())
    return int(m.group(1)) if m else None


def sha(vm, path: str) -> str:
    return vm.sh(f"sha256sum {path}").split()[0]


def other_slot(x: str) -> str:
    return "b" if x == "a" else "a"


def running_slot(vm) -> str:
    m = re.search(r"mask\.slot=([ab])", vm.sh("cat /proc/cmdline"))
    assert m, "内核参数里没有 mask.slot"
    return m.group(1)


def grubenv(vm) -> dict:
    """环境块里有值的键（GRUB 清空 try 时写成 try=，算没有）"""
    out = vm.sh("cat /boot/grub/grubenv")
    assert len(out.encode()) >= 1000, "环境块不是 1024 字节"
    return {k: v for ln in out.splitlines() if not ln.startswith("#") and "=" in ln
            for k, v in [ln.split("=", 1)] if v}


def slot_has_data(vm, slot: str, mb: int = 64) -> bool:
    """根分区开头 mb MB 里有不是 0 的字节（新系统的 squashfs 写在开头）。head 读够就关掉管道，BusyBox 的 tr 这时
    往标准错误写 "write error: Broken pipe"（控制台的命令把标准错误也收进输出）：丢掉它，只认 wc 的那一个数"""
    out = vm.sh(f"dd if={PART[slot]} bs=1048576 count={mb} 2>/dev/null | tr -d '\\000' 2>/dev/null | head -c 16 | wc -c",
                timeout=600)
    return int(out.split()[0]) > 0


def assert_clean_slots(vm) -> str:
    """只有正在运行的系统：环境块只有 slot（指正在运行的），引导分区上只有它的内核，另一个根分区是零。返回正在运行的"""
    run = running_slot(vm)
    other = "b" if run == "a" else "a"
    assert grubenv(vm) == {"slot": run}, grubenv(vm)
    assert sorted(vm.sh("ls -A /boot").split()) == ["grub", f"vmlinuz-{run}"], vm.sh("ls -la /boot")
    assert not slot_has_data(vm, other), f"根分区 {other} 不是零"
    return run


def assert_untouched(vm, fw: dict) -> None:
    """拒绝以后：固件还是原来的，没有开始写入（环境块、引导分区、另一个根分区都没动，内存盘里的文件和备份都不在），
    已保护，手机能上网"""
    st = vm.status()
    assert st["firmware"] == fw, st["firmware"]
    assert_clean_slots(vm)
    assert vm.sh(f"ls -A {WORK} 2>/dev/null; echo end").split() == ["end"]
    vm.wait_state("protected", timeout=120)
    assert simconf.wait_until(lambda: simconf.client_http(timeout=3) == simconf.EXIT_MULTI, timeout=60)


class Host:
    """ui_e2e.js 在虚拟机这边要做的事"""

    def __init__(self, vm):
        self.vm, self.caps, self._cap = vm, [], None
        self.before = running_slot(vm)
        self.checked = False

    def client_http(self):
        return simconf.client_http(timeout=3)

    def status(self):
        return self.vm.status()

    def cap(self, what, kind=None):
        if what == "start":
            ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", self.vm.sh("ip -4 -o addr show dev eth1")))
            cm = simconf.uplink_capture(allowed=ENTRY, router_mac=self.vm.wan_mac, router_ips=ips)
            self._cap = (cm, cm.__enter__())
        else:
            cm, cap = self._cap
            cm.__exit__(None, None, None)
            self.caps.append(cap)
            self._cap = None
        return True

    def wait_reboot(self):
        """privd 写完以后虚拟机自己重启（QEMU 带 -no-reboot，退出）：等它退出，冷启动（同一块盘、同一块 TPM），
        等新系统里的 privd 起来。浏览器解锁以前：启动的是另一个系统；口令模式下新系统不等解锁就确认，原来的系统
        先记成 prev、还在（第一次解锁以后才清零，§14.5）"""
        # 发现 40 时（sysupgrade 的第二阶段）量到过很慢的写入：等 2400 秒。等了多久、过了 180 秒时 QEMU 在做什么，打印在输出里
        vm = self.vm
        vm.wait_guest_reboot(timeout=2400)
        vm.boot(timeout=600)
        vm.wait_privd(timeout=180)
        vm.wan_mac = vm.mac()
        new = other_slot(self.before)
        assert running_slot(vm) == new, vm.sh("cat /proc/cmdline")
        assert simconf.wait_until(lambda: grubenv(vm) == {"slot": new, "prev": self.before}, timeout=600,
                                  interval=5), grubenv(vm)
        assert vm.status()["state"] == "locked"
        assert slot_has_data(vm, self.before)
        self.checked = True
        return True

    def finish(self):
        if self._cap:
            self.cap("stop")


@pytest.fixture(scope="module")
def fw(vm):
    """镜像带测试公钥（引擎和固件的）、有 N+1 的镜像；口令模式、基线配置、已保护，界面语言是英文，装好一个升级的引擎。
    结束时虚拟机从 N 的镜像、新的 TPM 重新开机（后面的模块从刷完固件的状态开始）"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    require_images(vm)
    assert (OWRT / "out" / "mask-tunnel-next").exists(), "firmware/build.sh 会编 mask-tunnel-next"
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    # 口令模式（重启以后的解锁页、确认对话框里"要输入密码"那一条按它测）：前面的模块留下的是设备绑定就换回来
    if vm.status()["unlock_method"] != "passphrase":
        vm.ctl("rekey", "passphrase", input=[PASSWORD, PASSWORD])
    vm.sh("rm -rf /etc/mask/engines")
    start_test_privd(vm)
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    vm.ctl("set-language", "en")
    yield vm
    shutil.rmtree(RELEASE, ignore_errors=True)
    # 回到会话开始时的样子：N 的镜像，刷完以后第一次开机
    fresh_vm(vm)


@pytest.fixture
def device_fw(vm):
    """新盘、新的 TPM，设备绑定模式（有 TPM 时向导的默认，D77）初始化，基线配置（导入节点）、已保护，界面语言是中文；
    手工启动、带发布地址的 privd。结束时和 fw 一样，虚拟机从 N 的镜像、新的 TPM 重新开机"""
    fresh_vm(vm)
    require_images(vm)
    st = vm.status()
    assert (st["state"], st["unlock_method"], st["device_unlock_available"]) == ("unconfigured", None, True), st
    vm.ctl("init", "device", input=PASSWORD)
    ensure_dhcp(vm)
    start_test_privd(vm)
    assert vm.apply(vm_model()).get("ok")
    st = vm.wait_state("protected", timeout=180)
    assert (st["unlock_method"], st["device_key_backend"]) == ("device", "tpm"), st
    vm.ctl("set-language", "zh")
    yield vm
    shutil.rmtree(RELEASE, ignore_errors=True)
    fresh_vm(vm)


def test_upgrade_in_device_mode_unlocks_by_itself(device_fw):
    """设备绑定模式下的固件升级（§14.2、D77、D81）。浏览器里检查更新、打开安装的确认对话框：写明重启、断网、勿断电、
    保留和恢复默认的数据，没有"重启后需输入管理员密码解锁"（那一句只在口令模式下有，口令模式见下一项）；取消，没有开始
    安装。确认过用户的 WiFi（D101，和口令模式一样：AP 接口先是设置用 WiFi，经平台脚本改成用户的、确认）。经 privd 安装
    N+1：写进 B、重启（冷启动，同一块盘、同一块 TPM），GRUB 试启动 B。重启以后谁都没有输入口令（测试不调用解锁，
    也不经浏览器登录），privd 读 TPM 里的设备密钥自己解锁、回到已保护；固件报"已升级到 …"（done，新的版本和序号）；
    还是设备绑定模式，加密配置（节点、线路）、keystore、语言、证书指纹都在；/etc/mask/wifi 原样带过来，restore 用的是它。
    新系统解锁了才确认，确认以后马上清零 A（设备绑定模式不等，§14.5）：环境块只剩 slot=b，引导分区上只有 B 的内核"""
    vm = device_fw
    assert assert_clean_slots(vm) == "a"
    n = vm.status()["firmware"]["counter"]
    model = vm.ctl("model")["model"]
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    keystore = sha(vm, "/etc/privd/state/keystore.json")
    assert vm.sh("cat /etc/privd/state/language").strip() == "zh"
    plant_ap(vm, setup_wifi(vm))
    wifi_hook(vm, "apply", USER_WIFI)
    wifi_hook(vm, "confirm")
    assert ap_now(vm) == USER_WIFI and kept_now(vm) == kept_bytes(USER_WIFI)
    m = publish(NEXT)
    # 确认对话框（中文界面）
    zh = json.loads((REPO / "web" / "src" / "i18n" / "zh.json").read_text())
    r = ui_runner.run_flow("firmware_confirm", Host(vm), {"PASSWORD": PASSWORD, "UI_LANG": "zh"}, timeout=900)
    print("确认对话框：", r["confirm_text"])
    assert r["new_version"] == m["version"], r
    for k in ("firmware.confirm_restart", "firmware.confirm_offline", "firmware.confirm_power", "firmware.confirm_kept",
              "firmware.confirm_reset"):
        assert zh[k] in r["confirm_text"], k
    assert zh["firmware.confirm_unlock"] not in r["confirm_text"] and r["unlock_note"] is False, r["confirm_text"]
    assert r["after_cancel"] is None, r
    assert vm.wait_state("protected", timeout=60)["firmware"]["counter"] == n
    # 安装、写入、重启
    vm.collect_sandbox_lines()
    vm.collect_sub_update_lines()
    print("安装经过的状态：", install_via_privd(vm, m["version"], n + 1))
    vm.wait_guest_reboot(timeout=2400)
    vm.boot(timeout=600)
    vm.wait_privd(timeout=180)
    assert running_slot(vm) == "b", vm.sh("cat /proc/cmdline")
    # ---- 重启以后：没有人输入口令 ----
    st = vm.wait_state("protected", timeout=300)
    print("重启以后的状态：", {k: st.get(k) for k in ("state", "unlock_method", "firmware", "firmware_upgrade")})
    assert (st["unlock_method"], st["device_key_backend"]) == ("device", "tpm"), st
    fu = st.get("firmware_upgrade") or {}
    assert (fu.get("state"), fu.get("version"), fu.get("counter")) == ("done", m["version"], n + 1), fu
    assert st["firmware"]["counter"] == n + 1 and st["firmware"]["version"] == m["version"], st["firmware"]
    assert vm.sh("cat /usr/share/mask/firmware-counter").strip() == str(n + 1)
    assert vm.sh("cat /etc/mask/firmware-highest").strip() == str(n + 1)
    assert vm.ctl("model")["model"] == model
    assert sha(vm, "/etc/privd/state/keystore.json") == keystore
    assert st["language"] == "zh"
    assert webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem")) == pin
    assert webclient.call("/api/status", pin=pin)["status"] == 200
    # 确认过的 WiFi：和口令模式一样（见下一项）
    assert kept_now(vm) == kept_bytes(USER_WIFI)
    new_setup = setup_wifi(vm)
    assert vm.rc(f"uci -q get {AP}") != 0, "升级以前的 AP 接口（整个 /etc/config/wireless）不带过来"
    assert "Mask" not in vm.sh("cat /etc/board.json"), "用户的 WiFi 不进 board.json"
    plant_ap(vm, new_setup)
    vm.sh(f"{WIFI} restore")
    assert ap_now(vm) == USER_WIFI
    st_wifi = vm.sh(f"{WIFI} status")
    assert "setup=0" in st_wifi and f"ssid={USER_WIFI[0]}" in st_wifi, st_wifi
    vm.sh(f"uci -q delete {AP}; uci commit wireless")
    # 确认以后马上清零 A：环境块只剩 slot=b，引导分区上只有 B 的内核（备份在开机早期恢复以后删掉了）
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": "b"}, timeout=900, interval=5), grubenv(vm)
    assert assert_clean_slots(vm) == "b"
    assert vm.rc("[ -e /sysupgrade.tgz ]") != 0
    assert simconf.wait_until(lambda: simconf.client_http(timeout=3) == simconf.EXIT_MULTI, timeout=60)
    # 用户看过"已升级"以后不再报（和浏览器里点"确定"一样）
    vm.ctl("firmware-ack")
    assert vm.status().get("firmware_upgrade") is None


def test_upgrade_in_the_browser_keeps_only_the_listed_data(fw):
    """浏览器里：系统 → 固件 → 检查更新（经隧道）→ 安装 → 确认 → 下载、校验、安装前检查 → 写入、重启 → 解锁 → 总览上
    "已升级到 …"（一次）。重启以后、解锁以前：从 B 启动，新系统已经确认，A 记成 prev、还在；第一次解锁以后 A 清零，
    环境块只剩 slot=b。重启以后：版本和序号是新的，状态回到已保护；加密配置（节点、线路）、管理员密码、证书（指纹）、
    语言、升级装的引擎、时钟的下限（保存的时间）、确认过的 WiFi（D101：/etc/mask/wifi，新系统生成无线配置时用它）都还在；
    OpenWrt 自带的保留清单会带上的东西（WiFi、网络、DHCP 的 UCI 配置，dropbear、crontab、旧的 udhcpc 脚本）都重置了。
    检查和下载期间上联口上只有入口的包，发布服务器看到的是出口 IP"""
    vm = fw
    before = vm.status()
    n = before["firmware"]["counter"]
    assert assert_clean_slots(vm) == "a"
    # 先装一个升级的引擎（看固件升级以后它还在）：序号比镜像里固件自带引擎的大一
    engine_counter = int(vm.sh("cat /usr/share/mask/engine-counter")) + 1
    m_engine = publish_engine(OWRT / "out" / "mask-tunnel-next", engine_counter)
    r = vm.ctl("engine-check")
    assert r["engine_check"]["available"]["counter"] == engine_counter, r
    vm.ctl("engine-install", m_engine["version"], str(engine_counter))
    eu = simconf.wait_until(lambda: (u := vm.status().get("engine_upgrade") or {}).get("state") in
                            ("done", "rolled_back", "failed") and u, timeout=900, interval=2)
    assert eu and eu["state"] == "done", eu
    vm.wait_state("protected", timeout=180)
    engine = vm.status()["engine"]
    assert (engine["version"], engine["bundled"]) == (m_engine["version"], False), engine
    # 升级以前的记录
    model = vm.ctl("model")["model"]
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    keystore = sha(vm, "/etc/privd/state/keystore.json")
    assert vm.sh("cat /etc/privd/state/language").strip() == "en"
    # 保存的时间（§6.6，D85：时钟的下限）也保留：对上时以后写进 /etc/mask/time，等它写好，记下保存的值。这个 privd
    # 带回显地址（--default-echo-url），经它对上（D136）只更新第一行；经公共对时主机对上时还有 tunnel 那一行
    assert simconf.wait_until(lambda: vm.status()["clock"]["state"] == "synced" and saved_latest(vm), timeout=180,
                              interval=2), (vm.status()["clock"], vm.sh("cat /etc/mask/time 2>&1"))
    floor, tunnel_floor = saved_latest(vm), saved_tunnel(vm)
    # 用户的 WiFi（D101）：AP 接口先是设置用 WiFi（OpenWrt 生成的样子），经平台脚本改成用户的、确认
    plant_ap(vm, setup_wifi(vm))
    wifi_hook(vm, "apply", USER_WIFI)
    wifi_hook(vm, "confirm")
    assert ap_now(vm) == USER_WIFI and kept_now(vm) == kept_bytes(USER_WIFI)
    for f in PLANTED:
        vm.sh(f"echo '# {MARKER}' >> {f}")
    for f in PLANTED_FILES:
        vm.sh(f"mkdir -p $(dirname {f}); echo '# {MARKER}' >> {f}")
    # 保留清单正好是 §14 的那些（sysupgrade -l 按 /lib/upgrade/mask-keep.sh 改过的列表）
    listed = vm.sh("sysupgrade -l").split()
    assert listed and all(any(p == k or (k.endswith("/") and p.startswith(k)) for k in KEEP) for p in listed), listed
    for must in ("/etc/privd/state/keystore.json", "/etc/privd/state/config.enc", "/etc/privd/state/language",
                 "/etc/privweb/cert.pem", "/etc/privweb/key.pem", "/etc/mask/engines/highest",
                 "/etc/mask/engines/current", "/etc/mask/firmware-highest", KEPT):
        assert must in listed, (must, listed)
    m = publish(NEXT, security=True)
    host = Host(vm)
    web_before = (RUN_DIR / "web.log").read_text() if (RUN_DIR / "web.log").exists() else ""
    # 镜像里的 privd 开机时记下了装过的最高序号
    assert vm.sh("cat /etc/mask/firmware-highest").strip() == str(n)
    vm.collect_sandbox_lines()
    vm.collect_sub_update_lines()
    r = ui_runner.run_flow("firmware_upgrade", host, {"PASSWORD": PASSWORD, "UI_LANG": "en"}, timeout=4500)  # 等重启 2400 秒（发现 40）以外的部分还是 2100 秒
    assert r["new_version"] == m["version"] and r["security"] is True, r
    steps = ["downloading", "verifying", "checking", "installing"]
    assert r["states"] and set(r["states"]) <= set(steps), r["states"]
    assert r["states"] == sorted(r["states"], key=steps.index), r["states"]
    assert m["version"] in r["done_text"], r["done_text"]
    assert r["after_ack"] is None, r
    assert r["system_version"] == m["version"], r
    for c in host.caps:
        simconf.assert_no_leak(c)
    # 发布服务器只看到出口 IP（请求经隧道出去）
    log = (RUN_DIR / "web.log").read_text()[len(web_before):].splitlines()
    assert {ln.split()[1] for ln in log if ln.startswith("release ")} == {simconf.EXIT_MULTI}, log
    # ---- 重启以后（新镜像里的 privd，已解锁）----
    st = vm.wait_state("protected", timeout=300)
    assert st["firmware"]["counter"] == n + 1 and st["firmware"]["version"] == m["version"], st["firmware"]
    assert st.get("firmware_upgrade") is None, st
    assert vm.sh("cat /usr/share/mask/firmware-counter").strip() == str(n + 1)
    assert vm.sh("cat /etc/mask/firmware-highest").strip() == str(n + 1)
    # 加密配置、节点和线路都在；管理员密码照旧（刚才在浏览器里解锁用的就是它）、口令模式
    assert vm.ctl("model")["model"] == model
    assert st["unlock_method"] == "passphrase"
    assert sha(vm, "/etc/privd/state/keystore.json") == keystore
    # 证书和指纹没变：按升级以前的指纹钉住还连得上
    assert webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem")) == pin
    assert webclient.call("/api/status", pin=pin)["status"] == 200
    # 语言
    assert st["language"] == "en"
    # 升级装的引擎和它的最高序号都在，privd 用的就是它
    assert (st["engine"]["version"], st["engine"]["bundled"]) == (m_engine["version"], False), st["engine"]
    assert vm.sh("cat /etc/mask/engines/highest").strip() == str(engine_counter)
    # 时钟的下限还在：保存的时间不比升级以前的小，新系统的时钟也不早于它
    assert (saved_latest(vm) or 0) >= floor, vm.sh("cat /etc/mask/time 2>&1")
    assert (saved_tunnel(vm) or 0) >= (tunnel_floor or 0), vm.sh("cat /etc/mask/time 2>&1")
    assert vm.status()["clock"]["now"] // 1000 >= floor
    exe = vm.sh(f"readlink /proc/{st['engine_pid']}/exe").strip()
    assert exe.startswith("/etc/mask/engines/releases/"), exe
    # 确认过的 WiFi 带过来了（只有 root 能读写）；新系统开机时 privd 让平台脚本记一次（keep），没有 AP 接口时不动它
    assert kept_now(vm) == kept_bytes(USER_WIFI)
    # 新系统生成无线配置：OpenWrt 按 board.json 的默认值，也就是新镜像的设置用 WiFi（虚拟机没有射频，照它的样子放一个
    # AP 接口），接着平台脚本的 restore 换成带过来的（射频被检测到时、首次启动时调用）
    new_setup = setup_wifi(vm)
    assert vm.rc(f"uci -q get {AP}") != 0, "升级以前的 AP 接口（整个 /etc/config/wireless）不带过来"
    assert "Mask" not in vm.sh("cat /etc/board.json"), "用户的 WiFi 不进 board.json"
    plant_ap(vm, new_setup)
    vm.sh(f"{WIFI} restore")
    assert ap_now(vm) == USER_WIFI
    st_wifi = vm.sh(f"{WIFI} status")
    assert "setup=0" in st_wifi and f"ssid={USER_WIFI[0]}" in st_wifi, st_wifi
    vm.sh(f"uci -q delete {AP}; uci commit wireless")
    # 其余的都重置了：OpenWrt 自带的保留清单会带上的地方没有升级以前放的记号；/etc/config/wireless 是新生成的
    #（升级以前放的 AP 接口也不在）
    out, _ = vm.con.run(f"grep -lF {MARKER} {' '.join(PLANTED + PLANTED_FILES)} 2>/dev/null; echo end")
    assert out.split() == ["end"], out
    for f in ("/etc/dropbear/mask-fw-marker", "/root/mask-fw-marker", "/etc/mask-fw-marker.log"):
        assert vm.rc(f"[ -e {f} ]") != 0, f
    # 解锁以后清零 A：环境块只剩 slot=b，引导分区上只有 B 的内核（备份在开机早期恢复以后删掉了）
    assert host.checked
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": "b"}, timeout=900, interval=5), grubenv(vm)
    assert assert_clean_slots(vm) == "b"
    assert vm.rc("[ -e /sysupgrade.tgz ]") != 0
    # 服务的启用状态和刷完的镜像一样（sysupgrade 的 10_disable_services 只停用了本来就停用的）
    disabled = vm.sh("for s in /etc/init.d/*; do $s enabled || echo $s; done").split()
    assert sorted(disabled) == ["/etc/init.d/sysntpd"], disabled
    assert simconf.wait_until(lambda: simconf.client_http(timeout=3) == simconf.EXIT_MULTI, timeout=60)


def test_refusals_leave_the_system_untouched(fw):
    """升级以后再试（手工启动的 privd，发布地址指向模拟世界）：序号更低（重放 N 的发布）、引擎的密钥签的、镜像被改过、
    平台不一样、内存盘放不下、备份放不进引导分区（引导分区先占掉，只留 8 MB）：都在写入以前拒绝，固件还是现在的，照常已保护"""
    vm = fw
    start_test_privd(vm)
    fwnow = vm.wait_state("protected", timeout=180)["firmware"]
    n = fwnow["counter"]
    nxt = env_of(NEXT)
    assert n == int(nxt["FIRMWARE_COUNTER"]), "上一项没有升级成功"
    # 序号更低：N 的发布（签名对）
    publish(OUT)
    r = vm.ctl("firmware-check", check=False)
    assert (r.get("ok"), r.get("error")) == (False, "release_older"), r
    # 同一个序号：已是最新
    publish(NEXT)
    r = vm.ctl("firmware-check")
    assert r["firmware_check"]["available"] is None, r
    # 引擎的测试密钥签的（固件的签名上下文）：只认固件的公钥
    publish(NEXT, n + 1, key=ENGINE_KEY)
    r = vm.ctl("firmware-check", check=False)
    assert (r.get("ok"), r.get("error")) == (False, "release_signature_invalid"), r
    # 平台不一样
    publish(NEXT, n + 1, platform="x86-64-legacy")
    r = vm.ctl("firmware-check", check=False)
    assert (r.get("ok"), r.get("error")) == (False, "firmware_platform_mismatch"), r
    assert_untouched(vm, fwnow)
    # 镜像被改过（大小一样、内容不一样）：下载完核对哈希时拒绝
    m = publish(NEXT, n + 1, tamper="rootfs")
    vm.ctl("firmware-install", m["version"], str(n + 1))
    u = wait_job(vm)
    assert (u["state"], u["error"]) == ("failed", "release_hash_mismatch"), u
    assert_untouched(vm, fwnow)
    # 内存盘放不下：先占掉内存盘，只留 40 MB（内核和根文件系统约 45 MB，另要留 32 MB）
    m = publish(NEXT, n + 1)
    avail = int(vm.sh("df -k /tmp | tail -1").split()[3])
    # 时限翻倍（发现 40：纯软件模拟下偶尔慢很多；下面占满引导分区那一步有一遍用了 4 分钟以上）
    vm.sh(f"dd if=/dev/zero of=/tmp/fill bs=1048576 count={(avail - 40 * 1024) // 1024} 2>/dev/null", timeout=600)
    try:
        vm.ctl("firmware-install", m["version"], str(n + 1))
        u = wait_job(vm)
        assert (u["state"], u["error"]) == ("failed", "firmware_storage_full"), u
    finally:
        vm.sh("rm -f /tmp/fill")
    assert_untouched(vm, fwnow)
    # 备份放不进引导分区：先占掉引导分区，只留 8 MB（备份里有升级装的引擎，压缩后约 22 MB，另要留 4 MB）。
    # 不往引擎目录里放一个压缩不了的大文件：纯软件模拟下写入和压缩它要很久，期间虚拟机几乎没有回应
    free = int(vm.sh("df -k /boot | tail -1").split()[3])
    vm.sh(f"dd if=/dev/zero of=/boot/test-fill bs=1048576 count={(free - 8 * 1024) // 1024} 2>/dev/null; sync",
          timeout=1200)
    try:
        vm.ctl("firmware-install", m["version"], str(n + 1))
        u = wait_job(vm, timeout=1200)
        assert (u["state"], u["error"]) == ("failed", "firmware_backup_too_large"), u
    finally:
        vm.sh("rm -f /boot/test-fill; sync")
    assert_untouched(vm, fwnow)
    # privd 的日志里写着每一次拒绝的原因
    log = vm.sh("cat /tmp/privd-test.log")
    for want in ("release_hash_mismatch", "firmware_storage_full", "firmware_backup_too_large", "release_older"):
        assert want in log, want


def test_kept_wifi_follows_confirm_revert_and_wipe(fw):
    """D101，固件里真的平台脚本（虚拟机没有射频：放一个 AP 接口代替 OpenWrt 生成的）：升级要带过去的 WiFi
    （/etc/mask/wifi）只在确认时写；等确认的修改不写，改回去以后也没有；整机在确认期里重启过（内存盘里的备份没了），
    privd 启动时的 keep 按现在的设置写；换回设置用 WiFi、确认时删掉，privd 启动时看到设置用 WiFi 不动它（新固件开机、
    restore 还没换上的那一刻）；restore 只把它用到还是设置用 WiFi 的 AP 接口上，内容不对就不用；恢复成设置用 WiFi
    （reset）和 privd 的紧急清除都删掉它，WiFi 回到设置用 WiFi"""
    vm = fw
    setup = setup_wifi(vm)
    other = ("Other_nomap", "other-pass-2", "sae")
    plant_ap(vm, setup)
    wifi_hook(vm, "reset")
    assert kept_now(vm) is None and ap_now(vm) == setup
    # 改了、还在等确认：不写；keep 也不写（有等确认的修改）；改回去以后没有
    wifi_hook(vm, "apply", USER_WIFI)
    assert ap_now(vm) == USER_WIFI and "pending=1" in vm.sh(f"{WIFI} status")
    wifi_hook(vm, "keep")
    assert kept_now(vm) is None
    wifi_hook(vm, "revert")
    assert ap_now(vm) == setup and kept_now(vm) is None
    # 确认：写
    wifi_hook(vm, "apply", USER_WIFI)
    wifi_hook(vm, "confirm")
    assert kept_now(vm) == kept_bytes(USER_WIFI)
    # 再改、等确认：还是上一次确认过的；改回去以后也是
    wifi_hook(vm, "apply", other)
    wifi_hook(vm, "keep")
    assert kept_now(vm) == kept_bytes(USER_WIFI)
    wifi_hook(vm, "revert")
    assert ap_now(vm) == USER_WIFI and kept_now(vm) == kept_bytes(USER_WIFI)
    # 整机在确认期里重启了：内存盘里的备份没了，修改留下；keep（privd 启动时）按现在的设置写
    wifi_hook(vm, "apply", other)
    vm.sh("rm -f /var/run/mask/wifi.prev")
    wifi_hook(vm, "keep")
    assert kept_now(vm) == kept_bytes(other)
    # 新固件开机：OpenWrt 刚生成了设置用 WiFi 的 AP 接口，privd 启动时的 keep 碰上了也不删
    plant_ap(vm, setup)
    wifi_hook(vm, "keep")
    assert kept_now(vm) == kept_bytes(other)
    # restore：只换还是设置用 WiFi 的 AP 接口（新生成的），用户设过的不动
    vm.sh(f"{WIFI} restore")
    assert ap_now(vm) == other
    vm.sh(f"uci set {AP}.ssid=Mine2_nomap; uci commit wireless")
    vm.sh(f"{WIFI} restore")
    assert ap_now(vm) == ("Mine2_nomap",) + other[1:]
    # 内容不对的文件（少一行、密码太短、加密方式不认识）不用，留着设置用 WiFi
    for bad in ("Only-ssid_nomap\n", "Short_nomap\nshort\nsae\n", "Psk_nomap\npsk-pass-123\npsk2\n"):
        vm.put(KEPT, bad)
        vm.sh(f"chmod 600 {KEPT}")
        plant_ap(vm, setup)
        out, rc = vm.con.run(f"{WIFI} restore")
        assert rc == 0 and ap_now(vm) == setup, (bad, out)
    # 换回设置用 WiFi、确认：不带（删掉）
    vm.put(KEPT, "\n".join(other) + "\n")
    vm.sh(f"chmod 600 {KEPT}")
    plant_ap(vm, other)
    wifi_hook(vm, "apply", setup)
    wifi_hook(vm, "confirm")
    assert ap_now(vm) == setup and kept_now(vm) is None
    # reset：删掉
    wifi_hook(vm, "apply", USER_WIFI)
    wifi_hook(vm, "confirm")
    assert kept_now(vm) == kept_bytes(USER_WIFI)
    wifi_hook(vm, "reset")
    assert kept_now(vm) is None and ap_now(vm) == setup
    # privd 的紧急清除（平台脚本的 reset）：删掉，WiFi 回到设置用 WiFi
    wifi_hook(vm, "apply", USER_WIFI)
    wifi_hook(vm, "confirm")
    assert kept_now(vm) == kept_bytes(USER_WIFI)
    vm.ctl("wipe", input=PASSWORD)
    assert kept_now(vm) is None and ap_now(vm) == setup
    assert "setup=1" in vm.sh(f"{WIFI} status")
    # 紧急清除也清零另一个根分区（§14.5；这里它本来就是零）：环境块只启动正在运行的系统
    run = running_slot(vm)
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": run}, timeout=900, interval=5), grubenv(vm)
    assert assert_clean_slots(vm) == run


DURESS = "vm-duress-horse-42"


def power_on(vm) -> None:
    """上电（同一块盘、同一块 TPM），不等控制台"""
    simconf.sim("vm-start", "keep", "tpm", vm.tpm_iface)


def power_cut(vm) -> None:
    """断电：直接结束 QEMU（不关机）。之后 boot() 冷启动，同一块盘、同一块 TPM"""
    simconf.sim("vm-stop")
    vm.con = None
    vm.sub_seen = {}
    vm.upd_seen = {}


def serial_since_power_on() -> str:
    """串口记录里最近一次上电以后的部分"""
    log = (RUN_DIR / "vm-serial.log").read_text(errors="replace")
    return log[log.rfind("===== power on"):]


EFI = os.environ.get("VM_BOOT") == "efi"
VM_DISK = Path(os.environ.get("VM_DIR", REPO / "firmware" / "out" / "vm")) / "disk.qcow2"


def _p1_range(raw: Path) -> tuple[int, int]:
    """第 1 分区在整块盘里的起点和长度（扇区）"""
    with raw.open("rb") as f:
        b = f.read(34 * 512)
    if b[450] == 0xEE:  # GPT：分区表的位置和第一项
        lba = int.from_bytes(b[512 + 72:512 + 80], "little")
        start = int.from_bytes(b[lba * 512 + 32:lba * 512 + 40], "little")
        count = int.from_bytes(b[lba * 512 + 40:lba * 512 + 48], "little") - start + 1
    else:  # msdos：第一项
        start = int.from_bytes(b[454:458], "little")
        count = int.from_bytes(b[458:462], "little")
    return start, count


def _extract_p1(raw: Path, p1: Path) -> None:
    """整块盘转成（稀疏的）raw 再按分区表切出第 1 分区（qemu-img dd 的 count 在 8.2 上是按结束位置算的，不用它）"""
    subprocess.run(["qemu-img", "convert", "-O", "raw", str(VM_DISK), str(raw)], check=True)
    start, count = _p1_range(raw)
    with raw.open("rb") as f, p1.open("wb") as out:
        f.seek(start * 512)
        left = count * 512
        while left:
            chunk = f.read(min(left, 1 << 20))
            assert chunk, "盘比分区表说的短"
            out.write(chunk)
            left -= len(chunk)


def edit_boot_partition(edit) -> None:
    """虚拟机关着的时候改引导分区：切出第 1 分区交给 edit(路径) 改，写回去，差分盘照旧以原来的镜像为底"""
    backing = json.loads(subprocess.run(["qemu-img", "info", "--output=json", str(VM_DISK)], check=True,
                                        capture_output=True, text=True).stdout).get("backing-filename")
    with tempfile.TemporaryDirectory() as d:
        raw, p1, new = Path(d) / "raw", Path(d) / "p1", Path(d) / "disk.qcow2"
        _extract_p1(raw, p1)
        edit(p1)
        start, _ = _p1_range(raw)
        with raw.open("r+b") as f, p1.open("rb") as src:
            f.seek(start * 512)
            shutil.copyfileobj(src, f, 1 << 20)
        cmd = ["qemu-img", "convert", "-O", "qcow2"] + (["-B", backing, "-F", "raw"] if backing else [])
        subprocess.run(cmd + [str(raw), str(new)], check=True)
        shutil.move(str(new), str(VM_DISK))


def boot_partition_problems() -> str:
    """断电以后（QEMU 已经结束）离线检查引导分区（发现 73）：返回 e2fsck -fn（UEFI 下 fsck.fat -n）报的问题，没有问题
    是空的。基础镜像带的"inode 位图末尾没补齐"不算（OpenWrt 编镜像时留下的，开机检查时修好）；超级块里的空闲块数、
    空闲 inode 数不算（挂着的时候断电总是旧的，内核挂载时不用它们）；FAT 的"没有正常卸载"标记也不算（挂着的时候断电
    总有它，退出码因此是 1）"""
    with tempfile.TemporaryDirectory() as d:
        raw, p1 = Path(d) / "raw", Path(d) / "p1"
        _extract_p1(raw, p1)
        raw.unlink()
        cmd = ["fsck.fat", "-n", str(p1)] if EFI else ["e2fsck", "-fn", str(p1)]
        # 不比较超级块里的时间和宿主机的时钟（虚拟机里的时间可能被测试改过）
        conf = Path(d) / "e2fsck.conf"
        conf.write_text("[options]\n\tbroken_system_clock = 1\n")
        r = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, "E2FSCK_CONFIG": str(conf)})
    out = (r.stdout + r.stderr).replace("Padding at end of inode bitmap is not set. Fix? no", "")
    # 超级块里的空闲块数、空闲 inode 数：没有日志的 ext4 平时不写回，挂载时内核按组描述符重新算，e2fsck -p 不提示就改好
    out = re.sub(r"Free (blocks|inodes) count wrong \(\d+, counted=\d+\)\.\nFix\? no\n", "", out)
    if r.returncode == 0:
        return ""
    if EFI:
        fine = ("fsck.fat ", "Dirty bit is set.", "Automatically removing dirty bit.", "Leaving filesystem unchanged.")
        if all(not ln.strip() or ln.strip().startswith(fine) or re.search(r": \d+ files, \d+/\d+ clusters$", ln)
               for ln in out.splitlines()):
            return ""
    elif "Fix? no" not in out and "differences" not in out:
        return ""
    return f"{' '.join(cmd[:2])} 退出码 {r.returncode}：\n{out}"


def back_on_old(vm, old: str, *, rolled_back: bool, model: dict, keystore: str) -> None:
    """回到了原来的系统：镜像里的 privd（锁着）报没升级成（rolled_back）或者什么都不报，没试成的系统清零；
    换回手工启动、带发布地址的 privd 并解锁，数据都在"""
    vm.boot(timeout=600)
    vm.wait_privd(timeout=180)
    vm.wan_mac = vm.mac()
    assert running_slot(vm) == old, vm.sh("cat /proc/cmdline")
    fu = vm.status().get("firmware_upgrade")
    if rolled_back:
        assert fu and (fu["state"], fu["error"]) == ("failed", "firmware_rolled_back"), fu
        vm.ctl("firmware-ack")
        assert vm.status().get("firmware_upgrade") is None
    else:
        assert fu is None, fu
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": old}, timeout=900, interval=5), grubenv(vm)
    start_test_privd(vm)
    vm.wait_state("protected", timeout=180)
    assert assert_clean_slots(vm) == old
    assert vm.ctl("model")["model"] == model
    assert sha(vm, "/etc/privd/state/keystore.json") == keystore


def test_failed_new_system_power_cuts_and_duress(fw):
    """§14.5 在真的 GRUB 和磁盘上（N+2 的镜像，往不在用的那个系统装；上一项最后紧急清除了，先重新初始化）：
    - 内核坏了（启动协议 2.00，GRUB 不启动）：GRUB 试新系统，同一次开机接着启动原来的；报没升级成，新系统清零，数据都在
    - 根文件系统坏了（数据块清零）：新系统的内核找不到 init、崩溃，10 秒后重启，再开机是原来的；同上
    - 写根分区时断电（环境块是 zero=新系统）：开机还是原来的，新系统清零，不报什么。断电时引导分区在盘上是完整的
      （离线检查，发现 73）
    - 往引导分区放文件时断电（文件写到盘上了、引导分区没有整个同步）：开机时先检查、修好引导分区，照常
    - 备份没恢复出来（重启前删掉）：新系统是首次启动的样子，不确认；看门狗（测试里改短）重启，回到原来的
    - GRUB 已经清掉 try（串口上有 "mask: trying"）、新系统还没起来时断电：回到原来的，报没升级成
    - 好的 N+2，写好环境块、还没重启时断电（重启前的钩子停住；引导分区在盘上是完整的）：下次开机试新系统并确认（口令模式不等解锁），原来的记成
      prev、还在；这时解锁输入胁迫口令（升级前设的，随备份过来）：和口令不对一样，在后台清除，环境块一次写成只启动
      新系统、清零原来的，是首次启动的样子。试用期里的紧急清除、胁迫口令在模拟环境里测"""
    vm = fw
    run = running_slot(vm)
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": run}, timeout=900, interval=5), grubenv(vm)
    if not (NEXT2 / "firmware.env").exists():
        if os.environ.get("CI"):
            pytest.fail(f"没有第三个镜像（{NEXT2}）")
        pytest.skip(f"没有第三个镜像：TEST_RELEASE_KEY=1 FIRMWARE_COUNTER=<N+2> OUT_DIR={NEXT2} firmware/build.sh")
    if vm.status()["state"] == "unconfigured":
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    start_test_privd(vm)
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    old = assert_clean_slots(vm)
    new = other_slot(old)
    n = vm.status()["firmware"]["counter"]
    assert int(env_of(NEXT2)["FIRMWARE_COUNTER"]) == n + 1, "第三个镜像的序号要比现在的大一"
    assert vm.ctl("duress-set", input=[PASSWORD, DURESS])["ok"]
    model = vm.ctl("model")["model"]
    keystore = sha(vm, "/etc/privd/state/keystore.json")
    kw = {"model": model, "keystore": keystore}

    def install(**broken) -> dict:
        m = publish(NEXT2, n + 1, **broken)
        print("安装经过的状态：", install_via_privd(vm, m["version"], n + 1))
        return m

    # 内核坏了：GRUB 在同一次开机里接着启动原来的系统
    install(broken="kernel")
    vm.wait_guest_reboot(timeout=2400)
    back_on_old(vm, old, rolled_back=True, **kw)
    assert f"mask: trying {new}" in serial_since_power_on()
    # 根文件系统坏了：新系统的内核崩溃、重启（QEMU 退出），再上电是原来的系统
    install(broken="rootfs")
    vm.wait_guest_reboot(timeout=2400)
    power_on(vm)
    vm.wait_guest_reboot(timeout=900)
    seg = serial_since_power_on()
    assert f"mask: trying {new}" in seg and "Kernel panic" in seg, seg[-3000:]
    back_on_old(vm, old, rolled_back=True, **kw)
    # 写根分区时断电。根分区写得快时（纯软件模拟下有时一两秒）每 0.5 秒读一次环境块赶不上 zero=新系统 那一段，
    # 读到的已经是写完的 try（UEFI 那一遍碰到过）：这一步把虚拟盘的写限到每秒 2 MB（根文件系统约 40 MB），
    # 断电以后重新上电的 QEMU 没有这个限制。disk0 是 sim.sh 的 vm_start 给盘起的名字
    r = monitor("block_set_io_throttle disk0 0 0 2097152 0 0 0")
    assert "rror" not in r, r
    install()
    assert simconf.wait_until(lambda: grubenv(vm).get("zero") == new, timeout=300, interval=0.5), grubenv(vm)
    power_cut(vm)
    assert (problems := boot_partition_problems()) == "", problems
    back_on_old(vm, old, rolled_back=False, **kw)
    # 往引导分区放文件时断电（privd 的临时文件名；文件自己 fsync 过，引导分区没有整个同步，和发现 73 以前的 privd 一样）：
    # 盘上的分配表、inode 表和文件对不上。开机时先检查、修好引导分区，privd 擦掉临时文件，照常
    vm.sh(f"dd if=/dev/urandom of=/boot/.sysupgrade-{new}.tgz.tmp bs=65536 count=16 conv=fsync 2>/dev/null")
    power_cut(vm)
    if not EFI:
        assert boot_partition_problems() != "", "断电时引导分区在盘上应该是对不上的（不然这一步没有测到）"
    back_on_old(vm, old, rolled_back=False, **kw)
    seen = vm.sh("dmesg | grep -E 'EXT4-fs|FAT-fs|mask: boot partition'; true")
    assert "EXT4-fs error" not in seen and "FAT-fs (vda1): error" not in seen, seen
    if not EFI:
        assert "mask: boot partition checked" in seen, seen
    # 备份没恢复出来：重启之前删掉引导分区上给新系统的备份
    vm.put("/tmp/reboot-hook", f"#!/bin/sh\nrm -f /boot/sysupgrade-{new}.tgz; sync\n")
    vm.sh("chmod 755 /tmp/reboot-hook")
    install()
    vm.wait_guest_reboot(timeout=2400)
    vm.boot(timeout=600)
    assert running_slot(vm) == new
    vm.wait_privd(timeout=180)
    assert vm.status()["state"] == "unconfigured"
    assert grubenv(vm) == {"slot": old, "trial": new}, grubenv(vm)
    assert "新固件试启动" in vm.sh("logread | grep mask-slot; true")
    # 看门狗的期限改短（开机已经超过 30 秒）：马上重启
    vm.sh("echo 30 > /usr/share/mask/slot-watch-limit; /etc/init.d/mask-slot restart")
    vm.wait_guest_reboot(timeout=300)
    back_on_old(vm, old, rolled_back=True, **kw)
    # GRUB 已经清掉 try、新系统还没起来时断电
    install()
    vm.wait_guest_reboot(timeout=2400)
    power_on(vm)
    assert simconf.wait_until(lambda: f"mask: trying {new}" in serial_since_power_on(), timeout=300, interval=0.2)
    power_cut(vm)
    back_on_old(vm, old, rolled_back=True, **kw)
    # 好的 N+2，写好环境块、还没重启时断电（privd 等重启命令最多 60 秒，钩子停 50 秒）
    vm.put("/tmp/reboot-hook", "#!/bin/sh\ntouch /tmp/hook-reached\nsleep 50\n")
    vm.sh("chmod 755 /tmp/reboot-hook; rm -f /tmp/hook-reached")
    m = install()
    assert simconf.wait_until(lambda: vm.rc("[ -e /tmp/hook-reached ]") == 0, timeout=300, interval=0.5)
    assert grubenv(vm) == {"slot": old, "try": new, "trial": new}, grubenv(vm)
    power_cut(vm)
    # 内核、备份、环境块都已经整个写到盘上（发现 73：以前分配表还在内存里，下次开机删备份时引导分区出错停用）
    assert (problems := boot_partition_problems()) == "", problems
    # 下次开机试新系统并确认，原来的记成 prev、还在；解锁时输入胁迫口令
    vm.boot(timeout=600)
    vm.wait_privd(timeout=180)
    assert running_slot(vm) == new
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": new, "prev": old}, timeout=600, interval=5), grubenv(vm)
    st = vm.status()
    assert st["state"] == "locked" and st["firmware"]["counter"] == n + 1, st
    assert st["firmware"]["version"] == m["version"]
    assert slot_has_data(vm, old)
    r = vm.ctl("unlock", input=DURESS, check=False)
    assert (r.get("ok"), r.get("error")) == (False, "auth_failed"), r
    vm.wait_state("unconfigured", timeout=180)
    assert simconf.wait_until(lambda: grubenv(vm) == {"slot": new}, timeout=900, interval=5), grubenv(vm)
    assert assert_clean_slots(vm) == new


@pytest.mark.skipif(EFI, reason="UEFI 下引导分区是 FAT，开机检查只对 ext4")
def test_boot_check_repairs_what_e2fsck_p_refuses(fw):
    """发现 73 之后补的：引导分区坏到 `e2fsck -p` 不肯自动修（退出码 4：一个文件的 extent 头坏了，标成没正常卸载），
    开机早期再跑一遍 `e2fsck -fy`：坏的那个文件清掉，别的文件完好，内核日志记"mask: boot partition checked
    (e2fsck 4, -y <4 以下>)"，没有 EXT4-fs error，照常开机（从同一个系统起来，环境块读得到，privd 起来）。
    删掉测试的文件、正常关机以后离线检查没有问题"""
    vm = fw
    slot, env = running_slot(vm), grubenv(vm)
    vm.sh("cp /etc/os-release /boot/masktest-keep && head -c 8192 /dev/urandom > /boot/masktest-victim && sync")
    keep = sha(vm, "/boot/masktest-keep")
    vm.restart()

    def corrupt(p1: Path) -> None:
        for c in ("sif /boot/masktest-victim block[0] 0", "ssv state 0"):
            subprocess.run(["debugfs", "-w", "-R", c, str(p1)], check=True, capture_output=True)
        probe = p1.with_name("probe")
        shutil.copy(p1, probe)
        r = subprocess.run(["e2fsck", "-p", str(probe)], capture_output=True, text=True)
        probe.unlink()
        assert r.returncode == 4, f"前提：e2fsck -p 应该不肯自动修（退出码 4），实际 {r.returncode}：{r.stdout}{r.stderr}"

    edit_boot_partition(corrupt)
    vm.fsck_refused_expected = True  # 这次开机的 `e2fsck -p` 退出码 4 是故意的（conftest 的 check_boot_fsck）
    try:
        vm.boot(timeout=600)
        vm.wait_privd(timeout=180)
        vm.wan_mac = vm.mac()
        kmsg = vm.sh("dmesg") + serial_since_power_on()
        checked = [x for x in kmsg.splitlines() if "mask: boot partition checked" in x]
        assert checked and re.search(r"\(e2fsck 4, -y [0-3]\)", checked[-1]), checked
        assert "EXT4-fs error" not in kmsg, [x for x in kmsg.splitlines() if "EXT4-fs" in x]
        assert running_slot(vm) == slot and grubenv(vm) == env, (vm.sh("cat /proc/cmdline"), grubenv(vm))
        assert sha(vm, "/boot/masktest-keep") == keep
        assert vm.rc("[ -s /boot/masktest-victim ]") != 0, "坏的那个文件应该被清掉"
        vm.sh("rm -f /boot/masktest-keep /boot/masktest-victim && sync")
        vm.restart()
    finally:
        vm.fsck_refused_expected = False
    assert (problems := boot_partition_problems()) == "", problems
    vm.boot(timeout=600)
    vm.wait_privd(timeout=180)
    vm.wan_mac = vm.mac()
