"""接近真机的硬件（DESIGN.md §14.5、§17 R5）：刷机镜像从 SATA、NVMe 硬盘和 U 盘开机，网卡是 Intel 的。

别的虚拟机测试用 virtio 的盘和网卡。真机上盘的驱动、盘的名字（sda、nvme0n1）、网卡的驱动都不同：根分区要等盘
出现、79_move_config 要按分区表的签名找到引导盘、guard 要在网卡驱动载入以后才挂得上网卡层的链。BIOS 用 BIOS 的
镜像，UEFI 用 UEFI 的镜像。每一种都是刚刷完、第一次开机：

- 引导分区挂上了、环境块读得出来，根分区在预期的盘上（从 U 盘开机时机器里另有一块 SATA 硬盘，U 盘不一定是 sda）；
- guard 加载好了，两个网口是 e1000e，上联口是随机的 MAC，开机全程上联口只有 ARP、DHCP；
- 手机经有线客户端口用 HTTPS 打得开管理界面，状态是等待初始化。

QEMU 没有 Realtek 的网卡，也测不出主板固件的差别：这些在 R5。结束时虚拟机换回 virtio，从新的盘开机。

    sudo python3 -m pytest firmware/qemu/tests/test_vm_hardware.py
"""

from __future__ import annotations

import importlib.util
import os

import pytest

from conftest import FACTORY_WAN_MAC, REPO, VM_DIR, simconf

_spec = importlib.util.spec_from_file_location("webclient", REPO / "sim" / "tests" / "webclient.py")
webclient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webclient)


@pytest.fixture(scope="module")
def hvm(vm):
    yield vm
    vm.restart()
    simconf.sim("vm-start", "fresh", "newtpm", vm.tpm_iface)
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()


def image(boot: str) -> str | None:
    """指定了 VM_IMAGE 时，同一个输出目录里另一种启动方式的镜像（没指定时 sim.sh 按 VM_BOOT 选）"""
    img = os.environ.get("VM_IMAGE")
    if not img:
        return None
    base = img.removesuffix(".img.gz").removesuffix("-efi")
    return base + ("-efi" if boot == "efi" else "") + ".img.gz"


@pytest.mark.parametrize("boot,bus,disk", [
    ("bios", "sata", "sda"), ("efi", "sata", "sda"),
    ("bios", "nvme", "nvme0n1"), ("efi", "nvme", "nvme0n1"),
    ("bios", "usb", None), ("efi", "usb", None),
])
def test_first_boot_on_pc_hardware(hvm, monkeypatch, boot, bus, disk):
    vm = hvm
    vm.restart()
    monkeypatch.setenv("VM_BOOT", boot)
    monkeypatch.setenv("VM_DISK_BUS", bus)
    monkeypatch.setenv("VM_NIC", "e1000e")
    if image(boot):
        monkeypatch.setenv("VM_IMAGE", image(boot))
    cm = simconf.uplink_capture(allowed=set(), router_mac="")
    cap = cm.__enter__()
    try:
        simconf.sim("vm-start", "fresh", "newtpm", vm.tpm_iface)
        vm.boot()
        vm.wait_privd()
        vm.wan_mac = vm.mac()
        assert simconf.wait_until(lambda: vm.status()["uplink_up"], timeout=120, interval=1), vm.status()
    finally:
        cm.__exit__(None, None, None)
        cap.router_mac = vm.wan_mac
    # 盘：UEFI 时内核有 /sys/firmware/efi；引导分区是这块盘的第 1 分区
    assert (vm.rc("[ -d /sys/firmware/efi ]") == 0) == (boot == "efi")
    if bus == "usb":
        disks = {d: vm.sh(f"readlink -f /sys/class/block/{d}") for d in vm.sh("cd /sys/class/block; ls -d sd?").split()}
        assert len(disks) == 2, disks
        (disk,) = [d for d, path in disks.items() if "/usb" in path]
        # 另一块硬盘没有被碰过：没有挂上，分区表以外还是零
        (other,) = set(disks) - {disk}
        assert f"/dev/{other}" not in vm.sh("cat /proc/mounts")
        vm.sh("sync")
        data = (VM_DIR / "other.img").read_bytes()
        assert data[440:444] == b"disk" and not any(data[:440]) and not any(data[512:])
        print("U 盘是", disk)
    part = disk + ("p1" if disk[-1].isdigit() else "1")
    mounts = vm.sh("cat /proc/mounts")
    want = "vfat" if boot == "efi" else "ext4"
    assert any(ln.split()[0] == f"/dev/{part}" and ln.split()[2] == want for ln in mounts.splitlines()), mounts
    assert "slot=a" in vm.sh("cat /boot/grub/grubenv"), vm.sh("ls -laR /boot | head -30")
    assert "overlayfs:/overlay / overlay" in mounts, mounts
    # 根分区（内核按 PARTUUID 找到的）和可写分区（在它后面的 loop 设备）都在这块盘的第 2 分区
    part2 = part[:-1] + "2"
    assert vm.sh("cat /sys/block/loop0/loop/backing_file").endswith(f"/{part2}"), vm.sh("losetup")
    # 网卡和 guard
    for dev in ("eth0", "eth1"):
        assert vm.sh(f"readlink /sys/class/net/{dev}/device/driver").endswith("/e1000e")
    assert vm.rc("[ ! -e /var/run/guard/failed ]") == 0
    assert vm.wan_mac != FACTORY_WAN_MAC and int(vm.wan_mac[:2], 16) & 3 == 2, vm.wan_mac
    assert not cap.violations(), cap.violations()[:5]
    # 手机经有线客户端口打得开管理界面
    r = webclient.call("/api/status", pin=webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem")))
    assert r["status"] == 200 and r["json"]["public_status"]["state"] == "unconfigured", r
