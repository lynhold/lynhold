# 平台：arm64 虚拟机（QEMU 的 virt，UEFI 启动）。只用来测 arm64 的固件（D153），不发布
ARCH=aarch64
OWRT_TARGET=armsr/armv8
PROFILE=generic
PKG_ARCH=aarch64_generic
KERNEL_DIR=linux-armsr_armv8
UPLINK_DEVS="eth1"
CLIENT_PORT_DEVS="eth0"
# 虚拟机的网口不在交换芯片上；照 Flint 2 的样子写，测试才走得到隔离那一段（firmware/qemu/tests/test_vm.py）
SWITCH_PORT_DEVS="eth0"
WIFI_UPLINK_DEV="wlup0"
PLATFORM_PACKAGES=""
# 虚拟机里没有射频。装 Flint 2 的驱动，WiFi 的脚本（wifi-scripts）才会带进来，build.sh 给它们打的补丁也就一样
PLATFORM_WIFI_PACKAGES="kmod-mt7915e"
PLATFORM_KMODS="amneziawg"
LAYOUT=stock
TEST_ONLY=1
