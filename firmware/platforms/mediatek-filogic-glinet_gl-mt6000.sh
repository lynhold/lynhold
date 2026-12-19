# 平台：GL.iNet Flint 2（GL-MT6000，D153、§4.5）。还没有在真机上测过：实验
ARCH=aarch64
OWRT_TARGET=mediatek/filogic
PROFILE=glinet_gl-mt6000
PKG_ARCH=aarch64_cortex-a53
KERNEL_DIR=linux-mediatek_filogic
# eth1 是 WAN（自己的 PHY），lan1–lan5 在交换芯片上；eth0 是芯片接到 CPU 的内部接口，不列（OpenWrt 的
# board.d/02_network 也是这样分的）
UPLINK_DEVS="eth1"
CLIENT_PORT_DEVS="lan1 lan2 lan3 lan4 lan5"
SWITCH_PORT_DEVS="lan1 lan2 lan3 lan4 lan5"
# 板载两个射频（2.4G、5G）
WIFI_UPLINK_DEV="wlup0"
# 没有 TPM（只有口令解锁）。去掉的：WED（芯片代为转发 WiFi 的包，绕过 CPU 和 guard）的固件，驱动里默认也不开；
# 内核加密接口的硬件加速器（safexcel）和它的固件，引擎、WireGuard、WiFi 都不用它；改引导程序环境的工具，这里从不改它
PLATFORM_PACKAGES="-mt7986-wo-firmware -kmod-crypto-hw-safexcel -eip197-mini-firmware -uboot-envtools"
PLATFORM_WIFI_PACKAGES="kmod-mt7915e kmod-mt7986-firmware"
PLATFORM_KMODS="amneziawg"
# 照 OpenWrt 的分区：一个内核分区、一个根分区，没有备用分区
LAYOUT=stock
