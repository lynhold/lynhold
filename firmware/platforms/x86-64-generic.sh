# 平台：x86-64 小主机（主平台，D71）。firmware/build.sh、firmware/build-kmods.sh 读，变量的说明见 firmware/build.sh
# 的"平台"一段
ARCH=x86_64
OWRT_TARGET=x86/64
PROFILE=generic
PKG_ARCH=x86_64
KERNEL_DIR=linux-x86_64
# 上联口和客户端口：eth0 是 LAN，eth1 是 WAN。R5 选定型号后按它的网口写
UPLINK_DEVS="eth1"
CLIENT_PORT_DEVS="eth0"
# 两个以上射频的平台才有 WiFi 上联（主平台的 MT7916 是双射频）
WIFI_UPLINK_DEV="wlup0"
# 设备绑定模式的设备密钥在 TPM 2.0 里（D81）：TPM 核心，TIS 接口（独立 TPM 芯片、QEMU 的 tpm-tis）和
# CRB 接口（Intel PTT 一类的固件 TPM、QEMU 的 tpm-crb）的驱动。发行版没有 kmod-tpm-crb：
# firmware/build-kmods.sh 用官方 SDK 对着发行版的内核编（D82），放进 Image Builder 的本地软件包目录
PLATFORM_PACKAGES="kmod-tpm kmod-tpm-tis kmod-tpm-crb"
# 主平台的网卡驱动（MT7915/MT7916，D71）
PLATFORM_WIFI_PACKAGES="kmod-mt7915e kmod-mt7916-firmware"
PLATFORM_KMODS="tpm-crb amneziawg"
# 两个根分区（D135），自己组装刷机镜像
LAYOUT=ab
