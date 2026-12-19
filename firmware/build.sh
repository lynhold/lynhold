#!/usr/bin/env bash
# 出 OpenWrt 镜像（DESIGN.md §14、D71、D153），用官方 Image Builder。默认是 x86-64 小主机，PLATFORM=… 换别的平台。
#
#   firmware/build.sh            # 输出到 firmware/out/
#   WIFI_TEST=1 firmware/build.sh  # 测试用的变体，输出到 firmware/out-wifitest/：多带一个模拟射频的内核模块
#                                  # （mac80211_hwsim），虚拟机里测 WiFi，另加 firmware/files-wifitest/ 里的文件
#                                  # （见下面的 PACKAGES）。正式镜像里都没有
#
# 平台（D153）：PLATFORM=<名字> 读 firmware/platforms/<名字>.sh，默认 x86-64-generic。输出的文件名、设备上的
#   firmware-platform 都用这个名字。不是 x86-64 的平台，下载的东西放在 $OWRT/<target>/ 下面，输出在 firmware/out-<名字>/。
#     mediatek-filogic-glinet_gl-mt6000  GL.iNet Flint 2（§4.5）。实验：没有在真机上测过
#     armsr-armv8-generic                arm64 虚拟机，只用来测 arm64 的固件，不发布
#   arm64 的平台也在 x86-64 的机器上交叉编译（OpenWrt 的工具只有 x86-64 的）。构建时要运行编好的程序来核对，
#   所以还要 qemu-aarch64-static（Ubuntu 的 qemu-user-static）
#
# 引擎升级（§14.1、D84）：
#   TEST_RELEASE_KEY=1 firmware/build.sh  # privd 里编进测试用的发布公钥（虚拟机测试用，谁都能用它的私钥签名）
#   RELEASE=1 firmware/build.sh  # 正式构建：必须有正式的发布公钥（privd/release-keys/release-*.pub），
#                                # 不许带测试公钥和任何测试特性，否则失败；输出到 firmware/out-release/。
#                                # 发布地址默认是 https://dl.lynhold.com/（D142），RELEASE_URL=https://… 可以换
#   ENGINE_COUNTER=N：固件自带引擎的发布序号（默认 1），写进镜像（/usr/share/mask/engine-counter），设备据此防降级
#
# 固件升级（§14.2、D96）：
#   FIRMWARE_COUNTER=N：这个固件的发布序号（默认 1，和引擎的序号分开，每次发布加一），写进镜像
#                      （/usr/share/mask/firmware-counter），设备据此防降级
#   FIRMWARE_VERSION=V：固件的版本（默认 <OpenWrt 版本>-mask.<FIRMWARE_COUNTER>，例如 25.12.7-mask.1；要是这个格式），
#                      写进 /usr/share/mask/firmware-version；平台（x86-64-generic）写进 /usr/share/mask/firmware-platform。
#                      三项另外写在输出目录的 firmware.env 里（发布时 privd-release manifest --kind firmware 用）
#   正式构建（RELEASE=1）还要有正式的固件发布公钥（privd/release-keys/firmware-*.pub，和引擎的分开）
#   虚拟机的升级测试要两个镜像（firmware/qemu/tests/test_vm_firmware_upgrade.py）：
#     TEST_RELEASE_KEY=1 firmware/build.sh                                          # 序号 1，firmware/out/
#     TEST_RELEASE_KEY=1 FIRMWARE_COUNTER=2 OUT_DIR=firmware/out-next firmware/build.sh  # 序号 2，firmware/out-next/
#   引导分区（第一个分区，升级时要保留的数据放在这里、新系统开机时恢复）是 KERNEL_PARTSIZE（128 MB）：升级装的引擎
#   （每个压缩后约 22 MB，最多两个）和两个内核要放得下。官方的默认是 16 MB（放了内核以后约剩 10 MB）
#
# 备用分区和自动退回（§14.5、D135）：刷机镜像由 firmware/mkab.sh 组装（不用 Image Builder 的 combined 镜像）：
#   引导分区、根分区 A、根分区 B（各 512 MB），GRUB 是 Ubuntu noble 的（下面的 GRUB_*，按 sha256 核对）。
#   输出目录里：…-squashfs-combined.img.gz（BIOS 启动）、…-squashfs-combined-efi.img.gz（UEFI 启动）是刷机用的；
#   …-kernel.bin 和 …-rootfs.squashfs 是固件升级发布的两个文件（privd-release manifest --kind firmware）。
#   Image Builder 另外出的 ext4 镜像、按分区补零的 rootfs.img.gz 没有用，删掉
#   SLOT_WATCH_LIMIT=N：试启动的看门狗等确认的秒数（默认 600），只在 TEST_RELEASE_KEY=1 的测试构建里认
#
#   firmware/build.sh fetch-toolchain  # 只下载、校验、解开工具链（sim/build-privparse.sh 编模拟环境的 privparse 用）
#
# 第三方软件的许可声明（D94、§17 R6）：每次构建由 firmware/licenses/generate.py 生成，放进镜像的
# /usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt（管理界面"系统"页经 privweb 的 /licenses.txt 打开），输出目录里也有一份。
# 有组件拿不到许可证信息（或者 MIT、BSD 一类的组件没有它自己的许可证文件）就停。这次构建的情况（版本、哈希、
# Go 模块、软件源的版本）记在输出目录的 source-info/，firmware/source-bundle.sh 据此整理 GPL 部分的源代码
#
# 设置用 WiFi（§4.3：首次设置时连哪个 WiFi，向导里会换掉）在构建时定：SETUP_WIFI_SSID、SETUP_WIFI_PASSWORD。
# 不给就每次构建随机生成，写在输出目录的 setup-wifi.txt 里（只有 root 能读）。只能用字母、数字和 ._-
# （OpenWrt 生成首个 WiFi 配置时会把它们放进单引号里），SSID 1–32 个字符，密码 8–63 个字符。
#   SETUP_WIFI_PUBLIC=1：这组名称和密码是公开写明的（官方发布的镜像，D93）。必须同时明确给出 SETUP_WIFI_SSID 和
#   SETUP_WIFI_PASSWORD（随机生成的一组谈不上公开），镜像里多一个标记 /usr/share/mask/setup-wifi-public，
#   向导第 2 步据此必须换掉 WiFi（不提供"保留当前设置"）。官方的那一组由产品负责人在发布时定，这里不写
#
# 可复现构建（D140，BUILDING.md）：同一个提交、同样的工具（Rust RUST_VERSION、Go 锁定在 sim/build-singbox.sh 的
# GO_TOOLCHAIN、Node.js 22 加 web/package-lock.json、OpenWrt 的下载按 sha256 核对）编出来的刷机镜像、内核、根文件系统
# 逐字节相同，和在哪个目录、什么时候编无关（怎么试的见 BUILDING.md）。时间都用这次提交的时间（SOURCE_DATE_EPOCH）；
# Rust 程序里的依赖路径换成 /cargo、/src（--remap-path-prefix），Go 程序用 -trimpath。设置用 WiFi 要明确给出（随机生成的
# 每次不同）。Image Builder 给软件包索引签名的密钥是每个 $OWRT 目录自己生成的，不进镜像
#   RUST_VERSION=X.Y.Z：编 privd、privparse、privweb 的 Rust 版本（默认 1.97.0）。正式构建必须是这个版本，
#                      别的构建版本不同时只提示
#
# 需要：能访问 downloads.openwrt.org（自己编内核模块时还要 cdn.kernel.org 或 sources.openwrt.org，见
# firmware/build-kmods.sh）、Rust 的 x86_64-unknown-linux-musl 目标、Go（生成许可声明时缺的 Go 模块从 Go 模块代理下载）、
# Python 3（firmware/licenses/generate.py，只用标准库）、zstd、rsync、dpkg-deb（解开 GRUB 的 deb；GRUB 的
# grub-mkimage 是 Ubuntu noble 的程序，要在 glibc 2.39 以上、有 liblzma 和 libdevmapper 的系统上运行，例如 Ubuntu 24.04），
# 以及 Node.js 22（管理界面的前端 web/ 先用它编译，再编进 privweb；npm ci 要能访问 npm 的软件源）。
# 不在 PATH 里时用 NODE_DIR 指定 Node 的 bin 目录。
# 下载的东西放在 $OWRT（默认 /root/owrt），按官方 sha256sums 校验。
set -euo pipefail
# 新建的文件和目录（包括 Image Builder 建的根文件系统）的权限不随运行的人的 umask 变；UEFI 镜像的 FAT 分区按本地时间
# 记文件的时间，时区固定成 UTC（可复现，D140）
umask 022
export TZ=UTC

# OpenWrt 的版本只写在这一行：firmware/build-kmods.sh、firmware/qemu/isp6/build.sh、firmware.yml 和
# firmware/licenses/test_generate.py 都从这里读；tools/upstream/check.py 按它报上游的新版本
VER="${OWRT_VERSION:-25.12.7}"
OWRT="${OWRT:-/root/owrt}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 平台（见上）。firmware/platforms/<名字>.sh 里的变量：
#   ARCH             设备的架构（x86_64、aarch64）：Rust、Go 的目标，引擎发布清单里的名字
#   OWRT_TARGET      OpenWrt 的 target/subtarget；PROFILE 是 Image Builder 的 profile
#   PKG_ARCH         OpenWrt 的软件包架构；KERNEL_DIR 是 build_dir 里内核那个目录的名字
#   UPLINK_DEVS、CLIENT_PORT_DEVS、WIFI_UPLINK_DEV  网口的角色（见下面"上联口和客户端口"）
#   SWITCH_PORT_DEVS 客户端口里接在同一个交换芯片上的：设成互相隔离，芯片才不会绕过 guard 在它们之间转发（§4.5）
#   PLATFORM_PACKAGES、PLATFORM_WIFI_PACKAGES  这个平台多装（前面带 - 的是去掉）的软件包
#   PLATFORM_KMODS   要自己编的内核模块（firmware/build-kmods.sh 读）
#   LAYOUT           ab：两个根分区、自己组装刷机镜像（D135）；stock：照 OpenWrt 的镜像和分区
#   TEST_ONLY        不空时不许用于正式构建
# 只给这个平台的文件（放进镜像，可以覆盖 firmware/files/ 和 OpenWrt 的）在 firmware/platforms/<名字>.files/
PLATFORM="${PLATFORM:-x86-64-generic}"
[[ $PLATFORM =~ ^[a-z0-9][A-Za-z0-9_-]*$ && -f $REPO/firmware/platforms/$PLATFORM.sh ]] \
  || { echo "[firmware] 没有这个平台：$PLATFORM（firmware/platforms/ 里有：$(cd "$REPO/firmware/platforms" && echo *.sh)）" >&2; exit 1; }
TEST_ONLY="" SWITCH_PORT_DEVS=""
# shellcheck source=/dev/null
. "$REPO/firmware/platforms/$PLATFORM.sh"
for d in $SWITCH_PORT_DEVS; do
  [[ " $CLIENT_PORT_DEVS " == *" $d "* ]] || { echo "[firmware] $PLATFORM：SWITCH_PORT_DEVS 里的 $d 不是客户端口" >&2; exit 1; }
done
RUST_TARGET="$ARCH-unknown-linux-musl"
case "$ARCH" in
  x86_64) GOARCH=amd64 ;;
  aarch64) GOARCH=arm64 ;;
  *) echo "[firmware] 不支持的架构：$ARCH" >&2; exit 1 ;;
esac
# OpenWrt 文件名里的 target（x86-64、mediatek-filogic）
OWRT_TAG="${OWRT_TARGET/\//-}"
# x86-64 的东西直接放在 $OWRT 里（一直是这样），别的平台各放一个子目录：sha256sums、编好的引擎、内核模块都不混
[[ $PLATFORM == x86-64-generic ]] || OWRT="$OWRT/$OWRT_TAG"
# 在构建的机器上运行设备架构的程序（核对编出来的东西）：同一个架构时直接运行
RUN=""
if [[ $(uname -m) != "$ARCH" ]]; then
  RUN="qemu-$ARCH-static"
  command -v "$RUN" > /dev/null || { echo "[firmware] 要 $RUN（Ubuntu 的 qemu-user-static）来运行 $ARCH 的程序" >&2; exit 1; }
fi
RUST_VERSION="${RUST_VERSION:-1.97.0}"
WIFI_TEST="${WIFI_TEST:-}"
TEST_RELEASE_KEY="${TEST_RELEASE_KEY:-}"
RELEASE="${RELEASE:-}"
RELEASE_URL="${RELEASE_URL:-}"
ENGINE_COUNTER="${ENGINE_COUNTER:-1}"
FIRMWARE_COUNTER="${FIRMWARE_COUNTER:-1}"
# 镜像对应的平台（OpenWrt 的 target、subtarget、profile）：设备只装和自己一样的
FIRMWARE_PLATFORM="$PLATFORM"
# 引导分区的大小（MB，见上）
KERNEL_PARTSIZE=128
# 新系统的可写分区（根分区 512 MB 减去 squashfs）至少这么大（MB）：privd 装固件以前按它核对要保留的数据放不放得下
# （firmware.rs 的 NEW_OVERLAY_MIN，§14.2）
NEW_OVERLAY_MIN_MB=256
# 刷机镜像的 GRUB（§14.5、D135）：Image Builder 带的 GRUB 没有读写环境块的 loadenv、也没有 test，换成 Ubuntu noble 的。
# 固定在 snapshot.ubuntu.com 的一个快照上，每个文件核对 sha256。源代码包（GPLv3，D94）记在 source-info/grub.txt，
# firmware/source-bundle.sh --fetch 按它下载
GRUB_VERSION="2.12-1ubuntu7.3"
GRUB_SNAPSHOT="https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/g"
# 快照服务器不能用时（2026-12-31 碰到过一直 5xx）从主软件源下同一个文件，sha256 照样核对。主软件源只留最新的版本，所以先用快照
GRUB_MIRROR="https://archive.ubuntu.com/ubuntu/pool/main/g"
GRUB_DEBS=(
  "grub2/grub-common_${GRUB_VERSION}_amd64.deb 464e7c3a9f261b2120a6755fbf753384669c666a5cc7cd571cf836d6da88373f"
  "grub2/grub-pc-bin_${GRUB_VERSION}_amd64.deb 698d80bc51c0c593fbc829758365a0e4bce96819e2c8c754ae77dfe39b0388df"
  "grub2-unsigned/grub-efi-amd64-bin_${GRUB_VERSION}_amd64.deb 92ae3a846e799aea52e980e9761ac638ab79fc800e789928e9a6d713067e108e"
)
GRUB_SOURCES=(
  "grub2/grub2_${GRUB_VERSION}.dsc e23bd4184ea731a890c338fbc8b73e18d53cf4c47b0e8dffd6a55b0d13798ffa"
  "grub2/grub2_2.12.orig.tar.xz f3c97391f7c4eaa677a78e090c7e97e6dc47b16f655f04683ebd37bef7fe0faa"
  "grub2/grub2_${GRUB_VERSION}.debian.tar.xz 1e78cbb97d86461e8cb4789658cdeffeef32a784a006253dcc3b1b97d7056338"
  "grub2-unsigned/grub2-unsigned_${GRUB_VERSION}.dsc 65b93a28a0337b7907dfc2b0789e28d5240a1e4f97e88da352ae783474bc8010"
  "grub2-unsigned/grub2-unsigned_2.12.orig.tar.xz f3c97391f7c4eaa677a78e090c7e97e6dc47b16f655f04683ebd37bef7fe0faa"
  "grub2-unsigned/grub2-unsigned_${GRUB_VERSION}.debian.tar.xz 2bda61cdce55013e0b3c952aeff7a272fc341ed021acee052e3f00895f5c6e13"
)
GRUB_DIR="$OWRT/grub-ubuntu-$GRUB_VERSION"
SLOT_WATCH_LIMIT="${SLOT_WATCH_LIMIT:-}"
if [[ -n $SLOT_WATCH_LIMIT ]]; then
  [[ -n $TEST_RELEASE_KEY ]] || { echo "[firmware] SLOT_WATCH_LIMIT 只给测试构建（TEST_RELEASE_KEY=1）用" >&2; exit 1; }
  [[ $SLOT_WATCH_LIMIT =~ ^[1-9][0-9]*$ ]] || { echo "[firmware] SLOT_WATCH_LIMIT 要是一个正整数（秒）" >&2; exit 1; }
fi
SETUP_WIFI_PUBLIC="${SETUP_WIFI_PUBLIC:-}"
[[ -z $SETUP_WIFI_PUBLIC || $SETUP_WIFI_PUBLIC == 1 ]] || { echo "[firmware] SETUP_WIFI_PUBLIC 只能是 1 或者不设" >&2; exit 1; }
if [[ -n $SETUP_WIFI_PUBLIC && ( -z ${SETUP_WIFI_SSID:-} || -z ${SETUP_WIFI_PASSWORD:-} ) ]]; then
  echo "[firmware] SETUP_WIFI_PUBLIC=1 要同时明确给出 SETUP_WIFI_SSID 和 SETUP_WIFI_PASSWORD（公开写明的那一组；随机生成的谈不上公开）" >&2
  exit 1
fi
OUT_SUFFIX=$([[ $PLATFORM == x86-64-generic ]] || echo "-$PLATFORM")
if [[ -n $RELEASE ]]; then
  [[ -z $TEST_ONLY ]] || { echo "[firmware] $PLATFORM 只用于测试，不能正式构建" >&2; exit 1; }
  [[ -z $TEST_RELEASE_KEY && -z $WIFI_TEST ]] || { echo "[firmware] 正式构建（RELEASE=1）不能带测试公钥、不能是测试变体" >&2; exit 1; }
  # 发布地址编进镜像，设备以后只认它（D142）：正式构建默认用项目自己的地址，免得少写或写错
  RELEASE_URL="${RELEASE_URL:-https://dl.lynhold.com/}"
  [[ $RELEASE_URL == https://* ]] || { echo "[firmware] 正式构建的发布地址要是 https://…" >&2; exit 1; }
  echo "[firmware] 正式构建，发布地址 $RELEASE_URL"
  OUT="${OUT_DIR:-$REPO/firmware/out-release$OUT_SUFFIX}"
elif [[ -n $WIFI_TEST ]]; then
  OUT="${OUT_DIR:-$REPO/firmware/out-wifitest$OUT_SUFFIX}"
else
  OUT="${OUT_DIR:-$REPO/firmware/out$OUT_SUFFIX}"
fi
# OUT_DIR 可以是相对路径（相对于运行这个脚本时的目录）：换成绝对路径，后面会 cd 到 Image Builder 的目录里再用它
[[ $OUT == /* ]] || OUT="$PWD/$OUT"
[[ $ENGINE_COUNTER =~ ^[0-9]+$ ]] || { echo "[firmware] ENGINE_COUNTER 要是一个数" >&2; exit 1; }
[[ $FIRMWARE_COUNTER =~ ^[1-9][0-9]*$ ]] || { echo "[firmware] FIRMWARE_COUNTER 要是一个正整数" >&2; exit 1; }
FIRMWARE_VERSION="${FIRMWARE_VERSION:-$VER-mask.$FIRMWARE_COUNTER}"
[[ $FIRMWARE_VERSION =~ ^[0-9][0-9A-Za-z.-]*-mask\.[0-9]+$ ]] \
  || { echo "[firmware] FIRMWARE_VERSION 要是 <OpenWrt 版本>-mask.<n>：$FIRMWARE_VERSION" >&2; exit 1; }
BASE="https://downloads.openwrt.org/releases/$VER/targets/$OWRT_TARGET"
IB_NAME="openwrt-imagebuilder-$VER-$OWRT_TAG.Linux-x86_64"
TC_NAME="openwrt-toolchain-$VER-${OWRT_TAG}_gcc-14.3.0_musl.Linux-x86_64"
TC_DIR="$OWRT/$TC_NAME/toolchain-${PKG_ARCH}_gcc-14.3.0_musl"
# 镜像的根文件系统（Image Builder 出完镜像以后在这里）
ROOT_DIR="$OWRT/$IB_NAME/build_dir/target-${PKG_ARCH}_musl/root-${OWRT_TARGET%/*}"

# 上联口和客户端口（UPLINK_DEVS、CLIENT_PORT_DEVS，在平台的文件里）。PORT_DEVS 是全部物理网口：网卡层的链挂在它们上面，
# 二层表把其中不是上联口的当有线客户端口，隔离检测通过以前不让它们进网桥（§7.3、§7.4，D107）。
# 内核 6.12 的网卡层链挂不上不存在的网卡（整个 guard 加载失败），所以只写一定有的口
PORT_DEVS="$UPLINK_DEVS $CLIENT_PORT_DEVS"
# WiFi 上联（§6.8，D111）的客户端接口名（WIFI_UPLINK_DEV，在平台的文件里）：有两个以上射频的平台才有。
# 不在 PORT_DEVS 里：开机时它不存在，网卡层的链出现时由热插拔挂上（/etc/hotplug.d/net/20-mask-wlup）

# 在默认软件包上：加完整版 ip、TUN、nft 网桥表、nft NAT（DNS 重定向，原来是 fw4 带进来的）；去掉 fw4（guard 接管，§7.1）；
# PPPoE（默认就有）留着（D75）；上联口的 DHCPv6 客户端 odhcp6c 留着：只给 IPv6 的上联（U3，§6.10）由 privd 按需建 wan6，
# 平时没有 wan6（uci-defaults/90-mask 删掉），它不运行
PACKAGES="ip-full kmod-tun kmod-nft-bridge kmod-nft-nat -firewall4 -kmod-nft-offload"
# guard 在三层查上联口的包的源地址是不是出口网卡上的地址（fib，docs/sim-findings.md 发现 26）
PACKAGES="$PACKAGES kmod-nft-fib"
# 平台自己的（x86：TPM 的驱动，D81、D82）
PACKAGES="$PACKAGES${PLATFORM_PACKAGES:+ $PLATFORM_PACKAGES}"
# WiFi（§6.5）：hostapd（WPA3-SAE）和平台的网卡驱动
PACKAGES="$PACKAGES wpad-basic-mbedtls${PLATFORM_WIFI_PACKAGES:+ $PLATFORM_WIFI_PACKAGES}"
# 内核里的 WireGuard 和 AmneziaWG（D137，§9）：privd 建 mwgK 接口时内核按接口类型载入模块，wg/awg 写配置。
# kmod-amneziawg、amneziawg-tools 发行版没有，firmware/build-kmods.sh 用官方 SDK 编（和 kmod-tpm-crb 一样）
PACKAGES="$PACKAGES kmod-wireguard wireguard-tools kmod-amneziawg amneziawg-tools"
# 测试变体：内核里模拟三个射频（mac80211_hwsim；firmware/files-wifitest/etc/modules.d 让它模拟三个，模块默认两个），
# 两个做 AP，一个当客户端连它们；iw 用来把客户端那个射频挪进别的网络命名空间。开机生成无线配置时把模拟射频固定在
# 2.4 GHz 的 1 信道、第三个不做 AP（firmware/files-wifitest/etc/hotplug.d/ieee80211/09-mask-wifitest：模拟射频
# 默认的 6 GHz、自动选信道起不来）。只在 WIFI_TEST=1 时加，正式镜像里没有
if [[ -n $WIFI_TEST ]]; then
  PACKAGES="$PACKAGES kmod-mac80211-hwsim iw"
fi
# 不带 SSH 服务端（D126）：OpenWrt 默认带的 dropbear 本来就不启用，它的版本有 CVE-2026-146431，不装
PACKAGES="$PACKAGES -dropbear"
# 镜像里就不启用：procd 开机时先列出 /etc/rc.d，uci-defaults 里再 disable 已经晚了，第一次开机照样会起来。
# sysntpd 不需要（§6.6）
DISABLED_SERVICES="sysntpd"
# 出口国家的离线库（D127）：IP2Location LITE 的国家库（CC BY-SA 4.0），取 Go 模块 github.com/phuslu/iploc 的模块包
# （它每月按新的 IP2Location LITE 重新发布，版本号是日期），经 Go 的模块代理下载，版本和模块包的 SHA-256 锁在这里。
# 新版本由 D98 的上游检查提示（tools/upstream/check.py 的 iploc），发版前换这两行
IPLOC_VERSION="v1.0.20270101"
IPLOC_SHA256="9ef97822971d6da1b16686ce1e487e3e128b9c4469cb35148fce879777f80449"
IPLOC_ZIP="$OWRT/iploc/iploc-$IPLOC_VERSION.zip"

log() { printf '[firmware] %s\n' "$*" >&2; }

# download 网址 文件：连接被断开、服务器出错时隔 30 秒重来，一共六次。OpenWrt 的服务器偶尔很慢（文件不在 CDN 上、要回源取时，
# 2026-12-31 工具链下了 17 分钟，中间很久没有数据，也有等了 10 分钟被断开的），所以慢不算错，连续 10 分钟几乎没有数据
# （不到 1 KB/s）才断开重来。先写进 .part，下完整了才改成正式的名字：下到一半失败时不留下半个文件，否则下一次看见
# 文件在就不再下载，只会一直报校验不对
download() {
  curl -fsS --connect-timeout 30 --speed-limit 1024 --speed-time "${DOWNLOAD_STALL_TIME:-600}" \
    --retry 5 --retry-delay "${DOWNLOAD_RETRY_DELAY:-30}" --retry-all-errors -o "$2.part" "$1" \
    && mv "$2.part" "$2"  # 用 &&：在 download … || … 里 set -e 不起作用
}

# fetch [文件…]：下载 Image Builder 和工具链（不给参数时两个都要），按官方 sha256sums 校验、解开
fetch() {
  local files=("$@")
  (( ${#files[@]} )) || files=("$IB_NAME.tar.zst" "$TC_NAME.tar.zst")
  mkdir -p "$OWRT"
  cd "$OWRT"
  # 换了 OpenWrt 的版本以后，留在 $OWRT 里的 sha256sums 还是上一版的（没有这一版的文件名），要重新下载
  grep -qsF -- "-$VER-" sha256sums || download "$BASE/sha256sums" sha256sums
  for f in "${files[@]}"; do
    [[ -f "$f" ]] || { log "下载 $f"; download "$BASE/$f" "$f"; }
    grep " \*\?$f\$" sha256sums | sha256sum -c --quiet -
    [[ -d "${f%.tar.zst}" ]] || tar --zstd -xf "$f"
  done
}

# Image Builder 取软件包的 ABI 后缀（GetABISuffix）是把 `apk query --fields tags` 的那一行按 = 切开取第二段。
# 上游的软件包索引在 Tags 里多了 openwrt:section=…（2026-12-15 发现，发现 66）以后，取出来的是
# "20201210 openwrt:section"，后半截被当成一个要装的软件包，Image Builder 报 openwrt:section 没有这个软件包。
# 改成只取 openwrt:abiversion= 后面的值。只改这一处，改过了就不再改。
# 上游从 25.12.7 起自己修好了（按空格拆开再取 openwrt:abiversion=），是那个写法时不改；
# 更早的版本（OWRT_VERSION=25.12.6，跨版本升级的测试要用）还要改。三种写法都不是就停
patch_imagebuilder() {
  python3 -I - "$OWRT/$IB_NAME/Makefile" <<'PY' || { log "Image Builder 的 Makefile 和预期的不一样，没有改"; exit 1; }
import sys
p = sys.argv[1]
s = open(p).read()
old = "| grep openwrt:abiversion | awk -F= '{print $$2; exit}')"
new = "| grep -o 'openwrt:abiversion=[^ ]*' | head -n 1 | cut -d= -f2)"
upstream = "| tr ' ' '\\n' | grep '^openwrt:abiversion=' | cut -d= -f2)"
if old in s:
    open(p, "w").write(s.replace(old, new))
    print("[firmware] Image Builder：取 ABI 后缀只看 openwrt:abiversion（发现 66）", file=sys.stderr)
elif upstream in s:
    print("[firmware] Image Builder：取 ABI 后缀上游已经修好（发现 66），不改", file=sys.stderr)
elif new not in s:
    sys.exit(1)
PY
}

# 下载出口国家的离线库的模块包（D127），按锁定的 SHA-256 核对
fetch_ipcountry() {
  mkdir -p "$OWRT/iploc"
  if [[ ! -f $IPLOC_ZIP ]]; then
    log "下载出口国家的离线库（github.com/phuslu/iploc $IPLOC_VERSION，Go 的模块代理）"
    download "https://proxy.golang.org/github.com/phuslu/iploc/@v/$IPLOC_VERSION.zip" "$IPLOC_ZIP"
  fi
  echo "$IPLOC_SHA256  $IPLOC_ZIP" | sha256sum -c --quiet - \
    || { log "$IPLOC_ZIP 的 SHA-256 和锁定的不一样"; exit 1; }
}

# 管理界面的前端（web/，R3b）：privweb 编译时把 web/dist 编进去（privweb/build.rs）。
# 镜像里必须是编译好的界面，不能是"前端还没编译"的说明页，所以这里先编，编不了就停
build_web() {
  [[ -n ${NODE_DIR:-} ]] && export PATH="$NODE_DIR:$PATH"
  command -v node > /dev/null || { log "找不到 Node.js（要 22）：管理界面的前端编不了"; exit 1; }
  local major
  major=$(node -p 'process.versions.node.split(".")[0]')
  [[ $major == 22 ]] || { log "前端要用 Node.js 22 编译，现在是 $(node --version)"; exit 1; }
  log "编译管理界面的前端（web/）"
  (cd "$REPO/web" && npm ci --no-audit --no-fund --loglevel=error && npm run build)
  [[ -s $REPO/web/dist/index.html ]] || { log "web/dist/index.html 没有生成"; exit 1; }
}

build_bins() {
  local tc="$TC_DIR"
  log "交叉编译 privd、privparse、privweb（musl 静态链接）"
  # privd 单独编译、不带默认特性（测试用的设备密钥后端、测试公钥、测试钩子都是默认特性，D81、D84）；
  # 工作区根目录上 --no-default-features 不起作用。虚拟机测试的镜像只加测试公钥（TEST_RELEASE_KEY=1）
  local features=()
  [[ -n $TEST_RELEASE_KEY ]] && features=(--features test-release-key)
  # 构建时间编进 privd，是设备时钟的下限（§6.6、D85）：用这次提交的时间（可复现；工作区里没提交的改动也算这个时间，
  # 它只会更早，下限只是更保守）。已经给了 SOURCE_DATE_EPOCH 就用给的
  export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct 2>/dev/null || date +%s)}"
  # 可复现（D140）：锁定 Rust 的版本；依赖的源码路径（panic 的位置信息会编进程序）换成和机器无关的 /cargo、/src。
  # 别的 RUSTFLAGS 不用：官方构建没有，加了编出来就不一样
  local rustc_have
  rustc_have=$(cd "$REPO" && rustc --version | cut -d' ' -f2)
  if [[ $rustc_have != "$RUST_VERSION" ]]; then
    local hint="rustup toolchain install $RUST_VERSION --target $RUST_TARGET，再用 RUSTUP_TOOLCHAIN=$RUST_VERSION 运行"
    [[ -n $RELEASE ]] && { log "正式构建要用 Rust $RUST_VERSION 编译，这里是 $rustc_have（$hint）"; exit 1; }
    log "注意：这里的 Rust 是 $rustc_have，官方构建用 $RUST_VERSION，编出来的 privd、privweb 和官方的不一样（$hint）"
  fi
  [[ -n ${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-} ]] && log "不用 RUSTFLAGS、CARGO_ENCODED_RUSTFLAGS（固件只用自己的编译参数）"
  # 路径有符号链接或者结尾的 / 时，cargo 给 rustc 的路径可能是两种写法里的任何一种：两种都换。Cargo 的放在后面
  # （CARGO_HOME 在仓库里面时，后面的优先）
  local cargo_home="${CARGO_HOME:-$HOME/.cargo}" remap=() p
  cargo_home=${cargo_home%/}
  for p in "$REPO=/src" "$(realpath -m "$REPO")=/src" "$cargo_home=/cargo" "$(realpath -m "$cargo_home")=/cargo"; do
    [[ " ${remap[*]} " == *" --remap-path-prefix=$p "* ]] || remap+=("--remap-path-prefix=$p")
  done
  (cd "$REPO" && unset RUSTFLAGS && export STAGING_DIR="$tc/.." \
    CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${remap[*]}")" \
    "CC_${ARCH}_unknown_linux_musl=$tc/bin/$ARCH-openwrt-linux-musl-gcc" \
    "AR_${ARCH}_unknown_linux_musl=$tc/bin/$ARCH-openwrt-linux-musl-ar" &&
    { [[ -z $RUN ]] || export "CARGO_TARGET_$(tr a-z A-Z <<< "$ARCH")_UNKNOWN_LINUX_MUSL_LINKER=$tc/bin/$ARCH-openwrt-linux-musl-gcc"; } &&
    cargo build --release --target "$RUST_TARGET" --bins -p privd --no-default-features "${features[@]}" &&
    cargo build --release --target "$RUST_TARGET" --bins -p privweb --no-default-features)
  # 设备上的 privd 不能带测试用的设备密钥后端（D81）和测试钩子；测试公钥只在明确要的时候带；正式构建要有正式公钥。
  # 静态链接，运行机上就能问它是怎么编译的
  local info want_key
  info=$($RUN "$REPO/target/$RUST_TARGET/release/privd" build-info)
  want_key=$([[ -n $TEST_RELEASE_KEY ]] && echo on || echo off)
  if ! grep -qx 'insecure-test-backend=off' <<< "$info" || ! grep -qx 'test-hooks=off' <<< "$info" \
      || ! grep -qx 'test-clock=off' <<< "$info" || ! grep -qx "test-release-key=$want_key" <<< "$info"; then
    log "privd 的编译特性不对（要 insecure-test-backend=off、test-hooks=off、test-clock=off、test-release-key=$want_key）：$info"
    exit 1
  fi
  if [[ -n $RELEASE ]] && grep -qx 'release-keys=0' <<< "$info"; then
    log "正式构建：privd 里没有正式的发布公钥（privd/release-keys/release-*.pub）"
    exit 1
  fi
  # 固件的发布公钥和引擎的分开（D96）：正式构建同样要有
  if ! grep -qx 'firmware-keys=[0-9]*' <<< "$info"; then
    log "privd build-info 没有给出固件发布公钥的数目（firmware-keys=）"
    exit 1
  fi
  if [[ -n $RELEASE ]] && grep -qx 'firmware-keys=0' <<< "$info"; then
    log "正式构建：privd 里没有正式的固件发布公钥（privd/release-keys/firmware-*.pub）"
    exit 1
  fi
  grep -qx 'release-keys=0' <<< "$info" && [[ -z $TEST_RELEASE_KEY ]] && log "注意：这个镜像没有发布公钥，不能升级引擎"
  grep -qx 'firmware-keys=0' <<< "$info" && [[ -z $TEST_RELEASE_KEY ]] && log "注意：这个镜像没有固件发布公钥，不能升级固件"
  # 隧道程序 mask-tunnel（上游 sing-box 打上六个补丁编的，D95）。引擎升级的测试还要 -next、-unpatched 两个版本
  # （sim/build-singbox.sh 一起编，D84）
  if [[ ! -x "$ENGINE_BIN" || ! -x "$ENGINE_BIN-next" || ! -x "$ENGINE_BIN-unpatched" \
      || "$REPO/sim/sing-box-name.patch" -nt "$ENGINE_BIN" \
      || "$REPO/sim/sing-tun-preconfigured.patch" -nt "$ENGINE_BIN" || "$REPO/sim/tailscale-derp-detour.patch" -nt "$ENGINE_BIN" \
      || "$REPO/sim/sing-tun-default-route-table.patch" -nt "$ENGINE_BIN" \
      || "$REPO/sim/sing-tun-flow-nat-ports.patch" -nt "$ENGINE_BIN" \
      || "$REPO/sim/sing-box-resolve-off-read-loop.patch" -nt "$ENGINE_BIN" \
      || "$REPO/sim/build-singbox.sh" -nt "$ENGINE_BIN" ]]; then
    log "编译静态版的隧道程序（mask-tunnel）"
    mkdir -p "$OWRT/out"
    GOARCH=$GOARCH RUN=$RUN CGO_ENABLED=0 OUT="$ENGINE_BIN" bash "$REPO/sim/build-singbox.sh"
  fi
  # 每次构建都核对（沿用 $OWRT/out 里编好的也一样）：固件自带的引擎带着 privd 要求的编译标签
  check_engine_tags "$ENGINE_BIN" "$info"
  # Xray（D124，L7）：上游 Xray-core 原样编的静态版，装在 /usr/bin/xray。只编固件用的版本（模拟环境的旧版不进镜像）
  if [[ ! -x "$XRAY_BIN" || "$REPO/sim/build-xray.sh" -nt "$XRAY_BIN" ]]; then
    log "编译静态版的 Xray"
    mkdir -p "$OWRT/out"
    GOARCH=$GOARCH RUN=$RUN OUT="$XRAY_BIN" OLD_OUT="" bash "$REPO/sim/build-xray.sh"
  fi
  [[ -n $(xray_version) ]] || { log "$XRAY_BIN version 的第一行不是 \"Xray <版本> ...\""; exit 1; }
}

# check_engine_tags <引擎> <privd build-info 的输出>：引擎 `version` 的 Tags 一行里有 privd 要求的每一个编译标签
# （整词比较；列表来自 privd 自己，engine-required-tags=，§14.1），少一个就停
check_engine_tags() {
  local bin=$1 need tags out t missing=()
  need=$(sed -n 's/^engine-required-tags=//p' <<< "$2")
  [[ -n $need ]] || { log "privd build-info 没有给出引擎必需的编译标签（engine-required-tags=）"; exit 1; }
  out=$($RUN "$bin" version) || { log "$bin version 运行失败"; exit 1; }
  tags=$(sed -n 's/^Tags: *//p' <<< "$out" | head -1)
  [[ -n $tags ]] || { log "$bin 的 version 输出里没有编译标签（Tags 一行）"; exit 1; }
  for t in ${need//,/ }; do
    [[ ",$tags," == *",$t,"* ]] || missing+=("$t")
  done
  if (( ${#missing[@]} )); then
    log "$bin 缺少必需的编译标签：${missing[*]}（它的 Tags：$tags）"
    exit 1
  fi
  log "引擎的编译标签齐全：$need"
}

# privparse 的沙箱（D88）由 privd 在派生它时建：要内核的 seccomp 过滤和命名空间（挂载命名空间总是有，IPC 命名空间
# 要 CONFIG_IPC_NS）。核对 Image Builder 里这个内核的配置（发行版的内核包就是按它编的），少一个就停
check_kernel_sandbox() {
  local cfg o missing=()
  cfg=$(ls "$OWRT/$IB_NAME"/build_dir/target-*/linux-*/linux-*/.config 2>/dev/null | head -1)
  [[ -n $cfg ]] || { log "Image Builder 里找不到内核的配置（build_dir/target-*/linux-*/linux-*/.config）"; exit 1; }
  for o in CONFIG_SECCOMP_FILTER CONFIG_NAMESPACES CONFIG_IPC_NS; do
    grep -qx "$o=y" "$cfg" || missing+=("$o")
  done
  if (( ${#missing[@]} )); then
    log "内核缺少 privparse 的沙箱要的选项：${missing[*]}（$cfg）"
    exit 1
  fi
  log "内核有 privparse 的沙箱要的选项：CONFIG_SECCOMP_FILTER、CONFIG_NAMESPACES、CONFIG_IPC_NS"
}

# 自己编的软件包（D82、D137）：内核模块确认是对着 Image Builder 里这个内核编的（软件包依赖的 kernel=版本~哈希
# 和 Image Builder 的内核包一样），再和 amneziawg-tools 一起放进 Image Builder 的本地软件包目录（它自己建索引、
# 用本机的密钥签名）。先删掉以前放进去的（配方改了以后版本号可能不变，也可能变）
add_kmods() {
  local ib="$OWRT/$IB_NAME" dir kernel_apk want f got
  dir=$(OWRT="$OWRT" OWRT_VERSION="$VER" PLATFORM="$PLATFORM" bash "$REPO/firmware/build-kmods.sh" | tail -1)
  KMODS_DIR=$dir
  kernel_apk=$(cd "$ib/packages" && ls kernel-*.apk)
  [[ $(wc -w <<< "$kernel_apk") == 1 ]] || { log "Image Builder 里的内核包不是一个：$kernel_apk"; exit 1; }
  want="kernel=$(sed 's/^kernel-\(.*\)\.apk$/\1/' <<< "$kernel_apk")"
  # 看软件包自己写的依赖（不只看输出目录里记的那一行）
  for f in "$dir"/kmod-*.apk; do
    got=$("$ib/staging_dir/host/bin/apk" adbdump "$f" 2>/dev/null | sed -n 's/^ *- \(kernel=[^ ]*\)$/\1/p')
    [[ $got == "$want" ]] || { log "$f 是对着 '$got' 编的，Image Builder 的内核是 $want"; exit 1; }
  done
  rm -f "$ib"/packages/kmod-tpm-crb-*.apk "$ib"/packages/kmod-amneziawg-*.apk "$ib"/packages/amneziawg-tools-*.apk
  cp "$dir"/kmod-*.apk "$dir"/amneziawg-tools-*.apk "$ib/packages/"
}

# 镜像的根文件系统里，自己编的模块和发行版的模块 vermagic 一样（内核才肯载入）；内核 WireGuard 的四个软件包、
# 两个配置程序都在
check_kmods() {
  local root kv a b c p
  root=$(ls -d "$ROOT_DIR")
  kv=$(cd "$root/lib/modules" && ls)
  if [[ " $PLATFORM_KMODS " == *" tpm-crb "* ]]; then
    a=$(strings "$root/lib/modules/$kv/tpm_crb.ko" | grep '^vermagic=')
    b=$(strings "$root/lib/modules/$kv/tpm.ko" | grep '^vermagic=')
    [[ -n $a && $a == "$b" ]] || { log "tpm_crb.ko 的 vermagic（$a）和发行版的 tpm.ko（$b）不一样"; exit 1; }
  fi
  c=$(strings "$root/lib/modules/$kv/amneziawg.ko" | grep '^vermagic=')
  b=$(strings "$root/lib/modules/$kv/wireguard.ko" | grep '^vermagic=')
  [[ -n $c && $c == "$b" ]] || { log "amneziawg.ko 的 vermagic（$c）和发行版的 wireguard.ko（$b）不一样"; exit 1; }
  for p in $(for k in $PLATFORM_KMODS; do echo "kmod-$k"; done) kmod-wireguard wireguard-tools amneziawg-tools; do
    grep -q "^$p " "$OUT"/*.manifest || { log "镜像里没有 $p"; exit 1; }
  done
  # amneziawg 不在开机时载入（D137 (1)：第一次建这种接口时内核按需载入）。privd 启动时会卸载它，开机以后的 lsmod
  # 看不出来，所以在这里查镜像里自动载入的清单
  ! grep -rqw amneziawg "$root/etc/modules.d" "$root/etc/modules-boot.d" 2>/dev/null \
    || { log "镜像开机时会载入 amneziawg（etc/modules.d）：D137 要求用到时才载入"; exit 1; }
  for p in usr/bin/wg usr/bin/awg; do
    [[ -x $root/$p ]] || { log "镜像里没有 /$p"; exit 1; }
  done
  log "自己编的内核模块（$PLATFORM_KMODS）：$c"
}

# 固件里的隧道程序（D95）：本项目用上游 sing-box 的源码打补丁编的，叫 mask-tunnel，装在 /usr/bin/mask-tunnel。
# 不叫 sing-box：sing-box 的 LICENSE 要求衍生作品不用它的名字
ENGINE_BIN="$OWRT/out/mask-tunnel"
# 它报的版本（`mask-tunnel version` 第一行 "mask-tunnel version 1.14.13-mask" 的最后一个词）；名字不对时是空的
engine_version() {
  $RUN "$ENGINE_BIN" version | sed -n '1s/^mask-tunnel version //p'
}

# 固件里的 Xray（D124）：上游 Xray-core 原样编的，装在 /usr/bin/xray，以 xray 用户（1002）运行
XRAY_BIN="$OWRT/out/xray"
# 它报的版本（`xray version` 第一行 "Xray 26.12.31 (Xray, Penetrates Everything.) ..." 的第二个词）
xray_version() {
  $RUN "$XRAY_BIN" version | sed -n '1s/^Xray \([0-9][0-9.]*\) .*/\1/p'
}

# 镜像的根文件系统里：隧道程序是 /usr/bin/mask-tunnel、自称 mask-tunnel；没有 /usr/bin/sing-box，也没有名字里带
# sing-box 的文件（D95）
check_engine_name() {
  local root bad
  root=$(ls -d "$ROOT_DIR")
  [[ -x $root/usr/bin/mask-tunnel ]] || { log "镜像里没有 /usr/bin/mask-tunnel"; exit 1; }
  [[ ! -e $root/usr/bin/sing-box ]] || { log "镜像里有 /usr/bin/sing-box（D95：改过的版本叫 mask-tunnel）"; exit 1; }
  bad=$(cd "$root" && find . \( -iname '*sing-box*' -o -iname '*singbox*' \) -print | head -5)
  [[ -z $bad ]] || { log "镜像里有名字带 sing-box 的文件：$bad"; exit 1; }
  # 输出整个读进来再看第一行（pipefail 下 `| head -1` 会让程序碰上 SIGPIPE、整条管道算失败）
  [[ $($RUN "$root/usr/bin/mask-tunnel" version) == "mask-tunnel version "* ]] \
    || { log "镜像里的 /usr/bin/mask-tunnel 不自称 mask-tunnel"; exit 1; }
  log "隧道程序：/usr/bin/mask-tunnel（$($RUN "$root/usr/bin/mask-tunnel" version | sed -n 1p)）"
  # Xray：在、能运行、就是这次编的版本
  [[ -x $root/usr/bin/xray ]] || { log "镜像里没有 /usr/bin/xray"; exit 1; }
  [[ $($RUN "$root/usr/bin/xray" version) == "Xray $(xray_version) "* ]] \
    || { log "镜像里的 /usr/bin/xray 报的版本不是 $(xray_version)"; exit 1; }
  log "Xray：/usr/bin/xray（$(xray_version)）"
}

# 第三方软件的许可声明（D94）：在 manifest 算好、隧道程序和管理界面编好以后，出镜像之前生成，放进镜像的文件覆盖层。
# 输出目录里留一份（source-bundle.sh 用、出镜像以后 check_licenses 拿来对照）
LICENSES_DIR=usr/share/mask/licenses
licenses() {
  local st=$1 ver work ab_grub=""
  [[ $LAYOUT != ab ]] || ab_grub=1
  ver=$(engine_version)
  [[ -n $ver ]] || { log "mask-tunnel version 没有给出版本（第一行要是 \"mask-tunnel version <版本>\"）"; exit 1; }
  work=$(mktemp -d)
  printf '%s\n' "$MANIFEST" > "$work/manifest"
  log "生成第三方软件的许可声明（firmware/licenses/generate.py）"
  python3 -I "$REPO/firmware/licenses/generate.py" build --out "$work/THIRD_PARTY_NOTICES.txt" --repo "$REPO" \
    --ib "$OWRT/$IB_NAME" --manifest "$work/manifest" --openwrt-version "$VER" --singbox "$ENGINE_BIN" \
    --singbox-version "$ver" --xray "$XRAY_BIN" --xray-version "$(xray_version)" --ipcountry-version "$IPLOC_VERSION" \
    --target "$RUST_TARGET" ${ab_grub:+--grub-version "$GRUB_VERSION"} \
    ${TEST_RELEASE_KEY:+--features test-release-key} \
    --packages-out "$OUT/source-info/openwrt-packages.tsv" >&2 \
    || { log "许可声明生成失败（上面写明了缺什么）"; rm -rf "$work"; exit 1; }
  install -d -m 755 "$st/$LICENSES_DIR"
  install -m 644 "$work/THIRD_PARTY_NOTICES.txt" "$st/$LICENSES_DIR/THIRD_PARTY_NOTICES.txt"
  install -m 644 "$work/THIRD_PARTY_NOTICES.txt" "$OUT/THIRD_PARTY_NOTICES.txt"
  rm -rf "$work"
}

# 镜像的根文件系统里：许可声明就是刚生成的那一份，每个装上的 OpenWrt 软件包（apk 的数据库）都列着、版本一样
check_licenses() {
  local root
  root=$(ls -d "$ROOT_DIR")
  python3 -I "$REPO/firmware/licenses/generate.py" verify --notices "$OUT/THIRD_PARTY_NOTICES.txt" --root "$root" >&2 \
    || { log "镜像里的许可声明和装上的软件包对不上"; exit 1; }
  log "许可声明：/$LICENSES_DIR/THIRD_PARTY_NOTICES.txt（$(wc -c < "$root/$LICENSES_DIR/THIRD_PARTY_NOTICES.txt") 字节）"
}

# 这次构建的情况（firmware/source-bundle.sh 据此整理 GPL 部分的源代码，D94）：OpenWrt 的版本和源代码的版本、
# Image Builder、工具链、SDK 的 tar 包和官方 sha256、软件源（feeds）的版本、内核源码的哈希、隧道程序和它的 Go 模块、
# 本仓库的提交、改过的 OpenWrt 文件。不含机密（设置用 WiFi 的密码不在这里）
SDK_NAME="openwrt-sdk-$VER-${OWRT_TAG}_gcc-14.3.0_musl.Linux-x86_64"
record_source_info() {
  # 内核版本、内核源码的哈希、软件源从编内核模块时留下的副本读（firmware/build-kmods.sh）：直接用编好的模块时
  # SDK 没有解开。SDK 的 sha256 在 Image Builder 那份 sha256sums 里（同一个目录）
  local st=$1 si="$OUT/source-info" kfile="$KMODS_DIR/kernel-6.12" kver khash sdksha
  rm -rf "$si" && mkdir -p "$si/modified"
  sha() { grep " \*\?$2\$" "$1" | cut -d' ' -f1; }
  kver=$(sed -n 's/^LINUX_VERSION-6\.12 = //p' "$kfile")
  khash=$(sed -n "s/^LINUX_KERNEL_HASH-6.12$kver = //p" "$kfile")
  sdksha=$(sha "$OWRT/sha256sums" "$SDK_NAME.tar.zst")
  [[ -n $kver && -n $khash && -n $sdksha ]] \
    || { log "读不出内核版本、内核源码的哈希或 SDK 的 sha256（$kfile、$OWRT/sha256sums）"; exit 1; }
  {
    echo "openwrt_version=$VER"
    echo "openwrt_revision=$(sed -n 's/^REVISION:=//p' "$OWRT/$IB_NAME/include/version.mk")"
    echo "openwrt_downloads=$BASE"
    echo "imagebuilder=$IB_NAME.tar.zst"
    echo "imagebuilder_sha256=$(sha "$OWRT/sha256sums" "$IB_NAME.tar.zst")"
    echo "toolchain=$TC_NAME.tar.zst"
    echo "toolchain_sha256=$(sha "$OWRT/sha256sums" "$TC_NAME.tar.zst")"
    echo "sdk=$SDK_NAME.tar.zst"
    echo "sdk_sha256=$sdksha"
    echo "kernel=6.12$kver"
    echo "kernel_source=linux-6.12$kver.tar.xz"
    echo "kernel_sha256=$khash"
    echo "kmod_kernel_dep=$(cat "$KMODS_DIR/kernel-dep")"
    # AmneziaWG 的两个软件包（D137）：上游仓库、锁定的提交、SDK 打的源码包的 sha256（PKG_MIRROR_HASH）
    local mk k
    for k in amneziawg amneziawg-tools; do
      mk="$REPO/firmware/feed/$k/Makefile"
      echo "${k//-/_}_version=$(sed -n 's/^PKG_VERSION:=//p' "$mk")"
      echo "${k//-/_}_url=$(sed -n 's/^PKG_SOURCE_URL:=//p' "$mk")"
      echo "${k//-/_}_commit=$(sed -n 's/^PKG_SOURCE_VERSION:=//p' "$mk")"
      echo "${k//-/_}_mirror_sha256=$(sed -n 's/^PKG_MIRROR_HASH:=//p' "$mk")"
    done
    echo "mask_tunnel_version=$(engine_version)"
    echo "xray_version=$(xray_version)"
    # 编 privd、privweb 和前端用的工具（可复现构建要同样的版本，D140）；Go 的版本在两个 *-buildinfo.txt 里
    echo "rust_version=$(cd "$REPO" && rustc --version | cut -d' ' -f2)"
    echo "node_version=$(node --version | sed 's/^v//')"
    echo "iploc_version=$IPLOC_VERSION"
    echo "iploc_sha256=$IPLOC_SHA256"
    echo "firmware_version=$FIRMWARE_VERSION"
    echo "firmware_counter=$FIRMWARE_COUNTER"
    # 编进镜像的其余构建参数（照着重编时要一样，BUILDING.md）。设置用 WiFi 只在公开写明时记（D93），否则只记"不公开"
    echo "engine_counter=$ENGINE_COUNTER"
    echo "release=$([[ -n $RELEASE ]] && echo yes || echo no)"
    echo "release_url=$RELEASE_URL"
    echo "test_release_key=$([[ -n $TEST_RELEASE_KEY ]] && echo yes || echo no)"
    echo "wifi_test=$([[ -n $WIFI_TEST ]] && echo yes || echo no)"
    if [[ -n $SETUP_WIFI_PUBLIC ]]; then
      echo "setup_wifi_public=yes"
      echo "setup_wifi_ssid=$SETUP_WIFI_SSID"
      echo "setup_wifi_password=$SETUP_WIFI_PASSWORD"
    else
      echo "setup_wifi_public=no"
    fi
    echo "firmware_platform=$FIRMWARE_PLATFORM"
    echo "kernel_partsize=$KERNEL_PARTSIZE"
    echo "repo_commit=$(git -C "$REPO" rev-parse HEAD 2>/dev/null)"
    echo "repo_dirty=$([[ -n $(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null) ]] && echo yes || echo no)"
    echo "source_date_epoch=$SOURCE_DATE_EPOCH"
  } > "$si/build.txt"
  cp "$KMODS_DIR/feeds.conf" "$si/feeds.conf"
  # 第一行是"<程序的路径>: <Go 的版本>"：路径换成程序名，和 $OWRT 在哪里无关（D140）
  go version -m "$ENGINE_BIN" | sed '1s|^.*: |mask-tunnel: |' > "$si/mask-tunnel-buildinfo.txt"
  go version -m "$XRAY_BIN" | sed '1s|^.*: |xray: |' > "$si/xray-buildinfo.txt"
  # 出口国家的离线库的原始数据（CC BY-SA 4.0）：模块包原样放进源码包
  cp "$IPLOC_ZIP" "$si/"
  printf '%s\n' "$MANIFEST" > "$si/manifest.txt"
  # 改过的 OpenWrt 文件（patch_dhcp、patch_wpad、patch_supplicant、patch_dhcpv6 的结果，镜像里就是这四份）
  install -D -m 644 "$st/lib/netifd/proto/dhcp.sh" "$si/modified/lib/netifd/proto/dhcp.sh"
  install -D -m 644 "$st/etc/init.d/wpad" "$si/modified/etc/init.d/wpad"
  install -D -m 644 "$st/usr/share/ucode/wifi/supplicant.uc" "$si/modified/usr/share/ucode/wifi/supplicant.uc"
  install -D -m 644 "$st/lib/netifd/dhcpv6.script" "$si/modified/lib/netifd/dhcpv6.script"
  # 覆盖 OpenWrt 的 79_move_config（§14.5，参照 base-files 的同名文件和 /lib/upgrade/common.sh 写的）
  [[ $LAYOUT != ab ]] || install -D -m 644 "$st/lib/preinit/79_move_config" "$si/modified/lib/preinit/79_move_config"
  # 平台自己的文件里覆盖 OpenWrt 的（D153）
  if [[ -d $REPO/firmware/platforms/$PLATFORM.files ]]; then cp -r "$REPO/firmware/platforms/$PLATFORM.files/." "$si/modified/"; fi
  # 刷机镜像里的 GRUB（Ubuntu 的，§14.5）：用到的 deb 和源代码包的地址、sha256（一行一个：地址 sha256）
  [[ $LAYOUT != ab ]] || {
    echo "# GRUB $GRUB_VERSION（Ubuntu noble），刷机镜像的引导分区里的 core.img、bootx64.efi 由这些 deb 里的 grub-mkimage 和模块组装"
    local e
    for e in "${GRUB_DEBS[@]}"; do echo "deb $GRUB_SNAPSHOT/${e% *} ${e#* }"; done
    for e in "${GRUB_SOURCES[@]}"; do echo "source $GRUB_SNAPSHOT/${e% *} ${e#* }"; done
  } > "$si/grub.txt"
  log "这次构建的情况记在 $si（firmware/source-bundle.sh 用）"
}

# 镜像里的出口国家的离线库（D127）：文件头对、两张表都超过 10 万条（不是模拟环境那份小的）
check_ipcountry() {
  local root
  root=$(ls -d "$ROOT_DIR")
  python3 -I - "$root/usr/share/mask/ipcountry.bin" <<'PY' || { log "镜像里的出口国家的离线库不对"; exit 1; }
import os, struct, sys
p = sys.argv[1]
with open(p, "rb") as f:
    head = f.read(16)
if len(head) != 16 or head[:8] != b"MASKIPC1":
    sys.exit(f"{p}：文件头不对")
v4, v6 = struct.unpack(">II", head[8:])
if os.path.getsize(p) != 16 + 6 * v4 + 10 * v6 or v4 <= 100_000 or v6 <= 100_000:
    sys.exit(f"{p}：IPv4 {v4} 条、IPv6 {v6} 条，长度 {os.path.getsize(p)}")
print(f"出口国家的离线库：IPv4 {v4} 条，IPv6 {v6} 条，{os.path.getsize(p) // 1024} KiB", file=sys.stderr)
PY
}

# 本次镜像要装的软件包和版本（Image Builder 的 manifest，"名字 - 版本" 一行一个）：main 里算一次
MANIFEST=""
load_manifest() {
  MANIFEST=$(make -s -C "$OWRT/$IB_NAME" manifest PROFILE="$PROFILE" PACKAGES="$PACKAGES")
  [[ -n $MANIFEST ]] || { log "Image Builder 没有给出软件包清单（manifest）"; exit 1; }
}
pkg_version() {
  sed -n "s/^$1 - //p" <<< "$MANIFEST"
}

# 把本次镜像实际安装的软件包解到一个临时目录（打印目录）。单个 apk 文件没有签名（签名在包索引上，
# Image Builder 下载时已经校验过，装进镜像时还会再校验）。
# 下载缓存（dl/）里同名同版本的包可能有好几份：上游重新编译、内容变了而版本号没变（wifi-scripts 1.0-r1 在这里
# 攒了 9 份，最新的一份的 supplicant.uc 多了几行）。按文件名挑会挑到旧的，补丁打在旧文件上、再盖住镜像里新的
# （2026-12-12 发现）。所以认准 load_manifest（make manifest）刚装进目标根目录的那一份：它的每个文件都和根目录里的相同
extract_pkg() {
  local ib="$OWRT/$IB_NAME" ver apkf x root pick=""
  ver=$(pkg_version "$1")
  [[ -n "$ver" ]] || { log "清单里没有 $1 包"; exit 1; }
  root=("$ib"/build_dir/target-*/root-*)
  [[ ${#root[@]} == 1 && -d ${root[0]} ]] || { log "Image Builder 的目标根目录不是正好一个：${root[*]}"; exit 1; }
  for apkf in "$ib"/dl/"$1"-"$ver".*.apk; do
    [[ -f $apkf ]] || continue
    x=$(mktemp -d)
    "$ib/staging_dir/host/bin/apk" extract --allow-untrusted --destination "$x" "$apkf" > /dev/null
    if [[ -z $pick ]] && [[ -n $(cd "$x" && find . -type f -print -quit) ]] \
        && (cd "$x" && find . -type f -print0 | xargs -0 -I{} cmp -s {} "${root[0]}/{}"); then
      pick=$x
      log "$1 $ver：用下载缓存里的 ${apkf##*/}（和装进镜像的一致）"
    else
      rm -rf "$x"
    fi
  done
  [[ -n $pick ]] || { log "下载缓存里没有和装进镜像的 $1 $ver 一致的包"; exit 1; }
  echo "$pick"
}

# 镜像的根文件系统里的 /etc/init.d/wpad、supplicant.uc 是打过补丁的那份（文件覆盖层盖住了软件包的）
# 镜像里没有 SSH 服务端（D126）
check_no_ssh_server() {
  local root
  root=$(ls -d "$ROOT_DIR")
  [[ -z $(pkg_version dropbear) ]] || { log "这次的软件包清单里有 dropbear"; exit 1; }
  [[ ! -e $root/usr/sbin/dropbear && ! -e $root/etc/init.d/dropbear ]] || { log "镜像里有 dropbear"; exit 1; }
  log "镜像里没有 SSH 服务端"
}
check_wpad() {
  local root
  root=$(ls -d "$ROOT_DIR")
  [[ $(grep -cF "$WPAD_NEW" "$root/etc/init.d/wpad") == 1 && $(grep -cF "$WPAD_OLD" "$root/etc/init.d/wpad") == 0 &&
     $(grep -cF "$WPAS_NEW" "$root/etc/init.d/wpad") == 1 && $(grep -cF "$WPAS_OLD" "$root/etc/init.d/wpad") == 0 ]] \
    || { log "镜像里的 /etc/init.d/wpad 不是打过补丁的那份"; exit 1; }
  [[ -x "$root/etc/init.d/wpad" && -e "$root/etc/rc.d/S19wpad" ]] || { log "镜像里的 wpad 没有启用"; exit 1; }
  log "镜像里的 /etc/init.d/wpad：hostapd、wpa_supplicant 带 -q"
  [[ $(grep -cF "$SUPP_NEW" "$root/usr/share/ucode/wifi/supplicant.uc") == 1 &&
     $(grep -cF "$SUPP_OLD" "$root/usr/share/ucode/wifi/supplicant.uc") == 0 ]] \
    || { log "镜像里的 supplicant.uc 不是打过补丁的那份"; exit 1; }
  log "镜像里的 supplicant.uc：只对隐藏网络带名称探测"
}
# 自己写的、打过补丁的 ucode 脚本用镜像里那份 ucode 编译一遍（只编译，不运行）：ucode 的语法和 JavaScript 有出入
# （比如没有解构赋值），写错了在设备上才报错，而且 wifi status 把它的错误输出丢了（sim-findings 发现 60）。
# 顺带检查 import 的模块在镜像里都有。
check_ucode() {
  local root f n=0 mode
  root=$(ls -d "$ROOT_DIR")
  while IFS= read -r f; do
    [[ -n $f ]] || continue
    # 带 export 的是模块（比如 supplicant.uc），按模块编译
    mode=-c; ! grep -qE '^export ' "$root/$f" || mode=-cmodule
    $RUN "$root/lib/ld-musl-$ARCH.so.1" --library-path "$root/lib:$root/usr/lib" "$root/usr/bin/ucode" \
      -L "$root/usr/lib/ucode/*.so" -L "$root/usr/share/ucode/*.uc" "$mode" -o /dev/null "$root/$f" >&2 \
      || { log "镜像里的 /$f 用镜像的 ucode 编译不过"; exit 1; }
    n=$((n + 1))
  done < <(cd "$STAGE_DIR" && { grep -rlE '^#!/usr/bin/ucode' . ; find . -name '*.uc'; } | sed 's|^\./||' | sort -u)
  [[ $n -gt 0 ]] || { log "文件覆盖层里找不到 ucode 脚本"; exit 1; }
  log "ucode 脚本：$n 个用镜像里的 ucode 编译通过"
}
# WiFi 国家代码的清单（DESIGN.md §6.5"国家、频段和信道"，D125）：privd 里的 wifi::COUNTRIES 要和镜像里无线监管数据库
# （/lib/firmware/regulatory.db，wireless-regdb 的二进制格式：魔数 RGDB、版本，后面是 4 字节一项的国家表，两个字母
# 加一个指针，全零结束）列出的一样（不算 00）。对不上时构建失败：界面上会多出设备不认的国家，或者少了设备认的
check_regdb() {
  local root want have
  root=$(ls -d "$ROOT_DIR")
  have=$(python3 - "$root/lib/firmware/regulatory.db" <<'PY'
import struct, sys
d = open(sys.argv[1], "rb").read()
assert d[:4] == b"RGDB", "不是 regulatory.db"
out, off = [], 8
while d[off:off + 2] != b"\0\0":
    out.append(d[off:off + 2].decode("ascii"))
    off += 4
print(" ".join(sorted(c for c in out if c != "00")))
PY
) || { log "读不出镜像里的 regulatory.db"; exit 1; }
  want=$(sed -n '/^pub const COUNTRIES/,/^);/p' "$REPO/privd/src/daemon/wifi.rs" | grep -o '"[A-Z ]*"' | tr -d '"' |
    tr -s ' ' '\n' | grep . | sort | tr '\n' ' ' | sed 's/ $//')
  [[ -n $want && $have == "$want" ]] || { log "镜像里 regulatory.db 的国家清单和 privd 的 wifi::COUNTRIES 不一样"; exit 1; }
  log "WiFi 国家代码：镜像里的 regulatory.db 和 privd 的清单一致（$(wc -w <<<"$have") 个）"
}

# udhcpc 默认在 DHCP 请求里带 vendor class "udhcp <版本>"（option 60），netifd 的 dhcp.sh 只在
# 用户自己设了 vendorid 时才传 -V "" 去掉它（§6.2、D63）。这里把那个条件改成总是传。
# 从本次镜像实际安装的 netifd 包里取原文件打补丁；上游改了写法、补丁打不上时直接报错。
patch_dhcp() {
  local st=$1 ver x
  ver=$(pkg_version netifd)
  x=$(extract_pkg netifd)
  install -D -m 755 "$x/lib/netifd/proto/dhcp.sh" "$st/lib/netifd/proto/dhcp.sh"
  rm -rf "$x"
  sed -i 's/\${emptyvendorid:+-V ""}/-V ""/' "$st/lib/netifd/proto/dhcp.sh"
  grep -q '^[[:space:]]*-V "" \\$' "$st/lib/netifd/proto/dhcp.sh" && ! grep -q 'emptyvendorid:+' "$st/lib/netifd/proto/dhcp.sh" \
    || { log "netifd $ver 的 dhcp.sh 补丁没打上，检查上游的写法"; exit 1; }
  log "dhcp.sh 已打补丁（netifd $ver）：DHCP 请求不带 vendor class"
}

# hostapd、wpa_supplicant 的启动参数加 -q（DESIGN.md §6.5、§6.8、§11.1、§17，docs/sim-findings.md 发现 37）：
# /etc/init.d/wpad（hostapd-common 包）以 -s 启动两者，调试输出（MSG_INFO 及以上）都进 syslog。hostapd 那边有每台 WiFi
# 设备每次连上、断开时的 AP-STA-CONNECTED、EAPOL-4WAY-HS-COMPLETED、AP-STA-DISCONNECTED 和 MAC：拼起来就是家里每台设备
# 几点来、几点走；wpa_supplicant（WiFi 上联，D111）那边有上游网络的名称和 BSSID（CTRL-EVENT-CONNECTED、
# CTRL-EVENT-SSID-TEMP-DISABLED ssid="…"）：拼起来就是设备去过哪些地方。
# -q 把调试输出的门槛从 MSG_INFO 提到 MSG_WARNING，警告和错误照样进 syslog（hostapd/main.c、wpa_supplicant/main.c 的
# case 'q'，src/utils/wpa_debug.c 的 wpa_printf）；hostapd 的模块日志另由无线配置的 log_level 管（只记警告，平台脚本设）。
# OpenWrt 没有对应的设置，这里从本次镜像实际安装的 hostapd-common 包里取原文件，只改这两行，放进镜像的文件覆盖层。
# 原文件的 sha256 记进构建输出（OpenWrt 升级后脚本变了一眼看得到）；任何一行不是正好出现一次时直接报错。
# 镜像不在设备上用软件包升级 wpad，覆盖不会被换掉
WPAD_OLD='procd_set_param command /usr/sbin/hostapd -s -g /var/run/hostapd/global'
WPAD_NEW='procd_set_param command /usr/sbin/hostapd -s -q -g /var/run/hostapd/global'
WPAS_OLD='procd_set_param command /usr/sbin/wpa_supplicant -n -s -g /var/run/wpa_supplicant/global'
WPAS_NEW='procd_set_param command /usr/sbin/wpa_supplicant -n -s -q -g /var/run/wpa_supplicant/global'
patch_wpad() {
  local st=$1 ver x f out
  ver=$(pkg_version hostapd-common)
  x=$(extract_pkg hostapd-common)
  f="$x/etc/init.d/wpad"
  [[ -f $f ]] || { log "hostapd-common $ver 里没有 /etc/init.d/wpad"; exit 1; }
  log "hostapd-common $ver 的 /etc/init.d/wpad（原文件）sha256：$(sha256sum < "$f" | cut -d' ' -f1)"
  out="$st/etc/init.d/wpad"
  install -d -m 755 "$st/etc/init.d"
  # 整行比较（去掉行首的缩进）：两行各正好出现一次，只换这两行，别的原样
  awk -v o1="$WPAD_OLD" -v n1="$WPAD_NEW" -v o2="$WPAS_OLD" -v n2="$WPAS_NEW" '
    { t = $0; sub(/^[ \t]+/, "", t)
      if (t == o1) { c1++; sub(/[^ \t].*$/, ""); $0 = $0 n1 }
      else if (t == o2) { c2++; sub(/[^ \t].*$/, ""); $0 = $0 n2 }
      print }
    END { exit (c1 == 1 && c2 == 1 ? 0 : 3) }' "$f" > "$out" \
    || { log "hostapd-common $ver 的 /etc/init.d/wpad 里 hostapd、wpa_supplicant 的启动命令不是各正好一行，补丁没打上：检查上游的写法"; exit 1; }
  chmod 755 "$out"
  [[ $(diff "$f" "$out" | grep -c '^[<>]') == 4 && $(grep -cF "$WPAD_NEW" "$out") == 1 && $(grep -cF "$WPAS_NEW" "$out") == 1 ]] \
    || { log "/etc/init.d/wpad 的补丁改动不止那两行"; exit 1; }
  rm -rf "$x"
  log "/etc/init.d/wpad 已打补丁（hostapd-common $ver）：hostapd、wpa_supplicant 加 -q，syslog 里只有它们的警告和错误"
}

# WiFi 上联（§6.8，D111）的客户端接口不带着记住的网络名称去探测：OpenWrt 的 supplicant.uc（wifi-scripts 包）给客户端
# 接口写死了 scan_ssid=1，wpa_supplicant 扫描时发带着网络名称的探测请求，走到哪里都在喊"我在找某某网络"。privd 只给
# 刚在被动扫描里看到的网络配客户端接口（§6.8），这里再改成只有标为隐藏网络的才带名称探测，其余只发通配探测。
# 无线配置里写的是 hidden，wifi-scripts 校验配置时按 schema 把这个别名换成 ignore_broadcast_ssid（默认 false），
# supplicant.uc 拿到的只有 ignore_broadcast_ssid（客户端接口本来不用它）：读 config.hidden 永远是空，隐藏网络就连不上
# （2026-12-12 虚拟机里跑出来的）。只改这一行；不是正好一行时直接报错
SUPP_OLD='config.scan_ssid = 1;'
SUPP_NEW='config.scan_ssid = config.ignore_broadcast_ssid ? 1 : 0;'
patch_supplicant() {
  local st=$1 ver x f out
  ver=$(pkg_version wifi-scripts)
  x=$(extract_pkg wifi-scripts)
  f="$x/usr/share/ucode/wifi/supplicant.uc"
  [[ -f $f ]] || { log "wifi-scripts $ver 里没有 supplicant.uc"; exit 1; }
  log "wifi-scripts $ver 的 supplicant.uc（原文件）sha256：$(sha256sum < "$f" | cut -d' ' -f1)"
  # 补丁读的字段靠 schema 里的别名：上游改了别名，读到的又会永远是空（隐藏网络连不上），直接报错
  python3 -I - "$x/usr/share/schema/wireless.wifi-iface.json" <<'PY' \
    || { log "wifi-scripts $ver 的 schema 里 hidden 不再是布尔字段 ignore_broadcast_ssid 的别名：补丁读的字段要跟着改"; exit 1; }
import json, sys
p = json.load(open(sys.argv[1]))["properties"]
ok = p.get("hidden") == {"type": "alias", "default": "ignore_broadcast_ssid"} \
    and p.get("ignore_broadcast_ssid", {}).get("type") == "boolean"
sys.exit(0 if ok else 1)
PY
  out="$st/usr/share/ucode/wifi/supplicant.uc"
  install -d -m 755 "$st/usr/share/ucode/wifi"
  awk -v o="$SUPP_OLD" -v n="$SUPP_NEW" '
    { t = $0; sub(/^[ \t]+/, "", t)
      if (t == o) { c++; sub(/[^ \t].*$/, ""); $0 = $0 n }
      print }
    END { exit (c == 1 ? 0 : 3) }' "$f" > "$out" \
    || { log "wifi-scripts $ver 的 supplicant.uc 里 '$SUPP_OLD' 不是正好一行，补丁没打上：检查上游的写法"; exit 1; }
  chmod 644 "$out"
  [[ $(diff "$f" "$out" | grep -c '^[<>]') == 2 && $(grep -cF "$SUPP_NEW" "$out") == 1 ]] \
    || { log "supplicant.uc 的补丁改动不止那一行"; exit 1; }
  rm -rf "$x"
  log "supplicant.uc 已打补丁（wifi-scripts $ver）：客户端接口只对隐藏网络带名称探测"
}

# 只给 IPv6 的上联（D115，§6.10）：odhcp6c 的 dhcpv6.script 交给 netifd 的地址都标记为 offlink（最后一个参数 1）。
# 标记了 offlink 时 netifd 在 main 表里给上联网段加一条 `unreachable <前缀> dev lo metric 2147483647`：1000 号规则先查
# main，服务用户连同一网段里的地址（常见的是上游的 DNS，偶尔是入口）就被它挡住。不标记时网段路由只在 uplink 表里
# （2026-12-12 虚拟机试过）。
# 第二处（D146，docs/sim-findings.md 发现 86）：收到 `bound` 时不先 teardown_interface，和 `informed`、`updated`、`rebound`
# 一样只 setup_interface（交给 netifd 的是完整的地址、路由，旧的照样换掉）。wan6 已经按路由通告起来（`ra-updated`）、
# 10 秒后才拿到 DHCPv6 的租约时，先拆的那一下让 wan6 掉一下，privd 断网保护、重启引擎。真的重新开始时 odhcp6c 先发
# `unbound`，那里照样拆。
# 第三处（D147，同一个发现）：合并地址时路由通告的地址放在 DHCPv6 的地址前面（上游是接在后面）。netifd 按"在列表里
# 第几个"加地址本身认地址（interface-ip.c 的 addr_cmp 先比 index）：`ra-updated` 时路由通告的地址是第 0 个，`bound`
# 时 DHCPv6 的地址排到第 0 个、它变成第 1 个，netifd 当成两个地址，加上"新"的以后删掉"旧"的，内核里这个地址就没了
# （CI 第二十轮：privd 看到全局地址少了一个，重启引擎）。放在前面以后拿到租约时它还是第 0 个，netifd 只更新生存期。
# 路由通告的地址之间顺序反过来，每次都一样，不影响
# 第四处（D152，同一个发现）：收到 `started` 不拆。odhcp6c 只在自己起来时发一次，这时 wan6 还没起来，本来就没有东西可拆
# （netifd 只在接口起着时才理会断开的通知）。但是 odhcp6c 发了 RS 才发 `started`：路由通告马上就到时，`ra-updated` 的脚本
# 和 `started` 的脚本同时在跑，`started` 的后跑完，就把刚起来的 wan6 拆掉（CI 第三十九轮）
# 从本次镜像实际安装的 odhcp6c 包里取原文件，只改这四处；对不上（不是正好一行、`bound)` 后面不是先拆后装）时直接报错
MERGE_OLD='[ "$duplicate" = "0" ] && ADDRESSES="$ADDRESSES $entry"'
MERGE_NEW='[ "$duplicate" = "0" ] && ADDRESSES="$entry $ADDRESSES"'
V6ADDR_OLD='proto_add_ipv6_address "$addr" "$mask" "$preferred" "$valid" 1'
V6ADDR_NEW='proto_add_ipv6_address "$addr" "$mask" "$preferred" "$valid" 0'
BOUND_TEARDOWN='teardown_interface "$1"'
BOUND_SETUP='setup_interface "$1"'
STARTED_OLD='started|stopped|unbound)'
STARTED_NEW='stopped|unbound)'
patch_dhcpv6() {
  local st=$1 ver x f out
  ver=$(pkg_version odhcp6c)
  x=$(extract_pkg odhcp6c)
  f="$x/lib/netifd/dhcpv6.script"
  [[ -f $f ]] || { log "odhcp6c $ver 里没有 /lib/netifd/dhcpv6.script"; exit 1; }
  log "odhcp6c $ver 的 dhcpv6.script（原文件）sha256：$(sha256sum < "$f" | cut -d' ' -f1)"
  out="$st/lib/netifd/dhcpv6.script"
  install -d -m 755 "$st/lib/netifd"
  awk -v o="$V6ADDR_OLD" -v n="$V6ADDR_NEW" -v td="$BOUND_TEARDOWN" -v su="$BOUND_SETUP" \
      -v mo="$MERGE_OLD" -v mn="$MERGE_NEW" -v so="$STARTED_OLD" -v sn="$STARTED_NEW" '
    { t = $0; sub(/^[ \t]+/, "", t)
      if (b == 2) { b = 0; if (t != su) bad = 1 }
      if (b == 1) { b = 0; if (t == td) { d++; b = 2; next } bad = 1 }
      if (t == "bound)") { nb++; b = 1 }
      if (t == o) { c++; sub(/[^ \t].*$/, ""); $0 = $0 n }
      if (t == mo) { m++; sub(/[^ \t].*$/, ""); $0 = $0 mn }
      if (t == so) { s++; sub(/[^ \t].*$/, ""); $0 = $0 sn }
      print }
    END { exit (c == 1 && d == 1 && nb == 1 && m == 1 && s == 1 && !bad ? 0 : 3) }' "$f" > "$out" \
    || { log "odhcp6c $ver 的 dhcpv6.script 对不上（'$V6ADDR_OLD'、'$MERGE_OLD'、'$STARTED_OLD' 不是各正好一行，或者 'bound)' 后面不是先拆后装），补丁没打上：检查上游的写法"; exit 1; }
  chmod 755 "$out"
  [[ $(diff "$f" "$out" | grep -c '^[<>]') == 7 && $(grep -cF "$V6ADDR_NEW" "$out") == 1 && $(grep -cF "$MERGE_NEW" "$out") == 1
     && $(grep -cxF $'\t'"$STARTED_NEW" "$out") == 1 ]] \
    || { log "dhcpv6.script 的补丁改动不止那四处"; exit 1; }
  bound_setup_only "$out" || { log "dhcpv6.script 的补丁打完以后 'bound)' 后面不是只有 setup_interface"; exit 1; }
  rm -rf "$x"
  log "dhcpv6.script 已打补丁（odhcp6c $ver）：上联口的 IPv6 地址不标记为 offlink；收到 started 不拆、收到 bound 不先拆；路由通告的地址排在前面"
}

# dhcpv6.script 里 `bound)` 的下一行是 setup_interface、再下一行是 `;;`（不先拆）
bound_setup_only() {
  awk -v su="$BOUND_SETUP" '
    { t = $0; sub(/^[ \t]+/, "", t) }
    b == 2 { ok = (t == ";;"); exit }
    b == 1 { if (t != su) exit; b = 2; next }
    t == "bound)" { b = 1 }
    END { exit (ok ? 0 : 1) }' "$1"
}

# 镜像的根文件系统里的 dhcpv6.script 是打过补丁的那份
check_dhcpv6() {
  local root f
  root=$(ls -d "$ROOT_DIR")
  f="$root/lib/netifd/dhcpv6.script"
  [[ -x $f && $(grep -cF "$V6ADDR_NEW" "$f") == 1 && $(grep -cF "$V6ADDR_OLD" "$f") == 0 &&
     $(grep -cF "$MERGE_NEW" "$f") == 1 && $(grep -cF "$MERGE_OLD" "$f") == 0 &&
     $(grep -cxF $'\t'"$STARTED_NEW" "$f") == 1 && $(grep -cF "$STARTED_OLD" "$f") == 0 ]] && bound_setup_only "$f" \
    || { log "镜像里的 /lib/netifd/dhcpv6.script 不是打过补丁的那份"; exit 1; }
  log "镜像里的 dhcpv6.script：上联口的 IPv6 地址不标记为 offlink；收到 started 不拆、收到 bound 不先拆；路由通告的地址排在前面"
}

# 设置用 WiFi：构建时给的，或者随机生成（每次构建不一样）
setup_wifi() {
  local st=$1 ssid="${SETUP_WIFI_SSID:-}" pw="${SETUP_WIFI_PASSWORD:-}"
  if [[ -z $ssid ]]; then
    ssid="Router-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n' | tr a-f A-F)_nomap"
  fi
  if [[ -z $pw ]]; then
    pw=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
  fi
  [[ $ssid =~ ^[A-Za-z0-9._-]{1,32}$ ]] || { log "SETUP_WIFI_SSID 只能是 1–32 个字母、数字或 ._-"; exit 1; }
  [[ $pw =~ ^[A-Za-z0-9._-]{8,63}$ ]] || { log "SETUP_WIFI_PASSWORD 只能是 8–63 个字母、数字或 ._-"; exit 1; }
  install -d -m 755 "$st/etc/mask"
  # 第三行是加密方式：设置用 WiFi 只用 WPA3（§6.5）
  (umask 077 && printf '%s\n%s\nsae\n' "$ssid" "$pw" > "$st/etc/mask/setup-wifi")
  mkdir -p "$OUT"
  (umask 077 && printf 'SSID：%s\n密码：%s\n' "$ssid" "$pw" > "$OUT/setup-wifi.txt")
  log "设置用 WiFi：$ssid（密码在 $OUT/setup-wifi.txt）"
  # 公开的设置用 WiFi（D93）：镜像的只读部分（squashfs）里放一个标记，privd 给视图时读（--setup-wifi-public）。
  # 不和 /etc/mask/setup-wifi 放在一起：那个文件只有 root 能读、有三个读它的脚本，标记是镜像的属性，紧急清除碰不到它
  install -d -m 755 "$st/usr/share/mask"
  if [[ -n $SETUP_WIFI_PUBLIC ]]; then
    printf '%s\n' public > "$st/usr/share/mask/setup-wifi-public"
    chmod 644 "$st/usr/share/mask/setup-wifi-public"
    log "设置用 WiFi 标为公开的（SETUP_WIFI_PUBLIC=1）：镜像里有 /usr/share/mask/setup-wifi-public，向导必须换掉 WiFi"
  else
    log "设置用 WiFi 不是公开的（没有 SETUP_WIFI_PUBLIC）：向导可以保留当前设置"
  fi
}

# 镜像的根文件系统里，公开的标记和构建时要的一致（D93）：SETUP_WIFI_PUBLIC=1 时有、内容是 public，否则没有
check_setup_wifi_public() {
  local root f
  root=$(ls -d "$ROOT_DIR")
  f="$root/usr/share/mask/setup-wifi-public"
  if [[ -n $SETUP_WIFI_PUBLIC ]]; then
    [[ -f $f && $(cat "$f") == public ]] || { log "镜像里没有设置用 WiFi 公开的标记（/usr/share/mask/setup-wifi-public）"; exit 1; }
    log "镜像里有设置用 WiFi 公开的标记：/usr/share/mask/setup-wifi-public"
  else
    [[ ! -e $f ]] || { log "镜像里不该有设置用 WiFi 公开的标记（没有 SETUP_WIFI_PUBLIC=1）"; exit 1; }
  fi
}

# Ubuntu 的 GRUB（§14.5）：下载三个 deb、核对 sha256，解开到 $GRUB_DIR/root。先解到一个新的临时目录，解完了才改名：
# root 在就是完整的，不用再解
fetch_grub() {
  local e path sum f tmp
  mkdir -p "$GRUB_DIR/deb"
  for e in "${GRUB_DEBS[@]}"; do
    path=${e% *} sum=${e#* } f="$GRUB_DIR/deb/${path##*/}"
    if [[ ! -f $f ]]; then
      download "$GRUB_SNAPSHOT/$path" "$f" \
        || { log "下载不了 $GRUB_SNAPSHOT/$path，改用 $GRUB_MIRROR"; download "$GRUB_MIRROR/$path" "$f"; } \
        || { log "下载不了 $GRUB_MIRROR/$path"; exit 1; }
    fi
    echo "$sum  $f" | sha256sum -c --quiet - || { log "${f##*/} 的 sha256 不对（删掉它再构建）"; exit 1; }
  done
  if [[ ! -d $GRUB_DIR/root ]]; then
    tmp=$(mktemp -d "$GRUB_DIR/root.XXXXXX")
    for f in "$GRUB_DIR"/deb/*.deb; do dpkg-deb -x "$f" "$tmp"; done
    mv "$tmp" "$GRUB_DIR/root"
  fi
  "$GRUB_DIR/root/usr/bin/grub-mkimage" --version >/dev/null \
    || { log "Ubuntu 的 grub-mkimage 在这台机器上运行不了（要 glibc 2.39 以上，例如 Ubuntu 24.04）"; exit 1; }
}

# 刷机镜像（§14.5）：Image Builder 出的内核和 squashfs，组装成有两个根分区的 BIOS、UEFI 两种镜像，替换它出的
# combined 镜像；另出升级发布用的两个文件。分区表的签名由版本号算出（每个版本不同，D135）
assemble_ab() {
  local prefix sig kernel rootfs
  prefix="$OUT/openwrt-$VER-mask${WIFI_TEST:+-wifitest}-$PLATFORM"
  kernel="$prefix-kernel.bin"
  rootfs="$prefix-rootfs.squashfs"
  [[ -f $kernel && -f $prefix-squashfs-rootfs.img.gz ]] || { log "Image Builder 没有出内核或者 squashfs"; exit 1; }
  # rootfs.img.gz 是按根分区补了零的 squashfs：只取 squashfs 自己记的长度，补到 4 KiB 的整数倍
  gunzip -c "$prefix-squashfs-rootfs.img.gz" | python3 -I -c '
import struct, sys
src, out = sys.stdin.buffer, open(sys.argv[1], "wb")
head = src.read(96)
assert head[:4] == b"hsqs", "不是 squashfs"
used = struct.unpack("<Q", head[40:48])[0]
want = (used + 4095) & ~4095
out.write(head)
left = want - len(head)
while left > 0:
    b = src.read(min(left, 1 << 20))
    assert b, "squashfs 比它记的短"
    out.write(b)
    left -= len(b)
out.close()
src.read()
' "$rootfs" || { log "取不出 squashfs"; exit 1; }
  sig=$(printf 'mask-disk %s' "$FIRMWARE_VERSION" | sha256sum | cut -c1-8)
  [[ $sig != 00000000 ]] || sig=6d61736b
  HOST_BIN="$OWRT/$IB_NAME/staging_dir/host/bin" GRUB_ROOT="$GRUB_DIR/root" KERNEL_MB=$KERNEL_PARTSIZE ROOT_MB=512 \
    "$REPO/firmware/mkab.sh" bios "$kernel" "$rootfs" "$sig" "$prefix-squashfs-combined.img.gz"
  HOST_BIN="$OWRT/$IB_NAME/staging_dir/host/bin" GRUB_ROOT="$GRUB_DIR/root" KERNEL_MB=$KERNEL_PARTSIZE ROOT_MB=512 \
    "$REPO/firmware/mkab.sh" efi "$kernel" "$rootfs" "$sig" "$prefix-squashfs-combined-efi.img.gz"
  # 没有备用分区的 ext4 镜像、补了零的 rootfs.img.gz 不发布
  rm -f -- "$prefix"-ext4-*.img.gz "$prefix-squashfs-rootfs.img.gz"
  (cd "$OUT" && sha256sum -- *.img.gz *-kernel.bin *-rootfs.squashfs > sha256sums)
}

# Image Builder 出的软件清单（CycloneDX 的 *.bom.cdx.json）里有生成的时间和随机的编号，字段的顺序也不固定：
# 时间换成这次提交的时间，编号由清单的内容决定（同样的内容同一个编号），字段排序（可复现，D140）
normalize_bom() {
  local f
  for f in "$OUT"/*.bom.cdx.json; do
    [[ -f $f ]] || continue
    python3 - "$f" <<'PYEOF' || { log "整理不了软件清单 $f"; exit 1; }
import datetime, hashlib, json, os, sys, uuid
path = sys.argv[1]
with open(path) as fh:
    bom = json.load(fh)
bom.pop("serialNumber", None)
ts = datetime.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), datetime.timezone.utc)
bom.setdefault("metadata", {})["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
body = json.dumps(bom, sort_keys=True, separators=(",", ":"))
digest = hashlib.sha256(body.encode()).hexdigest()
bom["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/lynhold/lynhold/bom/" + digest))
with open(path, "w") as fh:
    fh.write(json.dumps(bom, sort_keys=True, separators=(",", ":")) + "\n")
PYEOF
  done
}

# 刷机镜像的分区（§14.5）：引导分区 KERNEL_PARTSIZE，两个根分区各 512 MB；A 开头是这次的 squashfs，放了它以后
# 可写分区至少 NEW_OVERLAY_MIN_MB，squashfs 之后是零，B 开头全零；引导分区里的环境块是 slot=a。两种镜像都查
check_partitions() {
  local img prefix
  prefix="$OUT/openwrt-$VER-mask${WIFI_TEST:+-wifitest}-$PLATFORM"
  for img in "$prefix-squashfs-combined.img.gz" "$prefix-squashfs-combined-efi.img.gz"; do
    python3 -I - "$img" "$prefix-rootfs.squashfs" "$KERNEL_PARTSIZE" 512 "$NEW_OVERLAY_MIN_MB" <<'PY' || { log "$img 的分区不对"; exit 1; }
import gzip, struct, sys
path, sq, boot, root, overlay_min = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
squash = open(sq, "rb").read()
with gzip.open(path) as f:
    head = f.read(34 * 512)
    if head[512:520] == b"EFI PART":
        # GPT：分区表项从第 2 个扇区开始，每项 128 字节，起止扇区在第 32、40 字节
        parts = [struct.unpack("<QQ", head[1024 + 128 * i + 32:1024 + 128 * i + 48]) for i in range(3)]
        starts = [first for first, _ in parts]
        sizes = [(last - first + 1) * 512 for first, last in parts]
    else:
        starts = [struct.unpack("<I", head[446 + 16 * i + 8:446 + 16 * i + 12])[0] for i in range(3)]
        sizes = [struct.unpack("<I", head[446 + 16 * i + 12:446 + 16 * i + 16])[0] * 512 for i in range(3)]
    f.seek(starts[0] * 512)
    p1 = f.read(sizes[0])
    f.seek(starts[1] * 512)
    a = f.read(len(squash))
    rest_a = f.read(1 << 20)
    f.seek(starts[2] * 512)
    b = f.read(4 << 20)
# 引导分区里的环境块：GRUB 的格式，内容只有 slot=a
env = p1.find(b"# GRUB Environment Block\n")
assert env >= 0, "引导分区里没有环境块"
lines = [x for x in p1[env:env + 1024].split(b"\n") if x and not x.startswith(b"#")]
assert lines == [b"slot=a"], lines
assert a == squash, "根分区 A 不是这次的 squashfs"
assert not any(rest_a), "根分区 A 的 squashfs 之后不是零（可写分区会被当成已经格式化）"
assert not any(b), "根分区 B 开头不是全零"
used = struct.unpack("<Q", squash[40:48])[0]
mb = [s // (1 << 20) for s in sizes]
free = (sizes[1] - ((used + 0xFFFF) & ~0xFFFF)) // (1 << 20)
print(f"{path.rsplit('/', 1)[-1]}：引导分区 {mb[0]} MB，根分区 {mb[1]} + {mb[2]} MB（squashfs {used // (1 << 20)} MB，"
      f"可写分区约 {free} MB），环境块 slot=a", file=sys.stderr)
sys.exit(0 if mb == [boot, root, root] and free >= overlay_min else 1)
PY
  done
}

stage() {
  local st=$1 bin="$REPO/target/$RUST_TARGET/release"
  cp -a "$REPO/firmware/files/." "$st/"
  # 平台自己的文件（D153）
  if [[ -d $REPO/firmware/platforms/$PLATFORM.files ]]; then cp -a "$REPO/firmware/platforms/$PLATFORM.files/." "$st/"; fi
  if [[ -n $WIFI_TEST ]]; then cp -a "$REPO/firmware/files-wifitest/." "$st/"; fi
  setup_wifi "$st"
  # 引擎升级（§14.1、D84）：固件自带引擎的发布序号、发布地址（没有就不能升级引擎）
  install -d -m 755 "$st/usr/share/mask"
  echo "$ENGINE_COUNTER" > "$st/usr/share/mask/engine-counter"
  [[ -n $RELEASE_URL ]] && echo "$RELEASE_URL" > "$st/usr/share/mask/release-url"
  # 固件升级（§14.2、D96）：这个固件的版本、发布序号、平台。privd 经 --firmware-info 读，升级时据此防降级、核对平台
  echo "$FIRMWARE_VERSION" > "$st/usr/share/mask/firmware-version"
  echo "$FIRMWARE_COUNTER" > "$st/usr/share/mask/firmware-counter"
  echo "$FIRMWARE_PLATFORM" > "$st/usr/share/mask/firmware-platform"
  # 没有备用分区的平台（D153）：privd 照样检查有没有新固件，界面只提示手动刷写
  [[ $LAYOUT == ab ]] || : > "$st/usr/share/mask/firmware-manual"
  chmod 644 "$st"/usr/share/mask/firmware-*
  # 试启动的看门狗（§14.5）：测试构建可以把等确认的时间改短
  if [[ -n $SLOT_WATCH_LIMIT ]]; then
    echo "$SLOT_WATCH_LIMIT" > "$st/usr/share/mask/slot-watch-limit"
    chmod 644 "$st/usr/share/mask/slot-watch-limit"
    log "试启动的看门狗等 $SLOT_WATCH_LIMIT 秒（测试构建）"
  fi
  [[ -x $st/usr/libexec/mask/slot-watch && -x $st/etc/init.d/mask-slot && -f $st/lib/preinit/79_move_config ]] \
    || { log "备用分区的开机脚本（79_move_config、mask-slot、slot-watch）不在"; exit 1; }
  # 它们只用于两个根分区的镜像：79_move_config 会检查、修复、挂上盘的第 1 分区，别的平台上那不是引导分区
  # （Flint 2 上是引导程序的），所以照 OpenWrt 分区的平台一个都不带（D153）
  [[ $LAYOUT == ab ]] || rm -- "$st/usr/libexec/mask/slot-watch" "$st/etc/init.d/mask-slot" "$st/lib/preinit/79_move_config"
  # OpenWrt 自带的保留清单之外只保留 §14 列出的数据（/lib/upgrade/mask-keep.sh）；旧的分开的两个保留清单已经并进
  # keep.d/mask，镜像里不能还有它们
  [[ -f $st/lib/upgrade/keep.d/mask && -f $st/lib/upgrade/mask-keep.sh ]] || { log "保留清单（keep.d/mask、mask-keep.sh）不在"; exit 1; }
  install -D -m 755 "$bin/privd" "$st/usr/sbin/privd"
  install -D -m 755 "$bin/privparse" "$st/usr/sbin/privparse"
  # 出口国家的离线库（D127）：模块包里的数据表转成文本（firmware/ipcountry/convert.py），privd-gen ipdb 生成设备上的文件
  local ipt
  ipt=$(mktemp)
  python3 -I "$REPO/firmware/ipcountry/convert.py" "$IPLOC_ZIP" "$IPLOC_VERSION" "$ipt" \
    || { log "出口国家的离线库转换失败"; rm -f "$ipt"; exit 1; }
  $RUN "$bin/privd-gen" ipdb "$ipt" "$st/usr/share/mask/ipcountry.bin" || { log "privd-gen ipdb 失败"; rm -f "$ipt"; exit 1; }
  rm -f "$ipt"
  chmod 644 "$st/usr/share/mask/ipcountry.bin"
  # 编进去的是编译好的界面（有 Vite 生成的模块脚本），不是"前端还没编译"的说明页，且不含开发控制台（/dev.html）
  grep -aq '<script type="module"' "$bin/privweb" || { log "privweb 里没有编进管理界面的前端"; exit 1; }
  ! grep -aq '/dev\.js' "$bin/privweb" || { log "privweb 里带了开发控制台（/dev.html），镜像不能带"; exit 1; }
  install -D -m 755 "$bin/privweb" "$st/usr/sbin/privweb"
  install -D -m 755 "$ENGINE_BIN" "$st/usr/bin/mask-tunnel"
  install -D -m 755 "$XRAY_BIN" "$st/usr/bin/xray"
  install -d -m 755 "$st/etc/guard"
  install -m 644 "$REPO/guard/guard.nft" "$REPO/guard/guard-boot.nft" "$REPO/guard/uids.nft" "$st/etc/guard/"
  # 同一份上联口和物理网口的列表，给 nft（网卡层的链、二层表）和 shell（开机设 MAC，D74；privd 的隔离检测，D107）各写一份
  local nft_list
  nft_list() { printf '"%s", ' "$@" | sed 's/, $//'; }
  printf "# $OWRT_TAG"'：上联口、全部物理网口\ndefine UPLINK_DEVS = { %s }\ndefine PORT_DEVS = { %s }\n' \
    "$(nft_list $UPLINK_DEVS)" "$(nft_list $PORT_DEVS)" > "$st/etc/guard/platform.nft"
  printf "# $OWRT_TAG"'：上联口、全部物理网口、其中在交换芯片上的客户端口、WiFi 上联的客户端接口\nUPLINK_DEVS="%s"\nPORT_DEVS="%s"\nSWITCH_PORT_DEVS="%s"\nWIFI_UPLINK_DEV="%s"\n' \
    "$UPLINK_DEVS" "$PORT_DEVS" "$SWITCH_PORT_DEVS" "$WIFI_UPLINK_DEV" > "$st/etc/guard/platform.sh"
}

main() {
  fetch
  [[ $LAYOUT != ab ]] || fetch_grub
  patch_imagebuilder
  fetch_ipcountry
  check_kernel_sandbox
  build_web
  build_bins
  STAGE_DIR=$(mktemp -d)
  trap 'rm -rf "$STAGE_DIR"' EXIT
  stage "$STAGE_DIR"
  add_kmods
  load_manifest
  patch_dhcp "$STAGE_DIR"
  patch_wpad "$STAGE_DIR"
  patch_supplicant "$STAGE_DIR"
  patch_dhcpv6 "$STAGE_DIR"
  record_source_info "$STAGE_DIR"
  licenses "$STAGE_DIR"
  # 仓库里的文件带着检出时的权限进来（umask 002 检出的是 664、775）：去掉组和其他人的写权限，镜像里的权限和
  # 在哪里检出无关（D140）。镜像里本来就没有组和其他人能写的文件
  find "$STAGE_DIR" ! -type l -perm /022 -exec chmod go-w {} +
  # 根目录自己的时间：stage() 的 cp -a 把检出时 firmware/files 这个目录的时间带了进来，Image Builder 又带进根文件系统，
  # 它统一时间时跳过根目录，mksquashfs 只改晚于 OpenWrt 发布时间的。检出比 OpenWrt 的发布还早时（发布以后 git pull），
  # 镜像就和别人的不一样（D140，发现 105）
  touch -d "@$SOURCE_DATE_EPOCH" "$STAGE_DIR"
  log "Image Builder 出镜像"
  mkdir -p "$OUT"
  make -C "$OWRT/$IB_NAME" image PROFILE="$PROFILE" PACKAGES="$PACKAGES" FILES="$STAGE_DIR" BIN_DIR="$OUT" \
    DISABLED_SERVICES="$DISABLED_SERVICES" \
    EXTRA_IMAGE_NAME="mask${WIFI_TEST:+-wifitest}" ROOTFS_PARTSIZE=512 > "$OUT/build.log" 2>&1 || { tail -30 "$OUT/build.log" >&2; exit 1; }
  normalize_bom
  check_kmods
  check_no_ssh_server
  check_wpad
  check_ucode
  check_regdb
  check_dhcpv6
  check_setup_wifi_public
  check_engine_name
  check_licenses
  check_ipcountry
  if [[ $LAYOUT == stock ]]; then
    stock_images
    return
  fi
  assemble_ab
  check_partitions
  # 发布这个固件时 privd-release manifest --kind firmware 要的（§14.2、§14.5）：版本、序号、平台，内核和根文件系统
  local prefix="openwrt-$VER-mask${WIFI_TEST:+-wifitest}-$PLATFORM"
  printf 'FIRMWARE_VERSION=%s\nFIRMWARE_COUNTER=%s\nFIRMWARE_PLATFORM=%s\nFIRMWARE_KERNEL=%s\nFIRMWARE_ROOTFS=%s\n' \
    "$FIRMWARE_VERSION" "$FIRMWARE_COUNTER" "$FIRMWARE_PLATFORM" "$prefix-kernel.bin" "$prefix-rootfs.squashfs" \
    > "$OUT/firmware.env"
  log "固件 $FIRMWARE_VERSION（发布序号 $FIRMWARE_COUNTER，$FIRMWARE_PLATFORM）"
  ls -la "$OUT"/*squashfs-combined*.img.gz "$OUT/$prefix-kernel.bin" "$OUT/$prefix-rootfs.squashfs"
}

# 照 OpenWrt 的镜像和分区的平台（LAYOUT=stock，D153）：Image Builder 出的就是刷机用的文件，只留 squashfs 的，算 sha256。
# 没有备用分区，privd 不能在线安装固件，只检查和提示（§14.2 的"只能手动刷写的平台"）。发布时清单只写 sysupgrade 镜像，
# 它的文件名在 firmware.env 里
stock_images() {
  local f keep=()
  for f in "$OUT"/openwrt-"$VER"-mask*; do
    case "${f##*/}" in
      *-squashfs-*) keep+=("${f##*/}") ;;
      *.manifest | *.bom.cdx.json) ;;
      *) rm -f -- "$f" ;;
    esac
  done
  (( ${#keep[@]} )) || { log "Image Builder 没有出 squashfs 的镜像"; exit 1; }
  # 镜像里没有两个根分区的开机脚本（stage）
  f=$(cd "$ROOT_DIR" && { grep -rl 'mask_bootdisk\|slot-watch' lib etc usr/libexec || true; })
  [[ -z $f ]] || { log "照 OpenWrt 分区的镜像里有两个根分区用的开机脚本：$f"; exit 1; }
  (cd "$OUT" && sha256sum -- "${keep[@]}" > sha256sums)
  # 虚拟机的平台没有 sysupgrade.bin（OpenWrt 用整盘的镜像），也不发布
  f=$(printf '%s\n' "${keep[@]}" | grep -- '-squashfs-sysupgrade\.' || true)
  [[ -n $f || -n $TEST_ONLY ]] || { log "没有 sysupgrade 镜像，发布清单没有文件可写"; exit 1; }
  printf 'FIRMWARE_VERSION=%s\nFIRMWARE_COUNTER=%s\nFIRMWARE_PLATFORM=%s\nFIRMWARE_SYSUPGRADE=%s\n' \
    "$FIRMWARE_VERSION" "$FIRMWARE_COUNTER" "$FIRMWARE_PLATFORM" "$f" > "$OUT/firmware.env"
  log "固件 $FIRMWARE_VERSION（发布序号 $FIRMWARE_COUNTER，$FIRMWARE_PLATFORM）：没有备用分区，不能在线安装固件，新版本只提示"
  ls -la "${keep[@]/#/$OUT/}"
}

# 只要工具链（模拟环境的静态链接 privparse 和固件用同一个，sim/build-privparse.sh，D88）：下载、校验、解开，打印它的目录
if [[ ${1:-} == fetch-toolchain ]]; then
  fetch "$TC_NAME.tar.zst"
  ls -d "$TC_DIR"
  exit 0
fi

main "$@"
