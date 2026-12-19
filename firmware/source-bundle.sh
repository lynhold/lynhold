#!/usr/bin/env bash
# 一次固件构建的全部源代码（DESIGN.md D94、D139、§17 R6）：本项目自己的源代码（GPL-3.0-or-later），加上 GPL、LGPL、MPL
# 部分的源代码。按 firmware/build.sh 的输出目录里记下的这次构建的情况（source-info/）整理成一个目录和一个 tar 包。
# 怎么提供（D139）：每次发布把这个 tar 包放在固件镜像旁边（https://github.com/lynhold/lynhold/releases），
# 许可声明的第 1 部分写着这个地址和书面的提供承诺（firmware/licenses/generate.py 的 source_part）。
#
#   firmware/source-bundle.sh [--fetch] [--out DIR] [构建的输出目录，默认 firmware/out]
#
# 输出 DIR（默认 <构建的输出目录>/source-bundle）下的 lynhold-source-<提交>/ 和 lynhold-source-<提交>.tar
# （按名字排序、时间是这次构建的 SOURCE_DATE_EPOCH、属主 0：同样的内容得到同样的字节）。里面有：
#   README.txt                 内容和重新构建的步骤
#   THIRD_PARTY_NOTICES.txt    这次构建的许可声明（镜像里的那一份）
#   build-info/                这次构建的情况（版本、哈希、软件源的版本、Go 模块、OpenWrt 软件包的表）
#   project/                   本项目自己的源代码：构建用的那个提交的 git archive（lynhold-<提交>.tar）
#   mask-tunnel/               隧道程序 mask-tunnel（本项目改过的 sing-box，D95）的源代码：上游的源代码（sing-box 和打了
#                              补丁的两个模块，Go 模块代理上的原样 zip）、本项目的六个补丁和构建脚本（sim/，和仓库里一样
#                              的布局）、Go 工具链的版本、全部 Go 模块和校验和
#   xray/                      Xray（D124，上游原样编的，MPL-2.0）：上游的源代码（Go 模块代理上的原样 zip）、构建脚本
#                              （sim/build-xray.sh）、Go 工具链的版本、全部 Go 模块和校验和
#   ip-country-data/           出口国家的离线库（D127，IP2Location LITE，CC BY-SA 4.0）的原始数据：Go 模块
#                              github.com/phuslu/iploc 的模块包（原样）、转换脚本（firmware/ipcountry/convert.py）
#   kmod-tpm-crb/              本项目的软件包配方（firmware/feed）和编译脚本、内核源码和 SDK 的地址与 sha256
#                              （目录名是历史原因：镜像里没有这个模块的平台也有这个目录，AmneziaWG 用同一套配方）
#   amneziawg/                 kmod-amneziawg、amneziawg-tools（D137，上游原样编的）：上游仓库、锁定的提交、SDK 打的源码包
#                              的 sha256；配方和编译脚本在 kmod-tpm-crb/ 里（同一个 feed）
#   openwrt/                   OpenWrt 发行版和源代码的版本、软件源（feeds）的版本、Image Builder、工具链、SDK 的地址和
#                              sha256、装进镜像的每个软件包（版本、许可证、源码在软件源里的位置、上游地址）
#   openwrt-modified-files/    镜像里本项目改过的 OpenWrt 文件（shell 脚本，原样）
#   grub/                      刷机镜像引导分区里的 GRUB（Ubuntu noble 的，§14.5、D135）：用到的 deb 和源代码包的地址、sha256
# --fetch：再把能下载的源代码放进来，每一项成功与否写在 FETCH-REPORT.txt（一项失败不影响别的项，最后返回非 0）：
#   mask-tunnel、Xray 编进去的全部 Go 模块（Go 模块代理，或者本机的模块缓存）、内核源码（$OWRT 里缓存的，或者 cdn.kernel.org、
#   sources.openwrt.org）、AmneziaWG 的两份源码包（SDK 下载缓存里的，按 sha256 核对；或者 GitHub 上那个提交的
#   tar 包）、OpenWrt 源代码在这个版本的快照（GitHub 的镜像，或者 git.openwrt.org）、GRUB 的源代码包
#   （snapshot.ubuntu.com，按 sha256 核对）
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OWRT="${OWRT:-/root/owrt}"
FETCH=""
DEST=""
while (( $# )); do
  case $1 in
    --fetch) FETCH=1; shift ;;
    --out) DEST=$2; shift 2 ;;
    -h|--help) sed -n '2,33p' "$0"; exit 0 ;;
    -*) echo "不认识的参数：$1" >&2; exit 64 ;;
    *) break ;;
  esac
done
BUILD="${1:-$REPO/firmware/out}"
SI="$BUILD/source-info"
log() { printf '[source-bundle] %s\n' "$*" >&2; }
[[ -f $SI/build.txt && -f $BUILD/THIRD_PARTY_NOTICES.txt ]] \
  || { log "$BUILD 里没有 source-info/build.txt 或 THIRD_PARTY_NOTICES.txt：先用 firmware/build.sh 构建"; exit 1; }
get() { sed -n "s/^$1=//p" "$SI/build.txt"; }
COMMIT=$(get repo_commit)
[[ -n $COMMIT ]] || { log "build.txt 里没有 repo_commit"; exit 1; }
[[ $(get repo_dirty) == no ]] || log "注意：这次构建时工作区有没提交的改动（repo_dirty=yes）"
# 平台（D153）：不是 x86-64 的平台，名字里带上，同一个提交的几个固件各有一份源码包
PLATFORM=$(get firmware_platform)
# build.sh 把这些平台的下载放在 $OWRT/<target>/ 里（target 就是 Image Builder 名字的那一段）
if [[ -n $PLATFORM && $PLATFORM != x86-64-generic ]]; then
  t=$(get imagebuilder); t=${t#openwrt-imagebuilder-"$(get openwrt_version)"-}; OWRT="$OWRT/${t%.Linux-x86_64.tar.zst}"
fi
NAME="lynhold-source-${COMMIT:0:12}$([[ -z $PLATFORM || $PLATFORM == x86-64-generic ]] || echo "-$PLATFORM")"
DEST="${DEST:-$BUILD/source-bundle}"
B="$DEST/$NAME"
rm -rf "$B" "$B.tar"
mkdir -p "$B"
export GOFLAGS=-mod=mod GOTOOLCHAIN=auto
GOMODCACHE=$(cd / && go env GOMODCACHE)
REPORT=()
FAILED=0
report() { REPORT+=("$1"); [[ $1 == FAILED* ]] && FAILED=1; return 0; }

# Go 模块缓存里的路径（大写字母写成 !小写）
esc() { sed 's/[A-Z]/!\L&/g' <<< "$1"; }
# module_zip <模块> <版本> <目标>：Go 模块代理上的原样 zip（go mod download 按 sum.golang.org 核对过）
module_zip() {
  local zip
  zip="$GOMODCACHE/cache/download/$(esc "$1")/@v/$(esc "$2").zip"
  [[ -f $zip ]] || (cd / && go mod download "$1@$2") > /dev/null
  install -D -m 644 "$zip" "$3"
}

# ---- 这次构建的情况、许可声明
mkdir -p "$B/build-info"
cp "$SI"/build.txt "$SI"/feeds.conf "$SI"/mask-tunnel-buildinfo.txt "$SI"/xray-buildinfo.txt "$SI"/manifest.txt "$SI"/openwrt-packages.tsv "$B/build-info/"
cp "$BUILD/THIRD_PARTY_NOTICES.txt" "$B/"

# ---- 本项目自己的源代码（D139）：构建用的那个提交，git archive（同一个提交得到同样的字节）
git -C "$REPO" cat-file -e "$COMMIT^{commit}" 2>/dev/null || { log "仓库里没有构建用的提交 $COMMIT"; exit 1; }
mkdir -p "$B/project"
git -C "$REPO" archive --format=tar --prefix="lynhold-${COMMIT:0:12}/" -o "$B/project/lynhold-${COMMIT:0:12}.tar" "$COMMIT"

# ---- mask-tunnel：上游 sing-box 打上本项目的补丁编的（D95）
BI="$SI/mask-tunnel-buildinfo.txt"
GOVER=$(head -1 "$BI" | sed 's/^[^:]*: //')
SBVER=$(get mask_tunnel_version)
UPSTREAM=${SBVER%-mask*}
S="$B/mask-tunnel"
mkdir -p "$S/upstream" "$S/sim"
module_zip github.com/sagernet/sing-box "v$UPSTREAM" "$S/upstream/github.com_sagernet_sing-box@v$UPSTREAM.zip"
# 主模块（sing-box 本身）的补丁：改名（sing-box-name.patch）、PreMatch 不在读包的循环里解析（发现 89）
for p in "$REPO"/sim/sing-box-*.patch; do install -m 644 "$p" "$S/sim/"; done
# 打了补丁的模块（go version -m 里 "=> ../x"）：上游的原样 zip，加上本项目的补丁
awk -F'\t' '$2=="dep"{p=$3; v=$4} $2=="=>"{print p, v}' "$BI" | while read -r mod ver; do
  module_zip "$mod" "$ver" "$S/upstream/${mod//\//_}@$ver.zip"
  for p in "$REPO"/sim/"${mod##*/}"-*.patch; do install -m 644 "$p" "$S/sim/"; done
done
install -m 755 "$REPO/sim/build-singbox.sh" "$S/sim/build-singbox.sh"
# 全部 Go 模块：路径、版本、校验和（go.sum 的 h1: 写法），和 Go 模块代理上的地址
{
  echo "# Go modules linked into mask-tunnel $SBVER (from \`go version -m\`): path, version, checksum, download address"
  awk -F'\t' '$2=="dep"{print $3, $4, $5}' "$BI" | while read -r mod ver sum; do
    echo "$mod $ver $sum https://proxy.golang.org/$(esc "$mod")/@v/$(esc "$ver").zip"
  done
} > "$S/modules.txt"
cat > "$S/SOURCES.txt" <<EOF
mask-tunnel $SBVER: a modified version of sing-box v$UPSTREAM (https://github.com/SagerNet/sing-box,
module github.com/sagernet/sing-box), built by this project with the patches in sim/ applied to the
modules in upstream/ (sim/build-singbox.sh applies them with patch -p1 --fuzz=0 and builds the
program). sim/sing-box-name.patch renames the program to mask-tunnel and the other
sim/sing-box-*.patch files change sing-box itself; the remaining patches change sing-tun and the
Tailscale fork used by sing-box. The script also raises some Go modules above the
versions required by the upstream go.mod (security fixes, listed in the script as BUMPS); modules.txt
has the versions built into the program.

Go toolchain: $GOVER (https://go.dev/dl/$GOVER.linux-amd64.tar.gz)
Build settings (from the binary):
$(awk -F'\t' '$2=="build"{print "  " $3}' "$BI")

upstream/*.zip are the module archives as served by the Go module proxy (https://proxy.golang.org/);
modules.txt lists every Go module linked into the program with its go.sum checksum.

To rebuild: install the Go toolchain above, then run
  OUT=\$PWD/mask-tunnel CGO_ENABLED=0 bash sim/build-singbox.sh $UPSTREAM
(the script downloads the same module versions through the Go module proxy and checks them against
the Go checksum database).
EOF

# ---- Xray：上游 Xray-core 原样编的（D124，MPL-2.0；编进去的模块里有 GPL 的，例如 sagernet/sing）
XBI="$SI/xray-buildinfo.txt"
XGOVER=$(head -1 "$XBI" | sed 's/^[^:]*: //')
XVER=$(get xray_version)
XMOD=$(awk -F'\t' '$2=="mod"{print $4}' "$XBI")
[[ -n $XVER && $XMOD == v* ]] || { log "build.txt 里没有 xray_version，或者 xray-buildinfo.txt 里的主模块没有版本"; exit 1; }
# 按发布标签指向的提交编（sim/build-xray.sh 的 COMMIT），模块的版本是伪版本，末尾是提交的前 12 位
XCOMMIT=$(sed -n 's/^COMMIT="\([0-9a-f]\{40\}\)"$/\1/p' "$REPO/sim/build-xray.sh")
[[ -n $XCOMMIT && $XMOD == *-"${XCOMMIT:0:12}" ]] || {
  log "xray-buildinfo.txt 里的主模块（$XMOD）和 sim/build-xray.sh 锁定的提交（${XCOMMIT:-无}）对不上"; exit 1; }
X="$B/xray"
mkdir -p "$X/upstream" "$X/sim"
module_zip github.com/xtls/xray-core "$XMOD" "$X/upstream/github.com_xtls_xray-core@$XMOD.zip"
install -m 755 "$REPO/sim/build-xray.sh" "$X/sim/build-xray.sh"
{
  echo "# Go modules linked into Xray $XVER (from \`go version -m\`): path, version, checksum, download address"
  awk -F'\t' '$2=="dep"{print $3, $4, $5}' "$XBI" | while read -r mod ver sum; do
    echo "$mod $ver $sum https://proxy.golang.org/$(esc "$mod")/@v/$(esc "$ver").zip"
  done
} > "$X/modules.txt"
cat > "$X/SOURCES.txt" <<EOF
Xray $XVER (https://github.com/XTLS/Xray-core, release tag v$XVER, commit $XCOMMIT; Go module
github.com/xtls/xray-core $XMOD), used unmodified. upstream/ has the module archive as served by the
Go module proxy (https://proxy.golang.org/); modules.txt lists every Go module linked into the
program with its go.sum checksum. No module is replaced or patched; some modules are newer than the
versions required by the upstream go.mod (security fixes, listed as BUMPS in sim/build-xray.sh).

Go toolchain: $XGOVER (https://go.dev/dl/$XGOVER.linux-amd64.tar.gz)
Build settings (from the binary):
$(awk -F'\t' '$2=="build"{print "  " $3}' "$XBI")

To rebuild: install the Go toolchain above, then run
  OUT=\$PWD/xray OLD_OUT= bash sim/build-xray.sh
(the script builds github.com/xtls/xray-core/main at commit $XCOMMIT from a module that only has a
go.mod requiring it and the BUMPS versions, with -trimpath and -ldflags "-s -w -buildid=",
downloading the same module versions through the Go module proxy and checking them against the Go
checksum database).
EOF

# ---- 出口国家的离线库（D127）：IP2Location LITE 的数据（CC BY-SA 4.0），模块包原样、转换脚本
IPV=$(get iploc_version)
IPSUM=$(get iploc_sha256)
[[ -n $IPV && -f "$SI/iploc-$IPV.zip" ]] || { log "build.txt 里没有 iploc_version，或者 source-info 里没有它的模块包"; exit 1; }
echo "$IPSUM  $SI/iploc-$IPV.zip" | sha256sum -c --quiet - || { log "source-info 里的 iploc-$IPV.zip 和记下的 SHA-256 不一样"; exit 1; }
I="$B/ip-country-data"
mkdir -p "$I/firmware/ipcountry"
install -m 644 "$SI/iploc-$IPV.zip" "$I/github.com_phuslu_iploc@$IPV.zip"
install -m 644 "$REPO/firmware/ipcountry/convert.py" "$I/firmware/ipcountry/convert.py"
cat > "$I/SOURCES.txt" <<EOF
This site or product includes IP2Location LITE data available from https://lite.ip2location.com.

/usr/share/mask/ipcountry.bin in the image is the IP2Location LITE DB1 (IP-COUNTRY) database, IPv4
and IPv6, licensed under the Creative Commons Attribution-ShareAlike 4.0 International License
(CC BY-SA 4.0, text in THIRD_PARTY_NOTICES.txt). It was taken from the Go module
github.com/phuslu/iploc $IPV (the archive as served by the Go module proxy is included here,
sha256 $IPSUM), which republishes the IP2Location LITE data each month, and converted with
firmware/ipcountry/convert.py and "privd-gen ipdb" (privd/src/ipdb.rs in the firmware source):
neighbouring ranges with the same country are merged, IPv6 is kept per /64, and the IPv4-mapped
block is dropped (those addresses are looked up as IPv4). The converted database is licensed
under CC BY-SA 4.0 as well.
EOF

# ---- kmod-tpm-crb
K="$B/kmod-tpm-crb"
mkdir -p "$K"
cp -r "$REPO/firmware/feed" "$K/feed"
install -m 755 "$REPO/firmware/build-kmods.sh" "$K/build-kmods.sh"
KSRC=$(get kernel_source)
KHASH=$(get kernel_sha256)
if grep -q '^kmod-tpm-crb ' "$SI/manifest.txt"; then
  TPM_NOTE=""
else
  TPM_NOTE=$'This firmware image does not contain kmod-tpm-crb. The recipes and the script here are also used for AmneziaWG\n(../amneziawg).\n\n'
fi
cat > "$K/SOURCES.txt" <<EOF
${TPM_NOTE}kmod-tpm-crb: the TPM 2.0 CRB interface driver (drivers/char/tpm/tpm_crb.c of Linux $(get kernel)),
built by this project with the recipe in feed/tpm-crb and build-kmods.sh against the kernel of
OpenWrt $(get openwrt_version), using the official OpenWrt SDK. The recipe copies tpm_crb.c and tpm.h
unmodified from the kernel source below.

Linux kernel source: $KSRC
  sha256 $KHASH
  https://cdn.kernel.org/pub/linux/kernel/v6.x/$KSRC
  https://sources.openwrt.org/$KSRC
OpenWrt SDK: $(get sdk)
  sha256 $(get sdk_sha256)
  $(get openwrt_downloads)/$(get sdk)
Kernel package it is built against: $(get kmod_kernel_dep)
EOF

# ---- AmneziaWG（D137）
A="$B/amneziawg"
mkdir -p "$A"
{
  echo "kmod-amneziawg (the AmneziaWG kernel module) and amneziawg-tools (the awg program), built by this"
  echo "project from the unmodified upstream source with the recipes in ../kmod-tpm-crb/feed/amneziawg and"
  echo "../kmod-tpm-crb/feed/amneziawg-tools and ../kmod-tpm-crb/build-kmods.sh, using the official OpenWrt SDK"
  echo "$(get sdk) (sha256 $(get sdk_sha256)); the kernel module against the kernel of"
  echo "OpenWrt $(get openwrt_version) ($(get kmod_kernel_dep))."
  echo
  for k in amneziawg amneziawg_tools; do
    echo "${k//_/-} $(get "${k}_version")"
    echo "  upstream: $(get "${k}_url")"
    echo "  commit:   $(get "${k}_commit")"
    echo "  source archive made by the OpenWrt SDK (PKG_MIRROR_HASH): sha256 $(get "${k}_mirror_sha256")"
  done
} > "$A/SOURCES.txt"

# ---- OpenWrt
O="$B/openwrt"
mkdir -p "$O"
cp "$SI/feeds.conf" "$O/feeds.conf"
cp "$SI/openwrt-packages.tsv" "$O/packages.tsv"
cat > "$O/SOURCES.txt" <<EOF
OpenWrt $(get openwrt_version), source revision $(get openwrt_revision): the image is built with the official
OpenWrt Image Builder from the binary packages of this release, used unmodified (five files are modified or replaced,
see ../openwrt-modified-files/).

Image Builder: $(get imagebuilder)
  sha256 $(get imagebuilder_sha256)
  $(get openwrt_downloads)/$(get imagebuilder)
Toolchain: $(get toolchain)
  sha256 $(get toolchain_sha256)
  $(get openwrt_downloads)/$(get toolchain)
SDK: $(get sdk)
  sha256 $(get sdk_sha256)
  $(get openwrt_downloads)/$(get sdk)

Source: the OpenWrt build system and package recipes are in the git repositories listed in
feeds.conf, at the commits given after "^" (the "base" feed is the OpenWrt repository itself,
https://git.openwrt.org/openwrt/openwrt.git, mirrored at https://github.com/openwrt/openwrt).
A checkout of these commits fetches the upstream source of every package with "make download",
which checks each archive against the hash in the package recipe; the archives are mirrored at
https://sources.openwrt.org/.

packages.tsv lists every package installed in the image: name, version, license (from the package
metadata), the recipe's location in the feeds (feeds/base/<path> is package/<path> in the OpenWrt
repository), and the upstream project address.
EOF
mkdir -p "$B/openwrt-modified-files"
cp -r "$SI/modified/." "$B/openwrt-modified-files/"
cat > "$B/openwrt-modified-files/README.txt" <<EOF
Files of the OpenWrt packages netifd (lib/netifd/proto/dhcp.sh), hostapd-common (etc/init.d/wpad),
wifi-scripts (usr/share/ucode/wifi/supplicant.uc) and odhcp6c (lib/netifd/dhcpv6.script) as modified by this
project and installed in the image (firmware/build.sh, functions patch_dhcp, patch_wpad, patch_supplicant and
patch_dhcpv6). On x86-64 also lib/preinit/79_move_config of base-files, replaced by this project's version
(firmware/files/lib/preinit/79_move_config, written after the original and lib/upgrade/common.sh of the same
package); other platforms have their own replacements of base-files, written by this project
(firmware/platforms/). The original files are in the OpenWrt packages of the versions listed in ../openwrt/packages.tsv.
EOF

# ---- GRUB（刷机镜像的引导分区里，Ubuntu 的）。照 OpenWrt 的镜像和分区的平台（D153）没有 GRUB
GR="$B/grub"
if [[ -f $SI/grub.txt ]]; then
mkdir -p "$GR"
cp "$SI/grub.txt" "$GR/grub.txt"
cat > "$GR/SOURCES.txt" <<EOF
The boot area of the disk images (BIOS: boot.img and core.img; UEFI: efi/boot/bootx64.efi) holds GRUB from
Ubuntu, taken unmodified from the binary packages listed in grub.txt (lines starting with "deb": address and
sha256): core.img and bootx64.efi are assembled at build time by the grub-mkimage of the same packages from
their modules (firmware/mkab.sh lists the modules); the boot menu is firmware/grub/grub.cfg.in.
GRUB is GPL-3.0-or-later.

Corresponding source: the Ubuntu source packages grub2 (grub-common, grub-pc-bin) and grub2-unsigned
(grub-efi-amd64-bin) of the same version, listed in grub.txt (lines starting with "source"); with --fetch
they are in this directory, checked against those hashes.
EOF
fi

# ---- --fetch：能下载的都放进来
if [[ -n $FETCH ]]; then
  log "下载源代码（--fetch）"
  # fetch_modules <go version -m 的输出> <目录>：编进去的每个 Go 模块的原样 zip
  fetch_modules() {
    local mod ver n
    mkdir -p "$B/$2/modules"
    while read -r mod ver _; do
      if module_zip "$mod" "$ver" "$B/$2/modules/${mod//\//_}@$ver.zip" 2> /dev/null; then
        :
      else
        report "FAILED Go module $mod $ver ($2)"
      fi
    done < <(awk -F'\t' '$2=="dep"{print $3, $4}' "$1")
    n=$(find "$B/$2/modules" -name '*.zip' | wc -l)
    report "OK Go modules: $n of $(awk -F'\t' '$2=="dep"' "$1" | wc -l) archives in $2/modules/"
  }
  fetch_modules "$BI" mask-tunnel
  fetch_modules "$XBI" xray
  # 内核源码：先用 $OWRT 里缓存的（build-kmods.sh 下载、按 SDK 里的哈希核对过），再试两个下载地址
  k=""
  for src in "$OWRT/sdk/$KSRC" "https://cdn.kernel.org/pub/linux/kernel/v6.x/$KSRC" "https://sources.openwrt.org/$KSRC"; do
    if [[ $src == /* ]]; then
      [[ -f $src ]] && cp "$src" "$K/$KSRC.part" || continue
    else
      curl -fsSL --max-time 600 -o "$K/$KSRC.part" "$src" 2> /dev/null || { rm -f "$K/$KSRC.part"; continue; }
    fi
    if echo "$KHASH  $K/$KSRC.part" | sha256sum -c --quiet - 2> /dev/null; then
      mv "$K/$KSRC.part" "$K/$KSRC"; k=$src; break
    fi
    rm -f "$K/$KSRC.part"
  done
  [[ -n $k ]] && report "OK Linux kernel source $KSRC (from $k, sha256 checked)" \
    || report "FAILED Linux kernel source $KSRC (cache, cdn.kernel.org and sources.openwrt.org unavailable)"
  # AmneziaWG：SDK 下载缓存里的源码包（按 PKG_MIRROR_HASH 核对），没有时取 GitHub 上那个提交的 tar 包（记下 sha256）
  for k in amneziawg amneziawg-tools; do
    v=$(get "${k//-/_}_version"); c=$(get "${k//-/_}_commit"); h=$(get "${k//-/_}_mirror_sha256")
    u=$(get "${k//-/_}_url"); u=${u%.git}; f="$k-$v.tar.zst"
    if [[ -f $OWRT/sdk/$(get sdk | sed 's/\.tar\.zst$//')/dl/$f ]] \
        && echo "$h  $OWRT/sdk/$(get sdk | sed 's/\.tar\.zst$//')/dl/$f" | sha256sum -c --quiet - 2> /dev/null; then
      cp "$OWRT/sdk/$(get sdk | sed 's/\.tar\.zst$//')/dl/$f" "$A/$f"
      report "OK $k source $f (OpenWrt SDK download cache, sha256 checked)"
    elif curl -fsSL --max-time 600 -o "$A/$k-$c.tar.gz.part" "https://codeload.github.com/${u#https://github.com/}/tar.gz/$c" 2> /dev/null \
        && gzip -t "$A/$k-$c.tar.gz.part" 2> /dev/null; then
      mv "$A/$k-$c.tar.gz.part" "$A/$k-$c.tar.gz"
      report "OK $k source at $c (from github.com, sha256 $(sha256sum < "$A/$k-$c.tar.gz" | cut -d' ' -f1))"
    else
      rm -f "$A/$k-$c.tar.gz.part"; report "FAILED $k source at $c (SDK cache and github.com unavailable)"
    fi
  done
  # GRUB 的源代码包：snapshot.ubuntu.com 上的，按 sha256 核对
  while read -r kind url sum; do
    [[ $kind == source ]] || continue
    f="$GR/${url##*/}"
    if curl -fsSL --max-time 600 -o "$f.part" "$url" 2> /dev/null && echo "$sum  $f.part" | sha256sum -c --quiet - 2> /dev/null; then
      mv "$f.part" "$f"; report "OK GRUB source ${url##*/} (sha256 checked)"
    else
      rm -f "$f.part"; report "FAILED GRUB source ${url##*/} (snapshot.ubuntu.com unavailable or hash mismatch)"
    fi
  done < <(cat "$SI/grub.txt" 2> /dev/null)
  # OpenWrt 源代码在这个版本的快照：每个装进镜像的软件包都来自哪个软件源（packages.tsv 的第 4 列），就取那几个
  for feed in $(cut -f4 "$SI/openwrt-packages.tsv" | awk -F/ '$1=="feeds"{print $2}' | sort -u); do
    [[ $feed == mask ]] && continue
    line=$(awk -v f="$feed" '$1=="src-git" && ($2==f || $3==f)' "$SI/feeds.conf" | head -1)
    url=${line##* }; commit=${url##*^}; url=${url%^*}
    [[ -n $commit && $commit != "$url" ]] || { report "FAILED OpenWrt feed $feed: no commit in feeds.conf"; continue; }
    repo=${url##*/}; repo=${repo%.git}
    out="$O/openwrt-$feed-$commit.tar.gz"
    ok=""
    for src in "https://codeload.github.com/openwrt/$repo/tar.gz/$commit" \
               "https://git.openwrt.org/?p=${url#https://git.openwrt.org/};a=snapshot;h=$commit;sf=tgz"; do
      if curl -fsSL --max-time 900 -o "$out.part" "$src" 2> /dev/null && gzip -t "$out.part" 2> /dev/null; then
        mv "$out.part" "$out"; ok=$src; break
      fi
      rm -f "$out.part"
    done
    [[ -n $ok ]] && report "OK OpenWrt feed $feed at $commit (from $ok, sha256 $(sha256sum < "$out" | cut -d' ' -f1))" \
      || report "FAILED OpenWrt feed $feed at $commit (github.com and git.openwrt.org unavailable)"
  done
  printf '%s\n' "${REPORT[@]}" > "$B/FETCH-REPORT.txt"
  printf '%s\n' "${REPORT[@]}" >&2
fi

# ---- README
cat > "$B/README.txt" <<EOF
Source code of this firmware build
==================================

Firmware source revision: $COMMIT (repo_dirty=$(get repo_dirty))
OpenWrt $(get openwrt_version) ($(get openwrt_revision)), ${PLATFORM:-x86-64-generic}
mask-tunnel $SBVER (a modified version of sing-box $UPSTREAM), Go ${GOVER#go}, Linux $(get kernel)
Xray $XVER (unmodified), Go ${XGOVER#go}

THIRD_PARTY_NOTICES.txt   the notices file of this build, as installed in the image at
                          /usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt
build-info/               facts recorded by the build (versions, checksums, feed revisions,
                          Go modules, installed OpenWrt packages)
project/                  this project's own source code at the revision above (GPL-3.0-or-later),
                          a tar archive of the repository (https://github.com/lynhold/lynhold)
mask-tunnel/              see mask-tunnel/SOURCES.txt
xray/                     see xray/SOURCES.txt
ip-country-data/          see ip-country-data/SOURCES.txt (IP2Location LITE data, CC BY-SA 4.0)
kmod-tpm-crb/             see kmod-tpm-crb/SOURCES.txt
amneziawg/                see amneziawg/SOURCES.txt
openwrt/                  see openwrt/SOURCES.txt
openwrt-modified-files/   OpenWrt files modified by this project, as installed in the image
$( [[ -n $FETCH ]] && echo "FETCH-REPORT.txt          what was downloaded into this bundle, and what could not be" )
EOF

# ---- tar（同样的内容、同样的字节）
EPOCH=$(get source_date_epoch)
tar --sort=name --mtime="@${EPOCH:-0}" --owner=0 --group=0 --numeric-owner --mode='go-w' \
  -C "$DEST" -cf "$B.tar" "$NAME"
log "$B（$(du -sh "$B" | cut -f1)），$B.tar"
exit $FAILED
