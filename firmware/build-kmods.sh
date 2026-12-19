#!/usr/bin/env bash
# 发行版里没有、镜像又需要的内核模块软件包（DESIGN.md §14、D82）：用 OpenWrt 官方 SDK 对着发行版那个内核编。
# 现在有：kmod-tpm-crb（firmware/feed/tpm-crb）、kmod-amneziawg 和它的配置程序 amneziawg-tools
# （firmware/feed/amneziawg*，D137）。编哪几个模块由平台定（firmware/platforms/ 的 PLATFORM_KMODS，D153）。
#
#   firmware/build-kmods.sh        # 编好的 .apk 放在 $OWRT/kmods/<发行版>-<配方哈希>/，最后一行输出这个目录
#
#   PLATFORM=<名字>（默认 x86-64-generic）：给哪个平台编。不是 x86-64 的平台，$OWRT 默认是 /root/owrt/<target>
#
# 由 firmware/build.sh 调用。需要：能访问 downloads.openwrt.org（SDK）和 cdn.kernel.org 或 sources.openwrt.org
# （内核源码），以及 SDK 的构建依赖（rsync 等）。
# - SDK 按官方 sha256sums 校验；内核源码按 SDK 里记的 LINUX_KERNEL_HASH 校验（和发行版内核是同一个 tar 包）
# - 输出目录名里有发行版版本和配方（firmware/feed/、本脚本）的哈希：换了发行版或改了配方，就重新编，不会拿旧的凑合。
#   目录里还记着它是对着哪个内核包（版本~哈希）编的，firmware/build.sh 用之前再和 Image Builder 的内核包核对一遍；
#   也留着 SDK 里记内核版本和哈希的文件（kernel-6.12）和 SDK 的软件源（feeds.conf），firmware/build.sh 写进
#   source-info。直接用编好的时候不下载、不解开 SDK，所以这些要和 .apk 放在一起
# - 发行版自己开始提供这个模块（内核配置里打开了 CONFIG_TCG_CRB）、或者 OpenWrt 的内核补丁碰了 drivers/char/tpm 时，
#   直接报错停下：那时该删掉这个配方、改用发行版的软件包，或者先看清补丁
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 默认和 firmware/build.sh 同一个 OpenWrt 版本（只写在那里）
owrt_default=$(sed -n 's/^VER="\${OWRT_VERSION:-\(.*\)}"$/\1/p' "$REPO/firmware/build.sh")
VER="${OWRT_VERSION:-$owrt_default}"
[[ -n $VER ]] || { echo "firmware/build.sh 里找不到 OpenWrt 版本" >&2; exit 1; }
PLATFORM="${PLATFORM:-x86-64-generic}"
# shellcheck source=/dev/null
. "$REPO/firmware/platforms/$PLATFORM.sh"
OWRT_TAG="${OWRT_TARGET/\//-}"
OWRT="${OWRT:-/root/owrt$([[ $PLATFORM == x86-64-generic ]] || echo "/$OWRT_TAG")}"
BASE="https://downloads.openwrt.org/releases/$VER/targets/$OWRT_TARGET"
SDK_NAME="openwrt-sdk-$VER-${OWRT_TAG}_gcc-14.3.0_musl.Linux-x86_64"
# 和 SDK 的 tar 包分开放：CI 缓存 $OWRT/*.tar.zst（Image Builder、工具链）时不把 SDK 带进去
SDK_DIR="$OWRT/sdk"
KMODS="$PLATFORM_KMODS"
# 不是内核模块的软件包
PKGS="amneziawg-tools"

log() { printf '[kmods] %s\n' "$*" >&2; }

# 配方的哈希：feed 里的所有文件、本脚本和这个平台要编的模块
recipe_hash() {
  (cd "$REPO" && find firmware/feed firmware/build-kmods.sh -type f -print0 | sort -z | xargs -0 sha256sum
    echo "$OWRT_TARGET $KMODS") \
    | sha256sum | cut -c1-16
}

OUT="$OWRT/kmods/$VER-$(recipe_hash)"
if [[ -f $OUT/.done && -f $OUT/kernel-6.12 && -f $OUT/feeds.conf ]]; then
  log "用已经编好的：$OUT（$(cat "$OUT/kernel-dep")）"
  echo "$OUT"
  exit 0
fi

fetch_sdk() {
  mkdir -p "$SDK_DIR"
  cd "$SDK_DIR"
  [[ -f sha256sums ]] || curl -fsS -O "$BASE/sha256sums"
  local f="$SDK_NAME.tar.zst"
  [[ -f $f ]] || { log "下载 $f"; curl -fsS -O "$BASE/$f"; }
  grep " \*\?$f\$" sha256sums | sha256sum -c --quiet -
  # 每次从 tar 包解一份干净的：SDK 里编过的东西、旧的配置都不留
  rm -rf "$SDK_NAME"
  tar --zstd -xf "$f"
}

# 内核源码：和发行版内核同一个 tar 包，哈希用 SDK 里记的
fetch_kernel_source() {
  local sdk=$1 kver hash f
  kver=$(sed -n 's/^LINUX_VERSION-6\.12 = //p' "$sdk/target/linux/generic/kernel-6.12")
  [[ -n $kver ]] || { log "SDK 里找不到内核版本（target/linux/generic/kernel-6.12）"; exit 1; }
  KVER="6.12$kver"
  # 只有 kmod-tpm-crb 的配方要内核源码（取 tpm_crb.c、tpm.h）；别的模块只要 SDK 里编好的内核目录
  [[ " $KMODS " == *" tpm-crb "* ]] || return 0
  hash=$(sed -n "s/^LINUX_KERNEL_HASH-$KVER = //p" "$sdk/target/linux/generic/kernel-6.12")
  f="linux-$KVER.tar.xz"
  if [[ ! -f $SDK_DIR/$f ]] || ! echo "$hash  $SDK_DIR/$f" | sha256sum -c --quiet - 2>/dev/null; then
    log "下载 $f"
    curl -fsSL -o "$SDK_DIR/$f.part" "https://cdn.kernel.org/pub/linux/kernel/v6.x/$f" \
      || curl -fsSL -o "$SDK_DIR/$f.part" "https://sources.openwrt.org/$f"
    mv "$SDK_DIR/$f.part" "$SDK_DIR/$f"
  fi
  echo "$hash  $SDK_DIR/$f" | sha256sum -c --quiet - || { log "$f 的哈希和 SDK 里记的不一样"; exit 1; }
  cp "$SDK_DIR/$f" "$sdk/dl/"
}

# 发行版的内核没有打开 CRB（打开了就该用发行版的软件包），OpenWrt 的补丁也不碰 TPM 驱动
check_kernel() {
  local sdk=$1 kdir
  [[ " $KMODS " == *" tpm-crb "* ]] || return 0
  kdir=$(ls -d "$sdk/build_dir/target-${PKG_ARCH}_musl/$KERNEL_DIR/linux-$KVER")
  grep -qx '# CONFIG_TCG_CRB is not set' "$kdir/.config" \
    || { log "发行版的内核已经配置了 CONFIG_TCG_CRB：删掉 firmware/feed/tpm-crb，改用发行版的 kmod-tpm-crb"; exit 1; }
  grep -qx 'CONFIG_TCG_TPM=m' "$kdir/.config" || { log "发行版的 TPM 核心不是模块（CONFIG_TCG_TPM），检查 kmod-tpm"; exit 1; }
  if grep -rlE '^\+\+\+ .*drivers/char/tpm/|^\+\+\+ .*include/linux/tpm' "$sdk"/target/linux/generic/*-6.12 \
      "$sdk/target/linux/${OWRT_TARGET%/*}/patches-6.12" 2>/dev/null; then
    log "OpenWrt 的内核补丁改了 TPM 驱动（上面列出的文件）：tpm_crb.c 要按补丁后的源码编，先看清再改配方"
    exit 1
  fi
}

# 编译失败时打印 make 的摘要，再打印 OpenWrt 最后写的几份分步日志（BUILD_LOG=1 时在 logs/ 下）：make 的摘要里没有
# 编译器的报错，CI 上只看得到运行日志
show_failure() {
  local sdk=$1 name=$2 f
  tail -30 "$sdk/build-$name.log" >&2
  find "$sdk/logs" -type f -name '*.txt' -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -3 | cut -d' ' -f2- |
    while read -r f; do log "${f#"$sdk"/}（最后 80 行）"; tail -80 "$f" >&2; done
}

build() {
  local sdk=$1
  cd "$sdk"
  # src-cpy：复制进 SDK（软件包的 origin 记的是 SDK 里的相对路径，不是这台机器上仓库的路径）
  echo "src-cpy mask $REPO/firmware/feed" > feeds.conf
  ./scripts/feeds update mask > /dev/null
  ./scripts/feeds install -p mask -a > /dev/null 2>&1
  # 只编要的模块：默认配置会把所有内核模块都编一遍
  printf '%s\n' '# CONFIG_ALL is not set' '# CONFIG_ALL_KMODS is not set' '# CONFIG_ALL_NONSHARED is not set' \
    $(for k in $KMODS; do echo "CONFIG_PACKAGE_kmod-$k=m"; done) $(for p in $PKGS; do echo "CONFIG_PACKAGE_$p=m"; done) > .config
  make defconfig > /dev/null
  # 先单独下载源码。SDK 从 git 克隆打源码包时先用 tar 解开 git archive 的输出（664），普通用户（CI、OpenWrt 的构建机）
  # 按 umask 解成 644，root 会保留 664，打出来的包和 PKG_MIRROR_HASH 就对不上。从 GitHub 取归档的那条路本来就用
  # --no-same-permissions；这里让克隆的那条路也这样（SDK 的顶层 make 不传环境里的 TAR_OPTIONS，只能换 TAR）
  local x
  for x in $KMODS $PKGS; do
    make "package/$x/download" TAR="tar --no-same-permissions" BUILD_LOG=1 > "$sdk/build-$x-download.log" 2>&1 \
      || { show_failure "$sdk" "$x-download"; exit 1; }
  done
  for k in $KMODS; do
    grep -qx "CONFIG_PACKAGE_kmod-$k=m" .config || { log "配置里没有 kmod-$k"; exit 1; }
    log "编译 kmod-$k（OpenWrt SDK $VER，内核 $KVER）"
    make "package/$k/compile" -j"$(nproc)" BUILD_LOG=1 > "$sdk/build-$k.log" 2>&1 || { show_failure "$sdk" "$k"; exit 1; }
  done
  for p in $PKGS; do
    grep -qx "CONFIG_PACKAGE_$p=m" .config || { log "配置里没有 $p"; exit 1; }
    log "编译 $p"
    make "package/$p/compile" -j"$(nproc)" BUILD_LOG=1 > "$sdk/build-$p.log" 2>&1 || { show_failure "$sdk" "$p"; exit 1; }
  done
}

main() {
  fetch_sdk
  local sdk="$SDK_DIR/$SDK_NAME"
  fetch_kernel_source "$sdk"
  check_kernel "$sdk"
  build "$sdk"
  local tmp="$OUT.tmp" apkb="$sdk/staging_dir/host/bin/apk" dep=""
  rm -rf "$tmp" && mkdir -p "$tmp"
  for k in $KMODS; do
    cp "$sdk/bin/targets/$OWRT_TARGET"/packages/kmod-"$k"-[0-9]*.apk "$tmp/"
  done
  for p in $PKGS; do
    cp "$sdk/bin/packages/$PKG_ARCH"/mask/"$p"-[0-9]*.apk "$tmp/"
  done
  # 记下对着哪个内核包编的（软件包的依赖里写着 kernel=版本~哈希）
  dep=$("$apkb" adbdump "$tmp"/kmod-*.apk 2>/dev/null | sed -n 's/^ *- \(kernel=[^ ]*\)$/\1/p' | sort -u)
  [[ $(wc -w <<< "$dep") == 1 ]] || { log "从软件包里读不出唯一的内核依赖：'$dep'"; exit 1; }
  echo "$dep" > "$tmp/kernel-dep"
  cp "$sdk/target/linux/generic/kernel-6.12" "$tmp/kernel-6.12"
  cp "$sdk/feeds.conf.default" "$tmp/feeds.conf"
  touch "$tmp/.done"
  rm -rf "$OUT" && mv "$tmp" "$OUT"
  log "编好了：$OUT（$dep）"
  echo "$OUT"
}

main "$@"
