#!/usr/bin/env bash
# 模拟环境用的 privparse（D88）：静态链接，沙箱里只有它自己、没有解释器和库。带默认特性（测试钩子，
# `privparse --sandbox-probe`），和固件一样按 release 编（Cargo.toml 的 sim-static profile）。
#
#   sim/build-privparse.sh        # 输出 target/sim/privparse（sim/sim.sh 默认用它）
#
# 编的是本机的架构（沙箱的白名单按架构分开，要在真的架构上跑）。Rust 的 musl 目标和固件一样：libc 是 Rust 自己带的
# 那份 musl，两种架构都是，白名单跟着它走。要另外找编译器的只有 C 代码（ring）：
# - x86_64：和固件同一个做法，用 OpenWrt 的工具链（firmware/build.sh 的 build_bins）。工具链在 $OWRT（默认 /root/owrt）；
#   没有时先运行 `firmware/build.sh fetch-toolchain`（下载约 77 MB，按官方 sha256sums 校验）
# - aarch64：OpenWrt 的工具链只有能在 x86-64 上运行的，在 arm64 的机器上用不了，用 musl-gcc（Ubuntu 的 musl-tools）：
#   本机的 gcc 加 musl 的头文件
#
# 不退回静态链接的 glibc：它的启动代码和线程比 musl 多用 openat、readlinkat、prlimit64、rseq、set_robust_list、
# sched_getaffinity、madvise，在设备的白名单下被沙箱终止；为它放宽白名单就和设备上的不一样了（DESIGN.md §11.5）。
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OWRT="${OWRT:-/root/owrt}"
VER=$(sed -n 's/^VER="\${OWRT_VERSION:-\(.*\)}"$/\1/p' "$REPO/firmware/build.sh")
OUT="$REPO/target/sim"
log() { printf '[build-privparse] %s\n' "$*" >&2; }

arch=$(uname -m)
target="$arch-unknown-linux-musl"
case "$arch" in
  x86_64)
    tc=$(ls -d "$OWRT"/openwrt-toolchain-"$VER"-x86-64_gcc-*_musl.Linux-x86_64/toolchain-x86_64_gcc-*_musl 2>/dev/null | head -1 || true)
    [[ -n $tc && -x $tc/bin/x86_64-openwrt-linux-musl-gcc ]] || {
      log "找不到 OpenWrt $VER 的工具链（$OWRT）：先运行 firmware/build.sh fetch-toolchain"; exit 1; }
    from="OpenWrt 工具链 $tc"
    export STAGING_DIR="$tc/.." CC_x86_64_unknown_linux_musl="$tc/bin/x86_64-openwrt-linux-musl-gcc" \
      AR_x86_64_unknown_linux_musl="$tc/bin/x86_64-openwrt-linux-musl-ar" ;;
  aarch64)
    command -v musl-gcc > /dev/null || { log "没有 musl-gcc：先装 musl-tools"; exit 1; }
    from="musl-gcc"
    export CC_aarch64_unknown_linux_musl=musl-gcc AR_aarch64_unknown_linux_musl=ar ;;
  *) log "不支持的架构：$arch（只有 x86_64、aarch64）"; exit 1 ;;
esac
# 在仓库里查：rust-toolchain.toml 定的那个工具链
cd "$REPO"
grep -qx "$target" <<<"$(rustup target list --installed 2>/dev/null || true)" || {
  log "没有 Rust 的 $target 目标：先运行 rustup target add $target"; exit 1; }
log "$arch，musl 静态链接（$from）"
cargo build --profile sim-static --target "$target" -p privd --bin privparse
bin="$REPO/target/$target/sim-static/privparse"
# 静态链接：没有 PT_INTERP（沙箱里没有解释器）
python3 -I - "$bin" <<'PY'
import struct, sys
with open(sys.argv[1], "rb") as f:
    h = f.read(64)
    assert h[:4] == b"\x7fELF" and h[4] == 2, "不是 64 位 ELF"
    phoff, = struct.unpack_from("<Q", h, 32)
    phentsize, phnum = struct.unpack_from("<HH", h, 54)
    f.seek(phoff)
    for _ in range(phnum):
        if struct.unpack_from("<I", f.read(phentsize))[0] == 3:
            sys.exit(f"{sys.argv[1]} 是动态链接的（有 PT_INTERP）")
PY
install -d "$OUT"
install -m 755 "$bin" "$OUT/privparse"
log "$OUT/privparse（musl，静态链接）"
