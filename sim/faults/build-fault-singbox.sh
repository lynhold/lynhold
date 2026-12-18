#!/usr/bin/env bash
# 编一个故意出错的隧道程序 mask-tunnel（故障注入），只给一次性的手工核对用（sim/README.md 的"故障注入"）。
#
# 用法：sim/faults/build-fault-singbox.sh <故障补丁> <输出路径>
#   例：sim/faults/build-fault-singbox.sh sim/faults/gso-enable-fail.patch target/faults/mask-tunnel-gso-fail
#   （输出的位置要让引擎用户 uid 1001 读得到：target/ 不进版本库、目录是 0755）
#
# 做法：把 sim/build-singbox.sh 和五个正式补丁原样拷进一个临时目录，在打完默认网卡的那个 sing-tun 补丁以后多打这一个，
# 输出到给定的路径（另外两个 -next、-unpatched 也在那里，用不上）。sim/build-singbox.sh、firmware/build.sh
# 都不会打这里的补丁；输出不要放进 sim/bin，也不要发布。
set -euo pipefail

[[ $# -eq 2 ]] || { echo "用法：$0 <故障补丁> <输出路径>" >&2; exit 2; }
FAULT="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$(dirname "$2")"
# 换成绝对路径：sim/build-singbox.sh 先进它自己的临时目录才用 OUT
OUT_PATH="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
case "$OUT_PATH" in
  "$SIM_DIR/bin/"*) echo "故障版不能放进 sim/bin" >&2; exit 2 ;;
esac
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp "$SIM_DIR/build-singbox.sh" "$SIM_DIR"/*.patch "$TMP/"
cp "$FAULT" "$TMP/fault.patch.inject"
# 默认网卡的那个 sing-tun 补丁打完以后再打故障补丁（同样不许模糊匹配；它和后面选源端口的补丁改的不是同一个文件）
grep -q '^apply sing-tun "$SIM_DIR/sing-tun-default-route-table.patch"$' "$TMP/build-singbox.sh"
sed -i 's|^apply sing-tun "$SIM_DIR/sing-tun-default-route-table.patch"$|&\napply sing-tun "$SIM_DIR/fault.patch.inject"|' \
  "$TMP/build-singbox.sh"
OUT="$OUT_PATH" bash "$TMP/build-singbox.sh"
