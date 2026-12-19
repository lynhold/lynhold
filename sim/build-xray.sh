#!/usr/bin/env bash
# 编译模拟环境和固件用的 Xray（D124，DESIGN.md §9"Xray 插件的做法"）：Xray-core v26.12.31，原样的上游源码，不打补丁。
# 输出到 sim/bin/xray。
#
# 按上游发布标签 v26.12.31 指向的提交编（COMMIT）：Xray 从 26.4 起只打 vYY.M.D 的发布标签、不再打 Go 模块的 v1.x 标签，
# Go 模块代理上只能按提交取，版本是伪版本（MODULE），内容由 Go 的校验和数据库核对。
# 标签和提交对不对、上游有没有更新的版本，由 tools/upstream/check.py 的 xray 一项核对（D98）。
#
# 编法：一个只有 go.mod 的外层模块（mask/xray-build）引用 Xray-core 的这个提交，编它的 main 包。Xray-core 的源码不动；
# 编进去的模块版本按它的 go.mod 定，只有 BUMPS 里的换成有安全修复的版本（只升不降，和 sim/build-singbox.sh 一样；
# Xray 的新版本自己带上同样或更新的版本以后从列表里删掉）。程序的编译信息（go version -m）里，主模块（mod 那一行）是
# main 包所在的 Xray-core，带着伪版本和校验和，外层模块不出现：许可声明、源代码包、check.py 都按这一行认它。
#
# 用和隧道程序同一版的 Go（GO_TOOLCHAIN，默认 go1.27.5，和 sim/build-singbox.sh 一样锁定：发布的程序必须用还有
# 安全修复的 Go 系列）。完全静态（CGO_ENABLED=0），-trimpath，去掉符号和 build id，同一份源码编出来一样。
#
# 另外编一个 v25.12.8（模块 v1.251208.0）到 sim/bin/xray-old：只给模拟环境做 mKCP 旧写法（header、seed）的服务端，
# 核对导入时换算成 finalmask 以后和旧服务端互通。固件不带它。
#
# 用法：sim/build-xray.sh
# 环境变量：OUT 输出路径（默认 sim/bin/xray）；OLD_OUT（默认 $OUT-old，空字符串表示不编旧版本）；
#   GOARCH=arm64 RUN=qemu-aarch64-static OLD_OUT="" 在 x86-64 上编 arm64 的（固件用，D153）：RUN 是运行编好的程序的命令
# 依赖：Go 1.21 以上（用来下载锁定的工具链）、能访问 Go 模块代理。
set -euo pipefail

VERSION="26.12.31"
COMMIT="b1ed35bdafa1625a8764fe8df95009fc66df0841"
MODULE="v1.260327.1-0.20261231044821-b1ed35bdafa1"
# 安全修复的模块版本（D98）：Xray 用得到、它锁定的版本有已经修复的漏洞时换成修好的版本。用不到的代码里的漏洞写进
# tools/upstream/reviewed.toml（名字前面加 xray:）
# 现在是空的：v26.12.31 自己带着 klauspost/compress 1.20.4（以前要换的 GO-2026-6865 在 1.20.2 修好）
BUMPS=()
OLD_VERSION="25.12.8"
OLD_MODULE="v1.251208.0"
GO_TOOLCHAIN="${GO_TOOLCHAIN:-go1.27.5}"
SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$SIM_DIR/bin/xray}"
OLD_OUT="${OLD_OUT-$OUT-old}"
WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT
export GOTOOLCHAIN="$GO_TOOLCHAIN" GOFLAGS=-mod=mod GOPATH="${GOPATH:-$(go env GOPATH)}" CGO_ENABLED=0

check_version() {  # check_version <程序> <报的版本>
  # 报的版本必须是要的那个（第一行 "Xray <版本> (...)"；整段读进来再取，pipefail 下 head 会让程序碰上 SIGPIPE）
  local v
  v=$(${RUN:-} "$1" version)
  [[ ${v%%$'\n'*} == "Xray $2 "* ]] || { echo "$1 报的版本不是 $2：${v%%$'\n'*}" >&2; exit 1; }
  echo "${v%%$'\n'*}"
}

# 发布用的：外层模块引用 Xray-core 的提交，加上 BUMPS
B="$WORK/build"
mkdir -p "$B"
printf 'module mask/xray-build\n\ngo 1.27\n' > "$B/go.mod"
(cd "$B" && go get "github.com/xtls/xray-core/main@$COMMIT")
got=$(cd "$B" && go list -m -f '{{.Version}}' github.com/xtls/xray-core)
[[ $got == "$MODULE" ]] || { echo "Xray-core 的提交 $COMMIT 在 Go 模块代理上是 $got，不是 $MODULE" >&2; exit 1; }
want=()
for b in "${BUMPS[@]}"; do
  mod=${b%@*} ver=${b#*@}
  cur=$(cd "$B" && go list -m -f '{{.Version}}' "$mod")
  # sort -V 读完全部输入再输出，sed 也读完全部输入（pipefail 下不会有 SIGPIPE）
  if [[ $(printf '%s\n%s\n' "${cur#v}" "${ver#v}" | sort -V | sed -n 1p) == "${ver#v}" ]]; then
    echo "模块 $mod 已经是 $cur（要求至少 $ver），不用换" >&2
  else
    want+=("$b")
  fi
done
if ((${#want[@]})); then
  cp "$B/go.mod" "$WORK/go.mod.orig"
  (cd "$B" && go get "${want[@]}")
  diff -u "$WORK/go.mod.orig" "$B/go.mod" || true
fi
# Xray-core 本身不能被换掉
got=$(cd "$B" && go list -m -f '{{.Version}} {{.Replace}}' github.com/xtls/xray-core)
[[ $got == "$MODULE <nil>" ]] || { echo "换了模块以后 Xray-core 变成了 $got" >&2; exit 1; }
mkdir -p "$(dirname "$OUT")"
(cd "$B" && go build -trimpath -ldflags "-s -w -buildid=" -o "$OUT" github.com/xtls/xray-core/main)
check_version "$OUT" "$VERSION"

# 模拟环境的旧服务端：上游原样，按模块版本编
if [[ -n "$OLD_OUT" ]]; then
  mkdir -p "$WORK/old"
  GOBIN="$WORK/old" go install -trimpath -ldflags "-s -w -buildid=" "github.com/xtls/xray-core/main@$OLD_MODULE"
  mkdir -p "$(dirname "$OLD_OUT")"
  install -m 0755 "$WORK/old/main" "$OLD_OUT"
  check_version "$OLD_OUT" "$OLD_VERSION"
fi
