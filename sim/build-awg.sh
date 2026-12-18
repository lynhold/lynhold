#!/usr/bin/env bash
# 虚拟机测试用的 AmneziaWG 服务端（D137，L8）：amneziawg-go（用户态的实现，在 VPS-A 的网络命名空间里当服务端）和
# 配置程序 awg（在宿主上用，给服务端写配置、生成密钥）。只给测试的"外部世界"用，不进固件：固件里的 kmod-amneziawg、
# awg 由 firmware/build-kmods.sh 用 OpenWrt 的 SDK 编。宿主的内核没有 AmneziaWG，所以服务端用用户态的实现。
#
# 用法：sim/build-awg.sh
# 输出：sim/bin/amneziawg-go、sim/bin/awg
# 依赖：Go（GOTOOLCHAIN=auto 时会自动下载 amneziawg-go 要求的 Go 版本）、能访问 Go 模块代理和 github.com、cc 和 make。
# 版本固定：amneziawg-go 按发布标签（Go 模块代理按 go.sum 的校验和核对），awg 按提交（git 按提交的哈希核对），
# 和固件里的 amneziawg-tools 是同一个提交（firmware/feed/amneziawg-tools/Makefile）
set -euo pipefail

GO_VERSION="v3.1.20261116"
TOOLS_COMMIT="ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"
SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SIM_DIR/.." && pwd)"
BIN="$SIM_DIR/bin"
WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

grep -qx "PKG_SOURCE_VERSION:=$TOOLS_COMMIT" "$REPO/firmware/feed/amneziawg-tools/Makefile" \
  || { echo "awg 的提交和固件里的 amneziawg-tools 不一样（firmware/feed/amneziawg-tools/Makefile）" >&2; exit 1; }

export GOTOOLCHAIN=auto GOFLAGS=-mod=mod GOPATH="${GOPATH:-$(go env GOPATH)}" CGO_ENABLED=0 GOBIN="$WORK/bin"
go install -trimpath -ldflags "-s -w" "github.com/amnezia-vpn/amneziawg-go/v3@$GO_VERSION"

git init -q "$WORK/tools"
git -C "$WORK/tools" fetch -q --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git "$TOOLS_COMMIT"
git -C "$WORK/tools" checkout -q FETCH_HEAD
[[ $(git -C "$WORK/tools" rev-parse HEAD) == "$TOOLS_COMMIT" ]]
make -s -C "$WORK/tools/src" wg > /dev/null

mkdir -p "$BIN"
install -m 755 "$WORK/bin/amneziawg-go" "$BIN/amneziawg-go"
install -m 755 "$WORK/tools/src/wg" "$BIN/awg"
"$BIN/awg" --version
