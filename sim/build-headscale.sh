#!/usr/bin/env bash
# 编译模拟环境用的 Headscale（自建的 Tailscale 协调服务器，带内置的 DERP 和 STUN；D86，T1），输出到 sim/bin/headscale。
#
# 只给模拟环境和虚拟机测试的"外部世界"用（sim/sim.sh 的 start_tailscale_world），不进固件。
# 版本固定；纯 Go 编译（CGO_ENABLED=0，用纯 Go 的 sqlite），不依赖系统的库。
#
# 用法：sim/build-headscale.sh [版本，默认 0.29.7]
# 环境变量：OUT 输出路径（默认 sim/bin/headscale）
# 依赖：Go（GOTOOLCHAIN=auto 时会自动下载 Headscale 要求的 Go 版本）、能访问 Go 模块代理。
set -euo pipefail

VERSION="${1:-0.29.7}"
SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${OUT:-$SIM_DIR/bin/headscale}"
WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT
export GOTOOLCHAIN=auto GOFLAGS=-mod=mod GOPATH="${GOPATH:-$(go env GOPATH)}" CGO_ENABLED=0 GOBIN="$WORK/bin"

go install -trimpath -ldflags "-s -w" "github.com/juanfont/headscale/cmd/headscale@v$VERSION"
mkdir -p "$(dirname "$OUT")"
install -m 755 "$WORK/bin/headscale" "$OUT"
"$OUT" version 2>/dev/null | head -1 || true
