#!/usr/bin/env bash
# 用上游 sing-box 的源码编译模拟环境和固件用的隧道程序 mask-tunnel（打上下面六个补丁），输出到 sim/bin/mask-tunnel。
# 改过的版本不用 sing-box 这个名字（D95：sing-box 的 LICENSE 在 GPL-3.0-or-later 之外要求衍生作品不用它的名字）。
#
# - sing-box-name.patch（sing-box 本身，D95）：程序自称 mask-tunnel：命令行的命令名和帮助、`version` 的第一行
#   （"mask-tunnel version 1.14.13-mask"，privd 只认这个开头）、启动和退出的日志、Clash API 的 /version；Tailscale
#   端点报给协调服务器和别的节点的版本（Hostinfo.IPNVersion）只写 Tailscale 自己的版本号，原来是
#   "1.102.1-0-(sing-box 1.14.4-mask)"。只改名字，不改行为；Go 模块路径（github.com/sagernet/...）不改
#
# 下面五个补丁改的是功能（都很小，打算提交给上游；发布的引擎必须带着它们，DESIGN.md §14.1、D86）：
# - sing-box-resolve-off-read-loop.patch（sing-box 本身）：新连接（或新的 UDP 流）的第一个包在读 TUN 的循环里当场
#   判定路由（PreMatch）。目标是名字、又走到 resolve 规则（最后一跳是三层端点的线路，privd 生成的）时，上游在这个循环里
#   同步解析，解析完才读下一个包：一次没有回答的解析让所有客户端停住，最长到 DNS 超时（约 10 秒，docs/sim-findings.md
#   发现 89）。现在这样的连接交给按连接处理的那条路（和 sniff 遇到 TCP 时一样），在连接自己的 goroutine 里解析；
#   目标是地址的照旧按流转发
# - sing-tun-preconfigured.patch（sing-tun）：TUN 网卡由 root 预先建好、配好时，sing-box 不再需要 CAP_NET_ADMIN
#   （见 docs/sim-findings.md 发现 1）；这时如果开了 GSO（配置里有 WireGuard、Tailscale 这类按流处理的端点时
#   sing-box 自己打开），照样启用 virtio-net 头的处理，否则从网卡读到的每个包都解析错（docs/sim-findings.md 发现 27）；
#   没开就清掉以前留下的 offload。这两步失败时引擎启动失败（不留下一个用不了的引擎）
# - sing-tun-default-route-table.patch（sing-tun）：主路由表里没有默认路由时，再到环境变量 SING_TUN_DEFAULT_ROUTE_TABLE
#   指定的那张表里找"默认网卡"（privd 给引擎设成 uplink 表）。没有这个变量时和上游完全一样；只是认出默认网卡，
#   不加、不改任何路由和规则。没有默认网卡时 sing-box 把网络当成断了，WireGuard 端点一直是 down 的（发现 27）
# - sing-tun-flow-nat-ports.patch（sing-tun）：经 WireGuard、Tailscale 端点按"流"转发的 TCP 连接，源端口要换成一个"选择器"。
#   原来选择器每次引擎启动都从 49153 数起，新连接用上前一个引擎几秒前刚用过的四元组，对端（例如 sing-box 自己的
#   WireGuard 端点）还在 TIME_WAIT 里、不回应 SYN（发现 28）。现在 TCP 的选择器在 49152–65535 里均匀随机地取
#   （crypto/rand），不看手机的源端口、不看时钟、不留跨引擎的状态；去同一个服务器和端口时，刚放掉的 2 分钟内
#   不再给别的连接；全部占着时照原来的规则。记着"刚放掉"的表清理过期条目时整个重建（和上游 sing-tun 给流表缩容的
#   做法一样：Go 的 map 删了条目也不还内存，一阵连接高峰以后会一直占着）。UDP、ICMP 不变。补丁带着选择器的测试（flow_nat_selector_test.go），
#   下面编译之前先跑，不过就不编
# - tailscale-derp-detour.patch（sing-box 用的 Tailscale 分支）：连 DERP 中继也用端点自己的拨号器（它的 detour），
#   和连协调服务器一样；原来总是直连，Tailscale 节点放在别的第一跳后面时 DERP 绕过了前一跳（D86）
# 补丁打不上（哪怕只是要模糊匹配）就编译失败，不会悄悄编出一个没打补丁的引擎。
#
# 用法：sim/build-singbox.sh [上游 sing-box 的版本，默认 1.14.13]
# 环境变量：OUT 输出路径（默认 sim/bin/mask-tunnel）；CGO_ENABLED=0 编译完全静态的版本（给 OpenWrt 用）；
#   GOARCH=arm64 RUN=qemu-aarch64-static 在 x86-64 上编 arm64 的（固件用，D153）：RUN 是运行编好的程序的命令，
#   选择器的测试和"自称 mask-tunnel"的核对照样用那个架构的程序跑
#
# 另外两个只给引擎升级的测试用（§14.1、D84；测试里签名、发布它们）：
# - $OUT-next：同一份代码，版本写成 <版本>-mask.next（"新版本"）。只是重新链接，很快
# - $OUT-unpatched：只打了改名的补丁（sing-box-name.patch），五个功能补丁一个都没打（<版本>-unpatched）。没有
#   CAP_NET_ADMIN 时用不了预先建好的 TUN，升级时必须被认出来（报的名字和别的版本一样，privd 靠试运行认出它）
# 依赖：Go 1.21 以上（用来下载下面锁定的工具链）、能访问 Go 模块代理。
# 编译用的 Go 锁定在 GO_TOOLCHAIN（默认 go1.27.5）：发布的引擎必须用还有安全修复的 Go 系列（Go 只修最近两个系列），
# 不跟着 sing-box 的 go.mod 自动选（那是它要求的最低版本，D98 的第一次运行发现引擎用的 Go 1.25 已经没有安全修复）。
# 换 Go 版本时改这里，跑全部验收；tools/upstream/check.py 每天检查它还在不在安全维护范围
set -euo pipefail

VERSION="${1:-1.14.13}"
GO_TOOLCHAIN="${GO_TOOLCHAIN:-go1.27.5}"
SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT
export GOTOOLCHAIN="$GO_TOOLCHAIN" GOFLAGS=-mod=mod GOPATH="${GOPATH:-$(go env GOPATH)}"
# with_gvisor：WireGuard endpoint 的用户态模式需要（TUN 本身仍用 system 栈）
# with_tailscale：Tailscale / Headscale 节点（D83、D86，T1）；它和上游的发布版一样要 badlinkname、
# tfogo_checklinkname0 两个标签和链接参数 -checklinkname=0（sing-box 的 release/DEFAULT_BUILD_TAGS、release/LDFLAGS）
# ts_omit_peerapiserver：Tailscale 的 peerapi 服务端整个不编进去（D86）。它在 tailnet 地址上给同一个用户的别的节点
# 提供 Taildrop 收文件、出口节点的 DNS 代理、调试信息这些服务，在引擎的路由规则之前就处理掉了，最后那条"拒绝"管不到它；
# 在 netstack 模式下它还在设备上开一个监听所有地址的真套接字。路由器上不该有任何对 tailnet 开放的服务
# with_openvpn、with_openconnect：OpenVPN、OpenConnect 客户端端点（L9，D121；上游的发布版默认就带着这两个标签）。
# 没有它们时配置里的 openvpn-client、openconnect 端点在启动时报"not included in this build"
# http2legacy：用 Go 1.27 编 sing-box 1.14 时，上游要求带上它（1.14.10 起写进了上游发布版的标签和编译说明）：HTTP/2
# 客户端（DoH、HTTP 和 gRPC 传输）用 golang.org/x/net/http2 自己的实现，不用 Go 1.27 标准库里的新实现，保持连接复用和
# 重置的行为。这时 x/net 的漏洞修复直接起作用（下面 BUMPS 里的 x/net）
TAGS="with_quic,with_utls,with_wireguard,with_gvisor,with_clash_api,with_tailscale,with_openvpn,with_openconnect,http2legacy,badlinkname,tfogo_checklinkname0,ts_omit_peerapiserver"

cd "$WORK"
go mod download -json "github.com/sagernet/sing-box@v$VERSION" > sb.json
SB_DIR=$(python3 -c 'import json,sys; print(json.load(open("sb.json"))["Dir"])')
TUN_VER=$(awk '$1=="github.com/sagernet/sing-tun"{print $2}' "$SB_DIR/go.mod")
TS_VER=$(awk '$1=="github.com/sagernet/tailscale"{print $2}' "$SB_DIR/go.mod")
go mod download -json "github.com/sagernet/sing-tun@$TUN_VER" > tun.json
go mod download -json "github.com/sagernet/tailscale@$TS_VER" > ts.json
TUN_DIR=$(python3 -c 'import json,sys; print(json.load(open("tun.json"))["Dir"])')
TS_DIR=$(python3 -c 'import json,sys; print(json.load(open("ts.json"))["Dir"])')

cp -r "$SB_DIR" sing-box && cp -r "$TUN_DIR" sing-tun && cp -r "$TS_DIR" tailscale && chmod -R u+w sing-box sing-tun tailscale
# 只接受原样打上的补丁：不模糊匹配、不留 .orig/.rej；打不上就失败（set -e）
apply() {  # apply <目录> <补丁>
  (cd "$1" && patch -p1 --batch --forward --fuzz=0 --no-backup-if-mismatch < "$2")
  if [[ -n $(find "$1" -name '*.rej' -print -quit) ]]; then echo "补丁没有完整打上：$2" >&2; exit 1; fi
}
apply sing-box "$SIM_DIR/sing-box-name.patch"
apply sing-tun "$SIM_DIR/sing-tun-preconfigured.patch"
apply sing-tun "$SIM_DIR/sing-tun-default-route-table.patch"
apply sing-tun "$SIM_DIR/sing-tun-flow-nat-ports.patch"
apply tailscale "$SIM_DIR/tailscale-derp-detour.patch"
# 改 sing-box 本身的那个功能补丁要等没打功能补丁的版本编完再打（两个版本用同一份 sing-box 的源码）；先试打一次，
# 打不上就在编译以前停
RESOLVE_PATCH="$SIM_DIR/sing-box-resolve-off-read-loop.patch"
(cd sing-box && patch -p1 --dry-run --batch --forward --fuzz=0 < "$RESOLVE_PATCH" > /dev/null)
# 安全修复的模块版本（D98）：sing-box 的 go.mod 锁定的版本有已经修复的漏洞，而且引擎用得到（或者是 Go 团队的
# golang.org/x 模块，顺带升级），换成修好的版本。只升不降：sing-box 自己已经要求同样或更新的版本时这一项不起作用，
# 那时从这里删掉（tools/upstream/check.py 的报告里不再有它）。用不到的代码里的漏洞写进 tools/upstream/reviewed.toml。
# go.mod 的改动打印在构建日志里；两个引擎（打过补丁的、没打功能补丁的）都用升级以后的版本
BUMPS=(
  github.com/andybalholm/brotli@v1.2.7   # GO-2026-6888：uTLS 解压服务器发来的压缩证书（REALITY 每次握手）
  github.com/klauspost/compress@v1.20.2  # GO-2026-6865：uTLS 的 zstd 证书压缩、Tailscale 的 zstd 帧
  golang.org/x/net@v0.64.0               # HTTP/2 客户端（DNS、Tailscale 协调服务器）等七条；0.64：IDNA（GO-2026-7051）
  golang.org/x/crypto@v0.60.0            # x/crypto/ssh 的两条（SSH 出站用得到，L9）；x/net 0.64 要求 0.60
  golang.org/x/mod@v0.42.0               # sumdb 的两条（引擎只用到 semver，顺带升级）；x/net 0.64 间接要求 0.42
  github.com/pion/dtls/v3@v3.1.14        # GO-2026-7040、7056、7057、7066、7068、7069：OpenConnect 的 DTLS 数据通道（L9）
  github.com/pkg/sftp@v1.13.13           # GO-2026-7077：Tailscale SSH 的 SFTP 服务端（privd 不开 Tailscale SSH，顺带升级）
)
want=()
for b in "${BUMPS[@]}"; do
  mod=${b%@*} ver=${b#*@}
  cur=$(cd sing-box && go list -m -f '{{.Version}}' "$mod")
  # sort -V 读完全部输入再输出，sed 也读完全部输入（pipefail 下不会有 SIGPIPE）
  if [[ $(printf '%s\n%s\n' "${cur#v}" "${ver#v}" | sort -V | sed -n 1p) == "${ver#v}" ]]; then
    echo "模块 $mod 已经是 $cur（要求至少 $ver），不用换" >&2
  else
    want+=("$b")
  fi
done
if ((${#want[@]})); then
  cp sing-box/go.mod go.mod.orig
  (cd sing-box && go get "${want[@]}")
  diff -u go.mod.orig sing-box/go.mod || true
fi
# 选择器的测试（sing-tun-flow-nat-ports.patch 带的，DESIGN.md §14.1）：在打过补丁的 sing-tun 里跑，不过就停
RUN="${RUN:-}"
(cd sing-tun && go test ${RUN:+-exec "$RUN"} -count=1 -run 'TestSelectors' .)
OUT="${OUT:-$SIM_DIR/bin/mask-tunnel}"
build() {  # build <版本号> <输出>
  go build -trimpath -tags "$TAGS" -ldflags "-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=$1" \
    -o "$2" ./cmd/sing-box
}
# 没打功能补丁的先编（用的是原样的 sing-tun 和 Tailscale 分支；改名的补丁已经打在 sing-box 上），再换成打过补丁的
(cd sing-box && build "$VERSION-unpatched" "$OUT-unpatched")
apply sing-box "$RESOLVE_PATCH"
(cd sing-box && go mod edit -replace github.com/sagernet/sing-tun=../sing-tun \
  -replace github.com/sagernet/tailscale=../tailscale \
  && build "$VERSION-mask" "$OUT" && build "$VERSION-mask.next" "$OUT-next")
# 三个都自称 mask-tunnel（sing-box-name.patch 打上了；privd 只认这个开头，D95）
for b in "$OUT" "$OUT-next" "$OUT-unpatched"; do
  # 输出整个读进来再看第一行（pipefail 下 `| head -1` 会让程序碰上 SIGPIPE、整条管道算失败）
  [[ $($RUN "$b" version) == "mask-tunnel version "* ]] || { echo "$b 报的名字不是 mask-tunnel" >&2; exit 1; }
done
$RUN "$OUT" version | sed -n 1p  # sed 读完全部输入（head -1 先退出时程序会碰上 SIGPIPE，pipefail 下算失败）
