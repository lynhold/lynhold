#!/usr/bin/env bash
# 测试用的"只给 IPv6 的运营商"（U3，DESIGN.md §6.10）：一台 OpenWrt 虚拟机，不是产品的一部分。
#   eth0：接路由器的上联口，只有 IPv6。路由通告（带 PREF64，RFC 8781）和 DHCPv6 由 odhcpd 发，DNS64 由 unbound 做；
#         没有 DHCPv4。
#   eth1：接模拟环境的 ISP（IPv4，DHCP 拿 192.168.1.x）。
#   NAT64：tayga，前缀 2001:db8:64::/96（网络自定的前缀，不是知名前缀 64:ff9b::/96：tayga 对知名前缀拒绝翻译到
#          保留地址段，模拟环境的入口在 198.51.100.0/24；顺带验证路由器用的是查到的前缀）。翻译出来的 IPv4 包从
#          eth1 出去，源地址换成 eth1 的地址。
#   原生 IPv6 的入口：[2001:db8:7::10]:8388（lo 上，不在路由器那条链路的网段里，路由器经默认路由连，和真的 VPS 一样），
#   mask-tunnel 的 Shadowsocks 服务端，直接出站（经 eth1 的 IPv4）。
# 用法：firmware/qemu/isp6/build.sh（先运行过 firmware/build.sh：它下载 Image Builder、编出 mask-tunnel）
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OWRT="${OWRT:-/root/owrt}"
# 和 firmware/build.sh 同一个 OpenWrt 版本、同一个 Image Builder
owrt_default=$(sed -n 's/^VER="\${OWRT_VERSION:-\(.*\)}"$/\1/p' "$REPO/firmware/build.sh")
VER="${OWRT_VERSION:-$owrt_default}"
[[ -n $VER ]] || { echo "[isp6] firmware/build.sh 里找不到 OpenWrt 版本" >&2; exit 1; }
IB="$OWRT/openwrt-imagebuilder-$VER-x86-64.Linux-x86_64"
OUT="${OUT_DIR:-$REPO/firmware/out-isp6}"
ENGINE_BIN="${ENGINE_BIN:-$OWRT/out/mask-tunnel}"
[[ -d $IB ]] || { echo "[isp6] 找不到 Image Builder：$IB（先运行 firmware/build.sh）" >&2; exit 1; }
[[ -x $ENGINE_BIN ]] || { echo "[isp6] 找不到 $ENGINE_BIN（先运行 firmware/build.sh）" >&2; exit 1; }
[[ $OUT == /* ]] || OUT="$PWD/$OUT"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -a "$HERE/files" "$work/files"
install -D -m 755 "$ENGINE_BIN" "$work/files/usr/bin/mask-tunnel"

# 不要 DHCPv4（dnsmasq）、防火墙（fw4）、DHCPv6 客户端、拨号；odhcpd 用完整版（DHCPv6 服务端）
PACKAGES="ip-full kmod-tun kmod-nft-nat tayga unbound-daemon odhcpd -odhcpd-ipv6only -dnsmasq -firewall4"
PACKAGES="$PACKAGES -kmod-nft-offload -odhcp6c -ppp -ppp-mod-pppoe tcpdump-mini"
mkdir -p "$OUT"
make -s -C "$IB" image PROFILE=generic PACKAGES="$PACKAGES" FILES="$work/files" BIN_DIR="$OUT" EXTRA_IMAGE_NAME=isp6
ls "$OUT"/*isp6*squashfs-combined.img.gz
