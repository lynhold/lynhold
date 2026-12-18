#!/usr/bin/env bash
# 模拟环境的网络配置平台脚本（privd 的 --net-hook，固件里是 firmware/files/usr/libexec/mask/netcfg）。只有 WiFi 上联的
# 测试用（sim.sh 在 SIM_NET_HOOK=1 时才把它交给 privd）：有了它，privd 换上联口的方式时要等上联口拿到地址，
# 模拟环境的拨号没有 ppp 网卡，别的测试照旧不带它。
#
# 从标准输入读 netcfg 的输入（格式见固件里的 netcfg）。WiFi 上联的几行写进 $1/conf（和固件 wlup-lib.sh 的 WLUP_CONF
# 一样五行），没有就删掉，再让 sim/wlup-hook.sh 按它"连上"或者断开。
# 网线上联口 eth0：有 "uplink eth0 off"（用 WiFi 上联，固件里是 proto none）时撤掉它的地址和 uplink 表里的默认路由；
# 别的输入（自动获取、锁定、复位）时配回模拟环境开机时的样子（sim.sh 的 router_network_up）。别的行不管。
# 每次调用在 $1/netcfg.log 记一行：参数和收到的行的关键字（不记名称、密码）；整份输入留在 $1/netcfg.last（只有 root 能读）
set -uo pipefail
D=$1
shift
mkdir -p "$D"
input=$(cat)
umask 077
printf '%s\n' "$input" > "$D/netcfg.last"
echo "$* $(printf '%s\n' "$input" | awk '{print $1 ($1 == "uplink" ? ":" $2 ":" $3 : "")}' | tr '\n' ' ')" >> "$D/netcfg.log"
radio="" ssid="" key="" hidden="" mac="" wifi="" eth0_off=""
while IFS= read -r line; do
  kw=${line%% *}
  rest=${line#* }
  case $kw in
  uplink)
    set -- $rest
    [[ ${2:-} == wifi ]] && { wifi=1; radio=${3:-}; }
    [[ ${1:-} == eth0 && ${2:-} == off ]] && eth0_off=1 ;;
  wifi-ssid) ssid=$rest ;;
  wifi-key) key=$rest ;;
  wifi-hidden) hidden=$rest ;;
  wifi-mac) mac=$rest ;;
  esac
done <<< "$input"
if [[ -n $eth0_off ]]; then
  ip route del default via 192.168.1.1 dev eth0 table 100 2>/dev/null
  ip addr flush dev eth0 2>/dev/null
else
  ip addr replace 192.168.1.50/24 dev eth0 2>/dev/null
  ip route replace default via 192.168.1.1 dev eth0 table 100 2>/dev/null
fi
if [[ -n $wifi ]]; then
  printf '%s\n%s\n%s\n%s\n%s\n' "$radio" "$ssid" "$key" "$hidden" "$mac" > "$D/conf"
else
  rm -f "$D/conf"
fi
bash "$(dirname "$0")/wlup-hook.sh" "$D" sync
