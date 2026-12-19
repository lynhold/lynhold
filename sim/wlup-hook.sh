#!/usr/bin/env bash
# 模拟环境的 WiFi 上联平台脚本（privd 的 --wlup-hook，固件里是 firmware/files/usr/libexec/mask/wlup）。没有射频：
# 客户端接口 wlup0 是测试建的 veth，另一头在 ISP 的命名空间里（10.77.0.1/24，和家里的局域网一样经 ISP 的 NAT 出去），
# "附近的网络"和"能连上的网络"是测试写在状态目录里的文件。
#
# 状态目录是 $1（$RUN_DIR/wlup），每次调用的动作追加到 log：
#   attach-fail  有这个文件时 attach 当作挂不上（和固件一样关掉接口，退出码 1）
#   radios       有的话原样输出（radio <射频名> <频段> <phy>，一行一个）；没有时是两个射频 radio0 2g、radio1 5g
#   scan         scan 原样输出它（固件的格式：radio 行加 iw 的 scan dump）
#   aps          能连上的网络，一行一个：<名称><TAB><密码>（开放网络密码为空）。名称对上、密码不对：认证失败
#   conf         现在要连的网络（sim/net-hook.sh 按 netcfg 的输入写，五行：射频、名称、密码、隐藏、MAC）
#   ap-down      有这个文件时 status 报同一射频上自己的 WiFi 没在发信标（ap_down=1）
#   scan-delay   有这个文件时 scan 先等它写的秒数再输出（扫描期间网络回来了，发现 87）
#   dhcp-delay   有这个文件时关联上以后过它写的秒数才配地址和默认路由（真机上 DHCP 在关联以后还要一两秒，CI 第 14 轮）
#
# status 顺手"连上"：conf 里的网络在 aps 里、密码对时给 wlup0 配地址 10.77.0.2/24，在 uplink 表里加一条经它的默认路由
# （用 WiFi 上联时 net-hook.sh 撤掉了 eth0 的，数据真的经 wlup0 走）；对不上就撤掉。
# net-hook.sh 每次改了 conf 也调用一次（sync）
set -uo pipefail
D=$1
shift
DEV=wlup0
TABLE=100
mkdir -p "$D"
echo "$*" >> "$D/log"
hook() { # 链名 hook 名
  nft add chain netdev guard_nd "$1" "{ type filter hook $2 devices = { \"$DEV\" } priority filter; }"
}

# 现在要连的网络在 aps 里吗：输出 COMPLETED（密码对）、AUTH（名称对、密码不对）或者 SCANNING
assoc() {
  [[ -f $D/conf && -f $D/aps ]] || { echo SCANNING; return; }
  local ssid key name pw
  { read -r _; read -r ssid; read -r key; } < "$D/conf"
  while IFS=$'\t' read -r name pw; do
    [[ $name == "$ssid" ]] || continue
    if [[ $pw == "$key" ]]; then echo COMPLETED; else echo AUTH; fi
    return
  done < "$D/aps"
  echo SCANNING
}

has_route() { ip route show table "$TABLE" | grep -q "^default via 10.77.0.1 dev $DEV"; }

# 按 assoc 的结果配好或者撤掉 wlup0 的地址和默认路由
sync() {
  [[ -e /sys/class/net/$DEV ]] || return 0
  if [[ $(assoc) == COMPLETED ]]; then
    ip link set "$DEV" up 2>/dev/null
    # 关联上的时间记在 assoc-at；dhcp-delay 秒以后才"拿到地址"
    [[ -f $D/assoc-at ]] || date +%s > "$D/assoc-at"
    if [[ -f $D/dhcp-delay ]] && (( $(date +%s) - $(cat "$D/assoc-at") < $(cat "$D/dhcp-delay") )); then
      return 0
    fi
    ip addr replace 10.77.0.2/24 dev "$DEV" 2>/dev/null
    has_route || ip route add default via 10.77.0.1 dev "$DEV" onlink table "$TABLE" metric 500 2>/dev/null
  else
    rm -f "$D/assoc-at"
    has_route && ip route del default via 10.77.0.1 dev "$DEV" table "$TABLE" 2>/dev/null
    ip addr flush dev "$DEV" 2>/dev/null
  fi
  return 0
}

case ${1:-} in
attach)
  if [[ ! -e $D/attach-fail && -e /sys/class/net/$DEV ]] && hook port_egress egress && hook port_ingress ingress; then
    exit 0
  fi
  ip link set "$DEV" down 2>/dev/null
  exit 1 ;;
radios)
  if [[ -f $D/radios ]]; then cat "$D/radios"; else printf 'radio radio0 2g phy0\nradio radio1 5g phy1\n'; fi ;;
scan)
  [[ -f $D/scan-delay ]] && sleep "$(cat "$D/scan-delay")"
  [[ -f $D/scan ]] && cat "$D/scan"
  exit 0 ;;
status)
  sync
  if [[ ! -e /sys/class/net/$DEV || ! -f $D/conf ]]; then
    echo state=absent
    exit 0
  fi
  case $(assoc) in
  COMPLETED) printf 'state=COMPLETED\nfreq=2437\nsignal=-42\ndisabled=0\n' ;;
  AUTH) printf 'state=DISCONNECTED\nfreq=\nsignal=\ndisabled=1\n' ;;
  *) printf 'state=SCANNING\nfreq=\nsignal=\ndisabled=0\n' ;;
  esac
  if [[ -e $D/ap-down ]]; then echo ap_down=1; else echo ap_down=0; fi ;;
reassoc) rm -f "$D/ap-down" ;;
sync) sync ;;
*) echo "用法：$0 <目录> attach|radios|scan|status|reassoc|sync" >&2; exit 64 ;;
esac
