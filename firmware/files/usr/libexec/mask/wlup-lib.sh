# 由 netcfg、wifi、wlup 和热插拔脚本载入（不单独执行）。WiFi 上联（DESIGN.md §6.8，D111）的客户端接口在 UCI 里只是
# 临时改动（/tmp/.uci，在内存里）：上游网络的名称、密码、这个网络用的 MAC 都不写进存储。
#
# 它们在内存盘里另有一份（WLUP_CONF，只有 root 能读，五行：射频、名称、密码（开放网络是空行）、是否隐藏网络、MAC），
# 由 netcfg 按 privd 交来的写、锁定和紧急清除时删掉。谁要 commit 无线配置（改自己的 WiFi、射频被检测到时生成配置），
# 都经 wl_commit：先撤掉客户端接口的临时改动、commit、再按 WLUP_CONF 加回去，commit 永远带不上上联的名称和密码。
# 改无线配置的几处都拿同一把锁（wl_locked），不会一边撤掉、一边有人在加。
#
# 名称和密码只经双引号里的变量交给 uci（一个参数），里面有引号、空格、$、; 都没关系；privd 保证它们没有换行和别的
# 控制字符。

. /etc/guard/platform.sh

WLUP_RUN=/var/run/mask
WLUP_CONF=$WLUP_RUN/wlup.conf
# 上联的客户端接口：名称固定（构建时写进 platform.sh，有能做上联的射频的平台才有），UCI 里是 wireless.wlup
WLUP_IF=${WIFI_UPLINK_DEV:-}
# wifi-scripts 给客户端接口生成的 wpa_supplicant 配置（里面有密码）和换配置时留下的上一份
WLUP_SUPP=/var/run/wpa-supplicant-$WLUP_IF.conf

# 在锁里执行 "$@"（子 shell；锁文件和 /usr/libexec/mask/wifi 的一样）
wl_locked() {
	mkdir -p "$WLUP_RUN"
	( flock 9 && "$@" ) 9> "$WLUP_RUN/wifi.lock"
}

# 按 WLUP_CONF 写 wireless.wlup 的临时改动（不 commit）。没有 WLUP_CONF 时什么都不做
wlup_set() {
	local radio ssid key hidden mac
	[ -n "$WLUP_IF" ] && [ -f "$WLUP_CONF" ] || return 0
	{ IFS= read -r radio; IFS= read -r ssid; IFS= read -r key; IFS= read -r hidden; IFS= read -r mac; } < "$WLUP_CONF"
	[ -n "$radio" ] && [ -n "$ssid" ] && [ -n "$mac" ] || return 1
	uci set wireless.wlup=wifi-iface
	uci set "wireless.wlup.device=$radio"
	uci set wireless.wlup.mode=sta
	uci set "wireless.wlup.ifname=$WLUP_IF"
	uci set wireless.wlup.network=wwan
	uci set "wireless.wlup.ssid=$ssid"
	# 有密码：WPA2/WPA3 个人版都连得上（WPA-PSK 和 SAE 都开，管理帧保护可选）；没有：开放网络
	if [ -n "$key" ]; then
		uci set wireless.wlup.encryption=sae-mixed
		uci set "wireless.wlup.key=$key"
	else
		uci set wireless.wlup.encryption=none
	fi
	# 隐藏网络才带名称探测：wifi-scripts 把 hidden 换成 ignore_broadcast_ssid，firmware/build.sh 的 patch_supplicant 让 scan_ssid 跟着它
	[ "$hidden" = 1 ] && uci set wireless.wlup.hidden=1
	uci set "wireless.wlup.macaddr=$mac"
	uci set wireless.wlup.disabled=0
}

# 撤掉 wireless.wlup 的临时改动（存储里从来没有它）
wlup_unset() {
	uci -q revert wireless.wlup
	return 0
}

# 不再用 WiFi 上联：内存盘里的那一份和临时改动一起去掉（在锁里调用：别人不会在两步之间按旧的那份加回去）
wlup_clear() {
	rm -f "$WLUP_CONF" "$WLUP_CONF.tmp"
	wlup_unset
}

# commit 无线配置，不带上联客户端接口的临时改动。调用的人拿着锁
wl_commit() {
	wlup_unset
	uci commit wireless
	wlup_set
}

# 收紧 wifi-scripts 给客户端接口生成的 wpa_supplicant 配置（里面有上游网络的密码，生成时所有人可读）：改成只有 root 和
# wpa_supplicant 的用户组（network）能读，换配置时留下的上一份（.prev）删掉。wifi-scripts 换配置时先把旧的改名成
# .prev、再写一个新文件：按路径分两步改的话，改组可能落在旧文件上、改权限落在新文件上，新文件成了 root:root 0640，
# wpa_supplicant（用户 network）读不了、连不上（发现 77）。所以先打开它，两步都经打开的这一个做；这期间换上来的新文件
# 还是所有人可读，下一次收紧时改
wlup_tighten() {
	[ -n "$WLUP_IF" ] || return 0
	rm -f "$WLUP_SUPP.prev"
	[ -f "$WLUP_SUPP" ] || return 0
	{ chgrp network /proc/self/fd/3 && chmod 640 /proc/self/fd/3; } 2>/dev/null 3< "$WLUP_SUPP"
	return 0
}

# 删掉内存盘里带着上联密码的文件（上联不用 WiFi、锁定、紧急清除）
wlup_scrub() {
	rm -f "$WLUP_CONF" "$WLUP_CONF.tmp"
	[ -n "$WLUP_IF" ] && rm -f "$WLUP_SUPP" "$WLUP_SUPP.prev"
	return 0
}

# 网卡层的链（guard.nft 的 port_egress、port_ingress）挂到 $1 上。链本来挂在全部物理网口上，开机以后才出现的
# 网卡（上联的客户端接口）在它出现时由热插拔加进设备列表；同一个网卡再加一次没有影响。挂不上返回 1
wl_attach() {
	[ -e "/sys/class/net/$1" ] || return 1
	nft add chain netdev guard_nd port_egress "{ type filter hook egress devices = { \"$1\" } priority filter; }" &&
		nft add chain netdev guard_nd port_ingress "{ type filter hook ingress devices = { \"$1\" } priority filter; }"
}
