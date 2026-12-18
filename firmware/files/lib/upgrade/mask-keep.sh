# 固件升级只保留 /lib/upgrade/keep.d/mask 列出的数据（DESIGN.md §14.2，D96）。
#
# sysupgrade 先按 /etc/sysupgrade.conf、/lib/upgrade/keep.d/* 和改过的软件包配置文件（conffiles）列出要备份的文件，
# 再依次调用 $sysupgrade_init_conffiles 里的函数（参数是列表文件）。它在列表之后 source /lib/upgrade/*.sh，
# 所以这里加上的函数排在最后：把列表换成只有 keep.d/mask 里的文件。OpenWrt 自带的保留清单会带上的
# /etc/config/（WiFi 的名称和密码、上联口的设置、DHCP 等）、/etc/passwd、/etc/shadow、/etc/dropbear/、
# /etc/udhcpc.user.d/（旧固件的脚本会盖住新固件的）这些就不再保留（WiFi 的名称、密码、加密方式另由 keep.d/mask 里的
# /etc/mask/wifi 带过去，D101）。sysupgrade -l 列出的就是这个列表。
# 不论谁调用 sysupgrade（privd，或者有人在控制台上手工执行）都一样。
#
# sysupgrade 另外往备份里写一个 /etc/uci-defaults/10_disable_services（新系统第一次开机时把旧系统里停用的服务也停用）：
# 它不在列表里，这里去不掉；镜像停用的服务每次构建都一样（firmware/build.sh 的 DISABLED_SERVICES），不带用户的数据。

mask_keep_only() {
	find $(sed -ne '/^[[:space:]]*$/d; /^#/d; p' /lib/upgrade/keep.d/mask) \( -type f -o -type l \) 2>/dev/null |
		sort -u > "$1"
}

append sysupgrade_init_conffiles mask_keep_only
