#!/usr/bin/env bash
# 模拟环境里代替 /sbin/reboot（privd 的 --reboot，privd/src/daemon/firmware.rs，DESIGN.md §14.5）：模拟环境不会重启，
# 这里记下调用，按控制文件决定结果。"重启"以后的事（GRUB 读写环境块、开机早期恢复备份、启动新系统的 privd）由测试照
# grub.cfg 的规则演（sim/tests/test_firmware_upgrade.py）。
#
#   fake-reboot.sh <状态目录> <参数…>
#
# 状态目录里：
#   calls   每次调用追加一行（privd 不带参数，行是空的也算一次）
#   hold    存在时先等它被删掉（最多 120 秒）再返回
#   rc      返回码（默认 0：相当于 procd 已经开始关机，privd 马上会被结束）
set -u
d=$1
shift
mkdir -p "$d"
echo "$*" >> "$d/calls"
for _ in $(seq 1 600); do [[ -e $d/hold ]] || break; sleep 0.2; done
exit "$(cat "$d/rc" 2>/dev/null || echo 0)"
