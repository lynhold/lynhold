#!/usr/bin/env bash
# 模拟环境里代替 OpenWrt 的 sysupgrade（privd 的 --sysupgrade，privd/src/daemon/firmware.rs，DESIGN.md §14.2、§14.5）：
# privd 只用它列出（-l）、打包（-b）要保留的文件，写入由 privd 自己做（两个根分区）。这里记下 privd 传来的参数，
# 按控制文件决定结果（sim/tests/test_firmware_upgrade.py）。
# 要保留哪些文件用的是固件里真的保留清单和钩子（firmware/files/lib/upgrade/keep.d/mask、mask-keep.sh），
# 清单里设备上的路径按 <路径对照> 换成模拟环境里的（sim.sh 写：/etc/privd/state/ 对应 $STATE_DIR/，等等）。
#
#   fake-sysupgrade.sh <状态目录> <路径对照> <sysupgrade 的参数…>
#
# 状态目录里：
#   calls          每次调用追加一行，原样是 privd 传来的参数（例如 `-b /run/…/backup.tgz`）
#   keep-list      最近一次 -l、-b 时钩子列出的要保留的文件（模拟环境的路径），一行一个
#   backup-size    有它时 -b 不打包，写这么多字节的随机内容（演"备份太大，引导分区放不下"）；backup-rc：-b 的返回码
#   list-hold      存在时 -l 先等它被删掉（最多 120 秒）再列：测试在这时候锁定（-l 占着配置事务跑，取消要能结束它）
set -u
d=$1 map=$2
shift 2
mkdir -p "$d"
echo "$*" >> "$d/calls"
rc() { cat "$d/$1" 2>/dev/null || echo 0; }
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# 真的保留清单，路径换成模拟环境的；再用真的钩子（只是读的清单换成这一份）列出文件
keep_list() {
  local keep sed_args=() from to
  keep=$(mktemp)
  while read -r from to; do
    [[ -n $from ]] && sed_args+=(-e "s#^${from}#${to}#")
  done < "$map"
  sed "${sed_args[@]}" "$repo/firmware/files/lib/upgrade/keep.d/mask" > "$keep"
  (
    append() { :; }
    eval "$(sed "s#/lib/upgrade/keep.d/mask#$keep#" "$repo/firmware/files/lib/upgrade/mask-keep.sh")"
    mask_keep_only "$d/keep-list"
  )
  rm -f "$keep"
}

case "${1:-}" in
  -l)
    for _ in $(seq 1 600); do [[ -e $d/list-hold ]] || break; sleep 0.2; done
    keep_list
    cat "$d/keep-list"
    ;;
  -b)
    keep_list
    if [[ -e $d/backup-size ]]; then
      head -c "$(cat "$d/backup-size")" /dev/urandom > "$2"
    else
      tar -czf "$2" -T "$d/keep-list" 2>/dev/null || exit 1
    fi
    exit "$(rc backup-rc)"
    ;;
  *)
    exit 64
    ;;
esac
