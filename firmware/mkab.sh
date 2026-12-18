#!/usr/bin/env bash
# 组装有两个根分区的刷机镜像（DESIGN.md §14.5、D135），firmware/build.sh 调用：
#
#   firmware/mkab.sh bios|efi <内核> <squashfs> <签名> <输出的 .img.gz>
#
# 布局：第 1 分区是引导分区（KERNEL_MB，BIOS 是 msdos 分区表加 ext4，UEFI 是 GPT 加 FAT，卷标都是 kernel），
# 第 2、3 分区是根分区 A、B（各 ROOT_MB）。A 是给的 squashfs（后面到分区结束全零：OpenWrt 开机时在 squashfs 之后
# 格式化可写分区），B 全零。引导分区里：GRUB（Ubuntu 的，GRUB_ROOT）、grub.cfg（firmware/grub/grub.cfg.in）、
# 环境块 grubenv（slot=a）、boot/vmlinuz-a。签名（8 个十六进制数字）：msdos 的磁盘签名；GPT 的磁盘 GUID 是
# <签名>-0000-0000-0000-000000000000，分区的是最后一个字节换成分区号。
#
# 环境变量：HOST_BIN（Image Builder 的 staging_dir/host/bin：ptgen、make_ext4fs、mkfs.fat、mcopy、mmd、
# grub-bios-setup）、GRUB_ROOT（解开的 Ubuntu GRUB：usr/bin/grub-mkimage、grub-editenv，usr/lib/grub/<平台>/）、
# KERNEL_MB（默认 128）、ROOT_MB（默认 512）、SOURCE_DATE_EPOCH（有的话 ext4 用它的时间）
set -euo pipefail

MODE=$1 KERNEL=$2 ROOTFS=$3 SIG=$4 OUT=$5
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
H=${HOST_BIN:?HOST_BIN 没有设}
G=${GRUB_ROOT:?GRUB_ROOT 没有设}
KERNEL_MB=${KERNEL_MB:-128}
ROOT_MB=${ROOT_MB:-512}
[[ $MODE == bios || $MODE == efi ]] || { echo "mkab：启动方式只有 bios、efi：$MODE" >&2; exit 64; }
[[ $SIG =~ ^[0-9a-f]{8}$ && $SIG != 00000000 ]] || { echo "mkab：签名要是 8 个十六进制数字（不能全零）：$SIG" >&2; exit 64; }
[[ $OUT == *.img.gz ]] || { echo "mkab：输出要是 .img.gz：$OUT" >&2; exit 64; }

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
IMG="$W/disk.img"
mkdir -p "$W/boot/boot/grub"

# 根分区里放 squashfs 以后，剩下的（新系统的可写分区）要至少这么大：和 build.sh 的 NEW_OVERLAY_MIN_MB 一样
python3 -I - "$ROOTFS" "$((ROOT_MB << 20))" <<'PY'
import struct, sys
path, part = sys.argv[1], int(sys.argv[2])
with open(path, "rb") as f:
    sb = f.read(96)
    f.seek(0, 2)
    size = f.tell()
assert sb[:4] == b"hsqs", f"{path} 不是 squashfs"
used = struct.unpack("<Q", sb[40:48])[0]
assert used <= size, f"squashfs 记的长度 {used} 超过文件 {size}"
assert part - ((used + 0xFFFF) & ~0xFFFF) >= 256 << 20, "根分区放了 squashfs 以后可写分区不到 256 MB"
PY
python3 -I - "$KERNEL" <<'PY'
import sys
d = open(sys.argv[1], "rb").read(0x210)
assert d[0x1FE:0x200] == b"\x55\xaa" and d[0x202:0x206] == b"HdrS", f"{sys.argv[1]} 不是 bzImage"
PY

# 内核：A 的；B 在第一次升级时才有
cp "$KERNEL" "$W/boot/boot/vmlinuz-a"

# grub.cfg：根分区的 PARTUUID 去掉最后的分区号（grub.cfg 里接上 2 或 3）
if [[ $MODE == bios ]]; then
  ROOT_PREFIX="PARTUUID=$SIG-0"
else
  ROOT_PREFIX="PARTUUID=$SIG-0000-0000-0000-00000000000"
fi
sed "s/@ROOT@/$ROOT_PREFIX/g" "$REPO/firmware/grub/grub.cfg.in" > "$W/boot/boot/grub/grub.cfg"
grep -q '@' "$W/boot/boot/grub/grub.cfg" && { echo "mkab：grub.cfg 里还有没替换的 @…@" >&2; exit 1; }
"$G/usr/bin/grub-editenv" "$W/boot/boot/grub/grubenv" create
"$G/usr/bin/grub-editenv" "$W/boot/boot/grub/grubenv" set slot=a
[[ $(stat -c %s "$W/boot/boot/grub/grubenv") == 1024 ]] || { echo "mkab：环境块不是 1024 字节" >&2; exit 1; }

# GRUB：只带用到的模块（§14.5）
if [[ $MODE == bios ]]; then
  # BIOS 的 0x80 号盘就是这次开机的盘：引导分区是它的第 1 分区
  printf 'set root=(hd0,msdos1)\nset prefix=($root)/boot/grub\n' > "$W/early.cfg"
  "$G/usr/bin/grub-mkimage" -d "$G/usr/lib/grub/i386-pc" -O i386-pc -p /boot/grub -c "$W/early.cfg" \
    -o "$W/boot/boot/grub/core.img" \
    biosdisk boot configfile ext2 linux loadenv test echo normal part_msdos serial terminal reboot
  cp "$G/usr/lib/grub/i386-pc/boot.img" "$W/boot/boot/grub/"
else
  # UEFI：前缀里没有设备时，GRUB 用自己被载入的那个分区（固件这次开机用的盘的引导分区）
  mkdir -p "$W/boot/efi/boot"
  "$G/usr/bin/grub-mkimage" -d "$G/usr/lib/grub/x86_64-efi" -O x86_64-efi -p /boot/grub \
    -o "$W/boot/efi/boot/bootx64.efi" \
    boot configfile ext2 fat linux loadenv test echo normal part_gpt serial terminal reboot efi_gop
fi

# 分区表。ptgen 打印每个分区的起点和大小（字节）
if [[ $MODE == bios ]]; then
  set -- $("$H/ptgen" -o "$IMG" -h 16 -s 63 -t 83 -p "${KERNEL_MB}m" -t 83 -p "${ROOT_MB}m" -t 83 -p "${ROOT_MB}m" \
    -l 256 -S "0x$SIG")
else
  set -- $("$H/ptgen" -o "$IMG" -h 16 -s 63 -g -t ef -p "${KERNEL_MB}m" -t 83 -p "${ROOT_MB}m" -t 83 -p "${ROOT_MB}m" \
    -l 256 -G "$SIG-0000-0000-0000-000000000000")
fi
(( $# == 6 )) || { echo "mkab：ptgen 的输出不是三个分区：$*" >&2; exit 1; }
P1O=$(($1 / 512)) P1S=$2 P2O=$(($3 / 512)) P3O=$(($5 / 512)) END=$(($5 + $6))
# 盘至少到第 3 分区结束（GPT 的备用分区表由 ptgen 写在它后面，镜像可能已经更长）；中间不写的地方是空洞，读出来是零。
# 写到真的盘上以后备用分区表不在盘的最后，内核会提示一句，和 OpenWrt 自己的 UEFI 镜像一样，不影响使用
(( $(stat -c %s "$IMG") >= END )) || truncate -s "$END" "$IMG"
dd if="$ROOTFS" of="$IMG" bs=512 seek="$P2O" conv=notrunc,sparse status=none

# 引导分区的文件系统
if [[ $MODE == bios ]]; then
  "$H/make_ext4fs" -J -L kernel -l "$P1S" ${SOURCE_DATE_EPOCH:+-T "$SOURCE_DATE_EPOCH"} "$W/kernel.fs" "$W/boot" >/dev/null
else
  # 卷序列号由签名定（同一个版本的镜像一样）
  PATH=$H:$PATH mkfs.fat --invariant -n kernel -i "$SIG" -C "$W/kernel.fs" -S 512 "$((P1S / 1024))" >/dev/null
  # 按名字的顺序复制（和 OpenWrt 的 gen_image_generic.sh 一样，得到一样的字节）
  (cd "$W/boot" && LC_ALL=C find . -mindepth 1 | LC_ALL=C sort | while read -r e; do
     if [[ -d $e ]]; then "$H/mmd" -i "$W/kernel.fs" "::${e#.}"; else "$H/mcopy" -i "$W/kernel.fs" "$e" "::${e#.}"; fi
   done)
fi
dd if="$W/kernel.fs" of="$IMG" bs=512 seek="$P1O" conv=notrunc status=none
if [[ $MODE == bios ]]; then
  # core.img 写进分区表之后的空隙，boot.img 记下它的位置（Image Builder 带的 grub-bios-setup，和 OpenWrt 一样）
  echo "(hd0) $IMG" > "$W/device.map"
  "$H/grub-bios-setup" -m "$W/device.map" -d "$W/boot/boot/grub" -r "hd0,msdos1" "$IMG"
fi
gzip -9n -c "$IMG" > "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "mkab：$(basename "$OUT")（$MODE，签名 $SIG，引导分区 ${KERNEL_MB} MB，根分区 2 × ${ROOT_MB} MB）" >&2
