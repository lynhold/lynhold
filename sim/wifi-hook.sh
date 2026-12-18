#!/usr/bin/env bash
# 模拟环境的 WiFi 平台脚本（privd 的 --wifi-hook，接口见 privd/src/daemon/wifi.rs）。没有真的射频：
# 把收到的设置记在目录 $1 里（ssid、password、encryption；没确认的修改把原来的三项备份成 prev-*；
# 每次调用的动作和参数（紧急状态下的 --no-reload）追加到 log），测试读这些文件。$1/no-radio 存在时假装没有射频。
# 没有 netifd：reload 和 --no-reload 只记下来（reload 后面再记一行：那一刻上联口开着还是关着）
# 设置用 WiFi 是 setup-ssid、setup-password、setup-encryption（sim.sh up 时写）。
# 升级要带过去的 WiFi（D101，固件里是 /etc/mask/wifi）是 $1/kept：三行 SSID、密码、加密方式，和固件的平台脚本一样
# 确认时（confirm）、privd 启动时（keep）按现在的设置写，有等确认的修改时不动；还是设置用 WiFi 时确认的话删掉，
# privd 启动时不动（固件里：新固件开机、还没换上带过来的 WiFi 的那一刻不能删）；reset 删掉。
# 模拟环境的 sysupgrade 桩按路径对照把 /etc/mask/wifi 换成它（sim.sh 的 fake-sysupgrade.map）
#
# 射频（W1、W2，D125）：假装有两个，radio0（2.4 GHz，频宽 20、40）和 radio1（5 GHz，频宽 20、40、80）。国家代码在
# country（出厂 US），每个射频的设置在 radio0、radio1（一行：<开 1|0> <信道|auto> <频宽>），没确认的修改一起备份成
# prev-*。可选的信道按国家代码给（US 的 2.4 GHz 是 1–11，别的是 1–13；5 GHz 的 52–144 要检测雷达，JP 没有
# 149 以上的），不是真的监管数据，够测试用。升级要带过去的射频设置（固件里是 /etc/mask/wifi-radio）是 $1/kept-radio：
# country= 一行，每个射频一行 <频段> <开> <信道> <频宽>。确认时写（还是设置用 WiFi 也写），keep 时只在不是设置用
# WiFi 时写；有等确认的修改时不动；reset 不删它、不改射频
set -euo pipefail
D=$1
shift
F=(ssid password encryption country radio0 radio1)
RADIOS=(radio0 radio1)
copy() { # copy 前缀 前缀：所有项一起复制
  local f
  for f in "${F[@]}"; do cp "$D/$1$f" "$D/$2$f"; done
}
[[ -f $D/country ]] || echo US > "$D/country"
[[ -f $D/radio0 ]] || echo "1 auto 20" > "$D/radio0"
[[ -f $D/radio1 ]] || echo "1 auto 80" > "$D/radio1"
for f in country radio0 radio1; do [[ -f $D/setup-$f ]] || cp "$D/$f" "$D/setup-$f"; done
[[ -f $D/ssid ]] || copy setup- ""
band() { case $1 in radio0) echo 2g ;; *) echo 5g ;; esac; }
widths() { case $1 in radio0) echo 20,40 ;; *) echo 20,40,80 ;; esac; }
channels() { # channels 射频：可选的信道
  local c
  c=$(cat "$D/country")
  case $1 in
  radio0) if [[ $c == US ]]; then seq -s, 1 11; else seq -s, 1 13; fi ;;
  *)
    local l="36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144"
    [[ $c == JP ]] || l="$l,149,153,157,161,165"
    echo "$l"
    ;;
  esac
}
dfs() { case $1 in radio0) echo - ;; *) echo 52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144 ;; esac; }
radio_kept() { # 现在的射频设置，kept-radio 的格式
  local r on ch w
  printf 'country=%s\n' "$(cat "$D/country")"
  for r in "${RADIOS[@]}"; do
    read -r on ch w < "$D/$r"
    printf '%s %s %s %s\n' "$(band "$r")" "$on" "$ch" "$w"
  done
}
keep_radio() {
  radio_kept > "$D/kept-radio.tmp"
  mv "$D/kept-radio.tmp" "$D/kept-radio"
}
keep() {
  [[ -f $D/prev-ssid ]] && return 0
  if cmp -s "$D/password" "$D/setup-password"; then
    [[ ${1:-} == confirm ]] && { rm -f "$D/kept"; keep_radio; }
    return 0
  fi
  keep_radio
  (umask 077 && printf '%s\n%s\n%s\n' "$(cat "$D/ssid")" "$(cat "$D/password")" "$(cat "$D/encryption")" > "$D/kept.tmp")
  mv "$D/kept.tmp" "$D/kept"
}
echo "$*" >> "$D/log"
case $1 in
status)
  r=1; [[ -e $D/no-radio ]] && r=0
  s=0; [[ -s $D/password ]] && cmp -s "$D/password" "$D/setup-password" && s=1
  p=0; [[ -f $D/prev-ssid ]] && p=1
  printf 'radio=%s\nsetup=%s\npending=%s\nencryption=%s\nssid=%s\ncountry=%s\n' "$r" "$s" "$p" "$(cat "$D/encryption")" \
    "$(cat "$D/ssid")" "$(cat "$D/country")"
  if [[ $r == 1 ]]; then
    for x in "${RADIOS[@]}"; do
      read -r on ch w < "$D/$x"
      printf 'device=%s %s %s %s %s %s %s %s\n' "$x" "$(band "$x")" "$on" "$ch" "$w" "$(widths "$x")" "$(channels "$x")" "$(dfs "$x")"
    done
  fi
  ;;
join)
  [[ -e $D/no-radio ]] && exit 69
  printf '%s\n%s\n' "$(cat "$D/ssid")" "$(cat "$D/password")"
  ;;
apply)
  IFS= read -r ssid
  IFS= read -r pw
  IFS= read -r enc
  [[ $enc == sae || $enc == sae-mixed ]] || exit 65
  country=""
  declare -A dev=()
  while IFS= read -r line; do
    case $line in
    country=[A-Z][A-Z]) country=${line#country=} ;;
    device=*)
      read -r n on ch w extra <<<"${line#device=}"
      [[ -z ${extra:-} && ( $n == radio0 || $n == radio1 ) && ( $on == 0 || $on == 1 ) ]] || exit 65
      [[ $ch == auto || $ch =~ ^[0-9]{1,3}$ ]] || exit 65
      [[ $w =~ ^(20|40|80|160|320)$ ]] || exit 65
      dev[$n]="$on $ch $w"
      ;;
    "") ;;
    *) exit 65 ;;
    esac
  done
  [[ -f $D/prev-ssid ]] || copy "" prev-
  # 测试核对 privd 交来的原样内容（不含名称和密码）：最近一次 apply 的射频那几行。在名称之前整个写好（测试等到
  # 名称变了就读它）
  { [[ -n $country ]] && echo "country=$country"; for n in "${RADIOS[@]}"; do [[ -n ${dev[$n]:-} ]] && echo "device=$n ${dev[$n]}"; done; true; } \
    > "$D/last-radio.tmp"
  mv "$D/last-radio.tmp" "$D/last-radio"
  printf '%s' "$ssid" > "$D/ssid"
  printf '%s' "$pw" > "$D/password"
  printf '%s' "$enc" > "$D/encryption"
  [[ -n $country ]] && echo "$country" > "$D/country"
  for n in "${!dev[@]}"; do echo "${dev[$n]}" > "$D/$n"; done
  ;;
confirm)
  rm -f "$D"/prev-*
  keep confirm
  ;;
keep)
  keep
  ;;
revert)
  if [[ -f $D/prev-ssid ]]; then
    copy prev- ""
    rm -f "$D"/prev-*
  fi
  ;;
reset)
  # 名称、密码、加密方式回到设置用 WiFi；射频的设置不动（D125）
  rm -f "$D/kept"
  for f in ssid password encryption; do cp "$D/setup-$f" "$D/$f"; done
  rm -f "$D"/prev-*
  ;;
reload)
  # 恢复时 privd 先让平台脚本重新加载、再拉起上联口（docs/sim-findings.md 发现 39 的 A5）：记下这一刻上联口（eth0）
  # 是不是还关着
  if grep -q '[<,]UP[,>]' <<<"$(ip -o link show dev eth0 2>/dev/null || true)"; then
    echo "uplink-up" >> "$D/log"
  else
    echo "uplink-down" >> "$D/log"
  fi
  ;;
*)
  exit 64
  ;;
esac
