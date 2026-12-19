#!/usr/bin/env bash
# ============================================================
# 不依赖硬件的模拟环境（DESIGN.md §16.1）
#
# 用 Linux 网络命名空间搭出：
#
#   手机(client) ──WiFi──▶ 路由器(router) ──eth0──▶ ISP 路由器(isp) ──▶ 骨干网(core)
#                                                                     ├─▶ 入口 VPS-A（198.51.100.10）
#                                                                     ├─▶ 出口 VPS-B（192.0.2.20）
#                                                                     ├─▶ VPS-C（203.0.113.18，三跳线路的第三跳）
#                                                                     └─▶ 网站（93.184.216.34）、8.8.8.8，
#                                                                         和加密 DNS（DoH）9.9.9.9、149.112.112.112
#
# 路由器命名空间里按 §7.1 的顺序加载 guard、按 §6.3 配策略路由，
# 再以独立用户运行隧道程序（mask-tunnel，本项目编的 sing-box，D95）。privd 还没写，它该做的事（填集合、加隧道路由）
# 暂时由本脚本代劳。
#
# 用法：sudo sim/sim.sh up | down | status | start-singbox | stop-singbox | kill-singbox
# ============================================================
set -euo pipefail

SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# 模拟世界里的 Headscale 和 Tailscale 出口节点只连模拟世界里的地址，不用宿主机的 HTTP 代理（设备上也没有）：
# Tailscale 的客户端会照着这些变量去连代理。只对这两个进程去掉（NO_WORLD_PROXY），别的照旧
NO_WORLD_PROXY=(env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u all_proxy -u ALL_PROXY
  -u no_proxy -u NO_PROXY)
REPO_DIR="$(cd "$SIM_DIR/.." && pwd)"
RUN_DIR="${RUN_DIR:-/run/masksim}"
# 隧道程序 mask-tunnel（本项目用上游 sing-box 打补丁编的，D95），由 sim/build-singbox.sh 生成。路由器和模拟世界里的
# VPS、Tailscale 出口节点都用它
SINGBOX="${SINGBOX:-$SIM_DIR/bin/mask-tunnel}"
# Xray（D124，sim/build-xray.sh 生成）：路由器上的 privd 用它跑交给 Xray 的节点（--xray），VPS 上的 Xray 服务端也用它；
# XRAY_OLD 是上一个大版本（v25），当作还没升级的旧服务端。SIM_NO_XRAY=1 时 privd 不带 --xray 启动（设备上没有 Xray 的情形）
XRAY="${XRAY:-$SIM_DIR/bin/xray}"
XRAY_OLD="${XRAY_OLD:-$SIM_DIR/bin/xray-old}"
# VPS 上的 Xray 服务端用哪个程序：默认和路由器上的一样；升级 Xray 时指到升级前的版本，核对新客户端连得上旧服务端
XRAY_SERVER="${XRAY_SERVER:-$XRAY}"
SIM_NO_XRAY="${SIM_NO_XRAY:-}"
PYTHON="${PYTHON:-$(command -v python3)}"
PRIVD="${PRIVD:-$REPO_DIR/target/debug/privd}"        # cargo build 生成
PRIVD_GEN="${PRIVD_GEN:-$REPO_DIR/target/debug/privd-gen}"
# privparse 要静态链接（D88：沙箱里只有它自己，没有解释器和库），带测试钩子；sim/build-privparse.sh 生成
PRIVPARSE="${PRIVPARSE:-$REPO_DIR/target/sim/privparse}"
PRIVWEB="${PRIVWEB:-$REPO_DIR/target/debug/privweb}"
# 管理界面的证书（privweb 生成，紧急清除时 privd 删掉，§11.7）
WEB_CERT_DIR="$RUN_DIR/privweb"
PARSE_DIR="${PARSE_DIR:-/var/lib/masksim}"      # privparse 以 uid 1005 运行时用的副本
MODEL="${MODEL:-$SIM_DIR/model.json}"
PRIVD_SOCK="$RUN_DIR/privd.sock"
STATE_DIR="$RUN_DIR/state"         # privd 的 keystore 和加密配置（§11.7）
# 设备绑定模式的设备密钥：真机上在 TPM 的 NV 索引里（D81）。模拟环境没有 TPM，用 privd 测试构建才有的
# 文件后端（--insecure-test-device-key-dir，一个槽一个文件，没有任何保护）
DEVICE_KEY_DIR="$RUN_DIR/devkey"
# 引擎升级（§14.1、D84）：升级装的引擎放在这里；固件自带的引擎（$SINGBOX）算第 10 次发布；发布地址是模拟世界网站上的
# 一个目录（fakenet.py 的 /release/，内容在 $RUN_DIR/release，测试往里面放签好名的版本，sim/tests/test_upgrade.py）
ENGINE_DIR="$RUN_DIR/engines"
ENGINE_COUNTER=10
RELEASE_URL="https://www.site.test/release/"
# 固件升级（§14.2、§14.5、D96、D135）：镜像里写的版本、发布序号、平台放在 $FIRMWARE_INFO（测试改它来演"重启进了新固件"），
# 装过的最高序号在 $FIRMWARE_HIGHEST；sysupgrade（只用 -l、-b）换成记下收到什么的桩（sim/fake-sysupgrade.sh，状态在
# $FAKE_SYSUPGRADE）。引导分区（设备上的 /boot：环境块 grub/grubenv、两个内核、给新系统的备份）是一个 8 MB 的内存盘
# （$FAKE_BOOT，privd 启动之前挂好：privd 在自己的挂载命名空间里）；两个根分区是两个 512 MB 的稀疏文件（$SLOTS_DIR/a、b）；
# 内核参数（mask.slot）是一个文件；reboot 换成记下调用的桩（sim/fake-reboot.sh，状态在 $FAKE_REBOOT）；看门狗的
# "别重启"文件在 $SLOT_HOLD。"重启"由测试照 grub.cfg 的规则演（sim/tests/test_firmware_upgrade.py）
FIRMWARE_INFO="$RUN_DIR/firmware-info"
FIRMWARE_HIGHEST="$RUN_DIR/firmware-highest"
FAKE_SYSUPGRADE="$RUN_DIR/fake-sysupgrade"
FAKE_BOOT="$RUN_DIR/fake-boot"
SLOTS_DIR="$RUN_DIR/slots"
SIM_CMDLINE="$RUN_DIR/cmdline"
FAKE_REBOOT="$RUN_DIR/fake-reboot"
SLOT_HOLD="$RUN_DIR/slot-hold"
SIM_FIRMWARE_COUNTER=5
SIM_PASSWORD="${SIM_PASSWORD:-sim-admin-password}"
# 模拟环境里用小的 Argon2id 参数，测试快一些；真机默认 64 MiB、3 轮
KDF_ARGS=(--kdf-mem-kib "${KDF_MEM_KIB:-8192}" --kdf-iters 1)
ENGINE_BACKOFF_MS="${ENGINE_BACKOFF_MS:-2000}"
AUDIT_MS="${AUDIT_MS:-1000}"
# 有线客户端口的隔离检测（§7.3，D107）：路由器的物理口是上联口 eth0 和有线客户端口 lan1（和 guard/platform.nft 一样）。
# 检测旁听多久、看到别的路由器以后多久重新检测：设备上是 8 秒和 60 秒，这里缩短。旁听不能短于 4 秒左右：
# dnsmasq（很多家用路由器、光猫也是）给地址之前先 ping 一下这个地址，最多等 3 秒，OFFER 要这么久才来
PORT_DEVS="eth0 lan1"
# 当成接在交换芯片上的客户端口（D153：要互相隔离）。平时没有，test_wired.py 里有一项带着它启动 privd
SIM_SWITCH_PORTS="${SIM_SWITCH_PORTS:-}"
# WiFi 上联的客户端接口（§6.8）：模拟环境没有射频，平台脚本是桩（sim/wlup-hook.sh），状态在 $RUN_DIR/wlup。
# 平时没有这个网卡，测试自己建。SIM_NET_HOOK=1 时 privd 另带网络配置的平台脚本（桩 sim/net-hook.sh，WiFi 上联的
# 几行交给 wlup-hook.sh "连上"）：只有 WiFi 上联的测试这样启动 privd，别的测试照旧不带（模拟环境的拨号没有 ppp 网卡，
# 带着它的话 privd 换成拨号时要等 ppp 网卡的路由）
WIFI_UPLINK_DEV="wlup0"
SIM_NET_HOOK="${SIM_NET_HOOK:-}"
PORT_CHECK_MS="${PORT_CHECK_MS:-5000}"
PORT_RECHECK_SECS="${PORT_RECHECK_SECS:-3}"
# 登录（§12.3）：口令检查失败后的基础延迟（真机默认 1 秒，这里小一些，测试快），会话的空闲超时和最长寿命
AUTH_DELAY_MS="${AUTH_DELAY_MS:-200}"
SESSION_IDLE_SECS="${SESSION_IDLE_SECS:-1800}"
SESSION_MAX_SECS="${SESSION_MAX_SECS:-43200}"
# 多久查一次当前生效的线路（真机 180 秒，和最低延迟群组的测速间隔一样；没有客户端流量时不查），
# 查到一次不通和已经不通时多久再查（真机 30 秒）
LINE_CHECK_SECS="${LINE_CHECK_SECS:-3}"
LINE_RECHECK_SECS="${LINE_RECHECK_SECS:-2}"
# WiFi（privd/src/daemon/wifi.rs）：模拟环境没有射频，平台脚本是记下收到什么的桩（sim/wifi-hook.sh），
# 状态在 $RUN_DIR/wifi。改了 WiFi 以后多久里要有人连上来（真机 300 秒），否则改回去
WIFI_CONFIRM_SECS="${WIFI_CONFIRM_SECS:-6}"
SETUP_SSID="mask-setup_nomap"
SETUP_WIFI_PASSWORD="setup-wifi-pw-0"
# 设置用 WiFi 是公开的（D93，固件里是 SETUP_WIFI_PUBLIC=1 firmware/build.sh 写进镜像的 /usr/share/mask/setup-wifi-public）：
# SETUP_WIFI_PUBLIC=1 sim/sim.sh up 时放上这个标记，向导第 2 步必须换掉 WiFi。privd 每次给视图时读它，测试也可以直接放上、拿掉
SETUP_WIFI_PUBLIC_FILE="$RUN_DIR/setup-wifi-public"

# 服务用户，和 guard/uids.nft 一致
UID_SINGBOX=1001
UID_XRAY=1002
UID_TORPT=1003
UID_TORPT_WIDE=1004
UID_PRIVPARSE=1005
UID_PRIVBOOT=1006   # 首次配置的引导解析（D76）
UID_PRIVWEB=1007    # 管理界面的网关（§12.3）：privd 的 socket 对它开放，请求按会话把关
UID_PRIVPORTAL=1008 # 网页登录的检测（D114，§6.9）
PORTAL_MARK=0x4d50  # 网页登录窗口里那台设备的包（guard.nft 的 PORTAL_MARK）
KWG_MARK=0x4d57  # 内核 WireGuard / AmneziaWG 接口发出的加密包（guard.nft 的 KWG_MARK，D137）
PORTAL_WINDOW_SECS="${PORTAL_WINDOW_SECS:-30}"  # 登录窗口开多久（真机 10 分钟）
# 引导解析用的 DoH：149.112.112.112 的证书里没有这个 IP（对照，必须被拒绝），9.9.9.9 是正常的
SIM_DOH="${SIM_DOH:-https://149.112.112.112/dns-query https://9.9.9.9/dns-query}"
# 网页登录的检测地址解析到的地址（ISP 的 DNS 回它，§6.9）
CAPTIVE_IP=93.184.216.80
# 模拟环境里 DoH 和 ISP 的 DNS 认识的名字
SIM_HOSTS=(www.site.test=93.184.216.34 other.site.test=93.184.216.34 vps-a.test=198.51.100.10
           vpn.l9.test=198.51.100.10)
# 对时主机（§6.6、D85）：和固件里编进去的名字一样，由网站命名空间里的 fakenet.py 扮演，各有自己的地址和证书
# （sim/timecerts.py 跟着当前时间生成）。测试在 $RUN_DIR/timehosts/<主机>/ 里放 skew、down、cert 控制它们。
# 名字在出口（VPS）上解析：各台 VPS 的 /etc/hosts 里有它们，不经 8.8.8.8（那里的日志用来检查 DNS 有没有绕过隧道）
# cp.cloudflare.com 不对时：它是健康检查默认的 probe_url（没有回显地址时 sing-box 的延迟测试访问它，设备上就是这样）。
# 借对时主机的证书和地址，fakenet 对它记 probe、回 204
TIME_HOSTS=(www.cloudflare.com=93.184.216.41 www.google.com=93.184.216.42 www.apple.com=93.184.216.43
            www.microsoft.com=93.184.216.44 cp.cloudflare.com=93.184.216.45)
TIME_CTL="$RUN_DIR/timehosts"
# 客户端自检（I2，D132）用的 STUN 服务器：网站命名空间里的 fakenet（--stun）扮演，在出口解析（和对时主机一样，
# 各台 VPS 的 hosts 文件和 8.8.8.8 里都有）
STUN_HOST=stun.cloudflare.com=93.184.216.34
# privd 保存时间的文件（固件里是 /etc/mask/time）；对时失败后第一次重试的间隔（真机 60 秒）
TIME_FILE="$RUN_DIR/saved-time"
TIME_RETRY_SECS="${TIME_RETRY_SECS:-2}"
# 定期对时的间隔（真机 12 小时）
TIME_SYNC_SECS="${TIME_SYNC_SECS:-43200}"
# 订阅定时更新（D89，privd/src/daemon/subupdate.rs）：默认和真机一样（进入已保护状态 2–3 小时后第一次检查、之后每
# 24 小时前后 1 小时、失败 30 分钟起退避、订阅之间 1–5 分钟、配置被改过 5 分钟后重试）。整套测试比 2 小时短，
# 所以只有 sim/tests/test_sub_update.py 里专门的几项（缩短这几个值重启 privd，或者 privd ctl subscription-check）检查订阅
SUB_UPDATE_FIRST_MS="${SUB_UPDATE_FIRST_MS:-7200000}"
SUB_UPDATE_INTERVAL_MS="${SUB_UPDATE_INTERVAL_MS:-86400000}"
SUB_UPDATE_RETRY_MS="${SUB_UPDATE_RETRY_MS:-1800000}"
SUB_UPDATE_GAP_MS="${SUB_UPDATE_GAP_MS:-60000}"
SUB_UPDATE_SHORT_MS="${SUB_UPDATE_SHORT_MS:-300000}"
# 每天检查更新（D97，privd/src/daemon/updates.rs）：真机是进入已保护状态 2–3 小时后第一次检查。引擎这一项总在
# 时间表里（订阅只有开着定时更新的才在），一次长的测试会碰上，所以模拟环境默认 24 小时以后（privd 会提示不是设备上的
# 默认值）；sim/tests/test_updates.py 里专门的几项缩短它重启 privd，或者用 privd ctl update-check
UPDATE_FIRST_MS="${UPDATE_FIRST_MS:-86400000}"
UPDATE_INTERVAL_MS="${UPDATE_INTERVAL_MS:-86400000}"
UPDATE_RETRY_MS="${UPDATE_RETRY_MS:-1800000}"
UPDATE_GAP_MS="${UPDATE_GAP_MS:-60000}"
# 节点出口实测（D127，privd/src/daemon/measure.rs）：真机有客户端流量时每 15 秒测一个节点。别的测试数经隧道的请求
# （回显、trace），测量会混进去，所以模拟环境默认一天才测一个（privd 启动以后等这么久才测第一个，等于不测）；
# sim/tests/test_measure.py 缩短这几个值重启 privd。虚拟机里是设备上的默认值
MEASURE_EVERY_MS="${MEASURE_EVERY_MS:-86400000}"
MEASURE_TRAFFIC_MS="${MEASURE_TRAFFIC_MS:-600000}"
MEASURE_STALE_MS="${MEASURE_STALE_MS:-86400000}"
MEASURE_RETRY_MS="${MEASURE_RETRY_MS:-3600000}"
MEASURE_FLUSH_MS="${MEASURE_FLUSH_MS:-1800000}"
MEASURE_IDLE_MS="${MEASURE_IDLE_MS:-120000}"
MEASURE_REGROUP_MS="${MEASURE_REGROUP_MS:-1800000}"
# 引擎日志的级别（§11.1）：不设就和设备上一样（fatal，不记访问目标；测试都这样跑）。排查时可以设 warn、info、debug：
# privd 的诊断模式，引擎的日志（$RUN_DIR/privd/engine.log）里就有客户端访问的目的地和查询的名字
ENGINE_LOG_LEVEL="${ENGINE_LOG_LEVEL:-}"

NS_ALL=(ms-client ms-wired ms-router ms-isp ms-core ms-vpsa ms-vpsb ms-vpsc ms-web ms-hs ms-tsx)
# Tailscale / Headscale（D83、D86，T1）：自建的 Headscale（带内置的 DERP 和 STUN）在 ms-hs，地址固定，名字 hs.ts.test；
# 一个用 sing-box 的 tailscale 端点做出口节点（exit node）的机器在 ms-tsx。证书由 sim/timecerts.py 的 CA 签发。
# 给路由器用的预授权密钥（可重复用、临时节点）在 $TS_DIR/router-key
HEADSCALE="${HEADSCALE:-$SIM_DIR/bin/headscale}"   # 由 sim/build-headscale.sh 生成
TS_HOST=hs.ts.test
TS_HS_IP=203.0.113.10
TS_EXIT_IP=203.0.113.14
TS_EXIT_NAME=sim-exit
TS_DIR="$RUN_DIR/headscale"
# 第三批协议（L9，D121、D122）的服务端的证书、密钥、配置和状态（start_l9_world 每次 up 时重新生成）
L9_DIR="$RUN_DIR/l9"
TABLE_UPLINK=100
TABLE_TUNNEL=200


# 内核没开 IPv6（例如启动参数 ipv6.disable=1）时，跳过所有 IPv6 配置和测试
if [[ -d /proc/sys/net/ipv6 ]]; then HAVE_V6=1; else HAVE_V6=0; fi
v6() { [[ $HAVE_V6 == 1 ]] && "$@" || true; }

log() { printf '[sim] %s\n' "$*" >&2; }
nsx() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# spawn <ns> <名字> 命令...：在后台启动，pid 文件里记的就是这个命令本身（exec 不换进程号）
spawn() {
  local ns=$1 name=$2; shift 2
  mkdir -p "$RUN_DIR"
  rm -f "$RUN_DIR/$name.pid"
  ip netns exec "$ns" sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$RUN_DIR/$name.pid" "$@" \
    > "$RUN_DIR/$name.log" 2>&1 < /dev/null &
  for _ in $(seq 1 50); do [[ -s "$RUN_DIR/$name.pid" ]] && return 0; sleep 0.05; done
  log "启动 $name 失败"; return 1
}

ensure_users() {
  # 和 OpenWrt 一样从 0600 root:root 开始（docs/sim-findings.md 发现 15）：
  # privd 启动引擎前只给引擎的组开读写（0660），这里检验的就是这一步
  chown root:root /dev/net/tun
  chmod 0600 /dev/net/tun
  local name uid
  for pair in singbox:$UID_SINGBOX xray:$UID_XRAY torpt:$UID_TORPT torpt-wide:$UID_TORPT_WIDE privparse:$UID_PRIVPARSE \
              privboot:$UID_PRIVBOOT privweb:$UID_PRIVWEB privportal:$UID_PRIVPORTAL; do
    name=${pair%%:*}; uid=${pair##*:}
    if ! getent passwd "$uid" >/dev/null; then
      useradd --system --uid "$uid" --no-create-home --shell /usr/sbin/nologin "$name"
    fi
  done
}

# 在 ns1 里建：6.8 一类的内核在执行命令的命名空间里查重名，这台机器自己有网卡叫 eth0 时就建不了（File exists）
veth() { # veth <ns1> <if1> <ns2> <if2>
  ip -n "$1" link add "$2" type veth peer name "$4" netns "$3"
}

random_mac() { # 本地管理、单播的随机 MAC（§6.2）
  printf '02:%02x:%02x:%02x:%02x:%02x\n' $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256)) $((RANDOM%256))
}

# ------------------------------------------------------------
# 外部世界：ISP、骨干网、VPS、网站
# ------------------------------------------------------------
build_world() {
  for ns in "${NS_ALL[@]}"; do
    ip netns add "$ns"
    nsx "$ns" ip link set lo up
    mkdir -p "/etc/netns/$ns"
  done
  # 每个命名空间都要有自己的一份：没有的会用运行机的 /etc/resolv.conf，能不能解析全看是哪台机器（发现 96）
  for ns in ms-client ms-wired; do
    echo "nameserver 10.88.1.1" > "/etc/netns/$ns/resolv.conf"
  done
  echo "nameserver 127.0.0.1" > /etc/netns/ms-router/resolv.conf
  for ns in ms-vpsa ms-vpsb ms-vpsc ms-web ms-core ms-isp ms-hs ms-tsx; do
    echo "nameserver 8.8.8.8" > "/etc/netns/$ns/resolv.conf"
  done
  local h
  for ns in ms-vpsa ms-vpsb ms-vpsc; do
    { echo "127.0.0.1 localhost"; for h in "${TIME_HOSTS[@]}" "$STUN_HOST"; do echo "${h#*=} ${h%%=*}"; done; } > "/etc/netns/$ns/hosts"
  done

  veth ms-client c0   ms-router wl0
  # 有线客户端口（§6.7、§7.3）：路由器的 lan1 挂在 seg1 下面，另一头 ms-wired 的 w0 演接在这个口上的东西
  # （电脑，或者插错线的 ISP 路由器）。平时没有地址，测试按需要配
  veth ms-wired w0   ms-router lan1
  veth ms-router eth0 ms-isp    lan0
  veth ms-isp    wan0 ms-core   c-isp
  veth ms-core   c-vpsa ms-vpsa eth0
  veth ms-core   c-vpsb ms-vpsb eth0
  veth ms-core   c-vpsc ms-vpsc eth0
  veth ms-core   c-web  ms-web  eth0
  veth ms-core   c-hs   ms-hs   eth0
  veth ms-core   c-tsx  ms-tsx  eth0

  # ISP 路由器：家里局域网 192.168.1.0/24，对外 NAT 成 203.0.113.2
  nsx ms-isp ip addr add 192.168.1.1/24 dev lan0
  nsx ms-isp ip addr add 203.0.113.2/30 dev wan0
  nsx ms-isp ip link set lan0 up
  nsx ms-isp ip link set wan0 up
  nsx ms-isp ip route add default via 203.0.113.1
  nsx ms-isp sysctl -qw net.ipv4.ip_forward=1
  nsx ms-isp nft -f - <<'EOF'
table ip nat {
  chain postrouting { type nat hook postrouting priority srcnat; oifname "wan0" masquerade; }
}
EOF

  # 骨干网
  nsx ms-core ip addr add 203.0.113.1/30 dev c-isp
  nsx ms-core ip addr add 198.51.100.1/24 dev c-vpsa
  nsx ms-core ip addr add 192.0.2.1/24 dev c-vpsb
  nsx ms-core ip addr add 203.0.113.17/30 dev c-vpsc
  nsx ms-core ip addr add 93.184.216.1/24 dev c-web
  nsx ms-core ip addr add 203.0.113.9/30 dev c-hs
  nsx ms-core ip addr add 203.0.113.13/30 dev c-tsx
  for i in c-isp c-vpsa c-vpsb c-vpsc c-web c-hs c-tsx; do nsx ms-core ip link set "$i" up; done
  nsx ms-core ip route add 8.8.8.8/32 via 93.184.216.34
  nsx ms-core ip route add 9.9.9.9/32 via 93.184.216.34
  nsx ms-core ip route add 149.112.112.112/32 via 93.184.216.34
  nsx ms-core sysctl -qw net.ipv4.ip_forward=1

  # VPS 和网站
  nsx ms-vpsa ip addr add 198.51.100.10/24 dev eth0
  nsx ms-vpsb ip addr add 192.0.2.20/24 dev eth0
  nsx ms-vpsc ip addr add 203.0.113.18/30 dev eth0
  nsx ms-web  ip addr add 93.184.216.34/24 dev eth0
  nsx ms-web  ip addr add 8.8.8.8/32 dev lo
  nsx ms-web  ip addr add 9.9.9.9/32 dev lo
  nsx ms-web  ip addr add 149.112.112.112/32 dev lo
  for h in "${TIME_HOSTS[@]}"; do nsx ms-web ip addr add "${h#*=}/32" dev eth0; done
  # 另一台网站（far.test）：路由器自己不连它（健康检查、对时、DNS 都不是它），WireGuard 的重复测量拿它当客户端的目标
  nsx ms-web ip addr add 93.184.216.50/32 dev eth0
  # 证书很大的网站（big.site.test）：VPS-A 上带 ML-DSA-65 的 REALITY 入站拿它当握手目标（D124）。REALITY 把 ML-DSA-65 的
  # 签名（约 3.3 KB）放进目标证书消息的长度里，目标的证书消息要够大（真实网站的证书链一般 3–5 KB，模拟世界的
  # www.site.test 只有约 500 字节）
  nsx ms-web ip addr add 93.184.216.36/32 dev eth0
  # 网页登录的检测地址（captive.apple.com、connectivitycheck.gstatic.com，§6.9）：ISP 的 DNS 解析到这里，回"成功"
  nsx ms-web ip addr add "$CAPTIVE_IP/32" dev eth0
  nsx ms-vpsa ip link set eth0 up; nsx ms-vpsa ip route add default via 198.51.100.1
  # VPS-A 上 Hysteria2 的端口跳跃：一段 UDP 端口都转到监听端口（S1、§13）
  nsx ms-vpsa nft -f - <<'EOF'
table ip hop {
  chain pre { type nat hook prerouting priority dstnat; udp dport 20000-20100 redirect to :8443; }
}
EOF
  nsx ms-vpsb ip link set eth0 up; nsx ms-vpsb ip route add default via 192.0.2.1
  nsx ms-vpsc ip link set eth0 up; nsx ms-vpsc ip route add default via 203.0.113.17
  nsx ms-web  ip link set eth0 up; nsx ms-web  ip route add default via 93.184.216.1
  # Headscale 和出口节点
  nsx ms-hs  ip addr add "$TS_HS_IP/30" dev eth0
  nsx ms-hs  ip link set eth0 up; nsx ms-hs  ip route add default via 203.0.113.9
  nsx ms-tsx ip addr add "$TS_EXIT_IP/30" dev eth0
  nsx ms-tsx ip link set eth0 up; nsx ms-tsx ip route add default via 203.0.113.13

  # 手机：静态地址（DHCP、RA 以后由 dnsmasq/odhcpd 负责）
  nsx ms-client ip addr add 10.88.1.100/24 dev c0
  v6 nsx ms-client ip -6 addr add fdaa:bbbb:cccc:1::100/64 dev c0 nodad
  nsx ms-client ip link set c0 up
  nsx ms-client ip route add default via 10.88.1.1
  v6 nsx ms-client ip -6 route add default via fdaa:bbbb:cccc:1::1
  nsx ms-wired ip link set w0 up
}

# VPS 上的 Xray 服务端（D124）：start_vps_xray a|b|a-old，配置是 sim/conf/xray-<它>.json；a-old 在 VPS-A 上用旧版
# （$XRAY_OLD，v25），当作还没升级的服务端。都以 root 运行：路由器上的 Xray 以 uid 1002 运行，privd 启动时清掉
# uid 1002 的遗留进程，各命名空间共用一个进程号空间，服务端不能也用这个 uid。配置里证书的相对路径从
# XRAY_LOCATION_CERT（sim/conf）算起
start_vps_xray() {
  local bin=$XRAY_SERVER
  [[ $1 == *-old ]] && bin=$XRAY_OLD
  [[ -x "$bin" ]] || { log "缺少 Xray：$bin（先运行 sim/build-xray.sh）"; return 1; }
  spawn "ms-vps${1%%-*}" "vps$1-xray" env XRAY_LOCATION_CERT="$SIM_DIR/conf" "$bin" run -c "$SIM_DIR/conf/xray-$1.json"
}

start_world_services() {
  mkdir -p "$RUN_DIR"
  : > "$RUN_DIR/web.log"
  : > "$RUN_DIR/web-captive.log"
  : > "$RUN_DIR/dns-8888.log"
  : > "$RUN_DIR/doh.log"
  : > "$RUN_DIR/dns-isp.log"
  rm -f "$RUN_DIR"/{fakenet,vpsa,vpsb,vpsc,isp-dns}.pid "$RUN_DIR"/live-sub*.txt.{delay,status,userinfo}
  local certs="$SIM_DIR/conf/certs" h hosts=() names=()
  for h in "${SIM_HOSTS[@]}"; do hosts+=(--hosts "$h"); done
  # 对时主机：证书跟着当前时间生成，控制目录从空的开始（钟都准、都在、都用 ok 的证书）
  rm -rf "$TIME_CTL" "$RUN_DIR/timecerts"
  for h in "${TIME_HOSTS[@]}"; do
    hosts+=(--time-host "$h"); names+=("${h%%=*}"); mkdir -p "$TIME_CTL/${h%%=*}"
  done
  "$PYTHON" -I "$SIM_DIR/timecerts.py" "$RUN_DIR/timecerts" --plain "$TS_HOST" "${names[@]}"
  # 像 CDN 的节点的 HTTPS 记录（D117）：$RUN_DIR/https-rr/<名字> 里是 ECH 配置，测试改它马上生效。
  # 默认给 hidden.cdn.test 一条，配置和 VPS-A 上 cdn-ech-in 入站的密钥（certs/cdn-ech.keys）对应
  rm -rf "$RUN_DIR/https-rr"
  install -d -m 755 "$RUN_DIR/https-rr"
  install -m 644 "$certs/cdn-ech.configs" "$RUN_DIR/https-rr/hidden.cdn.test"
  # 网站同时开 HTTPS（TLS 1.3），给 REALITY 当握手目标；DoH 服务器也在这个命名空间里。127.0.0.1:5353 是只回
  # HTTPS 记录的明文 DNS，8.8.8.8 把 cdn.test 下的名字转给它
  spawn ms-web fakenet "$PYTHON" -I "$SIM_DIR/fakenet.py" --addr 93.184.216.34 --log "$RUN_DIR/web.log" \
    --tls-cert "$certs/www.site.test.crt" --tls-key "$certs/www.site.test.key" \
    --subs "$SIM_DIR/conf/subs" --live "$RUN_DIR/live-sub.txt" --release "$RUN_DIR/release" \
    --doh "9.9.9.9,$certs/doh.crt,$certs/doh.key" --doh "149.112.112.112,$certs/doh-nosan.crt,$certs/doh-nosan.key" \
    --doh-log "$RUN_DIR/doh.log" --dot --stun --https-rr "$RUN_DIR/https-rr" --dns 127.0.0.1:5353 \
    --time-certs "$RUN_DIR/timecerts" --time-ctl "$TIME_CTL" "${hosts[@]}"
  spawn ms-web fakenet-far "$PYTHON" -I "$SIM_DIR/fakenet.py" --addr 93.184.216.50 --log "$RUN_DIR/web-far.log" \
    --close-first
  # big.site.test 的证书：一张自签证书带 200 个名字，DER 约 5 KB；每次启动重新生成，不进仓库
  local big="$RUN_DIR/bigcert" san="DNS:www.site.test" i
  rm -rf "$big"; install -d -m 755 "$big"
  for i in $(seq 1 200); do san+=",DNS:pad-$i.big.site.test"; done
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=www.site.test \
    -addext "subjectAltName=$san" -keyout "$big/key" -out "$big/crt" 2> /dev/null
  spawn ms-web fakenet-big "$PYTHON" -I "$SIM_DIR/fakenet.py" --addr 93.184.216.36 --log "$RUN_DIR/web-big.log" \
    --tls-cert "$big/crt" --tls-key "$big/key"
  spawn ms-web fakenet-captive "$PYTHON" -I "$SIM_DIR/fakenet.py" --addr "$CAPTIVE_IP" --captive \
    --log "$RUN_DIR/web-captive.log"
  # ISP 路由器自己的 DNS（DHCP 发给家里设备的那个）：引导解析在 DoH 都连不上时才退回用它（D76）
  local addrs=()
  for h in "${SIM_HOSTS[@]}"; do addrs+=("--address=/${h%%=*}/${h#*=}"); done
  addrs+=("--address=/captive.apple.com/$CAPTIVE_IP" "--address=/connectivitycheck.gstatic.com/$CAPTIVE_IP")
  spawn ms-isp isp-dns dnsmasq --keep-in-foreground --no-resolv --no-hosts --bind-interfaces \
    --listen-address=192.168.1.1 "${addrs[@]}" --log-queries=extra --log-facility="$RUN_DIR/dns-isp.log" --user=root
  # 8.8.8.8：记录收到的每个查询和来源，用来检查 DNS 有没有绕过隧道。$RUN_DIR/dns-hosts 里的 hosts 文件
  # dnsmasq 自己盯着、改了马上生效：测试用它改一个名字解析出的地址（订阅里带域名的节点重新解析，D89）。
  # nx.test 下的名字一律 NXDOMAIN；别的不认识的名字回 REFUSED（解析失败，sim/tests/test_log_privacy.py 两种都用）；
  # cdn.test 下的名字转给网站命名空间里只回 HTTPS 记录的 DNS（上面的 fakenet）。
  # 对时主机也在这里（只有 A 记录）：经三层节点（WireGuard 这些）出去的连接由这个解析器解析，测这类节点的出口
  # 要经它找到 www.cloudflare.com（D127；代理类节点的服务器在自己命名空间的 hosts 文件里找）
  local times=()
  for h in "${TIME_HOSTS[@]}" "$STUN_HOST"; do times+=("--host-record=${h%%=*},${h#*=}"); done
  rm -rf "$RUN_DIR/dns-hosts"
  install -d -m 755 "$RUN_DIR/dns-hosts"
  nsx ms-web dnsmasq --keep-in-foreground --no-resolv --no-hosts --bind-interfaces \
    --listen-address=8.8.8.8 --except-interface=eth0 --hostsdir="$RUN_DIR/dns-hosts" --local-ttl=0 "${times[@]}" \
    --address=/site.test/93.184.216.34 --address=/far.test/93.184.216.50 --address=/vps-a.test/198.51.100.10 \
    --address=/vpn.l9.test/198.51.100.10 \
    --address="/ts.test/$TS_HS_IP" --address=/nx.test/ --server=/cdn.test/127.0.0.1#5353 \
    --log-queries=extra --log-facility="$RUN_DIR/dns-8888.log" \
    --pid-file="$RUN_DIR/dnsmasq.pid" --user=root > /dev/null 2>&1 < /dev/null &
  spawn ms-vpsa vpsa "$SINGBOX" run -c "$SIM_DIR/conf/vps-a.json" -D "$SIM_DIR/conf"
  # Shadowsocks 插件的服务端（D120）：插件在公网端口上收 TCP，转给 VPS-A 本机上的 Shadowsocks（只收 TCP）；
  # UDP 由同一端口上的 Shadowsocks 直接收（vps-a.json 的 ss-obfs-udp-in、ss-v2-udp-in）。
  # ss-v2ray-plugin 的服务端模式在 local 上监听、转给 remote
  local p; for p in obfs-server ss-v2ray-plugin; do
    command -v "$p" > /dev/null || { log "缺少 $p（apt-get install simple-obfs shadowsocks-v2ray-plugin）"; return 1; }
  done
  # 插件发现父进程不在了就退出（obfs-server 查 getppid）：sh 留着做它们的父进程，sim.sh 退出以后照样运行
  spawn ms-vpsa vpsa-obfs sh -c 'obfs-server "$@" & wait' sh -s 198.51.100.10 -p 9466 --obfs http -r 127.0.0.1:9476
  spawn ms-vpsa vpsa-v2ray sh -c 'ss-v2ray-plugin "$@" & wait' sh -server -tls -host l1.test -path /ss \
    -cert "$SIM_DIR/conf/certs/l1.test.crt" -key "$SIM_DIR/conf/certs/l1.test.key" \
    -localAddr 198.51.100.10 -localPort 9467 -remoteAddr 127.0.0.1 -remotePort 9477 -loglevel warning
  start_vps_xray a
  start_vps_xray a-old
  spawn ms-vpsb vpsb "$SINGBOX" run -c "$SIM_DIR/conf/vps-b.json" -D "$SIM_DIR/conf"
  start_vps_xray b
  spawn ms-vpsc vpsc "$SINGBOX" run -c "$SIM_DIR/conf/vps-c.json" -D "$SIM_DIR/conf"
  start_l9_world
  start_tailscale_world
}

# 第三批协议（L9，D121、D122）的服务端。VPS-A：OpenVPN 2.6 两个（UDP 1194：客户端证书、tls-crypt、`comp-lzo no`；
# TCP 1195：账号、tls-auth、`compress stub-v2`），ocserv 两个（AnyConnect，密码认证，自签证书；TCP、UDP 4443
# 走 DTLS，4444 只走 CSTP）；
# 都不让同一个身份同时有两个会话（OpenVPN 没开 duplicate-cn：新的把旧的挤下线；ocserv 的 max-same-clients 是 1：
# 拒绝新的），VPS-A 自己转发、做地址转换。VPS-B：sshd（22，只接密钥）；SOCKS5（1080）、HTTP（8080）是 vps-b.json
# 里的入站。证书、密钥每次重新生成，放在 $L9_DIR（测试从这里读，拼 .ovpn、算指纹）
start_l9_world() {
  local p d="$L9_DIR"
  for p in openvpn ocserv ocpasswd occtl /usr/sbin/sshd ssh-keygen openssl; do
    command -v "$p" > /dev/null || { log "缺少 $p（apt-get install openvpn ocserv openssh-server）"; return 1; }
  done
  rm -rf "$d" "$RUN_DIR/l9-oc"
  install -d -m 700 "$d"
  # OpenVPN 的 PKI：CA、服务器证书（serverAuth，客户端按 remote-cert-tls server 查）、客户端证书（clientAuth）
  local ossl=(openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30)
  "${ossl[@]}" -keyout "$d/ca.key" -out "$d/ca.crt" -subj /CN=l9-sim-ca \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  local who eku
  for who in server client; do
    [[ $who == server ]] && eku=serverAuth || eku=clientAuth
    "${ossl[@]}" -keyout "$d/$who.key" -out "$d/$who.crt" -subj "/CN=$who" -CA "$d/ca.crt" -CAkey "$d/ca.key" \
      -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
      -addext "extendedKeyUsage=$eku" 2>/dev/null
  done
  openvpn --genkey secret "$d/tc.key" > /dev/null
  openvpn --genkey secret "$d/ta.key" > /dev/null
  # 账号：用户名 alice，口令 $d/ovpn-password；校验脚本只比这一对（via-file：第一行用户名，第二行口令）
  printf '%s' "ovpn-$RANDOM$RANDOM" > "$d/ovpn-password"
  cat > "$d/checkpw.sh" <<EOF
#!/bin/sh
[ "\$(sed -n 1p "\$1")" = alice ] && [ "\$(sed -n 2p "\$1")" = "\$(cat '$d/ovpn-password')" ]
EOF
  chmod 700 "$d/checkpw.sh"
  local common=(--dev-type tun --topology subnet --ca "$d/ca.crt" --cert "$d/server.crt" --key "$d/server.key"
    --dh none --keepalive 10 60 --verb 3 --status-version 2 --local 198.51.100.10)
  local aead=(--data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305)
  spawn ms-vpsa vpsa-ovpn-udp openvpn "${common[@]}" "${aead[@]}" --port 1194 --proto udp --dev ovu0 \
    --server 10.9.0.0 255.255.255.0 --tls-crypt "$d/tc.key" --comp-lzo no --status "$d/ovpn-udp.status" 1
  spawn ms-vpsa vpsa-ovpn-tcp openvpn "${common[@]}" "${aead[@]}" --port 1195 --proto tcp-server --dev ovt0 \
    --server 10.9.1.0 255.255.255.0 --tls-auth "$d/ta.key" 0 --compress stub-v2 \
    --verify-client-cert none --username-as-common-name --script-security 2 \
    --auth-user-pass-verify "$d/checkpw.sh" via-file --status "$d/ovpn-tcp.status" 1
  # 第三个（UDP 1197，按名字 vpn.l9.test 导入）：客户端证书、tls-crypt-v2（服务端密钥生成客户端密钥）、
  # 只用 AES-256-CBC 和 SHA256 摘要（非 AEAD 的算法）
  openvpn --genkey tls-crypt-v2-server "$d/tc2-server.key" > /dev/null
  openvpn --tls-crypt-v2 "$d/tc2-server.key" --genkey tls-crypt-v2-client "$d/tc2-client.key" > /dev/null
  spawn ms-vpsa vpsa-ovpn-v2 openvpn "${common[@]}" --data-ciphers AES-256-CBC --port 1197 --proto udp --dev ovv0 \
    --server 10.9.2.0 255.255.255.0 --tls-crypt-v2 "$d/tc2-server.key" --auth SHA256 \
    --status "$d/ovpn-v2.status" 1
  # ocserv：自签证书（客户端按指纹固定）、密码文件里一个用户 bob
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -keyout "$d/oc.key" \
    -out "$d/oc.crt" -subj /CN=vpn.l9.test -addext subjectAltName=DNS:vpn.l9.test 2>/dev/null
  printf '%s' "oc-$RANDOM$RANDOM" > "$d/oc-password"
  printf '%s\n%s\n' "$(cat "$d/oc-password")" "$(cat "$d/oc-password")" | ocpasswd -c "$d/ocpasswd" bob
  # 两个 ocserv：4443 的 tls-priorities 开 TLS 1.3（DTLS 的密钥从 TLS 会话导出，引擎要 TLS 1.3 或 Extended Master
  # Secret 才能导出；客户端走 DTLS）；4444 用 ocserv 默认的 tls-priorities（协商出 TLS 1.2，导不出密钥，客户端只走
  # CSTP，即 TCP；发现 51）。
  # sec-mod 的套接字要让 nobody 的工作进程连得上，放在可以进入的目录里（$d 只有 root 能进）
  install -d -m 755 "$RUN_DIR/l9-oc"
  local oc port net
  for oc in dtls:4443:10.10.0.0 cstp:4444:10.10.1.0; do
    IFS=: read -r oc port net <<< "$oc"
    cat > "$d/ocserv-$oc.conf" <<EOF
auth = "plain[passwd=$d/ocpasswd]"
listen-host = 198.51.100.10
tcp-port = $port
udp-port = $port
run-as-user = nobody
run-as-group = nogroup
socket-file = $RUN_DIR/l9-oc/$oc.sock
occtl-socket-file = $d/occtl-$oc.sock
use-occtl = true
pid-file = $d/ocserv-$oc.pid
server-cert = $d/oc.crt
server-key = $d/oc.key
isolate-workers = false
max-clients = 16
max-same-clients = 1
max-ban-score = 0
keepalive = 300
dpd = 60
mobile-dpd = 300
try-mtu-discovery = false
cookie-timeout = 300
deny-roaming = false
device = oc$oc
predictable-ips = true
ipv4-network = $net
ipv4-netmask = 255.255.255.0
route = default
ping-leases = false
cisco-client-compat = true
dtls-legacy = true
EOF
    [[ $oc == dtls ]] && echo 'tls-priorities = "NORMAL:%SERVER_PRECEDENCE:-VERS-SSL3.0"' >> "$d/ocserv-$oc.conf"
    spawn ms-vpsa "vpsa-ocserv-$oc" ocserv -f -c "$d/ocserv-$oc.conf"
  done
  nsx ms-vpsa sysctl -qw net.ipv4.ip_forward=1
  nsx ms-vpsa nft -f - <<'EOF'
table ip l9nat {
  chain post { type nat hook postrouting priority srcnat; ip saddr { 10.9.0.0/16, 10.10.0.0/16 } oifname "eth0" masquerade; }
}
EOF
  # VPS-B 的 sshd：只接密钥（客户端密钥 $d/ssh_client），主机密钥 $d/ssh_host_ed25519_key；只做转发
  ssh-keygen -q -t ed25519 -N '' -C l9-host -f "$d/ssh_host_ed25519_key"
  ssh-keygen -q -t ed25519 -N '' -C l9-client -f "$d/ssh_client"
  cp "$d/ssh_client.pub" "$d/authorized_keys"
  mkdir -p /run/sshd
  cat > "$d/sshd_config" <<EOF
Port 22
ListenAddress 192.0.2.20
HostKey $d/ssh_host_ed25519_key
PidFile $d/sshd.pid
AuthorizedKeysFile $d/authorized_keys
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
AllowTcpForwarding yes
PermitTTY no
X11Forwarding no
LogLevel VERBOSE
EOF
  spawn ms-vpsb vpsb-sshd /usr/sbin/sshd -D -e -f "$d/sshd_config"
}

hs() { nsx ms-hs "${NO_WORLD_PROXY[@]}" "$HEADSCALE" -c "$TS_DIR/config.yaml" "$@"; }

# Headscale（内置 DERP、STUN）、一个出口节点、给路由器用的预授权密钥（D86）
start_tailscale_world() {
  [[ -x "$HEADSCALE" ]] || { log "找不到 headscale：$HEADSCALE（先运行 sim/build-headscale.sh）"; return 1; }
  rm -rf "$TS_DIR"; mkdir -p "$TS_DIR"; chmod 700 "$TS_DIR"
  # 默认的 DERP 表（Tailscale 自己的那些）不要：只有内置的这一个；不检查更新、不往外发日志
  cat > "$TS_DIR/config.yaml" <<HSCFG
server_url: https://$TS_HOST
listen_addr: $TS_HS_IP:443
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: false
tls_cert_path: $RUN_DIR/timecerts/$TS_HOST.crt
tls_key_path: $RUN_DIR/timecerts/$TS_HOST.key
noise:
  private_key_path: $TS_DIR/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: sim
    region_name: Sim DERP
    verify_clients: true
    stun_listen_addr: $TS_HS_IP:3478
    private_key_path: $TS_DIR/derp_server_private.key
    automatically_add_embedded_derp_region: true
    ipv4: $TS_HS_IP
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
node:
  expiry: 0
  ephemeral:
    inactivity_timeout: 30m
database:
  type: sqlite
  sqlite:
    path: $TS_DIR/db.sqlite
    write_ahead_log: true
log:
  level: warn
policy:
  mode: file
  path: ""
dns:
  magic_dns: false
  override_local_dns: false
  nameservers:
    global: []
unix_socket: $TS_DIR/headscale.sock
unix_socket_permission: "0700"
logtail:
  enabled: false
taildrop:
  enabled: false
HSCFG
  spawn ms-hs headscale "${NO_WORLD_PROXY[@]}" "$HEADSCALE" -c "$TS_DIR/config.yaml" serve
  for _ in $(seq 1 100); do [[ -S "$TS_DIR/headscale.sock" ]] && break; sleep 0.1; done
  [[ -S "$TS_DIR/headscale.sock" ]] || { log "headscale 没有启动："; tail -20 "$RUN_DIR/headscale.log" >&2; return 1; }
  hs users create sim > /dev/null
  local uid key id=""
  uid=$(hs users list -o json | "$PYTHON" -I -c 'import json,sys; print([u["id"] for u in json.load(sys.stdin) if u["name"]=="sim"][0])')
  # 路由器用的：可重复用、临时节点（D86：每次开机重新注册，状态只在内存盘里）
  hs preauthkeys create -u "$uid" --reusable --ephemeral -e 240h -o json \
    | "$PYTHON" -I -c 'import json,sys; print(json.load(sys.stdin)["key"])' > "$TS_DIR/router-key"
  chmod 600 "$TS_DIR/router-key"
  key=$(hs preauthkeys create -u "$uid" --reusable -e 240h -o json \
    | "$PYTHON" -I -c 'import json,sys; print(json.load(sys.stdin)["key"])')
  # 出口节点：一个只有 tailscale 端点的 sing-box，宣布自己是出口节点，经它出去的流量直接连。
  # 另有一个只在 ms-tsx 本机监听的 SOCKS 入口（127.0.0.1:1080），经 tailnet 连别的节点：测试拿它扮演
  # 同一个 Headscale 用户下的另一个节点，去敲路由器的 tailnet 地址（D86：路由器上不能有对 tailnet 开放的服务）
  # taildrop_directory：不写的话 sing-box 在当前目录（仓库的根）建一个空的 Taildrop 目录
  cat > "$TS_DIR/exit.json" <<TSX
{
  "log": { "level": "warn", "timestamp": true },
  "certificate": { "certificate_path": ["$RUN_DIR/timecerts/ca.crt"] },
  "dns": { "servers": [ { "type": "hosts", "tag": "hosts", "predefined": { "$TS_HOST": ["$TS_HS_IP"] } } ] },
  "endpoints": [ {
    "type": "tailscale", "tag": "ts", "state_directory": "$TS_DIR/exit-state", "auth_key": "$key",
    "taildrop_directory": "$TS_DIR/exit-state/taildrop",
    "control_url": "https://$TS_HOST", "hostname": "$TS_EXIT_NAME", "advertise_exit_node": true,
    "domain_resolver": "hosts"
  } ],
  "inbounds": [ { "type": "mixed", "tag": "probe", "listen": "127.0.0.1", "listen_port": 1080 } ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ],
  "route": { "rules": [ { "inbound": ["probe"], "outbound": "ts" } ], "final": "direct",
             "default_domain_resolver": "hosts" }
}
TSX
  # Tailscale 连 DERP 时自己核对证书（系统的根证书，不看 sing-box 的证书设置）：SSL_CERT_FILE 指到模拟环境的 CA
  spawn ms-tsx tsexit "${NO_WORLD_PROXY[@]}" SSL_CERT_FILE="$RUN_DIR/timecerts/ca.crt" "$SINGBOX" run -c "$TS_DIR/exit.json"
  # 出口节点注册上来以后批准它的出口路由
  for _ in $(seq 1 100); do
    id=$(hs nodes list -o json 2>/dev/null | "$PYTHON" -I -c '
import json,sys
for n in json.load(sys.stdin) or []:
    if sys.argv[1] in (n.get("given_name"), n.get("name")): print(n["id"])' "$TS_EXIT_NAME")
    [[ -n $id ]] && break; sleep 0.2
  done
  [[ -n $id ]] || { log "出口节点没有注册到 headscale："; tail -20 "$RUN_DIR/tsexit.log" >&2; return 1; }
  hs nodes approve-routes --identifier "$id" --routes 0.0.0.0/0 > /dev/null
}

# ------------------------------------------------------------
# 路由器开机：按 §7.1 的顺序
# ------------------------------------------------------------
router_preinit() {
  # 1. preinit：随机 MAC、eth0 关闭 IPv6（§6.2）。网口保持 down。
  nsx ms-router ip link set eth0 address "$(random_mac)"
  v6 nsx ms-router sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  v6 nsx ms-router sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
  v6 nsx ms-router sysctl -qw net.ipv6.conf.eth0.accept_ra=0
  nsx ms-router sysctl -qw net.ipv4.ip_forward=0
  nsx ms-router sysctl -qw net.ipv4.conf.all.rp_filter=0
  nsx ms-router sysctl -qw net.ipv4.conf.default.rp_filter=0
  # eth0 自己的值也要关：生效的是 all 和网卡自己的值里较大的那个，而网卡的值是进命名空间时从宿主机继承的
  # （Ubuntu 默认 2）。开着的话，没有隧道时 tunnel 表里只有 unreachable，上联口进来的回包全被内核丢掉，
  # 引导解析（D76）时通时不通（docs/sim-findings.md 发现 19）
  nsx ms-router sysctl -qw net.ipv4.conf.eth0.rp_filter=0
  # ARP 只用出口网卡上的地址当发送方、只回答问本网卡地址的请求（发现 26；privd 也会确认）
  nsx ms-router sysctl -qw net.ipv4.conf.all.arp_announce=2
  nsx ms-router sysctl -qw net.ipv4.conf.all.arp_ignore=1
  no_bridge_nf ms-router
  # 网段网桥 seg1，WiFi 接口 wl0 挂在下面
  nsx ms-router ip link add seg1 type bridge
  v6 nsx ms-router sysctl -qw net.ipv6.conf.seg1.disable_ipv6=0
  nsx ms-router ip link set wl0 master seg1
  nsx ms-router ip link set lan1 master seg1
}

router_load_guard() {
  local guard_file=${1:-$REPO_DIR/guard/guard.nft}
  # 2. "全部丢弃"的最小规则集
  nsx ms-router nft -f "$REPO_DIR/guard/guard-boot.nft"
  # 3. 原子替换成完整规则；失败就停在这里，网络不启动（§7.1 第 4 步）
  if ! nsx ms-router nft -I "$(dirname "$guard_file")" -I "$REPO_DIR/guard" -f "$guard_file"; then
    log "guard 加载失败：网络不启动"
    return 1
  fi
  # 校验：完整规则在，开机规则已被换掉
  local tables
  tables=$(nsx ms-router nft list tables)
  if ! grep -q "table inet guard$" <<<"$tables" || ! grep -q "table netdev guard_nd$" <<<"$tables" \
     || ! grep -q "table bridge guard_br$" <<<"$tables" || grep -q "guard_boot" <<<"$tables"; then
    log "guard 校验失败：网络不启动"
    return 1
  fi
}

router_policy_rules() { # 一族的规则；IPv6 和 IPv4 一样（D115，§6.10）
  local f=("$@")
  nsx ms-router ip "${f[@]}" rule add pref 1000 lookup main suppress_prefixlength 0
  nsx ms-router ip "${f[@]}" rule add pref 1100 uidrange $UID_SINGBOX-$UID_SINGBOX lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1101 uidrange $UID_XRAY-$UID_XRAY lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1102 uidrange $UID_TORPT-$UID_TORPT lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1103 uidrange $UID_TORPT_WIDE-$UID_TORPT_WIDE lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1104 uidrange $UID_PRIVBOOT-$UID_PRIVBOOT lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1105 uidrange $UID_PRIVPORTAL-$UID_PRIVPORTAL lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1106 fwmark $PORTAL_MARK lookup $TABLE_UPLINK
  nsx ms-router ip "${f[@]}" rule add pref 1107 fwmark $KWG_MARK lookup $TABLE_UPLINK
  # 服务用户在 uplink 表里查不到路由就到此为止，不落到 tunnel 表（docs/sim-findings.md 发现 26）
  nsx ms-router ip "${f[@]}" rule add pref 1150 uidrange $UID_SINGBOX-$UID_PRIVBOOT unreachable
  nsx ms-router ip "${f[@]}" rule add pref 1151 uidrange $UID_PRIVPORTAL-$UID_PRIVPORTAL unreachable
  nsx ms-router ip "${f[@]}" rule add pref 1152 fwmark $KWG_MARK unreachable
  local k # 快速通道（D137）：网段 K 的包按标记 0x4d60+K 查表 140+K
  for k in 0 1 2 3 4 5 6 7; do
    nsx ms-router ip "${f[@]}" rule add pref $((1160 + k)) fwmark "$(printf '0x%x' $((0x4d60 + k)))" lookup $((140 + k))
  done
  nsx ms-router ip "${f[@]}" rule add pref 1200 lookup $TABLE_TUNNEL
  nsx ms-router ip "${f[@]}" route add unreachable default metric 4096 table $TABLE_TUNNEL
}

router_policy_routing() { # §6.3
  router_policy_rules -4
  v6 router_policy_rules -6
}

router_network_up() {
  # 上联：模拟 DHCP 拿到的地址；默认路由写进 uplink 表，main 表里没有默认路由（§6.2）
  nsx ms-router ip addr add 192.168.1.50/24 dev eth0
  nsx ms-router ip link set eth0 up
  nsx ms-router ip route add default via 192.168.1.1 dev eth0 table $TABLE_UPLINK
  # DHCP 给的 DNS：OpenWrt 上由 udhcpc 的钩子记在内存盘里（firmware/files/etc/udhcpc.user.d），这里照样写一份
  install -d -m 700 "$RUN_DIR/upstream-dns"
  echo 192.168.1.1 > "$RUN_DIR/upstream-dns/eth0"
  # 客户端网段
  nsx ms-router ip addr add 10.88.1.1/24 dev seg1
  v6 nsx ms-router ip -6 addr add fdaa:bbbb:cccc:1::1/64 dev seg1 nodad
  nsx ms-router ip link set wl0 up
  nsx ms-router ip link set lan1 up
  nsx ms-router ip link set seg1 up
  nsx ms-router sysctl -qw net.ipv4.ip_forward=1
  v6 nsx ms-router sysctl -qw net.ipv6.conf.all.forwarding=1
}

# ---------------- privd（控制面守护进程，privd/） ----------------
# 建 tun-out、维护 guard 集合、生成配置、以无特权用户启动并监管引擎（mask-tunnel）、切换线路、审计，
# 都由 privd 完成。这里只负责启动它。

ctl() { "$PRIVD" ctl --socket "$PRIVD_SOCK" "$@"; }

privd_state() { ctl status 2>/dev/null | "$PYTHON" -I -c 'import json,sys; print(json.load(sys.stdin)["status"]["state"])'; }

# privparse 在 privd 建的沙箱里运行（D88）：动态链接的在沙箱里执行不了。给的不是静态链接的（例如对照修正之前的
# privd 时用它自己的 privparse）照样用，只提醒一句；比 privd/src 的源码旧时也提醒（改了代码忘了重新编）
privparse_check() {
  [[ -x "$PRIVPARSE" ]] || { log "找不到 privparse：$PRIVPARSE（先运行 sim/build-privparse.sh）"; return 1; }
  if ! "$PYTHON" -I -c 'import struct,sys
f=open(sys.argv[1],"rb"); h=f.read(64); off,=struct.unpack_from("<Q",h,32); sz,n=struct.unpack_from("<HH",h,54); f.seek(off)
sys.exit(any(struct.unpack_from("<I",f.read(sz))[0]==3 for _ in range(n)))' "$PRIVPARSE"; then
    log "注意：$PRIVPARSE 是动态链接的，在 privd 的沙箱里执行不了（sim/build-privparse.sh 编静态链接的）"
  fi
  if [[ -n $(find "$REPO_DIR/privd/src" -name '*.rs' -newer "$PRIVPARSE" -print -quit 2>/dev/null) ]]; then
    log "注意：$PRIVPARSE 比 privd/src 的源码旧（先运行 sim/build-privparse.sh）"
  fi
}

# 镜像里写的固件信息（firmware/build.sh 写进 /usr/share/mask 的三个文件）：没有就写成默认的（序号 SIM_FIRMWARE_COUNTER）
firmware_info_default() {
  [[ -s $FIRMWARE_INFO/firmware-counter ]] && return 0
  mkdir -p "$FIRMWARE_INFO"
  echo "25.12.6-mask.$SIM_FIRMWARE_COUNTER" > "$FIRMWARE_INFO/firmware-version"
  echo "$SIM_FIRMWARE_COUNTER" > "$FIRMWARE_INFO/firmware-counter"
  echo "x86-64-generic" > "$FIRMWARE_INFO/firmware-platform"
}

# 引导分区刚挂上（空的）：当成刚刷机，环境块 slot=a、A 的内核（只有 bzImage 的两个标记，0x55AA 和 HdrS），内核参数
# mask.slot=a，两个根分区是全零的稀疏文件
slots_default() {
  mkdir -p "$FAKE_BOOT/grub" "$SLOTS_DIR"
  [[ -s $FAKE_BOOT/grub/grubenv ]] && return 0
  local hdr=$'# GRUB Environment Block\nslot=a\n' s
  { printf '%s' "$hdr"; head -c $((1024 - ${#hdr})) /dev/zero | tr '\0' '#'; } > "$FAKE_BOOT/grub/grubenv"
  head -c 65536 /dev/zero > "$FAKE_BOOT/vmlinuz-a"
  printf '\x55\xaa' | dd of="$FAKE_BOOT/vmlinuz-a" bs=1 seek=510 conv=notrunc status=none
  printf 'HdrS' | dd of="$FAKE_BOOT/vmlinuz-a" bs=1 seek=514 conv=notrunc status=none
  echo "rootwait mask.slot=a" > "$SIM_CMDLINE"
  for s in a b; do
    rm -f "$SLOTS_DIR/$s"
    truncate -s 512M "$SLOTS_DIR/$s"
  done
}

# start_privd [auto|none]：启动 privd。auto（默认）：口令模式下用 SIM_PASSWORD 解锁，等到已保护
start_privd() {
  privparse_check
  mkdir -p "$STATE_DIR" "$DEVICE_KEY_DIR"
  chmod 700 "$STATE_DIR" "$DEVICE_KEY_DIR"
  rm -f "$PRIVD_SOCK"
  # privparse 和测试用 CA 复制出来：以 uid 1005 运行时不依赖仓库目录的权限（CA 由 privd 读，privparse 在沙箱里
  # 读不到文件）。
  # 不放 $RUN_DIR：某一版 GitHub 运行机镜像上，从 /run 下执行它被拒绝（EACCES，见 docs/sim-findings.md 发现 3）
  install -d -m 755 "$PARSE_DIR"
  install -m 755 "$PRIVPARSE" "$PARSE_DIR/privparse"
  # 模拟环境的 CA，加上对时主机的 CA（sim/timecerts.py）
  cat "$SIM_DIR/conf/certs/ca.crt" "$RUN_DIR/timecerts/ca.crt" > "$PARSE_DIR/ca.crt"
  chmod 644 "$PARSE_DIR/ca.crt"
  # 出口国家的离线库（D127）：测试网段对应几个国家（sim/conf/ipcountry.txt），和设备上的库同一个生成程序
  "$PRIVD_GEN" ipdb "$SIM_DIR/conf/ipcountry.txt" "$RUN_DIR/ipcountry.bin" 2> /dev/null \
    || { log "privd-gen ipdb 失败"; exit 1; }
  printf '#!/bin/sh\nexec bash %q %q "$@"\n' "$SIM_DIR/wifi-hook.sh" "$RUN_DIR/wifi" > "$PARSE_DIR/wifi-hook"
  printf '#!/bin/sh\nexec bash %q %q "$@"\n' "$SIM_DIR/wlup-hook.sh" "$RUN_DIR/wlup" > "$PARSE_DIR/wlup-hook"
  printf '#!/bin/sh\nexec bash %q %q "$@"\n' "$SIM_DIR/net-hook.sh" "$RUN_DIR/wlup" > "$PARSE_DIR/net-hook"
  local net_args=()
  [[ -n $SIM_NET_HOOK ]] && net_args=(--net-hook "$PARSE_DIR/net-hook")
  # 固件里保留清单的路径对应模拟环境里的哪里（桩按它把真的保留清单换成模拟环境的路径）
  printf '%s %s\n' /etc/privd/state/ "$STATE_DIR/" /etc/privweb/ "$WEB_CERT_DIR/" /etc/mask/engines/ "$ENGINE_DIR/" \
    /etc/mask/firmware-highest "$FIRMWARE_HIGHEST" /etc/mask/time "$TIME_FILE" \
    /etc/mask/wifi-radio "$RUN_DIR/wifi/kept-radio" /etc/mask/wifi "$RUN_DIR/wifi/kept" \
    > "$PARSE_DIR/fake-sysupgrade.map"
  printf '#!/bin/sh\nexec bash %q %q %q "$@"\n' "$SIM_DIR/fake-sysupgrade.sh" "$FAKE_SYSUPGRADE" \
    "$PARSE_DIR/fake-sysupgrade.map" > "$PARSE_DIR/fake-sysupgrade"
  chmod 755 "$PARSE_DIR/fake-sysupgrade"
  printf '#!/bin/sh\nexec bash %q %q "$@"\n' "$SIM_DIR/fake-reboot.sh" "$FAKE_REBOOT" > "$PARSE_DIR/fake-reboot"
  chmod 755 "$PARSE_DIR/fake-reboot"
  # 固件升级的参数：旧的 privd（D96 以前，`build-info` 里没有 firmware-keys）不认，不传（拿旧程序跑新测试、看它们
  # 失败时用）。先把输出整个读进来再找：pipefail 下 `privd build-info | grep -q` 会偶尔失败（grep 找到就退出，privd 接着写
  # 碰上 EPIPE、以非零退出），privd 就会不带固件参数启动
  local fw_args=() info
  info=$("$PRIVD" build-info 2>/dev/null || true)
  if grep -q '^firmware-keys=' <<<"$info"; then
    fw_args=(--firmware-info "$FIRMWARE_INFO" --firmware-highest "$FIRMWARE_HIGHEST"
      --sysupgrade "$PARSE_DIR/fake-sysupgrade" --firmware-boot-dir "$FAKE_BOOT")
    # 两个根分区（§14.5，D135 以后的 privd）
    grep -q '^firmware-slots=on' <<<"$info" && fw_args+=(--firmware-slots "$SLOTS_DIR/a,$SLOTS_DIR/b"
      --cmdline "$SIM_CMDLINE" --reboot "$PARSE_DIR/fake-reboot" --slot-hold "$SLOT_HOLD")
  else
    log "这个 privd 不支持固件升级（build-info 里没有 firmware-keys），不传固件升级的参数"
  fi
  firmware_info_default
  mkdir -p "$FAKE_BOOT"
  mountpoint -q "$FAKE_BOOT" || mount -t tmpfs -o size=8m,mode=755 tmpfs "$FAKE_BOOT"
  slots_default
  # 下面启动时清空 privd.log；旧的接到 privd-history.log 后面（测试数日志里的行时，privd 重启过也不漏）
  [[ -f "$RUN_DIR/privd.log" ]] && cat "$RUN_DIR/privd.log" >> "$RUN_DIR/privd-history.log"
  chmod 755 "$PARSE_DIR/wifi-hook" "$PARSE_DIR/wlup-hook" "$PARSE_DIR/net-hook"
  # Xray 也复制出来（和 privparse 一样）：privd 以 uid 1002 运行它，GitHub 运行机上 /home/runner 其他用户进不去
  # （docs/sim-findings.md）。先写新名字再改名：上一个 privd 起的 Xray 可能还在用旧文件
  local xray_args=()
  if [[ -z $SIM_NO_XRAY ]]; then
    local xray_bin=$XRAY
    if [[ -x $XRAY ]]; then
      install -m 755 "$XRAY" "$PARSE_DIR/xray.new" && mv -f "$PARSE_DIR/xray.new" "$PARSE_DIR/xray"
      xray_bin="$PARSE_DIR/xray"
    fi
    xray_args=(--xray "$xray_bin" --xray-uid "$UID_XRAY")
  fi
  spawn ms-router privd "$PRIVD" daemon --state-dir "$STATE_DIR" --run-dir "$RUN_DIR/privd" \
    --privparse "$PARSE_DIR/privparse" --privparse-uid "$UID_PRIVPARSE" --parse-extra-ca "$PARSE_DIR/ca.crt" \
    --engine "$SINGBOX" --socket "$PRIVD_SOCK" --engine-uid "$UID_SINGBOX" "${xray_args[@]}" \
    --engine-pidfile "$RUN_DIR/router-singbox.pid" --insecure-test-device-key-dir "$DEVICE_KEY_DIR" "${KDF_ARGS[@]}" \
    --engine-dir "$ENGINE_DIR" --engine-counter "$ENGINE_COUNTER" --release-url "$RELEASE_URL" \
    "${fw_args[@]}" \
    --restart-backoff-ms "$ENGINE_BACKOFF_MS" --audit-interval-ms "$AUDIT_MS" --line-check-secs "$LINE_CHECK_SECS" \
    --line-recheck-secs "$LINE_RECHECK_SECS" \
    --privboot-uid "$UID_PRIVBOOT" --bootstrap-doh "$SIM_DOH" --upstream-dns-dir "$RUN_DIR/upstream-dns" \
    --privportal-uid "$UID_PRIVPORTAL" --portal-window-secs "$PORTAL_WINDOW_SECS" \
    --default-echo-url "http://93.184.216.34/" \
    --web-uid "$UID_PRIVWEB" --auth-delay-ms "$AUTH_DELAY_MS" \
    --port-devs "$PORT_DEVS" ${SIM_SWITCH_PORTS:+--switch-ports "$SIM_SWITCH_PORTS"} --port-check-ms "$PORT_CHECK_MS" --port-recheck-secs "$PORT_RECHECK_SECS" \
    --wifi-uplink-dev "$WIFI_UPLINK_DEV" --wlup-hook "$PARSE_DIR/wlup-hook" "${net_args[@]}" \
    --session-idle-secs "$SESSION_IDLE_SECS" --session-max-secs "$SESSION_MAX_SECS" \
    --wifi-hook "$PARSE_DIR/wifi-hook" --wifi-confirm-secs "$WIFI_CONFIRM_SECS" \
    --setup-wifi-public "$SETUP_WIFI_PUBLIC_FILE" \
    --web-cert-dir "$WEB_CERT_DIR" --time-file "$TIME_FILE" --time-retry-secs "$TIME_RETRY_SECS" \
    --ip-country "$RUN_DIR/ipcountry.bin" \
    --time-sync-secs "$TIME_SYNC_SECS" \
    --sub-update-first-delay-ms "$SUB_UPDATE_FIRST_MS" --sub-update-interval-ms "$SUB_UPDATE_INTERVAL_MS" \
    --sub-update-retry-ms "$SUB_UPDATE_RETRY_MS" --sub-update-gap-ms "$SUB_UPDATE_GAP_MS" \
    --sub-update-short-retry-ms "$SUB_UPDATE_SHORT_MS" \
    --update-first-delay-ms "$UPDATE_FIRST_MS" --update-interval-ms "$UPDATE_INTERVAL_MS" \
    --update-retry-ms "$UPDATE_RETRY_MS" --update-gap-ms "$UPDATE_GAP_MS" \
    --measure-every-ms "$MEASURE_EVERY_MS" --measure-traffic-ms "$MEASURE_TRAFFIC_MS" \
    --measure-stale-ms "$MEASURE_STALE_MS" --measure-retry-ms "$MEASURE_RETRY_MS" --measure-flush-ms "$MEASURE_FLUSH_MS" \
    --measure-idle-ms "$MEASURE_IDLE_MS" --measure-regroup-ms "$MEASURE_REGROUP_MS" \
    ${ENGINE_LOG_LEVEL:+--engine-log-level "$ENGINE_LOG_LEVEL"}
  for _ in $(seq 1 50); do [[ -S "$PRIVD_SOCK" ]] && break; sleep 0.1; done
  [[ ${1:-auto} == none ]] && return 0
  if [[ $(privd_state) == locked ]]; then
    printf '%s\n' "$SIM_PASSWORD" | ctl unlock > /dev/null
  fi
  ctl wait protected 60 > /dev/null || { log "privd 没有进入 protected："; tail -20 "$RUN_DIR/privd.log" >&2; return 1; }
}

# privweb（管理界面的网关，§11.1）：以 root 启动、绑好网关地址的 443 和 80，然后自己变成 uid 1007。
# 和 privd 互不依赖：每个请求自己连 privd 的 socket，privd 重启了 privweb 照常
start_privweb() {
  [[ -x "$PRIVWEB" ]] || { log "找不到 privweb：$PRIVWEB（先运行 cargo build）"; return 1; }
  # 许可声明（D94，GET /licenses.txt）：固件里是构建时生成的 /usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt
  # （firmware/licenses.py）；模拟环境默认用仓库里管理界面的那一份（SIM_LICENSES 可以换成别的文件）。复制到 privweb
  # 读得到的地方：它放弃特权以后才读（uid 1007 进不了仓库所在的目录时也一样）
  install -d -m 755 "$PARSE_DIR"
  install -m 644 "${SIM_LICENSES:-$REPO_DIR/web/THIRD_PARTY_NOTICES}" "$PARSE_DIR/licenses.txt"
  spawn ms-router privweb "$PRIVWEB" --listen 10.88.1.1 --socket "$PRIVD_SOCK" --cert-dir "$WEB_CERT_DIR" \
    --uid "$UID_PRIVWEB" --gid "$UID_PRIVWEB" --licenses "$PARSE_DIR/licenses.txt"
  for _ in $(seq 1 100); do [[ -s "$WEB_CERT_DIR/cert.pem" ]] && return 0; sleep 0.05; done
  log "privweb 没有启动："; tail -5 "$RUN_DIR/privweb.log" >&2; return 1
}

# 首次启动向导做的事：选解锁方式、设管理员口令，再写入第一份配置
first_boot() {
  printf '%s\n' "$SIM_PASSWORD" | ctl init "${1:-passphrase}" > /dev/null
  ctl apply "$MODEL" > /dev/null
  ctl wait protected 60 > /dev/null
}

# 测试用：在 privd 之外手工以指定 uid 运行引擎（privd 的引擎先停掉）
manual_engine() {
  local uid=$1
  ctl engine stop > /dev/null
  for _ in $(seq 1 50); do [[ -s "$RUN_DIR/router-singbox.pid" ]] || break; sleep 0.1; done
  install -m 644 "$RUN_DIR/privd/engine.json" "$RUN_DIR/manual-engine.json"
  spawn ms-router manual-engine setpriv --reuid="$uid" --regid="$uid" --clear-groups \
    "$SINGBOX" run -c "$RUN_DIR/manual-engine.json"
}

# 运行目录里要能执行程序：引擎升级的测试从这里执行下载的新引擎，VPS-A 的 OpenVPN 服务端从这里执行口令检查脚本。
# 有的 GitHub 运行机把 /run 挂成 noexec（docs/sim-findings.md 发现 81），那时这些测试各自报 Permission denied；
# 这里先试一次，说清楚
check_run_dir_exec() {
  local probe="$RUN_DIR/.exec-probe" mnt
  printf '#!/bin/sh\nexit 0\n' > "$probe" && chmod 755 "$probe"
  if ! "$probe" 2> /dev/null; then
    rm -f "$probe"
    mnt=$(findmnt -no TARGET -T "$RUN_DIR" 2> /dev/null || echo "?")
    log "$RUN_DIR 里的程序执行不了（所在的文件系统 $mnt：$(findmnt -no OPTIONS -T "$RUN_DIR" 2> /dev/null)）。"
    log "重新挂成可以执行（mount -o remount,exec $mnt），或者用 RUN_DIR 换一个目录"
    exit 1
  fi
  rm -f "$probe"
}

cmd_up() {
  [[ $EUID -eq 0 ]] || { log "需要 root"; exit 1; }
  [[ -x "$SINGBOX" ]] || { log "找不到隧道程序：$SINGBOX（先运行 sim/build-singbox.sh）"; exit 1; }
  [[ -x "$PRIVD" ]] || { log "找不到 privd：$PRIVD（先运行 cargo build）"; exit 1; }
  cmd_down >/dev/null 2>&1 || true
  ensure_users
  mkdir -p "$RUN_DIR"
  check_run_dir_exec
  "$PRIVD_GEN" check "$MODEL" > /dev/null || { log "数据模型有错误：$MODEL"; exit 1; }
  # 从空白状态开始：没有 keystore，没有配置（相当于新设备）
  rm -rf "$STATE_DIR" "$DEVICE_KEY_DIR" "$ENGINE_DIR" "$RUN_DIR/release"
  rm -f "$RUN_DIR/privd.log" "$RUN_DIR/privd-history.log"
  # 固件也从刷完的镜像开始：默认的固件信息，没有装过的最高序号，sysupgrade 的桩没有记录
  rm -rf "$FIRMWARE_INFO" "$FAKE_SYSUPGRADE"
  rm -f "$FIRMWARE_HIGHEST"
  # 时钟也从新设备开始：没有保存的时间，开机以来没对过，测试用的时钟没有偏移
  rm -f "$TIME_FILE" "$RUN_DIR/privd/clock-state" "$RUN_DIR/privd/test-clock-offset"
  # WiFi 回到设置用 WiFi（铭牌上的那个）
  rm -rf "$RUN_DIR/wifi" "$WEB_CERT_DIR"
  mkdir -p "$RUN_DIR/wifi"
  printf '%s' "$SETUP_SSID" > "$RUN_DIR/wifi/setup-ssid"
  printf '%s' "$SETUP_WIFI_PASSWORD" > "$RUN_DIR/wifi/setup-password"
  printf '%s' sae > "$RUN_DIR/wifi/setup-encryption"
  rm -f "$SETUP_WIFI_PUBLIC_FILE"
  if [[ ${SETUP_WIFI_PUBLIC:-} == 1 ]]; then
    printf 'public\n' > "$SETUP_WIFI_PUBLIC_FILE"
    log "设置用 WiFi 标为公开的（SETUP_WIFI_PUBLIC=1）"
  fi
  build_world
  start_world_services
  router_preinit
  router_load_guard "${GUARD_FILE:-$REPO_DIR/guard/guard.nft}" || exit 2
  router_policy_routing
  router_network_up
  start_privd none
  start_privweb
  first_boot passphrase
  log "已启动"
}

cmd_down() {
  for ns in "${NS_ALL[@]}"; do
    if grep -qw "$ns" <<<"$(ip netns list)"; then
      local pids; pids=$(ip netns pids "$ns" 2>/dev/null || true)
      [[ -n "$pids" ]] && kill -9 $pids 2>/dev/null || true
      ip netns del "$ns" 2>/dev/null || true
    fi
    rm -rf "/etc/netns/$ns"
  done
  rm -f "$RUN_DIR"/*.pid "$PRIVD_SOCK"
  mountpoint -q "$FAKE_BOOT" 2>/dev/null && umount "$FAKE_BOOT" || true
}

cmd_status() {
  for ns in "${NS_ALL[@]}"; do
    grep -qw "$ns" <<<"$(ip netns list)" && echo "$ns: up ($(ip netns pids "$ns" | wc -l) 个进程)" || echo "$ns: -"
  done
}

# ------------------------------------------------------------
# OpenWrt 虚拟机代替路由器命名空间（firmware/qemu/，D71）
#
# ms-router 这时只当"机箱"：两个网桥把 QEMU 的 tap 口接到手机和 ISP 的网线上，
# 自己不配地址、关 IPv6、不开 STP，不发任何帧。虚拟机里 eth0 是 LAN（接手机），
# eth1 是 WAN（接 ISP）。ISP 路由器给家里局域网发 DHCP（真实环境里光猫做这件事）。
# ------------------------------------------------------------
# 固件的 OpenWrt 版本：和 firmware/build.sh 的一样（只写在那里），镜像的文件名里有它
OWRT_VER="${OWRT_VERSION:-$(sed -n 's/^VER="\${OWRT_VERSION:-\(.*\)}"$/\1/p' "$REPO_DIR/firmware/build.sh")}"
# VM_BOOT=efi 时默认用 UEFI 的镜像（vm_start）
VM_IMAGE="${VM_IMAGE:-$REPO_DIR/firmware/out/openwrt-$OWRT_VER-mask-x86-64-generic-squashfs-combined$([[ ${VM_BOOT:-bios} == efi ]] && echo -efi || true).img.gz}"
VM_DIR="${VM_DIR:-$REPO_DIR/firmware/out/vm}"
VM_WAN_FACTORY_MAC=52:54:00:4d:41:01   # 虚拟网卡的"出厂 MAC"，上联口上永远不该出现
# 客户机内存（MB）。默认 512：和最小的目标设备一样，内存盘（镜像、sysupgrade 拷的备份、第二阶段）的检查按它量过。
# 可以改大做比较（发现 40：第二阶段有时慢很多，诊断时比较过 512 和 1024）；算数的验收用默认值
VM_MEM="${VM_MEM:-512}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
# arm64 的 UEFI（qemu-efi-aarch64）
AAVMF_CODE="${AAVMF_CODE:-/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd}"
AAVMF_VARS="${AAVMF_VARS:-/usr/share/AAVMF/AAVMF_VARS.fd}"

# gunzip_sparse <in.gz> <out>：解压成稀疏文件。OpenWrt 自己的 combined 镜像末尾有元数据，gunzip 会警告
# trailing garbage 并返回 2，也算成功。在 || 后面调用（set -e 在里面不起作用，才能看两边的返回值）
gunzip_sparse() {
  gunzip -c "$1" | cp --sparse=always /dev/stdin "$2"
  local st=("${PIPESTATUS[@]}")
  [[ ${st[0]} == 0 || ${st[0]} == 2 ]] && [[ ${st[1]} == 0 ]]
}

# 网桥转发的帧不过三层的表，和 OpenWrt 一样（它不装 br_netfilter）。宿主机装了这个模块时，它默认把网桥转发的
# IPv4/IPv6 帧也交给本命名空间的 iptables、nft inet 表：模拟路由器三层的 forward 链会挡住网段内部的流量，二层表（§7.3）
# 要防的情况就看不出来（D107 之前的模拟环境正是这样，docs/sim-findings.md 发现 44）；宿主机内核关了 IPv6 时，它还把
# 网桥转发的 IPv6 帧全部丢掉（虚拟机世界里 ms-router 的网桥就是交换机，路由通告到不了虚拟机）。按命名空间关掉
no_bridge_nf() {
  local k
  for k in iptables ip6tables arptables; do
    [[ -e /proc/sys/net/bridge/bridge-nf-call-$k ]] && nsx "$1" sysctl -qw "net.bridge.bridge-nf-call-$k=0"
  done
  return 0
}

vm_world() {
  cmd_down >/dev/null 2>&1 || true
  mkdir -p "$RUN_DIR"
  build_world
  start_world_services
  isp_dhcp start
  v6 nsx ms-router sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  v6 nsx ms-router sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  no_bridge_nf ms-router
  local pair tap port br
  for pair in vtap0:wl0 vtap1:eth0; do
    tap=${pair%%:*}; port=${pair##*:}; br=br-$tap
    nsx ms-router ip tuntap add "$tap" mode tap
    # 不开 STP、不做组播侦听（开着的话网桥会自己发 IGMP 报告，混进 ISP 一侧的抓包）
    nsx ms-router ip link add "$br" type bridge stp_state 0 forward_delay 0 mcast_snooping 0
    nsx ms-router ip link set "$tap" master "$br"
    nsx ms-router ip link set "$port" master "$br"
    for i in "$tap" "$port" "$br"; do nsx ms-router ip link set "$i" up; done
  done
}

# ISP 路由器怎么给家里的设备地址：DHCP（默认）、不给（用户要手动填）、拨号（PPPoE）。D75
ISP_PPPOE_USER="${ISP_PPPOE_USER:-075512345678@isp}"
ISP_PPPOE_PASS="${ISP_PPPOE_PASS:-isp-secret-Pw9}"
isp_stop() { # isp_stop 名字
  [[ -f "$RUN_DIR/$1.pid" ]] && kill "$(cat "$RUN_DIR/$1.pid")" 2>/dev/null || true
  rm -f "$RUN_DIR/$1.pid"
}
isp_dhcp() {
  isp_stop isp-dhcp
  [[ ${1:-start} == start ]] || return 0
  : > "$RUN_DIR/isp.leases"
  spawn ms-isp isp-dhcp dnsmasq --keep-in-foreground --no-resolv --no-hosts --port=0 --bind-interfaces \
    --interface=lan0 --dhcp-range=192.168.1.100,192.168.1.199,1h --dhcp-option=3,192.168.1.1 \
    --dhcp-option=6,192.168.1.1 --dhcp-leasefile="$RUN_DIR/isp.leases" --log-dhcp --log-facility=- --user=root
}
# isp_portal on [drop] [sticky] | off：ISP 一侧的登录网关（§6.9、D114，sim/portal.py）。没登录过的 MAC 发往任何地方的
# TCP 80 转到 192.168.1.1:8080 的登录页，别的转发不通：TCP 443 回 RST（drop：不回）。sticky：登录以后发往检测地址的
# TCP 80 照样转到登录页（检测总回登录页，窗口不会因为检测回"成功"而关）。off：拆掉，登录过的记录一起清掉
isp_portal() {
  isp_stop isp-portal
  nsx ms-isp nft delete table ip portal 2>/dev/null || true
  [[ ${1:-on} == on ]] || return 0
  shift || true
  local r443="tcp dport 443 reject with tcp reset" sticky="" a
  for a in "$@"; do
    case $a in
      drop) r443="tcp dport 443 drop" ;;
      sticky) sticky="iifname "lan0" ip daddr $CAPTIVE_IP tcp dport 80 dnat to 192.168.1.1:8080" ;;
      *) log "portal on 的参数只有 drop、sticky：$a"; return 1 ;;
    esac
  done
  nsx ms-isp nft -f - <<EOF
table ip portal {
  set authed { type ether_addr; }
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "lan0" ether saddr != @authed tcp dport 80 dnat to 192.168.1.1:8080
    $sticky
  }
  chain gate {
    type filter hook forward priority filter; policy accept;
    iifname "lan0" ether saddr != @authed $r443
    iifname "lan0" ether saddr != @authed drop
  }
}
EOF
  : > "$RUN_DIR/portal.log"
  spawn ms-isp isp-portal "$PYTHON" -I "$SIM_DIR/portal.py" --log "$RUN_DIR/portal.log"
  for _ in $(seq 1 50); do grep -q "portal ready" "$RUN_DIR/isp-portal.log" 2>/dev/null && break; sleep 0.1; done
}

isp_pppoe() {
  isp_stop isp-pppoe
  nsx ms-isp ip link del pppac 2>/dev/null || true
  [[ ${1:-start} == start ]] || return 0
  spawn ms-isp isp-pppoe "$PYTHON" -I "$SIM_DIR/pppoe_ac.py" --iface lan0 \
    --user "$ISP_PPPOE_USER" --password "$ISP_PPPOE_PASS"
}

# vm_start [fresh|keep] [tpm|newtpm|notpm] [tis|crb]：开机。
#   fresh：丢掉上次的写入层，从刚刷完固件的状态开始（第一次开机），TPM 也换一块新的
#   tpm（默认）：带一块软件 TPM 2.0（swtpm），状态留在 $VM_DIR/tpm，关机再开还是同一块；
#   newtpm：换一块新的（同一块盘、TPM 被清除过或换了主板）；notpm：不接 TPM（D81 的"没有 TPM"）
#   tis（默认）：QEMU 的 tpm-tis，和独立的 TPM 芯片一样的接口；crb：QEMU 的 tpm-crb，Intel PTT 一类固件 TPM 的
#   接口（D82）。同一块 TPM 换个接口接，里面的东西不变。不给时看环境变量 VM_TPM_DEVICE（tpm-tis、tpm-crb）
#   环境变量 VM_BOOT=efi：用 UEFI（OVMF）开机，配 squashfs-combined-efi 镜像；UEFI 的变量存在 $VM_DIR/efivars.fd，
#   fresh 时重置。默认 bios
#   环境变量 VM_ARCH=aarch64（默认 x86_64）：arm64 的镜像（PLATFORM=armsr-armv8-generic firmware/build.sh，D153），
#   QEMU 的 virt 机器、UEFI 启动、没有 TPM（镜像的内核没有它的驱动）。在 x86-64 上是纯软件模拟
#   环境变量 VM_DISK_BUS=virtio|sata|nvme|usb、VM_NIC=virtio|e1000e：盘的接口和网卡的型号，默认都是 virtio。真机上是
#   后面几种（firmware/qemu/tests/test_vm_hardware.py），换成 PCIe 的主板（q35）
vm_start() {
  local tpm=${2:-tpm} dev
  case ${3:-} in
    tis) dev=tpm-tis ;;
    crb) dev=tpm-crb ;;
    "") dev=${VM_TPM_DEVICE:-tpm-tis} ;;
    *) log "TPM 接口只有 tis、crb：$3"; return 1 ;;
  esac
  [[ -f "$VM_IMAGE" ]] || { log "找不到镜像：$VM_IMAGE（先运行 firmware/build.sh）"; exit 1; }
  local arch=${VM_ARCH:-x86_64} boot=${VM_BOOT:-bios} ovmf_code=$OVMF_CODE ovmf_vars=$OVMF_VARS
  case $arch in
    x86_64) ;;
    aarch64) tpm=notpm boot=efi ovmf_code=$AAVMF_CODE ovmf_vars=$AAVMF_VARS ;;
    *) log "VM_ARCH 只有 x86_64、aarch64：$arch"; return 1 ;;
  esac
  mkdir -p "$VM_DIR"
  # 换成绝对路径：qemu-img 按差分盘所在的目录解析后备文件的相对路径（VM_DIR=firmware/out-wifitest/vm 会变成
  # firmware/out-wifitest/vm/firmware/out-wifitest/vm/base.img）
  VM_DIR=$(cd "$VM_DIR" && pwd)
  local base="$VM_DIR/base.img" src
  src=$(readlink -f "$VM_IMAGE")
  # 底盘按镜像的路径和时间重新解压：同一个 VM_DIR 换了镜像（例如 ext4 和 squashfs 两种 combined 镜像）时，
  # 只比时间会继续用旧的底盘
  if [[ ! -f "$base" || "$VM_IMAGE" -nt "$base" || "$(cat "$base.src" 2>/dev/null)" != "$src" ]]; then
    # 解压成稀疏文件：镜像里 B 槽和覆盖层都是零（D135），实际只占几十 MB
    gunzip_sparse "$VM_IMAGE" "$base.tmp" || { log "解压失败：$VM_IMAGE"; return 1; }
    mv "$base.tmp" "$base"
    echo "$src" > "$base.src"
    # 差分盘建在旧的底盘上，换了底盘就作废
    [[ -f "$VM_DIR/disk.qcow2" ]] && { log "镜像换了，差分盘重新建：$src"; rm -f "$VM_DIR/disk.qcow2"; }
  fi
  if [[ ${1:-} == fresh || ! -f "$VM_DIR/disk.qcow2" ]]; then
    rm -f "$VM_DIR/disk.qcow2" "$VM_DIR/efivars.fd"
    qemu-img create -q -f qcow2 -F raw -b "$base" "$VM_DIR/disk.qcow2"
    [[ $tpm == tpm ]] && tpm=newtpm
  fi
  local boot_args=()
  case $boot in
    bios) ;;
    efi)
      [[ -f "$VM_DIR/efivars.fd" ]] || cp "$ovmf_vars" "$VM_DIR/efivars.fd"
      boot_args=(-drive if=pflash,format=raw,readonly=on,file="$ovmf_code"
                 -drive if=pflash,format=raw,file="$VM_DIR/efivars.fd") ;;
    *) log "VM_BOOT 只有 bios、efi：$boot"; return 1 ;;
  esac
  local nic=virtio-net-pci machine=() disk_if=none disk_dev=()
  case ${VM_NIC:-virtio} in
    virtio) ;;
    e1000e) nic=e1000e machine=(-machine q35) ;;
    *) log "VM_NIC 只有 virtio、e1000e：$VM_NIC"; return 1 ;;
  esac
  case ${VM_DISK_BUS:-virtio} in
    virtio) disk_if=virtio ;;
    sata) machine=(-machine q35) disk_dev=(-device ich9-ahci,id=sata -device ide-hd,bus=sata.0,drive=disk0,bootindex=0) ;;
    nvme) machine=(-machine q35) disk_dev=(-device nvme,serial=disk0,drive=disk0,bootindex=0) ;;
    usb)
      # 插着 U 盘的电脑里还有一块自带的硬盘（SATA，有别的分区表）：U 盘多半不是 sda
      "$PYTHON" -I -c '
import struct, sys
with open(sys.argv[1], "wb") as f:
    f.truncate(256 << 20)
    f.seek(440)
    f.write(b"disk" + bytes(2) + struct.pack("<8B2I", 0, 0, 2, 0, 0x83, 0, 0, 0, 2048, (256 << 11) - 2048) + bytes(48) + b"\x55\xaa")
' "$VM_DIR/other.img" || { log "建不了另一块硬盘"; return 1; }
      machine=(-machine q35)
      disk_dev=(-drive file="$VM_DIR/other.img",format=raw,if=none,id=other -device ich9-ahci,id=sata
                -device ide-hd,bus=sata.0,drive=other
                -device qemu-xhci,id=xhci -device usb-storage,bus=xhci.0,drive=disk0,bootindex=0) ;;
    *) log "VM_DISK_BUS 只有 virtio、sata、nvme、usb：$VM_DISK_BUS"; return 1 ;;
  esac
  [[ $arch != aarch64 ]] || machine=(-machine virt,gic-version=3 -cpu cortex-a53)
  local tpm_args=()
  if [[ $tpm != notpm ]]; then
    [[ $tpm == newtpm ]] && rm -rf "$VM_DIR/tpm"
    mkdir -p "$VM_DIR/tpm"
    pid_alive swtpm && kill "$(cat "$RUN_DIR/swtpm.pid")" 2>/dev/null
    rm -f "$VM_DIR/swtpm.sock"
    # --terminate：QEMU 断开（关机）时退出，状态已经写进 $VM_DIR/tpm
    spawn ms-router swtpm swtpm socket --tpm2 --tpmstate dir="$VM_DIR/tpm" \
      --ctrl type=unixio,path="$VM_DIR/swtpm.sock" --terminate
    for _ in $(seq 1 50); do [[ -S "$VM_DIR/swtpm.sock" ]] && break; sleep 0.1; done
    [[ -S "$VM_DIR/swtpm.sock" ]] || { log "swtpm 没有启动"; tail -5 "$RUN_DIR/swtpm.log" >&2; return 1; }
    tpm_args=(-chardev socket,id=chrtpm,path="$VM_DIR/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm
              -device "$dev",tpmdev=tpm0)
  fi
  rm -f "$RUN_DIR/vm.serial" "$RUN_DIR/vm.monitor"
  # 控制台的完整记录（追加），出问题时看这里
  [[ ${1:-} == fresh ]] && : > "$RUN_DIR/vm-serial.log"
  printf '\n===== power on %s =====\n' "$(date +%T)" >> "$RUN_DIR/vm-serial.log"
  # 有 KVM 就用；没有就退回纯软件模拟，这时只给一个核：多核的软件模拟偶尔会在开机时卡死
  local accel=(-accel tcg -smp 1)
  [[ -w /dev/kvm && $arch == "$(uname -m)" ]] && accel=(-accel kvm -smp 2)
  # -no-reboot：客户机重启时 QEMU 退出，不热重启（纯软件模拟下热重启以后 GRUB 的计时会错乱，见
  # firmware/qemu/tests/conftest.py 的 restart）。sysupgrade 写完新固件以后的重启就是这样结束的，测试接着冷启动（keep）
  spawn ms-router vm "qemu-system-$arch" "${accel[@]}" "${machine[@]}" -m "$VM_MEM" -display none -no-reboot \
    "${boot_args[@]}" -drive file="$VM_DIR/disk.qcow2",format=qcow2,if=$disk_if,id=disk0 "${disk_dev[@]}" \
    -netdev tap,id=lan,ifname=vtap0,script=no,downscript=no -device "$nic",netdev=lan,mac=52:54:00:4d:41:00 \
    -netdev tap,id=wan,ifname=vtap1,script=no,downscript=no -device "$nic",netdev=wan,mac=$VM_WAN_FACTORY_MAC \
    -chardev socket,id=ser,path="$RUN_DIR/vm.serial",server=on,wait=off,logfile="$RUN_DIR/vm-serial.log",logappend=on \
    -serial chardev:ser -monitor unix:"$RUN_DIR/vm.monitor",server=on,wait=off "${tpm_args[@]}"
  for _ in $(seq 1 100); do [[ -S "$RUN_DIR/vm.serial" ]] && return 0; sleep 0.1; done
  log "QEMU 没有启动："; tail -5 "$RUN_DIR/vm.log" >&2; return 1
}

# isp6 on|off：只给 IPv6 的运营商（U3，DESIGN.md §6.10），一台单独的 OpenWrt 虚拟机（firmware/qemu/isp6/）。
# 宿主机的内核关了 IPv6，模拟环境的命名空间里做不了，所以放在虚拟机里。只在虚拟机世界（vm-world）里用：
# on 把路由器上联口的网桥 br-vtap1 从模拟环境的 ISP（ms-router 的 eth0）换到这台虚拟机的 eth0（vtap6l），
# 它的 eth1（vtap6w）经 br-vtap6w 接模拟环境的 ISP；off 拆掉、接回去。控制台在 $RUN_DIR/isp6.serial
ISP6_IMAGE="${ISP6_IMAGE:-$REPO_DIR/firmware/out-isp6/openwrt-$OWRT_VER-isp6-x86-64-generic-squashfs-combined.img.gz}"
isp6() {
  local dir="$RUN_DIR/isp6"
  [[ -f "$RUN_DIR/isp6vm.pid" ]] && { kill "$(cat "$RUN_DIR/isp6vm.pid")" 2>/dev/null || true; }
  for _ in $(seq 1 50); do pid_alive isp6vm || break; sleep 0.1; done
  nsx ms-router ip link del vtap6l 2>/dev/null || true
  nsx ms-router ip link del vtap6w 2>/dev/null || true
  nsx ms-router ip link del br-vtap6w 2>/dev/null || true
  nsx ms-router ip link set eth0 master br-vtap1
  [[ ${1:-on} == on ]] || return 0
  [[ -f "$ISP6_IMAGE" ]] || { log "找不到镜像：$ISP6_IMAGE（先运行 firmware/qemu/isp6/build.sh）"; return 1; }
  mkdir -p "$dir"
  gunzip -c "$ISP6_IMAGE" > "$dir/base.img" || [[ $? == 2 ]]
  rm -f "$dir/disk.qcow2"
  qemu-img create -q -f qcow2 -F raw -b "$dir/base.img" "$dir/disk.qcow2"
  local t
  for t in vtap6l vtap6w; do nsx ms-router ip tuntap add "$t" mode tap; done
  nsx ms-router ip link add br-vtap6w type bridge stp_state 0 forward_delay 0 mcast_snooping 0
  nsx ms-router ip link set eth0 nomaster
  nsx ms-router ip link set eth0 master br-vtap6w
  nsx ms-router ip link set vtap6w master br-vtap6w
  nsx ms-router ip link set vtap6l master br-vtap1
  for t in vtap6l vtap6w br-vtap6w; do nsx ms-router ip link set "$t" up; done
  local accel=(-accel tcg -smp 1)
  [[ -w /dev/kvm ]] && accel=(-accel kvm -smp 1)
  rm -f "$RUN_DIR/isp6.serial" "$RUN_DIR/isp6-serial.log"
  spawn ms-router isp6vm qemu-system-x86_64 "${accel[@]}" -m 256 -display none -no-reboot \
    -drive file="$dir/disk.qcow2",format=qcow2,if=virtio \
    -netdev tap,id=l6,ifname=vtap6l,script=no,downscript=no -device virtio-net-pci,netdev=l6,mac=52:54:00:4d:36:00 \
    -netdev tap,id=w6,ifname=vtap6w,script=no,downscript=no -device virtio-net-pci,netdev=w6,mac=52:54:00:4d:36:01 \
    -chardev socket,id=ser6,path="$RUN_DIR/isp6.serial",server=on,wait=off,logfile="$RUN_DIR/isp6-serial.log" \
    -serial chardev:ser6
  for _ in $(seq 1 600); do grep -q "isp6 ready" "$RUN_DIR/isp6-serial.log" 2>/dev/null && return 0; sleep 0.2; done
  log "只给 IPv6 的运营商没有起来："; tail -5 "$RUN_DIR/isp6-serial.log" >&2; return 1
}

vm_stop() {
  [[ -f "$RUN_DIR/vm.pid" ]] && kill "$(cat "$RUN_DIR/vm.pid")" 2>/dev/null || true
  for _ in $(seq 1 50); do pid_alive vm || break; sleep 0.1; done
  pid_alive vm && kill -9 "$(cat "$RUN_DIR/vm.pid")" 2>/dev/null
  # swtpm 在 QEMU 断开时自己退出；没退的话收掉
  for _ in $(seq 1 30); do pid_alive swtpm || return 0; sleep 0.1; done
  kill "$(cat "$RUN_DIR/swtpm.pid")" 2>/dev/null || true
}

pid_alive() { [[ -f "$RUN_DIR/$1.pid" ]] && kill -0 "$(cat "$RUN_DIR/$1.pid")" 2>/dev/null; }

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  ctl) shift; ctl "$@" ;;
  start-privd) start_privd "${2:-auto}" ;;
  start-privweb) start_privweb ;;
  unlock) printf '%s\n' "$SIM_PASSWORD" | ctl unlock > /dev/null && ctl wait protected 60 > /dev/null ;;
  first-boot) first_boot "${2:-passphrase}" ;;
  switch-line) ctl switch-line "$2" > /dev/null ;;
  start-singbox) ctl engine start > /dev/null && ctl wait protected 60 > /dev/null ;;
  stop-singbox)
    ctl engine stop > /dev/null
    for _ in $(seq 1 50); do [[ -s "$RUN_DIR/router-singbox.pid" ]] || break; sleep 0.1; done ;;
  kill-singbox) kill -9 "$(cat "$RUN_DIR/router-singbox.pid")" ;;
  manual-engine) manual_engine "$2" ;;
  stop-manual-engine)
    [[ -f "$RUN_DIR/manual-engine.pid" ]] && kill -9 "$(cat "$RUN_DIR/manual-engine.pid")" 2>/dev/null || true ;;
  reload-guard)  # 重新加载 guard；privd 如果已经因为 guard 被改动而断网，从紧急状态恢复
    router_load_guard "${GUARD_FILE:-$REPO_DIR/guard/guard.nft}"
    ctl recover > /dev/null
    ctl wait protected 60 > /dev/null ;;
  start-vps)  # start-vps a|b|c
    spawn "ms-vps$2" "vps$2" "$SINGBOX" run -c "$SIM_DIR/conf/vps-$2.json" -D "$SIM_DIR/conf" ;;
  start-vps-xray) start_vps_xray "$2" ;;  # start-vps-xray a|b|a-old
  vm-world) vm_world ;;
  vm-start) vm_start "${2:-}" "${3:-}" "${4:-}" ;;
  vm-stop) vm_stop ;;
  isp-dhcp) isp_dhcp "${2:-start}" ;;
  isp-pppoe) isp_pppoe "${2:-start}" ;;
  portal) shift; isp_portal "$@" ;;  # portal on [drop] [sticky] | off：ISP 一侧的登录网关（§6.9）
  isp6) isp6 "${2:-on}" ;;  # isp6 on|off：只给 IPv6 的运营商（§6.10），虚拟机世界里用
  boot-only)  # 只做到加载 guard 为止，用于"guard 损坏时网络不启动"的测试
    cmd_down >/dev/null 2>&1 || true; ensure_users; build_world; router_preinit
    router_load_guard "${GUARD_FILE:-$REPO_DIR/guard/guard.nft}" ;;
  *) echo "用法：$0 up|down|status|ctl ...|start-privd|start-privweb|switch-line C|start-singbox|stop-singbox|kill-singbox|reload-guard|boot-only|vm-world|vm-start [fresh|keep] [tpm|newtpm|notpm] [tis|crb]|vm-stop|isp-dhcp start|stop|isp-pppoe start|stop|portal on [drop] [sticky]|off|isp6 on|off" >&2; exit 64 ;;
esac
