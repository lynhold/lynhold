"""WiFi 在真固件上（测试用的镜像变体，WIFI_TEST=1 firmware/build.sh）：内核模拟两个射频（mac80211_hwsim），
radio0 做 AP，radio1 挪进虚拟机里的另一个网络命名空间（sta）当手机，用 wpa_supplicant 连 AP。

检查：开机就发出设置用 WiFi（WPA3），手机连上能拿到 DHCP 地址、能打开管理端口；改 WiFi 以后没人从新 WiFi
连上来，到点改回原来的（手机用旧密码又连回来了，没有被关在外面）；用新密码连上来、发一个已登录的请求，
新设置就留下。固件升级保留用户的 WiFi（D101）：确认过的那组记下来，无线配置重新生成（新固件第一次开机的样子）
以后用的是它，手机用用户的密码连得上；真的固件升级（sysupgrade 写入序号 N+1 的测试变体镜像、重启）以后也是，
新系统开机过程中一直扫描，一次都没有发出设置用 WiFi。

测试变体模拟三个射频（firmware/build.sh 的 WIFI_TEST）：开机时都固定在 2.4 GHz 的 1 信道，radio0、radio1 做 AP，
第三个（phy2）不做 AP。前两项照旧把 radio1 挪进 sta 命名空间当手机；升级那一项用 phy2 当手机，两个 AP 都发着。

WiFi 上联（§6.8，test_wifi_uplink）：phy2 挪进 upap 命名空间当上游的 AP（酒店的 WiFi，6 信道，WPA2），虚拟机的网线
上联口 eth1 也挪进去和它桥在一起（网线从路由器上拔下来、插到酒店的 AP 上）。路由器扫描、密码错时回滚、经 WiFi 连上
（ISP 一侧抓包只有 DHCP 和入口、DHCP 不带主机名、随机 MAC、网卡层的链挂上），名称和密码不进日志和存储，酒店的 WiFi
要网页登录时检测、给手机开登录窗口、登录（§6.9，test_vm_portal.py 的 login_window），上游断了以后
断网保护、自己连回去，重启以后自己连回去、MAC 不变；空中不带名称探测（上游 AP 改成隐藏时连不回去），隐藏网络标了隐藏
才连得上。

设备上不留痕（§1.1 原则 6、§11.1，docs/sim-findings.md 发现 37）：手机每次运行用一个新的随机 MAC，DHCP 报一个带随机标签的
主机名（家里设备的名字）。连上、拿到地址以后，改回原来的 WiFi 以后，最后，各扫一遍 logread、dmesg、/tmp 下所有的文件
（/var/run 在里面）和存储（/overlay/upper）：主机名哪里都没有，手机的 MAC 只在租约文件里（没有主机名）。hostapd 两条
写 syslog 的路都收紧了：模块日志只记警告（无线配置的 log_level 4，首次开机生成的配置里就有），调试输出只记警告和错误
（/etc/init.d/wpad 给 hostapd 加了 -q，firmware/build.sh 打的补丁），所以 AP-STA-CONNECTED 这类事件行也没有了。
对照：最后把 AP 设到这个国家代码不允许的信道（US 的 14 信道），hostapd 的警告和错误照样进 syslog。
手机和 AP 在同一个内核里：内核记的 sta0 那一侧（手机自己的接口，"sta0: authenticate with …"）不算，
真设备上手机是另一台机器。

只在这个变体上跑（升级那一项还要序号 N+1 的测试变体镜像，都带测试公钥；FIRMWARE_NEXT_DIR 可以换目录）：
    WIFI_TEST=1 TEST_RELEASE_KEY=1 SETUP_WIFI_SSID=Setup-Test_nomap SETUP_WIFI_PASSWORD=setup-test-pw firmware/build.sh
    WIFI_TEST=1 TEST_RELEASE_KEY=1 SETUP_WIFI_SSID=Setup-Test_nomap SETUP_WIFI_PASSWORD=setup-test-pw \\
      FIRMWARE_COUNTER=2 OUT_DIR=firmware/out-wifitest-next firmware/build.sh
    VM_IMAGE=$(ls firmware/out-wifitest/openwrt-*-mask-wifitest-x86-64-generic-squashfs-combined.img.gz) \\
    VM_DIR=firmware/out-wifitest/vm WIFI_TEST=1 python3 -m pytest firmware/qemu/tests/test_wifi_hwsim.py
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import time
from pathlib import Path

import pytest

import test_vm_firmware_upgrade as fwu
from conftest import PASSWORD, REPO, RUN_DIR, assert_no_leak_across_mac, ensure_dhcp, isp_leases, simconf, vm_model

pytestmark = pytest.mark.skipif(not os.environ.get("WIFI_TEST"), reason="只在 WiFi 测试变体的镜像上跑（WIFI_TEST=1）")

SETUP = (os.environ.get("SETUP_WIFI_SSID", "Setup-Test_nomap"), os.environ.get("SETUP_WIFI_PASSWORD", "setup-test-pw"))
CONFIRM = 40
wait_until = simconf.wait_until

# 手机：每次运行一个新的随机 MAC（本地管理的单播地址）和 DHCP 报的主机名
STA_MAC = "02:" + ":".join(f"{b:02x}" for b in secrets.token_bytes(5))
STA_HOSTNAME = f"Alices-Phone-{secrets.token_hex(5)}"
# hostapd 的 syslog 级别（OpenWrt 无线配置 wifi-device 的 log_level：0 调试 … 2 信息（默认）、3 通知、4 警告）
HOSTAPD_LOG_LEVEL = "4"
# 手机那一侧的内核日志（手机的接口 sta0 和 AP 在同一个虚拟机的内核里）：真设备上没有
STA_SIDE = re.compile(r"\bsta0: ")
# syslog 的级别（logread 的"设施.级别"）
SYSLOG_LEVEL = re.compile(r"\b[a-z]+\.(emerg|alert|crit|err|warn|notice|info|debug)\b")
# hostapd 的启动命令（/etc/init.d/wpad，构建时加了 -q）
HOSTAPD_CMD = "/usr/sbin/hostapd -s -q -g /var/run/hostapd/global"

# privd 换成手工启动：只把等确认的时间改短（真机 300 秒），其余参数和 /etc/init.d/privd 一样
PRIVD_TEST = f""". /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --wifi-hook /usr/libexec/mask/wifi --wifi-confirm-secs {CONFIRM} 2>> /tmp/privd-test.log
"""

# 升级那一项：序号 N+1 的测试变体镜像（见开头）；用户的 WiFi 和 test_vm_firmware_upgrade.py 的一样（SSID 里有单引号，
# 密码里有空格、$、&、单引号，兼容 WPA2）
NEXT = Path(os.environ.get("FIRMWARE_NEXT_DIR", REPO / "firmware" / "out-wifitest-next"))
USER = fwu.USER_WIFI
# 测试变体里 AP 固定在 2.4 GHz 的 1 信道（firmware/files-wifitest/etc/hotplug.d/ieee80211/09-mask-wifitest）
FREQ = 2412
# iw 的 scan 先发扫描请求、之后才订阅"扫描结束"的通知（iw 的 scan.c 里自己写明了这个竞争）：开机过程中 CPU 忙，扫描在
# 它订阅以前就结束了，它就一直等下去。第三轮开发时查过：内核的扫描 20 毫秒就结束了（nl80211 的通知在），iw 还在等，
# 有一次等了两分钟以上。所以开机过程中的扫描（SCANNER）用一直开着的 iw event：先订阅，再发扫描请求，收到结束的
# 通知就取这次的结果（scan dump）。
# SCAN_ONCE：开机以后的单次扫描（看完整的结果），同样的竞争用看门狗兜底：最多等 5 秒，到时结束 iw、输出一行
# TIMEOUT，再取一次内核里的结果。看门狗的输出不接到管道上，免得管道等它的 sleep
SCAN_ONCE = f"""#!/bin/sh
rm -f /tmp/scan1.killed
ip netns exec sta iw dev sta0 scan freq {FREQ} flush 2>&1 &
i=$!
(sleep 5; touch /tmp/scan1.killed; kill $i) > /dev/null 2>&1 &
w=$!
wait $i
kill $w 2>/dev/null
if [ -e /tmp/scan1.killed ]; then
	echo TIMEOUT
	ip netns exec sta iw dev sta0 scan dump 2>&1
fi
"""
# 新系统开机过程中的扫描（升级那一项）：手机（sta 命名空间里的 sta0）一直主动扫 1 信道，每扫一次记一行：发请求和取到
# 结果的时间（开机以来的秒数）、根命名空间里 AP 接口（phyN-apM）的个数、privd 的套接字在不在、这一次扫到的 BSSID 和
# SSID（"=" 开头）。请求发不出去或扫描中止记成 "!"；10 秒没有结束的通知记成 "T"（这时重发）。flush：每次只看这一次
# 扫到的（不带之前缓存的）。nl80211 的命令号：34 扫描结束，35 扫描中止（镜像里的 iw 不带事件的名字）
SCANNER = f"""#!/bin/sh
st() {{ u=$(cut -d' ' -f1 /proc/uptime); a=$(ls /sys/class/net | grep -c -- '-ap[0-9]'); p=0; [ -S /var/run/privd.sock ] && p=1; }}
log() {{ echo "$u $(cut -d' ' -f1 /proc/uptime) $a $p $1" >> /tmp/scan.log; [ -e /tmp/scan.stop ] && {{ kill $e; exit 0; }}; }}
go() {{
	st
	until ip netns exec sta iw dev sta0 scan trigger freq {FREQ} flush > /dev/null 2>&1 < /dev/null; do
		log '!|'; sleep 1; st
	done
}}
rm -f /tmp/scan.fifo; mkfifo /tmp/scan.fifo
ip netns exec sta iw event > /tmp/scan.fifo 2>&1 < /dev/null &
e=$!
exec 3< /tmp/scan.fifo
sleep 1
go
while :; do
	if read -t 10 -r l <&3; then
		case "$l" in
		sta0*"event 34"*|sta0*"scan finished"*) ;;
		sta0*"event 35"*|sta0*"scan aborted"*) log '!|'; go; continue ;;
		*) continue ;;
		esac
		log "$(ip netns exec sta iw dev sta0 scan dump < /dev/null 2>&1 | sed -n -e 's/^BSS \\([0-9a-f:]\\{{17\\}}\\).*/\\1/p' \\
			-e 's/^[[:space:]]*SSID: /=/p' -e 's/^command failed.*/!/p' | tr '\\n' '|')"
	else
		log 'T|'; sleep 1
	fi
	go
done
"""

# 手机这一侧：udhcpc 拿到地址就配上
UDHCPC = """#!/bin/sh
case "$1" in bound|renew) ip addr flush dev "$interface"; ip addr add "$ip/$mask" dev "$interface" ;; esac
"""


def as_user(user: str, *args: str, env: str = "") -> str:
    return f"{env} start-stop-daemon -S -p /tmp/.no-such.pid -c {user} -x /usr/sbin/privd -- ctl " + " ".join(args)


def _json(out: str) -> dict:
    start = out.find("{")
    return json.JSONDecoder().raw_decode(out[start:])[0] if start >= 0 else {"raw": out}


def _sta(vm, ssid: str, password: str, wpa2: bool = False) -> None:
    """手机（sta 命名空间里的 radio1）用这个 SSID 和密码连（WPA3-SAE），先断开之前的"""
    vm.rc("kill $(cat /tmp/sta.pid 2>/dev/null) 2>/dev/null; sleep 1")
    if wpa2:
        # 只会 WPA2 的老设备：PSK，不用 PMF
        net = f' ssid="{ssid}"\n key_mgmt=WPA-PSK\n proto=RSN\n psk="{password}"\n ieee80211w=0\n'
    else:
        net = f' ssid="{ssid}"\n key_mgmt=SAE\n sae_password="{password}"\n ieee80211w=2\n'
    vm.put("/tmp/sta.conf", "network={\n" + net + "}\n")
    vm.sh("ip netns exec sta ip addr flush dev sta0")
    vm.sh("ip netns exec sta wpa_supplicant -B -P /tmp/sta.pid -i sta0 -c /tmp/sta.conf")


def _sta_online(vm) -> bool:
    """手机连上了：拿到 DHCP 地址、打开得了管理界面（privweb 的 HTTPS，guard 只对管理网段开放）"""
    if "Connected" not in vm.con.run("ip netns exec sta iw dev sta0 link")[0]:
        return False
    vm.con.run(f"ip netns exec sta udhcpc -i sta0 -n -q -t 3 -T 2 -x hostname:{STA_HOSTNAME} -s /tmp/udhcpc.sh", 30)
    if not re.search(r"inet 10\.88\.1\.\d+", vm.con.run("ip netns exec sta ip -4 addr show dev sta0")[0]):
        return False
    # 镜像里没有会 TLS 1.3 的客户端（uclient-fetch 用的 libustream-mbedtls 握不上，privweb 回协议版本的告警）：
    # 80 端口拿到 privweb 的 308，443 握手时收到 privweb 的回应，就说明经这个 WiFi 打得开管理界面
    req = "printf 'GET / HTTP/1.1\\r\\nHost: 10.88.1.1\\r\\n\\r\\n' | ip netns exec sta nc 10.88.1.1 80"
    redirect = vm.con.run(req, 20)[0]
    tls = vm.con.run("ip netns exec sta uclient-fetch -q -T 3 --no-check-certificate -O - https://10.88.1.1/ 2>&1", 20)[0]
    return "308 Permanent Redirect" in redirect and "Location: https://10.88.1.1/" in redirect and "alert" in tls


def _radios_for_the_test(vm) -> None:
    """模拟射频什么频段都支持，OpenWrt 默认挑最高的（6 GHz、自动选信道），模拟环境里起不来：固定在 2.4 GHz 的 1 信道
    （只改射频的这几项，AP 的名称、密码、加密方式不动）。radio1 不做 AP，挪进 sta 命名空间当手机"""
    vm.sh("uci set wireless.radio0.band=2g; uci set wireless.radio0.channel=1; uci set wireless.radio0.htmode=HT20; "
          "uci set wireless.radio1.disabled=1; uci commit wireless; ubus call network reload")
    assert wait_until(lambda: vm.rc("ls /sys/class/net/seg1/brif | grep -q ap") == 0, timeout=60, interval=2), \
        vm.sh("ls /sys/class/net/seg1/brif; iw dev; logread | grep -i hostapd | tail -20")
    vm.sh("ip netns add sta; ip netns exec sta ip link set lo up; iw phy phy1 set netns name sta")
    vm.sh("ip netns exec sta iw phy phy1 interface add sta0 type managed; "
          f"ip netns exec sta ip link set sta0 address {STA_MAC}; ip netns exec sta ip link set sta0 up")
    vm.put("/tmp/udhcpc.sh", UDHCPC)
    vm.sh("chmod 755 /tmp/udhcpc.sh")


def _station_traces(vm, phase: str, found: list[tuple[str, str, str]]) -> None:
    """设备上带这台手机的 MAC 或主机名的行：logread、dmesg、/tmp 下所有的文件（不算测试自己的两个：控制台工具放输出的
    /tmp/.con.out、串口 shell 的命令历史 /tmp/.busybox_ash_history）、存储。原样打印，记进 found（阶段、哪里、行）"""
    pat = f"-e {shlex.quote(STA_MAC)} -e {shlex.quote(STA_HOSTNAME)}"
    sinks = (
        ("logread", f"logread | grep -aiF {pat}"),
        ("dmesg", f"dmesg | grep -aiF {pat}"),
        ("/tmp", "find /tmp -type f ! -path /tmp/.con.out ! -path /tmp/.busybox_ash_history | "
                 f"xargs grep -aiHF {pat} 2>/dev/null"),
        ("/overlay/upper", f"find /overlay/upper -type f | xargs grep -aiHF {pat} 2>/dev/null"),
    )
    print(f"---- {phase}：带手机 MAC（{STA_MAC}）或主机名（{STA_HOSTNAME}）的行 ----")
    for where, cmd in sinks:
        out, _ = vm.con.run(f"{cmd} | cut -c1-400", timeout=120)
        for line in out.splitlines():
            if line.strip():
                print(f"[{where}] {line}")
                found.append((phase, where, line))


def _trace_problems(found: list[tuple[str, str, str]]) -> list[str]:
    """违反"设备上不留痕"的行（发现 37）：主机名出现在任何地方；logread、dmesg 里带手机 MAC 的行（手机那一侧的内核行除外）；
    /tmp 里租约文件以外带它的；存储里的"""
    bad, seen = [], set()
    for phase, where, line in found:
        key = (where, line.split(" ", 5)[-1] if where == "logread" else line)
        if key in seen:
            continue
        seen.add(key)
        tag = f"[{phase}][{where}] {line}"
        if STA_HOSTNAME.lower() in line.lower():
            bad.append(tag)
        elif STA_SIDE.search(line) and where in ("logread", "dmesg"):
            continue
        elif where == "/tmp" and line.startswith("/tmp/dhcp.leases:"):
            continue
        else:
            bad.append(tag)
    return bad


def test_setup_wifi_and_lockout_protection(vm):
    vm.ctl("init", "device", input=PASSWORD)
    vm.apply(vm_model())
    vm.wait_state("protected", timeout=240)
    found: list[tuple[str, str, str]] = []
    # 首次开机生成的无线配置（测试下面自己改 radio0 之前）：hostapd 的 syslog 级别
    first_boot_level = vm.con.run("uci -q get wireless.radio0.log_level; uci -q get wireless.radio1.log_level")[0].split()
    print("首次开机生成的无线配置里的 log_level：", first_boot_level)
    # 模拟射频在虚拟机自己的内核里（和运行测试的机器的内核、QEMU 的版本无关）。没有就说清楚，不往下走
    phys = vm.con.run("ls /sys/class/ieee80211/")[0].split()
    if not {"phy0", "phy1"} <= set(phys):
        mods = vm.con.run("lsmod | grep -i hwsim")[0]
        dmesg = vm.con.run("dmesg | grep -i -E 'hwsim|cfg80211' | tail -5")[0]
        pytest.fail(f"虚拟机里没有两个模拟射频（mac80211_hwsim）：/sys/class/ieee80211 = {phys}；lsmod：{mods!r}；"
                    f"dmesg：{dmesg!r}。这是测试变体（WIFI_TEST=1 firmware/build.sh）的镜像吗？")
    # 首次开机就按设置用 WiFi 发出 AP（构建镜像时定的，WPA3），挂在网段 1 的网桥上
    st = vm.sh("/usr/libexec/mask/wifi status")
    assert st.splitlines()[:3] == ["radio=1", "setup=1", "pending=0"] and f"ssid={SETUP[0]}" in st, st
    assert vm.sh("uci -q get wireless.default_radio0.encryption") == "sae"
    assert vm.sh("uci -q get wireless.radio0.country") == "US"
    _radios_for_the_test(vm)
    _sta(vm, *SETUP)
    assert wait_until(lambda: _sta_online(vm), timeout=60, interval=3), vm.sh("ip netns exec sta iw dev sta0 link; logread | tail -20")
    assert vm.sh("ip netns exec sta cat /sys/class/net/sta0/address") == STA_MAC
    leases = vm.sh("cat /tmp/dhcp.leases")
    print("租约：", leases)
    assert STA_MAC in leases.lower(), "经 WiFi 拿到了 DHCP 的地址（租约里有这台手机）"
    print("hostapd 的配置里的日志设置：", vm.con.run("grep -h '^logger_' /var/run/hostapd-*.conf")[0].split())
    _station_traces(vm, "连上、拿到地址以后", found)

    # 等确认的时间改短
    vm.put("/tmp/privd-test.sh", PRIVD_TEST)
    vm.sh("/etc/init.d/privd stop")
    assert wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; start-stop-daemon -S -b -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)
    token = _json(vm.con.run(f"printf '%s\\n' {PASSWORD} | " + as_user("privweb", "login"))[0])["session"]
    sess = f"PRIVD_SESSION={token}"

    # 改 WiFi，没人从新 WiFi 连上来：到点改回去，手机用旧密码又连上了
    r = _json(vm.con.run("printf '%s\\n' new-wifi-pass-1 | " + as_user("privweb", "wifi-set", "Home-Test_nomap", env=sess))[0])
    assert r["ok"] and r["wifi"]["confirm_within_secs"] == CONFIRM, r
    assert wait_until(lambda: "ssid=Home-Test_nomap" in vm.sh("/usr/libexec/mask/wifi status"), timeout=20, interval=1)
    assert wait_until(lambda: "Connected" not in vm.con.run("ip netns exec sta iw dev sta0 link")[0], timeout=30, interval=2), \
        "AP 换了 SSID 和密码，手机用旧的应该连不上"
    assert wait_until(lambda: "setup=1" in vm.sh("/usr/libexec/mask/wifi status"), timeout=CONFIRM + 30, interval=2), \
        "没人连上来，应该改回设置用 WiFi"
    assert wait_until(lambda: _sta_online(vm), timeout=90, interval=3), "改回去以后手机应该又连得上"
    v = _json(vm.con.run(as_user("privweb", "view", env=sess))[0])["view"]
    assert v["wifi"]["notice"] == "wifi_reverted" and v["wifi"]["setup"] is True, v["wifi"]
    _station_traces(vm, "改回原来的 WiFi、手机连回来以后", found)

    # 再改一次，手机用新密码连上来、发一个已登录的请求：留下新的
    r = _json(vm.con.run("printf '%s\\n' new-wifi-pass-2 | " + as_user("privweb", "wifi-set", "Home-Test_nomap", env=sess))[0])
    assert r["ok"], r
    assert wait_until(lambda: "ssid=Home-Test_nomap" in vm.sh("/usr/libexec/mask/wifi status"), timeout=20, interval=1)
    _sta(vm, "Home-Test_nomap", "new-wifi-pass-2")
    assert wait_until(lambda: _sta_online(vm), timeout=90, interval=3), vm.sh("ip netns exec sta iw dev sta0 link")
    assert _json(vm.con.run(as_user("privweb", "view", env=sess))[0])["ok"]
    assert "pending=0" in vm.sh("/usr/libexec/mask/wifi status")
    vm.sh(f"sleep {CONFIRM + 5}", timeout=CONFIRM + 30)
    st = vm.sh("/usr/libexec/mask/wifi status")
    assert "ssid=Home-Test_nomap" in st and "setup=0" in st, st
    assert _sta_online(vm)
    # WiFi 密码不加密（§11.7），在 UCI 里；但不在 privd 的存储和视图里
    assert "new-wifi-pass-2" not in json.dumps(_json(vm.con.run(as_user("privweb", "view", env=sess))[0]))
    assert vm.rc("grep -rqs new-wifi-pass-2 /etc/privd") != 0

    # 只会 WPA2 的设备：只用 WPA3（默认）时连不上；打开兼容老设备（WPA2/WPA3 过渡模式）以后连得上
    _sta(vm, "Home-Test_nomap", "new-wifi-pass-2", wpa2=True)
    time.sleep(20)
    assert "Connected" not in vm.con.run("ip netns exec sta iw dev sta0 link")[0], "只用 WPA3 时 WPA2 的设备不该连得上"
    r = _json(vm.con.run("printf '%s\\n' new-wifi-pass-2 | " +
                         as_user("privweb", "wifi-set", "--compat", "Home-Test_nomap", env=sess))[0])
    assert r["ok"], r
    assert wait_until(lambda: "encryption=sae-mixed" in vm.sh("/usr/libexec/mask/wifi status"), timeout=20, interval=1)
    assert vm.sh("uci -q get wireless.default_radio0.encryption") == "sae-mixed"
    assert wait_until(lambda: _sta_online(vm), timeout=90, interval=3), vm.sh("ip netns exec sta iw dev sta0 link")
    v = _json(vm.con.run(as_user("privweb", "view", env=sess))[0])["view"]  # 也是确认
    assert v["wifi"]["compat"] is True, v["wifi"]
    assert "pending=0" in vm.sh("/usr/libexec/mask/wifi status")
    _station_traces(vm, "最后", found)

    # 设备上不留痕（发现 37）：主机名哪里都没有，手机的 MAC 只在租约文件里；首次开机生成的配置就是这样
    bad = _trace_problems(found)
    assert not bad, f"设备上出现了手机的主机名或 MAC（{len(bad)} 行）：\n" + "\n".join(bad[:60])
    ps = vm.sh("ps w | grep -v grep | grep '/usr/sbin/hostapd'")
    print("hostapd：", ps)
    assert HOSTAPD_CMD in ps, ps
    assert vm.sh(f"grep -cF '{HOSTAPD_CMD}' /etc/init.d/wpad") == "1"

    # 对照：hostapd 的警告和错误照样进 syslog。AP 设到 US 不允许的 14 信道（2484 MHz）：模块日志的警告
    # （"Hardware does not support configured channel"，log_level 4 留着它）和调试输出里的错误
    # （"Could not select hw_mode and channel"，-q 留着它）；通知级别的（"Reloaded settings for phy …" 一类）没有
    vm.sh("logger -t mask-test hostapd-control-start")
    vm.sh("uci set wireless.radio0.channel=14; uci commit wireless; ubus call network reload")

    def control() -> str:
        out = vm.con.run("logread | sed -n '/hostapd-control-start/,$p' | grep -F 'hostapd: '")[0]
        ok = ("daemon.warn hostapd: phy0-ap0: IEEE 802.11 Hardware does not support configured channel" in out
              and "daemon.err hostapd: Could not select hw_mode and channel" in out)
        return out if ok else ""

    out = wait_until(control, timeout=60, interval=2)
    print("对照（14 信道）：\n" + out)
    assert out, vm.sh("logread | tail -30")
    assert not re.search(r"daemon\.(notice|info|debug) hostapd:", out), out
    assert first_boot_level == [HOSTAPD_LOG_LEVEL, HOSTAPD_LOG_LEVEL], \
        f"首次开机生成的无线配置里 hostapd 的 log_level 应该是 {HOSTAPD_LOG_LEVEL}：{first_boot_level}"
    assert all(vm.sh(f"uci -q get wireless.{r}.log_level") == HOSTAPD_LOG_LEVEL for r in ("radio0", "radio1"))
    levels = vm.con.run("grep -h '^logger_syslog_level=' /var/run/hostapd-*.conf")[0].split()
    assert levels and set(levels) == {f"logger_syslog_level={HOSTAPD_LOG_LEVEL}"}, levels


def test_kept_wifi_is_used_when_the_wifi_config_is_generated_again(vm):
    """固件升级保留用户的 WiFi（D101，DESIGN.md §14.2）。上一项最后经 privd 改的 WiFi（手机用新密码连上来、发了已登录的
    请求，确认了）记在 /etc/mask/wifi，在 sysupgrade 的保留清单里。新固件第一次开机时，可写分区里只有保留的文件：没有
    无线配置，board.json 重新生成（默认值是设置用 WiFi）。这里删掉这两个文件再重启：开机检测到射频时 OpenWrt 按
    board.json 生成无线配置，平台脚本的 restore 换上保留的那组。生成好的配置里就是用户的 WiFi，手机用用户的密码连得上；
    board.json 里没有用户的名称和密码。真的固件升级在 test_vm_firmware_upgrade.py（那里没有射频：手工放一个设置用
    WiFi 的 AP 再 restore）。"""
    user = ["Home-Test_nomap", "new-wifi-pass-2", "sae-mixed"]
    assert vm.sh("cat /etc/mask/wifi").splitlines() == user, "上一项确认过的 WiFi 应该记成升级要带过去的"
    assert vm.sh("ls -ln /etc/mask/wifi").split()[:4] == ["-rw-------", "1", "0", "0"]
    assert "/etc/mask/wifi" in vm.sh("sysupgrade -l").splitlines()
    vm.sh("rm /etc/config/wireless /etc/board.json; sync")
    vm.reboot()
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)
    print("模拟射频的模块在哪里加载：", vm.con.run("grep -l hwsim /etc/modules-boot.d/* /etc/modules.d/* 2>/dev/null")[0].split())
    assert wait_until(lambda: vm.rc("uci -q get wireless.radio1 && uci -q get wireless.default_radio1") == 0,
                      timeout=60, interval=2), vm.sh("ls /sys/class/ieee80211/; cat /etc/config/wireless")
    wireless = vm.sh("uci show wireless")
    print("重新生成的无线配置：\n" + wireless.replace("new-wifi-pass-2", "<用户的密码>"))
    for r in ("radio0", "radio1"):
        got = [vm.sh(f"uci -q get wireless.default_{r}.{o}") for o in ("ssid", "key", "encryption")]
        assert got == user, f"{r}：{got}"
        assert vm.sh(f"uci -q get wireless.{r}.log_level") == HOSTAPD_LOG_LEVEL
        assert vm.sh(f"uci -q get wireless.{r}.country") == "US"
    assert SETUP[1] not in wireless, "设置用 WiFi 的密码不该留在哪个 AP 上"
    st = vm.sh("/usr/libexec/mask/wifi status")
    assert st.splitlines()[:3] == ["radio=1", "setup=0", "pending=0"] and "ssid=Home-Test_nomap" in st, st
    board = vm.sh("cat /etc/board.json")
    assert SETUP[0] in board and "Home-Test" not in board and "new-wifi-pass-2" not in board, board
    assert vm.sh("cat /etc/mask/wifi").splitlines() == user, "用过以后留着：下一次升级照样带"
    _radios_for_the_test(vm)
    _sta(vm, "Home-Test_nomap", "new-wifi-pass-2")
    assert wait_until(lambda: _sta_online(vm), timeout=90, interval=3), \
        vm.sh("ip netns exec sta iw dev sta0 link; logread | tail -20")



def _radio_status(vm) -> tuple[dict[str, str], dict[str, list[str]]]:
    """平台脚本的 status：key=value 行，和每个射频的 device= 行（名字 → 频段、开、信道、频宽、可选的频宽、信道、雷达）"""
    kv, dev = {}, {}
    for ln in vm.sh("/usr/libexec/mask/wifi status").splitlines():
        k, _, v = ln.partition("=")
        if k == "device":
            f = v.split()
            dev[f[0]] = f[1:]
        else:
            kv[k] = v
    return kv, dev


def _wifi_radio(vm, sess: str, body: dict) -> dict:
    return _json(vm.con.run(f"printf '%s' {shlex.quote(json.dumps(body))} | " + as_user("privweb", "wifi-radio", env=sess))[0])


def test_country_channel_and_join(vm):
    """国家代码、频段和信道、加入 WiFi 的二维码（W1、W2、W4，DESIGN.md §6.5、D125）在真固件上。上一项留下的是用户的
    WiFi（Home-Test_nomap，兼容模式），radio0 在 US 的 1 信道，radio1 关着、挪去当手机。
    1. 平台脚本报国家代码和射频：可选的信道是 nl80211 按 US 报的（镜像里的 wireless-regdb：2.4 GHz 是 1–11）；
    2. 只改国家代码（经 privd，名称和密码不变）：UCI 里所有射频都是 DE、信道自动，内核的监管域跟着变成 DE，手机照旧连得上，
       已登录的请求确认以后 /etc/mask/wifi-radio 记下；DE 的 2.4 GHz 是 1–13 信道；
    3. 选 13 信道（US 没有的）：AP 在 2472 MHz 上，手机连得上，确认以后记下；DE 也没有的 14 信道、不认识的国家代码、全关掉都拒绝；
    4. wifi_join 给现在的名称、密码、加密方式；privd 的日志里没有密码和国家代码；
    5. 改成 6 信道、没人确认：到点整份改回 13 信道（RADIO 不变）；
    6. 普通的重启：已经有配置的射频不按 RADIO 改（手改成 1 信道的照旧）；无线配置重新生成（升级以后第一次开机的样子）：
       国家代码按 RADIO 用上（测试变体新生成的射频是 6 GHz，开机时再被固定到 2.4 GHz 的 1 信道，2.4 GHz 那一行对不上）"""
    user = ("Home-Test_nomap", "new-wifi-pass-2", "sae-mixed")
    vm.put("/tmp/privd-test.sh", PRIVD_TEST)
    vm.sh("/etc/init.d/privd stop")
    assert wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock /tmp/privd-test.log; start-stop-daemon -S -b -x /bin/sh -- /tmp/privd-test.sh")
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)
    token = _json(vm.con.run(f"printf '%s\\n' {PASSWORD} | " + as_user("privweb", "login"))[0])["session"]
    sess = f"PRIVD_SESSION={token}"

    def view() -> dict:
        return _json(vm.con.run(as_user("privweb", "view", env=sess))[0])["view"]["wifi"]

    # 1. 现状
    kv, dev = _radio_status(vm)
    print("射频：", dev)
    assert kv["country"] == "US" and kv["pending"] == "0", kv
    assert dev["radio0"][:4] == ["2g", "1", "1", "20"], dev
    assert {"20", "40"} <= set(dev["radio0"][4].split(",")), dev
    assert dev["radio0"][5] == ",".join(str(c) for c in range(1, 12)), "US 的 2.4 GHz 是 1–11 信道"
    assert dev["radio1"][1] == "0", dev
    w = view()
    assert w["country"] == "US" and len(w["countries"]) == 181 and w["radios"][0]["channels"] == list(range(1, 12)), w

    # 2. 只改国家代码
    r = _wifi_radio(vm, sess, {"country": "DE"})
    assert r["ok"], r
    assert wait_until(lambda: _radio_status(vm)[0]["country"] == "DE", timeout=20, interval=1)
    for d in dev:
        assert vm.sh(f"uci -q get wireless.{d}.country") == "DE", d
    assert vm.sh("uci -q get wireless.radio0.channel") == "auto"
    for o, want in zip(("ssid", "key", "encryption"), user):
        assert vm.sh(f"uci -q get wireless.default_radio0.{o}") == want, o
    assert wait_until(lambda: "country DE" in vm.sh("iw reg get"), timeout=60, interval=2), vm.sh("iw reg get")
    assert wait_until(lambda: _sta_online(vm), timeout=120, interval=3), vm.sh("ip netns exec sta iw dev sta0 link; iw dev")
    view()  # 确认
    assert wait_until(lambda: _radio_status(vm)[0]["pending"] == "0", timeout=10, interval=1)
    radio = vm.sh("cat /etc/mask/wifi-radio").splitlines()
    print("wifi-radio：", radio)
    assert radio[0] == "country=DE" and radio[1] == "2g 1 auto 20", radio
    assert vm.sh("ls -ln /etc/mask/wifi-radio").split()[:4] == ["-rw-------", "1", "0", "0"]
    assert "/etc/mask/wifi-radio" in vm.sh("sysupgrade -l").splitlines()
    chans = _radio_status(vm)[1]["radio0"][5].split(",")
    assert chans == [str(c) for c in range(1, 14)], f"DE 的 2.4 GHz 是 1–13 信道：{chans}"

    # 3. 13 信道；不对的拒绝
    r = _wifi_radio(vm, sess, {"radios": [{"name": "radio0", "on": True, "channel": 13, "width": 20}]})
    assert r["ok"], r
    assert wait_until(lambda: vm.sh("uci -q get wireless.radio0.channel") == "13", timeout=20, interval=1)
    # 换信道时 AP 接口会删掉、重建，中间零点几秒没有这个接口（CI 第二十八轮正好问在这时候）：不要求命令成功
    assert wait_until(lambda: "2472 MHz" in vm.con.run("iw dev phy0-ap0 info")[0], timeout=60, interval=2), vm.sh("iw dev")
    assert wait_until(lambda: _sta_online(vm), timeout=120, interval=3), vm.sh("ip netns exec sta iw dev sta0 link")
    view()
    assert wait_until(lambda: vm.sh("sed -n 2p /etc/mask/wifi-radio") == "2g 1 13 20", timeout=10, interval=1)
    for body, code in [
        ({"radios": [{"name": "radio0", "on": True, "channel": 14, "width": 20}]}, "wifi_channel_invalid"),
        ({"country": "XX"}, "wifi_country_invalid"),
        ({"radios": [{"name": "radio0", "on": False, "channel": None, "width": 20}]}, "wifi_all_off"),
        ({"radios": [{"name": "radio9", "on": True, "channel": None, "width": 20}]}, "wifi_radio_unknown"),
    ]:
        r = _wifi_radio(vm, sess, body)
        assert (r.get("ok"), r.get("error")) == (False, code), (body, r)
    assert vm.sh("uci -q get wireless.radio0.channel") == "13" and _radio_status(vm)[0]["pending"] == "0"

    # 4. 加入 WiFi 的二维码要的
    r = _json(vm.con.run(as_user("privweb", "wifi-join", env=sess))[0])
    assert r["ok"] and r["wifi_join"] == dict(zip(("ssid", "password", "encryption"), user)), r
    plog = vm.sh("cat /tmp/privd-test.log")
    assert user[1] not in plog and not re.search(r"\bDE\b|country=|device=", plog), plog[-2000:]

    # 5. 没人确认：整份改回去
    r = _wifi_radio(vm, sess, {"radios": [{"name": "radio0", "on": True, "channel": 6, "width": 40}]})
    assert r["ok"], r
    assert wait_until(lambda: vm.sh("uci -q get wireless.radio0.channel") == "6", timeout=20, interval=1)
    assert vm.sh("uci -q get wireless.radio0.htmode").endswith("40")
    assert wait_until(lambda: vm.sh("uci -q get wireless.radio0.channel") == "13", timeout=CONFIRM + 30, interval=2), \
        "没人连回来确认，射频的设置也要改回去"
    assert vm.sh("uci -q get wireless.radio0.htmode").endswith("20")
    assert vm.sh("sed -n 2p /etc/mask/wifi-radio") == "2g 1 13 20"
    # privd 等平台脚本改回去（含重新加载无线）以后才记提示；这期间的请求不算确认（Step::Reverting）
    assert wait_until(lambda: view()["notice"] == "wifi_reverted", timeout=60, interval=2), view()

    # 6. 重启：已经有配置的射频不动；重新生成的用上国家代码
    vm.sh("uci set wireless.radio0.channel=1; uci commit wireless; sync")
    vm.reboot()
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)
    assert wait_until(lambda: vm.rc("ls /sys/class/net/seg1/brif | grep -q ap") == 0, timeout=90, interval=2)
    assert vm.sh("uci -q get wireless.radio0.channel") == "1", "开机时已经有配置的射频不按 wifi-radio 改"
    assert vm.sh("uci -q get wireless.radio0.country") == "DE"
    assert vm.sh("sed -n 2p /etc/mask/wifi-radio") == "2g 1 1 20", "privd 启动时（keep）按现在的记"
    vm.sh("rm /etc/config/wireless /etc/board.json; sync")
    vm.reboot()
    vm.wait_privd()
    vm.wait_state("protected", timeout=240)
    assert wait_until(lambda: vm.rc("uci -q get wireless.radio1 && uci -q get wireless.default_radio1") == 0,
                      timeout=60, interval=2), vm.sh("ls /sys/class/ieee80211/; cat /etc/config/wireless")
    for d in ("radio0", "radio1"):
        assert vm.sh(f"uci -q get wireless.{d}.country") == "DE", d
        assert [vm.sh(f"uci -q get wireless.default_{d}.{o}") for o in ("ssid", "key", "encryption")] == list(user)
    print("重新生成以后：", vm.sh("uci show wireless | grep -E 'radio[0-9]\\.(band|channel|htmode|country|disabled)='"))
    assert "mask-wifi: restore" in vm.sh("dmesg | grep -F 'mask-wifi: restore' || true")

# ---------------- WiFi 上联（DESIGN.md §6.8，D111） ----------------
# 上游的 AP（酒店的 WiFi）：第三个射频（phy2）挪进 upap 命名空间，hostapd 在 6 信道发 WPA2 个人版（路由器自己的 AP 在
# 1 信道）。之后虚拟机的网线上联口 eth1 也挪进去，和 AP 接口桥在一起：网线从路由器上拔下来、插到酒店的 AP 上。路由器的
# 客户端接口（wlup0）连上它，经桥从模拟环境的 ISP 拿 DHCP 地址、连入口，ISP 一侧照常抓包。
# 名称里有单引号和空格，密码里有空格和 $
UP_SSID = "Hotel Lobby's WiFi"
UP_KEY = "hotel pass $1x"
# 隐藏网络（信标里没有名称，只回应带着它名称的探测请求）
HIDDEN_SSID = "Back Office"


def _upap_conf(ssid: str = UP_SSID, hidden: bool = False) -> str:
    return f"""interface=up0
bridge=br-up
driver=nl80211
ssid={ssid}
ignore_broadcast_ssid={int(hidden)}
hw_mode=g
channel=6
country_code=US
wpa=2
wpa_key_mgmt=WPA-PSK
wpa_passphrase={UP_KEY}
rsn_pairwise=CCMP
"""


# hostapd 在前台跑，输出（出错时有用）留在 /tmp/upap.log。镜像里的 hostapd 是精简版，调试输出里没有探测请求，所以空中
# 带不带名称探测按行为查（test_wifi_uplink 的隐藏网络那一段）
UPAP_RUN = """#!/bin/sh
exec ip netns exec upap /usr/sbin/hostapd -t /tmp/upap.conf > /tmp/upap.log 2>&1
"""
# upap 命名空间：phy2 挪进去建 up0（hostapd 再把它切成 AP、加进桥），桥 br-up 等着 eth1
UPAP_SETUP = """ip netns add upap
ip netns exec upap ip link set lo up
ip netns exec upap sysctl -w net.ipv6.conf.all.disable_ipv6=1 > /dev/null
ip netns exec upap sysctl -w net.ipv6.conf.default.disable_ipv6=1 > /dev/null
iw phy phy2 set netns name upap
ip netns exec upap iw phy phy2 interface add up0 type managed
ip netns exec upap ip link add br-up type bridge stp_state 0 forward_delay 0 mcast_snooping 0
ip netns exec upap ip link set br-up up
"""
# 设备上不留痕时不看的文件：测试自己的（上游 AP 的配置和调试输出）、控制台工具的
OWN_FILES = "! -path '/tmp/upap.*' ! -path /tmp/.con.out ! -path /tmp/.busybox_ash_history"
# 带着上游网络名称、密码的内存盘文件（§6.8）和它们的权限：netcfg 留的一份只有 root 能读；wifi-scripts 生成的 wpa_supplicant
# 配置只有 root 和 network 组（热插拔收紧）；UCI 的临时改动在 /tmp/.uci（目录只有 root 能进）
SECRET_FILES = {
    "/tmp/run/mask/wlup.conf": ("-rw-------", "root", "root"),
    "/tmp/run/wpa-supplicant-wlup0.conf": ("-rw-r-----", "root", "network"),
    "/tmp/.uci/wireless": None,
}


def _upap_start(vm) -> None:
    """hostapd 在前台跑（调试输出才出得来）：start-stop-daemon 记下进程号（exec 下来，就是 hostapd 的）。用 -p 认进程：
    只按 -x /bin/sh 认的话，privd 正在跑的平台脚本（也是 /bin/sh）会让它以为已经在跑了"""
    vm.sh("start-stop-daemon -S -b -m -p /tmp/upap.pid -x /bin/sh -- /tmp/upap.sh")
    assert wait_until(lambda: "ssid " in vm.con.run("ip netns exec upap iw dev up0 info")[0], timeout=30, interval=1), \
        vm.sh("tail -40 /tmp/upap.log")


def _upap_stop(vm) -> None:
    vm.rc("kill $(cat /tmp/upap.pid)")
    assert wait_until(lambda: "ssid " not in vm.con.run("ip netns exec upap iw dev up0 info")[0], timeout=30, interval=1)


def _upstream_ap(vm) -> None:
    """上游的 AP 发起来（见 UP_SSID 上面）。eth1 这时还在路由器上。upap 里关掉 IPv6：桥不往 ISP 一侧发自己的包"""
    vm.put("/tmp/upap.conf", _upap_conf())
    vm.put("/tmp/upap.sh", UPAP_RUN)
    vm.put("/tmp/upap.setup", UPAP_SETUP)
    vm.sh("sh -e /tmp/upap.setup")
    _upap_start(vm)


def _wl(vm) -> dict:
    return vm.ctl("view")["view"]["wlup"]


def _wait_state_with_traffic(vm, state: str, timeout: float) -> None:
    """断着时线路检查只在有客户端流量时按时查（§11.4）：等的时候手机（模拟环境的 ms-client，接在有线客户端口上）一直
    在试着上网"""
    ok = wait_until(lambda: (simconf.client_http(timeout=2), vm.status()["state"] == state)[1], timeout=timeout, interval=2)
    assert ok, vm.status()


def _connect(vm, ssid: str, key: str | None, timeout: float = 180) -> dict:
    """界面的"连接"：先回复、后台连；等到视图里有这一次的结果"""
    r = vm.ctl("wlup-connect", ssid, input=key, check=False) if key is not None else \
        vm.ctl("wlup-connect", "--open", ssid, check=False)
    assert r.get("ok") is True, r
    w = wait_until(lambda: (x := _wl(vm))["connecting"] is None and x["last"] and x, timeout=timeout, interval=2)
    assert w, _wl(vm)
    return w["last"]


def _own_aps_on_air(vm) -> int:
    """路由器自己的 AP 接口里正在发信标的个数（iw 的 info 里有信道，和平台脚本 wlup 的 ap_down 一样认）"""
    return sum("channel" in vm.con.run(f"iw dev {ap} info")[0] for ap in _aps(vm))


def _hooked(vm, chain: str) -> list[str]:
    out = vm.sh(f"nft list chain netdev guard_nd {chain}")
    m = re.search(r"devices = \{([^}]*)\}", out) or re.search(r'device "([^"]+)"', out)
    return sorted(re.findall(r'"?([\w.-]+)"?', m.group(1))) if m else []


def _set_elems(vm, name: str) -> list[str]:
    m = re.search(r"elements = \{([^}]*)\}", vm.sh(f"nft list set inet guard {name}"))
    return sorted(re.findall(r'"([^"]+)"', m.group(1))) if m else []


def _upstream_traces(vm) -> list[str]:
    """上游网络的名称、密码出现在哪里：logread、dmesg 的行，存储（/overlay/upper）和 /tmp 下带着它们的文件"""
    pat = f"-e {shlex.quote(UP_SSID)} -e {shlex.quote(UP_KEY)}"
    found = []
    for where, cmd in (("logread", f"logread | grep -aF {pat}"), ("dmesg", f"dmesg | grep -aF {pat}"),
                       ("/overlay/upper", f"find /overlay/upper -type f | xargs grep -alF {pat} 2>/dev/null"),
                       ("/tmp", f"find /tmp -type f {OWN_FILES} | xargs grep -alF {pat} 2>/dev/null")):
        out = vm.con.run(f"{cmd} | cut -c1-300", timeout=120)[0]
        found += [(where, ln.strip()) for ln in out.splitlines() if ln.strip()]
    return found


def _sta_state(vm) -> str:
    m = re.search(r"^state=(\S+)", vm.con.run("/usr/libexec/mask/wlup status")[0], re.M)
    return m.group(1) if m else ""


# 上游 AP 的 BSSID：phy2 自己的地址，和测试另起的两个（路由器从没见过它们带着名称）
UP_BSSID = "02:00:00:00:02:00"
FRESH_BSSID = "02:00:00:00:02:10"
HIDDEN_BSSID = "02:00:00:00:02:20"


def _upap_restart(vm, ssid: str = UP_SSID, hidden: bool = False, bssid: str = UP_BSSID) -> None:
    _upap_stop(vm)
    vm.sh(f"ip netns exec upap ip link set up0 down; ip netns exec upap ip link set up0 address {bssid}")
    vm.put("/tmp/upap.conf", _upap_conf(ssid, hidden))
    _upap_start(vm)


def _without_l2_update(cap) -> None:
    """上游 AP 的 hostapd 在设备关联上以后替它往桥上发一帧"二层更新"（802.2 LLC 的 XID，源地址是设备的 MAC，让交换机
    学到它）。这是上游 AP 发的，路由器没有发：从抓包里去掉，其余的照常检查"""
    from scapy.all import LLC

    cap.packets = [p for p in cap.packets
                   if not (p.haslayer(LLC) and p[LLC].dsap == 0 and p[LLC].ssap == 1 and p[LLC].ctrl == 0xAF)]


@pytest.fixture
def wifi_uplink(vm):
    """新盘、新的 TPM，设备绑定模式、基线配置、经网线已保护；上游的 AP 发着"""
    fwu.fresh_vm(vm)
    assert vm.sh("ls /sys/class/ieee80211/").split() == ["phy0", "phy1", "phy2"], "测试变体模拟三个射频"
    vm.ctl("init", "device", input=PASSWORD)
    ensure_dhcp(vm)
    vm.wait_state("protected", timeout=240)
    _upstream_ap(vm)
    yield vm


def test_wifi_uplink(wifi_uplink):
    """WiFi 上联（DESIGN.md §6.8）在真固件上：扫描、密码错时回滚、拔掉网线以后经 WiFi 连上（ISP 一侧抓包、随机 MAC、
    网卡层的链挂上、只有入口）、名称和密码不进日志和存储、空中不喊名称、上游断了以后自己恢复、重启以后自己连回去"""
    vm = wifi_uplink
    wan_mac = vm.wan_mac
    st = vm.sh("/usr/libexec/mask/wlup radios")
    print("能做上联的射频：", st)
    assert [ln.split()[:3] for ln in st.splitlines()] == [["radio", "radio0", "2g"], ["radio", "radio1", "2g"]], st
    w = _wl(vm)
    assert w["available"] is True and w["in_use"] is False and w["networks"] == [], w

    # ---- 扫描：被动扫描，看得到上游的 AP（WPA2 个人版，2.4 GHz）----
    scan = vm.ctl("wlup-scan")
    print("扫描：", [(n["ssid"], n["security"], n["bands"]) for n in scan.get("wlup_scan", [])])
    up = [n for n in scan.get("wlup_scan", []) if n["ssid"] == UP_SSID]
    assert len(up) == 1 and up[0]["security"] == "psk" and up[0]["supported"] is True and up[0]["bands"] == ["2g"], scan
    assert _own_aps_on_air(vm) == 2

    # ---- 密码错：wpa_supplicant 停用这个网络，回滚到网线；什么都不记住，客户端接口撤掉，两个 AP 都在发 ----
    last = _connect(vm, UP_SSID, "wrong-pass-1")
    print("密码错时：", last, vm.sh("/usr/libexec/mask/wlup status; logread | grep -i privd | tail -5"))
    assert last == {"ssid": UP_SSID, "error": "wifi_auth_failed"}, last
    m = vm.ctl("model")["model"]
    assert m["uplinks"] == ["eth1"] and m.get("wifi_networks", []) == [], m
    vm.wait_state("protected", timeout=120)
    assert wait_until(lambda: vm.rc("[ -e /sys/class/net/wlup0 ]") != 0, timeout=30, interval=1), "客户端接口应该撤掉"
    assert wait_until(lambda: _own_aps_on_air(vm) == 2, timeout=60, interval=2), vm.sh("iw dev")

    # ---- 拔掉网线、插到酒店的 AP 上；经 WiFi 连上 ----
    vm.sh("ip link set eth1 netns upap; ip netns exec upap ip link set eth1 master br-up; "
          "ip netns exec upap ip link set eth1 up")
    time.sleep(5)
    print("拔掉网线以后：", vm.status())
    with simconf.uplink_capture(router_mac="", router_ips=set()) as cap:
        last = _connect(vm, UP_SSID, UP_KEY)
        assert last == {"ssid": UP_SSID, "error": None}, last
        _wait_state_with_traffic(vm, "protected", timeout=180)
        mac = vm.sh("cat /sys/class/net/wlup0/address").lower()
        assert wait_until(lambda: mac in isp_leases(), timeout=30, interval=1), isp_leases()
        # 手机经 WiFi 上联从出口 VPS 出去
        assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2), vm.status()
    cap.router_mac = mac
    _without_l2_update(cap)
    print(f"ISP 一侧：路由器（{mac}）发了 {len(cap.from_router())} 帧")
    simconf.assert_no_leak(cap)
    from test_vm import assert_dhcp_clean
    assert_dhcp_clean(cap)

    # 客户端接口：随机的本地管理地址，不是射频出厂的 MAC，也不是网线上联口的
    phy = vm.sh("cat /sys/class/net/wlup0/phy80211/name")
    perm = vm.sh(f"cat /sys/class/ieee80211/{phy}/macaddress").lower()
    print(f"wlup0 在 {phy} 上，MAC {mac}（射频的 {perm}，网线上联口的 {wan_mac}）")
    assert int(mac[:2], 16) & 3 == 2 and mac not in (perm, wan_mac), mac
    # 网卡层的两条链挂着它；上联口的集合只有它（网线上联口不在了）
    for chain in ("port_egress", "port_ingress"):
        assert "wlup0" in _hooked(vm, chain), vm.sh(f"nft list chain netdev guard_nd {chain}")
    assert _set_elems(vm, "uplink_ifaces") == ["wlup0"], vm.sh("nft list set inet guard uplink_ifaces")
    m = vm.ctl("model")["model"]
    assert m["uplinks"] == ["wlup0"] and [n["ssid"] for n in m["wifi_networks"]] == [UP_SSID], m
    # 设备绑定模式：这个网络的 MAC 随配置加密保存（重启以后还是它）
    assert m["wifi_networks"][0].get("mac") == mac, m["wifi_networks"]
    w = wait_until(lambda: (x := _wl(vm))["connected"] and x, timeout=30, interval=2)
    assert w and w["in_use"] and w["current"] == UP_SSID and w["band"] == "2g" and isinstance(w["signal"], int), _wl(vm)
    assert w["networks"] == [{"ssid": UP_SSID, "hidden": False, "open": False}], w
    # 路由器自己的 WiFi：客户端接口同一射频上的 AP 跟着上游换到 6 信道，两个都在发（打得开管理界面）
    assert wait_until(lambda: _own_aps_on_air(vm) == 2, timeout=60, interval=3), vm.sh("iw dev")
    print("路由器自己的 AP：", vm.sh("iw dev | grep -E 'Interface|channel|ssid'"))

    # 不是隐藏网络：wpa_supplicant 只发通配探测（firmware/build.sh 的 patch_supplicant），空中的行为在最后一段查
    supp = vm.sh("cat /var/run/wpa-supplicant-wlup0.conf")
    assert re.findall(r"^\s*scan_ssid=(\d)", supp, re.M) == ["0"], supp.replace(UP_KEY, "<密码>")

    # 名称和密码：日志里没有，存储里没有；内存盘里只在那几个文件里，权限收紧
    traces = _upstream_traces(vm)
    print("带上游名称或密码的：", traces)
    assert not [t for t in traces if t[0] != "/tmp"], traces
    files = sorted(f for _, f in traces)
    assert set(files) <= set(SECRET_FILES), files
    for f in files:
        if SECRET_FILES[f]:
            assert tuple(vm.sh(f"ls -l {f}").split()[0:1] + vm.sh(f"ls -l {f}").split()[2:4]) == SECRET_FILES[f], \
                vm.sh(f"ls -l {f}")
    assert vm.sh("ls -ld /tmp/.uci").split()[0] == "drwx------", vm.sh("ls -ld /tmp/.uci")

    # ---- 酒店的 WiFi 要网页登录（§6.9、D114）：ISP 一侧装上登录网关（WiFi 上联口的 MAC 没登录过），线路不通，检测
    # 查出要登录；给手机开窗口、登录。窗口里手机的包经 WiFi 上联口出去，源地址换成它的 ----
    import test_vm_portal as vp
    try:
        vp.enter_portal(vm)
        vp.login_window(vm, "wlup0", mac)
    finally:
        vp.leave_portal(vm)

    # ---- 上游断了：断网保护；客户端接口撤掉、两个 AP 都在发；上游回来以后自己连回去 ----
    # 上联口没了地址就是断网保护中，不等线路检查（真机上每 3 分钟一次）
    _upap_stop(vm)
    _wait_state_with_traffic(vm, "fail_closed", timeout=30)
    print("上游断了：", vm.status().get("reason"))
    assert simconf.client_http(timeout=3) is None
    assert wait_until(lambda: vm.rc("[ -e /sys/class/net/wlup0 ]") != 0, timeout=120, interval=2), \
        vm.sh("/usr/libexec/mask/wlup status")
    assert wait_until(lambda: _own_aps_on_air(vm) == 2, timeout=60, interval=2), vm.sh("iw dev")
    # 断开 30 秒以后这个网络退避 2 分钟（WiFi 上联没连上时同一射频的 AP 停着，退避让它少停），之后每 60 秒扫描一次
    _upap_start(vm)
    _wait_state_with_traffic(vm, "protected", timeout=420)
    assert wait_until(lambda: _wl(vm)["connected"], timeout=30, interval=2), _wl(vm)
    assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2), vm.status()
    assert vm.sh("cat /sys/class/net/wlup0/address").lower() == mac

    # ---- 重启：设备绑定模式自己解锁，扫描、连上同一个网络（同一个 MAC），回到已保护 ----
    # 重启以后命名空间没了，eth1 回到路由器上（网线插着，但配置里用 WiFi：它关着）；上游的 AP 重新发起来
    vm.reboot()
    vm.wait_privd()
    _upstream_ap(vm)
    vm.sh("ip link set eth1 netns upap; ip netns exec upap ip link set eth1 master br-up; "
          "ip netns exec upap ip link set eth1 up")
    _wait_state_with_traffic(vm, "protected", timeout=300)
    assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2), vm.status()
    assert vm.sh("cat /sys/class/net/wlup0/address").lower() == mac
    assert _wl(vm)["current"] == UP_SSID
    assert not [t for t in _upstream_traces(vm) if t[0] != "/tmp"]

    # ---- 重新生成上联 MAC（D130）：WiFi 上联口换一个新的本地管理的单播 MAC，用它重新连上、从 ISP 拿到地址，回到已保护；
    # 设备绑定模式下这个网络存下来的 MAC 换成新的。privd 的日志里没有新旧 MAC。ISP 一侧抓包：新 MAC 不带着旧地址发任何
    # 东西（发现 76）----
    old_ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev wlup0")))
    with simconf.uplink_capture(router_mac=mac, router_ips=old_ips) as cap:
        r = vm.ctl("uplink-mac-renew", timeout=240)
        assert r.get("ok"), r
        new = vm.sh("cat /sys/class/net/wlup0/address").lower()
        assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2), vm.status()
    _without_l2_update(cap)
    assert_no_leak_across_mac(cap, mac, new)
    assert new != mac and int(new[:2], 16) & 3 == 2 and new not in (perm, wan_mac), (mac, new)
    assert wait_until(lambda: new in isp_leases(), timeout=60, interval=1), isp_leases()
    _wait_state_with_traffic(vm, "protected", timeout=120)
    assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2), vm.status()
    m = vm.ctl("model")["model"]
    assert m["wifi_networks"][0].get("mac") == new, m["wifi_networks"]
    logs = vm.sh("logread -e privd; true").lower()
    assert mac not in logs and new not in logs
    print(f"WiFi 上联口的 MAC 重新生成：{mac} → {new}")
    mac = new

    # ---- 空中不喊网络的名称（§6.8）：换一个隐藏的 AP（同一个名称和密码，路由器没见过的 BSSID），它只回应带着名称的
    # 探测请求。客户端接口按不是隐藏网络配置，只发通配探测，15 秒里连不上它（发了带名称的探测就会连上）；原来的 AP 回来，
    # 自己连回去（不到 30 秒，不触发换网络）。用新的 BSSID：见过带名称的 BSSID 在 wpa_supplicant 和内核的扫描缓存里，
    # 隐藏以后照样按缓存连上，不用探测（2026-12-12 第一次跑出来的就是这个），测不出探测请求带不带名称 ----
    _upap_restart(vm, hidden=True, bssid=FRESH_BSSID)
    seen = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < 15:
        seen.append(_sta_state(vm))
        time.sleep(1)
    print("上游 AP 隐藏时客户端接口的状态：", seen)
    assert "COMPLETED" not in seen, seen
    _upap_restart(vm)
    assert wait_until(lambda: _sta_state(vm) == "COMPLETED", timeout=30, interval=1), vm.sh("/usr/libexec/mask/wlup status")
    _wait_state_with_traffic(vm, "protected", timeout=120)

    # 对照：隐藏网络。界面不标隐藏时扫描里没有这个名称（什么都不改）；标了隐藏就带着名称探测、连得上
    _upap_restart(vm, ssid=HIDDEN_SSID, hidden=True, bssid=HIDDEN_BSSID)
    assert _connect(vm, HIDDEN_SSID, UP_KEY) == {"ssid": HIDDEN_SSID, "error": "wifi_not_found"}
    r = vm.ctl("wlup-connect", "--hidden", HIDDEN_SSID, input=UP_KEY, check=False)
    assert r.get("ok") is True, r
    w = wait_until(lambda: (x := _wl(vm))["connecting"] is None and x["last"] and x, timeout=180, interval=2)
    assert w and w["last"] == {"ssid": HIDDEN_SSID, "error": None}, _wl(vm)
    _wait_state_with_traffic(vm, "protected", timeout=180)
    assert wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60, interval=2), vm.status()
    supp = vm.sh("cat /var/run/wpa-supplicant-wlup0.conf")
    assert re.findall(r"^\s*scan_ssid=(\d)", supp, re.M) == ["1"], supp.replace(UP_KEY, "<密码>")
    m = vm.ctl("model")["model"]
    assert [(n["ssid"], n.get("hidden", False)) for n in m["wifi_networks"]] == [(UP_SSID, False), (HIDDEN_SSID, True)], m


def _phone(vm, phy: str = "phy2") -> None:
    """手机：这个射频挪进 sta 命名空间，建客户端接口 sta0（这次运行的随机 MAC）"""
    vm.sh(f"ip netns add sta; ip netns exec sta ip link set lo up; iw phy {phy} set netns name sta")
    vm.sh(f"ip netns exec sta iw phy {phy} interface add sta0 type managed; "
          f"ip netns exec sta ip link set sta0 address {STA_MAC}; ip netns exec sta ip link set sta0 up")
    vm.put("/tmp/scan1.sh", SCAN_ONCE)


def _aps(vm) -> dict[str, str]:
    """根命名空间里的 AP 接口和它们的 MAC（BSSID）。WiFi 重新加载时 AP 接口随时会删掉、重建：读到一半没了的那个
    不算（CI 第十五轮：`cat` 的出错信息混进了输出）。串口上标准错误和标准输出在一起，所以只认"接口名 MAC"两项的行"""
    out = vm.sh("for i in /sys/class/net/*-ap[0-9]; do a=$(cat $i/address 2>/dev/null) && echo ${i##*/} $a; done; true")
    return dict(f for ln in out.splitlines()
                if len(f := ln.split()) == 2 and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", f[1]))


def _parse_scans(log: str) -> list[dict]:
    """SCANNER 的记录：每次扫描开始、结束的时间（开机以来的秒数），AP 接口个数，privd 起来没有，失败没有，超时没有，
    看到的 {BSSID: SSID}"""
    scans = []
    for ln in log.splitlines():
        parts = ln.split(" ", 4)
        if len(parts) < 4 or not all(re.fullmatch(r"\d+\.\d+", x) for x in parts[:2]):
            continue
        bss: dict[str, str | None] = {}
        cur, failed, timeout = None, False, False
        for x in (parts[4] if len(parts) > 4 else "").split("|"):
            if x == "!":
                failed = True
            elif x == "T":
                timeout = True
            elif x.startswith("="):
                if cur:
                    bss[cur] = x[1:]
            elif re.fullmatch(r"[0-9a-f:]{17}", x):
                cur = x
                bss[cur] = None
        scans.append({"t": float(parts[0]), "end": float(parts[1]), "aps": int(parts[2]), "privd": parts[3] == "1",
                      "failed": failed, "timeout": timeout, "bss": bss})
    return scans


def _scan_dump(vm) -> dict[str, dict]:
    """手机扫一次 1 信道的完整结果：{BSSID: {ssid, suites}}（suites：RSN 的认证方式，例如 PSK SAE）"""
    out, rc = vm.con.run("sh /tmp/scan1.sh", timeout=60)
    found: dict[str, dict] = {}
    if rc != 0 or "command failed" in out:
        return found
    cur = None
    for ln in out.splitlines():
        m = re.match(r"^BSS ([0-9a-f:]{17})", ln)
        if m:
            cur = found.setdefault(m.group(1), {"ssid": None, "suites": ""})
        elif cur is not None and (m := re.match(r"^\s*SSID: (.*)$", ln)):
            cur["ssid"] = m.group(1)
        elif cur is not None and (m := re.match(r"^\s*\* Authentication suites: (.*)$", ln)):
            cur["suites"] = m.group(1).strip()
    return found


def _kernel_lines(vm) -> tuple[list[tuple[float, str, int]], float | None]:
    """内核日志里 restore 的每一行（时间、调用的地方、换了几个 AP 接口；平台脚本写的）和第一行带 AP 接口名的时间"""
    out = vm.sh("dmesg | grep -E 'mask-wifi: restore|phy[0-9]-ap[0-9]'; true")
    restores, first_ap = [], None
    for ln in out.splitlines():
        m = re.match(r"^\[\s*(\d+\.\d+)\] (.*)$", ln)
        if not m:
            continue
        t, msg = float(m.group(1)), m.group(2)
        r = re.search(r"mask-wifi: restore \(([a-z-]+)\): (\d+) AP interface\(s\) replaced", msg)
        if r:
            restores.append((t, r.group(1), int(r.group(2))))
        elif first_ap is None and re.search(r"phy\d-ap\d", msg):
            first_ap = t
    return restores, first_ap


@pytest.fixture
def wifi_upgrade(vm):
    """新盘、新的 TPM（N 的测试变体镜像），设备绑定模式、基线配置、已保护；手工启动、带发布地址的 privd（和
    test_vm_firmware_upgrade.py 一样）。结束时虚拟机从 N 的镜像、新的 TPM 重新开机"""
    if not (NEXT / "firmware.env").exists():
        if os.environ.get("CI"):
            pytest.fail(f"没有序号 N+1 的测试变体镜像（{NEXT}）")
        pytest.skip(f"没有序号 N+1 的测试变体镜像：WIFI_TEST=1 TEST_RELEASE_KEY=1 FIRMWARE_COUNTER=<N+1> OUT_DIR={NEXT} "
                    "firmware/build.sh（设置用 WiFi 和 N 的一样）")
    assert [p.name for p in NEXT.glob("openwrt-*-rootfs.squashfs") if "wifitest" in p.name], \
        f"{NEXT} 里的不是测试变体的镜像"
    fwu.fresh_vm(vm)
    if "test-release-key=on" not in vm.sh("privd build-info").split():
        if os.environ.get("CI"):
            pytest.fail("CI 上的测试变体应该用 TEST_RELEASE_KEY=1 编")
        pytest.skip("镜像里没有测试公钥（TEST_RELEASE_KEY=1 firmware/build.sh）")
    n = int(vm.sh("cat /usr/share/mask/firmware-counter"))
    assert int(fwu.env_of(NEXT)["FIRMWARE_COUNTER"]) == n + 1, "第二个镜像的序号要是 N+1"
    assert vm.sh("ls /sys/class/ieee80211/").split() == ["phy0", "phy1", "phy2"], "测试变体模拟三个射频"
    # 两个镜像的设置用 WiFi 一样（"设置用 WiFi 的密码连不上"才有意义）
    assert tuple(vm.sh("cat /etc/mask/setup-wifi").split("\n")[:2]) == SETUP
    nxt = dict(ln.split("：", 1) for ln in (NEXT / "setup-wifi.txt").read_text().splitlines() if "：" in ln)
    assert (nxt.get("SSID"), nxt.get("密码")) == SETUP, f"{NEXT} 的设置用 WiFi 和 N 的不一样"
    vm.ctl("init", "device", input=PASSWORD)
    ensure_dhcp(vm)
    fwu.start_test_privd(vm)
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=240)
    yield vm
    shutil.rmtree(fwu.RELEASE, ignore_errors=True)
    fwu.fresh_vm(vm)


def test_sysupgrade_keeps_the_user_wifi_on_air(wifi_upgrade):
    """固件升级保留用户的 WiFi（D101，DESIGN.md §14.2），真的 sysupgrade。新盘开机，经管理请求（privweb 的会话）把 WiFi
    改成用户的（SSID 里有单引号，密码里有空格和 $，兼容 WPA2），手机用它连上来、发已登录的请求（确认）；经 privd 安装
    序号 N+1 的测试变体镜像，写入、重启。新系统开机，控制台能用、手机的射频出现以后马上开始扫描，扫到 privd 起来、
    已保护以后再扫 30 秒：
    1. 手机用用户的密码连得上（WPA3，和只会 WPA2 的设备一样连得上：兼容模式带过来了），用设置用 WiFi 的密码连不上；
    2. 两个射频的 AP 都是用户的 SSID、加密方式（UCI 里，和手机扫到的两个 BSS：SSID、RSN 的认证方式 PSK SAE）；
    3. 扫描的每一次都没有出现设置用 WiFi 的 SSID（每一次看到的打印出来，相同的相邻几次并成一行，原始记录留在
       运行机的 /run/masksim/hwsim-upgrade-scan.log；覆盖到的时段也打印出来，不断言：从第几秒开始扫、AP 接口什么
       时候出现、privd 什么时候起来、两次扫描之间最长隔了多久，KVM 下开机快，AP 可能在开始扫以前就起来了；扫描以前
       和两次扫描之间由第 4 条的时间盖住：restore 换上用户的 WiFi 早于第一个 AP 接口出现）；
    4. 记下第一次开机时 restore 是从哪里执行的（首次启动的 uci-defaults/90-mask、射频被检测到时的热插拔
       09-mask-wifi-log，或者都有：谁先谁后说不定，不断言是哪一条），至少有一次换了 AP 接口，换过的个数加起来就是
       AP 接口的个数（每个都换了一次），无线配置里没有设置用 WiFi 的密码"""
    vm = wifi_upgrade
    n = vm.status()["firmware"]["counter"]
    # ---- 旧系统：两个 AP 开机就发着设置用 WiFi；phy2 当手机 ----
    assert wait_until(lambda: len(_aps(vm)) == 2, timeout=120, interval=2), vm.sh("iw dev; logread | tail -20")
    _phone(vm)
    vm.put("/tmp/udhcpc.sh", UDHCPC)
    vm.sh("chmod 755 /tmp/udhcpc.sh")
    token = _json(vm.con.run(f"printf '%s\\n' {PASSWORD} | " + as_user("privweb", "login"))[0])["session"]
    sess = f"PRIVD_SESSION={token}"
    r = _json(vm.con.run(f"printf '%s\\n' {shlex.quote(USER[1])} | " +
                         as_user("privweb", "wifi-set", "--compat", shlex.quote(USER[0]), env=sess))[0])
    assert r["ok"], r
    assert wait_until(lambda: f"ssid={USER[0]}" in vm.sh(f"{fwu.WIFI} status"), timeout=30, interval=1)
    _sta(vm, USER[0], USER[1])
    assert wait_until(lambda: _sta_online(vm), timeout=120, interval=3), vm.sh("ip netns exec sta iw dev sta0 link")
    assert _json(vm.con.run(as_user("privweb", "view", env=sess))[0])["ok"]  # 已登录的请求：确认
    st = vm.sh(f"{fwu.WIFI} status")
    assert st.splitlines()[1:4] == ["setup=0", "pending=0", "encryption=sae-mixed"], st
    assert vm.sh("cat /etc/mask/wifi").splitlines() == list(USER)
    # ---- 安装 N+1、写入、重启 ----
    m = fwu.publish(NEXT)
    print("安装经过的状态：", fwu.install_via_privd(vm, m["version"], n + 1))
    vm.wait_guest_reboot(timeout=2400)
    vm.boot(timeout=600)
    console_up = float(vm.sh("cut -d' ' -f1 /proc/uptime"))
    assert wait_until(lambda: vm.rc("[ -e /sys/class/ieee80211/phy2 ]") == 0, timeout=120, interval=0.5), \
        vm.sh("ls /sys/class/ieee80211/; dmesg | grep -i hwsim | tail -5")
    _phone(vm)
    vm.put("/tmp/scan.sh", SCANNER)
    vm.sh("start-stop-daemon -S -b -m -p /tmp/scan.pid -x /bin/sh -- /tmp/scan.sh")
    vm.wait_privd(timeout=300)
    st = vm.wait_state("protected", timeout=300)
    protected = float(vm.sh("cut -d' ' -f1 /proc/uptime"))
    fu = st.get("firmware_upgrade") or {}
    assert (fu.get("state"), fu.get("version"), fu.get("counter")) == ("done", m["version"], n + 1), fu
    assert st["unlock_method"] == "device"

    def last_scan() -> float:
        out = vm.sh("tail -1 /tmp/scan.log 2>/dev/null; true").split()
        return float(out[0]) if out else 0.0

    # AP 稳定：已保护以后再扫 30 秒
    assert wait_until(lambda: last_scan() >= protected + 30, timeout=240, interval=3), vm.sh("tail -3 /tmp/scan.log")
    vm.sh("touch /tmp/scan.stop")
    assert wait_until(lambda: vm.rc("ps w | grep -v grep | grep -q /tmp/scan.sh") != 0, timeout=60, interval=1)
    raw = vm.sh("cat /tmp/scan.log", timeout=120)
    # 原始记录留在运行机上（CI 失败时上传 /run/masksim/*.log）
    (RUN_DIR / "hwsim-upgrade-scan.log").write_text(raw + "\n")
    scans = _parse_scans(raw)
    restores, first_ap = _kernel_lines(vm)
    aps = _aps(vm)

    # 覆盖到的时段（开机以来的秒数）：按时扫完的那几次（失败、超时的不算）。两次之间的空隙按保守的算：后一次结束的
    # 时间减前一次开始的时间（一次扫描在它开始和结束之间的某个时刻发生）
    ok = [s for s in scans if not s["failed"] and not s["timeout"]]
    gaps = [(x["t"], y["end"]) for x, y in zip(ok, ok[1:])]
    widths = sorted(e - t for t, e in gaps)
    big = [(t, e) for t, e in gaps if e - t > 3]
    first = lambda pred: next((s["t"] for s in scans if pred(s)), None)  # noqa: E731
    print(f"[扫描] 第一次扫描{'早于' if scans and first_ap and scans[0]['t'] < first_ap else '不早于'}内核日志里第一个 AP 接口")
    print(f"[扫描] 控制台可用 {console_up:.1f}；第一次扫描 {scans[0]['t'] if scans else None}"
          f"（那时 AP 接口 {scans[0]['aps'] if scans else None} 个）；内核日志里第一个 AP 接口 {first_ap}；"
          f"根命名空间里第一次看到 AP 接口 {first(lambda s: s['aps'] > 0)}；第一次扫到 BSS {first(lambda s: s['bss'])}；"
          f"privd 的套接字 {first(lambda s: s['privd'])}；已保护 {protected:.1f}；最后一次扫描 {ok[-1]['end'] if ok else None}")
    print(f"[扫描] 共 {len(scans)} 次：按时扫完 {len(ok)} 次，失败 {sum(s['failed'] and not s['timeout'] for s in scans)} 次，"
          f"超时 {sum(s['timeout'] for s in scans)} 次（10 秒没有结束的通知）；按时扫完的相邻两次之间"
          f"最长 {widths[-1] if widths else 0:.2f} 秒、中位数 {widths[len(widths) // 2] if widths else 0:.2f} 秒；"
          f"超过 3 秒的空隙 {[(round(t, 2), round(e, 2)) for t, e in big]}")
    seen = sorted({ssid for s in scans for ssid in s["bss"].values() if ssid is not None})
    print("[扫描] 看到过的 SSID：", seen)
    # 每一次扫描看到的：AP 接口个数、privd、失败或超时、扫到的 SSID 都一样的相邻几次并成一行
    run: list[dict] = []
    for sc in [*scans, None]:
        key = sc and (sc["aps"], sc["privd"], sc["failed"], sc["timeout"], tuple(sorted(map(str, sc["bss"].values()))))
        if run and (sc is None or key != run[-1]["key"]):
            r0, r1 = run[0]["s"], run[-1]["s"]
            print(f"[扫描]   {r0['t']:.2f}–{r1['end']:.2f}：{len(run)} 次，AP 接口 {r0['aps']} 个，"
                  f"privd 的套接字{'在' if r0['privd'] else '不在'}{'，失败' if r0['failed'] and not r0['timeout'] else ''}"
                  f"{'，超时' if r0['timeout'] else ''}，扫到 {list(run[0]['key'][4])}")
            run = []
        if sc is not None:
            run.append({"key": key, "s": sc})
    print("[restore] 内核日志：", restores)

    # 3. 一次都没有设置用 WiFi
    bad = [s for s in scans if SETUP[0] in s["bss"].values()]
    assert not bad, f"新系统开机过程中发出了设置用 WiFi（{len(bad)} 次扫描，第一次在 {bad[0]['t']} 秒）：{bad[:3]}"
    assert ok and any(s["bss"] for s in ok), "一次也没有扫到 AP"
    assert seen == [USER[0]], seen
    # AP 稳定：最后 30 秒里两个 AP 都扫到过，都是用户的 SSID
    assert len(aps) == 2, aps
    tail = [s for s in ok if s["t"] >= protected]
    assert {b for s in tail for b, ssid in s["bss"].items() if ssid == USER[0]} == set(aps.values()), (aps, tail[-3:])

    # 2. 两个射频的 AP：UCI 里、手机扫到的
    for radio in ("radio0", "radio1"):
        got = tuple(vm.sh(f"uci -q get wireless.default_{radio}.{o}") for o in ("ssid", "key", "encryption"))
        assert got == USER, f"{radio}：{got[0]!r} {got[2]!r}"
    st_wifi = vm.sh(f"{fwu.WIFI} status")
    assert st_wifi.splitlines()[:4] == ["radio=1", "setup=0", "pending=0", "encryption=sae-mixed"], st_wifi
    assert SETUP[1] not in vm.sh("uci show wireless"), "设置用 WiFi 的密码不该留在哪个 AP 上"

    def both() -> dict:
        d = _scan_dump(vm)
        return d if all(b in d for b in aps.values()) else {}

    dump = wait_until(both, timeout=60, interval=3)
    print("[扫描] 手机扫到的：", dump)
    assert dump, f"手机没有同时扫到两个 AP：{aps}"
    for name, bssid in aps.items():
        assert dump[bssid]["ssid"] == USER[0], (name, dump[bssid])
        assert {"PSK", "SAE"} <= set(dump[bssid]["suites"].split()), (name, dump[bssid])

    # 1. 手机：设置用 WiFi 的密码连不上，用户的密码连得上（WPA3，只会 WPA2 的设备也连得上）
    for ssid, pw in ((SETUP[0], SETUP[1]), (USER[0], SETUP[1])):
        _sta(vm, ssid, pw)
        time.sleep(25)
        assert "Connected" not in vm.con.run("ip netns exec sta iw dev sta0 link")[0], f"{ssid} 用设置用 WiFi 的密码连上了"
    vm.put("/tmp/udhcpc.sh", UDHCPC)
    vm.sh("chmod 755 /tmp/udhcpc.sh")
    _sta(vm, USER[0], USER[1])
    assert wait_until(lambda: _sta_online(vm), timeout=120, interval=3), vm.sh("ip netns exec sta iw dev sta0 link")
    _sta(vm, USER[0], USER[1], wpa2=True)
    assert wait_until(lambda: _sta_online(vm), timeout=120, interval=3), vm.sh("ip netns exec sta iw dev sta0 link")

    # 4. restore 从哪里执行的
    ifaces = len(re.findall(r"^wireless\.[^.]+=wifi-iface$", vm.sh("uci show wireless"), re.M))
    sources = sorted({src for _, src, _ in restores})
    print(f"[restore] 调用的地方：{sources}；换了 AP 接口的：{[(t, src, k) for t, src, k in restores if k]}；"
          f"AP 接口 {ifaces} 个")
    assert any(k for _, _, k in restores), f"restore 没有换过 AP 接口：{restores}"
    assert sum(k for _, _, k in restores) == ifaces, (restores, ifaces)
    assert set(sources) <= {"uci-defaults", "hotplug"}, sources
    # 换上用户的 WiFi 都在第一个 AP 接口出现以前（内核日志的时间）
    assert first_ap is not None and max(t for t, _, k in restores if k) < first_ap, (restores, first_ap)
    assert vm.sh("cat /etc/mask/wifi").splitlines() == list(USER), "用过以后留着：下一次升级照样带"
