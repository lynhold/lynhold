"""真固件上的时间（DESIGN.md §6.6、D85）：在虚拟机里真的调时钟（模拟环境用的是测试时钟，从不碰真的时钟）。

- 镜像里没有 sysntpd，上联口上永远没有 NTP（UDP 123）
- 开着的时候把时钟改到 3 年前、3 年后：privd 看出时钟被改过，经隧道（REALITY 单跳，对时间不敏感）问几个对时主机，
  证书按服务器说的时间核对（self_dated），调回来（clock_settime），写进 RTC；登录的会话、线路检查、配置事务都照常
  （privd 的超时都用单调时钟）
- privd 启动时时钟早于下限（构建时间、上次保存的时间）就调到下限
- 第一跳对时间敏感（Shadowsocks 2022：时间差超过 30 秒服务器就拒绝）时，时钟错了隧道起不来，没法经隧道对时：
  管理员的浏览器把它的时间给 privd（set_time），线路恢复，之后经隧道对上
- 没有回显地址（真设备上的用户都是这样）时健康检查是 HTTPS，按设备的时钟核对证书：privd 启动时时钟差 3 年，
  健康检查不通，线路查不通时照样经隧道对时，对上以后健康检查通过（发现 64、D128）
- 设了自己的回显地址时对时只问它（D136）：读回答里的 Date 头，时钟和 RTC 调回来，网站上没有对时主机的请求。
  前面几个测试测公共的对时主机：回显服务的回答不带 Date（$RUN_DIR/timehosts/echo/nodate），每一轮都改问它们

对时主机（www.cloudflare.com 这些）由模拟世界网站命名空间里的 fakenet.py 扮演，证书由模拟环境的对时 CA 签发：
privd 换成手工启动、信任模拟环境的 CA 的那个（和 test_vm_upgrade.py 一样），其余参数和 /etc/init.d/privd 一样。
"""

from __future__ import annotations

import datetime
import re
import time

import pytest

from conftest import PASSWORD, REPO, RUN_DIR, ensure_dhcp, sim_ca, simconf, vm_model

import importlib.util

_spec = importlib.util.spec_from_file_location("webclient", REPO / "sim" / "tests" / "webclient.py")
webclient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webclient)

YEAR = 365 * 86400
REALITY = {("198.51.100.10", "tcp", 443)}
SS_ENTRY = {("198.51.100.10", "tcp", 8388), ("198.51.100.10", "udp", 8388)}

PRIVD_TIME = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --default-echo-url http://93.184.216.34/ \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time --mtime-dir /etc \\
  --time-retry-secs 5 --line-check-secs 10 --line-recheck-secs 5 \\
  2>> /tmp/privd-time.log
"""


def reality_model() -> dict:
    """基线配置加一条 REALITY 单跳（对时间不敏感：服务端不设 max_time_difference 就不查时间），全局都走它"""
    m = vm_model()
    m["chains"].append({"id": "c5", "name": "REALITY 单跳", "hops": ["g-entry-reality"]})
    m["exit_mode"]["active"] = "c5"
    return m


def start_time_privd(vm) -> None:
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-time.sh", PRIVD_TIME)
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-time.pid -x /bin/sh -- /tmp/privd-time.sh")
    vm.wait_privd()


def stop_time_privd(vm) -> None:
    """SIGTERM：privd 保存时间、退出"""
    vm.rc("kill $(cat /var/run/privd-time.pid)")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1), "privd 收到 SIGTERM 应该退出"
    vm.sh("rm -f /var/run/privd.sock /var/run/privd-time.pid")


def unlock(vm) -> None:
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)


def vm_now(vm) -> int:
    return int(vm.sh("date +%s"))


def rtc(vm) -> int:
    return int(vm.sh("cat /sys/class/rtc/rtc0/since_epoch"))


def set_clock(vm, secs: int, rtc_too: bool = True) -> None:
    """真的改虚拟机的时钟（不经 privd），需要时连 RTC 一起"""
    t = datetime.datetime.fromtimestamp(secs, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    vm.sh(f"date -u -s '{t}' > /dev/null")
    if rtc_too:
        vm.sh("hwclock -w -u")


def wait_synced(vm, timeout: float = 90) -> dict:
    def ok():
        c = vm.status()["clock"]
        return c["state"] == "synced" and abs(vm_now(vm) - time.time()) <= 3 and c

    c = simconf.wait_until(ok, timeout=timeout, interval=1)
    assert c, f"时钟没有经隧道对上：{vm.status()['clock']}，虚拟机 {vm_now(vm)}，宿主机 {int(time.time())}\n" + \
        vm.sh("grep -E '时钟|对时' /tmp/privd-time.log | tail -8")
    return c


def capture(vm, allowed):
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    return simconf.uplink_capture(allowed=allowed, router_mac=vm.wan_mac, router_ips=ips)


def ntp_packets(cap) -> list:
    from scapy.all import UDP

    return [p.summary() for p in cap.packets if p.haslayer(UDP) and 123 in (p[UDP].sport, p[UDP].dport)]


def web_login(vm) -> tuple[str, str]:
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    r = webclient.call("/api/login", "POST", {"password": PASSWORD}, pin=pin)
    assert r["status"] == 200, r
    return r["cookies"][0].split(";")[0].split("=", 1)[1], pin


def web_status(sid: str, pin: str) -> dict:
    r = webclient.call("/api/status", cookie=sid, pin=pin)
    assert r["status"] == 200, r
    return r["json"]


ECHO_CTL = RUN_DIR / "timehosts" / "echo"


@pytest.fixture(scope="module")
def timed(vm):
    """手工启动的 privd（信任对时主机的 CA），口令模式，全局走 REALITY 单跳，已保护、时钟已经隧道对上。
    回显服务的回答不带 Date：对时问公共的对时主机（最后一个测试去掉它）"""
    ECHO_CTL.mkdir(parents=True, exist_ok=True)
    (ECHO_CTL / "nodate").write_text("")
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    start_time_privd(vm)
    unlock(vm)
    vm.wan_mac = vm.mac()
    r = vm.apply(reality_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    vm.ctl("time-sync", check=False)
    wait_synced(vm)
    yield vm
    (ECHO_CTL / "nodate").unlink(missing_ok=True)
    # 收尾：时钟对上，换回镜像里的 privd（后面的测试从它开始）
    stop_time_privd(vm)
    if abs(vm_now(vm) - time.time()) > 3:
        set_clock(vm, int(time.time()))
    vm.sh("/etc/init.d/privd start")
    vm.wait_privd()
    unlock(vm)
    vm.apply(vm_model(), check=False)
    vm.wait_state("protected", timeout=180)


def test_no_ntp_in_the_image(timed):
    """镜像里不启用 sysntpd，也没有别的 NTP 客户端在跑"""
    vm = timed
    assert vm.rc("/etc/init.d/sysntpd enabled") != 0
    assert not re.search(r"\bntpd\b", vm.sh("ps w")), vm.sh("ps w")


def test_clock_years_off_recovered_through_the_tunnel(timed):
    """开着的时候时钟（和 RTC）被改到 3 年前、再改到 3 年后：每次 privd 都看出来，经隧道对时调回来（往回调也一样），
    写进 RTC。证书按服务器说的时间核对（self_dated）。登录的会话一直有效、线路照常、配置事务照常；
    上联口上只有入口的包，没有任何 NTP"""
    vm = timed
    sid, pin = web_login(vm)
    vm.sh(": > /tmp/privd-time.log")
    with capture(vm, REALITY) as cap:
        for delta in (-3 * YEAR, 3 * YEAR):
            set_clock(vm, int(time.time()) + delta)
            assert abs(rtc(vm) - (time.time() + delta)) < 10, "RTC 先跟着改错"
            wait_synced(vm)
            assert abs(rtc(vm) - time.time()) <= 3, f"privd 应该把对上的时间写进 RTC：{rtc(vm)}"
            st = web_status(sid, pin)
            assert "status" in st, f"会话按单调时钟算，调时钟不影响：{st}"
            assert simconf.client_http() == simconf.EXIT_SINGLE
        # 配置事务照常（等引擎核对用的超时也是单调时钟）
        assert vm.ctl("switch-line", "c3")["ok"]
        vm.wait_state("protected", timeout=120)
        assert vm.ctl("switch-line", "c5")["ok"]
        vm.wait_state("protected", timeout=120)
    simconf.assert_no_leak(cap)
    assert ntp_packets(cap) == []
    log = vm.sh("cat /tmp/privd-time.log")
    assert log.count("时钟被别人改过") >= 2 and "按服务器的时间核对证书" in log and "已写入 RTC" in log, log


def test_floor_at_start(timed):
    """privd 关机时保存时间；之后时钟被拨到 2001 年（早于构建时间和保存的时间），privd 启动时先调到下限。
    口令模式下重启以后锁着，不对时：看得到下限本身；解锁以后经隧道对上"""
    vm = timed
    stop_time_privd(vm)
    # 第一行是最近一次保存的时间，第二行是最近一次经隧道对上时保存的（这时两个一样）
    lines = vm.sh("cat /etc/mask/time").split()
    saved = int(lines[0])
    assert lines[1:] == ["tunnel", lines[0]], lines
    assert abs(saved - time.time()) <= 5, "关机时保存了时间"
    build = int(re.search(r"^build-time=(\d+)$", vm.sh("privd build-info"), re.M).group(1))
    set_clock(vm, 978307200, rtc_too=False)  # 2001-01-01
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-time.pid -x /bin/sh -- /tmp/privd-time.sh")
    vm.wait_privd()
    st = vm.wait_state("locked", timeout=60)
    now = vm_now(vm)
    assert max(saved, build) <= now <= max(saved, build) + 30, (now, saved, build)
    assert st["clock"]["state"] == "unsynced", st["clock"]
    assert "早于下限" in vm.sh("cat /tmp/privd-time.log")
    unlock(vm)
    vm.wait_state("protected", timeout=180)
    wait_synced(vm)


def test_browser_calibration_when_the_first_hop_needs_the_right_time(timed):
    """全局走 Shadowsocks 2022（时间差超过 30 秒服务器就拒绝）：时钟被改到 3 年前以后，隧道真的连不上（手机上不了网），
    经隧道对时也就做不成。管理员的浏览器把它的时间给 privd：时钟调对、写进 RTC，线路自己恢复，之后经隧道对上"""
    vm = timed
    assert vm.apply(vm_model())["ok"]
    vm.wait_state("protected", timeout=180)
    wait_synced(vm)
    sid, pin = web_login(vm)
    with capture(vm, SS_ENTRY) as cap:
        set_clock(vm, int(time.time()) - 3 * YEAR)

        def down():
            simconf.client_http(timeout=3)
            return vm.status()["state"] == "fail_closed"

        assert simconf.wait_until(down, timeout=120, interval=2), vm.status()
        assert simconf.client_http(timeout=3) is None, "时钟错了，Shadowsocks 2022 连不上"
        c = web_status(sid, pin)["status"]["clock"]
        assert c["state"] == "unsynced" and abs(c["now"] / 1000 - time.time()) > 120, c
        r = webclient.call("/api/set_time", "POST", {"unix_ms": int(time.time() * 1000)}, cookie=sid, pin=pin)
        assert r["status"] == 200 and r["json"]["status"]["clock"]["state"] == "browser", r
        assert abs(vm_now(vm) - time.time()) <= 3 and abs(rtc(vm) - time.time()) <= 3

        def up():
            return simconf.client_http(timeout=3) == simconf.EXIT_MULTI

        assert simconf.wait_until(up, timeout=120, interval=2), vm.status()
        vm.wait_state("protected", timeout=120)
        wait_synced(vm)
        # 经隧道对上以后，浏览器的时间不再接受
        r = webclient.call("/api/set_time", "POST", {"unix_ms": int(time.time() * 1000) + 600_000}, cookie=sid, pin=pin)
        assert r["json"]["error"] == "time_already_synced", r
    simconf.assert_no_leak(cap)
    assert ntp_packets(cap) == []
    assert "按浏览器的时间校准时钟" in vm.sh("cat /tmp/privd-time.log")


def web_log_kinds(start: int) -> list[str]:
    """模拟世界网站从第 start 行起记下的请求的种类（time 是对时，probe 是健康检查访问默认的 probe_url）"""
    return [ln.split()[0] for ln in (RUN_DIR / "web.log").read_text().splitlines()[start:] if ln.strip()]


def test_no_echo_clock_years_off_at_start(timed):
    """没有回显地址（真设备上的用户都是这样）：健康检查是 HTTPS 的延迟测试，访问默认的 probe_url
    （cp.cloudflare.com，模拟世界的网站扮演），证书按设备的时钟核对。privd 启动时时钟快了 3 年（证书按设备的时钟都
    过期了），健康检查不通。开机以来还没经隧道对上，所以线路查不通时也经隧道（REALITY，对时间不敏感）对时：证书按
    服务器说的时间核对，时钟调回来，健康检查随后通过（发现 64、D128）。上联口上只有入口的包，没有 NTP"""
    vm = timed
    m = reality_model()
    m.pop("echo_url", None)
    m.pop("probe_url", None)
    assert vm.apply(m)["ok"]
    vm.wait_state("protected", timeout=180)
    wait_synced(vm)
    stop_time_privd(vm)
    vm.sh(": > /tmp/privd-time.log")
    start = len((RUN_DIR / "web.log").read_text().splitlines())
    with capture(vm, REALITY) as cap:
        set_clock(vm, int(time.time()) + 3 * YEAR)
        vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-time.pid -x /bin/sh -- /tmp/privd-time.sh")
        vm.wait_privd()
        unlock(vm)
        wait_synced(vm, timeout=180)
        vm.wait_state("protected", timeout=120)
        assert simconf.wait_until(lambda: simconf.client_http(timeout=3) == simconf.EXIT_SINGLE, timeout=60,
                                  interval=2), vm.status()
    simconf.assert_no_leak(cap)
    assert ntp_packets(cap) == []
    kinds = web_log_kinds(start)
    # 时钟错着时健康检查的 TLS 握手在设备这边就失败了，网站记不下 probe：第一个 probe 在对时以后
    assert "time" in kinds and "probe" in kinds, kinds
    assert kinds.index("time") < kinds.index("probe"), kinds
    log = vm.sh("cat /tmp/privd-time.log")
    assert "按服务器的时间核对证书" in log, log[-2000:]
    # 收尾：换回有回显地址的配置
    assert vm.apply(reality_model())["ok"]
    vm.wait_state("protected", timeout=180)


def test_own_server_is_the_only_time_source(timed):
    """设了自己的回显地址、回答带 Date（D136）：时钟（和 RTC）被改到 3 年后，privd 只问回显地址，按它的 Date 调回来、
    写进 RTC；时间源是 echo；网站上没有对时主机的请求（time），只有经出口来的回显请求；日志写"自己的服务器"，
    不写回显地址；上联口上只有入口的包，没有 NTP。经回显地址对上的不更新保存的"经隧道对上时"的时间（下限）"""
    vm = timed
    (ECHO_CTL / "nodate").unlink(missing_ok=True)
    tunnel0 = vm.sh("cat /etc/mask/time").split()[1:]
    vm.sh(": > /tmp/privd-time.log")
    start = len((RUN_DIR / "web.log").read_text().splitlines())
    with capture(vm, REALITY) as cap:
        set_clock(vm, int(time.time()) + 3 * YEAR)
        c = wait_synced(vm)
        assert c["source"] == "echo", c
        assert abs(rtc(vm) - time.time()) <= 3, f"privd 应该把对上的时间写进 RTC：{rtc(vm)}"
        assert simconf.client_http() == simconf.EXIT_SINGLE
    simconf.assert_no_leak(cap)
    assert ntp_packets(cap) == []
    kinds = web_log_kinds(start)
    assert "time" not in kinds and "http" in kinds, kinds
    log = vm.sh("cat /tmp/privd-time.log")
    assert "自己的服务器" in log and "已写入 RTC" in log and "93.184.216.34" not in log, log[-2000:]
    stop_time_privd(vm)
    lines = vm.sh("cat /etc/mask/time").split()
    assert abs(int(lines[0]) - time.time()) <= 5 and lines[1:] == tunnel0, (lines, tunnel0)
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-time.pid -x /bin/sh -- /tmp/privd-time.sh")
    vm.wait_privd()
    unlock(vm)
    vm.wait_state("protected", timeout=180)


def etc_mtimes(vm) -> dict[str, int]:
    """/etc 下每个普通文件的修改时间（sysfixtime 只看这些）"""
    out = vm.sh("find /etc -type f -exec date -r {} '+%s {}' \\;", timeout=120)
    return {f: int(t) for t, f in (line.split(" ", 1) for line in out.splitlines() if " " in line)}


def test_files_written_while_the_clock_was_ahead_do_not_bring_it_back_at_boot(timed):
    """时钟快了 3 年时写下的文件（真设备上例如出口实测的记录），经隧道对时以后修改时间改回现在。不然 OpenWrt 开机早期的
    sysfixtime 按 /etc 里最新的修改时间把时钟调回 3 年后，privd 又在那个时间上重写这些文件，以后每次重启都这样，
    对时间敏感的第一跳每次都连不上（发现 80）。断电重启以后时钟和宿主机差不多"""
    vm = timed
    vm.sh(": > /tmp/privd-time.log")
    test_file = "/etc/mask/clock-ahead-test"
    ahead = int(time.time()) + 3 * YEAR
    try:
        # 先写好文件、把修改时间设到 3 年后（时钟还是对的，privd 不会去改它），再把时钟改到 3 年后：privd 看出来、
        # 经隧道对回来，对上以后才改修改时间
        stamp = datetime.datetime.fromtimestamp(ahead, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        vm.sh(f"echo x > {test_file}; TZ=UTC touch -d '{stamp}' {test_file}")
        assert abs(int(vm.sh(f"date -r {test_file} +%s")) - ahead) < 5
        set_clock(vm, ahead)
        wait_synced(vm)
        assert simconf.wait_until(lambda: "修改时间晚于现在" in vm.sh("cat /tmp/privd-time.log"), timeout=30, interval=1), \
            vm.sh("tail -20 /tmp/privd-time.log")
        late = {f: t for f, t in etc_mtimes(vm).items() if t > time.time() + 60}
        assert not late, f"对时以后 /etc 里还有修改时间在未来的文件：{late}"
        vm.restart()
        vm.boot()
        assert abs(vm_now(vm) - time.time()) < 300, \
            f"开机以后时钟应该和宿主机差不多：虚拟机 {vm_now(vm)}，宿主机 {int(time.time())}"
        vm.wait_privd()
    finally:
        vm.rc(f"rm -f {test_file}")
    # 回到这个模块的样子：手工启动的 privd、已保护（收尾要停的是它）
    start_time_privd(vm)
    unlock(vm)
    vm.wait_state("protected", timeout=180)
    wait_synced(vm)
