"""真固件上的出口所属国家（DESIGN.md §11.6"出口所属国家的做法"、D127）。

- 镜像里有出口国家库 /usr/share/mask/ipcountry.bin（IP2Location LITE 转换的），root 的 0644，文件头对，privd 启动时打开它
- 没有回显地址时（真设备上的用户都是这样），privd 让 privparse 在沙箱里经隧道取 Cloudflare 的 trace，
  拿到出口 IP，用镜像里的真库查国家：
  - 模拟世界的出口是测试网段（192.0.2.20），真库里没有国家：exit_country 是 null
  - 让假的 www.cloudflare.com 回报公网地址（1.1.1.1、2001:4860::8888），真库查出 AU、US
- 健康检查用默认的 probe_url（https://cp.cloudflare.com/generate_204，假网站也扮演它），和真设备上一样
- privd 的日志里只有库的条数，没有出口 IP 和国家
- 每个节点的实测出口（D49、D127）：设备上的默认间隔（有客户端流量时每 15 秒测一个），经 probe 选择器测线路上的
  节点，上联口上只有入口；结果加密存在 /etc/privd/state/measured

www.cloudflare.com 由模拟世界网站命名空间里的 fakenet.py 扮演，证书由模拟环境的对时 CA 签发：privd 换成手工启动、
信任模拟环境的 CA 的那个（和 test_vm_time.py 一样），不给 --default-echo-url（和镜像里的 /etc/init.d/privd 一样）。
"""

from __future__ import annotations

import copy
import re

import pytest

from conftest import PASSWORD, RUN_DIR, ensure_dhcp, sim_ca, simconf, vm_model

CTL = RUN_DIR / "timehosts" / "www.cloudflare.com"
EXIT_MULTI = "192.0.2.20"  # c2 的出口（VPS-B）
EXIT_SINGLE = "198.51.100.10"  # c1 的出口（VPS-A）
SS_ENTRY = {(EXIT_SINGLE, "tcp", 8388), (EXIT_SINGLE, "udp", 8388)}

PRIVD_IPC = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt --ip-country /usr/share/mask/ipcountry.bin \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time \\
  --line-check-secs 10 --line-recheck-secs 5 \\
  2>> /tmp/privd-ipc.log
"""


def no_echo(active: str) -> dict:
    """基线配置去掉回显地址（真设备上的用户都没有），健康检查用默认的 probe_url；active 是全局用的线路"""
    m = vm_model()
    m.pop("echo_url", None)
    m.pop("probe_url", None)
    m["exit_mode"]["active"] = active
    return m


def set_trace(ctl: str | None) -> None:
    """假的 www.cloudflare.com 的 trace：None 是回报连上来的地址，"ip X" 是回报 X"""
    CTL.mkdir(parents=True, exist_ok=True)
    f = CTL / "trace"
    if ctl is None:
        f.unlink(missing_ok=True)
    else:
        f.write_text(ctl)


def logged(kind: str) -> list[str]:
    """fakenet 记下的某一类请求（连上来的地址）"""
    p = RUN_DIR / "web.log"
    lines = p.read_text().splitlines() if p.exists() else []
    return [ln.split()[1] for ln in lines if ln.startswith(kind + " ")]


def traces() -> list[str]:
    """取 Cloudflare trace 的请求"""
    return logged("trace")


def wait_exit(vm, ip: str, timeout: float = 90) -> dict:
    def ok():
        st = vm.status()
        return st["state"] == "protected" and st.get("exit_ip") == ip and st

    st = simconf.wait_until(ok, timeout=timeout, interval=1)
    assert st, f"出口 IP 应该经 trace 取到 {ip}：{vm.status()}\n" + vm.sh("tail -8 /tmp/privd-ipc.log")
    return st


def unlock(vm) -> None:
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)


@pytest.fixture(scope="module")
def traced(vm):
    """手工启动的 privd（信任对时主机的 CA、没有默认回显地址），口令模式，已解锁"""
    set_trace(None)
    vm.boot()
    vm.wait_privd()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-ipc.sh", PRIVD_IPC)
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock /tmp/privd-ipc.log; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-ipc.pid -x /bin/sh -- /tmp/privd-ipc.sh")
    vm.wait_privd()
    unlock(vm)
    yield vm
    # 收尾：换回镜像里的 privd 和基线配置（后面的测试从它开始）
    set_trace(None)
    vm.rc("kill $(cat /var/run/privd-ipc.pid)")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1), "privd 收到 SIGTERM 应该退出"
    vm.sh("rm -f /var/run/privd.sock /var/run/privd-ipc.pid")
    vm.sh("/etc/init.d/privd start")
    vm.wait_privd()
    unlock(vm)
    vm.apply(vm_model(), check=False)
    vm.wait_state("protected", timeout=180)


def test_the_image_carries_the_country_database(vm):
    """镜像里的库：root 的 0644，文件头 MASKIPC1，IPv4、IPv6 都超过 10 万条，长度和条数对得上"""
    vm.boot()
    out = vm.sh("ls -ln /usr/share/mask/ipcountry.bin; head -c 16 /usr/share/mask/ipcountry.bin | hexdump -v -e '16/1 \"%02x\"'")
    lsl, head = out.splitlines()
    mode, _, uid, gid, size = lsl.split()[:5]
    assert (mode, uid, gid) == ("-rw-r--r--", "0", "0"), lsl
    assert bytes.fromhex(head[:16]) == b"MASKIPC1", head
    v4, v6 = int(head[16:24], 16), int(head[24:32], 16)
    assert v4 > 100_000 and v6 > 100_000, (v4, v6)
    assert int(size) == 16 + 6 * v4 + 10 * v6, (size, v4, v6)


def test_trace_through_the_tunnel_and_the_real_database(traced):
    vm = traced
    # 1. 出口是测试网段：经隧道取到 VPS-B 的地址，真库里它没有国家
    before = len(traces())
    r = vm.apply(no_echo("c2"))
    assert r.get("ok"), r
    st = wait_exit(vm, EXIT_MULTI)
    assert st.get("exit_country") is None, st
    # 只去掉回显地址的事务不重启引擎，状态里先留着经回显取到的出口 IP（同一个出口）；trace 在事务结束以后才取
    assert simconf.wait_until(lambda: EXIT_MULTI in traces()[before:], timeout=30, interval=1), \
        "trace 应该经 c2 的出口（VPS-B）到达"

    # 2. 回报 1.1.1.1：换线路（配置事务）以后马上重新取，真库查出 AU
    set_trace("ip 1.1.1.1")
    before, probes = len(traces()), len(logged("probe"))
    r = vm.apply(no_echo("c1"))
    assert r.get("ok"), r
    st = wait_exit(vm, "1.1.1.1")
    assert st["exit_country"] == "AU", st
    assert EXIT_SINGLE in traces()[before:], "trace 应该经 c1 的出口（VPS-A）到达"
    # 换线路事务的健康检查经 c1 访问了默认的 probe_url（镜像里的引擎、没有回显地址）
    assert EXIT_SINGLE in logged("probe")[probes:], "健康检查应该经 c1 的出口访问 cp.cloudflare.com"

    # 3. 回报 IPv6 地址：真库的 IPv6 表查出 US
    set_trace("ip 2001:4860::8888")
    r = vm.apply(no_echo("c2"))
    assert r.get("ok"), r
    st = wait_exit(vm, "2001:4860::8888")
    assert st["exit_country"] == "US", st

    # 4. 日志：库的条数，没有出口 IP 和国家
    log = vm.sh("cat /tmp/privd-ipc.log")
    m = re.search(r"出口国家库：IPv4 (\d+) 条，IPv6 (\d+) 条", log)
    assert m and int(m[1]) > 100_000 and int(m[2]) > 100_000, log[-2000:]
    for leak in ("1.1.1.1", "2001:4860", "ip="):
        assert leak not in log, f"privd 的日志里不应该有 {leak}"
    assert not re.search(r"\b(AU|US)\b", log), "privd 的日志里不应该有出口国家"


def fresh(m: dict, tag: str) -> dict:
    """节点换成新的 id：实测结果按 id 记，新 id 是没测过的（前面的测试里可能已经测过、而且回报的是别的地址）"""
    m = copy.deepcopy(m)
    ids = {n["id"]: f"{n['id']}-{tag}" for n in m["nodes"]}
    for n in m["nodes"]:
        n["id"] = ids[n["id"]]
    for g in m["groups"]:
        g["members"] = [ids[x] for x in g["members"]]
        if g.get("selected"):
            g["selected"] = ids[g["selected"]]
    return m


def test_nodes_on_the_used_line_are_measured(traced):
    """设备上的默认间隔：有客户端流量时每 15 秒测一个节点（经 probe 选择器，privparse 取 trace），c2 上的两个节点
    都测到，出口对得上；上联口上只有入口 VPS-A；结果加密写进 /etc/privd/state/measured；日志只有数量"""
    vm = traced
    set_trace(None)
    r = vm.apply(fresh(no_echo("c2"), "m1"))
    assert r.get("ok"), r
    wait_exit(vm, EXIT_MULTI)

    def measured():
        simconf.client_http(timeout=3)
        ns = {n["id"]: n for g in vm.ctl("view")["view"]["groups"] for n in g["nodes"]}
        return [(ns[i]["exit_ip"], ns[i]["exit_failed"]) for i in ("vpsa-m1", "vpsb-m1")]

    ips = re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1"))
    with simconf.uplink_capture(allowed=SS_ENTRY, router_mac=vm.wan_mac, router_ips=set(ips)) as cap:
        got = simconf.wait_until(lambda: measured() == [(EXIT_SINGLE, False), (EXIT_MULTI, False)] or None,
                                 timeout=150, interval=2)
        assert got, (measured(), vm.sh("tail -8 /tmp/privd-ipc.log"))
    simconf.assert_no_leak(cap)
    raw = vm.sh("head -c 8 /etc/privd/state/measured; echo; grep -c 192.0.2.20 /etc/privd/state/measured || true")
    assert raw.splitlines() == ["PRIVMEA1", "0"], raw
    log = vm.sh("cat /tmp/privd-ipc.log")
    assert "出口实测：测了" in log, log[-1500:]
    assert EXIT_MULTI not in log, "privd 的日志里不应该有出口 IP"
