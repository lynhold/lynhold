"""真固件上的订阅定时更新（DESIGN.md §11.5、D89）。

镜像里的 privd 是正式构建（没有测试钩子），定时器按设备上的时间（进入已保护状态 2–3 小时以后才第一次检查，整套虚拟机
测试比这短），所以这里用 `privd ctl subscription-check`：和定时检查同一套规则、同一条拉取路径（privparse 在沙箱里经
系统线路的控制面入站）。机场是模拟世界网站上的 /sub/live（fakenet.py 每次现读 $RUN_DIR/live-sub.txt，测试改它）。

- /etc/init.d/privd 启动的 privd 不信任模拟环境的 CA：订阅用 http 的 /sub/live。明文 http（D73）：没有变化照样只保存，
  引擎的进程号、生成的引擎配置、guard 的白名单都不变；有变化等用户确认，再用手动更新的预览和确认应用，上联口只有当前
  线路的入口。
- 手工启动、信任模拟环境的 CA 的 privd（和 test_vm_time.py 一样，其余参数和 /etc/init.d/privd 一样，没有 `--sub-update-*`）：
  https 的订阅，没有变化引擎不重启；有变化自动应用，上联口只有当前线路的入口。

两项都标了 sub_update：conftest 只许这些测试的 privd 日志里出现「订阅自动更新」。
"""

from __future__ import annotations

import base64
import re
import urllib.parse

import pytest

from conftest import PASSWORD, REPO, RUN_DIR, ensure_dhcp, sim_ca, simconf, vm_model

pytestmark = pytest.mark.sub_update

LIVE = RUN_DIR / "live-sub.txt"
REALITY = {("198.51.100.10", "tcp", 443)}
_REALITY = (REPO / "sim" / "conf" / "subs" / "links.txt").read_text().splitlines()[0]
# 引擎配置和 guard 的白名单（第一跳的入口、控制面入站）、上联口的集合
SETS = ("nft list set inet guard sb_entry; nft list set netdev guard_nd nd_entry; nft list set inet guard ctl_socks; "
        "nft list set inet guard uplink_ifaces")

PRIVD_SUB = """. /etc/guard/platform.sh
exec /usr/sbin/privd daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --parse-extra-ca /tmp/sim-ca.crt \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time \\
  2>> /tmp/privd-sub.log
"""


def reality(name: str, fp: str = "chrome") -> str:
    link = _REALITY.split("#")[0].replace("fp=chrome", f"fp={fp}")
    return f"{link}#{urllib.parse.quote(name)}"


def live(*links: str) -> None:
    LIVE.write_text(base64.b64encode("\n".join(links).encode()).decode())


def capture(vm, allowed):
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", vm.sh("ip -4 -o addr show dev eth1")))
    return simconf.uplink_capture(allowed=allowed, router_mac=vm.wan_mac, router_ips=ips)


def engine(vm) -> dict:
    """引擎此刻的样子：进程号、生成的引擎配置（摘要）、guard 的白名单"""
    return {"pid": vm.status()["engine_pid"], "config": vm.sh("md5sum /var/run/privd/run/engine.json").split()[0],
            "sets": vm.sh(SETS)}


def check(vm, sid: str) -> dict:
    r = vm.ctl("subscription-check", sid, timeout=900)
    assert len(r["sub_check"]) == 1, r
    return r["sub_check"][0]


def members(vm, sid: str) -> list[str]:
    return next(g for g in vm.ctl("model")["model"]["groups"] if g["id"] == sid)["members"]


def held(vm, sid: str) -> bool:
    g = next(g for g in vm.ctl("view")["view"]["groups"] if g["id"] == sid)
    return bool((g["subscription"]["check"] or {}).get("held"))


def import_and_use(vm, url: str) -> str:
    """导入订阅（建同名的单跳线路）、全局切过去：订阅的群组是当前线路（也是系统线路）的第一跳。返回订阅的 id"""
    r = vm.ctl("import", "--apply", url, timeout=300)
    assert r["import"]["applied"], r
    assert vm.ctl("switch-line", r["import"]["chain"], timeout=180)["ok"]
    vm.wait_state("protected", timeout=180)
    assert simconf.wait_until(lambda: simconf.client_http() == simconf.EXIT_SINGLE, timeout=30)
    return r["import"]["subscription"]


@pytest.fixture(scope="module")
def ready(vm):
    """/etc/init.d/privd 启动的 privd、口令模式、上联口是 DHCP、模拟环境的标准配置"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    yield vm
    LIVE.write_text("")
    vm.apply(vm_model(), check=False)
    vm.wait_state("protected", timeout=180)


def test_plain_http_subscription_on_the_image(ready):
    """镜像里的 privd、http 的订阅：没有变化只保存（节点名换了，引擎的进程号、配置、白名单都不变）；有变化等确认
    （subscription_plain_http），原有节点保留；手动更新的预览写明原因，确认以后应用，上联口只有 REALITY 的入口"""
    vm = ready
    live(reality("R1"), reality("R2", fp="firefox"))
    sid = import_and_use(vm, "http://www.site.test/sub/live")
    before = engine(vm)
    live(reality("R1 改名"), reality("R2", fp="firefox"))
    r = check(vm, sid)
    assert r["outcome"] == "unchanged", r
    assert engine(vm) == before, "没有变化：引擎不重启，配置和白名单不变"
    model = vm.ctl("model")["model"]
    assert next(n for n in model["nodes"] if n["id"] == f"{sid}-1")["name"] == "R1 改名", "节点名保存了"
    live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"))
    r = check(vm, sid)
    assert (r["outcome"], r["codes"]) == ("held", ["subscription_plain_http"]), r
    assert engine(vm) == before and len(members(vm, sid)) == 2, "等确认：原有节点保留"
    assert held(vm, sid)
    p = vm.ctl("update-subscription", sid, timeout=300)["import"]
    assert p.get("changed") and "subscription_plain_http" in {i["code"] for i in p["issues"]}, p
    with capture(vm, REALITY) as cap:
        r = vm.ctl("update-subscription", sid, "--apply", timeout=300)
        assert r["import"]["applied"], r
        vm.wait_state("protected", timeout=180)
        assert simconf.wait_until(lambda: simconf.client_http() == simconf.EXIT_SINGLE, timeout=30)
    simconf.assert_no_leak(cap)
    assert len(members(vm, sid)) == 3 and not held(vm, sid)


@pytest.fixture
def ca_privd(ready):
    """手工启动的 privd（信任模拟环境的 CA），其余参数和 /etc/init.d/privd 一样；结束时换回镜像里的 privd"""
    vm = ready
    vm.put("/tmp/sim-ca.crt", sim_ca())
    vm.put("/tmp/privd-sub.sh", PRIVD_SUB)
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock; chmod 644 /tmp/sim-ca.crt")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-sub.pid -x /bin/sh -- /tmp/privd-sub.sh")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    yield vm
    vm.rc("kill $(cat /var/run/privd-sub.pid)")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock /var/run/privd-sub.pid")
    vm.sh("/etc/init.d/privd start")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)


def test_https_subscription_applies_automatically(ca_privd):
    """https 的订阅：没有变化引擎不重启；机场多给了一个节点，自动经配置事务应用（引擎重启），新节点排在后面，
    线路照常，上联口只有 REALITY 的入口"""
    vm = ca_privd
    assert vm.apply(vm_model()).get("ok")
    vm.wait_state("protected", timeout=180)
    live(reality("R1"), reality("R2", fp="firefox"))
    sid = import_and_use(vm, "https://www.site.test/sub/live")
    before = engine(vm)
    live(reality("R2", fp="firefox"), reality("R1"))
    r = check(vm, sid)
    assert r["outcome"] == "unchanged", r
    assert engine(vm) == before, "同样的节点换了顺序：引擎不重启"
    old = members(vm, sid)
    live(reality("R1"), reality("R2", fp="firefox"), reality("R3", fp="safari"))
    with capture(vm, REALITY) as cap:
        r = check(vm, sid)
        assert r["outcome"] == "applied" and [a["name"] for a in r["preview"]["added"]] == ["R3"], r
        vm.wait_state("protected", timeout=180)
        assert simconf.wait_until(lambda: simconf.client_http() == simconf.EXIT_SINGLE, timeout=30)
    simconf.assert_no_leak(cap)
    now = members(vm, sid)
    assert now[:2] == old and len(now) == 3
    assert engine(vm)["pid"] != before["pid"], "有变化：引擎重启"
    log = vm.sh("grep -E '(applied|unchanged)' /tmp/privd-sub.log | tail -20")
    assert f"订阅自动更新（{sid}）：applied：" in log and f"订阅自动更新（{sid}）：unchanged：" in log, log[-1500:]
