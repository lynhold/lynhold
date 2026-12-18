"""真固件上 netifd 重新加载网络配置时的审计（DESIGN.md §6.3、§7.1 第 6 步；docs/sim-findings.md 发现 31）。

netifd 每次重新加载（`ubus call network reload`：netcfg、WiFi 的平台脚本）都把它按 UCI 安装的策略路由规则逐条
删掉再装回，每条缺几毫秒。这里换上一个手工启动、审计间隔 50 毫秒的 privd（其余参数和 /etc/init.d/privd 一样），
连着重新加载（每 10 次里有一次经 netcfg，输入和解锁时一样），最多 3000 次，审计记下 3 次读到的空档时提前结束：
不紧急断网，记下的空档缺的只是 netifd 按 UCI 安装的规则，之后手机照常上网。

纯软件模拟、一个核的虚拟机里审计很少碰上空档：一个核上，读规则的 `ip` 只有在 netifd 删掉和装回一条规则之间被打断时
才看得到空档。量到的是大约每一千次重新加载一次（修正之前的 privd 7 遍都紧急断网，在第 220 到 1380 次之间），
虚拟机里另开两个忙循环也没有多碰上几次。所以这里只断言不紧急断网，碰上了几次照实打印；审计碰上空档以后怎么处理，
由模拟环境的 test_routing_reread.py 确定地测。

对照：VM_PRIVD_BIN 给一个别的 privd（x86_64 musl 静态链接，例如修正之前的），就换成它跑同样的步骤。它从手机的
命名空间经 HTTP 传进虚拟机（路由器只经网段连手机，不经上联口），核对 SHA-256。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from conftest import PASSWORD, REPO, RUN_DIR, ensure_dhcp, simconf, vm_model

ALT_BIN = os.environ.get("VM_PRIVD_BIN")
MAX_RELOADS = 3000
WANT_GAPS = 3
LOG = "/tmp/privd-f31.log"

PRIVD_F31 = """. /etc/guard/platform.sh
exec {bin} daemon --state-dir /etc/privd/state --run-dir /var/run/privd/run \\
  --engine /usr/bin/mask-tunnel --socket /var/run/privd.sock --engine-pidfile /var/run/privd/engine.pid \\
  --engine-dir /etc/mask/engines --engine-counter $(cat /usr/share/mask/engine-counter) \\
  --release-url "$(cat /usr/share/mask/release-url 2>/dev/null)" \\
  --tpm-device /dev/tpmrm0 --privparse /usr/sbin/privparse --net-hook /usr/libexec/mask/netcfg \\
  --uplink-devs "$UPLINK_DEVS" --port-devs "$PORT_DEVS" --upstream-dns-dir /var/run/mask/upstream-dns --web-uid 1007 \\
  --wifi-hook /usr/libexec/mask/wifi --web-cert-dir /etc/privweb --time-file /etc/mask/time \\
  --audit-interval-ms 50 2>> {log}
"""

# f31-reload.sh <最多几次> <要几次空档> <日志从哪个字节起>：每 10 次里有一次经 netcfg（解锁时的输入），顺便看一眼
# 是不是已经紧急断网了、审计记下了几次空档（那一行里只有它带 netifd 这个词）
RELOAD = r"""#!/bin/sh
max=$1; want=$2; from=$3; i=1
while [ $i -le $max ]; do
  if [ $((i % 10)) = 0 ]; then
    /usr/libexec/mask/netcfg < /tmp/f31-unlock.in
    if privd ctl status | grep -q '"state": "emergency"'; then echo "emergency after $i reloads"; exit 3; fi
    n=$(tail -c +$from /tmp/privd-f31.log | grep -c netifd)
    if [ "$n" -ge "$want" ]; then echo "$i reloads"; exit 0; fi
  else
    ubus call network reload
  fi
  i=$((i + 1))
done
echo "$max reloads"
"""


def fetch_alt(vm, path: str) -> str:
    """把宿主机上的 path 经手机的命名空间里的 HTTP 服务器传进虚拟机，返回虚拟机里的路径"""
    data = Path(path).read_bytes()
    want = hashlib.sha256(data).hexdigest()
    out = simconf.ns("client", "ip", "-4", "-o", "addr", "show", check=True).stdout
    ip = next(ln.split()[3].split("/")[0] for ln in out.splitlines() if " 10.88.1." in ln)
    d = tempfile.mkdtemp(dir=str(RUN_DIR))
    shutil.copy(path, Path(d) / "privd")
    srv = subprocess.Popen(["ip", "netns", "exec", "ms-client", "python3", "-I", "-m", "http.server", "--bind", ip,
                            "--directory", d, "18031"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok = simconf.wait_until(lambda: vm.rc(f"uclient-fetch -q -O /tmp/privd-alt http://{ip}:18031/privd") == 0,
                                timeout=60, interval=1)
        assert ok, "虚拟机从手机的命名空间取不到 privd"
    finally:
        srv.kill()
        srv.wait()
        shutil.rmtree(d, ignore_errors=True)
    got = vm.sh("sha256sum /tmp/privd-alt").split()[0]
    assert got == want, f"传进虚拟机的 privd 对不上：{got} != {want}"
    vm.sh("chmod 755 /tmp/privd-alt")
    return "/tmp/privd-alt"


@pytest.fixture(scope="module")
def f31vm(vm):
    """手工启动的 privd（审计间隔 50 毫秒；给了 VM_PRIVD_BIN 就用它），口令模式，已保护"""
    vm.boot()
    vm.wait_privd()
    vm.wan_mac = vm.mac()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    binary = fetch_alt(vm, ALT_BIN) if ALT_BIN else "/usr/sbin/privd"
    vm.put("/tmp/privd-f31.sh", PRIVD_F31.format(bin=binary, log=LOG))
    vm.sh("/etc/init.d/privd stop")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh(f"rm -f /var/run/privd.sock {LOG}")
    vm.sh("start-stop-daemon -S -b -m -p /var/run/privd-f31.pid -x /bin/sh -- /tmp/privd-f31.sh")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)
    # 整套按顺序跑时，前面的测试（test_vm.py 的向导）留下的是单跳的导入线路：换成模拟环境的标准配置，出口确定
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    yield vm
    vm.rc("pkill -f f31-reload.sh")
    # 紧急断网关掉了上联口：先由它自己恢复（打开上联口、恢复路由），再换回 /etc/init.d/privd
    if vm.status()["state"] == "emergency":
        vm.ctl("recover", check=False)
    vm.rc("kill $(cat /var/run/privd-f31.pid)")
    assert simconf.wait_until(lambda: vm.rc("pidof privd") != 0, timeout=30, interval=1)
    vm.sh("rm -f /var/run/privd.sock /var/run/privd-f31.pid /tmp/privd-alt")
    vm.sh("/etc/init.d/privd start")
    vm.wait_privd()
    if vm.status()["state"] == "locked":
        vm.ctl("unlock", input=PASSWORD)
    vm.wait_state("protected", timeout=180)


def test_network_reloads_do_not_trip_the_audit(f31vm):
    """连着重新加载网络配置，审计每 50 毫秒一轮，最多 3000 次、审计记下 3 次读到的空档时提前结束：不紧急断网，
    记下的空档缺的只是 netifd 按 UCI 安装的规则；之后手机照常上网"""
    vm = f31vm
    assert simconf.wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60), \
        "重新加载之前手机就上不了网"
    offset = int(vm.sh(f"wc -c < {LOG}").strip())
    ula = json.loads((REPO / "sim" / "model.json").read_text())["ula_prefix"]
    vm.put("/tmp/f31-unlock.in", f"ula {ula}\nuplink eth1 dhcp\n")
    vm.put("/tmp/f31-reload.sh", RELOAD)
    out, rc = vm.con.run(f"sh /tmp/f31-reload.sh {MAX_RELOADS} {WANT_GAPS} {offset + 1}", timeout=3600)
    log = vm.sh(f"tail -c +{offset + 1} {LOG}", timeout=120)
    gaps = [ln for ln in log.splitlines() if "审计：策略路由暂时不完整" in ln]
    print(f"\n{out}；读到空档 {len(gaps)} 次：")
    print("\n".join(gaps))
    st = vm.status()
    assert rc == 0 and st["state"] == "protected", f"重新加载网络配置时紧急断网：{out}；{st}\n{log[-3000:]}"
    # 和 privd 的 routing.rs 一样：netifd 按 UCI 安装的规则（1000、1100–1107、1150–1152、快速通道的 1160–1167、1200）
    netifd_rules = ("1000:", *(f"{n}:" for n in range(1100, 1108)), "1150:", "1151:", "1152:",
                    *(f"{n}:" for n in range(1160, 1168)), "1200:")
    for ln in gaps:
        missing = ln.split("暂时不完整（")[1].split("），")[0].split("；")
        for m in missing:
            assert m.startswith("routing_missing_rule: v") and m.split()[2] in netifd_rules, ln
    assert simconf.wait_until(lambda: simconf.client_http() == simconf.EXIT_MULTI, timeout=60), "手机上不了网"
