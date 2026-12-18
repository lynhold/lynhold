"""真固件上的 privparse 沙箱（DESIGN.md D88、§11.5）：从虚拟机的控制台以 root 看一个活着的 privparse。

镜像里是正式构建的 privd 和 privparse（musl 静态链接，没有测试钩子、没有探针）：这里只看从外面看得到的——身份、
capabilities、no_new_privs、两层 seccomp、根目录里只有 privparse 本身、两个只读的挂载、只剩 0–2 号描述符和它自己的
套接字。privparse 拉一个永远拉不完的订阅（经隧道的 http://www.site.test/sub/trickle：/etc/init.d/privd 启动的 privd
不信任模拟环境的 CA），停在读响应上。

另外，整套虚拟机测试里每一项结束时、每次关机之前，conftest 查 privd 的日志（logread 和手工启动的 privd 写的
/tmp/privd-*.log）里有没有沙箱终止 privparse 的那一行（`sandbox_violation`）：镜像上的 musl 走了模拟环境没走到的
系统调用时，在这里暴露。

前面的测试留下什么都行：这里先确认 /etc/init.d/privd 的 privd 在跑、口令模式已保护、上联口是 DHCP，再换上模拟环境的
标准配置（和 test_vm_netreload.py 一样），系统线路确定。
"""

from __future__ import annotations

import json
import re

import pytest

from conftest import PASSWORD, ensure_dhcp, simconf, vm_model

TRICKLE = "http://www.site.test/sub/trickle"
SUB = "http://www.site.test/sub/base64"
BIN = "/usr/sbin/privparse"
CLOCKSOURCE = "/sys/devices/system/clocksource/clocksource0"


@pytest.fixture(scope="module")
def ready(vm):
    vm.boot()
    vm.wait_privd()
    if vm.status()["unlock_method"] is None:
        vm.ctl("init", "passphrase", input=PASSWORD)
    ensure_dhcp(vm)
    r = vm.apply(vm_model())
    assert r.get("ok"), r
    vm.wait_state("protected", timeout=180)
    yield vm


def privparse_pid(vm) -> int | None:
    """uid 1005、已经连上网（有套接字）的 privparse"""
    out, _ = vm.con.run(
        "for p in /proc/[0-9]*; do [ \"$(cat $p/comm 2>/dev/null)\" = privparse ] || continue; "
        "grep -q '^Uid:.1005' $p/status 2>/dev/null || continue; "
        "ls -l $p/fd 2>/dev/null | grep -q 'socket:' && echo PID=${p#/proc/}; done")
    m = re.search(r"PID=(\d+)", out)
    return int(m.group(1)) if m else None


def test_live_privparse_is_sandboxed_on_the_image(ready):
    vm = ready
    vm.sh("rm -f /tmp/pp-hold.out")
    vm.sh(f"(privd ctl import {TRICKLE} > /tmp/pp-hold.out 2>&1 &)")
    pid = simconf.wait_until(lambda: privparse_pid(vm), timeout=90, interval=1)
    assert pid, "privparse 没有起来：\n" + vm.sh("cat /tmp/pp-hold.out; logread | grep privd | tail -10")
    try:
        st = dict(ln.split(":", 1) for ln in vm.sh(f"cat /proc/{pid}/status").splitlines() if ":" in ln)
        st = {k.strip(): v.strip() for k, v in st.items()}
        assert st["Uid"].split() == ["1005"] * 4 and st["Gid"].split() == ["1005"] * 4, st
        assert st["Groups"] == "", st["Groups"]
        for k in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            assert int(st[k], 16) == 0, f"{k} = {st[k]}"
        assert (st["NoNewPrivs"], st["Seccomp"], st["Seccomp_filters"]) == ("1", "2", "2"), st
        # 自己的挂载命名空间和 IPC 命名空间（和派生它的 privd 比；后台的 privd ctl 也叫 privd）
        for ns in ("mnt", "ipc"):
            mine, privd = vm.sh(f"readlink /proc/{pid}/ns/{ns}; readlink /proc/{st['PPid']}/ns/{ns}").split()
            assert mine != privd, (ns, mine, privd)
        # 根目录里只有 /usr/sbin/privparse 这一条路径
        tree = sorted(vm.sh(f"cd /proc/{pid}/root && find . | sort").split())
        assert tree == [".", "./usr", "./usr/sbin", "./usr/sbin/privparse"], tree
        mounts = []
        for ln in vm.sh(f"cat /proc/{pid}/mountinfo").splitlines():
            if " - " not in ln:
                continue
            pre, post = ln.split(" - ", 1)
            a, b = pre.split(), post.split()
            mounts.append((a[4], set(a[5].split(",")), b[0], set(b[2].split(","))))
        assert [m[0] for m in mounts] == ["/", BIN], mounts
        (_, ropts, rtype, rsuper), (_, bopts, _, _) = mounts
        assert rtype == "tmpfs" and {"ro", "nosuid", "nodev", "noexec"} <= ropts and "ro" in rsuper, mounts[0]
        assert {"ro", "nosuid", "nodev"} <= bopts and "noexec" not in bopts, mounts[1]
        fds = {}
        for ln in vm.sh(f"for f in /proc/{pid}/fd/*; do echo \"${{f##*/}} $(readlink $f)\"; done").splitlines():
            n, _, target = ln.strip().partition(" ")
            if n.isdigit():
                fds[int(n)] = target
        assert {0, 1, 2} <= set(fds), fds
        for fd, target in fds.items():
            assert target.startswith("pipe:" if fd <= 2 else "socket:"), (fd, target)
    finally:
        vm.rc(f"kill -9 {pid}")
    assert simconf.wait_until(lambda: "privparse_failed" in vm.sh("cat /tmp/pp-hold.out"), timeout=60, interval=1), \
        vm.sh("cat /tmp/pp-hold.out")
    # privd 自己的挂载命名空间里，挂载点是空的
    assert vm.sh("ls -A /var/run/privd/run/privparse-root").strip() == ""
    assert "privparse-root" not in vm.sh("cat /proc/$(pidof privd)/mountinfo")
    vm.rc("rm -f /tmp/pp-hold.out")
    vm.wait_state("protected", timeout=60)


def test_privparse_on_a_clocksource_without_vdso(ready):
    """内核的 vDSO 只替部分时钟源读时间（x86 上是 TSC 一类）。时钟源是 hpet、acpi_pm 时（例如开机时 TSC 被判为不稳定），
    privparse 读时钟（超时、证书的有效期）就是真的 clock_gettime 系统调用：第一层过滤放行它（只限 CLOCK_REALTIME、
    CLOCK_MONOTONIC）。换到这样的时钟源，经隧道拉一个订阅（预览）、对一次时，privparse 都不被沙箱终止；之后换回原来的"""
    vm = ready
    cur = vm.sh(f"cat {CLOCKSOURCE}/current_clocksource").strip()
    avail = vm.sh(f"cat {CLOCKSOURCE}/available_clocksource").split()
    alt = next((c for c in ("acpi_pm", "hpet") if c in avail and c != cur), None)
    print(f"\n时钟源：当前 {cur}，可用 {avail}，换成 {alt}")
    assert alt, f"虚拟机里没有不经 vDSO 的时钟源：当前 {cur}，可用 {avail}"
    vm.sh(f"echo {alt} > {CLOCKSOURCE}/current_clocksource")
    try:
        assert vm.sh(f"cat {CLOCKSOURCE}/current_clocksource").strip() == alt
        r = vm.ctl("import", SUB, check=False, timeout=180)
        print(f"导入：{json.dumps(r, ensure_ascii=False)[:300]}")
        assert r.get("ok") and r["import"]["format"] == "base64", r
        r = vm.ctl("time-sync", check=False, timeout=180)
        print(f"对时：{json.dumps(r, ensure_ascii=False)[:300]}")
        assert "sandbox_violation" not in json.dumps(r), r
    finally:
        vm.sh(f"echo {cur} > {CLOCKSOURCE}/current_clocksource")
    vm.wait_state("protected", timeout=60)
