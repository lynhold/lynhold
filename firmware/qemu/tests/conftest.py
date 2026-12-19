"""OpenWrt 虚拟机测试：真固件代替模拟环境里的路由器命名空间（D71、§16.1）。

外部世界（手机、ISP、骨干网、VPS、网站）和模拟环境完全一样，由 sim/sim.sh vm-world 搭好；
路由器换成 firmware/build.sh 出的镜像，在 QEMU 里跑，经串口控制台操作。
抓包、客户端动作这些工具直接复用 sim/tests/conftest.py。

运行（需要 root、qemu-system-x86_64、先跑过 firmware/build.sh）：
    sudo python3 -m pytest firmware/qemu/tests -v

arm64 的固件（D153；要 qemu-system-aarch64、qemu-efi-aarch64，在 x86-64 上是纯软件模拟，很慢）：
    PLATFORM=armsr-armv8-generic TEST_RELEASE_KEY=1 firmware/build.sh
    VM_ARCH=aarch64 VM_DIR=firmware/out-armsr-armv8-generic/vm \\
      VM_IMAGE=$(ls firmware/out-armsr-armv8-generic/openwrt-*-squashfs-combined-efi.img.gz) \\
      python3 -m pytest firmware/qemu/tests/test_vm.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))

from console import Console  # noqa: E402

# 模拟环境的测试工具，换个模块名载入，免得和本目录的 conftest 冲突
_spec = importlib.util.spec_from_file_location("simconf", REPO / "sim" / "tests" / "conftest.py")
simconf = importlib.util.module_from_spec(_spec)
sys.modules["simconf"] = simconf
_spec.loader.exec_module(simconf)

RUN_DIR = simconf.RUN_DIR
PASSWORD = "vm-admin-password"
FACTORY_WAN_MAC = "52:54:00:4d:41:01"  # sim.sh 里给虚拟网卡的"出厂 MAC"
ENGINE_PID = "/var/run/privd/engine.pid"
# 虚拟机的架构（sim.sh 的 vm_start 读同一个环境变量）。arm64 的虚拟机（D153）没有 TPM：标了 needs_tpm 的不跑
VM_ARCH = os.environ.get("VM_ARCH", "x86_64")
HAS_TPM = VM_ARCH == "x86_64"
needs_tpm = pytest.mark.skipif(not HAS_TPM, reason="arm64 的虚拟机没有 TPM，不能用设备绑定（D153）")
# 虚拟机的有线客户端口（firmware/build.sh 的 CLIENT_PORT_DEVS）：sim.sh vm-world 把它的另一头（vtap0）和手机 ms-client
# 接在 ms-router 里的同一个网桥 br-vtap0 上，相当于一台交换机
CLIENT_PORT = "eth0"
CLIENT_PORT_MAC = "52:54:00:4d:41:00"


# privd 的日志里和 privparse 的沙箱有关的失败（D88）：沙箱终止了它、沙箱建不起来、它没能装上第二层过滤
SANDBOX_LOG = ("sandbox_violation", "privparse 没有启动", "privparse 没能给自己装上第二层")
# 订阅定时更新（D89）：privd 每检查一次订阅记一行，以它开头（privd/src/daemon/subupdate.rs 的 LOG_PREFIX）。
# 经串口敲进去的命令只用 ASCII：grep 的模式用 printf 的八进制转义写
SUB_UPDATE_LOG = "订阅自动更新"
_SUB_UPDATE_PAT = "".join(f"\\{b:03o}" for b in SUB_UPDATE_LOG.encode())
# 每天检查更新（D97）：privd 每检查一项记一行，以它开头（privd/src/daemon/updates.rs 的 LOG_PREFIX）。真机是进入已保护
# 状态 2–3 小时以后第一次检查，整套虚拟机测试（每次开机）比这短；只有 test_vm_updates.py 用缩短的时间（标了 update_check）
UPDATE_CHECK_LOG = "自动检查更新"
_UPDATE_CHECK_PAT = "".join(f"\\{b:03o}" for b in UPDATE_CHECK_LOG.encode())
# 每项测试期间出现了几行（只记有的），会话结束时汇总
SUB_UPDATE_SEEN: dict[str, int] = {}
UPDATE_CHECK_SEEN: dict[str, int] = {}


class VM:
    """串口控制台上的 OpenWrt。"""

    def __init__(self) -> None:
        self.con: Console | None = None
        self.wan_mac = ""
        self.boot_seconds = 0.0
        # TPM 接在哪种接口上（tis、crb，D82）；之后每次上电都这样接，直到改它
        self.tpm_iface = "tis"
        # privd 的日志里沙箱终止 privparse 的那几行（D88）：见过的，和还没报告的
        self.sandbox_seen: set[str] = set()
        self.sandbox_new: list[str] = []
        # 日志里「订阅自动更新」的行（D89）：每一行见过几次（手工启动的 privd 的日志没有时间，同样的行会出现几次），
        # 和还没报告的
        self.sub_seen: dict[str, int] = {}
        self.sub_new: list[str] = []
        # 「自动检查更新」的行（D97），和订阅的一起收
        self.upd_seen: dict[str, int] = {}
        self.upd_new: list[str] = []
        # 这次开机引导分区的检查里 `e2fsck -p` 不肯自动修（退出码 4）是测试故意造的（见 check_boot_fsck）
        self.fsck_refused_expected = False

    def boot(self, timeout: float = 400, tpm: str = "tpm") -> float:
        """上电（如果还没开）并等到控制台可用。tpm：tpm（接着用原来那块软件 TPM）、newtpm（换一块新的）、
        notpm（不接 TPM），见 sim.sh 的 vm_start；接口是 self.tpm_iface"""
        fresh = False
        if self.con is None:
            pid = RUN_DIR / "vm.pid"
            if not simconf.pid_alive(pid):
                simconf.sim("vm-start", "keep", tpm, self.tpm_iface)
            # 刚上电（这里或者调用的人刚 vm-start）：先等 GRUB 过去再按键（Console.wait_past_grub）
            fresh = time.time() - pid.stat().st_mtime < 60
            self.con = Console(str(RUN_DIR / "vm.serial"))
        self.boot_seconds = self.con.login(timeout, fresh=fresh)
        return self.boot_seconds

    def sh(self, cmd: str, timeout: float = 60) -> str:
        out, rc = self.con.run(cmd, timeout)
        assert rc == 0, f"虚拟机里 `{cmd}` 失败（{rc}）：\n{out}"
        return out

    def rc(self, cmd: str, timeout: float = 60) -> int:
        return self.con.run(cmd, timeout)[1]

    def ctl(self, *args: str, input: str | list[str] | None = None, timeout: float = 240, check: bool = True) -> dict:
        """input：从标准输入传的口令，一个或几个（每个一行）。"""
        cmd = "privd ctl " + " ".join(shlex.quote(a) for a in args)
        if input is not None:
            lines = [input] if isinstance(input, str) else input
            cmd = "printf '%s\\n' " + " ".join(shlex.quote(x) for x in lines) + f" | {cmd}"
        out, rc = self.con.run(cmd, timeout)
        # 响应是多行的 JSON，前面可能还有别的输出（例如 printf 的回显）
        start = out.find("{")
        try:
            resp = json.JSONDecoder().raw_decode(out[start:])[0] if start >= 0 else {"raw": out}
        except json.JSONDecodeError:
            resp = {"raw": out}
        if check:
            assert rc == 0, f"privd ctl {' '.join(args)} 失败：{out}"
        return resp

    def status(self) -> dict:
        return self.ctl("status")["status"]

    def wait_state(self, state: str, timeout: float = 120) -> dict:
        st = simconf.wait_until(
            lambda: (s := self.ctl("status", check=False).get("status")) and s["state"] == state and s,
            timeout=timeout, interval=1)
        assert st, f"privd 没有进入 {state}：{self.ctl('status', check=False)}"
        return st

    def restart_privd(self) -> None:
        """重新启动 privd，等到新的回答"""
        old = self.sh("pidof privd").split()
        self.sh("/etc/init.d/privd restart")
        self.wait_new_privd(old)

    def wait_new_privd(self, old: list[str]) -> None:
        """旧的 privd（old，进程号）都退出了、新的回答了。procd 发了信号就返回，旧的退出前还要保存时间（D136），这期间
        它还在回答，看到的是旧的状态（例如还没锁上，测试就不解锁，发现 97）；退出以后套接字文件还在，要等新的真的回答"""
        gone = lambda: all(self.rc(f"[ -d /proc/{p} ]") != 0 for p in old)  # noqa: E731
        assert simconf.wait_until(gone, timeout=60, interval=1), self.sh("logread | grep -a privd | tail -20")
        assert simconf.wait_until(lambda: "status" in self.ctl("status", check=False), timeout=90, interval=1), \
            self.sh("logread | grep -aE 'privd|guard' | tail -20")

    def wait_privd(self, timeout: float = 180) -> None:
        # 从控制台可用算起。WiFi 测试变体刷完第一次开机要 60 秒上下（三个模拟射频的 wifi-scripts 依次跑，privd 在它们
        # 中间启动）：v0.1 候选验收时量到 64 秒，60 秒的时限在准备和收尾时各超过一次
        assert simconf.wait_until(lambda: self.rc("[ -S /var/run/privd.sock ]") == 0, timeout=timeout, interval=1), \
            "privd 没有启动：\n" + self.sh("logread | grep -E 'guard|privd' | tail -20")
        self.check_boot_fsck()
        self.wait_client_port()

    def check_boot_fsck(self) -> None:
        """开机早期检查引导分区（发现 73，79_move_config）的结果：`e2fsck -p` 不肯自动修（退出码 4 以上）只能是测试
        故意造的（fsck_refused_expected），接着跑的 `e2fsck -fy` 一律要在 4 以下（修不好的情况不该在测试里出现）"""
        import re

        out = self.con.run("dmesg | grep 'mask: boot partition checked'")[0]
        for m in re.finditer(r"\(e2fsck (\d+)(?:, -y (\d+))?\)", out):
            p, y = int(m.group(1)), m.group(2)
            assert p < 4 or self.fsck_refused_expected, f"引导分区的开机检查 e2fsck -p 退出码 {p}：{out}"
            assert y is None or int(y) < 4, f"引导分区的开机检查 e2fsck -fy 退出码 {y}：{out}"

    def client_port_open(self, dev: str = CLIENT_PORT) -> bool:
        out, rc = self.con.run("nft list set bridge guard_br client_ports")
        return rc == 0 and f'"{dev}"' in out

    def wait_client_port(self, timeout: float = 90) -> None:
        """有线客户端口 eth0（手机 ms-client 经它接到路由器）在 guard 加载、privd 启动时是隔离的，privd 检测通过
        （约 8 秒）以后才放开（§7.3）。开机和换 privd 以后等它放开，后面的测试才能经手机访问。
        没有二层表的旧固件（升级测试装的旧版本）不用等"""
        if self.rc("nft list table bridge guard_br >/dev/null 2>&1") != 0:
            return
        if not simconf.wait_until(self.client_port_open, timeout=timeout, interval=1):
            pat = "".join(f"\\{b:03o}" for b in "有线口".encode())
            log = self.con.run(f"logread | grep -a \"$(printf '{pat}')\" | tail -5; "
                               f"grep -ah \"$(printf '{pat}')\" /tmp/privd-*.log 2>/dev/null | tail -5")[0]
            raise AssertionError(f"有线客户端口 {CLIENT_PORT} 没有放开：\n{log}\n" +
                                 self.con.run("nft list set bridge guard_br client_ports")[0])

    def put(self, path: str, data: str | bytes) -> None:
        self.con.put(path, data)

    def collect_sandbox_lines(self) -> None:
        """privd 的日志里沙箱终止 privparse、沙箱建不起来的那几行（`SANDBOX_LOG`，D88）：logread（/etc/init.d/privd 启动的）
        和手工启动的 privd 写的 /tmp/privd-*.log。都在内存里、关机就没了，所以每项测试结束时和每次关机之前都收一次；
        新看到的记进 sandbox_new，由 no_sandbox_violations 报告。控制台没有回应时不收（报告本身不能挂住）"""
        if self.con is None:
            return
        try:
            # 经串口敲进去的命令只用 ASCII（put() 也这样转义）：先按 privparse 粗筛，再在这里按 SANDBOX_LOG 挑
            out, _ = self.con.run("{ logread; cat /tmp/privd-*.log; } 2>/dev/null | grep -F privparse", timeout=30)
        except Exception:  # noqa: BLE001
            return
        for ln in out.splitlines():
            if any(m in ln for m in SANDBOX_LOG) and ln not in self.sandbox_seen:
                self.sandbox_seen.add(ln)
                self.sandbox_new.append(ln)

    def collect_sub_update_lines(self) -> None:
        """privd 的日志里「订阅自动更新」的行（D89）：logread 和手工启动的 privd 写的 /tmp/privd-*.log。和
        collect_sandbox_lines 一样，每项测试结束时和每次关机之前收一次；新出现的记进 sub_new，由 no_unscheduled_sub_updates 报告"""
        if self.con is None:
            return
        try:
            out, _ = self.con.run("{ logread; cat /tmp/privd-*.log; } 2>/dev/null | "
                                  f"grep -F -e \"$(printf '{_SUB_UPDATE_PAT}')\" -e \"$(printf '{_UPDATE_CHECK_PAT}')\"",
                                  timeout=30)
        except Exception:  # noqa: BLE001
            return
        now: dict[str, int] = {}
        upd: dict[str, int] = {}
        for ln in out.splitlines():
            if SUB_UPDATE_LOG in ln:
                now[ln] = now.get(ln, 0) + 1
            if UPDATE_CHECK_LOG in ln:
                upd[ln] = upd.get(ln, 0) + 1
        for ln, n in now.items():
            self.sub_new += [ln] * max(0, n - self.sub_seen.get(ln, 0))
        for ln, n in upd.items():
            self.upd_new += [ln] * max(0, n - self.upd_seen.get(ln, 0))
        self.sub_seen = now
        self.upd_seen = upd

    def restart(self) -> None:
        """关机，等 QEMU 退出；之后 boot() 重新上电。这时旧系统已经关完（包括 udhcpc 退出时发的
        DHCP RELEASE），新系统还没起。

        不用 reboot：纯软件模拟下热重启之后 GRUB 的计时会错乱，5 秒的菜单倒计时要走几分钟
        （这时往串口发按键还会把倒计时取消）。关机再上电是冷启动，没有这个问题，也更接近断电重启。

        测试"断电"（结束 QEMU）以后没有控制台：这时只确认 QEMU 不在了（测试在断电之后失败时，模块的收尾走这里）"""
        if self.con is None:
            self.sub_seen = {}
            self.upd_seen = {}
            if simconf.pid_alive(RUN_DIR / "vm.pid") or simconf.pid_alive(RUN_DIR / "swtpm.pid"):
                simconf.sim("vm-stop")
            return
        self.collect_sandbox_lines()
        self.collect_sub_update_lines()
        # 关机以后 logread 是空的：从头数
        self.sub_seen = {}
        self.upd_seen = {}
        self.con.send("poweroff\r")
        pid = RUN_DIR / "vm.pid"
        if not simconf.wait_until(lambda: not simconf.pid_alive(pid), timeout=120, interval=1):
            simconf.sim("vm-stop")
        # swtpm 在 QEMU 断开时自己退出（--terminate）；等它退完，TPM 的状态文件才是完整的（tpm_inspect 要拷它）
        if not simconf.wait_until(lambda: not simconf.pid_alive(RUN_DIR / "swtpm.pid"), timeout=10, interval=0.2):
            simconf.sim("vm-stop")
        self.con = None

    def reboot(self) -> float:
        self.restart()
        return self.boot()

    def wait_guest_reboot(self, timeout: float = 600, slow: float = 180) -> None:
        """客户机自己重启（sysupgrade 写完新固件以后）：QEMU 带 -no-reboot，客户机重启时它退出（sim.sh 的 vm_start）。
        等它退出；之后 boot() 冷启动（keep：同一块盘、同一块 TPM）。日志的收集和 restart() 一样（之前收过的作废：
        新系统的 logread 是空的）。

        docs/sim-findings.md 发现 40：纯软件模拟（TCG）下第二阶段有时慢很多（量到过写根分区 14 分 33 秒、
        17 分 40 秒；诊断时客户机 512 MB 8 遍里 5 遍、1024 MB 8 遍里 1 遍超过 180 秒）。打印等了多少秒；过了
        slow 秒 QEMU 还在，打印一次 QEMU 各线程 5 秒里的 CPU 和 gdb 的调用栈（有 gdb 时），不影响结果"""
        pid = RUN_DIR / "vm.pid"
        t0 = time.monotonic()
        alive = lambda: simconf.pid_alive(pid)  # noqa: E731
        if not simconf.wait_until(lambda: not alive(), timeout=min(slow, timeout), interval=1):
            print(f"[发现 40] 等虚拟机重启已经 {slow:.0f} 秒，QEMU 还没退出：\n{qemu_snapshot(pid)}", flush=True)
            assert simconf.wait_until(lambda: not alive(), timeout=max(0, timeout - slow), interval=1), \
                f"{timeout} 秒内虚拟机没有重启（QEMU 没有退出）"
        print(f"[发现 40] 虚拟机重启：等了 {time.monotonic() - t0:.0f} 秒 QEMU 退出", flush=True)
        if not simconf.wait_until(lambda: not simconf.pid_alive(RUN_DIR / "swtpm.pid"), timeout=10, interval=0.2):
            simconf.sim("vm-stop")
        self.sub_seen = {}
        self.upd_seen = {}
        self.con = None

    def apply(self, model: dict, check: bool = True) -> dict:
        """把配置写进虚拟机再应用（文件在内存盘里，用完就删）。"""
        self.put("/tmp/model.json", json.dumps(model, indent=1))
        try:
            return self.ctl("apply", "/tmp/model.json", check=check, timeout=300)
        finally:
            self.rc("rm -f /tmp/model.json")

    def stored(self, text: str) -> bool:
        """存储（可写层）里找不找得到这段文字。只搜普通文件：可写层里还有"已删除"标记（字符设备），
        grep 读它们会报错，返回码就分不清"没找到"和"出错"了，所以按输出判断。"""
        out = self.sh("find /overlay/upper -type f | wc -l")
        assert int(out) > 0, "可写层 /overlay/upper 里没有文件"
        out, _ = self.con.run(f"find /overlay/upper -type f | xargs grep -lsiF -- {shlex.quote(text)}")
        return any(ln.startswith("/overlay/") for ln in out.splitlines())

    def mac(self) -> str:
        return self.sh("cat /sys/class/net/eth1/address").strip().lower()

    def seg1_ula(self) -> list[str]:
        """网段 1 上还有效的全局 IPv6 地址（不算已弃用的）。"""
        out = self.con.run("ip -6 -o addr show dev seg1 scope global")[0]
        return [ln.split()[3] for ln in out.splitlines() if "inet6" in ln and "deprecated" not in ln]


VM_DIR = Path(os.environ.get("VM_DIR", REPO / "firmware" / "out" / "vm"))
# 设备密钥的两个槽（privd/src/daemon/devkey.rs 的 SLOT_INDEX）
DEVICE_KEY_SLOTS = ("0x1306d61", "0x1306d62")


def monitor(cmd: str) -> str:
    """经 QEMU 的监视器（HMP，sim.sh 的 vm_start 开的 unix socket）执行一条命令"""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(str(RUN_DIR / "vm.monitor"))
        out = b""
        s.sendall(cmd.encode() + b"\n")
        end = time.monotonic() + 5
        while time.monotonic() < end:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
            if out.rstrip().endswith(b"(qemu)") and cmd.encode() in out:
                break
        return out.decode(errors="replace")


def qemu_snapshot(pidfile: Path) -> str:
    """QEMU 各线程 5 秒里的 CPU（/proc/<pid>/task），和 gdb 的 thread apply all bt（有 gdb 时；QEMU 没有调试符号，
    看得到动态符号，例如 cpu_exec、tb_invalidate_phys_range_fast）。发现 40 的诊断用"""
    try:
        pid = int(pidfile.read_text().split()[0])
        tasks = Path(f"/proc/{pid}/task")

        def ticks() -> dict[str, int]:
            out = {}
            for t in tasks.iterdir():
                with contextlib.suppress(OSError):
                    f = (t / "stat").read_text().rsplit(")", 1)[1].split()
                    out[t.name] = int(f[11]) + int(f[12])
            return out

        a = ticks()
        time.sleep(5)
        b = ticks()
        hz = os.sysconf("SC_CLK_TCK")
        lines = [f"线程 {tid}{'（主线程）' if tid == str(pid) else ''}：{(b[tid] - a.get(tid, b[tid])) * 100 / hz / 5:.0f}%"
                 for tid in sorted(b, key=int)]
        if shutil.which("gdb"):
            r = subprocess.run(["gdb", "-p", str(pid), "-batch", "-nx", "-ex", "set pagination off",
                                "-ex", "thread apply all bt"], capture_output=True, text=True, timeout=60)
            lines.append(r.stdout[-6000:])
        return "\n".join(lines)
    except Exception as e:  # noqa: BLE001  诊断失败不影响测试
        return f"（取不到：{e!r}）"


def tpm_inspect(*commands: list[str]) -> list[str]:
    """虚拟机关着的时候，从外面看它的 TPM：把 swtpm 的状态拷一份，另起一个 swtpm，用 tpm2-tools 问。
    返回每条命令的输出（失败的命令返回 "ERROR <返回码>: <stderr>"）。只读：动的是拷贝。

    经 Unix 套接字，不用 TCP：随便挑一个端口，碰上本机往外的连接正用着它，swtpm 就起不来（CI 第四十轮）"""
    assert not simconf.pid_alive(RUN_DIR / "vm.pid"), "虚拟机还开着：swtpm 同时只接一个客户"
    assert not simconf.pid_alive(RUN_DIR / "swtpm.pid"), "虚拟机的 swtpm 还没退出"
    copy = RUN_DIR / "tpm-inspect"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(VM_DIR / "tpm", copy)
    # tpm2-tools 只要数据套接字的路径，控制套接字的名字固定是它加上 .ctrl
    sock, log = copy / "sock", copy / "log"
    with open(log, "wb") as f:
        sw = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={copy}",
                               "--server", f"type=unixio,path={sock}", "--ctrl", f"type=unixio,path={sock}.ctrl",
                               "--flags", "not-need-init,startup-clear"], stdout=f, stderr=subprocess.STDOUT)

    def up() -> bool:
        with socket.socket(socket.AF_UNIX) as s:
            return s.connect_ex(str(sock)) == 0

    try:
        assert simconf.wait_until(lambda: sw.poll() is not None or up(), timeout=30, interval=0.1) and sw.poll() is None, \
            f"看 TPM 用的 swtpm 没有起来（返回码 {sw.poll()}）：{log.read_text(errors='replace')[-500:]}"
        env = {**os.environ, "TPM2TOOLS_TCTI": f"swtpm:path={sock}"}
        out = []
        for cmd in commands:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env)
            out.append(r.stdout if r.returncode == 0 else f"ERROR {r.returncode}: {r.stderr}")
        return out
    finally:
        sw.kill()
        sw.wait()
        shutil.rmtree(copy, ignore_errors=True)


def tpm_nv_indices() -> set[str]:
    """虚拟机的 TPM 里定义了哪些 NV 索引（"0x1306d61" 这种写法，和 tpm2_getcap 一样）"""
    out = tpm_inspect(["tpm2_getcap", "handles-nv-index"])[0]
    assert not out.startswith("ERROR"), out
    return {ln.strip("- ").strip().lower() for ln in out.splitlines() if ln.strip().startswith("- 0x")}


# unblock_wan 拉回来过几次、在哪一项（会话结束时汇总：通过的那几遍里应该是 0）
UNBLOCKED: list[str] = []

# 发现 86：只给 IPv6 的上联起来以后 odhcp6c 的事件、privd 看到的上联口地址、重启引擎几次（test_vm_ipv6.py 的
# test_wan6_comes_up_once 写，会话结束时汇总；测试通过时也打印，看得到实际是怎么走的）
WAN6_SEEN: list[list[str]] = []


# 发现 95：清除以后、打开浏览器以前手机的地址怎么变的，和浏览器因此重新打开了几次（test_vm.py 的向导写，会话结束时汇总）
PHONE_NET_SEEN: list[str] = []


def parse_addrs(out: str) -> list[str]:
    """`ip -j addr show scope global` 的输出里的地址，作废的、还在查重复的另外标出来（浏览器把这些变化也当成换了网络）。
    iproute2 6.1 给每个被 scope 筛掉的地址（例如链路本地的）留一个空的 `{}`，跳过（CI 第二十九轮）"""
    return sorted(a["local"] + "".join(f"（{f}）" for f in ("tentative", "deprecated") if a.get(f))
                  for ln in json.loads(out or "[]") for a in ln.get("addr_info", []) if "local" in a)


def phone_addrs() -> list[str]:
    """手机现在的地址"""
    return parse_addrs(simconf.ns("client", "ip", "-j", "addr", "show", "scope", "global", check=True).stdout)


def wait_phone_addrs_settle(quiet: float = 5, timeout: float = 60) -> None:
    """清除、初始化会给网段换 IPv6 前缀，手机跟着路由通告换地址。Chromium 看到地址变了就中断正在建立的连接
    （ERR_NETWORK_CHANGED，发现 95）：等手机的地址 quiet 秒没有变化再打开浏览器。等不到、读不出地址也接着走
    （ui_e2e.js 的 go() 遇到这个错误会重新打开），读不出的原因记下来：这里只是少碰上一次，不该自己让测试失败"""
    t0 = last = time.monotonic()
    try:
        cur = phone_addrs()
        PHONE_NET_SEEN.append(f"开始 {cur}")
        while (now := time.monotonic()) - last < quiet and now - t0 < timeout:
            time.sleep(0.2)
            if (new := phone_addrs()) != cur:
                cur, last = new, time.monotonic()
                PHONE_NET_SEEN.append(f"{last - t0:.1f} 秒 {cur}")
    except Exception as e:  # noqa: BLE001
        PHONE_NET_SEEN.append(f"读不出手机的地址：{e!r}")
        time.sleep(quiet)


def unblock_wan(vm: "VM", st: dict) -> None:
    """前面的测试失败时 netifd 可能停用了 wan（pppd 以选项错误退出，OpenWrt 的 ppp.sh 调 proto_block_restart，autostart
    变 false；之后重新加载也不再起来，docs/sim-findings.md 发现 39 的 A5）。起点函数把它拉回来，免得一项失败连带后面的
    模块都报错。紧急状态下不动（上联口是 privd 关的）"""
    if st["state"] != "emergency" and vm.rc("ifstatus wan | grep -q '\"autostart\": false'") == 0:
        print("wan 被 netifd 停用了，ifup wan")
        UNBLOCKED.append(os.environ.get("PYTEST_CURRENT_TEST", "?"))
        vm.sh("ifup wan")


def ensure_dhcp(vm: "VM") -> None:
    """让上联口回到 DHCP（ISP 一侧发 DHCP、不拨号；配置里 eth1 是 DHCP），并且已保护。
    需要 DHCP 的测试自己调用它，不靠前面的测试恢复（前面的测试失败时，后面的照样有确定的起点）。"""
    simconf.sim("isp-pppoe", "stop")
    simconf.sim("isp-dhcp", "start")
    st = vm.status()
    unblock_wan(vm, st)
    if st["state"] == "locked":
        # 不在这里等已保护：前面的测试失败在拨号上网、锁定的时候，ISP 这边已经只发 DHCP，解锁以后拨号起不来，
        # 要先把上联口改回 DHCP
        vm.ctl("unlock", input=PASSWORD)
    elif st["state"] == "unconfigured" and st["unlock_method"] is None:
        # 前面的测试清除以后失败了（CI 第二十八轮：向导没打开，后面 11 项都等不到已保护）：重新初始化，下面写配置。
        # 初始化过、还没写配置时状态也是 unconfigured（调用的人刚 init 过），看解锁方式分得开：不能再初始化一次
        vm.ctl("init", "passphrase", input=PASSWORD)
    m = vm.ctl("model", check=False).get("model")
    if m is None or m.get("uplink_addr", {}).get("eth1", {"mode": "dhcp"})["mode"] != "dhcp":
        r = vm.apply(vm_model(), check=False)
        assert r.get("ok"), f"上联口改不回 DHCP：{r}"
    st = vm.wait_state("protected", timeout=180)
    assert simconf.wait_until(lambda: vm.rc("[ -s /var/run/mask/upstream-dns/eth1 ]") == 0, timeout=90, interval=1), \
        "上联口没有用 DHCP 拿到地址：\n" + vm.sh("uci show network.wan; ip -4 addr show dev eth1; logread | tail -20")


def sim_ca() -> str:
    """手工启动的 privd 信任的 CA（--parse-extra-ca）：模拟环境的 CA，加上对时主机的 CA（sim.sh vm-world 时由
    sim/timecerts.py 跟着当前时间生成，§6.6、D85）"""
    return (REPO / "sim" / "conf" / "certs" / "ca.crt").read_text() + (RUN_DIR / "timecerts" / "ca.crt").read_text()


def vm_model(uplink: dict | None = None) -> dict:
    """模拟环境的数据模型，上联口换成虚拟机的 eth1。uplink：eth1 的地址方式（D75），不给就是 DHCP。"""
    m = json.loads((REPO / "sim" / "model.json").read_text())
    m["uplinks"] = ["eth1"]
    if uplink:
        m["uplink_addr"] = {"eth1": uplink}
    return m


def isp_leases() -> str:
    p = RUN_DIR / "isp.leases"
    return p.read_text() if p.exists() else ""


def assert_no_leak_across_mac(cap, old: str, new: str) -> None:
    """换了上联 MAC 时的抓包（D130）：上联口上只有旧、新两个 MAC（和 ISP）。旧 MAC 发出的帧按原来的地址查；新 MAC 发出的
    按 ISP 给它的新地址查（从给新 MAC 的 DHCPACK 认出来，在那之前只能是源地址 0.0.0.0 的 DHCP 请求）：新 MAC 带着旧地址
    发任何东西（DHCP 的 release、找网关的 ARP）都算泄漏，上级网络能把新旧两个身份连起来（发现 76）"""
    import copy

    others = {p.src.lower() for p in cap.packets} - {old, new, cap.isp_mac}
    assert not others, f"上联口出现了别的 MAC：{others}"
    for mac, ips in ((old, cap.router_ips), (new, set())):
        one = copy.copy(cap)
        one.router_mac, one.router_ips = mac, set(ips)
        one.packets = [p for p in cap.packets if p.src.lower() in (mac, cap.isp_mac)]
        simconf.assert_no_leak(one)


_CURRENT_VM: "VM | None" = None


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """测试失败时把现场附在报告里，CI 的任务日志里就能看到（虚拟机里的日志在测试结束、拆环境之后就没了）：
    虚拟机里 privd、netifd、pppd、udhcpc 的日志和网络状态，串口控制台的末尾，ISP 一侧的服务日志，
    最近一次上联口抓包的文字版。控制台卡住时只等一会儿，不让报告本身挂住。"""
    outcome = yield
    rep = outcome.get_result()
    if rep.when not in ("setup", "call") or not rep.failed:
        return
    # 先写是哪个测试、断言说了什么（后面的现场很长；另有 -rfE 的汇总）
    rep.sections.append(("失败的测试", f"{item.nodeid}（{rep.when}）\n{simconf.failure_message(rep)}"))
    v = _CURRENT_VM
    if v is not None and v.con is not None:
        for title, cmd in (
            ("虚拟机：logread（末尾）", "logread | tail -80 | cut -c1-220"),
            ("虚拟机：网络状态", "ip -br addr; ip rule | head -12; ip route show table 100; ip route show table 200; "
                               "uci -q show network.wan; ls -l /var/run/mask /var/run/mask/upstream-dns 2>&1; "
                               "pidof privd pppd udhcpc mask-tunnel; cat /var/run/guard/failed 2>/dev/null"),
            ("虚拟机：privd 状态", "privd ctl status"),
            ("虚拟机：guard 集合", "nft list set inet guard uplink_ifaces; nft list set netdev guard_nd nd_pppoe; "
                                 "nft list set netdev guard_nd nd_entry"),
            # privd 自己的日志：镜像里的 privd 写进 logread（daemon 的 stderr），只挑 privd、privparse、sysupgrade 的行，
            # 免得被内核和别的服务的行挤掉（引擎、固件升级失败时的原因和 privparse 报的细节在这里）
            ("虚拟机：logread 里 privd、privparse、sysupgrade 的行（末尾）",
             "logread | grep -E 'privd|privparse|upgrade' | tail -80 | cut -c1-300"),
            # 测试手工启动的 privd（test_vm_upgrade.py、test_vm_firmware_upgrade.py 的 /tmp/privd-test.log，
            # test_vm_tailscale.py 的 privd-ts.log，test_vm_netreload.py 的 privd-f31.log……）的日志写在 /tmp/privd-*.log，
            # logread 里没有：每个文件的末尾都附上
            ("虚拟机：手工启动的 privd 的日志（/tmp/privd-*.log 的末尾）",
             "for f in /tmp/privd-*.log; do [ -f \"$f\" ] || continue; echo \"== $f\"; tail -80 \"$f\" | cut -c1-300; done"),
        ):
            try:
                out, rc = v.con.run(cmd, timeout=30)
                rep.sections.append((title, f"{out}\n（返回码 {rc}）"))
            except Exception as e:  # noqa: BLE001  报告本身不能失败
                rep.sections.append((title, f"控制台没有回应：{e}"))
    # VPS-A 上监听着的 UDP 端口（WireGuard 是 51820；对端没有监听时路由器的握手只换来 ICMP 端口不可达）
    r = subprocess.run(["ip", "netns", "exec", "ms-vpsa", "ss", "-uanp"], capture_output=True, text=True)
    rep.sections.append(("VPS-A：UDP 端口", f"{r.stdout}{r.stderr}（返回码 {r.returncode}）"))
    for name, n in (("vm-serial.log", 60), ("isp-pppoe.log", 40), ("isp-dhcp.log", 30), ("isp.leases", 10),
                    ("doh.log", 10), ("vpsa.log", 30)):
        f = RUN_DIR / name
        if f.exists():
            rep.sections.append((f"{name}（末尾）", "\n".join(f.read_text(errors="replace").splitlines()[-n:])))
    # 只看这个测试开始以后写的抓包（会话开始时的开机抓包算在第一项里）
    pcaps = sorted((f for f in RUN_DIR.glob("*.pcap") if f.stat().st_mtime >= call.start),
                   key=lambda f: f.stat().st_mtime)
    if not pcaps:
        rep.sections.append(("上联口抓包", "这个测试没有在上联口抓包"))
    if pcaps:
        txt = RUN_DIR / "last-vm-cap.txt"
        r = subprocess.run(["sh", "-c", f"tcpdump -nn -e -tt -r {pcaps[-1]} 2>/dev/null | cut -c1-200 > {txt}; "
                                        f"head -40 {txt}; echo ...; tail -60 {txt}"], capture_output=True, text=True)
        rep.sections.append((f"这个测试最近一次上联口抓包 {pcaps[-1].name}（ISP 一侧）", r.stdout + r.stderr))


@pytest.fixture(autouse=True)
def no_sandbox_violations():
    """每项测试结束时查 privd 的日志：出现沙箱终止 privparse、沙箱建不起来的那几行（`SANDBOX_LOG`，D88）就算失败。
    镜像里是正式构建、没有探针：沙箱终止只会是白名单漏了镜像上的 musl 走到的某个系统调用（日志里有调用号和架构）"""
    yield
    v = _CURRENT_VM
    if v is None:
        return
    v.collect_sandbox_lines()
    new, v.sandbox_new = v.sandbox_new, []
    if new:
        pytest.fail("privd 记下了 privparse 的沙箱失败（沙箱终止它、或者沙箱建不起来）：\n" + "\n".join(new[:10]))


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "sub_update: 这项测试会检查订阅（privd 日志里出现「订阅自动更新」的行是预期的，D89）")
    config.addinivalue_line(
        "markers", "update_check: 这项测试会检查更新（privd 日志里出现「自动检查更新」的行是预期的，D97）")


@pytest.fixture(autouse=True)
def no_unscheduled_sub_updates(request):
    """镜像里的 privd 按设备上的时间跑（进入已保护状态 2 小时以后才第一次检查订阅，整套比这短）：哪一项测试期间 privd
    的日志里出现了「订阅自动更新」，而它没有标 sub_update（test_vm_sub_update.py），就算失败。从上一项测试结束时数起：
    两项之间（模块范围的夹具准备、收尾，关机之前收的）出现的算在这一项头上。标了的照样数，会话结束时汇总。
    每天检查更新（D97）一样：「自动检查更新」只许出现在标了 update_check 的测试里（test_vm_updates.py）"""
    yield
    v = _CURRENT_VM
    if v is None:
        return
    v.collect_sub_update_lines()
    upd, v.upd_new = v.upd_new, []
    if upd:
        UPDATE_CHECK_SEEN[request.node.nodeid] = len(upd)
        if request.node.get_closest_marker("update_check") is None:
            pytest.fail(f"这项测试期间 privd 检查了更新（{len(upd)} 行「{UPDATE_CHECK_LOG}」），它没有标 update_check：\n"
                        + "\n".join(upd[:5]))
    new, v.sub_new = v.sub_new, []
    if new:
        SUB_UPDATE_SEEN[request.node.nodeid] = len(new)
        if request.node.get_closest_marker("sub_update") is None:
            pytest.fail(f"这项测试期间 privd 检查了订阅（{len(new)} 行「{SUB_UPDATE_LOG}」），它没有标 sub_update：\n"
                        + "\n".join(new[:5]))


def pytest_terminal_summary(terminalreporter):
    total = sum(SUB_UPDATE_SEEN.values())
    terminalreporter.write_line(f"「{SUB_UPDATE_LOG}」日志行：共 {total} 行")
    for nodeid, n in SUB_UPDATE_SEEN.items():
        terminalreporter.write_line(f"  {n:3d}  {nodeid}")
    terminalreporter.write_line(f"「{UPDATE_CHECK_LOG}」日志行：共 {sum(UPDATE_CHECK_SEEN.values())} 行")
    for nodeid, n in UPDATE_CHECK_SEEN.items():
        terminalreporter.write_line(f"  {n:3d}  {nodeid}")
    terminalreporter.write_line(f"被 netifd 停用、由起点函数拉回来的 wan：共 {len(UNBLOCKED)} 次")
    for where in UNBLOCKED:
        terminalreporter.write_line(f"  {where}")
    terminalreporter.write_line(f"只给 IPv6 的上联起来以后（发现 86）：共 {len(WAN6_SEEN)} 次")
    for rec in WAN6_SEEN:
        for ln in rec:
            terminalreporter.write_line(f"  {ln}")
    terminalreporter.write_line(f"清除以后打开向导时手机的地址（发现 95）：共 {len(PHONE_NET_SEEN)} 条")
    for ln in PHONE_NET_SEEN:
        terminalreporter.write_line(f"  {ln}")


@pytest.fixture(scope="session")
def vm():
    """搭好外部世界，从刷完固件的状态第一次开机；开机全程在 ISP 一侧抓包。"""
    global _CURRENT_VM
    # 前几次会话（模拟环境、虚拟机）留下的抓包先删掉，这一次的留着给失败报告用（sim/tests/conftest.py）
    simconf.remove_old_captures()
    v = VM()
    _CURRENT_VM = v
    if os.environ.get("VM_REUSE"):
        # 调试用：接着一台已经在跑、已经配置好（口令模式、已解锁）的虚拟机，只跑后面的几项
        v.boot()
        v.wait_privd()
        v.wan_mac = v.mac()
        v.boot_capture = None
        yield v
        return
    simconf.sim("vm-world")
    cm = simconf.uplink_capture(allowed=set(), router_mac="")
    cap = cm.__enter__()
    try:
        simconf.sim("vm-start", "fresh")
        v.boot()
        v.wait_privd()
        v.wan_mac = v.mac()
        assert simconf.wait_until(lambda: v.wan_mac in isp_leases(), timeout=60, interval=1), \
            "ISP 路由器没有给虚拟机发地址：\n" + v.sh("logread | grep -i dhcp | tail")
        time.sleep(2)
    finally:
        cm.__exit__(None, None, None)
    cap.router_mac = v.wan_mac
    v.boot_capture = cap
    yield v
    if not os.environ.get("KEEP_SIM"):
        simconf.sim("down", check=False)
