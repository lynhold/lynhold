"""privparse 的沙箱（DESIGN.md D88、§11.1、§11.5）。

privd 派生 privparse 时自己建沙箱：私有挂载命名空间里只读的最小根目录（只有 privparse 本身）、换好的用户
（附加组清空、没有 capabilities）、no_new_privs、只剩 0–2 号描述符、两层 seccomp（第一层 privd 装，第二层
privparse 自己装）。

- 从外面看一个活着的 privparse：拉一个永远拉不完的订阅（/sub/trickle，privparse 停在读响应上），以 root 读
  /proc/<pid>：身份、capabilities、no_new_privs、seccomp、根目录里有什么、挂载、文件描述符。引导解析那一步的
  privparse（uid 1006）同样看一遍。修正之前的 privd 上这两项失败（它的 privparse 看得见整个文件系统，没有 seccomp）。
- 探针（测试构建才有：privd ctl sandbox-probe，只有 root）：经真的派生路径在沙箱里试被禁止的操作，看它被终止、
  被报出调用号，还是得到沙箱给的 errno。修正之前的代码里没有探针。
"""

from __future__ import annotations

import contextlib
import errno
import os
import platform
import signal
import subprocess
import threading

import pytest

from conftest import RUN_DIR, SIM, SIM_PASSWORD, ctl, privd_status, wait_until

pytestmark = pytest.mark.usefixtures("healthy")

TRICKLE = "https://www.site.test/sub/trickle"
# sim.sh 把 privparse 复制到这里（PARSE_DIR）再交给 privd
PARSE_BIN = os.path.realpath("/var/lib/masksim/privparse")
# 白名单之外、本身无害的调用（探针 unlisted 用的 getpriority）
GETPRIORITY = {"x86_64": 140, "aarch64": 141}
# 探针 poll_wait 等在的调用（musl 在 aarch64 上用 ppoll）
POLL = {"x86_64": 7, "aarch64": 73}
# 读时钟的系统调用（vDSO 读不了时退回它）
CLOCK_GETTIME = {"x86_64": 228, "aarch64": 113}


def status(pid: int) -> dict[str, str]:
    out = {}
    with open(f"/proc/{pid}/status") as f:
        for ln in f:
            k, _, v = ln.partition(":")
            out[k] = v.strip()
    return out


def privparse_pids(uid: int) -> list[int]:
    pids = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/comm") as f:
                if f.read().strip() != "privparse":
                    continue
            if status(int(d))["Uid"].split()[0] == str(uid):
                pids.append(int(d))
        except (OSError, KeyError, IndexError):
            continue
    return pids


def has_socket(pid: int) -> bool:
    try:
        return any(os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:") for fd in os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return False


@contextlib.contextmanager
def held(uid: int, *ctl_args: str):
    """在后台跑一个 privd ctl（拉 /sub/trickle），等到 uid 的 privparse 连上网、停在读响应上，交出它的进程号；
    之后杀掉它（privd 报 privparse_failed 或 bootstrap_aborted），等 ctl 返回"""
    before = set(privparse_pids(uid))
    proc = subprocess.Popen(["bash", SIM, "ctl", *ctl_args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        pid = wait_until(lambda: next((p for p in privparse_pids(uid) if p not in before and has_socket(p)), None),
                         timeout=40, interval=0.1)
        assert pid, f"uid {uid} 的 privparse 没有起来（ctl 的输出：{proc.poll() and proc.communicate()}）"
        yield pid
    finally:
        for p in privparse_pids(uid):
            with contextlib.suppress(ProcessLookupError):
                os.kill(p, 9)
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()


def mountinfo(pid: int) -> list[dict]:
    """/proc/<pid>/mountinfo 的每一行：挂载点、挂载选项、文件系统类型、超级块的选项"""
    out = []
    with open(f"/proc/{pid}/mountinfo") as f:
        for ln in f:
            pre, _, post = ln.partition(" - ")
            a, b = pre.split(), post.split()
            out.append({"point": a[4], "opts": set(a[5].split(",")), "fstype": b[0], "super": set(b[2].split(","))})
    return out


def tree(root: str) -> list[str]:
    """根目录下所有的路径（相对于根目录，不跟进挂载以外的东西：沙箱里本来就只有这些）"""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        for n in dirnames + filenames:
            out.append(os.path.normpath(os.path.join(rel, n)))
    return sorted(out)


def check_sandboxed(pid: int, uid: int) -> None:
    st = status(pid)
    assert st["Uid"].split() == [str(uid)] * 4, st["Uid"]
    assert st["Gid"].split() == [str(uid)] * 4, st["Gid"]
    assert st["Groups"] == "", f"附加组：{st['Groups']!r}"
    for k in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        assert int(st[k], 16) == 0, f"{k} = {st[k]}"
    assert st["NoNewPrivs"] == "1"
    assert st["Seccomp"] == "2", f"Seccomp: {st['Seccomp']}（2 是过滤模式）"
    assert st["Seccomp_filters"] == "2", "privd 装的一层，privparse 启动后给自己加的一层"
    # 自己的挂载命名空间和 IPC 命名空间（网络命名空间和宿主共用，网络的边界是 guard：DESIGN.md §17）
    privd = (RUN_DIR / "privd.pid").read_text().strip()
    assert st["PPid"] == privd, "派生它的是 privd"
    for ns in ("mnt", "ipc"):
        assert os.readlink(f"/proc/{pid}/ns/{ns}") != os.readlink(f"/proc/{privd}/ns/{ns}"), ns
    # 根目录里只有 privparse 本身和它所在的几层目录：没有 /proc、/dev、/etc，没有 unix socket 的路径
    parts = PARSE_BIN.strip("/").split("/")
    want = sorted("/".join(parts[:i]) for i in range(1, len(parts) + 1))
    assert tree(f"/proc/{pid}/root") == want, f"根目录里：{tree(f'/proc/{pid}/root')}"
    # 只有两个挂载：只读的 tmpfs 根目录，只读绑定的 privparse（可执行）
    mounts = mountinfo(pid)
    assert [m["point"] for m in mounts] == ["/", PARSE_BIN], mounts
    root, binm = mounts
    assert root["fstype"] == "tmpfs" and {"ro", "nosuid", "nodev", "noexec"} <= root["opts"], root
    assert "ro" in root["super"], f"tmpfs 本身也是只读的：{root['super']}"
    assert {"ro", "nosuid", "nodev"} <= binm["opts"] and "noexec" not in binm["opts"], binm
    # 文件描述符：0、1、2 是 privd 给的管道，此外只有它自己的套接字
    fds = {int(fd): os.readlink(f"/proc/{pid}/fd/{fd}") for fd in os.listdir(f"/proc/{pid}/fd")}
    assert {0, 1, 2} <= set(fds), fds
    for fd, target in fds.items():
        if fd <= 2:
            assert target.startswith("pipe:"), (fd, target)
        else:
            assert target.startswith("socket:"), f"第 {fd} 号描述符指向 {target}"


def test_live_privparse_is_sandboxed():
    """导入（uid 1005）：拉订阅时停在读响应上的 privparse，从外面看它的沙箱。privd 自己的挂载命名空间里，
    挂载点一直是空的（子进程的挂载不传回来）。"""
    with held(1005, "import", TRICKLE) as pid:
        check_sandboxed(pid, 1005)
    assert os.listdir(RUN_DIR / "privd" / "privparse-root") == []
    privd = (RUN_DIR / "privd.pid").read_text().strip()
    assert "privparse-root" not in open(f"/proc/{privd}/mountinfo").read()
    assert privd_status()["state"] == "protected"


@pytest.fixture
def unconfigured():
    """已解锁、还没有配置（首次配置的引导解析要这个状态，D76）；收尾时清除，healthy 从首次启动重新来"""
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
    assert privd_status()["state"] == "unconfigured"
    yield
    if privd_status()["unlock_method"] is not None:
        ctl("wipe", input=f"{SIM_PASSWORD}\n")


def test_live_bootstrap_privparse_is_sandboxed(unconfigured):
    """引导解析联网的那一步（uid 1006，privparse --boot）：同一个沙箱，只是换了用户。经 DoH 解析出订阅服务器以后
    拉 /sub/trickle，停在读响应上（订阅服务器的 443 端口）"""
    def fetching():
        for p in privparse_pids(1006):
            # 解析那一步的 privparse 很快就退出，读到一半不见了就看下一个
            try:
                fds = os.listdir(f"/proc/{p}/fd")
                inodes = {os.readlink(f"/proc/{p}/fd/{fd}")[8:-1] for fd in fds}
                with open(f"/proc/{p}/net/tcp") as f:
                    tcp = f.read().splitlines()[1:]
            except OSError:
                continue
            # 连着 93.184.216.34:443（订阅服务器；DoH 服务器是 9.9.9.9、149.112.112.112）
            if any(ln.split()[2] == "22D8B85D:01BB" and ln.split()[9] in inodes for ln in tcp):
                return p
        return None

    proc = subprocess.Popen(["bash", SIM, "ctl", "import", "--apply", "--bootstrap", TRICKLE],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        pid = wait_until(fetching, timeout=40, interval=0.1)
        assert pid, "引导解析里拉订阅的 privparse 没有起来"
        check_sandboxed(pid, 1006)
    finally:
        # 紧急清除关掉引导解析的窗口（bootstrap_aborted）
        ctl("wipe", input=f"{SIM_PASSWORD}\n", check=False)
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()


def _privd_log() -> str:
    p = RUN_DIR / "privd.log"
    return p.read_text(errors="replace") if p.exists() else ""


def probe(name: str) -> tuple[dict, str]:
    """跑一个探针，返回 (结果, 这期间 privd 新写的日志)"""
    before = len(_privd_log())
    r = ctl("sandbox-probe", name, check=False)
    assert r.get("ok"), r
    return r["sandbox_probe"], _privd_log()[before:]


@pytest.mark.parametrize("name", [
    "execve", "fork", "unix_socket", "unix_abstract", "netlink", "packet", "ptrace", "unshare_user", "io_uring",
    "bpf", "keyctl", "userfaultfd", "perf_event_open", "mount", "mprotect_exec", "mmap_exec",
])
def test_dangerous_calls_kill_privparse(name):
    """危险的调用：privparse 被 SIGSYS 终止，调用不执行；privd 记一行 sandbox_violation（带模式）"""
    r, log = probe(name)
    assert r["outcome"] == "killed" and r["signal"] == 31, r
    assert f"privparse 被沙箱终止（sandbox_violation，模式 sandbox-probe {name}，uid 1005）" in log, log


def test_unlisted_call_is_reported_with_its_number():
    """白名单之外、本身无害的调用（getpriority）：不执行，privparse 报出调用号和架构后退出，privd 记进日志"""
    arch = platform.machine()
    r, log = probe("unlisted")
    assert r["outcome"] == "trapped" and r["exit_code"] == 159, r
    assert r["syscall"] == GETPRIORITY[arch] and r["arch"] == arch, r
    assert f"白名单以外的系统调用 {GETPRIORITY[arch]}（{arch}）" in log, log


@pytest.mark.parametrize("name,err", [
    ("open_passwd", errno.ENOENT),  # 根目录里没有 /etc
    ("proc", errno.ENOENT),         # 没有 /proc
    ("create", errno.EROFS),        # 根目录只读
    ("kill_other", errno.EPERM),    # 给别的进程发信号
    ("kill_group", errno.EPERM),    # 给自己的进程组发信号 0：内核本来允许，过滤器返回 EPERM
])
def test_jail_and_filter_errnos(name, err):
    r, log = probe(name)
    assert r["outcome"] == "returned" and r["output"] == {"ret": -1, "errno": err}, r
    assert "sandbox_violation" not in log


def test_clock_syscall_without_vdso():
    """不经 vDSO 读时钟（时钟源是 hpet、acpi_pm 时 vDSO 退回真的系统调用）：墙上的时钟和单调时钟照常；
    别的时钟号（进程的 CPU 时间）不执行，报出调用号"""
    arch = platform.machine()
    r, log = probe("clock_syscall")
    assert r["outcome"] == "returned" and r["output"] == {"ret": 0, "errno": 0}, r
    assert "sandbox_violation" not in log, log
    r, log = probe("clock_cputime")
    assert r["outcome"] == "trapped" and r["syscall"] == CLOCK_GETTIME[arch], r


def test_sched_yield_is_allowed():
    """发现 38：标准库的线程和同步原语争用时调用 sched_yield（时机决定调不调，跟踪里没有出现）。整套测试里
    `--boot` 一次因为它被沙箱终止、首次配置的导入失败。现在照常返回"""
    r, log = probe("sched_yield")
    assert r["outcome"] == "returned" and r["output"] == {"ret": 0, "errno": 0}, r
    assert "sandbox_violation" not in log, log


def test_madvise_fails_softly():
    """发现 39 的 Q1：madvise 不执行、返回 ENOSYS（38），privparse 照常，不算沙箱终止。现在的 musl 分配器（mallocng）
    根本不调它；以前的 oldmalloc、以后的版本可能在少见的路径上调（建议性的，调用的人不看返回值）"""
    r, log = probe("madvise")
    assert r["outcome"] == "returned" and r["output"] == {"ret": -1, "errno": 38}, r
    assert "sandbox_violation" not in log, log


def test_probe_baseline_panic_and_segfault():
    """对照：什么都不做的探针照常返回。故意 panic 的 privparse 自己结束（panic=abort：raise 被过滤器拒绝，libc
    用非法指令结束进程）；普通的段错误由 Rust 的处理函数恢复默认动作后返回（rt_sigreturn），被 SIGSEGV 结束。
    两种都不算沙箱终止"""
    r, log = probe("noop")
    assert r["outcome"] == "returned" and r["output"] == {"ret": 0, "errno": 0}, r
    for name in ("panic", "segv"):
        r, log = probe(name)
        assert r["outcome"] == "exited" and r.get("signal") in (4, 5, 6, 11), (name, r)
        assert "sandbox_violation" not in log, log


def test_stopped_and_continued_wait_resumes():
    """停止、继续一个正在带超时等待的 privparse（探针 poll_wait：poll 4 秒）：继续以后内核经 restart_syscall 让等待
    重新开始，等待照常结束，不算白名单之外的调用"""
    before = set(privparse_pids(1005))
    result = {}
    t = threading.Thread(target=lambda: result.update(r=probe("poll_wait")))
    t.start()
    try:
        def waiting():
            for p in privparse_pids(1005):
                if p in before:
                    continue
                try:
                    with open(f"/proc/{p}/syscall") as f:
                        if f.read().split()[0] == str(POLL[platform.machine()]):
                            return p
                except (OSError, IndexError):
                    pass
            return None
        pid = wait_until(waiting, timeout=10, interval=0.05)
        assert pid, "探针没有停在 poll 上"
        os.kill(pid, signal.SIGSTOP)
        assert wait_until(lambda: status(pid)["State"].startswith("T"), timeout=5, interval=0.05)
        os.kill(pid, signal.SIGCONT)
    finally:
        t.join(timeout=30)
    r, log = result["r"]
    assert r["outcome"] == "returned" and r["output"] == {"ret": 0, "errno": 0}, r
    assert "sandbox_violation" not in log, log
