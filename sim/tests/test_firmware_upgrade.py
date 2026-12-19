"""固件升级（DESIGN.md §14.2、§14.5、D96、D135）：模拟世界里的网站（www.site.test）的发布目录（和引擎的同一个）里放签好名的
固件清单（第 2 版）、签名、内核和根文件系统，看 privd 怎么做。

模拟环境里两个根分区是两个 512 MB 的稀疏文件，引导分区（/boot）是一个 8 MB 的内存盘，内核参数是一个文件，sysupgrade 只用
来列出、打包要保留的文件（桩，sim/fake-sysupgrade.sh），reboot 是记下调用的桩（sim/fake-reboot.sh）。"重启"由这里照
grub.cfg 的规则演（`reboot()`）：结束 privd；环境块里 try 不空就试它一次、把 try 清空写回，否则启动 slot；内核文件不对时
接着启动另一个；开机早期把给这个系统的备份恢复进它的可写分区、删掉；换内核参数和镜像里的固件信息（按根分区里写着的序号）；
启动 privd。两个系统各有自己的可写分区：这里把要保留的那些文件（状态目录、证书、升级装的引擎、最高序号、时间、WiFi）按系统
存一份，换系统时换过来；试启动的那一次是新写进去的系统，可写分区是空的。看门狗（10 分钟没确认就重启）是 shell，这里由测试
直接"重启"来演。到写入为止的每一步都是 privd 真的在做：

- 只认固件的公钥、固件的签名上下文签的清单；平台和本机一样；序号比装过的最高序号大；有效期（时钟可信时）
- 检查和下载只经隧道（系统线路）：上联口上只有入口的包，网站看到的是出口 IP
- 内核、根文件系统的大小、SHA-256 和清单一致；内核是 bzImage、根文件系统是 squashfs、新系统的可写分区够大
- 安装前：sysupgrade -l 列出的文件放得进新系统的可写分区，sysupgrade -b 的备份和内核放得进引导分区；不在锁定状态
- 写入：环境块先写 zero=B，B 写进根文件系统、后面全零，内核和备份放进引导分区，环境块一次写成 slot=a try=b trial=b，重启
- 任何一项不过、取消、写好以后 privd 被重启：环境块回到 slot=a、B 清零，引导分区上没有 B 的文件，原来的配置照常
- 执行重启是不能回头的一点（发现 72）：这以后进紧急状态不取消（关机时停网络就会进紧急状态），锁定、紧急清除照样取消；
  设备一直没重启才照取消处理
- 新系统确认（keystore 在、管理服务在听、不在紧急状态；口令模式不等解锁）以后才报已升级；口令模式第一次解锁以后清零原来的
- 没确认就重启：回到原来的系统，报"没升级成、回到了原来的版本"，试过的系统清零，数据都在，同一个版本可以再装
- 试用期里：换口令、设胁迫口令、初始化回 busy；紧急状态下建看门狗的"别重启"文件；胁迫口令连另一个系统一起清除
- 断在写入的每一步之后：privd 重启以后取消、清零；写好环境块以后断电：下次开机试新系统并确认
- WiFi（D101）：备份里带的是确认过的那一组；安装占着配置事务时改 WiFi 回 busy
- 下载失败时 privd 的日志里有 privparse 报的细节，没有发布地址
"""

import errno
import json
import os
import shutil
import struct
import subprocess
import tarfile
import time
from pathlib import Path

import pytest
import ui_runner

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_DIR, SIM_PASSWORD, assert_no_leak, client_http, ctl, ns, pid_alive, privd_status, sim,
    uplink_capture, wait_state, wait_until,
)
from test_web import login, web
from test_ui_e2e import run_flow as ui_flow
from test_ui_e2e import tr as ui_tr

pytestmark = pytest.mark.usefixtures("healthy")

REPO = SIM_DIR.parent
RELEASE = RUN_DIR / "release"
TOOL = REPO / "target" / "debug" / "privd-release"
FW_KEY = SIM_DIR / "conf" / "release" / "test-firmware-ed25519.pk8"
ENGINE_KEY = SIM_DIR / "conf" / "release" / "test-ed25519.pk8"
INFO = RUN_DIR / "firmware-info"
HIGHEST = RUN_DIR / "firmware-highest"
FAKE = RUN_DIR / "fake-sysupgrade"
REBOOT = RUN_DIR / "fake-reboot"
WORK = RUN_DIR / "privd" / "firmware"
HOOKS = RUN_DIR / "privd"
BOOT = RUN_DIR / "fake-boot"
ENV = BOOT / "grub" / "grubenv"
SLOTS = RUN_DIR / "slots"
CMDLINE = RUN_DIR / "cmdline"
SLOT_HOLD = RUN_DIR / "slot-hold"
OVERLAYS = RUN_DIR / "test-overlays"
WEB_LOG = RUN_DIR / "web.log"
PRIVD_LOG = RUN_DIR / "privd.log"
# privd 每次启动时 privd.log 清空，旧的接到它后面（sim.sh 的 start_privd）：两个连起来只增不减
PRIVD_HISTORY = RUN_DIR / "privd-history.log"
PART = 512 << 20
# §14 的保留清单（DESIGN.md）：固件里的 /lib/upgrade/keep.d/mask 必须正好是这些
KEEP_SPEC = ["/etc/privd/state/keystore.json", "/etc/privd/state/config.enc", "/etc/privd/state/config.enc.1",
             "/etc/privd/state/config.enc.2", "/etc/privd/state/language", "/etc/privd/state/measured",
             "/etc/privweb/cert.pem",
             "/etc/privweb/key.pem", "/etc/mask/engines/", "/etc/mask/firmware-highest", "/etc/mask/time",
             "/etc/mask/wifi", "/etc/mask/wifi-radio"]
# 设备上的路径在模拟环境里对应哪里（sim.sh 写给桩的 fake-sysupgrade.map）
SIM_PATH = {"/etc/privd/state/": RUN_DIR / "state", "/etc/privweb/": RUN_DIR / "privweb",
            "/etc/mask/engines/": RUN_DIR / "engines", "/etc/mask/firmware-highest": RUN_DIR / "firmware-highest",
            "/etc/mask/time": RUN_DIR / "saved-time", "/etc/mask/wifi": RUN_DIR / "wifi" / "kept",
            "/etc/mask/wifi-radio": RUN_DIR / "wifi" / "kept-radio"}
ENGINES = RUN_DIR / "engines"
# 模拟环境的 WiFi 平台脚本（sim/wifi-hook.sh）的状态；kept 是升级要带过去的 WiFi（固件里的 /etc/mask/wifi）
WIFI = RUN_DIR / "wifi"
KEPT = WIFI / "kept"
WIFI_SETUP = ("mask-setup_nomap", "setup-wifi-pw-0")
# 一个系统自己的可写分区里，和升级有关的那些（"换系统"时按系统换）
OVERLAY_DIRS = [RUN_DIR / "state", ENGINES]
OVERLAY_FILES = [RUN_DIR / "privweb" / "cert.pem", RUN_DIR / "privweb" / "key.pem", HIGHEST, RUN_DIR / "saved-time",
                 KEPT, WIFI / "kept-radio"]
# sim.sh 的 SIM_FIRMWARE_COUNTER：镜像里写的固件序号
BASE = 5
PLATFORM = "x86-64-generic"
KERNEL_SIZE = 64 << 10
ROOTFS_SIZE = 1 << 20
DURESS = "duress-horse-42"


def version(counter: int) -> str:
    return f"25.12.6-mask.{counter}"


def kernel_image(counter: int) -> bytes:
    """一个"内核"：bzImage 的两个标记（偏移 510 的 0x55AA、0x202 的 HdrS），后面写着序号"""
    b = bytearray(KERNEL_SIZE)
    b[510:512] = b"\x55\xaa"
    b[0x202:0x206] = b"HdrS"
    mark = f"mask-kernel {counter}\n".encode()
    b[4096:4096 + len(mark)] = mark
    return bytes(b)


def rootfs_image(counter: int, size: int = ROOTFS_SIZE, used: int | None = None) -> bytes:
    """一个"根文件系统"：squashfs 的标记 hsqs，偏移 40 是它自己记的长度，4096 处写着这个固件的序号（"开机"时据此
    知道这个根分区里是哪个固件），别的是随机内容"""
    b = bytearray(os.urandom(size))
    b[0:4] = b"hsqs"
    struct.pack_into("<Q", b, 40, size - 1234 if used is None else used)
    mark = f"mask-firmware {counter}\n".encode()
    b[4096:4096 + len(mark)] = mark
    return bytes(b)


def publish(tmp: Path, counter: int, *, platform: str = PLATFORM, key: Path = FW_KEY, security: bool = False,
            expires_at: int | None = None, kernel: bytes | None = None, rootfs: bytes | None = None,
            serve: dict[str, bytes] | None = None, ver: str | None = None) -> dict:
    """往发布目录里放一个固件版本：清单、签名、内核、根文件系统。serve：实际放上去的内容（演"文件被改过"）"""
    shutil.rmtree(RELEASE, ignore_errors=True)
    RELEASE.mkdir(parents=True)
    d = tmp / f"fw-{counter}-{time.monotonic_ns()}"
    d.mkdir()
    name = f"openwrt-{ver or version(counter)}-x86-64-generic"
    files = {"kernel": d / f"{name}-kernel.bin", "rootfs": d / f"{name}-rootfs.squashfs"}
    files["kernel"].write_bytes(kernel_image(counter) if kernel is None else kernel)
    files["rootfs"].write_bytes(rootfs_image(counter) if rootfs is None else rootfs)
    extra = (["--security"] if security else []) + (["--expires-at", str(expires_at)] if expires_at else [])
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--kind", "firmware", "--version", ver or version(counter), "--counter", str(counter),
         "--platform", platform, *extra, "--image", f"kernel={files['kernel']}",
         "--image", f"rootfs={files['rootfs']}"], capture_output=True, text=True, check=True).stdout
    (RELEASE / "firmware.json").write_text(manifest)
    sig = subprocess.run([str(TOOL), "sign", "--kind", "firmware", "--key", str(key), str(RELEASE / "firmware.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "firmware.json.sig").write_text(sig)
    for kind, p in files.items():
        (RELEASE / p.name).write_bytes((serve or {}).get(kind, p.read_bytes()))
        (RELEASE / p.name).chmod(0o644)
    return json.loads(manifest)


def art(m: dict, kind: str) -> dict:
    return m["artifacts"][kind]


def served(m: dict, kind: str) -> bytes:
    return (RELEASE / art(m, kind)["file"]).read_bytes()


def check() -> dict:
    return ctl("firmware-check", check=False)


def install(m: dict) -> dict:
    return ctl("firmware-install", m["version"], str(m["counter"]), check=False)


def calls() -> list[str]:
    """privd 每次调用 sysupgrade（桩）时传的参数，一次一行"""
    f = FAKE / "calls"
    return f.read_text().splitlines() if f.exists() else []


def reboots() -> int:
    """privd 执行了几次重启（桩）"""
    f = REBOOT / "calls"
    return len(f.read_text().splitlines()) if f.exists() else 0


# ---------------- 环境块、根分区、"开机" ----------------

def env_raw() -> list[str]:
    raw = ENV.read_bytes()
    assert len(raw) == 1024, len(raw)
    return [ln for ln in raw.decode().split("\n") if ln and not ln.startswith("#")]


def env() -> dict[str, str]:
    """环境块里有值的键（GRUB 清空 try 时写成 try=，和没有一样）"""
    return {k: v for k, _, v in (ln.partition("=") for ln in env_raw()) if v}


def write_env(lines: list[str]) -> None:
    """和 GRUB 的 save_env 一样原地改写 1024 字节"""
    data = ("# GRUB Environment Block\n" + "".join(ln + "\n" for ln in lines)).encode().ljust(1024, b"#")
    with open(ENV, "r+b") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def wait_env(want: dict, timeout: float = 30) -> None:
    assert wait_until(lambda: env() == want, timeout=timeout), (env(), want)


def slot(s: str) -> Path:
    return SLOTS / s


def has_data(p: Path, start: int = 0) -> bool:
    """文件从 start 起有没有写过的数据（privd 清零用打洞：全零的部分是洞）"""
    fd = os.open(p, os.O_RDONLY)
    try:
        os.lseek(fd, start, os.SEEK_DATA)
        return True
    except OSError as e:
        if e.errno == errno.ENXIO:
            return False
        raise
    finally:
        os.close(fd)


def slot_counter(s: str) -> int | None:
    """根分区里写着的固件序号（没有就是 None：全零、或者不是 squashfs）"""
    with open(slot(s), "rb") as f:
        head = f.read(8192)
    line = head[4096:4200].split(b"\n")[0]
    if head[:4] != b"hsqs" or not line.startswith(b"mask-firmware "):
        return None
    return int(line.split()[1])


def kernel_ok(p: Path) -> bool:
    if not p.exists():
        return False
    b = p.read_bytes()
    return len(b) > 0x206 and b[510:512] == b"\x55\xaa" and b[0x202:0x206] == b"HdrS"


def running() -> str:
    return CMDLINE.read_text().split("mask.slot=")[1].split()[0]


def other(s: str) -> str:
    return "b" if s == "a" else "a"


def boot_files() -> list[str]:
    """引导分区上除了 grub 目录以外的文件"""
    return sorted(p.name for p in BOOT.iterdir() if p.name != "grub")


def set_info(counter: int, ver: str | None = None) -> None:
    INFO.mkdir(exist_ok=True)
    (INFO / "firmware-version").write_text((ver or version(counter)) + "\n")
    (INFO / "firmware-counter").write_text(f"{counter}\n")
    (INFO / "firmware-platform").write_text(PLATFORM + "\n")
    (INFO / "firmware-manual").unlink(missing_ok=True)


def overlay_save(name: str) -> None:
    d = OVERLAYS / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    for p in OVERLAY_DIRS:
        if p.exists():
            shutil.copytree(p, d / p.name, symlinks=True)
    for p in OVERLAY_FILES:
        if p.exists():
            shutil.copy2(p, d / f"f-{p.name}")


def overlay_clear() -> None:
    for p in OVERLAY_DIRS:
        if p.exists():
            for c in p.iterdir():
                shutil.rmtree(c) if c.is_dir() and not c.is_symlink() else c.unlink()
    for p in OVERLAY_FILES:
        p.unlink(missing_ok=True)


def overlay_load(name: str) -> None:
    d = OVERLAYS / name
    assert d.is_dir(), f"没有存过系统 {name} 的可写分区"
    overlay_clear()
    for p in OVERLAY_DIRS:
        if (d / p.name).exists():
            p.mkdir(exist_ok=True)
            shutil.copytree(d / p.name, p, symlinks=True, dirs_exist_ok=True)
    for p in OVERLAY_FILES:
        if (d / f"f-{p.name}").exists():
            shutil.copy2(d / f"f-{p.name}", p)


def stop_privd() -> None:
    pid = RUN_DIR / "privd.pid"
    if pid_alive(pid):
        subprocess.run(["kill", "-9", pid.read_text().strip()], check=False)
    assert wait_until(lambda: not pid_alive(pid), timeout=10)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)


def restart_privd(env: dict | None = None) -> None:
    """privd 自己重启（procd 拉起来；不是整机重启）"""
    stop_privd()
    sim("start-privd", env=env)
    wait_state("protected", timeout=60)


def reboot() -> str:
    """"重启"：照 grub.cfg 选系统、恢复给它的备份、启动 privd（不等它解锁）。返回启动的系统"""
    old = running()
    stop_privd()
    lines = env_raw()
    e = env()
    if e.get("try"):
        s, tried = e["try"], True
        write_env([("try=" if ln.startswith("try=") else ln) for ln in lines])
    else:
        s, tried = e["slot"], False
    if not kernel_ok(BOOT / f"vmlinuz-{s}"):
        # GRUB 的备用项：内核读不出来、不是内核时接着启动另一个
        s, tried = other(s), False
    if s != old:
        overlay_save(old)
        overlay_clear() if tried else overlay_load(s)
    # 开机早期（/lib/preinit/79_move_config）：给这个系统的备份恢复进它的可写分区，删掉
    tgz = BOOT / f"sysupgrade-{s}.tgz"
    if tgz.exists():
        subprocess.run(["tar", "-xzf", str(tgz), "-C", "/"], check=True)
        tgz.unlink()
    CMDLINE.write_text(f"rootwait mask.slot={s}\n")
    counter = slot_counter(s)
    assert counter, f"根分区 {s} 里没有固件"
    set_info(counter)
    sim("start-privd", "none")
    return s


def flash() -> None:
    """刷机的样子：A 是镜像里的固件（序号 BASE），B 全零；引导分区上只有 A 的内核，环境块 slot=a"""
    SLOTS.mkdir(exist_ok=True)
    for s in "ab":
        slot(s).unlink(missing_ok=True)
        with open(slot(s), "wb") as f:
            f.truncate(PART)
    with open(slot("a"), "r+b") as f:
        f.write(rootfs_image(BASE))
    for p in BOOT.iterdir():
        if p.name != "grub":
            p.unlink()
    (BOOT / "vmlinuz-a").write_bytes(kernel_image(BASE))
    write_env(["slot=a"])
    CMDLINE.write_text("rootwait mask.slot=a\n")
    set_info(BASE)
    SLOT_HOLD.unlink(missing_ok=True)


def stop_privweb() -> None:
    pid = RUN_DIR / "privweb.pid"
    if pid_alive(pid):
        subprocess.run(["kill", "-9", pid.read_text().strip()], check=False)
    assert wait_until(lambda: not pid_alive(pid), timeout=10)


def start_privweb() -> None:
    if not pid_alive(RUN_DIR / "privweb.pid"):
        sim("start-privweb")


def log_all() -> bytes:
    return b"".join(p.read_bytes() for p in (PRIVD_HISTORY, PRIVD_LOG) if p.exists())


def log_mark() -> int:
    return len(log_all())


def log_since(mark: int) -> str:
    """mark 以后 privd 写的日志（中间重启过也不漏）"""
    return log_all()[mark:].decode(errors="replace")


def privd_ns(*cmd: str) -> subprocess.CompletedProcess:
    """在 privd 的挂载命名空间里执行（sim.sh 启动的 privd 有自己的挂载命名空间）"""
    pid = (RUN_DIR / "privd.pid").read_text().strip()
    return subprocess.run(["nsenter", "-t", pid, "-m", *cmd], capture_output=True, text=True, check=False)


def sim_path(p: str) -> Path:
    """固件里保留清单的一项在模拟环境里的路径"""
    for dev, here in SIM_PATH.items():
        if p == dev:
            return here
        if dev.endswith("/") and p.startswith(dev):
            return here / p[len(dev):]
    raise AssertionError(p)


def expected_keep() -> set[str]:
    """按 §14 的清单，模拟环境里此刻应该保留的文件（目录里的文件和符号链接都算）"""
    out = set()
    for p in KEEP_SPEC:
        q = sim_path(p)
        if p.endswith("/"):
            if q.is_dir():
                out |= {str(f) for f in q.rglob("*") if f.is_symlink() or f.is_file()}
        elif q.is_symlink() or q.is_file():
            out.add(str(q))
    return out


class Rogue:
    """往路由器里加一张陌生的 nft 表：审计一轮之内进紧急状态；拿掉、恢复以后回来（和 test_emergency.py 一样）"""

    def enter(self) -> None:
        ns("router", "nft", "add", "table", "inet", "rogue", check=True)
        st = wait_state("emergency", timeout=15)
        assert st["reason"] == "guard_unknown_table: inet rogue", st

    def leave(self) -> None:
        ns("router", "nft", "delete", "table", "inet", "rogue")
        if privd_status()["state"] == "emergency":
            assert ctl("recover", check=False).get("ok"), privd_status()
        wait_state("protected", timeout=90)


@pytest.fixture
def rogue():
    r = Rogue()
    yield r
    ns("router", "nft", "delete", "table", "inet", "rogue")
    if privd_status()["state"] == "emergency":
        ctl("recover", check=False)


def wait_fw(until: tuple[str, ...] = ("failed",), timeout: float = 180) -> dict:
    """等安装到 until 里的一个状态，返回最后的 firmware_upgrade（seen：依次看到的状态）"""
    seen = []

    def done():
        u = privd_status().get("firmware_upgrade") or {}
        if not seen or seen[-1] != u.get("state"):
            seen.append(u.get("state"))
        return u if u.get("state") in until else None

    u = wait_until(done, timeout=timeout, interval=0.2)
    assert u, f"固件安装没有到 {until}：{privd_status().get('firmware_upgrade')}"
    assert all(c.islower() or c == "_" or c.isdigit() for c in u.get("error", "")), u
    u["seen"] = seen
    return u


def wait_written(n: int = 1) -> None:
    """等 privd 写好新固件、执行了第 n 次重启"""
    assert wait_until(lambda: reboots() >= n, timeout=120), (calls(), privd_status().get("firmware_upgrade"), env())
    assert privd_status()["firmware_upgrade"]["state"] == "installing"


def assert_untouched() -> None:
    """没装成以后：没有重启；环境块回到 slot=a，B 清零，引导分区上只有 A 的内核；内存盘里的文件删掉了；
    固件还是原来的，连通性照常"""
    assert reboots() == 0
    wait_env({"slot": "a"})
    assert boot_files() == ["vmlinuz-a"], boot_files()
    assert not has_data(slot("b")) and slot_counter("a") == BASE
    assert not WORK.exists() or not any(WORK.iterdir()), list(WORK.iterdir())
    st = privd_status()
    assert st["firmware"]["counter"] == BASE and st["firmware"]["version"] == version(BASE), st["firmware"]
    assert st["state"] == "protected", st
    assert client_http() == EXIT_MULTI


@pytest.fixture
def clean():
    """从刷机的样子开始（A 是镜像里的固件，B 全零，环境块 slot=a），桩没有记录，没有装过的最高序号以外的记录；
    测完回到这个样子，数据回到测试开始时的（可写分区存了一份）"""
    for d in (FAKE, REBOOT, RELEASE, OVERLAYS):
        shutil.rmtree(d, ignore_errors=True)
    for f in ("test-crash-at", "test-hold-at", "test-held", "test-reboot-grace"):
        (HOOKS / f).unlink(missing_ok=True)
    stop_privd()
    flash()
    if HIGHEST.exists() and HIGHEST.read_text().strip() != str(BASE):
        HIGHEST.unlink()
    overlay_save("base")
    sim("start-privd")
    wait_state("protected", timeout=60)
    yield
    for f in ("test-crash-at", "test-hold-at", "test-held", "test-reboot-grace"):
        (HOOKS / f).unlink(missing_ok=True)
    stop_privd()
    base_cert = OVERLAYS / "base" / "f-cert.pem"
    cert = RUN_DIR / "privweb" / "cert.pem"
    replaced = not cert.exists() or not base_cert.exists() or cert.read_bytes() != base_cert.read_bytes()
    flash()
    overlay_load("base")
    for d in (FAKE, REBOOT, RELEASE, OVERLAYS):
        shutil.rmtree(d, ignore_errors=True)
    if replaced:
        # 紧急清除换过证书：privweb 重新读（healthy 重新启动它）
        stop_privweb()
    sim("start-privd")


def test_install_confirm_and_a_b_a(clean, tmp_path):
    """好的发布（安全更新）：检查经隧道看到新版本（大小是内核加根文件系统，标着安全更新）；安装依次经过下载、校验、
    安装前检查、写入。写进 B 的正是发布的根文件系统，后面全零；B 的内核、给 B 的备份（正好是 §14 的清单）在引导分区上；
    环境块 slot=a try=b trial=b；执行重启。上联口上只有入口的包，网站看到的是出口 IP。
    重启：试 B（GRUB 清空 try），恢复出数据，新系统确认（口令模式不等解锁）以后才报已升级、记下新的最高序号；第一次解锁
    以后 A 清零。再升级一次写进 A，确认以后 B 清零。序号更低的拒绝"""
    st = privd_status()
    assert st["firmware"] == {"version": version(BASE), "counter": BASE, "platform": PLATFORM}, st
    assert st.get("firmware_upgrade") is None, st
    assert HIGHEST.read_text().strip() == str(BASE)
    assert env() == {"slot": "a"} and running() == "a"
    m = publish(tmp_path, BASE + 1, security=True)
    # 不在 §14 清单里的文件（状态目录、证书目录里各放一个）：不能进备份
    decoys = [RUN_DIR / "state" / "decoy.log", RUN_DIR / "privweb" / "decoy.log"]
    for f in decoys:
        f.write_text("not kept\n")
    before = WEB_LOG.read_text() if WEB_LOG.exists() else ""
    with uplink_capture() as cap:
        r = check()
        size = art(m, "kernel")["size"] + art(m, "rootfs")["size"]
        assert r["ok"] and r["firmware_check"]["available"] == {
            "version": version(BASE + 1), "counter": BASE + 1, "size": size, "security": True}, r
        assert install(m)["ok"]
        u = wait_fw(until=("installing",))
        wait_written()
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    want = ["downloading", "verifying", "checking", "installing"]
    assert [s for s in u["seen"] if s in want] == [s for s in want if s in u["seen"]], u
    seen = [ln.split()[1] for ln in WEB_LOG.read_text()[len(before):].splitlines() if ln.startswith("release ")]
    assert seen and set(seen) == {EXIT_MULTI}, seen
    # sysupgrade 只用来列出、打包要保留的文件
    bak = WORK / "backup.tgz"
    assert calls() == ["-l", f"-b {bak}"], calls()
    assert not bak.exists(), "内存盘里的备份用完就擦掉"
    # 写进去的
    assert env() == {"slot": "a", "try": "b", "trial": "b"}, env()
    rootfs = served(m, "rootfs")
    with open(slot("b"), "rb") as f:
        assert f.read(len(rootfs)) == rootfs
    assert not has_data(slot("b"), len(rootfs)), "根文件系统后面（新系统的可写分区）要全零"
    assert slot_counter("a") == BASE
    assert (BOOT / "vmlinuz-b").read_bytes() == served(m, "kernel")
    assert boot_files() == ["sysupgrade-b.tgz", "vmlinuz-a", "vmlinuz-b"], boot_files()
    kept = set((FAKE / "keep-list").read_text().split())
    assert kept == expected_keep(), (sorted(kept), sorted(expected_keep()))
    for must in ("state/keystore.json", "state/config.enc", "privweb/cert.pem", "privweb/key.pem", "firmware-highest"):
        assert str(RUN_DIR / must) in kept, (must, sorted(kept))
    assert not {str(f) for f in decoys} & kept, sorted(kept)
    with tarfile.open(BOOT / "sysupgrade-b.tgz") as t:
        assert sorted(t.getnames()) == sorted(k.lstrip("/") for k in kept)
    for f in decoys:
        f.unlink()
    # 写入开始以后配置不再变（占着配置事务，备份里的就是最后的配置）
    r = ctl("switch-line", "c1", check=False)
    assert (r.get("ok"), r.get("error")) == (False, "busy"), r
    # 重启：试 B
    mark = log_mark()
    assert reboot() == "b"
    assert "sysupgrade-b.tgz" not in boot_files()
    wait_env({"slot": "b", "prev": "a"})
    st = wait_state("locked", timeout=60)
    assert st["firmware"]["counter"] == BASE + 1, st["firmware"]
    assert st["firmware_upgrade"] == {"state": "done", "version": version(BASE + 1), "counter": BASE + 1}, st
    assert HIGHEST.read_text().strip() == str(BASE + 1)
    assert "固件升级：新系统已确认" in log_since(mark)
    # A 还在：口令模式等新系统第一次解锁
    assert slot_counter("a") == BASE and kernel_ok(BOOT / "vmlinuz-a")
    sim("unlock")
    wait_env({"slot": "b"})
    assert not has_data(slot("a")) and boot_files() == ["vmlinuz-b"], boot_files()
    assert "固件升级：根分区 a 已清零" in log_since(mark)
    assert client_http() == EXIT_MULTI
    assert not WORK.exists() or not any(WORK.iterdir())
    assert ctl("firmware-ack")["ok"]
    assert privd_status().get("firmware_upgrade") is None
    r = check()
    assert r["ok"] and r["firmware_check"]["available"] is None, r
    # 再升级一次：写进 A
    m2 = publish(tmp_path, BASE + 2)
    shutil.rmtree(FAKE)
    assert install(m2)["ok"]
    wait_written(2)
    assert env() == {"slot": "b", "try": "a", "trial": "a"}, env()
    rootfs2 = served(m2, "rootfs")
    with open(slot("a"), "rb") as f:
        assert f.read(len(rootfs2)) == rootfs2
    assert not has_data(slot("a"), len(rootfs2))
    assert slot_counter("b") == BASE + 1
    assert reboot() == "a"
    wait_env({"slot": "a", "prev": "b"})
    sim("unlock")
    wait_env({"slot": "a"})
    assert not has_data(slot("b")) and boot_files() == ["vmlinuz-a"], boot_files()
    st = privd_status()
    assert st["firmware"]["counter"] == BASE + 2
    assert st["firmware_upgrade"] == {"state": "done", "version": version(BASE + 2), "counter": BASE + 2}, st
    assert HIGHEST.read_text().strip() == str(BASE + 2)
    publish(tmp_path, BASE + 1)
    assert check().get("error") == "release_older"


def test_signatures_platform_counter_and_expiry_are_enforced(clean, tmp_path):
    """检查和安装都拒绝：引擎的密钥签的固件清单；引擎的清单和签名放成固件的（签名上下文不同）；改过一个字的清单；
    平台不一样；序号不比装过的最高序号大；过期的清单（时钟可信）。安装请求里的版本、序号和清单不一样时也拒绝"""
    m = publish(tmp_path, BASE + 1, key=ENGINE_KEY)
    assert check().get("error") == "release_signature_invalid"
    assert install(m)["ok"]
    assert wait_fw()["error"] == "release_signature_invalid"
    # 引擎发布的清单和签名（引擎的密钥、引擎的签名上下文）原样放成 firmware.json
    eng_file = tmp_path / "engine-bin"
    eng_file.write_bytes(os.urandom(4096))
    eng = subprocess.run(
        [str(TOOL), "manifest", "--version", "1.99-mask", "--counter", "99", "--min-privd", "0.1.0", "--file", "x",
         str(eng_file)], capture_output=True, text=True, check=True).stdout
    (RELEASE / "firmware.json").write_text(eng)
    sig = subprocess.run([str(TOOL), "sign", "--key", str(ENGINE_KEY), str(RELEASE / "firmware.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "firmware.json.sig").write_text(sig)
    assert check().get("error") == "release_signature_invalid"
    # 清单改一个字（签名还是原来的）
    publish(tmp_path, BASE + 1)
    text = (RELEASE / "firmware.json").read_text().replace(f'"counter": {BASE + 1}', f'"counter": {BASE + 9}')
    (RELEASE / "firmware.json").write_text(text)
    assert check().get("error") == "release_signature_invalid"
    # 平台不一样（签名对）
    m = publish(tmp_path, BASE + 1, platform="mediatek-filogic-openwrt-one")
    assert check().get("error") == "firmware_platform_mismatch"
    assert install(m)["ok"]
    assert wait_fw()["error"] == "firmware_platform_mismatch"
    # 序号：等于现在的（已是最新），比装过的最高序号低（防降级）
    publish(tmp_path, BASE)
    r = check()
    assert r["ok"] and r["firmware_check"]["available"] is None, r
    HIGHEST.write_text(f"{BASE + 3}\n")
    m = publish(tmp_path, BASE + 2)
    assert check().get("error") == "release_older"
    assert install(m)["ok"]
    assert wait_fw()["error"] == "release_older"
    HIGHEST.write_text(f"{BASE}\n")
    # 过期的清单：时钟经隧道对上了（模拟环境开着对时），拒绝
    assert privd_status()["clock"]["state"] == "synced"
    publish(tmp_path, BASE + 1, expires_at=int(time.time()) - 3600)
    assert check().get("error") == "release_expired"
    # 安装请求里的版本、序号和清单不一样：清单变了
    publish(tmp_path, BASE + 1)
    assert check()["ok"]
    r = ctl("firmware-install", version(BASE + 2), str(BASE + 2), check=False)
    assert r["ok"] and wait_fw()["error"] == "release_changed"
    # 版本号不合格式：直接拒绝，状态里什么都不放
    for v, c in [("1.14.4-mask", "6"), ("../x", "6"), (version(BASE + 1), "0")]:
        r = ctl("firmware-install", v, c, check=False)
        assert (r.get("ok"), r.get("error")) == (False, "bad_request"), (v, c, r)
    assert calls() == []
    assert_untouched()


def test_bad_files_and_failed_checks_leave_the_system_untouched(clean, tmp_path):
    """文件和清单的哈希不一样、比清单说的大；内核不是 bzImage；根文件系统不是 squashfs、它记的长度比文件长；新系统的
    可写分区不到 256 MB；备份放不进引导分区；sysupgrade -b 失败：都在写入之前拒绝。重启命令失败：已经写进 B 的取消、
    清零。设备锁着：不检查、不安装"""
    good = rootfs_image(BASE + 1)
    data = bytearray(good)
    data[5000] ^= 0xFF
    m = publish(tmp_path, BASE + 1, rootfs=good, serve={"rootfs": bytes(data)})
    assert install(m)["ok"]
    u = wait_fw()
    assert (u["state"], u["error"]) == ("failed", "release_hash_mismatch"), u
    assert_untouched()
    m = publish(tmp_path, BASE + 1, rootfs=good, serve={"rootfs": good + b"x" * 4096})
    assert install(m)["ok"]
    assert wait_fw()["error"] in {"release_too_large", "release_fetch_failed"}
    assert_untouched()
    # 内核、根文件系统不像样
    for kw in ({"kernel": bytes(KERNEL_SIZE)}, {"rootfs": os.urandom(ROOTFS_SIZE)},
               {"rootfs": rootfs_image(BASE + 1, used=ROOTFS_SIZE + 1)}):
        m = publish(tmp_path, BASE + 1, **kw)
        assert install(m)["ok"]
        u = wait_fw()
        assert (u["state"], u["error"]) == ("failed", "firmware_image_rejected"), (list(kw), u)
        assert calls() == [], calls()
        assert_untouched()
    # B 只有 200 MB：新系统的可写分区不到 256 MB
    os.truncate(slot("b"), 200 << 20)
    try:
        mark = log_mark()
        m = publish(tmp_path, BASE + 1)
        assert install(m)["ok"]
        assert wait_fw()["error"] == "firmware_image_rejected"
        assert "可写分区只有" in log_since(mark)
    finally:
        os.truncate(slot("b"), PART)
    assert_untouched()
    # 备份 6 MB，"引导分区"是 8 MB 的内存盘（另要放内核、留 4 MB）
    FAKE.mkdir(exist_ok=True)
    (FAKE / "backup-size").write_text(str(6 << 20))
    assert install(m)["ok"]
    u = wait_fw()
    assert (u["state"], u["error"]) == ("failed", "firmware_backup_too_large"), u
    assert any(c.startswith("-b ") for c in calls()), calls()
    (FAKE / "backup-size").unlink()
    assert_untouched()
    # sysupgrade -b 失败
    (FAKE / "backup-rc").write_text("1")
    assert install(m)["ok"]
    assert wait_fw()["error"] == "firmware_backup_failed"
    (FAKE / "backup-rc").unlink()
    assert_untouched()
    # 重启命令失败：写好的取消（环境块去掉 try、trial，B 清零，引导分区上 B 的文件删掉），配置事务放开
    REBOOT.mkdir(exist_ok=True)
    (REBOOT / "rc").write_text("1")
    mark = log_mark()
    assert install(m)["ok"]
    assert wait_fw()["error"] == "firmware_reboot_failed"
    assert "重启命令失败" in log_since(mark)
    shutil.rmtree(REBOOT)
    assert_untouched()
    assert ctl("switch-line", "c2")["ok"]
    wait_state("protected", timeout=60)
    # 锁着：不检查、不安装
    ctl("lock")
    for r in (check(), install(m)):
        assert (r.get("ok"), r.get("error")) == (False, "locked"), r
    ctl("unlock", input=f"{SIM_PASSWORD}\n")
    wait_state("protected", timeout=60)


def test_no_room_in_memory_or_on_the_new_system_is_refused(clean, tmp_path):
    """内存盘放不下内核和根文件系统（另加 32 MB）；要保留的数据（sysupgrade -l 列出的文件，不压缩）在新系统的可写分区
    （根分区减去 squashfs）里放不下：都在写入以前拒绝。前一种不下载、不调 sysupgrade；后一种不做备份"""
    m = publish(tmp_path, BASE + 1)
    WORK.mkdir(parents=True, exist_ok=True)
    r = privd_ns("mount", "-t", "tmpfs", "-o", "size=8m,mode=700", "tmpfs", str(WORK))
    assert r.returncode == 0, r.stderr
    try:
        mark = log_mark()
        assert install(m)["ok"]
        u = wait_fw()
        assert (u["state"], u["error"]) == ("failed", "firmware_storage_full"), u
        assert calls() == [], calls()
        assert "内存盘" in log_since(mark)
    finally:
        privd_ns("umount", str(WORK))
    assert_untouched()
    # 引擎目录里放一个 600 MB 的稀疏文件（不占地方，按大小算是 600 MB，比 512 MB 的根分区还大）
    made = not ENGINES.exists()
    ENGINES.mkdir(exist_ok=True)
    big = ENGINES / "test-big"
    with open(big, "wb") as f:
        f.truncate(600 << 20)
    try:
        mark = log_mark()
        assert install(m)["ok"]
        u = wait_fw()
        assert (u["state"], u["error"]) == ("failed", "firmware_backup_too_large"), u
        assert calls() == ["-l"], calls()
        assert "可写分区" in log_since(mark)
    finally:
        big.unlink()
        if made:
            ENGINES.rmdir()
    assert_untouched()


def test_not_confirmed_returns_to_the_old_system(clean, tmp_path):
    """新系统没恢复出数据（演"备份丢了"）：是首次启动的样子，不确认；试用期里初始化回 busy（会盖掉 TPM 里原来的设备密钥）。
    看门狗重启以后回到 A：数据都在，报"没升级成、回到了原来的版本"（确定以后清掉），B 清零，同一个版本可以再装"""
    m = publish(tmp_path, BASE + 1)
    assert install(m)["ok"]
    wait_written()
    (BOOT / "sysupgrade-b.tgz").unlink()
    mark = log_mark()
    assert reboot() == "b"
    wait_state("unconfigured", timeout=60)
    time.sleep(5)
    assert env() == {"slot": "a", "trial": "b"}, env()
    st = privd_status()
    assert st.get("firmware_upgrade") is None and st["firmware"]["counter"] == BASE + 1, st
    text = log_since(mark)
    assert "新固件试启动，等确认" in text and "TPM 里的设备密钥先不整理" in text, text
    r = ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n", check=False)
    assert (r.get("ok"), r.get("error")) == (False, "busy"), r
    # 看门狗重启
    mark = log_mark()
    assert reboot() == "a"
    wait_state("locked", timeout=60)
    st = privd_status()
    assert st["firmware"]["counter"] == BASE, st["firmware"]
    assert st["firmware_upgrade"] == {"state": "failed", "version": "", "counter": 0,
                                      "error": "firmware_rolled_back"}, st
    wait_env({"slot": "a"})
    assert not has_data(slot("b")) and boot_files() == ["vmlinuz-a"], boot_files()
    assert "新固件没有确认，设备回到了原来的系统" in log_since(mark)
    assert HIGHEST.read_text().strip() == str(BASE)
    # 浏览器里：解锁；总览上提示一次（和说明），固件页是同一句、没有停在"正在重启"；总览上点"确定"以后清掉
    if ui_runner.HAVE:
        r, _ = ui_flow("firmware_rolled_back", "zh", timeout=300)
        print("总览上的提示：", r["notice"])
        for k in ("firmware.rolled_back", "firmware.rolled_back_text"):
            assert ui_tr("zh", k) in r["notice"], (k, r)
        assert r["form_text"] == ui_tr("zh", "firmware.rolled_back"), r
        assert (r["form_state"], r["form_rebooting"], r["after_ack"]) == ("rolled_back", False, None), r
    else:
        sim("unlock")
        assert ctl("firmware-ack")["ok"]
    assert client_http() == EXIT_MULTI
    assert privd_status().get("firmware_upgrade") is None
    r = check()
    assert r["ok"] and r["firmware_check"]["available"]["counter"] == BASE + 1, r


def test_trial_waits_for_the_web_service_and_emergency_and_refuses_key_changes(clean, tmp_path, rogue):
    """管理服务没在听：不确认。试用期里换口令、设胁迫口令回 busy（先照常认口令：不对的还是口令不对）。紧急状态下建看门狗的
    "别重启"文件、不确认；恢复以后删掉它。管理服务起来、不在紧急状态：确认，已经解锁的话马上清零 A"""
    m = publish(tmp_path, BASE + 1)
    assert install(m)["ok"]
    wait_written()
    stop_privweb()
    try:
        assert reboot() == "b"
        wait_state("locked", timeout=60)
        time.sleep(5)
        assert env() == {"slot": "a", "trial": "b"}, env()
        sim("unlock")
        time.sleep(3)
        assert env() == {"slot": "a", "trial": "b"}, env()
        assert privd_status().get("firmware_upgrade") is None
        r = ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\nbrand-new-horse-1\n", check=False)
        assert (r.get("ok"), r.get("error")) == (False, "busy"), r
        r = ctl("rekey", "passphrase", input="wrong-horse-123\nbrand-new-horse-1\n", check=False)
        assert (r.get("ok"), r.get("error")) == (False, "auth_failed"), r
        r = ctl("duress-set", input=f"{SIM_PASSWORD}\n{DURESS}\n", check=False)
        assert (r.get("ok"), r.get("error")) == (False, "busy"), r
        rogue.enter()
        assert wait_until(SLOT_HOLD.exists, timeout=10)
    finally:
        start_privweb()
    time.sleep(5)
    assert env() == {"slot": "a", "trial": "b"}, env()
    rogue.leave()
    assert wait_until(lambda: not SLOT_HOLD.exists(), timeout=10)
    wait_env({"slot": "b"})
    assert not has_data(slot("a"))
    assert privd_status()["firmware_upgrade"]["state"] == "done"
    # 确认以后照常
    assert ctl("duress-set", input=f"{SIM_PASSWORD}\n{DURESS}\n")["ok"]
    assert ctl("duress-clear", input=f"{SIM_PASSWORD}\n")["ok"]


def test_power_cut_after_each_write_step(clean, tmp_path):
    """写入的每一步之后 privd 被结束（断电以后同一个系统开机、或者 privd 崩溃被重启）：取消，B 清零，引导分区上没有
    B 的文件，原来的系统照常。环境块一次写好以后断电、重启：试 B，恢复出数据，确认"""
    m = publish(tmp_path, BASE + 1)
    for step in ("firmware-zero", "firmware-written", "firmware-files", "firmware-try"):
        (HOOKS / "test-crash-at").write_text(step)
        assert install(m)["ok"]
        assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=120), (step, privd_status())
        (HOOKS / "test-crash-at").unlink()
        if step == "firmware-try":
            assert env() == {"slot": "a", "try": "b", "trial": "b"}, env()
        restart_privd()
        assert privd_status().get("firmware_upgrade") is None
        assert_untouched()
    # 写好环境块以后断电：下次开机就是试 B
    (HOOKS / "test-crash-at").write_text("firmware-try")
    assert install(m)["ok"]
    assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=120), privd_status()
    (HOOKS / "test-crash-at").unlink()
    assert reboot() == "b"
    wait_env({"slot": "b", "prev": "a"})
    sim("unlock")
    wait_env({"slot": "b"})
    assert privd_status()["firmware"]["counter"] == BASE + 1


def test_lock_and_wipe_after_writing_cancel_it_emergency_does_not(clean, tmp_path, rogue):
    """写好、执行了重启以后设备还没重启（privd 还活着）时：锁定、紧急清除取消安装，取消的一方自己把环境块的 try、trial
    去掉，删掉引导分区上 B 的备份，B 清零；锁定不回 busy；安装的结果是取消它的那一方。进紧急状态不取消（§14.5，发现 72：
    关机时停网络，审计进紧急状态）：环境块、引导分区上的文件都不动，安装还在 installing；这时紧急清除照样取消。
    紧急清除以后环境块只启动 A"""
    m = publish(tmp_path, BASE + 1)
    for who in ("lock", "wipe"):
        shutil.rmtree(REBOOT, ignore_errors=True)
        assert install(m)["ok"]
        wait_written()
        assert env() == {"slot": "a", "try": "b", "trial": "b"}, env()
        assert "sysupgrade-b.tgz" in boot_files()
        if who == "wipe":
            mark = log_mark()
            rogue.enter()
            assert wait_until(lambda: "设备已经在重启，不取消安装" in log_since(mark), timeout=10), log_since(mark)
            time.sleep(2)
            assert env() == {"slot": "a", "try": "b", "trial": "b"}, env()
            assert "sysupgrade-b.tgz" in boot_files() and "vmlinuz-b" in boot_files(), boot_files()
            assert privd_status()["firmware_upgrade"]["state"] == "installing", privd_status()["firmware_upgrade"]
        t0 = time.monotonic()
        if who == "lock":
            r = ctl("lock", check=False)
            assert r.get("ok"), r
        else:
            ctl("wipe", input=f"{SIM_PASSWORD}\n")
        assert time.monotonic() - t0 < 20
        assert wait_until(lambda: "try" not in env() and "trial" not in env(), timeout=10), (who, env())
        assert "sysupgrade-b.tgz" not in boot_files(), (who, boot_files())
        u = wait_fw(timeout=30)
        assert u["error"] == {"lock": "locked", "wipe": "firmware_cancelled"}[who], u
        wait_env({"slot": "a"})
        assert not has_data(slot("b")) and boot_files() == ["vmlinuz-a"], (who, boot_files())
        assert not WORK.exists() or not any(WORK.iterdir()), list(WORK.iterdir())
        assert reboots() == 1
        if who == "lock":
            ctl("unlock", input=f"{SIM_PASSWORD}\n")
            wait_state("protected", timeout=60)
        else:
            ns("router", "nft", "delete", "table", "inet", "rogue")
            if privd_status()["state"] == "emergency":
                assert ctl("recover", check=False).get("ok"), privd_status()
            wait_state("unconfigured", timeout=60)


def test_emergency_before_the_reboot_cancels_and_after_it_waits_for_the_grace(clean, tmp_path, rogue):
    """不能回头的一点（§14.5，发现 72）：停在执行重启之前（test-hold-at firmware-reboot）时进紧急状态，安装取消、
    不执行重启。执行了重启、紧急状态记下以后设备一直没重启（测试把等的时间改成 30 秒）：到点照取消处理
    （firmware_reboot_failed），环境块改回去、B 清零"""
    m = publish(tmp_path, BASE + 1)
    held = HOOKS / "test-held"
    held.unlink(missing_ok=True)
    (HOOKS / "test-hold-at").write_text("firmware-reboot")
    assert install(m)["ok"]
    assert wait_until(held.exists, timeout=120), (privd_status().get("firmware_upgrade"), env())
    assert env() == {"slot": "a", "try": "b", "trial": "b"}, env()
    rogue.enter()
    assert wait_until(lambda: "try" not in env() and "trial" not in env(), timeout=10), env()
    (HOOKS / "test-hold-at").unlink()
    u = wait_fw(timeout=30)
    assert u["error"] == "emergency", u
    assert reboots() == 0
    rogue.leave()
    wait_env({"slot": "a"})
    assert boot_files() == ["vmlinuz-a"] and not has_data(slot("b")), boot_files()
    # 执行了重启、进了紧急状态，设备一直没重启
    (HOOKS / "test-reboot-grace").write_text("30")
    assert install(m)["ok"]
    wait_written()
    mark = log_mark()
    rogue.enter()
    assert wait_until(lambda: "设备已经在重启，不取消安装" in log_since(mark), timeout=10), log_since(mark)
    assert env() == {"slot": "a", "try": "b", "trial": "b"}, env()
    u = wait_fw(timeout=60)
    assert u["error"] == "firmware_reboot_failed", u
    assert "执行重启以后 30 秒设备还没有重启" in log_since(mark), log_since(mark)
    rogue.leave()
    wait_env({"slot": "a"})
    assert boot_files() == ["vmlinuz-a"] and not has_data(slot("b")), boot_files()
    assert reboots() == 1


def test_duress_during_trial_wipes_both_systems(clean, tmp_path):
    """胁迫口令（升级前设的，随备份进了新系统）在试用期里解锁时输入：和口令不对一样，在后台清除；环境块一次写成
    slot=b（正在运行的），A 清零，引导分区上没有 A 的内核。重启以后从 B 启动，是首次启动的样子"""
    assert ctl("duress-set", input=f"{SIM_PASSWORD}\n{DURESS}\n")["ok"]
    m = publish(tmp_path, BASE + 1)
    assert install(m)["ok"]
    wait_written()
    stop_privweb()
    try:
        assert reboot() == "b"
        wait_state("locked", timeout=60)
        assert env() == {"slot": "a", "trial": "b"}, env()
        mark = log_mark()
        r = ctl("unlock", input=f"{DURESS}\n", check=False)
        assert (r.get("ok"), r.get("error")) == (False, "auth_failed"), r
        wait_state("unconfigured", timeout=60)
        wait_env({"slot": "b"})
        assert not has_data(slot("a")) and boot_files() == ["vmlinuz-b"], boot_files()
        lines = [ln for ln in log_since(mark).splitlines() if "清除" in ln or "胁迫" in ln]
        assert lines == ["privd: 紧急清除"], lines
    finally:
        start_privweb()
    assert reboot() == "b"
    wait_state("unconfigured", timeout=60)
    assert env() == {"slot": "b"}
    assert privd_status().get("firmware_upgrade") is None


def test_manually_booted_other_system_refuses_install(clean, tmp_path):
    """开机时在菜单里选了另一个系统（运行的不是环境块里的 slot）：不清零任何一个，安装回 firmware_slot_state"""
    CMDLINE.write_text("rootwait mask.slot=b\n")
    mark = log_mark()
    restart_privd()
    assert "这次启动的不是环境块里的系统" in log_since(mark)
    m = publish(tmp_path, BASE + 1)
    assert install(m)["ok"]
    assert wait_fw()["error"] == "firmware_slot_state"
    assert env() == {"slot": "a"} and slot_counter("a") == BASE
    CMDLINE.write_text("rootwait mask.slot=a\n")
    restart_privd()
    assert_untouched()


def test_keep_list_file_is_exactly_section_14():
    """固件里的保留清单（/lib/upgrade/keep.d/mask）正好是 §14 的那些，OpenWrt 自带的保留清单由钩子整个换掉
    （/lib/upgrade/mask-keep.sh 加在 sysupgrade_init_conffiles 的最后）；keep.d 里没有别的清单"""
    up = REPO / "firmware" / "files" / "lib" / "upgrade"
    lines = [ln.strip() for ln in (up / "keep.d" / "mask").read_text().splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    assert lines == KEEP_SPEC, lines
    assert sorted(p.name for p in (up / "keep.d").iterdir()) == ["mask"]
    hook = (up / "mask-keep.sh").read_text()
    assert "append sysupgrade_init_conffiles mask_keep_only" in hook, hook


def test_emergency_refuses_check_and_install(clean, tmp_path, rogue):
    """紧急状态（guard 被改动）下检查、安装都拒绝（emergency），状态里不放安装；恢复以后照常"""
    m = publish(tmp_path, BASE + 1)
    rogue.enter()
    for r in (check(), install(m)):
        assert (r.get("ok"), r.get("error")) == (False, "emergency"), r
    assert privd_status().get("firmware_upgrade") is None
    assert calls() == []
    rogue.leave()
    assert check()["firmware_check"]["available"]["counter"] == BASE + 1
    assert_untouched()


def publish_by_hand(tmp: Path, platform: str, counter: int, images: list[str]) -> dict:
    """别的平台的固件清单（firmware-<平台>.json）和签名，和主平台的 firmware.json 放在一起。不放镜像：设备用不着"""
    args = []
    for kind in images:
        p = tmp / f"{platform}-{kind}.bin"
        p.write_bytes(os.urandom(8192))
        args += ["--image", f"{kind}={p}"]
    f = RELEASE / f"firmware-{platform}.json"
    f.write_text(subprocess.run(
        [str(TOOL), "manifest", "--kind", "firmware", "--version", version(counter), "--counter", str(counter),
         "--platform", platform, "--security", *args], capture_output=True, text=True, check=True).stdout)
    (RELEASE / f"{f.name}.sig").write_text(subprocess.run(
        [str(TOOL), "sign", "--kind", "firmware", "--key", str(FW_KEY), str(f)],
        capture_output=True, text=True, check=True).stdout)
    return json.loads(f.read_text())


@pytest.mark.update_check
def test_platform_without_a_spare_slot_only_announces(clean, tmp_path):
    """没有备用分区的平台（Flint 2，D153）：按自己的平台名取清单（主平台的 firmware.json 更新也不理），手动的和每天的检查都
    报告有新固件；安装一律拒绝，什么都不写、不重启。界面写明要手动刷写、没有安装按钮。清单里是在线安装用的文件时不认"""
    flint = "mediatek-filogic-glinet_gl-mt6000"
    publish(tmp_path, BASE + 5)
    m = publish_by_hand(tmp_path, flint, BASE + 1, ["sysupgrade"])
    stop_privd()
    (INFO / "firmware-platform").write_text(flint + "\n")
    (INFO / "firmware-manual").touch()
    sim("start-privd")
    wait_state("protected", timeout=60)
    assert privd_status()["firmware"] == {"version": version(BASE), "counter": BASE, "platform": flint, "manual": True}
    r = check()
    assert r["ok"], r
    a = r["firmware_check"]["available"]
    assert (a["counter"], a["version"], a["security"]) == (BASE + 1, m["version"], True), a
    got = {c["kind"]: c for c in ctl("update-check", check=False)["update_check"]}
    assert (got["firmware"]["outcome"], got["firmware"]["counter"]) == ("available", BASE + 1), got
    r = install(m)
    assert (r["ok"], r["error"]) == (False, "firmware_upgrade_unavailable"), r
    assert calls() == [] and not privd_status().get("firmware_upgrade")
    if ui_runner.HAVE:
        for lang in ("zh", "en"):
            r, _ = ui_flow("firmware_manual", lang, timeout=300)
            assert (r["new_version"], r["security"], r["install"], r["overview"]) == (m["version"], True, False, True), r
            assert r["title"] == ui_tr(lang, "firmware.manual_title").replace("{version}", m["version"]), r
            assert len(r["steps"]) == 3 and "GL.iNet Flint 2 (GL-MT6000)" in r["steps"][1] and "{" not in "".join(r["steps"]), r
    # 这个平台的清单写成了在线安装的两个文件：不认，不当成有新版本
    publish_by_hand(tmp_path, flint, BASE + 2, ["kernel", "rootfs"])
    r = check()
    assert (r["ok"], r["error"]) == (False, "firmware_platform_mismatch"), r
    # 反过来，能在线安装的设备不认只有 sysupgrade 镜像的清单
    stop_privd()
    set_info(BASE)
    publish_by_hand(tmp_path, "x86-64-generic", BASE + 2, ["sysupgrade"])
    for ext in ("", ".sig"):
        (RELEASE / f"firmware-x86-64-generic.json{ext}").replace(RELEASE / f"firmware.json{ext}")
    sim("start-privd")
    wait_state("protected", timeout=60)
    r = check()
    assert (r["ok"], r["error"]) == (False, "firmware_platform_mismatch"), r
    assert_untouched()


def test_lock_while_listing_the_kept_files_cancels_the_install(clean, tmp_path):
    """sysupgrade -l（列出要保留的文件）占着配置事务跑的时候锁定：锁定马上生效（不等 -l 跑完、不回 busy），-l 被结束，
    没有做备份、没有写入，安装的结果是 locked"""
    m = publish(tmp_path, BASE + 1)
    FAKE.mkdir(exist_ok=True)
    (FAKE / "list-hold").write_text("")
    try:
        assert install(m)["ok"]
        assert wait_until(lambda: "-l" in calls(), timeout=120), (calls(), privd_status().get("firmware_upgrade"))
        def listing() -> bool:
            return subprocess.run(["pgrep", "-f", r"fake-sysupgrade\.sh .* -l$"], capture_output=True,
                                  check=False).returncode == 0

        assert listing()
        t0 = time.monotonic()
        r = ctl("lock", check=False)
        took = time.monotonic() - t0
        assert r.get("ok"), r
        assert took < 5, f"锁定等了 {took:.1f} 秒（-l 没有被结束，锁定在等配置事务）"
        assert privd_status()["state"] == "locked"
        u = wait_fw(timeout=30)
        assert u["error"] == "locked", u
        assert wait_until(lambda: not listing(), timeout=5), "sysupgrade -l 还在跑"
    finally:
        (FAKE / "list-hold").unlink(missing_ok=True)
    time.sleep(1)
    assert not any(c.startswith("-b ") for c in calls()), calls()
    ctl("unlock", input=f"{SIM_PASSWORD}\n")
    wait_state("protected", timeout=60)
    assert_untouched()


def wifi_now() -> tuple[str, str, str]:
    return tuple((WIFI / f).read_text() for f in ("ssid", "password", "encryption"))


def backup_kept() -> bytes | None:
    """给 B 的备份里的 WiFi 文件（没有就是 None）"""
    with tarfile.open(BOOT / "sysupgrade-b.tgz") as t:
        name = str(KEPT).lstrip("/")
        return t.extractfile(name).read() if name in t.getnames() else None


# 改了 WiFi 以后等确认的时间：模拟环境默认 6 秒（sim.sh 的 WIFI_CONFIRM_SECS），装一次固件来不及
LONG_CONFIRM = {"WIFI_CONFIRM_SECS": "300"}


def wifi_to_setup() -> None:
    """回到设置用 WiFi，确认（平台脚本记下的文件随之删掉）"""
    assert wait_until(lambda: ctl("wifi-set", WIFI_SETUP[0], input=WIFI_SETUP[1] + "\n", check=False).get("ok"),
                      timeout=15)
    assert wait_until(lambda: wifi_now()[:2] == WIFI_SETUP and ctl("view")["view"]["wifi"]["awaiting_confirm"],
                      timeout=10)
    login()  # 确认
    assert wait_until(lambda: not KEPT.exists() and not ctl("view")["view"]["wifi"]["awaiting_confirm"],
                      timeout=10), KEPT.read_text()


@pytest.fixture
def setup_wifi_back():
    """从设置用 WiFi 开始，等确认的时间放长（privd 按 LONG_CONFIRM 重启）；测完 privd 照常重启，回到设置用 WiFi"""
    restart_privd(env=LONG_CONFIRM)
    wifi_to_setup()
    yield
    restart_privd()
    wifi_to_setup()


def written_again() -> None:
    """privd 重启（写好的取消、B 清零）以后再装：等清零完、桩的记录清掉"""
    wait_env({"slot": "a"})
    shutil.rmtree(FAKE, ignore_errors=True)
    shutil.rmtree(REBOOT, ignore_errors=True)


def test_only_confirmed_wifi_goes_into_the_backup(clean, tmp_path, setup_wifi_back):
    """D101：备份里带的是确认过的 WiFi（平台脚本记下的文件，固件里是 /etc/mask/wifi）。从设置用 WiFi 改了、还在等确认时
    安装：备份里没有它（新固件用它自己的设置用 WiFi，和改回去一样）。确认以后再装：备份里正好是确认过的名称、密码、
    加密方式。安装占着配置事务的时候改 WiFi 回 busy。经管理界面安装时，安装的请求本身是已登录的请求，先确认再处理：
    改了还没确认的 WiFi 也就进了备份"""
    assert ctl("wifi-set", "--compat", "Mine's net_nomap", input="pw with $pace & 'quote'\n").get("ok")
    assert wait_until(lambda: wifi_now() == ("Mine's net_nomap", "pw with $pace & 'quote'", "sae-mixed"), timeout=10)
    assert ctl("view")["view"]["wifi"]["awaiting_confirm"]
    m = publish(tmp_path, BASE + 1)
    assert install(m)["ok"]
    wait_written()
    assert not KEPT.exists() and backup_kept() is None, "等确认的修改不能进备份"
    assert str(KEPT) not in (FAKE / "keep-list").read_text().split()
    # 安装占着配置事务（写好以后等重启）：改 WiFi 回 busy
    r = ctl("wifi-set", "Later_nomap", input="later-pass-1\n", check=False)
    assert (r.get("ok"), r.get("error")) == (False, "busy"), r
    # 没有重启（privd 被重启：写好的取消）。等确认的修改还在（privd 重新计时），确认它
    restart_privd(env=LONG_CONFIRM)
    written_again()
    assert ctl("view")["view"]["wifi"]["awaiting_confirm"]
    assert not KEPT.exists()
    login()  # 已登录的管理请求：确认
    assert wait_until(lambda: KEPT.exists(), timeout=10)
    want = b"Mine's net_nomap\npw with $pace & 'quote'\nsae-mixed\n"
    assert KEPT.read_bytes() == want and (KEPT.stat().st_mode & 0o777) == 0o600, KEPT.stat()
    assert install(m)["ok"]
    wait_written()
    assert backup_kept() == want
    kept = set((FAKE / "keep-list").read_text().split())
    assert kept == expected_keep() and str(KEPT) in kept, sorted(kept)
    # 经管理界面安装：会话是改 WiFi 以前拿的；安装的请求先确认了改过的 WiFi，备份里是它
    restart_privd(env=LONG_CONFIRM)
    written_again()
    s = login()
    assert ctl("wifi-set", "Web-Install_nomap", input="web-install-pass\n").get("ok")
    assert wait_until(lambda: ctl("view")["view"]["wifi"]["awaiting_confirm"], timeout=10)
    assert KEPT.read_bytes() == want
    r = web({"cmd": "firmware_install", "version": m["version"], "counter": m["counter"]}, session=s)
    assert r["ok"], r
    assert not ctl("view")["view"]["wifi"]["awaiting_confirm"]
    wait_written()
    assert backup_kept() == b"Web-Install_nomap\nweb-install-pass\nsae\n"


def test_download_failure_logs_privparse_detail_without_the_address(clean, tmp_path):
    """发布文件拉不下来（发布目录里没有，HTTP 404）：根文件系统拉不下来时安装失败（release_fetch_failed），清单拉不下来时
    检查失败；privd 的日志里写着是哪个文件和 privparse 报的细节（HTTP 状态 404），没有发布地址、主机名和路径"""
    m = publish(tmp_path, BASE + 1)
    f = art(m, "rootfs")["file"]
    (RELEASE / f).unlink()
    mark = log_mark()
    assert install(m)["ok"]
    u = wait_fw()
    assert (u["state"], u["error"]) == ("failed", "release_fetch_failed"), u
    log = log_since(mark)
    lines = [ln for ln in log.splitlines() if f"拉 {f} 失败" in ln]
    assert lines and "http status 404" in lines[0], log
    (RELEASE / "firmware.json").unlink()
    mark2 = log_mark()
    assert check().get("error") == "release_fetch_failed"
    log2 = log_since(mark2)
    assert any("拉 firmware.json 失败" in ln and "http status 404" in ln for ln in log2.splitlines()), log2
    for text in (log, log2):
        for secret in ("www.site.test", "https://", "/release/"):
            assert secret not in text, (secret, text)
    assert_untouched()
