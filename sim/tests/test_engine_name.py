"""隧道程序的名字（DESIGN.md D95）：本项目改过的 sing-box 叫 mask-tunnel，自己报的名字里没有 sing-box。

sing-box 的 LICENSE 在 GPL-3.0-or-later 之外要求衍生作品不用它的名字（D95）。sim/build-singbox.sh 打上
sim/sing-box-name.patch，编出来的三个版本（mask-tunnel、-next、-unpatched）：

- `version` 的第一行是 "mask-tunnel version <版本>"（privd 只认这个开头），整段输出里没有 sing-box；
- `--help`、`help` 和每一个子命令的帮助都叫 mask-tunnel，没有 sing-box；
- 运行起来时启动的日志写 "mask-tunnel started"，没有 sing-box；
- privd 监管着的引擎：进程名（/proc/<pid>/comm）是 mask-tunnel，Clash API 的 /version 报 "mask-tunnel <版本>"，
  引擎的日志里没有 sing-box。

镜像里没有 /usr/bin/sing-box 由 firmware/build.sh（check_engine_name）和虚拟机的测试
（firmware/qemu/tests/test_vm_licenses.py）核对；Tailscale 端点报给协调服务器的版本见 test_tailscale.py。
"""

import json
import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from conftest import RUN_DIR, SIM_DIR, clash, privd_status

ENGINE = SIM_DIR / "bin" / "mask-tunnel"
BUILDS = [ENGINE, ENGINE.with_name("mask-tunnel-next"), ENGINE.with_name("mask-tunnel-unpatched")]
OLD = re.compile(r"sing-?box", re.I)


def run(*args: str, binary: Path = ENGINE) -> str:
    r = subprocess.run([str(binary), *args], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout + r.stderr


def subcommands(help_text: str) -> list[str]:
    """帮助里 "Available Commands:" 一节列的子命令（help、completion 是 cobra 自带的，不往下走）"""
    out, inside = [], False
    for ln in help_text.splitlines():
        if ln.startswith("Available Commands:"):
            inside = True
        elif inside and not ln.strip():
            break
        elif inside:
            name = ln.split()[0]
            if name not in ("help", "completion"):
                out.append(name)
    return out


@pytest.mark.parametrize("binary", BUILDS, ids=lambda p: p.name)
def test_version_names_mask_tunnel(binary):
    out = run("version", binary=binary)
    first = out.splitlines()[0]
    assert re.fullmatch(r"mask-tunnel version \d+\.\d+\.\d+-(mask|mask\.next|unpatched)", first), first
    assert not OLD.search(out), out
    # `version -n` 只打印版本号
    assert run("version", "-n", binary=binary).strip() == first.split()[2]


def test_help_of_every_command_names_mask_tunnel():
    """根命令的 --help、help，以及每一个子命令（一层层往下）的 --help：都叫 mask-tunnel，没有 sing-box"""
    root = run("--help")
    assert root.startswith("Usage:\n  mask-tunnel [command]"), root[:200]
    assert "help for mask-tunnel" in root and 'Use "mask-tunnel [command] --help"' in root
    assert run("help") == root
    seen, todo = [], [[c] for c in subcommands(root)]
    while todo:
        path = todo.pop()
        text = run(*path, "--help")
        assert not OLD.search(text), (path, [ln for ln in text.splitlines() if OLD.search(ln)])
        # 用法一行是这个命令的路径；api 下面的命令有它自己的根（上游这样写），用法从 "api" 写起
        prefix = "" if path[0] == "api" else "mask-tunnel "
        assert f"Usage:\n  {prefix}{' '.join(path)}" in text, (path, text[:300])
        seen.append(" ".join(path))
        todo += [path + [c] for c in subcommands(text)]
    # 子命令确实走到了（check、run、version、api 下面的 tailscale ssh 等，1.14 有几十个）
    assert {"check", "run", "version", "api tailscale ssh"} <= set(seen), seen
    assert len(seen) > 30, seen


def test_startup_log_names_mask_tunnel():
    """独立运行一次（信息级别的日志，空的网络命名空间，没有入站）：启动的日志写 mask-tunnel，整段输出没有 sing-box"""
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config.json"
        cfg.write_text(json.dumps({"log": {"level": "info"}, "outbounds": [{"type": "direct", "tag": "d"}]}))
        p = subprocess.Popen(["unshare", "-n", str(ENGINE), "run", "-c", str(cfg), "-D", d, "--disable-color"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            lines = []
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                ln = p.stdout.readline()
                if not ln:
                    break
                lines.append(ln)
                if "started (" in ln:
                    break
            p.send_signal(signal.SIGTERM)
            rest, _ = p.communicate(timeout=20)
        finally:
            if p.poll() is None:
                p.kill()
        out = "".join(lines) + rest
    assert any("mask-tunnel started (" in ln for ln in lines), out
    assert not OLD.search(out), out


@pytest.mark.usefixtures("healthy")
def test_supervised_engine_names_mask_tunnel():
    """privd 监管着的引擎：进程名、可执行文件、Clash API 的 /version、privd 状态里的版本、引擎的日志"""
    st = privd_status()
    pid = st["engine_pid"]
    assert Path(f"/proc/{pid}/comm").read_text().strip() == "mask-tunnel"
    assert os.path.realpath(f"/proc/{pid}/exe") == os.path.realpath(ENGINE)
    ver = run("version").splitlines()[0].split()[2]
    assert st["engine"]["version"] == ver, st["engine"]
    r = clash("GET", "/version")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["version"] == f"mask-tunnel {ver}", r.stdout
    assert not OLD.search(r.stdout), r.stdout
    log = RUN_DIR / "privd" / "engine.log"
    assert not OLD.search(log.read_text(errors="replace") if log.exists() else "")
    # 路由器上没有叫 sing-box 的进程
    comms = set()
    for p in Path("/proc").iterdir():
        try:
            comms.add((p / "comm").read_text().strip()) if p.name.isdigit() else None
        except OSError:
            pass
    assert "mask-tunnel" in comms and not {c for c in comms if OLD.search(c)}, comms
