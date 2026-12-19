"""引擎升级（DESIGN.md §14.1、D84）：模拟世界里的网站（www.site.test）上有一个发布目录，测试往里面放签好名的
清单、签名和引擎文件（好的、签名不对的、哈希不对的、序号旧的、检查不过的、起来了但健康检查不过的、超大的、
一直不发完的、跳到别的主机的、没打补丁的、缺编译标签的），看 privd 怎么做：

- 只认编进去的公钥签的清单（模拟环境的 privd 带测试公钥，私钥在 sim/conf/release/）；文件的大小和 SHA-256 要和清单一样
- 序号比装过的最高序号低的拒绝（防降级）
- 新引擎报的版本要和清单一致、带着必需的编译标签、能检查现在的配置、是打过补丁的版本，才切换；切换走配置事务，健康检查不过自动换回
- 检查和下载都经隧道（系统线路）：上联口上只有入口的包，网站看到的是出口 IP
- privd 在任何一步被杀掉，重启以后引擎照样能用
- 引擎文件从不以 root 运行（问版本、检查配置、试运行都以引擎用户，没有 capabilities）
- 换回原来的引擎时事务开不了（紧急状态、紧急清除以后）：照样用原来的引擎文件，不会指着删掉了的新文件
"""

import json
import os
import platform
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_DIR, SIM_PASSWORD, assert_no_leak, client_http, ctl, ns, pid_alive, privd_status, sim,
    uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

REPO = SIM_DIR.parent
RELEASE = RUN_DIR / "release"
ENGINES = RUN_DIR / "engines"
TOOL = REPO / "target" / "debug" / "privd-release"
TEST_KEY = SIM_DIR / "conf" / "release" / "test-ed25519.pk8"
# 隧道程序（D95：本项目编的 sing-box 叫 mask-tunnel），sim/build-singbox.sh 编的
SINGBOX = SIM_DIR / "bin" / "mask-tunnel"
# sim.sh 给 privd 的 --engine-counter：固件自带的引擎算第 10 次发布
BASELINE = 10
WEB_LOG = RUN_DIR / "web.log"
# sim.sh 的 UID_SINGBOX：privd 的 --engine-uid（组和它同号）
ENGINE_UID = 1001
# 测试构建的钩子：在某一步停住（upgrade.rs 的 hold_point）
HOLD = RUN_DIR / "privd" / "test-hold-at"
HELD = RUN_DIR / "privd" / "test-held"
# 记录引擎被怎么运行的脚本写在这里（recording_engine）
CALLS = RUN_DIR / "engine-calls"


def engine_version(binary: Path) -> str:
    return subprocess.run([str(binary), "version"], capture_output=True, text=True).stdout.split()[2]


def publish(binary: Path, counter: int, version: str | None = None, *, key: Path = TEST_KEY, serve: Path | None = None,
            min_privd: str = "0.1.0", expires_at: int | None = None) -> dict:
    """往发布目录里放一个版本：清单、签名、引擎文件。serve：实际放上去的文件（演"哈希不对"）；
    expires_at：清单的有效期（Unix 秒，防冻结，§14.1）"""
    shutil.rmtree(RELEASE, ignore_errors=True)
    RELEASE.mkdir(parents=True)
    version = version or engine_version(binary)
    name = f"mask-tunnel-{version}-{platform.machine()}"
    exp = ["--expires-at", str(expires_at)] if expires_at is not None else []
    manifest = subprocess.run(
        [str(TOOL), "manifest", "--version", version, "--counter", str(counter), "--min-privd", min_privd, *exp,
         "--file", name, str(binary)], capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json").write_text(manifest)
    sig = subprocess.run([str(TOOL), "sign", "--key", str(key), str(RELEASE / "mask-tunnel.json")],
                         capture_output=True, text=True, check=True).stdout
    (RELEASE / "mask-tunnel.json.sig").write_text(sig)
    shutil.copy(serve or binary, RELEASE / name)
    (RELEASE / name).chmod(0o644)
    return json.loads(manifest)


def version_output(version: str, drop: tuple[str, ...] = (), add: tuple[str, ...] = (),
                   no_tags: bool = False, program: str = "mask-tunnel") -> str:
    """发布的引擎该报的 `version`：真的引擎报的那一段（Environment、Tags 等），第一行换成给定的版本。
    privd 安装时从这段输出里核对版本和编译标签（§14.1）。drop、add：Tags 一行里去掉、加上的标签（演发布流程漏了
    标签、多带了标签）；no_tags：没有 Tags 一行；program：第一行自称的名字（D95：privd 只认 mask-tunnel）"""
    out = subprocess.run([str(SINGBOX), "version"], capture_output=True, text=True, check=True).stdout.splitlines()
    assert out[0].startswith("mask-tunnel version "), out[0]
    lines = [f"{program} version {version}"]
    for ln in out[1:]:
        if ln.startswith("Tags: "):
            have = ln.removeprefix("Tags: ").split(",")
            assert set(drop) <= set(have), (drop, have)
            if no_tags:
                continue
            ln = "Tags: " + ",".join([t for t in have if t not in drop] + list(add))
        lines.append(ln)
    assert no_tags or any(ln.startswith("Tags: ") for ln in lines), out
    return "\n".join(lines) + "\n"


def script_engine(tmp: Path, name: str, version: str, run: str, check: str = "real", **tags) -> Path:
    """一个演"坏引擎"的脚本：报指定的版本（其余和真的引擎报的一样，编译标签齐全；tags 见 version_output）；
    check 用真的引擎（或者直接失败）；run 做指定的事"""
    p = tmp / name
    check_line = f'exec {SINGBOX} "$@"' if check == "real" else "echo 'check: broken' >&2; exit 1"
    p.write_text(f"""#!/bin/sh
case "$1" in
  version) cat <<'EOF'
{version_output(version, **tags)}EOF
  ;;
  check) {check_line} ;;
  run) {run} ;;
  *) exit 2 ;;
esac
""")
    p.chmod(0o755)
    return p


def recording_engine(path: Path, version: str | None = None) -> Path:
    """记下自己每次是怎么被运行的"引擎"：子命令、配置文件、uid、gid、附加组、capabilities、no_new_privs
    （/proc/$$/status，就是 privd 启动的这个进程）追加到 CALLS/log，再交给真的引擎。
    记录目录只有引擎用户能写。version：报这个版本（演发布的引擎）；None：真的引擎报的版本"""
    CALLS.mkdir(exist_ok=True)
    os.chown(CALLS, ENGINE_UID, ENGINE_UID)
    CALLS.chmod(0o700)
    ver = (f"if [ \"$1\" = version ]; then cat <<'EOF'\n{version_output(version)}EOF\nexit 0\nfi"
           if version else "")
    path.write_text(f"""#!/bin/sh
st=$(awk '/^(Cap(Inh|Prm|Eff|Amb)|NoNewPrivs):/ {{ sub(":", "", $1); printf " %s=%s", $1, $2 }}' /proc/$$/status)
echo "call=$1 cfg=${{3:--}} uid=$(id -u) gid=$(id -g) groups=$(id -G | tr ' ' ,)$st" >> {CALLS}/log
{ver}
exec {SINGBOX} "$@"
""")
    path.chmod(0o755)
    return path


def calls() -> list[dict]:
    log = CALLS / "log"
    return [dict(kv.split("=", 1) for kv in ln.split()) for ln in log.read_text().splitlines()] if log.exists() else []


def assert_unprivileged(rec: dict) -> None:
    """引擎用户、只有引擎组、没有任何 capabilities、带 no_new_privs：一次性的运行（问版本、检查、试运行）和
    监管着的运行都一样"""
    u = str(ENGINE_UID)
    assert (rec["uid"], rec["gid"], rec["groups"]) == (u, u, u), rec
    assert int(rec["CapEff"], 16) == int(rec["CapPrm"], 16) == int(rec["CapAmb"], 16) == 0, rec
    assert rec["NoNewPrivs"] == "1", rec


def engine_exe() -> str:
    return os.readlink(f"/proc/{privd_status()['engine_pid']}/exe")


def check() -> dict:
    return ctl("engine-check", check=False)


def install(m: dict) -> dict:
    return ctl("engine-install", m["version"], str(m["counter"]), check=False)


def wait_upgrade(timeout: float = 240) -> dict:
    """等安装结束，返回最后的 engine_upgrade"""
    seen = []

    def done():
        u = privd_status().get("engine_upgrade") or {}
        if not seen or seen[-1] != u.get("state"):
            seen.append(u.get("state"))
        return u if u.get("state") in ("done", "rolled_back", "failed") else None

    u = wait_until(done, timeout=timeout, interval=0.3)
    assert u, f"安装没有结束：{privd_status().get('engine_upgrade')}"
    # 状态里只有码（细节进日志），界面都能翻译
    assert re.fullmatch(r"[a-z0-9_]*", u.get("error", "")), u
    u["seen"] = seen
    return u


def current() -> dict:
    return privd_status()["engine"]


def reset_engines() -> None:
    """回到固件自带的引擎：删掉装过的版本（连同装过的最高序号），重启 privd"""
    if ENGINES.exists() or current()["bundled"] is False:
        shutil.rmtree(ENGINES, ignore_errors=True)
        restart_privd()


def restart_privd(env: dict | None = None) -> None:
    pid = RUN_DIR / "privd.pid"
    if pid_alive(pid):
        subprocess.run(["kill", "-9", pid.read_text().strip()], check=False)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=10)
    sim("start-privd", env=env)
    wait_state("protected", timeout=60)


def hold_at_switch_back(tmp_path: Path) -> dict:
    """装一个起来了但不干活的版本（健康检查不过），在换回原来的引擎之前停住"""
    hang = script_engine(tmp_path, "hang", "1.98-mask", "exec sleep 600")
    m = publish(hang, BASELINE + 1, version="1.98-mask")
    HOLD.write_text("switch_back")
    assert install(m)["ok"]
    assert wait_until(HELD.exists, timeout=150), f"没有停在换回之前：{privd_status().get('engine_upgrade')}"
    return m


@pytest.fixture
def clean():
    reset_engines()
    shutil.rmtree(RELEASE, ignore_errors=True)
    yield
    (RUN_DIR / "privd" / "test-crash-at").unlink(missing_ok=True)
    HOLD.unlink(missing_ok=True)
    shutil.rmtree(RELEASE, ignore_errors=True)
    shutil.rmtree(CALLS, ignore_errors=True)
    reset_engines()


def test_check_and_install_through_the_tunnel(clean):
    """好的发布：检查看到新版本；安装依次经过下载、校验、安装、切换，结束后在用新版本，序号记下来。
    整个过程上联口上只有入口的包（经隧道），网站看到的是出口 IP；重启 privd 以后还是新版本"""
    base = current()
    assert (base["bundled"], base["counter"], base["version"]) == (True, BASELINE, engine_version(SINGBOX)), base
    m = publish(SINGBOX.with_name("mask-tunnel-next"), BASELINE + 1)
    before = WEB_LOG.read_text() if WEB_LOG.exists() else ""
    with uplink_capture() as cap:
        r = check()
        assert r["ok"] and r["engine_check"]["available"] == {
            "version": m["version"], "counter": BASELINE + 1, "size": m["artifacts"][platform.machine()]["size"],
            "security": False}, r
        assert install(m)["ok"]
        u = wait_upgrade()
        assert u["state"] == "done", u
        assert wait_state("protected", timeout=60)
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    assert [s for s in ("downloading", "verifying", "installing", "switching") if s in u["seen"]] == \
        ["downloading", "verifying", "installing", "switching"] or u["seen"][-1] == "done", u
    # 发布服务器只看到出口 IP（请求经隧道出去）
    seen = [ln.split()[1] for ln in WEB_LOG.read_text()[len(before):].splitlines() if ln.startswith("release ")]
    assert seen and set(seen) == {EXIT_MULTI}, seen
    e = current()
    assert (e["version"], e["counter"], e["bundled"]) == (m["version"], BASELINE + 1, False), e
    assert (ENGINES / "highest").read_text().strip() == str(BASELINE + 1)
    assert os.readlink(ENGINES / "current") == f"releases/{BASELINE + 1}-{m['version']}"
    # 引擎进程真的是新文件；装进引擎目录的文件、进程名都是 mask-tunnel（D95）
    pid = privd_status()["engine_pid"]
    exe = os.readlink(f"/proc/{pid}/exe")
    assert exe.startswith(str(ENGINES)) and exe.endswith("/mask-tunnel"), exe
    assert Path(f"/proc/{pid}/comm").read_text().strip() == "mask-tunnel"
    assert sorted(p.name for p in (ENGINES / "current").iterdir()) == \
        ["manifest.json", "manifest.json.sig", "mask-tunnel"]
    restart_privd()
    assert current()["version"] == m["version"]
    # 再检查一次：已经是最新的
    r = check()
    assert r["ok"] and r["engine_check"]["available"] is None, r


def test_signature_hash_and_size_are_enforced(clean, tmp_path):
    """签名不对（别的密钥签的）、文件和清单的哈希不一样、文件比清单说的大：都拒绝，引擎和引擎目录都没变"""
    nxt = SINGBOX.with_name("mask-tunnel-next")
    other = tmp_path / "other.pk8"
    subprocess.run([str(TOOL), "keygen", str(other)], check=True, capture_output=True)
    publish(nxt, BASELINE + 1, key=other)
    r = check()
    assert (r["ok"], r.get("error")) == (False, "release_signature_invalid"), r
    # 清单本身改一个字（签名还是原来的）
    publish(nxt, BASELINE + 1)
    text = (RELEASE / "mask-tunnel.json").read_text().replace(str(BASELINE + 1), str(BASELINE + 9))
    (RELEASE / "mask-tunnel.json").write_text(text)
    assert check().get("error") == "release_signature_invalid"
    # 哈希不对：清单是 next 的，放上去的是别的文件（大小也不一样）
    m = publish(nxt, BASELINE + 1, serve=SINGBOX.with_name("mask-tunnel-unpatched"))
    assert check()["ok"]
    assert install(m)["ok"]
    u = wait_upgrade()
    assert (u["state"], u["error"]) in {("failed", "release_too_large"), ("failed", "release_hash_mismatch"),
                                         ("failed", "release_fetch_failed")}, u
    # 大小一样、内容不一样
    blob = tmp_path / "same-size"
    data = bytearray(nxt.read_bytes())
    data[1000] ^= 0xFF
    blob.write_bytes(bytes(data))
    m = publish(nxt, BASELINE + 1, serve=blob)
    assert install(m)["ok"]
    u = wait_upgrade()
    assert (u["state"], u["error"]) == ("failed", "release_hash_mismatch"), u
    assert current()["bundled"] is True
    assert not list((ENGINES / "releases").glob("*")) if (ENGINES / "releases").exists() else True
    wait_state("protected", timeout=30)


def test_older_counter_is_refused(clean):
    """装了第 12 次发布以后，签名正确的第 11 次发布被拒绝（防降级）；同一个版本也不再提示"""
    nxt = SINGBOX.with_name("mask-tunnel-next")
    m = publish(nxt, BASELINE + 2)
    assert install(m)["ok"] and wait_upgrade()["state"] == "done"
    publish(nxt, BASELINE + 1, version=engine_version(nxt))
    r = check()
    assert (r["ok"], r.get("error")) == (False, "release_older"), r
    # 绕过检查直接装也一样
    u = install({"version": engine_version(nxt), "counter": BASELINE + 1})
    assert u["ok"] and wait_upgrade()["error"] == "release_older"
    # 比固件自带的还旧
    publish(nxt, BASELINE - 1)
    assert check().get("error") == "release_older"
    # 装过最高序号这个记录在 privd 重启后还在
    restart_privd()
    publish(nxt, BASELINE + 1)
    assert check().get("error") == "release_older"


def test_bad_binaries_are_caught_before_switching_or_rolled_back(clean, tmp_path):
    """检查不过现在配置的、报的版本和清单不一样的、没打补丁的：切换之前就发现，什么都没变（failed）。
    起来了但健康检查不过的：切换以后发现，自动换回原来的引擎（rolled_back），连通性恢复"""
    base = current()["version"]
    bad_check = script_engine(tmp_path, "bad-check", "1.99-mask", "exec sleep 600", check="fail")
    m = publish(bad_check, BASELINE + 1, version="1.99-mask")
    assert install(m)["ok"]
    u = wait_upgrade()
    assert (u["state"], u["error"]) == ("failed", "release_config_check_failed"), u
    # 报的版本和清单不一样
    m = publish(SINGBOX.with_name("mask-tunnel-next"), BASELINE + 1, version="1.99-mask")
    assert install(m)["ok"]
    assert (wait_upgrade()["error"]) == "release_version_mismatch"
    # 版本对、签名对，但自称 sing-box（D95：没打改名补丁的、上游的发布版）：不认
    old_name = script_engine(tmp_path, "old-name", "1.97-mask", "exec sleep 600", program="sing-box")
    m = publish(old_name, BASELINE + 1, version="1.97-mask")
    assert install(m)["ok"]
    assert (wait_upgrade()["error"]) == "release_version_mismatch"
    # 没打补丁的：不带 CAP_NET_ADMIN 用不了预先建好的 TUN
    m = publish(SINGBOX.with_name("mask-tunnel-unpatched"), BASELINE + 1)
    assert install(m)["ok"]
    u = wait_upgrade()
    assert (u["state"], u["error"]) == ("failed", "release_not_patched"), u
    assert current()["version"] == base and current()["bundled"] is True
    assert client_http() == EXIT_MULTI
    # 起来了但不干活（健康检查不过）：切换、发现、换回
    hang = script_engine(tmp_path, "hang", "1.98-mask", "exec sleep 600")
    # 打补丁的检查要它在 TUN 上活过 3 秒：脚本的 run 一直睡着，算"起来了"
    m = publish(hang, BASELINE + 1, version="1.98-mask")
    with uplink_capture() as cap:
        assert install(m)["ok"]
        u = wait_upgrade()
        assert (u["state"], u["error"]) == ("rolled_back", "health_check_failed"), u
        assert "switching" in u["seen"], u
        st = wait_state("protected", timeout=90)
        assert st["engine"]["version"] == base and st["engine"]["bundled"] is True, st
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    assert not (ENGINES / "current").exists()
    assert not list((ENGINES / "releases").iterdir())
    # 换回以后还能正常升级
    m = publish(SINGBOX.with_name("mask-tunnel-next"), BASELINE + 1)
    assert install(m)["ok"] and wait_upgrade()["state"] == "done"


def test_engine_without_required_tags_is_refused(clean, tmp_path):
    """发布流程漏了编译标签（§14.1）：签名、哈希、版本都对，引擎本身也能用（检查配置、运行都交给真的引擎），
    只是 `version` 的 Tags 一行里少了必需的标签（没带 ts_omit_peerapiserver，Taildrop 和 peerapi 又对 tailnet
    开放，D86）、只有一个前后多了字符的近似标签、或者根本没有 Tags 一行：切换之前拒绝（release_missing_tags），
    日志里写着少了哪些。什么都不留下：没有暂存目录、没有新版本目录，current 和装过的最高序号不变，引擎还是同一个
    文件、同一个进程，c2 照常。对照：同样的引擎带齐标签、再多一个，照常装上（多出来的标签不管）"""
    # 先装好一个版本：current、previous、highest 都有值，拒绝以后要一样
    m = publish(SINGBOX.with_name("mask-tunnel-next"), BASELINE + 1)
    assert install(m)["ok"] and wait_upgrade()["state"] == "done"
    wait_state("protected", timeout=60)
    before, pid, exe = current(), privd_status()["engine_pid"], engine_exe()
    links = {n: os.readlink(ENGINES / n) if (ENGINES / n).is_symlink() else None for n in ("current", "previous")}
    highest = (ENGINES / "highest").read_text()
    releases = sorted(p.name for p in (ENGINES / "releases").iterdir())
    plog = RUN_DIR / "privd.log"
    real = SINGBOX
    cases = [
        ("no-peerapi-omit", {"drop": ("ts_omit_peerapiserver",)}, "：ts_omit_peerapiserver\n"),
        ("near-miss", {"drop": ("ts_omit_peerapiserver", "with_wireguard"),
                       "add": ("ts_omit_peerapiserver2", "xwith_wireguard")}, "：with_wireguard,ts_omit_peerapiserver\n"),
        ("no-tags-line", {"no_tags": True}, "（输出里没有 Tags 一行）：with_quic,"),
    ]
    for name, tags, logged in cases:
        eng = script_engine(tmp_path, name, "1.96-mask", f'exec {real} "$@"', **tags)
        m = publish(eng, BASELINE + 2, version="1.96-mask")
        mark = len(plog.read_text())
        assert install(m)["ok"]
        u = wait_upgrade()
        assert (u["state"], u["error"]) == ("failed", "release_missing_tags"), (name, u)
        assert "switching" not in u["seen"], (name, u)
        new_log = plog.read_text()[mark:]
        assert f"新引擎缺少必需的编译标签{logged}" in new_log, (name, new_log[-2000:])
        assert not staging_left(), staging_left()
        assert sorted(p.name for p in (ENGINES / "releases").iterdir()) == releases
        assert {n: os.readlink(ENGINES / n) if (ENGINES / n).is_symlink() else None
                for n in ("current", "previous")} == links
        assert (ENGINES / "highest").read_text() == highest
        assert current() == before and privd_status()["engine_pid"] == pid and engine_exe() == exe
        assert privd_status()["state"] == "protected"
        assert client_http() == EXIT_MULTI
    # 对照：同一个"引擎"带齐标签、再多一个（超集），装上、切过去、能用
    eng = script_engine(tmp_path, "superset", "1.96-mask", f'exec {real} "$@"', add=("with_naive_outbound",))
    m = publish(eng, BASELINE + 2, version="1.96-mask")
    assert install(m)["ok"]
    u = wait_upgrade()
    assert u["state"] == "done", u
    wait_state("protected", timeout=60)
    assert current()["version"] == "1.96-mask" and (ENGINES / "highest").read_text().strip() == str(BASELINE + 2)
    assert client_http() == EXIT_MULTI


def test_hostile_release_server(clean):
    """超大的文件、一直不发完的服务器、跳到别的主机：都拒绝，引擎不变"""
    nxt = SINGBOX.with_name("mask-tunnel-next")
    # 跳到别的主机（哪怕是 https）
    publish(nxt, BASELINE + 1)
    (RELEASE / "REDIRECT").write_text("https://other.site.test/release/")
    r = check()
    assert (r["ok"], r.get("error")) == (False, "release_redirect_refused"), r
    (RELEASE / "REDIRECT").unlink()
    # 一直不发完：头 20 秒以后平均速度太低就放弃
    m = publish(nxt, BASELINE + 1)
    (RELEASE / "STALL").write_text("")
    t = time.monotonic()
    assert install(m)["ok"]
    u = wait_upgrade(timeout=120)
    assert (u["state"], u["error"]) == ("failed", "release_too_slow"), u
    assert time.monotonic() - t < 60
    (RELEASE / "STALL").unlink()
    assert current()["bundled"] is True
    assert client_http() == EXIT_MULTI


def staging_left() -> list[str]:
    return [str(p) for p in ENGINES.rglob(".staging-*")] if ENGINES.exists() else []


def test_download_cut_off_midway(clean):
    """发布服务器发了一半就断开（响应头里是完整的大小）：安装失败，状态里只有码，暂存目录不留，引擎不变"""
    nxt = SINGBOX.with_name("mask-tunnel-next")
    m = publish(nxt, BASELINE + 1)
    (RELEASE / "TRUNCATE").write_text("")
    before = current()
    pid = privd_status()["engine_pid"]
    assert install(m)["ok"]
    u = wait_upgrade(timeout=120)
    assert (u["state"], u["error"]) == ("failed", "release_fetch_failed"), u
    assert "downloading" in u["seen"], u
    assert not staging_left(), staging_left()
    assert current() == before and privd_status()["engine_pid"] == pid
    assert client_http() == EXIT_MULTI
    (RELEASE / "TRUNCATE").unlink()


def test_expired_manifest_refused_once_the_clock_is_synced(clean):
    """清单带了有效期（expires_at）而且已经过期：时钟经隧道对上时拒绝（release_expired）；时钟开机以来没对上
    （不可信）时不查，照常可以检查（§14.1）"""
    from test_time import OFFSET, reset_hosts, sync, unsynced, wait_synced

    nxt = SINGBOX.with_name("mask-tunnel-next")
    publish(nxt, BASELINE + 1, expires_at=int(time.time()) - 3600)
    assert privd_status()["clock"]["state"] == "synced"
    r = check()
    assert (r["ok"], r.get("error")) == (False, "release_expired"), r
    try:
        # 对时主机都连不上、时钟被改了 10 分钟：privd 回到"未校准"，对时失败
        unsynced(10 * 60_000)
        r = check()
        assert r["ok"] and r["engine_check"]["available"]["counter"] == BASELINE + 1, r
    finally:
        reset_hosts()
        OFFSET.unlink(missing_ok=True)
        sync()
        wait_synced(60)
    r = check()
    assert (r["ok"], r.get("error")) == (False, "release_expired"), r
    # 没过期的照常
    publish(nxt, BASELINE + 1, expires_at=int(time.time()) + 3600)
    r = check()
    assert r["ok"] and r["engine_check"]["available"]["counter"] == BASELINE + 1, r


@pytest.mark.parametrize("step", ["downloaded", "staged", "engine_started", "health_ok", "activated"])
def test_privd_killed_at_any_step_leaves_a_working_engine(clean, step):
    """安装的每一步都可能断电：privd 在这一步被杀掉（测试构建的钩子），重启以后引擎能用、上联口没有泄漏；
    切换完成（activated）之前死的用原来的引擎，之后的用新引擎；写了一半的东西被收拾掉，之后还能再装"""
    nxt = SINGBOX.with_name("mask-tunnel-next")
    m = publish(nxt, BASELINE + 1)
    (RUN_DIR / "privd" / "test-crash-at").write_text(step)
    with uplink_capture() as cap:
        assert install(m)["ok"]
        assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=180), "privd 没有在这一步停下"
        (RUN_DIR / "privd" / "test-crash-at").unlink()
        sim("start-privd")
        st = wait_state("protected", timeout=90)
        assert client_http() == EXIT_MULTI
    assert_no_leak(cap)
    new = step == "activated"
    assert (st["engine"]["version"] == m["version"]) is new, (step, st["engine"])
    assert not list(ENGINES.glob(".staging-*"))
    if not new:
        assert install(m)["ok"] and wait_upgrade()["state"] == "done"
        assert current()["version"] == m["version"]


def test_wipe_keeps_the_engine_and_the_counter(clean):
    """紧急清除不删升级装的引擎和装过的最高序号（D84：它们不是用户的数据；新引擎是安全修复，序号是防降级的底线）"""
    nxt = SINGBOX.with_name("mask-tunnel-next")
    m = publish(nxt, BASELINE + 2)
    assert install(m)["ok"] and wait_upgrade()["state"] == "done"
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert privd_status()["state"] == "unconfigured"
    assert wait_until(lambda: (RUN_DIR / "privweb" / "cert.pem").exists(), timeout=10)
    sim("first-boot")
    wait_state("protected", timeout=90)
    assert current()["version"] == m["version"]
    publish(nxt, BASELINE + 1)
    assert check().get("error") == "release_older"


def test_engine_files_never_run_as_root(clean, tmp_path):
    """引擎文件从不以 root 运行（§14.1 第 3 步、D84）：发布的"引擎"是个记下自己身份的脚本。安装时 privd 问它的版本、
    让它检查现在的配置、在检查用的 TUN 上试运行，切换以后监管它运行，之后平常的配置事务再让它检查：
    每一次都是引擎用户、没有别的组、没有任何 capabilities、带 no_new_privs（监管着的运行也一样）"""
    shutil.rmtree(CALLS, ignore_errors=True)
    rec = recording_engine(tmp_path / "recording", "1.97-mask")
    m = publish(rec, BASELINE + 1, version="1.97-mask")
    assert install(m)["ok"]
    u = wait_upgrade()
    assert u["state"] == "done", u
    wait_state("protected", timeout=60)
    n = len(calls())
    ctl("apply", str(SIM_DIR / "model.json"))
    wait_state("protected", timeout=60)
    assert client_http() == EXIT_MULTI
    recs = calls()
    kinds = [r["call"] for r in recs]
    assert {"version", "check", "run"} <= set(kinds), kinds
    assert "check" in kinds[n:], f"配置事务没有让新引擎检查：{kinds}"
    assert any(r["call"] == "run" and "engine-probe" in r["cfg"] for r in recs), recs
    assert any(r["call"] == "run" and r["cfg"].endswith("/engine.json") for r in recs), "监管着的运行也记下来了"
    for r in recs:
        assert_unprivileged(r)


def test_bundled_engine_never_runs_as_root(clean):
    """固件自带的引擎也一样：privd 启动时问它的版本、解锁后检查配置、平常的配置事务再检查，
    都是引擎用户、没有别的组、没有任何 capabilities（自带的引擎包一层记录身份的脚本再交给 privd）"""
    assert current()["bundled"] is True
    shutil.rmtree(CALLS, ignore_errors=True)
    wrap_dir = RUN_DIR / "engine-wrap"
    wrap_dir.mkdir(exist_ok=True)
    wrap_dir.chmod(0o755)
    wrap = recording_engine(wrap_dir / "mask-tunnel")
    try:
        restart_privd(env={"SINGBOX": str(wrap)})
        # 版本是以引擎用户问到的
        assert current()["version"] == engine_version(SINGBOX)
        n = len(calls())
        ctl("apply", str(SIM_DIR / "model.json"))
        wait_state("protected", timeout=60)
        assert client_http() == EXIT_MULTI
        recs = calls()
        kinds = [r["call"] for r in recs]
        assert kinds[0] == "version" and "check" in kinds[1:n] and "run" in kinds, kinds
        assert "check" in kinds[n:], f"配置事务没有让引擎检查：{kinds}"
        for r in recs:
            assert_unprivileged(r)
    finally:
        restart_privd()
        shutil.rmtree(wrap_dir, ignore_errors=True)
        shutil.rmtree(CALLS, ignore_errors=True)


def test_install_refuses_bad_input(clean):
    """安装请求里的版本号不合格（空的、太长、有不该有的字符）、序号是 0：直接拒绝，状态里什么都不放"""
    before = privd_status().get("engine_upgrade")
    for v, c in [("", "11"), ("1" * 65, "11"), ("<b>1</b>", "11"), ("1.0 beta", "11"), ("1.12.0", "0")]:
        r = ctl("engine-install", v, c, check=False)
        assert (r.get("ok"), r.get("error")) == (False, "bad_request"), (v, c, r)
    assert privd_status().get("engine_upgrade") == before


def test_switch_back_during_emergency_uses_the_old_engine(clean, tmp_path):
    """新版本健康检查没过、正要换回原来的引擎时进了紧急状态（事务开不了）：内存里照样指回原来的引擎文件，
    新版本删掉；恢复以后引擎用原来的文件运行（不会去找已经删掉的新文件）"""
    base = current()
    hold_at_switch_back(tmp_path)
    ns("router", "nft", "add", "table", "inet", "evil", check=True)
    try:
        wait_state("emergency", timeout=10)
        HOLD.unlink()
        u = wait_upgrade()
        assert (u["state"], u["error"]) == ("rolled_back", "health_check_failed"), u
        assert not list((ENGINES / "releases").iterdir())
    finally:
        HOLD.unlink(missing_ok=True)
        ns("router", "nft", "delete", "table", "inet", "evil")
    assert ctl("recover")["ok"] is True
    st = wait_state("protected", timeout=90)
    assert st["engine"] == base, st["engine"]
    assert engine_exe() == os.path.realpath(SINGBOX)
    assert client_http() == EXIT_MULTI


def test_wipe_during_switching_then_setup_uses_the_old_engine(clean, tmp_path):
    """切换到一半（新版本健康检查没过、正要换回）时紧急清除，不重启 privd 重新设置：引擎用原来的文件运行"""
    base = current()
    hold_at_switch_back(tmp_path)
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert privd_status()["state"] == "unconfigured"
    HOLD.unlink()
    u = wait_upgrade()
    assert (u["state"], u["error"]) == ("rolled_back", "health_check_failed"), u
    assert not list((ENGINES / "releases").iterdir())
    assert wait_until(lambda: (RUN_DIR / "privweb" / "cert.pem").exists(), timeout=10)
    sim("first-boot")
    st = wait_state("protected", timeout=90)
    assert st["engine"] == base, st["engine"]
    assert engine_exe() == os.path.realpath(SINGBOX)
    assert client_http() == EXIT_MULTI
