"""登录和会话（DESIGN.md §12.3、§11.1、§11.7，路线图 R2）。

privweb（R3，还没写）是一个无特权的进程（uid 1007），只把浏览器的请求转给 privd 的 unix socket。
这里以它的身份直接连 socket：
- socket 是 root:1007 0660，privd 每个连接都认对端的 uid；别的 uid 一律拒绝；
- 没登录只能查公开的状态、初始化、登录、解锁；其余要会话；audit、engine 只有 root 能用；
- 会话只在内存里、只存令牌的哈希，有空闲超时、最长寿命、个数上限；锁定、清除、换口令、紧急断网都让它作废；
- 口令检查共用一个限速器：失败后延迟回复，连续失败时翻倍，成功一次复位。
"""

import hashlib
import json
import os
import stat
import subprocess
import time

import pytest

from conftest import (
    EXIT_MULTI, RUN_DIR, SIM_DIR, SIM_PASSWORD, ctl, ns, pid_alive, privd_status, sim, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

SOCK = RUN_DIR / "privd.sock"
WEB_UID = 1007
AUTH_DELAY = 0.2  # sim.sh 的 AUTH_DELAY_MS

# 以某个用户的身份连 socket，发一行请求，读一行回复。连不上时回 {"connect_error": errno}
CLIENT = r"""
import json, socket, sys
req = sys.stdin.read()
s = socket.socket(socket.AF_UNIX)
s.settimeout(120)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print(json.dumps({"connect_error": e.errno}))
    sys.exit(0)
try:
    s.sendall(req.encode() + b"\n")
except (BrokenPipeError, ConnectionResetError):
    pass  # 不认识的 uid：privd 不读请求，直接回 forbidden 就关掉（不让它占住 accept），回复已经在缓冲区里
buf = b""
while not buf.endswith(b"\n"):
    c = s.recv(65536)
    if not c:
        break
    buf += c
print(buf.decode())
"""


def web(req: dict, session: str | None = None, uid: int = WEB_UID, groups: str | None = None) -> dict:
    """以 privweb（或别的 uid）的身份发一个请求。"""
    if session is not None:
        req = {**req, "session": session}
    grp = [f"--groups={groups}"] if groups else ["--clear-groups"]
    r = subprocess.run(["setpriv", f"--reuid={uid}", f"--regid={uid}", *grp, "python3", "-I", "-c", CLIENT, str(SOCK)],
                       input=json.dumps(req), capture_output=True, text=True, timeout=150)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def login(password: str = SIM_PASSWORD) -> str:
    r = web({"cmd": "login", "password": password})
    assert r["ok"] and len(r["session"]) == 64, r
    return r["session"]


def timed(fn):
    t0 = time.monotonic()
    out = fn()
    return out, time.monotonic() - t0


SESSION_ONLY = [
    {"cmd": "view"},
    {"cmd": "node_rename", "id": "vpsa", "name": "x"},
    {"cmd": "node_delete", "id": "vpsa"},
    {"cmd": "group_rename", "id": "g-entry", "name": "x"},
    {"cmd": "group_delete", "id": "g-entry"},
    {"cmd": "group_select", "id": "g-entry", "node": "vpsa"},
    {"cmd": "group_select", "id": "g-entry"},
    {"cmd": "wifi_set", "ssid": "x", "password": "12345678"},
    {"cmd": "wifi_set", "country": "DE"},
    {"cmd": "wifi_join"},
    {"cmd": "chain_put", "name": "x", "hops": ["g-entry"]},
    {"cmd": "chain_delete", "id": "c1"},
    {"cmd": "switch_line", "chain": "c1"},
    {"cmd": "lockdown", "on": True},
    {"cmd": "recover"},
    {"cmd": "lock"},
    {"cmd": "logout"},
    {"cmd": "wipe"},
    {"cmd": "wipe", "password": SIM_PASSWORD},
    {"cmd": "rekey", "password": SIM_PASSWORD, "new_password": SIM_PASSWORD, "method": "device"},
    {"cmd": "duress_set", "password": SIM_PASSWORD, "duress": "another-password"},
    {"cmd": "duress_clear", "password": SIM_PASSWORD},
    {"cmd": "import", "input": "ss://x@1.2.3.4:1", "apply": True},
    {"cmd": "update_subscription", "id": "sub-1"},
    {"cmd": "set_uplink", "addr": {"mode": "dhcp"}},
    {"cmd": "set_auto_update", "security": True},
    {"cmd": "backup_export", "password": SIM_PASSWORD},
    {"cmd": "backup_restore", "data": "", "password": SIM_PASSWORD},
]
# 整份配置（读、换掉）也只有 root：界面用 view 和窄修改。立即检查更新（D97）也只有 root
ROOT_ONLY = [{"cmd": "audit", "paused": True}, {"cmd": "engine", "action": "stop"}, {"cmd": "model"},
             {"cmd": "apply", "model": json.loads((SIM_DIR / "model.json").read_text())}, {"cmd": "update_check"}]


def test_socket_is_root_and_privweb_only():
    """socket 是 root:privweb 0660；别的 uid 连不上；就算借了 privweb 的组连上了，privd 认出 uid 不对也拒绝。"""
    st = os.stat(SOCK)
    assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (0o660, 0, WEB_UID), oct(st.st_mode)
    assert web({"cmd": "status"}, uid=1005) == {"connect_error": 13}, "没有组权限：连都连不上"
    r = web({"cmd": "status"}, uid=1005, groups=str(WEB_UID))
    assert r == {"ok": False, "error": "forbidden"}, r
    r = web({"cmd": "login", "password": SIM_PASSWORD}, uid=1005, groups=str(WEB_UID))
    assert r["error"] == "forbidden" and "session" not in r


def test_without_session_only_the_public_set():
    """没登录：status 只给公开的部分；init、login、unlock 可以；其余一律 auth_required；
    audit、engine 永远 forbidden。带一个不认识的令牌和没带一样。"""
    r = web({"cmd": "status"})
    assert r["ok"] and "status" not in r, r
    pub = r["public_status"]
    assert set(pub) == {"state", "reason", "initialized", "unlock_method", "uplink_up", "bootstrap", "locked", "language",
                        "device_unlock_available", "device_unlock_reason", "device_key_remaining"}, pub
    # 设备绑定能不能用、为什么不能用、上次清除有没有删掉设备密钥：向导要在登录之前就知道（D81）
    assert (pub["device_unlock_available"], pub["device_unlock_reason"], pub["device_key_remaining"]) == (True, "", False)
    assert (pub["state"], pub["initialized"], pub["unlock_method"]) == ("protected", True, "passphrase")
    assert EXIT_MULTI not in json.dumps(r) and "c2" not in json.dumps(r), "公开的状态里没有出口 IP、线路"
    for bogus in (None, "0" * 64, "zz", login()[::-1]):
        for req in SESSION_ONLY:
            got = web(req, session=bogus)
            assert got == {"ok": False, "error": "auth_required"}, (req["cmd"], bogus, got)
        for req in ROOT_ONLY:
            assert web(req, session=bogus) == {"ok": False, "error": "forbidden"}, req
    assert privd_status()["state"] == "protected" and not privd_status()["audit_paused"]
    # 已经初始化：web 上的 init 不能重来一遍
    r = web({"cmd": "init", "method": "device", "password": "another-password"})
    assert r["error"] == "already_initialized" and "session" not in r and "status" not in r, r


def test_login_gives_full_access_but_never_root_only():
    s = login()
    r = web({"cmd": "status"}, session=s)
    assert r["status"]["exit_ip"] == EXIT_MULTI and "public_status" not in r, r
    assert web({"cmd": "view"}, session=s)["view"]["active_chain"] == "c2"
    assert web({"cmd": "switch_line", "chain": "c1"}, session=s)["ok"] is True
    assert web({"cmd": "switch_line", "chain": "c2"}, session=s)["ok"] is True
    for req in ROOT_ONLY:
        assert web(req, session=s) == {"ok": False, "error": "forbidden"}, req
    assert not privd_status()["audit_paused"]
    assert ctl("model")["model"]["exit_mode"]["active"] == "c2", "root 照样能读整份配置"
    # 登录失败：一样的错误码，不给会话
    r = web({"cmd": "login", "password": "wrong-password"})
    assert (r["ok"], r["error"]) == (False, "auth_failed") and "session" not in r, r
    # 已经解锁时用 unlock 也要口令对才给会话（不能拿 unlock 绕过登录）
    r = web({"cmd": "unlock", "password": "wrong-password"})
    assert r["error"] == "auth_failed" and "session" not in r, r
    r = web({"cmd": "unlock", "password": SIM_PASSWORD})
    assert r["ok"] and len(r["session"]) == 64 and "status" not in r
    # 登出
    assert web({"cmd": "logout"}, session=s)["ok"] is True
    assert web({"cmd": "view"}, session=s)["error"] == "auth_required"
    assert web({"cmd": "logout"}, session=s)["error"] == "auth_required"


def test_failed_checks_slow_down_and_reset():
    """口令检查共用一个限速器：失败后延迟 1、2、4、8、16 倍基础延迟（模拟环境 0.2 秒），封顶；
    解锁、登录、带口令的清除、换口令都算；成功一次就复位。没有硬锁定：封顶之后照样能登录。"""
    login()  # 从复位的状态开始
    wrong = {"cmd": "login", "password": "wrong-password"}
    times = [timed(lambda: web(wrong))[1] for _ in range(3)]
    for k, t in enumerate(times):
        assert AUTH_DELAY * 2 ** k <= t < AUTH_DELAY * 2 ** k + 1.0, times
    # 别的口令检查用同一个限速器：接着翻倍
    _, t = timed(lambda: ctl("wipe", check=False, input="wrong-password\n"))
    assert AUTH_DELAY * 8 <= t, t
    _, t = timed(lambda: web({"cmd": "unlock", "password": "wrong-password"}))
    assert AUTH_DELAY * 16 <= t < AUTH_DELAY * 16 + 1.0, t
    _, t = timed(lambda: web(wrong))
    assert AUTH_DELAY * 16 <= t < AUTH_DELAY * 16 + 1.0, f"封顶在 16 倍：{t}"
    _, t = timed(login)
    assert t < 1.0, f"口令对的时候不等：{t}"
    _, t = timed(lambda: web(wrong))
    assert t < AUTH_DELAY * 2, f"成功一次就复位：{t}"
    login()


def test_at_most_eight_sessions():
    tokens = [login() for _ in range(9)]
    assert web({"cmd": "view"}, session=tokens[0])["error"] == "auth_required", "最老的被挤掉"
    for t in tokens[1:]:
        assert web({"cmd": "view"}, session=t)["ok"] is True


def test_lock_rekey_emergency_drop_all_sessions():
    a, b = login(), login()
    # 锁定（经 web）：两个会话都作废；解锁换一个新的
    assert web({"cmd": "lock"}, session=a)["ok"] is True
    assert web({"cmd": "view"}, session=b)["error"] == "auth_required"
    pub = web({"cmd": "status"})["public_status"]
    assert pub["state"] == "locked", pub
    c = web({"cmd": "unlock", "password": SIM_PASSWORD})["session"]
    wait_state("protected", timeout=60)
    assert web({"cmd": "view"}, session=c)["ok"] is True
    # 换口令（root）：作废
    ctl("rekey", "passphrase", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert web({"cmd": "view"}, session=c)["error"] == "auth_required"
    # 换口令（web，带会话也还要旧口令）
    d = login()
    r = web({"cmd": "rekey", "password": "wrong-password", "new_password": SIM_PASSWORD, "method": "passphrase"},
            session=d)
    assert r["error"] == "auth_failed"
    assert web({"cmd": "view"}, session=d)["ok"] is True, "换口令失败不影响会话"
    assert web({"cmd": "rekey", "password": SIM_PASSWORD, "new_password": SIM_PASSWORD, "method": "passphrase"},
               session=d)["ok"] is True
    assert web({"cmd": "view"}, session=d)["error"] == "auth_required"
    # 紧急断网：作废
    e = login()
    ns("router", "nft", "add", "table", "inet", "evil", check=True)
    try:
        wait_state("emergency", timeout=10)
        assert web({"cmd": "view"}, session=e)["error"] == "auth_required"
    finally:
        ns("router", "nft", "delete", "table", "inet", "evil")
    f = login()
    assert web({"cmd": "recover"}, session=f)["ok"] is True
    wait_state("protected", timeout=60)


def test_logged_in_wipe_needs_no_password_then_init_returns_session():
    """已经登录：紧急清除不要口令（界面上"按住 3 秒"）；会话随之作废。root 没有会话时照样要口令。
    之后首次启动向导里的 init 经 web 就能做，成功时给一个会话，接着往下走。"""
    s = login()
    r = web({"cmd": "wipe"}, session=s)
    assert r["ok"] is True, r
    pub = web({"cmd": "status"})["public_status"]
    assert (pub["state"], pub["initialized"]) == ("unconfigured", False), pub
    assert web({"cmd": "view"}, session=s)["error"] == "auth_required"
    r = web({"cmd": "init", "method": "passphrase", "password": SIM_PASSWORD})
    assert r["ok"] and len(r["session"]) == 64, r
    assert web({"cmd": "status"}, session=r["session"])["status"]["state"] == "unconfigured"
    # root 的 ctl 没有会话时，清除照样要口令
    assert ctl("wipe", check=False, input="wrong-password\n")["error"] == "auth_failed"
    # root 带着会话（PRIVD_SESSION）时也不要口令
    s2 = login()
    out = sim("ctl", "wipe", env={"PRIVD_SESSION": s2}, check=False, input="")
    assert json.loads(out.stdout)["ok"] is True, out.stdout + out.stderr
    assert privd_status()["unlock_method"] is None


def test_sessions_expire():
    """空闲超时和最长寿命（这里把 privd 重启成 2 秒和 5 秒；真机默认 30 分钟和 12 小时）。privd 重启后
    所有会话都没了。"""
    def restart(**env) -> None:
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
        assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
        sim("start-privd", env=env)

    old = login()
    restart(SESSION_IDLE_SECS="2", SESSION_MAX_SECS="5")
    try:
        assert web({"cmd": "view"}, session=old)["error"] == "auth_required", "privd 重启后旧会话没了"
        s = login()
        time.sleep(2.5)
        assert web({"cmd": "view"}, session=s)["error"] == "auth_required", "空闲超过 2 秒"
        s = login()
        t0 = time.monotonic()
        while time.monotonic() - t0 < 4:
            assert web({"cmd": "view"}, session=s)["ok"] is True, "一直在用"
            time.sleep(1)
        time.sleep(max(0.0, 5.5 - (time.monotonic() - t0)))
        assert web({"cmd": "view"}, session=s)["error"] == "auth_required", "最长 5 秒，再怎么用也到期"
    finally:
        restart()


def test_tokens_are_never_stored():
    """令牌和它的哈希都不出现在存储（state 目录）和运行目录里（包括日志）。"""
    tokens = [login() for _ in range(3)]
    for t in tokens:
        web({"cmd": "view"}, session=t)
    needles = []
    for t in tokens:
        h = hashlib.sha256(t.encode())
        needles += [t.encode(), h.hexdigest().encode(), h.digest()]
    hits = []
    for path in RUN_DIR.rglob("*"):
        if path.is_file() and not path.is_symlink() and path.suffix != ".pcap":
            try:
                data = path.read_bytes()
            except OSError:
                continue
            hits += [str(path) for n in needles if n in data]
    assert not hits, f"令牌出现在：{sorted(set(hits))}"
