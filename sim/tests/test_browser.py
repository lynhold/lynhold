"""在真的浏览器里用开发用的调试页面（/dev.html，DESIGN.md §12.1、§12.2，路线图 R3a）：无头的 Chromium
（Playwright），在手机的命名空间里打开 https://10.88.1.1/dev.html，经页面初始化、登出、登录、读视图。
正式的界面（web/，R3b）在 test_ui_e2e.py 里测。

检查：页面不请求任何别的来源；没有一个 CSP 违规（对照：页面里故意往别的地址发一个 fetch，被 CSP 挡住、记一次违规）；
会话 Cookie 是 HttpOnly、Secure、SameSite=Strict、不过期，document.cookie 看不到它。

需要 Playwright（Node 版）和它的 Chromium；没有就跳过（CHROMIUM 可以指定可执行文件）。
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import SIM_PASSWORD, ctl, privd_status
from test_privweb import fingerprint

pytestmark = pytest.mark.usefixtures("healthy")

HERE = Path(__file__).resolve().parent
NODE = os.environ.get("NODE") or shutil.which("node")
NODE_PATH = os.environ.get("NODE_PATH", "/opt/node22/lib/node_modules")
CHROMIUM = os.environ.get("CHROMIUM", "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome")
HAVE = NODE and (Path(NODE_PATH) / "playwright").exists()


@pytest.mark.skipif(not HAVE, reason="没有 Playwright（Node 版）")
def test_built_in_page_in_a_real_browser():
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert privd_status()["unlock_method"] is None
    env = {"NODE_PATH": NODE_PATH, "HOME": "/tmp", "PASSWORD": SIM_PASSWORD, "PATH": os.environ["PATH"]}
    if Path(CHROMIUM).exists():
        env["CHROMIUM"] = CHROMIUM
    r = subprocess.run(["ip", "netns", "exec", "ms-client", "env", *[f"{k}={v}" for k, v in env.items()],
                        NODE, str(HERE / "browser_check.js")], capture_output=True, text=True, timeout=180)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    assert lines, r.stdout + r.stderr
    out = json.loads(lines[-1])
    assert "error" not in out, out["error"]
    assert out["title"] == "路由器"
    others = [u for u in out["requests"] if not u.startswith("https://10.88.1.1/")]
    assert not others, f"请求了别的来源：{others}"
    assert out["csp"] == [], f"CSP 违规：{out['csp']}"
    # 控制台里的错误（故意的那个跨站 fetch 之前）：只允许接口回 401 这类"加载失败"的提示
    bad = [c for c in out["console_before_probe"]
           if c.startswith(("error", "pageerror")) and "Failed to load resource" not in c]
    assert not bad, bad
    assert out["init"]["ok"] is True and out["logout"]["ok"] is True and out["login"]["ok"] is True, out
    sid = [c for c in out["cookies"] if c["name"] == "__Host-sid"]
    assert sid and sid[0]["httpOnly"] and sid[0]["secure"] and sid[0]["sameSite"] == "Strict", out["cookies"]
    assert sid[0]["expires"] == -1, "会话 Cookie 不过期（关浏览器就没了）"
    assert out["document_cookie"] == "" and out["document_cookie_after_login"] == "", "脚本读不到会话 Cookie"
    assert out["cookies_after_logout"] == 0
    assert out["view"]["ok"] is True and out["view"]["view"]["configured"] is False
    assert out["fingerprint"].replace(":", "").lower() == fingerprint()
    # 对照：故意往别的来源发的 fetch 被挡住，记下一次违规
    assert out["cross_fetch"] == "blocked" and any("connect-src" in v for v in out["csp_after"]), out["csp_after"]
