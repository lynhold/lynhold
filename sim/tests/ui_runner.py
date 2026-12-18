"""跑 ui_e2e.js 里的一个流程，替它做浏览器以外的事，再检查每个流程都要满足的几条（R3b）。
模拟环境（test_ui_e2e.py）和虚拟机（firmware/qemu/tests/test_vm.py）共用。

每个流程都检查：
- 页面只请求 https://10.88.1.1/ 自己，而且地址里没有查询串和片段（会话、密码、节点不会出现在 URL 里）；
- 没有一个 CSP 违规，没有脚本错误；
- localStorage、sessionStorage、IndexedDB、Cache Storage 都是空的，没有 service worker，脚本读不到 Cookie。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
NODE = os.environ.get("NODE") or shutil.which("node")
NODE_PATH = os.environ.get("NODE_PATH", "/opt/node22/lib/node_modules")
CHROMIUM = os.environ.get("CHROMIUM", "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome")
HAVE = bool(NODE) and (Path(NODE_PATH) / "playwright").exists()
# 自己的请求：页面、前端的文件、API、图标，和"系统"页打开的许可声明（D94）
OWN = re.compile(r"^(GET|POST) https://10\.88\.1\.1/(assets/[A-Za-z0-9._-]+|api/[a-z_]+|favicon\.ico|licenses\.txt)?$")


def run_flow(flow: str, host, env: dict, timeout: float = 420) -> dict:
    """host：一个对象，方法名就是浏览器那边会要的命令（见 ui_e2e.js 的 host(...)），结束时调它的 finish()。
    env：传给 ui_e2e.js 的环境变量（密码、语言、截图目录、要粘贴的链接……）"""
    env = {"NODE_PATH": NODE_PATH, "HOME": "/tmp", "PATH": os.environ["PATH"], **env}
    if Path(CHROMIUM).exists():
        env["CHROMIUM"] = CHROMIUM
    p = subprocess.Popen(["ip", "netns", "exec", "ms-client", "env", *[f"{k}={v}" for k, v in env.items()],
                          NODE, str(HERE / "ui_e2e.js"), flow],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    killer = threading.Timer(timeout, p.kill)
    killer.start()
    result, log = None, []
    try:
        assert p.stdout is not None and p.stdin is not None
        for line in p.stdout:
            if line.startswith("@@HOST "):
                req = json.loads(line[7:])
                try:
                    res = getattr(host, req["cmd"])(*req["args"])
                except Exception as e:  # noqa: BLE001  告诉浏览器那边，它会失败并截图
                    res = {"__error": repr(e)}
                p.stdin.write(json.dumps(res) + "\n")
                p.stdin.flush()
            elif line.startswith("@@RESULT "):
                result = json.loads(line[9:])
            else:
                log.append(line)
        p.wait(timeout=30)
    finally:
        killer.cancel()
        host.finish()
    assert result is not None, "浏览器那边没有结果（超时？）\n" + "".join(log[-50:])
    assert "error" not in result, result["error"] + "\n" + "".join(log[-30:]) + f"\n截图：{result['shots'][-2:]}"
    check_common(result)
    return result


def check_common(r: dict) -> None:
    others = [u for u in r["requests"] if not OWN.match(u)]
    assert not others, f"请求了别的来源、或者地址里带了查询串：{others}"
    assert set(r["urls"]) <= {"https://10.88.1.1/"}, f"地址栏里出现过别的：{set(r['urls'])}"
    assert r["csp"] == [], f"CSP 违规：{r['csp']}"
    bad = [c for c in r["console"] if c.startswith("pageerror") or (
        c.startswith("error") and "Failed to load resource" not in c and "ERR_CONNECTION_REFUSED" not in c)]
    assert not bad, f"控制台错误：{bad}"
    assert r["storage"], "没看过存储"
    for s in r["storage"]:
        empty = (s["local"], s["session"], s["idb"], s["caches"], s["workers"], s["cookie"])
        assert empty == ([], [], [], [], 0, ""), f"浏览器存储里有东西（{s['label']}）：{s}"
        assert s["url"] == "https://10.88.1.1/", s
