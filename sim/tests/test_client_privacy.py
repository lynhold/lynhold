"""客户端自己的加密 DNS 和 WebRTC（DESIGN.md §15、§16.1"v0.1 验收"）：

- 客户端自己的 DoH / DoT 走隧道：手机绕开路由器的 DNS，直接问 9.9.9.9 的 DoT（TCP 853）、DoH（HTTPS 443），
  DNS 服务器看到的来源是出口，上联口上只有发往入口的包。
- WebRTC 只出现出口 IP：真的 Chromium 在手机上收集 ICE 候选，STUN 服务器（模拟网站的 UDP 3478，`fakenet.py --stun`）
  回的映射地址是出口；没有一个候选带家庭公网 IP 或路由器上联口的地址。四条线路各测一次（Shadowsocks 单跳、
  多跳，REALITY，Hysteria2）：WebRTC 的 UDP 要能经每一种线路出去（§9）。

每个测试都在 ISP 一侧抓包，上联口出现白名单以外的包就失败。这些只在模拟环境里测，虚拟机里没有对应的测试。
"""

import json
import os
import re
from pathlib import Path

import pytest

from conftest import (
    EXIT_MULTI, EXIT_SINGLE, HOME_PUBLIC, RUN_DIR, SIM_DIR, WEB, assert_no_leak, ns, sim, uplink_capture,
    wait_until, client_http,
)
from test_browser import CHROMIUM, HAVE, NODE, NODE_PATH
from test_lines import HY2, REALITY

pytestmark = pytest.mark.usefixtures("healthy")

HERE = Path(__file__).resolve().parent
DNS = "9.9.9.9"
CA = SIM_DIR / "conf" / "certs" / "ca.crt"
ROUTER_UPLINK = "192.168.1.50"
# 手机命名空间里不该有宿主机的代理设置：curl 的 DoH 请求不看 --noproxy，有 https_proxy 就去连宿主机的代理
NO_PROXY_ENV = ["env", "-u", "http_proxy", "-u", "https_proxy", "-u", "HTTP_PROXY", "-u", "HTTPS_PROXY",
                "-u", "all_proxy", "-u", "ALL_PROXY"]


def _new_lines(path: Path, before: int) -> list[str]:
    return path.read_text().splitlines()[before:] if path.exists() else []


def _count(path: Path) -> int:
    return len(path.read_text().splitlines()) if path.exists() else 0


def test_client_dot_goes_through_the_tunnel():
    """客户端自己的 DoT（TCP 853，按证书核对 9.9.9.9）：查得到真实地址，DNS 服务器看到的来源是出口 VPS-B；
    按查到的真实地址访问网站同样从出口出去。上联口上只有发往入口的包。"""
    log = RUN_DIR / "doh.log"
    before = _count(log)
    with uplink_capture() as cap:
        r = ns("client", "dig", "+short", "+time=5", "+tries=1", "+tls", f"+tls-ca={CA}", f"+tls-hostname={DNS}",
               f"@{DNS}", "www.site.test", timeout=20)
        assert r.stdout.split() == [WEB], r.stdout + r.stderr
        assert client_http(WEB) == EXIT_MULTI
    assert_no_leak(cap)
    lines = [ln.split() for ln in _new_lines(log, before) if ln.startswith("dot ")]
    assert lines, "DoT 服务器没有收到查询"
    assert {ln[2] for ln in lines} == {EXIT_MULTI}, lines
    assert {ln[3] for ln in lines} == {"www.site.test"}, lines


def test_client_doh_goes_through_the_tunnel():
    """客户端自己的 DoH（curl --doh-url，按证书核对 9.9.9.9）：DoH 服务器看到的来源是出口 VPS-B，
    按 DoH 查到的地址访问网站，网站看到的也是出口。上联口上只有发往入口的包。"""
    log = RUN_DIR / "doh.log"
    before = _count(log)
    with uplink_capture() as cap:
        r = ns("client", *NO_PROXY_ENV, "curl", "-sS", "-m", "15", "--cacert", str(CA),
               "--doh-url", f"https://{DNS}/dns-query", "http://www.site.test/", timeout=25)
        assert r.returncode == 0 and r.stdout.strip() == EXIT_MULTI, r.stdout + r.stderr
    assert_no_leak(cap)
    lines = [ln.split() for ln in _new_lines(log, before) if ln.startswith("doh ")]
    assert any(ln[3] == "www.site.test" for ln in lines), lines
    assert {ln[2] for ln in lines} == {EXIT_MULTI}, lines


def _gather(stun_urls: list[str]) -> dict:
    env = {"NODE_PATH": NODE_PATH, "HOME": "/tmp", "PATH": os.environ["PATH"], "STUN_URLS": ",".join(stun_urls)}
    if Path(CHROMIUM).exists():
        env["CHROMIUM"] = CHROMIUM
    r = ns("client", "env", *[f"{k}={v}" for k, v in env.items()], NODE, str(HERE / "webrtc_check.js"), timeout=90)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    assert lines, r.stdout + r.stderr
    out = json.loads(lines[-1])
    assert "error" not in out, out["error"]
    return out


@pytest.mark.skipif(not HAVE, reason="没有 Playwright（Node 版）")
@pytest.mark.parametrize("line,exit_ip,allowed", [
    ("c1", EXIT_SINGLE, None),
    ("c2", EXIT_MULTI, None),
    ("c3", EXIT_MULTI, REALITY),
    ("c4", EXIT_MULTI, HY2),
], ids=["ss-single", "ss-multi", "reality", "hysteria2"])
def test_webrtc_shows_only_the_exit_ip(line, exit_ip, allowed):
    """浏览器的 WebRTC（数据通道，不要摄像头和麦克风）：STUN 服务器按 IP 和按名字各给一个。服务器反射回来的候选
    （srflx）只有出口的地址，STUN 服务器收到的请求都来自出口；SDP 里没有家庭公网 IP 和路由器上联口的地址。"""
    if line != "c2":
        sim("switch-line", line)
        assert wait_until(lambda: client_http() == exit_ip, timeout=15), line
    log = RUN_DIR / "web.log"
    before = _count(log)
    with uplink_capture(allowed=allowed) as cap:  # None：默认的白名单（入口的 8388）
        out = _gather([f"stun:{WEB}:3478", "stun:www.site.test:3478"])
    assert_no_leak(cap)
    srflx = {c.split()[4] for c in out["candidates"] if " typ srflx " in c}
    assert srflx == {exit_ip}, out["candidates"]
    stun_from = {ln.split()[1] for ln in _new_lines(log, before) if ln.startswith("stun ")}
    assert stun_from == {exit_ip}, stun_from
    text = out["sdp"] + "\n".join(out["candidates"])
    for leak in (HOME_PUBLIC, ROUTER_UPLINK):
        assert not re.search(rf"\b{re.escape(leak)}\b", text), f"SDP 里出现了 {leak}：\n{text}"
