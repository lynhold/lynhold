"""设备上不留痕（DESIGN.md §1.1 原则 6、§11.1）：设备的日志里没有客户端的访问目标、查询的名字、订阅地址（路径和参数里的
令牌）。

每次运行生成一组只有这一次才有的记号（sim/tests/logprivacy.py）：客户端访问的名字、网站一侧临时加上的地址、订阅地址里的
令牌。客户端照着它们访问：
- 线路 c2（Shadowsocks → VPS-B，名字交给出口解析）：能成功的（按名字、按 IP；TCP、TLS、UDP），经隧道失败的（黑洞、
  端口拒绝、NXDOMAIN、出口解析失败、像 QUIC 的 UDP），不是 A/AAAA 的 DNS 查询；
- 分流（D99）：同样的访问命中分流规则，经另一条线路（c1）出去；
- 入口断了（VPS-A 停了）：引擎连不上第一跳，同样的访问；
- WireGuard 线路（三层的最后一跳：名字在设备上经这条线路解析）：同样的访问；
- 订阅：带令牌的地址导入（预览、应用）、手动更新（预览、应用）、按定时更新的规则检查一次（D89），拉不到的（404、主机
  解析不了），经管理界面（privweb）导入；首次配置的引导解析（D76）导入。
每一段之后扫设备这一侧的每个日志：privd 的日志（privd.log 和之前几次启动的 privd-history.log）、引擎的日志（privd/engine.log）、
privweb 的日志，RUN_DIR 里别的不属于外部世界的 *.log，privd 的运行目录和 state 目录里的所有文件，内核日志（dmesg），
`privd ctl status`、`view` 和管理界面 /api/view 的输出。找到一个记号就是泄漏，测试最后把所有泄漏一起列出来。

对照：同样的名字出现在出口的解析器的日志里（dns-8888.log），带令牌的订阅请求出现在网站的日志里（web.log）——流量确实
发生了，扫描也认得出这些记号。能成功的必须成功，该失败的必须失败。

客户端的 DHCP（主机名）在模拟环境里没有（手机是静态地址，路由器上不跑 dnsmasq），在虚拟机里测
（firmware/qemu/tests/test_vm_log_privacy.py）。
"""

import json
import re
import subprocess

import pytest
import webclient

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_PASSWORD, client_http, ctl, pid_alive, privd_status, sim, wait_state,
    wait_until,
)
from logprivacy import WORLD_LOGS, Markers, World, assert_reached_world, check_traffic, to_text, traffic
from test_lines import with_wireguard

pytestmark = pytest.mark.usefixtures("healthy")

A = ENTRY[0]
CERT = RUN_DIR / "privweb" / "cert.pem"


@pytest.fixture
def m():
    """这一项测试自己的记号（每项测试只报它自己的泄漏）和外部世界里临时的地址"""
    mk = Markers.new()
    w = World(mk)
    w.up()
    yield mk
    w.down()


def web(path: str, body=None, session: str | None = None, **kw) -> dict:
    method = "POST" if body is not None else "GET"
    return webclient.call(path, method, body, cookie=session, pin=webclient.fingerprint(CERT.read_text()), **kw)


def web_login() -> str:
    r = web("/api/login", {"password": SIM_PASSWORD})
    assert r["status"] == 200, r
    return re.match(r"__Host-sid=([0-9a-f]{64});", r["cookies"][0]).group(1)


def device_texts() -> dict[str, str]:
    """设备这一侧的每个日志和运行时文件（外部世界的日志不算，见 logprivacy.WORLD_LOGS），加上状态和视图"""
    texts = {}
    for f in sorted(RUN_DIR.glob("*.log")):
        if f.name not in WORLD_LOGS:
            texts[f.name] = f.read_text(errors="replace")
    for root in ("privd", "state"):
        for f in sorted((RUN_DIR / root).rglob("*")):
            if f.is_file() and not f.is_symlink():
                texts[f"{root}/{f.relative_to(RUN_DIR / root)}"] = f.read_bytes().decode(errors="replace")
    texts["dmesg"] = subprocess.run(["dmesg"], capture_output=True, text=True, check=False).stdout
    texts["ctl status"] = to_text(ctl("status", check=False))
    texts["ctl view"] = to_text(ctl("view", check=False))
    return texts


def run_phase(m: Markers, phase: str, fn) -> None:
    """做 fn，再扫这期间设备的日志里新写的部分（文件变短了，例如被清除以后重建，就扫整个）；状态、视图扫整个"""
    before = {k: len(v) for k, v in device_texts().items()}
    fn()
    new = {}
    for k, v in device_texts().items():
        n = before.get(k, 0)
        new[k] = v[n:] if (k.endswith(".log") and len(v) >= n) else v
    m.scan(new, phase)


def assert_no_leaks(m: Markers) -> None:
    m.scan(device_texts(), "最后")
    seen, out = set(), []
    for h in m.found:
        key = h.split("] ", 1)[-1]
        if key not in seen:
            seen.add(key)
            out.append(h)
    assert not out, f"设备的日志里出现了这一次的记号（{len(out)} 行）：\n" + "\n".join(out[:80])


def test_client_traffic_leaves_no_destinations_in_device_logs(m):
    """c2、分流、入口断了、WireGuard 四段客户端访问以后，设备的日志里没有访问的名字和地址"""
    engine_cfg = json.loads((RUN_DIR / "privd" / "engine.json").read_text())
    print("引擎的日志设置：", engine_cfg["log"])
    assert (RUN_DIR / "privd" / "engine.log").exists(), "引擎的日志就在这里（扫的是对的文件）"

    def ss():
        got = traffic(m, "ss")
        print("c2：", got)
        check_traffic(got, EXIT_MULTI)
        assert_reached_world(m, "ss")

    run_phase(m, "c2", ss)

    def split():
        # 分流（D99）：这一次的名字（site.test、nx.test、fail.test 下的）和网站一侧的地址都命中规则，改走 c1（VPS-A 出去）；
        # 规则线路的健康检查（split-watch）在这期间也在跑
        rules = [{"name": "全部", "chain": "c1", "suffixes": ["site.test", "nx.test", "fail.test"],
                  "cidrs": ["93.184.216.0/24"]}]
        assert ctl("split-set", input=json.dumps(rules))["ok"]
        wait_state("protected", timeout=60)
        got = traffic(m, "split")
        print("分流：", got)
        check_traffic(got, EXIT_SINGLE)
        assert_reached_world(m, "split")
        assert ctl("split-set", input="[]")["ok"]
        wait_state("protected", timeout=60)

    run_phase(m, "分流", split)

    def down():
        pid = (RUN_DIR / "vpsa.pid").read_text().strip()
        subprocess.run(["kill", pid], check=True)
        assert wait_until(lambda: not pid_alive(RUN_DIR / "vpsa.pid"), timeout=10)
        got = traffic(m, "down")
        print("入口断了：", got)
        check_traffic(got, None)

    run_phase(m, "入口断了", down)
    sim("start-vps", "a")
    wait_state("protected", timeout=60)
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30), privd_status()

    def wg():
        with_wireguard()
        sim("switch-line", "c5")
        assert wait_until(lambda: client_http() == A, timeout=30), privd_status()
        got = traffic(m, "wg")
        print("WireGuard：", got)
        check_traffic(got, A)
        assert_reached_world(m, "wg")

    run_phase(m, "WireGuard", wg)
    print("引擎的日志：", (RUN_DIR / "privd" / "engine.log").stat().st_size, "字节")
    assert_no_leaks(m)
    assert engine_cfg["log"]["level"] == "fatal", "测试按设备上的设置跑（没有设 ENGINE_LOG_LEVEL）"


@pytest.mark.sub_update
def test_subscription_address_is_not_logged(m):
    """带令牌的订阅地址：导入、手动更新、按定时更新的规则检查、拉不到的、经管理界面导入以后，设备的日志里没有令牌"""
    url = m.sub_url()

    def subs():
        r = ctl("import", url, check=False)
        assert r.get("ok"), r
        r = ctl("import", "--apply", url, check=False)
        assert r.get("ok") and r["import"]["applied"], r
        sid = r["import"]["subscription"]
        assert ctl("update-subscription", sid, check=False).get("ok")
        assert ctl("update-subscription", sid, "--apply", check=False).get("ok")
        r = ctl("subscription-check", sid, check=False)
        assert r.get("ok") and r["sub_check"][0]["outcome"] == "unchanged", r
        # 拉不到的：网站回 404、订阅的主机在出口解析不了
        for bad in (m.sub_url(kind="gone"), m.sub_url(host="sub-fail.fail.test")):
            r = ctl("import", bad, check=False)
            assert not r.get("ok"), r
        # 明文 http 的（D73：提示，不阻止）
        assert ctl("import", m.sub_url(scheme="http"), check=False).get("ok")
        # 经管理界面导入（预览）、看视图
        s = web_login()
        r = web("/api/import", {"input": m.sub_url(kind="tok", host="www.site.test")}, session=s, timeout=60)
        assert r["status"] == 200, r
        view = web("/api/view", session=s)
        assert view["status"] == 200, view
        m.scan({"/api/view": view["body"], "/api/import 的回复": r["body"]}, "订阅")

    run_phase(m, "订阅", subs)
    web_log = (RUN_DIR / "web.log").read_text()
    assert f"sub tok_{m.sub_path}" in web_log, "对照：网站收到了带令牌的订阅请求"
    assert_no_leaks(m)


def test_first_setup_subscription_address_is_not_logged(m):
    """首次配置（D76）：紧急清除以后经管理界面初始化，用带令牌的订阅地址做引导解析导入；设备的日志里没有令牌"""
    url = m.sub_url()

    def boot():
        fp = webclient.fingerprint(CERT.read_text())
        ctl("wipe", input=f"{SIM_PASSWORD}\n")
        assert wait_until(lambda: CERT.exists() and webclient.fingerprint(CERT.read_text()) != fp, timeout=10)
        r = web("/api/init", {"method": "passphrase", "password": SIM_PASSWORD})
        assert r["status"] == 200, r
        s = re.match(r"__Host-sid=([0-9a-f]{64});", r["cookies"][0]).group(1)
        r = web("/api/import", {"input": url, "apply": True}, session=s)
        assert (r["status"], r["json"]["error"]) == (422, "bootstrap_required"), r
        r = web("/api/import", {"input": url, "apply": True, "bootstrap": True}, session=s, timeout=120)
        assert r["status"] == 200 and r["json"]["import"]["applied"], r
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=30)
        m.scan({"/api/import 的回复": r["body"], "/api/view": web("/api/view", session=s)["body"]}, "首次配置")

    try:
        run_phase(m, "首次配置", boot)
    finally:
        # 回到没有配置，healthy 从首次启动重新来（引擎的日志在清除时删掉：上面已经扫过）
        if privd_status()["unlock_method"] is not None:
            ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert f"sub tok_{m.sub_path}" in (RUN_DIR / "web.log").read_text(), "对照：网站收到了带令牌的订阅请求"
    assert_no_leaks(m)
