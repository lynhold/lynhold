"""线路中途断了，总览要说实话（DESIGN.md §11.4、§12.1）：privd 定期经当前生效的线路做一次健康检查。

模拟环境里平时每 3 秒查一次（LINE_CHECK_SECS，真机 180 秒），查到一次不通和已经不通时每 2 秒再查
（LINE_RECHECK_SECS，真机 30 秒）。连续两次不通才是"断网保护中"（line_down）；什么都不自动换；
线路通了自己恢复。上次查过以后 tun-out 没有发出过包（没有客户端流量）就不查。
"""

import subprocess
import time

import pytest

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_PASSWORD, assert_no_leak, client_http, ctl, pid_alive,
    privd_status, sim, uplink_capture, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

SS = {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}
LOG = RUN_DIR / "privd.log"
WEB_LOG = RUN_DIR / "web.log"


def _log_after(mark: int) -> str:
    return LOG.read_text(errors="replace")[mark:]


def _block_entry(on: bool) -> None:
    """入口 VPS 上拒绝所有发往 8388 的连接（模拟丢了一个探测）"""
    if on:
        rule = "table inet blk {\n chain in {\n  type filter hook input priority 0;\n  tcp dport 8388 reject with tcp reset\n }\n}\n"
        subprocess.run(["ip", "netns", "exec", "ms-vpsa", "nft", "-f", "-"], check=True, text=True, input=rule)
    else:
        subprocess.run(["ip", "netns", "exec", "ms-vpsa", "nft", "delete", "table", "inet", "blk"], check=False)


def test_single_node_line_dies_and_comes_back():
    """只有一个节点的线路（最常见：只粘贴了一个节点），那台服务器停了：几秒内断网保护中（line_down），
    客户端什么都拿不到，上联口只有入口的包；服务器恢复以后不用人管，自己回到已保护。"""
    sim("switch-line", "c1")
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsa.pid").read_text().strip()], check=True)
    t0 = time.monotonic()
    with uplink_capture(allowed=SS) as cap:
        # 客户端一直在试（tun-out 有流量，检查才会做）
        def down():
            client_http(timeout=1)
            st = privd_status()
            return st["state"] == "fail_closed" and st
        st = wait_until(down, timeout=30, interval=0.5)
        assert st, privd_status()
        took = time.monotonic() - t0
        assert st["reason"] == "line_down" and st["exit_ip"] is None, st
        assert client_http(timeout=3) is None
    assert_no_leak(cap)
    # 两次检查（3 秒 + 2 秒的间隔，每次 4 个探测），再加一点余量
    assert took < 25, f"{took:.1f} 秒才发现"
    sim("start-vps", "a")
    st = wait_until(lambda: (s := privd_status())["state"] == "protected" and s, timeout=20)
    assert st, privd_status()
    assert client_http() == EXIT_SINGLE


def test_one_failed_check_does_not_flip_the_state():
    """丢了一次探测（这一次检查的 4 个探测都没通）：状态不变，过 2 秒再查，通了就算了。"""
    assert client_http() == EXIT_MULTI
    mark = len(LOG.read_text(errors="replace"))
    _block_entry(True)
    try:
        # 一点客户端流量，让下一次检查照常进行
        assert wait_until(lambda: client_http(timeout=1) is None and "连续第 1 次" in _log_after(mark), timeout=20,
                          interval=0.3), _log_after(mark)
    finally:
        _block_entry(False)
    web0 = WEB_LOG.read_text().count(f"http {EXIT_MULTI}")
    states = []
    # 2 秒后复查：通了。这期间不发客户端流量，复查照样做（经出口访问回显地址，网站记一笔）
    def rechecked():
        states.append(privd_status()["state"])
        return WEB_LOG.read_text().count(f"http {EXIT_MULTI}") > web0
    assert wait_until(rechecked, timeout=15, interval=0.3), "应该很快再查一次"
    time.sleep(3)
    states.append(privd_status()["state"])
    assert set(states) == {"protected"}, states
    assert "连续第 2 次" not in _log_after(mark)


def _tun_tx() -> int:
    out = subprocess.run(["ip", "netns", "exec", "ms-router", "cat", "/proc/net/dev"], capture_output=True,
                         text=True, check=True).stdout
    line = next(ln for ln in out.splitlines() if ln.strip().startswith("tun-out:"))
    return int(line.split(":", 1)[1].split()[9])


def _wait_tun_quiet(secs: float = 4, timeout: float = 60) -> None:
    """等 tun-out 安静下来（发送的包数 secs 秒不变）。前面的测试里连不上的连接，路由器的内核还会往 tun-out
    重传一阵 FIN、RST：这也算"有流量"，privd 照样会查（docs/sim-findings.md 发现 24）"""
    last, since, deadline = _tun_tx(), time.monotonic(), time.monotonic() + timeout
    while time.monotonic() - since < secs:
        if time.monotonic() >= deadline:
            # 一直有包：抓 5 秒，看是什么在发（例如前面测试留下的连接、内核自己的包）
            pkts = _tun_packets(5)
            raise AssertionError(f"tun-out {timeout:.0f} 秒里一直没安静下来；接着 5 秒里发出的包（{len(pkts)} 个）：\n"
                                 + "\n".join(pkts[:40]))
        time.sleep(0.5)
        now = _tun_tx()
        if now != last:
            last, since = now, time.monotonic()


def _tun_packets(secs: float) -> list[str]:
    """在 tun-out 上抓 secs 秒发出去的包（privd 看的就是发送的包数），返回 tcpdump 的文字输出"""
    r = subprocess.run(["ip", "netns", "exec", "ms-router", "timeout", str(secs), "tcpdump", "-i", "tun-out", "-Q", "out",
                        "-n", "-l"],
                       capture_output=True, text=True, check=False)
    return [ln for ln in r.stdout.splitlines() if ln.strip()]


def test_idle_router_does_not_probe():
    """没有客户端流量：不查（不定期经隧道发东西，§11.4）；有了流量，下一次就查。

    "没有流量"按 privd 自己的判断：上次检查以后 tun-out 没有发出过包。CI 的运行机开着 IPv6，路由器的内核偶尔
    自己往 tun-out 发一个包（不是客户端的流量，privd 也当成流量），这时 privd 照常会查：这样的窗口不能证明什么，
    换一个窗口再看（最多 3 个）。每个窗口都在 tun-out 上抓包，发出过什么写进失败信息。"""
    assert client_http() == EXIT_MULTI
    noise = []
    for _ in range(3):
        _wait_tun_quiet()  # 这次流量（连同内核收尾的重传）之后的那一次检查做完
        time.sleep(1)
        before, tx0 = WEB_LOG.read_text().count("http "), _tun_tx()
        packets = _tun_packets(10)  # 3 个多检查间隔，没有任何客户端流量
        after, tx1 = WEB_LOG.read_text().count("http "), _tun_tx()
        if tx1 == tx0 and not packets:
            assert after == before, "tun-out 一直没有发包（没有客户端流量），不该经隧道探测"
            break
        noise.append(f"{tx1 - tx0} 个包，经隧道探测 {after - before} 次：" + " | ".join(packets[:5]))
    else:
        pytest.fail("tun-out 在 3 个 10 秒的窗口里都发过包，证明不了空闲时不查：\n" + "\n".join(noise))
    assert client_http() == EXIT_MULTI
    assert wait_until(lambda: WEB_LOG.read_text().count("http ") >= before + 2, timeout=10), \
        "有了客户端流量，下一次检查应该照常做（网站上多一笔回显请求）"


def test_dead_line_backs_off_when_nobody_tries():
    """线路断着、家里没人用：不会每 2 秒（真机 30 秒）去敲一次入口，间隔翻倍（到 10 倍封顶）；
    有人又开始用了，马上回到每 2 秒查一次；服务器恢复后第一次查通就恢复。"""
    sim("switch-line", "c1")
    assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsa.pid").read_text().strip()], check=True)

    def down():
        client_http(timeout=1)
        return privd_status()["state"] == "fail_closed"

    assert wait_until(down, timeout=30, interval=0.5)
    # 从现在起没有任何客户端流量：记下每一次检查的时刻。privd 按 tun-out 发出的包数判断有没有人在用，同时抓下
    # tun-out 上的包：退避被打断时看得到是什么流量
    tun = subprocess.Popen(["ip", "netns", "exec", "ms-router", "tcpdump", "-i", "tun-out", "-n", "-l", "-c", "30"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    seen, times = LOG.read_text(errors="replace").count("线路查不通"), []
    t0 = time.monotonic()
    while time.monotonic() - t0 < 45:
        n = LOG.read_text(errors="replace").count("线路查不通")
        if n > seen:
            times += [time.monotonic() - t0] * (n - seen)
            seen = n
        time.sleep(0.2)
    tun.terminate()
    pkts = tun.communicate(timeout=10)[0]
    gaps = [round(b - a, 1) for a, b in zip(times, times[1:])]
    why = f"\n查的时刻（秒）：{[round(t, 1) for t in times]}\ntun-out 上的包：\n{pkts or '无'}"
    assert len(times) <= 6, f"45 秒里查了 {len(times)} 次，没有退避：{gaps}{why}"
    assert gaps and max(gaps) >= 12, f"间隔应该翻倍到十几秒：{gaps}{why}"
    # 有人又开始用了：2 秒左右就再查一次
    before = LOG.read_text(errors="replace").count("线路查不通")
    t1 = time.monotonic()
    assert wait_until(lambda: (client_http(timeout=1), LOG.read_text(errors="replace").count("线路查不通") > before)[1],
                      timeout=15, interval=0.3)
    assert time.monotonic() - t1 < 10
    sim("start-vps", "a")
    assert wait_until(lambda: (client_http(timeout=1), privd_status()["state"] == "protected")[1], timeout=20)


def test_line_already_dead_when_the_engine_starts():
    """引擎启动时线路就不通（例如停电恢复时出口 VPS 也还没起来，或者事务回滚回去的那份配置的线路也断着）：
    同样算"断网保护中"（line_down），接着查；VPS 回来以后不用人做什么，自己回到已保护。"""
    subprocess.run(["kill", "-9", (RUN_DIR / "vpsb.pid").read_text().strip()], check=True)
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
    sim("start-privd", "none")
    ctl("unlock", input=f"{SIM_PASSWORD}\n")
    st = wait_until(lambda: (s := privd_status())["state"] == "fail_closed" and s, timeout=60)
    assert st and st["reason"] == "line_down" and st["exit_ip"] is None, privd_status()
    assert client_http(timeout=2) is None
    sim("start-vps", "b")

    def back():
        client_http(timeout=1)  # 有人在试：每 LINE_RECHECK_SECS 查一次
        return privd_status()["state"] == "protected"

    assert wait_until(back, timeout=30, interval=0.5), privd_status()
    assert client_http() == EXIT_MULTI
