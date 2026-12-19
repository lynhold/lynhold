"""管理界面的端到端测试（DESIGN.md §12，路线图 R3b）：真的 Chromium（Playwright）在手机的命名空间里打开
https://10.88.1.1/，后面是真的 privweb、privd、引擎，上联口全程可以抓包。每个测试跑 ui_e2e.js 里的一个流程，
每个流程都查一遍：只请求同源、地址里没有查询串、没有 CSP 违规、浏览器存储全空（ui_runner.py）。

截图（390 像素宽、两倍像素密度、两种语言）放在 web/screenshots/<语言>/（不进版本库）。宣传用的整套截图：
UI_FORCE_LANG=en 让每个流程都用这一种语言跑，UI_VIEWPORT=宽x高 换窗口大小，UI_SHOTS_DIR 指定放截图的目录
（sim/README.md"宣传用的截图"）。这时按语言写的断言会失败，只看截图。
需要 Playwright（Node 版）和 Chromium；没有就跳过。前端没编译（privweb 里没有内置的页面）算失败。
"""

import base64
import contextlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import ui_runner

from conftest import (
    ENTRY, EXIT_MULTI, EXIT_SINGLE, RUN_DIR, SIM_DIR, SIM_PASSWORD, WEB, assert_no_leak, clash, client_http, ctl, dig, link_mac,
    ns, pid_alive, privd_status, sim, uplink_capture, wait_until,
)
from test_bootstrap import DOH, REALITY_LINK, SS_ENTRY, SUB, SUB_SERVER
from test_privweb import call

TABLES = {lang: json.loads((Path(__file__).resolve().parents[2] / "web/src/i18n" / f"{lang}.json").read_text())
          for lang in ("zh", "en")}


def tr(lang: str, key: str, **params) -> str:
    """页面上应该出现的文字：和页面用同一张翻译表（文案改了，测试不用跟着改）"""
    text = TABLES[lang][key]
    for k, v in params.items():
        text = text.replace("{" + k + "}", str(v))
    return text

pytestmark = [pytest.mark.usefixtures("healthy"),
              pytest.mark.skipif(not ui_runner.HAVE, reason="没有 Playwright（Node 版）")]

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SHOTS = Path(os.environ.get("UI_SHOTS_DIR", REPO / "web" / "screenshots"))
LINKS = (SIM_DIR / "conf" / "subs" / "links.txt").read_text()
SUB_BASE64 = "https://www.site.test/sub/base64?token=tok3n5ecret0a9z8y7"
# 订阅的用量和到期日（subscription-userinfo）：已用 1 + 3 GiB，共 100 GiB，2027-06-30 12:00 UTC 到期
SUB_USERINFO = f"upload={2**30}; download={3 * 2**30}; total={100 * 2**30}; expire=1814356800"

CAPTURES = {
    "none": set(),
    "entry": {(ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])},
    "reality": {(ENTRY[0], "tcp", 443)},
    "bootstrap": DOH | SUB_SERVER | SS_ENTRY,
    "oc": DOH | {(ENTRY[0], "tcp", 4443), (ENTRY[0], "udp", 4443)},
}


@pytest.fixture(scope="module", autouse=True)
def built_ui():
    """privweb 里得有编译好的前端（不是"前端还没编译"的说明页）"""
    # 前面的测试刚紧急清除过的话，privweb 正在换新证书（2 秒内）
    assert wait_until(lambda: (RUN_DIR / "privweb" / "cert.pem").exists(), timeout=10)
    page = call("/")["body"]
    assert 'type="module"' in page, "privweb 里没有编译好的前端：先 cd web && npm ci && npm run build，再 cargo build"
    if SHOTS.exists() and not os.environ.get("UI_SHOTS_KEEP"):
        shutil.rmtree(SHOTS)


def _log(name: str) -> str:
    p = RUN_DIR / name
    return p.read_text() if p.exists() else ""


class Host:
    """ui_e2e.js 要在浏览器以外做的事。只认这里列出来的几种"""

    def __init__(self):
        self.caps = []
        self._cap = None
        self.route: str | None = None
        self.cleanup = []

    def client_http(self):
        got = client_http(timeout=3)
        if got is None:
            # 手机的第一个请求没通：打印手机这一侧的地址和路由，2 秒后再试一次只打印结果。
            # 测试照样按第一次的结果判断（第一次就要通）
            print("[client_http] 手机的地址：", ns("client", "ip", "-4", "-o", "addr").stdout.strip())
            print("[client_http] 手机的路由：", ns("client", "ip", "-4", "route").stdout.strip())
            st = privd_status()
            print("[client_http] privd：", {k: st.get(k) for k in ("state", "reason", "line", "engine_pid", "exit_ip")})

            def tun() -> str:
                dev = ns("router", "cat", "/proc/net/dev").stdout
                return next((ln.strip() for ln in dev.splitlines() if ln.strip().startswith("tun-out:")), "无 tun-out")

            def counters() -> dict[str, int]:
                """路由器和手机各网卡收发的包数，加上路由器内核的 IP、ICMP 计数：重试前后对比，看手机的包停在哪一步"""
                out: dict[str, int] = {}
                for n in ("router", "client"):
                    for ln in ns(n, "cat", "/proc/net/dev").stdout.splitlines()[2:]:
                        name, _, rest = ln.partition(":")
                        f = rest.split()
                        if len(f) >= 12:
                            out[f"{n} {name.strip()} 收"], out[f"{n} {name.strip()} 发"] = int(f[1]), int(f[9])
                            out[f"{n} {name.strip()} 发丢"] = int(f[11])
                for ln in ns("router", "nstat", "-az").stdout.splitlines():
                    f = ln.split()
                    if len(f) >= 2 and f[0].startswith(("Ip", "Icmp", "TcpExtTCPSynRetrans")) and f[1].isdigit():
                        out[f"router {f[0]}"] = int(f[1])
                return out

            def qdisc() -> str:
                """第 12 轮：tun-out 的计数一个不变，连路由器自己经 tun-out 发的请求也是。新内核的 TUN 有一种"环满了就停发送
                队列、读的人取走包时再开"的做法（上游的补丁 "apply qdisc backpressure on full ptr_ring"）；读的人换了
                （引擎重启）而队列一直停着时，包都积在排队规则里、到不了 TUN。积压（backlog）在重试前后涨了就是这样。
                第 13 轮：积压一直是 0，排队规则重试时交出 51 个包，TUN 的发送计数一个没加：包进了 TUN 的环、引擎没去读"""
                q_ = ns("router", "tc", "-s", "qdisc", "show", "dev", "tun-out").stdout
                t_ = ns("router", "cat", "/sys/class/net/tun-out/queues/tx-0/tx_timeout").stdout.strip()
                return " ".join(q_.split()) + f" tx_timeout={t_ or '?'}"

            print("[client_http] tun-out 的计数（重试前）：", tun())
            print("[client_http] tun-out 的排队规则（重试前）：", qdisc())
            before = counters()
            print("[client_http] 路由器上这个请求的路由：",
                  ns("router", "ip", "route", "get", WEB, "from", "10.88.1.100", "iif", "seg1").stdout.strip()
                  or "（查不到）")
            print("[client_http] 手机的邻居表：", ns("client", "ip", "neigh").stdout.strip())
            for st_ in ("lockdown", "client_ifaces", "noudp_ifaces", "nov6_ifaces"):
                got_ = ns("router", "nft", "list", "set", "inet", "guard", st_).stdout
                print(f"[client_http] guard 的 {st_}：", " ".join(got_.split("elements = ")[1:]).split("}")[0].strip()
                      if "elements" in got_ else "（空）")
            print("[client_http] 网桥那一层的 guard：\n" + ns("router", "nft", "list", "table", "bridge", "guard_br").stdout[:3000])
            time.sleep(2)
            # 重试的同时抓路由器上联口：线路的包（OpenConnect 的 TCP、DTLS）有没有发出去、有没有回来
            cap = subprocess.Popen(["ip", "netns", "exec", "ms-router", "timeout", "5", "tcpdump", "-i", "eth0", "-n",
                                    "-l", "-c", "30", "not", "arp"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True)
            time.sleep(0.5)
            print(f"[client_http] 2 秒后再试一次：{client_http(timeout=3)}")
            print("[client_http] tun-out 的计数（重试后）：", tun())
            print("[client_http] tun-out 的排队规则（重试后）：", qdisc())
            after = counters()
            print("[client_http] 重试前后变了的计数：", {k: after[k] - before.get(k, 0) for k in after
                                                      if after[k] != before.get(k, 0)})
            ct_ = ns("router", "cat", "/proc/net/nf_conntrack").stdout
            print("[client_http] 路由器上手机这条连接的连接跟踪：\n" + "\n".join(
                ln for ln in ct_.splitlines() if "10.88.1.100" in ln and WEB in ln)[:2000])
            # 第 11 轮：路由器转发了手机的包（IpForwDatagrams 加了），tun-out 收发的计数却一个没变。TUN 的发送计数在引擎读走
            # 包时才加，所以像是引擎没在读 tun-out。下面几样分清：引擎有没有打开 TUN、tun-out 有没有载波、引擎里有没有手机的
            # 连接、路由器自己经 tun-out 发的请求通不通
            pid_ = st.get("engine_pid")
            if pid_:
                fds_ = ns("router", "sh", "-c", f"for f in /proc/{pid_}/fd/*; do [ \"$(readlink $f)\" = /dev/net/tun ] && "
                           f"echo \"$f\" && cat /proc/{pid_}/fdinfo/${{f##*/}}; done; true").stdout.strip()
                print("[client_http] 引擎打开的 /dev/net/tun：\n" + (fds_ or "（没有）"))
            print("[client_http] tun-out：", ns("router", "sh", "-c",
                  "cd /sys/class/net/tun-out && echo carrier=$(cat carrier) operstate=$(cat operstate) "
                  "tx_queue_len=$(cat tx_queue_len) flags=$(cat flags) tun_flags=$(cat tun_flags 2>/dev/null)").stdout.strip())
            raw_ = clash("GET", "/connections").stdout
            try:
                cs_ = json.loads(raw_).get("connections") or []
                print(f"[client_http] 引擎里的连接 {len(cs_)} 个，手机的：",
                      [(c["metadata"].get("network"), c["metadata"].get("destinationIP") or c["metadata"].get("host"),
                        c.get("chains")) for c in cs_ if c["metadata"].get("sourceIP") == "10.88.1.100"][:10])
            except (ValueError, AttributeError, KeyError):
                print("[client_http] 引擎的连接：", raw_[:500])
            t0_ = tun()
            cap2 = subprocess.Popen(["ip", "netns", "exec", "ms-router", "timeout", "4", "tcpdump", "-i", "eth0", "-n",
                                     "-l", "-c", "40", "not", "arp"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True)
            time.sleep(0.5)
            r_ = ns("router", "curl", "-sS", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", f"http://{WEB}/")
            t1_ = tun()
            print(f"[client_http] 路由器自己经 tun-out 请求：{r_.stdout.strip()} {r_.stderr.strip()[:200]}；"
                  f"tun-out 的计数前后：\n{t0_}\n{t1_}\n排队规则：{qdisc()}")
            print("[client_http] 这时上联口上的包：\n" + cap2.communicate(timeout=15)[0])
            if pid_ and r_.stdout.strip() != "200" and privd_status().get("state") == "protected":
                # 第 12 轮：这时 tun-out 设成了带 virtio 头的模式（tun_flags 0x5801，OpenConnect 这类端点让引擎打开 GSO），
                # 包进了 TUN 却没人读，发送丢弃也不加（当时猜是交给端点时同步等写完，第 14 轮的调用栈否定了，
                # docs/sim-findings.md 发现 89）。
                # 第 13 轮：手机重试的几秒里引擎一个包也没读（这时上联口上只有 4 个到 4443 的 UDP 包），路由器自己请求的
                # 3 秒里一下读走 107 个、只写回 1 个：读的循环时停时走，读到的也没有回音。所以只要路由器自己的请求也不通
                # 就取调用栈（第 13 轮按"计数一个不变"判断，没取到）。只在 privd 报已保护时做（线路断着时请求本来就不通，
                # 不算）。引擎不处理 SIGQUIT：Go 按默认做法把所有 goroutine 的调用栈写到标准错误（engine.log）再退出，
                # 这里只印和 TUN、端点、DNS 有关的那几段。引擎退出以后
                # privd 照常处理（这个测试已经失败了）
                elog_ = RUN_DIR / "privd" / "engine.log"
                start_ = elog_.stat().st_size if elog_.exists() else 0
                with contextlib.suppress(ProcessLookupError, ValueError):
                    os.kill(int(pid_), 3)  # SIGQUIT
                time.sleep(2)
                dump_ = elog_.read_bytes()[start_:].decode(errors="replace") if elog_.exists() else ""
                # 第 14 轮：读 TUN 的循环停在给新的流做路由时的 DNS 解析（PreMatch 的 resolve），所以把 DNS 那几段也留下。
                # 只留函数名（去掉 runtime、internal/poll、文件行号和参数），20000 字以内放得下全部
                keep_ = [g for g in dump_.split("\n\n")
                         if re.search(r"sing-tun|openconnect|ForwardDispatcher|sing-box/dns|dns/transport|gonet", g)]
                keep_.sort(key=lambda g: not re.search(r"NativeTun|tunLoop|BatchRead|Dispatch", g))  # 读 TUN 的在前

                def brief(g: str) -> str:
                    out = []
                    for ln in g.splitlines():
                        if ln.startswith("\t") or ln.startswith(("runtime.", "internal/poll.", "created by runtime")):
                            continue
                        out.append(re.sub(r" gp=0x\w+", "", ln) if ln.startswith("goroutine ")
                                   else re.sub(r"\([^()]*\)$", "", ln))
                    return "\n".join(out)

                print(f"[client_http] 引擎的调用栈（共 {dump_.count('goroutine ')} 个 goroutine，和 TUN、端点、DNS 有关的 "
                      f"{len(keep_)} 个）：\n" + "\n\n".join(brief(g) for g in keep_)[:20000])
            print("[client_http] 重试时上联口上的包：\n" + cap.communicate(timeout=15)[0])
        return got

    def status(self):
        return privd_status()

    def view(self):
        return ctl("view")["view"]

    def saved_devices(self):
        """配置里记着的设备（设备页的流程，D131、D148）"""
        return ctl("model")["model"].get("devices", [])

    def switch(self, chain):
        """当前线路切到 chain（分流的流程要当前线路只经 VPS-A）；收尾时 healthy 切回基线"""
        assert chain in ("c1", "c2"), chain
        sim("switch-line", chain)
        return privd_status()["line"]

    def http_to(self, name):
        """客户端按名字访问 site.test 下的网站，返回网站看到的地址"""
        assert name.endswith(".site.test"), name
        return client_http(name, timeout=3)

    def wifi(self):
        return ctl("view")["view"]["wifi"]

    def keystore(self):
        """keystore 的字段和长度，以及胁迫口令那几个字段（胁迫密码的流程看设、删以后格式不变、只换了那几个）"""
        ks = json.loads((RUN_DIR / "state" / "keystore.json").read_text())
        shape = sorted([k, len(v) if isinstance(v, str) else json.dumps(v)] for k, v in ks.items())
        return {"shape": shape, "duress": {k: v for k, v in ks.items() if k.startswith("duress_")}}

    def logs(self):
        return {f: _log(f) for f in ("doh.log", "dns-isp.log", "web.log")}

    def sim(self, *args):
        assert args in {("stop-vps", "a"), ("stop-vps", "b"), ("start-vps", "a"), ("start-vps", "b")}, args
        if args[0] == "stop-vps":
            subprocess.run(["kill", (RUN_DIR / f"vps{args[1]}.pid").read_text().strip()], check=True)
            assert wait_until(lambda: not pid_alive(RUN_DIR / f"vps{args[1]}.pid"), timeout=5)
            self.cleanup.append(lambda v=args[1]: pid_alive(RUN_DIR / f"vps{v}.pid") or sim("start-vps", v))
        elif not pid_alive(RUN_DIR / f"vps{args[1]}.pid"):
            sim(*args)
        return True

    def cap(self, what, kind=None):
        if what == "start":
            cm = uplink_capture(allowed=CAPTURES[kind])
            self._cap = (cm, cm.__enter__())
        else:
            cm, cap = self._cap
            cm.__exit__(None, None, None)
            self.caps.append(cap)
            self._cap = None
        return True

    def wired(self, what):
        """有线口 lan1 上插一台发地址的路由器（rogue：插上网线、开始检测），或者拿走它（clear：下一次重新检测放开）"""
        import test_wired

        assert what in ("rogue", "clear"), what
        test_wired.reset_wired()
        if what == "rogue":
            test_wired.start_rogue(ra=False)
            test_wired.replug()
            self.cleanup.append(test_wired.reset_wired)
        return True

    def pc_http(self):
        """有线口上的电脑访问网站（设备页的流程，D131）：网站看到的地址，访问不了时是 None"""
        import test_devices

        return test_devices._pc_http(timeout=3)

    def blocked(self):
        """紧急断网时手机那边：上不了网、查不到名字"""
        return {"http": client_http(timeout=3), "dig": dig("client", "site.test"),
                "dig8": dig("client", "@8.8.8.8", "site.test"), "page": call("/")["status"]}

    def uplink(self, how):
        """上联口没有默认路由（uplink 表里删掉），privd 就认为上联口没接通"""
        if how == "down":
            self.route = ns("router", "ip", "route", "show", "table", "100", "default").stdout.strip()
            assert self.route.startswith("default"), self.route
            ns("router", "ip", "route", "del", "default", "table", "100", check=True)
            self.cleanup.append(lambda: self.uplink("up"))
        elif self.route:
            ns("router", "ip", "route", "replace", *self.route.split(), "table", "100")
            self.route = None
        return True

    def emergency(self, how):
        """防火墙里多出一张不认识的表：privd 的审计发现，紧急断网"""
        if how == "on":
            ns("router", "nft", "add", "table", "inet", "e2e_extra", check=True)
            self.cleanup.append(lambda: self.emergency("off"))
        else:
            ns("router", "nft", "delete", "table", "inet", "e2e_extra")
        return True

    def block_reality(self, how):
        """骨干网上丢掉发往 VPS-A 的 TCP 443（REALITY），Hysteria2（UDP）照常"""
        if how == "on":
            ns("core", "nft", "add", "table", "ip", "e2e_block", check=True)
            ns("core", "nft", "add", "chain", "ip", "e2e_block", "f", "{ type filter hook forward priority 0; }",
               check=True)
            ns("core", "nft", "add", "rule", "ip", "e2e_block", "f", "ip", "daddr", ENTRY[0], "tcp", "dport", "443",
               "drop", check=True)
            self.cleanup.append(lambda: self.block_reality("off"))
        else:
            ns("core", "nft", "delete", "table", "ip", "e2e_block")
        return True

    def restart_privd(self):
        """privd 被杀掉重来（口令模式：重启以后锁着）"""
        subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
        assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)
        sim("start-privd", "none")
        return privd_status()["state"]

    def privweb(self, how):
        if how == "stop":
            subprocess.run(["kill", (RUN_DIR / "privweb.pid").read_text().strip()], check=True)
            assert wait_until(lambda: not pid_alive(RUN_DIR / "privweb.pid"), timeout=5)
            self.cleanup.append(lambda: pid_alive(RUN_DIR / "privweb.pid") or sim("start-privweb"))
        else:
            sim("start-privweb")
        return True

    def clock(self, how, ms=0):
        """设备的时钟（测试时钟的偏移，§6.6）：skew 让它慢或快 ms 毫秒，对时主机都连不上（隧道修不好它）；reset 恢复"""
        ctl_dir = RUN_DIR / "timehosts"
        offset = RUN_DIR / "privd" / "test-clock-offset"
        if how == "skew":
            for d in ctl_dir.iterdir():
                (d / "down").write_text("")
            offset.write_text(f"{int(ms)}\n")
            self.cleanup.append(lambda: self.clock("reset"))
        elif how == "browser":
            # 另一个浏览器（钟快了 ms 毫秒）按它的时间校准过
            r = ctl("set-time", str(int(time.time() * 1000 + ms)), check=False)
            assert r.get("ok"), r
        else:
            for d in ctl_dir.iterdir():
                (d / "down").unlink(missing_ok=True)
            offset.unlink(missing_ok=True)
        return True

    def sub_held(self):
        """订阅（两个 REALITY 节点）导入以后，机场多给了一个 Shadowsocks：群组是第一跳，以前没有可识别的协议，
        定时检查的规则（privd ctl subscription-check）让这次变更等待确认（D89）。返回群组的 id"""
        from test_sub_update import live, reality, ss
        live(reality("R1"), reality("R2", fp="firefox"))
        r = ctl("import", "--apply", "--name", "E2E 自动更新", "https://www.site.test/sub/live")
        gid = r["import"]["group"]
        live(reality("R1"), reality("R2", fp="firefox"), ss("SS"))
        c = ctl("subscription-check", r["import"]["subscription"])["sub_check"][0]
        assert c["outcome"] == "held", c
        self.cleanup.append(lambda: live())
        return gid

    def sub_confirm(self, step):
        """手动更新的确认（D89 的返工 A）：prepare：导入订阅 R1、R2（不切线路），机场改成 A（多一个 R3），返回群组的 id；
        feed_b：机场改成 B（多一个局域网地址的节点和 R4）；result：群组里的节点名和准备以后对 /sub/live 的拉取次数"""
        from test_sub_update import FEED_A, FEED_B, fetches, live, reality
        if step == "prepare":
            live(reality("R1"), reality("R2", fp="firefox"))
            r = ctl("import", "--apply", "--name", "E2E 确认", "https://www.site.test/sub/live")
            live(*FEED_A)
            self._web_mark = (RUN_DIR / "web.log").stat().st_size
            self.cleanup.append(lambda: live())
            return r["import"]["group"]
        if step == "feed_b":
            live(*FEED_B)
            return True
        m = ctl("model")["model"]
        by_id = {n["id"]: n for n in m["nodes"]}
        g = next(x for x in m["groups"] if x["name"] == "E2E 确认")
        log = (RUN_DIR / "web.log").read_bytes()[self._web_mark:].decode(errors="replace")
        return {"names": [by_id[i]["name"] for i in g["members"]], "fetches": len(fetches(log))}

    def sub_line(self):
        """只有一个 REALITY 节点的订阅（带用量和到期日）导入成一条线路，切过去：当前线路的群组是订阅，
        首次配置时记下的系统线路（基线的 c2）不再是当前线路。返回群组的 id"""
        from test_sub_update import live, reality
        live(reality("R1"), userinfo=SUB_USERINFO)
        self.cleanup.append(lambda: live())
        r = ctl("import", "--apply", "--name", "E2E 订阅线路", "https://www.site.test/sub/live")
        assert r["ok"] and r["import"]["chain"], r
        sim("switch-line", r["import"]["chain"])
        assert privd_status()["line"] == r["import"]["chain"]
        return r["import"]["group"]

    def engine(self, how):
        """隧道程序停下（privd ctl engine stop，只有 root 能做）或者再启动"""
        assert how in ("stop", "start"), how
        ctl("engine", how)
        if how == "stop":
            self.cleanup.append(lambda: ctl("engine", "start", check=False))
        return True

    def update_check(self):
        """立即按每天检查的规则检查更新（privd ctl update-check，只有 root）：每一项的结果。收尾时关掉自动安装"""
        r = ctl("update-check")
        self.cleanup.append(lambda: ctl("set-auto-update", "off", check=False))
        return {x["kind"]: x for x in r["update_check"]}

    def portal(self, how, mode="reset"):
        """ISP 一侧装上登录网关（§6.9；mode：TCP 443 回重置 reset，或者不回 drop）。on：privd 重启、解锁，等到查出
        "需要登录"，返回 status.portal，收尾时拆掉、等线路恢复；gate：只装上网关（向导里，还没有线路），收尾时拆掉"""
        import test_portal_login

        assert how in ("on", "gate") and mode in ("reset", "drop"), (how, mode)
        args = ("drop",) if mode == "drop" else ()
        if how == "gate":
            sim("portal", "on", *args)
            self.cleanup.append(lambda: sim("portal", "off"))
            return True
        self.cleanup.append(test_portal_login.stop_captive)
        return test_portal_login.start_captive(*args)

    def public(self, how):
        """设置用 WiFi 标为公开的（D93）：模拟环境里的标记（SETUP_WIFI_PUBLIC=1 sim/sim.sh up 放的那个）；privd 每次给视图时读"""
        f = RUN_DIR / "setup-wifi-public"
        if how == "on":
            had = f.read_bytes() if f.exists() else None
            f.write_text("public\n")
            self.cleanup.append(lambda: f.write_bytes(had) if had is not None else f.unlink(missing_ok=True))
        else:
            f.unlink(missing_ok=True)
        return True

    def air(self, *nets):
        """WiFi 上联的测试世界（test_wlup_connect）：附近有哪些网络、哪些连得上；收尾时三个都回来"""
        import test_wlup_connect as w

        names = {"lobby": w.LOBBY, "cafe": w.CAFE, "office": w.OFFICE}
        w.set_air(*(names[n] for n in nets))
        self.cleanup.append(lambda: w.set_air(w.LOBBY, w.CAFE, w.OFFICE))
        return True

    def finish(self):
        if self._cap:
            self.cap("stop")
        for f in reversed(self.cleanup):
            with contextlib.suppress(Exception):
                f()


def run_flow(flow: str, lang: str = "zh", timeout: float = 420, extra: dict | None = None) -> tuple[dict, Host]:
    lang = os.environ.get("UI_FORCE_LANG") or lang
    if os.environ.get("UI_VIEWPORT"):
        extra = {"UI_VIEWPORT": os.environ["UI_VIEWPORT"], **(extra or {})}
    env = {
        "PASSWORD": SIM_PASSWORD, "UI_LANG": lang, "SHOTS_DIR": str(SHOTS), "EXIT_SINGLE": EXIT_SINGLE,
        "EXIT_MULTI": EXIT_MULTI, "SUB_DOMAIN": SUB, "REALITY_LINK": REALITY_LINK, "SUB_LINKS": LINKS,
        "SUB_BASE64": SUB_BASE64, **(extra or {}),
    }
    host = Host()
    result = ui_runner.run_flow(flow, host, env, timeout)
    for cap in host.caps:
        assert_no_leak(cap)
    return result, host


@pytest.fixture
def fresh():
    """新设备：紧急清除（连语言一起），WiFi 回到设置用的那个，有射频"""
    (RUN_DIR / "wifi" / "no-radio").unlink(missing_ok=True)
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    st = privd_status()
    assert st["unlock_method"] is None and st["language"] is None, st
    yield
    # 收尾再清除一次：healthy 从首次启动重新来（向导建的配置里没有基线的线路）
    if privd_status()["unlock_method"] is not None:
        ctl("wipe", input=f"{SIM_PASSWORD}\n")


def test_wizard_with_subscription_and_consent(fresh):
    """向导四步（中文）：语言和密码 → WiFi → 上联口没接通时多一步、接通了自己往下走 → 订阅链接，先说要联系谁，
    同意以后才联网 → 自检，出口 IP。上联口上只有 DoH、订阅服务器和入口；手机从出口出去。"""
    r, h = run_flow("wizard_subscription", "zh")
    assert r["phone"] == EXIT_SINGLE
    assert (r["pw_short"], r["pw_mismatch"]) == (tr("zh", "wizard.pw_short", n=3), tr("zh", "wizard.pw_mismatch")), r
    st = privd_status()
    assert st["state"] == "protected" and st["unlock_method"] == "device" and st["language"] == "zh", st
    assert ctl("model")["model"]["subscriptions"][0]["url"] == SUB
    assert len(h.caps) == 1


def test_wizard_with_an_ip_only_link(fresh):
    """向导（英文）：第 2 步改 WiFi（兼容 WPA2），节点地址是 IP 的分享链接，不需要同意；上联口上只有入口。"""
    r, _ = run_flow("wizard_ip_link", "en")
    assert r["phone"] == EXIT_SINGLE
    assert (r["pw_short"], r["pw_mismatch"]) == (tr("en", "wizard.pw_short", n=3), tr("en", "wizard.pw_mismatch")), r
    assert r["wifi"]["ssid"] == "Home-E2E_nomap" and r["wifi"]["compat"] is True, r["wifi"]
    assert (RUN_DIR / "wifi" / "encryption").read_text() == "sae-mixed"
    assert privd_status()["language"] == "en"


def test_wizard_with_an_openconnect_server(fresh):
    """向导（中文）：不导入，填 OpenConnect 服务器（名字 vpn.l9.test、账号、证书指纹）。先说要联系谁，同意以后经 DoH
    解析、加好、自检，手机从 VPS-A 出去；上联口上只有 DoH 和 VPS-A 4443 的 TCP、UDP。密码不在视图和日志里"""
    import test_l9_protocols as l9

    oc_pw = l9._f("oc-password")
    extra = {"OC_SERVER": "vpn.l9.test:4443", "OC_PASSWORD": oc_pw, "OC_PIN": l9.oc_pin()}
    r, h = run_flow("wizard_oc", "zh", extra=extra)
    assert r["phone"] == EXIT_SINGLE
    assert r["oc_name_field"] is False
    assert "vpn.l9.test" in r["consent"], r["consent"]
    assert len(h.caps) == 1
    m = ctl("model")["model"]
    [n] = m["nodes"]
    assert (n["host"], n["protocol"]) == ("vpn.l9.test", "openconnect"), n["host"]
    oc = [json.loads(p["body"]) for p in r["posts"] if p["url"].endswith("/api/openconnect_add")]
    assert [(b["apply"], b["bootstrap"]) for b in oc] == [(True, False), (True, True)], oc
    assert oc_pw not in json.dumps(ctl("view")) and oc_pw not in _log("privd.log")
    assert "vpn.l9.test" not in _log("privd.log")
    assert [u for u, _ in l9.oc_users("dtls")] == ["bob"]


def test_wizard_without_consent_sends_nothing(fresh):
    """不同意首次联网：上联口上一个包都没有（ARP、DHCP 除外），DoH、订阅服务器、上游 DNS 都没被联系过。"""
    r, _ = run_flow("wizard_no_consent", "en")
    assert r["logs_changed"] is False
    assert r["after"]["state"] == "unconfigured" and ctl("model").get("model") is None


def _sent(lang: str, ssid: str) -> set[str]:
    """"正在切换到新 WiFi"的那句话（分钟数按模拟环境里等确认的时间算，界面上至少写 1 分钟）"""
    return {tr(lang, "wifi.sent_text", ssid=ssid, min=m) for m in range(6)}


def test_wifi_name_gets_nomap_in_the_wizard(fresh):
    """"防止定位服务收录"（D92，中文）：设置用 WiFi 的名称以 _nomap 结尾，开关打开、输入框里是去掉后缀的部分；
    输入 MyHome，下面写着、发给设备的、"正在切换"里写的都是 MyHome_nomap；9 个汉字（27 个字节）加上后缀超长，
    当场说、按保存也不发请求。导入这一步（和节点页共用 ImportForm）扫二维码，输入框里是二维码里的链接"""
    r, _ = run_flow("wifi_nomap", "zh")
    assert r["initial"] == {"ssid": "mask-setup", "nomap": True, "final": "mask-setup_nomap"}, r["initial"]
    assert (r["keep_shown"], r["public_notice"]) == (True, False), "普通的镜像：照旧可以保留当前设置（D93）"
    too_long = tr("zh", "wifi.ssid_too_long_nomap", max=26, cjk=8)
    assert r["too_long_live"] == too_long and r["too_long_alert"] == too_long, r
    assert r["sent_after_too_long"] == [], "超长时不发请求"
    assert r["wifi_sent"] == ["MyHome_nomap"], r["wifi_sent"]
    assert r["sent_text"] in _sent("zh", "MyHome_nomap"), r["sent_text"]
    assert r["wifi"]["ssid"] == "MyHome_nomap" and (RUN_DIR / "wifi" / "ssid").read_bytes() == b"MyHome_nomap"
    assert r["qr_wizard"] == (REPO / "web/tests/qr/share-link.txt").read_text().strip()


def test_wifi_password_only_change_keeps_the_name(fresh):
    """只改密码时 WiFi 名称一个字节都不变（D92，英文）：设置用 WiFi（mask-setup_nomap）上只改密码；改成不带后缀的
    "Café-E2E"（关掉开关）；重新打开，开关按现在的名称是关着的，打开时下面写明会变成 Café-E2E_nomap，关回去，只改密码"""
    r, _ = run_flow("wifi_keep_name", "en")
    assert r["setup"] == r["setup_again"] == {"ssid": "mask-setup", "nomap": True, "final": "mask-setup_nomap"}, r
    assert r["sent_setup"] in _sent("en", "mask-setup_nomap"), r["sent_setup"]
    assert r["plain"] == {"ssid": "Café-E2E", "nomap": False, "final": "Café-E2E"}, r["plain"]
    assert (r["toggled"], r["toggled_back"]) == ("Café-E2E_nomap", "Café-E2E"), r
    assert r["sent_plain"] in _sent("en", "Café-E2E"), r["sent_plain"]
    assert r["wifi_sent"] == ["mask-setup_nomap", "Café-E2E", "Café-E2E"], r["wifi_sent"]
    assert (RUN_DIR / "wifi" / "ssid").read_bytes() == "Café-E2E".encode(), "名称一个字节都不变"
    assert (RUN_DIR / "wifi" / "password").read_text() == "keep-name-pass-3", "第三次（只改密码）生效了"


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_public_setup_wifi_must_be_changed_in_the_wizard(fresh, lang):
    """设置用 WiFi 是公开的（D93）：向导第 2 步没有"保留当前设置"，写明原因；改了 WiFi 没人连回来、设备改回设置用 WiFi
    以后，表单回来、规则不变（在第 2 步时，和已经到了导入这一步时）；换掉以后照常往下走。privd 不拒绝任何请求，
    这是界面上的默认做法"""
    r, _ = run_flow("wifi_public", lang)
    assert r["keep_shown"] is False and r["public_text"] == tr(lang, "wifi.public_setup"), r
    a = r["after_revert"]
    assert (a["keep"], a["sent"], a["notice"]) == (False, False, tr(lang, "code.wifi_reverted")), a
    assert a["form"] == {"ssid": "mask-setup", "nomap": True, "final": "mask-setup_nomap"}, "表单按设备上现在的 WiFi 重新填"
    assert r["back_to_wifi"] == {"keep": False, "notice": tr(lang, "code.wifi_reverted")}, r["back_to_wifi"]
    assert r["stays_on_import"] is True
    assert r["wifi"]["ssid"] == "Home-Public-E2E_nomap" and r["wifi"]["setup_wifi_public"] is True, r["wifi"]
    assert r["wifi_sent"] == ["Lost-E2E_nomap", "Lost-E2E-2_nomap", "Home-Public-E2E_nomap"], r["wifi_sent"]
    assert not (RUN_DIR / "setup-wifi-public").exists(), "标记拿掉了：别的测试照普通的镜像"


def test_wizard_wifi_change_reverted_brings_the_form_back(fresh):
    """普通的镜像：向导第 2 步改了 WiFi、没人从新 WiFi 连回来，设备改回原来的；页面回来时"正在切换"换回表单，
    带着设备的提示，照旧可以保留当前设置往下走（以前一直停在"正在切换"，按"下一步"就往下走）"""
    r, _ = run_flow("wifi_revert_wizard", "zh")
    a = r["after_revert"]
    assert (a["sent"], a["keep"], a["public_notice"]) == (False, True, False), a
    assert a["notice"] == tr("zh", "code.wifi_reverted") and a["form"]["final"] == "mask-setup_nomap", a


FACTORY_RADIO = {"country": "US\n", "radio0": "1 auto 20\n", "radio1": "1 auto 80\n"}


@pytest.fixture
def factory_radio():
    """射频回到桩出厂的样子（国家代码 US，两个射频开着、信道自动），privd 重新读一次；收尾时也是"""
    def reset():
        for f, v in FACTORY_RADIO.items():
            (RUN_DIR / "wifi" / f).write_text(v)
        ctl("wifi-join")
    reset()
    yield
    reset()


def test_wizard_country_from_the_browser_time_zone(fresh, factory_radio):
    """国家或地区（W1，D125，英文）：浏览器的时区是柏林，向导第 2 步默认选德国（设备出厂是 US），名字按界面语言；
    "保留当前设置"只改国家代码（请求里没有名称和密码），照样"正在切换"、确认，名称和密码不变；第 2 步没有频段和
    信道、扫码加入"""
    r, _ = run_flow("wizard_country", "en", extra={"UI_TZ": "Europe/Berlin"})
    assert (r["country"], r["country_label"]) == ("DE", "Germany"), r
    assert (r["bands_shown"], r["qr_shown"]) == (False, False), r
    assert r["wifi_posts"] == [{"country": "DE"}], r["wifi_posts"]
    assert r["sent_text"] in _sent("en", "mask-setup_nomap"), r["sent_text"]
    assert (r["wifi"]["country"], r["wifi"]["ssid"]) == ("DE", "mask-setup_nomap"), r["wifi"]
    assert (RUN_DIR / "wifi" / "password").read_text() == "setup-wifi-pw-0"
    assert (RUN_DIR / "wifi" / "kept-radio").read_text().startswith("country=DE\n")


def test_wifi_join_qr_and_bands_on_the_system_page(factory_radio):
    """扫码加入（W4）、频段和信道（W2，中文）："系统"页的 WiFi。二维码识别出来是 WPA3 规范的 Wi-Fi URI（名称、密码是设备上
    现在的），密码默认遮住、点开能看，关掉以后页面上没有它，浏览器存储里也没有；wifi_join 只在点了以后问一次。
    5 GHz 选 100 信道（标着先检测雷达）、40 MHz，密码留空：请求里有名称、国家代码、两个射频，没有密码；生效、确认"""
    ssid, pw = ((RUN_DIR / "wifi" / f).read_text() for f in ("ssid", "password"))
    r, _ = run_flow("wifi_bands", "zh")
    q = r["qr"]
    esc = lambda v: re.sub(r'([\\;,:"])', r"\\\1", v)  # noqa: E731  Wi-Fi URI 的转义（wifiqr.ts）
    assert q["decoded"] == f"WIFI:T:WPA;S:{esc(ssid)};P:{esc(pw)};;", q
    assert (q["ssid"], q["masked"], q["revealed"]) == (ssid, "••••••••", pw), q
    assert q["closed_html_has_password"] is False
    assert (r["join_before"], r["join_posts"]) == (0, 1), r
    assert r["bands"] == ["2g", "5g"] and r["placeholder"] == tr("zh", "wifi.password_keep"), r
    ch = r["channels_5g"]
    assert ch[0] == tr("zh", "wifi.channel_auto") and ch[1] == "36" and tr("zh", "wifi.channel_dfs", ch=100) in ch, ch
    assert len(r["wifi_posts"]) == 1, r["wifi_posts"]
    body = r["wifi_posts"][0]
    assert "password" not in body and body["ssid"] == ssid and body["country"] == "US", body
    assert body["radios"] == [{"name": "radio0", "on": True, "channel": None, "width": 20},
                              {"name": "radio1", "on": True, "channel": 100, "width": 40}], body
    w = r["wifi"]
    assert [(x["channel"], x["width"]) for x in w["radios"]] == [(None, 20), (100, 40)], w
    assert (RUN_DIR / "wifi" / "password").read_text() == pw, "密码留空：沿用现在的"


def test_system_page_opens_the_license_notices():
    """开源软件许可（D94）："系统"页的一行在新标签页里打开 /licenses.txt：纯文本，同源，原来的页面不动"""
    r, _ = run_flow("licenses", "en")
    link = dict(r["link"])
    text = link.pop("text")
    assert link == {"href": "/licenses.txt", "target": "_blank", "rel": "noopener noreferrer"}, r["link"]
    # 整行是一个链接（D100）：名称、说明和"查看"
    assert text.startswith(tr("en", "system.licenses")) and text.rstrip().endswith(tr("en", "system.licenses_open")), text
    p = r["popup"]
    assert (p["url"], p["type"]) == ("https://10.88.1.1/licenses.txt", "text/plain"), p
    assert all(p["has"].values()) and p["length"] > 1000, p
    assert r["still_on_system"] is True


def test_import_from_a_qr_code_image():
    """扫描二维码导入（D91，英文）：图片在浏览器里识别（jsQR 是单独的文件，选了图片才下载，privweb 照样提供），
    识别出来的链接放进输入框，按"识别"才发给设备、出预览。照片（1800×1350、转了角度、透视、噪点）也认得；
    没有二维码、不是图片、超过 15 MB 各有各的说明。发给设备的只有识别出来的文字：每个 POST 都是小小的 JSON，
    没有图片的字节；导入的请求只有按"识别"的那一次，内容正好是链接"""
    r, _ = run_flow("import_qr", "en")
    link = r["link"]
    assert r["chunk_before"] == [] and len(r["chunk_after"]) == 1, (r["chunk_before"], r["chunk_after"])
    assert r["clean"] == link and r["photo"] == link
    assert r["posts_before_check"] == 0, "识别出来以后不自动提交"
    assert r["preview"] == tr("en", "import.preview_title@one"), r["preview"]
    assert (r["none"], r["unreadable"], r["too_large"]) == (
        tr("en", "import.qr_none"), tr("en", "import.qr_unreadable"), tr("en", "import.qr_too_large", mb=15))
    smallest = min(r["fixture_bytes"])
    for post in r["posts"]:
        assert post["type"] == "application/json" and post["len"] < 1024 < smallest, post
        body = json.loads(post["body"])
        assert not any(m in post["body"] for m in ("IHDR", "IDAT", "iVBORw0KGgo", "data:image", "/9j/")), post
        if post["url"].endswith("/api/import"):
            assert body["input"] == link, body
    imports = [p for p in r["posts"] if p["url"].endswith("/api/import")]
    assert len(imports) == 1 and json.loads(imports[0]["body"])["apply"] is False, imports


def test_ech_shown_on_the_group_page_and_in_the_preview():
    """ECH（D117）：节点行写"ECH（公共名称 cdn-ech.test）"，群组页有 ECH 的说明（俄罗斯）；粘贴开着 ECH、没给配置的
    节点，预览写明经 ECH 连接和公共名称（配置经隧道查到）"""
    import test_l2_ech as l2

    l2.with_cdn(l2.CURRENT)
    out = [{"type": "vless", "tag": "CDN-ECH", "server": l2.A, "server_port": l2.PORT, "uuid": l2.VL,
            "tls": {"enabled": True, "server_name": "hidden.cdn.test", "certificate": l2.CERT, "ech": {"enabled": True}},
            "transport": {"type": "ws", "path": "/cdn", "headers": {"Host": "hidden.cdn.test"}}}]
    r, _ = run_flow("ech", "zh", extra={"ECH_INPUT": json.dumps({"outbounds": out})})
    assert r["node"] == "· " + tr("zh", "nodes.ech", name="cdn-ech.test"), r["node"]
    assert r["note"] == tr("zh", "nodes.ech_note"), r["note"]
    assert r["preview"] == tr("zh", "import.ech@one", names="cdn-ech.test"), r["preview"]


def test_openvpn_account_openconnect_form_and_inner_only_import():
    """第三批协议的界面（L9，中文）：要账号的 .ovpn 粘贴进去就出现账号栏，账号随每次导入请求发给设备，导入以后立即使用
    这条线路（手机从 VPS-A 出去）；OpenConnect 表单检查、添加，说明建了线路；SOCKS5 链接导入成群组，预览和完成时都说
    只能放在第 2 跳及以后，没有"立即使用"开关。账号和密码不在视图里"""
    import test_l9_protocols as l9

    pw = l9._f("ovpn-password")
    oc_pw = l9._f("oc-password")
    extra = {"OVPN_TCP": l9.tcp_ovpn(), "OVPN_PASSWORD": pw, "OC_SERVER": f"{l9.A}:4443", "OC_PASSWORD": oc_pw,
             "OC_PIN": l9.oc_pin(), "SOCKS_LINK": f"socks5://l9:socks-sim-password@{l9.B}:1080#S5"}
    r, _ = run_flow("l9", "zh", extra=extra)
    assert r["ovpn_use_switch"] is True
    assert r["after_ovpn"] == l9.A and r["active_is_ovpn"], r
    assert r["oc_msg"] == tr("zh", "oc.added"), r["oc_msg"]
    assert r["socks_account_card"] is False
    assert r["inner_notice"] == tr("zh", "import.inner_only_preview"), r
    assert r["inner_msg"] == tr("zh", "code.inner_only_added"), r
    assert r["inner_use_switch"] is False
    assert {"openvpn", "openconnect", "socks"} <= set(r["protocols"]), r["protocols"]
    imports = [json.loads(p["body"]) for p in r["posts"] if p["url"].endswith("/api/import")]
    ovpn = [b for b in imports if "auth-user-pass" in b["input"]]
    assert len(ovpn) == 2 and all(b["account"] == {"username": "alice", "password": pw} for b in ovpn), ovpn
    assert all("account" not in b for b in imports if "socks5://" in b["input"]), imports
    for secret in (pw, oc_pw):
        assert secret not in json.dumps(ctl("view")), "账号不应出现在视图里"


def test_unlock_after_restart_and_login():
    """口令模式：privd 重启以后页面自己变成解锁页，锁着的时候手机上不了网；输错的提示和登录页一样；
    连续输错只说"请稍等"，不说次数。"""
    r, _ = run_flow("unlock", "zh")
    assert r["locked_phone"] is None, "锁着的时候手机上不了网"
    assert r["unlocked_phone"] == EXIT_MULTI and r["no_reload"] is True
    assert r["wrong_same"] is True and r["saw_wait"] is True and r["counter_shown"] is False


def test_wizard_calibrates_the_clock_from_the_browser(fresh):
    """新设备的时钟慢了半小时：初始化以后按浏览器的时间校准，向导上说一句（D85）"""
    r, _ = run_flow("clock_wizard", "zh")
    c = r["clock"]
    assert c["state"] == "browser", c


def test_overview_offers_clock_calibration_when_the_line_is_down():
    """线路断了、设备的时钟和浏览器相差 45 分钟：总览上提示，按一下按浏览器的时间校准；之后又被一个钟快了的浏览器
    校准过（状态是"按浏览器校准"）：照样提示、照样能改回来；线路恢复以后经隧道对上"""
    r, _ = run_flow("clock_overview", "en")
    assert r["after_set"]["state"] == "browser", r["after_set"]
    assert r["after_second"]["state"] == "browser" and abs(r["after_second"]["now"] / 1000 - time.time()) < 60, \
        "按浏览器校准过的设备，另一个浏览器看到相差很多时照样能改回来"
    assert r["synced"]["state"] == "synced"


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_overview_names_an_ipv6_uplink(lang):
    """IPv6 上联（§6.10）：总览"本设备"一行写"已连接（IPv6）""已连接（IPv6，经 NAT64）"。模拟环境的内核没有 IPv6，
    状态的回复在浏览器里改写；状态里的 uplink_family 由虚拟机的 test_vm_ipv6.py 检查"""
    r, _ = run_flow("uplink_family", lang)
    assert r["labels"] == {"ipv6": tr(lang, "overview.uplink_up_ipv6"),
                           "ipv6_nat64": tr(lang, "overview.uplink_up_ipv6_nat64")}, r["labels"]


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_overview_marks_a_fast_path_line(lang):
    """快速通道（D137，§9）：当前线路的网段走快速通道时，总览的"当前线路"旁边显示"快速通道"，平时没有。
    模拟环境的内核没有 WireGuard，状态的回复在浏览器里改写；状态里的 fast_lines 由虚拟机的 test_vm_kwg.py 检查"""
    r, _ = run_flow("fast_path", lang)
    assert r["before"] == 0, r
    assert r["chip"] == tr(lang, "overview.fast_path") and r["tip"] == tr(lang, "overview.fast_path_tip"), r


def test_overview_shows_hop_latency_and_throughput():
    """总览（§12.2、D129）：两跳都显示延迟；客户端在下载（/slow 每秒一行）时，第二次询问以后显示当前吞吐，下载不是 0"""
    dl = subprocess.Popen(["ip", "netns", "exec", "ms-client", "curl", "-sS", "-m", "70", "-o", "/dev/null",
                           f"http://{WEB}/slow"])
    try:
        r, _ = run_flow("hop_stats", "zh")
    finally:
        dl.kill()
        dl.wait()
    assert len(r["hops"]) == 2 and all(re.search(r" · (\d+|<1) ms$", h) for h in r["hops"]), r["hops"]
    m = re.fullmatch(r"↓ ([\d.]+) (bps|Kbps|Mbps|Gbps) ↑ ([\d.]+) (bps|Kbps|Mbps|Gbps)", r["throughput"])
    assert m and float(m.group(1)) > 0, r["throughput"]


def test_change_exit_ip_from_the_overview():
    """总览上的"更换出口 IP"（D130）：出口群组有两个节点（固定用 VPS-B）时有这一项，点了以后出口换成 VPS-A，
    说明里有新节点和群组的名字"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    g = next(x for x in m["groups"] if x["id"] == "g-exit")
    g.update(members=["vpsb", "vpsa"], policy="manual", selected="vpsb")
    path = RUN_DIR / "ui-e2e-model.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]
    try:
        r, _ = run_flow("new_exit", "zh")
        assert (r["before"], r["after"]) == (EXIT_MULTI, EXIT_SINGLE), r
        assert r["msg"] == tr("zh", "overview.new_exit_ok", node="VPS-A", group=g["name"]), r["msg"]
    finally:
        assert ctl("apply", str(SIM_DIR / "model.json"))["ok"]


def test_devices_page_renames_blocks_and_unblocks():
    """设备页（D131）：总览上"在线设备"一行进去；手机（浏览器所在的设备）标"当前设备"，详情里没有拉黑、写明原因；
    有线口上的电脑可以改名、拉黑（先确认），拉黑后它上不了网、出现在"已拉黑"里；取消拉黑后恢复"""
    import test_devices
    import test_wired

    test_devices._clear_devices()
    test_wired.reset_wired()
    test_wired.replug()
    test_wired.wait_port("open", timeout=test_wired.CHECK + test_wired.RECHECK + 8)
    test_wired.as_pc()
    pc = link_mac("wired", "w0")
    try:
        assert test_devices._pc_http() is not None
        r, _ = run_flow("devices", "zh", extra={"PC_MAC": pc})
        n = int(re.match(r"\d+", r["count"]).group())
        assert n >= 2 and r["count"] == tr("zh", "overview.devices_n", n=n), r["count"]
        phone = link_mac("client", "c0")
        assert [x["mac"] for x in r["rows"] if x["self"]] == [phone], r["rows"]
        assert r["self_hint"] == tr("zh", "devices.self_hint") and r["self_block"] is False, r
        assert r["renamed"] == tr("zh", "devices.renamed"), r["renamed"]
        assert r["blocked_msg"] == tr("zh", "devices.blocked_ok", name="Study PC"), r["blocked_msg"]
        assert "Study PC" in r["blocked"] and pc in r["blocked"], r["blocked"]
        assert r["pc_blocked"] is None, "拉黑以后电脑不该上得了网"
        assert r["unblocked_msg"] == tr("zh", "devices.unblocked_ok", name="Study PC"), r["unblocked_msg"]
        assert r["pc_unblocked"] is not None, "取消拉黑以后电脑应该上得了网"
        assert r["pc_row"].startswith("Study PC"), r["pc_row"]
    finally:
        test_devices._clear_devices()
        test_wired.reset_wired()
        test_wired.replug()


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_device_line_on_the_devices_page(lang):
    """给设备指定线路（D148）：在设备的详情里选一条线路、保存，这台设备从那条线路的出口出去，列表里写着；改名不影响它；
    "检查当前设备"不拿当前线路的出口去比；线路断了时总览写明（不说成分流规则）、状态仍是已保护；改回跟随就恢复"""
    import test_devices

    test_devices._clear_devices()
    try:
        r, _ = run_flow("device_line", lang)
        names = {c["id"]: c["name"] for c in ctl("model")["model"]["chains"]}
        assert r["options"][0] == ["", tr(lang, "devices.follow")]
        assert [o[0] for o in r["options"][1:]] == list(names), r["options"]
        assert r["options"][1][1] == f"{names['c1']} · {tr(lang, 'lines.in_use')}", r["options"]
        assert r["first"] == ["", True], "没改时不能保存"
        assert (r["before"], r["after"], r["down_http"], r["end"]) == (EXIT_SINGLE, EXIT_MULTI, None, EXIT_SINGLE), r
        assert r["saved"] == tr(lang, "devices.line_saved", line=names["c3"]), r["saved"]
        assert r["now"] == names["c3"], r["now"]
        assert [(d["name"], d["line"]["chain"]) for d in r["model"]] == [("My phone", "c3")], r["model"]
        assert tr(lang, "devices.via", line=names["c3"]) in r["row"] and "My phone" in r["row"], r["row"]
        # 那条线路的出口还没实测过时无法比对；测过就是通过。不会拿当前线路的出口去比、说"地址不一致"
        assert r["check"]["state"] in ("pass", "no_exit") and EXIT_MULTI in r["check"]["text"], r["check"]
        assert (r["down_state"], r["down_split"]) == ("protected", False), r
        assert tr(lang, "devices.down_title", names=names["c3"]) in r["down_text"], r["down_text"]
        assert r["failed"] == tr(lang, "devices.line_failed", line=names["c3"]), r["failed"]
    finally:
        test_devices._clear_devices()


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_client_check_on_the_devices_page(lang):
    """浏览器端的客户端自检（I2，D132）：设备页的"检查当前设备"，点了才检测。WebRTC 经隧道访问 stun.cloudflare.com
    （模拟环境里由网站的 STUN 服务器扮演），反射回来的地址是出口：通过，写出出口 IP；IPv6 写明 WebRTC 没有经 IPv6
    拿到地址（模拟环境的线路没有 IPv6）；DNS 显示无法检测。检测期间上联口上只有发往入口的包，STUN 服务器收到的
    请求都来自出口；管理界面的 CSP 没有拦 WebRTC（ui_runner 查 CSP 违规和只请求同源）。"""
    log = RUN_DIR / "web.log"
    before = len(log.read_text().splitlines())
    r, h = run_flow("client_check", lang, extra={"CAP": "entry"})
    assert len(h.caps) == 1
    assert r["before"] is False, "没点开始检测就有结果"
    assert r["webrtc"]["state"] == "pass", r
    assert tr(lang, "check.webrtc_pass", ip=EXIT_MULTI) in r["webrtc"]["text"], r["webrtc"]
    assert r["ipv6"]["state"] == "none" and tr(lang, "check.ipv6_none") in r["ipv6"]["text"], r["ipv6"]
    assert r["dns"]["state"] == "unavailable" and tr(lang, "check.dns_text") in r["dns"]["text"], r["dns"]
    assert r["again"] == tr(lang, "check.again")
    stun_from = {ln.split()[1] for ln in log.read_text().splitlines()[before:] if ln.startswith("stun ")}
    assert stun_from == {EXIT_MULTI}, stun_from


def test_client_check_under_lockdown():
    """紧急断网开着：STUN 没有回应，WebRTC 显示"无法确认"（不算通过），IPv6 也无法确认；上联口上没有发往入口以外的包
    （run_flow 查抓包）"""
    ctl("lockdown", "on")
    try:
        r, _ = run_flow("client_check", "zh", extra={"CAP": "entry", "LOCKDOWN": "1"})
        assert r["webrtc"]["state"] == "no_reply" and tr("zh", "check.webrtc_no_reply") in r["webrtc"]["text"], r
        assert r["ipv6"]["state"] == "unknown", r["ipv6"]
    finally:
        ctl("lockdown", "off")
        assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=30)


def _summary(lang: str, m: dict) -> str:
    return tr(lang, "backup.summary", nodes=len(m["nodes"]), chains=len(m["chains"]),
              subscriptions=len(m.get("subscriptions", [])), split_rules=len(m.get("split_rules", [])),
              devices=len(m.get("devices", [])))


def test_backup_download_and_restore_on_the_system_page():
    """系统页的备份与恢复（S-2，D133）：密码错误时说密码错；下载的文件名带日期、开头是格式标记（ui_runner 查过下载
    没有请求别的来源）；不是备份的文件、做备份时的密码输错都写明；读取以后先看摘要和"会被替换"，恢复以后照常保护"""
    m = ctl("model")["model"]
    r, _ = run_flow("backup", "zh")
    assert r["wrong"] == tr("zh", "auth.wrong"), r["wrong"]
    assert re.fullmatch(r"lynhold-backup-\d{4}-\d{2}-\d{2}\.bin", r["filename"]), r["filename"]
    assert r["head"] == "MASKBAK1" and r["size"] < 2 << 20, r
    assert r["picked"] == r["filename"], r["picked"]
    assert r["downloaded"] == tr("zh", "backup.downloaded") and r["password_left"] == "", r
    assert r["invalid"] == tr("zh", "code.backup_invalid"), r["invalid"]
    assert r["auth_failed"] == tr("zh", "code.backup_auth_failed"), r["auth_failed"]
    assert r["summary"] == _summary("zh", m) and r["replace"] is True, r
    assert r["restored"] == tr("zh", "backup.restored"), r["restored"]
    assert privd_status()["state"] == "protected"
    assert wait_until(lambda: client_http() == EXIT_MULTI, timeout=15)


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_duress_password_on_the_system_page(lang):
    """系统页的胁迫密码（S-1，D134）：先说清除什么、建议先备份；两次不一致、和管理员密码太像、管理员密码错都写明；
    保存以后输入框清空，keystore 的字段和长度不变、只换了胁迫口令那几个；删除也一样。另一个浏览器在登录页输入胁迫
    密码：提示和密码错误一样，设备回到首次启动的向导（之后 healthy 从首次启动重新来）"""
    r, _ = run_flow("duress", lang)
    for k in ("wipe.item1", "wipe.item2", "wipe.item3", "wipe.item4"):
        assert tr(lang, k) in r["intro"], (k, r["intro"])
    assert r["mismatch"] == tr(lang, "duress.mismatch"), r["mismatch"]
    assert r["same"] == tr(lang, "code.duress_same"), r["same"]
    assert r["wrong"] == tr(lang, "auth.wrong"), r["wrong"]
    assert r["saved"] == tr(lang, "duress.set_ok") and r["left"] == ["", "", ""], r
    assert r["cleared"] == tr(lang, "duress.clear_ok"), r["cleared"]
    assert r["keystore_set"]["shape"] == r["keystore_clear"]["shape"], r
    assert r["keystore_set"]["duress"] != r["keystore_clear"]["duress"], r
    assert r["login"] == tr(lang, "auth.wrong"), r["login"]
    st = wait_until(lambda: (s := privd_status())["unlock_method"] is None and s, timeout=30)
    assert st and st["state"] == "unconfigured", st


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_own_server_on_the_system_page(lang):
    """系统页的"自己的服务器"（T-2，D136）：行上写着已设置；说明回显服务的要求、明文的风险；地址本身不显示，输入框是空的。
    样子不对（https）、经线路拿不到出口 IP（端口上没有服务）都写明原因、不保存；清空以后写明改用公共的检测地址和对时
    主机，视图里 echo 是 false；再设回去，输入框清空。回到系统页，时间那一行写着时间源是自己的服务器"""
    r, _ = run_flow("own_server", lang)
    assert tr(lang, "system.echo") in r["row"] and tr(lang, "echo.on") in r["row"], r["row"]
    assert r["source"] in (tr(lang, "time.via_echo"), tr(lang, "time.via_hosts")), r["source"]
    for k in ("echo.intro", "echo.service", "echo.plain", "echo.current_on"):
        assert tr(lang, k) in r["intro"], (k, r["intro"])
    assert r["field"] == "", "地址本身不回给页面"
    assert r["invalid"] == tr(lang, "code.echo_url_invalid"), r["invalid"]
    assert r["unreachable"] == tr(lang, "code.echo_unreachable"), r["unreachable"]
    assert r["unreachable_left"] == "http://93.184.216.34:81/ip", "没保存的地址留在输入框里，改一下再试"
    assert r["cleared"] == tr(lang, "echo.cleared") and r["state_off"] == tr(lang, "echo.current_off"), r
    assert r["clear_shown"] is False and r["view_off"] is False, r
    assert r["saved"] == tr(lang, "echo.saved") and r["state_on"] == tr(lang, "echo.current_on"), r
    assert r["saved_left"] == "" and "93.184.216.34" not in r["body"], "保存以后输入框清空，页面上没有地址"
    assert r["source_after"] == tr(lang, "time.via_echo"), r["source_after"]
    assert tr(lang, "echo.on") in r["row_after"], r["row_after"]
    assert ctl("model")["model"]["echo_url"] == "http://93.184.216.34/"


@pytest.fixture
def backup_file():
    """紧急清除以前下载的备份（经 privd 的控制接口导出，和界面下载的是同一个东西）"""
    from test_web import login as socket_login
    from test_web import web

    data = web({"cmd": "backup_export", "password": SIM_PASSWORD}, session=socket_login())["backup"]
    p = RUN_DIR / "ui-backup.bin"
    p.write_bytes(base64.b64decode(data))
    os.chmod(p, 0o644)
    yield p, ctl("model")["model"]
    p.unlink(missing_ok=True)


def test_wizard_restores_from_a_backup(backup_file, fresh):
    """首次启动向导第 3 步"从备份恢复"（D133）：清除以前下载的备份，设好管理员密码以后选文件、输入做备份时的密码、
    读取（向导里不说"会被替换"：还没有配置）、恢复，进入自检，出口是备份里的线路；恢复时上联口上只有发往入口的包"""
    path, m = backup_file
    r, h = run_flow("wizard_backup", "en", extra={"BACKUP_FILE": str(path)})
    assert len(h.caps) == 1
    assert r["first_text"] is True and r["replace"] is False, r
    assert r["summary"] == _summary("en", m), r["summary"]
    assert r["phone"] == EXIT_MULTI, r["phone"]


def test_wizard_restore_with_the_line_down(backup_file, fresh):
    """向导里从备份恢复时出口 VPS 停着（D133）：配置照样保存，第 4 步写明已保存、线路恢复后自动恢复，"进入总览"
    看到断网保护中；VPS 回来以后不用做什么就回到已保护。上联口上只有发往入口的包"""
    path, _ = backup_file
    r, h = run_flow("wizard_backup", "zh", extra={"BACKUP_FILE": str(path), "LINE_DOWN": "1"})
    assert len(h.caps) == 1
    assert r["kept"] == tr("zh", "wizard.check_kept"), r["kept"]
    assert r["phone"] == EXIT_MULTI, r["phone"]


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_overview_explains_a_held_wired_port(lang):
    """§7.3、D107：有线口上接着另一台路由器时总览上说明口已隔离、看到了什么、怎么处理，系统页的网口一栏标"已隔离"
    （角色固定、只显示，D108）；拿走以后提示消失，重新检测通过后放开"""
    r, _ = run_flow("port_held", lang)
    assert r["held"]["state"] == "held" and r["held"]["signal"] == "dhcp_server", r["held"]
    assert tr(lang, "port.held_title", port="lan1") in r["hint"], r["hint"]
    assert tr(lang, "port.signal.dhcp_server") in r["hint"], r["hint"]
    assert r["system"] == {"eth0": tr(lang, "port.state.up"), "lan1": tr(lang, "port.state.held")}, r["system"]
    assert tr(lang, "port.fixed_hint", uplink="eth0") in r["port_hint"], r["port_hint"]
    assert r["after"]["state"] == "open", r["after"]


def check_http_warning(r: dict) -> None:
    """登录页之前有没有出"始终使用安全连接"的提示页（ui_e2e.js 记下它的标题）。Chrome 154 起默认会出；开发机上的
    Chrome 可能被管理策略关掉了这一项（发现 83），只有 PORTAL_HTTP_WARNING=1（CI）时要求出现"""
    titles = ("Site is not secure", "网站不安全")  # 提示页的标题随浏览器自己的语言
    if os.environ.get("PORTAL_HTTP_WARNING") == "1":
        assert r.get("http_warning") in titles, r.get("http_warning")
    else:
        assert r.get("http_warning") in (None, *titles), r.get("http_warning")


@pytest.mark.parametrize("lang,mode", [("zh", "reset"), ("en", "drop")])
def test_portal_login_from_the_overview(lang, mode):
    """需要网页登录的上联（§6.9、D114）：总览上说明此网络需要网页登录和代价；在这台设备上登录以后窗口打开，
    登录页的链接是检测地址的明文 HTTP，在新标签页里打开（Chromium 默认先试 https：登录网关对 443 回重置、不回应
    两种各一遍，都打得开）；登录以后窗口自己关掉，线路恢复。管理界面这一页只请求它自己（check_common）；
    登录页的请求只发往检测地址。Chrome 154 起默认打开"始终使用安全连接"：https 不通时先出提示页，界面写明选
    "继续访问网站"，测试照着点（docs/sim-findings.md 发现 83）。CI 上（PORTAL_HTTP_WARNING=1）提示页一定要出现"""
    r, _ = run_flow("portal_login", lang, extra={"PORTAL_443": mode})
    assert r["detected"] == {"state": "required", "host": "captive.apple.com"}, r["detected"]
    assert tr(lang, "portal.title") in r["card"] and tr(lang, "portal.cost") in r["card"], r["card"]
    assert tr(lang, "portal.window_device", ip="10.88.1.100") in r["window"], r["window"]
    assert r["href"] == "http://captive.apple.com/", r["href"]
    assert r["opened"]["window_ip"] == "10.88.1.100" and r["opened"]["window_secs"] > 0, r["opened"]
    assert tr(lang, "portal.http_hint") in r["window"], r["window"]
    assert r["popup_title"] == "Hotel WiFi"
    check_http_warning(r)
    hosts = {re.match(r"^[A-Z]+ https?://([^/]+)/", u).group(1) for u in r["other"]}
    assert hosts == {"captive.apple.com"}, r["other"]
    # 浏览器先试 https（HTTPS 自动升级），不通以后退回 http，打开登录页
    assert r["https_upgrades"] == "enabled"
    assert r["other"][:3] == ["GET http://captive.apple.com/", "GET https://captive.apple.com/",
                              "GET http://captive.apple.com/"], r["other"]
    assert "POST http://captive.apple.com/login" in r["other"], r["other"]
    assert r["after"]["state"] == "none" and "window_secs" not in r["after"], r["after"]


def test_wizard_pauses_for_a_web_login(fresh):
    """向导里遇到网页登录（§6.9）：同意首次联网以后加密 DNS 被登录网关挡着，检测出要登录，导入暂停（不退回明文 DNS），
    显示"此网络需要网页登录"；在这台设备上登录、打开登录页、登录以后显示"网页登录已完成"，"继续导入"不用再同意一次，
    照常走完，手机从出口出去"""
    r, _ = run_flow("wizard_portal", "zh")
    assert tr("zh", "portal.wizard_text") in r["card"], r["card"]
    assert tr("zh", "portal.retry_title") in r["retry"], r["retry"]
    assert r["popup_title"] == "Hotel WiFi"
    check_http_warning(r)
    assert r["phone"] == EXIT_SINGLE
    imports = [json.loads(p["body"]) for p in r["posts"] if p["url"].endswith("/api/import")]
    assert [i["bootstrap"] for i in imports] == [False, True, True], imports
    assert {re.match(r"^[A-Z]+ https?://([^/]+)/", u).group(1) for u in r["other"]} == {"captive.apple.com"}, r["other"]
    assert r["https_upgrades"] == "enabled" and "GET https://captive.apple.com/" in r["other"], r["other"]


def test_switch_line_and_rollback():
    r, _ = run_flow("switch_line", "zh")
    assert r["after_switch"] == EXIT_SINGLE and r["back"] == EXIT_MULTI
    assert r["after_rollback"]["line"] == "c1" and r["after_rollback"]["state"] == "protected", r["after_rollback"]


def test_line_down_and_recovery_without_reload():
    r, _ = run_flow("line_down", "zh")
    assert r["down_phone"] is None and r["no_reload"] is True


def test_split_rules_from_the_lines_page():
    """分流规则（D99）：新建（不合格的行说出行号、不提交）、生效、规则线路断了的提示和恢复、删除"""
    r, _ = run_flow("split", "zh")
    assert r["line"] == "c1" and r["default_chain"] == "c2", "新建时默认选当前线路以外的第一条"
    assert r["count_before"] == tr("zh", "split.none") and r["count_after"] == tr("zh", "split.none")
    assert r["bad_posted"] == 0, "有不合格的行时什么都不提交"
    assert r["saved"] == [{"id": "rule-1", "name": "视频", "chain": "c2", "domains": ["full.site.test"],
                           "suffixes": ["sfx.site.test"], "keywords": ["kwmatch"], "cidrs": ["93.184.216.50/32"]}], r["saved"]
    assert (r["matched"], r["other"]) == (EXIT_MULTI, EXIT_SINGLE)
    assert r["down_state"] == "protected"
    assert (r["down_matched"], r["down_other"]) == (None, EXIT_SINGLE), "命中的网站不改走当前线路"
    assert r["after_delete"] == []


def test_nodes_import_pin_rename_and_refusals():
    r, _ = run_flow("nodes", "en")
    assert r["pinned"] and r["pinned"]["id"], r["pinned"]
    assert r["auto"]["policy"] == "latency" and r["auto"]["pinned"] is None, r["auto"]
    assert r["rename_pids"][0] == r["rename_pids"][1], "改名不重启引擎"
    assert "line" in r["group_refusal"].lower(), r["group_refusal"]


def test_pinned_node_down_then_back_to_automatic():
    """固定的节点断了，按页面上的提示改回自动：引擎测一轮，换到还通的那个节点。
    测延迟的地址用模拟环境里的网站（默认的地址在模拟环境里不存在，自动群组永远测不通，和 test_groups.py 一样）"""
    m = json.loads((SIM_DIR / "model.json").read_text())
    m["probe_url"] = f"http://{WEB}/"
    path = RUN_DIR / "ui-e2e-model.json"
    path.write_text(json.dumps(m))
    assert ctl("apply", str(path))["ok"]
    r, _ = run_flow("pinned_down", "zh")
    assert r["recovered"]["state"] == "protected" and r["phone"] == EXIT_SINGLE
    assert r["use_now_default"] is False and r["active_after_import"] is True, "导入后直接用它：打开以后切过去"
    assert r["down_import"] is False, "还有别的线路、能换节点时不该让人去导入"
    assert r["group_title"] == "E2E 两个入口", "换一个节点：直接打开那个群组"


def test_subscription_update_applies_what_the_user_confirmed():
    """管理界面里看了订阅更新的预览（A），这期间机场换了内容（B，多一个局域网地址的节点）：按"应用变更"，应用的是 A，
    不再拉取（D89 的返工 A）"""
    r, _ = run_flow("sub_confirm", "zh")
    assert r["result"]["names"] == ["R1", "R2", "R3"], r["result"]
    assert r["result"]["fetches"] == 1, r["result"]


def test_import_another_node_while_the_line_is_down():
    """断网保护中照总览的建议导入别的节点（发现 46）：当前线路是 REALITY 多跳（c3），导入和改用新线路在同一个事务里。
    连不上的节点整个导入回退，什么都没加；能连上的节点导入以后就用上它，手机回到 VPS-A 出口"""
    base = SIM_DIR / "model.json"
    assert ctl("apply", str(base))["ok"]
    sim("switch-line", "c3")
    hy2 = next(x for x in LINKS.splitlines() if x.startswith("hy2://"))
    dead = f"ss://YWVzLTI1Ni1nY206eA@{ENTRY[0]}:9#E2E-DEAD"
    try:
        r, _ = run_flow("import_when_down", "zh", extra={"DEAD_LINK": dead, "HY2_LINK": hy2})
        assert r["use_now_default"] is True, "当前线路用不了时默认导入完就用它"
        assert r["after_dead"] == {"added": 0, "state": "fail_closed"}, r["after_dead"]
        assert r["after_good"] == {"added": 1, "active_is_new": True, "state": "protected", "phone": EXIT_SINGLE}, \
            r["after_good"]
        assert r["stale_rollback"] is False, "成功导入以后，总览上不该留着先前那次的\"已回退\""
    finally:
        assert ctl("apply", str(base))["ok"]


def test_down_advice_matches_the_reason():
    """断网保护中的下一步只给做得成的：当前线路（订阅的群组）断了，系统线路就是它，不给"更新订阅"，给切换线路；
    隧道程序停了，说明原因在隧道程序，不给切换线路、导入。订阅卡片上有用量（按 1024 进位）和到期日"""
    r, _ = run_flow("down_advice", "zh")
    assert r["line_has_sub"] is True and r["lines"]["system"] == r["lines"]["active"], r["lines"]
    assert r["update_offered"] is False
    assert r["usage"] == tr("zh", "import.usage", used="4 GB", total="100 GB"), r["usage"]
    assert r["expire"] == tr("zh", "nodes.sub_expire", date="2027年6月30日"), r["expire"]
    assert r["sub_line"].startswith("www.site.test · "), r["sub_line"]
    assert r["device"] == {"switch": False, "import": False, "line_text": False}, r["device"]


@pytest.mark.sub_update
def test_held_subscription_update_from_the_node_page():
    """订阅的定时检查让一次变更等待确认（D89）：节点页上看得到，点开是手动更新的预览，确认以后应用；
    群组里有定时更新的开关和上次检查的结果，关掉开关只保存、引擎不重启"""
    r, _ = run_flow("sub_update", "zh")
    assert r["auto_before"] is True and r["auto_after"] is False, r
    assert tr("zh", "nodes.sub_r_held", why="")[:6] in r["last_held"], r["last_held"]
    assert tr("zh", "nodes.sub_r_applied") in r["last_after"], r["last_after"]
    assert r["members"] == 3
    assert r["pids"][0] == r["pids"][1], "开关引擎看不到：只保存"


def test_wifi_change_reverts_when_nobody_comes_back():
    (RUN_DIR / "wifi" / "no-radio").unlink(missing_ok=True)
    r, _ = run_flow("wifi", "en")
    assert r["reverted"]["setup"] is True and r["reverted"]["awaiting_confirm"] is False, r["reverted"]


def test_lockdown_from_the_page():
    """紧急断网：手机上不了网、查不到名字，上联口上没有手机的包；页面照样打得开（HTTPS），在页面上恢复。"""
    r, _ = run_flow("lockdown", "zh")
    d = r["during"]
    assert d["http"] is None and d["dig"] == [] and d["dig8"] == [] and d["page"] == 200, d
    assert r["after"] == EXIT_MULTI


def test_wipe_by_holding():
    """紧急清除：按住不到 3 秒什么都不发生；按满 3 秒清除（已登录，不用密码），回到向导"""
    r, _ = run_flow("wipe", "en")
    assert r["short_hold"]["unlock_method"] == "passphrase", "没按满 3 秒不清除"
    assert r["after"]["unlock_method"] is None and r["after"]["state"] == "unconfigured"


def test_language_is_stored_on_the_device():
    r, _ = run_flow("language", "zh")
    assert r["device"] == "en" and r["device_back"] == "zh" and r["title"] == "Router"


def test_session_loss_keeps_typed_input_and_reconnects():
    r, _ = run_flow("session", "zh")
    assert r["kept"] == "没保存的线路名" and r["kept_after_restart"] == "没保存的线路名"


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_screenshots_of_every_screen(lang):
    (RUN_DIR / "wifi" / "no-radio").unlink(missing_ok=True)
    r, _ = run_flow("screens", lang, timeout=600)
    assert r["recovered"] == EXIT_MULTI
    assert r["overflow"] == [], f"页面横着溢出（宽度:页:实际宽度）：{r['overflow']}"
    assert len(r["shots"]) >= 30, r["shots"]
    # 深色模式：四页的底色都是深色配色的 --bg（#0C111D）
    assert r["dark_bg"] == ["rgb(12, 17, 29)"] * 4, r["dark_bg"]


# ---------------- 设备密钥在 TPM 里（D81）：模拟环境没有 TPM，用测试后端演这几种情况 ----------------

DEVKEY = RUN_DIR / "devkey"


def _stop_privd() -> None:
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "router-singbox.pid"), timeout=5)


def _restart_privd() -> None:
    _stop_privd()
    sim("start-privd", "none")


@pytest.fixture
def no_tpm():
    """"没有 TPM"：测试后端的目录里放一个 absent（privd 启动时检查一次，所以要重启 privd）"""
    DEVKEY.mkdir(exist_ok=True)
    (DEVKEY / "absent").write_text("")
    _restart_privd()
    yield
    (DEVKEY / "absent").unlink(missing_ok=True)
    _restart_privd()


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_no_tpm_wizard_falls_back_to_password(fresh, no_tpm, lang):
    """没有能用的 TPM：向导第 1 步说明改用密码解锁、断电重启后要输入管理员密码才能恢复上网，初始化成口令模式；
    走完向导照常上网（上联口只有入口）；系统页里设备绑定是灰的、写明原因（D81）。"""
    # 清除以后 privweb 换新证书（2 秒内）：等它换好，再从手机这边问公开的状态
    assert wait_until(lambda: (RUN_DIR / "privweb" / "cert.pem").exists(), timeout=10)
    pub = call("/api/status")["json"]["public_status"]
    assert (pub["device_unlock_available"], pub["device_unlock_reason"]) == (False, "tpm_absent"), pub
    r, h = run_flow("notpm_wizard", lang, extra={"IMPORT_LINK": REALITY_LINK, "IMPORT_CAP": "reality"})
    assert r["method"] == "passphrase" and r["phone"] == EXIT_SINGLE, r
    assert tr(lang, "wizard.no_tpm") in r["no_tpm"], r["no_tpm"]
    assert r["device_radio_disabled"] is True
    assert r["device_off"] == tr(lang, "system.device_unavailable") + tr(lang, "code.tpm_absent"), r["device_off"]
    st = privd_status()
    assert (st["unlock_method"], st["device_unlock_available"]) == ("passphrase", False), st
    assert len(h.caps) == 1
    # privd 那边也拒绝：没有 TPM 时不能换成设备绑定
    r = ctl("rekey", "device", check=False, input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert r["ok"] is False and r["error"] == "device_unlock_unavailable: tpm_absent", r


@pytest.mark.parametrize("lang,wipe", [("zh", True), ("en", False)])
def test_device_key_missing_shows_the_right_page(lang, wipe):
    """设备绑定模式、TPM 里没有设备密钥（TPM 被清除、换了主板、存储被挪到别的设备）：开机停在锁定状态
    （device_key_missing），不自动解锁，上联口上什么都没有，手机连不出去；解锁页换成"自动解锁失败"，
    管理员密码解不开配置，登录以后只给紧急清除；清除以后回到首次启动（D81）。"""
    # 锁定页按设备上存的界面语言显示：先存成这次的语言。前面的测试可能留下另一种语言，页面就跟着它显示，
    # 开头的文字对不上（I4 的回归里出现过一次，docs/sim-findings.md"I4 的验收"）
    ctl("set-language", lang)
    ctl("rekey", "device", input=f"{SIM_PASSWORD}\n{SIM_PASSWORD}\n")
    assert sorted(p.name for p in DEVKEY.glob("slot*")) in (["slot0"], ["slot1"])
    for f in DEVKEY.glob("slot*"):
        f.unlink()
    try:
        # 先停掉原来的 privd 和引擎，再开始抓包：原来的引擎被杀之前可能正好在做线路检查（连到入口），
        # 那不属于"开机停在锁定"这一段（I4 的回归里抓到过一次，docs/sim-findings.md"I4 的验收"）。
        # 抓包的检查也放进 try：失败时照样清除，不让后面的测试都停在锁定状态
        _stop_privd()
        with uplink_capture(allowed=set()) as cap:
            sim("start-privd", "none")
            st = privd_status()
            assert (st["state"], st["reason"], st["unlock_method"]) == ("locked", "device_key_missing", "device"), st
            assert client_http(timeout=3) is None
            # 管理员密码解不开：设备绑定模式下只有 TPM 里的密钥能解开数据密钥
            r = ctl("unlock", check=False, input=f"{SIM_PASSWORD}\n")
            assert r["ok"] is False and r["error"] == "device_key_missing", r
        assert_no_leak(cap)
        assert not cap.from_router(), "锁着的时候上联口上不该有路由器的包"
        r, _ = run_flow("device_key_fail", lang, extra={"WIPE": "1" if wipe else "0"})
        assert tr(lang, "code.device_key_missing") in r["page_text"], r["page_text"]
        assert tr(lang, "auth.device_key_text") in r["page_text"]
        if wipe:
            assert (r["after"]["state"], r["after"]["unlock_method"]) == ("unconfigured", None), r["after"]
    finally:
        if privd_status()["unlock_method"] is not None:
            ctl("wipe", input=f"{SIM_PASSWORD}\n")


# ---------------- 每天检查更新（§14.3、D97）：安全更新的提示和自动安装 ----------------


@pytest.mark.update_check
@pytest.mark.parametrize("lang", ["zh", "en"])
def test_security_update_notice_and_automatic_install(lang):
    """每天检查更新（D97）：检查到隧道程序的安全更新，总览提示、引擎页直接显示（页面没有发 engine_check）、"系统"页
    那一行标"安全更新"；打开"安全更新自动安装"只保存（引擎不重启），再检查一次自动装上，引擎页写明是自动进行的，
    总览的提示消失"""
    from test_updates import fresh_privd, publish_engine
    from test_upgrade import BASELINE, ENGINES, SINGBOX, reset_engines

    fresh_privd()
    try:
        m = publish_engine(SINGBOX.with_name("mask-tunnel-next"), BASELINE + 1, security=True)
        r, h = run_flow("updates", lang, timeout=600)
        assert (r["first"]["engine"]["outcome"], r["first"]["engine"]["security"]) == ("available", True), r
        assert tr(lang, "overview.security_title") in r["hint"], r
        assert r["security_mark"] and r["row_mark"] == tr(lang, "system.update_security"), r
        assert r["last_check"].startswith(tr(lang, "update.last_ok").split("{")[0]), r
        assert r["auto_before"] is False and r["auto_view"] == {"security": True}, r
        assert r["pids"][0] == r["pids"][1], "打开开关只保存配置，引擎没有重启"
        assert r["second"]["engine"]["outcome"] == "auto_install", r
        assert r["result"] == "done" and r["auto_note"] == tr(lang, "engine.auto_note"), r
        assert r["engine_checks"] == 0, "可用的版本来自状态，页面没有自己检查"
        assert r["phone"] == EXIT_MULTI
        st = privd_status()
        assert (st["engine"]["version"], st["engine"]["counter"]) == (m["version"], BASELINE + 1), st
        assert "engine" not in st.get("updates", {}), st
    finally:
        ctl("set-auto-update", "off", check=False)
        reset_engines()
        assert not ENGINES.exists()


# ---------------- 引擎升级（§14.1、D84）：在浏览器里检查更新、安装 ----------------


@pytest.mark.parametrize("lang,expect", [("zh", "done"), ("en", "rolled_back")])
@pytest.mark.update_check
def test_engine_upgrade_in_the_browser(lang, expect, tmp_path):
    """系统 → 隧道程序：当前版本；检查更新（经隧道）看到新版本、会发生什么；安装时显示 privd 报的每一步，
    最后是已更新（zh），或者新版本起来了但健康检查不过、已恢复原来的版本和原因（en）。上联口只有入口的包"""
    from test_upgrade import BASELINE, ENGINES, SINGBOX, engine_version, publish, reset_engines, script_engine

    reset_engines()
    try:
        if expect == "done":
            m = publish(SINGBOX.with_name("mask-tunnel-next"), BASELINE + 1)
        else:
            hang = script_engine(tmp_path, "hang", "1.98-mask", "exec sleep 600")
            m = publish(hang, BASELINE + 1, version="1.98-mask")
        r, h = run_flow("engine_upgrade", lang, timeout=600, extra={"EXPECT": expect})
        assert r["old_version"] == engine_version(SINGBOX) and r["new_version"] == m["version"], r
        # 页面上出现过的进度都来自 privd 的状态（切换顺利时只有一两秒，不一定赶得上）；换回的那次一定经过了切换
        steps = ["downloading", "verifying", "installing", "switching"]
        assert r["result"] == expect and r["states"] and set(r["states"]) <= set(steps), r
        assert r["states"] == sorted(r["states"], key=steps.index), r
        assert expect == "done" or "switching" in r["states"], r
        assert len(h.caps) == 1
        st = privd_status()
        assert st["engine"]["version"] == (m["version"] if expect == "done" else engine_version(SINGBOX)), st
        if expect == "rolled_back":
            assert tr(lang, "code.health_check_failed") in r["result_text"] or st["engine_upgrade"]["error"] == \
                "health_check_failed", r
    finally:
        reset_engines()
        assert not ENGINES.exists()
