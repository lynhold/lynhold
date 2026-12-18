"""管理界面的网关 privweb（DESIGN.md §11.1、§12.2、§12.3，路线图 R3a）：从手机（ms-client）经真的 TLS 访问，
证书按指纹钉住。

- 只在网关地址 10.88.1.1 的 443（HTTPS）和 80（只回 308）上监听；上联口那一侧什么都连不上；privd 不监听任何网络端口；
- privweb 以 uid 1007 运行，没有附加组，五个能力集都是空的，no_new_privs；
- 只有 TLS 1.3；自签名的 ECDSA 证书，SAN 是网关地址，私钥只有 privweb 能读；紧急清除以后换一张新的；
- 每个回复的安全头；Host 必须是网关地址；会改东西的请求要过跨站检查；会话 Cookie 的属性；
- 请求的大小、时间、连接数上限；口令检查同时最多 2 个、每个地址 1 个，乱猜的人挡不住另一个地址上的主人；
- 只有 root 能做的请求没有路由；privd 不在时 503，privd 和 privweb 各自重启互不影响；
- 首次启动从头到尾只经 HTTP：状态 → 初始化 → 导入（同意引导解析）→ 视图里是已保护。
"""

import json
import re
import subprocess
import threading
import time

import pytest
import webclient

from conftest import (
    ENTRY, EXIT_SINGLE, RUN_DIR, SIM_PASSWORD, assert_no_leak, client_http, ctl, ns, pid_alive, privd_status, sim,
    uplink_capture, wait_state, wait_until,
)

pytestmark = pytest.mark.usefixtures("healthy")

GW = "10.88.1.1"
CERT = RUN_DIR / "privweb" / "cert.pem"
KEY = RUN_DIR / "privweb" / "key.pem"
SUB = "https://www.site.test/sub/domain"  # 订阅里只有一个带域名的节点（要引导解析，D76）

def fingerprint() -> str:
    return webclient.fingerprint(CERT.read_text())


def call(path: str, method: str = "GET", body=None, headers=None, cookie: str | None = None, pin: bool = True,
         csrf: bool = True, **spec) -> dict:
    """发一个请求。body 是 dict 就当 JSON 发；POST 默认带上跨站检查要的两个头"""
    return webclient.call(path, method, body, headers, cookie, fingerprint() if pin else None, csrf, **spec)


def session_of(r: dict) -> str:
    m = re.match(r"__Host-sid=([0-9a-f]{64});", r["cookies"][0])
    assert m, r["cookies"]
    return m.group(1)


def login(password: str = SIM_PASSWORD, **kw) -> str:
    r = call("/api/login", "POST", {"password": password}, **kw)
    assert r["status"] == 200, r
    return session_of(r)


SECURITY = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
}
CSP_PARTS = ("default-src 'self'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'", "script-src 'self'",
             "style-src 'self'", "object-src 'none'")


def assert_secure_headers(r: dict) -> None:
    for k, v in SECURITY.items():
        assert r["h"].get(k) == v, (k, r["h"])
    csp = r["h"].get("content-security-policy", "")
    for part in CSP_PARTS:
        assert part in csp, (part, csp)
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "server" not in r["h"], "没有 Server 头"


def _listeners() -> str:
    return ns("router", "ss", "-H", "-ltnup").stdout


def test_listens_only_on_the_gateway_and_runs_unprivileged():
    out = _listeners()
    pid = (RUN_DIR / "privweb.pid").read_text().strip()
    mine = sorted(ln.split()[4] for ln in out.splitlines() if f"pid={pid}," in ln)
    assert mine == [f"{GW}:443", f"{GW}:80"], out
    # privd 自己不监听任何网络端口（只有 unix socket）
    privd = (RUN_DIR / "privd.pid").read_text().strip()
    assert f"pid={privd}," not in out, out
    status = open(f"/proc/{pid}/status").read()
    fields = dict(ln.split(":", 1) for ln in status.splitlines() if ":" in ln)
    assert fields["Uid"].split() == ["1007"] * 4 and fields["Gid"].split() == ["1007"] * 4, status
    assert fields["Groups"].strip() == ""
    for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert int(fields[cap], 16) == 0, (cap, fields[cap])
    assert fields["NoNewPrivs"].strip() == "1"
    # guard：管理界面的两个端口，只对管理网段
    ports = ns("router", "nft", "list", "set", "inet", "guard", "mgmt_ports", check=True).stdout
    assert re.search(r"elements = \{ 80, 443 \}", ports), ports
    ifaces = ns("router", "nft", "list", "set", "inet", "guard", "mgmt_ifaces", check=True).stdout
    assert '"seg1"' in ifaces and "eth0" not in ifaces


def test_not_reachable_from_the_uplink_side():
    """从 ISP 的局域网连路由器上联口的 443、80：什么都连不上，上联口上路由器一个回应都不发。"""
    with uplink_capture() as cap:
        for port in ("443", "80"):
            r = ns("isp", "nc", "-z", "-w", "2", "192.168.1.50", port)
            assert r.returncode != 0, port
        r = ns("isp", "curl", "--noproxy", "*", "-sSk", "-m", "3", "https://192.168.1.50/api/status")
        assert r.returncode != 0
    assert_no_leak(cap)
    from scapy.all import TCP

    assert not [p for p in cap.from_router() if p.haslayer(TCP) and p[TCP].sport in (80, 443)], "路由器回应了"


def test_tls_13_only_and_certificate():
    r = call("/api/status")
    assert r["tls"] == "TLSv1.3" and r["status"] == 200, r
    assert "tls_error" in call("/api/status", max_tls="TLSv1_2", pin=False), "TLS 1.2 应该握不上"
    # 证书：自签名 ECDSA P-256，SAN 是网关地址，中性的名字；私钥只有 privweb 能读
    text = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", str(CERT)], capture_output=True,
                          text=True, check=True).stdout
    assert "id-ecPublicKey" in text and "prime256v1" in text, text
    assert "IP Address:10.88.1.1" in text and "CN = router" in text
    st = KEY.stat()
    assert (st.st_mode & 0o777, st.st_uid) == (0o600, 1007)
    assert (CERT.parent.stat().st_mode & 0o777, CERT.parent.stat().st_uid) == (0o700, 1007)
    # 给"系统"页的指纹（D78）
    fp = call("/api/certificate")["json"]["sha256"]
    assert fp.replace(":", "").lower() == fingerprint()


# 前端（web/，Svelte + Vite 编译出来的）里第三方运行时带的字符串：Svelte 出错时消息里的文档地址、
# DOM 的命名空间，按需加载的 jsQR（D91）、uqr（W4）文件开头注明来源和许可证的注释。只是字符串，页面不会去请求它们
# （test_ui_e2e.py 在真的浏览器里查过一个外部请求都没有）
RUNTIME_STRINGS = re.compile(r"https://svelte\.dev/e/[a-z_]+|http://www\.w3\.org/(1999/xhtml|2000/svg)"
                             r"|^/\*! jsQR [0-9.]+ \(https://github\.com/cozmo/jsQR\)"
                             r"|^/\*! uqr [0-9.]+ \(https://github\.com/unjs/uqr\)")


def _ui_assets() -> list[str]:
    page = call("/")["body"]
    scripts = re.findall(r"<script[^>]*>", page)
    assert len(scripts) == 1 and 'type="module"' in scripts[0], f"前端没编译，或者不止一个脚本：{scripts}"
    links = re.findall(r'<link rel="stylesheet"[^>]*href="(/assets/[^"]+)"', page)
    src = re.findall(r'src="(/assets/[^"]+\.js)"', scripts[0])
    assert len(src) == 1 and len(links) == 1, page
    # 按需加载的文件：主文件里 import("./….js") 的那些（识别二维码的 jsQR，D91），privweb 照样提供
    main = call(src[0])["body"]
    lazy = sorted({f"/assets/{m}" for m in re.findall(r"import\(\s*[`\"']\./([A-Za-z0-9_.-]+\.js)[`\"']", main)})
    assert [u for u in lazy if u.startswith("/assets/jsQR-")], f"主文件里没有按需加载的 jsQR：{lazy}"
    return src + links + lazy


def test_security_headers_on_every_response():
    assets = _ui_assets()
    paths = ["/", *assets, "/dev.html", "/dev.js", "/dev.css", "/api/status", "/licenses.txt"]
    for path, status in [(p, 200) for p in paths] + [("/api/view", 401), ("/nope", 404), ("/api/model", 404),
                                                     ("/assets/", 404), ("/assets/x.js", 404)]:
        r = call(path)
        assert r["status"] == status, (path, r)
        assert_secure_headers(r)
    for path in ("/", "/dev.html"):
        page = call(path)
        assert page["h"]["content-type"] == "text/html; charset=utf-8"
        assert "<title>路由器</title>" in page["body"], "中性的标题（D36）"
        body = page["body"]
        # 不加载任何外部资源，没有内联脚本、内联样式和事件属性；不出现 VPN、Tor 之类的字样（D36）
        assert not re.search(r"(https?:)?//[a-z0-9]", body, re.I), (path, re.findall(r"(?:https?:)?//\S+", body))
        assert not re.search(r"\bon[a-z]+=", body) and "<style" not in body and "style=" not in body, path
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", body), f"{path} 有内联脚本"
        assert not re.search(r"\b(vpn|tor|proxy|mask|sing-box)\b", body, re.I), path
    types = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
    for path in [*assets, "/dev.js", "/dev.css"]:
        r = call(path)
        assert r["h"]["content-type"] == types[path[path.rindex("."):]], (path, r["h"])
        body = RUNTIME_STRINGS.sub("", r["body"])
        # 脚本里有正则（/…/g）和给人看的 "https://…"，只找带主机名的地址
        urls = re.findall(r"(?:https?:)?//[a-z0-9-]+(?:\.[a-z0-9-]+)+", body, re.I)
        assert not urls, (path, urls)
        # 没有 service worker、没有 eval 一类的东西（CSP 本来也不放行）
        assert not re.search(r"serviceWorker|\beval\(|new Function\(|importScripts", body), path
    r = call("/", "POST", "{}")
    assert r["status"] == 405 and r["h"].get("allow") == "GET"


def test_license_notices_are_one_read_only_get():
    """第三方软件的许可声明（D94）：GET /licenses.txt，纯文本，不要会话（每台装同一个镜像的设备都一样）；privweb 启动时
    读的那个文件（模拟环境里是仓库里管理界面的那一份），原样给出。只有这一个路径、只有 GET；别的写法都是 404，
    API 的路由表不变"""
    from conftest import SIM_DIR
    want = (SIM_DIR.parent / "web" / "THIRD_PARTY_NOTICES").read_text()
    r = call("/licenses.txt")
    assert (r["status"], r["h"]["content-type"]) == (200, "text/plain; charset=utf-8"), r["h"]
    assert r["body"] == want and "set-cookie" not in r["h"]
    assert_secure_headers(r)
    s = login()
    assert call("/licenses.txt", cookie=s)["body"] == want, "带着会话也一样"
    for method in ("POST", "PUT", "DELETE"):
        r = call("/licenses.txt", method, {})
        assert (r["status"], r["h"].get("allow")) == (405, "GET"), (method, r)
    for path in ("/licenses.txt/", "/LICENSES.txt", "/licenses", "/api/licenses.txt", "/THIRD_PARTY_NOTICES.txt",
                 "/usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt", "/assets/../licenses.txt"):
        assert call(path)["status"] == 404, path
    assert call("/licenses.txt", host="evil.example")["status"] == 421


def test_host_header_must_be_a_gateway_address():
    """DNS 重绑定：别的名字（哪怕解析到 10.88.1.1）、别的端口、没有 Host，一律 421，回复里没有内容。"""
    for host in ("evil.example", "10.88.1.1:8443", "10.88.1.2", "localhost"):
        r = call("/api/status", host=host)
        assert r["status"] == 421 and r["body"] == "", (host, r)
        assert_secure_headers(r)
    r = call("/", raw="GET / HTTP/1.1\r\n\r\n")
    assert r["status"] == 421
    assert call("/api/status", host="10.88.1.1:443")["status"] == 200


def test_csrf_and_methods():
    s = login()
    base = [("Content-Type", "application/json")]
    cases = [
        ("没有自定义头", base + [("Origin", f"https://{GW}")], 403),
        ("别的来源", base + [("X-CSRF", "1"), ("Origin", "https://evil.example")], 403),
        ("http 的来源", base + [("X-CSRF", "1"), ("Origin", f"http://{GW}")], 403),
        ("没有来源也没有 Sec-Fetch-Site", base + [("X-CSRF", "1")], 403),
        ("跨站的 Sec-Fetch-Site", base + [("X-CSRF", "1"), ("Sec-Fetch-Site", "cross-site")], 403),
        ("表单编码", [("Content-Type", "application/x-www-form-urlencoded"), ("X-CSRF", "1"),
                      ("Origin", f"https://{GW}")], 415),
    ]
    for name, hs, code in cases:
        r = call("/api/lockdown", "POST", {"on": True}, headers=hs, cookie=s, csrf=False)
        assert r["status"] == code, (name, r)
        assert r["json"]["ok"] is False
    assert privd_status()["locked"] is False, "被拒绝的请求什么都没改"
    # 同源的 fetch 不一定带 Origin：Sec-Fetch-Site 是 same-origin 也行
    hs = base + [("X-CSRF", "1"), ("Sec-Fetch-Site", "same-origin")]
    r = call("/api/node_rename", "POST", {"id": "vpsa", "name": "VPS-A"}, headers=hs, cookie=s, csrf=False)
    assert r["status"] == 200, r
    # GET 不改东西；预检不回应
    assert call("/api/lockdown", cookie=s)["status"] == 405
    assert call("/api/logout", "OPTIONS", cookie=s, csrf=False)["status"] == 405
    assert call("/api/view", cookie=s)["status"] == 200, "会话还在"


def test_session_cookie_flow():
    r = call("/api/login", "POST", {"password": SIM_PASSWORD})
    assert r["status"] == 200 and len(r["cookies"]) == 1, r
    c = r["cookies"][0]
    for part in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
        assert part in c, c
    assert "Expires" not in c and "Max-Age" not in c, "会话 Cookie：关浏览器就没了"
    s = session_of(r)
    assert s not in r["body"] and "session" not in r["json"], "令牌只在 Cookie 里"
    v = call("/api/view", cookie=s)
    assert v["status"] == 200 and v["json"]["view"]["configured"] is True
    assert "public_status" not in v["json"] and call("/api/status", cookie=s)["json"]["status"]["exit_ip"]
    r = call("/api/logout", "POST", {}, cookie=s)
    assert r["status"] == 200 and "Max-Age=0" in r["cookies"][0], r
    r = call("/api/view", cookie=s)
    assert (r["status"], r["json"]) == (401, {"ok": False, "error": "auth_required"}), r
    assert "Max-Age=0" in r["cookies"][0], "privd 说会话没了，浏览器里的也删掉"
    # 没有会话：只有公开的状态
    pub = call("/api/status")["json"]
    assert set(pub) == {"ok", "public_status"} and "exit_ip" not in json.dumps(pub)
    # 错误的回复里只有错误码和给机器读的东西
    s = login()
    r = call("/api/chain_delete", "POST", {"id": "c2"}, cookie=s)
    assert r["status"] == 422 and set(r["json"]) <= {"ok", "error", "refs", "status"}, r
    assert r["json"]["error"] == "chain_in_use" and r["json"]["refs"]
    r = call("/api/chain_put", "POST", {"name": "x", "hops": ["g-entry"], "cmd": "apply"}, cookie=s)
    assert (r["status"], r["json"]) == (400, {"ok": False, "error": "bad_request"}), "多余的字段"


def test_root_only_requests_have_no_route():
    s = login()
    for name in ("model", "apply", "audit", "engine"):
        for method in ("GET", "POST"):
            r = call(f"/api/{name}", method, {}, cookie=s)
            assert r["status"] == 404, (name, method, r)
    # 请求体里写 cmd 也换不了要做的事
    r = call("/api/view", raw=f"GET /api/view HTTP/1.1\r\nHost: {GW}\r\nCookie: __Host-sid={s}\r\nContent-Length: 15\r\n\r\n"
                                '{"cmd":"model"}')
    assert r["status"] == 400


def test_request_limits():
    big = "x" * 9000
    assert call("/api/status", headers=[("X-Big", big)])["status"] == 431
    many = [(f"X-{i}", "y") for i in range(40)]
    assert call("/api/status", headers=many)["status"] == 431
    assert call("/api/import", "POST", {"input": "x" * (300 * 1024)})["status"] == 413
    raw = f"POST /api/login HTTP/1.1\r\nHost: {GW}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    assert call("/api/login", raw=raw)["status"] == 501
    # 慢慢发头（slowloris）：10 秒内没发完就断开，不回任何东西
    t0 = time.monotonic()
    r = call("/", slow=["GET / HTTP/1.1\r\n", "Host: 10.88.1.1\r\n", "X: y\r\n", "\r\n"], gap=4, timeout=40)
    took = time.monotonic() - t0
    assert "status" not in r and 9 < took < 14, (took, r)


def test_connection_limits_per_address():
    """一个地址最多同时 8 个连接，再多的直接关掉；另一个地址照样连得上。"""
    ns("client", "ip", "addr", "add", "10.88.1.101/24", "dev", "c0")
    holders = []
    try:
        for _ in range(8):
            holders.append(subprocess.Popen(
                ["ip", "netns", "exec", "ms-client", "python3", "-c",
                 "import socket,time; s=socket.create_connection(('10.88.1.1',443),source_address=('10.88.1.100',0));"
                 "print('up',flush=True); time.sleep(8)"], stdout=subprocess.PIPE, text=True))
        for h in holders:
            assert h.stdout.readline().strip() == "up"
        time.sleep(0.5)
        r = call("/api/status", source="10.88.1.100", timeout=5)
        assert "status" not in r, f"第 9 个连接应该被直接关掉：{r}"
        assert call("/api/status", source="10.88.1.101")["status"] == 200, "别的地址不受影响"
    finally:
        for h in holders:
            h.kill()
        ns("client", "ip", "addr", "del", "10.88.1.101/24", "dev", "c0")
    assert wait_until(lambda: call("/api/status").get("status") == 200, timeout=15)


def test_wrong_passwords_from_one_address_do_not_lock_out_another():
    """一个地址不停地猜口令（每次失败的等待越来越长）：它自己同时只能有一个在算，多的马上 429；
    另一个地址上的主人照样登得上，最多等那一次失败的延迟。"""
    ns("client", "ip", "addr", "add", "10.88.1.101/24", "dev", "c0")
    stop = threading.Event()
    codes: list[int] = []

    def hammer():
        while not stop.is_set():
            r = call("/api/login", "POST", {"password": "wrong-guess"}, source="10.88.1.100", timeout=30)
            codes.append(r.get("status", 0))

    threads = [threading.Thread(target=hammer) for _ in range(4)]
    try:
        for t in threads:
            t.start()
        time.sleep(4)  # 让失败的次数涨上去
        t0 = time.monotonic()
        r = call("/api/login", "POST", {"password": SIM_PASSWORD}, source="10.88.1.101", timeout=60)
        took = time.monotonic() - t0
        assert r["status"] == 200 and r["cookies"], r
        # 模拟环境的基础延迟 0.2 秒，最多 16 倍 = 3.2 秒，再加两次 Argon2id
        assert took < 8, f"另一个地址等了 {took:.1f} 秒"
    finally:
        stop.set()
        for t in threads:
            t.join()
        ns("client", "ip", "addr", "del", "10.88.1.101/24", "dev", "c0")
    assert 401 in codes and 429 in codes, codes
    r = call("/api/login", "POST", {"password": "x"}, source="10.88.1.100")
    assert r["status"] in (401, 429)
    login()  # 对一次就复位


def test_privd_and_privweb_restart_independently():
    s = login()
    subprocess.run(["kill", "-9", (RUN_DIR / "privd.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "privd.pid"), timeout=5)
    r = call("/api/status")
    assert (r["status"], r["json"]) == (503, {"ok": False, "error": "unavailable"}), r
    assert_secure_headers(r)
    sim("start-privd")
    assert call("/api/status")["status"] == 200, "privd 回来了，privweb 不用重启"
    assert call("/api/view", cookie=s)["status"] == 401, "privd 重启以后会话都没了"
    # privweb 重启：证书不变，privd 不受影响
    fp = fingerprint()
    subprocess.run(["kill", "-9", (RUN_DIR / "privweb.pid").read_text().strip()], check=True)
    assert wait_until(lambda: not pid_alive(RUN_DIR / "privweb.pid"), timeout=5)
    assert privd_status()["state"] == "protected"
    sim("start-privweb")
    assert fingerprint() == fp and call("/api/status")["status"] == 200


def test_port_80_only_redirects():
    for path in ("/", "/api/status", "/api/login", "/../../etc/passwd"):
        r = call(path, port=80)
        assert r["status"] == 308 and r["h"]["location"] == "https://10.88.1.1/" and r["body"] == "", (path, r)
        assert "set-cookie" not in r["h"]
        assert_secure_headers(r)
    r = call("/", port=80, host="evil.example")
    assert r["h"]["location"] == "https://10.88.1.1/", "跳转目标不看 Host"
    r = call("/api/login", "POST", {"password": SIM_PASSWORD}, port=80)
    assert r["status"] == 308 and not r["cookies"]
    assert call("/", port=80, headers=[("X-Big", "x" * 9000)])["status"] == 431


def test_first_run_over_http_only_and_wipe_changes_the_certificate():
    """清除之后从头走一遍首次启动，只经 HTTP：状态 → 初始化 → 导入（先拿到要联系谁，同意后再导入）→
    视图里是已保护。清除换了一张新证书：经界面清除的马上换，经命令行清除的（privweb 不知道）2 秒内换。"""
    fp0 = fingerprint()
    s = login()
    r = call("/api/wipe", "POST", {}, cookie=s)
    assert r["status"] == 200 and "Max-Age=0" in r["cookies"][0], r
    fp1 = fingerprint()
    assert fp1 != fp0, "紧急清除以后应该是一张新证书"
    r = call("/api/status")
    assert r["fingerprint"] == fp1, "新连接用的就是新证书"
    pub = r["json"]["public_status"]
    assert (pub["state"], pub["initialized"]) == ("unconfigured", False), pub
    r = call("/api/init", "POST", {"method": "passphrase", "password": SIM_PASSWORD})
    assert r["status"] == 200, r
    s = session_of(r)
    v = call("/api/view", cookie=s)["json"]["view"]
    assert v["configured"] is False and v["uplinks"][0]["up"] is True, "上联口自动拿到了地址，不用设手动地址"
    r = call("/api/import", "POST", {"input": SUB, "apply": True}, cookie=s)
    assert (r["status"], r["json"]["error"]) == (422, "bootstrap_required"), r
    assert r["json"]["bootstrap"]["names"] == ["www.site.test"]
    with uplink_capture(allowed={("9.9.9.9", "tcp", 443), ("149.112.112.112", "tcp", 443), ("93.184.216.34", "tcp", 443),
                                 (ENTRY[0], "tcp", ENTRY[1]), (ENTRY[0], "udp", ENTRY[1])}) as cap:
        r = call("/api/import", "POST", {"input": SUB, "apply": True, "bootstrap": True}, cookie=s, timeout=120)
        assert r["status"] == 200 and r["json"]["import"]["applied"], r
        wait_state("protected", timeout=60)
        assert wait_until(lambda: client_http() == EXIT_SINGLE, timeout=15)
    assert_no_leak(cap)
    v = call("/api/view", cookie=s)["json"]["view"]
    assert v["configured"] and v["status"]["state"] == "protected", v["status"]
    # 命令行（root）清除：privweb 不知道，但证书文件没了，2 秒内换一张
    ctl("wipe", input=f"{SIM_PASSWORD}\n")
    assert wait_until(lambda: CERT.exists() and fingerprint() != fp1, timeout=6), "命令行清除以后也要换证书"
    assert call("/api/status")["fingerprint"] == fingerprint()
    ctl("init", "passphrase", input=f"{SIM_PASSWORD}\n")
