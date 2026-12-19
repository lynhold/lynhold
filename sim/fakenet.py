"""模拟"互联网上的网站"：在 web 命名空间里运行。

- HTTP（TCP 80）：返回请求的来源 IP，相当于 ip.me 一类的出口探测。
- UDP 回显（UDP 9999）：同样返回来源 IP，用来检查 UDP 从哪里出去。
- HTTPS（TCP 443，可选）：一个普通的 TLS 1.3 网站，给 REALITY 当"借用"的握手目标。
- /slow：每秒发一行、持续 60 秒，用来检查切换线路时旧连接会不会被中断。
- /sub/...：订阅（§11.5）。/sub/base64、/sub/plain、/sub/clash 是固定内容（/sub/tok/<任意> 和 /sub/base64 一样，
  给路径、参数里带令牌的订阅地址用）；/sub/live 每次读一个文件，
  测试改这个文件来模拟订阅更新（D89；/sub/live-<后缀> 读 live-sub-<后缀>.txt，第二个会变的订阅）。它旁边的控制文件：<文件>.delay（秒，先等这么久再回答，模拟慢的机场），
  <文件>.status（HTTP 状态码，内容为空，模拟拉取失败），<文件>.userinfo（subscription-userinfo 头）；
  /sub/redirect-* 是恶意或不安全的跳转；/sub/trickle 发完响应头后
  每秒发一个字节（离客户端单次读的超时 20 秒很远，但 5 分钟也拉不完）。每个订阅请求另记一行 "sub <名字> <来源>"
  （测试据此确认拉没拉过订阅：健康检查也访问这个网站，单看 "http <来源>" 分不出来）。
- 每个请求的来源 IP 记进日志，测试用它检查"网站看到的是谁"。
- DoH（RFC 8484，可选，--doh 地址,证书,私钥，可以给多个）：在 地址:443 上回答 POST /dns-query，
  按 --hosts 的表回答 A 记录，别的名字回 NXDOMAIN，AAAA 一律没有记录；servfail.test 和它下面的名字回 SERVFAIL
  （像 DNSSEC 坏了的名字，D76、docs/sim-findings.md 发现 39）。每个查询记进 --doh-log：
  "doh <服务器地址> <来源> <名字> <类型>"。首次配置的引导解析（D76）用。
- DoT（RFC 7858，可选，--dot）：每个 --doh 地址的 853 端口上用同一张证书回答 DNS over TLS，回答和 DoH 一样，
  记进 --doh-log："dot <服务器地址> <来源> <名字> <类型>"。测客户端自己的加密 DNS 走隧道（§15）。
- STUN（RFC 5389，可选，--stun）：UDP 3478 上回答绑定请求（Binding Success，XOR-MAPPED-ADDRESS 是看到的来源），
  每个请求记一行 "stun <来源>"。测 WebRTC 只出现出口 IP（§15）；Headscale 内置的 STUN 只回答 Tailscale 自己的请求。
- HTTPS 记录（类型 65，可选，--https-rr 目录）：目录里以名字命名的文件存这个名字的 ECH 配置（ECHConfigList 的 base64，
  可以带 PEM 的首尾行），有文件的名字回一条 HTTPS 记录（优先级 1、目标是名字本身、只带 ech 参数，TTL 0），
  文件改了马上生效。DoH 和 --dns 都按它回答（经 CDN 中转加 ECH，D117）。
- 明文 DNS（可选，--dns 地址:端口，UDP 和 TCP）：只按 --https-rr 回答，别的名字 NXDOMAIN。8.8.8.8 的 dnsmasq 把
  cdn.test 下的名字转给它。
- 对时主机（--time-host 名字=地址，可以给多个；§6.6、D85）：在 地址:443 上回答 HEAD /（和 GET），响应的 Date 头
  按 --time-ctl 目录里这个主机的控制文件来：skew（秒，可以是负数、小数：这台主机的钟快多少）、down（存在就一连上就断开）、
  cert（用哪种证书，sim/timecerts.py 生成的 ok、narrow、wrongname、untrusted，不写就是 ok）。每个请求记一行
  "time <来源> <名字>"，down 时断开的连接记 "timedown <来源> <名字>"。
- 回显服务的 Date 头（D136：设了回显地址时对时只问它）：按 --time-ctl 目录里 echo/ 下的控制文件来：skew（秒，这台
  服务器的钟快多少）、nodate（存在就不带 Date 头，演自己写的、没有 Date 的回显服务）。
"""

import email.utils

import argparse
import base64
import http.server
import os
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time


def https_rr(rr_dir: str | None, name: str) -> bytes | None:
    """--https-rr 目录里这个名字的 ECH 配置（ECHConfigList 的字节），没有就是 None"""
    if not rr_dir or not re.fullmatch(r"[a-z0-9.-]+", name) or name.startswith("."):
        return None
    try:
        with open(os.path.join(rr_dir, name), encoding="ascii") as f:
            text = "".join(line.strip() for line in f if not line.startswith("-----"))
    except OSError:
        return None
    return base64.b64decode(text)


def dns_answer(query: bytes, hosts: dict, rr_dir: str | None = None) -> tuple[bytes, str, int]:
    """给一个 DNS 查询报文生成应答。返回（应答，名字，类型）。"""
    qid, _flags, qd = struct.unpack("!HHH", query[:6])
    i, labels = 12, []
    while query[i]:
        n = query[i]
        labels.append(query[i + 1:i + 1 + n].decode())
        i += 1 + n
    qtype, _qclass = struct.unpack("!HH", query[i + 1:i + 5])
    question = query[12:i + 5]
    name = ".".join(labels).lower()
    ip = hosts.get(name)
    ech = https_rr(rr_dir, name)
    answers = b""
    rcode = 0 if ip or ech is not None else 3
    if name == "servfail.test" or name.endswith(".servfail.test"):
        rcode = 2
    if ip and qtype == 1:
        answers = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
    if ech is not None and qtype == 65:
        # SvcPriority 1，TargetName "."（就是这个名字），SvcParam ech（键 5）
        rdata = struct.pack("!H", 1) + b"\x00" + struct.pack("!HH", 5, len(ech)) + ech
        answers = struct.pack("!HHHIH", 0xC00C, 65, 1, 0, len(rdata)) + rdata
    head = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, 1 if answers else 0, 0, 0)
    return head + question + answers, name, qtype


def serve_dns(addr: tuple[str, int], rr_dir: str | None) -> None:
    """明文 DNS（UDP 和 TCP），只按 --https-rr 回答"""
    def answer(q: bytes) -> bytes | None:
        try:
            return dns_answer(q, {}, rr_dir)[0]
        except (IndexError, struct.error, UnicodeDecodeError, ValueError):
            return None

    def udp_loop() -> None:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(addr)
        while True:
            q, peer = u.recvfrom(4096)
            r = answer(q)
            if r is not None:
                u.sendto(r, peer)

    class TcpDns(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(10)
            f = self.request.makefile("rb")
            while True:
                head = f.read(2)
                if len(head) < 2:
                    return
                q = f.read(struct.unpack("!H", head)[0])
                r = answer(q)
                if r is None:
                    return
                self.request.sendall(struct.pack("!H", len(r)) + r)

    class TcpServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    threading.Thread(target=udp_loop, daemon=True).start()
    threading.Thread(target=TcpServer(addr, TcpDns).serve_forever, daemon=True).start()


def serve_stun(addr: tuple[str, int], record) -> None:
    """STUN 服务器（RFC 5389）：只回答绑定请求，回 XOR-MAPPED-ADDRESS 和 FINGERPRINT"""
    import binascii

    cookie = 0x2112A442
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(addr)
    while True:
        q, peer = u.recvfrom(2048)
        if len(q) < 20:
            continue
        mtype, _mlen, mcookie = struct.unpack("!HHI", q[:8])
        if mtype != 0x0001 or mcookie != cookie:
            continue
        record("stun", peer[0])
        tid = q[8:20]
        xport = peer[1] ^ (cookie >> 16)
        xaddr = struct.unpack("!I", socket.inet_aton(peer[0]))[0] ^ cookie
        attrs = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xaddr)
        # FINGERPRINT 算的是写好长度（含它自己的 8 字节）的报文
        head = struct.pack("!HHI", 0x0101, len(attrs) + 8, cookie) + tid
        crc = (binascii.crc32(head + attrs) ^ 0x5354554E) & 0xFFFFFFFF
        u.sendto(head + attrs + struct.pack("!HHI", 0x8028, 4, crc), peer)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--subs", help="订阅内容所在目录")
    ap.add_argument("--live", help="/sub/live 读的文件")
    ap.add_argument("--release", help="/release/... 的目录（引擎发布，§14.1）")
    ap.add_argument("--doh", action="append", default=[], help="地址,证书,私钥：在 地址:443 上提供 DoH")
    ap.add_argument("--hosts", action="append", default=[], help="名字=IP：DoH 的回答")
    ap.add_argument("--doh-log", help="DoH 查询的日志")
    ap.add_argument("--dot", action="store_true", help="每个 --doh 地址的 853 端口上同时提供 DoT")
    ap.add_argument("--stun", action="store_true", help="UDP 3478 上回答 STUN 绑定请求")
    ap.add_argument("--https-rr", help="HTTPS 记录的目录：以名字命名的文件，内容是 ECH 配置")
    ap.add_argument("--dns", help="地址:端口：在这里回答明文 DNS（UDP 和 TCP），只回 --https-rr 里的名字")
    ap.add_argument("--time-host", action="append", default=[], help="名字=地址：对时主机")
    ap.add_argument("--time-certs", help="对时主机的证书目录（sim/timecerts.py）")
    ap.add_argument("--time-ctl", help="对时主机的控制目录：<名字>/skew、down、cert")
    ap.add_argument("--close-first", action="store_true", help="答完总是网站先关连接（发现 28 的回归测试要这样）")
    ap.add_argument("--captive", action="store_true",
                    help="网页登录的检测地址（§6.9）：/hotspot-detect.html 回苹果的成功页，/generate_204 回 204")
    args = ap.parse_args()
    hosts = dict(h.split("=", 1) for h in args.hosts)

    log_lock = threading.Lock()

    def record(kind: str, ip: str) -> None:
        with log_lock, open(args.log, "a", encoding="utf-8") as f:
            f.write(f"{kind} {ip}\n")

    def echo_ctl(name: str) -> str | None:
        """回显服务的控制文件（--time-ctl 目录下的 echo/）"""
        if not args.time_ctl:
            return None
        try:
            return open(os.path.join(args.time_ctl, "echo", name)).read().strip()
        except OSError:
            return None

    class Handler(http.server.BaseHTTPRequestHandler):
        def date_time_string(self, timestamp=None):  # noqa: ARG002
            return email.utils.formatdate(time.time() + float(echo_ctl("skew") or 0), usegmt=True)

        def send_response(self, code, message=None):
            # BaseHTTPRequestHandler 总带 Server 和 Date；nodate 时只带 Server
            if echo_ctl("nodate") is None:
                return super().send_response(code, message)
            self.log_request(code)
            self.send_response_only(code, message)
            self.send_header("Server", self.version_string())

        def do_GET(self) -> None:  # noqa: N802
            ip = self.client_address[0]
            if args.captive:
                return self.captive(ip)
            record("http", ip)
            if self.path.startswith("/sub/"):
                # 机场的订阅地址里常带令牌参数（?token=…），这里不看参数
                name = self.path[5:].split("?", 1)[0]
                record(f"sub {re.sub(r'[^A-Za-z0-9_-]', '_', name)[:40]}", ip)
                return self.subscription(name)
            if self.path.startswith("/release/"):
                record("release", ip)
                return self.release(self.path[9:])
            if self.path == "/slow":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                try:
                    for i in range(60):
                        self.wfile.write(f"{i}\n".encode())
                        self.wfile.flush()
                        time.sleep(1)
                except OSError:
                    pass
                return
            body = f"{ip}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if self.request_version == "HTTP/1.1" and not args.close_first \
                    and self.headers.get("Connection", "").lower() != "close":
                self.let_client_close()

        def let_client_close(self) -> None:
            """和真的网站一样保持连接，让客户端先关（最多等 2 秒）。网站先关的话，VPS-A 的 WireGuard 端点（sing-box 的
            用户态网络栈）把四元组留在 TIME_WAIT 里 60 秒，不回应落在它上面的新连接：短时间里连很多次的测试会碰上，
            偶尔有一次连不通（docs/sim-findings.md 发现 28、97）"""
            try:
                self.wfile.flush()
                self.connection.settimeout(2)
                self.connection.recv(1)
            except OSError:
                pass

        def captive(self, ip: str) -> None:
            """检测地址的回答：和苹果、谷歌的服务器一样（不需要登录的网络上手机看到的样子）"""
            host = self.headers.get("Host", "")
            if self.path == "/hotspot-detect.html" and host == "captive.apple.com":
                record("captive apple", ip)
                body = b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n"
                return self.reply(200, body, {"Content-Type": "text/html"})
            if self.path == "/generate_204" and host == "connectivitycheck.gstatic.com":
                record("captive google", ip)
                return self.reply(204)
            record("captive other", ip)
            return self.reply(404)

        def reply(self, code: int, body: bytes = b"", headers: dict | None = None) -> None:
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def release(self, name: str) -> None:
            """引擎发布（§14.1、D84）：目录里的文件原样给出。目录里的控制文件演坏的服务器：
            REDIRECT（内容是一个地址）：所有请求都跳过去；STALL：引擎文件发完响应头以后每 2 秒才发一个字节；
            TRUNCATE：引擎文件的响应头照常（完整的 Content-Length），只发前一半就断开连接"""
            d = args.release
            if not d or not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name.startswith("."):
                return self.reply(404)
            redirect = os.path.join(d, "REDIRECT")
            if os.path.exists(redirect):
                return self.reply(302, headers={"Location": open(redirect).read().strip() + name})
            p = os.path.join(d, name)
            if not os.path.isfile(p) or name.isupper():
                return self.reply(404)
            size = os.path.getsize(p)
            is_bin = not name.endswith((".json", ".sig"))
            if os.path.exists(os.path.join(d, "TRUNCATE")) and is_bin:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.end_headers()
                try:
                    self.connection.settimeout(120)
                    rem = size // 2
                    with open(p, "rb") as f:
                        while rem > 0:
                            chunk = f.read(min(65536, rem))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            rem -= len(chunk)
                    self.wfile.flush()
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.close_connection = True
                return
            if os.path.exists(os.path.join(d, "STALL")) and is_bin:
                self.send_response(200)
                self.send_header("Content-Length", str(size))
                self.end_headers()
                try:
                    with open(p, "rb") as f:
                        head = f.read(200)
                    for b in head:
                        self.wfile.write(bytes([b]))
                        self.wfile.flush()
                        time.sleep(2)
                except OSError:
                    pass
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            # 大二进制（QEMU TCG 写盘慢时可能反压）：分块写出并放宽单次写超时
            if is_bin:
                self.connection.settimeout(120)
            with open(p, "rb") as f:
                while chunk := f.read(65536):
                    self.wfile.write(chunk)
            self.wfile.flush()

        def subscription(self, name: str) -> None:
            info = {"subscription-userinfo": "upload=1024; download=2048; total=107374182400; expire=1924992000"}
            read = lambda f: open(os.path.join(args.subs, f), "rb").read()
            if name == "base64":
                return self.reply(200, base64.b64encode(read("links.txt")), info)
            if name == "plain":
                return self.reply(200, read("links.txt"), info)
            if name == "clash":
                return self.reply(200, read("clash.yaml"))
            if name == "domain":
                return self.reply(200, read("domain.txt"))
            if name.startswith("tok/"):
                # 路径里带令牌的订阅（/sub/tok/<令牌>?token=<令牌>，机场常见的写法）：内容和 /sub/base64 一样。
                # 日志不留痕的测试（test_log_privacy.py）在设备的日志里找这些令牌
                return self.reply(200, base64.b64encode(read("links.txt")), info)
            if name == "live":
                return self.live(args.live)
            if re.fullmatch(r"live-[a-z0-9]{1,8}", name) and args.live:
                # 另一个会变的订阅：<文件去掉 .txt>-<后缀>.txt（D89 的测试同时用两个订阅）
                return self.live(re.sub(r"\.txt$", "", args.live) + name[4:] + ".txt")
            if name == "redirect-local":  # 想借跳转去碰出口服务器本机的服务
                return self.reply(302, headers={"Location": "http://127.0.0.1:9090/proxies"})
            if name == "redirect-downgrade":  # https 跳到 http
                return self.reply(302, headers={"Location": "http://www.site.test/sub/base64"})
            if name == "redirect-ok":
                return self.reply(302, headers={"Location": "/sub/base64"})
            if name == "redirect-other":  # 跳到另一个主机（首次配置的引导解析只许留在同一个主机上）
                return self.reply(302, headers={"Location": "https://other.site.test/sub/base64"})
            if name == "trickle":
                self.send_response(200)
                self.send_header("Content-Length", "1000000")
                self.end_headers()
                try:
                    for _ in range(300):
                        self.wfile.write(b"#")
                        self.wfile.flush()
                        time.sleep(1)
                except OSError:
                    pass
                return
            if name == "garbage":
                # 第一个字节固定不是 { 或空白：随机的开头偶尔是 {，privparse 就当成坏的 JSON（invalid_json），测试时好时坏
                return self.reply(200, b"\x00" + os.urandom(4095))
            return self.reply(404)

        def live(self, path: str | None) -> None:
            """/sub/live：每次现读文件（D89 的测试改它模拟机场换节点），按旁边的控制文件先等、失败或带上流量信息"""
            ctl = lambda ext: f"{path}.{ext}" if path else ""
            try:
                delay = float(open(ctl("delay")).read().strip() or 0) if os.path.exists(ctl("delay")) else 0
            except (OSError, ValueError):
                delay = 0
            if delay > 0:
                time.sleep(delay)
            if os.path.exists(ctl("status")):
                return self.reply(int(open(ctl("status")).read().strip() or 500))
            headers = {}
            if os.path.exists(ctl("userinfo")):
                headers["subscription-userinfo"] = open(ctl("userinfo")).read().strip()
            body = open(path, "rb").read() if path and os.path.exists(path) else b""
            return self.reply(200, body, headers)

        def log_message(self, *a) -> None:  # 不往 stderr 打访问日志
            pass

    class TCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 64

    class TLSServer(TCPServer):
        """HTTPS：TLS 握手放在每个连接自己的线程里做，带超时。

        以前把监听 socket 整个包成 TLS，握手在 accept() 里做、没有超时：一个连上来却不握手的连接
        就挡住所有后来的 HTTPS 连接（docs/sim-findings.md 发现 19；不是那次 CI 失败的原因，但会卡死）。"""

        def __init__(self, addr, handler, ctx: ssl.SSLContext):
            super().__init__(addr, handler)
            self.ctx = ctx

        def finish_request(self, request, client_address) -> None:
            request.settimeout(10)
            try:
                tls = self.ctx.wrap_socket(request, server_side=True)
            except OSError:
                return
            try:
                tls.settimeout(30)
                self.RequestHandlerClass(tls, client_address, self)
            finally:
                tls.close()

    httpd = TCPServer((args.addr, 80), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    if args.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        # 像真的网站（按名字分虚拟主机、协商 ALPN）那样确认 SNI、协商 ALPN：这个网站也是 REALITY 借用的目标，
        # REALITY 服务端要把自己的 EncryptedExtensions（总带着 SNI 的确认）补齐到和目标的一样长。OpenSSL 没有
        # 名字回调时不确认 SNI；客户端的第一个密钥交换正好是服务端最想要的那个（sing-box 1.14.7 起客户端照
        # Chrome 带 X25519MLKEM768）时 EncryptedExtensions 是空的，REALITY 就补不齐、握手失败（发现 42）
        ctx.sni_callback = lambda _sock, _name, _ctx: None
        ctx.set_alpn_protocols(["http/1.1"])
        httpsd = TLSServer((args.addr, 443), Handler, ctx)
        threading.Thread(target=httpsd.serve_forever, daemon=True).start()

    def doh_dropped() -> set[str]:
        """<doh_log>.drop 里一行一个名字：DoH 服务器不回答这些名字"""
        try:
            with open(args.doh_log + ".drop", encoding="utf-8") as f:
                return {x.strip().rstrip(".").lower() for x in f if x.strip()}
        except OSError:
            return set()

    class DoHHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # 保持连接：一条连接上问几个名字

        def do_POST(self) -> None:  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            try:
                resp, name, qtype = dns_answer(body, hosts, args.https_rr)
            except (IndexError, struct.error, UnicodeDecodeError):
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if args.doh_log and name.rstrip(".").lower() in doh_dropped():
                # 测试用（发现 47）：这个名字不回答，断开连接，privd 那边和查询超时一样
                with log_lock, open(args.doh_log, "a", encoding="utf-8") as f:
                    f.write(f"dohdrop {self.server.server_address[0]} {self.client_address[0]} {name} {qtype}\n")
                self.close_connection = True
                return
            if args.doh_log:
                with log_lock, open(args.doh_log, "a", encoding="utf-8") as f:
                    f.write(f"doh {self.server.server_address[0]} {self.client_address[0]} {name} {qtype}\n")
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, *a) -> None:
            pass

    class DoTHandler(socketserver.BaseRequestHandler):
        """DNS over TLS：两字节长度加报文，一条连接上可以问几个"""

        def handle(self) -> None:
            f = self.request.makefile("rb")
            while True:
                head = f.read(2)
                if len(head) < 2:
                    return
                q = f.read(struct.unpack("!H", head)[0])
                try:
                    resp, name, qtype = dns_answer(q, hosts, args.https_rr)
                except (IndexError, struct.error, UnicodeDecodeError):
                    return
                if args.doh_log:
                    with log_lock, open(args.doh_log, "a", encoding="utf-8") as lf:
                        lf.write(f"dot {self.server.server_address[0]} {self.client_address[0]} {name} {qtype}\n")
                self.request.sendall(struct.pack("!H", len(resp)) + resp)

    def time_ctl(host: str, name: str) -> str | None:
        p = os.path.join(args.time_ctl or "", host, name)
        try:
            return open(p).read().strip()
        except OSError:
            return None

    class TimeHandler(http.server.BaseHTTPRequestHandler):
        """对时主机：响应头里的 Date 按这个主机的 skew 快或慢"""
        host = ""

        def date_time_string(self, timestamp=None):  # noqa: ARG002
            skew = float(time_ctl(self.host, "skew") or 0)
            return email.utils.formatdate(time.time() + skew, usegmt=True)

        def do_HEAD(self) -> None:  # noqa: N802
            if self.host == "cp.cloudflare.com":
                # 健康检查默认的 probe_url（sing-box 的延迟测试发 HEAD），不是对时。控制文件 delay：晚这么多秒回答
                # （慢的线路，发现 65）
                record("probe", self.client_address[0])
                time.sleep(float(time_ctl(self.host, "delay") or 0))
                self.send_response(204)
                self.end_headers()
                return
            record("time", f"{self.client_address[0]} {self.host}")
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            # Cloudflare 的 trace（D127）：ip= 是连上来的地址（经隧道时是出口 VPS）。控制文件 trace 是 fail 时回 503，
            # 是"ip 地址"时回这个地址（虚拟机测试用真的 IP 库查国家：测试网段在真的库里没有国家）
            if self.host == "www.cloudflare.com" and self.path == "/cdn-cgi/trace":
                record("trace", self.client_address[0])
                ctl = time_ctl(self.host, "trace") or ""
                if ctl == "fail":
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                ip = ctl[3:].strip() if ctl.startswith("ip ") else self.client_address[0]
                body = (f"fl=sim\nh={self.host}\nip={ip}\nts={time.time():.3f}\n"
                        "visit_scheme=https\nloc=XX\ntls=TLSv1.3\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.do_HEAD()

        def log_message(self, *a) -> None:
            pass

    class TimeServer(TLSServer):
        """每个连接按控制文件挑证书；down 的主机一连上就断开"""

        def __init__(self, addr, host: str):
            handler = type("H", (TimeHandler,), {"host": host})
            super().__init__(addr, handler, None)
            self.host = host
            self.ctxs = {}

        def finish_request(self, request, client_address) -> None:
            if time_ctl(self.host, "down") is not None:
                record("timedown", f"{client_address[0]} {self.host}")
                request.close()
                return
            kind = time_ctl(self.host, "cert") or "ok"
            ctx = self.ctxs.get(kind)
            if ctx is None:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(os.path.join(args.time_certs, f"{self.host}-{kind}.crt"),
                                    os.path.join(args.time_certs, f"{self.host}-{kind}.key"))
                self.ctxs[kind] = ctx
            request.settimeout(10)
            try:
                tls = ctx.wrap_socket(request, server_side=True)
            except OSError:
                return
            try:
                tls.settimeout(30)
                self.RequestHandlerClass(tls, client_address, self)
            finally:
                tls.close()

    for spec in args.time_host:
        host, addr = spec.split("=", 1)
        ts = TimeServer((addr, 443), host)
        threading.Thread(target=ts.serve_forever, daemon=True).start()

    for spec in args.doh:
        addr, cert, key = spec.split(",")
        dctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        dctx.load_cert_chain(cert, key)
        dohd = TLSServer((addr, 443), DoHHandler, dctx)
        threading.Thread(target=dohd.serve_forever, daemon=True).start()
        if args.dot:
            dotd = TLSServer((addr, 853), DoTHandler, dctx)
            threading.Thread(target=dotd.serve_forever, daemon=True).start()

    if args.stun:
        threading.Thread(target=serve_stun, args=((args.addr, 3478), record), daemon=True).start()

    if args.dns:
        dns_addr, dns_port = args.dns.rsplit(":", 1)
        serve_dns((dns_addr, int(dns_port)), args.https_rr)

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((args.addr, 9999))
    print("fakenet ready", flush=True)
    while True:
        data, peer = udp.recvfrom(2048)
        record("udp", peer[0])
        udp.sendto(f"{peer[0]}\n".encode(), peer)


if __name__ == "__main__":
    sys.exit(main())
