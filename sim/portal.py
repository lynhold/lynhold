#!/usr/bin/env python3
"""模拟环境的网页登录（D114，DESIGN.md §6.9）：ISP 路由器上的登录页，像机场、酒店的 WiFi。

在 ms-isp 里运行，监听 192.168.1.1:8080。`sim.sh portal on` 装好 ISP 一侧的 nft 表 `ip portal`：没登录过的 MAC
发往任何地方 TCP 80 的连接都被转到这里（检测地址也一样），别的转发一律不通（TCP 443 按开关回 RST 或者不回）；ISP 的
DNS 照常回答。这里的页面对任何路径都回登录页（200，标题不是 Success）；POST /login 把发请求的那个 MAC（ISP 局域网上
看到的是路由器上联口的 MAC）加进 `authed`，从此它的流量照常转发。

日志（--log）每行一项："page <来源地址>"、"login <来源地址>"。
"""

import argparse
import http.server
import socketserver
import subprocess
import sys
import threading

PAGE = b"""<!doctype html>
<html><head><meta charset="utf-8"><title>Hotel WiFi</title></head>
<body><h1>Welcome</h1><form method="post" action="/login">
<label><input type="checkbox" name="agree" value="1" required> I accept the terms</label>
<button type="submit" id="login">Connect</button></form></body></html>
"""
DONE = b"""<!doctype html>
<html><head><meta charset="utf-8"><title>Connected</title></head>
<body><p id="connected">You are online.</p></body></html>
"""


def mac_of(ip: str) -> str | None:
    out = subprocess.run(["ip", "-4", "neigh", "show", ip, "dev", "lan0"], capture_output=True, text=True).stdout
    w = out.split()
    return w[w.index("lladdr") + 1] if "lladdr" in w else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", default="192.168.1.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    lock = threading.Lock()

    def record(kind: str, ip: str) -> None:
        with lock, open(args.log, "a", encoding="utf-8") as f:
            f.write(f"{kind} {ip}\n")

    class Handler(http.server.BaseHTTPRequestHandler):
        def reply(self, code: int, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            record("page", self.client_address[0])
            self.reply(200, PAGE)

        def do_POST(self) -> None:  # noqa: N802
            ip = self.client_address[0]
            n = min(int(self.headers.get("Content-Length") or 0), 4096)
            self.rfile.read(n)
            if self.path != "/login":
                return self.reply(404, b"")
            mac = mac_of(ip)
            if not mac:
                return self.reply(500, b"")
            subprocess.run(["nft", "add", "element", "ip", "portal", "authed", f"{{ {mac} }}"], check=True)
            record("login", ip)
            self.reply(200, DONE)

        def log_message(self, *a) -> None:
            pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Server((args.addr, args.port), Handler)
    print("portal ready", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
