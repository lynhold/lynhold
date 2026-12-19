"""填充段里没有别的连接的内容（docs/sim-findings.md 发现 94）。

VLESS Vision、Shadowsocks 2022、VMess、Hysteria2 在每条连接开头加长度随机的填充，防止按长度识别。sing-box 1.14.10 及以前
填充段直接用缓冲池里没有清零的内存：里面可能是刚才别的连接（别的线路、别的设备）的内容，一起发给了这条线路的服务器。
1.14.11 改成填零。

这里不用模拟环境的网络，只在回环上跑隧道程序：两个 VLESS Vision 出站各连一台假服务器（这个文件里的，自己拆 TLS、自己按
Vision 的格式解析）。先经 A 发很多条带标记的请求，再经 B 发不带标记的，看 B 收到的填充段。
"""

import json
import os
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest

from conftest import SIM_DIR

# PADDING_ENGINE：换一个隧道程序跑（核对旧版本确实有这个问题时用）
ENGINE = Path(os.environ.get("PADDING_ENGINE", SIM_DIR / "bin" / "mask-tunnel"))
CERT = SIM_DIR / "conf" / "certs" / "l1.test"
UUID = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
MARK = b"SECRET-OF-ANOTHER-LINE;"
ROUNDS = 60


class VisionServer:
    """只收不回的 VLESS Vision 服务端：把每条连接的填充段记在 paddings 里"""

    def __init__(self):
        self.paddings: list[bytes] = []
        self.contents: list[bytes] = []
        self.errors: list[Exception] = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(f"{CERT}.crt", f"{CERT}.key")
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=128)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, raw: socket.socket):
        raw.settimeout(10)
        try:
            with self.ctx.wrap_socket(raw, server_side=True) as c:
                f = c.makefile("rb")
                head = f.read(18)                       # 版本、UUID、附加信息的长度
                assert head[1:17] == bytes.fromhex(UUID.replace("-", "")), head
                assert b"xtls-rprx-vision" in f.read(head[17])
                f.read(3)                               # 命令、端口
                kind = f.read(1)[0]
                f.read({1: 4, 3: 16}.get(kind) or f.read(1)[0])
                assert f.read(16) == head[1:17]         # Vision 的第一段以 UUID 开头
                block = f.read(5)                       # 命令、内容的长度、填充的长度
                content = f.read(int.from_bytes(block[1:3], "big"))
                padding = f.read(int.from_bytes(block[3:5], "big"))
                self.contents.append(content)
                self.paddings.append(padding)
        except (OSError, AssertionError, IndexError) as e:
            self.errors.append(e)


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def request(port: int, payload: bytes):
    """经 SOCKS5 入站发一段内容（没有人回答，发完就关）"""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("192.0.2.80") + (80).to_bytes(2, "big"))
        assert s.recv(10)[1] == 0
        s.sendall(payload)
        time.sleep(0.05)


@pytest.fixture
def two_lines(tmp_path):
    servers = {t: VisionServer() for t in ("a", "b")}
    ports = {t: free_port() for t in servers}
    conf = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": f"in-{t}", "listen": "127.0.0.1", "listen_port": ports[t]} for t in servers],
        "outbounds": [{"type": "vless", "tag": f"out-{t}", "server": "127.0.0.1", "server_port": s.port, "uuid": UUID,
                       "flow": "xtls-rprx-vision",
                       "tls": {"enabled": True, "server_name": "l1.test", "insecure": True}} for t, s in servers.items()],
        "route": {"rules": [{"inbound": [f"in-{t}"], "outbound": f"out-{t}"} for t in servers]},
    }
    path = tmp_path / "padding.json"
    path.write_text(json.dumps(conf))
    log = (tmp_path / "padding.log").open("w+")
    p = subprocess.Popen([str(ENGINE), "run", "-c", str(path), "-D", str(tmp_path)], stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", ports["b"]), timeout=1).close()
                break
            except OSError:
                assert p.poll() is None, Path(log.name).read_text()
                time.sleep(0.1)
        yield servers, ports
    finally:
        p.kill()
        p.wait()
        for s in servers.values():
            s.sock.close()


def test_padding_carries_nothing_from_other_connections(two_lines):
    servers, ports = two_lines
    for i in range(ROUNDS):
        # 长度各不相同，用到缓冲池里不同大小的几档
        request(ports["a"], b"GET /" + MARK * (5 + i % 60) + b" HTTP/1.1\r\n\r\n")
        request(ports["b"], b"GET / HTTP/1.1\r\n\r\n")
    a, b = servers["a"], servers["b"]
    deadline = time.time() + 15
    while time.time() < deadline and min(len(a.contents), len(b.contents)) < ROUNDS:
        time.sleep(0.1)
    assert not a.errors and not b.errors, (a.errors[:3], b.errors[:3])
    assert len(a.contents) == len(b.contents) == ROUNDS
    # 标记确实经过了引擎，B 的内容里没有它；B 有足够多不是空的填充段
    assert all(MARK in c for c in a.contents) and not any(MARK in c for c in b.contents)
    padded = [p for p in b.paddings if p]
    assert len(padded) > ROUNDS // 2
    leaked = sum(MARK in p for p in padded)
    dirty = sum(any(p) for p in padded)
    assert (leaked, dirty) == (0, 0), \
        f"{len(padded)} 个填充段里，{dirty} 个不是全零，{leaked} 个带着另一条线路的内容，例如 {next(p for p in padded if any(p))[:120]!r}"
