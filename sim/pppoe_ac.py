#!/usr/bin/env python3
"""测试用的 PPPoE 接入服务器（AC），纯用户态。

这台开发机和有些 CI 机器的内核没有 PPP，所以不用 pppd：在 ISP 路由器的局域网口上用原始套接字
应答发现阶段、LCP、PAP、IPCP，之后把 IP 包在 PPPoE 会话和一个 TUN 网卡之间搬运
（TUN 那一头由 ISP 路由器照常转发、NAT）。只服务一个客户端，够测试用。

    pppoe_ac.py --iface lan0 --user U --password P [--local 100.64.0.1 --remote 100.64.0.2]

日志打到标准输出：discovery、lcp up、auth ok/failed、ipcp up、terminated。
"""

from __future__ import annotations

import argparse
import fcntl
import os
import select
import socket
import struct
import subprocess
import time

ETH_DISC, ETH_SESS = 0x8863, 0x8864
PADI, PADO, PADR, PADS, PADT = 0x09, 0x07, 0x19, 0x65, 0xA7
TAG_SERVICE, TAG_AC_NAME, TAG_HOST_UNIQ = 0x0101, 0x0102, 0x0103
LCP, PAP, IPCP, IPV4 = 0xC021, 0xC023, 0x8021, 0x0021
CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ, TERM_REQ, TERM_ACK, CODE_REJ, PROTO_REJ, ECHO_REQ, ECHO_REP = range(1, 11)
SID = 0x0011
MRU = 1492


def log(msg: str) -> None:
    # 带上时间：虚拟机测试失败时，对得上虚拟机里 pppd 和 privd 的日志
    print(f"{time.strftime('%H:%M:%S')}.{int(time.time() * 1000) % 1000:03d} {msg}", flush=True)


def options(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 2 <= len(data):
        t, ln = data[i], data[i + 1]
        if ln < 2 or i + ln > len(data):
            break
        out.append((t, data[i + 2:i + ln]))
        i += ln
    return out


def pack_options(opts: list[tuple[int, bytes]]) -> bytes:
    return b"".join(bytes([t, len(v) + 2]) + v for t, v in opts)


class AC:
    def __init__(self, a: argparse.Namespace) -> None:
        self.a = a
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.sock.bind((a.iface, 0))
        self.mac = self.sock.getsockname()[4]
        self.tun = os.open("/dev/net/tun", os.O_RDWR)
        # TUNSETIFF：IFF_TUN | IFF_NO_PI
        fcntl.ioctl(self.tun, 0x400454CA, struct.pack("16sH", a.tun.encode(), 0x0001 | 0x1000))
        subprocess.run(["ip", "addr", "replace", a.local, "peer", a.remote, "dev", a.tun], check=True)
        subprocess.run(["ip", "link", "set", a.tun, "mtu", str(MRU), "up"], check=True)
        self.local, self.remote = socket.inet_aton(a.local), socket.inet_aton(a.remote)
        self.magic = os.urandom(4)
        self.reset()

    def reset(self) -> None:
        self.peer: bytes | None = None
        self.ident = 1
        self.lcp_acked = self.lcp_peer_acked = False
        self.auth = False
        self.ipcp_acked = self.ipcp_peer_acked = False
        self.up = False
        self.next_retry = 0.0

    # ---------- 发送 ----------

    def send_disc(self, dst: bytes, code: int, sid: int, tags: list[tuple[int, bytes]]) -> None:
        body = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in tags)
        self.sock.send(dst + self.mac + struct.pack("!HBBHH", ETH_DISC, 0x11, code, sid, len(body)) + body)

    def send_ppp(self, proto: int, payload: bytes) -> None:
        body = struct.pack("!H", proto) + payload
        self.sock.send(self.peer + self.mac + struct.pack("!HBBHH", ETH_SESS, 0x11, 0, SID, len(body)) + body)

    def send_cp(self, proto: int, code: int, ident: int, data: bytes) -> None:
        self.send_ppp(proto, struct.pack("!BBH", code, ident, len(data) + 4) + data)

    def send_our_requests(self) -> None:
        """我们这一侧的 Configure-Request，没被确认就定时重发。"""
        self.ident = (self.ident % 255) + 1
        if not self.lcp_acked:
            opts = [(1, struct.pack("!H", MRU)), (3, struct.pack("!H", PAP)), (5, self.magic)]
            self.send_cp(LCP, CONF_REQ, self.ident, pack_options(opts))
        elif self.auth and not self.ipcp_acked:
            self.send_cp(IPCP, CONF_REQ, self.ident, pack_options([(3, self.local)]))
        self.next_retry = time.monotonic() + 1.0

    # ---------- 发现阶段 ----------

    def on_disc(self, src: bytes, code: int, body: bytes) -> None:
        tags, i = [], 0
        while i + 4 <= len(body):
            t, ln = struct.unpack("!HH", body[i:i + 4])
            tags.append((t, body[i + 4:i + 4 + ln]))
            i += 4 + ln
        echo = [(t, v) for t, v in tags if t in (TAG_SERVICE, TAG_HOST_UNIQ)]
        if not any(t == TAG_SERVICE for t, _ in echo):
            echo.insert(0, (TAG_SERVICE, b""))
        if code == PADI:
            log(f"discovery: PADI from {src.hex(':')}")
            self.send_disc(src, PADO, 0, [(TAG_AC_NAME, b"sim-ac")] + echo)
        elif code == PADR:
            self.reset()
            self.peer = src
            self.send_disc(src, PADS, SID, echo)
            log("discovery: session opened")
            self.send_our_requests()
        elif code == PADT and src == self.peer:
            log("terminated: PADT from client")
            self.reset()

    # ---------- 会话阶段 ----------

    def on_lcp(self, code: int, ident: int, data: bytes) -> None:
        if code == CONF_REQ:
            # 协议域压缩、地址控制域压缩不接受：路由器的网卡层规则按不压缩的格式匹配
            rej = [(t, v) for t, v in options(data) if t in (3, 7, 8)]
            if rej:
                self.send_cp(LCP, CONF_REJ, ident, pack_options(rej))
            else:
                self.send_cp(LCP, CONF_ACK, ident, data)
                self.lcp_peer_acked = True
        elif code == CONF_ACK:
            self.lcp_acked = True
            if self.lcp_peer_acked:
                log("lcp up")
        elif code in (CONF_NAK, CONF_REJ):
            log(f"lcp: client refused our options: {data.hex()}")
        elif code == ECHO_REQ:
            self.send_cp(LCP, ECHO_REP, ident, self.magic + data[4:])
        elif code == TERM_REQ:
            self.send_cp(LCP, TERM_ACK, ident, b"")
            self.send_disc(self.peer, PADT, SID, [])
            log("terminated: client asked")
            self.reset()

    def on_pap(self, code: int, ident: int, data: bytes) -> None:
        if code != 1 or not data:
            return
        ulen = data[0]
        user = data[1:1 + ulen]
        plen = data[1 + ulen] if len(data) > 1 + ulen else 0
        password = data[2 + ulen:2 + ulen + plen]
        if user == self.a.user.encode() and password == self.a.password.encode():
            self.send_cp(PAP, 2, ident, b"\x00")
            if not self.auth:
                log(f"auth ok: {user.decode(errors='replace')}")
            self.auth = True
            self.send_our_requests()
        else:
            self.send_cp(PAP, 3, ident, b"\x00")
            log(f"auth failed: {user.decode(errors='replace')}")

    def on_ipcp(self, code: int, ident: int, data: bytes) -> None:
        if not self.auth:
            return
        if code == CONF_REQ:
            opts = options(data)
            rej = [(t, v) for t, v in opts if t != 3]
            if rej:
                self.send_cp(IPCP, CONF_REJ, ident, pack_options(rej))
            elif any(v != self.remote for t, v in opts):
                self.send_cp(IPCP, CONF_NAK, ident, pack_options([(3, self.remote)]))
            else:
                self.send_cp(IPCP, CONF_ACK, ident, data)
                self.ipcp_peer_acked = True
        elif code == CONF_ACK:
            self.ipcp_acked = True
        if self.ipcp_acked and self.ipcp_peer_acked and not self.up:
            self.up = True
            log(f"ipcp up: client {self.a.remote}")

    def on_session(self, src: bytes, body: bytes) -> None:
        if src != self.peer or len(body) < 2:
            return
        proto, payload = struct.unpack("!H", body[:2])[0], body[2:]
        if proto == IPV4:
            if self.up:
                os.write(self.tun, payload)
            return
        if len(payload) < 4:
            return
        code, ident, ln = struct.unpack("!BBH", payload[:4])
        data = payload[4:ln]
        if proto == LCP:
            self.on_lcp(code, ident, data)
        elif proto == PAP:
            self.on_pap(code, ident, data)
        elif proto == IPCP:
            self.on_ipcp(code, ident, data)
        else:
            # 其他协议（压缩、IPv6 等）：按 LCP 的 Protocol-Reject 拒绝
            self.ident = (self.ident % 255) + 1
            self.send_cp(LCP, PROTO_REJ, self.ident, body[:64])

    def run(self) -> None:
        log(f"listening on {self.a.iface}")
        while True:
            timeout = max(0.0, self.next_retry - time.monotonic()) if self.peer else None
            ready, _, _ = select.select([self.sock, self.tun], [], [], timeout)
            if self.peer and time.monotonic() >= self.next_retry and not self.up:
                self.send_our_requests()
            for fd in ready:
                if fd == self.tun:
                    pkt = os.read(self.tun, 2048)
                    if self.up:
                        self.send_ppp(IPV4, pkt)
                    continue
                frame, addr = self.sock.recvfrom(2048)
                if addr[2] == socket.PACKET_OUTGOING or len(frame) < 20:
                    continue
                src, etype = frame[6:12], struct.unpack("!H", frame[12:14])[0]
                if etype not in (ETH_DISC, ETH_SESS):
                    continue
                _, code, sid, ln = struct.unpack("!BBHH", frame[14:20])
                body = frame[20:20 + ln]
                if etype == ETH_DISC:
                    self.on_disc(src, code, body)
                elif sid == SID and self.peer:
                    self.on_session(src, body)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--local", default="100.64.0.1")
    ap.add_argument("--remote", default="100.64.0.2")
    ap.add_argument("--tun", default="pppac")
    AC(ap.parse_args()).run()
