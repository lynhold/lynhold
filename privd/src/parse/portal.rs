//! 网页登录的检测里联网的那一半（D114，§6.9）。
//!
//! 在 privparse 进程里以 privportal 用户（uid 1008）运行，每次只做一件事：经上游 DHCP 给的 DNS 解析一个检测地址
//! （只查 A 记录），或者向刚解析出来的地址发一个明文 HTTP 请求、判断回应是哪一种。能连哪里由 guard 决定：privd 每一步
//! 只往 portal_probe 里放这一步要用的地址 . 协议 . 端口，privportal 经上联口只能连这些（§7.2）。
//!
//! 上游回来的内容只在这里看，交给 privd 的只有三种结果之一：回了约定的内容（不需要登录）、回了别的（需要登录）、
//! 没有回应。重定向的目标、页面的内容一概不带出去（上游可以在里面放任何东西）。检测只用 IPv4。
//!
//! 只给 IPv6 的上联（D115，§6.10）借用同一个进程查 NAT64 的前缀（RFC 7050）：经上游 DHCPv6 给的 DNS 查
//! ipv4only.arpa 的 AAAA 记录，交回查到的地址，前缀由 privd 从里面认出来。

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// 检测请求从连接到读完回应最多多久
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// 回应最多读多少字节（判断只需要状态行和页面开头）
pub const MAX_RESPONSE: usize = 16 * 1024;

/// 写死在固件里的检测地址（§6.9）：先查苹果的，不行再查谷歌的
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Host {
    Apple,
    Google,
}

impl Host {
    pub const ALL: [Host; 2] = [Host::Apple, Host::Google];

    pub fn name(self) -> &'static str {
        match self {
            Host::Apple => "captive.apple.com",
            Host::Google => "connectivitycheck.gstatic.com",
        }
    }

    /// 和手机系统自己的检测请求一样的路径和 User-Agent（iOS 的 CaptiveNetworkSupport、Android 的 NetworkMonitor）
    fn request(self) -> String {
        let (path, ua) = match self {
            Host::Apple => ("/hotspot-detect.html", "CaptiveNetworkSupport-481.0.1 wispr"),
            Host::Google => (
                "/generate_204",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.3112.32 Safari/537.36",
            ),
        };
        format!("GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n", self.name())
    }

    /// 回应是不是约定的内容：苹果的是 200 加上标题为 Success 的页面，谷歌的是 204
    fn expected(self, status: u16, body: &[u8]) -> bool {
        match self {
            Host::Apple => {
                status == 200 && String::from_utf8_lossy(body).to_ascii_lowercase().contains("<title>success</title>")
            }
            Host::Google => status == 204,
        }
    }
}

/// 一次检测请求的结果
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// 回了约定的内容：不需要登录
    Success,
    /// 回了别的（重定向、别的页面、511）：需要登录
    Portal,
    /// 没有回应（超时、连接被重置、回的不是 HTTP）
    NoAnswer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PortalRequest {
    /// 用上游给的 DNS 解析检测地址（明文，UDP 53，只查 A 记录）
    Resolve { servers: Vec<Ipv4Addr>, host: Host },
    /// 向 `addr` 的 TCP 80 发检测请求
    Probe { addr: Ipv4Addr, host: Host },
    /// 用上游给的 IPv6 DNS 查 ipv4only.arpa 的 AAAA 记录（RFC 7050，明文，UDP 53）
    Nat64 { servers: Vec<Ipv6Addr> },
}

/// RFC 7050 查的名字：DNS64 给它合成的 AAAA 记录里嵌着 192.0.0.170、192.0.0.171
pub const NAT64_NAME: &str = "ipv4only.arpa";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PortalResult {
    #[serde(default)]
    pub error: Option<String>,
    /// 解析出来的地址（Resolve）
    #[serde(default)]
    pub addresses: Vec<Ipv4Addr>,
    /// 判断（Probe）
    #[serde(default)]
    pub verdict: Option<Verdict>,
    /// 查到的 AAAA 记录（Nat64）
    #[serde(default)]
    pub addresses6: Vec<Ipv6Addr>,
}

pub fn run_portal(req: &PortalRequest) -> PortalResult {
    match req {
        PortalRequest::Resolve { servers, host } => {
            if servers.is_empty() || servers.len() > 3 {
                return PortalResult { error: Some("bad_request".into()), ..Default::default() };
            }
            match super::boot::plain_resolve(servers, &[host.name().to_string()], false) {
                Ok((_, r)) => PortalResult {
                    addresses: r
                        .into_iter()
                        .flat_map(|r| r.addresses)
                        .filter_map(|a| match a {
                            std::net::IpAddr::V4(a) => Some(a),
                            std::net::IpAddr::V6(_) => None,
                        })
                        .take(8)
                        .collect(),
                    ..Default::default()
                },
                Err(e) => PortalResult { error: Some(e), ..Default::default() },
            }
        }
        PortalRequest::Probe { addr, host } => {
            PortalResult { verdict: Some(probe(SocketAddr::from((*addr, 80)), *host)), ..Default::default() }
        }
        PortalRequest::Nat64 { servers } => {
            if servers.is_empty() || servers.len() > 3 {
                return PortalResult { error: Some("bad_request".into()), ..Default::default() };
            }
            match super::boot::plain_resolve_why(servers, &[NAT64_NAME.to_string()], true) {
                Ok((_, r)) => PortalResult {
                    addresses6: r
                        .into_iter()
                        .flat_map(|r| r.addresses)
                        .filter_map(|a| match a {
                            std::net::IpAddr::V6(a) => Some(a),
                            std::net::IpAddr::V4(_) => None,
                        })
                        .take(8)
                        .collect(),
                    ..Default::default()
                },
                Err(e) => PortalResult { error: Some(e), ..Default::default() },
            }
        }
    }
}

/// 发检测请求、读回应、判断。读不全（超过上限、到时间）时按读到的判断
pub fn probe(to: SocketAddr, host: Host) -> Verdict {
    let until = Instant::now() + PROBE_TIMEOUT;
    let Ok(mut s) = TcpStream::connect_timeout(&to, PROBE_TIMEOUT) else { return Verdict::NoAnswer };
    let left = || until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    s.set_write_timeout(Some(left())).ok();
    if s.write_all(host.request().as_bytes()).is_err() {
        return Verdict::NoAnswer;
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < MAX_RESPONSE && Instant::now() < until {
        s.set_read_timeout(Some(left())).ok();
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n.min(MAX_RESPONSE - buf.len())]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // 连接被重置、超时：读到了状态行就按读到的判断，否则算没有回应
            Err(_) => break,
        }
    }
    classify(host, &buf)
}

/// 按回应判断。状态行不是 HTTP/1.x 的算没有回应
pub fn classify(host: Host, resp: &[u8]) -> Verdict {
    let Some(line_end) = resp.windows(2).position(|w| w == b"\r\n") else { return Verdict::NoAnswer };
    let line = String::from_utf8_lossy(&resp[..line_end]);
    let mut parts = line.split(' ');
    let (Some(ver), Some(code)) = (parts.next(), parts.next()) else { return Verdict::NoAnswer };
    if !ver.starts_with("HTTP/1.") || code.len() != 3 {
        return Verdict::NoAnswer;
    }
    let Ok(status) = code.parse::<u16>() else { return Verdict::NoAnswer };
    if !(100..600).contains(&status) {
        return Verdict::NoAnswer;
    }
    let body = resp.windows(4).position(|w| w == b"\r\n\r\n").map_or(&[][..], |i| &resp[i + 4..]);
    if host.expected(status, body) {
        Verdict::Success
    } else {
        Verdict::Portal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn classifies_responses() {
        let apple = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        assert_eq!(classify(Host::Apple, apple), Verdict::Success);
        assert_eq!(classify(Host::Google, b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"), Verdict::Success);
        // 登录系统的样子：重定向、别的页面、511、谷歌地址回 200
        for r in [
            &b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/login\r\n\r\n"[..],
            b"HTTP/1.0 200 OK\r\n\r\n<html><title>Hotel WiFi</title></html>",
            b"HTTP/1.1 511 Network Authentication Required\r\n\r\n",
        ] {
            assert_eq!(classify(Host::Apple, r), Verdict::Portal, "{}", String::from_utf8_lossy(r));
        }
        assert_eq!(classify(Host::Google, b"HTTP/1.1 200 OK\r\n\r\n"), Verdict::Portal);
        assert_eq!(classify(Host::Google, apple), Verdict::Portal);
        // 不是 HTTP：没有回应
        for r in [&b""[..], b"SSH-2.0-OpenSSH\r\n", b"HTTP/1.1 2000 OK\r\n\r\n", b"HTTP/2 200\r\n\r\n", b"HTTP/1.1 200"]
        {
            assert_eq!(classify(Host::Apple, r), Verdict::NoAnswer, "{}", String::from_utf8_lossy(r));
        }
    }

    #[test]
    fn requests_look_like_phones() {
        let a = Host::Apple.request();
        assert!(a.starts_with("GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\n"), "{a}");
        assert!(a.contains("User-Agent: CaptiveNetworkSupport"));
        let g = Host::Google.request();
        assert!(g.starts_with("GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n"), "{g}");
        assert!(a.ends_with("\r\n\r\n") && g.ends_with("\r\n\r\n"));
    }

    fn serve(reply: &'static [u8], close_without_reply: bool) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = c.read(&mut buf).unwrap();
            assert!(buf[..n].starts_with(b"GET "));
            if !close_without_reply {
                let _ = c.write_all(reply);
            }
        });
        addr
    }

    #[test]
    fn probes_over_tcp() {
        let a = serve(b"HTTP/1.1 204 No Content\r\n\r\n", false);
        assert_eq!(probe(a, Host::Google), Verdict::Success);
        let a = serve(b"HTTP/1.1 302 Found\r\nLocation: http://portal/\r\n\r\n", false);
        assert_eq!(probe(a, Host::Google), Verdict::Portal);
        let a = serve(b"", true);
        assert_eq!(probe(a, Host::Google), Verdict::NoAnswer);
        // 没有人监听
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = l.local_addr().unwrap();
        drop(l);
        assert_eq!(probe(closed, Host::Apple), Verdict::NoAnswer);
        // 回应超过上限只读到上限，照样判断
        let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        big.extend(std::iter::repeat_n(b'x', 64 * 1024));
        let big: &'static [u8] = Box::leak(big.into_boxed_slice());
        let a = serve(big, false);
        assert_eq!(probe(a, Host::Apple), Verdict::Portal);
    }
}
