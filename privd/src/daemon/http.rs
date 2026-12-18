//! 极简的 HTTP/1.1 客户端和 SOCKS5 客户端。
//!
//! 只用于两件事：调用本机回环上的 Clash API；经控制面 SOCKS 入站访问出口探测地址（§8.1、§11.6）。
//! 都在本机或隧道里，不需要 TLS，所以不引入 HTTP 库。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub type Result<T> = std::result::Result<T, String>;

pub struct Response {
    pub status: u16,
    pub body: String,
    /// 响应头里的 Date（自己的回显地址给的服务器时间，D136）
    pub date: Option<String>,
}

fn connect(addr: &str, timeout: Duration) -> Result<TcpStream> {
    let sa: SocketAddr = addr.parse().map_err(|e| format!("{addr}: {e}"))?;
    let s = TcpStream::connect_timeout(&sa, timeout).map_err(|e| format!("连接 {addr}：{e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    Ok(s)
}

/// 请求行和固定的头。User-Agent 和 privparse 拉订阅、对时、取发布用的一样（通用标识，不带产品和设备的信息，§11.5）：
/// 出口探测经隧道发到外面的网站，写着产品名的 User-Agent 会让每次探测都认得出是这个产品
fn request_head(method: &str, host: &str, path: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: {}\r\n",
        crate::parse::fetch::USER_AGENT
    )
}

/// 默认 HTTP 响应上限（Clash API 等本机响应）
const DEFAULT_MAX_RESPONSE: usize = 1 << 20;

/// 本机 Clash API 的响应上限（`request`）：GET /proxies 列出所有节点和它们的延迟历史，大订阅（几千个节点）有几 MB，
/// 1 MiB 会让视图里的节点悄悄没有了（发现 39 的 L5）。仍然有上限：引擎出了毛病也不能让 privd 的内存无限涨
pub const CLASH_MAX_RESPONSE: usize = 16 << 20;

/// 在一条已经建立的连接上发一个请求，读完整个响应（Connection: close），响应大小限制为默认值。
pub fn request_on(
    s: TcpStream,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<Response> {
    request_on_limit(s, method, host, path, headers, body, DEFAULT_MAX_RESPONSE)
}

/// 同上，可指定最大响应字节数（防止远端回显服务器无限发送数据耗尽内存）。
pub fn request_on_limit(
    mut s: TcpStream,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    max_bytes: usize,
) -> Result<Response> {
    let mut req = request_head(method, host, path);
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    if let Some(b) = body {
        req += &format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len());
    } else {
        req += "\r\n";
    }
    s.write_all(req.as_bytes()).map_err(|e| format!("发送请求：{e}"))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > max_bytes {
                    return Err("响应过大".into());
                }
                // 按长度（或最后一个分块）读完就停，不等对方关连接：有的线路上对方关连接要过好几秒才传过来
                // （VLESS 经 mKCP 没有半关闭，服务器那边整个会话超时以后才断，docs/sim-findings.md 发现 59）
                if complete(&raw, method) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("读响应：{e}")),
        }
    }
    parse_response(&raw)
}

/// 响应头：状态码、是不是分块、Content-Length，和响应体从哪里开始
struct Head {
    status: u16,
    chunked: bool,
    content_length: Option<usize>,
    date: Option<String>,
    body_at: usize,
}

fn head_of(raw: &[u8]) -> Result<Head> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("响应不完整")?;
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("响应状态行格式错误")?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    let mut date = None;
    for l in head.lines().skip(1) {
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            let n: usize = v.parse().map_err(|_| "响应长度错误")?;
            if content_length.is_some_and(|prev| prev != n) {
                return Err("响应长度冲突".into());
            }
            content_length = Some(n);
        } else if k.eq_ignore_ascii_case("date") && date.is_none() {
            date = Some(v.to_string());
        }
    }
    Ok(Head { status, chunked, content_length, date, body_at: head_end + 4 })
}

/// 收到的已经是一个完整的响应：HEAD 的、204、304 的有头就够；分块的收到了最后一个分块；有 Content-Length
/// 的收够了这么多。没有长度的（读到对方关连接为止）和头不对的都不算，接着读（头不对由 parse_response 报）
pub(crate) fn complete(raw: &[u8], method: &str) -> bool {
    let Ok(h) = head_of(raw) else { return false };
    let body = &raw[h.body_at..];
    if method.eq_ignore_ascii_case("HEAD") || h.status == 204 || h.status == 304 {
        true
    } else if h.chunked {
        dechunk_bytes(body).is_ok()
    } else {
        h.content_length.is_some_and(|cl| body.len() >= cl)
    }
}

pub fn parse_response(raw: &[u8]) -> Result<Response> {
    let Head { status, chunked, content_length, date, body_at } = head_of(raw)?;
    let body_raw = &raw[body_at..];
    let body_bytes = if chunked {
        dechunk_bytes(body_raw)?
    } else if let Some(cl) = content_length {
        if body_raw.len() < cl {
            return Err("响应不完整".into());
        }
        body_raw[..cl].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok(Response { status, body: String::from_utf8_lossy(&body_bytes).into_owned(), date })
}

fn dechunk_bytes(mut s: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = s.windows(2).position(|w| w == b"\r\n").ok_or("分块格式错误")?;
        let size_line = std::str::from_utf8(&s[..line_end]).map_err(|_| "分块大小错误")?;
        let rest = &s[line_end + 2..];
        let size =
            usize::from_str_radix(size_line.split(';').next().unwrap().trim(), 16).map_err(|_| "分块大小错误")?;
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size {
            return Err("分块不完整".into());
        }
        out.extend_from_slice(&rest[..size]);
        s = rest[size..].strip_prefix(b"\r\n").ok_or("分块格式错误")?;
    }
}

pub fn request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<Response> {
    let s = connect(addr, timeout)?;
    // 只用于本机回环上的 Clash API：上限见 CLASH_MAX_RESPONSE
    request_on_limit(s, method, addr, path, headers, body, CLASH_MAX_RESPONSE)
}

/// 经 SOCKS5（用户名口令认证）连到 host:port。
pub fn socks5_connect(
    proxy: &str,
    user: &str,
    pass: &str,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let mut s = connect(proxy, timeout)?;
    fn e(what: &'static str) -> impl Fn(std::io::Error) -> String {
        move |err| format!("SOCKS5 {what}：{err}")
    }
    s.write_all(&[5, 1, 2]).map_err(e("握手"))?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).map_err(e("握手"))?;
    if r != [5, 2] {
        return Err(format!("SOCKS5 不接受用户名口令认证：{r:?}"));
    }
    if user.len() > 255 || pass.len() > 255 {
        return Err("SOCKS5 认证信息过长".into());
    }
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    s.write_all(&auth).map_err(e("认证"))?;
    s.read_exact(&mut r).map_err(e("认证"))?;
    if r[1] != 0 {
        return Err("SOCKS5 认证失败".into());
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            req.push(1);
            req.extend_from_slice(&a.octets());
        }
        Ok(std::net::IpAddr::V6(a)) => {
            req.push(4);
            req.extend_from_slice(&a.octets());
        }
        Err(_) => {
            if host.is_empty() || host.len() > 255 {
                return Err("SOCKS5 主机名无效".into());
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(e("CONNECT"))?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(e("CONNECT"))?;
    if head[1] != 0 {
        return Err(format!("SOCKS5 CONNECT 失败，代码 {}", head[1]));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(e("CONNECT"))?;
            l[0] as usize
        }
        _ => return Err("SOCKS5 响应格式错误".into()),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).map_err(e("CONNECT"))?;
    Ok(s)
}

/// 查询串里的值做百分号编码。
pub fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_carry_the_generic_user_agent() {
        let h = request_head("GET", "cp.cloudflare.com", "/generate_204");
        assert!(h.starts_with("GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n"), "{h}");
        assert!(h.contains(&format!("User-Agent: {}\r\n", crate::parse::fetch::USER_AGENT)), "{h}");
        for word in ["privd", "mask", "lynhold", "sing-box"] {
            assert!(!h.to_ascii_lowercase().contains(word), "{word}: {h}");
        }
    }

    #[test]
    fn parses_plain_and_chunked() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc").unwrap();
        assert_eq!((r.status, r.body.as_str()), (200, "abc"));
        let r =
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
                .unwrap();
        assert_eq!(r.body, "abcde");
        let r = parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert_eq!((r.status, r.body.as_str(), r.date), (204, "", None));
        // 回显地址的 Date（D136）：只取第一个
        let r = parse_response(
            b"HTTP/1.0 200 OK\r\nServer: x\r\ndate:  Sat, 21 Nov 2026 12:00:00 GMT \r\nDate: Sun, 22 Nov 2026 12:00:00 GMT\r\n\r\n192.0.2.20\n",
        )
        .unwrap();
        assert_eq!(r.date.as_deref(), Some("Sat, 21 Nov 2026 12:00:00 GMT"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_response(b"garbage").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err());
    }

    #[test]
    fn encodes_query() {
        assert_eq!(urlencode("https://a.b/c?d=e"), "https%3A%2F%2Fa.b%2Fc%3Fd%3De");
    }

    /// 本机回环上一次性的 HTTP 服务器：读完请求头，回 200 和 `len` 个字节
    fn serve_once(len: usize) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                req.push(b[0]);
            }
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").as_bytes());
            let _ = s.write_all(&vec![b'x'; len]);
        });
        addr
    }

    /// 回完响应以后连接还开着（`hold` 秒以后才关）的服务器：Content-Length 的或者分块的
    fn serve_and_hold(resp: &'static [u8], hold: u64) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                req.push(b[0]);
            }
            let _ = s.write_all(resp);
            std::thread::sleep(Duration::from_secs(hold));
        });
        addr
    }

    /// 发现 59：对方回完了响应、过好几秒才关连接（VLESS 经 mKCP）。按长度、最后一个分块读完就返回，不等关连接；
    /// 没有长度的照旧读到关连接为止
    #[test]
    fn stops_at_the_end_of_the_response_without_waiting_for_close() {
        let t = Duration::from_secs(10);
        for (resp, body) in [
            (&b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..], "hello"),
            (&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"[..], "abc"),
            (&b"HTTP/1.1 204 No Content\r\n\r\n"[..], ""),
        ] {
            let started = std::time::Instant::now();
            let r = request(&serve_and_hold(resp, 4), "GET", "/", &[], None, t).unwrap();
            assert_eq!(r.body, body);
            assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        }
        let started = std::time::Instant::now();
        let r = request(&serve_and_hold(b"HTTP/1.0 200 OK\r\n\r\nno length", 2), "GET", "/", &[], None, t).unwrap();
        assert_eq!(r.body, "no length");
        assert!(started.elapsed() >= Duration::from_secs(2));
        // 还没收够：接着等，对方关了才知道不完整
        assert!(request(
            &serve_and_hold(b"HTTP/1.0 200 OK\r\nContent-Length: 9\r\n\r\nshort", 1),
            "GET",
            "/",
            &[],
            None,
            t
        )
        .is_err());
        assert!(complete(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "HEAD"));
        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab", "GET"));
        assert!(!complete(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", "GET"));
    }

    /// 发现 39 的 L5：Clash API 的 GET /proxies 随订阅的节点数变大（几千个节点、每个带延迟历史，几 MB），
    /// 1 MiB 的上限会让视图里的节点、延迟悄悄没有了。经本机 Clash API 的请求上限是 CLASH_MAX_RESPONSE
    #[test]
    fn clash_api_responses_may_be_large_but_not_unbounded() {
        let big = 3 << 20;
        let r = request(&serve_once(big), "GET", "/proxies", &[], None, Duration::from_secs(5)).unwrap();
        assert_eq!((r.status, r.body.len()), (200, big));
        let too_big = CLASH_MAX_RESPONSE + 1;
        assert!(request(&serve_once(too_big), "GET", "/proxies", &[], None, Duration::from_secs(5)).is_err());
    }
}
