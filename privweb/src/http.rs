//! 最小的 HTTP/1.1：读一个请求、写一个回复、关连接（不做 keep-alive，管理界面的请求很少，简单最重要）。
//!
//! 所有上限都在这里：请求行和头部合起来 8 KiB、最多 32 个头、请求体 256 KiB、不接受分块的请求体。
//! 读写的时间限制由调用方给的流（`Deadlined`）负责。

use std::borrow::Cow;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Instant;

pub const MAX_HEAD: usize = 8 * 1024;
pub const MAX_HEADERS: usize = 32;
pub const MAX_BODY: usize = 256 * 1024;
/// 备份恢复（S-2，D133）的请求带着整个备份文件（base64，privd 的 backup::MAX_BYTES 的 4/3 左右）：只有调用方给了
/// 名额的那几条路由放宽到这么大（`read_request_with`）
pub const MAX_BIG_BODY: usize = 3 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// 路径，不含查询串（查询串一律不用）
    pub path: String,
    /// 头的名字都是小写
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// 某个头（只有一个时）；同名的头出现不止一次当成没有，调用方按缺失处理
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut it = self.headers.iter().filter(|(n, _)| n == name);
        let first = it.next()?;
        it.next().is_none().then_some(first.1.as_str())
    }
}

/// 读请求时出的错：对应的状态码（回复里不带任何细节）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// 连接断了、超时了：什么都不回
    Gone,
    BadRequest,
    HeadTooLarge,
    BodyTooLarge,
    LengthRequired,
    NotImplemented,
}

impl ReadError {
    pub fn status(self) -> Option<u16> {
        match self {
            ReadError::Gone => None,
            ReadError::BadRequest => Some(400),
            ReadError::HeadTooLarge => Some(431),
            ReadError::BodyTooLarge => Some(413),
            ReadError::LengthRequired => Some(411),
            ReadError::NotImplemented => Some(501),
        }
    }
}

/// 从流里读一个请求。
pub fn read_request<R: Read>(r: &mut R) -> Result<Request, ReadError> {
    read_request_with(r, |_| false)
}

/// 同上。请求体超过 `MAX_BODY` 时问一次 `big(路径)`：返回真的放宽到 `MAX_BIG_BODY`（调用方在里面按路由拿名额，
/// 这时还没认证，名额限住同时读的大请求有几个）
pub fn read_request_with<R: Read>(r: &mut R, mut big: impl FnMut(&str) -> bool) -> Result<Request, ReadError> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            return Err(ReadError::HeadTooLarge);
        }
        let n = r.read(&mut chunk).map_err(|_| ReadError::Gone)?;
        if n == 0 {
            return Err(ReadError::Gone);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if head_end > MAX_HEAD {
        return Err(ReadError::HeadTooLarge);
    }
    // 拒绝头部中的裸 LF（非 CRLF），避免对行边界解析不一致
    if buf[..head_end].iter().enumerate().any(|(i, &b)| b == b'\n' && (i == 0 || buf[i - 1] != b'\r')) {
        return Err(ReadError::BadRequest);
    }
    let mut hs = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hs);
    match req.parse(&buf[..head_end]) {
        Ok(httparse::Status::Complete(n)) if n == head_end => {}
        Err(httparse::Error::TooManyHeaders) => return Err(ReadError::HeadTooLarge),
        _ => return Err(ReadError::BadRequest),
    }
    if req.version != Some(1) {
        return Err(ReadError::BadRequest);
    }
    let method = req.method.ok_or(ReadError::BadRequest)?.to_string();
    let target = req.path.ok_or(ReadError::BadRequest)?;
    if !target.starts_with('/') {
        return Err(ReadError::BadRequest);
    }
    let path = target.split(['?', '#']).next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for h in req.headers.iter() {
        let v = std::str::from_utf8(h.value).map_err(|_| ReadError::BadRequest)?;
        headers.push((h.name.to_ascii_lowercase(), v.trim().to_string()));
    }
    let mut out = Request { method, path, headers, body: Vec::new() };
    if out.headers.iter().any(|(n, _)| n == "transfer-encoding") {
        return Err(ReadError::NotImplemented);
    }
    let lens: Vec<&str> = out.headers.iter().filter(|(n, _)| n == "content-length").map(|(_, v)| v.as_str()).collect();
    let len = match lens.as_slice() {
        [] => 0,
        [v] => {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadError::BadRequest);
            }
            v.parse::<usize>().map_err(|_| ReadError::BadRequest)?
        }
        _ => return Err(ReadError::BadRequest),
    };
    if lens.is_empty() && out.method == "POST" {
        return Err(ReadError::LengthRequired);
    }
    if len > MAX_BODY && (len > MAX_BIG_BODY || !big(&out.path)) {
        return Err(ReadError::BodyTooLarge);
    }
    let mut body = buf[head_end..].to_vec();
    if body.len() > len {
        // 一个连接只处理一个请求：多出来的字节说明对方在流水线发请求，拒绝
        return Err(ReadError::BadRequest);
    }
    while body.len() < len {
        let n = r.read(&mut chunk).map_err(|_| ReadError::Gone)?;
        if n == 0 {
            return Err(ReadError::Gone);
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > len {
            return Err(ReadError::BadRequest);
        }
    }
    out.body = body;
    Ok(out)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 每个回复都带的头（§12.1 D36、§12.2）：不缓存、严格的 CSP、不嗅探类型、不带来源、不许嵌进别的页面。
/// 没有 Server 头。
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("Cache-Control", "no-store"),
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
         font-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<&'static str>,
    /// 额外的头（Set-Cookie、Location、Allow、Retry-After）
    pub headers: Vec<(&'static str, String)>,
    pub body: Cow<'static, [u8]>,
}

impl Response {
    pub fn empty(status: u16) -> Response {
        Response { status, content_type: None, headers: vec![], body: Cow::Borrowed(&[]) }
    }

    pub fn json(status: u16, v: &serde_json::Value) -> Response {
        Response {
            status,
            content_type: Some("application/json; charset=utf-8"),
            headers: vec![],
            body: Cow::Owned(v.to_string().into_bytes()),
        }
    }

    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Response {
        self.headers.push((name, value.into()));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// 回复的头部字节：状态行、安全头、调用方的头、长度、关连接（不拷贝 body，大静态文件分两次写出）
pub fn encode_head(resp: &Response) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, reason(resp.status));
    for (n, v) in SECURITY_HEADERS {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    if let Some(ct) = resp.content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (n, v) in &resp.headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", resp.body.len()));
    head.into_bytes()
}

/// 回复的完整字节：状态行、安全头、调用方的头、长度、关连接、响应体
pub fn encode(resp: &Response) -> Vec<u8> {
    let mut out = encode_head(resp);
    out.extend_from_slice(&resp.body);
    out
}

/// Host 头必须是这台设备某个网关地址（防 DNS 重绑定：别的域名解析到 10.88.1.1 也进不来）。
/// `default_port`：这个监听的端口（443 或 80），Host 里写了端口就必须是它。返回匹配的地址。
pub fn host_addr(host: Option<&str>, allowed: &[Ipv4Addr], default_port: u16) -> Option<Ipv4Addr> {
    let host = host?;
    let (h, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (host, default_port),
    };
    let ip: Ipv4Addr = h.parse().ok()?;
    // 只接受规范写法（"10.88.1.1"，不要前导零之类的变体）
    (port == default_port && ip.to_string() == h && allowed.contains(&ip)).then_some(ip)
}

/// 会改东西的请求（POST）的跨站检查：一个自定义头（跨站的表单发不出来，跨站的 fetch 带它要先预检，
/// 预检在这里不会通过），而且 Origin 必须是这个地址本身；浏览器没带 Origin 时看 Sec-Fetch-Site。
/// 两个都没有（不是浏览器，也不是我们的页面）就拒绝。
pub fn csrf_ok(req: &Request, addr: Ipv4Addr) -> bool {
    if req.header("x-csrf") != Some("1") {
        return false;
    }
    let origins: Vec<&str> = req.headers.iter().filter(|(n, _)| n == "origin").map(|(_, v)| v.as_str()).collect();
    match origins.as_slice() {
        [o] => *o == format!("https://{addr}") || *o == format!("https://{addr}:443"),
        [] => req.header("sec-fetch-site") == Some("same-origin"),
        _ => false,
    }
}

/// 请求体必须声明是 JSON（简单的跨站表单只能发 text/plain、表单编码）
pub fn is_json(req: &Request) -> bool {
    req.header("content-type")
        .map(|c| c.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"))
        .unwrap_or(false)
}

/// 会话 Cookie 的名字（`__Host-` 前缀要求 Secure + Path=/ + 无 Domain，防止 80 端口或子路径 Cookie Tossing）
pub const COOKIE: &str = "__Host-sid";

/// 从 Cookie 头里取会话令牌：64 个小写十六进制字符；出现重复项或格式不合法都当成没有
pub fn session_cookie(req: &Request) -> Option<String> {
    let mut found: Option<&str> = None;
    for part in req.headers.iter().filter(|(n, _)| n == "cookie").flat_map(|(_, v)| v.split(';')) {
        if let Some((k, val)) = part.trim().split_once('=') {
            if k == COOKIE {
                if found.is_some() {
                    return None;
                }
                found = Some(val);
            }
        }
    }
    let val = found?;
    (val.len() == 64 && val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| val.to_string())
}

/// 设会话 Cookie：只给这台设备、只经 HTTPS、页面里的脚本读不到、跨站请求不带；不设过期（关浏览器就没了，§12.1）
pub fn set_cookie(token: &str) -> String {
    format!("{COOKIE}={token}; HttpOnly; Secure; SameSite=Strict; Path=/")
}

pub fn clear_cookie() -> String {
    format!("{COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")
}

/// 给读写加一个总的截止时间：每次读、写之前把套接字的超时设成离截止还剩多久。
/// 一个慢慢吐字节的客户端（slowloris）最多占这么久。
pub struct Deadlined {
    pub sock: TcpStream,
    pub deadline: Instant,
}

impl Deadlined {
    fn left(&self) -> io::Result<std::time::Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::Error::new(io::ErrorKind::TimedOut, "deadline"))
        } else {
            Ok(left)
        }
    }
}

/// 请求体没读完就回复了（413、429）：关掉写的一端，再把对方还在发的数据读掉丢弃（最多 `cap` 字节，到 `io` 的时限为止）。
/// 不这样做的话，关连接时接收缓冲区里还有没读的数据，内核回 RST，对方可能收不到刚发出的回复（浏览器显示为连接中断）
pub fn linger(io: &mut Deadlined, cap: usize) {
    let _ = io.sock.shutdown(std::net::Shutdown::Write);
    let mut chunk = [0u8; 4096];
    let mut seen = 0;
    while seen < cap {
        match io.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => seen += n,
        }
    }
}

impl Read for Deadlined {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.sock.set_read_timeout(Some(left))?;
        self.sock.read(buf)
    }
}

impl Write for Deadlined {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.sock.set_write_timeout(Some(left))?;
        self.sock.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<Request, ReadError> {
        read_request(&mut &raw[..])
    }

    #[test]
    fn early_reply_reaches_a_client_that_is_still_sending() {
        // 服务器只读了请求头就回复：linger 读掉对方还在发的 2 MiB，对方发完以后照样读到回复（没有 RST）
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut io = Deadlined { sock: s, deadline: Instant::now() + std::time::Duration::from_secs(10) };
            let mut head = [0u8; 16];
            io.read_exact(&mut head).unwrap();
            io.write_all(b"HTTP/1.1 429 Too Many Requests\r\n\r\n").unwrap();
            linger(&mut io, 4 << 20);
        });
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(&vec![b'A'; 2 << 20]).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut got = String::new();
        c.read_to_string(&mut got).unwrap();
        assert_eq!(got, "HTTP/1.1 429 Too Many Requests\r\n\r\n");
        server.join().unwrap();
    }

    #[test]
    fn only_granted_routes_take_a_big_body() {
        let body = "x".repeat(MAX_BODY + 1);
        let raw = |path: &str, len: usize| format!("POST {path} HTTP/1.1\r\nContent-Length: {len}\r\n\r\n{body}");
        // 没给名额：照旧 413；问的时候带着路径，小请求不问
        let mut asked = Vec::new();
        let r = read_request_with(&mut raw("/api/backup_restore", body.len()).as_bytes(), |p| {
            asked.push(p.to_string());
            false
        });
        assert_eq!(r.unwrap_err(), ReadError::BodyTooLarge);
        assert_eq!(asked, ["/api/backup_restore"]);
        let small = b"POST /api/login HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
        assert!(read_request_with(&mut &small[..], |_| panic!("小请求不该来要名额")).is_ok());
        // 给了：读得进来
        let r = read_request_with(&mut raw("/api/backup_restore", body.len()).as_bytes(), |_| true).unwrap();
        assert_eq!(r.body.len(), MAX_BODY + 1);
        // 超过放宽以后的上限：不问，直接 413
        let huge = format!("POST /api/backup_restore HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BIG_BODY + 1);
        assert_eq!(
            read_request_with(&mut huge.as_bytes(), |_| panic!("超过上限不该来要名额")).unwrap_err(),
            ReadError::BodyTooLarge
        );
    }

    #[test]
    fn parses_and_limits_requests() {
        let r = parse(b"POST /api/login?x=1 HTTP/1.1\r\nHost: 10.88.1.1\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str(), r.body.as_slice()), ("POST", "/api/login", &b"{}"[..]));
        assert_eq!(r.header("host"), Some("10.88.1.1"));
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: a\r\n").unwrap_err(), ReadError::Gone, "没读完头就断了");
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(parse(big.as_bytes()).unwrap_err(), ReadError::HeadTooLarge);
        let many: String = (0..40).map(|i| format!("X{i}: y\r\n")).collect();
        assert_eq!(parse(format!("GET / HTTP/1.1\r\n{many}\r\n").as_bytes()).unwrap_err(), ReadError::HeadTooLarge);
        let huge = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
        assert_eq!(parse(huge.as_bytes()).unwrap_err(), ReadError::BodyTooLarge);
        assert_eq!(parse(b"POST / HTTP/1.1\r\n\r\n").unwrap_err(), ReadError::LengthRequired);
        let chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(parse(chunked).unwrap_err(), ReadError::NotImplemented);
        let two = b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab";
        assert_eq!(parse(two).unwrap_err(), ReadError::BadRequest, "两个长度：请求走私的老办法");
        assert_eq!(parse(b"GET / HTTP/1.0\r\n\r\n").unwrap_err(), ReadError::BadRequest);
        assert_eq!(parse(b"GET http://x/ HTTP/1.1\r\n\r\n").unwrap_err(), ReadError::BadRequest);
        let pipelined = b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\naGET / HTTP/1.1\r\n\r\n";
        assert_eq!(parse(pipelined).unwrap_err(), ReadError::BadRequest);
        // 裸 LF、带正号的 Content-Length 一律拒绝
        let bare_lf = b"GET / HTTP/1.1\nHost: 10.88.1.1\r\n\r\n";
        assert_eq!(parse(bare_lf).unwrap_err(), ReadError::BadRequest);
        let plus_len = b"POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}";
        assert_eq!(parse(plus_len).unwrap_err(), ReadError::BadRequest);
    }

    #[test]
    fn host_must_be_a_gateway_address() {
        let gw = [Ipv4Addr::new(10, 88, 1, 1)];
        assert_eq!(host_addr(Some("10.88.1.1"), &gw, 443), Some(gw[0]));
        assert_eq!(host_addr(Some("10.88.1.1:443"), &gw, 443), Some(gw[0]));
        for bad in ["evil.example", "10.88.1.1:8443", "10.88.1.2", "010.88.1.1", "10.88.1.1.nip.io", "", "[::1]"] {
            assert_eq!(host_addr(Some(bad), &gw, 443), None, "{bad}");
        }
        assert_eq!(host_addr(None, &gw, 443), None);
        assert_eq!(host_addr(Some("10.88.1.1:80"), &gw, 80), Some(gw[0]));
    }

    #[test]
    fn csrf_needs_header_and_same_origin() {
        let gw = Ipv4Addr::new(10, 88, 1, 1);
        let req = |hs: &[(&str, &str)]| Request {
            method: "POST".into(),
            path: "/api/logout".into(),
            headers: hs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            body: vec![],
        };
        assert!(csrf_ok(&req(&[("x-csrf", "1"), ("origin", "https://10.88.1.1")]), gw));
        assert!(csrf_ok(&req(&[("x-csrf", "1"), ("sec-fetch-site", "same-origin")]), gw));
        assert!(!csrf_ok(&req(&[("origin", "https://10.88.1.1")]), gw), "没有自定义头");
        assert!(!csrf_ok(&req(&[("x-csrf", "1"), ("origin", "https://evil.example")]), gw));
        assert!(!csrf_ok(&req(&[("x-csrf", "1"), ("origin", "null")]), gw));
        assert!(!csrf_ok(&req(&[("x-csrf", "1"), ("origin", "http://10.88.1.1")]), gw), "http 的同一个地址也不行");
        assert!(!csrf_ok(&req(&[("x-csrf", "1"), ("sec-fetch-site", "cross-site")]), gw));
        assert!(!csrf_ok(&req(&[("x-csrf", "1")]), gw), "两个都没有");
        assert!(!csrf_ok(
            &req(&[("x-csrf", "1"), ("origin", "https://10.88.1.1"), ("origin", "https://10.88.1.1")]),
            gw
        ));
        // 重复 Origin 即便带着 Sec-Fetch-Site 也拒绝
        assert!(!csrf_ok(
            &req(&[
                ("x-csrf", "1"),
                ("origin", "https://10.88.1.1"),
                ("origin", "https://evil.example"),
                ("sec-fetch-site", "same-origin"),
            ]),
            gw
        ));
    }

    #[test]
    fn cookie_and_headers() {
        let tok = "ab".repeat(32);
        let req = Request {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![("cookie".into(), format!("x=1; __Host-sid={tok}; y=2"))],
            body: vec![],
        };
        assert_eq!(session_cookie(&req), Some(tok.clone()));
        let bad = Request { headers: vec![("cookie".into(), "__Host-sid=../../etc".into())], ..req.clone() };
        assert_eq!(session_cookie(&bad), None);
        let upper =
            Request { headers: vec![("cookie".into(), format!("__Host-sid={}", "AB".repeat(32)))], ..req.clone() };
        assert_eq!(session_cookie(&upper), None);
        let dup =
            Request { headers: vec![("cookie".into(), format!("__Host-sid={tok}; __Host-sid={tok}"))], ..req.clone() };
        assert_eq!(session_cookie(&dup), None);
        let c = set_cookie(&tok);
        for part in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(c.contains(part), "{c}");
        }
        assert!(!c.contains("Expires") && !c.contains("Max-Age"), "会话 Cookie 不设过期");
        let text = String::from_utf8(encode(&Response::empty(204))).unwrap();
        for (n, v) in SECURITY_HEADERS {
            assert!(text.contains(&format!("{n}: {v}")), "{n}");
        }
        assert!(!text.to_ascii_lowercase().contains("server:"), "没有 Server 头");
    }
}
