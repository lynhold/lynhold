//! `privparse --release`：经隧道拉一个发布文件（引擎的清单、签名或引擎本身，DESIGN.md §14.1、D84；固件的清单、签名或
//! 镜像，§14.2、D96）。
//!
//! 和拉订阅一样以 privparse 用户在沙箱里运行，网络只能经控制面 SOCKS 入站（privd 选系统线路），
//! privd 再验签、核对哈希；这里不判断内容，只管把字节安全地拿回来：
//! - 只用 https；跳转只许留在同一个主机、同一个端口上（不许跳到别的主机，也不许降到 http），最多 3 次
//! - 响应必须带 Content-Length（发布服务器是静态文件），超过上限的不读
//! - 头 20 秒之后平均速度低于 32 KiB/s 就放弃（一直不发完的服务器拖不住设备）；privd 那边另有总的时限
//!
//! - 文件最大 `MAX_RELEASE_FILE`（128 MiB）：privd 每次给的上限（清单写的大小）不能超过它；引擎文件和固件镜像都在这以内
//!
//! 输出：第一行是 JSON（`{"size":N}` 或 `{"error":"码","detail":"…"}`），后面紧跟 N 个原始字节。
//! 出错的细节（`detail`，开始传输以后出错时写在标准错误的一行 `release-detail: …` 里）只是哪一步、什么错误
//! （系统调用的错误种类、TLS 的错误种类、HTTP 状态码、收到了多少字节），不含地址、主机名和响应的内容；
//! privd 把它记进日志（码另外进状态），排查"下载失败"用

pub use super::fetch::Socks;
use super::fetch::{host_allowed, tls_config, TIMEOUT, USER_AGENT};
use crate::daemon::http::socks5_connect;
use crate::parse::url;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const MAX_REDIRECTS: usize = 3;
const MAX_HEAD: usize = 16 * 1024;
const GRACE: Duration = Duration::from_secs(20);
const MIN_RATE: u64 = 32 * 1024;

/// 流式输出开始以后（JSON 头已经写出）再出错时的退出码：privd 按退出码区分原因
pub const EXIT_TOO_SLOW: i32 = 2;
pub const EXIT_FETCH_FAILED: i32 = 3;
/// 一个发布文件最大多少字节（引擎文件、固件镜像都在这以内）：privd 请求里的上限超过它就不拉（D96 特意放到 128 MiB）
pub const MAX_RELEASE_FILE: u64 = 128 * 1024 * 1024;
/// 出错细节在标准错误里那一行的前缀（开始传输以后出错时；之前出错的细节在 JSON 头里）
pub const DETAIL_PREFIX: &str = "release-detail: ";
/// 细节最长多少字符（privd 那边再截一次）
pub const MAX_DETAIL: usize = 160;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRequest {
    pub url: String,
    pub max_bytes: u64,
    pub socks: Socks,
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReleaseHeader {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// 出错时：哪一步、什么错误（不含地址和内容），给 privd 的日志
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// 一次失败：给界面的码和给日志的细节
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub code: &'static str,
    pub detail: String,
}

fn fail(code: &'static str, detail: impl Into<String>) -> Fail {
    Fail { code, detail: detail.into() }
}

/// 读写出错的细节：TLS 的错误只取错误种类的名字（例如 InvalidCertificate/UnknownIssuer；括号里的主机名、证书内容不要），
/// 别的取系统调用的错误种类（ConnectionReset、UnexpectedEof……）
pub fn io_detail(e: &std::io::Error) -> String {
    if let Some(t) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return format!("tls {}", tls_kind(t));
    }
    format!("{:?}", e.kind())
}

/// rustls 的错误：Debug 写法里打头的两层名字（`InvalidCertificate(UnknownIssuer)` → `InvalidCertificate/UnknownIssuer`），
/// 名字以外的（期望的主机名、证书里的名字）都不要
pub fn tls_kind(e: &rustls::Error) -> String {
    let dbg = format!("{e:?}");
    // 名字之间只隔一个括号；碰到引号、空格、花括号（后面是内容）就停
    let names: Vec<&str> =
        dbg.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).take_while(|w| !w.is_empty()).take(2).collect();
    names.join("/").chars().take(80).collect()
}

struct Head {
    status: u16,
    length: Option<u64>,
    location: Option<String>,
    chunked: bool,
}

fn parse_head(raw: &[u8]) -> Result<Head, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "release_fetch_failed")?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("release_fetch_failed")?;
    let mut h = Head { status, length: None, location: None, chunked: false };
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "content-length" => h.length = Some(v.parse().map_err(|_| "release_fetch_failed")?),
            "location" => h.location = Some(v.to_string()),
            "transfer-encoding" => h.chunked = !v.eq_ignore_ascii_case("identity"),
            _ => {}
        }
    }
    Ok(h)
}

/// 读到头部结束（\r\n\r\n），返回头部和已经读进来的那一点正文
fn read_head(r: &mut impl Read) -> Result<(Vec<u8>, Vec<u8>), Fail> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            buf.truncate(i);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(fail("release_fetch_failed", format!("response head longer than {MAX_HEAD} bytes")));
        }
        let n = match r.read(&mut chunk) {
            Ok(0) => {
                return Err(fail(
                    "release_fetch_failed",
                    format!("connection closed after {} bytes of response head", buf.len()),
                ))
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(fail("release_fetch_failed", format!("read response head: {}", io_detail(&e)))),
        };
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// 按流读正文并写到 `out`：正好 len 个字节，不能太慢，不在进程内缓存整份文件
fn stream_body<R: Read, W: Write>(r: &mut R, rest: &[u8], len: u64, out: &mut W) -> Result<(), Fail> {
    if rest.len() as u64 > len {
        return Err(fail("release_fetch_failed", format!("body longer than Content-Length {len}")));
    }
    let start = Instant::now();
    let mut written = 0u64;
    let to_privd = |e: std::io::Error| fail("release_fetch_failed", format!("write to privd: {}", io_detail(&e)));
    if !rest.is_empty() {
        out.write_all(rest).map_err(to_privd)?;
        written += rest.len() as u64;
    }
    let mut chunk = vec![0u8; 65536];
    while written < len {
        let want = ((len - written) as usize).min(chunk.len());
        let secs = || start.elapsed().as_secs();
        let n = match r.read(&mut chunk[..want]) {
            Ok(0) => {
                return Err(fail(
                    "release_fetch_failed",
                    format!("connection closed after {written} of {len} bytes ({}s)", secs()),
                ))
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(fail(
                    "release_too_slow",
                    format!("no data for 20s after {written} of {len} bytes ({}s)", secs()),
                ))
            }
            Err(e) => {
                return Err(fail(
                    "release_fetch_failed",
                    format!("read body: {} after {written} of {len} bytes ({}s)", io_detail(&e), secs()),
                ))
            }
        };
        out.write_all(&chunk[..n]).map_err(to_privd)?;
        written += n as u64;
        let t = start.elapsed();
        if t > GRACE && written < MIN_RATE * t.as_secs() {
            return Err(fail("release_too_slow", format!("{written} of {len} bytes in {}s", t.as_secs())));
        }
    }
    out.flush().map_err(to_privd)
}

fn write_header<W: Write>(out: &mut W, h: &ReleaseHeader) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(h).unwrap();
    line.push(b'\n');
    out.write_all(&line)?;
    out.flush()
}

/// 流式拉一个发布文件，经 SOCKS（隧道）直接写到 `out`：
/// 第一行写 JSON 头（`{"size":N}` 或 `{"error":"码","detail":"…"}`），校验通过后紧跟 N 个原始字节，不在内存里存整份文件。
/// 返回退出码：0 表示正常完成（包括写出 JSON 错误头）；非 0 表示开始流式传输后出错（`EXIT_TOO_SLOW` / `EXIT_FETCH_FAILED`），
/// 这时细节写在 `err`（privparse 的标准错误）的一行 `release-detail: …` 里
pub fn stream_release<W: Write, E: Write>(req: &ReleaseRequest, out: &mut W, err: &mut E) -> i32 {
    let (mut tls, rest, len) = match open_release(req) {
        Ok(v) => v,
        Err(f) => {
            let h = ReleaseHeader { size: None, error: Some(f.code.into()), detail: Some(clip(&f.detail)) };
            let _ = write_header(out, &h);
            return 0;
        }
    };
    if write_header(out, &ReleaseHeader { size: Some(len), ..Default::default() }).is_err() {
        let _ = writeln!(err, "{DETAIL_PREFIX}write header to privd failed");
        return EXIT_FETCH_FAILED;
    }
    match stream_body(&mut tls, &rest, len, out) {
        Ok(()) => 0,
        Err(f) => {
            let _ = writeln!(err, "{DETAIL_PREFIX}{}", clip(&f.detail));
            if f.code == "release_too_slow" {
                EXIT_TOO_SLOW
            } else {
                EXIT_FETCH_FAILED
            }
        }
    }
}

/// 细节只留一行、最多 MAX_DETAIL 个字符
fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_DETAIL).collect()
}

/// privd 这边：privparse 标准错误里的细节（最后一行 `release-detail: …`）。privparse 处理网上来的数据、按可能被攻破
/// 对待：只取那一行，去掉控制字符，最多 MAX_DETAIL 个字符
pub fn stderr_detail(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().rev().find_map(|l| l.strip_prefix(DETAIL_PREFIX))?;
    Some(clip(line))
}

type ReleaseStream = rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>;

fn request_target(raw_url: &str, parsed: &url::Url) -> Result<String, &'static str> {
    if raw_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid_url");
    }
    let no_frag = raw_url.split('#').next().unwrap_or(raw_url);
    let mut path = if parsed.path.is_empty() { "/".to_string() } else { parsed.path.clone() };
    if let Some((_, q)) = no_frag.split_once('?') {
        if !q.is_empty() {
            path = format!("{path}?{q}");
        }
    }
    if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid_url");
    }
    Ok(path)
}

/// 建连、处理同主机跳转并校验响应头，返回 `(TLS 流, 已读到的正文前缀, 声明的长度)`
fn open_release(req: &ReleaseRequest) -> Result<(ReleaseStream, Vec<u8>, u64), Fail> {
    if req.max_bytes > MAX_RELEASE_FILE {
        return Err(fail("release_too_large", format!("requested limit {} > {MAX_RELEASE_FILE}", req.max_bytes)));
    }
    let raw = req.url.trim();
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(fail("invalid_url", "url"));
    }
    let first = url::parse(raw).ok_or(fail("invalid_url", "url"))?;
    if first.scheme != "https" {
        return Err(fail("unsupported_url_scheme", "scheme"));
    }
    if !host_allowed(&first.host) {
        return Err(fail("fetch_blocked_address", "host"));
    }
    let port = match first.port_raw.as_deref() {
        None | Some("") => 443,
        Some(_) => first.port().ok_or(fail("invalid_url", "port"))?,
    };
    let host_bare = if first.host.contains(':') { format!("[{}]", first.host) } else { first.host.clone() };
    let host_header = if port == 443 { host_bare } else { format!("{host_bare}:{port}") };
    let mut path = request_target(raw, &first).map_err(|c| fail(c, "url"))?;
    let server_name =
        rustls_pki_types::ServerName::try_from(first.host.clone()).map_err(|_| fail("invalid_url", "server name"))?;
    let cfg = tls_config(req.extra_ca_pem.as_deref()).map_err(|_| fail("release_fetch_failed", "tls config"))?;
    for hop in 0..=MAX_REDIRECTS {
        let at = |what: &str| if hop == 0 { what.to_string() } else { format!("{what} (after redirect {hop})") };
        let tcp = socks5_connect(&req.socks.addr, &req.socks.user, &req.socks.password, &first.host, port, TIMEOUT)
            .map_err(|e| fail("release_fetch_failed", format!("{}: {e}", at("socks connect"))))?;
        let conn = rustls::ClientConnection::new(cfg.clone(), server_name.clone())
            .map_err(|e| fail("release_fetch_failed", format!("tls client: {}", tls_kind(&e))))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let get = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(get.as_bytes()).map_err(|e| {
            fail("release_fetch_failed", format!("{}: {}", at("tls handshake / send request"), io_detail(&e)))
        })?;
        let (head, rest) = read_head(&mut tls).map_err(|f| fail(f.code, at(&f.detail)))?;
        let h = parse_head(&head).map_err(|c| fail(c, at("bad response head")))?;
        match h.status {
            200 => {
                if h.chunked {
                    return Err(fail("release_fetch_failed", "chunked response (no Content-Length)"));
                }
                let len = h.length.ok_or(fail("release_fetch_failed", "no Content-Length"))?;
                if len > req.max_bytes {
                    return Err(fail("release_too_large", format!("Content-Length {len} > limit {}", req.max_bytes)));
                }
                if rest.len() as u64 > len {
                    return Err(fail("release_fetch_failed", format!("body longer than Content-Length {len}")));
                }
                return Ok((tls, rest, len));
            }
            301 | 302 | 303 | 307 | 308 => {
                // 只许同一个主机上的路径；带主机的跳转（哪怕是同一个主机名）也要是 https、同一个主机和端口
                let refused = |why: &str| fail("release_redirect_refused", format!("http {}: {why}", h.status));
                let loc = h
                    .location
                    .clone()
                    .ok_or(fail("release_fetch_failed", format!("http {} without Location", h.status)))?;
                if loc.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(refused("bad Location"));
                }
                if loc.starts_with('/') && !loc.starts_with("//") {
                    path = loc.split('#').next().unwrap_or(&loc).to_string();
                    continue;
                }
                let next = url::parse(&loc).ok_or(refused("bad Location"))?;
                let next_port = match next.port_raw.as_deref() {
                    None | Some("") => 443,
                    Some(_) => next.port().ok_or(refused("bad Location port"))?,
                };
                if next.scheme != "https" || !next.host.eq_ignore_ascii_case(&first.host) || next_port != port {
                    return Err(refused("to another scheme, host or port"));
                }
                path = request_target(&loc, &next).map_err(|_| refused("bad Location"))?;
            }
            s => return Err(fail("release_fetch_failed", at(&format!("http status {s}")))),
        }
    }
    Err(fail("release_redirect_refused", format!("more than {MAX_REDIRECTS} redirects")))
}

/// privparse --release 的完整输出（小文件或单元测试用）
pub fn run_release(req: &ReleaseRequest) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = stream_release(req, &mut out, &mut std::io::sink());
    out
}

/// privd 这边：拆开 privparse 的输出
pub fn split_output(out: &[u8]) -> Result<Vec<u8>, String> {
    split_output_detail(out).map_err(|(code, _)| code)
}

/// 同上，出错时还给出 privparse 报的细节（只给日志）
pub fn split_output_detail(out: &[u8]) -> Result<Vec<u8>, (String, Option<String>)> {
    let bad = || ("privparse_result_invalid".to_string(), None);
    let i = out.iter().position(|&b| b == b'\n').ok_or_else(bad)?;
    let h: ReleaseHeader = serde_json::from_slice(&out[..i]).map_err(|_| bad())?;
    if let Some(e) = h.error {
        return Err((e, h.detail.map(|d| clip(&d))));
    }
    let body = &out[i + 1..];
    if h.size != Some(body.len() as u64) {
        return Err(bad());
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_parsing() {
        let h = parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nX: y").unwrap();
        assert_eq!((h.status, h.length, h.chunked), (200, Some(12), false));
        let h = parse_head(b"HTTP/1.1 302 Found\r\nLocation: /x\r\nTransfer-Encoding: chunked").unwrap();
        assert_eq!((h.status, h.location.as_deref(), h.chunked), (302, Some("/x"), true));
        assert!(parse_head(b"garbage").is_err());
        let mut r: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let (head, rest) = read_head(&mut r).unwrap();
        assert_eq!((head.len(), rest.as_slice()), (34, &b"abc"[..]));
        let mut out = Vec::new();
        stream_body(&mut r, &rest, 3, &mut out).unwrap();
        assert_eq!(out, b"abc");
        let mut short: &[u8] = b"ab";
        let mut out2 = Vec::new();
        let f = stream_body(&mut short, &[], 3, &mut out2).unwrap_err();
        assert_eq!(f.code, "release_fetch_failed");
        assert!(f.detail.starts_with("connection closed after 2 of 3 bytes"), "{}", f.detail);
        // 响应头没读完连接就断了
        let mut cut: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Le";
        let f = read_head(&mut cut).unwrap_err();
        assert_eq!(
            (f.code, f.detail.as_str()),
            ("release_fetch_failed", "connection closed after 27 bytes of response head")
        );
    }

    #[test]
    fn details_name_the_step_but_never_the_address() {
        // 请求的上限超过 privparse 自己的上限：不拉
        let req = ReleaseRequest {
            url: "https://release.example.com/tok-SECRET/firmware.json".into(),
            max_bytes: MAX_RELEASE_FILE + 1,
            socks: Socks { addr: "127.0.0.1:1".into(), user: "u".into(), password: "p".into() },
            extra_ca_pem: None,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(stream_release(&req, &mut out, &mut err), 0);
        let h: ReleaseHeader = serde_json::from_slice(out.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(h.error.as_deref(), Some("release_too_large"));
        // 连不上 SOCKS：细节是哪一步和错误，不含地址里的东西
        let req = ReleaseRequest { max_bytes: 100, ..req };
        out.clear();
        assert_eq!(stream_release(&req, &mut out, &mut err), 0);
        assert!(err.is_empty());
        let (code, detail) = split_output_detail(&out).unwrap_err();
        let detail = detail.unwrap();
        assert_eq!(code, "release_fetch_failed");
        assert!(detail.starts_with("socks connect: "), "{detail}");
        assert!(!detail.contains("SECRET") && !detail.contains("example.com"), "{detail}");
        // 标准错误里的细节：只取最后一行 release-detail:，去掉控制字符，有上限
        let long =
            format!("x\n{DETAIL_PREFIX}read body: ConnectionReset after 5 of 9 bytes\u{1b}[31m{}\n", "y".repeat(400));
        let d = stderr_detail(long.as_bytes()).unwrap();
        assert!(d.starts_with("read body: ConnectionReset after 5 of 9 bytes[31m"), "{d}");
        assert_eq!(d.chars().count(), MAX_DETAIL);
        assert_eq!(stderr_detail(b"privparse-sandbox: trap syscall=1 arch=2\n"), None);
    }

    #[test]
    fn tls_errors_keep_only_the_kind() {
        let e = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        assert_eq!(tls_kind(&e), "InvalidCertificate/UnknownIssuer");
        let e = rustls::Error::General("secret.example.com".into());
        assert_eq!(tls_kind(&e), "General");
        let io = std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::DecryptError);
        assert_eq!(io_detail(&io), "tls DecryptError");
        assert_eq!(io_detail(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)), "ConnectionReset");
    }

    #[test]
    fn output_framing() {
        let ok = [br#"{"size":3}"#.as_slice(), b"\nabc"].concat();
        assert_eq!(split_output(&ok).unwrap(), b"abc");
        assert_eq!(
            split_output(
                br#"{"error":"release_too_large"}
"#
            ),
            Err("release_too_large".into())
        );
        assert!(split_output(&[br#"{"size":4}"#.as_slice(), b"\nabc"].concat()).is_err());
        assert!(split_output(b"abc").is_err());
    }
}
