//! 首次配置的引导解析里联网的那一半（D76，§11.5）。
//!
//! 在 privparse 进程里以 privboot 用户（uid 1006，不是平时解析用的 1005）运行，每次只做一件事：
//! 解析几个域名，或者拉一次订阅；订阅内容的解析仍然交给平时那个不能联网的 privparse。
//! 能连哪里由 guard 决定，不靠这里自觉：privd 每一步只往 boot_entry 里放这一步要用的
//! 地址 . 协议 . 端口，privboot 的用户经上联口只能连这些（§7.2）。这里再加几道应用层的限制：
//! - 加密 DNS（DoH，RFC 8484）只按 IP 访问，证书照常校验，校验的是证书里的 IP 地址（IP SAN）；
//! - 明文 DNS 只发给上游给的服务器（privd 只在 DoH 都连不上之后才让这一步做）；
//! - 订阅只用 HTTPS，只连刚解析出来的地址；跳转只能在同一个主机、同一个端口上；
//!   大小和时间的上限和经隧道拉订阅时一样；
//! - 不带任何设备信息：DoH 请求不带 User-Agent，订阅用通用的 User-Agent（§11.5）。

use crate::parse::fetch::{self, UserInfo};
use crate::parse::url;
use crate::singbox::Nat64;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// DoH：所有服务器同时连，握手阶段一共最多这么久；之后每次应答的超时也是它
const DOH_TIMEOUT: Duration = Duration::from_secs(5);
/// 第一条握手成功之后，再等排在列表前面的服务器这么久（列表顺序就是偏好）
const DOH_GRACE: Duration = Duration::from_millis(300);
/// 明文 DNS 每次查询等多久，最多发几次
const PLAIN_TIMEOUT: Duration = Duration::from_secs(3);
const PLAIN_TRIES: usize = 2;
/// DoH 应答（DNS 报文）的大小上限
const MAX_DOH_RESPONSE: usize = 65536;
/// 一次最多解析多少个名字（privd 那边先限制过一次）
pub const MAX_NAMES: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BootRequest {
    /// 用加密 DNS 解析：按顺序试 `doh` 里的服务器（`https://<IPv4>/<路径>`），用第一个能正常应答的
    ResolveDoh {
        doh: Vec<String>,
        names: Vec<String>,
        /// 也查 AAAA（节点的后续跳可以用 IPv6 地址；上联只给 IPv6 时订阅服务器也要）
        aaaa: bool,
        #[serde(default)]
        extra_ca_pem: Option<String>,
        /// 上联只给 IPv6 时经这个 NAT64 前缀连 DoH 服务器（地址按 RFC 6052 换算，证书照样按原来的 IPv4 地址校验，
        /// D115，§6.10）
        #[serde(default)]
        nat64: Option<Nat64>,
    },
    /// 用加密 DNS 查几个名字的 HTTPS 记录，取 ECH 配置（D117）。服务器和 `ResolveDoh` 一样；都连不上就是
    /// doh_unreachable，没有明文的退路：开着 ECH 的节点的域名只经加密 DNS 发出
    EchDoh {
        doh: Vec<String>,
        names: Vec<String>,
        #[serde(default)]
        extra_ca_pem: Option<String>,
        #[serde(default)]
        nat64: Option<Nat64>,
    },
    /// 用上游给的 DNS 解析（明文，UDP 53；上联只给 IPv6 时是上游给的 IPv6 DNS）
    ResolvePlain { servers: Vec<IpAddr>, names: Vec<String>, aaaa: bool },
    /// 拉一次订阅：只连 `addrs`（刚解析出来的地址；上联只给 IPv6 时是 IPv6 地址或者经 NAT64 换算的地址）
    Fetch {
        url: String,
        addrs: Vec<IpAddr>,
        #[serde(default)]
        extra_ca_pem: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Resolved {
    pub name: String,
    /// 查不到（NXDOMAIN 或者没有这种记录）时为空
    pub addresses: Vec<IpAddr>,
    /// 回答它的服务器的地址
    #[serde(default)]
    pub resolver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BootResult {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// 解析时实际用的服务器的地址
    #[serde(default)]
    pub resolver: Option<String>,
    #[serde(default)]
    pub resolved: Vec<Resolved>,
    /// 拉订阅时：内容和流量信息。内容原样交给 privd，privd 不看，转给不能联网的 privparse 解析
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub userinfo: Option<UserInfo>,
    /// 查 ECH 配置时：每个名字查到的配置（标准 base64；查不到、引擎用不了是 None）
    #[serde(default)]
    pub ech: Vec<crate::parse::EchFound>,
}

impl BootResult {
    fn error(code: impl Into<String>) -> Self {
        BootResult { ok: false, error: Some(code.into()), ..Default::default() }
    }
}

/// DoH 服务器的地址：`https://<IPv4>[:端口][/路径]`，路径默认 /dns-query。只接受按 IP 访问的（D76：
/// 解析它不用先解析别的名字）。不合格返回 None。
pub fn doh_target(u: &str) -> Option<(Ipv4Addr, u16, String)> {
    let p = url::parse(u.trim())?;
    if p.scheme != "https" || p.user.is_some() || !p.query.is_empty() || p.fragment.is_some() {
        return None;
    }
    let ip: Ipv4Addr = p.host.parse().ok()?;
    let port = match p.port_raw.as_deref() {
        None => 443,
        Some(s) => s.parse::<u16>().ok().filter(|p| *p > 0)?,
    };
    let path = if p.path.is_empty() { "/dns-query".to_string() } else { p.path.clone() };
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some((ip, port, path))
}

/// 名字能不能拿去查：主机名的字符、长度，不是 localhost 一类（和拉订阅时的检查一样）。
pub fn name_ok(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && fetch::host_allowed(name)
        && name.trim_end_matches('.').split('.').all(|l| !l.is_empty() && l.len() <= 63)
}

pub fn run_boot(req: &BootRequest) -> BootResult {
    match req {
        BootRequest::ResolveDoh { doh, names, aaaa, extra_ca_pem, nat64 } => {
            resolved(names, |n| doh_resolve(doh, n, *aaaa, extra_ca_pem.as_deref(), *nat64))
        }
        BootRequest::EchDoh { doh, names, extra_ca_pem, nat64 } => {
            if names.is_empty() || names.len() > MAX_NAMES || !names.iter().all(|n| name_ok(n)) {
                return BootResult::error("invalid_hostname");
            }
            match doh_ech(doh, names, extra_ca_pem.as_deref(), *nat64) {
                Ok((resolver, ech)) => BootResult { ok: true, resolver: Some(resolver), ech, ..Default::default() },
                Err(e) => BootResult::error(e),
            }
        }
        BootRequest::ResolvePlain { servers, names, aaaa } => resolved(names, |n| plain_resolve(servers, n, *aaaa)),
        BootRequest::Fetch { url, addrs, extra_ca_pem } => match fetch_pinned(url, addrs, extra_ca_pem.as_deref()) {
            Ok(f) => BootResult { ok: true, body: Some(f.body), userinfo: f.userinfo, ..Default::default() },
            Err(e) => BootResult::error(e),
        },
    }
}

fn resolved(names: &[String], f: impl FnOnce(&[String]) -> Result<(String, Vec<Resolved>), String>) -> BootResult {
    if names.is_empty() || names.len() > MAX_NAMES || !names.iter().all(|n| name_ok(n)) {
        return BootResult::error("invalid_hostname");
    }
    match f(names) {
        Ok((resolver, resolved)) => BootResult { ok: true, resolver: Some(resolver), resolved, ..Default::default() },
        Err(e) => BootResult::error(e),
    }
}

fn qtypes(aaaa: bool) -> &'static [u16] {
    if aaaa {
        &[1, 28]
    } else {
        &[1]
    }
}

// ---------------- 加密 DNS（DoH） ----------------

/// 一条握手完成、可以发查询的 DoH 连接。
trait DohConn: Send + 'static {
    /// 查一个名字的地址（A 或 AAAA）；连接坏了返回 Err，调用方换一条
    fn query(&mut self, name: &str, qtype: u16) -> Result<Vec<IpAddr>, String>;
    /// 查一个名字的一种记录，返回每条记录的数据（HTTPS 记录用）；连接坏了返回 Err
    fn records(&mut self, name: &str, qtype: u16) -> Result<Vec<Vec<u8>>, String>;
}

struct TlsDoh {
    rd: BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
    host: String,
    path: String,
}

impl TlsDoh {
    /// 发一个查询，返回 HTTP 状态和 DNS 应答报文
    fn exchange(&mut self, name: &str, qtype: u16) -> Result<(u16, Vec<u8>), String> {
        // RFC 8484：DoH 的查询 ID 用 0
        let q = fetch::dns_query(0, name, qtype).ok_or("invalid_hostname")?;
        let body = &q[2..];
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            self.path,
            self.host,
            body.len()
        );
        let w = self.rd.get_mut();
        w.write_all(head.as_bytes())
            .and_then(|_| w.write_all(body))
            .and_then(|_| w.flush())
            .map_err(|e| e.to_string())?;
        read_response(&mut self.rd, MAX_DOH_RESPONSE)
    }
}

impl DohConn for TlsDoh {
    fn query(&mut self, name: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
        let (status, msg) = self.exchange(name, qtype)?;
        doh_answer(status, &msg, qtype)
    }

    fn records(&mut self, name: &str, qtype: u16) -> Result<Vec<Vec<u8>>, String> {
        let (status, msg) = self.exchange(name, qtype)?;
        doh_records(status, &msg, qtype)
    }
}

/// 一个 DoH 应答算什么（D76）：HTTP 状态不是 200、DNS 报文不对，是这个服务器坏了（Err：换下一个服务器）。
/// 格式对的 DNS 应答，不论 rcode（SERVFAIL、REFUSED、NXDOMAIN……）都是对这个名字的回答（可能是空的），
/// 不换服务器：一个名字的 DNSSEC 坏了不能让引导解析当成 DoH 都连不上、退回明文（dns_answers，发现 39）
fn doh_answer(status: u16, msg: &[u8], qtype: u16) -> Result<Vec<IpAddr>, String> {
    if status != 200 {
        return Err(format!("doh_http_status:{status}"));
    }
    fetch::dns_answers(msg, 0, qtype).ok_or_else(|| "dns_bad_response".into())
}

/// 同 doh_answer，返回记录的数据
fn doh_records(status: u16, msg: &[u8], qtype: u16) -> Result<Vec<Vec<u8>>, String> {
    if status != 200 {
        return Err(format!("doh_http_status:{status}"));
    }
    fetch::dns_records(msg, 0, qtype).ok_or_else(|| "dns_bad_response".into())
}

/// 连上一个 DoH 服务器并完成 TLS 握手（证书在握手里校验），不发任何查询。`deadline` 之前不成就放弃。
/// `via`：经 NAT64 连（连换算出来的 IPv6 地址，证书还是按 `ip` 校验）
fn doh_connect(
    cfg: std::sync::Arc<rustls::ClientConfig>,
    ip: Ipv4Addr,
    port: u16,
    path: String,
    deadline: Instant,
    via: Option<Nat64>,
) -> Result<TlsDoh, String> {
    let left = || deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let to = via.map_or(IpAddr::V4(ip), |p| IpAddr::V6(p.synth(ip)));
    let mut tcp = TcpStream::connect_timeout(&SocketAddr::from((to, port)), left()).map_err(|e| e.to_string())?;
    // 按 IP 校验证书：证书里必须有这个 IP 地址（IP SAN），只有同名的 CN 不算
    let name = rustls_pki_types::ServerName::IpAddress(IpAddr::V4(ip).into());
    let mut conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        if Instant::now() >= deadline {
            return Err("doh_timeout".into());
        }
        tcp.set_read_timeout(Some(left())).ok();
        tcp.set_write_timeout(Some(left())).ok();
        conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    tcp.set_read_timeout(Some(DOH_TIMEOUT)).ok();
    tcp.set_write_timeout(Some(DOH_TIMEOUT)).ok();
    Ok(TlsDoh { rd: BufReader::new(rustls::StreamOwned::new(conn, tcp)), host: ip.to_string(), path })
}

/// 同时连所有 DoH 服务器（只到 TCP 和 TLS 握手），只在其中一条上发查询：
/// 第一条握手成功后再等 `grace`，在这期间握手成功的、排在列表最前面的那个胜出（列表顺序就是偏好）。
/// 握手阶段最长 `connect_time`：都连不上时 DoH 这一步在这个时间内结束，不再一个一个等超时。
/// 查询中途那条连接坏了，剩下的名字（包括没问完的那个）换到另一条已经握手成功的连接上；
/// 所以一个名字只会因为前一个服务器出了错，才发给第二个服务器。返回每个名字和回答它的服务器序号。
fn resolve_concurrently<C: DohConn>(
    connects: Vec<Box<dyn FnOnce() -> Result<C, String> + Send>>,
    names: &[String],
    aaaa: bool,
    connect_time: Duration,
    grace: Duration,
) -> Result<Vec<(Resolved, usize)>, String> {
    let ask = |c: &mut C, name: &str| {
        let mut addresses = Vec::new();
        qtypes(aaaa).iter().try_for_each(|&q| c.query(name, q).map(|a| addresses.extend(a)))?;
        Ok(addresses)
    };
    Ok(ask_concurrently(connects, names, ask, connect_time, grace)?
        .into_iter()
        .map(|(name, addresses, i)| (Resolved { name, addresses, resolver: None }, i))
        .collect())
}

/// resolve_concurrently 的一般形式：每个名字用 `ask` 在当前连接上问（地址、HTTPS 记录……），连接坏了（`ask` 返回 Err）
/// 换下一条。返回每个名字、回答和回答它的服务器序号
fn ask_concurrently<C: DohConn, T>(
    connects: Vec<Box<dyn FnOnce() -> Result<C, String> + Send>>,
    names: &[String],
    ask: impl Fn(&mut C, &str) -> Result<T, String>,
    connect_time: Duration,
    grace: Duration,
) -> Result<Vec<(String, T, usize)>, String> {
    let n = connects.len();
    let (tx, rx) = std::sync::mpsc::channel();
    for (i, c) in connects.into_iter().enumerate() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((i, c()));
        });
    }
    drop(tx);
    let deadline = Instant::now() + connect_time;
    let mut ready: std::collections::BTreeMap<usize, C> = Default::default();
    let mut reported = vec![false; n];
    let mut first_ok: Option<Instant> = None;
    // 下一条用来发查询的连接；None：没有能用的了
    let mut next = |ready: &mut std::collections::BTreeMap<usize, C>| -> Option<(usize, C)> {
        loop {
            let now = Instant::now();
            if let Some(&i) = ready.keys().next() {
                let earlier_done = reported[..i].iter().all(|r| *r);
                if earlier_done || first_ok.is_some_and(|t| now >= t + grace) || now >= deadline {
                    return ready.remove_entry(&i);
                }
            } else if reported.iter().all(|r| *r) || now >= deadline {
                return None;
            }
            let until = match first_ok {
                Some(t) => (t + grace).min(deadline),
                None => deadline,
            };
            match rx.recv_timeout(until.saturating_duration_since(now)) {
                Ok((i, r)) => {
                    reported[i] = true;
                    if let Ok(c) = r {
                        ready.insert(i, c);
                        first_ok.get_or_insert_with(Instant::now);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => reported.iter_mut().for_each(|r| *r = true),
            }
        }
    };
    let mut cur = next(&mut ready).ok_or("doh_unreachable")?;
    let mut out = Vec::new();
    for name in names {
        let answer = loop {
            match ask(&mut cur.1, name) {
                Ok(a) => break a,
                // 这条坏了：换一条，这个名字和后面的名字发给下一个服务器
                Err(_) => cur = next(&mut ready).ok_or("doh_unreachable")?,
            }
        };
        out.push((name.clone(), answer, cur.0));
    }
    Ok(out)
}

/// 用 DoH 解析。返回第一个名字用的服务器，和每个名字的回答（各自记着回答它的服务器）。
/// 都不成返回 doh_unreachable，privd 据此决定要不要退回明文（D76）。
fn doh_resolve(
    urls: &[String],
    names: &[String],
    aaaa: bool,
    extra_ca_pem: Option<&str>,
    nat64: Option<Nat64>,
) -> Result<(String, Vec<Resolved>), String> {
    let cfg = fetch::tls_config(extra_ca_pem)?;
    let targets: Vec<(Ipv4Addr, u16, String)> = urls.iter().filter_map(|u| doh_target(u)).collect();
    let deadline = Instant::now() + DOH_TIMEOUT;
    let connects: Vec<Box<dyn FnOnce() -> Result<TlsDoh, String> + Send>> = targets
        .iter()
        .cloned()
        .map(|(ip, port, path)| {
            let cfg = cfg.clone();
            Box::new(move || doh_connect(cfg, ip, port, path, deadline, nat64)) as Box<dyn FnOnce() -> _ + Send>
        })
        .collect();
    let res = resolve_concurrently(connects, names, aaaa, DOH_TIMEOUT, DOH_GRACE)?;
    let first = res.first().map(|(_, i)| targets[*i].0.to_string()).unwrap_or_default();
    let out = res
        .into_iter()
        .map(|(mut r, i)| {
            r.resolver = Some(targets[i].0.to_string());
            r
        })
        .collect();
    Ok((first, out))
}

/// 用 DoH 查 HTTPS 记录里的 ECH 配置（D117）。返回第一个名字用的服务器和每个名字查到的配置
fn doh_ech(
    urls: &[String],
    names: &[String],
    extra_ca_pem: Option<&str>,
    nat64: Option<Nat64>,
) -> Result<(String, Vec<crate::parse::EchFound>), String> {
    let cfg = fetch::tls_config(extra_ca_pem)?;
    let targets: Vec<(Ipv4Addr, u16, String)> = urls.iter().filter_map(|u| doh_target(u)).collect();
    let deadline = Instant::now() + DOH_TIMEOUT;
    let connects: Vec<Box<dyn FnOnce() -> Result<TlsDoh, String> + Send>> = targets
        .iter()
        .cloned()
        .map(|(ip, port, path)| {
            let cfg = cfg.clone();
            Box::new(move || doh_connect(cfg, ip, port, path, deadline, nat64)) as Box<dyn FnOnce() -> _ + Send>
        })
        .collect();
    let res = ask_concurrently(connects, names, ech_of, DOH_TIMEOUT, DOH_GRACE)?;
    let first = res.first().map(|(_, _, i)| targets[*i].0.to_string()).unwrap_or_default();
    Ok((first, res.into_iter().map(|(name, config, _)| crate::parse::EchFound { name, config }).collect()))
}

/// 在一条 DoH 连接上查一个名字的 ECH 配置
fn ech_of<C: DohConn>(c: &mut C, name: &str) -> Result<Option<String>, String> {
    Ok(fetch::ech_from_records(&c.records(name, crate::ech::HTTPS_RR)?))
}

/// 在一条保持连接的 HTTP/1.1 连接上读一个响应：状态码和正文。正文按 Content-Length 或分块读，
/// 读完正好停在下一个响应之前。
fn read_response(rd: &mut impl BufRead, limit: usize) -> Result<(u16, Vec<u8>), String> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = rd.by_ref().take(8192).read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("http_closed".into());
        }
        head.extend_from_slice(&line);
        if head.len() > 16384 {
            return Err("http_header_too_large".into());
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status: u16 = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("http_bad_status")?;
    let header = |name: &str| {
        text.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_ascii_lowercase())
        })
    };
    let mut body = Vec::new();
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        loop {
            let mut line = Vec::new();
            let n = rd.by_ref().take(1024).read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
            if n == 0 || !line.ends_with(b"\n") {
                return Err("http_bad_chunk".into());
            }
            let size_text = String::from_utf8_lossy(&line);
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "http_bad_chunk")?;
            if size == 0 {
                // 分块结尾（可能还有尾部头），限制最多 64 行，读到空行为止
                let mut ended = false;
                for _ in 0..64 {
                    let mut t = Vec::new();
                    let n = rd.by_ref().take(1024).read_until(b'\n', &mut t).map_err(|e| e.to_string())?;
                    if n == 0 || !t.ends_with(b"\n") {
                        return Err("http_bad_chunk".into());
                    }
                    if t == b"\r\n" || t == b"\n" {
                        ended = true;
                        break;
                    }
                }
                if !ended {
                    return Err("http_header_too_large".into());
                }
                break;
            }
            if size > limit.saturating_sub(body.len()) {
                return Err("response_too_large".into());
            }
            let start = body.len();
            body.resize(start + size, 0);
            rd.read_exact(&mut body[start..]).map_err(|e| e.to_string())?;
            let mut crlf = [0u8; 2];
            rd.read_exact(&mut crlf).map_err(|e| e.to_string())?;
            if &crlf != b"\r\n" {
                return Err("http_bad_chunk".into());
            }
        }
    } else {
        let len: usize = header("content-length").and_then(|v| v.parse().ok()).ok_or("http_no_length")?;
        if len > limit {
            return Err("response_too_large".into());
        }
        body.resize(len, 0);
        rd.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    Ok((status, body))
}

// ---------------- 明文 DNS（退回上游给的服务器） ----------------

pub(crate) fn plain_resolve<A: Copy + Into<std::net::IpAddr>>(
    servers: &[A],
    names: &[String],
    aaaa: bool,
) -> Result<(String, Vec<Resolved>), String> {
    plain_resolve_why(servers, names, aaaa).map_err(|_| "dns_unreachable".into())
}

/// 和 [`plain_resolve`] 一样；都失败时交回最后一个服务器的错误代码（`dns_timeout`、`invalid_hostname`，套接字的错误
/// 记成 `dns_socket_error`，不带地址），给 NAT64 前缀的查询记日志
pub(crate) fn plain_resolve_why<A: Copy + Into<std::net::IpAddr>>(
    servers: &[A],
    names: &[String],
    aaaa: bool,
) -> Result<(String, Vec<Resolved>), String> {
    let mut last = "dns_unreachable".to_string();
    for s in servers {
        let ip: std::net::IpAddr = (*s).into();
        match plain_one(SocketAddr::from((ip, 53)), names, aaaa) {
            Ok(r) => return Ok((ip.to_string(), r)),
            Err(e) if e == "dns_timeout" || e == "invalid_hostname" => last = e,
            Err(_) => last = "dns_socket_error".into(),
        }
    }
    Err(last)
}

/// 问一个服务器（平时是上游给的 DNS 的 UDP 53；单元测试用本机的假服务器）
fn plain_one(server: SocketAddr, names: &[String], aaaa: bool) -> Result<Vec<Resolved>, String> {
    let sock = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
    // connect 之后只收得到这个服务器发回来的报文
    sock.connect(server).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(PLAIN_TIMEOUT)).ok();
    let mut out = Vec::new();
    for n in names {
        let mut addresses = Vec::new();
        for &qtype in qtypes(aaaa) {
            let id = fetch::dns_id();
            let q = fetch::dns_query(id, n, qtype).ok_or("invalid_hostname")?;
            let mut got = None;
            'tries: for _ in 0..PLAIN_TRIES {
                sock.send(&q[2..]).map_err(|e| e.to_string())?;
                let until = Instant::now() + PLAIN_TIMEOUT;
                let mut buf = [0u8; 4096];
                // 只认 ID 对得上、格式对的应答；收到垃圾包不重置本次超时上限
                loop {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    sock.set_read_timeout(Some(left)).ok();
                    match sock.recv(&mut buf) {
                        Ok(len) => {
                            if let Some(a) = fetch::dns_answers(&buf[..len], id, qtype) {
                                got = Some(a);
                                break 'tries;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
            addresses.extend(got.ok_or("dns_timeout")?);
        }
        out.push(Resolved { name: n.clone(), addresses, resolver: Some(server.ip().to_string()) });
    }
    Ok(out)
}

// ---------------- 拉订阅 ----------------

/// 只用 HTTPS、只连 `addrs`；证书按订阅地址里的主机名校验。跳转只能留在同一个主机和端口上
/// （这一步 guard 只放行了这个地址和端口，别的主机连也连不上；这里先拒绝，错误码更清楚）。
fn fetch_pinned(url_str: &str, addrs: &[IpAddr], extra_ca_pem: Option<&str>) -> Result<fetch::Fetched, String> {
    let orig = url::parse(url_str.trim()).ok_or("invalid_url")?;
    if orig.scheme != "https" {
        return Err("bootstrap_https_only".into());
    }
    let orig_port = match orig.port_raw.as_deref() {
        None | Some("") => 443,
        Some(_) => orig.port().ok_or("invalid_url")?,
    };
    if addrs.is_empty() {
        return Err("resolve_failed".into());
    }
    fetch::fetch_with(url_str, extra_ca_pem, &|u, port| {
        if u.scheme != "https" {
            return Err("bootstrap_https_only".into());
        }
        if !u.host.eq_ignore_ascii_case(&orig.host) || port != orig_port {
            return Err("bootstrap_redirect_refused".into());
        }
        let mut last = String::from("connect_failed");
        for a in addrs {
            match TcpStream::connect_timeout(&SocketAddr::from((*a, port)), fetch::TIMEOUT) {
                Ok(s) => {
                    s.set_read_timeout(Some(fetch::TIMEOUT)).ok();
                    s.set_write_timeout(Some(fetch::TIMEOUT)).ok();
                    return Ok(s);
                }
                Err(e) => last = format!("connect: {e}"),
            }
        }
        Err(last)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn doh_targets_must_be_https_by_ip() {
        assert_eq!(
            doh_target("https://9.9.9.9/dns-query"),
            Some(("9.9.9.9".parse().unwrap(), 443, "/dns-query".into()))
        );
        assert_eq!(doh_target("https://8.8.8.8"), Some(("8.8.8.8".parse().unwrap(), 443, "/dns-query".into())));
        assert_eq!(doh_target("https://9.9.9.9:8443/q"), Some(("9.9.9.9".parse().unwrap(), 8443, "/q".into())));
        for bad in [
            "http://9.9.9.9/dns-query",
            "https://dns.quad9.net/dns-query",
            "https://[2620:fe::fe]/dns-query",
            "https://u@9.9.9.9/dns-query",
            "https://9.9.9.9:0/",
            "https://9.9.9.9:443x/",
            "https://9.9.9.9/dns-query?x=1",
            "",
        ] {
            assert_eq!(doh_target(bad), None, "{bad}");
        }
    }

    #[test]
    fn names_are_checked() {
        assert!(name_ok("www.site.test") && name_ok("vps-a.test."));
        for bad in ["localhost", "a.localhost", "9.9.9.9", "a..b", "", "a b", &"a".repeat(64)] {
            assert!(!name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn keep_alive_responses_are_read_exactly() {
        let two = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabc\
                    HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nde\r\n1\r\nf\r\n0\r\n\r\nNEXT";
        let mut rd = BufReader::new(Cursor::new(two.to_vec()));
        assert_eq!(read_response(&mut rd, 100).unwrap(), (200, b"abc".to_vec()));
        assert_eq!(read_response(&mut rd, 100).unwrap(), (200, b"def".to_vec()));
        let mut rest = Vec::new();
        rd.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"NEXT", "第二个响应读完要正好停住");
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n";
        assert!(read_response(&mut BufReader::new(Cursor::new(big.to_vec())), 100).is_err());
        let nolen = b"HTTP/1.1 200 OK\r\n\r\nabc";
        assert!(read_response(&mut BufReader::new(Cursor::new(nolen.to_vec())), 100).is_err());
        for cut in 0..two.len() {
            let _ = read_response(&mut BufReader::new(Cursor::new(two[..cut].to_vec())), 100);
        }
    }

    use std::sync::{Arc, Mutex};

    type Log = Arc<Mutex<Vec<(usize, String)>>>;

    /// 假的 DoH 连接：记下每个查询发给了哪个服务器；`fail_on` 这个名字时连接坏掉；`servfail_on` 这个名字时服务器
    /// 好好地回一个 SERVFAIL（例如这个名字的 DNSSEC 坏了），经和 TlsDoh 一样的 doh_answer 分类
    struct Fake {
        idx: usize,
        log: Log,
        fail_on: Option<&'static str>,
        servfail_on: Option<&'static str>,
    }

    impl DohConn for Fake {
        fn query(&mut self, name: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
            self.log.lock().unwrap().push((self.idx, format!("{name}/{qtype}")));
            if self.fail_on == Some(name) {
                return Err("broken".into());
            }
            if self.servfail_on == Some(name) {
                return doh_answer(200, &reply(0, name, qtype, 2, None), qtype);
            }
            Ok(vec![IpAddr::from([10, 0, 0, self.idx as u8])])
        }

        /// HTTPS 记录：名字以 ech 开头的回一条带 ECH 配置的，别的没有记录
        fn records(&mut self, name: &str, qtype: u16) -> Result<Vec<Vec<u8>>, String> {
            self.log.lock().unwrap().push((self.idx, format!("{name}/{qtype}")));
            if self.fail_on == Some(name) {
                return Err("broken".into());
            }
            if !name.starts_with("ech") {
                return Ok(vec![]);
            }
            let list = crate::parse::b64::decode(crate::ech::tests::REAL).unwrap();
            let mut rdata = vec![0, 1, 0, 0, 5];
            rdata.extend_from_slice(&(list.len() as u16).to_be_bytes());
            rdata.extend_from_slice(&list);
            Ok(vec![rdata])
        }
    }

    /// 对 `name` 的应答报文：rcode，和可选的一个 A 记录
    fn reply(id: u16, name: &str, qtype: u16, rcode: u8, a: Option<[u8; 4]>) -> Vec<u8> {
        let mut m = fetch::dns_query(id, name, qtype).unwrap()[2..].to_vec();
        m[2] = 0x81;
        m[3] = 0x80 | rcode;
        if let Some(a) = a {
            m[7] = 1;
            m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            m.extend_from_slice(&a);
        }
        m
    }

    /// 第 idx 个服务器：`ms` 毫秒后握手成功（ok）或失败
    fn server(
        idx: usize,
        ms: u64,
        ok: bool,
        fail_on: Option<&'static str>,
        log: &Log,
    ) -> Box<dyn FnOnce() -> Result<Fake, String> + Send> {
        let log = log.clone();
        Box::new(move || {
            std::thread::sleep(Duration::from_millis(ms));
            if ok {
                Ok(Fake { idx, log, fail_on, servfail_on: None })
            } else {
                Err("unreachable".into())
            }
        })
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn sent_to(log: &Log) -> Vec<usize> {
        let mut v: Vec<usize> = log.lock().unwrap().iter().map(|(i, _)| *i).collect();
        v.dedup();
        v
    }

    #[test]
    fn doh_unreachable_ends_within_the_connect_time() {
        // 全部被黑洞（连接一直挂着）：不是 3 × 超时，而是一个超时
        let log = Log::default();
        let t0 = Instant::now();
        let conns = (0..3).map(|i| server(i, 3000, false, None, &log)).collect();
        let r = resolve_concurrently(conns, &names(&["a.test"]), false, Duration::from_millis(400), DOH_GRACE);
        assert_eq!(r.unwrap_err(), "doh_unreachable");
        assert!(t0.elapsed() < Duration::from_millis(900), "{:?}", t0.elapsed());
        // 全部立刻被拒绝：马上结束
        let t0 = Instant::now();
        let conns = (0..3).map(|i| server(i, 0, false, None, &log)).collect();
        assert!(resolve_concurrently(conns, &names(&["a.test"]), false, Duration::from_secs(5), DOH_GRACE).is_err());
        assert!(t0.elapsed() < Duration::from_millis(300));
        assert!(log.lock().unwrap().is_empty(), "没有一个名字发出去");
    }

    #[test]
    fn earlier_server_in_the_list_wins_within_the_grace() {
        let log = Log::default();
        let conns = vec![server(0, 100, true, None, &log), server(1, 0, true, None, &log)];
        let r = resolve_concurrently(conns, &names(&["a.test", "b.test"]), true, Duration::from_secs(5), DOH_GRACE)
            .unwrap();
        assert!(r.iter().all(|(_, i)| *i == 0));
        assert_eq!(sent_to(&log), [0], "名字只发给一个服务器");
        assert_eq!(log.lock().unwrap().len(), 4, "两个名字，各查 A 和 AAAA");
    }

    #[test]
    fn blackholed_first_server_costs_only_the_grace() {
        let log = Log::default();
        let t0 = Instant::now();
        let conns = vec![server(0, 3000, false, None, &log), server(1, 0, true, None, &log)];
        let r = resolve_concurrently(conns, &names(&["a.test"]), false, Duration::from_secs(5), DOH_GRACE).unwrap();
        assert!(t0.elapsed() < DOH_GRACE + Duration::from_millis(300), "{:?}", t0.elapsed());
        assert_eq!(r[0].1, 1);
        assert_eq!(sent_to(&log), [1]);
    }

    #[test]
    fn names_move_to_another_server_only_after_a_failure() {
        let log = Log::default();
        let conns = vec![server(0, 0, true, Some("b.test"), &log), server(1, 50, true, None, &log)];
        let r = resolve_concurrently(
            conns,
            &names(&["a.test", "b.test", "c.test"]),
            false,
            Duration::from_secs(5),
            DOH_GRACE,
        )
        .unwrap();
        let by: Vec<(String, usize)> = r.iter().map(|(x, i)| (x.name.clone(), *i)).collect();
        assert_eq!(by, [("a.test".into(), 0), ("b.test".into(), 1), ("c.test".into(), 1)]);
        let l = log.lock().unwrap().clone();
        assert_eq!(l, [(0, "a.test/1".into()), (0, "b.test/1".into()), (1, "b.test/1".into()), (1, "c.test/1".into())]);
        // 都坏了：失败，不会无限重试
        let log = Log::default();
        let conns = vec![server(0, 0, true, Some("a.test"), &log), server(1, 0, true, Some("a.test"), &log)];
        assert!(resolve_concurrently(conns, &names(&["a.test"]), false, Duration::from_secs(5), DOH_GRACE).is_err());
    }

    /// D76：服务器好好地回了 SERVFAIL、REFUSED 这类码，是"这个名字查不到"，不是服务器坏了：不换服务器，
    /// 更不会因此走到"DoH 都连不上"、退回明文 DNS（一个 DNSSEC 坏了的名字不能让所有名字明文发出去，发现 39）。
    /// HTTP 状态不对、报文不对才是服务器坏了
    #[test]
    fn doh_error_rcodes_are_answers_not_server_failures() {
        for rcode in [2u8, 3, 4, 5, 9] {
            assert_eq!(doh_answer(200, &reply(0, "a.test", 1, rcode, None), 1), Ok(vec![]), "rcode {rcode}");
        }
        let ok = reply(0, "a.test", 1, 0, Some([192, 0, 2, 1]));
        assert_eq!(doh_answer(200, &ok, 1), Ok(vec![IpAddr::from([192, 0, 2, 1])]));
        assert!(doh_answer(503, &ok, 1).is_err(), "HTTP 状态不对");
        assert!(doh_answer(200, b"garbage", 1).is_err(), "报文不对");
        assert!(doh_answer(200, &reply(7, "a.test", 1, 2, None), 1).is_err(), "ID 不对（DoH 用 0）");
        let mut query = reply(0, "a.test", 1, 2, None);
        query[2] = 0x01;
        assert!(doh_answer(200, &query, 1).is_err(), "不是应答");

        // 一个名字 SERVFAIL：所有名字照样只发给第一个服务器，那个名字没有地址
        let log = Log::default();
        let first = {
            let log = log.clone();
            Box::new(move || Ok(Fake { idx: 0, log, fail_on: None, servfail_on: Some("bad.test") }))
                as Box<dyn FnOnce() -> Result<Fake, String> + Send>
        };
        let conns = vec![first, server(1, 50, true, None, &log)];
        let r = resolve_concurrently(
            conns,
            &names(&["a.test", "bad.test", "c.test"]),
            true,
            Duration::from_secs(5),
            DOH_GRACE,
        )
        .unwrap();
        assert_eq!(sent_to(&log), [0], "SERVFAIL 不是换服务器的理由");
        let got: Vec<(String, usize, usize)> = r.iter().map(|(x, i)| (x.name.clone(), x.addresses.len(), *i)).collect();
        assert_eq!(got, [("a.test".into(), 2, 0), ("bad.test".into(), 0, 0), ("c.test".into(), 2, 0)]);
    }

    /// ECH 配置（D117）：和解析地址一样只在一条连接上问，连接坏了换下一个服务器；查不到的名字是 None
    #[test]
    fn ech_configs_come_from_https_records_over_doh() {
        let log = Log::default();
        let conns = vec![server(0, 0, true, Some("ech-b.test"), &log), server(1, 50, true, None, &log)];
        let r = ask_concurrently(
            conns,
            &names(&["ech-a.test", "plain.test", "ech-b.test"]),
            ech_of,
            Duration::from_secs(5),
            DOH_GRACE,
        )
        .unwrap();
        let real = crate::ech::normalize(&crate::parse::b64::decode(crate::ech::tests::REAL).unwrap());
        let got: Vec<(String, Option<String>, usize)> = r;
        assert_eq!(
            got,
            [
                ("ech-a.test".into(), Some(real.clone()), 0),
                ("plain.test".into(), None, 0),
                ("ech-b.test".into(), Some(real), 1)
            ]
        );
        assert!(log.lock().unwrap().iter().all(|(_, q)| q.ends_with("/65")), "只查 HTTPS 记录");
        // 名字不合格：什么都不发
        let bad = run_boot(&BootRequest::EchDoh {
            doh: vec!["https://192.0.2.1/dns-query".into()],
            names: names(&["localhost"]),
            extra_ca_pem: None,
            nat64: None,
        });
        assert_eq!(bad.error.as_deref(), Some("invalid_hostname"));
    }

    /// 假 DNS 服务器对一个查询的回答：rcode 和可选的 A 记录；None 不回答
    type Answer = Option<(u8, Option<[u8; 4]>)>;

    /// 本机的假 DNS 服务器（UDP）：`answer(名字, 类型)`
    fn fake_dns(answer: fn(&str, u16) -> Answer) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let q = &buf[..n];
                let id = u16::from_be_bytes([q[0], q[1]]);
                let (mut i, mut labels) = (12, Vec::new());
                while q[i] != 0 {
                    labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + q[i] as usize]).into_owned());
                    i += 1 + q[i] as usize;
                }
                let name = labels.join(".");
                let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
                if let Some((rcode, a)) = answer(&name, qtype) {
                    let _ = sock.send_to(&reply(id, &name, qtype, rcode, a), from);
                }
            }
        });
        addr
    }

    /// 明文 DNS（退回上游给的服务器时）：AAAA 回 REFUSED、SERVFAIL（dnsmasq 对只配了 IPv4 的名字就回 REFUSED）
    /// 是"没有 AAAA"，A 照样用，马上结束，不等到超时（发现 39 的 A1）；某个名字 SERVFAIL 是这个名字没有地址
    #[test]
    fn plain_dns_error_rcodes_mean_no_records_without_waiting() {
        let addr = fake_dns(|name, qtype| match (name, qtype) {
            ("v4only.test", 1) => Some((0, Some([198, 51, 100, 10]))),
            ("v4only.test", _) => Some((5, None)),
            ("broken.test", _) => Some((2, None)),
            _ => Some((3, None)),
        });
        let t0 = Instant::now();
        let r = plain_one(addr, &names(&["v4only.test", "broken.test"]), true).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
        assert_eq!(r[0].addresses, vec![IpAddr::from([198, 51, 100, 10])]);
        assert!(r[1].addresses.is_empty());
        assert_eq!(r[0].resolver.as_deref(), Some("127.0.0.1"));
        // 对照：服务器不回答就是超时（这个服务器不能用）
        let silent = fake_dns(|_, _| None);
        let t0 = Instant::now();
        assert_eq!(plain_one(silent, &names(&["v4only.test"]), false).unwrap_err(), "dns_timeout");
        assert!(t0.elapsed() >= PLAIN_TIMEOUT * PLAIN_TRIES as u32);
    }

    #[test]
    fn bad_requests_are_refused_before_any_network() {
        let r = run_boot(&BootRequest::ResolvePlain { servers: vec![], names: vec!["localhost".into()], aaaa: false });
        assert_eq!(r.error.as_deref(), Some("invalid_hostname"));
        let r =
            run_boot(&BootRequest::Fetch { url: "http://www.site.test/sub".into(), addrs: vec![], extra_ca_pem: None });
        assert_eq!(r.error.as_deref(), Some("bootstrap_https_only"));
    }
}
