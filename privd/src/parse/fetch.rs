//! privparse 的联网部分：经控制面 SOCKS 入站（某条线路）拉订阅、经隧道解析域名（§11.5、D53）。
//!
//! privparse 的网络被 guard 限死，只能连本机控制面 SOCKS 入站（§7.2 的 ctl_socks），
//! 所有请求都从隧道出去。这里再加几道应用层的限制：
//! - 不访问回环、私有、链路本地等地址（包括跳转过去的），防止恶意订阅借跳转去碰出口服务器本机的服务
//! - 跳转最多 3 次，不允许从 https 降到 http
//! - 响应大小、超时都有上限

use crate::daemon::http::{self, socks5_connect};
use crate::parse::url;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTS: usize = 3;
/// 拉订阅用的 User-Agent：通用标识，不带设备信息（§11.5）
pub const USER_AGENT: &str = "Mozilla/5.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Socks {
    /// 例如 "127.0.0.1:24003"
    pub addr: String,
    pub user: String,
    pub password: String,
}

/// 订阅返回的流量和到期时间（subscription-userinfo 头，§11.5）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

pub fn parse_userinfo(h: &str) -> UserInfo {
    let mut u = UserInfo::default();
    for part in h.split(';') {
        let Some((k, v)) = part.split_once('=') else { continue };
        let v = v.trim().parse().ok();
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => u.upload = v,
            "download" => u.download = v,
            "total" => u.total = v,
            "expire" => u.expire = v,
            _ => {}
        }
    }
    u
}

/// 订阅地址的主机能不能访问：拒绝回环、私有、链路本地、共享、组播、未指定地址、localhost
/// 及可能被解析为非规范 IP（如 127.1、0177.0.0.1、2130706433、0x7f000001）的主机名。
pub fn host_allowed(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || h == "localhost" || h.ends_with(".localhost") {
        return false;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => crate::check::classify(&ip) == crate::check::AddrClass::Public,
        Err(_) => {
            let labels: Vec<&str> = h.split('.').collect();
            if labels.iter().any(|l| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }) {
                return false;
            }
            let last = labels[labels.len() - 1];
            let numeric_last = last.bytes().all(|b| b.is_ascii_digit())
                || last
                    .strip_prefix("0x")
                    .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
            !numeric_last
        }
    }
}

pub struct Fetched {
    pub body: String,
    pub userinfo: Option<UserInfo>,
}

/// DNS 查询的随机 ID：用 getrandom（ring 的 SystemRandom）。privparse 在沙箱里，没有 /dev/urandom（D88）
pub(crate) fn dns_id() -> u16 {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 2];
    match ring::rand::SystemRandom::new().fill(&mut b) {
        Ok(()) => u16::from_ne_bytes(b),
        Err(_) => 1,
    }
}

/// 信任的根证书：webpki-roots（Mozilla 的列表），加上模拟环境测试用的 CA（只在测试时给）。
/// CA 是 PEM 文本、由 privd 读好放进请求（privparse 在沙箱里，读不到任何文件，D88）
pub(crate) fn tls_roots(extra_ca_pem: Option<&str>) -> Result<rustls::RootCertStore, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if let Some(pem) = extra_ca_pem {
        for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(c.map_err(|e| format!("extra_ca: {e}"))?).map_err(|e| format!("extra_ca: {e}"))?;
        }
    }
    Ok(roots)
}

pub(crate) fn tls_config(extra_ca_pem: Option<&str>) -> Result<Arc<rustls::ClientConfig>, String> {
    let roots = tls_roots(extra_ca_pem)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// 读一个 GET 的响应：按长度（或最后一个分块）读完就返回，没有长度的读到对方关连接为止（daemon::http::complete，
/// docs/sim-findings.md 发现 59：有的线路上对方关连接要过好几秒才传过来）
pub(crate) fn read_all(r: &mut impl Read, limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > limit {
                    return Err("response_too_large".into());
                }
                if http::complete(&out, "GET") {
                    return Ok(out);
                }
            }
            // 很多服务器不发 TLS close_notify 就关连接；Connection: close 时这时响应已经完整
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => return Ok(out),
            Err(e) => return Err(format!("read: {e}")),
        }
    }
}

fn header<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let head = raw.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// 拉一个 http(s) 地址（订阅），经控制面 SOCKS 入站（隧道）。
/// 域名先经隧道 DNS 解析并校验全部结果为公网 IP，再按验证后的 IP 建连（保留域名作 Host 和 TLS SNI），
/// 防止域名解析到 127.0.0.1 / 内网地址以探测出口节点本机服务。
pub fn fetch(url_str: &str, socks: &Socks, dns: IpAddr, extra_ca_pem: Option<&str>) -> Result<Fetched, String> {
    fetch_with(url_str, extra_ca_pem, &|u, port| {
        if u.host.parse::<IpAddr>().is_ok() {
            return socks5_connect(&socks.addr, &socks.user, &socks.password, &u.host, port, TIMEOUT);
        }
        let addrs = resolve(&u.host, socks, dns)?;
        if addrs.is_empty() {
            return Err("resolve_failed".into());
        }
        if addrs.iter().any(|ip| crate::check::classify(ip) != crate::check::AddrClass::Public) {
            return Err("fetch_blocked_address".into());
        }
        let mut last = String::from("connect_failed");
        for ip in addrs {
            match socks5_connect(&socks.addr, &socks.user, &socks.password, &ip.to_string(), port, TIMEOUT) {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    })
}

/// 拉订阅的公共部分：`connect` 负责连到 URL 的主机和端口（经隧道，或者引导解析时直连固定的地址），
/// 也可以拒绝（例如引导解析时跳转到了别的主机）。跳转、降级、大小和时间的限制在这里，两条路一样。
pub(crate) fn fetch_with(
    url_str: &str,
    extra_ca_pem: Option<&str>,
    connect: &dyn Fn(&url::Url, u16) -> Result<TcpStream, String>,
) -> Result<Fetched, String> {
    let mut current = url_str.trim().to_string();
    for _ in 0..=MAX_REDIRECTS {
        if current.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("invalid_url".into());
        }
        let u = url::parse(&current).ok_or("invalid_url")?;
        let https = match u.scheme.as_str() {
            "https" => true,
            "http" => false,
            _ => return Err("unsupported_url_scheme".into()),
        };
        if !host_allowed(&u.host) {
            return Err("fetch_blocked_address".into());
        }
        let port = match u.port_raw.as_deref() {
            None | Some("") => {
                if https {
                    443
                } else {
                    80
                }
            }
            Some(_) => u.port().ok_or("invalid_url")?,
        };
        let no_frag = current.split('#').next().unwrap_or(&current);
        let mut path = if u.path.is_empty() { "/".to_string() } else { u.path.clone() };
        if let Some((_, q)) = no_frag.split_once('?') {
            if !q.is_empty() {
                path = format!("{path}?{q}");
            }
        }
        if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("invalid_url".into());
        }
        let host_bare = if u.host.contains(':') { format!("[{}]", u.host) } else { u.host.clone() };
        let default_port = if https { 443 } else { 80 };
        let host_header = if port == default_port { host_bare.clone() } else { format!("{host_bare}:{port}") };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        let tcp = connect(&u, port)?;
        let limit = crate::parse::MAX_INPUT + 65536;
        let raw = if https {
            let name = rustls_pki_types::ServerName::try_from(u.host.clone()).map_err(|_| "invalid_url")?;
            let conn = rustls::ClientConnection::new(tls_config(extra_ca_pem)?, name).map_err(|e| e.to_string())?;
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            tls.write_all(req.as_bytes()).map_err(|e| format!("tls: {e}"))?;
            read_all(&mut tls, limit)?
        } else {
            let mut tcp: TcpStream = tcp;
            tcp.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
            read_all(&mut tcp, limit)?
        };
        let text = String::from_utf8_lossy(&raw).into_owned();
        let resp = http::parse_response(&raw)?;
        match resp.status {
            200 => {
                return Ok(Fetched {
                    body: resp.body,
                    userinfo: header(&text, "subscription-userinfo").map(parse_userinfo),
                })
            }
            301 | 302 | 303 | 307 | 308 => {
                let loc = header(&text, "location").ok_or("redirect_without_location")?;
                if loc.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err("redirect_unsupported".into());
                }
                let next = if loc.contains("://") {
                    loc.to_string()
                } else if loc.starts_with('/') && !loc.starts_with("//") {
                    format!("{}://{}:{}{}", u.scheme, host_bare, port, loc)
                } else {
                    return Err("redirect_unsupported".into());
                };
                if https && next.to_ascii_lowercase().starts_with("http://") {
                    return Err("redirect_downgrade".into());
                }
                current = next;
            }
            s => return Err(format!("http_status:{s}")),
        }
    }
    Err("too_many_redirects".into())
}

// ---------------- 经隧道的 DNS（TCP） ----------------

/// DNS 查询报文，前面带 TCP 的两字节长度（UDP 和 DoH 用 `[2..]`）。
pub(crate) fn dns_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD；1 个问题
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend(q);
    Some(framed)
}

/// 跳过一个（可能压缩的）域名，返回下一个位置
fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *m.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + len;
    }
    None
}

fn u16_at(m: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]))
}

/// 解析响应里的 A / AAAA 记录。ID 不对、不是应答、任何越界都返回 None：这不是对这个查询的应答（调用方当成
/// 服务器坏了或者接着等）。格式对的应答，rcode 不是 0（NXDOMAIN、SERVFAIL、REFUSED……）返回空列表：
/// 这个名字这种记录没有，服务器本身是好的。不能把 SERVFAIL、REFUSED 当成服务器坏了：引导解析会因此换掉
/// DoH 服务器，都换完就退回明文 DNS，一个 DNSSEC 坏了的名字让所有名字明文发出去；dnsmasq 对只配了 IPv4 的
/// 名字的 AAAA 回 REFUSED，明文那一步会一直等到超时（D76，docs/sim-findings.md 发现 39）
pub fn dns_answers(m: &[u8], id: u16, qtype: u16) -> Option<Vec<IpAddr>> {
    let mut out = Vec::new();
    for data in dns_records(m, id, qtype)? {
        match (qtype, data.len()) {
            (1, 4) => out.push(IpAddr::from(<[u8; 4]>::try_from(data.as_slice()).ok()?)),
            (28, 16) => out.push(IpAddr::from(<[u8; 16]>::try_from(data.as_slice()).ok()?)),
            _ => {}
        }
    }
    Some(out)
}

/// 响应里 `qtype` 这种记录的数据（规则和 dns_answers 一样：不是对这个查询的应答返回 None，rcode 不是 0 返回空列表）
pub fn dns_records(m: &[u8], id: u16, qtype: u16) -> Option<Vec<Vec<u8>>> {
    if u16_at(m, 0)? != id || m.get(2)? & 0x80 == 0 {
        return None;
    }
    if m.get(3)? & 0x0f != 0 {
        return Some(vec![]);
    }
    let (qd, an) = (u16_at(m, 4)?, u16_at(m, 6)?);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(m, i)?;
        let (ty, rdlen) = (u16_at(m, i)?, u16_at(m, i + 8)? as usize);
        let data = m.get(i + 10..i + 10 + rdlen)?;
        if ty == qtype {
            out.push(data.to_vec());
        }
        i += 10 + rdlen;
    }
    Some(out)
}

/// 经 SOCKS 用 TCP 向 dns_server:53 查 A 和 AAAA。
pub fn resolve(name: &str, socks: &Socks, dns_server: IpAddr) -> Result<Vec<IpAddr>, String> {
    let mut all = Vec::new();
    let mut last_err = String::from("resolve_failed");
    for qtype in [1u16, 28] {
        match resolve_one(name, socks, dns_server, qtype) {
            Ok(v) => all.extend(v),
            Err(e) => last_err = e,
        }
    }
    if all.is_empty() {
        Err(if last_err == "resolve_failed" { last_err } else { format!("resolve_failed: {last_err}") })
    } else {
        Ok(all)
    }
}

fn resolve_one(name: &str, socks: &Socks, dns_server: IpAddr, qtype: u16) -> Result<Vec<IpAddr>, String> {
    let id = dns_id();
    let msg = query_tcp(id, name, socks, dns_server, qtype)?;
    dns_answers(&msg, id, qtype).ok_or_else(|| "dns_bad_response".to_string())
}

/// 经 SOCKS 用 TCP 向 dns_server:53 发一个查询，返回应答报文
fn query_tcp(id: u16, name: &str, socks: &Socks, dns_server: IpAddr, qtype: u16) -> Result<Vec<u8>, String> {
    let q = dns_query(id, name, qtype).ok_or("invalid_hostname")?;
    let mut s = socks5_connect(&socks.addr, &socks.user, &socks.password, &dns_server.to_string(), 53, TIMEOUT)?;
    s.write_all(&q).map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(|e| format!("dns: {e}"))?;
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut msg).map_err(|e| format!("dns: {e}"))?;
    Ok(msg)
}

/// ECH 配置（D117）：经 SOCKS 向隧道里的 DNS 服务器查 `name` 的 HTTPS 记录，取 ech 参数，核对引擎能用。
/// 返回标准 base64；查不到、格式不对、引擎用不了都是 None（这个节点跳过，原因 ech_config_unavailable）
pub fn ech_config(name: &str, socks: &Socks, dns_server: IpAddr) -> Option<String> {
    let id = dns_id();
    let msg = query_tcp(id, name, socks, dns_server, crate::ech::HTTPS_RR).ok()?;
    ech_from_records(&dns_records(&msg, id, crate::ech::HTTPS_RR)?)
}

/// 一组 HTTPS 记录里的 ECH 配置（引擎能用的才算），标准 base64
pub fn ech_from_records(records: &[Vec<u8>]) -> Option<String> {
    let list = crate::ech::pick_https_ech(records)?;
    crate::ech::public_name(&list).ok()?;
    Some(crate::ech::normalize(&list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_local_hosts() {
        for h in [
            "127.0.0.1",
            "localhost",
            "a.localhost",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::127.0.0.1",
            "fe80::1",
            "fec0::1",
            "0.0.0.0",
            "127.1",
            "0177.0.0.1",
            "2130706433",
            "0x7f000001",
            "",
        ] {
            assert!(!host_allowed(h), "{h}");
        }
        for h in ["sub.example.com", "93.184.216.34", "2001:4860::1"] {
            assert!(host_allowed(h), "{h}");
        }
        assert!(!host_allowed("evil.com/../"));
    }

    #[test]
    fn userinfo_header() {
        let u = parse_userinfo("upload=455727941; download=6174315083; total=1073741824000; expire=1691990034");
        assert_eq!((u.upload, u.total, u.expire), (Some(455727941), Some(1073741824000), Some(1691990034)));
    }

    #[test]
    fn dns_roundtrip_and_garbage() {
        let q = dns_query(0x1234, "site.test", 1).unwrap();
        // 构造一个响应：问题照抄，答案用压缩指针指回问题里的名字
        let mut m = q[2..].to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 1; // ancount = 1
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        assert_eq!(dns_answers(&m, 0x1234, 1).unwrap(), vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert!(dns_answers(&m, 0x9999, 1).is_none(), "id 不对要拒绝");
        for cut in 0..m.len() {
            let _ = dns_answers(&m[..cut], 0x1234, 1);
        }
        assert!(dns_query(1, &"a".repeat(64), 1).is_none());
    }

    /// 格式对、ID 对的应答，rcode 不是 0（NXDOMAIN、SERVFAIL、REFUSED、NOTIMP……）：这个名字这种记录没有，
    /// 是一个回答，不是服务器坏了（D76：引导解析不能因为一个名字的 DNSSEC 坏了就当成 DoH 都连不上，发现 39）。
    /// ID 不对、不是应答、截断的报文才是 None
    #[test]
    fn error_rcodes_are_empty_answers() {
        let q = dns_query(0x4242, "site.test", 28).unwrap();
        for rcode in 1u8..=10 {
            let mut m = q[2..].to_vec();
            m[2] = 0x81;
            m[3] = 0x80 | rcode;
            assert_eq!(dns_answers(&m, 0x4242, 28), Some(vec![]), "rcode {rcode}");
        }
        let mut not_reply = q[2..].to_vec();
        not_reply[3] = 0x82;
        assert_eq!(dns_answers(&not_reply, 0x4242, 28), None);
        assert_eq!(dns_answers(&q[2..5], 0x4242, 28), None);
    }

    /// D117：HTTPS 记录（类型 65）里的 ech 参数；别名形式、引擎用不了的配置都算查不到
    #[test]
    fn ech_configs_come_from_https_records() {
        let ech = crate::ech::tests::good("cdn-ech.test");
        let svc = |prio: u16, params: &[(u16, &[u8])]| {
            let mut d = prio.to_be_bytes().to_vec();
            d.push(0);
            for (k, v) in params {
                d.extend(k.to_be_bytes());
                d.extend((v.len() as u16).to_be_bytes());
                d.extend(*v);
            }
            d
        };
        // 应答：问题 + 一条 CNAME + 两条 HTTPS
        let q = dns_query(0x77, "hidden.cdn.test", 65).unwrap();
        let mut m = q[2..].to_vec();
        m[2] |= 0x80;
        m[6..8].copy_from_slice(&3u16.to_be_bytes());
        let rr = |m: &mut Vec<u8>, ty: u16, data: &[u8]| {
            m.extend([0xc0, 12]);
            m.extend(ty.to_be_bytes());
            m.extend([0, 1, 0, 0, 1, 0]);
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(data);
        };
        rr(&mut m, 5, b"\x01x\x00");
        rr(&mut m, 65, &svc(0, &[]));
        rr(&mut m, 65, &svc(1, &[(1, b"\x02h2"), (5, &ech)]));
        let recs = dns_records(&m, 0x77, 65).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(ech_from_records(&recs), Some(crate::ech::normalize(&ech)));
        assert_eq!(ech_from_records(&recs[..1]), None);
        let bad = svc(1, &[(5, &crate::ech::tests::list(&[]))]);
        assert_eq!(ech_from_records(&[bad]), None);
        assert_eq!(dns_answers(&m, 0x77, 1), Some(vec![]));
    }
}
