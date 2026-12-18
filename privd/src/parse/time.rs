//! `privparse --time`：经隧道问几个大网站现在几点（DESIGN.md §6.6、D85）。
//!
//! 和拉订阅一样以 privparse 用户在沙箱里运行，网络只能经控制面 SOCKS 入站（privd 选系统线路），主机名在隧道里解析。
//! 对每个主机发一个 `HEAD /`，读响应的 Date 头，算出它比 privd 的时钟快多少；采不采用由 privd 按多数规则定。
//!
//! 证书：证书链和主机名永远要核对，从不跳过。有效期按 privd 给的"现在"核对；只因为有效期不对时
//! （时钟差得多，证书都还没生效或者已经过期），先把这次连接放过去（只发一个不带任何东西的 HEAD），
//! 拿到服务器说的时间以后，在那个时间上把证书（链、主机名、有效期）完整地再核对一遍：通过才算这个样本，
//! 记成 self_dated；服务器说的时间早于下限（构建时间、最近一次经隧道对上时保存的时间，privd 给）的直接不算。
//!
//! 时间的估计：Date 只精确到秒（取那一秒的中间），服务器生成响应的时刻按发出请求和收到响应头的中点算。

use super::fetch::{host_allowed, tls_roots, Socks, USER_AGENT};
use crate::daemon::http::socks5_connect;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 一次最多问几个主机
pub const MAX_HOSTS: usize = 8;
/// 每个主机单次操作的时限与总截止时间（防止单个慢速滴流主机拖垮整轮 2/3 多数对时）
const HOST_TIMEOUT: Duration = Duration::from_secs(10);
const HOST_DEADLINE: Duration = Duration::from_secs(15);
const MAX_HEAD: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRequest {
    pub hosts: Vec<String>,
    /// privd 的"现在"（Unix 毫秒）：证书的有效期按它核对，偏差也相对它算
    pub now_ms: i64,
    /// 核对样本的下限（Unix 毫秒）：构建时间和最近一次经隧道对上时保存的时间里大的那个（按浏览器校准的时间不算）。
    /// 服务器说的时间早于它，就不按它核对证书
    pub floor_ms: i64,
    pub socks: Socks,
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeSample {
    pub host: String,
    /// 这台主机比 privd 的时钟快多少毫秒
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_ms: Option<i64>,
    /// 证书是按服务器说的时间核对通过的（按 privd 的时钟有效期不对）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_dated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimeResult {
    #[serde(default)]
    pub samples: Vec<TimeSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 只因为有效期没核对过、留到拿到服务器的时间以后再核对的证书
#[derive(Debug)]
struct Deferred {
    end_entity: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    name: ServerName<'static>,
}

/// 核对证书：链和主机名照常（rustls 的 WebPKI 核对），时间用 privd 给的"现在"；只差在有效期上的先记下来
#[derive(Debug)]
struct TimeVerifier {
    inner: Arc<WebPkiServerVerifier>,
    now: UnixTime,
    deferred: Mutex<Option<Deferred>>,
    /// 别的原因（链不可信、名字不对……）被拒绝过
    rejected: Mutex<bool>,
}

fn time_only(e: &CertificateError) -> bool {
    matches!(
        e,
        CertificateError::Expired
            | CertificateError::NotValidYet
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYetContext { .. }
    )
}

impl ServerCertVerifier for TimeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, self.now) {
            Ok(v) => Ok(v),
            Err(TlsError::InvalidCertificate(e)) if time_only(&e) => {
                *self.deferred.lock().unwrap() = Some(Deferred {
                    end_entity: end_entity.clone().into_owned(),
                    intermediates: intermediates.iter().map(|c| c.clone().into_owned()).collect(),
                    name: server_name.to_owned(),
                });
                Ok(ServerCertVerified::assertion())
            }
            Err(e) => {
                *self.rejected.lock().unwrap() = true;
                Err(e)
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// rustls 别处要用"现在"的地方也用 privd 的时钟
#[derive(Debug)]
struct FixedTime(UnixTime);

impl rustls::time_provider::TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(self.0)
    }
}

fn unix_time(ms: i64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_millis(ms.max(0) as u64))
}

/// 对时的主机名：内置的那几个，这里再查一遍格式（不收 IP，也不收本地的名字）
fn host_ok(h: &str) -> bool {
    h.len() <= 253 && h.contains('.') && h.parse::<std::net::IpAddr>().is_err() && host_allowed(h)
}

fn remaining(deadline: Instant) -> Result<Duration, &'static str> {
    let rem = deadline.checked_duration_since(Instant::now()).ok_or("time_unreachable")?;
    if rem.is_zero() {
        return Err("time_unreachable");
    }
    Ok(rem)
}

/// 读到响应头结束，返回响应头的文字（受单主机总截止时间约束）
fn read_head(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
    deadline: Instant,
) -> Result<String, &'static str> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(i);
            return String::from_utf8(buf).map_err(|_| "time_bad_response");
        }
        if buf.len() > MAX_HEAD {
            return Err("time_bad_response");
        }
        let rem = remaining(deadline)?;
        tls.sock.set_read_timeout(Some(rem)).ok();
        match tls.read(&mut chunk) {
            Ok(0) => return Err("time_bad_response"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {
                return Err("time_unreachable");
            }
            Err(_) => return Err("time_bad_response"),
        }
    }
}

fn date_header(head: &str) -> Option<&str> {
    let mut lines = head.split("\r\n");
    let status = lines.next()?;
    if !status.starts_with("HTTP/1.") {
        return None;
    }
    lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("date").then(|| v.trim())
    })
}

/// 问一个主机。成功时返回（偏差，是不是 self_dated）
fn ask(
    host: &str,
    req: &TimeRequest,
    roots: &Arc<rustls::RootCertStore>,
    start: Instant,
) -> Result<(i64, bool), &'static str> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .map_err(|_| "time_unreachable")?;
    let verifier = Arc::new(TimeVerifier {
        inner,
        now: unix_time(req.now_ms),
        deferred: Mutex::new(None),
        rejected: Mutex::new(false),
    });
    let cfg = rustls::ClientConfig::builder_with_details(provider, Arc::new(FixedTime(unix_time(req.now_ms))))
        .with_safe_default_protocol_versions()
        .map_err(|_| "time_unreachable")?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|_| "invalid_url")?;
    let deadline = Instant::now() + HOST_DEADLINE;
    let tcp = socks5_connect(&req.socks.addr, &req.socks.user, &req.socks.password, host, 443, HOST_TIMEOUT)
        .map_err(|_| "time_unreachable")?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|_| "time_unreachable")?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    // 先做完握手：往返时间只量 HTTP 那一来一回；每一步都按总截止时间收紧套接字超时
    while tls.conn.is_handshaking() {
        let rem = remaining(deadline)?;
        tls.sock.set_read_timeout(Some(rem)).ok();
        tls.sock.set_write_timeout(Some(rem)).ok();
        match tls.conn.complete_io(&mut tls.sock) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(if *verifier.rejected.lock().unwrap() { "time_cert_invalid" } else { "time_unreachable" });
            }
        }
    }
    let head = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let rem = remaining(deadline)?;
    tls.sock.set_write_timeout(Some(rem)).ok();
    let sent = Instant::now();
    tls.write_all(head.as_bytes()).map_err(|_| "time_unreachable")?;
    let resp = read_head(&mut tls, deadline)?;
    let got = Instant::now();
    let date = date_header(&resp).and_then(crate::time::parse_http_date).ok_or("time_no_date")?;
    let date_ms = date.checked_mul(1000).ok_or("time_no_date")?;
    // 有效期留到现在才核对的证书：在服务器说的时间上完整地再核对一遍
    let deferred = verifier.deferred.lock().unwrap().take();
    let self_dated = match deferred {
        None => false,
        Some(d) => {
            if date_ms < req.floor_ms {
                return Err("time_cert_invalid");
            }
            verifier
                .inner
                .verify_server_cert(&d.end_entity, &d.intermediates, &d.name, &[], unix_time(date_ms))
                .map_err(|_| "time_cert_invalid")?;
            true
        }
    };
    let rtt = got.duration_since(sent).as_millis() as i64;
    let server_at_got = date_ms + 500 + rtt / 2;
    let local_at_got = req.now_ms + got.duration_since(start).as_millis() as i64;
    Ok((server_at_got - local_at_got, self_dated))
}

/// privparse --time 的结果
pub fn run_time(req: &TimeRequest) -> TimeResult {
    let start = Instant::now();
    if req.hosts.is_empty() || req.hosts.len() > MAX_HOSTS || !req.hosts.iter().all(|h| host_ok(h)) {
        return TimeResult { samples: vec![], error: Some("bad_request".into()) };
    }
    let roots = match tls_roots(req.extra_ca_pem.as_deref()) {
        Ok(r) => Arc::new(r),
        Err(_) => return TimeResult { samples: vec![], error: Some("time_unreachable".into()) },
    };
    // 几个主机同时问：一个连不上不拖慢别的
    let samples = std::thread::scope(|s| {
        let handles: Vec<_> = req
            .hosts
            .iter()
            .map(|h| {
                let roots = &roots;
                s.spawn(move || match ask(h, req, roots, start) {
                    Ok((offset_ms, self_dated)) => {
                        TimeSample { host: h.clone(), offset_ms: Some(offset_ms), self_dated, error: None }
                    }
                    Err(e) => TimeSample { host: h.clone(), error: Some(e.into()), ..Default::default() },
                })
            })
            .collect();
        handles
            .into_iter()
            .zip(&req.hosts)
            .map(|(t, h)| {
                t.join().unwrap_or_else(|_| TimeSample {
                    host: h.clone(),
                    error: Some("time_unreachable".into()),
                    ..Default::default()
                })
            })
            .collect()
    });
    TimeResult { samples, error: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_names_only() {
        for h in ["www.cloudflare.com", "time.example.org"] {
            assert!(host_ok(h), "{h}");
        }
        for h in ["127.0.0.1", "93.184.216.34", "localhost", "a.localhost", "", "nodot", "evil.com/x", "::1"] {
            assert!(!host_ok(h), "{h}");
        }
        let req = TimeRequest {
            hosts: vec!["127.0.0.1".into()],
            now_ms: 0,
            floor_ms: 0,
            socks: Socks { addr: "127.0.0.1:1".into(), user: "u".into(), password: "p".into() },
            extra_ca_pem: None,
        };
        assert_eq!(run_time(&req).error.as_deref(), Some("bad_request"));
    }

    #[test]
    fn date_from_head() {
        let head = "HTTP/1.1 301 Moved Permanently\r\nLocation: /x\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\nServer: x";
        assert_eq!(date_header(head), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(date_header("garbage\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(date_header("HTTP/1.1 200 OK\r\nServer: x"), None);
    }

    #[test]
    fn only_validity_errors_are_deferred() {
        assert!(time_only(&CertificateError::Expired));
        assert!(time_only(&CertificateError::NotValidYet));
        assert!(!time_only(&CertificateError::NotValidForName));
        assert!(!time_only(&CertificateError::UnknownIssuer));
        assert!(!time_only(&CertificateError::BadSignature));
    }
}
