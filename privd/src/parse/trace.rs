//! `privparse --trace`：经隧道取出口 IP（DESIGN.md §11.6"出口所属国家的做法"、D47、D127）。
//!
//! 没有自己的回显地址时用 Cloudflare 的 `https://www.cloudflare.com/cdn-cgi/trace`：响应是几行 `键=值`，
//! 其中 `ip=` 是请求从哪个地址来的，也就是隧道的出口。和对时一样以 privparse 用户在沙箱里运行，
//! 网络只能经 privd 给的控制面 SOCKS 入站，主机名在隧道里解析；证书照常核对。
//! 只把地址交回 privd，响应里的其他内容（机房、国家等）不用。

use super::fetch::{fetch_with, Socks, TIMEOUT};
use crate::daemon::http::socks5_connect;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const TRACE_HOST: &str = "www.cloudflare.com";
pub const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceRequest {
    pub socks: Socks,
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 从 trace 的响应里读 `ip=` 那一行。只认第一个 `ip=`，值必须是一个 IP 地址。
pub fn parse_trace(body: &[u8]) -> Option<IpAddr> {
    let text = std::str::from_utf8(body).ok()?;
    let line = text.lines().find(|l| l.starts_with("ip="))?;
    line["ip=".len()..].trim().parse().ok()
}

/// 经 `req.socks` 取 trace，只连 TRACE_HOST 的 443 端口（跳转到别的主机直接算失败）。
pub fn trace(req: &TraceRequest) -> TraceResult {
    let socks = &req.socks;
    let fetched = fetch_with(TRACE_URL, req.extra_ca_pem.as_deref(), &|u, port| {
        if !u.host.eq_ignore_ascii_case(TRACE_HOST) || port != 443 {
            return Err("trace_redirected".into());
        }
        socks5_connect(&socks.addr, &socks.user, &socks.password, TRACE_HOST, port, TIMEOUT)
    });
    match fetched {
        Ok(f) => match parse_trace(f.body.as_bytes()) {
            Some(ip) => TraceResult { ip: Some(ip), error: None },
            None => TraceResult { ip: None, error: Some("trace_no_ip".into()) },
        },
        Err(e) => TraceResult { ip: None, error: Some(e) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ip_line_is_read() {
        let body = b"fl=12f34\nh=www.cloudflare.com\nip=203.0.113.7\nts=1765800000.1\nloc=JP\n";
        assert_eq!(parse_trace(body), Some("203.0.113.7".parse().unwrap()));
        let v6 = b"h=www.cloudflare.com\r\nip=2001:db8::5\r\nloc=DE\r\n";
        assert_eq!(parse_trace(v6), Some("2001:db8::5".parse().unwrap()));
    }

    #[test]
    fn missing_or_bad_ip_is_none() {
        assert_eq!(parse_trace(b"h=www.cloudflare.com\nloc=JP\n"), None);
        assert_eq!(parse_trace(b"ip=not-an-address\n"), None);
        assert_eq!(parse_trace(b"vip=203.0.113.7\n"), None);
        assert_eq!(parse_trace(b"\xff\xfe"), None);
        assert_eq!(parse_trace(b""), None);
    }

    #[test]
    fn results_roundtrip_without_empty_fields() {
        let ok = TraceResult { ip: Some("198.51.100.9".parse().unwrap()), error: None };
        assert_eq!(serde_json::to_string(&ok).unwrap(), r#"{"ip":"198.51.100.9"}"#);
        let back: TraceResult = serde_json::from_str(r#"{"error":"http_status:403"}"#).unwrap();
        assert_eq!(back.ip, None);
        assert_eq!(back.error.as_deref(), Some("http_status:403"));
    }
}
