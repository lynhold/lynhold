//! 分享链接用的宽松 URL 解析：scheme://[userinfo@]host[:port][/path][?query][#fragment]。
//!
//! 输入是不可信的，这里只做切分和百分号解码，任何格式问题都返回 None，不 panic。

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    /// 原样（未解码）的 userinfo
    pub user: Option<String>,
    pub host: String,
    /// 原样的端口部分，可能是 "443"，也可能是 "443,20000-30000" 这种扩展写法
    pub port_raw: Option<String>,
    pub path: String,
    pub query: Vec<(String, String)>,
    /// 已解码的 fragment（通常是节点名）
    pub fragment: Option<String>,
}

impl Url {
    /// 查询参数（已解码），同名取第一个
    pub fn q(&self, key: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
    }

    /// 端口：port_raw 开头的数字
    pub fn port(&self) -> Option<u16> {
        let raw = self.port_raw.as_deref()?;
        let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok().filter(|p| *p > 0)
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 百分号解码；非法序列原样保留；结果按 UTF-8 宽松解码
pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 查询串里 '+' 当空格
fn query_decode(s: &str) -> String {
    pct_decode(&s.replace('+', " "))
}

pub fn parse(s: &str) -> Option<Url> {
    let (scheme, rest) = s.split_once("://")?;
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) {
        return None;
    }
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, Some(pct_decode(f))),
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, q),
        None => (rest, ""),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    let (user, hostport) = match authority.rfind('@') {
        Some(i) => (Some(authority[..i].to_string()), &authority[i + 1..]),
        None => (None, authority),
    };
    let (host, port_raw) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, after) = h.split_once(']')?;
        (h.to_string(), after.strip_prefix(':').map(str::to_string))
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.to_string())),
            None => (hostport.to_string(), None),
        }
    };
    let query = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (query_decode(k), query_decode(v)),
            None => (query_decode(kv), String::new()),
        })
        .collect();
    Some(Url { scheme: scheme.to_ascii_lowercase(), user, host: pct_decode(&host), port_raw, path, query, fragment })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_all_parts() {
        let u = parse("vless://uuid@1.2.3.4:443/p?security=reality&sni=a.com&x=%2F#%E8%8A%82%E7%82%B9").unwrap();
        assert_eq!(u.scheme, "vless");
        assert_eq!(u.user.as_deref(), Some("uuid"));
        assert_eq!((u.host.as_str(), u.port()), ("1.2.3.4", Some(443)));
        assert_eq!(u.q("security"), Some("reality"));
        assert_eq!(u.q("x"), Some("/"));
        assert_eq!(u.fragment.as_deref(), Some("节点"));
    }

    #[test]
    fn ipv6_and_extended_port() {
        let u = parse("hy2://pw@[2001:db8::1]:443,20000-30000/?a=1").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port(), Some(443));
        assert_eq!(u.port_raw.as_deref(), Some("443,20000-30000"));
    }

    #[test]
    fn userinfo_with_at_sign_uses_last_at() {
        let u = parse("ss://a@b@host:1").unwrap();
        assert_eq!((u.user.as_deref(), u.host.as_str()), (Some("a@b"), "host"));
    }

    #[test]
    fn garbage_is_none_not_panic() {
        for s in ["", "://", "x", "a://[::1", "%", "a://%zz", "a://h:%"] {
            let _ = parse(s);
        }
        assert_eq!(pct_decode("%"), "%");
        assert_eq!(pct_decode("%4"), "%4");
        assert_eq!(pct_decode("%41"), "A");
    }
}
