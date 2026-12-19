//! Trojan、VMess、VLESS 共用的 TLS 和传输（D116）：三种导入格式（分享链接、Clash、sing-box）各自读出原始的值，
//! 这里统一换成模型里的 `Tls`、`Transport`，认不出的给出跳过的原因。

use crate::model::{Ech, Protocol, Tls, Transport};
use serde_json::Value;
use std::collections::BTreeMap;

/// 传输。`net`：tcp、raw、ws、grpc、httpupgrade（大小写不论）；`tcp_header`：TCP 的头伪装类型（只认没有或 none）；
/// `early_data`：格式里单独写的早期数据字节数（Clash 的 max-early-data、sing-box 的 max_early_data），没有时看路径里
/// Xray 写法的 `?ed=2048`
pub fn transport(
    net: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
    tcp_header: Option<&str>,
    early_data: Option<u32>,
) -> Result<Transport, String> {
    transport_x(net, path, host, service_name, tcp_header, early_data, &XrayOpts::default())
}

/// Xray 才有的传输选项（D124），各格式读出的原始值
#[derive(Default, Debug)]
pub struct XrayOpts {
    /// XHTTP 的 mode
    pub mode: Option<String>,
    /// XHTTP 的其余选项（JSON 对象，键是 Xray 的字段名）
    pub extra: Option<Value>,
    /// mKCP 旧写法的 seed
    pub seed: Option<String>,
    /// Xray v26 的 finalmask（JSON）
    pub finalmask: Option<Value>,
    pub mtu: Option<u32>,
    pub tti: Option<u32>,
    pub uplink_capacity: Option<u32>,
    pub downlink_capacity: Option<u32>,
    pub congestion: bool,
}

/// 传输，带上 Xray 才有的选项（D124）：`net` 另外认 xhttp（splithttp）、kcp（mkcp）；`tcp_header` 是 http 时是
/// TCP 的 HTTP 头伪装，`path`、`host` 是逗号分隔的几个；net 是 kcp 时 `tcp_header` 是 mKCP 旧写法的头的类型
pub fn transport_x(
    net: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
    tcp_header: Option<&str>,
    early_data: Option<u32>,
    x: &XrayOpts,
) -> Result<Transport, String> {
    let t = transport_inner(net, path, host, service_name, tcp_header, early_data, x)?;
    // finalmask 只接 mKCP 的（D124）：别的传输上的伪装要服务端配合，照常连会连不上
    let fm_set = x.finalmask.as_ref().is_some_and(|f| match f.as_object() {
        Some(o) => o.values().any(|v| !(v.is_null() || v.as_array().is_some_and(Vec::is_empty))),
        None => true,
    });
    if fm_set && !matches!(t, Transport::Kcp { .. }) {
        return Err("finalmask_unsupported".into());
    }
    Ok(t)
}

fn transport_inner(
    net: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
    tcp_header: Option<&str>,
    early_data: Option<u32>,
    x: &XrayOpts,
) -> Result<Transport, String> {
    let host = host.map(str::trim).filter(|h| !h.is_empty()).map(str::to_string);
    match net.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => match tcp_header.map(|h| h.trim().to_ascii_lowercase()).as_deref().unwrap_or("") {
            "" | "none" => Ok(Transport::Tcp),
            "http" => Ok(Transport::TcpHttp {
                path: list(path.unwrap_or("")).iter().map(|p| norm_path(p)).collect(),
                host: list(host.as_deref().unwrap_or("")),
            }),
            h => Err(format!("tcp_header_unsupported:{}", short(h))),
        },
        "xhttp" | "splithttp" => xhttp(path, host, x),
        "kcp" | "mkcp" => {
            let masks = match &x.finalmask {
                Some(fm) => crate::xray::kcp_masks_from_finalmask(fm)?,
                None => crate::xray::kcp_masks_from_legacy(tcp_header, x.seed.as_deref())?,
            };
            Ok(Transport::Kcp {
                masks,
                mtu: x.mtu,
                tti: x.tti,
                uplink_capacity: x.uplink_capacity,
                downlink_capacity: x.downlink_capacity,
                congestion: x.congestion,
            })
        }
        "ws" | "websocket" => {
            let (path, ed) = split_ed(path.unwrap_or(""));
            Ok(Transport::Ws { path, host, early_data: early_data.filter(|n| *n > 0).or(ed) })
        }
        "grpc" | "gun" => Ok(Transport::Grpc { service_name: service_name.unwrap_or("").trim().to_string() }),
        "httpupgrade" => Ok(Transport::Httpupgrade { path: norm_path(path.unwrap_or("")), host }),
        other => Err(format!("transport_unsupported:{}", short(other))),
    }
}

/// XHTTP（D124）。`extra` 里也可能有 path、host、mode（Xray 链接的写法把它们放在外面，有的生成器也放进去）：
/// 外面没给时用。请求头里的 Host 挪到 `host`；只给服务端用的选项去掉；上下行分开（downloadSettings）跳过；
/// 认不出的选项跳过，原因里带上名字
fn xhttp(path: Option<&str>, mut host: Option<String>, x: &XrayOpts) -> Result<Transport, String> {
    let mut path = path.map(str::to_string);
    let mut mode = x.mode.clone();
    let mut extra = BTreeMap::new();
    if let Some(e) = &x.extra {
        let Some(o) = e.as_object() else { return Err("xhttp_option_invalid".into()) };
        let text = |v: &Value| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        for (k, v) in o {
            match k.as_str() {
                "path" => path = path.or(text(v)),
                "host" => host = host.or(text(v)),
                "mode" => mode = mode.or(text(v)),
                "downloadSettings" => return Err("xhttp_download_split_unsupported".into()),
                k if crate::xray::XHTTP_SERVER_ONLY.contains(&k) => {}
                "headers" => {
                    let mut h = v.clone();
                    if let Some(o) = h.as_object_mut() {
                        let hosts: Vec<String> = o.keys().filter(|k| k.eq_ignore_ascii_case("host")).cloned().collect();
                        for k in hosts {
                            let hv = o.remove(&k);
                            host = host.or(hv.as_ref().and_then(text));
                        }
                        if o.is_empty() {
                            continue;
                        }
                    }
                    if !crate::xray::xhttp_extra_ok("headers", &h) {
                        return Err("xhttp_option_unsupported:headers".into());
                    }
                    extra.insert(k.clone(), h);
                }
                _ if crate::xray::xhttp_extra_ok(k, v) => {
                    extra.insert(k.clone(), v.clone());
                }
                _ => return Err(format!("xhttp_option_unsupported:{}", short(k))),
            }
        }
    }
    let mode = mode.map(|m| m.trim().to_ascii_lowercase()).filter(|m| !m.is_empty()).unwrap_or_else(|| "auto".into());
    if !crate::xray::XHTTP_MODES.contains(&mode.as_str()) {
        return Err(format!("xhttp_mode_unsupported:{}", short(&mode)));
    }
    if let Some(k) = crate::xray::xhttp_extra_conflict(&mode, &extra) {
        return Err(format!("xhttp_option_unsupported:{k}"));
    }
    Ok(Transport::Xhttp { path: norm_path(path.as_deref().unwrap_or("")), host, mode, extra })
}

/// 交给 Xray 的节点导入后的整理（D124）：指纹换成 Xray 认的（认不出的用 chrome，开 ECH 时只留 chrome、firefox）；
/// 不校验证书的，有证书哈希时按哈希校验、不再用 insecure，没有的跳过（`xray_tls_insecure`，Xray 拒绝 allowInsecure）。
/// 不带 TLS、Encryption 的 VLESS 跳过（`xray_plaintext`，Xray 拒绝）。不交给 Xray 的节点去掉只有 Xray 用的字段
/// （pcs、vcn、spx、pqv）
pub fn xray_finish(p: &mut Protocol) -> Result<(), String> {
    use crate::xray::{ECH_FINGERPRINTS, FINGERPRINTS};
    let xray = p.xray();
    // 不带 TLS、Encryption 的 VLESS：Xray 拒绝（check_xray 的 xray_plaintext）
    if xray && matches!(p, Protocol::Vless { tls: None, encryption: None, .. }) {
        return Err("xray_plaintext".into());
    }
    if let Protocol::VlessReality { fingerprint, spider_x, mldsa65_verify, .. } = p {
        if !xray {
            *spider_x = None;
            *mldsa65_verify = None;
        } else if !FINGERPRINTS.contains(&fingerprint.as_str()) {
            *fingerprint = "chrome".into();
        }
    }
    if let Some(t) = p.tls_mut() {
        if !xray {
            t.cert_sha256.clear();
            t.verify_names.clear();
            return Ok(());
        }
        let ok = if t.ech.is_some() { ECH_FINGERPRINTS } else { FINGERPRINTS };
        if !ok.contains(&t.fingerprint.as_str()) {
            t.fingerprint = "chrome".into();
        }
        if t.insecure {
            if t.cert_sha256.is_empty() {
                return Err("xray_tls_insecure".into());
            }
            t.insecure = false;
        }
    }
    Ok(())
}

/// 逗号分隔的几个值，去掉空的
fn list(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|a| !a.is_empty()).map(str::to_string).collect()
}

/// TLS。SNI 没给时用节点的域名（`node_host` 不是 IP 时），再没有就用 WebSocket、HTTPUpgrade 的 Host（D116）；
/// 指纹没给时用 chrome（S1）。开着 ECH 时指纹不是能和 ECH 一起用的那几种的，改用 chrome（D117）
#[allow(clippy::too_many_arguments)]
pub fn tls(
    sni: Option<&str>,
    node_host: &str,
    transport: &Transport,
    alpn: Vec<String>,
    fingerprint: Option<&str>,
    insecure: bool,
    certificate: Option<String>,
    ech: Option<Ech>,
) -> Tls {
    let sni = sni.map(str::trim).filter(|s| !s.is_empty());
    // 没写 SNI 时先用 WebSocket、HTTPUpgrade 的 Host（经 CDN 的节点，地址常是"优选"的域名或 IP，证书是 Host 的；
    // v2rayN、mihomo 也这样），再用节点的地址：域名，或者 IP（不发 SNI，按证书里的 IP 校验）
    let host = Some(node_host).filter(|h| !h.is_empty());
    let server_name = sni.or(transport.host()).or(host).unwrap_or("").to_string();
    let mut fingerprint = self::fingerprint(fingerprint);
    if ech.is_some() && !crate::model::ECH_FINGERPRINTS.contains(&fingerprint.as_str()) {
        fingerprint = "chrome".into();
    }
    let alpn = alpn.into_iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
    Tls { server_name, alpn, fingerprint, insecure, certificate, ech, cert_sha256: vec![], verify_names: vec![] }
}

/// ECH（D117）：给了配置的统一成标准 base64；没给的配置留空，导入时经隧道查。查询用的名字只留合法的域名
pub fn ech(config: Option<&[u8]>, query_name: Option<&str>) -> Ech {
    let query_name = query_name
        .map(|q| q.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|q| crate::ech::valid_public_name(q));
    Ech { config: config.map(crate::ech::normalize).unwrap_or_default(), query_name }
}

/// uTLS 指纹（D116）：隧道程序认的按原样（小写），没写或认不出的用 chrome。uTLS 照样开着，只是换成最常见的指纹
pub fn fingerprint(fp: Option<&str>) -> String {
    let f = fp.map(|f| f.trim().to_ascii_lowercase()).unwrap_or_default();
    if crate::model::UTLS_FINGERPRINTS.contains(&f.as_str()) {
        f
    } else {
        "chrome".into()
    }
}

/// 逗号分隔的 ALPN（分享链接的写法）
pub fn alpn_list(s: Option<&str>) -> Vec<String> {
    s.map(|s| s.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect()).unwrap_or_default()
}

/// 路径以 / 开头
fn norm_path(p: &str) -> String {
    let p = p.trim();
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

/// 路径里 Xray 写法的早期数据：`/ws?ed=2048` -> ("/ws", Some(2048))。别的参数留在路径里
fn split_ed(path: &str) -> (String, Option<u32>) {
    let path = norm_path(path);
    let Some((base, query)) = path.split_once('?') else { return (path, None) };
    let mut ed = None;
    let rest: Vec<&str> = query
        .split('&')
        .filter(|kv| match kv.strip_prefix("ed=") {
            Some(n) => {
                ed = n.parse::<u32>().ok().filter(|n| *n > 0);
                false
            }
            None => !kv.is_empty(),
        })
        .collect();
    if rest.is_empty() {
        (base.to_string(), ed)
    } else {
        (format!("{base}?{}", rest.join("&")), ed)
    }
}

/// 写进跳过原因里的外来值：只留 24 个以内的字母、数字和 -_.，别的换成 ?
pub fn short(s: &str) -> String {
    s.chars().take(24).map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '?' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_data_comes_out_of_the_path() {
        assert_eq!(split_ed("/ws?ed=2048"), ("/ws".into(), Some(2048)));
        assert_eq!(split_ed("ws?a=1&ed=2560&b=2"), ("/ws?a=1&b=2".into(), Some(2560)));
        assert_eq!(split_ed("/ws"), ("/ws".into(), None));
        assert_eq!(split_ed(""), ("/".into(), None));
        assert_eq!(split_ed("/ws?ed=x"), ("/ws".into(), None));
        let t = transport("ws", Some("/a?ed=2048"), Some(" cdn.example "), None, None, Some(4096)).unwrap();
        assert_eq!(t, Transport::Ws { path: "/a".into(), host: Some("cdn.example".into()), early_data: Some(4096) });
    }

    #[test]
    fn unsupported_transports_name_themselves() {
        assert_eq!(transport("h2", None, None, None, None, None), Err("transport_unsupported:h2".into()));
        assert_eq!(transport("quic", None, None, None, None, None), Err("transport_unsupported:quic".into()));
        assert_eq!(transport("tcp", None, None, None, Some("dns"), None), Err("tcp_header_unsupported:dns".into()));
        assert_eq!(transport("k c\np", None, None, None, None, None), Err("transport_unsupported:k?c?p".into()));
        assert_eq!(transport("TCP", None, None, None, Some("none"), None), Ok(Transport::Tcp));
        assert_eq!(
            transport("grpc", None, None, Some(" svc "), None, None),
            Ok(Transport::Grpc { service_name: "svc".into() })
        );
    }

    #[test]
    fn sni_falls_back_to_the_host_header_then_the_address() {
        let ws = Transport::Ws { path: "/".into(), host: Some("cdn.example".into()), early_data: None };
        assert_eq!(
            tls(Some("sni.example"), "a.example", &ws, vec![], None, false, None, None).server_name,
            "sni.example"
        );
        assert_eq!(tls(None, "a.example", &ws, vec![], None, false, None, None).server_name, "cdn.example");
        assert_eq!(tls(Some(""), "198.51.100.1", &ws, vec![], None, false, None, None).server_name, "cdn.example");
        assert_eq!(tls(None, "a.example", &Transport::Tcp, vec![], None, false, None, None).server_name, "a.example");
        assert_eq!(
            tls(None, "198.51.100.1", &Transport::Tcp, vec![], None, false, None, None).server_name,
            "198.51.100.1"
        );
        let t = tls(
            None,
            "a.example",
            &Transport::Tcp,
            alpn_list(Some("h2, http/1.1,")),
            Some("Firefox"),
            true,
            None,
            None,
        );
        assert_eq!(
            (t.alpn, t.fingerprint.as_str(), t.insecure),
            (vec!["h2".into(), "http/1.1".into()], "firefox", true)
        );
        // 指纹：认不出的、没写的用 chrome
        assert_eq!(fingerprint(Some("randomizednoalpn")), "chrome");
        assert_eq!(fingerprint(Some(" iOS ")), "ios");
        assert_eq!(fingerprint(None), "chrome");
    }

    /// D117：开着 ECH 时只留能和 ECH 一起用的指纹，其余改用 chrome；查询的名字只留合法的域名
    #[test]
    fn ech_keeps_only_fingerprints_that_work_with_it() {
        let on = |fp: &str| {
            tls(None, "a.example", &Transport::Tcp, vec![], Some(fp), false, None, Some(ech(None, None))).fingerprint
        };
        assert_eq!(on("firefox"), "firefox");
        assert_eq!(on("chrome_pq"), "chrome_pq");
        for fp in ["safari", "ios", "edge", "random", "randomized", "360"] {
            assert_eq!(on(fp), "chrome", "{fp}");
        }
        let off = tls(None, "a.example", &Transport::Tcp, vec![], Some("safari"), false, None, None);
        assert_eq!(off.fingerprint, "safari");
        assert_eq!(ech(None, Some(" Q.Example. ")).query_name.as_deref(), Some("q.example"));
        assert_eq!(ech(None, Some("1.2.3.4")).query_name, None);
        assert_eq!(ech(Some(&[0, 0]), None).config, "AAA=");
    }
}
