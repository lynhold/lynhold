//! 分享链接：ss://（带插件）、vless://、trojan://、vmess://、hysteria2:// / hy2://、tuic://、anytls://、hysteria://、
//! snell://、socks5:// / socks://、wireguard://，以及识别得出但不支持的协议。

use super::url::{self, pct_decode, Url};
use super::{b64, clean_name, skip, v2, Item, ParsedNode};
use crate::model::{Protocol, Transport};

pub fn parse_lines(text: &str) -> Vec<Item> {
    text.lines().map(str::trim).filter(|l| l.contains("://")).map(parse_link).collect()
}

fn name_of(u: &Url, fallback: &str) -> String {
    let n = clean_name(u.fragment.as_deref().unwrap_or(""));
    if n.is_empty() {
        clean_name(fallback)
    } else {
        n
    }
}

pub fn parse_link(line: &str) -> Item {
    let scheme = line.split("://").next().unwrap_or("").to_ascii_lowercase();
    match scheme.as_str() {
        "ss" => ss(line),
        "vless" => vless(line),
        "hysteria2" | "hy2" => hysteria2(line),
        "wireguard" | "wg" => wireguard(line),
        // D13：不接入
        "ssr" => skip(&line_name(line), "protocol_not_supported"),
        "vmess" => vmess(line),
        "trojan" => trojan(line),
        "tuic" => tuic(line),
        "anytls" => anytls(line),
        "hysteria" => hysteria(line),
        "snell" => snell(line),
        // D121：SOCKS5 只做内层；HTTP 代理没有分享链接（导入框把 https:// 当订阅地址），SSH 也没有通行的写法
        "socks" | "socks5" | "socks5h" => socks(line),
        "socks4" | "socks4a" => skip(&line_name(line), "socks_version_unsupported"),
        // D137：AmneziaVPN 自己的格式（压缩的 JSON，里面还有别的协议）。在 AmneziaVPN 里导出 AmneziaWG 的配置文件
        "vpn" => skip(&line_name(line), "awg_vpn_link"),
        "http" | "https" | "naive+https" | "naive+quic" | "ssh" => {
            skip(&line_name(line), format!("protocol_unsupported:{scheme}"))
        }
        _ => skip(&line_name(line), "unknown_scheme"),
    }
}

/// 认不出的链接也要给个名字（fragment），没有 fragment 时只返回协议名，避免把链接里的凭据带进日志或预览
fn line_name(line: &str) -> String {
    if let Some((_, f)) = line.split_once('#') {
        let n = clean_name(&pct_decode(f));
        if !n.is_empty() {
            return n;
        }
    }
    let scheme = line.split_once("://").map_or("", |(s, _)| s.trim());
    if !scheme.is_empty()
        && scheme.len() <= 24
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        scheme.to_ascii_lowercase()
    } else {
        "?".into()
    }
}

/// vmess:// 是 base64 编码的 JSON（v2rayN 的第 2 版：add、port、id、aid、scy、net、type、host、path、tls、sni、alpn、
/// fp）。alterId > 0 的老式节点跳过（D43）。gRPC 的服务名在 path 里；WebSocket 的 host 可能是逗号分隔的几个，用第一个
fn vmess(line: &str) -> Item {
    let body = line.split_once("://").map_or("", |(_, b)| b);
    let body = body.split('#').next().unwrap_or("");
    let Some(v) = b64::decode_str(body).and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) else {
        return skip(&line_name(line), "invalid_link");
    };
    let st = |k: &str| -> Option<String> {
        match &v[k] {
            serde_json::Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    };
    let host = st("add").unwrap_or_default();
    let name = clean_name(&st("ps").unwrap_or_default());
    let name = if name.is_empty() { clean_name(&host) } else { name };
    let name = if name.is_empty() { "vmess".to_string() } else { name };
    if st("aid").and_then(|a| a.parse::<u64>().ok()).unwrap_or(0) > 0 {
        return skip(&name, "vmess_legacy_alterid");
    }
    let Some(port) = st("port").and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0) else {
        return skip(&name, "invalid_port");
    };
    let Some(uuid) = st("id") else { return skip(&name, "invalid_credentials") };
    let net = st("net").unwrap_or_default().to_ascii_lowercase();
    let grpc = net == "grpc";
    let ty = st("type");
    // TCP 的 HTTP 头伪装可以有几个 Host（D124），别的传输用第一个
    let tcp_http =
        matches!(net.as_str(), "" | "tcp" | "raw") && ty.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("http"));
    let ws_host = st("host").map(|h| if tcp_http { h } else { h.split(',').next().unwrap_or("").trim().to_string() });
    let path = st("path");
    // v2rayN 的写法（D124）：kcp 的 type 是头的类型、path 是 seed；xhttp 的 type 是 mode
    let kcp = matches!(net.as_str(), "kcp" | "mkcp");
    let xhttp = matches!(net.as_str(), "xhttp" | "splithttp");
    let x = v2::XrayOpts {
        mode: if xhttp { ty.clone() } else { None },
        seed: if kcp { path.clone() } else { None },
        ..Default::default()
    };
    let transport = match v2::transport_x(
        &net,
        if kcp { None } else { path.as_deref() },
        ws_host.as_deref(),
        if grpc { path.as_deref() } else { None },
        if xhttp { None } else { ty.as_deref() },
        None,
        &x,
    ) {
        Ok(t) => t,
        Err(r) => return skip(&name, r),
    };
    let tls = match st("tls").as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("none") | Some("false") => None,
        Some("tls") | Some("true") => Some(v2::tls(
            st("sni").as_deref(),
            &host,
            &transport,
            v2::alpn_list(st("alpn").as_deref()),
            st("fp").as_deref(),
            matches!(st("allowInsecure").as_deref(), Some("1" | "true")),
            None,
            None,
        )),
        Some(other) => return skip(&name, format!("security_unsupported:{}", v2::short(other))),
    };
    let mut protocol = Protocol::Vmess {
        uuid,
        security: st("scy").unwrap_or_else(|| "auto".into()).to_ascii_lowercase(),
        tls,
        transport,
    };
    if let Err(r) = v2::xray_finish(&mut protocol) {
        return skip(&name, r);
    }
    Ok(ParsedNode { name, host, port, protocol })
}

/// 分享链接里的传输（type、path、host、serviceName、headerType；Xray 的 mode、extra、seed、fm，D124）
fn link_transport(u: &Url) -> Result<Transport, String> {
    let json = |k: &str, bad: &str| -> Result<Option<serde_json::Value>, String> {
        match u.q(k).map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) => serde_json::from_str(v).map(Some).map_err(|_| bad.to_string()),
        }
    };
    let x = v2::XrayOpts {
        mode: u.q("mode").map(str::to_string),
        extra: json("extra", "xhttp_option_invalid")?,
        seed: u.q("seed").map(str::to_string),
        finalmask: json("fm", "kcp_mask_invalid")?,
        ..Default::default()
    };
    v2::transport_x(
        u.q("type").unwrap_or("tcp"),
        u.q("path"),
        u.q("host"),
        u.q("serviceName").or(u.q("servicename")),
        u.q("headerType"),
        None,
        &x,
    )
}

/// 分享链接里的 ECH（D117，`ech` 参数）：值是 ECHConfigList 时用它；其余写法只表示开 ECH，配置导入时经隧道查
/// （Xray 的"域名+DNS 服务器"写法取域名做查询的名字，DNS 服务器一律不用）
fn link_ech(u: &Url) -> Option<crate::model::Ech> {
    let v = u.q("ech").map(str::trim).filter(|v| !v.is_empty())?;
    // 查询串里的 '+' 解成了空格：base64 和"域名+DNS 服务器"里都没有空格，换回来
    Some(match crate::ech::link_value(&v.replace(' ', "+")) {
        crate::ech::LinkValue::Config(b) => v2::ech(Some(&b), None),
        crate::ech::LinkValue::Query(name) => v2::ech(None, name.as_deref()),
    })
}

/// 分享链接里的 TLS（sni、alpn、fp、allowInsecure 或 insecure、ech；Xray 的 pcs、vcn，D124）
fn link_tls(u: &Url, t: &Transport) -> Result<crate::model::Tls, String> {
    let mut tls = v2::tls(
        u.q("sni").or(u.q("peer")).or(u.q("servername")),
        &u.host,
        t,
        v2::alpn_list(u.q("alpn")),
        u.q("fp"),
        matches!(u.q("allowInsecure").or(u.q("insecure")), Some("1" | "true")),
        None,
        link_ech(u),
    );
    for h in v2::alpn_list(u.q("pcs")) {
        tls.cert_sha256.push(crate::xray::cert_sha256(&h).ok_or("cert_sha256_invalid")?);
    }
    tls.verify_names = v2::alpn_list(u.q("vcn")).into_iter().map(|n| n.to_ascii_lowercase()).collect();
    Ok(tls)
}

/// trojan://password@host:port?security=tls&sni=..&type=ws&path=..&host=..&alpn=..&fp=..#name。一定带 TLS（D116）
fn trojan(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let security = u.q("security").unwrap_or("tls");
    if security != "tls" {
        return skip(&name, format!("trojan_security_unsupported:{}", v2::short(security)));
    }
    let transport = match link_transport(&u) {
        Ok(t) => t,
        Err(r) => return skip(&name, r),
    };
    let port = need_port(&u, &name)?;
    let Some(password) = u.user.as_deref().map(pct_decode).filter(|p| !p.is_empty()) else {
        return skip(&name, "invalid_credentials");
    };
    let tls = match link_tls(&u, &transport) {
        Ok(t) => t,
        Err(r) => return skip(&name, r),
    };
    let mut protocol = Protocol::Trojan { password, tls, transport };
    if let Err(r) = v2::xray_finish(&mut protocol) {
        return skip(&name, r);
    }
    Ok(ParsedNode { name, host: u.host.clone(), port, protocol })
}

fn need_port(u: &Url, name: &str) -> Result<u16, super::Skipped> {
    u.port().ok_or(super::Skipped { name: name.to_string(), reason: "invalid_port".into() })
}

/// ss://
/// - SIP002：ss://BASE64URL(method:password)@host:port/?plugin=...#name（2022 方法常把 userinfo 写成百分号编码的明文）
/// - 老格式：ss://BASE64(method:password@host:port)#name
fn ss(line: &str) -> Item {
    let Some((_, rest)) = line.split_once("://") else { return skip(&line_name(line), "invalid_link") };
    let (body, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest, None),
    };
    let candidate = if body.contains('@') {
        line.to_string()
    } else {
        // 老格式：整个 authority 是 base64
        let (enc, tail) = match body.find(['/', '?']) {
            Some(i) => (&body[..i], &body[i..]),
            None => (body, ""),
        };
        let Some(dec) = b64::decode_str(enc) else { return skip(&line_name(line), "invalid_link") };
        format!("ss://{dec}{tail}{}", frag.map(|f| format!("#{f}")).unwrap_or_default())
    };
    let Some(u) = url::parse(&candidate) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    // 插件（D120）：`plugin=名字;参数`。认不出的插件跳过并写明名字
    let extra = match u.q("plugin").map(super::plugin::from_link).transpose() {
        Ok(e) => e,
        Err(r) => return skip(&name, r),
    };
    let user = u.user.as_deref().unwrap_or("");
    let decoded = pct_decode(user);
    let creds = if decoded.contains(':') { Some(decoded) } else { b64::decode_str(user) };
    let Some((method, password)) = creds.as_deref().and_then(|c| c.split_once(':')) else {
        return skip(&name, "invalid_credentials");
    };
    let port = need_port(&u, &name)?;
    let mut protocol = Protocol::shadowsocks(method.to_ascii_lowercase(), password.to_string());
    if let Protocol::Shadowsocks { plugin, shadow_tls, .. } = &mut protocol {
        match extra {
            Some(super::plugin::Extra::Plugin(p)) => *plugin = Some(p),
            Some(super::plugin::Extra::ShadowTls(t)) => *shadow_tls = Some(t),
            None => {}
        }
    }
    Ok(ParsedNode { name, host: u.host.clone(), port, protocol })
}

fn insecure_q(u: &Url) -> bool {
    matches!(u.q("insecure").or(u.q("allowInsecure")).or(u.q("allow_insecure")), Some("1" | "true"))
}

/// tuic://uuid:password@host:port?sni=..&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#name
/// （D120）。只接 v5：没有口令的（v4 的 token）跳过
fn tuic(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    // QUIC 上的 ECH 引擎不支持（D117）：照常连会把真正的域名明文发出去
    if link_ech(&u).is_some() {
        return skip(&name, "ech_unsupported");
    }
    let user = u.user.as_deref().map(pct_decode).unwrap_or_default();
    let Some((uuid, password)) = user.split_once(':').filter(|(a, b)| !a.is_empty() && !b.is_empty()) else {
        return skip(&name, if u.q("token").is_some() { "tuic_v4_unsupported" } else { "invalid_credentials" });
    };
    Ok(ParsedNode {
        name,
        host: u.host.clone(),
        port,
        protocol: Protocol::Tuic {
            uuid: uuid.to_string(),
            password: password.to_string(),
            server_name: u.q("sni").or(u.q("peer")).unwrap_or(&u.host).to_string(),
            alpn: v2::alpn_list(u.q("alpn")),
            congestion_control: u
                .q("congestion_control")
                .or(u.q("congestion-control"))
                .unwrap_or("cubic")
                .to_ascii_lowercase(),
            udp_relay_mode: u.q("udp_relay_mode").or(u.q("udp-relay-mode")).unwrap_or("native").to_ascii_lowercase(),
            certificate: None,
            insecure: insecure_q(&u),
        },
    })
}

/// anytls://password@host:port?sni=..&fp=..&alpn=..&insecure=1#name（D120）：TLS 和 Trojan 一样
fn anytls(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    let Some(password) = u.user.as_deref().map(pct_decode).filter(|p| !p.is_empty()) else {
        return skip(&name, "invalid_credentials");
    };
    let tls = match link_tls(&u, &Transport::Tcp) {
        Ok(t) => t,
        Err(r) => return skip(&name, r),
    };
    let mut protocol = Protocol::Anytls { password, tls };
    if let Err(r) = v2::xray_finish(&mut protocol) {
        return skip(&name, r);
    }
    Ok(ParsedNode { name, host: u.host.clone(), port, protocol })
}

/// hysteria://host:port?protocol=udp&auth=..&peer=..&insecure=1&upmbps=..&downmbps=..&alpn=..&obfs=xplus&obfsParam=..
/// &mport=..#name（D120，Hysteria v1）。只接 UDP 的
fn hysteria(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    if let Some(p) = u.q("protocol").filter(|p| !p.eq_ignore_ascii_case("udp")) {
        return skip(&name, format!("hy1_protocol_unsupported:{}", v2::short(p)));
    }
    if link_ech(&u).is_some() {
        return skip(&name, "ech_unsupported");
    }
    let bw = |k: &str, d: u32| u.q(k).and_then(super::plugin::mbps_str).unwrap_or(d);
    let hop = u
        .q("mport")
        .and_then(|r| hop_range(r.split(',').next().unwrap_or("")))
        .or_else(|| u.port_raw.as_deref().and_then(|p| p.split(',').nth(1)).and_then(hop_range));
    Ok(ParsedNode {
        name,
        host: u.host.clone(),
        port,
        protocol: Protocol::Hysteria {
            auth: u.q("auth").or(u.q("auth_str")).unwrap_or("").to_string(),
            server_name: u.q("peer").or(u.q("sni")).unwrap_or(&u.host).to_string(),
            alpn: v2::alpn_list(u.q("alpn")),
            obfs: u.q("obfsParam").or(u.q("obfs-password")).map(str::to_string),
            up_mbps: bw("upmbps", 10),
            down_mbps: bw("downmbps", 50),
            hop_ports: hop,
            certificate: None,
            insecure: insecure_q(&u),
        },
    })
}

/// snell://psk@host:port?version=4&obfs=http&obfs-host=..#name（D120）。版本 5 按 4 连（v5 的服务端接受 v4 客户端）
fn snell(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    let Some(psk) = u.user.as_deref().map(pct_decode).filter(|p| !p.is_empty()).or(u.q("psk").map(str::to_string))
    else {
        return skip(&name, "invalid_credentials");
    };
    snell_node(name, u.host.clone(), port, psk, u.q("version"), u.q("obfs"), u.q("obfs-host"), u.q("mode"))
}

/// socks5://[用户名:密码@]主机:端口#名字（D121）。socks:// 是 v2rayN 的写法，账号可能整个是 base64 的"用户名:密码"
fn socks(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    let account = u.user.as_deref().filter(|a| !a.is_empty()).map(|a| match a.split_once(':') {
        Some((user, pass)) => Some((pct_decode(user), pct_decode(pass))),
        None => b64::decode_str(&pct_decode(a)).and_then(|d| d.split_once(':').map(|(x, y)| (x.into(), y.into()))),
    });
    let (username, password) = match account {
        None => (None, None),
        Some(Some((user, pass))) if !user.is_empty() => (Some(user), Some(pass)),
        Some(_) => return skip(&name, "invalid_credentials"),
    };
    Ok(ParsedNode { name, host: u.host.clone(), port, protocol: Protocol::Socks { username, password } })
}

/// Snell 节点（分享链接、Clash、sing-box 共用）：版本 4、5（按 4）、6；v4 的混淆、v6 的模式
#[allow(clippy::too_many_arguments)]
pub(super) fn snell_node(
    name: String,
    host: String,
    port: u16,
    psk: String,
    version: Option<&str>,
    obfs: Option<&str>,
    obfs_host: Option<&str>,
    mode: Option<&str>,
) -> Item {
    let version = match version.map(str::trim).unwrap_or("") {
        "4" | "5" => 4,
        "6" => 6,
        other => {
            return skip(
                &name,
                format!("snell_version_unsupported:{}", v2::short(if other.is_empty() { "?" } else { other })),
            )
        }
    };
    let lower = |o: Option<&str>| o.map(str::trim).filter(|o| !o.is_empty()).map(str::to_ascii_lowercase);
    let protocol = if version == 4 {
        let obfs = lower(obfs).filter(|o| o != "none");
        Protocol::Snell { version, psk, obfs_host: obfs.as_ref().and(obfs_host).map(str::to_string), obfs, mode: None }
    } else {
        Protocol::Snell { version, psk, obfs: None, obfs_host: None, mode: lower(mode) }
    };
    Ok(ParsedNode { name, host, port, protocol })
}

/// vless://uuid@host:port?security=reality|tls|none&pbk=..&sid=..&sni=..&fp=..&flow=..&type=tcp|ws|grpc|httpupgrade#name
fn vless(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let security = u.q("security").unwrap_or("none");
    // VLESS Encryption 交给 Xray（D124）
    let encryption = match u.q("encryption").map(str::trim).filter(|e| !e.is_empty() && *e != "none") {
        None => None,
        Some(e) if crate::xray::vless_encryption_ok(e) => Some(e.to_string()),
        Some(_) => return skip(&name, "vless_encryption_invalid"),
    };
    // REALITY 和 ECH 不能同时开（引擎拒绝这样的配置，D117）
    if security == "reality" && link_ech(&u).is_some() {
        return skip(&name, "reality_ech_conflict");
    }
    let transport = match link_transport(&u) {
        Ok(t) => t,
        Err(r) => return skip(&name, r),
    };
    let port = need_port(&u, &name)?;
    let Some(uuid) = u.user.as_deref().map(pct_decode).filter(|p| !p.is_empty()) else {
        return skip(&name, "invalid_credentials");
    };
    let flow = u.q("flow").map(str::to_string);
    let protocol = match security {
        "reality" => {
            if !matches!(transport, Transport::Tcp | Transport::Grpc { .. } | Transport::Xhttp { .. }) {
                return skip(&name, format!("transport_unsupported:{}", transport.kind()));
            }
            let Some(pbk) = u.q("pbk") else { return skip(&name, "invalid_credentials") };
            Protocol::VlessReality {
                uuid,
                flow,
                server_name: u.q("sni").or(u.q("servername")).unwrap_or(&u.host).to_string(),
                public_key: pbk.to_string(),
                short_id: u.q("sid").unwrap_or("").to_string(),
                fingerprint: v2::fingerprint(u.q("fp")),
                transport,
                encryption,
                spider_x: u.q("spx").map(str::to_string),
                mldsa65_verify: u.q("pqv").map(str::trim).filter(|v| !v.is_empty()).map(str::to_string),
            }
        }
        "tls" => {
            let tls = match link_tls(&u, &transport) {
                Ok(t) => Some(t),
                Err(r) => return skip(&name, r),
            };
            Protocol::Vless { uuid, flow, tls, transport, encryption }
        }
        "none" => Protocol::Vless { uuid, flow, tls: None, transport, encryption },
        other => return skip(&name, format!("vless_security_unsupported:{}", v2::short(other))),
    };
    let mut protocol = protocol;
    if let Err(r) = v2::xray_finish(&mut protocol) {
        return skip(&name, r);
    }
    Ok(ParsedNode { name, host: u.host.clone(), port, protocol })
}

/// "20000-30000" 或 "20000:30000" -> "20000:30000"
fn hop_range(s: &str) -> Option<String> {
    let (a, b) = s.split_once(['-', ':'])?;
    let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a > 0 && a <= b).then(|| format!("{a}:{b}"))
}

/// hysteria2://password@host:port/?sni=..&obfs=salamander&obfs-password=..&insecure=1&mport=20000-30000#name
/// 端口也可能写成 "443,20000-30000"
fn hysteria2(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    let hop = u
        .q("mport")
        .or(u.q("ports"))
        .and_then(|r| hop_range(r.split(',').next().unwrap_or("")))
        .or_else(|| u.port_raw.as_deref().and_then(|p| p.split(',').nth(1)).and_then(hop_range));
    let Some(password) = u.user.as_deref().map(pct_decode).filter(|p| !p.is_empty()) else {
        return skip(&name, "invalid_credentials");
    };
    // Hysteria2（QUIC）的 ECH 引擎不支持（D117）：照常连会把真正的域名明文发出去
    if link_ech(&u).is_some() {
        return skip(&name, "ech_unsupported");
    }
    let obfs = u.q("obfs");
    if obfs.is_some_and(|o| o != "salamander") {
        return skip(&name, format!("hy2_obfs_unsupported:{}", obfs.unwrap_or("")));
    }
    Ok(ParsedNode {
        name,
        host: u.host.clone(),
        port,
        protocol: Protocol::Hysteria2 {
            password,
            server_name: u.q("sni").unwrap_or(&u.host).to_string(),
            obfs_password: obfs.and(u.q("obfs-password")).map(str::to_string),
            hop_ports: hop,
            certificate: None,
            insecure: matches!(u.q("insecure").or(u.q("allowInsecure")), Some("1" | "true")),
        },
    })
}

/// wireguard://私钥@host:port?publickey=..&address=10.0.0.2/32,fd00::2/128&presharedkey=..&mtu=..#name
fn wireguard(line: &str) -> Item {
    let Some(u) = url::parse(line) else { return skip(&line_name(line), "invalid_link") };
    let name = name_of(&u, &u.host);
    let port = need_port(&u, &name)?;
    let (Some(private_key), Some(peer)) =
        (u.user.as_deref().map(pct_decode), u.q("publickey").or(u.q("public_key")).or(u.q("peer")))
    else {
        return skip(&name, "invalid_credentials");
    };
    let local_address: Vec<String> = u
        .q("address")
        .or(u.q("ip"))
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| {
            if a.contains('/') {
                a.to_string()
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .collect();
    if local_address.is_empty() {
        return skip(&name, "wg_no_local_address");
    }
    Ok(ParsedNode {
        name,
        host: u.host.clone(),
        port,
        protocol: Protocol::Wireguard {
            private_key,
            peer_public_key: peer.to_string(),
            pre_shared_key: u.q("presharedkey").or(u.q("pre_shared_key")).map(str::to_string),
            local_address,
            mtu: u.q("mtu").and_then(|m| m.parse().ok()),
            awg: None,
        },
    })
}
