//! Clash YAML、sing-box JSON、SIP008、WireGuard .conf。

use super::{b64, clean_name, skip, v2, Item, ParsedNode};
use crate::model::{AwgParams, Protocol, Tls, Transport};
use serde_json::{Map, Value};

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn port_of(v: &Value, k: &str) -> Option<u16> {
    match v.get(k)? {
        Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Value::String(t) => t.trim().parse().ok(),
        _ => None,
    }
    .filter(|p| *p > 0)
}

fn truthy(v: &Value, k: &str) -> bool {
    matches!(v.get(k), Some(Value::Bool(true))) || matches!(s(v, k), Some("true" | "1"))
}

/// 字符串或字符串列表（ALPN 两种写法都有）
fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => v2::alpn_list(Some(s)),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// 早期数据只认 Xray 的写法：经 Sec-WebSocket-Protocol 头发（D116）。别的写法不发早期数据，服务端照样接受
fn early_data(max: Option<&Value>, header: Option<&str>) -> Option<u32> {
    let n = max.and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok())?;
    header.is_some_and(|h| h.eq_ignore_ascii_case("Sec-WebSocket-Protocol")).then_some(n)
}

/// mihomo 的选项名（kebab-case）换成 Xray 的字段名（camelCase）：x-padding-bytes -> xPaddingBytes，
/// no-grpc-header -> noGRPCHeader，uplink-http-method -> uplinkHTTPMethod
fn xray_key(k: &str) -> String {
    let mut out = String::new();
    for (i, w) in k.split('-').enumerate() {
        if i == 0 {
            out.push_str(w);
        } else if matches!(w, "grpc" | "http" | "sse") {
            out.push_str(&w.to_ascii_uppercase());
        } else {
            let mut c = w.chars();
            if let Some(f) = c.next() {
                out.push(f.to_ascii_uppercase());
                out.push_str(c.as_str());
            }
        }
    }
    out
}

/// Clash 的 `xhttp-opts`（mihomo v1.19.35，D124）：path、host、mode 单独取，其余换成 Xray 的字段名交给 XHTTP 的
/// 校验；`reuse-settings` 是 Xray 的 xmux。max-receive-buffer-per-stream 是 mihomo 自己的缓冲，不用
fn clash_xhttp(p: &Value) -> Result<Transport, String> {
    let o = p.get("xhttp-opts").unwrap_or(&Value::Null);
    let mut extra = Map::new();
    if let Some(m) = o.as_object() {
        for (k, v) in m {
            match k.as_str() {
                "path" | "host" | "mode" | "max-receive-buffer-per-stream" => {}
                "reuse-settings" => {
                    let mut x = Map::new();
                    for (k, v) in v.as_object().into_iter().flatten() {
                        x.insert(xray_key(k), v.clone());
                    }
                    extra.insert("xmux".into(), Value::Object(x));
                }
                _ => {
                    extra.insert(xray_key(k), v.clone());
                }
            }
        }
    }
    let x = v2::XrayOpts {
        mode: s(o, "mode").map(str::to_string),
        extra: (!extra.is_empty()).then_some(Value::Object(extra)),
        ..Default::default()
    };
    v2::transport_x("xhttp", s(o, "path"), s(o, "host"), None, None, None, &x)
}

/// Clash 的 `mkcp-opts`（mihomo 只给 VMess，D124）：header、seed 是旧写法，mtu、tti、uplink-capacity、
/// downlink-capacity、congestion 照写；read-buffer、write-buffer 是本机的缓冲，不用
fn clash_kcp(p: &Value) -> Result<Transport, String> {
    let o = p.get("mkcp-opts").unwrap_or(&Value::Null);
    let n = |k: &str| o.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
    let x = v2::XrayOpts {
        seed: s(o, "seed").map(str::to_string),
        mtu: n("mtu"),
        tti: n("tti"),
        uplink_capacity: n("uplink-capacity"),
        downlink_capacity: n("downlink-capacity"),
        congestion: truthy(o, "congestion"),
        ..Default::default()
    };
    v2::transport_x("kcp", None, None, None, s(o, "header"), None, &x)
}

/// Clash 的 `network: http`（TCP 的 HTTP 头伪装，D124）：`http-opts` 的 path 是列表，headers.Host 是列表；
/// method 只接 GET（Xray 的默认），别的请求头不用（服务端不看）
fn clash_tcp_http(p: &Value) -> Result<Transport, String> {
    let o = p.get("http-opts").unwrap_or(&Value::Null);
    if s(o, "method").is_some_and(|m| !m.eq_ignore_ascii_case("GET")) {
        return Err("tcp_http_method_unsupported".into());
    }
    let hosts = o.get("headers").and_then(|h| h.get("Host").or(h.get("host")));
    let paths = str_list(o.get("path")).join(",");
    let hosts = str_list(hosts).join(",");
    v2::transport("tcp", Some(&paths), Some(&hosts), None, Some("http"), None)
}

/// Clash 的传输：network（tcp、ws、grpc；http 是 TCP 的 HTTP 头伪装；xhttp、kcp 交给 Xray，D124；h2 不接）、
/// ws-opts（path、headers.Host、max-early-data、early-data-header-name、v2ray-http-upgrade 表示 HTTPUpgrade）、
/// grpc-opts.grpc-service-name
fn clash_transport(p: &Value) -> Result<Transport, String> {
    let net = s(p, "network").unwrap_or("tcp").to_ascii_lowercase();
    let ws = p.get("ws-opts").unwrap_or(&Value::Null);
    let host = ws.get("headers").and_then(|h| s(h, "Host").or(s(h, "host")));
    match net.as_str() {
        "http" => clash_tcp_http(p),
        "xhttp" | "splithttp" => clash_xhttp(p),
        "kcp" | "mkcp" => clash_kcp(p),
        "ws" if truthy(ws, "v2ray-http-upgrade") => v2::transport("httpupgrade", s(ws, "path"), host, None, None, None),
        "ws" => {
            let ed = early_data(ws.get("max-early-data"), s(ws, "early-data-header-name"));
            v2::transport("ws", s(ws, "path"), host, None, None, ed)
        }
        "grpc" => {
            let svc = p.get("grpc-opts").and_then(|g| s(g, "grpc-service-name"));
            v2::transport("grpc", None, None, svc, None, None)
        }
        other => v2::transport(other, None, None, None, None, None),
    }
}

/// Clash（mihomo）的 ECH（D117）：`ech-opts` 的 enable、config（base64）、query-server-name。
/// 给了配置但解不开：Err（节点跳过）
fn clash_ech(p: &Value) -> Result<Option<crate::model::Ech>, String> {
    let Some(e) = p.get("ech-opts").filter(|e| truthy(e, "enable")) else { return Ok(None) };
    let config = match s(e, "config") {
        Some(c) => Some(b64::decode(c).filter(|b| !b.is_empty()).ok_or("ech_config_invalid")?),
        None => None,
    };
    Ok(Some(v2::ech(config.as_deref(), s(e, "query-server-name"))))
}

/// Clash 的 TLS：servername 或 sni、alpn、client-fingerprint、skip-cert-verify、ech-opts；`fingerprint` 是证书的
/// SHA-256（mihomo 的证书固定，和 Xray 的 pcs 一样，D124）
fn clash_tls(p: &Value, host: Option<&str>, t: &Transport) -> Result<Tls, String> {
    let mut tls = v2::tls(
        s(p, "servername").or(s(p, "sni")),
        host.unwrap_or(""),
        t,
        str_list(p.get("alpn")),
        s(p, "client-fingerprint"),
        truthy(p, "skip-cert-verify"),
        None,
        clash_ech(p)?,
    );
    // 有的订阅把 uTLS 指纹误写在这里（mihomo 自己也拒绝）：不当证书哈希
    let utls = |f: &str| {
        let f = f.trim().to_ascii_lowercase();
        crate::model::UTLS_FINGERPRINTS.contains(&f.as_str()) || crate::xray::FINGERPRINTS.contains(&f.as_str())
    };
    if let Some(f) = s(p, "fingerprint").filter(|f| !utls(f)) {
        tls.cert_sha256.push(crate::xray::cert_sha256(f).ok_or("cert_sha256_invalid")?);
    }
    Ok(tls)
}

/// sing-box 的传输：transport.type（ws、grpc、httpupgrade；http、quic 不接）
fn singbox_transport(o: &Value) -> Result<Transport, String> {
    let Some(t) = o.get("transport").filter(|t| !t.is_null()) else { return Ok(Transport::Tcp) };
    let ty = s(t, "type").unwrap_or("");
    let host = match t.get("headers").and_then(|h| h.get("Host").or(h.get("host"))) {
        Some(Value::String(h)) => Some(h.as_str()),
        Some(Value::Array(a)) => a.first().and_then(Value::as_str),
        _ => s(t, "host"),
    };
    let ed = early_data(t.get("max_early_data"), s(t, "early_data_header_name"));
    v2::transport(if ty.is_empty() { "?" } else { ty }, s(t, "path"), host, s(t, "service_name"), None, ed)
}

/// sing-box 的 ECH（D117）：`tls.ech` 的 enabled、config（PEM，按行的列表或一个字符串）、query_server_name。
/// config_path 按没给配置处理（导入时经隧道查）。给了配置但解不开：Err（节点跳过）
fn singbox_ech(tls: &Value) -> Result<Option<crate::model::Ech>, String> {
    let Some(e) = tls.get("ech").filter(|e| truthy(e, "enabled")) else { return Ok(None) };
    let lines: Vec<String> = match e.get("config") {
        Some(Value::String(c)) => vec![c.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => vec![],
    };
    let config = if lines.iter().all(|l| l.trim().is_empty()) {
        None
    } else {
        Some(crate::ech::from_pem(&lines).filter(|b| !b.is_empty()).ok_or("ech_config_invalid")?)
    };
    Ok(Some(v2::ech(config.as_deref(), s(e, "query_server_name"))))
}

/// sing-box 的 TLS（server_name、alpn、utls.fingerprint、insecure、certificate、ech）。没开 TLS 时是 None。
/// 没写 server_name 时按 sing-box 自己的做法用服务器的地址（不用 Host 头）
fn singbox_tls(o: &Value, host: Option<&str>) -> Result<Option<Tls>, String> {
    let tls = o.get("tls").unwrap_or(&Value::Null);
    if !truthy(tls, "enabled") {
        return Ok(None);
    }
    Ok(Some(v2::tls(
        s(tls, "server_name"),
        host.unwrap_or(""),
        &Transport::Tcp,
        str_list(tls.get("alpn")),
        tls.get("utls").filter(|u| truthy(u, "enabled")).and_then(|u| s(u, "fingerprint")),
        truthy(tls, "insecure"),
        pem_of(tls.get("certificate")),
        singbox_ech(tls)?,
    )))
}

/// 证书：一个字符串，或者按行拆开的列表（sing-box 两种都接受）
fn pem_of(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(c)) => Some(c.clone()),
        Some(Value::Array(lines)) => Some(lines.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n")),
        _ => None,
    }
}

/// Shadowsocks 节点加上插件或 ShadowTLS、UDP over TCP（D120）
fn with_ss_extra(mut p: Protocol, extra: Option<super::plugin::Extra>, uot: Option<u8>) -> Protocol {
    if let Protocol::Shadowsocks { plugin, shadow_tls, udp_over_tcp, .. } = &mut p {
        match extra {
            Some(super::plugin::Extra::Plugin(x)) => *plugin = Some(x),
            Some(super::plugin::Extra::ShadowTls(t)) => *shadow_tls = Some(t),
            None => {}
        }
        *udp_over_tcp = uot;
    }
    p
}

/// QUIC 类（TUIC、Hysteria）的 ECH 引擎不支持（D117）：照常连会把真正的域名明文发出去
fn quic_ech(clash: &Value, singbox_tls: &Value) -> bool {
    clash.get("ech-opts").is_some_and(|e| truthy(e, "enable"))
        || singbox_tls.get("ech").is_some_and(|e| truthy(e, "enabled"))
}

/// 出节点。先做交给 Xray 的节点的整理（D124）：不交给 Xray 的节点去掉只有 Xray 用的字段
fn node(name: &str, host: Option<&str>, port: Option<u16>, mut protocol: Protocol) -> Item {
    if let Err(r) = v2::xray_finish(&mut protocol) {
        return skip(name, r);
    }
    match (host, port) {
        (Some(h), Some(p)) => Ok(ParsedNode { name: clean_name(name), host: h.to_string(), port: p, protocol }),
        (None, _) => skip(name, "missing_server"),
        (_, None) => skip(name, "invalid_port"),
    }
}

fn hop(range: &str) -> Option<String> {
    let first = range.split(',').next()?.trim();
    let (a, b) = first.split_once(['-', ':'])?;
    let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a > 0 && a <= b).then(|| format!("{a}:{b}"))
}

fn addr_with_prefix(a: &str) -> String {
    if a.contains('/') {
        a.to_string()
    } else if a.contains(':') {
        format!("{a}/128")
    } else {
        format!("{a}/32")
    }
}

// ---------------- Clash / mihomo ----------------

const YAML_MAX_DEPTH: usize = 32;
const YAML_MAX_NODES: usize = 200_000;
const YAML_MAX_BYTES: usize = 16 << 20;
const YAML_MAX_ANCHORS: usize = 4096;
const YAML_MAX_EVENTS: usize = 500_000;
const YAML_MAX_PROXIES: usize = super::MAX_NODES * 4;

fn scalar_to_json(val: String, style: yaml_rust2::scanner::TScalarStyle) -> Value {
    if style != yaml_rust2::scanner::TScalarStyle::Plain {
        return Value::String(val);
    }
    match val.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => match val.parse::<i64>() {
            Ok(i) => Value::from(i),
            Err(_) => Value::String(val),
        },
    }
}

fn scalar_bytes(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        _ => 0,
    }
}

fn value_as_key(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Parent,
    Proxies,
    AnchorOnly,
}

enum MapKey {
    Key { name: String, merge: bool },
    Skip,
}

enum Frame {
    Seq { items: Vec<Value>, aid: usize, target: Target, nodes: usize, bytes: usize },
    Map { map: Map<String, Value>, pending_key: Option<MapKey>, aid: usize, target: Target, nodes: usize, bytes: usize },
}

/// 受限的流式 Clash YAML 加载器：跳过非 `proxies` 节（如上万条 `rules`），
/// 保留合法锚点/别名与 `<<` 合并键，并在深度、节点总数、字符串字节数、锚点数、事件数上设硬上限防 YAML 炸弹。
#[derive(Default)]
struct ClashLoader {
    depth: usize,
    events: usize,
    budget_nodes: usize,
    budget_bytes: usize,
    in_root_map: bool,
    root_is_key: bool,
    root_want_proxies: bool,
    skip_depth: usize,
    stack: Vec<Frame>,
    anchors: std::collections::HashMap<usize, (Value, usize, usize)>,
    proxies: Option<Vec<Value>>,
    err: Option<&'static str>,
}

impl ClashLoader {
    fn charge(&mut self, nodes: usize, bytes: usize) -> bool {
        self.budget_nodes = self.budget_nodes.saturating_add(nodes);
        self.budget_bytes = self.budget_bytes.saturating_add(bytes);
        if self.budget_nodes > YAML_MAX_NODES || self.budget_bytes > YAML_MAX_BYTES {
            self.err = Some("invalid_yaml");
            return false;
        }
        true
    }

    fn save_anchor(&mut self, aid: usize, val: &Value, nodes: usize, bytes: usize) {
        if aid == 0 || self.err.is_some() {
            return;
        }
        if self.anchors.len() >= YAML_MAX_ANCHORS && !self.anchors.contains_key(&aid) {
            self.err = Some("invalid_yaml");
            return;
        }
        if !self.charge(nodes, bytes) {
            return;
        }
        self.anchors.insert(aid, (val.clone(), nodes, bytes));
    }

    fn finish_root_item(&mut self) {
        if self.root_is_key {
            self.root_is_key = false;
        } else {
            self.root_want_proxies = false;
            self.root_is_key = true;
        }
    }

    fn finish_value(&mut self, val: Value, nodes: usize, bytes: usize, target: Target, aid: usize, plain_scalar: bool) {
        if aid != 0 {
            self.save_anchor(aid, &val, nodes, bytes);
            if self.err.is_some() {
                return;
            }
        }
        match target {
            Target::Proxies => {
                if let Value::Array(items) = val {
                    self.proxies = Some(items);
                }
                if self.in_root_map && self.stack.is_empty() && self.skip_depth == 0 {
                    self.finish_root_item();
                }
            }
            Target::AnchorOnly => {
                if self.in_root_map && self.stack.is_empty() && self.skip_depth == 0 {
                    self.finish_root_item();
                }
            }
            Target::Parent => match self.stack.last_mut() {
                Some(Frame::Seq { items, target: seq_target, nodes: sn, bytes: sb, .. }) => {
                    if *seq_target != Target::Proxies || items.len() < YAML_MAX_PROXIES {
                        items.push(val);
                    }
                    *sn = sn.saturating_add(nodes);
                    *sb = sb.saturating_add(bytes);
                }
                Some(Frame::Map { map, pending_key, nodes: mn, bytes: mb, .. }) => {
                    if pending_key.is_none() {
                        *mn = mn.saturating_add(nodes);
                        *mb = mb.saturating_add(bytes);
                        *pending_key = Some(match value_as_key(&val) {
                            Some(name) => MapKey::Key { merge: plain_scalar && name == "<<", name },
                            None => MapKey::Skip,
                        });
                    } else if let Some(mk) = pending_key.take() {
                        *mn = mn.saturating_add(nodes);
                        *mb = mb.saturating_add(bytes);
                        match mk {
                            MapKey::Skip => {}
                            MapKey::Key { merge: true, .. } => match val {
                                Value::Object(m) => {
                                    for (k, v) in m {
                                        map.entry(k).or_insert(v);
                                    }
                                }
                                Value::Array(arr) => {
                                    for elem in arr {
                                        if let Value::Object(m) = elem {
                                            for (k, v) in m {
                                                map.entry(k).or_insert(v);
                                            }
                                        }
                                    }
                                }
                                other => {
                                    map.insert("<<".into(), other);
                                }
                            },
                            MapKey::Key { name, merge: false } => {
                                map.insert(name, val);
                            }
                        }
                    }
                }
                None => {}
            },
        }
    }
}

impl yaml_rust2::parser::MarkedEventReceiver for ClashLoader {
    fn on_event(&mut self, ev: yaml_rust2::parser::Event, _: yaml_rust2::scanner::Marker) {
        use yaml_rust2::parser::Event;
        if self.err.is_some() {
            return;
        }
        self.events += 1;
        if self.events > YAML_MAX_EVENTS {
            self.err = Some("invalid_yaml");
            return;
        }
        match ev {
            Event::StreamStart | Event::StreamEnd | Event::DocumentStart | Event::DocumentEnd | Event::Nothing => {}
            Event::SequenceStart(aid, ..) => {
                self.depth += 1;
                if self.depth > YAML_MAX_DEPTH {
                    self.err = Some("invalid_yaml");
                    return;
                }
                if !self.stack.is_empty() {
                    if !self.charge(1, 0) {
                        return;
                    }
                    self.stack.push(Frame::Seq { items: Vec::new(), aid, target: Target::Parent, nodes: 1, bytes: 0 });
                } else if self.skip_depth > 0 {
                    if aid != 0 {
                        if !self.charge(1, 0) {
                            return;
                        }
                        self.stack.push(Frame::Seq {
                            items: Vec::new(),
                            aid,
                            target: Target::AnchorOnly,
                            nodes: 1,
                            bytes: 0,
                        });
                    } else {
                        self.skip_depth += 1;
                    }
                } else if !self.in_root_map {
                    self.skip_depth = 1;
                } else if !self.root_is_key && self.root_want_proxies {
                    if !self.charge(1, 0) {
                        return;
                    }
                    self.stack.push(Frame::Seq { items: Vec::new(), aid, target: Target::Proxies, nodes: 1, bytes: 0 });
                } else if aid != 0 {
                    if !self.charge(1, 0) {
                        return;
                    }
                    self.stack.push(Frame::Seq {
                        items: Vec::new(),
                        aid,
                        target: Target::AnchorOnly,
                        nodes: 1,
                        bytes: 0,
                    });
                } else {
                    self.skip_depth = 1;
                }
            }
            Event::MappingStart(aid, ..) => {
                self.depth += 1;
                if self.depth > YAML_MAX_DEPTH {
                    self.err = Some("invalid_yaml");
                    return;
                }
                if !self.stack.is_empty() {
                    if !self.charge(1, 0) {
                        return;
                    }
                    self.stack.push(Frame::Map {
                        map: Map::new(),
                        pending_key: None,
                        aid,
                        target: Target::Parent,
                        nodes: 1,
                        bytes: 0,
                    });
                } else if self.skip_depth > 0 {
                    if aid != 0 {
                        if !self.charge(1, 0) {
                            return;
                        }
                        self.stack.push(Frame::Map {
                            map: Map::new(),
                            pending_key: None,
                            aid,
                            target: Target::AnchorOnly,
                            nodes: 1,
                            bytes: 0,
                        });
                    } else {
                        self.skip_depth += 1;
                    }
                } else if !self.in_root_map {
                    self.in_root_map = true;
                    self.root_is_key = true;
                    self.root_want_proxies = false;
                } else if aid != 0 {
                    if !self.charge(1, 0) {
                        return;
                    }
                    self.stack.push(Frame::Map {
                        map: Map::new(),
                        pending_key: None,
                        aid,
                        target: Target::AnchorOnly,
                        nodes: 1,
                        bytes: 0,
                    });
                } else {
                    self.skip_depth = 1;
                }
            }
            Event::SequenceEnd => {
                self.depth = self.depth.saturating_sub(1);
                if let Some(frame) = self.stack.pop() {
                    let Frame::Seq { items, aid, target, nodes, bytes } = frame else {
                        self.err = Some("invalid_yaml");
                        return;
                    };
                    self.finish_value(Value::Array(items), nodes, bytes, target, aid, false);
                } else if self.skip_depth > 0 {
                    self.skip_depth -= 1;
                    if self.skip_depth == 0 && self.in_root_map {
                        self.finish_root_item();
                    }
                }
            }
            Event::MappingEnd => {
                self.depth = self.depth.saturating_sub(1);
                if let Some(frame) = self.stack.pop() {
                    let Frame::Map { map, aid, target, nodes, bytes, .. } = frame else {
                        self.err = Some("invalid_yaml");
                        return;
                    };
                    self.finish_value(Value::Object(map), nodes, bytes, target, aid, false);
                } else if self.skip_depth > 0 {
                    self.skip_depth -= 1;
                    if self.skip_depth == 0 && self.in_root_map {
                        self.finish_root_item();
                    }
                } else if self.in_root_map {
                    self.in_root_map = false;
                }
            }
            Event::Scalar(val, style, aid, ..) => {
                let plain = style == yaml_rust2::scanner::TScalarStyle::Plain;
                if !self.stack.is_empty() {
                    let v = scalar_to_json(val, style);
                    let b = scalar_bytes(&v);
                    if !self.charge(1, b) {
                        return;
                    }
                    self.finish_value(v, 1, b, Target::Parent, aid, plain);
                } else if self.skip_depth > 0 {
                    if aid != 0 {
                        let v = scalar_to_json(val, style);
                        let b = scalar_bytes(&v);
                        self.save_anchor(aid, &v, 1, b);
                    }
                } else if self.in_root_map {
                    if self.root_is_key {
                        let is_proxies = val == "proxies";
                        if aid != 0 {
                            let v = scalar_to_json(val, style);
                            let b = scalar_bytes(&v);
                            self.save_anchor(aid, &v, 1, b);
                        }
                        self.root_want_proxies = is_proxies;
                        self.root_is_key = false;
                    } else {
                        if aid != 0 {
                            let v = scalar_to_json(val, style);
                            let b = scalar_bytes(&v);
                            self.save_anchor(aid, &v, 1, b);
                        }
                        self.finish_root_item();
                    }
                }
            }
            Event::Alias(aid) => {
                if !self.stack.is_empty() {
                    let Some((n, b)) = self.anchors.get(&aid).map(|(_, n, b)| (*n, *b)) else {
                        self.err = Some("invalid_yaml");
                        return;
                    };
                    if !self.charge(n, b) {
                        return;
                    }
                    let v = self.anchors[&aid].0.clone();
                    self.finish_value(v, n, b, Target::Parent, 0, false);
                } else if self.skip_depth > 0 {
                    // 跳过节内的别名不展开，避免恶意锚点炸弹消耗资源
                } else if self.in_root_map {
                    if self.root_is_key {
                        self.root_want_proxies =
                            self.anchors.get(&aid).is_some_and(|(v, _, _)| v.as_str() == Some("proxies"));
                        self.root_is_key = false;
                    } else {
                        if self.root_want_proxies {
                            let Some((n, b)) = self.anchors.get(&aid).map(|(_, n, b)| (*n, *b)) else {
                                self.err = Some("invalid_yaml");
                                return;
                            };
                            if !self.charge(n, b) {
                                return;
                            }
                            if let Value::Array(arr) = self.anchors[&aid].0.clone() {
                                self.proxies = Some(arr);
                            }
                        }
                        self.finish_root_item();
                    }
                }
            }
        }
    }
}

pub fn clash(text: &str) -> Result<Vec<Item>, String> {
    let mut parser = yaml_rust2::parser::Parser::new(text.chars());
    let mut loader = ClashLoader::default();
    parser.load(&mut loader, false).map_err(|_| "invalid_yaml".to_string())?;
    if let Some(e) = loader.err {
        return Err(e.to_string());
    }
    let proxies = loader.proxies.ok_or("no_proxies")?;
    Ok(proxies.iter().map(clash_proxy).collect())
}

fn clash_proxy(p: &Value) -> Item {
    let name = s(p, "name").unwrap_or("?");
    let ty = s(p, "type").unwrap_or("").to_ascii_lowercase();
    let (host, port) = (s(p, "server"), port_of(p, "port"));
    match ty.as_str() {
        "ss" => {
            // 插件和 ShadowTLS（D120）
            let extra = match s(p, "plugin") {
                Some(pl) => {
                    let opts = p.get("plugin-opts").unwrap_or(&Value::Null);
                    match super::plugin::from_clash(pl, opts, s(p, "client-fingerprint")) {
                        Ok(e) => Some(e),
                        Err(r) => return skip(name, r),
                    }
                }
                None => None,
            };
            // UDP over TCP：版本按 udp-over-tcp-version，没给时 1（mihomo 的默认值）
            let uot = truthy(p, "udp-over-tcp")
                .then(|| {
                    p.get("udp-over-tcp-version")
                        .and_then(|v| v.as_u64().or(v.as_str().and_then(|s| s.parse().ok())))
                        .unwrap_or(1)
                })
                .map(|v| v.min(255) as u8);
            match (s(p, "cipher"), s(p, "password")) {
                (Some(m), Some(pw)) => {
                    node(name, host, port, with_ss_extra(Protocol::shadowsocks(m.to_ascii_lowercase(), pw), extra, uot))
                }
                _ => skip(name, "invalid_credentials"),
            }
        }
        "tuic" => {
            if quic_ech(p, &Value::Null) {
                return skip(name, "ech_unsupported");
            }
            if s(p, "token").is_some() && s(p, "uuid").is_none() {
                return skip(name, "tuic_v4_unsupported");
            }
            let (Some(uuid), Some(pw)) = (s(p, "uuid"), s(p, "password")) else {
                return skip(name, "invalid_credentials");
            };
            node(
                name,
                host,
                port,
                Protocol::Tuic {
                    uuid: uuid.into(),
                    password: pw.into(),
                    server_name: s(p, "sni").or(host).unwrap_or("").into(),
                    alpn: str_list(p.get("alpn")),
                    congestion_control: s(p, "congestion-controller").unwrap_or("cubic").to_ascii_lowercase(),
                    udp_relay_mode: s(p, "udp-relay-mode").unwrap_or("native").to_ascii_lowercase(),
                    certificate: None,
                    insecure: truthy(p, "skip-cert-verify"),
                },
            )
        }
        "anytls" => {
            let Some(pw) = s(p, "password") else { return skip(name, "invalid_credentials") };
            let tls = match clash_tls(p, host, &Transport::Tcp) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            node(name, host, port, Protocol::Anytls { password: pw.into(), tls })
        }
        "hysteria" => {
            if quic_ech(p, &Value::Null) {
                return skip(name, "ech_unsupported");
            }
            if let Some(pr) = s(p, "protocol").filter(|pr| !pr.eq_ignore_ascii_case("udp")) {
                return skip(name, format!("hy1_protocol_unsupported:{}", v2::short(pr)));
            }
            // auth 是 base64 的字节：解成文字（不是 UTF-8 的跳过）
            let auth = match (s(p, "auth-str"), s(p, "auth")) {
                (Some(a), _) => a.to_string(),
                (None, Some(b)) => match b64::decode_str(b) {
                    Some(a) => a,
                    None => return skip(name, "invalid_credentials"),
                },
                (None, None) => String::new(),
            };
            node(
                name,
                host,
                port,
                Protocol::Hysteria {
                    auth,
                    server_name: s(p, "sni").or(host).unwrap_or("").into(),
                    alpn: str_list(p.get("alpn")),
                    obfs: s(p, "obfs").map(str::to_string),
                    up_mbps: super::plugin::mbps(p.get("up")).unwrap_or(10),
                    down_mbps: super::plugin::mbps(p.get("down")).unwrap_or(50),
                    hop_ports: s(p, "ports").and_then(hop),
                    certificate: None,
                    insecure: truthy(p, "skip-cert-verify"),
                },
            )
        }
        "snell" => {
            let (Some(h), Some(pt)) = (host, port) else {
                return skip(name, if host.is_none() { "missing_server" } else { "invalid_port" });
            };
            let Some(psk) = s(p, "psk") else { return skip(name, "invalid_credentials") };
            let ver = p
                .get("version")
                .map(|v| v.as_u64().map(|n| n.to_string()).unwrap_or_else(|| v.as_str().unwrap_or("").to_string()));
            let obfs = p.get("obfs-opts").unwrap_or(&Value::Null);
            super::links::snell_node(
                clean_name(name),
                h.to_string(),
                pt,
                psk.into(),
                Some(ver.as_deref().unwrap_or("1")),
                s(obfs, "mode"),
                s(obfs, "host"),
                None,
            )
        }
        "vless" => {
            // VLESS Encryption 交给 Xray（D124）
            let encryption = match s(p, "encryption").map(str::trim).filter(|e| *e != "none") {
                None => None,
                Some(e) if crate::xray::vless_encryption_ok(e) => Some(e.to_string()),
                Some(_) => return skip(name, "vless_encryption_invalid"),
            };
            let transport = match clash_transport(p) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            let Some(uuid) = s(p, "uuid") else { return skip(name, "invalid_credentials") };
            let flow = s(p, "flow").map(str::to_string);
            let reality = p.get("reality-opts").filter(|r| r.is_object());
            let protocol = match reality {
                Some(r) => {
                    // REALITY 和 ECH 不能同时开（引擎拒绝这样的配置，D117）
                    if p.get("ech-opts").is_some_and(|e| truthy(e, "enable")) {
                        return skip(name, "reality_ech_conflict");
                    }
                    if !matches!(transport, Transport::Tcp | Transport::Grpc { .. } | Transport::Xhttp { .. }) {
                        return skip(name, format!("transport_unsupported:{}", transport.kind()));
                    }
                    let Some(pbk) = s(r, "public-key") else { return skip(name, "invalid_credentials") };
                    Protocol::VlessReality {
                        uuid: uuid.into(),
                        flow,
                        server_name: s(p, "servername").or(s(p, "sni")).or(host).unwrap_or("").into(),
                        public_key: pbk.into(),
                        short_id: s(r, "short-id").unwrap_or("").into(),
                        fingerprint: v2::fingerprint(s(p, "client-fingerprint")),
                        transport,
                        encryption,
                        spider_x: None,
                        mldsa65_verify: None,
                    }
                }
                None => {
                    let tls = match truthy(p, "tls").then(|| clash_tls(p, host, &transport)).transpose() {
                        Ok(t) => t,
                        Err(r) => return skip(name, r),
                    };
                    Protocol::Vless { uuid: uuid.into(), flow, tls, transport, encryption }
                }
            };
            node(name, host, port, protocol)
        }
        "trojan" => {
            if p.get("reality-opts").is_some_and(Value::is_object) {
                return skip(name, "trojan_security_unsupported:reality");
            }
            let transport = match clash_transport(p) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            let Some(pw) = s(p, "password") else { return skip(name, "invalid_credentials") };
            let tls = match clash_tls(p, host, &transport) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            node(name, host, port, Protocol::Trojan { password: pw.into(), tls, transport })
        }
        "hysteria2" => {
            // Hysteria2（QUIC）的 ECH 引擎不支持（D117）：照常连会把真正的域名明文发出去
            if p.get("ech-opts").is_some_and(|e| truthy(e, "enable")) {
                return skip(name, "ech_unsupported");
            }
            let Some(pw) = s(p, "password").or(s(p, "auth")) else { return skip(name, "invalid_credentials") };
            if let Some(o) = s(p, "obfs").filter(|o| *o != "salamander") {
                return skip(name, format!("hy2_obfs_unsupported:{o}"));
            }
            node(
                name,
                host,
                port,
                Protocol::Hysteria2 {
                    password: pw.into(),
                    server_name: s(p, "sni").or(host).unwrap_or("").into(),
                    obfs_password: s(p, "obfs").and(s(p, "obfs-password")).map(str::to_string),
                    hop_ports: s(p, "ports").and_then(hop),
                    certificate: None,
                    insecure: truthy(p, "skip-cert-verify"),
                },
            )
        }
        // D121：只做内层的 SOCKS5、HTTP、SSH
        "socks5" => {
            if truthy(p, "tls") {
                return skip(name, "socks_tls_unsupported");
            }
            match proxy_account(s(p, "username"), s(p, "password")) {
                Ok((username, password)) => node(name, host, port, Protocol::Socks { username, password }),
                Err(r) => skip(name, r),
            }
        }
        "http" => {
            let tls = if truthy(p, "tls") {
                match clash_tls(p, host, &Transport::Tcp) {
                    Ok(t) => Some(t),
                    Err(r) => return skip(name, r),
                }
            } else {
                None
            };
            match proxy_account(s(p, "username"), s(p, "password")) {
                Ok((username, password)) => node(name, host, port, Protocol::Http { username, password, tls }),
                Err(r) => skip(name, r),
            }
        }
        "ssh" => ssh_node(
            name,
            host,
            port,
            s(p, "username"),
            s(p, "password"),
            pem_of(p.get("private-key")),
            s(p, "private-key-passphrase"),
            p.get("host-key"),
        ),
        "wireguard" => {
            // 有的写在顶层，有的写在 peers[0]
            let peer = p.get("peers").and_then(|v| v.get(0)).unwrap_or(p);
            let mut local: Vec<String> = Vec::new();
            for k in ["ip", "ipv6"] {
                if let Some(a) = s(p, k) {
                    local.push(addr_with_prefix(a));
                }
            }
            // AmneziaWG（D137）：mihomo 的 amnezia-wg-option，值可以是数也可以是字符串
            let awg = match p.get("amnezia-wg-option") {
                None | Some(Value::Null) => None,
                Some(Value::Object(o)) => {
                    let kv = o
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())));
                    match awg_params(kv, true) {
                        Ok(a) => Some(a.unwrap_or_default()),
                        Err(r) => return skip(name, r),
                    }
                }
                Some(_) => return skip(name, "awg_param_invalid:amnezia-wg-option"),
            };
            match (s(p, "private-key"), s(peer, "public-key")) {
                (Some(sk), Some(pk)) if !local.is_empty() => node(
                    name,
                    s(peer, "server").or(host),
                    port_of(peer, "port").or(port),
                    Protocol::Wireguard {
                        private_key: sk.into(),
                        peer_public_key: pk.into(),
                        pre_shared_key: s(peer, "pre-shared-key").map(str::to_string),
                        local_address: local,
                        mtu: p.get("mtu").and_then(Value::as_u64).map(|m| m as u32),
                        awg,
                    },
                ),
                (Some(_), Some(_)) => skip(name, "wg_no_local_address"),
                _ => skip(name, "invalid_credentials"),
            }
        }
        "vmess" => {
            let aid = p.get("alterId").and_then(|v| v.as_u64().or(v.as_str().and_then(|s| s.parse().ok())));
            if aid.unwrap_or(0) > 0 {
                return skip(name, "vmess_legacy_alterid");
            }
            let transport = match clash_transport(p) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            let Some(uuid) = s(p, "uuid") else { return skip(name, "invalid_credentials") };
            let tls = match truthy(p, "tls").then(|| clash_tls(p, host, &transport)).transpose() {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            let security = s(p, "cipher").unwrap_or("auto").to_ascii_lowercase();
            node(name, host, port, Protocol::Vmess { uuid: uuid.into(), security, tls, transport })
        }
        "ssr" => skip(name, "protocol_not_supported"),
        "" => skip(name, "missing_type"),
        other => skip(name, format!("protocol_unsupported:{other}")),
    }
}

// ---------------- sing-box ----------------

pub fn singbox(v: &Value) -> Vec<Item> {
    let mut out = Vec::new();
    let outbounds: Vec<&Value> = v.get("outbounds").and_then(Value::as_array).into_iter().flatten().collect();
    // ShadowTLS（D120）：shadowtls 出站和以它为 detour 的 shadowsocks 出站合成一个节点；它自己不算节点
    let stls: Vec<&Value> = outbounds.iter().copied().filter(|o| s(o, "type") == Some("shadowtls")).collect();
    for o in &outbounds {
        let ty = s(o, "type").unwrap_or("");
        // 不是代理节点的出站：不算导入，也不列为跳过
        if matches!(ty, "direct" | "block" | "dns" | "selector" | "urltest" | "shadowtls") {
            continue;
        }
        let via = s(o, "detour").and_then(|d| stls.iter().copied().find(|t| s(t, "tag") == Some(d)));
        out.push(match (ty, via) {
            ("shadowsocks", Some(t)) => singbox_ss_over_shadowtls(o, t),
            _ => singbox_outbound(o),
        });
    }
    for e in v.get("endpoints").and_then(Value::as_array).into_iter().flatten() {
        out.push(singbox_endpoint(e));
    }
    out
}

fn singbox_outbound(o: &Value) -> Item {
    let name = s(o, "tag").unwrap_or("?");
    let (host, port) = (s(o, "server"), port_of(o, "server_port"));
    let tls = o.get("tls").unwrap_or(&Value::Null);
    match s(o, "type").unwrap_or("") {
        "shadowsocks" => {
            let extra = match s(o, "plugin") {
                Some(pl) => match super::plugin::from_sip003(pl, s(o, "plugin_opts").unwrap_or(""), None) {
                    Ok(e) => Some(e),
                    Err(r) => return skip(name, r),
                },
                None => None,
            };
            match (s(o, "method"), s(o, "password")) {
                (Some(m), Some(pw)) => {
                    node(name, host, port, with_ss_extra(Protocol::shadowsocks(m, pw), extra, singbox_uot(o)))
                }
                _ => skip(name, "invalid_credentials"),
            }
        }
        "tuic" => {
            if quic_ech(&Value::Null, tls) {
                return skip(name, "ech_unsupported");
            }
            let (Some(uuid), Some(pw)) = (s(o, "uuid"), s(o, "password")) else {
                return skip(name, "invalid_credentials");
            };
            node(
                name,
                host,
                port,
                Protocol::Tuic {
                    uuid: uuid.into(),
                    password: pw.into(),
                    server_name: s(tls, "server_name").or(host).unwrap_or("").into(),
                    alpn: str_list(tls.get("alpn")),
                    congestion_control: s(o, "congestion_control").unwrap_or("cubic").to_ascii_lowercase(),
                    udp_relay_mode: s(o, "udp_relay_mode").unwrap_or("native").to_ascii_lowercase(),
                    certificate: pem_of(tls.get("certificate")),
                    insecure: truthy(tls, "insecure"),
                },
            )
        }
        "anytls" => {
            let Some(pw) = s(o, "password") else { return skip(name, "invalid_credentials") };
            match singbox_tls(o, host) {
                Ok(Some(tls)) => node(name, host, port, Protocol::Anytls { password: pw.into(), tls }),
                Ok(None) => skip(name, "security_unsupported:none"),
                Err(r) => skip(name, r),
            }
        }
        "hysteria" => {
            if quic_ech(&Value::Null, tls) {
                return skip(name, "ech_unsupported");
            }
            let auth = match (s(o, "auth_str"), s(o, "auth")) {
                (Some(a), _) => a.to_string(),
                (None, Some(b)) => match b64::decode_str(b) {
                    Some(a) => a,
                    None => return skip(name, "invalid_credentials"),
                },
                (None, None) => String::new(),
            };
            let bw = |n: &str, s2: &str, d: u32| {
                o.get(n)
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|v| *v > 0)
                    .or_else(|| super::plugin::mbps(o.get(s2)))
                    .unwrap_or(d)
            };
            node(
                name,
                host,
                port,
                Protocol::Hysteria {
                    auth,
                    server_name: s(tls, "server_name").or(host).unwrap_or("").into(),
                    alpn: str_list(tls.get("alpn")),
                    obfs: s(o, "obfs").map(str::to_string),
                    up_mbps: bw("up_mbps", "up", 10),
                    down_mbps: bw("down_mbps", "down", 50),
                    hop_ports: o.get("server_ports").and_then(|p| p.get(0)).and_then(Value::as_str).and_then(hop),
                    certificate: pem_of(tls.get("certificate")),
                    insecure: truthy(tls, "insecure"),
                },
            )
        }
        "snell" => {
            let (Some(h), Some(pt)) = (host, port) else {
                return skip(name, if host.is_none() { "missing_server" } else { "invalid_port" });
            };
            let Some(psk) = s(o, "psk") else { return skip(name, "invalid_credentials") };
            let ver = o.get("version").and_then(Value::as_u64).map(|v| v.to_string());
            super::links::snell_node(
                clean_name(name),
                h.to_string(),
                pt,
                psk.into(),
                Some(ver.as_deref().unwrap_or("")),
                s(o, "obfs_mode"),
                s(o, "obfs_host"),
                s(o, "mode"),
            )
        }
        "vless" | "trojan" | "vmess" => {
            let ty = s(o, "type").unwrap_or("");
            let transport = match singbox_transport(o) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            let reality = tls.get("reality").filter(|r| truthy(r, "enabled"));
            if let Some(r) = reality {
                // REALITY 和 ECH 不能同时开（引擎拒绝这样的配置，D117）
                if tls.get("ech").is_some_and(|e| truthy(e, "enabled")) {
                    return skip(name, "reality_ech_conflict");
                }
                if ty == "trojan" {
                    return skip(name, "trojan_security_unsupported:reality");
                }
                if ty != "vless" {
                    return skip(name, "security_unsupported:reality");
                }
                if !matches!(transport, Transport::Tcp | Transport::Grpc { .. }) {
                    return skip(name, format!("transport_unsupported:{}", transport.kind()));
                }
                return match (s(o, "uuid"), s(r, "public_key")) {
                    (Some(uuid), Some(pbk)) => node(
                        name,
                        host,
                        port,
                        Protocol::VlessReality {
                            uuid: uuid.into(),
                            flow: s(o, "flow").map(str::to_string),
                            server_name: s(tls, "server_name").or(host).unwrap_or("").into(),
                            public_key: pbk.into(),
                            short_id: s(r, "short_id").unwrap_or("").into(),
                            fingerprint: v2::fingerprint(tls.get("utls").and_then(|u| s(u, "fingerprint"))),
                            transport,
                            encryption: None,
                            spider_x: None,
                            mldsa65_verify: None,
                        },
                    ),
                    _ => skip(name, "invalid_credentials"),
                };
            }
            let tls = match singbox_tls(o, host) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            let protocol = match ty {
                "trojan" => {
                    let Some(tls) = tls else { return skip(name, "trojan_security_unsupported:none") };
                    let Some(pw) = s(o, "password") else { return skip(name, "invalid_credentials") };
                    Protocol::Trojan { password: pw.into(), tls, transport }
                }
                "vmess" => {
                    if o.get("alter_id").and_then(Value::as_u64).unwrap_or(0) > 0 {
                        return skip(name, "vmess_legacy_alterid");
                    }
                    let Some(uuid) = s(o, "uuid") else { return skip(name, "invalid_credentials") };
                    let security = s(o, "security").unwrap_or("auto").to_ascii_lowercase();
                    Protocol::Vmess { uuid: uuid.into(), security, tls, transport }
                }
                _ => {
                    let Some(uuid) = s(o, "uuid") else { return skip(name, "invalid_credentials") };
                    let flow = s(o, "flow").map(str::to_string);
                    Protocol::Vless { uuid: uuid.into(), flow, tls, transport, encryption: None }
                }
            };
            node(name, host, port, protocol)
        }
        "hysteria2" => {
            // Hysteria2（QUIC）的 ECH 引擎不支持（D117）：照常连会把真正的域名明文发出去
            if tls.get("ech").is_some_and(|e| truthy(e, "enabled")) {
                return skip(name, "ech_unsupported");
            }
            let Some(pw) = s(o, "password") else { return skip(name, "invalid_credentials") };
            let obfs = o.get("obfs").unwrap_or(&Value::Null);
            if let Some(t) = s(obfs, "type").filter(|t| *t != "salamander") {
                return skip(name, format!("hy2_obfs_unsupported:{t}"));
            }
            let cert = pem_of(tls.get("certificate"));
            node(
                name,
                host,
                port,
                Protocol::Hysteria2 {
                    password: pw.into(),
                    server_name: s(tls, "server_name").or(host).unwrap_or("").into(),
                    obfs_password: s(obfs, "password").map(str::to_string),
                    hop_ports: o.get("server_ports").and_then(|p| p.get(0)).and_then(Value::as_str).and_then(hop),
                    certificate: cert,
                    insecure: truthy(tls, "insecure"),
                },
            )
        }
        "wireguard" | "openvpn-client" | "openconnect" => singbox_endpoint(o),
        // D121：只做内层的 SOCKS5、HTTP、SSH
        "socks" => {
            if s(o, "version").is_some_and(|v| v != "5") {
                return skip(name, "socks_version_unsupported");
            }
            match proxy_account(s(o, "username"), s(o, "password")) {
                Ok((username, password)) => node(name, host, port, Protocol::Socks { username, password }),
                Err(r) => skip(name, r),
            }
        }
        "http" => {
            let tls = match singbox_tls(o, host) {
                Ok(t) => t,
                Err(r) => return skip(name, r),
            };
            match proxy_account(s(o, "username"), s(o, "password")) {
                Ok((username, password)) => node(name, host, port, Protocol::Http { username, password, tls }),
                Err(r) => skip(name, r),
            }
        }
        "ssh" => {
            if o.get("private_key_path").is_some() {
                return skip(name, "file_reference");
            }
            ssh_node(
                name,
                host,
                port,
                s(o, "user"),
                s(o, "password"),
                pem_of(o.get("private_key")),
                s(o, "private_key_passphrase"),
                o.get("host_key"),
            )
        }
        other => skip(name, format!("protocol_unsupported:{other}")),
    }
}

/// SOCKS5、HTTP 代理的账号（D121）：都没有，或者都有（密码可以为空）
fn proxy_account(user: Option<&str>, pass: Option<&str>) -> Result<(Option<String>, Option<String>), &'static str> {
    match (user.filter(|u| !u.is_empty()), pass) {
        (None, None | Some("")) => Ok((None, None)),
        (Some(u), p) => Ok((Some(u.to_string()), Some(p.unwrap_or("").to_string()))),
        (None, Some(_)) => Err("invalid_credentials"),
    }
}

/// SSH 节点（Clash、sing-box 共用，D121）：私钥是内容（OpenSSH 的 PEM）；写成文件路径的跳过
#[allow(clippy::too_many_arguments)]
fn ssh_node(
    name: &str,
    host: Option<&str>,
    port: Option<u16>,
    user: Option<&str>,
    password: Option<&str>,
    private_key: Option<String>,
    passphrase: Option<&str>,
    host_key: Option<&Value>,
) -> Item {
    let Some(user) = user.filter(|u| !u.is_empty()) else { return skip(name, "invalid_credentials") };
    if private_key.as_deref().is_some_and(|k| !k.trim_start().starts_with("-----BEGIN")) {
        return skip(name, "file_reference");
    }
    let password = password.filter(|p| !p.is_empty()).map(str::to_string);
    if password.is_none() && private_key.is_none() {
        return skip(name, "invalid_credentials");
    }
    node(
        name,
        host,
        port.or(Some(22)),
        Protocol::Ssh {
            user: user.into(),
            password,
            private_key,
            private_key_passphrase: passphrase.filter(|p| !p.is_empty()).map(str::to_string),
            host_key: str_list(host_key).into_iter().map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect(),
        },
    )
}

/// sing-box 的 udp_over_tcp：布尔值，或者 {enabled, version}；没给版本时 2（sing-box 的默认值）
fn singbox_uot(o: &Value) -> Option<u8> {
    match o.get("udp_over_tcp")? {
        Value::Bool(true) => Some(2),
        u @ Value::Object(_) if truthy(u, "enabled") => {
            Some(u.get("version").and_then(Value::as_u64).unwrap_or(2).min(255) as u8)
        }
        _ => None,
    }
}

/// Shadowsocks 经 ShadowTLS（D120）：地址和端口取 shadowtls 出站的。只接 v3
fn singbox_ss_over_shadowtls(o: &Value, t: &Value) -> Item {
    let name = s(o, "tag").unwrap_or("?");
    let version = t.get("version").and_then(Value::as_u64).unwrap_or(1);
    if version != 3 {
        return skip(name, format!("shadowtls_version_unsupported:{version}"));
    }
    let tls = t.get("tls").unwrap_or(&Value::Null);
    let (Some(m), Some(pw), Some(stpw)) = (s(o, "method"), s(o, "password"), s(t, "password")) else {
        return skip(name, "invalid_credentials");
    };
    let host = s(t, "server");
    let st = crate::model::ShadowTls {
        password: stpw.into(),
        server_name: s(tls, "server_name").or(host).unwrap_or("").into(),
        fingerprint: v2::fingerprint(
            tls.get("utls").filter(|u| truthy(u, "enabled")).and_then(|u| s(u, "fingerprint")),
        ),
        certificate: pem_of(tls.get("certificate")),
    };
    let p = with_ss_extra(Protocol::shadowsocks(m, pw), Some(super::plugin::Extra::ShadowTls(st)), singbox_uot(o));
    node(name, host, port_of(t, "server_port"), p)
}

fn singbox_endpoint(e: &Value) -> Item {
    let name = s(e, "tag").unwrap_or("?");
    match s(e, "type") {
        Some("wireguard") => {}
        // D121：OpenVPN 从 .ovpn 文件导入，OpenConnect 在表单里添加
        Some("openvpn-client") => return skip(name, "ovpn_use_file"),
        Some("openconnect") => return skip(name, "oc_use_form"),
        other => return skip(name, format!("protocol_unsupported:{}", other.unwrap_or(""))),
    }
    let peer = e.get("peers").and_then(|p| p.get(0)).unwrap_or(&Value::Null);
    let local: Vec<String> = match e.get("address").or(e.get("local_address")) {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(addr_with_prefix).collect(),
        Some(Value::String(a)) => vec![addr_with_prefix(a)],
        _ => vec![],
    };
    match (s(e, "private_key"), s(peer, "public_key")) {
        (Some(_), Some(_)) if local.is_empty() => skip(name, "wg_no_local_address"),
        (Some(sk), Some(pk)) => node(
            name,
            s(peer, "address").or(s(peer, "server")),
            port_of(peer, "port").or(port_of(peer, "server_port")),
            Protocol::Wireguard {
                private_key: sk.into(),
                peer_public_key: pk.into(),
                pre_shared_key: s(peer, "pre_shared_key").map(str::to_string),
                local_address: local,
                mtu: e.get("mtu").and_then(Value::as_u64).map(|m| m as u32),
                awg: None,
            },
        ),
        _ => skip(name, "invalid_credentials"),
    }
}

// ---------------- SIP008 ----------------

pub fn sip008(v: &Value) -> Vec<Item> {
    v.get("servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|sv| {
            let name = s(sv, "remarks").or(s(sv, "id")).unwrap_or("?");
            let extra = match s(sv, "plugin") {
                Some(pl) => match super::plugin::from_sip003(pl, s(sv, "plugin_opts").unwrap_or(""), None) {
                    Ok(e) => Some(e),
                    Err(r) => return skip(name, r),
                },
                None => None,
            };
            match (s(sv, "method"), s(sv, "password")) {
                (Some(m), Some(pw)) => node(
                    name,
                    s(sv, "server"),
                    port_of(sv, "server_port"),
                    with_ss_extra(Protocol::shadowsocks(m, pw), extra, None),
                ),
                _ => skip(name, "invalid_credentials"),
            }
        })
        .collect()
}

// ---------------- WireGuard .conf ----------------

pub fn wireguard_conf(text: &str) -> Item {
    let mut section = String::new();
    let mut iface: Vec<(String, String)> = Vec::new();
    let mut peer: Vec<(String, String)> = Vec::new();
    let mut peers = 0;
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            if section == "[peer]" {
                peers += 1;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let kv = (k.trim().to_ascii_lowercase(), v.trim().to_string());
        match section.as_str() {
            "[interface]" => iface.push(kv),
            "[peer]" if peers == 1 => peer.push(kv), // 只用第一个 peer
            _ => {}
        }
    }
    let get = |list: &[(String, String)], k: &str| list.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone());
    let name = "wireguard";
    let local: Vec<String> = iface
        .iter()
        .filter(|(k, _)| k == "address")
        .flat_map(|(_, v)| v.split(',').map(|a| addr_with_prefix(a.trim())).collect::<Vec<_>>())
        .filter(|a| !a.starts_with('/'))
        .collect();
    let (Some(sk), Some(pk), Some(endpoint)) =
        (get(&iface, "privatekey"), get(&peer, "publickey"), get(&peer, "endpoint"))
    else {
        return skip(name, "invalid_credentials");
    };
    if local.is_empty() {
        return skip(name, "wg_no_local_address");
    }
    let awg = match awg_params(iface.iter().chain(&peer).map(|(k, v)| (k.as_str(), v.clone())), false) {
        Ok(a) => a,
        Err(r) => return skip(name, r),
    };
    let (host, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) => (h.trim_start_matches('[').trim_end_matches(']').to_string(), p.parse().ok()),
        None => (endpoint.clone(), None),
    };
    node(
        name,
        Some(&host),
        port,
        Protocol::Wireguard {
            private_key: sk,
            peer_public_key: pk,
            pre_shared_key: get(&peer, "presharedkey"),
            local_address: local,
            mtu: get(&iface, "mtu").and_then(|m| m.parse().ok()),
            awg,
        },
    )
}

/// AmneziaWG 上游有、这里不接的参数（D137，§9"AmneziaWG 和内核 WireGuard 的做法"）：1.5 版的 J1–J3、Itime，3.x 的
/// 其余几项。配置里有它们时这个节点跳过、原因写出是哪一个：悄悄丢掉会和服务端对不上，连不上还查不出原因
const AWG_UNSUPPORTED: [&str; 14] = [
    "J1",
    "J2",
    "J3",
    "Itime",
    "AdvancedSecurity",
    "ContentPaddingAddition",
    "DisableCookies",
    "HeaderProtectionKey",
    "KeepaliveTimeout",
    "MaxHandshakeAttempts",
    "RandomTrailers",
    "RejectAfterTime",
    "RekeyAfterTime",
    "RekeyTimeout",
];

/// 键值对里的 AmneziaWG 参数（键名不分大小写）。都没有时是 None；有这里不接的参数、值不合法时是跳过的原因
/// （`awg_unsupported_key:键名`、`awg_param_invalid:键名`）。`strict`：键都应该是 AmneziaWG 的参数（Clash 的
/// `amnezia-wg-option`），不认识的也按不接的算；否则（`.conf`）只看 AmneziaWG 的键，别的（DNS、Table 等）不管
fn awg_params<'a>(kv: impl Iterator<Item = (&'a str, String)>, strict: bool) -> Result<Option<AwgParams>, String> {
    let mut a = AwgParams::default();
    let mut any = false;
    for (k, v) in kv {
        let k = k.trim();
        if let Some((key, name)) = AwgParams::KEYS.iter().find(|(key, _)| key.eq_ignore_ascii_case(k)) {
            any = true;
            if a.set(name, v.trim()) != Some(true) {
                return Err(format!("awg_param_invalid:{key}"));
            }
        } else if let Some(key) = AWG_UNSUPPORTED.iter().find(|key| key.eq_ignore_ascii_case(k)) {
            return Err(format!("awg_unsupported_key:{key}"));
        } else if strict {
            // 外来的键名只在是短的字母数字时写进原因
            let shown = k.len() <= 32 && !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            return Err(format!("awg_unsupported_key:{}", if shown { k } else { "?" }));
        }
    }
    if let Some(bad) = a.problem() {
        let key = AwgParams::KEYS.iter().find(|(_, n)| *n == bad).map_or(bad, |(k, _)| k);
        return Err(format!("awg_param_invalid:{key}"));
    }
    Ok(any.then_some(a))
}
