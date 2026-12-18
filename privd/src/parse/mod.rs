//! 外来数据的解析（DESIGN.md D53、§11.5、D41）。
//!
//! 只在 privparse 进程里运行：无特权、受资源限制、网络只能经控制面入站。
//! 输出的结构化结果交给 privd，privd 按固定结构和长度上限再校验一遍才用。
//!
//! 一个输入框接收所有内容，自动识别：
//! - 分享链接（一行一个，或 base64 编码的列表）
//! - Clash / mihomo 的 YAML（proxies 列表）
//! - sing-box 的 JSON（outbounds / endpoints）
//! - SIP008 的 JSON
//! - WireGuard 的 .conf
//! - OpenVPN 的 .ovpn（D121）
//!
//! 支持的协议见 DESIGN.md §9（第一到第三批：D116、D120、D121）。
//! 识别得出但还不支持的协议、"剩余流量""到期时间"这类占位节点，都列为跳过并说明原因。

pub mod b64;
pub mod boot;
pub mod fetch;
mod formats;
mod links;
mod ovpn;
mod plugin;
pub mod portal;
pub mod release;
pub mod time;
pub mod trace;
pub mod url;
pub(crate) mod v2;

use crate::model::Protocol;
use serde::{Deserialize, Serialize};

/// 单个节点名的最大长度（字符）
pub const MAX_NAME: usize = 64;
/// 一次最多导入多少个节点
pub const MAX_NODES: usize = 2000;
/// 输入（订阅内容）最大字节数
pub const MAX_INPUT: usize = 4 << 20;

/// 解析出来的一个节点。host 可能是域名，由 privparse 经隧道解析成地址。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedNode {
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(flatten)]
    pub protocol: Protocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub name: String,
    /// 原因代码，界面翻译（§12.1）
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Parsed {
    /// share_links / base64 / clash / singbox / sip008 / wireguard_conf / ovpn
    pub format: String,
    pub nodes: Vec<ParsedNode>,
    pub skipped: Vec<Skipped>,
}

pub(crate) type Item = Result<ParsedNode, Skipped>;

// ---------------- privd 和 privparse 之间的协议（stdin / stdout 上各一个 JSON） ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRequest {
    /// 用户粘贴的内容：分享链接、订阅地址、配置文件内容
    pub input: String,
    /// 经哪个控制面 SOCKS 入站联网（某条线路的，§8.1）。没有时不能拉订阅、不能解析域名
    pub socks: Option<fetch::Socks>,
    /// 经隧道查询域名用的 DNS 服务器
    pub dns: std::net::IpAddr,
    /// 额外信任的 CA 的 PEM 文本（只给模拟环境测试用；privd 读好文件放进来，privparse 在沙箱里读不到文件）
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
    /// 首次配置（D76）：不联网，带域名的节点原样放进 `unresolved`，由 privd 做引导解析。
    /// 这时订阅内容已经由引导解析拉回来，放在 input 里
    #[serde(default)]
    pub defer_hosts: bool,
    /// 只查这些名字的 ECH 配置（D117 的定时刷新），不解析 input
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ech_lookup: Vec<String>,
    /// 只经隧道解析这些主机名（管理界面表单加的节点，例如 OpenConnect，D121），不解析 input
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolve: Vec<String>,
}

/// 一个主机名的解析结果（`resolve`）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolved {
    pub name: String,
    #[serde(default)]
    pub addresses: Vec<std::net::IpAddr>,
    /// 解析不出来时的原因码
    #[serde(default)]
    pub error: Option<String>,
}

/// 一次最多解析多少个名字（`resolve`）
pub const MAX_RESOLVE: usize = 8;

/// 一次 ECH 配置的查询结果（D117）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchFound {
    pub name: String,
    /// 标准 base64；查不到时没有
    #[serde(default)]
    pub config: Option<String>,
}

/// 一次最多查多少个不同名字的 ECH 配置（经 CDN 的节点通常共用几个名字）
pub const MAX_ECH_NAMES: usize = 64;

/// 一个导入的节点：在 ParsedNode 基础上加上经隧道解析出来的地址
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportedNode {
    pub name: String,
    pub host: String,
    pub addresses: Vec<std::net::IpAddr>,
    pub port: u16,
    #[serde(flatten)]
    pub protocol: Protocol,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportResult {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub nodes: Vec<ImportedNode>,
    #[serde(default)]
    pub skipped: Vec<Skipped>,
    /// 输入是订阅地址时：地址本身（加密保存，以后定时更新用）
    #[serde(default)]
    pub subscription_url: Option<String>,
    #[serde(default)]
    pub userinfo: Option<fetch::UserInfo>,
    /// defer_hosts 时：地址是域名、还没解析的节点
    #[serde(default)]
    pub unresolved: Vec<ParsedNode>,
    /// ech_lookup 时：每个名字的结果
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ech: Vec<EchFound>,
    /// resolve 时：每个名字的结果
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved: Vec<Resolved>,
}

impl ImportResult {
    pub fn error(code: impl Into<String>) -> Self {
        ImportResult { ok: false, error: Some(code.into()), ..Default::default() }
    }
}

/// 查一组名字的 ECH 配置（经隧道，D117）。名字不合格、超出个数的不查
fn ech_lookup(names: &[String], socks: &fetch::Socks, dns: std::net::IpAddr) -> Vec<EchFound> {
    let mut out: Vec<EchFound> = Vec::new();
    for name in names {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if out.len() >= MAX_ECH_NAMES || out.iter().any(|e| e.name == name) || !crate::ech::valid_public_name(&name) {
            continue;
        }
        let config = fetch::ech_config(&name, socks, dns);
        out.push(EchFound { name, config });
    }
    out
}

/// 开着 ECH、没给配置的节点：经隧道查（同一个名字只查一次）。查不到的留空，由 privd 决定沿用存着的配置还是跳过
fn fill_ech(nodes: &mut [ImportedNode], socks: &fetch::Socks, dns: std::net::IpAddr) {
    let mut names: Vec<String> = Vec::new();
    for n in nodes.iter() {
        if let Some(t) = n.protocol.tls().filter(|t| t.ech.as_ref().is_some_and(|e| e.config.is_empty())) {
            let q = t.ech_lookup_name().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
            if !names.contains(&q) {
                names.push(q);
            }
        }
    }
    if names.is_empty() {
        return;
    }
    let found = ech_lookup(&names, socks, dns);
    for n in nodes.iter_mut() {
        let tls = match &mut n.protocol {
            Protocol::Trojan { tls, .. } => Some(tls),
            Protocol::Vmess { tls, .. } | Protocol::Vless { tls, .. } => tls.as_mut(),
            _ => None,
        };
        let Some(t) = tls else { continue };
        let q = t.ech_lookup_name().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
        if let Some(e) = t.ech.as_mut().filter(|e| e.config.is_empty()) {
            if let Some(c) = found.iter().find(|f| f.name == q).and_then(|f| f.config.clone()) {
                e.config = c;
            }
        }
    }
}

/// privparse 做的全部事情：需要时拉订阅、解析、经隧道解析域名、查 ECH 配置。
pub fn run_import(req: &ImportRequest) -> ImportResult {
    if !req.ech_lookup.is_empty() {
        let Some(socks) = &req.socks else { return ImportResult::error("fetch_unavailable") };
        return ImportResult { ok: true, ech: ech_lookup(&req.ech_lookup, socks, req.dns), ..Default::default() };
    }
    if !req.resolve.is_empty() {
        let Some(socks) = &req.socks else { return ImportResult::error("fetch_unavailable") };
        let resolved = req
            .resolve
            .iter()
            .take(MAX_RESOLVE)
            .map(|name| match fetch::resolve(name, socks, req.dns) {
                Ok(addresses) => Resolved { name: name.clone(), addresses, error: None },
                Err(e) => Resolved { name: name.clone(), addresses: vec![], error: Some(e) },
            })
            .collect();
        return ImportResult { ok: true, resolved, ..Default::default() };
    }
    let input = req.input.trim();
    let is_url = input.starts_with("http://") || input.starts_with("https://");
    let (text, userinfo) = if is_url {
        let Some(socks) = &req.socks else { return ImportResult::error("fetch_unavailable") };
        match fetch::fetch(input, socks, req.dns, req.extra_ca_pem.as_deref()) {
            Ok(f) => (f.body, f.userinfo),
            Err(e) => return ImportResult::error(e),
        }
    } else {
        (input.to_string(), None)
    };
    let parsed = match parse(&text) {
        Ok(p) => p,
        Err(e) => return ImportResult::error(e),
    };
    let mut out = ImportResult {
        ok: true,
        format: parsed.format,
        skipped: parsed.skipped,
        subscription_url: is_url.then(|| input.to_string()),
        userinfo,
        ..Default::default()
    };
    let mut cache: std::collections::HashMap<String, Result<Vec<std::net::IpAddr>, String>> = Default::default();
    for n in parsed.nodes {
        let addrs = if let Ok(ip) = n.host.parse::<std::net::IpAddr>() {
            Ok(vec![ip])
        } else if req.defer_hosts {
            out.unresolved.push(n);
            continue;
        } else if let Some(socks) = &req.socks {
            cache.entry(n.host.clone()).or_insert_with(|| fetch::resolve(&n.host, socks, req.dns)).clone()
        } else {
            Err("resolve_unavailable".into())
        };
        match addrs {
            Ok(addresses) => out.nodes.push(ImportedNode {
                name: n.name,
                host: n.host,
                addresses,
                port: n.port,
                protocol: n.protocol,
            }),
            Err(e) => out.skipped.push(Skipped { name: n.name, reason: e }),
        }
    }
    if let Some(socks) = &req.socks {
        fill_ech(&mut out.nodes, socks, req.dns);
    }
    out
}

pub(crate) fn skip(name: &str, reason: impl Into<String>) -> Item {
    Err(Skipped { name: clean_name(name), reason: reason.into() })
}

/// 节点名：去掉控制字符、首尾空白，截断到 MAX_NAME
pub fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(MAX_NAME).collect()
}

/// 订阅里常见的占位节点：只是用来显示流量和到期时间，不是真正的节点（D41）
fn is_placeholder(name: &str) -> bool {
    let n = name.to_lowercase();
    ["剩余流量", "剩余", "到期", "过期", "官网", "套餐", "重置", "expire", "traffic", "remaining", "官方网站"]
        .iter()
        .any(|w| n.contains(w))
}

fn finish(format: &str, items: Vec<Item>) -> Parsed {
    let mut p = Parsed { format: format.into(), ..Default::default() };
    for it in items {
        match it {
            Ok(n) if is_placeholder(&n.name) => p.skipped.push(Skipped { name: n.name, reason: "placeholder".into() }),
            Ok(n) if p.nodes.len() >= MAX_NODES => p.skipped.push(Skipped { name: n.name, reason: "too_many".into() }),
            Ok(n) => p.nodes.push(n),
            Err(s) => p.skipped.push(s),
        }
    }
    p
}

fn looks_like_links(t: &str) -> bool {
    t.lines().any(|l| {
        let l = l.trim();
        l.find("://").is_some_and(|i| i > 0 && l[..i].bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
    })
}

/// 自动识别格式并解析。完全认不出时返回错误代码。
pub fn parse(text: &str) -> Result<Parsed, String> {
    if text.len() > MAX_INPUT {
        return Err("input_too_large".into());
    }
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Err("empty".into());
    }
    if t.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(t).map_err(|_| "invalid_json".to_string())?;
        if v.get("servers").is_some() {
            return Ok(finish("sip008", formats::sip008(&v)));
        }
        if v.get("outbounds").is_some() || v.get("endpoints").is_some() {
            return Ok(finish("singbox", formats::singbox(&v)));
        }
        return Err("unknown_json".into());
    }
    if t.contains("[Interface]") {
        return Ok(finish("wireguard_conf", vec![formats::wireguard_conf(t)]));
    }
    if ovpn::looks_like(t) {
        return Ok(finish("ovpn", ovpn::parse(t)));
    }
    if t.lines().any(|l| l.trim_end() == "proxies:" || l.starts_with("proxies:")) {
        return formats::clash(t).map(|items| finish("clash", items));
    }
    if looks_like_links(t) {
        return Ok(finish("share_links", links::parse_lines(t)));
    }
    if let Some(decoded) = b64::decode_str(t) {
        if looks_like_links(&decoded) {
            return Ok(finish("base64", links::parse_lines(&decoded)));
        }
    }
    Err("unknown_format".into())
}

#[cfg(test)]
mod tests;
