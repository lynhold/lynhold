//! 数据模型校验（§11.3 第 1 步）。
//!
//! 按 §12.1，这里只返回错误码和涉及的对象，文案由界面翻译。
//! Error 阻止保存；Warning、Notice 只提示（D64、D66 的"只提示，不限制"）。

use crate::model::{Chain, Model, Node, Policy, Protocol, Transport};
use serde::Serialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warning,
    Notice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub level: Level,
    pub code: &'static str,
    /// 涉及的对象 id。
    pub object: String,
    /// 给开发者看的补充信息（不给用户直接显示）。
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl Issue {
    pub(crate) fn new(level: Level, code: &'static str, object: &str, detail: impl Into<String>) -> Self {
        Issue { level, code, object: object.to_string(), detail: detail.into() }
    }
}

pub fn has_errors(issues: &[Issue]) -> bool {
    issues.iter().any(|i| i.level == Level::Error)
}

/// id 只允许小写字母、数字和连字符：它们会拼进 sing-box 的标签（用 '.' 分隔），
/// 不能让一个 id 伪装成另一个标签。
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
}

/// 节点地址的分类（D66）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrClass {
    Public,
    /// 私有、链路本地、共享地址：只提示（"这个节点在局域网里"）。
    Local,
    /// 回环、组播、未指定、广播：不是有效的节点地址。
    Invalid,
}

pub fn classify(addr: &IpAddr) -> AddrClass {
    match addr {
        IpAddr::V4(a) => {
            if a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.octets()[0] == 0
                || a.octets()[0] >= 240
            {
                AddrClass::Invalid
            } else if a.is_private() || a.is_link_local() || is_shared(a) {
                AddrClass::Local
            } else {
                AddrClass::Public
            }
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return classify(&IpAddr::V4(v4));
            }
            let seg = a.segments();
            if a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0)
            {
                AddrClass::Invalid
            } else if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
                AddrClass::Local
            } else {
                AddrClass::Public
            }
        }
    }
}

fn is_shared(a: &Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

const SS_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
];

/// 导入时认的 VMess 加密方式（D43、D116）。none、zero、auto 发给引擎时换成要加密的写法（singbox::vmess_security，D151）
const VMESS_SECURITY: &[&str] = &["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"];

/// TUIC 的拥塞控制和 UDP 转发方式、Snell v4 的混淆和 v6 的模式、simple-obfs 的模式（D120，引擎认的取值）
const TUIC_CC: &[&str] = &["cubic", "new_reno", "bbr"];
const TUIC_RELAY: &[&str] = &["native", "quic"];
const SNELL_OBFS: &[&str] = &["none", "http", "tls"];
const SNELL_MODES: &[&str] = &["default", "unshaped", "unsafe-raw"];
const OBFS_MODES: &[&str] = &["http", "tls"];

/// 插件的主机、路径，ShadowTLS 的 SNI（D120）：和 tls_text_ok 一样，再不许有 `;`（SIP003 参数的分隔符）
fn plugin_text_ok(s: &str) -> bool {
    tls_text_ok(s) && !s.contains(';')
}

/// uTLS 指纹：隧道程序认的那几种，空的等于 chrome（存下的 REALITY 节点可能是空的）
fn fingerprint_ok(f: &str) -> bool {
    f.is_empty() || crate::model::UTLS_FINGERPRINTS.contains(&f)
}

/// SNI、Host、路径、服务名、ALPN：不能有空白和控制字符，最长 1024
fn tls_text_ok(s: &str) -> bool {
    s.len() <= 1024 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// 一个群组最多限定多少个出口国家（D127）
pub const MAX_EXIT_COUNTRIES: usize = 50;

/// ISO 3166-1 的两个大写字母（D127）。离线库里"没有国家"的 ZZ 不算
pub fn country_code_ok(c: &str) -> bool {
    c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) && c != "ZZ"
}

pub fn check(m: &Model) -> Vec<Issue> {
    check_scoped(m).into_iter().map(|(_, i)| i).collect()
}

/// 提示属于哪一类对象：订阅更新判断"新出现的提示"时按它找提示的归属（节点的提示归到节点所在的群组，D89）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Node,
    Chain,
    Subscription,
    /// 其余（id、群组、网段、线路模式、上联口……）
    Model,
}

/// 同 check，每条提示带上它属于哪一类对象（节点、线路、订阅、其余）
pub fn check_scoped(m: &Model) -> Vec<(Scope, Issue)> {
    use Level::*;
    let mut out = Vec::new();
    // 每一段检查完，这一段新加的提示记上它的类别（scope[i] 是 out[i] 的）
    let mut scope: Vec<Scope> = Vec::new();

    // ---- id：格式和唯一性 ----
    let mut seen = HashSet::new();
    let all_ids = m
        .nodes
        .iter()
        .map(|n| ("node", n.id.as_str()))
        .chain(m.groups.iter().map(|g| ("group", g.id.as_str())))
        .chain(m.chains.iter().map(|c| ("chain", c.id.as_str())))
        .chain(m.segments.iter().map(|s| ("segment", s.id.as_str())));
    for (kind, id) in all_ids {
        let reserved_chain = kind == "chain"
            && (id == crate::singbox::SYSTEM_SELECTOR
                || id == crate::singbox::PROBE_SELECTOR
                || id == crate::singbox::PROBE_L3_SELECTOR
                || id.strip_prefix("seg").is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())));
        if !valid_id(id) || reserved_chain {
            out.push(Issue::new(Error, "id_invalid", id, kind));
        }
        if !seen.insert((kind, id)) {
            out.push(Issue::new(Error, "id_duplicate", id, kind));
        }
    }

    // 每个网段、system、每条线路一个控制面 SOCKS 入站，再加测节点出口的两个（D127），端口段有限（D124）
    if m.segments.len() + 1 + m.chains.len() + 2 > crate::singbox::CTL_PORT_COUNT {
        out.push(Issue::new(Error, "chain_too_many", "", m.chains.len().to_string()));
    }

    // D137：AmneziaWG 节点都在内核里跑，接口最多 8 个
    let awg = crate::kwg::awg_nodes(m).len();
    if awg > crate::kwg::MAX_IFACES {
        out.push(Issue::new(Error, "awg_too_many", "", awg.to_string()));
    }

    // ---- 节点 ----
    scope.resize(out.len(), Scope::Model);
    for n in &m.nodes {
        check_node(n, &mut out);
    }
    scope.resize(out.len(), Scope::Node);

    // ---- 群组 ----
    for g in &m.groups {
        if g.members.is_empty() {
            out.push(Issue::new(Error, "group_empty", &g.id, ""));
        }
        let mut uniq = HashSet::new();
        for mem in &g.members {
            if m.node(mem).is_none() {
                out.push(Issue::new(Error, "group_member_missing", &g.id, mem.clone()));
            }
            if !uniq.insert(mem) {
                out.push(Issue::new(Error, "group_member_duplicate", &g.id, mem.clone()));
            }
        }
        if let Some(sel) = &g.selected {
            if g.policy != Policy::Manual || !g.members.contains(sel) {
                out.push(Issue::new(Error, "group_selected_invalid", &g.id, sel.clone()));
            }
        }
        // 只用从这些国家出去的节点（D127）：两个大写字母、不重复、最多 MAX_EXIT_COUNTRIES 个
        let mut seen = HashSet::new();
        if g.exit_countries.len() > MAX_EXIT_COUNTRIES
            || g.exit_countries.iter().any(|c| !country_code_ok(c) || !seen.insert(c.as_str()))
        {
            out.push(Issue::new(Error, "group_countries_invalid", &g.id, ""));
        }
    }

    // ---- 线路 ----
    scope.resize(out.len(), Scope::Model);
    for c in &m.chains {
        check_chain(m, c, &mut out);
    }
    scope.resize(out.len(), Scope::Chain);
    // ---- Tailscale（D86）：一个引擎里只能有一个 tailscale 端点（sing-box 的限制：同一个进程里两个端点都不通），
    // 也就是所有线路里只能有一跳用到 Tailscale 节点，那个群组里也只能有一个 Tailscale 节点 ----
    let ts_uses: Vec<(&str, &str)> = m
        .chains
        .iter()
        .flat_map(|c| c.hops.iter().map(move |g| (c.id.as_str(), g)))
        .filter_map(|(c, g)| m.group(g).map(|g| (c, g)))
        .flat_map(|(c, g)| g.members.iter().map(move |n| (c, n.as_str())))
        .filter(|(_, n)| m.node(n).is_some_and(|n| n.protocol.is_tailscale()))
        .collect();
    if ts_uses.len() > 1 {
        for (c, n) in &ts_uses {
            out.push(Issue::new(Error, "ts_one_endpoint", c, n.to_string()));
        }
    }

    // ---- 网段 ----
    let mut idx = HashSet::new();
    if m.segments.is_empty() {
        out.push(Issue::new(Error, "no_segments", "", ""));
    }
    for s in &m.segments {
        if s.index == 0 || s.index == 255 {
            out.push(Issue::new(Error, "segment_index_invalid", &s.id, s.index.to_string()));
        }
        if !idx.insert(s.index) {
            out.push(Issue::new(Error, "segment_index_duplicate", &s.id, s.index.to_string()));
        }
        if let Some(c) = &s.chain {
            if m.chain(c).is_none() {
                out.push(Issue::new(Error, "segment_chain_missing", &s.id, c.clone()));
            }
        }
    }

    // ---- 线路模式 ----
    if m.chain(&m.exit_mode.active).is_none() {
        out.push(Issue::new(Error, "active_chain_missing", &m.exit_mode.active, ""));
    }
    if m.chain(&m.system_chain).is_none() {
        out.push(Issue::new(Error, "system_chain_missing", &m.system_chain, ""));
    }
    if let Some(p) = &m.ula_prefix {
        let ok = p.split_once('/').is_some_and(|(a, l)| {
            l == "48" && a.parse::<std::net::Ipv6Addr>().is_ok_and(|a| (a.segments()[0] & 0xff00) == 0xfd00)
        });
        if !ok {
            out.push(Issue::new(Error, "ula_prefix_invalid", "", p.clone()));
        }
    }
    for (dev, mac) in &m.uplink_macs {
        if !crate::model::valid_uplink_mac(mac) {
            out.push(Issue::new(Error, "uplink_mac_invalid", dev, mac.clone()));
        }
    }
    // 地址方式可以给此刻不用的网线上联口（WiFi 上联时留着，换回来不用重填，§6.8）；是不是这个平台的上联口由 privd 查
    for (dev, mode) in &m.uplink_addr {
        check_uplink_addr(dev, mode, &mut out);
    }
    check_wifi_networks(&m.wifi_networks, &mut out);
    check_devices(&m.devices, &mut out);
    check_device_lines(m, &mut out);
    for u in &m.uplinks {
        if u.is_empty()
            || u.len() > 15
            || !u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            out.push(Issue::new(Error, "uplink_name_invalid", u, ""));
        }
    }
    scope.resize(out.len(), Scope::Model);
    for sub in &m.subscriptions {
        if !valid_id(&sub.id) {
            out.push(Issue::new(Error, "id_invalid", &sub.id, "subscription"));
        }
        if m.group(&sub.group).is_none() {
            out.push(Issue::new(Error, "subscription_group_missing", &sub.id, sub.group.clone()));
        }
        let scheme_ok = sub.url.starts_with("https://") || sub.url.starts_with("http://");
        if !scheme_ok || sub.url.len() > 2048 || sub.url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            out.push(Issue::new(Error, "subscription_url_invalid", &sub.id, ""));
        }
        // 用户删掉的节点的记录（D89）：SHA-256 的十六进制，最多和一次导入的节点一样多
        let digest_ok =
            |d: &String| d.len() == 64 && d.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if sub.dropped.len() > crate::parse::MAX_NODES || !sub.dropped.iter().all(digest_ok) {
            out.push(Issue::new(Error, "subscription_dropped_invalid", &sub.id, ""));
        }
        if sub.url.starts_with("http://") {
            // 订阅地址经隧道访问，但明文 http 让出口之后的网络能看到和篡改节点列表
            out.push(Issue::new(Warning, "subscription_plain_http", &sub.id, ""));
        }
    }
    scope.resize(out.len(), Scope::Subscription);
    check_split(m, &mut out);
    // 回显地址（D136：管理界面上能填）：http://，样子和测延迟的地址一样（可见的 ASCII、不超过 512 字节）。
    // 它原样进 privd 自己发的请求行，空格、换行会变成别的请求头
    if let Some(u) = &m.echo_url {
        if crate::singbox::parse_http_url(u).is_none() || !probe_url_ok(u) {
            out.push(Issue::new(Error, "echo_url_invalid", "", u.clone()));
        }
    }
    // 测延迟的地址：最低延迟群组（urltest）直接用它；没有回显地址时健康检查也用它，经 Clash API 的延迟测试，
    // 那里 http:// 的地址会被换成 sing-box 自己的默认地址（发现 63），健康检查永远不通，所以这时只收 https://
    if !probe_url_ok(&m.probe_url) || (m.echo_url.is_none() && !m.probe_url.starts_with("https://")) {
        out.push(Issue::new(Error, "probe_url_invalid", "", m.probe_url.clone()));
    }
    if m.uplinks.is_empty() {
        out.push(Issue::new(Error, "no_uplinks", "", ""));
    }
    scope.resize(out.len(), Scope::Model);
    scope.into_iter().zip(out).collect()
}

/// 分流规则最多几条（D99）
pub const SPLIT_MAX_RULES: usize = 64;
/// 所有规则的条目加起来最多几个
pub const SPLIT_MAX_ENTRIES: usize = 1000;
/// 所有规则的条目加起来最多多少字节：整张表经管理界面的一个请求提交（privweb 的请求体上限 256 KiB）
pub const SPLIT_MAX_BYTES: usize = 64 * 1024;

/// 分流规则（D99，§8.6）。条目是用户访问的网站：提示的细节里只写"第几类的第几个"（`domains[3]`），不写内容
/// 测延迟的地址的样子：http:// 或 https://，主机部分只有字母、数字和 `.-:[]`，整个地址是可见的 ASCII、
/// 不超过 512 字节（它原样进引擎配置和 Clash API 的查询）
fn probe_url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")) else {
        return false;
    };
    let host = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    u.len() <= 512
        && u.bytes().all(|b| b.is_ascii_graphic())
        && host.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'[')
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
}

fn check_split(m: &Model, out: &mut Vec<Issue>) {
    use Level::*;
    let rules = &m.split_rules;
    if rules.len() > SPLIT_MAX_RULES {
        out.push(Issue::new(Error, "split_too_many", "", rules.len().to_string()));
    }
    let entries: usize = rules.iter().map(|r| r.entries()).sum();
    let bytes: usize = rules
        .iter()
        .flat_map(|r| r.domains.iter().chain(&r.suffixes).chain(&r.keywords).chain(&r.cidrs))
        .map(String::len)
        .sum();
    if entries > SPLIT_MAX_ENTRIES || bytes > SPLIT_MAX_BYTES {
        out.push(Issue::new(Error, "split_too_large", "", format!("{entries} {bytes}")));
    }
    let mut ids = HashSet::new();
    for r in rules {
        if !valid_id(&r.id) {
            out.push(Issue::new(Error, "id_invalid", &r.id, "split"));
        }
        if !ids.insert(r.id.as_str()) {
            out.push(Issue::new(Error, "id_duplicate", &r.id, "split"));
        }
        let name = r.name.trim();
        if name.is_empty()
            || name != r.name
            || r.name.chars().count() > crate::parse::MAX_NAME
            || r.name.chars().any(char::is_control)
        {
            out.push(Issue::new(Error, "split_name_invalid", &r.id, ""));
        }
        if m.chain(&r.chain).is_none() {
            out.push(Issue::new(Error, "split_chain_missing", &r.id, r.chain.clone()));
        }
        if r.entries() == 0 {
            out.push(Issue::new(Error, "split_rule_empty", &r.id, ""));
        }
        for (field, list) in [("domains", &r.domains), ("suffixes", &r.suffixes)] {
            for (i, d) in list.iter().enumerate() {
                if !split_domain_ok(d) {
                    out.push(Issue::new(Error, "split_domain_invalid", &r.id, format!("{field}[{i}]")));
                }
            }
        }
        for (i, k) in r.keywords.iter().enumerate() {
            if !split_keyword_ok(k) {
                out.push(Issue::new(Error, "split_keyword_invalid", &r.id, format!("keywords[{i}]")));
            }
        }
        for (i, c) in r.cidrs.iter().enumerate() {
            match parse_cidr(c) {
                Some((a, l)) if format_cidr(a, l) == *c => {
                    if split_cidr_reserved(m, a, l) {
                        out.push(Issue::new(Error, "split_cidr_reserved", &r.id, format!("cidrs[{i}]")));
                    }
                }
                _ => out.push(Issue::new(Error, "split_cidr_invalid", &r.id, format!("cidrs[{i}]"))),
            }
        }
    }
}

/// 分流规则里的域名（完整域名或后缀）：小写的 ASCII 主机名，不是 IP 地址的写法（IP 地址写进 IP 段）
pub fn split_domain_ok(d: &str) -> bool {
    crate::model::host_name_ok(d)
        && !d.bytes().any(|b| b.is_ascii_uppercase())
        && d.parse::<IpAddr>().is_err()
        && !d.split('.').all(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// 关键字：1–63 个字符，小写字母、数字、连字符和点
pub fn split_keyword_ok(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 63
        && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// "a.b.c.d/len"、"x::/len" -> (网络地址, 前缀长度)。主机位不是 0 时网络地址照原样（调用方按需比较规范写法）
pub fn parse_cidr(c: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = c.split_once('/')?;
    let a: IpAddr = a.parse().ok()?;
    if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let l: u8 = l.parse().ok()?;
    let max = if a.is_ipv4() { 32 } else { 128 };
    (l <= max).then_some((a, l))
}

/// 主机位清零以后的规范写法
pub fn format_cidr(a: IpAddr, l: u8) -> String {
    match a {
        IpAddr::V4(v) => {
            let mask = if l == 0 { 0 } else { u32::MAX << (32 - l) };
            format!("{}/{l}", Ipv4Addr::from(u32::from(v) & mask))
        }
        IpAddr::V6(v) => {
            let mask = if l == 0 { 0 } else { u128::MAX << (128 - l) };
            format!("{}/{l}", std::net::Ipv6Addr::from(u128::from(v) & mask))
        }
    }
}

/// a/l 整个落在 b/bl 里
fn cidr_within(a: IpAddr, l: u8, b: &str) -> bool {
    let Some((b, bl)) = parse_cidr(b) else { return false };
    if l < bl {
        return false;
    }
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bl == 0 { 0 } else { u32::MAX << (32 - bl) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bl == 0 { 0 } else { u128::MAX << (128 - bl) };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// IP 段整个落在用不到的地址里：FakeIP（经本设备解析的连接按域名匹配）、客户端网段（10.88.0.0/16）和 ULA 前缀
/// （发往本设备和局域网的连接不经隧道）、tun 的地址，以及回环、组播、链路本地。这样的规则永远不会命中
fn split_cidr_reserved(m: &Model, a: IpAddr, l: u8) -> bool {
    use crate::singbox::{FAKEIP_V4, FAKEIP_V6, TUN_V4, TUN_V6};
    let mut reserved = vec![
        FAKEIP_V4.to_string(),
        FAKEIP_V6.to_string(),
        TUN_V4.to_string(),
        TUN_V6.to_string(),
        "10.88.0.0/16".into(),
        "127.0.0.0/8".into(),
        "224.0.0.0/4".into(),
        "169.254.0.0/16".into(),
        "::1/128".into(),
        "ff00::/8".into(),
        "fe80::/10".into(),
    ];
    reserved.extend(m.ula_prefix.clone());
    reserved.iter().any(|r| cidr_within(a, l, r))
}

/// 一个上联口的地址方式（D75）。还没有配置时单独设的方式（首次配置之前）也用它校验。
pub fn check_uplink_addr(dev: &str, mode: &crate::model::UplinkAddr, out: &mut Vec<Issue>) {
    use crate::model::UplinkAddr;
    use Level::*;
    // 账号密码会写进 pppd 的选项文件：不能有控制字符，长度有限
    let text_ok = |t: &str| !t.is_empty() && t.len() <= 128 && !t.chars().any(char::is_control);
    match mode {
        UplinkAddr::Dhcp => {}
        UplinkAddr::Static { address, gateway } => {
            if crate::model::parse_static(address, gateway).is_none() {
                out.push(Issue::new(Error, "uplink_static_invalid", dev, format!("{address} {gateway}")));
            }
        }
        UplinkAddr::Pppoe { username, password } => {
            if !text_ok(username) || !text_ok(password) {
                out.push(Issue::new(Error, "uplink_pppoe_invalid", dev, ""));
            }
            // ppp-<网卡名> 也是网卡名，最长 15 个字符
            if dev.len() > 11 {
                out.push(Issue::new(Error, "uplink_name_invalid", dev, ""));
            }
        }
    }
}

/// WiFi 上联最多记住几个网络（§6.8）
pub const WIFI_MAX_NETWORKS: usize = 32;

/// WiFi 上联记住的网络（§6.8）：名称和密码的规则和自己的 WiFi 一样（wifi.rs 的 validate：名称 1–32 字节、没有控制字符，
/// 密码 8–63 个可打印 ASCII 字符），名称不重复；设备绑定模式下保存的 MAC 合法、各不相同。问题里不带名称（不进日志）
pub fn check_wifi_networks(nets: &[crate::model::WifiNetwork], out: &mut Vec<Issue>) {
    use Level::*;
    if nets.len() > WIFI_MAX_NETWORKS {
        out.push(Issue::new(Error, "wifi_too_many", "", nets.len().to_string()));
    }
    for (i, n) in nets.iter().enumerate() {
        let at = i.to_string();
        if n.ssid.is_empty() || n.ssid.len() > 32 || n.ssid.chars().any(char::is_control) {
            out.push(Issue::new(Error, "wifi_ssid_invalid", &at, ""));
        }
        if let Some(k) = &n.key {
            if !(8..=63).contains(&k.len()) || !k.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                out.push(Issue::new(Error, "wifi_password_invalid", &at, ""));
            }
        }
        if n.mac.as_deref().is_some_and(|m| !crate::model::valid_uplink_mac(m)) {
            out.push(Issue::new(Error, "wifi_mac_invalid", &at, ""));
        }
        if nets[..i].iter().any(|o| o.ssid == n.ssid) {
            out.push(Issue::new(Error, "wifi_ssid_duplicate", &at, ""));
        }
        if n.mac.is_some() && nets[..i].iter().any(|o| o.mac == n.mac) {
            out.push(Issue::new(Error, "wifi_mac_duplicate", &at, ""));
        }
    }
}

/// 设备页记下的设备（D131）最多几台
pub const DEVICES_MAX: usize = 256;
/// 设备名字最长几个字符
pub const DEVICE_NAME_MAX: usize = 64;

/// 设备页记下的设备（D131）：MAC 是单播、不重复，名字不空、不太长、没有控制字符，什么都没记的不该留着；
/// 指定的线路（D148）的内部地址不重复、在 1–254 里（线路存不存在在 check_device_lines 里查）
pub fn check_devices(devs: &[crate::model::Device], out: &mut Vec<Issue>) {
    use Level::*;
    if devs.len() > DEVICES_MAX {
        out.push(Issue::new(Error, "devices_too_many", "", devs.len().to_string()));
    }
    for (i, d) in devs.iter().enumerate() {
        let name_ok = d.name.as_deref().is_none_or(|n| {
            !n.trim().is_empty() && n.chars().count() <= DEVICE_NAME_MAX && !n.chars().any(char::is_control)
        });
        if !crate::model::valid_client_mac(&d.mac)
            || !name_ok
            || d.is_empty()
            || d.line.as_ref().is_some_and(|l| {
                !(1..=254).contains(&l.slot) || devs[..i].iter().any(|o| o.line.as_ref().is_some_and(|x| x.slot == l.slot))
            })
            || devs[..i].iter().any(|o| o.mac == d.mac)
        {
            out.push(Issue::new(Error, "device_invalid", &i.to_string(), ""));
        }
    }
}

/// 指定给设备的线路（D148）要存在
fn check_device_lines(m: &Model, out: &mut Vec<Issue>) {
    for (i, d) in m.devices.iter().enumerate() {
        if d.line.as_ref().is_some_and(|l| m.chain(&l.chain).is_none()) {
            out.push(Issue::new(Level::Error, "device_chain_missing", &i.to_string(), ""));
        }
    }
}

/// 一个 Tailscale 节点本身（D86）。没有地址和端口；做第一跳的规则在 check_chain 里
fn check_tailscale(n: &Node, out: &mut Vec<Issue>) {
    use Level::*;
    let Protocol::Tailscale { control_url, auth_key, exit_node, hostname, servers } = &n.protocol else { return };
    let control = crate::model::ts_control(control_url);
    match &control {
        None => out.push(Issue::new(Error, "ts_control_url_invalid", &n.id, "")),
        // 用 Tailscale 官方的协调服务器：可以，但它知道这台设备和所有对端（§17），说一句
        Some((h, _)) if h == "tailscale.com" || h.ends_with(".tailscale.com") => {
            out.push(Issue::new(Notice, "ts_official_control", &n.id, ""))
        }
        Some(_) => {}
    }
    if auth_key.trim().is_empty() {
        out.push(Issue::new(Error, "credential_missing", &n.id, "auth_key"));
    } else if auth_key.len() > 512 || auth_key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        out.push(Issue::new(Error, "ts_auth_key_invalid", &n.id, ""));
    }
    if let Some(e) = exit_node {
        let ok =
            !e.is_empty() && e.len() <= 253 && e.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:_".contains(&b));
        if !ok {
            out.push(Issue::new(Error, "ts_exit_node_invalid", &n.id, ""));
        }
    }
    if let Some(h) = hostname {
        let ok = !h.is_empty()
            && h.len() <= 63
            && !h.starts_with('-')
            && !h.ends_with('-')
            && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            out.push(Issue::new(Error, "ts_hostname_invalid", &n.id, ""));
        }
    }
    if servers.len() > 8 {
        out.push(Issue::new(Error, "ts_servers_invalid", &n.id, servers.len().to_string()));
    }
    for sv in servers {
        let host = sv.host.to_ascii_lowercase();
        if !crate::model::host_name_ok(&host) || sv.tcp_port == 0 || sv.stun_port == Some(0) {
            out.push(Issue::new(Error, "ts_servers_invalid", &n.id, sv.host.clone()));
        }
        match classify(&IpAddr::V4(sv.address)) {
            AddrClass::Invalid => out.push(Issue::new(Error, "node_address_invalid", &n.id, sv.address.to_string())),
            AddrClass::Local => out.push(Issue::new(Warning, "node_address_local", &n.id, sv.address.to_string())),
            AddrClass::Public => {}
        }
    }
    // 声明了固定地址：协调服务器必须在里面（引擎只按声明的地址找它）
    if let (Some((h, port)), false) = (&control, servers.is_empty()) {
        let declared = servers
            .iter()
            .any(|sv| (sv.host.eq_ignore_ascii_case(h) || sv.address.to_string() == *h) && sv.tcp_port == *port);
        if !declared {
            out.push(Issue::new(Error, "ts_control_undeclared", &n.id, h.clone()));
        }
    }
}

/// UUID 的标准写法：32 个十六进制字符，或者带四个 `-` 的 36 个字符
fn uuid_ok(s: &str) -> bool {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    match s.len() {
        32 => hex(s),
        36 => {
            s.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && s.split('-').all(hex)
        }
        _ => false,
    }
}

/// Xray 认的 ID（common/uuid 的 ParseString）：1–30 字节的任意字符串换算成 UUID，更长的只认标准的写法。
/// v26.12.31 起末尾的 `:xxxx` 换掉 UUID 的第三段：冒号后面正好四个字符又不是十六进制的，整份配置拒绝（发现 101）
fn xray_id_ok(s: &str) -> bool {
    let base = |s: &str| uuid_ok(s) || (1..=30).contains(&s.len());
    match s.rsplit_once(':') {
        Some((id, r)) if r.chars().count() == 4 => r.bytes().all(|b| b.is_ascii_hexdigit()) && base(id),
        _ => base(s),
    }
}

fn check_node(n: &Node, out: &mut Vec<Issue>) {
    use Level::*;
    if n.protocol.is_tailscale() {
        check_tailscale(n, out);
        return;
    }
    if n.port == 0 {
        out.push(Issue::new(Error, "node_port_invalid", &n.id, ""));
    }
    if n.addresses.is_empty() {
        out.push(Issue::new(Error, "node_no_address", &n.id, ""));
    }
    for a in &n.addresses {
        match classify(a) {
            AddrClass::Invalid => out.push(Issue::new(Error, "node_address_invalid", &n.id, a.to_string())),
            AddrClass::Local => out.push(Issue::new(Warning, "node_address_local", &n.id, a.to_string())),
            AddrClass::Public => {}
        }
    }
    let empty = |s: &str| s.trim().is_empty();
    match &n.protocol {
        Protocol::Shadowsocks { method, password, plugin, shadow_tls, udp_over_tcp } => {
            if !SS_METHODS.contains(&method.as_str()) {
                out.push(Issue::new(Error, "ss_method_unsupported", &n.id, method.clone()));
            }
            if empty(password) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
            check_ss_extras(n, plugin.as_ref(), shadow_tls.as_ref(), *udp_over_tcp, out);
        }
        Protocol::VlessReality { uuid, server_name, public_key, short_id, fingerprint, transport, .. } => {
            for (f, v) in [("uuid", uuid), ("server_name", server_name), ("public_key", public_key)] {
                if empty(v) {
                    out.push(Issue::new(Error, "credential_missing", &n.id, f));
                }
            }
            // 公钥是 32 字节的 base64url（不带 =），short_id 是最多 8 字节的十六进制：写错时两个引擎都拒绝整份配置
            // （short_id 太长时隧道程序直接崩溃）
            if !empty(public_key) && crate::xray::b64url(public_key).is_none_or(|k| k.len() != 32) {
                out.push(Issue::new(Error, "credential_invalid", &n.id, "public_key"));
            }
            if short_id.len() > 16 || short_id.len() % 2 != 0 || !short_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push(Issue::new(Error, "credential_invalid", &n.id, "short_id"));
            }
            if !fingerprint_ok(fingerprint) {
                out.push(Issue::new(Error, "tls_fingerprint_unsupported", &n.id, fingerprint.clone()));
            }
            // REALITY 只和 TCP、gRPC、XHTTP（交给 Xray，D124）一起用（D116）
            if !matches!(transport, Transport::Tcp | Transport::Grpc { .. } | Transport::Xhttp { .. }) {
                out.push(Issue::new(Error, "transport_unsupported", &n.id, transport.kind()));
            }
        }
        Protocol::Trojan { password, .. } => {
            if empty(password) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
        }
        Protocol::Vmess { uuid, security, .. } => {
            if empty(uuid) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "uuid"));
            }
            if !VMESS_SECURITY.contains(&security.as_str()) {
                out.push(Issue::new(Error, "vmess_security_unsupported", &n.id, security.clone()));
            }
        }
        Protocol::Vless { uuid, .. } => {
            if empty(uuid) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "uuid"));
            }
        }
        Protocol::Hysteria2 { password, server_name, obfs_password, hop_ports, insecure, .. } => {
            // 不校验证书时，中间人可以冒充服务器（例如在第一跳上的 ISP）
            if *insecure {
                out.push(Issue::new(Warning, "tls_insecure", &n.id, ""));
            }
            if empty(password) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
            if empty(server_name) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "server_name"));
            }
            if let Some(p) = hop_ports {
                if parse_port_range(p).is_none() {
                    out.push(Issue::new(Error, "hop_ports_invalid", &n.id, p.clone()));
                }
            }
            // S1：未混淆的 Hysteria2 在严格审查地区容易被识别
            if obfs_password.as_deref().is_none_or(empty) {
                out.push(Issue::new(Warning, "hy2_no_obfs", &n.id, ""));
            }
        }
        Protocol::Tuic { uuid, password, server_name, alpn, congestion_control, udp_relay_mode, insecure, .. } => {
            for (f, v) in [("uuid", uuid), ("password", password), ("server_name", server_name)] {
                if empty(v) {
                    out.push(Issue::new(Error, "credential_missing", &n.id, f));
                }
            }
            // TUIC 把 UUID 的 16 个字节发给服务器，隧道程序只认标准的写法
            if !empty(uuid) && !uuid_ok(uuid) {
                out.push(Issue::new(Error, "credential_invalid", &n.id, "uuid"));
            }
            if !TUIC_CC.contains(&congestion_control.as_str()) {
                out.push(Issue::new(Error, "tuic_option_invalid", &n.id, congestion_control.clone()));
            }
            if !TUIC_RELAY.contains(&udp_relay_mode.as_str()) {
                out.push(Issue::new(Error, "tuic_option_invalid", &n.id, udp_relay_mode.clone()));
            }
            if !tls_text_ok(server_name) || !alpn.iter().all(|a| !a.is_empty() && tls_text_ok(a)) {
                out.push(Issue::new(Error, "tls_invalid", &n.id, ""));
            }
            if *insecure {
                out.push(Issue::new(Warning, "tls_insecure", &n.id, ""));
            }
        }
        Protocol::Anytls { password, .. } => {
            if empty(password) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
        }
        Protocol::Hysteria { server_name, alpn, obfs, up_mbps, down_mbps, hop_ports, insecure, .. } => {
            if empty(server_name) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "server_name"));
            }
            if !tls_text_ok(server_name) || !alpn.iter().all(|a| !a.is_empty() && tls_text_ok(a)) {
                out.push(Issue::new(Error, "tls_invalid", &n.id, ""));
            }
            for v in [up_mbps, down_mbps] {
                if !(1..=100_000).contains(v) {
                    out.push(Issue::new(Error, "hy_option_invalid", &n.id, v.to_string()));
                }
            }
            if let Some(p) = hop_ports {
                if parse_port_range(p).is_none() {
                    out.push(Issue::new(Error, "hop_ports_invalid", &n.id, p.clone()));
                }
            }
            if *insecure {
                out.push(Issue::new(Warning, "tls_insecure", &n.id, ""));
            }
            // S1：没混淆的 Hysteria 在严格审查地区容易被识别（和 Hysteria2 一样）
            if obfs.as_deref().is_none_or(empty) {
                out.push(Issue::new(Warning, "hy_no_obfs", &n.id, ""));
            }
        }
        Protocol::Snell { version, psk, obfs, obfs_host, mode } => {
            if empty(psk) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "psk"));
            } else if psk.len() > 255 {
                out.push(Issue::new(Error, "snell_option_invalid", &n.id, "psk"));
            }
            let ok = match version {
                4 => {
                    obfs.as_deref().is_none_or(|o| SNELL_OBFS.contains(&o))
                        && obfs_host.as_deref().is_none_or(|h| !h.is_empty() && tls_text_ok(h))
                        && mode.is_none()
                }
                6 => mode.as_deref().is_none_or(|m| SNELL_MODES.contains(&m)) && obfs.is_none() && obfs_host.is_none(),
                _ => {
                    out.push(Issue::new(Error, "snell_version_unsupported", &n.id, version.to_string()));
                    true
                }
            };
            if !ok {
                out.push(Issue::new(Error, "snell_option_invalid", &n.id, ""));
            }
        }
        Protocol::Wireguard { private_key, peer_public_key, pre_shared_key, local_address, awg, .. } => {
            if empty(private_key) || empty(peer_public_key) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "key"));
            }
            // 密钥是 32 字节的 base64（D137：内核节点的密钥写进 setconf 的文件，多出的换行会成为另一项设置）
            for (k, v) in [
                ("private_key", Some(private_key)),
                ("public_key", Some(peer_public_key)),
                ("pre_shared_key", pre_shared_key.as_ref()),
            ] {
                if v.is_some_and(|v| !empty(v) && !crate::model::wg_key_ok(v)) {
                    out.push(Issue::new(Error, "wg_key_invalid", &n.id, k));
                }
            }
            if local_address.is_empty() {
                out.push(Issue::new(Error, "wg_no_local_address", &n.id, ""));
            }
            // D137：AmneziaWG 的参数按上游的范围核对；内核节点的隧道里只走 IPv4
            if let Some(a) = awg {
                if let Some(k) = a.problem() {
                    out.push(Issue::new(Error, "awg_param_invalid", &n.id, k));
                }
                if !local_address.is_empty() && crate::kwg::local_v4(n).is_empty() {
                    out.push(Issue::new(Error, "awg_no_ipv4", &n.id, ""));
                }
            }
        }
        Protocol::Tailscale { .. } => {}
        Protocol::Openvpn { .. } => check_openvpn(n, out),
        Protocol::Openconnect { username, password, group, pin } => {
            if empty(username) || empty(password) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
            if group.as_deref().is_some_and(|g| g.is_empty() || !tls_text_ok(g)) {
                out.push(Issue::new(Error, "oc_option_invalid", &n.id, "group"));
            }
            if pin.as_deref().is_some_and(|p| !oc_pin_ok(p)) {
                out.push(Issue::new(Error, "oc_option_invalid", &n.id, "pin"));
            }
        }
        Protocol::Socks { username, password } | Protocol::Http { username, password, .. } => {
            // 账号成对；SOCKS5 的用户名、密码各不超过 255 字节（RFC 1929）
            if username.is_some() != password.is_some() || username.as_deref().is_some_and(empty) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
            let long =
                |v: &Option<String>| v.as_deref().is_some_and(|v| v.len() > 255 || v.chars().any(char::is_control));
            if long(username) || long(password) {
                out.push(Issue::new(Error, "proxy_option_invalid", &n.id, ""));
            }
        }
        Protocol::Ssh { user, password, private_key, private_key_passphrase, host_key } => {
            if empty(user) || (password.as_deref().is_none_or(empty) && private_key.is_none()) {
                out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
            }
            let key_ok =
                private_key.as_deref().is_none_or(|k| k.contains("-----BEGIN") && k.contains("PRIVATE KEY-----"));
            if !key_ok || (private_key_passphrase.is_some() && private_key.is_none()) || !tls_text_ok(user) {
                out.push(Issue::new(Error, "ssh_option_invalid", &n.id, "private_key"));
            }
            if !host_key.iter().all(|k| ssh_host_key_ok(k)) {
                out.push(Issue::new(Error, "ssh_option_invalid", &n.id, "host_key"));
            }
            // 没固定主机密钥：引擎接受任何密钥，前一跳出口到这台服务器之间的人可以冒充它（和 tls_insecure 同一级）
            if host_key.is_empty() {
                out.push(Issue::new(Warning, "ssh_host_key_unpinned", &n.id, ""));
            }
        }
    }
    // D116：flow 只认 xtls-rprx-vision，只和 TCP 传输、TLS、REALITY 或 VLESS Encryption（D124）一起用
    let flow = match &n.protocol {
        Protocol::VlessReality { flow, .. } | Protocol::Vless { flow, .. } => flow.as_deref().filter(|f| !f.is_empty()),
        _ => None,
    };
    if let Some(f) = flow {
        let tls = !matches!(n.protocol, Protocol::Vless { tls: None, encryption: None, .. });
        if f != "xtls-rprx-vision" || !tls || !n.protocol.transport().is_some_and(Transport::is_tcp) {
            out.push(Issue::new(Error, "vless_flow_unsupported", &n.id, f));
        }
    }
    if let Some(t) = n.protocol.tls() {
        if empty(&t.server_name) {
            out.push(Issue::new(Error, "credential_missing", &n.id, "server_name"));
        }
        if !fingerprint_ok(&t.fingerprint) {
            out.push(Issue::new(Error, "tls_fingerprint_unsupported", &n.id, t.fingerprint.clone()));
        }
        if !tls_text_ok(&t.server_name) || !t.alpn.iter().all(|a| !a.is_empty() && tls_text_ok(a)) {
            out.push(Issue::new(Error, "tls_invalid", &n.id, ""));
        }
        // 不校验证书时，中间人可以冒充服务器（例如在第一跳上的 ISP）
        if t.insecure {
            out.push(Issue::new(Warning, "tls_insecure", &n.id, ""));
        }
        if let Some(e) = &t.ech {
            check_ech(n, t, e, out);
        }
    }
    let transport_ok = match n.protocol.transport() {
        Some(Transport::Ws { path, host, .. } | Transport::Httpupgrade { path, host }) => {
            path.starts_with('/')
                && tls_text_ok(path)
                && host.as_deref().is_none_or(|h| !h.is_empty() && tls_text_ok(h))
        }
        Some(Transport::Grpc { service_name }) => tls_text_ok(service_name) && !service_name.contains('/'),
        Some(t @ (Transport::Xhttp { .. } | Transport::Kcp { .. } | Transport::TcpHttp { .. })) => xray_transport_ok(t),
        Some(Transport::Tcp) | None => true,
    };
    if !transport_ok {
        out.push(Issue::new(Error, "transport_invalid", &n.id, ""));
    }
    check_xray(n, out);
}

/// 交给 Xray 的传输（D124）的取值
fn xray_transport_ok(t: &Transport) -> bool {
    use crate::xray as x;
    let host_ok = |h: &str| !h.is_empty() && tls_text_ok(h);
    let path_ok = |p: &str| p.starts_with('/') && tls_text_ok(p);
    match t {
        Transport::Xhttp { path, host, mode, extra } => {
            path_ok(path)
                && host.as_deref().is_none_or(host_ok)
                && x::XHTTP_MODES.contains(&mode.as_str())
                && extra.len() <= 32
                && extra.iter().all(|(k, v)| x::xhttp_extra_ok(k, v))
                && x::xhttp_extra_conflict(mode, extra).is_none()
        }
        Transport::Kcp { masks, mtu, tti, uplink_capacity, downlink_capacity, .. } => {
            let masks_ok = masks.len() <= 8
                && masks.iter().all(|m| {
                    x::KCP_MASKS.contains(&m.kind.as_str())
                        && match &m.password {
                            Some(p) => x::kcp_mask_needs_password(&m.kind) && !p.is_empty() && p.len() <= 256,
                            None => !x::kcp_mask_needs_password(&m.kind),
                        }
                });
            masks_ok
                && mtu.is_none_or(|m| (576..=1460).contains(&m))
                && tti.is_none_or(|t| (10..=1000).contains(&t))
                && [uplink_capacity, downlink_capacity].iter().all(|c| c.is_none_or(|c| c <= 100_000))
        }
        Transport::TcpHttp { path, host } => {
            path.len() <= 16 && host.len() <= 16 && path.iter().all(|p| path_ok(p)) && host.iter().all(|h| host_ok(h))
        }
        _ => true,
    }
}

/// 交给 Xray 的节点（D124）：TLS、REALITY 的指纹只能是 Xray 认的，开 ECH 时只能是 chrome、firefox；不校验证书的
/// 不接（Xray 拒绝 allowInsecure，证书哈希替它）；mKCP 不带 TLS、REALITY；VLESS Encryption 的串按 Xray 的规则。
/// 只有 Xray 用的字段（证书哈希、核对的名字、spiderX、ML-DSA-65 公钥）出现在别的节点上是错误：引擎不看它们，
/// 以为固定了的校验其实没做
fn check_xray(n: &Node, out: &mut Vec<Issue>) {
    use crate::xray as x;
    use Level::*;
    let p = &n.protocol;
    let xray = p.xray();
    if let Some(t) = p.tls() {
        if !xray && (!t.cert_sha256.is_empty() || !t.verify_names.is_empty()) {
            out.push(Issue::new(Error, "tls_invalid", &n.id, "xray_only"));
        }
        if !t.cert_sha256.iter().all(|h| x::cert_sha256(h).as_deref() == Some(h.as_str()))
            || !t.verify_names.iter().all(|v| !v.is_empty() && tls_text_ok(v))
            || t.cert_sha256.len() > 16
            || t.verify_names.len() > 16
        {
            out.push(Issue::new(Error, "tls_invalid", &n.id, "pin"));
        }
        if xray {
            let fp = if t.fingerprint.is_empty() { "chrome" } else { t.fingerprint.as_str() };
            let ok = if t.ech.is_some() { x::ECH_FINGERPRINTS } else { x::FINGERPRINTS };
            if !ok.contains(&fp) {
                let code = if t.ech.is_some() { "ech_fingerprint_unsupported" } else { "tls_fingerprint_unsupported" };
                out.push(Issue::new(Error, code, &n.id, fp));
            }
            if t.insecure {
                out.push(Issue::new(Error, "xray_tls_insecure", &n.id, ""));
            }
        }
        // Xray 的 fromMitm（不分大小写）只给它的 MITM 入站用：服务器名、核对证书的名字、ALPN 写它时由入站嗅到的
        // 域名代替，路由器上没有这种入站，服务器名就成了空的，按 CA 的哈希固定证书时不再核对域名（GO-2026-6651）
        let from_mitm = |v: &String| v.eq_ignore_ascii_case("frommitm");
        if from_mitm(&t.server_name) || t.verify_names.iter().any(from_mitm) || t.alpn.iter().any(from_mitm) {
            out.push(Issue::new(Error, "tls_invalid", &n.id, "from_mitm"));
        }
    }
    if let Protocol::VlessReality { fingerprint, spider_x, mldsa65_verify, .. } = p {
        if !xray && (spider_x.is_some() || mldsa65_verify.is_some()) {
            out.push(Issue::new(Error, "tls_invalid", &n.id, "xray_only"));
        }
        let fp = if fingerprint.is_empty() { "chrome" } else { fingerprint.as_str() };
        if xray && !x::FINGERPRINTS.contains(&fp) {
            out.push(Issue::new(Error, "tls_fingerprint_unsupported", &n.id, fp));
        }
        if spider_x.as_deref().is_some_and(|s| !x::spider_x_ok(s))
            || mldsa65_verify.as_deref().is_some_and(|k| !x::mldsa65_ok(k))
        {
            out.push(Issue::new(Error, "tls_invalid", &n.id, "reality"));
        }
    }
    if let Protocol::Vless { uuid, .. } | Protocol::VlessReality { uuid, .. } | Protocol::Vmess { uuid, .. } = p {
        if xray && !uuid.is_empty() && !xray_id_ok(uuid) {
            out.push(Issue::new(Error, "credential_invalid", &n.id, "uuid"));
        }
    }
    if let Protocol::Vless { encryption: Some(e), .. } | Protocol::VlessReality { encryption: Some(e), .. } = p {
        if !x::vless_encryption_ok(e) {
            out.push(Issue::new(Error, "vless_encryption_invalid", &n.id, ""));
        }
    }
    // Xray v26.11.9 拒绝不带 TLS、REALITY、Encryption 的 VLESS 出站（服务器是私有地址时除外，xray.go 的
    // validateOutboundTransportSecurity），整份 xray.json 都过不了：这种节点不交给 Xray（导入时跳过，xray_finish）
    if xray && matches!(p, Protocol::Vless { tls: None, encryption: None, .. }) {
        out.push(Issue::new(Error, "xray_plaintext", &n.id, ""));
    }
    // mKCP 自己经 UDP 传，不和 TLS、REALITY 一起用（Xray 只给 TCP、XHTTP、gRPC 这些开 TLS）
    let has_tls = p.tls().is_some() || matches!(p, Protocol::VlessReality { .. });
    if has_tls && matches!(p.transport(), Some(Transport::Kcp { .. })) {
        out.push(Issue::new(Error, "transport_unsupported", &n.id, "kcp"));
    }
}

/// OpenVPN 数据通道的算法、摘要（D121）：只接 AEAD 和 AES-CBC；Blowfish、DES、CAST5 这类弱算法跳过
pub const OVPN_CIPHERS: &[&str] =
    &["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC"];
pub const OVPN_AUTH: &[&str] = &["SHA1", "SHA256", "SHA384", "SHA512"];
const OVPN_COMPRESS: &[&str] = &["lzo-no", "stub", "stub-v2"];
/// 一个节点最多几个其余入口（`.ovpn` 里同一个主机的其余 `remote`）
pub const OVPN_MAX_REMOTES: usize = 16;
const OVPN_WRAP: &[&str] = &["tls-auth", "tls-crypt", "tls-crypt-v2"];
const OVPN_NAME_TYPES: &[&str] = &["name", "name-prefix", "subject"];

fn pem_has(s: &str, what: &str) -> bool {
    s.contains(&format!("-----BEGIN {what}")) && s.contains("-----END")
}

/// OpenVPN（D121）
fn check_openvpn(n: &Node, out: &mut Vec<Issue>) {
    use Level::*;
    let Protocol::Openvpn {
        network,
        remotes,
        ca,
        peer_fingerprint,
        cert,
        key,
        username,
        password,
        verify_name,
        verify_name_type,
        tls_wrap,
        data_ciphers,
        data_ciphers_fallback,
        auth,
        mtu,
        mss_fix,
        compress,
    } = &n.protocol
    else {
        return;
    };
    let bad = |out: &mut Vec<Issue>, what: &str| out.push(Issue::new(Error, "ovpn_option_invalid", &n.id, what));
    if network != "udp" && network != "tcp" {
        bad(out, "network");
    }
    if remotes.len() > OVPN_MAX_REMOTES
        || remotes.iter().any(|r| r.port == 0 || (r.network != "udp" && r.network != "tcp"))
    {
        bad(out, "remotes");
    }
    if ca.is_none() && peer_fingerprint.is_empty() {
        out.push(Issue::new(Error, "credential_missing", &n.id, "ca"));
    }
    if ca.as_deref().is_some_and(|c| !pem_has(c, "CERTIFICATE")) {
        bad(out, "ca");
    }
    if !peer_fingerprint
        .iter()
        .all(|f| f.len() == 64 && f.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        bad(out, "peer_fingerprint");
    }
    if cert.is_some() != key.is_some()
        || cert.as_deref().is_some_and(|c| !pem_has(c, "CERTIFICATE"))
        || key.as_deref().is_some_and(|k| !k.contains("PRIVATE KEY-----"))
    {
        bad(out, "cert");
    }
    if username.is_some() != password.is_some() || username.as_deref().is_some_and(|u| u.trim().is_empty()) {
        out.push(Issue::new(Error, "credential_missing", &n.id, "password"));
    }
    let name_bad = verify_name.as_deref().is_some_and(|v| v.is_empty() || v.chars().any(char::is_control))
        || verify_name_type.as_deref().is_some_and(|t| !OVPN_NAME_TYPES.contains(&t) || verify_name.is_none());
    if name_bad {
        bad(out, "verify_name");
    }
    if let Some(w) = tls_wrap {
        let dir_ok = w.direction.as_deref().is_none_or(|d| w.mode == "tls-auth" && (d == "server" || d == "client"));
        if !OVPN_WRAP.contains(&w.mode.as_str()) || !w.key.contains("-----BEGIN OpenVPN") || !dir_ok {
            bad(out, "tls_wrap");
        }
    }
    let cipher_bad = |c: &String| !OVPN_CIPHERS.contains(&c.as_str());
    if data_ciphers.iter().any(cipher_bad) || data_ciphers_fallback.as_ref().is_some_and(cipher_bad) {
        out.push(Issue::new(Error, "ovpn_cipher_unsupported", &n.id, ""));
    }
    if auth.as_deref().is_some_and(|a| !OVPN_AUTH.contains(&a)) {
        out.push(Issue::new(Error, "ovpn_cipher_unsupported", &n.id, ""));
    }
    if mtu.is_some_and(|v| !(576..=9000).contains(&v)) || mss_fix.is_some_and(|v| !(576..=9000).contains(&v)) {
        bad(out, "mtu");
    }
    // 只有不压缩的帧格式（压缩和加密一起用会从长度泄露内容，VORACLE）
    if compress.as_deref().is_some_and(|c| !OVPN_COMPRESS.contains(&c)) {
        bad(out, "compress");
    }
}

/// OpenConnect 的证书指纹（D121）：完整的 `pin-sha256:<base64 的 32 字节>` 或 `sha256:<64 个十六进制字符>`；
/// 引擎也接受缩写，这里不接（缩写只比前几个字符）
pub fn oc_pin_ok(p: &str) -> bool {
    if let Some(b) = p.strip_prefix("pin-sha256:") {
        return std_b64(b) && b.len() == 44 && crate::parse::b64::decode(b).is_some_and(|v| v.len() == 32);
    }
    p.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// SSH 的主机公钥（D121）："<类型> <base64>"，类型是引擎认得的几种
fn ssh_host_key_ok(k: &str) -> bool {
    const TYPES: &[&str] =
        &["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"];
    let mut w = k.split_whitespace();
    matches!((w.next(), w.next()), (Some(t), Some(b)) if TYPES.contains(&t)
        && std_b64(b) && crate::parse::b64::decode(b).is_some_and(|v| !v.is_empty()))
}

/// 标准字母表的 base64（引擎按标准字母表解）：只有字母、数字、`+`、`/`，结尾的 `=` 最多两个
fn std_b64(b: &str) -> bool {
    let body = b.trim_end_matches('=');
    b.len() - body.len() <= 2 && body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

/// S1：做第一跳时在严格审查地区容易被识别的协议。不带 TLS 的 VMess、没混淆的 Snell v4、不带 ShadowTLS 的
/// Shadowsocks 整条流完全随机，会被按"完全加密流量"封锁（D43、D120）；WireGuard、TUIC 的握手有固定的特征
fn entry_identifiable(p: &Protocol) -> bool {
    match p {
        Protocol::Vmess { tls, .. } => tls.is_none(),
        Protocol::Shadowsocks { shadow_tls, .. } => shadow_tls.is_none(),
        Protocol::Snell { version: 4, obfs, .. } => obfs.as_deref().is_none_or(|o| o == "none"),
        // AmneziaWG 换了包头、加了填充或垃圾包时没有 WireGuard 的固定特征（D137）
        Protocol::Wireguard { awg, .. } => awg.as_ref().is_none_or(|a| !a.obfuscates()),
        Protocol::Tuic { .. } | Protocol::Openvpn { .. } | Protocol::Openconnect { .. } => true,
        // 只做内层（D121），不会在第一跳上
        Protocol::Socks { .. } | Protocol::Http { .. } | Protocol::Ssh { .. } => false,
        Protocol::Snell { .. }
        | Protocol::VlessReality { .. }
        | Protocol::Trojan { .. }
        | Protocol::Vless { .. }
        | Protocol::Hysteria2 { .. }
        | Protocol::Anytls { .. }
        | Protocol::Hysteria { .. }
        | Protocol::Tailscale { .. } => false,
    }
}

/// Shadowsocks 的插件、ShadowTLS、UDP over TCP（D120）
fn check_ss_extras(
    n: &Node,
    plugin: Option<&crate::model::SsPlugin>,
    shadow_tls: Option<&crate::model::ShadowTls>,
    udp_over_tcp: Option<u8>,
    out: &mut Vec<Issue>,
) {
    use crate::model::SsPlugin;
    use Level::*;
    let bad = |out: &mut Vec<Issue>, what: &str| out.push(Issue::new(Error, "ss_plugin_invalid", &n.id, what));
    let host_bad = |h: &Option<String>| h.as_deref().is_some_and(|h| h.is_empty() || !plugin_text_ok(h));
    let invalid = match plugin {
        Some(SsPlugin::Obfs { mode, host }) => {
            (!OBFS_MODES.contains(&mode.as_str()) || host_bad(host)).then_some("obfs")
        }
        Some(SsPlugin::V2ray { host, path, .. }) => {
            (!path.starts_with('/') || !plugin_text_ok(path) || host_bad(host)).then_some("v2ray-plugin")
        }
        None => None,
    };
    if let Some(what) = invalid {
        bad(out, what);
    }
    if let Some(st) = shadow_tls {
        if plugin.is_some() {
            bad(out, "shadow-tls");
        }
        if st.password.trim().is_empty() || st.server_name.trim().is_empty() {
            out.push(Issue::new(Error, "credential_missing", &n.id, "shadow_tls"));
        }
        if !plugin_text_ok(&st.server_name) {
            bad(out, "shadow-tls");
        }
        if !fingerprint_ok(&st.fingerprint) {
            out.push(Issue::new(Error, "tls_fingerprint_unsupported", &n.id, st.fingerprint.clone()));
        }
    }
    if udp_over_tcp.is_some_and(|v| !(1..=2).contains(&v)) {
        bad(out, "udp_over_tcp");
    }
}

/// ECH（D117）。开着 ECH 时配置一定不空、引擎一定能用：空的配置让引擎在握手时自己查 DNS（D63），
/// 引擎用不了的配置让连接失败；指纹只能是实测能和 ECH 一起用的那几种
fn check_ech(n: &Node, t: &crate::model::Tls, e: &crate::model::Ech, out: &mut Vec<Issue>) {
    use Level::*;
    if e.config.trim().is_empty() {
        out.push(Issue::new(Error, "ech_config_missing", &n.id, ""));
    } else if e.config.len() > crate::ech::MAX_LIST * 4 / 3 + 4 {
        out.push(Issue::new(Error, "ech_config_invalid", &n.id, "malformed"));
    } else if let Err(why) = crate::ech::public_name_b64(&e.config) {
        out.push(Issue::new(Error, "ech_config_invalid", &n.id, why.as_str()));
    }
    let fp = if t.fingerprint.is_empty() { "chrome" } else { t.fingerprint.as_str() };
    if !crate::model::ECH_FINGERPRINTS.contains(&fp) {
        out.push(Issue::new(Error, "ech_fingerprint_unsupported", &n.id, fp));
    }
    if e.query_name.as_deref().is_some_and(|q| !crate::ech::valid_public_name(q)) {
        out.push(Issue::new(Error, "tls_invalid", &n.id, "ech_query_name"));
    }
}

/// 经 CDN 中转的节点（D27、D117）：开着 ECH；或者带 TLS、传输是 WebSocket、gRPC、HTTPUpgrade，地址是 IP
/// 或者和 SNI 不一样的域名（"优选"的地址），SNI 是域名。CDN 在这里解开 TLS
pub fn via_cdn(n: &Node) -> bool {
    let Some(t) = n.protocol.tls() else { return false };
    if t.ech.is_some() {
        return true;
    }
    let cdn_transport = matches!(
        n.protocol.transport(),
        Some(Transport::Ws { .. } | Transport::Grpc { .. } | Transport::Httpupgrade { .. } | Transport::Xhttp { .. })
    );
    let sni_is_name = !t.server_name.is_empty() && t.server_name.parse::<std::net::IpAddr>().is_err();
    let other_address = n.host.as_deref().is_none_or(|h| !h.eq_ignore_ascii_case(&t.server_name));
    cdn_transport && sni_is_name && other_address
}

/// "20000:40000" -> (20000, 40000)
pub fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once(':')?;
    let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a > 0 && a <= b).then_some((a, b))
}

fn check_chain(m: &Model, c: &Chain, out: &mut Vec<Issue>) {
    use Level::*;
    if let Some(e) = &c.exit {
        out.push(Issue::new(Error, "chain_exit_unsupported", &c.id, e.clone()));
    }
    if c.hops.is_empty() {
        out.push(Issue::new(Error, "chain_no_hops", &c.id, ""));
        return;
    }
    if c.hops.len() > 8 {
        out.push(Issue::new(Error, "chain_too_long", &c.id, c.hops.len().to_string()));
    }
    for (k, gid) in c.hops.iter().enumerate() {
        let Some(g) = m.group(gid) else {
            out.push(Issue::new(Error, "chain_hop_missing", &c.id, gid.clone()));
            continue;
        };
        for nid in &g.members {
            let Some(n) = m.node(nid) else { continue };
            // D121：SOCKS5、HTTP、SSH 只能放在第 2 跳及以后
            if k == 0 && n.protocol.inner_only() {
                out.push(Issue::new(Error, "inner_only_first_hop", &c.id, nid.clone()));
            }
            // D137：AmneziaWG 在内核里跑，内核的套接字不能经前一跳出去
            if k > 0 && crate::kwg::is_awg(n) {
                out.push(Issue::new(Error, "awg_not_first_hop", &c.id, nid.clone()));
            }
            // D121：只经 UDP 连服务器的节点，它的 UDP 由前一跳转发（再往前的跳只转发前一跳自己的连接）。前一跳的
            // 成员都只转发 TCP、这一跳的成员又都只经 UDP 连接时，线路无法连通；前一跳有成员只转发 TCP 时，
            // 群组选中它的那段时间这个节点连不上
            if k > 0 && n.protocol.dials_udp() {
                let prev: Vec<&Node> = m
                    .group(&c.hops[k - 1])
                    .map(|h| h.members.iter().filter_map(|x| m.node(x)).collect())
                    .unwrap_or_default();
                let tcp_only = prev.iter().filter(|x| !x.protocol.carries_udp()).count();
                let all_udp = g.members.iter().filter_map(|x| m.node(x)).all(|x| x.protocol.dials_udp());
                if tcp_only > 0 && tcp_only == prev.len() && all_udp {
                    out.push(Issue::new(Error, "udp_hop_after_tcp_only", &c.id, nid.clone()));
                } else if tcp_only > 0 {
                    out.push(Issue::new(Warning, "udp_hop_after_tcp_member", &c.id, nid.clone()));
                }
            }
            // D121：VPN 节点每用在一处（一条线路的一跳）就有一个会话，引擎启动时全部连上
            if n.protocol.is_vpn() {
                let uses: usize = m
                    .chains
                    .iter()
                    .map(|x| x.hops.iter().filter(|h| m.group(h).is_some_and(|h| h.members.contains(nid))).count())
                    .sum();
                if uses > 1 {
                    out.push(Issue::new(Warning, "vpn_multiple_sessions", &c.id, nid.clone()));
                }
            }
            if let Protocol::Tailscale { servers, exit_node, .. } = &n.protocol {
                // D86：做第一跳只能用声明了固定地址（协调服务器、DERP）的；白名单就是这些地址
                if k == 0 && servers.is_empty() {
                    out.push(Issue::new(Error, "ts_first_hop_undeclared", &c.id, nid.clone()));
                }
                // 在线路里（任何一跳）：流量都要从 tailnet 的出口节点出去（T1 只有这一种用法；不经出口节点只能到
                // tailnet 里的地址，后面的跳、网站都不在那里）
                if exit_node.is_none() {
                    out.push(Issue::new(Error, "ts_exit_node_missing", &c.id, nid.clone()));
                }
                // 第一跳上：ISP 看得到连协调服务器和 DERP 的 TLS、STUN（S1）
                if k == 0 {
                    out.push(Issue::new(Warning, "entry_protocol_identifiable", &c.id, nid.clone()));
                }
                continue;
            }
            // D6、D115（§6.10）：上联有 IPv4 时第一跳只用 IPv4 地址。只有 IPv6 地址的入口只在只给 IPv6 的网络上能用
            if k == 0 && !n.addresses.iter().any(|a| a.is_ipv4()) {
                out.push(Issue::new(Warning, "entry_ipv6_only", &c.id, nid.clone()));
            }
            // S1：第一跳协议提示。不带 TLS 的 VMess 整条流完全随机，会被按"完全加密流量"封锁（D43）
            if k == 0 && entry_identifiable(&n.protocol) {
                out.push(Issue::new(Warning, "entry_protocol_identifiable", &c.id, nid.clone()));
            }
        }
    }
    // D64、D116：明文的跳。一跳的群组里有一个成员是明文就按明文算（群组可能选中它）
    let plain: Vec<bool> = c
        .hops
        .iter()
        .map(|g| {
            m.group(g).is_some_and(|g| g.members.iter().any(|n| m.node(n).is_some_and(|n| !n.protocol.encrypted())))
        })
        .collect();
    match plain.iter().rposition(|p| !p) {
        // 没有跳的线路另有 chain_no_hops
        _ if plain.is_empty() => {}
        // 整条线路都没有加密：ISP 能看到访问的每一个域名和 HTTP 网站的内容
        None => out.push(Issue::new(Warning, "chain_plaintext_all", &c.id, "")),
        Some(last) => {
            // 第一跳明文、后面有一跳加密：ISP 能看到第二跳服务器的地址，明文协议容易被识别
            if plain[0] {
                out.push(Issue::new(Notice, "chain_plaintext_entry", &c.id, c.hops[0].clone()));
            }
            // 最后一个加密的跳后面还有明文的跳：那一跳的服务器能看到访问的网站
            if last + 1 < plain.len() {
                out.push(Issue::new(Notice, "chain_plaintext_hop", &c.id, c.hops[last + 1].clone()));
            }
        }
    }
    // D27、D117：经 CDN 的节点做单跳或最后一跳，CDN 解开 TLS 以后看到的就是访问的目的地（VLESS、Trojan、
    // 没有加密的 VMess 本身不再加密；后面还有一跳时 CDN 只看到密文）
    if let Some(g) = c.hops.last().and_then(|g| m.group(g)) {
        for nid in &g.members {
            if m.node(nid).is_some_and(via_cdn) {
                out.push(Issue::new(Notice, "cdn_sees_traffic", &c.id, nid.clone()));
            }
        }
    }
    // D120（§8.5）：有一跳不承载 UDP（Shadowsocks + ShadowTLS 没开 UDP over TCP）时，这条线路上客户端的 UDP 被拒绝，
    // 应用改用 TCP；语音通话、部分游戏会受影响
    if !crate::guard::chain_carries_udp(m, &c.id) {
        out.push(Issue::new(Notice, "chain_tcp_only", &c.id, ""));
    }
    // D48：单跳时，这个节点同时知道你是谁、你去了哪里
    if c.hops.len() == 1 {
        out.push(Issue::new(Notice, "single_hop_sees_both", &c.id, ""));
    }
    // D32：入口和出口属于同一运营商
    if c.hops.len() >= 2 {
        let ops = |gid: &String| -> HashSet<String> {
            m.group(gid)
                .map(|g| g.members.iter().filter_map(|n| m.node(n)?.operator.clone()).collect())
                .unwrap_or_default()
        };
        if !ops(&c.hops[0]).is_disjoint(&ops(c.hops.last().unwrap())) {
            out.push(Issue::new(Warning, "same_operator_entry_exit", &c.id, ""));
        }
    }
}
