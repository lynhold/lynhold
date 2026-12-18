//! Xray 插件（L7，D124，DESIGN.md §9"Xray 插件的做法"、§10.1）：交给 Xray 的节点的校验规则（XHTTP 的选项、
//! mKCP 的伪装、VLESS Encryption 的串、指纹），和导入时旧写法的换算。规则按 Xray v26.11.9 的源码定
//! （infra/conf/transport_method.go、transport_finalmask.go、vless.go、xray.go，transport/internet/tls/tls.go）。

use crate::check::{has_errors, Issue, Level};
use crate::model::{KcpMask, Model, Node, Protocol, Tls, Transport};
use crate::singbox::{dial_addresses, hop_tag, member_tags, Options};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// 设备上的 Xray（固件带着，D124）
pub const XRAY_BIN: &str = "/usr/bin/xray";

/// Xray 认的 uTLS 指纹（tls.go 的 PresetFingerprints，去掉 unsafe 和 randomizednoalpn）。都在隧道程序认的
/// 名字里（model::UTLS_FINGERPRINTS），导入时两边用同一个名字
pub const FINGERPRINTS: &[&str] =
    &["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"];

/// 开 ECH 时能用的指纹（2026-12-14 实测，Xray 服务端开 ECH、XHTTP HTTP/2：chrome、firefox 能连，safari、ios、
/// edge 握手失败）
pub const ECH_FINGERPRINTS: &[&str] = &["chrome", "firefox"];

/// XHTTP 的 mode
pub const XHTTP_MODES: &[&str] = &["auto", "packet-up", "stream-up", "stream-one"];

/// XHTTP 选项（`extra` 的键，Xray 的 SplitHTTPConfig 里客户端用的那些）和各自的类型
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// 非负整数，或者 "a-b" 的范围（Xray 的 Int32Range）
    Range,
    Int,
    Bool,
    /// 短的标识：字母、数字、`-`、`_`、`.`，最长 64
    Word,
    Headers,
    Xmux,
}

const XHTTP_EXTRA: &[(&str, Kind)] = &[
    ("headers", Kind::Headers),
    ("xPaddingBytes", Kind::Range),
    ("xPaddingObfsMode", Kind::Bool),
    ("xPaddingKey", Kind::Word),
    ("xPaddingHeader", Kind::Word),
    ("xPaddingPlacement", Kind::Word),
    ("xPaddingMethod", Kind::Word),
    ("uplinkHTTPMethod", Kind::Word),
    ("sessionIDPlacement", Kind::Word),
    ("sessionIDKey", Kind::Word),
    // v26.3.27 以前的名字（旧的面板生成的链接里有）：生成配置时换成上面两个（XHTTP_RENAMED）
    ("sessionPlacement", Kind::Word),
    ("sessionKey", Kind::Word),
    ("seqPlacement", Kind::Word),
    ("seqKey", Kind::Word),
    ("uplinkDataPlacement", Kind::Word),
    ("uplinkDataKey", Kind::Word),
    ("uplinkChunkSize", Kind::Range),
    ("noGRPCHeader", Kind::Bool),
    ("noSSEHeader", Kind::Bool),
    ("scMaxEachPostBytes", Kind::Range),
    ("scMinPostsIntervalMs", Kind::Range),
    ("scMaxBufferedPosts", Kind::Int),
    ("xmux", Kind::Xmux),
];

/// XHTTP 改了名字的选项（旧名字 → v26.11.9 的名字）。Xray 不认旧名字、也不报错，照旧写会按默认的位置放会话
/// 标识，连不上把它放在别处的服务端
const XHTTP_RENAMED: &[(&str, &str)] = &[("sessionPlacement", "sessionIDPlacement"), ("sessionKey", "sessionIDKey")];

/// 只给服务端用的 XHTTP 选项：导入时去掉
pub const XHTTP_SERVER_ONLY: &[&str] = &["scStreamUpServerSecs", "serverMaxHeaderBytes"];

const XMUX: &[(&str, Kind)] = &[
    ("maxConcurrency", Kind::Range),
    ("maxConnections", Kind::Range),
    ("cMaxReuseTimes", Kind::Range),
    ("hMaxRequestTimes", Kind::Range),
    ("hMaxReusableSecs", Kind::Range),
    ("hKeepAlivePeriod", Kind::Int),
];

/// 整数选项的上限：都是字节数、毫秒、秒、个数，超出这个的配置不正常
const INT_MAX: i64 = 100_000_000;

fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn int_ok(v: &Value) -> bool {
    v.as_i64().is_some_and(|n| (0..=INT_MAX).contains(&n))
}

fn range_ok(v: &Value) -> bool {
    if int_ok(v) {
        return true;
    }
    let Some(s) = v.as_str() else { return false };
    let parse = |x: &str| x.trim().parse::<i64>().ok().filter(|n| (0..=INT_MAX).contains(n));
    match s.split_once('-') {
        Some((a, b)) => matches!((parse(a), parse(b)), (Some(a), Some(b)) if a <= b),
        None => parse(s).is_some(),
    }
}

/// 请求头：名字是 HTTP 的 token，值是可见的 ASCII 和空格；Host 由 `host` 给，不在这里
fn headers_ok(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    o.len() <= 16
        && o.iter().all(|(k, v)| {
            let name_ok = !k.is_empty()
                && k.len() <= 64
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                && !k.eq_ignore_ascii_case("host");
            name_ok && v.as_str().is_some_and(|s| s.len() <= 256 && s.bytes().all(|b| (0x20..0x7f).contains(&b)))
        })
}

fn kind_ok(kind: Kind, v: &Value) -> bool {
    match kind {
        Kind::Range => range_ok(v),
        Kind::Int => int_ok(v),
        Kind::Bool => v.is_boolean(),
        Kind::Word => v.as_str().is_some_and(word_ok),
        Kind::Headers => headers_ok(v),
        Kind::Xmux => v
            .as_object()
            .is_some_and(|o| o.iter().all(|(k, v)| XMUX.iter().any(|(n, kind)| n == k && kind_ok(*kind, v)))),
    }
}

/// XHTTP 的一个选项能不能用：认得这个键、值的类型和取值都对
pub fn xhttp_extra_ok(key: &str, v: &Value) -> bool {
    XHTTP_EXTRA.iter().any(|(k, kind)| *k == key && kind_ok(*kind, v))
}

/// mKCP 能用的伪装。存的是 v26.3.27 的名字（finalmask.udp 的 type），顺序是外层在前（第一层的字节在线路上的包的
/// 最前面），生成配置时换成 v26.11.9 的写法（kcp_mask_json）、整串倒过来：v26.11.9 的 finalmask.udp 里最后一层在
/// 最外面（finalmask.go 的 NewFinalMask 先 slices.Reverse，v26.3.27 没有这一步；和 v25.12.8 的服务端实测过）。
/// xdns、xicmp 改了承载方式（DNS、ICMP），sudoku、header-custom、noise、DNS 头没测，不接
pub const KCP_MASKS: &[&str] = &[
    "header-dtls",
    "header-srtp",
    "header-utp",
    "header-wechat",
    "header-wireguard",
    "mkcp-original",
    "mkcp-aes128gcm",
    "salamander",
];

/// 带口令的伪装
pub fn kcp_mask_needs_password(kind: &str) -> bool {
    matches!(kind, "mkcp-aes128gcm" | "salamander")
}

/// 旧写法（headerType、seed，Xray v26 去掉了）换算成 finalmask（D124）：头的伪装在外层，再是 mKCP 自己的
/// 封装（有 seed 时 mkcp-aes128gcm，口令是 seed；没有时 mkcp-original）。和 v25.12.8 的服务端实测过：
/// 反过来放、不放 mkcp-original 都连不上
pub fn kcp_masks_from_legacy(header: Option<&str>, seed: Option<&str>) -> Result<Vec<KcpMask>, String> {
    let mut v = Vec::new();
    let header = header.map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty() && h != "none");
    if let Some(h) = header {
        let kind = match h.as_str() {
            "wechat-video" => "header-wechat",
            "srtp" => "header-srtp",
            "utp" => "header-utp",
            "dtls" => "header-dtls",
            "wireguard" => "header-wireguard",
            other => return Err(format!("kcp_header_unsupported:{}", crate::parse::v2::short(other))),
        };
        v.push(KcpMask { kind: kind.into(), password: None });
    }
    match seed.filter(|s| !s.is_empty()) {
        Some(s) => v.push(KcpMask { kind: "mkcp-aes128gcm".into(), password: Some(s.to_string()) }),
        None => v.push(KcpMask { kind: "mkcp-original".into(), password: None }),
    }
    Ok(v)
}

/// v26 写法的 finalmask（链接的 `fm`、Clash 没有）：只取 `udp` 那一串，每层只认 KCP_MASKS 里的和 v26.11.9 的
/// mkcp-legacy（换成对应的名字，见 kcp_mask_from_legacy_entry）；`tcp` 的伪装不接（服务端也要配）。
/// 顺序看写法：用了 v26.6.1 之前的名字（`header-*`、`mkcp-original`、`mkcp-aes128gcm`）的照 v26.3.27 读（外层在前，
/// 原样存）；其余照 v26.11.9 读（外层在后，倒过来存）；两种名字混在一起的哪一版都不认，不接。
/// Xray 从 v26.6.1 起用 mkcp-legacy，从 v26.6.22 起外层在后：只有 v26.6.1 写的会读反（§9）
pub fn kcp_masks_from_finalmask(fm: &Value) -> Result<Vec<KcpMask>, String> {
    let Some(o) = fm.as_object() else { return Err("kcp_mask_invalid".into()) };
    if o.keys().any(|k| k != "udp") {
        return Err("finalmask_unsupported".into());
    }
    let list = o.get("udp").and_then(Value::as_array).ok_or("kcp_mask_invalid")?;
    let mut v = Vec::new();
    let (mut v26_3, mut v26_11) = (false, false);
    for m in list {
        let kind = m.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if kind == "mkcp-legacy" {
            v26_11 = true;
            v.push(kcp_mask_from_legacy_entry(m.get("settings").unwrap_or(&Value::Null))?);
            continue;
        }
        if !KCP_MASKS.contains(&kind.as_str()) {
            return Err(format!("kcp_mask_unsupported:{}", crate::parse::v2::short(&kind)));
        }
        v26_3 |= kind != "salamander";
        let password = m.pointer("/settings/password").and_then(Value::as_str).map(str::to_string);
        v.push(KcpMask { kind, password });
    }
    if v26_3 && v26_11 {
        return Err("kcp_mask_invalid".into());
    }
    if !v26_3 {
        v.reverse();
    }
    Ok(v)
}

/// v26.11.9 的 mkcp-legacy（transport_finalmask.go 的 MkcpLegacy）：`header` 是 dtls、srtp、utp、wechat、
/// wireguard 时是那种头（`value` 不用），没有 `header` 时 `value` 是口令（有口令是 mkcp-aes128gcm，没有是
/// mkcp-original）
fn kcp_mask_from_legacy_entry(s: &Value) -> Result<KcpMask, String> {
    if !(s.is_null() || s.is_object()) {
        return Err("kcp_mask_invalid".into());
    }
    let text = |k: &str| s.get(k).and_then(Value::as_str).filter(|v| !v.is_empty());
    match text("header").map(str::to_ascii_lowercase) {
        Some(h) => match h.as_str() {
            "dtls" | "srtp" | "utp" | "wechat" | "wireguard" => {
                Ok(KcpMask { kind: format!("header-{h}"), password: None })
            }
            other => Err(format!("kcp_mask_unsupported:{}", crate::parse::v2::short(other))),
        },
        None => Ok(match text("value") {
            Some(p) => KcpMask { kind: "mkcp-aes128gcm".into(), password: Some(p.to_string()) },
            None => KcpMask { kind: "mkcp-original".into(), password: None },
        }),
    }
}

/// 一层伪装写进 Xray 配置（v26.11.9）：头的伪装、mKCP 自己的封装都写成 mkcp-legacy（头的名字去掉 `header-`；
/// 口令放在 `value`），salamander 不变
fn kcp_mask_json(m: &KcpMask) -> Value {
    match (m.kind.strip_prefix("header-"), m.kind.as_str(), &m.password) {
        (Some(h), ..) => json!({ "type": "mkcp-legacy", "settings": { "header": h } }),
        (None, "mkcp-original", _) => json!({ "type": "mkcp-legacy" }),
        (None, "mkcp-aes128gcm", Some(p)) => json!({ "type": "mkcp-legacy", "settings": { "value": p } }),
        (None, kind, Some(p)) => json!({ "type": kind, "settings": { "password": p } }),
        (None, kind, None) => json!({ "type": kind }),
    }
}

/// VLESS Encryption 的客户端串（vless.go 的规则）：`mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.`，
/// 后面每段短于 20 个字符的是填充，其余是 base64url（不带 =）的公钥，32 或 1184 字节；至少一个公钥
pub fn vless_encryption_ok(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" || s.len() > 8192 {
        return false;
    }
    if !matches!(parts[1], "native" | "xorpub" | "random") || !matches!(parts[2], "1rtt" | "0rtt") {
        return false;
    }
    let mut keys = 0;
    for p in &parts[3..] {
        if p.len() < 20 {
            if !p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) {
                return false;
            }
            continue;
        }
        match b64url(p) {
            Some(b) if b.len() == 32 || b.len() == 1184 => keys += 1,
            _ => return false,
        }
    }
    keys > 0
}

/// 证书哈希（链接的 `pcs`）：64 个十六进制字符，可以带冒号（OpenSSL 的写法）；存成小写、不带冒号
pub fn cert_sha256(s: &str) -> Option<String> {
    let h: String = s.trim().chars().filter(|c| *c != ':').collect::<String>().to_ascii_lowercase();
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(h)
}

/// ML-DSA-65 的公钥（REALITY 的 mldsa65Verify，base64url）：1952 字节
pub fn mldsa65_ok(s: &str) -> bool {
    b64url(s).is_some_and(|b| b.len() == 1952)
}

/// base64url、不带填充（Xray 的 RawURLEncoding）
fn b64url(s: &str) -> Option<Vec<u8>> {
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) {
        return None;
    }
    crate::parse::b64::decode(s)
}

// ---------------- 生成 xray.json（D124，§9"Xray 插件的做法"的"进程和接线"） ----------------

/// Xray 的 SOCKS 入站：20000–22999（Linux 的临时端口段 32768–60999 以下）
pub const INBOUND_PORT_BASE: u16 = 20000;
pub const INBOUND_PORT_COUNT: usize = 3000;
/// sing-box 给 Xray 开的回环 VLESS 入站（做后续跳时连前一跳）：23000–23999
pub const UPSTREAM_PORT_BASE: u16 = 23000;
pub const UPSTREAM_PORT_COUNT: usize = 1000;

/// TCP 的 HTTP 头伪装写了 Host 时的 User-Agent：Xray 默认的 Chrome 写法（common/utils/browser.go 的 ChromeUA）。
/// 版本按它的算法（2026-01-13 起算 144，每 35 天加一）取 v26.11.9 发布那天（2026-11-09）的值；随 Xray 升级
const TCP_HTTP_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";

/// sing-box 里一个 Xray 成员换成的 SOCKS 出站：连哪个端口、用什么用户名口令
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub port: u16,
    pub user: String,
    pub pass: String,
}

/// sing-box 给 Xray 开的回环 VLESS 入站：Xray 做第 hop 跳的成员经它连前一跳的群组
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// sing-box 入站的标签，也是 Xray 里连它的出站的标签
    pub tag: String,
    pub port: u16,
    pub uuid: String,
    /// 前一跳的群组（sing-box 的出站标签）
    pub group: String,
}

/// 一次生成的结果：sing-box 里哪些成员换成 SOCKS 出站、要开哪些回环入站，和 xray.json（没有 Xray 节点时没有）
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// sing-box 的成员标签 -> 连哪个 Xray 入站
    pub members: BTreeMap<String, Member>,
    pub upstreams: Vec<Upstream>,
    pub config: Option<Value>,
}

impl Plan {
    /// Xray 的入站个数（同一个节点地址做第一跳的几条线路共用一个）
    pub fn inbounds(&self) -> usize {
        self.config.as_ref().and_then(|c| c["inbounds"].as_array()).map_or(0, Vec::len)
    }
}

/// 由每次运行的密钥对 `what` 算 HMAC-SHA256（入站的用户名、口令，回环入站的 UUID）
fn mac(secret: &str, what: &str) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, what.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// UUID（第 4 版的格式）
fn uuid(b: &[u8]) -> String {
    let mut u = [0u8; 16];
    u.copy_from_slice(&b[..16]);
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    let h = hex(&u);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// 一个 Xray 入站：键（第一跳是"节点@地址"，后续跳是 sing-box 的成员标签），节点、地址，做后续跳时连哪个回环入站
struct Slot<'a> {
    node: &'a Node,
    addr: IpAddr,
    upstream: Option<String>,
}

/// 生成 Xray 的配置和 sing-box 里要换的部分（D124）。端口按键排序依次分配，用户名、口令、UUID 由
/// `opt.xray_secret` 算出：同一次运行里配置一样时生成的文件一字不差
pub fn plan(m: &Model, opt: &Options) -> Result<Plan, Vec<Issue>> {
    let mut slots: BTreeMap<String, Slot> = BTreeMap::new();
    // sing-box 成员标签 -> 入站的键
    let mut member_keys: BTreeMap<String, String> = BTreeMap::new();
    // 回环入站的标签 -> 前一跳的群组
    let mut ups: BTreeMap<String, String> = BTreeMap::new();
    for c in &m.chains {
        for (k0, gid) in c.hops.iter().enumerate() {
            let hop = k0 + 1;
            let Some(g) = m.group(gid) else { continue };
            for nid in &g.members {
                let Some(n) = m.node(nid).filter(|n| n.protocol.xray()) else { continue };
                let addrs = dial_addresses(n, hop, opt.family);
                for (tag, addr) in member_tags(&c.id, hop, n, opt.family).into_iter().zip(addrs) {
                    let (key, upstream) = if hop == 1 {
                        (format!("{}@{}", n.id, addr), None)
                    } else {
                        let up = format!("xr-up.{}", hop_tag(&c.id, hop));
                        ups.insert(up.clone(), hop_tag(&c.id, hop - 1));
                        (tag.clone(), Some(up))
                    };
                    slots.entry(key.clone()).or_insert(Slot { node: n, addr, upstream });
                    member_keys.insert(tag, key);
                }
            }
        }
    }
    if slots.is_empty() {
        return Ok(Plan::default());
    }
    if slots.len() > INBOUND_PORT_COUNT || ups.len() > UPSTREAM_PORT_COUNT {
        return Err(vec![Issue::new(Level::Error, "xray_too_many", "", slots.len().to_string())]);
    }
    let secret = &opt.xray_secret;
    let upstreams: Vec<Upstream> = ups
        .into_iter()
        .enumerate()
        .map(|(i, (tag, group))| Upstream {
            uuid: uuid(&mac(secret, &format!("uuid:{tag}"))),
            port: UPSTREAM_PORT_BASE + i as u16,
            tag,
            group,
        })
        .collect();
    let mut inbounds = Vec::new();
    let mut outbounds = vec![json!({ "tag": "block", "protocol": "blackhole" })];
    let mut rules = Vec::new();
    let mut ports: BTreeMap<&str, Member> = BTreeMap::new();
    for (i, (key, slot)) in slots.iter().enumerate() {
        let (inb, outb) = (format!("in{i}"), format!("out{i}"));
        let out = outbound(slot.node, slot.addr, &outb, slot.upstream.as_deref());
        // 用户名、口令里带上出站的摘要：节点的任何一项改了（UUID、路径、证书哈希……），engine.json 也跟着变，
        // 两份配置一样时（只换选择器的切换）才可能 xray.json 也一样
        let digest = hex(ring::digest::digest(&ring::digest::SHA256, out.to_string().as_bytes()).as_ref());
        let member = Member {
            port: INBOUND_PORT_BASE + i as u16,
            user: hex(&mac(secret, &format!("user:{key}#{digest}"))[..8]),
            pass: hex(&mac(secret, &format!("pass:{key}#{digest}"))[..16]),
        };
        inbounds.push(json!({
            "tag": inb, "listen": "127.0.0.1", "port": member.port, "protocol": "socks",
            "settings": {
                "auth": "password", "accounts": [{ "user": member.user, "pass": member.pass }],
                "udp": true, "ip": "127.0.0.1",
            },
        }));
        outbounds.push(out);
        rules.push(json!({ "type": "field", "inboundTag": [inb], "outboundTag": outb }));
        ports.insert(key, member);
    }
    for u in &upstreams {
        outbounds.push(json!({
            "tag": u.tag, "protocol": "vless",
            "settings": { "vnext": [{ "address": "127.0.0.1", "port": u.port,
                "users": [{ "id": u.uuid, "encryption": "none" }] }] },
        }));
    }
    let members = member_keys.into_iter().map(|(tag, key)| (tag, ports[key.as_str()].clone())).collect();
    let config = json!({
        // 不记访问目标（§11.1）；DNS 一节没有：目的地是名字的原样交给服务器，Xray 自己从不解析（AsIs）
        "log": { "logLevel": "none", "access": "none", "dnsLog": false },
        "inbounds": inbounds,
        // 第一个出站是 blackhole：没匹配上的一律丢掉；没有 freedom 出站
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules },
    });
    Ok(Plan { members, upstreams, config: Some(config) })
}

/// 先做配置检查，再生成（和 singbox::generate 一样，检查有错误时不生成）
pub fn generate(m: &Model, opt: &Options) -> Result<Plan, Vec<Issue>> {
    let issues = crate::check::check(m);
    if has_errors(&issues) {
        return Err(issues);
    }
    plan(m, opt)
}

/// 一个 Xray 出站：连节点的地址 `addr`；做后续跳时经回环入站 `upstream`（sockopt.dialerProxy）
fn outbound(n: &Node, addr: IpAddr, tag: &str, upstream: Option<&str>) -> Value {
    let server = addr.to_string();
    let (protocol, settings) = match &n.protocol {
        Protocol::Vless { uuid, flow, encryption, .. } | Protocol::VlessReality { uuid, flow, encryption, .. } => {
            let mut user = json!({ "id": uuid, "encryption": encryption.as_deref().unwrap_or("none") });
            if let Some(f) = flow.as_deref().filter(|f| !f.is_empty()) {
                user["flow"] = json!(f);
            }
            ("vless", json!({ "vnext": [{ "address": server, "port": n.port, "users": [user] }] }))
        }
        Protocol::Vmess { uuid, security, .. } => (
            "vmess",
            json!({ "vnext": [{ "address": server, "port": n.port, "users": [{ "id": uuid, "security": security }] }] }),
        ),
        Protocol::Trojan { password, .. } => {
            ("trojan", json!({ "servers": [{ "address": server, "port": n.port, "password": password }] }))
        }
        // 检查保证只有上面几种交给 Xray；万一走到这里，写一个 Xray 认不出的协议，预校验失败
        other => (other.kind(), json!({})),
    };
    let transport = n.protocol.transport().cloned().unwrap_or(Transport::Tcp);
    let mut stream = stream_settings(&transport);
    match &n.protocol {
        Protocol::VlessReality { server_name, public_key, short_id, fingerprint, spider_x, mldsa65_verify, .. } => {
            let mut r = json!({
                "serverName": server_name, "publicKey": public_key, "shortId": short_id,
                "fingerprint": if fingerprint.is_empty() { "chrome" } else { fingerprint.as_str() },
            });
            if let Some(x) = spider_x {
                r["spiderX"] = json!(x);
            }
            if let Some(k) = mldsa65_verify {
                r["mldsa65Verify"] = json!(k);
            }
            stream["security"] = json!("reality");
            stream["realitySettings"] = r;
        }
        p => {
            if let Some(t) = p.tls() {
                stream["security"] = json!("tls");
                stream["tlsSettings"] = tls_settings(t, &transport);
            }
        }
    }
    if let Some(up) = upstream {
        stream["sockopt"] = json!({ "dialerProxy": up });
    }
    json!({ "tag": tag, "protocol": protocol, "settings": settings, "streamSettings": stream })
}

/// TLS（D124 的对应表）。不写 allowInsecure：检查保证交给 Xray 的节点都校验证书
fn tls_settings(t: &Tls, transport: &Transport) -> Value {
    let mut v = json!({
        "serverName": t.server_name,
        "fingerprint": if t.fingerprint.is_empty() { "chrome" } else { t.fingerprint.as_str() },
    });
    // ALPN：XHTTP 按它选 HTTP 版本；WebSocket、HTTPUpgrade、gRPC 由 Xray 自己定（和 sing-box 的节点一样不写）
    let alpn_here = matches!(transport, Transport::Tcp | Transport::TcpHttp { .. } | Transport::Xhttp { .. });
    if !t.alpn.is_empty() && alpn_here {
        v["alpn"] = json!(t.alpn);
    }
    // 固定的证书：只信这张，主机名照样核对
    if let Some(pem) = &t.certificate {
        v["certificates"] = json!([{ "usage": "verify", "certificate": pem.lines().collect::<Vec<_>>() }]);
        v["disableSystemRoot"] = json!(true);
    }
    if !t.cert_sha256.is_empty() {
        v["pinnedPeerCertSha256"] = json!(t.cert_sha256.join(","));
    }
    if !t.verify_names.is_empty() {
        v["verifyPeerCertByName"] = json!(t.verify_names.join(","));
    }
    // ECH：只用给定的配置，运行时不查 DNS（和 D117 一样）；配置不合格时写一个 Xray 拒绝的值，起不来，不会不带 ECH 连出去
    if let Some(e) = &t.ech {
        let ok = crate::ech::public_name_b64(&e.config).is_ok();
        v["echConfigList"] = json!(if ok { e.config.as_str() } else { "invalid" });
        v["echForceQuery"] = json!("full");
    }
    v
}

/// 传输（D124）。网络名用 Xray v26 的：raw、xhttp、kcp、ws、grpc、httpupgrade
fn stream_settings(t: &Transport) -> Value {
    match t {
        Transport::Tcp => json!({ "network": "raw" }),
        Transport::TcpHttp { path, host } => {
            let mut req = json!({ "version": "1.1", "method": "GET" });
            if !path.is_empty() {
                req["path"] = json!(path);
            }
            // 写了请求头就整个换掉 Xray 默认的那一组（transport_authenticators.go），只有 Host 的请求不像浏览器发的：
            // 补上常见的几个
            if !host.is_empty() {
                req["headers"] = json!({
                    "Host": host, "User-Agent": [TCP_HTTP_UA], "Accept-Encoding": ["gzip, deflate"],
                    "Connection": ["keep-alive"], "Pragma": ["no-cache"],
                });
            }
            json!({ "network": "raw", "rawSettings": { "header": { "type": "http", "request": req } } })
        }
        Transport::Xhttp { path, host, mode, extra } => {
            let mut x = Map::new();
            for (k, v) in extra {
                x.insert(k.clone(), v.clone());
            }
            // 旧名字换成新名字；两个都写了时用新名字的
            for (old, new) in XHTTP_RENAMED {
                if let Some(v) = x.remove(*old) {
                    x.entry(*new).or_insert(v);
                }
            }
            x.insert("path".into(), json!(path));
            x.insert("mode".into(), json!(mode));
            if let Some(h) = host {
                x.insert("host".into(), json!(h));
            }
            json!({ "network": "xhttp", "xhttpSettings": Value::Object(x) })
        }
        // congestion（链接的旧选项）v26.11.9 去掉了，不写
        Transport::Kcp { masks, mtu, tti, uplink_capacity, downlink_capacity, congestion: _ } => {
            let mut k = Map::new();
            for (name, v) in [
                ("mtu", mtu),
                ("tti", tti),
                ("uplinkCapacity", uplink_capacity),
                ("downlinkCapacity", downlink_capacity),
            ] {
                if let Some(v) = v {
                    k.insert(name.into(), json!(v));
                }
            }
            // v26.11.9 的 finalmask.udp 外层在后（见 KCP_MASKS）
            let udp: Vec<Value> = masks.iter().rev().map(kcp_mask_json).collect();
            let mut v = json!({ "network": "kcp", "kcpSettings": Value::Object(k) });
            if !udp.is_empty() {
                v["finalmask"] = json!({ "udp": udp });
            }
            v
        }
        Transport::Ws { path, host, early_data } => {
            let path = match early_data {
                Some(n) => format!("{path}{}ed={n}", if path.contains('?') { "&" } else { "?" }),
                None => path.clone(),
            };
            let mut w = json!({ "path": path });
            if let Some(h) = host {
                w["host"] = json!(h);
            }
            json!({ "network": "ws", "wsSettings": w })
        }
        Transport::Grpc { service_name } => {
            json!({ "network": "grpc", "grpcSettings": { "serviceName": service_name } })
        }
        Transport::Httpupgrade { path, host } => {
            let mut h = json!({ "path": path });
            if let Some(x) = host {
                h["host"] = json!(x);
            }
            json!({ "network": "httpupgrade", "httpupgradeSettings": h })
        }
    }
}

#[cfg(test)]
pub(crate) fn b64url_encode(b: &[u8]) -> String {
    crate::parse::b64::encode(b).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_kcp_becomes_finalmask_in_the_measured_order() {
        let m = kcp_masks_from_legacy(Some("wechat-video"), Some("s33d")).unwrap();
        assert_eq!(
            m,
            [
                KcpMask { kind: "header-wechat".into(), password: None },
                KcpMask { kind: "mkcp-aes128gcm".into(), password: Some("s33d".into()) }
            ]
        );
        // 写进 v26.11.9 的配置时倒过来：头在最后（最外层），线路上的包和 v25.12.8 的 headerType + seed 一样
        let t = Transport::Kcp {
            masks: m,
            mtu: None,
            tti: None,
            uplink_capacity: None,
            downlink_capacity: None,
            congestion: false,
        };
        assert_eq!(
            stream_settings(&t)["finalmask"],
            json!({"udp": [
                {"type": "mkcp-legacy", "settings": {"value": "s33d"}},
                {"type": "mkcp-legacy", "settings": {"header": "wechat"}},
            ]})
        );
        let m = kcp_masks_from_legacy(Some("none"), None).unwrap();
        assert_eq!(m, [KcpMask { kind: "mkcp-original".into(), password: None }]);
        assert_eq!(kcp_masks_from_legacy(Some("dns"), None).unwrap_err(), "kcp_header_unsupported:dns");
    }

    #[test]
    fn finalmask_takes_only_known_udp_masks() {
        let fm = json!({"udp": [{"type": "header-utp"}, {"type": "mkcp-aes128gcm", "settings": {"password": "p"}}]});
        assert_eq!(kcp_masks_from_finalmask(&fm).unwrap().len(), 2);
        assert_eq!(
            kcp_masks_from_finalmask(&json!({"udp": [{"type": "xicmp"}]})).unwrap_err(),
            "kcp_mask_unsupported:xicmp"
        );
        assert_eq!(
            kcp_masks_from_finalmask(&json!({"tcp": [{"type": "fragment"}]})).unwrap_err(),
            "finalmask_unsupported"
        );
    }

    #[test]
    fn kcp_masks_use_the_v26_11_names() {
        let m = |kind: &str, p: Option<&str>| KcpMask { kind: kind.into(), password: p.map(str::to_string) };
        assert_eq!(
            kcp_mask_json(&m("header-wechat", None)),
            json!({"type": "mkcp-legacy", "settings": {"header": "wechat"}})
        );
        assert_eq!(kcp_mask_json(&m("mkcp-original", None)), json!({"type": "mkcp-legacy"}));
        assert_eq!(
            kcp_mask_json(&m("mkcp-aes128gcm", Some("s"))),
            json!({"type": "mkcp-legacy", "settings": {"value": "s"}})
        );
        assert_eq!(
            kcp_mask_json(&m("salamander", Some("s"))),
            json!({"type": "salamander", "settings": {"password": "s"}})
        );
        // 新写法导入后是同样的几层，外层在后，存的时候倒过来（外层在前）
        let fm = json!({"udp": [
            {"type": "mkcp-legacy"},
            {"type": "mkcp-legacy", "settings": {"value": "s"}},
            {"type": "mkcp-legacy", "settings": {"header": "WeChat", "value": "x"}},
        ]});
        assert_eq!(
            kcp_masks_from_finalmask(&fm).unwrap(),
            [m("header-wechat", None), m("mkcp-aes128gcm", Some("s")), m("mkcp-original", None)]
        );
        // 旧名字的照 v26.3.27 读，原样存；只有 salamander 的照 v26.11.9 读
        let old = json!({"udp": [{"type": "header-utp"}, {"type": "salamander", "settings": {"password": "p"}}]});
        assert_eq!(kcp_masks_from_finalmask(&old).unwrap(), [m("header-utp", None), m("salamander", Some("p"))]);
        let neutral = json!({"udp": [
            {"type": "salamander", "settings": {"password": "a"}},
            {"type": "salamander", "settings": {"password": "b"}},
        ]});
        assert_eq!(
            kcp_masks_from_finalmask(&neutral).unwrap(),
            [m("salamander", Some("b")), m("salamander", Some("a"))]
        );
        // 两种名字混在一起：哪一版都不认
        let mixed = json!({"udp": [{"type": "header-utp"}, {"type": "mkcp-legacy", "settings": {"value": "s"}}]});
        assert_eq!(kcp_masks_from_finalmask(&mixed).unwrap_err(), "kcp_mask_invalid");
        let dns = json!({"udp": [{"type": "mkcp-legacy", "settings": {"header": "dns"}}]});
        assert_eq!(kcp_masks_from_finalmask(&dns).unwrap_err(), "kcp_mask_unsupported:dns");
        let bad = json!({"udp": [{"type": "mkcp-legacy", "settings": "x"}]});
        assert_eq!(kcp_masks_from_finalmask(&bad).unwrap_err(), "kcp_mask_invalid");
    }

    #[test]
    fn old_xhttp_session_names_are_renamed() {
        let x = |extra: Value| {
            let extra = extra.as_object().unwrap().clone().into_iter().collect();
            stream_settings(&Transport::Xhttp { path: "/x".into(), host: None, mode: "auto".into(), extra })
                ["xhttpSettings"]
                .clone()
        };
        let v = x(json!({"sessionPlacement": "header", "sessionKey": "X-S"}));
        assert_eq!(v["sessionIDPlacement"], "header");
        assert_eq!(v["sessionIDKey"], "X-S");
        assert!(v.get("sessionPlacement").is_none() && v.get("sessionKey").is_none());
        // 两个都写了时用新名字的
        let v = x(json!({"sessionPlacement": "header", "sessionIDPlacement": "query"}));
        assert_eq!(v["sessionIDPlacement"], "query");
        assert!(v.get("sessionPlacement").is_none());
    }

    #[test]
    fn vless_encryption_follows_xray() {
        let k32 = b64url_encode(&[7u8; 32]);
        let k1184 = b64url_encode(&[7u8; 1184]);
        assert!(vless_encryption_ok(&format!("mlkem768x25519plus.native.0rtt.{k32}")));
        assert!(vless_encryption_ok(&format!("mlkem768x25519plus.xorpub.1rtt.100-111-1111.75-0-111.{k1184}")));
        assert!(!vless_encryption_ok("mlkem768x25519plus.native.0rtt.100-111"), "没有公钥");
        assert!(!vless_encryption_ok(&format!("mlkem768x25519plus.other.0rtt.{k32}")));
        assert!(!vless_encryption_ok(&format!("mlkem768x25519plus.native.2rtt.{k32}")));
        let k31 = b64url_encode(&[7u8; 31]);
        assert!(!vless_encryption_ok(&format!("mlkem768x25519plus.native.0rtt.{k31}")));
        assert!(!vless_encryption_ok("none"));
    }

    #[test]
    fn xhttp_extra_checks_types() {
        assert!(xhttp_extra_ok("xPaddingBytes", &json!("100-1000")));
        assert!(xhttp_extra_ok("xPaddingBytes", &json!(64)));
        assert!(!xhttp_extra_ok("xPaddingBytes", &json!("1000-100")));
        assert!(!xhttp_extra_ok("xPaddingBytes", &json!(-1)));
        assert!(xhttp_extra_ok("noGRPCHeader", &json!(true)));
        assert!(xhttp_extra_ok("xmux", &json!({"maxConcurrency": "16-32", "hKeepAlivePeriod": 30})));
        assert!(!xhttp_extra_ok("xmux", &json!({"maxConcurrency": "16-32", "other": 1})));
        assert!(xhttp_extra_ok("headers", &json!({"User-Agent": "Mozilla/5.0"})));
        assert!(!xhttp_extra_ok("headers", &json!({"Host": "a.example"})));
        assert!(!xhttp_extra_ok("headers", &json!({"X": "a\nb"})));
        assert!(!xhttp_extra_ok("downloadSettings", &json!({})));
        assert!(!xhttp_extra_ok("uplinkHTTPMethod", &json!("GET POST")));
    }

    #[test]
    fn cert_hashes_normalize() {
        let h = "AB:".repeat(31) + "AB";
        assert_eq!(cert_sha256(&h).unwrap(), "ab".repeat(32));
        assert!(cert_sha256("abcd").is_none());
    }
}
