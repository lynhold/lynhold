//! 数据模型（DESIGN.md §11.2）。
//!
//! 这是用户配置的唯一来源：节点、群组、线路、网段。sing-box 配置和 guard 集合
//! 都从它推导出来，不直接手写。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// 整份配置。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub nodes: Vec<Node>,
    pub groups: Vec<Group>,
    pub chains: Vec<Chain>,
    pub exit_mode: ExitMode,
    pub segments: Vec<Segment>,
    /// 按网段模式下本机流量（订阅、对时、升级）走的线路（§8.2）。全局模式下不生效（和 `segments[].chain` 一样）：
    /// 本机流量走当前线路，以 `system_line()` 为准，别处不要直接读这个字段。首次配置时写成第一条线路，之后切换线路
    /// 不跟着改；删掉它指着的线路时（只有全局模式下才删得掉）改指当前线路，让它一直指着一条存在的线路（check）
    pub system_chain: String,
    /// 客户端 IPv6 用的 ULA 前缀，/48，首次启动随机生成（§6.1）。没有就不给客户端 IPv6。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ula_prefix: Option<String>,
    /// 上联口（§6.7）。
    #[serde(default = "default_uplinks")]
    pub uplinks: Vec<String>,
    /// A/AAAA 以外的查询经线路发往的解析器（§8.4）。
    #[serde(default = "default_remote_dns")]
    pub remote_dns: IpAddr,
    /// 最低延迟群组测延迟用的地址（§11.4；没有自己的 VPS 时用 D47 的公共地址）。
    #[serde(default = "default_probe_url")]
    pub probe_url: String,
    /// 出口探测地址（§11.6）：自己 VPS 上的回显服务，返回请求的来源 IP。只支持 http://（在隧道里）。
    /// 设置了就用它做健康检查并校验出口 IP（§8.2）；没有就用 sing-box 的延迟测试访问 probe_url。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo_url: Option<String>,
    /// 订阅（§11.5）：地址相当于密码，随配置一起加密保存（D21）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<Subscription>,
    /// 上联口的 MAC（网卡名 -> MAC，§6.2、D74）。由 privd 自己维护，用户不用填：
    /// 只在设备绑定模式下保存（随配置加密），开机前由 `privd uplink-mac` 设到网卡上；
    /// 口令模式下每次开机随机生成，不保存。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub uplink_macs: BTreeMap<String, String>,
    /// 上联口怎么拿地址（网卡名 -> 方式，D75）。没写的口用 DHCP。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub uplink_addr: BTreeMap<String, UplinkAddr>,
    /// WiFi 上联记住的网络（§6.8，D111）。`uplinks` 是平台的 WiFi 上联接口时，在其中此刻在范围内、信号最好的一个上连；
    /// 换回网线上联时保留。没有时不写出来，旧配置的样子不变
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wifi_networks: Vec<WifiNetwork>,
    /// 用户开着紧急断网（§12.2）。由 privd 自己维护：开关的时候写进来、随配置加密保存，
    /// 重启以后在引擎启动、任何客户端流量能通过之前重新生效
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lockdown: bool,
    /// 分流规则（D99，§8.6）：按顺序匹配，第一条命中的生效，命中的客户端连接交给规则的线路；没命中的照旧走网段自己的
    /// 线路。没有规则时不写出来，旧配置的样子不变
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_rules: Vec<SplitRule>,
    /// 自动安装（D97，§14.3）：默认都关着，关着时不写出来，旧配置的样子不变
    #[serde(default, skip_serializing_if = "AutoUpdate::is_default")]
    pub auto_update: AutoUpdate,
    /// 用户起了名字、拉黑了或者指定了线路的客户端设备（D131、D148，设备页）：随配置加密保存，拉黑的在 guard 二层表里丢弃。
    /// 在线与否、地址、流量不在这里（只在内存里）。没有时不写出来，旧配置的样子不变
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<Device>,
}

/// 一台客户端设备的名字、是否拉黑（D131）、指定的线路（D148）。三样都没有的不留
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// 小写、冒号分隔的单播 MAC
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
    /// 指定的线路（D148，§8.7）。没有就跟随网段的线路
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<DeviceLine>,
}

impl Device {
    /// 没有要记的东西
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && !self.blocked && self.line.is_none()
    }
}

/// 给一台设备指定的线路（D148）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLine {
    pub chain: String,
    /// 这台设备的内部地址的最后一段（1–254，不重复）：guard 按源 MAC 给它进隧道的包换上，引擎按它选线路。
    /// 指定线路时分配，换线路时不变
    pub slot: u8,
}

/// 指定了线路的设备的内部地址，在 172.19.1.0/24 里（guard.nft 的 DEVICE_NET4）
pub fn device_addr_v4(slot: u8) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(172, 19, 1, slot)
}
/// 内部 IPv6 地址，在 fdfe:dcba:9876:1::/64 里（guard.nft 的 DEVICE_NET6）
pub fn device_addr_v6(slot: u8) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 1, 0, 0, 0, slot as u16)
}

/// 自动安装的开关（D97）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoUpdate {
    /// 隧道程序的安全更新（清单标着 security）由每天的检查自动安装。固件的安全更新始终由用户确认
    #[serde(default)]
    pub security: bool,
}

impl AutoUpdate {
    pub fn is_default(&self) -> bool {
        *self == AutoUpdate::default()
    }
}

/// 一条分流规则（D99）：名字、线路和匹配条件。条件之间是"或"：命中任何一个就算命中。
/// 域名都是小写的 ASCII（国际化域名由界面先转成 xn-- 的形式）。条目是用户访问的网站，属于隐私：
/// 不写进日志和审计，提示里只给条目的序号（§11.1）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitRule {
    pub id: String,
    pub name: String,
    /// 命中的连接走的线路
    pub chain: String,
    /// 完整域名：只匹配这个名字
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// 域名后缀：这个名字和它下面的所有名字（`example.com` 匹配 `example.com`、`www.example.com`，不匹配 `myexample.com`）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suffixes: Vec<String>,
    /// 关键字：域名里含有这段文字
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// IP 段（CIDR）：只对客户端直接按地址发起的连接生效
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
}

impl SplitRule {
    /// 条目数（四类加起来）
    pub fn entries(&self) -> usize {
        self.domains.len() + self.suffixes.len() + self.keywords.len() + self.cidrs.len()
    }

    /// 有没有按域名匹配的条目（域名、后缀、关键字）
    pub fn has_names(&self) -> bool {
        !(self.domains.is_empty() && self.suffixes.is_empty() && self.keywords.is_empty())
    }
}

/// 上联口拿地址的方式（D75）。手动地址和宽带账号都随配置加密保存，解锁后才设到网卡上。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UplinkAddr {
    /// 上游自动分配（默认）
    Dhcp,
    /// 手动填写：地址带前缀长度（192.168.1.50/24），网关在同一个网段里。DNS 不用填，不用上游的 DNS
    Static { address: String, gateway: String },
    /// 拨号上网
    Pppoe { username: String, password: String },
}

/// WiFi 上联记住的一个网络（§6.8）。名称和密码随配置加密保存
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiNetwork {
    pub ssid: String,
    /// 密码（WPA2/WPA3 个人版）；没有就是开放网络
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// 隐藏网络：只有它连接时带着名称探测（§6.8）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    /// 在这个网络上用的 MAC：只在设备绑定模式下保存（每个网络一个，uplink::reconcile 维护）；口令模式下每次开机按名称
    /// 现算（wlup::boot_mac），不保存
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// 一个订阅：节点放在一个群组里。手动更新先显示差异、确认后才生效；定时更新按 D89 自动应用（§11.5）
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub group: String,
    /// 上次拉取时返回的流量和到期时间
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<crate::parse::fetch::UserInfo>,
    /// 上次拉取并应用的时间（Unix 秒，设备时钟）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<u64>,
    /// 定时更新（D89）：默认开启，节点页可以关闭（subscription_set）。没有这一项的旧配置读进来就是开着的；
    /// 开着时不写出来，旧配置的样子不变
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub auto_update: bool,
    /// 用户删掉的这个订阅的节点（D89）：节点身份的摘要（SHA-256，十六进制，import.rs 的 node_digest）。订阅更新时
    /// 这些节点不再加回来；最近一次拉到的订阅里已经没有的摘要随之去掉。只存摘要，配置里没有第二份凭据
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<String>,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// 现在的 Unix 时间（秒）。时钟还没对过时可能不准，只用来显示
pub fn unix_now() -> Option<u64> {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn default_uplinks() -> Vec<String> {
    vec!["eth0".into()]
}
fn default_remote_dns() -> IpAddr {
    // Quad9。D31 不用 1.1.1.1 做通用 DNS；查询经隧道发出，解析器看到的是出口 IP。
    IpAddr::from([9, 9, 9, 9])
}
fn default_probe_url() -> String {
    "https://cp.cloudflare.com/generate_204".into()
}

/// 一个节点：一台服务器（或一个 CDN 入口）上的一种协议。
///
/// 注意：serde 的 `flatten` 不能和 `deny_unknown_fields` 一起用，所以节点上多出来的
/// 字段会被忽略，而不是报错。外来数据由 privparse 解析成结构化结果后才到这里（D53）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    /// 可以有多个地址（例如 CDN 的多个 IP，§9）。第一跳按上联的地址族挑（D6、D115，§6.10）。
    pub addresses: Vec<IpAddr>,
    /// 导入时的原始域名（地址是经隧道解析出来的，§11.5）；以后定时经隧道重新解析用
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub port: u16,
    #[serde(flatten)]
    pub protocol: Protocol,
    /// 运营商（D32），可选。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// 这个节点做出口时能不能访问 IPv6 网站。默认否：客户端立刻回落 IPv4（§6.4）。
    #[serde(default)]
    pub exit_ipv6: bool,
    /// 用户在设备上改过名字（node_rename）：订阅更新时沿用用户的名字，不换成机场给的（D89）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub renamed: bool,
}

/// AmneziaWG 的参数（D137，§9"AmneziaWG 和内核 WireGuard 的做法"）。只认上游内核模块和工具都支持、虚拟机里和
/// amneziawg-go 握手成功过的这几项；上游只按 16 位、32 位整数读，范围由 [`AwgParams::problem`] 核对。
/// 都可以不写（不写就是 WireGuard 原来的样子）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwgParams {
    /// 握手前发的垃圾包个数和长度范围
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jc: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmin: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmax: Option<u32>,
    /// 握手发起、握手回应、cookie、数据包前面加的随机填充的长度
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s1: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s2: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s4: Option<u32>,
    /// 四种包的包头值：一个数或者 `a-b` 区间
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h4: Option<String>,
    /// 握手前模仿别的协议发的包（标签串，只由发起握手的一方发）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
}

/// AmneziaWG 一个包的上限（内核模块的 JP_MAX_PACKET_SIZE）
const AWG_MAX_PACKET: usize = 65535;

impl AwgParams {
    /// 配置文件里的键名（大小写和上游的 `awg` 一样）和参数名
    pub const KEYS: [(&'static str, &'static str); 16] = [
        ("Jc", "jc"),
        ("Jmin", "jmin"),
        ("Jmax", "jmax"),
        ("S1", "s1"),
        ("S2", "s2"),
        ("S3", "s3"),
        ("S4", "s4"),
        ("H1", "h1"),
        ("H2", "h2"),
        ("H3", "h3"),
        ("H4", "h4"),
        ("I1", "i1"),
        ("I2", "i2"),
        ("I3", "i3"),
        ("I4", "i4"),
        ("I5", "i5"),
    ];

    fn nums(&self) -> [(&'static str, Option<u32>); 7] {
        [
            ("jc", self.jc),
            ("jmin", self.jmin),
            ("jmax", self.jmax),
            ("s1", self.s1),
            ("s2", self.s2),
            ("s3", self.s3),
            ("s4", self.s4),
        ]
    }

    fn headers(&self) -> [(&'static str, Option<&str>); 4] {
        [("h1", self.h1.as_deref()), ("h2", self.h2.as_deref()), ("h3", self.h3.as_deref()), ("h4", self.h4.as_deref())]
    }

    fn specials(&self) -> [(&'static str, Option<&str>); 5] {
        [
            ("i1", self.i1.as_deref()),
            ("i2", self.i2.as_deref()),
            ("i3", self.i3.as_deref()),
            ("i4", self.i4.as_deref()),
            ("i5", self.i5.as_deref()),
        ]
    }

    /// 按参数名设一项（导入用）；值不合法时返回 false，参数名不认识时返回 None
    pub fn set(&mut self, name: &str, value: &str) -> Option<bool> {
        let num = |v: &str| v.parse::<u32>().ok().filter(|_| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
        let slot_n = match name {
            "jc" => Some(&mut self.jc),
            "jmin" => Some(&mut self.jmin),
            "jmax" => Some(&mut self.jmax),
            "s1" => Some(&mut self.s1),
            "s2" => Some(&mut self.s2),
            "s3" => Some(&mut self.s3),
            "s4" => Some(&mut self.s4),
            _ => None,
        };
        if let Some(slot) = slot_n {
            let v = num(value);
            *slot = v;
            return Some(v.is_some());
        }
        let slot_s = match name {
            "h1" => &mut self.h1,
            "h2" => &mut self.h2,
            "h3" => &mut self.h3,
            "h4" => &mut self.h4,
            "i1" => &mut self.i1,
            "i2" => &mut self.i2,
            "i3" => &mut self.i3,
            "i4" => &mut self.i4,
            "i5" => &mut self.i5,
            _ => return None,
        };
        *slot_s = Some(value.to_string());
        Some(true)
    }

    /// 不合法的第一项的参数名；都合法时是 None。范围见 §9"AmneziaWG 和内核 WireGuard 的做法"
    pub fn problem(&self) -> Option<&'static str> {
        for (k, v) in self.nums() {
            let max = if k == "jc" { 128 } else { 1280 };
            if v.is_some_and(|v| v > max) {
                return Some(k);
            }
        }
        if self.jmin.unwrap_or(0) > self.jmax.unwrap_or(0) && (self.jmin.is_some() || self.jmax.is_some()) {
            return Some("jmax");
        }
        if self.s1.unwrap_or(0) + 56 == self.s2.unwrap_or(0) {
            return Some("s2");
        }
        let mut ranges: Vec<(&'static str, (u32, u32))> = Vec::new();
        for (k, v) in self.headers() {
            match v.map(awg_header_range) {
                None => {}
                Some(None) => return Some(k),
                Some(Some(r)) => {
                    if ranges.iter().any(|(_, o)| r.0 <= o.1 && o.0 <= r.1) {
                        return Some(k);
                    }
                    ranges.push((k, r));
                }
            }
        }
        for (k, v) in self.specials() {
            if v.is_some_and(|v| awg_special_size(v).is_none()) {
                return Some(k);
            }
        }
        None
    }

    /// 和 WireGuard 有没有不同（换了包头、加了填充、垃圾包或模仿别的协议的包）：都没设时就是 WireGuard
    pub fn obfuscates(&self) -> bool {
        let defaults = ["1", "2", "3", "4"];
        self.nums().iter().any(|(k, v)| *k != "jmin" && *k != "jmax" && v.is_some_and(|v| v > 0))
            || self.headers().iter().zip(defaults).any(|((_, v), d)| v.is_some_and(|v| v != d))
            || self.specials().iter().any(|(_, v)| v.is_some())
    }

    /// 数据包前面多出来的填充（S4），算 MTU 用
    pub fn transport_padding(&self) -> u32 {
        self.s4.unwrap_or(0)
    }

    /// 写进 `awg setconf` 的 `[Interface]` 里的几行（先经 [`AwgParams::problem`] 核对过）
    pub fn conf_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ((key, _), (_, v)) in Self::KEYS.iter().zip(self.nums()) {
            if let Some(v) = v {
                out.push(format!("{key} = {v}"));
            }
        }
        for ((key, _), (_, v)) in Self::KEYS[7..].iter().zip(self.headers().into_iter().chain(self.specials())) {
            if let Some(v) = v {
                out.push(format!("{key} = {v}"));
            }
        }
        out
    }
}

/// 包头值：一个数或者 `a-b`（a ≤ b），都在 32 位以内
pub fn awg_header_range(s: &str) -> Option<(u32, u32)> {
    let num = |v: &str| {
        (!v.is_empty() && v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
            .then(|| v.parse::<u32>().ok())
            .flatten()
    };
    match s.split_once('-') {
        None => num(s).map(|v| (v, v)),
        Some((a, b)) => Some((num(a)?, num(b)?)).filter(|(a, b)| a <= b),
    }
}

/// I1–I5 的标签串（内核模块 junk.c 的语法）：只能是一串 `<b 0x十六进制>`、`<r N>`、`<rc N>`、`<rd N>`、`<t>`、`<c>`，
/// 标签之间只能有空格。返回这个包的长度；不合法、空的、超过上限时是 None
pub fn awg_special_size(s: &str) -> Option<usize> {
    let mut size = 0usize;
    let mut rest = s.trim_matches(' ');
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let inner = rest.strip_prefix('<')?;
        let end = inner.find('>')?;
        let tag = &inner[..end];
        rest = inner[end + 1..].trim_start_matches(' ');
        let n = match tag.split_once(' ') {
            None => match tag {
                "t" | "c" => 4,
                _ => return None,
            },
            Some(("b", hex)) => {
                let h = hex.strip_prefix("0x")?;
                if h.is_empty() || h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                h.len() / 2
            }
            Some(("r" | "rc" | "rd", n)) => {
                if n.is_empty() || n.len() > 5 || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                n.parse().ok()?
            }
            _ => return None,
        };
        size = size.checked_add(n)?;
        if size > AWG_MAX_PACKET {
            return None;
        }
    }
    Some(size)
}

/// WireGuard 的密钥：标准 base64、44 个字符、32 字节。要写进 `wg`/`awg setconf` 的配置文件，不合法的一律不收
pub fn wg_key_ok(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s.as_bytes()[..43].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
        && crate::parse::b64::decode(s).is_some_and(|k| k.len() == 32)
}

/// v0.1 支持的协议（§16.1）。其余协议按阶段补上。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "kebab-case")]
pub enum Protocol {
    /// Shadowsocks：只接 2022 和 AEAD 方法。插件、ShadowTLS、UDP over TCP 是可选的（D120），没有时不写出来，
    /// 旧配置的样子和节点身份不变
    Shadowsocks {
        method: String,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plugin: Option<SsPlugin>,
        /// ShadowTLS v3：引擎里是 Shadowsocks 出站经 `<标签>.stls` 的 shadowtls 出站连服务器。和 `plugin` 不能同时有
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shadow_tls: Option<ShadowTls>,
        /// UDP 经这条 TCP 走：版本 1 或 2（服务端要支持）。没有时 UDP 直接发往节点的端口；带 ShadowTLS 时不承载 UDP
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<u8>,
    },
    /// VLESS + REALITY（+ Vision）。
    VlessReality {
        uuid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        server_name: String,
        public_key: String,
        #[serde(default)]
        short_id: String,
        /// uTLS 指纹，默认 chrome（S1、D58）。
        #[serde(default = "default_fingerprint")]
        fingerprint: String,
        /// 传输：TCP（默认，不写）、gRPC（D116），或 XHTTP（D124，交给 Xray）
        #[serde(default, skip_serializing_if = "Transport::is_tcp")]
        transport: Transport,
        /// VLESS Encryption（D124，交给 Xray）：客户端的 `encryption` 串，没开时不写
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<String>,
        /// REALITY 的 spiderX（D124，只用在交给 Xray 的节点上）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spider_x: Option<String>,
        /// 服务端 ML-DSA-65 签名的公钥（base64url，D124，只用在交给 Xray 的节点上）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mldsa65_verify: Option<String>,
    },
    /// Trojan（D116）：一定带 TLS
    Trojan {
        password: String,
        tls: Tls,
        #[serde(default, skip_serializing_if = "Transport::is_tcp")]
        transport: Transport,
    },
    /// VMess（D43、D116）：只接 AEAD（alterId 为 0，不存）。不带 TLS、`security` 为 none 或 zero 时是明文（D64）
    Vmess {
        uuid: String,
        #[serde(default = "default_vmess_security")]
        security: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<Tls>,
        #[serde(default, skip_serializing_if = "Transport::is_tcp")]
        transport: Transport,
    },
    /// VLESS 带 TLS 或不带（不带时是明文，D64）；带 REALITY 的是 `VlessReality`（D116）
    Vless {
        uuid: String,
        /// 只认 xtls-rprx-vision，只和 TCP 传输、TLS 或 Encryption 一起用
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<Tls>,
        #[serde(default, skip_serializing_if = "Transport::is_tcp")]
        transport: Transport,
        /// VLESS Encryption（D124，交给 Xray）：客户端的 `encryption` 串，没开时不写
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<String>,
    },
    /// Hysteria2：默认开混淆和端口跳跃（S1）。
    Hysteria2 {
        password: String,
        server_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_password: Option<String>,
        /// 端口跳跃的端口段，例如 "20000:40000"（sing-box 的写法）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hop_ports: Option<String>,
        /// 服务器证书（PEM）。自签证书时用它固定，而不是关掉校验。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<String>,
        /// 不校验服务器证书（很多订阅这样给）。只提示，不阻止（和 D64 同一原则）
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        insecure: bool,
    },
    /// TUIC v5（D120）：QUIC，TLS 在 QUIC 里（没有 uTLS）。0-RTT 一律不开（数据能被重放）
    Tuic {
        uuid: String,
        password: String,
        server_name: String,
        /// 空的就是 h3
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alpn: Vec<String>,
        /// cubic、new_reno、bbr
        #[serde(default = "default_tuic_cc")]
        congestion_control: String,
        /// native、quic
        #[serde(default = "default_tuic_relay")]
        udp_relay_mode: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        insecure: bool,
    },
    /// AnyTLS（D120）：TLS 和 Trojan 共用一个对象（uTLS、ECH）
    Anytls { password: String, tls: Tls },
    /// Hysteria v1（D120）：只接 UDP 的；混淆是 xplus 的口令
    Hysteria {
        /// 认证字符串，可以为空
        #[serde(default)]
        auth: String,
        server_name: String,
        /// 空的就是 hysteria
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alpn: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(default = "default_hy_up")]
        up_mbps: u32,
        #[serde(default = "default_hy_down")]
        down_mbps: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hop_ports: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        insecure: bool,
    },
    /// Snell（D120）：版本 4 或 6。v4 有混淆（none、http、tls），v6 有模式（default、unshaped、unsafe-raw；
    /// unsafe-raw 握手以后不加密，按明文算）
    Snell {
        version: u8,
        psk: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    /// WireGuard（通常做内层，§9）。
    Wireguard {
        private_key: String,
        peer_public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pre_shared_key: Option<String>,
        /// 隧道内地址，例如 "10.7.0.2/32"。
        local_address: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u32>,
        /// AmneziaWG 的参数（D137）：有它就是 AmneziaWG 节点，只能在内核里跑、只能做第一跳
        #[serde(default, skip_serializing_if = "Option::is_none")]
        awg: Option<AwgParams>,
    },
    /// Tailscale / Headscale（D83、D86，T1）：sing-box 的 tailscale 端点，用预授权密钥注册成临时节点。
    /// 节点本身没有地址（`addresses` 为空；`host`、`port` 是协调服务器的，只给界面显示）：它连的是协调服务器和 DERP。
    /// 做内层（第二跳及以后）时这些连接都经前一跳出去；做第一跳时只能连 `servers` 里声明的固定地址（白名单）
    Tailscale {
        /// 协调服务器（Headscale，或者 Tailscale 官方的），只用 https://
        control_url: String,
        /// 预授权密钥（可重复用、临时节点）：机密，随配置加密保存，不进视图、状态和日志
        auth_key: String,
        /// 出口节点：tailnet 里的节点名或者 tailnet 地址。放在线路里时必须有（流量经它离开 tailnet）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_node: Option<String>,
        /// 在 tailnet 里的名字；不给就是 "router"（不用设备自己的主机名）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        /// 做第一跳时声明的固定地址：协调服务器、DERP（D83 推荐的用法：自建的 Headscale 带自己的 DERP）
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        servers: Vec<TsServer>,
    },
    /// OpenVPN 客户端（D121）：TLS 模式、tun；引擎里是 `openvpn-client` 端点（三层，和 WireGuard 一样）。
    /// 一行 `remote` 一个节点，`network` 是那一行的 udp 或 tcp。证书、密钥都是内容（PEM），没有路径
    Openvpn {
        /// udp 或 tcp
        network: String,
        /// 同一台服务器的其余入口（`.ovpn` 里同一个主机的其余 `remote`：别的端口、别的协议）。引擎先连节点的
        /// 端口和 `network`，连不上依次换下一个；节点的每个地址都这样试（D121）
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remotes: Vec<OvpnRemote>,
        /// 服务器的 CA（PEM）。和 `peer_fingerprint` 至少有一个
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca: Option<String>,
        /// 服务器证书的 SHA-256 指纹（64 个小写十六进制字符，OpenVPN 2.6 的 `peer-fingerprint`）
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peer_fingerprint: Vec<String>,
        /// 客户端证书和私钥（PEM），成对
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        /// 账号（`auth-user-pass`）：机密，随配置加密保存，不进视图、状态和日志
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        /// `verify-x509-name`：名字和比对方式（name、name-prefix、subject）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_name_type: Option<String>,
        /// `tls-auth`、`tls-crypt`、`tls-crypt-v2`
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_wrap: Option<OvpnWrap>,
        /// 数据通道的算法（`data-ciphers`）；空的用引擎的默认值（AES-256-GCM、AES-128-GCM、CHACHA20-POLY1305）
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        data_ciphers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_ciphers_fallback: Option<String>,
        /// 摘要（`auth`）：只用于非 AEAD 的算法和 tls-auth
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mss_fix: Option<u32>,
        /// 压缩的帧格式（只有不压缩的几种，D121）：`lzo-no`（`comp-lzo no`）、`stub`、`stub-v2`（`compress`
        /// 不带算法或带 stub）。要和服务器一致，不然数据包的格式对不上
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compress: Option<String>,
    },
    /// OpenConnect 客户端（D121）：只接 AnyConnect（ocserv、Cisco）；引擎里是 `openconnect` 端点（三层）。
    /// 节点的 `host` 是服务器的域名（SNI 和证书校验用它），连接发往 `addresses`
    Openconnect {
        /// 账号：机密，随配置加密保存，不进视图、状态和日志
        username: String,
        password: String,
        /// 服务器让选的群组（可选）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<String>,
        /// 证书指纹：`pin-sha256:<base64>` 或 `sha256:<64 个十六进制字符>`；没有时按系统的根证书校验
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<String>,
    },
    /// SOCKS5（D121）：只能放在第 2 跳及以后。不加密（D64 的明文）；UDP 经 UDP ASSOCIATE
    Socks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    /// HTTP 代理（D121）：CONNECT，只有 TCP。只能放在第 2 跳及以后；不带 TLS 时是明文
    Http {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<Tls>,
    },
    /// SSH（D121）：只有 TCP，只能放在第 2 跳及以后。密码和私钥至少有一个；`host_key` 空的时候任何主机密钥都接受
    Ssh {
        user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        /// OpenSSH 格式的私钥（PEM）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key_passphrase: Option<String>,
        /// 固定的主机公钥（authorized_keys 的写法，例如 "ssh-ed25519 AAAA…"）
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        host_key: Vec<String>,
    },
}

/// OpenVPN 服务器的另一个入口（D121）：同一个主机，别的端口或协议
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvpnRemote {
    pub port: u16,
    /// udp 或 tcp
    pub network: String,
}

/// OpenVPN 控制通道的包装（D121）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvpnWrap {
    /// tls-auth、tls-crypt、tls-crypt-v2
    pub mode: String,
    /// 密钥的内容（`-----BEGIN OpenVPN Static key V1-----` 这样的块）
    pub key: String,
    /// tls-auth 的方向（`key-direction`：1 是 client，0 是 server）；没有时双向
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
}

/// Shadowsocks 的插件（D120）。引擎的 `plugin_opts` 由 privd 按这些字段生成，导入的原始参数串不直接用
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SsPlugin {
    /// simple-obfs：`mode` 为 http 或 tls
    Obfs {
        mode: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// v2ray-plugin，只有 WebSocket 模式。`host` 没给时用节点导入时的地址；`certificate` 固定自签证书
    V2ray {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default = "root_path")]
        path: String,
        /// 多路复用：没给时开，和 v2ray-plugin 一样
        #[serde(default = "yes", skip_serializing_if = "is_true")]
        mux: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<String>,
    },
}

impl SsPlugin {
    pub fn kind(&self) -> &'static str {
        match self {
            SsPlugin::Obfs { .. } => "obfs",
            SsPlugin::V2ray { .. } => "v2ray-plugin",
        }
    }
}

/// ShadowTLS v3（D120）。客户端按 SNI 校验握手服务器的证书；握手服务器的证书是自签的时候用 `certificate` 固定
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTls {
    pub password: String,
    pub server_name: String,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

fn default_tuic_cc() -> String {
    "cubic".into()
}
fn default_tuic_relay() -> String {
    "native".into()
}
fn default_hy_up() -> u32 {
    10
}
fn default_hy_down() -> u32 {
    50
}

/// Tailscale 做第一跳时声明的一个服务器（协调服务器或 DERP）：名字、固定的 IPv4 地址、TCP 端口、STUN 的 UDP 端口
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsServer {
    /// 协调服务器地址里的主机名（或者 DERP 的主机名）；引擎按这里的地址解析它，不查 DNS
    pub host: String,
    pub address: std::net::Ipv4Addr,
    #[serde(default = "default_ts_tcp_port")]
    pub tcp_port: u16,
    /// STUN 的 UDP 端口（Headscale 内置的 DERP 是 3478）；不给就不放行 UDP
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_port: Option<u16>,
}

fn default_ts_tcp_port() -> u16 {
    443
}

/// 主机名：字母、数字、连字符和点，每段 1–63 个字符，总长不超过 253（也接受 IPv4 地址的写法）
pub fn host_name_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Tailscale 协调服务器的地址：只收 `https://主机[:端口][/]`（没有用户名、路径和参数）。返回（小写的主机，端口）
pub fn ts_control(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '@', '?', '#', '[']) || rest.len() > 260 {
        return None;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p > 0)?),
        None => (rest, 443),
    };
    let host = host.to_ascii_lowercase();
    host_name_ok(&host).then_some((host, port))
}

fn default_fingerprint() -> String {
    "chrome".into()
}

fn default_vmess_security() -> String {
    "auto".into()
}

fn root_path() -> String {
    "/".into()
}

/// Trojan、VMess、VLESS 共用的 TLS 设置（D116）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls {
    /// SNI。导入时没给就用节点的域名，再没有就用 WebSocket、HTTPUpgrade 的 Host
    pub server_name: String,
    /// 只在导入的配置里有时才写（sing-box 对 WebSocket、HTTPUpgrade 默认 http/1.1，对 gRPC 默认 h2）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    /// uTLS 指纹，默认 chrome（S1）
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    /// 不校验服务器证书。只提示（tls_insecure）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure: bool,
    /// 信任的证书（PEM）：自签证书时固定它，和 Hysteria2 一样
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// ECH（D117）：有它就是开着 ECH
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<Ech>,
    /// 证书哈希（D124，链接的 `pcs`，只用在交给 Xray 的节点上）：叶证书或 CA 证书 DER 的 SHA-256，64 个小写十六进制字符
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_sha256: Vec<String>,
    /// 按这些名字核对证书（D124，链接的 `vcn`，Xray 的 verifyPeerCertByName，只用在交给 Xray 的节点上）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify_names: Vec<String>,
}

impl Tls {
    /// 开着 ECH 时查 HTTPS 记录用的名字：`query_name`，没写用 SNI
    pub fn ech_lookup_name(&self) -> Option<&str> {
        let e = self.ech.as_ref()?;
        Some(e.query_name.as_deref().filter(|q| !q.is_empty()).unwrap_or(&self.server_name))
    }
}

/// ECH 设置（D117）。`config` 是 ECHConfigList，标准 base64。导入时没给配置的先是空的，经隧道查到以后填上，
/// 查不到的节点跳过；存下来的一定不空（检查里再核对一遍：空的配置会让引擎在握手时自己查 DNS）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ech {
    #[serde(default)]
    pub config: String,
    /// 查 HTTPS 记录用的名字，没写用 SNI
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_name: Option<String>,
}

/// 隧道程序认的 uTLS 指纹（mask-tunnel 的 common/tls/utls_client.go 里的 uTLSClientHelloID；空的等于 chrome）
pub const UTLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

/// 能和 ECH 一起用的 uTLS 指纹（D117，2026-12-12 在 mask-tunnel 上实测）。别的指纹和 ECH 一起用时握手失败
/// （malformed outer client hello，或者服务端回 handshake failure）；random 每次随机挑一种，结果不固定
pub const ECH_FINGERPRINTS: &[&str] = &[
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
];

/// 传输（D116）。TCP 是默认，存的时候不写
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    /// WebSocket。`early_data`：早期数据的最大字节数（Xray 写法的路径 `?ed=2048`），经 Sec-WebSocket-Protocol 头发
    Ws {
        #[serde(default = "root_path")]
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        early_data: Option<u32>,
    },
    Grpc {
        #[serde(default)]
        service_name: String,
    },
    Httpupgrade {
        #[serde(default = "root_path")]
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// XHTTP（D124，交给 Xray）。`mode`：auto、packet-up、stream-up、stream-one。`extra`：Xray 的其余客户端选项，
    /// 键是 Xray 的字段名（xPaddingBytes、xmux……），检查里逐个校验
    Xhttp {
        #[serde(default = "root_path")]
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default = "default_xhttp_mode")]
        mode: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        extra: BTreeMap<String, serde_json::Value>,
    },
    /// mKCP（D124，交给 Xray，经 UDP 连服务器）。`masks`：Xray v26.3.27 写法的 finalmask.udp（名字和顺序，外层在前；
    /// 写进 v26.11.9 的配置时倒过来，见 xray::KCP_MASKS）；旧写法的 headerType、seed 导入时换算成它
    Kcp {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        masks: Vec<KcpMask>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tti: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uplink_capacity: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        downlink_capacity: Option<u32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        congestion: bool,
    },
    /// TCP 的 HTTP 头伪装（D124，交给 Xray）：请求的路径、Host 各可以有几个，Xray 每次随机挑一个
    #[serde(rename = "tcp_http")]
    TcpHttp {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        path: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        host: Vec<String>,
    },
}

/// mKCP 的一层伪装（D124）：Xray finalmask 的 `type`；mkcp-aes128gcm、salamander 带口令
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KcpMask {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

fn default_xhttp_mode() -> String {
    "auto".into()
}

impl Transport {
    pub fn is_tcp(&self) -> bool {
        matches!(self, Transport::Tcp)
    }

    /// 界面、提示里的名字
    pub fn kind(&self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Ws { .. } => "ws",
            Transport::Grpc { .. } => "grpc",
            Transport::Httpupgrade { .. } => "httpupgrade",
            Transport::Xhttp { .. } => "xhttp",
            Transport::Kcp { .. } => "kcp",
            Transport::TcpHttp { .. } => "tcp_http",
        }
    }

    /// 交给 Xray 的传输（D124）
    pub fn xray(&self) -> bool {
        matches!(self, Transport::Xhttp { .. } | Transport::Kcp { .. } | Transport::TcpHttp { .. })
    }

    /// WebSocket、HTTPUpgrade 的 Host
    pub fn host(&self) -> Option<&str> {
        match self {
            Transport::Ws { host, .. } | Transport::Httpupgrade { host, .. } | Transport::Xhttp { host, .. } => {
                host.as_deref()
            }
            Transport::TcpHttp { host, .. } => host.first().map(String::as_str),
            _ => None,
        }
    }
}

impl Protocol {
    /// 不带插件、ShadowTLS、UDP over TCP 的 Shadowsocks
    pub fn shadowsocks(method: impl Into<String>, password: impl Into<String>) -> Protocol {
        Protocol::Shadowsocks {
            method: method.into(),
            password: password.into(),
            plugin: None,
            shadow_tls: None,
            udp_over_tcp: None,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Protocol::Shadowsocks { .. } => "shadowsocks",
            Protocol::VlessReality { .. } => "vless-reality",
            Protocol::Trojan { .. } => "trojan",
            Protocol::Vmess { .. } => "vmess",
            Protocol::Vless { .. } => "vless",
            Protocol::Hysteria2 { .. } => "hysteria2",
            Protocol::Tuic { .. } => "tuic",
            Protocol::Anytls { .. } => "anytls",
            Protocol::Hysteria { .. } => "hysteria",
            Protocol::Snell { .. } => "snell",
            Protocol::Wireguard { awg: Some(_), .. } => "amneziawg",
            Protocol::Wireguard { .. } => "wireguard",
            Protocol::Tailscale { .. } => "tailscale",
            Protocol::Openvpn { .. } => "openvpn",
            Protocol::Openconnect { .. } => "openconnect",
            Protocol::Socks { .. } => "socks",
            Protocol::Http { .. } => "http",
            Protocol::Ssh { .. } => "ssh",
        }
    }

    pub fn is_tailscale(&self) -> bool {
        matches!(self, Protocol::Tailscale { .. })
    }

    /// 三层的端点（引擎的 `endpoints`）：线路以它结尾时客户端的连接先在设备上解析成 IP（§8.4"L3 类"，D121）
    pub fn is_l3(&self) -> bool {
        matches!(
            self,
            Protocol::Wireguard { .. }
                | Protocol::Tailscale { .. }
                | Protocol::Openvpn { .. }
                | Protocol::Openconnect { .. }
        )
    }

    /// 只能放在第 2 跳及以后（D121）：SOCKS5、HTTP、SSH
    pub fn inner_only(&self) -> bool {
        matches!(self, Protocol::Socks { .. } | Protocol::Http { .. } | Protocol::Ssh { .. })
    }

    /// 只经 UDP 连自己的服务器（D121）：前面的跳不承载 UDP 时连不上。OpenVPN 有 TCP 的入口时还能连上
    pub fn dials_udp(&self) -> bool {
        match self {
            Protocol::Hysteria2 { .. }
            | Protocol::Hysteria { .. }
            | Protocol::Tuic { .. }
            | Protocol::Wireguard { .. } => true,
            Protocol::Openvpn { network, remotes, .. } => {
                network == "udp" && remotes.iter().all(|r| r.network == "udp")
            }
            _ => self.xray_udp(),
        }
    }

    /// 交给 Xray 的节点（D124）：VLESS、VMess、Trojan 的传输是 XHTTP、mKCP、TCP 的 HTTP 头伪装，或者 VLESS 开了
    /// Encryption，或者 TLS 按证书哈希、指定的名字校验（sing-box 做不到，交给它就校验不了）
    pub fn xray(&self) -> bool {
        match self {
            Protocol::Vless { encryption: Some(_), .. } | Protocol::VlessReality { encryption: Some(_), .. } => true,
            Protocol::Vless { .. }
            | Protocol::VlessReality { .. }
            | Protocol::Vmess { .. }
            | Protocol::Trojan { .. } => {
                self.transport().is_some_and(Transport::xray)
                    || self.tls().is_some_and(|t| !t.cert_sha256.is_empty() || !t.verify_names.is_empty())
            }
            _ => false,
        }
    }

    /// 交给 Xray、经 UDP 连服务器（D124）：mKCP，和 ALPN 只写 h3 的 XHTTP（HTTP/3；带 REALITY 时一律 HTTP/2）
    pub fn xray_udp(&self) -> bool {
        match self.transport() {
            Some(Transport::Kcp { .. }) => true,
            Some(Transport::Xhttp { .. }) => self.tls().is_some_and(|t| t.alpn == ["h3"]),
            _ => false,
        }
    }

    /// 一个节点在一条线路的一跳上只生成一个出站（D86、D121）：Tailscale 没有自己的地址；OpenVPN、OpenConnect
    /// 的端点在引擎启动时就连上服务器，每个出站都是一个会话，节点的多个地址写进同一个端点
    pub fn single_session(&self) -> bool {
        matches!(self, Protocol::Tailscale { .. } | Protocol::Openvpn { .. } | Protocol::Openconnect { .. })
    }

    /// 连接时保持一个会话的 VPN（D121）：OpenVPN、OpenConnect
    pub fn is_vpn(&self) -> bool {
        matches!(self, Protocol::Openvpn { .. } | Protocol::Openconnect { .. })
    }

    /// 能不能承载 UDP（§8.5）。Trojan 的 UDP、VMess 的 UDP、VLESS 的 XUDP、AnyTLS、Snell 的 UDP 都经那条 TCP 连接。
    /// Shadowsocks + ShadowTLS 只有 TCP：不开 UDP over TCP 时不承载 UDP（D120）
    pub fn carries_udp(&self) -> bool {
        match self {
            Protocol::Shadowsocks { shadow_tls, udp_over_tcp, .. } => shadow_tls.is_none() || udp_over_tcp.is_some(),
            Protocol::VlessReality { .. }
            | Protocol::Trojan { .. }
            | Protocol::Vmess { .. }
            | Protocol::Vless { .. }
            | Protocol::Hysteria2 { .. }
            | Protocol::Tuic { .. }
            | Protocol::Anytls { .. }
            | Protocol::Hysteria { .. }
            | Protocol::Snell { .. }
            | Protocol::Wireguard { .. }
            | Protocol::Tailscale { .. }
            | Protocol::Openvpn { .. }
            | Protocol::Openconnect { .. }
            | Protocol::Socks { .. } => true,
            // CONNECT 和 SSH 的 direct-tcpip 只有 TCP（D121）
            Protocol::Http { .. } | Protocol::Ssh { .. } => false,
        }
    }

    /// 这一跳本身加不加密（D64、D116、D120）：不带 TLS 的 VLESS，`security` 为 none 或 zero 又不带 TLS 的 VMess，
    /// 模式为 unsafe-raw 的 Snell v6 是明文
    pub fn encrypted(&self) -> bool {
        match self {
            // 开了 Encryption 的 VLESS 不带 TLS 也加密（D124）
            Protocol::Vless { tls, encryption, .. } => tls.is_some() || encryption.is_some(),
            Protocol::Vmess { tls, security, .. } => tls.is_some() || !matches!(security.as_str(), "none" | "zero"),
            Protocol::Snell { mode, .. } => mode.as_deref() != Some("unsafe-raw"),
            Protocol::Http { tls, .. } => tls.is_some(),
            Protocol::Socks { .. } => false,
            Protocol::Shadowsocks { .. }
            | Protocol::VlessReality { .. }
            | Protocol::Trojan { .. }
            | Protocol::Hysteria2 { .. }
            | Protocol::Tuic { .. }
            | Protocol::Anytls { .. }
            | Protocol::Hysteria { .. }
            | Protocol::Wireguard { .. }
            | Protocol::Tailscale { .. }
            | Protocol::Openvpn { .. }
            | Protocol::Openconnect { .. }
            | Protocol::Ssh { .. } => true,
        }
    }

    /// TLS 设置（Trojan、VMess、VLESS、AnyTLS）。TUIC、Hysteria 的 TLS 在 QUIC 里，字段各自存着，不算在这里
    pub fn tls(&self) -> Option<&Tls> {
        match self {
            Protocol::Trojan { tls, .. } | Protocol::Anytls { tls, .. } => Some(tls),
            Protocol::Vmess { tls, .. } | Protocol::Vless { tls, .. } | Protocol::Http { tls, .. } => tls.as_ref(),
            Protocol::Shadowsocks { .. }
            | Protocol::VlessReality { .. }
            | Protocol::Hysteria2 { .. }
            | Protocol::Tuic { .. }
            | Protocol::Hysteria { .. }
            | Protocol::Snell { .. }
            | Protocol::Wireguard { .. }
            | Protocol::Tailscale { .. }
            | Protocol::Openvpn { .. }
            | Protocol::Openconnect { .. }
            | Protocol::Socks { .. }
            | Protocol::Ssh { .. } => None,
        }
    }

    /// 可改的 TLS（导入时整理用）
    pub fn tls_mut(&mut self) -> Option<&mut Tls> {
        match self {
            Protocol::Trojan { tls, .. } | Protocol::Anytls { tls, .. } => Some(tls),
            Protocol::Vmess { tls, .. } | Protocol::Vless { tls, .. } | Protocol::Http { tls, .. } => tls.as_mut(),
            _ => None,
        }
    }

    /// 传输（Trojan、VMess、VLESS、VLESS + REALITY）
    pub fn transport(&self) -> Option<&Transport> {
        match self {
            Protocol::VlessReality { transport, .. }
            | Protocol::Trojan { transport, .. }
            | Protocol::Vmess { transport, .. }
            | Protocol::Vless { transport, .. } => Some(transport),
            Protocol::Shadowsocks { .. }
            | Protocol::Hysteria2 { .. }
            | Protocol::Tuic { .. }
            | Protocol::Anytls { .. }
            | Protocol::Hysteria { .. }
            | Protocol::Snell { .. }
            | Protocol::Wireguard { .. }
            | Protocol::Tailscale { .. }
            | Protocol::Openvpn { .. }
            | Protocol::Openconnect { .. }
            | Protocol::Socks { .. }
            | Protocol::Http { .. }
            | Protocol::Ssh { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    Manual,
    Failover,
    Latency,
    Rotate,
}

/// 群组：一组可以互相替代的节点（§11.4）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
    pub policy: Policy,
    /// 手动策略下用户固定用的节点（界面上"选这个节点"，§12.3 的 group_select）。
    /// 没有就用第一个成员。只有手动策略能有它，而且必须是成员。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    /// 只用实测从这些国家出去的节点（D127，§11.6"按国家挑节点"）：ISO 3166-1 的两个大写字母。只对自动选择的群组
    /// （不是手动）生效，手动群组留着它，回到自动选择时接着生效。空的是不限
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_countries: Vec<String>,
}

impl Group {
    /// 生成配置时按国家挑成员（D127）：自动选择、设了国家的群组返回这些国家
    pub fn country_filter(&self) -> Option<&[String]> {
        (self.policy != Policy::Manual && !self.exit_countries.is_empty()).then_some(self.exit_countries.as_slice())
    }

    /// 节点在这个群组里算不算（D127）：没有国家限制时都算；有时只算实测国家（`countries`：节点 id → 国家）在里面的
    pub fn country_ok(&self, node: &str, countries: &std::collections::BTreeMap<String, String>) -> bool {
        self.country_filter().is_none_or(|set| countries.get(node).is_some_and(|c| set.contains(c)))
    }
}

/// 线路（D51，原"出口链"）：每一跳是一个群组。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub id: String,
    pub name: String,
    pub hops: Vec<String>,
    /// "tor" 等特殊出口，v0.1 不支持。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Global,
    PerSegment,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitMode {
    pub mode: Mode,
    /// 全局模式下所有网段走的线路。
    pub active: String,
}

/// 网段（§6.7）：网桥 segN，10.88.N.0/24。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub id: String,
    /// N：网桥名 segN、地址 10.88.N.1/24。
    pub index: u8,
    pub name: String,
    /// 按网段模式下绑定的线路。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// 能不能打开管理界面（D59）。
    #[serde(default)]
    pub mgmt: bool,
}

impl Segment {
    pub fn bridge(&self) -> String {
        format!("seg{}", self.index)
    }
    pub fn gateway_v4(&self) -> String {
        format!("10.88.{}.1", self.index)
    }
    pub fn cidr_v4(&self) -> String {
        format!("10.88.{}.0/24", self.index)
    }
}

impl Model {
    /// 一份空的配置：没有节点、群组、线路、网段，其余字段取默认值。用来拼出第一份配置（D76）
    /// 或者单独校验一个节点。
    pub fn skeleton(uplinks: Vec<String>) -> Model {
        Model {
            nodes: vec![],
            groups: vec![],
            chains: vec![],
            exit_mode: ExitMode { mode: Mode::Global, active: String::new() },
            segments: vec![],
            system_chain: String::new(),
            ula_prefix: None,
            uplinks,
            remote_dns: default_remote_dns(),
            probe_url: default_probe_url(),
            echo_url: None,
            subscriptions: vec![],
            uplink_macs: BTreeMap::new(),
            uplink_addr: BTreeMap::new(),
            wifi_networks: Vec::new(),
            lockdown: false,
            split_rules: vec![],
            auto_update: AutoUpdate::default(),
            devices: vec![],
        }
    }

    /// 拉黑了的设备的 MAC（D131）
    pub fn blocked_macs(&self) -> impl Iterator<Item = &str> {
        self.devices.iter().filter(|d| d.blocked).map(|d| d.mac.as_str())
    }

    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }
    pub fn group(&self, id: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }
    pub fn chain(&self, id: &str) -> Option<&Chain> {
        self.chains.iter().find(|c| c.id == id)
    }

    /// 某个网段当前走的线路。
    pub fn segment_chain<'a>(&'a self, seg: &'a Segment) -> &'a str {
        match self.exit_mode.mode {
            Mode::Global => &self.exit_mode.active,
            Mode::PerSegment => seg.chain.as_deref().unwrap_or(&self.exit_mode.active),
        }
    }

    /// 本机流量走的线路（§8.2）：全局模式下就是当前线路，按网段模式下是 system_chain。"系统线路是哪条"只由这里决定：
    /// 配置生成、白名单、拉订阅、给界面的视图、删线路时的检查都用它
    pub fn system_line(&self) -> &str {
        match self.exit_mode.mode {
            Mode::Global => &self.exit_mode.active,
            Mode::PerSegment => &self.system_chain,
        }
    }

    /// 当前生效的线路：各网段用到的，加上系统线路（§7.2"白名单的范围"）。按 id 排序、去重。
    pub fn active_chains(&self) -> Vec<&Chain> {
        let mut ids: Vec<&str> = self.segments.iter().map(|s| self.segment_chain(s)).collect();
        ids.push(self.system_line());
        ids.sort();
        ids.dedup();
        ids.into_iter().filter_map(|id| self.chain(id)).collect()
    }

    /// 分流规则用到的线路（D99），按规则的顺序、去重
    pub fn split_chains(&self) -> Vec<&str> {
        let mut v: Vec<&str> = Vec::new();
        for r in &self.split_rules {
            if !v.contains(&r.chain.as_str()) {
                v.push(&r.chain);
            }
        }
        v
    }

    /// 指定了线路的设备（D148）
    pub fn device_lines(&self) -> impl Iterator<Item = (&str, &DeviceLine)> {
        self.devices.iter().filter_map(|d| d.line.as_ref().map(|l| (d.mac.as_str(), l)))
    }

    /// 分流规则、指定给设备的线路（D99、D148），先规则后设备、去重。它们不是当前生效的线路时，断了只影响
    /// 命中规则的网站、这几台设备
    pub fn side_chains(&self) -> Vec<&str> {
        let mut v = self.split_chains();
        for (_, l) in self.device_lines() {
            if !v.contains(&l.chain.as_str()) {
                v.push(&l.chain);
            }
        }
        v
    }

    /// 引擎里会用到的线路：当前生效的（active_chains），加上分流规则、指定给设备的（side_chains）。按 id 排序、去重。
    /// 白名单按它算（§8.3、§8.6）；"出了问题算断网保护"只看 active_chains
    pub fn routed_chains(&self) -> Vec<&Chain> {
        let mut ids: Vec<&str> = self.active_chains().iter().map(|c| c.id.as_str()).collect();
        ids.extend(self.side_chains());
        ids.sort();
        ids.dedup();
        ids.into_iter().filter_map(|id| self.chain(id)).collect()
    }

    /// ULA 前缀里某个网段的 /64，例如 "fdaa:bbbb:cccc:1::/64" 和网关 "fdaa:bbbb:cccc:1::1"。
    pub fn segment_v6(&self, seg: &Segment) -> Option<(String, String)> {
        let prefix = self.ula_prefix.as_deref()?;
        let (addr, _) = prefix.split_once('/')?;
        let addr: std::net::Ipv6Addr = addr.parse().ok()?;
        let s = addr.segments();
        let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], seg.index as u16, 0, 0, 0, 0);
        let gw = std::net::Ipv6Addr::new(s[0], s[1], s[2], seg.index as u16, 0, 0, 0, 1);
        Some((format!("{net}/64"), gw.to_string()))
    }
}

/// 本地管理、单播的随机 MAC（§6.2）：第一个字节的低两位是 10。
pub fn random_mac() -> String {
    let mut b = [0u8; 6];
    crate::rand_bytes(&mut b);
    b[0] = (b[0] & 0xfc) | 0x02;
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// 合法的上联 MAC：6 个十六进制字节、本地管理、单播。
pub fn valid_uplink_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
        && u8::from_str_radix(parts[0], 16).is_ok_and(|b| b & 0x03 == 0x02)
}

/// 客户端设备的 MAC（D131）：小写、冒号分隔、单播（组播位为 0），不是全 0
pub fn valid_client_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
        && u8::from_str_radix(parts[0], 16).is_ok_and(|b| b & 0x01 == 0)
        && mac != "00:00:00:00:00:00"
}

/// 按 RFC 4193 随机生成的 ULA /48（§6.1）。
pub fn random_ula() -> String {
    let mut b = [0u8; 5];
    crate::rand_bytes(&mut b);
    format!("fd{:02x}:{:02x}{:02x}:{:02x}{:02x}::/48", b[0], b[1], b[2], b[3], b[4])
}

impl Model {
    pub fn uplink_mode(&self, dev: &str) -> &UplinkAddr {
        self.uplink_addr.get(dev).unwrap_or(&UplinkAddr::Dhcp)
    }

    /// 拨号的上联口（物理网卡名）。
    pub fn pppoe_devs(&self) -> Vec<&str> {
        self.uplinks
            .iter()
            .filter(|d| matches!(self.uplink_mode(d), UplinkAddr::Pppoe { .. }))
            .map(String::as_str)
            .collect()
    }
}

/// 拨号产生的三层网卡名：ppp-<物理网卡>。IP 包从它出去，再由内核封装成 PPPoE 帧从物理网卡发出。
pub fn ppp_ifname(dev: &str) -> String {
    format!("ppp-{dev}")
}

/// 解析手动地址："a.b.c.d/len" 和网关，返回（地址，前缀长度，网关）；不合法返回 None。
/// 要求：前缀 8–30，地址和网关是同一网段里两个不同的主机地址，不是网络号或广播地址。
pub fn parse_static(address: &str, gateway: &str) -> Option<(std::net::Ipv4Addr, u8, std::net::Ipv4Addr)> {
    let (a, l) = address.split_once('/')?;
    let (a, l, g): (std::net::Ipv4Addr, u8, std::net::Ipv4Addr) =
        (a.parse().ok()?, l.parse().ok()?, gateway.parse().ok()?);
    if !(8..=30).contains(&l) {
        return None;
    }
    let mask = u32::MAX << (32 - l);
    let (ai, gi) = (u32::from(a), u32::from(g));
    let host_ok = |x: u32| x & !mask != 0 && x & !mask != !mask;
    (ai & mask == gi & mask && ai != gi && host_ok(ai) && host_ok(gi) && !a.is_loopback() && !a.is_multicast())
        .then_some((a, l, g))
}
