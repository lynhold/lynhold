//! 从数据模型生成 sing-box 配置（DESIGN.md §8）。
//!
//! 标签规则（§8.2）：
//! - 节点出站：`<线路>.h<跳>.<节点>`；节点有多个可用地址时再加 `.<序号>`
//! - 每一跳的群组：`<线路>.h<跳>`；线路的出口就是最后一跳的群组
//! - 每个网段一个选择器 `seg<N>`，成员是所有线路；本机流量用选择器 `system`
//!
//! 安全性质（由 tests/properties.rs 检查）：
//! - 不生成任何直连出站（direct）
//! - 每个会发包的 DNS 服务器都有 detour（经某条线路，或者 Tailscale 端点的前一跳）。不发包的只有两种：FakeIP，
//!   和 Tailscale 第一跳自己解析协调服务器、DERP 用的 hosts 服务器（只有声明的固定地址）。没有前一跳、
//!   又没声明固定地址的 Tailscale 节点，生成器自己拒绝（ts_resolver），不靠配置检查
//! - 路由规则最后一条是拒绝
//! - 第一跳出站连的地址，正好是 guard 白名单里的地址

use crate::check::{check, has_errors, Issue, Level};
use crate::model::{device_addr_v4, device_addr_v6, Chain, Group, Model, Node, Policy, Protocol, SsPlugin, Tls, Transport};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TUN_NAME: &str = "tun-out";
pub const TUN_V4: &str = "172.19.0.1/30";
pub const TUN_V6: &str = "fdfe:dcba:9876::1/126";
pub const TUN_LOCAL_V4: &str = "172.19.0.1/32";
/// TUN 对面的地址：guard 把指定了线路的设备的 DNS 送到这里，引擎在 tun-in 上接管（D148，guard.nft 的
/// DEVICE_DNS4、DEVICE_DNS6）
pub const TUN_DNS_V4: &str = "172.19.0.2/32";
pub const TUN_DNS_V6: &str = "fdfe:dcba:9876::2/128";
pub const TUN_LOCAL_V6: &str = "fdfe:dcba:9876::1/128";
pub const FAKEIP_V4: &str = "198.18.0.0/15";
/// 引擎给 FakeIP 应答的 TTL（秒，D114）
pub const FAKEIP_TTL: u32 = 1;
pub const FAKEIP_V6: &str = "fc00::/18";
pub const CLASH_API: &str = "127.0.0.1:9090";
/// 引擎的 DNS 监听端口。不用 53，引擎就不需要 CAP_NET_BIND_SERVICE；
/// 客户端和本机发往 53 的查询由 guard 重定向过来（guard/guard.nft，D72）。
pub const DNS_PORT: u16 = 1053;
/// 控制面 SOCKS 入站的起始端口和用户名（§8.1）。端口在 32768 以下、Linux 的临时端口段（32768–60999）之外，
/// 本机别的连接不会先占上（D124）；最多 CTL_PORT_COUNT 个（24000–24999），超出是检查错误 `chain_too_many`
pub const CTL_PORT_BASE: u16 = 24000;
pub const CTL_PORT_COUNT: usize = 1000;
pub const CTL_USER: &str = "privd";

/// 一个控制面 SOCKS 入站：privd 和 privparse 经它按指定的路发出本机流量（§8.1），
/// privd 也用它逐个网段做健康检查和出口 IP 校验。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlInbound {
    /// 入站标签 `ctl-<名字>`
    pub tag: String,
    pub port: u16,
    /// 交给哪个出站：网段选择器、system，或者某条线路
    pub target: String,
    /// true：这是某条线路的入站，或者测节点出口的入站（PROBE_SELECTOR、PROBE_L3_SELECTOR），privparse 可以用
    /// （guard 的 ctl_socks 集合）。哪条线路的看 `target`，不看这个
    pub per_line: bool,
}

/// 依次是每个网段的选择器、system、每条线路，最后是测节点出口的两个（PROBE_SELECTOR、PROBE_L3_SELECTOR，
/// 有线路时才有）。端口从 CTL_PORT_BASE 起按顺序分配。
pub fn control_inbounds(m: &Model) -> Vec<ControlInbound> {
    let mut v = Vec::new();
    let mut push = |name: String, target: String, per_line: bool| {
        let port = CTL_PORT_BASE + v.len() as u16;
        v.push(ControlInbound { tag: format!("ctl-{name}"), port, target, per_line });
    };
    for s in &m.segments {
        push(segment_selector(s.index), segment_selector(s.index), false);
    }
    push(SYSTEM_SELECTOR.into(), SYSTEM_SELECTOR.into(), false);
    for c in &m.chains {
        push(c.id.clone(), line_tag(m, &c.id), true);
    }
    // 测节点出口（D127）：privd、privparse 经它们取出口 IP。和每条线路的入站一样，只通往白名单里本来就有的入口
    if !m.chains.is_empty() {
        push(PROBE_SELECTOR.into(), PROBE_SELECTOR.into(), true);
        push(PROBE_L3_SELECTOR.into(), PROBE_L3_SELECTOR.into(), true);
    }
    v
}

/// "http://host:port/path" -> (host, port, path)
pub fn parse_http_url(u: &str) -> Option<(String, u16, String)> {
    let rest = u.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, p) = h.split_once(']')?;
        (h.to_string(), p.strip_prefix(':').map_or(Some(80), |p| p.parse().ok())?)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (hostport.to_string(), 80),
        }
    };
    let ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b));
    (ok && port > 0).then_some((host, port, path))
}

/// 设备上引擎日志的级别（§1.1 原则 6、§11.1）：`fatal`，sing-box 自己的日志只剩下让它退出的那种错误。
/// warn、error 级别有客户端的访问目标和查询的名字：连不上第一跳时每个连接一行
/// "open connection to <目的地> using outbound/…"，三层线路在设备上解析失败时 "lookup failed for <名字>"
/// （docs/sim-findings.md 发现 37）。引擎起不来的原因（"start service: …"）是 sing-box 的主程序另外打出来的，
/// 和这个级别无关，照样在引擎的日志里。
pub const ENGINE_LOG_LEVEL: &str = "fatal";

/// 排查用的诊断模式（privd 的 `--engine-log-level`）能选的级别。`fatal` 以外的都更详细，会把访问目标和名字写进
/// 引擎的日志（内存盘里，锁定和紧急清除时删掉）
pub const ENGINE_LOG_LEVELS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "fatal"];

/// 运行时参数：不属于用户配置，由 privd 在设备上决定。
#[derive(Debug, Clone)]
pub struct Options {
    /// Clash API 的密钥，privd 每次启动随机生成。
    pub clash_secret: String,
    /// 控制面 SOCKS 入站的口令（§8.1），privd 每次启动随机生成。为空时不生成这些入站。
    pub ctl_password: String,
    /// 设备内核有没有 IPv6（没有时不生成任何 IPv6 地址）。
    pub ipv6: bool,
    pub tun_mtu: u32,
    /// 引擎日志的级别：设备上是 ENGINE_LOG_LEVEL，只有诊断模式才是 ENGINE_LOG_LEVELS 里别的
    pub log_level: &'static str,
    /// 上联此刻的地址族（D115，§6.10）：第一跳用节点的哪个地址
    pub family: Family,
    /// Xray 入站的用户名、口令和回环入站的 UUID 由它算出（D124），privd 每次启动随机生成
    pub xray_secret: String,
    /// 节点 id → 实测出口所属的国家（D127，最近一次测通时的出口 IP 按离线库查）。设了 `exit_countries` 的
    /// 群组只用国家在里面的成员，没有的不算
    pub countries: BTreeMap<String, String>,
    /// 设备的内核能建哪种 WireGuard 接口（D137）：决定哪些节点在内核里跑（kwg::plan）
    pub kernel: crate::kwg::Caps,
}

/// NAT64 的前缀（RFC 6052）：长度只有 32、40、48、56、64、96 六种，第 64–71 位（u 字节）是 0。
/// 交给 privboot 时写成 `前缀/长度`，读回来时照样检查
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Nat64 {
    prefix: Ipv6Addr,
    len: u8,
}

impl Nat64 {
    pub const LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];

    /// 长度不是那六种、u 字节不是 0 时没有。前缀长度以后的位清零
    pub fn new(prefix: Ipv6Addr, len: u8) -> Option<Nat64> {
        if !Self::LENGTHS.contains(&len) {
            return None;
        }
        let mask = u128::MAX << (128 - len as u32);
        let prefix = Ipv6Addr::from(u128::from(prefix) & mask);
        (prefix.octets()[8] == 0).then_some(Nat64 { prefix, len })
    }

    pub fn prefix(&self) -> Ipv6Addr {
        self.prefix
    }

    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// IPv4 地址按这个前缀换算成的 IPv6 地址（RFC 6052 §2.2：跳过 u 字节，后缀是 0）
    pub fn synth(&self, v4: Ipv4Addr) -> Ipv6Addr {
        let mut b = self.prefix.octets();
        let mut pos = self.len as usize / 8;
        for x in v4.octets() {
            if pos == 8 {
                pos += 1;
            }
            b[pos] = x;
            pos += 1;
        }
        Ipv6Addr::from(b)
    }

    /// 在这个前缀里的地址（DNS64 合成的）换回 IPv4 地址
    pub fn extract(&self, a: Ipv6Addr) -> Option<Ipv4Addr> {
        let mask = u128::MAX << (128 - self.len as u32);
        if u128::from(a) & mask != u128::from(self.prefix) {
            return None;
        }
        let o = a.octets();
        let mut v = [0u8; 4];
        let mut pos = self.len as usize / 8;
        for x in &mut v {
            if pos == 8 {
                pos += 1;
            }
            *x = o[pos];
            pos += 1;
        }
        Some(Ipv4Addr::from(v))
    }
}

impl std::fmt::Display for Nat64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.prefix, self.len)
    }
}

impl From<Nat64> for String {
    fn from(p: Nat64) -> String {
        p.to_string()
    }
}

impl TryFrom<String> for Nat64 {
    /// 只在读 privboot 的请求时用（privd 自己写的），不给界面看
    type Error = &'static str;
    fn try_from(s: String) -> Result<Nat64, &'static str> {
        const BAD: &str = "bad NAT64 prefix";
        let (a, l) = s.split_once('/').ok_or(BAD)?;
        let p = Nat64::new(a.parse().map_err(|_| BAD)?, l.parse().map_err(|_| BAD)?).ok_or(BAD)?;
        // 主机位不是 0 的不认（new 会清零，这里要原样）
        if p.prefix.to_string() == a {
            Ok(p)
        } else {
            Err(BAD)
        }
    }
}

/// 上联此刻的地址族（D115，§6.10）。V4：上联有 IPv4 地址（平时，也是没有上联时的默认）；V6：只有 IPv6，
/// 知道 NAT64 前缀时带着它
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    #[default]
    V4,
    V6 {
        nat64: Option<Nat64>,
    },
}

impl Default for Options {
    fn default() -> Self {
        Options {
            clash_secret: String::new(),
            ctl_password: String::new(),
            ipv6: true,
            tun_mtu: 1400,
            log_level: ENGINE_LOG_LEVEL,
            family: Family::V4,
            xray_secret: String::new(),
            countries: BTreeMap::new(),
            kernel: crate::kwg::Caps::default(),
        }
    }
}

pub fn node_tag(chain: &str, hop: usize, node: &str, idx: Option<usize>) -> String {
    match idx {
        Some(i) => format!("{chain}.h{hop}.{node}.{i}"),
        None => format!("{chain}.h{hop}.{node}"),
    }
}

pub fn hop_tag(chain: &str, hop: usize) -> String {
    format!("{chain}.h{hop}")
}

/// 线路的出口标签（最后一跳的群组）。
pub fn line_tag(m: &Model, chain: &str) -> String {
    let n = m.chain(chain).map_or(0, |c| c.hops.len());
    hop_tag(chain, n)
}

pub fn segment_selector(index: u8) -> String {
    format!("seg{index}")
}

pub const SYSTEM_SELECTOR: &str = "system";

/// 测每个节点出口的选择器（D127，§11.6"出口所属国家的做法"）：代理类的节点在 PROBE_SELECTOR，三层的节点
/// （WireGuard、Tailscale、OpenVPN、OpenConnect）在 PROBE_L3_SELECTOR（经它的域名连接先经它解析）。
/// 成员见 probe_outbounds，privd 测哪个见 probe_members。
/// 线路的 id 不能是这两个（check 的 id_invalid）：控制面入站 `ctl-<名字>` 会重名
pub const PROBE_SELECTOR: &str = "probe";
pub const PROBE_L3_SELECTOR: &str = "probe-l3";

/// 测出口的一个成员：节点、它的出站标签、在哪个探测选择器里
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeMember {
    pub node: String,
    pub tag: String,
    pub selector: &'static str,
}

/// privd 测的节点和经哪个出站测：引擎会用到的线路（routed_chains）上每个节点的一个出站（第一个地址）。同一个节点
/// 在好几处时取跳数最小的一处（前面经过的跳越少，越少因为前面的跳不通而测不通），跳数一样时取先出现的（线路按
/// id 排）。没用在这些线路上的节点不测。`fam` 是引擎这次启动用的地址族
pub fn probe_members(m: &Model, fam: Family) -> Vec<ProbeMember> {
    probe_places(m, m.routed_chains(), fam, true)
}

/// 探测选择器的成员：每条线路每一跳上每个节点的一个出站（第一个地址），按跳的先后、同一跳按线路在模型里的先后。
/// 不只是引擎会用到的线路：全局模式下切换线路不重启引擎（§8.3），引擎里的选择器要能选上切换以后 probe_members
/// 给的出站。没用到的线路上的出站 privd 不选（入口不在白名单里，连不出去）
pub fn probe_outbounds(m: &Model, fam: Family) -> Vec<ProbeMember> {
    probe_places(m, m.chains.iter().collect(), fam, false)
}

/// `chains` 上节点的出站。`once`：每个节点只取一处（跳数最小的）；否则每处都取
fn probe_places(m: &Model, chains: Vec<&Chain>, fam: Family, once: bool) -> Vec<ProbeMember> {
    let mut seen = std::collections::HashSet::new();
    let mut v = Vec::new();
    let depth = chains.iter().map(|c| c.hops.len()).max().unwrap_or(0);
    for hop in 1..=depth {
        for c in chains.iter().filter(|c| c.hops.len() >= hop) {
            let Some(g) = m.group(&c.hops[hop - 1]) else { continue };
            for n in g.members.iter().filter_map(|id| m.node(id)) {
                if once && seen.contains(n.id.as_str()) {
                    continue;
                }
                let Some(tag) = member_tags(&c.id, hop, n, fam).into_iter().next() else { continue };
                seen.insert(n.id.as_str());
                let selector = if n.protocol.is_l3() { PROBE_L3_SELECTOR } else { PROBE_SELECTOR };
                v.push(ProbeMember { node: n.id.clone(), tag, selector });
            }
        }
    }
    v
}

/// 节点在第 hop 跳（从 1 开始）可用的地址。后续跳经前一跳的服务器连接，能不能用 IPv6 取决于那台服务器，
/// 和设备本身有没有 IPv6 无关（§11.2），全部都用。第一跳按上联的地址族（D6、D115，§6.10）：有 IPv4 时只用
/// IPv4 地址；只有 IPv6 时用 IPv6 地址，没有就把 IPv4 地址按 NAT64 前缀换算。一个都用不了时留着节点的全部地址：
/// 引擎连它马上失败（没有这一族的路由，1150 号规则），一个包都发不出去，状态里给出原因
pub fn usable_addresses(n: &Node, hop: usize, fam: Family) -> Vec<IpAddr> {
    if hop > 1 {
        return n.addresses.clone();
    }
    let pick: Vec<IpAddr> = match fam {
        Family::V4 => n.addresses.iter().copied().filter(IpAddr::is_ipv4).collect(),
        Family::V6 { nat64 } => {
            let v6: Vec<IpAddr> = n.addresses.iter().copied().filter(IpAddr::is_ipv6).collect();
            match nat64 {
                Some(p) if v6.is_empty() => n
                    .addresses
                    .iter()
                    .filter_map(|a| match a {
                        IpAddr::V4(x) => Some(IpAddr::V6(p.synth(*x))),
                        IpAddr::V6(_) => None,
                    })
                    .collect(),
                _ => v6,
            }
        }
    };
    if pick.is_empty() {
        n.addresses.clone()
    } else {
        pick
    }
}

/// 引擎连这个节点会用到的地址（白名单和配置用同一个）：OpenConnect 只连第一个可用地址（一个会话，引擎的
/// `server` 只有一个，D121）；OpenVPN 的全部地址写进同一个端点的 `servers`；其余节点每个地址一个出站
pub fn dial_addresses(n: &Node, hop: usize, fam: Family) -> Vec<IpAddr> {
    let mut v = usable_addresses(n, hop, fam);
    if matches!(n.protocol, Protocol::Openconnect { .. }) {
        v.truncate(1);
    }
    v
}

/// OpenVPN 的服务器入口：节点的端口和协议在前，其余入口（`remotes`）在后；每个入口依次试节点的每个地址
/// （和 OpenVPN 对一个主机名的多个地址的做法相同）
pub fn ovpn_entries(n: &Node) -> Vec<(u16, &str)> {
    let Protocol::Openvpn { network, remotes, .. } = &n.protocol else { return vec![] };
    let mut v = vec![(n.port, network.as_str())];
    for r in remotes {
        if !v.contains(&(r.port, r.network.as_str())) {
            v.push((r.port, r.network.as_str()));
        }
    }
    v
}

/// 有好几个入口时每个入口的握手最多等多久（D123）。引擎默认 60 秒（OpenVPN 的 hand-window）：UDP 的入口被过滤、
/// 没有回应时要等满它才换下一个，切换线路的健康检查（28 秒）等不到
pub const OVPN_MULTI_HANDSHAKE_WINDOW: &str = "15s";

/// 有不止一个（地址, 入口）时改写成引擎的 `servers` 列表（D121）：一个端点、一个会话，连不上时引擎换下一个；
/// 每个入口的握手最多等 15 秒（D123）
fn openvpn_servers(v: &mut Value, n: &Node, addrs: &[IpAddr]) {
    let list: Vec<Value> = ovpn_entries(n)
        .into_iter()
        .flat_map(|(port, net)| {
            addrs.iter().map(move |a| json!({ "server": a.to_string(), "server_port": port, "network": net }))
        })
        .collect();
    if list.len() > 1 {
        if let Some(o) = v.as_object_mut() {
            o.remove("server");
            o.remove("server_port");
            o.insert("servers".into(), json!(list));
            o.insert("handshake_window".into(), json!(OVPN_MULTI_HANDSHAKE_WINDOW));
        }
    }
}

/// 第一跳上这个节点此刻真的用得上（`usable_addresses` 不是退回去的全部地址）
pub fn entry_usable(n: &Node, fam: Family) -> bool {
    match fam {
        Family::V4 => n.addresses.iter().any(IpAddr::is_ipv4),
        Family::V6 { nat64 } => n.addresses.iter().any(|a| a.is_ipv6() || nat64.is_some()),
    }
}

/// Tailscale 端点的状态目录（相对于引擎的工作目录，在 run 目录的内存盘里，D86）：随协调服务器和预授权密钥变，
/// 换了它们就是新的节点，旧目录由 privd 删掉（daemon/mod.rs 的 tidy_ts_state）
pub fn ts_state_dir(p: &Protocol) -> Option<String> {
    let Protocol::Tailscale { control_url, auth_key, .. } = p else { return None };
    let d = ring::digest::digest(&ring::digest::SHA256, format!("{control_url}\n{auth_key}").as_bytes());
    let hex: String = d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("{TS_STATE_PREFIX}{hex}"))
}

/// 线路的最后一跳里有没有三层的端点（WireGuard、Tailscale、OpenVPN、OpenConnect）：经它的客户端连接要先在设备上
/// 解析（经这条线路）
pub fn ends_in_l3(m: &Model, chain: &str) -> bool {
    m.chain(chain)
        .and_then(|c| c.hops.last())
        .and_then(|g| m.group(g))
        .is_some_and(|g| g.members.iter().filter_map(|n| m.node(n)).any(|n| n.protocol.is_l3()))
}

/// 这条线路有没有一跳用到 OpenVPN、OpenConnect 节点（D122）。它们的端点在引擎启动时就连服务器；不在用的线路的
/// 第一跳不在白名单里，连不上、在退避（最长 60 秒），切换到这样的线路时要重启引擎，让它马上重连
pub fn chain_uses_vpn(m: &Model, chain: &str) -> bool {
    m.chain(chain)
        .into_iter()
        .flat_map(|c| &c.hops)
        .filter_map(|g| m.group(g))
        .flat_map(|g| &g.members)
        .any(|n| m.node(n).is_some_and(|n| n.protocol.is_vpn()))
}

/// 这条线路有没有一跳用到 Tailscale 节点（引擎里就有它的端点）
pub fn chain_uses_tailscale(m: &Model, chain: &str) -> bool {
    m.chain(chain)
        .into_iter()
        .flat_map(|c| &c.hops)
        .filter_map(|g| m.group(g))
        .flat_map(|g| &g.members)
        .any(|n| m.node(n).is_some_and(|n| n.protocol.is_tailscale()))
}

/// 控制面入站（网段选择器或 system）现在交给哪条线路
pub fn selector_chain<'a>(m: &'a Model, selector: &str) -> Option<&'a str> {
    if selector == SYSTEM_SELECTOR {
        return Some(m.system_line());
    }
    m.segments.iter().find(|s| segment_selector(s.index) == selector).map(|s| m.segment_chain(s))
}

/// 一份配置用到的所有 Tailscale 状态目录
pub fn ts_state_dirs(m: &Model) -> Vec<String> {
    m.nodes.iter().filter_map(|n| ts_state_dir(&n.protocol)).collect()
}

/// Tailscale 状态目录名的前缀（引擎目录里只有这一种以它开头的东西）
pub const TS_STATE_PREFIX: &str = "tailscale-";

/// Tailscale 端点自己解析名字用的 DNS 服务器：声明了固定地址时只认它们（hosts，不发任何请求）；
/// 没声明时经前一跳发给出口侧的解析器。没声明、又没有前一跳（做第一跳）：返回 None，生成器拒绝，
/// 绝不生成没有 detour 的 udp 服务器（配置检查本来就拒绝这种线路，这里是第二道）
fn ts_resolver(m: &Model, p: &Protocol, tag: &str, detour: Option<&str>) -> Option<Value> {
    let Protocol::Tailscale { servers, .. } = p else { return None };
    let dns_tag = format!("ts-dns.{tag}");
    if !servers.is_empty() {
        let mut map = Map::new();
        for sv in servers {
            let e = map.entry(sv.host.to_ascii_lowercase()).or_insert_with(|| json!([]));
            let a = json!(sv.address.to_string());
            if !e.as_array().unwrap().contains(&a) {
                e.as_array_mut().unwrap().push(a);
            }
        }
        Some(json!({ "type": "hosts", "tag": dns_tag, "predefined": map }))
    } else {
        let detour = detour?;
        Some(json!({ "type": "udp", "tag": dns_tag, "server": m.remote_dns.to_string(), "detour": detour }))
    }
}

pub fn generate(m: &Model, opt: &Options) -> Result<Value, Vec<Issue>> {
    generate_with_xray(m, opt).map(|(cfg, _)| cfg)
}

/// 引擎配置，和同一份规划里给 Xray 的配置（没有交给 Xray 的节点时是 None，D124）
pub fn generate_with_xray(m: &Model, opt: &Options) -> Result<(Value, Option<Value>), Vec<Issue>> {
    let issues = check(m);
    if has_errors(&issues) {
        return Err(issues);
    }
    // 交给 Xray 的成员（D124）：换成连 Xray 入站的 SOCKS 出站
    let xray = crate::xray::plan(m, opt)?;
    // 在内核里跑的 WireGuard、AmneziaWG 节点（D137）：换成绑定它的接口 mwgK 的直连出站
    let kplan = crate::kwg::plan(m, opt.kernel);

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut ts_dns: Vec<Value> = Vec::new();

    // ---- 每条线路、每一跳 ----
    for c in &m.chains {
        for (k0, gid) in c.hops.iter().enumerate() {
            let hop = k0 + 1;
            let g = m.group(gid).expect("checked");
            let detour = (hop > 1).then(|| hop_tag(&c.id, hop - 1));
            let mut members = Vec::new();
            // 按国家挑成员（D127）：不符合的节点出站照样生成（probe 要测它，白名单照旧），只是不进群组
            for nid in &g.members {
                let n = m.node(nid).expect("checked");
                let counted = g.country_ok(&n.id, &opt.countries);
                if n.protocol.is_tailscale() {
                    let tag = node_tag(&c.id, hop, &n.id, None);
                    let Some(resolver) = ts_resolver(m, &n.protocol, &tag, detour.as_deref()) else {
                        return Err(vec![Issue::new(Level::Error, "ts_first_hop_undeclared", &c.id, n.id.clone())]);
                    };
                    ts_dns.push(resolver);
                    endpoints.push(ts_endpoint(n, &tag, detour.as_deref()));
                    if counted {
                        members.push(tag);
                    }
                    continue;
                }
                let addrs = dial_addresses(n, hop, opt.family);
                for (tag, addr) in member_tags(&c.id, hop, n, opt.family).into_iter().zip(addrs.iter().copied()) {
                    // 经 Xray 的成员不带 detour：做后续跳时 Xray 经回环入站连前一跳
                    if let Some(x) = xray.members.get(&tag) {
                        outbounds.push(json!({
                            "type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": x.port,
                            "username": x.user, "password": x.pass,
                        }));
                        if counted {
                            members.push(tag);
                        }
                        continue;
                    }
                    // 内核节点只在第一跳（检查保证）。每个地址的标签都绑同一个接口：接口只连第一个地址（白名单也只有它）
                    if let Some(k) = kplan.get(&n.id).filter(|_| hop == 1) {
                        outbounds.push(json!({ "type": "direct", "tag": tag, "bind_interface": k.iface() }));
                        if counted {
                            members.push(tag);
                        }
                        continue;
                    }
                    let mut v = node_outbound(n, &tag, addr, detour.as_deref());
                    if let Protocol::Openvpn { .. } = &n.protocol {
                        openvpn_servers(&mut v, n, &addrs);
                    }
                    if n.protocol.is_l3() {
                        endpoints.push(v);
                    } else {
                        outbounds.push(v);
                    }
                    if let Some(st) = shadow_tls_outbound(n, &tag, addr, detour.as_deref()) {
                        outbounds.push(st);
                    }
                    if counted {
                        members.push(tag);
                    }
                }
            }
            // 一个都不符合时不放宽（放宽就从用户不要的国家出去了）：这份配置生成不出来
            if members.is_empty() {
                return Err(vec![Issue::new(Level::Error, "group_no_country_match", &g.id, c.id.clone())]);
            }
            let default = pinned_tag(m, c, hop, opt.family).unwrap_or_else(|| members[0].clone());
            outbounds.push(group_outbound(g, &hop_tag(&c.id, hop), members, &default, &m.probe_url));
        }
    }

    // ---- 网段选择器和系统选择器（§8.2 线路模式） ----
    let lines: Vec<String> = m.chains.iter().map(|c| line_tag(m, &c.id)).collect();
    for s in &m.segments {
        outbounds.push(json!({
            "type": "selector",
            "tag": segment_selector(s.index),
            "outbounds": lines,
            "default": line_tag(m, m.segment_chain(s)),
            "interrupt_exist_connections": true,
        }));
    }
    let system_default = m.system_line();
    outbounds.push(json!({
        "type": "selector",
        "tag": SYSTEM_SELECTOR,
        "outbounds": lines,
        "default": line_tag(m, system_default),
        "interrupt_exist_connections": true,
    }));
    // ---- 测节点出口的选择器（D127）：换成员时不中断别的连接（只有 privd 的测量用它）。一个成员都没有时放
    // 系统线路（选择器不能空），privd 不会经它测 ----
    let probe = probe_outbounds(m, opt.family);
    for sel in [PROBE_SELECTOR, PROBE_L3_SELECTOR] {
        let mut members: Vec<String> = probe.iter().filter(|p| p.selector == sel).map(|p| p.tag.clone()).collect();
        if members.is_empty() {
            members.push(line_tag(m, system_default));
        }
        outbounds.push(json!({
            "type": "selector", "tag": sel, "default": members[0], "outbounds": members,
            "interrupt_exist_connections": false,
        }));
    }

    // ---- 入站 ----
    let mut tun_addr = vec![TUN_V4];
    if opt.ipv6 {
        tun_addr.push(TUN_V6);
    }
    let mut inbounds = vec![json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": TUN_NAME,
        "address": tun_addr,
        "mtu": opt.tun_mtu,
        "auto_route": false,
        "stack": "system",
    })];
    // 一个 DNS 入站监听所有地址：IPv6 的 redirect 由内核选目标地址（ULA 或链路本地），
    // 监听全部地址就不用逐个列出。按网段分流靠下面 DNS 规则里的来源地址。
    // 上联口和 tun-out 来的连接被 guard 的 input 链挡住，到不了这里。
    inbounds.push(json!({
        "type": "direct", "tag": "dns-in", "listen": if opt.ipv6 { "::" } else { "0.0.0.0" }, "listen_port": DNS_PORT,
    }));

    // ---- 路由（§8.2）：按来源网段交给各自的选择器，其余一律拒绝 ----
    // 线路的最后一跳是三层的端点（WireGuard、Tailscale）时，引擎把客户端的包直接交给它（sing-box 的"流"转发），
    // 目的地址必须是真的 IP：客户端用的是 FakeIP，先经这条线路自己的 DNS 解析（§8.4"L3 类在设备上解析，请求经这条
    // 线路本身"）。没有这一条时 sing-box 拒绝这些连接（D86 时发现）。只给这样的线路加：代理类的最后一跳照旧把域名
    // 交给出口服务器
    // 给 Xray 开的回环 VLESS 入站（D124）：Xray 做后续跳的成员经它连前一跳的群组。规则排在最前面
    let mut rules = Vec::new();
    for u in &xray.upstreams {
        inbounds.push(json!({
            "type": "vless", "tag": u.tag, "listen": "127.0.0.1", "listen_port": u.port,
            "users": [{ "uuid": u.uuid }],
        }));
        rules.push(json!({ "inbound": [u.tag], "outbound": u.group }));
    }
    rules.push(json!({ "inbound": ["dns-in"], "action": "hijack-dns" }));
    // ---- 指定了线路的设备（D148，§8.7）：guard 按源 MAC 把它们的包换成各自的内部地址，每条线路一组 ----
    let mut dev_lines: Vec<(&str, Vec<String>)> = Vec::new();
    for (_, l) in m.device_lines() {
        let i = dev_lines.iter().position(|(c, _)| *c == l.chain).unwrap_or_else(|| {
            dev_lines.push((&l.chain, vec![]));
            dev_lines.len() - 1
        });
        dev_lines[i].1.push(format!("{}/32", device_addr_v4(l.slot)));
        if opt.ipv6 {
            dev_lines[i].1.push(format!("{}/128", device_addr_v6(l.slot)));
        }
    }
    let dev_addrs: Vec<String> = dev_lines.iter().flat_map(|(_, a)| a.iter().cloned()).collect();
    if !dev_addrs.is_empty() {
        let dns_dst = if opt.ipv6 { vec![TUN_DNS_V4, TUN_DNS_V6] } else { vec![TUN_DNS_V4] };
        rules.push(json!({
            "inbound": ["tun-in"], "source_ip_cidr": dev_addrs, "ip_cidr": dns_dst, "port": [53],
            "action": "hijack-dns",
        }));
    }
    // 经某条线路出口解析的 DNS 服务器 `remote-line-<线路>`：分流规则和线路的控制面入站都可能要它，每条线路只建一个
    let mut line_dns: Vec<String> = Vec::new();
    // ---- 分流（D99，§8.6）：在各网段的规则之前，只管客户端网段来的连接（本机流量来自 tun 自己的地址，不受影响）----
    // 指定了线路的设备也一样：网站的规则在设备的线路之前
    let mut clients: Vec<String> = m.segments.iter().flat_map(|s| segment_cidrs(m, s, opt.ipv6)).collect();
    clients.extend(dev_addrs.iter().cloned());
    // 客户端的 DNS 从哪个入站进来：指定了线路的设备经 tun-in（上面的 hijack-dns），别的经 dns-in。没有这样的设备时
    // 只写 dns-in，配置和以前一字不差
    let dns_inbounds = if dev_addrs.is_empty() { vec!["dns-in"] } else { vec!["dns-in", "tun-in"] };
    let mut split_dns_rules = Vec::new();
    if !m.split_rules.is_empty() && !clients.is_empty() {
        let from_clients = || json!({ "inbound": ["tun-in"], "source_ip_cidr": clients });
        // 客户端绕开本设备的解析、直接按地址连（浏览器自己的加密 DNS、HTTPS 记录里的地址提示）时，从 TLS、QUIC 的
        // 服务器名和 HTTP 的 Host 里认出域名，域名规则照样命中。只用于匹配，连接的目的地址不变。
        // 只嗅探目的地址是 IP 的连接：经本设备解析的连接（FakeIP）这时目的已经换回了客户端问的域名，引擎匹配域名时
        // 先看嗅探出的名字，嗅探了就会按 SNI、Host 匹配，ECH 的外层名字、和域名不一样的 Host 会让连接绕开规则
        // （docs/sim-findings.md 的 D99）。也省下普通连接上嗅探的等待
        if m.split_rules.iter().any(|r| r.has_names()) {
            let mut r = from_clients();
            r["ip_cidr"] = json!(["0.0.0.0/0", "::/0"]);
            r["action"] = json!("sniff");
            rules.push(r);
        }
        for sr in &m.split_rules {
            let mut base = from_clients();
            split_matchers(sr, &mut base, true);
            // 规则线路不承载 UDP（§8.5）：命中的 UDP 拒绝（防火墙按网段线路放行 UDP，和规则线路无关）
            if !crate::guard::chain_carries_udp(m, &sr.chain) {
                let mut r = base.clone();
                r["network"] = json!(["udp"]);
                r["action"] = json!("reject");
                rules.push(r);
            }
            // 规则线路的最后一跳是三层的端点：先经这条线路解析（和网段的 resolve 规则同一个道理）
            if ends_in_l3(m, &sr.chain) {
                let mut r = base.clone();
                r["action"] = json!("resolve");
                r["server"] = json!(push_line_dns(&mut line_dns, &sr.chain));
                rules.push(r);
            }
            let mut r = base;
            r["outbound"] = json!(line_tag(m, &sr.chain));
            rules.push(r);
            // A/AAAA 以外的查询（A/AAAA 照旧是 FakeIP，域名原样交给规则线路）：命中规则域名的经规则线路的出口解析
            if sr.has_names() {
                let mut d = json!({ "inbound": dns_inbounds, "source_ip_cidr": clients });
                split_matchers(sr, &mut d, false);
                d["server"] = json!(push_line_dns(&mut line_dns, &sr.chain));
                split_dns_rules.push(d);
            }
        }
    }
    // 指定了线路的设备：直接交给那条线路（不经网段的选择器，切换线路不影响它）
    let mut dev_dns_rules = Vec::new();
    for (chain, addrs) in &dev_lines {
        let base = json!({ "inbound": ["tun-in"], "source_ip_cidr": addrs });
        // 不承载 UDP 的线路：guard 已经拒绝了（line_noudp），引擎里再拒绝一次
        if !crate::guard::chain_carries_udp(m, chain) {
            let mut r = base.clone();
            r["network"] = json!(["udp"]);
            r["action"] = json!("reject");
            rules.push(r);
        }
        let server = push_line_dns(&mut line_dns, chain);
        if ends_in_l3(m, chain) {
            let mut r = base.clone();
            r["action"] = json!("resolve");
            r["server"] = json!(server);
            rules.push(r);
        }
        let mut r = base;
        r["outbound"] = json!(line_tag(m, chain));
        rules.push(r);
        dev_dns_rules.push(json!({ "source_ip_cidr": addrs, "server": server }));
    }
    for s in &m.segments {
        if ends_in_l3(m, m.segment_chain(s)) {
            rules.push(json!({
                "inbound": ["tun-in"],
                "source_ip_cidr": segment_cidrs(m, s, opt.ipv6),
                "action": "resolve",
                "server": format!("remote-seg{}", s.index),
            }));
        }
        rules.push(json!({
            "inbound": ["tun-in"],
            "source_ip_cidr": segment_cidrs(m, s, opt.ipv6),
            "outbound": segment_selector(s.index),
        }));
    }
    let mut local = vec![TUN_LOCAL_V4];
    if opt.ipv6 {
        local.push(TUN_LOCAL_V6);
    }
    if ends_in_l3(m, m.system_line()) {
        rules.push(json!({
            "inbound": ["tun-in"], "source_ip_cidr": local, "action": "resolve", "server": "remote-system",
        }));
    }
    rules.push(json!({ "inbound": ["tun-in"], "source_ip_cidr": local, "outbound": SYSTEM_SELECTOR }));
    // ---- DNS 服务器（§8.4）：先建好基础列表，下面为三层结尾的每条线路控制面入站按需追加 ----
    let mut dns_servers = vec![json!({
        "type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_V4, "inet6_range": FAKEIP_V6,
    })];
    // FakeIP 仅对经 dns-in 进来的客户端/本机 DNS 查询生效，避免引擎内部域名解析（如控制面入站、urltest）误拿 FakeIP。
    // TTL 1 秒（sing-box 默认 600 秒）：网页登录窗口打开以后（D114，§6.9），设备很快重新解析、拿到上游的真实地址，
    // 不再用缓存里的 FakeIP；同一个名字在引擎里一直对应同一个 FakeIP，平时只是多几次本机的查询
    // 快速通道的网段（D137）：客户端的包不经引擎，FakeIP 换不回域名，这些网段的查询经这条线路解析出真实地址，
    // 只要 IPv4（隧道里没有 IPv6）：AAAA 查询直接回答"没有这种记录"。写在 FakeIP 那一条之前。不用 DNS 规则的
    // `strategy`：sing-box 1.14 起它和 `query_type` 不能在同一份配置里（FakeIP 那一条用 query_type），引擎拒绝启动
    let mut dns_rules: Vec<Value> = crate::kwg::fast_segments(m, &kplan)
        .into_iter()
        .filter_map(|(index, _)| m.segments.iter().find(|s| s.index == index))
        .flat_map(|s| {
            let src = segment_cidrs(m, s, opt.ipv6);
            [
                json!({
                    "inbound": ["dns-in"], "source_ip_cidr": src, "query_type": ["AAAA"],
                    "action": "predefined", "rcode": "NOERROR",
                }),
                json!({ "inbound": ["dns-in"], "source_ip_cidr": src, "server": format!("remote-seg{}", s.index) }),
            ]
        })
        .collect();
    dns_rules.push(json!({
        "inbound": ["dns-in"], "query_type": ["A", "AAAA"], "server": "fakeip", "rewrite_ttl": FAKEIP_TTL,
    }));
    if !dev_addrs.is_empty() {
        dns_rules.push(json!({
            "inbound": ["tun-in"], "source_ip_cidr": dev_addrs, "query_type": ["A", "AAAA"], "server": "fakeip",
            "rewrite_ttl": FAKEIP_TTL,
        }));
    }
    dns_rules.extend(split_dns_rules);
    dns_rules.extend(dev_dns_rules);
    for s in &m.segments {
        let tag = format!("remote-seg{}", s.index);
        dns_servers.push(json!({
            "type": "udp", "tag": tag, "server": m.remote_dns.to_string(), "detour": segment_selector(s.index),
        }));
        dns_rules.push(json!({ "source_ip_cidr": segment_cidrs(m, s, opt.ipv6), "server": tag }));
    }
    dns_servers.push(json!({
        "type": "udp", "tag": "remote-system", "server": m.remote_dns.to_string(), "detour": SYSTEM_SELECTOR,
    }));
    dns_servers.extend(ts_dns);

    if !opt.ctl_password.is_empty() {
        for c in control_inbounds(m) {
            inbounds.push(json!({
                "type": "mixed", "tag": c.tag, "listen": "127.0.0.1", "listen_port": c.port,
                "users": [{ "username": CTL_USER, "password": opt.ctl_password }],
            }));
            // 经控制面 SOCKS 入站发往三层结尾线路（WireGuard、Tailscale）的域名连接同样需要先经对应线路的 DNS 解析。
            // 测三层节点出口的入站同样先经它选的节点解析；测代理类节点的把域名交给节点
            if c.target == PROBE_L3_SELECTOR {
                rules.push(json!({ "inbound": [c.tag], "action": "resolve", "server": "remote-probe-l3" }));
                dns_servers.push(json!({
                    "type": "udp", "tag": "remote-probe-l3", "server": m.remote_dns.to_string(),
                    "detour": PROBE_L3_SELECTOR,
                }));
            } else if c.per_line && c.target != PROBE_SELECTOR {
                let cid = c.tag.strip_prefix("ctl-").unwrap_or("");
                if ends_in_l3(m, cid) {
                    let srv = push_line_dns(&mut line_dns, cid);
                    rules.push(json!({ "inbound": [c.tag], "action": "resolve", "server": srv }));
                }
            } else if selector_chain(m, &c.target).is_some_and(|cid| ends_in_l3(m, cid)) {
                let srv = if c.target == SYSTEM_SELECTOR {
                    "remote-system".to_string()
                } else {
                    format!("remote-{}", c.target)
                };
                rules.push(json!({ "inbound": [c.tag], "action": "resolve", "server": srv }));
            }
            rules.push(json!({ "inbound": [c.tag], "outbound": c.target }));
        }
    }
    rules.push(json!({ "action": "reject" }));
    for cid in &line_dns {
        dns_servers.push(json!({
            "type": "udp", "tag": format!("remote-line-{cid}"), "server": m.remote_dns.to_string(),
            "detour": line_tag(m, cid),
        }));
    }

    let mut root = Map::new();
    // 日志不记访问目标（§11.1）：见 ENGINE_LOG_LEVEL
    root.insert("log".into(), json!({ "level": opt.log_level, "timestamp": true }));
    root.insert("dns".into(), json!({ "servers": dns_servers, "rules": dns_rules, "final": "remote-system" }));
    root.insert("inbounds".into(), Value::Array(inbounds));
    root.insert("outbounds".into(), Value::Array(outbounds));
    if !endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(endpoints));
    }
    root.insert(
        "route".into(),
        json!({ "rules": rules, "final": SYSTEM_SELECTOR, "default_domain_resolver": "remote-system" }),
    );
    root.insert(
        "experimental".into(),
        json!({ "clash_api": { "external_controller": CLASH_API, "secret": opt.clash_secret } }),
    );
    Ok((Value::Object(root), xray.config))
}

/// 线路 `chain` 的 DNS 服务器 `remote-line-<线路>`（经这条线路发给出口侧的解析器）：记下要建，返回标签
fn push_line_dns(have: &mut Vec<String>, chain: &str) -> String {
    if !have.iter().any(|c| c == chain) {
        have.push(chain.to_string());
    }
    format!("remote-line-{chain}")
}

/// 分流规则的匹配条件写进一条路由规则或 DNS 规则（sing-box 里同一条规则的这几项之间是"或"）。
/// DNS 规则不带 IP 段：那里的 ip_cidr 匹配的是解析结果
fn split_matchers(r: &crate::model::SplitRule, into: &mut Value, with_cidrs: bool) {
    for (k, v) in [("domain", &r.domains), ("domain_suffix", &r.suffixes), ("domain_keyword", &r.keywords)] {
        if !v.is_empty() {
            into[k] = json!(v);
        }
    }
    if with_cidrs && !r.cidrs.is_empty() {
        into["ip_cidr"] = json!(r.cidrs);
    }
}

fn segment_cidrs(m: &Model, s: &crate::model::Segment, ipv6: bool) -> Vec<String> {
    let mut v = vec![s.cidr_v4()];
    if ipv6 {
        if let Some((net, _)) = m.segment_v6(s) {
            v.push(net);
        }
    }
    v
}

/// 节点在线路 chain 的第 hop 跳生成的出站标签：每个可用地址一个（§8.2）。Tailscale、OpenVPN、OpenConnect
/// 只有一个（`single_session`，D121）
pub fn member_tags(chain: &str, hop: usize, n: &Node, fam: Family) -> Vec<String> {
    if n.protocol.single_session() {
        return vec![node_tag(chain, hop, &n.id, None)];
    }
    let addrs = usable_addresses(n, hop, fam);
    let multi = addrs.len() > 1;
    (0..addrs.len()).map(|i| node_tag(chain, hop, &n.id, multi.then_some(i))).collect()
}

/// 线路 c 的第 hop 跳是固定了节点的手动群组：选择器应该选的标签（那个节点的第一个地址）。
pub fn pinned_tag(m: &Model, c: &Chain, hop: usize, fam: Family) -> Option<String> {
    let g = m.group(c.hops.get(hop.checked_sub(1)?)?)?;
    let n = m.node(g.selected.as_deref().filter(|_| g.policy == Policy::Manual)?)?;
    member_tags(&c.id, hop, n, fam).into_iter().next()
}

fn group_outbound(g: &Group, tag: &str, members: Vec<String>, default: &str, probe_url: &str) -> Value {
    match g.policy {
        // 手动：默认选用户固定的节点，没有就选第一个；故障切换在 v0.1 也只是选第一个（按优先级切换在 v0.1 之后，§16.1）
        Policy::Manual | Policy::Failover => json!({
            "type": "selector", "tag": tag, "default": default, "outbounds": members,
            "interrupt_exist_connections": true,
        }),
        // 轮换不中断旧连接，新连接用新入口（§11.4）
        Policy::Rotate => json!({
            "type": "selector", "tag": tag, "default": default, "outbounds": members,
            "interrupt_exist_connections": false,
        }),
        Policy::Latency => json!({
            "type": "urltest", "tag": tag, "outbounds": members, "url": probe_url,
            "interval": "3m", "tolerance": 50, "interrupt_exist_connections": true,
        }),
    }
}

/// Tailscale 端点（D86）：临时节点、状态在内存盘里；不宣布路由、不做出口节点、不开 SSH；
/// 不用 tailnet 的 DNS（MagicDNS），自己解析名字只用 ts_resolver。从 tailnet 进来的连接在路由里没有规则，一律拒绝。
/// Tailscale 的 peerapi 服务端（Taildrop 收文件、出口节点的 DNS 代理、调试信息）整个没编进引擎
/// （sim/build-singbox.sh 的 `ts_omit_peerapiserver`）：它在路由规则之前处理连接，"拒绝"管不到它。
/// `taildrop_directory` 只是让 sing-box 把这个（用不上的）目录建在状态目录里，随状态一起删
fn ts_endpoint(n: &Node, tag: &str, detour: Option<&str>) -> Value {
    let Protocol::Tailscale { control_url, auth_key, exit_node, hostname, .. } = &n.protocol else { unreachable!() };
    let state = ts_state_dir(&n.protocol).expect("tailscale");
    let mut o = json!({
        "type": "tailscale", "tag": tag, "state_directory": state, "taildrop_directory": format!("{state}/taildrop"),
        "auth_key": auth_key, "control_url": control_url, "ephemeral": true,
        "hostname": hostname.as_deref().unwrap_or("router"), "domain_resolver": format!("ts-dns.{tag}"),
    });
    if let Some(e) = exit_node {
        o["exit_node"] = json!(e);
    }
    if let Some(d) = detour {
        o["detour"] = json!(d);
    }
    o
}

/// Trojan、VMess、VLESS 的 TLS（D116）：一律开 uTLS（S1）。ALPN 只在 TCP 传输、导入的配置里有时才写：
/// WebSocket、HTTPUpgrade 必须是 http/1.1，gRPC 必须是 h2，隧道程序没给 ALPN 时自己这样设（Xray 也是强制的）；
/// 照抄链接里常见的 "h2,http/1.1"，经 CDN 时会协商成 h2，WebSocket 握手就失败了
fn tls_json(t: &Tls, transport: &Transport) -> Value {
    let mut v = json!({
        "enabled": true, "server_name": t.server_name,
        "utls": { "enabled": true, "fingerprint": t.fingerprint },
    });
    if !t.alpn.is_empty() && transport.is_tcp() {
        v["alpn"] = json!(t.alpn);
    }
    if t.insecure {
        v["insecure"] = json!(true);
    }
    if let Some(pem) = &t.certificate {
        v["certificate"] = json!(pem.lines().collect::<Vec<_>>());
    }
    // ECH（D117）：只写 enabled 和配置，不写 query_server_name，运行时不查 DNS。配置一定合格（检查里是错误）；
    // 万一不合格，写一个引擎拒绝的值，引擎起不来：留空时引擎在握手时自己查 DNS（D63），解出空的配置列表时
    // 引擎关掉 ECH，真正的域名明文出现在 ClientHello 里
    if let Some(e) = &t.ech {
        let lines = crate::ech::public_name_b64(&e.config)
            .ok()
            .and_then(|_| crate::ech::pem_lines(&e.config))
            .unwrap_or_else(|| vec!["invalid".into()]);
        v["ech"] = json!({ "enabled": true, "config": lines });
    }
    v
}

/// 发给引擎的 VMess 加密方式（D151，发现 102）。由客户端定，写在请求头里，服务端照着解，所以换掉不影响连接。
/// none 和 zero（内容不加密）新版的 Xray 服务端不认；带 TLS 时写 auto，sing-box 自己换成 zero，要写明一种。
/// 不带 TLS 时 auto 由引擎按处理器选 AES-128-GCM 或 ChaCha20-Poly1305
pub(crate) fn vmess_security(security: &str, tls: bool) -> &str {
    match security {
        "auto" | "none" | "zero" if tls => "aes-128-gcm",
        "none" | "zero" => "auto",
        s => s,
    }
}

/// 传输（D116）。TCP 不写。WebSocket 的早期数据按 Xray 的写法经 Sec-WebSocket-Protocol 头发
fn transport_json(t: &Transport) -> Option<Value> {
    Some(match t {
        Transport::Tcp => return None,
        Transport::Ws { path, host, early_data } => {
            let mut v = json!({ "type": "ws", "path": path });
            if let Some(h) = host {
                v["headers"] = json!({ "Host": h });
            }
            if let Some(n) = early_data {
                v["max_early_data"] = json!(n);
                v["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
            v
        }
        Transport::Grpc { service_name } => json!({ "type": "grpc", "service_name": service_name }),
        // 交给 Xray 的传输（D124）在 sing-box 里是连 Xray 入站的 SOCKS 出站，走不到这里；万一走到，写一个引擎
        // 认不出的类型，预校验失败，不会当成 TCP 连出去
        Transport::Xhttp { .. } | Transport::Kcp { .. } | Transport::TcpHttp { .. } => json!({ "type": t.kind() }),
        Transport::Httpupgrade { path, host } => {
            let mut v = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = host {
                v["host"] = json!(h);
            }
            v
        }
    })
}

/// SIP003 插件参数里的值（D120）：`\\`、`;`、`=` 前面加反斜杠
fn sip003_escape(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for c in v.chars() {
        if matches!(c, '\\' | ';' | '=') {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// Shadowsocks 插件在引擎里的名字和参数（D120）。参数按节点的结构化字段生成；v2ray-plugin 的 `host` 一定写：
/// 没给时用节点导入时的地址（引擎的默认值是 cloudfront.com，带 TLS 时 SNI 就成了它），再没有用连接的 IP
fn plugin_json(p: &SsPlugin, n: &Node, addr: IpAddr) -> (&'static str, String) {
    match p {
        SsPlugin::Obfs { mode, host } => {
            let mut o = format!("obfs={}", sip003_escape(mode));
            if let Some(h) = host {
                o.push_str(&format!(";obfs-host={}", sip003_escape(h)));
            }
            ("obfs-local", o)
        }
        SsPlugin::V2ray { tls, host, path, mux, certificate } => {
            let host = host.clone().or_else(|| n.host.clone()).unwrap_or_else(|| addr.to_string());
            let mut o = String::from("mode=websocket");
            if *tls {
                o.push_str(";tls");
            }
            o.push_str(&format!(";host={};path={}", sip003_escape(&host), sip003_escape(path)));
            if !*mux {
                o.push_str(";mux=0");
            }
            // certRaw：证书的 base64 本体（引擎自己加上 PEM 的头尾）
            if let Some(pem) = certificate {
                let body: String = pem.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
                o.push_str(&format!(";certRaw={}", sip003_escape(&body)));
            }
            ("v2ray-plugin", o)
        }
    }
}

/// Shadowsocks + ShadowTLS 的第二个出站（D120）：`<标签>.stls` 连服务器，前一跳的 detour 写在它上面；
/// Shadowsocks 出站经它出去。别的节点返回 None
fn shadow_tls_outbound(n: &Node, tag: &str, addr: IpAddr, detour: Option<&str>) -> Option<Value> {
    let Protocol::Shadowsocks { shadow_tls: Some(st), .. } = &n.protocol else { return None };
    let mut tls = json!({
        "enabled": true, "server_name": st.server_name,
        "utls": { "enabled": true, "fingerprint": st.fingerprint },
    });
    if let Some(pem) = &st.certificate {
        tls["certificate"] = json!(pem.lines().collect::<Vec<_>>());
    }
    let mut v = json!({
        "type": "shadowtls", "tag": shadow_tls_tag(tag), "server": addr.to_string(), "server_port": n.port,
        "version": 3, "password": st.password, "tls": tls,
    });
    if let Some(d) = detour {
        v["detour"] = json!(d);
    }
    Some(v)
}

pub fn shadow_tls_tag(tag: &str) -> String {
    format!("{tag}.stls")
}

/// TUIC、Hysteria 的 TLS（在 QUIC 里，没有 uTLS）
fn quic_tls_json(
    server_name: &str,
    alpn: &[String],
    default_alpn: &str,
    certificate: Option<&String>,
    insecure: bool,
) -> Value {
    let alpn: Vec<&str> = if alpn.is_empty() { vec![default_alpn] } else { alpn.iter().map(String::as_str).collect() };
    let mut tls = json!({ "enabled": true, "server_name": server_name, "alpn": alpn });
    if insecure {
        tls["insecure"] = json!(true);
    }
    if let Some(pem) = certificate {
        tls["certificate"] = json!(pem.lines().collect::<Vec<_>>());
    }
    tls
}

/// OpenVPN 客户端端点（D121）：TLS 模式、用户态网络栈；不接收服务器推的路由和 DNS（`route_no_pull`），不接受压缩；
/// 证书、密钥都写内容，不写任何 `*_path`（引擎不读设备上的文件）
fn openvpn_endpoint(n: &Node, tag: &str, server: &str) -> Value {
    let Protocol::Openvpn {
        network,
        remotes: _,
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
        unreachable!("openvpn")
    };
    let lines = |p: &String| json!(p.lines().collect::<Vec<_>>());
    let mut tls = json!({ "remote_certificate_tls": "server" });
    if let Some(c) = ca {
        tls["certificate"] = lines(c);
    }
    if !peer_fingerprint.is_empty() {
        tls["peer_fingerprint"] = json!(peer_fingerprint);
    }
    if let (Some(c), Some(k)) = (cert, key) {
        tls["client_certificate"] = lines(c);
        tls["client_key"] = lines(k);
    }
    if let Some(name) = verify_name {
        tls["server_name"] = json!(name);
        tls["server_name_type"] = json!(verify_name_type.as_deref().unwrap_or("name"));
    }
    if let Some(w) = tls_wrap {
        let mut cw = json!({ "type": w.mode.replace('-', "_"), "key": lines(&w.key) });
        if let Some(d) = &w.direction {
            cw["direction"] = json!(d);
        }
        tls["control_wrap"] = cw;
    }
    let mut o = json!({
        "type": "openvpn-client", "tag": tag, "server": server, "server_port": n.port, "network": network,
        "route_no_pull": true, "allow_compression": "no", "tls": tls,
    });
    if let (Some(u), Some(p)) = (username, password) {
        o["username"] = json!(u);
        o["password"] = json!(p);
    }
    if !data_ciphers.is_empty() {
        o["data_ciphers"] = json!(data_ciphers);
    }
    if let Some(c) = data_ciphers_fallback {
        o["data_ciphers_fallback"] = json!(c);
    }
    if let Some(a) = auth {
        o["auth"] = json!(a);
    }
    // 不压缩的帧格式要和服务器一致（D121）
    match compress.as_deref() {
        Some("lzo-no") => o["compression_lzo"] = json!("no"),
        Some(c) => o["compression"] = json!(c),
        None => {}
    }
    if let Some(v) = mtu {
        o["mtu"] = json!(v);
    }
    if let Some(v) = mss_fix {
        o["mss_fix"] = json!(v);
    }
    o
}

fn node_outbound(n: &Node, tag: &str, addr: IpAddr, detour: Option<&str>) -> Value {
    let server = addr.to_string();
    let mut v = match &n.protocol {
        Protocol::Shadowsocks { method, password, plugin, shadow_tls, udp_over_tcp } => {
            let mut o = json!({ "type": "shadowsocks", "tag": tag, "method": method, "password": password });
            // 带 ShadowTLS：经 <标签>.stls 出去，前一跳写在那个出站上（shadow_tls_outbound）
            if shadow_tls.is_some() {
                o["detour"] = json!(shadow_tls_tag(tag));
            } else {
                o["server"] = json!(server);
                o["server_port"] = json!(n.port);
            }
            if let Some(p) = plugin {
                let (name, opts) = plugin_json(p, n, addr);
                o["plugin"] = json!(name);
                o["plugin_opts"] = json!(opts);
            }
            if let Some(ver) = udp_over_tcp {
                o["udp_over_tcp"] = json!({ "enabled": true, "version": ver });
            }
            o
        }
        Protocol::Tuic {
            uuid,
            password,
            server_name,
            alpn,
            congestion_control,
            udp_relay_mode,
            certificate,
            insecure,
        } => {
            json!({
                "type": "tuic", "tag": tag, "server": server, "server_port": n.port,
                "uuid": uuid, "password": password,
                "congestion_control": congestion_control, "udp_relay_mode": udp_relay_mode,
                "tls": quic_tls_json(server_name, alpn, "h3", certificate.as_ref(), *insecure),
            })
        }
        Protocol::Anytls { password, tls } => json!({
            "type": "anytls", "tag": tag, "server": server, "server_port": n.port, "password": password,
            "tls": tls_json(tls, &Transport::Tcp),
        }),
        Protocol::Hysteria { auth, server_name, alpn, obfs, up_mbps, down_mbps, hop_ports, certificate, insecure } => {
            // 关掉路径 MTU 探测（发现 84）：Hysteria v1 用 Brutal 拥塞控制，窗口是 上行速率 × RTT × 2。
            // RTT 很短、上行设得低时，窗口比一个 MTU 探测包还小；探测包丢了不会触发重传计时，
            // 它又一直占着窗口，这条 QUIC 连接从此只发 ACK，直到空闲超时。带混淆时 1436 字节以上的探测包
            // 总是丢（对端按 1452 字节读，混淆多出的 16 字节被截掉）。
            let mut o = json!({
                "type": "hysteria", "tag": tag, "server": server, "server_port": n.port,
                "up_mbps": up_mbps, "down_mbps": down_mbps, "disable_path_mtu_discovery": true,
                "tls": quic_tls_json(server_name, alpn, "hysteria", certificate.as_ref(), *insecure),
            });
            if !auth.is_empty() {
                o["auth_str"] = json!(auth);
            }
            if let Some(p) = obfs.as_deref().filter(|p| !p.is_empty()) {
                o["obfs"] = json!(p);
            }
            if let Some(r) = hop_ports {
                o["server_ports"] = json!([r]);
                o["hop_interval"] = json!("30s");
            }
            o
        }
        Protocol::Snell { version, psk, obfs, obfs_host, mode } => {
            let mut o = json!({
                "type": "snell", "tag": tag, "server": server, "server_port": n.port, "version": version, "psk": psk,
            });
            if let Some(ob) = obfs.as_deref().filter(|o| *o != "none") {
                o["obfs_mode"] = json!(ob);
                if let Some(h) = obfs_host {
                    o["obfs_host"] = json!(h);
                }
            }
            if let Some(md) = mode {
                o["mode"] = json!(md);
            }
            o
        }
        Protocol::VlessReality { uuid, flow, server_name, public_key, short_id, fingerprint, transport, .. } => {
            let mut o = json!({
                "type": "vless", "tag": tag, "server": server, "server_port": n.port, "uuid": uuid,
                "tls": {
                    "enabled": true, "server_name": server_name,
                    "utls": { "enabled": true, "fingerprint": fingerprint },
                    "reality": { "enabled": true, "public_key": public_key, "short_id": short_id },
                },
            });
            if let Some(f) = flow {
                o["flow"] = json!(f);
            }
            if let Some(t) = transport_json(transport) {
                o["transport"] = t;
            }
            o
        }
        Protocol::Trojan { password, tls, transport } => {
            let mut o = json!({
                "type": "trojan", "tag": tag, "server": server, "server_port": n.port, "password": password,
                "tls": tls_json(tls, transport),
            });
            if let Some(t) = transport_json(transport) {
                o["transport"] = t;
            }
            o
        }
        Protocol::Vmess { uuid, security, tls, transport } => {
            let mut o = json!({
                "type": "vmess", "tag": tag, "server": server, "server_port": n.port, "uuid": uuid,
                "security": vmess_security(security, tls.is_some()), "alter_id": 0,
            });
            if let Some(t) = tls {
                o["tls"] = tls_json(t, transport);
            }
            if let Some(t) = transport_json(transport) {
                o["transport"] = t;
            }
            o
        }
        Protocol::Vless { uuid, flow, tls, transport, .. } => {
            let mut o = json!({
                "type": "vless", "tag": tag, "server": server, "server_port": n.port, "uuid": uuid,
            });
            if let Some(f) = flow {
                o["flow"] = json!(f);
            }
            if let Some(t) = tls {
                o["tls"] = tls_json(t, transport);
            }
            if let Some(t) = transport_json(transport) {
                o["transport"] = t;
            }
            o
        }
        Protocol::Hysteria2 { password, server_name, obfs_password, hop_ports, certificate, insecure } => {
            let mut tls = json!({ "enabled": true, "server_name": server_name });
            if *insecure {
                tls["insecure"] = json!(true);
            }
            if let Some(pem) = certificate {
                tls["certificate"] = json!(pem.lines().collect::<Vec<_>>());
            }
            let mut o = json!({
                "type": "hysteria2", "tag": tag, "server": server, "server_port": n.port,
                "password": password, "tls": tls,
            });
            if let Some(p) = obfs_password {
                o["obfs"] = json!({ "type": "salamander", "password": p });
            }
            if let Some(r) = hop_ports {
                o["server_ports"] = json!([r]);
                o["hop_interval"] = json!("30s");
            }
            o
        }
        Protocol::Wireguard { private_key, peer_public_key, pre_shared_key, local_address, mtu, .. } => {
            let mut peer = json!({
                "address": server, "port": n.port, "public_key": peer_public_key,
                "allowed_ips": ["0.0.0.0/0", "::/0"],
            });
            if let Some(psk) = pre_shared_key {
                peer["pre_shared_key"] = json!(psk);
            }
            let mut o = json!({
                "type": "wireguard", "tag": tag, "address": local_address,
                "private_key": private_key, "peers": [peer],
            });
            if let Some(mtu) = mtu {
                o["mtu"] = json!(mtu);
            }
            o
        }
        Protocol::Tailscale { .. } => unreachable!("tailscale 走 ts_endpoint"),
        Protocol::Openvpn { .. } => openvpn_endpoint(n, tag, &server),
        Protocol::Openconnect { username, password, group, pin } => {
            // 连地址；服务器是域名时 SNI 和证书校验用域名（D121）
            let url = match addr {
                IpAddr::V4(a) => format!("https://{a}:{}", n.port),
                IpAddr::V6(a) => format!("https://[{a}]:{}", n.port),
            };
            let mut tls = json!({});
            if let Some(h) = n.host.as_deref().filter(|h| h.parse::<IpAddr>().is_err()) {
                tls["server_name"] = json!(h);
            }
            if let Some(p) = pin {
                tls["peer_fingerprint"] = json!([p]);
            }
            // 只接 AnyConnect；不开网页登录；不写 cookie、token 和 csd、hip、tncc（后三个运行设备上的程序）
            let mut o = json!({
                "type": "openconnect", "tag": tag, "server": url, "flavor": "anyconnect",
                "username": username, "password": password, "external_auth_disabled": true, "tls": tls,
            });
            if let Some(g) = group {
                o["auth_group"] = json!(g);
            }
            o
        }
        Protocol::Socks { username, password } | Protocol::Http { username, password, .. } => {
            let kind = if matches!(n.protocol, Protocol::Socks { .. }) { "socks" } else { "http" };
            let mut o = json!({ "type": kind, "tag": tag, "server": server, "server_port": n.port });
            if kind == "socks" {
                o["version"] = json!("5");
            }
            if let (Some(u), Some(p)) = (username, password) {
                o["username"] = json!(u);
                o["password"] = json!(p);
            }
            if let Some(t) = n.protocol.tls() {
                o["tls"] = tls_json(t, &Transport::Tcp);
            }
            o
        }
        Protocol::Ssh { user, password, private_key, private_key_passphrase, host_key } => {
            let mut o = json!({ "type": "ssh", "tag": tag, "server": server, "server_port": n.port, "user": user });
            if let Some(p) = password {
                o["password"] = json!(p);
            }
            if let Some(k) = private_key {
                o["private_key"] = json!(k.lines().collect::<Vec<_>>());
            }
            if let Some(p) = private_key_passphrase {
                o["private_key_passphrase"] = json!(p);
            }
            if !host_key.is_empty() {
                o["host_key"] = json!(host_key);
            }
            o
        }
    };
    // Shadowsocks + ShadowTLS 的 detour 已经指向 <标签>.stls，前一跳写在那个出站上
    if let (Some(d), None) = (detour, v.get("detour")) {
        v["detour"] = json!(d);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TsServer;

    fn l1_node(protocol: Protocol) -> Node {
        Node {
            id: "n".into(),
            name: "n".into(),
            addresses: vec!["203.0.113.5".parse().unwrap()],
            host: Some("t.example".into()),
            port: 443,
            protocol,
            operator: None,
            exit_ipv6: false,
            renamed: false,
        }
    }

    /// D117：开着 ECH 时只写 enabled 和 PEM 的配置；配置空的、坏的，写引擎拒绝的值（不让引擎自己查 DNS，
    /// 也不让空的配置列表关掉 ECH）
    #[test]
    fn ech_is_written_as_pem_and_never_left_empty() {
        let real = crate::ech::tests::REAL;
        let with = |config: &str| Tls {
            cert_sha256: vec![],
            verify_names: vec![],
            server_name: "hidden.cdn.test".into(),
            alpn: vec![],
            fingerprint: "chrome".into(),
            insecure: false,
            certificate: None,
            ech: Some(crate::model::Ech { config: config.into(), query_name: Some("q.example".into()) }),
        };
        let out = |config: &str| {
            let p = Protocol::Trojan { password: "pw".into(), tls: with(config), transport: Transport::Tcp };
            node_outbound(&l1_node(p), "t", "203.0.113.5".parse().unwrap(), None)["tls"]["ech"].clone()
        };
        let lines: Vec<String> = crate::ech::pem_lines(real).unwrap();
        assert_eq!(out(real), json!({ "enabled": true, "config": lines }));
        assert_eq!(lines.first().unwrap(), "-----BEGIN ECH CONFIGS-----");
        for bad in ["", "AAA=", "not base64!", "AAQAAAAA"] {
            assert_eq!(out(bad), json!({ "enabled": true, "config": ["invalid"] }), "{bad}");
        }
    }

    /// D120：第二批协议的出站和 sing-box 的写法一一对应
    #[test]
    fn l4_outbounds_match_the_engine_format() {
        let addr: IpAddr = "203.0.113.5".parse().unwrap();
        let out = |p: Protocol| node_outbound(&l1_node(p), "t", addr, None);
        let tuic = Protocol::Tuic {
            uuid: "u".into(),
            password: "pw".into(),
            server_name: "q.example".into(),
            alpn: vec![],
            congestion_control: "bbr".into(),
            udp_relay_mode: "quic".into(),
            certificate: None,
            insecure: false,
        };
        assert_eq!(
            out(tuic),
            json!({
                "type": "tuic", "tag": "t", "server": "203.0.113.5", "server_port": 443, "uuid": "u", "password": "pw",
                "congestion_control": "bbr", "udp_relay_mode": "quic",
                "tls": { "enabled": true, "server_name": "q.example", "alpn": ["h3"] },
            })
        );
        let hy = Protocol::Hysteria {
            auth: "a".into(),
            server_name: "h.example".into(),
            alpn: vec![],
            obfs: Some("xplus".into()),
            up_mbps: 10,
            down_mbps: 50,
            hop_ports: Some("20000:20100".into()),
            certificate: None,
            insecure: true,
        };
        assert_eq!(
            out(hy),
            json!({
                "type": "hysteria", "tag": "t", "server": "203.0.113.5", "server_port": 443,
                "up_mbps": 10, "down_mbps": 50, "disable_path_mtu_discovery": true, "auth_str": "a", "obfs": "xplus",
                "server_ports": ["20000:20100"], "hop_interval": "30s",
                "tls": { "enabled": true, "server_name": "h.example", "alpn": ["hysteria"], "insecure": true },
            })
        );
        let snell4 = Protocol::Snell {
            version: 4,
            psk: "k".into(),
            obfs: Some("http".into()),
            obfs_host: Some("bing.com".into()),
            mode: None,
        };
        assert_eq!(
            out(snell4),
            json!({
                "type": "snell", "tag": "t", "server": "203.0.113.5", "server_port": 443, "version": 4, "psk": "k",
                "obfs_mode": "http", "obfs_host": "bing.com",
            })
        );
        // obfs none 不写；v6 的模式照写
        let snell6 = Protocol::Snell {
            version: 6,
            psk: "k".into(),
            obfs: Some("none".into()),
            obfs_host: None,
            mode: Some("unshaped".into()),
        };
        let o = out(snell6);
        assert!(o.get("obfs_mode").is_none());
        assert_eq!(o["mode"], "unshaped");
        let tls = Tls {
            cert_sha256: vec![],
            verify_names: vec![],
            server_name: "a.example".into(),
            alpn: vec![],
            fingerprint: "chrome".into(),
            insecure: false,
            certificate: None,
            ech: None,
        };
        assert_eq!(
            out(Protocol::Anytls { password: "pw".into(), tls }),
            json!({
                "type": "anytls", "tag": "t", "server": "203.0.113.5", "server_port": 443, "password": "pw",
                "tls": { "enabled": true, "server_name": "a.example", "utls": { "enabled": true, "fingerprint": "chrome" } },
            })
        );
    }

    /// D120：插件参数按字段生成，`;`、`=`、`\` 转义；v2ray-plugin 的 host 一定写（没给时用导入时的地址，再没有用 IP）；
    /// 固定的证书写成 certRaw（只有 base64 本体）；导入的证书路径不会出现
    #[test]
    fn ss_plugin_options_are_built_from_fields() {
        let addr: IpAddr = "203.0.113.5".parse().unwrap();
        let ss = |plugin: SsPlugin| Protocol::Shadowsocks {
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: Some(plugin),
            shadow_tls: None,
            udp_over_tcp: None,
        };
        let obfs = ss(SsPlugin::Obfs { mode: "tls".into(), host: Some("a=b\\c".into()) });
        let o = node_outbound(&l1_node(obfs), "t", addr, None);
        assert_eq!(o["plugin"], "obfs-local");
        assert_eq!(o["plugin_opts"], "obfs=tls;obfs-host=a\\=b\\\\c");
        assert_eq!(o["server"], "203.0.113.5");
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\nAAA=\n-----END CERTIFICATE-----";
        let v2 = |host: Option<&str>, mux: bool, certificate: Option<&str>| {
            ss(SsPlugin::V2ray {
                tls: true,
                host: host.map(Into::into),
                path: "/ws".into(),
                mux,
                certificate: certificate.map(Into::into),
            })
        };
        let opts = |p: Protocol, host: Option<&str>| {
            let mut n = l1_node(p);
            n.host = host.map(Into::into);
            node_outbound(&n, "t", addr, None)["plugin_opts"].as_str().unwrap().to_string()
        };
        assert_eq!(
            opts(v2(Some("cdn.example"), true, None), Some("t.example")),
            "mode=websocket;tls;host=cdn.example;path=/ws"
        );
        assert_eq!(opts(v2(None, true, None), Some("t.example")), "mode=websocket;tls;host=t.example;path=/ws");
        assert_eq!(opts(v2(None, false, None), None), "mode=websocket;tls;host=203.0.113.5;path=/ws;mux=0");
        assert_eq!(opts(v2(Some("c"), true, Some(pem)), None), "mode=websocket;tls;host=c;path=/ws;certRaw=MIIBAAA\\=");
    }

    /// D116：Trojan、VMess、VLESS 的出站和 sing-box 的写法一一对应
    #[test]
    fn l1_outbounds_match_the_engine_format() {
        let tls = Tls {
            cert_sha256: vec![],
            verify_names: vec![],
            server_name: "front.example".into(),
            alpn: vec!["h2".into()],
            fingerprint: "firefox".into(),
            insecure: true,
            certificate: Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into()),
            ech: None,
        };
        let addr: IpAddr = "203.0.113.5".parse().unwrap();
        let ws = Transport::Ws { path: "/ws".into(), host: Some("cdn.example".into()), early_data: Some(2048) };
        let o = node_outbound(
            &l1_node(Protocol::Trojan { password: "pw".into(), tls: tls.clone(), transport: ws }),
            "t",
            addr,
            Some("prev"),
        );
        assert_eq!(
            o,
            json!({
                "type": "trojan", "tag": "t", "server": "203.0.113.5", "server_port": 443, "password": "pw",
                "detour": "prev",
                // WebSocket 上不写导入的 ALPN（隧道程序自己用 http/1.1）
                "tls": { "enabled": true, "server_name": "front.example", "insecure": true,
                         "utls": { "enabled": true, "fingerprint": "firefox" },
                         "certificate": ["-----BEGIN CERTIFICATE-----", "MIIB", "-----END CERTIFICATE-----"] },
                "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "cdn.example" },
                               "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" },
            })
        );
        // TCP 传输上照写
        let o = node_outbound(
            &l1_node(Protocol::Trojan { password: "pw".into(), tls: tls.clone(), transport: Transport::Tcp }),
            "t",
            addr,
            None,
        );
        assert_eq!(o["tls"]["alpn"], json!(["h2"]));
        assert!(o.get("transport").is_none());
        // 不带 TLS 的 VMess：没有 tls 这一项，alter_id 固定 0（只用 AEAD 头），none 换成 auto
        let up = Transport::Httpupgrade { path: "/up".into(), host: None };
        let o = node_outbound(
            &l1_node(Protocol::Vmess { uuid: "u".into(), security: "none".into(), tls: None, transport: up }),
            "v",
            addr,
            None,
        );
        assert_eq!(
            o,
            json!({ "type": "vmess", "tag": "v", "server": "203.0.113.5", "server_port": 443, "uuid": "u",
                    "security": "auto", "alter_id": 0, "transport": { "type": "httpupgrade", "path": "/up" } })
        );
        // 带 TLS 时不能写 auto：sing-box 会换成 zero，新版的 Xray 服务端不认（发现 102）
        for (from, to) in [
            ("auto", "aes-128-gcm"),
            ("none", "aes-128-gcm"),
            ("zero", "aes-128-gcm"),
            ("aes-128-gcm", "aes-128-gcm"),
            ("chacha20-poly1305", "chacha20-poly1305"),
        ] {
            let p = Protocol::Vmess {
                uuid: "u".into(),
                security: from.into(),
                tls: Some(tls.clone()),
                transport: Transport::Tcp,
            };
            assert_eq!(node_outbound(&l1_node(p), "v", addr, None)["security"], to, "{from}");
        }
        // VLESS + TLS + Vision（TCP 不写 transport）；最简的 TLS 只有 SNI 和 uTLS
        let plain = Tls { alpn: vec![], insecure: false, certificate: None, fingerprint: "chrome".into(), ..tls };
        let o = node_outbound(
            &l1_node(Protocol::Vless {
                encryption: None,
                uuid: "u".into(),
                flow: Some("xtls-rprx-vision".into()),
                tls: Some(plain.clone()),
                transport: Transport::Tcp,
            }),
            "l",
            addr,
            None,
        );
        assert_eq!(
            o,
            json!({ "type": "vless", "tag": "l", "server": "203.0.113.5", "server_port": 443, "uuid": "u",
                    "flow": "xtls-rprx-vision",
                    "tls": { "enabled": true, "server_name": "front.example",
                             "utls": { "enabled": true, "fingerprint": "chrome" } } })
        );
        // VLESS + REALITY + gRPC
        let o = node_outbound(
            &l1_node(Protocol::VlessReality {
                encryption: None,
                mldsa65_verify: None,
                spider_x: None,
                uuid: "u".into(),
                flow: None,
                server_name: "www.site.test".into(),
                public_key: "pk".into(),
                short_id: "ab".into(),
                fingerprint: "chrome".into(),
                transport: Transport::Grpc { service_name: "svc".into() },
            }),
            "r",
            addr,
            None,
        );
        assert_eq!(o["transport"], json!({ "type": "grpc", "service_name": "svc" }));
        assert_eq!(o["tls"]["reality"]["public_key"], "pk");
    }

    #[test]
    fn nat64_prefix_round_trips_as_text() {
        let p = Nat64::new("2001:db8:64::".parse().unwrap(), 96).unwrap();
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(s, "\"2001:db8:64::/96\"");
        assert_eq!(serde_json::from_str::<Nat64>(&s).unwrap(), p);
        // 长度不对、u 字节不是 0、主机位不是 0 的都不认
        for bad in [
            "\"2001:db8:64::/80\"",
            "\"2001:db8:64:0:ff00::/64\"",
            "\"2001:db8:64::1/96\"",
            "\"x/96\"",
            "\"2001:db8::\"",
        ] {
            assert!(serde_json::from_str::<Nat64>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nat64_follows_the_rfc6052_examples() {
        // RFC 6052 §2.4：192.0.2.33 在六种前缀长度下的样子
        let v4: Ipv4Addr = "192.0.2.33".parse().unwrap();
        for (p, len, want) in [
            ("2001:db8::", 32, "2001:db8:c000:221::"),
            ("2001:db8:100::", 40, "2001:db8:1c0:2:21::"),
            ("2001:db8:122::", 48, "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::", 56, "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::", 64, "2001:db8:122:344:c0:2:2100:0"),
            ("2001:db8:122:344::", 96, "2001:db8:122:344::c000:221"),
        ] {
            let n = Nat64::new(p.parse().unwrap(), len).unwrap();
            let a: Ipv6Addr = want.parse().unwrap();
            assert_eq!(n.synth(v4), a, "/{len}");
            assert_eq!(n.extract(a), Some(v4), "/{len}");
        }
        let wk = Nat64::new("64:ff9b::".parse().unwrap(), 96).unwrap();
        assert_eq!(wk.synth(v4).to_string(), "64:ff9b::c000:221");
        assert_eq!(wk.extract("2001:db8::c000:221".parse().unwrap()), None, "前缀以外的地址");
    }

    #[test]
    fn nat64_rejects_odd_prefixes() {
        let p: Ipv6Addr = "2001:db8:122:344::".parse().unwrap();
        assert!(Nat64::new(p, 80).is_none(), "长度只有六种");
        assert!(Nat64::new(p, 128).is_none());
        // u 字节（第 64–71 位）不是 0
        assert!(Nat64::new("2001:db8:122:344:ff00::".parse().unwrap(), 96).is_none());
        // 前缀长度以后的位清零
        let n = Nat64::new("2001:db8:122:344::1".parse().unwrap(), 64).unwrap();
        assert_eq!((n.prefix(), n.prefix_len()), (p, 64));
        assert_eq!(n.to_string(), "2001:db8:122:344::/64");
    }

    fn ts(servers: Vec<TsServer>) -> Protocol {
        Protocol::Tailscale {
            control_url: "https://hs.example.net".into(),
            auth_key: "k".into(),
            exit_node: Some("e".into()),
            hostname: None,
            servers,
        }
    }

    #[test]
    fn ts_resolver_never_sends_without_a_detour() {
        let m = Model::skeleton(vec!["eth0".into()]);
        // 没声明固定地址、也没有前一跳：不生成（配置检查之外的第二道）
        assert!(ts_resolver(&m, &ts(vec![]), "c.h1.n", None).is_none());
        // 内层：经前一跳的 udp
        let r = ts_resolver(&m, &ts(vec![]), "c.h2.n", Some("c.h1")).unwrap();
        assert_eq!((r["type"].as_str(), r["detour"].as_str()), (Some("udp"), Some("c.h1")));
        // 声明了固定地址：hosts，不发包，没有 detour 也没有 server
        let sv = TsServer {
            host: "HS.example.net".into(),
            address: "203.0.113.10".parse().unwrap(),
            tcp_port: 443,
            stun_port: None,
        };
        let r = ts_resolver(&m, &ts(vec![sv]), "c.h1.n", None).unwrap();
        assert_eq!(r["type"], "hosts");
        assert!(r.get("detour").is_none() && r.get("server").is_none());
        assert_eq!(r["predefined"]["hs.example.net"], json!(["203.0.113.10"]));
    }
}
