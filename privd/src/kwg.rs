//! 内核里跑的 WireGuard、AmneziaWG 节点（L8，D137，§9"AmneziaWG 和内核 WireGuard 的做法"）：哪些节点在内核里跑、
//! 接口叫什么、哪些网段走快速通道、交给 `wg`/`awg setconf` 的配置。这里只有纯逻辑；建接口、写路由表在 daemon 里

use crate::model::{wg_key_ok, Mode, Model, Node, Protocol};
use crate::singbox::{usable_addresses, Family};
use std::net::{IpAddr, Ipv4Addr};

/// 最多几个内核节点（接口 mwg0–mwg7，策略路由 1160–1167、表 140–147）
pub const MAX_IFACES: usize = 8;
/// 接口名的前缀：privd 启动时删掉所有这样开头的接口
pub const IFACE_PREFIX: &str = "mwg";
/// 内核里的 WireGuard 发出的加密包的标记（`FwMark`）：1107 号规则查 uplink 表，guard 的 `wg_marks`
pub const FWMARK: u32 = 0x4d57;
/// 快速通道的网段的包的标记：0x4d60 + K（K 是接口的编号），1160+K 号规则查表 140+K
pub const FAST_MARK_BASE: u32 = 0x4d60;
pub const FAST_TABLE_BASE: u32 = 140;
pub const FAST_RULE_BASE: u32 = 1160;
/// 快速通道的连接在 forward 里打上的连接跟踪标记：网页登录的两条"换过源地址的一律重置、丢弃"不管它（D114）
pub const FAST_CT_MARK: u32 = FWMARK;
pub const KEEPALIVE: u32 = 25;
/// 节点没写 MTU 时用的（和引擎的 WireGuard 一样）；AmneziaWG 再减去 S4，但不低于 MIN_MTU
pub const DEFAULT_MTU: u32 = 1408;
pub const MIN_MTU: u32 = 1280;
/// FakeIP 的网段（引擎的 `inet4_range`）：表 140+K 里把它交回下一条规则（tunnel 表）
pub const FAKEIP_V4: &str = "198.18.0.0/15";

pub fn iface_name(k: usize) -> String {
    format!("{IFACE_PREFIX}{k}")
}

pub fn fast_mark(k: usize) -> u32 {
    FAST_MARK_BASE + k as u32
}

pub fn fast_table(k: usize) -> u32 {
    FAST_TABLE_BASE + k as u32
}

/// 设备上的内核能建哪种接口（daemon 试着建一个再删掉）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    pub wireguard: bool,
    pub amneziawg: bool,
}

/// 一个内核节点：节点 id、接口编号 K（接口 mwgK）、是不是 AmneziaWG
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KNode {
    pub node: String,
    pub index: usize,
    pub awg: bool,
}

impl KNode {
    pub fn iface(&self) -> String {
        iface_name(self.index)
    }
}

/// 这份配置里的内核节点，按编号排
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub nodes: Vec<KNode>,
}

impl Plan {
    pub fn get(&self, node: &str) -> Option<&KNode> {
        self.nodes.iter().find(|k| k.node == node)
    }
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
    pub fn has_awg(&self) -> bool {
        self.nodes.iter().any(|k| k.awg)
    }
}

pub fn is_awg(n: &Node) -> bool {
    matches!(n.protocol, Protocol::Wireguard { awg: Some(_), .. })
}

fn is_plain_wg(n: &Node) -> bool {
    matches!(n.protocol, Protocol::Wireguard { awg: None, .. })
}

/// 隧道内地址里的 IPv4 地址（`10.7.0.2/32` 取前面的地址；不合法的不算）
pub fn local_v4(n: &Node) -> Vec<Ipv4Addr> {
    let Protocol::Wireguard { local_address, .. } = &n.protocol else { return vec![] };
    local_address.iter().filter_map(|a| a.split('/').next()?.parse::<Ipv4Addr>().ok()).collect()
}

fn has_local_v6(n: &Node) -> bool {
    let Protocol::Wireguard { local_address, .. } = &n.protocol else { return false };
    local_address.iter().any(|a| a.split('/').next().is_some_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok()))
}

/// 节点在线路里的位置：用在哪条线路的哪一跳，是不是某条单跳线路的群组里唯一的成员
#[derive(Default)]
struct Place {
    used: bool,
    deep: bool,
    sole_single: bool,
}

fn place(m: &Model, node: &str) -> Place {
    let mut p = Place::default();
    for c in &m.chains {
        for (k0, gid) in c.hops.iter().enumerate() {
            let Some(g) = m.group(gid) else { continue };
            if !g.members.iter().any(|x| x == node) {
                continue;
            }
            p.used = true;
            if k0 > 0 {
                p.deep = true;
            } else if c.hops.len() == 1 && g.members.len() == 1 {
                p.sole_single = true;
            }
        }
    }
    p
}

/// 用在线路里的 AmneziaWG 节点，按节点在配置里的顺序（检查超没超过 8 个也用它）
pub fn awg_nodes(m: &Model) -> Vec<&Node> {
    m.nodes.iter().filter(|n| is_awg(n) && place(m, &n.id).used).collect()
}

/// 普通 WireGuard 节点能不能在内核里跑（不看设备有没有模块、排不排得上 8 个）
pub fn plain_eligible(m: &Model, n: &Node) -> bool {
    let p = place(m, &n.id);
    is_plain_wg(n) && p.sole_single && !p.deep && !has_local_v6(n) && !local_v4(n).is_empty()
}

/// 这份配置里哪些节点在内核里跑：用在线路里的 AmneziaWG 节点，再是能在内核里跑的普通 WireGuard 节点（设备有
/// wireguard 模块时），各按节点在配置里的顺序，最多 8 个。AmneziaWG 节点不管设备有没有模块都算（没有时配置事务
/// 不通过，`awg_unavailable`），超过 8 个时检查不通过（`awg_too_many`）
pub fn plan(m: &Model, caps: Caps) -> Plan {
    let mut ids: Vec<(&str, bool)> = awg_nodes(m).into_iter().map(|n| (n.id.as_str(), true)).collect();
    if caps.wireguard {
        ids.extend(m.nodes.iter().filter(|n| plain_eligible(m, n)).map(|n| (n.id.as_str(), false)));
    }
    ids.truncate(MAX_IFACES);
    Plan {
        nodes: ids.into_iter().enumerate().map(|(index, (id, awg))| KNode { node: id.into(), index, awg }).collect(),
    }
}

/// 要建起来的内核节点：引擎会用到的线路（routed_chains）上的。没用到的线路上的节点不建接口（端点不在白名单里，
/// 建了也只是一直握手不成）；接口的编号照旧按 [`plan`]，引擎配置里绑定的接口名不随换线路变
pub fn live<'a>(m: &Model, plan: &'a Plan) -> Vec<&'a KNode> {
    let routed = m.routed_chains();
    plan.nodes
        .iter()
        .filter(|k| {
            routed.iter().any(|c| c.hops.iter().filter_map(|g| m.group(g)).any(|g| g.members.contains(&k.node)))
        })
        .collect()
}

/// 走快速通道的网段：网段的线路是单跳、群组只有一个成员、这个成员是内核节点、没有分流规则（D99：分流要引擎看
/// 域名）。返回（网段的编号 N，接口编号 K），按网段在配置里的顺序
pub fn fast_segments(m: &Model, plan: &Plan) -> Vec<(u8, usize)> {
    if !m.split_rules.is_empty() {
        return vec![];
    }
    m.segments
        .iter()
        .filter_map(|s| {
            let c = m.chain(m.segment_chain(s))?;
            let [gid] = c.hops.as_slice() else { return None };
            let g = m.group(gid)?;
            let [nid] = g.members.as_slice() else { return None };
            Some((s.index, plan.get(nid)?.index))
        })
        .collect()
}

/// 走快速通道的网段（编号）此刻用的线路，按网段的顺序、去掉重复的（状态里的 fast_lines，总览显示"快速通道"）
pub fn fast_lines(m: &Model, segs: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in m.segments.iter().filter(|s| segs.contains(&s.index)) {
        let c = m.segment_chain(s);
        if !out.iter().any(|x| x == c) {
            out.push(c.to_string());
        }
    }
    out
}

/// 线路的最后一跳里有没有内核节点：有的话这条线路不提供 IPv6（接口只加 IPv4 地址，§9），网段按不提供 IPv6 处理
pub fn kernel_last_hop(m: &Model, chain: &str, plan: &Plan) -> bool {
    m.chain(chain)
        .and_then(|c| c.hops.last())
        .and_then(|g| m.group(g))
        .is_some_and(|g| g.members.iter().any(|n| plan.get(n).is_some()))
}

/// 内核节点和快速通道此刻的样子：换线路时它变了就整个配置事务重来（daemon 的 switch_line）
pub fn live_state(m: &Model, plan: &Plan) -> (Vec<usize>, Vec<(u8, usize)>) {
    (live(m, plan).iter().map(|k| k.index).collect(), fast_segments(m, plan))
}

/// 全局模式下换线路时，内核节点或快速通道变不变（变了要走完整的配置事务）
pub fn switch_changes(old: &Model, new: &Model, caps: Caps) -> bool {
    if old.exit_mode.mode != Mode::Global {
        return false;
    }
    let (po, pn) = (plan(old, caps), plan(new, caps));
    live_state(old, &po) != live_state(new, &pn)
}

/// 接口的 MTU：节点写了就用它；没写时 1408，AmneziaWG 再减去 S4；都不低于 1280
pub fn mtu(n: &Node) -> u32 {
    let Protocol::Wireguard { mtu, awg, .. } = &n.protocol else { return DEFAULT_MTU };
    let pad = awg.as_ref().map_or(0, |a| a.transport_padding());
    mtu.unwrap_or_else(|| DEFAULT_MTU.saturating_sub(pad)).max(MIN_MTU)
}

/// 对端地址：第一跳按上联的地址族用的第一个地址（和白名单一样，§6.10）
pub fn endpoint(n: &Node, fam: Family) -> Option<IpAddr> {
    usable_addresses(n, 1, fam).into_iter().next()
}

/// 交给 `wg setconf`/`awg setconf` 的配置（私钥、预共享密钥、AmneziaWG 参数都在里面：只写进 root 才能读的临时
/// 文件，读完马上删，不进日志）。密钥、参数不合法时是 None（检查已经拦下，这里再核对一遍：一行里多出换行就成了
/// 另一项设置）
pub fn setconf_text(n: &Node, ep: IpAddr) -> Option<String> {
    let Protocol::Wireguard { private_key, peer_public_key, pre_shared_key, awg, .. } = &n.protocol else {
        return None;
    };
    if !wg_key_ok(private_key)
        || !wg_key_ok(peer_public_key)
        || pre_shared_key.as_deref().is_some_and(|k| !wg_key_ok(k))
    {
        return None;
    }
    if awg.as_ref().is_some_and(|a| a.problem().is_some()) {
        return None;
    }
    let mut s = String::from("[Interface]\n");
    s += &format!("PrivateKey = {private_key}\nFwMark = {FWMARK}\n");
    for line in awg.iter().flat_map(|a| a.conf_lines()) {
        s += &line;
        s.push('\n');
    }
    s += &format!("\n[Peer]\nPublicKey = {peer_public_key}\n");
    if let Some(psk) = pre_shared_key {
        s += &format!("PresharedKey = {psk}\n");
    }
    let ep = match ep {
        IpAddr::V4(a) => format!("{a}:{}", n.port),
        IpAddr::V6(a) => format!("[{a}]:{}", n.port),
    };
    s += &format!("Endpoint = {ep}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {KEEPALIVE}\n");
    Some(s)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::{AwgParams, Chain, Group, Policy, Segment, SplitRule};

    const SK: &str = "YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=";
    const PK: &str = "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=";

    fn wg(id: &str, awg: Option<AwgParams>, local: &[&str]) -> Node {
        Node {
            id: id.into(),
            name: id.into(),
            addresses: vec!["198.51.100.7".parse().unwrap()],
            host: None,
            port: 51820,
            protocol: Protocol::Wireguard {
                private_key: SK.into(),
                peer_public_key: PK.into(),
                pre_shared_key: None,
                local_address: local.iter().map(|s| s.to_string()).collect(),
                mtu: None,
                awg,
            },
            operator: None,
            exit_ipv6: false,
            renamed: false,
        }
    }

    fn ss(id: &str) -> Node {
        Node {
            id: id.into(),
            name: id.into(),
            addresses: vec!["198.51.100.8".parse().unwrap()],
            host: None,
            port: 8388,
            protocol: Protocol::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".into(),
                password: "FDKK41s5QDHiFBfdDFmyCA==".into(),
                plugin: None,
                shadow_tls: None,
                udp_over_tcp: None,
            },
            operator: None,
            exit_ipv6: false,
            renamed: false,
        }
    }

    fn group(id: &str, members: &[&str]) -> Group {
        Group {
            id: id.into(),
            name: id.into(),
            members: members.iter().map(|s| s.to_string()).collect(),
            policy: Policy::Manual,
            selected: None,
            exit_countries: vec![],
        }
    }

    fn chain(id: &str, hops: &[&str]) -> Chain {
        Chain { id: id.into(), name: id.into(), hops: hops.iter().map(|s| s.to_string()).collect(), exit: None }
    }

    fn seg(index: u8) -> Segment {
        Segment { id: format!("s{index}"), index, name: "s".into(), chain: None, mgmt: true }
    }

    fn awg() -> Option<AwgParams> {
        Some(AwgParams {
            jc: Some(4),
            jmin: Some(40),
            jmax: Some(70),
            s1: Some(52),
            s2: Some(31),
            ..Default::default()
        })
    }

    pub(crate) const BOTH: Caps = Caps { wireguard: true, amneziawg: true };

    /// a：AmneziaWG 单跳；w：普通 WireGuard 单跳；x：普通 WireGuard 在第二跳；p：代理
    pub(crate) fn model() -> Model {
        let mut m = Model::skeleton(vec!["eth0".into()]);
        m.nodes = vec![
            wg("w", None, &["10.7.0.2/32"]),
            wg("a", awg(), &["10.8.0.2/24"]),
            wg("x", None, &["10.9.0.2/32"]),
            ss("p"),
        ];
        m.groups = vec![group("ga", &["a"]), group("gw", &["w"]), group("gx", &["x"]), group("gp", &["p"])];
        m.chains = vec![chain("la", &["ga"]), chain("lw", &["gw"]), chain("lx", &["gp", "gx"]), chain("lp", &["gp"])];
        m.exit_mode.active = "la".into();
        m.system_chain = "la".into();
        m.segments = vec![seg(1), seg(2)];
        m
    }

    #[test]
    fn awg_first_then_eligible_plain_wireguard() {
        let m = model();
        let p = plan(&m, BOTH);
        let got: Vec<(&str, usize, bool)> = p.nodes.iter().map(|k| (k.node.as_str(), k.index, k.awg)).collect();
        assert_eq!(got, vec![("a", 0, true), ("w", 1, false)]);
        assert_eq!(p.get("w").unwrap().iface(), "mwg1");
        // 没有 wireguard 模块：普通 WireGuard 都由引擎跑，AmneziaWG 照样算（配置事务再报 awg_unavailable）
        let p = plan(&m, Caps::default());
        assert_eq!(p.nodes.len(), 1);
        assert!(p.has_awg());
    }

    #[test]
    fn plain_wireguard_stays_in_the_engine_when_shared_deep_or_v6() {
        let mut m = model();
        // 群组里不止一个成员
        m.groups[1].members.push("p".into());
        assert!(plan(&m, BOTH).get("w").is_none());
        // 也在某条线路的第二跳
        let mut m = model();
        m.chains.push(chain("ld", &["gp", "gw"]));
        assert!(plan(&m, BOTH).get("w").is_none());
        // 隧道地址里有 IPv6
        let mut m = model();
        m.nodes[0] = wg("w", None, &["10.7.0.2/32", "fd00::2/128"]);
        assert!(plan(&m, BOTH).get("w").is_none());
        // 第二跳的 x 从不在内核里跑，也不在线路里的不算
        let mut m = model();
        m.nodes.push(wg("y", awg(), &["10.10.0.2/32"]));
        assert!(plan(&m, BOTH).get("x").is_none() && plan(&m, BOTH).get("y").is_none());
    }

    #[test]
    fn at_most_eight_kernel_nodes() {
        let mut m = model();
        for i in 0..9 {
            let id = format!("w{i}");
            m.nodes.push(wg(&id, None, &["10.7.0.3/32"]));
            m.groups.push(group(&format!("g{i}"), &[&id]));
            m.chains.push(chain(&format!("l{i}"), &[&format!("g{i}")]));
        }
        let p = plan(&m, BOTH);
        assert_eq!(p.nodes.len(), MAX_IFACES);
        assert_eq!(p.nodes[7].node, "w5");
        assert_eq!(p.nodes[7].iface(), "mwg7");
    }

    #[test]
    fn only_routed_lines_get_interfaces() {
        let m = model();
        let p = plan(&m, BOTH);
        let live: Vec<&str> = live(&m, &p).iter().map(|k| k.node.as_str()).collect();
        assert_eq!(live, vec!["a"]);
        let mut m2 = m.clone();
        m2.exit_mode.active = "lw".into();
        m2.system_chain = "lw".into();
        assert!(switch_changes(&m, &m2, BOTH));
        // 代理线路之间换：内核节点、快速通道都不变
        let mut a = m.clone();
        a.exit_mode.active = "lp".into();
        a.system_chain = "lp".into();
        let mut b = a.clone();
        b.exit_mode.active = "lx".into();
        assert!(!switch_changes(&a, &b, BOTH));
    }

    #[test]
    fn fast_segments_need_a_single_hop_single_member_kernel_line_and_no_split_rules() {
        let mut m = model();
        let p = plan(&m, BOTH);
        assert_eq!(fast_segments(&m, &p), vec![(1, 0), (2, 0)]);
        m.exit_mode.mode = Mode::PerSegment;
        m.segments[0].chain = Some("lw".into());
        m.segments[1].chain = Some("lx".into());
        assert_eq!(fast_segments(&m, &p), vec![(1, 1)]);
        m.split_rules.push(SplitRule {
            id: "r".into(),
            name: "r".into(),
            chain: "lp".into(),
            domains: vec!["example.net".into()],
            suffixes: vec![],
            keywords: vec![],
            cidrs: vec![],
        });
        assert!(fast_segments(&m, &p).is_empty());
    }

    #[test]
    fn fast_lines_follow_the_model_when_switching_needs_no_rebuild() {
        // 两条单跳线路用同一个群组（AmneziaWG 节点 a）：换线路时内核节点、快速通道都不变，不重建（不重跑
        // kwg_up），状态里的线路照样跟着当前线路变
        let mut m = model();
        m.chains.push(chain("la2", &["ga"]));
        let p = plan(&m, BOTH);
        let segs: Vec<u8> = fast_segments(&m, &p).into_iter().map(|(s, _)| s).collect();
        assert_eq!(fast_lines(&m, &segs), vec!["la".to_string()]);
        let mut m2 = m.clone();
        m2.exit_mode.active = "la2".into();
        m2.system_chain = "la2".into();
        assert!(!switch_changes(&m, &m2, BOTH));
        assert_eq!(fast_lines(&m2, &segs), vec!["la2".to_string()]);
        // 按网段模式：只列走快速通道的网段用的线路，不重复
        m2.exit_mode.mode = Mode::PerSegment;
        m2.segments[0].chain = Some("lw".into());
        m2.segments[1].chain = Some("lw".into());
        assert_eq!(fast_lines(&m2, &[1, 2]), vec!["lw".to_string()]);
        assert!(fast_lines(&m2, &[]).is_empty());
    }

    fn codes(m: &Model) -> Vec<(String, String, String)> {
        crate::check::check(m).into_iter().map(|i| (i.code.to_string(), i.object, i.detail)).collect()
    }

    #[test]
    fn checks_for_amneziawg_and_keys() {
        let m = model();
        let c = codes(&m);
        assert!(!c.iter().any(|(k, ..)| k.starts_with("awg_") || k == "wg_key_invalid"), "{c:?}");
        // 换了包头、加了填充的 AmneziaWG 不算容易识别；普通 WireGuard 照旧算
        assert!(!c.iter().any(|(k, id, d)| k == "entry_protocol_identifiable" && id == "la" && d == "a"));
        let mut w = m.clone();
        w.exit_mode.active = "lw".into();
        assert!(codes(&w).iter().any(|(k, id, _)| k == "entry_protocol_identifiable" && id == "lw"));
        // 第二跳
        let mut m2 = m.clone();
        m2.chains.push(chain("ld", &["gp", "ga"]));
        assert!(codes(&m2).contains(&("awg_not_first_hop".into(), "ld".into(), "a".into())));
        // 参数、密钥、只有 IPv6 的隧道地址
        let mut m3 = m.clone();
        if let Protocol::Wireguard { awg: Some(p), private_key, pre_shared_key, local_address, .. } =
            &mut m3.nodes[1].protocol
        {
            p.jc = Some(200);
            *private_key = "short=".into();
            *pre_shared_key = Some("x".repeat(44));
            *local_address = vec!["fd00::2/128".into()];
        }
        let c = codes(&m3);
        for want in [
            ("awg_param_invalid", "jc"),
            ("wg_key_invalid", "private_key"),
            ("wg_key_invalid", "pre_shared_key"),
            ("awg_no_ipv4", ""),
        ] {
            assert!(c.contains(&(want.0.into(), "a".into(), want.1.into())), "{want:?} {c:?}");
        }
        // 用在线路里的 AmneziaWG 节点超过 8 个
        let mut m4 = m.clone();
        for i in 0..8 {
            let id = format!("a{i}");
            m4.nodes.push(wg(&id, awg(), &["10.8.0.3/32"]));
            m4.groups.push(group(&format!("g{i}"), &[&id]));
            m4.chains.push(chain(&format!("l{i}"), &[&format!("g{i}")]));
        }
        assert!(codes(&m4).contains(&("awg_too_many".into(), "".into(), "9".into())));
    }

    #[test]
    fn guard_sets_for_kernel_nodes() {
        use crate::guard::{desired, to_nft, to_nft_for, Entry, Loaded, L4};
        let m = model();
        let s = desired(&m, Family::V4, BOTH);
        let ep = Entry { addr: "198.51.100.7".parse().unwrap(), l4: L4::Udp, ports: (51820, 51820) };
        // AmneziaWG 在内核里跑：对端进 wg_entry，不进引擎的 sb_entry
        assert_eq!(s.wg_entry, [ep].into());
        assert!(!s.sb_entry.contains(&ep), "{:?}", s.sb_entry);
        assert_eq!(s.wg_ifaces, ["mwg0".to_string()].into());
        assert_eq!(s.fast_marks, [("seg1".to_string(), 0x4d60), ("seg2".to_string(), 0x4d60)].into());
        let nft = to_nft(&s);
        for want in [
            "add element inet guard wg_entry { 198.51.100.7 . udp . 51820 }\n",
            "add element inet guard wg_marks { 0x00004d57 }\n",
            "add element inet guard wg_ifaces { \"mwg0\" }\n",
            "add element inet guard fast_ifaces { \"seg1\", \"seg2\" }\n",
            "flush map inet guard fast_marks\nadd element inet guard fast_marks { \"seg1\" : 0x00004d60, \"seg2\" : 0x00004d60 }\n",
            "flush set inet guard wg_entry6\n",
        ] {
            assert!(nft.contains(want), "{want}\n{nft}");
        }
        assert!(nft.contains("add element netdev guard_nd nd_entry { 198.51.100.7 . udp . 51820"), "{nft}");
        // 换到普通 WireGuard 的线路：它也在内核里，第二个接口
        let mut w = m.clone();
        w.exit_mode.active = "lw".into();
        w.system_chain = "lw".into();
        let sw = desired(&w, Family::V4, BOTH);
        assert_eq!(sw.wg_ifaces, ["mwg1".to_string()].into());
        assert_eq!(sw.fast_marks.get("seg1"), Some(&0x4d61));
        // 设备没有 wireguard 模块：它由引擎跑，对端进 sb_entry
        let se = desired(&w, Family::V4, Caps::default());
        assert!(se.wg_entry.is_empty() && se.wg_ifaces.is_empty() && se.fast_marks.is_empty());
        assert!(se.sb_entry.iter().any(|e| e.ports == (51820, 51820)));
        // 事务进行中的并集：两个接口都放行；快速通道只留两份里标记一样的网段，换了接口的落到 tunnel 表（经引擎）
        let u = s.clone().union(&sw);
        assert_eq!(u.wg_ifaces.len(), 2);
        assert_eq!(u.fast_marks.get("seg1"), None);
        assert_eq!(s.clone().union(&s).fast_marks, s.fast_marks);
        assert!(s.clone().union(&se).fast_marks.is_empty() && se.clone().union(&s).fast_marks.is_empty());
        // 旧版 guard 没有快速通道的规则：这几个集合写成空的，不碰 fast_marks、wg_entry6
        let old = to_nft_for(&s, Loaded { kwg: false, ..Loaded::default() });
        assert!(
            old.contains("flush set inet guard wg_entry\n") && !old.contains("add element inet guard wg_"),
            "{old}"
        );
        assert!(!old.contains("fast_marks") && !old.contains("wg_entry6"), "{old}");
        // 没有内核节点：标记集合也是空的
        let plain = to_nft(&se);
        assert!(
            plain.contains("flush set inet guard wg_marks\n") && !plain.contains("add element inet guard wg_marks")
        );
    }

    #[test]
    fn engine_binds_kernel_nodes_and_resolves_fast_segments() {
        use crate::singbox::{generate, Options};
        use serde_json::{json, Value};
        let mut m = model();
        // 两个地址的 AmneziaWG 节点：每个地址的标签都绑 mwg0（接口只连第一个地址）
        m.nodes[1].addresses.push("198.51.100.9".parse().unwrap());
        let opt = Options { kernel: BOTH, ..Default::default() };
        let cfg = generate(&m, &opt).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        let bound: Vec<(&str, &str)> = outs
            .iter()
            .filter(|o| o["type"] == "direct" && o.get("bind_interface").is_some())
            .map(|o| (o["tag"].as_str().unwrap(), o["bind_interface"].as_str().unwrap()))
            .collect();
        assert_eq!(bound, vec![("la.h1.a.0", "mwg0"), ("la.h1.a.1", "mwg0"), ("lw.h1.w", "mwg1")]);
        // 内核节点不再是引擎里的 WireGuard 端点；第二跳的普通 WireGuard（x）照旧
        let eps: Vec<&str> = cfg["endpoints"]
            .as_array()
            .map(|a| a.iter().map(|e| e["tag"].as_str().unwrap()).collect())
            .unwrap_or_default();
        assert_eq!(eps, vec!["lx.h2.x"]);
        // 快速通道的两个网段：AAAA 查询回答没有记录，别的查询经线路解析，写在 FakeIP 之前；不用 strategy
        let rules = cfg["dns"]["rules"].as_array().unwrap();
        for (i, seg) in [(0, "seg1"), (2, "seg2")] {
            assert_eq!(rules[i]["query_type"], json!(["AAAA"]));
            assert_eq!((&rules[i]["action"], &rules[i]["rcode"]), (&json!("predefined"), &json!("NOERROR")));
            assert_eq!(rules[i + 1]["server"], format!("remote-{seg}"));
            assert_eq!(rules[i]["source_ip_cidr"], rules[i + 1]["source_ip_cidr"]);
        }
        assert_eq!(rules[4]["server"], "fakeip");
        assert!(!rules.iter().any(|r| r.get("strategy").is_some()));
        // 网段的客户端连接照旧先在设备上解析（FakeIP 缓存在设备上的，经引擎走）
        let route = cfg["route"]["rules"].as_array().unwrap();
        assert!(route.iter().any(|r| r["action"] == "resolve" && r["server"] == "remote-seg1"));
        // 设备没有 wireguard 模块：普通 WireGuard 由引擎跑；AmneziaWG 照样绑接口（没有模块时配置事务先拒绝）
        let cfg = generate(&m, &Options::default()).unwrap();
        let eps: Vec<&Value> = cfg["endpoints"].as_array().unwrap().iter().collect();
        assert!(eps.iter().any(|e| e["tag"] == "lw.h1.w" && e["type"] == "wireguard"));
        assert!(!eps.iter().any(|e| e["tag"].as_str().unwrap().contains(".a.")));
        // 有分流规则：不走快速通道，没有只要 IPv4 的那几条
        let mut sp = m.clone();
        sp.split_rules.push(SplitRule {
            id: "r".into(),
            name: "r".into(),
            chain: "lp".into(),
            domains: vec!["example.com".into()],
            suffixes: vec![],
            keywords: vec![],
            cidrs: vec![],
        });
        let cfg = generate(&sp, &opt).unwrap();
        assert!(!cfg["dns"]["rules"].as_array().unwrap().iter().any(|r| r["action"] == "predefined"));
        // 最后一跳是内核节点：网段不提供 IPv6
        let mut v6 = m.clone();
        v6.ula_prefix = Some("fdaa:bbbb:cccc::/48".into());
        for n in v6.nodes.iter_mut() {
            n.exit_ipv6 = true;
        }
        let g = crate::guard::desired(&v6, Family::V4, BOTH);
        assert!(g.nov6_ifaces.contains("seg1"));
        let g = crate::guard::desired(&v6, Family::V4, Caps::default());
        assert!(g.nov6_ifaces.contains("seg1"), "AmneziaWG 节点不管有没有模块都在内核里");
        let mut lx = v6.clone();
        lx.exit_mode.active = "lx".into();
        lx.system_chain = "lx".into();
        assert!(!crate::guard::desired(&lx, Family::V4, BOTH).nov6_ifaces.contains("seg1"));
    }

    #[test]
    fn mtu_and_setconf() {
        let m = model();
        let a = m.node("a").unwrap();
        assert_eq!(mtu(m.node("w").unwrap()), 1408);
        let mut b = a.clone();
        if let Protocol::Wireguard { awg: Some(p), .. } = &mut b.protocol {
            p.s4 = Some(32);
        }
        assert_eq!(mtu(&b), 1376);
        if let Protocol::Wireguard { awg: Some(p), .. } = &mut b.protocol {
            p.s4 = Some(500);
        }
        assert_eq!(mtu(&b), 1280);
        let ep = endpoint(a, Family::V4).unwrap();
        let t = setconf_text(a, ep).unwrap();
        assert!(t.starts_with("[Interface]\nPrivateKey = YNXt"));
        assert!(t.contains("FwMark = 19799\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 52\nS2 = 31\n\n[Peer]\n"));
        assert!(t.ends_with("Endpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"));
        let w = setconf_text(m.node("w").unwrap(), ep).unwrap();
        assert!(!w.contains("Jc"));
        // 密钥里多出换行、参数不合法：不生成
        let mut bad = a.clone();
        if let Protocol::Wireguard { pre_shared_key, .. } = &mut bad.protocol {
            *pre_shared_key = Some(format!("{SK}\nEndpoint = 1.2.3.4:5"));
        }
        assert!(setconf_text(&bad, ep).is_none());
        let mut bad = a.clone();
        if let Protocol::Wireguard { awg: Some(p), .. } = &mut bad.protocol {
            p.i1 = Some("<b 0x01>\nPrivateKey = x".into());
        }
        assert!(setconf_text(&bad, ep).is_none());
        assert_eq!(local_v4(a), vec![Ipv4Addr::new(10, 8, 0, 2)]);
    }
}
