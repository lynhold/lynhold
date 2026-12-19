//! 从数据模型推导 guard 里各集合的期望内容（DESIGN.md §7.2、§7.4）。
//!
//! privd 只增删集合元素，不改规则。这里输出一个 nft 脚本：先清空、再加入，
//! 在一个 `nft -f` 事务里原子完成。

use crate::kwg;
use crate::model::{device_addr_v4, device_addr_v6, Model, Protocol};
use crate::singbox::{dial_addresses, Family};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum L4 {
    Tcp,
    Udp,
}

impl L4 {
    pub fn as_str(self) -> &'static str {
        match self {
            L4::Tcp => "tcp",
            L4::Udp => "udp",
        }
    }
}

/// 白名单里的一项：第一跳的地址 . 协议 . 端口（或端口段）。IPv4 的进 sb_entry 这一类集合，IPv6 的进带 6 的那一份
/// （只给 IPv6 的上联，D115）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    pub addr: IpAddr,
    pub l4: L4,
    pub ports: (u16, u16),
}

impl Entry {
    /// PPPoE 帧里面的白名单用原始偏移匹配，元素是整数：地址 . 协议号 . 端口（guard.nft 的 nd_pppoe_entry）。
    /// 只有 IPv4（拨号不做 IPv6，D75）：IPv6 的一项是 None
    pub fn nft_raw(&self) -> Option<String> {
        let IpAddr::V4(addr) = self.addr else { return None };
        let p = if self.ports.0 == self.ports.1 {
            self.ports.0.to_string()
        } else {
            format!("{}-{}", self.ports.0, self.ports.1)
        };
        let proto = match self.l4 {
            L4::Tcp => 6,
            L4::Udp => 17,
        };
        Some(format!("0x{:08x} . {proto} . {p}", u32::from(addr)))
    }
    pub fn nft(&self) -> String {
        let p = if self.ports.0 == self.ports.1 {
            self.ports.0.to_string()
        } else {
            format!("{}-{}", self.ports.0, self.ports.1)
        };
        format!("{} . {} . {}", self.addr, self.l4.as_str(), p)
    }
    pub fn contains(&self, addr: IpAddr, l4: L4, port: u16) -> bool {
        self.addr == addr && self.l4 == l4 && self.ports.0 <= port && port <= self.ports.1
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardSets {
    /// sing-box 负责的第一跳（inet guard sb_entry）；网卡层 nd_entry 取它和 xr_entry 的并集。
    pub sb_entry: BTreeSet<Entry>,
    /// Xray 插件负责的第一跳（inet guard xr_entry、xr_entry6，D124）：只有 xray 用户能用
    pub xr_entry: BTreeSet<Entry>,
    pub uplink_ifaces: BTreeSet<String>,
    pub client_ifaces: BTreeSet<String>,
    pub mgmt_ifaces: BTreeSet<String>,
    pub noudp_ifaces: BTreeSet<String>,
    pub nov6_ifaces: BTreeSet<String>,
    /// 紧急断网的网段（§12.2）。数据模型里没有，由 privd 运行时决定。
    pub lockdown: BTreeSet<String>,
    /// privparse 可以连的控制面 SOCKS 端口（每条线路一个，§8.1）。
    pub ctl_socks: BTreeSet<u16>,
    /// 拨号的物理上联口（netdev guard_nd nd_pppoe，D75）：只有这些口放行 PPPoE 帧。
    pub pppoe_devs: BTreeSet<String>,
    /// 首次配置的引导解析这一步要连的地址 . 协议 . 端口（inet guard boot_entry，D76）。只有 privboot 的用户
    /// 能用；网卡层的 nd_entry（拨号时还有 nd_pppoe_entry）取 sb_entry 和它的并集。数据模型里没有，平时为空
    pub boot_entry: BTreeSet<Entry>,
    /// 各网段的 IPv4、IPv6 网段（bridge guard_br seg_v4、seg_v6，§7.3）：网桥只转发两端都在这里面的包。
    /// IPv6 里总有 fe80::/10（邻居发现、链路本地地址）
    pub seg_v4: BTreeSet<String>,
    pub seg_v6: BTreeSet<String>,
    /// 拉黑的设备（bridge guard_br blocked_macs，D131）：从它来的、发给它的帧在网桥上丢弃。配置锁着时为空
    pub blocked_macs: BTreeSet<String>,
    /// 网页登录（D114，§6.9）：检测的这几秒 privportal 要连的几项（inet guard portal_probe），网卡层的 nd_entry
    /// 取并集。数据模型里没有，平时为空
    pub portal_probe: BTreeSet<Entry>,
    /// portal_probe 的元素还剩几秒（nft 元素的超时）。为 0 时不写
    pub portal_probe_secs: u64,
    /// 登录窗口：那台设备（地址, MAC）、它的 DNS 改送哪里、还剩几秒（portal_clients、portal_ips、portal_dns）。平时为空
    pub portal_window: Option<PortalWindow>,
    /// 只给 IPv6、privd 打开了 IPv6 的上联口（inet guard uplink6_ifaces、netdev guard_nd nd_v6，D115、§6.10）：
    /// IPv6 的放行都要求网卡在这里面。数据模型里没有，由 privd 运行时决定，平时为空
    pub uplink6_ifaces: BTreeSet<String>,
    /// 内核里的 WireGuard、AmneziaWG 在用的对端（inet guard wg_entry、wg_entry6，D137）：只有带 FwMark 标记
    /// （wg_marks）的加密包能去；网卡层的 nd_entry 取并集。有它时 wg_marks 是 [`crate::kwg::FWMARK`]
    pub wg_entry: BTreeSet<Entry>,
    /// 在用的内核节点的接口 mwgK（wg_ifaces）：只有引擎能经它们发包，快速通道的网段经它们转发
    pub wg_ifaces: BTreeSet<String>,
    /// 快速通道：网段网桥 → 包的标记 0x4d60 + K（fast_ifaces 是它的键，map fast_marks）
    pub fast_marks: BTreeMap<String, u32>,
    /// 指定了线路的设备（D148，§8.7，inet guard line_macs）：只能带着自己的内部地址进隧道
    pub line_macs: BTreeSet<String>,
    /// 它们的内部地址：MAC → 最后一段（line_src、line_pairs、line_zones、line_back 和带 6 的几个）。不在这里的上不了网
    pub line_slots: BTreeMap<String, u8>,
    /// 线路不承载 UDP 的、不提供 IPv6 的（line_noudp、line_nov6）
    pub line_noudp: BTreeSet<String>,
    pub line_nov6: BTreeSet<String>,
}

/// 登录窗口在 guard 里的样子（D114）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalWindow {
    pub ip: Ipv4Addr,
    /// 小写、冒号分隔
    pub mac: String,
    pub dns: Option<Ipv4Addr>,
    pub secs: u64,
}

/// 网页登录窗口里那台设备的包带的标记（guard.nft 的 PORTAL_MARK，策略路由 1106 号规则，D114）
pub const PORTAL_MARK: u32 = 0x4d50;

/// 链路本地地址：网段之内的邻居发现、mDNS 都用它（bridge guard_br seg_v6）
pub const LINK_LOCAL_V6: &str = "fe80::/10";

/// 上联口此刻的地址（netdev guard_nd nd_src、nd_pppoe_src、nd_src6）：网卡层只放行源地址是出口网卡自己地址的包
/// （docs/sim-findings.md 发现 26）。按网卡分开，和三层的 `fib saddr . oif` 一样：地址必须在出这个包的那个网卡上。
/// 数据模型里没有，也不在 [`GuardSets`] 里：privd 按网卡上实际的地址单独维护（[`src_nft`]），配置事务的
/// 集合脚本不碰它，事务进行中上联口换了地址也不会被一份旧的覆盖
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UplinkSrc {
    /// 物理上联口自己的地址：（地址, 网卡）。nd_src
    pub ip: BTreeSet<(Ipv4Addr, String)>,
    /// 拨号的口：（ppp 网卡拿到的地址, PPPoE 帧走的物理口）。nd_pppoe_src，查 PPPoE 帧里面那个 IPv4 包
    pub pppoe: BTreeSet<(Ipv4Addr, String)>,
    /// 打开了 IPv6 的上联口自己的 IPv6 地址（链路本地的和全局的）：（地址, 网卡）。nd_src6（D115）
    pub ip6: BTreeSet<(Ipv6Addr, String)>,
}

/// 链路本地地址（fe80::/10）
pub fn is_link_local6(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

impl UplinkSrc {
    /// 没有能用的地址：没有 IPv4 地址，也没有 IPv6 的全局地址（链路本地地址出不了这条链路，不算）
    pub fn is_empty(&self) -> bool {
        self.ip.is_empty() && self.pppoe.is_empty() && self.global6().next().is_none()
    }

    /// IPv6 的全局地址（不是链路本地的）
    pub fn global6(&self) -> impl Iterator<Item = &(Ipv6Addr, String)> {
        self.ip6.iter().filter(|(a, _)| !is_link_local6(a))
    }

    /// 和上一次有地址时（`before`）比换了地址，用旧地址建的连接再也发不出去：IPv4 的地址变了，或者原来的 IPv6 全局地址
    /// 没了。多出来的 IPv6 地址不算（SLAAC 和 DHCPv6 的地址先后到），链路本地地址也不算
    pub fn replaces(&self, before: &UplinkSrc) -> bool {
        self.ip != before.ip || self.pppoe != before.pppoe || before.global6().any(|x| !self.ip6.contains(x))
    }
}

impl std::fmt::Display for UplinkSrc {
    /// 写日志用："192.168.1.50 eth1, 100.64.1.2 eth1（拨号）, eth1 的 IPv6 地址 3 个"，没有地址时是"无"。
    /// IPv6 地址只记个数（§6.10：日志不记上联的 IPv6 地址）
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut v6: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, d) in &self.ip6 {
            *v6.entry(d.as_str()).or_default() += 1;
        }
        let items: Vec<String> = self
            .ip
            .iter()
            .map(|(a, d)| format!("{a} {d}"))
            .chain(self.pppoe.iter().map(|(a, d)| format!("{a} {d}（拨号）")))
            .chain(v6.iter().map(|(d, n)| format!("{d} 的 IPv6 地址 {n} 个")))
            .collect();
        if items.is_empty() {
            f.write_str("无")
        } else {
            f.write_str(&items.join(", "))
        }
    }
}

impl GuardSets {
    /// 并集：切换线路时先让新旧两份白名单同时生效（§8.3 第 1 步），切换完再去掉旧的（第 7 步）。
    /// 限制类集合（noudp、nov6）取并集同样是"收紧先行"。
    pub fn union(mut self, other: &GuardSets) -> GuardSets {
        self.sb_entry.extend(other.sb_entry.iter().copied());
        self.xr_entry.extend(other.xr_entry.iter().copied());
        self.boot_entry.extend(other.boot_entry.iter().copied());
        self.portal_probe.extend(other.portal_probe.iter().copied());
        self.portal_probe_secs = self.portal_probe_secs.max(other.portal_probe_secs);
        if self.portal_window.is_none() {
            self.portal_window = other.portal_window.clone();
        }
        self.ctl_socks.extend(other.ctl_socks.iter().copied());
        // 内核节点（D137）：事务进行中新旧两份的对端、接口都放行。快速通道只留两份里都有、标记一样的网段：
        // 别的网段的包落到 tunnel 表，由正在跑的引擎按它的配置走。留一份里的标记的话，新引擎起来以后网段可能经
        // 另一条线路的接口出去（两个网段换了线路时），跳数、出口都不对，直到事务结束
        self.wg_entry.extend(other.wg_entry.iter().copied());
        self.wg_ifaces.extend(other.wg_ifaces.iter().cloned());
        self.fast_marks.retain(|k, v| other.fast_marks.get(k) == Some(v));
        // 指定了线路的设备（D148）：事务进行中正在跑的可能是新旧任何一个引擎，内部地址只留两份里一样的，新加的、去掉的
        // 设备在事务结束之前上不了网（在 line_macs 里、没有内部地址）。换线路时内部地址不变，由在跑的引擎按它的配置走
        self.line_slots.retain(|k, v| other.line_slots.get(k) == Some(v));
        for (a, b) in [
            (&mut self.uplink_ifaces, &other.uplink_ifaces),
            (&mut self.uplink6_ifaces, &other.uplink6_ifaces),
            (&mut self.client_ifaces, &other.client_ifaces),
            (&mut self.mgmt_ifaces, &other.mgmt_ifaces),
            (&mut self.noudp_ifaces, &other.noudp_ifaces),
            (&mut self.nov6_ifaces, &other.nov6_ifaces),
            (&mut self.lockdown, &other.lockdown),
            (&mut self.pppoe_devs, &other.pppoe_devs),
            (&mut self.seg_v4, &other.seg_v4),
            (&mut self.seg_v6, &other.seg_v6),
            // 拉黑名单取并集：事务进行中新旧名单里的都挡着（只会更严）
            (&mut self.blocked_macs, &other.blocked_macs),
            (&mut self.line_macs, &other.line_macs),
            (&mut self.line_noudp, &other.line_noudp),
            (&mut self.line_nov6, &other.line_nov6),
        ] {
            a.extend(b.iter().cloned());
        }
        self
    }
}

/// 一个节点做第一跳时，上联口上会出现哪些（协议, 端口段）。
pub fn transports(p: &Protocol, port: u16) -> Vec<(L4, (u16, u16))> {
    match p {
        // UDP 直接发往同一个端口（插件只管 TCP）；开着 UDP over TCP、带 ShadowTLS 时只有 TCP（D120）
        Protocol::Shadowsocks { shadow_tls, udp_over_tcp, .. } => {
            if shadow_tls.is_some() || udp_over_tcp.is_some() {
                vec![(L4::Tcp, (port, port))]
            } else {
                vec![(L4::Tcp, (port, port)), (L4::Udp, (port, port))]
            }
        }
        // 交给 Xray 的 mKCP、HTTP/3 的 XHTTP 经 UDP 连服务器（D124）
        Protocol::VlessReality { .. } | Protocol::Trojan { .. } | Protocol::Vmess { .. } | Protocol::Vless { .. }
            if p.xray_udp() =>
        {
            vec![(L4::Udp, (port, port))]
        }
        // UDP 也封装在这条 TCP 连接里（VLESS 的 XUDP、Trojan、VMess、AnyTLS、Snell 的 UDP，D116、D120）
        Protocol::VlessReality { .. }
        | Protocol::Trojan { .. }
        | Protocol::Vmess { .. }
        | Protocol::Vless { .. }
        | Protocol::Anytls { .. }
        | Protocol::Snell { .. } => vec![(L4::Tcp, (port, port))],
        Protocol::Tuic { .. } => vec![(L4::Udp, (port, port))],
        Protocol::Hysteria2 { hop_ports, .. } | Protocol::Hysteria { hop_ports, .. } => {
            let mut v = vec![(L4::Udp, (port, port))];
            if let Some(r) = hop_ports.as_deref().and_then(crate::check::parse_port_range) {
                v.push((L4::Udp, r));
            }
            v
        }
        Protocol::Wireguard { .. } => vec![(L4::Udp, (port, port))],
        // Tailscale 没有自己的地址和端口：做第一跳时放行的是声明的服务器（ts_entries）
        Protocol::Tailscale { .. } => vec![],
        // OpenVPN 按 `remote` 那几行的 udp 或 tcp 和端口（D121）
        Protocol::Openvpn { network, remotes, .. } => {
            let l4 = |n: &str| if n == "tcp" { L4::Tcp } else { L4::Udp };
            let mut v = vec![(l4(network), (port, port))];
            for r in remotes {
                let e = (l4(&r.network), (r.port, r.port));
                if !v.contains(&e) {
                    v.push(e);
                }
            }
            v
        }
        // OpenConnect：TLS 的 TCP 和 DTLS 的 UDP，通常同一个端口；DTLS 换了端口时 UDP 被挡住，客户端留在 TLS 上
        Protocol::Openconnect { .. } => vec![(L4::Tcp, (port, port)), (L4::Udp, (port, port))],
        // 只做内层（D121）：检查不让它们做第一跳；万一出现也只放行 TCP（UDP ASSOCIATE 的端口是服务器临时给的）
        Protocol::Socks { .. } | Protocol::Http { .. } | Protocol::Ssh { .. } => vec![(L4::Tcp, (port, port))],
    }
}

/// Tailscale 做第一跳时的白名单（D86）：声明的协调服务器、DERP 的 TCP 端口，和 STUN 的 UDP 端口（声明了的话）。
/// 别的（点对点的 UDP、别的 DERP、tailscale.com 的服务）都不在里面，由 guard 丢掉
pub fn ts_entries(p: &Protocol) -> Vec<Entry> {
    let Protocol::Tailscale { servers, .. } = p else { return vec![] };
    let mut v = Vec::new();
    for sv in servers {
        let addr = IpAddr::V4(sv.address);
        v.push(Entry { addr, l4: L4::Tcp, ports: (sv.tcp_port, sv.tcp_port) });
        if let Some(stun) = sv.stun_port {
            v.push(Entry { addr, l4: L4::Udp, ports: (stun, stun) });
        }
    }
    v
}

/// `fam`：上联此刻的地址族（D115，§6.10），第一跳的白名单和引擎配置用同一个。`caps`：设备的内核能建哪种
/// WireGuard 接口（D137），决定哪些节点在内核里跑
pub fn desired(m: &Model, fam: Family, caps: kwg::Caps) -> GuardSets {
    let mut s = GuardSets::default();
    let plan = kwg::plan(m, caps);
    let live = kwg::live(m, &plan);

    // 白名单：当前生效的线路、分流规则和设备用到的线路（D99、D148），第一跳群组里的全部成员（§7.2"白名单的范围"）
    for c in m.routed_chains() {
        let Some(g) = c.hops.first().and_then(|g| m.group(g)) else { continue };
        for nid in &g.members {
            let Some(n) = m.node(nid) else { continue };
            // 内核节点（D137）：只有内核里的 WireGuard 连它（带标记的加密包），引擎的用户不能；只连一个地址
            if live.iter().any(|k| k.node == n.id) {
                if let Some(ep) = kwg::endpoint(n, fam) {
                    s.wg_entry.insert(Entry { addr: ep, l4: L4::Udp, ports: (n.port, n.port) });
                }
                continue;
            }
            s.sb_entry.extend(ts_entries(&n.protocol));
            // 交给 Xray 的节点由 xray 用户去连（D124）
            let set = if n.protocol.xray() { &mut s.xr_entry } else { &mut s.sb_entry };
            for a in dial_addresses(n, 1, fam) {
                for (l4, ports) in transports(&n.protocol, n.port) {
                    set.insert(Entry { addr: a, l4, ports });
                }
            }
        }
    }

    s.uplink_ifaces.extend(m.uplinks.iter().cloned());
    // 拨号：IP 包从 ppp-<网卡> 出去，它同样是上联口；物理口上放行 PPPoE 帧（D75）
    for d in m.pppoe_devs() {
        s.uplink_ifaces.insert(crate::model::ppp_ifname(d));
        s.pppoe_devs.insert(d.to_string());
    }
    s.ctl_socks = crate::singbox::control_inbounds(m).into_iter().filter(|c| c.per_line).map(|c| c.port).collect();
    s.seg_v6.insert(LINK_LOCAL_V6.into());
    s.blocked_macs = m.blocked_macs().map(str::to_string).collect();
    // 最后一跳是内核节点的线路不提供 IPv6（接口只有 IPv4 地址，D137）
    let no_ipv6 = |chain: &str| {
        m.ula_prefix.is_none() || !chain_provides_ipv6(m, chain) || kwg::kernel_last_hop(m, chain, &plan)
    };
    for seg in &m.segments {
        let br = seg.bridge();
        s.seg_v4.insert(seg.cidr_v4());
        if let Some((net, _)) = m.segment_v6(seg) {
            s.seg_v6.insert(net);
        }
        s.client_ifaces.insert(br.clone());
        if seg.mgmt {
            s.mgmt_ifaces.insert(br.clone());
        }
        let chain = m.segment_chain(seg);
        if !chain_carries_udp(m, chain) {
            s.noudp_ifaces.insert(br.clone());
        }
        if no_ipv6(chain) {
            s.nov6_ifaces.insert(br);
        }
    }
    // 指定了线路的设备（D148）：UDP、IPv6 按它自己的线路
    for (mac, line) in m.device_lines() {
        s.line_macs.insert(mac.to_string());
        s.line_slots.insert(mac.to_string(), line.slot);
        if !chain_carries_udp(m, &line.chain) {
            s.line_noudp.insert(mac.to_string());
        }
        if no_ipv6(&line.chain) {
            s.line_nov6.insert(mac.to_string());
        }
    }
    s.wg_ifaces = live.iter().map(|k| k.iface()).collect();
    for (index, k) in kwg::fast_segments(m, &plan) {
        if let Some(seg) = m.segments.iter().find(|x| x.index == index) {
            s.fast_marks.insert(seg.bridge(), kwg::fast_mark(k));
        }
    }
    s
}

/// 线路上任何一跳不承载 UDP，整条线路就不承载（D63）。
pub fn chain_carries_udp(m: &Model, chain: &str) -> bool {
    let Some(c) = m.chain(chain) else { return false };
    c.hops.iter().all(|g| {
        m.group(g).is_some_and(|g| g.members.iter().all(|n| m.node(n).is_some_and(|n| n.protocol.carries_udp())))
    })
}

/// 出口群组的所有成员都能访问 IPv6，线路才提供 IPv6（群组运行时可能选中任何一个成员）。
pub fn chain_provides_ipv6(m: &Model, chain: &str) -> bool {
    let Some(c) = m.chain(chain) else { return false };
    let Some(g) = c.hops.last().and_then(|g| m.group(g)) else { return false };
    g.members.iter().all(|n| m.node(n).is_some_and(|n| n.exit_ipv6))
}

/// 合并同一地址、同一协议上重叠或相邻的端口段。
///
/// nft 的区间集合不接受重叠的元素（例如 Hysteria2 的主端口落在跳跃端口段里），
/// 不合并的话整个事务会被拒绝。
pub fn merge_intervals(entries: &BTreeSet<Entry>) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    // BTreeSet 按 (addr, l4, ports) 排序，同一 (addr, l4) 的端口段按起点升序相邻
    for e in entries {
        match out.last_mut() {
            Some(last) if last.addr == e.addr && last.l4 == e.l4 && e.ports.0 <= last.ports.1.saturating_add(1) => {
                last.ports.1 = last.ports.1.max(e.ports.1);
            }
            _ => out.push(*e),
        }
    }
    out
}

/// 加载的 guard 里有哪些可选的集合（旧版 guard 没有，privd 就不碰它们）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    /// 拨号用的 nd_pppoe、nd_pppoe_entry（D75）
    pub pppoe: bool,
    /// 引导解析用的 boot_entry（D76）
    pub boot: bool,
    /// 网卡层查源地址用的 nd_src、nd_pppoe_src（docs/sim-findings.md 发现 26）
    pub src: bool,
    /// 二层表 bridge guard_br，和网卡层的 nd_client_ports、nd_uplinks（D107）
    pub bridge: bool,
    /// 网页登录的 portal_probe、portal_clients、portal_ips、portal_dns（D114）
    pub portal: bool,
    /// 只给 IPv6 的上联用的 uplink6_ifaces、sb_entry6、boot_entry6、portal_probe6 和网卡层的 nd_v6、nd_src6、nd_entry6
    /// （D115）。没有时 privd 不在上联口上打开 IPv6
    pub v6: bool,
    /// Xray 插件的 xr_entry6 和 xray 用户的回环规则（D124）
    pub xray: bool,
    /// 内核里的 WireGuard（D137）：wg_entry6、map fast_marks 和快速通道的规则。没有时 privd 不建内核节点
    pub kwg: bool,
    /// 给设备指定的线路（D148）：line_macs、line_src 这几个集合和它们的规则
    pub line: bool,
}

impl Default for Loaded {
    /// 本仓库的 guard/guard.nft：都有
    fn default() -> Self {
        Loaded { pppoe: true, boot: true, src: true, bridge: true, portal: true, v6: true, xray: true, kwg: true, line: true }
    }
}

/// 输出 nft 脚本：清空再加入，一个事务里原子生效。按本仓库的 guard（所有集合都在）。
pub fn to_nft(s: &GuardSets) -> String {
    to_nft_for(s, Loaded::default())
}

/// 与 guard/guard.nft 中 `no_public` 集合（inet guard 和 netdev guard_nd 各一份）保持一致，持续重申以防运行时被清空
/// 或删减（审计的指纹不看集合的元素）。测试 `no_public_matches_guard_nft_and_reserved_sets_start_empty` 核对两边一样
const NO_PUBLIC: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// guard.nft 里预留给以后的功能、v0.1 里一直是空的放行集合（tor 网桥、Snowflake，§7.2、§10）。privd 每次写集合时
/// 清空它们（to_nft_for）
pub const RESERVED_ALLOW: &[(&str, &str)] =
    &[("inet guard", "pt_entry"), ("inet guard", "sf_rdv"), ("inet guard", "sf_wide"), ("netdev guard_nd", "sf_wide")];

pub fn to_nft_for(s: &GuardSets, loaded: Loaded) -> String {
    let mut out = String::new();
    // 内核里的 WireGuard（D137）：旧版 guard 没有它的规则，这几个集合按空的写
    let none = GuardSets::default();
    let k = if loaded.kwg { s } else { &none };
    // 网卡层不分用户：放三层白名单（含内核里的 WireGuard 的对端）、引导解析这一步和网页登录检测这几秒的并集
    let mut nd: BTreeSet<Entry> = s.sb_entry.union(&s.xr_entry).copied().collect();
    nd.extend(k.wg_entry.iter().copied());
    if loaded.boot {
        nd.extend(s.boot_entry.iter().copied());
    }
    let probe_on = loaded.portal && s.portal_probe_secs > 0;
    if probe_on {
        nd.extend(s.portal_probe.iter().copied());
    }
    let nd_merged = merge_intervals(&nd);
    let set = |out: &mut String, family_table: &str, name: &str, items: &[String]| {
        let _ = writeln!(out, "flush set {family_table} {name}");
        if !items.is_empty() {
            let _ = writeln!(out, "add element {family_table} {name} {{ {} }}", items.join(", "));
        }
    };
    // 一份白名单按地址族写进两个集合：IPv4 的进 `name`，IPv6 的进 `name6`（旧版 guard 没有带 6 的，IPv6 的几项不写）
    let by_family = |out: &mut String, table: &str, name: &str, items: &[Entry], suffix: &str| {
        let pick = |v6: bool| -> Vec<String> {
            items.iter().filter(|e| e.addr.is_ipv6() == v6).map(|e| format!("{}{suffix}", e.nft())).collect()
        };
        set(out, table, name, &pick(false));
        if loaded.v6 {
            set(out, table, &format!("{name}6"), &pick(true));
        }
    };
    let quoted = |v: &BTreeSet<String>| v.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>();
    by_family(&mut out, "inet guard", "sb_entry", &merge_intervals(&s.sb_entry), "");
    // Xray（D124）：旧版 guard 没有 xr_entry6 时只写 IPv4 的
    let xr = merge_intervals(&s.xr_entry);
    set(
        &mut out,
        "inet guard",
        "xr_entry",
        &xr.iter().filter(|e| e.addr.is_ipv4()).map(Entry::nft).collect::<Vec<_>>(),
    );
    if loaded.xray && loaded.v6 {
        set(
            &mut out,
            "inet guard",
            "xr_entry6",
            &xr.iter().filter(|e| e.addr.is_ipv6()).map(Entry::nft).collect::<Vec<_>>(),
        );
    }
    by_family(&mut out, "netdev guard_nd", "nd_entry", &nd_merged, "");
    if loaded.boot {
        by_family(&mut out, "inet guard", "boot_entry", &merge_intervals(&s.boot_entry), "");
    }
    if loaded.portal {
        // 元素带超时（离截止还剩的时间）：privd 不在了，检测的放行和登录窗口也会到点自己消失（§6.9）
        let probe: Vec<Entry> = if probe_on { s.portal_probe.iter().copied().collect() } else { vec![] };
        by_family(&mut out, "inet guard", "portal_probe", &probe, &format!(" timeout {}s", s.portal_probe_secs));
        let w = s.portal_window.as_ref().filter(|w| w.secs > 0);
        let clients: Vec<String> = w.iter().map(|w| format!("{} . {} timeout {}s", w.ip, w.mac, w.secs)).collect();
        let ips: Vec<String> = w.iter().map(|w| format!("{} timeout {}s", w.ip, w.secs)).collect();
        set(&mut out, "inet guard", "portal_clients", &clients);
        set(&mut out, "inet guard", "portal_ips", &ips);
        let _ = writeln!(out, "flush map inet guard portal_dns");
        if let Some(dns) = w.and_then(|w| w.dns) {
            let _ = writeln!(out, "add element inet guard portal_dns {{ 0x{PORTAL_MARK:08x} : {dns} }}");
        }
    }
    if loaded.v6 {
        // 打开了 IPv6 的上联口：三层和网卡层各一份
        set(&mut out, "inet guard", "uplink6_ifaces", &quoted(&s.uplink6_ifaces));
        set(&mut out, "netdev guard_nd", "nd_v6", &quoted(&s.uplink6_ifaces));
    }
    set(&mut out, "inet guard", "uplink_ifaces", &quoted(&s.uplink_ifaces));
    set(&mut out, "inet guard", "client_ifaces", &quoted(&s.client_ifaces));
    set(&mut out, "inet guard", "mgmt_ifaces", &quoted(&s.mgmt_ifaces));
    set(&mut out, "inet guard", "noudp_ifaces", &quoted(&s.noudp_ifaces));
    set(&mut out, "inet guard", "nov6_ifaces", &quoted(&s.nov6_ifaces));
    set(&mut out, "inet guard", "lockdown", &quoted(&s.lockdown));
    set(&mut out, "inet guard", "ctl_socks", &s.ctl_socks.iter().map(u16::to_string).collect::<Vec<_>>());
    // 内核里的 WireGuard 和快速通道（D137）。旧版 guard 里 wg_entry、wg_marks、wg_ifaces、fast_ifaces 是预留的空集合，
    // 照样清空
    let wg = merge_intervals(&k.wg_entry);
    set(
        &mut out,
        "inet guard",
        "wg_entry",
        &wg.iter().filter(|e| e.addr.is_ipv4()).map(Entry::nft).collect::<Vec<_>>(),
    );
    if loaded.kwg && loaded.v6 {
        set(
            &mut out,
            "inet guard",
            "wg_entry6",
            &wg.iter().filter(|e| e.addr.is_ipv6()).map(Entry::nft).collect::<Vec<_>>(),
        );
    }
    let marks: Vec<String> = if wg.is_empty() { vec![] } else { vec![format!("0x{:08x}", kwg::FWMARK)] };
    set(&mut out, "inet guard", "wg_marks", &marks);
    set(&mut out, "inet guard", "wg_ifaces", &quoted(&k.wg_ifaces));
    set(&mut out, "inet guard", "fast_ifaces", &quoted(&k.fast_marks.keys().cloned().collect()));
    if loaded.kwg {
        let _ = writeln!(out, "flush map inet guard fast_marks");
        if !k.fast_marks.is_empty() {
            let items: Vec<String> = k.fast_marks.iter().map(|(br, m)| format!("\"{br}\" : 0x{m:08x}")).collect();
            let _ = writeln!(out, "add element inet guard fast_marks {{ {} }}", items.join(", "));
        }
    }
    // 指定了线路的设备（D148）。旧版 guard 没有这几个集合：没有这样的设备时不写；有的话照写，加载失败，配置不生效，
    // 不会当成没有指定、从默认线路出去
    if loaded.line || !s.line_macs.is_empty() {
        // guard 按帧头的原始偏移比（发现 96），元素是整数
        let raw = |mac: &str| format!("0x{}", mac.replace(':', ""));
        let macs = |v: &BTreeSet<String>| v.iter().map(|m| raw(m)).collect::<Vec<_>>();
        set(&mut out, "inet guard", "line_macs", &macs(&s.line_macs));
        set(&mut out, "inet guard", "line_noudp", &macs(&s.line_noudp));
        set(&mut out, "inet guard", "line_nov6", &macs(&s.line_nov6));
        // 每台设备一行：集合的种类、名字，和（源 MAC，内部地址的最后一段）怎么写成元素
        type Elem = fn(String, u8) -> String;
        let slot_sets: [(&str, &str, Elem); 7] = [
            ("map", "line_src", |mac, n| format!("{mac} : {}", device_addr_v4(n))),
            ("map", "line_src6", |mac, n| format!("{mac} : {}", device_addr_v6(n))),
            ("set", "line_pairs", |mac, n| format!("{mac} . {}", device_addr_v4(n))),
            ("set", "line_pairs6", |mac, n| format!("{mac} . {}", device_addr_v6(n))),
            // 连接跟踪的分区：编号就是内部地址的最后一段
            ("map", "line_zones", |mac, n| format!("{mac} : {n}")),
            ("map", "line_back", |_, n| format!("{} : {n}", device_addr_v4(n))),
            ("map", "line_back6", |_, n| format!("{} : {n}", device_addr_v6(n))),
        ];
        for (kind, name, elem) in slot_sets {
            let _ = writeln!(out, "flush {kind} inet guard {name}");
            if !s.line_slots.is_empty() {
                let v: Vec<String> = s.line_slots.iter().map(|(mac, n)| elem(raw(mac), *n)).collect();
                let _ = writeln!(out, "add element inet guard {name} {{ {} }}", v.join(", "));
            }
        }
    }
    // 审计的指纹不看集合的元素（guard_fingerprint 用 -t），集合的内容由 privd 每次写的时候改回来：
    // - 预留的放行集合（RESERVED_ALLOW）：v0.1 里没有用它们的功能，privd 从不往里放东西，应该一直是空的；
    //   有人往里加了就是开了口子，清空。以后哪个功能用上了，就从这里拿走、像 sb_entry 一样按期望状态写；
    // - 静态的集合（mgmt_ports、no_public）：按 guard.nft 里的内容重申；
    // - 拦截用的集合（netdev guard_nd 的 lockdown_ports，按物理口封锁，§7.4）不碰：清空它只会放松，
    //   有人往里加了只会多拦（发现 39 的 L4）
    for (table, name) in RESERVED_ALLOW {
        let _ = writeln!(out, "flush set {table} {name}");
    }
    set(&mut out, "inet guard", "mgmt_ports", &["80".into(), "443".into()]);
    let no_public: Vec<String> = NO_PUBLIC.iter().map(|s| (*s).to_string()).collect();
    set(&mut out, "inet guard", "no_public", &no_public);
    set(&mut out, "netdev guard_nd", "no_public", &no_public);
    if loaded.pppoe {
        // 没有拨号的口时两个集合都是空的：物理口上一个 PPPoE 帧都不放行
        let raw: Vec<String> =
            if s.pppoe_devs.is_empty() { vec![] } else { nd_merged.iter().filter_map(Entry::nft_raw).collect() };
        set(&mut out, "netdev guard_nd", "nd_pppoe", &quoted(&s.pppoe_devs));
        set(&mut out, "netdev guard_nd", "nd_pppoe_entry", &raw);
    }
    if loaded.bridge {
        // 网桥只转发本网段内部的流量（§7.3）；网卡层的上联优先用的上联口（含拨号的 ppp 网卡，网卡层用不上，无妨）
        let list = |v: &BTreeSet<String>| v.iter().cloned().collect::<Vec<_>>();
        set(&mut out, "bridge guard_br", "seg_v4", &list(&s.seg_v4));
        set(&mut out, "bridge guard_br", "seg_v6", &list(&s.seg_v6));
        set(&mut out, "bridge guard_br", "blocked_macs", &list(&s.blocked_macs));
        set(&mut out, "netdev guard_nd", "nd_uplinks", &quoted(&s.uplink_ifaces));
    }
    out
}

/// 隔离检测通过、放开的有线客户端口（bridge guard_br client_ports 和 netdev guard_nd nd_client_ports，§7.3、D107）：
/// 先清空再加入，两个集合在一个事务里。数据模型里没有、也不在 [`GuardSets`] 里：只有隔离检测和审计写，
/// 配置事务的集合脚本不碰它（取并集会把隔离中的口放开）
pub fn ports_nft(open: &BTreeSet<String>) -> String {
    let items: Vec<String> = open.iter().map(|d| format!("\"{d}\"")).collect();
    let mut out = String::new();
    for (table, name) in [("bridge guard_br", "client_ports"), ("netdev guard_nd", "nd_client_ports")] {
        let _ = writeln!(out, "flush set {table} {name}");
        if !items.is_empty() {
            let _ = writeln!(out, "add element {table} {name} {{ {} }}", items.join(", "));
        }
    }
    out
}

/// 网卡层的源地址集合（nd_src，和地址写成整数的 nd_pppoe_src；`v6` 时还有 nd_src6）：先清空再加入，一个事务。
/// 不碰别的集合（配置事务进行中也可以用）。元素是 地址 . 网卡
pub fn src_nft(src: &UplinkSrc, v6: bool) -> String {
    let mut out = String::new();
    let mut sets = vec![
        ("nd_src", src.ip.iter().map(|(a, d)| format!("{a} . \"{d}\"")).collect::<Vec<_>>()),
        ("nd_pppoe_src", src.pppoe.iter().map(|(a, d)| format!("0x{:08x} . \"{d}\"", u32::from(*a))).collect()),
    ];
    if v6 {
        sets.push(("nd_src6", src.ip6.iter().map(|(a, d)| format!("{a} . \"{d}\"")).collect()));
    }
    for (name, items) in sets {
        let _ = writeln!(out, "flush set netdev guard_nd {name}");
        if !items.is_empty() {
            let _ = writeln!(out, "add element netdev guard_nd {name} {{ {} }}", items.join(", "));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(a: [u8; 4], l4: L4, p: u16) -> Entry {
        Entry { addr: IpAddr::V4(Ipv4Addr::from(a)), l4, ports: (p, p) }
    }

    fn e6(a: &str, l4: L4, p: u16) -> Entry {
        Entry { addr: a.parse().unwrap(), l4, ports: (p, p) }
    }

    /// 只给 IPv6 的上联（D115）：白名单按地址族分到两个集合，网卡层同样；拨号的原始偏移白名单只有 IPv4；
    /// 打开了 IPv6 的口进 uplink6_ifaces 和 nd_v6
    #[test]
    fn v6_entries_go_to_the_v6_sets() {
        let mut s = GuardSets::default();
        s.sb_entry.insert(e([198, 51, 100, 10], L4::Tcp, 8388));
        s.sb_entry.insert(e6("2001:db8:6::10", L4::Tcp, 8388));
        s.sb_entry.insert(e6("2001:db8:64::c633:640a", L4::Udp, 8388));
        s.boot_entry.insert(e6("2001:db8:64::909:909", L4::Tcp, 443));
        s.portal_probe.insert(e6("2001:db8:6::53", L4::Udp, 53));
        s.portal_probe_secs = 7;
        s.pppoe_devs.insert("eth1".into());
        s.uplink6_ifaces.insert("eth1".into());
        let nft = to_nft(&s);
        let line = |name: &str| nft.lines().find(|l| l.starts_with(&format!("add element {name} "))).unwrap_or("");
        assert_eq!(line("inet guard sb_entry"), "add element inet guard sb_entry { 198.51.100.10 . tcp . 8388 }");
        assert_eq!(
            line("inet guard sb_entry6"),
            "add element inet guard sb_entry6 { 2001:db8:6::10 . tcp . 8388, 2001:db8:64::c633:640a . udp . 8388 }"
        );
        assert_eq!(
            line("inet guard boot_entry6"),
            "add element inet guard boot_entry6 { 2001:db8:64::909:909 . tcp . 443 }"
        );
        assert!(!nft.contains("add element inet guard boot_entry {"), "{nft}");
        assert_eq!(
            line("inet guard portal_probe6"),
            "add element inet guard portal_probe6 { 2001:db8:6::53 . udp . 53 timeout 7s }"
        );
        assert!(
            line("netdev guard_nd nd_entry").contains("198.51.100.10")
                && !line("netdev guard_nd nd_entry").contains(':')
        );
        for a in ["2001:db8:6::10", "2001:db8:64::c633:640a", "2001:db8:64::909:909", "2001:db8:6::53"] {
            assert!(line("netdev guard_nd nd_entry6").contains(a), "{a}: {nft}");
        }
        // 网卡层的元素不带超时（检测结束时 privd 整个集合重写）
        assert!(!line("netdev guard_nd nd_entry6").contains("timeout"), "{nft}");
        assert_eq!(
            line("netdev guard_nd nd_pppoe_entry"),
            "add element netdev guard_nd nd_pppoe_entry { 0xc633640a . 6 . 8388 }"
        );
        assert_eq!(line("inet guard uplink6_ifaces"), "add element inet guard uplink6_ifaces { \"eth1\" }");
        assert_eq!(line("netdev guard_nd nd_v6"), "add element netdev guard_nd nd_v6 { \"eth1\" }");
        // 平时：带 6 的集合都清空
        let nft = to_nft(&GuardSets::default());
        for name in [
            "inet guard sb_entry6",
            "inet guard boot_entry6",
            "inet guard portal_probe6",
            "inet guard uplink6_ifaces",
            "netdev guard_nd nd_entry6",
            "netdev guard_nd nd_v6",
        ] {
            assert!(nft.contains(&format!("flush set {name}\n")), "{name}: {nft}");
            assert!(!nft.contains(&format!("add element {name} ")), "{name}: {nft}");
        }
        // 旧版 guard 没有这些集合：不碰，IPv6 的几项不写
        let old = to_nft_for(&s, Loaded { v6: false, ..Loaded::default() });
        assert!(
            !old.contains("entry6") && !old.contains("uplink6") && !old.contains("nd_v6") && !old.contains("2001:"),
            "{old}"
        );
    }

    #[test]
    fn boot_entries_go_to_boot_set_and_nic_layer_only() {
        let mut s = GuardSets::default();
        s.sb_entry.insert(e([198, 51, 100, 10], L4::Tcp, 443));
        s.boot_entry.insert(e([9, 9, 9, 9], L4::Tcp, 443));
        s.pppoe_devs.insert("eth1".into());
        let nft = to_nft(&s);
        let line = |name: &str| nft.lines().find(|l| l.starts_with(&format!("add element {name} "))).unwrap_or("");
        assert!(
            line("inet guard sb_entry").contains("198.51.100.10") && !line("inet guard sb_entry").contains("9.9.9.9")
        );
        assert!(line("inet guard boot_entry").contains("9.9.9.9 . tcp . 443"));
        assert!(!line("inet guard boot_entry").contains("198.51.100.10"));
        // 网卡层是并集（拨号时 PPPoE 帧里面的白名单也一样）
        assert!(
            line("netdev guard_nd nd_entry").contains("9.9.9.9")
                && line("netdev guard_nd nd_entry").contains("198.51.100.10")
        );
        assert!(line("netdev guard_nd nd_pppoe_entry").contains("0x09090909 . 6 . 443"));
        // 平时（没有引导解析）boot_entry 被清空
        s.boot_entry.clear();
        let nft = to_nft(&s);
        assert!(
            nft.contains("flush set inet guard boot_entry\n") && !nft.contains("add element inet guard boot_entry")
        );
        assert!(!nft.contains("9.9.9.9"));
        // 旧版 guard 没有这个集合：不碰它
        assert!(!to_nft_for(
            &s,
            Loaded {
                pppoe: false,
                boot: false,
                src: false,
                bridge: false,
                portal: false,
                v6: false,
                xray: false,
                kwg: false,
                line: false
            }
        )
        .contains("boot_entry"));
    }

    #[test]
    fn uplink_source_sets() {
        let mut s = UplinkSrc::default();
        assert!(s.is_empty());
        // 没有地址（开机、DHCP 还没拿到）：两个集合都清空，网卡层只剩 0.0.0.0 的 DHCP 和地址探测能出去
        let nft = src_nft(&s, false);
        assert_eq!(nft, "flush set netdev guard_nd nd_src\nflush set netdev guard_nd nd_pppoe_src\n");
        assert_eq!(
            src_nft(&s, true),
            "flush set netdev guard_nd nd_src\nflush set netdev guard_nd nd_pppoe_src\nflush set netdev guard_nd nd_src6\n"
        );
        s.ip.insert(("192.168.1.50".parse().unwrap(), "eth0".into()));
        s.ip.insert(("192.168.1.51".parse().unwrap(), "eth0".into()));
        s.pppoe.insert(("100.64.1.2".parse().unwrap(), "eth1".into()));
        let nft = src_nft(&s, false);
        assert!(
            nft.contains("add element netdev guard_nd nd_src { 192.168.1.50 . \"eth0\", 192.168.1.51 . \"eth0\" }"),
            "{nft}"
        );
        assert!(nft.contains("add element netdev guard_nd nd_pppoe_src { 0x64400102 . \"eth1\" }"), "{nft}");
        assert!(!s.is_empty());
        assert_eq!(s.to_string(), "192.168.1.50 eth0, 192.168.1.51 eth0, 100.64.1.2 eth1（拨号）");
        assert_eq!(UplinkSrc::default().to_string(), "无");
        // IPv6（D115）：链路本地地址不算能用的地址；日志里只有个数
        let mut v6 = UplinkSrc::default();
        v6.ip6.insert(("fe80::1".parse().unwrap(), "eth1".into()));
        assert!(v6.is_empty());
        v6.ip6.insert(("2001:db8:6::abc".parse().unwrap(), "eth1".into()));
        assert!(!v6.is_empty());
        assert_eq!(v6.to_string(), "eth1 的 IPv6 地址 2 个");
        let nft = src_nft(&v6, true);
        assert!(
            nft.contains("add element netdev guard_nd nd_src6 { 2001:db8:6::abc . \"eth1\", fe80::1 . \"eth1\" }"),
            "{nft}"
        );
        // 多了一个地址（DHCPv6 的在 SLAAC 之后到）不算换地址；原来的全局地址没了才算
        let mut more = v6.clone();
        more.ip6.insert(("2001:db8:6::6b3".parse().unwrap(), "eth1".into()));
        assert!(!more.replaces(&v6));
        assert!(v6.replaces(&more));
        let mut ll = v6.clone();
        ll.ip6.remove(&("fe80::1".parse().unwrap(), "eth1".to_string()));
        assert!(!ll.replaces(&v6));
        // 拿到 IPv4（IPv6 随后关掉）：换了地址族，算
        let mut v4 = v6.clone();
        v4.ip.insert(("192.168.1.50".parse().unwrap(), "eth1".into()));
        assert!(v4.replaces(&v6));
        // 配置事务的集合脚本不碰这两个集合
        assert!(!to_nft(&GuardSets::default()).contains("nd_src"));
    }

    #[test]
    fn flushes_reserved_and_reasserts_static_sets() {
        let nft = to_nft(&GuardSets::default());
        for s in ["xr_entry", "pt_entry", "sf_rdv", "wg_entry", "wg_marks", "sf_wide", "fast_ifaces", "wg_ifaces"] {
            assert!(nft.contains(&format!("flush set inet guard {s}\n")), "{s}");
        }
        assert!(nft.contains("flush set netdev guard_nd sf_wide\n"));
        // 拦截用的集合不清空（清空只会放松，发现 39 的 L4）
        assert!(!nft.contains("lockdown_ports"), "{nft}");
        assert!(nft.contains("add element inet guard mgmt_ports { 80, 443 }\n"), "{nft}");
        assert!(nft.contains("add element inet guard no_public { 0.0.0.0/8,"), "{nft}");
        assert!(nft.contains("add element netdev guard_nd no_public { 0.0.0.0/8,"), "{nft}");
    }

    #[test]
    fn segment_and_port_sets() {
        let mut s = GuardSets::default();
        s.seg_v4.insert("10.88.1.0/24".into());
        s.seg_v6.insert(LINK_LOCAL_V6.into());
        s.uplink_ifaces.insert("eth1".into());
        let nft = to_nft(&s);
        assert!(nft.contains("add element bridge guard_br seg_v4 { 10.88.1.0/24 }\n"), "{nft}");
        assert!(nft.contains("add element bridge guard_br seg_v6 { fe80::/10 }\n"), "{nft}");
        assert!(nft.contains("add element netdev guard_nd nd_uplinks { \"eth1\" }\n"), "{nft}");
        // 没有拉黑的设备：只清空；有了就写进去（D131）
        assert!(nft.contains("flush set bridge guard_br blocked_macs\n"), "{nft}");
        assert!(!nft.contains("add element bridge guard_br blocked_macs"), "{nft}");
        s.blocked_macs.insert("02:00:00:00:00:01".into());
        let nft = to_nft(&s);
        assert!(nft.contains("add element bridge guard_br blocked_macs { 02:00:00:00:00:01 }\n"), "{nft}");
        // 放开的客户端口只由 ports_nft 写：配置事务的集合脚本不碰
        assert!(!nft.contains("client_ports"), "{nft}");
        // 旧版 guard 没有二层表：不碰这些集合
        let old = to_nft_for(&s, Loaded { bridge: false, portal: false, ..Loaded::default() });
        assert!(!old.contains("guard_br") && !old.contains("nd_uplinks"), "{old}");
        // 没有放开的口：两个集合都清空（物理口全部隔离）
        assert_eq!(
            ports_nft(&BTreeSet::new()),
            "flush set bridge guard_br client_ports\nflush set netdev guard_nd nd_client_ports\n"
        );
        let open: BTreeSet<String> = ["eth0".to_string(), "lan1".to_string()].into();
        let nft = ports_nft(&open);
        assert!(nft.contains("add element bridge guard_br client_ports { \"eth0\", \"lan1\" }\n"), "{nft}");
        assert!(nft.contains("add element netdev guard_nd nd_client_ports { \"eth0\", \"lan1\" }\n"), "{nft}");
    }

    #[test]
    fn desired_segment_ranges() {
        let mut m = crate::model::Model::skeleton(vec!["eth1".into()]);
        m.segments.push(crate::model::Segment {
            id: "s1".into(),
            index: 1,
            name: "home".into(),
            chain: None,
            mgmt: true,
        });
        m.segments.push(crate::model::Segment {
            id: "s2".into(),
            index: 2,
            name: "iot".into(),
            chain: None,
            mgmt: false,
        });
        let s = desired(&m, Family::V4, Default::default());
        assert_eq!(s.seg_v4, ["10.88.1.0/24".to_string(), "10.88.2.0/24".to_string()].into());
        assert_eq!(s.seg_v6, [LINK_LOCAL_V6.to_string()].into());
        m.ula_prefix = Some("fdaa:bbbb:cccc::/48".into());
        let s = desired(&m, Family::V4, Default::default());
        assert!(
            s.seg_v6.contains("fdaa:bbbb:cccc:1::/64") && s.seg_v6.contains("fdaa:bbbb:cccc:2::/64"),
            "{:?}",
            s.seg_v6
        );
    }

    #[test]
    fn desired_blocks_only_blocked_devices() {
        use crate::model::Device;
        let mut m = crate::model::Model::skeleton(vec!["eth1".into()]);
        m.devices = vec![
            Device { mac: "02:00:00:00:00:01".into(), name: Some("tv".into()), blocked: false, line: None },
            Device { mac: "02:00:00:00:00:02".into(), name: None, blocked: true, line: None },
        ];
        let s = desired(&m, Family::V4, Default::default());
        assert_eq!(s.blocked_macs, ["02:00:00:00:00:02".to_string()].into());
        // 事务进行中取并集：新旧名单里的都挡着
        let mut old = GuardSets::default();
        old.blocked_macs.insert("02:00:00:00:00:03".into());
        assert_eq!(s.union(&old).blocked_macs.len(), 2);
    }

    /// 指定了线路的设备（D148）：MAC、内部地址、按它的线路算的 UDP 和 IPv6；事务进行中的并集里，新加的、去掉的、换了
    /// 内部地址的设备只在 line_macs 里（上不了网），不会带着别的内部地址或者自己的地址出去
    #[test]
    fn device_lines_go_to_their_own_sets() {
        use crate::model::{Device, DeviceLine};
        let base = crate::load(include_str!("../../sim/model.json")).unwrap();
        let dev = |n: u8, chain: &str, slot: u8| Device {
            mac: format!("02:00:00:00:00:{n:02x}"),
            line: Some(DeviceLine { chain: chain.into(), slot }),
            ..Default::default()
        };
        let with = |d: Vec<Device>| desired(&Model { devices: d, ..base.clone() }, Family::V4, Default::default());
        let s = with(vec![dev(1, "c1", 1), dev(2, "c3", 254)]);
        assert_eq!(s.line_macs.len(), 2);
        assert_eq!(s.line_nov6, s.line_macs, "没有 ULA：都不提供 IPv6");
        for (n, chain) in [(1, "c1"), (2, "c3")] {
            let mac = format!("02:00:00:00:00:{n:02x}");
            assert_eq!(s.line_noudp.contains(&mac), !chain_carries_udp(&base, chain), "{chain}");
        }
        let nft = to_nft(&s);
        for want in [
            "add element inet guard line_macs { 0x020000000001, 0x020000000002 }\n",
            "add element inet guard line_src { 0x020000000001 : 172.19.1.1, 0x020000000002 : 172.19.1.254 }\n",
            "add element inet guard line_zones { 0x020000000001 : 1, 0x020000000002 : 254 }\n",
            "add element inet guard line_back { 172.19.1.1 : 1, 172.19.1.254 : 254 }\n",
            "add element inet guard line_back6 { fdfe:dcba:9876:1::1 : 1, fdfe:dcba:9876:1::fe : 254 }\n",
            "add element inet guard line_pairs { 0x020000000001 . 172.19.1.1, 0x020000000002 . 172.19.1.254 }\n",
            "0x020000000002 : fdfe:dcba:9876:1::fe }\n",
            "0x020000000002 . fdfe:dcba:9876:1::fe }\n",
        ] {
            assert!(nft.contains(want), "{want}\n{nft}");
        }
        // 白名单里有设备的线路的第一跳：没有设备时没有
        assert!(with(vec![dev(1, "c3", 1)]).sb_entry.len() > with(vec![]).sb_entry.len());
        let slots = |g: &GuardSets| g.line_slots.iter().map(|(m, n)| (m[15..].to_string(), *n)).collect::<Vec<_>>();
        // 换线路：内部地址不变，照旧能用；换了内部地址、新加、去掉的：事务结束之前上不了网
        let u = s.clone().union(&with(vec![dev(1, "c4", 1), dev(2, "c3", 7), dev(3, "c1", 9)]));
        assert_eq!((slots(&u), u.line_macs.len()), (vec![("01".to_string(), 1)], 3));
        for u in [s.clone().union(&with(vec![])), with(vec![]).union(&s)] {
            assert_eq!((slots(&u), u.line_macs.len()), (vec![], 2));
        }
        // 旧版 guard 没有这几个集合：没有这样的设备时不碰；有的话照写（加载失败，配置不生效）
        let old = Loaded { line: false, ..Loaded::default() };
        assert!(!to_nft_for(&with(vec![]), old).contains(" line_"));
        assert!(to_nft_for(&s, old).contains(" line_macs"));
        assert!(to_nft(&with(vec![])).contains("flush map inet guard line_src\n"));
    }

    /// guard.nft 里一个表的一个集合的定义（`set <名字> {` 到对应的 `}`）
    fn set_def<'a>(guard: &'a str, table: &str, name: &str) -> &'a str {
        let t = guard.find(&format!("table {table} {{")).unwrap_or_else(|| panic!("没有 table {table}"));
        let rest = &guard[t..];
        // 名字后面为了对齐可能有几个空格
        let start = rest
            .match_indices(&format!("set {name} "))
            .map(|(i, _)| i)
            .find(|&i| rest[i + 5 + name.len()..].trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("{table} 里没有 {name}"));
        let body = &rest[start..];
        let mut depth = 0;
        for (i, c) in body.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &body[..=i];
                    }
                }
                _ => {}
            }
        }
        panic!("{table} {name} 没有结束");
    }

    /// 发现 39 的 L4：Rust 里重申的 no_public 和 guard.nft 里两个表的定义一字不差（改了一边忘了另一边，重申就会把集合
    /// 改成和 guard 不一样的）；预留的放行集合都在 guard.nft 里、没有初始元素
    #[test]
    fn no_public_matches_guard_nft_and_reserved_sets_start_empty() {
        let guard = include_str!("../../guard/guard.nft");
        for table in ["inet guard", "netdev guard_nd"] {
            let def = set_def(guard, table, "no_public");
            let elems = def.split("elements = {").nth(1).and_then(|e| e.split('}').next()).unwrap();
            let got: Vec<&str> = elems.split(',').map(str::trim).filter(|e| !e.is_empty()).collect();
            assert_eq!(got, NO_PUBLIC, "{table}");
        }
        for (table, name) in RESERVED_ALLOW {
            assert!(!set_def(guard, table, name).contains("elements"), "{table} {name} 应该是空的");
        }
        assert!(set_def(guard, "netdev guard_nd", "lockdown_ports").starts_with("set lockdown_ports {"));
        // 放开的客户端口、网段、上联口这几个集合由 privd 写，guard.nft 里一开始是空的（物理口全部隔离）
        for (table, name) in [
            ("bridge guard_br", "client_ports"),
            ("bridge guard_br", "seg_v4"),
            ("bridge guard_br", "seg_v6"),
            ("bridge guard_br", "blocked_macs"),
            ("netdev guard_nd", "nd_client_ports"),
            ("netdev guard_nd", "nd_uplinks"),
            ("inet guard", "uplink6_ifaces"),
            ("inet guard", "sb_entry6"),
            ("inet guard", "boot_entry6"),
            ("inet guard", "portal_probe6"),
            ("netdev guard_nd", "nd_v6"),
            ("netdev guard_nd", "nd_src6"),
            ("netdev guard_nd", "nd_entry6"),
        ] {
            assert!(!set_def(guard, table, name).contains("elements"), "{table} {name} 应该是空的");
        }
    }
}
