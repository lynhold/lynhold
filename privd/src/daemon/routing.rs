//! 审计策略路由（§6.3、§7.1 第 6 步）。
//!
//! 1150 号规则：这些服务用户在 uplink 表里查不到路由（开机时 DHCP 还没给地址、租约丢了、正在重新拨号）
//! 就到此为止（unreachable），连接立刻失败；不会再往下落到 1200、经 tun-out 绕回引擎自己，等上联口回来时带着
//! tun-out 的地址从上联口出去（docs/sim-findings.md 发现 26）。范围 1001–1006 也包括 privparse（1005），
//! 它只连本机回环，查 0 号 local 表就结束了，不受影响。
//!
//! 1200 号规则把一切送进 tunnel 表，tunnel 表里有 unreachable 兜底，所以查找到 1200 一定结束：
//! 1200 之后的规则（例如 netifd 为 ip4table 自动加的 10000、20000、90000 段）永远不起作用。
//! 要检查的就是：1200 及之前只有设计里的这几条，一条不少、一条不多；tunnel 表有兜底。
//!
//! 在 OpenWrt 上这些规则由 netifd 按 UCI 安装（netifd 启动时会清空所有规则，见
//! docs/sim-findings.md 发现 14），模拟环境里由 sim.sh 用 ip rule 安装，格式一样。
//!
//! netifd 每次重新加载网络配置（`ubus call network reload`：netcfg、WiFi 的平台脚本）都把它按 UCI 管的这些规则
//! 逐条删掉再装回，规则没有变也一样，每条缺几毫秒（发现 31）。所以一次读数里的问题分两类（[`Problem::transient`]）：
//! 设计里由 netifd 安装的规则不在，是重新加载会产生的，审计在一个短窗口里再读；别的（多出来的规则、0 号规则不在、
//! tunnel 表没有兜底、不该有的路由）重新加载产生不了，一读到就按 guard 被改动处理。

use super::{TABLE_TUNNEL, TABLE_UPLINK};
use crate::kwg;

/// 走 uplink 表的服务用户，按优先级 1100 起依次排：sing-box、xray、torpt、torpt-wide，
/// 首次配置引导解析用的 privboot（D76）和网页登录检测用的 privportal（1105，D114）。和 guard/uids.nft 一致
pub const UPLINK_UIDS: [u32; 6] = [1001, 1002, 1003, 1004, 1006, PRIVPORTAL_UID];

/// 1150 号规则覆盖的 uid 段：所有服务用户（sing-box 到 privboot），见上面
pub const SERVICE_UIDS: (u32, u32) = (1001, 1006);

/// 网页登录的检测用的用户（D114）：1105 号规则查 uplink 表，1151 号规则（两族）在那里查不到路由就到此为止
pub const PRIVPORTAL_UID: u32 = 1008;

/// 设计里 1200 号及之前的规则（含 0 号 local：多一条 0 号规则同样能抢在前面）。两族一样（D115，§6.10）：上联口平时
/// 没有 IPv6，uplink 表里没有 IPv6 路由，服务用户的 IPv6 连接停在 1150、1151；只给 IPv6 的上联打开以后同样只经 uplink 表
pub fn expected_rules() -> Vec<(u32, String)> {
    let mut r = vec![
        (0, "from all lookup local".to_string()),
        (1000, "from all lookup main suppress_prefixlength 0".to_string()),
    ];
    for (i, uid) in UPLINK_UIDS.iter().enumerate() {
        r.push((1100 + i as u32, format!("from all uidrange {uid}-{uid} lookup {TABLE_UPLINK}")));
    }
    // 网页登录窗口里那台设备的包（D114，§6.9）。标记只打在 IPv4 的包上
    r.push((1106, format!("from all fwmark 0x{:x} lookup {TABLE_UPLINK}", crate::guard::PORTAL_MARK)));
    // 内核里的 WireGuard 发的加密包（D137）：查 uplink 表，查不到就到此为止（1152），不落进 tunnel 表
    r.push((1107, format!("from all fwmark 0x{:x} lookup {TABLE_UPLINK}", kwg::FWMARK)));
    let (a, b) = SERVICE_UIDS;
    r.push((1150, format!("from all uidrange {a}-{b} unreachable")));
    r.push((1151, format!("from all uidrange {PRIVPORTAL_UID}-{PRIVPORTAL_UID} unreachable")));
    r.push((1152, format!("from all fwmark 0x{:x} unreachable", kwg::FWMARK)));
    // 快速通道的网段（D137）：按网桥打的标记查表 140+K。表是空的（不在用）时查找落到 1200
    for k in 0..kwg::MAX_IFACES {
        r.push((
            kwg::FAST_RULE_BASE + k as u32,
            format!("from all fwmark 0x{:x} lookup {}", kwg::fast_mark(k), kwg::fast_table(k)),
        ));
    }
    r.push((1200, format!("from all lookup {TABLE_TUNNEL}")));
    r
}

/// 快速通道的表 140–147（D137）：`ip route show table all` 里带 `table 14K` 的行。`fast` 是 privd 此刻写着路由的表
/// （接口编号 K）。IPv4 的这几张表里只能有 `default dev mwgK`（不带 via）和 `throw 198.18.0.0/15`（FakeIP 交回 tunnel
/// 表），而且只在 `fast` 里的表；别的表、IPv6 的表都是空的
pub fn fast_table_problems(all: &str, fast: &[usize], v6: bool) -> Vec<Problem> {
    let mut out = Vec::new();
    for l in all.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let Some(i) = w.iter().position(|x| *x == "table") else { continue };
        let Some(t) = w.get(i + 1).and_then(|t| t.parse::<u32>().ok()) else { continue };
        if !(kwg::FAST_TABLE_BASE..kwg::FAST_TABLE_BASE + kwg::MAX_IFACES as u32).contains(&t) {
            continue;
        }
        let k = (t - kwg::FAST_TABLE_BASE) as usize;
        // 去掉 table、proto 两对
        let mut rest = Vec::new();
        let mut j = 0;
        while j < w.len() {
            if j == i || w[j] == "proto" {
                j += 2;
                continue;
            }
            rest.push(w[j]);
            j += 1;
        }
        let dev = kwg::iface_name(k);
        let ok = !v6
            && fast.contains(&k)
            && (rest == ["throw", kwg::FAKEIP_V4]
                || (rest.len() >= 3
                    && rest[..3] == ["default", "dev", dev.as_str()]
                    && rest[3..].iter().all(|x| ["scope", "link", "linkdown"].contains(x))));
        if !ok {
            out.push(Problem::UnexpectedRoute { v6, table: t.to_string(), route: l.to_string() });
        }
    }
    out
}

/// 解析 `ip rule show` 的输出，返回（优先级，规则正文）。去掉 `proto xxx`，空白合并成一个空格。
fn parse_rules(text: &str) -> Vec<(u32, String)> {
    text.lines()
        .filter_map(|l| {
            let (pref, rest) = l.split_once(':')?;
            let pref = pref.trim().parse().ok()?;
            let mut words = Vec::new();
            let mut it = rest.split_whitespace();
            while let Some(w) = it.next() {
                if w == "proto" {
                    it.next();
                } else {
                    words.push(w);
                }
            }
            Some((pref, words.join(" ")))
        })
        .collect()
}

/// 一次读数里查到的一处不对。显示出来就是状态里的原因（`routing_missing_rule: v4 1200: from all lookup 200` 这样）
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// 设计里的一条规则不在
    MissingRule { v6: bool, pref: u32, body: String },
    /// 1200 号及之前多了一条规则
    UnexpectedRule { v6: bool, pref: u32, body: String },
    /// tunnel 表没有 unreachable 兜底
    NoFallback { v6: bool },
    /// tunnel 表或 main 表里有不该有的路由
    UnexpectedRoute { v6: bool, table: String, route: String },
}

impl Problem {
    /// netifd 重新加载网络配置时会出现、几毫秒后自己恢复的那一类：它按 UCI 安装的规则（1000、1100–1107、1150–1152、1160–1167、1200）
    /// 不在。0 号 local 是内核的，netifd 只管 UCI 里的规则。虚拟机里量过（发现 31）：重新加载时被删掉再装回的正是这些
    /// 规则；tunnel 表的兜底、main 表的默认路由、1200 之后 netifd 自己加的规则和不由 UCI 管的规则始终原样，1200 号及之前
    /// 始终只有设计里的规则。其余问题由别的原因产生，一读到就断网
    pub fn transient(&self) -> bool {
        matches!(self, Problem::MissingRule { pref, .. } if *pref != 0)
    }
}

fn fam(v6: bool) -> &'static str {
    if v6 {
        "v6"
    } else {
        "v4"
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Problem::MissingRule { v6, pref, body } => write!(f, "routing_missing_rule: {} {pref}: {body}", fam(*v6)),
            Problem::UnexpectedRule { v6, pref, body } => {
                write!(f, "routing_unexpected_rule: {} {pref}: {body}", fam(*v6))
            }
            Problem::NoFallback { v6 } => write!(f, "routing_no_fallback: {} table {TABLE_TUNNEL}", fam(*v6)),
            Problem::UnexpectedRoute { v6, table, route } => {
                write!(f, "routing_unexpected_route: {} table {table}: {route}", fam(*v6))
            }
        }
    }
}

/// 一次读数（两族合在一起）里报哪一个：有不是 [`Problem::transient`] 的就报第一个这样的（它马上断网，不能被同时缺的
/// 一条规则盖住），否则报第一个。一切正常时是 None
pub fn reported(problems: &[Problem]) -> Option<&Problem> {
    problems.iter().find(|p| !p.transient()).or(problems.first())
}

fn has_pair(words: &[&str], k: &str, v: &str) -> bool {
    words.windows(2).any(|w| w[0] == k && w[1] == v)
}

fn is_seg_dev(d: &str) -> bool {
    d.strip_prefix("seg").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// 挂在网段网桥（seg 加数字）下面的网卡：`<sys_class_net>/<网卡>/master` 指向 seg*（read_routing 用，平时是
/// /sys/class/net）。WiFi 的接口、插进网段的别的网卡都在这里
pub fn seg_ports(sys_class_net: &std::path::Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(sys_class_net) else { return vec![] };
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let master = std::fs::read_link(e.path().join("master")).ok()?;
            let br = master.file_name()?.to_str()?;
            is_seg_dev(br).then(|| e.file_name().to_string_lossy().into_owned())
        })
        .collect();
    out.sort();
    out
}

/// 一次读数（守护进程的 read_routing）：两族的规则、tunnel 表、main 表经 `show` 读（先 IPv4；`with_v6` 为假时只读
/// IPv4），`seg_ports` 给网段网桥下面的网卡。读不出来（`show` 失败）是 Err。
///
/// 网桥成员在读路由表以前、以后各读一次，在任何一次里的网卡都算成员（发现 49）。路由和成员不是同一时刻读的：
/// - 网卡先挂进网桥、再起来，内核这时才加它的链路本地路由。读到了它的路由，读完路由以后那次读成员时它已经在网桥下面。
/// - 网桥下面的网卡被删掉时，先停下（路由跟着删掉），再从网桥上拿下来。读到了它的路由，读路由以前那次读成员时它还在
///   网桥下面。
/// - 离开网桥、仍然开着（留着路由）的网卡，到两次读成员时都不在网桥下面的那一轮按陌生网卡报出来，紧急断网
///
/// `fast`：privd 此刻写着路由的快速通道的表（接口编号 K，D137），[`fast_table_problems`] 按它核对表 140–147。
/// 和网桥成员一样在读路由以前、以后各读一次，取并集：privd 先记下 K 再写表，先清空表再去掉 K，所以读到的路由
/// 一定在其中一次里
pub fn read_with(
    with_v6: bool,
    uplinks: &[String],
    ula: Option<(std::net::Ipv6Addr, u8)>,
    mut fast: impl FnMut() -> Vec<usize>,
    mut show: impl FnMut(bool, &[&str]) -> Result<String, String>,
    mut seg_ports: impl FnMut() -> Vec<String>,
) -> Result<Vec<Problem>, String> {
    let before = seg_ports();
    let mut fast_tables = fast();
    let mut tables = Vec::new();
    for v6 in [false, true] {
        if v6 && !with_v6 {
            continue;
        }
        let rules = show(v6, &["rule", "show"])?;
        let tunnel = show(v6, &["route", "show", "table", TABLE_TUNNEL])?;
        let main = show(v6, &["route", "show", "table", "main"])?;
        let all = show(v6, &["route", "show", "table", "all"])?;
        tables.push((v6, rules, tunnel, main, all));
    }
    let mut ports = seg_ports();
    ports.extend(before);
    ports.sort();
    ports.dedup();
    fast_tables.extend(fast());
    let mut out = Vec::new();
    for (v6, rules, tunnel, main, all) in tables {
        out.extend(problems_on(&rules, &tunnel, &main, uplinks, &ports, ula, v6));
        out.extend(fast_table_problems(&all, &fast_tables, v6));
    }
    Ok(out)
}

fn parse_v4_cidr(s: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    match s.split_once('/') {
        Some((ip, len)) => {
            let ip = ip.parse().ok()?;
            let len: u8 = len.parse().ok()?;
            (len <= 32).then_some((ip, len))
        }
        None => s.parse().ok().map(|ip| (ip, 32)),
    }
}

fn parse_v6_cidr(s: &str) -> Option<(std::net::Ipv6Addr, u8)> {
    match s.split_once('/') {
        Some((ip, len)) => {
            let ip = ip.parse().ok()?;
            let len: u8 = len.parse().ok()?;
            (len <= 128).then_some((ip, len))
        }
        None => s.parse().ok().map(|ip| (ip, 128)),
    }
}

fn v4_overlaps(a: (std::net::Ipv4Addr, u8), b: (std::net::Ipv4Addr, u8)) -> bool {
    let m = a.1.min(b.1);
    if m == 0 {
        return true;
    }
    let shift = 32 - m;
    (u32::from(a.0) >> shift) == (u32::from(b.0) >> shift)
}

fn v6_overlaps(a: (std::net::Ipv6Addr, u8), b: (std::net::Ipv6Addr, u8)) -> bool {
    let m = a.1.min(b.1);
    if m == 0 {
        return true;
    }
    let shift = 128 - u32::from(m);
    (u128::from(a.0) >> shift) == (u128::from(b.0) >> shift)
}

/// 路由器自己用的 IPv6 地址段：FakeIP 的 fc00::/18、tun-out 的 fdfe:dcba:9876::/126，加上网段的 ULA（`ula`，解锁后才有）
pub fn overlaps_internal_v6(cidr: (std::net::Ipv6Addr, u8), ula: Option<(std::net::Ipv6Addr, u8)>) -> bool {
    const RESERVED: [(std::net::Ipv6Addr, u8); 2] = [
        (std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 18),
        (std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0), 126),
    ];
    RESERVED.iter().chain(ula.iter()).any(|&r| v6_overlaps(cidr, r))
}

fn overlaps_internal_v4(cidr: (std::net::Ipv4Addr, u8)) -> bool {
    const RESERVED: [(std::net::Ipv4Addr, u8); 3] = [
        (std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
        (std::net::Ipv4Addr::new(10, 88, 0, 0), 16),
        (std::net::Ipv4Addr::new(172, 19, 0, 0), 30),
    ];
    RESERVED.iter().any(|&r| v4_overlaps(cidr, r))
}

fn is_tunnel_fallback(l: &str) -> bool {
    let w: Vec<&str> = l.split_whitespace().collect();
    let dev = w.iter().position(|x| *x == "dev").and_then(|i| w.get(i + 1)).copied();
    w.len() >= 2
        && w[0] == "unreachable"
        && w[1] == "default"
        && !w.contains(&"via")
        && !w.contains(&"from")
        && dev.is_none_or(|d| d == "lo")
}

fn is_tunnel_default(l: &str) -> bool {
    let w: Vec<&str> = l.split_whitespace().collect();
    w.len() >= 3
        && w[0] == "default"
        && w[1] == "dev"
        && w[2] == "tun-out"
        && !w.contains(&"via")
        && !w.contains(&"from")
}

/// 检查一族（IPv4 或 IPv6）的规则、tunnel 表和 main 表，返回所有问题（一切正常时是空的）。参数是 `ip rule show`、
/// `ip route show table 200`、`ip route show table main` 的输出；`uplinks` 是上联网卡（含拨号的 ppp 网卡）。
///
/// - 1200 号及之前的规则正好是设计里的那几条；
/// - tunnel 表里只能有经 tun-out 的默认路由和 unreachable 兜底，兜底必须在；
/// - main 表里不能有默认路由、非预期路由类型、带 via 的路由或陌生网卡路由；经上联口的路由只能是内核加的
///   直连网段：IPv4 前缀不短于 /8，IPv6 是链路本地的 fe80::/64 或者不短于 /48 的网段（只给 IPv6 的上联，D115：
///   netifd 加地址时内核先加、随即挪进 uplink 表），都不和内部地址段重叠。
///
/// `seg_ports` 是挂在网段网桥（seg*）下面的网卡（read_routing 从 /sys 读）。
#[cfg(test)]
pub fn problems(rules: &str, tunnel: &str, main: &str, uplinks: &[String], v6: bool) -> Vec<Problem> {
    problems_on(rules, tunnel, main, uplinks, &[], None, v6)
}

/// 同 problems，带上网段网桥下面的网卡（`seg_ports`）和网段的 ULA（`ula`，IPv6 的上联网段不能和它重叠）。
pub fn problems_on(
    rules: &str,
    tunnel: &str,
    main: &str,
    uplinks: &[String],
    seg_ports: &[String],
    ula: Option<(std::net::Ipv6Addr, u8)>,
    v6: bool,
) -> Vec<Problem> {
    let mut out = Vec::new();
    let have = parse_rules(rules);
    let want = expected_rules();
    for (pref, body) in &want {
        if !have.iter().any(|(p, b)| p == pref && b == body) {
            out.push(Problem::MissingRule { v6, pref: *pref, body: body.clone() });
        }
    }
    for (p, b) in have.iter().filter(|(p, b)| *p <= 1200 && !want.iter().any(|(wp, wb)| wp == p && wb == b)) {
        out.push(Problem::UnexpectedRule { v6, pref: *p, body: b.clone() });
    }
    let lines = |t: &'_ str| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect::<Vec<_>>();
    let tunnel = lines(tunnel);
    if !tunnel.iter().any(|l| is_tunnel_fallback(l)) {
        out.push(Problem::NoFallback { v6 });
    }
    for l in tunnel.iter().filter(|l| !is_tunnel_fallback(l) && !is_tunnel_default(l)) {
        out.push(Problem::UnexpectedRoute { v6, table: TABLE_TUNNEL.to_string(), route: l.clone() });
    }
    for l in lines(main) {
        let words: Vec<&str> = l.split_whitespace().collect();
        let dev = words.iter().position(|w| *w == "dev").and_then(|i| words.get(i + 1)).copied();
        let bad = if words.is_empty() || words[0] == "default" || words.get(1) == Some(&"default") {
            true
        } else if words[0] == "unreachable" {
            // OpenWrt netifd 为 ULA 前缀在 IPv6 main 表加 unreachable <ula> dev lo 防止回环
            let is_ula_lo = v6
                && dev == Some("lo")
                && !words.contains(&"via")
                && words
                    .get(1)
                    .and_then(|p| parse_v6_cidr(p))
                    .is_some_and(|(ip, len)| len >= 48 && (ip.segments()[0] & 0xfe00) == 0xfc00);
            !is_ula_lo
        } else {
            let cidr_ok = if v6 {
                parse_v6_cidr(words[0]).is_some_and(|(_, len)| len > 0)
            } else {
                parse_v4_cidr(words[0]).is_some_and(|(_, len)| len > 0)
            };
            let is_uplink = dev.is_some_and(|d| uplinks.iter().any(|u| u == d));
            let is_known_local =
                dev.is_some_and(|d| d == "lo" || d == "tun-out" || d == super::upgrade::PROBE_TUN || is_seg_dev(d));
            // 网段网桥下面的网卡开着 IPv6：内核加的链路本地直连路由（fe80::/64），出不了这条链路（发现 39 的 M4）。
            // 上联口不在这里认（下面按上联口查）
            let port_link_local = v6
                && !is_uplink
                && dev.is_some_and(|d| seg_ports.iter().any(|p| p == d))
                && words[0] == "fe80::/64"
                && has_pair(&words, "proto", "kernel");
            if !cidr_ok || words.contains(&"via") || (!is_uplink && !is_known_local && !port_link_local) {
                true
            } else if is_uplink && v6 {
                // 只给 IPv6 的上联（D115）：内核加的直连路由（IPv6 的不写 scope）。链路本地的一条，和加地址时内核先加、
                // netifd 随即挪进 uplink 表的上联网段
                let kernel = has_pair(&words, "proto", "kernel");
                let ok = words[0] == "fe80::/64"
                    || parse_v6_cidr(words[0]).is_some_and(|c| {
                        c.1 >= 48 && !overlaps_internal_v6(c, ula) && !v6_overlaps(c, ("fe80::".parse().unwrap(), 10))
                    });
                !kernel || !ok
            } else if is_uplink {
                let connected = has_pair(&words, "proto", "kernel") && has_pair(&words, "scope", "link");
                let v4 = parse_v4_cidr(words[0]);
                !connected || v4.is_none_or(|c| c.1 < 8 || overlaps_internal_v4(c))
            } else {
                false
            }
        };
        if bad {
            out.push(Problem::UnexpectedRoute { v6, table: "main".into(), route: l });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一族的检查结果，报的是 reported 挑出来的那一个
    fn check(rules: &str, tunnel: &str, main: &str, uplinks: &[String], v6: bool) -> Result<(), String> {
        reported(&problems(rules, tunnel, main, uplinks, v6)).map_or(Ok(()), |p| Err(p.to_string()))
    }

    const SIM_V4: &str = "0:\tfrom all lookup local\n\
        1000:\tfrom all lookup main suppress_prefixlength 0\n\
        1100:\tfrom all uidrange 1001-1001 lookup 100\n\
        1101:\tfrom all uidrange 1002-1002 lookup 100\n\
        1102:\tfrom all uidrange 1003-1003 lookup 100\n\
        1103:\tfrom all uidrange 1004-1004 lookup 100\n\
        1104:\tfrom all uidrange 1006-1006 lookup 100\n\
        1105:\tfrom all uidrange 1008-1008 lookup 100\n\
        1106:\tfrom all fwmark 0x4d50 lookup 100\n\
        1107:\tfrom all fwmark 0x4d57 lookup 100\n\
        1150:\tfrom all uidrange 1001-1006 unreachable\n\
        1151:\tfrom all uidrange 1008-1008 unreachable\n\
        1152:\tfrom all fwmark 0x4d57 unreachable\n\
        1160:\tfrom all fwmark 0x4d60 lookup 140\n\
        1161:\tfrom all fwmark 0x4d61 lookup 141\n\
        1162:\tfrom all fwmark 0x4d62 lookup 142\n\
        1163:\tfrom all fwmark 0x4d63 lookup 143\n\
        1164:\tfrom all fwmark 0x4d64 lookup 144\n\
        1165:\tfrom all fwmark 0x4d65 lookup 145\n\
        1166:\tfrom all fwmark 0x4d66 lookup 146\n\
        1167:\tfrom all fwmark 0x4d67 lookup 147\n\
        1200:\tfrom all lookup 200\n\
        32766:\tfrom all lookup main\n\
        32767:\tfrom all lookup default\n";
    const TUNNEL: &str = "default dev tun-out scope link\nunreachable default metric 4096\n";

    const MAIN: &str = "10.88.1.0/24 dev seg1 proto kernel scope link src 10.88.1.1\n\
        172.19.0.0/30 dev tun-out proto kernel scope link src 172.19.0.1\n\
        192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.50\n";

    fn up() -> Vec<String> {
        vec!["eth0".into()]
    }

    #[test]
    fn accepts_design_rules_and_ignores_rules_after_1200() {
        assert_eq!(check(SIM_V4, TUNNEL, MAIN, &up(), false), Ok(()));
        // netifd 为 ip4table 加的规则在 1200 之后，不影响
        let openwrt =
            format!("{SIM_V4}10000:\tfrom 192.168.1.107 lookup 100 proto static\n90003:\tfrom all iif lo lookup 100\n");
        assert_eq!(check(&openwrt, TUNNEL, MAIN, &up(), false), Ok(()));
        let with_proto = SIM_V4.replace("lookup 200", "lookup 200 proto static");
        assert_eq!(check(&with_proto, TUNNEL, MAIN, &up(), false), Ok(()));
        // 引擎没起来时 tun-out 没有载波
        assert_eq!(
            check(
                SIM_V4,
                "default dev tun-out scope link linkdown\nunreachable default metric 4096\n",
                MAIN,
                &up(),
                false
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_missing_or_extra_rules() {
        let c = |rules: &str, tunnel: &str| check(rules, tunnel, MAIN, &up(), false);
        let missing = SIM_V4.replace("1200:\tfrom all lookup 200\n", "");
        assert!(c(&missing, TUNNEL).unwrap_err().starts_with("routing_missing_rule"));
        let extra = SIM_V4.replace("1000:", "500:\tfrom all lookup 100\n1000:");
        assert!(c(&extra, TUNNEL).unwrap_err().starts_with("routing_unexpected_rule"));
        // 0 号优先级上多一条规则，抢在所有规则前面
        let pref0 = format!("0:\tfrom all lookup 100\n{SIM_V4}");
        assert!(c(&pref0, TUNNEL).unwrap_err().starts_with("routing_unexpected_rule"));
        let wrong_uid = SIM_V4.replace("uidrange 1001-1001", "uidrange 0-1001");
        assert!(c(&wrong_uid, TUNNEL).is_err());
        // 引导解析的用户（D76）的规则少了不行，换成平时解析用的 1005 也不行（它不能碰上联口）
        let no_boot = SIM_V4.replace("1104:\tfrom all uidrange 1006-1006 lookup 100\n", "");
        assert!(c(&no_boot, TUNNEL).unwrap_err().starts_with("routing_missing_rule"));
        let parser = SIM_V4.replace("uidrange 1006-1006", "uidrange 1005-1005");
        assert!(c(&parser, TUNNEL).is_err());
        assert!(c(SIM_V4, "default dev tun-out\n").unwrap_err().starts_with("routing_no_fallback"));
    }

    #[test]
    fn rejects_routes_that_bypass_the_tunnel() {
        // tunnel 表里多一条经上联口的路由
        for extra in ["default via 192.168.1.1 dev eth0 metric 10\n", "8.8.8.8 via 192.168.1.1 dev eth0\n"] {
            let t = format!("{TUNNEL}{extra}");
            assert!(
                check(SIM_V4, &t, MAIN, &up(), false).unwrap_err().starts_with("routing_unexpected_route"),
                "{extra}"
            );
        }
        // main 表：默认路由、经上联口的非直连路由、把半个地址空间说成"直连"
        for extra in [
            "default via 192.168.1.1 dev eth0\n",
            "0.0.0.0/1 via 192.168.1.1 dev eth0\n",
            "93.184.216.34 via 192.168.1.1 dev eth0\n",
            "0.0.0.0/1 dev eth0 proto kernel scope link\n",
            "unreachable default metric 1\n",
        ] {
            let m = format!("{MAIN}{extra}");
            assert!(
                check(SIM_V4, TUNNEL, &m, &up(), false).unwrap_err().starts_with("routing_unexpected_route"),
                "{extra}"
            );
        }
        // 拨号时的对端主机路由是内核加的直连路由
        let ppp = format!("{MAIN}100.64.0.1 dev ppp-eth0 proto kernel scope link src 100.64.0.2\n");
        assert_eq!(check(SIM_V4, TUNNEL, &ppp, &["eth0".into(), "ppp-eth0".into()], false), Ok(()));
    }

    /// 发现 39 的 M4：挂在网段网桥下面、开着 IPv6 的网卡（WiFi 接口、插进网段的第二块网卡），内核给它加一条链路本地的
    /// 直连路由（fe80::/64 proto kernel）。它出不了这条链路，不是绕过隧道的路，不算陌生网卡。网桥成员上别的路由、
    /// 不在网段网桥下面的网卡、上联口上的同样一条照样算
    #[test]
    fn link_local_routes_on_segment_bridge_ports_are_fine() {
        let v6 = SIM_V4;
        let main6 = "fdaa:bbbb:cccc:1::/64 dev seg1 proto kernel metric 256 pref medium\n\
            fe80::/64 dev seg1 proto kernel metric 256 pref medium\n";
        let ports = vec!["wl0".to_string(), "eth2".to_string()];
        let c = |main: &str, ports: &[String]| {
            reported(&problems_on(v6, TUNNEL, main, &up(), ports, None, true)).map_or(Ok(()), |p| Err(p.to_string()))
        };
        assert_eq!(c(main6, &ports), Ok(()));
        for port in ["wl0", "eth2"] {
            let m = format!("{main6}fe80::/64 dev {port} proto kernel metric 256 pref medium\n");
            assert_eq!(c(&m, &ports), Ok(()), "{port}");
            assert!(
                c(&m, &[]).unwrap_err().starts_with("routing_unexpected_route: v6 table main"),
                "不是网桥成员：{port}"
            );
        }
        for bad in [
            "2001:db8::/64 dev wl0 proto kernel metric 256 pref medium\n",
            "fe80::/64 via fe80::1 dev wl0 metric 1024 pref medium\n",
            "fe80::/64 dev wl0 proto static metric 256 pref medium\n",
            "fe80::/10 dev wl0 proto kernel metric 256 pref medium\n",
            "fe80::/64 dev eth0 proto static metric 256 pref medium\n",
        ] {
            let m = format!("{main6}{bad}");
            let ports_and_uplink = vec!["wl0".to_string(), "eth0".to_string()];
            assert!(c(&m, &ports_and_uplink).is_err(), "{bad}");
        }
        // 网桥成员从 /sys/class/net/<网卡>/master 认：只认 seg 加数字的网桥
        let dir = std::env::temp_dir().join(format!("privd-segports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (dev, master) in [("wl0", Some("seg1")), ("eth2", Some("seg12")), ("eth3", Some("br-x")), ("eth0", None)] {
            std::fs::create_dir_all(dir.join(dev)).unwrap();
            if let Some(m) = master {
                std::os::unix::fs::symlink(format!("../../devices/virtual/net/{m}"), dir.join(dev).join("master"))
                    .unwrap();
            }
        }
        assert_eq!(seg_ports(&dir), ["eth2", "wl0"]);
        assert!(seg_ports(&dir.join("missing")).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
        // IPv4 下网桥成员不该有任何路由
        let m = format!("{MAIN}169.254.0.0/16 dev wl0 proto kernel scope link\n");
        assert!(reported(&problems_on(SIM_V4, TUNNEL, &m, &up(), &ports, None, false)).is_some());
    }

    /// 发现 49：网桥成员在读路由表以前、以后各读一次，合在一起算。
    /// - 挂进来：读 IPv6 的 main 表时 eth2 已经挂进网桥、起来，读路由以前那次成员里还没有它。只在读路由以前读成员的话
    ///   （修正以前），审计误判紧急断网。
    /// - 删掉：读 IPv6 的 main 表时 eth2 的路由还在，之后它被删掉，读完路由以后那次成员里没有它。只在读完路由以后读成员
    ///   的话（第一次修正），审计误判紧急断网。
    /// - 对照：两次读成员时 eth2 都不在网段网桥下面（陌生网卡），照样报
    #[test]
    fn bridge_members_are_read_before_and_after_the_route_tables() {
        let main6 = "fdaa:bbbb:cccc:1::/64 dev seg1 proto kernel metric 256 pref medium\n\
            fe80::/64 dev seg1 proto kernel metric 256 pref medium\n\
            fe80::/64 dev eth2 proto kernel metric 256 pref medium\n";
        #[derive(Clone, Copy)]
        enum Eth2 {
            Joins,
            Removed,
            StaysOut,
        }
        let read = |eth2: Eth2| {
            let tables_read = std::cell::Cell::new(false);
            let show = |v6: bool, what: &[&str]| -> Result<String, String> {
                Ok(match what {
                    ["rule", "show"] => SIM_V4.to_string(),
                    ["route", "show", "table", t] if *t == TABLE_TUNNEL => TUNNEL.to_string(),
                    ["route", "show", "table", "main"] if v6 => {
                        tables_read.set(true);
                        main6.to_string()
                    }
                    ["route", "show", "table", "main"] => MAIN.to_string(),
                    ["route", "show", "table", "all"] => String::new(),
                    other => return Err(format!("{other:?}")),
                })
            };
            let ports = || {
                let member = match eth2 {
                    Eth2::Joins => tables_read.get(),
                    Eth2::Removed => !tables_read.get(),
                    Eth2::StaysOut => false,
                };
                if member {
                    vec!["eth2".to_string()]
                } else {
                    vec![]
                }
            };
            read_with(true, &up(), None, Vec::new, show, ports).map(|p| reported(&p).map(ToString::to_string))
        };
        assert_eq!(read(Eth2::Joins), Ok(None));
        assert_eq!(read(Eth2::Removed), Ok(None));
        let r = read(Eth2::StaysOut).unwrap().unwrap_or_default();
        assert!(r.starts_with("routing_unexpected_route: v6 table main") && r.contains("eth2"), "{r}");
    }

    #[test]
    fn service_users_stop_at_unreachable() {
        // 发现 26：没有 1150 号，引擎在 uplink 表里查不到路由时会落到 tunnel 表、经 tun-out 出去
        let c = |rules: &str| check(rules, TUNNEL, MAIN, &up(), false);
        let missing = SIM_V4.replace("1150:\tfrom all uidrange 1001-1006 unreachable\n", "");
        assert!(c(&missing).unwrap_err().starts_with("routing_missing_rule"));
        let narrower = SIM_V4.replace("uidrange 1001-1006 unreachable", "uidrange 1001-1001 unreachable");
        assert!(c(&narrower).is_err());
        let not_unreachable = SIM_V4.replace("uidrange 1001-1006 unreachable", "uidrange 1001-1006 lookup 200");
        assert!(c(&not_unreachable).is_err());
    }

    /// 网页登录（D114）：检测的用户 privportal 查 uplink 表、查不到就到此为止（两族），窗口里那台设备的包按标记查 uplink 表
    #[test]
    fn portal_rules_are_required_exactly() {
        let c = |rules: &str| check(rules, TUNNEL, MAIN, &up(), false);
        for rule in [
            "1105:\tfrom all uidrange 1008-1008 lookup 100\n",
            "1106:\tfrom all fwmark 0x4d50 lookup 100\n",
            "1151:\tfrom all uidrange 1008-1008 unreachable\n",
        ] {
            assert!(c(&SIM_V4.replace(rule, "")).unwrap_err().starts_with("routing_missing_rule"), "{rule}");
        }
        for (from, to) in [
            ("fwmark 0x4d50 lookup 100", "fwmark 0x4d51 lookup 100"),
            ("fwmark 0x4d50 lookup 100", "fwmark 0x4d50/0xff lookup 100"),
            ("fwmark 0x4d50 lookup 100", "fwmark 0x4d50 lookup 200"),
            ("uidrange 1008-1008 lookup 100", "uidrange 1005-1008 lookup 100"),
            ("uidrange 1008-1008 unreachable", "uidrange 1008-1008 lookup 200"),
        ] {
            assert!(c(&SIM_V4.replace(from, to)).is_err(), "{to}");
        }
        let v6 = SIM_V4.replace("1151:\tfrom all uidrange 1008-1008 unreachable\n", "");
        let tunnel = "default dev tun-out metric 1024 pref medium\nunreachable default dev lo proto static metric 4096 pref medium\n";
        assert!(check(&v6, tunnel, "", &up(), true).unwrap_err().starts_with("routing_missing_rule: v6 1151:"));
    }

    #[test]
    fn only_netifd_rules_going_missing_is_transient() {
        // 发现 31：netifd 重新加载网络配置时逐条删掉再装回它按 UCI 安装的规则，每条缺几毫秒
        for rule in [
            "1000:\tfrom all lookup main suppress_prefixlength 0\n",
            "1100:\tfrom all uidrange 1001-1001 lookup 100\n",
            "1104:\tfrom all uidrange 1006-1006 lookup 100\n",
            "1105:\tfrom all uidrange 1008-1008 lookup 100\n",
            "1106:\tfrom all fwmark 0x4d50 lookup 100\n",
            "1150:\tfrom all uidrange 1001-1006 unreachable\n",
            "1151:\tfrom all uidrange 1008-1008 unreachable\n",
            "1200:\tfrom all lookup 200\n",
        ] {
            let p = problems(&SIM_V4.replace(rule, ""), TUNNEL, MAIN, &up(), false);
            assert_eq!(p.len(), 1, "{rule}: {p:?}");
            assert!(p[0].transient(), "{rule}");
            assert_eq!(reported(&p), Some(&p[0]));
        }
        // 一次重新加载里同时缺好几条（读的时候正好碰上）也一样
        let two = SIM_V4
            .replace("1000:\tfrom all lookup main suppress_prefixlength 0\n", "")
            .replace("1200:\tfrom all lookup 200\n", "");
        let p = problems(&two, TUNNEL, MAIN, &up(), false);
        assert!(p.len() == 2 && p.iter().all(Problem::transient), "{p:?}");
        // 0 号 local 是内核的，netifd 不碰：不在就是被改了
        let p = problems(&SIM_V4.replace("0:\tfrom all lookup local\n", ""), TUNNEL, MAIN, &up(), false);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(!p[0].transient() && p[0].to_string().starts_with("routing_missing_rule: v4 0:"), "{p:?}");
        // 重新加载产生不了的：多出来的规则、tunnel 表没有兜底、不该有的路由
        for (rules, tunnel, main) in [
            (SIM_V4.replace("1000:", "500:\tfrom all lookup 100\n1000:"), TUNNEL.to_string(), MAIN.to_string()),
            (SIM_V4.to_string(), "default dev tun-out scope link\n".to_string(), MAIN.to_string()),
            (SIM_V4.to_string(), format!("{TUNNEL}8.8.8.8 via 192.168.1.1 dev eth0\n"), MAIN.to_string()),
            (SIM_V4.to_string(), TUNNEL.to_string(), format!("{MAIN}default via 192.168.1.1 dev eth0\n")),
        ] {
            let p = problems(&rules, &tunnel, &main, &up(), false);
            assert_eq!(p.len(), 1, "{p:?}");
            assert!(!p[0].transient(), "{p:?}");
        }
    }

    #[test]
    fn a_missing_rule_never_hides_an_immediate_problem() {
        // 1200 号被改成查 uplink 表：设计里的那条不在（单看是重新加载的样子），同时多了一条。报多出来的那条，马上断网
        let changed = SIM_V4.replace("1200:\tfrom all lookup 200", "1200:\tfrom all lookup 100");
        let p = problems(&changed, TUNNEL, MAIN, &up(), false);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].transient() && !p[1].transient());
        assert_eq!(reported(&p).unwrap().to_string(), "routing_unexpected_rule: v4 1200: from all lookup 100");
        assert_eq!(check(&changed, TUNNEL, MAIN, &up(), false).unwrap_err(), reported(&p).unwrap().to_string());
        // 缺一条规则，同时 main 表里出现默认路由
        let missing = SIM_V4.replace("1000:\tfrom all lookup main suppress_prefixlength 0\n", "");
        let main = format!("{MAIN}default via 192.168.1.1 dev eth0\n");
        let p = problems(&missing, TUNNEL, &main, &up(), false);
        assert!(reported(&p).unwrap().to_string().starts_with("routing_unexpected_route: v4 table main"), "{p:?}");
        // 两族合在一起：IPv4 缺一条规则（重新加载的样子），IPv6 多了一条规则
        let v6 = SIM_V4.replace("1000:", "500:\tfrom all lookup 100\n1000:");
        let mut both = problems(&missing, TUNNEL, MAIN, &up(), false);
        both.extend(problems(&v6, TUNNEL, "", &up(), true));
        assert_eq!(reported(&both).unwrap().to_string(), "routing_unexpected_rule: v6 500: from all lookup 100");
        assert_eq!(reported(&[]), None);
    }

    /// D115（§6.10）：IPv6 的规则和 IPv4 一样。只给 IPv6 的上联打开以后，main 表的上联口上多两种内核加的直连路由：
    /// 链路本地的 fe80::/64，和加地址时内核先加、netifd 随即挪进 uplink 表的上联网段
    #[test]
    fn v6_rules_match_v4_and_uplink_kernel_routes_are_fine() {
        let tunnel = "default dev tun-out metric 1024 pref medium\nunreachable default dev lo proto static metric 4096 pref medium\n";
        let main = "fdaa:bbbb:cccc:1::/64 dev seg1 proto kernel metric 256 pref medium\nfe80::/64 dev seg1 proto kernel metric 256 pref medium\n";
        assert_eq!(check(SIM_V4, tunnel, main, &up(), true), Ok(()));
        // 原来只有四条的 IPv6 规则：缺 1100–1106
        let old = "0:\tfrom all lookup local\n1000:\tfrom all lookup main suppress_prefixlength 0\n\
                   1150:\tfrom all uidrange 1001-1006 unreachable\n1151:\tfrom all uidrange 1008-1008 unreachable\n\
                   1200:\tfrom all lookup 200\n";
        assert!(check(old, tunnel, main, &up(), true).unwrap_err().starts_with("routing_missing_rule: v6 1100:"));
        // IPv6 同样要有 1150 号：服务用户的 IPv6 连接不能落到 tunnel 表
        let no_stop = SIM_V4.replace("1150:\tfrom all uidrange 1001-1006 unreachable\n", "");
        assert!(check(&no_stop, tunnel, main, &up(), true).unwrap_err().starts_with("routing_missing_rule"));
        // OpenWrt netifd 在 IPv6 main 表加的 ULA unreachable dev lo 路由合法
        let openwrt_v6 = format!(
            "{main}::1 dev lo proto kernel metric 256 pref medium\n\
             unreachable fdaa:bbbb:cccc::/48 dev lo proto static metric 2147483647 pref medium\n"
        );
        assert_eq!(check(SIM_V4, tunnel, &openwrt_v6, &up(), true), Ok(()));
        // 上联口上内核加的直连路由
        let ula = Some(("fdaa:bbbb:cccc::".parse().unwrap(), 48));
        let c = |extra: &str| {
            let m = format!("{main}{extra}");
            reported(&problems_on(SIM_V4, tunnel, &m, &up(), &[], ula, true)).map_or(Ok(()), |p| Err(p.to_string()))
        };
        for ok in [
            "fe80::/64 dev eth0 proto kernel metric 256 pref medium\n",
            "2001:db8:6::/64 dev eth0 proto kernel metric 256 pref medium\n",
            "2001:db8:6::/48 dev eth0 proto kernel metric 256 expires 239sec pref medium\n",
        ] {
            assert_eq!(c(ok), Ok(()), "{ok}");
        }
        for bad in [
            // 太宽、和内部地址段重叠（FakeIP、tun-out、网段的 ULA、链路本地）
            "2001:db8::/32 dev eth0 proto kernel metric 256 pref medium\n",
            "fc00::/64 dev eth0 proto kernel metric 256 pref medium\n",
            "fdfe:dcba:9876::/64 dev eth0 proto kernel metric 256 pref medium\n",
            "fdaa:bbbb:cccc:5::/64 dev eth0 proto kernel metric 256 pref medium\n",
            "fe80::/10 dev eth0 proto kernel metric 256 pref medium\n",
            "fe80:0:0:1::/64 dev eth0 proto kernel metric 256 pref medium\n",
            // 不是内核加的、带 via、默认路由、空路由
            "2001:db8:6::/64 dev eth0 proto static metric 1024 pref medium\n",
            "2001:db8:7::/64 via fe80::1 dev eth0 proto static metric 1024 pref medium\n",
            "default via fe80::1 dev eth0 proto static metric 512 pref medium\n",
            "unreachable 2001:db8:6::/64 dev lo proto static metric 2147483647 pref medium\n",
        ] {
            assert!(c(bad).unwrap_err().starts_with("routing_unexpected_route: v6 table main"), "{bad}");
        }
    }

    #[test]
    fn rejects_spoofed_tunnel_routes_unknown_devs_and_internal_overlaps() {
        for bad_tunnel in [
            "default dev tun-out2 scope link\nunreachable default metric 4096\n",
            "default dev tun-out via 192.168.1.1\nunreachable default metric 4096\n",
            "default dev tun-out scope link\nunreachable default from 10.0.0.0/8 metric 4096\n",
        ] {
            assert!(check(SIM_V4, bad_tunnel, MAIN, &up(), false).is_err(), "{bad_tunnel}");
        }
        for bad_main in [
            "throw 0.0.0.0/1\n",
            "prohibit 1.1.1.1\n",
            "blackhole 1.1.1.1\n",
            "1.1.1.1 dev rogue0 proto kernel scope link\n",
            "1.1.1.1 via 10.88.1.2 dev seg1\n",
            "198.18.0.0/15 dev eth0 proto kernel scope link\n",
            "10.88.1.0/24 dev eth0 proto kernel scope link\n",
            "172.19.0.0/30 dev eth0 proto kernel scope link\n",
        ] {
            let m = format!("{MAIN}{bad_main}");
            assert!(
                check(SIM_V4, TUNNEL, &m, &up(), false).unwrap_err().starts_with("routing_unexpected_route"),
                "{bad_main}"
            );
        }
    }

    #[test]
    fn fast_tables_hold_only_the_expected_routes() {
        let ok = "default via 10.0.2.2 dev eth1 proto dhcp src 10.0.2.15 metric 100\n\
                  throw 198.18.0.0/15 table 140\n\
                  default dev mwg0 table 140 scope link\n\
                  default dev mwg3 table 143 scope link linkdown\n\
                  throw 198.18.0.0/15 table 143 proto static\n\
                  local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1\n";
        assert!(fast_table_problems(ok, &[0, 3], false).is_empty());
        // 表 140 不在快速通道的列表里：整张表都应当是空的
        let p = fast_table_problems(ok, &[3], false);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p.iter().all(|x| matches!(x, Problem::UnexpectedRoute { table, v6: false, .. } if table == "140")));
        // 走网关、走别的接口、别的网段：都算多出来的路由
        for bad in [
            "default via 10.9.0.1 dev mwg0 table 140",
            "default dev mwg1 table 140 scope link",
            "default dev eth1 table 140 scope link",
            "10.0.0.0/8 dev mwg0 table 140 scope link",
            "throw 0.0.0.0/0 table 140",
            "blackhole default table 147",
        ] {
            assert_eq!(fast_table_problems(bad, &[0, 7], false).len(), 1, "{bad}");
        }
        // IPv6 的表 140–147 一直是空的（D137）
        let v6 = "default dev mwg0 table 140 metric 1024 pref medium\nthrow fc00::/18 table 140\n";
        assert_eq!(fast_table_problems(v6, &[0], true).len(), 2);
        // 别的表不归这里管
        assert!(fast_table_problems("default dev tun0 table 100\ndefault dev mwg0 table 148", &[], false).is_empty());
    }
}
