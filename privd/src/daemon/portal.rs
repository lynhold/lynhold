//! 需要网页登录的上联（D114，DESIGN.md §6.9）：检测和登录窗口。
//!
//! 检测：上联口有地址而路由器连不出去（断网保护中）时，以 privportal 的用户（uid 1008）跑 `privparse --portal`：
//! 经上游 DHCP 给的 DNS 解析写死的检测地址，再发一个明文 HTTP 请求。每一步只往 guard 的 portal_probe 里放这一步要连的
//! 地址 . 协议 . 端口（元素带超时），网卡层的 nd_entry 取并集。结果三种：不需要登录、需要登录（记下是哪个检测地址
//! 查出来的）、未知（按不需要登录处理）。在家隧道通时一次都不检测；"不需要登录"以后停下，直到下一次进入断网保护中或者
//! 换地址；未知时 30 秒、2 分钟、10 分钟后各再试一次；同一个上联地址 10 分钟内最多开始一轮。拨号的上联不检测。
//!
//! 登录窗口：用户在界面上为自己这台设备打开（`portal_open`，要会话）。这台设备（IPv4 地址 . MAC）放进
//! portal_clients，它的包在 prerouting 打上登录标记，TCP 和 DNS 经上联口直接出去（guard.nft 的规则，§6.9）。
//! 元素的超时是离截止还剩的时间，每次写集合（审计每一轮）都按剩余时间重写：privd 不在了，窗口最迟在原定的截止时间
//! 关上。窗口期间每 5 秒用查出需要登录的那个检测地址检测一次，回了约定的内容就关窗口、马上查一次线路。

use super::{log, sys, Daemon, State as DState, TxnError};
use crate::guard::{Entry, PortalWindow, L4};
use crate::parse::portal::{Host, PortalRequest, PortalResult, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 结果未知时隔多久再试（各一次）
const RETRY: [Duration; 3] = [Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(600)];
/// 同一个上联地址两轮检测的开始至少隔多久
const ROUND_GAP: Duration = Duration::from_secs(600);
/// 解析一步、请求一步各给子进程多久（子进程自己的上限是 DNS 2×3 秒、HTTP 10 秒）
const RESOLVE_TIME: Duration = Duration::from_secs(7);
const PROBE_TIME: Duration = Duration::from_secs(12);
/// 登录窗口最长多久
pub const WINDOW: Duration = Duration::from_secs(600);
/// 窗口期间多久检测一次
const WINDOW_POLL: Duration = Duration::from_secs(5);
/// 上游给的 DNS 最多用几个
const MAX_DNS: usize = 3;

/// 一个上联地址上的结论
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    NoLogin,
    Portal(Host),
    Unknown,
}

pub(super) struct Probe {
    entries: BTreeSet<Entry>,
    deadline: Instant,
}

/// 这一步放行给谁用
#[derive(Debug, Clone, Copy)]
pub(super) enum ProbeFor {
    /// 网页登录的检测：首次配置的向导里（`wizard`），或者断网保护中
    Portal { wizard: bool },
    /// 只给 IPv6 的上联查 NAT64 前缀（D115）：打开着 IPv6、没锁定、不在紧急状态
    Nat64,
}

pub(super) struct Window {
    ip: Ipv4Addr,
    mac: String,
    dns: Option<Ipv4Addr>,
    deadline: Instant,
    host: Host,
    /// 打开时的上联口和地址：换了就关
    key: (String, Ipv4Addr),
    last_poll: Instant,
}

/// 检测和窗口的状态（在 inner 里）
#[derive(Default)]
pub(super) struct PState {
    /// 当前检测针对的上联口和地址
    key: Option<(String, Ipv4Addr)>,
    outcome: Option<Outcome>,
    /// 这个地址上最近一轮开始的时间（重试不算新的一轮）
    round_started: Option<Instant>,
    /// 结果未知以后已经重试了几次
    retries: usize,
    /// 下一轮什么时候开始；None 表示不再检测
    next_at: Option<Instant>,
    /// 正在检测
    checking: bool,
    /// 这一步放行的几项
    probe: Option<Probe>,
    /// 只给 IPv6 的上联查 NAT64 前缀（RFC 7050，D115）这一步放行的几项：和检测分开放，两边不会互相清掉
    probe6: Option<Probe>,
    window: Option<Window>,
    /// 上一秒能不能检测（断网保护中、有地址）：进入断网保护中时重新开始
    was_eligible: bool,
}

impl PState {
    /// 这一秒该不该开始一轮检测。`key`：上联口和它的地址（没有就是 None）；`eligible`：断网保护中、没锁、没有窗口
    fn due(&mut self, key: Option<(String, Ipv4Addr)>, eligible: bool, now: Instant) -> bool {
        let Some(key) = key.filter(|_| eligible) else {
            self.was_eligible = false;
            return false;
        };
        if self.key.as_ref() != Some(&key) {
            // 换了上联口或者地址：从头来，新地址不受上一个地址的间隔限制
            *self = PState { key: Some(key), next_at: Some(now), was_eligible: true, ..Default::default() };
        } else if !self.was_eligible {
            // 又进入断网保护中：重新检测，同一个地址 10 分钟内最多开始一轮
            self.was_eligible = true;
            self.outcome = None;
            self.retries = 0;
            let earliest = self.round_started.map_or(now, |t| t + ROUND_GAP);
            self.next_at = Some(earliest.max(now));
        }
        !self.checking && self.next_at.is_some_and(|t| now >= t)
    }

    fn start(&mut self, now: Instant) {
        if self.retries == 0 {
            self.round_started = Some(now);
        }
        self.next_at = None;
        self.checking = true;
    }

    fn finish(&mut self, key: &(String, Ipv4Addr), out: Outcome, now: Instant) {
        self.checking = false;
        if self.key.as_ref() != Some(key) {
            return; // 检测期间换了地址：结果不算
        }
        self.next_at = match out {
            Outcome::Unknown if self.retries < RETRY.len() => {
                let t = now + RETRY[self.retries];
                self.retries += 1;
                Some(t)
            }
            _ => None,
        };
        self.outcome = Some(out);
    }

    pub(super) fn window_open(&self) -> bool {
        self.window.is_some()
    }

    pub(super) fn probe_active(&self) -> bool {
        self.probe.is_some() || self.probe6.is_some()
    }
}

/// 状态里的网页登录（界面用，登录以后才有）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalStatus {
    /// checking：正在检测；required：需要网页登录；none：不需要；unknown：没有回应（按不需要处理）
    pub state: String,
    /// 需要登录时：查出来的检测地址（界面的"打开登录页"指向它，写死在固件里）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// 登录窗口开着：还剩几秒
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    /// 登录窗口给的是哪台设备（IPv4 地址）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ip: Option<String>,
}

fn secs_left(deadline: Instant, now: Instant) -> u64 {
    let d = deadline.saturating_duration_since(now);
    (d.as_millis().div_ceil(1000) as u64).max(1)
}

/// 上游给的地址能不能用（DNS 服务器、检测地址解析出来的地址）：单播，不在路由器自己用的地址段里
/// （回环、0.0.0.0/8、组播和保留段、广播、链路本地、FakeIP、tun-out、网段），不是上联口自己的地址
pub fn addr_ok(a: Ipv4Addr, own: Ipv4Addr) -> bool {
    let o = a.octets();
    let inside = |net: [u8; 4], len: u32| {
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        (u32::from(a) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
    };
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || a.is_broadcast()
        || a.is_link_local()
        || o[0] == 0
        || o[0] >= 240
        || inside([198, 18, 0, 0], 15)
        || inside([172, 19, 0, 0], 30)
        || inside([10, 88, 0, 0], 16)
        || a == own)
}

/// 邻居表里一行：`10.88.1.23 dev seg1 lladdr aa:bb:cc:dd:ee:ff REACHABLE`。返回（地址, 网卡, MAC）
pub(super) fn parse_neigh(line: &str) -> Option<(IpAddr, String, String)> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let ip: IpAddr = w.first()?.parse().ok()?;
    let dev = w.windows(2).find(|p| p[0] == "dev")?[1].to_string();
    let mac = w.windows(2).find(|p| p[0] == "lladdr")?[1].to_ascii_lowercase();
    let ok = mac.len() == 17 && mac.split(':').all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()));
    if !ok || w.iter().any(|s| *s == "FAILED" || *s == "INCOMPLETE") {
        return None;
    }
    Some((ip, dev, mac))
}

/// 客户端网段上的 IPv4 邻居：（地址, 网卡, MAC），刚确认过的（REACHABLE 一类）排在很久没用的（STALE）前面。只认这个
/// 网段自己的地址（segN 上是 10.88.N.x）：邻居表是照设备发的 ARP 记的，设备换过地址时旧的那条还在，设备也能用不相干的
/// 地址发 ARP（docs/sim-findings.md 发现 96）
pub(super) fn segment_neighbors(neigh4: &str) -> Vec<(Ipv4Addr, String, String)> {
    let mut out: Vec<(u8, (Ipv4Addr, String, String))> = neigh4
        .lines()
        .filter_map(|l| {
            let (IpAddr::V4(ip), dev, mac) = parse_neigh(l)? else { return None };
            let n: u8 = dev.strip_prefix("seg")?.parse().ok()?;
            let fresh = l.split_whitespace().any(|w| matches!(w, "REACHABLE" | "DELAY" | "PROBE" | "PERMANENT"));
            (ip.octets()[..3] == [10, 88, n]).then_some((u8::from(!fresh), (ip, dev, mac)))
        })
        .collect();
    out.sort_by_key(|(stale, _)| *stale);
    out.into_iter().map(|(_, x)| x).collect()
}

/// 连接的对端是哪台设备：IPv4 时查邻居表得到 MAC；IPv6 时先查它的 MAC，再在同一个网段的邻居表里找这个 MAC 的
/// IPv4 地址。只认客户端网段（seg 加数字）上的邻居
pub fn find_client(neigh4: &str, neigh6: &str, peer: IpAddr) -> Option<(Ipv4Addr, String)> {
    let mut v4 = segment_neighbors(neigh4).into_iter();
    match peer {
        IpAddr::V4(p) => v4.find(|(ip, _, _)| *ip == p).map(|(_, _, mac)| (p, mac)),
        IpAddr::V6(p) => {
            // 链路本地地址在别的接口（上联口）上也可能有，几条都看
            let on: Vec<_> = neigh6.lines().filter_map(parse_neigh).filter(|(ip, _, _)| *ip == IpAddr::V6(p)).collect();
            v4.find(|(_, d, m)| on.iter().any(|(_, dev, mac)| d == dev && m == mac)).map(|(ip, _, mac)| (ip, mac))
        }
    }
}

impl Daemon {
    /// 网页登录在 guard 里的样子（extras 用）：检测这一步放行的几项和剩下的秒数、窗口。锁着（紧急断网）、紧急状态、
    /// 已保护（窗口该关了）时一律没有，下一次写集合就清掉
    pub(super) fn portal_extras(g: &super::Inner, now: Instant) -> (BTreeSet<Entry>, u64, Option<PortalWindow>) {
        if g.emergency || g.status.locked || matches!(g.status.state, DState::Locked | DState::Emergency) {
            return (BTreeSet::new(), 0, None);
        }
        let mut probe = BTreeSet::new();
        let mut secs = 0;
        for p in [&g.portal.probe, &g.portal.probe6].into_iter().flatten().filter(|p| now < p.deadline) {
            probe.extend(p.entries.iter().copied());
            secs = secs.max(secs_left(p.deadline, now));
        }
        let window = g
            .portal
            .window
            .as_ref()
            .filter(|w| now < w.deadline && g.status.state != DState::Protected)
            .map(|w| PortalWindow { ip: w.ip, mac: w.mac.clone(), dns: w.dns, secs: secs_left(w.deadline, now) });
        (probe, secs, window)
    }

    pub(super) fn portal_status(&self) -> Option<PortalStatus> {
        let g = self.lock();
        let p = &g.portal;
        let now = Instant::now();
        let window = p.window.as_ref().filter(|w| now < w.deadline);
        let (state, host) = match p.outcome {
            _ if p.checking && p.outcome.is_none() => ("checking", None),
            Some(Outcome::Portal(h)) => ("required", Some(h.name().to_string())),
            Some(Outcome::NoLogin) => ("none", None),
            Some(Outcome::Unknown) => ("unknown", None),
            None if window.is_none() => return None,
            None => ("required", None),
        };
        Some(PortalStatus {
            state: state.into(),
            host,
            window_secs: window.map(|w| secs_left(w.deadline, now)),
            window_ip: window.map(|w| w.ip.to_string()),
        })
    }

    /// 上联口和它的地址（检测针对的那一个）：物理上联口和 WiFi 上联接口自己的地址，拨号的口不算
    fn portal_key(&self) -> Option<(String, Ipv4Addr)> {
        let g = self.lock();
        g.uplink_src.ip.iter().next().map(|(a, d)| (d.clone(), *a))
    }

    /// 上游 DHCP 给这个上联口的 DNS 服务器（udhcpc 的钩子记在内存盘里），按规则检查过
    fn portal_dns(&self, dev: &str, own: Ipv4Addr) -> Vec<Ipv4Addr> {
        let Some(dir) = &self.cfg.upstream_dns_dir else { return vec![] };
        let Ok(text) = std::fs::read_to_string(dir.join(dev)) else { return vec![] };
        let mut out: Vec<Ipv4Addr> = Vec::new();
        for ip in text.lines().take(8).filter_map(|l| l.trim().parse::<Ipv4Addr>().ok()) {
            if addr_ok(ip, own) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        out.truncate(MAX_DNS);
        out
    }

    /// 能不能做这一步检测：`wizard` 为真时是首次配置的引导解析里（未配置状态），否则要在断网保护中
    fn portal_allowed(g: &super::Inner, why: ProbeFor) -> bool {
        let state_ok = match why {
            ProbeFor::Portal { wizard: true } => g.status.state == DState::Unconfigured,
            ProbeFor::Portal { wizard: false } => g.status.state == DState::FailClosed || g.portal.window.is_some(),
            // 配置事务进行中不查：这里写的集合按此刻的配置，会冲掉事务写的新旧并集
            ProbeFor::Nat64 => !g.v6.on.is_empty() && !Self::v6_blocked(g) && !g.txn,
        };
        state_ok && !g.emergency && !g.status.locked
    }

    /// 把这一步要放行的几项写进 guard（None 时清掉），在 set_apply 下和别的集合一起写
    fn portal_set_probe(&self, probe: Option<Probe>, why: ProbeFor) -> bool {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let mut g = self.lock();
            if probe.is_some() && !Self::portal_allowed(&g, why) {
                return false;
            }
            match why {
                ProbeFor::Portal { .. } => g.portal.probe = probe,
                ProbeFor::Nat64 => g.portal.probe6 = probe,
            }
            self.desired(g.model.as_ref(), g.status.locked, &Self::extras(&g))
        };
        match self.apply_sets(&sets) {
            Ok(()) => true,
            Err(e) => {
                log(format!("网页登录检测：写集合失败：{e}"));
                false
            }
        }
    }

    /// 检测的一步：放行这几项，跑子进程，再清掉。没有结果时交回原因（给日志用，不含地址）
    fn portal_step(
        &self,
        entries: BTreeSet<Entry>,
        req: &PortalRequest,
        time: Duration,
        why: ProbeFor,
    ) -> Result<PortalResult, &'static str> {
        let deadline = Instant::now() + time;
        if !self.portal_set_probe(Some(Probe { entries, deadline }), why) {
            return Err("此刻不能放行这次查询");
        }
        let input = serde_json::to_vec(req).unwrap();
        let out = self.run_sandboxed(self.cfg.privportal_uid, &["--portal"], input, deadline, None);
        self.portal_set_probe(None, why);
        match out {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| "子进程的结果读不出"),
            Err(e) => {
                let why = match e {
                    super::import::RunError::Timeout => "超时",
                    super::import::RunError::Start(_) => "没有启动",
                    super::import::RunError::Sandbox(_) => "被沙箱终止",
                    _ => "出错",
                };
                log(format!("网页登录检测：子进程没有结果（{why}）"));
                Err("子进程没有结果")
            }
        }
    }

    /// 按 RFC 7050 查 NAT64 前缀：经上游 DHCPv6 给的 DNS（最多三个）查 ipv4only.arpa 的 AAAA 记录，交回查到的地址。
    /// 这几秒 guard 只放行 privportal 连这几个服务器的 UDP 53。查不到时交回原因（不含地址）
    pub(super) fn dns64_query(&self, servers: &[std::net::Ipv6Addr]) -> Result<Vec<std::net::Ipv6Addr>, String> {
        let servers: Vec<std::net::Ipv6Addr> = servers.iter().copied().take(MAX_DNS).collect();
        let entries = servers.iter().map(|&a| Entry { addr: a.into(), l4: L4::Udp, ports: (53, 53) }).collect();
        let req = PortalRequest::Nat64 { servers };
        let r = self.portal_step(entries, &req, RESOLVE_TIME, ProbeFor::Nat64)?;
        match r.error {
            // 子进程只交回固定的代码（dns_unreachable、dns_timeout 这些）
            Some(e) => Err(e.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(32).collect()),
            None => Ok(r.addresses6),
        }
    }

    /// 查一个检测地址：解析，再发请求
    fn portal_check(&self, host: Host, dns: &[Ipv4Addr], own: Ipv4Addr, wizard: bool) -> Verdict {
        let entries = dns.iter().map(|&a| Entry { addr: a.into(), l4: L4::Udp, ports: (53, 53) }).collect();
        let req = PortalRequest::Resolve { servers: dns.to_vec(), host };
        let Ok(r) = self.portal_step(entries, &req, RESOLVE_TIME, ProbeFor::Portal { wizard }) else {
            return Verdict::NoAnswer;
        };
        let Some(addr) = r.addresses.iter().copied().find(|a| addr_ok(*a, own)) else {
            if !r.addresses.is_empty() {
                log("网页登录检测：检测地址解析到路由器自己用的地址段，按没有回应处理");
            }
            return Verdict::NoAnswer;
        };
        let entries = BTreeSet::from([Entry { addr: addr.into(), l4: L4::Tcp, ports: (80, 80) }]);
        self.portal_step(entries, &PortalRequest::Probe { addr, host }, PROBE_TIME, ProbeFor::Portal { wizard })
            .ok()
            .and_then(|r| r.verdict)
            .unwrap_or(Verdict::NoAnswer)
    }

    /// 一轮检测：先查苹果的地址；它回"成功"（线路仍然不通）或者没有回应时再查谷歌的
    fn portal_round(&self, key: &(String, Ipv4Addr), wizard: bool) -> Outcome {
        let dns = self.portal_dns(&key.0, key.1);
        if dns.is_empty() {
            log("网页登录检测：上联口没有上游给的 DNS，跳过");
            return Outcome::Unknown;
        }
        let apple = self.portal_check(Host::Apple, &dns, key.1, wizard);
        if apple == Verdict::Portal {
            return Outcome::Portal(Host::Apple);
        }
        let google = self.portal_check(Host::Google, &dns, key.1, wizard);
        match (apple, google) {
            (_, Verdict::Portal) => Outcome::Portal(Host::Google),
            (Verdict::Success, _) | (_, Verdict::Success) => Outcome::NoLogin,
            _ => Outcome::Unknown,
        }
    }

    fn portal_log(out: Outcome) {
        match out {
            Outcome::Portal(h) => log(format!("网页登录检测：需要网页登录（{} 查出）", h.name())),
            Outcome::NoLogin => log("网页登录检测：不需要登录"),
            Outcome::Unknown => log("网页登录检测：没有回应"),
        }
    }

    /// 首次配置的引导解析里加密 DNS 都连不上时（D76、§6.9）：先检测。返回 true 表示需要网页登录（不退回明文 DNS）
    pub(super) fn portal_check_for_bootstrap(&self) -> bool {
        if !self.loaded.portal {
            return false;
        }
        let _one = self.portal_round_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(key) = self.portal_key() else { return false };
        {
            let mut g = self.lock();
            if g.portal.key.as_ref() != Some(&key) {
                g.portal = PState { key: Some(key.clone()), ..Default::default() };
            }
            g.portal.start(Instant::now());
        }
        let out = self.portal_round(&key, true);
        Self::portal_log(out);
        let mut g = self.lock();
        g.portal.finish(&key, out, Instant::now());
        // 向导里不自己重试：用户再导入一次就再检测一次
        g.portal.next_at = None;
        matches!(out, Outcome::Portal(_))
    }

    /// 关窗口（原因写进日志），在 set_apply 下重写集合。集合写完以后状态里才没有窗口：状态说窗口关了的时候，guard
    /// 已经不放行那台设备（以前先从状态里去掉窗口、再写集合，中间这段时间设备的连接仍直接出去，
    /// docs/sim-findings.md 发现 48）。审计和别的集合写入都在 set_apply 下，看不到中间的样子
    pub(super) fn portal_close(&self, why: &str) -> bool {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let mut g = self.lock();
            let Some(w) = g.portal.window.take() else {
                return false;
            };
            let sets = self.desired(g.model.as_ref(), g.status.locked, &Self::extras(&g));
            g.portal.window = Some(w);
            sets
        };
        if let Err(e) = self.apply_sets(&sets) {
            log(format!("关登录窗口时写集合失败：{e}"));
        }
        self.lock().portal.window = None;
        log(format!("登录窗口关闭：{why}"));
        true
    }

    /// 紧急状态、紧急清除、退出时：检测和窗口一起停下。顺序和 portal_close 一样：集合写完以后状态里才没有它们
    pub(super) fn portal_abort(&self, why: &str) {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let mut g = self.lock();
            let (w, p) = (g.portal.window.take(), g.portal.probe.take());
            if w.is_none() && p.is_none() {
                return;
            }
            let sets = self.desired(g.model.as_ref(), g.status.locked, &Self::extras(&g));
            (g.portal.window, g.portal.probe) = (w, p);
            sets
        };
        if let Err(e) = self.apply_sets(&sets) {
            log(format!("停网页登录时写集合失败：{e}"));
        }
        {
            let mut g = self.lock();
            g.portal.window = None;
            g.portal.probe = None;
        }
        log(format!("网页登录的检测和窗口停下：{why}"));
    }

    /// 打开登录窗口（D114）：`peer` 是管理界面连接的对端地址（privweb 交来）
    pub fn portal_open(&self, peer: IpAddr) -> Result<PortalStatus, TxnError> {
        if !self.loaded.portal {
            return Err(TxnError::new("portal_unsupported"));
        }
        let key = self.portal_key().ok_or_else(|| TxnError::new("uplink_down"))?;
        let n4 = sys::run("ip", &["-4", "neigh", "show"]).unwrap_or_default();
        let n6 =
            if peer.is_ipv6() { sys::run("ip", &["-6", "neigh", "show"]).unwrap_or_default() } else { String::new() };
        let (ip, mac) = find_client(&n4, &n6, peer).ok_or_else(|| TxnError::new("portal_no_ipv4"))?;
        let dns = self.portal_dns(&key.0, key.1).first().copied();
        {
            let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
            let sets = {
                let mut g = self.lock();
                if g.emergency || g.status.state == DState::Emergency {
                    return Err(TxnError::new("emergency"));
                }
                if g.status.locked {
                    return Err(TxnError::new("lockdown_on"));
                }
                if g.status.state == DState::Protected {
                    return Err(TxnError::new("portal_not_needed"));
                }
                let host = match (g.portal.key.as_ref() == Some(&key), g.portal.outcome) {
                    (true, Some(Outcome::Portal(h))) => h,
                    _ => return Err(TxnError::new("portal_not_detected")),
                };
                let now = Instant::now();
                g.portal.window = Some(Window {
                    ip,
                    mac,
                    dns,
                    deadline: now + self.cfg.portal_window,
                    host,
                    key: key.clone(),
                    last_poll: now,
                });
                self.desired(g.model.as_ref(), g.status.locked, &Self::extras(&g))
            };
            if let Err(e) = self.apply_sets(&sets) {
                self.lock().portal.window = None;
                return Err(TxnError::new(format!("sets_failed: {e}")));
            }
        }
        log(format!(
            "登录窗口打开：一台设备的 TCP 和 DNS 直接经上联口出去，最多 {} 秒",
            self.cfg.portal_window.as_secs()
        ));
        Ok(self.portal_status().unwrap_or_default())
    }

    pub fn portal_done(&self) -> Result<(), TxnError> {
        self.portal_close("用户点了完成");
        Ok(())
    }

    /// 监视线程：每秒看一次。窗口开着时看该不该关、每 5 秒检测一次；否则看该不该开始一轮检测
    pub(super) fn portal_watch(self: Arc<Self>) {
        if !self.loaded.portal || self.cfg.upstream_dns_dir.is_none() {
            return;
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
            self.portal_tick();
        }
    }

    fn portal_tick(&self) {
        let key = self.portal_key();
        let now = Instant::now();
        // 已保护：线路通了，之前查出的"需要登录"作废（登录以后线路检查比窗口里的检测先查通，或者在别处登录过），
        // 界面不再提示登录
        {
            let mut g = self.lock();
            if g.status.state == DState::Protected && matches!(g.portal.outcome, Some(Outcome::Portal(_))) {
                g.portal.outcome = Some(Outcome::NoLogin);
                g.portal.next_at = None;
            }
        }
        // 窗口
        let window = {
            let g = self.lock();
            g.portal.window.as_ref().map(|w| {
                let why = if g.emergency || g.status.state == DState::Emergency {
                    Some("紧急状态")
                } else if g.status.locked {
                    Some("紧急断网")
                } else if g.status.state == DState::Locked {
                    Some("锁定")
                } else if g.status.state == DState::Protected {
                    Some("已保护")
                } else if now >= w.deadline {
                    Some("到时间了")
                } else if key.as_ref() != Some(&w.key) {
                    Some("上联口换了地址或网卡")
                } else {
                    None
                };
                (why, now.duration_since(w.last_poll) >= WINDOW_POLL, w.host, w.key.clone())
            })
        };
        if let Some((why, poll, host, wkey)) = window {
            if let Some(why) = why {
                self.portal_close(why);
                return;
            }
            if !poll {
                return;
            }
            let _one = self.portal_round_lock.lock().unwrap_or_else(|e| e.into_inner());
            let dns = self.portal_dns(&wkey.0, wkey.1);
            let v = if dns.is_empty() { Verdict::NoAnswer } else { self.portal_check(host, &dns, wkey.1, false) };
            {
                let mut g = self.lock();
                if let Some(w) = g.portal.window.as_mut() {
                    w.last_poll = Instant::now();
                }
            }
            if v == Verdict::Success && self.portal_close("登录完成（检测回了约定的内容）") {
                let mut g = self.lock();
                g.portal.outcome = Some(Outcome::NoLogin);
                g.portal.next_at = None;
                g.line_poke = true;
            }
            return;
        }
        // 检测
        let start = {
            let mut g = self.lock();
            let pppoe_only = key.is_none();
            let eligible = !pppoe_only
                && g.status.state == DState::FailClosed
                && !g.emergency
                && !g.status.locked
                && g.model.is_some();
            let due = g.portal.due(key.clone(), eligible, now);
            if due {
                g.portal.start(now);
            }
            due
        };
        if !start {
            return;
        }
        let Some(key) = key else { return };
        let out = {
            let _one = self.portal_round_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.portal_round(&key, false)
        };
        Self::portal_log(out);
        self.lock().portal.finish(&key, out, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(a: [u8; 4]) -> Option<(String, Ipv4Addr)> {
        Some(("eth0".into(), Ipv4Addr::from(a)))
    }

    #[test]
    fn detection_schedule() {
        let t0 = Instant::now();
        let mut p = PState::default();
        // 不在断网保护中：不检测
        assert!(!p.due(k([192, 168, 1, 50]), false, t0));
        // 进入断网保护中：马上检测
        assert!(p.due(k([192, 168, 1, 50]), true, t0));
        p.start(t0);
        assert!(!p.due(k([192, 168, 1, 50]), true, t0), "检测中不再开始");
        p.finish(&k([192, 168, 1, 50]).unwrap(), Outcome::Unknown, t0);
        // 未知：30 秒、2 分钟、10 分钟后各再试一次
        let mut t = t0;
        for d in RETRY {
            assert!(!p.due(k([192, 168, 1, 50]), true, t + d - Duration::from_secs(1)));
            t += d;
            assert!(p.due(k([192, 168, 1, 50]), true, t));
            p.start(t);
            p.finish(&k([192, 168, 1, 50]).unwrap(), Outcome::Unknown, t);
        }
        assert!(!p.due(k([192, 168, 1, 50]), true, t + Duration::from_secs(3600)), "重试完就停下");
        // 回到已保护又进入断网保护中：同一个地址离上一轮开始不到 10 分钟要等
        let mut p = PState::default();
        assert!(p.due(k([192, 168, 1, 50]), true, t0));
        p.start(t0);
        p.finish(&k([192, 168, 1, 50]).unwrap(), Outcome::NoLogin, t0);
        assert!(!p.due(k([192, 168, 1, 50]), true, t0 + Duration::from_secs(5)), "不需要登录以后停下");
        assert!(!p.due(k([192, 168, 1, 50]), false, t0 + Duration::from_secs(60)));
        assert!(!p.due(k([192, 168, 1, 50]), true, t0 + Duration::from_secs(120)));
        assert!(p.due(k([192, 168, 1, 50]), true, t0 + ROUND_GAP));
        // 换了地址：马上检测
        let mut p = PState::default();
        assert!(p.due(k([192, 168, 1, 50]), true, t0));
        p.start(t0);
        p.finish(&k([192, 168, 1, 50]).unwrap(), Outcome::NoLogin, t0);
        assert!(p.due(k([192, 168, 1, 51]), true, t0 + Duration::from_secs(1)));
        // 检测期间换了地址：旧地址的结果不算
        p.start(t0);
        p.finish(&k([192, 168, 1, 50]).unwrap(), Outcome::Portal(Host::Apple), t0);
        assert_eq!(p.outcome, None);
        // 没有地址：不检测
        assert!(!PState::default().due(None, true, t0));
    }

    #[test]
    fn upstream_addresses_are_checked() {
        let own = Ipv4Addr::new(192, 168, 1, 50);
        for ok in ["192.168.1.1", "10.0.0.1", "172.16.5.5", "17.253.144.10", "100.64.0.1"] {
            assert!(addr_ok(ok.parse().unwrap(), own), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "169.254.1.1",
            "198.18.0.5",
            "198.19.255.1",
            "172.19.0.1",
            "172.19.0.2",
            "10.88.1.1",
            "10.88.200.3",
            "192.168.1.50",
        ] {
            assert!(!addr_ok(bad.parse().unwrap(), own), "{bad}");
        }
        assert!(addr_ok("172.19.0.4".parse().unwrap(), own));
        assert!(addr_ok("198.20.0.1".parse().unwrap(), own));
    }

    #[test]
    fn finds_the_client_by_neighbor_table() {
        let n4 = "10.88.1.23 dev seg1 lladdr AA:bb:cc:dd:ee:01 REACHABLE\n\
                  10.88.1.24 dev seg1 lladdr aa:bb:cc:dd:ee:02 STALE\n\
                  10.88.1.25 dev seg1  FAILED\n\
                  192.168.1.1 dev eth0 lladdr 02:00:00:00:00:01 REACHABLE\n";
        let n6 = "fd00:1::23 dev seg1 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n\
                  fd00:1::99 dev seg1 lladdr aa:bb:cc:dd:ee:99 REACHABLE\n\
                  fe80::1 dev eth0 lladdr 02:00:00:00:00:01 router REACHABLE\n";
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            find_client(n4, n6, ip("10.88.1.23")),
            Some(("10.88.1.23".parse().unwrap(), "aa:bb:cc:dd:ee:01".into()))
        );
        assert_eq!(find_client(n4, n6, ip("10.88.1.25")), None, "没有 MAC");
        assert_eq!(find_client(n4, n6, ip("192.168.1.1")), None, "上联口一侧的邻居不算");
        assert_eq!(find_client(n4, n6, ip("10.88.1.99")), None);
        // IPv6：同一个 MAC 的 IPv4 地址
        assert_eq!(
            find_client(n4, n6, ip("fd00:1::23")),
            Some(("10.88.1.23".parse().unwrap(), "aa:bb:cc:dd:ee:01".into()))
        );
        assert_eq!(find_client(n4, n6, ip("fd00:1::99")), None, "这个 MAC 没有 IPv4 地址");
        assert_eq!(find_client(n4, n6, ip("fe80::1")), None);
        // 同一个 MAC 有几条：不是这个网段的地址不算，刚确认过的优先
        let n4 = "10.88.1.20 dev seg1 lladdr aa:bb:cc:dd:ee:01 STALE\n\
                  172.19.1.1 dev seg1 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n\
                  10.88.2.9 dev seg1 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n\
                  10.88.1.23 dev seg1 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n";
        assert_eq!(find_client(n4, n6, ip("fd00:1::23")).map(|(a, _)| a), Some("10.88.1.23".parse().unwrap()));
        assert_eq!(find_client(n4, n6, ip("172.19.1.1")), None);
        // 上联口上有一样的链路本地地址：认网段上的那条
        let n6 = "fe80::1 dev eth0 lladdr 02:00:00:00:00:01 REACHABLE\n\
                  fe80::1 dev seg1 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n";
        assert_eq!(find_client(n4, n6, ip("fe80::1")).map(|(a, _)| a), Some("10.88.1.23".parse().unwrap()));
    }

    #[test]
    fn window_secs_round_up() {
        let t = Instant::now();
        assert_eq!(secs_left(t + Duration::from_millis(1500), t), 2);
        assert_eq!(secs_left(t + Duration::from_secs(600), t), 600);
        assert_eq!(secs_left(t, t), 1);
    }
}
