//! 只给 IPv6 的上联（D115，DESIGN.md §6.10）：什么时候在上联口上打开 IPv6、什么时候关掉。
//!
//! 解锁以后，自动获取方式的上联口（网线的 DHCP、WiFi 上联）连着而 20 秒拿不到 IPv4 地址时，privd 在这个口上打开
//! IPv6：设 sysctl（`disable_ipv6=0`、`accept_ra=0`、`forwarding=0`）、把它放进 guard 的 `uplink6_ifaces` 和 `nd_v6`、
//! 交给 netcfg 一行 `uplink6 <网卡>`（netcfg 加一个临时的 dhcpv6 接口，odhcp6c 拿地址和路由）。拿到 IPv4 地址、
//! 断开、换上联方式或网络、锁定、紧急状态时关掉：netcfg 不再带这一行（odhcp6c 退出前发 DHCPv6 的 release），
//! 等一会儿再把 `disable_ipv6` 设回 1，最后从 guard 的集合里拿出来。
//!
//! 判断放在纯函数 [`State::step`] 里（单元测试），读网卡、写 sysctl、跑 netcfg 在 [`Daemon::v6_tick`]。

use super::{log, sys, Daemon, Inner, State as DState};
use crate::model::{Model, UplinkAddr};
use crate::singbox::{entry_usable, Family, Nat64};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

/// 连着而没有 IPv4 地址多久以后打开 IPv6
pub const WAIT: Duration = Duration::from_secs(20);
/// 关的时候 netcfg 撤掉 dhcpv6 接口以后，等这么久再关 IPv6：odhcp6c 退出前要用链路本地地址发 DHCPv6 的 release
const RELEASE_WAIT: Duration = Duration::from_millis(1500);
/// 多久看一次
const TICK: Duration = Duration::from_secs(1);
/// 打开 IPv6 以后，最多等这么久让链路本地地址过了重复地址检测（内核默认 2 秒以内）再交给 netcfg 起 odhcp6c（发现 86）
const LL_WAIT: Duration = Duration::from_secs(3);
const LL_POLL: Duration = Duration::from_millis(100);
/// NAT64 前缀变化最多多久应用一次（每次都要重启引擎；伪造的路由通告不能让引擎一直重启）
const PREFIX_EVERY: Duration = Duration::from_secs(60);
/// 按 RFC 7050 查 NAT64 前缀：打开 IPv6 以后这么久还没有 PREF64 才查；查到了以后多久再查一次（前缀可能换）；
/// 没查到时隔多久再试，试完这几次就停下，直到 IPv6 重新打开
const DNS64_FIRST: Duration = Duration::from_secs(10);
const DNS64_EVERY: Duration = Duration::from_secs(600);
const DNS64_RETRY: [Duration; 3] = [Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(600)];
/// 打开 IPv6 以后最多等这么久路由通告里的 PREF64，再按还不知道 NAT64 前缀切换地址族（odhcp6c 起来就发路由请求，
/// 通告一般一两秒就到；不等的话引擎会连着重启两次）
const PREFIX_WAIT: Duration = Duration::from_secs(5);
/// 用着的 NAT64 前缀没了（PREF64 过期、撤回）时，马上按 RFC 7050 查一次，查的这段时间照用原来的前缀，最多这么久：
/// 不这样的话会先换成"不知道前缀"（引擎重启），查到以后又要等一分钟的限速才换回来
const PREFIX_HOLD: Duration = Duration::from_secs(15);

/// 为什么关掉（写日志用）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// 拿到了 IPv4 地址（IPv4 优先）
    GotV4,
    /// 网线拔了、WiFi 断了
    Down,
    /// 换了上联方式，或者 WiFi 上联换了网络
    Changed,
    /// 锁定、紧急状态、不再是自动获取方式的上联口
    NotAllowed,
}

impl Why {
    pub fn text(self) -> &'static str {
        match self {
            Why::GotV4 => "拿到了 IPv4 地址",
            Why::Down => "断开了",
            Why::Changed => "换了上联方式或者网络",
            Why::NotAllowed => "锁定、紧急状态，或者不再是自动获取地址的上联口",
        }
    }
}

/// 一个上联口这一轮的样子
#[derive(Debug, Clone)]
pub struct Seen {
    pub dev: String,
    /// 允许打开时是上联方式的标识（有线是 "dhcp"，WiFi 上联带上要连的网络）：标识变了重新计时。
    /// None：不允许（锁定、紧急状态、手动地址、拨号）
    pub ident: Option<String>,
    /// 连着（网线插着、WiFi 连上了网络）
    pub carrier: bool,
    /// 有 IPv4 地址
    pub has_v4: bool,
}

/// 这一轮要打开、要关掉的口
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub open: Vec<String>,
    pub close: Vec<(String, Why)>,
}

impl Change {
    pub fn is_empty(&self) -> bool {
        self.open.is_empty() && self.close.is_empty()
    }
}

/// 只在内存里（Inner::v6）
#[derive(Debug, Default)]
pub struct State {
    /// 符合条件（允许、连着、没有 IPv4 地址）的口：从什么时候起、当时的标识
    since: BTreeMap<String, (Instant, String)>,
    /// 打开了 IPv6 的口
    pub on: BTreeSet<String>,
    /// 正在关的口：netcfg 已经不带它，等 release 发出去再关 IPv6。这期间 guard 照样放行它的 IPv6
    pub closing: BTreeSet<String>,
    /// 上联此刻的地址族：第一跳的白名单和引擎配置都按它（打开了 IPv6、上联口都没有 IPv4 地址时是 V6）
    pub fam: Family,
    /// 路由通告里的 PREF64（RFC 8781）：(网卡, 发通告的路由器) → (前缀, 到期的时候)。用的时候只认 uplink 表里
    /// 那个口的默认路由那台路由器的
    pref64: BTreeMap<(String, Ipv6Addr), (Nat64, Instant)>,
    /// 按 RFC 7050 查到的前缀（没有 PREF64 时用）
    pub dns64: Option<Nat64>,
    /// 上一次换 NAT64 前缀的时候
    prefix_applied: Option<Instant>,
    /// 从一个口都没开着到打开第一个口的时候
    opened: Option<Instant>,
    /// 用着的前缀没了的时候（[`PREFIX_HOLD`]）
    lost: Option<Instant>,
    /// 下一次按 RFC 7050 查前缀的时候（None：不再查）；没查到以后已经重试了几次
    dns64_next: Option<Instant>,
    dns64_tries: usize,
    /// 正在查；查的那一轮的编号（关掉、锁定以后编号变了，晚到的结果不算）
    dns64_busy: bool,
    dns64_gen: u64,
    /// 该查前缀的时候上游没有给 IPv6 的 DNS 服务器，已经记过日志了（有了服务器以后清掉）
    dns64_nosrv: bool,
    /// 用着的前缀没了、却不查的原因，已经记过日志的那一个（[`State::dns64_idle`]）
    dns64_idle_logged: Option<&'static str>,
}

/// 配置事务在等上联口拿到默认路由（`Inner::uplink_wait`）。平时事务进行中 IPv6 的开关停着，等事务结束再按那时的
/// 配置看；只有这段等待例外：只给 IPv6 的网络要打开 IPv6 才有默认路由，不例外的话换到这种网络的事务一定等不到、回滚。
/// 这期间按事务的新配置挑上联口、交给 netcfg，集合按新旧两份配置的并集写（和事务这时写的一样）
pub(super) struct UplinkWait {
    /// 事务的新配置；None：还没有配置时（向导里换上联方式、连 WiFi），按首次配置之前设的方式
    pub new: Option<Model>,
    pub old: Option<Model>,
}

/// 等待结束（不论怎么结束）时清掉 `Inner::uplink_wait`
pub(super) struct WaitMark<'a>(&'a Daemon);

impl Drop for WaitMark<'_> {
    fn drop(&mut self) {
        self.0.lock().uplink_wait = None;
    }
}

/// 一份路由通告：收到的口、发通告的路由器、里面的 PREF64
type RaSeen = (String, Ipv6Addr, Vec<(Nat64, u32)>);

/// NAT64 前缀从哪里来的（写日志用，不记前缀本身）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixSrc {
    /// 路由通告里的 PREF64（RFC 8781）
    Ra,
    /// 按 RFC 7050 查 ipv4only.arpa
    Dns,
}

impl PrefixSrc {
    pub fn text(self) -> &'static str {
        match self {
            PrefixSrc::Ra => "路由通告里的 PREF64",
            PrefixSrc::Dns => "DNS64 的查询（ipv4only.arpa）",
        }
    }
}

impl State {
    /// 按这一轮看到的上联口更新计时，返回要打开、要关掉的口（`on`、`closing` 已经按它改好）。
    /// `seen` 里没有的口（不再是上联口）一律关掉
    pub fn step(&mut self, seen: &[Seen], now: Instant) -> Change {
        let mut ch = Change::default();
        let mut keep = BTreeSet::new();
        let mut why_off: BTreeMap<&str, Why> = BTreeMap::new();
        for s in seen {
            let ident = match (&s.ident, s.carrier, s.has_v4) {
                (None, _, _) => {
                    why_off.insert(&s.dev, Why::NotAllowed);
                    continue;
                }
                (_, false, _) => {
                    why_off.insert(&s.dev, Why::Down);
                    continue;
                }
                (_, _, true) => {
                    why_off.insert(&s.dev, Why::GotV4);
                    continue;
                }
                (Some(i), true, false) => i,
            };
            keep.insert(s.dev.clone());
            match self.since.get(&s.dev) {
                Some((t, id)) if id == ident => {
                    if !self.on.contains(&s.dev) && now.saturating_duration_since(*t) >= WAIT {
                        if self.on.is_empty() {
                            self.opened = Some(now);
                            self.dns64_next = Some(now + DNS64_FIRST);
                        }
                        self.on.insert(s.dev.clone());
                        self.closing.remove(&s.dev);
                        ch.open.push(s.dev.clone());
                    }
                }
                Some(_) => {
                    // 换了上联方式或者网络：关掉，重新计时
                    if self.on.remove(&s.dev) {
                        self.closing.insert(s.dev.clone());
                        ch.close.push((s.dev.clone(), Why::Changed));
                    }
                    self.since.insert(s.dev.clone(), (now, ident.clone()));
                }
                None => {
                    self.since.insert(s.dev.clone(), (now, ident.clone()));
                }
            }
        }
        self.since.retain(|d, _| keep.contains(d));
        let gone: Vec<String> = self.on.iter().filter(|d| !keep.contains(*d)).cloned().collect();
        for d in gone {
            self.on.remove(&d);
            self.closing.insert(d.clone());
            let why = why_off.get(d.as_str()).copied().unwrap_or(Why::NotAllowed);
            ch.close.push((d, why));
        }
        self.drop_prefixes(&ch);
        ch
    }

    /// 关掉的口上收到的 PREF64 作废；一个口都没开着了，查到的前缀也作废（只在那个网络里有效）
    fn drop_prefixes(&mut self, ch: &Change) {
        for (d, _) in &ch.close {
            self.pref64.retain(|(dev, _), _| dev != d);
        }
        if self.on.is_empty() {
            self.pref64.clear();
            self.dns64 = None;
            self.prefix_applied = None;
            self.opened = None;
            self.lost = None;
            self.dns64_reset();
        }
    }

    /// 收到一份路由通告里的 PREF64：生存期是 0 表示撤回。`ok`：前缀能不能用（不和设备自己用的地址段重叠）
    pub fn record_pref64(
        &mut self,
        dev: &str,
        router: Ipv6Addr,
        opts: &[(Nat64, u32)],
        now: Instant,
        ok: impl Fn(&Nat64) -> bool,
    ) {
        if !self.on.contains(dev) {
            return;
        }
        // 同一台路由器的通告里只看最后一个能用的（RFC 8781 §4：同时只有一个前缀）
        let Some((p, life)) = opts.iter().rev().find(|(p, _)| ok(p)) else { return };
        let key = (dev.to_string(), router);
        if *life == 0 {
            self.pref64.remove(&key);
        } else {
            self.pref64.insert(key, (*p, now + Duration::from_secs(u64::from(*life))));
        }
    }

    fn dns64_reset(&mut self) {
        self.dns64 = None;
        self.dns64_next = None;
        self.dns64_tries = 0;
        self.dns64_busy = false;
        self.dns64_nosrv = false;
        self.dns64_gen += 1;
    }

    /// 该不该按 RFC 7050 查一次前缀：打开着 IPv6、上联口都没有 IPv4 地址、路由通告里没有 PREF64、没在查、到点了。
    /// 该查时记下正在查，返回这一轮的编号
    pub fn dns64_due(&mut self, seen: &[Seen], now: Instant) -> Option<u64> {
        if !self.dns64_wanted(seen, now) {
            return None;
        }
        self.dns64_busy = true;
        Some(self.dns64_gen)
    }

    /// [`Self::dns64_due`] 的条件，不记下正在查
    fn dns64_wanted(&mut self, seen: &[Seen], now: Instant) -> bool {
        !(self.on.is_empty()
            || seen.iter().any(|s| s.has_v4)
            || self.dns64_busy
            || !self.dns64_next.is_some_and(|t| now >= t)
            || self.has_pref64(now))
    }

    /// 用着的前缀没了（[`State::hold`]）、这一轮却不查的原因；每个原因只返回一次（给日志用）
    fn dns64_idle(&mut self, seen: &[Seen], now: Instant) -> Option<&'static str> {
        if self.lost.is_none() || self.dns64_busy {
            self.dns64_idle_logged = None;
            return None;
        }
        let why = if seen.iter().any(|s| s.has_v4) {
            "上联口有 IPv4 地址"
        } else if self.has_pref64(now) {
            "路由通告里还有没过期的 PREF64，只是不是默认路由那台路由器的"
        } else if self.dns64_next.is_none() {
            "按 RFC 7050 已经试完了"
        } else {
            return None;
        };
        (self.dns64_idle_logged != Some(why)).then(|| {
            self.dns64_idle_logged = Some(why);
            why
        })
    }

    /// 查不到时下一次什么时候查（给日志用）
    fn dns64_next_text(&self, now: Instant) -> String {
        match self.dns64_next {
            Some(t) => format!("{} 秒后再查", t.saturating_duration_since(now).as_secs()),
            None => "不再查，等 IPv6 重新打开或者用着的前缀没了再查".into(),
        }
    }

    /// 查完了。`found`：查到的前缀，10 分钟后再查；没查到时原来查到的留着，按 [`DNS64_RETRY`] 再试，试完停下
    pub fn dns64_done(&mut self, gen: u64, found: Option<Nat64>, now: Instant) {
        if gen != self.dns64_gen {
            return;
        }
        self.dns64_busy = false;
        if let Some(p) = found {
            self.dns64 = Some(p);
            self.dns64_tries = 0;
            self.dns64_next = Some(now + DNS64_EVERY);
        } else {
            self.dns64_next = DNS64_RETRY.get(self.dns64_tries).map(|d| now + *d);
            self.dns64_tries += 1;
        }
    }

    /// `devs` 里有没有正在等着打开 IPv6（连着、没有 IPv4 地址、在计时）或者已经打开了的口
    pub fn waiting(&self, devs: &[String]) -> bool {
        devs.iter().any(|d| self.since.contains_key(d) || self.on.contains(d))
    }

    /// 有没有没过期的 PREF64（过期的顺手删掉）。有时才要读 uplink 表里的默认路由
    pub fn has_pref64(&mut self, now: Instant) -> bool {
        self.pref64.retain(|_, (_, until)| *until > now);
        !self.pref64.is_empty()
    }

    /// 此刻知道的 NAT64 前缀：打开着的口上、默认路由那台路由器（`gateways`：网卡 → 路由器）通告的、没过期的
    /// PREF64 优先，没有时用 RFC 7050 查到的
    pub fn nat64(&self, gateways: &BTreeMap<String, Ipv6Addr>, now: Instant) -> Option<(Nat64, PrefixSrc)> {
        let ra = self.on.iter().find_map(|d| {
            let gw = gateways.get(d)?;
            self.pref64.get(&(d.clone(), *gw)).filter(|(_, until)| *until > now).map(|(p, _)| *p)
        });
        ra.map(|p| (p, PrefixSrc::Ra)).or(self.dns64.map(|p| (p, PrefixSrc::Dns)))
    }

    /// 用着的前缀没了（`nat64` 是 None 而此刻经 NAT64）：马上按 RFC 7050 查一次，[`PREFIX_HOLD`] 以内照用原来的前缀。
    /// 返回这一轮该用的前缀
    pub fn hold(&mut self, nat64: Option<Nat64>, now: Instant) -> Option<Nat64> {
        let Family::V6 { nat64: Some(cur) } = self.fam else {
            self.lost = None;
            return nat64;
        };
        if nat64.is_some() {
            self.lost = None;
            return nat64;
        }
        let since = *self.lost.get_or_insert_with(|| {
            if !self.dns64_busy {
                self.dns64_next = Some(now);
                self.dns64_tries = 0;
            }
            now
        });
        (now.saturating_duration_since(since) < PREFIX_HOLD).then_some(cur)
    }

    /// 此刻该用的地址族
    pub fn want(&self, seen: &[Seen], nat64: Option<Nat64>) -> Family {
        if !self.on.is_empty() && !seen.iter().any(|s| s.has_v4) {
            Family::V6 { nat64 }
        } else {
            Family::V4
        }
    }

    /// 改用 `want`：返回新的地址族。IPv4 和 IPv6 之间的切换、第一次知道 NAT64 前缀马上换（刚打开 IPv6、还不知道
    /// 前缀时先等 PREF64 几秒）；之后前缀再变（换了、撤回了）离上一次换不到一分钟时返回 None，到点以后下一轮再换
    pub fn switch_to(&mut self, want: Family, now: Instant) -> Option<Family> {
        if want == self.fam {
            return None;
        }
        if self.fam == Family::V4
            && want == (Family::V6 { nat64: None })
            && self.opened.is_some_and(|t| now.saturating_duration_since(t) < PREFIX_WAIT)
        {
            return None;
        }
        if let (Family::V6 { .. }, Family::V6 { .. }) = (self.fam, want) {
            if self.prefix_applied.is_some_and(|t| now.saturating_duration_since(t) < PREFIX_EVERY) {
                return None;
            }
            self.prefix_applied = Some(now);
        } else if let Family::V6 { nat64: Some(_) } = want {
            self.prefix_applied = Some(now);
        }
        self.fam = want;
        Some(want)
    }

    /// 锁定、回到出厂状态（紧急清除、第一份配置回滚）：全部关掉，重新计时。返回原来打开着、正在关的口
    pub fn forget(&mut self) -> BTreeSet<String> {
        self.since.clear();
        self.pref64.clear();
        self.dns64 = None;
        self.prefix_applied = None;
        self.opened = None;
        self.lost = None;
        self.dns64_reset();
        let mut v = std::mem::take(&mut self.on);
        v.append(&mut self.closing);
        v
    }

    /// guard 放行 IPv6 的口：打开着的和正在关的
    pub fn allowed(&self) -> BTreeSet<String> {
        self.on.union(&self.closing).cloned().collect()
    }
}

/// 路由通告（ICMPv6 134，从 ICMPv6 头开始）里的 PREF64 选项（RFC 8781，类型 38）：(前缀, 生存期秒)。
/// 长度不对、前缀长度代码不是那六种的跳过
pub fn parse_pref64(ra: &[u8]) -> Vec<(Nat64, u32)> {
    let mut v = Vec::new();
    if ra.len() < 16 || ra[0] != 134 || ra[1] != 0 {
        return v;
    }
    let mut opts = &ra[16..];
    while opts.len() >= 2 {
        let len = opts[1] as usize * 8;
        if len == 0 || len > opts.len() {
            break;
        }
        if opts[0] == 38 && len == 16 {
            let word = u16::from_be_bytes([opts[2], opts[3]]);
            let plc = word & 7;
            let life = u32::from(word >> 3) * 8;
            let mut b = [0u8; 16];
            b[..12].copy_from_slice(&opts[4..16]);
            let plen = match plc {
                0 => Some(96),
                1 => Some(64),
                2 => Some(56),
                3 => Some(48),
                4 => Some(40),
                5 => Some(32),
                _ => None,
            };
            if let Some(p) = plen.and_then(|l| Nat64::new(Ipv6Addr::from(b), l)) {
                v.push((p, life));
            }
        }
        opts = &opts[len..];
    }
    v
}

/// `ip -6 route show table <uplink>` 里每个口的默认路由那台路由器（链路本地地址）
pub fn parse_gateways(text: &str) -> BTreeMap<String, Ipv6Addr> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.first() != Some(&"default") {
            continue;
        }
        let at = |k: &str| w.iter().position(|x| *x == k).and_then(|i| w.get(i + 1));
        if let (Some(via), Some(dev)) = (at("via").and_then(|a| a.parse::<Ipv6Addr>().ok()), at("dev")) {
            m.entry(dev.to_string()).or_insert(via);
        }
    }
    m
}

/// NAT64 前缀能不能用：不和链路本地、组播、回环和未指定（::/96）、IPv4 映射段、设备自己用的地址段
/// （FakeIP、tun-out、网段的 ULA）重叠
pub fn nat64_ok(p: &Nat64, ula: Option<(Ipv6Addr, u8)>) -> bool {
    let cidr = (p.prefix(), p.prefix_len());
    let bad: [(Ipv6Addr, u8); 4] = [
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        (Ipv6Addr::UNSPECIFIED, 96),
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    ];
    let overlaps = |a: (Ipv6Addr, u8), b: (Ipv6Addr, u8)| {
        let m = u32::from(a.1.min(b.1));
        m == 0 || (u128::from(a.0) >> (128 - m)) == (u128::from(b.0) >> (128 - m))
    };
    !bad.iter().any(|&b| overlaps(cidr, b)) && !super::routing::overlaps_internal_v6(cidr, ula)
}

/// RFC 7050 §3：从 DNS64 给 ipv4only.arpa 合成的地址里认出前缀：嵌着 192.0.0.170 或 192.0.0.171、
/// 后缀是 0 的那种长度（长的先试）
pub fn nat64_from_wka(a: Ipv6Addr) -> Option<Nat64> {
    const WKA: [std::net::Ipv4Addr; 2] =
        [std::net::Ipv4Addr::new(192, 0, 0, 170), std::net::Ipv4Addr::new(192, 0, 0, 171)];
    Nat64::LENGTHS.iter().rev().find_map(|&len| {
        let p = Nat64::new(a, len)?;
        let v4 = p.extract(a)?;
        (WKA.contains(&v4) && p.synth(v4) == a).then_some(p)
    })
}

/// 上游给的 IPv6 DNS 服务器能不能用：单播（不是链路本地、回环、IPv4 映射），不在设备自己用的地址段里
fn dns6_ok(a: Ipv6Addr, ula: Option<(Ipv6Addr, u8)>) -> bool {
    let s = a.segments();
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || s[0] & 0xffc0 == 0xfe80
        || a.to_ipv4_mapped().is_some())
        && !super::routing::overlaps_internal_v6((a, 128), ula)
}

/// 配置里网段的 ULA 前缀（解锁后才有）
fn ula_of(m: Option<&Model>) -> Option<(Ipv6Addr, u8)> {
    let (a, l) = m?.ula_prefix.as_deref()?.split_once('/')?;
    Some((a.parse().ok()?, l.parse().ok()?))
}

/// 上联只给 IPv6，生效的线路（和分流规则用到的）第一跳的成员一个都用不了：只有 IPv4 地址，又不知道 NAT64 前缀
pub fn entries_unusable(m: &Model, fam: Family) -> bool {
    if fam == Family::V4 {
        return false;
    }
    let chains = m.routed_chains();
    !chains.is_empty()
        && chains.iter().all(|c| {
            c.hops
                .first()
                .and_then(|g| m.group(g))
                .is_none_or(|g| g.members.iter().filter_map(|n| m.node(n)).all(|n| !entry_usable(n, fam)))
        })
}

/// 这种地址方式能不能打开 IPv6：只有自动获取（DHCP）。手动地址、拨号不做（§6.10）
fn auto(addr: &BTreeMap<String, UplinkAddr>, dev: &str) -> bool {
    matches!(addr.get(dev), None | Some(UplinkAddr::Dhcp))
}

/// 交给 netcfg 的 `uplink6` 几行：打开着 IPv6、在 `uplinks` 里、自动获取方式（WiFi 上联也算）的口
pub fn netcfg_lines(
    on: &BTreeSet<String>,
    uplinks: &[String],
    addr: &BTreeMap<String, UplinkAddr>,
    wifi_dev: Option<&str>,
) -> String {
    uplinks
        .iter()
        .filter(|d| on.contains(*d) && (Some(d.as_str()) == wifi_dev || auto(addr, d)))
        .map(|d| format!("uplink6 {d}\n"))
        .collect()
}

impl Daemon {
    /// 能不能在上联口上打开 IPv6：内核有 IPv6、guard 带 IPv6 的集合、有网络配置的平台脚本（模拟环境里没有）
    pub(super) fn v6_capable(&self) -> bool {
        self.ipv6 && self.loaded.v6 && self.cfg.net_hook.is_some()
    }

    /// 交给 netcfg 的 `uplink6` 几行（拼上联口那几行时用，不能拿着 inner 调用）
    pub(super) fn v6_netcfg_lines(&self, uplinks: &[String], addr: &BTreeMap<String, UplinkAddr>) -> String {
        if !self.v6_capable() {
            return String::new();
        }
        let on = self.lock().v6.on.clone();
        netcfg_lines(&on, uplinks, addr, self.cfg.wifi_uplink_dev.as_deref())
    }

    /// 不许打开 IPv6：锁定（有配置、还没解锁）、紧急断网、紧急状态。`status.locked` 只是紧急断网的开关；
    /// 锁定时 `model` 是 None，不看状态的话会被当成首次配置的向导（上联口默认 DHCP）
    pub(super) fn v6_blocked(g: &Inner) -> bool {
        g.emergency || g.status.locked || matches!(g.status.state, DState::Locked | DState::Emergency)
    }

    /// 这一轮要看的上联口和各自的标识。`wifi_net`：WiFi 上联此刻要连的网络
    fn v6_candidates(&self, g: &Inner, wifi_net: Option<&str>) -> Vec<(String, Option<String>)> {
        let blocked = Self::v6_blocked(g);
        let model = g.uplink_wait.as_ref().map_or(g.model.as_ref(), |w| w.new.as_ref());
        let (uplinks, addr) = match model {
            Some(m) => (m.uplinks.clone(), m.uplink_addr.clone()),
            None => (self.pending_uplinks(&g.pending_wifi), g.pending_uplink.clone()),
        };
        let wifi_dev = self.cfg.wifi_uplink_dev.as_deref();
        uplinks
            .into_iter()
            .map(|dev| {
                let ident = if blocked {
                    None
                } else if Some(dev.as_str()) == wifi_dev {
                    wifi_net.map(|n| format!("wifi {n}"))
                } else if auto(&addr, &dev) {
                    Some("dhcp".to_string())
                } else {
                    None
                };
                (dev, ident)
            })
            .collect()
    }

    /// 配置事务开始等上联口拿到默认路由：这期间 IPv6 照样按 `new` 开关（[`UplinkWait`]）。返回的值丢掉时结束
    pub(super) fn uplink_wait(&self, new: Option<Model>, old: Option<Model>) -> WaitMark<'_> {
        self.lock().uplink_wait = Some(UplinkWait { new, old });
        WaitMark(self)
    }

    /// 监视线程：每秒看一次各上联口
    pub(super) fn v6_watch(self: std::sync::Arc<Self>) {
        if !self.v6_capable() {
            return;
        }
        // 打开着的口上收路由通告的套接字。建不起来的记成 None：那个口关掉以前不再试，日志只记一次
        let mut ra: BTreeMap<String, Option<OwnedFd>> = BTreeMap::new();
        loop {
            std::thread::sleep(TICK);
            if let Some(seen) = self.v6_tick(&mut ra) {
                self.v6_dns64(&seen);
            }
        }
    }

    /// 一轮：开关 IPv6、地址族。返回这一轮看到的上联口（没看成时 None）
    fn v6_tick(&self, ra: &mut BTreeMap<String, Option<OwnedFd>>) -> Option<Vec<Seen>> {
        // 读不到地址就这一轮不动
        let Ok(v4) = sys::ipv4_addrs() else { return None };
        let v4: BTreeSet<String> = v4.into_iter().map(|(d, _)| d).collect();
        let wifi_net =
            self.cfg.wifi_uplink_dev.as_ref().and_then(|_| self.wl().active.as_ref().map(|p| p.ssid.clone()));
        let cands = {
            let g = self.lock();
            // 配置事务进行中：下一轮再看（事务结束时的集合、netcfg 按那时的状态）。等上联口拿到路由的那段时间除外
            if g.txn && g.uplink_wait.is_none() {
                return None;
            }
            self.v6_candidates(&g, wifi_net.as_deref())
        };
        let seen: Vec<Seen> = cands
            .into_iter()
            .map(|(dev, ident)| Seen { carrier: sys::carrier(&dev), has_v4: v4.contains(&dev), dev, ident })
            .collect();
        let ch = {
            let mut g = self.lock();
            if g.txn && g.uplink_wait.is_none() {
                return None;
            }
            g.v6.step(&seen, Instant::now())
        };
        if !ch.is_empty() {
            self.v6_change(&ch);
        }
        self.v6_family(&seen, ra);
        Some(seen)
    }

    /// 打开、关掉这一轮要开关的口
    fn v6_change(&self, ch: &Change) {
        for d in &ch.open {
            log(format!("{d} 连着、{} 秒没有 IPv4 地址：打开 IPv6", WAIT.as_secs()));
        }
        for (d, why) in &ch.close {
            log(format!("{d} 关掉 IPv6：{}", why.text()));
        }
        // 先让 guard 放行（打开的口的邻居发现、DHCPv6；正在关的口还要发 release），再开 IPv6、交给 netcfg
        self.v6_sets();
        let mut opened = Vec::new();
        for d in &ch.open {
            if self.lock().v6.on.contains(d) {
                v6_sysctl_on(d);
                opened.push(d.as_str());
            }
        }
        // 链路本地地址打开 IPv6 时就有了：马上放进 nd_src6，路由请求、组播侦听报告才出得去
        self.sync_uplink_src();
        // 地址还在做重复地址检测时起 odhcp6c 的话，它的第一个路由请求发不出去（4 秒后才重发），DHCPv6 先拿到租约，
        // 第一个路由通告后到；通告说有 DHCPv6 服务器、前缀又是新的，odhcp6c 放掉租约重新开始，wan6 掉一下又起来（发现 86）
        wait_link_local(&opened);
        self.v6_netcfg();
        if ch.close.is_empty() {
            return;
        }
        std::thread::sleep(RELEASE_WAIT);
        let done: Vec<String> = {
            let mut g = self.lock();
            let v6 = &mut g.v6;
            let done = ch.close.iter().map(|(d, _)| d).filter(|d| !v6.on.contains(*d)).cloned().collect();
            for (d, _) in &ch.close {
                v6.closing.remove(d);
            }
            done
        };
        for d in &done {
            v6_sysctl_off(d);
        }
        self.v6_sets();
        self.sync_uplink_src();
    }

    /// 打开着的口上收路由通告、记下 PREF64；上联的地址族变了（只给 IPv6 了、又有 IPv4 了、NAT64 前缀变了）时
    /// 先重写集合（第一跳的白名单按新的地址族），再让引擎按新的地址族重启。和上联口换了地址一样，不走配置事务
    fn v6_family(&self, seen: &[Seen], ra: &mut BTreeMap<String, Option<OwnedFd>>) {
        let on = self.lock().v6.on.clone();
        ra.retain(|d, _| on.contains(d));
        for d in &on {
            ra.entry(d.clone()).or_insert_with(|| {
                sys::ra_socket(d).map_err(|e| log(format!("收不到 {d} 上的路由通告（读不到 PREF64）：{e}"))).ok()
            });
        }
        let got: Vec<RaSeen> = ra
            .iter()
            .filter_map(|(d, fd)| Some((d, fd.as_ref()?)))
            .flat_map(|(d, fd)| sys::ra_drain(fd).into_iter().map(move |(r, pkt)| (d.clone(), r, parse_pref64(&pkt))))
            .collect();
        let now = Instant::now();
        let need_gw = {
            let mut g = self.lock();
            let ula = ula_of(g.model.as_ref());
            for (d, r, opts) in &got {
                g.v6.record_pref64(d, *r, opts, now, |p| nat64_ok(p, ula));
            }
            g.v6.has_pref64(now)
        };
        // 只认 uplink 表里那个口的默认路由那台路由器通告的 PREF64（同一链路上别的设备发的通告不算）
        let gateways = if need_gw {
            sys::run("ip", &["-6", "route", "show", "table", super::TABLE_UPLINK])
                .map(|t| parse_gateways(&t))
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        {
            let mut g = self.lock();
            if g.txn && g.uplink_wait.is_none() {
                return;
            }
            let nat = g.v6.nat64(&gateways, now);
            let prefix = g.v6.hold(nat.map(|(p, _)| p), now);
            let want = g.v6.want(seen, prefix);
            let Some(f) = g.v6.switch_to(want, now) else { return };
            match (f, nat) {
                (Family::V6 { nat64: Some(_) }, Some((_, src))) => {
                    log(format!("上联只给 IPv6：只有 IPv4 地址的入口经 NAT64 连（前缀来自{}）", src.text()))
                }
                (Family::V6 { .. }, _) => {
                    log("上联只给 IPv6：入口用 IPv6 地址连；还不知道 NAT64 前缀，只有 IPv4 地址的入口连不上")
                }
                (Family::V4, _) => log("上联有 IPv4 地址：入口用 IPv4 地址连"),
            }
        }
        self.v6_sets();
        let mut g = self.lock();
        if g.model.is_some() && g.engine_wanted && !g.txn && !g.emergency {
            log("上联的地址族变了，重启引擎");
            self.request_restart(&mut g);
        }
    }

    /// 路由通告里没有 PREF64 时按 RFC 7050 查前缀。另起一个线程：查一次要几秒，不能耽误开关 IPv6。
    /// 查到的前缀下一轮由 [`Self::v6_family`] 用上（只记来源，不记前缀本身）
    fn v6_dns64(self: &std::sync::Arc<Self>, seen: &[Seen]) {
        let (on, ula) = {
            let g = self.lock();
            // 配置事务进行中不查（检测要写集合）：事务结束以后下一轮再看
            if g.txn {
                return;
            }
            (g.v6.on.clone(), ula_of(g.model.as_ref()))
        };
        if on.is_empty() {
            return;
        }
        let servers = self.upstream_dns6(&on, ula);
        let gen = {
            let mut g = self.lock();
            if servers.is_empty() {
                if !g.v6.dns64_nosrv && g.v6.dns64_wanted(seen, Instant::now()) {
                    g.v6.dns64_nosrv = true;
                    log("该按 RFC 7050 查 NAT64 前缀了，上游还没有给 IPv6 的 DNS 服务器：有了再查");
                }
                return;
            }
            g.v6.dns64_nosrv = false;
            let Some(gen) = g.v6.dns64_due(seen, Instant::now()) else {
                if let Some(why) = g.v6.dns64_idle(seen, Instant::now()) {
                    log(format!("用着的 NAT64 前缀没了，这一轮不按 RFC 7050 查：{why}"));
                }
                return;
            };
            gen
        };
        let me = self.clone();
        let spawned = std::thread::Builder::new().name("dns64".into()).spawn(move || {
            let n = servers.len();
            let (found, why) = match me.dns64_query(&servers) {
                Ok(a) => {
                    let records = a.len();
                    match a.into_iter().filter_map(nat64_from_wka).find(|p| nat64_ok(p, ula)) {
                        Some(p) => (Some(p), None),
                        None => (None, Some(format!("回答里有 {records} 个 AAAA 记录，没有能用的前缀"))),
                    }
                }
                Err(e) => (None, Some(e)),
            };
            let mut g = me.lock();
            let before = g.v6.dns64;
            let current = gen == g.v6.dns64_gen;
            let now = Instant::now();
            g.v6.dns64_done(gen, found, now);
            // 只记查到了、换了、没查到的原因，不记前缀和服务器的地址
            if g.v6.dns64 != before {
                log("按 RFC 7050 查到了 NAT64 前缀（DNS64 的查询）");
            } else if let (Some(why), true) = (why, current) {
                log(format!("按 RFC 7050 没有查到 NAT64 前缀（问了 {n} 个 DNS 服务器：{why}）；{}", g.v6.dns64_next_text(now)));
            }
        });
        if spawned.is_err() {
            self.lock().v6.dns64_done(gen, None, Instant::now());
        }
    }

    /// 上游（DHCPv6、路由通告）给这几个口的 IPv6 DNS 服务器：odhcp6c 的钩子记在 upstream-dns 旁边的 upstream-dns6 里，
    /// 每个口一个文件。按 [`dns6_ok`] 挑过
    pub(super) fn upstream_dns6(&self, devs: &BTreeSet<String>, ula: Option<(Ipv6Addr, u8)>) -> Vec<Ipv6Addr> {
        let Some(dir) = self.cfg.upstream_dns_dir.as_ref().map(|d| d.with_file_name("upstream-dns6")) else {
            return vec![];
        };
        let mut out = Vec::new();
        for d in devs {
            let Ok(t) = std::fs::read_to_string(dir.join(d)) else { continue };
            for a in t.lines().take(8).filter_map(|l| l.trim().parse::<Ipv6Addr>().ok()) {
                if dns6_ok(a, ula) && !out.contains(&a) {
                    out.push(a);
                }
            }
        }
        out
    }

    /// 按此刻的状态重写 guard 的集合。配置事务进行中、紧急状态时不写：事务结束、审计、恢复时按那时的状态写。
    /// 事务等上联口拿到路由时写新旧两份配置的并集（[`UplinkWait`]）
    fn v6_sets(&self) {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let g = self.lock();
            if (g.txn && g.uplink_wait.is_none()) || g.emergency {
                return;
            }
            let x = Self::extras(&g);
            match &g.uplink_wait {
                Some(w) => self.desired(w.new.as_ref(), g.status.locked, &x).union(&self.desired(
                    w.old.as_ref(),
                    g.status.locked,
                    &x,
                )),
                None => self.desired(g.model.as_ref(), g.status.locked, &x),
            }
        };
        if let Err(e) = self.apply_sets(&sets) {
            log(format!("IPv6 的上联口写进集合失败：{e}"));
        }
    }

    /// 把此刻该有的网络配置交给 netcfg（带上 `uplink6` 那几行）。锁定、紧急状态时不交：锁定时已经交过 lock
    /// （交没有配置时的那份会把上联口按出厂的 DHCP 写回存储），紧急状态下 netcfg 不能让 netifd 重新加载；
    /// 打开着的口由 [`Self::v6_forget`] 关掉。紧急断网时照交（撤掉 dhcpv6 接口）
    fn v6_netcfg(&self) {
        let _n = self.netcfg_lock();
        let (model, pending, wifi, skip) = {
            let g = self.lock();
            let skip = g.emergency || matches!(g.status.state, DState::Locked | DState::Emergency);
            let model = g.uplink_wait.as_ref().map_or(g.model.clone(), |w| w.new.clone());
            (model, g.pending_uplink.clone(), g.pending_wifi.clone(), skip)
        };
        if skip {
            return;
        }
        let input = match &model {
            Some(m) => self.netcfg_text(m),
            None => self.pending_input(&pending, &wifi),
        };
        self.net_hook(&input);
    }

    /// 锁定、回到出厂状态时（拿着 netcfg 锁调用，交给 netcfg 的是不带 `uplink6` 的 lock、reset）：全部关掉。
    /// guard 的集合由接下来的集合写入（审计、恢复）改回来；关了 IPv6 的口上没有地址，什么都发不出去
    pub(super) fn v6_forget(&self) {
        if !self.v6_capable() {
            return;
        }
        let devs = self.lock().v6.forget();
        for d in &devs {
            log(format!("{d} 关掉 IPv6：{}", Why::NotAllowed.text()));
            v6_sysctl_off(d);
        }
    }

    /// 审计：上联口的 IPv6 设置和 privd 的状态一致。打开着的口 `disable_ipv6=0`、`accept_ra=0`、`forwarding=0`，
    /// 别的上联口 `disable_ipv6=1`（正在关的口不管）。不对只会多暴露一点（guard 照样只放行打开着的口），改回来、记一笔。
    /// `startup`：privd 启动时。netifd 启动时把它管的网卡都重置成 `disable_ipv6=0`（system_if_clear_state，
    /// 虚拟机里量过），每次开机都是这样，改回来不记（这段时间 guard 的 port_egress 丢掉不在 nd_v6 里的口上所有 IPv6）
    pub(super) fn ensure_v6_sysctl(&self, startup: bool) {
        if !self.ipv6 {
            return;
        }
        let (on, closing) = {
            let g = self.lock();
            (g.v6.on.clone(), g.v6.closing.clone())
        };
        for dev in self.uplink_devs(true) {
            if closing.contains(&dev) || !sys::link_exists(&dev) {
                continue;
            }
            let want: &[(&str, &str)] = if on.contains(&dev) {
                &[("accept_ra", "0"), ("forwarding", "0"), ("disable_ipv6", "0")]
            } else {
                &[("disable_ipv6", "1")]
            };
            for (key, v) in want {
                let Ok(now) = std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{dev}/{key}")) else { continue };
                if now.trim() != *v {
                    match sys::sysctl(&format!("net.ipv6.conf.{dev}.{key}"), v) {
                        Ok(()) if startup => {}
                        Ok(()) => log(format!("{dev} 的 IPv6 {key} 是 {}，改回 {v}", now.trim())),
                        Err(e) => log(format!("改不了 {dev} 的 IPv6 {key}：{e}")),
                    }
                }
            }
        }
    }
}

/// 打开一个上联口的 IPv6：先关掉内核自己处理路由通告、按路由器的方式处理这个口，再打开
fn v6_sysctl_on(dev: &str) {
    for (key, v) in [("accept_ra", "0"), ("forwarding", "0"), ("disable_ipv6", "0")] {
        if let Err(e) = sys::sysctl(&format!("net.ipv6.conf.{dev}.{key}"), v) {
            log(format!("打开 {dev} 的 IPv6 时出错：{e}"));
        }
    }
}

/// 等这些口都有一个过了重复地址检测的链路本地地址，最多 [`LL_WAIT`]。等不到的记一笔，照样往下走
fn wait_link_local(devs: &[&str]) {
    if devs.is_empty() {
        return;
    }
    let start = Instant::now();
    loop {
        let text = sys::run("ip", &["-6", "-o", "addr", "show"]).unwrap_or_default();
        let waiting: Vec<&str> = devs.iter().copied().filter(|d| !sys::link_local_ready(&text, d)).collect();
        if waiting.is_empty() {
            return;
        }
        if start.elapsed() >= LL_WAIT {
            log(format!("上联口 {} 的链路本地地址 {} 秒还不能用，照样起 DHCPv6", waiting.join("、"), LL_WAIT.as_secs()));
            return;
        }
        std::thread::sleep(LL_POLL);
    }
}

/// 关掉一个上联口的 IPv6（地址、路由随之清掉）。网卡已经不在了就不用关
fn v6_sysctl_off(dev: &str) {
    if !sys::link_exists(dev) {
        return;
    }
    if let Err(e) = sys::sysctl(&format!("net.ipv6.conf.{dev}.disable_ipv6"), "1") {
        log(format!("关不掉 {dev} 的 IPv6：{e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(dev: &str, ident: Option<&str>, carrier: bool, has_v4: bool) -> Seen {
        Seen { dev: dev.into(), ident: ident.map(String::from), carrier, has_v4 }
    }

    fn opened(ch: &Change) -> Vec<&str> {
        ch.open.iter().map(String::as_str).collect()
    }

    fn closed(ch: &Change) -> Vec<(&str, Why)> {
        ch.close.iter().map(|(d, w)| (d.as_str(), *w)).collect()
    }

    #[test]
    fn opens_after_twenty_seconds_without_ipv4() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false)];
        assert!(st.step(&s, t0).is_empty());
        assert!(st.step(&s, t0 + Duration::from_secs(19)).is_empty());
        let ch = st.step(&s, t0 + WAIT);
        assert_eq!(opened(&ch), ["eth1"]);
        assert!(st.on.contains("eth1"));
        // 已经打开了：不再报
        assert!(st.step(&s, t0 + Duration::from_secs(60)).is_empty());
        assert_eq!(st.allowed(), BTreeSet::from(["eth1".to_string()]));
    }

    #[test]
    fn ipv4_first_and_timer_restarts() {
        let t0 = Instant::now();
        let mut st = State::default();
        let none = [seen("eth1", Some("dhcp"), true, false)];
        let v4 = [seen("eth1", Some("dhcp"), true, true)];
        st.step(&none, t0);
        // 15 秒时拿到了 IPv4：计时作废
        assert!(st.step(&v4, t0 + Duration::from_secs(15)).is_empty());
        // 租约又丢了：从这时起重新计时
        assert!(st.step(&none, t0 + Duration::from_secs(16)).is_empty());
        assert!(st.step(&none, t0 + Duration::from_secs(30)).is_empty());
        assert_eq!(opened(&st.step(&none, t0 + Duration::from_secs(36))), ["eth1"]);
        // 打开以后拿到 IPv4：马上关
        let ch = st.step(&v4, t0 + Duration::from_secs(40));
        assert_eq!(closed(&ch), [("eth1", Why::GotV4)]);
        assert!(st.on.is_empty() && st.closing.contains("eth1"));
        // 正在关的口 guard 还放行（发 release）
        assert!(st.allowed().contains("eth1"));
    }

    #[test]
    fn carrier_lock_and_mode_changes_close() {
        let t0 = Instant::now();
        let after = t0 + WAIT;
        let open = |st: &mut State| {
            st.step(&[seen("eth1", Some("dhcp"), true, false)], t0);
            assert_eq!(opened(&st.step(&[seen("eth1", Some("dhcp"), true, false)], after)), ["eth1"]);
        };
        let mut st = State::default();
        open(&mut st);
        let ch = st.step(&[seen("eth1", Some("dhcp"), false, false)], after + Duration::from_secs(1));
        assert_eq!(closed(&ch), [("eth1", Why::Down)]);
        // 网线插回去：重新计时
        let back = after + Duration::from_secs(2);
        assert!(st.step(&[seen("eth1", Some("dhcp"), true, false)], back).is_empty());
        assert!(st.step(&[seen("eth1", Some("dhcp"), true, false)], back + Duration::from_secs(19)).is_empty());

        // 锁定、紧急状态、改成手动地址或拨号
        let mut st = State::default();
        open(&mut st);
        let ch = st.step(&[seen("eth1", None, true, false)], after + Duration::from_secs(1));
        assert_eq!(closed(&ch), [("eth1", Why::NotAllowed)]);

        // 不再是上联口（改用 WiFi 上联）
        let mut st = State::default();
        open(&mut st);
        let ch = st.step(&[seen("wlup0", None, false, false)], after + Duration::from_secs(1));
        assert_eq!(closed(&ch), [("eth1", Why::NotAllowed)]);
        assert!(st.on.is_empty());
    }

    #[test]
    fn wifi_network_change_closes_and_restarts_the_timer() {
        let t0 = Instant::now();
        let mut st = State::default();
        let a = [seen("wlup0", Some("wifi cafe"), true, false)];
        let b = [seen("wlup0", Some("wifi library"), true, false)];
        st.step(&a, t0);
        assert_eq!(opened(&st.step(&a, t0 + WAIT)), ["wlup0"]);
        let ch = st.step(&b, t0 + WAIT + Duration::from_secs(1));
        assert_eq!(closed(&ch), [("wlup0", Why::Changed)]);
        assert!(st.step(&b, t0 + WAIT + Duration::from_secs(20)).is_empty());
        assert_eq!(opened(&st.step(&b, t0 + WAIT + Duration::from_secs(21))), ["wlup0"]);
        // 关了又开的口不在正在关的口里
        assert!(!st.closing.contains("wlup0"));
    }

    #[test]
    fn waiting_covers_counting_and_open_ports() {
        let t0 = Instant::now();
        let mut st = State::default();
        let devs = ["eth1".to_string()];
        assert!(!st.waiting(&devs));
        // 没连着、有 IPv4 地址、不许打开的口不算
        st.step(&[seen("eth1", Some("dhcp"), false, false)], t0);
        assert!(!st.waiting(&devs));
        st.step(&[seen("eth1", Some("dhcp"), true, true)], t0);
        assert!(!st.waiting(&devs));
        st.step(&[seen("eth1", None, true, false)], t0);
        assert!(!st.waiting(&devs));
        // 连着、没有 IPv4 地址：在计时；打开以后照样算（等它拿到路由）
        st.step(&[seen("eth1", Some("dhcp"), true, false)], t0);
        assert!(st.waiting(&devs));
        st.step(&[seen("eth1", Some("dhcp"), true, false)], t0 + WAIT);
        assert!(st.on.contains("eth1") && st.waiting(&devs));
        assert!(!st.waiting(&["wlup0".to_string()]));
    }

    #[test]
    fn forget_clears_everything() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false), seen("eth2", Some("dhcp"), true, false)];
        st.step(&s, t0);
        st.step(&s, t0 + WAIT);
        st.step(&[seen("eth1", Some("dhcp"), true, false), seen("eth2", Some("dhcp"), false, false)], t0 + WAIT);
        assert_eq!(st.forget(), BTreeSet::from(["eth1".to_string(), "eth2".to_string()]));
        assert!(st.allowed().is_empty());
        // 计时也清掉了：20 秒以后才再打开
        assert!(st.step(&s, t0 + WAIT + Duration::from_secs(1)).is_empty());
    }

    #[test]
    fn netcfg_lines_only_for_auto_uplinks_in_use() {
        let on: BTreeSet<String> = ["eth1".to_string(), "wlup0".to_string()].into();
        let mut addr = BTreeMap::new();
        assert_eq!(netcfg_lines(&on, &["eth1".into()], &addr, Some("wlup0")), "uplink6 eth1\n");
        assert_eq!(netcfg_lines(&on, &["wlup0".into()], &addr, Some("wlup0")), "uplink6 wlup0\n");
        assert_eq!(netcfg_lines(&BTreeSet::new(), &["eth1".into()], &addr, None), "");
        addr.insert(
            "eth1".to_string(),
            UplinkAddr::Static { address: "192.168.1.50/24".into(), gateway: "192.168.1.1".into() },
        );
        assert_eq!(netcfg_lines(&on, &["eth1".into()], &addr, None), "");
    }

    /// 路由通告（从 ICMPv6 头开始）：16 字节的头，后面是选项
    fn ra(opts: &[&[u8]]) -> Vec<u8> {
        let mut v = vec![134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
        for o in opts {
            v.extend_from_slice(o);
        }
        v
    }

    /// PREF64 选项（RFC 8781 §4）：生存期（秒，8 的倍数）、前缀长度代码、前 96 位
    fn pref64_opt(life: u16, plc: u16, prefix: &str) -> Vec<u8> {
        let word = (life / 8) << 3 | plc;
        let mut o = vec![38, 2];
        o.extend_from_slice(&word.to_be_bytes());
        o.extend_from_slice(&prefix.parse::<Ipv6Addr>().unwrap().octets()[..12]);
        o
    }

    fn n64(p: &str, len: u8) -> Nat64 {
        Nat64::new(p.parse().unwrap(), len).unwrap()
    }

    #[test]
    fn reads_pref64_from_router_advertisements() {
        let sll: &[u8] = &[1, 1, 0x52, 0x54, 0, 0x12, 0x34, 0x56];
        let a = pref64_opt(1800, 0, "2001:db8:64::");
        let b = pref64_opt(600, 1, "2001:db8:64:1::");
        let bad_plc = pref64_opt(600, 6, "2001:db8:65::");
        let got = parse_pref64(&ra(&[sll, &a, &bad_plc, &b]));
        assert_eq!(got, vec![(n64("2001:db8:64::", 96), 1800), (n64("2001:db8:64:1::", 64), 600)]);
        // 撤回：生存期 0
        assert_eq!(parse_pref64(&ra(&[&pref64_opt(0, 0, "2001:db8:64::")])), vec![(n64("2001:db8:64::", 96), 0)]);
        // 不是路由通告、太短、选项长度是 0 或者超出报文
        let mut rs = ra(&[&a]);
        rs[0] = 133;
        assert!(parse_pref64(&rs).is_empty());
        assert!(parse_pref64(&[134, 0, 0]).is_empty());
        assert!(parse_pref64(&ra(&[&[38, 0, 0, 0]])).is_empty());
        assert!(parse_pref64(&ra(&[&[38, 3, 0, 0, 0, 0, 0, 0]])).is_empty());
        // 长度不是 16 字节的 38 号选项跳过
        let mut long = pref64_opt(1800, 0, "2001:db8:66::");
        long[1] = 3;
        long.extend_from_slice(&[0; 8]);
        assert_eq!(parse_pref64(&ra(&[&long, &a])), vec![(n64("2001:db8:64::", 96), 1800)]);
    }

    #[test]
    fn gateways_come_from_the_default_routes() {
        let t = "default via fe80::5054:ff:fe4d:3600 dev eth1 proto static metric 512 pref medium\n\
                 2001:db8:6::/64 dev eth1 proto static metric 256 pref medium\n\
                 default via fe80::1 dev wlup0 proto ra metric 1024 expires 1790sec\n\
                 default via fe80::9 dev eth1 metric 2048\n\
                 default dev eth2 metric 1\n";
        let g = parse_gateways(t);
        assert_eq!(g.len(), 2);
        assert_eq!(g["eth1"], "fe80::5054:ff:fe4d:3600".parse::<Ipv6Addr>().unwrap(), "同一个口取第一条");
        assert_eq!(g["wlup0"], "fe80::1".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn nat64_prefix_must_not_cover_our_own_ranges() {
        let ula = Some(("fd12:3456:789a::".parse().unwrap(), 48));
        assert!(nat64_ok(&n64("64:ff9b::", 96), ula));
        assert!(nat64_ok(&n64("2001:db8:64::", 96), ula));
        for (p, len) in [
            ("fe80::", 96),
            ("ff02::", 96),
            ("::", 96),
            ("::ffff:0:0", 96),
            ("fc00::", 96),
            ("fdfe:dcba:9876::", 96),
            ("fd12:3456:789a:1::", 96),
            ("fd12:3456::", 32),
        ] {
            assert!(!nat64_ok(&n64(p, len), ula), "{p}/{len}");
        }
        assert!(nat64_ok(&n64("fd12:3456:789a:1::", 96), None), "没有配置时没有 ULA");
    }

    #[test]
    fn pref64_counts_only_from_the_default_router() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false)];
        st.step(&s, t0);
        let gw: Ipv6Addr = "fe80::1".parse().unwrap();
        let other: Ipv6Addr = "fe80::66".parse().unwrap();
        let gws = BTreeMap::from([("eth1".to_string(), gw)]);
        let p = n64("2001:db8:64::", 96);
        // 还没打开的口上收到的不记
        st.record_pref64("eth1", gw, &[(p, 600)], t0, |_| true);
        assert!(!st.has_pref64(t0));
        let t1 = t0 + WAIT;
        st.step(&s, t1);
        // 同一链路上别的设备发的不算
        st.record_pref64("eth1", other, &[(n64("2001:db8:bad::", 96), 600)], t1, |_| true);
        assert_eq!(st.nat64(&gws, t1), None);
        st.record_pref64("eth1", gw, &[(p, 600)], t1, |_| true);
        assert_eq!(st.nat64(&gws, t1), Some((p, PrefixSrc::Ra)));
        // 不能用的（和自己的地址段重叠）跳过，取同一份通告里最后一个能用的
        let q = n64("2001:db8:65::", 96);
        st.record_pref64("eth1", gw, &[(q, 600), (n64("fc00::", 96), 600)], t1, |x| nat64_ok(x, None));
        assert_eq!(st.nat64(&gws, t1), Some((q, PrefixSrc::Ra)));
        // 到期以后没有；有 DNS64 查到的就用它
        let t2 = t1 + Duration::from_secs(601);
        assert_eq!(st.nat64(&gws, t2), None);
        st.dns64 = Some(p);
        assert_eq!(st.nat64(&gws, t2), Some((p, PrefixSrc::Dns)));
        // 撤回
        st.record_pref64("eth1", gw, &[(q, 600)], t2, |_| true);
        assert_eq!(st.nat64(&gws, t2), Some((q, PrefixSrc::Ra)));
        st.record_pref64("eth1", gw, &[(q, 0)], t2, |_| true);
        assert_eq!(st.nat64(&gws, t2), Some((p, PrefixSrc::Dns)));
        // 口关掉：前缀都作废
        st.record_pref64("eth1", gw, &[(q, 600)], t2, |_| true);
        st.step(&[seen("eth1", Some("dhcp"), true, true)], t2);
        assert!(!st.has_pref64(t2));
        assert_eq!(st.dns64, None);
    }

    #[test]
    fn family_follows_the_uplink_with_a_short_wait_and_a_rate_limit() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false)];
        st.step(&s, t0);
        assert_eq!(st.want(&s, None), Family::V4, "没打开 IPv6 时是 IPv4");
        let t1 = t0 + WAIT;
        st.step(&s, t1);
        let v6 = Family::V6 { nat64: None };
        assert_eq!(st.want(&s, None), v6);
        // 刚打开：先等几秒路由通告里的 PREF64
        assert_eq!(st.switch_to(v6, t1 + Duration::from_secs(1)), None);
        assert_eq!(st.fam, Family::V4);
        let p = n64("2001:db8:64::", 96);
        let q = n64("2001:db8:65::", 96);
        // 等的时候到了前缀：马上换
        let t2 = t1 + Duration::from_secs(2);
        assert_eq!(st.switch_to(Family::V6 { nat64: Some(p) }, t2), Some(Family::V6 { nat64: Some(p) }));
        // 前缀再变：一分钟以内不换，到点换
        assert_eq!(st.switch_to(Family::V6 { nat64: Some(q) }, t2 + Duration::from_secs(30)), None);
        assert_eq!(st.switch_to(v6, t2 + Duration::from_secs(59)), None);
        let t3 = t2 + PREFIX_EVERY;
        assert_eq!(st.switch_to(Family::V6 { nat64: Some(q) }, t3), Some(Family::V6 { nat64: Some(q) }));
        assert_eq!(st.switch_to(Family::V6 { nat64: Some(q) }, t3), None, "没变不换");
        // 拿到 IPv4：马上换回去，不管限速
        let s4 = [seen("eth1", Some("dhcp"), true, true)];
        assert_eq!(st.want(&s4, Some(q)), Family::V4);
        assert_eq!(st.switch_to(Family::V4, t3 + Duration::from_secs(1)), Some(Family::V4));
        // 一直没有前缀：等过几秒以后按不知道前缀换
        let mut st = State::default();
        st.step(&s, t0);
        st.step(&s, t1);
        assert_eq!(st.switch_to(v6, t1 + PREFIX_WAIT), Some(v6));
        // 之后第一次知道前缀：马上换（不受一分钟的限制）
        assert_eq!(st.switch_to(Family::V6 { nat64: Some(p) }, t1 + PREFIX_WAIT), Some(Family::V6 { nat64: Some(p) }));
    }

    #[test]
    fn a_lost_prefix_is_held_while_dns64_is_asked() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false)];
        st.step(&s, t0);
        let t1 = t0 + WAIT;
        st.step(&s, t1);
        let p = n64("2001:db8:64::", 96);
        assert_eq!(st.hold(Some(p), t1), Some(p));
        assert_eq!(st.switch_to(st.want(&s, Some(p)), t1), Some(Family::V6 { nat64: Some(p) }));
        // 打开 10 秒后要查的那次因为有 PREF64 没查；过了很久 PREF64 过期了：马上查，查的时候照用原来的前缀
        let t2 = t1 + Duration::from_secs(300);
        assert_eq!(st.hold(None, t2), Some(p));
        let gen = st.dns64_due(&s, t2).expect("前缀没了马上查");
        assert_eq!(st.hold(None, t2 + Duration::from_secs(3)), Some(p));
        // 查到了（同一个前缀）：地址族没变，不重启引擎
        st.dns64_done(gen, Some(p), t2 + Duration::from_secs(3));
        let nat = st.nat64(&BTreeMap::new(), t2 + Duration::from_secs(4)).map(|(p, _)| p);
        assert_eq!(st.hold(nat, t2 + Duration::from_secs(4)), Some(p));
        assert_eq!(st.switch_to(st.want(&s, Some(p)), t2 + Duration::from_secs(4)), None);
        // 网络里真的没有 NAT64 了：查不到，过了 PREFIX_HOLD 才按不知道前缀换
        let mut st = State::default();
        st.step(&s, t0);
        st.step(&s, t1);
        st.switch_to(Family::V6 { nat64: Some(p) }, t1);
        assert_eq!(st.hold(None, t2), Some(p));
        let gen = st.dns64_due(&s, t2).expect("前缀没了马上查");
        st.dns64_done(gen, None, t2 + Duration::from_secs(5));
        assert_eq!(st.hold(None, t2 + PREFIX_HOLD - Duration::from_secs(1)), Some(p));
        assert_eq!(st.hold(None, t2 + PREFIX_HOLD), None);
        let v6 = Family::V6 { nat64: None };
        assert_eq!(st.switch_to(st.want(&s, None), t2 + PREFIX_HOLD), Some(v6));
        // 经 IPv4、不知道前缀时不用等
        let mut st = State::default();
        assert_eq!(st.hold(None, t0), None);
        assert!(st.lost.is_none());
    }

    #[test]
    fn ipv4_on_another_uplink_keeps_ipv4() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false), seen("eth2", Some("dhcp"), true, true)];
        st.step(&s, t0);
        st.step(&s, t0 + WAIT);
        assert!(st.on.contains("eth1"));
        assert_eq!(st.want(&s, None), Family::V4);
    }

    #[test]
    fn entries_unusable_only_without_any_usable_first_hop() {
        let mut m = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let v6none = Family::V6 { nat64: None };
        let v6p = Family::V6 { nat64: Some(n64("64:ff9b::", 96)) };
        assert!(!entries_unusable(&m, Family::V4));
        let all_v4 = m.nodes.iter().all(|n| n.addresses.iter().all(|a| a.is_ipv4()));
        assert!(all_v4, "模拟环境的节点只有 IPv4 地址");
        assert!(entries_unusable(&m, v6none));
        assert!(!entries_unusable(&m, v6p));
        // 生效线路第一跳里有一个成员带 IPv6 地址：用得上
        let first = m.routed_chains()[0].hops[0].clone();
        let nid = m.group(&first).unwrap().members[0].clone();
        m.nodes.iter_mut().find(|n| n.id == nid).unwrap().addresses.push("2001:db8::7".parse().unwrap());
        assert!(!entries_unusable(&m, v6none));
    }

    #[test]
    fn rfc7050_prefix_from_the_well_known_addresses() {
        let a = |t: &str| t.parse::<Ipv6Addr>().unwrap();
        assert_eq!(nat64_from_wka(a("64:ff9b::c000:aa")), Some(n64("64:ff9b::", 96)));
        assert_eq!(nat64_from_wka(a("64:ff9b::192.0.0.171")), Some(n64("64:ff9b::", 96)));
        assert_eq!(nat64_from_wka(a("2001:db8:64::c000:aa")), Some(n64("2001:db8:64::", 96)));
        // /64：第 72 位起，跳过 u 字节
        assert_eq!(nat64_from_wka(a("2001:db8:122:344:c0:0:aa00:0")), Some(n64("2001:db8:122:344::", 64)));
        // /32
        assert_eq!(nat64_from_wka(a("2001:db8:c000:aa::")), Some(n64("2001:db8::", 32)));
        // 嵌的不是那两个地址、后缀不是 0、u 字节不是 0
        assert_eq!(nat64_from_wka(a("64:ff9b::c000:2a")), None);
        assert_eq!(nat64_from_wka(a("2001:db8:122:344:c0:0:aa00:1")), None);
        assert_eq!(nat64_from_wka(a("2001:db8:122:344:ff00::c000:aa")), None);
    }

    #[test]
    fn dns64_is_queried_only_when_needed() {
        let t0 = Instant::now();
        let mut st = State::default();
        let s = [seen("eth1", Some("dhcp"), true, false)];
        st.step(&s, t0);
        assert_eq!(st.dns64_due(&s, t0), None, "没打开 IPv6 时不查");
        let t1 = t0 + WAIT;
        st.step(&s, t1);
        assert_eq!(st.dns64_due(&s, t1 + Duration::from_secs(9)), None, "先等路由通告里的 PREF64");
        let t1 = t1 + DNS64_FIRST;
        let gen = st.dns64_due(&s, t1).unwrap();
        assert_eq!(st.dns64_due(&s, t1), None, "正在查");
        // 没查到：30 秒、2 分钟、10 分钟后各再试一次，然后停下
        let mut t = t1;
        st.dns64_done(gen, None, t);
        assert_eq!(st.dns64, None);
        for d in DNS64_RETRY {
            assert_eq!(st.dns64_due(&s, t + d - Duration::from_secs(1)), None);
            t += d;
            let gen = st.dns64_due(&s, t).unwrap();
            st.dns64_done(gen, None, t);
        }
        assert_eq!(st.dns64_due(&s, t + Duration::from_secs(3600)), None, "试完停下");
        // IPv6 重新打开：从头来；查到了，10 分钟后再查
        let t2 = t + Duration::from_secs(3600);
        st.step(&[seen("eth1", Some("dhcp"), true, true)], t2);
        st.step(&s, t2);
        st.step(&s, t2 + WAIT);
        let t3 = t2 + WAIT + DNS64_FIRST;
        let gen = st.dns64_due(&s, t3).unwrap();
        let p = n64("64:ff9b::", 96);
        st.dns64_done(gen, Some(p), t3);
        assert_eq!(st.dns64, Some(p));
        assert_eq!(st.dns64_due(&s, t3 + DNS64_EVERY - Duration::from_secs(1)), None);
        let t4 = t3 + DNS64_EVERY;
        let gen = st.dns64_due(&s, t4).unwrap();
        // 这一次没查到：原来的前缀留着
        st.dns64_done(gen, None, t4);
        assert_eq!(st.dns64, Some(p));
        // 有 PREF64 时不查；有 IPv4 时不查
        let t5 = t4 + DNS64_RETRY[0];
        st.record_pref64("eth1", "fe80::1".parse().unwrap(), &[(p, 600)], t5, |_| true);
        assert_eq!(st.dns64_due(&s, t5), None);
        let t6 = t5 + Duration::from_secs(601);
        assert_eq!(st.dns64_due(&[seen("eth1", Some("dhcp"), true, true)], t6), None);
        // 查的时候口关掉了：晚到的结果不算
        let gen = st.dns64_due(&s, t6).unwrap();
        st.step(&[seen("eth1", Some("dhcp"), false, false)], t6);
        st.dns64_done(gen, Some(n64("2001:db8:64::", 96)), t6);
        assert_eq!(st.dns64, None);
    }

    #[test]
    fn upstream_dns6_must_be_unicast_and_outside_our_ranges() {
        let ula = Some(("fd12:3456:789a::".parse().unwrap(), 48));
        let ok = |t: &str| dns6_ok(t.parse().unwrap(), ula);
        assert!(ok("2001:db8:6::1"));
        assert!(ok("2606:4700:4700::1111"));
        // 上游路由器自己的 ULA（家用路由器常这样给 DNS）
        assert!(ok("fd00:1::53"));
        for bad in [
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "::ffff:192.0.2.1",
            "fc00::53",
            "fdfe:dcba:9876::1",
            "fd12:3456:789a::1",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
