//! 首次配置（D76，§11.5）：还没有任何配置时导入第一个节点，privd 自己拼出第一份配置；
//! 需要联网时（订阅地址、带域名的节点）经用户当次同意做一次引导解析。
//!
//! 引导解析分几步，每一步只往 guard 的 boot_entry 里放这一步要连的地址 . 协议 . 端口，
//! 只有 privboot 的用户（uid 1006）能用，网卡层的白名单同步（§7.2、§7.4）：
//!   1. 加密 DNS（DoH）的服务器 → 解析订阅服务器的名字；都连不上才换成上游给的 DNS（明文）。上联只给 IPv6 时
//!      DoH 服务器的地址经 NAT64 前缀换算，不知道前缀时直接用上游给的 IPv6 DNS（D115，§6.10）
//!   2. 订阅服务器（刚解析出的地址，只用 HTTPS）→ 拉一次订阅
//!   3. 什么都不放 → 平时那个不能联网的 privparse（uid 1005）解析订阅内容
//!   4. 同第 1 步 → 解析订阅里带域名的节点
//!   5. 只放 DoH 服务器 → 开着 ECH、没给配置的节点查 HTTPS 记录（D117）；DoH 用不了时不查，这些节点跳过：
//!      它们的域名不经明文 DNS 发出
//!
//! 整个过程最长 60 秒；无论怎么结束（成功、出错、超时、privd 自己出错），boot_entry 都清空。
//! 紧急清除、紧急断网立刻关窗口：boot_entry 在同一次集合更新里清空，正在跑的那一步马上被杀掉，
//! 导入返回 bootstrap_aborted（`Daemon::abort_bootstrap`）。
//! 引导解析和配置事务互斥；审计在引导解析之外看到 boot_entry 不空，按 guard 被改动处理（断网）。
//! 用户不同意时不发任何东西，返回 bootstrap_required 和要联系谁（界面据此请用户同意）。

use super::import::RunError;
use super::{log, BootWindowState, Daemon, TxnError};
use crate::check::{classify, AddrClass};
use crate::guard::{Entry, L4};
use crate::model::{Model, Segment, UplinkAddr};
use crate::parse::boot::{self as pb, BootRequest, BootResult, Resolved};
use crate::parse::{self, fetch::UserInfo, ImportRequest, ImportResult, ImportedNode, Skipped};
use crate::singbox::{Family, Nat64};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// 引导解析最长多久（D76）
pub const WINDOW: Duration = Duration::from_secs(60);
/// 订阅里带域名的节点，一次最多解析多少个不同的名字；多出来的节点跳过
const MAX_NAMES: usize = 32;
/// 订阅服务器最多放行几个地址
const MAX_SUB_ADDRS: usize = 4;
/// 上游给的 DNS 最多用几个
const MAX_UPSTREAM_DNS: usize = 3;
/// 一个名字最多记几个地址（和导入的上限一样）
const MAX_ADDRS: usize = 16;

/// 引导解析要联系谁（bootstrap_required 时返回，界面据此说明并请用户同意）
#[derive(Debug, Clone, Serialize, Default)]
pub struct BootstrapPlan {
    /// 要解析的名字：订阅服务器，或者带域名的节点
    pub names: Vec<String>,
    /// 要拉的订阅（只用 HTTPS）
    pub fetch: Option<FetchTarget>,
    /// 订阅拉回来以后，里面带域名的节点用同样的办法解析（开着 ECH 的节点只经加密 DNS 查 ECH 配置）
    pub resolve_subscription_hosts: bool,
    /// 开着 ECH、没给配置的节点：经加密 DNS 查这些名字的 HTTPS 记录（D117；加密 DNS 用不了时不查，节点跳过）
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ech_names: Vec<String>,
    /// 加密 DNS 服务器的地址，按顺序试（TCP 443）
    pub doh: Vec<String>,
    /// 加密 DNS 都连不上时退回的明文 DNS（上游给的，UDP 53）。空的表示没有退路
    pub plain_dns: Vec<String>,
    /// 上联只给 IPv6（§6.10）：不知道 NAT64 前缀时 `doh` 是空的，直接用 `plain_dns`
    pub ipv6_only: bool,
    /// 最长多少秒
    pub window_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FetchTarget {
    pub host: String,
    pub port: u16,
}

/// 引导解析做了什么（导入成功时随预览返回）
#[derive(Debug, Clone, Serialize, Default)]
pub struct BootstrapReport {
    /// doh：只用了加密 DNS；plain：退回过上游给的 DNS（明文）；none：没有解析名字（订阅地址是 IP）
    pub method: String,
    pub resolved: Vec<ResolvedReport>,
    /// guard 放行过的全部条目（"地址 协议 端口"）：上联口上可能出现的全部目的地
    pub allowed: Vec<String>,
    /// 经加密 DNS 查过 ECH 配置的名字（D117）
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ech: Vec<EchReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EchReport {
    pub name: String,
    /// 回答的 DoH 服务器；都连不上时为空
    pub resolver: Option<String>,
    /// 查到能用的配置
    pub found: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedReport {
    pub name: String,
    /// doh 或 plain
    pub method: &'static str,
    pub resolver: String,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Doh,
    Plain,
}

/// 引导解析的窗口：打开时占住（和配置事务互斥），每一步用 `allow` 换成这一步要放行的几项；
/// 不管怎么结束，drop 时都清空 boot_entry。
pub(super) struct Window<'a> {
    d: &'a Daemon,
    deadline: Instant,
    /// 已经知道哪种解析能用：DoH 都连不上过一次，后面的解析直接用明文，不再等一遍超时
    method: Option<Method>,
    /// DoH 都连不上过：只经 DoH 查的名字（开着 ECH 的节点，D117）不再等一遍超时
    doh_down: bool,
    report: BootstrapReport,
}

impl Window<'_> {
    fn allow(&mut self, entries: BTreeSet<Entry>) -> Result<(), TxnError> {
        if Instant::now() >= self.deadline {
            return Err(TxnError::new("bootstrap_timeout"));
        }
        let d = self.d;
        // 锁序：先 set_apply 再 inner，在 set_apply 串行化下完成集合更新，审计看到的状态和集合始终一致
        let _sets = d.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let mut g = d.lock();
            match g.boot.as_mut() {
                Some(b) if !b.aborted => b.entries = entries.clone(),
                // 紧急清除、紧急断网把窗口关了：不再放行任何东西
                _ => return Err(TxnError::new("bootstrap_aborted")),
            }
            d.desired(g.model.as_ref(), g.status.locked, &Daemon::extras(&g))
        };
        d.apply_sets(&sets).map_err(|e| TxnError::new(format!("sets_failed: {e}")))?;
        for e in &entries {
            let text = format!("{} {} {}", e.addr, e.l4.as_str(), e.ports.0);
            if !self.report.allowed.contains(&text) {
                self.report.allowed.push(text);
            }
        }
        Ok(())
    }

    /// 窗口被紧急清除、紧急断网中途关掉了没有
    fn check(&self) -> Result<(), TxnError> {
        if self.d.boot_abort.load(Ordering::SeqCst) {
            Err(TxnError::new("bootstrap_aborted"))
        } else {
            Ok(())
        }
    }

    fn report(&self) -> BootstrapReport {
        let mut r = self.report.clone();
        r.method = if r.resolved.iter().any(|x| x.method == "plain") {
            "plain"
        } else if r.resolved.is_empty() && r.ech.is_empty() {
            "none"
        } else {
            "doh"
        }
        .into();
        r
    }
}

impl Drop for Window<'_> {
    fn drop(&mut self) {
        let d = self.d;
        let _sets = d.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let mut g = d.lock();
            g.boot = None;
            g.status.bootstrap = false;
            // 正在跑的那一步已经结束了（在这个线程里等过它）：中止标志清掉，不影响窗口之外的解析
            d.boot_abort.store(false, Ordering::SeqCst);
            d.desired(g.model.as_ref(), g.status.locked, &Daemon::extras(&g))
        };
        if let Err(e) = d.apply_sets(&sets) {
            // 清不掉的话，审计下一轮看到引导解析之外 boot_entry 不空，会断网
            log(format!("清空 boot_entry 失败：{e}"));
        }
        log("引导解析结束");
    }
}

fn entry(addr: IpAddr, l4: L4, port: u16) -> Entry {
    Entry { addr, l4, ports: (port, port) }
}

/// RFC 6052 的知名前缀 64:ff9b::/96：只用于 NAT64，不会是哪台服务器真的地址
fn well_known_nat64() -> Nat64 {
    Nat64::new(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96).expect("RFC 6052 well-known prefix")
}

/// DNS64 合成的 AAAA 答案（落在这个网络的 NAT64 前缀或者知名前缀 64:ff9b::/96 里）换回 IPv4 地址：合成的地址只在
/// 这个网络里有效，写进节点、拿去连的要是原来的 IPv4 地址（§6.10）。去掉重复的，顺序不变
fn unmap(addrs: &[IpAddr], nat64: Option<Nat64>) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for &a in addrs {
        let a = match a {
            IpAddr::V6(v6) => {
                nat64.into_iter().chain([well_known_nat64()]).find_map(|p| p.extract(v6)).map_or(a, IpAddr::V4)
            }
            IpAddr::V4(_) => a,
        };
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

fn unmap_all(
    res: BTreeMap<String, (String, Vec<IpAddr>)>,
    nat64: Option<Nat64>,
) -> BTreeMap<String, (String, Vec<IpAddr>)> {
    res.into_iter().map(|(n, (by, a))| (n, (by, unmap(&a, nat64)))).collect()
}

/// 订阅服务器连哪几个地址（最多 MAX_SUB_ADDRS 个公网地址；`all` 里 DNS64 合成的已经换回 IPv4）。上联有 IPv4 时
/// 只用 IPv4；只给 IPv6 时先用 IPv6 地址，再用经 NAT64 前缀换算的 IPv4 地址（D115，§6.10）
fn sub_addrs(fam: Family, all: &[IpAddr]) -> Result<Vec<IpAddr>, &'static str> {
    if all.is_empty() {
        return Err("resolve_failed");
    }
    let public: Vec<IpAddr> = all.iter().copied().filter(|a| classify(a) == AddrClass::Public).collect();
    let out: Vec<IpAddr> = match fam {
        Family::V4 => public.iter().copied().filter(IpAddr::is_ipv4).collect(),
        Family::V6 { nat64 } => {
            let v6 = public.iter().copied().filter(IpAddr::is_ipv6);
            let v4 = public.iter().filter_map(|a| match (a, nat64) {
                (IpAddr::V4(v), Some(p)) => Some(IpAddr::V6(p.synth(*v))),
                _ => None,
            });
            v6.chain(v4).collect()
        }
    };
    if out.is_empty() {
        // 只给 IPv6 的网络上，订阅服务器只有 IPv4 地址，网络又没有 NAT64
        let no_nat64 = fam == (Family::V6 { nat64: None }) && public.iter().any(IpAddr::is_ipv4);
        return if no_nat64 { Err("bootstrap_no_nat64") } else { Err("fetch_blocked_address") };
    }
    Ok(out.into_iter().take(MAX_SUB_ADDRS).collect())
}

fn norm(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// 开着 ECH、还没有配置的节点要查的名字（去重，最多 MAX_NAMES 个，D117）
/// 沙箱里的进程给的错误码只在是个码（小写字母、数字、下划线）时记进日志：它是不可信的，不能把别的内容带进日志
fn code_or_q(e: Option<&str>) -> &str {
    e.filter(|c| {
        !c.is_empty() && c.len() <= 40 && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
    .unwrap_or("?")
}

fn ech_names<'a>(protocols: impl Iterator<Item = &'a crate::model::Protocol>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in protocols.filter_map(|p| p.tls()) {
        let Some(e) = &t.ech else { continue };
        if !e.config.trim().is_empty() {
            continue;
        }
        let Some(name) = t.ech_lookup_name().map(norm) else { continue };
        if pb::name_ok(&name) && !out.contains(&name) && out.len() < MAX_NAMES {
            out.push(name);
        }
    }
    out
}

impl Daemon {
    /// 紧急清除、紧急断网时立刻关掉引导解析的窗口：先在一次集合更新里清空 boot_entry 和网卡层的镜像，
    /// 再让正在跑的那一步退出（顺序不能反：进程先死的话，内核替它发的 FIN 还能经白名单出去）。
    /// 窗口本身（和配置事务互斥的占位）留给导入那边收尾。
    pub(super) fn abort_bootstrap(&self) {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let sets = {
            let mut g = self.lock();
            let Some(b) = g.boot.as_mut() else { return };
            b.entries.clear();
            b.aborted = true;
            self.desired(g.model.as_ref(), g.status.locked, &Self::extras(&g))
        };
        if let Err(e) = self.apply_sets(&sets) {
            log(format!("关窗口时清空 boot_entry 失败：{e}"));
        }
        self.boot_abort.store(true, Ordering::SeqCst);
        log("引导解析被中止");
    }

    /// privd 自己拼的第一份配置的底子：一个网段（1 号，能打开管理界面）、平台的上联口、全局模式。
    /// 群组和线路由导入填上；首次配置之前设的上联口方式在 apply 里并进来。
    pub(super) fn first_model(&self) -> Model {
        let mut m = Model::skeleton(self.cfg.platform_uplinks.clone());
        // 名字留空，界面显示默认的名字（按界面语言）
        m.segments = vec![Segment { id: "seg1".into(), index: 1, name: String::new(), chain: None, mgmt: true }];
        m.echo_url = self.cfg.default_echo_url.clone();
        m
    }

    /// 配置的 DoH 服务器：(地址, 端口)。启动时已经校验过格式
    fn doh_servers(&self) -> Vec<(Ipv4Addr, u16)> {
        self.cfg.bootstrap_doh.iter().filter_map(|u| pb::doh_target(u)).map(|(ip, port, _)| (ip, port)).collect()
    }

    /// 上游 DHCP 给的 DNS（udhcpc 的钩子记在内存盘里）。只看用 DHCP 的上联口：手动地址不填 DNS，
    /// 拨号不用上游的 DNS（D75），这两种没有明文的退路。向导里连了 WiFi 时是 WiFi 上联接口的（§6.8，只用 DHCP）。
    /// 上联只给 IPv6 时是打开了 IPv6 的口上 DHCPv6、路由通告给的（§6.10）
    fn upstream_dns(&self, fam: Family) -> Vec<IpAddr> {
        if fam != Family::V4 {
            let on = self.lock().v6.on.clone();
            let mut v: Vec<IpAddr> = self.upstream_dns6(&on, None).into_iter().map(IpAddr::V6).collect();
            v.truncate(MAX_UPSTREAM_DNS);
            return v;
        }
        let Some(dir) = &self.cfg.upstream_dns_dir else { return vec![] };
        let (pending, wifi) = {
            let g = self.lock();
            (g.pending_uplink.clone(), g.pending_wifi.clone())
        };
        let mut out = Vec::new();
        for dev in &self.pending_uplinks(&wifi) {
            if pending.get(dev).is_some_and(|m| *m != UplinkAddr::Dhcp) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(dir.join(dev)) else { continue };
            for ip in text.lines().take(8).filter_map(|l| l.trim().parse::<Ipv4Addr>().ok()) {
                let ip = IpAddr::V4(ip);
                let usable = !matches!(classify(&ip), AddrClass::Invalid);
                if usable && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out.truncate(MAX_UPSTREAM_DNS);
        out
    }

    /// DoH 服务器这一步要连的地址：上联有 IPv4 时原样，只给 IPv6 时经 NAT64 前缀换算。只给 IPv6、又不知道前缀时
    /// 连不上（None），直接用上游给的 IPv6 DNS
    fn doh_via(fam: Family) -> Option<Option<Nat64>> {
        match fam {
            Family::V4 => Some(None),
            Family::V6 { nat64: Some(p) } => Some(Some(p)),
            Family::V6 { nat64: None } => None,
        }
    }

    fn plan(&self, names: Vec<String>, fetch: Option<FetchTarget>, ech_names: Vec<String>) -> BootstrapPlan {
        let fam = self.lock().v6.fam;
        let doh = if Self::doh_via(fam).is_some() { self.doh_servers() } else { vec![] };
        BootstrapPlan {
            names,
            ech_names,
            resolve_subscription_hosts: fetch.is_some(),
            fetch,
            doh: doh.iter().map(|(ip, _)| ip.to_string()).collect(),
            plain_dns: self.upstream_dns(fam).iter().map(IpAddr::to_string).collect(),
            ipv6_only: fam != Family::V4,
            window_secs: WINDOW.as_secs(),
        }
    }

    fn open_window(&self) -> Result<Window<'_>, TxnError> {
        if !Self::uplink_has_route() {
            return Err(TxnError::new("uplink_down"));
        }
        // 没有引擎时反向路径过滤会丢掉所有回包：开窗口之前确认一次，不等审计（发现 19）
        self.ensure_rp_filter();
        // 锁序：先查 vault 是否已初始化且已解锁，再拿 inner；未初始化、锁定、紧急断网下都不能开引导窗口
        if self.require_unlocked().is_err() {
            return Err(TxnError::new("bootstrap_not_allowed"));
        }
        let mut g = self.lock();
        if g.emergency
            || g.model.is_some()
            || g.status.state != super::State::Unconfigured
            || g.status.unlock_method.is_none()
            || g.status.locked
        {
            return Err(TxnError::new("bootstrap_not_allowed"));
        }
        if g.txn || g.boot.is_some() {
            return Err(TxnError::new("busy"));
        }
        let deadline = Instant::now() + WINDOW;
        g.boot = Some(BootWindowState { entries: BTreeSet::new(), deadline, aborted: false });
        self.boot_abort.store(false, Ordering::SeqCst);
        g.status.bootstrap = true;
        log("引导解析开始（D76）");
        Ok(Window { d: self, deadline, method: None, doh_down: false, report: BootstrapReport::default() })
    }

    /// 以 privboot 的用户跑一次联网的那一步，到窗口的截止时间还没结束就杀掉。
    fn boot_helper(&self, w: &Window, req: &BootRequest) -> Result<BootResult, TxnError> {
        let input = serde_json::to_vec(req).unwrap();
        let out = self
            .run_sandboxed(self.cfg.privboot_uid, &["--boot"], input, w.deadline, Some(&self.boot_abort))
            .map_err(|e| match e {
                RunError::Timeout => TxnError::new("bootstrap_timeout"),
                RunError::Aborted => TxnError::new("bootstrap_aborted"),
                RunError::Start(e) => TxnError::new(format!("privparse_start_failed: {e}")),
                RunError::Failed | RunError::TooLarge => TxnError::new("privparse_failed"),
                RunError::Sandbox(_) => TxnError::new("sandbox_violation"),
            })?;
        serde_json::from_slice(&out).map_err(|_| TxnError::new("privparse_result_invalid"))
    }

    /// 解析几个名字：先用 DoH；都连不上才放行上游给的 DNS（明文）再试。结果按名字返回。
    /// `doh_only`：只经 DoH 查的名字（开着 ECH 的节点的地址，D117：明文 DNS 会把 ECH 要藏的名字发出去）。
    /// DoH 用不了时它们不查，结果里没有它们
    fn boot_resolve(
        &self,
        w: &mut Window,
        names: &[String],
        aaaa: bool,
        doh_only: &[String],
    ) -> Result<BTreeMap<String, Vec<IpAddr>>, TxnError> {
        let plain_names: Vec<String> = names.iter().filter(|n| !doh_only.contains(n)).cloned().collect();
        let held = names.len() - plain_names.len();
        let fam = self.lock().v6.fam;
        let nat64 = match fam {
            Family::V6 { nat64 } => nat64,
            Family::V4 => None,
        };
        let doh = self.doh_servers();
        let via = Self::doh_via(fam);
        // 这一次首次联网里 DoH 已经用过（订阅服务器的名字经它解析了）：之后连不上多半是一时的（慢的网络上握手超时、
        // NAT64 前缀刚好在换）。再试一次，还不行就停下、请用户重试，不退回明文：明文会把节点的名字（代理服务器的
        // 域名）交给上游（docs/sim-findings.md 发现 47）
        let doh_worked = w.method == Some(Method::Doh);
        if via.is_none() && doh_worked {
            log("上联只给 IPv6，NAT64 前缀暂时不知道：加密 DNS 这一次用不了，不退回明文，请重试");
            return Err(TxnError::new("bootstrap_timeout"));
        }
        if via.is_none() && w.method.is_none() && !doh.is_empty() {
            log("上联只给 IPv6，还不知道 NAT64 前缀：加密 DNS 连不上，直接用上游给的 IPv6 DNS（明文）");
        }
        if let Some(via) = via.filter(|_| w.method != Some(Method::Plain) && !doh.is_empty()) {
            let to = |ip: Ipv4Addr| via.map_or(IpAddr::V4(ip), |p| IpAddr::V6(p.synth(ip)));
            w.allow(doh.iter().map(|&(ip, port)| entry(to(ip), L4::Tcp, port)).collect())?;
            let req = BootRequest::ResolveDoh {
                doh: self.cfg.bootstrap_doh.clone(),
                names: names.to_vec(),
                aaaa,
                extra_ca_pem: self.parse_extra_ca_pem(),
                nat64: via,
            };
            let mut r = self.boot_helper(w, &req)?;
            if !r.ok && doh_worked && r.error.as_deref() == Some("doh_unreachable") {
                log("加密 DNS 刚才还连得上，这一次连不上：再试一次");
                r = self.boot_helper(w, &req)?;
            }
            if r.ok {
                let res = Self::check_resolved(names, &r, doh.iter().map(|(ip, _)| ip.to_string()).collect())?;
                w.method = Some(Method::Doh);
                return Ok(Self::record(w, "doh", unmap_all(res, nat64)));
            }
            if r.error.as_deref() != Some("doh_unreachable") {
                return Err(TxnError::new(r.error.unwrap_or_else(|| "privparse_result_invalid".into())));
            }
            if doh_worked {
                log("加密 DNS 刚才还连得上，再试一次仍连不上：不退回明文，请重试");
                return Err(TxnError::new("bootstrap_timeout"));
            }
            w.doh_down = true;
            if plain_names.is_empty() {
                log(format!("加密 DNS 都连不上：{held} 个开着 ECH 的节点的名字不经明文 DNS 查，这些节点跳过"));
                return Ok(BTreeMap::new());
            }
            // 先查是不是需要网页登录（D114，§6.9）：登录系统常把所有名字都解析成登录页的地址，这样的结果不能写进配置
            if self.portal_check_for_bootstrap() {
                return Err(TxnError::new("portal_login_required"));
            }
            log("加密 DNS 都连不上，退回上游给的 DNS（明文）");
        }
        if plain_names.is_empty() {
            log(format!("加密 DNS 用不了：{held} 个开着 ECH 的节点的名字不经明文 DNS 查，这些节点跳过"));
            return Ok(BTreeMap::new());
        }
        if held > 0 {
            log(format!("{held} 个开着 ECH 的节点的名字不经明文 DNS 查，这些节点跳过"));
        }
        let names = &plain_names[..];
        let plain = self.upstream_dns(fam);
        if plain.is_empty() {
            return Err(TxnError::new("bootstrap_dns_unreachable"));
        }
        w.allow(plain.iter().map(|&ip| entry(ip, L4::Udp, 53)).collect())?;
        let r =
            self.boot_helper(w, &BootRequest::ResolvePlain { servers: plain.clone(), names: names.to_vec(), aaaa })?;
        if !r.ok {
            let code = match r.error.as_deref() {
                Some("dns_unreachable") | None => "bootstrap_dns_unreachable".to_string(),
                Some(e) => e.to_string(),
            };
            return Err(TxnError::new(code));
        }
        let res = Self::check_resolved(names, &r, plain.iter().map(IpAddr::to_string).collect())?;
        w.method = Some(Method::Plain);
        Ok(Self::record(w, "plain", unmap_all(res, nat64)))
    }

    /// 解析结果是不可信的：只认问过的名字、问过的服务器，地址个数有上限。返回 名字 -> (服务器, 地址)。
    fn check_resolved(
        names: &[String],
        r: &BootResult,
        servers: Vec<String>,
    ) -> Result<BTreeMap<String, (String, Vec<IpAddr>)>, TxnError> {
        let bad = || TxnError::new("privparse_result_invalid");
        if !r.resolver.as_ref().is_some_and(|s| servers.contains(s)) || r.resolved.len() != names.len() {
            return Err(bad());
        }
        let mut out = BTreeMap::new();
        for Resolved { name, addresses, resolver } in &r.resolved {
            let by = resolver.as_ref().unwrap_or(r.resolver.as_ref().unwrap());
            if !names.contains(name) || addresses.len() > 2 * MAX_ADDRS || !servers.contains(by) {
                return Err(bad());
            }
            out.insert(name.clone(), (by.clone(), addresses.iter().copied().take(MAX_ADDRS).collect()));
        }
        Ok(out)
    }

    fn record(
        w: &mut Window,
        method: &'static str,
        res: BTreeMap<String, (String, Vec<IpAddr>)>,
    ) -> BTreeMap<String, Vec<IpAddr>> {
        res.into_iter()
            .map(|(name, (resolver, addresses))| {
                w.report.resolved.push(ResolvedReport {
                    name: name.clone(),
                    method,
                    resolver,
                    addresses: addresses.clone(),
                });
                (name, addresses)
            })
            .collect()
    }

    /// 平时那个不能联网的 privparse 解析（订阅内容、分享链接），带域名的节点原样留着。
    /// `in_window`：在引导解析的窗口里（窗口被关掉时跟着停）；窗口外不看中止标志。
    fn parse_offline(&self, input: String, deadline: Instant, in_window: bool) -> Result<ImportResult, TxnError> {
        let req = ImportRequest {
            input,
            socks: None,
            dns: IpAddr::from([9, 9, 9, 9]),
            extra_ca_pem: None,
            defer_hosts: true,
            ech_lookup: vec![],
            resolve: vec![],
        };
        let r = self.run_privparse(&req, deadline, in_window.then_some(&self.boot_abort))?;
        if !r.ok {
            return Err(TxnError::new(r.error.unwrap_or_else(|| "import_failed".into())));
        }
        Ok(r)
    }

    /// 带域名的节点：解析（最多 MAX_NAMES 个不同的名字），解析出来的变成普通节点，解析不出来的跳过。
    fn boot_resolve_nodes(&self, w: &mut Window, r: &mut ImportResult) -> Result<(), TxnError> {
        let mut names: Vec<String> = Vec::new();
        let mut doh_only: Vec<String> = Vec::new();
        for n in &r.unresolved {
            let h = norm(&n.host);
            if n.protocol.tls().is_some_and(|t| t.ech.is_some()) && !doh_only.contains(&h) {
                doh_only.push(h.clone());
            }
            if !names.contains(&h) {
                names.push(h);
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        names.truncate(MAX_NAMES);
        let res = self.boot_resolve(w, &names, true, &doh_only)?;
        for n in std::mem::take(&mut r.unresolved) {
            let h = norm(&n.host);
            let ech = n.protocol.tls().is_some_and(|t| t.ech.is_some());
            match res.get(&h) {
                Some(a) if !a.is_empty() => r.nodes.push(ImportedNode {
                    name: n.name,
                    host: n.host,
                    addresses: a.clone(),
                    port: n.port,
                    protocol: n.protocol,
                }),
                // 开着 ECH 的节点的名字只经 DoH 查，DoH 用不了（D117）
                None if ech && names.contains(&h) => {
                    r.skipped.push(Skipped { name: n.name, reason: "ech_doh_unreachable".into() })
                }
                Some(_) => r.skipped.push(Skipped { name: n.name, reason: "resolve_failed".into() }),
                None if names.contains(&h) => r.skipped.push(Skipped { name: n.name, reason: "resolve_failed".into() }),
                None => r.skipped.push(Skipped { name: n.name, reason: "bootstrap_too_many_names".into() }),
            }
        }
        Ok(())
    }

    /// 开着 ECH、没给配置的节点（D117）：只经 DoH 查 HTTPS 记录，查到的填进节点。DoH 用不了（都连不上过、上联只给
    /// IPv6 又不知道 NAT64 前缀、没有配置 DoH 服务器）时不查：这些节点的配置留空，导入时跳过（ech_config_unavailable），
    /// 域名不经明文 DNS 发出。查询的结果和平时一样当成不可信的：只认问过的名字、问过的服务器、引擎能用的配置
    fn boot_ech(&self, w: &mut Window, r: &mut ImportResult) -> Result<(), TxnError> {
        let names = ech_names(r.nodes.iter().map(|n| &n.protocol));
        if names.is_empty() {
            return Ok(());
        }
        let fam = self.lock().v6.fam;
        let doh = self.doh_servers();
        let usable = |_: &_| w.method != Some(Method::Plain) && !w.doh_down && !doh.is_empty();
        let Some(via) = Self::doh_via(fam).filter(usable) else {
            log(format!("加密 DNS 用不了：{} 个开着 ECH 的名字不查，这些节点跳过", names.len()));
            w.report.ech.extend(names.into_iter().map(|name| EchReport { name, resolver: None, found: false }));
            return Ok(());
        };
        let to = |ip: Ipv4Addr| via.map_or(IpAddr::V4(ip), |p| IpAddr::V6(p.synth(ip)));
        w.allow(doh.iter().map(|&(ip, port)| entry(to(ip), L4::Tcp, port)).collect())?;
        let req = BootRequest::EchDoh {
            doh: self.cfg.bootstrap_doh.clone(),
            names: names.clone(),
            extra_ca_pem: self.parse_extra_ca_pem(),
            nat64: via,
        };
        let res = self.boot_helper(w, &req)?;
        w.check()?;
        if !res.ok {
            log(format!("ECH 配置没有查到（{}）：这些节点跳过", code_or_q(res.error.as_deref())));
            w.report.ech.extend(names.into_iter().map(|name| EchReport { name, resolver: None, found: false }));
            return Ok(());
        }
        let servers: Vec<String> = doh.iter().map(|(ip, _)| ip.to_string()).collect();
        let bad = || TxnError::new("privparse_result_invalid");
        if !res.resolver.as_ref().is_some_and(|s| servers.contains(s)) || res.ech.len() > names.len() {
            return Err(bad());
        }
        let mut found: BTreeMap<String, String> = BTreeMap::new();
        for e in &res.ech {
            if !names.contains(&e.name) {
                return Err(bad());
            }
            let usable = e
                .config
                .as_ref()
                .filter(|c| c.len() <= crate::ech::MAX_LIST * 4 / 3 + 4 && crate::ech::public_name_b64(c).is_ok());
            if let Some(c) = usable {
                found.insert(e.name.clone(), c.clone());
            }
        }
        for n in &mut r.nodes {
            let Some(t) = super::import::tls_mut(&mut n.protocol) else { continue };
            let name = t.ech_lookup_name().map(norm);
            if let (Some(e), Some(name)) = (t.ech.as_mut(), name) {
                if e.config.trim().is_empty() {
                    if let Some(c) = found.get(&name) {
                        e.config = c.clone();
                    }
                }
            }
        }
        for name in &names {
            let found = found.contains_key(name);
            w.report.ech.push(EchReport { name: name.clone(), resolver: res.resolver.clone(), found });
        }
        log(format!("经加密 DNS 查 ECH 配置：{} 个名字，查到 {} 个", names.len(), found.len()));
        Ok(())
    }

    /// 还没有配置时，管理界面表单加的一个带域名的节点（OpenConnect，D121）：和导入一样，用户同意了才做一次
    /// 引导解析，没同意时返回 bootstrap_required 和要解析的名字
    pub(super) fn resolve_form_first(
        &self,
        format: &str,
        node: parse::ParsedNode,
        consent: bool,
    ) -> Result<(ImportResult, Option<BootstrapReport>), TxnError> {
        if !pb::name_ok(&node.host) {
            return Err(TxnError::new("invalid_host"));
        }
        let names = vec![norm(&node.host)];
        if !consent {
            return Err(TxnError {
                bootstrap: Some(Box::new(self.plan(names, None, vec![]))),
                ..TxnError::new("bootstrap_required")
            });
        }
        let mut r = ImportResult { ok: true, format: format.into(), unresolved: vec![node], ..Default::default() };
        let mut w = self.open_window()?;
        self.boot_resolve_nodes(&mut w, &mut r)?;
        w.check()?;
        Ok((r, Some(w.report())))
    }

    /// 还没有配置时的导入（D76）：解析输入；需要联网而用户没有同意时返回 bootstrap_required，
    /// 什么都不发；同意了就做一次引导解析。返回和平时一样的导入结果（节点都有地址了）。
    pub(super) fn import_first(
        &self,
        input: &str,
        consent: bool,
    ) -> Result<(ImportResult, Option<BootstrapReport>), TxnError> {
        let text = input.trim();
        let required =
            |plan: BootstrapPlan| TxnError { bootstrap: Some(Box::new(plan)), ..TxnError::new("bootstrap_required") };
        if !(text.starts_with("http://") || text.starts_with("https://")) {
            // 分享链接、配置文件：先不联网解析一遍。全是 IP 的话上联口上什么都不多
            let mut r = self.parse_offline(text.to_string(), Instant::now() + super::import::PARSE_TIMEOUT, false)?;
            let ech = ech_names(r.nodes.iter().map(|n| &n.protocol).chain(r.unresolved.iter().map(|n| &n.protocol)));
            if r.unresolved.is_empty() && ech.is_empty() {
                return Ok((r, None));
            }
            let mut names: Vec<String> = Vec::new();
            for n in &r.unresolved {
                let h = norm(&n.host);
                if !names.contains(&h) && names.len() < MAX_NAMES {
                    names.push(h);
                }
            }
            if !consent {
                return Err(required(self.plan(names, None, ech)));
            }
            let mut w = self.open_window()?;
            self.boot_resolve_nodes(&mut w, &mut r)?;
            self.boot_ech(&mut w, &mut r)?;
            w.check()?;
            return Ok((r, Some(w.report())));
        }

        // 订阅地址：只用 HTTPS（引导解析不经隧道，明文 http 在上联口上谁都看得到、改得了）
        let u = parse::url::parse(text).ok_or_else(|| TxnError::new("invalid_url"))?;
        if u.scheme != "https" {
            return Err(TxnError::new("bootstrap_https_only"));
        }
        if !parse::fetch::host_allowed(&u.host) {
            return Err(TxnError::new("fetch_blocked_address"));
        }
        let port = match u.port_raw.as_deref() {
            None | Some("") => 443,
            Some(_) => u.port().ok_or_else(|| TxnError::new("invalid_url"))?,
        };
        let host_ip = u.host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
        let fam = self.lock().v6.fam;
        if matches!(host_ip, Some(IpAddr::V6(_))) && fam == Family::V4 {
            // 上联有 IPv4 时只用 IPv4（D6、D115）
            return Err(TxnError::new("bootstrap_ipv4_only"));
        }
        if host_ip.is_none() && !pb::name_ok(&u.host) {
            return Err(TxnError::new("invalid_url"));
        }
        let names = if host_ip.is_none() { vec![norm(&u.host)] } else { vec![] };
        if !consent {
            return Err(required(self.plan(names, Some(FetchTarget { host: norm(&u.host), port }), vec![])));
        }
        let mut w = self.open_window()?;
        // 1. 订阅服务器的地址：只要公网地址（不跟到局域网里去）。上联有 IPv4 时只用 IPv4；只给 IPv6 时先用
        //    IPv6 地址，再用经 NAT64 换算的 IPv4 地址（§6.10）
        let all = match host_ip {
            Some(a) => unmap(
                &[a],
                match fam {
                    Family::V6 { nat64 } => nat64,
                    Family::V4 => None,
                },
            ),
            None => {
                let res = self.boot_resolve(&mut w, &names, fam != Family::V4, &[])?;
                res.get(&names[0]).cloned().unwrap_or_default()
            }
        };
        let addrs = sub_addrs(fam, &all).map_err(TxnError::new)?;
        // 2. 拉一次订阅
        w.allow(addrs.iter().map(|&a| entry(a, L4::Tcp, port)).collect())?;
        let req = BootRequest::Fetch { url: text.to_string(), addrs, extra_ca_pem: self.parse_extra_ca_pem() };
        let f = self.boot_helper(&w, &req)?;
        if !f.ok {
            return Err(TxnError::new(f.error.unwrap_or_else(|| "import_failed".into())));
        }
        let body = f.body.ok_or_else(|| TxnError::new("privparse_result_invalid"))?;
        if body.len() > parse::MAX_INPUT + 65536 {
            return Err(TxnError::new("privparse_result_invalid"));
        }
        let userinfo: Option<UserInfo> = f.userinfo;
        // 3. 订阅内容交给不能联网的 privparse；这期间上联口上什么都不放行
        w.allow(BTreeSet::new())?;
        let mut r = self.parse_offline(body, w.deadline, true)?;
        r.subscription_url = Some(text.to_string());
        r.userinfo = userinfo;
        // 4. 订阅里带域名的节点
        self.boot_resolve_nodes(&mut w, &mut r)?;
        // 5. 开着 ECH、没给配置的节点（只经 DoH）
        self.boot_ech(&mut w, &mut r)?;
        w.check()?;
        Ok((r, Some(w.report())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn nat(s: &str, len: u8) -> Nat64 {
        Nat64::new(s.parse().unwrap(), len).unwrap()
    }

    #[test]
    fn dns64_answers_map_back_to_ipv4() {
        let p = nat("2001:db8:64::", 96);
        let got = unmap(
            &[ip("2001:db8:64::c000:221"), ip("64:ff9b::c000:221"), ip("2001:db8:6::10"), ip("198.51.100.7")],
            Some(p),
        );
        // 两种前缀合成的是同一个地址：只留一个；真的 IPv6 地址、IPv4 地址原样
        assert_eq!(got, [ip("192.0.2.33"), ip("2001:db8:6::10"), ip("198.51.100.7")]);
        // 不知道这个网络的前缀时，知名前缀照样换回
        assert_eq!(
            unmap(&[ip("64:ff9b::c000:221"), ip("2001:db8:64::c000:221")], None),
            [ip("192.0.2.33"), ip("2001:db8:64::c000:221")]
        );
    }

    #[test]
    fn subscription_server_address_follows_the_uplink_family() {
        let p = nat("2001:db8:64::", 96);
        let all = [ip("192.0.2.33"), ip("2001:db8:6::10"), ip("10.0.0.1"), ip("fd00::1")];
        // 上联有 IPv4：只用公网 IPv4
        assert_eq!(sub_addrs(Family::V4, &all), Ok(vec![ip("192.0.2.33")]));
        // 只给 IPv6：先 IPv6，再经 NAT64 换算的 IPv4；局域网地址都不用
        assert_eq!(
            sub_addrs(Family::V6 { nat64: Some(p) }, &all),
            Ok(vec![ip("2001:db8:6::10"), ip("2001:db8:64::c000:221")])
        );
        assert_eq!(sub_addrs(Family::V6 { nat64: None }, &all), Ok(vec![ip("2001:db8:6::10")]));
        // 只有 IPv4 地址、没有 NAT64：给出原因
        assert_eq!(sub_addrs(Family::V6 { nat64: None }, &[ip("192.0.2.33")]), Err("bootstrap_no_nat64"));
        assert_eq!(sub_addrs(Family::V4, &[ip("2001:db8:6::10")]), Err("fetch_blocked_address"));
        assert_eq!(sub_addrs(Family::V6 { nat64: None }, &[ip("10.0.0.1")]), Err("fetch_blocked_address"));
        assert_eq!(sub_addrs(Family::V4, &[]), Err("resolve_failed"));
        // 最多 MAX_SUB_ADDRS 个
        let many: Vec<IpAddr> = (1..=9).map(|i| ip(&format!("2001:db8:6::{i}"))).collect();
        assert_eq!(sub_addrs(Family::V6 { nat64: Some(p) }, &many).unwrap().len(), MAX_SUB_ADDRS);
    }
}
