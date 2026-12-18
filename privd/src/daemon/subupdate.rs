//! 订阅定时更新（DESIGN.md §11.5、D89）。
//!
//! 后台线程（sub-update）按时检查每个开着自动更新的订阅。拉取和手动更新是同一条路径（privparse 在沙箱里经系统线路的
//! 控制面入站），节点按身份对应（import.rs 的 plan_update，手动更新也用它），然后：
//! - 没有变化（生成的引擎配置和 guard 的集合都与现在相同）：只保存流量、到期信息和节点名，引擎不重启（§11.3 的只保存；
//!   做不到只保存时不应用，稍后再试：这种结果绝不重启引擎）；
//! - 有变化：经配置事务应用，在拉取时的那份配置上做，期间配置被改过就不应用、稍后重试；健康检查不过自动回退，原有节点保留；
//!   固定用的节点不在了改回自动；
//! - 保留原有节点：拉取失败、没有可用节点、校验有错误；
//! - 等用户确认：出现这个订阅以前没有的提示，或者订阅地址是明文 http（有变化时；没有变化照样只保存）。
//!
//! 时间（Schedule，纯的：单元测试注入时钟和随机数）：设备进入已保护状态（启动、解锁之后）2–3 小时第一次检查，之后每
//! 24 小时一次，前后随机 1 小时；几个订阅依次检查，相隔随机 1–5 分钟；失败以后 30 分钟重试，之后 1、2、4 小时，最长
//! 6 小时；成功一次恢复 24 小时。应用以后线路检查不过、回退了：30 分钟后再试一次，又回退了就等下一个 24 小时（每天最多
//! 两次应用、四次引擎重启）。只用单调时钟（Instant，§6.6）。测试用的参数见 privd 的 `--sub-update-*`。
//!
//! 单独一个线程：一次检查最长是拉取的 60 秒加上一次配置事务（核对 40 秒，回退再 40 秒），放进时钟线程、线路检查线程
//! 会让对时、线路检查停这么久。线程平时最多 5 秒醒一次（状态变了经 Condvar 提前醒），只看内存里的状态。
//!
//! 条件：已解锁、已保护、没有进行中的配置事务、不在首次配置的引导解析中、紧急断网关着，否则顺延。锁定、紧急清除、
//! 紧急断网（用户的开关，和审计发现 guard 被改动时的断网）时，正在进行的拉取中止、结果丢弃（abort_sub_fetch）；
//! 拉取完、应用之前再看一次条件。
//!
//! 每次检查在日志里记一行，格式固定：`订阅自动更新（<订阅 id>）：<结果>：<说明>`，结果是 unchanged、applied、unpinned、
//! rolled_back、kept、held、conflict、aborted 之一（说明里没有订阅地址）。手动更新不记这一行。结果只在内存里
//! （节点页显示），privd 重启、锁定、解锁时清空。

use super::import::{self, ImportPreview, Verdict};
use super::{log, Daemon, Expect, Inner, State as DaemonState, TxnError};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

/// 日志里每次检查那一行的开头（测试按它数）
pub const LOG_PREFIX: &str = "订阅自动更新";

/// ECH 配置的刷新（D117）在时间表里的名字：和订阅排在同一张表里，时间规则一样（已保护以后 2–3 小时第一次，之后每天，
/// 失败按退避重试）。订阅的 id 是 sub-<n>，不会是它
pub const ECH_ID: &str = "~ech";
/// 日志里刷新那一行的开头。只记个数，不记名字和配置
pub const ECH_LOG_PREFIX: &str = "ECH 配置刷新";

/// 配置里开着 ECH 的节点要查的名字：去重，最多 MAX_ECH_NAMES 个
pub fn ech_names(m: &crate::model::Model) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in &m.nodes {
        if let Some(q) = n.protocol.tls().and_then(|t| t.ech_lookup_name()) {
            let q = q.trim_end_matches('.').to_ascii_lowercase();
            if !out.contains(&q) && out.len() < crate::parse::MAX_ECH_NAMES {
                out.push(q);
            }
        }
    }
    out
}

/// 查到的配置换进配置：只换引擎能用、和存着的不一样的；查不到的名字保留原来的配置。返回新配置、查到的名字数、
/// 换了配置的节点数
pub fn ech_refreshed(m: &crate::model::Model, found: &[crate::parse::EchFound]) -> (crate::model::Model, usize, usize) {
    let usable: BTreeMap<&str, &str> = found
        .iter()
        .filter_map(|f| Some((f.name.as_str(), f.config.as_deref()?)))
        .filter(|(_, c)| crate::ech::public_name_b64(c).is_ok())
        .collect();
    let mut new = m.clone();
    let mut changed = 0;
    for n in &mut new.nodes {
        let q =
            n.protocol.tls().and_then(|t| t.ech_lookup_name()).map(|q| q.trim_end_matches('.').to_ascii_lowercase());
        let Some(c) = q.and_then(|q| usable.get(q.as_str()).copied()) else { continue };
        if let Some(e) = import::tls_mut(&mut n.protocol).and_then(|t| t.ech.as_mut()) {
            if e.config != c {
                e.config = c.to_string();
                changed += 1;
            }
        }
    }
    (new, usable.len(), changed)
}

/// 线程最多多久醒一次
const TICK: Duration = Duration::from_secs(5);

/// 定时更新的时间（D89）。四个基数，各自按固定的比例展开成区间，测试缩短基数时形状不变
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// 第一次检查：已保护以后 [first, 1.5 × first]（2–3 小时）
    pub first: Duration,
    /// 之后每次：interval ± interval / 24（24 小时前后 1 小时）
    pub interval: Duration,
    /// 失败以后：retry，之后每次翻倍，最长 12 × retry（30 分钟、1、2、4 小时，最长 6 小时）
    pub retry: Duration,
    /// 两个订阅之间：[gap, 5 × gap]（1–5 分钟）
    pub gap: Duration,
    /// 拉取期间配置被改过、拉取被中止：这么久以后再试（5 分钟）
    pub short: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            first: Duration::from_secs(2 * 3600),
            interval: Duration::from_secs(24 * 3600),
            retry: Duration::from_secs(30 * 60),
            gap: Duration::from_secs(60),
            short: Duration::from_secs(5 * 60),
        }
    }
}

impl Timing {
    pub fn first_window(&self) -> (Duration, Duration) {
        (self.first, self.first * 3 / 2)
    }

    pub fn interval_window(&self) -> (Duration, Duration) {
        (self.interval - self.interval / 24, self.interval + self.interval / 24)
    }

    pub fn gap_window(&self) -> (Duration, Duration) {
        (self.gap, self.gap * 5)
    }

    /// 连续失败 `fails` 次（之前）以后等多久：retry × 2^fails，最长 12 × retry
    pub fn backoff(&self, fails: u32) -> Duration {
        let cap = self.retry * 12;
        self.retry.checked_mul(1u32.checked_shl(fails.min(31)).unwrap_or(u32::MAX)).map_or(cap, |d| d.min(cap))
    }
}

/// [lo, hi] 里的一个时刻（毫秒粒度），`r` 是随机数
pub fn between(lo: Duration, hi: Duration, r: u64) -> Duration {
    let span = hi.saturating_sub(lo).as_millis() as u64;
    lo + Duration::from_millis(if span == 0 { 0 } else { r % (span + 1) })
}

/// 一次检查的结果按时间怎么算
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 检查完了（没有变化、应用了、等确认）：下一次在 24 小时前后
    Success,
    /// 失败了（保留原有节点）：按退避重试
    Failure,
    /// 应用以后线路检查不过、回退了：再试一次（retry 以后）；又回退了就等下一个正常的间隔（24 小时前后），从头算
    RolledBack,
    /// 配置被改过、拉取被中止：稍后（short）重试，不算失败
    Short,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// 没有配置（锁着、还没配置）
    Idle,
    /// 刚启动、刚解锁（或者刚有了第一份配置）：等设备进入已保护状态
    WaitProtected,
    /// 第一次检查的时刻
    Armed(Instant),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    due: Instant,
    fails: u32,
    /// 回退以后的那一次重试已经用掉了（成功一次、或者等过一个正常的间隔才清掉）
    retried_rollback: bool,
}

/// 什么时候检查哪个订阅（纯的：时间和随机数都由调用的人给）
#[derive(Debug, Clone)]
pub struct Schedule {
    pub timing: Timing,
    arm: Arm,
    subs: BTreeMap<String, Entry>,
    /// 上一次检查之后，下一次（不论哪个订阅）不早于这个时刻（订阅之间相隔 1–5 分钟）
    gate: Option<Instant>,
}

impl Schedule {
    pub fn new(timing: Timing) -> Schedule {
        Schedule { timing, arm: Arm::Idle, subs: BTreeMap::new(), gate: None }
    }

    /// 启动、解锁以后：从头来，等设备进入已保护状态
    pub fn restart(&mut self) {
        self.arm = Arm::WaitProtected;
        self.subs.clear();
        self.gate = None;
    }

    /// 没有配置了（锁定、紧急清除）
    pub fn idle(&mut self) {
        self.arm = Arm::Idle;
        self.subs.clear();
        self.gate = None;
    }

    /// 第一次检查的时刻（还没定时是 None）
    pub fn first_at(&self) -> Option<Instant> {
        match self.arm {
            Arm::Armed(t) => Some(t),
            _ => None,
        }
    }

    /// 某个订阅下一次该检查的时刻
    pub fn due_at(&self, id: &str) -> Option<Instant> {
        self.subs.get(id).map(|e| e.due)
    }

    /// 看一眼现在的状态。`subs`：配置里的订阅 id（没有配置是 None）；`protected`：设备处于已保护状态。
    /// 第一次进入已保护状态时定下第一次检查的时刻，那时已有的订阅都在那一刻检查；之后新加的订阅从加进来算 24 小时
    pub fn observe(&mut self, subs: Option<&[String]>, protected: bool, now: Instant, rng: &mut dyn FnMut() -> u64) {
        let Some(subs) = subs else {
            if self.arm != Arm::Idle {
                self.idle();
            }
            return;
        };
        if self.arm == Arm::Idle {
            // 有了第一份配置（首次配置）：和启动、解锁以后一样
            self.arm = Arm::WaitProtected;
        }
        if self.arm == Arm::WaitProtected && protected {
            let (lo, hi) = self.timing.first_window();
            self.arm = Arm::Armed(now + between(lo, hi, rng()));
        }
        let Arm::Armed(t0) = self.arm else { return };
        self.subs.retain(|id, _| subs.contains(id));
        for id in subs {
            if !self.subs.contains_key(id) {
                let due = if now < t0 {
                    t0
                } else {
                    let (lo, hi) = self.timing.interval_window();
                    now + between(lo, hi, rng())
                };
                self.subs.insert(id.clone(), Entry { due, fails: 0, retried_rollback: false });
            }
        }
    }

    /// 现在该检查哪个订阅：`auto` 是开着自动更新的订阅，按配置里的顺序。到点最早的那个（一样早时按配置里的顺序）；
    /// 离上一次检查还不够订阅之间的间隔时是 None
    pub fn due(&self, auto: &[String], now: Instant) -> Option<String> {
        if !matches!(self.arm, Arm::Armed(_)) || self.gate.is_some_and(|g| now < g) {
            return None;
        }
        auto.iter()
            .filter_map(|id| self.subs.get(id).map(|e| (e.due, id)))
            .filter(|(due, _)| *due <= now)
            .min_by_key(|(due, _)| *due)
            .map(|(_, id)| id.clone())
    }

    /// 检查完一个订阅：按结果定它的下一次，下一个订阅至少隔 1–5 分钟
    pub fn record(&mut self, id: &str, kind: Kind, now: Instant, rng: &mut dyn FnMut() -> u64) {
        if !matches!(self.arm, Arm::Armed(_)) {
            return;
        }
        let t = self.timing;
        let e = self.subs.entry(id.to_string()).or_insert(Entry { due: now, fails: 0, retried_rollback: false });
        let (lo, hi) = t.interval_window();
        match kind {
            Kind::Success => *e = Entry { due: now + between(lo, hi, rng()), fails: 0, retried_rollback: false },
            Kind::Failure => {
                e.due = now + t.backoff(e.fails);
                e.fails = e.fails.saturating_add(1);
            }
            Kind::RolledBack if !e.retried_rollback => {
                e.due = now + t.retry;
                e.retried_rollback = true;
            }
            Kind::RolledBack => *e = Entry { due: now + between(lo, hi, rng()), fails: 0, retried_rollback: false },
            Kind::Short => e.due = now + t.short,
        }
        let (lo, hi) = t.gap_window();
        self.gate = Some(now + between(lo, hi, rng()));
    }

    /// 下一个要醒来看的时刻（线程睡多久）：最早到点的订阅，不早于订阅之间的间隔。还没定时是 None
    pub fn next_wake(&self) -> Option<Instant> {
        let earliest = match self.arm {
            Arm::Armed(t0) => self.subs.values().map(|e| e.due).min().unwrap_or(t0),
            _ => return None,
        };
        Some(self.gate.map_or(earliest, |g| g.max(earliest)))
    }
}

/// 一次检查的结果（D89）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// 没有变化：只保存了流量、到期信息和节点名，引擎没有重启
    Unchanged,
    /// 有变化，经配置事务应用了
    Applied,
    /// 应用了，固定用的节点不在新的订阅里，群组改回自动
    Unpinned,
    /// 健康检查不过，回退了，原有节点保留
    RolledBack,
    /// 保留原有节点：拉取失败、没有可用节点、校验有错误
    Kept,
    /// 等用户确认：新出现的提示，或者明文 http 的订阅有变化
    Held,
    /// 拉取期间配置被改过（或者正有别的配置事务）：没有应用，稍后重试
    Conflict,
    /// 拉取期间锁定、紧急清除、紧急断网，或者设备离开了已保护状态：结果丢弃，稍后重试
    Aborted,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Unchanged => "unchanged",
            Outcome::Applied => "applied",
            Outcome::Unpinned => "unpinned",
            Outcome::RolledBack => "rolled_back",
            Outcome::Kept => "kept",
            Outcome::Held => "held",
            Outcome::Conflict => "conflict",
            Outcome::Aborted => "aborted",
        }
    }

    pub fn kind(self) -> Kind {
        match self {
            Outcome::Unchanged | Outcome::Applied | Outcome::Unpinned | Outcome::Held => Kind::Success,
            Outcome::Kept => Kind::Failure,
            Outcome::RolledBack => Kind::RolledBack,
            Outcome::Conflict | Outcome::Aborted => Kind::Short,
        }
    }

    /// 这次检查以后还有没有等待确认的更新（`before`：之前有没有）。等确认的那次更新，在拉取失败、被打断时还等着；
    /// 有了新的结论（没有变化、应用了、回退了）就不再等
    pub fn held_after(self, before: bool) -> bool {
        match self {
            Outcome::Held => true,
            Outcome::Kept | Outcome::Conflict | Outcome::Aborted => before,
            Outcome::Unchanged | Outcome::Applied | Outcome::Unpinned | Outcome::RolledBack => false,
        }
    }
}

/// 外来的码（privparse 的 error、配置事务的 "码: 细节"）只留开头的小写字母、数字和下划线，最多 64 个字符：
/// 进日志和视图的只是码，细节和订阅地址都不带
pub fn code_of(s: &str) -> String {
    let c: String =
        s.chars().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_').take(64).collect();
    if c.is_empty() {
        "import_failed".into()
    } else {
        c
    }
}

/// 失败的码：错误码，校验有错误时再加上那几条错误的码
fn failure_codes(e: &TxnError) -> Vec<String> {
    let mut v = vec![code_of(&e.code)];
    for i in e.issues.iter().filter(|i| i.level == crate::check::Level::Error) {
        if !v.iter().any(|c| c == i.code) {
            v.push(i.code.to_string());
        }
    }
    v
}

/// 配置事务拒绝的原因里，哪些是"稍后再试"：配置被改过、正有别的事务
fn is_conflict(code: &str) -> bool {
    matches!(code, "conflict" | "busy")
}

/// 设备不在能应用的状态（锁定、紧急状态、没有配置了、做不到只保存）：结果丢弃
fn is_aborted(code: &str) -> bool {
    matches!(code, "emergency" | "locked" | "not_initialized" | "no_config" | "not_quiet")
}

/// 有变化、经配置事务应用以后的结果（`unpinned`：固定用的节点不在了）
fn after_apply(res: &Result<(), TxnError>, unpinned: bool) -> (Outcome, Vec<String>) {
    match res {
        Ok(()) if unpinned => (Outcome::Unpinned, vec![]),
        Ok(()) => (Outcome::Applied, vec![]),
        Err(e) if is_conflict(&e.code) => (Outcome::Conflict, vec![]),
        Err(e) if is_aborted(&code_of(&e.code)) => (Outcome::Aborted, vec![code_of(&e.code)]),
        Err(e) if e.rolled_back => (Outcome::RolledBack, vec![code_of(&e.code)]),
        Err(e) => (Outcome::Kept, failure_codes(e)),
    }
}

/// 没有变化、只保存以后的结果
fn after_quiet(res: &Result<(), TxnError>) -> (Outcome, Vec<String>) {
    match res {
        Ok(()) => (Outcome::Unchanged, vec![]),
        Err(e) if is_conflict(&e.code) => (Outcome::Conflict, vec![]),
        Err(e) if is_aborted(&code_of(&e.code)) => (Outcome::Aborted, vec![code_of(&e.code)]),
        // 保存不了：配置没变，原样留着
        Err(e) => (Outcome::Kept, failure_codes(e)),
    }
}

/// 拉取的结果（还没应用时）按判断定下的结果：拉取失败、算不出新配置是保留，等确认带着原因
fn before_apply(planned: &Result<Verdict, TxnError>) -> Option<(Outcome, Vec<String>)> {
    match planned {
        Err(e) => Some((Outcome::Kept, failure_codes(e))),
        Ok(Verdict::Held(codes)) => Some((Outcome::Held, codes.clone())),
        Ok(_) => None,
    }
}

/// 日志里的那一行（格式固定，见文件开头）
pub fn log_line(id: &str, outcome: Outcome, codes: &[String], preview: Option<&ImportPreview>) -> String {
    let why = if codes.is_empty() { String::new() } else { format!("（{}）", codes.join("，")) };
    let counts = preview
        .map(|p| {
            format!(
                "新增 {} 个、移除 {} 个、地址变更 {} 个、保留 {} 个节点",
                p.added.len(),
                p.removed.len(),
                p.readdressed.len(),
                p.unchanged
            )
        })
        .unwrap_or_default();
    let text = match outcome {
        Outcome::Unchanged => "节点无变化，已保存流量、到期信息和节点名，引擎未重启".to_string(),
        Outcome::Applied => format!("已经配置事务应用：{counts}"),
        Outcome::Unpinned => format!("已经配置事务应用：{counts}；固定的节点已从订阅中移除，群组改为自动选择"),
        Outcome::RolledBack => format!("应用变更后线路检查未通过，已回退{why}，原有节点保留"),
        Outcome::Kept => format!("原有节点保留{why}"),
        Outcome::Held if codes.iter().any(|c| c == "subscription_plain_http") => {
            format!("订阅地址为明文 http，变更等待用户确认{why}，原有节点保留")
        }
        Outcome::Held => format!("出现该订阅此前没有的提示{why}，变更等待用户确认，原有节点保留"),
        Outcome::Conflict => "拉取期间配置已被修改，本次未应用，稍后重试".to_string(),
        Outcome::Aborted => format!("拉取期间设备状态已变化{why}，结果已丢弃，稍后重试"),
    };
    format!("{LOG_PREFIX}（{id}）：{}：{text}", outcome.name())
}

/// `privd ctl subscription-check` 的回复里一个订阅的结果
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub id: String,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<String>,
    /// 这次拉到的和现在的差异（拉取失败、被中止时没有）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<ImportPreview>,
}

/// 视图里一个订阅上次检查的情况（节点页显示，只在内存里）
#[derive(Debug, Clone, Serialize)]
pub struct CheckView {
    /// 多少秒以前（单调时钟）
    pub ago_secs: u64,
    pub outcome: Outcome,
    /// 失败、等确认的原因（码）
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<String>,
    /// 有更新等待确认：用户点开后走手动更新的预览和确认
    pub held: bool,
}

#[derive(Debug, Clone)]
struct Checked {
    at: Instant,
    outcome: Outcome,
    codes: Vec<String>,
    held: bool,
}

/// privd 里定时更新的状态：时间表和每个订阅上次检查的结果（只在内存里）
pub struct State {
    pub sched: Schedule,
    checked: BTreeMap<String, Checked>,
}

impl State {
    pub fn new(timing: Timing) -> State {
        State { sched: Schedule::new(timing), checked: BTreeMap::new() }
    }
}

fn rng() -> u64 {
    let mut b = [0u8; 8];
    crate::rand_bytes(&mut b);
    u64::from_le_bytes(b)
}

impl Daemon {
    fn sub_state(&self) -> MutexGuard<'_, State> {
        self.sub.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 现在能不能检查（D89 的条件，解锁另外看）：不能时是原因
    fn sub_blocked(g: &Inner) -> Option<TxnError> {
        if g.model.is_none() {
            Some(TxnError::new("no_config"))
        } else if g.emergency {
            Some(TxnError::new("emergency"))
        } else if g.txn || g.boot.is_some() {
            Some(TxnError::new("busy"))
        } else if g.status.locked {
            Some(TxnError::new("lockdown_on"))
        } else if g.status.state != DaemonState::Protected {
            Some(TxnError::new("not_protected"))
        } else {
            None
        }
    }

    /// 锁定、紧急清除、紧急断网时调用（在改了状态的那把锁里，或者之后）：正在进行的拉取中止，结果作废
    pub(super) fn abort_sub_fetch(&self, g: &mut Inner, why: &str) {
        g.sub_epoch += 1;
        if g.sub_fetching {
            self.sub_abort.store(true, Ordering::SeqCst);
            log(format!("订阅更新：正在进行的拉取已中止（{why}）"));
        }
    }

    /// 启动、解锁以后（载入了配置）：时间表从头来，上次检查的结果清空
    pub(super) fn sub_restart(&self) {
        let mut s = self.sub_state();
        s.sched.restart();
        s.checked.clear();
    }

    /// 锁定、紧急清除（卸下了配置）
    pub(super) fn sub_idle(&self) {
        let mut s = self.sub_state();
        s.sched.idle();
        s.checked.clear();
    }

    /// 用户经手动更新的预览确认、应用了：这个订阅不再有等待确认的更新（D89），记成一次检查
    pub(super) fn sub_confirmed(&self, id: &str, p: &ImportPreview) {
        let outcome = match (p.changed, p.unpinned) {
            (false, _) => Outcome::Unchanged,
            (true, true) => Outcome::Unpinned,
            (true, false) => Outcome::Applied,
        };
        let now = Instant::now();
        let mut s = self.sub_state();
        s.checked.insert(id.to_string(), Checked { at: now, outcome, codes: vec![], held: false });
        s.sched.record(id, Kind::Success, now, &mut rng);
    }

    /// 视图里每个订阅上次检查的情况
    pub(super) fn sub_views(&self) -> BTreeMap<String, CheckView> {
        let s = self.sub_state();
        s.checked
            .iter()
            .filter(|(id, _)| id.as_str() != ECH_ID)
            .map(|(id, c)| {
                let v = CheckView {
                    ago_secs: c.at.elapsed().as_secs(),
                    outcome: c.outcome,
                    codes: c.codes.clone(),
                    held: c.held,
                };
                (id.clone(), v)
            })
            .collect()
    }

    /// 检查一个订阅（定时的和 `privd ctl subscription-check` 都经这里，规则一样）。条件不满足时是 Err（顺延，什么都不记）；
    /// 拉取了就有结果，记进日志、视图和时间表
    fn sub_check_one(&self, id: &str) -> Result<Report, TxnError> {
        let _one = self.sub_pass.lock().unwrap_or_else(|e| e.into_inner());
        self.require_unlocked()?;
        // 条件和"正在拉取"的登记在同一把锁里：锁定、紧急清除、紧急断网要么在这之前改了状态（这里看得到），
        // 要么在这之后（abort_sub_fetch 看得到正在拉取）
        let (base, epoch) = {
            let mut g = self.lock();
            if let Some(e) = Self::sub_blocked(&g) {
                return Err(e);
            }
            let base = g.model.clone().expect("sub_blocked 查过");
            if !base.subscriptions.iter().any(|s| s.id == id) {
                return Err(TxnError::new("no_such_subscription"));
            }
            g.sub_fetching = true;
            self.sub_abort.store(false, Ordering::SeqCst);
            (base, g.sub_epoch)
        };
        let sub = base.subscriptions.iter().find(|s| s.id == id).cloned().expect("上面查过");
        let fetched = self.sub_fetch(&base, &sub.url);
        let blocked = {
            let mut g = self.lock();
            g.sub_fetching = false;
            if g.sub_epoch != epoch {
                Some(None)
            } else {
                Self::sub_blocked(&g).map(|e| Some(e.code))
            }
        };
        self.sub_abort.store(false, Ordering::SeqCst);
        let (outcome, codes, preview) = match blocked {
            // 拉取期间锁定、紧急清除、紧急断网，或者设备离开了已保护状态：结果丢弃
            Some(why) => (Outcome::Aborted, why.map(|c| vec![c]).unwrap_or_default(), None),
            None => self.sub_decide(id, &sub.url, base, fetched),
        };
        let line = log_line(id, outcome, &codes, preview.as_ref());
        log(&line);
        let now = Instant::now();
        {
            let mut s = self.sub_state();
            let held = outcome.held_after(s.checked.get(id).is_some_and(|c| c.held));
            s.checked.insert(id.to_string(), Checked { at: now, outcome, codes: codes.clone(), held });
            s.sched.record(id, outcome.kind(), now, &mut rng);
        }
        Ok(Report { id: id.to_string(), outcome, codes, preview })
    }

    /// 和手动更新同一条路径：privparse 在沙箱里经系统线路拉取。中止标志由锁定、紧急清除、紧急断网设
    fn sub_fetch(&self, base: &crate::model::Model, url: &str) -> Result<crate::parse::ImportResult, TxnError> {
        let req = self.import_request(base, url);
        self.run_privparse(&req, Instant::now() + import::PARSE_TIMEOUT, Some(&self.sub_abort))
    }

    /// 拉到了：算出新配置，按 D89 的规则决定怎么处理、做完
    fn sub_decide(
        &self,
        id: &str,
        url: &str,
        base: crate::model::Model,
        fetched: Result<crate::parse::ImportResult, TxnError>,
    ) -> (Outcome, Vec<String>, Option<ImportPreview>) {
        let plan = fetched.and_then(|r| import::plan_update_now(&base, id, r));
        let planned = plan.as_ref().map(|p| {
            let same = import::engine_same(&base, &p.new, &self.options());
            import::verdict(p, same, url.starts_with("http://"))
        });
        let planned = planned.map_err(|e| e.clone());
        if let Some((o, c)) = before_apply(&planned) {
            return (o, c, plan.ok().map(|p| p.preview));
        }
        let plan = plan.expect("before_apply 处理了 Err");
        let (o, c) = match planned {
            Ok(Verdict::Unchanged) => after_quiet(&self.apply_txn(plan.new, Expect::Quiet(Box::new(base)))),
            _ => after_apply(&self.apply_unchanged(plan.new, base), plan.preview.unpinned),
        };
        (o, c, Some(plan.preview))
    }

    /// `privd ctl subscription-check [id]`（只有 root）：立即按同样的规则检查一次。给了 id 就检查它（关着自动更新也检查，
    /// 这是管理员明确要的），不给就依次检查所有开着自动更新的订阅（之间不等 1–5 分钟）。条件不满足时是 Err（码）
    pub fn subscription_check(&self, id: Option<&str>) -> Result<Vec<Report>, TxnError> {
        let m = self.current_model()?;
        let ids: Vec<String> = match id {
            Some(id) if m.subscriptions.iter().any(|s| s.id == id) => vec![id.to_string()],
            // ECH 配置的刷新（D117）：`privd ctl subscription-check ~ech`
            Some(ECH_ID) if !ech_names(&m).is_empty() => vec![ECH_ID.to_string()],
            Some(_) => return Err(TxnError::new("no_such_subscription")),
            None => {
                let mut v: Vec<String> =
                    m.subscriptions.iter().filter(|s| s.auto_update).map(|s| s.id.clone()).collect();
                if !ech_names(&m).is_empty() {
                    v.push(ECH_ID.to_string());
                }
                v
            }
        };
        ids.iter().map(|id| if id == ECH_ID { self.ech_refresh() } else { self.sub_check_one(id) }).collect()
    }

    /// ECH 配置的刷新（D117）：经系统线路查所有开着 ECH 的节点的配置。查不到的保留原来的；配置变了经配置事务应用，
    /// 不等确认（ECH 配置本来就由 CDN 定期更换，不带来新的提示）。条件、中止和订阅的定时更新一样
    fn ech_refresh(&self) -> Result<Report, TxnError> {
        let _one = self.sub_pass.lock().unwrap_or_else(|e| e.into_inner());
        self.require_unlocked()?;
        let (base, epoch) = {
            let mut g = self.lock();
            if let Some(e) = Self::sub_blocked(&g) {
                return Err(e);
            }
            g.sub_fetching = true;
            self.sub_abort.store(false, Ordering::SeqCst);
            (g.model.clone().expect("sub_blocked 查过"), g.sub_epoch)
        };
        let names = ech_names(&base);
        let req = crate::parse::ImportRequest { ech_lookup: names.clone(), ..self.import_request(&base, "") };
        let fetched = self.run_privparse(&req, Instant::now() + import::PARSE_TIMEOUT, Some(&self.sub_abort));
        let blocked = {
            let mut g = self.lock();
            g.sub_fetching = false;
            if g.sub_epoch != epoch {
                Some(None)
            } else {
                Self::sub_blocked(&g).map(|e| Some(e.code))
            }
        };
        self.sub_abort.store(false, Ordering::SeqCst);
        let (mut found, mut changed) = (0, 0);
        let (outcome, codes) = match (blocked, fetched) {
            (Some(why), _) => (Outcome::Aborted, why.map(|c| vec![c]).unwrap_or_default()),
            (None, Err(e)) => (Outcome::Kept, failure_codes(&e)),
            (None, Ok(r)) if !r.ok => (Outcome::Kept, vec![code_of(r.error.as_deref().unwrap_or("import_failed"))]),
            (None, Ok(r)) => {
                let (new, f, c) = ech_refreshed(&base, &r.ech);
                (found, changed) = (f, c);
                if f == 0 {
                    (Outcome::Kept, vec!["ech_config_unavailable".to_string()])
                } else if c == 0 {
                    (Outcome::Unchanged, vec![])
                } else {
                    after_apply(&self.apply_unchanged(new, base), false)
                }
            }
        };
        let mut line = format!(
            "{ECH_LOG_PREFIX}：{}：查了 {} 个名字，查到 {found} 个，{changed} 个节点换了配置",
            outcome.name(),
            names.len()
        );
        if !codes.is_empty() {
            line += &format!("（{}）", codes.join("、"));
        }
        log(&line);
        let now = Instant::now();
        {
            let mut s = self.sub_state();
            s.checked.insert(ECH_ID.to_string(), Checked { at: now, outcome, codes: codes.clone(), held: false });
            s.sched.record(ECH_ID, outcome.kind(), now, &mut rng);
        }
        Ok(Report { id: ECH_ID.to_string(), outcome, codes, preview: None })
    }

    /// 后台线程：按时间表检查（见文件开头）
    pub(super) fn sub_update_loop(self: std::sync::Arc<Self>) {
        loop {
            let now = Instant::now();
            let wait = self.sub_state().sched.next_wake().filter(|t| *t > now).map_or(TICK, |t| t - now).min(TICK);
            {
                let g = self.lock();
                let _ = self.cv.wait_timeout(g, wait);
            }
            self.sub_tick();
        }
    }

    /// 线程醒来一次：看状态，到点的订阅（一次一个）检查
    fn sub_tick(&self) {
        let (subs, auto, protected, ready) = {
            let g = self.lock();
            // 有开着 ECH 的节点时，ECH 配置的刷新（D117）和订阅排在同一张时间表里
            let ech = g.model.as_ref().is_some_and(|m| !ech_names(m).is_empty());
            let subs: Option<Vec<String>> = g.model.as_ref().map(|m| {
                let mut v: Vec<String> = m.subscriptions.iter().map(|s| s.id.clone()).collect();
                v.extend(ech.then(|| ECH_ID.to_string()));
                v
            });
            let mut auto: Vec<String> = g
                .model
                .as_ref()
                .map(|m| m.subscriptions.iter().filter(|s| s.auto_update).map(|s| s.id.clone()).collect())
                .unwrap_or_default();
            auto.extend(ech.then(|| ECH_ID.to_string()));
            (subs, auto, g.status.state == DaemonState::Protected, Self::sub_blocked(&g).is_none())
        };
        let due = {
            let mut s = self.sub_state();
            s.sched.observe(subs.as_deref(), protected, Instant::now(), &mut rng);
            if let Some(ids) = &subs {
                s.checked.retain(|id, _| ids.contains(id));
            }
            if ready {
                s.sched.due(&auto, Instant::now())
            } else {
                None
            }
        };
        // 条件在这期间变了（例如锁定了）：sub_check_one 返回 Err，什么都不记，下一次再看（顺延）
        match due.as_deref() {
            Some(ECH_ID) => {
                let _ = self.ech_refresh();
            }
            Some(id) => {
                let _ = self.sub_check_one(id);
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: Duration = Duration::from_secs(3600);
    const MIN: Duration = Duration::from_secs(60);

    /// 随机数：固定的几个值轮着给（含两头 0 和 u64::MAX）
    fn seq(v: &[u64]) -> impl FnMut() -> u64 + '_ {
        let mut i = 0;
        move || {
            let x = v[i % v.len()];
            i += 1;
            x
        }
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// D117：刷新只换引擎能用、和存着的不一样的配置；查不到的名字保留原来的；名字去重
    #[test]
    fn ech_refresh_replaces_only_usable_changed_configs() {
        use crate::model::{Ech, Node, Protocol, Tls, Transport};
        use crate::parse::EchFound;
        let real = crate::ech::tests::REAL.to_string();
        let other = crate::ech::normalize(&crate::ech::tests::good("other.example"));
        let node = |id: &str, sni: &str, q: Option<&str>| Node {
            id: id.into(),
            name: id.into(),
            addresses: vec!["104.16.1.1".parse().unwrap()],
            host: None,
            port: 443,
            protocol: Protocol::Trojan {
                password: "pw".into(),
                tls: Tls {
                    cert_sha256: vec![],
                    verify_names: vec![],
                    server_name: sni.into(),
                    alpn: vec![],
                    fingerprint: "chrome".into(),
                    insecure: false,
                    certificate: None,
                    ech: Some(Ech { config: real.clone(), query_name: q.map(Into::into) }),
                },
                transport: Transport::Tcp,
            },
            operator: None,
            exit_ipv6: false,
            renamed: false,
        };
        let mut m = crate::model::Model::skeleton(vec!["eth0".into()]);
        m.nodes = vec![
            node("a", "A.cdn.test", None),
            node("b", "a.cdn.test.", None),
            node("c", "x.cdn.test", Some("q.cdn.test")),
            node("d", "d.cdn.test", None),
        ];
        assert_eq!(ech_names(&m), ["a.cdn.test", "q.cdn.test", "d.cdn.test"]);
        let found = |name: &str, c: Option<&str>| EchFound { name: name.into(), config: c.map(Into::into) };
        let (new, f, c) = ech_refreshed(
            &m,
            &[found("a.cdn.test", Some(&other)), found("q.cdn.test", None), found("d.cdn.test", Some("AAA="))],
        );
        assert_eq!((f, c), (1, 2));
        let cfg = |id: &str| new.node(id).unwrap().protocol.tls().unwrap().ech.clone().unwrap().config;
        assert_eq!([cfg("a"), cfg("b"), cfg("c"), cfg("d")], [other.clone(), other, real.clone(), real.clone()]);
        let (_, f, c) = ech_refreshed(&m, &[found("a.cdn.test", Some(&real))]);
        assert_eq!((f, c), (1, 0));
    }

    #[test]
    fn production_timing_is_d89() {
        let t = Timing::default();
        assert_eq!(t.first_window(), (2 * H, 3 * H));
        assert_eq!(t.interval_window(), (23 * H, 25 * H));
        assert_eq!(t.gap_window(), (MIN, 5 * MIN));
        assert_eq!(t.short, 5 * MIN);
        let backoff: Vec<Duration> = (0..7).map(|n| t.backoff(n)).collect();
        assert_eq!(backoff, [30 * MIN, H, 2 * H, 4 * H, 6 * H, 6 * H, 6 * H], "30 分钟、1、2、4 小时，最长 6 小时");
        assert_eq!(t.backoff(u32::MAX), 6 * H);
    }

    #[test]
    fn between_stays_in_the_window() {
        for r in [0, 1, 7, 1 << 40, u64::MAX - 1, u64::MAX] {
            let d = between(2 * H, 3 * H, r);
            assert!(d >= 2 * H && d <= 3 * H, "{r}: {d:?}");
        }
        assert_eq!(between(2 * H, 3 * H, 0), 2 * H);
        assert_eq!(between(2 * H, 3 * H, 3_600_000), 3 * H, "毫秒粒度，上界取得到");
        assert_eq!(between(H, H, 12345), H);
    }

    #[test]
    fn first_check_is_two_to_three_hours_after_protected() {
        let t0 = Instant::now();
        for r in [0, 1_800_000, u64::MAX] {
            let mut s = Schedule::new(Timing::default());
            s.restart();
            let subs = ids(&["sub-1"]);
            // 还没进入已保护状态：不定时，什么都不检查
            s.observe(Some(&subs), false, t0, &mut seq(&[r]));
            assert_eq!(s.first_at(), None);
            assert_eq!(s.due(&subs, t0 + 10 * H), None);
            // 一小时以后才进入已保护状态：从那时算
            let p = t0 + H;
            s.observe(Some(&subs), true, p, &mut seq(&[r]));
            let first = s.first_at().unwrap();
            assert!(first >= p + 2 * H && first <= p + 3 * H, "{r}: {:?}", first - p);
            assert_eq!(s.due_at("sub-1"), Some(first));
            assert_eq!(s.due(&subs, first - Duration::from_millis(1)), None);
            assert_eq!(s.due(&subs, first), Some("sub-1".into()));
            // 再看到已保护状态（线路断了又通了）不重新定时
            s.observe(Some(&subs), true, p + H, &mut seq(&[0]));
            assert_eq!(s.first_at(), Some(first));
        }
    }

    #[test]
    fn restart_or_unlock_starts_over_and_lock_stops() {
        let t0 = Instant::now();
        let subs = ids(&["sub-1"]);
        let mut s = Schedule::new(Timing::default());
        s.restart();
        s.observe(Some(&subs), true, t0, &mut seq(&[0]));
        assert_eq!(s.first_at(), Some(t0 + 2 * H));
        // 锁定：没有配置
        s.observe(None, false, t0 + H, &mut seq(&[0]));
        assert_eq!((s.first_at(), s.next_wake()), (None, None));
        // 解锁：从头来，从再次进入已保护状态算
        s.restart();
        s.observe(Some(&subs), true, t0 + 5 * H, &mut seq(&[0]));
        assert_eq!(s.first_at(), Some(t0 + 7 * H));
        // 首次配置（没有启动、解锁）：有了配置就等已保护状态
        let mut s = Schedule::new(Timing::default());
        s.observe(Some(&subs), false, t0, &mut seq(&[0]));
        s.observe(Some(&subs), true, t0 + MIN, &mut seq(&[0]));
        assert_eq!(s.first_at(), Some(t0 + MIN + 2 * H));
    }

    #[test]
    fn success_schedules_24h_plus_or_minus_one_hour() {
        let t0 = Instant::now();
        let subs = ids(&["sub-1"]);
        for (r, want) in [(0u64, Some(23 * H)), (3_600_000, Some(24 * H)), (7_200_000, Some(25 * H)), (u64::MAX, None)]
        {
            let mut s = Schedule::new(Timing::default());
            s.restart();
            s.observe(Some(&subs), true, t0, &mut seq(&[0]));
            let at = s.first_at().unwrap();
            s.record("sub-1", Kind::Success, at, &mut seq(&[r, 0]));
            let next = s.due_at("sub-1").unwrap() - at;
            assert!(next >= 23 * H && next <= 25 * H, "{r}: {next:?}");
            if let Some(w) = want {
                assert_eq!(next, w);
            }
        }
    }

    #[test]
    fn failures_back_off_and_one_success_resets() {
        let t0 = Instant::now();
        let subs = ids(&["sub-1"]);
        let mut s = Schedule::new(Timing::default());
        s.restart();
        s.observe(Some(&subs), true, t0, &mut seq(&[0]));
        let mut now = s.first_at().unwrap();
        let mut waits = vec![];
        for _ in 0..6 {
            s.record("sub-1", Kind::Failure, now, &mut seq(&[0]));
            let due = s.due_at("sub-1").unwrap();
            waits.push(due - now);
            now = due;
        }
        assert_eq!(waits, [30 * MIN, H, 2 * H, 4 * H, 6 * H, 6 * H]);
        // 配置被改过、被中止：稍后重试，不算失败（退避不动）
        s.record("sub-1", Kind::Short, now, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 5 * MIN);
        now += 5 * MIN;
        s.record("sub-1", Kind::Failure, now, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 6 * H);
        // 成功一次：回到 24 小时，之后再失败从 30 分钟算
        now += 6 * H;
        s.record("sub-1", Kind::Success, now, &mut seq(&[3_600_000]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 24 * H);
        now += 24 * H;
        s.record("sub-1", Kind::Failure, now, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 30 * MIN);
    }

    /// 应用以后线路检查不过（回退）：30 分钟后再试一次；又回退了就等下一个 24 小时前后，从头算。所以每天最多两次应用、
    /// 四次引擎重启（应用、回退各一次）。中间拉取失败、被打断都不重置这一次重试；成功一次就重置
    #[test]
    fn a_rollback_is_retried_once_then_waits_for_the_next_day() {
        let t0 = Instant::now();
        let subs = ids(&["sub-1"]);
        let mut s = Schedule::new(Timing::default());
        s.restart();
        s.observe(Some(&subs), true, t0, &mut seq(&[0]));
        let mut now = s.first_at().unwrap();
        let mut attempts = vec![];
        // 三天里每次都回退
        while now < t0 + 3 * 24 * H {
            attempts.push(now);
            s.record("sub-1", Kind::RolledBack, now, &mut seq(&[3_600_000, 0]));
            now = s.due_at("sub-1").unwrap();
        }
        let gaps: Vec<Duration> = attempts.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(gaps[..5], [30 * MIN, 24 * H, 30 * MIN, 24 * H, 30 * MIN]);
        for day in 0..3u32 {
            let start = attempts[0] + 24 * H * day + 30 * MIN * day;
            let n = attempts.iter().filter(|a| **a >= start && **a < start + 24 * H).count();
            assert!(n <= 2, "一天里最多两次应用（四次引擎重启）：第 {day} 天 {n} 次");
        }
        // 回退，再试那一次之前拉取失败、配置被改过：不算，那一次重试还在；之后又回退才等一天
        let mut s = Schedule::new(Timing::default());
        s.restart();
        s.observe(Some(&subs), true, t0, &mut seq(&[0]));
        let mut now = s.first_at().unwrap();
        s.record("sub-1", Kind::RolledBack, now, &mut seq(&[0]));
        now += 30 * MIN;
        s.record("sub-1", Kind::Failure, now, &mut seq(&[0]));
        now = s.due_at("sub-1").unwrap();
        s.record("sub-1", Kind::Short, now, &mut seq(&[0]));
        now = s.due_at("sub-1").unwrap();
        s.record("sub-1", Kind::RolledBack, now, &mut seq(&[3_600_000, 0]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 24 * H);
        // 成功一次：重置，之后回退又有一次 30 分钟后的重试
        now += 24 * H;
        s.record("sub-1", Kind::RolledBack, now, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 30 * MIN);
        now += 30 * MIN;
        s.record("sub-1", Kind::Success, now, &mut seq(&[3_600_000, 0]));
        now += 24 * H;
        s.record("sub-1", Kind::RolledBack, now, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-1").unwrap() - now, 30 * MIN);
    }

    #[test]
    fn subscriptions_are_checked_one_after_another_one_to_five_minutes_apart() {
        let t0 = Instant::now();
        let subs = ids(&["sub-1", "sub-2", "sub-3"]);
        for gap in [0u64, 120_000, u64::MAX] {
            let mut s = Schedule::new(Timing::default());
            s.restart();
            s.observe(Some(&subs), true, t0, &mut seq(&[0]));
            let first = s.first_at().unwrap();
            // 三个都在同一刻到点：按配置里的顺序一个一个来
            let mut now = first;
            let mut order = vec![];
            let mut gaps = vec![];
            while let Some(id) = s.due(&subs, now) {
                order.push(id.clone());
                s.record(&id, Kind::Success, now, &mut seq(&[0, gap]));
                // 刚检查完：别的订阅也到点了，也要等
                assert_eq!(s.due(&subs, now), None);
                let next = s.next_wake().unwrap();
                if order.len() < 3 {
                    gaps.push(next - now);
                    assert_eq!(s.due(&subs, next - Duration::from_millis(1)), None);
                }
                now = next;
                if order.len() == 3 {
                    break;
                }
            }
            assert_eq!(order, subs);
            for g in &gaps {
                assert!(*g >= MIN && *g <= 5 * MIN, "{gap}: {g:?}");
            }
            if gap == 0 {
                assert_eq!(gaps, [MIN, MIN]);
            }
        }
    }

    #[test]
    fn auto_off_and_removed_subscriptions_are_not_checked() {
        let t0 = Instant::now();
        let all = ids(&["sub-1", "sub-2"]);
        let mut s = Schedule::new(Timing::default());
        s.restart();
        s.observe(Some(&all), true, t0, &mut seq(&[0]));
        let first = s.first_at().unwrap();
        // sub-1 关了自动更新
        assert_eq!(s.due(&ids(&["sub-2"]), first), Some("sub-2".into()));
        assert_eq!(s.due(&[], first + 100 * H), None);
        // 删掉了 sub-2：它的时间也去掉
        s.observe(Some(&ids(&["sub-1"])), true, first, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-2"), None);
        // 第一次检查以后才导入的订阅：从导入起 24 小时前后，不马上检查
        let later = first + 3 * H;
        s.observe(Some(&ids(&["sub-1", "sub-9"])), true, later, &mut seq(&[0]));
        let d = s.due_at("sub-9").unwrap() - later;
        assert!(d >= 23 * H && d <= 25 * H, "{d:?}");
        // 第一次检查之前导入的：和别的一起在第一次检查时
        let mut s = Schedule::new(Timing::default());
        s.restart();
        s.observe(Some(&all), true, t0, &mut seq(&[0]));
        s.observe(Some(&ids(&["sub-1", "sub-2", "sub-3"])), true, t0 + H, &mut seq(&[0]));
        assert_eq!(s.due_at("sub-3"), s.first_at());
    }

    #[test]
    fn shortened_timing_keeps_the_shape() {
        let t = Timing {
            first: Duration::from_millis(4000),
            interval: Duration::from_millis(24_000),
            retry: Duration::from_millis(1000),
            gap: Duration::from_millis(200),
            short: Duration::from_millis(1500),
        };
        assert_eq!(t.first_window(), (Duration::from_millis(4000), Duration::from_millis(6000)));
        assert_eq!(t.interval_window(), (Duration::from_millis(23_000), Duration::from_millis(25_000)));
        assert_eq!(t.gap_window(), (Duration::from_millis(200), Duration::from_millis(1000)));
        assert_eq!(t.backoff(0), Duration::from_millis(1000));
        assert_eq!(t.backoff(9), Duration::from_millis(12_000));
    }

    fn err(code: &str, rolled_back: bool) -> Result<(), TxnError> {
        Err(TxnError { code: code.into(), rolled_back, ..Default::default() })
    }

    #[test]
    fn outcomes_are_classified() {
        assert_eq!(after_apply(&Ok(()), false), (Outcome::Applied, vec![]));
        assert_eq!(after_apply(&Ok(()), true), (Outcome::Unpinned, vec![]));
        assert_eq!(after_apply(&err("conflict", false), false), (Outcome::Conflict, vec![]));
        assert_eq!(after_apply(&err("busy", false), false).0, Outcome::Conflict);
        assert_eq!(
            after_apply(&err("health_check_failed: sub-1-c：回显地址返回 502", true), false),
            (Outcome::RolledBack, vec!["health_check_failed".to_string()])
        );
        assert_eq!(after_apply(&err("emergency", false), false).0, Outcome::Aborted);
        assert_eq!(after_apply(&err("locked", false), false).0, Outcome::Aborted);
        assert_eq!(after_apply(&err("config_check_failed: x", false), false).1, ["config_check_failed"]);
        assert_eq!(after_apply(&err("config_check_failed: x", false), false).0, Outcome::Kept);
        assert_eq!(after_quiet(&Ok(())), (Outcome::Unchanged, vec![]));
        assert_eq!(after_quiet(&err("conflict", false)).0, Outcome::Conflict);
        assert_eq!(after_quiet(&err("not_quiet", false)).0, Outcome::Aborted, "做不到只保存：绝不重启引擎，稍后再试");
        assert_eq!(after_quiet(&err("save_failed", true)), (Outcome::Kept, vec!["save_failed".to_string()]));
        // 拉取失败、没有可用节点、校验有错误：保留原有节点，带着码；等确认带着提示的码
        let fetch = Err(TxnError::new("fetch_failed: http 500 https://sub.example/secret-token"));
        assert_eq!(before_apply(&fetch), Some((Outcome::Kept, vec!["fetch_failed".to_string()])));
        let invalid = Err(TxnError {
            code: "invalid_model".into(),
            issues: vec![
                crate::check::Issue::new(crate::check::Level::Error, "ts_exit_node_missing", "c", "n"),
                crate::check::Issue::new(crate::check::Level::Warning, "tls_insecure", "n", ""),
            ],
            ..Default::default()
        });
        assert_eq!(before_apply(&invalid).unwrap().1, ["invalid_model", "ts_exit_node_missing"]);
        assert_eq!(
            before_apply(&Ok(Verdict::Held(vec!["tls_insecure".into()]))),
            Some((Outcome::Held, vec!["tls_insecure".to_string()]))
        );
        assert_eq!(before_apply(&Ok(Verdict::Unchanged)), None);
        assert_eq!(before_apply(&Ok(Verdict::Apply)), None);
        // 时间：成功、失败、稍后
        assert_eq!(Outcome::Held.kind(), Kind::Success);
        assert_eq!(Outcome::RolledBack.kind(), Kind::RolledBack);
        assert_eq!(Outcome::Kept.kind(), Kind::Failure);
        assert_eq!(Outcome::Conflict.kind(), Kind::Short);
        assert_eq!(Outcome::Aborted.kind(), Kind::Short);
        // 等待确认：拉取失败、被打断时还等着；有了新结论就了结
        assert!(Outcome::Held.held_after(false));
        assert!(Outcome::Kept.held_after(true) && Outcome::Aborted.held_after(true));
        assert!(!Outcome::Unchanged.held_after(true) && !Outcome::Applied.held_after(true));
    }

    #[test]
    fn untrusted_codes_are_cut_to_the_code() {
        assert_eq!(code_of("fetch_failed: https://sub.example/api?token=s3cret"), "fetch_failed");
        assert_eq!(code_of("http_status:404"), "http_status");
        assert_eq!(code_of("Evil\nline"), "import_failed");
        assert_eq!(code_of(&"a".repeat(500)).len(), 64);
        assert_eq!(code_of(""), "import_failed");
    }

    #[test]
    fn log_lines_have_a_fixed_format_and_no_address() {
        let l = log_line("sub-1", Outcome::Unchanged, &[], None);
        assert!(l.starts_with("订阅自动更新（sub-1）：unchanged："), "{l}");
        let l = log_line("sub-2", Outcome::Held, &["subscription_plain_http".into()], None);
        assert!(l.starts_with("订阅自动更新（sub-2）：held：订阅地址为明文 http"), "{l}");
        let l = log_line("sub-2", Outcome::Kept, &["fetch_failed".into()], None);
        assert_eq!(l, "订阅自动更新（sub-2）：kept：原有节点保留（fetch_failed）");
        for o in [
            Outcome::Unchanged,
            Outcome::Applied,
            Outcome::Unpinned,
            Outcome::RolledBack,
            Outcome::Kept,
            Outcome::Held,
            Outcome::Conflict,
            Outcome::Aborted,
        ] {
            let l = log_line("sub-1", o, &[], Some(&ImportPreview::default()));
            assert!(l.starts_with(&format!("{LOG_PREFIX}（sub-1）：{}：", o.name())), "{l}");
            assert!(!l.contains("不是") && !l.contains('\n'), "{l}");
            assert_eq!(serde_json::to_value(o).unwrap(), o.name());
        }
    }
}
