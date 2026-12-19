//! 设备的时钟（DESIGN.md §6.6、D85）。
//!
//! - **下限**：启动时时钟早于 max(构建时间, 最近一次保存的时间) 就调到它。保存的时间在 `--time-file`
//!   （固件里是 /etc/mask/time，只有 root 能读写，在加密配置之外，固件升级保留，紧急清除也保留：它不是用户的数据，
//!   只是时钟的下限）；只在时钟经隧道对过、或者按浏览器校准过以后才写，每 10 分钟一次，关机（SIGTERM）时再写一次。
//!   超过"构建时间 + 10 年"的保存值算损坏、不用。文件里分开记"最近一次保存的"和"最近一次经隧道对上时保存的"
//!   （crate::time::Saved）：核对经隧道样本的下限只用后者，按浏览器校准过的时间只当开机的起点
//! - **经隧道对时**：开机（或解锁）以后引擎第一次核对通过时对一次，之后每 12 小时一次；失败按退避重试。
//!   privparse 经系统线路问几个大网站的 Date 头（parse/time.rs），这里按多数规则（crate::time::quorum）决定采不采用；
//!   相差 2 秒以上才调时钟（clock_settime），有 RTC 的写进 RTC。往回调也一样要多数一致（D63：错的未来时间不能把设备锁死）。
//!   锁着、没有系统线路、线路不通时不发任何请求。
//! - **按浏览器校准**：开机以来还没经隧道对上时，管理员的浏览器可以把它的时间给 privd（set_time）。
//!   这是没有网络时唯一的出路：对时间敏感的第一跳（例如 Shadowsocks 2022）在时钟错了时连不上，隧道起不来就没法经隧道对时。
//! - **别人改了时钟**（不是 privd 调的，例如有人运行了 date）：按"现在减单调时钟"看得出来，状态回到未校准，
//!   不再保存，接着重新对时。
//!
//! privd 自己所有的超时、会话、限速、线路检查都用单调时钟（Instant），时钟往前往后调都不受影响
//! （privd/tests/monotonic.rs 检查源码里没有别处读墙上的时钟）。
//!
//! 测试构建（特性 `test-clock`）：模拟环境和宿主机共用一个时钟，绝不能真的去调它。这时"现在"是真实时间加上
//! run 目录里 test-clock-offset 文件写的偏移（毫秒，测试改它），调时钟就是改这个偏移，也从不写 RTC；
//! 交给 privparse 的"现在"同样带着偏移，证书按它核对。固件里没有这个特性（firmware/build.sh 用 build-info 检查）。

use super::{log, Daemon, TxnError};
use crate::parse::time::{TimeRequest, TimeResult, TimeSample};
use crate::time::{self as t, Verdict};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// 多久保存一次时间
const SAVE_EVERY: Duration = Duration::from_secs(600);
/// "现在减单调时钟"变了这么多，就是别人改了时钟
const JUMP_MS: i64 = 5_000;
/// 一次对时（privparse 问几个主机）最多多久
const ROUND_DEADLINE: Duration = Duration::from_secs(45);
/// 失败以后的退避最长多久
const MAX_BACKOFF: Duration = Duration::from_secs(3600);
/// 时钟线程多久看一次（等不到别的通知时）
const TICK: Duration = Duration::from_secs(5);
/// 每次对时问几个主机
const PER_ROUND: usize = 3;
/// 对时样本的偏差不会超过这么多（再大就是回答坏了）
const MAX_OFFSET_MS: u64 = 100 * 366 * 86_400_000;
/// 问自己的回显地址最多等多久（D136）
const ECHO_TIMEOUT: Duration = Duration::from_secs(10);
/// `privd ctl time-sync` 的回复里自己的回显地址那个样本的名字（不写地址本身）
const ECHO_HOST: &str = "echo";
/// run 目录里记着开机以来时钟的状态（内存盘：privd 重启还在，设备重启就没了）
const STATE_FILE: &str = "clock-state";
/// 测试构建：run 目录里时钟偏移的文件
pub const TEST_OFFSET_FILE: &str = "test-clock-offset";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// 开机以来还没对上
    Unsynced,
    /// 按管理员浏览器的时间校准过（还没经隧道对上）
    Browser,
    /// 开机以来经隧道对上过
    Synced,
}

/// 经隧道对时用的时间源（D136）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeSource {
    /// 自己的回显地址（设了 echo_url 时只问它）：只有一个明文的回答，对上了不抬高核对样本的下限
    Echo,
    /// 几个大网站的 Date 头，按多数规则
    Hosts,
}

/// 状态里给管理界面的那一项（只在登录后的完整状态里，公开的状态里没有）
#[derive(Debug, Clone, Serialize)]
pub struct ClockView {
    pub state: Kind,
    /// 设备现在的时间（Unix 毫秒）
    pub now: i64,
    /// 上次经隧道对上的时间（Unix 毫秒）
    pub last_sync: Option<i64>,
    /// 最近一次对时，几个时间源的回答凑不出一致的多数
    pub disagree: bool,
    /// 上次经隧道对上用的时间源（D136）
    pub source: Option<TimeSource>,
}

/// 一次对时的经过（`privd ctl time-sync` 的回复）
#[derive(Debug, Clone, Serialize)]
pub struct TimeRound {
    pub samples: Vec<TimeSample>,
    /// synced，或者没采用的原因（码）
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_ms: Option<i64>,
    pub stepped: bool,
}

/// 记在 run 目录里的部分
#[derive(Debug, Serialize, Deserialize)]
struct Persist {
    kind: Kind,
    last_sync: Option<i64>,
    base: Option<i64>,
    #[serde(default)]
    source: Option<TimeSource>,
}

pub struct State {
    kind: Kind,
    last_sync: Option<i64>,
    disagree: bool,
    /// 上次经隧道对上用的时间源。是自己的回显地址时，保存的时间不更新"经隧道对上时保存的"那个（下限，D136）
    source: Option<TimeSource>,
    /// 上次 privd 调过或者确认过时钟时的"现在减单调时钟"：之后它变了，就是别人改了时钟
    base: Option<i64>,
    /// 要对一次（开机、解锁以后，别人改了时钟以后）
    need_sync: bool,
    /// 下一次定期对时
    next_due: Option<Instant>,
    /// 失败以后，下一次重试不早于
    next_try: Option<Instant>,
    backoff: Duration,
    /// 现在的退避来自线路查不通时试的那几轮：线路通了马上再试，不等它（发现 64）
    tried_down: bool,
    last_save: Option<Instant>,
}

impl State {
    pub fn new(retry: Duration) -> State {
        State {
            kind: Kind::Unsynced,
            last_sync: None,
            disagree: false,
            source: None,
            base: None,
            need_sync: true,
            next_due: None,
            next_try: None,
            backoff: retry,
            tried_down: false,
            last_save: None,
        }
    }
}

fn clock_ms(id: libc::clockid_t) -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(id, &mut ts) };
    ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
}

/// 单调时钟（毫秒）：不受调时钟影响
pub(super) fn mono_ms() -> i64 {
    clock_ms(libc::CLOCK_MONOTONIC)
}

/// 时钟本身：真机上是系统时钟；测试构建里是系统时钟加上测试控制的偏移（见文件开头）
pub struct Source {
    test_offset: Option<PathBuf>,
}

impl Source {
    pub fn new(run_dir: &Path) -> Source {
        Source { test_offset: cfg!(feature = "test-clock").then(|| run_dir.join(TEST_OFFSET_FILE)) }
    }

    fn offset(&self) -> i64 {
        self.test_offset
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    pub fn now_ms(&self) -> i64 {
        clock_ms(libc::CLOCK_REALTIME) + self.offset()
    }

    /// 把时钟调到 target（Unix 毫秒）
    fn step_to(&self, target: i64) -> Result<(), String> {
        if let Some(p) = &self.test_offset {
            let off = target - clock_ms(libc::CLOCK_REALTIME);
            return super::sys::write_atomic(p, format!("{off}\n").as_bytes(), 0o644);
        }
        let ts = libc::timespec {
            tv_sec: target.div_euclid(1000) as _,
            tv_nsec: (target.rem_euclid(1000) * 1_000_000) as _,
        };
        if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
            return Err(format!("clock_settime：{}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// 有 RTC 的写进 RTC（UTC）。返回写了没有
    fn write_rtc(&self, at_ms: i64) -> Result<bool, String> {
        if self.test_offset.is_some() || !Path::new("/dev/rtc0").exists() {
            return Ok(false);
        }
        write_rtc("/dev/rtc0", at_ms.div_euclid(1000))
    }
}

/// struct rtc_time（linux/rtc.h）：和 struct tm 的前 9 个字段一样
#[repr(C)]
struct RtcTime {
    sec: libc::c_int,
    min: libc::c_int,
    hour: libc::c_int,
    mday: libc::c_int,
    mon: libc::c_int,
    year: libc::c_int,
    wday: libc::c_int,
    yday: libc::c_int,
    isdst: libc::c_int,
}

/// _IOW('p', 0x0a, struct rtc_time)
const RTC_SET_TIME: u32 = 0x4024_700a;

fn write_rtc(dev: &str, secs: i64) -> Result<bool, String> {
    use std::os::fd::AsRawFd;
    let f = fs::OpenOptions::new().read(true).open(dev).map_err(|e| format!("{dev}：{e}"))?;
    // 借 timespec 的 tv_sec 得到 time_t 这个类型：libc 在 musl 目标上把 libc::time_t 标成了弃用
    let ts = libc::timespec { tv_sec: secs as _, tv_nsec: 0 };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::gmtime_r(&ts.tv_sec, &mut tm) }.is_null() {
        return Err("换算日期失败".into());
    }
    let rt = RtcTime {
        sec: tm.tm_sec,
        min: tm.tm_min,
        hour: tm.tm_hour,
        mday: tm.tm_mday,
        mon: tm.tm_mon,
        year: tm.tm_year,
        wday: tm.tm_wday,
        yday: tm.tm_yday,
        isdst: 0,
    };
    if unsafe { libc::ioctl(f.as_raw_fd(), RTC_SET_TIME as _, &rt) } != 0 {
        return Err(format!("{dev} RTC_SET_TIME：{}", std::io::Error::last_os_error()));
    }
    Ok(true)
}

/// 读保存的时间（格式见 crate::time::Saved）；没有文件就是空的
/// 一次最多看这么多个目录项（/etc 平时几百个）
const MTIME_MAX_ENTRIES: usize = 20_000;
/// 修改时间晚于现在这么多才改（刚写的文件、两次读时钟之间的误差不算）
const MTIME_SLACK_S: i64 = 60;

/// 把 `dir` 下（不跟符号链接）修改时间晚于 `now_s` 一分钟以上的普通文件的修改时间改成 `now_s`，返回改了几个。
/// OpenWrt 开机早期的 sysfixtime 把时钟调到 RTC 和 /etc 里最新文件的修改时间里大的那个（DESIGN.md §6.6）：时钟错到
/// 未来时写下的文件（例如出口实测的记录）会让以后每次开机都回到那个错的时间，在那个时间上又重写一遍，一直循环；
/// 对时间敏感的第一跳每次重启都连不上（发现 80）。只看普通文件：sysfixtime 只看它们（`find /etc -type f`）
pub(crate) fn pull_back_mtimes(dir: &Path, now_s: i64) -> usize {
    use std::os::unix::fs::MetadataExt;
    let Some(to) = u64::try_from(now_s).ok().map(|s| std::time::UNIX_EPOCH + Duration::from_secs(s)) else {
        return 0;
    };
    let (mut fixed, mut seen) = (0, 0);
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            seen += 1;
            if seen > MTIME_MAX_ENTRIES {
                return fixed;
            }
            // DirEntry 的 file_type、metadata 都不跟符号链接
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                dirs.push(e.path());
            } else if ft.is_file()
                && e.metadata().is_ok_and(|m| m.mtime() > now_s + MTIME_SLACK_S)
                && fs::File::open(e.path()).and_then(|f| f.set_modified(to)).is_ok()
            {
                fixed += 1;
            }
        }
    }
    fixed
}

fn read_saved(path: &Path) -> t::Saved {
    fs::read_to_string(path).map(|s| t::Saved::parse(&s)).unwrap_or_default()
}

/// 从 3 个以上的主机里随机挑 n 个
fn pick(hosts: &[&str], n: usize) -> Vec<String> {
    let mut v: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
    let mut r = [0u8; 32];
    crate::rand_bytes(&mut r);
    for i in (1..v.len()).rev() {
        let j = u16::from_le_bytes([r[i % 32], r[(i + 7) % 32]]) as usize % (i + 1);
        v.swap(i, j);
    }
    v.truncate(n);
    v
}

fn fmt_s(ms: i64) -> String {
    format!("{:+.1} 秒", ms as f64 / 1000.0)
}

impl Daemon {
    fn clock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.clock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn clock_persist(&self, c: &State) {
        let p = Persist { kind: c.kind, last_sync: c.last_sync, base: c.base, source: c.source };
        let path = self.cfg.run_dir.join(STATE_FILE);
        if let Err(e) = super::sys::write_atomic(&path, &serde_json::to_vec(&p).unwrap(), 0o600) {
            log(format!("记录时钟状态失败：{e}"));
        }
    }

    /// 时钟有没有被别人改过（和上次 privd 调过或确认过时比）
    fn clock_jumped(c: &State, now: i64, mono: i64) -> bool {
        c.base.is_some_and(|b| ((now - mono) - b).abs() > JUMP_MS)
    }

    fn clock_saved(&self) -> t::Saved {
        self.cfg.time_file.as_deref().map(read_saved).unwrap_or_default()
    }

    /// 开机时时钟的起点：构建时间和最近一次保存的时间（能用的话）里大的那个
    fn clock_floor(&self) -> i64 {
        self.clock_saved().start_floor(t::BUILD_TIME_MS)
    }

    /// 核对经隧道样本的下限（按服务器说的时间核对证书时，服务器说的时间不能早于它）：
    /// 构建时间和最近一次经隧道对上时保存的时间里大的那个。按浏览器校准的时间不算：
    /// 浏览器的钟快了几年时，诚实的对时主机照样能把时钟调回来
    fn clock_tunnel_floor(&self) -> i64 {
        self.clock_saved().tunnel_floor(t::BUILD_TIME_MS)
    }

    /// 启动时：接上这次开机里之前的状态（privd 重启过），时钟早于下限就调到下限
    pub(super) fn clock_start(&self) {
        let (now, mono) = (self.clock_src.now_ms(), mono_ms());
        let mut c = self.clock_state();
        if let Some(p) =
            fs::read(self.cfg.run_dir.join(STATE_FILE)).ok().and_then(|b| serde_json::from_slice::<Persist>(&b).ok())
        {
            let restored = State {
                kind: p.kind,
                last_sync: p.last_sync,
                base: p.base,
                source: p.source,
                ..State::new(self.cfg.time_retry)
            };
            if restored.base.is_some() && !Self::clock_jumped(&restored, now, mono) {
                c.kind = restored.kind;
                c.last_sync = restored.last_sync;
                c.base = restored.base;
                c.source = restored.source;
            }
        }
        let saved = self.clock_saved();
        for v in [saved.latest_ms, saved.tunnel_ms].into_iter().flatten() {
            if !t::saved_ok(v, t::BUILD_TIME_MS) {
                log(format!("保存的时间（{}）超过构建时间 + 10 年，当作损坏，不用", v / 1000));
            }
        }
        let floor = self.clock_floor();
        if now < floor {
            match self.clock_src.step_to(floor) {
                Ok(()) => log(format!(
                    "时钟（{}）早于下限，调到 {}（构建时间和最近一次保存的时间里大的那个）",
                    now / 1000,
                    floor / 1000
                )),
                Err(e) => log(format!("时钟早于下限，调整失败：{e}")),
            }
            c.kind = Kind::Unsynced;
            c.base = None;
        }
        log(format!(
            "时钟：{}，下限 {}，对时主机 {}",
            match c.kind {
                Kind::Unsynced => "开机以来未校准",
                Kind::Browser => "已按浏览器校准",
                Kind::Synced => "已经隧道校准",
            },
            floor / 1000,
            t::TIME_HOSTS.join(",")
        ));
    }

    /// 开机或解锁以后：引擎核对通过时对一次
    pub(super) fn clock_want_sync(&self) {
        let mut c = self.clock_state();
        c.need_sync = true;
        c.next_try = None;
        c.backoff = self.cfg.time_retry;
    }

    pub fn clock_view(&self) -> ClockView {
        let (now, mono) = (self.clock_src.now_ms(), mono_ms());
        let c = self.clock_state();
        let state = if Self::clock_jumped(&c, now, mono) { Kind::Unsynced } else { c.kind };
        let source = (state == Kind::Synced).then_some(c.source).flatten();
        ClockView { state, now, last_sync: c.last_sync, disagree: c.disagree, source }
    }

    /// 保存现在的时间（只在对过或校准过、之后没被别人改过时）
    pub(super) fn clock_save(&self, why: &str) {
        let Some(path) = self.cfg.time_file.clone() else { return };
        let (now, mono) = (self.clock_src.now_ms(), mono_ms());
        let mut c = self.clock_state();
        if c.kind == Kind::Unsynced || c.base.is_none() || Self::clock_jumped(&c, now, mono) {
            return;
        }
        c.last_save = Some(Instant::now());
        // 自己的回显地址对上的（D136）：只有一个明文的回答，不抬高核对样本的下限，和按浏览器校准的一样只更新开机的起点。
        // 一次伪造的未来时间之后，诚实的回答照样能把时钟调回来
        let tunnel = c.kind == Kind::Synced && c.source != Some(TimeSource::Echo);
        drop(c);
        // 经隧道对上的：两个值都更新（先剔除超限损坏的旧 tunnel 值，避免拉高单调下限）；按浏览器校准的只更新 latest
        let mut prev = read_saved(&path);
        prev.tunnel_ms = prev.tunnel_ms.filter(|&t| t::saved_ok(t, t::BUILD_TIME_MS));
        let saved = prev.saved_now(now, tunnel);
        match super::sys::write_atomic(&path, saved.format().as_bytes(), 0o600) {
            Ok(()) => {
                if why != "定期" {
                    log(format!("保存时间（{why}）"));
                }
            }
            Err(e) => log(format!("保存时间失败：{e}")),
        }
    }

    /// privd 自己要调时钟了：先不看"别人改了时钟"（调完由 clock_confirmed 记下新的基准）
    fn clock_stepping(&self) {
        self.clock_state().base = None;
    }

    fn wait_round_lock(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        let end = Instant::now() + ROUND_DEADLINE + Duration::from_secs(5);
        loop {
            match self.time_round_lock.try_lock() {
                Ok(g) => return Some(g),
                Err(std::sync::TryLockError::Poisoned(e)) => return Some(e.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) if Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(_) => return None,
            }
        }
    }

    /// 调过或确认过时钟以后：记下新的状态。source：经隧道对上时用的时间源
    fn clock_confirmed(&self, kind: Kind, source: Option<TimeSource>) {
        let (now, mono) = (self.clock_src.now_ms(), mono_ms());
        let mut c = self.clock_state();
        c.kind = kind;
        c.source = source;
        c.base = Some(now - mono);
        if kind == Kind::Synced {
            c.last_sync = Some(now);
            c.disagree = false;
            // 下一次定期对时从这次算起（不论是时钟线程还是 ctl time-sync 对上的）
            c.need_sync = false;
            c.next_due = Some(Instant::now() + self.cfg.time_interval);
            c.next_try = None;
            c.backoff = self.cfg.time_retry;
            c.tried_down = false;
        } else {
            // 按浏览器校准的只是先用着：尽快经隧道再对一次（不等退避，也不等定期的间隔）。时钟被别人改了、时钟线程
            // （TICK 一次）还没看出来时就校准的，校准换了基准，这次改动再也看不出来；之前经隧道对上过的话 need_sync 还是
            // 假的，下一次对时要等定期的间隔（发现 88）
            c.need_sync = true;
            c.next_try = None;
            c.backoff = self.cfg.time_retry;
        }
        self.clock_persist(&c);
        drop(c);
        self.clock_save(if kind == Kind::Synced { "经隧道对时以后" } else { "按浏览器校准以后" });
        if let Some(dir) = &self.cfg.mtime_dir {
            let n = pull_back_mtimes(dir, now.div_euclid(1000));
            if n > 0 {
                log(format!("{n} 个文件的修改时间晚于现在（时钟错的时候写的），改成现在：不然开机时时钟又会被调回那个时间"));
            }
        }
    }

    /// 能不能经隧道对时：解锁了、有系统线路，线路通（`Some(true)`）。开机以来还没经隧道对上时，线路查不通
    /// （引擎在跑、选择器对，只是健康检查不通）也试（`Some(false)`）：没有回显地址时健康检查是 HTTPS 的延迟测试，
    /// 按设备的时钟核对证书，时钟差得多时它永远不通，线路本身（例如 REALITY）却是好的（发现 64、D128）。
    /// 线路真断了时这一轮只是失败、按退避重试
    fn clock_can_sync(&self, synced: bool) -> Option<bool> {
        let up = {
            let g = self.lock();
            match g.status.state {
                super::State::Protected => true,
                super::State::FailClosed
                    if !synced && !g.txn && g.boot.is_none() && g.line_down.is_some() && Self::watchable(&g) =>
                {
                    false
                }
                _ => return None,
            }
        };
        self.current_model().ok().and_then(|m| self.system_socks(&m)).map(|_| up)
    }

    /// 时钟线程：看时钟有没有被别人改过、定期保存、该对时的时候对时
    pub(super) fn clock_loop(self: std::sync::Arc<Self>) {
        loop {
            {
                let g = self.lock();
                let _ = self.cv.wait_timeout(g, TICK);
            }
            self.clock_tick();
        }
    }

    fn clock_tick(&self) {
        let (now, mono) = (self.clock_src.now_ms(), mono_ms());
        let mut c = self.clock_state();
        if Self::clock_jumped(&c, now, mono) {
            log(format!("时钟被别人改过（差 {}），回到未校准，重新对时", fmt_s((now - mono) - c.base.unwrap_or(0))));
            c.kind = Kind::Unsynced;
            c.base = None;
            c.need_sync = true;
            c.next_try = None;
            c.backoff = self.cfg.time_retry;
            self.clock_persist(&c);
        }
        let save = c.kind != Kind::Unsynced && c.last_save.is_none_or(|t| t.elapsed() >= SAVE_EVERY);
        let due = c.need_sync || c.next_due.is_some_and(|d| Instant::now() >= d);
        let (next_try, tried_down, synced) = (c.next_try, c.tried_down, c.kind == Kind::Synced);
        drop(c);
        if save {
            self.clock_save("定期");
        }
        if !due {
            return;
        }
        let Some(up) = self.clock_can_sync(synced) else { return };
        // 线路查不通时试过、没对上，线路通了马上再试（不等那时的退避）
        let fresh = up && tried_down;
        if !fresh && next_try.is_some_and(|t| Instant::now() < t) {
            return;
        }
        // 对上了由 clock_confirmed 安排下一次；没对上按退避重试
        let round = self.time_round();
        // 线路通着、这一轮却没走完（超时、解析进程起不来……）：记下错误码，别的结果 time_round 自己记了。
        // 线路断着时失败是预料之中的，不记（第十二轮的 CI 上线路恢复以后一直没对上，日志里什么也没有）
        if let (Err(e), true) = (&round, up) {
            log(format!("对时没有做完：{}", e.code));
        }
        if matches!(round, Ok(ref r) if r.result == "synced") {
            // 线路查不通时对上的：马上查一次线路（断着又没有客户端流量时线路检查退避到 5 分钟），不等下一次
            if !up {
                let mut g = self.lock();
                if g.line_down.is_some() {
                    g.line_poke = true;
                }
            }
        } else {
            let mut c = self.clock_state();
            if fresh {
                c.backoff = self.cfg.time_retry;
            }
            c.next_try = Some(Instant::now() + c.backoff);
            c.backoff = (c.backoff * 2).min(MAX_BACKOFF);
            c.tried_down = !up;
        }
    }

    /// 经隧道对一次时（时钟线程定时做；`privd ctl time-sync` 立即做一次）。设了自己的回显地址时只问它（D136），
    /// 它的回答里没有能用的 Date 头时这一轮改问公共的对时主机
    pub fn time_round(&self) -> Result<TimeRound, TxnError> {
        let _round = self.time_round_lock.lock().unwrap_or_else(|e| e.into_inner());
        let m = self.current_model()?;
        let socks = self.system_socks(&m).ok_or_else(|| TxnError::new("no_system_line"))?;
        if let Some(url) = m.echo_url.as_deref() {
            if let Some(round) = self.echo_round(url, &socks)? {
                return Ok(round);
            }
        }
        let hosts = pick(t::TIME_HOSTS, PER_ROUND);
        let start_now = self.clock_src.now_ms();
        let start_mono = mono_ms();
        let req = TimeRequest {
            hosts: hosts.clone(),
            now_ms: start_now,
            floor_ms: self.clock_tunnel_floor(),
            socks,
            extra_ca_pem: self.parse_extra_ca_pem(),
        };
        let out = self
            .run_sandboxed(
                self.cfg.privparse_uid,
                &["--time"],
                serde_json::to_vec(&req).unwrap(),
                Instant::now() + ROUND_DEADLINE,
                None,
            )
            .map_err(|e| match e {
                super::import::RunError::Start(e) => TxnError::new(format!("privparse_start_failed: {e}")),
                super::import::RunError::Timeout => TxnError::new("time_unreachable"),
                super::import::RunError::Sandbox(_) => TxnError::new("sandbox_violation"),
                _ => TxnError::new("privparse_result_invalid"),
            })?;
        // 对时期间系统时钟被外部大幅修改：基于 start_now 算出的偏差已经失效，直接放弃这一轮
        let end_now = self.clock_src.now_ms();
        let end_mono = mono_ms();
        if ((end_now - end_mono) - (start_now - start_mono)).unsigned_abs() > JUMP_MS as u64 {
            log("对时期间时钟被外部修改，放弃本轮结果");
            return Err(TxnError::new("time_clock_jumped"));
        }
        let res: TimeResult = serde_json::from_slice(&out).map_err(|_| TxnError::new("privparse_result_invalid"))?;
        if let Some(e) = res.error {
            return Err(TxnError::new(e));
        }
        // privparse 的结果按固定结构再查一遍：只认这次问的主机，偏差在合理范围里（用 unsigned_abs 防止 i64::MIN 溢出）
        let samples: Vec<TimeSample> = res
            .samples
            .into_iter()
            .filter(|s| hosts.contains(&s.host))
            .map(|mut s| {
                if s.offset_ms.is_some_and(|o| o.unsigned_abs() > MAX_OFFSET_MS) {
                    s.offset_ms = None;
                    s.error = Some("time_bad_response".into());
                }
                s
            })
            .take(PER_ROUND)
            .collect();
        let usable: Vec<t::Sample> = samples
            .iter()
            .filter_map(|s| s.offset_ms.map(|o| t::Sample { offset_ms: o, self_dated: s.self_dated }))
            .collect();
        let text: Vec<String> = samples
            .iter()
            .map(|s| match (s.offset_ms, &s.error) {
                (Some(o), _) => {
                    format!("{} {}{}", s.host, fmt_s(o), if s.self_dated { "（按服务器的时间核对证书）" } else { "" })
                }
                (None, e) => format!("{} {}", s.host, e.as_deref().unwrap_or("?")),
            })
            .collect();
        // privd 自己强制经隧道下限（留 60 秒时钟漂移/取整余量，且绝不低于构建时间），不单靠 privparse
        let floor = req.floor_ms.saturating_sub(60_000).max(t::BUILD_TIME_MS);
        let verdict = t::quorum_with_floor(&usable, req.now_ms, t::BUILD_TIME_MS, floor);
        let mut round = TimeRound { samples, result: String::new(), offset_ms: None, stepped: false };
        self.time_finish(&mut round, verdict, &text.join("；"), TimeSource::Hosts)?;
        Ok(round)
    }

    /// 问自己的回显地址（D136）：privd 经系统线路的控制面入站自己发 GET（和健康检查同一个请求，明文，不核对证书），
    /// 读响应的 Date 头。回答要是 200、内容是一个 IP 地址（确认是回显服务）。只有一个样本，直接采用，范围和多数规则
    /// 采用的结果一样。没有能用的 Date 头时返回 None（这一轮改问公共的对时主机）。日志不写回显地址
    fn echo_round(&self, url: &str, socks: &crate::parse::fetch::Socks) -> Result<Option<TimeRound>, TxnError> {
        let port: u16 = socks
            .addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .ok_or_else(|| TxnError::new("no_system_line"))?;
        let (start_now, start_mono) = (self.clock_src.now_ms(), mono_ms());
        let res = self.echo_get(url, port, ECHO_TIMEOUT);
        let (end_now, end_mono) = (self.clock_src.now_ms(), mono_ms());
        if ((end_now - end_mono) - (start_now - start_mono)).unsigned_abs() > JUMP_MS as u64 {
            log("对时期间时钟被外部修改，放弃本轮结果");
            return Err(TxnError::new("time_clock_jumped"));
        }
        let Ok(r) = res else {
            log("对时：自己的服务器没有回答");
            return Err(TxnError::new("time_unreachable"));
        };
        if r.status != 200 || r.body.trim().parse::<std::net::IpAddr>().is_err() {
            log(format!("对时：自己的服务器的回答不是回显服务的样子（状态码 {}）", r.status));
            return Err(TxnError::new("time_bad_response"));
        }
        let Some(date) = r.date.as_deref().and_then(t::parse_http_date) else {
            log("对时：自己的服务器的回答里没有时间（Date），这一轮改问公共的对时主机");
            return Ok(None);
        };
        let offset = t::date_offset(date, start_now, end_now);
        if offset.unsigned_abs() > MAX_OFFSET_MS {
            log("对时：自己的服务器给的时间不合理");
            return Err(TxnError::new("time_bad_response"));
        }
        let floor = self.clock_tunnel_floor().saturating_sub(60_000).max(t::BUILD_TIME_MS);
        let verdict = t::single(offset, start_now, t::BUILD_TIME_MS, floor);
        let sample = TimeSample { host: ECHO_HOST.into(), offset_ms: Some(offset), self_dated: false, error: None };
        let mut round = TimeRound { samples: vec![sample], result: String::new(), offset_ms: None, stepped: false };
        self.time_finish(&mut round, verdict, &format!("自己的服务器 {}", fmt_s(offset)), TimeSource::Echo)?;
        Ok(Some(round))
    }

    /// 一轮对时的结论：采用就调时钟（相差 2 秒以上）、写 RTC、记下对上了；不采用记下原因
    fn time_finish(
        &self,
        round: &mut TimeRound,
        verdict: Verdict,
        text: &str,
        source: TimeSource,
    ) -> Result<(), TxnError> {
        match verdict {
            Verdict::Accept { offset_ms, agreeing, .. } => {
                round.offset_ms = Some(offset_ms);
                let agree =
                    if source == TimeSource::Hosts { format!("{agreeing} 个一致，") } else { String::new() };
                if offset_ms.abs() >= t::STEP_MIN_MS {
                    let target = self.clock_src.now_ms() + offset_ms;
                    self.clock_stepping();
                    self.clock_src.step_to(target).map_err(|e| {
                        log(format!("对时：调时钟失败：{e}"));
                        TxnError::new("time_step_failed")
                    })?;
                    round.stepped = true;
                    let rtc = match self.clock_src.write_rtc(target) {
                        Ok(true) => "，已写入 RTC",
                        Ok(false) => "",
                        Err(e) => {
                            log(format!("写 RTC 失败：{e}"));
                            ""
                        }
                    };
                    log(format!("对时：{text}；{agree}时钟调整 {}{rtc}", fmt_s(offset_ms)));
                } else {
                    log(format!("对时：{text}；{agree}相差 {}，时钟不用调", fmt_s(offset_ms)));
                }
                round.result = "synced".into();
                self.clock_confirmed(Kind::Synced, Some(source));
            }
            other => {
                let code = match other {
                    Verdict::Disagree => "time_disagree",
                    Verdict::BeforeBuild => "time_before_build",
                    Verdict::AfterLimit => "time_after_limit",
                    _ => "time_too_few",
                };
                if other == Verdict::Disagree {
                    self.clock_state().disagree = true;
                }
                log(format!("对时：{text}；没有采用（{code}）"));
                round.result = code.into();
            }
        }
        Ok(())
    }

    /// 按管理员浏览器的时间校准（D85）：只在开机以来还没经隧道对上时可以
    pub fn set_time(&self, unix_ms: i64) -> Result<(), TxnError> {
        // 正在对时：这时候调时钟，对时算出来的偏差就不对了。等它做完（最多一次对时的时限）
        let _round = self.wait_round_lock().ok_or_else(|| TxnError::new("busy"))?;
        if self.clock_view().state == Kind::Synced {
            return Err(TxnError::new("time_already_synced"));
        }
        if !t::browser_ok(unix_ms, t::BUILD_TIME_MS) {
            return Err(TxnError::new("time_out_of_range"));
        }
        let now = self.clock_src.now_ms();
        if (unix_ms - now).abs() >= t::STEP_MIN_MS {
            self.clock_stepping();
            self.clock_src.step_to(unix_ms).map_err(|e| {
                log(format!("按浏览器校准：调时钟失败：{e}"));
                TxnError::new("time_step_failed")
            })?;
            if let Err(e) = self.clock_src.write_rtc(unix_ms) {
                log(format!("写 RTC 失败：{e}"));
            }
        }
        log(format!("按浏览器的时间校准时钟（相差 {}）", fmt_s(unix_ms - now)));
        self.clock_confirmed(Kind::Browser, None);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_distinct_hosts() {
        let hosts = ["a.test", "b.test", "c.test", "d.test"];
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let p = pick(&hosts, 3);
            assert_eq!(p.len(), 3);
            assert_eq!(p.iter().collect::<std::collections::BTreeSet<_>>().len(), 3, "{p:?}");
            seen.extend(p);
        }
        assert_eq!(seen.len(), 4, "每个主机都会被挑到");
    }

    #[test]
    fn future_mtimes_pulled_back() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("privd-mtimes-{}", std::process::id()));
        fs::create_dir_all(dir.join("sub")).unwrap();
        let now = 1_800_000_000i64;
        let set = |p: &Path, s: i64| {
            fs::File::open(p).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(s as u64)).unwrap()
        };
        let mtime = |p: &Path| fs::metadata(p).unwrap().mtime();
        let (ahead, deep, slack, past) =
            (dir.join("ahead"), dir.join("sub/deep"), dir.join("slack"), dir.join("past"));
        for (p, t) in [(&ahead, now + 3 * 365 * 86400), (&deep, now + 3600), (&slack, now + 30), (&past, now - 100)] {
            fs::write(p, "x").unwrap();
            set(p, t);
        }
        // 指向未来文件的符号链接不跟：链接本身不是普通文件，目标在别处时不动它
        let outside = std::env::temp_dir().join(format!("privd-mtimes-out-{}", std::process::id()));
        fs::write(&outside, "x").unwrap();
        set(&outside, now + 3 * 365 * 86400);
        std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();
        assert_eq!(pull_back_mtimes(&dir, now), 2);
        assert_eq!(mtime(&ahead), now);
        assert_eq!(mtime(&deep), now);
        assert_eq!(mtime(&slack), now + 30, "一分钟以内的不改");
        assert_eq!(mtime(&past), now - 100);
        assert_eq!(mtime(&outside), now + 3 * 365 * 86400);
        assert_eq!(pull_back_mtimes(&dir.join("missing"), now), 0);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_file(&outside).unwrap();
    }

    #[test]
    fn saved_time_file() {
        let dir = std::env::temp_dir().join(format!("privd-clock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("time");
        fs::write(&f, "1790000000\n").unwrap();
        assert_eq!(read_saved(&f), t::Saved { latest_ms: Some(1_790_000_000_000), tunnel_ms: None });
        fs::write(&f, "1790000000\ntunnel 1789000000\n").unwrap();
        assert_eq!(read_saved(&f).tunnel_ms, Some(1_789_000_000_000));
        fs::write(&f, "garbage").unwrap();
        assert_eq!(read_saved(&f), t::Saved::default());
        assert_eq!(read_saved(&dir.join("missing")), t::Saved::default());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn jumps() {
        let mut c = State::new(Duration::from_secs(1));
        assert!(!Daemon::clock_jumped(&c, 10_000, 5_000), "没有基准时不算");
        c.base = Some(5_000);
        assert!(!Daemon::clock_jumped(&c, 10_000 + JUMP_MS, 5_000));
        assert!(Daemon::clock_jumped(&c, 10_001 + JUMP_MS, 5_000));
        assert!(Daemon::clock_jumped(&c, 9_999 - JUMP_MS, 5_000), "往回改也算");
    }

    /// 测试构建（默认特性）：调时钟只改偏移文件。不带这个特性的单元测试里没有这一项（那时会真的调时钟）
    #[cfg(feature = "test-clock")]
    #[test]
    fn test_clock_never_touches_the_real_clock() {
        let dir = std::env::temp_dir().join(format!("privd-clock-src-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let src = Source::new(&dir);
        let real = clock_ms(libc::CLOCK_REALTIME);
        src.step_to(real - 3 * 365 * 86_400_000).unwrap();
        assert!((src.now_ms() - (real - 3 * 365 * 86_400_000)).abs() < 5_000);
        assert!((clock_ms(libc::CLOCK_REALTIME) - real).abs() < 5_000, "真的时钟没动");
        assert!(!src.write_rtc(real).unwrap(), "测试构建从不写 RTC");
        fs::remove_dir_all(&dir).unwrap();
    }
}
