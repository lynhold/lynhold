//! 每天检查更新、安全更新自动安装（DESIGN.md §14.3、D97）。
//!
//! 后台线程（update-check）按时检查隧道程序（引擎）和固件的发布清单，和"系统"页的"检查更新"是同一条路径
//! （`engine_check`、`firmware_check`：privparse 在沙箱里经系统线路的隧道拉清单和签名，请求里只有发布地址，
//! 所有设备一样）。检查到的结果写进状态的 `updates`（手动检查也写），"系统"页和总览据此提示；每一项最近一次检查
//! 多久以前、出错时的码也在里面（`checks`）。检查失败时保留上次检查到的新版本（安装时会重新拉清单、验签）。
//!
//! 时间和订阅定时更新（D89）一样，用同一个时间表（subupdate::Schedule，两项："engine"、"firmware"）：设备进入
//! 已保护状态 2–3 小时以后第一次检查，之后每 24 小时、前后随机 1 小时；两项相隔随机 1–5 分钟；失败以后 30 分钟、
//! 1、2、4 小时，最长 6 小时重试。测试用的参数见 privd 的 `--update-*`。
//!
//! 安全更新自动安装（配置里的 `auto_update.security`，默认关）：每天的检查发现隧道程序的安全更新（清单的
//! `security`，签过名），就照手动安装一样装（同样的检查，配置事务里切换，通不过自动换回原来的引擎）。
//! 同一个序号：没通过检查（换回了原来的引擎，或者文件、签名、版本、编译标签、配置检查有问题，`release_*`）以后
//! 不再自动装；别的原因（下载中断、正好在做别的事）按失败的退避重试，一共最多自动试 3 次。之后等下一个序号或者
//! 用户手动装：装不上的版本不会反复让引擎重启。记在内存里，privd 重启以后清空。固件的安全更新只提示，始终由用户
//! 确认安装（D97：备用分区和自动退回做好以前不自动装）。
//!
//! 条件：已解锁、已保护、没有进行中的配置事务和引导解析、紧急断网关着、不在紧急状态、没有升级在进行，否则顺延。
//! 每次检查在日志里记一行，格式固定：`自动检查更新（<engine|firmware>）：<结果>`，结果是 latest、available、
//! auto_install、failed 之一，后面是版本、序号、是不是安全更新或者错误码（都不是访问目标）。
use super::subupdate::{Kind, Schedule, Timing};
use super::{log, Daemon, Inner, State as DaemonState, TxnError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

/// 日志里每次检查那一行的开头（测试按它数）
pub const LOG_PREFIX: &str = "自动检查更新";
/// 线程最多多久醒一次
const TICK: Duration = Duration::from_secs(5);
/// 同一个序号最多自动装几次（没通过检查的不再试）
pub const MAX_AUTO_TRIES: u32 = 3;

/// 检查到的更新（状态的 `updates`，要会话；公开的状态里没有）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updates {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<super::upgrade::Available>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<super::firmware::FirmwareAvailable>,
    /// 每一项（engine、firmware）最近一次检查（每天的或者手动的）。只在输出状态时填（`Daemon::status`）
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<String, LastCheck>,
}

impl Updates {
    pub fn is_empty(&self) -> bool {
        self.engine.is_none() && self.firmware.is_none() && self.checks.is_empty()
    }
}

/// 最近一次检查
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCheck {
    /// 多久以前（秒）
    pub ago_secs: u64,
    /// 没成功时的错误码
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// 线程的状态
pub struct State {
    pub sched: Schedule,
    /// 每个引擎序号自动装过几次；没通过检查的记成 MAX_AUTO_TRIES（不再自动装）
    tries: BTreeMap<u64, u32>,
    /// 自动安装因为别的原因没装上：下一次按失败的退避（安装在后台结束，可能比这次检查记进时间表早，也可能晚）
    retry_soon: bool,
    /// 每一项最近一次检查：时刻、错误码
    last: BTreeMap<String, (Instant, String)>,
}

impl State {
    pub fn new(timing: Timing) -> State {
        State { sched: Schedule::new(timing), tries: BTreeMap::new(), retry_soon: false, last: BTreeMap::new() }
    }
}

/// 一次检查的报告（`privd ctl update-check` 的回复；日志里也是这几项）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// engine、firmware
    pub kind: String,
    /// latest、available、auto_install、failed
    pub outcome: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub counter: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub security: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// 检查到引擎的新版本以后要不要自动装：开关开着、是安全更新、这个序号还能自动试
pub fn should_auto_install(setting: bool, a: &super::upgrade::Available, tries: &BTreeMap<u64, u32>) -> bool {
    setting && a.security && tries.get(&a.counter).copied().unwrap_or(0) < MAX_AUTO_TRIES
}

/// 自动安装没装上的原因是不是这个版本本身的问题（再试也一样）：换回了原来的引擎，或者没通过安装前的检查
pub fn permanent_failure(state: &str, code: &str) -> bool {
    state == "rolled_back" || code.starts_with("release_")
}

fn rng() -> u64 {
    let mut b = [0u8; 8];
    crate::rand_bytes(&mut b);
    u64::from_le_bytes(b)
}

impl Daemon {
    fn upd_state(&self) -> MutexGuard<'_, State> {
        self.upd.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 现在能不能自动检查：不能时是原因（手动检查有它自己的条件）
    fn upd_blocked(g: &Inner) -> Option<&'static str> {
        if g.model.is_none() {
            Some("no_config")
        } else if g.emergency {
            Some("emergency")
        } else if g.txn || g.boot.is_some() {
            Some("busy")
        } else if g.status.locked {
            Some("lockdown_on")
        } else if g.status.state != DaemonState::Protected {
            Some("not_protected")
        } else if g.status.engine_upgrade.as_ref().is_some_and(|u| u.running()) {
            Some("engine_upgrade_busy")
        } else if g.status.firmware_upgrade.as_ref().is_some_and(|u| u.running()) {
            Some("firmware_upgrade_busy")
        } else {
            None
        }
    }

    /// 要检查的几项：引擎总有；固件只在能升级固件时（有固件信息、两个根分区和固件的公钥）
    fn upd_kinds(&self) -> Vec<String> {
        let mut v = vec!["engine".to_string()];
        if self.firmware_possible() {
            v.push("firmware".into());
        }
        v
    }

    /// 检查一项。`auto`：每天的检查（引擎的安全更新按开关自动装）；`privd ctl update-check` 也算
    fn upd_check_one(self: &Arc<Self>, kind: &str) -> (Kind, Report) {
        let mut rep = Report {
            kind: kind.into(),
            outcome: String::new(),
            version: String::new(),
            counter: 0,
            security: false,
            error: String::new(),
        };
        let k = if kind == "engine" {
            match self.engine_check() {
                Ok(Some(a)) => {
                    (rep.version, rep.counter, rep.security) = (a.version.clone(), a.counter, a.security);
                    let setting = self.lock().model.as_ref().is_some_and(|m| m.auto_update.security);
                    let auto = {
                        let mut s = self.upd_state();
                        let auto = should_auto_install(setting, &a, &s.tries);
                        if auto {
                            *s.tries.entry(a.counter).or_insert(0) += 1;
                        }
                        auto
                    };
                    if !auto {
                        rep.outcome = "available".into();
                        Kind::Success
                    } else {
                        // 结果在后台的安装结束时记（upd_auto_failed）；这里只看开没开始
                        match self.engine_install_as(&a.version, a.counter, true) {
                            Ok(()) => {
                                rep.outcome = "auto_install".into();
                                Kind::Success
                            }
                            Err(e) => {
                                (rep.outcome, rep.error) = ("failed".into(), e.code);
                                Kind::Failure
                            }
                        }
                    }
                }
                Ok(None) => {
                    rep.outcome = "latest".into();
                    Kind::Success
                }
                Err(e) => {
                    (rep.outcome, rep.error) = ("failed".into(), e.code);
                    Kind::Failure
                }
            }
        } else {
            match self.firmware_check() {
                Ok(Some(a)) => {
                    (rep.version, rep.counter, rep.security) = (a.version, a.counter, a.security);
                    rep.outcome = "available".into();
                    Kind::Success
                }
                Ok(None) => {
                    rep.outcome = "latest".into();
                    Kind::Success
                }
                Err(e) => {
                    (rep.outcome, rep.error) = ("failed".into(), e.code);
                    Kind::Failure
                }
            }
        };
        let mut line = format!("{LOG_PREFIX}（{kind}）：{}", rep.outcome);
        if rep.counter > 0 {
            line += &format!("：{} 序号 {}{}", rep.version, rep.counter, if rep.security { "，安全更新" } else { "" });
        }
        if !rep.error.is_empty() {
            line += &format!("：{}", rep.error);
        }
        log(line);
        (k, rep)
    }

    /// 记下一项最近一次检查（`engine_check`、`firmware_check` 拉过清单以后调用，手动的也算）
    pub(super) fn upd_note<T>(&self, kind: &str, r: &Result<T, TxnError>) {
        let err = r.as_ref().err().map(|e| e.code.clone()).unwrap_or_default();
        self.upd_state().last.insert(kind.into(), (Instant::now(), err));
    }

    /// 自动安装在后台结束了、没装上（upgrade.rs 的安装线程，`state` 是 failed 或 rolled_back，`code` 是状态里的码）：
    /// 没通过检查的不再自动装；别的原因按失败的退避重试
    pub(super) fn upd_auto_failed(&self, counter: u64, state: &str, code: &str) {
        let mut s = self.upd_state();
        if permanent_failure(state, code) {
            s.tries.insert(counter, MAX_AUTO_TRIES);
        } else {
            s.retry_soon = true;
        }
        log(format!("{LOG_PREFIX}（engine）：自动安装没有完成（{state}）：{code}，序号 {counter}"));
    }

    /// 状态里每一项最近一次检查（`Daemon::status` 输出状态时填）
    pub(super) fn upd_checks(&self) -> BTreeMap<String, LastCheck> {
        let now = Instant::now();
        self.upd_state()
            .last
            .iter()
            .map(|(k, (t, e))| (k.clone(), LastCheck { ago_secs: now.duration_since(*t).as_secs(), error: e.clone() }))
            .collect()
    }

    /// `privd ctl update-check`（只有 root）：立即按同样的规则检查每一项（不等时间表，条件照样要满足）
    pub fn update_check(self: &Arc<Self>) -> Result<Vec<Report>, TxnError> {
        if let Some(code) = Self::upd_blocked(&self.lock()) {
            return Err(TxnError::new(code));
        }
        Ok(self.upd_kinds().iter().map(|k| self.upd_check_one(k).1).collect())
    }

    /// 后台线程：按时间表检查（见文件开头）
    pub(super) fn update_loop(self: Arc<Self>) {
        loop {
            let now = Instant::now();
            let wait = self.upd_state().sched.next_wake().filter(|t| *t > now).map_or(TICK, |t| t - now).min(TICK);
            {
                let g = self.lock();
                let _ = self.cv.wait_timeout(g, wait);
            }
            self.update_tick();
        }
    }

    fn update_tick(self: &Arc<Self>) {
        let kinds = self.upd_kinds();
        let (configured, protected, ready) = {
            let mut g = self.lock();
            if g.model.is_none() {
                // 锁着、还没配置：检查到的结果清掉（解锁以后从头来）
                g.status.updates = Default::default();
                self.upd_state().last.clear();
            }
            (g.model.is_some(), g.status.state == DaemonState::Protected, Self::upd_blocked(&g).is_none())
        };
        let due = {
            let mut s = self.upd_state();
            s.sched.observe(configured.then_some(kinds.as_slice()), protected, Instant::now(), &mut rng);
            if std::mem::take(&mut s.retry_soon) {
                s.sched.record("engine", Kind::Failure, Instant::now(), &mut rng);
            }
            if ready {
                s.sched.due(&kinds, Instant::now())
            } else {
                None
            }
        };
        if let Some(kind) = due {
            let (k, _) = self.upd_check_one(&kind);
            let mut s = self.upd_state();
            s.sched.record(&kind, k, Instant::now(), &mut rng);
            // 自动安装在这次检查记进时间表之前就结束了（没装上）
            if std::mem::take(&mut s.retry_soon) {
                s.sched.record("engine", Kind::Failure, Instant::now(), &mut rng);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::upgrade::Available;

    fn avail(counter: u64, security: bool) -> Available {
        Available { version: "1.14.5-mask".into(), counter, size: 1, security }
    }

    #[test]
    fn only_security_releases_install_automatically_and_a_bounded_number_of_times() {
        let mut tries = BTreeMap::new();
        assert!(!should_auto_install(false, &avail(5, true), &tries), "开关关着（默认）");
        assert!(!should_auto_install(true, &avail(5, false), &tries), "普通的新版本只提示");
        assert!(should_auto_install(true, &avail(5, true), &tries));
        tries.insert(5, MAX_AUTO_TRIES - 1);
        assert!(should_auto_install(true, &avail(5, true), &tries), "下载中断这类原因：再试");
        tries.insert(5, MAX_AUTO_TRIES);
        assert!(!should_auto_install(true, &avail(5, true), &tries), "试够了、或者没通过检查：不再自动装");
        assert!(should_auto_install(true, &avail(6, true), &tries), "下一个序号照样装");
    }

    #[test]
    fn rolled_back_and_failed_checks_are_final_other_failures_retry() {
        assert!(permanent_failure("rolled_back", "health_check_failed"));
        assert!(permanent_failure("failed", "release_hash_mismatch"));
        assert!(permanent_failure("failed", "release_config_check_failed"));
        assert!(!permanent_failure("failed", "parse_fetch_failed"));
        assert!(!permanent_failure("failed", "busy"));
    }

    #[test]
    fn empty_updates_are_left_out_of_the_status() {
        assert!(Updates::default().is_empty());
        let u = Updates { engine: Some(avail(3, true)), firmware: None, checks: BTreeMap::new() };
        let v = serde_json::to_value(&u).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"engine": {"version": "1.14.5-mask", "counter": 3, "size": 1, "security": true}})
        );
        let mut c = Updates::default();
        c.checks.insert("engine".into(), LastCheck { ago_secs: 5, error: String::new() });
        assert!(!c.is_empty());
        assert_eq!(serde_json::to_value(&c).unwrap(), serde_json::json!({"checks": {"engine": {"ago_secs": 5}}}));
    }
}
