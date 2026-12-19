//! 首次初始化、解锁、登录、锁定、换口令、紧急清除（DESIGN.md §11.7、§12.3、S7）。
//!
//! 锁的顺序：限速器（limiter）最先；先 vault 后 inner 的地方都先放开 vault，避免两个线程互相等。
//! 所有口令检查（登录、解锁、带口令的紧急清除、换口令、导出备份、设置胁迫口令）都经过限速器（auth.rs）：一次只算一个，
//! 失败后延迟回复，连续失败时延迟翻倍。输入的是胁迫口令时（D37、D134）回复和口令不对一模一样，清除在后台做（settle）。

use super::auth::{Limiter, Sessions};
use super::vault::{self, Method, Vault, VaultError};
use super::{log, sys, uplink, Daemon, State, TxnError};
use crate::model::Model;
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

/// 口令最短长度
const MIN_PASSWORD: usize = 8;

/// 胁迫口令（D134）：回复发出以后再等多久才做看得见的那一半清除（WiFi 回到设置用的、证书换掉、回到首次启动）。
/// "口令不对"的回复还要经 privweb 送到浏览器，不能被 WiFi 断开、证书换掉抢在前面
const DURESS_GRACE: Duration = Duration::from_secs(2);

/// 紧急清除开了头的标记（state 目录里）：清除做到一半断电、崩溃时，下次启动接着做完（D134）
const WIPE_MARKER: &str = "wiping";

/// 内存盘里解密出来的东西（scrub_run_dir 擦掉的）：引擎和 Xray 的配置、日志（D124）
const RUN_SECRETS: [&str; 6] =
    ["engine.json", "engine.next.json", "engine.log", "xray.json", "xray.next.json", "xray.log"];

fn vault_err(e: VaultError) -> TxnError {
    TxnError::new(e.to_string())
}

impl Daemon {
    pub(super) fn vault(&self) -> MutexGuard<'_, Vault> {
        self.vault.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn limiter(&self) -> MutexGuard<'_, Limiter> {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 口令检查的结果：成功复位限速器；口令错误时在限速器的锁里等够延迟再回复（这期间别的口令检查
    /// 也只能等着，所以并发地猜也快不了）；其他错误（没初始化等）不算失败。
    ///
    /// 胁迫口令（D37、D134）只在这里认：和口令错误一样计入延迟、一样等、一样回 auth_failed；等之前起一个线程
    /// 马上删掉密钥（duress_begin），删的时间不算进回复的耗时
    fn settle<T>(self: &Arc<Self>, l: &mut Limiter, r: Result<T, VaultError>) -> Result<T, TxnError> {
        match r {
            Ok(v) => {
                l.succeeded();
                Ok(v)
            }
            Err(VaultError::AuthFailed) => {
                std::thread::sleep(l.failed());
                Err(vault_err(VaultError::AuthFailed))
            }
            Err(VaultError::Duress) => {
                let delay = l.failed();
                self.duress_begin(delay);
                std::thread::sleep(delay);
                Err(vault_err(VaultError::AuthFailed))
            }
            Err(e) => Err(vault_err(e)),
        }
    }

    /// 输入了胁迫口令（D134）：第一步马上做（密钥、keystore、加密配置删掉，会话作废，进行中的固件安装取消），
    /// 第二步等"口令不对"的回复发出去以后再做（`delay` 是回复前要等的延迟，再加 DURESS_GRACE）。两步之间的状态、
    /// 回复和口令不对时一样。第二步之前已经被别的清除收了尾（wiping 没了）就什么都不做
    fn duress_begin(self: &Arc<Self>, delay: Duration) {
        let me = self.clone();
        let at = Instant::now() + delay + DURESS_GRACE;
        let spawned = std::thread::Builder::new().name("wipe".into()).spawn(move || {
            me.wipe_start();
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            if me.vault().wiping() {
                let _ = me.wipe_finish();
            }
        });
        if spawned.is_err() {
            // 起不了线程：先删密钥（耗时会多一点），收尾留给下次启动（标记还在）
            self.wipe_start();
        }
    }

    /// 一次口令检查：等前一个检查（和它失败后的延迟）结束，再算这一个。
    pub(super) fn password_checked<T>(
        self: &Arc<Self>,
        f: impl FnOnce() -> Result<T, VaultError>,
    ) -> Result<T, TxnError> {
        let mut l = self.limiter();
        let r = f();
        self.settle(&mut l, r)
    }

    /// 仅在检查口令期间会话表未被清空（锁定、换口令、紧急清除、紧急断网）时签发会话
    fn new_session_if_gen(&self, expected: u64) -> Result<String, TxnError> {
        self.sessions().create_if_gen(Instant::now(), expected).ok_or_else(|| TxnError::new("session_invalidated"))
    }

    pub(super) fn session_valid(&self, token: &str) -> bool {
        self.sessions().check(token, Instant::now())
    }

    /// 登出
    pub fn logout(&self, token: &str) {
        self.sessions().remove(token);
    }

    /// 登录（§12.3）：口令对了返回一个会话。不解锁也不改任何状态；锁定状态下用 unlock。
    pub fn login(self: &Arc<Self>, password: &str) -> Result<String, TxnError> {
        let sgen = self.sessions().generation();
        self.password_checked(|| self.vault().verify_login(password).map(|_| ()))?;
        self.new_session_if_gen(sgen)
    }

    /// 初始化过了没有（设过管理员口令）
    pub(super) fn initialized(&self) -> bool {
        self.vault().initialized()
    }

    fn language_file(&self) -> std::path::PathBuf {
        self.cfg.state_dir.join("language")
    }

    /// 启动时读设备上存的界面语言
    pub(super) fn load_language(&self) {
        let lang = fs::read_to_string(self.language_file()).ok().map(|s| s.trim().to_string());
        self.lock().status.language = lang.filter(|l| super::LANGUAGES.contains(&l.as_str()));
    }

    /// 界面语言（§12.1）：只有 zh、en；存在设备上（不加密，不在数据模型里，紧急清除时删掉）
    pub fn set_language(&self, lang: &str) -> Result<(), TxnError> {
        if !super::LANGUAGES.contains(&lang) {
            return Err(TxnError::new("language_invalid"));
        }
        fs::create_dir_all(&self.cfg.state_dir).map_err(|e| TxnError::new(format!("io: {e}")))?;
        sys::write_atomic(&self.language_file(), lang.as_bytes(), 0o600).map_err(TxnError::new)?;
        self.lock().status.language = Some(lang.to_string());
        Ok(())
    }

    /// 保存配置。紧急断网的开关以现在的为准（事务开始以后用户可能刚开或刚关了它）
    pub(super) fn vault_save(&self, m: &Model) -> Result<(), String> {
        let lockdown = self.lock().status.locked;
        if m.lockdown == lockdown {
            return self.vault().save(m).map_err(|e| e.to_string());
        }
        let m = Model { lockdown, ..m.clone() };
        self.vault().save(&m).map_err(|e| e.to_string())
    }

    /// 磁盘上最新一代解得开的加密配置和它是第几代（0 是最新的）；锁着、没有配置、都解不开时 None（firmware.rs 用）
    pub(super) fn saved_config(&self) -> Option<(Model, usize)> {
        self.vault().load().ok().flatten()
    }

    pub(super) fn require_unlocked(&self) -> Result<(), TxnError> {
        let v = self.vault();
        if !v.initialized() {
            Err(vault_err(VaultError::NotInitialized))
        } else if !v.unlocked() {
            Err(vault_err(VaultError::Locked))
        } else {
            Ok(())
        }
    }

    /// "未配置"：已经初始化、已经解锁，但还没有配置（首次启动向导走到导入这一步）。
    /// 首次配置的引导解析（D76）和首次配置之前单独设上联口方式只在这个状态下可用。
    pub(super) fn unconfigured(&self) -> bool {
        let v = self.vault();
        let ready = v.initialized() && v.unlocked();
        drop(v);
        let g = self.lock();
        ready && g.model.is_none() && !g.emergency
    }

    /// 没有配置时应该处于的状态：已初始化但没解锁是"已锁定"，否则是"未配置"。
    pub(super) fn idle_state(&self) -> State {
        let v = self.vault();
        if v.initialized() && !v.unlocked() {
            State::Locked
        } else {
            State::Unconfigured
        }
    }

    /// 启动时：设备绑定模式自动解锁并载入配置；口令模式停在锁定状态。
    /// 设备绑定模式下读不到设备密钥（TPM 被清除过、换了 TPM、存储被挪到别的设备上）：停在锁定状态，
    /// 原因写成码（device_key_missing 等），界面据此说明情况；管理员口令在这个模式下解不开配置
    pub(super) fn initial_load(&self) -> sys::Result<()> {
        let mut failed = None;
        let loaded = {
            let mut v = self.vault();
            if v.method() == Some(Method::Device) {
                if let Err(e) = v.auto_unlock() {
                    log(format!("设备绑定模式解锁失败：{e}"));
                    failed = Some(e.to_string());
                }
            }
            if v.unlocked() {
                v.load().map_err(|e| e.to_string())?
            } else {
                None
            }
        };
        let res = self.install(loaded, self.unload_seq());
        if let Some(code) = failed {
            Self::set_state(&mut self.lock(), State::Locked, code);
        }
        res
    }

    /// 设备密钥的后端（D81）：启动时说清楚用的是什么；收拾 TPM 里没人用的槽；
    /// 还没初始化却还有槽删不掉（上一次紧急清除没删成）时如实标出来
    pub(super) fn tidy_device_keys(&self) {
        let v = self.vault();
        let backend = v.devkey().name();
        if backend != "tpm" {
            log("警告：设备密钥用的是测试后端（密钥放在文件里，没有任何保护），只能用于模拟环境");
        }
        // 新固件试用期里不删（§14.5）：退回原来的系统时它要用 TPM 里原来的设备密钥（备份没恢复出 keystore 时，
        // 新系统看来那个槽没人用）
        if self.slot_trial() {
            log("固件升级：新系统试用期里，TPM 里的设备密钥先不整理");
        } else {
            for s in v.tidy_device_slots() {
                log(format!("删掉了 TPM 里没人用的设备密钥（槽 {s}）"));
            }
        }
        let remaining =
            !v.initialized() && (0..super::devkey::SLOT_INDEX.len()).any(|s| matches!(v.devkey().present(s), Ok(true)));
        drop(v);
        let mut g = self.lock();
        g.status.device_key_remaining = remaining;
        match (&g.status.device_unlock_available, g.status.device_unlock_reason.as_str()) {
            (true, _) => log(format!("设备绑定可用（设备密钥：{backend}）")),
            (false, why) => log(format!("设备绑定不可用：{why}")),
        }
    }

    /// 重新检查一次能不能用设备绑定（初始化、换方式之前）
    fn refresh_device_unlock(&self) {
        let r = self.vault().device_unlock_available();
        let mut g = self.lock();
        g.status.device_unlock_available = r.is_ok();
        g.status.device_unlock_reason = r.err().map(|u| u.code().to_string()).unwrap_or_default();
    }

    /// 装上解密出来的配置（启动引擎），或者卸下（停引擎、清空白名单）。
    ///
    /// `since`：解密之前的 unload_seq。装上要好几秒（扫描 WiFi、等上联口），这期间锁定、紧急清除不等它；它们以后来的
    /// 为准：配置、白名单、网络设置每次写之前，在和卸下配置的那一方共用的锁里看 unload_seq，变了就不写（发现 92）。
    /// 卸下配置时不看它
    fn install(&self, loaded: Option<(Model, usize)>, since: u64) -> sys::Result<()> {
        let loading = loaded.is_some();
        let still = || !loading || self.unload_seq() == since;
        let idle = self.idle_state();
        let method = self.vault().method();
        // 节点的实测出口（D127）：载入配置时一起读回来，卸下时清空
        let measured = if loaded.is_some() { self.measured_load() } else { Default::default() };
        // 设备绑定模式下记下这次开机用的上联 MAC，口令模式下不留（D74）
        let loaded = loaded.map(|(mut m, generation)| {
            if uplink::reconcile(&mut m, method, self.cfg.wifi_uplink_dev.as_deref(), uplink::current_mac) {
                if let Err(e) = self.vault().save(&m) {
                    log(format!("保存上联 MAC 失败：{e}"));
                }
            }
            (m, generation)
        });
        let (start, model, emergency, x) = {
            let mut g = self.lock();
            if !still() {
                log("解锁期间锁定或清除过：不载入配置");
                return Ok(());
            }
            g.status.unlock_method = method;
            // 首次配置之前设的上联口方式（可能有宽带账号）只在没锁定、还没有配置时有效：
            // 装上配置或者锁定、清除时都丢掉
            g.pending_uplink.clear();
            g.pending_wifi.clear();
            g.measured = measured;
            g.measured_gen += 1;
            g.country_applied.clear();
            g.measured_dirty = false;
            g.measured_saved = None;
            g.measured_counts = (0, 0);
            let emergency = g.emergency;
            let start = loaded.is_some() && !emergency;
            match loaded {
                Some((m, generation)) => {
                    log(format!("载入配置（第 {generation} 代）"));
                    // 紧急断网是用户的意思，重启以后照样开着（§12.2）
                    if m.lockdown {
                        log("紧急断网还开着");
                    }
                    g.status.locked = m.lockdown || g.status.locked;
                    g.model = Some(m);
                    if !emergency {
                        Self::set_state(&mut g, State::Starting, "");
                    }
                }
                None => {
                    g.model = None;
                    g.engine_wanted = false;
                    g.status.exit_ip = None;
                    // 检查到的更新属于解锁以后（D97，updates.rs）
                    g.status.updates = Default::default();
                    if !emergency {
                        Self::set_state(&mut g, idle, "");
                    }
                }
            }
            (start, g.model.clone(), emergency, Self::extras(&g))
        };
        if start {
            // 开机、解锁以后：引擎核对通过时经隧道对一次时（clock.rs）
            self.clock_want_sync();
            // 订阅定时更新（D89）：开机、解锁以后从头来（进入已保护状态 2–3 小时后第一次检查）；锁定、清除以后停下。
            // 上次检查的结果只在内存里，一并清掉
            self.sub_restart();
        } else {
            self.sub_idle();
        }
        // 管理界面记着的订阅更新预览（带凭据的整份配置）作废
        self.clear_previews();
        // 先把集合（包括紧急断网）设好，再让引擎起来：任何客户端流量都要等这一步。
        // 紧急断网开着、集合却没设上：不起引擎（没有引擎就没有能出去的路）
        let res = self.apply_desired_if(model.as_ref(), &x, &still);
        {
            let mut g = self.lock();
            if start && still() && !g.emergency && g.model.is_some() && (res.is_ok() || !g.status.locked) {
                g.engine_wanted = true;
            }
            self.cv.notify_all();
        }
        if !emergency && !self.lock().emergency {
            // ULA 前缀、手动地址、宽带账号都只在解锁后才设到系统上；锁定时撤掉（D74、D75）。
            // 排在集合之后：拨号要先在网卡层放行 PPPoE 帧。用 WiFi 上联的先扫一次、挑好要连的网络（§6.8）
            if let Some(m) = &model {
                self.wlup_prepare(m, &still);
            }
            self.apply_netcfg_if(model.as_ref(), &still);
            if model.as_ref().is_some_and(|m| !m.uplink_addr.is_empty()) && self.cfg.net_hook.is_some() {
                self.wait_uplink_while(Duration::from_secs(25), &still);
            }
        } else if model.is_none() {
            // 紧急状态下锁定、清除：解锁后才有的设置（手动地址、ULA 前缀、宽带账号的选项文件）照样撤掉，只是不让 netifd
            // 重新加载（net_hook 带 --no-reload），恢复或重启时生效（发现 39 的 H2、M1）
            self.apply_netcfg(None);
        } else if still() {
            // 紧急状态下载入了配置（解锁和紧急断网碰在了一起）：解锁后的设置等恢复时再设
            self.lock().net_reload_due = true;
        }
        res
    }

    /// 首次启动向导：选解锁方式、设管理员口令（§12.2）。之后用 apply 写入第一份配置。
    /// 成功时返回一个会话，向导接着往下走。
    ///
    /// 紧急状态下也可以（发现 39 的 M2）：紧急状态下做了紧急清除，设备回到了首次启动，不初始化就没有会话，
    /// 管理界面上连"恢复"都按不了。初始化只设口令、不载入任何配置；紧急状态照样挡着一切出口（引导解析、
    /// 配置事务、改 WiFi 都拒绝），恢复以后向导接着往下走
    pub fn init(&self, method: Method, password: &str) -> Result<String, TxnError> {
        if password.chars().count() < MIN_PASSWORD {
            return Err(TxnError::new("password_too_short"));
        }
        // 新固件试用期里不初始化（§14.5）：会盖掉 TPM 里原来的设备密钥，退回原来的系统以后解不开
        if self.slot_trial() {
            return Err(TxnError::new("busy"));
        }
        if method == Method::Device {
            self.refresh_device_unlock();
        }
        let sgen = self.sessions().generation();
        self.vault().init(method, password).map_err(vault_err)?;
        self.lock().status.device_key_remaining = false;
        log(format!("已初始化，解锁方式：{method:?}"));
        self.install(None, 0).map_err(TxnError::new)?;
        self.new_session_if_gen(sgen)
    }

    /// 输入管理员口令解锁，载入配置、启动引擎；返回一个会话。已经解锁时照样检查口令
    /// （不然谁都能用 unlock 换到一个会话），只是不再载入。
    ///
    /// 紧急状态下拒绝（emergency）：紧急状态说明 guard 被人改过，这时不把配置解密到内存里。要恢复的人用 login
    /// 拿会话（不解锁、不载入），按"恢复"；恢复以后再解锁（发现 39 的 M2）
    pub fn unlock(self: &Arc<Self>, password: &str) -> Result<String, TxnError> {
        if self.lock().emergency {
            return Err(TxnError::new("emergency"));
        }
        let sgen = self.sessions().generation();
        let since = self.unload_seq();
        let loaded = self.password_checked(|| {
            let mut v = self.vault();
            // 已经解锁；或者等着检查口令的时候锁定过：只检查口令，不解锁。没变就解锁：之后的锁定要等这把锁，
            // 会把这里拿到的数据密钥丢掉
            if v.unlocked() || self.unload_seq() != since {
                v.verify_login(password).map(|_| None)
            } else {
                v.unlock(password).and_then(|_| v.load()).map(Some)
            }
        })?;
        if self.lock().emergency {
            if loaded.is_some() {
                self.vault().lock();
            }
            return Err(TxnError::new("emergency"));
        }
        if let Some(loaded) = loaded {
            self.install(loaded, since).map_err(TxnError::new)?;
        }
        // 这期间被锁定、清除了：没有解锁，不签发会话
        if self.unload_seq() != since {
            return Err(TxnError::new("session_invalidated"));
        }
        self.new_session_if_gen(sgen)
    }

    /// 立即锁定：丢掉内存里的密钥，停引擎，清空白名单，擦掉 tmpfs 里解密出来的引擎配置。
    /// 紧急状态下也可以（发现 39 的 M1）：丢掉数据密钥正是防守的一步。紧急状态下撤掉解锁后才有的网络设置时
    /// 只改配置、不让 netifd 重新加载（install、net_hook），恢复时生效
    pub fn lock_now(&self) -> Result<(), TxnError> {
        // 进行中的固件安装先取消（§14.2）：锁定是防守的一步，不因为安装占着配置事务而 busy。取消以后安装的线程
        // 很快放开事务（sysupgrade 被结束，各步之间都查取消），等它一会儿
        if self.firmware_cancel(super::firmware::CANCEL_LOCK, "锁定") {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut g = self.lock();
            while g.txn {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                g = self.cv.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        {
            let mut g = self.lock();
            if g.txn || g.boot.is_some() {
                return Err(TxnError::new("busy"));
            }
            g.txn = true;
            self.bump_vault_epoch(&mut g);
            // 订阅定时更新正在拉取：中止，结果丢弃（D89）。配置即将卸下：之后的检查看得到，不会再开始
            self.abort_sub_fetch(&mut g, "锁定");
        }
        self.sessions().clear();
        // 节点的实测出口还没写的，用数据密钥写进存储以后再丢掉密钥（D127）
        self.measured_flush(true);
        {
            let mut v = self.vault();
            v.lock();
            self.unload_seq.fetch_add(1, Ordering::SeqCst);
        }
        let res = self.install(None, 0).map_err(TxnError::new);
        self.wait_engine_stopped(Duration::from_secs(4));
        // 内核节点的接口里有私钥（D137）：锁定以后不留
        self.kwg_down();
        self.scrub_run_dir();
        {
            let mut g = self.lock();
            g.txn = false;
            self.cv.notify_all();
        }
        res
    }

    /// 换管理员口令和/或解锁方式：生成新的数据密钥重新加密（§11.7）。新口令不能是胁迫口令（password_is_duress，D134）
    pub fn rekey(self: &Arc<Self>, password: &str, new_password: &str, method: Method) -> Result<(), TxnError> {
        if new_password.chars().count() < MIN_PASSWORD {
            return Err(TxnError::new("password_too_short"));
        }
        // 新固件试用期里不换（§14.5）：退回原来的系统时，那边的 keystore、TPM 里的设备密钥还是原来的。
        // 先照常认口令：输入的是胁迫口令时照样清除（和别处一样）
        if self.slot_trial() {
            self.password_checked(|| self.vault().verify_login(password).map(|_| ()))?;
            return Err(TxnError::new("busy"));
        }
        if method == Method::Device {
            self.refresh_device_unlock();
        }
        // 口令检查经过限速器；失败后的延迟在放开事务之后才等
        let mut l = self.limiter();
        // 占住事务：换密钥要几秒（Argon2），这期间不能有 apply 写进新配置，否则这里会用旧配置把它盖掉
        let epoch = {
            let mut g = self.lock();
            if g.emergency {
                return Err(TxnError::new("emergency"));
            }
            if g.txn || g.boot.is_some() {
                return Err(TxnError::new("busy"));
            }
            g.txn = true;
            g.vault_epoch
        };
        // 换成设备绑定：从此固定现在的 MAC；换成口令：不再保存，下次开机换新的（D74）。和新密钥一起保存
        let res = self.vault().rekey(password, new_password, method, |m| {
            uplink::reconcile(m, Some(method), self.cfg.wifi_uplink_dev.as_deref(), uplink::current_mac);
        });
        {
            let mut g = self.lock();
            g.txn = false;
            self.cv.notify_all();
        }
        let saved = self.settle(&mut l, res)?;
        drop(l);
        log(format!("已换新的数据密钥，解锁方式：{method:?}"));
        // 口令换了：所有会话作废，要用新口令重新登录
        self.sessions().clear();
        let mut g = self.lock();
        if g.vault_epoch == epoch && !g.emergency {
            g.status.unlock_method = Some(method);
            if saved.is_some() {
                g.model = saved;
            }
            // 换数据密钥时擦掉了旧密钥加密的实测结果（vault.rs）：内存里的用新密钥重新写一次
            if !g.measured.is_empty() {
                g.measured_dirty = true;
                g.measured_saved = None;
            }
        }
        Ok(())
    }

    /// 紧急清除（S7）：擦掉密钥、全部加密配置和 tmpfs 里的引擎配置，回到首次启动状态。
    /// 已经登录（`authed`，界面上"按住 3 秒"的按钮）时不要口令；没有会话时要管理员口令。
    /// 引导解析正在进行就立刻关掉（D76）；所有会话作废。
    pub fn wipe(self: &Arc<Self>, password: Option<&str>, authed: bool) -> Result<(), TxnError> {
        if authed {
            if !self.vault().initialized() {
                return Err(vault_err(VaultError::NotInitialized));
            }
        } else {
            // 输入的是胁迫口令时照样清除（settle 在后台做），回复是口令不对
            self.password_checked(|| self.vault().verify_login(password.unwrap_or("")).map(|_| ()))?;
        }
        self.wipe_start();
        self.wipe_finish()
    }

    fn wipe_marker(&self) -> std::path::PathBuf {
        self.cfg.state_dir.join(WIPE_MARKER)
    }

    /// 紧急清除的第一步（普通的清除和胁迫口令共用，D134）：记下"开了头"，删掉密钥、keystore、加密配置，
    /// 会话作废，进行中的固件升级取消。外面看不出来：引擎照常跑、状态不变、WiFi 和证书不动。日志只有和普通清除一样的一行
    fn wipe_start(&self) {
        let _ = fs::create_dir_all(&self.cfg.state_dir);
        if let Err(e) = sys::write_atomic(&self.wipe_marker(), b"", 0o600) {
            log(format!("紧急清除：写开头的标记失败：{e}"));
        }
        log("紧急清除");
        // 进行中的固件升级先取消：它的备份里是清除之前的加密配置和 keystore，不能带进新固件（firmware.rs）
        self.firmware_cancel(super::firmware::CANCEL_WIPE, "紧急清除");
        // 另一个根分区（§14.5）：引导分区上的备份擦掉，以后只启动正在运行的系统，另一个清零。新固件试用期里
        // 做清除，不这样的话看门狗会把设备带回原来的系统、原来的数据
        self.slots_wipe();
        self.sessions().clear();
        self.vault().begin_wipe();
    }

    /// 紧急清除的第二步：停下一切、回到首次启动、上联口和 WiFi 回到出厂、换证书，最后删掉开头的标记
    fn wipe_finish(&self) -> Result<(), TxnError> {
        self.abort_bootstrap();
        self.portal_abort("紧急清除");
        self.sessions().clear();
        {
            let mut g = self.lock();
            self.bump_vault_epoch(&mut g);
            // 存储在 wipe_start 里已经打不开了：手里还有配置的解锁都在这以前记下的 unload_seq
            self.unload_seq.fetch_add(1, Ordering::SeqCst);
            g.model = None;
            g.engine_wanted = false;
            g.status.exit_ip = None;
            g.status.updates = Default::default();
            g.pending_uplink.clear();
            g.pending_wifi.clear();
            // 紧急断网的开关也回到出厂（关）：它是用户的配置，不关的话清除以后向导的引导解析被拒绝
            // （bootstrap_not_allowed），没有配置时网段 1 的 DNS、ICMP 也一直被挡着（发现 39 的 L1）
            g.status.locked = false;
            // 订阅定时更新正在拉取：中止，结果丢弃（D89）
            self.abort_sub_fetch(&mut g, "紧急清除");
            self.cv.notify_all();
        }
        self.clear_previews();
        self.wait_engine_stopped(Duration::from_secs(4));
        // 内核节点的接口里有私钥（D137）：引擎没在 4 秒里停下也删掉，在删存储之前
        self.kwg_down();
        let report = self.vault().wipe();
        if report.device_key_remaining {
            log(format!("紧急清除：TPM 里的设备密钥没能删掉（{:?}），其余已经清除", report.device_key_error));
        }
        self.lock().status.device_key_remaining = report.device_key_remaining;
        self.scrub_run_dir();
        let res = self.install(None, 0).map_err(TxnError::new);
        // 上联口回到 DHCP、宽带账号的选项文件删掉；WiFi 也回到设置用 WiFi（铭牌上或镜像里的，§11.7），界面语言重新选。
        // 紧急状态下照样做（发现 39 的 H2），只是只改配置、不让 netifd 重新加载（net_hook、wifi_reset 带 --no-reload，
        // 重新加载会重新拉起关掉的上联口），恢复或重启时生效
        self.reset_netcfg();
        self.wifi_reset();
        let _ = fs::remove_file(self.language_file());
        self.lock().status.language = None;
        // 管理界面的证书也换掉（§11.7）：删掉私钥和证书，privweb 看到文件没了就生成新的
        if let Some(dir) = &self.cfg.web_cert_dir {
            vault::shred(&dir.join(super::WEB_CERT_FILE));
            vault::shred(&dir.join(super::WEB_KEY_FILE));
        }
        let _ = fs::remove_file(self.wipe_marker());
        res
    }

    /// 启动时：上一次紧急清除开了头、没做完（做到一半断电、崩溃，D134）：接着做完。这时引擎还没起来
    pub(super) fn finish_interrupted_wipe(&self) {
        if !self.wipe_marker().exists() {
            return;
        }
        log("紧急清除：上次没有做完，接着做完");
        self.slots_wipe();
        self.vault().begin_wipe();
        if let Err(e) = self.wipe_finish() {
            log(format!("紧急清除：{}", e.code));
        }
    }

    /// 设置、更换（`Some`）或删除（`None`）胁迫口令（D37、D134）。要管理员口令（经限速器；输入的是胁迫口令时
    /// 和别处一样，回复口令不对、在后台清除）。胁迫口令要和管理员口令明显不同（duress_same）。设没设不记在任何
    /// 地方（状态、视图里都没有），界面只给"设置或更换"和"删除"
    pub fn duress_set(self: &Arc<Self>, password: &str, duress: Option<&str>) -> Result<(), TxnError> {
        if let Some(d) = duress {
            if d.chars().count() < MIN_PASSWORD {
                return Err(TxnError::new("password_too_short"));
            }
            if too_close(password, d) {
                return Err(TxnError::new("duress_same"));
            }
        }
        if self.lock().emergency {
            return Err(TxnError::new("emergency"));
        }
        // 新固件试用期里不设（§14.5）：退回原来的系统以后，那边的 keystore 里没有它。先照常认口令（胁迫口令照样清除）
        if self.slot_trial() {
            self.password_checked(|| self.vault().verify_login(password).map(|_| ()))?;
            return Err(TxnError::new("busy"));
        }
        // 不写日志：日志里也不能看出设没设过
        self.password_checked(|| self.vault().set_duress(password, duress))
    }

    /// 启动时：存储里、内存盘里 write_atomic 留下的临时文件（上一次写到一半断电、崩溃时留下的）擦掉（发现 39 的 L3）
    pub(super) fn tidy_leftovers(&self) {
        let n = self.vault().remove_leftovers();
        if n > 0 {
            log(format!("擦掉了存储里上次没写完的 {n} 个临时文件"));
        }
        self.scrub_run_leftovers();
    }

    /// 内存盘里解密出来的引擎配置写到一半留下的临时文件
    fn scrub_run_leftovers(&self) {
        for f in RUN_SECRETS {
            for p in sys::atomic_leftovers(&self.cfg.run_dir, Some(f)) {
                vault::shred(&p);
            }
        }
    }

    /// tmpfs 里解密出来的东西：引擎配置（含凭据）、引擎日志（可能含节点地址），连同写引擎配置时留下的临时文件。
    pub(super) fn scrub_run_dir(&self) {
        for f in RUN_SECRETS {
            vault::shred(&self.cfg.run_dir.join(f));
        }
        self.scrub_run_leftovers();
        // Tailscale 节点的状态（节点的私钥，D86）：锁定、紧急清除时一并擦掉，下次用预授权密钥重新注册
        self.tidy_ts_state(vec![]);
    }
}

/// 胁迫口令和管理员口令是不是太像（D134）：一样（不分大小写）、一个包含另一个、或者只差两个字符以内。
/// 管理员口令输错一点就对上胁迫口令的话，就是一次没法挽回的清除
fn too_close(admin: &str, duress: &str) -> bool {
    let a: Vec<char> = admin.to_lowercase().chars().collect();
    let d: Vec<char> = duress.to_lowercase().chars().collect();
    let (sa, sd): (String, String) = (a.iter().collect(), d.iter().collect());
    sa.contains(&sd) || sd.contains(&sa) || edit_distance(&a, &d) <= 2
}

/// 两串字符的编辑距离（插入、删除、替换各算 1）
fn edit_distance(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::too_close;

    #[test]
    fn duress_must_differ_clearly_from_the_admin_password() {
        for (a, d) in [
            ("correct horse", "correct horse"),
            ("correct horse", "Correct Horse"),
            ("correct horse", "correct horse!"),
            ("correct horse", "my correct horse 2"),
            ("correct horse", "correct hrose"),
            ("correct horse", "corect horse1"),
            ("correct horse battery", "horse"),
        ] {
            assert!(too_close(a, d), "{a} / {d}");
        }
        for (a, d) in [("correct horse", "battery staple"), ("correct horse", "correct mouse 7")] {
            assert!(!too_close(a, d), "{a} / {d}");
        }
    }
}
