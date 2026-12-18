//! 引擎升级（DESIGN.md §14.1、D84）：检查有没有新版本、安装、失败时自动换回。
//!
//! 都由用户在"系统"页明确操作（v0.1 不自动安装）。经系统线路的隧道联网（privparse，和拉订阅一样的沙箱），
//! privd 验签、核对哈希；新版本装在旧版本旁边，经配置事务切换，健康检查不过就换回原来的版本。
//!
//! 安装分几步，每一步的状态都写在 privd 的状态里（界面照着显示，不编造步骤）：
//! 1. downloading：重新拉清单和签名、验签，核对版本和序号还是用户看到的那个；拉引擎文件
//! 2. verifying：大小、SHA-256 和清单一致
//! 3. installing：写进引擎目录（还不切换）；新引擎报的版本和清单一致；同一次 `version` 的输出里有必需的
//!    编译标签（`release::REQUIRED_TAGS`）；用它检查现在的配置（`check`）；确认它是打过补丁的版本
//!    （`patched_probe`）。这几项都以引擎用户运行新引擎（engine_exec.rs），从不以 root
//! 4. switching：配置事务里换成新引擎重启，核对选择器、健康检查；通过才把 current 指过去
//!
//! 结果：done（已更新）、rolled_back（换回了原来的版本，写明原因）、failed（什么都没变，写明原因）
//!
//! 任何一步断电或 privd 被杀：current 还指着原来的版本（新版本还没切换过去），或者已经完整地指着新版本；
//! 开机时 engines::Store::resolve 只认验证得过的版本。

use super::engine_exec::{self, Ran};
use super::engines::{Engine, Store};
use super::import::RunError;
use super::sys;
use super::{log, Daemon, TxnError};
use crate::parse::release::{split_output_detail, stderr_detail, ReleaseHeader, ReleaseRequest, EXIT_TOO_SLOW};
use crate::release::{self, Manifest};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 发布目录里的文件名（D95：引擎叫 mask-tunnel）
pub const MANIFEST_FILE: &str = "mask-tunnel.json";
pub const SIGNATURE_FILE: &str = "mask-tunnel.json.sig";
/// 日志里的"谁在拉"
const WHAT: &str = "引擎升级";
/// 拉清单、签名的总时限；引擎文件的总时限（另有 privparse 里的最低速度）。固件升级用同样的时限（firmware.rs）
pub(super) const SMALL_DEADLINE: Duration = Duration::from_secs(60);
pub(super) const BINARY_DEADLINE: Duration = Duration::from_secs(900);
/// 流式下载引擎二进制时的 CPU 时间上限（秒）：允许大文件经 TLS 解密，不受小文件解析 30 秒限制
const BINARY_CPU_SECS: u64 = 300;
/// 拉清单、签名时的 CPU 时间上限（秒），和别的 privparse 任务一样
const SMALL_CPU_SECS: u64 = 30;
/// JSON 头行上限
const MAX_RELEASE_HEAD_LINE: usize = 4096;
/// 新版本要占的空间之外，可写分区至少还要剩这么多
const SPARE_BYTES: u64 = 16 << 20;
/// 打补丁的检查：新引擎在预先建好的 TUN 上至少要活这么久
const PROBE_TIME: Duration = Duration::from_secs(3);
/// 检查用的 TUN 网卡
pub const PROBE_TUN: &str = "tun-probe";

/// 正在用的引擎（状态里给界面）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    pub version: String,
    pub counter: u64,
    /// 固件自带的（没有升级过，或者升级的版本用不了）
    pub bundled: bool,
}

/// 一次检查或安装的进度和结果
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStatus {
    /// downloading、verifying、installing、switching；结束：done、rolled_back、failed
    pub state: String,
    pub version: String,
    pub counter: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// 每天的检查按"安全更新自动安装"装的（D97，§14.3）；用户点"安装"的没有这一项
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
}

impl UpgradeStatus {
    pub fn running(&self) -> bool {
        matches!(self.state.as_str(), "downloading" | "verifying" | "installing" | "switching")
    }
}

/// 检查的结果
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Available {
    pub version: String,
    pub counter: u64,
    pub size: u64,
    /// 清单标着安全更新（D97）：界面醒目标出；开着"安全更新自动安装"时每天的检查自动装
    #[serde(default)]
    pub security: bool,
}

impl From<&Engine> for EngineStatus {
    fn from(e: &Engine) -> Self {
        EngineStatus { version: e.version.clone(), counter: e.counter, bundled: e.bundled }
    }
}

/// 状态里给界面的错误只留码（"码: 细节"的细节可能是路径、命令输出，已经进了日志）。
/// 不在 UPGRADE_ERRORS 里的码只可能来自 privparse 的结果（它处理网上来的数据，按可能被攻破对待）：
/// 记日志，换成 release_fetch_failed，界面上不会出现翻译不了的东西
fn status_code(code: &str) -> String {
    known_code(WHAT, code, UPGRADE_ERRORS)
}

/// 同上，按给定的码表（固件升级用 firmware.rs 的 FIRMWARE_ERRORS）
pub(super) fn known_code(what: &str, code: &str, known: &[&str]) -> String {
    let bare = code.split(':').next().unwrap_or("").trim();
    if known.contains(&bare) {
        bare.to_string()
    } else {
        log(format!("{what}：不认识的错误码 {}，按 release_fetch_failed 报告", log_code(bare)));
        "release_fetch_failed".into()
    }
}

/// 日志里的码：可能来自 privparse（按可能被攻破对待），带引号、最多 64 个字符
fn log_code(code: &str) -> String {
    format!("{:?}", code.chars().take(64).collect::<String>())
}

/// privparse 没有正常给出结果时的码（状态里）
fn run_error_code(e: &RunError) -> TxnError {
    match e {
        RunError::Timeout => TxnError::new("release_timeout"),
        RunError::TooLarge => TxnError::new("release_too_large"),
        RunError::Start(e) => TxnError::new(format!("privparse_start_failed: {e}")),
        RunError::Sandbox(_) => TxnError::new("sandbox_violation"),
        RunError::Aborted | RunError::Failed => TxnError::new("release_fetch_failed"),
    }
}

/// 同上，给日志：怎么了
fn run_error_text(e: &RunError) -> &'static str {
    match e {
        RunError::Timeout => "到了总时限还没拉完，已结束它",
        RunError::TooLarge => "的输出超过上限",
        RunError::Start(_) => "没有启动",
        RunError::Sandbox(_) => "被沙箱终止",
        RunError::Aborted => "被中止",
        RunError::Failed => "异常退出",
    }
}

/// 安装结束时可能写进状态 engine_upgrade.error 的码（去掉细节以后）。界面要能翻译每一个：
/// privweb/tests/i18n_codes.rs 查两种语言的翻译表里都有
pub const UPGRADE_ERRORS: &[&str] = &[
    // 能不能升级、现在的状态
    "engine_upgrade_unavailable",
    "release_key_missing",
    "release_url_missing",
    "not_initialized",
    "locked",
    "no_config",
    "no_system_line",
    "emergency",
    "aborted",
    "busy",
    // 拉发布文件（privd 这边、privparse 那边）
    "release_timeout",
    "release_too_large",
    "release_too_slow",
    "release_fetch_failed",
    "release_redirect_refused",
    "privparse_start_failed",
    "privparse_result_invalid",
    "sandbox_violation",
    "invalid_url",
    "unsupported_url_scheme",
    "fetch_blocked_address",
    "bad_request",
    "input_too_large",
    // 清单、序号、文件
    "release_signature_invalid",
    "release_manifest_invalid",
    "release_no_artifact",
    "release_needs_newer_privd",
    "release_changed",
    "release_expired",
    "release_older",
    "release_not_newer",
    "release_storage_full",
    "release_hash_mismatch",
    "release_storage_failed",
    // 新引擎本身
    "release_version_mismatch",
    "release_missing_tags",
    "release_config_check_failed",
    "release_not_patched",
    // 切换
    "health_check_failed",
    "engine_start_failed",
];

/// 测试构建才有：在某一步故意让 privd 崩溃，测"任何一步断电都还能用"（模拟环境用 run 目录里的
/// test-crash-at 文件点名是哪一步）。固件里的 privd 没有这个（firmware/build.sh 检查 build-info）
#[cfg(feature = "test-hooks")]
pub(super) fn crash_point(run_dir: &Path, step: &str) {
    if fs::read_to_string(run_dir.join("test-crash-at")).is_ok_and(|s| s.trim() == step) {
        log(format!("测试：在 {step} 这一步让 privd 崩溃"));
        std::process::abort();
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(super) fn crash_point(_run_dir: &Path, _step: &str) {}

/// 测试构建才有：在某一步停住（run 目录里的 test-hold-at 写着这一步），直到测试删掉那个文件（最多 2 分钟）。
/// 停住时写一个 test-held，测试据此知道到了这一步，好在这时候做别的事（紧急清除、紧急状态）
#[cfg(feature = "test-hooks")]
pub(super) fn hold_point(run_dir: &Path, step: &str) {
    let f = run_dir.join("test-hold-at");
    if !fs::read_to_string(&f).is_ok_and(|s| s.trim() == step) {
        return;
    }
    log(format!("测试：在 {step} 这一步停住"));
    let _ = fs::write(run_dir.join("test-held"), step);
    let deadline = Instant::now() + Duration::from_secs(120);
    while f.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(run_dir.join("test-held"));
}

#[cfg(not(feature = "test-hooks"))]
pub(super) fn hold_point(_run_dir: &Path, _step: &str) {}

impl Daemon {
    fn store(&self) -> Result<Store, TxnError> {
        let dir = self.cfg.engine_dir.clone().ok_or_else(|| TxnError::new("engine_upgrade_unavailable"))?;
        let keys = release::trusted_keys();
        if keys.is_empty() {
            return Err(TxnError::new("release_key_missing"));
        }
        Ok(Store::new(&dir, keys))
    }

    pub(super) fn release_url(&self) -> Result<String, TxnError> {
        let u = self.cfg.release_url.clone().ok_or_else(|| TxnError::new("release_url_missing"))?;
        Ok(if u.ends_with('/') { u } else { format!("{u}/") })
    }

    fn release_request(&self, file: &str, max: u64) -> Result<Vec<u8>, TxnError> {
        let m = self.current_model()?;
        let req = ReleaseRequest {
            url: format!("{}{file}", self.release_url()?),
            max_bytes: max,
            socks: self.system_socks(&m).ok_or_else(|| TxnError::new("no_system_line"))?,
            extra_ca_pem: self.parse_extra_ca_pem(),
        };
        Ok(serde_json::to_vec(&req).unwrap())
    }

    /// 经系统线路（隧道）拉一个发布文件（小的：清单、签名）。`what`：日志里说是谁在拉（引擎升级、固件升级）。
    /// 失败时日志里记下是哪个文件、码和 privparse 报的细节（哪一步、什么错误；不含地址），状态里只放码
    pub(super) fn fetch_release(
        &self,
        what: &str,
        file: &str,
        max: u64,
        deadline: Duration,
    ) -> Result<Vec<u8>, TxnError> {
        let input = self.release_request(file, max)?;
        let t = Instant::now();
        let limit = max + 4096;
        let ran = self.run_sandboxed_stream(
            super::import::Sandbox {
                uid: self.cfg.privparse_uid,
                args: &["--release"],
                deadline: Instant::now() + deadline,
                abort: None,
                cpu_secs: SMALL_CPU_SECS,
            },
            input,
            move |mut stdout| {
                let mut buf = Vec::new();
                let _ = (&mut stdout).take(limit + 1).read_to_end(&mut buf);
                buf
            },
        );
        let (out, status, stderr) = ran.map_err(|e| {
            let code = run_error_code(&e);
            log(format!(
                "{what}：拉 {file} 失败（{}），privparse {}（{} 秒）",
                code.code,
                run_error_text(&e),
                t.elapsed().as_secs()
            ));
            code
        })?;
        // 开始传输以后出错（断连、太慢）：privparse 以专门的退出码退出，细节在它的标准错误里
        if !status.success() || out.len() as u64 > limit {
            let code = if status.code() == Some(EXIT_TOO_SLOW) { "release_too_slow" } else { "release_fetch_failed" };
            log(format!(
                "{what}：拉 {file} 失败（{code}），privparse 退出（{status}，输出 {} 字节）：{}（{} 秒）",
                out.len(),
                stderr_detail(&stderr).map(|d| format!("{d:?}")).unwrap_or_else(|| "没有给出细节".into()),
                t.elapsed().as_secs()
            ));
            return Err(TxnError::new(code));
        }
        split_output_detail(&out).map_err(|(code, detail)| {
            log(format!(
                "{what}：拉 {file} 失败（{}）：{}（{} 秒）",
                log_code(&code),
                detail.as_deref().map(|d| format!("{d:?}")).unwrap_or_else(|| "privparse 没有给出细节".into()),
                t.elapsed().as_secs()
            ));
            TxnError::new(code)
        })
    }

    /// 经系统线路（隧道）流式拉取一个大文件（引擎文件、固件镜像）到 `dest`，边写边算 SHA-256，不在内存里缓整份文件。
    /// 返回 `(写入字节数, 小写十六进制 SHA-256)`。失败时日志里记下码、privparse 报的细节和 privd 这边收到了多少字节
    pub(super) fn fetch_release_to_file(
        &self,
        what: &str,
        file: &str,
        max: u64,
        deadline: Duration,
        dest: &Path,
    ) -> Result<(u64, String), TxnError> {
        let input = self.release_request(file, max)?;
        let dest_path = dest.to_path_buf();
        let received = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = Arc::clone(&received);
        let t = Instant::now();
        let ran = self.run_sandboxed_stream(
            super::import::Sandbox {
                uid: self.cfg.privparse_uid,
                args: &["--release"],
                deadline: Instant::now() + deadline,
                abort: None,
                cpu_secs: BINARY_CPU_SECS,
            },
            input,
            move |stdout| -> Result<(u64, u64, String), (String, Option<String>)> {
                let invalid = || ("privparse_result_invalid".to_string(), None);
                let mut br = BufReader::new(stdout);
                let mut line = Vec::new();
                let n = br
                    .by_ref()
                    .take(MAX_RELEASE_HEAD_LINE as u64 + 1)
                    .read_until(b'\n', &mut line)
                    .map_err(|_| invalid())?;
                if n == 0 || line.len() > MAX_RELEASE_HEAD_LINE || !line.ends_with(b"\n") {
                    return Err(invalid());
                }
                let h: ReleaseHeader = serde_json::from_slice(&line[..line.len() - 1]).map_err(|_| invalid())?;
                if let Some(e) = h.error {
                    return Err((e, h.detail));
                }
                let declared = h.size.ok_or_else(invalid)?;
                if declared > max {
                    return Err(("release_too_large".into(), Some(format!("declared {declared} > limit {max}"))));
                }
                let storage =
                    |e: std::io::Error| ("release_storage_failed".to_string(), Some(format!("{:?}", e.kind())));
                let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&dest_path).map_err(storage)?;
                let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
                let mut buf = [0u8; 65536];
                let mut written = 0u64;
                loop {
                    let k = match br.read(&mut buf) {
                        Ok(k) => k,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            let d = format!("read from privparse: {:?}", e.kind());
                            return Err(("release_fetch_failed".to_string(), Some(d)));
                        }
                    };
                    if k == 0 {
                        break;
                    }
                    written += k as u64;
                    counter.store(written, std::sync::atomic::Ordering::Relaxed);
                    if written > declared {
                        return Err((
                            "release_too_large".into(),
                            Some(format!("more than the declared {declared} bytes")),
                        ));
                    }
                    f.write_all(&buf[..k]).map_err(storage)?;
                    ctx.update(&buf[..k]);
                }
                f.sync_all().map_err(storage)?;
                Ok((declared, written, release::hex(ctx.finish().as_ref())))
            },
        );
        let got = || received.load(std::sync::atomic::Ordering::Relaxed);
        let (stream_res, status, stderr) = ran.map_err(|e| {
            let code = run_error_code(&e);
            log(format!(
                "{what}：拉 {file} 失败（{}），privparse {}；privd 收到 {} 字节（{} 秒）",
                code.code,
                run_error_text(&e),
                got(),
                t.elapsed().as_secs()
            ));
            code
        })?;
        let detail = stderr_detail(&stderr);
        // 消费线程因写盘失败、超限先返回并关上管道时，privparse 因 EPIPE 以退出码 3 退出：这时先报消费线程明确的原因，免得被掩盖
        let consumer_first = matches!(&stream_res, Err((c, _)) if c != "release_fetch_failed" || status.success());
        // 流式传输开始后再出错（太慢、断连）时 privparse 以专门的退出码退出，优先按退出码报原因
        if !status.success() && !consumer_first {
            let code = match status.code() {
                Some(EXIT_TOO_SLOW) => "release_too_slow",
                _ => "release_fetch_failed",
            };
            log(format!(
                "{what}：拉 {file} 失败（{code}），privparse 退出（{status}）：{}；privd 收到 {} 字节（{} 秒）",
                detail.as_deref().map(|d| format!("{d:?}")).unwrap_or_else(|| "没有给出细节".into()),
                got(),
                t.elapsed().as_secs()
            ));
            return Err(TxnError::new(code));
        }
        let (declared, written, sha) = stream_res.map_err(|(code, d)| {
            log(format!(
                "{what}：拉 {file} 失败（{}）：{}；privd 收到 {} 字节（{} 秒）",
                log_code(&code),
                d.or(detail.clone()).map(|d| format!("{d:?}")).unwrap_or_else(|| "没有给出细节".into()),
                got(),
                t.elapsed().as_secs()
            ));
            TxnError::new(code)
        })?;
        if written != declared {
            log(format!(
                "{what}：拉 {file} 失败（release_fetch_failed）：privparse 正常退出，但只收到 {written} / {declared} 字节（{} 秒）",
                t.elapsed().as_secs()
            ));
            return Err(TxnError::new("release_fetch_failed"));
        }
        Ok((written, sha))
    }

    /// 拉清单和签名、验签。返回（清单，清单原文，签名原文）
    fn fetch_manifest(&self) -> Result<(Manifest, Vec<u8>, Vec<u8>), TxnError> {
        let mb = self.fetch_release(WHAT, MANIFEST_FILE, release::MAX_MANIFEST as u64, SMALL_DEADLINE)?;
        let sig = self.fetch_release(WHAT, SIGNATURE_FILE, release::MAX_SIGNATURE as u64, SMALL_DEADLINE)?;
        let m = release::verify_manifest(&mb, &sig, &release::trusted_keys()).map_err(TxnError::new)?;
        release::check_expiry(&m, self.trusted_now()).map_err(TxnError::new)?;
        Ok((m, mb, sig))
    }

    /// 可信的"现在"（Unix 秒）：时钟经隧道对上过、或者按浏览器校准过时才有；开机以来还没校准时 None（不查有效期，§14.1）
    pub(super) fn trusted_now(&self) -> Option<u64> {
        let cv = self.clock_view();
        (cv.state != super::clock::Kind::Unsynced && cv.now >= 0).then_some((cv.now / 1000) as u64)
    }

    /// 现在用着的引擎、装过的最高序号
    fn engine_now(&self) -> (Engine, u64) {
        let e = self.engine.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let highest = self.store().map(|s| s.highest(&self.bundled_engine)).unwrap_or(self.bundled_engine.counter);
        (e, highest)
    }

    fn upgrade_busy(&self) -> bool {
        self.lock().status.engine_upgrade.as_ref().is_some_and(|u| u.running())
    }

    /// 检查有没有新版本（用户点"检查更新"）。None：已经是最新的
    pub fn engine_check(&self) -> Result<Option<Available>, TxnError> {
        self.require_unlocked()?;
        self.store()?;
        if self.upgrade_busy() {
            return Err(TxnError::new("engine_upgrade_busy"));
        }
        let r = self.fetch_manifest().and_then(|(m, _, _)| {
            let (cur, highest) = self.engine_now();
            match release::check_counter(&m, cur.counter, highest) {
                Ok(()) => {
                    let size = m.artifact().map(|a| a.size).unwrap_or(0);
                    Ok(Some(Available { version: m.version, counter: m.counter, size, security: m.security }))
                }
                Err("release_not_newer") => Ok(None),
                Err(e) => Err(TxnError::new(e)),
            }
        });
        // 检查到的结果给"系统"页和总览（D97）；拉取期间锁上了就不写。失败时保留上次检查到的
        self.upd_note("engine", &r);
        if let Ok(a) = &r {
            let mut g = self.lock();
            if g.model.is_some() {
                g.status.updates.engine = a.clone();
            }
        }
        r
    }

    /// 安装检查到的那个版本（用户点"安装"）。在后台做，进度写在状态里
    pub fn engine_install(self: &Arc<Self>, version: &str, counter: u64) -> Result<(), TxnError> {
        self.engine_install_as(version, counter, false)
    }

    /// 同上；`auto`：每天的检查按"安全更新自动安装"装的（D97）
    pub(super) fn engine_install_as(self: &Arc<Self>, version: &str, counter: u64, auto: bool) -> Result<(), TxnError> {
        // 版本号会写进状态、给界面：和清单里的版本号一样的规则，不合格的直接拒绝（不往状态里放）
        if !release::version_ok(version) || counter == 0 {
            return Err(TxnError::new("bad_request"));
        }
        self.require_unlocked()?;
        self.store()?;
        self.current_model()?;
        {
            let mut g = self.lock();
            if g.status.engine_upgrade.as_ref().is_some_and(|u| u.running()) {
                return Err(TxnError::new("engine_upgrade_busy"));
            }
            if g.status.firmware_upgrade.as_ref().is_some_and(|u| u.running()) {
                return Err(TxnError::new("firmware_upgrade_busy"));
            }
            g.status.engine_upgrade = Some(UpgradeStatus {
                state: "downloading".into(),
                version: version.into(),
                counter,
                error: String::new(),
                auto,
            });
        }
        let d = Arc::clone(self);
        let (version, counter) = (version.to_string(), counter);
        std::thread::spawn(move || {
            let r = d.upgrade(&version, counter);
            if let (true, Err((state, code))) = (auto, &r) {
                // 没装上：这个版本还自不自动装、什么时候再试（updates.rs）
                d.upd_auto_failed(counter, state, &status_code(code));
            }
            let mut g = d.lock();
            if r.is_ok() && g.status.updates.engine.as_ref().is_some_and(|a| a.counter <= counter) {
                // 装上了：检查到的那个版本不再提示
                g.status.updates.engine = None;
            }
            if let Some(u) = g.status.engine_upgrade.as_mut() {
                match r {
                    Ok(()) => (u.state, u.error) = ("done".into(), String::new()),
                    Err((state, code)) => {
                        log(format!("引擎升级没有完成（{state}）：{code}"));
                        (u.state, u.error) = (state.into(), status_code(&code));
                    }
                }
            }
        });
        Ok(())
    }

    fn upgrade_state(&self, state: &str) {
        if let Some(u) = self.lock().status.engine_upgrade.as_mut() {
            u.state = state.into();
        }
    }

    /// 安装的全过程。失败时返回（结果，原因）：结果是 failed（什么都没变）或 rolled_back（换回了原来的版本）
    fn upgrade(&self, version: &str, counter: u64) -> Result<(), (&'static str, String)> {
        let failed = |e: TxnError| ("failed", e.code);
        let run_dir = self.cfg.run_dir.clone();
        let store = self.store().map_err(failed)?;
        // 1. 重新拉清单：用户看到的那个版本；序号的规则再查一遍（这期间可能装过别的）
        let (m, mb, sig) = self.fetch_manifest().map_err(failed)?;
        if m.version != version || m.counter != counter {
            return Err(("failed", TxnError::new("release_changed").code));
        }
        let (cur, highest) = self.engine_now();
        release::check_counter(&m, cur.counter, highest).map_err(|e| ("failed", e.to_string()))?;
        let a = m.artifact().ok_or_else(|| ("failed", TxnError::new("release_no_artifact").code))?.clone();
        if store.free_bytes().is_some_and(|f| f < a.size + SPARE_BYTES) {
            return Err(("failed", TxnError::new("release_storage_full").code));
        }
        let tmp = store.prepare_stage(&m).map_err(|e| {
            log(format!("准备引擎暂存目录失败：{e}"));
            ("failed", TxnError::new("release_storage_failed").code)
        })?;
        let (written, sha) =
            match self.fetch_release_to_file(WHAT, &a.file, a.size, BINARY_DEADLINE, &tmp.join(super::engines::BINARY))
            {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp);
                    return Err(failed(e));
                }
            };
        crash_point(&run_dir, "downloaded");
        // 2. 大小、哈希
        self.upgrade_state("verifying");
        if written != a.size || sha != a.sha256.to_ascii_lowercase() {
            let _ = fs::remove_dir_all(&tmp);
            return Err(("failed", "release_hash_mismatch".to_string()));
        }
        // 3. 写在旧版本旁边，再检查它本身
        self.upgrade_state("installing");
        let rel = store.commit_stage(&tmp, &m, &mb, &sig, Some(&cur.path)).map_err(|e| {
            let _ = fs::remove_dir_all(&tmp);
            log(format!("写入新引擎失败：{e}"));
            ("failed", TxnError::new("release_storage_failed").code)
        })?;
        crash_point(&run_dir, "staged");
        let new_bin = rel.join(super::engines::BINARY);
        let checked = self.check_candidate(&new_bin, &m);
        if let Err(code) = checked {
            store.discard(&rel);
            return Err(("failed", code));
        }
        // 4. 切换：配置事务里换引擎重启，核对、健康检查。这期间被锁定、进了紧急状态：什么都不换
        if let Err(e) = self.require_unlocked() {
            store.discard(&rel);
            return Err(("failed", e.code));
        }
        self.upgrade_state("switching");
        let new = Engine { path: new_bin, version: m.version.clone(), counter: m.counter, bundled: false };
        match self.switch_engine(&new, &run_dir) {
            Ok(()) => {
                crash_point(&run_dir, "health_ok");
                if let Err(e) = store.activate(&rel, m.counter) {
                    // 新引擎在跑，但下次开机还会用旧的：如实报告，换回旧的（下次开机也是它）
                    log(format!("切换 current 失败：{e}"));
                    self.switch_back(&cur, &run_dir);
                    self.discard_unused(&store, &rel);
                    return Err(("rolled_back", TxnError::new("release_storage_failed").code));
                }
                crash_point(&run_dir, "activated");
                self.lock().status.engine = Some(EngineStatus::from(&new));
                store.prune();
                log(format!("引擎已升级到 {}（序号 {}）", m.version, m.counter));
                Ok(())
            }
            Err((false, code)) => {
                // 事务没开始（正忙、紧急状态）：引擎没动过。保险起见照样指回原来的引擎
                self.set_engine(&cur);
                self.discard_unused(&store, &rel);
                Err(("failed", code))
            }
            Err((true, code)) => {
                log(format!("新引擎没通过（{code}），换回 {}", cur.version));
                self.switch_back(&cur, &run_dir);
                self.discard_unused(&store, &rel);
                Err(("rolled_back", code))
            }
        }
    }

    /// 内存里的"现在用哪个引擎"
    fn set_engine(&self, e: &Engine) {
        *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = e.clone();
    }

    /// 换回原来的引擎。先在内存里指回原来的引擎文件，不管接下来事务开没开得了（紧急状态、紧急清除之后）：
    /// 新版本的目录接着就要删掉，等事务的这段时间里和以后，不论是谁重启引擎（别的配置事务、引擎崩溃后的重启、
    /// 恢复、重新配置），都只能用原来的那个
    fn switch_back(&self, cur: &Engine, run_dir: &Path) {
        self.set_engine(cur);
        hold_point(run_dir, "switch_back");
        if let Err((_, e)) = self.switch_engine(cur, run_dir) {
            log(format!("换回原来的引擎以后没通过，或者现在换不了（{e}）：下次启动引擎时用原来的"));
        }
    }

    /// 删掉没切换过去的版本；内存里的引擎还指着它时不删（不会发生：switch_back 先指回去了），只记日志
    fn discard_unused(&self, store: &Store, rel: &Path) {
        if self.engine_bin().starts_with(rel) {
            log(format!("{} 还在用，不删", rel.display()));
            return;
        }
        store.discard(rel);
    }

    /// 新引擎：报的版本和清单一致，带着必需的编译标签，能检查现在的配置，是打过补丁的版本。
    /// 都以引擎用户运行（engine_exec.rs）
    fn check_candidate(&self, bin: &Path, m: &Manifest) -> Result<(), String> {
        let out = match engine_exec::version_output(bin, self.engine_user()) {
            Some((v, out)) if v == m.version => out,
            Some((v, _)) => {
                log(format!("新引擎报的版本是 {v}，清单里是 {}", m.version));
                return Err("release_version_mismatch".into());
            }
            None => {
                log("新引擎的 version 第一行不是 \"mask-tunnel version <版本>\"（D95），或者它没有正常退出");
                return Err("release_version_mismatch".into());
            }
        };
        // 编译标签：看同一次 `version` 的 `Tags:` 一行（引擎自己报的，防的是发布流程漏了标签，§14.1）
        let missing = release::missing_tags(&out);
        if !missing.is_empty() {
            let line = if release::engine_tags(&out).is_some() { "" } else { "（输出里没有 Tags 一行）" };
            log(format!("新引擎缺少必需的编译标签{line}：{}", missing.join(",")));
            return Err("release_missing_tags".into());
        }
        let cfg = self.cfg.run_dir.join("engine.json");
        if cfg.exists() {
            engine_exec::check(bin, self.engine_user(), &cfg).map_err(|e| {
                log(format!("新引擎检查现在的配置没通过：{e}"));
                TxnError::new("release_config_check_failed").code
            })?;
        }
        self.patched_probe(bin)
    }

    /// 确认新引擎是打过 sing-tun 补丁的版本（D70）：以引擎用户、不带任何 capabilities，在 privd 预先建好、
    /// 已经启用的 TUN 网卡上启动它。没打补丁的版本要自己设 MTU，没有 CAP_NET_ADMIN 立刻失败退出
    /// （"set mtu: operation not permitted"）；打过补丁的认出网卡是预先配好的，接着运行。
    /// 检查用的网卡没有地址、没有路由，引擎的用户在 guard 里本来就只能连白名单里的入口；配置里只有一个丢弃的出站
    fn patched_probe(&self, bin: &Path) -> Result<(), String> {
        let dir = self.cfg.run_dir.join("engine-probe");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let cfg = serde_json::json!({
            "log": { "level": "warn" },
            "inbounds": [{
                "type": "tun", "tag": "probe", "interface_name": PROBE_TUN, "address": ["172.19.255.1/30"],
                "mtu": 1400, "stack": "gvisor"
            }],
            "outbounds": [{ "type": "block", "tag": "block" }],
            "route": { "final": "block" }
        });
        let path = dir.join("probe.json");
        fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
        let own = |p: &Path| {
            std::os::unix::fs::chown(p, Some(self.cfg.engine_uid), Some(self.cfg.engine_gid)).ok();
        };
        own(&dir);
        own(&path);
        self.make_probe_tun()?;
        let r = self.run_probe(bin, &path, &dir);
        let _ = sys::run("ip", &["link", "del", PROBE_TUN]);
        let _ = fs::remove_dir_all(&dir);
        r
    }

    fn make_probe_tun(&self) -> Result<(), String> {
        let _ = sys::run("ip", &["link", "del", PROBE_TUN]);
        let (u, g) = (self.cfg.engine_uid.to_string(), self.cfg.engine_gid.to_string());
        sys::run("ip", &["tuntap", "add", "dev", PROBE_TUN, "mode", "tun", "user", &u, "group", &g])?;
        sys::run("ip", &["link", "set", PROBE_TUN, "mtu", "1400", "up"])?;
        Ok(())
    }

    /// 以引擎用户在检查用的 TUN 上运行新引擎：活过 PROBE_TIME 才算（到点由 engine_exec 杀掉）
    fn run_probe(&self, bin: &Path, cfg: &Path, dir: &Path) -> Result<(), String> {
        let (c, d) = (cfg.to_string_lossy(), dir.to_string_lossy());
        match engine_exec::run(bin, self.engine_user(), &["run", "-c", &c, "-D", &d], dir, PROBE_TIME) {
            Ok(Ran::StillRunning { .. }) => Ok(()),
            Ok(Ran::Exited { status, stdout, stderr }) => {
                let out = format!("{stdout}{stderr}");
                log(format!(
                    "新引擎在预先建好的 TUN 上起不来（{status}）：{}",
                    out.chars().take(300).collect::<String>()
                ));
                Err("release_not_patched".into())
            }
            Err(e) => {
                log(format!("启动新引擎：{e}"));
                Err("release_not_patched".into())
            }
        }
    }

    /// 换引擎重启（配置事务：同一时间只有一个；健康检查不过返回原因）。不改动引擎目录。
    /// 失败时返回（引擎换过没有，原因）
    fn switch_engine(&self, e: &Engine, run_dir: &Path) -> Result<(), (bool, String)> {
        let mut tries = 0;
        let (_old, vault_epoch) = loop {
            match self.begin_txn() {
                Ok(v) => break v,
                Err(err) if err.code == "busy" && tries < 600 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(err) => return Err((false, err.code)),
            }
        };
        // 状态里的"当前版本"等切换成功、current 指过去以后才改（upgrade）
        self.set_engine(e);
        let target = {
            let mut g = self.lock();
            self.request_restart(&mut g)
        };
        crash_point(run_dir, "engine_started");
        let ok = self.wait_epoch(target, vault_epoch, super::ENGINE_VERIFY_TIMEOUT);
        let (aborted, reason) = if ok {
            (false, String::new())
        } else {
            let g = self.lock();
            if g.emergency {
                (true, "emergency".into())
            } else if g.vault_epoch != vault_epoch {
                (true, "aborted".into())
            } else if g.status.engine_pid.is_none() {
                (false, "engine_start_failed".into())
            } else {
                (false, "health_check_failed".into())
            }
        };
        self.end_txn(ok, if ok || aborted { "" } else { "rolled_back" });
        if ok {
            Ok(())
        } else {
            Err((true, reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_errors_are_bare_codes() {
        assert_eq!(status_code("privparse_start_failed: /usr/sbin/privparse：No such file"), "privparse_start_failed");
        assert_eq!(status_code("release_older"), "release_older");
        // 不认识的（被攻破的 privparse 可以返回任何东西）
        assert_eq!(status_code("<b>x</b>"), "release_fetch_failed");
        assert_eq!(status_code("config_check_failed: exit status: 1：FATAL…"), "release_fetch_failed");
        assert_eq!(status_code(""), "release_fetch_failed");
        for c in UPGRADE_ERRORS {
            assert_eq!(status_code(c), *c);
            assert!(c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "{c}");
        }
    }
}
