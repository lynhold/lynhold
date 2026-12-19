//! 固件升级（DESIGN.md §14.2、D96；备用分区和自动退回 §14.5、D135）：检查有没有新固件、下载、安装前的检查、
//! 写进不在用的那个根分区、重启试一次；新系统自己确认能用以后才算升级完成，没确认就在下一次开机回到原来的系统。
//!
//! 和引擎升级（upgrade.rs）同一套做法：签名的清单（只认固件的公钥、固件的签名上下文，release.rs）、发布序号防降级、
//! 只经系统线路的隧道下载（privparse 在沙箱里拉，和引擎文件同一条路），privd 验签、核对大小和 SHA-256，文件写在
//! 内存盘里。都由用户在"系统"页明确操作，固件不自动安装（D97、§14.5）。
//!
//! 安装的步骤（状态 `firmware_upgrade.state`，界面照着显示）：
//! 1. downloading：重新拉清单和签名、验签、核对有效期，版本和序号还是用户看到的那个；平台和本机一样；序号比装过的
//!    最高序号大；环境块允许安装（slots.rs 的 install_target）；内存盘放得下；拉内核和根文件系统
//! 2. verifying：大小、SHA-256 和清单一致；内核、squashfs 的检查；新系统的可写分区（根分区减去 squashfs）至少
//!    NEW_OVERLAY_MIN
//! 3. checking：占住配置事务（这以后配置不会再变）；不在锁定、紧急状态，已经初始化、有配置，加密配置已经落盘；
//!    `sysupgrade -l` 列出的要保留的文件不压缩放得进新系统的可写分区；`sysupgrade -b` 按保留清单
//!    （/lib/upgrade/keep.d/mask，只有 §14 列出的数据）做好备份；内核和备份放得进引导分区
//! 4. installing：环境块写 zero=X；根文件系统写进 X、剩下的部分写零、读回来核对；内核、备份放进引导分区；
//!    环境块一次写成 slot=现在的 try=X trial=X；重启
//!
//! 任何一项不过、被取消：删掉内存盘里的文件；已经写了 zero=X 的，去掉 try、trial，清零 X（slots.rs），原来的系统不动
//! （failed，原因是界面能翻译的码，`FIRMWARE_ERRORS`）。重启以后：新系统里的 privd 等确认的条件都满足（slot_watch），
//! 把环境块改成以它为准，状态里报 done 和新版本（总览显示一次"已升级到 …"，用户关掉以后 firmware_ack 清掉）；
//! 没确认就由看门狗（firmware/files/usr/libexec/mask/slot-watch）重启回到原来的系统，那边的 privd 报
//! firmware_rolled_back。
//!
//! 和别的操作的先后（§14.2）：从做备份以前到结束，安装占着配置事务（`g.txn`），配置事务、换口令、引导解析、改 WiFi
//! 都回 busy，备份的就是执行时的配置（WiFi 是确认过的那一组，D101）。紧急状态下不检查、不安装（emergency）。
//! 紧急清除、锁定、进紧急状态都先取消进行中的安装（`firmware_cancel`），再做自己的事；锁定不因为安装占着事务而回 busy。
//! 新系统没确认以前换口令、换解锁方式、初始化、恢复备份、设胁迫口令都回 busy（slot_trial）。

use super::slots::{self, Boot, Env, Slot, Slots};
use super::vault::Method;
use super::{log, Daemon, TxnError};
use crate::release::{self, FirmwareManifest};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 发布目录里的文件名（和引擎的发布文件放在同一个发布地址下）
/// 主平台（x86-64-generic）的清单。别的平台各有一份（`manifest_file`），放在同一个发布地址下
pub const MANIFEST_FILE: &str = "firmware.json";
const MAIN_PLATFORM: &str = "x86-64-generic";
/// 镜像里写着本固件的版本、发布序号、平台（firmware/build.sh），`--firmware-info` 给的目录里
pub const INFO_VERSION: &str = "firmware-version";
pub const INFO_COUNTER: &str = "firmware-counter";
pub const INFO_PLATFORM: &str = "firmware-platform";
/// 有这个文件：这个平台没有备用分区，固件只能手动刷写（firmware/build.sh 按平台的 LAYOUT 写，D153）
pub const INFO_MANUAL: &str = "firmware-manual";
/// 这次做的备份（内存盘里，和下载的文件在一起）
const BACKUP_FILE: &str = "backup.tgz";
/// 日志里的"谁在做"
const WHAT: &str = "固件升级";
/// 内存盘上除了下载的文件（和备份）还要剩下的
const TMPFS_SPARE: u64 = 32 << 20;
/// 引导分区上除了新内核和备份还要剩下的
const BOOT_SPARE: u64 = 4 << 20;
/// `sysupgrade -b` 的时限（要压缩升级装的引擎，慢的机器上要一阵）；`sysupgrade -l` 的时限
const BACKUP_DEADLINE: Duration = Duration::from_secs(600);
const LIST_DEADLINE: Duration = Duration::from_secs(60);
/// 重启命令的时限（它只是通知 procd）
const REBOOT_DEADLINE: Duration = Duration::from_secs(60);
/// 写完以后在 installing 停这么久再重启：页面每 2 秒问一次状态，看到 installing 才显示重启的说明（不要断电）。
/// 盘快的时候写入一两秒就完了，不停一下页面可能一次也看不到
const REBOOT_NOTICE: Duration = Duration::from_secs(5);
/// 新系统的可写分区至少这么大（firmware/build.sh 对出厂镜像查的也是这个数）
const NEW_OVERLAY_MIN: u64 = 256 << 20;
/// 新系统第一次开机自己还要往可写分区里写（默认配置等）：要保留的数据另加这么多
const OVERLAY_SPARE: u64 = 16 << 20;
/// 执行重启以后这么久设备还没重启（privd 还活着）：算失败，取消
const REBOOT_GRACE: Duration = Duration::from_secs(600);
/// 新系统试用期里多久看一次能不能确认
const CONFIRM_EVERY: Duration = Duration::from_secs(2);
/// 命令输出最多留多少（日志里用）
const OUTPUT_MAX: usize = 2048;
/// 内核文件开头读多少字节来检查
const KERNEL_HEAD: usize = 0x210;
/// 取消安装的是谁（状态里安装失败的码）：紧急清除、锁定、紧急状态
pub const CANCEL_WIPE: &str = "firmware_cancelled";
pub const CANCEL_LOCK: &str = "locked";
pub const CANCEL_EMERGENCY: &str = "emergency";
/// 新系统没确认、回到了原来的系统（状态里的码，总览提示一次）
pub const ROLLED_BACK: &str = "firmware_rolled_back";

/// 正在运行的固件（状态里给界面）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareStatus {
    pub version: String,
    pub counter: u64,
    pub platform: String,
    /// 不能在线安装固件、有新版本时要手动刷写（没有备用分区的平台，D153）：界面只提示
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manual: bool,
}

/// 一次安装的进度和结果；或者重启以后"刚升级过"（done）、"没升级成、回到了原来的系统"（failed、firmware_rolled_back）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareUpgrade {
    /// downloading、verifying、checking、installing；结束：failed（什么都没变）；新系统确认以后：done（已升级到 version）
    pub state: String,
    pub version: String,
    pub counter: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl FirmwareUpgrade {
    pub fn running(&self) -> bool {
        matches!(self.state.as_str(), "downloading" | "verifying" | "checking" | "installing")
    }
}

/// 检查的结果
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareAvailable {
    pub version: String,
    pub counter: u64,
    /// 要下载的字节数（内核加根文件系统）
    pub size: u64,
    /// 安全更新（D97）：界面醒目标出，照样由用户决定装不装
    pub security: bool,
}

/// 安装结束时可能写进状态 firmware_upgrade.error 的码（去掉细节以后）。界面要能翻译每一个：
/// privweb/tests/i18n_codes.rs 查两种语言的翻译表里都有
pub const FIRMWARE_ERRORS: &[&str] = &[
    // 能不能升级、现在的状态
    "firmware_upgrade_unavailable",
    "firmware_key_missing",
    "release_url_missing",
    "not_initialized",
    "locked",
    "no_config",
    "no_system_line",
    "emergency",
    "busy",
    "aborted",
    "firmware_cancelled",
    "firmware_slot_state",
    // 拉发布文件（privd 这边、privparse 那边，和引擎升级一样）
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
    "release_storage_failed",
    // 清单、序号、文件
    "release_signature_invalid",
    "release_manifest_invalid",
    "release_no_artifact",
    "release_changed",
    "release_expired",
    "release_older",
    "release_not_newer",
    "release_hash_mismatch",
    "firmware_platform_mismatch",
    // 安装前的检查
    "firmware_storage_full",
    "firmware_image_rejected",
    "firmware_config_not_saved",
    "firmware_backup_failed",
    "firmware_backup_too_large",
    // 写入、重启、开机以后
    "firmware_write_failed",
    "firmware_reboot_failed",
    "firmware_rolled_back",
];

/// 镜像里写着的本固件的信息（`--firmware-info` 的目录）。读不全就是 None（不能升级固件）
pub fn read_info(dir: &Path) -> Option<FirmwareStatus> {
    let read = |f: &str| fs::read_to_string(dir.join(f)).ok().map(|s| s.trim().to_string());
    let version = read(INFO_VERSION).filter(|v| release::firmware_version_ok(v))?;
    let counter = read(INFO_COUNTER)?.parse::<u64>().ok().filter(|c| *c > 0)?;
    let platform = read(INFO_PLATFORM).filter(|p| release::platform_ok(p))?;
    Some(FirmwareStatus { version, counter, platform, manual: dir.join(INFO_MANUAL).exists() })
}

/// 这个平台的固件清单的文件名：主平台是 firmware.json，别的平台是 firmware-<平台>.json（平台名的字符见 `platform_ok`）
fn manifest_file(platform: &str) -> String {
    if platform == MAIN_PLATFORM {
        MANIFEST_FILE.into()
    } else {
        format!("firmware-{platform}.json")
    }
}

/// 清单是不是给这台设备的：平台、序号的规则（release.rs），还有装的办法要对得上
fn check_fits(m: &FirmwareManifest, info: &FirmwareStatus, highest: u64) -> Result<(), &'static str> {
    if m.manual() != info.manual {
        return Err("firmware_platform_mismatch");
    }
    release::check_firmware(m, &info.platform, highest)
}

/// 两个根分区（§14.5）：引导分区、根分区、内核参数里的 mask.slot 都齐了才有。没有就不能升级固件（日志里说原因）
pub fn open_slots(cfg: &super::Config) -> Option<Arc<Slots>> {
    let (Some(boot), Some(arg)) = (&cfg.firmware_boot_dir, &cfg.firmware_slots) else { return None };
    let cmdline = fs::read_to_string(&cfg.cmdline).unwrap_or_default();
    let Some(running) = slots::running_slot(&cmdline) else {
        log(format!("{WHAT}：内核参数里没有 mask.slot（不是两个根分区的镜像）：不能升级固件"));
        return None;
    };
    let parts = match arg {
        slots::SlotsArg::Auto => slots::discover(boot),
        slots::SlotsArg::Paths(p) => Ok(p.clone()),
    };
    match parts {
        Ok(parts) => Some(Arc::new(Slots::new(boot.clone(), parts, running))),
        Err(e) => {
            log(format!("{WHAT}：找不到两个根分区（{e}）：不能升级固件"));
            None
        }
    }
}

/// 保留的最高序号（文件里的一个数）
fn read_highest(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok().and_then(|s| s.trim().parse::<u64>().ok())
}

/// 开机时（privd 启动时）：保留的最高序号和镜像里的序号比。返回（新的最高序号，是不是刚升级过）。
/// 保留的比镜像的小：刚换成了更新的固件（保留清单带着这个文件）；没有这个文件：刷机以后第一次开机，不算升级
pub fn boot_highest(kept: Option<u64>, image: u64) -> (u64, bool) {
    let highest = kept.unwrap_or(0).max(image);
    (highest, kept.is_some_and(|k| image > k))
}

/// 一个目录所在的文件系统还剩多少字节
fn free_bytes(dir: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0).then(|| st.f_bavail as u64 * st.f_frsize as u64)
}

fn file_len(p: &Path) -> u64 {
    fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// 进行中的安装：内存盘里的文件在哪、正在跑的 sysupgrade（-l、-b）、要写的根分区（紧急清除、锁定、紧急状态要能
/// 取消它）
#[derive(Debug, Default)]
pub struct Job {
    dir: Option<PathBuf>,
    child: Option<u32>,
    /// 环境块里已经（或者马上就要）写了 zero=X：取消、失败时要改环境块、清零 X
    slot: Option<Slot>,
    /// 被谁取消了（CANCEL_*；第一个算数）
    cancel: Option<&'static str>,
    /// 占着配置事务（锁定取消安装以后等它放开）
    txn: bool,
    /// 开始安装时的 vault_epoch：锁定、紧急清除、紧急状态都会让它变
    epoch: u64,
    /// 已经过了不能回头的一点、要执行重启命令了（§14.5，发现 72）：这以后进紧急状态不取消安装
    rebooting: bool,
}

/// 执行重启以后等设备重启多久（到点还没重启就取消安装）。测试构建可以用 run 目录里的 test-reboot-grace（秒）改短
fn reboot_grace(run_dir: &Path) -> Duration {
    #[cfg(feature = "test-hooks")]
    if let Some(s) = fs::read_to_string(run_dir.join("test-reboot-grace")).ok().and_then(|s| s.trim().parse().ok()) {
        return Duration::from_secs(s);
    }
    let _ = run_dir;
    REBOOT_GRACE
}

/// 删掉内存盘里这次安装的文件：紧急清除先擦备份（清除之前的加密配置、keystore、明文的 WiFi 名称和密码），
/// 别的只删。备份里的东西和可写分区上的原件一样（锁定时也要发出 WiFi，§11.7），擦掉内存盘里的这一份并不少泄露什么；
/// 紧急清除不同：原件也清除了，留下的副本就是仅剩的一份
fn remove_install(dir: Option<&Path>, shred: bool) {
    let Some(d) = dir else { return };
    let backup = d.join(BACKUP_FILE);
    if shred {
        super::vault::shred(&backup);
    }
    let _ = fs::remove_dir_all(d);
}

/// `sysupgrade -l` 列出的文件（一行一个）不压缩加起来多大：新系统开机早期把它们解到可写分区里
fn listed_bytes(list: &str) -> u64 {
    list.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/'))
        .filter_map(|l| fs::symlink_metadata(l).ok())
        .map(|m| if m.is_file() { m.len() } else { 0 })
        .sum()
}

/// privweb（以 `uid` 运行）在 443 上听着：/proc/net/tcp、tcp6 里 443 的监听套接字，属于一个以 `uid` 运行的进程
/// （按套接字的 inode 在进程打开的文件里找；表里的 uid 一栏是建套接字时的，privweb 以 root 绑好端口以后才换成 uid）
fn web_listening(uid: u32) -> bool {
    let mut inodes = std::collections::HashSet::new();
    for t in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for l in fs::read_to_string(t).unwrap_or_default().lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() > 9 && f[1].ends_with(":01BB") && f[3] == "0A" {
                if let Ok(i) = f[9].parse::<u64>() {
                    inodes.insert(i);
                }
            }
        }
    }
    if inodes.is_empty() {
        return false;
    }
    let want = uid.to_string();
    fs::read_dir("/proc").into_iter().flatten().flatten().any(|p| {
        let status = fs::read_to_string(p.path().join("status")).unwrap_or_default();
        let runs_as = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|u| u.split_whitespace().next());
        runs_as == Some(want.as_str())
            && fs::read_dir(p.path().join("fd")).into_iter().flatten().flatten().any(|fd| {
                fs::read_link(fd.path())
                    .ok()
                    .and_then(|t| t.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok())
                    .is_some_and(|i| inodes.contains(&i))
            })
    })
}

/// 一条命令的结果：退出状态和输出（标准输出和标准错误合在一起，只留末尾）
struct Ran {
    ok: bool,
    status: String,
    output: String,
}

/// 以 root 运行一条命令（sysupgrade、reboot），自己一个进程组，到点整组杀掉。`started` 拿到进程号以后马上调用
fn run_timed(prog: &Path, args: &[&str], timeout: Duration, started: impl FnOnce(u32)) -> Result<Ran, String> {
    let (r, w) = std::io::pipe().map_err(|e| e.to_string())?;
    let w2 = w.try_clone().map_err(|e| e.to_string())?;
    let mut child = Command::new(prog)
        .args(args)
        // sysupgrade 是 shell 脚本，调 ubus、tar、find 这些：给它设备上的标准 PATH（privd 可能是手工启动的）
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(w)
        .stderr(w2)
        .process_group(0)
        .spawn()
        .map_err(|e| format!("{}：{e}", prog.display()))?;
    let pid = child.id();
    started(pid);
    let reader = std::thread::spawn(move || {
        let mut keep = Vec::new();
        let mut buf = [0u8; 4096];
        let mut r = r;
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    keep.extend_from_slice(&buf[..n]);
                    if keep.len() > OUTPUT_MAX {
                        keep.drain(..keep.len() - OUTPUT_MAX);
                    }
                }
            }
        }
        keep
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            _ => break None,
        }
    };
    // 不论结束没有，整组杀掉（它生出来的进程也不留），再收尸
    unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    let timed_out = status.is_none();
    let status = match status {
        Some(s) => s,
        None => child.wait().map_err(|e| e.to_string())?,
    };
    let out = reader.join().unwrap_or_default();
    let output: String = String::from_utf8_lossy(&out).chars().filter(|c| *c == '\n' || !c.is_control()).collect();
    Ok(Ran {
        ok: status.success() && !timed_out,
        status: if timed_out { format!("{timeout:?} 内没有结束") } else { status.to_string() },
        output: output.trim().to_string(),
    })
}

impl Daemon {
    fn job(&self) -> std::sync::MutexGuard<'_, Job> {
        self.firmware_job.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 安装占着配置事务（从做备份以前到结束）：这期间也不改 WiFi（wifi_set 回 busy），带进新固件的 WiFi
    /// （/etc/mask/wifi，D101）就是做备份时确认过的那一组
    pub(super) fn firmware_holds_txn(&self) -> bool {
        self.job().txn
    }

    /// 这台设备能不能升级固件：有 sysupgrade（列出、打包要保留的文件）、镜像里的固件信息、两个根分区，有固件的公钥
    fn firmware_ready(&self) -> Result<(PathBuf, FirmwareStatus, Arc<Slots>), TxnError> {
        let (Some(bin), Some(info), Some(slots)) =
            (self.cfg.sysupgrade.clone(), self.firmware.clone().filter(|i| !i.manual), self.slots.clone())
        else {
            return Err(TxnError::new("firmware_upgrade_unavailable"));
        };
        if release::trusted_firmware_keys().is_empty() {
            return Err(TxnError::new("firmware_key_missing"));
        }
        Ok((bin, info, slots))
    }

    /// 能不能检查有没有新固件：能在线安装的，或者只能手动刷写的（D153，检查到了只提示）
    fn firmware_checkable(&self) -> Result<FirmwareStatus, TxnError> {
        let Some(info) = self.firmware.clone().filter(|i| i.manual) else {
            return self.firmware_ready().map(|(_, info, _)| info);
        };
        if release::trusted_firmware_keys().is_empty() {
            return Err(TxnError::new("firmware_key_missing"));
        }
        Ok(info)
    }

    /// 每天的检查要不要查固件（updates.rs）
    pub(super) fn firmware_possible(&self) -> bool {
        self.firmware_checkable().is_ok()
    }

    /// 装过的最高固件序号：保留的文件和镜像里的序号中大的那个
    fn firmware_highest(&self, info: &FirmwareStatus) -> u64 {
        let kept = self.cfg.firmware_highest.as_deref().and_then(read_highest);
        kept.unwrap_or(0).max(info.counter)
    }

    /// 启动时：内存盘里上次留下的文件擦掉；按环境块整理两个根分区（slots_boot）；记下装过的最高序号。
    /// 新系统试用期里不报"已升级"：确认以后才报（slot_confirm）
    pub(super) fn firmware_boot(&self) {
        // 上次运行留在内存盘里的文件（privd 自己重启了；整机重启时内存盘本来就是空的）。备份里是加密配置、keystore
        // 和明文的 WiFi 名称、密码（D101）：擦掉（和 write_atomic 的残留一样，发现 39 的 L3）
        let dir = self.cfg.run_dir.join("firmware");
        remove_install(Some(&dir), true);
        let trial = self.slots.clone().is_some_and(|s| self.slots_boot(&s));
        let (Some(info), Some(path)) = (self.firmware.as_ref(), self.cfg.firmware_highest.as_ref()) else { return };
        let kept = read_highest(path);
        let (highest, upgraded) = boot_highest(kept, info.counter);
        if kept != Some(highest) {
            if let Err(e) = super::sys::write_atomic(path, format!("{highest}\n").as_bytes(), 0o644) {
                log(format!("{WHAT}：记不下最高序号 {highest}：{e}"));
            }
        }
        if let Some(k) = kept.filter(|k| *k > info.counter) {
            log(format!("{WHAT}：现在的固件（序号 {}）比装过的最高序号 {k} 旧", info.counter));
        }
        if upgraded && !trial {
            log(format!(
                "{WHAT}：已升级到 {}（序号 {}，原来装过的最高序号 {}）",
                info.version,
                info.counter,
                kept.unwrap_or(0)
            ));
            self.firmware_done(info);
        }
    }

    fn firmware_done(&self, info: &FirmwareStatus) {
        self.lock().status.firmware_upgrade = Some(FirmwareUpgrade {
            state: "done".into(),
            version: info.version.clone(),
            counter: info.counter,
            error: String::new(),
        });
    }

    /// 启动时按环境块整理（§14.5 的"privd 启动时"）：引导分区上的备份、临时文件擦掉；写好了没重启的取消；
    /// 试过没成功的整理掉、提示；有要清零的就在后台清零。返回是不是新系统在试用（等确认）
    fn slots_boot(&self, s: &Arc<Slots>) -> bool {
        s.tidy_boot();
        let env = match s.env() {
            Ok(e) => e,
            Err(e) => {
                log(format!("{WHAT}：读不了环境块（{e}）"));
                return false;
            }
        };
        if let Some(rule) = env.broken_rule(s.running) {
            log(format!("{WHAT}：环境块违反规则（{rule}），这一项不照着做"));
        }
        let trial = match slots::classify(&env, s.running) {
            Boot::Normal => false,
            Boot::Unfinished(x) => {
                log(format!("{WHAT}：新固件写好了、还没重启，privd 被重启了：取消"));
                self.slot_abort(s, x, true);
                false
            }
            Boot::Trial { .. } => {
                if env.try_ == Some(s.running) {
                    // GRUB 没能清空 try：清掉，没确认的话下次开机回到原来的系统
                    if let Err(e) = s.update(|e| Some(Env { try_: None, ..e.clone() })) {
                        log(format!("{WHAT}：清不掉环境块里的 try：{e}"));
                    }
                }
                log(format!("{WHAT}：新固件试启动，等确认"));
                true
            }
            Boot::RolledBack(x) => {
                log(format!("{WHAT}：新固件没有确认，设备回到了原来的系统"));
                if let Err(e) = s.update(|e| Some(e.rolled_back(x))) {
                    log(format!("{WHAT}：改不了环境块：{e}"));
                }
                s.drop_boot_files(x, true);
                self.lock().status.firmware_upgrade = Some(FirmwareUpgrade {
                    state: "failed".into(),
                    version: String::new(),
                    counter: 0,
                    error: ROLLED_BACK.into(),
                });
                false
            }
            Boot::Other => {
                log(format!("{WHAT}：这次启动的不是环境块里的系统（开机时在菜单里选的）：不能升级固件，重启以后恢复"));
                false
            }
        };
        s.kick_zero();
        trial
    }

    /// 新系统在试用、还没确认（运行的是 trial、不是 slot）：换口令、换解锁方式、初始化、恢复备份、设胁迫口令、
    /// 删掉 TPM 里没人用的设备密钥都不做（退回以后原来的系统要用 TPM 里原来的设备密钥、原来的口令）
    pub(super) fn slot_trial(&self) -> bool {
        self.slots
            .as_ref()
            .is_some_and(|s| s.env().is_ok_and(|e| e.trial == Some(s.running) && e.slot != Some(s.running)))
    }

    /// 新系统试用期里，或者确认以后等第一次解锁时：每 2 秒看一次（privd 启动以后的一个线程，没什么可等的就结束）
    pub(super) fn slot_watch(self: Arc<Self>) {
        let Some(s) = self.slots.clone() else { return };
        loop {
            let env = match s.env() {
                Ok(e) => e,
                Err(e) => {
                    log(format!("{WHAT}：读不了环境块（{e}）"));
                    return;
                }
            };
            let running = s.running;
            if env.trial == Some(running) && env.slot != Some(running) {
                let emergency = self.lock().emergency;
                // 紧急状态下看门狗不重启（重启会不经检查地结束紧急状态）
                self.slot_hold(emergency);
                if !emergency && self.trial_ok() {
                    self.slot_confirm(&s);
                }
            } else if env.prev.is_some() && env.slot == Some(running) {
                self.slot_hold(false);
                // 口令模式：新系统第一次解锁、载入了配置，原来的系统才清零
                let unlocked = self.vault().unlocked();
                if unlocked && self.lock().model.is_some() {
                    match s.update(|e| Some(e.prev_zeroed())) {
                        Ok(_) => {
                            log(format!("{WHAT}：新系统解锁了，清零原来的系统"));
                            s.kick_zero();
                        }
                        Err(e) => log(format!("{WHAT}：改不了环境块：{e}")),
                    }
                }
            } else {
                self.slot_hold(false);
                return;
            }
            std::thread::sleep(CONFIRM_EVERY);
        }
    }

    /// 看门狗的"别重启"文件
    fn slot_hold(&self, on: bool) {
        let p = &self.cfg.slot_hold;
        if on && !p.exists() {
            if let Some(d) = p.parent() {
                let _ = fs::create_dir_all(d);
            }
            if fs::write(p, b"").is_ok() {
                log(format!("{WHAT}：新固件试用期里进了紧急状态，看门狗等恢复"));
            }
        } else if !on && p.exists() {
            let _ = fs::remove_file(p);
        }
    }

    /// 新系统确认的条件（§14.5）：keystore 在（备份恢复出来了）；设备绑定模式自己解锁了、载入了配置（口令模式停在锁定
    /// 状态等口令就行）；privweb 在 443 上听。guard 完整由启动时的等待保证，紧急状态由调用方查
    fn trial_ok(&self) -> bool {
        let (initialized, method, unlocked) = {
            let v = self.vault();
            (v.initialized(), v.method(), v.unlocked())
        };
        if !initialized {
            return false;
        }
        if method == Some(Method::Device) && !(unlocked && self.lock().model.is_some()) {
            return false;
        }
        self.cfg.web_uid.is_none_or(web_listening)
    }

    /// 确认新系统：环境块一次写成 slot=自己、去掉 trial；设备绑定模式马上清零原来的系统，口令模式先记成 prev
    fn slot_confirm(&self, s: &Arc<Slots>) {
        let device = self.vault().method() == Some(Method::Device);
        let running = s.running;
        match s.update(|e| (e.trial == Some(running) && e.slot != Some(running)).then(|| e.confirmed(running, !device)))
        {
            Ok(e) if e.slot == Some(running) && e.trial.is_none() => {
                log(format!("{WHAT}：新系统已确认"));
                self.slot_hold(false);
                if let Some(info) = &self.firmware {
                    self.firmware_done(info);
                }
                s.kick_zero();
            }
            Ok(_) => {}
            Err(e) => log(format!("{WHAT}：确认时改不了环境块：{e}")),
        }
    }

    /// 紧急清除、胁迫口令的第一步（§11.7、§14.5）：擦掉引导分区上的备份，以后只启动正在运行的系统，另一个在后台清零
    pub(super) fn slots_wipe(&self) {
        let Some(s) = self.slots.clone() else { return };
        for x in [Slot::A, Slot::B] {
            super::vault::shred(&s.backup(x));
        }
        if let Err(e) = s.update(|_| Some(Env::wiped(s.running))) {
            log(format!("{WHAT}：紧急清除时改不了环境块：{e}"));
        }
        s.kick_zero();
    }

    /// 取消已经开始写的安装（X）：改环境块（去掉 try、trial，zero=X），删掉 X 在引导分区上的备份和内核，清零 X。
    /// `shred_first`：先擦掉引导分区上的备份再改环境块（紧急清除：这时重启进了新系统也没有数据可以恢复）；
    /// 否则先改环境块（中间被结束的话，要么原来的系统原样，要么新系统带着备份）
    fn slot_abort(&self, s: &Arc<Slots>, x: Slot, shred_first: bool) {
        if shred_first {
            super::vault::shred(&s.backup(x));
        }
        if let Err(e) = s.update(|e| Some(e.cancelled(x))) {
            log(format!("{WHAT}：取消时改不了环境块：{e}"));
        }
        s.drop_boot_files(x, false);
        s.kick_zero();
    }

    /// 用户看过"已升级到 …""没升级成、回到了原来的版本"了：清掉（只在内存里，privd 重启以后本来就没有了）
    pub fn firmware_ack(&self) -> Result<(), TxnError> {
        let mut g = self.lock();
        if g.status.firmware_upgrade.as_ref().is_some_and(|u| u.state == "done" || u.error == ROLLED_BACK) {
            g.status.firmware_upgrade = None;
        }
        Ok(())
    }

    /// 拉固件清单和签名、验签、核对有效期
    fn fetch_firmware_manifest(&self, info: &FirmwareStatus) -> Result<FirmwareManifest, TxnError> {
        use super::upgrade::SMALL_DEADLINE;
        let file = manifest_file(&info.platform);
        let mb = self.fetch_release(WHAT, &file, release::MAX_MANIFEST as u64, SMALL_DEADLINE)?;
        let sig = self.fetch_release(WHAT, &format!("{file}.sig"), release::MAX_SIGNATURE as u64, SMALL_DEADLINE)?;
        let m = release::verify_firmware_manifest(&mb, &sig, &release::trusted_firmware_keys()).map_err(|e| {
            log(format!("{WHAT}：清单没有通过（{e}）"));
            TxnError::new(e)
        })?;
        release::check_firmware_expiry(&m, self.trusted_now()).map_err(TxnError::new)?;
        Ok(m)
    }

    pub(super) fn firmware_busy(&self) -> Option<&'static str> {
        let g = self.lock();
        if g.status.firmware_upgrade.as_ref().is_some_and(|u| u.running()) {
            Some("firmware_upgrade_busy")
        } else if g.status.engine_upgrade.as_ref().is_some_and(|u| u.running()) {
            Some("engine_upgrade_busy")
        } else {
            None
        }
    }

    /// 检查有没有新固件（用户点"检查更新"）。None：已经是最新的
    pub fn firmware_check(&self) -> Result<Option<FirmwareAvailable>, TxnError> {
        self.require_unlocked()?;
        let info = self.firmware_checkable()?;
        // 紧急状态下不检查（§14.2）：出口本来都挡着，明说原因，不报成下载失败
        if self.lock().emergency {
            return Err(TxnError::new("emergency"));
        }
        if let Some(code) = self.firmware_busy() {
            return Err(TxnError::new(code));
        }
        let r = self.fetch_firmware_manifest(&info).and_then(|m| {
            match check_fits(&m, &info, self.firmware_highest(&info)) {
                Ok(()) => Ok(Some(FirmwareAvailable {
                    size: m.download_size(),
                    version: m.version,
                    counter: m.counter,
                    security: m.security,
                })),
                Err("release_not_newer") => Ok(None),
                Err(e) => {
                    log(format!(
                        "{WHAT}：检查：清单（{}，序号 {}，平台 {}）没有通过：{e}",
                        m.version, m.counter, m.platform
                    ));
                    Err(TxnError::new(e))
                }
            }
        });
        // 检查到的结果给"系统"页和总览（D97）；拉取期间锁上了就不写。失败时保留上次检查到的
        self.upd_note("firmware", &r);
        if let Ok(a) = &r {
            let mut g = self.lock();
            if g.model.is_some() {
                g.status.updates.firmware = a.clone();
            }
        }
        r
    }

    /// 安装检查到的那个固件（用户在界面上确认以后）。在后台做，进度写在状态里
    pub fn firmware_install(self: &Arc<Self>, version: &str, counter: u64) -> Result<(), TxnError> {
        // 版本号会写进状态、给界面：和清单里的规则一样，不合格的直接拒绝（不往状态里放）
        if !release::firmware_version_ok(version) || counter == 0 {
            return Err(TxnError::new("bad_request"));
        }
        self.require_unlocked()?;
        self.firmware_ready()?;
        self.current_model()?;
        let epoch = {
            let mut g = self.lock();
            if g.emergency {
                return Err(TxnError::new("emergency"));
            }
            if g.status.firmware_upgrade.as_ref().is_some_and(|u| u.running()) {
                return Err(TxnError::new("firmware_upgrade_busy"));
            }
            if g.status.engine_upgrade.as_ref().is_some_and(|u| u.running()) {
                return Err(TxnError::new("engine_upgrade_busy"));
            }
            g.status.firmware_upgrade = Some(FirmwareUpgrade {
                state: "downloading".into(),
                version: version.into(),
                counter,
                error: String::new(),
            });
            g.vault_epoch
        };
        // 从这里起的取消记在新的 job 里。这一行之前的取消（紧急清除、锁定、紧急状态）都让 vault_epoch 变了，
        // 每一步的检查（firmware_state_ok）看得到
        *self.job() = Job { epoch, ..Job::default() };
        let d = Arc::clone(self);
        let (version, counter) = (version.to_string(), counter);
        std::thread::spawn(move || {
            let r = d.firmware_upgrade(&version, counter);
            // 被取消的：报取消它的那一方（锁定、紧急状态、紧急清除），不报取消引起的下一个错误
            let r = r.map_err(|code| d.job().cancel.map(String::from).unwrap_or(code));
            if let Err(code) = &r {
                // 没有重启：删掉内存盘里的文件；写过根分区的，取消、清零它，原来的系统照常
                d.firmware_cleanup();
                log(format!("{WHAT}没有完成：{code}"));
            }
            let held = std::mem::take(&mut d.job().txn);
            let mut g = d.lock();
            if held {
                g.txn = false;
            }
            if let Some(u) = g.status.firmware_upgrade.as_mut() {
                if let Err(code) = r {
                    (u.state, u.error) = ("failed".into(), super::upgrade::known_code(WHAT, &code, FIRMWARE_ERRORS));
                }
            }
            d.cv.notify_all();
        });
        Ok(())
    }

    fn firmware_state(&self, state: &str) {
        if let Some(u) = self.lock().status.firmware_upgrade.as_mut() {
            u.state = state.into();
        }
    }

    /// 失败以后：删掉内存盘里的文件；已经开始写根分区的，取消（环境块、引导分区上的文件、清零）
    fn firmware_cleanup(&self) {
        let (dir, slot) = {
            let mut j = self.job();
            j.rebooting = false;
            (j.dir.take(), j.slot.take())
        };
        remove_install(dir.as_deref(), true);
        if let (Some(x), Some(s)) = (slot, self.slots.clone()) {
            self.slot_abort(&s, x, true);
        }
    }

    /// 取消进行中的固件安装（紧急清除 CANCEL_WIPE、锁定 CANCEL_LOCK、进紧急状态 CANCEL_EMERGENCY）：结束正在跑的
    /// sysupgrade（整组），删掉内存盘里的文件；已经开始写根分区的，改环境块、删掉引导分区上的备份和内核、清零。
    /// 先于调用方自己的事调用；不在 inner 的锁里调用（锁的先后是 job 再 inner）。返回这次安装是不是占着配置事务
    /// （锁定据此等它放开）。
    ///
    /// 写根分区的线程每写一块都查取消，写环境块之前（在环境块的锁里）也查：取消以后它不会再写 try。
    /// 先后按谁取消：紧急清除先擦备份（引导分区上的、内存盘里的），再改环境块；锁定、紧急状态先改环境块，再删备份。
    ///
    /// 已经要执行重启命令了（`rebooting`）时进紧急状态不取消（§14.5，发现 72）：关机时停网络，审计就会进紧急状态；
    /// 设备正在关机，改回环境块只让新固件装不上。重启命令失败、到点还没重启时，安装的线程自己照取消处理
    pub(super) fn firmware_cancel(&self, code: &'static str, why: &str) -> bool {
        let (active, dir, slot, held) = {
            let mut j = self.job();
            if j.rebooting && code == CANCEL_EMERGENCY {
                log(format!("{WHAT}：{why}，设备已经在重启，不取消安装"));
                return j.txn;
            }
            let active = j.dir.is_some() || j.child.is_some() || j.slot.is_some();
            if j.cancel.is_none() {
                j.cancel = Some(code);
            }
            if let Some(pid) = j.child.take() {
                unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            }
            (active, j.dir.take(), j.slot.take(), j.txn)
        };
        let wipe = code == CANCEL_WIPE;
        if wipe {
            remove_install(dir.as_deref(), true);
        }
        if let (Some(x), Some(s)) = (slot, self.slots.clone()) {
            self.slot_abort(&s, x, wipe);
        }
        if !wipe {
            remove_install(dir.as_deref(), false);
        }
        if active {
            log(format!("{WHAT}：{why}，取消了进行中的安装"));
        }
        held
    }

    /// 取消了没有：取消它的那一方的码
    fn firmware_cancelled(&self) -> Result<(), String> {
        match self.job().cancel {
            Some(c) => Err(c.into()),
            None => Ok(()),
        }
    }

    /// 等一段时间，期间被取消就马上返回
    fn firmware_wait(&self, d: Duration) -> Result<(), String> {
        let end = Instant::now() + d;
        while Instant::now() < end {
            self.firmware_cancelled()?;
            std::thread::sleep(Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())));
        }
        self.firmware_cancelled()
    }

    /// 加密配置已经落盘：磁盘上最新的一代解得开，就是现在用着的配置（紧急断网的开关以现在的为准，见 vault_save）。
    /// 调用时占着配置事务，这期间不会有新的保存
    fn config_saved(&self) -> Result<(), String> {
        let (model, locked) = {
            let g = self.lock();
            (g.model.clone(), g.status.locked)
        };
        let model = model.ok_or("no_config")?;
        match self.saved_config() {
            Some((m, 0)) if m == crate::model::Model { lockdown: locked, ..model.clone() } || m == model => Ok(()),
            Some((_, gen)) => {
                log(format!("{WHAT}：磁盘上最新一代的加密配置（第 {gen} 代）和现在用着的配置不一样"));
                Err("firmware_config_not_saved".into())
            }
            None => {
                log(format!("{WHAT}：磁盘上没有解得开的加密配置"));
                Err("firmware_config_not_saved".into())
            }
        }
    }

    /// 锁定、紧急状态、没有初始化、没有配置、取消了：这些时候不能装（每一步之前查）。开始安装以后锁定过、
    /// 紧急清除过、进过紧急状态（vault_epoch 变了）也不装（aborted）
    fn firmware_state_ok(&self) -> Result<(), String> {
        self.firmware_cancelled()?;
        self.require_unlocked().map_err(|e| e.code)?;
        let epoch = self.job().epoch;
        let g = self.lock();
        if g.emergency {
            return Err("emergency".into());
        }
        if g.vault_epoch != epoch {
            return Err("aborted".into());
        }
        if g.model.is_none() {
            return Err("no_config".into());
        }
        Ok(())
    }

    /// 占住配置事务（不进"切换中"的状态）：这以后配置不会再变，备份和写进去的是同一份。别的事务正在做就等一会儿。
    /// 在 job 的锁里占（锁的先后是 job 再 inner）：锁定的 firmware_cancel 看得到安装占着事务
    fn firmware_take_txn(&self) -> Result<(), String> {
        for _ in 0..600 {
            {
                let mut j = self.job();
                if let Some(c) = j.cancel {
                    return Err(c.into());
                }
                let mut g = self.lock();
                if g.emergency {
                    return Err("emergency".into());
                }
                if g.vault_epoch != j.epoch {
                    return Err("aborted".into());
                }
                if !g.txn && g.boot.is_none() {
                    g.txn = true;
                    j.txn = true;
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("busy".into())
    }

    /// 环境块允许装：返回要写的系统（不在用的那一个）
    fn slot_target(&self, s: &Slots) -> Result<Slot, String> {
        let env = s.env().map_err(|e| {
            log(format!("{WHAT}：读不了环境块（{e}）"));
            "firmware_slot_state".to_string()
        })?;
        slots::install_target(&env, s.running).map_err(|e| {
            log(format!("{WHAT}：环境块现在不能安装（{e}）"));
            e.to_string()
        })
    }

    /// 安装的第 3 步：记下要写 X（取消时据此改环境块），环境块写 zero=X。两处都先查取消
    fn slot_begin(&self, s: &Slots, x: Slot) -> Result<(), String> {
        {
            let mut j = self.job();
            if let Some(c) = j.cancel {
                return Err(c.into());
            }
            j.slot = Some(x);
        }
        let running = s.running;
        let env = s
            .update(|e| {
                (self.job().cancel.is_none() && slots::install_target(e, running) == Ok(x))
                    .then(|| Env { zero: Some(x), ..e.clone() })
            })
            .map_err(|e| {
                log(format!("{WHAT}：写不了环境块：{e}"));
                "firmware_write_failed".to_string()
            })?;
        self.firmware_cancelled()?;
        if env.zero != Some(x) {
            return Err("firmware_slot_state".into());
        }
        Ok(())
    }

    /// 下载、核对一个文件（内核或者根文件系统）
    fn firmware_fetch(&self, a: &release::Artifact, dest: &Path) -> Result<(), String> {
        let (written, sha) = self
            .fetch_release_to_file(WHAT, &a.file, a.size, super::upgrade::BINARY_DEADLINE, dest)
            .map_err(|e| e.code)?;
        if written != a.size || sha != a.sha256.to_ascii_lowercase() {
            log(format!("{WHAT}：{} 的大小或 SHA-256 和清单不一样（{written} 字节）", a.file));
            return Err("release_hash_mismatch".into());
        }
        Ok(())
    }

    /// 安装的全过程。失败时返回原因（码，可能带细节；细节已经进了日志）
    fn firmware_upgrade(&self, version: &str, counter: u64) -> Result<(), String> {
        let (sysupgrade, info, slots) = self.firmware_ready().map_err(|e| e.code)?;
        let dir = self.cfg.run_dir.join("firmware");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| format!("release_storage_failed: {e}"))?;
        let _ = fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        {
            let mut j = self.job();
            if let Some(c) = j.cancel {
                return Err(c.into());
            }
            j.dir = Some(dir.clone());
        }
        self.firmware_state_ok()?;
        // 1. 重新拉清单：用户看到的那个版本；平台、序号的规则再查一遍；环境块允许安装（不用先下载才知道）
        let m = self.fetch_firmware_manifest(&info).map_err(|e| e.code)?;
        if m.version != version || m.counter != counter {
            return Err("release_changed".into());
        }
        check_fits(&m, &info, self.firmware_highest(&info)).map_err(|e| {
            log(format!("{WHAT}：清单（{}，序号 {}，平台 {}）没有通过：{e}", m.version, m.counter, m.platform));
            e.to_string()
        })?;
        let x = self.slot_target(&slots)?;
        let (ka, ra) = (m.kernel().clone(), m.rootfs().clone());
        let free = free_bytes(&dir).unwrap_or(0);
        if free < m.download_size() + TMPFS_SPARE {
            log(format!("{WHAT}：内存盘只剩 {free} 字节，要下载 {} 字节（另要留 {TMPFS_SPARE}）", m.download_size()));
            return Err("firmware_storage_full".into());
        }
        let (kernel, rootfs) = (dir.join(&ka.file), dir.join(&ra.file));
        self.firmware_state_ok()?;
        self.firmware_fetch(&ka, &kernel)?;
        self.firmware_state_ok()?;
        self.firmware_fetch(&ra, &rootfs)?;
        // 2. 内核、根文件系统是不是像样（代替 sysupgrade -T）；新系统的可写分区多大
        self.firmware_state("verifying");
        let (head, len) =
            slots::read_head(&kernel, KERNEL_HEAD).map_err(|e| format!("firmware_image_rejected: {e}"))?;
        if !slots::kernel_ok(&head, len) {
            log(format!("{WHAT}：内核不是 bzImage"));
            return Err("firmware_image_rejected".into());
        }
        let (head, len) = slots::read_head(&rootfs, 64).map_err(|e| format!("firmware_image_rejected: {e}"))?;
        let Some(used) = slots::squashfs_used(&head, len) else {
            log(format!("{WHAT}：根文件系统不是 squashfs"));
            return Err("firmware_image_rejected".into());
        };
        let part = slots::part_size(slots.part(x)).map_err(|e| {
            log(format!("{WHAT}：读不了根分区 {} 的大小：{e}", x.name()));
            "firmware_write_failed".to_string()
        })?;
        let overlay = slots::overlay_size(part, used);
        if len > part || overlay < NEW_OVERLAY_MIN {
            log(format!(
                "{WHAT}：根文件系统 {len} 字节（squashfs {used}），根分区 {part} 字节，新系统的可写分区只有 {overlay} 字节"
            ));
            return Err("firmware_image_rejected".into());
        }
        self.firmware_state_ok()?;
        // 3. 安装前的检查
        self.firmware_state("checking");
        self.firmware_take_txn()?;
        // 占着事务以后再查：这期间没有新的保存，磁盘上的就是要带进新固件的
        self.firmware_state_ok()?;
        self.config_saved()?;
        // 新系统的可写分区：要保留的文件（sysupgrade -l 列出的，就是 -b 要打包的）不压缩加起来放得下。
        // 记下进程号：这时占着配置事务，锁定取消安装以后要等事务放开，取消得结束它（不然锁定最多等 10 秒回 busy）
        let l = run_timed(&sysupgrade, &["-l"], LIST_DEADLINE, |pid| self.firmware_child(pid))
            .map_err(|e| format!("firmware_backup_failed: {e}"))?;
        self.job().child = None;
        self.firmware_state_ok()?;
        if !l.ok {
            log(format!("{WHAT}：sysupgrade -l 没有列出要保留的文件（{}）：{}", l.status, l.output));
            return Err("firmware_backup_failed".into());
        }
        let kept = listed_bytes(&l.output);
        if kept + OVERLAY_SPARE > overlay {
            log(format!(
                "{WHAT}：要保留的文件不压缩共 {kept} 字节，新系统的可写分区 {overlay} 字节（另要留 {OVERLAY_SPARE}）"
            ));
            return Err("firmware_backup_too_large".into());
        }
        self.firmware_state_ok()?;
        let backup = dir.join(BACKUP_FILE);
        let backup_arg = backup.to_string_lossy().into_owned();
        let b = run_timed(&sysupgrade, &["-b", &backup_arg], BACKUP_DEADLINE, |pid| self.firmware_child(pid))
            .map_err(|e| format!("firmware_backup_failed: {e}"))?;
        self.job().child = None;
        self.firmware_state_ok()?;
        let size = file_len(&backup);
        if !b.ok || size == 0 {
            log(format!("{WHAT}：sysupgrade -b 没有做好备份（{}，{size} 字节）：{}", b.status, b.output));
            return Err("firmware_backup_failed".into());
        }
        // 引导分区：X 原来的内核和备份删掉以后，放得下新内核和备份
        let free = free_bytes(&slots.boot).unwrap_or(0) + file_len(&slots.kernel(x)) + file_len(&slots.backup(x));
        if ka.size + size + BOOT_SPARE > free {
            log(format!(
                "{WHAT}：内核 {} 字节、备份 {size} 字节，引导分区只剩 {free} 字节（另要留 {BOOT_SPARE}）",
                ka.size
            ));
            return Err("firmware_backup_too_large".into());
        }
        // 4. 写入。每一步之前查取消、锁定、紧急状态
        self.firmware_state_ok()?;
        if self.slot_target(&slots)? != x {
            return Err("firmware_slot_state".into());
        }
        self.firmware_state("installing");
        log(format!("{WHAT}：开始写入 {}（序号 {}）到根分区 {}", m.version, m.counter, x.name()));
        self.slot_begin(&slots, x)?;
        super::upgrade::crash_point(&self.cfg.run_dir, "firmware-zero");
        slots.drop_boot_files(x, true);
        {
            let _g = slots.part_lock();
            let sha =
                slots::write_slot(slots.part(x), &rootfs, &|| self.job().cancel.is_some()).map_err(|e| match e {
                    slots::Stop::Cancelled => self.job().cancel.unwrap_or("aborted").to_string(),
                    slots::Stop::Failed(e) => {
                        log(format!("{WHAT}：写根分区 {} 失败：{e}", x.name()));
                        "firmware_write_failed".to_string()
                    }
                })?;
            if sha != ra.sha256.to_ascii_lowercase() {
                log(format!("{WHAT}：根分区 {} 读回来的和清单不一样", x.name()));
                return Err("firmware_write_failed".into());
            }
        }
        super::upgrade::crash_point(&self.cfg.run_dir, "firmware-written");
        self.firmware_state_ok()?;
        for (src, dst) in [(&kernel, slots.kernel(x)), (&backup, slots.backup(x))] {
            slots::put_boot_file(src, &dst).map_err(|e| {
                log(format!("{WHAT}：写 {} 失败：{e}", dst.display()));
                "firmware_write_failed".to_string()
            })?;
        }
        // 内存盘里的备份用完了
        super::vault::shred(&backup);
        super::upgrade::crash_point(&self.cfg.run_dir, "firmware-files");
        self.firmware_state_ok()?;
        // 环境块一次写成：下一次开机试一次 X。在环境块的锁里再查取消：取消以后不写
        let running = slots.running;
        let env = slots
            .update(|e| {
                (self.job().cancel.is_none() && e.slot == Some(running) && e.zero == Some(x))
                    .then(|| Env::ready(running, x))
            })
            .map_err(|e| {
                log(format!("{WHAT}：写不了环境块：{e}"));
                "firmware_write_failed".to_string()
            })?;
        self.firmware_cancelled()?;
        if env != Env::ready(running, x) {
            return Err("firmware_slot_state".into());
        }
        super::upgrade::crash_point(&self.cfg.run_dir, "firmware-try");
        std::thread::sleep(REBOOT_NOTICE);
        self.firmware_state_ok()?;
        super::upgrade::hold_point(&self.cfg.run_dir, "firmware-reboot");
        // 不能回头的一点（§14.5，发现 72）：在 job 的锁里查没有被取消、不在紧急状态、没有锁定或紧急清除过（和
        // firmware_child 一样先 job 再 inner），记下在重启。紧急状态先改 emergency 再取消安装：这里看到的要么已经是
        // 紧急状态，要么之后的取消看得到 rebooting
        {
            let mut j = self.job();
            let stop = j.cancel.or_else(|| {
                let g = self.lock();
                if g.emergency {
                    Some(CANCEL_EMERGENCY)
                } else if g.vault_epoch != j.epoch {
                    Some("aborted")
                } else {
                    None
                }
            });
            if let Some(c) = stop {
                return Err(c.into());
            }
            j.rebooting = true;
        }
        log(format!("{WHAT}：新固件已写好，重启"));
        let r = run_timed(&self.cfg.reboot, &[], REBOOT_DEADLINE, |_| {}).map_err(|e| {
            log(format!("{WHAT}：执行不了重启：{e}"));
            "firmware_reboot_failed".to_string()
        })?;
        if !r.ok {
            log(format!("{WHAT}：重启命令失败（{}）：{}", r.status, r.output));
            return Err("firmware_reboot_failed".into());
        }
        let grace = reboot_grace(&self.cfg.run_dir);
        self.firmware_wait(grace)?;
        log(format!("{WHAT}：执行重启以后 {} 秒设备还没有重启", grace.as_secs()));
        Err("firmware_reboot_failed".into())
    }

    /// sysupgrade（-l、-b：占着配置事务时跑的）刚启动、拿到进程号时（run_timed 的回调）：在 job 的锁里看，
    /// 已经取消了、进了紧急状态、vault_epoch 变了（锁定、紧急清除），就马上结束它；不然记下进程号，之后的取消
    /// （firmware_cancel，也拿 job 的锁）能结束它。两边用同一把锁排好先后，取消不会落在"查过了、还没记下进程号"的空档里
    fn firmware_child(&self, pid: u32) {
        let mut j = self.job();
        let stop = j.cancel.is_some() || {
            let g = self.lock();
            g.emergency || g.vault_epoch != j.epoch
        };
        if stop {
            unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            if j.cancel.is_none() {
                j.cancel = Some(if self.lock().emergency { CANCEL_EMERGENCY } else { "aborted" });
            }
        } else {
            j.child = Some(pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgraded_is_derived_from_the_kept_counter() {
        // 刷机以后第一次开机：没有保留的文件，不算升级
        assert_eq!(boot_highest(None, 3), (3, false));
        // 换成了更新的固件
        assert_eq!(boot_highest(Some(2), 3), (3, true));
        // 同一个固件重启
        assert_eq!(boot_highest(Some(3), 3), (3, false));
        // 现在的固件比装过的旧（不该发生）：最高序号不往回走
        assert_eq!(boot_highest(Some(5), 3), (5, false));
    }

    #[test]
    fn info_is_read_and_checked() {
        let dir = std::env::temp_dir().join(format!("privd-fwinfo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_info(&dir), None);
        fs::write(dir.join(INFO_VERSION), "25.12.6-mask.4\n").unwrap();
        fs::write(dir.join(INFO_COUNTER), "4\n").unwrap();
        fs::write(dir.join(INFO_PLATFORM), "x86-64-generic\n").unwrap();
        assert_eq!(
            read_info(&dir),
            Some(FirmwareStatus { version: "25.12.6-mask.4".into(), counter: 4, platform: "x86-64-generic".into(), manual: false })
        );
        fs::write(dir.join(INFO_MANUAL), "").unwrap();
        assert!(read_info(&dir).unwrap().manual);
        fs::write(dir.join(INFO_COUNTER), "0\n").unwrap();
        assert_eq!(read_info(&dir), None);
        fs::write(dir.join(INFO_COUNTER), "4\n").unwrap();
        fs::write(dir.join(INFO_PLATFORM), "x86 64\n").unwrap();
        assert_eq!(read_info(&dir), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_platform_has_its_own_manifest() {
        assert_eq!(manifest_file("x86-64-generic"), "firmware.json");
        let flint = "mediatek-filogic-glinet_gl-mt6000";
        assert!(release::platform_ok(flint));
        assert_eq!(manifest_file(flint), "firmware-mediatek-filogic-glinet_gl-mt6000.json");
        // 只能手动刷写的设备只认写着 sysupgrade 镜像的清单，能在线安装的设备只认内核加根文件系统的
        let file = |n: &str, size: u64| serde_json::json!({ "file": n, "sha256": "c".repeat(64), "size": size });
        let manifest = |artifacts: serde_json::Value| {
            let m = serde_json::json!({
                "format": 2, "kind": "firmware", "version": "25.12.6-mask.5", "counter": 5, "platform": flint,
                "security": true, "artifacts": artifacts
            });
            release::parse_firmware_manifest(m.to_string().as_bytes()).unwrap()
        };
        let by_hand = manifest(serde_json::json!({ "sysupgrade": file("s.bin", 40_000_000) }));
        let online = manifest(serde_json::json!({ "kernel": file("k", 6_000_000), "rootfs": file("r", 40_345_600) }));
        assert_eq!((by_hand.manual(), by_hand.download_size()), (true, 40_000_000));
        let info = |manual| FirmwareStatus {
            version: "25.12.6-mask.4".into(),
            counter: 4,
            platform: flint.into(),
            manual,
        };
        assert_eq!(check_fits(&by_hand, &info(true), 4), Ok(()));
        assert_eq!(check_fits(&online, &info(false), 4), Ok(()));
        assert_eq!(check_fits(&by_hand, &info(false), 4), Err("firmware_platform_mismatch"));
        assert_eq!(check_fits(&online, &info(true), 4), Err("firmware_platform_mismatch"));
        assert_eq!(check_fits(&by_hand, &info(true), 5), Err("release_not_newer"));
    }

    #[test]
    fn status_errors_are_bare_codes() {
        for c in FIRMWARE_ERRORS {
            assert_eq!(super::super::upgrade::known_code(WHAT, c, FIRMWARE_ERRORS), *c);
            assert!(c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "{c}");
        }
        assert_eq!(
            super::super::upgrade::known_code(WHAT, "firmware_backup_failed: io", FIRMWARE_ERRORS),
            "firmware_backup_failed"
        );
        assert_eq!(super::super::upgrade::known_code(WHAT, "<x>", FIRMWARE_ERRORS), "release_fetch_failed");
        for c in [CANCEL_WIPE, CANCEL_LOCK, CANCEL_EMERGENCY, ROLLED_BACK] {
            assert!(FIRMWARE_ERRORS.contains(&c), "{c}");
        }
    }

    #[test]
    fn listed_files_are_summed_uncompressed() {
        let dir = std::env::temp_dir().join(format!("privd-fwlist-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("engines")).unwrap();
        fs::write(dir.join("a"), vec![0u8; 1000]).unwrap();
        fs::write(dir.join("engines").join("b"), vec![0u8; 24]).unwrap();
        std::os::unix::fs::symlink("b", dir.join("engines").join("current")).unwrap();
        // 一行一个；符号链接、不存在的文件、不是绝对路径的行（sysupgrade 的提示）不算
        let list = format!(
            "{}\n{}\n{}\n{}\nnot a path\n\n",
            dir.join("a").display(),
            dir.join("engines/b").display(),
            dir.join("engines/current").display(),
            dir.join("missing").display()
        );
        assert_eq!(listed_bytes(&list), 1024);
        assert_eq!(listed_bytes(""), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelling_removes_the_download_and_the_backup() {
        for shred in [true, false] {
            let dir = std::env::temp_dir().join(format!("privd-fwcancel-{}-{shred}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("rootfs.squashfs"), b"image").unwrap();
            fs::write(dir.join(BACKUP_FILE), b"backup").unwrap();
            remove_install(Some(&dir), shred);
            assert!(!dir.exists(), "{shred}");
            remove_install(None, shred);
        }
    }

    #[test]
    fn web_listener_is_found_by_socket_owner() {
        // 这个测试进程自己在 443 上听不了（不是 root 也可能被占）：只查找不到时是假
        assert!(!web_listening(u32::MAX - 1));
    }

    #[test]
    fn commands_run_in_their_own_group_with_a_time_limit() {
        let sh = Path::new("/bin/sh");
        let r = run_timed(sh, &["-c", "echo out; echo err >&2; exit 3"], Duration::from_secs(5), |_| {}).unwrap();
        assert!(
            !r.ok && r.status.contains('3') && r.output.contains("out") && r.output.contains("err"),
            "{}",
            r.output
        );
        let mut pid = 0;
        let t = Instant::now();
        let r = run_timed(sh, &["-c", "sleep 30 & sleep 30"], Duration::from_millis(300), |p| pid = p).unwrap();
        assert!(!r.ok && t.elapsed() < Duration::from_secs(10));
        assert!(pid > 0);
        // 整组都结束了（后台的那个 sleep 也是）：组里没有还在运行的进程（结束了、还没被收尸的不算）
        let alive = || {
            fs::read_dir("/proc").unwrap().flatten().any(|e| {
                let stat = fs::read_to_string(e.path().join("stat")).unwrap_or_default();
                let rest = stat.rsplit_once(") ").map(|(_, r)| r).unwrap_or("");
                let f: Vec<&str> = rest.split_whitespace().collect();
                f.len() > 2 && f[2] == pid.to_string() && f[0] != "Z" && f[0] != "X"
            })
        };
        let t = Instant::now();
        while alive() && t.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!alive());
    }
}
