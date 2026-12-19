//! 引擎文件的一次性运行（`version`、`check`、检查补丁的试运行）：一律以引擎用户运行，从不以 root（§14.1、D84）。
//!
//! 引擎文件是从外面下载来的（哪怕签过名），发布私钥一旦泄露，它就可能是恶意的：以 root 运行它的任何一个子命令，
//! 它就能改 guard。所以和监管着的引擎（mod.rs 的 spawn_engine）一样：
//! - 引擎的 uid 和 gid；std 在从 root 换 uid 时清空附加组；换 uid 以后 capabilities 全部清空，再加 no_new_privs，
//!   它也拿不回来（setuid 程序、文件 capabilities 都不起作用）
//! - 标准输入为空；privd 死了它也死（PDEATHSIG，在换 uid 之后设，换 uid 会清掉它）
//! - 有硬性的时限：到点还没结束就杀掉（挂住的 `version` 不能卡住 privd）；输出留下开头、末尾共 64 KiB，
//!   中间的读掉、丢弃（不关管道，输出多的子进程不会被 SIGPIPE 杀掉），一共最多读 16 MiB
//! - 自己一个进程组：结束或到点时整组杀掉，它生出来的进程不会留下；读输出也有时限，
//!   逃出进程组、拿着输出管道不放的子进程卡不住 privd
//!
//! 给 `check` 的配置文件照旧是 root:引擎组 0640，引擎的组读得到，别人读不到。

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// `version` 的时限
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
/// `check` 的时限（大的配置也只要一两秒）
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT: u64 = 64 * 1024;
/// 输出一共最多读这么多（多出 MAX_OUTPUT 的部分读掉、丢弃）：3000 个 Xray 出站的警告约 0.7 MB
const MAX_DRAIN: u64 = 16 * 1024 * 1024;
/// 内存盘里一份进程日志（engine.log、xray.log）的上限：打开时已经超过的，先清空再写（发现 62）
pub const RUN_LOG_MAX: u64 = 2 * 1024 * 1024;
/// 进程结束以后，最多再等它的输出这么久
const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// 引擎进程的全部环境变量（监管着的引擎和一次性运行都一样；别的一概不继承，代理设置之类设备上本来也没有）。
///
/// Tailscale 端点（D86）：只经 DERP 中继。`TS_DEBUG_ALWAYS_USE_DERP`：magicsock 根本不开 UDP 套接字（没有 STUN、
/// 没有点对点的探测）；`TS_DEBUG_NEVER_DIRECT_UDP`：不发、不认直连路径上的 disco 包，数据只走 DERP。
/// guard 只放行白名单，点对点的包本来也出不去，但边界之外这里明确关掉，不靠别的设计的副作用。
/// `TS_NO_LOGS_NO_SUPPORT`：不往 Tailscale 的服务发日志（sing-box 用的 Tailscale 分支本来就关了，这里再声明一次）。
///
/// `SING_TUN_DEFAULT_ROUTE_TABLE`（sim/sing-tun-default-route-table.patch，D86）：上联口的默认路由在 uplink 表里，
/// 主路由表里故意没有；sing-box 只在主路由表里找"默认网卡"，找不到就把网络当成断了（WireGuard 端点因此一直是 down 的，
/// docs/sim-findings.md 发现 27）。补丁让它主路由表里没有时再看这一张表。只是认出默认网卡，不加、不改任何路由和规则；
/// 表号固定是 uplink 表，不能从配置或界面改
pub const ENGINE_ENV: [(&str, &str); 5] = [
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("TS_DEBUG_ALWAYS_USE_DERP", "true"),
    ("TS_DEBUG_NEVER_DIRECT_UDP", "true"),
    ("TS_NO_LOGS_NO_SUPPORT", "true"),
    ("SING_TUN_DEFAULT_ROUTE_TABLE", super::TABLE_UPLINK),
];

/// 以谁的身份运行
#[derive(Debug, Clone, Copy)]
pub struct EngineUser {
    pub uid: u32,
    pub gid: u32,
}

/// 运行的结果
pub enum Ran {
    /// 在时限内结束了
    Exited { status: ExitStatus, stdout: String, stderr: String },
    /// 到点还在跑（已经杀掉）
    StillRunning { stdout: String, stderr: String },
}

/// 以引擎用户启动 `bin args…`（工作目录 cwd），等它结束或到点杀掉
pub fn run(bin: &Path, user: EngineUser, args: &[&str], cwd: &Path, timeout: Duration) -> Result<Ran, String> {
    let mut child = spawn(bin, user, args, cwd)?;
    let pid = child.id();
    let out = read_limited(child.stdout.take());
    let err = read_limited(child.stderr.take());
    let deadline = Instant::now() + timeout;
    let finished = loop {
        match exited(pid) {
            Ok(true) => break true,
            Ok(false) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Ok(false) => break false,
            Err(e) => {
                kill_group(pid);
                let _ = child.wait();
                return Err(e.to_string());
            }
        }
    };
    // 连同它生出来的进程（本来不该有）整组杀掉，再收尸：一次性的运行不留下任何东西
    kill_group(pid);
    let status = child.wait().map_err(|e| e.to_string())?;
    let stdout = out.recv_timeout(OUTPUT_GRACE).unwrap_or_default();
    let stderr = err.recv_timeout(OUTPUT_GRACE).unwrap_or_default();
    Ok(if finished { Ran::Exited { status, stdout, stderr } } else { Ran::StillRunning { stdout, stderr } })
}

/// 子进程结束了没有。不收尸（WNOWAIT）：收尸之前它的进程号、进程组号不会被别的进程用上，之后才能放心地杀整组
fn exited(pid: u32) -> std::io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    loop {
        if unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) } == 0 {
            return Ok(unsafe { info.si_pid() } != 0);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// 杀掉以 pid 为组长的进程组（spawn 时让它自己一组）
fn kill_group(pid: u32) {
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
}

fn spawn(bin: &Path, user: EngineUser, args: &[&str], cwd: &Path) -> Result<Child, String> {
    let parent = unsafe { libc::getpid() };
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .envs(ENGINE_ENV)
        .current_dir(cwd)
        .uid(user.uid)
        .gid(user.gid)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // std 先换 uid/gid（从 root 换时清空附加组），再跑这里：PDEATHSIG 要在换 uid 之后设，并核对父进程尚未退出、复原信号掩码
    unsafe {
        cmd.pre_exec(move || {
            super::sys::clear_signal_mask()?;
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    cmd.spawn().map_err(|e| format!("{}：{e}", bin.display()))
}

/// 在另一个线程里读输出，读完从通道交回来。留下开头和末尾各 MAX_OUTPUT 的一半（出错的原因一般在最后），中间的
/// 读掉、丢弃：读满就关管道的话，子进程再写就被 SIGPIPE 杀掉（Xray 每个 VMess 出站打一行警告，几百个节点的
/// `run -test` 因此失败，sim-findings 发现 61）。一共最多读 MAX_DRAIN，再多就关管道
fn read_limited(r: Option<impl Read + Send + 'static>) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let out = match r {
            Some(r) => head_and_tail(r.take(MAX_DRAIN)),
            None => Vec::new(),
        };
        let _ = tx.send(String::from_utf8_lossy(&out).into_owned());
    });
    rx
}

fn head_and_tail(mut r: impl Read) -> Vec<u8> {
    let keep = (MAX_OUTPUT / 2) as usize;
    let (mut head, mut tail, mut skipped) = (Vec::new(), Vec::new(), 0usize);
    let mut chunk = [0u8; 8192];
    loop {
        let n = match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut c = &chunk[..n];
        if head.len() < keep {
            let k = c.len().min(keep - head.len());
            head.extend_from_slice(&c[..k]);
            c = &c[k..];
        }
        tail.extend_from_slice(c);
        if tail.len() > 2 * keep {
            let cut = tail.len() - keep;
            tail.drain(..cut);
            skipped += cut;
        }
    }
    if tail.len() > keep {
        let cut = tail.len() - keep;
        tail.drain(..cut);
        skipped += cut;
    }
    if skipped > 0 {
        head.extend_from_slice(format!("\n…（中间 {skipped} 字节略去）…\n").as_bytes());
    }
    head.extend_from_slice(&tail);
    head
}

/// 引擎自己报的版本（`<bin> version` 第一行）
pub fn version(bin: &Path, user: EngineUser) -> Option<String> {
    version_output(bin, user).ok().map(|(v, _)| v)
}

/// 运行一次 `<bin> version`：报的版本，和整段输出（升级时还要从同一段输出里看 `Tags:` 一行，不再运行第二次）。
/// 没有得到版本时返回原因（只进日志）：启动不了（例如文件所在的文件系统不许执行，发现 81）、没有正常退出、
/// 到点没结束、第一行不对。引擎的 `version` 只输出版本和编译信息，不含用户的数据
pub fn version_output(bin: &Path, user: EngineUser) -> Result<(String, String), String> {
    match run(bin, user, &["version"], Path::new("/"), VERSION_TIMEOUT).map_err(|e| format!("启动不了：{e}"))? {
        Ran::Exited { status, stdout, .. } if status.success() => crate::release::engine_version_line(&stdout)
            .map(|v| (v, stdout))
            .ok_or_else(|| "第一行不是 \"mask-tunnel version <版本>\"（D95）".to_string()),
        Ran::Exited { status, stderr, .. } => Err(format!("{status}：{}", tail_chars(stderr.trim(), 200))),
        Ran::StillRunning { .. } => Err(format!("{} 秒还没结束，已经杀掉", VERSION_TIMEOUT.as_secs())),
    }
}

/// 字符串最后 n 个字符（按字符算，不切在多字节字符中间）
fn tail_chars(s: &str, n: usize) -> &str {
    match s.char_indices().rev().nth(n.saturating_sub(1)) {
        Some((i, _)) if n > 0 => &s[i..],
        _ if n == 0 => "",
        _ => s,
    }
}

/// `<bin> check -c <config>`：通过返回 Ok，不通过返回引擎说的原因（只进日志）
pub fn check(bin: &Path, user: EngineUser, config: &Path) -> Result<(), String> {
    let c = config.to_string_lossy();
    match run(bin, user, &["check", "-c", &c], Path::new("/"), CHECK_TIMEOUT)? {
        Ran::Exited { status, .. } if status.success() => Ok(()),
        Ran::Exited { status, stderr, .. } => Err(format!("{status}：{}", stderr.trim())),
        Ran::StillRunning { .. } => Err(format!("{} 秒还没结束，已经杀掉", CHECK_TIMEOUT.as_secs())),
    }
}

/// 打开内存盘里一份进程日志，追加写，root 0600。已经超过 `max` 的先清空：进程每次启动都往里写（Xray 每个 VMess 出站
/// 一行弃用警告，几千个节点时每次几百 KB），长时间不重启会把内存盘占满（发现 62）
pub fn open_run_log(path: &Path, max: u64) -> std::io::Result<File> {
    if fs::metadata(path).is_ok_and(|m| m.len() > max) {
        OpenOptions::new().write(true).truncate(true).open(path)?;
    }
    let f = OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).ok();
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试以自己的身份运行（换成同一个 uid 不需要特权）
    fn me() -> EngineUser {
        EngineUser { uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } }
    }

    fn sh(script: &str, timeout: Duration) -> Ran {
        run(Path::new("/bin/sh"), me(), &["-c", script], Path::new("/"), timeout).unwrap()
    }

    #[test]
    fn version_failures_say_why() {
        let dir = std::env::temp_dir().join(format!("privd-version-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, body: &str, mode: u32| {
            let p = dir.join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        let ok = script("ok", "echo 'mask-tunnel version 1.2.3-mask'; echo 'Tags: a,b'", 0o755);
        assert_eq!(version_output(&ok, me()).unwrap().0, "1.2.3-mask");
        assert_eq!(version(&ok, me()).as_deref(), Some("1.2.3-mask"));
        // 不能执行（和挂成 noexec 的文件系统一样拿到 EACCES，发现 81）
        let noexec = script("noexec", "echo 'mask-tunnel version 1.2.3-mask'", 0o644);
        let why = version_output(&noexec, me()).unwrap_err();
        assert!(why.starts_with("启动不了："), "{why}");
        assert_eq!(version(&noexec, me()), None);
        let bad = script("bad", "echo boom >&2; exit 2", 0o755);
        let why = version_output(&bad, me()).unwrap_err();
        assert!(why.contains('2') && why.ends_with("boom"), "{why}");
        let other = script("other", "echo 'sing-box version 1.2.3'", 0o755);
        assert!(version_output(&other, me()).unwrap_err().contains("第一行不是"));
        assert_eq!(tail_chars("一二三四", 2), "三四");
        assert_eq!(tail_chars("ab", 5), "ab");
        assert_eq!(tail_chars("ab", 0), "");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exits_and_output() {
        match sh("echo out; echo err >&2; exit 3", Duration::from_secs(10)) {
            Ran::Exited { status, stdout, stderr } => {
                assert_eq!((status.code(), stdout.as_str(), stderr.as_str()), (Some(3), "out\n", "err\n"));
            }
            Ran::StillRunning { .. } => panic!("应该已经结束"),
        }
    }

    #[test]
    fn long_output_is_drained_and_keeps_head_and_tail() {
        // 发现 61：输出比 MAX_OUTPUT 多时照样跑完、正常退出（不被 SIGPIPE 杀掉），留下开头和末尾
        let script = "echo first; i=0; while [ $i -lt 3000 ]; do echo 'warning line warning line warning line'; \
                      i=$((i+1)); done; echo last; exit 0";
        match sh(script, Duration::from_secs(20)) {
            Ran::Exited { status, stdout, .. } => {
                assert!(status.success(), "{status}");
                assert!(stdout.starts_with("first\n") && stdout.ends_with("last\n"), "{}", &stdout[..80]);
                assert!(stdout.contains("字节略去") && stdout.len() <= MAX_OUTPUT as usize + 100, "{}", stdout.len());
            }
            Ran::StillRunning { .. } => panic!("应该已经结束"),
        }
        // 短的原样
        let out = head_and_tail(&b"abc\n"[..]);
        assert_eq!(out, b"abc\n");
    }

    #[test]
    fn killed_at_the_deadline() {
        let t = Instant::now();
        assert!(matches!(sh("sleep 30", Duration::from_millis(300)), Ran::StillRunning { .. }));
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn leftover_children_are_killed_and_do_not_block() {
        // 结束前在后台留一个拿着输出管道的进程：整组杀掉，不等它（不杀就要等到 OUTPUT_GRACE）
        let t = Instant::now();
        let out = match sh("sleep 30 & echo $!", Duration::from_secs(20)) {
            Ran::Exited { status, stdout, .. } => {
                assert!(status.success(), "{status}");
                stdout
            }
            Ran::StillRunning { .. } => panic!("应该已经结束"),
        };
        assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
        let pid: u32 = out.trim().parse().unwrap();
        // 没了，或者只剩等着收尸的僵尸
        let gone = || match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(st) => st.rsplit(')').next().unwrap_or("").trim_start().starts_with('Z'),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !gone() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone(), "留下的进程 {pid} 没被杀掉");
    }

    #[test]
    fn stdin_is_empty_and_env_is_clean() {
        // 不改测试进程自己的环境（别的测试线程在读）：看从外面带进来的 HOME 有没有漏过去
        // 也看 ENGINE_ENV 里的都在（Tailscale 只经 DERP 中继、默认网卡的表），别的没有
        let script = "cat; echo \"[$HOME][$PATH][$TS_DEBUG_ALWAYS_USE_DERP][$TS_DEBUG_NEVER_DIRECT_UDP]\
                      [$SING_TUN_DEFAULT_ROUTE_TABLE]\"; env | grep -v '^SHLVL=' | wc -l";
        match sh(script, Duration::from_secs(10)) {
            // 5 个是 ENGINE_ENV，第 6 个是 sh 自己设的 PWD（busybox 的 sh 还设 SHLVL，dash 不设：不数它）
            Ran::Exited { stdout, .. } => {
                assert_eq!(stdout, "[][/usr/sbin:/usr/bin:/sbin:/bin][true][true][100]\n6\n")
            }
            Ran::StillRunning { .. } => panic!("标准输入应该是空的"),
        }
    }

    #[test]
    fn run_log_is_emptied_once_over_the_cap() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("privd-runlog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.log");
        // 没有的新建，0600
        writeln!(open_run_log(&path, 100).unwrap(), "{}", "a".repeat(60)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // 没超过上限的接着追加
        writeln!(open_run_log(&path, 100).unwrap(), "{}", "b".repeat(60)).unwrap();
        let s = fs::read_to_string(&path).unwrap();
        assert!(s.starts_with('a') && s.ends_with("b\n") && s.len() == 122, "{}", s.len());
        // 超过了的先清空
        writeln!(open_run_log(&path, 100).unwrap(), "c").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "c\n");
        fs::remove_dir_all(&dir).unwrap();
    }
}
