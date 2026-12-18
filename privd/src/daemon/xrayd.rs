//! Xray 进程（L7，D124，DESIGN.md §9"Xray 插件的做法"）：配置的写入和预检，启动、等它的入站都在听，停下。
//!
//! Xray 和引擎是一套：有交给 Xray 的节点时，监管线程先起 Xray、等它的入站都在听，再起引擎；停的时候先停引擎再停 Xray；
//! 任何一个自己退出了，两个都停下，按引擎崩溃处理（断网保护、退避重启，supervise）。
//!
//! 和引擎一样：以自己的用户（xray，1002）运行，没有 capabilities（换 uid 时清空、no_new_privs），环境变量只有 PATH，
//! 标准输入为空，privd 死了它也死（PDEATHSIG）。配置文件是 root:xray 0640；检查和运行的输出只进内存盘里的
//! xray.log（root 0600，锁定、紧急清除时擦掉，超过 2 MiB 时下次打开先清空），不进 privd 的日志：里面可能有节点的地址。

use super::engine_exec::{self, EngineUser, Ran};
use super::{log, sys, vault, Daemon, TxnError};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::chown;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Xray 起来以后最多等多久它的入站都在听（3000 个入站在虚拟机里也只要一两秒）
const LISTEN_TIMEOUT: Duration = Duration::from_secs(20);
/// 文件描述符的上限：Xray 每个入站听 TCP 和 UDP 两个，每个连接再占两个（进来的、出去的）。privd 启动时把自己的硬上限
/// 提到这么多（raise_nofile_limit），子进程继承
const NOFILE: u64 = 65536;

/// 监管着的一套隧道进程：引擎，和它要用的 Xray（有交给 Xray 的节点时）
pub(super) struct Tunnel {
    pub engine: Child,
    pub xray: Option<Child>,
}

/// 写好、查过的 Xray 配置：文件和它要听的端口
pub(super) struct XrayConfig {
    pub path: PathBuf,
    pub ports: Vec<u16>,
}

/// 引擎配置的文件名对应的 Xray 配置的文件名：engine.json → xray.json，engine.next.json → xray.next.json
pub(super) fn xray_name(engine_name: &str) -> String {
    match engine_name.strip_prefix("engine") {
        Some(rest) => format!("xray{rest}"),
        None => format!("xray.{engine_name}"),
    }
}

/// Xray 配置里入站的端口
fn inbound_ports(cfg: &Value) -> Vec<u16> {
    cfg["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["port"].as_u64().and_then(|p| u16::try_from(p).ok()))
        .collect()
}

/// /proc/net/tcp 的内容里，在 127.0.0.1 上听着的端口
fn listening_loopback(text: &str) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for line in text.lines().skip(1) {
        let mut f = line.split_whitespace();
        let (Some(_), Some(local), Some(_), Some(state)) = (f.next(), f.next(), f.next(), f.next()) else { continue };
        // 状态 0A 是 LISTEN；地址按内核里的字节序打印，小端的机器上是 0100007F
        let Some((addr, port)) = local.split_once(':') else { continue };
        if state == "0A" && (addr == "0100007F" || addr == "7F000001") {
            if let Ok(p) = u16::from_str_radix(port, 16) {
                out.insert(p);
            }
        }
    }
    out
}

impl Daemon {
    /// 这台设备能用 Xray：有 Xray 的可执行文件，guard 里也有它的规则
    pub(super) fn xray_ready(&self) -> bool {
        self.cfg.xray_bin.as_ref().is_some_and(|p| p.is_file()) && self.loaded.xray
    }

    fn xray_user(&self) -> EngineUser {
        EngineUser { uid: self.cfg.xray_uid, gid: self.cfg.xray_uid }
    }

    fn xray_log(&self) -> std::io::Result<fs::File> {
        engine_exec::open_run_log(&self.cfg.run_dir.join("xray.log"), engine_exec::RUN_LOG_MAX)
    }

    /// 和引擎配置 `engine_name` 一起的 Xray 配置：写到对应的文件，用 Xray 自己的检查（`run -test`）预检。
    /// 没有交给 Xray 的节点时删掉这个文件，返回 None
    pub(super) fn write_xray_config(
        &self,
        cfg: Option<&Value>,
        engine_name: &str,
    ) -> Result<Option<XrayConfig>, TxnError> {
        let path = self.cfg.run_dir.join(xray_name(engine_name));
        let Some(cfg) = cfg else {
            vault::shred(&path);
            return Ok(None);
        };
        let Some(bin) = self.cfg.xray_bin.clone().filter(|_| self.xray_ready()) else {
            vault::shred(&path);
            return Err(TxnError::new("xray_missing"));
        };
        let data = serde_json::to_vec_pretty(cfg).unwrap();
        sys::write_atomic(&path, &data, 0o640).map_err(TxnError::new)?;
        chown(&path, Some(0), Some(self.cfg.xray_uid)).ok();
        let c = path.to_string_lossy();
        let ran = engine_exec::run(
            &bin,
            self.xray_user(),
            &["run", "-test", "-c", &c],
            Path::new("/"),
            engine_exec::CHECK_TIMEOUT,
        );
        let failed = match ran {
            Ok(Ran::Exited { status, .. }) if status.success() => None,
            Ok(Ran::Exited { status, stdout, stderr }) => Some((status.to_string(), stdout + &stderr)),
            Ok(Ran::StillRunning { .. }) => Some(("timeout".to_string(), String::new())),
            Err(e) => Some((e, String::new())),
        };
        match failed {
            None => Ok(Some(XrayConfig { path, ports: inbound_ports(cfg) })),
            Some((why, out)) => {
                // Xray 说的原因里可能有节点的地址：只进内存盘里的 xray.log
                if let Ok(mut f) = self.xray_log() {
                    let _ = writeln!(f, "xray run -test ({engine_name}): {why}\n{out}");
                }
                log(format!("Xray 的配置检查没有通过（{why}），原因在 xray.log"));
                Err(TxnError::new("xray_check_failed"))
            }
        }
    }

    /// 起 Xray，等它的入站都在 127.0.0.1 上听着。期间它退出了、到点还没听全，都停下它、返回错误
    pub(super) fn spawn_xray(&self, x: &XrayConfig) -> Result<Child, String> {
        let bin = self.cfg.xray_bin.clone().filter(|_| self.xray_ready()).ok_or("xray_missing")?;
        let log_file = self.xray_log().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(bin);
        cmd.arg("run")
            .arg("-c")
            .arg(&x.path)
            .current_dir("/")
            .uid(self.cfg.xray_uid)
            .gid(self.cfg.xray_uid)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(log_file.try_clone().map_err(|e| e.to_string())?)
            .stderr(log_file);
        // 和引擎一样（spawn_engine）：没有 capabilities、拿不回来，privd 死了它也死
        let parent = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                sys::clear_signal_mask()?;
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
                // 软上限提到继承来的硬上限（最多 NOFILE）：不用特权，exec 之前就生效
                let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
                    lim.rlim_cur = lim.rlim_max.min(NOFILE);
                    libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("启动 Xray：{e}"))?;
        let want: BTreeSet<u16> = x.ports.iter().copied().collect();
        let started = Instant::now();
        let deadline = started + LISTEN_TIMEOUT;
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!("Xray 退出（{st}）"));
            }
            let now = fs::read_to_string("/proc/net/tcp").map(|t| listening_loopback(&t)).unwrap_or_default();
            if want.is_subset(&now) {
                log(format!("Xray 启动 {} 毫秒以后 {} 个入站都在听", started.elapsed().as_millis(), want.len()));
                return Ok(child);
            }
            if Instant::now() >= deadline {
                Self::stop_process(&mut child);
                return Err(format!("Xray 的入站 {} 秒内未全部开始监听", LISTEN_TIMEOUT.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// 停下一个进程：先 SIGTERM，3 秒还没退出就 SIGKILL（停住了的进程收不到 SIGTERM，只能等到 SIGKILL）
    pub(super) fn stop_process(child: &mut Child) {
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// privd 启动时：上一次运行留下的 Xray 进程（privd 被 SIGKILL 时 PDEATHSIG 本来会带走它，这里再兜一次底）
    /// privd 启动时：文件描述符的硬上限提到 NOFILE（软上限不动），之后启动的 Xray 继承它。换了 uid 的子进程自己提不高
    /// 硬上限，所以由 privd（root）先提。提不上去（没有 CAP_SYS_RESOURCE，例如模拟环境所在的容器）时记一行，照常运行
    pub(super) fn raise_nofile_limit() {
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 || lim.rlim_max >= NOFILE {
            return;
        }
        let old = lim.rlim_max;
        lim.rlim_max = NOFILE;
        lim.rlim_cur = lim.rlim_cur.min(NOFILE);
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
            log(format!("文件描述符的硬上限保持 {old}，未能提到 {NOFILE}：{}", std::io::Error::last_os_error()));
        }
    }

    pub(super) fn kill_leftover_xray(&self) {
        let uid = self.cfg.xray_uid;
        let Ok(rd) = fs::read_dir("/proc") else { return };
        let mut n = 0;
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
            let Ok(status) = fs::read_to_string(e.path().join("status")) else { continue };
            if leftover(&status, uid) && unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
                n += 1;
            }
        }
        if n > 0 {
            log(format!("停下了上次留下的 {n} 个 Xray 进程"));
        }
    }
}

/// /proc/<pid>/status 是不是一个还在运行的、这个 uid（真实 uid）的进程。已经退出、等着父进程回收的（僵尸）不算：
/// 杀不杀都一样，算进去日志里的个数就不对了（privd 被 kill -9 时它的 Xray 跟着退出，常常还没被回收）
fn leftover(status: &str, uid: u32) -> bool {
    let field =
        |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.split_whitespace().next());
    field("Uid:").and_then(|v| v.parse::<u32>().ok()) == Some(uid) && !matches!(field("State:"), Some("Z" | "X"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leftovers_are_running_processes_of_the_uid() {
        let st = |state: &str, uid: u32| format!("Name:\txray\nState:\t{state}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n");
        assert!(leftover(&st("S (sleeping)", 1002), 1002));
        assert!(leftover(&st("R (running)", 1002), 1002));
        assert!(!leftover(&st("Z (zombie)", 1002), 1002));
        assert!(!leftover(&st("X (dead)", 1002), 1002));
        assert!(!leftover(&st("S (sleeping)", 1001), 1002));
        assert!(!leftover("Name:\tx\n", 1002));
    }

    #[test]
    fn names() {
        assert_eq!(xray_name("engine.json"), "xray.json");
        assert_eq!(xray_name("engine.next.json"), "xray.next.json");
    }

    #[test]
    fn loopback_listeners() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                 0: 0100007F:4E20 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 1 1\n\
                 1: 0100007F:4E21 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1002        0 2 1\n\
                 2: 00000000:4E22 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 3 1\n";
        assert_eq!(listening_loopback(t).into_iter().collect::<Vec<_>>(), [20000]);
    }

    #[test]
    fn ports_from_config() {
        let c = serde_json::json!({"inbounds": [{"port": 20000}, {"port": 20001}]});
        assert_eq!(inbound_ports(&c), [20000, 20001]);
    }
}
