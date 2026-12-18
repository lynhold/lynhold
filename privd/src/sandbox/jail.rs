//! privd 派生 privparse 时，子进程在 exec 之前建的沙箱（D88）。
//!
//! 不用 std 的 `Command::uid/gid`：std 在 `pre_exec` 之前就换了用户，而建挂载命名空间要 root。整个顺序在
//! `Jail::enter` 里（经 `pre_exec` 调用）：
//!
//! 1. `unshare(CLONE_NEWNS | CLONE_NEWIPC)`，把 `/` 递归地设成私有（这里的挂载不传回 privd 的命名空间）；
//! 2. 在挂载点（run 目录下的 `privparse-root`，privd 启动时建）上挂一个很小的 tmpfs（4 KiB、16 个 inode），
//!    里面只建 privparse 所在的目录和一个空文件，把 privparse 只读绑定到那里（nosuid、nodev，可执行）：
//!    路径和外面一样，std 照常按原来的路径执行它；
//! 3. tmpfs 重新挂成只读、nosuid、nodev、noexec，`pivot_root` 进去、卸掉原来的根，`chdir("/")`：
//!    没有 /proc、/dev、/etc，看不到任何 unix socket 的路径，没有可写的地方；
//! 4. 丢掉 capability 的边界集合（还是 root 时），`setgroups(0)`、`setresgid`、`setresuid`（直接用系统调用：
//!    privd 有很多线程，libc 的包装要通知别的线程，fork 出来的子进程里只有一个线程），清空 capabilities，
//!    核对三个 uid、三个 gid、附加组和 capabilities，`setuid(0)`、`setgid(0)` 必须失败；
//! 5. `no_new_privs`、`PDEATHSIG`（换了用户以后才设：换用户会清掉它）、privd 还在，rlimit；
//! 6. 3 号及以后的文件描述符全部设成执行时关闭（`close_range` 的 CLOEXEC：不能直接关，std 报告 exec
//!    失败要用其中的一个管道），执行之后没有一个指向宿主机文件系统的描述符；
//! 7. 最后装第一层 seccomp 过滤，返回，std 执行 privparse。
//!
//! fork 之后不分配内存：路径、过滤器都在父进程里准备好（`prepare`）。失败时把"哪一步、errno"编进 std 报回
//! 父进程的 errno 里（`step_error`），父进程用 `describe` 解出来。

use super::filter;
use libc::{c_int, c_long, c_void};
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// run 目录下的挂载点（空目录；子进程在自己的挂载命名空间里在它上面挂 tmpfs，privd 这边永远是空的）
pub const MOUNT_POINT: &str = "privparse-root";
/// tmpfs 的大小和 inode 个数（根目录、privparse 所在的几层目录、一个文件）
const TMPFS_OPTS: &std::ffi::CStr = c"size=4k,nr_inodes=16,mode=755";
/// privparse 的路径最多几层（inode 的上限里要放得下）
const MAX_DEPTH: usize = 12;

/// 沙箱里的一步。失败时报回父进程的是 `STEP_BASE + 步骤 × 1000 + errno`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Step {
    Unshare = 1,
    MakePrivate,
    MountTmpfs,
    Mkdir,
    CreateFile,
    BindBinary,
    RemountBinary,
    RemountRoot,
    ChdirNewRoot,
    PivotRoot,
    DetachOldRoot,
    ChdirRoot,
    Setgroups,
    DropBounding,
    Setresgid,
    Setresuid,
    ClearCaps,
    VerifyIds,
    VerifyNoRoot,
    NoNewPrivs,
    Pdeathsig,
    ParentGone,
    Rlimit,
    CloseRange,
    Seccomp,
}

const STEPS: [Step; 25] = [
    Step::Unshare,
    Step::MakePrivate,
    Step::MountTmpfs,
    Step::Mkdir,
    Step::CreateFile,
    Step::BindBinary,
    Step::RemountBinary,
    Step::RemountRoot,
    Step::ChdirNewRoot,
    Step::PivotRoot,
    Step::DetachOldRoot,
    Step::ChdirRoot,
    Step::Setgroups,
    Step::DropBounding,
    Step::Setresgid,
    Step::Setresuid,
    Step::ClearCaps,
    Step::VerifyIds,
    Step::VerifyNoRoot,
    Step::NoNewPrivs,
    Step::Pdeathsig,
    Step::ParentGone,
    Step::Rlimit,
    Step::CloseRange,
    Step::Seccomp,
];

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Unshare => "建挂载和 IPC 命名空间（unshare）",
            Step::MakePrivate => "把 / 设成私有挂载",
            Step::MountTmpfs => "在挂载点上挂 tmpfs",
            Step::Mkdir => "在 tmpfs 里建目录",
            Step::CreateFile => "在 tmpfs 里建绑定用的空文件",
            Step::BindBinary => "绑定 privparse",
            Step::RemountBinary => "把 privparse 的绑定改成只读",
            Step::RemountRoot => "把 tmpfs 改成只读",
            Step::ChdirNewRoot => "进入新的根目录",
            Step::PivotRoot => "换根目录（pivot_root）",
            Step::DetachOldRoot => "卸掉原来的根目录",
            Step::ChdirRoot => "chdir(\"/\")",
            Step::Setgroups => "清附加组",
            Step::DropBounding => "丢掉 capability 的边界集合",
            Step::Setresgid => "换 gid",
            Step::Setresuid => "换 uid",
            Step::ClearCaps => "清空 capabilities",
            Step::VerifyIds => "核对 uid、gid、附加组和 capabilities",
            Step::VerifyNoRoot => "核对再也换不回 root",
            Step::NoNewPrivs => "设 no_new_privs",
            Step::Pdeathsig => "设 PDEATHSIG",
            Step::ParentGone => "privd 已经退出",
            Step::Rlimit => "设 rlimit",
            Step::CloseRange => "把文件描述符设成执行时关闭",
            Step::Seccomp => "装 seccomp 过滤",
        }
    }
}

const STEP_BASE: i32 = 1_000_000;

/// 一步失败时交给 std 的错误：步骤和 errno 编进一个数里（std 只把子进程的 errno 报回父进程）。不分配内存
fn step_error(step: Step, errno: i32) -> io::Error {
    io::Error::from_raw_os_error(STEP_BASE + step as i32 * 1000 + errno.clamp(0, 999))
}

/// std 报回来的启动错误：是沙箱里的哪一步失败、为什么（日志和错误码的细节里用）。别的错误照原样
pub fn describe(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(code) if (STEP_BASE..STEP_BASE + 100_000).contains(&code) => {
            let (step, errno) = ((code - STEP_BASE) / 1000, (code - STEP_BASE) % 1000);
            let name = STEPS.iter().find(|s| **s as i32 == step).map_or("未知的一步", |s| s.name());
            match errno {
                0 => format!("沙箱：{name}没有通过"),
                n => format!("沙箱：{name}失败：{}", io::Error::from_raw_os_error(n)),
            }
        }
        _ => e.to_string(),
    }
}

/// 失败的那一步（测试用）
pub fn failed_step(e: &io::Error) -> Option<Step> {
    let code = e.raw_os_error()?;
    if !(STEP_BASE..STEP_BASE + 100_000).contains(&code) {
        return None;
    }
    STEPS.iter().copied().find(|s| *s as i32 == (code - STEP_BASE) / 1000)
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn check(step: Step, r: c_long) -> io::Result<()> {
    if r < 0 {
        Err(step_error(step, errno()))
    } else {
        Ok(())
    }
}

/// `capget`/`capset` 的头和数据（linux/capability.h，版本 3 有两组 32 位）
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: c_int,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// 在父进程里准备好的一次沙箱：子进程里只读这些，不分配
pub struct Jail {
    /// 挂载点（tmpfs 挂在这里，pivot_root 进去）
    root: CString,
    /// tmpfs 里要建的目录（挂载点 + privparse 所在的每一层），由浅到深
    dirs: Vec<CString>,
    /// tmpfs 里绑定用的空文件（挂载点 + privparse 的路径）
    target: CString,
    /// privparse 本身（绑定的来源）
    bin: CString,
    exec_path: PathBuf,
    uid: u32,
    gid: u32,
    cpu_secs: u64,
    parent: libc::pid_t,
    filter: Vec<libc::sock_filter>,
}

/// rlimit：内存 512 MiB、CPU 时间、32 个文件描述符，禁止写文件和生成 core（§11.5）
fn limits(cpu_secs: u64) -> [(c_int, u64); 5] {
    [
        (libc::RLIMIT_AS as c_int, 512 << 20),
        (libc::RLIMIT_CPU as c_int, cpu_secs),
        (libc::RLIMIT_NOFILE as c_int, 32),
        (libc::RLIMIT_FSIZE as c_int, 0),
        (libc::RLIMIT_CORE as c_int, 0),
    ]
}

fn cstr(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| format!("{} 里有 NUL", p.display()))
}

impl Jail {
    /// 在父进程里准备：privparse 的真实路径（解开符号链接，沙箱里按它绑定、按它执行）、挂载点（不在就建，
    /// 0700）、要建的目录、第一层过滤器。`mount_point` 通常是 run 目录下的 `MOUNT_POINT`
    pub fn prepare(bin: &Path, mount_point: &Path, uid: u32, gid: u32, cpu_secs: u64) -> Result<Jail, String> {
        if uid == 0 || gid == 0 {
            return Err("沙箱不以 root 运行 privparse".into());
        }
        let bin = std::fs::canonicalize(bin).map_err(|e| format!("{}：{e}", bin.display()))?;
        if !std::fs::metadata(&bin).map_err(|e| format!("{}：{e}", bin.display()))?.is_file() {
            return Err(format!("{} 不是普通文件", bin.display()));
        }
        if !mount_point.is_dir() {
            std::fs::create_dir_all(mount_point).map_err(|e| format!("{}：{e}", mount_point.display()))?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mount_point, std::fs::Permissions::from_mode(0o700)).ok();
        }
        let root = std::fs::canonicalize(mount_point).map_err(|e| format!("{}：{e}", mount_point.display()))?;
        let parts: Vec<&std::ffi::OsStr> = bin
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        if parts.is_empty() || parts.len() > MAX_DEPTH {
            return Err(format!("{} 的层数不合适（最多 {MAX_DEPTH} 层）", bin.display()));
        }
        let mut dirs = Vec::new();
        let mut at = root.clone();
        for p in &parts[..parts.len() - 1] {
            at.push(p);
            dirs.push(cstr(&at)?);
        }
        at.push(parts[parts.len() - 1]);
        let filter = filter::compile(&filter::stage1()?)?;
        Ok(Jail {
            root: cstr(&root)?,
            dirs,
            target: cstr(&at)?,
            bin: cstr(&bin)?,
            exec_path: bin,
            uid,
            gid,
            cpu_secs,
            parent: std::process::id() as libc::pid_t,
            filter,
        })
    }

    /// 执行的路径（解开符号链接以后的；沙箱里只有它）
    pub fn exec_path(&self) -> &Path {
        &self.exec_path
    }

    /// 在 fork 出来的子进程里、exec 之前调用（std 的 `pre_exec`）：按模块说明里的顺序建沙箱。
    /// 只用系统调用，不分配内存；任何一步失败都返回错误，std 让这次派生失败
    ///
    /// # Safety
    /// 只能在 fork 出来的、只有一个线程的子进程里调用：它改的是整个进程的挂载命名空间、根目录、用户
    pub unsafe fn enter(&self) -> io::Result<()> {
        let null = std::ptr::null::<libc::c_char>();
        let nodata = std::ptr::null::<c_void>();
        libc::umask(0o022);
        // 恢复默认信号掩码：privd 屏蔽了 SIGTERM/SIGINT，子进程不应继承被屏蔽的信号掩码
        let _ = crate::daemon::sys::clear_signal_mask();

        // 1–3：只有 privparse 本身的只读根目录
        check(Step::Unshare, libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWIPC) as c_long)?;
        check(
            Step::MakePrivate,
            libc::mount(null, c"/".as_ptr(), null, libc::MS_REC | libc::MS_PRIVATE, nodata) as c_long,
        )?;
        let opts = TMPFS_OPTS.as_ptr().cast::<c_void>();
        let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        check(
            Step::MountTmpfs,
            libc::mount(c"privparse".as_ptr(), self.root.as_ptr(), c"tmpfs".as_ptr(), flags, opts) as c_long,
        )?;
        for d in &self.dirs {
            check(Step::Mkdir, libc::mkdir(d.as_ptr(), 0o755) as c_long)?;
        }
        let fd =
            libc::open(self.target.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o644);
        check(Step::CreateFile, fd as c_long)?;
        libc::close(fd);
        check(
            Step::BindBinary,
            libc::mount(self.bin.as_ptr(), self.target.as_ptr(), null, libc::MS_BIND, nodata) as c_long,
        )?;
        let ro_bind = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
        check(Step::RemountBinary, libc::mount(null, self.target.as_ptr(), null, ro_bind, nodata) as c_long)?;
        let ro_root = libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        check(Step::RemountRoot, libc::mount(null, self.root.as_ptr(), null, ro_root, nodata) as c_long)?;
        check(Step::ChdirNewRoot, libc::chdir(self.root.as_ptr()) as c_long)?;
        check(Step::PivotRoot, libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()))?;
        check(Step::DetachOldRoot, libc::umount2(c".".as_ptr(), libc::MNT_DETACH) as c_long)?;
        check(Step::ChdirRoot, libc::chdir(c"/".as_ptr()) as c_long)?;

        // 4：身份
        check(Step::Setgroups, libc::syscall(libc::SYS_setgroups, 0 as c_long, std::ptr::null::<libc::gid_t>()))?;
        for cap in 0..64 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
                // 内核认识的 capability 都丢完了
                if errno() == libc::EINVAL && cap > 0 {
                    break;
                }
                return Err(step_error(Step::DropBounding, errno()));
            }
        }
        let (u, g) = (self.uid as c_long, self.gid as c_long);
        check(Step::Setresgid, libc::syscall(libc::SYS_setresgid, g, g, g))?;
        check(Step::Setresuid, libc::syscall(libc::SYS_setresuid, u, u, u))?;
        let mut hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
        let caps = [CapData::default(); 2];
        check(Step::ClearCaps, libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, caps.as_ptr()))?;
        check(
            Step::ClearCaps,
            libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0) as c_long,
        )?;
        let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
        check(Step::VerifyIds, libc::syscall(libc::SYS_getresuid, &mut r, &mut e, &mut s))?;
        if (r, e, s) != (self.uid, self.uid, self.uid) {
            return Err(step_error(Step::VerifyIds, 0));
        }
        let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
        check(Step::VerifyIds, libc::syscall(libc::SYS_getresgid, &mut r, &mut e, &mut s))?;
        if (r, e, s) != (self.gid, self.gid, self.gid)
            || libc::syscall(libc::SYS_getgroups, 0 as c_long, std::ptr::null_mut::<libc::gid_t>()) != 0
        {
            return Err(step_error(Step::VerifyIds, 0));
        }
        let mut hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
        let mut now = [CapData { effective: !0, permitted: !0, inheritable: !0 }; 2];
        check(Step::VerifyIds, libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, now.as_mut_ptr()))?;
        // ambient 的必须同时在 permitted 和 inheritable 里（内核保证），这两组空了它也就空了
        if now.iter().any(|c| c.effective != 0 || c.permitted != 0 || c.inheritable != 0) {
            return Err(step_error(Step::VerifyIds, 0));
        }
        if libc::syscall(libc::SYS_setuid, 0 as c_long) == 0 || libc::syscall(libc::SYS_setgid, 0 as c_long) == 0 {
            return Err(step_error(Step::VerifyNoRoot, 0));
        }

        // 5：no_new_privs、PDEATHSIG（换用户会清掉它，所以在这之后）、rlimit
        check(Step::NoNewPrivs, libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as c_long)?;
        check(Step::Pdeathsig, libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) as c_long)?;
        // fork 和设 PDEATHSIG 之间 privd 退出了：没有人会收它
        if libc::getppid() != self.parent {
            return Err(step_error(Step::ParentGone, libc::ESRCH));
        }
        for (res, v) in limits(self.cpu_secs) {
            let lim = libc::rlimit { rlim_cur: v, rlim_max: v };
            check(
                Step::Rlimit,
                libc::syscall(
                    libc::SYS_prlimit64,
                    0 as c_long,
                    res as c_long,
                    &lim,
                    std::ptr::null_mut::<libc::rlimit>(),
                ),
            )?;
        }

        // 6：执行之后只剩 0、1、2
        check(
            Step::CloseRange,
            libc::syscall(libc::SYS_close_range, 3 as c_long, !0u32 as c_long, libc::CLOSE_RANGE_CLOEXEC as c_long),
        )?;

        // 7：第一层过滤，最后一步
        check(Step::Seccomp, filter::install(&self.filter))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_errors_round_trip() {
        for s in STEPS {
            for errno in [0, libc::EPERM, libc::ENOENT, libc::EINVAL] {
                let e = step_error(s, errno);
                assert_eq!(failed_step(&e), Some(s));
                let text = describe(&e);
                assert!(text.contains(s.name()), "{text}");
                if errno != 0 {
                    assert!(text.contains(&io::Error::from_raw_os_error(errno).to_string()), "{text}");
                }
            }
        }
        let plain = io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(failed_step(&plain), None);
        assert_eq!(describe(&plain), plain.to_string());
    }

    #[test]
    fn prepare_lays_out_the_binary_path() {
        let dir = std::env::temp_dir().join(format!("privd-jail-{}", std::process::id()));
        let bin_dir = dir.join("usr").join("sbin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(bin_dir.join("privparse"), b"").unwrap();
        // 经符号链接给的路径：按真实路径绑定和执行
        std::os::unix::fs::symlink(bin_dir.join("privparse"), dir.join("link")).unwrap();
        let mp = dir.join("run").join(MOUNT_POINT);
        let j = Jail::prepare(&dir.join("link"), &mp, 1005, 1005, 30).unwrap();
        let real = std::fs::canonicalize(bin_dir.join("privparse")).unwrap();
        assert_eq!(j.exec_path(), real);
        let root = std::fs::canonicalize(&mp).unwrap();
        assert!(root.is_dir(), "挂载点不在时 prepare 建它");
        // 要建的目录：挂载点下 privparse 所在的每一层，由浅到深，最后一层是它所在的目录
        let inside = |p: &Path| root.join(p.strip_prefix("/").unwrap());
        let dirs: Vec<PathBuf> = j.dirs.iter().map(|d| PathBuf::from(d.to_str().unwrap())).collect();
        assert_eq!(dirs.len(), real.components().count() - 2);
        assert_eq!(dirs.last(), Some(&inside(real.parent().unwrap())));
        assert!(dirs.windows(2).all(|w| w[1].parent() == Some(w[0].as_path())));
        assert_eq!(dirs[0].parent(), Some(root.as_path()));
        assert_eq!(PathBuf::from(j.target.to_str().unwrap()), inside(&real));
        assert!(Jail::prepare(&dir.join("link"), &mp, 0, 1005, 30).is_err(), "不以 root 运行");
        assert!(Jail::prepare(&dir.join("missing"), &mp, 1005, 1005, 30).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 真的建一次沙箱（不 exec）：只有 root 能做，别的用户跳过。子进程建好沙箱以后装 SIGSYS 的处理函数（标准错误
    /// 接一个管道），核对 privparse 的路径在、/etc、/proc 不在、写不进去，最后调一个白名单之外的调用：报告里的调用号
    /// 必须是它（前面哪一步被过滤器挡住，报告里就是那一步的调用号）。身份在 enter 里自己核对过
    #[test]
    fn enter_builds_the_jail_as_root() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("跳过：要 root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("privd-jail-root-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin").join("privparse"), b"#!").unwrap();
        let mp = dir.join(MOUNT_POINT);
        let j = Jail::prepare(&dir.join("bin").join("privparse"), &mp, 1005, 1005, 30).unwrap();
        let bin = CString::new(j.exec_path().as_os_str().as_bytes()).unwrap();
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let status = crate::sandbox::in_child(|| unsafe {
            libc::dup2(fds[1], 2);
            if j.enter().is_err() {
                return 10;
            }
            crate::sandbox::inside::install_sigsys_handler();
            // 和 musl 一样：x86_64 用 open，aarch64 用 openat（白名单按架构列）
            let open = |p: &std::ffi::CStr, flags: c_int| {
                #[cfg(target_arch = "x86_64")]
                let fd = libc::syscall(libc::SYS_open, p.as_ptr(), flags as c_long, 0o600 as c_long);
                #[cfg(not(target_arch = "x86_64"))]
                let fd = libc::syscall(
                    libc::SYS_openat,
                    libc::AT_FDCWD as c_long,
                    p.as_ptr(),
                    flags as c_long,
                    0o600 as c_long,
                );
                if fd >= 0 {
                    libc::close(fd as c_int);
                    0
                } else {
                    errno()
                }
            };
            if open(&bin, libc::O_RDONLY) != 0 {
                return 11;
            }
            if open(c"/etc/passwd", libc::O_RDONLY) != libc::ENOENT
                || open(c"/proc/self/status", libc::O_RDONLY) != libc::ENOENT
            {
                return 12;
            }
            if open(c"/x", libc::O_WRONLY | libc::O_CREAT) != libc::EROFS {
                return 13;
            }
            libc::syscall(libc::SYS_getpriority, 0 as c_long, 0 as c_long);
            15
        });
        unsafe { libc::close(fds[1]) };
        let mut out = vec![0u8; 256];
        let n = unsafe { libc::read(fds[0], out.as_mut_ptr().cast(), out.len()) };
        unsafe { libc::close(fds[0]) };
        out.truncate(n.max(0) as usize);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == super::super::EXIT_TRAP,
            "子进程的状态 {status:#x}"
        );
        let t = super::super::parse_report(&out).expect("报告");
        assert_eq!(t.nr, libc::SYS_getpriority as u32, "被挡住的是 {}", t.nr);
    }
}
