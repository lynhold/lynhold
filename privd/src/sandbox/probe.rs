//! 测试钩子（只在测试构建里，特性 `test-hooks`；固件里没有）：`privparse --sandbox-probe <名字>` 在真的沙箱里
//! 试一个操作（D88）。privd 经同一条派生路径启动它（`privd ctl sandbox-probe <名字>`，只有 root）。
//!
//! 会被终止的探针回不来（SIGSYS）；白名单之外的回不来（报出调用号、`EXIT_TRAP`）；回来了的写一行 JSON：
//! `{"ret": 返回值, "errno": errno}`。期望的结果见 sim/tests/test_parse_sandbox.py。

use libc::c_long;
use std::ffi::CString;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn ret(r: c_long) -> String {
    let e = if r < 0 { errno() } else { 0 };
    format!("{{\"ret\":{r},\"errno\":{e}}}")
}

/// 探针的名字（测试按它逐个试）
pub const PROBES: &[&str] = &[
    "noop",
    "execve",
    "fork",
    "unix_socket",
    "unix_abstract",
    "netlink",
    "packet",
    "ptrace",
    "unshare_user",
    "io_uring",
    "bpf",
    "keyctl",
    "userfaultfd",
    "perf_event_open",
    "mount",
    "mprotect_exec",
    "mmap_exec",
    "unlisted",
    "open_passwd",
    "proc",
    "create",
    "kill_other",
    "kill_group",
    "panic",
    "segv",
    "poll_wait",
    "clock_syscall",
    "clock_cputime",
    "sched_yield",
    "madvise",
];

/// 跑一个探针，返回给 privd 的那一行（不认识的名字：`{"error":"unknown_probe"}`）。`self_path` 是 privparse
/// 自己的路径（execve 的探针用）
pub fn run(name: &str, self_path: &str) -> String {
    unsafe {
        match name {
            "noop" => ret(0),
            // 启动以后再 exec（第二层终止；第一层只放行 privd 那次）
            "execve" => {
                let p = CString::new(self_path).unwrap_or_default();
                let argv = [p.as_ptr(), c"--sandbox-probe".as_ptr(), c"noop".as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null::<libc::c_char>()];
                ret(libc::execve(p.as_ptr(), argv.as_ptr(), envp.as_ptr()) as c_long)
            }
            // 建进程：不带 CLONE_THREAD 的 clone（fork 的做法）
            "fork" => {
                let r = libc::syscall(
                    libc::SYS_clone,
                    libc::SIGCHLD as c_long,
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                );
                if r == 0 {
                    libc::_exit(0);
                }
                ret(r)
            }
            "unix_socket" => ret(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) as c_long),
            // 抽象命名空间的 unix socket 不在任何文件系统里，沙箱的根目录挡不住它：要靠过滤器
            "unix_abstract" => {
                let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                if fd < 0 {
                    return ret(fd as c_long);
                }
                let mut sa: libc::sockaddr_un = std::mem::zeroed();
                sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
                for (i, b) in b"\0privd-probe".iter().enumerate() {
                    sa.sun_path[i] = *b as libc::c_char;
                }
                let len = (std::mem::size_of::<libc::sa_family_t>() + 12) as libc::socklen_t;
                ret(libc::connect(fd, (&sa as *const libc::sockaddr_un).cast(), len) as c_long)
            }
            "netlink" => {
                ret(libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) as c_long)
            }
            "packet" => ret(libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                i32::from((libc::ETH_P_ALL as u16).to_be()),
            ) as c_long),
            "ptrace" => ret(libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0)),
            "unshare_user" => ret(libc::unshare(libc::CLONE_NEWUSER) as c_long),
            "io_uring" => {
                let mut params = [0u8; 120];
                ret(libc::syscall(libc::SYS_io_uring_setup, 1 as c_long, params.as_mut_ptr()))
            }
            // BPF_MAP_CREATE，属性全是 0
            "bpf" => {
                let mut attr = [0u8; 128];
                ret(libc::syscall(libc::SYS_bpf, 0 as c_long, attr.as_mut_ptr(), attr.len() as c_long))
            }
            // KEYCTL_GET_KEYRING_ID(KEY_SPEC_SESSION_KEYRING)
            "keyctl" => ret(libc::syscall(libc::SYS_keyctl, 0 as c_long, -3 as c_long, 0 as c_long)),
            "userfaultfd" => ret(libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC as c_long)),
            "perf_event_open" => {
                let mut attr = [0u8; 128];
                attr[4..8].copy_from_slice(&128u32.to_ne_bytes());
                ret(libc::syscall(
                    libc::SYS_perf_event_open,
                    attr.as_ptr(),
                    0 as c_long,
                    -1 as c_long,
                    -1 as c_long,
                    0 as c_long,
                ))
            }
            "mount" => {
                ret(libc::mount(c"none".as_ptr(), c"/".as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null()) as c_long)
            }
            "mprotect_exec" => {
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if p == libc::MAP_FAILED {
                    return ret(-1);
                }
                ret(libc::mprotect(p, 4096, libc::PROT_READ | libc::PROT_EXEC) as c_long)
            }
            "mmap_exec" => {
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                ret(if p == libc::MAP_FAILED { -1 } else { p as c_long })
            }
            // 白名单之外、本身无害的调用：不执行，privparse 报出调用号
            "unlisted" => ret(libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS as c_long, 0 as c_long)),
            // 沙箱：根目录里只有 privparse 本身，只读
            "open_passwd" => ret(libc::open(c"/etc/passwd".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) as c_long),
            "proc" => ret(libc::open(c"/proc/self/status".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) as c_long),
            "create" => ret(libc::open(
                c"/privparse-probe".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o600,
            ) as c_long),
            // 给别的进程发信号（init）；给自己的进程组发信号 0（内核本来允许，过滤器返回 EPERM）
            "kill_other" => ret(libc::kill(1, libc::SIGKILL) as c_long),
            "kill_group" => ret(libc::kill(0, 0) as c_long),
            "panic" => panic!("测试：privparse 故意 panic（sandbox-probe）"),
            // 带超时的等待（poll 4 秒）：测试在这期间停止、继续它，看等待照常结束（经 restart_syscall 重新开始）
            "poll_wait" => ret(libc::poll(std::ptr::null_mut(), 0, 4000) as c_long),
            // 不经 vDSO、真的系统调用读时钟（时钟源是 hpet、acpi_pm 时 vDSO 就这样做）：墙上的时钟（0）和单调时钟照常
            "clock_syscall" => {
                let mut ts: libc::timespec = std::mem::zeroed();
                let r = libc::syscall(libc::SYS_clock_gettime, 0 as c_long, &mut ts as *mut libc::timespec);
                if r != 0 {
                    return ret(r);
                }
                ret(libc::syscall(
                    libc::SYS_clock_gettime,
                    libc::CLOCK_MONOTONIC as c_long,
                    &mut ts as *mut libc::timespec,
                ))
            }
            // 别的时钟号（进程的 CPU 时间）：不执行，报出调用号
            "clock_cputime" => {
                let mut ts: libc::timespec = std::mem::zeroed();
                ret(libc::syscall(
                    libc::SYS_clock_gettime,
                    libc::CLOCK_PROCESS_CPUTIME_ID as c_long,
                    &mut ts as *mut libc::timespec,
                ))
            }
            // 让出 CPU（标准库的同步原语在争用时调用，发现 38）：照常返回 0
            "sched_yield" => ret(libc::syscall(libc::SYS_sched_yield)),
            // 对一页自己的匿名内存说"不要了"（MADV_DONTNEED，以前的 musl 分配器 oldmalloc 释放大块时这样做）：
            // 不执行，返回 ENOSYS，进程照常（发现 39 的 Q1）
            "madvise" => {
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if p == libc::MAP_FAILED {
                    return ret(-1);
                }
                ret(libc::syscall(libc::SYS_madvise, p, 4096 as c_long, libc::MADV_DONTNEED as c_long))
            }
            // 普通的段错误（不是栈溢出）：Rust 的处理函数恢复默认动作后返回（rt_sigreturn），进程被 SIGSEGV 结束
            "segv" => {
                std::ptr::write_volatile(std::ptr::dangling_mut::<u8>(), 1);
                ret(0)
            }
            _ => "{\"error\":\"unknown_probe\"}".into(),
        }
    }
}
