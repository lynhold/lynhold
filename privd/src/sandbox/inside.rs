//! privparse 自己这一边（D88）：启动时的第一件事是装 SIGSYS 的处理函数，第二件是给自己加第二层过滤，
//! 之后才读标准输入。
//!
//! 第一层（privd 装的）对白名单之外的调用返回 `SECCOMP_RET_TRAP`：调用不执行，内核给这个线程发 SIGSYS，
//! siginfo 里带着调用号和架构。处理函数按固定格式写一行到标准错误，再以 `EXIT_TRAP` 退出整个进程；
//! 只用 write 和 _exit，不分配内存、不加锁（异步信号安全）。装上它之前（Rust 和 libc 的启动代码里）碰到的
//! TRAP 按 SIGSYS 的默认动作终止进程，privd 同样认得出来，只是没有调用号。

use super::{filter, format_report, EXIT_STAGE2_FAILED, EXIT_TRAP, REPORT_MAX};
use libc::{c_int, c_void};

/// 内核的 siginfo：si_signo、si_errno、si_code 三个 int，之后是按指针对齐的联合体；SIGSYS 的那一支是
/// `{ void *_call_addr; int _syscall; unsigned int _arch; }`（两种架构都是 64 位）
const SIFIELDS: usize = {
    let ints = 3 * std::mem::size_of::<c_int>();
    let align = std::mem::align_of::<*const c_void>();
    ints.div_ceil(align) * align
};
const SI_SYSCALL: usize = SIFIELDS + std::mem::size_of::<*const c_void>();
const SI_ARCH: usize = SI_SYSCALL + std::mem::size_of::<c_int>();
/// si_code：这次 SIGSYS 是 seccomp 的 TRAP 发的
const SYS_SECCOMP: c_int = 1;

extern "C" fn on_sigsys(_sig: c_int, info: *mut libc::siginfo_t, _ctx: *mut c_void) {
    unsafe {
        let p = info as *const u8;
        let code = p.add(2 * std::mem::size_of::<c_int>()).cast::<c_int>().read_unaligned();
        if code == SYS_SECCOMP {
            let nr = p.add(SI_SYSCALL).cast::<c_int>().read_unaligned();
            let arch = p.add(SI_ARCH).cast::<u32>().read_unaligned();
            let mut buf = [0u8; REPORT_MAX];
            let n = format_report(&mut buf, nr as u32, arch);
            libc::write(2, buf.as_ptr().cast::<c_void>(), n);
        }
        libc::_exit(EXIT_TRAP);
    }
}

/// 装 SIGSYS 的处理函数：处理时挡住所有别的信号
pub fn install_sigsys_handler() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigsys as *const () as libc::sighandler_t;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigfillset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGSYS, &sa, std::ptr::null_mut());
    }
}

/// 给自己加第二层过滤（`filter::stage2`）。要 `no_new_privs`（privd 派生时设好了）
pub fn install_stage2() -> Result<(), String> {
    let prog = filter::compile(&filter::stage2()?)?;
    if unsafe { filter::install(&prog) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// privparse 的 main 第一件事：处理函数、第二层；第二层装不上就不往下运行（不读任何输入）
pub fn start() {
    install_sigsys_handler();
    if let Err(e) = install_stage2() {
        eprintln!("privparse：第二层 seccomp 过滤装不上：{e}");
        std::process::exit(EXIT_STAGE2_FAILED);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    #[test]
    fn siginfo_offsets_match_the_kernel_layout() {
        // x86_64、aarch64（LP64）上内核的 siginfo：联合体从 16 开始，_syscall 在 24、_arch 在 28
        assert_eq!((SIFIELDS, SI_SYSCALL, SI_ARCH), (16, 24, 28));
    }

    /// 真的装一次第一层和处理函数（fork 出来的子进程里，root 不用 no_new_privs）：表里没有的调用报出调用号后
    /// 以 EXIT_TRAP 退出；危险的直接终止；kill 返回 EPERM；clone3 返回 ENOSYS；允许的照常
    #[test]
    fn real_filter_in_a_child() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("跳过：要 root（或 no_new_privs）才能装 seccomp 过滤");
            return;
        }
        let prog = filter::compile(&filter::stage1().unwrap()).unwrap();
        // 子进程的标准错误换成一个管道，读它的报告
        let run = |f: fn() -> i32| -> (i32, Vec<u8>) {
            let mut fds = [0; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let prog = &prog;
            let status = crate::sandbox::in_child(move || unsafe {
                libc::dup2(fds[1], 2);
                install_sigsys_handler();
                if filter::install(prog) != 0 {
                    return 100;
                }
                f()
            });
            unsafe { libc::close(fds[1]) };
            let mut out = vec![0u8; 256];
            let n = unsafe { libc::read(fds[0], out.as_mut_ptr().cast(), out.len()) };
            unsafe { libc::close(fds[0]) };
            out.truncate(n.max(0) as usize);
            (status, out)
        };
        let exited = |s: i32| libc::WIFEXITED(s).then(|| libc::WEXITSTATUS(s));
        let signaled = |s: i32| libc::WIFSIGNALED(s).then(|| libc::WTERMSIG(s));

        // 允许的：write 到标准错误
        let (s, out) = run(|| unsafe {
            libc::write(2, b"ok\n".as_ptr().cast(), 3);
            0
        });
        assert_eq!((exited(s), out.as_slice()), (Some(0), &b"ok\n"[..]));
        // 允许的：IPv4 的 TCP 套接字
        let (s, _) =
            run(|| unsafe { (libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) < 0) as i32 });
        assert_eq!(exited(s), Some(0));
        // 表里没有的：报出调用号，EXIT_TRAP
        let (s, out) = run(|| unsafe {
            libc::syscall(libc::SYS_getpriority, 0, 0);
            1
        });
        assert_eq!(exited(s), Some(EXIT_TRAP));
        let t = super::super::parse_report(&out).expect("报告");
        assert_eq!((t.nr, t.arch), (libc::SYS_getpriority as u32, filter::native_arch().unwrap()));
        // 危险的：unix 套接字、不带 CLONE_THREAD 的 clone、unshare 直接终止（SIGSYS，没有报告）
        let (s, out) = run(|| unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) });
        assert_eq!((signaled(s), out.len()), (Some(libc::SIGSYS), 0));
        let (s, _) =
            run(|| unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD as libc::c_long, 0, 0, 0, 0) as i32 });
        assert_eq!(signaled(s), Some(libc::SIGSYS));
        let (s, _) = run(|| unsafe { libc::unshare(libc::CLONE_NEWUSER) });
        assert_eq!(signaled(s), Some(libc::SIGSYS));
        // kill 自己的进程组（内核本来允许）：EPERM；clone3：ENOSYS
        let (s, _) = run(|| unsafe {
            if libc::kill(0, 0) == 0 {
                return 99;
            }
            errno()
        });
        assert_eq!(exited(s), Some(libc::EPERM));
        let (s, _) = run(|| unsafe {
            if libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0) == 0 {
                return 99;
            }
            errno()
        });
        assert_eq!(exited(s), Some(libc::ENOSYS));
    }
}
