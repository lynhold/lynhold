//! privparse 的沙箱（DESIGN.md D88、§11.1、§11.5）。
//!
//! privd 派生 privparse 时自己建沙箱，派生出的子进程在 exec 之前按顺序做完（`jail.rs`）：
//! 私有的挂载命名空间和 IPC 命名空间，根目录换成一个只读的小 tmpfs，里面只有只读绑定的 privparse 本身；
//! 清附加组、先换 gid 再换 uid 并核对结果，清空 capabilities，设 `no_new_privs`、`PDEATHSIG` 和 rlimit，
//! 3 号及以后的文件描述符全部设成执行时关闭，最后装第一层 seccomp 过滤（`filter.rs` 的 `stage1`），再执行。
//! 任何一步失败，这次派生就失败（fail-closed），没有不带沙箱的退路。
//!
//! 第一层过滤由 privd 装、由 privd 保证：白名单按系统调用的名字、分架构列出；危险的调用直接终止进程
//! （`SECCOMP_RET_KILL_PROCESS`）；白名单之外的其他调用不执行（`SECCOMP_RET_TRAP`），privparse 的 SIGSYS
//! 处理函数按固定格式报出调用号和架构后以 `EXIT_TRAP` 退出（`inside.rs`），privd 只认这个格式，记进日志。
//! privparse 启动后再给自己加第二层（`stage2`）：禁止 exec 和可执行的内存映射。

pub mod filter;
pub mod inside;
pub mod jail;
#[cfg(feature = "test-hooks")]
pub mod probe;

/// privparse 的 SIGSYS 处理函数报完白名单之外的系统调用以后的退出码（128 + SIGSYS 的习惯写法）。
/// privparse 别的路径都不用它
pub const EXIT_TRAP: i32 = 159;
/// privparse 没能给自己装上第二层过滤时的退出码：不往下运行
pub const EXIT_STAGE2_FAILED: i32 = 158;

/// 报告的固定格式：`privparse-sandbox: trap syscall=<十进制> arch=<十进制>\n`，只有一行
pub const REPORT_PREFIX: &[u8] = b"privparse-sandbox: trap syscall=";
const REPORT_ARCH: &[u8] = b" arch=";
/// 报告最长多少字节（前缀加两个 10 位的数和换行）；privd 读 privparse 的标准错误时最多读 `STDERR_MAX`
pub const REPORT_MAX: usize = 64;
pub const STDERR_MAX: usize = 512;

/// 把一个 u32 写成十进制，返回写了几个字节。不分配内存（SIGSYS 处理函数里用）
fn put_dec(buf: &mut [u8], mut v: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    loop {
        tmp[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        buf[i] = tmp[n - 1 - i];
    }
    n
}

/// 按固定格式写报告，返回长度。不分配内存、只用栈上的缓冲区（SIGSYS 处理函数里用）
pub fn format_report(buf: &mut [u8; REPORT_MAX], nr: u32, arch: u32) -> usize {
    let mut n = 0;
    buf[..REPORT_PREFIX.len()].copy_from_slice(REPORT_PREFIX);
    n += REPORT_PREFIX.len();
    n += put_dec(&mut buf[n..], nr);
    buf[n..n + REPORT_ARCH.len()].copy_from_slice(REPORT_ARCH);
    n += REPORT_ARCH.len();
    n += put_dec(&mut buf[n..], arch);
    buf[n] = b'\n';
    n + 1
}

/// 白名单之外的系统调用：privparse 报的调用号和架构
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trapped {
    pub nr: u32,
    pub arch: u32,
}

/// 从 privparse 的标准错误里认报告。privparse 不可信：只认固定格式的那一行（前缀、1–10 位十进制数字、
/// 换行），而且必须是标准错误里的最后一行；数字超出范围、多了别的字符都不认
pub fn parse_report(stderr: &[u8]) -> Option<Trapped> {
    let body = stderr.strip_suffix(b"\n")?;
    let line = match body.iter().rposition(|&b| b == b'\n') {
        Some(i) => &body[i + 1..],
        None => body,
    };
    let rest = line.strip_prefix(REPORT_PREFIX)?;
    let num = |s: &[u8]| -> Option<u32> {
        if s.is_empty() || s.len() > 10 || !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse::<u32>().ok()
    };
    let at = rest.windows(REPORT_ARCH.len()).position(|w| w == REPORT_ARCH)?;
    Some(Trapped { nr: num(&rest[..at])?, arch: num(&rest[at + REPORT_ARCH.len()..])? })
}

/// 架构的名字（日志里用）；不认识的写十六进制
pub fn arch_name(arch: u32) -> String {
    match arch {
        filter::AUDIT_ARCH_X86_64 => "x86_64".into(),
        filter::AUDIT_ARCH_AARCH64 => "aarch64".into(),
        a => format!("{a:#010x}"),
    }
}

/// 测试用：fork 一个子进程，在里面跑 f（只能用系统调用），返回它的退出状态
#[cfg(test)]
pub(crate) fn in_child(f: impl FnOnce() -> i32) -> i32 {
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            libc::_exit(f());
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(nr: u32, arch: u32) -> Vec<u8> {
        let mut buf = [0u8; REPORT_MAX];
        let n = format_report(&mut buf, nr, arch);
        buf[..n].to_vec()
    }

    #[test]
    fn report_round_trips_at_the_extremes() {
        for (nr, arch) in [(0, 0), (140, filter::AUDIT_ARCH_X86_64), (u32::MAX, u32::MAX)] {
            let r = report(nr, arch);
            assert!(r.len() <= REPORT_MAX);
            assert_eq!(parse_report(&r), Some(Trapped { nr, arch }), "{}", String::from_utf8_lossy(&r));
        }
        assert_eq!(report(140, 3221225534), b"privparse-sandbox: trap syscall=140 arch=3221225534\n");
    }

    #[test]
    fn report_parser_accepts_only_the_fixed_format() {
        // 报告前面有别的输出（例如 panic 的信息）也认，只要报告是最后一行
        let mut s = b"thread 'main' panicked at x\n".to_vec();
        s.extend(report(41, filter::AUDIT_ARCH_X86_64));
        assert_eq!(parse_report(&s), Some(Trapped { nr: 41, arch: filter::AUDIT_ARCH_X86_64 }));
        for bad in [
            &b""[..],
            b"privparse-sandbox: trap syscall=41 arch=3221225534",
            b"privparse-sandbox: trap syscall=41 arch=3221225534\n\n",
            b"privparse-sandbox: trap syscall=41 arch=3221225534\nmore\n",
            b"privparse-sandbox: trap syscall=-1 arch=3221225534\n",
            b"privparse-sandbox: trap syscall=4x arch=3221225534\n",
            b"privparse-sandbox: trap syscall= arch=3221225534\n",
            b"privparse-sandbox: trap syscall=41 arch=\n",
            b"privparse-sandbox: trap syscall=41 arch=0x1\n",
            b"privparse-sandbox: trap syscall=41 arch=1 \n",
            b"privparse-sandbox: trap syscall=99999999999 arch=1\n",
            b"privparse-sandbox: trap syscall=4294967296 arch=1\n",
            b" privparse-sandbox: trap syscall=41 arch=1\n",
            b"privparse-sandbox: trap syscall=\xe4\xb8\x80 arch=1\n",
        ] {
            assert_eq!(parse_report(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }
}
