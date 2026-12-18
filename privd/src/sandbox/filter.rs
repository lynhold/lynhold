//! seccomp 过滤器（D88）：自己写的经典 BPF，不引入依赖。
//!
//! 一份 `Policy` 是：架构检查（只认编译时的那个架构，别的一律终止；x86_64 上带 x32 位的调用号也终止）、
//! 一串按调用号排的规则（每条规则可以再看参数的低 32 位），和没有规则时的默认动作。`compile` 把它编成
//! BPF：每条规则是 `jeq 调用号` 加一小段，不用跨规则的长跳转（BPF 的条件跳转只有 8 位）。
//!
//! 参数只看低 32 位：这里看的参数在内核里都是 int、unsigned int（`socket` 的三个参数、`ioctl` 的请求号、
//! `prctl` 的选项……）或只用低 32 位（`clone` 的 flags：内核取 `lower_32_bits`；`mmap`、`mprotect` 的 prot
//! 是 unsigned long，但只有低位有意义，高位置了的照样按低位判断 PROT_EXEC），和内核的截断一致。
//! 两种架构都是小端，参数 i 的低 32 位在 `seccomp_data` 的 16 + 8i 处。
//!
//! 测试里有一个 BPF 解释器（`tests::eval`），按 `seccomp_data` 逐条核对每类规则的动作，包括别的架构的表。

use libc::{c_long, sock_filter};

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// x86_64 上 x32 ABI 的系统调用号带这一位（`__X32_SYSCALL_BIT`）
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// 编译时的架构在 seccomp 里的名字；不支持的架构没有（沙箱建不起来，派生失败）
pub fn native_arch() -> Option<u32> {
    if cfg!(target_endian = "big") {
        return None;
    }
    if cfg!(target_arch = "x86_64") {
        Some(AUDIT_ARCH_X86_64)
    } else if cfg!(target_arch = "aarch64") {
        Some(AUDIT_ARCH_AARCH64)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    /// 终止整个进程（SIGSYS），调用不执行
    Kill,
    /// 调用不执行，给这个线程发 SIGSYS（privparse 的处理函数报出调用号后退出）
    Trap,
    /// 调用不执行，返回这个 errno
    Errno(u16),
}

impl Action {
    pub fn ret(self) -> u32 {
        match self {
            Action::Allow => libc::SECCOMP_RET_ALLOW,
            Action::Kill => libc::SECCOMP_RET_KILL_PROCESS,
            Action::Trap => libc::SECCOMP_RET_TRAP,
            Action::Errno(e) => libc::SECCOMP_RET_ERRNO | (u32::from(e) & libc::SECCOMP_RET_DATA),
        }
    }
}

/// 对一个参数低 32 位的条件
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    /// (参数 & mask) 是 values 里的一个
    In { arg: u8, mask: u32, values: &'static [u32] },
    /// 参数里 bits 这几位全是 1
    AllSet { arg: u8, bits: u32 },
    /// 参数里 bits 这几位全是 0
    AllClear { arg: u8, bits: u32 },
}

/// 一个系统调用：名字（日志、测试和报告里用）和调用号
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sys {
    pub name: &'static str,
    pub nr: u32,
}

macro_rules! sys {
    ($n:ident) => {
        Sys { name: stringify!($n), nr: libc::$n as u32 }
    };
}

/// 一条规则：调用号是 `sys` 时，条件全满足（或者没有条件）取 `then`，否则取 `otherwise`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub sys: Sys,
    pub conds: Vec<Cond>,
    pub then: Action,
    pub otherwise: Action,
}

impl Rule {
    pub fn plain(sys: Sys, action: Action) -> Rule {
        Rule { sys, conds: vec![], then: action, otherwise: action }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub arch: u32,
    pub rules: Vec<Rule>,
    pub default: Action,
}

const BPF_LD_W_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const BPF_AND_K: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
const BPF_JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const BPF_JSET_K: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
const BPF_RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
/// 内核接受的最长过滤器
const BPF_MAXINSNS: usize = 4096;
/// `seccomp_data` 里调用号、架构、参数 i 低 32 位的位置
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg(i: u8) -> u32 {
    16 + 8 * i as u32
}

fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

fn ret(a: Action) -> sock_filter {
    stmt(BPF_RET_K, a.ret())
}

/// 一条规则编成的一段：`jeq 调用号, 0, 段长` 之后是条件检查和两条 ret。段内的跳转都是往前、不超过段长
fn emit_rule(out: &mut Vec<sock_filter>, r: &Rule) -> Result<(), String> {
    if r.conds.is_empty() || r.then == r.otherwise {
        out.push(jump(BPF_JEQ_K, r.sys.nr, 0, 1));
        out.push(ret(r.then));
        return Ok(());
    }
    let mut block: Vec<sock_filter> = Vec::new();
    // 要跳到"不满足"那条 ret 的指令：(位置, 是 jt 还是 jf)
    let mut to_fail: Vec<(usize, bool)> = Vec::new();
    for c in &r.conds {
        match *c {
            Cond::In { arg, mask, values } => {
                if values.is_empty() {
                    return Err(format!("{}：条件里没有值", r.sys.name));
                }
                block.push(stmt(BPF_LD_W_ABS, off_arg(arg)));
                if mask != u32::MAX {
                    block.push(stmt(BPF_AND_K, mask));
                }
                for (j, v) in values.iter().enumerate() {
                    // 对上了：跳过后面的几个比较，到下一个条件；没对上：比下一个值，最后一个也没对上就失败
                    let rest = (values.len() - 1 - j) as u8;
                    block.push(jump(BPF_JEQ_K, *v, rest, 0));
                    if j == values.len() - 1 {
                        to_fail.push((block.len() - 1, false));
                    }
                }
            }
            Cond::AllSet { arg, bits } => {
                block.push(stmt(BPF_LD_W_ABS, off_arg(arg)));
                block.push(stmt(BPF_AND_K, bits));
                block.push(jump(BPF_JEQ_K, bits, 0, 0));
                to_fail.push((block.len() - 1, false));
            }
            Cond::AllClear { arg, bits } => {
                block.push(stmt(BPF_LD_W_ABS, off_arg(arg)));
                block.push(jump(BPF_JSET_K, bits, 0, 0));
                to_fail.push((block.len() - 1, true));
            }
        }
    }
    block.push(ret(r.then));
    block.push(ret(r.otherwise));
    let fail = block.len() - 1;
    for (i, jt) in to_fail {
        let off = u8::try_from(fail - (i + 1)).map_err(|_| format!("{}：条件太多", r.sys.name))?;
        if jt {
            block[i].jt = off;
        } else {
            block[i].jf = off;
        }
    }
    let len = u8::try_from(block.len()).map_err(|_| format!("{}：条件太多", r.sys.name))?;
    out.push(jump(BPF_JEQ_K, r.sys.nr, 0, len));
    out.extend(block);
    Ok(())
}

/// 把 `Policy` 编成 BPF。同一个调用号出现两次是错误（第二条永远用不上，说明表写错了）
pub fn compile(p: &Policy) -> Result<Vec<sock_filter>, String> {
    let mut seen = std::collections::BTreeMap::new();
    for r in &p.rules {
        if let Some(prev) = seen.insert(r.sys.nr, r.sys.name) {
            return Err(format!("系统调用 {} 在表里出现两次（{prev}、{}）", r.sys.nr, r.sys.name));
        }
    }
    let mut out = vec![
        stmt(BPF_LD_W_ABS, OFF_ARCH),
        jump(BPF_JEQ_K, p.arch, 1, 0),
        ret(Action::Kill),
        stmt(BPF_LD_W_ABS, OFF_NR),
    ];
    if p.arch == AUDIT_ARCH_X86_64 {
        out.push(jump(BPF_JSET_K, X32_SYSCALL_BIT, 0, 1));
        out.push(ret(Action::Kill));
    }
    for r in &p.rules {
        emit_rule(&mut out, r)?;
    }
    out.push(ret(p.default));
    if out.len() > BPF_MAXINSNS {
        return Err(format!("过滤器有 {} 条指令，超过内核的上限", out.len()));
    }
    Ok(out)
}

// ---------------- 表 ----------------

/// 第一层直接允许、不看参数的调用。来源：模拟环境里静态链接（musl）的 privparse 四种模式（导入、`--boot`、`--time`、
/// `--release`）和两种用户在整套测试和另外几种失败路径上实际用到的（用 ftrace 跟踪，DESIGN.md §11.5），
/// 加上后面注明理由的几个（不在 exec 之后的 privparse 的常规路径上，由探针和 strace 核对）。最常用的排在前面：过滤器从前往后比
fn stage1_allowed() -> Vec<Sys> {
    let mut v = vec![
        sys!(SYS_read),
        sys!(SYS_write),
        sys!(SYS_recvfrom),
        sys!(SYS_sendto),
        sys!(SYS_writev),
        sys!(SYS_close),
        sys!(SYS_connect),
        sys!(SYS_bind),
        sys!(SYS_brk),
        sys!(SYS_munmap),
        sys!(SYS_mremap),
        sys!(SYS_rt_sigaction),
        sys!(SYS_rt_sigprocmask),
        sys!(SYS_sigaltstack),
        sys!(SYS_set_tid_address),
        sys!(SYS_gettid),
        sys!(SYS_getrandom),
        sys!(SYS_exit),
        sys!(SYS_exit_group),
        // 以下没有跟踪到，理由各自写明。
        // 最初的那次 exec：privd 装好这一层以后 std 才调 execve（跟踪只看得到 exec 之后的 privparse）；之后由第二层
        // 禁止（`stage2`）。沙箱里能执行的只有 privparse 本身（tmpfs 是 noexec，没有 memfd_create），exec 也只能换成它
        sys!(SYS_execve),
        // Rust 的 SIGSEGV 处理函数遇到不是栈溢出的段错误时恢复默认动作后返回：段错误照常结束进程，不被当成沙箱终止
        sys!(SYS_rt_sigreturn),
        // 被停止信号打断的带超时的等待（poll 等），继续以后由内核安排经它重新开始（探针 poll_wait 和
        // sim/tests/test_parse_sandbox.py 里停止、继续的那一项核对）
        sys!(SYS_restart_syscall),
        // 让出 CPU：Rust 标准库的线程和同步原语在争用时调用（时机决定调不调，所以四种模式的跟踪里没有出现）。
        // 没有参数、不碰任何资源。整套模拟测试里 `--boot` 一次因为它被沙箱终止，首次配置的导入失败
        // （docs/sim-findings.md 发现 38；探针 sched_yield 和 sim/tests/test_parse_sandbox.py 核对）
        sys!(SYS_sched_yield),
    ];
    // 打开文件：沙箱里除了 privparse 本身什么都没有（只读），打开别的路径得到 ENOENT、建文件得到 EROFS，由沙箱
    // 而不是过滤器挡住（测试的探针这样核对沙箱；libc 里探测文件的路径也只是得到 ENOENT）。musl 在 x86_64 上用
    // open，在 aarch64 上用 openat（aarch64 没有 open）；poll 同理（aarch64 上是 ppoll）
    #[cfg(target_arch = "x86_64")]
    v.extend([sys!(SYS_poll), sys!(SYS_open)]);
    #[cfg(target_arch = "aarch64")]
    v.extend([sys!(SYS_ppoll), sys!(SYS_openat)]);
    v
}

/// 直接终止进程的调用（D88 列出的危险集合）。exec 在第一层要放行最初那次，由第二层终止
fn stage1_killed() -> Vec<Sys> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut v = vec![
        sys!(SYS_execveat),
        sys!(SYS_ptrace),
        sys!(SYS_process_vm_readv),
        sys!(SYS_process_vm_writev),
        sys!(SYS_mount),
        sys!(SYS_umount2),
        sys!(SYS_pivot_root),
        sys!(SYS_chroot),
        sys!(SYS_move_mount),
        sys!(SYS_open_tree),
        sys!(SYS_fsopen),
        sys!(SYS_fsconfig),
        sys!(SYS_fsmount),
        sys!(SYS_fspick),
        sys!(SYS_mount_setattr),
        sys!(SYS_unshare),
        sys!(SYS_setns),
        sys!(SYS_bpf),
        sys!(SYS_perf_event_open),
        sys!(SYS_io_uring_setup),
        sys!(SYS_io_uring_enter),
        sys!(SYS_io_uring_register),
        sys!(SYS_keyctl),
        sys!(SYS_add_key),
        sys!(SYS_request_key),
        sys!(SYS_userfaultfd),
        sys!(SYS_kexec_load),
        sys!(SYS_init_module),
        sys!(SYS_finit_module),
        sys!(SYS_delete_module),
    ];
    // 只有 x86_64 有 fork、vfork（建进程，和不带 CLONE_THREAD 的 clone 一样终止）。aarch64 的内核也有
    // kexec_file_load（294），但 libc 的 musl aarch64 模块没有这个常量：那边它落到默认的 TRAP（同样不执行，
    // 而且要 CAP_SYS_BOOT）
    #[cfg(target_arch = "x86_64")]
    v.extend([sys!(SYS_fork), sys!(SYS_vfork), sys!(SYS_kexec_file_load)]);
    v
}

const AF_INET: u32 = libc::AF_INET as u32;
const AF_INET6: u32 = libc::AF_INET6 as u32;
const SOCK_FLAGS: u32 = (libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u32;
const CLONE_THREAD: u32 = libc::CLONE_THREAD as u32;
/// clone 的 flags 里建命名空间的那几位（CLONE_NEWTIME 只在 clone3、unshare 里有，在 clone 里那一位是退出信号）
const CLONE_NS_BITS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;
const PROT_EXEC: u32 = libc::PROT_EXEC as u32;
const FUTEX_WAIT: u32 = libc::FUTEX_WAIT as u32;
const FUTEX_WAKE: u32 = libc::FUTEX_WAKE as u32;
const FUTEX_WAIT_BITSET: u32 = libc::FUTEX_WAIT_BITSET as u32;
/// futex 的操作号上的两个标志：PRIVATE（128）和按墙上时钟算超时的那一位（256，libc 的 FUTEX_CLOCK_*；
/// 这里只用它去掉标志，写成数，privd/tests/monotonic.rs 只许时钟模块提到墙上的时钟）
const FUTEX_CLOCK_FLAG: u32 = 256;
const FUTEX_FLAGS: u32 = libc::FUTEX_PRIVATE_FLAG as u32 | FUTEX_CLOCK_FLAG;
/// asm/prctl.h（libc 里没有）
#[cfg(target_arch = "x86_64")]
const ARCH_SET_FS: u32 = 0x1002;

/// 看参数的规则（条件都来自跟踪到的参数）
fn stage1_checked() -> Vec<Rule> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut v = vec![
        // socket：只许 IPv4、IPv6 的流和数据报（type 去掉 SOCK_NONBLOCK、SOCK_CLOEXEC 再比），协议只许默认、
        // TCP、UDP；别的（unix、netlink、packet……）直接终止
        Rule {
            sys: sys!(SYS_socket),
            conds: vec![
                Cond::In { arg: 0, mask: u32::MAX, values: &[AF_INET, AF_INET6] },
                Cond::In { arg: 1, mask: !SOCK_FLAGS, values: &[libc::SOCK_STREAM as u32, libc::SOCK_DGRAM as u32] },
                Cond::In { arg: 2, mask: u32::MAX, values: &[0, libc::IPPROTO_TCP as u32, libc::IPPROTO_UDP as u32] },
            ],
            then: Action::Allow,
            otherwise: Action::Kill,
        },
        // clone：只许建线程（CLONE_THREAD，不带建命名空间的位）；建进程直接终止
        Rule {
            sys: sys!(SYS_clone),
            conds: vec![Cond::AllSet { arg: 0, bits: CLONE_THREAD }, Cond::AllClear { arg: 0, bits: CLONE_NS_BITS }],
            then: Action::Allow,
            otherwise: Action::Kill,
        },
        // 可执行的映射：沙箱里只运行静态链接的 privparse（内核载入它，不经 mmap），运行时用不到。第二层也禁止
        Rule {
            sys: sys!(SYS_mmap),
            conds: vec![Cond::AllClear { arg: 2, bits: PROT_EXEC }],
            then: Action::Allow,
            otherwise: Action::Kill,
        },
        Rule {
            sys: sys!(SYS_mprotect),
            conds: vec![Cond::AllClear { arg: 2, bits: PROT_EXEC }],
            then: Action::Allow,
            otherwise: Action::Kill,
        },
        // futex：只许等待和唤醒（去掉 PRIVATE、CLOCK_REALTIME 两个标志再比）；requeue、PI 等别的操作不执行
        Rule {
            sys: sys!(SYS_futex),
            conds: vec![Cond::In { arg: 1, mask: !FUTEX_FLAGS, values: &[FUTEX_WAIT, FUTEX_WAKE, FUTEX_WAIT_BITSET] }],
            then: Action::Allow,
            otherwise: Action::Trap,
        },
        // 读时钟（std 的 Instant、SystemTime：超时、证书的有效期）。通常由 vDSO 读、不经系统调用，跟踪里没有它；
        // 时钟源是 hpet、acpi_pm 时（例如开机时 TSC 被判为不稳定）vDSO 退回真的 clock_gettime
        // （firmware/qemu/tests/test_vm_parse_sandbox.py 换时钟源核对）。只许 0、1（CLOCK_REALTIME、CLOCK_MONOTONIC）：
        // 别的时钟号里，负的读别的进程、线程的 CPU 时间
        Rule {
            sys: sys!(SYS_clock_gettime),
            conds: vec![Cond::In { arg: 0, mask: u32::MAX, values: &[0, libc::CLOCK_MONOTONIC as u32] }],
            then: Action::Allow,
            otherwise: Action::Trap,
        },
        // 读写超时（std 的 set_read_timeout、set_write_timeout）
        Rule {
            sys: sys!(SYS_setsockopt),
            conds: vec![
                Cond::In { arg: 1, mask: u32::MAX, values: &[libc::SOL_SOCKET as u32] },
                Cond::In { arg: 2, mask: u32::MAX, values: &[libc::SO_RCVTIMEO as u32, libc::SO_SNDTIMEO as u32] },
            ],
            then: Action::Allow,
            otherwise: Action::Trap,
        },
        // 连接失败的原因（std 的 connect_timeout 在连接被拒绝时读 SO_ERROR）
        Rule {
            sys: sys!(SYS_getsockopt),
            conds: vec![
                Cond::In { arg: 1, mask: u32::MAX, values: &[libc::SOL_SOCKET as u32] },
                Cond::In { arg: 2, mask: u32::MAX, values: &[libc::SO_ERROR as u32] },
            ],
            then: Action::Allow,
            otherwise: Action::Trap,
        },
        // 非阻塞（std 的 set_nonblocking 用 FIONBIO）；别的请求号不执行
        Rule {
            sys: sys!(SYS_ioctl),
            conds: vec![Cond::In { arg: 1, mask: u32::MAX, values: &[libc::FIONBIO as u32] }],
            then: Action::Allow,
            otherwise: Action::Trap,
        },
        // privparse 给自己加第二层（`stage2`）：只许 SECCOMP_SET_MODE_FILTER、不带标志
        Rule {
            sys: sys!(SYS_seccomp),
            conds: vec![
                Cond::In { arg: 0, mask: u32::MAX, values: &[libc::SECCOMP_SET_MODE_FILTER] },
                Cond::In { arg: 1, mask: u32::MAX, values: &[0] },
            ],
            then: Action::Allow,
            otherwise: Action::Trap,
        },
    ];
    // musl 在 x86_64 上启动时设线程指针（ARCH_SET_FS）；aarch64 用寄存器，不经系统调用
    #[cfg(target_arch = "x86_64")]
    v.push(Rule {
        sys: sys!(SYS_arch_prctl),
        conds: vec![Cond::In { arg: 0, mask: u32::MAX, values: &[ARCH_SET_FS] }],
        then: Action::Allow,
        otherwise: Action::Trap,
    });
    v
}

/// 不执行、返回 errno 的调用
fn stage1_errno() -> Vec<Rule> {
    vec![
        // libc 建线程时先试 clone3，ENOSYS 时退回 clone（clone3 的 flags 在内存里，过滤器看不到）
        Rule::plain(sys!(SYS_clone3), Action::Errno(libc::ENOSYS as u16)),
        // madvise：ENOSYS，不执行（发现 39 的 Q1）。现在的 privparse 根本不调它：musl 1.2 的分配器 mallocng（Rust 的
        // musl 目标自带的、OpenWrt 的 musl 都是）释放时只用 munmap，它的 MADV_FREE 那一段编译时就关掉了，libc.a 里的
        // free 不引用 madvise，privparse 里也没有 madvise 的包装。留着它是防以后：旧的 oldmalloc 释放大块时调
        // madvise(MADV_DONTNEED)，新版本的 musl 或标准库也可能在少见的路径上调（建议性的，失败了照常，调用的人都不看
        // 返回值）。白名单来自跟踪、跟踪到不了少见的路径（发现 38）：与其因为一个建议性的调用让 privparse 被沙箱终止，
        // 不如让它失败；不执行也就碰不到任何东西。探针 madvise、sim/tests/test_parse_sandbox.py 核对它返回 ENOSYS
        Rule::plain(sys!(SYS_madvise), Action::Errno(libc::ENOSYS as u16)),
        // 给别的进程（和自己）发信号：EPERM。abort 时 raise 失败，libc 接着用非法指令结束进程
        Rule::plain(sys!(SYS_kill), Action::Errno(libc::EPERM as u16)),
        Rule::plain(sys!(SYS_tkill), Action::Errno(libc::EPERM as u16)),
        Rule::plain(sys!(SYS_tgkill), Action::Errno(libc::EPERM as u16)),
    ]
}

/// 第一层：privd 在 exec 之前装，沙箱的保证
pub fn stage1() -> Result<Policy, String> {
    let arch = native_arch().ok_or("这个架构没有系统调用表（只支持 x86_64、aarch64）")?;
    let mut rules: Vec<Rule> = stage1_allowed().into_iter().map(|s| Rule::plain(s, Action::Allow)).collect();
    rules.extend(stage1_checked());
    rules.extend(stage1_errno());
    rules.extend(stage1_killed().into_iter().map(|s| Rule::plain(s, Action::Kill)));
    Ok(Policy { arch, rules, default: Action::Trap })
}

/// 第二层：privparse 启动后给自己加的，禁止 exec 和可执行的内存映射，其余交给第一层
pub fn stage2() -> Result<Policy, String> {
    let arch = native_arch().ok_or("这个架构没有系统调用表（只支持 x86_64、aarch64）")?;
    let no_exec = |s: Sys| Rule {
        sys: s,
        conds: vec![Cond::AllClear { arg: 2, bits: PROT_EXEC }],
        then: Action::Allow,
        otherwise: Action::Kill,
    };
    let rules = vec![
        Rule::plain(sys!(SYS_execve), Action::Kill),
        Rule::plain(sys!(SYS_execveat), Action::Kill),
        no_exec(sys!(SYS_mmap)),
        no_exec(sys!(SYS_mprotect)),
        no_exec(sys!(SYS_pkey_mprotect)),
    ];
    Ok(Policy { arch, rules, default: Action::Allow })
}

/// 装一个编好的过滤器（`seccomp(SECCOMP_SET_MODE_FILTER, 0, …)`）。要先有 `no_new_privs`（或者是 root）。
/// 不分配内存：privd 在 fork 出来的子进程里也用它
///
/// # Safety
/// `prog` 必须是 `compile` 编出来的、内核能接受的过滤器
pub unsafe fn install(prog: &[sock_filter]) -> c_long {
    let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut sock_filter };
    libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER as c_long, 0 as c_long, &fprog)
}

/// 第一层的全部调用，按动作分开（报告和 DESIGN 里列的就是它）
pub fn describe(p: &Policy) -> Vec<(String, Vec<&'static str>)> {
    let mut by: std::collections::BTreeMap<String, Vec<&'static str>> = Default::default();
    for r in &p.rules {
        let key = if r.conds.is_empty() || r.then == r.otherwise {
            format!("{:?}", r.then)
        } else {
            format!("{:?} if args else {:?}", r.then, r.otherwise)
        };
        by.entry(key).or_default().push(r.sys.name.trim_start_matches("SYS_"));
    }
    by.into_iter().collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use libc::seccomp_data;

    /// 经典 BPF 的解释器，只认 compile 会用到的几种指令；和内核一样，跑到程序外面就是错
    pub(crate) fn eval(prog: &[sock_filter], d: &seccomp_data) -> u32 {
        let bytes: &[u8] = unsafe {
            std::slice::from_raw_parts((d as *const seccomp_data).cast::<u8>(), std::mem::size_of::<seccomp_data>())
        };
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                BPF_LD_W_ABS => {
                    let k = i.k as usize;
                    a = u32::from_ne_bytes(bytes[k..k + 4].try_into().unwrap());
                }
                BPF_AND_K => a &= i.k,
                BPF_JEQ_K => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                BPF_JSET_K => pc += usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                BPF_RET_K => return i.k,
                c => panic!("不认识的指令 {c:#x}"),
            }
        }
    }

    pub(crate) fn data(arch: u32, nr: u32, args: [u64; 6]) -> seccomp_data {
        seccomp_data { nr: nr as i32, arch, instruction_pointer: 0, args }
    }

    fn run(p: &Policy, nr: u32, args: [u64; 6]) -> u32 {
        eval(&compile(p).unwrap(), &data(p.arch, nr, args))
    }

    fn nr(n: c_long) -> u32 {
        n as u32
    }

    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    const TRAP: u32 = libc::SECCOMP_RET_TRAP;

    #[test]
    fn other_architectures_and_x32_are_killed() {
        let p = stage1().unwrap();
        let prog = compile(&p).unwrap();
        let read = nr(libc::SYS_read);
        assert_eq!(eval(&prog, &data(p.arch, read, [0; 6])), ALLOW);
        // 别的架构（32 位的 ARM、i386、另一个 64 位架构）：调用号对得上也终止
        for arch in [0x4000_0028, 0x4000_0003, AUDIT_ARCH_AARCH64 ^ AUDIT_ARCH_X86_64 ^ p.arch, 0] {
            assert_eq!(eval(&prog, &data(arch, read, [0; 6])), KILL, "arch {arch:#x}");
        }
        if p.arch == AUDIT_ARCH_X86_64 {
            assert_eq!(eval(&prog, &data(p.arch, read | X32_SYSCALL_BIT, [0; 6])), KILL, "x32");
        }
    }

    #[test]
    fn architecture_check_follows_the_policy_arch() {
        // 用一份 aarch64 的小表（调用号随便取）核对：aarch64 没有 x32，带那一位的调用号按普通的调用号比
        let p = Policy {
            arch: AUDIT_ARCH_AARCH64,
            rules: vec![
                Rule::plain(Sys { name: "a", nr: 63 }, Action::Allow),
                Rule::plain(Sys { name: "b", nr: 63 | X32_SYSCALL_BIT }, Action::Errno(1)),
            ],
            default: Action::Trap,
        };
        let prog = compile(&p).unwrap();
        assert_eq!(eval(&prog, &data(AUDIT_ARCH_AARCH64, 63, [0; 6])), ALLOW);
        assert_eq!(eval(&prog, &data(AUDIT_ARCH_X86_64, 63, [0; 6])), KILL);
        assert_eq!(eval(&prog, &data(AUDIT_ARCH_AARCH64, 63 | X32_SYSCALL_BIT, [0; 6])), libc::SECCOMP_RET_ERRNO | 1);
        assert_eq!(eval(&prog, &data(AUDIT_ARCH_AARCH64, 64, [0; 6])), TRAP);
    }

    #[test]
    fn every_class_gets_its_action() {
        let p = stage1().unwrap();
        for s in stage1_allowed() {
            assert_eq!(run(&p, s.nr, [0; 6]), ALLOW, "{}", s.name);
        }
        for s in stage1_killed() {
            assert_eq!(run(&p, s.nr, [0; 6]), KILL, "{}", s.name);
        }
        let errno = |e: i32| libc::SECCOMP_RET_ERRNO | e as u32;
        assert_eq!(run(&p, nr(libc::SYS_clone3), [0; 6]), errno(libc::ENOSYS));
        assert_eq!(run(&p, nr(libc::SYS_madvise), [0; 6]), errno(libc::ENOSYS));
        for k in [libc::SYS_kill, libc::SYS_tkill, libc::SYS_tgkill] {
            assert_eq!(run(&p, nr(k), [1, 9, 0, 0, 0, 0]), errno(libc::EPERM));
        }
        // 表里没有的：不执行，交给 privparse 的处理函数
        for n in [
            libc::SYS_getpriority,
            libc::SYS_memfd_create,
            libc::SYS_mkdirat,
            libc::SYS_socketpair,
            libc::SYS_fcntl,
            libc::SYS_prctl,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_pidfd_send_signal,
            100_000,
        ] {
            assert_eq!(run(&p, nr(n), [0; 6]), TRAP, "{n}");
        }
    }

    #[test]
    fn classes_are_disjoint_and_exec_is_stage2s_job() {
        let p = stage1().unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for r in &p.rules {
            assert!(seen.insert(r.sys.nr), "{} 出现两次", r.sys.name);
        }
        assert!(compile(&Policy { rules: [p.rules.clone(), p.rules.clone()].concat(), ..p.clone() }).is_err());
        let execve = nr(libc::SYS_execve);
        assert_eq!(run(&p, execve, [0; 6]), ALLOW, "最初那次 exec 由第一层放行");
        let s2 = stage2().unwrap();
        assert_eq!(run(&s2, execve, [0; 6]), KILL);
        assert_eq!(run(&s2, nr(libc::SYS_execveat), [0; 6]), KILL);
        assert_eq!(run(&s2, nr(libc::SYS_read), [0; 6]), ALLOW);
        assert_eq!(run(&s2, nr(libc::SYS_getpriority), [0; 6]), ALLOW, "其余交给第一层");
    }

    #[test]
    fn socket_arguments() {
        let p = stage1().unwrap();
        let socket = nr(libc::SYS_socket);
        let s = |d: i32, t: i32, proto: i32| run(&p, socket, [d as u64, t as u64, proto as u64, 0, 0, 0]);
        let (cloexec, nonblock) = (libc::SOCK_CLOEXEC, libc::SOCK_NONBLOCK);
        for d in [libc::AF_INET, libc::AF_INET6] {
            assert_eq!(s(d, libc::SOCK_STREAM | cloexec, 0), ALLOW);
            assert_eq!(s(d, libc::SOCK_DGRAM | cloexec | nonblock, libc::IPPROTO_UDP), ALLOW);
            assert_eq!(s(d, libc::SOCK_STREAM, libc::IPPROTO_TCP), ALLOW);
            assert_eq!(s(d, libc::SOCK_RAW, 0), KILL, "原始套接字");
            assert_eq!(s(d, libc::SOCK_SEQPACKET, 0), KILL);
            assert_eq!(s(d, libc::SOCK_DGRAM, libc::IPPROTO_ICMP), KILL, "ICMP（ping）套接字");
            assert_eq!(s(d, libc::SOCK_STREAM, libc::IPPROTO_SCTP), KILL);
            assert_eq!(s(d, libc::SOCK_STREAM | 0x4000, 0), KILL, "type 里多了别的位");
        }
        for d in [libc::AF_UNIX, libc::AF_NETLINK, libc::AF_PACKET, libc::AF_VSOCK, libc::AF_ALG, libc::AF_BLUETOOTH, 0]
        {
            assert_eq!(s(d, libc::SOCK_STREAM | cloexec, 0), KILL, "family {d}");
            assert_eq!(s(d, libc::SOCK_DGRAM, 0), KILL, "family {d}");
        }
        // 只看低 32 位，和内核按 int 截断一致：高位的垃圾不影响结果
        let high = 0xdead_beef_0000_0000u64;
        assert_eq!(run(&p, socket, [high | libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, socket, [high | libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]), KILL);
    }

    #[test]
    fn clone_only_makes_threads() {
        let p = stage1().unwrap();
        let clone = nr(libc::SYS_clone);
        // std（经 libc 的 pthread_create）建线程用的 flags
        let thread = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID) as u64;
        assert_eq!(run(&p, clone, [thread, 0, 0, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, clone, [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]), KILL, "fork");
        assert_eq!(run(&p, clone, [(libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64, 0, 0, 0, 0, 0]), KILL);
        for ns in [libc::CLONE_NEWUSER, libc::CLONE_NEWNET, libc::CLONE_NEWNS, libc::CLONE_NEWPID] {
            assert_eq!(run(&p, clone, [thread | ns as u64, 0, 0, 0, 0, 0]), KILL, "{ns:#x}");
        }
    }

    #[test]
    fn executable_mappings_are_killed() {
        let p = stage1().unwrap();
        let s2 = stage2().unwrap();
        let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
        let rx = (libc::PROT_READ | libc::PROT_EXEC) as u64;
        for pol in [&p, &s2] {
            for call in [libc::SYS_mmap, libc::SYS_mprotect] {
                assert_eq!(run(pol, nr(call), [0, 4096, rw, 0, 0, 0]), ALLOW);
                assert_eq!(run(pol, nr(call), [0, 4096, rx, 0, 0, 0]), KILL);
                assert_eq!(run(pol, nr(call), [0, 4096, libc::PROT_EXEC as u64, 0, 0, 0]), KILL);
            }
        }
        assert_eq!(run(&s2, nr(libc::SYS_pkey_mprotect), [0, 4096, rx, 0, 0, 0]), KILL);
        assert_eq!(run(&s2, nr(libc::SYS_pkey_mprotect), [0, 4096, rw, 0, 0, 0]), ALLOW);
    }

    // ioctl 的请求号在 glibc 里是 unsigned long、在 musl 里是 int
    #[allow(clippy::unnecessary_cast)]
    #[test]
    fn checked_calls_trap_outside_their_arguments() {
        let p = stage1().unwrap();
        let ioctl = nr(libc::SYS_ioctl);
        assert_eq!(run(&p, ioctl, [3, libc::FIONBIO as u64, 0, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, ioctl, [3, libc::TIOCSTI as u64, 0, 0, 0, 0]), TRAP);
        let futex = nr(libc::SYS_futex);
        for op in [libc::FUTEX_WAIT, libc::FUTEX_WAKE, libc::FUTEX_WAIT_BITSET] {
            assert_eq!(run(&p, futex, [0, op as u64, 0, 0, 0, 0]), ALLOW, "{op}");
            assert_eq!(run(&p, futex, [0, (op | libc::FUTEX_PRIVATE_FLAG) as u64, 0, 0, 0, 0]), ALLOW, "{op}");
        }
        let realtime = ((libc::FUTEX_WAIT_BITSET | libc::FUTEX_PRIVATE_FLAG) as u32 | FUTEX_CLOCK_FLAG) as u64;
        assert_eq!(run(&p, futex, [0, realtime, 0, 0, 0, 0]), ALLOW);
        for op in [libc::FUTEX_REQUEUE, libc::FUTEX_CMP_REQUEUE, libc::FUTEX_LOCK_PI, libc::FUTEX_CMP_REQUEUE_PI] {
            assert_eq!(run(&p, futex, [0, (op | libc::FUTEX_PRIVATE_FLAG) as u64, 0, 0, 0, 0]), TRAP, "{op}");
        }
        let clock_gettime = nr(libc::SYS_clock_gettime);
        assert_eq!(run(&p, clock_gettime, [0, 0, 0, 0, 0, 0]), ALLOW, "墙上的时钟（0）");
        assert_eq!(run(&p, clock_gettime, [libc::CLOCK_MONOTONIC as u64, 0, 0, 0, 0, 0]), ALLOW);
        for id in [libc::CLOCK_PROCESS_CPUTIME_ID, libc::CLOCK_THREAD_CPUTIME_ID, libc::CLOCK_BOOTTIME, -6, -2] {
            assert_eq!(run(&p, clock_gettime, [id as u64, 0, 0, 0, 0, 0]), TRAP, "时钟号 {id}");
        }
        let (setsockopt, getsockopt) = (nr(libc::SYS_setsockopt), nr(libc::SYS_getsockopt));
        let sol = libc::SOL_SOCKET as u64;
        assert_eq!(run(&p, setsockopt, [3, sol, libc::SO_RCVTIMEO as u64, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, setsockopt, [3, sol, libc::SO_SNDTIMEO as u64, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, setsockopt, [3, sol, libc::SO_BINDTODEVICE as u64, 0, 0, 0]), TRAP);
        assert_eq!(run(&p, setsockopt, [3, libc::IPPROTO_TCP as u64, libc::TCP_ULP as u64, 0, 0, 0]), TRAP);
        assert_eq!(run(&p, getsockopt, [3, sol, libc::SO_ERROR as u64, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, getsockopt, [3, sol, libc::SO_PEERCRED as u64, 0, 0, 0]), TRAP);
        #[cfg(target_arch = "x86_64")]
        {
            let arch_prctl = nr(libc::SYS_arch_prctl);
            assert_eq!(run(&p, arch_prctl, [0x1002, 0, 0, 0, 0, 0]), ALLOW, "ARCH_SET_FS");
            assert_eq!(run(&p, arch_prctl, [0x1012, 0, 0, 0, 0, 0]), TRAP, "ARCH_SET_CPUID");
        }
        let seccomp = nr(libc::SYS_seccomp);
        assert_eq!(run(&p, seccomp, [libc::SECCOMP_SET_MODE_FILTER as u64, 0, 0, 0, 0, 0]), ALLOW);
        assert_eq!(run(&p, seccomp, [libc::SECCOMP_SET_MODE_FILTER as u64, 1, 0, 0, 0, 0]), TRAP, "TSYNC 之类的标志");
        assert_eq!(run(&p, seccomp, [2, 0, 0, 0, 0, 0]), TRAP);
    }

    /// 按动作列出第一层的全部调用（`cargo test -p privd --lib describe_lists -- --nocapture` 打印出来）
    #[test]
    fn describe_lists_every_rule_once() {
        let p = stage1().unwrap();
        let groups = describe(&p);
        for (action, names) in &groups {
            println!("{action}: {}", names.join(" "));
        }
        assert_eq!(groups.iter().map(|(_, n)| n.len()).sum::<usize>(), p.rules.len());
    }

    #[test]
    fn compiled_program_fits_and_jumps_stay_inside() {
        for p in [stage1().unwrap(), stage2().unwrap()] {
            let prog = compile(&p).unwrap();
            assert!(prog.len() < 1024, "{} 条指令", prog.len());
            for (i, ins) in prog.iter().enumerate() {
                if ins.code == BPF_JEQ_K || ins.code == BPF_JSET_K {
                    assert!(i + 1 + usize::from(ins.jt.max(ins.jf)) < prog.len(), "第 {i} 条跳到程序外面");
                }
            }
            assert_eq!(prog.last().unwrap().code, BPF_RET_K);
        }
    }
}
