//! 和系统打交道：调用 ip、nft，写 sysctl，原子写文件。
//!
//! OpenWrt 上有 ip-full 和 nft，所以这里直接调用命令，不自己实现 netlink。

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub type Result<T> = std::result::Result<T, String>;

/// 在子进程 exec 之前清空信号掩码：privd 阻塞了 SIGTERM/SIGINT，而 std::process::Command 不会自动复原
/// （async-signal-safe，可在 pre_exec 中直接调用）。
pub fn clear_signal_mask() -> std::io::Result<()> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        if libc::pthread_sigmask(libc::SIG_SETMASK, &set, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 运行命令，失败时返回 stderr。
pub fn run(prog: &str, args: &[&str]) -> Result<String> {
    run_stdin(prog, args, None)
}

pub fn run_stdin(prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let mut cmd = Command::new(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    unsafe {
        cmd.pre_exec(clear_signal_mask);
    }
    let mut child = cmd.spawn().map_err(|e| format!("{prog}: {e}"))?;
    let out = if let Some(s) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        // 并发写 stdin 与读 stdout/stderr：既避免 >64 KiB 管道互锁，又确保写失败（EPIPE）时照样收尸并保留真实 stderr
        let (write_res, wait_res) = std::thread::scope(|sc| {
            let writer = sc.spawn(move || pipe.write_all(s.as_bytes()));
            let wait = child.wait_with_output();
            let w = writer.join().unwrap_or(Ok(()));
            (w, wait)
        });
        let out = wait_res.map_err(|e| format!("{prog}: {e}"))?;
        if out.status.success() {
            write_res.map_err(|e| format!("{prog}: {e}"))?;
        }
        out
    } else {
        child.wait_with_output().map_err(|e| format!("{prog}: {e}"))?
    };
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{prog} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// 一个 nft 事务（`nft -f -`）：全部生效或全部不生效。
pub fn nft(script: &str) -> Result<()> {
    run_stdin("nft", &["-f", "-"], Some(script)).map(|_| ()).map_err(|e| nft_error(&e))
}

/// nft 出错时 stderr 里回显出错的那一行和下面的 ^^^（集合的元素：节点地址、拉黑设备的 MAC，D131）。
/// 错误会写进日志：只留每一处的错误说明，不留回显的输入
fn nft_error(e: &str) -> String {
    let msgs: Vec<&str> = e.lines().filter_map(|l| l.split_once("Error: ").map(|(_, m)| m.trim())).collect();
    if msgs.is_empty() {
        "nft -f -: failed".to_string()
    } else {
        format!("nft -f -: {}", msgs.join("; "))
    }
}

pub fn sysctl(key: &str, value: &str) -> Result<()> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    fs::write(&path, value).map_err(|e| format!("sysctl {key}={value}: {e}"))
}

pub fn ipv6_available() -> bool {
    Path::new("/proc/sys/net/ipv6").is_dir()
}

pub fn link_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

/// 网卡连着：网线插着、WiFi 连上了网络（内核的 carrier）。网卡不在、关着时读不到，算没连着
pub fn carrier(name: &str) -> bool {
    fs::read_to_string(Path::new("/sys/class/net").join(name).join("carrier")).is_ok_and(|v| v.trim() == "1")
}

/// 随机字节，来自 /dev/urandom。
pub fn random_bytes(bytes: usize) -> Vec<u8> {
    let mut buf = vec![0u8; bytes];
    File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).expect("读不到 /dev/urandom");
    buf
}

/// 随机十六进制串（密钥、口令），来自 /dev/urandom。
pub fn random_hex(bytes: usize) -> String {
    random_bytes(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// `dir` 里 write_atomic 留下的临时文件：`.<名字>.<16 个十六进制>.tmp`，和以前版本的 `.<名字>.tmp`。
/// `name` 给了就只认这个名字的。写到一半断电、privd 崩溃时会留下；随机的名字下次不会被覆盖，
/// 里面可能是包着数据密钥的 keystore、加密的配置、解密出来的引擎配置（发现 39 的 L3）
pub fn atomic_leftovers(dir: &Path, name: Option<&str>) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| {
            let f = e.file_name();
            let f = f.to_string_lossy();
            let Some(mid) = f.strip_prefix('.').and_then(|m| m.strip_suffix(".tmp")) else { return false };
            let base = match mid.rsplit_once('.') {
                Some((b, r)) if r.len() == 16 && r.bytes().all(|c| c.is_ascii_hexdigit()) => b,
                _ => mid,
            };
            !base.is_empty() && name.is_none_or(|n| n == base)
        })
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// 原子写文件：写唯一临时文件 → fsync → rename → fsync 目录（§11.3 持久化）。
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().ok_or("路径没有父目录")?;
    let name = path.file_name().ok_or("路径没有文件名")?.to_string_lossy();
    let tmp: PathBuf = dir.join(format!(".{name}.{}.tmp", random_hex(8)));
    let err = |e: std::io::Error| format!("写 {}：{e}", path.display());
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, path)?;
        File::open(dir).and_then(|d| d.sync_all())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err(e));
    }
    Ok(())
}

/// 网卡发出过多少个包（/proc/net/dev，按 privd 所在的网络命名空间）。TUN 网卡"发出"的是内核交给引擎的包，
/// 也就是客户端和本机经隧道出去的流量。读不到返回 None。
pub fn iface_tx_packets(name: &str) -> Option<u64> {
    parse_tx_packets(&fs::read_to_string("/proc/net/dev").ok()?, name)
}

fn parse_tx_packets(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (n, rest) = l.split_once(':')?;
        (n.trim() == name).then(|| rest.split_whitespace().nth(9)?.parse().ok())?
    })
}

/// 进程还在跑：/proc 里有它，而且不是等着收尸的僵尸（引擎崩溃以后、监管线程发现之前的那 200 毫秒里，
/// 它的进程号还在状态里，进程已经是僵尸了）
pub fn process_running(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|st| stat_running(&st))
}

fn stat_running(stat: &str) -> bool {
    // 进程名在括号里，可能含空格和括号：状态是最后一个右括号后面的第一个字段
    stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().next()).is_some_and(|s| s != "Z" && s != "X")
}

/// 当前所有 nft 表，例如 ["inet guard", "netdev guard_nd"]。
pub fn nft_tables() -> Result<Vec<String>> {
    Ok(run("nft", &["list", "tables"])?
        .lines()
        .filter_map(|l| l.strip_prefix("table ").map(|t| t.trim().to_string()))
        .collect())
}

/// 某个 nft 集合里有没有元素。
pub fn nft_set_has_elements(family: &str, table: &str, set: &str) -> Result<bool> {
    Ok(run("nft", &["list", "set", family, table, set])?.contains("elements = {"))
}

/// guard 的规则此刻的样子：规则结构的指纹和网卡层各条链挂着的网卡。
pub struct GuardSnap {
    /// 规则结构（不含集合内容、不含计数器、不含链挂的网卡）的指纹，用来发现规则被改动（§7.1 第 6 步）
    pub fingerprint: u64,
    /// 带网卡的链：（"族 表名", 链名, 挂着的网卡）
    pub hooks: Vec<(String, String, Vec<String>)>,
}

impl GuardSnap {
    /// 某条链挂着的网卡；没有这条链是 None
    pub fn devices(&self, table: &str, chain: &str) -> Option<&[String]> {
        self.hooks.iter().find(|(t, c, _)| t == table && c == chain).map(|(_, _, d)| d.as_slice())
    }
}

/// 读 guard 的表。`tables` 是"族 名字"，例如 ["inet guard", "netdev guard_nd", "bridge guard_br"]。
///
/// 网卡层的链（netdev guard_nd）挂在具体的网卡上。网卡删掉以后内核把它从链上摘下，再建同名网卡也不会挂回去；
/// WiFi 上联的客户端接口（§6.8）开机后才建立，由热插拔挂上。所以链挂哪些网卡会正常变化，不算进指纹，
/// 由调用的人按平台的网口逐个核对（mod.rs 的 check_nft）
pub fn guard_snapshot(tables: &[&str]) -> Result<GuardSnap> {
    let mut text = String::new();
    let mut hooks = Vec::new();
    for t in tables {
        let (family, name) = t.split_once(' ').ok_or_else(|| format!("表名：{t}"))?;
        let listing = run("nft", &["-s", "-t", "list", "table", family, name])?;
        let (norm, h) = split_hook_devices(&listing);
        text += &norm;
        hooks.extend(h.into_iter().map(|(c, d)| (t.to_string(), c, d)));
    }
    // FNV-1a：只在本进程里比较，不需要密码学强度
    let fingerprint = text.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    Ok(GuardSnap { fingerprint, hooks })
}

/// 把 `nft list table` 输出里 hook 行上的网卡去掉，返回去掉以后的文本和（链名, 网卡）。
/// 内核 6.12 的 nft 按挂着几个网卡写成 `devices = { "a", "b" }`、`device "a"` 或者不写
fn split_hook_devices(listing: &str) -> (String, Vec<(String, Vec<String>)>) {
    let mut out = String::with_capacity(listing.len());
    let mut hooks = Vec::new();
    let mut chain = String::new();
    for line in listing.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("chain ") {
            chain = rest.split_whitespace().next().unwrap_or("").to_string();
        }
        if !t.starts_with("type ") || !t.contains(" hook ") {
            out += line;
            out.push('\n');
            continue;
        }
        let (kept, devs) = if let Some(i) = line.find(" devices = {") {
            let rest = &line[i + " devices = {".len()..];
            match rest.find('}') {
                Some(j) => (
                    format!("{}{}", &line[..i], &rest[j + 1..]),
                    rest[..j]
                        .split(',')
                        .map(|d| d.trim().trim_matches('"').to_string())
                        .filter(|d| !d.is_empty())
                        .collect(),
                ),
                None => (line.to_string(), vec![]),
            }
        } else if let Some(i) = line.find(" device ") {
            let rest = &line[i + " device ".len()..];
            let (dev, tail) = rest.split_once(' ').unwrap_or((rest, ""));
            (format!("{} {}", &line[..i], tail), vec![dev.trim_matches('"').to_string()])
        } else {
            (line.to_string(), vec![])
        };
        out += &kept;
        out.push('\n');
        hooks.push((chain.clone(), devs));
    }
    (out, hooks)
}

/// 各网卡上的 IPv4 地址：（网卡名, 地址）。veth 的 `名字@对端` 只留名字
pub fn ipv4_addrs() -> Result<Vec<(String, std::net::Ipv4Addr)>> {
    Ok(parse_ipv4_addrs(&run("ip", &["-4", "-o", "addr", "show"])?))
}

/// 各网卡上的 IPv6 地址（链路本地的和全局的）：（网卡名, 地址）
pub fn ipv6_addrs() -> Result<Vec<(String, std::net::Ipv6Addr)>> {
    Ok(parse_addrs(&run("ip", &["-6", "-o", "addr", "show"])?, "inet6"))
}

/// `ip -6 -o addr show` 的输出里，`dev` 上有没有一个能用的链路本地地址：过了重复地址检测（不带 tentative、dadfailed）
pub fn link_local_ready(text: &str, dev: &str) -> bool {
    text.lines().any(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let Some(i) = w.iter().position(|x| *x == "inet6") else { return false };
        let name = i.checked_sub(1).and_then(|j| w.get(j)).and_then(|x| x.split('@').next());
        let addr = w.get(i + 1).and_then(|a| a.split('/').next()?.parse::<std::net::Ipv6Addr>().ok());
        name.map(|n| n.trim_end_matches(':')) == Some(dev)
            && addr.is_some_and(|a| a.segments()[0] & 0xffc0 == 0xfe80)
            && !w.iter().any(|x| *x == "tentative" || *x == "dadfailed")
    })
}

fn parse_ipv4_addrs(text: &str) -> Vec<(String, std::net::Ipv4Addr)> {
    parse_addrs(text, "inet")
}

/// `ip -o addr show` 的输出：`kw` 是 inet 或 inet6
fn parse_addrs<A: std::str::FromStr>(text: &str, kw: &str) -> Vec<(String, A)> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let i = w.iter().position(|x| *x == kw)?;
            let dev = w.get(i.checked_sub(1)?)?.split('@').next()?.trim_end_matches(':');
            let addr = w.get(i + 1)?.split('/').next()?.parse().ok()?;
            Some((dev.to_string(), addr))
        })
        .collect()
}

/// 订阅内核的地址、路由、网卡变化（rtnetlink）。有变化时这个套接字可读，内容不用看：
/// 调用方收到任何一条就重新读一遍现状（[`wait_netlink`]）
pub fn netlink_route_events() -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    unsafe {
        let raw = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
        if raw < 0 {
            return Err(format!("netlink socket: {}", std::io::Error::last_os_error()));
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        // IPv6 的地址也要（只给 IPv6 的上联，D115：nd_src6 跟着链路本地、全局地址变）
        sa.nl_groups =
            (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_IFADDR) as u32;
        let ptr = &sa as *const libc::sockaddr_nl as *const libc::sockaddr;
        if libc::bind(fd.as_raw_fd(), ptr, std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) != 0 {
            return Err(format!("netlink bind: {}", std::io::Error::last_os_error()));
        }
        Ok(fd)
    }
}

/// 等 netlink 上来一批消息（读掉，不解析）
pub fn wait_netlink(fd: &std::os::fd::OwnedFd) -> Result<()> {
    use std::os::fd::AsRawFd;
    let mut buf = [0u8; 16384];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n > 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => continue,
            // 消息太多、缓冲区溢出了：照样算有变化（调用方重新读现状）
            Some(libc::ENOBUFS) => return Ok(()),
            _ => return Err(format!("netlink recv: {e}")),
        }
    }
}

/// 收路由通告（ICMPv6 类型 134）的原始套接字：绑在 `dev` 上、不阻塞。只给 IPv6 的上联（D115，§6.10）读通告里的
/// PREF64；guard 的 input 链只放行打开了 IPv6 的口上、链路本地地址发的、跳数限制 255 的路由通告
pub fn ra_socket(dev: &str) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // linux/icmpv6.h 的 ICMPV6_FILTER：位是 1 的类型挡掉
    const ICMPV6_FILTER: libc::c_int = 1;
    let err = |what: &str| format!("{dev} {what}: {}", std::io::Error::last_os_error());
    unsafe {
        let raw = libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::IPPROTO_ICMPV6,
        );
        if raw < 0 {
            return Err(err("socket"));
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let mut filter = [u32::MAX; 8];
        filter[134 >> 5] &= !(1u32 << (134 & 31));
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_ICMPV6,
            ICMPV6_FILTER,
            filter.as_ptr() as *const libc::c_void,
            std::mem::size_of_val(&filter) as libc::socklen_t,
        ) != 0
        {
            return Err(err("ICMPV6_FILTER"));
        }
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev.as_ptr() as *const libc::c_void,
            dev.len() as libc::socklen_t,
        ) != 0
        {
            return Err(err("SO_BINDTODEVICE"));
        }
        Ok(fd)
    }
}

/// 读出 [`ra_socket`] 里排着的路由通告：(发送方, 报文，从 ICMPv6 头开始)。只留链路本地地址发的，一次最多 64 份
pub fn ra_drain(fd: &std::os::fd::OwnedFd) -> Vec<(std::net::Ipv6Addr, Vec<u8>)> {
    use std::os::fd::AsRawFd;
    let mut v = Vec::new();
    for _ in 0..64 {
        let mut buf = [0u8; 1500];
        let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
                &mut sa as *mut libc::sockaddr_in6 as *mut libc::sockaddr,
                &mut len,
            )
        };
        if n < 0 {
            break;
        }
        let src = std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr);
        if src.segments()[0] & 0xffc0 == 0xfe80 {
            v.push((src, buf[..n as usize].to_vec()));
        }
    }
    v
}

/// 网卡上有没有这个 IPv4 地址。
pub fn dev_has_addr(dev: &str, ip: std::net::Ipv4Addr) -> bool {
    run("ip", &["-o", "-4", "addr", "show", "dev", dev])
        .map(|out| out.split_whitespace().any(|w| w.split('/').next() == Some(&ip.to_string())))
        .unwrap_or(false)
}

/// ARP 探测（RFC 5227，发送方地址填 0.0.0.0）：`ip` 在 `dev` 所在的链路上有没有别人在用。
/// 发两次，一共等 `wait`。发不出去（网卡没起来等）返回 Err，由调用方决定怎么办。
pub fn arp_in_use(dev: &str, ip: std::net::Ipv4Addr, wait: std::time::Duration) -> Result<bool> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let base = Path::new("/sys/class/net").join(dev);
    let ifindex: i32 = fs::read_to_string(base.join("ifindex"))
        .map_err(|e| format!("{dev}: {e}"))?
        .trim()
        .parse()
        .map_err(|_| format!("{dev}: ifindex"))?;
    let mac_text = fs::read_to_string(base.join("address")).map_err(|e| format!("{dev}: {e}"))?;
    let mac: Vec<u8> = mac_text.trim().split(':').filter_map(|b| u8::from_str_radix(b, 16).ok()).collect();
    if mac.len() != 6 {
        return Err(format!("{dev}: MAC"));
    }
    let proto = (libc::ETH_P_ARP as u16).to_be();
    let os_err = |what: &str| format!("arp {dev}: {what}: {}", std::io::Error::last_os_error());
    unsafe {
        let raw = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto as i32);
        if raw < 0 {
            return Err(os_err("socket"));
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = proto;
        sll.sll_ifindex = ifindex;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);
        let sll_ptr = &sll as *const libc::sockaddr_ll as *const libc::sockaddr;
        let sll_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        if libc::bind(fd.as_raw_fd(), sll_ptr, sll_len) != 0 {
            return Err(os_err("bind"));
        }
        // 以太网 / IPv4 的 ARP 请求：发送方 MAC 是自己，发送方地址 0.0.0.0，目标地址是要探测的地址
        let mut pkt = [0u8; 28];
        pkt[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        pkt[8..14].copy_from_slice(&mac);
        pkt[24..28].copy_from_slice(&ip.octets());
        let step = wait / 2;
        let tv = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        for _ in 0..2 {
            if libc::sendto(fd.as_raw_fd(), pkt.as_ptr() as *const libc::c_void, pkt.len(), 0, sll_ptr, sll_len) < 0 {
                return Err(os_err("sendto"));
            }
            let deadline = std::time::Instant::now() + step;
            while std::time::Instant::now() < deadline {
                let mut buf = [0u8; 64];
                let n = libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
                // 任何一个发送方地址是它、发送方 MAC 不是自己的 ARP 报文，都说明有人在用
                if n >= 28 && buf[14..18] == ip.octets() && buf[8..14] != mac[..] {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// 要等的信号（SIGTERM、SIGINT）
pub struct TermSignals(libc::sigset_t);

/// 在这个线程（和之后它起的线程）里挡住 SIGTERM、SIGINT，由一个线程用 wait_signal 等它们。
/// 启动子进程时通过 pre_exec 调用 clear_signal_mask 复原，引擎、privparse 和钩子脚本照常能被 SIGTERM 结束
pub fn block_term_signals() -> Option<TermSignals> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        (libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) == 0).then_some(TermSignals(set))
    }
}

/// 等到 SIGTERM 或 SIGINT，返回是哪一个
pub fn wait_signal(set: &TermSignals) -> i32 {
    loop {
        let mut sig = 0;
        if unsafe { libc::sigwait(&set.0, &mut sig) } == 0 {
            return sig;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn link_local_is_ready_only_after_dad() {
        // ip-full 的 `ip -6 -o addr show`：重复地址检测期间带 tentative，失败了带 dadfailed
        let tentative = "1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever\n\
            3: eth1    inet6 fe80::5054:ff:fe12:3456/64 scope link tentative \\       valid_lft forever preferred_lft forever\n";
        assert!(!super::link_local_ready(tentative, "eth1"));
        let failed = "3: eth1    inet6 fe80::5054:ff:fe12:3456/64 scope link tentative dadfailed \\       valid_lft forever\n";
        assert!(!super::link_local_ready(failed, "eth1"));
        let ready = "3: eth1    inet6 fe80::5054:ff:fe12:3456/64 scope link \\       valid_lft forever preferred_lft forever\n";
        assert!(super::link_local_ready(ready, "eth1"));
        // 别的口的、全局的地址不算；网卡名带 @对端 的也认
        assert!(!super::link_local_ready(ready, "eth2"));
        let global = "3: eth1    inet6 2001:db8:6::1c9/128 scope global dynamic noprefixroute \\       valid_lft 298sec\n";
        assert!(!super::link_local_ready(global, "eth1"));
        let veth = "7: eth1@if6    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever\n";
        assert!(super::link_local_ready(veth, "eth1"));
    }

    #[test]
    fn nft_errors_keep_the_message_and_drop_the_echoed_input() {
        let e = "nft -f -: /dev/stdin:3:43-59: Error: Could not process rule: No such file or directory\n\
                 add element bridge guard_br blocked_macs { 02:00:00:00:00:01 }\n\
                 ^^^^^^^^^^^^^^^^^";
        let out = super::nft_error(e);
        assert_eq!(out, "nft -f -: Could not process rule: No such file or directory");
        assert!(!out.contains("02:00"));
        assert_eq!(super::nft_error("nft -f -: something odd 10.0.0.1"), "nft -f -: failed");
    }

    #[test]
    fn reads_tx_packets() {
        let text = "Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:    1200      12    0    0    0     0          0         0     1200      12    0    0    0     0       0          0
tun-out: 5000      40    0    0    0     0          0         0     9000      77    0    0    0     0       0          0
";
        assert_eq!(super::parse_tx_packets(text, "tun-out"), Some(77));
        assert_eq!(super::parse_tx_packets(text, "lo"), Some(12));
        assert_eq!(super::parse_tx_packets(text, "eth0"), None);
    }

    #[test]
    fn zombies_are_not_running() {
        assert!(super::stat_running("4242 (mask-tunnel) S 1 4242 4242 0 -1 4194560"));
        assert!(super::stat_running("4242 (a) b) (c) R 1 4242"), "进程名里有括号和空格");
        assert!(!super::stat_running("4242 (mask-tunnel) Z 1 4242 4242 0 -1 4194564"));
        assert!(!super::stat_running("4242 (mask-tunnel) X 1"));
        assert!(!super::stat_running(""));
        assert!(super::process_running(std::process::id()));
        assert!(!super::process_running(u32::MAX));
    }

    #[test]
    fn reads_ipv4_addresses() {
        let text = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth1    inet 192.168.1.199/24 brd 192.168.1.255 scope global eth1\\       valid_lft forever
5: eth0@if4    inet 192.168.1.50/24 scope global eth0\\       valid_lft forever preferred_lft forever
7: tun-out    inet 172.19.0.1/30 scope global tun-out
9: ppp-eth1    inet 100.64.1.2 peer 100.64.0.1/32 scope global ppp-eth1
";
        let got = super::parse_ipv4_addrs(text);
        let want: Vec<(String, std::net::Ipv4Addr)> = [
            ("lo", [127, 0, 0, 1]),
            ("eth1", [192, 168, 1, 199]),
            ("eth0", [192, 168, 1, 50]),
            ("tun-out", [172, 19, 0, 1]),
            ("ppp-eth1", [100, 64, 1, 2]),
        ]
        .into_iter()
        .map(|(d, a)| (d.to_string(), a.into()))
        .collect();
        assert_eq!(got, want);
    }

    /// 链挂的网卡不进指纹：三种写法（多个、一个、没有）去掉以后一样，网卡按链取出来（§6.8）
    #[test]
    fn hook_devices_are_split_out() {
        let listing = |hook: &str| {
            format!(
                "table netdev guard_nd {{\n\tset nd_uplinks {{\n\t\ttype ifname\n\t}}\n\n\tchain port_egress {{\n\t\ttype filter hook egress{hook} priority filter; policy drop;\n\t\toifname @lockdown_ports drop\n\t}}\n\n\tchain port_ingress {{\n\t\ttype filter hook ingress devices = {{ \"eth0\", \"lan1\" }} priority filter; policy accept;\n\t}}\n}}\n"
            )
        };
        let (many, h1) = super::split_hook_devices(&listing(r#" devices = { "eth0", "eth1", "wlup0" }"#));
        let (one, h2) = super::split_hook_devices(&listing(r#" device "eth0""#));
        let (none, h3) = super::split_hook_devices(&listing(""));
        assert_eq!(many, one);
        assert_eq!(many, none);
        assert!(many.contains("\t\ttype filter hook egress priority filter; policy drop;\n"), "{many}");
        assert!(!many.contains("eth0"));
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            h1,
            vec![("port_egress".into(), s(&["eth0", "eth1", "wlup0"])), ("port_ingress".into(), s(&["eth0", "lan1"]))]
        );
        assert_eq!(h2[0], ("port_egress".into(), s(&["eth0"])));
        assert_eq!(h3[0], ("port_egress".into(), vec![]));
        // 别的改动照样改变去掉网卡以后的文本
        let (changed, _) =
            super::split_hook_devices(&listing(" device \"eth0\"").replace("policy drop", "policy accept"));
        assert_ne!(changed, many);
        // 不是 hook 行的 device 字样不动
        let (rule, h) = super::split_hook_devices("\tchain c {\n\t\tmeta iifname \"device eth0\" drop\n\t}\n");
        assert!(rule.contains("device eth0") && h.is_empty());
    }

    /// write_atomic 写不进去（目标是个目录）：失败，不留下临时文件；atomic_leftovers 认得出它的临时文件名
    /// （随机的和以前固定的两种），按名字挑（发现 39 的 A2、L3）
    #[test]
    fn atomic_write_failures_and_leftovers() {
        let dir = std::env::temp_dir().join(format!("privd-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("blocked")).unwrap();
        assert!(super::write_atomic(&dir.join("blocked"), b"x", 0o600).is_err());
        assert!(super::atomic_leftovers(&dir, None).is_empty(), "失败时临时文件要删掉");
        super::write_atomic(&dir.join("engine.json"), b"{}", 0o600).unwrap();
        assert!(super::atomic_leftovers(&dir, None).is_empty());
        for f in [".engine.json.0123456789abcdef.tmp", ".engine.next.json.tmp", ".clock.fedcba9876543210.tmp"] {
            std::fs::write(dir.join(f), b"").unwrap();
        }
        for f in ["engine.json.tmp", ".engine.json.xyz.tmp.bak", "..tmp"] {
            std::fs::write(dir.join(f), b"").unwrap();
        }
        let names = |v: Vec<std::path::PathBuf>| -> Vec<String> {
            v.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect()
        };
        assert_eq!(
            names(super::atomic_leftovers(&dir, None)),
            [".clock.fedcba9876543210.tmp", ".engine.json.0123456789abcdef.tmp", ".engine.next.json.tmp"]
        );
        assert_eq!(names(super::atomic_leftovers(&dir, Some("engine.json"))), [".engine.json.0123456789abcdef.tmp"]);
        assert_eq!(names(super::atomic_leftovers(&dir, Some("engine.next.json"))), [".engine.next.json.tmp"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
