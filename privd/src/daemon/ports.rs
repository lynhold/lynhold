//! 有线客户端口的隔离检测（DESIGN.md §7.3，D107）。
//!
//! 网段网桥里的物理口默认隔离：guard 的 `bridge guard_br client_ports` 和 `netdev guard_nd nd_client_ports`
//! 里没有它时，它上面的帧进不了、出不了网桥，网卡层按上联口处理它的出口。privd 启动时先清空这两个集合，
//! 再给 `--port-devs` 里的每个口起一个线程：
//!
//! - 口能用作客户端口（网线插着、挂在某个网段网桥 segN 下面、不是上联口）时，开一个 AF_PACKET 套接字旁听
//!   （抓包点在网桥和 netdev 的钩子之前，被 guard 丢掉的帧也看得到；路由器自己发出的帧不收），
//!   用一个随机的本地管理 MAC 发三次 DHCP DISCOVER（源地址 0.0.0.0，不带主机名、客户端标识和厂商类别，
//!   要求广播回复；网卡层的上联口模板本来就放行它），共旁听 `port_check` 这么久；
//! - 看到别的 DHCP 服务器、DHCPv6 服务器、默认路由器的路由通告或者 PPPoE 服务器的报文，保持隔离
//!   （视图里是 `held`，界面提示），过 `port_recheck` 再检测；都没看到才放开（写进两个集合）；
//! - 放开以后接着旁听：又看到这些，或者网线拔掉、口被拿出网桥、成了上联口，马上放回隔离。
//!
//! 这些只是让插错线的口尽快停下来并提示用户；挡住 ISP 的地址和路由通告的是 guard 的静态规则（§7.3），
//! 它们不依赖检测。

use super::{log, sys, Daemon};
use crate::guard;
use serde::Serialize;
use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 在口上看到的、说明它接着另一台路由器或光猫的报文
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    /// DHCP 服务端报文（UDP 源端口 67）
    DhcpServer,
    /// DHCPv6 服务端报文（UDP 源端口 547）
    Dhcpv6Server,
    /// 默认路由器的路由通告（路由器生存时间不为 0；Thread 边界路由器一类只通告路由的不算）
    RouterAdvert,
    /// PPPoE 服务器的应答（PADO、PADS）或者 PPPoE 会话的帧
    Pppoe,
}

impl Signal {
    fn label(self) -> &'static str {
        match self {
            Signal::DhcpServer => "DHCP 服务器",
            Signal::Dhcpv6Server => "DHCPv6 服务器",
            Signal::RouterAdvert => "路由通告",
            Signal::Pppoe => "拨号服务器",
        }
    }
}

/// 一个物理口现在的状态（视图里的 `ports`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// 没插网线、没起来，或者没挂在网段网桥下（不用的口）：隔离
    Idle,
    /// 上联口：不进网桥，网卡层按上联口处理
    Uplink,
    /// 正在检测：隔离
    Checking,
    /// 检测通过，放开了
    Open,
    /// 看到了另一台路由器或光猫：隔离，过一会儿重新检测
    Held,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortView {
    pub dev: String,
    pub state: PortState,
    /// `held` 时看到的是什么
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<Signal>,
}

/// 这一轮旁听的结果
#[derive(Debug, PartialEq, Eq)]
enum Heard {
    /// 一直没看到（检测窗口过完了）
    Quiet,
    Seen(Signal),
    /// 口不能再当客户端口用了：网线拔了、出了网桥、成了上联口
    Gone,
}

const ETH_P_ALL: u16 = 0x0003;
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
const PACKET_OUTGOING: u8 = 4;
/// 收报文时等多久就回头看一眼网线和网桥
const POLL: Duration = Duration::from_millis(200);

/// 以太网帧（从目的 MAC 开始）是不是说明这个口上接着另一台路由器或光猫
pub fn classify(f: &[u8]) -> Option<Signal> {
    let be16 = |i: usize| f.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let mut off = 12;
    let mut ty = be16(off)?;
    // 带 VLAN 标签的（内核没有把标签拿掉时）：跳过最多两层
    for _ in 0..2 {
        if ty == 0x8100 || ty == 0x88a8 {
            off += 4;
            ty = be16(off)?;
        }
    }
    let l3 = off + 2;
    match ty {
        0x0800 => {
            let ihl = (*f.get(l3)? & 0x0f) as usize * 4;
            // UDP，不是分片（分片里没有 UDP 头）
            if ihl < 20 || *f.get(l3 + 9)? != 17 || be16(l3 + 6)? & 0x1fff != 0 {
                return None;
            }
            (be16(l3 + ihl)? == 67).then_some(Signal::DhcpServer)
        }
        0x86dd => {
            let next = *f.get(l3 + 6)?;
            let l4 = l3 + 40;
            match next {
                17 => (be16(l4)? == 547).then_some(Signal::Dhcpv6Server),
                // ICMPv6 路由通告（134），路由器生存时间（第 6、7 字节）不为 0
                58 => (*f.get(l4)? == 134 && be16(l4 + 6)? != 0).then_some(Signal::RouterAdvert),
                _ => None,
            }
        }
        // PPPoE 发现阶段：服务器的应答 PADO（0x07）、PADS（0x65）。客户端的 PADI、PADR 不算（电脑自己在找）
        0x8863 => matches!(*f.get(l3 + 1)?, 0x07 | 0x65).then_some(Signal::Pppoe),
        // PPPoE 会话：有人经这个口拨上了号
        0x8864 => Some(Signal::Pppoe),
        _ => None,
    }
}

/// 隔离检测的 DHCP DISCOVER（整个以太网帧）：源 MAC 和 chaddr 是 `mac`，0.0.0.0:68 → 255.255.255.255:67，
/// 要求广播回复。选项只有报文类型和"要子网掩码、路由器"，不带主机名、客户端标识和厂商类别（§6.2）
pub fn dhcp_discover(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut bootp = vec![0u8; 236];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // 以太网
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // 广播回复
    bootp[28..34].copy_from_slice(&mac);
    bootp.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie
    bootp.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    bootp.extend_from_slice(&[55, 2, 1, 3]); // 子网掩码、路由器
    bootp.push(255);
    bootp.resize(300, 0); // BOOTP 报文至少 300 字节，短的有些服务器不理
    let udp_len = 8 + bootp.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&68u16.to_be_bytes());
    udp.extend_from_slice(&67u16.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // IPv4 上 UDP 校验和可以是 0
    udp.extend_from_slice(&bootp);
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255];
    ip[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    let sum = ip.chunks(2).fold(0u32, |s, w| s + u16::from_be_bytes([w[0], w[1]]) as u32);
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&mac);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&udp);
    f
}

/// 内核里先筛一遍（经典 BPF），只把可能是上面那几种的帧交上来：千兆的口上大流量时不用把每一帧都拷给 privd。
/// 用户空间的 `classify` 再细看。放行的是：IPv4 的 UDP 源端口 67（不含后续分片）、IPv6 的 UDP 源端口 547 和
/// ICMPv6 类型 134、PPPoE 的两种以太网类型
fn bpf_program() -> Vec<libc::sock_filter> {
    let i = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    const LDH: u16 = 0x28; // ldh [k]
    const LDB: u16 = 0x30; // ldb [k]
    const JEQ: u16 = 0x15;
    const JSET: u16 = 0x45;
    const LDXB_MSH: u16 = 0xb1; // ldxb 4*([k]&0xf)
    const LDH_IND: u16 = 0x48; // ldh [x+k]
    const RET: u16 = 0x06;
    vec![
        i(LDH, 0, 0, 12),       // 0  以太网类型
        i(JEQ, 3, 0, 0x0800),   // 1  → 5
        i(JEQ, 9, 0, 0x86dd),   // 2  → 12
        i(JEQ, 15, 0, 0x8863),  // 3  → 19 收下
        i(JEQ, 14, 15, 0x8864), // 4  → 19 收下，否则 20 丢掉
        i(LDB, 0, 0, 23),       // 5  IPv4 协议
        i(JEQ, 0, 13, 17),      // 6  UDP，否则 → 20
        i(LDH, 0, 0, 20),       // 7  分片标志和偏移
        i(JSET, 11, 0, 0x1fff), // 8  分片 → 20
        i(LDXB_MSH, 0, 0, 14),  // 9  X = IPv4 头长
        i(LDH_IND, 0, 0, 14),   // 10 UDP 源端口
        i(JEQ, 7, 8, 67),       // 11 → 19，否则 → 20
        i(LDB, 0, 0, 20),       // 12 IPv6 下一个头
        i(JEQ, 0, 2, 17),       // 13 UDP，否则 → 16
        i(LDH, 0, 0, 54),       // 14 UDP 源端口
        i(JEQ, 3, 4, 547),      // 15 → 19，否则 → 20
        i(JEQ, 0, 3, 58),       // 16 ICMPv6，否则 → 20
        i(LDB, 0, 0, 54),       // 17 ICMPv6 类型
        i(JEQ, 0, 1, 134),      // 18 → 19，否则 → 20
        i(RET, 0, 0, 0xffff),   // 19 收下
        i(RET, 0, 0, 0),        // 20 丢掉
    ]
}

/// 绑在一个口上、只收别人发来的帧的 AF_PACKET 套接字（带上面的 BPF），收的时候最多等 POLL
fn open_socket(dev: &str) -> sys::Result<(OwnedFd, i32)> {
    let ifindex: i32 = std::fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
        .map_err(|e| format!("{dev}: {e}"))?
        .trim()
        .parse()
        .map_err(|_| format!("{dev}: ifindex"))?;
    let err = |what: &str| format!("{dev} {what}: {}", std::io::Error::last_os_error());
    unsafe {
        let raw = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, ETH_P_ALL.to_be() as i32);
        if raw < 0 {
            return Err(err("socket"));
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let prog = bpf_program();
        let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut libc::sock_filter };
        let setopt = |level: libc::c_int, name: libc::c_int, val: *const libc::c_void, len: usize| {
            libc::setsockopt(fd.as_raw_fd(), level, name, val, len as libc::socklen_t)
        };
        if setopt(
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fprog as *const libc::sock_fprog as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>(),
        ) != 0
        {
            return Err(err("SO_ATTACH_FILTER"));
        }
        let one: libc::c_int = 1;
        // 内核 4.20 起有；没有时下面按 sll_pkttype 照样把自己发的帧挑掉
        setopt(libc::SOL_PACKET, PACKET_IGNORE_OUTGOING, &one as *const libc::c_int as *const libc::c_void, 4);
        let tv = libc::timeval { tv_sec: 0, tv_usec: POLL.as_micros() as _ };
        setopt(
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>(),
        );
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ETH_P_ALL.to_be();
        sll.sll_ifindex = ifindex;
        if libc::bind(
            fd.as_raw_fd(),
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        ) != 0
        {
            return Err(err("bind"));
        }
        // 绑之前、装上 BPF 之前进来的帧可能没筛过：丢掉
        let mut buf = [0u8; 64];
        while libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), libc::MSG_DONTWAIT) > 0 {}
        Ok((fd, ifindex))
    }
}

/// 收一帧（最多等 POLL）：别人发来的、带了内容的才返回
fn recv_frame(fd: &OwnedFd, buf: &mut [u8]) -> Option<usize> {
    unsafe {
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = libc::recvfrom(
            fd.as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
            &mut len,
        );
        (n > 0 && sll.sll_pkttype != PACKET_OUTGOING).then_some(n as usize)
    }
}

fn send_frame(fd: &OwnedFd, ifindex: i32, frame: &[u8]) -> sys::Result<()> {
    unsafe {
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_ifindex = ifindex;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);
        let n = libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
        if n < 0 {
            return Err(format!("sendto: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn random_mac() -> [u8; 6] {
    let mut b = [0u8; 6];
    crate::rand_bytes(&mut b);
    b[0] = (b[0] & 0xfc) | 0x02;
    b
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    crate::rand_bytes(&mut b);
    u32::from_ne_bytes(b)
}

/// 网线插着（carrier 是 1；口没起来时读不出来，也算没插）
fn carrier(dev: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/carrier")).is_ok_and(|s| s.trim() == "1")
}

/// 网线断开过几次（内核 4.16 起有）。轮询之间拔了又插上（很快地换了一根线）时 carrier 还是 1，靠它认出来；
/// 读不出来时是 None，退回只看 carrier
fn carrier_downs(dev: &str) -> Option<u64> {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/carrier_down_count")).ok()?.trim().parse().ok()
}

/// 挂在哪个网桥下（/sys/class/net/<口>/master 指向它）
fn master(dev: &str) -> Option<String> {
    let link = std::fs::read_link(format!("/sys/class/net/{dev}/master")).ok()?;
    Some(link.file_name()?.to_string_lossy().into_owned())
}

/// 接在交换芯片上的口（Flint 2 的 lan1–lan5，D153、§4.5）有没有设成网桥的 isolated。`sys` 是 /sys/class/net。
/// 芯片默认在同一个网桥的口之间直接转发，帧不到 CPU，guard 看不到；两个口都是 isolated 时芯片只让它们通 CPU。
/// `declared`：平台写明它在交换芯片上（--switch-ports），这时不看内核怎么说；平台没写的，内核给出 phys_switch_id 的也算。
/// None：不在交换芯片上（普通网卡读 phys_switch_id 出错）
fn switch_isolated(sys: &Path, dev: &str, declared: bool) -> Option<bool> {
    let id = std::fs::read_to_string(sys.join(dev).join("phys_switch_id")).unwrap_or_default();
    if !declared && id.trim().is_empty() {
        return None;
    }
    Some(std::fs::read_to_string(sys.join(dev).join("brport/isolated")).is_ok_and(|v| v.trim() == "1"))
}

/// 保证接在交换芯片上的口是 isolated（netifd 在口进网桥时已经设过，这里核对、补上）。
/// Ok(true)：补上了；Ok(false)：不用补
fn ensure_switch_isolated(sys: &Path, dev: &str, declared: bool) -> Result<bool, String> {
    if switch_isolated(sys, dev, declared) != Some(false) {
        return Ok(false);
    }
    std::fs::write(sys.join(dev).join("brport/isolated"), "1").map_err(|e| e.to_string())?;
    match switch_isolated(sys, dev, declared) {
        Some(true) => Ok(true),
        _ => Err("写了以后读回来还不是 1".into()),
    }
}

/// 是网段网桥：seg 加数字
fn is_segment_bridge(name: &str) -> bool {
    name.strip_prefix("seg").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

impl Daemon {
    /// 放开的有线客户端口
    pub(super) fn ports_open(&self) -> BTreeSet<String> {
        let p = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        p.iter().filter(|(_, v)| v.state == PortState::Open).map(|(d, _)| d.clone()).collect()
    }

    pub(super) fn ports_view(&self) -> Vec<PortView> {
        let p = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        p.values().cloned().collect()
    }

    /// 改一个口的状态；放开的口变了就马上改两个集合。和审计一样在 set_apply 下做（锁序：set_apply → ports）
    fn port_set(&self, dev: &str, state: PortState, signal: Option<Signal>) {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let (before, after) = {
            let mut p = self.ports.lock().unwrap_or_else(|e| e.into_inner());
            let before: BTreeSet<String> =
                p.iter().filter(|(_, v)| v.state == PortState::Open).map(|(d, _)| d.clone()).collect();
            p.insert(dev.to_string(), PortView { dev: dev.to_string(), state, signal });
            let after: BTreeSet<String> =
                p.iter().filter(|(_, v)| v.state == PortState::Open).map(|(d, _)| d.clone()).collect();
            (before, after)
        };
        if before != after && self.loaded.bridge {
            if let Err(e) = sys::nft(&guard::ports_nft(&after)) {
                // 放开失败只是这个口还隔离着；收回失败时审计下一轮再写
                log(format!("改不了放开的有线口（{dev}）：{e}"));
            }
        }
    }

    /// 启动时：所有物理口先隔离（清空两个集合），再给每个口起一个检测线程
    pub(super) fn ports_start(self: &Arc<Self>) {
        if !self.loaded.bridge {
            if !self.cfg.port_devs.is_empty() {
                log("加载的 guard 没有二层表（bridge guard_br）：有线客户端口不做隔离检测");
            }
            return;
        }
        {
            let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
            let mut p = self.ports.lock().unwrap_or_else(|e| e.into_inner());
            for d in &self.cfg.port_devs {
                p.insert(d.clone(), PortView { dev: d.clone(), state: PortState::Idle, signal: None });
            }
            if let Err(e) = sys::nft(&guard::ports_nft(&BTreeSet::new())) {
                log(format!("清空放开的有线口失败：{e}"));
            }
        }
        for dev in self.cfg.port_devs.clone() {
            let me = self.clone();
            std::thread::Builder::new().name(format!("port-{dev}")).spawn(move || me.port_loop(&dev)).unwrap();
        }
    }

    /// 这个口现在能不能当客户端口：不是上联口、网线插着、挂在网段网桥下
    fn port_usable(&self, dev: &str) -> Result<(), PortState> {
        if self.uplink_devs(false).iter().any(|u| u == dev) {
            return Err(PortState::Uplink);
        }
        if !carrier(dev) || !master(dev).is_some_and(|m| is_segment_bridge(&m)) {
            return Err(PortState::Idle);
        }
        // 交换芯片上的口（D153）：芯片自己转发的帧不经过 guard，只隔离在两个集合外面没有用。设不上就把口关掉
        let declared = self.cfg.switch_ports.iter().any(|d| d == dev);
        match ensure_switch_isolated(Path::new("/sys/class/net"), dev, declared) {
            Ok(false) => {}
            Ok(true) => log(format!("有线口 {dev} 在交换芯片上，原来没有设成互相隔离，已经补上")),
            Err(e) => {
                // 读写之间口被拿出了网桥：不是设不上，下一轮再看
                if !master(dev).is_some_and(|m| is_segment_bridge(&m)) {
                    return Err(PortState::Idle);
                }
                let down = sys::run("ip", &["link", "set", "dev", dev, "down"]);
                log(format!("有线口 {dev} 在交换芯片上，设不成互相隔离（{e}），关掉这个口：{}", if down.is_ok() { "已关" } else { "没关成" }));
                return Err(PortState::Idle);
            }
        }
        Ok(())
    }

    /// 旁听到 `until`（None：一直听）。`probe` 给了时在开头、四分之一、一半时各发一次 DHCP 探测。
    /// `downs`：开始检测时网线断开过的次数，变了就是拔插过
    fn port_listen(
        &self,
        dev: &str,
        fd: &OwnedFd,
        ifindex: i32,
        until: Option<Instant>,
        probe: Option<[u8; 6]>,
        downs: Option<u64>,
    ) -> Heard {
        let start = Instant::now();
        let mut probes: Vec<Instant> = match (probe, until) {
            (Some(_), Some(end)) => {
                let w = end.saturating_duration_since(start);
                vec![start, start + w / 4, start + w / 2]
            }
            _ => vec![],
        };
        let mut buf = vec![0u8; 2048];
        loop {
            if self.port_usable(dev).is_err() || carrier_downs(dev) != downs {
                return Heard::Gone;
            }
            if let (Some(mac), Some(&t)) = (probe, probes.first()) {
                if Instant::now() >= t {
                    probes.remove(0);
                    if let Err(e) = send_frame(fd, ifindex, &dhcp_discover(mac, random_u32())) {
                        log(format!("有线口 {dev} 发不出 DHCP 探测：{e}"));
                    }
                }
            }
            if let Some(n) = recv_frame(fd, &mut buf) {
                // 自己的探测（关不掉回环的旧内核上）不算
                if probe.is_some_and(|m| buf.get(6..12) == Some(&m[..])) {
                    continue;
                }
                if let Some(s) = classify(&buf[..n]) {
                    return Heard::Seen(s);
                }
            }
            if until.is_some_and(|u| Instant::now() >= u) {
                return Heard::Quiet;
            }
        }
    }

    /// 一个口的检测线程
    fn port_loop(&self, dev: &str) {
        // 探测用的 MAC：每次启动随机一个，这次运行里不变（反复检测时不在对方的 DHCP 服务器上占一堆地址）
        let mac = random_mac();
        loop {
            if let Err(state) = self.port_usable(dev) {
                self.port_set(dev, state, None);
                std::thread::sleep(POLL);
                continue;
            }
            let (fd, ifindex) = match open_socket(dev) {
                Ok(s) => s,
                Err(e) => {
                    // 一直隔离着；过一会儿再试
                    log(format!("有线口 {dev} 开不了旁听用的套接字，保持隔离：{e}"));
                    self.port_set(dev, PortState::Checking, None);
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                }
            };
            self.port_set(dev, PortState::Checking, None);
            let downs = carrier_downs(dev);
            let until = Some(Instant::now() + self.cfg.port_check);
            let heard = match self.port_listen(dev, &fd, ifindex, until, Some(mac), downs) {
                Heard::Quiet => {
                    log(format!("有线口 {dev} 检测通过，放开"));
                    self.port_set(dev, PortState::Open, None);
                    self.port_listen(dev, &fd, ifindex, None, None, downs)
                }
                h => h,
            };
            match heard {
                Heard::Seen(s) => {
                    log(format!("有线口 {dev} 接着另一台路由器或光猫（看到了{}），隔离", s.label()));
                    self.port_set(dev, PortState::Held, Some(s));
                    drop(fd);
                    // 过一会儿重新检测；其间网线拔插过、口不能用了就马上回到开头
                    let until = Instant::now() + self.cfg.port_recheck;
                    while Instant::now() < until && self.port_usable(dev).is_ok() && carrier_downs(dev) == downs {
                        std::thread::sleep(POLL);
                    }
                }
                Heard::Gone => {
                    let was = self.ports.lock().unwrap_or_else(|e| e.into_inner()).get(dev).map(|v| v.state);
                    if was == Some(PortState::Open) {
                        log(format!("有线口 {dev} 断开了（网线拔掉、出了网桥或者成了上联口），隔离"));
                    }
                    let state = self.port_usable(dev).err().unwrap_or(PortState::Idle);
                    self.port_set(dev, state, None);
                }
                Heard::Quiet => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&ty.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn ipv4_udp(sport: u16, dport: u16, frag: u16) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 48, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 1, 255, 255, 255, 255];
        ip[6..8].copy_from_slice(&frag.to_be_bytes());
        ip.extend_from_slice(&sport.to_be_bytes());
        ip.extend_from_slice(&dport.to_be_bytes());
        ip.extend_from_slice(&[0, 28, 0, 0]);
        ip.extend_from_slice(&[0; 20]);
        ip
    }

    fn ipv6(next: u8, l4: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x60, 0, 0, 0, 0, l4.len() as u8, next, 255];
        ip.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip.extend_from_slice(&[0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip.extend_from_slice(l4);
        ip
    }

    #[test]
    fn classifies_router_signals() {
        assert_eq!(classify(&eth(0x0800, &ipv4_udp(67, 68, 0))), Some(Signal::DhcpServer));
        // 中继到中继（67 → 67）也是服务器一侧
        assert_eq!(classify(&eth(0x0800, &ipv4_udp(67, 67, 0))), Some(Signal::DhcpServer));
        // 客户端的请求、别的 UDP、分片都不算
        assert_eq!(classify(&eth(0x0800, &ipv4_udp(68, 67, 0))), None);
        assert_eq!(classify(&eth(0x0800, &ipv4_udp(5353, 5353, 0))), None);
        assert_eq!(classify(&eth(0x0800, &ipv4_udp(67, 68, 0x0010))), None);
        // 带 VLAN 标签的照样认得
        let mut tagged = vec![0, 10];
        tagged.extend_from_slice(&0x0800u16.to_be_bytes());
        tagged.extend_from_slice(&ipv4_udp(67, 68, 0));
        assert_eq!(classify(&eth(0x8100, &tagged)), Some(Signal::DhcpServer));
        // DHCPv6 服务端；客户端（546 → 547）不算
        assert_eq!(classify(&eth(0x86dd, &ipv6(17, &[2, 35, 2, 34, 0, 8, 0, 0]))), Some(Signal::Dhcpv6Server));
        assert_eq!(classify(&eth(0x86dd, &ipv6(17, &[2, 34, 2, 35, 0, 8, 0, 0]))), None);
        // 路由通告：生存时间 1800 秒的算，0 的（只通告路由，例如 Thread 边界路由器）不算；路由请求不算
        let ra = |life: u16| {
            let mut v = vec![134, 0, 0, 0, 64, 0];
            v.extend_from_slice(&life.to_be_bytes());
            v.extend_from_slice(&[0; 8]);
            v
        };
        assert_eq!(classify(&eth(0x86dd, &ipv6(58, &ra(1800)))), Some(Signal::RouterAdvert));
        assert_eq!(classify(&eth(0x86dd, &ipv6(58, &ra(0)))), None);
        assert_eq!(classify(&eth(0x86dd, &ipv6(58, &[133, 0, 0, 0, 0, 0, 0, 0]))), None);
        // PPPoE：服务器的 PADO、PADS 和会话帧算；客户端的 PADI 不算
        assert_eq!(classify(&eth(0x8863, &[0x11, 0x07, 0, 0, 0, 0])), Some(Signal::Pppoe));
        assert_eq!(classify(&eth(0x8863, &[0x11, 0x65, 0, 1, 0, 0])), Some(Signal::Pppoe));
        assert_eq!(classify(&eth(0x8863, &[0x11, 0x09, 0, 0, 0, 0])), None);
        assert_eq!(classify(&eth(0x8864, &[0x11, 0, 0, 1, 0, 2, 0xc0, 0x21])), Some(Signal::Pppoe));
        // ARP、截断的帧
        assert_eq!(classify(&eth(0x0806, &[0; 28])), None);
        assert_eq!(classify(&[0; 10]), None);
        assert_eq!(classify(&eth(0x0800, &[0x45, 0])), None);
    }

    #[test]
    fn discover_probe_is_minimal_and_well_formed() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let f = dhcp_discover(mac, 0xdeadbeef);
        assert_eq!(&f[0..6], &[0xff; 6]);
        assert_eq!(&f[6..12], &mac);
        assert_eq!(&f[12..14], &[0x08, 0x00]);
        let ip = &f[14..34];
        // 头校验和：整个头按 16 位相加（进位折回来）是 0xffff
        let sum = ip.chunks(2).fold(0u32, |s, w| s + u16::from_be_bytes([w[0], w[1]]) as u32);
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
        assert_eq!(&ip[12..16], &[0, 0, 0, 0]);
        assert_eq!(&ip[16..20], &[255, 255, 255, 255]);
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]) as usize, f.len() - 14);
        let udp = &f[34..42];
        assert_eq!(&udp[0..4], &[0, 68, 0, 67]);
        let bootp = &f[42..];
        assert_eq!(bootp.len(), 300);
        assert_eq!(&bootp[4..8], &0xdeadbeefu32.to_be_bytes());
        assert_eq!(&bootp[10..12], &[0x80, 0]);
        assert_eq!(&bootp[28..34], &mac);
        let opts = &bootp[240..];
        assert_eq!(&opts[..8], &[53, 1, 1, 55, 2, 1, 3, 255]);
        // 不带主机名（12）、客户端标识（61）、厂商类别（60）
        assert!(opts[8..].iter().all(|b| *b == 0));
        // 我们自己的探测不会被当成服务器
        assert_eq!(classify(&f), None);
    }

    /// 经典 BPF 的小解释器（只认 bpf_program 用到的几条指令）：在用户空间跑一遍内核里的筛选
    fn bpf_run(p: &[libc::sock_filter], f: &[u8]) -> u32 {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        let ld = |off: usize, n: usize| f.get(off..off + n).map(|b| b.iter().fold(0u32, |v, &c| (v << 8) | c as u32));
        loop {
            let i = &p[pc];
            pc += 1;
            match i.code {
                0x28 => match ld(i.k as usize, 2) {
                    Some(v) => a = v,
                    None => return 0,
                },
                0x30 => match ld(i.k as usize, 1) {
                    Some(v) => a = v,
                    None => return 0,
                },
                0x48 => match ld(x as usize + i.k as usize, 2) {
                    Some(v) => a = v,
                    None => return 0,
                },
                0xb1 => match ld(i.k as usize, 1) {
                    Some(v) => x = 4 * (v & 0xf),
                    None => return 0,
                },
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x45 => pc += if a & i.k != 0 { i.jt } else { i.jf } as usize,
                0x06 => return i.k,
                c => panic!("没实现的指令 {c:#x}"),
            }
        }
    }

    /// 内核里的筛选不能漏掉 classify 认得的帧；明显无关的帧不交上来
    #[test]
    fn bpf_passes_everything_classify_needs() {
        let p = bpf_program();
        let ra = {
            let mut v = vec![134, 0, 0, 0, 64, 0, 7, 8];
            v.extend_from_slice(&[0; 8]);
            v
        };
        let mut opts_ip = ipv4_udp(67, 68, 0);
        opts_ip[0] = 0x46; // 带 4 字节选项的 IPv4 头
        opts_ip.splice(20..20, [1, 1, 1, 0]);
        for f in [
            eth(0x0800, &ipv4_udp(67, 68, 0)),
            eth(0x0800, &opts_ip),
            eth(0x86dd, &ipv6(17, &[2, 35, 2, 34, 0, 8, 0, 0])),
            eth(0x86dd, &ipv6(58, &ra)),
            eth(0x8863, &[0x11, 0x07, 0, 0, 0, 0]),
            eth(0x8864, &[0x11, 0, 0, 1, 0, 2, 0xc0, 0x21]),
        ] {
            assert!(classify(&f).is_some(), "{f:?}");
            assert_ne!(bpf_run(&p, &f), 0, "{f:?}");
        }
        for f in [
            eth(0x0800, &ipv4_udp(68, 67, 0)),
            eth(0x0800, &ipv4_udp(443, 50000, 0)),
            eth(0x0800, &ipv4_udp(67, 68, 0x2001)),
            eth(0x86dd, &ipv6(6, &[0; 20])),
            eth(0x86dd, &ipv6(58, &[135, 0, 0, 0, 0, 0, 0, 0])),
            eth(0x0806, &[0; 28]),
            vec![0; 8],
        ] {
            assert_eq!(bpf_run(&p, &f), 0, "{f:?}");
        }
        // 我们自己的探测（客户端报文）也筛掉
        assert_eq!(bpf_run(&p, &dhcp_discover([2, 0, 0, 0, 0, 9], 1)), 0);
    }

    #[test]
    fn bpf_jumps_land_inside_the_program() {
        let p = bpf_program();
        for (pc, ins) in p.iter().enumerate() {
            if ins.code & 0x07 == 0x05 {
                assert!(pc + 1 + (ins.jt as usize) < p.len() && pc + 1 + (ins.jf as usize) < p.len(), "{pc}");
            }
        }
        assert_eq!(p.last().map(|i| (i.code, i.k)), Some((0x06, 0)));
    }

    #[test]
    fn switch_ports_are_kept_isolated() {
        let sys = std::env::temp_dir().join(format!("privd-switch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sys);
        let port = |name: &str, id: Option<&str>, isolated: Option<&str>| {
            std::fs::create_dir_all(sys.join(name).join("brport")).unwrap();
            if let Some(id) = id {
                std::fs::write(sys.join(name).join("phys_switch_id"), id).unwrap();
            }
            if let Some(v) = isolated {
                std::fs::write(sys.join(name).join("brport/isolated"), v).unwrap();
            }
        };
        // 普通网卡：没有 phys_switch_id（真的内核上是读出错），或者是空的。不碰它
        port("eth0", None, Some("0\n"));
        port("eth2", Some("\n"), Some("0\n"));
        for dev in ["eth0", "eth2"] {
            assert_eq!(switch_isolated(&sys, dev, false), None);
            assert_eq!(ensure_switch_isolated(&sys, dev, false), Ok(false));
            assert_eq!(std::fs::read_to_string(sys.join(dev).join("brport/isolated")).unwrap(), "0\n");
        }
        // 交换芯片上的口：已经隔离的不动，没隔离的补上
        port("lan1", Some("00000000\n"), Some("1\n"));
        assert_eq!(switch_isolated(&sys, "lan1", false), Some(true));
        assert_eq!(ensure_switch_isolated(&sys, "lan1", false), Ok(false));
        port("lan2", Some("00000000\n"), Some("0\n"));
        assert_eq!(ensure_switch_isolated(&sys, "lan2", false), Ok(true));
        assert_eq!(switch_isolated(&sys, "lan2", false), Some(true));
        // 平台写明在交换芯片上的：内核没有给出 phys_switch_id 也要隔离
        port("lan4", None, Some("0\n"));
        assert_eq!(switch_isolated(&sys, "lan4", true), Some(false));
        assert_eq!(ensure_switch_isolated(&sys, "lan4", true), Ok(true));
        assert_eq!(switch_isolated(&sys, "lan4", true), Some(true));
        // 补不上（内核没有这一项、写不进去）：报错，由调用的人关掉这个口
        std::fs::create_dir_all(sys.join("lan3")).unwrap();
        std::fs::write(sys.join("lan3/phys_switch_id"), "00000000\n").unwrap();
        assert_eq!(switch_isolated(&sys, "lan3", false), Some(false));
        assert!(ensure_switch_isolated(&sys, "lan3", false).is_err());
        assert!(ensure_switch_isolated(&sys, "lan5", true).is_err());
        std::fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn segment_bridges() {
        assert!(is_segment_bridge("seg1") && is_segment_bridge("seg12"));
        assert!(!is_segment_bridge("seg") && !is_segment_bridge("br-lan") && !is_segment_bridge("seg1x"));
    }
}
