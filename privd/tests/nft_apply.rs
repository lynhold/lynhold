//! 把随机模型生成的集合脚本真正加载进 nft（在一个临时网络命名空间里，先加载 guard/guard.nft），最后把整个
//! 规则集列出来（nftables 有过列不出来的写法，docs/sim-findings.md 发现 16），核对几条关键的规则还在。
//!
//! 需要 root、iproute2 和 nftables；设置 PRIVD_NFT_TEST=1 才运行。默认用运行机上的 nft（Ubuntu 24.04 是
//! 1.0.9）；PRIVD_NFT_ROOT 指向 OpenWrt 的根文件系统（Image Builder 的 build_dir/target-*/root-*）时，
//! chroot 进去用镜像里的那一版（25.12 是 1.1.6），两个版本都要测。

mod common;

use privd::guard;
use privd::singbox::Family;
use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: Option<&str>) -> std::process::Output {
    let mut c = Command::new(args[0]);
    c.args(&args[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn nft_accepts_generated_set_scripts() {
    if std::env::var("PRIVD_NFT_TEST").as_deref() != Ok("1") {
        eprintln!("未设置 PRIVD_NFT_TEST=1，跳过");
        return;
    }
    let ns = format!("privd-nft-{}", std::process::id());
    let src_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../guard");
    // 用 OpenWrt 里的 nft 时，guard 的文件要复制到它的根文件系统里，路径从 chroot 里面看
    let root = std::env::var("PRIVD_NFT_ROOT").ok().filter(|r| !r.is_empty());
    let guard_dir = match &root {
        None => src_dir.to_string(),
        Some(r) => {
            let inside = format!("/tmp/privd-nft-{}", std::process::id());
            let dir = format!("{r}{inside}");
            std::fs::create_dir_all(&dir).unwrap();
            for f in ["guard.nft", "platform.nft", "uids.nft"] {
                std::fs::copy(format!("{src_dir}/{f}"), format!("{dir}/{f}")).unwrap();
            }
            inside
        }
    };
    assert!(run(&["ip", "netns", "add", &ns], None).status.success());
    // 上联口（platform.nft 里是 eth0）真的存在，网卡层的链挂在它上面，和设备上一样
    assert!(run(&["ip", "-n", &ns, "link", "add", "eth0", "type", "veth", "peer", "name", "peer0"], None)
        .status
        .success());
    let nft = |args: &[&str], stdin: Option<&str>| {
        let mut full = vec!["ip", "netns", "exec", &ns];
        match &root {
            None => full.push("nft"),
            Some(r) => full.extend_from_slice(&["chroot", r, "/usr/sbin/nft"]),
        }
        full.extend_from_slice(args);
        run(&full, stdin)
    };
    let version = nft(&["--version"], None);
    eprintln!("{}", String::from_utf8_lossy(&version.stdout).trim());
    let load = nft(&["-I", &guard_dir, "-f", &format!("{guard_dir}/guard.nft")], None);
    assert!(load.status.success(), "guard.nft 加载失败：{}", String::from_utf8_lossy(&load.stderr));
    let mut prev: Option<privd::Model> = None;
    for seed in 0..300u64 {
        let m = common::model(seed);
        // 内核里的 WireGuard（D137）：一半的种子按有 wireguard 模块算
        let caps = privd::kwg::Caps { wireguard: seed % 2 == 1, amneziawg: seed % 2 == 1 };
        let mut sets = guard::desired(&m, Family::V4, caps);
        if let Some(p) = &prev {
            sets = sets.union(&guard::desired(p, Family::V4, caps));
            // 切换过渡期的并集也要能加载
        }
        // 首次配置的引导解析（D76）：boot_entry 和网卡层的并集（和白名单重叠也要能加载），拨号时 PPPoE 的白名单
        if seed % 3 == 0 {
            let mut add =
                |a: [u8; 4], l4, p| sets.boot_entry.insert(guard::Entry { addr: a.into(), l4, ports: (p, p) });
            add([9, 9, 9, 9], guard::L4::Tcp, 443);
            add([192, 168, 1, 1], guard::L4::Udp, 53);
            if let Some(e) = sets.sb_entry.iter().next().copied() {
                sets.boot_entry.insert(e);
            }
        }
        if seed % 5 == 0 {
            sets.pppoe_devs.insert("eth0".into());
        }
        // 内核节点的对端、接口和快速通道的网段（模型里不一定有符合条件的节点，这里直接放几个）
        if seed % 4 == 1 {
            let e = |a: &str, p| guard::Entry { addr: a.parse().unwrap(), l4: guard::L4::Udp, ports: (p, p) };
            sets.wg_entry.insert(e("203.0.113.7", 51820));
            sets.wg_entry.insert(e("2001:db8:7::7", 51820));
            if let Some(e) = sets.sb_entry.iter().next().copied() {
                sets.wg_entry.insert(e);
            }
            sets.wg_ifaces.insert(privd::kwg::iface_name(0));
            sets.wg_ifaces.insert(privd::kwg::iface_name(7));
            sets.fast_marks.insert("seg1".into(), privd::kwg::fast_mark(0));
            sets.fast_marks.insert("seg2".into(), privd::kwg::fast_mark(7));
        }
        let mut script = guard::to_nft(&sets);
        // 网卡层的源地址集合（发现 26，privd 单独维护）：没有、一个、几个地址，拨号时还有 ppp 网卡的地址
        let mut src = guard::UplinkSrc::default();
        for i in 0..(seed % 4) as u8 {
            src.ip.insert(([192, 168, 1, 50 + i].into(), format!("eth{i}")));
        }
        if seed % 5 == 0 {
            src.pppoe.insert(([100, 64, 1, (seed % 200) as u8 + 1].into(), "eth0".into()));
        }
        // 只给 IPv6 的上联（D115）：白名单、引导解析、检测的 IPv6 一份，打开了 IPv6 的口，链路本地和全局的源地址
        if seed % 2 == 0 {
            let e6 = |a: &str, l4, ports| guard::Entry { addr: a.parse().unwrap(), l4, ports };
            sets.sb_entry.insert(e6("2001:db8:6::10", guard::L4::Tcp, (8388, 8388)));
            sets.sb_entry.insert(e6("2001:db8:6::10", guard::L4::Udp, (20000, 30000)));
            sets.sb_entry.insert(e6("2001:db8:64::c633:640a", guard::L4::Udp, (25000, 25000)));
            sets.boot_entry.insert(e6("2001:db8:64::909:909", guard::L4::Tcp, (443, 443)));
            sets.portal_probe.insert(e6("2001:db8:6::53", guard::L4::Udp, (53, 53)));
            sets.portal_probe_secs = 9;
            sets.uplink6_ifaces.insert("eth0".into());
            src.ip6.insert(("fe80::1".parse().unwrap(), "eth0".into()));
            src.ip6.insert((format!("2001:db8:6::{:x}", seed + 1).parse().unwrap(), "eth0".into()));
            script = guard::to_nft(&sets);
        }
        script += &guard::src_nft(&src, true);
        let out = nft(&["-f", "-"], Some(&script));
        assert!(
            out.status.success(),
            "种子 {seed} 的集合脚本被 nft 拒绝：{}\n{script}",
            String::from_utf8_lossy(&out.stderr)
        );
        prev = Some(m);
    }
    // 整个规则集要列得出来，关键的几条规则（发现 26 的源地址检查）列出来的写法和期望一致
    let list = nft(&["list", "ruleset"], None);
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(list.status.success(), "列不出规则集：{}", String::from_utf8_lossy(&list.stderr));
    for want in [
        "oifname @uplink_ifaces meta skuid 0 ip saddr 0.0.0.0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
        "oifname @uplink_ifaces fib saddr . oif type != local drop",
        "oifname @mgmt_ifaces oifname != @uplink_ifaces meta skuid 1007 tcp sport @mgmt_ports accept",
        "meta skuid 1007 drop",
        "arp saddr ip 0.0.0.0 accept",
        "arp saddr ip . oifname @nd_src accept",
        "ip saddr . oifname != @nd_src drop",
        "@ll,272,32 . oifname @nd_pppoe_src",
        "type ipv4_addr . ifname",
        "typeof @ll,272,32 . oifname",
        // 内核里的 WireGuard 和快速通道（D137）
        "iifname @fast_ifaces @ll,48,48 != @line_macs meta mark set iifname map @fast_marks",
        "ct status snat ct mark != 0x00004d57 meta l4proto tcp reject with tcp reset",
        "iifname @fast_ifaces oifname @wg_ifaces counter name \"fast_up\"",
        "iifname @fast_ifaces oifname @wg_ifaces ct mark set 0x00004d57 accept",
        "oifname @uplink6_ifaces meta mark @wg_marks ip6 daddr . meta l4proto . th dport @wg_entry6 accept",
        "oifname @wg_ifaces meta skuid 1001 accept",
        "oifname @wg_ifaces masquerade",
        // 内核替引擎的连接发的 RST（D144）
        "ct direction original ct state established ip daddr",
        "ct direction original ct state established ip6 daddr",
        // 给设备指定的线路（D148）：单独判断、换源地址、换过以后逐包核对
        "iifname @client_ifaces @ll,48,48 @line_macs jump device_line",
        "fib daddr type unicast ct zone set @ll,48,48 map @line_zones",
        "iifname \"tun-out\" ct zone set ip daddr map @line_back",
        "iifname \"tun-out\" ct zone set ip6 daddr map @line_back6",
        "oifname \"tun-out\" snat ip to @ll,48,48 map @line_src",
        "oifname \"tun-out\" snat ip6 to @ll,48,48 map @line_src6",
        "@ll,48,48 @line_macs @ll,48,48 . ip saddr @line_pairs accept",
        "@ll,48,48 @line_macs @ll,48,48 . ip6 saddr @line_pairs6 accept",
        "@ll,48,48 @line_macs drop",
        "ip saddr 172.19.1.0/24 drop",
        "ip6 saddr fdfe:dcba:9876:1::/64 drop",
    ] {
        assert!(text.contains(want), "规则集里没有「{want}」：\n{text}");
    }
    run(&["ip", "netns", "del", &ns], None);
    if let Some(r) = &root {
        let _ = std::fs::remove_dir_all(format!("{r}{guard_dir}"));
    }
}
