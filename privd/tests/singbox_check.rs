//! 把随机模型生成的（sing-box 格式的）配置交给真正的引擎检查（`mask-tunnel check`，D95：本项目编的 sing-box）。
//!
//! 需要环境变量 SINGBOX 指向引擎（sim/bin/mask-tunnel），没有就跳过。
//! CI 和引擎升级流程（§14.1）里对每个新的上游版本都跑这一项。

mod common;

use privd::kwg::Caps;
use privd::singbox::{generate, Options};
use std::process::Command;

#[test]
fn sing_box_accepts_generated_configs() {
    let Ok(bin) = std::env::var("SINGBOX") else {
        eprintln!("未设置 SINGBOX，跳过");
        return;
    };
    let dir = std::env::temp_dir().join(format!("privd-check-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases: u64 = std::env::var("SINGBOX_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(400);
    // 生成的配置里见过的出站类型和 Shadowsocks 插件：确认每种协议都交给引擎检查过
    let mut seen = std::collections::BTreeSet::new();
    for seed in 0..cases {
        let m = common::model(seed);
        check_all(&bin, &dir, &format!("{seed}"), &m, &ALL, &mut seen);
        // 当前线路是单跳、群组只有一个 WireGuard 节点、没有分流规则：内核能建接口时网段走快速通道（D137）
        check_all(&bin, &dir, &format!("{seed}-fast"), &with_fast_path(&m), &ALL[2..], &mut seen);
    }
    std::fs::remove_dir_all(&dir).ok();
    // 每个节点约有 1/48 的机会抽到某一种第二批协议（AnyTLS 带 ECH 的再少一半），400 组足以覆盖全部类型
    if cases >= 400 {
        for t in [
            "shadowsocks",
            "vless",
            "trojan",
            "vmess",
            "hysteria2",
            "wireguard",
            "tuic",
            "anytls",
            "hysteria",
            "snell",
            "shadowtls",
            "plugin:obfs-local",
            "plugin:v2ray-plugin",
            "ech:anytls",
            "openvpn-client",
            "openconnect",
            "socks",
            "http",
            "ssh",
            "kernel-node",
            "fast-path",
        ] {
            assert!(seen.contains(t), "随机模型里没有生成 {t}：{seen:?}");
        }
    }
}

/// （ipv6，内核能建 WireGuard 接口）。内核能建时（D137），单跳、群组只有一个 WireGuard 节点的线路在内核里跑：
/// 引擎里是绑定接口的 direct 出站，网段走快速通道时 DNS 规则不一样（sing-box 1.14 拒绝 `strategy` 和
/// `query_type` 同在一份配置里）
const ALL: [(bool, bool); 4] = [(true, false), (false, false), (true, true), (false, true)];

fn check_all(
    bin: &str,
    dir: &std::path::Path,
    name: &str,
    m: &privd::model::Model,
    variants: &[(bool, bool)],
    seen: &mut std::collections::BTreeSet<String>,
) {
    for &(ipv6, kernel) in variants {
        let kernel = if kernel { Caps { wireguard: true, amneziawg: true } } else { Caps::default() };
        let opt = Options { clash_secret: "s".into(), ctl_password: "p".into(), ipv6, kernel, ..Options::default() };
        let cfg = generate(m, &opt).expect("合法模型");
        for o in
            cfg["outbounds"].as_array().into_iter().flatten().chain(cfg["endpoints"].as_array().into_iter().flatten())
        {
            seen.insert(o["type"].as_str().unwrap_or("").to_string());
            if let Some(p) = o["plugin"].as_str() {
                seen.insert(format!("plugin:{p}"));
            }
            if o["tls"].get("ech").is_some() {
                seen.insert(format!("ech:{}", o["type"].as_str().unwrap_or("")));
            }
            if o.get("bind_interface").is_some() {
                seen.insert("kernel-node".to_string());
            }
        }
        if cfg["dns"]["rules"].as_array().into_iter().flatten().any(|r| r["action"] == "predefined") {
            seen.insert("fast-path".to_string());
        }
        let path = dir.join(format!("{name}-{ipv6}-{}.json", kernel.wireguard));
        std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let out = Command::new(bin).args(["check", "-c"]).arg(&path).output().unwrap();
        assert!(
            out.status.success(),
            "引擎拒绝了 {name}（ipv6={ipv6}，kernel={kernel:?}）的配置：\n{}\n配置：{}",
            String::from_utf8_lossy(&out.stderr),
            path.display()
        );
    }
}

/// 加一条单跳的普通 WireGuard 线路（群组里只有它）并换到它，去掉分流规则
fn with_fast_path(m: &privd::model::Model) -> privd::model::Model {
    use privd::model::*;
    let mut m = m.clone();
    m.nodes.push(Node {
        id: "nfast".into(),
        name: "fast".into(),
        addresses: vec!["198.51.100.77".parse().unwrap()],
        host: None,
        port: 51820,
        protocol: Protocol::Wireguard {
            private_key: "YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=".into(),
            peer_public_key: "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=".into(),
            pre_shared_key: None,
            local_address: vec!["10.7.0.9/32".into()],
            mtu: None,
            awg: None,
        },
        operator: None,
        exit_ipv6: false,
        renamed: false,
    });
    m.groups.push(Group {
        id: "gfast".into(),
        name: "fast".into(),
        members: vec!["nfast".into()],
        policy: Policy::Failover,
        selected: None,
        exit_countries: Vec::new(),
    });
    m.chains.push(Chain { id: "cfast".into(), name: "fast".into(), hops: vec!["gfast".into()], exit: None });
    m.exit_mode = ExitMode { mode: Mode::Global, active: "cfast".into() };
    m.split_rules.clear();
    m
}
