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

/// 边界上的取值：privd 的检查放行的，引擎必须都接受（发现 93）。写错的 REALITY 公钥、short_id 和 TUIC 的 UUID
/// 会让引擎拒绝整份配置（short_id 太长时直接崩溃）
#[test]
fn sing_box_accepts_what_check_accepts() {
    use privd::model::{Protocol, Transport};
    let Ok(bin) = std::env::var("SINGBOX") else {
        eprintln!("未设置 SINGBOX，跳过");
        return;
    };
    let path = std::env::temp_dir().join(format!("privd-check-values-{}.json", std::process::id()));
    let mut wrong = Vec::new();
    let (mut accepted, mut rejected) = (0, 0);
    let mut try_one = |m: &privd::model::Model, what: String| {
        if privd::check::has_errors(&privd::check::check(m)) {
            rejected += 1;
            return;
        }
        accepted += 1;
        let opt = Options { clash_secret: "s".into(), ctl_password: "p".into(), ..Options::default() };
        let cfg = generate(m, &opt).expect("检查通过的模型");
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let out = Command::new(&bin).args(["check", "-c"]).arg(&path).output().unwrap();
        if !out.status.success() {
            let e = String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("").to_string();
            wrong.push(format!("{what}：{e}"));
        }
    };

    let reality = |p: &Protocol| matches!(p, Protocol::VlessReality { transport: Transport::Tcp, .. });
    let (m, i) = common::model_with(reality);
    let pk = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
    for (key, sid) in [
        (pk, ""),
        (pk, "01"),
        (pk, "0123456789ABCDEF"),
        (pk, "0"),
        (pk, "zz"),
        (pk, "0123456789abcdef01"),
        ("abc", "01"),
        (&format!("{pk}="), "01"),
        (&format!("{pk}AAAA"), "01"),
        (&pk.replace('-', "+"), "01"),
    ] {
        let mut m = m.clone();
        let Protocol::VlessReality { public_key, short_id, .. } = &mut m.nodes[i].protocol else { unreachable!() };
        (*public_key, *short_id) = (key.into(), sid.into());
        try_one(&m, format!("public_key={key} short_id={sid}"));
    }

    let (m, i) = common::model_with(|p| matches!(p, Protocol::Tuic { .. }));
    let id = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f";
    for u in [id.to_string(), id.replace('-', ""), id.to_uppercase(), "u".into(), "x".repeat(32), format!("{id}0")] {
        let mut m = m.clone();
        let Protocol::Tuic { uuid, .. } = &mut m.nodes[i].protocol else { unreachable!() };
        *uuid = u.clone();
        try_one(&m, format!("tuic uuid={u}"));
    }

    std::fs::remove_file(&path).ok();
    assert!(wrong.is_empty(), "privd 放行、引擎拒绝（{} 种）：\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!((accepted, rejected), (6, 10));
}
