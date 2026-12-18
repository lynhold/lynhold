//! 把随机模型生成的给 Xray 的配置交给真正的 Xray 检查（`xray run -test`，D124）。
//!
//! 需要环境变量 XRAY 指向 Xray（sim/bin/xray），没有就跳过。CI 和 Xray 升级时都跑这一项。

mod common;

use privd::singbox::{generate_with_xray, Options};
use std::process::Command;

#[test]
fn xray_accepts_generated_configs() {
    let Ok(bin) = std::env::var("XRAY") else {
        eprintln!("未设置 XRAY，跳过");
        return;
    };
    let dir = std::env::temp_dir().join(format!("privd-xray-check-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases: u64 = std::env::var("XRAY_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    // 见过的传输和安全层：确认每一种都交给 Xray 检查过
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = 0;
    for seed in 0..cases {
        let m = common::model(seed);
        for ipv6 in [true, false] {
            let opt = Options { xray_secret: "x".into(), ipv6, ..Options::default() };
            let (_, x) = generate_with_xray(&m, &opt).expect("合法模型");
            let Some(x) = x else { continue };
            for o in x["outbounds"].as_array().unwrap() {
                let st = &o["streamSettings"];
                if let Some(n) = st["network"].as_str() {
                    seen.insert(format!(
                        "{}:{n}:{}",
                        o["protocol"].as_str().unwrap(),
                        st["security"].as_str().unwrap_or("")
                    ));
                }
                if st["tlsSettings"].get("pinnedPeerCertSha256").is_some() {
                    seen.insert("pin".into());
                }
                if st["sockopt"].get("dialerProxy").is_some() {
                    seen.insert("chain".into());
                }
                let t = &st["tlsSettings"];
                if t.get("echConfigList").is_some() {
                    seen.insert("ech".into());
                }
                if t.get("certificates").is_some() && t["disableSystemRoot"] == true {
                    seen.insert("pem".into());
                }
                if t.get("verifyPeerCertByName").is_some() {
                    seen.insert("vcn".into());
                }
                if st["realitySettings"].get("mldsa65Verify").is_some() {
                    seen.insert("mldsa65".into());
                }
                let user = &o["settings"]["vnext"][0]["users"][0];
                if user["encryption"].as_str().is_some_and(|e| e != "none") {
                    let vision = user["flow"] == "xtls-rprx-vision";
                    seen.insert(if vision { "encryption+vision" } else { "encryption" }.into());
                }
            }
            let path = dir.join(format!("{seed}-{ipv6}.json"));
            std::fs::write(&path, serde_json::to_vec_pretty(&x).unwrap()).unwrap();
            let out = Command::new(&bin).args(["run", "-test", "-c"]).arg(&path).output().unwrap();
            assert!(
                out.status.success(),
                "Xray 拒绝了种子 {seed}（ipv6={ipv6}）的配置：\n{}{}\n配置：{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
                path.display()
            );
            checked += 1;
        }
    }
    std::fs::remove_dir_all(&dir).ok();
    if cases >= 300 {
        assert!(checked > 50, "{checked}");
        for t in [
            "vless:xhttp:tls",
            "vless:xhttp:reality",
            "vless:raw:tls",
            "vless:raw:",
            "vmess:kcp:",
            "trojan:raw:tls",
            "trojan:ws:tls",
            "vless:grpc:tls",
            "vmess:httpupgrade:tls",
            "pin",
            "vcn",
            "chain",
            "ech",
            "pem",
            "mldsa65",
            "encryption",
            "encryption+vision",
        ] {
            assert!(seen.contains(t), "随机模型里没有生成 {t}：{seen:?}");
        }
    }
}
