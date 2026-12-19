//! 把随机模型生成的给 Xray 的配置交给真正的 Xray 检查（`xray run -test`，D124）。
//!
//! 需要环境变量 XRAY 指向 Xray（sim/bin/xray），没有就跳过。CI 和 Xray 升级时都跑这一项。

mod common;

use privd::model::{Model, Protocol, Transport};
use privd::singbox::{generate_with_xray, Options};
use serde_json::{json, Value};
use std::path::Path;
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
                let s = &o["settings"];
                if s["encryption"].as_str().is_some_and(|e| e != "none") {
                    let vision = s["flow"] == "xtls-rprx-vision";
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

/// 真 Xray 接不接受这份配置
fn xray_ok(bin: &str, path: &Path, x: &Value) -> Result<(), String> {
    std::fs::write(path, serde_json::to_vec_pretty(x).unwrap()).unwrap();
    let out = Command::new(bin).args(["run", "-test", "-c"]).arg(path).output().unwrap();
    if out.status.success() {
        return Ok(());
    }
    Err(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// 边界上的取值：privd 的检查放行的，真 Xray 必须都接受。一个 Xray 拒绝的节点会让整份 xray.json 过不了预校验，
/// 所有交给 Xray 的线路都起不来（发现 93）。随机模型只用常见的取值，查不出这种差别
#[test]
fn xray_accepts_what_check_accepts() {
    let Ok(bin) = std::env::var("XRAY") else {
        eprintln!("未设置 XRAY，跳过");
        return;
    };
    let dir = std::env::temp_dir().join(format!("privd-xray-values-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("x.json");
    let mut wrong = Vec::new();
    let (mut accepted, mut rejected) = (0, 0);
    let mut try_one = |m: &Model, what: String| {
        if privd::check::has_errors(&privd::check::check(m)) {
            rejected += 1;
            return;
        }
        accepted += 1;
        let opt = Options { xray_secret: "x".into(), ..Options::default() };
        let (_, x) = generate_with_xray(m, &opt).expect("检查通过的模型");
        if let Err(e) = xray_ok(&bin, &path, &x.expect("有交给 Xray 的节点")) {
            wrong.push(format!("{what}：{}", e.lines().last().unwrap_or("")));
        }
    };

    // XHTTP 的选项
    let is_xhttp = |p: &Protocol| matches!(p, Protocol::Vless { tls: Some(_), transport: Transport::Xhttp { .. }, .. });
    let (m, i) = common::model_with(is_xhttp);
    let ranges =
        [json!(0), json!(1), json!("0-0"), json!("0-9"), json!("1-9"), json!("9"), json!(" 1 - 9 "), json!("")];
    let words =
        ["auto", "body", "path", "cookie", "header", "query", "queryInHeader", "repeat-x", "tokenish", "GET", "x"];
    let mut extras: Vec<Value> = Vec::new();
    for k in ["xPaddingBytes", "uplinkChunkSize", "scMaxEachPostBytes", "scMinPostsIntervalMs"] {
        extras.extend(ranges.iter().map(|v| json!({ k: v })));
    }
    for k in ["maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs"] {
        extras.extend(ranges.iter().map(|v| json!({ "xmux": { k: v } })));
    }
    for k in [
        "xPaddingPlacement",
        "xPaddingMethod",
        "uplinkHTTPMethod",
        "sessionIDPlacement",
        "sessionPlacement",
        "seqPlacement",
        "uplinkDataPlacement",
    ] {
        extras.extend(words.iter().map(|v| json!({ k: v })));
    }
    for k in ["xPaddingKey", "xPaddingHeader", "sessionIDKey", "sessionKey", "seqKey", "uplinkDataKey"] {
        extras.push(json!({ k: "a.b_c-1" }));
    }
    extras.extend([
        json!({ "xmux": { "maxConnections": 4, "maxConcurrency": "16-32" } }),
        json!({ "xmux": { "maxConnections": 0, "maxConcurrency": "16-32", "hKeepAlivePeriod": 0 } }),
        json!({ "xmux": {} }),
        json!({ "scMaxBufferedPosts": 0, "noGRPCHeader": true, "noSSEHeader": false, "xPaddingObfsMode": true }),
        json!({ "headers": { "User-Agent": "a b", "X!#$%&'*+-.^_`|~": "" } }),
    ]);
    for e in &extras {
        for md in ["auto", "packet-up", "stream-up", "stream-one"] {
            let mut m = m.clone();
            let t = Transport::Xhttp {
                path: "/x".into(),
                host: None,
                mode: md.into(),
                extra: serde_json::from_value(e.clone()).unwrap(),
            };
            let Protocol::Vless { transport, .. } = &mut m.nodes[i].protocol else { unreachable!() };
            *transport = t;
            try_one(&m, format!("mode={md} {e}"));
        }
    }

    // VLESS Encryption 的填充段、公钥
    let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    for rest in [
        key.to_string(),
        format!("{key}.{key}"),
        format!("{key}.100-111-1111"),
        format!("abc.{key}"),
        format!(".{key}"),
        format!("100-35-35.{key}"),
        format!("99-111-1111.{key}"),
        format!("100-34-1111.{key}"),
        format!("100-111-1111.75-0-111.50-0-3333.{key}"),
        format!("100-111-1111.75-0.{key}"),
        format!("100-111-65553.{key}"),
        format!("100-111-65554.{key}"),
        "100-111-1111".to_string(),
        // 1184 字节：系数都是 0x707 的合法，全是 0xfff 的超出范围
        "BwcH".repeat(394) + "Bwc",
        "____".repeat(394) + "__8",
    ] {
        let mut m = m.clone();
        let Protocol::Vless { encryption, .. } = &mut m.nodes[i].protocol else { unreachable!() };
        *encryption = Some(format!("mlkem768x25519plus.native.0rtt.{rest}"));
        try_one(&m, format!("encryption={}", &rest[..rest.len().min(60)]));
    }

    // TLS：ALPN、服务器名、核对的名字
    for (alpn, sni, vcn) in [
        (vec![], "a.example", vec![]),
        (vec!["h2"], "a.example", vec![]),
        (vec!["h3"], "a.example", vec![]),
        (vec!["http/1.1"], "a.example", vec![]),
        (vec!["h3", "h2", "http/1.1"], "a.example", vec![]),
        (vec!["x"], "a.example", vec![]),
        (vec![""], "a.example", vec![]),
        (vec!["fromMitm"], "a.example", vec![]),
        (vec!["h2"], "", vec![]),
        (vec!["h2"], "192.0.2.1", vec![]),
        (vec!["h2"], "2001:db8::1", vec![]),
        (vec!["h2"], "a.example.", vec![]),
        (vec!["h2"], "a.example", vec!["b.example", "192.0.2.1"]),
        (vec!["h2"], "a.example", vec!["b.example,c.example"]),
    ] {
        let mut m = m.clone();
        let Protocol::Vless { tls: Some(t), .. } = &mut m.nodes[i].protocol else { unreachable!() };
        t.alpn = alpn.iter().map(|s| s.to_string()).collect();
        t.server_name = sni.into();
        t.verify_names = vcn.iter().map(|s| s.to_string()).collect();
        try_one(&m, format!("alpn={alpn:?} sni={sni} vcn={vcn:?}"));
    }

    // UUID：短的任意字符串换算，长的只认标准写法
    let id = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f";
    for u in [
        "u".to_string(),
        "x".repeat(30),
        "x".repeat(31),
        "x".repeat(32),
        "x".repeat(40),
        id.to_string(),
        id.replace('-', ""),
        id.to_uppercase(),
        id.replace('-', "_"),
        format!("{id}0"),
        format!("{{{id}}}"),
        "中".repeat(10),
        "中".repeat(11),
        // 末尾的 ":xxxx" 换掉第三段（v26.12.31 起），正好四个字符、又不是十六进制的整份配置拒绝（发现 101）
        "user:beef".to_string(),
        "user:BEEF".to_string(),
        "user:name".to_string(),
        "user:中文名字".to_string(),
        "user:names".to_string(),
        "a:b:beef".to_string(),
        "a:beef:x".to_string(),
        ":beef".to_string(),
        ":".to_string(),
        format!("{id}:beef"),
        format!("{id}:name"),
        format!("{id}:bee"),
        format!("{}:beef", "x".repeat(30)),
        format!("{}:beef", "x".repeat(31)),
        format!("{}:bee", "x".repeat(26)),
        format!("{}:bee", "x".repeat(27)),
    ] {
        let mut m = m.clone();
        let Protocol::Vless { uuid, .. } = &mut m.nodes[i].protocol else { unreachable!() };
        *uuid = u.clone();
        try_one(&m, format!("uuid={u}"));
    }

    // REALITY 的 shortId、spiderX、服务器名
    let is_reality = |p: &Protocol| matches!(p, Protocol::VlessReality { transport: Transport::Xhttp { .. }, .. });
    let (rm, ri) = common::model_with(is_reality);
    for (sid, spx, sni) in [
        ("", None, "a.example"),
        ("01", None, "a.example"),
        ("0", None, "a.example"),
        ("0123456789abcdef", Some("/"), "a.example"),
        ("0123456789abcdef01", None, "a.example"),
        ("0123456789ABCDEF", None, "a.example"),
        ("zz", None, "a.example"),
        ("01", Some("/a?b=c&p=1-2&t=x"), "a.example"),
        ("01", Some("a"), "a.example"),
        ("01", Some(""), "a.example"),
        ("01", Some("/%zz"), "a.example"),
        ("01", Some("/%2"), "a.example"),
        ("01", Some("//["), "a.example"),
        ("01", Some("/?p=x&c=1-2-3&t=99999999999999999999"), "a.example"),
        ("01", None, ""),
        ("01", None, "192.0.2.1"),
    ] {
        let mut m = rm.clone();
        let Protocol::VlessReality { short_id, spider_x, server_name, .. } = &mut m.nodes[ri].protocol else {
            unreachable!()
        };
        (*short_id, *spider_x, *server_name) = (sid.into(), spx.map(str::to_string), sni.into());
        try_one(&m, format!("shortId={sid} spiderX={spx:?} sni={sni}"));
    }

    // mKCP 的数字
    let (m, i) = common::model_with(|p| matches!(p.transport(), Some(Transport::Kcp { .. })));
    for (mt, tt, cap) in [
        (Some(576), None, None),
        (Some(1460), None, None),
        (Some(1461), None, None),
        (None, Some(10), None),
        (None, Some(100), None),
        (None, Some(101), None),
        (None, Some(1000), None),
        (None, Some(1001), None),
        (None, Some(5000), None),
        (None, None, Some(0)),
        (None, None, Some(100_000)),
    ] {
        let mut m = m.clone();
        let Protocol::Vmess { transport: Transport::Kcp { mtu, tti, uplink_capacity, downlink_capacity, .. }, .. } =
            &mut m.nodes[i].protocol
        else {
            unreachable!()
        };
        (*mtu, *tti, *uplink_capacity, *downlink_capacity) = (mt, tt, cap, cap);
        try_one(&m, format!("mtu={mt:?} tti={tt:?} capacity={cap:?}"));
    }

    std::fs::remove_dir_all(&dir).ok();
    assert!(wrong.is_empty(), "privd 放行、Xray 拒绝（{} 种）：\n{}", wrong.len(), wrong.join("\n"));
    assert!(accepted > 200 && rejected > 100, "放行 {accepted}，拒绝 {rejected}");
}
