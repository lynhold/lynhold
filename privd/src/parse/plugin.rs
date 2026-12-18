//! Shadowsocks 的插件和 ShadowTLS、Hysteria v1 的带宽写法（D120，DESIGN.md §9"第二批协议的做法"）。
//!
//! 插件的参数只取结构化的几项（模式、主机、路径、TLS、多路复用、固定的证书），引擎的参数串由 privd 重新生成：
//! 导入的原始串里的 `cert`（证书路径）会让引擎读设备上的文件，一律不用。

use super::v2;
use crate::model::{ShadowTls, SsPlugin};
use serde_json::Value;

/// Shadowsocks 节点上多出来的部分
#[derive(Debug, PartialEq)]
pub enum Extra {
    Plugin(SsPlugin),
    ShadowTls(ShadowTls),
}

/// SIP003 参数串：`k=v;flag;k=v`，`\` 转义 `;`、`=`、`\`。写法不对返回 None
pub fn sip003_args(s: &str) -> Option<Vec<(String, Option<String>)>> {
    let mut out = Vec::new();
    let mut key = String::new();
    let mut val: Option<String> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let n = chars.next()?;
                match &mut val {
                    Some(v) => v.push(n),
                    None => key.push(n),
                }
            }
            ';' => {
                if !key.is_empty() {
                    out.push((std::mem::take(&mut key), val.take()));
                }
                val = None;
            }
            '=' if val.is_none() => val = Some(String::new()),
            _ => match &mut val {
                Some(v) => v.push(c),
                None => key.push(c),
            },
        }
    }
    if !key.is_empty() {
        out.push((key, val));
    }
    Some(out)
}

/// 插件选项：键 -> 值（只有键的标志是空串）
struct Opts(Vec<(String, String)>);

impl Opts {
    fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, v)| v.trim()).filter(|v| !v.is_empty())
    }
    fn flag(&self, k: &str) -> bool {
        self.0.iter().any(|(kk, v)| kk.eq_ignore_ascii_case(k) && !matches!(v.trim(), "false" | "0"))
    }
}

/// 证书：PEM，或者 v2ray-plugin 的 certRaw（只有 base64 本体）
fn pem(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.contains("-----BEGIN") {
        return Some(raw.to_string());
    }
    let body: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let lines: Vec<&str> = body.as_bytes().chunks(64).filter_map(|c| std::str::from_utf8(c).ok()).collect();
    Some(format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----", lines.join("\n")))
}

fn build(name: &str, o: &Opts, fingerprint: Option<&str>) -> Result<Extra, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "obfs-local" | "simple-obfs" | "obfs" => {
            let mode = o.get("obfs").or(o.get("mode")).unwrap_or("http").to_ascii_lowercase();
            let host = o.get("obfs-host").or(o.get("host")).map(str::to_string);
            Ok(Extra::Plugin(SsPlugin::Obfs { mode, host }))
        }
        "v2ray-plugin" => {
            let mode = o.get("mode").unwrap_or("websocket").to_ascii_lowercase();
            // mihomo 的 v2ray-http-upgrade 是 HTTPUpgrade，引擎的插件只有 WebSocket
            if mode != "websocket" || o.flag("v2ray-http-upgrade") {
                return Err(format!("ss_plugin_unsupported:v2ray-plugin-{}", v2::short(&mode)));
            }
            Ok(Extra::Plugin(SsPlugin::V2ray {
                tls: o.flag("tls"),
                host: o.get("host").map(str::to_string),
                path: o
                    .get("path")
                    .map(|p| if p.starts_with('/') { p.to_string() } else { format!("/{p}") })
                    .unwrap_or_else(|| "/".into()),
                mux: o.get("mux").is_none_or(|m| !matches!(m, "0" | "false")),
                certificate: pem(o.get("certRaw").or(o.get("certificate"))),
            }))
        }
        "shadow-tls" | "shadowtls" => {
            let version = o.get("version").unwrap_or("2");
            if version != "3" {
                return Err(format!("shadowtls_version_unsupported:{}", v2::short(version)));
            }
            let (Some(password), Some(host)) = (o.get("password"), o.get("host")) else {
                return Err("invalid_credentials".into());
            };
            Ok(Extra::ShadowTls(ShadowTls {
                password: password.to_string(),
                server_name: host.to_string(),
                fingerprint: v2::fingerprint(fingerprint),
                certificate: None,
            }))
        }
        other => Err(format!("ss_plugin_unsupported:{}", v2::short(other))),
    }
}

/// 分享链接、SIP008、sing-box 的插件：名字和 SIP003 参数串。分享链接里两者连在一起（`名字;参数`）时先拆开再调
pub fn from_sip003(name: &str, opts: &str, fingerprint: Option<&str>) -> Result<Extra, String> {
    let args = sip003_args(opts).ok_or("ss_plugin_invalid")?;
    build(name, &Opts(args.into_iter().map(|(k, v)| (k, v.unwrap_or_default())).collect()), fingerprint)
}

/// 分享链接的 `plugin` 参数：`名字;k=v;…`
pub fn from_link(plugin: &str) -> Result<Extra, String> {
    let (name, opts) = plugin.split_once(';').unwrap_or((plugin, ""));
    from_sip003(name, opts, None)
}

/// Clash（mihomo）的 `plugin` 和 `plugin-opts`
pub fn from_clash(name: &str, opts: &Value, fingerprint: Option<&str>) -> Result<Extra, String> {
    let mut v = Vec::new();
    for (k, val) in opts.as_object().into_iter().flatten() {
        let s = match val {
            Value::String(s) => s.clone(),
            Value::Bool(true) => "true".into(),
            Value::Bool(false) => "false".into(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        v.push((k.clone(), s));
    }
    // mihomo 的 tls 是布尔值：false 不算开着
    v.retain(|(k, s)| !(k == "tls" && s == "false"));
    build(name, &Opts(v), fingerprint)
}

/// 带宽，单位 Mbps：数字，或者 "30 Mbps"、"1 Gbps"、"500 Kbps"、"100mbps" 这样的写法。不到 1 Mbps 的按 1
pub fn mbps(v: Option<&Value>) -> Option<u32> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0),
        Value::String(s) => mbps_str(s),
        _ => None,
    }
}

pub fn mbps_str(s: &str) -> Option<u32> {
    let s = s.trim();
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let n: f64 = digits.parse().ok()?;
    let unit = s[digits.len()..].trim().to_ascii_lowercase();
    let factor = match unit.chars().next() {
        None | Some('m') => 1.0,
        Some('g') => 1000.0,
        Some('t') => 1_000_000.0,
        Some('k') => 0.001,
        Some('b') => 0.000_001,
        _ => return None,
    };
    let v = (n * factor).round().max(1.0);
    (n > 0.0 && v <= u32::MAX as f64).then_some(v as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sip003_args_follow_the_escaping_rules() {
        let a = sip003_args(r"obfs=http;obfs-host=a\;b\=c;tls").unwrap();
        assert_eq!(
            a,
            vec![
                ("obfs".into(), Some("http".into())),
                ("obfs-host".into(), Some("a;b=c".into())),
                ("tls".into(), None)
            ]
        );
        assert!(sip003_args("a=b\\").is_none());
    }

    #[test]
    fn plugins_from_links_and_clash() {
        assert_eq!(
            from_link("obfs-local;obfs=tls;obfs-host=www.bing.com").unwrap(),
            Extra::Plugin(SsPlugin::Obfs { mode: "tls".into(), host: Some("www.bing.com".into()) })
        );
        assert_eq!(
            from_link("v2ray-plugin;tls;host=a.example;path=/ws;mux=0;cert=/etc/passwd").unwrap(),
            Extra::Plugin(SsPlugin::V2ray {
                tls: true,
                host: Some("a.example".into()),
                path: "/ws".into(),
                mux: false,
                certificate: None
            })
        );
        assert_eq!(from_link("v2ray-plugin;mode=quic").unwrap_err(), "ss_plugin_unsupported:v2ray-plugin-quic");
        assert_eq!(from_link("kcptun;key=x").unwrap_err(), "ss_plugin_unsupported:kcptun");
        let st = from_clash(
            "shadow-tls",
            &json!({"host": "cloud.tencent.com", "password": "p", "version": 3}),
            Some("firefox"),
        )
        .unwrap();
        assert_eq!(
            st,
            Extra::ShadowTls(ShadowTls {
                password: "p".into(),
                server_name: "cloud.tencent.com".into(),
                fingerprint: "firefox".into(),
                certificate: None
            })
        );
        assert_eq!(
            from_clash("shadow-tls", &json!({"host": "h", "password": "p"}), None).unwrap_err(),
            "shadowtls_version_unsupported:2"
        );
        let v2 = from_clash(
            "v2ray-plugin",
            &json!({"mode": "websocket", "tls": false, "host": "h", "path": "p", "mux": true, "skip-cert-verify": true}),
            None,
        )
        .unwrap();
        assert_eq!(
            v2,
            Extra::Plugin(SsPlugin::V2ray {
                tls: false,
                host: Some("h".into()),
                path: "/p".into(),
                mux: true,
                certificate: None
            })
        );
        assert!(from_clash("v2ray-plugin", &json!({"mode": "websocket", "v2ray-http-upgrade": true}), None).is_err());
    }

    #[test]
    fn bandwidth_units() {
        for (s, want) in
            [("30 Mbps", 30), ("1 Gbps", 1000), ("500 Kbps", 1), ("100mbps", 100), ("20", 20), ("2.5 Gbps", 2500)]
        {
            assert_eq!(mbps_str(s), Some(want), "{s}");
        }
        assert_eq!(mbps_str("fast"), None);
        assert_eq!(mbps(Some(&json!(50))), Some(50));
        assert_eq!(mbps(Some(&json!(0))), None);
    }
}
