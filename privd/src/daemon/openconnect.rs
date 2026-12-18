//! 加一个 OpenConnect（AnyConnect）节点（DESIGN.md §9、D121）。
//!
//! 节点从管理界面的表单来（不是外来数据，不经 privparse 解析）：服务器地址、用户名、密码，可选的群组、
//! 证书指纹和名字。服务器是域名时要解析：已经有配置时经系统线路（privparse 只做解析），首次配置时和导入一样
//! 做一次用户同意的引导解析（D76）。之后和导入一样建一个群组和一条单跳线路。
//!
//! 账号是机密：随配置加密保存，只写进引擎的配置，不进视图、状态和日志。

use super::import::{build_import, ImportPreview};
use super::{Daemon, TxnError};
use crate::model::Protocol;
use crate::parse::{ImportResult, ImportedNode, ParsedNode};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 表单的内容
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenconnectNode {
    /// `vpn.example.com`、`vpn.example.com:8443`、`https://vpn.example.com/` 这几种写法
    pub server: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub group: Option<String>,
    /// 自签证书的服务器：`pin-sha256:<base64>` 或 `sha256:<64 个十六进制字符>`
    #[serde(default)]
    pub pin: Option<String>,
    /// 群组和线路的名字；不给就用服务器的主机名
    #[serde(default)]
    pub name: Option<String>,
}

impl std::fmt::Debug for OpenconnectNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenconnectNode(..)")
    }
}

const MAX_TEXT: usize = 1024;

/// 服务器地址：主机（小写）和端口（默认 443）。只接 https，不接路径、账号、查询串
pub fn server(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    let rest = s.strip_prefix("https://").unwrap_or(s);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains("://") || rest.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    if let Some(r) = rest.strip_prefix('[') {
        let (h, p) = r.split_once(']')?;
        let ip: std::net::Ipv6Addr = h.parse().ok()?;
        let p = if p.is_empty() { 443 } else { port(p.strip_prefix(':')?)? };
        return Some((ip.to_string(), p));
    }
    if let Ok(ip) = rest.parse::<IpAddr>() {
        return Some((ip.to_string(), 443));
    }
    let (h, p) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, port(p)?),
        None => (rest, 443),
    };
    let h = h.to_ascii_lowercase();
    (h.parse::<std::net::Ipv4Addr>().is_ok() || crate::parse::boot::name_ok(&h)).then_some((h, p))
}

/// 表单变成一个待解析的节点
fn parsed(f: &OpenconnectNode) -> Result<ParsedNode, TxnError> {
    let texts =
        [Some(&f.server), Some(&f.username), Some(&f.password), f.group.as_ref(), f.pin.as_ref(), f.name.as_ref()];
    if texts.iter().flatten().any(|s| s.len() > MAX_TEXT) {
        return Err(TxnError::new("input_too_large"));
    }
    let (host, port) = server(&f.server).ok_or_else(|| TxnError::new("oc_server_invalid"))?;
    let some = |s: &Option<String>| s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    Ok(ParsedNode {
        name: host.clone(),
        host,
        port,
        protocol: Protocol::Openconnect {
            username: f.username.trim().to_string(),
            password: f.password.clone(),
            group: some(&f.group),
            pin: some(&f.pin),
        },
    })
}

impl Daemon {
    /// 加一个 OpenConnect 节点（apply 为 false 时只返回预览）。首次配置、服务器是域名时要 `bootstrap`
    /// （用户同意做一次引导解析），没同意时返回 bootstrap_required 和要解析的名字
    pub fn openconnect_add(&self, f: OpenconnectNode, apply: bool, bootstrap: bool) -> Result<ImportPreview, TxnError> {
        self.require_unlocked()?;
        let node = parsed(&f)?;
        let ip = node.host.parse::<IpAddr>().ok();
        let imported = |n: ParsedNode, addresses: Vec<IpAddr>| ImportResult {
            ok: true,
            format: "openconnect".into(),
            nodes: vec![ImportedNode { name: n.name, host: n.host, addresses, port: n.port, protocol: n.protocol }],
            ..Default::default()
        };
        let Some(m) = self.model() else {
            let (r, report) = match ip {
                Some(a) => (imported(node, vec![a]), None),
                None => self.resolve_form_first("openconnect", node, bootstrap)?,
            };
            let base = self.first_model();
            let (new, mut preview) = build_import(&base, r, f.name.as_deref(), true, true, report, None)?;
            if apply {
                self.apply_txn(new, super::Expect::FirstOnly)?;
                preview.applied = true;
            }
            return Ok(preview);
        };
        if bootstrap {
            return Err(TxnError::new("bootstrap_not_allowed"));
        }
        let addresses = match ip {
            Some(a) => vec![a],
            None => self.resolve_via_line(&m, &node.host)?,
        };
        let (new, mut preview) =
            build_import(&m, imported(node, addresses), f.name.as_deref(), true, false, None, None)?;
        if apply {
            self.apply_unchanged(new, m)?;
            preview.applied = true;
        }
        Ok(preview)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_forms() {
        let ok = |s: &str, h: &str, p: u16| assert_eq!(server(s), Some((h.to_string(), p)), "{s}");
        ok("vpn.example.com", "vpn.example.com", 443);
        ok(" https://VPN.example.com/ ", "vpn.example.com", 443);
        ok("vpn.example.com:8443", "vpn.example.com", 8443);
        ok("https://203.0.113.7:4443", "203.0.113.7", 4443);
        ok("[2001:db8::7]:443", "2001:db8::7", 443);
        ok("2001:db8::7", "2001:db8::7", 443);
        for bad in [
            "",
            "http://vpn.example.com",
            "https://vpn.example.com/group",
            "user@vpn.example.com",
            "vpn.example.com:0",
            "vpn.example.com:99999",
            "vpn example.com",
            "https://vpn.example.com?x=1",
            "-bad-.example",
        ] {
            assert_eq!(server(bad), None, "{bad}");
        }
    }

    #[test]
    fn form_becomes_a_node_without_leaking_the_password_in_debug() {
        let f = OpenconnectNode {
            server: "vpn.example.com".into(),
            username: " alice ".into(),
            password: "secret-pw".into(),
            group: Some(" ".into()),
            pin: Some(format!("sha256:{}", "ab".repeat(32))),
            name: None,
        };
        let n = parsed(&f).unwrap();
        assert_eq!((n.host.as_str(), n.port), ("vpn.example.com", 443));
        let Protocol::Openconnect { username, group, pin, .. } = &n.protocol else { panic!() };
        assert_eq!(username, "alice");
        assert!(group.is_none() && pin.is_some());
        assert!(!format!("{f:?}").contains("secret"));
        let big = OpenconnectNode { password: "x".repeat(MAX_TEXT + 1), ..f.clone() };
        assert_eq!(parsed(&big).unwrap_err().code, "input_too_large");
        let bad = OpenconnectNode { server: "ftp://x".into(), ..f };
        assert_eq!(parsed(&bad).unwrap_err().code, "oc_server_invalid");
    }

    #[test]
    fn added_node_gets_a_group_and_a_line() {
        let m: crate::model::Model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let f = OpenconnectNode {
            server: "vpn.example.com:8443".into(),
            username: "alice".into(),
            password: "pw".into(),
            group: None,
            pin: None,
            name: Some("Office".into()),
        };
        let n = parsed(&f).unwrap();
        let r = ImportResult {
            ok: true,
            format: "openconnect".into(),
            nodes: vec![ImportedNode {
                name: n.name,
                host: n.host,
                addresses: vec!["203.0.113.7".parse().unwrap()],
                port: n.port,
                protocol: n.protocol,
            }],
            ..Default::default()
        };
        let (new, p) = build_import(&m, r, f.name.as_deref(), true, false, None, None).unwrap();
        assert_eq!(p.format, "openconnect");
        let c = new.chain(p.chain.as_deref().unwrap()).unwrap();
        assert_eq!(c.name, "Office");
        let node = new.node(&new.group(&p.group).unwrap().members[0]).unwrap();
        assert_eq!(node.host.as_deref(), Some("vpn.example.com"));
        // 预览里没有账号
        assert!(!serde_json::to_string(&p).unwrap().contains("\"pw\""));
    }
}
