//! 加一个 Tailscale / Headscale 节点（DESIGN.md §9、D83、D86，T1）。
//!
//! 节点从管理界面的表单来（不是外来数据，不经 privparse）：协调服务器的地址、预授权密钥、出口节点、
//! 在 tailnet 里的名字；做第一跳时还有声明的固定地址（协调服务器、DERP、STUN）。加进去的是一个只有它的群组；
//! 声明了固定地址的再建一条只有它的单跳线路，没声明的要放在别的第一跳后面（线路编辑里选），这时它的
//! 协调服务器、DERP 连接都经前一跳出去。
//!
//! 预授权密钥是机密：随配置加密保存，只写进引擎的配置（内存盘、root:引擎组 0640），不进视图、状态和日志。

use super::import::{free_id, preview_node, ImportPreview};
use super::{Daemon, TxnError};
use crate::check::{check, has_errors};
use crate::model::{Chain, Group, Model, Node, Policy, Protocol, TsServer};
use serde::{Deserialize, Serialize};

/// 表单的内容
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailscaleNode {
    pub control_url: String,
    pub auth_key: String,
    #[serde(default)]
    pub exit_node: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    /// 做第一跳时声明的固定地址
    #[serde(default)]
    pub servers: Vec<TsServer>,
    /// 群组（和单跳线路）的名字；不给就用协调服务器的主机名
    #[serde(default)]
    pub name: Option<String>,
}

const MAX_TEXT: usize = 2048;

impl Daemon {
    /// 加一个 Tailscale 节点（apply 为 false 时只返回预览：提示、会建什么）
    pub fn tailscale_add(&self, t: TailscaleNode, apply: bool) -> Result<ImportPreview, TxnError> {
        let base = self.current_model()?;
        let (new, mut preview) = add(&base, t)?;
        if apply {
            self.apply_unchanged(new, base)?;
            preview.applied = true;
        }
        Ok(preview)
    }
}

/// 在 m 上加一个 Tailscale 节点：新的数据模型和预览
fn add(m: &Model, t: TailscaleNode) -> Result<(Model, ImportPreview), TxnError> {
    let too_long = [&t.control_url, &t.auth_key].iter().any(|s| s.len() > MAX_TEXT)
        || t.exit_node.as_ref().is_some_and(|s| s.len() > MAX_TEXT)
        || t.hostname.as_ref().is_some_and(|s| s.len() > MAX_TEXT)
        || t.name.as_ref().is_some_and(|s| s.len() > MAX_TEXT)
        || t.servers.len() > 8
        || t.servers.iter().any(|s| s.host.len() > MAX_TEXT);
    if too_long {
        return Err(TxnError::new("input_too_large"));
    }
    let (host, port) =
        crate::model::ts_control(t.control_url.trim()).ok_or_else(|| TxnError::new("ts_control_url_invalid"))?;
    let empty_none = |s: Option<String>| s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let group_id = free_id(m, "ts");
    let label =
        t.name.as_deref().map(crate::parse::clean_name).filter(|n| !n.is_empty()).unwrap_or_else(|| host.clone());
    let node = Node {
        id: format!("{group_id}-1"),
        name: label.clone(),
        addresses: vec![],
        host: Some(host),
        port,
        protocol: Protocol::Tailscale {
            control_url: t.control_url.trim().to_string(),
            auth_key: t.auth_key.trim().to_string(),
            exit_node: empty_none(t.exit_node),
            hostname: empty_none(t.hostname),
            servers: t.servers,
        },
        operator: None,
        exit_ipv6: false,
        renamed: false,
    };
    let first_hop = matches!(&node.protocol, Protocol::Tailscale { servers, .. } if !servers.is_empty());
    let mut new = m.clone();
    new.groups.push(Group {
        id: group_id.clone(),
        name: label.clone(),
        members: vec![node.id.clone()],
        policy: Policy::Failover,
        selected: None,
        exit_countries: Vec::new(),
    });
    let added = vec![preview_node(&node)];
    new.nodes.push(node);
    // 声明了固定地址：可以直接做第一跳，建一条单跳线路；没声明的只能放在别的第一跳后面（线路编辑里建）
    let chain = first_hop.then(|| {
        let id = format!("{group_id}-c");
        new.chains.push(Chain { id: id.clone(), name: label.clone(), hops: vec![group_id.clone()], exit: None });
        id
    });
    let issues = check(&new);
    if has_errors(&issues) {
        let errors = issues.into_iter().filter(|i| i.level == crate::check::Level::Error).collect();
        return Err(TxnError { code: "invalid_model".into(), issues: errors, ..Default::default() });
    }
    let mine: Vec<_> = issues.into_iter().filter(|i| i.object.starts_with(&group_id)).collect();
    let preview =
        ImportPreview { format: "tailscale".into(), group: group_id, chain, added, issues: mine, ..Default::default() };
    Ok((new, preview))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> Model {
        crate::load(include_str!("../../../sim/model.json")).unwrap()
    }

    fn form(servers: Vec<TsServer>) -> TailscaleNode {
        TailscaleNode {
            control_url: " https://HS.example.net ".into(),
            auth_key: "hskey-auth-abc".into(),
            exit_node: Some("exit-1".into()),
            hostname: Some(" ".into()),
            servers,
            name: None,
        }
    }

    fn hs() -> TsServer {
        TsServer {
            host: "hs.example.net".into(),
            address: "203.0.113.10".parse().unwrap(),
            tcp_port: 443,
            stun_port: Some(3478),
        }
    }

    #[test]
    fn inner_hop_node_gets_a_group_only() {
        let m = model();
        let (new, p) = add(&m, form(vec![])).unwrap();
        assert_eq!((p.format.as_str(), p.group.as_str(), p.chain.as_deref()), ("tailscale", "ts-1", None));
        let n = new.node("ts-1-1").unwrap();
        assert!(n.addresses.is_empty() && n.host.as_deref() == Some("hs.example.net") && n.port == 443);
        let Protocol::Tailscale { control_url, hostname, .. } = &n.protocol else { panic!() };
        assert_eq!(control_url, "https://HS.example.net");
        assert!(hostname.is_none(), "空白的名字等于没填");
        assert_eq!(new.group("ts-1").unwrap().members, ["ts-1-1"]);
        assert_eq!(new.chains.len(), m.chains.len());
        // 预览里没有密钥
        assert!(!serde_json::to_string(&p).unwrap().contains("hskey"));
        // 同样再加一个：换一个编号
        let (new2, p2) = add(&new, form(vec![])).unwrap();
        assert_ne!(p2.group, p.group);
        assert!(new2.group(&p2.group).is_some());
    }

    #[test]
    fn first_hop_node_gets_a_single_hop_line() {
        let (new, p) = add(&model(), form(vec![hs()])).unwrap();
        let c = new.chain(p.chain.as_deref().unwrap()).unwrap();
        assert_eq!(c.hops, std::slice::from_ref(&p.group));
        assert!(!has_errors(&check(&new)));
    }

    #[test]
    fn bad_forms_are_refused_with_codes() {
        let m = model();
        let code = |t: TailscaleNode| add(&m, t).unwrap_err().code;
        assert_eq!(
            code(TailscaleNode { control_url: "http://hs.example.net".into(), ..form(vec![]) }),
            "ts_control_url_invalid"
        );
        assert_eq!(code(TailscaleNode { auth_key: "x".repeat(MAX_TEXT + 1), ..form(vec![]) }), "input_too_large");
        // 校验不过：所有错误都在 issues 里
        let e = add(&m, TailscaleNode { auth_key: "".into(), hostname: Some("Bad_Name".into()), ..form(vec![]) })
            .unwrap_err();
        assert_eq!(e.code, "invalid_model");
        let codes: Vec<&str> = e.issues.iter().map(|i| i.code).collect();
        assert!(codes.contains(&"credential_missing") && codes.contains(&"ts_hostname_invalid"), "{codes:?}");
        // 声明了地址但没有协调服务器
        let other = TsServer { host: "derp.example.net".into(), ..hs() };
        let e = add(&m, form(vec![other])).unwrap_err();
        assert!(e.issues.iter().any(|i| i.code == "ts_control_undeclared"));
        // 表单里多了字段
        assert!(serde_json::from_str::<TailscaleNode>(r#"{"control_url":"https://h","auth_key":"k","x":1}"#).is_err());
    }
}
