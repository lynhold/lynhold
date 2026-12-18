//! 换个出口 IP（I8，D130，§12.2 总览）：当前线路最后一跳的群组（出口群组）改用下一个节点。
//!
//! 挑到的节点经配置事务固定下来，和节点页的"固定使用"一样（`group_select`，健康检查不过就回滚）。
//! 没查通、或者查通以后出口 IP 和原来一样，接着试下一个，最多试 `MAX_TRIES` 个；都不行时群组回到原来的样子。
//! 日志里没有节点、出口 IP（§13）。

use super::view::GroupView;
use super::{edit, log, Daemon, TxnError};
use crate::model::Model;

/// 一次最多试几个节点：每个都是一次配置事务（固定节点的群组只切选择器，别的策略要重启引擎），
/// 3 个在管理界面等待的时间（privweb 300 秒）以内
const MAX_TRIES: usize = 3;

/// 按顺序要试的节点：从现在用的节点往后按群组里的顺序（到头再从头）。跳过现在用的、引擎测过不通的
/// （只有最低延迟的群组有这个结果）、实测出口 IP 和现在一样的、群组限定了国家而实测不在其中的；
/// 最近一次实测没测通的排到最后。没实测过的照常试
pub(super) fn candidates(g: &GroupView, current: Option<&str>, exit_ip: Option<&str>) -> Vec<String> {
    let n = g.nodes.len();
    let start = current.and_then(|c| g.nodes.iter().position(|x| x.id == c)).map_or(0, |i| i + 1);
    let mut out: Vec<_> = (0..n)
        .map(|k| &g.nodes[(start + k) % n])
        .filter(|x| Some(x.id.as_str()) != current)
        .filter(|x| x.alive != Some(false))
        .filter(|x| exit_ip.is_none() || x.exit_ip.as_deref() != exit_ip)
        .filter(|x| g.exit_countries.is_empty() || x.exit_country.as_ref().is_none_or(|c| g.exit_countries.contains(c)))
        .collect();
    // 稳定排序：同一类里还是原来的顺序
    out.sort_by_key(|x| x.exit_failed);
    out.into_iter().map(|x| x.id.clone()).collect()
}

/// 群组回到原来的策略、固定的节点（只改这两项：这期间成员可能被订阅更新改过）
fn restore(m: &Model, id: &str, orig: &crate::model::Group) -> Result<Model, TxnError> {
    let mut new = m.clone();
    let g = new.groups.iter_mut().find(|g| g.id == id).ok_or_else(|| TxnError::new("no_such_group"))?;
    g.policy = orig.policy;
    g.selected = orig.selected.clone();
    Ok(new)
}

impl Daemon {
    pub fn new_exit(&self) -> Result<(), TxnError> {
        let base = self.editable()?;
        let v = self.view();
        let chain = v
            .active_chain
            .as_deref()
            .and_then(|id| v.chains.iter().find(|c| c.id == id))
            .ok_or_else(|| TxnError::new("no_config"))?;
        let hop = chain.hops.last().ok_or_else(|| TxnError::new("no_other_exit"))?;
        let g = v.groups.iter().find(|g| g.id == hop.group).ok_or_else(|| TxnError::new("no_such_group"))?;
        let orig = base.group(&g.id).cloned().ok_or_else(|| TxnError::new("no_such_group"))?;
        let before = v.status.exit_ip.clone();
        let list = candidates(g, hop.selected.as_ref().map(|n| n.id.as_str()), before.as_deref());
        if list.is_empty() {
            return Err(TxnError::new("no_other_exit"));
        }
        let (mut changed, mut same, mut tried) = (false, 0, 0);
        let mut last = None;
        for id in list.iter().take(MAX_TRIES) {
            tried += 1;
            match self.edit(|m| edit::select_group(m, &g.id, Some(id.as_str()))) {
                Ok(()) => {
                    changed = true;
                    // 有回显地址时核对通过就有新的出口 IP；没有回显地址的设备要等对时主机的 trace（D127 (2)），比较不了
                    let after = self.lock().status.exit_ip.clone();
                    match (&before, &after) {
                        (Some(a), Some(b)) if a == b => same += 1,
                        _ => return Ok(()),
                    }
                }
                // 没查通：事务已经回滚，接着试下一个
                Err(e) if e.rolled_back => last = Some(e),
                // 别的（锁定、紧急状态、配置被别人改了……）：不再试
                Err(e) => {
                    if changed {
                        self.restore_exit_group(&g.id, &orig);
                    }
                    return Err(e);
                }
            }
        }
        if changed {
            self.restore_exit_group(&g.id, &orig);
        }
        Err(match last {
            Some(e) if same < tried => e,
            _ => TxnError::new("no_other_exit_ip"),
        })
    }

    fn restore_exit_group(&self, id: &str, orig: &crate::model::Group) {
        if let Err(e) = self.edit(|m| restore(m, id, orig)) {
            log(format!("换出口：群组没能回到原来的选择（{}）", e.code));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Policy;

    fn node(id: &str, alive: Option<bool>, ip: Option<&str>, country: Option<&str>) -> super::super::view::NodeView {
        super::super::view::NodeView {
            id: id.into(),
            name: id.into(),
            protocol: "trojan",
            host: "h".into(),
            port: 443,
            alive,
            latency_ms: None,
            ech: None,
            exit_ip: ip.map(str::to_string),
            exit_country: country.map(str::to_string),
            measured_at: None,
            exit_failed: false,
        }
    }

    fn group(nodes: Vec<super::super::view::NodeView>, countries: &[&str]) -> GroupView {
        GroupView {
            id: "g".into(),
            name: "g".into(),
            policy: Policy::Latency,
            pinned: None,
            in_use: None,
            nodes,
            subscription: None,
            exit_countries: countries.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn walks_on_from_the_current_node_and_wraps() {
        let g = group(vec![node("a", None, None, None), node("b", None, None, None), node("c", None, None, None)], &[]);
        assert_eq!(candidates(&g, Some("b"), None), ["c", "a"]);
        assert_eq!(candidates(&g, Some("c"), None), ["a", "b"]);
        // 不知道现在用哪个（引擎没核对过）：从头开始
        assert_eq!(candidates(&g, None, None), ["a", "b", "c"]);
        let one = group(vec![node("a", None, None, None)], &[]);
        assert!(candidates(&one, Some("a"), None).is_empty());
    }

    #[test]
    fn skips_dead_same_ip_and_wrong_country_nodes() {
        let g = group(
            vec![
                node("a", Some(true), Some("192.0.2.1"), Some("JP")),
                node("b", Some(false), Some("192.0.2.2"), Some("JP")),
                node("c", None, Some("192.0.2.1"), Some("JP")),
                node("d", None, Some("192.0.2.4"), Some("US")),
                node("e", None, None, None),
                node("f", Some(true), Some("192.0.2.6"), Some("JP")),
            ],
            &["JP"],
        );
        // b 测过不通，c 的出口 IP 和现在一样，d 不在限定的国家里；没实测过的 e 照常试
        assert_eq!(candidates(&g, Some("a"), Some("192.0.2.1")), ["e", "f"]);
        // 没有现在的出口 IP（没有回显地址）：只按别的条件
        assert_eq!(candidates(&g, Some("a"), None), ["c", "e", "f"]);
    }

    #[test]
    fn nodes_whose_last_measurement_failed_go_last() {
        let mut g =
            group(vec![node("a", None, None, None), node("b", None, None, None), node("c", None, None, None)], &[]);
        g.nodes[1].exit_failed = true;
        assert_eq!(candidates(&g, Some("a"), None), ["c", "b"]);
    }

    #[test]
    fn restore_puts_back_only_policy_and_pin() {
        let mut m: Model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let mut b2 = m.node("vpsb").unwrap().clone();
        b2.id = "vpsb2".into();
        m.nodes.push(b2);
        m.groups[1].members = vec!["vpsb".into(), "vpsb2".into()];
        m.groups[1].policy = Policy::Latency;
        let orig = m.group("g-exit").unwrap().clone();
        let mut pinned = edit::select_group(&m, "g-exit", Some("vpsb2")).unwrap();
        // 这期间别的也改了（例如改名）：留着
        pinned.groups[1].name = "renamed".into();
        let back = restore(&pinned, "g-exit", &orig).unwrap();
        let g = back.group("g-exit").unwrap();
        assert_eq!((g.policy, g.selected.as_deref(), g.name.as_str()), (Policy::Latency, None, "renamed"));
        assert_eq!(restore(&pinned, "nope", &orig).unwrap_err().code, "no_such_group");
    }
}
