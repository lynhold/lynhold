//! 给管理界面的窄修改（R2，§12.3）：改名、删节点和群组、建或改线路、删线路、群组固定用哪个节点、分流规则（D99）。
//!
//! privweb 没有"整份配置换掉"的接口（`apply` 只有 root 能用）。每个修改先在这里检查参数，
//! 不合格的直接拒绝（错误码加上引用它的对象），什么都不碰；合格的拼出新的数据模型，照常走配置事务
//! （§11.3：健康检查不过就回滚）。被引用的东西不让删（线路用着的群组、当前线路和系统线路、
//! 群组里的最后一个节点），所以这些修改不会让设备没有能用的当前线路。系统线路以 `Model::system_line` 为准。
//!
//! 这里的函数都是纯函数（数据模型进、数据模型出），Daemon 那边负责事务。

use super::{log, Daemon, TxnError};
use crate::check::{check, has_errors, Issue, Level};
use crate::model::{Chain, Model, Policy};
use serde::Serialize;

/// 一个线路最多几跳（和 check 的上限一样）
const MAX_HOPS: usize = 8;

/// 拒绝时"谁在用它"：kind 是 node、group、chain、segment、active（当前线路）、system（系统线路）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ref {
    pub kind: &'static str,
    pub id: String,
}

fn r(kind: &'static str, id: &str) -> Ref {
    Ref { kind, id: id.to_string() }
}

fn refused(code: &str, refs: Vec<Ref>) -> TxnError {
    TxnError { refs, ..TxnError::new(code) }
}

/// 名字：去掉首尾空白以后不能是空的，不能有控制字符，最多 64 个字符
fn clean(name: &str) -> Result<String, TxnError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > crate::parse::MAX_NAME || n.chars().any(char::is_control) {
        return Err(TxnError::new("name_invalid"));
    }
    Ok(n.to_string())
}

/// 用着这个群组的线路
fn chains_using(m: &Model, group: &str) -> Vec<Ref> {
    m.chains.iter().filter(|c| c.hops.iter().any(|h| h == group)).map(|c| r("chain", &c.id)).collect()
}

pub fn rename_node(m: &Model, id: &str, name: &str) -> Result<Model, TxnError> {
    let name = clean(name)?;
    let mut new = m.clone();
    let n = new.nodes.iter_mut().find(|n| n.id == id).ok_or_else(|| TxnError::new("no_such_node"))?;
    n.name = name;
    // 订阅更新时沿用用户的名字（D89）
    n.renamed = true;
    Ok(new)
}

/// 删一个节点。它是某个群组里最后一个节点时不行（群组不能是空的）：先删群组，或者换别的节点进去。
pub fn delete_node(m: &Model, id: &str) -> Result<Model, TxnError> {
    if m.node(id).is_none() {
        return Err(TxnError::new("no_such_node"));
    }
    let mut refs = Vec::new();
    for g in m.groups.iter().filter(|g| g.members.iter().any(|x| x == id)) {
        if g.members.iter().all(|x| x == id) {
            refs.push(r("group", &g.id));
            refs.extend(chains_using(m, &g.id));
        }
    }
    if !refs.is_empty() {
        return Err(refused("node_last_in_group", refs));
    }
    // 用户固定用的节点：删了群组就得悄悄换一个，先让用户自己换别的节点或者改回自动
    let pinned: Vec<Ref> =
        m.groups.iter().filter(|g| g.selected.as_deref() == Some(id)).map(|g| r("group", &g.id)).collect();
    if !pinned.is_empty() {
        return Err(refused("node_pinned", pinned));
    }
    let mut new = m.clone();
    // 订阅的节点：记下它身份的摘要，订阅更新时不再加回来（D89）
    let digest = super::import::node_digest(m.node(id).expect("上面查过"));
    for s in &mut new.subscriptions {
        let mine = m.group(&s.group).is_some_and(|g| g.members.iter().any(|x| x == id));
        if mine && !s.dropped.contains(&digest) {
            s.dropped.push(digest.clone());
        }
    }
    new.nodes.retain(|n| n.id != id);
    for g in &mut new.groups {
        g.members.retain(|x| x != id);
    }
    Ok(new)
}

pub fn rename_group(m: &Model, id: &str, name: &str) -> Result<Model, TxnError> {
    let name = clean(name)?;
    let mut new = m.clone();
    let g = new.groups.iter_mut().find(|g| g.id == id).ok_or_else(|| TxnError::new("no_such_group"))?;
    g.name = name;
    Ok(new)
}

/// 删一个群组：线路用着时不行。它的订阅一起删；只属于它的节点一起删。
pub fn delete_group(m: &Model, id: &str) -> Result<Model, TxnError> {
    let g = m.group(id).ok_or_else(|| TxnError::new("no_such_group"))?;
    let refs = chains_using(m, id);
    if !refs.is_empty() {
        return Err(refused("group_in_use", refs));
    }
    let only_here: Vec<&String> =
        g.members.iter().filter(|n| !m.groups.iter().any(|o| o.id != id && o.members.contains(n))).collect();
    let mut new = m.clone();
    new.nodes.retain(|n| !only_here.contains(&&n.id));
    new.groups.retain(|x| x.id != id);
    new.subscriptions.retain(|s| s.group != id);
    Ok(new)
}

/// 群组固定用一个节点（`node` 给了：改成手动策略、选这个节点），或者改回自动（`node` 不给：最低延迟，
/// 引擎自己挑最快的、不通时自己换）。只有一个节点的群组没有可挑的，改回自动没有意义：`group_single_node`。
/// 群组的策略不变、只换节点时（已经是手动），配置事务经 Clash API 切换，不重启引擎。
pub fn select_group(m: &Model, id: &str, node: Option<&str>) -> Result<Model, TxnError> {
    let g = m.group(id).ok_or_else(|| TxnError::new("no_such_group"))?;
    let mut new = m.clone();
    let ng = new.groups.iter_mut().find(|x| x.id == id).expect("上面找到了");
    match node {
        Some(n) => {
            if !g.members.iter().any(|x| x == n) {
                return Err(refused("node_not_in_group", vec![r("group", id)]));
            }
            ng.policy = Policy::Manual;
            ng.selected = Some(n.to_string());
        }
        None => {
            if g.members.len() < 2 {
                return Err(TxnError::new("group_single_node"));
            }
            ng.policy = Policy::Latency;
            ng.selected = None;
        }
    }
    let issues = check(&new);
    if has_errors(&issues) {
        let errs = issues.into_iter().filter(|i| i.level == Level::Error).collect();
        return Err(TxnError { code: "invalid_model".into(), issues: errs, ..Default::default() });
    }
    Ok(new)
}

/// 群组只用实测从这些国家出去的节点（D127，§11.6"按国家挑节点"）。代码统一成大写、去掉重复；空的是不限。
/// 手动群组也能设：固定节点时不生效，回到自动选择时生效
pub fn set_group_countries(m: &Model, id: &str, countries: &[String]) -> Result<Model, TxnError> {
    m.group(id).ok_or_else(|| TxnError::new("no_such_group"))?;
    let mut list: Vec<String> = Vec::new();
    for c in countries {
        let c = c.trim().to_ascii_uppercase();
        if !list.contains(&c) {
            list.push(c);
        }
    }
    let mut new = m.clone();
    new.groups.iter_mut().find(|x| x.id == id).expect("上面找到了").exit_countries = list;
    let issues = check(&new);
    if has_errors(&issues) {
        let errs = issues.into_iter().filter(|i| i.level == Level::Error).collect();
        return Err(TxnError { code: "invalid_model".into(), issues: errs, ..Default::default() });
    }
    Ok(new)
}

/// 新线路的 id：line-1、line-2……（不和现有的线路重复）
fn free_chain_id(m: &Model) -> String {
    (1..).map(|i| format!("line-{i}")).find(|id| m.chain(id).is_none()).unwrap()
}

/// 建一条线路（`id` 不给）或者整条换掉一条现有的线路。返回新的数据模型、线路的 id 和它的提示。
/// 换掉的是当前线路时，配置事务的健康检查不过就回滚。
pub fn put_chain(
    m: &Model,
    id: Option<&str>,
    name: &str,
    hops: &[String],
) -> Result<(Model, String, Vec<Issue>), TxnError> {
    let name = clean(name)?;
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return Err(TxnError::new("chain_hops_invalid"));
    }
    let missing: Vec<Ref> = hops.iter().filter(|h| m.group(h).is_none()).map(|h| r("group", h)).collect();
    if !missing.is_empty() {
        return Err(refused("no_such_group", missing));
    }
    let mut new = m.clone();
    let id = match id {
        Some(id) => {
            let c = new.chains.iter_mut().find(|c| c.id == id).ok_or_else(|| TxnError::new("no_such_chain"))?;
            c.name = name;
            c.hops = hops.to_vec();
            id.to_string()
        }
        None => {
            let id = free_chain_id(m);
            new.chains.push(Chain { id: id.clone(), name, hops: hops.to_vec(), exit: None });
            id
        }
    };
    let issues = check(&new);
    if has_errors(&issues) {
        let errs = issues.into_iter().filter(|i| i.level == Level::Error).collect();
        return Err(TxnError { code: "invalid_model".into(), issues: errs, ..Default::default() });
    }
    let mine = issues.into_iter().filter(|i| i.object == id).collect();
    Ok((new, id, mine))
}

/// 订阅的定时更新开还是关（D89）。引擎看不到它：配置事务只保存，不重启引擎
pub fn set_auto_update(m: &Model, id: &str, on: bool) -> Result<Model, TxnError> {
    let mut new = m.clone();
    let s = new.subscriptions.iter_mut().find(|s| s.id == id).ok_or_else(|| TxnError::new("no_such_subscription"))?;
    s.auto_update = on;
    Ok(new)
}

/// 自己的回显地址（D136，"系统"页的"自己的服务器"）：去掉首尾空白，空的就是不用（回到公共检测地址，D47）。
/// 样子由 check 查（`echo_url_invalid`）
pub fn set_echo_url(m: &Model, url: Option<&str>) -> Result<Model, TxnError> {
    let url = url.map(str::trim).filter(|u| !u.is_empty());
    let new = Model { echo_url: url.map(str::to_string), ..m.clone() };
    let issues: Vec<Issue> = check(&new).into_iter().filter(|i| i.code == "echo_url_invalid").collect();
    if !issues.is_empty() {
        return Err(TxnError::new("echo_url_invalid"));
    }
    Ok(new)
}

/// 删一条线路：当前线路、系统线路（`system_line`，全局模式下就是当前线路）、网段绑着的线路都不行。
///
/// 全局模式下 `system_chain` 不生效（§8.2）：它还指着首次配置的线路、而用户早已切到别的线路时，这条线路照样能删，
/// `system_chain` 改指当前线路，配置照样合格（check 要求它指着一条存在的线路）
pub fn delete_chain(m: &Model, id: &str) -> Result<Model, TxnError> {
    if m.chain(id).is_none() {
        return Err(TxnError::new("no_such_chain"));
    }
    let mut refs = Vec::new();
    if m.exit_mode.active == id {
        refs.push(r("active", id));
    }
    if m.system_line() == id {
        refs.push(r("system", id));
    }
    refs.extend(m.segments.iter().filter(|s| s.chain.as_deref() == Some(id)).map(|s| r("segment", &s.id)));
    // 分流规则用着它（D99）：先改规则的线路或者删掉规则
    refs.extend(m.split_rules.iter().filter(|x| x.chain == id).map(|x| r("split", &x.id)));
    // 指定给了设备（D148）：先在设备页改。引用里写设备的名字，没起名的写 MAC
    refs.extend(
        m.devices
            .iter()
            .filter(|d| d.line.as_ref().is_some_and(|l| l.chain == id))
            .map(|d| r("device", d.name.as_deref().unwrap_or(&d.mac))),
    );
    if !refs.is_empty() {
        // 只有分流规则、设备用着它：说"先改规则""先改设备"，不说"先切换线路"
        return Err(if refs.iter().all(|x| x.kind == "split") {
            refused("chain_in_split", refs)
        } else if refs.iter().all(|x| x.kind == "split" || x.kind == "device") {
            refused("chain_in_device", refs)
        } else {
            refused("chain_in_use", refs)
        });
    }
    let mut new = m.clone();
    new.chains.retain(|c| c.id != id);
    if new.system_chain == id {
        new.system_chain = new.exit_mode.active.clone();
    }
    Ok(new)
}

/// 管理界面提交的一条分流规则（D99）。`id` 不给（新规则）就分配一个；条目按 `normalize_split` 整理
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitInput {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub chain: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub suffixes: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

/// 整理一个条目：去掉首尾空白，域名和关键字转小写，域名去掉末尾的点，后缀去掉开头的 `*.`、`.`；
/// IP 段没写前缀长度时是单个地址（/32、/128），主机位清零。整理不了的原样留下，由 check 报出来（只报序号）
fn normalize_split(x: SplitInput, id: String) -> crate::model::SplitRule {
    fn uniq(v: Vec<String>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in v {
            if !e.is_empty() && !out.contains(&e) {
                out.push(e);
            }
        }
        out
    }
    let name = |d: String| -> String {
        let d = d.trim().to_ascii_lowercase();
        d.strip_suffix('.').map(str::to_string).unwrap_or(d)
    };
    let suffix = |d: String| -> String {
        let d = name(d);
        let d = d.strip_prefix("*.").or_else(|| d.strip_prefix('.')).unwrap_or(&d).to_string();
        d
    };
    let cidr = |c: String| -> String {
        let c = c.trim().to_string();
        let full = if c.contains('/') {
            c.clone()
        } else {
            match c.parse::<std::net::IpAddr>() {
                Ok(a) if a.is_ipv4() => format!("{c}/32"),
                Ok(_) => format!("{c}/128"),
                Err(_) => return c,
            }
        };
        match crate::check::parse_cidr(&full) {
            Some((a, l)) => crate::check::format_cidr(a, l),
            None => c,
        }
    };
    crate::model::SplitRule {
        id,
        name: x.name.trim().to_string(),
        chain: x.chain,
        domains: uniq(x.domains.into_iter().map(name).collect()),
        suffixes: uniq(x.suffixes.into_iter().map(suffix).collect()),
        keywords: uniq(x.keywords.into_iter().map(|k| k.trim().to_ascii_lowercase()).collect()),
        cidrs: uniq(x.cidrs.into_iter().map(cidr).collect()),
    }
}

/// 整张分流规则表换掉（D99）：按给的顺序。线路要存在；名字、条目不合格时拒绝（invalid_model，提示里只有序号）
pub fn put_split(m: &Model, rules: Vec<SplitInput>) -> Result<Model, TxnError> {
    if rules.len() > crate::check::SPLIT_MAX_RULES {
        return Err(TxnError::new("split_too_many"));
    }
    let missing: Vec<Ref> =
        rules.iter().filter(|x| m.chain(&x.chain).is_none()).map(|x| r("chain", &x.chain)).collect();
    if !missing.is_empty() {
        return Err(refused("no_such_chain", missing));
    }
    // 给了合格的 id 就沿用（同一个 id 只认第一次）；没给的分配一个 rule-N，不和给了的撞
    let given: Vec<String> =
        rules.iter().filter_map(|x| x.id.clone()).filter(|id| crate::check::valid_id(id)).collect();
    let mut out: Vec<crate::model::SplitRule> = Vec::new();
    for x in rules {
        clean(&x.name)?;
        let used = |id: &str, out: &[crate::model::SplitRule]| out.iter().any(|o| o.id == id);
        let id = match x.id.clone().filter(|id| crate::check::valid_id(id) && !used(id, &out)) {
            Some(id) => id,
            None => (1..).map(|i| format!("rule-{i}")).find(|id| !given.contains(id) && !used(id, &out)).unwrap(),
        };
        out.push(normalize_split(x, id));
    }
    let mut new = m.clone();
    new.split_rules = out;
    let issues = check(&new);
    if has_errors(&issues) {
        let errs = issues.into_iter().filter(|i| i.level == Level::Error).collect();
        return Err(TxnError { code: "invalid_model".into(), issues: errs, ..Default::default() });
    }
    Ok(new)
}

impl Daemon {
    /// 现在的配置（要已经解锁、已经有配置）
    pub(super) fn editable(&self) -> Result<Model, TxnError> {
        self.require_unlocked()?;
        self.model().ok_or_else(|| TxnError::new("no_config"))
    }

    /// 在现在的配置上做一个修改，照常走配置事务。这期间配置被别人改了就不应用（conflict），让调用方重来。
    pub(super) fn edit(&self, f: impl FnOnce(&Model) -> Result<Model, TxnError>) -> Result<(), TxnError> {
        let base = self.editable()?;
        let new = f(&base)?;
        self.apply_unchanged(new, base)
    }

    /// 打开、关上安全更新自动安装（D97，"系统"页）：存在加密的配置里，经配置事务（引擎配置不变，只保存）
    pub fn set_auto_update(&self, security: bool) -> Result<(), TxnError> {
        self.edit(|m| Ok(Model { auto_update: crate::model::AutoUpdate { security }, ..m.clone() }))
    }

    pub fn node_rename(&self, id: &str, name: &str) -> Result<(), TxnError> {
        self.edit(|m| rename_node(m, id, name))
    }

    pub fn node_delete(&self, id: &str) -> Result<(), TxnError> {
        self.edit(|m| delete_node(m, id))
    }

    pub fn group_rename(&self, id: &str, name: &str) -> Result<(), TxnError> {
        self.edit(|m| rename_group(m, id, name))
    }

    pub fn group_delete(&self, id: &str) -> Result<(), TxnError> {
        self.edit(|m| delete_group(m, id))
    }

    pub fn group_select(&self, id: &str, node: Option<&str>) -> Result<(), TxnError> {
        self.edit(|m| select_group(m, id, node))
    }

    pub fn group_countries(&self, id: &str, countries: &[String]) -> Result<(), TxnError> {
        self.edit(|m| set_group_countries(m, id, countries))
    }

    pub fn chain_delete(&self, id: &str) -> Result<(), TxnError> {
        self.edit(|m| delete_chain(m, id))
    }

    /// 设、清自己的回显地址（D136）。引擎配置不变，配置事务只保存、不做健康检查，所以保存前先经每条生效线路
    /// 试一次新的样子（设了就访问新地址拿出口 IP，清空就是公共检测地址的延迟测试）：不通就什么都不改
    /// （`echo_unreachable`、`health_check_failed`）。保存以后马上对一次时
    pub fn set_echo(&self, url: Option<&str>) -> Result<(), TxnError> {
        let base = self.editable()?;
        let new = set_echo_url(&base, url)?;
        if new.echo_url == base.echo_url {
            return Ok(());
        }
        if self.health_check(&new, false).is_err() {
            let e = if new.echo_url.is_some() {
                TxnError::new("echo_unreachable")
            } else {
                TxnError::new("health_check_failed")
            };
            log(format!("自己的回显地址没有改：经现在的线路试新的设置没有通（{}）", e.code));
            return Err(e);
        }
        self.apply_unchanged(new, base)?;
        log(if url.is_some_and(|u| !u.trim().is_empty()) {
            "设了自己的回显地址"
        } else {
            "清除了自己的回显地址"
        });
        self.clock_want_sync();
        Ok(())
    }

    pub fn subscription_set(&self, id: &str, on: bool) -> Result<(), TxnError> {
        self.edit(|m| set_auto_update(m, id, on))
    }

    /// 整张分流规则表换掉（D99），照常走配置事务。规则线路查不通不回滚（§8.6）
    pub fn split_set(&self, rules: Vec<SplitInput>) -> Result<(), TxnError> {
        self.edit(|m| put_split(m, rules))
    }

    /// 返回线路的 id 和它的提示
    pub fn chain_put(&self, id: Option<&str>, name: &str, hops: &[String]) -> Result<(String, Vec<Issue>), TxnError> {
        let base = self.editable()?;
        let (new, id, issues) = put_chain(&base, id, name, hops)?;
        self.apply_unchanged(new, base)?;
        Ok((id, issues))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> Model {
        crate::load(include_str!("../../../sim/model.json")).unwrap()
    }

    fn code(r: Result<impl std::fmt::Debug, TxnError>) -> (String, Vec<Ref>) {
        let e = r.unwrap_err();
        (e.code, e.refs)
    }

    #[test]
    fn echo_url_set_and_cleared() {
        let m = model();
        let n = set_echo_url(&m, Some("  http://198.51.100.20:8080/ip ")).unwrap();
        assert_eq!(n.echo_url.as_deref(), Some("http://198.51.100.20:8080/ip"));
        assert_eq!(Model { echo_url: m.echo_url.clone(), ..n.clone() }, m, "只改回显地址");
        assert_eq!(set_echo_url(&n, None).unwrap().echo_url, None);
        assert_eq!(set_echo_url(&n, Some("  ")).unwrap().echo_url, None);
        for bad in ["https://198.51.100.20/", "198.51.100.20", "http://h/ a", "http://h/\nHost: x"] {
            assert_eq!(code(set_echo_url(&m, Some(bad))).0, "echo_url_invalid", "{bad:?}");
        }
    }

    #[test]
    fn renames_validate_names_and_targets() {
        let m = model();
        let n = rename_node(&m, "vpsa", "  新名字 ").unwrap();
        assert_eq!(n.node("vpsa").unwrap().name, "新名字");
        assert!(!has_errors(&check(&n)));
        for bad in ["", "   ", "a\nb", &"x".repeat(65)] {
            assert_eq!(code(rename_node(&m, "vpsa", bad)).0, "name_invalid", "{bad:?}");
            assert_eq!(code(rename_group(&m, "g-entry", bad)).0, "name_invalid");
            assert_eq!(code(put_chain(&m, None, bad, &["g-entry".into()])).0, "name_invalid");
        }
        assert_eq!(code(rename_node(&m, "nope", "x")).0, "no_such_node");
        assert_eq!(rename_group(&m, "g-exit", "出口 2").unwrap().group("g-exit").unwrap().name, "出口 2");
        assert_eq!(code(rename_group(&m, "nope", "x")).0, "no_such_group");
    }

    #[test]
    fn group_countries_are_normalized_checked_and_kept_while_pinned() {
        let m = model();
        let set = set_group_countries(&m, "g-exit", &[" de".into(), "JP".into(), "DE".into()]).unwrap();
        assert_eq!(set.group("g-exit").unwrap().exit_countries, vec!["DE".to_string(), "JP".to_string()]);
        let cleared = set_group_countries(&set, "g-exit", &[]).unwrap();
        assert!(cleared.group("g-exit").unwrap().exit_countries.is_empty());
        assert_eq!(code(set_group_countries(&m, "nope", &["DE".into()])).0, "no_such_group");
        for bad in ["D", "DEU", "ZZ", "1A", "D\u{e9}"] {
            let e = set_group_countries(&m, "g-exit", &[bad.into()]).unwrap_err();
            assert_eq!(e.code, "invalid_model", "{bad}");
            assert_eq!(e.issues[0].code, "group_countries_invalid", "{bad}");
        }
        let many: Vec<String> = (0..=crate::check::MAX_EXIT_COUNTRIES)
            .map(|i| format!("{}{}", (b'A' + (i / 26) as u8) as char, (b'A' + (i % 26) as u8) as char))
            .collect();
        assert_eq!(set_group_countries(&m, "g-exit", &many).unwrap_err().issues[0].code, "group_countries_invalid");
        // 固定节点、取消固定都不动国家限制
        let mut two = set.clone();
        let mut b2 = two.node("vpsb").unwrap().clone();
        b2.id = "vpsb2".into();
        two.nodes.push(b2);
        two.groups[1].members = vec!["vpsb".into(), "vpsb2".into()];
        let pinned = select_group(&two, "g-exit", Some("vpsb2")).unwrap();
        let g = pinned.group("g-exit").unwrap();
        assert_eq!((g.country_filter(), g.exit_countries.len()), (None, 2));
        let auto = select_group(&pinned, "g-exit", None).unwrap();
        assert_eq!(auto.group("g-exit").unwrap().country_filter().map(<[String]>::len), Some(2));
    }

    #[test]
    fn group_select_pins_and_unpins() {
        let mut m = model();
        let mut b2 = m.node("vpsb").unwrap().clone();
        b2.id = "vpsb2".into();
        m.nodes.push(b2);
        m.groups[1].members = vec!["vpsb".into(), "vpsb2".into()];
        m.groups[1].policy = Policy::Latency;
        assert!(!has_errors(&check(&m)));
        let pinned = select_group(&m, "g-exit", Some("vpsb2")).unwrap();
        let g = pinned.group("g-exit").unwrap();
        assert_eq!((g.policy, g.selected.as_deref()), (Policy::Manual, Some("vpsb2")));
        assert!(!has_errors(&check(&pinned)));
        let auto = select_group(&pinned, "g-exit", None).unwrap();
        let g = auto.group("g-exit").unwrap();
        assert_eq!((g.policy, g.selected.as_deref()), (Policy::Latency, None));
        assert_eq!(code(select_group(&m, "nope", Some("vpsb"))).0, "no_such_group");
        let (c, refs) = code(select_group(&m, "g-exit", Some("vpsa")));
        assert_eq!((c.as_str(), refs), ("node_not_in_group", vec![r("group", "g-exit")]));
        assert_eq!(code(select_group(&m, "g-exit", Some("nope"))).0, "node_not_in_group");
        // 只有一个节点：可以固定（本来就只能用它），改回自动没有意义
        assert!(select_group(&m, "g-entry", Some("vpsa")).is_ok());
        assert_eq!(code(select_group(&m, "g-entry", None)).0, "group_single_node");
        // 固定用的节点不能删，先换别的或者改回自动
        let (c, refs) = code(delete_node(&pinned, "vpsb2"));
        assert_eq!((c.as_str(), refs), ("node_pinned", vec![r("group", "g-exit")]));
        assert!(delete_node(&auto, "vpsb2").is_ok());
        // 固定的选择只能在手动策略下，而且必须是成员
        let mut bad = pinned.clone();
        bad.groups[1].policy = Policy::Latency;
        assert!(check(&bad).iter().any(|i| i.code == "group_selected_invalid"));
        let mut bad = pinned.clone();
        bad.groups[1].selected = Some("vpsa".into());
        assert!(check(&bad).iter().any(|i| i.code == "group_selected_invalid"));
    }

    #[test]
    fn last_node_of_a_group_cannot_be_deleted() {
        let m = model();
        let (c, refs) = code(delete_node(&m, "vpsb"));
        assert_eq!(c, "node_last_in_group");
        assert_eq!(refs, [r("group", "g-exit"), r("chain", "c2"), r("chain", "c3"), r("chain", "c4")]);
        // 群组里还有别的节点：可以删，群组里也去掉它
        let mut m2 = m.clone();
        m2.groups.iter_mut().find(|g| g.id == "g-exit").unwrap().members.push("vpsa".into());
        let n = delete_node(&m2, "vpsb").unwrap();
        assert!(n.node("vpsb").is_none());
        assert_eq!(n.group("g-exit").unwrap().members, ["vpsa"]);
        assert!(!has_errors(&check(&n)));
        assert_eq!(code(delete_node(&m, "nope")).0, "no_such_node");
    }

    #[test]
    fn groups_in_use_cannot_be_deleted_and_take_their_nodes_and_subscription() {
        let m = model();
        let (c, refs) = code(delete_group(&m, "g-entry"));
        assert_eq!((c.as_str(), refs), ("group_in_use", vec![r("chain", "c1"), r("chain", "c2")]));
        // 没有线路用的群组：连同只属于它的节点和它的订阅一起删
        let mut m2 = m.clone();
        m2.groups.push(crate::model::Group {
            id: "sub-1".into(),
            name: "订阅".into(),
            members: vec!["vpsa-hy2".into(), "vpsa".into()],
            policy: crate::model::Policy::Latency,
            selected: None,
            exit_countries: Vec::new(),
        });
        m2.subscriptions.push(crate::model::Subscription {
            id: "sub-1".into(),
            name: "订阅".into(),
            url: "https://example.com/s".into(),
            group: "sub-1".into(),
            userinfo: None,
            updated: None,
            auto_update: true,
            dropped: vec![],
        });
        m2.chains.retain(|c| c.id != "c4");
        m2.groups.retain(|g| g.id != "g-entry-hy2");
        // 定时更新开关（D89）：只改这一项；没有这个订阅时拒绝
        let off = set_auto_update(&m2, "sub-1", false).unwrap();
        assert!(!off.subscriptions[0].auto_update && off.subscriptions[0].url == m2.subscriptions[0].url);
        assert_eq!(set_auto_update(&off, "sub-1", true).unwrap(), m2);
        assert_eq!(code(set_auto_update(&m2, "nope", false)).0, "no_such_subscription");
        let n = delete_group(&m2, "sub-1").unwrap();
        assert!(n.group("sub-1").is_none() && n.subscriptions.is_empty());
        assert!(n.node("vpsa-hy2").is_none(), "只属于它的节点一起删");
        assert!(n.node("vpsa").is_some(), "别的群组还在用的节点留着");
        assert!(!has_errors(&check(&n)));
        assert_eq!(code(delete_group(&m, "nope")).0, "no_such_group");
    }

    #[test]
    fn chains_are_created_replaced_and_validated() {
        let m = model();
        let (n, id, issues) = put_chain(&m, None, "新线路", &["g-entry-reality".into(), "g-exit".into()]).unwrap();
        assert_eq!(id, "line-1");
        assert_eq!(n.chain("line-1").unwrap().hops, ["g-entry-reality", "g-exit"]);
        assert!(issues.iter().all(|i| i.object == "line-1"));
        let (n2, id2, issues) = put_chain(&n, None, "单跳", &["g-entry".into()]).unwrap();
        assert_eq!(id2, "line-2");
        assert!(issues.iter().any(|i| i.code == "single_hop_sees_both"));
        // 换掉一条现有的
        let (n3, id3, _) = put_chain(&n2, Some("c2"), "多跳 2", &["g-entry-hy2".into(), "g-exit".into()]).unwrap();
        assert_eq!(id3, "c2");
        assert_eq!(n3.chain("c2").unwrap().hops[0], "g-entry-hy2");
        assert_eq!(n3.chains.len(), n2.chains.len());
        // 不合格的
        assert_eq!(code(put_chain(&m, None, "x", &[])).0, "chain_hops_invalid");
        assert_eq!(code(put_chain(&m, None, "x", &vec!["g-exit".to_string(); 9])).0, "chain_hops_invalid");
        let (c, refs) = code(put_chain(&m, None, "x", &["g-entry".into(), "nope".into(), "nada".into()]));
        assert_eq!((c.as_str(), refs), ("no_such_group", vec![r("group", "nope"), r("group", "nada")]));
        assert_eq!(code(put_chain(&m, Some("nope"), "x", &["g-entry".into()])).0, "no_such_chain");
        // 第一跳的节点没有 IPv4（D6、D115）：照样能建，带着提示（只在给 IPv6 的网络上能用）
        let mut m6 = m.clone();
        m6.nodes.iter_mut().find(|n| n.id == "vpsb").unwrap().addresses = vec!["2001:db8::20".parse().unwrap()];
        let (_, _, issues) = put_chain(&m6, None, "x", &["g-exit".into()]).unwrap();
        assert!(issues.iter().any(|i| i.code == "entry_ipv6_only" && i.level == crate::check::Level::Warning));
    }

    #[test]
    fn chains_in_use_cannot_be_deleted() {
        let mut m = model();
        let (c, refs) = code(delete_chain(&m, "c2"));
        assert_eq!((c.as_str(), refs), ("chain_in_use", vec![r("active", "c2"), r("system", "c2")]));
        m.segments[0].chain = Some("c3".into());
        assert_eq!(code(delete_chain(&m, "c3")).1, [r("segment", "home")]);
        let n = delete_chain(&m, "c4").unwrap();
        assert!(n.chain("c4").is_none() && !has_errors(&check(&n)));
        assert_eq!(code(delete_chain(&m, "nope")).0, "no_such_chain");
    }

    fn split_in(name: &str, chain: &str) -> SplitInput {
        SplitInput {
            id: None,
            name: name.into(),
            chain: chain.into(),
            domains: vec![],
            suffixes: vec![],
            keywords: vec![],
            cidrs: vec![],
        }
    }

    #[test]
    fn split_tables_are_normalized_validated_and_numbered() {
        let m = model();
        let mut a = split_in(" 视频 ", "c3");
        a.suffixes = vec!["*.Example.COM".into(), ".example.com".into(), "example.com.".into()];
        a.domains = vec![" WWW.Site.Test ".into()];
        a.keywords = vec!["Video".into()];
        a.cidrs = vec!["203.0.113.77/24".into(), "198.51.100.1".into(), "2001:DB8::1".into()];
        let mut b = split_in("工作", "c1");
        b.id = Some("rule-1".into());
        b.cidrs = vec!["10.0.0.0/8".into()];
        let n = put_split(&m, vec![a, b]).unwrap();
        let rs = &n.split_rules;
        // 给了 id 的沿用；没给的分配一个不撞的
        assert_eq!((rs[0].id.as_str(), rs[1].id.as_str()), ("rule-2", "rule-1"));
        assert_eq!(rs[0].name, "视频");
        assert_eq!(rs[0].suffixes, ["example.com"]);
        assert_eq!(rs[0].domains, ["www.site.test"]);
        assert_eq!(rs[0].keywords, ["video"]);
        assert_eq!(rs[0].cidrs, ["203.0.113.0/24", "198.51.100.1/32", "2001:db8::1/128"]);
        assert!(!has_errors(&check(&n)));
        // 线路不存在、名字不合格、条目不合格、空规则
        assert_eq!(
            code(put_split(&m, vec![split_in("a", "nope")])),
            ("no_such_chain".into(), vec![r("chain", "nope")])
        );
        let mut x = split_in("", "c1");
        x.suffixes = vec!["a.test".into()];
        assert_eq!(code(put_split(&m, vec![x])).0, "name_invalid");
        let e = put_split(&m, vec![split_in("空的", "c1")]).unwrap_err();
        assert_eq!((e.code.as_str(), e.issues[0].code), ("invalid_model", "split_rule_empty"));
        let mut x = split_in("坏的", "c1");
        x.domains = vec!["private.example".into(), "bad name.example".into()];
        let e = put_split(&m, vec![x]).unwrap_err();
        assert_eq!((e.issues[0].code, e.issues[0].detail.as_str()), ("split_domain_invalid", "domains[1]"));
        // 清空
        assert!(put_split(&n, vec![]).unwrap().split_rules.is_empty());
        // 太多
        let many = (0..=crate::check::SPLIT_MAX_RULES).map(|i| split_in(&format!("r{i}"), "c1")).collect();
        assert_eq!(code(put_split(&m, many)).0, "split_too_many");
    }

    #[test]
    fn lines_used_by_split_rules_cannot_be_deleted() {
        let m = model();
        let mut a = split_in("视频", "c3");
        a.suffixes = vec!["example.com".into()];
        let n = put_split(&m, vec![a]).unwrap();
        let id = n.split_rules[0].id.clone();
        assert_eq!(code(delete_chain(&n, "c3")), ("chain_in_split".into(), vec![r("split", &id)]));
        // 当前线路同时被规则用着：照旧是 chain_in_use，使用方里两个都有
        let mut a = split_in("全部", "c2");
        a.suffixes = vec!["example.org".into()];
        let n2 = put_split(&m, vec![a]).unwrap();
        let (c, refs) = code(delete_chain(&n2, "c2"));
        assert_eq!(c, "chain_in_use");
        assert!(refs.contains(&r("active", "c2")) && refs.contains(&r("split", &n2.split_rules[0].id)));
        // 规则删掉以后可以
        let n = put_split(&n, vec![]).unwrap();
        assert!(delete_chain(&n, "c3").is_ok());
    }

    /// 首次配置建的线路（当前线路、system_chain 都是它），之后又导入了一个节点、切到了另一条线路
    fn switched_after_first_setup(mode: crate::model::Mode) -> Model {
        let mut m = model();
        m.groups.push(crate::model::Group {
            id: "imp-1".into(),
            name: "第一个节点".into(),
            members: vec!["vpsa".into()],
            policy: Policy::Failover,
            selected: None,
            exit_countries: Vec::new(),
        });
        m.chains.push(Chain {
            id: "imp-1-c".into(),
            name: "第一个节点".into(),
            hops: vec!["imp-1".into()],
            exit: None,
        });
        m.exit_mode.active = "imp-1-c".into();
        m.system_chain = "imp-1-c".into();
        assert!(!has_errors(&check(&m)));
        // 切换线路只改 exit_mode.active（switch_line）
        m.exit_mode.active = "c2".into();
        m.exit_mode.mode = mode;
        m
    }

    #[test]
    fn global_mode_first_setup_line_can_be_deleted_after_a_switch() {
        // 全局模式下系统线路就是当前线路（§8.2）：首次配置写下的 system_chain 不再生效，不挡着删这条线路
        let m = switched_after_first_setup(crate::model::Mode::Global);
        let n = delete_chain(&m, "imp-1-c").unwrap();
        assert!(n.chain("imp-1-c").is_none());
        let issues = check(&n);
        assert!(!has_errors(&issues), "{issues:?}");
        // 留下的引用指向现在的线路，配置照样合格
        assert_eq!(n.system_chain, "c2");
        assert_eq!((n.exit_mode.active.as_str(), n.system_line()), ("c2", "c2"));
        // 它的群组没有线路在用了，也能删
        let n2 = delete_group(&n, "imp-1").unwrap();
        assert!(n2.group("imp-1").is_none() && !has_errors(&check(&n2)));
        // 对照：删之前群组被这条线路用着
        assert_eq!(code(delete_group(&m, "imp-1")), ("group_in_use".into(), vec![r("chain", "imp-1-c")]));
        // 当前线路照样删不掉：它也是系统线路
        let (c, refs) = code(delete_chain(&m, "c2"));
        assert_eq!((c.as_str(), refs), ("chain_in_use", vec![r("active", "c2"), r("system", "c2")]));
    }

    #[test]
    fn deleting_a_line_never_moves_the_system_line_or_breaks_the_model() {
        // 每种模式、每条当前线路、每个 system_chain 下删每一条线路：要么拒绝（chain_in_use），要么得到合格的配置，
        // 本机流量走的线路不变（删掉的不会是它）
        use crate::model::{ExitMode, Mode};
        let base = model();
        let ids: Vec<String> = base.chains.iter().map(|c| c.id.clone()).collect();
        let mut deleted = 0;
        for mode in [Mode::Global, Mode::PerSegment] {
            for active in &ids {
                for system in &ids {
                    let mut m = base.clone();
                    m.exit_mode = ExitMode { mode, active: active.clone() };
                    m.system_chain = system.clone();
                    assert!(!has_errors(&check(&m)));
                    for id in &ids {
                        match delete_chain(&m, id) {
                            Ok(n) => {
                                let issues = check(&n);
                                assert!(!has_errors(&issues), "{mode:?} {active} {system} 删 {id}：{issues:?}");
                                assert_eq!(n.system_line(), m.system_line(), "{mode:?} {active} {system} 删 {id}");
                                deleted += 1;
                            }
                            Err(e) => {
                                assert_eq!(e.code, "chain_in_use");
                                assert!(id == active || id == m.system_line(), "{mode:?} {active} {system} 删 {id}");
                            }
                        }
                    }
                }
            }
        }
        assert!(deleted > 0);
    }

    #[test]
    fn per_segment_mode_keeps_its_system_chain() {
        // 按网段模式下 system_chain 是本机流量的线路：照旧删不掉，也不改指别的线路
        let m = switched_after_first_setup(crate::model::Mode::PerSegment);
        assert_eq!(m.system_line(), "imp-1-c");
        let (c, refs) = code(delete_chain(&m, "imp-1-c"));
        assert_eq!((c.as_str(), refs), ("chain_in_use", vec![r("system", "imp-1-c")]));
        let n = delete_chain(&m, "c3").unwrap();
        assert_eq!(n.system_chain, "imp-1-c");
    }
}
