//! 导入节点和订阅（DESIGN.md §11.5、D41、D53）。
//!
//! privd 不自己碰外来数据：每次导入临时启动 privparse（无特权、受资源限制、网络只能经控制面入站），
//! 拿回结构化结果后按固定结构和长度上限再校验一遍，再按配置事务（§11.3）写入。
//! 还没有配置时（首次配置，D76），第一份配置由 privd 自己拼出来，需要联网的部分见 boot.rs。

use super::{log, Daemon, TxnError};
use crate::check::{check, check_scoped, has_errors, Issue, Level, Scope};
use crate::model::{Chain, Group, Model, Node, Policy, Protocol, ShadowTls, SsPlugin, Subscription, Transport};
use crate::parse::{self, fetch::Socks, ImportRequest, ImportResult, ImportedNode, Skipped};
use crate::sandbox;
use crate::singbox;
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(super) const PARSE_TIMEOUT: Duration = Duration::from_secs(60);
/// privparse 输出的上限：比输入大一些（每个节点会带上解析出来的地址）
const MAX_OUTPUT: usize = 16 << 20;
const MAX_FIELD: usize = 4096;
const MAX_CERT: usize = 16384;
/// TLS 的 ALPN 最多几项（D116）
const MAX_ALPN: usize = 8;
const MAX_ADDRS: usize = 16;

#[derive(Debug, Clone, Serialize)]
pub struct PreviewNode {
    /// 节点在新配置里的 id：预览里的提示（`issues` 的 `object`）按它对上是哪个节点
    pub id: String,
    pub name: String,
    pub protocol: &'static str,
    pub host: String,
    pub port: u16,
    /// 开着 ECH 时的公共名称（D117）：预览里写明这个节点经 ECH 连接
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech: Option<String>,
}

/// 导入或更新订阅前给用户看的差异（D41：确认后才应用）
#[derive(Debug, Clone, Serialize, Default)]
pub struct ImportPreview {
    pub format: String,
    pub group: String,
    pub chain: Option<String>,
    pub subscription: Option<String>,
    pub added: Vec<PreviewNode>,
    /// 更新订阅时：被去掉的节点
    pub removed: Vec<PreviewNode>,
    pub unchanged: usize,
    pub skipped: Vec<Skipped>,
    pub userinfo: Option<parse::fetch::UserInfo>,
    /// 新配置的提示（例如第一跳协议容易被识别、单跳），只提示不阻止
    pub issues: Vec<Issue>,
    pub applied: bool,
    /// 首次配置做了引导解析时：用的哪种解析、放行过哪些地址（D76）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<super::boot::BootstrapReport>,
    /// 更新订阅时：群组固定用的那个节点不在新的订阅里了，群组改回自动
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unpinned: bool,
    /// 更新订阅时：对应上、地址换了的节点（带域名的节点重新解析出的地址和原来的没有交集）
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub readdressed: Vec<PreviewNode>,
    /// 更新订阅时：节点有变化（新增、移除、换了地址），应用才有意义。只差名字、流量和到期信息时是 false
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub changed: bool,
    /// 更新订阅时：订阅里还有、用户删掉了的节点个数（保持删除，D89）
    #[serde(skip_serializing_if = "is_zero")]
    pub still_deleted: usize,
    /// 管理界面按"应用"时没有有效的预览（过期了、用过了、锁定过）：重新拉取了，这是新的预览，没有应用，要再确认一次
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub refetched: bool,
    /// 给用户的一句说明（码，界面翻译）：例如只导入了只做内层的节点，要加到某条线路后面（`inner_only_added`）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

pub(super) fn preview_node(n: &Node) -> PreviewNode {
    PreviewNode {
        id: n.id.clone(),
        name: n.name.clone(),
        protocol: n.protocol.kind(),
        host: n.host.clone().unwrap_or_else(|| n.addresses.first().map(|a| a.to_string()).unwrap_or_default()),
        port: n.port,
        ech: crate::ech::shown_public_name(n),
    }
}

/// 节点的"身份"：判断订阅更新前后是不是同一个节点（§11.5、D89）。协议和参数、端口，加上域名；没有域名的
/// （地址直接写成 IP 的节点，to_nodes 里 host 是 None）加上排好序的地址。以前没有域名时身份里就没有地址：机场常给的
/// "同一组口令和端口、不同的 IP"被认成同一个节点，差异里看不出换了服务器，固定用的节点会被挪到另一台服务器上
/// （docs/sim-findings.md 发现 33）
fn identity(n: &Node) -> String {
    let place = match &n.host {
        Some(h) => format!("host={}", h.trim_end_matches('.').to_ascii_lowercase()),
        None => {
            let mut a = n.addresses.clone();
            a.sort();
            a.dedup();
            format!("addr={}", a.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(","))
        }
    };
    let protocol = serde_json::to_string(&without_ech_config(&n.protocol)).unwrap_or_default();
    format!("{}|{place}|{}|{protocol}", n.protocol.kind(), n.port)
}

/// 身份里不算 ECH 配置本身（D117）：CDN 定期换 ECH 的密钥，换了配置还是同一个节点（开不开 ECH、查询的名字算）
fn without_ech_config(p: &Protocol) -> Protocol {
    let mut p = p.clone();
    if let Some(e) = tls_mut(&mut p).and_then(|t| t.ech.as_mut()) {
        e.config.clear();
    }
    p
}

pub(super) fn tls_mut(p: &mut Protocol) -> Option<&mut crate::model::Tls> {
    match p {
        Protocol::Trojan { tls, .. } | Protocol::Anytls { tls, .. } => Some(tls),
        Protocol::Vmess { tls, .. } | Protocol::Vless { tls, .. } | Protocol::Http { tls, .. } => tls.as_mut(),
        Protocol::Shadowsocks { .. }
        | Protocol::VlessReality { .. }
        | Protocol::Hysteria2 { .. }
        | Protocol::Tuic { .. }
        | Protocol::Hysteria { .. }
        | Protocol::Snell { .. }
        | Protocol::Wireguard { .. }
        | Protocol::Tailscale { .. }
        | Protocol::Openvpn { .. }
        | Protocol::Openconnect { .. }
        | Protocol::Socks { .. }
        | Protocol::Ssh { .. } => None,
    }
}

/// OpenVPN 的账号（D121）：`.ovpn` 里有 `auth-user-pass`、没内嵌账号时，管理界面随导入请求交来。
/// 只在 privd 里用（不交给 privparse），随配置加密保存；Debug 不打印口令
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Account(..)")
    }
}

/// 要账号的 OpenVPN 节点（privparse 把用户名、口令留成空字符串）
fn wants_account(p: &Protocol) -> bool {
    matches!(p, Protocol::Openvpn { username: Some(u), password: Some(pw), .. } if u.is_empty() || pw.is_empty())
}

/// 把账号填进要账号的 OpenVPN 节点；没有账号的跳过（`ovpn_credentials_required`）
fn fill_account(imported: &mut Vec<ImportedNode>, skipped: &mut Vec<Skipped>, account: Option<&Account>) {
    let account = account.filter(|a| !a.username.trim().is_empty() && !a.password.is_empty());
    imported.retain_mut(|n| {
        if !wants_account(&n.protocol) {
            return true;
        }
        let Some(a) = account else {
            skipped.push(Skipped { name: parse::clean_name(&n.name), reason: "ovpn_credentials_required".into() });
            return false;
        };
        if let Protocol::Openvpn { username, password, .. } = &mut n.protocol {
            *username = Some(a.username.trim().to_string());
            *password = Some(a.password.clone());
        }
        true
    });
}

/// 订阅更新时（D121）：要账号的 OpenVPN 节点沿用群组里原来的节点的账号
fn carry_over_account(old: &[Node], imported: &mut Vec<ImportedNode>, skipped: &mut Vec<Skipped>) {
    let account = old.iter().find_map(|n| match &n.protocol {
        Protocol::Openvpn { username: Some(u), password: Some(p), .. } if !u.is_empty() && !p.is_empty() => {
            Some(Account { username: u.clone(), password: p.clone() })
        }
        _ => None,
    });
    fill_account(imported, skipped, account.as_ref());
}

/// 只做内层的节点（SOCKS5、HTTP、SSH，D121）：和别的节点混在一起、或者群组正做着某条线路的第一跳（`first_hop`）
/// 时跳过（`inner_only_mixed`），群组做第一跳时会出错。返回剩下的节点是不是全是这类节点（导入、订阅更新共用）
fn keep_inner_only(imported: &mut Vec<ImportedNode>, skipped: &mut Vec<Skipped>, first_hop: bool) -> bool {
    let inner = imported.iter().filter(|n| n.protocol.inner_only()).count();
    if inner == 0 {
        return false;
    }
    if inner < imported.len() || first_hop {
        imported.retain(|n| {
            let keep = !n.protocol.inner_only();
            if !keep {
                skipped.push(Skipped { name: parse::clean_name(&n.name), reason: "inner_only_mixed".into() });
            }
            keep
        });
        return false;
    }
    true
}

/// 订阅更新时（D89、D117）：这次没查到 ECH 配置的节点，沿用群组里同一个节点存着的配置
fn carry_over_ech(old: &[Node], imported: &mut [ImportedNode]) {
    for n in imported.iter_mut() {
        if !n.protocol.tls().and_then(|t| t.ech.as_ref()).is_some_and(|e| e.config.is_empty()) {
            continue;
        }
        let id = identity(&imported_node("probe".into(), n.clone()));
        let stored = old.iter().find(|o| identity(o) == id).and_then(|o| o.protocol.tls()?.ech.clone());
        if let (Some(e), Some(s)) = (tls_mut(&mut n.protocol).and_then(|t| t.ech.as_mut()), stored) {
            e.config = s.config;
        }
    }
}

/// 节点身份的摘要（SHA-256，十六进制）：用户删掉的订阅节点记它（Subscription.dropped）。身份里有凭据，
/// 配置里只存摘要，不存第二份
pub(super) fn node_digest(n: &Node) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, identity(n).as_bytes());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// 订阅更新前后节点的对应（D89；手动更新和定时更新都用它）
#[derive(Debug, Default)]
pub(super) struct Correspondence {
    /// 群组新的成员，按顺序：对应上的沿用原来的 id 和原来的先后，新节点按订阅里的顺序排在后面
    pub members: Vec<Node>,
    pub added: Vec<Node>,
    pub removed: Vec<Node>,
    /// 对应上、地址换了的：带域名的节点新解析出的地址和原来的没有交集
    pub readdressed: Vec<Node>,
    /// 对应上的个数（含换了地址的）
    pub kept: usize,
}

/// `old`：群组现在的成员（按顺序）；`fresh`：这次拉到的（订阅里的顺序，id 是临时的）；`taken`：配置里已有的节点 id。
/// 一一对应：订阅里重复的节点，第二个算新节点。新节点的 id 是 `<群组>-<n>`，不和 taken 重复（这次去掉的节点的 id
/// 也在 taken 里，不会马上给别的服务器用）
pub(super) fn correspond(group: &str, old: &[Node], fresh: Vec<Node>, taken: &BTreeSet<String>) -> Correspondence {
    let old_ids: Vec<String> = old.iter().map(identity).collect();
    let mut matched: Vec<Option<Node>> = vec![None; old.len()];
    let mut unmatched = Vec::new();
    for f in fresh {
        let id = identity(&f);
        match (0..old.len()).find(|&i| matched[i].is_none() && old_ids[i] == id) {
            Some(i) => matched[i] = Some(f),
            None => unmatched.push(f),
        }
    }
    let mut c = Correspondence::default();
    for (o, f) in old.iter().zip(matched) {
        let Some(f) = f else {
            c.removed.push(o.clone());
            continue;
        };
        // 带域名的节点：新解析出的地址和原来的有交集就沿用原来的（引擎配置和 guard 的集合都不变）；没有交集才换成新的。
        // 地址写成 IP 的节点身份里就有地址，对应上的地址一样，沿用原来的先后
        let same_place = o.host.is_none() || f.addresses.iter().any(|a| o.addresses.contains(a));
        let n = Node {
            id: o.id.clone(),
            // 用户在设备上改过名字：沿用用户的
            name: if o.renamed { o.name.clone() } else { f.name },
            renamed: o.renamed,
            addresses: if same_place { o.addresses.clone() } else { f.addresses },
            // 协议和参数、端口、域名：身份一样，就是原来的
            host: o.host.clone(),
            port: o.port,
            protocol: o.protocol.clone(),
            // 用户在设备上记的（运营商、出口能不能用 IPv6）：订阅里没有，沿用
            operator: o.operator.clone(),
            exit_ipv6: o.exit_ipv6,
        };
        if !same_place {
            c.readdressed.push(n.clone());
        }
        c.kept += 1;
        c.members.push(n);
    }
    let mut used = taken.clone();
    for mut f in unmatched {
        f.id = (1..).map(|k| format!("{group}-{k}")).find(|id| !used.contains(id)).unwrap();
        used.insert(f.id.clone());
        c.added.push(f.clone());
        c.members.push(f);
    }
    c
}

/// 一次订阅更新算出来的东西（手动更新、定时更新共用）
pub(super) struct Plan {
    pub new: Model,
    pub preview: ImportPreview,
    /// 节点和原来的完全一样（成员、先后、地址、参数），只差名字。流量、到期信息、更新时间另算
    pub same_nodes: bool,
    /// 这次更新新出现的提示（new_issues）
    pub new_issues: Vec<Issue>,
}

/// 在 `base` 上算出订阅 `id` 更新以后的配置（拉取的结果是 `r`，`now` 记成更新时间）。没有可用节点、校验有错误时是 Err
pub(super) fn plan_update(base: &Model, id: &str, r: ImportResult, now: Option<u64>) -> Result<Plan, TxnError> {
    let sub = base.subscriptions.iter().find(|s| s.id == id).ok_or_else(|| TxnError::new("no_such_subscription"))?;
    if !r.ok {
        return Err(TxnError::new(r.error.unwrap_or_else(|| "import_failed".into())));
    }
    let mut skipped = r.skipped;
    let mut imported = r.nodes;
    let old: Vec<Node> = base
        .group(&sub.group)
        .map(|g| g.members.iter().filter_map(|id| base.node(id).cloned()).collect())
        .unwrap_or_default();
    carry_over_ech(&old, &mut imported);
    carry_over_account(&old, &mut imported, &mut skipped);
    // 与导入时相同（D121）；群组做着某条线路的第一跳时只做内层的节点全部跳过
    let first_hop = base.chains.iter().any(|c| c.hops.first() == Some(&sub.group));
    keep_inner_only(&mut imported, &mut skipped, first_hop);
    let fetched = to_nodes(&sub.group, imported, &mut skipped);
    // 用户删掉的节点（dropped 里有它身份的摘要）：不再加回来，也不算移除
    let seen: BTreeSet<String> = fetched.iter().map(node_digest).collect();
    let (fresh, still_deleted): (Vec<Node>, Vec<Node>) =
        fetched.into_iter().partition(|n| !sub.dropped.contains(&node_digest(n)));
    if fresh.is_empty() {
        return Err(TxnError { code: "no_usable_nodes".into(), skipped, ..Default::default() });
    }
    let taken: BTreeSet<String> = base.nodes.iter().map(|n| n.id.clone()).collect();
    let c = correspond(&sub.group, &old, fresh, &taken);
    let removed: BTreeSet<String> = c.removed.iter().map(|n| n.id.clone()).collect();
    let mut new = base.clone();
    // 节点表：对应上的就地换成新的（名字、地址），去掉的删掉（别的群组还在用的留着），新节点排在后面
    let elsewhere = |nid: &str| base.groups.iter().any(|g| g.id != sub.group && g.members.iter().any(|x| x == nid));
    new.nodes = base
        .nodes
        .iter()
        .filter(|n| !removed.contains(&n.id) || elsewhere(&n.id))
        .map(|n| c.members.iter().find(|x| x.id == n.id).unwrap_or(n).clone())
        .collect();
    new.nodes.extend(c.added.iter().cloned());
    let mut unpinned = false;
    if let Some(g) = new.groups.iter_mut().find(|g| g.id == sub.group) {
        g.members = c.members.iter().map(|n| n.id.clone()).collect();
        // 用户固定用的节点：还在（对应上了，id 不变）就接着用它；不在了改回自动，预览里写明（与手动更新相同）
        if g.selected.as_ref().is_some_and(|p| removed.contains(p)) {
            g.selected = None;
            g.policy = if g.members.len() > 1 { Policy::Latency } else { Policy::Failover };
            unpinned = true;
        }
    }
    if let Some(s) = new.subscriptions.iter_mut().find(|s| s.id == id) {
        s.userinfo = r.userinfo.clone();
        s.updated = now;
        // 机场已经不给的节点，用户删掉它的记录也不用留了
        s.dropped.retain(|d| seen.contains(d));
    }
    let issues = check(&new);
    if has_errors(&issues) {
        return Err(TxnError { code: "invalid_model".into(), issues, ..Default::default() });
    }
    let new_issues = new_issues(base, &new);
    // 预览里的提示：新出现的那些，订阅是明文 http 的再加上这一条（定时更新因为它等待确认，D73）
    let mut shown = new_issues.clone();
    shown.extend(issues.into_iter().filter(|i| i.code == "subscription_plain_http" && i.object == id));
    let same_nodes = c.added.is_empty() && c.removed.is_empty() && c.readdressed.is_empty();
    let preview = ImportPreview {
        format: r.format,
        group: sub.group.clone(),
        subscription: Some(id.into()),
        added: c.added.iter().map(preview_node).collect(),
        removed: c.removed.iter().map(preview_node).collect(),
        readdressed: c.readdressed.iter().map(preview_node).collect(),
        unchanged: c.kept - c.readdressed.len(),
        changed: !same_nodes,
        still_deleted: still_deleted.len(),
        skipped,
        userinfo: r.userinfo,
        issues: shown,
        unpinned,
        ..Default::default()
    };
    Ok(Plan { new, preview, same_nodes, new_issues })
}

/// 同 plan_update，更新时间记成现在（墙上的时钟只用来显示，privd/tests/monotonic.rs）
pub(super) fn plan_update_now(base: &Model, id: &str, r: ImportResult) -> Result<Plan, TxnError> {
    plan_update(base, id, r, crate::model::unix_now())
}

/// 一条提示归谁（D89）：节点的提示归到节点所在的群组（新节点的 id 是新编的，只能按群组比；不在任何群组里的按节点），
/// 线路、订阅的提示归它自己，其余的按对象
fn owners(m: &Model, scope: Scope, i: &Issue) -> Vec<String> {
    match scope {
        Scope::Node => {
            let g: Vec<String> =
                m.groups.iter().filter(|g| g.members.contains(&i.object)).map(|g| format!("group:{}", g.id)).collect();
            if g.is_empty() {
                vec![format!("node:{}", i.object)]
            } else {
                g
            }
        }
        Scope::Chain => vec![format!("chain:{}", i.object)],
        Scope::Subscription => vec![format!("subscription:{}", i.object)],
        Scope::Model => vec![format!("model:{}", i.object)],
    }
}

/// `new` 里有、`old` 里没有的提示（注意、风险两级）：按（提示的代码，所属的群组或线路）比较（D89）。
/// 例如第一跳的群组里以前没有可识别的协议，这次出现了一个；群组里以前没有局域网地址、不校验证书的节点，这次有了
pub(super) fn new_issues(old: &Model, new: &Model) -> Vec<Issue> {
    let before: BTreeSet<(&'static str, String)> = check_scoped(old)
        .into_iter()
        .filter(|(_, i)| i.level != Level::Error)
        .flat_map(|(s, i)| owners(old, s, &i).into_iter().map(move |o| (i.code, o)))
        .collect();
    let mut out: Vec<Issue> = Vec::new();
    for (s, i) in check_scoped(new) {
        let fresh = owners(new, s, &i).into_iter().any(|o| !before.contains(&(i.code, o)));
        if i.level != Level::Error && fresh && !out.contains(&i) {
            out.push(i);
        }
    }
    out
}

/// 生成的引擎配置和 guard 的集合都与现在相同（D89 的"没有变化"，§11.3 的只保存）
pub(super) fn engine_same(old: &Model, new: &Model, opt: &singbox::Options) -> bool {
    match (singbox::generate(old, opt), singbox::generate(new, opt)) {
        (Ok(a), Ok(b)) => {
            a == b
                && crate::guard::desired(old, opt.family, opt.kernel)
                    == crate::guard::desired(new, opt.family, opt.kernel)
        }
        _ => false,
    }
}

/// 定时更新怎么处理这次拉到的结果（D89）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    /// 没有变化：只保存流量、到期信息和节点名，引擎不重启
    Unchanged,
    /// 等用户确认（新出现的提示，或者订阅是明文 http）：原有节点保留。带着原因（提示的代码）
    Held(Vec<String>),
    /// 经配置事务应用
    Apply,
}

/// `same_engine`：engine_same 的结果；`plain_http`：订阅地址是 http://（响应在隧道出口之后可能被篡改，D73：
/// 有变化一律等确认，没有变化照样只保存）
pub(super) fn verdict(plan: &Plan, same_engine: bool, plain_http: bool) -> Verdict {
    if plan.same_nodes && same_engine {
        return Verdict::Unchanged;
    }
    let mut codes: Vec<String> = Vec::new();
    if plain_http {
        codes.push("subscription_plain_http".into());
    }
    for i in &plan.new_issues {
        if !codes.iter().any(|c| c == i.code) {
            codes.push(i.code.into());
        }
    }
    if codes.is_empty() {
        Verdict::Apply
    } else {
        Verdict::Held(codes)
    }
}

/// 一次导入里最多这么多个交给 Xray 的节点（D124）：Xray 的入站一共 3000 个（每个节点的每个地址一个），
/// 留给别的订阅和以后的更新
pub(super) const XRAY_IMPORT_LIMIT: usize = 1000;

/// 交给 Xray 的节点（D124）：这台设备没有 Xray 时全部跳过（xray_missing）；超过一次导入的上限的跳过（xray_import_limit）
fn limit_xray(r: &mut ImportResult, ready: bool) {
    let mut n = 0;
    let mut keep = |name: &str, p: &Protocol, skipped: &mut Vec<Skipped>| {
        if !p.xray() {
            return true;
        }
        n += 1;
        if !ready {
            skipped.push(Skipped { name: parse::clean_name(name), reason: "xray_missing".into() });
            return false;
        }
        if n > XRAY_IMPORT_LIMIT {
            skipped.push(Skipped { name: parse::clean_name(name), reason: "xray_import_limit".into() });
            return false;
        }
        true
    };
    let (mut nodes, mut unresolved) = (std::mem::take(&mut r.nodes), std::mem::take(&mut r.unresolved));
    nodes.retain(|x| keep(&x.name, &x.protocol, &mut r.skipped));
    unresolved.retain(|x| keep(&x.name, &x.protocol, &mut r.skipped));
    (r.nodes, r.unresolved) = (nodes, unresolved);
}

/// privparse 的结果是不可信的：检查结构和长度，任何一项超限就整个拒绝。
fn validate(r: &ImportResult) -> Result<(), &'static str> {
    let short = |s: &str| s.len() <= MAX_FIELD;
    if r.nodes.len() + r.unresolved.len() > parse::MAX_NODES || r.skipped.len() > 4 * parse::MAX_NODES {
        return Err("too_many");
    }
    if !short(&r.format) || r.subscription_url.as_ref().is_some_and(|u| u.len() > 2048) {
        return Err("field_too_long");
    }
    for s in &r.skipped {
        if s.name.chars().count() > parse::MAX_NAME || !short(&s.reason) {
            return Err("field_too_long");
        }
    }
    // ECH 配置的查询结果（D117）：配置照样按 RFC 9849 核对，在用它的地方（检查）
    if r.ech.len() > parse::MAX_ECH_NAMES {
        return Err("too_many");
    }
    for e in &r.ech {
        if !short(&e.name) || e.config.as_ref().is_some_and(|c| c.len() > crate::ech::MAX_LIST * 4 / 3 + 4) {
            return Err("field_too_long");
        }
    }
    // 表单加的节点的主机名解析结果（D121）
    if r.resolved.len() > parse::MAX_RESOLVE {
        return Err("too_many");
    }
    for x in &r.resolved {
        if !short(&x.name) || x.addresses.len() > MAX_ADDRS || x.error.as_ref().is_some_and(|e| !short(e)) {
            return Err("field_too_long");
        }
    }
    for n in &r.nodes {
        if n.name.chars().count() > parse::MAX_NAME
            || !short(&n.host)
            || n.addresses.is_empty()
            || n.addresses.len() > MAX_ADDRS
        {
            return Err("bad_node");
        }
        validate_protocol(&n.protocol)?;
    }
    // 还没解析的节点（首次配置，D76）：地址是要拿去引导解析的名字，先确认它是个正常的主机名
    for n in &r.unresolved {
        if n.name.chars().count() > parse::MAX_NAME || !parse::boot::name_ok(&n.host) {
            return Err("bad_node");
        }
        validate_protocol(&n.protocol)?;
    }
    Ok(())
}

fn validate_protocol(p: &Protocol) -> Result<(), &'static str> {
    let short = |s: &str| s.len() <= MAX_FIELD;
    let mut fields: Vec<&str> = match p {
        Protocol::Shadowsocks { method, password, plugin, shadow_tls, udp_over_tcp: _ } => {
            let mut v: Vec<&str> = vec![method, password];
            match plugin {
                Some(SsPlugin::Obfs { mode, host }) => v.extend([mode.as_str(), host.as_deref().unwrap_or("")]),
                Some(SsPlugin::V2ray { tls: _, host, path, mux: _, certificate }) => {
                    if certificate.as_ref().is_some_and(|c| c.len() > MAX_CERT) {
                        return Err("field_too_long");
                    }
                    v.extend([host.as_deref().unwrap_or(""), path.as_str()]);
                }
                None => {}
            }
            if let Some(ShadowTls { password, server_name, fingerprint, certificate }) = shadow_tls {
                if certificate.as_ref().is_some_and(|c| c.len() > MAX_CERT) {
                    return Err("field_too_long");
                }
                v.extend([password.as_str(), server_name.as_str(), fingerprint.as_str()]);
            }
            v
        }
        Protocol::Tuic {
            uuid,
            password,
            server_name,
            alpn,
            congestion_control,
            udp_relay_mode,
            certificate,
            insecure: _,
        } => {
            if certificate.as_ref().is_some_and(|c| c.len() > MAX_CERT) || alpn.len() > MAX_ALPN {
                return Err("field_too_long");
            }
            let mut v: Vec<&str> = vec![uuid, password, server_name, congestion_control, udp_relay_mode];
            v.extend(alpn.iter().map(String::as_str));
            v
        }
        // TLS 在下面按 p.tls() 统一查
        Protocol::Anytls { password, tls: _ } => vec![password],
        Protocol::Hysteria {
            auth,
            server_name,
            alpn,
            obfs,
            up_mbps: _,
            down_mbps: _,
            hop_ports,
            certificate,
            insecure: _,
        } => {
            if certificate.as_ref().is_some_and(|c| c.len() > MAX_CERT) || alpn.len() > MAX_ALPN {
                return Err("field_too_long");
            }
            let mut v: Vec<&str> =
                vec![auth, server_name, obfs.as_deref().unwrap_or(""), hop_ports.as_deref().unwrap_or("")];
            v.extend(alpn.iter().map(String::as_str));
            v
        }
        Protocol::Snell { version: _, psk, obfs, obfs_host, mode } => {
            vec![psk, obfs.as_deref().unwrap_or(""), obfs_host.as_deref().unwrap_or(""), mode.as_deref().unwrap_or("")]
        }
        Protocol::VlessReality {
            uuid,
            flow,
            server_name,
            public_key,
            short_id,
            fingerprint,
            encryption,
            spider_x,
            mldsa65_verify,
            ..
        } => {
            // VLESS Encryption 的串可以有几个 1184 字节的公钥，单独限长（D124）
            if encryption.as_ref().is_some_and(|e| e.len() > 2 * MAX_FIELD) {
                return Err("field_too_long");
            }
            let mut v: Vec<&str> =
                vec![uuid, flow.as_deref().unwrap_or(""), server_name, public_key, short_id, fingerprint];
            v.extend([spider_x, mldsa65_verify].into_iter().flatten().map(String::as_str));
            v
        }
        Protocol::Trojan { password, .. } => vec![password],
        Protocol::Vmess { uuid, security, .. } => vec![uuid, security],
        Protocol::Vless { uuid, flow, encryption, .. } => {
            if encryption.as_ref().is_some_and(|e| e.len() > 2 * MAX_FIELD) {
                return Err("field_too_long");
            }
            vec![uuid, flow.as_deref().unwrap_or("")]
        }
        Protocol::Hysteria2 { password, server_name, obfs_password, hop_ports, certificate, .. } => {
            if certificate.as_ref().is_some_and(|c| c.len() > MAX_CERT) {
                return Err("field_too_long");
            }
            vec![password, server_name, obfs_password.as_deref().unwrap_or(""), hop_ports.as_deref().unwrap_or("")]
        }
        // privparse 不会给出 Tailscale、OpenConnect 节点：它们只从管理界面的表单来（tailscale_add、
        // openconnect_add），外来数据里出现就是坏的
        Protocol::Tailscale { .. } | Protocol::Openconnect { .. } => return Err("bad_node"),
        Protocol::Openvpn {
            network,
            remotes,
            ca,
            peer_fingerprint,
            cert,
            key,
            username,
            password,
            verify_name,
            verify_name_type,
            tls_wrap,
            data_ciphers,
            data_ciphers_fallback,
            auth,
            mtu: _,
            mss_fix: _,
            compress,
        } => {
            let big = [ca, cert, key].iter().any(|c| c.as_ref().is_some_and(|c| c.len() > MAX_CERT))
                || tls_wrap.as_ref().is_some_and(|w| w.key.len() > MAX_CERT);
            if big || peer_fingerprint.len() > MAX_ADDRS || data_ciphers.len() > MAX_ALPN {
                return Err("field_too_long");
            }
            let mut v: Vec<&str> = vec![network];
            v.extend(remotes.iter().map(|r| r.network.as_str()));
            v.extend(peer_fingerprint.iter().map(String::as_str));
            v.extend(data_ciphers.iter().map(String::as_str));
            v.extend(
                [username, password, verify_name, verify_name_type, data_ciphers_fallback, auth, compress]
                    .into_iter()
                    .flatten()
                    .map(String::as_str),
            );
            if let Some(w) = tls_wrap {
                v.extend([w.mode.as_str(), w.direction.as_deref().unwrap_or("")]);
            }
            v
        }
        Protocol::Socks { username, password } | Protocol::Http { username, password, tls: _ } => {
            [username, password].into_iter().flatten().map(String::as_str).collect()
        }
        Protocol::Ssh { user, password, private_key, private_key_passphrase, host_key } => {
            if private_key.as_ref().is_some_and(|k| k.len() > MAX_CERT) || host_key.len() > MAX_ADDRS {
                return Err("field_too_long");
            }
            let mut v: Vec<&str> = vec![user];
            v.extend([password, private_key_passphrase].into_iter().flatten().map(String::as_str));
            v.extend(host_key.iter().map(String::as_str));
            v
        }
        Protocol::Wireguard { private_key, peer_public_key, pre_shared_key, local_address, awg, .. } => {
            if local_address.len() > MAX_ADDRS {
                return Err("bad_node");
            }
            let mut v: Vec<&str> = vec![private_key, peer_public_key, pre_shared_key.as_deref().unwrap_or("")];
            v.extend(local_address.iter().map(String::as_str));
            // AmneziaWG（D137）：模仿别的协议的包（I1–I5）可以比一般的字段长，内容由配置检查按语法核对
            if let Some(a) = awg {
                if [&a.i1, &a.i2, &a.i3, &a.i4, &a.i5].iter().any(|i| i.as_ref().is_some_and(|i| i.len() > MAX_CERT)) {
                    return Err("field_too_long");
                }
                v.extend([&a.h1, &a.h2, &a.h3, &a.h4].into_iter().flatten().map(String::as_str));
            }
            v
        }
    };
    // TLS、传输（D116）
    if let Some(t) = p.tls() {
        if t.certificate.as_ref().is_some_and(|c| c.len() > MAX_CERT) || t.alpn.len() > MAX_ALPN {
            return Err("field_too_long");
        }
        if t.cert_sha256.len() > MAX_ADDRS || t.verify_names.len() > MAX_ADDRS {
            return Err("field_too_long");
        }
        fields.extend([t.server_name.as_str(), t.fingerprint.as_str()]);
        fields.extend(t.alpn.iter().map(String::as_str));
        fields.extend(t.cert_sha256.iter().chain(&t.verify_names).map(String::as_str));
        if let Some(e) = &t.ech {
            if e.config.len() > crate::ech::MAX_LIST * 4 / 3 + 4 {
                return Err("field_too_long");
            }
            fields.push(e.query_name.as_deref().unwrap_or(""));
        }
    }
    match p.transport() {
        Some(Transport::Ws { path, host, .. } | Transport::Httpupgrade { path, host }) => {
            fields.extend([path.as_str(), host.as_deref().unwrap_or("")]);
        }
        Some(Transport::Grpc { service_name }) => fields.push(service_name),
        // 交给 Xray 的传输（D124）
        Some(Transport::Xhttp { path, host, mode, extra }) => {
            if extra.len() > 32 || serde_json::to_string(extra).map_or(true, |e| e.len() > MAX_FIELD) {
                return Err("field_too_long");
            }
            fields.extend([path.as_str(), host.as_deref().unwrap_or(""), mode.as_str()]);
        }
        Some(Transport::Kcp { masks, .. }) => {
            if masks.len() > MAX_ALPN {
                return Err("field_too_long");
            }
            for m in masks {
                fields.extend([m.kind.as_str(), m.password.as_deref().unwrap_or("")]);
            }
        }
        Some(Transport::TcpHttp { path, host }) => {
            if path.len() > MAX_ADDRS || host.len() > MAX_ADDRS {
                return Err("field_too_long");
            }
            fields.extend(path.iter().chain(host).map(String::as_str));
        }
        Some(Transport::Tcp) | None => {}
    }
    if fields.iter().all(|f| short(f)) {
        Ok(())
    } else {
        Err("field_too_long")
    }
}

/// 不和现有 id 冲突的群组 id：imp-1、imp-2……或 sub-1……
pub(super) fn free_id(m: &Model, prefix: &str) -> String {
    (1..)
        .map(|i| format!("{prefix}-{i}"))
        .find(|id| {
            let chain_id = format!("{id}-c");
            let node_prefix = format!("{id}-");
            m.group(id).is_none()
                && m.chain(id).is_none()
                && m.chain(&chain_id).is_none()
                && !m.subscriptions.iter().any(|s| s.id == *id)
                && !m.nodes.iter().any(|n| n.id.starts_with(&node_prefix))
        })
        .unwrap()
}

/// 把导入的节点变成模型里的节点；单个节点不合格（例如 Shadowsocks 用了不支持的加密方法）时跳过它，
/// 不影响其他节点。
fn imported_node(id: String, n: ImportedNode) -> Node {
    Node {
        id,
        name: parse::clean_name(&n.name),
        host: n.host.parse::<std::net::IpAddr>().is_err().then_some(n.host),
        addresses: n.addresses,
        port: n.port,
        protocol: n.protocol,
        operator: None,
        exit_ipv6: false,
        renamed: false,
    }
}

fn to_nodes(group: &str, imported: Vec<ImportedNode>, skipped: &mut Vec<Skipped>) -> Vec<Node> {
    let mut out = Vec::new();
    for n in imported {
        let node = imported_node(format!("{group}-{}", out.len() + 1), n);
        // 用一个只有这一个节点的小模型校验节点本身
        let probe = Model { nodes: vec![node.clone()], ..Model::skeleton(vec!["eth0".into()]) };
        let err = check(&probe).into_iter().find(|i| i.level == Level::Error && i.object == node.id);
        match err {
            // 开着 ECH、经隧道没查到配置（D117）
            Some(i) if i.code == "ech_config_missing" => {
                skipped.push(Skipped { name: node.name, reason: "ech_config_unavailable".into() })
            }
            Some(i) => skipped.push(Skipped { name: node.name, reason: i.code.into() }),
            None => out.push(node),
        }
    }
    out
}

/// 沙箱里的一次运行失败的原因
pub(super) enum RunError {
    /// 没有启动：沙箱建不起来（哪一步、为什么，已经记进日志）或者执行失败
    Start(String),
    Timeout,
    /// 被 `abort` 叫停（紧急清除、紧急断网时关引导解析的窗口）
    Aborted,
    Failed,
    TooLarge,
    /// 沙箱终止了 privparse（D88），日志里已经记下：调用方报 `sandbox_violation`（是怎么终止的只有测试的探针要看）
    Sandbox(#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))] Violation),
}

/// 沙箱怎么终止的 privparse
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Violation {
    /// 被 SIGSYS 终止：危险的调用（第一层、第二层的 KILL），或者在装好处理函数之前（启动代码里）碰到了
    /// 白名单之外的调用。内核没有审计（CONFIG_AUDIT 关着），不知道是哪个调用
    Killed,
    /// 白名单之外的调用：privparse 报出的调用号和架构
    Trapped(sandbox::Trapped),
    /// 以 EXIT_TRAP 退出，但标准错误里没有合格式的报告
    Unreported,
}

/// privparse 结束的方式里和沙箱有关的几种（纯函数，单元测试核对）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Sandbox(Violation),
    /// 没能给自己装上第二层过滤，没有往下运行
    Stage2Failed,
}

fn sandbox_ending(status: &std::process::ExitStatus, stderr: &[u8]) -> Option<Ending> {
    use std::os::unix::process::ExitStatusExt;
    if status.signal() == Some(libc::SIGSYS) {
        return Some(Ending::Sandbox(Violation::Killed));
    }
    match status.code() {
        Some(sandbox::EXIT_TRAP) => Some(Ending::Sandbox(match sandbox::parse_report(stderr) {
            Some(t) => Violation::Trapped(t),
            None => Violation::Unreported,
        })),
        Some(sandbox::EXIT_STAGE2_FAILED) => Some(Ending::Stage2Failed),
        _ => None,
    }
}

/// 日志里的模式：导入（没有参数）、boot、time、release；测试的探针带上名字（只留字母、数字和下划线）
fn mode_label(args: &[&str]) -> String {
    match args {
        [] => "import".into(),
        ["--sandbox-probe", name, ..] => {
            let name: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(32).collect();
            format!("sandbox-probe {name}")
        }
        [m, ..] => m.trim_start_matches("--").chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect(),
    }
}

/// privparse 的标准错误：不可信，一直读到它关掉（不让它因为管道满了卡住），只留最后 `max` 字节
/// （报告是最后一行，前面别的输出再多也不挤掉它）
fn read_bounded(mut r: impl Read, max: usize) -> Vec<u8> {
    let mut keep = Vec::with_capacity(2 * max);
    let mut buf = [0u8; 4096];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                keep.extend_from_slice(&buf[..n]);
                if keep.len() > max {
                    keep.drain(..keep.len() - max);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    keep
}

/// 常规解析的 CPU 时间上限（秒）；引擎二进制流式下载另设更宽松的上限
const DEFAULT_CPU_SECS: u64 = 30;

fn sandbox_exited(pid: u32) -> std::io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    loop {
        if unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) } == 0 {
            return Ok(unsafe { info.si_pid() } != 0);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn kill_sandbox_group(pid: u32) {
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
}

/// 在沙箱里启动 privparse（D88，sandbox/jail.rs）：私有挂载命名空间里只读的最小根目录（只有 privparse 本身）、
/// 换好的用户（附加组清空，没有 capabilities）、`no_new_privs`、`PDEATHSIG`、rlimit（内存、CPU 时间、文件描述符，
/// 禁止写文件和 core）、执行时只剩 0–2 号描述符、第一层 seccomp；独立进程组，清空环境变量。标准错误接一个管道
/// （白名单之外的系统调用的报告）。沙箱有一步建不起来，这次派生就失败，没有不带沙箱的退路
fn spawn_sandboxed(
    bin: &std::path::Path,
    mount_point: &std::path::Path,
    uid: u32,
    args: &[&str],
    cpu_secs: u64,
) -> Result<std::process::Child, String> {
    let jail = sandbox::jail::Jail::prepare(bin, mount_point, uid, uid, cpu_secs).map_err(|e| format!("沙箱：{e}"))?;
    spawn_jailed(jail, args)
}

fn spawn_jailed(jail: sandbox::jail::Jail, args: &[&str]) -> Result<std::process::Child, String> {
    let path = jail.exec_path().to_path_buf();
    let mut cmd = Command::new(&path);
    cmd.args(args).env_clear().process_group(0).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // std 先接好标准输入输出、设好进程组，再在 exec 之前跑这里；这里面不分配内存（jail.rs）
    unsafe {
        cmd.pre_exec(move || jail.enter());
    }
    cmd.spawn().map_err(|e| {
        let text = sandbox::jail::describe(&e);
        // 沙箱建好了、exec 时 ENOENT：多半是动态链接的 privparse（沙箱里没有它的解释器和库）
        if sandbox::jail::failed_step(&e).is_none() && e.raw_os_error() == Some(libc::ENOENT) {
            format!("{text}（{}：沙箱里只有 privparse 本身，它必须是静态链接的）", path.display())
        } else {
            text
        }
    })
}

/// 一次 privparse 沙箱运行的参数（`run_sandboxed_stream`）
pub(super) struct Sandbox<'a> {
    pub uid: u32,
    pub args: &'a [&'a str],
    pub deadline: Instant,
    pub abort: Option<&'a AtomicBool>,
    pub cpu_secs: u64,
}

impl Daemon {
    /// 以 `uid` 在沙箱里启动 privparse（`args` 选模式，`spawn_sandboxed`），从标准输入喂一个请求，拿回标准输出。
    /// 退出或到 `deadline` 时整组杀掉，不留子进程。
    pub(super) fn run_sandboxed(
        &self,
        uid: u32,
        args: &[&str],
        input: Vec<u8>,
        deadline: Instant,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, RunError> {
        self.run_sandboxed_limit(uid, args, input, deadline, abort, MAX_OUTPUT)
    }

    /// 流式运行 privparse：标准输出交给 `consume` 边读边处理，不把大文件整份缓存在内存里。
    /// 返回 `(consume 结果, 退出状态, 标准错误)`（标准错误最多 `sandbox::STDERR_MAX` 字节：沙箱的报告、发布文件下载出错的
    /// 细节）；超时、中止、启动失败返回 `Err(RunError)`。
    pub(super) fn run_sandboxed_stream<T: Send + 'static>(
        &self,
        sb: Sandbox<'_>,
        input: Vec<u8>,
        consume: impl FnOnce(std::process::ChildStdout) -> T + Send + 'static,
    ) -> Result<(T, std::process::ExitStatus, Vec<u8>), RunError> {
        self.run_sandboxed_stream_epoch(sb, None, input, consume)
    }

    fn run_sandboxed_stream_epoch<T: Send + 'static>(
        &self,
        sb: Sandbox<'_>,
        vault_epoch: Option<u64>,
        input: Vec<u8>,
        consume: impl FnOnce(std::process::ChildStdout) -> T + Send + 'static,
    ) -> Result<(T, std::process::ExitStatus, Vec<u8>), RunError> {
        let Sandbox { uid, args, deadline, abort, cpu_secs } = sb;
        let mode = mode_label(args);
        let mount_point = self.cfg.run_dir.join(sandbox::jail::MOUNT_POINT);
        let mut child = spawn_sandboxed(&self.cfg.privparse_bin, &mount_point, uid, args, cpu_secs).map_err(|e| {
            log(format!("privparse 没有启动（模式 {mode}，uid {uid}）：{e}"));
            RunError::Start(e)
        })?;
        let pid = child.id();
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let stdout = child.stdout.take().unwrap();
        let reader = std::thread::spawn(move || consume(stdout));
        let stderr = child.stderr.take().unwrap();
        let errors = std::thread::spawn(move || read_bounded(stderr, sandbox::STDERR_MAX));
        let aborted = || {
            abort.is_some_and(|a| a.load(Ordering::SeqCst))
                || vault_epoch.is_some_and(|e| self.vault_epoch_now.load(Ordering::SeqCst) != e)
        };
        let finished = loop {
            match sandbox_exited(pid) {
                Ok(true) => break true,
                Ok(false) if Instant::now() < deadline && !aborted() => std::thread::sleep(Duration::from_millis(50)),
                _ => break false,
            }
        };
        // 不论正常结束还是超时/中止，收尸前先杀整个进程组，防止子进程逃逸或占着 stdout 管道
        kill_sandbox_group(pid);
        let status = child.wait().map_err(|e| RunError::Start(e.to_string()))?;
        let _ = writer.join();
        let stderr = errors.join().unwrap_or_default();
        let out = reader.join().map_err(|_| RunError::Failed)?;
        if !finished {
            return Err(if aborted() { RunError::Aborted } else { RunError::Timeout });
        }
        match sandbox_ending(&status, &stderr) {
            None => Ok((out, status, stderr)),
            Some(Ending::Stage2Failed) => {
                log(format!("privparse 没能给自己装上第二层 seccomp 过滤，没有运行（模式 {mode}，uid {uid}）"));
                Err(RunError::Start("沙箱：privparse 的第二层过滤装不上".into()))
            }
            Some(Ending::Sandbox(v)) => {
                let what = match v {
                    Violation::Killed => "被 SIGSYS 终止（禁止的系统调用，或者在启动代码里调用了白名单以外的系统调用；\
                                         内核没有记下调用号）"
                        .to_string(),
                    Violation::Trapped(t) => {
                        format!("调用了白名单以外的系统调用 {}（{}），已退出", t.nr, sandbox::arch_name(t.arch))
                    }
                    Violation::Unreported => format!("以退出码 {} 退出，报告不合格式", sandbox::EXIT_TRAP),
                };
                log(format!("privparse 被沙箱终止（sandbox_violation，模式 {mode}，uid {uid}）：{what}"));
                Err(RunError::Sandbox(v))
            }
        }
    }

    /// 同上，输出最多 `max_output` 字节
    pub(super) fn run_sandboxed_limit(
        &self,
        uid: u32,
        args: &[&str],
        input: Vec<u8>,
        deadline: Instant,
        abort: Option<&AtomicBool>,
        max_output: usize,
    ) -> Result<Vec<u8>, RunError> {
        let sb = Sandbox { uid, args, deadline, abort, cpu_secs: DEFAULT_CPU_SECS };
        let (out, status, _) = self.run_sandboxed_stream(sb, input, move |mut stdout| {
            let mut buf = Vec::new();
            let _ = (&mut stdout).take(max_output as u64 + 1).read_to_end(&mut buf);
            buf
        })?;
        if !status.success() {
            log(format!("privparse 异常退出：{status}"));
            return Err(RunError::Failed);
        }
        if out.len() > max_output {
            return Err(RunError::TooLarge);
        }
        Ok(out)
    }

    /// 启动 privparse（uid 1005，D53），喂一个请求，拿回结果。超时、超限、崩溃都算失败。
    pub(super) fn run_privparse(
        &self,
        req: &ImportRequest,
        deadline: Instant,
        abort: Option<&AtomicBool>,
    ) -> Result<ImportResult, TxnError> {
        self.run_privparse_epoch(req, deadline, abort, None)
    }

    fn run_privparse_epoch(
        &self,
        req: &ImportRequest,
        deadline: Instant,
        abort: Option<&AtomicBool>,
        vault_epoch: Option<u64>,
    ) -> Result<ImportResult, TxnError> {
        let input = serde_json::to_vec(req).unwrap();
        let sb = Sandbox { uid: self.cfg.privparse_uid, args: &[], deadline, abort, cpu_secs: DEFAULT_CPU_SECS };
        let (out, status, _) = self
            .run_sandboxed_stream_epoch(sb, vault_epoch, input, move |mut stdout| {
                let mut buf = Vec::new();
                let _ = (&mut stdout).take(MAX_OUTPUT as u64 + 1).read_to_end(&mut buf);
                buf
            })
            .map_err(|e| match e {
                RunError::Start(e) => TxnError::new(format!("privparse_start_failed: {e}")),
                RunError::Timeout => TxnError::new("privparse_timeout"),
                RunError::Aborted if abort.is_some() => TxnError::new("bootstrap_aborted"),
                RunError::Aborted => TxnError::new(if self.lock().emergency { "emergency" } else { "aborted" }),
                RunError::Failed => TxnError::new("privparse_failed"),
                RunError::TooLarge => TxnError::new("privparse_result_invalid"),
                RunError::Sandbox(_) => TxnError::new("sandbox_violation"),
            })?;
        if !status.success() {
            log(format!("privparse 异常退出：{status}"));
            return Err(TxnError::new("privparse_failed"));
        }
        if out.len() > MAX_OUTPUT {
            return Err(TxnError::new("privparse_result_invalid"));
        }
        let mut r: ImportResult =
            serde_json::from_slice(&out).map_err(|_| TxnError::new("privparse_result_invalid"))?;
        validate(&r).map_err(|e| TxnError::new(format!("privparse_result_invalid: {e}")))?;
        limit_xray(&mut r, self.xray_ready());
        Ok(r)
    }

    /// 系统线路那条线路的控制面入站（privparse 只能连这类端口，guard 的 ctl_socks）：订阅、引擎升级都经它联网
    pub(super) fn system_socks(&self, m: &Model) -> Option<Socks> {
        let line = m.system_line();
        singbox::control_inbounds(m).into_iter().find(|c| c.per_line && c.tag == format!("ctl-{line}")).map(|c| Socks {
            addr: format!("127.0.0.1:{}", c.port),
            user: singbox::CTL_USER.into(),
            password: self.ctl_password.clone(),
        })
    }

    /// 经系统线路解析一个主机名（管理界面表单加的节点，D121）：privparse 只做解析
    pub(super) fn resolve_via_line(&self, m: &Model, host: &str) -> Result<Vec<std::net::IpAddr>, TxnError> {
        let v_epoch = self.vault_epoch_now.load(Ordering::SeqCst);
        let req = ImportRequest { resolve: vec![host.to_string()], ..self.import_request(m, "") };
        let r = self.run_privparse_epoch(&req, Instant::now() + PARSE_TIMEOUT, None, Some(v_epoch))?;
        if !r.ok {
            return Err(TxnError::new(r.error.unwrap_or_else(|| "resolve_failed".into())));
        }
        match r.resolved.into_iter().find(|x| x.name == host) {
            Some(x) if !x.addresses.is_empty() => Ok(x.addresses),
            Some(x) => Err(TxnError::new(x.error.unwrap_or_else(|| "resolve_failed".into()))),
            None => Err(TxnError::new("resolve_failed")),
        }
    }

    pub(super) fn import_request(&self, m: &Model, input: &str) -> ImportRequest {
        ImportRequest {
            input: input.to_string(),
            socks: self.system_socks(m),
            dns: m.remote_dns,
            extra_ca_pem: self.parse_extra_ca_pem(),
            defer_hosts: false,
            ech_lookup: vec![],
            resolve: vec![],
        }
    }

    pub(super) fn current_model(&self) -> Result<Model, TxnError> {
        self.require_unlocked()?;
        self.model().ok_or_else(|| TxnError::new("no_config"))
    }

    fn aborted_err(&self) -> TxnError {
        TxnError::new(if self.lock().emergency { "emergency" } else { "aborted" })
    }

    /// 一键导入（D41）：分享链接、订阅地址、配置文件内容都行。apply 为 false 时只返回预览。
    ///
    /// 还没有配置时（首次配置，D76）：privd 自己拼出第一份配置（一个网段、平台的上联口、导入的群组、
    /// 一条单跳线路，全局模式），照常走配置事务。需要联网时，`bootstrap` 为真（用户当次同意）才做
    /// 引导解析，否则返回 bootstrap_required。有配置时 `bootstrap` 为真是错误（bootstrap_not_allowed）：
    /// 之后的导入和订阅更新都经隧道。
    ///
    /// 已有配置下，管理界面（`Confirm::Preview`）导入远程 URL 时遵循与订阅更新相同的预览缓存机制：
    /// 预览时缓存拉取到的 `ImportResult`，确认应用时直接基于缓存构造模型并 `apply_unchanged`，不二次拉取；
    /// 若缓存已过期或未预览过，则重新拉取并缓存、返回 `applied: false, refetched: true` 请用户再次确认。
    pub fn import(
        &self,
        input: &str,
        name: Option<&str>,
        opts: ImportOpts,
        how: Confirm,
    ) -> Result<ImportPreview, TxnError> {
        let ImportOpts { make_chain, apply, bootstrap, use_line, account } = opts;
        let account = account.as_ref();
        if bootstrap && !self.unconfigured() {
            return Err(TxnError::new("bootstrap_not_allowed"));
        }
        self.require_unlocked()?;
        let trimmed = input.trim();
        let is_remote = trimmed.starts_with("http://") || trimmed.starts_with("https://");
        let v_epoch = self.vault_epoch_now.load(Ordering::SeqCst);
        let Some(m) = self.model() else {
            let (r, report) = self.import_first(input, bootstrap)?;
            let base = self.first_model();
            let (new, mut preview) = build_import(&base, r, name, make_chain, true, report, account)?;
            if apply {
                self.apply_txn(new, super::Expect::FirstOnly)?;
                preview.applied = true;
            }
            return Ok(preview);
        };
        if is_remote && how == Confirm::Preview {
            let key = import_cache_key(trimmed);
            if apply {
                if let Some(c) = self.previews().take_import(&key, Instant::now()) {
                    let (mut new, mut preview) =
                        build_import(&c.base, c.result, name, make_chain, false, None, account)?;
                    if use_line {
                        use_imported_line(&mut new, &preview)?;
                    }
                    self.apply_unchanged(new, c.base)?;
                    preview.applied = true;
                    return Ok(preview);
                }
            }
            let r = self.run_privparse_epoch(
                &self.import_request(&m, input),
                Instant::now() + PARSE_TIMEOUT,
                None,
                Some(v_epoch),
            )?;
            let (_, mut preview) = build_import(&m, r.clone(), name, make_chain, false, None, account)?;
            if self.vault_epoch_now.load(Ordering::SeqCst) != v_epoch {
                return Err(self.aborted_err());
            }
            self.previews().put_import(&key, ImportCached { base: m, result: r, at: Instant::now() });
            if self.vault_epoch_now.load(Ordering::SeqCst) != v_epoch {
                self.clear_previews();
                return Err(self.aborted_err());
            }
            preview.refetched = apply;
            return Ok(preview);
        }
        let r = self.run_privparse_epoch(
            &self.import_request(&m, input),
            Instant::now() + PARSE_TIMEOUT,
            None,
            Some(v_epoch),
        )?;
        let (mut new, mut preview) = build_import(&m, r, name, make_chain, false, None, account)?;
        if apply {
            if use_line {
                use_imported_line(&mut new, &preview)?;
            }
            self.apply_unchanged(new, m)?;
            preview.applied = true;
        }
        Ok(preview)
    }

    fn previews(&self) -> std::sync::MutexGuard<'_, PreviewCache> {
        self.sub_previews.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 锁定、紧急清除、解锁（装上或卸下配置）、紧急状态时：记着的预览全部作废（里面是带凭据的整份配置）
    pub(super) fn clear_previews(&self) {
        self.previews().clear();
    }

    /// 手动更新订阅：拉取，节点按身份对应（plan_update，和定时更新同一套规则），返回差异。
    ///
    /// `how` 是谁在要：
    /// - `Confirm::Preview`（管理界面）：预览（apply 为 false）记下这一份（拉取时的配置、算出的新配置、差异），
    ///   只能用一次，10 分钟有效。按"应用"（apply 为 true）应用的就是记下的那一份，不再拉取；这期间配置被改过是 conflict。
    ///   没有有效的预览（过期了、用过了、锁定过）时绝不拉了就应用：重新拉取、记下、返回新的差异（`refetched`），
    ///   不应用，要用户再确认一次（D89：确认的就是应用的；明文 http 的订阅两次拉取之间可能被改动）
    /// - `Confirm::OneShot`（本机 root 的 `privd ctl`）：apply 为 true 时拉取了就应用（测试、恢复用）
    ///
    /// 应用成功以后，这个订阅等待确认的更新就此了结
    pub fn update_subscription(&self, id: &str, apply: bool, how: Confirm) -> Result<ImportPreview, TxnError> {
        if apply && how == Confirm::Preview {
            // 先拿出来再应用：应用要几十秒，这期间不占着预览的锁（紧急状态要清空它）
            let cached = self.previews().take(id, Instant::now());
            if let Some(c) = cached {
                let preview = c.preview;
                self.apply_unchanged(c.new, c.base)?;
                self.sub_confirmed(id, &preview);
                return Ok(ImportPreview { applied: true, ..preview });
            }
        }
        let v_epoch = self.vault_epoch_now.load(Ordering::SeqCst);
        let m = self.current_model()?;
        let sub = m
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or_else(|| TxnError::new("no_such_subscription"))?;
        let r = self.run_privparse_epoch(
            &self.import_request(&m, &sub.url),
            Instant::now() + PARSE_TIMEOUT,
            None,
            Some(v_epoch),
        )?;
        let plan = plan_update(&m, id, r, crate::model::unix_now())?;
        match (apply, how) {
            (false, Confirm::OneShot) => Ok(plan.preview),
            (_, Confirm::Preview) => {
                if self.vault_epoch_now.load(Ordering::SeqCst) != v_epoch {
                    return Err(self.aborted_err());
                }
                let preview = ImportPreview { refetched: apply, ..plan.preview };
                let cached = Cached { base: m, new: plan.new, preview: preview.clone(), at: Instant::now() };
                self.previews().put(id, cached);
                if self.vault_epoch_now.load(Ordering::SeqCst) != v_epoch {
                    self.clear_previews();
                    return Err(self.aborted_err());
                }
                Ok(preview)
            }
            (true, Confirm::OneShot) => {
                let preview = plan.preview;
                self.apply_unchanged(plan.new, m)?;
                self.sub_confirmed(id, &preview);
                Ok(ImportPreview { applied: true, ..preview })
            }
        }
    }
}

fn import_cache_key(input: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// 导入的应用选项（`Request::Import`）
#[derive(Debug, Clone, Default)]
pub struct ImportOpts {
    /// 顺便建一条单跳线路（首次配置时总是建）
    pub make_chain: bool,
    /// false：只返回预览
    pub apply: bool,
    /// 首次配置时用户同意了引导解析（D76）
    pub bootstrap: bool,
    /// 应用时在同一个事务里改用导入建的线路（首次配置时本来就用它）
    pub use_line: bool,
    /// OpenVPN 的账号（D121）：填进 `.ovpn` 里要账号的节点
    pub account: Option<Account>,
}

/// 导入的同时改用它建的线路：和全局模式下切换线路一样只改 `exit_mode.active`，配置事务核对的就是这条新线路。
/// 当前线路断着（断网保护中）时，只导入不切换的事务核对的是断着的当前线路，一定回滚；用户照总览的建议
/// "导入其他节点"时走这里（docs/sim-findings.md 发现 46）
fn use_imported_line(new: &mut Model, preview: &ImportPreview) -> Result<(), TxnError> {
    let Some(c) = &preview.chain else {
        return Err(TxnError::new("no_line_to_use"));
    };
    if new.exit_mode.mode != crate::model::Mode::Global {
        return Err(TxnError::new("not_global_mode"));
    }
    new.exit_mode.active = c.clone();
    let issues = check(new);
    if has_errors(&issues) {
        return Err(TxnError { code: "invalid_model".into(), issues, rolled_back: false, ..Default::default() });
    }
    Ok(())
}

pub(super) fn build_import(
    m: &Model,
    r: ImportResult,
    name: Option<&str>,
    make_chain: bool,
    first: bool,
    boot_report: Option<super::boot::BootstrapReport>,
    account: Option<&Account>,
) -> Result<(Model, ImportPreview), TxnError> {
    if !r.ok {
        return Err(TxnError::new(r.error.unwrap_or_else(|| "import_failed".into())));
    }
    // 第一份配置一定要有一条线路
    let mut make_chain = make_chain || first;
    let is_sub = r.subscription_url.is_some();
    let group_id = free_id(m, if is_sub { "sub" } else { "imp" });
    let mut skipped = r.skipped;
    let mut imported = r.nodes;
    fill_account(&mut imported, &mut skipped, account);
    // 只有只做内层的节点时建群组、不建单跳线路，由用户加到某条线路后面。第一份配置要有能做第一跳的节点
    let mut notice = None;
    if keep_inner_only(&mut imported, &mut skipped, false) {
        if first {
            return Err(TxnError::new("inner_only_needs_entry"));
        }
        make_chain = false;
        notice = Some("inner_only_added".to_string());
    }
    let nodes = to_nodes(&group_id, imported, &mut skipped);
    if nodes.is_empty() {
        return Err(TxnError { code: "no_usable_nodes".into(), skipped, ..Default::default() });
    }
    // 没给名字：订阅用它的主机名，分享链接用第一个节点的名字（多个节点时后面加"+其余的个数"）。
    // 不用哪种语言的字：名字是数据，界面不翻译它
    let label = name.map(parse::clean_name).filter(|n| !n.is_empty()).unwrap_or_else(|| {
        r.subscription_url.as_deref().and_then(parse::url::parse).map(|u| u.host).unwrap_or_else(|| {
            match (nodes.len(), nodes[0].name.trim()) {
                (_, "") => group_id.clone(),
                (1, first) => first.to_string(),
                (n, first) => format!("{first} +{}", n - 1),
            }
        })
    });
    let mut new = m.clone();
    let policy = if nodes.len() > 1 { Policy::Latency } else { Policy::Failover };
    new.groups.push(Group {
        id: group_id.clone(),
        name: label.clone(),
        members: nodes.iter().map(|n| n.id.clone()).collect(),
        policy,
        selected: None,
        exit_countries: Vec::new(),
    });
    let added: Vec<PreviewNode> = nodes.iter().map(preview_node).collect();
    new.nodes.extend(nodes);
    let chain = make_chain.then(|| {
        new.chains.push(Chain {
            id: format!("{group_id}-c"),
            name: label.clone(),
            hops: vec![group_id.clone()],
            exit: None,
        });
        format!("{group_id}-c")
    });
    if let (true, Some(c)) = (first, &chain) {
        new.exit_mode.active = c.clone();
        new.system_chain = c.clone();
    }
    if let Some(url) = &r.subscription_url {
        new.subscriptions.push(Subscription {
            id: group_id.clone(),
            name: label,
            url: url.clone(),
            group: group_id.clone(),
            userinfo: r.userinfo.clone(),
            updated: crate::model::unix_now(),
            auto_update: true,
            dropped: vec![],
        });
    }
    let issues = check(&new);
    if has_errors(&issues) {
        return Err(TxnError { code: "invalid_model".into(), issues, rolled_back: false, ..Default::default() });
    }
    let preview = ImportPreview {
        format: r.format,
        group: group_id.clone(),
        chain,
        subscription: is_sub.then(|| group_id.clone()),
        added,
        skipped,
        userinfo: r.userinfo,
        issues: issues.into_iter().filter(|i| i.object.starts_with(&group_id)).collect(),
        bootstrap: boot_report,
        notice,
        ..Default::default()
    };
    Ok((new, preview))
}

/// 手动更新的确认是谁发的（update_subscription）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// 管理界面（privweb 的 uid）：应用的只能是之前预览过、还有效的那一份
    Preview,
    /// 本机 root（`privd ctl update-subscription <id> --apply`）：拉取了就应用
    OneShot,
}

/// 一份预览：拉取时的配置、算出的新配置、给用户看的差异，和预览的时刻
pub(super) struct Cached {
    pub base: Model,
    pub new: Model,
    pub preview: ImportPreview,
    pub at: Instant,
}

/// 一次远程导入的预览缓存（含凭据的 ImportResult，只在内存里，锁定/清除/紧急状态时清空）
pub(super) struct ImportCached {
    pub base: Model,
    pub result: ImportResult,
    pub at: Instant,
}

const MAX_IMPORT_PREVIEWS: usize = 8;

/// 管理界面的手动更新/导入记着的预览：只能用一次，PREVIEW_TTL 以内有效。只在内存里
#[derive(Default)]
pub(super) struct PreviewCache {
    items: std::collections::BTreeMap<String, Cached>,
    imports: std::collections::BTreeMap<String, ImportCached>,
}

/// 预览多久以内有效
pub(super) const PREVIEW_TTL: Duration = Duration::from_secs(600);

impl PreviewCache {
    pub fn put(&mut self, id: &str, c: Cached) {
        self.items.insert(id.to_string(), c);
    }

    /// 拿出这个订阅的预览（拿出来就没有了）；过期了是 None
    pub fn take(&mut self, id: &str, now: Instant) -> Option<Cached> {
        self.items.remove(id).filter(|c| now.saturating_duration_since(c.at) < PREVIEW_TTL)
    }

    pub fn put_import(&mut self, key: &str, c: ImportCached) {
        let now = c.at;
        self.imports.retain(|_, v| now.saturating_duration_since(v.at) < PREVIEW_TTL);
        if self.imports.len() >= MAX_IMPORT_PREVIEWS && !self.imports.contains_key(key) {
            if let Some(oldest) = self.imports.iter().min_by_key(|(_, v)| v.at).map(|(k, _)| k.clone()) {
                self.imports.remove(&oldest);
            }
        }
        self.imports.insert(key.to_string(), c);
    }

    pub fn take_import(&mut self, key: &str, now: Instant) -> Option<ImportCached> {
        self.imports.remove(key).filter(|c| now.saturating_duration_since(c.at) < PREVIEW_TTL)
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.imports.clear();
    }
}

/// 测试钩子（D88，只在测试构建里）：`privd ctl sandbox-probe <名字>` 的结果。探针经和导入一样的派生路径运行
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Serialize, Default)]
pub struct ProbeReport {
    /// returned：探针的调用回来了（结果在 output）；killed：被 SIGSYS 终止；trapped：白名单之外的调用，
    /// 报出了调用号；unreported：以 EXIT_TRAP 退出但没有报告；exited：别的方式结束（退出码、信号）
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
}

#[cfg(feature = "test-hooks")]
impl Daemon {
    /// 以 privparse 的用户在沙箱里跑一个探针（`privparse --sandbox-probe <名字>`，sandbox/probe.rs）
    pub fn sandbox_probe(&self, name: &str) -> Result<ProbeReport, TxnError> {
        use std::os::unix::process::ExitStatusExt;
        let args = ["--sandbox-probe", name];
        let sb = Sandbox {
            uid: self.cfg.privparse_uid,
            args: &args,
            deadline: Instant::now() + Duration::from_secs(20),
            abort: None,
            cpu_secs: DEFAULT_CPU_SECS,
        };
        let read = |mut out: std::process::ChildStdout| {
            let mut b = Vec::new();
            let _ = (&mut out).take(4096).read_to_end(&mut b);
            b
        };
        let report = |outcome: &str| ProbeReport { outcome: outcome.into(), ..Default::default() };
        match self.run_sandboxed_stream(sb, Vec::new(), read) {
            Ok((out, status, _)) => Ok(ProbeReport {
                exit_code: status.code(),
                signal: status.signal(),
                output: serde_json::from_slice(&out).ok(),
                ..report(if status.success() { "returned" } else { "exited" })
            }),
            Err(RunError::Sandbox(Violation::Killed)) => {
                Ok(ProbeReport { signal: Some(libc::SIGSYS), ..report("killed") })
            }
            Err(RunError::Sandbox(Violation::Trapped(t))) => Ok(ProbeReport {
                syscall: Some(t.nr),
                arch: Some(sandbox::arch_name(t.arch)),
                exit_code: Some(sandbox::EXIT_TRAP),
                ..report("trapped")
            }),
            Err(RunError::Sandbox(Violation::Unreported)) => {
                Ok(ProbeReport { exit_code: Some(sandbox::EXIT_TRAP), ..report("unreported") })
            }
            Err(RunError::Start(e)) => Err(TxnError::new(format!("privparse_start_failed: {e}"))),
            Err(RunError::Timeout) => Err(TxnError::new("privparse_timeout")),
            Err(_) => Err(TxnError::new("privparse_failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::fetch::UserInfo;

    fn ok_result(nodes: Vec<ImportedNode>) -> ImportResult {
        ImportResult { ok: true, format: "share_links".into(), nodes, ..Default::default() }
    }

    fn node(name: &str) -> ImportedNode {
        ImportedNode {
            name: name.into(),
            host: "198.51.100.10".into(),
            addresses: vec!["198.51.100.10".parse().unwrap()],
            port: 8388,
            protocol: Protocol::shadowsocks("aes-256-gcm", "p"),
        }
    }

    /// D120：Shadowsocks 加的三个可选项没给时不写进身份：已经存下的 Shadowsocks 节点身份不变（节点 ID、群组成员、
    /// 订阅更新时的对应都不受影响）。这里的字符串是加这三项以前的写法
    #[test]
    fn plain_shadowsocks_identity_is_unchanged() {
        let n = to_nodes("sub-1", vec![node("a")], &mut vec![]);
        assert_eq!(
            identity(&n[0]),
            r#"shadowsocks|addr=198.51.100.10|8388|{"protocol":"shadowsocks","method":"aes-256-gcm","password":"p"}"#
        );
        let mut with = node("a");
        with.protocol = Protocol::Shadowsocks {
            method: "aes-256-gcm".into(),
            password: "p".into(),
            plugin: Some(SsPlugin::Obfs { mode: "http".into(), host: None }),
            shadow_tls: None,
            udp_over_tcp: None,
        };
        let m = to_nodes("sub-1", vec![with], &mut vec![]);
        assert_ne!(identity(&n[0]), identity(&m[0]), "带插件的是另一个节点");
    }

    /// D124 给 VLESS、VLESS + REALITY、Trojan、VMess 和 TLS 加了几个只给 Xray 用的字段：没有它们的节点身份和存下的
    /// JSON 不变（订阅第一次更新时不会把每个节点都当成新的）。下面的字符串是加这些字段以前的代码算出来的
    #[test]
    fn identities_are_unchanged_by_the_xray_fields() {
        let cases = [
            (
                serde_json::json!({"name":"r","host":"r.example.com","addresses":["198.51.100.20"],"port":443,
                    "protocol":"vless-reality","uuid":"c278aae8-8cbe-4688-a79e-3e7786a7fe9e","flow":"xtls-rprx-vision",
                    "server_name":"www.site.test","public_key":"Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE",
                    "short_id":"86569f7fe55c8725","fingerprint":"chrome"}),
                r#"vless-reality|host=r.example.com|443|{"protocol":"vless-reality","uuid":"c278aae8-8cbe-4688-a79e-3e7786a7fe9e","flow":"xtls-rprx-vision","server_name":"www.site.test","public_key":"Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE","short_id":"86569f7fe55c8725","fingerprint":"chrome"}"#,
            ),
            (
                serde_json::json!({"name":"v","host":"v.example.com","addresses":["198.51.100.22"],"port":443,
                    "protocol":"vless","uuid":"6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f",
                    "tls":{"server_name":"l1.test","alpn":["h2","http/1.1"],"fingerprint":"chrome",
                        "certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"},
                    "transport":{"type":"ws","path":"/vl","early_data":2048,"host":"cdn.example.com"}}),
                r#"vless|host=v.example.com|443|{"protocol":"vless","uuid":"6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f","tls":{"server_name":"l1.test","alpn":["h2","http/1.1"],"fingerprint":"chrome","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"},"transport":{"type":"ws","path":"/vl","host":"cdn.example.com","early_data":2048}}"#,
            ),
            (
                serde_json::json!({"name":"vv","host":"vv.example.com","addresses":["198.51.100.23"],"port":443,
                    "protocol":"vless","uuid":"6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f","flow":"xtls-rprx-vision",
                    "tls":{"server_name":"l1.test","insecure":true}}),
                r#"vless|host=vv.example.com|443|{"protocol":"vless","uuid":"6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f","flow":"xtls-rprx-vision","tls":{"server_name":"l1.test","fingerprint":"chrome","insecure":true}}"#,
            ),
            (
                serde_json::json!({"name":"t","host":"t.example.com","addresses":["198.51.100.24"],"port":443,
                    "protocol":"trojan","password":"pw","tls":{"server_name":"t.example.com","fingerprint":"random"},
                    "transport":{"type":"httpupgrade","path":"/up"}}),
                r#"trojan|host=t.example.com|443|{"protocol":"trojan","password":"pw","tls":{"server_name":"t.example.com","fingerprint":"random"},"transport":{"type":"httpupgrade","path":"/up"}}"#,
            ),
            (
                serde_json::json!({"name":"mt","host":"mt.example.com","addresses":["198.51.100.26"],"port":443,
                    "protocol":"vmess","uuid":"0b7d5e43-91c2-4f6a-b8e1-2d3c4b5a6978","security":"aes-128-gcm",
                    "tls":{"server_name":"mt.example.com"},"transport":{"type":"grpc","service_name":"g"}}),
                r#"vmess|host=mt.example.com|443|{"protocol":"vmess","uuid":"0b7d5e43-91c2-4f6a-b8e1-2d3c4b5a6978","security":"aes-128-gcm","tls":{"server_name":"mt.example.com","fingerprint":"chrome"},"transport":{"type":"grpc","service_name":"g"}}"#,
            ),
        ];
        for (j, want) in cases {
            let n: ImportedNode = serde_json::from_value(j).unwrap();
            let out = to_nodes("sub-1", vec![n], &mut vec![]);
            assert_eq!(identity(&out[0]), want);
        }
    }

    /// 发现 33：地址直接写成 IP 的节点 host 是 None（to_nodes），身份里就没有地址。机场常给同一组口令、端口
    /// 配不同的 IP：两台服务器被认成同一个节点
    /// fromMitm（不分大小写）只给 Xray 的 MITM 入站用：链接里作为服务器名、ALPN 时这个节点跳过，其余照旧导入
    /// （check_xray，GO-2026-6651）
    #[test]
    fn from_mitm_nodes_are_skipped_on_import() {
        let text = "trojan://p@198.51.100.10:443?type=xhttp&sni=fromMitm#M1\n\
                    trojan://p@198.51.100.10:443?type=xhttp&sni=a.example&alpn=h2,FROMMITM#M2\n\
                    trojan://p@198.51.100.10:443?type=xhttp&sni=a.example#OK";
        let p = crate::parse::parse(text).unwrap();
        assert_eq!(p.nodes.len(), 3, "{:?}", p.skipped);
        let imported = p
            .nodes
            .into_iter()
            .map(|n| ImportedNode {
                name: n.name,
                addresses: vec![n.host.parse().unwrap()],
                host: n.host,
                port: n.port,
                protocol: n.protocol,
            })
            .collect();
        let mut skipped = vec![];
        let nodes = to_nodes("sub-1", imported, &mut skipped);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "OK");
        let r: Vec<_> = skipped.iter().map(|s| (s.name.as_str(), s.reason.as_str())).collect();
        assert_eq!(r, [("M1", "tls_invalid"), ("M2", "tls_invalid")]);
    }

    #[test]
    fn ip_nodes_differing_only_in_address_are_different_nodes() {
        let mut skipped = vec![];
        let a = node("a");
        let mut b = node("b");
        b.host = "198.51.100.11".into();
        b.addresses = vec!["198.51.100.11".parse().unwrap()];
        let nodes = to_nodes("sub-1", vec![a, b], &mut skipped);
        assert_eq!((nodes[0].host.as_deref(), nodes[1].host.as_deref()), (None, None));
        assert_ne!(identity(&nodes[0]), identity(&nodes[1]), "地址不同的两台服务器");
    }

    #[test]
    fn domain_nodes_match_on_the_domain_and_ip_nodes_on_their_addresses() {
        let mut skipped = vec![];
        let mut d1 = reality("d1", "Node.Example.com", &["198.51.100.10"], "chrome");
        d1.port = 443;
        let mut d2 = reality("d2", "node.example.com.", &["198.51.100.99", "203.0.113.5"], "chrome");
        d2.port = 443;
        let other = reality("d3", "other.example.com", &["198.51.100.10"], "chrome");
        let ip_a = reality("a", "198.51.100.10", &["198.51.100.10"], "chrome");
        let ip_b = reality("b", "198.51.100.10", &["198.51.100.10"], "firefox");
        let n = to_nodes("sub-1", vec![d1, d2, other, ip_a, ip_b], &mut skipped);
        assert_eq!(identity(&n[0]), identity(&n[1]), "同一个域名（大小写、末尾的点不算）：地址换了也是同一个节点");
        assert_ne!(identity(&n[0]), identity(&n[2]), "别的域名");
        assert_ne!(identity(&n[2]), identity(&n[3]), "域名节点和 IP 节点地址一样也不是同一个");
        assert_ne!(identity(&n[3]), identity(&n[4]), "参数不同（uTLS 指纹）");
        // 地址的先后不算
        let mut x = n[3].clone();
        x.addresses = vec!["198.51.100.11".parse().unwrap(), "198.51.100.10".parse().unwrap()];
        let mut y = x.clone();
        y.addresses.reverse();
        assert_eq!(identity(&x), identity(&y));
    }

    #[test]
    fn matched_nodes_keep_their_id_and_order_new_ones_go_last_with_fresh_ids() {
        let mut skipped = vec![];
        let old = to_nodes(
            "sub-1",
            vec![
                reality("A", "198.51.100.10", &["198.51.100.10"], "chrome"),
                reality("B", "198.51.100.11", &["198.51.100.11"], "chrome"),
                reality("C", "198.51.100.12", &["198.51.100.12"], "chrome"),
            ],
            &mut skipped,
        );
        let mut old = old;
        old[2].operator = Some("运营商".into());
        old[2].exit_ipv6 = true;
        // 机场换了顺序、改了名字、去掉 B、加了 D 和 E；订阅里 C 出现了两次（第二个算新节点）
        let fresh = to_nodes(
            "sub-1",
            vec![
                reality("D", "198.51.100.13", &["198.51.100.13"], "chrome"),
                reality("C 新名字", "198.51.100.12", &["198.51.100.12"], "chrome"),
                reality("A", "198.51.100.10", &["198.51.100.10"], "chrome"),
                reality("C 又一个", "198.51.100.12", &["198.51.100.12"], "chrome"),
            ],
            &mut skipped,
        );
        let taken: BTreeSet<String> = old.iter().map(|n| n.id.clone()).chain(["sub-1-5".to_string()]).collect();
        let c = correspond("sub-1", &old, fresh, &taken);
        let ids: Vec<(&str, &str)> = c.members.iter().map(|n| (n.id.as_str(), n.name.as_str())).collect();
        assert_eq!(
            ids,
            [("sub-1-1", "A"), ("sub-1-3", "C 新名字"), ("sub-1-4", "D"), ("sub-1-6", "C 又一个")],
            "对应上的沿用原来的 id 和先后；新节点按订阅里的顺序排在后面，id 不和已有的（包括去掉的 sub-1-2）重复"
        );
        assert_eq!(c.removed.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["B"]);
        assert_eq!(c.added.len(), 2);
        assert_eq!((c.kept, c.readdressed.len()), (2, 0));
        assert_eq!(
            (c.members[1].operator.as_deref(), c.members[1].exit_ipv6),
            (Some("运营商"), true),
            "设备上记的沿用"
        );
    }

    #[test]
    fn domain_nodes_keep_their_addresses_while_the_new_resolution_overlaps() {
        let mut skipped = vec![];
        let old = to_nodes(
            "sub-1",
            vec![reality("d", "n.example.com", &["198.51.100.10", "198.51.100.11"], "chrome")],
            &mut skipped,
        );
        let taken: BTreeSet<String> = old.iter().map(|n| n.id.clone()).collect();
        let again = |addrs: &[&str]| {
            let f = to_nodes("sub-1", vec![reality("d", "n.example.com", addrs, "chrome")], &mut vec![]);
            correspond("sub-1", &old, f, &taken)
        };
        let c = again(&["198.51.100.11", "198.51.100.12"]);
        assert_eq!(c.members[0].addresses, old[0].addresses, "有交集：沿用原来的地址（引擎配置不变）");
        assert!(c.readdressed.is_empty() && c.added.is_empty() && c.removed.is_empty());
        let c = again(&["203.0.113.7"]);
        assert_eq!(c.members[0].addresses, ["203.0.113.7".parse::<std::net::IpAddr>().unwrap()], "没有交集：换成新的");
        assert_eq!((c.members[0].id.as_str(), c.readdressed.len(), c.added.len()), ("sub-1-1", 1, 0));
    }

    /// 发现 46：导入后立即使用，在同一个事务里改用导入建的线路（事务核对的就是它）；只改当前线路，系统线路不动。
    /// 没建线路、不是全局模式时给出明确的码，不去应用
    #[test]
    fn import_and_use_switches_to_the_new_line_in_the_same_model() {
        let base = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let (mut new, preview) =
            build_import(&base, ok_result(vec![node("n")]), None, true, false, None, None).unwrap();
        let chain = preview.chain.clone().expect("建了线路");
        assert_ne!(new.exit_mode.active, chain, "只导入时当前线路不变");
        use_imported_line(&mut new, &preview).unwrap();
        assert_eq!(new.exit_mode.active, chain);
        assert_eq!(new.system_chain, base.system_chain, "系统线路不动");

        let (mut new, preview) =
            build_import(&base, ok_result(vec![node("n")]), None, false, false, None, None).unwrap();
        assert_eq!(use_imported_line(&mut new, &preview).unwrap_err().code, "no_line_to_use");

        let mut seg = base.clone();
        seg.exit_mode.mode = crate::model::Mode::PerSegment;
        let (mut new, preview) = build_import(&seg, ok_result(vec![node("n")]), None, true, false, None, None).unwrap();
        assert_eq!(use_imported_line(&mut new, &preview).unwrap_err().code, "not_global_mode");
    }

    /// 基线配置加一个订阅：群组 sub-1 是当前线路 sub-1-c（全局，也是系统线路）的第一跳
    fn sub_model(nodes: Vec<ImportedNode>, url: &str) -> Model {
        let mut m = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let nodes = to_nodes("sub-1", nodes, &mut vec![]);
        m.groups.push(Group {
            id: "sub-1".into(),
            name: "订阅".into(),
            members: nodes.iter().map(|n| n.id.clone()).collect(),
            policy: if nodes.len() > 1 { Policy::Latency } else { Policy::Failover },
            selected: None,
            exit_countries: Vec::new(),
        });
        m.nodes.extend(nodes);
        m.chains.push(Chain { id: "sub-1-c".into(), name: "订阅".into(), hops: vec!["sub-1".into()], exit: None });
        m.exit_mode.active = "sub-1-c".into();
        m.subscriptions.push(Subscription {
            id: "sub-1".into(),
            name: "订阅".into(),
            url: url.into(),
            group: "sub-1".into(),
            userinfo: None,
            updated: Some(1),
            auto_update: true,
            dropped: vec![],
        });
        assert!(!has_errors(&check(&m)), "{:?}", check(&m));
        m
    }

    const HTTPS: &str = "https://sub.example.com/api?token=t";

    fn fetched(nodes: Vec<ImportedNode>) -> ImportResult {
        ImportResult { userinfo: Some(UserInfo { total: Some(100), ..Default::default() }), ..ok_result(nodes) }
    }

    fn two() -> Vec<ImportedNode> {
        vec![
            reality("R1", "198.51.100.10", &["198.51.100.10"], "chrome"),
            reality("R2", "198.51.100.10", &["198.51.100.10"], "firefox"),
        ]
    }

    /// 按 D89 算一次：(计划, 判断)
    fn decide(base: &Model, nodes: Vec<ImportedNode>) -> (Plan, Verdict) {
        let plan = plan_update(base, "sub-1", fetched(nodes), Some(2)).unwrap();
        let same = engine_same(base, &plan.new, &singbox::Options::default());
        let url = base.subscriptions.iter().find(|s| s.id == "sub-1").unwrap().url.clone();
        let v = verdict(&plan, same, url.starts_with("http://"));
        (plan, v)
    }

    #[test]
    fn unchanged_cases_keep_the_engine_config_and_guard_sets() {
        let base = sub_model(two(), HTTPS);
        // (a) 一模一样
        let (p, v) = decide(&base, two());
        assert_eq!(v, Verdict::Unchanged);
        assert!(p.same_nodes && !p.preview.changed);
        assert_eq!(p.new.subscriptions.last().unwrap().updated, Some(2), "更新时间、流量照样保存");
        // (b) 同样的节点换了顺序
        let mut rev = two();
        rev.reverse();
        let (p, v) = decide(&base, rev);
        assert_eq!(v, Verdict::Unchanged);
        assert_eq!(p.new.group("sub-1").unwrap().members, base.group("sub-1").unwrap().members, "沿用原来的先后");
        // (d) 只改了名字和流量、到期信息
        let mut renamed = two();
        renamed[0].name = "新名字".into();
        let (p, v) = decide(&base, renamed);
        assert_eq!(v, Verdict::Unchanged);
        assert_eq!(p.new.node("sub-1-1").unwrap().name, "新名字");
        assert_eq!(p.new.subscriptions.last().unwrap().userinfo.as_ref().and_then(|u| u.total), Some(100));
        // (c) 带域名的节点重新解析出的地址变了，和原来的有交集
        let dom = vec![reality("D", "live-a.test", &["198.51.100.10"], "chrome")];
        let base = sub_model(dom, HTTPS);
        let (p, v) = decide(&base, vec![reality("D", "live-a.test", &["198.51.100.10", "198.51.100.77"], "chrome")]);
        assert_eq!(v, Verdict::Unchanged);
        assert_eq!(p.new.node("sub-1-1").unwrap().addresses, base.node("sub-1-1").unwrap().addresses);
        // 对照：没有交集就是有变化（地址换了，guard 的白名单跟着变）
        let (p, v) = decide(&base, vec![reality("D", "live-a.test", &["198.51.100.77"], "chrome")]);
        assert_eq!(v, Verdict::Apply);
        assert!(p.preview.changed && p.preview.readdressed.len() == 1 && p.preview.added.is_empty());
        assert!(!engine_same(&base, &p.new, &singbox::Options::default()));
    }

    /// 发现 33 对手动更新的影响：机场把一台服务器换了 IP（口令、端口不变）。以前的身份认不出来：预览说没有变化
    /// （新增 0、移除 0、不变 2），界面上没有"应用变更"；固定用的那个节点被挪到了另一台服务器上
    #[test]
    fn a_server_moved_to_another_ip_shows_in_the_diff_and_unpins() {
        let ss_at = |name: &str, ip: &str| {
            let mut n = node(name);
            n.host = ip.into();
            n.addresses = vec![ip.parse().unwrap()];
            n.protocol = Protocol::shadowsocks("2022-blake3-aes-128-gcm", "pw");
            n
        };
        let mut base = sub_model(vec![ss_at("X", "198.51.100.10"), ss_at("Y", "198.51.100.11")], HTTPS);
        let g = base.groups.iter_mut().find(|g| g.id == "sub-1").unwrap();
        (g.policy, g.selected) = (Policy::Manual, Some("sub-1-2".into()));
        let plan =
            plan_update(&base, "sub-1", fetched(vec![ss_at("X", "198.51.100.10"), ss_at("Z", "198.51.100.12")]), None)
                .unwrap();
        let p = &plan.preview;
        let hosts = |v: &[PreviewNode]| v.iter().map(|n| n.host.clone()).collect::<Vec<_>>();
        assert_eq!(
            (hosts(&p.added), hosts(&p.removed), p.unchanged),
            (vec!["198.51.100.12".to_string()], vec!["198.51.100.11".to_string()], 1)
        );
        assert!(p.changed && p.unpinned, "固定的节点（198.51.100.11）不在了：改回自动，不挪到别的服务器上");
        let g = plan.new.group("sub-1").unwrap();
        assert_eq!((g.policy, g.selected.as_deref()), (Policy::Latency, None));
        assert_eq!(g.members, ["sub-1-1", "sub-1-3"]);
        // 固定的节点还在：接着固定它（id 不变）
        let plan =
            plan_update(&base, "sub-1", fetched(vec![ss_at("Y", "198.51.100.11"), ss_at("Z", "198.51.100.12")]), None)
                .unwrap();
        let g = plan.new.group("sub-1").unwrap();
        assert_eq!((g.policy, g.selected.as_deref(), plan.preview.unpinned), (Policy::Manual, Some("sub-1-2"), false));
    }

    /// 用户在设备上改过名字的订阅节点：之后每天的更新不能把名字改回机场给的
    #[test]
    fn a_renamed_subscription_node_keeps_its_name() {
        let base = sub_model(two(), HTTPS);
        let renamed = super::super::edit::rename_node(&base, "sub-1-1", "我的入口").unwrap();
        assert!(renamed.node("sub-1-1").unwrap().renamed);
        let (p, v) = decide(&renamed, two());
        assert_eq!(v, Verdict::Unchanged);
        assert_eq!(p.new.node("sub-1-1").unwrap().name, "我的入口", "用户改的名字保留");
        let mut other = two();
        other[0].name = "机场的新名字".into();
        assert_eq!(decide(&renamed, other).0.new.node("sub-1-1").unwrap().name, "我的入口", "机场改名也不覆盖");
    }

    /// 用户删掉的订阅节点：同样的订阅再来一次，它不能作为"新增"回来（定时更新会自动应用、重启引擎）
    #[test]
    fn a_deleted_subscription_node_stays_deleted() {
        let base = sub_model(two(), HTTPS);
        let deleted = super::super::edit::delete_node(&base, "sub-1-2").unwrap();
        let digest = node_digest(base.node("sub-1-2").unwrap());
        assert_eq!(deleted.subscriptions[0].dropped, std::slice::from_ref(&digest), "记下的是身份的摘要");
        // 删掉以后配置里那个 UUID 少了一份（基线里的 REALITY 节点、R1 还用着它）：删掉的节点的凭据没有留下
        let uuids =
            |m: &Model| serde_json::to_string(m).unwrap().matches("c278aae8-8cbe-4688-a79e-3e7786a7fe9e").count();
        assert_eq!(uuids(&deleted), uuids(&base) - 1, "配置里没有第二份凭据");
        let (p, v) = decide(&deleted, two());
        assert!(p.preview.added.is_empty(), "删掉的节点又作为新增回来了：{:?}", p.preview.added);
        assert_eq!(v, Verdict::Unchanged);
        assert_eq!(p.new.group("sub-1").unwrap().members, ["sub-1-1"]);
        assert_eq!((p.preview.still_deleted, p.preview.removed.len(), p.preview.unchanged), (1, 0, 1));
        assert_eq!(p.new.subscriptions[0].dropped, std::slice::from_ref(&digest), "机场还在给：记录留着");
        // 机场不再给它了：记录去掉；之后机场又给了，就是新节点
        let (p, _) = decide(&deleted, vec![two().remove(0)]);
        assert!(p.new.subscriptions[0].dropped.is_empty() && p.preview.still_deleted == 0);
        let (p2, v2) = decide(&p.new, two());
        assert_eq!((v2, p2.preview.added.len()), (Verdict::Apply, 1));
        // 订阅里只剩用户删掉的节点：没有可用节点，原有节点保留
        let only = vec![two().remove(1)];
        let e = plan_update(&deleted, "sub-1", fetched(only), None).err().unwrap();
        assert_eq!(e.code, "no_usable_nodes");
    }

    #[test]
    fn new_issue_categories_are_held_known_ones_are_not() {
        // 第一跳的群组里以前只有 REALITY：出现一个 Shadowsocks（可识别的协议）就等确认
        let base = sub_model(two(), HTTPS);
        let mut with_ss = two();
        with_ss.push(node("SS"));
        let (_, v) = decide(&base, with_ss);
        assert_eq!(v, Verdict::Held(vec!["entry_protocol_identifiable".into()]));
        // 局域网地址
        let mut lan = two();
        lan.push(reality("LAN", "192.168.1.20", &["192.168.1.20"], "chrome"));
        assert_eq!(decide(&base, lan).1, Verdict::Held(vec!["node_address_local".into()]));
        // 不校验证书的节点，群组里以前没有
        let mut insecure = two();
        insecure.push(hy2("HY2", true));
        assert_eq!(decide(&base, insecure.clone()).1, Verdict::Held(vec!["tls_insecure".into()]));
        // 群组里已经有一个不校验证书的节点：再来一个不算新的
        let mut had = two();
        had.push(hy2("HY2", true));
        let base2 = sub_model(had, HTTPS);
        let mut more = insecure;
        more.push({
            let mut n = hy2("HY2-2", true);
            n.port = 9443;
            n
        });
        let (p, v) = decide(&base2, more);
        assert_eq!(v, Verdict::Apply, "{:?}", p.new_issues);
        assert_eq!(p.preview.added.len(), 1);
        // 去掉了带提示的节点：提示少了，照常应用
        assert_eq!(decide(&base2, two()).1, Verdict::Apply);
        // 已经有的提示（单跳）不算
        assert!(check(&base).iter().any(|i| i.code == "single_hop_sees_both"));
    }

    #[test]
    fn plain_http_subscriptions_hold_every_change_and_save_unchanged_quietly() {
        let base = sub_model(two(), "http://sub.example.com/s");
        let mut renamed = two();
        renamed[1].name = "改名".into();
        assert_eq!(decide(&base, renamed).1, Verdict::Unchanged);
        let mut more = two();
        more.push(reality("R3", "198.51.100.10", &["198.51.100.10"], "safari"));
        let (p, v) = decide(&base, more);
        assert_eq!(v, Verdict::Held(vec!["subscription_plain_http".into()]));
        assert!(p.preview.issues.iter().any(|i| i.code == "subscription_plain_http"), "预览里写明为什么等确认");
    }

    /// 只在没有线路用到的群组里：引擎配置、guard 的集合都不变，节点却变了。按变化处理（等确认的规则照样适用），
    /// 应用时配置事务只保存、不重启引擎
    #[test]
    fn groups_no_chain_uses_change_without_touching_the_engine() {
        let mut base = sub_model(two(), HTTPS);
        base.chains.retain(|c| c.id != "sub-1-c");
        base.exit_mode.active = "c2".into();
        let mut more = two();
        more.push(reality("R3", "198.51.100.10", &["198.51.100.10"], "safari"));
        let plan = plan_update(&base, "sub-1", fetched(more), None).unwrap();
        assert!(engine_same(&base, &plan.new, &singbox::Options::default()));
        assert_eq!(verdict(&plan, true, false), Verdict::Apply);
        assert!(!plan.same_nodes);
    }

    #[test]
    fn plan_refuses_empty_and_invalid_results() {
        let base = sub_model(two(), HTTPS);
        let e = plan_update(&base, "sub-1", ok_result(vec![]), None).err().unwrap();
        assert_eq!(e.code, "no_usable_nodes");
        let e = plan_update(
            &base,
            "sub-1",
            ImportResult { ok: false, error: Some("fetch_failed".into()), ..Default::default() },
            None,
        )
        .err()
        .unwrap();
        assert_eq!(e.code, "fetch_failed");
        // 第一跳的节点只有 IPv6（D6、D115）：照样能用，配置检查给出提示
        let p = plan_update(
            &base,
            "sub-1",
            ok_result(vec![reality("v6", "2001:db8::1", &["2001:db8::1"], "chrome")]),
            None,
        )
        .unwrap();
        assert!(crate::check::check(&p.new).iter().any(|i| i.code == "entry_ipv6_only"));
        assert_eq!(plan_update(&base, "nope", ok_result(two()), None).err().unwrap().code, "no_such_subscription");
    }

    /// 交给 Xray 的节点（D124）：这台设备没有 Xray 时全部跳过；有 Xray 时一次导入超过上限的跳过，别的照常
    #[test]
    fn xray_nodes_are_skipped_without_xray_and_over_the_limit() {
        let xr = |name: &str| {
            let mut n = reality(name, "x.example.com", &["198.51.100.20"], "chrome");
            if let Protocol::VlessReality { transport, flow, .. } = &mut n.protocol {
                *flow = None;
                *transport =
                    Transport::Xhttp { path: "/".into(), host: None, mode: "auto".into(), extra: Default::default() };
            }
            n
        };
        assert!(xr("x").protocol.xray());
        let mut r = ok_result(vec![node("ss"), xr("x1"), xr("x2")]);
        limit_xray(&mut r, false);
        assert_eq!(r.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["ss"]);
        assert_eq!(
            r.skipped.iter().map(|s| (s.name.as_str(), s.reason.as_str())).collect::<Vec<_>>(),
            [("x1", "xray_missing"), ("x2", "xray_missing")]
        );
        let mut many: Vec<ImportedNode> = (0..XRAY_IMPORT_LIMIT + 2).map(|i| xr(&format!("x{i}"))).collect();
        many.push(node("ss"));
        let mut r = ok_result(many);
        limit_xray(&mut r, true);
        assert_eq!(r.nodes.len(), XRAY_IMPORT_LIMIT + 1);
        assert_eq!(r.skipped.len(), 2);
        assert!(r.skipped.iter().all(|s| s.reason == "xray_import_limit"));
        assert_eq!(r.nodes.last().unwrap().name, "ss");
    }

    fn reality(name: &str, host: &str, addrs: &[&str], fp: &str) -> ImportedNode {
        ImportedNode {
            name: name.into(),
            host: host.into(),
            addresses: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            port: 443,
            protocol: Protocol::VlessReality {
                encryption: None,
                mldsa65_verify: None,
                spider_x: None,
                uuid: "c278aae8-8cbe-4688-a79e-3e7786a7fe9e".into(),
                flow: Some("xtls-rprx-vision".into()),
                server_name: "www.site.test".into(),
                public_key: "Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE".into(),
                short_id: "86569f7fe55c8725".into(),
                fingerprint: fp.into(),
                transport: Transport::Tcp,
            },
        }
    }

    fn hy2(name: &str, insecure: bool) -> ImportedNode {
        ImportedNode {
            name: name.into(),
            host: "198.51.100.10".into(),
            addresses: vec!["198.51.100.10".parse().unwrap()],
            port: 8443,
            protocol: Protocol::Hysteria2 {
                password: "p".into(),
                server_name: "hy2.test".into(),
                obfs_password: Some("o".into()),
                hop_ports: None,
                certificate: None,
                insecure,
            },
        }
    }

    #[test]
    fn previews_are_single_use_expire_and_can_be_cleared() {
        let base = sub_model(two(), HTTPS);
        let mut more = two();
        more.push(reality("R3", "198.51.100.10", &["198.51.100.10"], "safari"));
        let plan = plan_update(&base, "sub-1", fetched(more), None).unwrap();
        let t0 = Instant::now();
        let cached = |at| Cached { base: base.clone(), new: plan.new.clone(), preview: plan.preview.clone(), at };
        let mut c = PreviewCache::default();
        c.put("sub-1", cached(t0));
        assert!(c.take("sub-2", t0).is_none(), "别的订阅的预览");
        let got = c.take("sub-1", t0 + Duration::from_secs(1)).expect("有效期里");
        assert_eq!((got.new, got.base), (plan.new.clone(), base.clone()), "应用的就是预览时算出的那一份");
        assert!(c.take("sub-1", t0 + Duration::from_secs(2)).is_none(), "只能用一次");
        c.put("sub-1", cached(t0));
        assert!(c.take("sub-1", t0 + PREVIEW_TTL).is_none(), "10 分钟以后作废");
        assert!(c.take("sub-1", t0).is_none(), "过期的拿过一次也就没有了");
        c.put("sub-1", cached(t0));
        c.put("sub-1", cached(t0 + Duration::from_secs(5)));
        assert!(c.take("sub-1", t0 + PREVIEW_TTL + Duration::from_secs(1)).is_some(), "新的预览替换旧的，从新的算");
        c.put("sub-1", cached(t0));
        c.clear();
        assert!(c.take("sub-1", t0).is_none(), "锁定、清除、解锁、紧急状态时清空");
    }

    #[test]
    fn validate_rejects_oversized_results() {
        assert!(validate(&ok_result(vec![node("a")])).is_ok());
        let mut n = node("a");
        n.name = "x".repeat(parse::MAX_NAME + 1);
        assert!(validate(&ok_result(vec![n])).is_err());
        let mut n = node("a");
        n.addresses.clear();
        assert!(validate(&ok_result(vec![n])).is_err());
        let mut n = node("a");
        n.protocol = Protocol::shadowsocks("aes-256-gcm", "p".repeat(MAX_FIELD + 1));
        assert!(validate(&ok_result(vec![n])).is_err());
        assert!(validate(&ok_result(vec![node("a"); parse::MAX_NODES + 1])).is_err());
        let r = ImportResult { userinfo: Some(UserInfo::default()), ..ok_result(vec![]) };
        assert!(validate(&r).is_ok());
    }

    #[test]
    fn bad_single_node_is_skipped_not_fatal() {
        let mut bad = node("weak");
        bad.protocol = Protocol::shadowsocks("rc4-md5", "p");
        let mut local = node("loop");
        local.addresses = vec!["127.0.0.1".parse().unwrap()];
        let mut skipped = vec![];
        let nodes = to_nodes("imp-1", vec![node("good"), bad, local], &mut skipped);
        assert_eq!(nodes.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["imp-1-1"]);
        let reasons: Vec<&str> = skipped.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(reasons, ["ss_method_unsupported", "node_address_invalid"]);
    }

    /// 经 CDN、开着 ECH 的 Trojan 节点（D117）
    fn cdn(name: &str, ip: &str, config: &str) -> ImportedNode {
        use crate::model::{Ech, Tls, Transport};
        ImportedNode {
            name: name.into(),
            host: ip.into(),
            addresses: vec![ip.parse().unwrap()],
            port: 443,
            protocol: Protocol::Trojan {
                password: "pw".into(),
                tls: Tls {
                    cert_sha256: vec![],
                    verify_names: vec![],
                    server_name: "hidden.cdn.test".into(),
                    alpn: vec![],
                    fingerprint: "chrome".into(),
                    insecure: false,
                    certificate: None,
                    ech: Some(Ech { config: config.into(), query_name: None }),
                },
                transport: Transport::Ws { path: "/w".into(), host: None, early_data: None },
            },
        }
    }

    fn ech_of(m: &Model, id: &str) -> String {
        m.node(id).unwrap().protocol.tls().unwrap().ech.clone().unwrap().config
    }

    /// D117：经隧道没查到 ECH 配置的节点跳过（ech_config_unavailable）；订阅更新时已有的节点沿用存着的配置
    /// （这次没查到、查到的不一样，都算同一个节点，不重启引擎），新节点没查到配置的跳过
    #[test]
    fn ech_configs_are_carried_over_on_subscription_updates() {
        let real = crate::ech::tests::REAL;
        let other = crate::ech::normalize(&crate::ech::tests::good("other.example"));
        let mut skipped = vec![];
        let n = to_nodes("imp-1", vec![cdn("A", "104.16.1.1", real), cdn("B", "104.16.1.2", "")], &mut skipped);
        assert_eq!(n.len(), 1);
        assert_eq!(skipped, [Skipped { name: "B".into(), reason: "ech_config_unavailable".into() }]);

        let base = sub_model(vec![cdn("A", "104.16.1.1", real)], HTTPS);
        for config in ["", other.as_str(), real] {
            let (p, v) = decide(&base, vec![cdn("A", "104.16.1.1", config)]);
            assert_eq!(v, Verdict::Unchanged, "{config}");
            assert_eq!(ech_of(&p.new, "sub-1-1"), real, "{config}");
        }
        // 新节点：查到了就加进来，没查到跳过
        let (p, v) = decide(&base, vec![cdn("A", "104.16.1.1", ""), cdn("B", "104.16.1.2", &other)]);
        assert_eq!(v, Verdict::Apply);
        assert_eq!((ech_of(&p.new, "sub-1-1"), ech_of(&p.new, "sub-1-2")), (real.to_string(), other.clone()));
        let (p, _) = decide(&base, vec![cdn("A", "104.16.1.1", real), cdn("B", "104.16.1.2", "")]);
        assert_eq!(p.preview.skipped, [Skipped { name: "B".into(), reason: "ech_config_unavailable".into() }]);
        // 关掉 ECH、换了查询的名字：不是同一个节点
        let mut off = cdn("A", "104.16.1.1", real);
        if let Protocol::Trojan { tls, .. } = &mut off.protocol {
            tls.ech = None;
        }
        let (p, _) = decide(&base, vec![off]);
        assert_eq!((p.preview.added.len(), p.preview.removed.len()), (1, 1));
    }

    /// D117：privparse 交回来的 ECH 查询结果按个数、长度核对
    #[test]
    fn ech_lookup_results_are_bounded() {
        let ok = |ech: Vec<parse::EchFound>| validate(&ImportResult { ok: true, ech, ..Default::default() });
        let found = |name: &str, config: Option<String>| parse::EchFound { name: name.into(), config };
        assert_eq!(
            ok(vec![found("a.example", Some(crate::ech::tests::REAL.into())), found("b.example", None)]),
            Ok(())
        );
        assert_eq!(ok(vec![found("a.example", Some("A".repeat(20000)))]), Err("field_too_long"));
        assert_eq!(
            ok((0..=parse::MAX_ECH_NAMES).map(|i| found(&format!("n{i}.example"), None)).collect()),
            Err("too_many")
        );
    }

    /// L1（D116）：解析时没拦下的 VMess 加密方式、Vision 配 WebSocket，导入时逐个节点检查跳过，别的节点照常导入
    #[test]
    fn bad_l1_nodes_are_skipped_one_by_one() {
        use crate::model::{Tls, Transport};
        let tls = Tls {
            cert_sha256: vec![],
            verify_names: vec![],
            server_name: "t.example".into(),
            alpn: vec![],
            fingerprint: "chrome".into(),
            insecure: false,
            certificate: None,
            ech: None,
        };
        let ws = Transport::Ws { path: "/".into(), host: None, early_data: None };
        let with = |name: &str, protocol: Protocol| ImportedNode { protocol, ..node(name) };
        let good = with("trojan", Protocol::Trojan { password: "p".into(), tls: tls.clone(), transport: ws.clone() });
        let cfb = with(
            "cfb",
            Protocol::Vmess { uuid: "u".into(), security: "aes-128-cfb".into(), tls: None, transport: Transport::Tcp },
        );
        let vision_ws = with(
            "vision",
            Protocol::Vless {
                encryption: None,
                uuid: "u".into(),
                flow: Some("xtls-rprx-vision".into()),
                tls: Some(tls),
                transport: ws,
            },
        );
        let mut skipped = vec![];
        let nodes = to_nodes("imp-1", vec![cfb, good, vision_ws], &mut skipped);
        assert_eq!(nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["trojan"]);
        let reasons: Vec<&str> = skipped.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(reasons, ["vmess_security_unsupported", "vless_flow_unsupported"]);
    }

    #[test]
    fn sandbox_endings_are_classified() {
        use std::os::unix::process::ExitStatusExt;
        let code = |c: i32| std::process::ExitStatus::from_raw(c << 8);
        let signal = std::process::ExitStatus::from_raw;
        let mut report = [0u8; sandbox::REPORT_MAX];
        let n = sandbox::format_report(&mut report, 41, sandbox::filter::AUDIT_ARCH_X86_64);
        let report = &report[..n];
        assert_eq!(sandbox_ending(&code(0), b""), None);
        assert_eq!(sandbox_ending(&code(1), report), None, "别的退出码带着报告也不算");
        assert_eq!(sandbox_ending(&signal(libc::SIGKILL), b""), None, "超时被 privd 杀掉");
        assert_eq!(sandbox_ending(&signal(libc::SIGSEGV), b""), None, "panic=abort 以后 raise 被拒，非法指令结束");
        assert_eq!(sandbox_ending(&signal(libc::SIGSYS), b""), Some(Ending::Sandbox(Violation::Killed)));
        assert_eq!(
            sandbox_ending(&code(sandbox::EXIT_TRAP), report),
            Some(Ending::Sandbox(Violation::Trapped(sandbox::Trapped {
                nr: 41,
                arch: sandbox::filter::AUDIT_ARCH_X86_64
            })))
        );
        assert_eq!(
            sandbox_ending(&code(sandbox::EXIT_TRAP), b"trap 41\n"),
            Some(Ending::Sandbox(Violation::Unreported))
        );
        assert_eq!(sandbox_ending(&code(sandbox::EXIT_STAGE2_FAILED), b""), Some(Ending::Stage2Failed));
    }

    #[test]
    fn mode_labels_and_bounded_stderr() {
        assert_eq!(mode_label(&[]), "import");
        assert_eq!(mode_label(&["--boot"]), "boot");
        assert_eq!(mode_label(&["--release"]), "release");
        assert_eq!(mode_label(&["--sandbox-probe", "fork; rm"]), "sandbox-probe forkrm");
        let mut big = vec![b'x'; 100_000];
        big.extend_from_slice(b"\nlast line\n");
        let kept = read_bounded(&big[..], 512);
        assert_eq!(kept.len(), 512, "多的读掉扔掉");
        assert!(kept.ends_with(b"\nlast line\n"), "留下的是最后的 512 字节");
        assert_eq!(read_bounded(&b"short"[..], 512), b"short");
    }

    /// 沙箱建不起来时派生失败，错误里写明是哪一步：root 时准备好以后删掉 privparse（绑定那一步失败），
    /// 别的用户在第一步（unshare 要 CAP_SYS_ADMIN）就失败
    #[test]
    fn spawn_fails_closed_and_names_the_step() {
        let dir = std::env::temp_dir().join(format!("privd-spawn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("privparse");
        std::fs::write(&bin, b"").unwrap();
        let jail = sandbox::jail::Jail::prepare(&bin, &dir.join(sandbox::jail::MOUNT_POINT), 1005, 1005, 30).unwrap();
        std::fs::remove_file(&bin).unwrap();
        let err = spawn_jailed(jail, &[]).unwrap_err();
        let root = unsafe { libc::geteuid() } == 0;
        let step = if root { sandbox::jail::Step::BindBinary } else { sandbox::jail::Step::Unshare };
        assert!(err.contains(step.name()), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 沙箱给派生加了多少时间（D88 的测量，平时跳过；要 root）：同一个静态链接的 privparse（`PRIVD_BENCH_PRIVPARSE`）
    /// 交替派生 N 次（`PRIVD_BENCH_N`，默认 200），带沙箱（`spawn_sandboxed`）和修正之前的做法（std 换 uid/gid，
    /// `PDEATHSIG`、`no_new_privs`、rlimit，没有挂载命名空间和第一层过滤），每次从派生到它退出。标准输入是空的：
    /// privparse 按导入模式读到 EOF、写一行 bad_request 就退出。打印两种的中位数、90 分位和差
    ///
    /// `PRIVD_BENCH_PRIVPARSE=target/sim/privparse cargo test -p privd --lib sandbox_spawn_overhead -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn sandbox_spawn_overhead() {
        let Some(bin) = std::env::var_os("PRIVD_BENCH_PRIVPARSE").map(std::path::PathBuf::from) else {
            eprintln!("跳过：没有给 PRIVD_BENCH_PRIVPARSE");
            return;
        };
        let n: usize = std::env::var("PRIVD_BENCH_N").ok().and_then(|v| v.parse().ok()).unwrap_or(200);
        let dir = std::env::temp_dir().join(format!("privd-bench-{}", std::process::id()));
        let mp = dir.join(sandbox::jail::MOUNT_POINT);
        let old = || {
            let mut cmd = Command::new(&bin);
            cmd.env_clear()
                .current_dir("/")
                .uid(1005)
                .gid(1005)
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            unsafe {
                cmd.pre_exec(|| {
                    let lim = |res, v: u64| libc::setrlimit(res, &libc::rlimit { rlim_cur: v, rlim_max: v });
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                        || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || lim(libc::RLIMIT_AS, 512 << 20) != 0
                        || lim(libc::RLIMIT_CPU, DEFAULT_CPU_SECS) != 0
                        || lim(libc::RLIMIT_NOFILE, 32) != 0
                        || lim(libc::RLIMIT_FSIZE, 0) != 0
                        || lim(libc::RLIMIT_CORE, 0) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            cmd.spawn().unwrap()
        };
        let time = |mut c: std::process::Child| {
            drop(c.stdin.take());
            let mut out = String::new();
            c.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            assert!(c.wait().unwrap().success() && out.contains("bad_request"), "{out}");
        };
        let (mut with, mut without) = (Vec::with_capacity(n), Vec::with_capacity(n));
        for _ in 0..n {
            let t = Instant::now();
            time(spawn_sandboxed(&bin, &mp, 1005, &[], DEFAULT_CPU_SECS).unwrap());
            with.push(t.elapsed());
            let t = Instant::now();
            time(old());
            without.push(t.elapsed());
        }
        let stats = |v: &mut Vec<Duration>| {
            v.sort();
            (v[v.len() / 2], v[v.len() * 9 / 10])
        };
        let ((wm, w9), (om, o9)) = (stats(&mut with), stats(&mut without));
        let us = |d: Duration| d.as_secs_f64() * 1e6;
        println!(
            "派生到退出，{n} 次：带沙箱 中位数 {:.0} µs、90 分位 {:.0} µs；修正之前的做法 中位数 {:.0} µs、90 分位 {:.0} µs；\
             中位数之差 {:.0} µs",
            us(wm),
            us(w9),
            us(om),
            us(o9),
            us(wm) - us(om)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 整组查杀：派生的后台孙进程一起退出（沙箱里建不了进程，这是另一道保险）
    #[test]
    fn kill_sandbox_group_reaps_grandchildren() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 60 & echo $!; exit 0"])
            .process_group(0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut line = String::new();
        let mut stdout = child.stdout.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sandbox_exited(pid).unwrap() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        kill_sandbox_group(pid);
        let _ = child.wait();
        let _ = stdout.read_to_string(&mut line);
        let grandchild: i32 = line.trim().parse().expect("grandchild pid");
        let kill_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < kill_deadline {
            if unsafe { libc::kill(grandchild, 0) } != 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("grandchild {grandchild} survived kill_sandbox_group");
    }

    fn ovpn(name: &str, account: Option<(&str, &str)>) -> ImportedNode {
        ImportedNode {
            name: name.into(),
            host: "198.51.100.30".into(),
            addresses: vec!["198.51.100.30".parse().unwrap()],
            port: 1194,
            protocol: Protocol::Openvpn {
                network: "udp".into(),
                remotes: vec![],
                ca: Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into()),
                peer_fingerprint: vec![],
                cert: None,
                key: None,
                username: Some(account.map_or("", |a| a.0).into()),
                password: Some(account.map_or("", |a| a.1).into()),
                verify_name: None,
                verify_name_type: None,
                tls_wrap: None,
                data_ciphers: vec![],
                data_ciphers_fallback: None,
                auth: None,
                mtu: None,
                mss_fix: None,
                compress: None,
            },
        }
    }

    fn socks(name: &str) -> ImportedNode {
        ImportedNode {
            name: name.into(),
            host: "198.51.100.40".into(),
            addresses: vec!["198.51.100.40".parse().unwrap()],
            port: 1080,
            protocol: Protocol::Socks { username: None, password: None },
        }
    }

    fn account_of(m: &Model, id: &str) -> (String, String) {
        let Protocol::Openvpn { username: Some(u), password: Some(p), .. } = &m.node(id).unwrap().protocol else {
            panic!()
        };
        (u.clone(), p.clone())
    }

    /// D121：`.ovpn` 要账号时用导入请求里的账号；没给的跳过，写明原因
    #[test]
    fn ovpn_account_is_filled_from_the_request_or_the_node_skipped() {
        let base: Model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let r = || ok_result(vec![ovpn("v1", None), ovpn("v2", None), node("ss")]);
        let acc = Account { username: " alice ".into(), password: "pw".into() };
        let (new, p) = build_import(&base, r(), None, true, false, None, Some(&acc)).unwrap();
        assert_eq!(p.added.len(), 3);
        assert_eq!(account_of(&new, &p.added[0].id), ("alice".into(), "pw".into()));
        // 没给账号（或者给的是空的）：两个 OpenVPN 节点跳过，别的照常
        for acc in [None, Some(Account { username: " ".into(), password: "pw".into() })] {
            let (_, p) = build_import(&base, r(), None, true, false, None, acc.as_ref()).unwrap();
            assert_eq!(p.added.len(), 1);
            let why: Vec<&str> = p.skipped.iter().map(|s| s.reason.as_str()).collect();
            assert_eq!(why, ["ovpn_credentials_required", "ovpn_credentials_required"]);
        }
        // 只有要账号的节点、又没给：没有可用的节点
        let e = build_import(&base, ok_result(vec![ovpn("v1", None)]), None, true, false, None, None).unwrap_err();
        assert_eq!(e.code, "no_usable_nodes");
        // 内嵌了账号的不用请求里的
        let (new, p) =
            build_import(&base, ok_result(vec![ovpn("v", Some(("bob", "x")))]), None, true, false, None, Some(&acc))
                .unwrap();
        assert_eq!(account_of(&new, &p.added[0].id), ("bob".into(), "x".into()));
        // 账号不出现在预览里，Debug 也不打印口令
        assert!(!serde_json::to_string(&p).unwrap().contains("\"x\""));
        assert!(!format!("{acc:?}").contains("pw"));
    }

    /// D121：订阅更新时要账号的节点沿用群组里原来的账号
    #[test]
    fn subscription_update_keeps_the_ovpn_account() {
        let base: Model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let acc = Account { username: "alice".into(), password: "pw".into() };
        let mut r = ok_result(vec![ovpn("v1", None)]);
        r.subscription_url = Some("https://sub.example/x.ovpn".into());
        let (m, p) = build_import(&base, r, None, true, false, None, Some(&acc)).unwrap();
        let id = p.subscription.unwrap();
        let mut again = ovpn("v1", None);
        again.port = 1195;
        let plan = plan_update(&m, &id, ok_result(vec![again]), None).unwrap();
        let g = plan.new.group(&id).unwrap();
        assert_eq!(account_of(&plan.new, &g.members[0]), ("alice".into(), "pw".into()));
    }

    /// D121：只做内层的节点
    #[test]
    fn inner_only_nodes_get_a_group_without_a_line() {
        let base: Model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        // 只有这类节点：建群组、不建单跳线路，预览说明要加到线路后面
        let (new, p) =
            build_import(&base, ok_result(vec![socks("r1"), socks("r2")]), None, true, false, None, None).unwrap();
        assert!(p.chain.is_none() && new.chains.len() == base.chains.len());
        assert_eq!(p.notice.as_deref(), Some("inner_only_added"));
        assert_eq!(new.group(&p.group).unwrap().members.len(), 2);
        // 和别的节点混在一起：这类节点跳过
        let (_, p) =
            build_import(&base, ok_result(vec![socks("r1"), node("ss")]), None, true, false, None, None).unwrap();
        assert_eq!(p.added.len(), 1);
        assert!(p.chain.is_some() && p.notice.is_none());
        assert_eq!(p.skipped.iter().map(|s| s.reason.as_str()).collect::<Vec<_>>(), ["inner_only_mixed"]);
        // 第一份配置只有这类节点：报错
        let first = Model::skeleton(vec!["eth0".into()]);
        let e = build_import(&first, ok_result(vec![socks("r1")]), None, true, true, None, None).unwrap_err();
        assert_eq!(e.code, "inner_only_needs_entry");
    }

    /// D121：订阅更新同样跳过只做内层的节点（群组做着第一跳，留着的话检查出错，更新失败）
    #[test]
    fn subscription_update_skips_inner_only_nodes() {
        let base: Model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let mut r = ok_result(vec![node("ss")]);
        r.subscription_url = Some("https://sub.example/a".into());
        let (m, p) = build_import(&base, r, None, true, false, None, None).unwrap();
        let id = p.subscription.unwrap();
        // 群组是新线路的第一跳：混进来的 SOCKS5 跳过，更新照常
        let plan = plan_update(&m, &id, ok_result(vec![node("ss"), socks("r1")]), None).unwrap();
        assert_eq!(plan.preview.skipped.iter().map(|s| s.reason.as_str()).collect::<Vec<_>>(), ["inner_only_mixed"]);
        assert_eq!(plan.new.group(&id).unwrap().members.len(), 1);
        // 只剩这类节点：没有可用的节点
        let e = plan_update(&m, &id, ok_result(vec![socks("r1")]), None).err().unwrap();
        assert_eq!(e.code, "no_usable_nodes");
        // 只有这类节点的订阅（群组不做第一跳）：更新照常留着它们
        let mut r = ok_result(vec![socks("r1")]);
        r.subscription_url = Some("https://sub.example/b".into());
        let (m, p) = build_import(&base, r, None, true, false, None, None).unwrap();
        let id = p.subscription.unwrap();
        let plan = plan_update(&m, &id, ok_result(vec![socks("r1"), socks("r2")]), None).unwrap();
        assert!(plan.preview.skipped.is_empty());
        assert_eq!(plan.new.group(&id).unwrap().members.len(), 2);
    }
}
