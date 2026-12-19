//! 给管理界面的只读视图（R2，§12.3）。
//!
//! privweb 拿不到整份配置（`model` 只有 root 能读）：界面要的东西都在这个视图里，按页面的形状给，
//! 而且只给允许给的字段。这里的每个结构体都是一张白名单：字段是一个一个列出来的，不是把数据模型
//! 序列化以后再删掉机密。所以以后数据模型或者协议多了字段，不改这里它就不会出现在视图里。
//!
//! 视图里永远没有：节点的凭据（口令、UUID、私钥、预共享密钥、混淆口令、short id、证书……）、
//! 拨号的密码、订阅地址的路径和参数（令牌在那里）、MAC 地址、ULA 前缀。
//! 被攻破的 privweb 或者被偷的会话能把网弄断，但拿不走节点。

use super::{Daemon, Status};
use crate::check::{check, Level};
use crate::model::{Mode, Model, Policy, UplinkAddr};
use crate::parse::fetch::UserInfo;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct View {
    pub status: Status,
    pub unlock_method: Option<super::vault::Method>,
    /// 还没有配置（首次启动向导）时下面这些都是空的
    pub configured: bool,
    pub mode: Option<Mode>,
    pub active_chain: Option<String>,
    /// 本机流量现在走的线路（`Model::system_line`）：全局模式下就是当前线路
    pub system_chain: Option<String>,
    pub chains: Vec<ChainView>,
    pub groups: Vec<GroupView>,
    pub uplinks: Vec<UplinkView>,
    pub segments: Vec<SegmentView>,
    /// WiFi（wifi.rs）：有没有射频、SSID、是不是还是设置用 WiFi。没有密码。平台没有 WiFi 的设置时是 None
    pub wifi: Option<super::wifi::WifiView>,
    /// WiFi 上联（§6.8，wlup.rs）：能不能用、用着没有、记住的网络（没有密码）、此刻连的哪个。平台没有 WiFi 上联接口时是 None
    pub wlup: Option<super::wlup::WlupView>,
    /// 分流规则（D99），按匹配的顺序。只给登录了的管理界面（视图本来就要登录）
    pub split_rules: Vec<crate::model::SplitRule>,
    /// 安全更新自动安装（D97，"系统"页的开关）
    pub auto_update: crate::model::AutoUpdate,
    /// 物理网口的隔离检测（§7.3，D107）：哪个口放开了、哪个口上接着另一台路由器或光猫
    pub ports: Vec<super::ports::PortView>,
    /// 能不能重新生成上联 MAC（D130）：有网络配置的平台脚本时（真固件）才能。MAC 本身不给
    pub mac_renew: bool,
    /// 在线设备有几台（D131，总览）。设备列表（带 MAC）只在设备页的 `devices` 请求里
    pub devices_online: usize,
    /// 设了自己的回显地址没有（D136，"系统"页的"自己的服务器"）。地址本身不给：里面可能带令牌，和订阅地址一样
    pub echo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainView {
    pub id: String,
    pub name: String,
    pub hops: Vec<HopView>,
    /// 这条线路的提示（只提示、不阻止的那些，D64、D48、D32……）：等级和错误码，界面翻译
    pub issues: Vec<IssueView>,
    /// 指定用这条线路的设备有几台（D148）。没有时不写
    #[serde(skip_serializing_if = "is_zero")]
    pub devices: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct HopView {
    pub group: String,
    pub group_name: String,
    /// 这一跳现在选中的节点（引擎在跑、核对过时才有）
    pub selected: Option<NodeRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeRef {
    pub id: String,
    pub name: String,
    pub protocol: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct IssueView {
    pub level: Level,
    pub code: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupView {
    pub id: String,
    pub name: String,
    pub policy: Policy,
    /// 用户固定用的节点（group_select）。没有就是自动或者别的策略
    pub pinned: Option<NodeRef>,
    /// 现在在用的节点：群组在当前生效的线路上、引擎在跑而且核对过时才有（问引擎）
    pub in_use: Option<NodeRef>,
    pub nodes: Vec<NodeView>,
    pub subscription: Option<SubscriptionView>,
    /// 只用实测从这些国家出去的节点（D127）；手动群组固定了节点时不生效
    pub exit_countries: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub protocol: &'static str,
    /// 用户填的主机：域名，或者 IP
    pub host: String,
    pub port: u16,
    /// 引擎最近一次测延迟（最低延迟群组的定时测速）的结果。true：测通了；false：引擎确实测过、没测通；
    /// None：还没测过或者不知道（手动群组没人测）。规则见 `alive`
    pub alive: Option<bool>,
    /// 测通时的毫秒数。0 是不到 1 毫秒（sing-box 按整毫秒记）
    pub latency_ms: Option<u16>,
    /// 开着 ECH 时（D117）：配置里的公共名称（CDN 公开的名字，ClientHello 外层的 SNI）；配置坏了是空串
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech: Option<String>,
    /// 实测出口（D49、D127，measure.rs）：最近一次测通时的出口 IP、它所属的国家（固件里的离线库现查，查不到是 None）、
    /// 测通的时间（Unix 秒）。没测过、没测通过都是 None
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub measured_at: Option<u64>,
    /// 最近一次没测通（之前测通过的话，上面三项还是那一次的）
    pub exit_failed: bool,
}

/// sing-box 最低延迟群组每个成员测一次最多等 15 秒，一次最多同时测 10 个（1.14 的 urltest）
const PROBE_TIMEOUT_SECS: u64 = 15;
const PROBE_CONCURRENCY: usize = 10;

/// 一个成员通不通（§11.4）。sing-box 的接口分不出"没测过"和"测了没通"：测不通时它把记录删掉，
/// 和从没测过一样，只是没有记录。所以：
/// - 有记录就是通（延迟 0 也是：不到 1 毫秒，记成 0；以前把 0 当成没有记录，在模拟环境里把通的报成了不通）；
/// - 没有记录、群组是最低延迟、而且同一群组同一位置上别的成员有记录，并且离那些记录里最新的一条已经超过
///   一整轮测速最长要的时间（每 10 个成员 15 秒，再加 5 秒余量）：那一轮肯定测完了，它没有记录就是测了没通；
/// - 其余（引擎刚启动、这一轮可能还没测完、手动群组）：不知道。
///
/// 所以一个通的节点不会因为"还没轮到测它"被报成不通；被报成不通，就是引擎最近一次真的没连通它
/// （测速没通，或者它是在用的成员、真实的连接失败了，sing-box 也会删掉记录）。
pub fn alive(own: Option<u16>, policy: Policy, newest_sibling: Option<u64>, members: usize, now: u64) -> Option<bool> {
    if own.is_some() {
        return Some(true);
    }
    let round = members.div_ceil(PROBE_CONCURRENCY) as u64 * PROBE_TIMEOUT_SECS + 5;
    match (policy, newest_sibling) {
        (Policy::Latency, Some(t)) if now >= t + round => Some(false),
        _ => None,
    }
}

/// RFC 3339 时间（Go 的 time.Time 序列化成 JSON 的样子，例如 2026-11-20T06:26:29.006831772Z 或者
/// 2026-11-20T14:26:29+08:00）转成 Unix 秒。格式不对返回 None。
pub fn unix_secs(t: &str) -> Option<u64> {
    let b = t.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { t.get(r)?.parse().ok() };
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        c @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
            let o = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
            if *c == b'+' {
                o
            } else {
                -o
            }
        }
        _ => return None,
    };
    // 公历日期到天数（Howard Hinnant 的 days_from_civil）
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    u64::try_from(days * 86400 + h * 3600 + mi * 60 + se - offset).ok()
}

/// 从引擎（Clash API 的 /proxies）读到的东西。只有出站的标签和数字，没有任何配置内容。
#[derive(Debug, Clone, Default)]
pub struct Engine {
    /// 群组出站（选择器、urltest）的标签 -> 现在选的成员的标签
    pub selected: BTreeMap<String, String>,
    /// 节点出站的标签 -> 最近一次测延迟成功的毫秒数和时间（Unix 秒）。sing-box 测不通时会删掉这条记录
    pub delay: BTreeMap<String, (u16, u64)>,
    /// 读的时候的时间（Unix 秒）
    pub now: u64,
    /// 上联的地址族（第一跳成员的标签按它生成，D115）
    pub family: crate::singbox::Family,
}

impl Engine {
    /// 解析 /proxies 的回复。`now`：现在的 Unix 秒
    pub fn parse(body: &str, now: u64) -> Engine {
        let mut e = Engine { now, ..Default::default() };
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        for (tag, p) in v["proxies"].as_object().into_iter().flatten() {
            if let Some(sel) = p["now"].as_str().filter(|s| !s.is_empty()) {
                e.selected.insert(tag.clone(), sel.to_string());
            }
            // 有记录就是测通了，延迟 0 也是（不到 1 毫秒）。时间读不出来就当成现在
            if let Some(h) = p["history"].as_array().and_then(|h| h.last()) {
                if let Some(d) = h["delay"].as_u64() {
                    let at = h["time"].as_str().and_then(unix_secs).unwrap_or(now);
                    e.delay.insert(tag.clone(), (d.min(u16::MAX as u64) as u16, at));
                }
            }
        }
        e
    }

    /// 线路 chain 第 hop 跳的群组现在选的节点 id。成员的标签是 <线路>.h<跳>.<节点>[.<序号>]，节点 id 里没有点
    fn node_at(&self, m: &Model, chain: &str, hop: usize) -> Option<String> {
        let tag = crate::singbox::hop_tag(chain, hop);
        let rest = self.selected.get(&tag)?.strip_prefix(&format!("{tag}."))?.to_string();
        let node = rest.split('.').next().unwrap_or_default();
        m.node(node).map(|n| n.id.clone())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionView {
    pub id: String,
    pub name: String,
    /// 订阅地址里只有主机名；路径和参数里常有令牌，不给
    pub host: String,
    pub updated: Option<u64>,
    pub userinfo: Option<UserInfo>,
    /// 定时更新开着（D89）
    pub auto_update: bool,
    /// 上次定时检查的情况（只在内存里，privd 重启、锁定以后没有）；有没有等待确认的更新也在这里
    pub check: Option<super::subupdate::CheckView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UplinkView {
    pub dev: String,
    /// dhcp、static、pppoe
    pub mode: &'static str,
    pub address: Option<String>,
    pub gateway: Option<String>,
    /// 拨号的账号（密码不给）
    pub username: Option<String>,
    pub up: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SegmentView {
    pub id: String,
    pub index: u8,
    pub name: String,
    pub chain: Option<String>,
    pub mgmt: bool,
}

/// 订阅地址的主机名（不含用户名、端口、路径、参数）
fn url_host(url: &str) -> String {
    crate::parse::url::parse(url).map(|u| u.host).unwrap_or_default()
}

/// 从数据模型拼出视图。`engine`：引擎在跑、核对过时从它那里读到的选择和测速结果，否则是 None。
pub fn build(
    m: Option<&Model>,
    status: Status,
    engine: Option<&Engine>,
    uplink_up: bool,
    platform_uplinks: &[String],
    pending: &BTreeMap<String, UplinkAddr>,
) -> View {
    let unlock_method = status.unlock_method;
    let uplink = |dev: &str, mode: &UplinkAddr| {
        let (label, address, gateway, username) = match mode {
            UplinkAddr::Dhcp => ("dhcp", None, None, None),
            UplinkAddr::Static { address, gateway } => ("static", Some(address.clone()), Some(gateway.clone()), None),
            UplinkAddr::Pppoe { username, .. } => ("pppoe", None, None, Some(username.clone())),
        };
        UplinkView { dev: dev.to_string(), mode: label, address, gateway, username, up: uplink_up }
    };
    let Some(m) = m else {
        // 还没有配置：只有上联口（首次配置之前设的方式）
        let uplinks = platform_uplinks.iter().map(|d| uplink(d, pending.get(d).unwrap_or(&UplinkAddr::Dhcp))).collect();
        return View {
            status,
            unlock_method,
            configured: false,
            mode: None,
            active_chain: None,
            system_chain: None,
            chains: vec![],
            groups: vec![],
            uplinks,
            segments: vec![],
            wifi: None,
            wlup: None,
            split_rules: vec![],
            auto_update: Default::default(),
            ports: vec![],
            mac_renew: false,
            devices_online: 0,
            echo: false,
        };
    };
    let issues = check(m);
    let node_ref =
        |id: &str| m.node(id).map(|n| NodeRef { id: n.id.clone(), name: n.name.clone(), protocol: n.protocol.kind() });
    let chains = m
        .chains
        .iter()
        .map(|c| ChainView {
            id: c.id.clone(),
            name: c.name.clone(),
            hops: c
                .hops
                .iter()
                .enumerate()
                .map(|(k, g)| HopView {
                    group: g.clone(),
                    group_name: m.group(g).map(|g| g.name.clone()).unwrap_or_default(),
                    selected: engine.and_then(|e| e.node_at(m, &c.id, k + 1)).and_then(|id| node_ref(&id)),
                })
                .collect(),
            issues: {
                // 同一个提示可能因为几个节点出现几次（细节里是节点 id，这里不给）：只留一次
                let mut v: Vec<IssueView> = Vec::new();
                for i in issues.iter().filter(|i| i.object == c.id && i.level != Level::Error) {
                    if !v.iter().any(|x| x.code == i.code && x.level == i.level) {
                        v.push(IssueView { level: i.level, code: i.code });
                    }
                }
                v
            },
            devices: m.device_lines().filter(|(_, l)| l.chain == c.id).count(),
        })
        .collect();
    // 群组在哪一跳上看引擎：优先当前生效的线路（在用的节点只在这里才有意义），否则第一个用到它的位置
    // 分流规则用到的线路（D99）在引擎里同样有流量，测速记录同样有意义
    let active: Vec<&str> = m.routed_chains().iter().map(|c| c.id.as_str()).collect();
    let place = |gid: &str| -> Option<(String, usize, bool)> {
        let at = |c: &crate::model::Chain| c.hops.iter().position(|h| h == gid).map(|k| (c.id.clone(), k + 1));
        let live = m.chains.iter().filter(|c| active.contains(&c.id.as_str())).find_map(at);
        live.map(|(c, k)| (c, k, true)).or_else(|| m.chains.iter().find_map(at).map(|(c, k)| (c, k, false)))
    };
    let groups = m
        .groups
        .iter()
        .map(|g| {
            let place = place(&g.id);
            // 这一跳每个成员节点的测速记录（节点有几个地址就有几个出站，取最快的那个，和最新的时间）
            let record = |n: &crate::model::Node| -> Option<(u16, u64)> {
                let (e, (c, k, _)) = (engine?, place.as_ref()?);
                let recs: Vec<(u16, u64)> = crate::singbox::member_tags(c, *k, n, e.family)
                    .iter()
                    .filter_map(|t| e.delay.get(t).copied())
                    .collect();
                Some((recs.iter().map(|r| r.0).min()?, recs.iter().map(|r| r.1).max()?))
            };
            let members: Vec<&crate::model::Node> = g.members.iter().filter_map(|id| m.node(id)).collect();
            GroupView {
                id: g.id.clone(),
                name: g.name.clone(),
                policy: g.policy,
                pinned: g.selected.as_deref().filter(|_| g.policy == Policy::Manual).and_then(node_ref),
                exit_countries: g.exit_countries.clone(),
                in_use: place
                    .as_ref()
                    .filter(|(_, _, live)| *live)
                    .and_then(|(c, k, _)| engine?.node_at(m, c, *k))
                    .and_then(|id| node_ref(&id)),
                nodes: members
                    .iter()
                    .map(|n| {
                        let latency_ms = record(n).map(|r| r.0);
                        let newest_sibling =
                            members.iter().filter(|o| o.id != n.id).filter_map(|o| record(o)).map(|r| r.1).max();
                        let now = engine.map_or(0, |e| e.now);
                        NodeView {
                            id: n.id.clone(),
                            name: n.name.clone(),
                            protocol: n.protocol.kind(),
                            host: n
                                .host
                                .clone()
                                .unwrap_or_else(|| n.addresses.first().map(|a| a.to_string()).unwrap_or_default()),
                            port: n.port,
                            alive: alive(latency_ms, g.policy, newest_sibling, members.len(), now),
                            latency_ms,
                            ech: crate::ech::shown_public_name(n),
                            // 实测出口在 Daemon::view 里填（要用 privd 内存里的结果和离线库）
                            exit_ip: None,
                            exit_country: None,
                            measured_at: None,
                            exit_failed: false,
                        }
                    })
                    .collect(),
                subscription: m.subscriptions.iter().find(|s| s.group == g.id).map(|s| SubscriptionView {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    host: url_host(&s.url),
                    updated: s.updated,
                    userinfo: s.userinfo.clone(),
                    auto_update: s.auto_update,
                    check: None,
                }),
            }
        })
        .collect();
    View {
        status,
        unlock_method,
        configured: true,
        mode: Some(m.exit_mode.mode),
        active_chain: Some(m.exit_mode.active.clone()),
        system_chain: Some(m.system_line().to_string()),
        chains,
        groups,
        // 平台的有线上联口和它们的方式（用 WiFi 上联时也列出：换回网线时按原来的方式）；WiFi 上联在 wlup 里
        uplinks: platform_uplinks
            .iter()
            .map(|d| UplinkView { up: uplink_up && m.uplinks.contains(d), ..uplink(d, m.uplink_mode(d)) })
            .collect(),
        segments: m
            .segments
            .iter()
            .map(|s| SegmentView {
                id: s.id.clone(),
                index: s.index,
                name: s.name.clone(),
                chain: s.chain.clone(),
                mgmt: s.mgmt,
            })
            .collect(),
        wifi: None,
        wlup: None,
        split_rules: m.split_rules.clone(),
        auto_update: m.auto_update,
        ports: vec![],
        mac_renew: false,
        devices_online: 0,
        echo: m.echo_url.is_some(),
    }
}

impl Daemon {
    /// 问引擎（Clash API）每个群组现在选的成员和测速结果。引擎没在跑、还没核对过、正在做事务时不问。
    /// 只是读引擎已经有的结果，不会让它多测一次（§11.4"测速的量"）。
    fn engine_view(&self) -> Option<Engine> {
        let (ready, family) = {
            let g = self.lock();
            (g.status.engine_pid.is_some() && g.verified == g.epoch && !g.txn, g.v6.fam)
        };
        if !ready {
            return None;
        }
        let r = self.clash("GET", "/proxies", None).ok().filter(|r| r.status == 200)?;
        Some(Engine { family, ..Engine::parse(&r.body, crate::model::unix_now().unwrap_or(0)) })
    }

    /// 给管理界面的视图（§12.3）
    pub fn view(&self) -> View {
        let status = self.status();
        let (m, pending, pending_wifi) = {
            let g = self.lock();
            (g.model.clone(), g.pending_uplink.clone(), g.pending_wifi.clone())
        };
        let engine = m.as_ref().and_then(|_| self.engine_view());
        let mut v =
            build(m.as_ref(), status.clone(), engine.as_ref(), status.uplink_up, &self.cfg.platform_uplinks, &pending);
        let measured = self.lock().measured.clone();
        let countries = super::measure::node_countries(&measured, self.ipdb.as_ref());
        for n in v.groups.iter_mut().flat_map(|g| g.nodes.iter_mut()) {
            if let Some(e) = measured.get(&n.id) {
                n.exit_ip = e.ip.map(|ip| ip.to_string());
                n.exit_country = countries.get(&n.id).cloned();
                n.measured_at = e.at;
                n.exit_failed = e.failed();
            }
        }
        v.wifi = self.wifi_view();
        v.wlup = self.wlup_view(m.as_ref(), &pending_wifi);
        v.ports = self.ports_view();
        v.mac_renew = v.configured && self.cfg.net_hook.is_some();
        v.devices_online = self.devices_online();
        let mut checks = self.sub_views();
        for s in v.groups.iter_mut().filter_map(|g| g.subscription.as_mut()) {
            s.check = checks.remove(&s.id);
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Chain, ExitMode, Group, Node, Protocol, Segment, Subscription, Transport};
    use std::collections::BTreeSet;

    /// TLS 设置的样本。故意不用 `..`（同下）
    fn tls_sample() -> crate::model::Tls {
        crate::model::Tls {
            cert_sha256: vec![],
            verify_names: vec![],
            server_name: "s".into(),
            alpn: vec!["a".into()],
            fingerprint: "c".into(),
            insecure: true,
            certificate: Some("c".into()),
            ech: Some(crate::model::Ech { config: "e".into(), query_name: Some("q".into()) }),
        }
    }

    /// 每个协议的样本。故意不用 `..`：协议多了字段，这里编译不过，逼着给新字段也填上值（会被当成机密）
    fn samples() -> Vec<Protocol> {
        let v = vec![
            Protocol::shadowsocks("m", "p"),
            Protocol::Shadowsocks {
                method: "m".into(),
                password: "p".into(),
                plugin: Some(crate::model::SsPlugin::V2ray {
                    tls: true,
                    host: Some("h".into()),
                    path: "/p".into(),
                    mux: false,
                    certificate: Some("c".into()),
                }),
                shadow_tls: Some(crate::model::ShadowTls {
                    password: "p".into(),
                    server_name: "s".into(),
                    fingerprint: "f".into(),
                    certificate: Some("c".into()),
                }),
                udp_over_tcp: Some(2),
            },
            Protocol::Shadowsocks {
                method: "m".into(),
                password: "p".into(),
                plugin: Some(crate::model::SsPlugin::Obfs { mode: "m".into(), host: Some("h".into()) }),
                shadow_tls: None,
                udp_over_tcp: None,
            },
            Protocol::Tuic {
                uuid: "u".into(),
                password: "p".into(),
                server_name: "s".into(),
                alpn: vec!["a".into()],
                congestion_control: "c".into(),
                udp_relay_mode: "r".into(),
                certificate: Some("c".into()),
                insecure: true,
            },
            Protocol::Anytls { password: "p".into(), tls: tls_sample() },
            Protocol::Hysteria {
                auth: "a".into(),
                server_name: "s".into(),
                alpn: vec!["a".into()],
                obfs: Some("o".into()),
                up_mbps: 10,
                down_mbps: 50,
                hop_ports: Some("h".into()),
                certificate: Some("c".into()),
                insecure: true,
            },
            Protocol::Snell {
                version: 4,
                psk: "p".into(),
                obfs: Some("o".into()),
                obfs_host: Some("h".into()),
                mode: Some("m".into()),
            },
            Protocol::VlessReality {
                encryption: None,
                mldsa65_verify: None,
                spider_x: None,
                uuid: "u".into(),
                flow: Some("f".into()),
                server_name: "s".into(),
                public_key: "k".into(),
                short_id: "i".into(),
                fingerprint: "c".into(),
                transport: Transport::Grpc { service_name: "g".into() },
            },
            Protocol::Trojan {
                password: "p".into(),
                tls: tls_sample(),
                transport: Transport::Ws { path: "/w".into(), host: Some("h".into()), early_data: Some(2048) },
            },
            Protocol::Vmess {
                uuid: "u".into(),
                security: "s".into(),
                tls: Some(tls_sample()),
                transport: Transport::Httpupgrade { path: "/x".into(), host: Some("h".into()) },
            },
            Protocol::Vless {
                encryption: None,
                uuid: "u".into(),
                flow: Some("f".into()),
                tls: Some(tls_sample()),
                transport: Transport::Tcp,
            },
            Protocol::Hysteria2 {
                password: "p".into(),
                server_name: "s".into(),
                obfs_password: Some("o".into()),
                hop_ports: Some("h".into()),
                certificate: Some("c".into()),
                insecure: true,
            },
            Protocol::Wireguard {
                private_key: "k".into(),
                peer_public_key: "p".into(),
                pre_shared_key: Some("s".into()),
                local_address: vec!["a".into(), "b".into()],
                mtu: Some(1380),
                awg: Some(crate::model::AwgParams {
                    jc: Some(4),
                    h1: Some("h".into()),
                    i1: Some("i".into()),
                    ..Default::default()
                }),
            },
            Protocol::Tailscale {
                control_url: "u".into(),
                auth_key: "k".into(),
                exit_node: Some("e".into()),
                hostname: Some("h".into()),
                servers: vec![crate::model::TsServer {
                    host: "s".into(),
                    address: "203.0.113.10".parse().unwrap(),
                    tcp_port: 443,
                    stun_port: Some(3478),
                }],
            },
            Protocol::Openvpn {
                network: "n".into(),
                remotes: vec![],
                ca: Some("c".into()),
                peer_fingerprint: vec!["f".into()],
                cert: Some("c".into()),
                key: Some("k".into()),
                username: Some("u".into()),
                password: Some("p".into()),
                verify_name: Some("v".into()),
                verify_name_type: Some("t".into()),
                tls_wrap: Some(crate::model::OvpnWrap {
                    mode: "m".into(),
                    key: "k".into(),
                    direction: Some("d".into()),
                }),
                data_ciphers: vec!["c".into()],
                data_ciphers_fallback: Some("f".into()),
                auth: Some("a".into()),
                mtu: Some(1400),
                mss_fix: Some(1360),
                compress: Some("lzo-no".into()),
            },
            Protocol::Openconnect {
                username: "u".into(),
                password: "p".into(),
                group: Some("g".into()),
                pin: Some("p".into()),
            },
            Protocol::Socks { username: Some("u".into()), password: Some("p".into()) },
            Protocol::Http { username: Some("u".into()), password: Some("p".into()), tls: Some(tls_sample()) },
            Protocol::Ssh {
                user: "u".into(),
                password: Some("p".into()),
                private_key: Some("k".into()),
                private_key_passphrase: Some("q".into()),
                host_key: vec!["h".into()],
            },
        ];
        // 协议多了一种，这里编译不过：样本里也要有它
        for p in &v {
            match p {
                Protocol::Shadowsocks { .. }
                | Protocol::VlessReality { .. }
                | Protocol::Trojan { .. }
                | Protocol::Vmess { .. }
                | Protocol::Vless { .. }
                | Protocol::Hysteria2 { .. }
                | Protocol::Tuic { .. }
                | Protocol::Anytls { .. }
                | Protocol::Hysteria { .. }
                | Protocol::Snell { .. }
                | Protocol::Wireguard { .. }
                | Protocol::Tailscale { .. }
                | Protocol::Openvpn { .. }
                | Protocol::Openconnect { .. }
                | Protocol::Socks { .. }
                | Protocol::Http { .. }
                | Protocol::Ssh { .. } => {}
            }
        }
        v
    }

    /// 固定种子的随机小写字母串：一眼能认出来，又不会碰巧出现在视图里
    struct Secrets(u64, Vec<String>);

    impl Secrets {
        fn next(&mut self) -> String {
            let mut s = String::new();
            for _ in 0..24 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                s.push((b'a' + (self.0 % 26) as u8) as char);
            }
            self.1.push(s.clone());
            s
        }
    }

    /// 把 JSON 里所有的字符串换成机密（"protocol"、传输的 "type" 这两个标签和 Tailscale 声明的 IP 地址除外：它们不是
    /// 字符串能随便换的）
    fn fill(v: &mut serde_json::Value, sec: &mut Secrets) {
        match v {
            serde_json::Value::String(s) => *s = sec.next(),
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| fill(x, sec)),
            serde_json::Value::Object(o) => {
                for (k, x) in o.iter_mut() {
                    if k != "protocol" && k != "type" && k != "address" {
                        fill(x, sec);
                    }
                }
            }
            _ => {}
        }
    }

    #[test]
    fn view_never_contains_secrets() {
        let mut sec = Secrets(0x1234_5678_9abc_def1, vec![]);
        let mut nodes = vec![];
        for (i, p) in samples().into_iter().enumerate() {
            let mut j = serde_json::to_value(&p).unwrap();
            fill(&mut j, &mut sec);
            let p: Protocol = serde_json::from_value(j).unwrap();
            nodes.push(Node {
                id: format!("n{i}"),
                name: format!("node {i}"),
                addresses: vec![format!("198.51.100.{}", i + 1).parse().unwrap()],
                host: Some(format!("host{i}.example.com")),
                port: 443,
                protocol: p,
                operator: None,
                exit_ipv6: false,
                renamed: false,
            });
        }
        // Tailscale 节点（最后一个样本）在它自己的群组里，放在第二跳（D86）
        let ts = format!("n{}", nodes.len() - 1);
        let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).filter(|id| *id != ts).collect();
        let mut m = Model::skeleton(vec!["eth0".into()]);
        m.nodes = nodes;
        m.groups = vec![
            Group {
                id: "g".into(),
                name: "group".into(),
                members: ids,
                policy: Policy::Latency,
                selected: None,
                exit_countries: Vec::new(),
            },
            // 固定了节点的手动群组，不在当前线路上
            Group {
                id: "g2".into(),
                name: "pinned".into(),
                members: vec!["n2".into(), "n3".into()],
                policy: Policy::Manual,
                selected: Some("n3".into()),
                exit_countries: Vec::new(),
            },
            Group {
                id: "g3".into(),
                name: "tailnet".into(),
                members: vec![ts.clone()],
                policy: Policy::Failover,
                selected: None,
                exit_countries: Vec::new(),
            },
        ];
        m.chains = vec![
            Chain { id: "c".into(), name: "line".into(), hops: vec!["g".into()], exit: None },
            Chain { id: "c2".into(), name: "line2".into(), hops: vec!["g2".into()], exit: None },
            Chain { id: "c3".into(), name: "line3".into(), hops: vec!["g".into(), "g3".into()], exit: None },
        ];
        m.exit_mode = ExitMode { mode: Mode::Global, active: "c".into() };
        m.system_chain = "c".into();
        m.segments = vec![Segment { id: "s".into(), index: 1, name: "home".into(), chain: None, mgmt: true }];
        // 数据模型里别的机密
        let pw = sec.next();
        m.uplink_addr.insert("eth0".into(), UplinkAddr::Pppoe { username: "user@isp".into(), password: pw });
        let token = sec.next();
        let query = sec.next();
        m.subscriptions = vec![Subscription {
            id: "g".into(),
            name: "sub".into(),
            url: format!("https://sub.example.com/api/{token}/list?token={query}"),
            group: "g".into(),
            userinfo: Some(UserInfo { upload: Some(1), download: Some(2), total: Some(3), expire: Some(4) }),
            updated: Some(5),
            auto_update: true,
            dropped: vec![],
        }];
        let mac = "02:5e:c1:e7:a8:9b".to_string();
        m.uplink_macs.insert("eth0".into(), mac.clone());
        m.ula_prefix = Some("fd5e:c1e7:a89b::/48".into());
        m.echo_url = Some(format!("http://203.0.113.9/{}", sec.next()));
        m.probe_url = format!("https://probe.example/{}", sec.next());
        let status = test_status();
        let in_model = sec.1.len();
        // 引擎的 /proxies 回复：除了选择和测速结果，故意塞进一些机密样子的字段（视图只取标签和数字）
        // 测速是 60 秒前做的（这一轮早就测完了）；n1 不到 1 毫秒，记成 0
        let now = unix_secs("2026-11-20T06:27:00Z").unwrap();
        let body = serde_json::json!({ "proxies": {
            "c.h1": { "type": "URLTest", "now": "c.h1.n1", "all": ["c.h1.n0", "c.h1.n1"], "server": sec.next(),
                      "history": [{ "time": "2026-11-20T06:26:00.1Z", "delay": 0, "extra": sec.next() }] },
            "c.h1.n0": { "type": "Shadowsocks", "history": [{ "time": "2026-11-20T14:25:58+08:00", "delay": 120 }],
                         "password": sec.next() },
            "c.h1.n1": { "type": "VLESS", "history": [{ "time": "2026-11-20T06:26:00.006831772Z", "delay": 0 }],
                         "uuid": sec.next() },
            "c2.h1": { "type": "Selector", "now": "c2.h1.n3", "history": [] },
        }});
        let engine = Engine::parse(&body.to_string(), now);
        let v = build(Some(&m), status, Some(&engine), true, &["eth0".into()], &BTreeMap::new());
        let text = serde_json::to_string(&v).unwrap();

        let mut needles: BTreeSet<String> = BTreeSet::new();
        for s in &sec.1 {
            for w in s.as_bytes().windows(8) {
                needles.insert(String::from_utf8(w.to_vec()).unwrap());
            }
        }
        needles.insert(mac.clone());
        needles.insert(mac.replace(':', ""));
        needles.insert("fd5e:c1e7".into());
        for n in &needles {
            assert!(!text.contains(n.as_str()), "视图里出现了机密的片段 {n}：{text}");
        }
        // 界面要的东西都在
        assert!(text.contains("sub.example.com") && text.contains("host2.example.com") && text.contains("user@isp"));
        assert_eq!(v.chains[0].hops[0].selected.as_ref().map(|n| n.id.as_str()), Some("n1"));
        assert_eq!(v.groups[0].nodes.len(), m.nodes.len() - 1);
        // 在用的节点、测速结果：最低延迟群组测完了一轮，没有记录的就是测了没通；延迟 0 是通的
        let g = &v.groups[0];
        assert_eq!(g.in_use.as_ref().map(|n| n.id.as_str()), Some("n1"));
        assert!(g.pinned.is_none());
        let health: Vec<(Option<bool>, Option<u16>)> = g.nodes.iter().map(|n| (n.alive, n.latency_ms)).collect();
        let mut want = vec![(Some(true), Some(120)), (Some(true), Some(0))];
        want.resize(g.nodes.len(), (Some(false), None));
        assert_eq!(health, want);
        // 同样的记录，但测速是 5 秒前开始的：这一轮可能还没测完，没有记录的是"不知道"，不是"不通"
        let fresh = Engine::parse(&body.to_string(), unix_secs("2026-11-20T06:26:05Z").unwrap());
        let v3 = build(Some(&m), test_status(), Some(&fresh), true, &["eth0".into()], &BTreeMap::new());
        let health: Vec<Option<bool>> = v3.groups[0].nodes.iter().map(|n| n.alive).collect();
        assert_eq!(health[..2], [Some(true), Some(true)]);
        assert!(health[2..].iter().all(Option::is_none));
        // 固定了节点的群组：不在当前线路上，没有"在用"；手动群组没人测，通不通不知道
        let g2 = &v.groups[1];
        assert_eq!(g2.pinned.as_ref().map(|n| n.id.as_str()), Some("n3"));
        assert!(g2.in_use.is_none() && g2.nodes.iter().all(|n| n.alive.is_none() && n.latency_ms.is_none()));
        assert_eq!(v.chains[1].hops[0].selected.as_ref().map(|n| n.id.as_str()), Some("n3"));
        // 引擎没在跑：这些都没有
        let v2 = build(Some(&m), test_status(), None, true, &["eth0".into()], &BTreeMap::new());
        assert!(v2.groups.iter().all(|g| g.in_use.is_none() && g.nodes.iter().all(|n| n.alive.is_none())));
        assert!(v.chains[0].issues.iter().any(|i| i.code == "single_hop_sees_both"));
        // 对照：同样的检查在整份配置上一定会报出来（检查本身有效）
        let raw = serde_json::to_string(&m).unwrap();
        assert!(sec.1[..in_model].iter().all(|s| raw.contains(s.as_str())), "每个机密都在数据模型里");
        let raw = body.to_string();
        assert!(sec.1[in_model..].iter().all(|s| raw.contains(s.as_str())), "和引擎的回复里");
    }

    #[test]
    fn alive_never_calls_an_untested_node_dead() {
        let t = 1_000_000;
        // 有记录：通（延迟 0 也是）
        assert_eq!(alive(Some(0), Policy::Latency, None, 3, t), Some(true));
        // 引擎刚启动、谁都没有记录：不知道
        assert_eq!(alive(None, Policy::Latency, None, 3, t), None);
        // 别的成员 19 秒前测通：这一轮（3 个成员，最多 15 秒，加 5 秒余量）可能还没测完
        assert_eq!(alive(None, Policy::Latency, Some(t - 19), 3, t), None);
        assert_eq!(alive(None, Policy::Latency, Some(t - 20), 3, t), Some(false));
        // 成员多的群组一轮要更久：25 个成员分 3 批，最多 45 秒
        assert_eq!(alive(None, Policy::Latency, Some(t - 40), 25, t), None);
        assert_eq!(alive(None, Policy::Latency, Some(t - 50), 25, t), Some(false));
        // 手动、故障切换的群组没人测：不知道
        for p in [Policy::Manual, Policy::Failover, Policy::Rotate] {
            assert_eq!(alive(None, p, Some(t - 600), 3, t), None);
        }
    }

    #[test]
    fn parses_rfc3339() {
        assert_eq!(unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_secs("2026-11-20T06:26:00Z"), Some(1795155960));
        assert_eq!(unix_secs("2026-11-20T06:26:00.006831772Z"), Some(1795155960));
        assert_eq!(unix_secs("2026-11-20T14:26:00+08:00"), Some(1795155960));
        assert_eq!(unix_secs("2026-11-19T22:26:00-08:00"), Some(1795155960));
        assert_eq!(unix_secs("2024-02-29T00:00:00Z"), Some(1709164800));
        for bad in ["", "t", "2026-11-20", "2026-13-20T06:26:00Z", "2026-11-20T06:26:00", "2026-11-20T06:26:00+0800"] {
            assert_eq!(unix_secs(bad), None, "{bad}");
        }
    }

    fn test_status() -> Status {
        Status {
            state: super::super::State::Protected,
            reason: String::new(),
            line: Some("c".into()),
            exit_ip: Some("192.0.2.20".into()),
            exit_country: None,
            tun_bytes: None,
            engine_pid: Some(1),
            engine_restarts: 0,
            locked: false,
            audit_paused: false,
            unlock_method: None,
            uplink_up: true,
            uplink_family: "ipv4",
            bootstrap: false,
            language: None,
            device_unlock_available: true,
            device_unlock_reason: String::new(),
            device_key_backend: "tpm".into(),
            device_key_remaining: false,
            engine: None,
            engine_upgrade: None,
            firmware: None,
            firmware_upgrade: None,
            clock: None,
            split_down: vec![],
            fast_lines: vec![],
            updates: Default::default(),
            portal: None,
        }
    }

    #[test]
    fn view_system_line_follows_the_active_line_in_global_mode() {
        // 首次配置的线路是 c1（system_chain 记着它），之后切到 c2：全局模式下系统线路就是 c2（§8.2）
        let mut m = crate::load(include_str!("../../../sim/model.json")).unwrap();
        m.system_chain = "c1".into();
        m.exit_mode = ExitMode { mode: Mode::Global, active: "c2".into() };
        let v = build(Some(&m), test_status(), None, true, &["eth0".into()], &BTreeMap::new());
        assert_eq!((v.active_chain.as_deref(), v.system_chain.as_deref()), (Some("c2"), Some("c2")));
        // 按网段模式下是 system_chain
        m.exit_mode.mode = Mode::PerSegment;
        let v = build(Some(&m), test_status(), None, true, &["eth0".into()], &BTreeMap::new());
        assert_eq!(v.system_chain.as_deref(), Some("c1"));
    }

    #[test]
    fn unconfigured_view_has_only_uplinks() {
        let pending: BTreeMap<String, UplinkAddr> =
            [("eth1".to_string(), UplinkAddr::Pppoe { username: "u".into(), password: "secret-pw-123".into() })].into();
        let v = build(None, test_status(), None, false, &["eth1".into()], &pending);
        let text = serde_json::to_string(&v).unwrap();
        assert!(!v.configured && v.chains.is_empty() && v.uplinks[0].mode == "pppoe");
        assert!(!text.contains("secret-pw"), "{text}");
    }
}
