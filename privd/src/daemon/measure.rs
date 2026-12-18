//! 每个节点的实测出口（DESIGN.md §11.6"出口所属国家的做法"、D49、D127）。
//!
//! 引擎里有两个只给 privd 用的探测选择器（`probe`、`probe-l3`，成员见 singbox::probe_outbounds）。privd 只测
//! 引擎会用到的线路上的节点、每个节点经一个出站（singbox::probe_members），所以只连白名单里本来就有的入口。这里的线程在有客户端流量时每 `every`（15 秒）测一个节点：
//! 经 Clash API 把探测选择器选成它，再经这个选择器的控制面入站取出口 IP（有回显地址时 privd 自己取，没有时
//! privparse `--trace`），`timeout`（8 秒）没结果算没测通。先测没测过的，再测过了 `stale`（24 小时）的；没测通的
//! `retry`（1 小时）以后再试。
//!
//! 记到哪个节点上要可靠：选择器是引擎里的一份共享状态，引擎重启以后回到第一个成员。所以测之前记下事务序号、
//! 引擎的启动序号和锁定序号，测完任何一个变了、节点没了、不在已保护了，结果都不要；选不上（Clash API 回错）、
//! privparse 起不来这些不是节点的问题，也不记成没测通，这个节点过 `retry` 再轮到。没有回显地址时经 HTTPS 取，
//! 证书按设备的时间核对：时钟还没经隧道对上时不测（会把好的节点记成没测通，发现 64）。
//!
//! 结果存在加密的配置目录里（vault 的 `measured`，和配置同一把数据密钥）：有变化时最多每 `flush`（30 分钟）
//! 写一次，锁定之前写一次；写的时候删掉模型里已经没有的节点。解锁、载入配置时读回来；锁定、紧急清除时清空内存，
//! 紧急清除和换数据密钥时擦掉文件。国家不存：用的时候按出口 IP 查固件里的离线库，升级固件换了库马上生效。
//!
//! 日志里只有数量（"出口实测：测了 N 个节点，M 个没测通"），没有出口 IP、国家、节点名（§11.1）。

use super::{clock, log, singbox, Daemon, Inner, State};
use crate::ipdb::IpCountry;
use crate::model::Model;
use crate::singbox::ProbeMember;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// 一个节点的实测结果
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exit {
    /// 最近一次测通时的出口 IP 和时间（Unix 秒，设备的时钟）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// 最近一次没测通的时间。比 `at` 新（或者从没测通过）时这个节点算没测通；测通了就清掉。
    /// 没测通时 `ip`、`at` 留着上次测通的
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_at: Option<u64>,
}

impl Exit {
    pub fn failed(&self) -> bool {
        self.failed_at.is_some_and(|f| self.at.is_none_or(|a| f >= a))
    }

    /// 最近一次测（通没通都算）的时间
    fn last(&self) -> Option<u64> {
        self.at.max(self.failed_at)
    }
}

/// 按节点 id 记的实测结果
pub type Measured = BTreeMap<String, Exit>;

/// 文件里（加密之前）的格式。带版本号：以后改格式时认得出旧的，认不出就从头测
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileV1 {
    version: u32,
    nodes: Measured,
}

const FILE_VERSION: u32 = 1;

pub fn encode(m: &Measured) -> Vec<u8> {
    serde_json::to_vec(&FileV1 { version: FILE_VERSION, nodes: m.clone() }).unwrap()
}

/// 读不懂（版本不对、格式坏了）是 None
pub fn decode(b: &[u8]) -> Option<Measured> {
    serde_json::from_slice::<FileV1>(b).ok().filter(|f| f.version == FILE_VERSION).map(|f| f.nodes)
}

/// 删掉模型里已经没有的节点（删了、订阅更新换了 id）。删了东西时返回 true
pub fn prune(measured: &mut Measured, m: &crate::model::Model) -> bool {
    let before = measured.len();
    measured.retain(|id, _| m.node(id).is_some());
    measured.len() != before
}

/// 测量的时间（D127）。设备上是默认值，`--measure-*-ms` 只给测试缩短
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// 有客户端流量时多久测一个节点
    pub every: Duration,
    /// tun-out 最近多久以内发出过包算有客户端流量（和 line_watch 的"空闲时不查"一样只看客户端的包，测量本身经
    /// 控制面入站，不经 tun-out）
    pub traffic: Duration,
    /// 测通的多久以后重测
    pub stale: Duration,
    /// 没测通的（和测不成的）多久以后再试
    pub retry: Duration,
    /// 结果有变化时最多多久写一次存储
    pub flush: Duration,
    /// 测一个节点最多等多久
    pub timeout: Duration,
    /// 按国家重新挑成员（只是该多该少时）要等 tun-out 多久没有发送
    pub idle: Duration,
    /// 两次这样的重新挑至少隔多久
    pub regroup: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            every: Duration::from_secs(15),
            traffic: Duration::from_secs(10 * 60),
            stale: Duration::from_secs(24 * 3600),
            retry: Duration::from_secs(3600),
            flush: Duration::from_secs(30 * 60),
            timeout: Duration::from_secs(8),
            idle: Duration::from_secs(2 * 60),
            regroup: Duration::from_secs(30 * 60),
        }
    }
}

/// 节点 id → 国家：最近一次测通时的出口 IP 按离线库查（没测通过的、查不到的没有）。最近一次没测通的照旧按上次
/// 测通时的算（§11.6"按国家挑节点"）
pub fn node_countries(measured: &Measured, db: Option<&IpCountry>) -> BTreeMap<String, String> {
    let Some(db) = db else { return BTreeMap::new() };
    measured.iter().filter_map(|(id, e)| Some((id.clone(), db.lookup(e.ip?)?))).collect()
}

/// 设了国家限制的群组（自动选择的）各用哪些成员：群组 id → 节点 id
pub type Applied = BTreeMap<String, BTreeSet<String>>;

/// 按国家挑出的成员（和生成配置时一样，`Group::country_ok`）
pub fn country_members(m: &Model, countries: &BTreeMap<String, String>) -> Applied {
    m.groups
        .iter()
        .filter(|g| g.country_filter().is_some())
        .map(|g| (g.id.clone(), g.members.iter().filter(|n| g.country_ok(n, countries)).cloned().collect()))
        .collect()
}

/// 实测结果变了以后要不要按国家重新挑成员（重启引擎）
#[derive(Debug, PartialEq, Eq)]
pub enum Regroup {
    Keep,
    /// 只是该多该少：等没有客户端流量时。几个群组
    Lazy(usize),
    /// 引擎这一次启动用着的成员测出不在这些国家了：马上。几个群组
    Urgent(usize),
}

/// `applied`：引擎这一次启动时按国家挑的成员；`countries`：现在的实测
pub fn regroup(m: &Model, applied: &Applied, countries: &BTreeMap<String, String>) -> Regroup {
    let want = country_members(m, countries);
    let urgent = applied
        .iter()
        .filter(|(gid, used)| {
            let Some(set) = m.group(gid).and_then(|g| g.country_filter()) else { return false };
            used.iter().any(|n| countries.get(n).is_some_and(|c| !set.contains(c)))
        })
        .count();
    if urgent > 0 {
        return Regroup::Urgent(urgent);
    }
    let differ = want.iter().filter(|(gid, set)| applied.get(*gid) != Some(*set)).count();
    // 有群组一个都不符合时不为"该多该少"重启：生成不出配置，引擎会起不来（只有用着的成员出了国家才这样做）
    if differ > 0 && want.values().all(|s| !s.is_empty()) {
        Regroup::Lazy(differ)
    } else {
        Regroup::Keep
    }
}

/// 下一个该测的节点（`members` 的顺序就是优先的顺序）：先测没测过的；再在到期的里挑最久没测的：测通的过了
/// `stale`，没测通的过了 `retry`。记录的时间比现在还晚（时钟往回调过）算到期。都不到期时 None
pub fn next_to_measure<'a>(
    members: &'a [ProbeMember],
    measured: &Measured,
    now: u64,
    t: &Timing,
) -> Option<&'a ProbeMember> {
    let mut best: Option<(u64, &ProbeMember)> = None;
    for p in members {
        let Some((e, last)) = measured.get(&p.node).and_then(|e| Some((e, e.last()?))) else { return Some(p) };
        let wait = if e.failed() { t.retry } else { t.stale }.as_secs();
        let due = last > now || now - last >= wait;
        if due && best.is_none_or(|(b, _)| last < b) {
            best = Some((last, p));
        }
    }
    best.map(|(_, p)| p)
}

/// 测一个节点的结果
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Exit(IpAddr),
    /// 节点没测通（连不上、超时、回的不对）
    Failed,
    /// 测不成，不是节点的问题（privparse 起不来、沙箱、选择器选不上）：错误码。这个节点过 retry 再轮到
    Skipped(String),
}

/// privparse 的这些错误不是节点的问题
fn skip_code(e: &str) -> Option<&'static str> {
    ["privparse_start_failed", "sandbox_violation", "privparse_result_invalid"].into_iter().find(|c| e.starts_with(c))
}

/// 测量线程自己的记录
#[derive(Default)]
pub(super) struct MeasureWatch {
    /// 上次看的时候 tun-out 发出过多少个包（加上快速通道的上行字节数）、最近一次看到它变了的时间
    last_tx: Option<u64>,
    traffic_at: Option<Instant>,
    /// 快速通道的上行字节数和读它的时间：每秒看一次 tun-out（读文件），计数器（起一个 nft）每 every 才读一次
    fast: u64,
    fast_read: Option<Instant>,
    /// 上次测的时间
    measured: Option<Instant>,
    /// 测不成的节点和时间：过 retry 以前不再轮到
    deferred: HashMap<String, Instant>,
    /// 记进日志的上一个"测不成"的错误码：同一个只记一次
    logged: Option<String>,
    /// 按国家重新挑成员：上次看的时候实测结果的版本、引擎的启动序号；该多该少、在等没有客户端流量；
    /// 上次因为该多该少重启引擎的时间
    country_gen: u64,
    country_epoch: u64,
    country_pending: bool,
    regrouped: Option<Instant>,
}

impl Daemon {
    /// 能测的时候：有配置、已保护、没有紧急断网、没有配置事务和引导解析、引擎这一次核对过、线路通着
    fn measure_ready(g: &Inner) -> bool {
        g.model.is_some()
            && g.status.state == State::Protected
            && !g.status.locked
            && !g.txn
            && g.boot.is_none()
            && g.line_down.is_none()
            && Self::watchable(g)
    }

    /// 设备的时钟（秒）。测试构建里跟着模拟的时钟偏移走（clock.rs）
    fn measure_now(&self) -> u64 {
        u64::try_from(self.clock_src.now_ms() / 1000).unwrap_or(0)
    }

    /// 解锁、载入配置时：读回加密的实测结果。没有、解不开、读不懂都从头测
    pub(super) fn measured_load(&self) -> Measured {
        match self.vault().load_measured() {
            Ok(Some(plain)) => decode(&plain).unwrap_or_else(|| {
                log("出口实测的记录读不懂，从头测");
                Measured::new()
            }),
            _ => Measured::new(),
        }
    }

    /// 实测结果有变化、而且离上次写过了 flush（或者 `force`：锁定之前）时写进存储。写之前删掉模型里已经没有的节点；
    /// 这段时间测了几个、几个没测通记一行日志（只有数量）
    pub(super) fn measured_flush(&self, force: bool) {
        let data = {
            let mut g = self.lock();
            if !g.measured_dirty || (!force && g.measured_saved.is_some_and(|t| t.elapsed() < self.cfg.measure.flush)) {
                return;
            }
            let inner = &mut *g;
            let Some(m) = inner.model.as_ref() else { return };
            prune(&mut inner.measured, m);
            inner.measured_dirty = false;
            inner.measured_saved = Some(Instant::now());
            let (done, failed) = std::mem::take(&mut inner.measured_counts);
            if done > 0 {
                log(format!("出口实测：测了 {done} 个节点，{failed} 个没测通"));
            }
            encode(&inner.measured)
        };
        if let Err(e) = self.vault().save_measured(&data) {
            // 锁定、紧急清除碰在了一起（数据密钥已经丢掉）：内存里的也清掉了，不用再写
            if e != super::vault::VaultError::Locked && e != super::vault::VaultError::NotInitialized {
                log(format!("保存出口实测的结果失败：{e}"));
                self.lock().measured_dirty = true;
            }
        }
    }

    /// 经探测选择器的控制面入站（127.0.0.1:`port`）取一次出口 IP
    fn measure_exit(&self, echo_url: Option<&str>, port: u16, timeout: Duration) -> Outcome {
        let res = match echo_url {
            Some(url) => self
                .echo_via(url, port, timeout)
                .and_then(|ip| ip.parse().map_err(|e: std::net::AddrParseError| e.to_string())),
            None => self.trace_exit_within(port, timeout),
        };
        match res {
            Ok(ip) => Outcome::Exit(ip),
            Err(e) => match skip_code(&e) {
                Some(code) => Outcome::Skipped(code.to_string()),
                None => Outcome::Failed,
            },
        }
    }

    /// 看一次该不该测，该测就测一个节点
    pub(super) fn measure_once(&self, w: &mut MeasureWatch) {
        let t = self.cfg.measure;
        // 客户端流量：tun-out 发出的包数（加上快速通道的上行字节数，见 client_tx）变了（引擎重启以后第一次读到的不算，
        // 读不到算没有）
        if w.fast_read.is_none_or(|r| r.elapsed() >= t.every) {
            w.fast = self.fast_tx();
            w.fast_read = Some(Instant::now());
        }
        let tx = super::sys::iface_tx_packets(singbox::TUN_NAME).map(|v| v.wrapping_add(w.fast));
        if w.last_tx.is_some() && tx.is_some() && tx != w.last_tx {
            w.traffic_at = Some(Instant::now());
        }
        w.last_tx = tx;
        if w.measured.is_some_and(|l| l.elapsed() < t.every) || w.traffic_at.is_none_or(|a| a.elapsed() >= t.traffic) {
            return;
        }
        w.deferred.retain(|_, at| at.elapsed() < t.retry);
        let now = self.measure_now();
        let (m, seq, epoch, vepoch, pick) = {
            let g = self.lock();
            if !Self::measure_ready(&g) {
                return;
            }
            let Some(m) = g.model.clone() else { return };
            let members: Vec<ProbeMember> = singbox::probe_members(&m, g.v6.fam)
                .into_iter()
                .filter(|p| !w.deferred.contains_key(&p.node))
                .collect();
            let Some(pick) = next_to_measure(&members, &g.measured, now, &t).cloned() else { return };
            (m, g.txn_seq, g.epoch, g.vault_epoch, pick)
        };
        // 没有回显地址时经 HTTPS 取，证书按设备的时间核对：还没经隧道对上时不测
        if m.echo_url.is_none() && self.clock_view().state != clock::Kind::Synced {
            return;
        }
        w.measured = Some(Instant::now());
        let Some(port) = singbox::control_inbounds(&m).iter().find(|c| c.target == pick.selector).map(|c| c.port)
        else {
            return;
        };
        let outcome = match self.select(pick.selector, &pick.tag) {
            Ok(()) => self.measure_exit(m.echo_url.as_deref(), port, t.timeout),
            Err(_) => Outcome::Skipped("select_failed".into()),
        };
        if let Outcome::Skipped(code) = &outcome {
            w.deferred.insert(pick.node.clone(), Instant::now());
            if w.logged.as_deref() != Some(code.as_str()) {
                log(format!("出口实测没有进行：{code}"));
                w.logged = Some(code.clone());
            }
            return;
        }
        w.logged = None;
        let mut g = self.lock();
        // 测的这段时间里开始过配置事务、引擎重启过（选择器回到了第一个成员）、锁定过、线路断了、节点没了：不算
        if g.txn_seq != seq
            || g.epoch != epoch
            || g.vault_epoch != vepoch
            || !Self::measure_ready(&g)
            || g.model.as_ref().and_then(|m| m.node(&pick.node)).is_none()
        {
            return;
        }
        let e = g.measured.entry(pick.node).or_default();
        let failed = match outcome {
            Outcome::Exit(ip) => {
                e.ip = Some(ip);
                e.at = Some(now);
                e.failed_at = None;
                false
            }
            _ => {
                e.failed_at = Some(now);
                true
            }
        };
        g.measured_dirty = true;
        g.measured_gen += 1;
        g.measured_counts.0 += 1;
        g.measured_counts.1 += u32::from(failed);
    }

    /// 实测结果变了、或者在等没有客户端流量时：看要不要按国家重新挑成员（§11.6"按国家挑节点"）。用着的成员出了
    /// 这些国家时马上重启引擎；只是该多该少时等 tun-out 满 `idle` 没有发送，两次至少隔 `regroup`
    pub(super) fn regroup_once(&self, w: &mut MeasureWatch) {
        let t = self.cfg.measure;
        let ready = |g: &Inner| {
            g.model.is_some() && !g.txn && g.boot.is_none() && !g.emergency && !g.status.locked && Self::watchable(g)
        };
        let (m, measured, applied, gen, epoch) = {
            let g = self.lock();
            if !ready(&g) || (g.measured_gen == w.country_gen && g.epoch == w.country_epoch && !w.country_pending) {
                return;
            }
            if g.country_applied.is_empty() {
                // 没有设了国家限制的群组
                (w.country_gen, w.country_epoch, w.country_pending) = (g.measured_gen, g.epoch, false);
                return;
            }
            (g.model.clone().unwrap(), g.measured.clone(), g.country_applied.clone(), g.measured_gen, g.epoch)
        };
        (w.country_gen, w.country_epoch) = (gen, epoch);
        let countries = node_countries(&measured, self.ipdb.as_ref());
        let n = match regroup(&m, &applied, &countries) {
            Regroup::Keep => {
                w.country_pending = false;
                return;
            }
            Regroup::Urgent(n) => n,
            Regroup::Lazy(n) => {
                let idle = w.traffic_at.is_none_or(|a| a.elapsed() >= t.idle);
                if !idle || w.regrouped.is_some_and(|r| r.elapsed() < t.regroup) {
                    w.country_pending = true;
                    return;
                }
                w.regrouped = Some(Instant::now());
                n
            }
        };
        w.country_pending = false;
        let mut g = self.lock();
        if !ready(&g) || g.epoch != epoch || g.measured_gen != gen {
            // 期间变了：下一轮重新看
            w.country_pending = true;
            return;
        }
        log(format!("按出口国家重新挑了 {n} 个群组的节点"));
        self.request_restart(&mut g);
    }

    pub(super) fn measure_watch(self: std::sync::Arc<Self>) {
        // privd 启动以后也先等一个 every 再测第一个
        let mut w = MeasureWatch { measured: Some(Instant::now()), ..Default::default() };
        loop {
            std::thread::sleep(Duration::from_secs(1));
            self.measure_once(&mut w);
            self.regroup_once(&mut w);
            self.measured_flush(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::singbox::PROBE_SELECTOR;

    fn member(n: &str) -> ProbeMember {
        ProbeMember { node: n.into(), tag: format!("c1.h1.{n}"), selector: PROBE_SELECTOR }
    }

    fn ok(ip: &str, at: u64) -> Exit {
        Exit { ip: Some(ip.parse().unwrap()), at: Some(at), failed_at: None }
    }

    const T: Timing = Timing {
        every: Duration::from_secs(15),
        traffic: Duration::from_secs(600),
        stale: Duration::from_secs(1000),
        retry: Duration::from_secs(100),
        flush: Duration::from_secs(1800),
        timeout: Duration::from_secs(8),
        idle: Duration::from_secs(120),
        regroup: Duration::from_secs(1800),
    };

    #[test]
    fn unmeasured_first_in_member_order_then_the_oldest_due() {
        let ms = vec![member("a"), member("b"), member("c")];
        let mut m = Measured::new();
        // 都没测过：第一个
        assert_eq!(next_to_measure(&ms, &m, 5000, &T).unwrap().node, "a");
        m.insert("a".into(), ok("192.0.2.1", 4900));
        // 没测过的优先，不管别的多旧
        m.insert("c".into(), ok("192.0.2.3", 1));
        assert_eq!(next_to_measure(&ms, &m, 5000, &T).unwrap().node, "b");
        m.insert("b".into(), ok("192.0.2.2", 3000));
        // 都测过：过了 stale 的里面最旧的
        assert_eq!(next_to_measure(&ms, &m, 5000, &T).unwrap().node, "c");
        m.insert("c".into(), ok("192.0.2.3", 4950));
        assert_eq!(next_to_measure(&ms, &m, 5000, &T).unwrap().node, "b");
        m.insert("b".into(), ok("192.0.2.2", 4990));
        // 都不到期
        assert_eq!(next_to_measure(&ms, &m, 5000, &T), None);
        // 一个空的记录（没有时间）当作没测过
        m.insert("b".into(), Exit::default());
        assert_eq!(next_to_measure(&ms, &m, 5000, &T).unwrap().node, "b");
    }

    #[test]
    fn failed_nodes_retry_sooner_and_keep_the_last_good_exit() {
        let ms = vec![member("a"), member("b")];
        let mut m = Measured::new();
        m.insert("a".into(), ok("192.0.2.1", 4100));
        // b 测通过，后来没测通：算没测通，上次的 IP 还在；过了 retry（100 秒）再试，不等 stale
        m.insert("b".into(), Exit { failed_at: Some(4950), ..ok("192.0.2.2", 3990) });
        assert!(m["b"].failed() && m["b"].ip.is_some());
        assert_eq!(next_to_measure(&ms, &m, 5000, &T), None);
        assert_eq!(next_to_measure(&ms, &m, 5050, &T).unwrap().node, "b");
        // 测通的过了 stale 和没测通的过了 retry 都到期时，挑上次测得早的
        assert_eq!(next_to_measure(&ms, &m, 5100, &T).unwrap().node, "a");
        // 从没测通过
        let only_failed = Exit { failed_at: Some(10), ..Exit::default() };
        assert!(only_failed.failed());
        assert!(!ok("192.0.2.1", 10).failed());
    }

    #[test]
    fn records_from_the_future_are_due() {
        // 时钟往回调过：记录的时间比现在晚，算到期，不等到那个时间
        let ms = vec![member("a")];
        let m: Measured = [("a".to_string(), ok("192.0.2.1", 9_000_000))].into();
        assert_eq!(next_to_measure(&ms, &m, 5000, &T).unwrap().node, "a");
    }

    #[test]
    fn file_round_trip_and_unknown_versions() {
        let mut m = Measured::new();
        m.insert("a".into(), ok("2001:db8::1", 7));
        m.insert("b".into(), Exit { failed_at: Some(9), ..Exit::default() });
        let b = encode(&m);
        assert_eq!(decode(&b), Some(m));
        assert_eq!(
            String::from_utf8(b).unwrap(),
            r#"{"version":1,"nodes":{"a":{"ip":"2001:db8::1","at":7},"b":{"failed_at":9}}}"#
        );
        assert_eq!(decode(br#"{"version":2,"nodes":{}}"#), None);
        assert_eq!(decode(br#"{"version":1,"nodes":{"a":{"country":"US"}}}"#), None);
        assert_eq!(decode(b"garbage"), None);
    }

    #[test]
    fn prune_drops_nodes_no_longer_in_the_model() {
        let model = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let keep = model.nodes[0].id.clone();
        let mut m: Measured = [(keep.clone(), ok("192.0.2.1", 1)), ("gone".to_string(), ok("192.0.2.2", 1))].into();
        assert!(prune(&mut m, &model));
        assert_eq!(m.keys().collect::<Vec<_>>(), vec![&keep]);
        assert!(!prune(&mut m, &model));
    }

    /// 按国家挑成员（§11.6"按国家挑节点"）：用着的成员出了这些国家是马上；新测到符合的、该少的是等空闲；
    /// 有群组一个都不符合时不为"该多该少"重启
    #[test]
    fn regroup_is_urgent_only_when_a_used_member_left_the_countries() {
        let mut m = crate::load(include_str!("../../../sim/model.json")).unwrap();
        let mut b2 = m.node("vpsb").unwrap().clone();
        b2.id = "vpsb2".into();
        m.nodes.push(b2);
        let g = m.groups.iter_mut().find(|g| g.id == "g-exit").unwrap();
        (g.members, g.policy, g.selected) = (vec!["vpsb".into(), "vpsb2".into()], crate::model::Policy::Latency, None);
        g.exit_countries = vec!["DE".into()];
        let c = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
        };
        let set = |ids: &[&str]| -> BTreeSet<String> { ids.iter().map(|s| s.to_string()).collect() };
        let applied: Applied = [("g-exit".to_string(), set(&["vpsb"]))].into();
        assert_eq!(country_members(&m, &c(&[("vpsb", "DE")])), applied);
        assert_eq!(regroup(&m, &applied, &c(&[("vpsb", "DE")])), Regroup::Keep);
        assert_eq!(regroup(&m, &applied, &c(&[("vpsb", "DE"), ("vpsb2", "DE")])), Regroup::Lazy(1));
        assert_eq!(regroup(&m, &applied, &c(&[("vpsb", "JP"), ("vpsb2", "DE")])), Regroup::Urgent(1));
        assert_eq!(regroup(&m, &applied, &c(&[("vpsb", "JP")])), Regroup::Urgent(1));
        // 不知道国家了（从没测通过）不算出了国家；这时一个都不符合，不为该少重启
        assert_eq!(regroup(&m, &applied, &c(&[])), Regroup::Keep);
        // 手动固定了节点：没有国家限制
        let g = m.groups.iter_mut().find(|g| g.id == "g-exit").unwrap();
        (g.policy, g.selected) = (crate::model::Policy::Manual, Some("vpsb".into()));
        assert!(country_members(&m, &c(&[])).is_empty());
        assert_eq!(regroup(&m, &Applied::new(), &c(&[("vpsb", "JP")])), Regroup::Keep);
    }

    #[test]
    fn only_privparse_and_sandbox_failures_are_skipped() {
        assert_eq!(skip_code("privparse_start_failed: 权限不够"), Some("privparse_start_failed"));
        assert_eq!(skip_code("sandbox_violation"), Some("sandbox_violation"));
        assert_eq!(skip_code("privparse_result_invalid"), Some("privparse_result_invalid"));
        for e in ["trace_timeout", "tls: bad certificate", "socks5: refused", "http_status:503", "trace_no_ip"] {
            assert_eq!(skip_code(e), None, "{e}");
        }
    }
}
