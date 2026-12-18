//! 出口 IP 和它所属的国家（DESIGN.md §11.6"出口所属国家的做法"、D47、D127）。
//!
//! - 国家：用固件里的离线库（crate::ipdb）查，不联网。给状态时现查，库没有、查不到是 null。
//! - 出口 IP：有自己的回显地址时健康检查顺带拿到（mod.rs 的 probe）。没有时（只用机场订阅的大多数用户）由这里的
//!   线程让 privparse（`--trace`，沙箱里）经第一个网段的线路的控制面入站取 Cloudflare 的 trace：
//!   - 引擎核对通过、配置事务结束、线路又通了以后（`trace_due`）马上取；
//!   - 平时每 line_check 看一次这条线路各跳现在用的成员，和上次取时不一样就取（最低延迟群组换了节点）；
//!     没变化时最多每 30 分钟取一次。这期间 tun-out 没有发出过包（没有客户端流量）就都不取。
//!   - 取不到时出口 IP 是"未知"（None），状态不变：线路通不通只看健康检查。
//!
//! 日志里没有出口 IP 和国家（§11.1），取不到时只记错误码。

use super::import::RunError;
use super::{log, singbox, Daemon, State};
use crate::ipdb::IpCountry;
use crate::model::Model;
use crate::parse::fetch::Socks;
use crate::parse::trace::{TraceRequest, TraceResult};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

/// 没有变化时多久取一次
const TRACE_EVERY: Duration = Duration::from_secs(30 * 60);
/// 一次取多久算失败（privparse 的整个运行，含连接和 TLS）
const TRACE_DEADLINE: Duration = Duration::from_secs(15);

/// 打开出口国家的离线库。读不了时记一行（不带地址）并返回 None：界面不显示国家，别的照常
pub(super) fn open_ipdb(path: &Path) -> Option<IpCountry> {
    match IpCountry::open(path) {
        Ok(db) => {
            let (v4, v6) = db.counts();
            log(format!("出口国家库：IPv4 {v4} 条，IPv6 {v6} 条"));
            Some(db)
        }
        Err(e) => {
            log(format!("出口国家库读不了，不显示出口国家：{e}"));
            None
        }
    }
}

/// trace 线程自己的记录
#[derive(Default)]
pub(super) struct TraceWatch {
    /// 上次看的时候 tun-out 发出过多少个包
    last_tx: Option<u64>,
    /// 上次看的时间、上次取（不管取没取到）的时间
    looked: Option<Instant>,
    traced: Option<Instant>,
    /// 上次取的时候线路和各跳用的成员
    hops: Option<Vec<String>>,
    /// 上次没有取到：有客户端流量时每 line_check 再取，不等 30 分钟
    failed: bool,
    /// 记进日志的上一个错误码：同一个错误只记一次，取到了再记一行
    logged: Option<String>,
}

/// 错误里只留错误码（小写字母、数字、下划线和冒号，到第一个别的字符为止）：日志里不带细节。没有错误码时写 unknown
fn code_of(e: &str) -> String {
    let c: String =
        e.chars().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == ':').collect();
    match c.trim_end_matches(':') {
        "" => "unknown".to_string(),
        c => c.to_string(),
    }
}

impl Daemon {
    /// 出口 IP 所属的国家（离线库现查）
    pub(super) fn exit_country(&self, ip: Option<&str>) -> Option<String> {
        let ip: IpAddr = ip?.parse().ok()?;
        self.ipdb.as_ref()?.lookup(ip)
    }

    /// 经 127.0.0.1:`port` 的控制面入站取一次出口 IP（privparse --trace）
    pub(super) fn trace_exit(&self, port: u16) -> Result<IpAddr, String> {
        self.trace_exit_within(port, TRACE_DEADLINE)
    }

    /// 同上，privparse 的整个运行最多 `deadline`（节点出口实测用 8 秒，measure.rs）
    pub(super) fn trace_exit_within(&self, port: u16, deadline: Duration) -> Result<IpAddr, String> {
        let req = TraceRequest {
            socks: Socks {
                addr: format!("127.0.0.1:{port}"),
                user: singbox::CTL_USER.into(),
                password: self.ctl_password.clone(),
            },
            extra_ca_pem: self.parse_extra_ca_pem(),
        };
        let out = self
            .run_sandboxed(
                self.cfg.privparse_uid,
                &["--trace"],
                serde_json::to_vec(&req).unwrap(),
                Instant::now() + deadline,
                None,
            )
            .map_err(|e| match e {
                RunError::Start(e) => format!("privparse_start_failed: {e}"),
                RunError::Timeout => "trace_timeout".to_string(),
                RunError::Sandbox(_) => "sandbox_violation".to_string(),
                _ => "privparse_result_invalid".to_string(),
            })?;
        let r: TraceResult = serde_json::from_slice(&out).map_err(|_| "privparse_result_invalid".to_string())?;
        match (r.ip, r.error) {
            (_, Some(e)) => Err(e),
            (Some(ip), None) => Ok(ip),
            (None, None) => Err("trace_no_ip".into()),
        }
    }

    /// 线路和它各跳现在用的成员（经 Clash API 读每一跳的群组）。`target` 是控制面入站接的选择器
    fn hops_now(&self, m: &Model, target: &str) -> Option<Vec<String>> {
        let chain = singbox::selector_chain(m, target)?;
        let c = m.chain(chain)?;
        let mut v = vec![chain.to_string()];
        for hop in 1..=c.hops.len() {
            let sel = singbox::hop_tag(chain, hop);
            let r = self.clash("GET", &format!("/proxies/{sel}"), None).ok().filter(|r| r.status == 200)?;
            v.push(Self::selector_in(&sel, &r).ok()?);
        }
        Some(v)
    }

    /// 看一次该不该取，该取就取
    pub(super) fn trace_watch_once(&self, w: &mut TraceWatch) {
        let (m, seq, epoch, due) = {
            let mut g = self.lock();
            let Some(m) = g.model.clone() else { return };
            // 有回显地址时出口 IP 来自健康检查。trace_due 不清掉：去掉回显地址的那次事务开始时（begin_txn 记下
            // trace_due）模型还是有回显地址的旧模型，事务结束以后要取一次
            if m.echo_url.is_some() {
                return;
            }
            if g.txn || g.boot.is_some() || !Self::watchable(&g) || g.line_down.is_some() {
                return;
            }
            if g.status.state != State::Protected {
                return;
            }
            (m, g.txn_seq, g.epoch, std::mem::take(&mut g.trace_due))
        };
        // 第一个网段（或者系统）的选择器选的那条线路：经这条线路自己的控制面入站取（guard 只让 privparse 连
        // 每条线路的入站，ctl_socks）；状态里的出口 IP 一直是这个选择器的（和有回显地址时的健康检查一样）
        let ctls = singbox::control_inbounds(&m);
        let Some(target) = ctls.iter().find(|c| !c.per_line).map(|c| c.target.clone()) else { return };
        let Some(chain) = singbox::selector_chain(&m, &target) else { return };
        let Some(port) = ctls.iter().find(|c| c.per_line && c.tag == format!("ctl-{chain}")).map(|c| c.port) else {
            return;
        };
        let hops;
        if due {
            hops = self.hops_now(&m, &target);
        } else {
            if w.looked.is_some_and(|t| t.elapsed() < self.cfg.line_check) {
                return;
            }
            w.looked = Some(Instant::now());
            let tx = self.client_tx();
            let traffic = tx.is_none() || tx != w.last_tx;
            w.last_tx = tx;
            if !traffic {
                return;
            }
            hops = self.hops_now(&m, &target);
            let changed = hops.is_some() && hops != w.hops;
            let stale = w.failed || w.traced.is_none_or(|t| t.elapsed() >= TRACE_EVERY);
            if !changed && !stale {
                return;
            }
        }
        let res = self.trace_exit(port);
        w.traced = Some(Instant::now());
        w.hops = hops;
        w.failed = res.is_err();
        match &res {
            Err(e) => {
                let code = code_of(e);
                if w.logged.as_deref() != Some(code.as_str()) {
                    log(format!("经隧道取出口 IP 没有成功：{code}"));
                    w.logged = Some(code);
                }
            }
            Ok(_) => {
                if w.logged.take().is_some() {
                    log("经隧道又取到出口 IP 了");
                }
            }
        }
        let mut g = self.lock();
        // 取的这段时间里开始了配置事务、换了配置、引擎重启或者线路断了：结果不算（事务结束以后会再取）
        if g.txn || g.txn_seq != seq || g.epoch != epoch || !Self::watchable(&g) || g.line_down.is_some() {
            return;
        }
        g.status.exit_ip = res.ok().map(|ip| ip.to_string());
    }

    pub(super) fn trace_watch(self: std::sync::Arc<Self>) {
        let mut w = TraceWatch::default();
        loop {
            std::thread::sleep(Duration::from_secs(1));
            self.trace_watch_once(&mut w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::code_of;

    #[test]
    fn only_the_code_goes_to_the_log() {
        assert_eq!(code_of("http_status:503"), "http_status:503");
        assert_eq!(code_of("tls: invalid peer certificate: UnknownIssuer"), "tls");
        assert_eq!(code_of("privparse_start_failed: 权限不够"), "privparse_start_failed");
        assert_eq!(code_of("socks5: 127.0.0.1:24003 拒绝"), "socks5");
        assert_eq!(code_of("Weird"), "unknown");
    }
}
