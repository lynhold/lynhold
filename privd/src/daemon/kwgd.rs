//! 内核里的 WireGuard、AmneziaWG 接口和快速通道的表（L8，D137，§9"AmneziaWG 和内核 WireGuard 的做法"）：
//! 跟着引擎建、删，探测模块。要执行哪些命令、按什么顺序由 [`up_steps`]、[`down_steps`] 算出来（单元测试核对），
//! [`Daemon`] 的方法按顺序执行。
//!
//! 日志只有个数：不写端点、密钥、AmneziaWG 参数、隧道地址，不写 `wg`/`awg` 的输出（配置有错时它会把那一行打出来）。
//! 出错时一律报固定的码，不带命令的输出

use super::{log, sys, Daemon};
use crate::kwg::{self, Plan};
use crate::model::Model;
use crate::singbox::{Family, Options};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

/// 建接口、写配置、写表中的任何一步失败（引擎不启动，状态是 engine_start_failed）
pub const SETUP_FAILED: &str = "kwg_setup_failed";
/// 探测模块用的接口名（以 mwg 开头：privd 启动时、删接口时一起删掉）
const PROBE_IFACE: &str = "mwgprobe";
/// `wg`/`awg setconf` 读的临时文件（privd 运行目录里，只有 root 能读，读完马上删）
const SETCONF_FILE: &str = "kwg-setconf.conf";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `ip` 的参数
    Ip(Vec<String>),
    /// `wg setconf`（`awg setconf`）：配置文本经只有 root 能读的临时文件交给它，不进命令行
    Setconf { tool: &'static str, iface: String, text: String },
    /// 写 sysctl（键、值）。接口上的两项：关反向路径过滤（快速通道回来的包源地址在互联网上，按没有标记的规则反查
    /// 会落到 tunnel 表、被丢）；关 IPv6（接口打开时内核会给它配链路本地地址，main 表里多出路由，审计报错。
    /// 固件里新接口默认已经是关的，这里明确再关一次）
    Sysctl(String, &'static str),
    /// 记下表 140+K 要写路由了（审计按它核对）：在写表之前
    Fast(usize),
    /// 表都清空了：忘掉记下的（审计从此要求表是空的）
    ClearFast,
}

fn ip(args: &[&str]) -> Step {
    Step::Ip(args.iter().map(|s| s.to_string()).collect())
}

/// 建起引擎会用到的内核节点（[`kwg::live`]），再写快速通道的表。每个接口：建、交给 wg/awg 配置（私钥、对端、
/// FwMark、AmneziaWG 参数）、加 IPv4 隧道地址（/32）、关反向路径过滤、关 IPv6（内核带 IPv6 时，`ipv6`）、设 MTU
/// 并打开。表 140+K：先记下，再写 `throw 198.18.0.0/15`、`default dev mwgK`（先 throw：FakeIP 一直交回 tunnel 表）。
/// 配置生成不出来（密钥、参数、对端地址不对）时整个不做
pub fn up_steps(m: &Model, plan: &Plan, fam: Family, ipv6: bool) -> Result<Vec<Step>, &'static str> {
    let mut out = Vec::new();
    let live = kwg::live(m, plan);
    for k in &live {
        let n = m.node(&k.node).ok_or(SETUP_FAILED)?;
        let ep = kwg::endpoint(n, fam).ok_or(SETUP_FAILED)?;
        let text = kwg::setconf_text(n, ep).ok_or(SETUP_FAILED)?;
        let addrs = kwg::local_v4(n);
        if addrs.is_empty() {
            return Err(SETUP_FAILED);
        }
        let iface = k.iface();
        let (kind, tool) = if k.awg { ("amneziawg", "awg") } else { ("wireguard", "wg") };
        out.push(ip(&["link", "add", &iface, "type", kind]));
        out.push(Step::Setconf { tool, iface: iface.clone(), text });
        for a in addrs {
            out.push(ip(&["address", "add", &format!("{a}/32"), "dev", &iface]));
        }
        out.push(Step::Sysctl(format!("net.ipv4.conf.{iface}.rp_filter"), "0"));
        if ipv6 {
            out.push(Step::Sysctl(format!("net.ipv6.conf.{iface}.disable_ipv6"), "1"));
        }
        out.push(ip(&["link", "set", &iface, "mtu", &kwg::mtu(n).to_string(), "up"]));
    }
    let mut fast: Vec<usize> = kwg::fast_segments(m, plan).into_iter().map(|(_, k)| k).collect();
    fast.sort();
    fast.dedup();
    for k in fast.into_iter().filter(|k| live.iter().any(|l| l.index == *k)) {
        let table = kwg::fast_table(k).to_string();
        out.push(Step::Fast(k));
        out.push(ip(&["route", "replace", "throw", kwg::FAKEIP_V4, "table", &table]));
        out.push(ip(&["route", "replace", "default", "dev", &kwg::iface_name(k), "table", &table]));
    }
    Ok(out)
}

/// 删掉所有内核节点：先清空表 140–147 里有路由的（`tables`：族、表号），再忘掉记下的，最后删掉所有 mwg 开头的
/// 接口（`ifaces`，内核同时清掉里面的密钥）。接口删掉以后 `default dev mwgK` 跟着没了，throw 还在，所以表要清
pub fn down_steps(ifaces: &[String], tables: &[(bool, u32)]) -> Vec<Step> {
    let mut out = Vec::new();
    for (v6, t) in tables {
        let t = t.to_string();
        let mut args = if *v6 { vec!["-6"] } else { vec![] };
        args.extend(["route", "flush", "table", t.as_str()]);
        out.push(ip(&args));
    }
    out.push(Step::ClearFast);
    for i in ifaces {
        out.push(ip(&["link", "del", i]));
    }
    out
}

/// `ip route show table all` 的输出里表 140–147 中有路由的那几张
pub fn tables_in_use(all: &str) -> Vec<u32> {
    let mut out: Vec<u32> = all
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let i = w.iter().position(|x| *x == "table")?;
            let t: u32 = w.get(i + 1)?.parse().ok()?;
            (kwg::FAST_TABLE_BASE..kwg::FAST_TABLE_BASE + kwg::MAX_IFACES as u32).contains(&t).then_some(t)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// 此刻在的、mwg 开头的接口
fn present_ifaces() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|d| {
            d.filter_map(|e| e.ok()?.file_name().into_string().ok())
                .filter(|n| n.starts_with(kwg::IFACE_PREFIX))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// 两族的表 140–147 里有路由的
fn present_tables(ipv6: bool) -> Vec<(bool, u32)> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        if v6 && !ipv6 {
            continue;
        }
        let args: &[&str] =
            if v6 { &["-6", "route", "show", "table", "all"] } else { &["-4", "route", "show", "table", "all"] };
        if let Ok(all) = sys::run("ip", args) {
            out.extend(tables_in_use(&all).into_iter().map(|t| (v6, t)));
        }
    }
    out
}

/// 能不能建这种接口：建一个试试再删掉，配置工具也要在。会载入模块（amneziawg 是第三方的，只在用到时才试，
/// 试完卸载）
fn probe(kind: &str, tool: &str) -> bool {
    let _ = sys::run("ip", &["link", "del", PROBE_IFACE]);
    let made = sys::run("ip", &["link", "add", PROBE_IFACE, "type", kind]).is_ok();
    if made {
        let _ = sys::run("ip", &["link", "del", PROBE_IFACE]);
    }
    if kind == "amneziawg" {
        unload_awg();
    }
    made && sys::run(tool, &["--version"]).is_ok()
}

/// amneziawg 模块（第三方的）不用时不留在内核里（D137 (1)）：最后一个 AmneziaWG 接口删掉以后卸载。还有接口时
/// 内核拒绝卸载，不管结果
fn unload_awg() {
    if std::path::Path::new("/sys/module/amneziawg").exists() {
        let _ = sys::run("rmmod", &["amneziawg"]);
    }
}

/// privd 启动时（还没有 Daemon）：删掉上次留下的接口和表里的路由（privd 死了以后接口还在，D137），再看设备的
/// 内核能不能建普通 WireGuard 接口。guard 没有快速通道的规则（旧版）时都由引擎跑
pub fn startup(guard_kwg: bool, ipv6: bool) -> kwg::Caps {
    let left = present_ifaces();
    let tables = present_tables(ipv6);
    if !left.is_empty() || !tables.is_empty() {
        for s in down_steps(&left, &tables) {
            if let Step::Ip(a) = s {
                let a: Vec<&str> = a.iter().map(String::as_str).collect();
                let _ = sys::run("ip", &a);
            }
        }
        log(format!("删掉了上次留下的 {} 个内核接口、{} 张快速通道的表", left.len(), tables.len()));
    }
    unload_awg();
    kwg::Caps { wireguard: guard_kwg && probe("wireguard", "wg"), amneziawg: false }
}

impl Daemon {
    /// 设备能不能跑 AmneziaWG 节点：第一次问时试一下（载入模块），这次运行里记住
    pub(super) fn awg_available(&self) -> bool {
        *self.awg_caps.get_or_init(|| {
            let ok = self.loaded.kwg && probe("amneziawg", "awg");
            log(if ok { "AmneziaWG：模块可用" } else { "AmneziaWG：这台设备上用不了" });
            ok
        })
    }

    /// 配置里用到 AmneziaWG 节点而设备上用不了（固件不带 amneziawg 模块或 `awg`，或者 guard 是旧版）：配置事务
    /// 不通过，引擎不启动，状态的原因直接是这个码（码写在这里，翻译表的测试按字面量找）
    pub(super) fn check_awg(&self, m: &Model) -> Result<(), &'static str> {
        if kwg::plan(m, self.kcaps).has_awg() && !self.awg_available() {
            return Err("awg_unavailable");
        }
        Ok(())
    }

    /// 引擎启动之前：按这份配置建内核节点、写快速通道的表。先删掉留着的（上一个引擎的）。失败时删干净再返回
    pub(super) fn kwg_up(&self, m: &Model, opt: &Options) -> Result<(), String> {
        let _l = self.kwg_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.kwg_down_locked();
        // 快速通道的两个计数器和引擎的累计字节数一起从 0 开始（tunnel_bytes 把它们加在一起，界面见到变小时这一次
        // 不算速率，D129）
        if self.loaded.kwg {
            for c in ["fast_up", "fast_down"] {
                let _ = sys::run("nft", &["reset", "counter", "inet", "guard", c]);
            }
        }
        let plan = kwg::plan(m, opt.kernel);
        if plan.is_empty() {
            return Ok(());
        }
        self.check_awg(m)?;
        let steps = up_steps(m, &plan, opt.family, self.ipv6)?;
        if let Err(e) = self.kwg_run(steps) {
            self.kwg_down_locked();
            return Err(e.to_string());
        }
        let fast = kwg::fast_segments(m, &plan);
        log(format!("内核节点：{} 个接口，{} 个网段走快速通道", kwg::live(m, &plan).len(), fast.len()));
        self.lock().fast_segs = fast.into_iter().map(|(s, _)| s).collect();
        Ok(())
    }

    /// 客户端有没有流量（线路检查、分流线路的检查、取出口 IP、测节点的出口都看它变没变）：tun-out 发出的包数，
    /// 有网段走快速通道时再加上快速通道的上行字节数（这些流量不经 tun-out，D137；只看变没变，两个数直接相加）。
    /// 读不到 tun-out 时是 None（各处照原来的办法处理）。不能拿着 inner 的锁调用
    pub(super) fn client_tx(&self) -> Option<u64> {
        Some(sys::iface_tx_packets(crate::singbox::TUN_NAME)?.wrapping_add(self.fast_tx()))
    }

    /// 快速通道的上行字节数（没有网段走快速通道时是 0，不起 `nft`）
    pub(super) fn fast_tx(&self) -> u64 {
        if !self.loaded.kwg || self.lock().fast_segs.is_empty() {
            return 0;
        }
        sys::run("nft", &["list", "counter", "inet", "guard", "fast_up"])
            .ok()
            .and_then(|o| super::counter_bytes(&o))
            .unwrap_or(0)
    }

    /// 删掉所有内核节点和快速通道的表（引擎停下以后、锁定、清除、紧急状态）。可以重复调用
    pub(super) fn kwg_down(&self) {
        let _l = self.kwg_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.kwg_down_locked();
    }

    fn kwg_down_locked(&self) {
        let ifaces = present_ifaces();
        let tables = present_tables(self.ipv6);
        let had = !ifaces.is_empty() || !tables.is_empty() || !self.lock().fast_tables.is_empty();
        if !had {
            return;
        }
        let mut failed = 0;
        for s in down_steps(&ifaces, &tables) {
            match s {
                Step::Ip(a) => {
                    let a: Vec<&str> = a.iter().map(String::as_str).collect();
                    failed += usize::from(sys::run("ip", &a).is_err());
                }
                Step::ClearFast => {
                    let mut g = self.lock();
                    g.fast_tables.clear();
                    g.fast_segs.clear();
                }
                _ => {}
            }
        }
        if failed > 0 {
            log(format!("删内核接口：{failed} 步没有做成"));
        }
        unload_awg();
    }

    /// 按顺序执行建的那些步，任何一步失败就停下（不带命令的输出）
    fn kwg_run(&self, steps: Vec<Step>) -> Result<(), &'static str> {
        for s in steps {
            match s {
                Step::Ip(a) => {
                    let a: Vec<&str> = a.iter().map(String::as_str).collect();
                    sys::run("ip", &a).map_err(|_| SETUP_FAILED)?;
                }
                Step::Setconf { tool, iface, text } => self.setconf(tool, &iface, &text)?,
                Step::Sysctl(key, value) => sys::sysctl(&key, value).map_err(|_| SETUP_FAILED)?,
                Step::Fast(k) => self.lock().fast_tables.push(k),
                Step::ClearFast => {}
            }
        }
        Ok(())
    }

    /// 配置文本写进只有 root 能读的临时文件，交给 wg/awg，不管成不成都马上删掉
    fn setconf(&self, tool: &str, iface: &str, text: &str) -> Result<(), &'static str> {
        let path = self.cfg.run_dir.join(SETCONF_FILE);
        let _ = std::fs::remove_file(&path);
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        let res = match written {
            Ok(()) => {
                sys::run(tool, &["setconf", iface, &path.to_string_lossy()]).map(|_| ()).map_err(|_| SETUP_FAILED)
            }
            Err(_) => Err(SETUP_FAILED),
        };
        let _ = std::fs::remove_file(&path);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kwg::tests::{model, BOTH};

    fn ips(steps: &[Step]) -> Vec<String> {
        steps
            .iter()
            .map(|s| match s {
                Step::Ip(a) => a.join(" "),
                Step::Setconf { tool, iface, .. } => format!("{tool} setconf {iface}"),
                Step::Sysctl(k, v) => format!("{k}={v}"),
                Step::Fast(k) => format!("fast {k}"),
                Step::ClearFast => "clear fast".into(),
            })
            .collect()
    }

    #[test]
    fn up_builds_live_interfaces_then_fast_tables() {
        let m = model();
        let plan = kwg::plan(&m, BOTH);
        let steps = up_steps(&m, &plan, Family::V4, true).unwrap();
        // 线路 la（AmneziaWG 节点 a，mwg0）在用，两个网段都走它；普通 WireGuard 的 w（mwg1）所在的线路没在用，不建
        assert_eq!(
            ips(&steps),
            vec![
                "link add mwg0 type amneziawg",
                "awg setconf mwg0",
                "address add 10.8.0.2/32 dev mwg0",
                "net.ipv4.conf.mwg0.rp_filter=0",
                "net.ipv6.conf.mwg0.disable_ipv6=1",
                "link set mwg0 mtu 1408 up",
                "fast 0",
                "route replace throw 198.18.0.0/15 table 140",
                "route replace default dev mwg0 table 140",
            ]
        );
        let Step::Setconf { text, .. } = &steps[1] else { panic!() };
        assert!(text.contains("Endpoint = 198.51.100.7:51820\n") && text.contains("FwMark = 19799\n"), "{text}");
        // 换到 lw：普通 WireGuard 的接口是 mwg1（编号不随线路变），表 141
        let mut w = m.clone();
        w.exit_mode.active = "lw".into();
        w.system_chain = "lw".into();
        let s = ips(&up_steps(&w, &kwg::plan(&w, BOTH), Family::V4, false).unwrap());
        assert_eq!(s[0], "link add mwg1 type wireguard");
        assert_eq!(s[1], "wg setconf mwg1");
        // 内核没有 IPv6：不写 IPv6 的 sysctl
        assert!(!s.iter().any(|x| x.starts_with("net.ipv6.")), "{s:?}");
        assert!(s.ends_with(&[
            "fast 1".into(),
            "route replace throw 198.18.0.0/15 table 141".into(),
            "route replace default dev mwg1 table 141".into()
        ]));
        // 有分流规则：接口照建，不走快速通道
        let mut sp = m.clone();
        sp.split_rules.push(crate::model::SplitRule {
            id: "r".into(),
            name: "r".into(),
            chain: "lp".into(),
            domains: vec!["example.com".into()],
            suffixes: vec![],
            keywords: vec![],
            cidrs: vec![],
        });
        let s = ips(&up_steps(&sp, &kwg::plan(&sp, BOTH), Family::V4, true).unwrap());
        assert!(s.iter().any(|x| x == "link add mwg0 type amneziawg"));
        assert!(!s.iter().any(|x| x.starts_with("fast") || x.contains("table")), "{s:?}");
        // 密钥不对：整个不做
        let mut bad = m.clone();
        if let crate::model::Protocol::Wireguard { private_key, .. } = &mut bad.nodes[1].protocol {
            *private_key = "x".into();
        }
        assert_eq!(up_steps(&bad, &kwg::plan(&bad, BOTH), Family::V4, true), Err(SETUP_FAILED));
    }

    #[test]
    fn down_flushes_tables_before_forgetting_and_deleting() {
        let s = ips(&down_steps(&["mwg0".into(), "mwgprobe".into()], &[(false, 140), (true, 141)]));
        assert_eq!(
            s,
            vec![
                "route flush table 140",
                "-6 route flush table 141",
                "clear fast",
                "link del mwg0",
                "link del mwgprobe",
            ]
        );
        let all =
            "default via 10.0.2.2 dev eth1\nthrow 198.18.0.0/15 table 140\ndefault dev mwg0 table 140 scope link\n\
                   default dev mwg3 table 143\ndefault dev tun0 table 100\nlocal 10.8.0.2 dev mwg0 table local\n\
                   default dev x table 148\n";
        assert_eq!(tables_in_use(all), vec![140, 143]);
    }
}
