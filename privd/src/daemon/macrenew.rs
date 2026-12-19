//! 上联 MAC 重新生成（I8，D130，§12.2 "系统"页"网络"一节）。
//!
//! 正在用的上联口换一个新的随机 MAC，上级网络看到的是一台新设备。整个过程是一次配置事务（拿着事务，线路检查、
//! 测延迟、测出口、订阅更新都让开）：设新的 → 等上联口拿到地址 → 引擎重启、核对通过 → 设备绑定模式下这时才保存；
//! 哪一步不通就换回原来的，存着的不变。
//!
//! - 网线口：经 netcfg 的 `uplink-mac` 行（接口停下、改 MAC、重新拉起，DHCP、DHCPv6、拨号的客户端按新 MAC 重新开始）；
//! - WiFi 上联：设备绑定模式下换这个网络记着的 MAC；口令模式下换按名称算 MAC 的那把每次开机随机的密钥
//!   （wlup.rs 的 `boot_mac`），经 netcfg 的 `wifi-mac` 设上。
//!
//! 口令模式下不保存（D74）：下次开机照旧随机。日志里没有 MAC。

use super::vault::Method;
use super::{l3_uplinks, log, uplink, Daemon, TxnError, ENGINE_VERIFY_TIMEOUT};
use crate::model::{random_mac, Model};
use std::time::{Duration, Instant};

/// 换了 MAC 以后等上联口拿到地址：DHCP 重新开始、WiFi 重新关联（连同引擎核对最多 90 秒，D130）
const MAC_UPLINK_WAIT: Duration = Duration::from_secs(45);
/// 平台脚本返回以后，等原来的默认路由撤掉（接口停下是异步的）
const ROUTE_GONE_WAIT: Duration = Duration::from_secs(5);

/// 一个和 `taken` 里都不一样的随机 MAC
fn fresh_mac(taken: &[&str]) -> String {
    std::iter::repeat_with(random_mac).find(|m| !taken.contains(&m.as_str())).expect("随机数")
}

/// 这一次要换的
enum Plan {
    /// 网线口：(网卡, 原来的 MAC, 新的 MAC)
    Wired(Vec<(String, String, String)>),
    /// WiFi 上联，设备绑定模式：这个网络记着的 MAC 换掉（在要保存的模型里）
    WifiSaved,
    /// WiFi 上联，口令模式：原来的密钥（换回去时用）
    WifiBoot([u8; 32]),
}

impl Daemon {
    pub fn uplink_mac_renew(&self) -> Result<(), TxnError> {
        let m = self.editable()?;
        if self.cfg.net_hook.is_none() {
            return Err(TxnError::new("uplink_mac_unsupported"));
        }
        // 安装升级时不动网络：引擎升级要经线路核对新引擎，固件升级装完就重启。紧急断网开着时照常能换（只挡客户端，
        // 线路照常查得通，客户端照样断着）
        if let Some(code) = self.firmware_busy() {
            return Err(TxnError::new(code));
        }
        // 需要网页登录的网络：换了 MAC 要重新登录，查不通又会换回去
        if self.portal_status().is_some_and(|p| p.state == "required") {
            return Err(TxnError::new("portal_uplink"));
        }
        let method = self.vault().method();
        let (old, vault_epoch) = self.begin_txn()?;
        if old.as_ref() != Some(&m) {
            self.end_txn(true, "");
            return Err(TxnError::new("conflict"));
        }
        let res = self.renew_in_txn(&m, method, vault_epoch);
        match &res {
            Ok(()) => log("上联 MAC 重新生成：已换用新的"),
            Err(e) => log(format!("上联 MAC 重新生成：没有换成（{}）", e.code)),
        }
        res
    }

    fn renew_in_txn(&self, m: &Model, method: Option<Method>, vault_epoch: u64) -> Result<(), TxnError> {
        let wifi = self.cfg.wifi_uplink_dev.clone().filter(|w| m.uplinks.contains(w));
        let devs = l3_uplinks(&m.uplinks, &m.uplink_addr);
        let since = self.unload_seq();
        // 设新的。拼要交给平台脚本的那份时拿着 netcfg 锁（WiFi 上联要连的网络不会中途换）
        let (plan, saved) = {
            let _n = self.netcfg_lock();
            let (plan, saved, text) = match wifi.as_deref() {
                None => {
                    let mut pairs = Vec::new();
                    for d in m.uplinks.iter() {
                        let Some(cur) = uplink::current_mac(d) else {
                            drop(_n);
                            self.end_txn(true, "");
                            return Err(TxnError::new("uplink_mac_failed"));
                        };
                        let new = fresh_mac(&[&cur]);
                        pairs.push((d.clone(), cur, new));
                    }
                    let mut saved = m.clone();
                    if method == Some(Method::Device) {
                        for (d, _, new) in &pairs {
                            saved.uplink_macs.insert(d.clone(), new.clone());
                        }
                    }
                    let text = self.netcfg_text(m) + &mac_lines(&pairs, |p| &p.2);
                    (Plan::Wired(pairs), saved, text)
                }
                Some(_) if method == Some(Method::Device) => {
                    let active = self.wl().active.as_ref().map(|p| p.ssid.clone());
                    let mut saved = m.clone();
                    let taken: Vec<String> = m.wifi_networks.iter().filter_map(|n| n.mac.clone()).collect();
                    let taken: Vec<&str> = taken.iter().map(String::as_str).collect();
                    match saved.wifi_networks.iter_mut().find(|n| Some(&n.ssid) == active.as_ref()) {
                        Some(n) => n.mac = Some(fresh_mac(&taken)),
                        None => {
                            drop(_n);
                            self.end_txn(true, "");
                            return Err(TxnError::new("uplink_mac_failed"));
                        }
                    }
                    let text = self.netcfg_text(&saved);
                    (Plan::WifiSaved, saved, text)
                }
                Some(_) => {
                    let old_key = self.wl().renew_key();
                    (Plan::WifiBoot(old_key), m.clone(), self.netcfg_text(m))
                }
            };
            self.net_hook(&text);
            (plan, saved)
        };
        let ok = self.mac_settled(m, &devs, &plan, true, vault_epoch);
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        if ok {
            // 核对通过：设备绑定模式下这时才保存（下次开机还用它）；口令模式下 saved 就是原来的配置，不用保存
            if &saved == m {
                self.end_txn(true, "");
                return Ok(());
            }
            // 刚刚紧急清除过：不把清除掉的配置放回来（发现 92）。紧急断网不算：配置还在，内存里的要和保存的一致
            let put = |x: &Model| -> bool {
                let mut g = self.lock();
                let loaded = self.unload_seq() == since;
                if loaded {
                    g.model = Some(x.clone());
                }
                loaded
            };
            put(&saved);
            match self.vault_save(&saved) {
                Ok(()) => {
                    self.end_txn(true, "");
                    return Ok(());
                }
                Err(e) => {
                    log(format!("上联 MAC 重新生成：保存失败：{e}"));
                    if !put(m) {
                        self.end_txn(false, "");
                        return Err(self.txn_aborted(vault_epoch).unwrap_or_else(|| TxnError::new("aborted")));
                    }
                }
            }
        }
        // 换回原来的
        {
            let _n = self.netcfg_lock();
            let text = match &plan {
                Plan::Wired(pairs) => self.netcfg_text(m) + &mac_lines(pairs, |p| &p.1),
                Plan::WifiSaved => self.netcfg_text(m),
                Plan::WifiBoot(old_key) => {
                    self.wl().set_key(*old_key);
                    self.netcfg_text(m)
                }
            };
            self.net_hook(&text);
        }
        self.mac_settled(m, &devs, &plan, false, vault_epoch);
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        self.end_txn(true, "");
        Err(TxnError { code: "uplink_mac_failed".into(), rolled_back: true, ..Default::default() })
    }

    /// 交给平台脚本以后：等原来的默认路由撤掉、上联口重新拿到地址，网线口核对 MAC 真的换了（`fresh`：是不是新设的），
    /// 再让引擎重启、等它核对通过（换了 MAC 以后旧的连接都断了，重新连一遍最干净）
    fn mac_settled(&self, m: &Model, devs: &[String], plan: &Plan, fresh: bool, vault_epoch: u64) -> bool {
        let gone = Instant::now() + ROUTE_GONE_WAIT;
        while Instant::now() < gone && Self::uplink_route_devs().iter().any(|d| devs.contains(d)) {
            std::thread::sleep(Duration::from_millis(200));
        }
        let waited = {
            let _w = self.uplink_wait(Some(m.clone()), Some(m.clone()));
            self.wait_uplink_on(devs, MAC_UPLINK_WAIT)
        };
        if let Err(code) = waited {
            log(format!("上联 MAC 重新生成：上联口没有拿到地址（{code}）"));
            return false;
        }
        if let Plan::Wired(pairs) = plan {
            let want = |p: &(String, String, String)| if fresh { p.2.clone() } else { p.1.clone() };
            if pairs.iter().any(|p| uplink::current_mac(&p.0).as_deref() != Some(want(p).as_str())) {
                log("上联 MAC 重新生成：网卡上的 MAC 和要设的不一样");
                return false;
            }
        }
        let target = {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                return false;
            }
            self.request_restart(&mut g)
        };
        self.wait_epoch(target, vault_epoch, ENGINE_VERIFY_TIMEOUT)
    }
}

/// netcfg 的 `uplink-mac <网卡> <MAC>` 行
fn mac_lines<'a>(
    pairs: &'a [(String, String, String)],
    pick: impl Fn(&'a (String, String, String)) -> &'a String,
) -> String {
    pairs.iter().map(|p| format!("uplink-mac {} {}\n", p.0, pick(p))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_mac_differs_and_is_local_unicast() {
        let old = random_mac();
        for _ in 0..50 {
            let m = fresh_mac(&[&old]);
            assert_ne!(m, old);
            assert!(crate::model::valid_uplink_mac(&m), "{m}");
        }
    }

    #[test]
    fn mac_lines_name_each_wired_uplink() {
        let pairs = vec![("eth0".to_string(), "02:00:00:00:00:01".to_string(), "02:00:00:00:00:02".to_string())];
        assert_eq!(mac_lines(&pairs, |p| &p.2), "uplink-mac eth0 02:00:00:00:00:02\n");
        assert_eq!(mac_lines(&pairs, |p| &p.1), "uplink-mac eth0 02:00:00:00:00:01\n");
    }
}
