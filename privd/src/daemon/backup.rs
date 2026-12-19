//! 加密的配置备份和恢复（S-2，D133，DESIGN.md §12.2"配置备份的做法"）。
//!
//! 备份是数据模型里用户的配置：节点和凭据、订阅、群组、线路、网段和出口模式、分流规则、设备的名字和拉黑名单、
//! 自动安装的开关。本设备自己的不放进去：上联口和上联方式（含拨号账号）、记住的 WiFi 上联网络、上联 MAC、
//! ULA 前缀；紧急断网的开关是状态，以本设备此刻的为准。不在数据模型里的也不在备份里：管理员口令和解锁方式、
//! 自己的 WiFi（名称、密码、国家、射频）、界面语言、HTTPS 证书、节点的实测出口。
//!
//! 文件用导出时输入的管理员口令加密（vault::backup_seal，新的随机盐），不用数据密钥、不用 TPM：设备绑定模式下
//! 做的备份也要能恢复到另一台设备上。口令的检查和登录一样（经限速器，失败计入同一个延迟）。
//!
//! 恢复是一次配置事务：备份的内容加上本设备自己的那几项，检查、生成、重启引擎。线路暂时不通时照样留下
//! （`keep`，断网保护中、引擎照常重试，和 WiFi 上联换网络一样）：用户要的就是这份配置。文件不对、口令不对、
//! 内容通不过检查时什么都不改。

use super::vault::{self, BackupError};
use super::{log, Daemon, Expect, TxnError, TxnOpts};
use crate::model::Model;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::Arc;

/// 明文里的格式版本。读到更大的（更新的固件做的备份）回 `backup_unsupported`
pub const FORMAT: u32 = 1;
/// 备份文件（加密以后）的上限。privweb 那一条路由的请求体上限、privd 的请求上限都按它（base64 以后约 4/3）留了余量
pub const MAX_BYTES: usize = 2 << 20;

#[derive(Serialize)]
struct Contents<'a> {
    format: u32,
    model: &'a Model,
}

/// 恢复前给用户看的摘要：备份里有多少节点、线路……（数量，不含名字）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BackupSummary {
    pub nodes: usize,
    pub chains: usize,
    pub subscriptions: usize,
    pub split_rules: usize,
    pub devices: usize,
}

impl BackupSummary {
    fn of(m: &Model) -> Self {
        BackupSummary {
            nodes: m.nodes.len(),
            chains: m.chains.len(),
            subscriptions: m.subscriptions.len(),
            split_rules: m.split_rules.len(),
            devices: m.devices.len(),
        }
    }
}

/// 放进备份的那一份：去掉本设备自己的字段和状态
pub(super) fn strip(m: &Model) -> Model {
    let mut b = m.clone();
    b.uplinks.clear();
    b.uplink_addr.clear();
    b.wifi_networks.clear();
    b.uplink_macs.clear();
    b.ula_prefix = None;
    b.lockdown = false;
    b
}

/// 恢复成的配置：备份的内容加上本设备自己的那几项。有配置时取现在的；还没有配置时（首次启动向导）是平台的上联口，
/// 首次配置之前设的上联方式、连的 WiFi 在 apply 里并进来（和导入的第一份配置一样）。
/// 发请求的这台设备（`self_mac`）在备份的拉黑名单里时不拉黑它（名字留着；没有名字的整条去掉），
/// 免得恢复以后自己被关在外面（和 `device_self` 一样）
pub(super) fn merge(backup: Model, cur: Option<&Model>, platform_uplinks: &[String], self_mac: Option<&str>) -> Model {
    let mut m = backup;
    match cur {
        Some(c) => {
            m.uplinks = c.uplinks.clone();
            m.uplink_addr = c.uplink_addr.clone();
            m.wifi_networks = c.wifi_networks.clone();
            m.uplink_macs = c.uplink_macs.clone();
            m.ula_prefix = c.ula_prefix.clone();
            m.lockdown = c.lockdown;
        }
        None => {
            m.uplinks = platform_uplinks.to_vec();
            m.uplink_addr.clear();
            m.wifi_networks.clear();
            m.uplink_macs.clear();
            m.ula_prefix = None;
            m.lockdown = false;
        }
    }
    if let Some(me) = self_mac {
        for d in m.devices.iter_mut().filter(|d| d.mac == me) {
            d.blocked = false;
        }
        m.devices.retain(|d| !d.is_empty());
    }
    m
}

/// 明文 -> 备份里的配置。格式更新、或者配置的字段这个版本不认识：`backup_unsupported`（多半是更新的固件做的）
fn parse(plain: &[u8]) -> Result<Model, TxnError> {
    let v: serde_json::Value = serde_json::from_slice(plain).map_err(|_| TxnError::new("backup_invalid"))?;
    let format = v.get("format").and_then(serde_json::Value::as_u64).ok_or_else(|| TxnError::new("backup_invalid"))?;
    if format != FORMAT as u64 {
        return Err(TxnError::new("backup_unsupported"));
    }
    let model = v.get("model").cloned().ok_or_else(|| TxnError::new("backup_invalid"))?;
    serde_json::from_value(model).map_err(|_| TxnError::new("backup_unsupported"))
}

impl Daemon {
    /// 导出备份：管理员口令对了，用它加密现在的配置，返回 base64 的文件内容
    pub fn backup_export(self: &Arc<Self>, password: &str) -> Result<String, TxnError> {
        self.require_unlocked()?;
        self.password_checked(|| self.vault().verify_login(password).map(|_| ()))?;
        let m = self.model().ok_or_else(|| TxnError::new("no_config"))?;
        let stripped = strip(&m);
        let plain = zeroize::Zeroizing::new(
            serde_json::to_vec(&Contents { format: FORMAT, model: &stripped })
                .map_err(|e| TxnError::new(format!("io: {e}")))?,
        );
        let sealed = self.vault().backup_seal(password, &plain).map_err(|e| TxnError::new(e.to_string()))?;
        if sealed.len() > MAX_BYTES {
            return Err(TxnError::new("backup_too_large"));
        }
        log("配置：已导出备份");
        Ok(crate::parse::b64::encode(&sealed))
    }

    /// 恢复：解开、检查，`apply` 为假时只返回摘要；为真时作为一次配置事务应用。`peer` 是管理界面连接的对端
    /// （privweb 按 TCP 连接填）：这台设备不会被备份里的拉黑名单关在外面
    pub fn backup_restore(
        &self,
        data: &str,
        password: &str,
        apply: bool,
        peer: Option<IpAddr>,
    ) -> Result<BackupSummary, TxnError> {
        self.require_unlocked()?;
        if data.len() > MAX_BYTES / 3 * 4 + 8 {
            return Err(TxnError::new("backup_too_large"));
        }
        let bytes = crate::parse::b64::decode(data).ok_or_else(|| TxnError::new("backup_invalid"))?;
        // 一次只算一个 Argon2（和登录共用限速器）。文件在用户手里，口令可以离线猜，这里的失败不计入登录的延迟，
        // 成功也不复位它
        let plain = {
            let _l = self.limiter();
            vault::backup_open(&bytes, password)
        }
        .map_err(|e| match e {
            BackupError::Invalid => TxnError::new("backup_invalid"),
            BackupError::AuthFailed => TxnError::new("backup_auth_failed"),
            BackupError::Io(e) => TxnError::new(format!("io: {e}")),
        })?;
        let backup = parse(&plain)?;
        let summary = BackupSummary::of(&backup);
        let self_mac = peer.and_then(Self::peer_mac);
        let new = merge(backup, self.model().as_ref(), &self.cfg.platform_uplinks, self_mac.as_deref());
        let issues = crate::check::check(&new);
        if crate::check::has_errors(&issues) {
            return Err(TxnError { code: "invalid_model".into(), issues, ..Default::default() });
        }
        if !apply {
            return Ok(summary);
        }
        self.apply_txn_opts(new, Expect::Any, TxnOpts { keep: true, ..Default::default() })?;
        log("配置：已从备份恢复");
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Device, UplinkAddr};

    fn sample() -> Model {
        let mut m = Model::skeleton(vec!["eth0".into()]);
        m.uplink_addr.insert("eth0".into(), UplinkAddr::Pppoe { username: "u".into(), password: "p".into() });
        m.uplink_macs.insert("eth0".into(), "02:11:22:33:44:55".into());
        m.ula_prefix = Some("fd12:3456:789a::/48".into());
        m.lockdown = true;
        m.devices = vec![
            Device { mac: "02:00:00:00:00:01".into(), name: Some("phone".into()), blocked: true, line: None },
            Device { mac: "02:00:00:00:00:02".into(), name: None, blocked: true, line: None },
        ];
        m
    }

    #[test]
    fn the_backup_leaves_out_what_belongs_to_the_device() {
        let b = strip(&sample());
        assert!(b.uplinks.is_empty() && b.uplink_addr.is_empty() && b.uplink_macs.is_empty());
        assert!(b.wifi_networks.is_empty() && b.ula_prefix.is_none() && !b.lockdown);
        // 用户的配置照样在
        assert_eq!(b.devices, sample().devices);
        let text = serde_json::to_string(&Contents { format: FORMAT, model: &b }).unwrap();
        assert!(!text.contains("02:11:22:33:44:55") && !text.contains("fd12:") && !text.contains("pppoe"), "{text}");
        assert_eq!(parse(text.as_bytes()).unwrap(), b);
    }

    #[test]
    fn restoring_keeps_the_device_own_settings() {
        let backup = strip(&sample());
        let mut cur = Model::skeleton(vec!["eth1".into()]);
        cur.uplink_addr.insert("eth1".into(), UplinkAddr::Dhcp);
        cur.uplink_macs.insert("eth1".into(), "02:aa:bb:cc:dd:ee".into());
        cur.ula_prefix = Some("fdaa::/48".into());
        let m = merge(backup.clone(), Some(&cur), &["eth9".into()], None);
        assert_eq!(m.uplinks, cur.uplinks);
        assert_eq!(m.uplink_addr, cur.uplink_addr);
        assert_eq!(m.uplink_macs, cur.uplink_macs);
        assert_eq!(m.ula_prefix, cur.ula_prefix);
        assert!(!m.lockdown, "紧急断网以本设备此刻的为准");
        cur.lockdown = true;
        assert!(merge(backup.clone(), Some(&cur), &[], None).lockdown);
        // 还没有配置：平台的上联口，其余由 apply 补
        let first = merge(backup, None, &["eth0".into(), "eth2".into()], None);
        assert_eq!(first.uplinks, vec!["eth0".to_string(), "eth2".to_string()]);
        assert!(first.uplink_addr.is_empty() && first.ula_prefix.is_none() && !first.lockdown);
    }

    #[test]
    fn restoring_never_blocks_the_device_doing_it() {
        let backup = strip(&sample());
        let m = merge(backup.clone(), None, &["eth0".into()], Some("02:00:00:00:00:01"));
        assert_eq!(
            m.devices[0],
            Device { mac: "02:00:00:00:00:01".into(), name: Some("phone".into()), blocked: false, line: None }
        );
        // 没有名字、只是拉黑的那一条整条去掉
        let m = merge(backup.clone(), None, &["eth0".into()], Some("02:00:00:00:00:02"));
        assert_eq!(m.devices.len(), 1);
        assert!(m.devices[0].blocked);
        // 别的设备照样拉黑
        let m = merge(backup, None, &["eth0".into()], Some("02:00:00:00:00:09"));
        assert!(m.devices.iter().all(|d| d.blocked));
    }

    #[test]
    fn newer_or_broken_contents_are_reported_as_such() {
        assert_eq!(parse(b"not json").unwrap_err().code, "backup_invalid");
        assert_eq!(parse(br#"{"model":{}}"#).unwrap_err().code, "backup_invalid");
        assert_eq!(parse(br#"{"format":2,"model":{}}"#).unwrap_err().code, "backup_unsupported");
        let mut v = serde_json::to_value(Contents { format: FORMAT, model: &strip(&sample()) }).unwrap();
        v["model"]["a_field_from_the_future"] = serde_json::json!(1);
        assert_eq!(parse(v.to_string().as_bytes()).unwrap_err().code, "backup_unsupported");
    }
}
