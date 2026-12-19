//! 上联口的标识（D74，§6.2）：MAC、DHCP client id。
//!
//! - 口令模式（以及还没初始化时）：每次开机换一个新的随机 MAC，不保存。解锁前就要用 MAC 做 DHCP，
//!   放不进口令加密的配置；不保存，存储里就查不到这台路由器在哪个网络上用过。
//! - 设备绑定模式：MAC 存在加密配置里（`Model::uplink_macs`），开机自动解开，一直不变。
//! - DHCP client id 跟着 MAC 走（netifd 的 `sendclientid 'hardware'`，见 firmware/），不另外保存。
//!
//! 开机时 guard 的 init 脚本在 netifd 之前运行 `privd uplink-mac`，把结果设到网卡上；
//! 出任何错都退回随机 MAC，绝不用出厂 MAC。

use super::devkey;
use super::vault::{KdfParams, Method, Vault};
use crate::model::{random_mac, valid_uplink_mac, Model};
use std::collections::BTreeMap;
use std::path::Path;

/// 开机时每个上联口该用的 MAC。只读：不写任何文件。
pub fn boot_macs(state_dir: &Path, device_key: &devkey::Backend, devs: &[String]) -> Vec<(String, String)> {
    let stored = stored_macs(state_dir, device_key).unwrap_or_default();
    devs.iter()
        .map(|d| {
            let mac = stored.get(d).filter(|m| valid_uplink_mac(m)).cloned().unwrap_or_else(random_mac);
            (d.clone(), mac)
        })
        .collect()
}

/// 设备绑定模式下保存的 MAC；口令模式、没初始化、解不开时返回 None。
fn stored_macs(state_dir: &Path, device_key: &devkey::Backend) -> Option<BTreeMap<String, String>> {
    let mut v = Vault::open(state_dir, device_key.clone(), KdfParams::default()).ok()?;
    if v.method() != Some(Method::Device) {
        return None;
    }
    v.auto_unlock().ok()?;
    let (m, _) = v.load().ok()??;
    Some(m.uplink_macs)
}

/// 按解锁方式整理配置里的 MAC，返回要不要重新保存。`wifi_dev` 是平台的 WiFi 上联接口（§6.8），它的 MAC 跟着网络走。
/// 设备绑定模式：网线上联口补上还没记下的（用网卡当前的 MAC，也就是这次开机设上的那个），此刻不用的网线口（WiFi 上联时）
/// 记下的留着，换回来还是同一个；WiFi 上联记住的每个网络一个随机 MAC，各不相同（§6.8：同一个 MAC 不在两个网络里出现）。
/// 口令模式：一个都不留（WiFi 网络的 MAC 每次开机按名称现算，wlup::boot_mac）。`current` 读网卡当前的 MAC。
pub fn reconcile(
    m: &mut Model,
    method: Option<Method>,
    wifi_dev: Option<&str>,
    current: impl Fn(&str) -> Option<String>,
) -> bool {
    let before = (m.uplink_macs.clone(), m.wifi_networks.iter().map(|n| n.mac.clone()).collect::<Vec<_>>());
    let wired = |d: &str| Some(d) != wifi_dev;
    if method == Some(Method::Device) {
        m.uplink_macs.retain(|d, mac| wired(d) && valid_uplink_mac(mac));
        for d in m.uplinks.iter().filter(|d| wired(d)) {
            if !m.uplink_macs.contains_key(d) {
                if let Some(mac) = current(d).filter(|mac| valid_uplink_mac(mac)) {
                    m.uplink_macs.insert(d.clone(), mac);
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for n in &mut m.wifi_networks {
            let keep = n.mac.as_ref().is_some_and(|mac| valid_uplink_mac(mac) && !seen.contains(mac));
            if !keep {
                n.mac = Some(std::iter::repeat_with(random_mac).find(|mac| !seen.contains(mac)).unwrap_or_default());
            }
            seen.extend(n.mac.clone());
        }
    } else {
        m.uplink_macs.clear();
        for n in &mut m.wifi_networks {
            n.mac = None;
        }
    }
    (m.uplink_macs.clone(), m.wifi_networks.iter().map(|n| n.mac.clone()).collect::<Vec<_>>()) != before
}

/// 网卡当前的 MAC（小写）。
pub fn current_mac(dev: &str) -> Option<String> {
    std::fs::read_to_string(Path::new("/sys/class/net").join(dev).join("address")).ok().map(|s| s.trim().to_lowercase())
}

// 这些测试用测试后端（文件）代替 TPM：只在测试构建里有（--no-default-features 时不编译）
#[cfg(all(test, feature = "insecure-test-backend"))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const FAST: KdfParams = KdfParams { m: 1024, t: 1, p: 1 };

    fn dirs(name: &str) -> (PathBuf, devkey::Backend) {
        let base = std::env::temp_dir().join(format!("privd-uplink-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        (base.join("state"), devkey::Backend::InsecureTestDir(base.join("devkey")))
    }

    fn model() -> Model {
        crate::load(include_str!("../../../sim/model.json")).unwrap()
    }

    #[test]
    fn random_macs_are_local_unicast_and_differ() {
        let a = random_mac();
        assert!(valid_uplink_mac(&a), "{a}");
        assert_ne!(a, random_mac());
        assert!(!valid_uplink_mac("00:1b:21:aa:bb:cc"), "网卡出厂的全局地址不算");
        assert!(!valid_uplink_mac("03:00:00:00:00:01"), "组播不算");
        assert!(!valid_uplink_mac("02:AA:00:00:00:01"), "只接受小写");
    }

    #[test]
    fn passphrase_mode_gets_a_new_mac_every_boot() {
        let (dir, dk) = dirs("pass");
        let devs = vec!["eth1".to_string()];
        // 还没初始化
        assert_ne!(boot_macs(&dir, &dk, &devs), boot_macs(&dir, &dk, &devs));
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        let mut m = model();
        m.uplink_macs.insert("eth1".into(), "02:11:22:33:44:55".into());
        v.save(&m).unwrap();
        // 口令模式下即使配置里有，开机时也解不开，每次都是新的
        let a = boot_macs(&dir, &dk, &devs);
        assert_ne!(a[0].1, "02:11:22:33:44:55");
        assert_ne!(a, boot_macs(&dir, &dk, &devs));
    }

    #[test]
    fn device_mode_keeps_the_saved_mac() {
        let (dir, dk) = dirs("dev");
        let devs = vec!["eth1".to_string(), "eth2".to_string()];
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Device, "pw").unwrap();
        let mut m = model();
        m.uplinks = vec!["eth1".into()];
        assert!(reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| Some("02:11:22:33:44:55".into())));
        assert!(
            !reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| Some("02:99:99:99:99:99".into())),
            "已经记下的不变"
        );
        v.save(&m).unwrap();
        let got = boot_macs(&dir, &dk, &devs);
        assert_eq!(got[0], ("eth1".to_string(), "02:11:22:33:44:55".to_string()));
        assert_ne!(got[1].1, "02:11:22:33:44:55", "没记下的口随机");
        // 换成口令模式：清掉
        assert!(reconcile(&mut m, Some(Method::Passphrase), Some("wlup0"), |_| None));
        assert!(m.uplink_macs.is_empty());
    }

    /// WiFi 上联（§6.8）：设备绑定模式下每个网络一个 MAC、各不相同、记下以后不变；WiFi 接口自己不记；WiFi 上联时网线口
    /// 记下的留着。口令模式下全清掉
    #[test]
    fn wifi_networks_get_their_own_macs() {
        use crate::model::WifiNetwork;
        let net = |s: &str| WifiNetwork { ssid: s.into(), key: None, hidden: false, mac: None };
        let mut m = model();
        m.uplinks = vec!["eth1".into()];
        m.wifi_networks = vec![net("a"), net("b")];
        assert!(reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| Some("02:11:22:33:44:55".into())));
        let macs: Vec<String> = m.wifi_networks.iter().map(|n| n.mac.clone().unwrap()).collect();
        assert!(macs.iter().all(|x| valid_uplink_mac(x)) && macs[0] != macs[1], "{macs:?}");
        // WiFi 上联：WiFi 接口不记，网线口的留着；网络的不变
        m.uplinks = vec!["wlup0".into()];
        m.uplink_macs.insert("wlup0".into(), "02:00:00:00:00:09".into());
        assert!(reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| Some("02:99:99:99:99:99".into())));
        assert_eq!(m.uplink_macs.keys().collect::<Vec<_>>(), ["eth1"]);
        assert_eq!(m.uplink_macs["eth1"], "02:11:22:33:44:55");
        assert_eq!(m.wifi_networks.iter().map(|n| n.mac.clone().unwrap()).collect::<Vec<_>>(), macs);
        assert!(!reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| None), "没有变化");
        // 重复的、不合法的换掉
        m.wifi_networks[1].mac = m.wifi_networks[0].mac.clone();
        m.wifi_networks.push(WifiNetwork { mac: Some("00:1b:21:aa:bb:cc".into()), ..net("c") });
        assert!(reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| None));
        let after: Vec<String> = m.wifi_networks.iter().map(|n| n.mac.clone().unwrap()).collect();
        assert_eq!(after[0], macs[0]);
        assert!(after[1] != after[0] && after[2] != "00:1b:21:aa:bb:cc" && valid_uplink_mac(&after[2]));
        assert!(!crate::check::has_errors(&crate::check::check(&m)));
        // 口令模式：全清掉
        assert!(reconcile(&mut m, Some(Method::Passphrase), Some("wlup0"), |_| None));
        assert!(m.uplink_macs.is_empty() && m.wifi_networks.iter().all(|n| n.mac.is_none()));
    }

    #[test]
    fn uplink_address_modes_are_validated() {
        use crate::check::{check, has_errors};
        use crate::model::{parse_static, UplinkAddr};
        assert!(parse_static("192.168.1.50/24", "192.168.1.1").is_some());
        for (a, g) in [
            ("192.168.1.50", "192.168.1.1"),     // 没有前缀长度
            ("192.168.1.50/24", "192.168.2.1"),  // 网关不在同一网段
            ("192.168.1.50/24", "192.168.1.50"), // 网关就是自己
            ("192.168.1.0/24", "192.168.1.1"),   // 网络号
            ("192.168.1.255/24", "192.168.1.1"), // 广播地址
            ("192.168.1.50/32", "192.168.1.1"),
            ("192.168.1.50/24; reboot", "192.168.1.1"),
        ] {
            assert!(parse_static(a, g).is_none(), "{a} {g}");
        }
        let codes = |m: &Model| check(m).into_iter().map(|i| i.code).collect::<Vec<_>>();
        let mut m = model();
        m.uplink_addr.insert(
            "eth0".into(),
            UplinkAddr::Static { address: "192.168.1.50/24".into(), gateway: "192.168.1.1".into() },
        );
        assert!(!has_errors(&check(&m)));
        // 此刻不用的口的地址方式留着（WiFi 上联时网线口的拨号账号，§6.8）：数据模型的检查不管，privd 按平台查
        m.uplink_addr.insert("eth9".into(), UplinkAddr::Dhcp);
        assert!(!has_errors(&check(&m)));
        let mut m = model();
        m.uplink_addr.insert(
            "eth0".into(),
            UplinkAddr::Pppoe { username: "user".into(), password: "pw\nplugin evil.so".into() },
        );
        assert!(codes(&m).contains(&"uplink_pppoe_invalid"), "账号密码里不能有换行");
        // JSON 的写法
        let text = r#"{"mode":"pppoe","username":"u","password":"p"}"#;
        assert_eq!(
            serde_json::from_str::<UplinkAddr>(text).unwrap(),
            UplinkAddr::Pppoe { username: "u".into(), password: "p".into() }
        );
        assert!(serde_json::from_str::<UplinkAddr>(r#"{"mode":"static","address":"1.2.3.4/24"}"#).is_err());
    }

    #[test]
    fn wifi_networks_are_validated() {
        use crate::check::{check, has_errors, WIFI_MAX_NETWORKS};
        use crate::model::WifiNetwork;
        let codes = |m: &Model| check(m).into_iter().map(|i| i.code).collect::<Vec<_>>();
        let n = |ssid: &str, key: Option<&str>| WifiNetwork {
            ssid: ssid.into(),
            key: key.map(String::from),
            hidden: false,
            mac: None,
        };
        let mut m = model();
        m.wifi_networks = vec![n("Hotel Lobby", Some("pw 1'2\"$;x")), n(" café ", None)];
        m.wifi_networks[1].mac = Some(crate::model::random_mac());
        m.wifi_networks[1].hidden = true;
        assert!(!has_errors(&check(&m)), "{:?}", codes(&m));
        // JSON：开放网络没有 key、不隐藏时不写 hidden、口令模式下没有 mac
        let j = serde_json::to_value(&m.wifi_networks).unwrap();
        assert_eq!(j[0], serde_json::json!({"ssid": "Hotel Lobby", "key": "pw 1'2\"$;x"}));
        assert_eq!(j[1]["hidden"], true);
        let back: Vec<WifiNetwork> = serde_json::from_value(j).unwrap();
        assert_eq!(back, m.wifi_networks);
        assert!(serde_json::from_str::<WifiNetwork>(r#"{"ssid":"a","psk":"x"}"#).is_err(), "不认识的字段");
        let long = "x".repeat(33);
        let wide = "é".repeat(8);
        let cases: [(WifiNetwork, &str); 6] = [
            (n("", None), "wifi_ssid_invalid"),
            (n(&long, None), "wifi_ssid_invalid"),
            (n("a\nb", None), "wifi_ssid_invalid"),
            (n("ok", Some("short")), "wifi_password_invalid"),
            (n("ok", Some(&wide)), "wifi_password_invalid"),
            (n("ok", Some("tab\tpassword")), "wifi_password_invalid"),
        ];
        for (bad, code) in cases {
            let mut m = model();
            m.wifi_networks = vec![bad];
            assert!(codes(&m).contains(&code), "{code}: {:?}", codes(&m));
        }
        let mut m = model();
        let mac = crate::model::random_mac();
        m.wifi_networks = vec![n("a", None), n("a", Some("password1"))];
        assert!(codes(&m).contains(&"wifi_ssid_duplicate"));
        m.wifi_networks = vec![n("a", None), n("b", None)];
        m.wifi_networks[0].mac = Some(mac.clone());
        m.wifi_networks[1].mac = Some(mac);
        assert!(codes(&m).contains(&"wifi_mac_duplicate"));
        m.wifi_networks[1].mac = Some("01:00:5e:00:00:01".into());
        assert!(codes(&m).contains(&"wifi_mac_invalid"));
        m.wifi_networks = (0..=WIFI_MAX_NETWORKS).map(|i| n(&format!("n{i}"), None)).collect();
        assert!(codes(&m).contains(&"wifi_too_many"));
    }

    #[test]
    fn pppoe_uplink_adds_ppp_interface_and_raw_whitelist() {
        use crate::guard::{desired, to_nft, to_nft_for, Loaded};
        use crate::model::UplinkAddr;
        let mut m = model();
        let base = to_nft(&desired(&m, crate::singbox::Family::V4, Default::default()));
        assert!(
            base.contains("flush set netdev guard_nd nd_pppoe\n")
                && !base.contains("add element netdev guard_nd nd_pppoe")
        );
        m.uplink_addr.insert("eth0".into(), UplinkAddr::Pppoe { username: "u".into(), password: "p".into() });
        let s = desired(&m, crate::singbox::Family::V4, Default::default());
        assert!(s.uplink_ifaces.contains("ppp-eth0") && s.uplink_ifaces.contains("eth0"));
        let nft = to_nft(&s);
        assert!(nft.contains("add element netdev guard_nd nd_pppoe { \"eth0\" }"), "{nft}");
        // 入口 198.51.100.10:8388（TCP、UDP）写成整数
        assert!(nft.contains("0xc633640a . 6 . 8388") && nft.contains("0xc633640a . 17 . 8388"), "{nft}");
        assert!(
            !to_nft_for(
                &s,
                Loaded {
                    pppoe: false,
                    boot: true,
                    src: false,
                    bridge: false,
                    portal: false,
                    v6: false,
                    xray: false,
                    kwg: false,
                    line: false
                }
            )
            .contains("nd_pppoe"),
            "没有 PPPoE 规则的平台不碰这两个集合"
        );
    }

    #[test]
    fn factory_mac_is_never_recorded() {
        let mut m = model();
        m.uplinks = vec!["eth1".into()];
        assert!(!reconcile(&mut m, Some(Method::Device), Some("wlup0"), |_| Some("00:1b:21:aa:bb:cc".into())));
        assert!(m.uplink_macs.is_empty());
    }
}
