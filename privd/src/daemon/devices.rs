//! 设备页（D131，DESIGN.md §12.2、§7.3）：在线设备、经路由器的流量、名字、拉黑。
//!
//! 在线与否和流量都由内核记在 guard 二层表的三个动态集合里（`dev_seen` 的元素是 MAC . 网桥端口，`dev_up`、
//! `dev_down` 的元素是 MAC、带计数），元素 5 分钟没更新就自己消失；privd 只读，不留历史。名字和拉黑名单在
//! 数据模型的 `devices` 里（加密保存），拉黑的写进 `blocked_macs`（guard::desired）。日志里不写设备的 MAC、地址、名字。
//! 给设备指定的线路（D148，§8.7）也在 `devices` 里：guard 按源 MAC 给它的包换上内部地址，引擎按内部地址选线路

use super::{log, sys, Daemon, TxnError};
use crate::check::{DEVICES_MAX, DEVICE_NAME_MAX};
use crate::model::{valid_client_mac, Device, DeviceLine, Model};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// 设备页上的一台在线设备
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OnlineDevice {
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 连接方式："wifi" 或 "wired"（最近一次进来的网桥端口是物理网口）
    pub link: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    /// 这次在线以来路由器从它收到的字节数（上传）、发给它的单播字节数（下载）
    pub up: u64,
    pub down: u64,
    /// 发这个请求的就是这一台（管理界面经它打开）
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub this: bool,
    /// 指定的线路（D148）；没有就跟随当前线路
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
}

/// 指定了线路、现在不在线的设备（D148）：也列出来，好改回去
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssignedDevice {
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub chain: String,
}

/// 拉黑了的设备（在线与否都列出来，好取消）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockedDevice {
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DevicesView {
    pub online: Vec<OnlineDevice>,
    pub blocked: Vec<BlockedDevice>,
    pub assigned: Vec<AssignedDevice>,
}

/// 动态集合的一个元素：键（MAC，或者 MAC 和网桥端口）、还剩几秒、计数的字节数（没有计数时是 0）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Elem {
    pub key: Vec<String>,
    pub expires: u64,
    pub bytes: u64,
}

/// `nft list set …` 的元素（文本输出）。设备上的 nftables 是不带 JSON 的版本（OpenWrt 的 nftables-nojson），
/// 所以读文本，模拟环境也走同一条路（I4 的验收里虚拟机查出来的）。元素在 `elements = { … }` 里，逗号分开，
/// 每个是键（`MAC` 或 `MAC . "端口"`）后面跟 `timeout 5m`、`expires 4m59s988ms`、`counter packets 4 bytes 3112`，
/// 这几项的先后各版本不同，按关键字取。`expires` 换成毫秒
pub(super) fn set_elems(text: &str) -> Vec<Elem> {
    let Some(i) = text.find("elements = {") else { return vec![] };
    let body = &text[i + "elements = {".len()..];
    let Some(j) = body.find('}') else { return vec![] };
    let mut out = vec![];
    for item in body[..j].split(',') {
        let toks: Vec<&str> = item.split_whitespace().collect();
        let n =
            toks.iter().position(|t| matches!(*t, "timeout" | "expires" | "counter" | "comment")).unwrap_or(toks.len());
        let key: Vec<String> =
            toks[..n].split(|t| *t == ".").map(|part| part.concat().trim_matches('"').to_ascii_lowercase()).collect();
        if key.iter().any(String::is_empty) {
            continue;
        }
        let after = |kw: &str| toks.iter().position(|t| *t == kw).and_then(|k| toks.get(k + 1)).copied();
        let expires = after("expires").and_then(duration_ms).unwrap_or(0);
        let bytes = after("bytes").and_then(|b| b.parse().ok()).unwrap_or(0);
        out.push(Elem { key, expires, bytes });
    }
    out
}

/// nft 的时长（`4m59s988ms`、`1h2m`、`2d`）换成毫秒
fn duration_ms(s: &str) -> Option<u64> {
    let (mut total, mut num) = (0u64, String::new());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: u64 = num.parse().ok()?;
        num.clear();
        let unit = match c {
            'd' => 86_400_000,
            'h' => 3_600_000,
            'm' if chars.peek() == Some(&'s') => {
                chars.next();
                1
            }
            'm' => 60_000,
            's' => 1000,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(unit)?)?;
    }
    if num.is_empty() {
        Some(total)
    } else {
        None
    }
}

/// 拼出设备页：在线的（按 MAC 排）和拉黑的。`neigh4` 是 `ip -4 neigh show`；`ports` 是物理网口（在这些口上的是网线）；
/// `this` 是发请求的那台的 MAC
pub(super) fn assemble(
    seen: &[Elem],
    up: &[Elem],
    down: &[Elem],
    neigh4: &str,
    ports: &[String],
    model: Option<&Model>,
    this: Option<&str>,
) -> DevicesView {
    // 每个 MAC 取最近更新的那个端口（剩的秒数最多）
    let mut last: BTreeMap<&str, (&str, u64)> = BTreeMap::new();
    for e in seen {
        let [mac, port] = e.key.as_slice() else { continue };
        let (mac, port) = (mac.as_str(), port.as_str());
        if !valid_client_mac(mac) {
            continue;
        }
        let cur = last.entry(mac).or_insert((port, e.expires));
        if e.expires > cur.1 {
            *cur = (port, e.expires);
        }
    }
    let bytes = |set: &[Elem], mac: &str| {
        set.iter().filter(|e| e.key.first().is_some_and(|k| k == mac)).map(|e| e.bytes).sum::<u64>()
    };
    let mut ipv4: BTreeMap<String, String> = BTreeMap::new();
    for (ip, _, mac) in super::portal::segment_neighbors(neigh4) {
        ipv4.entry(mac).or_insert_with(|| ip.to_string());
    }
    let saved = |mac: &str| model.and_then(|m| m.devices.iter().find(|d| d.mac == mac));
    let online = last
        .into_iter()
        .filter(|(mac, _)| !saved(mac).is_some_and(|d| d.blocked))
        .map(|(mac, (port, _))| OnlineDevice {
            mac: mac.to_string(),
            name: saved(mac).and_then(|d| d.name.clone()),
            link: if ports.iter().any(|p| p == port) { "wired" } else { "wifi" },
            ipv4: ipv4.get(mac).cloned(),
            up: bytes(up, mac),
            down: bytes(down, mac),
            this: this == Some(mac),
            chain: saved(mac).and_then(|d| d.line.as_ref()).map(|l| l.chain.clone()),
        })
        .collect::<Vec<_>>();
    // 拉黑了的在自己的一组里，这里也列：它的线路还占着
    let assigned = model
        .iter()
        .flat_map(|m| &m.devices)
        .filter(|d| !online.iter().any(|o| o.mac == d.mac))
        .filter_map(|d| {
            let l = d.line.as_ref()?;
            Some(AssignedDevice { mac: d.mac.clone(), name: d.name.clone(), chain: l.chain.clone() })
        })
        .collect();
    let blocked = model
        .map(|m| {
            m.devices
                .iter()
                .filter(|d| d.blocked)
                .map(|d| BlockedDevice { mac: d.mac.clone(), name: d.name.clone() })
                .collect()
        })
        .unwrap_or_default();
    DevicesView { online, blocked, assigned }
}

/// 改一台设备记着的东西（没有就新加一条）；改完什么都没有的去掉
fn update_device(devs: &mut Vec<Device>, mac: &str, f: impl FnOnce(&mut Device)) {
    let i = devs.iter().position(|d| d.mac == mac).unwrap_or_else(|| {
        devs.push(Device { mac: mac.to_string(), ..Default::default() });
        devs.len() - 1
    });
    f(&mut devs[i]);
    if devs[i].is_empty() {
        devs.remove(i);
    }
}

/// 改一台设备的名字、拉黑与否。指定的线路不变
pub(super) fn set_device(devs: &mut Vec<Device>, mac: &str, name: Option<&str>, blocked: bool) {
    update_device(devs, mac, |d| {
        d.name = name.map(str::to_string);
        d.blocked = blocked;
    });
}

/// 给一台设备指定线路，None 是改回跟随当前线路（D148）。已经有内部地址的不换；新指定的取最小的空号。
/// 没有空号（254 台都指定了）时返回 false、不改
pub(super) fn set_device_line(devs: &mut Vec<Device>, mac: &str, chain: Option<&str>) -> bool {
    let used: Vec<u8> = devs.iter().filter_map(|d| d.line.as_ref()).map(|l| l.slot).collect();
    let had = devs.iter().find(|d| d.mac == mac).and_then(|d| d.line.as_ref()).map(|l| l.slot);
    let line = match chain {
        None => None,
        Some(c) => match had.or_else(|| (1..=254).find(|n| !used.contains(n))) {
            Some(slot) => Some(DeviceLine { chain: c.to_string(), slot }),
            None => return false,
        },
    };
    update_device(devs, mac, |d| d.line = line);
    true
}

impl Daemon {
    fn read_dev_set(&self, name: &str) -> Vec<Elem> {
        if !self.loaded.bridge {
            return vec![];
        }
        sys::run("nft", &["list", "set", "bridge", "guard_br", name]).map(|o| set_elems(&o)).unwrap_or_default()
    }

    /// 连接的对端是哪台设备（MAC）：查邻居表（portal::find_client）
    pub(super) fn peer_mac(peer: IpAddr) -> Option<String> {
        let n4 = sys::run("ip", &["-4", "neigh", "show"]).unwrap_or_default();
        let n6 =
            if peer.is_ipv6() { sys::run("ip", &["-6", "neigh", "show"]).unwrap_or_default() } else { String::new() };
        super::portal::find_client(&n4, &n6, peer).map(|(_, mac)| mac)
    }

    /// 在线设备有几台（总览）。读一个集合
    pub(super) fn devices_online(&self) -> usize {
        let model = self.lock().model.clone();
        let blocked: Vec<String> = model.iter().flat_map(|m| m.blocked_macs().map(str::to_string)).collect();
        let mut macs: Vec<String> = self
            .read_dev_set("dev_seen")
            .into_iter()
            .filter_map(|e| e.key.into_iter().next())
            .filter(|m| valid_client_mac(m) && !blocked.contains(m))
            .collect();
        macs.sort();
        macs.dedup();
        macs.len()
    }

    /// 设备页（D131）。`peer`：管理界面连接的对端地址（privweb 填）
    pub fn devices(&self, peer: Option<IpAddr>) -> DevicesView {
        let model = self.lock().model.clone();
        let this = peer.and_then(Self::peer_mac);
        let neigh4 = sys::run("ip", &["-4", "neigh", "show"]).unwrap_or_default();
        assemble(
            &self.read_dev_set("dev_seen"),
            &self.read_dev_set("dev_up"),
            &self.read_dev_set("dev_down"),
            &neigh4,
            &self.cfg.port_devs,
            model.as_ref(),
            this.as_deref(),
        )
    }

    /// 改名字、拉黑或者取消（D131）。不能拉黑发请求的这一台（`device_self`）
    pub fn device_set(
        &self,
        mac: &str,
        name: Option<&str>,
        blocked: bool,
        peer: Option<IpAddr>,
    ) -> Result<(), TxnError> {
        let mac = mac.trim().to_ascii_lowercase();
        let name = name.map(str::trim).filter(|n| !n.is_empty());
        if !valid_client_mac(&mac)
            || name.is_some_and(|n| n.chars().count() > DEVICE_NAME_MAX || n.chars().any(char::is_control))
        {
            return Err(TxnError::new("device_invalid"));
        }
        if blocked && peer.and_then(Self::peer_mac).as_deref() == Some(mac.as_str()) {
            return Err(TxnError::new("device_self"));
        }
        let was_blocked = self.lock().model.as_ref().is_some_and(|m| m.blocked_macs().any(|b| b == mac));
        self.edit(|m| {
            let mut new = m.clone();
            set_device(&mut new.devices, &mac, name, blocked);
            if new.devices.len() > DEVICES_MAX {
                return Err(TxnError::new("devices_too_many"));
            }
            Ok(new)
        })?;
        if blocked != was_blocked {
            log(if blocked { "设备：拉黑了一台" } else { "设备：取消拉黑一台" });
        }
        Ok(())
    }

    /// 给一台设备指定线路，None 是改回跟随当前线路（D148，§8.7）。照常走配置事务；这条线路查不通不回滚，
    /// 和分流规则一样（split_watch 记进状态）
    pub fn device_line(&self, mac: &str, chain: Option<&str>) -> Result<(), TxnError> {
        let mac = mac.trim().to_ascii_lowercase();
        if !valid_client_mac(&mac) {
            return Err(TxnError::new("device_invalid"));
        }
        self.edit(|m| {
            if chain.is_some_and(|c| m.chain(c).is_none()) {
                return Err(TxnError::new("no_such_chain"));
            }
            let mut new = m.clone();
            if !set_device_line(&mut new.devices, &mac, chain) || new.devices.len() > DEVICES_MAX {
                return Err(TxnError::new("devices_too_many"));
            }
            Ok(new)
        })?;
        log(match chain {
            Some(c) => format!("设备：给一台指定了线路 {c}"),
            None => "设备：一台改回跟随当前线路".into(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(mac: &str, name: Option<&str>, blocked: bool) -> Device {
        Device { mac: mac.into(), name: name.map(Into::into), blocked, line: None }
    }

    // nftables 1.0.9 的输出（键的大小写、续行照原样）
    const SEEN: &str = "table bridge guard_br {\n\tset dev_seen {\n\t\ttype ether_addr . ifname\n\t\tsize 1024\n\
        \t\tflags dynamic,timeout\n\t\ttimeout 5m\n\
        \t\telements = { 02:00:00:00:00:0A . \"wl0\" expires 2m,\n\
        \t\t\t     02:00:00:00:00:0a . \"lan1\" expires 4m50s,\n\
        \t\t\t     02:00:00:00:00:0b . \"wl0\" timeout 5m expires 4m59s988ms,\n\
        \t\t\t     02:00:00:00:00:0c . \"wl0\" expires 10s }\n\t}\n}\n";
    const UP: &str = "table bridge guard_br {\n\tset dev_up {\n\t\ttype ether_addr\n\t\tcounter\n\
        \t\telements = { 02:00:00:00:00:0a counter packets 4 bytes 3112 expires 4m50s }\n\t}\n}\n";

    fn model_with(devs: Vec<Device>) -> Model {
        let mut m = Model::skeleton(vec!["eth0".into()]);
        m.devices = devs;
        m
    }

    #[test]
    fn reads_plain_concat_and_counted_elements() {
        let seen = set_elems(SEEN);
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0], Elem { key: vec!["02:00:00:00:00:0a".into(), "wl0".into()], expires: 120_000, bytes: 0 });
        assert_eq!(seen[2].expires, 299_988);
        assert_eq!(set_elems(UP), vec![Elem { key: vec!["02:00:00:00:00:0a".into()], expires: 290_000, bytes: 3112 }]);
        // 计数在超时前面（1.1 的写法）也一样
        let v11 = "elements = { 02:00:00:00:00:0a timeout 5m expires 4m59s counter packets 1 bytes 60 }";
        assert_eq!(set_elems(v11), vec![Elem { key: vec!["02:00:00:00:00:0a".into()], expires: 299_000, bytes: 60 }]);
        // 不带超时的元素只有值；空集合没有 elements 这一行
        let plain = "\t\ttype ether_addr\n\t\telements = { 02:00:00:00:00:01,\n\t\t\t     02:00:00:00:00:02 }\n";
        let p = set_elems(plain);
        assert_eq!(
            (p[0].key.clone(), p[1].key.clone()),
            (vec!["02:00:00:00:00:01".into()], vec!["02:00:00:00:00:02".into()])
        );
        assert!(set_elems("table bridge guard_br {\n\tset dev_up {\n\t\ttype ether_addr\n\t}\n}\n").is_empty());
        assert!(set_elems("Error: No such file or directory").is_empty());
        assert_eq!(
            (duration_ms("1h2m3s4ms"), duration_ms("2d"), duration_ms("5x"), duration_ms("3")),
            (Some(3_723_004), Some(172_800_000), None, None)
        );
    }

    #[test]
    fn online_devices_take_the_latest_port_and_skip_blocked_ones() {
        // 第一台换过地址、还用不相干的地址发过 ARP：显示刚确认过的、网段里的那个
        let neigh = "10.88.1.22 dev seg1 lladdr 02:00:00:00:00:0a STALE\n\
                     172.19.1.1 dev seg1 lladdr 02:00:00:00:00:0a REACHABLE\n\
                     10.88.1.23 dev seg1 lladdr 02:00:00:00:00:0a REACHABLE\n\
                     192.168.1.1 dev eth0 lladdr 02:00:00:00:00:0b REACHABLE\n\
                     10.88.1.24 dev seg1 lladdr 02:00:00:00:00:0b STALE\n";
        let m = model_with(vec![
            Device {
                line: Some(DeviceLine { chain: "c3".into(), slot: 1 }),
                ..dev("02:00:00:00:00:0a", Some("laptop"), false)
            },
            dev("02:00:00:00:00:0c", None, true),
            dev("02:00:00:00:00:0d", Some("tv"), true),
            Device { line: Some(DeviceLine { chain: "c1".into(), slot: 2 }), ..dev("02:00:00:00:00:0e", None, false) },
        ]);
        let v = assemble(
            &set_elems(SEEN),
            &set_elems(UP),
            &[],
            neigh,
            &["lan1".to_string()],
            Some(&m),
            Some("02:00:00:00:00:0b"),
        );
        assert_eq!(v.online.len(), 2, "{v:?}");
        let a = &v.online[0];
        assert_eq!((a.mac.as_str(), a.name.as_deref(), a.link), ("02:00:00:00:00:0a", Some("laptop"), "wired"));
        assert_eq!((a.ipv4.as_deref(), a.up, a.down, a.this), (Some("10.88.1.23"), 3112, 0, false));
        // 指定的线路（D148）：在线的写在自己那一行，不在线的单独列出来
        assert_eq!((a.chain.as_deref(), v.online[1].chain.as_deref()), (Some("c3"), None));
        assert_eq!(
            v.assigned,
            vec![AssignedDevice { mac: "02:00:00:00:00:0e".into(), name: None, chain: "c1".into() }]
        );
        let b = &v.online[1];
        // 上联口（eth0）上的邻居不算；发请求的这一台标出来
        assert_eq!((b.link, b.ipv4.as_deref(), b.this), ("wifi", Some("10.88.1.24"), true));
        assert_eq!(
            v.blocked,
            vec![
                BlockedDevice { mac: "02:00:00:00:00:0c".into(), name: None },
                BlockedDevice { mac: "02:00:00:00:00:0d".into(), name: Some("tv".into()) },
            ]
        );
    }

    #[test]
    fn setting_a_device_adds_updates_and_drops_entries() {
        let mut d = vec![];
        set_device(&mut d, "02:00:00:00:00:01", None, false);
        assert!(d.is_empty());
        set_device(&mut d, "02:00:00:00:00:01", Some("phone"), false);
        set_device(&mut d, "02:00:00:00:00:01", Some("phone"), true);
        assert_eq!(d, vec![dev("02:00:00:00:00:01", Some("phone"), true)]);
        set_device(&mut d, "02:00:00:00:00:01", None, false);
        assert!(d.is_empty());
    }

    /// 指定线路（D148）：内部地址指定时分配、换线路和改名都不变；改回跟随以后空出来给下一台；只有线路的一条也留着
    #[test]
    fn device_lines_keep_their_slot_and_survive_renames() {
        let slots = |d: &[Device]| {
            d.iter().map(|x| (x.mac[15..].to_string(), x.line.as_ref().map(|l| (l.chain.clone(), l.slot)))).collect::<Vec<_>>()
        };
        let at = |m: &str, c: &str, n: u8| (m.to_string(), Some((c.to_string(), n)));
        let (a, b, c) = ("02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03");
        let mut d = vec![];
        assert!(set_device_line(&mut d, a, Some("c1")) && set_device_line(&mut d, b, Some("c3")));
        assert_eq!(slots(&d), vec![at("01", "c1", 1), at("02", "c3", 2)]);
        set_device_line(&mut d, a, Some("c4"));
        set_device(&mut d, a, Some("tv"), false);
        set_device(&mut d, a, None, true);
        set_device(&mut d, a, None, false);
        assert_eq!(slots(&d), vec![at("01", "c4", 1), at("02", "c3", 2)]);
        set_device_line(&mut d, a, None);
        assert_eq!(slots(&d), vec![at("02", "c3", 2)]);
        set_device_line(&mut d, c, Some("c1"));
        assert_eq!(slots(&d), vec![at("02", "c3", 2), at("03", "c1", 1)]);
        // 没有空号：不改
        let mut full: Vec<Device> = vec![];
        for i in 0..254 {
            assert!(set_device_line(&mut full, &format!("02:00:00:00:01:{i:02x}"), Some("c1")));
        }
        let before = full.clone();
        assert!(!set_device_line(&mut full, a, Some("c1")));
        assert_eq!(full, before);
    }

    #[test]
    fn model_check_rejects_bad_device_entries() {
        let check = |devs: Vec<Device>| {
            let mut out = vec![];
            crate::check::check_devices(&devs, &mut out);
            out.iter().map(|i| i.code.to_string()).collect::<Vec<_>>()
        };
        let ok = dev("02:00:00:00:00:01", Some("a"), false);
        assert!(check(vec![ok.clone()]).is_empty());
        // 指定的线路（D148）：只有它也算一条；内部地址不重复、在 1–254 里
        let line = |n: u8, slot: u8| Device {
            line: Some(DeviceLine { chain: "c1".into(), slot }),
            ..dev(&format!("02:00:00:00:00:{n:02x}"), None, false)
        };
        assert!(check(vec![line(1, 1), line(2, 254)]).is_empty());
        for bad in [vec![line(1, 0)], vec![line(1, 255)], vec![line(1, 7), line(2, 7)]] {
            assert_eq!(check(bad.clone()), vec!["device_invalid".to_string()], "{bad:?}");
        }
        for bad in [
            Device { mac: "01:00:5e:00:00:01".into(), ..ok.clone() },
            Device { mac: "02:00:00:00:00:0A".into(), ..ok.clone() },
            Device { name: Some(" ".into()), ..ok.clone() },
            Device { name: Some("x".repeat(65)), ..ok.clone() },
            Device { name: None, blocked: false, ..ok.clone() },
        ] {
            assert_eq!(check(vec![bad.clone()]), vec!["device_invalid".to_string()], "{bad:?}");
        }
        assert_eq!(check(vec![ok.clone(), ok]), vec!["device_invalid".to_string()]);
    }
}
