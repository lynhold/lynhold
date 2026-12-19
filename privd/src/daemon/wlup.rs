//! WiFi 上联（DESIGN.md §6.8，D111、D113）：读平台脚本（`--wlup-hook`，固件里是 /usr/libexec/mask/wlup）的输出，
//! 选要连的网络，生成交给网络配置平台脚本（netcfg）的几行。
//!
//! - `radios`：能做上联的射频，一行一个 `radio <名字> <频段> <phy>`（少于两个射频时没有输出：不提供 WiFi 上联）；
//! - `scan`：被动扫描，每个射频先一行 `radio <名字> <频段>`，后面是 `iw … scan dump` 的原样输出；
//! - `status`：客户端接口的现状，`key=value`（state、freq、signal、ap_down）。
//!
//! 前半是不碰系统的部分（解析、挑选、MAC），单元测试覆盖；后半是 privd 的运行时：界面的扫描、连接、忘记，
//! 监视连接的线程（断了换一个记住的网络），交给 netcfg 的文本。

use super::{log, sys, Daemon, Expect, TxnError, TxnOpts, UPLINK_TIMEOUT};
use crate::model::{Model, WifiNetwork};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

/// 上游网络的加密方式（按信标里的 RSN、WPA 信息和 Privacy 位判断）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Security {
    Open,
    /// WPA2 个人版（PSK）
    Psk,
    /// WPA3 个人版（只有 SAE）
    Sae,
    /// WPA2/WPA3 过渡模式
    PskSae,
    /// 只有 WPA（第一代），这一版连不上
    Wpa1,
    Wep,
    /// 企业版（802.1X），这一版连不上（§6.8）
    Enterprise,
    /// 只有 OWE（增强开放），这一版连不上
    Owe,
    /// 认不出的认证方式
    Other,
}

impl Security {
    /// 这一版连得上：开放网络、WPA2/WPA3 个人版（客户端接口用 sae-mixed，WPA-PSK 和 SAE 都开）
    pub fn supported(self) -> bool {
        matches!(self, Security::Open | Security::Psk | Security::Sae | Security::PskSae)
    }

    /// 要密码
    pub fn needs_key(self) -> bool {
        self != Security::Open
    }
}

/// 扫描到的一个 AP
#[derive(Debug, Clone, PartialEq)]
pub struct Bss {
    /// 在哪个射频上听到的（平台脚本的 `radio` 行）
    pub radio: String,
    pub bssid: String,
    /// 网络名称。None：隐藏网络（信标里名称为空或全是 0），或者名称不是 UTF-8、带控制字符（这一版连不上）
    pub ssid: Option<String>,
    pub hidden: bool,
    /// MHz
    pub freq: u32,
    /// dBm
    pub signal: i32,
    pub security: Security,
}

/// 频率所在的频段，和 OpenWrt 无线配置的 band 写法一样
pub fn band_of(freq: u32) -> Option<&'static str> {
    match freq {
        2400..=2500 => Some("2g"),
        4900..=5899 => Some("5g"),
        5925..=7125 => Some("6g"),
        _ => None,
    }
}

/// iw 打印网络名称的写法（`print_ssid_escaped`）还原成字节：不可打印的字节、反斜杠、首尾的空格写成 `\xNN`
fn unescape_ssid(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1] == b'x' {
            if let (Some(h), Some(l)) = (hex(b[i + 2]), hex(b[i + 3])) {
                out.push(h << 4 | l);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

#[derive(Default)]
struct Suites {
    psk: bool,
    sae: bool,
    eap: bool,
    owe: bool,
    other: bool,
}

impl Suites {
    fn add(&mut self, list: &str) {
        for t in list.split_whitespace() {
            match t {
                "PSK" | "FT/PSK" | "PSK/SHA-256" => self.psk = true,
                "SAE" | "FT/SAE" | "SAE-EXT-KEY" | "FT/SAE-EXT-KEY" => self.sae = true,
                "OWE" => self.owe = true,
                "IEEE" => {}
                t if t.contains("802.1X") => self.eap = true,
                _ => self.other = true,
            }
        }
    }
}

#[derive(Default)]
struct Raw {
    bssid: String,
    ssid: Option<Vec<u8>>,
    freq: u32,
    signal: i32,
    privacy: bool,
    rsn: Option<Suites>,
    wpa: Option<Suites>,
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    None,
    Rsn,
    Wpa,
}

impl Raw {
    fn finish(self, radio: &str) -> Option<Bss> {
        if self.bssid.is_empty() || self.freq == 0 {
            return None;
        }
        let security = if let Some(r) = &self.rsn {
            match (r.psk, r.sae, r.eap, r.owe) {
                (true, true, _, _) => Security::PskSae,
                (false, true, _, _) => Security::Sae,
                (true, false, _, _) => Security::Psk,
                (_, _, true, _) => Security::Enterprise,
                (_, _, _, true) => Security::Owe,
                _ => Security::Other,
            }
        } else if let Some(w) = &self.wpa {
            if w.psk {
                Security::Wpa1
            } else if w.eap {
                Security::Enterprise
            } else {
                Security::Other
            }
        } else if self.privacy {
            Security::Wep
        } else {
            Security::Open
        };
        let raw = self.ssid.unwrap_or_default();
        let hidden = raw.iter().all(|b| *b == 0);
        let ssid = if hidden {
            None
        } else {
            String::from_utf8(raw).ok().filter(|s| s.len() <= 32 && !s.chars().any(char::is_control))
        };
        Some(Bss {
            radio: radio.to_string(),
            bssid: self.bssid,
            ssid,
            hidden,
            freq: self.freq,
            signal: self.signal,
            security,
        })
    }
}

/// 平台脚本 `scan` 的输出 → 听到的 AP（同一个 AP 在几个射频上都听到时各算一条）
pub fn parse_scan(text: &str) -> Vec<Bss> {
    let mut out = Vec::new();
    let mut radio = String::new();
    let mut cur: Option<Raw> = None;
    let mut section = Section::None;
    let flush = |cur: &mut Option<Raw>, radio: &str, out: &mut Vec<Bss>| {
        if let Some(b) = cur.take().and_then(|r| r.finish(radio)) {
            out.push(b);
        }
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("radio ") {
            flush(&mut cur, &radio, &mut out);
            radio = rest.split_whitespace().next().unwrap_or("").to_string();
            continue;
        }
        if let Some(rest) = line.strip_prefix("BSS ") {
            flush(&mut cur, &radio, &mut out);
            let mac: String = rest.chars().take(17).collect::<String>().to_lowercase();
            let ok =
                mac.len() == 17 && mac.split(':').all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
            cur = ok.then(|| Raw { bssid: mac, ..Default::default() });
            section = Section::None;
            continue;
        }
        let Some(r) = cur.as_mut() else { continue };
        // 第一层的字段缩进一个 tab；RSN、WPA 的子项缩进两个 tab，第一项和 "RSN:" 在同一行
        let sub = line.starts_with("\t\t");
        let t = line.trim_start();
        if !sub {
            section = Section::None;
            let mut rest = None;
            if let Some(x) = t.strip_prefix("RSN:") {
                section = Section::Rsn;
                r.rsn.get_or_insert_with(Suites::default);
                rest = Some(x.trim_start());
            } else if let Some(x) = t.strip_prefix("WPA:") {
                section = Section::Wpa;
                r.wpa.get_or_insert_with(Suites::default);
                rest = Some(x.trim_start());
            } else if let Some(v) = t.strip_prefix("freq: ") {
                r.freq = v.trim().parse::<f64>().map(|f| f.round() as u32).unwrap_or(0);
            } else if let Some(v) = t.strip_prefix("signal: ") {
                r.signal =
                    v.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()).map_or(-100, |f| f.round() as i32);
            } else if let Some(v) = t.strip_prefix("capability: ") {
                r.privacy = v.split_whitespace().any(|w| w == "Privacy");
            } else if let Some(v) = t.strip_prefix("SSID: ").or_else(|| (t == "SSID:").then_some("")) {
                if r.ssid.is_none() {
                    r.ssid = Some(unescape_ssid(v));
                }
            }
            let Some(rest) = rest else { continue };
            if rest.is_empty() {
                continue;
            }
            // 和 "RSN:" 同一行的第一项，按子项处理
            sub_item(r, section, rest);
            continue;
        }
        sub_item(r, section, t);
    }
    flush(&mut cur, &radio, &mut out);
    out
}

fn sub_item(r: &mut Raw, section: Section, t: &str) {
    let Some(list) = t.strip_prefix("* Authentication suites:") else { return };
    let s = match section {
        Section::Rsn => r.rsn.as_mut(),
        Section::Wpa => r.wpa.as_mut(),
        Section::None => None,
    };
    if let Some(s) = s {
        s.add(list);
    }
}

/// 给界面看的扫描结果：按（名称, 加密方式）合并，信号取最好的，按信号从强到弱。隐藏网络和名称用不了的不列
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanNet {
    pub ssid: String,
    pub security: Security,
    pub supported: bool,
    /// dBm
    pub signal: i32,
    /// 听到它的频段（2g、5g、6g）
    pub bands: Vec<&'static str>,
}

pub fn networks(bss: &[Bss]) -> Vec<ScanNet> {
    let mut out: Vec<ScanNet> = Vec::new();
    for b in bss {
        let Some(ssid) = &b.ssid else { continue };
        let band = band_of(b.freq);
        match out.iter_mut().find(|n| &n.ssid == ssid && n.security == b.security) {
            Some(n) => {
                n.signal = n.signal.max(b.signal);
                if let Some(band) = band.filter(|x| !n.bands.contains(x)) {
                    n.bands.push(band);
                    n.bands.sort();
                }
            }
            None => out.push(ScanNet {
                ssid: ssid.clone(),
                security: b.security,
                supported: b.security.supported(),
                signal: b.signal,
                bands: band.into_iter().collect(),
            }),
        }
    }
    out.sort_by(|a, b| b.signal.cmp(&a.signal).then_with(|| a.ssid.cmp(&b.ssid)));
    out
}

/// 能做上联的射频
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Radio {
    /// UCI 的射频名（radio0）
    pub name: String,
    /// 配置的频段（2g、5g、6g）
    pub band: String,
    pub phy: String,
}

pub fn parse_radios(text: &str) -> Vec<Radio> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            match w.as_slice() {
                ["radio", name, band, phy] => {
                    Some(Radio { name: name.to_string(), band: band.to_string(), phy: phy.to_string() })
                }
                _ => None,
            }
        })
        .collect()
}

/// 客户端接口的现状（平台脚本 `status`）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StaStatus {
    /// wpa_supplicant 的 wpa_state（COMPLETED 是连上了）；接口不在时是 absent
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freq: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    /// 同一射频上有 AP 接口没在发信标（§6.8 的"改自己的 WiFi 时"）
    #[serde(skip)]
    pub ap_down: bool,
    /// wpa_supplicant 暂时停用了这个网络（LIST_NETWORKS 的 TEMP-DISABLED）：认证失败了几次，多半是密码不对
    #[serde(skip)]
    pub disabled: bool,
}

impl StaStatus {
    pub fn connected(&self) -> bool {
        self.state == "COMPLETED"
    }

    /// 正在认证、关联、握手：AP 在范围内，一般一两秒以内就连上（密码不对时 wpa_supplicant 会停用这个网络）
    fn joining(&self) -> bool {
        !self.disabled
            && matches!(
                self.state.as_str(),
                "AUTHENTICATING" | "ASSOCIATING" | "ASSOCIATED" | "4WAY_HANDSHAKE" | "GROUP_HANDSHAKE"
            )
    }
}

pub fn parse_status(text: &str) -> StaStatus {
    let mut st = StaStatus { state: "absent".into(), ..Default::default() };
    for l in text.lines() {
        let Some((k, v)) = l.split_once('=') else { continue };
        let v = v.trim();
        match k.trim() {
            "state" if !v.is_empty() => st.state = v.to_string(),
            "freq" => st.freq = v.parse().ok().filter(|f| *f > 0),
            "signal" => st.signal = v.parse().ok(),
            "ap_down" => st.ap_down = v == "1",
            "disabled" => st.disabled = v == "1",
            _ => {}
        }
    }
    st
}

/// 挑中的网络：记住的网络里的哪一个、用哪个射频
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    pub ssid: String,
    pub radio: String,
    pub signal: i32,
}

/// 记住的网络和听到的 AP 对得上：名称一样（隐藏网络：听到的是隐藏的 AP）、这一版连得上、有没有密码和加密方式一致
fn matches(n: &WifiNetwork, b: &Bss) -> bool {
    let name_ok = if n.hidden { b.hidden } else { b.ssid.as_deref() == Some(n.ssid.as_str()) };
    name_ok && b.security.supported() && b.security.needs_key() == n.key.is_some()
}

/// 在记住的网络里挑此刻在范围内、信号最好的一个（D113）：客户端接口放在配置的频段和这个 AP 所在频段相同的射频上，
/// 几个射频都合适时用听到它最强的那个；没有合适射频的不算。`skip(名称)` 为真的不挑（最近连不上、暂时不再试的）。
/// 名称看得见的网络优先于隐藏网络：隐藏网络只能按"附近有一个加密方式对得上的隐藏 AP"去试
pub fn choose(remembered: &[WifiNetwork], bss: &[Bss], radios: &[Radio], skip: &dyn Fn(&str) -> bool) -> Option<Pick> {
    let mut best: Option<(bool, i32, Pick)> = None;
    for n in remembered.iter().filter(|n| !skip(&n.ssid)) {
        for b in bss.iter().filter(|b| matches(n, b)) {
            let Some(band) = band_of(b.freq) else { continue };
            // 听到它的射频配置的就是这个频段时用它；否则用配置了这个频段的第一个射频
            let radio = radios
                .iter()
                .find(|r| r.name == b.radio && r.band == band)
                .or_else(|| radios.iter().find(|r| r.band == band));
            let Some(radio) = radio else { continue };
            let key = (!n.hidden, b.signal);
            if best.as_ref().is_none_or(|(h, s, _)| key > (*h, *s)) {
                best = Some((key.0, key.1, Pick { ssid: n.ssid.clone(), radio: radio.name.clone(), signal: b.signal }));
            }
        }
    }
    best.map(|(_, _, p)| p)
}

/// 用户要连的网络挑不出来（choose 返回 None）时的原因码，界面据此说明：附近没有这个名称（wifi_not_found）；
/// 有，但这一版连不上它的加密方式（wifi_security_unsupported）；要密码却没给（wifi_key_required）；
/// 是开放网络却给了密码（wifi_key_not_needed）；它所在的频段没有配置成这个频段的射频（wifi_band_unsupported）
pub fn explain(n: &WifiNetwork, bss: &[Bss], radios: &[Radio]) -> &'static str {
    let named: Vec<&Bss> =
        bss.iter().filter(|b| if n.hidden { b.hidden } else { b.ssid.as_deref() == Some(n.ssid.as_str()) }).collect();
    if named.is_empty() {
        return "wifi_not_found";
    }
    let usable: Vec<&&Bss> = named.iter().filter(|b| b.security.supported()).collect();
    if usable.is_empty() {
        return "wifi_security_unsupported";
    }
    let keyed: Vec<&&&Bss> = usable.iter().filter(|b| b.security.needs_key() == n.key.is_some()).collect();
    if keyed.is_empty() {
        return if n.key.is_none() { "wifi_key_required" } else { "wifi_key_not_needed" };
    }
    if !keyed.iter().any(|b| band_of(b.freq).is_some_and(|band| radios.iter().any(|r| r.band == band))) {
        return "wifi_band_unsupported";
    }
    "wifi_not_found"
}

/// 口令模式下某个网络用的 MAC（§6.8）：开机时随机生成、只在内存里的密钥对网络名称做 HMAC-SHA256，取前 6 个字节，
/// 设成本地管理的单播地址。同一次开机里同一个网络总是同一个 MAC（断线重连、换网络再换回来都不变），不同网络不同；
/// 重启以后全都换掉，存储里什么都不留
pub fn boot_mac(key: &[u8], ssid: &str) -> String {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&k, format!("mask wlup mac\0{ssid}").as_bytes());
    let mut b = [0u8; 6];
    b.copy_from_slice(&tag.as_ref()[..6]);
    b[0] = (b[0] & 0xfc) | 0x02;
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// 交给 netcfg 的 WiFi 上联几行（firmware/files/usr/libexec/mask/netcfg 的说明）。名称、密码到行尾为止，
/// 前后的空格也算；check 保证它们没有换行和别的控制字符
pub fn netcfg_lines(dev: &str, radio: &str, n: &WifiNetwork, mac: &str) -> String {
    let mut out = format!("uplink {dev} wifi {radio}\nwifi-ssid {}\n", n.ssid);
    if let Some(k) = &n.key {
        out += &format!("wifi-key {k}\n");
    }
    if n.hidden {
        out += "wifi-hidden 1\n";
    }
    out += &format!("wifi-mac {mac}\n");
    out
}

// ---------------- 运行时：监视线程和界面的请求 ----------------

/// 监视线程看一次客户端接口的间隔
const POLL: Duration = Duration::from_secs(5);
/// 要连的网络这么久还没连上（没关联上，或者关联上了没有地址）就换一个
const DOWN_SWITCH_AFTER: Duration = Duration::from_secs(30);
/// 记住的网络都不在范围内时多久扫一次
const RESCAN: Duration = Duration::from_secs(60);
/// 连不上的网络暂时不再挑：第一次 2 分钟，之后每次翻倍，最多 30 分钟；连上一次就清掉
const BACKOFF_FIRST: Duration = Duration::from_secs(120);
const BACKOFF_MAX: Duration = Duration::from_secs(1800);
/// 同一射频上自己的 WiFi 连续这么多次没在发信标，就让客户端接口重新关联一次（§6.8）
const AP_DOWN_POLLS: u32 = 2;
/// 界面点"连接"时，这么久以内的扫描结果直接拿来挑射频
const SCAN_FRESH: Duration = Duration::from_secs(60);
/// 换网络以后至少过这么久，wpa_supplicant 停用了网络（TEMP-DISABLED）才算认证失败：刚换的那一两秒它可能还是上一份配置
const AUTH_FAIL_AFTER: Duration = Duration::from_secs(6);
/// 扫描回来时客户端接口正在握手：最多等这么久，看它连不连得上（发现 87）
const JOIN_SETTLE: Duration = Duration::from_secs(3);

/// 界面"连接"的结果里只从这里出来的原因码（explain、Diag 给的，Outcome::error）：界面按 code.<码> 翻译，
/// privweb 的翻译测试按这张表查
pub const WLUP_ERRORS: &[&str] = &[
    "wifi_not_found",
    "wifi_security_unsupported",
    "wifi_key_required",
    "wifi_key_not_needed",
    "wifi_band_unsupported",
    "wifi_auth_failed",
    "wifi_no_address",
    "wifi_no_connect",
];

/// 界面上最近一次"连接"的结果
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Outcome {
    pub ssid: String,
    /// None：连上了。否则是原因码（wifi_auth_failed、wifi_no_address、wifi_not_found、uplink_down……）
    pub error: Option<String>,
}

/// WiFi 上联的运行时状态（Daemon::wl，只在内存里）
pub struct State {
    /// 口令模式下按名称算 MAC 的密钥（boot_mac）：privd 每次启动随机生成
    key: [u8; 32],
    /// 客户端接口此刻要连的网络。交给 netcfg 的文本只给它（Daemon::uplink_text_for），不在记住的网络里的不算
    pub(super) active: Option<Pick>,
    /// 配置事务换了 active 时原来的那个：回滚时换回去
    pub(super) txn_prev: Option<Option<Pick>>,
    /// 能做上联的射频：问到过就记着（射频是固定的）。Some(空)：不提供 WiFi 上联
    radios: Option<Vec<Radio>>,
    scan: Vec<Bss>,
    scanned: Option<Instant>,
    sta: Option<StaStatus>,
    /// 要连的网络从什么时候起没连上
    down_since: Option<Instant>,
    ap_down: u32,
    /// 连不上的网络（名称）：到什么时候之前不挑、上一次退避了多久
    backoff: BTreeMap<String, (Instant, Duration)>,
    /// 没有要连的网络时，下一次扫描的时间
    next_scan: Option<Instant>,
    /// 界面点了"连接"、还在连的网络
    connecting: Option<String>,
    last: Option<Outcome>,
}

/// 监视线程这一轮要做的事
#[derive(Debug, PartialEq)]
enum Action {
    Nothing,
    Reassoc,
    Rescan,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    pub fn new() -> State {
        let mut key = [0u8; 32];
        crate::rand_bytes(&mut key);
        State {
            key,
            active: None,
            txn_prev: None,
            radios: None,
            scan: Vec::new(),
            scanned: None,
            sta: None,
            down_since: None,
            ap_down: 0,
            backoff: BTreeMap::new(),
            next_scan: None,
            connecting: None,
            last: None,
        }
    }

    /// 这个网络这一次开机用的 MAC：设备绑定模式下配置里记着的，否则按名称现算（boot_mac）
    pub fn mac_for(&self, n: &WifiNetwork) -> String {
        n.mac.clone().unwrap_or_else(|| boot_mac(&self.key, &n.ssid))
    }

    /// 上联 MAC 重新生成（D130，口令模式）：换一把新的密钥，所有网络这一次开机的 MAC 都换了。返回原来的（换回去时用）
    pub(super) fn renew_key(&mut self) -> [u8; 32] {
        let mut key = [0u8; 32];
        crate::rand_bytes(&mut key);
        std::mem::replace(&mut self.key, key)
    }

    pub(super) fn set_key(&mut self, key: [u8; 32]) {
        self.key = key;
    }

    fn backed_off(&self, ssid: &str, now: Instant) -> bool {
        self.backoff.get(ssid).is_some_and(|(until, _)| now < *until)
    }

    fn fail(&mut self, ssid: &str, now: Instant) {
        let d = self.backoff.get(ssid).map(|(_, d)| (*d * 2).min(BACKOFF_MAX)).unwrap_or(BACKOFF_FIRST);
        self.backoff.insert(ssid.to_string(), (now + d, d));
    }

    /// 连上了（界面的"连接"成功）：这个网络不再退避，重新计时
    fn connected(&mut self, ssid: &str) {
        self.backoff.remove(ssid);
        self.down_since = None;
    }

    /// 扫描回来、照结果换网络之前：要连的网络这期间又连上了就留着它（发现 87）。`routed` 是 uplink 表里已经有经
    /// 客户端接口的默认路由。关联上了、还没拿到地址（真机上 DHCP 在关联以后还要一两秒）时也留着，重新计时：到时还没有
    /// 地址，监视线程照常再换。留着时返回要记的日志
    fn keep_after_scan(&mut self, st: StaStatus, routed: bool, now: Instant) -> Option<&'static str> {
        let ssid = self.active.as_ref()?.ssid.clone();
        if !st.connected() {
            return None;
        }
        self.sta = Some(st);
        if routed {
            self.connected(&ssid);
            Some("扫描期间 WiFi 上联连上了，不换网络")
        } else {
            self.down_since = Some(now);
            Some("扫描期间 WiFi 上联重新关联上了，等它拿到地址，不换网络")
        }
    }

    /// 监视线程的一轮：`up` 是关联上了、而且 uplink 表里有经客户端接口的默认路由
    fn decide(&mut self, st: StaStatus, up: bool, now: Instant) -> Action {
        let ap_down = st.ap_down;
        self.sta = Some(st);
        if up {
            self.down_since = None;
            if let Some(p) = &self.active {
                let ssid = p.ssid.clone();
                self.backoff.remove(&ssid);
            }
            if !ap_down {
                self.ap_down = 0;
                return Action::Nothing;
            }
            self.ap_down += 1;
            if self.ap_down < AP_DOWN_POLLS {
                return Action::Nothing;
            }
            self.ap_down = 0;
            return Action::Reassoc;
        }
        self.ap_down = 0;
        match self.active.clone() {
            Some(p) => {
                let since = *self.down_since.get_or_insert(now);
                if now.duration_since(since) < DOWN_SWITCH_AFTER {
                    return Action::Nothing;
                }
                self.fail(&p.ssid, now);
                Action::Rescan
            }
            None if self.next_scan.is_some_and(|t| now < t) => Action::Nothing,
            None => Action::Rescan,
        }
    }

    /// 不用 WiFi 上联了（换回网线）：运行时的连接状态清掉，记着的退避、扫描结果、射频留着
    pub(super) fn idle(&mut self) {
        self.active = None;
        self.down_since = None;
        self.ap_down = 0;
        self.next_scan = None;
        self.sta = None;
    }

    /// 锁定、紧急清除：带着网络名称的都清掉（密钥留着：同一次开机里同一个网络的 MAC 不变）
    pub(super) fn forget_all(&mut self) {
        self.idle();
        self.txn_prev = None;
        self.backoff.clear();
        self.scan.clear();
        self.scanned = None;
        self.last = None;
    }
}

/// 等上联口拿到地址时客户端接口的样子：等不到时据此给原因
#[derive(Default)]
pub(super) struct Diag {
    associated: bool,
    handshake: bool,
    disabled: bool,
}

impl Diag {
    /// 看一次（`waited`：从开始等算起）。返回 true：已经没指望了（wpa_supplicant 停用了网络，认证失败）
    pub(super) fn see(&mut self, st: &StaStatus, waited: Duration) -> bool {
        self.associated |= st.connected();
        self.handshake |= st.state == "4WAY_HANDSHAKE";
        if st.disabled && !st.connected() && waited >= AUTH_FAIL_AFTER {
            self.disabled = true;
        }
        self.disabled
    }

    /// 关联上过、没拿到地址：wifi_no_address；认证失败（停用了网络，或者到过四次握手却没连上）：wifi_auth_failed；
    /// 一直没关联上：wifi_no_connect
    pub(super) fn code(&self) -> &'static str {
        if self.disabled || (self.handshake && !self.associated) {
            "wifi_auth_failed"
        } else if self.associated {
            "wifi_no_address"
        } else {
            "wifi_no_connect"
        }
    }
}

/// 界面上的 WiFi 上联（视图的 wlup）
#[derive(Debug, Clone, Serialize)]
pub struct WlupView {
    /// 这台设备能做 WiFi 上联（两个以上射频，§6.8）
    pub available: bool,
    /// 现在用 WiFi 上联（配置里，或者首次配置之前在向导里连的）
    pub in_use: bool,
    /// 记住的网络（没有密码、MAC）
    pub networks: Vec<NetView>,
    /// 客户端接口此刻要连的网络、它所在的频段
    pub current: Option<String>,
    pub band: Option<String>,
    /// 连上了（关联上、有地址）
    pub connected: bool,
    /// dBm
    pub signal: Option<i32>,
    /// 界面点了"连接"、还在连的网络
    pub connecting: Option<String>,
    pub last: Option<Outcome>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetView {
    pub ssid: String,
    pub hidden: bool,
    pub open: bool,
}

/// 现在用不用 WiFi 上联
enum Use {
    /// 事务、紧急状态：监视线程这一轮什么都不做
    Busy,
    Off,
    On(Vec<WifiNetwork>),
}

impl Daemon {
    pub(super) fn wl(&self) -> MutexGuard<'_, State> {
        self.wl.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wlup_hook(&self, args: &[&str]) -> Result<String, String> {
        let hook = self.cfg.wlup_hook.as_ref().ok_or("没有 WiFi 上联的平台脚本")?;
        sys::run(&hook.to_string_lossy(), args)
    }

    /// 能做上联的射频。少于两个射频时是空的：不提供 WiFi 上联（§6.8）
    pub(super) fn wlup_radios(&self) -> Vec<Radio> {
        if self.cfg.wifi_uplink_dev.is_none() || self.cfg.wlup_hook.is_none() {
            return Vec::new();
        }
        if let Some(r) = self.wl().radios.clone() {
            return r;
        }
        match self.wlup_hook(&["radios"]) {
            Ok(out) => {
                let r = parse_radios(&out);
                self.wl().radios = Some(r.clone());
                r
            }
            Err(e) => {
                log(format!("读不到能做 WiFi 上联的射频：{e}"));
                Vec::new()
            }
        }
    }

    /// 客户端接口此刻的样子；平台脚本出错当作接口不在
    pub(super) fn wlup_status(&self) -> StaStatus {
        self.wlup_hook(&["status"]).map(|out| parse_status(&out)).unwrap_or_else(|_| parse_status(""))
    }

    /// 扫描所有射频（一次只有一个在扫），结果记下
    fn wlup_scan_now(&self) -> Result<Vec<Bss>, String> {
        let _one = self.wlup_scan.lock().unwrap_or_else(|e| e.into_inner());
        let bss = parse_scan(&self.wlup_hook(&["scan"])?);
        let mut w = self.wl();
        w.scan = bss.clone();
        w.scanned = Some(Instant::now());
        Ok(bss)
    }

    /// 界面的"扫描"：附近的网络，按信号从强到弱（隐藏的、名称用不了的不列）
    pub fn wlup_scan(&self) -> Result<Vec<ScanNet>, TxnError> {
        self.require_unlocked()?;
        if self.wlup_radios().is_empty() {
            return Err(TxnError::new("wifi_uplink_unavailable"));
        }
        if self.lock().emergency {
            return Err(TxnError::new("emergency"));
        }
        if self.wl().connecting.is_some() {
            return Err(TxnError::new("busy"));
        }
        self.wlup_scan_now().map(|b| networks(&b)).map_err(|e| {
            log(format!("WiFi 扫描失败：{e}"));
            TxnError::new("wifi_scan_failed")
        })
    }

    /// 界面点"连接"时挑射频：扫描结果不新鲜就重扫一次。挑不出来时给原因（explain）
    fn wlup_pick_one(&self, n: &WifiNetwork) -> Result<Pick, TxnError> {
        let radios = self.wlup_radios();
        if radios.is_empty() {
            return Err(TxnError::new("wifi_uplink_unavailable"));
        }
        let one = std::slice::from_ref(n);
        let fresh = {
            let w = self.wl();
            w.scanned.is_some_and(|t| t.elapsed() < SCAN_FRESH).then(|| w.scan.clone())
        };
        if let Some(p) = fresh.and_then(|bss| choose(one, &bss, &radios, &|_| false)) {
            return Ok(p);
        }
        let bss = self.wlup_scan_now().map_err(|e| {
            log(format!("WiFi 扫描失败：{e}"));
            TxnError::new("wifi_scan_failed")
        })?;
        choose(one, &bss, &radios, &|_| false).ok_or_else(|| TxnError::new(explain(n, &bss, &radios)))
    }

    /// 界面的"连接"：先回复，在后台连。同一射频上自己的 WiFi 要跟着上游网络换信道，经它打开管理界面的人会断开几秒，
    /// 等不到回复；界面看视图里的 connecting、last。已经记住的网络按这次给的密码更新
    pub fn wlup_connect(self: &Arc<Self>, ssid: &str, key: Option<&str>, hidden: bool) -> Result<(), TxnError> {
        self.require_unlocked()?;
        let n = WifiNetwork {
            ssid: ssid.to_string(),
            key: key.filter(|k| !k.is_empty()).map(String::from),
            hidden,
            mac: None,
        };
        let mut issues = Vec::new();
        crate::check::check_wifi_networks(std::slice::from_ref(&n), &mut issues);
        if crate::check::has_errors(&issues) {
            return Err(TxnError { code: "invalid_model".into(), issues, ..Default::default() });
        }
        if self.wlup_radios().is_empty() {
            return Err(TxnError::new("wifi_uplink_unavailable"));
        }
        {
            let g = self.lock();
            if g.emergency {
                return Err(TxnError::new("emergency"));
            }
            if g.txn || g.boot.is_some() {
                return Err(TxnError::new("busy"));
            }
        }
        {
            let mut w = self.wl();
            if w.connecting.is_some() {
                return Err(TxnError::new("busy"));
            }
            w.connecting = Some(n.ssid.clone());
            w.last = None;
        }
        let me = self.clone();
        let spawned = std::thread::Builder::new().name("wlup-connect".into()).spawn(move || {
            let ssid = n.ssid.clone();
            let res = me.wlup_connect_run(n);
            match &res {
                Ok(()) => log("WiFi 上联连上了"),
                Err(e) => log(format!("WiFi 上联没连上：{}", e.code)),
            }
            let mut w = me.wl();
            w.connecting = None;
            if res.is_ok() {
                w.connected(&ssid);
            }
            w.last = Some(Outcome { ssid, error: res.err().map(|e| e.code) });
        });
        if let Err(e) = spawned {
            self.wl().connecting = None;
            return Err(TxnError::new(format!("spawn_failed: {e}")));
        }
        Ok(())
    }

    fn wlup_connect_run(&self, mut n: WifiNetwork) -> Result<(), TxnError> {
        let dev = self.cfg.wifi_uplink_dev.clone().ok_or_else(|| TxnError::new("wifi_uplink_unavailable"))?;
        let model = self.model();
        // 没给密码：记住的网络用记住的密码（界面上点记住的网络直接连）
        if n.key.is_none() {
            let known = match &model {
                Some(m) => m.wifi_networks.iter().find(|x| x.ssid == n.ssid).cloned(),
                None => self.lock().pending_wifi.iter().find(|x| x.ssid == n.ssid).cloned(),
            };
            if let Some(k) = known {
                n.key = k.key;
                n.hidden |= k.hidden;
            }
        }
        let pick = self.wlup_pick_one(&n)?;
        let Some(old) = model else { return self.wlup_connect_pending(n, pick) };
        let mut m = old.clone();
        match m.wifi_networks.iter_mut().find(|x| x.ssid == n.ssid) {
            Some(x) => {
                x.key = n.key;
                x.hidden = n.hidden;
            }
            None => m.wifi_networks.push(n),
        }
        m.uplinks = vec![dev];
        // 上联口拿到地址以后健康检查不通也留下：机场、酒店要先在网页上登录（U2），这时是断网保护中，登录以后引擎的重试就通了
        let opts = TxnOpts { wifi: Some(Some(pick)), keep: true, no_wait: false };
        self.apply_txn_opts(m, Expect::Unchanged(Box::new(old)), opts)
    }

    /// 还没有配置时（首次启动向导）连 WiFi：和网线上联的方式一样先记在内存里、立刻生效，第一份配置建好时并进去
    fn wlup_connect_pending(&self, n: WifiNetwork, pick: Pick) -> Result<(), TxnError> {
        let (old, vault_epoch) = self.begin_txn()?;
        if old.is_some() {
            self.end_txn(true, "");
            return Err(TxnError::new("busy"));
        }
        let res = self.wlup_set_pending(n, pick, vault_epoch);
        self.end_txn(res.is_ok(), "");
        res
    }

    fn wlup_set_pending(&self, n: WifiNetwork, pick: Pick, vault_epoch: u64) -> Result<(), TxnError> {
        let dev = self.cfg.wifi_uplink_dev.clone().ok_or_else(|| TxnError::new("wifi_uplink_unavailable"))?;
        let aborted = |g: &super::Inner| {
            (g.emergency || g.vault_epoch != vault_epoch)
                .then(|| TxnError::new(if g.emergency { "emergency" } else { "aborted" }))
        };
        let before = self.lock().pending_wifi.clone();
        let mut after = before.clone();
        match after.iter_mut().find(|x| x.ssid == n.ssid) {
            Some(x) => *x = n,
            None => after.push(n),
        }
        if after.len() > crate::check::WIFI_MAX_NETWORKS {
            return Err(TxnError::new("wifi_too_many"));
        }
        let prev = {
            let _n = self.netcfg_lock();
            let pending = {
                let mut g = self.lock();
                if let Some(e) = aborted(&g) {
                    return Err(e);
                }
                g.pending_wifi = after.clone();
                g.pending_uplink.clone()
            };
            let prev = self.wl().active.replace(pick);
            self.net_hook(&self.pending_input(&pending, &after));
            prev
        };
        let Err(code) = self.wait_uplink_on(&[dev], UPLINK_TIMEOUT) else { return Ok(()) };
        if let Some(e) = self.txn_aborted(vault_epoch) {
            return Err(e);
        }
        log("WiFi 上联没有拿到地址，恢复原来的上联");
        let pending = {
            let _n = self.netcfg_lock();
            let pending = {
                let mut g = self.lock();
                if let Some(e) = aborted(&g) {
                    return Err(e);
                }
                g.pending_wifi = before.clone();
                g.pending_uplink.clone()
            };
            self.wl().active = prev;
            self.net_hook(&self.pending_input(&pending, &before));
            pending
        };
        let devs = self.pending_uplinks(&before);
        let _ = self.wait_uplink_on(&super::l3_uplinks(&devs, &pending), UPLINK_TIMEOUT);
        Err(TxnError { code, rolled_back: true, ..Default::default() })
    }

    /// 界面的"忘记这个网络"。正在连的那个：断开，监视线程过几秒在别的记住的网络里挑一个；忘的是最后一个、又正用着
    /// WiFi 上联：换回网线上联。这两种都不等上联口拿到地址、健康检查不通也不回滚（忘记就是忘记）
    pub fn wlup_forget(&self, ssid: &str) -> Result<(), TxnError> {
        self.require_unlocked()?;
        let Some(old) = self.model() else { return self.wlup_forget_pending(ssid) };
        if !old.wifi_networks.iter().any(|n| n.ssid == ssid) {
            return Err(TxnError::new("not_found"));
        }
        let mut m = old.clone();
        m.wifi_networks.retain(|n| n.ssid != ssid);
        let in_use = self.cfg.wifi_uplink_dev.as_ref().is_some_and(|w| m.uplinks.contains(w));
        if in_use && m.wifi_networks.is_empty() {
            m.uplinks = self.cfg.platform_uplinks.clone();
        }
        let active = self.wl().active.as_ref().is_some_and(|p| p.ssid == ssid);
        let opts = if in_use && (active || m.wifi_networks.is_empty()) {
            TxnOpts { wifi: Some(None), keep: true, no_wait: true }
        } else {
            TxnOpts::default()
        };
        self.apply_txn_opts(m, Expect::Unchanged(Box::new(old)), opts)
    }

    fn wlup_forget_pending(&self, ssid: &str) -> Result<(), TxnError> {
        let (old, vault_epoch) = self.begin_txn()?;
        if old.is_some() {
            self.end_txn(true, "");
            return Err(TxnError::new("busy"));
        }
        let res = (|| {
            let _n = self.netcfg_lock();
            let (pending, wifi) = {
                let mut g = self.lock();
                if g.emergency || g.vault_epoch != vault_epoch {
                    return Err(TxnError::new(if g.emergency { "emergency" } else { "aborted" }));
                }
                if !g.pending_wifi.iter().any(|n| n.ssid == ssid) {
                    return Err(TxnError::new("not_found"));
                }
                g.pending_wifi.retain(|n| n.ssid != ssid);
                (g.pending_uplink.clone(), g.pending_wifi.clone())
            };
            {
                let mut w = self.wl();
                if wifi.is_empty() {
                    w.idle();
                } else if w.active.as_ref().is_some_and(|p| p.ssid == ssid) {
                    w.active = None;
                    w.down_since = None;
                }
            }
            self.net_hook(&self.pending_input(&pending, &wifi));
            Ok(())
        })();
        self.end_txn(res.is_ok(), "");
        res
    }

    /// 载入用 WiFi 上联的配置时（开机、解锁）：交给 netcfg 之前先扫一次、挑好要连的网络，省得等监视线程的下一轮
    ///
    /// 扫描要几秒：`still` 说不用了（期间锁定、清除过，发现 92）就什么都不记
    pub(super) fn wlup_prepare(&self, m: &Model, still: &dyn Fn() -> bool) {
        let Some(dev) = self.cfg.wifi_uplink_dev.as_deref() else { return };
        if !m.uplinks.iter().any(|u| u == dev) {
            return;
        }
        let radios = self.wlup_radios();
        if radios.is_empty() {
            return;
        }
        let bss = match self.wlup_scan_now() {
            Ok(b) => b,
            Err(e) => return log(format!("WiFi 扫描失败：{e}")),
        };
        let pick = choose(&m.wifi_networks, &bss, &radios, &|_| false);
        let _n = self.netcfg_lock();
        if !still() {
            return;
        }
        let mut w = self.wl();
        if pick.is_none() {
            log("记住的网络都不在范围内，WiFi 上联稍后再扫描");
            w.next_scan = Some(Instant::now() + RESCAN);
        }
        w.active = pick;
        w.down_since = None;
    }

    /// WiFi 上联的监视线程（§6.8）。每 POLL 看一次客户端接口：连着就不动（同一射频上自己的 WiFi 停着时让它重新关联）；
    /// 要连的网络 DOWN_SWITCH_AFTER 还没连上，记一次失败（退避），扫描，在记住的网络里挑一个在范围内、信号最好、
    /// 没在退避的换上去；一个都没有就撤掉客户端接口，每 RESCAN 扫一次。事务进行中、紧急状态下不动
    pub(super) fn wlup_watch(self: Arc<Self>) {
        if self.cfg.wifi_uplink_dev.is_none() || self.cfg.wlup_hook.is_none() || self.cfg.net_hook.is_none() {
            return;
        }
        loop {
            std::thread::sleep(POLL);
            self.wlup_tick();
        }
    }

    fn wlup_use(&self) -> Use {
        let Some(dev) = self.cfg.wifi_uplink_dev.as_deref() else { return Use::Off };
        let g = self.lock();
        if g.txn || g.emergency {
            return Use::Busy;
        }
        let nets = match &g.model {
            Some(m) if m.uplinks.iter().any(|u| u == dev) => m.wifi_networks.clone(),
            Some(_) => Vec::new(),
            None => g.pending_wifi.clone(),
        };
        if nets.is_empty() {
            Use::Off
        } else {
            Use::On(nets)
        }
    }

    fn wlup_tick(&self) {
        let nets = match self.wlup_use() {
            Use::Busy => return,
            Use::Off => return self.wl().idle(),
            Use::On(n) => n,
        };
        if self.wl().connecting.is_some() {
            return;
        }
        let st = self.wlup_status();
        let dev = self.cfg.wifi_uplink_dev.clone().unwrap_or_default();
        let up = st.connected() && Self::uplink_route_devs().contains(&dev);
        let action = self.wl().decide(st, up, Instant::now());
        match action {
            Action::Nothing => {}
            Action::Reassoc => {
                log("同一射频上自己的 WiFi 没在发信标，让 WiFi 上联重新关联一次");
                if let Err(e) = self.wlup_hook(&["reassoc"]) {
                    log(format!("WiFi 上联重新关联失败：{e}"));
                }
            }
            Action::Rescan => self.wlup_rescan(&nets),
        }
    }

    fn wlup_rescan(&self, nets: &[WifiNetwork]) {
        let radios = self.wlup_radios();
        let bss = match self.wlup_scan_now() {
            Ok(b) => b,
            Err(e) => {
                log(format!("WiFi 扫描失败：{e}"));
                self.wl().next_scan = Some(Instant::now() + RESCAN);
                return;
            }
        };
        let now = Instant::now();
        let pick = {
            let w = self.wl();
            choose(nets, &bss, &radios, &|s| w.backed_off(s, now))
        };
        // 拼文本、交给平台脚本的这段时间里没有事务开始（netcfg 锁）；扫描期间配置变了（换了网络、换回网线）就不动
        let _n = self.netcfg_lock();
        let model = match self.wlup_use() {
            Use::On(cur) if cur == nets => self.model(),
            _ => return,
        };
        // 扫描要几秒，这期间客户端接口可能自己连上了（上游的 AP 回来了）。扫描可能是在 AP 回来以前做的，结果里没有它：
        // 这时照扫描的结果换掉或者断开，就把刚连上的上联断了，还记着一次失败，几分钟里不再挑它（docs/sim-findings.md 发现 87）。
        // 连着就留着它。CI 第 14 轮：AP 回来、客户端接口关联上了，DHCP 还没拿到地址时照旧被断开，所以只要关联上就留着；
        // 正在握手的等它最多 JOIN_SETTLE
        if self.wl().active.is_some() {
            let mut st = self.wlup_status();
            let until = Instant::now() + JOIN_SETTLE;
            while st.joining() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(500));
                st = self.wlup_status();
            }
            let dev = self.cfg.wifi_uplink_dev.clone().unwrap_or_default();
            let routed = st.connected() && Self::uplink_route_devs().contains(&dev);
            if let Some(msg) = self.wl().keep_after_scan(st, routed, Instant::now()) {
                log(msg);
                return;
            }
        }
        {
            let mut w = self.wl();
            if pick.is_none() {
                w.next_scan = Some(now + RESCAN);
            }
            if w.active == pick {
                return;
            }
            match (&w.active, &pick) {
                (_, Some(_)) => log("WiFi 上联改连一个记住的网络"),
                (Some(_), None) => log("记住的网络都不在范围内，WiFi 上联先断开，稍后再扫描"),
                (None, None) => {}
            }
            w.active = pick.clone();
            w.down_since = pick.as_ref().map(|_| now);
        }
        let input = match &model {
            Some(m) => self.netcfg_text(m),
            None => {
                let (pending, wifi) = {
                    let g = self.lock();
                    (g.pending_uplink.clone(), g.pending_wifi.clone())
                };
                self.pending_input(&pending, &wifi)
            }
        };
        self.net_hook(&input);
    }

    /// 交给 netcfg 的 WiFi 上联几行：`uplinks` 里有客户端接口、此刻有要连的网络、它在 `nets` 里时才有
    pub(super) fn wlup_text(&self, uplinks: &[String], nets: &[WifiNetwork]) -> String {
        let Some(dev) = self.cfg.wifi_uplink_dev.as_deref() else { return String::new() };
        if !uplinks.iter().any(|u| u == dev) {
            return String::new();
        }
        let w = self.wl();
        let Some(p) = &w.active else { return String::new() };
        let Some(n) = nets.iter().find(|n| n.ssid == p.ssid) else { return String::new() };
        netcfg_lines(dev, &p.radio, n, &w.mac_for(n))
    }

    /// 视图的 wlup。平台没有 WiFi 上联接口时是 None
    pub(super) fn wlup_view(&self, m: Option<&Model>, pending: &[WifiNetwork]) -> Option<WlupView> {
        let dev = self.cfg.wifi_uplink_dev.as_deref()?;
        let radios = self.wlup_radios();
        let (nets, in_use) = match m {
            Some(m) => (m.wifi_networks.clone(), m.uplinks.iter().any(|u| u == dev)),
            None => (pending.to_vec(), !pending.is_empty()),
        };
        let w = self.wl();
        let current = w.active.as_ref().filter(|_| in_use);
        let connected =
            in_use && w.sta.as_ref().is_some_and(|s| s.connected()) && w.down_since.is_none() && current.is_some();
        Some(WlupView {
            available: !radios.is_empty(),
            in_use,
            networks: nets
                .iter()
                .map(|n| NetView { ssid: n.ssid.clone(), hidden: n.hidden, open: n.key.is_none() })
                .collect(),
            current: current.map(|p| p.ssid.clone()),
            band: current.and_then(|p| radios.iter().find(|r| r.name == p.radio)).map(|r| r.band.clone()),
            connected,
            signal: w.sta.as_ref().filter(|_| connected).and_then(|s| s.signal),
            connecting: w.connecting.clone(),
            last: w.last.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// iw 6.17 的 `scan dump` 输出（虚拟机里的 mac80211_hwsim，2026-12-11），删掉了和解析无关的几行，另加几种加密方式
    const SCAN: &str = "radio radio0 2g
BSS 02:00:00:00:03:00(on wlscan123)
\tlast seen: 1052.123s [boottime]
\tTSF: 1765400000000 usec (20d, 08:53:20)
\tfreq: 2437.0
\tbeacon interval: 100 TUs
\tcapability: ESS Privacy ShortSlotTime (0x0411)
\tsignal: -30.00 dBm
\tlast seen: 120 ms ago
\tInformation elements from Probe Response frame:
\tSSID: Hotel Lobby
\tSupported rates: 1.0* 2.0* 5.5* 11.0* 6.0 9.0 12.0 18.0
\tDS Parameter set: channel 6
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK
\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)
\tExtended capabilities:
\t\t * Extended Channel Switching
BSS 02:00:00:00:00:00(on wlscan123)
\tfreq: 2412
\tcapability: ESS Privacy ShortSlotTime (0x0411)
\tsignal: -45.00 dBm
\tSSID: \\x20caf\\xc3\\xa9 \\x5cfree\\x20
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK SAE
\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-capable (0x008c)
BSS 02:00:00:00:01:00(on wlscan123)
\tfreq: 2462
\tcapability: ESS ShortSlotTime (0x0401)
\tsignal: -70.00 dBm
\tSSID: Airport Free WiFi
radio radio1 5g
BSS 02:00:00:00:02:00(on wlup0) -- associated
\tfreq: 5180.0
\tcapability: ESS Privacy (0x0011)
\tsignal: -55.00 dBm
\tSSID: \\x00\\x00\\x00\\x00
\tRSN:\t * Version: 1
\t\t * Authentication suites: SAE
BSS 02:00:00:00:04:00(on wlup0)
\tfreq: 5200
\tcapability: ESS Privacy (0x0011)
\tsignal: -60.00 dBm
\tSSID: eduroam
\tRSN:\t * Version: 1
\t\t * Authentication suites: IEEE 802.1X FT/IEEE 802.1X
BSS 02:00:00:00:05:00(on wlup0)
\tfreq: 5220
\tcapability: ESS Privacy (0x0011)
\tsignal: -61.00 dBm
\tSSID: Old Router
\tWPA:\t * Version: 1
\t\t * Group cipher: TKIP
\t\t * Authentication suites: PSK
BSS 02:00:00:00:06:00(on wlup0)
\tfreq: 5240
\tcapability: ESS Privacy (0x0011)
\tsignal: -62.00 dBm
\tSSID: Very Old
BSS 02:00:00:00:07:00(on wlup0)
\tfreq: 2412
\tcapability: ESS Privacy (0x0011)
\tsignal: -20.00 dBm
\tSSID: Hotel Lobby
\tRSN:\t * Version: 1
\t\t * Authentication suites: PSK
";

    fn net(ssid: &str, key: Option<&str>, hidden: bool) -> WifiNetwork {
        WifiNetwork { ssid: ssid.into(), key: key.map(String::from), hidden, mac: None }
    }

    fn radios() -> Vec<Radio> {
        parse_radios("radio radio0 2g phy0\nradio radio1 5g phy1\nnoise\n")
    }

    #[test]
    fn scan_dump_is_parsed() {
        let b = parse_scan(SCAN);
        assert_eq!(b.len(), 8);
        let get = |mac: &str| b.iter().find(|x| x.bssid == mac).unwrap();
        let h = get("02:00:00:00:03:00");
        assert_eq!(
            (h.radio.as_str(), h.ssid.as_deref(), h.freq, h.signal, h.security),
            ("radio0", Some("Hotel Lobby"), 2437, -30, Security::Psk)
        );
        let c = get("02:00:00:00:00:00");
        assert_eq!(c.ssid.as_deref(), Some(" café \\free "), "\\xNN 还原成字节，按 UTF-8 解");
        assert_eq!((c.freq, c.security), (2412, Security::PskSae));
        assert_eq!(get("02:00:00:00:01:00").security, Security::Open);
        let hid = get("02:00:00:00:02:00");
        assert!(hid.hidden && hid.ssid.is_none());
        assert_eq!((hid.radio.as_str(), hid.security), ("radio1", Security::Sae));
        assert_eq!(get("02:00:00:00:04:00").security, Security::Enterprise);
        assert_eq!(get("02:00:00:00:05:00").security, Security::Wpa1);
        assert_eq!(get("02:00:00:00:06:00").security, Security::Wep);
        assert!(parse_scan("BSS nonsense\n\tfreq: 2412\n").is_empty());
        // 名称不是 UTF-8、带控制字符：列不出来
        let bad = parse_scan("radio r 2g\nBSS 02:00:00:00:00:01(on x)\n\tfreq: 2412\n\tSSID: \\xff\\xfe\nBSS 02:00:00:00:00:02(on x)\n\tfreq: 2412\n\tSSID: a\\x0ab\n");
        assert!(bad.iter().all(|x| x.ssid.is_none() && !x.hidden));
    }

    #[test]
    fn networks_are_merged_and_sorted() {
        let n = networks(&parse_scan(SCAN));
        let names: Vec<&str> = n.iter().map(|x| x.ssid.as_str()).collect();
        assert_eq!(names, ["Hotel Lobby", " café \\free ", "eduroam", "Old Router", "Very Old", "Airport Free WiFi"]);
        assert_eq!((n[0].signal, n[0].bands.clone()), (-20, vec!["2g"]));
        assert!(n[0].supported && !n[2].supported && !n[3].supported && !n[4].supported && n[5].supported);
        let j = serde_json::to_value(&n[1]).unwrap();
        assert_eq!(j["security"], "psk-sae");
    }

    #[test]
    fn choose_picks_the_strongest_remembered_network_on_a_radio_of_its_band() {
        let b = parse_scan(SCAN);
        let r = radios();
        let none = |_: &str| false;
        let lobby = net("Hotel Lobby", Some("pw123456"), false);
        let air = net("Airport Free WiFi", None, false);
        // 最强的 Hotel Lobby 是 wlup0（radio1，配置的是 5g）听到的 2.4 GHz：放到配置 2g 的 radio0 上
        assert_eq!(
            choose(&[air.clone(), lobby.clone()], &b, &r, &none),
            Some(Pick { ssid: "Hotel Lobby".into(), radio: "radio0".into(), signal: -20 })
        );
        // 跳过的不挑
        assert_eq!(
            choose(&[air.clone(), lobby.clone()], &b, &r, &|s| s == "Hotel Lobby").unwrap().ssid,
            "Airport Free WiFi"
        );
        // 有没有密码和加密方式对不上的不挑
        assert_eq!(choose(&[net("Hotel Lobby", None, false)], &b, &r, &none), None);
        assert_eq!(choose(&[net("Airport Free WiFi", Some("x"), false)], &b, &r, &none), None);
        // 这一版连不上的加密方式不挑
        assert_eq!(
            choose(&[net("eduroam", Some("x"), false), net("Old Router", Some("x"), false)], &b, &r, &none),
            None
        );
        // 隐藏网络：附近有加密方式对得上的隐藏 AP 时才试，用它所在频段的射频；名称看得见的优先
        let hid = net("Secret", Some("pw123456"), true);
        assert_eq!(choose(std::slice::from_ref(&hid), &b, &r, &none).map(|p| p.radio), Some("radio1".into()));
        assert_eq!(choose(&[hid.clone(), air.clone()], &b, &r, &none).unwrap().ssid, "Airport Free WiFi");
        assert_eq!(choose(&[net("Secret", None, true)], &b, &r, &none), None);
        // 没有配置这个频段的射频：不挑
        let only5 = parse_radios("radio radio1 5g phy1\nradio radio2 5g phy2\n");
        assert_eq!(choose(&[lobby, air], &b, &only5, &none), None);
        assert_eq!(choose(&[hid], &b, &only5, &none).map(|p| p.radio), Some("radio1".into()));
    }

    #[test]
    fn status_is_parsed() {
        let s = parse_status("state=COMPLETED\nfreq=2437\nsignal=-31\nap_down=1\ndisabled=0\n");
        assert!(s.connected() && s.ap_down && !s.disabled);
        assert!(parse_status("state=DISCONNECTED\ndisabled=1\n").disabled);
        assert_eq!((s.freq, s.signal), (Some(2437), Some(-31)));
        let s = parse_status("state=absent\nap_down=0\n");
        assert!(!s.connected() && !s.ap_down && s.freq.is_none());
        assert_eq!(parse_status("").state, "absent");
        assert_eq!(parse_status("state=SCANNING\nfreq=\nsignal=\n").freq, None);
    }

    #[test]
    fn boot_macs_are_stable_per_network_and_key() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let a = boot_mac(&k1, "Hotel Lobby");
        assert!(crate::model::valid_uplink_mac(&a), "{a}");
        assert_eq!(a, boot_mac(&k1, "Hotel Lobby"));
        assert_ne!(a, boot_mac(&k1, "Hotel Lobby "));
        assert_ne!(a, boot_mac(&k2, "Hotel Lobby"));
    }

    #[test]
    fn renewing_the_key_changes_every_boot_mac_and_can_be_undone() {
        let mut st = State::new();
        let a = net("Hotel Lobby", None, false);
        let b = net("Cafe", None, false);
        let saved = WifiNetwork { mac: Some("02:11:22:33:44:55".into()), ..net("Home", None, false) };
        let before = (st.mac_for(&a), st.mac_for(&b), st.mac_for(&saved));
        let old = st.renew_key();
        assert_ne!(st.mac_for(&a), before.0);
        assert_ne!(st.mac_for(&b), before.1);
        // 设备绑定模式下记着的 MAC 不跟着密钥变
        assert_eq!(st.mac_for(&saved), before.2);
        st.set_key(old);
        assert_eq!((st.mac_for(&a), st.mac_for(&b)), (before.0, before.1));
    }

    #[test]
    fn netcfg_lines_keep_spaces() {
        let n = net(" a b ", Some(" p w "), true);
        assert_eq!(
            netcfg_lines("wlup0", "radio0", &n, "02:11:22:33:44:55"),
            "uplink wlup0 wifi radio0\nwifi-ssid  a b \nwifi-key  p w \nwifi-hidden 1\nwifi-mac 02:11:22:33:44:55\n"
        );
        let open = net("Free", None, false);
        assert_eq!(
            netcfg_lines("wlup0", "radio1", &open, "02:00:00:00:00:01"),
            "uplink wlup0 wifi radio1\nwifi-ssid Free\nwifi-mac 02:00:00:00:00:01\n"
        );
    }

    #[test]
    fn explain_says_why_a_network_cannot_be_picked() {
        let b = parse_scan(SCAN);
        let r = radios();
        assert_eq!(explain(&net("Nowhere", None, false), &b, &r), "wifi_not_found");
        assert_eq!(explain(&net("eduroam", Some("x"), false), &b, &r), "wifi_security_unsupported");
        assert_eq!(explain(&net("Hotel Lobby", None, false), &b, &r), "wifi_key_required");
        assert_eq!(explain(&net("Airport Free WiFi", Some("pw123456"), false), &b, &r), "wifi_key_not_needed");
        let only5 = parse_radios("radio radio1 5g phy1\nradio radio2 5g phy2\n");
        assert_eq!(explain(&net("Hotel Lobby", Some("pw123456"), false), &b, &only5), "wifi_band_unsupported");
        assert_eq!(explain(&net("Secret", None, true), &b, &r), "wifi_key_required");
    }

    fn sta(state: &str, ap_down: bool) -> StaStatus {
        StaStatus { state: state.into(), ap_down, ..Default::default() }
    }

    fn pick(ssid: &str) -> Pick {
        Pick { ssid: ssid.into(), radio: "radio0".into(), signal: -40 }
    }

    #[test]
    fn the_watcher_waits_then_backs_off_and_rescans() {
        let t0 = Instant::now();
        let mut w = State::new();
        // 没有要连的网络：马上扫一次；扫过、一个都没挑到以后等到下一次扫描的时间
        assert_eq!(w.decide(sta("absent", false), false, t0), Action::Rescan);
        w.next_scan = Some(t0 + RESCAN);
        assert_eq!(w.decide(sta("absent", false), false, t0 + POLL), Action::Nothing);
        assert_eq!(w.decide(sta("absent", false), false, t0 + RESCAN), Action::Rescan);
        // 挑到了 A：给它 DOWN_SWITCH_AFTER 去连
        w.active = Some(pick("A"));
        w.next_scan = None;
        assert_eq!(w.decide(sta("SCANNING", false), false, t0), Action::Nothing);
        assert_eq!(w.decide(sta("ASSOCIATING", false), false, t0 + DOWN_SWITCH_AFTER - POLL), Action::Nothing);
        // 连不上：A 退避（第一次 2 分钟），重新扫描、挑别的
        assert_eq!(w.decide(sta("DISCONNECTED", false), false, t0 + DOWN_SWITCH_AFTER), Action::Rescan);
        let t1 = t0 + DOWN_SWITCH_AFTER;
        assert!(w.backed_off("A", t1) && w.backed_off("A", t1 + BACKOFF_FIRST - POLL));
        assert!(!w.backed_off("A", t1 + BACKOFF_FIRST) && !w.backed_off("B", t1));
        // 又失败一次：退避翻倍，最多 BACKOFF_MAX
        w.down_since = None;
        assert_eq!(w.decide(sta("SCANNING", false), false, t1), Action::Nothing);
        assert_eq!(w.decide(sta("SCANNING", false), false, t1 + DOWN_SWITCH_AFTER), Action::Rescan);
        assert_eq!(w.backoff["A"].1, BACKOFF_FIRST * 2);
        for _ in 0..10 {
            w.fail("A", t1);
        }
        assert_eq!(w.backoff["A"].1, BACKOFF_MAX);
        // 关联上了、有地址：退避清掉；只关联上、没有地址照样算没连上
        w.down_since = None;
        assert_eq!(w.decide(sta("COMPLETED", false), false, t1), Action::Nothing);
        assert!(w.down_since.is_some() && w.backoff.contains_key("A"));
        assert_eq!(w.decide(sta("COMPLETED", false), true, t1 + POLL), Action::Nothing);
        assert!(w.down_since.is_none() && !w.backoff.contains_key("A"));
    }

    #[test]
    fn a_network_that_reconnected_during_the_scan_is_kept() {
        let t = Instant::now();
        let mut w = State::new();
        // 没有要连的网络：扫描的结果照用
        assert_eq!(w.keep_after_scan(sta("COMPLETED", false), true, t), None);
        w.active = Some(pick("A"));
        // 断了 30 秒：记一次失败、扫描
        assert_eq!(w.decide(sta("SCANNING", false), false, t), Action::Nothing);
        assert_eq!(w.decide(sta("SCANNING", false), false, t + DOWN_SWITCH_AFTER), Action::Rescan);
        assert!(w.backoff.contains_key("A"));
        let t1 = t + DOWN_SWITCH_AFTER + POLL;
        // 扫描回来时还没关联上：照扫描的结果换
        assert_eq!(w.keep_after_scan(sta("SCANNING", false), false, t1), None);
        // 关联上了、还没有地址：留着，重新计时，失败照记着；之后拿到地址，失败清掉
        assert!(w.keep_after_scan(sta("COMPLETED", false), false, t1).is_some());
        assert_eq!(w.down_since, Some(t1));
        assert!(w.backoff.contains_key("A"));
        assert_eq!(w.decide(sta("COMPLETED", false), false, t1 + DOWN_SWITCH_AFTER - POLL), Action::Nothing);
        assert_eq!(w.decide(sta("COMPLETED", false), true, t1 + DOWN_SWITCH_AFTER - POLL), Action::Nothing);
        assert!(w.down_since.is_none() && !w.backoff.contains_key("A"));
        // 关联上了、有地址：留着，失败清掉
        w.fail("A", t1);
        assert!(w.keep_after_scan(sta("COMPLETED", false), true, t1).is_some());
        assert!(w.down_since.is_none() && !w.backoff.contains_key("A"));
        // 正在握手算 joining；密码不对被停用的不算
        let disabled = StaStatus { disabled: true, ..sta("4WAY_HANDSHAKE", false) };
        assert!(sta("4WAY_HANDSHAKE", false).joining() && !disabled.joining());
        assert!(!sta("COMPLETED", false).joining() && !sta("SCANNING", false).joining());
    }

    #[test]
    fn own_wifi_down_on_the_same_radio_triggers_one_reassociation() {
        let t = Instant::now();
        let mut w = State::new();
        w.active = Some(pick("A"));
        assert_eq!(w.decide(sta("COMPLETED", true), true, t), Action::Nothing);
        assert_eq!(w.decide(sta("COMPLETED", true), true, t + POLL), Action::Reassoc);
        assert_eq!(w.decide(sta("COMPLETED", true), true, t + POLL * 2), Action::Nothing);
        assert_eq!(w.decide(sta("COMPLETED", false), true, t + POLL * 3), Action::Nothing);
        assert_eq!(w.decide(sta("COMPLETED", true), true, t + POLL * 4), Action::Nothing);
        assert_eq!(w.decide(sta("COMPLETED", true), true, t + POLL * 5), Action::Reassoc);
    }

    #[test]
    fn forgetting_everything_drops_names_but_keeps_the_mac_key() {
        let mut w = State::new();
        let n = net("A", None, false);
        let mac = w.mac_for(&n);
        w.active = Some(pick("A"));
        w.fail("A", Instant::now());
        w.last = Some(Outcome { ssid: "A".into(), error: None });
        w.forget_all();
        assert!(w.active.is_none() && w.backoff.is_empty() && w.last.is_none() && w.scan.is_empty());
        assert_eq!(w.mac_for(&n), mac);
        assert_ne!(State::new().mac_for(&n), mac, "每次启动换一个密钥");
        let stored = WifiNetwork { mac: Some("02:aa:bb:cc:dd:ee".into()), ..n };
        assert_eq!(w.mac_for(&stored), "02:aa:bb:cc:dd:ee");
    }

    #[test]
    fn every_reason_is_listed_for_translation() {
        let b = parse_scan(SCAN);
        let r = radios();
        let only5 = parse_radios("radio radio1 5g phy1\n");
        for n in [
            net("Nowhere", None, false),
            net("eduroam", Some("x"), false),
            net("Hotel Lobby", None, false),
            net("Airport Free WiFi", Some("pw123456"), false),
        ] {
            assert!(WLUP_ERRORS.contains(&explain(&n, &b, &r)));
        }
        assert!(WLUP_ERRORS.contains(&explain(&net("Hotel Lobby", Some("pw123456"), false), &b, &only5)));
        let mut d = Diag::default();
        for st in ["SCANNING", "4WAY_HANDSHAKE", "COMPLETED"] {
            assert!(WLUP_ERRORS.contains(&d.code()));
            d.see(&StaStatus { state: st.into(), ..Default::default() }, Duration::ZERO);
        }
        assert!(WLUP_ERRORS.contains(&d.code()));
    }

    #[test]
    fn a_failed_wait_is_explained() {
        let st = |state: &str, disabled: bool| StaStatus { state: state.into(), disabled, ..Default::default() };
        let s = Duration::from_secs(1);
        let mut d = Diag::default();
        assert!(!d.see(&st("SCANNING", false), s));
        assert_eq!(d.code(), "wifi_no_connect");
        let mut d = Diag::default();
        assert!(!d.see(&st("4WAY_HANDSHAKE", false), s));
        assert!(!d.see(&st("DISCONNECTED", false), s * 3));
        assert_eq!(d.code(), "wifi_auth_failed");
        // 停用了网络：刚换网络的那几秒不算（可能还是上一份配置），之后就不再等
        let mut d = Diag::default();
        assert!(!d.see(&st("DISCONNECTED", true), s * 2));
        assert!(d.see(&st("DISCONNECTED", true), AUTH_FAIL_AFTER));
        assert_eq!(d.code(), "wifi_auth_failed");
        let mut d = Diag::default();
        assert!(!d.see(&st("COMPLETED", false), s));
        assert_eq!(d.code(), "wifi_no_address");
    }
}
