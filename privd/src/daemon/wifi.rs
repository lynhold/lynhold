//! WiFi 的设置（§6.5、§12.2，路线图 R2）：首次启动向导的第 2 步，以后在界面上改 SSID 和密码。
//!
//! SSID 和密码不进数据模型、不加密（§11.7）：锁定状态下也要发出 WiFi，用户才能连上来解锁。它们交给平台脚本
//! （`--wifi-hook`；固件里是 firmware/files/usr/libexec/mask/wifi，写进 UCI wireless 再重新加载 WiFi，
//! 模拟环境里是一个记下收到什么的桩）。privd 只检查参数，决定什么时候生效、什么时候改回去。
//!
//! 改 WiFi 不能把人关在外面，管理界面本身就是经这个 WiFi 打开的：
//! 1. 先回复，`APPLY_DELAY` 以后才生效（回复来得及送到浏览器）；
//! 2. 生效以后 `--wifi-confirm-secs`（默认 5 分钟）里至少要来一个已登录的管理请求：用户换到新 WiFi 重新连上来，
//!    界面自己发的请求就算（经网线来的也算，那个人也没被关在外面）。来了就确认，平台脚本丢掉旧设置的备份；
//! 3. 一直没来：改回原来的 WiFi。privd 中途重启了，从平台脚本那里看到还有没确认的修改，就重新计时；
//!    整机重启了，内存盘里的备份也没了，留下新的设置（这时候没法知道用户连没连上）。
//!
//! 固件升级保留确认过的 WiFi（D101，§14.2）：平台脚本把确认过的 SSID、密码、加密方式记在一个文件里（固件里是
//! /etc/mask/wifi，在固件的保留清单里），新固件第一次开机时用它。等确认的修改不记：经管理界面装固件时，安装的
//! 请求本身先确认了（`api::gate`），带过去的就是它；本机 root 的命令行装、还在等确认的话，带过去的是上一次确认过的
//! （和改回去一样）。privd 启动时没有等确认的修改，就让平台脚本按现在的设置记一次（`keep`）：整机在
//! 确认期里重启过的话，那次修改已经留下了、不会再改回去，以后的升级带它，不带更早的（或者设置用 WiFi）。
//! 固件安装占着配置事务的时候不改 WiFi（busy）：带进新固件的就是做备份时确认过的那一组。
//!
//! 平台脚本的接口（参数是动作，SSID 和密码只从标准输入给，各一行；它们都不含换行，见 `validate`）：
//!   status   输出 key=value 行：radio=1|0（有没有射频）、setup=1|0（还是不是设置用 WiFi）、
//!            pending=1|0（有没有没确认的修改）、encryption=<UCI 的加密方式>、ssid=<SSID>、country=<国家代码>，
//!            每个射频一行 device=<名字> <频段> <开 1|0> <信道|auto> <频宽> <可选的频宽> <可选的信道> <要检测雷达的>
//!            （清单用逗号分隔，空的写 -；W2，见 `Radio`）
//!   apply    标准输入：SSID 一行、密码一行、加密方式一行（sae：只用 WPA3；sae-mixed：WPA2/WPA3 过渡，
//!            给不支持 WPA3 的老设备，§6.5），然后 country=<国家代码> 一行、每个射频一行
//!            device=<名字> <开 1|0> <信道|auto> <频宽>（W1、W2，D125）。先原样备份现在的设置（内存盘），再改、生效
//!   join     标准输出两行：现在的 SSID、密码（加入 WiFi 的二维码，W4；`wifi_join`）
//!   confirm  丢掉备份，现在的设置记成升级要带过去的（还是设置用 WiFi 时不记，删掉记下的）
//!   keep     没有等确认的修改时，现在的设置记成升级要带过去的；有的话、还是设置用 WiFi 时什么都不做（新固件第一次
//!            开机，OpenWrt 刚生成设置用 WiFi、还没换上带过来的那一刻，privd 可能正好启动，不能把带过来的删了）
//!   revert   恢复备份并生效（记下的不变：等确认的那次本来就没记）
//!   reset    恢复成设置用 WiFi（紧急清除，§11.7），丢掉备份，删掉记下的
//!   reload   让 netifd 重新加载（恢复时，见下）
//! revert、reset 的第二个参数可以是 `--no-reload`：只改配置、不让 netifd 重新加载。紧急状态下这样做（重新加载会把
//! 审计关掉的上联口重新拉起来，也会让还没生效的网络配置一起生效），恢复时（recover）再重新加载，重启的话开机就按
//! 改好的配置来。所以紧急状态下等确认的修改照样到点改回去：改错了的人重启设备就能用原来的 WiFi 连上来（发现 39 的 M3）
//!
//! 设置用 WiFi 是"公开的"（D93）：官方发布的镜像带一组固定、公开写明的设置用 WiFi，构建时在镜像的只读部分放一个标记
//! （`--setup-wifi-public`，见 `setup_wifi_public`）。视图里如实给出（`WifiView::setup_wifi_public`），向导据此要求换掉
//! WiFi、不提供"保留当前设置"。这是界面上的默认做法，不是安全边界：privd 不因此拒绝任何请求。

use super::{log, Daemon, TxnError};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 回复以后多久才生效
pub const APPLY_DELAY: Duration = Duration::from_secs(2);

/// 可选的国家和地区（W1，D125）：镜像里无线监管数据库（wireless-regdb 2026.09.03，随 OpenWrt 25.12.6、25.12.7，
/// `/lib/firmware/regulatory.db`）列出的，不含表示"全世界"的 00。firmware/build.sh 从镜像里读这张表，和这里对不上时
/// 构建失败
pub const COUNTRIES: &str = concat!(
    "AD AE AF AI AL AM AN AR AS AT AU AW AZ BA BB BD BE BF BG BH BL BM BN BO BR BS BT BW BY BZ ",
    "CA CF CH CI CL CN CO CR CU CX CY CZ DE DK DM DO DZ EC EE EG ES ET FI FM FO FR GB GD GE GF ",
    "GH GI GL GP GR GT GU GY HK HN HR HT HU ID IE IL IM IN IR IS IT JM JO JP KE KH KN KP KR KW ",
    "KY KZ LB LC LI LK LS LT LU LV MA MC MD ME MF MH MK MN MO MP MQ MR MT MU MV MW MX MY NA NG ",
    "NI NL NO NP NZ OM PA PE PF PG PH PK PL PM PR PT PW PY QA RE RO RS RU RW SA SE SG SI SK SM ",
    "SN SR SV SX SY TC TD TG TH TN TR TT TW TZ UA UG US UY UZ VA VC VE VI VN VU WF WS YE YT ZA ",
    "ZW",
);

pub fn countries() -> impl Iterator<Item = &'static str> {
    COUNTRIES.split_ascii_whitespace()
}

pub fn country_ok(c: &str) -> bool {
    countries().any(|x| x == c)
}

/// 一个射频（UCI 的 wifi-device，W2）：平台脚本报的现状和可选的信道、频宽
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Radio {
    /// UCI 里的名字（radio0……）
    pub name: String,
    /// 2g、5g、6g
    pub band: String,
    pub on: bool,
    /// None 是自动
    pub channel: Option<u16>,
    /// 频宽（MHz）
    pub width: u16,
    /// 硬件支持的频宽
    pub widths: Vec<u16>,
    /// 按现在的国家代码可以选的信道
    pub channels: Vec<u16>,
    /// 其中开始发射之前要先检测雷达的（DFS）
    pub dfs: Vec<u16>,
}

impl Radio {
    /// `device=` 那一行等号后面的部分。认不出的整行不要：宁可界面上少一个射频，也不把半对的交给界面
    fn parse(v: &str) -> Option<Radio> {
        let f: Vec<&str> = v.split_ascii_whitespace().collect();
        let [name, band, on, channel, width, widths, channels, dfs] = f[..] else { return None };
        let list = |s: &str| -> Option<Vec<u16>> {
            if s == "-" {
                return Some(Vec::new());
            }
            let v: Option<Vec<u16>> = s.split(',').map(|x| x.parse().ok()).collect();
            v.filter(|v| v.len() <= 256)
        };
        let name_ok =
            !name.is_empty() && name.len() <= 32 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !name_ok || !matches!(band, "2g" | "5g" | "6g") || !matches!(on, "0" | "1") {
            return None;
        }
        Some(Radio {
            name: name.into(),
            band: band.into(),
            on: on == "1",
            channel: if channel == "auto" { None } else { Some(channel.parse().ok()?) },
            width: width.parse().ok()?,
            widths: list(widths)?,
            channels: list(channels)?,
            dfs: list(dfs)?,
        })
    }
}

/// 平台脚本报告的现状
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HookStatus {
    pub radio: bool,
    pub setup: bool,
    pub pending: bool,
    pub encryption: String,
    pub ssid: String,
    /// 射频上设的国家代码（W1）；没有设、认不出时是空的
    pub country: String,
    pub radios: Vec<Radio>,
}

impl HookStatus {
    pub fn parse(out: &str) -> HookStatus {
        let mut s = HookStatus::default();
        for line in out.lines() {
            match line.split_once('=') {
                Some(("radio", v)) => s.radio = v == "1",
                Some(("setup", v)) => s.setup = v == "1",
                Some(("pending", v)) => s.pending = v == "1",
                Some(("encryption", v)) => s.encryption = v.chars().filter(char::is_ascii_graphic).take(32).collect(),
                // 只信能当 SSID 的：有人手改了 UCI，这里也不把控制字符交给界面
                Some(("ssid", v)) => s.ssid = v.chars().filter(|c| !c.is_control()).take(32).collect(),
                Some(("country", v)) => s.country = if country_ok(v) { v.into() } else { String::new() },
                Some(("device", v)) => s.radios.extend(Radio::parse(v).filter(|_| s.radios.len() < 8)),
                _ => {}
            }
        }
        s
    }
}

/// 一次修改走到哪一步了
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// 已经回复，还没交给平台脚本
    Applying,
    /// 生效了，等确认，到期就改回去
    Awaiting(Instant),
    /// 到期了，正在改回去
    Reverting,
}

#[derive(Debug, Default)]
pub struct State {
    status: Option<HookStatus>,
    /// 每次修改加一：到期改回去的那个线程只管自己那一次
    gen: u64,
    pending: Option<(u64, Step)>,
    /// 上一次修改的结局（界面提示）：wifi_reverted、wifi_apply_failed
    notice: Option<&'static str>,
}

/// 视图里的 WiFi（§12.3）：没有密码
#[derive(Debug, Clone, Serialize)]
pub struct WifiView {
    /// 有没有能发 WiFi 的射频
    pub radio: bool,
    pub ssid: Option<String>,
    /// 还是设置用 WiFi（铭牌上或镜像里的，§4.3）：向导据此提示改掉它
    pub setup: bool,
    /// 这个镜像的设置用 WiFi 是公开的（D93：官方发布的镜像，名称和密码写在发布说明里）。是镜像的属性，和现在是不是
    /// 设置用 WiFi 无关；`setup` 也为真时，向导第 2 步必须换掉 WiFi
    pub setup_wifi_public: bool,
    /// 兼容老设备：WPA2/WPA3 过渡模式（§6.5）。false 是只用 WPA3
    pub compat: bool,
    /// 射频上的国家代码（W1）
    pub country: Option<String>,
    /// 可以选的国家代码（`COUNTRIES`）
    pub countries: Vec<&'static str>,
    /// 每个射频（W2）
    pub radios: Vec<Radio>,
    /// 刚改过、马上生效
    pub applying: bool,
    /// 改过、生效了，在等用户从新 WiFi 连上来；到点没来就改回去
    pub awaiting_confirm: bool,
    pub notice: Option<&'static str>,
}

/// wifi_set 的回复：多久以后生效、生效以后多久里要从新 WiFi 连上来
#[derive(Debug, Clone, Serialize)]
pub struct WifiPlan {
    pub applies_in_secs: u64,
    pub confirm_within_secs: u64,
}

/// wifi_set 的参数（§6.5、D125）：没给的照现在的（`compat` 见 `wifi_set`）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiSettings {
    #[serde(default)]
    pub ssid: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// 兼容老设备（WPA2/WPA3 过渡模式）
    #[serde(default)]
    pub compat: Option<bool>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub radios: Option<Vec<RadioSetting>>,
}

/// 一个射频要改成什么样（W2）：没列出的射频不变
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioSetting {
    pub name: String,
    pub on: bool,
    /// None（或者不给）是自动
    #[serde(default)]
    pub channel: Option<u16>,
    pub width: u16,
}

/// wifi_join 的回复（W4）：界面拿它在浏览器里生成二维码
#[derive(Debug, Clone, Serialize)]
pub struct WifiJoin {
    pub ssid: String,
    pub password: String,
    pub encryption: String,
}

/// 按请求和现状算出要交给平台脚本 apply 的国家代码和射频（D125）。国家代码变了时信道一律自动：新国家的信道清单要等
/// 生效以后才知道。没列出的射频照现在的
pub fn plan_radios(st: &HookStatus, req: &WifiSettings) -> Result<(String, Vec<Radio>), TxnError> {
    let country = match &req.country {
        Some(c) if !country_ok(c) => return Err(TxnError::new("wifi_country_invalid")),
        Some(c) => c.clone(),
        None => st.country.clone(),
    };
    let moved = country != st.country;
    let mut radios = st.radios.clone();
    if moved {
        for r in &mut radios {
            r.channel = None;
        }
    }
    for want in req.radios.iter().flatten() {
        let Some(r) = radios.iter_mut().find(|r| r.name == want.name) else {
            return Err(TxnError::new("wifi_radio_unknown"));
        };
        // 不变的照收（现在的值不在清单里：有人手改过 UCI 一类，改别的射频时不因为它被拒绝）
        if want.width != r.width && !r.widths.contains(&want.width) {
            return Err(TxnError::new("wifi_width_invalid"));
        }
        r.channel = match want.channel {
            _ if moved => None,
            None => None,
            Some(c) if r.channel == Some(c) || r.channels.contains(&c) => Some(c),
            Some(_) => return Err(TxnError::new("wifi_channel_invalid")),
        };
        r.on = want.on;
        r.width = want.width;
    }
    if !radios.is_empty() && !radios.iter().any(|r| r.on) {
        return Err(TxnError::new("wifi_all_off"));
    }
    Ok((country, radios))
}

/// apply 的标准输入里名称、密码、加密方式后面的部分。没有国家代码（平台脚本没报、也没给）时不写那一行
fn radio_lines(country: &str, radios: &[Radio]) -> String {
    let mut out = String::new();
    if !country.is_empty() {
        out.push_str(&format!("country={country}\n"));
    }
    for r in radios {
        let ch = r.channel.map_or("auto".to_string(), |c| c.to_string());
        out.push_str(&format!("device={} {} {} {}\n", r.name, u8::from(r.on), ch, r.width));
    }
    out
}

/// UCI 的加密方式：只用 WPA3（SAE，强制 PMF），或者 WPA2/WPA3 过渡模式（老设备能用 WPA2 连）
pub fn encryption(compat: bool) -> &'static str {
    if compat {
        "sae-mixed"
    } else {
        "sae"
    }
}

/// 标记文件的内容（firmware/build.sh 写的）：第一行是这个词
pub const PUBLIC_MARKER: &str = "public";

/// 设置用 WiFi 是不是公开的（D93）：标记文件在、第一行是 `public`。读不到（不在、没有权限）、内容不对都是 false：
/// 这个标记只决定界面多一条提示、少一个按钮，宁可当成普通的镜像（照旧可以换掉设置用 WiFi）
pub fn setup_wifi_public(marker: &Path) -> bool {
    match std::fs::read(marker) {
        Ok(b) => b.split(|c| *c == b'\n').next().is_some_and(|l| l.trim_ascii() == PUBLIC_MARKER.as_bytes()),
        Err(_) => false,
    }
}

/// SSID：1–32 字节，不能有控制字符（换行、制表符、NUL……）。密码：WPA2/WPA3 个人版的口令，
/// 8–63 个可打印 ASCII 字符（IEEE 802.11 的要求；64 个十六进制的 PSK 不支持，界面也不需要）。
pub fn validate(ssid: &str, password: &str) -> Result<(), TxnError> {
    if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
        return Err(TxnError::new("wifi_ssid_invalid"));
    }
    if !(8..=63).contains(&password.len()) || !password.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(TxnError::new("wifi_password_invalid"));
    }
    Ok(())
}

impl Daemon {
    fn wifi_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.wifi.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wifi_hook(&self, action: &str, stdin: Option<&str>) -> Result<String, String> {
        let hook = self.cfg.wifi_hook.as_ref().ok_or("没有 WiFi 平台脚本")?;
        super::sys::run_stdin(&hook.to_string_lossy(), &[action], stdin)
    }

    /// 改回去、恢复成设置用 WiFi：紧急状态下带 `--no-reload`，记下恢复时要重新加载（模块说明）。返回是不是推迟了
    fn wifi_change(&self, action: &str) -> Result<bool, String> {
        let hook = self.cfg.wifi_hook.as_ref().ok_or("没有 WiFi 平台脚本")?;
        let deferred = self.lock().emergency;
        let args: &[&str] = if deferred { &[action, "--no-reload"] } else { &[action] };
        super::sys::run_stdin(&hook.to_string_lossy(), args, None)?;
        if deferred {
            self.lock().net_reload_due = true;
        }
        Ok(deferred)
    }

    /// 恢复以后让紧急状态下改好的 WiFi 生效（没有网络配置的平台脚本时，mod.rs 的 reload_deferred）
    pub(super) fn wifi_reload(&self) {
        if self.cfg.wifi_hook.is_some() {
            if let Err(e) = self.wifi_hook("reload", None) {
                log(format!("WiFi 重新加载失败：{e}"));
            }
        }
    }

    fn wifi_refresh(&self) -> Option<HookStatus> {
        let st = match self.wifi_hook("status", None) {
            Ok(out) => Some(HookStatus::parse(&out)),
            Err(e) => {
                log(format!("读不到 WiFi 的状态：{e}"));
                None
            }
        };
        self.wifi_state().status = st.clone();
        st
    }

    /// 启动时：读现状；平台脚本那里还有没确认的修改（privd 在等确认的时候重启了），重新计时。没有的话，现在的设置
    /// 就是升级要带过去的（模块说明，D101）：让平台脚本记一次（整机在确认期里重启过，那次修改就留下了）
    pub(super) fn wifi_init(self: &Arc<Self>) {
        if self.cfg.wifi_hook.is_none() {
            return;
        }
        match self.wifi_refresh() {
            Some(s) if s.pending => {
                log("WiFi 有没确认的修改，重新计时");
                let gen = {
                    let mut w = self.wifi_state();
                    w.gen += 1;
                    w.pending = Some((w.gen, Step::Awaiting(Instant::now() + self.cfg.wifi_confirm)));
                    w.gen
                };
                self.wifi_arm_revert(gen);
            }
            Some(_) => {
                if let Err(e) = self.wifi_hook("keep", None) {
                    log(format!("记下升级要带过去的 WiFi 失败：{e}"));
                }
            }
            None => {}
        }
    }

    /// 现在的名称和密码（平台脚本的 join）
    fn wifi_current(&self) -> Result<(String, String), TxnError> {
        let out = self.wifi_hook("join", None).map_err(|e| {
            log(format!("读不到现在的 WiFi：{e}"));
            TxnError::new("wifi_unavailable")
        })?;
        let mut lines = out.lines();
        let (ssid, password) = (lines.next().unwrap_or(""), lines.next().unwrap_or(""));
        // 有人手改过 UCI、改成了这里不接受的：不交给界面，也不原样再写回去
        validate(ssid, password).map_err(|_| TxnError::new("wifi_unavailable"))?;
        Ok((ssid.to_string(), password.to_string()))
    }

    /// 加入 WiFi 的二维码要的名称、密码、加密方式（W4，会话类请求）。视图里没有密码，只有这里有：界面点了
    /// "扫码加入"才问。不记日志
    pub fn wifi_join(&self) -> Result<WifiJoin, TxnError> {
        if self.cfg.wifi_hook.is_none() {
            return Err(TxnError::new("wifi_unsupported"));
        }
        let st = self.wifi_refresh().ok_or_else(|| TxnError::new("wifi_unavailable"))?;
        if !st.radio {
            return Err(TxnError::new("wifi_no_radio"));
        }
        let (ssid, password) = self.wifi_current()?;
        Ok(WifiJoin { ssid, password, encryption: st.encryption })
    }

    /// 改 WiFi（会话类请求）。参数不对、没有射频、上一次还没生效、处于紧急状态：拒绝，什么都不碰。
    /// 名称、密码、国家代码、射频都可以不给，不给就照现在的；`compat` 不给时，名称和密码都给了就是只用 WPA3（和以前
    /// 一样），否则照现在的（D125）
    pub fn wifi_set(self: &Arc<Self>, req: &WifiSettings) -> Result<WifiPlan, TxnError> {
        if self.lock().emergency {
            return Err(TxnError::new("emergency"));
        }
        if self.cfg.wifi_hook.is_none() {
            return Err(TxnError::new("wifi_unsupported"));
        }
        // 固件安装占着配置事务：做备份时确认过的 WiFi 就是带进新固件的，这期间改了也会被新固件换回去
        if self.firmware_holds_txn() {
            return Err(TxnError::new("busy"));
        }
        // 给了的先查：参数不对时不用去问平台脚本
        validate(req.ssid.as_deref().unwrap_or("x"), req.password.as_deref().unwrap_or("12345678"))?;
        let st = self.wifi_refresh().ok_or_else(|| TxnError::new("wifi_unavailable"))?;
        if !st.radio {
            return Err(TxnError::new("wifi_no_radio"));
        }
        let (country, radios) = plan_radios(&st, req)?;
        let (ssid, password, compat) = match (&req.ssid, &req.password) {
            (Some(s), Some(p)) => (s.clone(), p.clone(), req.compat.unwrap_or(false)),
            (s, p) => {
                let (cs, cp) = self.wifi_current()?;
                let compat = req.compat.unwrap_or(st.encryption == encryption(true));
                (s.clone().unwrap_or(cs), p.clone().unwrap_or(cp), compat)
            }
        };
        let gen = {
            let mut w = self.wifi_state();
            if matches!(w.pending, Some((_, Step::Applying | Step::Reverting))) {
                return Err(TxnError::new("busy"));
            }
            w.gen += 1;
            w.pending = Some((w.gen, Step::Applying));
            w.notice = None;
            w.gen
        };
        let me = self.clone();
        let input = format!("{ssid}\n{password}\n{}\n{}", encryption(compat), radio_lines(&country, &radios));
        std::thread::Builder::new()
            .name("wifi".into())
            .spawn(move || {
                std::thread::sleep(APPLY_DELAY);
                // 这期间进入了紧急状态：不改了（紧急状态下不改 WiFi），视图里说一声
                if me.lock().emergency {
                    let mut w = me.wifi_state();
                    if w.pending == Some((gen, Step::Applying)) {
                        w.pending = None;
                        w.notice = Some("wifi_apply_failed");
                    }
                    return;
                }
                // 紧急清除了（WiFi 已经回到设置用 WiFi）、又改了一次：不归这个线程管了
                if me.wifi_state().pending != Some((gen, Step::Applying)) {
                    return;
                }
                let res = me.wifi_hook("apply", Some(&input));
                let ok = res.is_ok();
                // 先读新的现状，再改"走到哪一步"：视图里不会出现"在等确认"配着旧的 SSID
                me.wifi_refresh();
                let armed = {
                    let mut w = me.wifi_state();
                    if w.pending.is_some_and(|(g, _)| g == gen) {
                        if ok {
                            w.pending = Some((gen, Step::Awaiting(Instant::now() + me.cfg.wifi_confirm)));
                            true
                        } else {
                            w.pending = None;
                            w.notice = Some("wifi_apply_failed");
                            false
                        }
                    } else {
                        false
                    }
                };
                match res {
                    Ok(_) if armed => {
                        log("WiFi 改好了，等用户从新 WiFi 连上来");
                        me.wifi_arm_revert(gen);
                    }
                    Ok(_) => {}
                    Err(e) => log(format!("改 WiFi 失败：{e}")),
                }
            })
            .map_err(|e| TxnError::new(format!("thread: {e}")))?;
        Ok(WifiPlan { applies_in_secs: APPLY_DELAY.as_secs(), confirm_within_secs: self.cfg.wifi_confirm.as_secs() })
    }

    /// 到期还没确认就改回去
    fn wifi_arm_revert(self: &Arc<Self>, gen: u64) {
        let me = self.clone();
        let _ = std::thread::Builder::new().name("wifi-revert".into()).spawn(move || loop {
            let wait = {
                let mut w = me.wifi_state();
                match w.pending {
                    Some((g, Step::Awaiting(at))) if g == gen => {
                        let now = Instant::now();
                        if now >= at {
                            // 先标成"正在改回去"：这期间来的请求不再算确认
                            w.pending = Some((gen, Step::Reverting));
                            None
                        } else {
                            Some((at - now).min(Duration::from_secs(1)))
                        }
                    }
                    // 确认了、又改了一次、或者清除了：不归这个线程管了
                    _ => return,
                }
            };
            match wait {
                Some(d) => std::thread::sleep(d),
                None => {
                    // 紧急状态下照样改回去，只是不重新加载：恢复或重启时生效（模块说明，发现 39 的 M3）
                    match me.wifi_change("revert") {
                        Ok(false) => log("没有人从新 WiFi 连上来，改回原来的 WiFi"),
                        Ok(true) => log("没有人从新 WiFi 连上来，改回原来的 WiFi（紧急状态：恢复或重启后生效）"),
                        Err(e) => log(format!("改回原来的 WiFi 失败：{e}")),
                    }
                    // 读好改回去以后的现状，再说"改回去了"：视图里的提示和 SSID 对得上
                    me.wifi_refresh();
                    let mut w = me.wifi_state();
                    if w.pending == Some((gen, Step::Reverting)) {
                        w.pending = None;
                        w.notice = Some("wifi_reverted");
                    }
                    return;
                }
            }
        });
    }

    /// 来了一个已登录的管理请求：等确认的修改算确认了（用户连得上）。
    pub(super) fn wifi_touch(&self) {
        let confirmed = {
            let mut w = self.wifi_state();
            match w.pending {
                Some((_, Step::Awaiting(_))) => {
                    w.pending = None;
                    true
                }
                _ => false,
            }
        };
        if confirmed {
            log("新 WiFi 有人连上来了，确认");
            if let Err(e) = self.wifi_hook("confirm", None) {
                log(format!("确认 WiFi 失败：{e}"));
            }
            self.wifi_refresh();
        }
    }

    /// 紧急清除：WiFi 回到设置用 WiFi（§11.7），平台脚本删掉升级要带过去的那一组（D101）
    pub(super) fn wifi_reset(&self) {
        if self.cfg.wifi_hook.is_none() {
            return;
        }
        {
            let mut w = self.wifi_state();
            w.gen += 1;
            w.pending = None;
            w.notice = None;
        }
        // 紧急状态下只改配置、不重新加载，恢复或重启时生效（发现 39 的 H2）
        if let Err(e) = self.wifi_change("reset") {
            log(format!("WiFi 恢复成设置用 WiFi 失败：{e}"));
        }
        self.wifi_refresh();
    }

    pub(super) fn wifi_view(&self) -> Option<WifiView> {
        self.cfg.wifi_hook.as_ref()?;
        // 每次给视图时读（一个很小的文件）：它是镜像的属性，紧急清除碰不到，模拟环境的测试可以直接放上、拿掉
        let public = self.cfg.setup_wifi_public.as_deref().is_some_and(setup_wifi_public);
        Some(self.wifi_state().view(public))
    }
}

impl State {
    fn view(&self, setup_wifi_public: bool) -> WifiView {
        let st = self.status.clone().unwrap_or_default();
        WifiView {
            radio: st.radio,
            ssid: (!st.ssid.is_empty()).then_some(st.ssid),
            setup: st.setup,
            setup_wifi_public,
            compat: st.encryption == encryption(true),
            country: (!st.country.is_empty()).then_some(st.country),
            countries: countries().collect(),
            radios: st.radios,
            applying: matches!(self.pending, Some((_, Step::Applying | Step::Reverting))),
            awaiting_confirm: matches!(self.pending, Some((_, Step::Awaiting(_)))),
            notice: self.notice,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ssid_and_password() {
        assert!(validate("家里的网_nomap", "correct horse battery").is_ok());
        assert!(validate(&"x".repeat(32), &"p".repeat(63)).is_ok());
        assert!(validate("a", "12345678").is_ok());
        for bad in ["", &"x".repeat(33), "a\nb", "a\tb", "nul\0", "\u{7f}", "\u{85}", &"网".repeat(11)] {
            assert_eq!(validate(bad, "12345678").unwrap_err().code, "wifi_ssid_invalid", "{bad:?}");
        }
        for bad in ["1234567", &"p".repeat(64), "密码密码密码密码", "tab\there!", "line\nbreak", "\u{7f}2345678"]
        {
            assert_eq!(validate("ok", bad).unwrap_err().code, "wifi_password_invalid", "{bad:?}");
        }
    }

    #[test]
    fn public_marker() {
        let dir = std::env::temp_dir().join(format!("privd-wifi-public-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("setup-wifi-public");
        assert!(!setup_wifi_public(&f), "没有标记：普通的镜像");
        for (content, want) in [
            ("public\n", true),
            ("public", true),
            ("public\nSETUP_WIFI_PUBLIC=1\n", true),
            (" public \r\n", true),
            ("", false),
            ("\n", false),
            ("0\n", false),
            ("private\n", false),
            ("publicx\n", false),
            ("\npublic\n", false),
        ] {
            std::fs::write(&f, content).unwrap();
            assert_eq!(setup_wifi_public(&f), want, "{content:?}");
        }
        assert!(!setup_wifi_public(&dir), "是个目录：读不到，当成普通的镜像");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 视图里的 `setup_wifi_public`：只看标记，和现在是不是设置用 WiFi、改到哪一步无关；紧急清除（回到设置用 WiFi）
    /// 以后照样是真的（标记在镜像的只读部分，privd 每次给视图时读）
    #[test]
    fn view_reports_the_public_marker() {
        let dir = std::env::temp_dir().join(format!("privd-wifi-view-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("setup-wifi-public");
        std::fs::write(&marker, "public\n").unwrap();
        let setup = HookStatus::parse("radio=1\nsetup=1\npending=0\nencryption=sae\nssid=Router-AB12_nomap\n");
        let mut w = State { status: Some(setup.clone()), ..State::default() };
        let v = w.view(setup_wifi_public(&marker));
        assert!(v.setup && v.setup_wifi_public && !v.applying && !v.awaiting_confirm, "{v:?}");
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["setup_wifi_public"], true, "{json}");
        // 改成了自己的 WiFi、在等确认：标记照样在（向导只在 setup 也为真时要求换掉）
        w.status = Some(HookStatus::parse("radio=1\nsetup=0\npending=1\nencryption=sae\nssid=Home_nomap\n"));
        w.pending = Some((1, Step::Awaiting(Instant::now())));
        let v = w.view(setup_wifi_public(&marker));
        assert!(!v.setup && v.setup_wifi_public && v.awaiting_confirm, "{v:?}");
        // 紧急清除：回到设置用 WiFi，等确认的修改和提示都清掉（wifi_reset），标记还在
        w.pending = None;
        w.notice = None;
        w.status = Some(setup);
        let v = w.view(setup_wifi_public(&marker));
        assert!(v.setup && v.setup_wifi_public, "{v:?}");
        // 普通的镜像：没有标记
        std::fs::remove_file(&marker).unwrap();
        let v = w.view(setup_wifi_public(&marker));
        assert!(v.setup && !v.setup_wifi_public, "{v:?}");
        assert_eq!(serde_json::to_value(&v).unwrap()["setup_wifi_public"], false);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parses_hook_status() {
        let s = HookStatus::parse("radio=1\nsetup=0\npending=1\nencryption=sae-mixed\nssid=a=b c\u{1b}\n");
        let want = HookStatus {
            radio: true,
            setup: false,
            pending: true,
            encryption: "sae-mixed".into(),
            ssid: "a=b c".into(),
            ..HookStatus::default()
        };
        assert_eq!(s, want);
        assert_eq!(HookStatus::parse("garbage"), HookStatus::default());
    }

    #[test]
    fn country_list() {
        assert_eq!(countries().count(), 181);
        assert!(country_ok("CA") && country_ok("DE") && country_ok("CN") && country_ok("US"));
        for bad in ["00", "", "ca", "XX", "C", "CAN", "CA ", " CA"] {
            assert!(!country_ok(bad), "{bad:?}");
        }
        let v: Vec<&str> = countries().collect();
        let mut sorted = v.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(v, sorted, "按字母排、没有重复");
    }

    const TWO: &str = "radio=1\nsetup=0\npending=0\nencryption=sae\nssid=Home\ncountry=DE\n\
        device=radio0 2g 1 1 20 20,40 1,2,3,4,5,6,7,8,9,10,11,12,13 -\n\
        device=radio1 5g 1 auto 80 20,40,80,160 36,40,44,48,52,56,60,64,100,104 52,56,60,64,100,104\n";

    #[test]
    fn parses_radios() {
        let s = HookStatus::parse(TWO);
        assert_eq!(s.country, "DE");
        assert_eq!(s.radios.len(), 2);
        let r = &s.radios[1];
        assert_eq!((r.name.as_str(), r.band.as_str(), r.on, r.channel, r.width), ("radio1", "5g", true, None, 80));
        assert_eq!(r.widths, [20, 40, 80, 160]);
        assert_eq!(r.dfs, [52, 56, 60, 64, 100, 104]);
        assert_eq!(s.radios[0].channel, Some(1));
        assert!(s.radios[0].dfs.is_empty());
        // 认不出的行整行不要；国家代码不在清单里当成没有
        for bad in [
            "device=radio0 2g 1 1 20 20,40 1,2",
            "device=radio0 4g 1 1 20 20 1 -",
            "device=radio0 2g yes 1 20 20 1 -",
            "device=radio0 2g 1 x 20 20 1 -",
            "device=radio0 2g 1 1 20 20,x 1 -",
            "device=r;0 2g 1 1 20 20 1 -",
            "device=radio0 2g 1 1 20 20 1 - extra",
        ] {
            assert!(HookStatus::parse(bad).radios.is_empty(), "{bad}");
        }
        assert_eq!(HookStatus::parse("country=ZZ").country, "");
        assert_eq!(HookStatus::parse("country=00").country, "");
    }

    fn set(country: Option<&str>, radios: &[(&str, bool, Option<u16>, u16)]) -> WifiSettings {
        WifiSettings {
            country: country.map(str::to_string),
            radios: (!radios.is_empty()).then(|| {
                radios
                    .iter()
                    .map(|&(n, on, channel, width)| RadioSetting { name: n.into(), on, channel, width })
                    .collect()
            }),
            ..WifiSettings::default()
        }
    }

    #[test]
    fn plans_country_and_radios() {
        let st = HookStatus::parse(TWO);
        // 什么都没给：照现在的
        let (c, r) = plan_radios(&st, &WifiSettings::default()).unwrap();
        assert_eq!((c.as_str(), r.clone()), ("DE", st.radios.clone()));
        assert_eq!(radio_lines(&c, &r), "country=DE\ndevice=radio0 1 1 20\ndevice=radio1 1 auto 80\n");
        // 选信道、频宽、关一个
        let (_, r) =
            plan_radios(&st, &set(None, &[("radio1", true, Some(100), 160), ("radio0", false, None, 20)])).unwrap();
        assert_eq!(radio_lines("DE", &r), "country=DE\ndevice=radio0 0 auto 20\ndevice=radio1 1 100 160\n");
        // 国家代码变了：信道一律自动（没列出的射频也是），频宽照给的
        let (c, r) = plan_radios(&st, &set(Some("US"), &[("radio1", true, Some(100), 40)])).unwrap();
        assert_eq!(radio_lines(&c, &r), "country=US\ndevice=radio0 1 auto 20\ndevice=radio1 1 auto 40\n");
        // 同一个国家代码不算变
        let (_, r) = plan_radios(&st, &set(Some("DE"), &[])).unwrap();
        assert_eq!(r[0].channel, Some(1));
        for (req, code) in [
            (set(Some("XX"), &[]), "wifi_country_invalid"),
            (set(Some("de"), &[]), "wifi_country_invalid"),
            (set(None, &[("radio9", true, None, 20)]), "wifi_radio_unknown"),
            (set(None, &[("radio0", true, Some(14), 20)]), "wifi_channel_invalid"),
            (set(None, &[("radio1", true, Some(165), 80)]), "wifi_channel_invalid"),
            (set(None, &[("radio0", true, None, 80)]), "wifi_width_invalid"),
            (set(None, &[("radio0", false, None, 20), ("radio1", false, None, 80)]), "wifi_all_off"),
            (set(Some("US"), &[("radio0", false, None, 20), ("radio1", false, None, 80)]), "wifi_all_off"),
        ] {
            assert_eq!(plan_radios(&st, &req).unwrap_err().code, code, "{req:?}");
        }
        // 现在的值不在清单里（radio1 手改成了信道 149、频宽 320）：原样发回来照收，改成别的不在清单里的照样拒绝
        let odd = HookStatus::parse(&TWO.replace("radio1 5g 1 auto 80", "radio1 5g 1 149 320"));
        let (_, r) =
            plan_radios(&odd, &set(None, &[("radio1", true, Some(149), 320), ("radio0", true, Some(6), 40)])).unwrap();
        assert_eq!(radio_lines("DE", &r), "country=DE\ndevice=radio0 1 6 40\ndevice=radio1 1 149 320\n");
        assert_eq!(
            plan_radios(&odd, &set(None, &[("radio1", true, Some(153), 320)])).unwrap_err().code,
            "wifi_channel_invalid"
        );
        assert_eq!(
            plan_radios(&odd, &set(None, &[("radio1", true, None, 240)])).unwrap_err().code,
            "wifi_width_invalid"
        );
        // 平台脚本没报射频、国家代码（旧的平台脚本）：照旧只交名称、密码、加密方式
        let old = HookStatus::parse("radio=1\nsetup=0\npending=0\nencryption=sae\nssid=Home\n");
        let (c, r) = plan_radios(&old, &WifiSettings::default()).unwrap();
        assert_eq!(radio_lines(&c, &r), "");
    }

    /// 视图里的国家代码、可选的国家、射频；仍然没有密码
    #[test]
    fn view_has_radios_and_no_password() {
        let w = State { status: Some(HookStatus::parse(TWO)), ..State::default() };
        let json = serde_json::to_value(w.view(false)).unwrap();
        assert_eq!(json["country"], "DE");
        assert_eq!(json["countries"].as_array().unwrap().len(), 181);
        assert_eq!(json["radios"][1]["channel"], serde_json::Value::Null);
        assert_eq!(json["radios"][0]["channel"], 1);
        assert_eq!(json["radios"][1]["dfs"][0], 52);
        assert!(json.get("password").is_none(), "{json}");
    }
}
