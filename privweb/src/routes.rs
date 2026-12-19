//! API 的路由表（§12.3）：每个路由对应 privd 的一种请求，privweb 从校验过的字段自己拼出请求。
//!
//! 浏览器选不了 `cmd`，也塞不进多余的字段（每个请求体都是 deny_unknown_fields 的结构体）；
//! 只有 root 能做的请求（整份配置、整份换掉、审计、引擎）在这里没有路由。
//! privweb 不判断权限：要不要会话、会话对不对都由 privd 判断（api.rs 的 gate），这里只把 Cookie 里的令牌转过去。

use privd::daemon::vault::Method;
use privd::daemon::Request;
use privd::model::UplinkAddr;
use serde::de::DeserializeOwned;
use serde::Deserialize;

/// 一个路由的种类：GET 只读，POST 会改东西（要过跨站检查）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Get,
    Post,
}

/// 要算一次口令的请求（Argon2id）：同时最多 2 个、每个客户端地址 1 个（limits.rs）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cost {
    Normal,
    Password,
}

/// 拼好的 privd 请求和它算不算口令检查；不合格时是错误码
pub type Built = Result<(Request, Cost), &'static str>;

pub struct Route {
    pub path: &'static str,
    pub verb: Verb,
    /// 把请求体变成 privd 的请求
    pub build: fn(&[u8]) -> Built,
}

fn body<T: DeserializeOwned>(raw: &[u8]) -> Result<T, &'static str> {
    let raw = if raw.iter().all(u8::is_ascii_whitespace) { &b"{}"[..] } else { raw };
    // 只收 JSON 对象（serde 会把数组按字段顺序填进结构体，这里不要）
    let v: serde_json::Value = serde_json::from_slice(raw).map_err(|_| "bad_request")?;
    if !v.is_object() {
        return Err("bad_request");
    }
    serde_json::from_value(v).map_err(|_| "bad_request")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// 引擎、固件的安装请求：检查时看到的版本和序号
struct EngineInstall {
    version: String,
    counter: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailscaleAdd {
    node: privd::daemon::tailscale::TailscaleNode,
    #[serde(default)]
    apply: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenconnectAdd {
    node: privd::daemon::openconnect::OpenconnectNode,
    #[serde(default)]
    apply: bool,
    #[serde(default)]
    bootstrap: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// 设备的名字和拉黑（D131）。发请求的设备由 privweb 按 TCP 连接填（server.rs 的 dispatch）
struct DeviceSet {
    mac: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    blocked: bool,
}

/// 给设备指定线路（D148）
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceLine {
    mac: String,
    #[serde(default)]
    chain: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetTime {
    unix_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetEcho {
    url: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Init {
    method: Method,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rekey {
    password: String,
    new_password: String,
    method: Method,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DuressSet {
    password: String,
    duress: String,
}

/// 备份恢复的路由：它的请求体可以大于 MAX_BODY（server.rs 读请求时拿名额）
pub const BACKUP_RESTORE: &str = "/api/backup_restore";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRestore {
    data: String,
    password: String,
    #[serde(default)]
    apply: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wipe {
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lockdown {
    on: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchLine {
    chain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    input: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    chain: Option<bool>,
    #[serde(default)]
    apply: bool,
    #[serde(default)]
    bootstrap: bool,
    #[serde(default)]
    use_line: bool,
    /// OpenVPN 的账号（D121）
    #[serde(default)]
    account: Option<privd::daemon::Account>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateSubscription {
    id: String,
    #[serde(default)]
    apply: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionSet {
    id: String,
    auto_update: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAutoUpdate {
    security: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetUplink {
    #[serde(default)]
    dev: Option<String>,
    addr: UplinkAddr,
}

/// WiFi 上联（§6.8）：连这个网络
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WlupConnect {
    ssid: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    hidden: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ssid {
    ssid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WifiSet {
    #[serde(default)]
    ssid: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    compat: Option<bool>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    radios: Option<Vec<privd::daemon::wifi::RadioSetting>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Language {
    lang: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupSelect {
    id: String,
    #[serde(default)]
    node: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SplitSet {
    rules: Vec<privd::daemon::SplitInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainPut {
    #[serde(default)]
    id: Option<String>,
    name: String,
    hops: Vec<String>,
}

fn n(r: Request) -> Built {
    Ok((r, Cost::Normal))
}

fn p(r: Request) -> Built {
    Ok((r, Cost::Password))
}

/// 整张表。改它的时候同时改 DESIGN.md §12.3 的路由表。
pub const ROUTES: &[Route] = &[
    // ---- 没登录也能用的（privd 把回复缩成公开的状态） ----
    Route { path: "/api/status", verb: Verb::Get, build: |b| body::<Empty>(b).and_then(|_| n(Request::Status)) },
    Route {
        path: "/api/init",
        verb: Verb::Post,
        build: |b| body::<Init>(b).and_then(|x| p(Request::Init { method: x.method, password: x.password })),
    },
    Route {
        path: "/api/login",
        verb: Verb::Post,
        build: |b| body::<Password>(b).and_then(|x| p(Request::Login { password: x.password })),
    },
    Route {
        path: "/api/unlock",
        verb: Verb::Post,
        build: |b| body::<Password>(b).and_then(|x| p(Request::Unlock { password: x.password })),
    },
    // 界面语言：还没初始化时谁都能设（向导第一步），之后要会话（privd 判断）
    Route {
        path: "/api/set_language",
        verb: Verb::Post,
        build: |b| body::<Language>(b).and_then(|x| n(Request::SetLanguage { lang: x.lang })),
    },
    // ---- 要会话的 ----
    Route { path: "/api/view", verb: Verb::Get, build: |b| body::<Empty>(b).and_then(|_| n(Request::View)) },
    Route { path: "/api/logout", verb: Verb::Post, build: |b| body::<Empty>(b).and_then(|_| n(Request::Logout)) },
    Route { path: "/api/lock", verb: Verb::Post, build: |b| body::<Empty>(b).and_then(|_| n(Request::Lock)) },
    Route {
        path: "/api/rekey",
        verb: Verb::Post,
        build: |b| {
            body::<Rekey>(b).and_then(|x| {
                p(Request::Rekey { password: x.password, new_password: x.new_password, method: x.method })
            })
        },
    },
    // 胁迫口令（D37、D134）：要管理员口令
    Route {
        path: "/api/duress_set",
        verb: Verb::Post,
        build: |b| body::<DuressSet>(b).and_then(|x| p(Request::DuressSet { password: x.password, duress: x.duress })),
    },
    Route {
        path: "/api/duress_clear",
        verb: Verb::Post,
        build: |b| body::<Password>(b).and_then(|x| p(Request::DuressClear { password: x.password })),
    },
    Route {
        path: "/api/wipe",
        verb: Verb::Post,
        build: |b| {
            body::<Wipe>(b).map(|x| {
                let cost = if x.password.is_some() { Cost::Password } else { Cost::Normal };
                (Request::Wipe { password: x.password }, cost)
            })
        },
    },
    Route {
        path: "/api/lockdown",
        verb: Verb::Post,
        build: |b| body::<Lockdown>(b).and_then(|x| n(Request::Lockdown { on: x.on })),
    },
    Route { path: "/api/recover", verb: Verb::Post, build: |b| body::<Empty>(b).and_then(|_| n(Request::Recover)) },
    Route {
        path: "/api/switch_line",
        verb: Verb::Post,
        build: |b| body::<SwitchLine>(b).and_then(|x| n(Request::SwitchLine { chain: x.chain })),
    },
    Route {
        path: "/api/import",
        verb: Verb::Post,
        build: |b| {
            body::<Import>(b).and_then(|x| {
                n(Request::Import {
                    input: x.input,
                    name: x.name,
                    chain: x.chain.unwrap_or(true),
                    apply: x.apply,
                    bootstrap: x.bootstrap,
                    use_line: x.use_line,
                    account: x.account,
                })
            })
        },
    },
    Route {
        path: "/api/update_subscription",
        verb: Verb::Post,
        build: |b| {
            body::<UpdateSubscription>(b).and_then(|x| n(Request::UpdateSubscription { id: x.id, apply: x.apply }))
        },
    },
    // 订阅的定时更新开还是关（D89）
    Route {
        path: "/api/subscription_set",
        verb: Verb::Post,
        build: |b| {
            body::<SubscriptionSet>(b)
                .and_then(|x| n(Request::SubscriptionSet { id: x.id, auto_update: x.auto_update }))
        },
    },
    Route {
        path: "/api/set_uplink",
        verb: Verb::Post,
        build: |b| body::<SetUplink>(b).and_then(|x| n(Request::SetUplink { dev: x.dev, addr: x.addr })),
    },
    Route {
        path: "/api/wifi_set",
        verb: Verb::Post,
        build: |b| {
            body::<WifiSet>(b).and_then(|x| {
                n(Request::WifiSet {
                    ssid: x.ssid,
                    password: x.password,
                    compat: x.compat,
                    country: x.country,
                    radios: x.radios,
                })
            })
        },
    },
    // 加入 WiFi 的二维码（W4）：回名称和密码，界面点了"扫码加入"才问
    Route { path: "/api/wifi_join", verb: Verb::Post, build: |b| body::<Empty>(b).and_then(|_| n(Request::WifiJoin)) },
    // WiFi 上联（§6.8）：扫描附近的网络（几秒）、连一个（先回复，后台连）、忘记一个
    Route { path: "/api/wlup_scan", verb: Verb::Post, build: |b| body::<Empty>(b).and_then(|_| n(Request::WlupScan)) },
    Route {
        path: "/api/wlup_connect",
        verb: Verb::Post,
        build: |b| {
            body::<WlupConnect>(b).and_then(|x| n(Request::WlupConnect { ssid: x.ssid, key: x.key, hidden: x.hidden }))
        },
    },
    Route {
        path: "/api/wlup_forget",
        verb: Verb::Post,
        build: |b| body::<Ssid>(b).and_then(|x| n(Request::WlupForget { ssid: x.ssid })),
    },
    // 网页登录窗口（D114，§6.9）：给打开这个页面的设备（privweb 按 TCP 连接填地址，server.rs 的 dispatch）、关掉
    Route {
        path: "/api/portal_open",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::PortalOpen { peer: None })),
    },
    Route {
        path: "/api/portal_done",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::PortalDone)),
    },
    Route {
        path: "/api/node_rename",
        verb: Verb::Post,
        build: |b| body::<Rename>(b).and_then(|x| n(Request::NodeRename { id: x.id, name: x.name })),
    },
    Route {
        path: "/api/node_delete",
        verb: Verb::Post,
        build: |b| body::<Id>(b).and_then(|x| n(Request::NodeDelete { id: x.id })),
    },
    Route {
        path: "/api/group_rename",
        verb: Verb::Post,
        build: |b| body::<Rename>(b).and_then(|x| n(Request::GroupRename { id: x.id, name: x.name })),
    },
    Route {
        path: "/api/group_delete",
        verb: Verb::Post,
        build: |b| body::<Id>(b).and_then(|x| n(Request::GroupDelete { id: x.id })),
    },
    Route {
        path: "/api/group_select",
        verb: Verb::Post,
        build: |b| body::<GroupSelect>(b).and_then(|x| n(Request::GroupSelect { id: x.id, node: x.node })),
    },
    Route { path: "/api/new_exit", verb: Verb::Post, build: |b| body::<Empty>(b).and_then(|_| n(Request::NewExit)) },
    Route {
        path: "/api/uplink_mac_renew",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::UplinkMacRenew)),
    },
    // 设备（D131）：在线设备和拉黑名单、改名和拉黑。「这台设备」按 TCP 连接的对端判断（server.rs 的 dispatch）
    Route {
        path: "/api/devices",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::Devices { peer: None })),
    },
    // 配置备份（S-2，D133）：都要算一次 Argon2，按口令请求限并发
    Route {
        path: "/api/backup_export",
        verb: Verb::Post,
        build: |b| body::<Password>(b).and_then(|x| p(Request::BackupExport { password: x.password })),
    },
    Route {
        path: BACKUP_RESTORE,
        verb: Verb::Post,
        build: |b| {
            body::<BackupRestore>(b).and_then(|x| {
                p(Request::BackupRestore { data: x.data, password: x.password, apply: x.apply, peer: None })
            })
        },
    },
    Route {
        path: "/api/device_set",
        verb: Verb::Post,
        build: |b| {
            body::<DeviceSet>(b)
                .and_then(|x| n(Request::DeviceSet { mac: x.mac, name: x.name, blocked: x.blocked, peer: None }))
        },
    },
    // 给设备指定线路（D148）；没有 chain 就是改回跟随当前线路
    Route {
        path: "/api/device_line",
        verb: Verb::Post,
        build: |b| body::<DeviceLine>(b).and_then(|x| n(Request::DeviceLine { mac: x.mac, chain: x.chain })),
    },
    Route {
        path: "/api/chain_put",
        verb: Verb::Post,
        build: |b| body::<ChainPut>(b).and_then(|x| n(Request::ChainPut { id: x.id, name: x.name, hops: x.hops })),
    },
    Route {
        path: "/api/split_set",
        verb: Verb::Post,
        build: |b| body::<SplitSet>(b).and_then(|x| n(Request::SplitSet { rules: x.rules })),
    },
    Route {
        path: "/api/chain_delete",
        verb: Verb::Post,
        build: |b| body::<Id>(b).and_then(|x| n(Request::ChainDelete { id: x.id })),
    },
    // 引擎升级（§14.1）：检查（经隧道拉清单）和安装都要用户点；会联网、会改东西，都是 POST
    Route {
        path: "/api/engine_check",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::EngineCheck)),
    },
    Route {
        path: "/api/engine_install",
        verb: Verb::Post,
        build: |b| {
            body::<EngineInstall>(b).and_then(|x| n(Request::EngineInstall { version: x.version, counter: x.counter }))
        },
    },
    // 固件升级（§14.2、D96）：检查（经隧道拉固件清单）、安装（界面先请用户确认，最后设备重启）都要用户点；
    // 看过重启以后的"已升级到 …"以后清掉它。都是 POST
    Route {
        path: "/api/firmware_check",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::FirmwareCheck)),
    },
    Route {
        path: "/api/firmware_install",
        verb: Verb::Post,
        build: |b| {
            body::<EngineInstall>(b)
                .and_then(|x| n(Request::FirmwareInstall { version: x.version, counter: x.counter }))
        },
    },
    Route {
        path: "/api/firmware_ack",
        verb: Verb::Post,
        build: |b| body::<Empty>(b).and_then(|_| n(Request::FirmwareAck)),
    },
    // 隧道程序的安全更新自动安装（§14.3、D97）：存在配置里。每天的检查在 privd 里，界面没有触发它的路由
    Route {
        path: "/api/set_auto_update",
        verb: Verb::Post,
        build: |b| body::<SetAutoUpdate>(b).and_then(|x| n(Request::SetAutoUpdate { security: x.security })),
    },
    // 按浏览器的时间校准设备的时钟（§6.6、D85）：只在开机以来还没经隧道对上时 privd 才接受
    // Tailscale / Headscale 节点（§9、D86）：表单的内容，预授权密钥只在请求体里
    Route {
        path: "/api/tailscale_add",
        verb: Verb::Post,
        build: |b| body::<TailscaleAdd>(b).and_then(|x| n(Request::TailscaleAdd { node: x.node, apply: x.apply })),
    },
    // OpenConnect 节点（§9、D121）：表单的内容，账号只在请求体里
    Route {
        path: "/api/openconnect_add",
        verb: Verb::Post,
        build: |b| {
            body::<OpenconnectAdd>(b)
                .and_then(|x| n(Request::OpenconnectAdd { node: x.node, apply: x.apply, bootstrap: x.bootstrap }))
        },
    },
    Route {
        path: "/api/set_time",
        verb: Verb::Post,
        build: |b| body::<SetTime>(b).and_then(|x| n(Request::SetTime { unix_ms: x.unix_ms })),
    },
    // 自己的回显地址（D136，"系统"页的"自己的服务器"）：url 是 null 或空的就是清除
    Route {
        path: "/api/set_echo",
        verb: Verb::Post,
        build: |b| body::<SetEcho>(b).and_then(|x| n(Request::SetEcho { url: x.url })),
    },
];

pub fn find(path: &str) -> Option<&'static Route> {
    ROUTES.iter().find(|r| r.path == path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use privd::daemon::{class, Class};

    /// 每个路由都给一个合法的请求体，看拼出来的请求
    fn sample(path: &str) -> &'static str {
        match path {
            "/api/init" => r#"{"method":"device","password":"x"}"#,
            "/api/login" | "/api/unlock" => r#"{"password":"x"}"#,
            "/api/rekey" => r#"{"password":"a","new_password":"b","method":"passphrase"}"#,
            "/api/wipe" => r#"{}"#,
            "/api/duress_set" => r#"{"password":"a","duress":"b"}"#,
            "/api/duress_clear" => r#"{"password":"a"}"#,
            "/api/lockdown" => r#"{"on":true}"#,
            "/api/switch_line" => r#"{"chain":"c1"}"#,
            "/api/import" => r#"{"input":"ss://x"}"#,
            "/api/update_subscription" => r#"{"id":"s"}"#,
            "/api/subscription_set" => r#"{"id":"s","auto_update":false}"#,
            "/api/set_uplink" => r#"{"addr":{"mode":"dhcp"}}"#,
            "/api/wifi_set" => r#"{"ssid":"a","password":"12345678"}"#,
            "/api/wifi_join" => r#"{}"#,
            "/api/wlup_scan" => r#"{}"#,
            "/api/wlup_connect" => r#"{"ssid":"a","key":"12345678"}"#,
            "/api/wlup_forget" => r#"{"ssid":"a"}"#,
            "/api/portal_open" | "/api/portal_done" | "/api/new_exit" | "/api/uplink_mac_renew" | "/api/devices" => {
                r#"{}"#
            }
            "/api/device_set" => r#"{"mac":"02:00:00:00:00:01","name":"phone","blocked":true}"#,
            "/api/device_line" => r#"{"mac":"02:00:00:00:00:01","chain":"c1"}"#,
            "/api/backup_export" => r#"{"password":"x"}"#,
            "/api/backup_restore" => r#"{"data":"TUFTSw==","password":"x","apply":false}"#,
            "/api/node_rename" | "/api/group_rename" => r#"{"id":"a","name":"b"}"#,
            "/api/node_delete" | "/api/group_delete" | "/api/chain_delete" => r#"{"id":"a"}"#,
            "/api/group_select" => r#"{"id":"a","node":"n"}"#,
            "/api/chain_put" => r#"{"name":"a","hops":["g"]}"#,
            "/api/split_set" => r#"{"rules":[{"name":"a","chain":"c1","suffixes":["example.com"]}]}"#,
            "/api/engine_check" => r#"{}"#,
            "/api/engine_install" => r#"{"version":"1.14.5-mask","counter":3}"#,
            "/api/firmware_check" | "/api/firmware_ack" => r#"{}"#,
            "/api/firmware_install" => r#"{"version":"25.12.6-mask.2","counter":2}"#,
            "/api/set_auto_update" => r#"{"security":true}"#,
            "/api/set_language" => r#"{"lang":"en"}"#,
            "/api/set_time" => r#"{"unix_ms":1795262400000}"#,
            "/api/set_echo" => r#"{"url":"http://198.51.100.20/"}"#,
            "/api/tailscale_add" => r#"{"node":{"control_url":"https://hs.example.com","auth_key":"k"},"apply":true}"#,
            "/api/openconnect_add" => r#"{"node":{"server":"vpn.example.com","username":"u","password":"p"}}"#,
            _ => "",
        }
    }

    #[test]
    fn every_route_maps_to_a_web_allowed_request() {
        let public = ["/api/status", "/api/init", "/api/login", "/api/unlock", "/api/set_language"];
        for r in ROUTES {
            let (req, cost) = (r.build)(sample(r.path).as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", r.path));
            let want = if public.contains(&r.path) { Class::Public } else { Class::Session };
            assert_eq!(class(&req), want, "{}", r.path);
            // 路由的名字就是 privd 请求的 cmd：一张表看得明白
            let cmd = serde_json::to_value(&req).unwrap()["cmd"].as_str().unwrap().to_string();
            assert_eq!(format!("/api/{cmd}"), r.path);
            let pw = [
                "/api/init",
                "/api/login",
                "/api/unlock",
                "/api/rekey",
                "/api/duress_set",
                "/api/duress_clear",
                "/api/backup_export",
                BACKUP_RESTORE,
            ]
            .contains(&r.path);
            assert_eq!(cost == Cost::Password, pw, "{}", r.path);
            assert_eq!(r.verb == Verb::Get, ["/api/status", "/api/view"].contains(&r.path), "{}: GET 只读", r.path);
        }
        assert_eq!(ROUTES.len(), 51);
        // 只有 root 能做的请求没有路由
        for root in ["model", "apply", "audit", "engine", "subscription_check"] {
            assert!(find(&format!("/api/{root}")).is_none(), "{root}");
        }
        // 路由表里只有 /api/ 下面、转给 privd 的请求：许可声明（/licenses.txt，D94）和证书指纹由 server.rs 直接回答
        assert!(ROUTES.iter().all(|r| r.path.starts_with("/api/")));
        for own in ["/licenses.txt", "/api/certificate"] {
            assert!(find(own).is_none(), "{own}");
        }
    }

    #[test]
    fn bodies_are_strict() {
        let login = find("/api/login").unwrap();
        // 不能自己选 cmd，不能夹带别的字段，类型不对也不行
        for bad in [
            r#"{"password":"x","cmd":"apply"}"#,
            r#"{"password":"x","session":"y"}"#,
            r#"{"password":1}"#,
            r#"{}"#,
            "not json",
            r#"["password"]"#,
        ] {
            assert_eq!((login.build)(bad.as_bytes()).err(), Some("bad_request"), "{bad}");
        }
        assert!((find("/api/view").unwrap().build)(br#"{"x":1}"#).is_err());
        assert!((find("/api/view").unwrap().build)(b"").is_ok(), "GET 没有请求体");
        // 带口令的清除算一次口令检查，带会话不带口令的不算
        let wipe = find("/api/wipe").unwrap();
        assert_eq!((wipe.build)(br#"{"password":"x"}"#).unwrap().1, Cost::Password);
        assert_eq!((wipe.build)(b"{}").unwrap().1, Cost::Normal);
        let up = find("/api/set_uplink").unwrap();
        assert!((up.build)(br#"{"addr":{"mode":"pppoe","username":"u","password":"p","x":1}}"#).is_err());
        assert!((find("/api/import").unwrap().build)(br#"{"input":"x","chain":false,"evil":1}"#).is_err());
        let ss = find("/api/subscription_set").unwrap();
        for bad in [r#"{"id":"s"}"#, r#"{"id":"s","auto_update":"no"}"#, r#"{"id":"s","auto_update":true,"url":"x"}"#] {
            assert!((ss.build)(bad.as_bytes()).is_err(), "{bad}");
        }
        let ts = find("/api/tailscale_add").unwrap();
        for bad in [
            r#"{"node":{"control_url":"https://h","auth_key":"k","x":1}}"#,
            r#"{"node":{"control_url":"https://h"}}"#,
            r#"{"node":{"control_url":"https://h","auth_key":"k"},"cmd":"apply"}"#,
            r#"{"node":{"control_url":"https://h","auth_key":"k","servers":[{"host":"h","address":"nope"}]}}"#,
        ] {
            assert!((ts.build)(bad.as_bytes()).is_err(), "{bad}");
        }
        let oc = find("/api/openconnect_add").unwrap();
        for bad in [
            r#"{"node":{"server":"s","username":"u","password":"p","x":1}}"#,
            r#"{"node":{"server":"s","username":"u"}}"#,
            r#"{"node":{"server":"s","username":"u","password":"p"},"cmd":"apply"}"#,
        ] {
            assert!((oc.build)(bad.as_bytes()).is_err(), "{bad}");
        }
        let echo = find("/api/set_echo").unwrap();
        assert!((echo.build)(br#"{"url":null}"#).is_ok());
        for bad in [r#"{"url":1}"#, r#"{"url":["http://h/"]}"#, r#"{"url":"http://h/","cmd":"apply"}"#] {
            assert!((echo.build)(bad.as_bytes()).is_err(), "{bad}");
        }
        let st = find("/api/set_time").unwrap();
        for bad in [r#"{"unix_ms":"1"}"#, r#"{"unix_ms":1.5}"#, r#"{}"#, r#"{"unix_ms":1,"x":1}"#] {
            assert!((st.build)(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
