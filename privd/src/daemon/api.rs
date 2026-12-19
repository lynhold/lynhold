//! 控制接口：unix socket，一行 JSON 请求，一行 JSON 响应（§11.1、§12.3）。
//!
//! 请求是 `{"cmd": ..., 其他字段}`，可以再带一个 `"session": "<令牌>"`。
//!
//! 谁在 socket 上（SO_PEERCRED，每个连接都认）：
//! - root：本机管理员（`privd ctl`、测试），什么都能做，不需要会话；
//! - privweb 的 uid（`--web-uid`，socket 是 root:<它的组> 0660）：按 `gate` 的表把关；
//! - 别的 uid：一律拒绝（forbidden）。不设 `--web-uid` 时 socket 是 0600，只有 root。
//!
//! 认证、会话、胁迫口令、密钥解包都在 privd 里做，privweb 不保存凭据（D63）：拿到 socket 不等于拿到权限。

use super::{auth, Daemon, State, Status, TxnError};
use crate::check::Issue;
use crate::model::Model;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 一个请求最多多大。备份恢复（S-2）的请求带着整个备份文件（base64，backup::MAX_BYTES 的 4/3 左右）；
/// privweb 是唯一面向网络的客户端，其他请求它只放 256 KiB，带口令的请求同时最多两个（privweb 的 limits）
const MAX_REQUEST: u64 = 4 << 20;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WEB_CONNS: usize = 32;
const MAX_ROOT_CONNS: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// 整份配置（含凭据）：只有 root
    Model,
    /// 给管理界面的视图（view.rs）：只有允许给的字段，没有任何凭据
    View,
    /// 给管理界面的窄修改（edit.rs），每个都是一次配置事务
    NodeRename {
        id: String,
        name: String,
    },
    NodeDelete {
        id: String,
    },
    GroupRename {
        id: String,
        name: String,
    },
    GroupDelete {
        id: String,
    },
    /// 管理界面的语言（zh、en）：存在设备上（不加密，和 WiFi 一样不在数据模型里），浏览器里什么都不存。
    /// 还没初始化时谁都能设（首次启动向导第一步），之后要会话
    SetLanguage {
        lang: String,
    },
    /// 改 WiFi 的 SSID 和密码（wifi.rs）：先回复，过一会儿才生效，没人从新 WiFi 连上来就改回去
    /// 每一项都可以不给（D125，见 wifi::Daemon::wifi_set）
    WifiSet {
        #[serde(default)]
        ssid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        /// 兼容老设备（WPA2/WPA3 过渡模式）
        #[serde(default)]
        compat: Option<bool>,
        /// 国家代码（W1）
        #[serde(default)]
        country: Option<String>,
        /// 射频（W2）
        #[serde(default)]
        radios: Option<Vec<super::wifi::RadioSetting>>,
    },
    /// 加入 WiFi 的二维码要的名称和密码（W4）
    WifiJoin,
    /// WiFi 上联（§6.8，wlup.rs）：扫描附近的网络
    WlupScan,
    /// WiFi 上联：连这个网络（记住它，上联改用 WiFi）。先回复、在后台连，结果看视图的 wlup
    WlupConnect {
        ssid: String,
        /// 开放网络不给
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        hidden: bool,
    },
    /// WiFi 上联：忘记这个网络
    WlupForget {
        ssid: String,
    },
    /// 需要网页登录的上联（D114，§6.9）：给发请求的这台设备打开登录窗口。`peer` 是管理界面连接的对端地址，由 privweb
    /// 按 TCP 连接填（浏览器的请求体里给不了）；本机 root 的命令行自己给
    PortalOpen {
        #[serde(default)]
        peer: Option<std::net::IpAddr>,
    },
    /// 关掉登录窗口（界面上的"完成"）
    PortalDone,
    /// 换个出口 IP（D130）：当前线路的出口群组改用下一个节点
    NewExit,
    /// 上联 MAC 重新生成（D130）：正在用的上联口换一个新的随机 MAC
    UplinkMacRenew,
    /// 设备页（D131）：在线设备和拉黑的设备。`peer` 和 PortalOpen 的一样由 privweb 按 TCP 连接填，标出"这台设备"
    Devices {
        #[serde(default)]
        peer: Option<std::net::IpAddr>,
    },
    /// 改一台设备的名字、拉黑或者取消（D131）。不给 name 就是没有名字；`peer` 同上（不能拉黑发请求的这一台）
    DeviceSet {
        mac: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        blocked: bool,
        #[serde(default)]
        peer: Option<std::net::IpAddr>,
    },
    /// 给一台设备指定线路（D148）；不给 chain 就是改回跟随当前线路
    DeviceLine {
        mac: String,
        #[serde(default)]
        chain: Option<String>,
    },
    /// 导出加密的配置备份（S-2，D133）：管理员口令对了，用它加密现在的配置
    BackupExport {
        password: String,
    },
    /// 从备份恢复（S-2，D133）：`data` 是 base64 的文件内容，`password` 是做备份时的管理员口令；apply 为 false 时只返回
    /// 摘要。`peer` 和 DeviceSet 的一样由 privweb 按 TCP 连接填：这台设备不会被备份里的拉黑名单关在外面
    BackupRestore {
        data: String,
        password: String,
        #[serde(default)]
        apply: bool,
        #[serde(default)]
        peer: Option<std::net::IpAddr>,
    },
    /// 群组固定用一个节点；不给 node 就改回自动（最低延迟）
    GroupSelect {
        id: String,
        #[serde(default)]
        node: Option<String>,
    },
    /// 群组只用实测从这些国家出去的节点（D127）；空的是不限
    GroupCountries {
        id: String,
        countries: Vec<String>,
    },
    /// 建一条线路（不给 id）或者整条换掉一条（给 id）
    ChainPut {
        #[serde(default)]
        id: Option<String>,
        name: String,
        hops: Vec<String>,
    },
    ChainDelete {
        id: String,
    },
    SwitchLine {
        chain: String,
    },
    Apply {
        model: Box<Model>,
    },
    Lockdown {
        on: bool,
    },
    Engine {
        action: String,
    },
    Recover,
    Audit {
        paused: bool,
    },
    /// 首次启动：选解锁方式、设管理员口令（§11.7）
    Init {
        method: super::vault::Method,
        password: String,
    },
    Unlock {
        password: String,
    },
    /// 登录：口令对了返回一个会话（§12.3）
    Login {
        password: String,
    },
    /// 登出：去掉请求里带的那个会话
    Logout,
    Lock,
    /// 换管理员口令和/或解锁方式
    Rekey {
        password: String,
        new_password: String,
        method: super::vault::Method,
    },
    /// 设置或更换胁迫口令（D37、D134）：要管理员口令
    DuressSet {
        password: String,
        duress: String,
    },
    /// 删除胁迫口令（换成随机占位）：要管理员口令
    DuressClear {
        password: String,
    },
    /// 紧急清除（S7）。带着有效的会话时不要口令（界面上"按住 3 秒"的按钮）；没有会话时要管理员口令
    Wipe {
        #[serde(default)]
        password: Option<String>,
    },
    /// 一键导入（D41）：分享链接、订阅地址或配置文件内容
    Import {
        input: String,
        #[serde(default)]
        name: Option<String>,
        /// 顺便建一条单跳线路
        #[serde(default = "yes")]
        chain: bool,
        /// false：只返回预览
        #[serde(default)]
        apply: bool,
        /// 首次配置时用户同意了这一次引导解析（D76）：直接解析域名、拉一次订阅。只在"未配置"状态下可用
        #[serde(default)]
        bootstrap: bool,
        /// 应用时顺便改用导入建的线路，在同一个事务里：事务核对的就是这条新线路。当前线路断着时只有这样导入
        /// 得进来（不这样的话事务核对的是断着的当前线路，一定回滚）
        #[serde(default)]
        use_line: bool,
        /// OpenVPN 的账号（D121）：`.ovpn` 有 `auth-user-pass`、没内嵌账号时填
        #[serde(default)]
        account: Option<super::Account>,
    },
    /// 上联口拿地址的方式（D75）。还没有配置时先记在内存里、立刻生效，第一份配置建好时并进去（D76）
    SetUplink {
        /// 不给就是平台的第一个上联口
        #[serde(default)]
        dev: Option<String>,
        addr: crate::model::UplinkAddr,
    },
    UpdateSubscription {
        id: String,
        #[serde(default)]
        apply: bool,
    },
    /// 订阅的定时更新开还是关（D89，窄修改）
    SubscriptionSet {
        id: String,
        auto_update: bool,
    },
    /// 整张分流规则表换掉（D99，窄修改，配置事务）
    SplitSet {
        rules: Vec<super::edit::SplitInput>,
    },
    /// 立即按定时更新的规则检查一次（D89，测试和排查用，只有 root）：给了 id 就检查它，不给就检查所有开着定时更新的订阅
    SubscriptionCheck {
        #[serde(default)]
        id: Option<String>,
    },
    /// 引擎有没有新版本（§14.1、D84）：经隧道拉清单、验签
    EngineCheck,
    /// 安装检查到的那个版本：后台进行，进度在状态的 engine_upgrade 里
    EngineInstall {
        version: String,
        counter: u64,
    },
    /// 固件有没有新版本（§14.2、D96）：经隧道拉固件清单、验签
    FirmwareCheck,
    /// 安装检查到的那个固件（界面先请用户确认：设备重启、断网）：后台进行，进度在状态的 firmware_upgrade 里，
    /// 最后执行 sysupgrade、设备重启
    FirmwareInstall {
        version: String,
        counter: u64,
    },
    /// 用户看过重启以后的"已升级到 …"了：清掉它（状态的 firmware_upgrade 是 done 时）
    FirmwareAck,
    /// 隧道程序的安全更新自动安装开还是关（D97，"系统"页，存在配置里）
    SetAutoUpdate {
        security: bool,
    },
    /// 立即按每天检查的规则检查一次（D97，测试和排查用，只有 root）：引擎的安全更新按开关自动装
    UpdateCheck,
    /// 按管理员浏览器的时间校准设备的时钟（D85）：只在开机以来还没经隧道对上时可以
    SetTime {
        unix_ms: i64,
    },
    /// 立即经隧道对一次时（测试和排查用，只有 root）
    TimeSync,
    /// 设、清自己的回显地址（D136，"系统"页的"自己的服务器"）：健康检查、出口 IP、对时都用它；空的或者没有就是不用
    SetEcho {
        #[serde(default)]
        url: Option<String>,
    },
    /// 加一个 Tailscale / Headscale 节点（D86）：表单的内容；apply 为 false 时只返回预览
    TailscaleAdd {
        node: super::tailscale::TailscaleNode,
        #[serde(default)]
        apply: bool,
    },
    /// 加一个 OpenConnect 节点（D121）：表单的内容；apply 为 false 时只返回预览。首次配置、服务器是域名时
    /// `bootstrap` 为真表示用户同意做一次引导解析
    OpenconnectAdd {
        node: super::openconnect::OpenconnectNode,
        #[serde(default)]
        apply: bool,
        #[serde(default)]
        bootstrap: bool,
    },
    /// 测试钩子（D88，只在测试构建里、只有 root）：经真的派生路径在沙箱里跑一个探针（sandbox/probe.rs）
    #[cfg(feature = "test-hooks")]
    SandboxProbe {
        name: String,
    },
}

fn yes() -> bool {
    true
}

#[derive(Debug, Default, Serialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    /// 没登录的 privweb 只能看到这个（锁定页、首次启动向导要的那几项）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_status: Option<PublicStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<Model>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<Box<super::view::View>>,
    /// chain_put：线路的 id
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// 窄修改被拒绝时：谁在用它
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<super::edit::Ref>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<Issue>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rolled_back: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import: Option<super::import::ImportPreview>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<crate::parse::Skipped>,
    /// bootstrap_required：引导解析要联系谁（D76，界面据此请用户同意）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<Box<super::boot::BootstrapPlan>>,
    /// init、login、unlock 成功时：新会话的令牌。只出现这一次，privd 自己只记它的哈希
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// wifi_set：多久以后生效、多久里要从新 WiFi 连上来
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi: Option<super::wifi::WifiPlan>,
    /// wifi_join：名称、密码、加密方式（W4）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi_join: Option<super::wifi::WifiJoin>,
    /// engine_check：有新版本时是它（没有就是 null，"已是最新"）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_check: Option<EngineCheck>,
    /// firmware_check：有新固件时是它（没有就是 null，"已是最新"）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_check: Option<FirmwareCheck>,
    /// time_sync：这次对时问了谁、各自的回答、结果
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<super::clock::TimeRound>,
    /// subscription_check：每个订阅这次检查的结果（D89）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_check: Option<Vec<super::subupdate::Report>>,
    /// update_check：每一项（引擎、固件）这次检查的结果（D97）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_check: Option<Vec<super::updates::Report>>,
    /// devices：设备页（D131）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<super::devices::DevicesView>,
    /// backup_export：base64 的备份文件（S-2，D133）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    /// backup_restore：备份里有多少节点、线路……
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_summary: Option<super::backup::BackupSummary>,
    /// wlup_scan：附近的网络
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wlup_scan: Option<Vec<super::wlup::ScanNet>>,
    /// sandbox_probe（测试钩子）：探针的结果
    #[cfg(feature = "test-hooks")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_probe: Option<super::import::ProbeReport>,
}

/// engine_check 的回复
#[derive(Debug, Clone, Serialize)]
pub struct EngineCheck {
    pub available: Option<super::upgrade::Available>,
}

/// firmware_check 的回复
#[derive(Debug, Clone, Serialize)]
pub struct FirmwareCheck {
    pub available: Option<super::firmware::FirmwareAvailable>,
}

/// 状态的公开部分：没有出口 IP、进程号、线路名，原因只给错误码。
#[derive(Debug, Clone, Serialize)]
pub struct PublicStatus {
    pub state: State,
    /// 原因的错误码部分（冒号前面），没有细节
    pub reason: String,
    pub initialized: bool,
    pub unlock_method: Option<super::vault::Method>,
    pub uplink_up: bool,
    pub bootstrap: bool,
    /// 紧急断网（lockdown）开着
    pub locked: bool,
    /// 管理界面的语言（锁定页、登录页、向导要用；不是机密）
    pub language: Option<String>,
    /// 能不能用设备绑定、不能用的原因（码）：首次启动向导据此改用口令解锁（D81）
    pub device_unlock_available: bool,
    pub device_unlock_reason: String,
    /// 紧急清除没能删掉 TPM 里的设备密钥
    pub device_key_remaining: bool,
}

impl PublicStatus {
    fn of(st: &Status) -> PublicStatus {
        let code: String = st.reason.chars().take_while(|c| c.is_ascii_lowercase() || *c == '_').collect();
        PublicStatus {
            state: st.state,
            reason: code,
            initialized: st.unlock_method.is_some(),
            unlock_method: st.unlock_method,
            uplink_up: st.uplink_up,
            bootstrap: st.bootstrap,
            locked: st.locked,
            language: st.language.clone(),
            device_unlock_available: st.device_unlock_available,
            device_unlock_reason: st.device_unlock_reason.clone(),
            device_key_remaining: st.device_key_remaining,
        }
    }
}

fn preview(d: &Daemon, r: Result<super::import::ImportPreview, TxnError>) -> Response {
    match r {
        Ok(p) => Response { ok: true, status: Some(d.status()), import: Some(p), ..Default::default() },
        Err(e) => result(d, Err(e)),
    }
}

fn result(d: &Daemon, r: Result<(), TxnError>) -> Response {
    match r {
        Ok(()) => Response { ok: true, status: Some(d.status()), ..Default::default() },
        Err(e) => Response {
            ok: false,
            status: Some(d.status()),
            error: Some(e.code),
            issues: e.issues,
            rolled_back: e.rolled_back,
            skipped: e.skipped,
            bootstrap: e.bootstrap,
            refs: e.refs,
            ..Default::default()
        },
    }
}

/// 成功时带上新会话的令牌
fn with_session(d: &Daemon, r: Result<String, TxnError>) -> Response {
    match r {
        Ok(token) => Response { session: Some(token), ..result(d, Ok(())) },
        Err(e) => result(d, Err(e)),
    }
}

fn refused(code: &str) -> Response {
    Response { ok: false, error: Some(code.into()), ..Default::default() }
}

/// socket 另一头是谁
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// root：本机管理员
    Root,
    /// 管理界面的网关 privweb
    Web,
}

/// 按对端的 uid 分类；不认识的 uid 返回 None（拒绝）。
pub fn classify_peer(uid: Option<u32>, web_uid: Option<u32>) -> Option<Peer> {
    match uid {
        Some(0) => Some(Peer::Root),
        Some(u) if web_uid == Some(u) => Some(Peer::Web),
        _ => None,
    }
}

/// 请求的三类（§12.3）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// 没登录也可以（锁定页、首次启动向导）：status（只给公开部分）、init、login、unlock
    Public,
    /// 要有效的会话
    Session,
    /// 测试和调试用的，只有 root 能用，带着会话也不行
    RootOnly,
}

pub fn class(r: &Request) -> Class {
    match r {
        Request::Status
        | Request::Init { .. }
        | Request::Login { .. }
        | Request::Unlock { .. }
        | Request::SetLanguage { .. } => Class::Public,
        // 整份配置（读或者换掉）也只有 root：界面用 view 和窄修改，拿不到凭据，也不能一次换掉整份配置
        Request::Audit { .. }
        | Request::Engine { .. }
        | Request::Model
        | Request::Apply { .. }
        | Request::TimeSync
        | Request::UpdateCheck
        | Request::SubscriptionCheck { .. } => Class::RootOnly,
        #[cfg(feature = "test-hooks")]
        Request::SandboxProbe { .. } => Class::RootOnly,
        Request::View
        | Request::NodeRename { .. }
        | Request::NodeDelete { .. }
        | Request::GroupRename { .. }
        | Request::GroupDelete { .. }
        | Request::GroupSelect { .. }
        | Request::NewExit
        | Request::UplinkMacRenew
        | Request::Devices { .. }
        | Request::DeviceSet { .. }
        | Request::DeviceLine { .. }
        | Request::BackupExport { .. }
        | Request::BackupRestore { .. }
        | Request::GroupCountries { .. }
        | Request::WifiSet { .. }
        | Request::WifiJoin
        | Request::WlupScan
        | Request::WlupConnect { .. }
        | Request::WlupForget { .. }
        | Request::PortalOpen { .. }
        | Request::PortalDone
        | Request::ChainPut { .. }
        | Request::ChainDelete { .. }
        | Request::SwitchLine { .. }
        | Request::Lockdown { .. }
        | Request::Recover
        | Request::Lock
        | Request::Rekey { .. }
        | Request::DuressSet { .. }
        | Request::DuressClear { .. }
        | Request::Wipe { .. }
        | Request::Import { .. }
        | Request::SetUplink { .. }
        | Request::UpdateSubscription { .. }
        | Request::SubscriptionSet { .. }
        | Request::SplitSet { .. }
        | Request::EngineCheck
        | Request::EngineInstall { .. }
        | Request::FirmwareCheck
        | Request::FirmwareInstall { .. }
        | Request::FirmwareAck
        | Request::SetAutoUpdate { .. }
        | Request::SetTime { .. }
        | Request::SetEcho { .. }
        | Request::TailscaleAdd { .. }
        | Request::OpenconnectAdd { .. }
        | Request::Logout => Class::Session,
    }
}

/// 把关：root 什么都能做；privweb 没有有效的会话时只能做 Public 的，而且回复里只有公开的状态；
/// RootOnly 的永远不行。会话不对（没带、过期、不认识）一律是 auth_required。
fn gate(d: &Arc<Daemon>, peer: Peer, session: Option<&str>, req: Request) -> Response {
    // 会话只要带了就查（顺便刷新空闲时间）；没带不查
    let authed = session.is_some_and(|t| d.session_valid(t));
    // 经管理界面来的已登录请求：改过的 WiFi 有人连得上，算确认（wifi.rs）。先确认再处理：这个请求本身
    // 又改了一次 WiFi 时，备份的是刚确认过的那份。本机 root 的命令行不算：它不经过 WiFi
    if peer == Peer::Web && authed {
        d.wifi_touch();
    }
    let r = if peer == Peer::Web {
        match class(&req) {
            Class::RootOnly => return refused("forbidden"),
            Class::Session if !authed => return refused("auth_required"),
            // 语言：还没初始化时（向导第一步）谁都能设，之后要会话
            Class::Public if !authed && matches!(req, Request::SetLanguage { .. }) && d.initialized() => {
                return refused("auth_required")
            }
            Class::Public if !authed => {
                let mut r = handle(d, peer, req, None);
                // 没登录：完整的状态换成公开的部分
                r.public_status = r.status.take().map(|s| PublicStatus::of(&s));
                r
            }
            _ => handle(d, peer, req, session.filter(|_| authed)),
        }
    } else {
        handle(d, peer, req, session.filter(|_| authed))
    };
    // 刚经管理界面登录上（init、login、unlock 给了会话）也算
    if peer == Peer::Web && r.session.is_some() {
        d.wifi_touch();
    }
    r
}

/// `session`：请求带着的、已经核对过的有效会话。`peer`：socket 另一头是谁（SO_PEERCRED）
fn handle(d: &Arc<Daemon>, peer: Peer, req: Request, session: Option<&str>) -> Response {
    match req {
        Request::Status => {
            let mut st = d.status();
            // 当前吞吐（D129）要问引擎：只给登录了的界面和本机的命令行，没登录的询问不问
            if session.is_some() || peer == Peer::Root {
                st.tun_bytes = d.tunnel_bytes();
            }
            Response { ok: true, status: Some(st), ..Default::default() }
        }
        Request::Model => Response { ok: true, model: d.model(), ..Default::default() },
        Request::View => Response { ok: true, view: Some(Box::new(d.view())), ..Default::default() },
        Request::NodeRename { id, name } => result(d, d.node_rename(&id, &name)),
        Request::NodeDelete { id } => result(d, d.node_delete(&id)),
        Request::GroupRename { id, name } => result(d, d.group_rename(&id, &name)),
        Request::GroupDelete { id } => result(d, d.group_delete(&id)),
        Request::GroupSelect { id, node } => result(d, d.group_select(&id, node.as_deref())),
        Request::NewExit => result(d, d.new_exit()),
        Request::UplinkMacRenew => result(d, d.uplink_mac_renew()),
        Request::Devices { peer } => Response { devices: Some(d.devices(peer)), ..result(d, Ok(())) },
        Request::DeviceSet { mac, name, blocked, peer } => {
            result(d, d.device_set(&mac, name.as_deref(), blocked, peer))
        }
        Request::DeviceLine { mac, chain } => result(d, d.device_line(&mac, chain.as_deref())),
        Request::BackupExport { password } => match d.backup_export(&password) {
            Ok(b) => Response { backup: Some(b), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::BackupRestore { data, password, apply, peer } => {
            match d.backup_restore(&data, &password, apply, peer) {
                Ok(s) => Response { backup_summary: Some(s), ..result(d, Ok(())) },
                Err(e) => result(d, Err(e)),
            }
        }
        Request::GroupCountries { id, countries } => result(d, d.group_countries(&id, &countries)),
        Request::SetLanguage { lang } => result(d, d.set_language(&lang)),
        Request::WifiSet { ssid, password, compat, country, radios } => {
            match d.wifi_set(&super::wifi::WifiSettings { ssid, password, compat, country, radios }) {
                Ok(plan) => Response { wifi: Some(plan), ..result(d, Ok(())) },
                Err(e) => result(d, Err(e)),
            }
        }
        Request::WifiJoin => match d.wifi_join() {
            Ok(j) => Response { wifi_join: Some(j), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::WlupScan => match d.wlup_scan() {
            Ok(nets) => Response { wlup_scan: Some(nets), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::WlupConnect { ssid, key, hidden } => result(d, d.wlup_connect(&ssid, key.as_deref(), hidden)),
        Request::WlupForget { ssid } => result(d, d.wlup_forget(&ssid)),
        Request::PortalOpen { peer: Some(p) } => result(d, d.portal_open(p).map(|_| ())),
        Request::PortalOpen { peer: None } => refused("bad_request"),
        Request::PortalDone => result(d, d.portal_done()),
        Request::ChainDelete { id } => result(d, d.chain_delete(&id)),
        Request::ChainPut { id, name, hops } => match d.chain_put(id.as_deref(), &name, &hops) {
            Ok((id, issues)) => Response { id: Some(id), issues, ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::SwitchLine { chain } => result(d, d.switch_line(&chain)),
        Request::Apply { model } => result(d, d.apply(*model)),
        Request::Lockdown { on } => result(d, d.set_lockdown(on).map_err(TxnError::new)),
        Request::Engine { action } => result(d, d.engine_control(&action)),
        Request::Recover => result(d, d.recover()),
        Request::Audit { paused } => {
            d.set_audit_paused(paused);
            result(d, Ok(()))
        }
        Request::Init { method, password } => with_session(d, d.init(method, &password)),
        Request::Unlock { password } => with_session(d, d.unlock(&password)),
        Request::Login { password } => with_session(d, d.login(&password)),
        Request::Logout => match session {
            Some(t) => {
                d.logout(t);
                result(d, Ok(()))
            }
            None => refused("auth_required"),
        },
        Request::Lock => result(d, d.lock_now()),
        Request::Rekey { password, new_password, method } => result(d, d.rekey(&password, &new_password, method)),
        Request::DuressSet { password, duress } => result(d, d.duress_set(&password, Some(&duress))),
        Request::DuressClear { password } => result(d, d.duress_set(&password, None)),
        Request::Wipe { password } => result(d, d.wipe(password.as_deref(), session.is_some())),
        Request::Import { input, name, chain, apply, bootstrap, use_line, account } => {
            let how = if peer == Peer::Root { super::Confirm::OneShot } else { super::Confirm::Preview };
            let opts = super::ImportOpts { make_chain: chain, apply, bootstrap, use_line, account };
            preview(d, d.import(&input, name.as_deref(), opts, how))
        }
        Request::SetUplink { dev, addr } => result(d, d.set_uplink(dev.as_deref(), addr)),
        // 管理界面（privweb 的 uid）应用的只能是之前预览过的那一份；拉了就应用只给本机 root（D89）。按对端的 uid 分，
        // privweb 发什么字段都到不了 OneShot
        Request::UpdateSubscription { id, apply } => {
            let how = if peer == Peer::Root { super::Confirm::OneShot } else { super::Confirm::Preview };
            preview(d, d.update_subscription(&id, apply, how))
        }
        Request::SubscriptionSet { id, auto_update } => result(d, d.subscription_set(&id, auto_update)),
        Request::SplitSet { rules } => result(d, d.split_set(rules)),
        Request::SubscriptionCheck { id } => match d.subscription_check(id.as_deref()) {
            Ok(r) => Response { sub_check: Some(r), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::EngineCheck => match d.engine_check() {
            Ok(available) => Response { engine_check: Some(EngineCheck { available }), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::EngineInstall { version, counter } => result(d, d.engine_install(&version, counter)),
        Request::FirmwareCheck => match d.firmware_check() {
            Ok(available) => Response { firmware_check: Some(FirmwareCheck { available }), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::FirmwareInstall { version, counter } => result(d, d.firmware_install(&version, counter)),
        Request::FirmwareAck => result(d, d.firmware_ack()),
        Request::SetAutoUpdate { security } => result(d, d.set_auto_update(security)),
        Request::UpdateCheck => match d.update_check() {
            Ok(r) => Response { update_check: Some(r), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
        Request::SetTime { unix_ms } => result(d, d.set_time(unix_ms)),
        Request::SetEcho { url } => result(d, d.set_echo(url.as_deref())),
        Request::TailscaleAdd { node, apply } => preview(d, d.tailscale_add(node, apply)),
        Request::OpenconnectAdd { node, apply, bootstrap } => preview(d, d.openconnect_add(node, apply, bootstrap)),
        Request::TimeSync => match d.time_round() {
            Ok(round) if round.result == "synced" => Response { time: Some(round), ..result(d, Ok(())) },
            Ok(round) => {
                let code = round.result.clone();
                Response { time: Some(round), ..result(d, Err(TxnError::new(code))) }
            }
            Err(e) => result(d, Err(e)),
        },
        #[cfg(feature = "test-hooks")]
        Request::SandboxProbe { name } => match d.sandbox_probe(&name) {
            Ok(p) => Response { sandbox_probe: Some(p), ..result(d, Ok(())) },
            Err(e) => result(d, Err(e)),
        },
    }
}

/// 一行请求：JSON 对象，`session` 字段拿出来，其余按 Request 解析。
fn parse_line(line: &str) -> Result<(Option<String>, Request), String> {
    let mut v: serde_json::Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let Some(o) = v.as_object_mut() else { return Err("请求必须是 JSON 对象".into()) };
    let session = match o.remove("session") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(_) => return Err("session 必须是字符串".into()),
    };
    let req = serde_json::from_value(v).map_err(|e| e.to_string())?;
    Ok((session, req))
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn write_response(mut stream: &UnixStream, resp: &Response) {
    let mut out = serde_json::to_string(resp).unwrap();
    out.push('\n');
    let _ = stream.write_all(out.as_bytes());
}

fn serve_one(d: &Arc<Daemon>, peer: Peer, stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let mut line = String::new();
    let mut reader = BufReader::new((&stream).take(MAX_REQUEST));
    let resp = match reader.read_line(&mut line) {
        Ok(_) => match parse_line(&line) {
            Ok((session, req)) => gate(d, peer, session.as_deref(), req),
            Err(e) => Response { ok: false, error: Some(format!("bad_request: {e}")), ..Default::default() },
        },
        Err(e) => Response { ok: false, error: Some(format!("bad_request: {e}")), ..Default::default() },
    };
    write_response(&stream, &resp);
}

pub fn serve(d: Arc<Daemon>) -> Result<(), String> {
    let path = &d.cfg.socket;
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path).map_err(|e| format!("监听 {}：{e}", path.display()))?;
    // 有 privweb 时：root:<privweb 的组> 0660，privweb 连得上；连上以后每个请求还要过 gate。没有时只有 root
    match d.cfg.web_uid {
        Some(uid) => {
            std::os::unix::fs::chown(path, Some(0), Some(uid)).map_err(|e| format!("chown {}：{e}", path.display()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
        }
        None => fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?,
    }
    let web_conns = Arc::new(AtomicUsize::new(0));
    let root_conns = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let Some(peer) = classify_peer(auth::peer_uid(&stream), d.cfg.web_uid) else {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            write_response(&stream, &refused("forbidden"));
            continue;
        };
        let (counter, limit) = match peer {
            Peer::Web => (&web_conns, MAX_WEB_CONNS),
            Peer::Root => (&root_conns, MAX_ROOT_CONNS),
        };
        if counter.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < limit).then_some(n + 1)).is_err() {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            write_response(&stream, &refused("busy"));
            continue;
        }
        let guard = ConnGuard(counter.clone());
        let d = d.clone();
        // 事务可能要几十秒，每个连接一个线程，状态查询不会被挡住；并发线程数有上限且启动失败不 panic
        if let Err(e) = std::thread::Builder::new().name("api".into()).spawn(move || {
            let _guard = guard;
            serve_one(&d, peer, stream);
        }) {
            super::log(format!("API 处理线程启动失败：{e}"));
        }
    }
    Ok(())
}

/// 客户端：发一个请求，等响应（按 JSON 值返回，字段见 Response）。
pub fn ctl(socket: &Path, req: &Request, timeout: Duration) -> Result<serde_json::Value, String> {
    ctl_session(socket, req, None, timeout)
}

/// 同上，带一个会话的令牌（放在请求旁边的 `session` 字段里）。
pub fn ctl_session(
    socket: &Path,
    req: &Request,
    session: Option<&str>,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| format!("连不上 {}：{e}", socket.display()))?;
    s.set_read_timeout(Some(timeout)).ok();
    let mut v = serde_json::to_value(req).unwrap();
    if let (Some(t), Some(o)) = (session, v.as_object_mut()) {
        o.insert("session".into(), serde_json::Value::String(t.into()));
    }
    let mut text = v.to_string();
    text.push('\n');
    // 请求太大时服务端读到上限就回复并关闭，这里写会失败，但回复已经在了
    let _ = s.write_all(text.as_bytes());
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|e| format!("响应格式错误：{e}"))
}

/// 等到某个状态（或超时），返回最后看到的状态。
pub fn wait_state(socket: &Path, want: &str, timeout: Duration) -> Result<serde_json::Value, serde_json::Value> {
    let deadline = Instant::now() + timeout;
    loop {
        let last = ctl(socket, &Request::Status, Duration::from_secs(5))
            .map(|r| r["status"].clone())
            .unwrap_or(serde_json::Value::Null);
        if last["state"] == want {
            return Ok(last);
        }
        if Instant::now() >= deadline {
            return Err(last);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(text: &str) -> Request {
        parse_line(text).unwrap().1
    }

    #[test]
    fn peers_are_root_web_or_refused() {
        assert_eq!(classify_peer(Some(0), Some(1007)), Some(Peer::Root));
        assert_eq!(classify_peer(Some(1007), Some(1007)), Some(Peer::Web));
        assert_eq!(classify_peer(Some(1005), Some(1007)), None);
        assert_eq!(classify_peer(None, Some(1007)), None, "认不出对端：拒绝");
        assert_eq!(classify_peer(Some(1007), None), None, "没有 --web-uid：只有 root");
    }

    #[test]
    fn request_classes() {
        for (text, want) in [
            (r#"{"cmd":"status"}"#, Class::Public),
            (r#"{"cmd":"init","method":"device","password":"x"}"#, Class::Public),
            (r#"{"cmd":"login","password":"x"}"#, Class::Public),
            (r#"{"cmd":"unlock","password":"x"}"#, Class::Public),
            (r#"{"cmd":"audit","paused":true}"#, Class::RootOnly),
            (r#"{"cmd":"engine","action":"stop"}"#, Class::RootOnly),
            (r#"{"cmd":"model"}"#, Class::RootOnly),
            (r#"{"cmd":"view"}"#, Class::Session),
            (r#"{"cmd":"node_rename","id":"a","name":"b"}"#, Class::Session),
            (r#"{"cmd":"node_delete","id":"a"}"#, Class::Session),
            (r#"{"cmd":"group_rename","id":"a","name":"b"}"#, Class::Session),
            (r#"{"cmd":"group_delete","id":"a"}"#, Class::Session),
            (r#"{"cmd":"group_select","id":"a","node":"n"}"#, Class::Session),
            (r#"{"cmd":"group_select","id":"a"}"#, Class::Session),
            (r#"{"cmd":"new_exit"}"#, Class::Session),
            (r#"{"cmd":"uplink_mac_renew"}"#, Class::Session),
            (r#"{"cmd":"devices"}"#, Class::Session),
            (r#"{"cmd":"device_set","mac":"02:00:00:00:00:01","name":"tv"}"#, Class::Session),
            (r#"{"cmd":"device_set","mac":"02:00:00:00:00:01","blocked":true}"#, Class::Session),
            (r#"{"cmd":"device_line","mac":"02:00:00:00:00:01","chain":"c1"}"#, Class::Session),
            (r#"{"cmd":"device_line","mac":"02:00:00:00:00:01"}"#, Class::Session),
            (r#"{"cmd":"group_countries","id":"a","countries":["JP"]}"#, Class::Session),
            (r#"{"cmd":"wifi_set","ssid":"a","password":"12345678"}"#, Class::Session),
            (r#"{"cmd":"wifi_set","country":"DE"}"#, Class::Session),
            (r#"{"cmd":"wifi_join"}"#, Class::Session),
            (r#"{"cmd":"wlup_scan"}"#, Class::Session),
            (r#"{"cmd":"wlup_connect","ssid":"a","key":"12345678"}"#, Class::Session),
            (r#"{"cmd":"wlup_connect","ssid":"a","hidden":true}"#, Class::Session),
            (r#"{"cmd":"wlup_forget","ssid":"a"}"#, Class::Session),
            (r#"{"cmd":"set_language","lang":"en"}"#, Class::Public),
            (r#"{"cmd":"chain_put","name":"b","hops":["g"]}"#, Class::Session),
            (r#"{"cmd":"chain_delete","id":"a"}"#, Class::Session),
            (r#"{"cmd":"lock"}"#, Class::Session),
            (r#"{"cmd":"logout"}"#, Class::Session),
            (r#"{"cmd":"wipe"}"#, Class::Session),
            (r#"{"cmd":"recover"}"#, Class::Session),
            (r#"{"cmd":"lockdown","on":true}"#, Class::Session),
            (r#"{"cmd":"switch_line","chain":"c1"}"#, Class::Session),
            (r#"{"cmd":"import","input":"x"}"#, Class::Session),
            (r#"{"cmd":"update_subscription","id":"x"}"#, Class::Session),
            (r#"{"cmd":"subscription_set","id":"x","auto_update":false}"#, Class::Session),
            (r#"{"cmd":"split_set","rules":[]}"#, Class::Session),
            (r#"{"cmd":"subscription_check"}"#, Class::RootOnly),
            (r#"{"cmd":"subscription_check","id":"sub-1"}"#, Class::RootOnly),
            (r#"{"cmd":"engine_check"}"#, Class::Session),
            (r#"{"cmd":"engine_install","version":"1.0","counter":2}"#, Class::Session),
            (r#"{"cmd":"firmware_check"}"#, Class::Session),
            (r#"{"cmd":"firmware_install","version":"25.12.6-mask.2","counter":2}"#, Class::Session),
            (r#"{"cmd":"firmware_ack"}"#, Class::Session),
            (r#"{"cmd":"set_auto_update","security":true}"#, Class::Session),
            (r#"{"cmd":"update_check"}"#, Class::RootOnly),
            (r#"{"cmd":"set_uplink","addr":{"mode":"dhcp"}}"#, Class::Session),
            (r#"{"cmd":"rekey","password":"a","new_password":"b","method":"device"}"#, Class::Session),
            (r#"{"cmd":"set_time","unix_ms":1795262400000}"#, Class::Session),
            (r#"{"cmd":"set_echo","url":"http://198.51.100.20/"}"#, Class::Session),
            (r#"{"cmd":"set_echo"}"#, Class::Session),
            (r#"{"cmd":"time_sync"}"#, Class::RootOnly),
            (r#"{"cmd":"tailscale_add","node":{"control_url":"https://h.example","auth_key":"k"}}"#, Class::Session),
        ] {
            assert_eq!(class(&req(text)), want, "{text}");
        }
        let apply = format!(r#"{{"cmd":"apply","model":{}}}"#, include_str!("../../../sim/model.json"));
        assert_eq!(class(&req(&apply)), Class::RootOnly);
    }

    #[test]
    fn session_field_travels_next_to_the_request() {
        let (s, r) = parse_line(r#"{"cmd":"model","session":"abc"}"#).unwrap();
        assert_eq!(s.as_deref(), Some("abc"));
        assert!(matches!(r, Request::Model));
        let (s, r) = parse_line(r#"{"cmd":"wipe"}"#).unwrap();
        assert!(s.is_none() && matches!(r, Request::Wipe { password: None }));
        assert!(parse_line(r#"{"cmd":"model","session":5}"#).is_err());
        assert!(parse_line(r#"["model"]"#).is_err());
    }

    #[test]
    fn public_status_has_only_codes() {
        let st = Status {
            state: State::FailClosed,
            reason: "health_check_failed: c2：回显地址返回 502".into(),
            line: Some("c2".into()),
            exit_ip: Some("192.0.2.20".into()),
            exit_country: None,
            // 吞吐（D129）只给登录了的界面
            tun_bytes: Some(super::super::TunBytes { down: 1, up: 2, at_ms: 3 }),
            engine_pid: Some(42),
            engine_restarts: 3,
            locked: false,
            audit_paused: true,
            unlock_method: None,
            uplink_up: true,
            uplink_family: "ipv4",
            bootstrap: false,
            language: Some("en".into()),
            device_unlock_available: false,
            device_unlock_reason: "tpm_absent".into(),
            device_key_backend: "tpm".into(),
            device_key_remaining: false,
            engine: None,
            engine_upgrade: None,
            firmware: Some(super::super::firmware::FirmwareStatus {
                version: "25.12.6-mask.1".into(),
                counter: 1,
                platform: "x86-64-generic".into(),
                manual: false,
            }),
            firmware_upgrade: None,
            clock: Some(super::super::clock::ClockView {
                state: super::super::clock::Kind::Synced,
                now: 1_795_262_400_000,
                last_sync: Some(1_795_262_000_000),
                disagree: false,
                source: Some(super::super::clock::TimeSource::Echo),
            }),
            split_down: vec!["c3".into()],
            fast_lines: vec!["c1".into()],
            // 检查到的新版本（D97）只给登录了的界面：公开的状态里没有
            updates: super::super::updates::Updates {
                engine: Some(super::super::upgrade::Available {
                    version: "1.14.5-mask".into(),
                    counter: 3,
                    size: 1,
                    security: true,
                }),
                ..Default::default()
            },
            // 网页登录（D114）同样只给登录了的界面
            portal: Some(super::super::portal::PortalStatus {
                state: "required".into(),
                host: Some("captive.apple.com".into()),
                window_secs: Some(300),
                window_ip: Some("10.88.1.23".into()),
            }),
        };
        let p = serde_json::to_value(PublicStatus::of(&st)).unwrap();
        let keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "bootstrap",
                "device_key_remaining",
                "device_unlock_available",
                "device_unlock_reason",
                "initialized",
                "language",
                "locked",
                "reason",
                "state",
                "unlock_method",
                "uplink_up"
            ]
        );
        assert_eq!(p["reason"], "health_check_failed");
        assert_eq!(p["initialized"], false);
        let text = p.to_string();
        assert!(
            !text.contains("192.0.2.20") && !text.contains("c2") && !text.contains("42") && !text.contains("echo"),
            "{text}"
        );
    }
}
