//! privd 守护进程（DESIGN.md §11.1）。
//!
//! 以 root 运行，不监听任何网络端口，只开一个 unix socket（api.rs）。职责：
//! - 建 tun-out（D70）、维护 guard 集合（只改集合，不改规则）
//! - 生成并预检 sing-box 配置，以无特权用户启动、监管、重启引擎
//! - 引擎启动后核对选择器、经控制面入站做健康检查和出口 IP 校验（§8.2）
//! - 配置事务和回滚（§11.3）、切换线路（§8.3）
//! - 配置静态加密、解锁、换口令、紧急清除（vault.rs、unlock.rs，§11.7）
//! - 定期审计：guard 规则被改动或出现陌生的表时断网（§7.1 第 6 步）；集合和选择器被改动时恢复
//!
//! 安全边界始终是 guard。privd 出错的后果只能是断网，不能是泄漏。

mod api;
pub mod auth;
pub mod backup;
mod boot;
pub mod clock;
pub mod devices;
pub mod devkey;
mod edit;
pub mod engine_exec;
pub mod engines;
mod exittrace;
pub mod firmware;
pub mod http;
mod import;
mod kwgd;
mod macrenew;
pub mod measure;
mod newexit;
pub mod openconnect;
pub mod portal;
pub mod ports;
mod routing;
pub mod slots;
pub mod subupdate;
pub mod sys;
pub mod tailscale;
mod unlock;
pub mod updates;
pub mod upgrade;
pub mod uplink;
mod v6up;
pub mod vault;
pub mod view;
pub mod wifi;
pub mod wlup;
mod xrayd;

use crate::check::{check, has_errors, Issue};
use crate::guard::{self, Entry, GuardSets};
use crate::model::{self, Mode, Model, UplinkAddr};
use crate::singbox::{self, Options};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub use api::{class, ctl, ctl_session, wait_state, Class, Request, Response};
pub use edit::SplitInput;
pub use import::{Account, Confirm, ImportOpts};

pub const TABLE_UPLINK: &str = "100";
pub const TABLE_TUNNEL: &str = "200";
/// 上联口换了地址方式后，等它拿到地址的时间（拨号要几秒到十几秒）
const UPLINK_TIMEOUT: Duration = Duration::from_secs(25);
/// 验证引擎时上联口没有默认路由，最多等这么久（health_check）。加上几次检查，要在 ENGINE_VERIFY_TIMEOUT 之内
const CHECK_UPLINK_WAIT: Duration = Duration::from_secs(20);
/// 配置里有 Tailscale 节点时，配置事务和引擎启动的健康检查一直查到通了为止，最多查这么久（不只是 4 次）：
/// 引擎每次启动，Tailscale 端点都要重新注册（临时节点、状态在内存盘里，D86）、连上 DERP，网络慢时要十几秒以上；
/// 端点还没有 tailnet 地址时经它的连接立刻失败，privd 从外面分不出"还在注册"和"线路不通"（经 SOCKS 只看得到失败），
/// 所以等满这一段才算不通。从检查开始算，加上最后一次检查（最多 5 秒）、两次之间的间隔和引擎启动，仍在
/// ENGINE_VERIFY_TIMEOUT（40 秒）之内；代价是不通的 Tailscale 线路要过约 30 秒才回滚。
/// 平时的线路检查（line_watch）不用它：引擎启动后验证通过之前线路检查不查（watchable），重新注册已经在验证里等过了。
/// 用到 OpenVPN、OpenConnect 节点的线路也等这么久（D122）：引擎启动后端点才连服务器、握手、拿到地址
const CHECK_TAILSCALE_WAIT: Duration = Duration::from_secs(28);

/// 有线上联口的地址方式，写成给平台脚本看的文本（每个上联口一行，账号密码各一行）。WiFi 上联接口和平台上这次不用的
/// 有线口不在这里（Daemon::uplink_text_for）
fn wired_text(uplinks: &[String], addr: &BTreeMap<String, UplinkAddr>, wifi_dev: Option<&str>) -> String {
    let mut out = String::new();
    for dev in uplinks.iter().filter(|d| Some(d.as_str()) != wifi_dev) {
        match addr.get(dev).unwrap_or(&UplinkAddr::Dhcp) {
            UplinkAddr::Dhcp => out += &format!("uplink {dev} dhcp\n"),
            UplinkAddr::Static { address, gateway } => out += &format!("uplink {dev} static {address} {gateway}\n"),
            UplinkAddr::Pppoe { username, password } => {
                out += &format!("uplink {dev} pppoe {}\n", model::ppp_ifname(dev));
                out += &format!("ppp-user {dev} {username}\nppp-pass {dev} {password}\n");
            }
        }
    }
    out
}

/// 上联口拿到地址以后默认路由经过的网卡：拨号的口是它的 ppp 网卡
fn l3_uplinks(uplinks: &[String], addr: &BTreeMap<String, UplinkAddr>) -> Vec<String> {
    uplinks
        .iter()
        .map(|d| match addr.get(d) {
            Some(UplinkAddr::Pppoe { .. }) => model::ppp_ifname(d),
            _ => d.clone(),
        })
        .collect()
}

/// uplink 表里默认路由经过的网卡（`default via … dev X …`、`default dev X …`）
fn default_route_devs(table: &str) -> Vec<String> {
    table
        .lines()
        .filter(|l| l.trim_start().starts_with("default"))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.iter().position(|x| *x == "dev").and_then(|i| w.get(i + 1)).map(|d| d.to_string())
        })
        .collect()
}
const ENGINE_VERIFY_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// 引擎启动以后最多等 Clash API 回应这么久（verify）。等不到就是 clash_api_unreachable：监管线程等一段退避，到点时
/// Clash API 回应了就就地核对这个引擎，还没有回应才重启（supervise、keep_engine）。所以这不是引擎能用的时间上限：
/// 能等的时间是它加上这一次的退避，最长约 40 秒（docs/sim-findings.md 发现 30 里有量到的回应时间）
const CLASH_API_WAIT: Duration = Duration::from_secs(10);
/// 退避到点时问一次 Clash API 等多久（supervise）。和 privd 别的 Clash API 请求一样是 2 秒（clash）：在回环上，
/// 活着的引擎几毫秒就回应，负载高时也给它和平时一样的余量；还没开始监听的引擎马上被拒绝，停住的引擎最多多等 2 秒
const DEADLINE_PROBE: Duration = Duration::from_secs(2);
/// 崩溃的引擎跑过这么久，下一次退避从头算（supervise）
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct Config {
    /// 持久化的加密配置和 keystore（§11.7）。这里不能出现任何明文配置
    pub state_dir: PathBuf,
    /// 设备绑定模式的设备密钥放在哪里（D81）：真机上是 TPM（/dev/tpmrm0）；模拟环境没有 TPM，
    /// 用只在测试构建里才有的文件后端（devkey.rs）
    pub device_key: devkey::Backend,
    /// 新建或换口令时用的 Argon2id 参数
    pub kdf: vault::KdfParams,
    /// 运行时文件（tmpfs）：引擎配置、日志、pid
    pub run_dir: PathBuf,
    pub socket: PathBuf,
    pub engine_bin: PathBuf,
    pub engine_uid: u32,
    pub engine_gid: u32,
    pub engine_pidfile: Option<PathBuf>,
    /// Xray（D124）：可执行文件和运行它的用户（组和用户同号）。没有给就是这台设备没有 Xray，交给 Xray 的节点导入时跳过
    pub xray_bin: Option<PathBuf>,
    pub xray_uid: u32,
    pub restart_backoff: Duration,
    pub audit_interval: Duration,
    /// 多久查一次当前生效的线路通不通（line_watch）。和最低延迟群组的测速间隔一样（3 分钟）；
    /// 这期间没有客户端流量就不查（§11.4"测速的量"）
    pub line_check: Duration,
    /// 查到一次不通以后、和已经不通的时候，多久再查一次（30 秒）。连续两次不通才算断了
    pub line_recheck: Duration,
    pub tun_mtu: u32,
    /// 引擎日志的级别（§11.1）：设备上是 singbox::ENGINE_LOG_LEVEL（不记访问目标）；`--engine-log-level`
    /// 的诊断模式可以改得更详细，那时引擎的日志里有客户端访问的目的地和查询的名字（只在内存盘里）
    pub engine_log_level: &'static str,
    /// privparse 可执行文件和运行它的用户（D53）
    pub privparse_bin: PathBuf,
    pub privparse_uid: u32,
    /// 额外信任的 CA，只给模拟环境测试 HTTPS 订阅用
    pub parse_extra_ca: Option<PathBuf>,
    /// 平台脚本：把网络侧的运行时配置（ULA 前缀、上联口的地址方式）交给系统的网络服务，从标准输入读
    /// （firmware/files/usr/libexec/mask/netcfg）。OpenWrt 上经 netifd 生效，机密不写进存储（D74、D75）；
    /// 模拟环境不用。
    pub net_hook: Option<PathBuf>,
    /// 这个平台上的上联网卡（固件里来自 /etc/guard/platform.sh）。没有配置时紧急断网关的就是它们；
    /// 配置里的上联口必须都在其中，否则它没有网卡层的兜底，开机时也不会换 MAC。
    pub platform_uplinks: Vec<String>,
    /// 这个平台上的全部物理网口（固件里来自 /etc/guard/platform.sh 的 PORT_DEVS，和 guard 的 platform.nft 一样）。
    /// 其中挂在网段网桥下、不是上联口的是有线客户端口，要先过隔离检测（ports.rs，§7.3，D107）
    pub port_devs: Vec<String>,
    /// 其中接在交换芯片上的（D153、§4.5）：放开以前必须设成互相隔离，芯片才不会绕过 guard 在它们之间转发
    pub switch_ports: Vec<String>,
    /// WiFi 上联的客户端接口（§6.8，D111；固件里来自 platform.sh 的 WIFI_UPLINK_DEV，有两个以上射频的平台才有）。
    /// 它不在 port_devs 里：开机以后才出现，由热插拔挂上网卡层的链；审计发现它在而没挂上时经 wlup_hook 补挂
    pub wifi_uplink_dev: Option<String>,
    /// WiFi 上联的平台脚本（firmware/files/usr/libexec/mask/wlup）：射频、被动扫描、客户端接口的状态、补挂网卡层的链
    pub wlup_hook: Option<PathBuf>,
    /// 隔离检测旁听多久（默认 8 秒）；看到别的路由器、保持隔离以后多久重新检测（默认 60 秒）
    pub port_check: Duration,
    pub port_recheck: Duration,
    /// 网页登录的检测（D114，§6.9）用的用户（privportal）。guard 只让它在检测的几秒里经上联口连 portal_probe 里的几项
    pub privportal_uid: u32,
    /// 网页登录窗口开多久（默认 10 分钟；测试缩短）
    pub portal_window: Duration,
    /// 首次配置的引导解析（D76）里联网那一步用的用户（privboot）。guard 只让它在引导解析期间
    /// 经上联口连 boot_entry 里的几项；平时的 privparse（privparse_uid）碰不到上联口
    pub privboot_uid: u32,
    /// 引导解析用的加密 DNS 服务器（`https://<IPv4>/<路径>`，按顺序试）
    pub bootstrap_doh: Vec<String>,
    /// 上游 DHCP 给的 DNS 服务器记在这个目录里，每个上联口一个文件（固件里由 udhcpc 的钩子写，在内存盘里）。
    /// 加密 DNS 都连不上时，引导解析才退回用它（明文）
    pub upstream_dns_dir: Option<PathBuf>,
    /// privd 自己建第一份配置时（D76）用的出口探测地址（Model::echo_url）。不设就用 D47 的公共检测地址
    pub default_echo_url: Option<String>,
    /// 管理界面的网关进程 privweb 的 uid（§12.3）。设了：socket 是 root:<这个 gid> 0660，这个 uid 的请求
    /// 按会话把关（api.rs）；不设：socket 0600，只有 root
    pub web_uid: Option<u32>,
    /// 会话的空闲超时、最长寿命、最多几个
    pub session_idle: Duration,
    pub session_max_age: Duration,
    pub max_sessions: usize,
    /// 口令检查失败后的基础延迟（之后翻倍，最多 16 倍）
    pub auth_delay: Duration,
    /// WiFi 的平台脚本（wifi.rs）：固件里写 UCI wireless，模拟环境里是桩。不设就没有 WiFi 的设置
    pub wifi_hook: Option<PathBuf>,
    /// 改了 WiFi 以后，多久里要有人从新 WiFi 连上来（来一个已登录的管理请求），否则改回去
    pub wifi_confirm: Duration,
    /// 设置用 WiFi 是"公开的"的标记（D93，wifi.rs 的 `setup_wifi_public`）：官方发布的镜像带一组公开写明的设置用 WiFi，
    /// 构建时（`SETUP_WIFI_PUBLIC=1 firmware/build.sh`）写进镜像的只读部分（固件里是 /usr/share/mask/setup-wifi-public），
    /// 紧急清除碰不到它。每次给视图时读；不设或者文件不在就是 false
    pub setup_wifi_public: Option<PathBuf>,
    /// 管理界面证书所在的目录（privweb 的 --cert-dir）。紧急清除时删掉里面的私钥和证书，privweb 看到就换一张新的（§11.7）
    pub web_cert_dir: Option<PathBuf>,
    /// 升级装的引擎放在哪（engines.rs，§14.1）。不设就不能升级引擎，只用 engine_bin
    pub engine_dir: Option<PathBuf>,
    /// 固件自带的引擎（engine_bin）的发布序号（D84：固件构建时写进去）
    pub engine_counter: u64,
    /// 引擎发布的地址（目录，里面是 mask-tunnel.json、mask-tunnel.json.sig 和引擎文件），经隧道访问。
    /// 固件的发布（firmware.json、firmware.json.sig 和镜像，D96）在同一个目录里
    pub release_url: Option<String>,
    /// 镜像里写着本固件版本、发布序号、平台的目录（firmware.rs 的 INFO_*；固件里是 /usr/share/mask）。不设就不能升级固件
    pub firmware_info: Option<PathBuf>,
    /// 装过的最高固件序号（D96，固件升级保留；固件里是 /etc/mask/firmware-highest）
    pub firmware_highest: Option<PathBuf>,
    /// 列出、打包要保留的文件的命令（固件里是 OpenWrt 的 /sbin/sysupgrade，只用 -l、-b；模拟环境是一个桩）。
    /// 不设就不能升级固件
    pub sysupgrade: Option<PathBuf>,
    /// 引导分区里的 boot/（设备上的 /boot，§14.5）：GRUB 的环境块、两个系统的内核、给新系统恢复的备份
    pub firmware_boot_dir: Option<PathBuf>,
    /// 两个根分区（§14.5）：设备上是 Auto（/boot 所在的盘的第 2、3 分区）；模拟环境是两个文件。不设就不能升级固件
    pub firmware_slots: Option<slots::SlotsArg>,
    /// 内核参数（正在运行的系统 `mask.slot=`）：设备上是 /proc/cmdline
    pub cmdline: PathBuf,
    /// 写好新固件以后重启的命令（设备上是 /sbin/reboot；模拟环境是一个记下调用的桩）
    pub reboot: PathBuf,
    /// 新固件试用期里进了紧急状态时建的文件：看门狗（slot-watch）见到它就不重启（设备上是 /var/run/mask/slot-hold）
    pub slot_hold: PathBuf,
    /// 保存的时间（clock.rs，D85）：时钟的下限之一。固件里是 /etc/mask/time；不设就不保存
    pub time_file: Option<PathBuf>,
    /// 时钟对上（经隧道对时、按浏览器校准）以后，这个目录下修改时间晚于现在的文件改成现在（clock.rs 的
    /// [`clock::pull_back_mtimes`]）。固件里是 /etc：OpenWrt 开机早期的 sysfixtime 按 /etc 里最新的修改时间调时钟；不设就不改
    pub mtime_dir: Option<PathBuf>,
    /// 出口 IP 所属国家的离线库（D127，crate::ipdb；固件里是 /usr/share/mask/ipcountry.bin）。不设、读不了就不显示国家
    pub ip_country: Option<PathBuf>,
    /// 经隧道对时的间隔（12 小时）、失败后第一次重试的间隔（之后翻倍）
    pub time_interval: Duration,
    pub time_retry: Duration,
    /// 订阅定时更新的时间（D89，subupdate.rs）：设备上用默认值，测试用 `--sub-update-*` 缩短
    pub sub_timing: subupdate::Timing,
    /// 每天检查更新的时间（D97，updates.rs，和订阅定时更新一样的形状）：设备上用默认值，测试用 `--update-*` 缩短
    pub update_timing: subupdate::Timing,
    /// 节点出口实测的时间（D127，measure.rs）：设备上用默认值，测试用 `--measure-*` 缩短
    pub measure: measure::Timing,
}

/// 网段 1 的网桥：没有配置（或者锁着、配置还没解开）时只有它能打开管理界面
pub const SETUP_BRIDGE: &str = "seg1";
/// 网段 1 的 IPv4 网段（没有配置时二层表 seg_v4 里放它，§7.3）
pub const SETUP_SEGMENT_V4: &str = "10.88.1.0/24";

/// 管理界面的私钥和证书的文件名（privweb 写，privd 清除时删）
pub const WEB_KEY_FILE: &str = "key.pem";
pub const WEB_CERT_FILE: &str = "cert.pem";

/// line_watch 记着的东西
struct Watch {
    last_tx: Option<u64>,
    backoff: Duration,
    last: Instant,
}

/// 分流线路连续几次查不通才算断（和 line_watch 一样）
const SPLIT_DOWN_AFTER: u32 = 2;

/// 没有回显地址时健康检查的延迟测试，引擎最多测多久（毫秒）
const PROBE_DELAY_MS: u64 = 5000;

/// 引擎此刻能不能经 Clash API 切选择器（切换线路、换固定的节点，docs/sim-findings.md 发现 29）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EngineGate {
    /// 引擎在跑，这一次启动的核对已经做完（通过了，或者只是线路查不通），没有待做的重启。带着这一次启动的 epoch
    Settled(u64),
    /// 正在启动、正在核对、崩溃后在退避、有待做的重启，或者这一次启动的核对在线路检查之前就失败了（Clash API
    /// 没有回应、回的不对、选择器改不过来；监管线程退避到点时就地核对或者重启它，发现 30）：这时不碰 Clash API，改成跟着重启走
    /// （用新的模型启动）
    Restarting,
    /// 管理员停掉了引擎（`privd ctl engine stop`），或者在紧急状态
    Stopped,
}

/// 监管线程记下的引擎情况（Inner 里的那几项）。单独拿出来，判断能单独测
#[derive(Clone, Copy, Debug)]
struct EngineRun {
    pid: Option<u32>,
    epoch: u64,
    verified: u64,
    failed: u64,
    /// 线路查不通（line_down）。监管线程每次核对完都按结果重新记（Checked::line_down）：这一次启动的核对失败了、
    /// line_down 又在，就是失败在健康检查那一步，选择器那一步过了（发现 30 以前别的失败不清掉它）
    line_down: bool,
    restart_requested: bool,
    wanted: bool,
    emergency: bool,
}

impl EngineRun {
    fn of(g: &Inner) -> Self {
        EngineRun {
            pid: g.status.engine_pid,
            epoch: g.epoch,
            verified: g.verified,
            failed: g.failed,
            line_down: g.line_down.is_some(),
            restart_requested: g.restart_requested,
            wanted: g.engine_wanted,
            emergency: g.emergency,
        }
    }

    fn gate(&self) -> EngineGate {
        if self.emergency || !self.wanted {
            EngineGate::Stopped
        } else if self.pid.is_some()
            && !self.restart_requested
            && (self.verified == self.epoch || (self.failed == self.epoch && self.line_down))
        {
            EngineGate::Settled(self.epoch)
        } else {
            EngineGate::Restarting
        }
    }

    /// 核对通过、没有待做的重启：配置事务可以不重启引擎（只保存，或者只切选择器，§11.3）
    fn ready(&self) -> bool {
        self.gate() == EngineGate::Settled(self.epoch) && self.verified == self.epoch
    }

    /// 还是第 epoch 次启动的那个引擎：没有退出、没有重启过、没有待做的重启
    fn same_as(&self, epoch: u64) -> bool {
        self.gate() == EngineGate::Settled(epoch)
    }

    /// 线路检查（line_watch）能查、审计能核对选择器：引擎在跑、不在紧急状态，这一次启动核对通过了，
    /// 或者只是线路查不通
    fn watchable(&self) -> bool {
        self.pid.is_some()
            && !self.emergency
            && (self.verified == self.epoch || (self.failed == self.epoch && self.line_down))
    }
}

/// 引擎这一次启动的核对（verify）结果：监管线程按它记账（supervise）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Checked {
    Verified,
    /// 选择器那一步过了，健康检查不通：线路查不通（line_down）。不重启引擎，line_watch 接着查，通了自己恢复
    LineDown,
    /// 在线路检查之前就失败了：Clash API 没有回应（clash_api_unreachable），回的不对（clash_api_error），选择器
    /// 改不过来（selector_mismatch，同时紧急断网，§8.2）。监管线程等一段退避，到点时 Clash API 回应了就就地核对一次，
    /// 还没有回应就重启引擎（发现 30）
    Retry {
        lockdown: bool,
    },
}

impl Checked {
    fn of<T>(res: &Result<T, String>) -> Self {
        match res {
            Ok(_) => Checked::Verified,
            Err(e) if e.starts_with("health_check_failed") => Checked::LineDown,
            Err(e) => Checked::Retry { lockdown: e.starts_with("selector_mismatch") },
        }
    }

    /// 核对完以后记不记"线路查不通"：只有失败在健康检查那一步才记，别的结果都清掉。不清的话，前一次启动时
    /// 线路不通、这一次在 Clash API 那一步就失败了，watchable、gate 会把它当成"只是线路查不通"（发现 30）
    fn line_down(self) -> bool {
        self == Checked::LineDown
    }
}

/// 引擎这一次是怎么结束的（wait_child）
#[derive(Debug)]
enum Exit {
    /// 自己退出了：退出状态
    Exited(String),
    /// 被要求重启、停止，或者进了紧急状态：监管线程停下了它
    Stopped,
    /// 核对在线路检查之前失败，退避到点时 Clash API 还没有回应（或者就地核对也没有通过）：监管线程停下了它，接着重启
    Retry,
}

/// 引擎结束的方式，按退避来分（backoff_after）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunEnd {
    /// 被要求停下或者重启（配置事务、切换线路、管理员、锁定、紧急状态、上联口换了地址）
    Requested,
    /// 没人要求，它自己退出了
    Crashed,
    /// 核对在线路检查之前失败，退避到点时 Clash API 还没有回应（或者就地核对也没有通过），由监管线程停下
    Retried,
}

impl RunEnd {
    /// `requested`：结束的时候有待做的重启、不要引擎了，或者在紧急状态
    fn of(exit: &Exit, requested: bool) -> Self {
        match exit {
            _ if requested => RunEnd::Requested,
            Exit::Exited(_) => RunEnd::Crashed,
            Exit::Retry => RunEnd::Retried,
            Exit::Stopped => RunEnd::Requested,
        }
    }
}

/// 引擎结束以后：重启之前还要等多久（None：马上重启），下一次的退避是多少。
///
/// 和崩溃以后的退避是同一个（发现 30）：连着失败（崩溃、核对在线路检查之前失败）一次翻倍，最多 MAX_BACKOFF；
/// 被要求停下、重启的，下一次从头算（`base`）；崩溃的引擎已经跑了 BACKOFF_RESET_AFTER 以上，也从头算。
/// 核对失败的那一次已经在 wait_child 里等过了这一次的退避（引擎在跑，进程号还在），到点时 Clash API 还没有回应、
/// 或者就地核对也没有通过，才停下，所以马上重启；它从没核对通过，跑了多久都不从头算。到点时就地核对通过了的引擎和
/// 启动时核对通过的一样：退避这时不动，结束时按 Requested、Crashed 的规则算
fn backoff_after(end: RunEnd, ran: Duration, cur: Duration, base: Duration) -> (Option<Duration>, Duration) {
    match end {
        RunEnd::Requested => (None, base),
        RunEnd::Crashed => {
            let wait = if ran > BACKOFF_RESET_AFTER { base } else { cur };
            (Some(wait), (wait * 2).min(MAX_BACKOFF))
        }
        RunEnd::Retried => (None, (cur * 2).min(MAX_BACKOFF)),
    }
}

/// 核对在线路检查之前失败的引擎，到了该再看一次的时候没有（wait_child）：退避到点了，而且没有配置事务在进行。
/// 到点以后就地核对还是重启由 supervise 决定（keep_engine）。事务进行中先不动它：事务自己会要求重启（提交新配置、
/// 回滚，wait_epoch 之前都先 request_restart），或者结束以后再由这里处理。不然回滚先等上联口（rollback 里的 wait_uplink，最多 25 秒）时，这里会用事务正要放弃的配置
/// 再启动一次引擎
fn retry_due(at: Option<Instant>, now: Instant, txn: bool) -> bool {
    at.is_some_and(|t| now >= t) && !txn
}

/// 退避到点时还在跑的、没有核对过的引擎留不留（supervise）：Clash API 回应了（`answered`）就就地核对一次，
/// `checked` 是那一次的结果。通过了、或者只是线路查不通（和启动时的核对一样）就留着，不停下；Clash API 还没有回应、
/// 就地核对在线路检查之前又失败了（回的不对、选择器改不过来）就停下、按翻倍的退避重启。每个引擎只就地核对一次，
/// 所以能等的时间跟着退避变长：CLASH_API_WAIT 加上这一次的退避，2、4、8、16、30 秒的退避时是 12、14、18、26、40 秒
fn keep_engine(answered: bool, checked: Option<Checked>) -> bool {
    answered && matches!(checked, Some(Checked::Verified | Checked::LineDown))
}

/// 监管线程的循环开头：现在启动引擎吗。`ready`：要引擎、有配置、不在紧急状态；`retry`：上一个引擎的核对在线路检查
/// 之前失败、到点停下了，这一次是自动重试（retry_reason 还在）。自动重试碰上配置事务也让着它（和 retry_due 一样）：
/// 停下引擎要几秒，这期间开始的事务要是先等上联口才要求重启，这里不抢先用它正要换掉的配置启动
fn start_now(ready: bool, retry: bool, txn: bool) -> bool {
    ready && !(retry && txn)
}

/// 监管线程在引擎停下（或者没起来）以后补擦一次内存盘（scrub_after_engine）：只在没有配置、也没有配置事务和引导解析
/// 的时候。配置事务（包括锁定）进行中不擦：它可能刚写了 engine.next.json、正在检查它，锁定、回滚到没有配置的事务自己会擦
/// （docs/sim-findings.md 发现 39 的 A4）
fn scrub_after_engine(configured: bool, txn: bool, bootstrap: bool) -> bool {
    !configured && !txn && !bootstrap
}

/// 策略路由读到 netifd 重新加载网络配置时的空档（routing::Problem::transient）以后，最多再读多久（从第一次读到
/// 不完整算起），两次之间隔多久（settle_routing，发现 31）。虚拟机里（纯软件模拟，58 次重新加载）量到：每条规则缺
/// 0.07–11 毫秒（以前一次 21 毫秒），两族从删第一条到装回最后一条最长 19 毫秒；虚拟机里另有两个忙循环抢 CPU 时
/// 单条最长 32 毫秒、整段最长 35 毫秒。窗口要盖住的是空档剩下的部分加上一次再读：虚拟机里 privd 从第一次读到空档到
/// 再读到完整是 259–365 毫秒，抢 CPU 时 489–559 毫秒，都是第一次再读就过。1 秒是抢 CPU 时整段的约 30 倍、是纯软件模拟里
/// 抢 CPU 时一次再读的近两倍，留给慢的硬件和更忙的时候；不管读一次多慢，至少再读一次。真被改了的，最多晚一个窗口
/// 加一次读断网（guard 照常挡着）
const ROUTING_REREAD_WINDOW: Duration = Duration::from_secs(1);
const ROUTING_REREAD_STEP: Duration = Duration::from_millis(50);

/// 策略路由的一次读数之后怎么办（settle_routing）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reread {
    /// 完整：两族、每一项都对
    Pass,
    /// 只缺了 netifd 重新加载时会删掉再装回的规则，还在窗口里：等一会儿再读
    Again,
    /// 按 guard 被改动处理：有重新加载产生不了的问题，或者过了窗口还是不完整
    Fail,
}

/// `problems`：这一次读数里两族的所有问题；`since`：第一次读到不完整到现在多久（这是第一次读就是 None）。
/// 只有一次读数里的问题全都是 transient 的才再读：一条重新加载产生不了的问题，不能因为同时缺了一条规则就晚断网
fn reread(problems: &[routing::Problem], since: Option<Duration>, window: Duration) -> Reread {
    if problems.is_empty() {
        Reread::Pass
    } else if problems.iter().all(routing::Problem::transient) && since.is_none_or(|d| d < window) {
        Reread::Again
    } else {
        Reread::Fail
    }
}

/// 状态原因：当前生效的线路连续两次查不通（line_watch）。没有泄漏，不自动换任何东西；线路通了自己恢复
pub const LINE_DOWN: &str = "line_down";
/// 同上，而且线路上有用户固定了节点的群组（界面的建议不同：换一个节点，或者改回自动）
pub const PINNED_LINE_DOWN: &str = "pinned_line_down";
/// 同上，而且上联只给 IPv6、生效线路的入口一个都用不了：只有 IPv4 地址，网络也没有 NAT64（D115，§6.10）
pub const NO_USABLE_ENTRY_DOWN: &str = "entry_no_usable_address";

/// 默认的引导解析 DoH 服务器（D76）：Quad9 的两个地址，再是 Google 的两个。都按 IP 访问，
/// 证书里有这些 IP 地址。不用 Cloudflare 的 1.1.1.1（D31）
pub const DEFAULT_BOOTSTRAP_DOH: [&str; 4] = [
    "https://9.9.9.9/dns-query",
    "https://149.112.112.112/dns-query",
    "https://8.8.8.8/dns-query",
    "https://8.8.4.4/dns-query",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// 还没有配置（首次启动向导之前）：不启动引擎
    Unconfigured,
    /// 口令解锁模式下断电重启后：配置是加密的，输入管理员口令前不联网（§11.7）
    Locked,
    Starting,
    /// 已保护：引擎在跑，选择器和健康检查都通过
    Protected,
    /// 断网保护中：隧道不通，客户端没有网络，但没有泄漏
    FailClosed,
    /// 正在执行配置事务或切换线路
    Switching,
    /// guard 被改动：上联口已关闭，需要人工恢复
    Emergency,
}

/// 经隧道收发的累计字节数（D129）：引擎所有连接写给客户端的（down，下载）、从客户端读到的（up，上传），包括本设备
/// 自己经隧道的请求；引擎重启后从 0 开始。at_ms 是取数时的单调时钟（毫秒），浏览器按相邻两次询问的差算当前吞吐。
/// 不用 tun-out 网卡的计数：system 栈下每个 TCP 包在 TUN 上进出各一次（改写成发给内核里的监听端口再改写回来），
/// 网卡收、发的字节都是上传加下载
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TunBytes {
    pub down: u64,
    pub up: u64,
    pub at_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub state: State,
    pub reason: String,
    /// 全局模式下当前线路
    pub line: Option<String>,
    /// 最近一次出口 IP 校验看到的出口地址：有回显地址时来自健康检查，没有时经 Cloudflare 的 trace 取（exittrace.rs，D127）
    pub exit_ip: Option<String>,
    /// 出口 IP 所属的国家（ISO 3166-1 两个字母，D127）：给状态时用离线库现查，查不到是 null
    #[serde(default)]
    pub exit_country: Option<String>,
    /// 经隧道收发的累计字节数（D129）：只有登录了的界面、本机的命令行询问状态时才问引擎（api.rs），问不到时没有；
    /// 公开的状态里没有
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_bytes: Option<TunBytes>,
    pub engine_pid: Option<u32>,
    /// 监管线程自己重启引擎的次数：崩溃以后，和核对在线路检查之前失败、退避到点时 Clash API 还没有回应（或者就地核对
    /// 也没有通过）以后（发现 30）。被要求的重启、就地核对通过（没有重启）都不算
    pub engine_restarts: u32,
    pub locked: bool,
    pub audit_paused: bool,
    /// 配置的解锁方式；None 表示还没初始化（首次启动）
    pub unlock_method: Option<vault::Method>,
    /// 上联口拿到地址和默认路由了没有。首次启动向导据此提示用户改用手动地址或拨号（D75）
    #[serde(default)]
    pub uplink_up: bool,
    /// 上联此刻的地址族（D115，§6.10）：ipv4；ipv6（只给 IPv6）；ipv6_nat64（只给 IPv6，知道网络的 NAT64 前缀）
    pub uplink_family: &'static str,
    /// 首次配置的引导解析正在进行（D76）
    #[serde(default)]
    pub bootstrap: bool,
    /// 管理界面的语言（zh、en）。没人选过时是 None，界面按浏览器的语言来（§12.1）
    #[serde(default)]
    pub language: Option<String>,
    /// 这台设备能不能用设备绑定（D81：要有能用的 TPM 2.0）。不能用时首次启动向导改用口令解锁
    #[serde(default)]
    pub device_unlock_available: bool,
    /// 不能用的原因（码：tpm_absent、tpm_not_2_0、tpm_owner_auth_set、tpm_error）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_unlock_reason: String,
    /// 设备密钥的后端（tpm；模拟环境是 insecure-test-dir）
    #[serde(default)]
    pub device_key_backend: String,
    /// 最近一次紧急清除没能删掉 TPM 里的设备密钥（D81：清除照样完成，但要如实说）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device_key_remaining: bool,
    /// 正在用的引擎（版本、发布序号、是不是固件自带的，§14.1）
    #[serde(default)]
    pub engine: Option<upgrade::EngineStatus>,
    /// 最近一次引擎升级的进度和结果（只在内存里）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_upgrade: Option<upgrade::UpgradeStatus>,
    /// 正在运行的固件（版本、发布序号、平台，§14.2）；镜像里没写时没有
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<firmware::FirmwareStatus>,
    /// 固件升级的进度和结果（只在内存里）；重启以后刚升级过时是 done（总览显示一次"已升级到 …"）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_upgrade: Option<firmware::FirmwareUpgrade>,
    /// 设备的时钟（clock.rs，D85）：只在完整的状态里（登录以后），公开的状态里没有
    #[serde(default)]
    pub clock: Option<clock::ClockView>,
    /// 分流规则、指定了线路的设备用到、现在查不通的线路（D99、D148，split_watch 连续两次查不通）：命中这些规则的
    /// 网站、这几台设备暂时无法访问，别的流量照常，所以不影响状态（§8.6）。查通了、配置事务开始时去掉
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_down: Vec<String>,
    /// 网段走快速通道的线路（D137，§9）：总览在这条线路旁边显示"快速通道"。只在完整的状态里；回答时按此刻的模型和
    /// 走快速通道的网段现算（Daemon::status）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fast_lines: Vec<String>,
    /// 检查到的新版本（D97：每天的检查和"系统"页的手动检查）。锁着时清空
    #[serde(default, skip_serializing_if = "updates::Updates::is_empty")]
    pub updates: updates::Updates,
    /// 网页登录（D114，§6.9）：检测的结论和登录窗口。只在完整的状态里
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal: Option<portal::PortalStatus>,
}

/// 管理界面支持的语言
pub const LANGUAGES: [&str; 2] = ["zh", "en"];

struct Inner {
    model: Option<Model>,
    status: Status,
    engine_wanted: bool,
    restart_requested: bool,
    /// 每启动一次引擎加一
    epoch: u64,
    /// 最近一次验证通过 / 失败的 epoch
    verified: u64,
    failed: u64,
    txn: bool,
    emergency: bool,
    uplink_routes: Vec<String>,
    /// 还没有配置时设的上联口地址方式（D75、D76）：只在内存里，交给平台脚本立刻生效，
    /// 第一份配置建好时并进去。锁定、紧急清除时丢掉。只记不是 DHCP 的口
    pending_uplink: BTreeMap<String, UplinkAddr>,
    /// 还没有配置时连上的 WiFi 上联网络（§6.8，首次启动向导里"连接 WiFi"）：不空时上联用 WiFi。和上面一样只在内存里，
    /// 第一份配置建好时并进去，锁定、紧急清除、换回网线时丢掉
    pending_wifi: Vec<model::WifiNetwork>,
    /// 引导解析的窗口（D76）：这一步放行的几项和截止时间。和配置事务互斥
    boot: Option<BootWindowState>,
    /// 当前生效的线路断了（line_watch 连续两次查不通）：状态原因（LINE_DOWN 或 PINNED_LINE_DOWN）。
    /// 线路查通了、或者事务和引擎重启的核对通过了就清掉
    line_down: Option<&'static str>,
    /// line_watch 连续查不通的次数
    line_fails: u32,
    /// 上联口没了地址又拿回来了、线路正断着：line_watch 不等间隔和流量，下一秒就查（sync_uplink_src）
    line_poke: bool,
    /// 只给分流规则用的线路（D99）各自连续查不通的次数（split_watch）
    split_fails: BTreeMap<String, u32>,
    /// 引擎刚核对通过、配置事务刚结束：split_watch 不等流量、马上查一次分流线路
    split_due: bool,
    /// 没有回显地址时该经 trace 取一次出口 IP 了（exittrace.rs，D127）：引擎核对通过、配置事务结束、线路又通了
    trace_due: bool,
    /// 引擎这一次核对通过了、每一跳的延迟还没测（D129）：线路检查线程测一次，不等客户端流量
    hops_due: bool,
    /// 引擎这一次启动的核对在线路检查之前失败了（Checked::Retry）：失败的原因，也是状态原因
    /// （clash_api_unreachable、clash_api_error、selector_mismatch）。监管线程等一段退避，到点时就地核对或者重启
    /// 引擎；重启起来的那一次核对完之前，状态一直是断网保护中、原因不变（不改成"启动中"）。事务结束时没有自己的原因就用它（end_txn）。
    /// 核对通过、失败在健康检查那一步、崩溃、启动失败、被要求重启或停止时清掉（发现 30）
    retry_reason: Option<String>,
    /// 每开始一次事务加一：line_watch 查到一半有事务开始过，结果就不算
    txn_seq: u64,
    /// 上联口（含拨号的 ppp 网卡）此刻的 IPv4 地址：网卡层只放行这些源地址（nd_src，发现 26）
    uplink_src: guard::UplinkSrc,
    /// 上联口最近一次有地址时的地址。地址换了（新的租约、重新拨号拿到别的地址），用旧地址建的连接
    /// 再也发不出去（三层的 fib 检查、网卡层的 nd_src 都拦），引擎要重启，让它们马上断掉、重新连
    uplink_seen: guard::UplinkSrc,
    /// 订阅定时更新（D89，subupdate.rs）正在拉取
    sub_fetching: bool,
    /// 每次锁定、紧急清除、紧急断网加一：拉取开始时记下，拉取完不一样了就丢掉结果
    sub_epoch: u64,
    /// 每次锁定、紧急清除、紧急断网加一：进行中的事务/换密钥/手动拉取看到它变化就立刻放弃
    vault_epoch: u64,
    /// 紧急状态下只改了网络侧、WiFi 的配置，没有让 netifd 重新加载（net_hook、wifi.rs）：恢复（recover）时重新加载
    /// 一次让它们生效；重启的话开机就按改好的配置来（docs/sim-findings.md 发现 39 的 H2、M1、M3）
    net_reload_due: bool,
    /// 网页登录的检测和登录窗口（D114，portal.rs）
    portal: portal::PState,
    /// 只给 IPv6 的上联（D115，v6up.rs）：哪些上联口打开了 IPv6、各自的计时
    v6: v6up::State,
    /// 配置事务正在等上联口拿到默认路由（v6up.rs）：这期间 IPv6 照样按事务的新配置开关
    uplink_wait: Option<v6up::UplinkWait>,
    /// 节点的实测出口（measure.rs，D127）：载入配置时从加密的 measured 读回来，锁定、清除时清空
    measured: measure::Measured,
    /// measured 有还没写进存储的变化；上次写的时间；上次写以后测了几个、几个没测通（日志只记这两个数）
    measured_dirty: bool,
    measured_saved: Option<Instant>,
    measured_counts: (u32, u32),
    /// measured 的版本：每记一个结果、每次载入加一（按国家重新挑成员看它变没变）
    measured_gen: u64,
    /// 引擎这一次启动时，设了国家限制的群组按实测挑了哪些成员（spawn_engine 记，measure.rs 的 regroup_once 比）
    country_applied: measure::Applied,
    /// 快速通道写着路由的表 140+K 的 K（D137）：先记下再写表，先清空表再忘掉（审计按它核对，routing::read_with）
    fast_tables: Vec<usize>,
    /// 走快速通道的网段的编号（建内核节点时记，删掉时清空）。状态里的 fast_lines 回答时按此刻的模型现算：换到同一个
    /// 群组的另一条单跳线路不重建内核节点（kwg::switch_changes），线路的名字照样要跟着变
    fast_segs: Vec<u8>,
}

struct BootWindowState {
    entries: BTreeSet<Entry>,
    deadline: Instant,
    /// 紧急清除、紧急断网关掉了窗口：什么都不再放行，导入那边收尾时返回 bootstrap_aborted
    aborted: bool,
}

/// 应用新配置时，对事务开始那一刻的配置有什么要求
pub(super) enum Expect {
    Any,
    /// 只在还没有配置时（privd 自己拼的第一份配置，D76）；这期间有了配置就不动它
    FirstOnly,
    /// 还是修改所依据的那一份（界面的窄修改，§12.3）
    Unchanged(Box<Model>),
    /// 同上，而且只保存（§11.3）：引擎核对过、没有待做的重启，新生成的引擎配置和 guard 的集合都和现在的一样。
    /// 做不到只保存就不应用（not_quiet）：订阅定时更新的"没有变化"（D89）绝不重启引擎，稍后再试
    Quiet(Box<Model>),
}

/// 配置事务的附加做法（WiFi 上联，wlup.rs）
#[derive(Default)]
pub(super) struct TxnOpts {
    /// 事务开始以后客户端接口改连哪个网络（Some(None)：断开，监视线程事务结束以后再挑）；回滚时换回原来的
    wifi: Option<Option<wlup::Pick>>,
    /// 健康检查不通也留下新配置（状态是断网保护中，引擎照常重试）：WiFi 上联换网络时上联口已经拿到了地址，
    /// 不通多半是要先在网页上登录（U2）
    keep: bool,
    /// 不等上联口拿到地址（忘记正在连的 WiFi 网络：要等的就是监视线程事务结束以后去挑）
    no_wait: bool,
}

/// guard 集合里不来自数据模型的部分
#[derive(Clone, Default)]
struct Extras {
    /// 首次配置之前设的上联口地址方式：拨号的物理口放进 nd_pppoe，ppp 网卡放进 uplink_ifaces
    pending: BTreeMap<String, UplinkAddr>,
    /// 引导解析这一步放行的几项（boot_entry）。过了截止时间就不算，审计会把它清掉
    boot: BTreeSet<Entry>,
    /// 网页登录的检测这一步放行的几项和还剩几秒、登录窗口（D114）
    portal_probe: BTreeSet<Entry>,
    portal_probe_secs: u64,
    portal_window: Option<guard::PortalWindow>,
    /// 打开了 IPv6（和正在关）的上联口（uplink6_ifaces、nd_v6，D115）
    uplink6: BTreeSet<String>,
    /// 上联此刻的地址族（D115）：第一跳的白名单和引擎配置用同一个
    family: singbox::Family,
}

pub struct Daemon {
    pub cfg: Config,
    ipv6: bool,
    /// 加载的 guard 带不带 PPPoE（D75）、引导解析（D76）的集合
    loaded: guard::Loaded,
    /// 设备的内核能不能建 WireGuard 接口（D137）：决定哪些普通 WireGuard 节点在内核里跑（kwg::plan 只看它）。
    /// amneziawg 不在这里（配置事务里用到时才探测）
    kcaps: crate::kwg::Caps,
    /// amneziawg 模块和 awg 能不能用：第一次用到时探测，这次运行里记住（kwgd.rs）
    awg_caps: std::sync::OnceLock<bool>,
    /// 建、删内核接口和快速通道的表一次只做一件（kwgd.rs）
    kwg_lock: Mutex<()>,
    clash_secret: String,
    ctl_password: String,
    /// Xray 入站的凭据由它算出（D124），每次启动随机生成
    xray_secret: String,
    /// 出口国家的离线库（D127）。没有配置、读不了是 None
    ipdb: Option<crate::ipdb::IpCountry>,
    inner: Mutex<Inner>,
    cv: Condvar,
    guard_baseline: Mutex<Option<u64>>,
    /// 补挂 WiFi 上联客户端接口失败已经记过日志（成功一次以后再失败才再记）
    wlup_attach_failed: AtomicBool,
    /// WiFi 上联（wlup.rs）：现在连哪个网络、扫描结果、连不上的退避。锁序最后：拿着它不再拿别的锁
    wl: Mutex<wlup::State>,
    /// 交给网络配置平台脚本的整个过程（拼文本、运行脚本）一次只有一个：WiFi 上联换网络（wlup.rs 的监视线程）和配置事务
    /// 拼的文本都按此刻要连的网络，最后跑的那一次就是现在该有的样子。锁序最先：拿着它可以拿 inner、wl
    netcfg: Mutex<()>,
    /// WiFi 上联的扫描一次只有一个（界面的"扫描"和监视线程）
    wlup_scan: Mutex<()>,
    vault: Mutex<vault::Vault>,
    /// 引导解析的窗口被关掉了：正在跑的那一步看到它就退出（D76）
    boot_abort: AtomicBool,
    /// 网页登录的检测一次只有一轮（监视线程、窗口里的检测、引导解析里的检测，D114）
    portal_round_lock: Mutex<()>,
    /// 登录的会话（只在内存里，只存令牌的哈希）和口令检查的限速器（§12.3）
    sessions: Mutex<auth::Sessions>,
    limiter: Mutex<auth::Limiter>,
    /// WiFi 的修改走到哪一步了（wifi.rs）。和 inner 互不嵌套
    wifi: Mutex<wifi::State>,
    /// 物理网口的隔离检测（ports.rs）：每个口现在的状态。锁序在 set_apply、inner 之后，拿着它不再拿别的锁
    ports: Mutex<BTreeMap<String, ports::PortView>>,
    /// 同步上联口地址（sync_uplink_src）一次只有一个在做；先拿它，再拿 set_apply，再拿 inner
    src_sync: Mutex<()>,
    /// 串行化 guard 集合写入；锁序始终在 src_sync 之后、inner 之前，避免与 set_lockdown / boot / audit 交错覆盖
    set_apply: Mutex<()>,
    /// 与 Inner::vault_epoch 同步的原子副本：供沙箱拉取线程无锁检测锁定、紧急清除或紧急断网
    vault_epoch_now: AtomicU64,
    /// 每次卸下配置（锁定、紧急清除；紧急断网不算）加一。解锁以后要好几秒才设完上联口，这期间被锁定、清除了，
    /// 后来的为准：解锁的那一边每次要写之前，在和卸下配置的那一边共用的锁里看它，变了就不写（发现 92）。
    /// 卸下配置的那一边先加、再写"没有配置"的集合和网络设置，所以看到没变的那一次写一定排在前面。锁定时拿着
    /// 存储的锁、和丢掉数据密钥一起加：解开存储的那一边要么密钥还在、它没变，要么看到它变了
    unload_seq: AtomicU64,
    /// 固件自带的引擎，和现在用的引擎（升级装的，或者固件自带的；upgrade.rs）。engine 不和别的锁嵌套
    bundled_engine: engines::Engine,
    engine: Mutex<engines::Engine>,
    /// 正在运行的固件（镜像里写的，firmware.rs），和进行中的固件安装（紧急清除要能取消它）
    firmware: Option<firmware::FirmwareStatus>,
    firmware_job: Mutex<firmware::Job>,
    /// 两个根分区（slots.rs，§14.5）：找不到、内核参数里没有 mask.slot 时没有（不能升级固件）
    slots: Option<Arc<slots::Slots>>,
    /// 时钟（clock.rs）：时钟本身（测试构建里带偏移）、开机以来的状态；一次只有一个在对时或者校准
    clock_src: clock::Source,
    clock: Mutex<clock::State>,
    time_round_lock: Mutex<()>,
    /// 订阅定时更新（subupdate.rs）：时间表和上次检查的结果；一次只检查一个订阅；正在拉取的那一次的中止标志
    sub: Mutex<subupdate::State>,
    /// 每天检查更新（updates.rs）：时间表、自动装过的引擎序号
    upd: Mutex<updates::State>,
    sub_pass: Mutex<()>,
    sub_abort: AtomicBool,
    /// 管理界面的手动更新记着的预览（import.rs 的 PreviewCache）：带凭据的整份配置，只在内存里。不和别的锁嵌套
    sub_previews: Mutex<import::PreviewCache>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TxnError {
    pub code: String,
    pub issues: Vec<Issue>,
    pub rolled_back: bool,
    /// 导入时：被跳过的节点和原因
    pub skipped: Vec<crate::parse::Skipped>,
    /// bootstrap_required 时：引导解析要联系谁（界面据此请用户同意，D76）
    pub bootstrap: Option<Box<boot::BootstrapPlan>>,
    /// 窄修改被拒绝时：谁在用它（§12.3）
    pub refs: Vec<edit::Ref>,
}

impl TxnError {
    fn new(code: impl Into<String>) -> Self {
        TxnError { code: code.into(), ..Default::default() }
    }
}

fn log(msg: impl AsRef<str>) {
    eprintln!("privd: {}", msg.as_ref());
}

/// `--parse-extra-ca` 的文件最多多大
const MAX_EXTRA_CA: u64 = 1 << 20;

impl Daemon {
    /// 额外信任的 CA（只给模拟环境、虚拟机测试用）：privd 读好文件，把 PEM 文本放进给 privparse 的请求。
    /// privparse 在沙箱里，读不到任何文件（D88）。读不到时记日志、不带（HTTPS 会因为证书不受信任而失败）
    pub(super) fn parse_extra_ca_pem(&self) -> Option<String> {
        let path = self.cfg.parse_extra_ca.as_ref()?;
        let read = || -> std::io::Result<String> {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(fs::File::open(path)?, MAX_EXTRA_CA), &mut s)?;
            Ok(s)
        };
        match read() {
            Ok(s) => Some(s),
            Err(e) => {
                log(format!("读不到 --parse-extra-ca {}：{e}", path.display()));
                None
            }
        }
    }
}

/// 删掉一个目录（文件先覆盖再删），不跟着符号链接走
fn shred_tree(path: &std::path::Path) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                shred_tree(&e.path());
            }
        }
        let _ = fs::remove_dir(path);
    } else if meta.is_file() {
        vault::shred(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

impl Daemon {
    pub fn new(cfg: Config) -> Result<Arc<Daemon>, String> {
        let vault = vault::Vault::open(&cfg.state_dir, cfg.device_key.clone(), cfg.kdf).map_err(|e| e.to_string())?;
        let unlock_method = vault.method();
        let device_unlock = vault.device_unlock_available();
        // 引擎：固件自带的，或者升级装的（验证得过、比固件自带的新，engines.rs）
        let bundled_engine = engines::Engine {
            path: cfg.engine_bin.clone(),
            // 以引擎用户问它的版本（engine_exec.rs：引擎文件从不以 root 运行）
            version: engine_exec::version(&cfg.engine_bin, Self::engine_user_of(&cfg)).unwrap_or_default(),
            counter: cfg.engine_counter,
            bundled: true,
        };
        let engine = match &cfg.engine_dir {
            Some(dir) => {
                let store = engines::Store::new(dir, crate::release::trusted_keys());
                store.tidy();
                store.resolve(&bundled_engine)
            }
            None => bundled_engine.clone(),
        };
        let firmware = cfg.firmware_info.as_deref().and_then(firmware::read_info);
        if cfg.firmware_info.is_some() && firmware.is_none() {
            log("读不全镜像里的固件信息（版本、发布序号、平台）：不能升级固件");
        }
        let slots = firmware::open_slots(&cfg);
        // 上次检查补丁时 privd 死在半路，留下的检查用 TUN 网卡（持久的）删掉
        if sys::run("ip", &["link", "show", upgrade::PROBE_TUN]).is_ok() {
            let _ = sys::run("ip", &["link", "del", upgrade::PROBE_TUN]);
            log(format!("删掉了上次留下的 {}", upgrade::PROBE_TUN));
        }
        let ipv6 = sys::ipv6_available();
        let loaded = guard::Loaded {
            pppoe: sys::run("nft", &["list", "set", "netdev", "guard_nd", "nd_pppoe"]).is_ok(),
            boot: sys::run("nft", &["list", "set", "inet", "guard", "boot_entry"]).is_ok(),
            src: sys::run("nft", &["list", "set", "netdev", "guard_nd", "nd_src"]).is_ok(),
            bridge: sys::run("nft", &["list", "set", "bridge", "guard_br", "client_ports"]).is_ok(),
            portal: sys::run("nft", &["list", "set", "inet", "guard", "portal_clients"]).is_ok(),
            v6: sys::run("nft", &["list", "set", "inet", "guard", "sb_entry6"]).is_ok(),
            xray: sys::run("nft", &["list", "set", "inet", "guard", "xr_entry6"]).is_ok(),
            kwg: sys::run("nft", &["list", "map", "inet", "guard", "fast_marks"]).is_ok(),
            line: sys::run("nft", &["list", "set", "inet", "guard", "line_macs"]).is_ok(),
        };
        // 内核里的 WireGuard（D137）：上次留下的接口、表里的路由删掉，再看能不能建普通 WireGuard 接口
        let kcaps = kwgd::startup(loaded.kwg, ipv6);
        Ok(Arc::new(Daemon {
            ipv6,
            loaded,
            kcaps,
            clash_secret: sys::random_hex(16),
            ctl_password: sys::random_hex(16),
            xray_secret: sys::random_hex(16),
            ipdb: cfg.ip_country.as_deref().and_then(exittrace::open_ipdb),
            inner: Mutex::new(Inner {
                model: None,
                status: Status {
                    state: State::Starting,
                    reason: String::new(),
                    line: None,
                    exit_ip: None,
                    exit_country: None,
                    tun_bytes: None,
                    engine_pid: None,
                    engine_restarts: 0,
                    locked: false,
                    audit_paused: false,
                    unlock_method,
                    uplink_up: false,
                    uplink_family: "ipv4",
                    bootstrap: false,
                    language: None,
                    device_unlock_available: device_unlock.is_ok(),
                    device_unlock_reason: device_unlock.err().map(|u| u.code().to_string()).unwrap_or_default(),
                    device_key_backend: cfg.device_key.name().to_string(),
                    device_key_remaining: false,
                    engine: Some(upgrade::EngineStatus::from(&engine)),
                    engine_upgrade: None,
                    firmware: firmware.clone(),
                    firmware_upgrade: None,
                    clock: None,
                    split_down: vec![],
                    fast_lines: vec![],
                    updates: Default::default(),
                    portal: None,
                },
                engine_wanted: false,
                restart_requested: false,
                epoch: 0,
                verified: 0,
                failed: 0,
                txn: false,
                emergency: false,
                uplink_routes: vec![],
                pending_uplink: BTreeMap::new(),
                pending_wifi: Vec::new(),
                boot: None,
                line_down: None,
                line_fails: 0,
                line_poke: false,
                split_fails: BTreeMap::new(),
                split_due: false,
                trace_due: false,
                hops_due: false,
                retry_reason: None,
                txn_seq: 0,
                uplink_src: guard::UplinkSrc::default(),
                uplink_seen: guard::UplinkSrc::default(),
                sub_fetching: false,
                sub_epoch: 0,
                vault_epoch: 0,
                net_reload_due: false,
                v6: v6up::State::default(),
                uplink_wait: None,
                portal: Default::default(),
                measured: measure::Measured::new(),
                measured_dirty: false,
                measured_saved: None,
                measured_counts: (0, 0),
                measured_gen: 0,
                country_applied: measure::Applied::new(),
                fast_tables: Vec::new(),
                fast_segs: Vec::new(),
            }),
            cv: Condvar::new(),
            guard_baseline: Mutex::new(None),
            wlup_attach_failed: AtomicBool::new(false),
            wl: Mutex::new(wlup::State::new()),
            netcfg: Mutex::new(()),
            wlup_scan: Mutex::new(()),
            src_sync: Mutex::new(()),
            set_apply: Mutex::new(()),
            vault_epoch_now: AtomicU64::new(0),
            unload_seq: AtomicU64::new(0),
            vault: Mutex::new(vault),
            boot_abort: AtomicBool::new(false),
            portal_round_lock: Mutex::new(()),
            awg_caps: std::sync::OnceLock::new(),
            kwg_lock: Mutex::new(()),
            sessions: Mutex::new(auth::Sessions::new(cfg.session_idle, cfg.session_max_age, cfg.max_sessions)),
            limiter: Mutex::new(auth::Limiter::new(cfg.auth_delay)),
            wifi: Mutex::new(wifi::State::default()),
            ports: Mutex::new(BTreeMap::new()),
            bundled_engine,
            engine: Mutex::new(engine),
            firmware,
            firmware_job: Mutex::new(firmware::Job::default()),
            slots,
            clock_src: clock::Source::new(&cfg.run_dir),
            clock: Mutex::new(clock::State::new(cfg.time_retry)),
            time_round_lock: Mutex::new(()),
            sub: Mutex::new(subupdate::State::new(cfg.sub_timing)),
            upd: Mutex::new(updates::State::new(cfg.update_timing)),
            sub_pass: Mutex::new(()),
            sub_abort: AtomicBool::new(false),
            sub_previews: Mutex::new(import::PreviewCache::default()),
            cfg,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_state(g: &mut Inner, state: State, reason: impl Into<String>) {
        let reason = reason.into();
        if g.status.state != state || g.status.reason != reason {
            log(format!("状态：{state:?} {reason}"));
        }
        g.status.state = state;
        g.status.reason = reason;
        g.status.line =
            g.model.as_ref().filter(|m| m.exit_mode.mode == Mode::Global).map(|m| m.exit_mode.active.clone());
    }

    pub fn status(&self) -> Status {
        // 上联口有没有默认路由现查：向导要靠它决定提不提示改用手动地址或拨号（D75），不能是几秒前的旧值
        let up = Self::uplink_has_route();
        // 时钟的状态有自己的锁，不和 inner 嵌套
        let clock = self.clock_view();
        let mut g = self.lock();
        g.status.uplink_up = up;
        g.status.uplink_family = match g.v6.fam {
            singbox::Family::V4 => "ipv4",
            singbox::Family::V6 { nat64: None } => "ipv6",
            singbox::Family::V6 { nat64: Some(_) } => "ipv6_nat64",
        };
        g.status.bootstrap = g.boot.is_some();
        let mut st = g.status.clone();
        st.fast_lines = g.model.as_ref().map(|m| crate::kwg::fast_lines(m, &g.fast_segs)).unwrap_or_default();
        let configured = g.model.is_some();
        drop(g);
        st.exit_country = self.exit_country(st.exit_ip.as_deref());
        st.clock = Some(clock);
        st.portal = self.portal_status();
        // 每一项最近一次检查更新（D97）：多久以前现算；锁着时没有
        if configured {
            st.updates.checks = self.upd_checks();
        }
        st
    }

    pub fn model(&self) -> Option<Model> {
        self.lock().model.clone()
    }

    fn options(&self) -> Options {
        let (family, measured) = {
            let g = self.lock();
            (g.v6.fam, g.measured.clone())
        };
        Options {
            clash_secret: self.clash_secret.clone(),
            ctl_password: self.ctl_password.clone(),
            ipv6: self.ipv6,
            tun_mtu: self.cfg.tun_mtu,
            log_level: self.cfg.engine_log_level,
            family,
            xray_secret: self.xray_secret.clone(),
            // 按国家挑成员（D127）。配置事务期间不测（measure_ready），预校验和真正应用用的是同一份
            countries: measure::node_countries(&measured, self.ipdb.as_ref()),
            kernel: self.kcaps,
        }
    }

    // ---------------- guard 集合 ----------------

    fn extras(g: &Inner) -> Extras {
        let now = Instant::now();
        let (portal_probe, portal_probe_secs, portal_window) = Self::portal_extras(g, now);
        Extras {
            portal_probe,
            portal_probe_secs,
            portal_window,
            uplink6: g.v6.allowed(),
            family: g.v6.fam,
            pending: g.pending_uplink.clone(),
            boot: g
                .boot
                .as_ref()
                .filter(|b| now < b.deadline && !b.aborted)
                .map(|b| b.entries.clone())
                .unwrap_or_default(),
        }
    }

    fn extras_now(&self) -> Extras {
        Self::extras(&self.lock())
    }

    /// 期望的集合。没有模型时白名单为空，什么都出不去；上联口集合里照样放平台的上联口
    /// （上联优先只会更严，§7.2；引导解析的规则也靠它，D76），拨号的口按首次配置之前设的方式放。
    /// 引导解析期间再加上这一步放行的几项。
    fn desired(&self, m: Option<&Model>, locked: bool, x: &Extras) -> GuardSets {
        let mut s = match m {
            Some(m) => guard::desired(m, x.family, self.kcaps),
            None => {
                let mut s = GuardSets::default();
                // 还没有配置（首次启动向导）或者锁着（解锁页）：网段 1（设置用 WiFi、有线客户端口所在的网段）
                // 要能拿到地址、打开管理界面（§12.2）。转发照样不通：引擎没在跑，tun-out 没有载波，
                // 隧道表里只剩 unreachable；上联口和别的网段都不在这两个集合里
                s.client_ifaces.insert(SETUP_BRIDGE.into());
                s.mgmt_ifaces.insert(SETUP_BRIDGE.into());
                // 网段 1 里的设备之间（有线的电脑、WiFi 的手机）照常互通（§7.3）
                s.seg_v4.insert(SETUP_SEGMENT_V4.into());
                s.seg_v6.insert(guard::LINK_LOCAL_V6.into());
                s.uplink_ifaces.extend(self.cfg.platform_uplinks.iter().cloned());
                for (dev, mode) in &x.pending {
                    if matches!(mode, UplinkAddr::Pppoe { .. }) && self.cfg.platform_uplinks.contains(dev) {
                        s.uplink_ifaces.insert(model::ppp_ifname(dev));
                        s.pppoe_devs.insert(dev.clone());
                    }
                }
                s
            }
        };
        // WiFi 上联接口（§6.8）不管用没用都在上联口的集合里：它只会是上联，不能被当成客户端一侧的网卡
        s.uplink_ifaces.extend(self.cfg.wifi_uplink_dev.iter().cloned());
        s.boot_entry = x.boot.clone();
        s.portal_probe = x.portal_probe.clone();
        s.portal_probe_secs = x.portal_probe_secs;
        s.portal_window = x.portal_window.clone();
        s.uplink6_ifaces = x.uplink6.clone();
        if locked {
            match m {
                Some(m) => s.lockdown = m.segments.iter().map(|s| s.bridge()).collect(),
                None => {
                    s.lockdown.insert(SETUP_BRIDGE.into());
                }
            }
        }
        s
    }

    fn apply_sets(&self, s: &GuardSets) -> sys::Result<()> {
        sys::nft(&guard::to_nft_for(s, self.loaded))
    }

    /// 串行应用 guard 集合，总是读取最新的 lockdown 状态，避免与并发的 set_lockdown 交错覆盖
    fn apply_desired(&self, m: Option<&Model>, x: &Extras) -> sys::Result<()> {
        self.apply_desired_if(m, x, &|| true)
    }

    /// 同上，拿到锁以后 `still` 说还要写才写（解锁期间被锁定、清除了就不写，发现 92）
    fn apply_desired_if(&self, m: Option<&Model>, x: &Extras, still: &dyn Fn() -> bool) -> sys::Result<()> {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        if !still() {
            return Ok(());
        }
        let (locked, x) = self.live_extras(x);
        self.apply_sets(&self.desired(m, locked, &x))
    }

    /// 串行应用新旧集合的并集，总是读取最新的 lockdown 状态
    fn apply_union_desired(&self, a: Option<&Model>, xa: &Extras, b: Option<&Model>, xb: &Extras) -> sys::Result<()> {
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let (locked, xa) = self.live_extras(xa);
        let (_, xb) = self.live_extras(xb);
        let union = self.desired(a, locked, &xa).union(&self.desired(b, locked, &xb));
        self.apply_sets(&union)
    }

    /// 写集合的这一刻（调用的人拿着 set_apply）的紧急断网开关和网页登录的几项：网页登录的检测、登录窗口归 portal.rs 管，
    /// 它们在 set_apply 下自己写集合、自己清掉。调用的人手里的 Extras 是事务开头取的，中间检测可能已经结束：
    /// 照旧的写，会把清掉的 portal_probe 又写回去，审计看到"没有检测却有元素"就进紧急状态
    /// （I4 的验收里线路断着时拉黑设备遇到过，docs/sim-findings.md"I4 的验收"）
    fn live_extras(&self, x: &Extras) -> (bool, Extras) {
        let g = self.lock();
        let (portal_probe, portal_probe_secs, portal_window) = Self::portal_extras(&g, Instant::now());
        (g.status.locked, Extras { portal_probe, portal_probe_secs, portal_window, ..x.clone() })
    }

    fn bump_vault_epoch(&self, g: &mut Inner) {
        g.vault_epoch += 1;
        self.vault_epoch_now.store(g.vault_epoch, Ordering::SeqCst);
    }

    fn unload_seq(&self) -> u64 {
        self.unload_seq.load(Ordering::SeqCst)
    }

    /// 监管线程用：在 inner 的锁里看、在锁里擦（scrub_after_engine）。以前是在锁里看"没有配置"、放开锁以后才擦：
    /// 引擎停得慢（SIGTERM 最多等 3 秒）时，擦的时候下一个配置事务（紧急清除、回滚以后马上又 apply）已经开始，
    /// 刚写好、正在检查的 engine.next.json 被擦掉，事务失败（config_check_failed: ... no such file，发现 39 的 A4）。
    /// 现在擦的这段时间里事务开不了头（begin_txn 要这把锁），进行中的事务也不碰
    fn scrub_if_unconfigured(&self) {
        let g = self.lock();
        if scrub_after_engine(g.model.is_some(), g.txn, g.boot.is_some()) {
            self.scrub_run_dir();
        }
    }

    pub(super) fn wait_engine_stopped(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut g = self.lock();
        while g.status.engine_pid.is_some() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            g = self.cv.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    // ---------------- tun-out（D70） ----------------

    /// 建一个属于引擎用户的持久 TUN，配好地址、MTU 和隧道路由。可以重复调用。
    fn ensure_tun(&self) -> sys::Result<()> {
        let t = singbox::TUN_NAME;
        if !sys::link_exists(t) {
            let (u, g) = (self.cfg.engine_uid.to_string(), self.cfg.engine_gid.to_string());
            sys::run("ip", &["tuntap", "add", "dev", t, "mode", "tun", "user", &u, "group", &g])?;
        }
        sys::run("ip", &["addr", "replace", singbox::TUN_V4, "dev", t])?;
        // 引擎退出后 tun-out 没有载波，忽略经过它的路由，落到 unreachable 兜底：客户端立刻失败
        sys::sysctl(&format!("net.ipv4.conf.{t}.ignore_routes_with_linkdown"), "1")?;
        if self.ipv6 {
            // 系统默认不给新网卡开 IPv6（§6.2），这里显式打开（docs/sim-findings.md 发现 7）
            sys::sysctl(&format!("net.ipv6.conf.{t}.disable_ipv6"), "0")?;
            sys::sysctl(&format!("net.ipv6.conf.{t}.ignore_routes_with_linkdown"), "1")?;
            sys::run("ip", &["-6", "addr", "replace", singbox::TUN_V6, "dev", t, "nodad"])?;
        }
        sys::run("ip", &["link", "set", t, "mtu", &self.cfg.tun_mtu.to_string(), "up"])?;
        self.ensure_tun_dev_access()?;
        sys::run("ip", &["route", "replace", "default", "dev", t, "table", TABLE_TUNNEL])?;
        if self.ipv6 {
            sys::run("ip", &["-6", "route", "replace", "default", "dev", t, "table", TABLE_TUNNEL])?;
        }
        Ok(())
    }

    // ---------------- 网络侧的运行时配置（D74、D75） ----------------

    /// 交给平台脚本。紧急状态下带 `--no-reload`：只改 UCI 和文件，不让 netifd 重新加载。重新加载会把审计关掉的
    /// 上联口重新拉起来（配置变了的口 netifd 会重启它，例如紧急清除把拨号改回 DHCP），也会把别的还没生效的改动
    /// 一起生效；所以紧急状态下谁都不重新加载，恢复时（recover）再一次生效（reload_deferred），重启的话开机就按改好的
    /// 配置来。撤掉机密（锁定、紧急清除）因此不用等到出了紧急状态（发现 39 的 H2、M1）
    fn net_hook(&self, input: &str) {
        let deferred = self.lock().emergency;
        self.run_net_hook(input, deferred);
    }

    /// `defer`：带 `--no-reload`，记下恢复时要重新加载。恢复时的那一次（reload_deferred）显式地不带：
    /// 那时紧急状态还没清掉
    fn run_net_hook(&self, input: &str, defer: bool) {
        let Some(hook) = &self.cfg.net_hook else { return };
        let args: &[&str] = if defer { &["--no-reload"] } else { &[] };
        if let Err(e) = sys::run_stdin(&hook.to_string_lossy(), args, Some(input)) {
            log(format!("网络配置脚本失败：{e}"));
        }
        if defer {
            self.lock().net_reload_due = true;
        }
    }

    /// 恢复时：紧急状态下只改了配置的（net_hook、wifi.rs 带 `--no-reload` 的），让 netifd 重新加载一次。
    /// recover 在 guard 确认原样之后、拉起上联口之前调用它，这时紧急状态还没清掉，所以显式地重新加载（发现 39 的 A5）。
    /// 有网络配置的平台脚本时经它（按现在该有的样子再交一遍，脚本最后重新加载，WiFi 也跟着生效），没有时只让 WiFi 的
    /// 平台脚本重新加载（模拟环境）
    fn reload_deferred(&self, m: Option<&Model>) {
        log("恢复：让紧急状态下改好的网络、WiFi 配置生效");
        if self.cfg.net_hook.is_some() {
            let _n = self.netcfg_lock();
            // 还没有配置、向导里设过上联口的方式或者连过 WiFi（D75、§6.8）：交的是它，不是 lock（lock 会把它撤掉）
            let (pending, wifi) = {
                let g = self.lock();
                (g.pending_uplink.clone(), g.pending_wifi.clone())
            };
            let input = match m {
                Some(m) => self.netcfg_text(m),
                None if !pending.is_empty() || !wifi.is_empty() => self.pending_input(&pending, &wifi),
                None => {
                    self.v6_forget();
                    "lock\n".into()
                }
            };
            self.run_net_hook(&input, false);
        } else {
            self.wifi_reload();
        }
    }

    fn netcfg_lock(&self) -> MutexGuard<'_, ()> {
        self.netcfg.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 网络侧的全部运行时配置：ULA 前缀加上联口的那几行
    fn netcfg_text(&self, m: &Model) -> String {
        let ula = m.ula_prefix.as_deref().map(|p| format!("ula {p}\n")).unwrap_or_default();
        format!("{ula}{}", self.uplink_text(m))
    }

    fn uplink_text(&self, m: &Model) -> String {
        self.uplink_text_for(&m.uplinks, &m.uplink_addr, &m.wifi_networks)
    }

    /// 上联口的那几行：用的有线口的地址方式；平台上这次不用的有线口（WiFi 上联时）关掉；WiFi 上联时客户端接口此刻要连的
    /// 网络（wlup.rs，没有要连的就没有这几行，netcfg 撤掉客户端接口）。拼的时候要拿着 netcfg 锁（要连的网络不会中途换）
    fn uplink_text_for(
        &self,
        uplinks: &[String],
        addr: &BTreeMap<String, UplinkAddr>,
        wifi: &[model::WifiNetwork],
    ) -> String {
        let mut out = wired_text(uplinks, addr, self.cfg.wifi_uplink_dev.as_deref());
        for d in self.cfg.platform_uplinks.iter().filter(|d| !uplinks.contains(d)) {
            out += &format!("uplink {d} off\n");
        }
        out + &self.wlup_text(uplinks, wifi) + &self.v6_netcfg_lines(uplinks, addr)
    }

    /// 还没有配置时用的上联口：向导里连了 WiFi 就是 WiFi 上联接口，否则是平台的有线上联口
    fn pending_uplinks(&self, wifi: &[model::WifiNetwork]) -> Vec<String> {
        match self.cfg.wifi_uplink_dev.as_ref().filter(|_| !wifi.is_empty()) {
            Some(w) => vec![w.clone()],
            None => self.cfg.platform_uplinks.clone(),
        }
    }

    /// 还没有配置时交给平台脚本的：首次配置之前设的方式、连的 WiFi（没有 ULA）、打开了 IPv6 的口（D115）；
    /// 都没有时回到出厂状态
    fn pending_input(&self, pending: &BTreeMap<String, UplinkAddr>, wifi: &[model::WifiNetwork]) -> String {
        if pending.is_empty() && wifi.is_empty() && self.lock().v6.on.is_empty() {
            "reset\n".into()
        } else {
            self.uplink_text_for(&self.pending_uplinks(wifi), pending, wifi)
        }
    }

    /// 把 ULA 前缀和上联口的地址方式设到系统上。None：撤掉解锁后才有的那些设置（锁定）。
    pub(super) fn apply_netcfg(&self, m: Option<&Model>) {
        self.apply_netcfg_if(m, &|| true)
    }

    /// 同上，拿到锁以后 `still` 说还要写才写：等锁、扫描 WiFi 期间被锁定、清除了，不能把上联的账号、密码又写回去（发现 92）
    fn apply_netcfg_if(&self, m: Option<&Model>, still: &dyn Fn() -> bool) {
        let _n = self.netcfg_lock();
        if !still() {
            return;
        }
        let input = match m {
            Some(m) => self.netcfg_text(m),
            None => {
                self.wl().forget_all();
                self.v6_forget();
                "lock\n".into()
            }
        };
        self.net_hook(&input);
    }

    /// 首次配置之前单独设的上联口地址方式、连的 WiFi；都没有时回到出厂状态。
    /// 拿到锁以后才读：等锁期间紧急清除过，读到的是空的，不会把清除掉的宽带账号又写回去（发现 92）
    fn apply_pending_netcfg(&self) {
        let _n = self.netcfg_lock();
        let (pending, wifi) = {
            let g = self.lock();
            (g.pending_uplink.clone(), g.pending_wifi.clone())
        };
        if wifi.is_empty() {
            self.wl().idle();
        }
        self.net_hook(&self.pending_input(&pending, &wifi));
    }

    /// 回到出厂状态：上联口用 DHCP（首次启动、紧急清除、第一份配置回滚）。
    pub(super) fn reset_netcfg(&self) {
        let _n = self.netcfg_lock();
        self.wl().forget_all();
        self.v6_forget();
        self.net_hook("reset\n");
    }

    /// uplink 表里有默认路由：IPv4 的，或者只给 IPv6 的上联打开了 IPv6 时 IPv6 的（D115）
    fn uplink_has_route() -> bool {
        !Self::uplink_route_devs().is_empty()
    }

    /// uplink 表里默认路由经过的网卡，两个地址族（IPv6 关着时没有 IPv6 的路由，内核没有 IPv6 时读不到）
    fn uplink_route_devs() -> Vec<String> {
        let mut devs = Vec::new();
        for fam in ["-4", "-6"] {
            if let Ok(o) = sys::run("ip", &[fam, "route", "show", "table", TABLE_UPLINK]) {
                devs.extend(default_route_devs(&o));
            }
        }
        devs
    }

    /// 等上联口拿到默认路由（手动地址立刻就有，拨号要几秒）。
    pub(super) fn wait_uplink(&self, timeout: Duration) -> bool {
        self.wait_uplink_while(timeout, &|| true)
    }

    /// 同上，`still` 说不用等了就马上返回
    fn wait_uplink_while(&self, timeout: Duration, still: &dyn Fn() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if Self::uplink_has_route() {
                return true;
            }
            if Instant::now() >= deadline || !still() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// 等 `devs` 里的一个拿到默认路由（换了上联口的方式、换了 WiFi 网络以后）。只认这几个：换上联时原来那个口的路由
    /// 可能还在。等不到时给原因：有线口是 uplink_down；WiFi 上联按等的时候客户端接口的样子细分（wlup::Diag），
    /// wpa_supplicant 停用了网络（认证失败）就不再等
    fn wait_uplink_on(&self, devs: &[String], timeout: Duration) -> Result<(), String> {
        let wifi = self.cfg.wifi_uplink_dev.as_ref().is_some_and(|w| devs.contains(w));
        let mut diag = wlup::Diag::default();
        let start = Instant::now();
        let mut next_poll = start;
        let (mut timeout, mut extended) = (timeout, false);
        loop {
            if Self::uplink_route_devs().iter().any(|d| devs.contains(d)) {
                return Ok(());
            }
            let now = Instant::now();
            if wifi && now >= next_poll {
                next_poll = now + Duration::from_secs(2);
                if diag.see(&self.wlup_status(), now - start) {
                    return Err(diag.code().into());
                }
            }
            if now >= start + timeout {
                // 连着而没有 IPv4 地址的口：可能是只给 IPv6 的网络，等它打开 IPv6、拿到路由（v6up.rs，只多等一次）
                if !extended && self.v6_capable() && self.lock().v6.waiting(devs) {
                    extended = true;
                    timeout += v6up::WAIT + Duration::from_secs(5);
                    continue;
                }
                return Err(if wifi { diag.code().into() } else { "uplink_down".into() });
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// 手动地址生效前先探测有没有人在用（D75）。已经在自己网卡上的地址不用探测。
    fn static_conflict(new: &Model, old: Option<&Model>) -> Option<String> {
        let old_addr = old.map(|o| o.uplink_addr.clone());
        Self::static_conflict_for(&new.uplinks, &new.uplink_addr, old_addr.as_ref())
    }

    fn static_conflict_for(
        uplinks: &[String],
        addr: &BTreeMap<String, UplinkAddr>,
        old: Option<&BTreeMap<String, UplinkAddr>>,
    ) -> Option<String> {
        for dev in uplinks {
            let Some(mode @ UplinkAddr::Static { address, gateway }) = addr.get(dev) else { continue };
            if old.is_some_and(|o| o.get(dev) == Some(mode)) {
                continue;
            }
            let Some((ip, _, _)) = model::parse_static(address, gateway) else { continue };
            if sys::dev_has_addr(dev, ip) {
                continue;
            }
            match sys::arp_in_use(dev, ip, Duration::from_millis(1500)) {
                Ok(true) => return Some(dev.clone()),
                Ok(false) => {}
                Err(e) => log(format!("探测不了 {ip} 有没有被占用：{e}")),
            }
        }
        None
    }

    /// 引擎没有 CAP_NET_ADMIN，只能打开 /dev/net/tun 再接上属于自己的持久 TUN，所以要能读写这个设备节点。
    /// OpenWrt 上它是 0600 root:root（docs/sim-findings.md 发现 15）：这时只给引擎的组开读写（0660），
    /// 不开放给所有用户。已经能读写（例如别的发行版的 0666）就不动。
    fn ensure_tun_dev_access(&self) -> sys::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dev = std::path::Path::new("/dev/net/tun");
        let md = fs::metadata(dev).map_err(|e| format!("/dev/net/tun: {e}"))?;
        let mode = md.mode() & 0o777;
        if mode & 0o006 == 0o006 || (md.gid() == self.cfg.engine_gid && mode & 0o060 == 0o060) {
            return Ok(());
        }
        chown(dev, Some(0), Some(self.cfg.engine_gid)).map_err(|e| format!("chown /dev/net/tun: {e}"))?;
        fs::set_permissions(dev, fs::Permissions::from_mode(0o660)).map_err(|e| format!("chmod /dev/net/tun: {e}"))?;
        log(format!("/dev/net/tun 改为 root:{} 0660，引擎才能打开", self.cfg.engine_gid));
        Ok(())
    }

    // ---------------- 引擎配置 ----------------

    fn engine_dir(&self) -> PathBuf {
        self.cfg.run_dir.join("engine")
    }

    /// 现在用的引擎文件（固件自带的，或者升级装的，upgrade.rs）
    fn engine_bin(&self) -> PathBuf {
        self.engine.lock().unwrap_or_else(|e| e.into_inner()).path.clone()
    }

    /// 引擎目录里 Tailscale 的状态目录（节点的私钥在里面）：不在 keep 里的都删掉（D86）
    pub(super) fn tidy_ts_state(&self, keep: Vec<String>) {
        let Ok(rd) = fs::read_dir(self.engine_dir()) else { return };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(singbox::TS_STATE_PREFIX) && !keep.contains(&name) {
                shred_tree(&e.path());
            }
        }
    }

    fn engine_user_of(cfg: &Config) -> engine_exec::EngineUser {
        engine_exec::EngineUser { uid: cfg.engine_uid, gid: cfg.engine_gid }
    }

    /// 一次性运行引擎文件时用的身份（engine_exec.rs）
    fn engine_user(&self) -> engine_exec::EngineUser {
        Self::engine_user_of(&self.cfg)
    }

    /// 生成配置写到 name，再用引擎自己的检查预校验（§11.3 第 2 步）。有交给 Xray 的节点时，同一份规划里给 Xray 的
    /// 配置写到对应的 xray*.json，先用 Xray 自己的检查预校验（D124）
    fn write_engine_config(&self, m: &Model, name: &str) -> Result<PathBuf, TxnError> {
        self.write_configs(m, name).map(|(p, _)| p)
    }

    fn write_configs(&self, m: &Model, name: &str) -> Result<(PathBuf, Option<xrayd::XrayConfig>), TxnError> {
        self.write_configs_with(m, name, &self.options())
    }

    fn write_configs_with(
        &self,
        m: &Model,
        name: &str,
        opt: &Options,
    ) -> Result<(PathBuf, Option<xrayd::XrayConfig>), TxnError> {
        let (cfg, xray) = singbox::generate_with_xray(m, opt).map_err(|issues| {
            // 按国家挑不出成员（D127）单独给码：模型本身没错，取决于实测结果
            if issues.iter().any(|i| i.code == "group_no_country_match") {
                return TxnError { code: "group_no_country_match".into(), issues, ..Default::default() };
            }
            TxnError { code: "invalid_model".into(), issues, rolled_back: false, ..Default::default() }
        })?;
        let xray = self.write_xray_config(xray.as_ref(), name)?;
        let dir = self.engine_dir();
        fs::create_dir_all(&dir).map_err(|e| TxnError::new(format!("engine_dir: {e}")))?;
        chown(&dir, Some(self.cfg.engine_uid), Some(self.cfg.engine_gid)).ok();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok();
        let path = self.cfg.run_dir.join(name);
        let data = serde_json::to_vec_pretty(&cfg).unwrap();
        sys::write_atomic(&path, &data, 0o640).map_err(TxnError::new)?;
        chown(&path, Some(0), Some(self.cfg.engine_gid)).ok();
        // 以引擎用户检查（engine_exec.rs）：配置文件是 root:引擎组 0640，它读得到
        engine_exec::check(&self.engine_bin(), self.engine_user(), &path)
            .map_err(|e| TxnError::new(format!("config_check_failed: {e}")))?;
        Ok((path, xray))
    }

    /// 起引擎（有交给 Xray 的节点时先起 Xray，等它的入站都在听，D124）
    fn spawn_engine(&self, m: &Model) -> Result<xrayd::Tunnel, String> {
        self.ensure_tun()?;
        let opt = self.options();
        let (config, xray) = self.write_configs_with(m, "engine.json", &opt).map_err(|e| e.code)?;
        // 这一次按国家挑了哪些成员（D127）：测量线程拿它和新的实测结果比
        self.lock().country_applied = measure::country_members(m, &opt.countries);
        // 内核里的 WireGuard、AmneziaWG 节点和快速通道的表（D137）：引擎绑定它们的接口，先建好
        self.kwg_up(m, &opt)?;
        let mut xray = match &xray {
            Some(x) => match self.spawn_xray(x) {
                Ok(x) => Some(x),
                Err(e) => {
                    self.kwg_down();
                    return Err(e);
                }
            },
            None => None,
        };
        match self.spawn_engine_only(m, &config) {
            Ok(engine) => Ok(xrayd::Tunnel { engine, xray }),
            Err(e) => {
                if let Some(x) = xray.as_mut() {
                    Self::stop_process(x);
                }
                self.kwg_down();
                Err(e)
            }
        }
    }

    fn spawn_engine_only(&self, m: &Model, config: &std::path::Path) -> Result<Child, String> {
        let dir = self.engine_dir();
        let log = engine_exec::open_run_log(&self.cfg.run_dir.join("engine.log"), engine_exec::RUN_LOG_MAX)
            .map_err(|e| e.to_string())?;
        // Tailscale 的状态目录：只留这份配置要用的那一个（换了协调服务器或密钥、去掉了节点，旧的删掉，D86）
        self.tidy_ts_state(singbox::ts_state_dirs(m));
        let mut cmd = Command::new(self.engine_bin());
        cmd.arg("run")
            .arg("-c")
            .arg(config)
            .arg("-D")
            .arg(&dir)
            .current_dir(&dir)
            .uid(self.cfg.engine_uid)
            .gid(self.cfg.engine_gid)
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log);
        // 引擎的环境变量只有 ENGINE_ENV 里那几个（Tailscale 端点只经 DERP 中继，D86，见 engine_exec.rs）。
        // 测试时另外信任模拟环境的 CA：Tailscale 连协调服务器和 DERP 时自己核对证书，用的是系统的根证书
        cmd.env_clear().envs(engine_exec::ENGINE_ENV);
        if let Some(ca) = &self.cfg.parse_extra_ca {
            cmd.env("SSL_CERT_FILE", ca);
        }
        // 不给引擎任何 capabilities（D70、D72）：std 在 setuid 时清空附加组，
        // 从 root 切到普通用户后 capabilities 也随之清空；no_new_privs 让它再也拿不回来
        // （setuid 程序、文件 capabilities 都不起作用，和一次性的运行一样，engine_exec.rs）。
        // privd 死了引擎也跟着死（PDEATHSIG 绑定在创建它的线程上，监管线程常驻）：
        // 没有人看管的引擎不应该继续跑。
        let parent = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                sys::clear_signal_mask()?;
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
        cmd.spawn().map_err(|e| format!("启动引擎：{e}"))
    }

    // ---------------- Clash API ----------------

    fn clash(&self, method: &str, path: &str, body: Option<&str>) -> Result<http::Response, String> {
        self.clash_within(method, path, body, Duration::from_secs(2))
    }

    /// 同 clash，读回复最多等 `timeout`：延迟测试要等引擎测完（它自己的上限在请求里），见发现 65
    fn clash_within(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<http::Response, String> {
        let auth = format!("Bearer {}", self.clash_secret);
        http::request(singbox::CLASH_API, method, path, &[("Authorization", &auth)], body, timeout)
    }

    fn clash_ready(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.clash("GET", "/version", None).is_ok_and(|r| r.status == 200) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        false
    }

    fn selector_now(&self, sel: &str) -> Result<String, String> {
        Self::selector_in(sel, &self.clash("GET", &format!("/proxies/{sel}"), None)?)
    }

    /// Clash API 对 GET /proxies/<选择器> 的回复里选中的成员
    fn selector_in(sel: &str, r: &http::Response) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(&r.body).map_err(|e| e.to_string())?;
        v["now"].as_str().map(str::to_string).ok_or_else(|| format!("选择器 {sel} 没有 now"))
    }

    fn select(&self, sel: &str, line: &str) -> Result<(), String> {
        Self::selected(sel, &self.put_selector(sel, line)?)
    }

    fn put_selector(&self, sel: &str, line: &str) -> Result<http::Response, String> {
        self.clash("PUT", &format!("/proxies/{sel}"), Some(&serde_json::json!({ "name": line }).to_string()))
    }

    /// Clash API 对 PUT /proxies/<选择器> 的回复：切过去了没有
    fn selected(sel: &str, r: &http::Response) -> Result<(), String> {
        if r.status == 204 {
            Ok(())
        } else {
            Err(format!("切换选择器 {sel} 失败：{} {}", r.status, r.body))
        }
    }

    /// 期望的选择器状态：(选择器, 线路出口标签)。
    /// `fam`：上联此刻的地址族（成员的标签按它生成）。地址族变了马上要求重启引擎（v6up.rs），这时不核对
    fn expected_selectors(m: &Model, fam: singbox::Family) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = m
            .segments
            .iter()
            .map(|s| (singbox::segment_selector(s.index), singbox::line_tag(m, m.segment_chain(s))))
            .collect();
        v.push((singbox::SYSTEM_SELECTOR.into(), singbox::line_tag(m, m.system_line())));
        // 固定了节点的手动群组：每条用到它的线路，那一跳的选择器都要选这个节点（group_select）
        for c in &m.chains {
            for hop in 1..=c.hops.len() {
                if let Some(tag) = singbox::pinned_tag(m, c, hop, fam) {
                    v.push((singbox::hop_tag(&c.id, hop), tag));
                }
            }
        }
        v
    }

    // ---------------- 验证（§8.2） ----------------

    /// 经 127.0.0.1:`port` 的控制面入站向自己的回显地址（http://）发一个 GET，回答原样返回（健康检查、对时共用，D136）。
    /// `t`：连接和每次读写最多等多久
    pub(super) fn echo_get(&self, url: &str, port: u16, t: Duration) -> Result<http::Response, String> {
        let (host, hport, path) = singbox::parse_http_url(url).ok_or("echo_url 格式错误")?;
        let proxy = format!("127.0.0.1:{port}");
        let s = http::socks5_connect(&proxy, singbox::CTL_USER, &self.ctl_password, &host, hport, t)?;
        http::request_on_limit(s, "GET", &host, &path, &[], None, 64 * 1024)
    }

    /// 经 127.0.0.1:`port` 的控制面入站访问自己的回显地址（http://），拿到出口 IP。`t`：连接和每次读写最多等多久
    pub(super) fn echo_via(&self, url: &str, port: u16, t: Duration) -> Result<String, String> {
        let r = self.echo_get(url, port, t)?;
        let ip = r.body.trim().to_string();
        if r.status != 200 || ip.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("回显地址返回 {}：{}", r.status, r.body.chars().take(80).collect::<String>()));
        }
        Ok(ip)
    }

    /// 经某个控制面入站做一次健康检查。有回显地址时返回出口 IP。
    fn probe(&self, m: &Model, ctl: &singbox::ControlInbound) -> Result<Option<String>, String> {
        if let Some(url) = &m.echo_url {
            self.echo_via(url, ctl.port, Duration::from_secs(5)).map(Some)
        } else {
            // 没有自己的回显服务（D47）：用 sing-box 的延迟测试访问 probe_url。引擎最多测 PROBE_DELAY_MS，
            // 读回复要比它多等一会儿，不然慢的线路（多跳、远的入口）测得出来也算成不通（发现 65）
            let path =
                format!("/proxies/{}/delay?timeout={PROBE_DELAY_MS}&url={}", ctl.target, http::urlencode(&m.probe_url));
            let r = self.clash_within("GET", &path, None, Duration::from_millis(PROBE_DELAY_MS + 2000))?;
            if r.status == 200 && r.body.contains("delay") {
                Ok(None)
            } else {
                Err(format!("延迟测试失败：{} {}", r.status, r.body))
            }
        }
    }

    /// 逐个网段（和系统线路）做健康检查，返回第一个网段看到的出口 IP。
    ///
    /// `wait_uplink`：查不通而 uplink 表里没有默认路由时（上联口正在换拿地址的方式、DHCP 还没给地址），
    /// 先等上联口回来（最多 CHECK_UPLINK_WAIT，一次）再接着查，这一次不算。服务用户这时的连接立刻失败
    /// （1150 号规则，发现 26），不等的话几次检查在一两秒里就用完了，把"上联口还没好"当成"线路不通"。
    /// 配置事务和引擎启动时等；线路检查（line_watch）不等，照常报告。线路用到 Tailscale、OpenVPN、OpenConnect 节点时，配置事务和
    /// 引擎启动的检查一直查到通了，最多 CHECK_TAILSCALE_WAIT（等它重新注册、连上）；线路检查不用。
    /// 等的时候引擎不要了（锁定、紧急清除、紧急断网）就不再查：监管线程查完才停引擎，不能让它多跑几十秒（发现 92）
    fn health_check(&self, m: &Model, wait_uplink: bool) -> Result<Option<String>, String> {
        let wanted = || {
            let g = self.lock();
            !wait_uplink || (g.engine_wanted && !g.emergency && g.model.is_some())
        };
        let mut first_ip = None;
        let mut may_wait = wait_uplink;
        let ctls = singbox::control_inbounds(m);
        let started = Instant::now();
        for c in ctls.iter().filter(|c| !c.per_line) {
            // 只有这条线路用到 Tailscale 节点时才等它注册，用到 OpenVPN、OpenConnect 节点时等它连上（D122）；
            // 别的线路不通照旧 4 次就算
            let ts = singbox::selector_chain(m, &c.target)
                .is_some_and(|ch| singbox::chain_uses_tailscale(m, ch) || singbox::chain_uses_vpn(m, ch));
            let ts_until = (wait_uplink && ts).then(|| started + CHECK_TAILSCALE_WAIT);
            let mut last = String::new();
            let mut ok = false;
            let mut attempt = 0;
            while attempt < 4 || ts_until.is_some_and(|t| Instant::now() < t) {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_millis(800));
                }
                if !wanted() {
                    return Err(format!("health_check_failed: {}：引擎不要了，不再检查", c.target));
                }
                attempt += 1;
                match self.probe(m, c) {
                    Ok(ip) => {
                        if first_ip.is_none() {
                            first_ip = ip;
                        }
                        ok = true;
                        break;
                    }
                    Err(e) => {
                        last = e;
                        if may_wait && !Self::uplink_has_route() {
                            may_wait = false;
                            log("健康检查时上联口没有默认路由，等它回来再查");
                            if self.wait_uplink_while(CHECK_UPLINK_WAIT, &wanted) {
                                attempt = 0;
                            }
                        }
                    }
                }
            }
            if !ok {
                return Err(format!("health_check_failed: {}：{last}", c.target));
            }
        }
        Ok(first_ip)
    }

    /// 切换以后（引擎早就起来了）：等 Clash API、核对选择器（不一致就改正）、健康检查。
    fn verify(&self, m: &Model) -> Result<Option<String>, String> {
        if !self.clash_ready(CLASH_API_WAIT) {
            return Err("clash_api_unreachable".into());
        }
        self.verify_ready(m)
    }

    /// 引擎刚启动（监管线程）：同上，另外记下引擎进程起来（`spawned`）以后过了多久 Clash API 才回应
    /// （真机上它够不够 CLASH_API_WAIT，发现 30）
    fn verify_started(&self, m: &Model, spawned: Instant) -> Result<Option<String>, String> {
        if !self.clash_ready(CLASH_API_WAIT) {
            log(format!("引擎启动 {} 秒以后 Clash API 还没有回应", CLASH_API_WAIT.as_secs()));
            return Err("clash_api_unreachable".into());
        }
        log(format!("引擎启动 {} 毫秒以后 Clash API 回应了", spawned.elapsed().as_millis()));
        self.verify_ready(m)
    }

    /// Clash API 已经回应：核对选择器（不一致就改正），再做健康检查。核对选择器时 Clash API 断了、超时了是
    /// clash_api_unreachable，回的不对是 clash_api_error，都带着细节（状态原因，界面只看冒号前面的码）
    fn verify_ready(&self, m: &Model) -> Result<Option<String>, String> {
        let read = |sel: &str| -> Result<String, String> {
            let r = self
                .clash("GET", &format!("/proxies/{sel}"), None)
                .map_err(|e| format!("clash_api_unreachable: {e}"))?;
            Self::selector_in(sel, &r).map_err(|e| format!("clash_api_error: {e}"))
        };
        let fam = self.lock().v6.fam;
        for (sel, line) in Self::expected_selectors(m, fam) {
            if read(&sel)? != line {
                let r = self.put_selector(&sel, &line).map_err(|e| format!("clash_api_unreachable: {e}"))?;
                Self::selected(&sel, &r).map_err(|e| format!("clash_api_error: {e}"))?;
            }
            let now = read(&sel)?;
            if now != line {
                return Err(format!("selector_mismatch: {sel} 是 {now}，期望 {line}"));
            }
        }
        self.health_check(m, true)
    }

    // ---------------- 引擎监管 ----------------

    fn write_pidfile(&self, pid: Option<u32>) {
        if let Some(p) = &self.cfg.engine_pidfile {
            match pid {
                Some(pid) => {
                    let _ = sys::write_atomic(p, pid.to_string().as_bytes(), 0o644);
                }
                None => {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }

    fn supervise(self: Arc<Self>) {
        let mut backoff = self.cfg.restart_backoff;
        loop {
            let (m, epoch, vault_epoch) = {
                let mut g = self.lock();
                loop {
                    let ready = g.engine_wanted && !g.emergency && g.model.is_some();
                    if !ready || g.restart_requested {
                        // 停过、锁过、进过紧急状态，或者有人要求重启：这一次启动是被要求的，不算自动重试
                        g.retry_reason = None;
                    }
                    if start_now(ready, g.retry_reason.is_some(), g.txn) {
                        break;
                    }
                    g = if ready {
                        // 只是在让着配置事务：每 200 毫秒再看一次，和 wait_child 一样。占着事务的操作有的结束时
                        // 不通知（换口令，unlock.rs 的 rekey），只等通知的话会一直等到别的什么通知
                        self.cv.wait_timeout(g, Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner()).0
                    } else {
                        self.cv.wait(g).unwrap_or_else(|e| e.into_inner())
                    };
                }
                g.epoch += 1;
                g.restart_requested = false;
                // 核对在线路检查之前失败以后的自动重启（retry_reason 还在）：状态留在断网保护中、原因不变，
                // 这一次核对完再改。被要求的启动才是"启动中"
                if !g.txn && g.retry_reason.is_none() {
                    Self::set_state(&mut g, State::Starting, "");
                }
                (g.model.clone().unwrap(), g.epoch, g.vault_epoch)
            };
            let started = Instant::now();
            let mut child = match self.spawn_engine(&m) {
                Ok(c) => c,
                Err(e) => {
                    log(format!("引擎启动失败：{e}"));
                    let mut g = self.lock();
                    g.failed = epoch;
                    // 没有引擎：线路通不通不知道
                    (g.line_down, g.line_fails, g.retry_reason) = (None, 0, None);
                    let active = !g.emergency && g.model.is_some() && g.engine_wanted;
                    if active && !g.txn {
                        // 按国家挑不出成员（D127）：原因直接写这个码，界面提示去掉国家限制或者换节点
                        let reason = if e == "group_no_country_match" || e == "awg_unavailable" {
                            e
                        } else {
                            format!("engine_start_failed: {e}")
                        };
                        Self::set_state(&mut g, State::FailClosed, reason);
                    }
                    self.cv.notify_all();
                    let deadline = Instant::now() + backoff;
                    while Instant::now() < deadline
                        && !g.restart_requested
                        && g.engine_wanted
                        && !g.emergency
                        && g.model.is_some()
                    {
                        let left = deadline.saturating_duration_since(Instant::now());
                        g = self.cv.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
                    }
                    drop(g);
                    self.scrub_if_unconfigured();
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };
            let pid = child.engine.id();
            let stop_now = {
                let mut g = self.lock();
                if !g.engine_wanted
                    || g.emergency
                    || g.model.is_none()
                    || g.vault_epoch != vault_epoch
                    || g.restart_requested
                {
                    true
                } else {
                    g.status.engine_pid = Some(pid);
                    false
                }
            };
            if stop_now {
                Self::stop_child(&mut child);
                self.kwg_down();
                self.write_pidfile(None);
                self.scrub_if_unconfigured();
                self.cv.notify_all();
                continue;
            }
            self.write_pidfile(Some(pid));

            let spawned = Instant::now();
            let res = self.verify_started(&m, spawned);
            let checked = self.record_check(&m, epoch, &res);
            // 在线路检查之前失败了：等这一次的退避，到点再看一次（见下）。这期间被要求重启、停止，照常处理
            let mut retry_at = matches!(checked, Checked::Retry { .. }).then(|| Instant::now() + backoff);
            if let (Some(_), Err(e)) = (retry_at, &res) {
                log(format!(
                    "引擎的核对没有通过（{e}）：{} 秒以后 Clash API 回应了就地核对，还没有回应就重启引擎",
                    backoff.as_secs_f32()
                ));
            }

            let exit = loop {
                if let Some(exit) = self.wait_child(&mut child, retry_at) {
                    break exit;
                }
                // 退避到点：没有人要求、没有配置事务，引擎进程还在。它只是起来得慢（每次都要 10 秒以上才打开
                // Clash API 的引擎），这时已经回应了：就地核对一次（同一个 epoch、同一份模型），通过了就留着它。
                // 每次都重启的话，这样的引擎每次都在打开之前被停下，永远起不来。这期间 gate 是 Restarting，
                // 没有事务经它的 Clash API 切过选择器。每个引擎只就地核对一次（之后 retry_at 是 None，或者已经停下）
                let answered = self.clash_answers(DEADLINE_PROBE);
                let checked = if answered {
                    log(format!(
                        "退避到点，引擎启动 {} 毫秒以后 Clash API 回应了：就地核对这个引擎",
                        spawned.elapsed().as_millis()
                    ));
                    let res = self.verify_ready(&m);
                    let c = self.record_check(&m, epoch, &res);
                    match &res {
                        Ok(_) => log("就地核对通过"),
                        Err(e) if c == Checked::LineDown => log(format!("就地核对：线路查不通（{e}）")),
                        Err(e) => log(format!("就地核对没有通过（{e}）：重启引擎")),
                    }
                    Some(c)
                } else {
                    log(format!(
                        "退避到点（引擎启动 {} 秒），Clash API 还没有回应：重启引擎",
                        spawned.elapsed().as_secs()
                    ));
                    None
                };
                if keep_engine(answered, checked) {
                    // 和启动时核对通过（或者只是线路查不通）一样：照常等它，退避不动（结束时按原来的规则算）
                    retry_at = None;
                    continue;
                }
                Self::stop_child(&mut child);
                break Exit::Retry;
            };
            // 引擎停了（被停下或者自己退出）：内核节点和快速通道的表跟着删（D137）。快速通道的网段从此落到 tunnel 表
            self.kwg_down();
            // 先算好（要锁 vault），再锁 inner：锁的顺序见 unlock.rs
            let idle = self.idle_state();
            let end = {
                let mut g = self.lock();
                g.status.engine_pid = None;
                let end = RunEnd::of(&exit, g.restart_requested || !g.engine_wanted || g.emergency);
                match (end, &exit) {
                    // 没人要求它停、它自己退出了：这才是崩溃
                    (RunEnd::Crashed, Exit::Exited(st)) => {
                        g.status.engine_restarts += 1;
                        g.retry_reason = None;
                        Self::set_state(&mut g, State::FailClosed, format!("engine_exited: {st}"));
                    }
                    // 核对在线路检查之前失败、退避到点时没有回应（或者就地核对没有通过）、停下了：马上重启。状态是核对失败时设的（断网保护中、
                    // retry_reason），这里不改
                    (RunEnd::Retried, _) => {
                        g.status.engine_restarts += 1;
                        log("重启核对没有通过的引擎");
                    }
                    _ => {
                        g.retry_reason = None;
                        if !g.engine_wanted && !g.txn && !g.emergency && g.model.is_none() {
                            // 配置被卸下了（锁定、紧急清除）：卸下配置的那一方已经设好了状态（已锁定、未配置），
                            // 这里不能再改成"断网保护中"
                            Self::set_state(&mut g, idle, "");
                        } else if !g.engine_wanted && !g.txn && !g.emergency {
                            Self::set_state(&mut g, State::FailClosed, "engine_stopped");
                        }
                    }
                }
                self.cv.notify_all();
                end
            };
            // 状态改好以后才删进程号文件：看着这个文件等引擎停下的人（模拟环境的 stop-singbox）读到的是新状态
            self.write_pidfile(None);
            // 锁定或清除期间引擎刚刚停下：再擦一次内存盘，引擎退出前写的日志、状态不留下
            self.scrub_if_unconfigured();
            // 被要求停下、重启的（锁定、紧急清除、写配置）：下次从头退避，否则反复清除、锁定也会把退避越拉越长，
            // 之后真崩溃一次要等到 30 秒。连着失败的一次比一次等得久（backoff_after）
            let (wait, next) = backoff_after(end, started.elapsed(), backoff, self.cfg.restart_backoff);
            backoff = next;
            if let Some(wait) = wait {
                // 崩溃后退避重启；期间被要求重启或停止就提前醒来
                let deadline = Instant::now() + wait;
                let mut g = self.lock();
                while Instant::now() < deadline
                    && !g.restart_requested
                    && g.engine_wanted
                    && !g.emergency
                    && g.model.is_some()
                {
                    let left = deadline.saturating_duration_since(Instant::now());
                    g = self.cv.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
                }
            }
        }
    }

    /// 记下第 epoch 次启动的引擎核对的结果：启动时的那一次，或者退避到点时就地的那一次，两种一样记。
    /// verified、failed、线路查不通（只在失败在健康检查那一步时记，别的结果都清掉，不留上一次启动时的，发现 30）、
    /// retry_reason、状态（事务进行中不改）；选择器改不过来时紧急断网（只在它关着时打开）。返回结果的分类
    fn record_check(&self, m: &Model, epoch: u64, res: &Result<Option<String>, String>) -> Checked {
        let checked = Checked::of(res);
        let lockdown = {
            let mut g = self.lock();
            (g.line_down, g.line_fails) = match checked.line_down() {
                true => (Some(Self::down_reason(m, g.v6.fam)), 2),
                false => (None, 0),
            };
            g.retry_reason = None;
            // 事务进行中由事务定状态；核对的这段时间里进了紧急状态、锁定、清除或停引擎，不覆盖状态和出口 IP
            let active = !g.emergency && g.model.is_some() && g.engine_wanted && g.epoch == epoch;
            let settle = active && !g.txn;
            let mut lockdown = false;
            match (res, checked) {
                (Ok(ip), _) => {
                    g.verified = epoch;
                    // 引擎这一次启动核对通过：分流线路马上查一次（不等客户端流量），没有回显地址时取一次出口 IP
                    g.split_due = true;
                    if active {
                        g.status.exit_ip = ip.clone();
                        g.trace_due = true;
                        g.hops_due = true;
                    }
                    if settle {
                        Self::set_state(&mut g, State::Protected, "");
                    }
                }
                // 引擎起来了、选择器也对，只是线路查不通（开机时入口断着、回滚回去的那份配置的线路也断着）：
                // 算"线路断了"，line_watch 接着查，通了自己恢复。不重启引擎
                (Err(_), Checked::LineDown) => {
                    g.failed = epoch;
                    g.status.exit_ip = None;
                    if settle {
                        let r = g.line_down.unwrap_or(LINE_DOWN);
                        Self::set_state(&mut g, State::FailClosed, r);
                    }
                }
                // 在线路检查之前就失败了：引擎进程还在，但没有核对过，线路检查和审计都不碰它（watchable）
                (Err(e), _) => {
                    g.failed = epoch;
                    if active {
                        g.retry_reason = Some(e.clone());
                    }
                    if settle {
                        Self::set_state(&mut g, State::FailClosed, e.clone());
                    }
                    // 选择器改不过来：不知道流量会走哪条线路，把网段封锁起来（§8.2）。已经开着就不再写一遍
                    lockdown = active && checked == (Checked::Retry { lockdown: true }) && !g.status.locked;
                }
            }
            self.cv.notify_all();
            lockdown
        };
        if lockdown {
            let _ = self.set_lockdown(true);
        }
        checked
    }

    /// 等引擎退出；被要求重启、停止或进入紧急状态时主动结束它。`retry_at`：这一次启动的核对在线路检查之前
    /// 失败了，到这个时候（而且没有配置事务在进行，retry_due）返回 None，引擎还在跑，由监管线程决定就地核对还是重启。
    /// 引擎要用的 Xray 退出了，停下引擎，和引擎自己退出一样算（D124）
    fn wait_child(&self, child: &mut xrayd::Tunnel, retry_at: Option<Instant>) -> Option<Exit> {
        loop {
            match child.engine.try_wait() {
                Ok(Some(st)) => {
                    Self::stop_xray(child);
                    return Some(Exit::Exited(st.to_string()));
                }
                Ok(None) => {}
                Err(e) => {
                    Self::stop_child(child);
                    return Some(Exit::Exited(e.to_string()));
                }
            }
            if let Some(x) = child.xray.as_mut() {
                let gone = match x.try_wait() {
                    Ok(Some(st)) => Some(format!("xray {st}")),
                    Ok(None) => None,
                    Err(e) => Some(format!("xray {e}")),
                };
                if let Some(why) = gone {
                    child.xray = None;
                    Self::stop_child(child);
                    return Some(Exit::Exited(why));
                }
            }
            let g = self.lock();
            if g.restart_requested || !g.engine_wanted || g.emergency {
                drop(g);
                Self::stop_child(child);
                return Some(Exit::Stopped);
            }
            if retry_due(retry_at, Instant::now(), g.txn) {
                return None;
            }
            let _ = self.cv.wait_timeout(g, Duration::from_millis(200));
        }
    }

    /// Clash API 这一刻回不回应：发一个 GET /version，最多等 `timeout`（退避到点时看一次，supervise）
    fn clash_answers(&self, timeout: Duration) -> bool {
        let auth = format!("Bearer {}", self.clash_secret);
        http::request(singbox::CLASH_API, "GET", "/version", &[("Authorization", &auth)], None, timeout)
            .is_ok_and(|r| r.status == 200)
    }

    /// 停下引擎，再停它要用的 Xray（先停引擎：Xray 先停的话引擎的连接会先断成别的样子）。
    /// 各自先 SIGTERM，3 秒还没退出就 SIGKILL（xrayd::stop_process）
    fn stop_child(child: &mut xrayd::Tunnel) {
        Self::stop_process(&mut child.engine);
        Self::stop_xray(child);
    }

    fn stop_xray(child: &mut xrayd::Tunnel) {
        if let Some(mut x) = child.xray.take() {
            Self::stop_process(&mut x);
        }
    }

    /// 等第 target 次启动的引擎验证结束：通过返回 true；若期间发生锁定、清除或紧急状态立即返回 false。
    fn wait_epoch(&self, target: u64, vault_epoch: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.lock();
        loop {
            if g.emergency || g.vault_epoch != vault_epoch {
                return false;
            }
            if g.verified >= target {
                return true;
            }
            if g.failed >= target || Instant::now() >= deadline {
                return false;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            g = self.cv.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// 请求用当前模型重启引擎，返回新的 epoch。
    fn request_restart(&self, g: &mut Inner) -> u64 {
        g.engine_wanted = g.model.is_some();
        g.restart_requested = true;
        self.cv.notify_all();
        g.epoch + 1
    }

    // ---------------- 配置事务（§11.3） ----------------

    fn begin_txn(&self) -> Result<(Option<Model>, u64), TxnError> {
        let mut g = self.lock();
        if g.emergency {
            return Err(TxnError::new("emergency"));
        }
        if g.txn || g.boot.is_some() {
            return Err(TxnError::new("busy"));
        }
        g.txn = true;
        g.txn_seq += 1;
        // 分流线路的结果属于旧的配置：事务结束以后重新查（split_watch）
        g.split_fails.clear();
        g.status.split_down.clear();
        g.split_due = true;
        g.trace_due = true;
        Self::set_state(&mut g, State::Switching, "");
        Ok((g.model.clone(), g.vault_epoch))
    }

    fn txn_aborted(&self, vault_epoch: u64) -> Option<TxnError> {
        let g = self.lock();
        if g.emergency {
            Some(TxnError::new("emergency"))
        } else if g.vault_epoch != vault_epoch {
            Some(TxnError::new("aborted"))
        } else {
            None
        }
    }

    fn end_txn(&self, ok: bool, reason: &str) {
        let idle = self.idle_state();
        let mut g = self.lock();
        g.txn = false;
        if g.emergency {
            // 事务进行中进了紧急状态（审计发现 guard 被改动）：状态留在紧急状态，等人工恢复（recover）
            self.cv.notify_all();
            return;
        }
        let mut reason = reason.to_string();
        let state = if g.model.is_none() {
            idle
        } else if ok && g.verified == g.epoch && g.status.engine_pid.is_some() && g.line_down.is_none() {
            State::Protected
        } else {
            // 事务没有自己的原因：用引擎此刻的（线路查不通；核对在线路检查之前失败、正在等着重启，发现 30）
            if reason.is_empty() {
                if let Some(r) = g.line_down {
                    reason = r.into();
                } else if let Some(r) = &g.retry_reason {
                    reason = r.clone();
                }
            }
            State::FailClosed
        };
        Self::set_state(&mut g, state, reason);
        self.cv.notify_all();
    }

    /// 应用一份新的数据模型。失败时回滚到原来的模型，安全边界始终是关闭的。
    pub fn apply(&self, new: Model) -> Result<(), TxnError> {
        self.apply_txn(new, Expect::Any)
    }

    /// 在 `base` 上做的修改：事务开始时配置已经不是 `base`（别人同时改了）就不应用，返回 conflict（§12.3）。
    pub(super) fn apply_unchanged(&self, new: Model, base: Model) -> Result<(), TxnError> {
        self.apply_txn(new, Expect::Unchanged(Box::new(base)))
    }

    fn apply_txn(&self, new: Model, expect: Expect) -> Result<(), TxnError> {
        self.apply_txn_opts(new, expect, TxnOpts::default())
    }

    /// `expect`：对事务开始时现在的配置有什么要求（见 Expect）。
    pub(super) fn apply_txn_opts(&self, new: Model, expect: Expect, opts: TxnOpts) -> Result<(), TxnError> {
        let res = self.apply_txn_inner(new, expect, opts);
        // 回滚时要换回去的 WiFi 网络只属于这一次事务
        self.wl().txn_prev = None;
        // 实测结果马上写一次（D127）：刚设好国家限制就断电时，重新开机读回来的结果里有这些节点
        if res.is_ok() {
            self.measured_flush(true);
        }
        res
    }

    fn apply_txn_inner(&self, mut new: Model, expect: Expect, opts: TxnOpts) -> Result<(), TxnError> {
        // privd 自己维护的字段（D74）：用户的配置里没有就沿用现在的；ULA 前缀都没有就生成一个。
        // 用户什么都不用填。还没有配置时，之前单独设的上联口地址方式并进来（D75、D76）
        {
            let g = self.lock();
            match g.model.as_ref() {
                Some(cur) => {
                    if new.uplink_macs.is_empty() {
                        new.uplink_macs = cur.uplink_macs.clone();
                    }
                    // WiFi 上联网络的 MAC（设备绑定模式下保存的）同样沿用，按名称对
                    for n in new.wifi_networks.iter_mut().filter(|n| n.mac.is_none()) {
                        n.mac = cur.wifi_networks.iter().find(|c| c.ssid == n.ssid).and_then(|c| c.mac.clone());
                    }
                    if new.ula_prefix.is_none() {
                        new.ula_prefix = cur.ula_prefix.clone();
                    }
                }
                None => {
                    for (dev, mode) in &g.pending_uplink {
                        if new.uplinks.contains(dev) {
                            new.uplink_addr.entry(dev.clone()).or_insert_with(|| mode.clone());
                        }
                    }
                    // 向导里连了 WiFi（§6.8）：privd 自己拼的第一份配置（上联口是平台的有线口）改用 WiFi 上联，记住那几个
                    // 网络。MAC 用此刻的（口令模式下下面的 reconcile 会清掉、照样按名称算出同一个），第一份配置生效时不重连
                    if let Some(w) = self.cfg.wifi_uplink_dev.as_ref().filter(|_| !g.pending_wifi.is_empty()) {
                        if new.wifi_networks.is_empty() && new.uplinks == self.cfg.platform_uplinks {
                            let wl = self.wl();
                            new.uplinks = vec![w.clone()];
                            new.wifi_networks = g
                                .pending_wifi
                                .iter()
                                .map(|n| model::WifiNetwork { mac: Some(wl.mac_for(n)), ..n.clone() })
                                .collect();
                        }
                    }
                }
            }
        }
        if new.ula_prefix.is_none() {
            new.ula_prefix = Some(crate::model::random_ula());
        }
        let method = self.vault.lock().unwrap_or_else(|e| e.into_inner()).method();
        uplink::reconcile(&mut new, method, self.cfg.wifi_uplink_dev.as_deref(), uplink::current_mac);
        // 1. 校验
        let issues = check(&new);
        if has_errors(&issues) {
            return Err(TxnError { code: "invalid_model".into(), issues, rolled_back: false, ..Default::default() });
        }
        self.check_platform_uplinks(&new)?;
        // 用到 AmneziaWG 节点而设备上用不了（D137）：第一次用到时才探测模块
        self.check_awg(&new).map_err(TxnError::new)?;
        if !new.pppoe_devs().is_empty() && !self.loaded.pppoe {
            return Err(TxnError::new("uplink_pppoe_unsupported"));
        }
        self.require_unlocked()?;
        let (old, vault_epoch) = self.begin_txn()?;
        let refused = match &expect {
            Expect::Any => None,
            Expect::FirstOnly => old.is_some().then(|| TxnError::new("already_configured")),
            Expect::Unchanged(base) | Expect::Quiet(base) => {
                (old.as_ref() != Some(base.as_ref())).then(|| TxnError::new("conflict"))
            }
        };
        if let Some(e) = refused {
            self.end_txn(true, "");
            return Err(e);
        }
        // 没有配置时的集合（上联口、首次配置之前设的拨号）也要算进并集，收紧先行
        let mut x = self.extras_now();
        // 2. 生成配置并预检
        if let Err(e) = self.write_engine_config(&new, "engine.next.json") {
            self.end_txn(true, "");
            return Err(e);
        }
        if let Some(dev) = Self::static_conflict(&new, old.as_ref()) {
            self.end_txn(true, "");
            return Err(TxnError::new(format!("uplink_address_in_use: {dev}")));
        }
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        // 3. 收紧：新旧白名单的并集先生效
        if let Err(e) = self.apply_union_desired(Some(&new), &x, old.as_ref(), &x) {
            self.end_txn(true, "");
            return Err(TxnError::new(format!("sets_failed: {e}")));
        }
        // 网络侧的配置（ULA、上联口的地址方式、WiFi 上联要连的网络）变了：交给平台脚本，上联口的方式变了还要等它拿到地址。
        // 原来的那份按原来要连的网络拼，再换成这次要连的（换的时候拿着 netcfg 锁：监视线程看到事务在进行就不再动它）
        let old_text = old.as_ref().map(|o| (self.netcfg_text(o), self.uplink_text(o)));
        if let Some(pick) = &opts.wifi {
            let _n = self.netcfg_lock();
            let mut w = self.wl();
            let prev = std::mem::replace(&mut w.active, pick.clone());
            w.txn_prev = Some(prev);
        }
        let net_changed = old_text.as_ref().map(|t| &t.0) != Some(&self.netcfg_text(&new));
        // 改的东西引擎根本看不到（例如节点、群组改名）：新生成的引擎配置和正在跑的一字不差，网络侧的配置、
        // guard 的集合也都没变。这时不重启引擎（不打断所有人的连接）、不做健康检查，只保存（§11.3）。
        // 拉黑名单（D131）变了也算：它和引擎、线路无关，保存以后把集合写成新的（上面收紧时已经取了并集）
        let locked_now = self.lock().status.locked;
        let blocked_changed = old.as_ref().is_some_and(|o| o.devices != new.devices);
        // 只改了设备的名字、拉黑（D131）：和引擎、线路、网络侧都无关。任何状态下（线路断着、引擎没在跑、紧急断网）
        // 都只保存、写集合，不重启引擎、不做健康检查：拉黑不该因为线路断着而回滚。
        // 指定给设备的线路（D148）变了不算：引擎配置、白名单都要跟着变，照常走事务
        let devices_only = blocked_changed
            && old.as_ref().is_some_and(|o| {
                o.device_lines().eq(new.device_lines()) && Model { devices: new.devices.clone(), ..o.clone() } == new
            });
        let quiet = !net_changed
            && self.engine_ready()
            && old.as_ref().is_some_and(|o| {
                let mut a = self.desired(Some(&new), locked_now, &x);
                let mut b = self.desired(Some(o), locked_now, &x);
                a.blocked_macs.clear();
                b.blocked_macs.clear();
                a == b
            });
        // 只许只保存的（订阅定时更新的"没有变化"）：做不到就什么都不改（集合退回原来的），稍后再试
        let save_only = devices_only || (quiet && self.engine_unchanged());
        if matches!(expect, Expect::Quiet(_)) && !save_only {
            if self.txn_aborted(vault_epoch).is_none() {
                let _ = self.apply_desired(old.as_ref(), &x);
            }
            self.end_txn(true, "");
            return Err(TxnError::new("not_quiet"));
        }
        // 只差选择器选哪个（例如群组固定用另一个节点）：和切换线路一样经 Clash API 切，不重启引擎（§8.3）
        if let (true, Some(old_m), Some(switches)) = (quiet && !devices_only, &old, self.selector_changes()) {
            if !switches.is_empty() {
                return self.reselect(old_m.clone(), new, switches, vault_epoch, &x);
            }
        }
        if save_only {
            {
                let mut g = self.lock();
                if g.emergency || g.vault_epoch != vault_epoch {
                    let code = if g.emergency { "emergency" } else { "aborted" };
                    drop(g);
                    self.end_txn(false, "");
                    return Err(TxnError::new(code));
                }
                g.model = Some(new.clone());
            }
            return match self.vault_save(&new) {
                Ok(()) => {
                    // 取消拉黑：并集里还挡着它，写成新的名单（写不成时审计下一轮会改成新的）
                    if blocked_changed {
                        if let Err(e) = self.apply_desired(Some(&new), &x) {
                            log(format!("拉黑名单没有写进 guard，审计下一轮重写：{e}"));
                        }
                    }
                    self.end_txn(true, "");
                    Ok(())
                }
                Err(e) => {
                    // 保存不了也算事务失败：内存里的配置退回去（引擎本来就没动）
                    log(format!("保存失败：{e}"));
                    let abort_code = {
                        let mut g = self.lock();
                        if g.emergency {
                            Some("emergency")
                        } else if g.vault_epoch != vault_epoch {
                            Some("aborted")
                        } else {
                            g.model = old;
                            None
                        }
                    };
                    self.end_txn(abort_code.is_none(), if abort_code.is_some() { "" } else { "rolled_back" });
                    if let Some(code) = abort_code {
                        Err(TxnError::new(code))
                    } else {
                        Err(TxnError { code: "save_failed".into(), rolled_back: true, ..Default::default() })
                    }
                }
            };
        }
        if net_changed {
            // 先取再查：取之前的清除由 txn_aborted 看到，之后的（等 netcfg 锁的时候）由 still 看到
            let since = self.unload_seq();
            if let Some(e) = self.txn_aborted(vault_epoch) {
                self.end_txn(false, "");
                return Err(e);
            }
            self.apply_netcfg_if(Some(&new), &|| self.unload_seq() == since);
            let uplink_changed = old_text.as_ref().map(|t| &t.1) != Some(&self.uplink_text(&new));
            if self.cfg.net_hook.is_some() && uplink_changed && !opts.no_wait {
                let devs = l3_uplinks(&new.uplinks, &new.uplink_addr);
                let waited = {
                    let _w = self.uplink_wait(Some(new.clone()), old.clone());
                    self.wait_uplink_on(&devs, UPLINK_TIMEOUT)
                };
                if let Err(code) = waited {
                    if let Some(e) = self.txn_aborted(vault_epoch) {
                        self.end_txn(false, "");
                        return Err(e);
                    }
                    log(format!("上联口没有拿到地址（{code}）"));
                    return self.rollback(old, vault_epoch, net_changed, &code);
                }
                // 等的时候上联口可能打开了 IPv6、换了地址族（v6up.rs）：放宽时按此刻的
                x = self.extras_now();
            }
        }
        // 4. 生效：用新模型重启引擎，等验证（选择器 + 健康检查）
        self.restart_into(new, old, vault_epoch, net_changed, &x, opts.keep)
    }

    /// 配置事务的第 4 步以后（§11.3）：用新模型重启引擎，等这一次启动核对完（选择器 + 健康检查）；通过就放宽、
    /// 持久化，不通过就回滚（也是重启）。调用的人已经开始了事务、提交了新旧集合的并集。
    ///
    /// 引擎正在重启（有待做的重启、正在核对、崩溃后在退避）时这样做也对：新的模型跟着这次重启生效，
    /// 退避中的监管线程马上醒来；正在核对的那一次照旧按它启动时的模型核对完，再用新模型重启。
    /// 引擎的配置只由监管线程启动它时写，选择器只由这一次启动的核对改，没有别人同时去切（发现 29）
    fn restart_into(
        &self,
        new: Model,
        old: Option<Model>,
        vault_epoch: u64,
        net_changed: bool,
        x: &Extras,
        keep: bool,
    ) -> Result<(), TxnError> {
        let target = {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                let code = if g.emergency { "emergency" } else { "aborted" };
                drop(g);
                self.end_txn(false, "");
                return Err(TxnError::new(code));
            }
            g.model = Some(new.clone());
            self.request_restart(&mut g)
        };
        let verified = self.wait_epoch(target, vault_epoch, ENGINE_VERIFY_TIMEOUT);
        if verified || keep {
            if let Some(e) = self.txn_aborted(vault_epoch) {
                self.end_txn(false, "");
                return Err(e);
            }
            // 7. 放宽：去掉不再使用的条目；放宽成功后再持久化（失败也算事务失败）
            if let Err(e) = self.apply_desired(Some(&new), x) {
                log(format!("放宽集合失败：{e}"));
                return self.rollback(old, vault_epoch, net_changed, "sets_failed");
            }
            if let Some(e) = self.txn_aborted(vault_epoch) {
                self.end_txn(false, "");
                return Err(e);
            }
            match self.vault_save(&new) {
                Ok(()) => {
                    if old.is_none() {
                        // 第一份配置建好了：上联口的方式已经在配置里，随配置加密保存
                        let mut g = self.lock();
                        if !g.emergency && g.vault_epoch == vault_epoch {
                            g.pending_uplink.clear();
                            g.pending_wifi.clear();
                        }
                    }
                    // 没通过核对、照样留下（keep，WiFi 上联）：原因用引擎此刻的（线路查不通时是 line_down，
                    // line_watch 查通了就自己回到已保护）；都没有时才是 health_check_failed
                    let reason = {
                        let g = self.lock();
                        if verified || g.line_down.is_some() || g.retry_reason.is_some() {
                            ""
                        } else {
                            "health_check_failed"
                        }
                    };
                    self.end_txn(true, reason);
                    return Ok(());
                }
                Err(e) => {
                    log(format!("持久化失败：{e}"));
                    return self.rollback(old, vault_epoch, net_changed, "save_failed");
                }
            }
        }
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        self.rollback(old, vault_epoch, net_changed, "health_check_failed")
    }

    /// 引擎在跑、核对过、没有待做的重启（不在紧急状态）。有待做的重启时不算：只保存或者只切选择器的话，
    /// 正在退出的引擎收不到切换，跟着重启起来的引擎又是按重启那一刻的模型核对的（发现 29）；这时走完整的事务，
    /// 新的模型跟着这次重启生效
    fn engine_ready(&self) -> bool {
        EngineRun::of(&self.lock()).ready()
    }

    fn engine_run(&self) -> EngineRun {
        EngineRun::of(&self.lock())
    }

    /// 还是第 epoch 次启动的那个引擎，而且它的进程还活着：崩溃以后、监管线程发现之前（最多 200 毫秒）也算换了
    fn same_engine(&self, epoch: u64) -> bool {
        let run = self.engine_run();
        run.same_as(epoch) && run.pid.is_some_and(sys::process_running)
    }

    /// 刚生成的 engine.next.json 和引擎正在用的 engine.json 一字不差（Xray 的两份也一样，都没有也算，D124）
    fn engine_unchanged(&self) -> bool {
        let read = |name: &str| fs::read(self.cfg.run_dir.join(name)).ok();
        matches!((read("engine.next.json"), read("engine.json")), (Some(a), Some(b)) if a == b) && self.xray_unchanged()
    }

    /// xray.next.json 和 xray.json 一样（都没有也算）。Xray 的入站的口令里带着出站的摘要，engine.json 一样时这两份
    /// 本来也一样；这里再核对一次，不靠这一点
    fn xray_unchanged(&self) -> bool {
        let read = |name: &str| fs::read(self.cfg.run_dir.join(name)).ok();
        read("xray.next.json") == read("xray.json")
    }

    /// engine.next.json 和 engine.json 除了选择器的 `default` 以外完全一样时，返回哪些选择器要从哪个
    /// 成员切到哪个成员：(选择器, 原来的, 新的)。别的地方有任何不同就是 None（要重启引擎）。
    fn selector_changes(&self) -> Option<Vec<(String, String, String)>> {
        let read = |name: &str| -> Option<serde_json::Value> {
            serde_json::from_slice(&fs::read(self.cfg.run_dir.join(name)).ok()?).ok()
        };
        let (mut cur, mut next) = (read("engine.json")?, read("engine.next.json")?);
        let defaults = |v: &mut serde_json::Value| -> BTreeMap<String, String> {
            let mut out = BTreeMap::new();
            for o in v["outbounds"].as_array_mut().into_iter().flatten() {
                if o["type"] == "selector" {
                    let tag = o["tag"].as_str().unwrap_or_default().to_string();
                    if let Some(d) = o.as_object_mut().and_then(|o| o.remove("default")) {
                        out.insert(tag, d.as_str().unwrap_or_default().to_string());
                    }
                }
            }
            out
        };
        let (a, b) = (defaults(&mut cur), defaults(&mut next));
        if cur != next || a.keys().ne(b.keys()) || !self.xray_unchanged() {
            return None;
        }
        Some(a.into_iter().zip(b.into_values()).filter(|((_, x), y)| x != y).map(|((t, x), y)| (t, x, y)).collect())
    }

    /// 只切选择器的配置事务（§8.3 的做法）：引擎配置换成新的（以后重启也用新的选择），经 Clash API 切换
    /// （按选择器的 interrupt_exist_connections，手动群组会中断旧连接），核对选择器、健康检查、持久化。
    /// 不通过就切回去。guard 的集合不变（调用方已经确认过），所以不用收紧和放宽。
    ///
    /// 只在引擎核对完、没有待做的重启时这样做；切到一半引擎重启了（崩溃），就改成用新的模型重启引擎
    /// （restart_into）：重启起来的引擎读的是哪一份配置、它的核对按哪一份模型改选择器都说不准（发现 29）
    fn reselect(
        &self,
        old: Model,
        new: Model,
        switches: Vec<(String, String, String)>,
        vault_epoch: u64,
        x: &Extras,
    ) -> Result<(), TxnError> {
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        let EngineGate::Settled(epoch) = self.engine_run().gate() else {
            log("换选择器时引擎正在启动：用新的选择重启引擎");
            return self.restart_into(new, Some(old), vault_epoch, false, x, false);
        };
        let (next, cur) = (self.cfg.run_dir.join("engine.next.json"), self.cfg.run_dir.join("engine.json"));
        if let Err(e) = fs::rename(&next, &cur) {
            self.end_txn(true, "");
            return Err(TxnError::new(format!("engine_config_failed: {e}")));
        }
        // Xray 的配置和正在用的一样（selector_changes 核对过）：换上去，没有的话两份都没有
        let (xnext, xcur) = (self.cfg.run_dir.join("xray.next.json"), self.cfg.run_dir.join("xray.json"));
        if xnext.exists() {
            let _ = fs::rename(&xnext, &xcur);
        }
        {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                let code = if g.emergency { "emergency" } else { "aborted" };
                drop(g);
                self.end_txn(false, "");
                return Err(TxnError::new(code));
            }
            g.model = Some(new.clone());
        }
        let switched = switches.iter().try_for_each(|(sel, _, to)| self.select(sel, to));
        let res = switched.and_then(|_| self.verify(&new));
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        if !self.same_engine(epoch) {
            log("换选择器时引擎重启了：用新的选择再重启一次");
            return self.restart_into(new, Some(old), vault_epoch, false, x, false);
        }
        let code = match res {
            Ok(ip) => {
                if let Some(e) = self.txn_aborted(vault_epoch) {
                    self.end_txn(false, "");
                    return Err(e);
                }
                match self.vault_save(&new) {
                    Ok(()) => {
                        self.verified_by_txn(epoch, ip);
                        self.end_txn(true, "");
                        return Ok(());
                    }
                    Err(e) => {
                        log(format!("保存失败：{e}"));
                        "save_failed"
                    }
                }
            }
            Err(e) => {
                log(format!("切换选择器失败：{e}"));
                "health_check_failed"
            }
        };
        let back = switches.into_iter().map(|(sel, from, _)| (sel, from)).collect();
        self.select_back(old, back, epoch, vault_epoch, x, code)
    }

    /// 只切选择器的事务通过了：它的核对（选择器 + 健康检查）就是对这个引擎的核对。这一次启动时线路不通
    /// （核对失败、line_down）的引擎也算核对过了：不然状态一直是"断网保护中"，线路检查也不再查（发现 29）。
    /// 这期间引擎重启了就什么都不记，由那一次启动的核对来定
    fn verified_by_txn(&self, epoch: u64, ip: Option<String>) {
        let mut g = self.lock();
        if EngineRun::of(&g).same_as(epoch) {
            g.verified = epoch;
            g.status.exit_ip = ip;
            g.trace_due = true;
            g.hops_due = true;
            (g.line_down, g.line_fails) = (None, 0);
        }
    }

    /// 只切选择器的事务没通过（引擎一直是第 epoch 次启动的那个）：模型、引擎配置先换回去，再经 Clash API
    /// 把选择器切回 `back`，集合恢复。切不回去（引擎没有回应）、引擎配置写不回去，或者这期间引擎重启了：
    /// 改成用原来的模型重启引擎（rollback），模型、引擎配置和引擎实际选中的才一致（发现 29）
    fn select_back(
        &self,
        old: Model,
        back: Vec<(String, String)>,
        epoch: u64,
        vault_epoch: u64,
        x: &Extras,
        code: &str,
    ) -> Result<(), TxnError> {
        {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                let code = if g.emergency { "emergency" } else { "aborted" };
                drop(g);
                self.end_txn(false, "");
                return Err(TxnError::new(code));
            }
            g.model = Some(old.clone());
        }
        let wrote = self.write_engine_config(&old, "engine.json").is_ok();
        let switched_back = back.iter().all(|(sel, line)| self.select(sel, line).is_ok());
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        if !wrote || !switched_back || !self.same_engine(epoch) {
            log("选择器切不回去：用原来的配置重启引擎");
            return self.rollback(Some(old), vault_epoch, false, code);
        }
        let _ = self.apply_desired(Some(&old), x);
        self.end_txn(true, "rolled_back");
        Err(TxnError { code: code.into(), rolled_back: true, ..Default::default() })
    }

    fn rollback(&self, old: Option<Model>, vault_epoch: u64, net_changed: bool, code: &str) -> Result<(), TxnError> {
        let since = self.unload_seq();
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        log("事务失败，回滚到上一份配置");
        let x = self.extras_now();
        // 这次事务换了 WiFi 上联要连的网络：换回原来的（拼原来那份网络配置之前）
        {
            let _n = self.netcfg_lock();
            let mut w = self.wl();
            if let Some(prev) = w.txn_prev.take() {
                w.active = prev;
            }
        }
        if net_changed {
            match &old {
                Some(o) => {
                    let still = || self.unload_seq() == since;
                    self.apply_netcfg_if(Some(o), &still);
                    self.wait_uplink_while(UPLINK_TIMEOUT, &still);
                }
                // 回到"没有配置"：首次配置之前设的上联口方式还在（只在内存里），没有就回到 DHCP
                None => self.apply_pending_netcfg(),
            }
        }
        let target = {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                let code = if g.emergency { "emergency" } else { "aborted" };
                drop(g);
                self.end_txn(false, "");
                return Err(TxnError::new(code));
            }
            g.model = old.clone();
            self.request_restart(&mut g)
        };
        if old.is_some() {
            self.wait_epoch(target, vault_epoch, ENGINE_VERIFY_TIMEOUT);
        } else {
            // 回到"没有配置"：tmpfs 里解密出来的引擎配置（含凭据）不该留下
            self.scrub_run_dir();
        }
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        let _ = self.apply_desired(old.as_ref(), &x);
        self.end_txn(true, "rolled_back");
        Err(TxnError { code: code.into(), issues: vec![], rolled_back: true, ..Default::default() })
    }

    /// 全局模式下切换线路（§8.3）：不重启引擎，经 Clash API 切换选择器。
    ///
    /// 只在引擎核对完、没有待做的重启时经 Clash API 切。引擎正在启动、正在核对、崩溃后在退避、有待做的重启
    /// （上联口刚换了地址、引擎刚崩溃），或者切到一半重启了：改成用新线路重启引擎、等这一次启动核对完
    /// （restart_into），和完整的配置事务一样（docs/sim-findings.md 发现 29）
    pub fn switch_line(&self, chain: &str) -> Result<(), TxnError> {
        self.require_unlocked()?;
        if let Some(old) = self.model() {
            // 引擎被管理员停着（privd ctl engine stop）：不替他启动，什么都不改（紧急状态由 begin_txn 拒绝）
            let run = self.engine_run();
            if run.gate() == EngineGate::Stopped && !run.emergency {
                return Err(TxnError::new("engine_stopped"));
            }
            // 一头是最后一跳为 WireGuard、Tailscale 的线路、另一头不是：引擎的路由规则不一样（先在设备上解析
            // FakeIP，singbox.rs 的 ends_in_l3），只切选择器不够，走一次完整的配置事务（重启引擎）。切到用 OpenVPN、
            // OpenConnect 节点的线路也一样（D122、发现 50）：它的端点一直连不上（不在白名单里），在退避，重启以后
            // 马上重连。这条线路已经在用（当前线路、分流规则用着它）时端点早已连上，不重启。只在全局模式下
            let vpn_idle = singbox::chain_uses_vpn(&old, chain) && !old.routed_chains().iter().any(|c| c.id == chain);
            let mut new = old.clone();
            new.exit_mode.active = chain.to_string();
            // 要建的内核接口、走快速通道的网段变了（D137）：接口跟着引擎建，同样走完整的配置事务
            if old.exit_mode.mode == Mode::Global
                && old.chain(chain).is_some()
                && (singbox::ends_in_l3(&old, &old.exit_mode.active) != singbox::ends_in_l3(&old, chain)
                    || vpn_idle
                    || crate::kwg::switch_changes(&old, &new, self.kcaps))
            {
                return self.apply_unchanged(new, old);
            }
        }
        let (old, vault_epoch) = self.begin_txn()?;
        let Some(old) = old else {
            self.end_txn(false, "");
            return Err(TxnError::new("unconfigured"));
        };
        let mut new = old.clone();
        new.exit_mode.active = chain.to_string();
        let issues = check(&new);
        if old.exit_mode.mode != Mode::Global || has_errors(&issues) {
            self.end_txn(true, "");
            let code = if has_errors(&issues) { "invalid_model" } else { "not_global_mode" };
            return Err(TxnError { code: code.into(), issues, rolled_back: false, ..Default::default() });
        }
        // 同上：事务开始之前刚停掉的，或者刚进了紧急状态
        let run = self.engine_run();
        if run.gate() == EngineGate::Stopped {
            let code = if run.emergency { "emergency" } else { "engine_stopped" };
            self.end_txn(true, code);
            return Err(TxnError::new(code));
        }
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        // 1. 新旧白名单的并集先生效。按此刻的状态（上联的地址族、打开了 IPv6 的口、网页登录的窗口）：
        // 空的 Extras 会把只给 IPv6 的上联当成 IPv4，切换期间关掉它的 IPv6、白名单按 IPv4 算
        let x = self.extras_now();
        if let Err(e) = self.apply_union_desired(Some(&new), &x, Some(&old), &x) {
            self.end_txn(true, "");
            return Err(TxnError::new(format!("sets_failed: {e}")));
        }
        // 引擎正在启动、正在核对、崩溃后在退避或者有待做的重启（上联口刚换了地址、引擎刚崩溃）：不碰 Clash API。
        // 用新线路重启引擎，等这一次启动核对完（发现 29）
        let EngineGate::Settled(epoch) = self.engine_run().gate() else {
            log(format!("切换到 {chain} 时引擎正在启动：用新线路重启引擎"));
            return self.restart_into(new, Some(old), vault_epoch, false, &x, false);
        };
        // 引擎配置里选择器的 default 也写成新线路：以后引擎重启时直接用它（§8.2）
        if let Err(e) = self.write_engine_config(&new, "engine.json") {
            if self.txn_aborted(vault_epoch).is_none() {
                let _ = self.apply_desired(Some(&old), &x);
            }
            self.end_txn(true, "");
            return Err(e);
        }
        {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                let code = if g.emergency { "emergency" } else { "aborted" };
                drop(g);
                self.end_txn(false, "");
                return Err(TxnError::new(code));
            }
            g.model = Some(new.clone());
        }
        // 3. 切换选择器；5. 核对选择器并做健康检查
        let fam = self.lock().v6.fam;
        let switched = Self::expected_selectors(&new, fam).iter().try_for_each(|(s, l)| self.select(s, l));
        let res = switched.and_then(|_| self.verify(&new));
        if let Some(e) = self.txn_aborted(vault_epoch) {
            self.end_txn(false, "");
            return Err(e);
        }
        // 切到一半引擎重启了（崩溃）：重启起来的引擎读的是哪一份配置、它的核对按哪一份模型改选择器都说不准。
        // 不再经 Clash API 切，用新线路再重启一次
        if !self.same_engine(epoch) {
            log(format!("切换到 {chain} 时引擎重启了：用新线路再重启一次"));
            return self.restart_into(new, Some(old), vault_epoch, false, &x, false);
        }
        let code = match res {
            Ok(ip) => {
                // 7. 去掉不再使用的条目；放宽成功后再持久化。按此刻的状态（检查期间网页登录的窗口可能开关过）
                if let Err(e) = self.apply_desired(Some(&new), &self.extras_now()) {
                    log(format!("放宽集合失败：{e}"));
                    "sets_failed"
                } else if let Some(e) = self.txn_aborted(vault_epoch) {
                    self.end_txn(false, "");
                    return Err(e);
                } else {
                    match self.vault_save(&new) {
                        Ok(()) => {
                            self.verified_by_txn(epoch, ip);
                            self.end_txn(true, "");
                            return Ok(());
                        }
                        Err(e) => {
                            log(format!("持久化失败：{e}"));
                            "save_failed"
                        }
                    }
                }
            }
            Err(e) => {
                log(format!("切换到 {chain} 失败：{e}"));
                "health_check_failed"
            }
        };
        // 回滚：选择器切回原线路，白名单恢复（按此刻的状态）
        let fam = self.lock().v6.fam;
        self.select_back(old.clone(), Self::expected_selectors(&old, fam), epoch, vault_epoch, &self.extras_now(), code)
    }

    // ---------------- 上联口的地址方式（D75） ----------------

    /// 设上联口拿地址的方式。有配置时就是一次普通的配置事务；还没有配置时（首次启动向导里，
    /// 导入第一个节点之前，D76）先记在内存里、立刻交给平台脚本生效（上联口才能拿到地址去拉订阅），
    /// 第一份配置建好时并进去，随配置加密保存。`dev` 不给就是平台的第一个上联口。
    pub fn set_uplink(&self, dev: Option<&str>, addr: UplinkAddr) -> Result<(), TxnError> {
        self.require_unlocked()?;
        let cur = self.model();
        let dev = match dev {
            Some(d) => d.to_string(),
            // 正用着 WiFi 上联时换回网线：平台的第一个有线上联口
            None => cur
                .as_ref()
                .and_then(|m| m.uplinks.iter().find(|d| self.cfg.platform_uplinks.contains(d)).cloned())
                .or_else(|| self.cfg.platform_uplinks.first().cloned())
                .ok_or_else(|| TxnError::new("no_uplinks"))?,
        };
        if !self.cfg.platform_uplinks.contains(&dev) {
            return Err(TxnError::new(format!("uplink_not_on_platform: {dev}")));
        }
        if let Some(old) = cur {
            let mut m = old.clone();
            // 正用着 WiFi 上联：换回网线上联（平台的有线上联口），记住的 WiFi 网络留着
            if self.cfg.wifi_uplink_dev.as_ref().is_some_and(|w| m.uplinks.contains(w)) {
                m.uplinks = self.cfg.platform_uplinks.clone();
            }
            match addr {
                UplinkAddr::Dhcp => m.uplink_addr.remove(&dev),
                a => m.uplink_addr.insert(dev, a),
            };
            return self.apply_unchanged(m, old);
        }
        let mut issues = Vec::new();
        crate::check::check_uplink_addr(&dev, &addr, &mut issues);
        if has_errors(&issues) {
            return Err(TxnError { code: "invalid_model".into(), issues, ..Default::default() });
        }
        if matches!(addr, UplinkAddr::Pppoe { .. }) && !self.loaded.pppoe {
            return Err(TxnError::new("uplink_pppoe_unsupported"));
        }
        let (old, vault_epoch) = self.begin_txn()?;
        if old.is_some() {
            // 这期间有了配置：让调用方重试，那时走配置事务
            self.end_txn(true, "");
            return Err(TxnError::new("busy"));
        }
        let res = self.set_pending_uplink(&dev, addr, vault_epoch);
        self.end_txn(res.is_ok(), "");
        res
    }

    /// 还没有配置时换上联口的方式：收紧先行（新旧集合的并集），交给平台脚本，等上联口拿到地址；
    /// 拿不到就恢复原来的方式。
    /// 向导里连过 WiFi（§6.8）的话同时换回网线上联：连过的 WiFi 网络丢掉（只在内存里），失败时恢复
    fn set_pending_uplink(&self, dev: &str, addr: UplinkAddr, vault_epoch: u64) -> Result<(), TxnError> {
        let (before, wifi_before) = {
            let g = self.lock();
            (g.pending_uplink.clone(), g.pending_wifi.clone())
        };
        let mut after = before.clone();
        match addr {
            UplinkAddr::Dhcp => after.remove(dev),
            a => after.insert(dev.to_string(), a),
        };
        if after == before && wifi_before.is_empty() {
            return Ok(());
        }
        let active_before = self.wl().active.clone();
        if let Some(d) = Self::static_conflict_for(&self.cfg.platform_uplinks, &after, Some(&before)) {
            return Err(TxnError::new(format!("uplink_address_in_use: {d}")));
        }
        if let Some(e) = self.txn_aborted(vault_epoch) {
            return Err(e);
        }
        // 别的（打开了 IPv6 的口、引导解析、网页登录）按此刻的状态：IPv6 的口由 v6up 在换方式时关
        let now = self.extras_now();
        let x_old = Extras { pending: before.clone(), ..now.clone() };
        let x_new = Extras { pending: after.clone(), ..now };
        self.apply_union_desired(None, &x_new, None, &x_old).map_err(|e| TxnError::new(format!("sets_failed: {e}")))?;
        {
            let mut g = self.lock();
            if g.emergency || g.vault_epoch != vault_epoch {
                return Err(TxnError::new(if g.emergency { "emergency" } else { "aborted" }));
            }
            g.pending_uplink = after.clone();
            g.pending_wifi.clear();
        }
        // 拨号要先在网卡层放行 PPPoE 帧（上面的集合），再交给平台脚本
        self.apply_pending_netcfg();
        let devs = l3_uplinks(&self.cfg.platform_uplinks, &after);
        let waited = self.cfg.net_hook.is_none() || {
            let _w = self.uplink_wait(None, None);
            self.wait_uplink_on(&devs, UPLINK_TIMEOUT).is_ok()
        };
        if !waited {
            if let Some(e) = self.txn_aborted(vault_epoch) {
                return Err(e);
            }
            log("上联口没有拿到地址，恢复原来的方式");
            {
                let mut g = self.lock();
                if g.emergency || g.vault_epoch != vault_epoch {
                    return Err(TxnError::new(if g.emergency { "emergency" } else { "aborted" }));
                }
                g.pending_uplink = before.clone();
                g.pending_wifi = wifi_before.clone();
            }
            if !wifi_before.is_empty() {
                let _n = self.netcfg_lock();
                self.wl().active = active_before;
            }
            self.apply_pending_netcfg();
            self.wait_uplink(UPLINK_TIMEOUT);
            if self.txn_aborted(vault_epoch).is_none() {
                let _ = self.apply_desired(None, &self.extras_now());
            }
            return Err(TxnError { code: "uplink_down".into(), rolled_back: true, ..Default::default() });
        }
        if let Some(e) = self.txn_aborted(vault_epoch) {
            return Err(e);
        }
        self.apply_desired(None, &self.extras_now()).map_err(|e| TxnError::new(format!("sets_failed: {e}")))
    }

    // ---------------- 其他控制操作 ----------------

    /// 紧急断网（§12.2）：所有网段放进 lockdown 集合。
    /// 紧急断网开关（§12.2）。马上生效；有配置时写进配置（加密保存），重启以后照样开着。
    /// 没有配置的时候（首次启动向导之前）只记在内存里：这时引擎不跑，本来就什么都出不去；
    /// 第一份配置建好时带上它。
    pub fn set_lockdown(&self, on: bool) -> sys::Result<()> {
        let model = {
            let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
            let (script, boot_aborted) = {
                let mut g = self.lock();
                let mut boot_aborted = false;
                if on {
                    // 开启断网保护时先更新内存状态（故障闭锁），确保任何并发事务都不会放宽
                    g.status.locked = true;
                    if let Some(m) = g.model.as_mut() {
                        m.lockdown = true;
                    }
                    // 订阅定时更新正在拉取：中止，结果丢弃（D89）
                    self.abort_sub_fetch(&mut g, "紧急断网");
                    // 引导解析进行中：在同一次集合更新里清空 boot_entry 并中止（D76）
                    if let Some(b) = g.boot.as_mut() {
                        b.entries.clear();
                        b.aborted = true;
                        boot_aborted = true;
                    }
                    // 网页登录的检测和登录窗口（D114）：同一次集合更新里清掉（extras 在紧急断网时不带它们），
                    // 窗口的状态由监视线程收尾
                    if g.portal.window_open() || g.portal.probe_active() {
                        boot_aborted = true;
                    }
                }
                let sets = self.desired(g.model.as_ref(), on, &Self::extras(&g));
                let script = if boot_aborted {
                    guard::to_nft_for(&sets, self.loaded)
                } else {
                    let items: Vec<String> = sets.lockdown.iter().map(|b| format!("\"{b}\"")).collect();
                    let mut script = "flush set inet guard lockdown\n".to_string();
                    if !items.is_empty() {
                        script += &format!("add element inet guard lockdown {{ {} }}\n", items.join(", "));
                    }
                    script
                };
                (script, boot_aborted)
            };
            let res = sys::nft(&script);
            if boot_aborted {
                self.boot_abort.store(true, Ordering::SeqCst);
                log("引导解析被中止");
            }
            res?;
            // 解除紧急断网只在 nft 成功后才改内存状态，避免 nft 失败后审计下一轮把断网悄悄解除
            let mut g = self.lock();
            if !on {
                g.status.locked = false;
                if let Some(m) = g.model.as_mut() {
                    m.lockdown = false;
                }
            }
            g.model.clone()
        };
        log(if on { "紧急断网：开" } else { "紧急断网：关" });
        if let Some(m) = model {
            if let Err(e) = self.vault_save(&m) {
                // 已经生效了，只是重启以后不记得：记下来，不当成失败（断网是紧急操作）
                log(format!("紧急断网的开关没能保存：{e}"));
            }
        }
        Ok(())
    }

    pub fn engine_control(&self, action: &str) -> Result<(), TxnError> {
        let mut g = self.lock();
        match action {
            "stop" => g.engine_wanted = false,
            "start" => g.engine_wanted = g.model.is_some(),
            "restart" => {
                self.request_restart(&mut g);
            }
            _ => return Err(TxnError::new("unknown_action")),
        }
        self.cv.notify_all();
        Ok(())
    }

    pub fn set_audit_paused(&self, paused: bool) {
        self.lock().status.audit_paused = paused;
    }

    // ---------------- 审计（§7.1 第 6 步） ----------------

    /// guard 必须在、没有陌生的表、规则结构和启动时一致，策略路由要对（只读一次）。启动时的等待用它：
    /// 每秒查一次，不对就接着等
    fn check_guard(&self) -> Result<(), String> {
        self.check_nft()?;
        match routing::reported(&self.read_routing()?) {
            None => Ok(()),
            Some(p) => Err(p.to_string()),
        }
    }

    /// 同上，策略路由碰上 netifd 重新加载网络配置的空档时在一个短窗口里再读（settle_routing，发现 31）。
    /// 审计和从紧急状态恢复用它。nft 的检查每轮做一次：量到重新加载时 guard 的表始终原样
    fn check_guard_settled(&self, who: &str, stop: impl Fn() -> bool) -> Result<(), String> {
        self.check_nft()?;
        self.settle_routing(who, stop)
    }

    /// guard 的表（启动时有二层表的，二层表也算）都在、没有陌生的表、规则结构和启动时一致
    fn check_nft(&self) -> Result<(), String> {
        let tables = sys::nft_tables()?;
        let need = self.guard_tables();
        for t in &need {
            if !tables.iter().any(|x| x == t) {
                return Err(format!("guard_missing: {t}"));
            }
        }
        if let Some(t) = tables.iter().find(|t| !need.contains(&t.as_str())) {
            return Err(format!("guard_unknown_table: {t}"));
        }
        // 两次读之间有表被删掉：照样报缺了哪张表，不报 nft 的原话（界面按 guard_missing 说明原因）
        let snap = match sys::guard_snapshot(&need) {
            Ok(s) => s,
            Err(e) => {
                let now = sys::nft_tables()?;
                return Err(need.iter().find(|t| !now.iter().any(|x| x == *t)).map_or(e, |t| format!("guard_missing: {t}")));
            }
        };
        {
            let mut base = self.guard_baseline.lock().unwrap_or_else(|e| e.into_inner());
            match *base {
                None => *base = Some(snap.fingerprint),
                Some(b) if b != snap.fingerprint => return Err("guard_modified".into()),
                _ => {}
            }
        }
        self.check_port_hooks(&snap)
    }

    /// 网卡层的两条链挂着该挂的网卡（§7.3、§6.8）。指纹不含链挂的网卡（sys::guard_snapshot），这里逐个核对：
    /// 平台的物理网口只要在，就必须两条链都挂着（网卡删掉再建，内核不会把它挂回去）；不在的不管，没有网卡就没有流量。
    /// WiFi 上联的客户端接口在而没挂上的，补挂一次，挂不上就关掉它（attach_wifi_uplink）
    fn check_port_hooks(&self, snap: &sys::GuardSnap) -> Result<(), String> {
        let mut wlup_missing = false;
        for chain in ["port_egress", "port_ingress"] {
            let Some(devs) = snap.devices("netdev guard_nd", chain) else {
                return Err(format!("guard_modified: {chain}"));
            };
            let has = |d: &String| devs.contains(d) || !sys::link_exists(d);
            if let Some(d) = self.cfg.port_devs.iter().find(|d| !has(d)) {
                return Err(format!("guard_modified: {chain} {d}"));
            }
            wlup_missing |= self.cfg.wifi_uplink_dev.as_ref().is_some_and(|w| !has(w));
        }
        if wlup_missing {
            self.attach_wifi_uplink();
        }
        Ok(())
    }

    /// 把网卡层的链挂到 WiFi 上联的客户端接口上（平台脚本的 attach）；不成就把接口关掉，它不经网卡层的链就发不出帧
    fn attach_wifi_uplink(&self) {
        let Some(dev) = self.cfg.wifi_uplink_dev.as_deref() else { return };
        let res = match &self.cfg.wlup_hook {
            Some(h) => sys::run(&h.to_string_lossy(), &["attach"]).map(|_| ()),
            None => Err("没有 WiFi 上联的平台脚本".into()),
        };
        match res {
            Ok(()) => {
                if self.wlup_attach_failed.swap(false, Ordering::SeqCst) {
                    log(format!("{dev} 已挂上网卡层的链"));
                }
            }
            Err(e) => {
                let down = sys::run("ip", &["link", "set", dev, "down"]);
                if !self.wlup_attach_failed.swap(true, Ordering::SeqCst) {
                    log(format!("{dev} 没有挂上网卡层的链，挂不上，已关掉（{e}；关掉：{down:?}）"));
                }
            }
        }
    }

    /// guard 的表："族 名字"。二层表（D107）只在启动时加载的 guard 里有它时才算：旧版 guard 没有
    fn guard_tables(&self) -> Vec<&'static str> {
        let mut t = vec!["inet guard", "netdev guard_nd"];
        if self.loaded.bridge {
            t.push("bridge guard_br");
        }
        t
    }

    /// 策略路由是第二道防线（§6.3）：规则少了、多了，tunnel 表没有兜底，不该有的路由，都按 guard 被改动处理。
    /// 一次读数：两族都读完，所有问题合在一起（一切正常时是空的）。读不出来（`ip` 失败）是 Err
    fn read_routing(&self) -> Result<Vec<routing::Problem>, String> {
        let mut uplinks = self.uplink_devs(true);
        // 离开 PPPoE（锁定、清除、切回 DHCP）后 netifd 拆除 ppp-<dev> 是异步的：把物理上联口对应的 ppp-<dev>
        // 也纳入上联口集合，让残留的内核对端路由仍受上联口严格规则检查而不误判为未知网卡触发紧急状态
        for d in self.uplink_devs(false) {
            let ppp = crate::model::ppp_ifname(&d);
            if !uplinks.contains(&ppp) {
                uplinks.push(ppp);
            }
        }
        // 网段的 ULA（解锁后才有）：只给 IPv6 的上联网段不能和它重叠
        let ula = {
            let g = self.lock();
            g.model.as_ref().and_then(|m| m.ula_prefix.as_deref()).and_then(|p| {
                let (a, l) = p.split_once('/')?;
                Some((a.parse().ok()?, l.parse().ok()?))
            })
        };
        // 两族都写明：不写族时 `ip route show table all` 两族的路由都列出来（IPv6 的路由会按 IPv4 的报出来）
        let show = |v6: bool, what: &[&str]| {
            let mut args = if v6 { vec!["-6"] } else { vec!["-4"] };
            args.extend_from_slice(what);
            sys::run("ip", &args)
        };
        // 挂在网段网桥下面的网卡：它们开着 IPv6 时有一条链路本地的直连路由（发现 39 的 M4）
        let seg_ports = || routing::seg_ports(std::path::Path::new("/sys/class/net"));
        // 快速通道写着路由的表（D137），读路由以前、以后各看一次
        let fast = || self.lock().fast_tables.clone();
        routing::read_with(std::path::Path::new("/proc/sys/net/ipv6").is_dir(), &uplinks, ula, fast, show, seg_ports)
    }

    /// 读策略路由，直到读到一次完整的（两族、read_routing 查的每一项都对），或者确定不对（发现 31）。
    ///
    /// netifd 每次重新加载网络配置都把它按 UCI 安装的规则逐条删掉再装回，每条缺几毫秒。读到的问题全是这一类
    /// （routing::Problem::transient）时，每 ROUTING_REREAD_STEP 再读一次，从第一次读到不完整算起最多
    /// ROUTING_REREAD_WINDOW；读到一次完整的才算过，只有一部分对（例如只有 IPv4 对）不算。别的问题、过了窗口都马上
    /// 返回 Err（报的那一个见 routing::reported）。`stop()` 为真（审计暂停了、已经紧急断网）也马上返回 Err，
    /// 由调用的人决定还断不断网。再读过、最后读到完整的，记一笔缺的是什么、多久以后读到完整：真硬件上只有这一行数据。
    /// 不拿 inner 的锁，等的时候也不拿（stop 自己短暂地拿一下）
    fn settle_routing(&self, who: &str, stop: impl Fn() -> bool) -> Result<(), String> {
        let mut first: Option<Instant> = None;
        let mut seen: Vec<String> = Vec::new();
        let mut fails = 0u32;
        loop {
            let problems = self.read_routing()?;
            let since = first.map(|t| t.elapsed());
            let reason = routing::reported(&problems).map(ToString::to_string);
            match reread(&problems, since, ROUTING_REREAD_WINDOW) {
                Reread::Pass => {
                    if let Some(d) = since {
                        log(format!(
                            "{who}：策略路由暂时不完整（{}），读到 {fails} 次不完整，第一次之后 {} 毫秒读到完整\
                             （netifd 重新加载网络配置时逐条删掉再装回规则，发现 31）",
                            seen.join("；"),
                            d.as_millis()
                        ));
                    }
                    return Ok(());
                }
                Reread::Fail => {
                    let reason = reason.unwrap_or_default();
                    if let Some(d) = since {
                        let all: Vec<String> = problems.iter().map(ToString::to_string).collect();
                        log(format!(
                            "{who}：策略路由 {} 毫秒里一直不完整（读到 {} 次），最后一次：{}",
                            d.as_millis(),
                            fails + 1,
                            all.join("；")
                        ));
                    } else if problems.len() > 1 {
                        let all: Vec<String> = problems.iter().map(ToString::to_string).collect();
                        log(format!("{who}：策略路由不对：{}", all.join("；")));
                    }
                    return Err(reason);
                }
                Reread::Again => {
                    fails += 1;
                    first.get_or_insert_with(Instant::now);
                    for p in &problems {
                        let s = p.to_string();
                        if !seen.contains(&s) {
                            seen.push(s);
                        }
                    }
                    if stop() {
                        return Err(reason.unwrap_or_default());
                    }
                    std::thread::sleep(ROUTING_REREAD_STEP);
                }
            }
        }
    }

    /// 配置里的上联口在这个平台上（§6.7、§6.8）：网线上联口是平台的上联口，地址方式也只给它们；WiFi 上联接口只能单独用
    /// （同一时刻只用一种上联，D111），只用 DHCP，要有记住的网络。换回网线上联时 WiFi 的网络留着，WiFi 上联时网线上联口的
    /// 地址方式（拨号的账号密码）也留着，换回来不用重填
    fn check_platform_uplinks(&self, m: &Model) -> Result<(), TxnError> {
        let wifi = self.cfg.wifi_uplink_dev.as_deref();
        if let Some(u) = m.uplinks.iter().find(|u| !self.cfg.platform_uplinks.contains(u) && Some(u.as_str()) != wifi) {
            return Err(TxnError::new(format!("uplink_not_on_platform: {u}")));
        }
        if let Some(d) = m.uplink_addr.keys().find(|d| !self.cfg.platform_uplinks.contains(d)) {
            return Err(TxnError::new(format!("uplink_not_on_platform: {d}")));
        }
        if let Some(w) = wifi.filter(|w| m.uplinks.iter().any(|u| u == w)) {
            if m.uplinks.len() != 1 {
                return Err(TxnError::new("uplink_wifi_exclusive"));
            }
            if m.wifi_networks.is_empty() {
                return Err(TxnError::new(format!("wifi_no_networks: {w}")));
            }
        }
        Ok(())
    }

    /// 上联网卡：平台上的全部上联口加上配置里的；`l3` 为真时还包括拨号产生的 ppp 网卡。
    /// 没有配置（锁定、还没初始化）时也知道该关哪些口。
    /// WiFi 上联接口（§6.8）不管用没用都算：它只会是上联，出现了就按上联口管（紧急断网时关掉、路由和源地址按上联口查）
    fn uplink_devs(&self, l3: bool) -> Vec<String> {
        let mut devs = self.cfg.platform_uplinks.clone();
        devs.extend(self.cfg.wifi_uplink_dev.iter().cloned());
        {
            let g = self.lock();
            if let Some(m) = g.model.as_ref() {
                devs.extend(m.uplinks.iter().cloned());
                if l3 {
                    devs.extend(m.pppoe_devs().into_iter().map(model::ppp_ifname));
                }
            }
            if l3 {
                for (d, mode) in &g.pending_uplink {
                    if matches!(mode, UplinkAddr::Pppoe { .. }) && self.cfg.platform_uplinks.contains(d) {
                        devs.push(model::ppp_ifname(d));
                    }
                }
            }
        }
        devs.sort();
        devs.dedup();
        devs
    }

    /// ARP（发现 26）：只用出口网卡上的地址当发送方（arp_announce=2），只回答问本网卡地址的请求
    /// （arp_ignore=1）。上联口上就不会出现 tun-out、网段的地址，ISP 那边也问不出路由器里面有哪些地址。
    /// 生效的是 all 和网卡自己的较大者，设 all 就够。值不对只会多暴露一点、不会让包出去（网卡层还查发送方），
    /// 所以这里改回来、记一笔
    fn ensure_arp(&self) {
        for (key, want) in [("arp_announce", "2"), ("arp_ignore", "1")] {
            let path = format!("/proc/sys/net/ipv4/conf/all/{key}");
            let Ok(v) = fs::read_to_string(&path) else { continue };
            if v.trim() != want {
                match sys::sysctl(&format!("net.ipv4.conf.all.{key}"), want) {
                    Ok(()) => log(format!("{key} 是 {}，改成 {want}", v.trim())),
                    Err(e) => log(format!("改不了 {key}：{e}")),
                }
            }
        }
    }

    /// 上联口此刻的 IPv4 地址，按网卡分开：物理上联口自己的地址（nd_src），拨号的口是 ppp 网卡的地址
    /// 配上 PPPoE 帧走的物理口（nd_pppoe_src）
    fn read_uplink_src(&self) -> guard::UplinkSrc {
        let phys = self.uplink_devs(false);
        let mut ppp: BTreeMap<String, String> = BTreeMap::new();
        {
            let g = self.lock();
            let mut devs: Vec<String> =
                g.model.as_ref().map(|m| m.pppoe_devs().into_iter().map(String::from).collect()).unwrap_or_default();
            devs.extend(
                g.pending_uplink.iter().filter(|(_, m)| matches!(m, UplinkAddr::Pppoe { .. })).map(|(d, _)| d.clone()),
            );
            for d in devs {
                ppp.insert(model::ppp_ifname(&d), d);
            }
        }
        let mut out = guard::UplinkSrc::default();
        match sys::ipv4_addrs() {
            Ok(all) => {
                for (dev, a) in all {
                    if let Some(phy) = ppp.get(&dev) {
                        out.pppoe.insert((a, phy.clone()));
                    } else if phys.contains(&dev) {
                        out.ip.insert((a, dev));
                    }
                }
            }
            // 读不到就当没有：网卡层除了 0.0.0.0 的 DHCP 和地址探测什么都不放行（断网，不泄漏）
            Err(e) => log(format!("读不到上联口的地址：{e}")),
        }
        // 只给 IPv6 的上联（D115）：打开了 IPv6 的物理上联口的链路本地和全局地址（nd_src6）。
        // 别的上联口的 IPv6 关着，没有地址；有也没用（不在 nd_v6 里，网卡层一律丢 IPv6）
        if self.ipv6 {
            match sys::ipv6_addrs() {
                Ok(all) => out.ip6.extend(all.into_iter().filter(|(d, _)| phys.contains(d)).map(|(d, a)| (a, d))),
                Err(e) => log(format!("读不到上联口的 IPv6 地址：{e}")),
            }
        }
        out
    }

    /// 上联口的地址变了：马上换网卡层的 nd_src、nd_pppoe_src（不等审计，也不碰别的集合，事务进行中也可以）。
    /// 这两个集合只有这里和审计写（配置事务的集合脚本不碰），读地址到写集合整个过程排队进行（src_sync），
    /// 两个线程同时读到一新一旧时不会用旧的覆盖新的。
    /// 地址换成了别的（不是丢了又拿回同一个），用旧地址建的连接再也发不出去，重启引擎让它们马上断掉
    fn sync_uplink_src(&self) {
        let _one = self.src_sync.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.read_uplink_src();
        let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
        let src_script = {
            let mut g = self.lock();
            if now == g.uplink_src {
                return;
            }
            log(format!("上联口的地址：{} → {now}", g.uplink_src));
            let lost = now.is_empty() && !g.uplink_src.is_empty();
            let back = !now.is_empty() && g.uplink_src.is_empty();
            g.uplink_src = now.clone();
            // 上联口一个地址都没有了（网线拔了、上游的 WiFi 断了、租约丢了）：线路不可能通，不等 line_watch 两次查不通，
            // 马上是断网保护中（原因和查不通时一样，查通了就恢复）。地址回来了，line_watch 马上查一次
            if lost
                && g.status.state == State::Protected
                && g.line_down.is_none()
                && g.engine_wanted
                && !g.txn
                && !g.emergency
                && g.boot.is_none()
            {
                if let Some(m) = g.model.clone() {
                    let r = Self::down_reason(&m, g.v6.fam);
                    log("上联口没有地址了：断网保护中");
                    g.line_down = Some(r);
                    g.line_fails = g.line_fails.max(2);
                    g.status.exit_ip = None;
                    Self::set_state(&mut g, State::FailClosed, r);
                }
            }
            if back && g.line_down.is_some() {
                g.line_poke = true;
            }
            let script = self.loaded.src.then(|| guard::src_nft(&now, self.loaded.v6));
            if !now.is_empty() {
                let changed = !g.uplink_seen.is_empty() && now.replaces(&g.uplink_seen);
                g.uplink_seen = now;
                if changed && g.engine_wanted && g.model.is_some() && !g.txn && !g.emergency {
                    log("上联口换了地址，重启引擎：用旧地址的连接马上断掉、重新连");
                    self.request_restart(&mut g);
                }
            }
            script
        };
        if let Some(script) = src_script {
            if let Err(e) = sys::nft(&script) {
                log(format!("换不了 nd_src：{e}"));
            }
        }
    }

    /// 等内核报地址、路由、网卡的变化，一有就同步上联口的地址（审计每一轮也会同步一次，这里只是更快）
    fn uplink_watch(self: Arc<Self>) {
        let fd = match sys::netlink_route_events() {
            Ok(fd) => fd,
            Err(e) => return log(format!("收不到网卡变化的通知（只靠审计同步上联口的地址）：{e}")),
        };
        loop {
            if let Err(e) = sys::wait_netlink(&fd) {
                log(format!("网卡变化的通知断了（只靠审计同步上联口的地址）：{e}"));
                return;
            }
            self.sync_uplink_src();
        }
    }

    /// 上联口不做反向路径过滤（§6.3）。策略路由按 uid 选路，进来的包没有 uid：反查走到 1200 号规则，
    /// 在 tunnel 表里找路由；没有引擎时那里只有 unreachable，开着 rp_filter 的上联口就把 ISP 局域网之外
    /// 回来的包全丢掉（首次配置的引导解析连不上，docs/sim-findings.md 发现 19）。进来方向的过滤是 guard
    /// 的 input 链的事。生效的值是 all 和网卡自己的较大者，所以两个都要是 0；default 管以后才出现的网卡
    /// （拨号的 ppp-<网卡>）。值不对只会断网、不会泄漏，所以这里改回来、记一笔，不断网。
    fn ensure_rp_filter(&self) {
        let mut devs = vec!["all".to_string(), "default".to_string()];
        devs.extend(self.uplink_devs(true));
        {
            let g = self.lock();
            for (d, m) in &g.pending_uplink {
                if matches!(m, UplinkAddr::Pppoe { .. }) {
                    devs.push(model::ppp_ifname(d));
                }
            }
        }
        for dev in devs {
            let path = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
            let Ok(v) = fs::read_to_string(&path) else { continue };
            if v.trim() != "0" {
                match sys::sysctl(&format!("net.ipv4.conf.{dev}.rp_filter"), "0") {
                    Ok(()) => log(format!("{dev} 的 rp_filter 是 {}，改回 0", v.trim())),
                    Err(e) => log(format!("改不了 {dev} 的 rp_filter：{e}")),
                }
            }
        }
    }

    /// 断网：关上联口、停止转发、停掉引擎。需要人工恢复（recover）。只由审计调用：审计暂停了、已经在紧急状态时
    /// 什么都不做（原来的原因留着）。这两件事和设紧急状态在同一把锁里看，暂停审计也要拿这把锁，所以 `audit pause`
    /// 返回以后，已经开始的那一轮（包括策略路由的再读）不会再断网（发现 20、31）
    fn emergency(&self, reason: &str) {
        let model = {
            let mut g = self.lock();
            if g.emergency || g.status.audit_paused {
                return;
            }
            g.emergency = true;
            g.status.exit_ip = None;
            self.bump_vault_epoch(&mut g);
            Self::set_state(&mut g, State::Emergency, reason);
            // 订阅定时更新正在拉取：中止，结果丢弃（D89）
            self.abort_sub_fetch(&mut g, "紧急断网");
            self.cv.notify_all();
            g.model.clone()
        };
        log(format!("紧急断网：{reason}"));
        // 等确认的 WiFi 修改照样到点改回去（改错了的人不会被关在外面）；紧急状态下只改配置、不重新加载，
        // 恢复或重启时生效（wifi.rs，发现 39 的 M3）
        // 记着的订阅更新预览作废（D89）
        self.clear_previews();
        // 引导解析正在进行就立刻关掉：boot_entry 清空，那一步被杀掉（D76）。所有会话作废
        self.abort_bootstrap();
        // 网页登录的检测和登录窗口一起停下（D114）
        self.portal_abort("紧急状态");
        self.sessions().clear();
        let _ = sys::sysctl("net.ipv4.ip_forward", "0");
        if self.ipv6 {
            let _ = sys::sysctl("net.ipv6.conf.all.forwarding", "0");
        }
        drop(model);
        for u in self.uplink_devs(false) {
            let _ = sys::run("ip", &["link", "set", &u, "down"]);
        }
        // 内核节点马上删（D137）：不等监管线程停下引擎。删掉接口时内核清掉里面的密钥
        self.kwg_down();
        // 进行中的固件安装取消（§14.2）：紧急状态下不换固件、不重启，等人检查、恢复（重启会让紧急状态不经检查就结束，
        // 内存里的日志也没了）。断网以后、在 inner 的锁外面做
        self.firmware_cancel(firmware::CANCEL_EMERGENCY, "紧急断网");
    }

    /// 从紧急状态恢复：guard 必须已经恢复原样。策略路由和审计一样再读（发现 31）：用户点"恢复"时正好碰上
    /// netifd 重新加载网络配置的空档，不算失败
    pub fn recover(&self) -> Result<(), TxnError> {
        if !self.lock().emergency {
            return Ok(());
        }
        // guard 还被改着：什么都不做，net_reload_due 留着
        self.check_guard_settled("恢复", || false).map_err(TxnError::new)?;
        let (model, routes, x, reload) = {
            let mut g = self.lock();
            (g.model.clone(), g.uplink_routes.clone(), Self::extras(&g), std::mem::take(&mut g.net_reload_due))
        };
        // 紧急状态下锁定、清除、到点改回 WiFi 时只改了配置（net_hook、wifi.rs）：guard 已经确认原样、转发还关着，
        // 先让 netifd 读到改好的配置，再拉起上联口。反过来的话 netifd 一看到载波就按内存里旧的配置起接口：
        // 拨号时 pppd 找不到已经删掉的选项文件、以选项错误退出，OpenWrt 的 ppp.sh 把这个接口停用，之后重新加载
        // 也不再起来（发现 39 的 A5）。重新加载本身可能就把上联口拉起来（netifd 起接口时打开网卡）
        if reload {
            self.reload_deferred(model.as_ref());
        }
        let uplinks = self.uplink_devs(false);
        let bring_up = || -> Result<(), String> {
            // 不在的网卡（WiFi 上联接口只在连着上游时才有）跳过
            for u in uplinks.iter().filter(|u| sys::link_exists(u)) {
                sys::run("ip", &["link", "set", u, "up"])?;
            }
            // 上联口 down 时 uplink 表里的路由被内核删掉了；在 OpenWrt 上 netifd 会重新拿 DHCP，
            // 这里先按关掉之前的样子恢复
            for r in &routes {
                let mut args: Vec<&str> = vec!["route", "replace"];
                args.extend(r.split_whitespace());
                args.extend(["table", TABLE_UPLINK]);
                let _ = sys::run("ip", &args);
            }
            self.apply_desired(model.as_ref(), &x)?;
            sys::sysctl("net.ipv4.ip_forward", "1")?;
            if self.ipv6 {
                let _ = sys::sysctl("net.ipv6.conf.all.forwarding", "1");
            }
            Ok(())
        };
        if let Err(e) = bring_up() {
            // 恢复没做完，紧急状态照旧：转发关上，上联口重新关上（重新加载可能已经把它拉起来了）
            let _ = sys::sysctl("net.ipv4.ip_forward", "0");
            if self.ipv6 {
                let _ = sys::sysctl("net.ipv6.conf.all.forwarding", "0");
            }
            for u in &uplinks {
                let _ = sys::run("ip", &["link", "set", u, "down"]);
            }
            return Err(TxnError::new(e));
        }
        let idle = self.idle_state();
        let (again, model) = {
            let mut g = self.lock();
            g.emergency = false;
            if g.model.is_some() {
                Self::set_state(&mut g, State::Starting, "recovered");
                self.request_restart(&mut g);
            } else {
                // 没有配置（未配置、锁定）时没有引擎可起：回到原来的状态，不能停在"启动中"
                Self::set_state(&mut g, idle, "recovered");
            }
            (std::mem::take(&mut g.net_reload_due), g.model.clone())
        };
        // 恢复的这段时间里又有只改了配置的（到点改回 WiFi 的线程看到的还是紧急状态）：现在照常重新加载
        if again {
            self.reload_deferred(model.as_ref());
        }
        Ok(())
    }

    fn snapshot_uplink_routes(&self) {
        let out = sys::run("ip", &["route", "show", "table", TABLE_UPLINK]).unwrap_or_default();
        let routes: Vec<String> = out.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
        // 只给 IPv6 的上联（D115）：IPv6 的默认路由也算连着；恢复时按关掉之前的样子补回去的只有 IPv4 的（routes），
        // IPv6 的由 odhcp6c 重新拿
        let up6 = self.ipv6
            && sys::run("ip", &["-6", "route", "show", "table", TABLE_UPLINK])
                .is_ok_and(|o| o.lines().any(|l| l.trim_start().starts_with("default")));
        let mut g = self.lock();
        g.status.uplink_up = up6 || routes.iter().any(|l| l.starts_with("default"));
        if !routes.is_empty() {
            g.uplink_routes = routes;
        }
    }

    fn audit_once(&self) {
        {
            let g = self.lock();
            if g.status.audit_paused || g.emergency {
                return;
            }
        }
        // 暂停审计（audit pause）要对已经开始的这一轮也生效：列 guard 要一会儿（虚拟机里更慢），
        // 这期间有人暂停了审计、动了集合，这一轮不能再按期望状态把它改回去（docs/sim-findings.md 发现 20）。
        // 下面每一步动手之前都在锁里再看一次；暂停也要拿这把锁，所以暂停返回之后不会再有恢复。
        // 策略路由碰上 netifd 重新加载的空档时要再读一会儿（发现 31）：每次再读之前看一眼暂停了没有、是不是已经
        // 紧急断网了，是就不再读；断不断网由 emergency 在锁里再看一次
        let paused = || self.lock().status.audit_paused;
        let stop = || {
            let g = self.lock();
            g.status.audit_paused || g.emergency
        };
        if let Err(reason) = self.check_guard_settled("审计", stop) {
            self.emergency(&reason);
            return;
        }
        if paused() {
            return;
        }
        self.ensure_rp_filter();
        self.ensure_arp();
        self.ensure_v6_sysctl(false);
        self.snapshot_uplink_routes();
        self.sync_uplink_src();
        // 集合检查与恢复：在 set_apply 串行化下快照 inner 后立即释放 inner，避免长时间持锁阻塞 API/监管线程
        let selectors = {
            let _sets = self.set_apply.lock().unwrap_or_else(|e| e.into_inner());
            let (check_boot, check_portal, script, selectors) = {
                let g = self.lock();
                if g.status.audit_paused || g.emergency {
                    return;
                }
                let check_boot = g.boot.is_none() && self.loaded.boot;
                // 网页登录（D114）：没有检测、窗口关着时 portal_probe、portal_clients、portal_ips 必须是空的
                let check_portal = self.loaded.portal && !g.portal.window_open() && !g.portal.probe_active();
                if g.txn {
                    (check_boot, check_portal, None, None)
                } else {
                    // 网卡层的源地址集合（发现 26）和别的集合在同一个 nft 事务里恢复：guard 重新加载过、有人清空过它，
                    // 下一轮就改回来（在 set_apply 保护下，和 sync_uplink_src 不交错）
                    let mut script = guard::to_nft_for(
                        &self.desired(g.model.as_ref(), g.status.locked, &Self::extras(&g)),
                        self.loaded,
                    );
                    if self.loaded.src {
                        script += &guard::src_nft(&g.uplink_src, self.loaded.v6);
                    }
                    // 放开的有线客户端口（§7.3）：guard 重新加载过、有人改过，改回隔离检测的结果
                    if self.loaded.bridge {
                        script += &guard::ports_nft(&self.ports_open());
                    }
                    // 引擎这一次启动的核对做完了（通过了，或者只是线路查不通：核对选择器那一步已经过了）、没有待做的重启。
                    // 线路查不通时也要核对：选择器和模型不一致时，线路检查经的是别的线路，永远查不通，状态就一直是断网保护中
                    // （发现 29）
                    let selectors = if Self::watchable(&g) && !g.restart_requested {
                        g.model
                            .as_ref()
                            .map(|m| (g.epoch, g.txn_seq, g.vault_epoch, Self::expected_selectors(m, g.v6.fam)))
                    } else {
                        None
                    };
                    (check_boot, check_portal, Some(script), selectors)
                }
            };
            // 引导解析之外 boot_entry 必须是空的（D76）：有元素说明有人绕过 privd 往里加了，按 guard 被改动处理。
            // 引导解析期间它的内容由下面的恢复按期望状态改回来（窗口过了截止时间就清空），不和它打架
            // 只给 IPv6 的上联（D115）：IPv6 的一份同样
            if check_boot {
                let sets: &[&str] = if self.loaded.v6 { &["boot_entry", "boot_entry6"] } else { &["boot_entry"] };
                for set in sets {
                    match sys::nft_set_has_elements("inet", "guard", set) {
                        Ok(false) => {}
                        Ok(true) => {
                            drop(_sets);
                            self.emergency("guard_boot_entry_unexpected");
                            return;
                        }
                        Err(e) => log(format!("读不到 {set}：{e}")),
                    }
                }
            }
            if check_portal {
                let mut sets = vec!["portal_probe", "portal_clients", "portal_ips"];
                if self.loaded.v6 {
                    sets.push("portal_probe6");
                }
                for set in sets {
                    match sys::nft_set_has_elements("inet", "guard", set) {
                        Ok(false) => {}
                        Ok(true) => {
                            drop(_sets);
                            log(format!("审计：{set} 里有元素，没有检测也没有登录窗口"));
                            self.emergency("guard_portal_unexpected");
                            return;
                        }
                        Err(e) => log(format!("读不到 {set}：{e}")),
                    }
                }
            }
            if let Some(script) = script {
                if let Err(e) = sys::nft(&script) {
                    log(format!("恢复集合失败：{e}"));
                }
            }
            selectors
        };
        if let Some((epoch, seq, vault_epoch, expected)) = selectors {
            let unchanged = || {
                let g = self.lock();
                !g.status.audit_paused
                    && !g.emergency
                    && !g.txn
                    && g.txn_seq == seq
                    && g.vault_epoch == vault_epoch
                    && g.epoch == epoch
                    && !g.restart_requested
                    && Self::watchable(&g)
            };
            for (sel, line) in expected {
                match self.selector_now(&sel) {
                    Ok(now) if now == line => {}
                    Ok(now) => {
                        if !unchanged() {
                            return;
                        }
                        log(format!("选择器 {sel} 被改成 {now}，恢复为 {line}"));
                        if self.select(&sel, &line).is_err() {
                            if unchanged() {
                                let _ = self.set_lockdown(true);
                            }
                            return;
                        }
                    }
                    Err(e) => {
                        log(format!("读不到选择器 {sel}：{e}"));
                        break;
                    }
                }
            }
        }
    }

    fn audit(self: Arc<Self>) {
        loop {
            std::thread::sleep(self.cfg.audit_interval);
            self.audit_once();
        }
    }

    // ---------------- 线路通不通（§11.4、§12.1） ----------------
    //
    // 只在事务和引擎重启时核对，线路中途断了（最常见的：只导入了一个节点，那台服务器停了）总览会一直说
    // "已保护"。所以 privd 定期经当前生效的线路做一次健康检查（和核对时一样：经控制面 SOCKS 入站访问回显地址）：
    // - 平时每 `line_check`（3 分钟）一次；这期间 tun-out 没有发出过一个包（没有客户端或本机经隧道的流量；
    //   检查本身经回环上的 SOCKS 入站进引擎，不经过 tun-out），快速通道的上行计数器也没有变（client_tx，D137：
    //   这些流量不经 tun-out），就不查：空闲的路由器不定期经隧道发东西（§11.4）；
    // - 查到一次不通先不改状态（丢一个探测不能让页面变红），`line_recheck`（30 秒）后再查；连续两次不通才是
    //   "断网保护中"，原因 `line_down`，线路上有固定了节点的群组时是 `pinned_line_down`；
    // - 不通的时候每 `line_recheck` 查一次（不管有没有流量，这样服务器恢复了不用人管），第一次查通就恢复；
    // - 什么都不自动换：节点、线路都不动（按优先级的故障切换在 v0.1 之后，D79）。

    /// 当前生效的线路上有没有用户固定了节点的群组
    /// 线路查不通时状态的原因：上联只给 IPv6 而入口一个都用不了时说清楚（D115），线路上有固定的节点时建议不同
    fn down_reason(m: &Model, fam: singbox::Family) -> &'static str {
        if v6up::entries_unusable(m, fam) {
            NO_USABLE_ENTRY_DOWN
        } else if Self::has_pinned_line(m) {
            PINNED_LINE_DOWN
        } else {
            LINE_DOWN
        }
    }

    fn has_pinned_line(m: &Model) -> bool {
        // 只看有没有固定的节点，和地址族无关
        m.active_chains()
            .iter()
            .any(|c| (1..=c.hops.len()).any(|hop| singbox::pinned_tag(m, c, hop, singbox::Family::V4).is_some()))
    }

    /// line_watch 能查的时候：引擎在跑、没在紧急状态，这一次启动验证通过了，或者只是线路查不通（EngineRun::watchable）
    fn watchable(g: &Inner) -> bool {
        EngineRun::of(g).watchable()
    }

    /// 查一次。`w`：上次查的时候 tun-out 发出过多少个包、断着时退避到多久了、上次查是什么时候
    fn line_watch_once(&self, w: &mut Watch) {
        let (m, seq, suspect, down) = {
            let g = self.lock();
            if g.txn || g.boot.is_some() || !Self::watchable(&g) {
                return;
            }
            let Some(m) = g.model.clone() else { return };
            (m, g.txn_seq, g.line_fails > 0 && g.line_down.is_none(), g.line_down.is_some())
        };
        let tx = self.client_tx();
        let traffic = tx.is_none() || tx != w.last_tx;
        if down {
            // 断着：还有客户端在试就每 line_recheck 查一次；没有就退避（30 秒翻倍到 5 分钟），
            // 空着的家里不会每 30 秒去敲一次入口
            if !traffic && w.last.elapsed() < w.backoff {
                return;
            }
            w.backoff = if traffic { self.cfg.line_recheck } else { (w.backoff * 2).min(self.cfg.line_recheck * 10) };
        } else if !suspect && !traffic {
            // 平时没有客户端流量就不查（§11.4）；查到一次不通以后不管有没有流量都要再查一次确认
            return;
        }
        w.last_tx = tx;
        w.last = Instant::now();
        let res = self.health_check(&m, false);
        let mut g = self.lock();
        if g.txn || g.txn_seq != seq || !Self::watchable(&g) {
            return;
        }
        // 每一跳的延迟（D129）：查通了、而且是因为有客户端流量才查的，接着测
        let hops = traffic && res.is_ok();
        match res {
            Ok(ip) => {
                g.line_fails = 0;
                // 引擎这一次启动时线路查不通（见 supervise）：现在通了，就算验证过
                g.verified = g.epoch;
                w.backoff = self.cfg.line_recheck;
                if let Some(r) = g.line_down.take() {
                    log("线路又通了");
                    g.status.exit_ip = ip;
                    g.trace_due = true;
                    g.hops_due = true;
                    // 断着的时候做过事务、回滚了（end_txn 把原因写成了 rolled_back）也一样恢复
                    if g.status.state == State::FailClosed && (g.status.reason == r || g.status.reason == "rolled_back")
                    {
                        Self::set_state(&mut g, State::Protected, "");
                    }
                }
            }
            Err(e) => {
                g.line_fails += 1;
                log(format!("线路查不通（连续第 {} 次）：{e}", g.line_fails));
                if g.line_fails >= 2 && g.line_down.is_none() {
                    let r = Self::down_reason(&m, g.v6.fam);
                    g.line_down = Some(r);
                    g.status.exit_ip = None;
                    w.backoff = self.cfg.line_recheck;
                    if g.status.state == State::Protected {
                        Self::set_state(&mut g, State::FailClosed, r);
                    }
                }
            }
        }
        if hops {
            // 这里就测：线路又通了时不必再由 hops_once 测一次
            g.hops_due = false;
        }
        drop(g);
        if hops {
            self.hop_latency(&m);
        }
    }

    fn line_watch(self: Arc<Self>) {
        let mut w = Watch { last_tx: None, backoff: self.cfg.line_recheck, last: Instant::now() };
        let mut since = Instant::now();
        loop {
            // 每秒看一次该不该查：断着、或者查到一次不通以后，每 line_recheck 查一次（断着又没人用时多半什么都不做，
            // 见上面），平时每 line_check；上联口的地址刚回来（line_poke）就马上查
            std::thread::sleep(Duration::from_secs(1).min(self.cfg.line_recheck));
            let (wait, poke) = {
                let mut g = self.lock();
                let wait =
                    if g.line_fails > 0 || g.line_down.is_some() { self.cfg.line_recheck } else { self.cfg.line_check };
                (wait, std::mem::take(&mut g.line_poke))
            };
            if !poke && since.elapsed() < wait {
                self.hops_once();
                continue;
            }
            if poke {
                w.last_tx = None;
                w.backoff = Duration::ZERO;
            }
            self.line_watch_once(&mut w);
            since = Instant::now();
        }
    }

    /// 引擎核对通过、线路又通了以后测一次每一跳的延迟（D129），不等客户端流量。返回 true：测了
    fn hops_once(&self) -> bool {
        let m = {
            let mut g = self.lock();
            let ready = !g.txn
                && g.boot.is_none()
                && Self::watchable(&g)
                && g.line_down.is_none()
                && g.status.state == State::Protected;
            if !ready || !std::mem::take(&mut g.hops_due) {
                return false;
            }
            let Some(m) = g.model.clone() else { return false };
            m
        };
        self.hop_latency(&m);
        true
    }

    /// 经隧道收发的累计字节数（D129）：Clash API 的 /connections 里的 downloadTotal、uploadTotal。连接列表不看
    /// （serde 跳过）、不留；最多等 1 秒
    pub fn tunnel_bytes(&self) -> Option<TunBytes> {
        let r =
            self.clash_within("GET", "/connections", None, Duration::from_secs(1)).ok().filter(|r| r.status == 200)?;
        let (mut down, mut up) = parse_totals(&r.body)?;
        // 快速通道的流量不经引擎（D137）：加上 guard 的两个计数器
        if self.loaded.kwg {
            let n = |name| {
                sys::run("nft", &["list", "counter", "inet", "guard", name]).ok().and_then(|o| counter_bytes(&o))
            };
            down += n("fast_down").unwrap_or(0);
            up += n("fast_up").unwrap_or(0);
        }
        Some(TunBytes { down, up, at_ms: clock::mono_ms() })
    }

    /// 每一跳的延迟（D129，§12.2）：最低延迟的群组，引擎自己每 3 分钟测它的成员；别的群组（固定了节点、故障切换、
    /// 轮换）测这一跳现在用的那个出站：经 Clash API 让引擎经它访问 probe_url，结果记在这个出站上，界面和引擎测的
    /// 一样读（view.rs）。这个出站不在任何最低延迟的群组里，不影响别的群组怎么选。只测引擎会用到的线路；
    /// probe_url 不是 https:// 时不测（引擎会换成它自己的地址，发现 63）。不拿着锁、结果不看、不记日志
    fn hop_latency(&self, m: &Model) {
        if !m.probe_url.starts_with("https://") {
            return;
        }
        let Ok(r) = self.clash("GET", "/proxies", None) else { return };
        if r.status != 200 {
            return;
        }
        let e = view::Engine::parse(&r.body, 0);
        let mut done = BTreeSet::new();
        for c in m.routed_chains() {
            for (k, gid) in c.hops.iter().enumerate() {
                if m.group(gid).is_none_or(|g| g.policy == model::Policy::Latency) {
                    continue;
                }
                let Some(tag) = e.selected.get(&singbox::hop_tag(&c.id, k + 1)) else { continue };
                if !done.insert(tag.clone()) {
                    continue;
                }
                let path = format!(
                    "/proxies/{}/delay?timeout={PROBE_DELAY_MS}&url={}",
                    http::urlencode(tag),
                    http::urlencode(&m.probe_url)
                );
                let _ = self.clash_within("GET", &path, None, Duration::from_millis(PROBE_DELAY_MS + 2000));
            }
        }
    }

    // ---------------- 分流线路的检查（D99，§8.6） ----------------
    // 只给分流规则、指定了线路的设备（D148）用的线路（不是哪个网段、也不是系统线路在用的）不在 health_check 里：它们
    // 查不通时命中规则的网站无法访问、这几台设备上不了网，别的流量照常，不该回滚配置、也不进断网保护。split_watch 经这条线路自己的控制面入站（per_line）查：
    // - 引擎核对通过、配置事务结束以后马上查一次（split_due）；之后和 line_watch 一样，这期间 tun-out 没有发出过包
    //   就不查；
    // - 连续两次查不通才记成查不通（status.split_down），查到一次不通以后过 line_recheck 不管有没有流量都再查；
    // - 查不通的线路每 line_recheck 查一次（有客户端流量时），第一次查通就去掉。

    /// 只给分流规则、指定了线路的设备用的线路：它们用到、又不是当前生效（网段、系统）的线路
    fn split_only(m: &Model) -> Vec<String> {
        let active: Vec<&str> = m.active_chains().iter().map(|c| c.id.as_str()).collect();
        m.side_chains().into_iter().filter(|c| !active.contains(c)).map(str::to_string).collect()
    }

    /// 查一次。`last_tx`：上次查的时候 tun-out 发出过多少个包
    fn split_watch_once(&self, last_tx: &mut Option<u64>) {
        let (m, seq, due, suspect) = {
            let mut g = self.lock();
            let Some(m) = g.model.clone() else {
                g.split_fails.clear();
                g.status.split_down.clear();
                return;
            };
            if g.txn || g.boot.is_some() || !Self::watchable(&g) {
                return;
            }
            let lines = Self::split_only(&m);
            g.split_fails.retain(|c, _| lines.contains(c));
            g.status.split_down.retain(|c| lines.contains(c));
            let suspect = g.split_fails.values().any(|f| *f > 0 && *f < SPLIT_DOWN_AFTER);
            (m, g.txn_seq, std::mem::take(&mut g.split_due), suspect)
        };
        let lines = Self::split_only(&m);
        if lines.is_empty() {
            return;
        }
        let tx = self.client_tx();
        let traffic = tx.is_none() || tx != *last_tx;
        if !due && !suspect && !traffic {
            return;
        }
        *last_tx = tx;
        let ctls = singbox::control_inbounds(&m);
        let results: Vec<(String, bool)> = lines
            .into_iter()
            .map(|c| {
                let tag = format!("ctl-{c}");
                let ctl = ctls.iter().find(|x| x.per_line && x.tag == tag);
                let ok = ctl.is_some_and(|ctl| {
                    (0..2).any(|i| {
                        if i > 0 {
                            std::thread::sleep(Duration::from_millis(800));
                        }
                        self.probe(&m, ctl).is_ok()
                    })
                });
                (c, ok)
            })
            .collect();
        let mut g = self.lock();
        if g.txn || g.txn_seq != seq || !Self::watchable(&g) {
            return;
        }
        for (c, ok) in results {
            let f = g.split_fails.entry(c.clone()).or_insert(0);
            *f = if ok { 0 } else { f.saturating_add(1) };
            let down = *f >= SPLIT_DOWN_AFTER;
            let listed = g.status.split_down.contains(&c);
            if down && !listed {
                // 线路的 id 不是访问目标，可以写进日志
                log(format!("分流线路 {c} 查不通"));
                g.status.split_down.push(c);
            } else if !down && listed && ok {
                log(format!("分流线路 {c} 又通了"));
                g.status.split_down.retain(|x| *x != c);
            }
        }
    }

    fn split_watch(self: Arc<Self>) {
        let mut last_tx = None;
        loop {
            // 平时每 line_check 醒一次；有查不通的、或者查到过一次不通的，每 line_recheck 一次。
            // 每秒看一下有没有 split_due（引擎刚核对通过、事务刚结束），有就马上查
            let wait = {
                let g = self.lock();
                if g.split_fails.values().any(|f| *f > 0) {
                    self.cfg.line_recheck
                } else {
                    self.cfg.line_check
                }
            };
            let until = Instant::now() + wait;
            loop {
                let now = Instant::now();
                let due = {
                    let g = self.lock();
                    g.split_due && !g.txn && g.boot.is_none() && Self::watchable(&g)
                };
                if now >= until || due {
                    break;
                }
                std::thread::sleep((until - now).min(Duration::from_secs(1)));
            }
            self.split_watch_once(&mut last_tx);
        }
    }

    // ---------------- 启动 ----------------

    pub fn run(self: Arc<Self>) -> sys::Result<()> {
        fs::create_dir_all(&self.cfg.run_dir).map_err(|e| e.to_string())?;
        fs::set_permissions(&self.cfg.run_dir, fs::Permissions::from_mode(0o755)).ok();
        // privparse 的沙箱的挂载点（D88）：空目录，子进程在自己的挂载命名空间里在它上面挂 tmpfs
        let jail = self.cfg.run_dir.join(crate::sandbox::jail::MOUNT_POINT);
        fs::create_dir_all(&jail).map_err(|e| format!("{}：{e}", jail.display()))?;
        fs::set_permissions(&jail, fs::Permissions::from_mode(0o700)).ok();
        // 固件：记下装过的最高序号，刚升级过就在状态里报告（firmware.rs，D96）
        self.firmware_boot();
        // 关机（procd 发 SIGTERM）时保存时间再退出；在起任何线程之前挡住这两个信号，只由一个线程等它们
        let signals = sys::block_term_signals();
        // 时钟早于下限（构建时间、上次保存的时间）就先调上去：后面的一切（证书、引擎）都要用它（D85）
        self.clock_start();
        // 尽早启动信号处理线程：即使卡在等待 guard 完整的循环中，收到 SIGTERM/SIGINT 也能及时保存时钟并退出
        if let Some(set) = signals {
            let me = self.clone();
            std::thread::Builder::new()
                .name("signals".into())
                .spawn(move || {
                    let sig = sys::wait_signal(&set);
                    log(format!("收到信号 {sig}，退出"));
                    me.abort_bootstrap();
                    me.portal_abort("退出");
                    me.clock_save("关机");
                    std::process::exit(0);
                })
                .unwrap();
        }
        // guard 没有完整加载时不启动任何东西（§7.1 第 4 步）
        let mut warned = false;
        while let Err(e) = self.check_guard() {
            if !warned {
                log(format!("guard 不完整，等待：{e}"));
                warned = true;
                Self::set_state(&mut self.lock(), State::FailClosed, e.clone());
            }
            *self.guard_baseline.lock().unwrap() = None;
            std::thread::sleep(Duration::from_secs(1));
        }
        self.ensure_rp_filter();
        self.ensure_arp();
        self.ensure_v6_sysctl(true);
        self.snapshot_uplink_routes();
        // 上联口此刻的地址先读好：解锁、载入配置时第一次设集合就带上 nd_src（发现 26）
        self.sync_uplink_src();
        // 有线客户端口：先全部隔离，再逐个检测（§7.3，D107）。和配置、解锁无关：首次启动向导也可以从有线口打开
        self.ports_start();
        self.tidy_device_keys();
        self.tidy_leftovers();
        // 上一次紧急清除做到一半（断电、崩溃）：先做完，再载入（D134）
        self.finish_interrupted_wipe();
        self.kill_leftover_xray();
        Self::raise_nofile_limit();
        // 上一次运行留在内存盘里的 Tailscale 状态（节点的私钥）：privd 每次启动都当成开机，删掉，用预授权密钥
        // 重新注册成新的临时节点（D86）。设备上开机时内存盘本来就是空的；privd 自己崩溃重启时也一样
        self.tidy_ts_state(vec![]);
        // 设备绑定模式自动解锁；口令模式停在锁定状态，等管理员口令（§11.7）
        self.load_language();
        self.initial_load()?;
        self.wifi_init();
        // 新固件试用期里等确认，确认以后（口令模式）等第一次解锁再清零原来的系统（firmware.rs，§14.5）
        let me = self.clone();
        std::thread::Builder::new().name("slot-watch".into()).spawn(move || me.slot_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("supervisor".into()).spawn(move || me.supervise()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("audit".into()).spawn(move || me.audit()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("line-watch".into()).spawn(move || me.line_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("split-watch".into()).spawn(move || me.split_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("exit-trace".into()).spawn(move || me.trace_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("exit-measure".into()).spawn(move || me.measure_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("uplink-watch".into()).spawn(move || me.uplink_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("clock".into()).spawn(move || me.clock_loop()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("sub-update".into()).spawn(move || me.sub_update_loop()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("update-check".into()).spawn(move || me.update_loop()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("wlup-watch".into()).spawn(move || me.wlup_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("portal-watch".into()).spawn(move || me.portal_watch()).unwrap();
        let me = self.clone();
        std::thread::Builder::new().name("v6-watch".into()).spawn(move || me.v6_watch()).unwrap();
        api::serve(self)
    }
}

/// `nft list counter …` 的输出里的字节数（`packets 3 bytes 180`）
fn counter_bytes(out: &str) -> Option<u64> {
    let w: Vec<&str> = out.split_whitespace().collect();
    w.windows(2).find(|p| p[0] == "bytes").and_then(|p| p[1].parse().ok())
}

/// /connections 的回复里的（downloadTotal，uploadTotal）
fn parse_totals(body: &str) -> Option<(u64, u64)> {
    #[derive(serde::Deserialize)]
    struct Totals {
        #[serde(rename = "downloadTotal")]
        down: u64,
        #[serde(rename = "uploadTotal")]
        up: u64,
    }
    let t: Totals = serde_json::from_str(body).ok()?;
    Some((t.down, t.up))
}

#[cfg(test)]
mod tests {
    use super::routing::Problem;
    use super::{
        backoff_after, default_route_devs, keep_engine, l3_uplinks, reread, retry_due, scrub_after_engine, start_now,
        wired_text, Checked, EngineGate, EngineRun, Exit, Reread, RunEnd, BACKOFF_RESET_AFTER, CLASH_API_WAIT,
        MAX_BACKOFF, ROUTING_REREAD_STEP, ROUTING_REREAD_WINDOW,
    };
    use crate::model::UplinkAddr;
    use std::collections::BTreeMap;

    #[test]
    fn connection_totals_without_reading_the_list() {
        let body = r#"{"downloadTotal":2000150,"uploadTotal":412,"connections":[{"id":"x","metadata":{"host":"a.test"},
            "upload":1,"download":2,"chains":["c2.h2"]}],"memory":1024}"#;
        assert_eq!(super::parse_totals(body), Some((2_000_150, 412)));
        assert_eq!(super::parse_totals(r#"{"downloadTotal":0,"uploadTotal":0,"connections":null}"#), Some((0, 0)));
        assert_eq!(super::parse_totals(r#"{"downloadTotal":-1,"uploadTotal":0}"#), None);
        assert_eq!(super::parse_totals(r#"{"uploadTotal":5}"#), None);
        assert_eq!(super::parse_totals("not json"), None);
    }

    #[test]
    fn fast_path_counter_bytes() {
        let out = "table inet guard {\n\tcounter fast_down {\n\t\tpackets 3 bytes 180\n\t}\n}\n";
        assert_eq!(super::counter_bytes(out), Some(180));
        assert_eq!(super::counter_bytes("packets 0 bytes 0"), Some(0));
        assert_eq!(super::counter_bytes("Error: No such file or directory"), None);
    }

    #[test]
    fn uplink_lines_and_default_route_devices() {
        let mut addr = BTreeMap::new();
        addr.insert("eth2".to_string(), UplinkAddr::Pppoe { username: "u".into(), password: "p w".into() });
        let ups = vec!["eth1".to_string(), "eth2".to_string(), "wlup0".to_string()];
        assert_eq!(
            wired_text(&ups, &addr, Some("wlup0")),
            "uplink eth1 dhcp\nuplink eth2 pppoe ppp-eth2\nppp-user eth2 u\nppp-pass eth2 p w\n"
        );
        assert_eq!(l3_uplinks(&ups, &addr), ["eth1", "ppp-eth2", "wlup0"]);
        let table = "default via 192.168.1.1 dev eth1 proto static src 192.168.1.2\n\
                     10.0.0.0/8 dev wlup0 scope link\n\
                     default dev ppp-eth2 proto static scope link\n";
        assert_eq!(default_route_devs(table), ["eth1", "ppp-eth2"]);
        assert!(default_route_devs("").is_empty());
    }
    use std::time::{Duration, Instant};

    /// 第 3 次启动的引擎在跑、核对通过
    fn running() -> EngineRun {
        EngineRun {
            pid: Some(42),
            epoch: 3,
            verified: 3,
            failed: 2,
            line_down: false,
            restart_requested: false,
            wanted: true,
            emergency: false,
        }
    }

    #[test]
    fn settled_engine_takes_selector_switches() {
        let r = running();
        assert_eq!(r.gate(), EngineGate::Settled(3));
        assert!(r.ready() && r.same_as(3));
        assert!(!r.same_as(2), "换过引擎就不是同一个");
    }

    #[test]
    fn line_down_at_start_is_settled_but_not_ready() {
        // 这一次启动的核对只是线路查不通（选择器那一步过了）：可以经 Clash API 切到别的线路；
        // 只保存、只切选择器的配置事务照旧要重启（不算核对通过）
        let r = EngineRun { verified: 2, failed: 3, line_down: true, ..running() };
        assert_eq!(r.gate(), EngineGate::Settled(3));
        assert!(!r.ready() && r.same_as(3));
    }

    #[test]
    fn restarting_engines_are_never_switched_over_the_api() {
        // 发现 29：有待做的重启（旧引擎正在退出）、新引擎正在核对、崩溃后在退避、正在启动（还没有进程）
        let cases = [
            ("有待做的重启", EngineRun { restart_requested: true, ..running() }),
            ("正在核对", EngineRun { epoch: 4, ..running() }),
            ("崩溃后在退避", EngineRun { pid: None, ..running() }),
            ("正在启动", EngineRun { pid: None, epoch: 4, ..running() }),
            ("启动失败后在退避", EngineRun { pid: None, failed: 3, verified: 2, ..running() }),
            // 引擎在跑，但这一次启动的核对在线路检查之前就失败了：经 Clash API 切也切不动，跟着重启走
            ("核对时 Clash API 没有回应", EngineRun { failed: 3, verified: 2, ..running() }),
        ];
        for (what, r) in cases {
            assert_eq!(r.gate(), EngineGate::Restarting, "{what}");
            assert!(!r.ready(), "{what}：配置事务不能只保存或者只切选择器");
            assert!(!r.same_as(3) && !r.same_as(4), "{what}");
        }
    }

    #[test]
    fn stopped_or_emergency_engines_are_stopped() {
        for r in [EngineRun { wanted: false, ..running() }, EngineRun { emergency: true, ..running() }] {
            assert_eq!(r.gate(), EngineGate::Stopped);
            assert!(!r.ready() && !r.same_as(3));
        }
    }

    #[test]
    fn line_watch_runs_only_on_verified_or_line_down_engines() {
        assert!(running().watchable());
        // 这一次启动只是线路查不通：line_watch 接着查，通了自己恢复
        assert!(EngineRun { verified: 2, failed: 3, line_down: true, ..running() }.watchable());
        for (what, r) in [
            ("核对在线路检查之前失败", EngineRun { verified: 2, failed: 3, ..running() }),
            ("正在核对", EngineRun { epoch: 4, ..running() }),
            ("没有引擎", EngineRun { pid: None, ..running() }),
            ("紧急状态", EngineRun { emergency: true, ..running() }),
        ] {
            assert!(!r.watchable(), "{what}");
        }
    }

    #[test]
    fn check_results_are_classified() {
        let ok: Result<Option<String>, String> = Ok(None);
        assert_eq!(Checked::of(&ok), Checked::Verified);
        let err = |e: &str| Checked::of::<()>(&Err(e.to_string()));
        assert_eq!(err("health_check_failed: seg1：SOCKS5 CONNECT 失败"), Checked::LineDown);
        // 在线路检查之前就失败的都重启引擎；只有选择器改不过来时紧急断网（§8.2、D63）
        for e in [
            "clash_api_unreachable",
            "clash_api_unreachable: 连接 127.0.0.1:9090：Connection refused",
            "clash_api_error: 选择器 seg1 没有 now",
            "clash_api_error: 切换选择器 seg1 失败：400 {}",
            "不认识的错误",
        ] {
            assert_eq!(err(e), Checked::Retry { lockdown: false }, "{e}");
        }
        assert_eq!(err("selector_mismatch: seg1 是 c1.h1，期望 c2.h2"), Checked::Retry { lockdown: true });
        assert!(Checked::LineDown.line_down());
        assert!(!Checked::Verified.line_down());
        assert!(!Checked::Retry { lockdown: false }.line_down() && !Checked::Retry { lockdown: true }.line_down());
    }

    #[test]
    fn a_check_failing_before_the_line_check_clears_an_older_line_down() {
        // 第 3 次启动时线路不通（line_down），第 4 次启动的核对在 Clash API 那一步就失败了。line_down 按这一次的
        // 结果记（清掉）：不能算"只是线路查不通"——那样切换线路会经 Clash API 切（切不动就回滚），线路检查、
        // 审计也会去碰这个没有核对过的引擎（发现 30）
        let third = EngineRun { verified: 2, failed: 3, line_down: Checked::LineDown.line_down(), ..running() };
        assert_eq!(third.gate(), EngineGate::Settled(3));
        let fourth =
            EngineRun { epoch: 4, failed: 4, line_down: Checked::Retry { lockdown: false }.line_down(), ..third };
        assert_eq!(fourth.gate(), EngineGate::Restarting);
        assert!(!fourth.watchable() && !fourth.ready());
        // 不清的话（修正以前）就是这样
        let stale = EngineRun { line_down: true, ..fourth };
        assert_eq!(stale.gate(), EngineGate::Settled(4));
        assert!(stale.watchable());
    }

    #[test]
    fn retries_back_off_like_crashes() {
        let base = Duration::from_secs(2);
        let short = Duration::from_secs(13);
        // 连着几次核对在线路检查之前失败：2、4、8、16、30、30 秒，到顶不再长（不会一直原地重启）
        let mut cur = base;
        let mut seen = vec![];
        for _ in 0..6 {
            seen.push(cur.as_secs());
            let (wait, next) = backoff_after(RunEnd::Retried, short, cur, base);
            assert_eq!(wait, None, "退避在 wait_child 里已经等过了");
            cur = next;
        }
        assert_eq!(seen, [2, 4, 8, 16, 30, 30]);
        assert_eq!(cur, MAX_BACKOFF);
        // 从没核对通过的引擎，跑了多久都不从头算（事务进行中重启往后推，可能超过一分钟）
        let long = BACKOFF_RESET_AFTER + Duration::from_secs(1);
        assert_eq!(backoff_after(RunEnd::Retried, long, Duration::from_secs(8), base).1, Duration::from_secs(16));
        // 崩溃：和原来一样，等这一次的退避再重启，翻倍；跑了一分钟以上的从头算
        let eight = Duration::from_secs(8);
        assert_eq!(backoff_after(RunEnd::Crashed, short, eight, base), (Some(eight), Duration::from_secs(16)));
        assert_eq!(backoff_after(RunEnd::Crashed, long, eight, base), (Some(base), Duration::from_secs(4)));
        assert_eq!(backoff_after(RunEnd::Crashed, short, MAX_BACKOFF, base), (Some(MAX_BACKOFF), MAX_BACKOFF));
        // 被要求停下、重启的：马上，下一次从头算
        assert_eq!(backoff_after(RunEnd::Requested, short, MAX_BACKOFF, base), (None, base));
        // 核对失败以后崩溃了（退避期间引擎自己退出）：按崩溃退避，接着长
        assert_eq!(backoff_after(RunEnd::Crashed, short, Duration::from_secs(4), base).1, eight);
    }

    #[test]
    fn how_an_engine_run_ended() {
        let exited = Exit::Exited("signal: 9 (SIGKILL)".into());
        assert_eq!(RunEnd::of(&exited, false), RunEnd::Crashed);
        assert_eq!(RunEnd::of(&Exit::Retry, false), RunEnd::Retried);
        assert_eq!(RunEnd::of(&Exit::Stopped, false), RunEnd::Requested);
        // 结束的时候有人要求重启、停止，或者进了紧急状态：不算崩溃，也不算自动重试（不增加重启次数、退避从头算）
        for e in [exited, Exit::Retry, Exit::Stopped] {
            assert_eq!(RunEnd::of(&e, true), RunEnd::Requested, "{e:?}");
        }
    }

    #[test]
    fn retries_wait_for_the_backoff_and_yield_to_transactions() {
        let now = Instant::now();
        let later = now + Duration::from_secs(2);
        assert!(!retry_due(None, later, false), "核对通过了、只是线路不通：不重启");
        assert!(!retry_due(Some(later), now, false), "还没到点");
        assert!(retry_due(Some(now), later, false));
        // 到点时有配置事务在进行：等它要求重启（提交、回滚）或者结束，不用它正要放弃的配置自己再启动一次
        assert!(!retry_due(Some(now), later, true));
        // 停下引擎的那几秒里开始了事务：自动重试的这一次启动也等着（事务要求重启时 retry 已经清掉，照常启动）
        assert!(!start_now(true, true, true));
        assert!(start_now(true, true, false) && start_now(true, false, true) && start_now(true, false, false));
        assert!(!start_now(false, false, false), "不要引擎、没有配置、紧急状态：等着");
    }

    /// 发现 39 的 A4：引擎停下以后监管线程补擦内存盘，只在没有配置、没有配置事务和引导解析时。紧急清除、回滚到没有
    /// 配置以后马上又 apply：新事务刚写好、正在检查 engine.next.json 时，慢慢停下的旧引擎不能让监管线程把它擦掉
    #[test]
    fn the_supervisor_never_scrubs_under_a_transaction() {
        assert!(scrub_after_engine(false, false, false), "锁定、清除以后引擎才停下：擦");
        assert!(!scrub_after_engine(false, true, false), "第一份配置的事务进行中（或者锁定本身）：不擦它的文件");
        assert!(!scrub_after_engine(false, false, true), "引导解析进行中：不擦");
        assert!(!scrub_after_engine(true, false, false), "又有配置了：引擎文件是新配置的");
    }

    #[test]
    fn a_slow_engine_is_kept_when_it_answers_by_the_deadline() {
        // 退避到点时 Clash API 回应了：就地核对一次。通过了、只是线路查不通：留着（不停下、不重启）
        assert!(keep_engine(true, Some(Checked::Verified)));
        assert!(keep_engine(true, Some(Checked::LineDown)));
        // 就地核对在线路检查之前又失败了（回的不对、选择器改不过来）：停下，按翻倍的退避重启
        assert!(!keep_engine(true, Some(Checked::Retry { lockdown: false })));
        assert!(!keep_engine(true, Some(Checked::Retry { lockdown: true })));
        // 还没有回应（停住了、还没开始监听）：停下、重启
        assert!(!keep_engine(false, None));
    }

    #[test]
    fn the_wait_for_a_slow_engine_grows_with_the_backoff() {
        // 每个引擎只就地核对一次：能等的时间是 CLASH_API_WAIT 加上这一次的退避。连着几个引擎都没赶上时
        // 一次比一次长，到 40 秒为止；启动要 40 秒以内的引擎早晚会被留下
        let base = Duration::from_secs(2);
        let mut cur = base;
        let mut windows = vec![];
        for _ in 0..6 {
            windows.push((CLASH_API_WAIT + cur).as_secs());
            cur = backoff_after(RunEnd::Retried, Duration::from_secs(13), cur, base).1;
        }
        assert_eq!(windows, [12, 14, 18, 26, 40, 40]);
    }

    fn missing(v6: bool, pref: u32) -> Problem {
        Problem::MissingRule { v6, pref, body: format!("rule {pref}") }
    }

    #[test]
    fn routing_is_reread_only_for_rules_netifd_puts_back() {
        let w = ROUTING_REREAD_WINDOW;
        let ms = Duration::from_millis;
        assert_eq!(reread(&[], None, w), Reread::Pass);
        assert_eq!(reread(&[], Some(w * 5), w), Reread::Pass, "读到完整就过，多晚都一样");
        // netifd 重新加载时逐条删掉再装回的规则（发现 31）：在窗口里再读
        for p in [vec![missing(false, 1000)], vec![missing(false, 1150), missing(true, 1200)]] {
            assert_eq!(reread(&p, None, w), Reread::Again, "{p:?}");
            assert_eq!(reread(&p, Some(w - ms(1)), w), Reread::Again, "{p:?}");
            // 过了窗口还是不完整：真被改了，断网
            assert_eq!(reread(&p, Some(w), w), Reread::Fail, "{p:?}");
            assert_eq!(reread(&p, Some(w * 3), w), Reread::Fail, "{p:?}");
        }
        // 重新加载产生不了的：第一次读到就断网，同时缺一条规则也一样
        let extra = Problem::UnexpectedRule { v6: false, pref: 500, body: "from all lookup 100".into() };
        let route =
            Problem::UnexpectedRoute { v6: false, table: "main".into(), route: "default via 192.168.1.1".into() };
        for p in [
            vec![extra.clone()],
            vec![missing(false, 1200), extra],
            vec![missing(false, 1000), route],
            vec![Problem::NoFallback { v6: true }],
            vec![missing(false, 0)],
        ] {
            assert_eq!(reread(&p, None, w), Reread::Fail, "{p:?}");
            assert_eq!(reread(&p, Some(ms(10)), w), Reread::Fail, "{p:?}");
        }
    }

    /// 按 settle_routing 的样子读：第一次在 0，之后每隔 ROUTING_REREAD_STEP 加上读一次的时间（`read`）读一次，
    /// `at(t)` 是 t 时刻读到的问题。返回结果和结束的时刻
    fn settle(at: impl Fn(Duration) -> Vec<Problem>, read: Duration) -> (Reread, Duration) {
        let mut t = Duration::ZERO;
        let mut first = None;
        loop {
            let p = at(t);
            match reread(&p, first.map(|f| t - f), ROUTING_REREAD_WINDOW) {
                Reread::Again => {
                    first.get_or_insert(t);
                    t += ROUTING_REREAD_STEP + read;
                }
                r => return (r, t),
            }
        }
    }

    #[test]
    fn a_reload_gap_clears_and_real_tampering_is_caught_one_window_later() {
        let ms = Duration::from_millis;
        // 一次重新加载：前 35 毫秒里规则逐条缺（虚拟机里抢 CPU 时量到的最长），审计正好在里面读了一次。读一次 210 毫秒
        // （虚拟机里 privd 再读到完整用了 259 毫秒）：第一次再读就过
        let reload = |t: Duration| if t < ms(35) { vec![missing(false, 1000)] } else { vec![] };
        assert_eq!(settle(reload, ms(210)), (Reread::Pass, ms(260)));
        // 抢 CPU 时读一次约 500 毫秒：同样是第一次再读就过，还在窗口里
        assert_eq!(settle(reload, ms(500)), (Reread::Pass, ms(550)));
        // 两族都读完、每一项都对才算过：IPv4 对了、IPv6 还缺着的那一次不算
        let read = ms(25);
        let v6_later = |t: Duration| match t.as_millis() {
            0..75 => vec![missing(false, 1000)],
            75..150 => vec![missing(true, 1200)],
            _ => vec![],
        };
        assert_eq!(settle(v6_later, read), (Reread::Pass, ms(150)));
        // 慢的硬件上一次重新加载拖到 900 毫秒，照样过
        let slow = |t: Duration| if t < ms(900) { vec![missing(false, 1150)] } else { vec![] };
        assert_eq!(settle(slow, read).0, Reread::Pass);
        // 读一次比窗口还慢：至少再读一次，空档过去了就过
        assert_eq!(settle(reload, ms(1500)), (Reread::Pass, ms(1550)));
        // 规则一直不在（真被改了）：从第一次读到算起一个窗口以后断网，最多晚一次读的时间
        for read in [ms(25), ms(210), ms(500)] {
            let (r, t) = settle(|_| vec![missing(false, 1200)], read);
            assert_eq!(r, Reread::Fail);
            assert!(t >= ROUTING_REREAD_WINDOW && t < ROUTING_REREAD_WINDOW + ROUTING_REREAD_STEP + read, "{t:?}");
        }
        // 再读的时候出现了重新加载产生不了的问题：那一次就断网
        let then_extra = |t: Duration| {
            let mut p = vec![missing(false, 1000)];
            if t >= ms(75) {
                p.push(Problem::UnexpectedRule { v6: false, pref: 0, body: "from all lookup 100".into() });
            }
            p
        };
        assert_eq!(settle(then_extra, read), (Reread::Fail, ms(75)));
    }
}
