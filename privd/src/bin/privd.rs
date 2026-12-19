//! privd：控制面守护进程和它的命令行客户端（DESIGN.md §11.1）。
//!
//!   privd daemon --state-dir D --run-dir R --engine BIN [--socket S] [--engine-uid N] [--engine-gid N]
//!                [--engine-pidfile P] [--restart-backoff-ms N] [--audit-interval-ms N] [--line-check-secs N]
//!                [--line-recheck-secs N] [--tun-mtu N]
//!                [--tpm-device P] [--kdf-mem-kib N] [--kdf-iters N]
//!                [--insecure-test-device-key-dir D]（只有测试构建才有，见下）
//!                [--privparse BIN] [--privparse-uid N] [--parse-extra-ca FILE]
//!                [--net-hook BIN] [--uplink-devs "DEV..."]
//!                [--port-devs "DEV..."] [--port-check-ms N] [--port-recheck-secs N]（有线口的隔离检测，D107）
//!                [--switch-ports "DEV..."]（其中接在交换芯片上的，要互相隔离，D153）
//!                [--wifi-uplink-dev DEV] [--wlup-hook BIN]（WiFi 上联，§6.8）
//!                [--privboot-uid N] [--privportal-uid N] [--portal-window-secs N]
//!                [--bootstrap-doh "URL..."] [--upstream-dns-dir D] [--default-echo-url URL]
//!                [--web-uid N] [--session-idle-secs N] [--session-max-secs N] [--max-sessions N] [--auth-delay-ms N]
//!                [--wifi-hook BIN] [--wifi-confirm-secs N] [--setup-wifi-public F] [--web-cert-dir D]
//!                [--engine-dir D] [--engine-counter N] [--release-url URL]
//!                [--firmware-info D] [--firmware-highest F] [--sysupgrade BIN] [--firmware-boot-dir D]（固件升级，D96）
//!                [--firmware-slots auto|A,B] [--cmdline F] [--reboot BIN] [--slot-hold F]（两个根分区，§14.5）
//!                [--time-file F] [--time-sync-secs N] [--time-retry-secs N] [--mtime-dir D]
//!                [--ip-country F]
//!                [--measure-every-ms N] [--measure-traffic-ms N] [--measure-stale-ms N] [--measure-retry-ms N]
//!                [--measure-flush-ms N] [--measure-idle-ms N] [--measure-regroup-ms N]（节点出口实测、按国家重新挑成员的
//!                时间，只给测试缩短，D127）
//!                [--sub-update-first-delay-ms N] [--sub-update-interval-ms N] [--sub-update-retry-ms N]
//!                [--sub-update-gap-ms N] [--sub-update-short-retry-ms N]（订阅定时更新的时间，只给测试缩短，D89）
//!                [--update-first-delay-ms N] [--update-interval-ms N] [--update-retry-ms N] [--update-gap-ms N]
//!                （每天检查更新的时间，只给测试缩短，D97）
//!   privd ctl [--socket S] status | model | switch-line <线路> | apply <model.json>
//!                          | lockdown on|off | engine start|stop|restart | recover | audit pause|resume
//!                          | init passphrase|device | unlock | login | logout | lock | rekey passphrase|device | duress-set | duress-clear | wipe
//!                          | view | node-rename <id> <名字> | node-delete <id> | group-rename <id> <名字>
//!                          | group-delete <id> | group-select <id> [<节点>] | chain-put [--id <id>] <名字> <群组>...
//!                          | chain-delete <id> | wifi-set [--compat] <SSID>（WiFi 密码从标准输入读；
//!                            --compat：WPA2/WPA3 过渡模式）
//!                          | wifi-radio（国家代码、射频：wifi_set 的 country、radios，JSON 从标准输入读，W1、W2）
//!                          | wifi-join（现在的 WiFi 名称、密码，W4）
//!                          | import [--apply] [--bootstrap] [--no-chain] [--name N] [--account] [内容，省略或 - 时从标准输入读]
//!                          | update-subscription <id> [--apply] | subscription-set <id> on|off
//!                          | subscription-check [<id>]（立即按定时更新的规则检查一次，只有 root，D89）
//!                          | set-uplink [--dev D] dhcp | static <地址/前缀长度> <网关> | pppoe
//!                            （拨号的账号、密码从标准输入读，各一行）
//!                          | wait <状态> [超时秒数]
//!                          | engine-check | engine-install <版本> <序号>
//!                          | firmware-check | firmware-install <版本> <序号> | firmware-ack（固件升级，D96）
//!                          | set-auto-update on|off（隧道程序的安全更新自动安装，D97）
//!                          | update-check（立即按每天检查的规则检查一次，只有 root，D97）
//!                          | set-language zh|en（管理界面的语言）
//!                          | portal-open <设备地址> | portal-done（网页登录窗口，D114）
//!                          | new-exit（换个出口 IP，D130）| uplink-mac-renew（上联 MAC 重新生成，D130）
//!                          | devices | device-set MAC [--name 名字] [--blocked]（设备页，D131：没给的就是没有名字、不拉黑）
//!                          | device-line MAC [线路]（给设备指定线路，D148：不写线路就改回跟随当前线路）
//!                          | time-sync（立即经隧道对一次时，只有 root）| set-time <Unix 毫秒>（按给的时间校准，D85）
//!                          | set-echo [URL]（设自己的回显地址，不给就是清除，D136）
//!                          | tailscale-add [--apply]（Tailscale 节点的 JSON 从标准输入读，D86）
//!                          | openconnect-add [--apply] [--bootstrap]（OpenConnect 节点的 JSON 从标准输入读，D121）
//!                          | split-set（整张分流规则表，JSON 数组从标准输入读，D99）
//!                          | sandbox-probe <名字>（只有测试构建：在 privparse 的沙箱里跑一个探针，D88）
//!
//! 口令从标准输入读（每行一个；rekey 先旧口令再新口令），不放在命令行参数里，免得被 ps 看到。
//! 会话的令牌（init、unlock、login 回复里的 session）从环境变量 PRIVD_SESSION 读，同样不放在参数里；
//! 设了它时 wipe 不读口令（已经登录的人按住按钮就能清除，§12.3）。
//!
//! 设备绑定模式的设备密钥在 TPM 里（`--tpm-device`，默认 /dev/tpmrm0，D81）。模拟环境没有 TPM，
//! 测试构建（默认的 `insecure-test-backend` 特性）多一个 `--insecure-test-device-key-dir`：密钥放在
//! 一个目录的文件里，没有任何保护。固件用 `--no-default-features` 编译，设备上的 privd 不认识这个参数。

use privd::daemon::vault::{KdfParams, Method};
use privd::daemon::{self, Config, Daemon, Request};
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_SOCKET: &str = "/run/privd.sock";
const DEFAULT_TPM: &str = "/dev/tpmrm0";

/// 设备密钥的后端参数（daemon 和 uplink-mac 共用）。认得这个参数返回 Some(Ok(()))，参数值缺了返回 Some(Err)
fn devkey_arg(a: &str, v: Option<&String>, out: &mut daemon::devkey::Backend) -> Option<Result<(), ()>> {
    match a {
        "--tpm-device" => Some(v.map(|v| *out = daemon::devkey::Backend::Tpm(PathBuf::from(v))).ok_or(())),
        #[cfg(feature = "insecure-test-backend")]
        "--insecure-test-device-key-dir" => {
            Some(v.map(|v| *out = daemon::devkey::Backend::InsecureTestDir(PathBuf::from(v))).ok_or(()))
        }
        _ => None,
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "用法：\n  privd daemon --state-dir D --run-dir R --engine BIN [--socket S] [--engine-uid N] [--engine-gid N]\n\
         \x20              [--engine-pidfile P] [--xray BIN] [--xray-uid N] [--restart-backoff-ms N] [--audit-interval-ms N] [--tun-mtu N]\n\
         \x20              [--engine-log-level fatal|error|warn|info|debug|trace]（诊断用，默认 fatal）\n\
         \x20              [--tpm-device P] [--kdf-mem-kib N] [--kdf-iters N]\n\
         \x20 privd ctl [--socket S] status|model|switch-line C|apply FILE|lockdown on|off|engine start|stop|restart\n\
         \x20                      |recover|audit pause|resume|init passphrase|device|unlock|lock\n\
         \x20                      |rekey passphrase|device|duress-set|duress-clear|wipe|login|logout|wait STATE [SECONDS]\n\
         \x20                      |view|node-rename ID NAME|node-delete ID|group-rename ID NAME|group-delete ID\n\
         \x20                      |group-select ID [NODE]|new-exit|uplink-mac-renew|wifi-set [--compat] SSID|wifi-radio (JSON on stdin)|wifi-join\n\
         \x20                      |devices|device-set MAC [--name NAME] [--blocked]|device-line MAC [CHAIN]\n\
         \x20                      |wlup-scan|wlup-connect [--open] [--hidden] SSID|wlup-forget SSID\n\
         \x20                      |chain-put [--id ID] NAME GROUP...|chain-delete ID|split-set (JSON on stdin)\n\
         \x20                      |import [--apply] [--bootstrap] [--no-chain] [--name N] [--account] [INPUT]\n\
         \x20                      |update-subscription ID [--apply]|set-uplink [--dev D] dhcp|static ADDR/LEN GW|pppoe\n\
         \x20                      |subscription-set ID on|off|subscription-check [ID]\n\
         \x20                      |engine-check|engine-install V N|firmware-check|firmware-install V N|firmware-ack\n\
         \x20                      |set-auto-update on|off|update-check|set-echo [URL]\n\
         \x20                      |set-language zh|en\n\
         \x20 privd uplink-mac --state-dir D [--tpm-device P] DEV...   开机时每个上联口该用的 MAC（D74）\n\
         \x20 口令从标准输入读，每行一个"
    );
    ExitCode::from(64)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("daemon") => daemon_main(&args[1..]),
        Some("ctl") => ctl_main(&args[1..]),
        Some("uplink-mac") => uplink_mac_main(&args[1..]),
        // 怎么编译的：固件的构建脚本和虚拟机测试用它确认设备上的 privd 没有测试用的设备密钥后端（D81）；
        // 固件的构建脚本还从这里拿引擎必须带着的编译标签
        Some("build-info") => {
            let onoff = |b: bool| if b { "on" } else { "off" };
            println!("insecure-test-backend={}", onoff(cfg!(feature = "insecure-test-backend")));
            println!("test-release-key={}", onoff(cfg!(feature = "test-release-key")));
            println!("test-hooks={}", onoff(cfg!(feature = "test-hooks")));
            println!("release-keys={}", privd::release::RELEASE_KEYS.len());
            // 固件发布的正式公钥有几把（D96）：正式构建（RELEASE=1）要求不是 0
            println!("firmware-keys={}", privd::release::FIRMWARE_KEYS.len());
            // 固件升级写不在用的那个根分区（§14.5、D135）：模拟环境据此传 --firmware-slots 等参数
            println!("firmware-slots=on");
            println!("test-clock={}", onoff(cfg!(feature = "test-clock")));
            println!("build-time={}", privd::time::BUILD_TIME);
            println!("time-hosts={}", privd::time::TIME_HOSTS.join(","));
            // 引擎必须带着的编译标签（§14.1）：firmware/build.sh 拿它核对固件自带的引擎，不另写一份
            println!("engine-required-tags={}", privd::release::REQUIRED_TAGS.join(","));
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

/// 开机时（netifd 之前）由 guard 的 init 脚本调用：每行输出"网卡 MAC"。只读，出错也给随机 MAC。
fn uplink_mac_main(args: &[String]) -> ExitCode {
    let mut state_dir = None;
    let mut device_key = daemon::devkey::Backend::Tpm(PathBuf::from(DEFAULT_TPM));
    let mut devs = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--state-dir" {
            state_dir = it.next().map(PathBuf::from);
            continue;
        }
        match devkey_arg(a, None, &mut device_key) {
            None => devs.push(a.to_string()),
            Some(_) => {
                if devkey_arg(a, it.next(), &mut device_key) != Some(Ok(())) {
                    return usage();
                }
            }
        }
    }
    let Some(state_dir) = state_dir else { return usage() };
    for (dev, mac) in privd::daemon::uplink::boot_macs(&state_dir, &device_key, &devs) {
        println!("{dev} {mac}");
    }
    ExitCode::SUCCESS
}

fn daemon_main(args: &[String]) -> ExitCode {
    let mut state_dir = None;
    let mut run_dir = None;
    let mut engine = None;
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
    let (mut uid, mut gid) = (1001u32, None);
    let mut pidfile = None;
    let (mut xray_bin, mut xray_uid) = (None, 1002u32);
    let mut backoff = 2000u64;
    let mut audit = 3000u64;
    let (mut line_check, mut line_recheck) = (180u64, 30u64);
    let mut mtu = 1400u32;
    // 引擎日志的级别（§11.1）：设备上不给这个参数，就是不记访问目标的 fatal；诊断时才改
    let mut engine_log_level = privd::singbox::ENGINE_LOG_LEVEL;
    let mut device_key = daemon::devkey::Backend::Tpm(PathBuf::from(DEFAULT_TPM));
    let mut kdf = KdfParams::default();
    let mut privparse_bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("privparse")))
        .unwrap_or_else(|| PathBuf::from("/usr/sbin/privparse"));
    let mut privparse_uid = 1005u32;
    let mut parse_extra_ca = None;
    let mut net_hook = None;
    let mut platform_uplinks = vec!["eth0".to_string()];
    let mut port_devs: Vec<String> = vec![];
    let mut switch_ports: Vec<String> = vec![];
    let (mut wifi_uplink_dev, mut wlup_hook) = (None, None);
    let mut port_check: u64 = 8000;
    let mut port_recheck: u64 = 60;
    let mut privboot_uid = 1006u32;
    let mut privportal_uid = 1008u32;
    let mut portal_window = daemon::portal::WINDOW.as_secs();
    let mut bootstrap_doh: Vec<String> = daemon::DEFAULT_BOOTSTRAP_DOH.iter().map(|s| s.to_string()).collect();
    let mut upstream_dns_dir = None;
    let mut default_echo_url = None;
    let mut web_uid = None;
    let (mut session_idle, mut session_max, mut max_sessions, mut auth_delay) = (1800u64, 12 * 3600u64, 8u64, 1000u64);
    let (mut wifi_hook, mut wifi_confirm, mut setup_wifi_public) = (None, 300u64, None);
    let mut web_cert_dir = None;
    let (mut engine_dir, mut engine_counter, mut release_url) = (None, 0u64, None);
    let (mut firmware_info, mut firmware_highest, mut sysupgrade, mut firmware_boot_dir) = (None, None, None, None);
    let mut firmware_slots = None;
    let (mut cmdline, mut reboot) = (PathBuf::from("/proc/cmdline"), PathBuf::from("/sbin/reboot"));
    let mut slot_hold = PathBuf::from("/var/run/mask/slot-hold");
    let (mut time_file, mut time_sync, mut time_retry) = (None, 12 * 3600u64, 60u64);
    let mut mtime_dir = None;
    let mut ip_country = None;
    // 订阅定时更新（D89）：默认就是设备上的值，/etc/init.d/privd 不给这几个参数
    let mut sub_timing = daemon::subupdate::Timing::default();
    // 每天检查更新（D97）：同样的形状、同样的默认值
    let mut update_timing = daemon::subupdate::Timing::default();
    // 节点出口实测（D127）：同样只给测试缩短
    let mut measure = daemon::measure::Timing::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let Some(v) = it.next() else { return usage() };
        let num = |v: &str| v.parse::<u64>().ok();
        match a.as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(v)),
            "--run-dir" => run_dir = Some(PathBuf::from(v)),
            "--engine" => engine = Some(PathBuf::from(v)),
            "--engine-dir" => engine_dir = Some(PathBuf::from(v)),
            "--engine-counter" => engine_counter = num(v).unwrap_or(0),
            "--release-url" => release_url = Some(v.to_string()).filter(|u| !u.is_empty()),
            "--firmware-info" => firmware_info = Some(PathBuf::from(v)),
            "--firmware-highest" => firmware_highest = Some(PathBuf::from(v)),
            "--sysupgrade" => sysupgrade = Some(PathBuf::from(v)),
            "--firmware-boot-dir" => firmware_boot_dir = Some(PathBuf::from(v)),
            // 两个根分区（§14.5）：auto（设备上：/boot 所在的盘的第 2、3 分区），或者 <A>,<B>（模拟环境的两个文件）
            "--firmware-slots" => {
                firmware_slots = Some(match v.split_once(',') {
                    None if v == "auto" => daemon::slots::SlotsArg::Auto,
                    Some((a, b)) if !a.is_empty() && !b.is_empty() => {
                        daemon::slots::SlotsArg::Paths([PathBuf::from(a), PathBuf::from(b)])
                    }
                    _ => return usage(),
                })
            }
            "--cmdline" => cmdline = PathBuf::from(v),
            "--reboot" => reboot = PathBuf::from(v),
            "--slot-hold" => slot_hold = PathBuf::from(v),
            "--time-file" => time_file = Some(PathBuf::from(v)),
            "--mtime-dir" => mtime_dir = Some(PathBuf::from(v)),
            "--ip-country" => ip_country = Some(PathBuf::from(v)),
            "--time-sync-secs" => time_sync = num(v).filter(|n| *n > 0).unwrap_or(time_sync),
            "--time-retry-secs" => time_retry = num(v).filter(|n| *n > 0).unwrap_or(time_retry),
            "--sub-update-first-delay-ms"
            | "--sub-update-interval-ms"
            | "--sub-update-retry-ms"
            | "--sub-update-gap-ms"
            | "--sub-update-short-retry-ms" => {
                let Some(ms) = num(v).filter(|n| *n > 0).map(Duration::from_millis) else { return usage() };
                match a.as_str() {
                    "--sub-update-first-delay-ms" => sub_timing.first = ms,
                    "--sub-update-interval-ms" => sub_timing.interval = ms,
                    "--sub-update-retry-ms" => sub_timing.retry = ms,
                    "--sub-update-gap-ms" => sub_timing.gap = ms,
                    _ => sub_timing.short = ms,
                }
            }
            "--measure-every-ms"
            | "--measure-traffic-ms"
            | "--measure-stale-ms"
            | "--measure-retry-ms"
            | "--measure-flush-ms"
            | "--measure-idle-ms"
            | "--measure-regroup-ms" => {
                let Some(ms) = num(v).filter(|n| *n > 0).map(Duration::from_millis) else { return usage() };
                match a.as_str() {
                    "--measure-every-ms" => measure.every = ms,
                    "--measure-traffic-ms" => measure.traffic = ms,
                    "--measure-stale-ms" => measure.stale = ms,
                    "--measure-retry-ms" => measure.retry = ms,
                    "--measure-flush-ms" => measure.flush = ms,
                    "--measure-idle-ms" => measure.idle = ms,
                    _ => measure.regroup = ms,
                }
            }
            "--update-first-delay-ms" | "--update-interval-ms" | "--update-retry-ms" | "--update-gap-ms" => {
                let Some(ms) = num(v).filter(|n| *n > 0).map(Duration::from_millis) else { return usage() };
                match a.as_str() {
                    "--update-first-delay-ms" => update_timing.first = ms,
                    "--update-interval-ms" => update_timing.interval = ms,
                    "--update-retry-ms" => update_timing.retry = ms,
                    _ => update_timing.gap = ms,
                }
            }
            "--socket" => socket = PathBuf::from(v),
            "--engine-uid" => uid = num(v).unwrap_or(u64::MAX) as u32,
            "--engine-gid" => gid = num(v).map(|g| g as u32),
            "--engine-pidfile" => pidfile = Some(PathBuf::from(v)),
            "--xray" => xray_bin = Some(PathBuf::from(v)),
            "--xray-uid" => match num(v) {
                Some(u) if u > 0 && u < u32::MAX as u64 => xray_uid = u as u32,
                _ => return usage(),
            },
            "--restart-backoff-ms" => backoff = num(v).unwrap_or(backoff),
            "--audit-interval-ms" => audit = num(v).unwrap_or(audit),
            "--line-check-secs" => line_check = num(v).filter(|n| *n > 0).unwrap_or(line_check),
            "--line-recheck-secs" => line_recheck = num(v).filter(|n| *n > 0).unwrap_or(line_recheck),
            "--tun-mtu" => mtu = num(v).unwrap_or(1400) as u32,
            "--engine-log-level" => match privd::singbox::ENGINE_LOG_LEVELS.iter().find(|l| **l == v.as_str()) {
                Some(l) => engine_log_level = l,
                None => {
                    eprintln!("--engine-log-level 只能是 {}", privd::singbox::ENGINE_LOG_LEVELS.join("、"));
                    return ExitCode::from(64);
                }
            },
            "--kdf-mem-kib" => kdf.m = num(v).unwrap_or(kdf.m as u64) as u32,
            "--kdf-iters" => kdf.t = num(v).unwrap_or(kdf.t as u64) as u32,
            "--privparse" => privparse_bin = PathBuf::from(v),
            "--privparse-uid" => privparse_uid = num(v).unwrap_or(u64::MAX) as u32,
            "--parse-extra-ca" => parse_extra_ca = Some(PathBuf::from(v)),
            "--net-hook" => net_hook = Some(PathBuf::from(v)),
            "--uplink-devs" => platform_uplinks = v.split_whitespace().map(String::from).collect(),
            "--port-devs" => port_devs = v.split_whitespace().map(String::from).collect(),
            "--switch-ports" => switch_ports = v.split_whitespace().map(String::from).collect(),
            "--wifi-uplink-dev" => wifi_uplink_dev = Some(v.trim().to_string()).filter(|d| !d.is_empty()),
            "--wlup-hook" => wlup_hook = Some(PathBuf::from(v)),
            "--port-check-ms" => port_check = num(v).filter(|n| *n > 0).unwrap_or(port_check),
            "--port-recheck-secs" => port_recheck = num(v).filter(|n| *n > 0).unwrap_or(port_recheck),
            "--privboot-uid" => privboot_uid = num(v).unwrap_or(u64::MAX) as u32,
            "--privportal-uid" => privportal_uid = num(v).unwrap_or(u64::MAX) as u32,
            "--portal-window-secs" => portal_window = num(v).filter(|n| *n > 0).unwrap_or(portal_window),
            "--bootstrap-doh" => bootstrap_doh = v.split_whitespace().map(String::from).collect(),
            "--upstream-dns-dir" => upstream_dns_dir = Some(PathBuf::from(v)),
            "--default-echo-url" => default_echo_url = Some(v.to_string()),
            "--web-uid" => match num(v) {
                Some(u) if u > 0 && u < u32::MAX as u64 => web_uid = Some(u as u32),
                _ => return usage(),
            },
            "--session-idle-secs" => session_idle = num(v).unwrap_or(session_idle),
            "--session-max-secs" => session_max = num(v).unwrap_or(session_max),
            "--max-sessions" => max_sessions = num(v).unwrap_or(max_sessions),
            "--auth-delay-ms" => auth_delay = num(v).unwrap_or(auth_delay),
            "--wifi-hook" => wifi_hook = Some(PathBuf::from(v)),
            "--wifi-confirm-secs" => wifi_confirm = num(v).filter(|n| *n > 0).unwrap_or(wifi_confirm),
            "--setup-wifi-public" => setup_wifi_public = Some(PathBuf::from(v)),
            "--web-cert-dir" => web_cert_dir = Some(PathBuf::from(v)),
            a => match devkey_arg(a, Some(v), &mut device_key) {
                Some(Ok(())) => {}
                _ => return usage(),
            },
        }
    }
    let (Some(state_dir), Some(run_dir), Some(engine_bin)) = (state_dir, run_dir, engine) else { return usage() };
    // 引导解析的 DoH 服务器只能是按公网 IPv4 访问的 https 地址（D76）
    for u in &bootstrap_doh {
        let ok = privd::parse::boot::doh_target(u).is_some_and(|(ip, _, _)| {
            privd::check::classify(&std::net::IpAddr::V4(ip)) == privd::check::AddrClass::Public
        });
        if !ok {
            eprintln!("--bootstrap-doh：{u} 不是 https://<公网 IPv4>/<路径>");
            return ExitCode::from(64);
        }
    }
    if default_echo_url.as_deref().is_some_and(|u| privd::singbox::parse_http_url(u).is_none()) {
        eprintln!("--default-echo-url 只支持 http://（在隧道里）");
        return ExitCode::from(64);
    }
    if release_url.as_deref().is_some_and(|u| !u.starts_with("https://")) {
        eprintln!("--release-url 只支持 https://（经隧道访问）");
        return ExitCode::from(64);
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("privd daemon 需要 root");
        return ExitCode::from(77);
    }
    let cfg = Config {
        state_dir,
        device_key,
        kdf,
        run_dir,
        socket,
        engine_bin,
        engine_uid: uid,
        engine_gid: gid.unwrap_or(uid),
        engine_pidfile: pidfile,
        xray_bin,
        xray_uid,
        restart_backoff: Duration::from_millis(backoff),
        audit_interval: Duration::from_millis(audit),
        line_check: Duration::from_secs(line_check),
        line_recheck: Duration::from_secs(line_recheck),
        tun_mtu: mtu,
        engine_log_level,
        privparse_bin,
        privparse_uid,
        parse_extra_ca,
        net_hook,
        platform_uplinks,
        port_devs,
        switch_ports,
        wifi_uplink_dev,
        wlup_hook,
        port_check: Duration::from_millis(port_check),
        port_recheck: Duration::from_secs(port_recheck),
        privboot_uid,
        privportal_uid,
        portal_window: Duration::from_secs(portal_window),
        bootstrap_doh,
        upstream_dns_dir,
        default_echo_url,
        web_uid,
        session_idle: Duration::from_secs(session_idle),
        session_max_age: Duration::from_secs(session_max),
        max_sessions: max_sessions.clamp(1, 1024) as usize,
        auth_delay: Duration::from_millis(auth_delay),
        wifi_hook,
        wifi_confirm: Duration::from_secs(wifi_confirm),
        setup_wifi_public,
        web_cert_dir,
        engine_dir,
        engine_counter,
        release_url,
        firmware_info,
        firmware_highest,
        sysupgrade,
        firmware_boot_dir,
        firmware_slots,
        cmdline,
        reboot,
        slot_hold,
        time_file,
        mtime_dir,
        ip_country,
        time_interval: Duration::from_secs(time_sync),
        time_retry: Duration::from_secs(time_retry),
        sub_timing,
        update_timing,
        measure,
    };
    if sub_timing != daemon::subupdate::Timing::default() {
        eprintln!("privd: 订阅定时更新的时间不是设备上的默认值（测试用）：{sub_timing:?}");
    }
    if update_timing != daemon::subupdate::Timing::default() {
        eprintln!("privd: 每天检查更新的时间不是设备上的默认值（测试用）：{update_timing:?}");
    }
    if measure != daemon::measure::Timing::default() {
        eprintln!("privd: 节点出口实测的时间不是设备上的默认值（测试用）：{measure:?}");
    }
    if engine_log_level != privd::singbox::ENGINE_LOG_LEVEL {
        eprintln!(
            "privd: 警告：诊断模式，引擎日志的级别是 {engine_log_level}（设备上是 {}）：引擎的日志里会有客户端访问的目的地和\
             查询的名字（只在内存里，锁定和紧急清除时删掉）",
            privd::singbox::ENGINE_LOG_LEVEL
        );
    }
    if privd::release::test_key_built_in() {
        eprintln!("privd: 警告：编进了引擎和固件发布的测试公钥（谁都能用它们签名），只能用于模拟环境和虚拟机测试");
    }
    let d = match Daemon::new(cfg) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("privd: {e}");
            return ExitCode::FAILURE;
        }
    };
    match d.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("privd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn ctl_main(args: &[String]) -> ExitCode {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
    if args.first() == Some(&"--socket") && args.len() >= 2 {
        socket = PathBuf::from(args[1]);
        args.drain(..2);
    }
    let session = std::env::var("PRIVD_SESSION").ok().filter(|s| !s.is_empty());
    let req = match args.as_slice() {
        ["status"] => Request::Status,
        ["model"] => Request::Model,
        ["view"] => Request::View,
        ["node-rename", id, name] => Request::NodeRename { id: id.to_string(), name: name.to_string() },
        ["node-delete", id] => Request::NodeDelete { id: id.to_string() },
        ["group-rename", id, name] => Request::GroupRename { id: id.to_string(), name: name.to_string() },
        ["group-delete", id] => Request::GroupDelete { id: id.to_string() },
        ["group-select", id] => Request::GroupSelect { id: id.to_string(), node: None },
        // SSID 是参数，密码从标准输入读（不放在命令行上）
        // 国家代码、射频不在命令行上（W1、W2：界面上改），不给就是不变
        ["wifi-set", ssid] => Request::WifiSet {
            ssid: Some(ssid.to_string()),
            password: Some(password_line()),
            compat: Some(false),
            country: None,
            radios: None,
        },
        ["wifi-set", "--compat", ssid] => Request::WifiSet {
            ssid: Some(ssid.to_string()),
            password: Some(password_line()),
            compat: Some(true),
            country: None,
            radios: None,
        },
        // WiFi 上联（§6.8）：网络名称是参数，密码从标准输入读；--open 是开放网络（不读密码），--hidden 是隐藏网络
        ["wlup-scan"] => Request::WlupScan,
        ["wlup-connect", rest @ ..] if !rest.is_empty() => {
            let (flags, ssid) = rest.split_at(rest.len() - 1);
            if !flags.iter().all(|f| matches!(*f, "--open" | "--hidden")) {
                return usage();
            }
            let key = (!flags.contains(&"--open")).then(password_line);
            Request::WlupConnect { ssid: ssid[0].to_string(), key, hidden: flags.contains(&"--hidden") }
        }
        ["wlup-forget", ssid] => Request::WlupForget { ssid: ssid.to_string() },
        // 网页登录窗口（D114）：给这个地址的设备打开（管理界面里是浏览器所在的设备），关掉
        ["portal-open", peer] => match peer.parse() {
            Ok(p) => Request::PortalOpen { peer: Some(p) },
            Err(_) => return usage(),
        },
        ["portal-done"] => Request::PortalDone,
        ["new-exit"] => Request::NewExit,
        ["uplink-mac-renew"] => Request::UplinkMacRenew,
        // 设备页（D131）：本机的命令行没有"这台设备"
        ["devices"] => Request::Devices { peer: None },
        ["device-set", mac, rest @ ..] => {
            let (mut name, mut blocked, mut i) = (None, false, 0);
            while i < rest.len() {
                match (rest[i], rest.get(i + 1)) {
                    ("--blocked", _) => blocked = true,
                    ("--name", Some(n)) => {
                        name = Some(n.to_string());
                        i += 1;
                    }
                    _ => return usage(),
                }
                i += 1;
            }
            Request::DeviceSet { mac: mac.to_string(), name, blocked, peer: None }
        }
        // 给设备指定线路（D148）；不写线路就改回跟随当前线路
        ["device-line", mac, rest @ ..] if rest.len() <= 1 => {
            Request::DeviceLine { mac: mac.to_string(), chain: rest.first().map(|c| c.to_string()) }
        }
        ["group-select", id, node] => Request::GroupSelect { id: id.to_string(), node: Some(node.to_string()) },
        ["chain-delete", id] => Request::ChainDelete { id: id.to_string() },
        ["chain-put", "--id", id, name, hops @ ..] => Request::ChainPut {
            id: Some(id.to_string()),
            name: name.to_string(),
            hops: hops.iter().map(|h| h.to_string()).collect(),
        },
        ["chain-put", name, hops @ ..] => {
            Request::ChainPut { id: None, name: name.to_string(), hops: hops.iter().map(|h| h.to_string()).collect() }
        }
        ["switch-line", c] => Request::SwitchLine { chain: c.to_string() },
        ["engine-check"] => Request::EngineCheck,
        ["time-sync"] => Request::TimeSync,
        // 测试钩子（D88）：在沙箱里跑一个探针，只有测试构建有
        #[cfg(feature = "test-hooks")]
        ["sandbox-probe", name] => Request::SandboxProbe { name: name.to_string() },
        // Tailscale 节点（D86）：表单的内容（JSON）从标准输入读，预授权密钥不放在命令行上
        ["tailscale-add", rest @ ..] if rest.iter().all(|a| *a == "--apply") => {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut text);
            match serde_json::from_str(&text) {
                Ok(node) => Request::TailscaleAdd { node, apply: !rest.is_empty() },
                Err(e) => {
                    eprintln!("tailscale-add：标准输入不是节点的 JSON：{e}");
                    return ExitCode::from(64);
                }
            }
        }
        // OpenConnect 节点（D121）：表单的内容（JSON）从标准输入读，账号不放在命令行上
        ["openconnect-add", rest @ ..] if rest.iter().all(|a| *a == "--apply" || *a == "--bootstrap") => {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut text);
            match serde_json::from_str(&text) {
                Ok(node) => Request::OpenconnectAdd {
                    node,
                    apply: rest.contains(&"--apply"),
                    bootstrap: rest.contains(&"--bootstrap"),
                },
                Err(e) => {
                    eprintln!("openconnect-add：标准输入不是节点的 JSON：{e}");
                    return ExitCode::from(64);
                }
            }
        }
        // 国家代码、射频（W1、W2）：{"country": …, "radios": […]} 从标准输入读，名称和密码不变
        ["wifi-radio"] => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Radio {
                #[serde(default)]
                country: Option<String>,
                #[serde(default)]
                radios: Option<Vec<privd::daemon::wifi::RadioSetting>>,
            }
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut text);
            match serde_json::from_str::<Radio>(&text) {
                Ok(r) => {
                    Request::WifiSet { ssid: None, password: None, compat: None, country: r.country, radios: r.radios }
                }
                Err(e) => {
                    eprintln!("wifi-radio：标准输入不是 {{\"country\": …, \"radios\": […]}}：{e}");
                    return ExitCode::from(64);
                }
            }
        }
        ["wifi-join"] => Request::WifiJoin,
        // 分流规则（D99）：整张表（JSON 数组）从标准输入读
        ["split-set"] => {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut text);
            match serde_json::from_str(&text) {
                Ok(rules) => Request::SplitSet { rules },
                Err(e) => {
                    eprintln!("split-set：标准输入不是规则的 JSON 数组：{e}");
                    return ExitCode::from(64);
                }
            }
        }
        ["set-echo"] => Request::SetEcho { url: None },
        ["set-echo", url] => Request::SetEcho { url: Some(url.to_string()) },
        ["set-time", ms] => match ms.parse() {
            Ok(unix_ms) => Request::SetTime { unix_ms },
            Err(_) => return usage(),
        },
        ["engine-install", v, n] => match n.parse() {
            Ok(counter) => Request::EngineInstall { version: v.to_string(), counter },
            Err(_) => return usage(),
        },
        ["firmware-check"] => Request::FirmwareCheck,
        ["firmware-install", v, n] => match n.parse() {
            Ok(counter) => Request::FirmwareInstall { version: v.to_string(), counter },
            Err(_) => return usage(),
        },
        ["firmware-ack"] => Request::FirmwareAck,
        ["set-language", lang] => Request::SetLanguage { lang: lang.to_string() },
        ["apply", file] => {
            let text = match std::fs::read_to_string(file) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("读不到 {file}：{e}");
                    return ExitCode::from(66);
                }
            };
            match privd::load(&text) {
                Ok(m) => Request::Apply { model: Box::new(m) },
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(65);
                }
            }
        }
        ["lockdown", on @ ("on" | "off")] => Request::Lockdown { on: *on == "on" },
        ["engine", action @ ("start" | "stop" | "restart")] => Request::Engine { action: action.to_string() },
        ["recover"] => Request::Recover,
        ["init", m @ ("passphrase" | "device")] => Request::Init { method: method(m), password: password_line() },
        ["unlock"] => Request::Unlock { password: password_line() },
        ["login"] => Request::Login { password: password_line() },
        ["logout"] => Request::Logout,
        ["lock"] => Request::Lock,
        ["rekey", m @ ("passphrase" | "device")] => {
            let password = password_line();
            Request::Rekey { password, new_password: password_line(), method: method(m) }
        }
        // 胁迫口令（D134）：管理员口令、胁迫口令各一行
        ["duress-set"] => {
            let password = password_line();
            Request::DuressSet { password, duress: password_line() }
        }
        ["duress-clear"] => Request::DuressClear { password: password_line() },
        // 带着会话时不要口令；没有会话时和以前一样从标准输入读
        ["wipe"] => Request::Wipe { password: session.is_none().then(password_line) },
        ["import", rest @ ..] => {
            let (mut apply, mut chain, mut name, mut input, mut bootstrap) = (false, true, None, None, false);
            let (mut use_line, mut account) = (false, None);
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                match *a {
                    // OpenVPN 的账号（D121）：用户名、口令各一行，从标准输入读（这时导入的内容放在参数里）
                    "--account" => {
                        account = Some(privd::daemon::Account { username: password_line(), password: password_line() })
                    }
                    "--apply" => apply = true,
                    "--bootstrap" => bootstrap = true,
                    "--use" => use_line = true,
                    "--no-chain" => chain = false,
                    "--name" => name = it.next().map(|s| s.to_string()),
                    "-" => input = None,
                    other => input = Some(other.to_string()),
                }
            }
            let input = input.unwrap_or_else(|| {
                let mut s = String::new();
                let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut s);
                s
            });
            Request::Import { input, name, chain, apply, bootstrap, use_line, account }
        }
        ["set-uplink", rest @ ..] => {
            use privd::model::UplinkAddr;
            let (dev, rest) = match rest {
                ["--dev", d, more @ ..] => (Some(d.to_string()), more),
                _ => (None, rest),
            };
            let addr = match rest {
                ["dhcp"] => UplinkAddr::Dhcp,
                ["static", address, gateway] => {
                    UplinkAddr::Static { address: address.to_string(), gateway: gateway.to_string() }
                }
                // 宽带账号能直接对应到人：和口令一样从标准输入读，不放在命令行参数里
                ["pppoe"] => UplinkAddr::Pppoe { username: password_line(), password: password_line() },
                _ => return usage(),
            };
            Request::SetUplink { dev, addr }
        }
        ["update-subscription", id, rest @ ..] => {
            Request::UpdateSubscription { id: id.to_string(), apply: rest.contains(&"--apply") }
        }
        ["subscription-set", id, on @ ("on" | "off")] => {
            Request::SubscriptionSet { id: id.to_string(), auto_update: *on == "on" }
        }
        ["subscription-check"] => Request::SubscriptionCheck { id: None },
        ["set-auto-update", on @ ("on" | "off")] => Request::SetAutoUpdate { security: *on == "on" },
        ["update-check"] => Request::UpdateCheck,
        ["subscription-check", id] => Request::SubscriptionCheck { id: Some(id.to_string()) },
        ["audit", p @ ("pause" | "resume")] => Request::Audit { paused: *p == "pause" },
        ["wait", state, rest @ ..] => {
            let secs = rest.first().and_then(|s| s.parse().ok()).unwrap_or(30u64);
            return match daemon::wait_state(&socket, state, Duration::from_secs(secs)) {
                Ok(st) => {
                    println!("{}", serde_json::to_string_pretty(&st).unwrap());
                    ExitCode::SUCCESS
                }
                Err(st) => {
                    eprintln!("等待 {state} 超时，当前：{st}");
                    ExitCode::FAILURE
                }
            };
        }
        _ => return usage(),
    };
    // 首次配置的导入最长要：引导解析 60 秒，再加一次配置事务。订阅检查每个订阅最长要拉取的 60 秒加上一次配置事务
    // （核对 40 秒、回退再 40 秒），还可能先等别的检查做完
    let timeout = if matches!(req, Request::SubscriptionCheck { .. }) { 1800 } else { 180 };
    match daemon::ctl_session(&socket, &req, session.as_deref(), Duration::from_secs(timeout)) {
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            if resp["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(69)
        }
    }
}

fn method(m: &str) -> Method {
    if m == "device" {
        Method::Device
    } else {
        Method::Passphrase
    }
}

/// 从标准输入读一行口令（去掉行尾换行）。
fn password_line() -> String {
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.trim_end_matches(['\r', '\n']).to_string()
}
