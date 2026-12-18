//! privparse：拉取和解析所有外来数据（DESIGN.md D53、§11.1）。
//!
//! 由 privd 为每次导入临时启动：以 privparse 用户（uid 1005）运行，没有 capabilities，
//! 内存、CPU 时间、文件数都有上限；网络被 guard 限死，只能连本机的控制面 SOCKS 入站。
//! 从标准输入读一个请求（JSON），往标准输出写一个结果（JSON），然后退出。
//! 崩溃或被攻破，最坏只是这一次导入失败：拿不到 root，改不了防火墙，读不到加密配置。
//!
//! `privparse --boot`：首次配置的引导解析里联网的那一步（D76，privd/src/parse/boot.rs）。
//! privd 以另一个用户（privboot，uid 1006）启动它，guard 只让这个用户在引导解析期间、
//! 经上联口连这一步要用的几个地址；平时那个 uid 1005 的 privparse 永远碰不到上联口。
//!
//! `privparse --release`：引擎、固件升级时经隧道拉一个发布文件（清单、签名、引擎文件或固件镜像，
//! privd/src/parse/release.rs），和拉订阅一样以 uid 1005 运行。输出是一行 JSON 加上原始字节；验签、核对哈希都由 privd 做。
//! 文件最大 128 MiB（固件镜像约 35 MB）；开始传输以后出错时，出错的细节写在标准错误的一行里（privd 记进日志）。
//!
//! `privparse --portal`：网页登录的检测里联网的那一步（D114，privd/src/parse/portal.rs）：经上游 DNS 解析检测地址、
//! 发一个明文 HTTP 请求，只报三种结果之一。privd 以 privportal（uid 1008）启动它，guard 只让这个用户在检测的几秒里、
//! 经上联口连这一步要用的地址。
//!
//! `privparse --time`：对时（D85，privd/src/parse/time.rs）：经隧道问几个大网站的 Date 头，
//! 同样以 uid 1005 运行。只报每个主机的偏差，采不采用、调不调时钟由 privd 定。
//!
//! `privparse --trace`：经隧道取出口 IP（D127，privd/src/parse/trace.rs）：取 Cloudflare 的 trace，
//! 同样以 uid 1005 运行，只交回地址。
//!
//! 沙箱（D88，privd/src/sandbox/）：privd 派生它之前已经建好（只读的最小根目录、换好的用户、第一层 seccomp）。
//! 这里启动后的第一件事是装 SIGSYS 的处理函数（白名单之外的系统调用报出调用号后退出），第二件是给自己加第二层
//! 过滤（禁止 exec 和可执行的内存映射），之后才读标准输入。
//!
//! 测试构建（特性 `test-hooks`）多一个 `privparse --sandbox-probe <名字>`：在沙箱里试一个被禁止的操作
//! （privd/src/sandbox/probe.rs）。固件里没有。

use privd::parse::boot::{run_boot, BootRequest, BootResult};
use privd::parse::portal::{run_portal, PortalRequest, PortalResult};
use privd::parse::release::{stream_release, ReleaseHeader, ReleaseRequest};
use privd::parse::time::{run_time, TimeRequest, TimeResult};
use privd::parse::trace::{trace, TraceRequest, TraceResult};
use privd::parse::{run_import, ImportRequest, ImportResult};
use std::io::{Read, Write};

/// 请求最大字节数（输入上限加一点余量）
const MAX_REQUEST: u64 = (privd::parse::MAX_INPUT as u64) + 65536;

fn read_request() -> Result<String, &'static str> {
    let mut buf = String::new();
    match std::io::stdin().take(MAX_REQUEST + 1).read_to_string(&mut buf) {
        Ok(n) if n as u64 > MAX_REQUEST => Err("input_too_large"),
        Ok(_) => Ok(buf),
        Err(_) => Err("bad_request"),
    }
}

fn main() {
    privd::sandbox::inside::start();
    let mode = std::env::args().nth(1);
    #[cfg(feature = "test-hooks")]
    if mode.as_deref() == Some("--sandbox-probe") {
        let mut args = std::env::args();
        let self_path = args.next().unwrap_or_default();
        let mut line = privd::sandbox::probe::run(&args.nth(1).unwrap_or_default(), &self_path);
        line.push('\n');
        let _ = std::io::stdout().write_all(line.as_bytes());
        return;
    }
    if mode.as_deref() == Some("--release") {
        let mut stdout = std::io::stdout().lock();
        let code = match read_request() {
            Ok(buf) => match serde_json::from_str::<ReleaseRequest>(&buf) {
                Ok(req) => stream_release(&req, &mut stdout, &mut std::io::stderr()),
                Err(_) => {
                    let _ = stdout.write_all(&release_error("bad_request"));
                    0
                }
            },
            Err(e) => {
                let _ = stdout.write_all(&release_error(e));
                0
            }
        };
        let _ = stdout.flush();
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    let boot = mode.as_deref() == Some("--boot");
    let mut out = if mode.as_deref() == Some("--time") {
        let result = match read_request() {
            Ok(buf) => match serde_json::from_str::<TimeRequest>(&buf) {
                Ok(req) => run_time(&req),
                Err(_) => TimeResult { error: Some("bad_request".into()), ..Default::default() },
            },
            Err(e) => TimeResult { error: Some(e.into()), ..Default::default() },
        };
        serde_json::to_vec(&result).unwrap()
    } else if mode.as_deref() == Some("--trace") {
        let result = match read_request() {
            Ok(buf) => match serde_json::from_str::<TraceRequest>(&buf) {
                Ok(req) => trace(&req),
                Err(_) => TraceResult { error: Some("bad_request".into()), ..Default::default() },
            },
            Err(e) => TraceResult { error: Some(e.into()), ..Default::default() },
        };
        serde_json::to_vec(&result).unwrap()
    } else if mode.as_deref() == Some("--portal") {
        let result = match read_request() {
            Ok(buf) => match serde_json::from_str::<PortalRequest>(&buf) {
                Ok(req) => run_portal(&req),
                Err(_) => PortalResult { error: Some("bad_request".into()), ..Default::default() },
            },
            Err(e) => PortalResult { error: Some(e.into()), ..Default::default() },
        };
        serde_json::to_vec(&result).unwrap()
    } else if boot {
        let result = match read_request() {
            Ok(buf) => match serde_json::from_str::<BootRequest>(&buf) {
                Ok(req) => run_boot(&req),
                Err(_) => BootResult { error: Some("bad_request".into()), ..Default::default() },
            },
            Err(e) => BootResult { error: Some(e.into()), ..Default::default() },
        };
        serde_json::to_vec(&result).unwrap()
    } else {
        let result = match read_request() {
            Ok(buf) => match serde_json::from_str::<ImportRequest>(&buf) {
                Ok(req) => run_import(&req),
                Err(_) => ImportResult::error("bad_request"),
            },
            Err(e) => ImportResult::error(e),
        };
        serde_json::to_vec(&result).unwrap()
    };
    out.push(b'\n');
    let _ = std::io::stdout().write_all(&out);
}

fn release_error(code: &str) -> Vec<u8> {
    let mut v = serde_json::to_vec(&ReleaseHeader { error: Some(code.into()), ..Default::default() }).unwrap();
    v.push(b'\n');
    v
}
