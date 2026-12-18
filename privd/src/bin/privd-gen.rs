//! 命令行工具：从数据模型生成配置。模拟环境和测试用它代替还没写好的 privd 守护进程。
//!
//!   privd-gen check   <model.json>
//!   privd-gen singbox <model.json> [--secret S] [--no-ipv6] [--mtu N]
//!   privd-gen guard   <model.json> [--also <另一份 model.json>]
//!
//!   privd-gen ipdb    <文本> <输出文件>
//!
//! `--also`：输出两份模型白名单的并集，用于切换线路的过渡阶段（§8.3）。
//! `ipdb`：把"区间起点 国家代码"的文本转成设备上的 IP 库（D127，privd/src/ipdb.rs）。

use privd::{check, guard, singbox};
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "用法：privd-gen check|singbox|guard <model.json> [--secret S] [--no-ipv6] [--mtu N] [--also <model.json>]\n\
         \x20     privd-gen ipdb <文本> <输出文件>"
    );
    ExitCode::from(64)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(cmd), Some(path)) = (args.first(), args.get(1)) else { return usage() };
    if cmd == "ipdb" {
        return ipdb(path, args.get(2));
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("读不到 {path}：{e}");
            return ExitCode::from(66);
        }
    };
    let model = match privd::load(&text) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(65);
        }
    };
    let mut opt = singbox::Options::default();
    let mut also: Option<privd::Model> = None;
    let mut it = args[2..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--secret" => opt.clash_secret = it.next().cloned().unwrap_or_default(),
            "--ctl-password" => opt.ctl_password = it.next().cloned().unwrap_or_default(),
            "--no-ipv6" => opt.ipv6 = false,
            "--mtu" => opt.tun_mtu = it.next().and_then(|v| v.parse().ok()).unwrap_or(1400),
            "--also" => {
                let Some(p) = it.next() else { return usage() };
                match std::fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|t| privd::load(&t)) {
                    Ok(m) if !check::has_errors(&check::check(&m)) => also = Some(m),
                    Ok(_) => {
                        eprintln!("{p} 有错误");
                        return ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(65);
                    }
                }
            }
            _ => return usage(),
        }
    }
    let issues = check::check(&model);
    match cmd.as_str() {
        "check" => {
            println!("{}", serde_json::to_string_pretty(&issues).unwrap());
            if check::has_errors(&issues) {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        "singbox" => match singbox::generate(&model, &opt) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                ExitCode::SUCCESS
            }
            Err(issues) => {
                eprintln!("{}", serde_json::to_string_pretty(&issues).unwrap());
                ExitCode::from(1)
            }
        },
        "guard" => {
            if check::has_errors(&issues) {
                eprintln!("{}", serde_json::to_string_pretty(&issues).unwrap());
                return ExitCode::from(1);
            }
            let mut sets = guard::desired(&model, opt.family, opt.kernel);
            if let Some(o) = &also {
                sets = sets.union(&guard::desired(o, opt.family, opt.kernel));
            }
            print!("{}", guard::to_nft(&sets));
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

fn ipdb(input: &str, output: Option<&String>) -> ExitCode {
    let Some(output) = output else { return usage() };
    let text = match std::fs::read_to_string(input) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("读不到 {input}：{e}");
            return ExitCode::from(66);
        }
    };
    let bytes = match privd::ipdb::build(&text) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(65);
        }
    };
    if let Err(e) = std::fs::write(output, &bytes) {
        eprintln!("写不了 {output}：{e}");
        return ExitCode::from(73);
    }
    match privd::ipdb::IpCountry::open(std::path::Path::new(output)) {
        Ok(d) => {
            let (n4, n6) = d.counts();
            eprintln!("IP 库：IPv4 {n4} 条，IPv6 {n6} 条，{} 字节", bytes.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("生成的文件打不开：{e}");
            ExitCode::from(70)
        }
    }
}
