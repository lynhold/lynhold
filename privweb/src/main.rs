//! privweb [--listen <网关地址>]... [--socket <privd 的 socket>] [--cert-dir <目录>] [--uid N] [--gid N]
//!         [--licenses <文件>]
//!
//! 以 root 启动：建证书目录（属于 privweb，0700），在每个网关地址上绑好 443 和 80，然后永久放弃特权
//! （privs.rs），之后才读证书、许可声明（`--licenses`，D94：GET /licenses.txt 原样给出）、接连接。

use privweb::{cert, privs, server};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

fn usage() -> ExitCode {
    eprintln!(
        "用法：privweb --listen <网关 IPv4>... [--socket /run/privd.sock] [--cert-dir /etc/privweb] \\\n\
         \x20              [--uid 1007] [--gid 1007] [--licenses /usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt]\n\
         \x20 需要 root 启动，绑好端口以后变成 --uid/--gid"
    );
    ExitCode::from(64)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut listen: Vec<Ipv4Addr> = Vec::new();
    let mut socket = PathBuf::from("/run/privd.sock");
    let mut cert_dir = PathBuf::from("/etc/privweb");
    let (mut uid, mut gid) = (1007u32, 1007u32);
    let mut licenses_file: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let Some(v) = it.next() else { return usage() };
        match a.as_str() {
            "--listen" => match v.parse() {
                Ok(ip) => listen.push(ip),
                Err(_) => return usage(),
            },
            "--socket" => socket = PathBuf::from(v),
            "--cert-dir" => cert_dir = PathBuf::from(v),
            "--uid" => uid = v.parse().unwrap_or(0),
            "--gid" => gid = v.parse().unwrap_or(0),
            "--licenses" => licenses_file = Some(PathBuf::from(v)),
            _ => return usage(),
        }
    }
    if listen.is_empty() || uid == 0 || gid == 0 {
        return usage();
    }
    listen.sort();
    listen.dedup();
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("privweb 要以 root 启动（绑 443、80），之后自己放弃特权");
        return ExitCode::from(77);
    }
    // 证书目录：只有 privweb 能进
    if let Err(e) = std::fs::create_dir_all(&cert_dir)
        .and_then(|_| std::os::unix::fs::chown(&cert_dir, Some(uid), Some(gid)))
        .and_then(|_| std::fs::set_permissions(&cert_dir, std::fs::Permissions::from_mode(0o700)))
    {
        eprintln!("privweb: 证书目录 {}：{e}", cert_dir.display());
        return ExitCode::FAILURE;
    }
    let mut listeners = Vec::new();
    for ip in &listen {
        for (port, tls) in [(443u16, true), (80, false)] {
            match server::listen(*ip, port) {
                Ok(l) => listeners.push((l, tls)),
                Err(e) => {
                    eprintln!("privweb: 监听 {ip}:{port}：{e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    // 读网络上的任何东西之前：永久放弃特权
    if let Err(e) = privs::drop_to(uid, gid) {
        eprintln!("privweb: 放弃特权失败：{e}");
        return ExitCode::FAILURE;
    }
    let certs = match cert::Certs::new(cert_dir, listen.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("privweb: 证书：{e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("privweb: 证书指纹 {}", certs.fingerprint());
    // 许可声明（D94）：以 privweb 的身份读（镜像里是只读的 0644 文件）；读不到时照常运行，/licenses.txt 是 404
    let licenses = licenses_file.and_then(|f| match server::load_licenses(&f) {
        Ok(b) => Some(b),
        Err(e) => {
            eprintln!("privweb: 读不到许可声明 {}：{e}", f.display());
            None
        }
    });
    let ctx = Arc::new(server::Ctx::new(listen, socket, certs, licenses));
    // 紧急清除删掉证书以后（包括胁迫口令触发的、privweb 不知道的那种），2 秒内换上新的
    let watcher = ctx.clone();
    let _ = std::thread::Builder::new().name("cert-watch".into()).spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        watcher.certs.check();
    });
    let mut handles = Vec::new();
    for (l, tls) in listeners {
        let ctx = ctx.clone();
        handles.push(std::thread::spawn(move || server::accept_loop(ctx, l, tls)));
    }
    for h in handles {
        let _ = h.join();
    }
    ExitCode::FAILURE
}
