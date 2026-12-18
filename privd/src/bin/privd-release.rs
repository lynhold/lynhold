//! 发布引擎和固件用的工具（DESIGN.md §14.1、D84；§14.2、D96），在构建机或离线的签名机上用，不进固件：
//!
//!   privd-release keygen <私钥.pk8>                     生成 Ed25519 密钥对，私钥写进文件（0600），公钥打印出来
//!   privd-release pubkey <私钥.pk8>                     打印私钥对应的公钥（核对私钥的备份）
//!   privd-release manifest [--kind engine] --version V --counter N --min-privd X [--arch A] [--security]
//!                          [--expires-at UNIX] --file 文件名 <引擎文件>
//!                                                        打印引擎清单（大小、SHA-256 按引擎文件算）。不给 --arch 时
//!                                                        取本机架构，只在 Linux 上；别的系统上必须给
//!   privd-release manifest --kind firmware --version V --counter N --platform P [--security] [--expires-at UNIX]
//!                          --image kernel=<内核> --image rootfs=<根文件系统>（§14.5：第 2 版的固件清单）
//!                                                        打印固件清单（文件名取镜像的文件名，大小、SHA-256 按镜像算）
//!   privd-release sign [--kind engine|firmware] --key <私钥.pk8> <清单>
//!                                                        打印签名（十六进制，一行）。先按这一种清单的格式检查清单
//!   privd-release verify [--kind engine|firmware] --key-hex <公钥> <清单> <签名>
//!                                                        验一遍
//!
//! 引擎和固件的签名上下文不同（release.rs 的 SIG_CONTEXT、FIRMWARE_SIG_CONTEXT），用的也是两对不同的密钥：
//! 引擎的公钥放进 privd/release-keys/release-<名字>.pub，固件的放进 privd/release-keys/firmware-<名字>.pub，再编 privd；
//! 私钥只在签名机上。不给 `--kind` 时是引擎（和以前一样）。

use privd::release;
use std::io::Write;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "用法：privd-release keygen <私钥.pk8>\n\
         \x20      privd-release pubkey <私钥.pk8>\n\
         \x20      privd-release manifest [--kind engine] --version V --counter N --min-privd X [--arch A] [--security] [--expires-at UNIX] --file 文件名 <引擎文件>\n\
         \x20      privd-release manifest --kind firmware --version V --counter N --platform P [--security] [--expires-at UNIX] --image kernel=<内核> --image rootfs=<根文件系统>\n\
         \x20      privd-release sign [--kind engine|firmware] --key <私钥.pk8> <清单>\n\
         \x20      privd-release verify [--kind engine|firmware] --key-hex <公钥> <清单> <签名>"
    );
    ExitCode::from(64)
}

fn fail(e: impl std::fmt::Display) -> ExitCode {
    eprintln!("{e}");
    ExitCode::from(1)
}

/// 文件的大小和 SHA-256（小写十六进制），按流读
fn digest(path: &str) -> Result<(u64, String), String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{path}：{e}"))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 65536];
    let mut size = 0u64;
    loop {
        match std::io::Read::read(&mut f, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                ctx.update(&buf[..n]);
                size += n as u64;
            }
            Err(e) => return Err(format!("{path}：{e}")),
        }
    }
    Ok((size, release::hex(ctx.finish().as_ref())))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Engine,
    Firmware,
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // --kind 可以写在子命令后面的任何位置；拿出来以后其余参数和以前一样
    let kind = match args.iter().position(|a| a == "--kind") {
        Some(i) if i + 1 < args.len() => {
            let k = match args[i + 1].as_str() {
                "engine" => Kind::Engine,
                "firmware" => Kind::Firmware,
                _ => return usage(),
            };
            args.drain(i..i + 2);
            k
        }
        Some(_) => return usage(),
        None => Kind::Engine,
    };
    let security = match args.iter().position(|a| a == "--security") {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    };
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let last = args.last().cloned().unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 2 => {
            let (pk8, public) = match release::keygen() {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode_0600()
                .open(&args[1])
                .and_then(|mut f| f.write_all(&pk8));
            if let Err(e) = f {
                return fail(format!("{}：{e}", args[1]));
            }
            println!("{public}");
            ExitCode::SUCCESS
        }
        Some("pubkey") if args.len() == 2 => match std::fs::read(&args[1]).map_err(|e| format!("{}：{e}", args[1])) {
            Ok(pk8) => match release::public_key(&pk8) {
                Ok(public) => {
                    println!("{public}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("{}：不是能用的私钥（{e}）", args[1])),
            },
            Err(e) => fail(e),
        },
        Some("manifest") => {
            let (Some(version), Some(counter)) = (flag("--version"), flag("--counter")) else { return usage() };
            let Ok(counter) = counter.parse::<u64>() else { return usage() };
            let expires_at = match flag("--expires-at") {
                Some(s) => match s.parse::<u64>() {
                    Ok(v) if v > 0 => Some(v),
                    _ => return usage(),
                },
                None => None,
            };
            let mut m = match kind {
                Kind::Engine => {
                    let (Some(min), Some(file)) = (flag("--min-privd"), flag("--file")) else { return usage() };
                    // 不给 --arch 时取本机架构，只在 Linux 上：别的系统（比如签名用的 Mac）的架构不一定是设备的
                    let arch = match flag("--arch") {
                        Some(a) => a,
                        None if cfg!(target_os = "linux") => std::env::consts::ARCH.to_string(),
                        None => return fail("不在 Linux 上时要用 --arch 写明引擎的架构（x86_64 或 aarch64）"),
                    };
                    let (size, sha) = match digest(&last) {
                        Ok(v) => v,
                        Err(e) => return fail(e),
                    };
                    serde_json::json!({
                        "format": release::FORMAT, "engine": release::ENGINE, "version": version, "counter": counter,
                        "min_privd": min, "artifacts": { arch: { "file": file, "sha256": sha, "size": size } }
                    })
                }
                Kind::Firmware => {
                    let Some(platform) = flag("--platform") else { return usage() };
                    let mut artifacts = serde_json::Map::new();
                    let images: Vec<&String> = args.windows(2).filter(|w| w[0] == "--image").map(|w| &w[1]).collect();
                    if images.is_empty() {
                        return usage();
                    }
                    for spec in images {
                        let Some((variant, path)) = spec.split_once('=') else { return usage() };
                        let file = std::path::Path::new(path).file_name().map(|f| f.to_string_lossy().into_owned());
                        let Some(file) = file else { return usage() };
                        let (size, sha) = match digest(path) {
                            Ok(v) => v,
                            Err(e) => return fail(e),
                        };
                        artifacts
                            .insert(variant.into(), serde_json::json!({ "file": file, "sha256": sha, "size": size }));
                    }
                    serde_json::json!({
                        "format": release::FIRMWARE_FORMAT, "kind": release::FIRMWARE_KIND, "version": version,
                        "counter": counter, "platform": platform, "security": security, "artifacts": artifacts
                    })
                }
            };
            if let Some(exp) = expires_at {
                m["expires_at"] = serde_json::json!(exp);
            }
            if kind == Kind::Engine && security {
                m["security"] = serde_json::json!(true);
            }
            let text = serde_json::to_string_pretty(&m).unwrap();
            // 打印之前按设备的规则检查一遍格式（版本号、平台、大小上限……），不合格的清单不发出去
            let checked = match kind {
                Kind::Engine => release::parse_manifest(text.as_bytes()).map(|_| ()),
                Kind::Firmware => release::parse_firmware_manifest(text.as_bytes()).map(|_| ()),
            };
            if let Err(e) = checked {
                return fail(format!("清单不合格式：{e}"));
            }
            println!("{text}");
            ExitCode::SUCCESS
        }
        Some("sign") => {
            let Some(key) = flag("--key") else { return usage() };
            let (pk8, m) = match (std::fs::read(&key), std::fs::read(&last)) {
                (Ok(k), Ok(m)) => (k, m),
                _ => return fail("读不到私钥或清单"),
            };
            // 只签这一种清单：固件清单不会被当成引擎清单签，反过来也一样
            let signed = match kind {
                Kind::Engine => release::parse_manifest(&m).map_err(String::from).and_then(|_| release::sign(&m, &pk8)),
                Kind::Firmware => release::parse_firmware_manifest(&m)
                    .map_err(String::from)
                    .and_then(|_| release::sign_firmware(&m, &pk8)),
            };
            match signed {
                Ok(s) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("没有签名：{e}")),
            }
        }
        Some("verify") if args.len() == 5 => {
            let Some(key) = flag("--key-hex").and_then(|k| release::parse_key(&k)) else { return usage() };
            let (m, s) = match (std::fs::read(&args[3]), std::fs::read(&args[4])) {
                (Ok(m), Ok(s)) => (m, s),
                _ => return fail("读不到清单或签名"),
            };
            let r = match kind {
                Kind::Engine => release::verify_manifest(&m, &s, &[key]).map(|m| (m.version, m.counter)),
                Kind::Firmware => release::verify_firmware_manifest(&m, &s, &[key]).map(|m| (m.version, m.counter)),
            };
            match r {
                Ok((version, counter)) => {
                    println!("签名正确：{version} 序号 {counter}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => usage(),
    }
}

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}

impl Mode0600 for std::fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o600)
    }
}
