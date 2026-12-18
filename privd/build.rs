//! 构建时定下来、编进 privd 的东西：
//! - 引擎发布公钥（DESIGN.md §14.1、D84）：release-keys/release-*.pub，每个文件一把 Ed25519 公钥
//!   （64 个十六进制字符）。可以有几把（换密钥时新旧并存）；一把都没有时 privd 拒绝任何引擎升级（release_key_missing）。
//!   测试用的公钥 release-keys/test-ed25519.pub 不在这里：它只在 `test-release-key` 特性打开时由 release.rs 直接编进去。
//! - 固件发布公钥（§14.2、D96）：release-keys/firmware-*.pub，格式一样，和引擎的公钥分开（固件能换掉 privd 和 guard，
//!   一把泄露不连累另一把）。一把都没有时 privd 拒绝任何固件升级（firmware_key_missing）。同一把公钥不能既是引擎的
//!   又是固件的（构建失败）。固件的测试公钥 release-keys/test-firmware-ed25519.pub 同样只在 `test-release-key` 时编进去
//! - 构建时间（§6.6、D85）：时钟的下限。有 SOURCE_DATE_EPOCH 就用它（可复现的构建，固件用提交的时间），
//!   没有就用这个构建脚本运行的时间
//! - 对时用的主机（§6.6、D85）：环境变量 TIME_HOSTS（逗号分隔，至少 4 个），不给就是默认的 4 个
use std::fmt::Write as _;
use std::path::Path;

/// 默认的对时主机：大网站，HTTPS 的 Date 头可靠，经隧道访问
const DEFAULT_TIME_HOSTS: &str = "www.cloudflare.com,www.google.com,www.apple.com,www.microsoft.com";

fn main() {
    time_info();
    let dir = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("release-keys");
    println!("cargo:rerun-if-changed={}", dir.display());
    let engine = read_keys(&dir, "release-");
    let firmware = read_keys(&dir, "firmware-");
    for k in &firmware {
        assert!(
            !engine.contains(k),
            "同一把公钥既是引擎的（release-*.pub）又是固件的（firmware-*.pub）：两种发布要用不同的密钥"
        );
    }
    let list = |keys: &[String]| keys.iter().map(|hex| format!("[{}]", bytes(hex))).collect::<Vec<_>>().join(", ");
    let mut out = String::new();
    writeln!(out, "/// 正式的引擎发布公钥（构建时从 privd/release-keys/release-*.pub 读进来）").unwrap();
    writeln!(out, "pub const RELEASE_KEYS: &[[u8; 32]] = &[{}];", list(&engine)).unwrap();
    writeln!(out, "/// 正式的固件发布公钥（构建时从 privd/release-keys/firmware-*.pub 读进来，D96）").unwrap();
    writeln!(out, "pub const FIRMWARE_KEYS: &[[u8; 32]] = &[{}];", list(&firmware)).unwrap();
    std::fs::write(Path::new(&std::env::var("OUT_DIR").unwrap()).join("release_keys.rs"), out).unwrap();
}

/// 目录里 `<前缀>*.pub` 的公钥（小写十六进制，按文件名排序）
fn read_keys(dir: &Path, prefix: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return keys };
    let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    names.sort();
    for p in names {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.starts_with(prefix) && name.ends_with(".pub")) {
            continue;
        }
        println!("cargo:rerun-if-changed={}", p.display());
        let hex = std::fs::read_to_string(&p).unwrap();
        let hex = hex.trim();
        assert!(hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit()), "{name}：不是 64 个十六进制字符");
        keys.push(hex.to_ascii_lowercase());
    }
    keys
}

fn bytes(hex: &str) -> String {
    (0..32).map(|i| format!("0x{}", &hex[2 * i..2 * i + 2])).collect::<Vec<_>>().join(", ")
}

fn time_info() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=TIME_HOSTS");
    let build_time: i64 = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(v) if !v.trim().is_empty() => v.trim().parse().expect("SOURCE_DATE_EPOCH 不是整数"),
        _ => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64,
    };
    let hosts = std::env::var("TIME_HOSTS").unwrap_or_else(|_| DEFAULT_TIME_HOSTS.into());
    let hosts: Vec<&str> = hosts.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
    assert!(hosts.len() >= 4, "TIME_HOSTS 至少要 4 个主机（每次对时随机挑 3 个）");
    for h in &hosts {
        let ok = h.len() <= 253
            && h.contains('.')
            && h.parse::<std::net::IpAddr>().is_err()
            && h.split('.')
                .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
        assert!(ok, "TIME_HOSTS：{h} 不是主机名");
    }
    let mut out = String::new();
    writeln!(out, "/// 构建时间（Unix 秒）：时钟的下限（D85）").unwrap();
    writeln!(out, "pub const BUILD_TIME: i64 = {build_time};").unwrap();
    writeln!(out, "/// 对时用的主机（构建时定，D85）").unwrap();
    let list: Vec<String> = hosts.iter().map(|h| format!("{h:?}")).collect();
    writeln!(out, "pub const TIME_HOSTS: &[&str] = &[{}];", list.join(", ")).unwrap();
    std::fs::write(Path::new(&std::env::var("OUT_DIR").unwrap()).join("time_info.rs"), out).unwrap();
}
