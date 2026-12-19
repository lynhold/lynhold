//! 发布工具 `privd-release` 生成的引擎清单（DESIGN.md §14.1、D153）：几个平台共用一个发布地址，一份清单写全部架构。

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use privd::release;

fn manifest(dir: &Path, rest: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_privd-release"))
        .current_dir(dir)
        .args(["manifest", "--version", "1.14.13-mask", "--counter", "7", "--min-privd", "0.1.0"])
        .args(rest)
        .output()
        .unwrap()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("release-tool-{name}-{}", std::process::id()));
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::write(d.join("mask-tunnel-x86_64"), b"amd").unwrap();
    std::fs::write(d.join("mask-tunnel-aarch64"), b"arm64").unwrap();
    std::fs::write(d.join("sub/mask-tunnel-x86_64"), b"other").unwrap();
    d
}

#[test]
fn one_manifest_lists_every_architecture() {
    let d = dir("both");
    let out = manifest(
        &d,
        &["--security", "--artifact", "x86_64=mask-tunnel-x86_64", "--artifact", "aarch64=mask-tunnel-aarch64"],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // 设备用的就是这个检查
    let m = release::parse_manifest(&out.stdout).unwrap();
    assert_eq!((m.version.as_str(), m.counter, m.security), ("1.14.13-mask", 7, true));
    let files: Vec<_> = m.artifacts.iter().map(|(a, f)| (a.as_str(), f.file.as_str(), f.size)).collect();
    assert_eq!(files, [("aarch64", "mask-tunnel-aarch64", 5), ("x86_64", "mask-tunnel-x86_64", 3)]);
    assert_ne!(m.artifacts["aarch64"].sha256, m.artifacts["x86_64"].sha256);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn one_architecture_keeps_the_old_form() {
    let d = dir("one");
    let out = manifest(&d, &["--arch", "aarch64", "--file", "engine-arm", "mask-tunnel-aarch64"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let m = release::parse_manifest(&out.stdout).unwrap();
    assert_eq!(m.artifacts.keys().collect::<Vec<_>>(), ["aarch64"]);
    assert_eq!((m.artifacts["aarch64"].file.as_str(), m.artifacts["aarch64"].size), ("engine-arm", 5));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn ambiguous_lists_are_refused() {
    let d = dir("bad");
    let x86 = ["--artifact", "x86_64=mask-tunnel-x86_64"];
    for extra in [
        // 同一个架构写两次
        &["--artifact", "x86_64=mask-tunnel-aarch64"][..],
        // 两个架构的文件名一样：发布目录里后一个会盖掉前一个
        &["--artifact", "aarch64=sub/mask-tunnel-x86_64"],
        &["--artifact", "aarch64=missing"],
        &["--artifact", "aarch64"],
        // 两种写法混用
        &["--arch", "aarch64", "--file", "engine-arm", "mask-tunnel-aarch64"],
    ] {
        let out = manifest(&d, &[&x86[..], extra].concat());
        assert!(!out.status.success() && out.stdout.is_empty(), "{extra:?}");
    }
    std::fs::remove_dir_all(d).unwrap();
}
