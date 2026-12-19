//! 发布包的清单和签名：引擎（DESIGN.md §14.1、D84）和固件（§14.2、D96）。
//!
//! 一次引擎发布 = 一份清单（JSON）+ 对清单的独立签名 + 各架构的引擎文件：
//! - 清单写着引擎、版本、单调递增的发布序号、需要的最低 privd 版本，以及每个架构的文件名、大小、SHA-256
//! - 签名是 Ed25519，签的是 `SIG_CONTEXT` 加清单的原始字节（不是解析以后的结构，免得两边序列化不一致）
//! - 公钥编进固件（`trusted_keys`）：正式的公钥来自 privd/release-keys/release-*.pub（构建时读，可以几把并存，没有就是空的）；
//!   测试用的密钥对只在 `test-release-key` 特性打开时才编进来（模拟环境和虚拟机测试用），正式构建打开它会失败
//!   （firmware/build.sh 用 `privd build-info` 检查）
//!
//! 固件发布（D96）是同一套做法，区别：
//! - 签名上下文是 `FIRMWARE_SIG_CONTEXT`（和引擎的分开：一把密钥签的东西不会被当成另一种发布）
//! - 公钥单独一组：privd/release-keys/firmware-*.pub（`trusted_firmware_keys`；固件能换掉 privd 和 guard，比引擎的
//!   权力大，一把泄露不连累另一把）；测试用的另一对只在 `test-release-key` 特性打开时编进来
//! - 清单是 `FirmwareManifest`：`kind`（firmware）、`platform`（x86-64-generic）、自己的发布序号、`security`，
//!   格式是第 2 版（`FIRMWARE_FORMAT`，§14.5）：文件是内核（`kernel`）和根文件系统（`rootfs`），两种启动方式共用，
//!   写进不在用的那个根分区。第 1 版（整盘的镜像，按启动方式分）不认
//!
//! 这里只做纯计算（验签、解析、校验、比较序号、算哈希），不碰网络和文件；下载、安装、切换在 daemon/engines.rs、
//! daemon/upgrade.rs，固件的在 daemon/firmware.rs。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 签名前缀：这把密钥签的东西只在这里当引擎发布清单用
pub const SIG_CONTEXT: &[u8] = b"mask-engine-release-v1\n";
/// 固件发布清单的签名前缀（D96）：和引擎的不同，引擎清单的签名验不过固件清单，反过来也一样
pub const FIRMWARE_SIG_CONTEXT: &[u8] = b"mask-firmware-release-v1\n";
/// 清单最大字节数
pub const MAX_MANIFEST: usize = 16 * 1024;
/// 签名文件最大字节数（128 个十六进制字符加换行）
pub const MAX_SIGNATURE: usize = 256;
/// 引擎文件最大字节数（现在的 mask-tunnel 约 60 MB；带 cronet 的会更大）
pub const MAX_BINARY: u64 = 128 * 1024 * 1024;
/// 现在支持的清单格式
pub const FORMAT: u32 = 1;
/// 引擎名：本项目改过的 sing-box 叫 mask-tunnel（D95），清单、发布目录里的文件名、引擎自己报的名字都用它
pub const ENGINE: &str = "mask-tunnel";
/// 固件清单的 `kind`
pub const FIRMWARE_KIND: &str = "firmware";
/// 固件清单的格式（§14.5，D135）：第 2 版是内核加根文件系统。和引擎清单的 `FORMAT` 分开
pub const FIRMWARE_FORMAT: u32 = 2;
/// 固件清单里的两个文件
pub const ARTIFACT_KERNEL: &str = "kernel";
pub const ARTIFACT_ROOTFS: &str = "rootfs";
/// 没有备用分区的平台（Flint 2，D153）唯一的文件：OpenWrt 的 sysupgrade 镜像，用户手动刷写
pub const ARTIFACT_SYSUPGRADE: &str = "sysupgrade";
/// 内核最大字节数（现在的 x86 内核约 6 MB）
pub const MAX_FIRMWARE_KERNEL: u64 = 32 * 1024 * 1024;
/// 根文件系统（squashfs，按 4 KiB 取整）最大字节数：现在约 40 MB；根分区 512 MB，可写分区至少要 256 MB
pub const MAX_FIRMWARE_ROOTFS: u64 = 128 * 1024 * 1024;
/// 根文件系统的长度是它的整数倍
pub const ROOTFS_ALIGN: u64 = 4096;

include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// 测试用的公钥（私钥在 sim/conf/release/test-ed25519.pk8，只给模拟环境和虚拟机测试签发布包）
#[cfg(any(test, feature = "test-release-key"))]
const TEST_KEY_HEX: &str = include_str!("../release-keys/test-ed25519.pub");
/// 固件发布测试用的公钥（私钥在 sim/conf/release/test-firmware-ed25519.pk8），和引擎的那一对不是同一把
#[cfg(any(test, feature = "test-release-key"))]
const TEST_FIRMWARE_KEY_HEX: &str = include_str!("../release-keys/test-firmware-ed25519.pub");

/// 编进来的引擎发布公钥：正式的，加上（只在测试构建里）测试用的。固件的公钥不在这里（`trusted_firmware_keys`）
pub fn trusted_keys() -> Vec<[u8; 32]> {
    #[allow(unused_mut)]
    let mut keys: Vec<[u8; 32]> = RELEASE_KEYS.to_vec();
    #[cfg(feature = "test-release-key")]
    keys.push(parse_key(TEST_KEY_HEX).expect("测试公钥格式错误"));
    keys
}

/// 编进来的固件发布公钥（D96）：正式的（privd/release-keys/firmware-*.pub），加上（只在测试构建里）固件的测试公钥。
/// 一把都没有时拒绝任何固件升级（firmware_key_missing）
pub fn trusted_firmware_keys() -> Vec<[u8; 32]> {
    #[allow(unused_mut)]
    let mut keys: Vec<[u8; 32]> = FIRMWARE_KEYS.to_vec();
    #[cfg(feature = "test-release-key")]
    keys.push(parse_key(TEST_FIRMWARE_KEY_HEX).expect("固件测试公钥格式错误"));
    keys
}

/// 有没有编进测试用的公钥（引擎和固件的测试公钥同进同出；状态、日志、build-info 里说）
pub const fn test_key_built_in() -> bool {
    cfg!(feature = "test-release-key")
}

/// 64 个十六进制字符的公钥
pub fn parse_key(s: &str) -> Option<[u8; 32]> {
    let b = unhex(s.trim())?;
    b.try_into().ok()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// 文件名（和清单在同一个目录下）
    pub file: String,
    /// 小写十六进制的 SHA-256
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub engine: String,
    /// 引擎自己报的版本（`mask-tunnel version` 第一行最后那个词），例如 1.14.4-mask
    pub version: String,
    /// 发布序号：每次发布加一，设备只接受比装过的最高序号不低的（D84）
    pub counter: u64,
    /// 需要的最低 privd 版本（a.b.c）
    pub min_privd: String,
    /// 可选的有效期截止时间（Unix 秒，防冻结攻击，§17）：设备已对时且当前时间晚于它时拒绝
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// 是不是安全更新（D97，以后自动安装用）：可选，旧的清单没有这一项，按 false
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security: bool,
    /// 架构（x86_64、aarch64）→ 文件
    pub artifacts: BTreeMap<String, Artifact>,
}

/// 固件发布清单（D96，§14.2）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareManifest {
    pub format: u32,
    /// 总是 `FIRMWARE_KIND`
    pub kind: String,
    /// `<OpenWrt 版本>-mask.<n>`，例如 25.12.6-mask.2
    pub version: String,
    /// 固件自己的发布序号：每次发布加一，和引擎的序号分开；设备只接受比装过的最高序号大的
    pub counter: u64,
    /// 镜像对应的平台（x86-64-generic）：和设备自己的不一样就拒绝
    pub platform: String,
    /// 是不是安全更新（D97）：界面醒目标出；固件更新不自动安装
    pub security: bool,
    /// 可选的有效期截止时间（Unix 秒，和引擎清单一样）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// `ARTIFACT_KERNEL`、`ARTIFACT_ROOTFS` → 文件（正好这两个）；没有备用分区的平台（D153）正好是 `ARTIFACT_SYSUPGRADE`
    /// 一个，用户自己下载、手动刷写，设备只提示
    pub artifacts: BTreeMap<String, Artifact>,
}

impl Manifest {
    /// 这台设备的架构的文件
    pub fn artifact(&self) -> Option<&Artifact> {
        self.artifacts.get(std::env::consts::ARCH)
    }
}

/// 版本字符串只能是这些字符、最长 64（会出现在路径、状态和界面上）
pub fn version_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 64 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b".+-_".contains(&c))
}

/// 固件版本：`<OpenWrt 版本>-mask.<n>`（OpenWrt 版本里只有数字、点和 -rc 一类的后缀）
pub fn firmware_version_ok(v: &str) -> bool {
    version_ok(v)
        && v.rsplit_once("-mask.").is_some_and(|(base, n)| {
            !base.is_empty()
                && base.bytes().all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
                && n.parse::<u64>().is_ok()
        })
}

/// 平台名：小写字母、数字和 -，最长 64（x86-64-generic）
pub fn platform_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && p.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_".contains(&c))
}

fn file_ok(f: &str) -> bool {
    !f.is_empty()
        && f.len() <= 128
        && !f.starts_with('.')
        && f.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// a.b.c → 可比较的三元组
pub fn semver(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.').map(|p| p.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(r)
}

/// 本 privd 的版本
pub fn privd_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// 清单的大小和签名：`context` 加清单的原始字节，任何一把 `keys` 签的都算。错误是给界面的码
fn check_signature(context: &[u8], manifest: &[u8], signature: &[u8], keys: &[[u8; 32]]) -> Result<(), &'static str> {
    if manifest.len() > MAX_MANIFEST || signature.len() > MAX_SIGNATURE {
        return Err("release_manifest_invalid");
    }
    let sig = std::str::from_utf8(signature).ok().and_then(|s| unhex(s.trim())).ok_or("release_signature_invalid")?;
    if sig.len() != 64 {
        return Err("release_signature_invalid");
    }
    let msg = [context, manifest].concat();
    let ok = keys
        .iter()
        .any(|k| ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, k).verify(&msg, &sig).is_ok());
    if ok {
        Ok(())
    } else {
        Err("release_signature_invalid")
    }
}

fn artifact_ok(a: &Artifact, max: u64) -> bool {
    file_ok(&a.file) && a.sha256.len() == 64 && unhex(&a.sha256).is_some() && a.size > 0 && a.size <= max
}

/// 引擎清单的格式（不验签、不看本机的架构和 privd 版本）：发布工具签名之前也用它
pub fn parse_manifest(manifest: &[u8]) -> Result<Manifest, &'static str> {
    if manifest.len() > MAX_MANIFEST {
        return Err("release_manifest_invalid");
    }
    let m: Manifest = serde_json::from_slice(manifest).map_err(|_| "release_manifest_invalid")?;
    if m.format != FORMAT || m.engine != ENGINE || !version_ok(&m.version) || m.counter == 0 || m.expires_at == Some(0)
    {
        return Err("release_manifest_invalid");
    }
    semver(&m.min_privd).ok_or("release_manifest_invalid")?;
    if m.artifacts.is_empty() || !m.artifacts.values().all(|a| artifact_ok(a, MAX_BINARY)) {
        return Err("release_manifest_invalid");
    }
    Ok(m)
}

/// 验签并解析引擎清单。错误是给界面的码
pub fn verify_manifest(manifest: &[u8], signature: &[u8], keys: &[[u8; 32]]) -> Result<Manifest, &'static str> {
    check_signature(SIG_CONTEXT, manifest, signature, keys)?;
    // 下面这些只在签名对了以后才看：签名对的清单格式不对，是发布流程出错，照样拒绝
    let m = parse_manifest(manifest)?;
    if m.artifact().is_none() {
        return Err("release_no_artifact");
    }
    let need = semver(&m.min_privd).ok_or("release_manifest_invalid")?;
    if semver(privd_version()).is_none_or(|have| have < need) {
        return Err("release_needs_newer_privd");
    }
    Ok(m)
}

/// 固件清单的格式（不验签、不看本机的平台）：发布工具签名之前也用它
pub fn parse_firmware_manifest(manifest: &[u8]) -> Result<FirmwareManifest, &'static str> {
    if manifest.len() > MAX_MANIFEST {
        return Err("release_manifest_invalid");
    }
    let m: FirmwareManifest = serde_json::from_slice(manifest).map_err(|_| "release_manifest_invalid")?;
    if m.format != FIRMWARE_FORMAT
        || m.kind != FIRMWARE_KIND
        || !firmware_version_ok(&m.version)
        || m.counter == 0
        || !platform_ok(&m.platform)
        || m.expires_at == Some(0)
    {
        return Err("release_manifest_invalid");
    }
    if m.manual() {
        let ok = m.artifacts.len() == 1 && artifact_ok(&m.artifacts[ARTIFACT_SYSUPGRADE], MAX_FIRMWARE_ROOTFS);
        return if ok { Ok(m) } else { Err("release_manifest_invalid") };
    }
    let ok = m.artifacts.len() == 2
        && m.artifacts.get(ARTIFACT_KERNEL).is_some_and(|a| artifact_ok(a, MAX_FIRMWARE_KERNEL))
        && m.artifacts
            .get(ARTIFACT_ROOTFS)
            .is_some_and(|a| artifact_ok(a, MAX_FIRMWARE_ROOTFS) && a.size.is_multiple_of(ROOTFS_ALIGN))
        && m.artifacts[ARTIFACT_KERNEL].file != m.artifacts[ARTIFACT_ROOTFS].file;
    if !ok {
        return Err("release_manifest_invalid");
    }
    Ok(m)
}

/// 验签并解析固件清单（D96）：只认固件的公钥、固件的签名上下文。平台、序号、有效期另外查（`check_firmware`）
pub fn verify_firmware_manifest(
    manifest: &[u8],
    signature: &[u8],
    keys: &[[u8; 32]],
) -> Result<FirmwareManifest, &'static str> {
    check_signature(FIRMWARE_SIG_CONTEXT, manifest, signature, keys)?;
    parse_firmware_manifest(manifest)
}

impl FirmwareManifest {
    /// 是不是只能手动刷写的（没有备用分区的平台，D153）：这时没有内核和根文件系统两个文件
    pub fn manual(&self) -> bool {
        self.artifacts.contains_key(ARTIFACT_SYSUPGRADE)
    }

    /// 内核（`manual` 为假时 `parse_firmware_manifest` 查过一定有）
    pub fn kernel(&self) -> &Artifact {
        &self.artifacts[ARTIFACT_KERNEL]
    }

    /// 根文件系统（同上）
    pub fn rootfs(&self) -> &Artifact {
        &self.artifacts[ARTIFACT_ROOTFS]
    }

    /// 要下载的字节数
    pub fn download_size(&self) -> u64 {
        self.artifacts.values().map(|a| a.size).sum()
    }
}

/// 固件的平台和序号（D96）：平台要和本机的一样；序号要比装过的最高序号大（防降级）。等于最高序号的就是装着的这一个
/// （或者同一个发布的重放），不提示
pub fn check_firmware(m: &FirmwareManifest, platform: &str, highest: u64) -> Result<(), &'static str> {
    if m.platform != platform {
        Err("firmware_platform_mismatch")
    } else if m.counter < highest {
        Err("release_older")
    } else if m.counter == highest {
        Err("release_not_newer")
    } else {
        Ok(())
    }
}

/// 序号的规则（D84）：比装过的最高序号低的一律拒绝（防降级）；不比现在用着的新就不用装。
/// 等于最高序号、但现在用着的更旧（例如固件升级以后换回了固件自带的引擎）时可以再装一次
pub fn check_counter(m: &Manifest, current: u64, highest: u64) -> Result<(), &'static str> {
    if m.counter < highest {
        Err("release_older")
    } else if m.counter <= current {
        Err("release_not_newer")
    } else {
        Ok(())
    }
}

/// 有效期检查（防冻结攻击，§17）：清单声明了 `expires_at` 且设备有可信时间，当前时间晚于截止时间时拒绝。
/// 已经装在设备上的版本在开机加载时不查有效期（只防服务器一直重放过期清单）
pub fn check_expiry(m: &Manifest, now_secs: Option<u64>) -> Result<(), &'static str> {
    expiry_ok(m.expires_at, now_secs)
}

/// 同上，固件清单（规则一样）
pub fn check_firmware_expiry(m: &FirmwareManifest, now_secs: Option<u64>) -> Result<(), &'static str> {
    expiry_ok(m.expires_at, now_secs)
}

fn expiry_ok(expires_at: Option<u64>, now_secs: Option<u64>) -> Result<(), &'static str> {
    if let (Some(exp), Some(now)) = (expires_at, now_secs) {
        if now > exp {
            return Err("release_expired");
        }
    }
    Ok(())
}

/// 下载到的引擎文件和清单里写的一样（大小、SHA-256）
pub fn check_binary(data: &[u8], a: &Artifact) -> Result<(), &'static str> {
    if data.len() as u64 != a.size {
        return Err("release_hash_mismatch");
    }
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    if hex(d.as_ref()) != a.sha256.to_ascii_lowercase() {
        return Err("release_hash_mismatch");
    }
    Ok(())
}

/// 按流检查磁盘上的引擎文件（大小、SHA-256），不把整个文件读进内存
pub fn check_binary_file(path: &std::path::Path, a: &Artifact) -> Result<(), &'static str> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|_| "release_hash_mismatch")?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|_| "release_hash_mismatch")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > a.size {
            return Err("release_hash_mismatch");
        }
        ctx.update(&buf[..n]);
    }
    if total != a.size {
        return Err("release_hash_mismatch");
    }
    if hex(ctx.finish().as_ref()) != a.sha256.to_ascii_lowercase() {
        return Err("release_hash_mismatch");
    }
    Ok(())
}

/// 签名引擎清单（发布工具 `privd-release sign` 用；设备上不签名）。pkcs8 是 Ed25519 私钥的 PKCS#8 编码
pub fn sign(manifest: &[u8], pkcs8: &[u8]) -> Result<String, String> {
    sign_with(SIG_CONTEXT, manifest, pkcs8)
}

/// 签名固件清单（`privd-release sign --kind firmware`）：固件的签名上下文
pub fn sign_firmware(manifest: &[u8], pkcs8: &[u8]) -> Result<String, String> {
    sign_with(FIRMWARE_SIG_CONTEXT, manifest, pkcs8)
}

fn sign_with(context: &[u8], manifest: &[u8], pkcs8: &[u8]) -> Result<String, String> {
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8).map_err(|e| e.to_string())?;
    let msg = [context, manifest].concat();
    Ok(hex(kp.sign(&msg).as_ref()))
}

/// 新的密钥对：(PKCS#8 私钥, 十六进制公钥)
pub fn keygen() -> Result<(Vec<u8>, String), String> {
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let pk8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|e| e.to_string())?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pk8.as_ref()).map_err(|e| e.to_string())?;
    Ok((pk8.as_ref().to_vec(), hex(kp.public_key().as_ref())))
}

/// 私钥对应的公钥（十六进制），和签名一样按私钥算（`privd-release pubkey`：核对私钥的备份能用）
pub fn public_key(pkcs8: &[u8]) -> Result<String, String> {
    use ring::signature::KeyPair;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8).map_err(|e| e.to_string())?;
    Ok(hex(kp.public_key().as_ref()))
}

/// 引擎报的版本：`mask-tunnel version` 第一行 "mask-tunnel version 1.14.4-mask"。只认 mask-tunnel 这个名字（D95）：
/// 自称 sing-box 的（上游的发布版、没打改名补丁的）不算本项目编的引擎
pub fn engine_version_line(out: &str) -> Option<String> {
    let first = out.lines().next()?.trim();
    let v = first.strip_prefix("mask-tunnel version ")?.trim();
    version_ok(v).then(|| v.to_string())
}

/// 升级装的引擎必须带着的编译标签（§14.1）：配置生成器用到的功能，加上 `ts_omit_peerapiserver`（D86，
/// Tailscale 的 peerapi 服务端不编进去）。编译标签本身只在 sim/build-singbox.sh 的 `TAGS=` 里定义，这里是它的
/// 一个子集，测试（下面的 `required_tags_are_in_the_build_script`）核对两边对得上；链接用的两个
/// （`badlinkname`、`tfogo_checklinkname0`）不在这里：少了它们根本编不出来。多出来的标签不管。
/// firmware/build.sh 经 `privd build-info` 拿这份列表，核对固件自带的引擎
pub const REQUIRED_TAGS: &[&str] = &[
    "with_quic",
    "with_utls",
    "with_wireguard",
    "with_gvisor",
    "with_clash_api",
    "with_tailscale",
    "with_openvpn",
    "with_openconnect",
    "ts_omit_peerapiserver",
];

/// `mask-tunnel version` 输出里 `Tags:` 那一行的编译标签（逗号分开）；没有这一行时 None。
/// 引擎自己报的，所以只防发布流程出错（编译时漏了标签），防不了签过名的恶意引擎（§14.1）
pub fn engine_tags(out: &str) -> Option<Vec<&str>> {
    let line = out.lines().find_map(|l| l.strip_prefix("Tags:"))?;
    Some(line.split(',').map(str::trim).filter(|t| !t.is_empty()).collect())
}

/// `REQUIRED_TAGS` 里引擎没报的（整词比较，不按子串）；没有 `Tags:` 一行时全部算缺
pub fn missing_tags(out: &str) -> Vec<&'static str> {
    let have = engine_tags(out).unwrap_or_default();
    REQUIRED_TAGS.iter().copied().filter(|t| !have.contains(t)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(counter: u64, min_privd: &str, sha: &str, size: u64) -> Vec<u8> {
        let m = serde_json::json!({
            "format": 1, "engine": "mask-tunnel", "version": "1.14.5-mask", "counter": counter, "min_privd": min_privd,
            "artifacts": { std::env::consts::ARCH: { "file": "mask-tunnel-1.14.5-mask", "sha256": sha, "size": size } }
        });
        serde_json::to_vec_pretty(&m).unwrap()
    }

    fn pair() -> (Vec<u8>, [u8; 32]) {
        let (pk8, pubhex) = keygen().unwrap();
        (pk8, parse_key(&pubhex).unwrap())
    }

    #[test]
    fn public_key_comes_back_from_the_private_key() {
        let (pk8, pubhex) = keygen().unwrap();
        assert_eq!(public_key(&pk8).unwrap(), pubhex);
        // 测试密钥也算得出，和目录里的公钥文件一样（引擎的那把是 PKCS#8 第 1 版，文件里不带公钥）
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for (pk8, public) in [
            ("../sim/conf/release/test-ed25519.pk8", "release-keys/test-ed25519.pub"),
            ("../sim/conf/release/test-firmware-ed25519.pk8", "release-keys/test-firmware-ed25519.pub"),
        ] {
            let got = public_key(&std::fs::read(dir.join(pk8)).unwrap()).unwrap();
            assert_eq!(got, std::fs::read_to_string(dir.join(public)).unwrap().trim());
        }
        let mut broken = pk8.clone();
        broken.truncate(10);
        assert!(public_key(&broken).is_err());
    }

    #[test]
    fn signed_manifest_verifies_and_anything_else_is_refused() {
        let (pk8, key) = pair();
        let (_, other) = pair();
        let body = b"engine bytes";
        let sha = hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
        let m = manifest(5, "0.1.0", &sha, body.len() as u64);
        let sig = sign(&m, &pk8).unwrap();
        let got = verify_manifest(&m, sig.as_bytes(), &[key]).unwrap();
        assert_eq!((got.counter, got.version.as_str()), (5, "1.14.5-mask"));
        assert_eq!(check_binary(body, got.artifact().unwrap()), Ok(()));
        assert_eq!(check_binary(b"engine bytez", got.artifact().unwrap()), Err("release_hash_mismatch"));
        assert_eq!(check_binary(b"engine", got.artifact().unwrap()), Err("release_hash_mismatch"));
        // 别的密钥、改过一个字节的清单、坏的签名、没有密钥
        assert_eq!(verify_manifest(&m, sig.as_bytes(), &[other]), Err("release_signature_invalid"));
        let mut changed = m.clone();
        let i = changed.iter().position(|&c| c == b'5').unwrap();
        changed[i] = b'9';
        assert_eq!(verify_manifest(&changed, sig.as_bytes(), &[key]), Err("release_signature_invalid"));
        assert_eq!(verify_manifest(&m, b"00", &[key]), Err("release_signature_invalid"));
        assert_eq!(verify_manifest(&m, sig.as_bytes(), &[]), Err("release_signature_invalid"));
        // 签名不带前缀（别的用途签的同一段字节）不算
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pk8).unwrap();
        let bare = hex(kp.sign(&m).as_ref());
        assert_eq!(verify_manifest(&m, bare.as_bytes(), &[key]), Err("release_signature_invalid"));
    }

    #[test]
    fn signed_but_malformed_or_unusable_manifests_are_refused() {
        let (pk8, key) = pair();
        let sha = "a".repeat(64);
        let check = |m: Vec<u8>| verify_manifest(&m, sign(&m, &pk8).unwrap().as_bytes(), &[key]);
        assert_eq!(check(manifest(5, "9.0.0", &sha, 10)), Err("release_needs_newer_privd"));
        assert_eq!(check(manifest(0, "0.1.0", &sha, 10)), Err("release_manifest_invalid"));
        assert_eq!(check(manifest(5, "0.1", &sha, 10)), Err("release_manifest_invalid"));
        assert_eq!(check(manifest(5, "0.1.0", "xyz", 10)), Err("release_manifest_invalid"));
        assert_eq!(check(manifest(5, "0.1.0", &sha, MAX_BINARY + 1)), Err("release_manifest_invalid"));
        let mut v: serde_json::Value = serde_json::from_slice(&manifest(5, "0.1.0", &sha, 10)).unwrap();
        v["artifacts"] = serde_json::json!({ "riscv64": { "file": "x", "sha256": sha, "size": 1 } });
        assert_eq!(check(serde_json::to_vec(&v).unwrap()), Err("release_no_artifact"));
        v["artifacts"] =
            serde_json::json!({ std::env::consts::ARCH: { "file": "../../usr/bin/x", "sha256": sha, "size": 1 } });
        assert_eq!(check(serde_json::to_vec(&v).unwrap()), Err("release_manifest_invalid"));
        let mut v: serde_json::Value = serde_json::from_slice(&manifest(5, "0.1.0", &sha, 10)).unwrap();
        v["engine"] = "xray".into();
        assert_eq!(check(serde_json::to_vec(&v).unwrap()), Err("release_manifest_invalid"));
        // 改名以前的引擎名（D95）也不认
        v["engine"] = "sing-box".into();
        assert_eq!(check(serde_json::to_vec(&v).unwrap()), Err("release_manifest_invalid"));
        v["engine"] = ENGINE.into();
        v["extra"] = 1.into();
        assert_eq!(check(serde_json::to_vec(&v).unwrap()), Err("release_manifest_invalid"));
        assert_eq!(check(vec![b' '; MAX_MANIFEST + 1]), Err("release_manifest_invalid"));
    }

    #[test]
    fn counter_rules() {
        let m = |c| Manifest {
            format: 1,
            engine: ENGINE.into(),
            version: "1".into(),
            counter: c,
            min_privd: "0.1.0".into(),
            expires_at: None,
            security: false,
            artifacts: BTreeMap::new(),
        };
        // 当前用着 5，装过的最高是 7（固件升级以后换回了固件自带的 5）
        assert_eq!(check_counter(&m(6), 5, 7), Err("release_older"));
        assert_eq!(check_counter(&m(7), 5, 7), Ok(()));
        assert_eq!(check_counter(&m(8), 5, 7), Ok(()));
        assert_eq!(check_counter(&m(7), 7, 7), Err("release_not_newer"));
        assert_eq!(check_counter(&m(3), 7, 7), Err("release_older"));
    }

    #[test]
    fn expiry_and_streaming_file_hash() {
        let (pk8, key) = pair();
        let body = b"streaming binary check payload";
        let sha = hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
        // expires_at = 0 无效
        let mut v: serde_json::Value = serde_json::from_slice(&manifest(5, "0.1.0", &sha, body.len() as u64)).unwrap();
        v["expires_at"] = 0.into();
        let raw = serde_json::to_vec(&v).unwrap();
        assert_eq!(
            verify_manifest(&raw, sign(&raw, &pk8).unwrap().as_bytes(), &[key]),
            Err("release_manifest_invalid")
        );
        // 正常 expires_at
        v["expires_at"] = 1_800_000_000u64.into();
        let raw = serde_json::to_vec(&v).unwrap();
        let got = verify_manifest(&raw, sign(&raw, &pk8).unwrap().as_bytes(), &[key]).unwrap();
        assert_eq!(got.expires_at, Some(1_800_000_000));
        assert_eq!(check_expiry(&got, None), Ok(()));
        assert_eq!(check_expiry(&got, Some(1_800_000_000)), Ok(()));
        assert_eq!(check_expiry(&got, Some(1_800_000_001)), Err("release_expired"));
        // 流式文件哈希校验
        let p = std::env::temp_dir().join(format!("privd-release-hash-{}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        assert_eq!(check_binary_file(&p, got.artifact().unwrap()), Ok(()));
        std::fs::write(&p, b"tampered").unwrap();
        assert_eq!(check_binary_file(&p, got.artifact().unwrap()), Err("release_hash_mismatch"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn engine_security_flag_is_optional_and_round_trips() {
        // D97：引擎清单可以带 security；不带的（现有的清单）按 false
        let (pk8, key) = pair();
        let sha = "b".repeat(64);
        let m = manifest(5, "0.1.0", &sha, 10);
        let got = verify_manifest(&m, sign(&m, &pk8).unwrap().as_bytes(), &[key]).unwrap();
        assert!(!got.security);
        let text = String::from_utf8(serde_json::to_vec(&got).unwrap()).unwrap();
        assert!(!text.contains("security"), "{text}");
        let mut v: serde_json::Value = serde_json::from_slice(&m).unwrap();
        v["security"] = true.into();
        let raw = serde_json::to_vec(&v).unwrap();
        assert!(verify_manifest(&raw, sign(&raw, &pk8).unwrap().as_bytes(), &[key]).unwrap().security);
        v["security"] = "yes".into();
        let raw = serde_json::to_vec(&v).unwrap();
        assert_eq!(
            verify_manifest(&raw, sign(&raw, &pk8).unwrap().as_bytes(), &[key]),
            Err("release_manifest_invalid")
        );
    }

    /// 固件清单（第 2 版）：内核和根文件系统（`size` 是根文件系统的大小，内核 6 MB）
    fn firmware(counter: u64, platform: &str, size: u64) -> serde_json::Value {
        let sha = "c".repeat(64);
        serde_json::json!({
            "format": 2, "kind": "firmware", "version": format!("25.12.6-mask.{counter}"), "counter": counter,
            "platform": platform, "security": false,
            "artifacts": {
                "kernel": { "file": "openwrt-25.12.6-mask-x86-64-generic-kernel.bin", "sha256": sha, "size": 6_000_000 },
                "rootfs": { "file": "openwrt-25.12.6-mask-x86-64-generic-rootfs.squashfs", "sha256": sha, "size": size }
            }
        })
    }

    #[test]
    fn firmware_manifest_verifies_with_firmware_keys_and_context_only() {
        let (fw_pk8, fw_key) = pair();
        let (en_pk8, en_key) = pair();
        let raw = serde_json::to_vec_pretty(&firmware(7, "x86-64-generic", 40_345_600)).unwrap();
        let sig = sign_firmware(&raw, &fw_pk8).unwrap();
        let m = verify_firmware_manifest(&raw, sig.as_bytes(), &[fw_key]).unwrap();
        assert_eq!(
            (m.counter, m.version.as_str(), m.platform.as_str(), m.security),
            (7, "25.12.6-mask.7", "x86-64-generic", false)
        );
        assert_eq!((m.kernel().size, m.rootfs().size, m.download_size()), (6_000_000, 40_345_600, 46_345_600));
        // 签名上下文分开：用同一把密钥按引擎的上下文签的固件清单不算，反过来固件上下文签的引擎清单也不算
        let engine_ctx = sign(&raw, &fw_pk8).unwrap();
        assert_eq!(verify_firmware_manifest(&raw, engine_ctx.as_bytes(), &[fw_key]), Err("release_signature_invalid"));
        let em = manifest(5, "0.1.0", &"a".repeat(64), 10);
        let fw_ctx = sign_firmware(&em, &en_pk8).unwrap();
        assert_eq!(verify_manifest(&em, fw_ctx.as_bytes(), &[en_key]), Err("release_signature_invalid"));
        assert!(verify_manifest(&em, sign(&em, &en_pk8).unwrap().as_bytes(), &[en_key]).is_ok());
        // 密钥分开：引擎的密钥签的固件清单（固件的上下文）不认；固件的密钥签的引擎清单也不认
        let by_engine_key = sign_firmware(&raw, &en_pk8).unwrap();
        assert_eq!(
            verify_firmware_manifest(&raw, by_engine_key.as_bytes(), &[fw_key]),
            Err("release_signature_invalid")
        );
        let by_fw_key = sign(&em, &fw_pk8).unwrap();
        assert_eq!(verify_manifest(&em, by_fw_key.as_bytes(), &[en_key]), Err("release_signature_invalid"));
        // 引擎清单（结构不同）用固件的上下文、固件的密钥签：签名对，格式不对
        let em_fw = sign_firmware(&em, &fw_pk8).unwrap();
        assert_eq!(verify_firmware_manifest(&em, em_fw.as_bytes(), &[fw_key]), Err("release_manifest_invalid"));
        // 改过一个字节、没有密钥
        let mut changed = raw.clone();
        let i = changed.iter().position(|&c| c == b'7').unwrap();
        changed[i] = b'8';
        assert_eq!(verify_firmware_manifest(&changed, sig.as_bytes(), &[fw_key]), Err("release_signature_invalid"));
        assert_eq!(verify_firmware_manifest(&raw, sig.as_bytes(), &[]), Err("release_signature_invalid"));
    }

    #[test]
    fn test_keys_are_separate() {
        // 引擎和固件的测试公钥不是同一把（私钥在 sim/conf/release/，谁都能用）
        let engine = parse_key(TEST_KEY_HEX).unwrap();
        let firmware = parse_key(TEST_FIRMWARE_KEY_HEX).unwrap();
        assert_ne!(engine, firmware);
        // 正式的两组公钥由 build.rs 读进来，同一把不会同时在两组里
        assert!(FIRMWARE_KEYS.iter().all(|k| !RELEASE_KEYS.contains(k)));
        #[cfg(feature = "test-release-key")]
        {
            assert!(trusted_keys().contains(&engine) && !trusted_keys().contains(&firmware));
            assert!(trusted_firmware_keys().contains(&firmware) && !trusted_firmware_keys().contains(&engine));
        }
        #[cfg(not(feature = "test-release-key"))]
        assert!(!trusted_keys().contains(&engine) && !trusted_firmware_keys().contains(&firmware));
    }

    #[test]
    fn malformed_firmware_manifests_are_refused() {
        let (pk8, key) = pair();
        let check = |v: &serde_json::Value| {
            let raw = serde_json::to_vec(v).unwrap();
            verify_firmware_manifest(&raw, sign_firmware(&raw, &pk8).unwrap().as_bytes(), &[key])
        };
        assert!(check(&firmware(2, "x86-64-generic", 4096)).is_ok());
        let bad: Vec<(&str, serde_json::Value)> = vec![
            // 第 1 版（整盘的镜像）、引擎清单的格式号
            ("format", 1.into()),
            ("format", 3.into()),
            ("kind", "engine".into()),
            ("version", "1.14.4-mask".into()),
            ("version", "25.12.6-mask.x".into()),
            ("version", "../25.12.6-mask.1".into()),
            ("counter", 0.into()),
            ("platform", "X86_64".into()),
            ("platform", "".into()),
            ("security", serde_json::Value::Null),
            ("expires_at", 0.into()),
            ("extra", 1.into()),
        ];
        for (k, val) in bad {
            let mut v = firmware(2, "x86-64-generic", 4096);
            v[k] = val.clone();
            assert_eq!(check(&v), Err("release_manifest_invalid"), "{k}={val}");
        }
        // 少了 security（固件清单里必须写明）
        let mut v = firmware(2, "x86-64-generic", 4096);
        v.as_object_mut().unwrap().remove("security");
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        // 根文件系统：太大、不是 4 KiB 的整数倍
        assert!(check(&firmware(2, "x86-64-generic", MAX_FIRMWARE_ROOTFS)).is_ok());
        assert_eq!(check(&firmware(2, "x86-64-generic", MAX_FIRMWARE_ROOTFS + 4096)), Err("release_manifest_invalid"));
        assert_eq!(check(&firmware(2, "x86-64-generic", 4097)), Err("release_manifest_invalid"));
        // 内核太大
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"]["kernel"]["size"] = (MAX_FIRMWARE_KERNEL + 1).into();
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        // 名字带路径、哈希不对、两个文件同名、多一个、少一个、没有
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"]["kernel"]["file"] = "../../tmp/x".into();
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"]["rootfs"]["sha256"] = "zz".into();
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"]["rootfs"]["file"] = v["artifacts"]["kernel"]["file"].clone();
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"]["combined"] = v["artifacts"]["rootfs"].clone();
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"].as_object_mut().unwrap().remove("kernel");
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["artifacts"] = serde_json::json!({});
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        // 只能手动刷写的平台（D153）：正好一个 sysupgrade 镜像，不能和在线安装的文件混在一起，大小一样有上限
        let image =
            |size: u64| serde_json::json!({ "file": "x-sysupgrade.bin", "sha256": "c".repeat(64), "size": size });
        let mut v = firmware(2, "mediatek-filogic-glinet_gl-mt6000", 4096);
        v["artifacts"] = serde_json::json!({ "sysupgrade": image(40_000_001) });
        assert!(check(&v).is_ok_and(|m| m.manual()));
        v["artifacts"] = serde_json::json!({ "sysupgrade": image(MAX_FIRMWARE_ROOTFS + 1) });
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        let mut v = firmware(2, "x86-64-generic", 4096);
        assert!(check(&v).is_ok_and(|m| !m.manual()));
        v["artifacts"]["sysupgrade"] = image(10);
        assert_eq!(check(&v), Err("release_manifest_invalid"));
        // 第 1 版的清单原样（整盘的镜像，按启动方式分）
        let mut v = firmware(2, "x86-64-generic", 4096);
        v["format"] = 1.into();
        v["artifacts"] = serde_json::json!({
            "combined": { "file": "x-combined.img.gz", "sha256": "c".repeat(64), "size": 10 },
            "combined-efi": { "file": "x-combined-efi.img.gz", "sha256": "c".repeat(64), "size": 11 }
        });
        assert_eq!(check(&v), Err("release_manifest_invalid"));
    }

    #[test]
    fn firmware_platform_counter_and_expiry_rules() {
        let (pk8, key) = pair();
        let parse = |v: serde_json::Value| {
            let raw = serde_json::to_vec(&v).unwrap();
            verify_firmware_manifest(&raw, sign_firmware(&raw, &pk8).unwrap().as_bytes(), &[key]).unwrap()
        };
        let m = parse(firmware(5, "x86-64-generic", 4096));
        // 装过的最高序号 4：可以装；5：就是它（已是最新）；6：更旧，拒绝（防降级）
        assert_eq!(check_firmware(&m, "x86-64-generic", 4), Ok(()));
        assert_eq!(check_firmware(&m, "x86-64-generic", 5), Err("release_not_newer"));
        assert_eq!(check_firmware(&m, "x86-64-generic", 6), Err("release_older"));
        // 平台不一样：不管序号
        assert_eq!(check_firmware(&m, "mediatek-filogic-openwrt-one", 1), Err("firmware_platform_mismatch"));
        assert_eq!(check_firmware(&m, "x86-64", 1), Err("firmware_platform_mismatch"));
        // 有效期：和引擎一样，时钟可信时才查
        let mut v = firmware(5, "x86-64-generic", 4096);
        v["expires_at"] = 1_800_000_000u64.into();
        let m = parse(v);
        assert_eq!(check_firmware_expiry(&m, None), Ok(()));
        assert_eq!(check_firmware_expiry(&m, Some(1_800_000_000)), Ok(()));
        assert_eq!(check_firmware_expiry(&m, Some(1_800_000_001)), Err("release_expired"));
        // 大小和哈希：镜像文件按流核对（和引擎文件同一个函数）
        let body = b"firmware image bytes";
        let a = Artifact {
            file: "img".into(),
            sha256: hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref()),
            size: body.len() as u64,
        };
        let p = std::env::temp_dir().join(format!("privd-firmware-hash-{}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        assert_eq!(check_binary_file(&p, &a), Ok(()));
        std::fs::write(&p, b"firmware image bytez").unwrap();
        assert_eq!(check_binary_file(&p, &a), Err("release_hash_mismatch"));
        std::fs::write(&p, b"firmware image").unwrap();
        assert_eq!(check_binary_file(&p, &a), Err("release_hash_mismatch"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn firmware_versions() {
        for ok in ["25.12.6-mask.1", "25.12.6-mask.12", "26.02.0-rc1-mask.3"] {
            assert!(firmware_version_ok(ok), "{ok}");
        }
        for bad in [
            "25.12.6",
            "25.12.6-mask",
            "25.12.6-mask.",
            "-mask.1",
            "25.12.6-mask.1a",
            "1.14.4-mask",
            "25.12.6_x-mask.1",
        ] {
            assert!(!firmware_version_ok(bad), "{bad}");
        }
        for bad in ["", "X86", "x86/64", "x86 64", ".."] {
            assert!(!platform_ok(bad), "{bad}");
        }
        // firmware/platforms/ 里的每个平台都要认（发现 107：名字里的下划线原来不认，Flint 2 读不出自己的固件版本）
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../firmware/platforms");
        let names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().to_string_lossy().strip_suffix(".sh").map(String::from))
            .collect();
        assert!(names.len() >= 3, "{names:?}");
        for n in &names {
            assert!(platform_ok(n), "{n}");
        }
    }

    #[test]
    fn engine_version_and_semver() {
        assert_eq!(
            engine_version_line("mask-tunnel version 1.14.4-mask\n\nEnvironment: go1.25"),
            Some("1.14.4-mask".into())
        );
        assert_eq!(engine_version_line("mask-tunnel version ../x"), None);
        // 自称 sing-box 的不认（D95：上游的发布版、没打改名补丁的）
        assert_eq!(engine_version_line("sing-box version 1.14.4-mask\n\nEnvironment: go1.25"), None);
        assert_eq!(engine_version_line("sing-box version 1.14.4"), None);
        assert_eq!(engine_version_line("xray 1.0"), None);
        assert_eq!(semver("0.1.0"), Some((0, 1, 0)));
        assert!(semver("0.1.0") < semver("0.10.0"));
        assert_eq!(semver("1.2"), None);
        assert_eq!(semver("1.2.3.4"), None);
    }

    /// `mask-tunnel version` 的原样输出（sim/bin/mask-tunnel 的），Tags 一行换成给定的
    fn version_out(tags: Option<&str>) -> String {
        let mut s = "mask-tunnel version 1.14.4-mask\n\nEnvironment: go1.25.5 linux/amd64\n".to_string();
        if let Some(t) = tags {
            s += &format!("Tags: {t}\n");
        }
        s + "CGO: enabled\n"
    }

    const BUILT: &str = "with_quic,with_utls,with_wireguard,with_gvisor,with_clash_api,with_tailscale,with_openvpn,\
                         with_openconnect,badlinkname,tfogo_checklinkname0,ts_omit_peerapiserver";

    #[test]
    fn tags_line_is_parsed_into_exact_tokens() {
        let out = version_out(Some(BUILT));
        assert_eq!(engine_tags(&out).unwrap().len(), 11);
        assert_eq!(missing_tags(&out), Vec::<&str>::new());
        // 顺序无关；多出来的标签不管（超集照样接受）；空格、空项不算数
        let shuffled = "ts_omit_peerapiserver, with_tailscale,with_clash_api,,with_gvisor,with_wireguard,with_utls,\
                        with_openconnect,with_quic,with_naive_outbound,with_musl,with_openvpn";
        assert_eq!(missing_tags(&version_out(Some(shuffled))), Vec::<&str>::new());
        // 只按整词比较：前后多了字符的、只是一部分的都不算
        let near = BUILT.replace("ts_omit_peerapiserver", "ts_omit_peerapiserver2").replace("with_quic", "xwith_quic");
        assert_eq!(missing_tags(&version_out(Some(&near))), vec!["with_quic", "ts_omit_peerapiserver"]);
        let partial = BUILT.replace("ts_omit_peerapiserver", "ts_omit_peerapi");
        assert_eq!(missing_tags(&version_out(Some(&partial))), vec!["ts_omit_peerapiserver"]);
        // 一整行里提到也不算：要在行首的 `Tags:` 里
        let mut prose = version_out(Some(&BUILT.replace(",ts_omit_peerapiserver", "")));
        prose += "Note: Tags: ts_omit_peerapiserver\n";
        assert_eq!(missing_tags(&prose), vec!["ts_omit_peerapiserver"]);
    }

    #[test]
    fn missing_tag_or_missing_line_is_reported() {
        // 少了一个
        let without = BUILT.replace(",ts_omit_peerapiserver", "");
        assert_eq!(missing_tags(&version_out(Some(&without))), vec!["ts_omit_peerapiserver"]);
        let without = BUILT.replace("with_wireguard,", "").replace("with_clash_api,", "");
        assert_eq!(missing_tags(&version_out(Some(&without))), vec!["with_wireguard", "with_clash_api"]);
        // 没有 Tags 一行（没带任何编译标签编出来的就是这样）：全部算缺
        assert_eq!(engine_tags(&version_out(None)), None);
        assert_eq!(missing_tags(&version_out(None)), REQUIRED_TAGS.to_vec());
        // 有这一行但是空的
        assert_eq!(missing_tags(&version_out(Some(""))), REQUIRED_TAGS.to_vec());
        assert_eq!(missing_tags(""), REQUIRED_TAGS.to_vec());
    }

    /// 编译标签只在 sim/build-singbox.sh 里定义（§14.1）：那里的 `TAGS=` 只有一处、是写死的一串（没有 `$`，
    /// 环境变量改不了它），go build 用的就是它，而且包含这里要求的每一个。两边对不上时这个测试失败
    #[test]
    fn required_tags_are_in_the_build_script() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../sim/build-singbox.sh");
        let script = std::fs::read_to_string(&path).unwrap();
        let defs: Vec<&str> = script.lines().filter(|l| l.trim_start().starts_with("TAGS=")).collect();
        assert_eq!(defs.len(), 1, "{}：TAGS= 应该正好一处：{defs:?}", path.display());
        let value = defs[0].trim().strip_prefix("TAGS=\"").and_then(|v| v.strip_suffix('"')).unwrap();
        assert!(!value.contains('$') && !value.contains('"'), "TAGS 要是写死的一串：{}", defs[0]);
        assert!(script.contains("-tags \"$TAGS\""), "go build 没有用 TAGS");
        let built: Vec<&str> = value.split(',').collect();
        let missing: Vec<&&str> = REQUIRED_TAGS.iter().filter(|t| !built.contains(t)).collect();
        assert!(missing.is_empty(), "sim/build-singbox.sh 的 TAGS 里没有 {missing:?}");
        // 和这份输出的格式一样（引擎原样打印 -tags 的值）
        assert_eq!(missing_tags(&version_out(Some(value))), Vec::<&str>::new());
    }
}
