//! 管理界面的证书（§12.2、D78）：首次启动时生成自签名的 ECDSA P-256 证书，SAN 是网关地址。
//! 私钥文件 0600，属于 privweb；证书和私钥都在 `--cert-dir`（固件里是 /etc/privweb，不加密，§11.7）。
//!
//! 紧急清除要换一张新证书（§11.7）：privd 清除时删掉这个目录里的 key.pem 和 cert.pem（它是 root，
//! 知道这个目录：`--web-cert-dir`）。privweb 每接一个连接、另外每 2 秒看一眼这两个文件，少了任何一个
//! 就马上生成新的、换上（胁迫口令的清除也是这样：privweb 不知道清除发生了，但文件没了）。
//! 已经建立的连接用的旧配置随连接结束释放。
//!
//! 只开 TLS 1.3：管理界面只给自己家的手机和电脑用，这些浏览器都支持；不用为老客户端开 1.2。

use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SanType};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// 文件名和 privd 共用：privd 清除时删的就是这两个
pub const KEY_FILE: &str = privd::daemon::WEB_KEY_FILE;
pub const CERT_FILE: &str = privd::daemon::WEB_CERT_FILE;

pub struct Certs {
    dir: PathBuf,
    ips: Vec<Ipv4Addr>,
    current: RwLock<(Arc<ServerConfig>, String)>,
}

/// 证书的 SHA-256 指纹：大写十六进制，冒号分隔（和浏览器里显示的一样）
pub fn fingerprint(der: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, der);
    d.as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let err = |e: std::io::Error| format!("写 {}：{e}", path.display());
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(err)?;
    f.write_all(data).map_err(err)?;
    f.sync_all().map_err(err)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(err)?;
    fs::rename(&tmp, path).map_err(err)
}

/// 生成一对新的私钥和证书，写进目录
pub fn generate(dir: &Path, ips: &[Ipv4Addr]) -> Result<(), String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    // 中性的名字（D36）
    dn.push(DnType::CommonName, "router");
    params.distinguished_name = dn;
    params.subject_alt_names = ips.iter().map(|ip| SanType::IpAddress(IpAddr::V4(*ip))).collect();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // 设备可能没有 RTC，开机时钟不准：有效期放宽（自签名证书本来就是靠指纹认的，D78）
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2099, 12, 31);
    let mut serial = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut serial).map_err(|_| "随机数")?;
    serial[0] &= 0x7f;
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    // 先删旧的：中途失败时宁可两个都没有（下次再生成），也不留一对不匹配的
    let _ = fs::remove_file(dir.join(CERT_FILE));
    write_file(&dir.join(KEY_FILE), key.serialize_pem().as_bytes(), 0o600)?;
    write_file(&dir.join(CERT_FILE), cert.pem().as_bytes(), 0o644)
}

/// 读目录里的证书，做成 TLS 配置。返回配置和指纹；文件缺了、坏了、SAN 不含全部网关地址都是 Err
pub fn load(dir: &Path, ips: &[Ipv4Addr]) -> Result<(Arc<ServerConfig>, String), String> {
    let cert = CertificateDer::from_pem_file(dir.join(CERT_FILE)).map_err(|e| format!("证书：{e}"))?;
    let key = PrivateKeyDer::from_pem_file(dir.join(KEY_FILE)).map_err(|e| format!("私钥：{e}"))?;
    {
        let ee = webpki::EndEntityCert::try_from(&cert).map_err(|e| format!("证书：{e:?}"))?;
        for ip in ips {
            let name = rustls_pki_types::ServerName::IpAddress(IpAddr::V4(*ip).into());
            ee.verify_is_valid_for_subject_name(&name).map_err(|_| format!("证书里没有 {ip}"))?;
        }
    }
    let fp = fingerprint(&cert);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("证书和私钥：{e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // 不发会话票据、不缓存会话：没有要恢复的长连接，也少一份留在内存里的密钥材料
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok((Arc::new(cfg), fp))
}

fn load_or_generate(dir: &Path, ips: &[Ipv4Addr]) -> Result<(Arc<ServerConfig>, String), String> {
    match load(dir, ips) {
        Ok(x) => Ok(x),
        Err(e) => {
            if dir.join(KEY_FILE).exists() || dir.join(CERT_FILE).exists() {
                eprintln!("privweb: 证书不能用（{e}），重新生成");
            }
            generate(dir, ips)?;
            load(dir, ips)
        }
    }
}

impl Certs {
    pub fn new(dir: PathBuf, ips: Vec<Ipv4Addr>) -> Result<Certs, String> {
        let current = load_or_generate(&dir, &ips)?;
        Ok(Certs { dir, ips, current: RwLock::new(current) })
    }

    pub fn config(&self) -> Arc<ServerConfig> {
        self.current.read().unwrap_or_else(|e| e.into_inner()).0.clone()
    }

    pub fn fingerprint(&self) -> String {
        self.current.read().unwrap_or_else(|e| e.into_inner()).1.clone()
    }

    /// 文件少了（紧急清除删掉了）：生成新的、换上。返回换了没有
    pub fn check(&self) -> bool {
        if self.dir.join(KEY_FILE).exists() && self.dir.join(CERT_FILE).exists() {
            return false;
        }
        let mut cur = self.current.write().unwrap_or_else(|e| e.into_inner());
        // 拿到锁以后再看一次：别的线程可能刚换过
        if self.dir.join(KEY_FILE).exists() && self.dir.join(CERT_FILE).exists() {
            if let Ok(x) = load(&self.dir, &self.ips) {
                *cur = x;
            }
            return true;
        }
        match load_or_generate(&self.dir, &self.ips) {
            Ok(x) => {
                eprintln!("privweb: 证书被删掉了（紧急清除），换了一张新的");
                *cur = x;
                true
            }
            Err(e) => {
                eprintln!("privweb: 生成新证书失败：{e}");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("privweb-cert-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn generates_reloads_and_replaces_after_wipe() {
        let d = tmpdir("a");
        let ips = vec![Ipv4Addr::new(10, 88, 1, 1)];
        let c = Certs::new(d.clone(), ips.clone()).unwrap();
        let fp = c.fingerprint();
        assert_eq!(fp.len(), 32 * 3 - 1);
        let mode = fs::metadata(d.join(KEY_FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "私钥只有 privweb 能读");
        assert!(fs::read_to_string(d.join(KEY_FILE)).unwrap().contains("PRIVATE KEY"));
        // 重启：用同一张
        assert_eq!(Certs::new(d.clone(), ips.clone()).unwrap().fingerprint(), fp);
        assert!(!c.check());
        // 清除删掉了文件：换一张新的
        fs::remove_file(d.join(KEY_FILE)).unwrap();
        fs::remove_file(d.join(CERT_FILE)).unwrap();
        assert!(c.check());
        assert_ne!(c.fingerprint(), fp);
        assert!(d.join(KEY_FILE).exists() && d.join(CERT_FILE).exists());
        // 网关地址变了：旧证书不能用，重新生成
        let more = vec![Ipv4Addr::new(10, 88, 1, 1), Ipv4Addr::new(10, 88, 2, 1)];
        let c2 = Certs::new(d.clone(), more).unwrap();
        assert_ne!(c2.fingerprint(), c.fingerprint());
        let _ = fs::remove_dir_all(&d);
    }
}
