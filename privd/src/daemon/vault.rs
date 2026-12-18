//! 配置静态加密（DESIGN.md §11.7、D21）。
//!
//! 磁盘上（state 目录）只有这几个文件，都不含明文配置：
//! - `keystore.json`：解锁方式、KDF 参数和盐、管理员口令的校验值、胁迫口令的校验值（没设置时是随机占位，
//!   D37）、被包裹的数据密钥
//! - `config.enc`、`config.enc.1`、`config.enc.2`：最近 3 代加密配置（§11.3）
//! - `measured`：节点的实测出口（D127，measure.rs），和配置同一把数据密钥加密
//! - 设备绑定模式下的设备密钥不在这里：它只在 TPM 的 NV 索引里（devkey.rs，D81）
//!
//! 密钥结构：
//! - 数据密钥（DEK）：随机 32 字节，XChaCha20-Poly1305 加密配置
//! - 口令：Argon2id(管理员口令, 盐) 输出 64 字节：前 32 字节是口令校验值，后 32 字节是包裹密钥
//! - 口令解锁模式：用后 32 字节包裹 DEK；设备绑定模式：用 TPM 里的设备密钥包裹 DEK（只有这一份包裹：
//!   存储上没有任何能离开 TPM 解开 DEK 的东西，管理员口令在这个模式下只用来登录、确认清除）
//! - 换口令或换解锁方式时生成新的 DEK 重新加密，旧副本即使残留在存储上也解不开（D63）

use super::devkey::{self, DevKeyError, Unavailable};
use super::sys;
use crate::check::{check, has_errors};
use crate::model::Model;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const GENERATIONS: usize = 3;
const CONFIG_MAGIC: &[u8; 8] = b"PRIVCFG1";
const NONCE_LEN: usize = 24;
/// rekey 期间先用新 DEK 落盘的暂存配置；keystore 切换以后再改名成 config.enc，中途断电开机时由 load 恢复
const REKEY_STAGED: &str = ".config.enc.rekey";
/// 节点的实测出口（D127）：和配置同一把数据密钥，单独一个文件、单独的文件头和附加数据（不能拿它当配置解）
const MEASURED_MAGIC: &[u8; 8] = b"PRIVMEA1";
pub const MEASURED_FILE: &str = "measured";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// 口令解锁（默认）：断电重启后处于锁定状态，输入管理员口令才联网
    Passphrase,
    /// 设备绑定：设备密钥在 TPM 里，开机自动解锁；只拿走存储解不开（§11.7、D81）
    Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// 内存，KiB
    pub m: u32,
    /// 迭代次数
    pub t: u32,
    /// 并行度
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB、3 轮：在路由器级别的硬件上大约几百毫秒
        KdfParams { m: 64 * 1024, t: 3, p: 1 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyStore {
    version: u32,
    method: Method,
    kdf: KdfParams,
    salt: String,
    /// 管理员口令的校验值（Argon2id 输出的前 32 字节）
    verifier: String,
    /// 胁迫口令的盐和校验值（D37、D134）。没设置时是随机占位，检查存储的人看不出设没设
    duress_salt: String,
    duress_verifier: String,
    /// 胁迫口令的 KDF 参数：设置时的参数；占位的是写占位时的参数。换管理员口令、换解锁方式时和盐、校验值一起
    /// 原样带过去（设了和没设一样处理）。旧的 keystore 没有这一项，按 `kdf` 算
    #[serde(default)]
    duress_kdf: Option<KdfParams>,
    /// 每把 DEK 一个随机标识，作为加密配置的附加数据：配置只能被对应的那把 DEK 解开
    key_id: String,
    /// 被包裹的 DEK：nonce || 密文
    wrapped_dek: String,
    /// 设备绑定模式：设备密钥在 TPM 的哪个槽（devkey::SLOT_INDEX）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_slot: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// 还没初始化（首次启动向导之前）
    NotInitialized,
    AlreadyInitialized,
    /// 已锁定，需要先解锁
    Locked,
    /// 口令不对
    AuthFailed,
    /// 输入的是胁迫口令（D37、D134）。对外和口令不对一模一样（错误码也是 auth_failed），只有 settle 认它
    Duress,
    /// 新的管理员口令和胁迫口令一样（换口令时，D134）
    PasswordIsDuress,
    /// 设备绑定模式下读不到、用不了设备密钥（槽里没有、不是我们的、TPM 出错）
    DeviceKey(DevKeyError),
    /// 这台设备不能用设备绑定（没有 TPM、owner 层有口令……）：初始化、换方式时
    DeviceUnlockUnavailable(Unavailable),
    Io(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::NotInitialized => write!(f, "not_initialized"),
            VaultError::AlreadyInitialized => write!(f, "already_initialized"),
            VaultError::Locked => write!(f, "locked"),
            VaultError::AuthFailed | VaultError::Duress => write!(f, "auth_failed"),
            VaultError::PasswordIsDuress => write!(f, "password_is_duress"),
            VaultError::DeviceKey(e) => write!(f, "{e}"),
            VaultError::DeviceUnlockUnavailable(u) => write!(f, "device_unlock_unavailable: {}", u.code()),
            VaultError::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl From<String> for VaultError {
    fn from(e: String) -> Self {
        VaultError::Io(e)
    }
}

type Key = Zeroizing<[u8; 32]>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> std::result::Result<Vec<u8>, VaultError> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err(VaultError::Io("keystore 格式错误".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| VaultError::Io("keystore 格式错误".into())))
        .collect()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    crate::rand_bytes(&mut b);
    b
}

#[cfg(test)]
thread_local! {
    /// 这个线程里算了几次 Argon2id（测试用：登录、解锁每次都要算两次）
    static KDF_RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Argon2id(口令, 盐) -> (校验值, 包裹密钥)
fn derive(password: &str, salt: &[u8], kdf: KdfParams) -> std::result::Result<(Key, Key), VaultError> {
    #[cfg(test)]
    KDF_RUNS.with(|c| c.set(c.get() + 1));
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(64)).map_err(|e| VaultError::Io(format!("KDF 参数：{e}")))?;
    let mut out = Zeroizing::new([0u8; 64]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| VaultError::Io(format!("KDF：{e}")))?;
    let mut verifier = Zeroizing::new([0u8; 32]);
    let mut kek = Zeroizing::new([0u8; 32]);
    verifier.copy_from_slice(&out[..32]);
    kek.copy_from_slice(&out[32..]);
    Ok((verifier, kek))
}

/// 常数时间比较，避免按响应时间猜校验值
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    subtle::ConstantTimeEq::ct_eq(a, b).into()
}

fn seal(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_LEN] = random();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .expect("加密不会失败");
    [nonce.as_slice(), &ct].concat()
}

fn open(key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + 16 {
        return None;
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()
        .map(Zeroizing::new)
}

/// 先用随机数据覆盖再删除。存储有磨损均衡时不能保证擦掉旧数据（§11.7、T18），这里尽力而为。
/// 不跟随符号链接，也不阻塞在 FIFO 等特殊文件上（防止被跨权限目录里的恶意节点诱导覆写 root 文件或挂死）。
pub fn shred(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if !meta.file_type().is_file() {
        let _ = fs::remove_file(path);
        return;
    }
    let opened = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path);
    if let Ok(mut f) = opened {
        if let Ok(fmeta) = f.metadata() {
            if fmeta.file_type().is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev() {
                use std::io::Write;
                let mut left = fmeta.len() as usize;
                let mut buf = [0u8; 4096];
                while left > 0 {
                    let n = left.min(buf.len());
                    crate::rand_bytes(&mut buf[..n]);
                    if f.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    left -= n;
                }
                let _ = f.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
}

pub struct Vault {
    dir: PathBuf,
    devkey: devkey::Backend,
    kdf: KdfParams,
    ks: Option<KeyStore>,
    dek: Option<Key>,
    /// 清除开了头（begin_wipe）还没收尾（wipe）：胁迫口令的回复发出之前的那几秒（D134）
    wiping: bool,
}

/// 紧急清除做了什么（§11.7、D81）：TPM 那一步失败时清除照样完成，但要如实说
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct WipeReport {
    /// TPM 里还剩着设备密钥（删不掉）。存储上的 keystore 和配置已经擦掉，它自己解不开任何东西；
    /// 但存储有磨损均衡，残留的旧副本加上它就有可能解开，所以要告诉用户
    pub device_key_remaining: bool,
    /// 删不掉的原因（错误码）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_error: Option<String>,
}

impl Vault {
    /// 打开 state 目录。`kdf` 只用于以后新建或换口令时；解锁用 keystore 里记的参数。
    pub fn open(dir: &Path, devkey: devkey::Backend, kdf: KdfParams) -> std::result::Result<Vault, VaultError> {
        let ks = match fs::read_to_string(dir.join("keystore.json")) {
            Ok(t) => Some(serde_json::from_str(&t).map_err(|e| VaultError::Io(format!("keystore 格式错误：{e}")))?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(VaultError::Io(e.to_string())),
        };
        Ok(Vault { dir: dir.to_path_buf(), devkey, kdf, ks, dek: None, wiping: false })
    }

    pub fn initialized(&self) -> bool {
        self.ks.is_some()
    }

    pub fn unlocked(&self) -> bool {
        self.dek.is_some()
    }

    pub fn method(&self) -> Option<Method> {
        self.ks.as_ref().map(|k| k.method)
    }

    fn config_path(&self, i: usize) -> PathBuf {
        if i == 0 {
            self.dir.join("config.enc")
        } else {
            self.dir.join(format!("config.enc.{i}"))
        }
    }

    pub fn devkey(&self) -> &devkey::Backend {
        &self.devkey
    }

    /// 能不能用设备绑定（TPM 在、是 2.0、owner 层没有口令）
    pub fn device_unlock_available(&self) -> std::result::Result<(), Unavailable> {
        self.devkey.probe()
    }

    /// 启动时收拾 TPM 里的槽：keystore 没有指着的槽（换方式、换口令、清除做到一半断了电留下的）删掉。
    /// 返回删掉了哪几个槽；TPM 不在时什么都不做
    pub fn tidy_device_slots(&self) -> Vec<usize> {
        if self.devkey.probe().is_err() {
            return vec![];
        }
        let keep = self.ks.as_ref().filter(|k| k.method == Method::Device).and_then(|k| k.device_slot);
        (0..devkey::SLOT_INDEX.len())
            .filter(|&s| Some(s) != keep && matches!(self.devkey.present(s), Ok(true)))
            .filter(|&s| matches!(self.devkey.destroy(s), Ok(true)))
            .collect()
    }

    fn dek_aad(method: Method, key_id: &[u8]) -> Vec<u8> {
        [b"privd-dek-v1:".as_slice(), format!("{method:?}:").as_bytes(), key_id].concat()
    }

    /// 准备新的 keystore 和 DEK（不落盘、不修改 self）：设备绑定模式下新密钥写进另一个 TPM 槽，旧槽不动
    fn prepare_keystore(
        &self,
        method: Method,
        password: &str,
    ) -> std::result::Result<(KeyStore, Key, Option<usize>), VaultError> {
        let salt: [u8; 16] = random();
        let (verifier, kek) = derive(password, &salt, self.kdf)?;
        let mut dek: Key = Zeroizing::new([0u8; 32]);
        crate::rand_bytes(dek.as_mut());
        let key_id: [u8; 16] = random();
        let old_slot = self
            .ks
            .as_ref()
            .filter(|k| k.method == Method::Device)
            .and_then(|k| k.device_slot)
            .filter(|&s| s < devkey::SLOT_INDEX.len());
        let (wrap_key, device_slot) = match method {
            Method::Passphrase => (kek, None),
            Method::Device => {
                self.devkey.probe().map_err(VaultError::DeviceUnlockUnavailable)?;
                let slot = old_slot.map(|s| 1 - s).unwrap_or(0);
                (self.devkey.create(slot).map_err(VaultError::DeviceKey)?, Some(slot))
            }
        };
        let wrapped = seal(&wrap_key, dek.as_ref(), &Self::dek_aad(method, &key_id));
        // 胁迫口令的位置（D37、D134）：换口令、换解锁方式时原样带过去，设了和没设（随机占位）一样处理；
        // 首次初始化时放随机占位
        let (duress_salt, duress_verifier, duress_kdf) = match &self.ks {
            Some(old) => (old.duress_salt.clone(), old.duress_verifier.clone(), old.duress_kdf.unwrap_or(old.kdf)),
            None => (hex(&random::<16>()), hex(&random::<32>()), self.kdf),
        };
        let ks = KeyStore {
            version: 1,
            method,
            kdf: self.kdf,
            salt: hex(&salt),
            verifier: hex(verifier.as_ref()),
            duress_salt,
            duress_verifier,
            duress_kdf: Some(duress_kdf),
            key_id: hex(&key_id),
            wrapped_dek: hex(&wrapped),
            device_slot,
        };
        Ok((ks, dek, old_slot))
    }

    fn commit_keystore(&self, ks: &KeyStore) -> std::result::Result<(), VaultError> {
        fs::create_dir_all(&self.dir).map_err(|e| VaultError::Io(e.to_string()))?;
        let data = serde_json::to_vec_pretty(ks).unwrap();
        sys::write_atomic(&self.dir.join("keystore.json"), &data, 0o600).map_err(VaultError::from)
    }

    fn seal_config(dek: &Key, key_id: &[u8], m: &Model) -> Vec<u8> {
        let plain = Zeroizing::new(serde_json::to_vec(m).unwrap());
        let aad = [CONFIG_MAGIC.as_slice(), key_id].concat();
        [CONFIG_MAGIC.as_slice(), &seal(dek, &plain, &aad)].concat()
    }

    /// 首次启动：选解锁方式、设管理员口令。之后处于已解锁状态，还没有配置。
    pub fn init(&mut self, method: Method, password: &str) -> std::result::Result<(), VaultError> {
        if self.ks.is_some() {
            return Err(VaultError::AlreadyInitialized);
        }
        let (ks, dek, _) = self.prepare_keystore(method, password)?;
        if let Err(e) = self.commit_keystore(&ks) {
            if let Some(slot) = ks.device_slot {
                let _ = self.devkey.destroy(slot);
            }
            return Err(e);
        }
        self.ks = Some(ks);
        self.dek = Some(dek);
        Ok(())
    }

    fn unwrap_dek(&self, kek: Option<Key>) -> std::result::Result<Key, VaultError> {
        let ks = self.ks.as_ref().ok_or(VaultError::NotInitialized)?;
        let wrap_key = match (ks.method, kek) {
            (Method::Passphrase, Some(k)) => k,
            (Method::Passphrase, None) => return Err(VaultError::Locked),
            (Method::Device, _) => {
                let slot = ks.device_slot.ok_or(VaultError::DeviceKey(DevKeyError::Missing))?;
                self.devkey.read(slot).map_err(VaultError::DeviceKey)?
            }
        };
        let aad = Self::dek_aad(ks.method, &unhex(&ks.key_id)?);
        let plain = open(&wrap_key, &unhex(&ks.wrapped_dek)?, &aad).ok_or(match ks.method {
            // 槽里有一把密钥，但解不开：不是给这份 keystore 的（别人在这个索引上放了东西）
            Method::Device => VaultError::DeviceKey(DevKeyError::Foreign),
            Method::Passphrase => VaultError::AuthFailed,
        })?;
        if plain.len() != 32 {
            return Err(VaultError::Io("keystore 格式错误".into()));
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&plain);
        Ok(dek)
    }

    /// 所有要管理员口令的地方的口令检查（登录、解锁、换口令、带口令的紧急清除、导出备份、设置胁迫口令，D37、D134）：
    /// 管理员口令和胁迫口令的位置各算一次 Argon2id，不按先后短路，两次比较都是常数时间，从响应时间看不出输入的
    /// 是哪一个，也看不出设没设胁迫口令（没设时那个位置是随机占位，永远对不上）。
    /// 结果：管理员口令 → 包裹密钥；胁迫口令 → `Duress`（两个位置都对上也算胁迫口令：设置和换口令时都拒绝了
    /// 这种情况，只有存储被人改过才会这样）；都不对 → `AuthFailed`
    pub fn verify_login(&self, password: &str) -> std::result::Result<Key, VaultError> {
        let ks = self.ks.as_ref().ok_or(VaultError::NotInitialized)?;
        let admin = derive(password, &unhex(&ks.salt)?, ks.kdf);
        let duress = derive(password, &unhex(&ks.duress_salt)?, ks.duress_kdf.unwrap_or(ks.kdf));
        let (verifier, kek) = admin?;
        let (duress_verifier, _) = duress?;
        let admin_ok = ct_eq(verifier.as_ref(), &unhex(&ks.verifier)?);
        let duress_ok = ct_eq(duress_verifier.as_ref(), &unhex(&ks.duress_verifier)?);
        match std::hint::black_box((admin_ok, duress_ok)) {
            (_, true) => Err(VaultError::Duress),
            (true, false) => Ok(kek),
            (false, false) => Err(VaultError::AuthFailed),
        }
    }

    /// 设置、更换（`Some`）或删除（`None`，换成新的随机占位）胁迫口令（D134）。先按 verify_login 检查管理员口令
    /// （输入的是胁迫口令时照样是 `Duress`）。和管理员口令是否明显不同由调用方先查（两个明文都在请求里）。
    /// 设了和删了在存储里一样：盐 16 字节、校验值 32 字节、KDF 参数是此刻的
    pub fn set_duress(&mut self, password: &str, duress: Option<&str>) -> std::result::Result<(), VaultError> {
        self.verify_login(password)?;
        let salt: [u8; 16] = random();
        let verifier = match duress {
            Some(d) => hex(derive(d, &salt, self.kdf)?.0.as_ref()),
            None => hex(&random::<32>()),
        };
        let mut ks = self.ks.clone().ok_or(VaultError::NotInitialized)?;
        ks.duress_salt = hex(&salt);
        ks.duress_verifier = verifier;
        ks.duress_kdf = Some(self.kdf);
        self.commit_keystore(&ks)?;
        self.ks = Some(ks);
        Ok(())
    }

    /// 口令解锁（和登录一样检查口令，见 verify_login）。
    pub fn unlock(&mut self, password: &str) -> std::result::Result<(), VaultError> {
        let kek = self.verify_login(password)?;
        self.dek = Some(self.unwrap_dek(Some(kek))?);
        Ok(())
    }

    /// 设备绑定模式：开机不需要口令。
    pub fn auto_unlock(&mut self) -> std::result::Result<(), VaultError> {
        match self.method() {
            Some(Method::Device) => {
                self.dek = Some(self.unwrap_dek(None)?);
                Ok(())
            }
            Some(Method::Passphrase) => Err(VaultError::Locked),
            None => Err(VaultError::NotInitialized),
        }
    }

    /// 丢掉内存里的 DEK。
    pub fn lock(&mut self) {
        if let Some(mut k) = self.dek.take() {
            k.zeroize();
        }
    }

    fn config_aad(&self) -> std::result::Result<Vec<u8>, VaultError> {
        let ks = self.ks.as_ref().ok_or(VaultError::NotInitialized)?;
        Ok([CONFIG_MAGIC.as_slice(), &unhex(&ks.key_id)?].concat())
    }

    /// 加密保存一代新的配置：旧的依次后移，最老的丢弃（§11.3 持久化）。
    pub fn save(&self, m: &Model) -> std::result::Result<(), VaultError> {
        let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
        let plain = Zeroizing::new(serde_json::to_vec(m).unwrap());
        let data = [CONFIG_MAGIC.as_slice(), &seal(dek, &plain, &self.config_aad()?)].concat();
        let staged = self.dir.join(".config.enc.new");
        sys::write_atomic(&staged, &data, 0o600)?;
        let oldest = self.config_path(GENERATIONS - 1);
        if oldest.exists() {
            shred(&oldest);
        }
        for i in (1..GENERATIONS).rev() {
            let from = self.config_path(i - 1);
            if from.exists() {
                fs::rename(&from, self.config_path(i)).map_err(|e| VaultError::Io(e.to_string()))?;
            }
        }
        fs::rename(&staged, self.config_path(0)).map_err(|e| VaultError::Io(e.to_string()))?;
        fs::File::open(&self.dir).and_then(|d| d.sync_all()).map_err(|e| VaultError::Io(e.to_string()))
    }

    fn measured_aad(&self) -> std::result::Result<Vec<u8>, VaultError> {
        let ks = self.ks.as_ref().ok_or(VaultError::NotInitialized)?;
        Ok([MEASURED_MAGIC.as_slice(), &unhex(&ks.key_id)?].concat())
    }

    /// 加密保存节点的实测出口（D127）：只有一份，原子替换
    pub fn save_measured(&self, plain: &[u8]) -> std::result::Result<(), VaultError> {
        let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
        let data = [MEASURED_MAGIC.as_slice(), &seal(dek, plain, &self.measured_aad()?)].concat();
        sys::write_atomic(&self.dir.join(MEASURED_FILE), &data, 0o600)?;
        Ok(())
    }

    /// 解密节点的实测出口。没有、解不开（例如换数据密钥时擦掉了、写坏了）都是 None：重新测就是了
    pub fn load_measured(&self) -> std::result::Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
        let Ok(data) = fs::read(self.dir.join(MEASURED_FILE)) else { return Ok(None) };
        let Some(sealed) = data.strip_prefix(MEASURED_MAGIC.as_slice()) else { return Ok(None) };
        Ok(open(dek, sealed, &self.measured_aad()?))
    }

    /// 解密最新一代合法的配置；最新一代损坏（例如写到一半断电）时用上一代。没有配置时返回 None。
    /// 若上一次 rekey 在切换 keystore 后、改名 .config.enc.rekey 前断电，这里自动恢复。
    pub fn load(&self) -> std::result::Result<Option<(Model, usize)>, VaultError> {
        let dek = self.dek.as_ref().ok_or(VaultError::Locked)?;
        let aad = self.config_aad()?;
        for i in 0..GENERATIONS {
            let Ok(data) = fs::read(self.config_path(i)) else { continue };
            let Some(sealed) = data.strip_prefix(CONFIG_MAGIC.as_slice()) else { continue };
            let Some(plain) = open(dek, sealed, &aad) else {
                eprintln!("privd: 第 {i} 代加密配置解不开，跳过");
                continue;
            };
            match serde_json::from_slice::<Model>(&plain) {
                Ok(m) if !has_errors(&check(&m)) => return Ok(Some((m, i))),
                _ => eprintln!("privd: 第 {i} 代配置不合法，跳过"),
            }
        }
        let staged = self.dir.join(REKEY_STAGED);
        if let Ok(data) = fs::read(&staged) {
            if let Some(sealed) = data.strip_prefix(CONFIG_MAGIC.as_slice()) {
                if let Some(plain) = open(dek, sealed, &aad) {
                    if let Ok(m) = serde_json::from_slice::<Model>(&plain) {
                        if !has_errors(&check(&m)) {
                            let _ = fs::rename(&staged, self.config_path(0));
                            let _ = fs::File::open(&self.dir).and_then(|d| d.sync_all());
                            return Ok(Some((m, 0)));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// 换口令和/或解锁方式：生成新的 DEK，先将新密文落盘暂存，再原子切换 keystore，随后替换配置并清除旧代与旧槽（§11.7）。
    /// 任意一步断电都不会导致旧密文与旧密钥同时丢失；切换前失败不会污染旧 keystore。
    pub fn rekey(
        &mut self,
        password: &str,
        new_password: &str,
        method: Method,
        update: impl FnOnce(&mut Model),
    ) -> std::result::Result<Option<Model>, VaultError> {
        self.verify_login(password)?;
        // 新的管理员口令不能是胁迫口令（D134）：只在管理员口令对了以后才算，口令不对、是胁迫口令时的耗时和登录一样
        if new_password != password && self.is_duress(new_password)? {
            return Err(VaultError::PasswordIsDuress);
        }
        let current = self.load()?.map(|(mut m, _)| {
            update(&mut m);
            m
        });
        let (ks, dek, old_slot) = self.prepare_keystore(method, new_password)?;
        let staged = self.dir.join(REKEY_STAGED);
        if let Some(m) = &current {
            let key_id = unhex(&ks.key_id)?;
            let data = Self::seal_config(&dek, &key_id, m);
            let staged_res = fs::create_dir_all(&self.dir)
                .map_err(|e| VaultError::Io(e.to_string()))
                .and_then(|_| sys::write_atomic(&staged, &data, 0o600).map_err(VaultError::from));
            if let Err(e) = staged_res {
                if let Some(slot) = ks.device_slot {
                    let _ = self.devkey.destroy(slot);
                }
                return Err(e);
            }
        }
        if let Err(e) = self.commit_keystore(&ks) {
            shred(&staged);
            if let Some(slot) = ks.device_slot {
                let _ = self.devkey.destroy(slot);
            }
            return Err(e);
        }
        let new_slot = ks.device_slot;
        self.ks = Some(ks);
        if let Some(mut old) = self.dek.replace(dek) {
            old.zeroize();
        }
        for i in 0..GENERATIONS {
            shred(&self.config_path(i));
        }
        shred(&self.dir.join(MEASURED_FILE));
        if current.is_some() {
            fs::rename(&staged, self.config_path(0)).map_err(|e| VaultError::Io(e.to_string()))?;
            fs::File::open(&self.dir).and_then(|d| d.sync_all()).map_err(|e| VaultError::Io(e.to_string()))?;
        }
        // 新 keystore 和新密文都已落盘，再删旧 TPM 槽
        if let Some(old) = old_slot.filter(|&s| Some(s) != new_slot) {
            let _ = self.devkey.destroy(old);
        }
        Ok(current)
    }

    /// 这个口令是不是胁迫口令（换管理员口令时查，D134）
    fn is_duress(&self, password: &str) -> std::result::Result<bool, VaultError> {
        let ks = self.ks.as_ref().ok_or(VaultError::NotInitialized)?;
        let (v, _) = derive(password, &unhex(&ks.duress_salt)?, ks.duress_kdf.unwrap_or(ks.kdf))?;
        Ok(ct_eq(v.as_ref(), &unhex(&ks.duress_verifier)?))
    }

    /// 紧急清除的第一步（D134）：马上删掉能解开配置的一切（TPM 里的设备密钥、keystore、加密配置、实测结果），
    /// 丢掉内存里的数据密钥，内存里 keystore 的口令校验值、胁迫口令的校验值、被包裹的数据密钥换成随机数：
    /// 之后什么口令都对不上（和口令不对一样），也解不出数据密钥。keystore 本身还留在内存里，状态（已初始化、解锁方式）
    /// 不变：输入胁迫口令时，回复发出去之前看起来和口令不对一模一样。收尾是 wipe()
    pub fn begin_wipe(&mut self) -> WipeReport {
        self.lock();
        if let Some(ks) = self.ks.as_mut() {
            ks.verifier = hex(&random::<32>());
            ks.duress_verifier = hex(&random::<32>());
            let mut w = vec![0u8; ks.wrapped_dek.len() / 2];
            crate::rand_bytes(&mut w);
            ks.wrapped_dek = hex(&w);
        }
        self.wiping = true;
        self.destroy_stored()
    }

    /// 清除开了头、还没收尾（D134）
    pub fn wiping(&self) -> bool {
        self.wiping
    }

    /// 紧急清除（S7、D81）：先删 TPM 里的设备密钥（两个槽都删），再擦 keystore 和所有加密配置，
    /// 回到首次启动状态。TPM 那一步失败时照样擦文件、照样回到首次启动，在报告里如实说剩下了什么。
    /// 前面做过 begin_wipe 的再删一遍（已经没有的不算失败）
    pub fn wipe(&mut self) -> WipeReport {
        self.lock();
        let report = self.destroy_stored();
        self.ks = None;
        self.wiping = false;
        report
    }

    fn destroy_stored(&self) -> WipeReport {
        let mut report = WipeReport::default();
        let probe_ok = self.devkey.probe().is_ok();
        let was_device = matches!(self.ks.as_ref().map(|k| k.method), Some(Method::Device));
        for slot in 0..devkey::SLOT_INDEX.len() {
            if !probe_ok && !was_device && !matches!(self.devkey.present(slot), Ok(true)) {
                continue;
            }
            if let Err(e) = self.devkey.destroy(slot) {
                // 没有 TPM（而且本来就是口令模式）不算剩下了东西
                if e != DevKeyError::Unavailable(Unavailable::TpmAbsent) || was_device {
                    report.device_key_remaining = true;
                    report.device_key_error = Some(e.to_string().split(':').next().unwrap_or("").to_string());
                }
            }
        }
        shred(&self.dir.join("keystore.json"));
        for i in 0..GENERATIONS {
            shred(&self.config_path(i));
        }
        shred(&self.dir.join(".config.enc.new"));
        shred(&self.dir.join(REKEY_STAGED));
        shred(&self.dir.join(MEASURED_FILE));
        self.remove_leftovers();
        report
    }

    /// 擦掉 write_atomic 留下的临时文件（sys::atomic_leftovers）：紧急清除时，和 privd 启动时（还没有别的线程在写）。
    /// 返回擦掉了几个
    pub fn remove_leftovers(&self) -> usize {
        let found = sys::atomic_leftovers(&self.dir, None);
        for p in &found {
            shred(p);
        }
        found.len()
    }

    /// 用管理员口令加密一份配置备份（S-2，D133）：新的随机盐，KDF 参数和本设备新建 keystore 时的一样，写进文件头
    pub fn backup_seal(&self, password: &str, plain: &[u8]) -> std::result::Result<Vec<u8>, VaultError> {
        backup_seal_with(password, self.kdf, plain)
    }
}

// ---------------- 加密的配置备份（S-2，D133，DESIGN.md §12.2"配置备份的做法"） ----------------
//
// 文件格式：`MASKBAK1` | m、t、p（各 4 字节小端）| 盐（16 字节）| nonce（24 字节）| 密文（XChaCha20-Poly1305）。
// 密钥是 Argon2id(口令, 盐) 的后 32 字节；前 40 字节（魔数、参数、盐）是附加数据，改了哪个字节都解不开。
// 不用数据密钥、不用 TPM：设备绑定模式下做的备份也要能恢复到另一台设备上

const BACKUP_MAGIC: &[u8; 8] = b"MASKBAK1";
const BACKUP_SALT_LEN: usize = 16;
const BACKUP_HEADER_LEN: usize = 8 + 12 + BACKUP_SALT_LEN;
/// 打开备份时 KDF 参数的上限：参数来自上传的文件，不设上限的话一个文件就能让设备的内存耗尽、CPU 占满。
/// 本设备写的参数不超过它（默认 64 MiB、3 轮、并行 1）
pub const BACKUP_KDF_MAX: KdfParams = KdfParams { m: 64 * 1024, t: 8, p: 4 };

/// 打开备份失败的原因
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// 不是备份文件（文件头不对、太短、参数超出上限）
    Invalid,
    /// 口令不对，或者文件被改过（认证加密分不出这两种）
    AuthFailed,
    Io(String),
}

fn backup_seal_with(password: &str, kdf: KdfParams, plain: &[u8]) -> std::result::Result<Vec<u8>, VaultError> {
    let salt: [u8; BACKUP_SALT_LEN] = random();
    let mut out = Vec::with_capacity(BACKUP_HEADER_LEN + NONCE_LEN + plain.len() + 16);
    out.extend_from_slice(BACKUP_MAGIC);
    for v in [kdf.m, kdf.t, kdf.p] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&salt);
    let (_, key) = derive(password, &salt, kdf)?;
    let sealed = seal(&key, plain, &out);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// 解开一份备份，返回明文。KDF 参数超出 `BACKUP_KDF_MAX` 的不算一次口令检查，直接当作不是备份文件
pub fn backup_open(data: &[u8], password: &str) -> std::result::Result<Zeroizing<Vec<u8>>, BackupError> {
    if data.len() < BACKUP_HEADER_LEN + NONCE_LEN + 16 || &data[..8] != BACKUP_MAGIC {
        return Err(BackupError::Invalid);
    }
    let le = |i: usize| u32::from_le_bytes(data[8 + 4 * i..12 + 4 * i].try_into().expect("4 字节"));
    let kdf = KdfParams { m: le(0), t: le(1), p: le(2) };
    let max = BACKUP_KDF_MAX;
    if kdf.m > max.m || kdf.t > max.t || kdf.p > max.p || kdf.t == 0 || kdf.p == 0 || kdf.m < 8 * kdf.p {
        return Err(BackupError::Invalid);
    }
    let (header, sealed) = data.split_at(BACKUP_HEADER_LEN);
    let salt = &header[20..];
    let (_, key) = derive(password, salt, kdf).map_err(|e| BackupError::Io(e.to_string()))?;
    open(&key, sealed, header).ok_or(BackupError::AuthFailed)
}

#[cfg(test)]
mod backup_tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m: 1024, t: 1, p: 1 };

    #[test]
    fn a_backup_opens_with_its_password_only() {
        let b = backup_seal_with("correct horse", FAST, b"{\"format\":1}").unwrap();
        assert_eq!(&b[..8], BACKUP_MAGIC);
        assert_eq!(backup_open(&b, "correct horse").unwrap().as_slice(), b"{\"format\":1}");
        assert_eq!(backup_open(&b, "wrong horse"), Err(BackupError::AuthFailed));
        // 两次加密同一份内容：盐和 nonce 都是新的
        let c = backup_seal_with("correct horse", FAST, b"{\"format\":1}").unwrap();
        assert_ne!(b[20..BACKUP_HEADER_LEN], c[20..BACKUP_HEADER_LEN]);
        assert_ne!(b, c);
    }

    #[test]
    fn any_changed_byte_spoils_the_backup() {
        let b = backup_seal_with("pw-12345", FAST, b"plain text of the model").unwrap();
        for i in 0..b.len() {
            let mut x = b.clone();
            x[i] ^= 1;
            let r = backup_open(&x, "pw-12345");
            assert!(r.is_err(), "第 {i} 个字节改了照样解开");
            // 魔数和参数改了是"不是备份文件"或者口令错误；盐、nonce、密文改了是口令错误
            if i >= 20 {
                assert_eq!(r, Err(BackupError::AuthFailed), "第 {i} 个字节");
            }
        }
        assert_eq!(backup_open(&b[..b.len() - 1], "pw-12345"), Err(BackupError::AuthFailed));
        assert_eq!(backup_open(&b[..BACKUP_HEADER_LEN + 10], "pw-12345"), Err(BackupError::Invalid));
        assert_eq!(backup_open(b"MASKBAK2 not a backup at all, really not", "pw"), Err(BackupError::Invalid));
    }

    #[test]
    fn kdf_parameters_from_the_file_are_capped() {
        // 改参数的同时改不了认证：这里只看上限在算 Argon2 之前就生效（不会按 4 GiB 去分配）
        for (m, t, p) in [(64 * 1024 + 1, 1, 1), (1024, 9, 1), (1024, 1, 5), (1024, 0, 1), (1024, 1, 0), (7, 1, 1)] {
            let mut b = backup_seal_with("pw-12345", FAST, b"x").unwrap();
            b[8..12].copy_from_slice(&u32::to_le_bytes(m));
            b[12..16].copy_from_slice(&u32::to_le_bytes(t));
            b[16..20].copy_from_slice(&u32::to_le_bytes(p));
            assert_eq!(backup_open(&b, "pw-12345"), Err(BackupError::Invalid), "{m} {t} {p}");
        }
        // 上限本身能打开（本设备默认的参数在上限以内）
        let d = KdfParams::default();
        assert!(d.m <= BACKUP_KDF_MAX.m && d.t <= BACKUP_KDF_MAX.t && d.p <= BACKUP_KDF_MAX.p);
    }
}

// 这些测试用测试后端（文件）代替 TPM：只在测试构建里有（--no-default-features 时不编译）
#[cfg(all(test, feature = "insecure-test-backend"))]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m: 1024, t: 1, p: 1 };

    fn dirs(name: &str) -> (PathBuf, devkey::Backend) {
        let base = std::env::temp_dir().join(format!("privd-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        (base.join("state"), devkey::Backend::InsecureTestDir(base.join("devkey")))
    }

    /// 测试后端的目录（模拟 TPM 里的两个槽）
    fn slot(dk: &devkey::Backend, n: usize) -> PathBuf {
        match dk {
            devkey::Backend::InsecureTestDir(d) => d.join(format!("slot{n}")),
            _ => unreachable!(),
        }
    }

    fn model(active: &str) -> Model {
        let mut m = crate::load(include_str!("../../../sim/model.json")).unwrap();
        m.exit_mode.active = active.into();
        m
    }

    fn all_bytes(dir: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        for e in fs::read_dir(dir).unwrap().flatten() {
            out.extend(fs::read(e.path()).unwrap_or_default());
        }
        out
    }

    #[test]
    fn passphrase_roundtrip_and_no_plaintext_on_disk() {
        let (dir, dk) = dirs("pass");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert!(!v.initialized());
        v.init(Method::Passphrase, "correct horse").unwrap();
        v.save(&model("c2")).unwrap();
        let disk = String::from_utf8_lossy(&all_bytes(&dir)).into_owned();
        for secret in ["FDKK41s5QDHiFBfdDFmyCA==", "198.51.100.10", "c278aae8", "correct horse", "vpsa"] {
            assert!(!disk.contains(secret), "磁盘上出现了明文：{secret}");
        }
        // 重新打开：锁定，口令错误不能解锁，正确口令可以
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert!(v.initialized() && !v.unlocked());
        assert_eq!(v.load().unwrap_err(), VaultError::Locked);
        assert_eq!(v.auto_unlock().unwrap_err(), VaultError::Locked);
        assert_eq!(v.unlock("wrong").unwrap_err(), VaultError::AuthFailed);
        v.unlock("correct horse").unwrap();
        assert_eq!(v.load().unwrap().unwrap().0.exit_mode.active, "c2");
    }

    #[test]
    fn device_mode_auto_unlocks_and_needs_the_device_key() {
        let (dir, dk) = dirs("dev");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Device, "admin").unwrap();
        v.save(&model("c3")).unwrap();
        // 存储上没有设备密钥：state 目录里找不到它的任何一段
        let key = fs::read(slot(&dk, 0)).unwrap();
        let disk = all_bytes(&dir);
        assert!(!disk.windows(8).any(|w| key.windows(8).any(|k| k == w)), "设备密钥出现在存储上");
        assert!(!String::from_utf8_lossy(&disk).contains(&hex(&key)[..16]));
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.auto_unlock().unwrap();
        assert_eq!(v.load().unwrap().unwrap().0.exit_mode.active, "c3");
        // 管理员口令在设备绑定模式下只用来登录（数据密钥只被设备密钥包裹，下面拿走设备密钥以后口令也解不开）
        let v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert!(v.verify_login("admin").is_ok());
        // 只拿走存储（TPM 里没有这把密钥，例如换了一块 TPM、TPM 被清除）：解不开，口令也没用
        fs::remove_file(slot(&dk, 0)).unwrap();
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.auto_unlock().unwrap_err(), VaultError::DeviceKey(DevKeyError::Missing));
        assert_eq!(v.unlock("admin").unwrap_err(), VaultError::DeviceKey(DevKeyError::Missing));
        assert_eq!(VaultError::DeviceKey(DevKeyError::Missing).to_string(), "device_key_missing");
        // 槽里放的是别的密钥：不是给这份 keystore 的
        fs::write(slot(&dk, 0), [7u8; 32]).unwrap();
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.auto_unlock().unwrap_err(), VaultError::DeviceKey(DevKeyError::Foreign));
    }

    #[test]
    fn device_mode_needs_a_usable_tpm() {
        let (dir, dk) = dirs("notpm");
        let devkey::Backend::InsecureTestDir(d) = &dk else { unreachable!() };
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("absent"), "").unwrap();
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.device_unlock_available(), Err(Unavailable::TpmAbsent));
        assert_eq!(
            v.init(Method::Device, "pw").unwrap_err(),
            VaultError::DeviceUnlockUnavailable(Unavailable::TpmAbsent)
        );
        assert!(!v.initialized(), "失败的初始化不留下 keystore");
        assert_eq!(
            VaultError::DeviceUnlockUnavailable(Unavailable::TpmAbsent).to_string(),
            "device_unlock_unavailable: tpm_absent"
        );
        // 口令模式照常；换成设备绑定被拒绝，keystore 不变
        v.init(Method::Passphrase, "pw").unwrap();
        let before = fs::read(dir.join("keystore.json")).unwrap();
        assert!(matches!(v.rekey("pw", "pw", Method::Device, |_| {}), Err(VaultError::DeviceUnlockUnavailable(_))));
        assert_eq!(before, fs::read(dir.join("keystore.json")).unwrap());
    }

    /// 存储写不进去（这里用挡在 `.config.enc.new` 上的一个目录：临时文件名是随机的，挡临时文件挡不住，
    /// sim/tests/test_ui.py 的 test_failed_save_fails_the_transaction 也这样挡）：保存失败，已有的几代不变，
    /// 不留下临时文件（发现 39 的 A2）
    #[test]
    fn failed_save_changes_nothing_and_leaves_no_temp_file() {
        let (dir, dk) = dirs("savefail");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        v.save(&model("c1")).unwrap();
        let before = fs::read(dir.join("config.enc")).unwrap();
        fs::create_dir(dir.join(".config.enc.new")).unwrap();
        assert!(v.save(&model("c2")).is_err(), "挡住以后保存必须失败");
        assert_eq!(fs::read(dir.join("config.enc")).unwrap(), before);
        assert!(!dir.join("config.enc.1").exists());
        assert_eq!(sys::atomic_leftovers(&dir, None), Vec::<PathBuf>::new());
        fs::remove_dir(dir.join(".config.enc.new")).unwrap();
        v.save(&model("c2")).unwrap();
        assert_eq!(v.load().unwrap().unwrap().0.exit_mode.active, "c2");
    }

    /// write_atomic 的临时文件名是随机的：写到一半断电、privd 崩溃时留下的那个下次不会被覆盖，里面可能是包着
    /// 数据密钥的 keystore 或者加密的配置。紧急清除连它们一起擦掉（发现 39 的 L3）；别的文件不碰
    #[test]
    fn wipe_removes_leftover_temp_files() {
        let (dir, dk) = dirs("wipetmp");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        v.save(&model("c1")).unwrap();
        let leftovers = [".keystore.json.0123456789abcdef.tmp", ".config.enc.new.fedcba9876543210.tmp", ".x.tmp"];
        for f in leftovers {
            fs::write(dir.join(f), b"wrapped key").unwrap();
        }
        fs::write(dir.join("unrelated.tmp"), b"keep").unwrap();
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.wipe();
        for f in leftovers {
            assert!(!dir.join(f).exists(), "{f}");
        }
        assert!(dir.join("unrelated.tmp").exists(), "不是 write_atomic 的临时文件，不碰");
    }

    /// 节点的实测出口（D127）：同一把数据密钥加密；锁着读写不了；换数据密钥、紧急清除时擦掉；
    /// 文件头和附加数据和配置的不一样，互相当不了对方
    #[test]
    fn measured_file_round_trip_and_shredded_with_the_key() {
        let (dir, dk) = dirs("measured");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        v.save(&model("c1")).unwrap();
        assert!(v.load_measured().unwrap().is_none());
        v.save_measured(b"{\"n1\":{}}").unwrap();
        assert_eq!(v.load_measured().unwrap().as_deref().map(Vec::as_slice), Some(&b"{\"n1\":{}}"[..]));
        let raw = fs::read(dir.join(MEASURED_FILE)).unwrap();
        assert!(raw.starts_with(MEASURED_MAGIC) && !raw.windows(2).any(|w| w == b"n1"));
        // 拿它当配置：文件头不对，跳过；改成配置的文件头：附加数据不对，解不开
        fs::write(dir.join("config.enc"), [CONFIG_MAGIC.as_slice(), &raw[8..]].concat()).unwrap();
        assert!(v.load().unwrap().is_none());
        v.save(&model("c1")).unwrap();
        // 锁着：读写都不行
        v.lock();
        assert!(matches!(v.load_measured(), Err(VaultError::Locked)));
        assert!(matches!(v.save_measured(b"{}"), Err(VaultError::Locked)));
        v.unlock("pw").unwrap();
        assert!(v.load_measured().unwrap().is_some());
        // 换数据密钥：旧密钥加密的擦掉
        v.rekey("pw", "new-pw", Method::Passphrase, |_| {}).unwrap();
        assert!(!dir.join(MEASURED_FILE).exists());
        assert!(v.load_measured().unwrap().is_none());
        v.save_measured(b"{}").unwrap();
        // 被篡改：当成没有
        let mut b = fs::read(dir.join(MEASURED_FILE)).unwrap();
        let n = b.len();
        b[n - 1] ^= 1;
        fs::write(dir.join(MEASURED_FILE), b).unwrap();
        assert!(v.load_measured().unwrap().is_none());
        // 紧急清除：擦掉
        v.save_measured(b"{}").unwrap();
        v.wipe();
        assert!(!dir.join(MEASURED_FILE).exists());
    }

    #[test]
    fn generations_and_fallback_when_latest_is_corrupt() {
        let (dir, dk) = dirs("gens");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        for a in ["c1", "c2", "c3", "c4"] {
            v.save(&model(a)).unwrap();
        }
        assert!(dir.join("config.enc.2").exists() && !dir.join("config.enc.3").exists());
        // 篡改最新一代的一个字节：认证失败，用上一代
        let p = dir.join("config.enc");
        let mut b = fs::read(&p).unwrap();
        let n = b.len();
        b[n - 1] ^= 1;
        fs::write(&p, b).unwrap();
        let (m, i) = v.load().unwrap().unwrap();
        assert_eq!((m.exit_mode.active.as_str(), i), ("c3", 1));
    }

    #[test]
    fn rekey_uses_a_new_data_key_and_old_copies_stay_unreadable() {
        let (dir, dk) = dirs("rekey");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "old").unwrap();
        v.save(&model("c2")).unwrap();
        // 攻击者事先拷走了旧的 keystore 和密文
        let old_ks = fs::read(dir.join("keystore.json")).unwrap();
        let old_cfg = fs::read(dir.join("config.enc")).unwrap();

        assert_eq!(v.rekey("wrong", "new", Method::Passphrase, |_| {}).unwrap_err(), VaultError::AuthFailed);
        v.rekey("old", "new", Method::Passphrase, |_| {}).unwrap();
        assert_eq!(v.load().unwrap().unwrap().0.exit_mode.active, "c2");
        assert!(!dir.join("config.enc.1").exists(), "旧 DEK 加密的几代应该被擦掉");

        let mut v2 = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v2.unlock("old").unwrap_err(), VaultError::AuthFailed);
        v2.unlock("new").unwrap();
        // 新 DEK 解不开旧密文
        let aad = v2.config_aad().unwrap();
        assert!(open(v2.dek.as_ref().unwrap(), &old_cfg[CONFIG_MAGIC.len()..], &aad).is_none());
        // 旧 keystore + 旧口令能解开旧密文：这就是为什么旧副本必须擦掉（磨损均衡下不保证，T18）
        assert_ne!(old_ks, fs::read(dir.join("keystore.json")).unwrap());

        // 换成设备绑定：槽 0
        v2.rekey("new", "new", Method::Device, |_| {}).unwrap();
        assert!(slot(&dk, 0).exists() && !slot(&dk, 1).exists());
        let mut v3 = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v3.auto_unlock().unwrap();
        assert_eq!(v3.load().unwrap().unwrap().0.exit_mode.active, "c2");
        // 设备绑定下换口令：新密钥在槽 1，旧槽 0 删掉；拷走的旧 keystore 指着的槽 0 已经没了
        let ks_dev0 = fs::read(dir.join("keystore.json")).unwrap();
        let key0 = fs::read(slot(&dk, 0)).unwrap();
        v3.rekey("new", "newer", Method::Device, |_| {}).unwrap();
        assert!(!slot(&dk, 0).exists() && slot(&dk, 1).exists());
        assert_ne!(key0, fs::read(slot(&dk, 1)).unwrap());
        let mut v4 = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v4.auto_unlock().unwrap();
        assert_eq!(v4.load().unwrap().unwrap().0.exit_mode.active, "c2");
        fs::write(dir.join("keystore.json"), &ks_dev0).unwrap();
        let mut old = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(old.auto_unlock().unwrap_err(), VaultError::DeviceKey(DevKeyError::Missing));
        // 换回口令：两个槽都删掉
        v4.rekey("newer", "newer", Method::Passphrase, |_| {}).unwrap();
        assert!(!slot(&dk, 0).exists() && !slot(&dk, 1).exists());
    }

    #[test]
    fn leftover_slots_are_tidied_at_start() {
        let (dir, dk) = dirs("tidy");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Device, "pw").unwrap();
        // 换口令做到一半断了电：另一个槽里放了新密钥，keystore 还指着旧槽
        dk.create(1).unwrap();
        let v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.tidy_device_slots(), vec![1]);
        assert!(slot(&dk, 0).exists() && !slot(&dk, 1).exists());
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.auto_unlock().unwrap();
        // 没有 keystore（例如重刷了存储）：两个槽都没人用，都删
        fs::remove_file(dir.join("keystore.json")).unwrap();
        dk.create(1).unwrap();
        let v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.tidy_device_slots(), vec![0, 1]);
    }

    #[test]
    fn wipe_returns_to_first_boot() {
        let (dir, dk) = dirs("wipe");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Device, "pw").unwrap();
        v.save(&model("c2")).unwrap();
        v.save(&model("c3")).unwrap();
        let old_ks = fs::read(dir.join("keystore.json")).unwrap();
        let old_cfg = fs::read(dir.join("config.enc")).unwrap();
        assert_eq!(v.wipe(), WipeReport::default());
        assert!(!v.initialized() && !v.unlocked());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "state 目录应该空了");
        assert!(!slot(&dk, 0).exists(), "设备密钥也要删掉");
        let v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert!(!v.initialized());
        // 清除之前拷走的 keystore 和配置放回来：同一台设备也解不开了（设备密钥没了）
        fs::write(dir.join("keystore.json"), old_ks).unwrap();
        fs::write(dir.join("config.enc"), old_cfg).unwrap();
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.auto_unlock().unwrap_err(), VaultError::DeviceKey(DevKeyError::Missing));
    }

    #[test]
    fn wipe_completes_and_says_so_when_the_tpm_step_fails() {
        let (dir, dk) = dirs("wipe-fail");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Device, "pw").unwrap();
        v.save(&model("c2")).unwrap();
        let devkey::Backend::InsecureTestDir(d) = &dk else { unreachable!() };
        fs::write(d.join("fail-destroy"), "").unwrap();
        let r = v.wipe();
        assert!(r.device_key_remaining, "{r:?}");
        assert_eq!(r.device_key_error.as_deref(), Some("tpm_error"));
        assert!(!v.initialized());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "文件照样擦掉");
        // 口令模式、没有 TPM：没有设备密钥可删，不算剩下
        let (dir, dk) = dirs("wipe-notpm");
        let devkey::Backend::InsecureTestDir(d) = &dk else { unreachable!() };
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("absent"), "").unwrap();
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        assert_eq!(v.wipe(), WipeReport::default());
    }

    fn on_disk(dir: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join("keystore.json")).unwrap()).unwrap()
    }

    fn duress_fields(j: &serde_json::Value) -> (serde_json::Value, serde_json::Value, serde_json::Value) {
        (j["duress_salt"].clone(), j["duress_verifier"].clone(), j["duress_kdf"].clone())
    }

    #[test]
    fn keystore_hides_whether_duress_is_set() {
        let (dir, dk) = dirs("duress");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "pw").unwrap();
        let ks = on_disk(&dir);
        assert_eq!(ks["duress_verifier"].as_str().unwrap().len(), 64);
        assert_eq!(ks["duress_salt"].as_str().unwrap().len(), 32);
        assert_eq!(ks["duress_kdf"], serde_json::to_value(FAST).unwrap());
        let keys = |j: &serde_json::Value| j.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        // 设上、删掉：字段一样多、一样长，KDF 参数都是此刻的
        v.set_duress("pw", Some("duress horse")).unwrap();
        let set = on_disk(&dir);
        assert_eq!(keys(&set), keys(&ks));
        assert_eq!(set["duress_verifier"].as_str().unwrap().len(), 64);
        assert_eq!(set["duress_kdf"], ks["duress_kdf"]);
        v.set_duress("pw", None).unwrap();
        let cleared = on_disk(&dir);
        assert_eq!(keys(&cleared), keys(&ks));
        assert_ne!(duress_fields(&cleared), duress_fields(&set), "删掉时换成新的随机占位");
        assert_ne!(duress_fields(&cleared), duress_fields(&ks));
        // 换口令、换解锁方式：设了和没设一样，胁迫口令的位置原样带过去
        for duress in [None, Some("duress horse")] {
            v.set_duress("pw", duress).unwrap();
            let before = duress_fields(&on_disk(&dir));
            v.rekey("pw", "pw2", Method::Device, |_| {}).unwrap();
            v.rekey("pw2", "pw", Method::Passphrase, |_| {}).unwrap();
            assert_eq!(duress_fields(&on_disk(&dir)), before, "{duress:?}");
        }
        assert_eq!(v.verify_login("duress horse").unwrap_err(), VaultError::Duress, "换过口令以后照样是胁迫口令");
        // 旧的 keystore 没有 duress_kdf：按 kdf 算
        let mut old = on_disk(&dir);
        old.as_object_mut().unwrap().remove("duress_kdf");
        fs::write(dir.join("keystore.json"), serde_json::to_vec(&old).unwrap()).unwrap();
        let v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(v.verify_login("duress horse").unwrap_err(), VaultError::Duress);
        assert!(v.verify_login("pw").is_ok());
    }

    #[test]
    fn duress_password_outcomes() {
        let (dir, dk) = dirs("duress-outcomes");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "correct horse").unwrap();
        v.save(&model("c2")).unwrap();
        // 设置要管理员口令；输错是 AuthFailed，什么都不改
        let before = fs::read(dir.join("keystore.json")).unwrap();
        assert_eq!(v.set_duress("wrong", Some("duress horse")).unwrap_err(), VaultError::AuthFailed);
        assert_eq!(fs::read(dir.join("keystore.json")).unwrap(), before);
        v.set_duress("correct horse", Some("duress horse")).unwrap();
        assert!(v.verify_login("correct horse").is_ok());
        assert_eq!(v.verify_login("duress horse").unwrap_err(), VaultError::Duress);
        assert_eq!(v.verify_login("wrong").unwrap_err(), VaultError::AuthFailed);
        assert_eq!(VaultError::Duress.to_string(), "auth_failed", "对外和口令不对一样");
        // 所有要管理员口令的地方都认胁迫口令：解锁、换口令、再设一次；都不改任何东西
        let before = fs::read(dir.join("keystore.json")).unwrap();
        assert_eq!(v.set_duress("duress horse", None).unwrap_err(), VaultError::Duress);
        assert_eq!(v.rekey("duress horse", "new horse", Method::Passphrase, |_| {}).unwrap_err(), VaultError::Duress);
        let mut locked = Vault::open(&dir, dk.clone(), FAST).unwrap();
        assert_eq!(locked.unlock("duress horse").unwrap_err(), VaultError::Duress);
        assert!(!locked.unlocked());
        assert_eq!(fs::read(dir.join("keystore.json")).unwrap(), before);
        // 新的管理员口令不能是胁迫口令
        assert_eq!(
            v.rekey("correct horse", "duress horse", Method::Passphrase, |_| {}).unwrap_err(),
            VaultError::PasswordIsDuress
        );
        assert_eq!(fs::read(dir.join("keystore.json")).unwrap(), before);
        assert_eq!(v.load().unwrap().unwrap().0.exit_mode.active, "c2");
        // 删掉以后它就是普通的错误口令
        v.set_duress("correct horse", None).unwrap();
        assert_eq!(v.verify_login("duress horse").unwrap_err(), VaultError::AuthFailed);
    }

    #[test]
    fn begin_wipe_destroys_everything_but_keeps_the_state_in_memory() {
        for method in [Method::Device, Method::Passphrase] {
            let (dir, dk) = dirs(&format!("begin-wipe-{method:?}"));
            let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
            v.init(method, "correct horse").unwrap();
            v.set_duress("correct horse", Some("duress horse")).unwrap();
            v.save(&model("c2")).unwrap();
            v.save_measured(b"measured").unwrap();
            assert_eq!(v.begin_wipe(), WipeReport::default());
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "{method:?}：存储里马上什么都没有");
            assert!(!slot(&dk, 0).exists() && !slot(&dk, 1).exists(), "设备密钥马上删掉");
            // 内存里：还算初始化过、解锁方式不变（状态和回复跟口令不对时一样），但数据密钥没了，什么口令都对不上
            assert!(v.initialized() && v.wiping() && !v.unlocked());
            assert_eq!(v.method(), Some(method));
            for pw in ["correct horse", "duress horse", "wrong"] {
                assert_eq!(v.verify_login(pw).unwrap_err(), VaultError::AuthFailed, "{pw}");
            }
            assert!(v.save(&model("c3")).is_err(), "不再写配置");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
            assert_eq!(v.wipe(), WipeReport::default(), "收尾时再删一遍，已经没有的不算失败");
            assert!(!v.initialized() && !v.wiping());
        }
    }

    #[test]
    fn login_checks_compute_argon2_twice_whatever_the_outcome() {
        let (dir, dk) = dirs("duress-count");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "correct horse").unwrap();
        let runs = || KDF_RUNS.with(|c| c.get());
        for (pw, ok) in [("correct horse", true), ("wrong horse", false), ("", false)] {
            let before = runs();
            assert_eq!(v.verify_login(pw).is_ok(), ok, "{pw}");
            assert_eq!(runs() - before, 2, "{pw}：管理员口令和胁迫口令的位置各算一次");
        }
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        let before = runs();
        assert_eq!(v.unlock("wrong horse").unwrap_err(), VaultError::AuthFailed);
        v.unlock("correct horse").unwrap();
        assert_eq!(runs() - before, 4, "解锁也是两次");
        // 换口令、设置胁迫口令的检查也是两次（口令不对时不再往下算）
        let before = runs();
        assert_eq!(v.rekey("x", "new horse", Method::Passphrase, |_| {}).unwrap_err(), VaultError::AuthFailed);
        assert_eq!(v.set_duress("x", Some("duress horse")).unwrap_err(), VaultError::AuthFailed);
        assert_eq!(runs() - before, 4);
    }

    #[test]
    fn duress_placeholder_looks_like_a_real_duress_slot() {
        let (dir, dk) = dirs("duress-shape");
        let mut v = Vault::open(&dir, dk.clone(), FAST).unwrap();
        v.init(Method::Passphrase, "correct horse").unwrap();
        let shape = |ks: &KeyStore| {
            let j = serde_json::to_value(ks).unwrap();
            j.as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().map(|s| (s.len(), s.bytes().all(|b| b.is_ascii_hexdigit())))))
                .collect::<Vec<_>>()
        };
        let placeholder = v.ks.clone().unwrap();
        // 格式给胁迫口令留的位置：和管理员口令一样的盐和校验值。真的设上一个胁迫口令时会是这样
        let mut real = placeholder.clone();
        let salt: [u8; 16] = random();
        let (dv, _) = derive("duress horse", &salt, FAST).unwrap();
        real.duress_salt = hex(&salt);
        real.duress_verifier = hex(dv.as_ref());
        assert_eq!(shape(&placeholder), shape(&real), "看不出设没设胁迫口令");
        assert_eq!(placeholder.duress_salt.len(), placeholder.salt.len());
        assert_eq!(placeholder.duress_verifier.len(), placeholder.verifier.len());
        // 占位永远对不上：用占位的盐算出来的值和占位的校验值不一样
        assert!(v.verify_login("correct horse").is_ok());
        let on_disk: KeyStore = serde_json::from_slice(&fs::read(dir.join("keystore.json")).unwrap()).unwrap();
        assert_eq!(shape(&on_disk), shape(&real));
    }
}
