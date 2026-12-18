//! 设备绑定模式的设备密钥（DESIGN.md §11.7、D77、D81）。
//!
//! 设备密钥是 32 字节随机数，用来包裹数据密钥（vault.rs）。它只存在 TPM 2.0 的一个 NV 索引里，
//! 从不写盘：只拿走（或整盘复制）存储，配置永远解不开；紧急清除时删掉这个索引，密钥就彻底没了，
//! 和闪存的磨损均衡无关。
//!
//! 两个索引轮流用（"槽"）：换口令、换方式时先在另一个槽里放新密钥，keystore 换成指向新槽以后再删掉
//! 旧槽。中途断电时，keystore 指向的那个槽总是完整的；没有被 keystore 指着的槽在下次启动时删掉。
//!
//! 索引的属性见 `tpm::KEY_ATTRS`：authValue 为空、没有 PCR 策略（D81：还没有可信启动，绑 PCR 会让
//! 固件升级把设备锁死）。所以能访问这块 TPM 的人（运行中设备上的 root、拿到整台设备另起一个系统的人）
//! 都读得出它；它挡住的是只拿走存储的人。
//!
//! 后端：
//! - `Tpm`：真机，/dev/tpmrm0
//! - `InsecureTestDir`：只给模拟环境用（那里没有 TPM），密钥放在一个目录的文件里，等于没有保护。
//!   只在打开 `insecure-test-backend` 特性时才编进来；固件用 `--no-default-features` 编译，
//!   设备上的 privd 根本没有这个后端

use crate::tpm::{self, DevTpm, Tpm, TpmError};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

/// 两个槽的 NV 索引（owner 范围 0x01000000–0x013FFFFF 以内）
pub const SLOT_INDEX: [u32; 2] = [0x0130_6D61, 0x0130_6D62];
const KEY_LEN: u16 = 32;

#[derive(Debug, Clone)]
pub enum Backend {
    Tpm(PathBuf),
    #[cfg(feature = "insecure-test-backend")]
    InsecureTestDir(PathBuf),
}

/// 为什么不能用设备绑定（给界面的码）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// 没有 TPM（设备节点不存在）
    TpmAbsent,
    /// 不是 TPM 2.0
    TpmNot20,
    /// owner 层设过口令：privd 定义不了索引
    TpmOwnerAuthSet,
    /// TPM 处于失败模式、读写出错
    TpmError(String),
}

impl Unavailable {
    /// 给界面的码（状态里的 device_unlock_reason）
    pub fn code(&self) -> String {
        self.to_string()
    }
}

impl std::fmt::Display for Unavailable {
    /// 只有码，没有细节（TPM 出错的细节在日志里）
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unavailable::TpmAbsent => write!(f, "tpm_absent"),
            Unavailable::TpmNot20 => write!(f, "tpm_not_2_0"),
            Unavailable::TpmOwnerAuthSet => write!(f, "tpm_owner_auth_set"),
            Unavailable::TpmError(_) => write!(f, "tpm_error"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevKeyError {
    /// 槽里没有密钥（TPM 被清除过、换了一块 TPM、存储被挪到了别的设备上）
    Missing,
    /// 槽里的索引不是我们定义的那种（属性或大小不对）：不用它
    Foreign,
    /// TPM 的 NV 空间满了
    NoSpace,
    Unavailable(Unavailable),
}

impl std::fmt::Display for DevKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DevKeyError::Missing => write!(f, "device_key_missing"),
            DevKeyError::Foreign => write!(f, "device_key_foreign"),
            DevKeyError::NoSpace => write!(f, "tpm_nv_space"),
            DevKeyError::Unavailable(Unavailable::TpmError(e)) => write!(f, "tpm_error: {e}"),
            DevKeyError::Unavailable(u) => write!(f, "{u}"),
        }
    }
}

fn tpm_err(e: TpmError) -> DevKeyError {
    match e {
        TpmError::Rc(rc) if tpm::rc_base(rc) == tpm::TPM_RC_NV_SPACE => DevKeyError::NoSpace,
        e if tpm::is_missing(&e) => DevKeyError::Missing,
        e => DevKeyError::Unavailable(Unavailable::TpmError(e.to_string())),
    }
}

impl Backend {
    /// 写进状态、日志里的名字
    pub fn name(&self) -> &'static str {
        match self {
            Backend::Tpm(_) => "tpm",
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(_) => "insecure-test-dir",
        }
    }

    fn open(&self) -> Result<Tpm<DevTpm>, DevKeyError> {
        match self {
            Backend::Tpm(path) => {
                if !path.exists() {
                    return Err(DevKeyError::Unavailable(Unavailable::TpmAbsent));
                }
                DevTpm::open(path)
                    .map(Tpm::new)
                    .map_err(|e| DevKeyError::Unavailable(Unavailable::TpmError(e.to_string())))
            }
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(_) => unreachable!("测试后端不经过 TPM"),
        }
    }

    /// 能不能用设备绑定：有 TPM 2.0、owner 层没有口令
    pub fn probe(&self) -> Result<(), Unavailable> {
        match self {
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(dir) => {
                // 模拟环境测"没有 TPM"：目录里放一个 absent 文件
                if dir.join("absent").exists() {
                    Err(Unavailable::TpmAbsent)
                } else {
                    Ok(())
                }
            }
            Backend::Tpm(_) => {
                let mut t = self.open().map_err(|e| match e {
                    DevKeyError::Unavailable(u) => u,
                    other => Unavailable::TpmError(other.to_string()),
                })?;
                let h = t.health().map_err(|e| Unavailable::TpmError(e.to_string()))?;
                if !h.family_2_0 {
                    Err(Unavailable::TpmNot20)
                } else if h.owner_auth_set {
                    Err(Unavailable::TpmOwnerAuthSet)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// 槽号对应的 TPM NV 索引（越界视作非法/外来槽，避免损坏的 keystore 触发下标 panic）
    fn slot_index(slot: usize) -> Result<u32, DevKeyError> {
        SLOT_INDEX.get(slot).copied().ok_or(DevKeyError::Foreign)
    }

    /// 在槽里放一把新的密钥：槽里原来有东西就先删掉；定义索引、写入、加写锁。返回这把密钥
    pub fn create(&self, slot: usize) -> Result<Key, DevKeyError> {
        let idx = Self::slot_index(slot)?;
        let mut key: Key = Zeroizing::new([0u8; 32]);
        crate::rand_bytes(key.as_mut());
        match self {
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(dir) => {
                if dir.join("absent").exists() {
                    return Err(DevKeyError::Unavailable(Unavailable::TpmAbsent));
                }
                std::fs::create_dir_all(dir)
                    .map_err(|e| DevKeyError::Unavailable(Unavailable::TpmError(e.to_string())))?;
                super::sys::write_atomic(&dir.join(format!("slot{slot}")), key.as_ref(), 0o600)
                    .map_err(|e| DevKeyError::Unavailable(Unavailable::TpmError(e)))?;
            }
            Backend::Tpm(_) => {
                let mut t = self.open()?;
                match t.nv_undefine(idx) {
                    Ok(()) => {}
                    Err(e) if tpm::is_missing(&e) => {}
                    Err(e) => return Err(tpm_err(e)),
                }
                t.nv_define(idx, KEY_LEN, tpm::KEY_ATTRS).map_err(tpm_err)?;
                let written = t.nv_write(idx, key.as_ref()).and_then(|_| t.nv_write_lock(idx));
                if let Err(e) = written {
                    let _ = t.nv_undefine(idx);
                    return Err(tpm_err(e));
                }
            }
        }
        Ok(key)
    }

    /// 读出槽里的密钥（只在内存里）
    pub fn read(&self, slot: usize) -> Result<Key, DevKeyError> {
        let idx = Self::slot_index(slot)?;
        let mut key: Key = Zeroizing::new([0u8; 32]);
        match self {
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(dir) => {
                if dir.join("absent").exists() {
                    return Err(DevKeyError::Unavailable(Unavailable::TpmAbsent));
                }
                let b =
                    Zeroizing::new(std::fs::read(dir.join(format!("slot{slot}"))).map_err(|_| DevKeyError::Missing)?);
                if b.len() != 32 {
                    return Err(DevKeyError::Foreign);
                }
                key.copy_from_slice(&b);
            }
            Backend::Tpm(_) => {
                let mut t = self.open()?;
                let p = t.nv_read_public(idx).map_err(tpm_err)?;
                if p.index != idx
                    || p.name_alg != tpm::TPM_ALG_SHA256
                    || p.attributes & !tpm::STATE_ATTRS != tpm::KEY_ATTRS
                    || p.data_size != KEY_LEN
                    || !p.auth_policy.is_empty()
                    || p.attributes & tpm::TPMA_NV_WRITTEN == 0
                    || p.attributes & tpm::TPMA_NV_WRITELOCKED == 0
                {
                    return Err(DevKeyError::Foreign);
                }
                let b = t.nv_read(idx, KEY_LEN).map_err(tpm_err)?;
                if b.len() != 32 {
                    return Err(DevKeyError::Foreign);
                }
                key.copy_from_slice(&b);
            }
        }
        Ok(key)
    }

    /// 删掉槽里的密钥。槽本来就是空的返回 Ok(false)
    pub fn destroy(&self, slot: usize) -> Result<bool, DevKeyError> {
        let idx = Self::slot_index(slot)?;
        match self {
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(dir) => {
                let p = dir.join(format!("slot{slot}"));
                if !p.exists() {
                    return Ok(false);
                }
                if dir.join("fail-destroy").exists() {
                    // 模拟环境测"TPM 那一步失败时紧急清除照样完成"
                    return Err(DevKeyError::Unavailable(Unavailable::TpmError("测试：删不掉".into())));
                }
                super::vault::shred(&p);
                Ok(true)
            }
            Backend::Tpm(_) => {
                let mut t = self.open()?;
                match t.nv_undefine(idx) {
                    Ok(()) => Ok(true),
                    Err(e) if tpm::is_missing(&e) => Ok(false),
                    Err(e) => Err(tpm_err(e)),
                }
            }
        }
    }

    /// 槽里有没有东西（不读内容）
    pub fn present(&self, slot: usize) -> Result<bool, DevKeyError> {
        let idx = Self::slot_index(slot)?;
        match self {
            #[cfg(feature = "insecure-test-backend")]
            Backend::InsecureTestDir(dir) => Ok(dir.join(format!("slot{slot}")).exists()),
            Backend::Tpm(_) => {
                let mut t = self.open()?;
                match t.nv_read_public(idx) {
                    Ok(_) => Ok(true),
                    Err(e) if tpm::is_missing(&e) => Ok(false),
                    Err(e) => Err(tpm_err(e)),
                }
            }
        }
    }
}
