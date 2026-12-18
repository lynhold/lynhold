//! 和 TPM 2.0 直接说话（DESIGN.md §11.7、D81）：设备绑定模式的设备密钥放在 TPM 的一个 NV 索引里。
//!
//! 不用 tpm2-tss / tpm2-tools：privd 以 root 运行，是安全上最要紧的进程，只需要下面几条命令，
//! 自己按 TPM 2.0 规范（Part 2、Part 3）拼命令、解析回复，经内核的资源管理器 /dev/tpmrm0 收发
//! （它替我们管会话和上下文，多个进程同时用 TPM 也不会互相踩）。
//!
//! 用到的命令（全部只用口令会话 TPM_RS_PW，口令为空）：
//! - `TPM2_GetCapability`：TPM 是不是 2.0、owner 口令有没有被设过（ownerAuthSet）、
//!   是否处于字典攻击锁定（inLockout，只记录，NV 索引带 NO_DA 不受它影响）、已定义的 NV 索引
//! - `TPM2_NV_ReadPublic`：核对已有的索引就是我们定义的那种（属性、大小），不是别人抢先定义的
//! - `TPM2_NV_DefineSpace`（owner 授权）、`TPM2_NV_UndefineSpace`（owner 授权）
//! - `TPM2_NV_Write`、`TPM2_NV_WriteLock`、`TPM2_NV_Read`（索引自己的授权，authValue 为空）
//!
//! 读出来的密钥只在内存里（Zeroizing），用完清零，从不写盘。

use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;

pub const TPM_CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
pub const TPM_CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
pub const TPM_CC_NV_WRITE: u32 = 0x0000_0137;
pub const TPM_CC_NV_WRITE_LOCK: u32 = 0x0000_0138;
pub const TPM_CC_NV_READ: u32 = 0x0000_014E;
pub const TPM_CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;

pub const TPM_RH_OWNER: u32 = 0x4000_0001;
/// 口令会话
pub const TPM_RS_PW: u32 = 0x4000_0009;
pub const TPM_ALG_SHA256: u16 = 0x000B;

pub const TPM_CAP_HANDLES: u32 = 0x0000_0001;
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
/// "2.0"
pub const TPM_PT_FAMILY_INDICATOR: u32 = 0x100;
pub const TPM_PT_PERMANENT: u32 = 0x200;
pub const TPM_HT_NV_INDEX_FIRST: u32 = 0x0100_0000;

/// TPMA_PERMANENT
pub const PERMANENT_OWNER_AUTH_SET: u32 = 1 << 0;
pub const PERMANENT_IN_LOCKOUT: u32 = 1 << 9;

/// TPMA_NV
pub const TPMA_NV_AUTHWRITE: u32 = 1 << 2;
pub const TPMA_NV_WRITELOCKED: u32 = 1 << 11;
pub const TPMA_NV_WRITEDEFINE: u32 = 1 << 13;
pub const TPMA_NV_AUTHREAD: u32 = 1 << 18;
pub const TPMA_NV_NO_DA: u32 = 1 << 25;
pub const TPMA_NV_WRITTEN: u32 = 1 << 29;

/// 设备密钥索引的属性：普通索引（TPM_NT_ORDINARY），用索引自己的授权读写（authValue 为空），
/// 写一次以后加写锁、直到被删除都不能再写（WRITEDEFINE + NV_WriteLock），不参与字典攻击保护
/// （NO_DA：授权失败不计数，TPM 处于锁定状态时也照样能读）。不带 PCR 策略（D81）。
pub const KEY_ATTRS: u32 = TPMA_NV_AUTHWRITE | TPMA_NV_WRITEDEFINE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA;
/// 属性里由 TPM 自己维护的状态位（写过、加了写锁），核对属性时不看
pub const STATE_ATTRS: u32 = TPMA_NV_WRITTEN | TPMA_NV_WRITELOCKED;

// 回复码（Part 2 §6.6）。格式一（第 7 位是 1）的错误还带着是第几个参数、句柄、会话，比较前先去掉
pub const TPM_RC_SUCCESS: u32 = 0x000;
pub const TPM_RC_INITIALIZE: u32 = 0x100;
pub const TPM_RC_FAILURE: u32 = 0x101;
pub const TPM_RC_NV_RANGE: u32 = 0x146;
pub const TPM_RC_NV_LOCKED: u32 = 0x148;
pub const TPM_RC_NV_AUTHORIZATION: u32 = 0x149;
pub const TPM_RC_NV_UNINITIALIZED: u32 = 0x14A;
pub const TPM_RC_NV_SPACE: u32 = 0x14B;
pub const TPM_RC_NV_DEFINED: u32 = 0x14C;
pub const TPM_RC_YIELDED: u32 = 0x908;
pub const TPM_RC_TESTING: u32 = 0x90A;
pub const TPM_RC_NV_RATE: u32 = 0x920;
pub const TPM_RC_LOCKOUT: u32 = 0x921;
pub const TPM_RC_RETRY: u32 = 0x922;
pub const TPM_RC_NV_UNAVAILABLE: u32 = 0x923;
/// 格式一的错误号（去掉参数号以后）
pub const TPM_RC_HANDLE: u32 = 0x08B;
pub const TPM_RC_AUTH_FAIL: u32 = 0x08E;
pub const TPM_RC_BAD_AUTH: u32 = 0x0A2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmError {
    /// 打不开设备、读写失败
    Io(String),
    /// TPM 回了错误码（原始值）
    Rc(u32),
    /// 回复的格式不对
    Malformed(&'static str),
}

impl std::fmt::Display for TpmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TpmError::Io(e) => write!(f, "TPM 读写失败：{e}"),
            TpmError::Rc(rc) => write!(f, "TPM 回复码 {rc:#x}（{}）", rc_name(*rc)),
            TpmError::Malformed(w) => write!(f, "TPM 回复的格式不对：{w}"),
        }
    }
}

/// 回复码的基本部分：格式一的错误去掉参数、句柄、会话号（只留第 0–5 位和第 7 位）
pub fn rc_base(rc: u32) -> u32 {
    if rc & 0x80 != 0 {
        rc & 0xBF
    } else {
        rc
    }
}

pub fn rc_name(rc: u32) -> &'static str {
    match rc_base(rc) {
        TPM_RC_SUCCESS => "SUCCESS",
        TPM_RC_INITIALIZE => "INITIALIZE",
        TPM_RC_FAILURE => "FAILURE",
        TPM_RC_NV_RANGE => "NV_RANGE",
        TPM_RC_NV_LOCKED => "NV_LOCKED",
        TPM_RC_NV_AUTHORIZATION => "NV_AUTHORIZATION",
        TPM_RC_NV_UNINITIALIZED => "NV_UNINITIALIZED",
        TPM_RC_NV_SPACE => "NV_SPACE",
        TPM_RC_NV_DEFINED => "NV_DEFINED",
        TPM_RC_YIELDED => "YIELDED",
        TPM_RC_TESTING => "TESTING",
        TPM_RC_NV_RATE => "NV_RATE",
        TPM_RC_LOCKOUT => "LOCKOUT",
        TPM_RC_RETRY => "RETRY",
        TPM_RC_NV_UNAVAILABLE => "NV_UNAVAILABLE",
        TPM_RC_HANDLE => "HANDLE",
        TPM_RC_AUTH_FAIL => "AUTH_FAIL",
        TPM_RC_BAD_AUTH => "BAD_AUTH",
        _ => "其他",
    }
}

/// 这个错误是"索引不存在"吗（NV_Read、NV_ReadPublic、NV_UndefineSpace 对不存在的索引回 HANDLE）
pub fn is_missing(e: &TpmError) -> bool {
    matches!(e, TpmError::Rc(rc) if rc_base(*rc) == TPM_RC_HANDLE)
}

/// 收发一条命令。真机上是 /dev/tpmrm0；测试里可以换成别的（例如 swtpm 的 TCP 端口、录好的回复）。
pub trait Transport {
    fn transmit(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError>;
}

/// 内核的 TPM 资源管理器（/dev/tpmrm0）：写一条命令，读一条完整的回复
pub struct DevTpm {
    f: std::fs::File,
}

impl DevTpm {
    pub fn open(path: &std::path::Path) -> Result<DevTpm, TpmError> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(|f| DevTpm { f })
            .map_err(|e| TpmError::Io(format!("{}：{e}", path.display())))
    }
}

impl Transport for DevTpm {
    fn transmit(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        self.f.write_all(cmd).map_err(|e| TpmError::Io(e.to_string()))?;
        // 回复最多 4096 字节（TPM_PT_MAX_RESPONSE_SIZE 一般是 4096），内核一次 read 给完整的一条
        let mut buf = vec![0u8; 4096];
        let n = self.f.read(&mut buf).map_err(|e| TpmError::Io(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }
}

/// 一个 NV 索引的公开信息（TPMS_NV_PUBLIC）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvPublic {
    pub index: u32,
    pub name_alg: u16,
    pub attributes: u32,
    pub auth_policy: Vec<u8>,
    pub data_size: u16,
}

// ---------------- 拼命令 ----------------

struct Cmd {
    b: Vec<u8>,
}

impl Cmd {
    fn new(tag: u16, cc: u32) -> Cmd {
        // 一次分配够：NV_Write 的命令里有密钥，拼的时候 Vec 重新分配会在释放掉的内存里留下一份
        // 没清零的副本（最长的命令 NV_Write 是 67 字节）
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]); // 总长度，最后填
        b.extend_from_slice(&cc.to_be_bytes());
        Cmd { b }
    }
    fn u8(mut self, v: u8) -> Cmd {
        self.b.push(v);
        self
    }
    fn u16(mut self, v: u16) -> Cmd {
        self.b.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u32(mut self, v: u32) -> Cmd {
        self.b.extend_from_slice(&v.to_be_bytes());
        self
    }
    /// TPM2B：两字节长度加内容
    fn b2(mut self, v: &[u8]) -> Cmd {
        self.b.extend_from_slice(&(v.len() as u16).to_be_bytes());
        self.b.extend_from_slice(v);
        self
    }
    /// 授权区：一个口令会话（TPM_RS_PW），nonce 为空，属性 0，口令为空
    fn pw_session(self) -> Cmd {
        // TPMS_AUTH_COMMAND：句柄 4 + nonce 2 + 属性 1 + hmac 2 = 9 字节
        self.u32(9).u32(TPM_RS_PW).b2(&[]).u8(0).b2(&[])
    }
    fn done(mut self) -> Vec<u8> {
        let n = self.b.len() as u32;
        self.b[2..6].copy_from_slice(&n.to_be_bytes());
        self.b
    }
}

pub fn cmd_get_capability(cap: u32, property: u32, count: u32) -> Vec<u8> {
    Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_GET_CAPABILITY).u32(cap).u32(property).u32(count).done()
}

pub fn cmd_nv_read_public(index: u32) -> Vec<u8> {
    Cmd::new(TPM_ST_NO_SESSIONS, TPM_CC_NV_READ_PUBLIC).u32(index).done()
}

/// NV_DefineSpace：owner 授权（口令会话，owner 口令为空），新索引的 authValue 为空、没有策略
pub fn cmd_nv_define_space(index: u32, size: u16, attributes: u32) -> Vec<u8> {
    // TPMS_NV_PUBLIC：索引 4 + nameAlg 2 + 属性 4 + authPolicy（空）2 + dataSize 2 = 14
    Cmd::new(TPM_ST_SESSIONS, TPM_CC_NV_DEFINE_SPACE)
        .u32(TPM_RH_OWNER)
        .pw_session()
        .b2(&[]) // auth：新索引的 authValue，空
        .u16(14)
        .u32(index)
        .u16(TPM_ALG_SHA256)
        .u32(attributes)
        .b2(&[])
        .u16(size)
        .done()
}

pub fn cmd_nv_undefine_space(index: u32) -> Vec<u8> {
    Cmd::new(TPM_ST_SESSIONS, TPM_CC_NV_UNDEFINE_SPACE).u32(TPM_RH_OWNER).u32(index).pw_session().done()
}

/// NV_Write：用索引自己的授权（authHandle = 索引），从偏移 0 写
pub fn cmd_nv_write(index: u32, data: &[u8]) -> Vec<u8> {
    Cmd::new(TPM_ST_SESSIONS, TPM_CC_NV_WRITE).u32(index).u32(index).pw_session().b2(data).u16(0).done()
}

pub fn cmd_nv_write_lock(index: u32) -> Vec<u8> {
    Cmd::new(TPM_ST_SESSIONS, TPM_CC_NV_WRITE_LOCK).u32(index).u32(index).pw_session().done()
}

pub fn cmd_nv_read(index: u32, size: u16) -> Vec<u8> {
    Cmd::new(TPM_ST_SESSIONS, TPM_CC_NV_READ).u32(index).u32(index).pw_session().u16(size).u16(0).done()
}

// ---------------- 解析回复 ----------------

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TpmError> {
        let end = self.i.checked_add(n).ok_or(TpmError::Malformed("回复太短"))?;
        let s = self.b.get(self.i..end).ok_or(TpmError::Malformed("回复太短"))?;
        self.i = end;
        Ok(s)
    }
    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.i)
    }
    fn u8(&mut self) -> Result<u8, TpmError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, TpmError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, TpmError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn b2(&mut self) -> Result<&'a [u8], TpmError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// 检查回复头，返回参数区（带会话的回复先跳过 parameterSize）。错误码原样带回
fn response_params(rsp: &[u8], sessions: bool) -> Result<&[u8], TpmError> {
    let mut r = Rd { b: rsp, i: 0 };
    let tag = r.u16()?;
    let size = r.u32()? as usize;
    let rc = r.u32()?;
    if size != rsp.len() {
        return Err(TpmError::Malformed("长度和回复头不一致"));
    }
    if rc != TPM_RC_SUCCESS {
        return Err(TpmError::Rc(rc));
    }
    if sessions {
        if tag != TPM_ST_SESSIONS {
            return Err(TpmError::Malformed("应该带会话"));
        }
        let n = r.u32()? as usize;
        return r.take(n);
    }
    if tag != TPM_ST_NO_SESSIONS {
        return Err(TpmError::Malformed("不该带会话"));
    }
    Ok(&rsp[r.i..])
}

/// GetCapability(TPM_PROPERTIES) 的回复：（属性, 值）列表
pub fn parse_properties(rsp: &[u8]) -> Result<Vec<(u32, u32)>, TpmError> {
    let mut r = Rd { b: response_params(rsp, false)?, i: 0 };
    let _more = r.u8()?;
    if r.u32()? != TPM_CAP_TPM_PROPERTIES {
        return Err(TpmError::Malformed("不是属性"));
    }
    let n = r.u32()? as usize;
    if n > r.remaining() / 8 {
        return Err(TpmError::Malformed("属性数量超出回复长度"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push((r.u32()?, r.u32()?));
    }
    Ok(out)
}

/// GetCapability(HANDLES) 的回复：句柄列表
pub fn parse_handles(rsp: &[u8]) -> Result<Vec<u32>, TpmError> {
    let mut r = Rd { b: response_params(rsp, false)?, i: 0 };
    let _more = r.u8()?;
    if r.u32()? != TPM_CAP_HANDLES {
        return Err(TpmError::Malformed("不是句柄"));
    }
    let n = r.u32()? as usize;
    if n > r.remaining() / 4 {
        return Err(TpmError::Malformed("句柄数量超出回复长度"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.u32()?);
    }
    Ok(out)
}

pub fn parse_nv_public(rsp: &[u8]) -> Result<NvPublic, TpmError> {
    let mut r = Rd { b: response_params(rsp, false)?, i: 0 };
    let body = r.b2()?;
    let mut p = Rd { b: body, i: 0 };
    let out = NvPublic {
        index: p.u32()?,
        name_alg: p.u16()?,
        attributes: p.u32()?,
        auth_policy: p.b2()?.to_vec(),
        data_size: p.u16()?,
    };
    if p.i != body.len() {
        return Err(TpmError::Malformed("TPMS_NV_PUBLIC 后面还有东西"));
    }
    Ok(out)
}

/// NV_Read 的回复：读出的数据（在内存里，用完清零）
pub fn parse_nv_read(rsp: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let mut r = Rd { b: response_params(rsp, true)?, i: 0 };
    Ok(Zeroizing::new(r.b2()?.to_vec()))
}

/// 只要成功、没有参数的回复（DefineSpace、UndefineSpace、Write、WriteLock）
pub fn parse_empty(rsp: &[u8]) -> Result<(), TpmError> {
    response_params(rsp, true).map(|_| ())
}

// ---------------- 高一层：带重试的 TPM ----------------

/// 资源暂时忙（RETRY、YIELDED、TESTING、NV_RATE）时最多重试几次
const RETRIES: u32 = 20;

pub struct Tpm<T: Transport> {
    t: T,
}

/// TPM 的整体情况
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    /// TPM_PT_FAMILY_INDICATOR 是 "2.0"
    pub family_2_0: bool,
    /// owner 层的口令被设过（不是空的）：privd 定义不了、删不了索引
    pub owner_auth_set: bool,
    /// 字典攻击锁定中（设备密钥的索引带 NO_DA，不受影响；只记录）
    pub in_lockout: bool,
}

impl<T: Transport> Tpm<T> {
    pub fn new(t: T) -> Tpm<T> {
        Tpm { t }
    }

    fn run(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut tries = 0;
        loop {
            let rsp = self.t.transmit(cmd)?;
            if rsp.len() >= 10 {
                let rc = u32::from_be_bytes(rsp[6..10].try_into().unwrap());
                if matches!(rc, TPM_RC_RETRY | TPM_RC_YIELDED | TPM_RC_TESTING | TPM_RC_NV_RATE | TPM_RC_NV_UNAVAILABLE)
                    && tries < RETRIES
                {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50 * tries as u64));
                    continue;
                }
            }
            return Ok(rsp);
        }
    }

    pub fn health(&mut self) -> Result<Health, TpmError> {
        let fam =
            parse_properties(&self.run(&cmd_get_capability(TPM_CAP_TPM_PROPERTIES, TPM_PT_FAMILY_INDICATOR, 1))?)?;
        let family_2_0 = fam.iter().any(|&(p, v)| p == TPM_PT_FAMILY_INDICATOR && v == 0x322E_3000);
        let perm = parse_properties(&self.run(&cmd_get_capability(TPM_CAP_TPM_PROPERTIES, TPM_PT_PERMANENT, 1))?)?;
        let bits = perm
            .iter()
            .find(|(p, _)| *p == TPM_PT_PERMANENT)
            .map(|(_, v)| *v)
            .ok_or(TpmError::Malformed("缺少 TPM_PT_PERMANENT"))?;
        Ok(Health {
            family_2_0,
            owner_auth_set: bits & PERMANENT_OWNER_AUTH_SET != 0,
            in_lockout: bits & PERMANENT_IN_LOCKOUT != 0,
        })
    }

    /// 已定义的 NV 索引（只列 owner 范围以内的，够用）
    pub fn nv_indices(&mut self) -> Result<Vec<u32>, TpmError> {
        parse_handles(&self.run(&cmd_get_capability(TPM_CAP_HANDLES, TPM_HT_NV_INDEX_FIRST, 254))?)
    }

    pub fn nv_read_public(&mut self, index: u32) -> Result<NvPublic, TpmError> {
        parse_nv_public(&self.run(&cmd_nv_read_public(index))?)
    }

    pub fn nv_define(&mut self, index: u32, size: u16, attributes: u32) -> Result<(), TpmError> {
        parse_empty(&self.run(&cmd_nv_define_space(index, size, attributes))?)
    }

    pub fn nv_undefine(&mut self, index: u32) -> Result<(), TpmError> {
        parse_empty(&self.run(&cmd_nv_undefine_space(index))?)
    }

    pub fn nv_write(&mut self, index: u32, data: &[u8]) -> Result<(), TpmError> {
        // 命令里有密钥：拼好的命令用完清零
        let cmd = Zeroizing::new(cmd_nv_write(index, data));
        parse_empty(&self.run(&cmd)?)
    }

    pub fn nv_write_lock(&mut self, index: u32) -> Result<(), TpmError> {
        parse_empty(&self.run(&cmd_nv_write_lock(index))?)
    }

    pub fn nv_read(&mut self, index: u32, size: u16) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let rsp = Zeroizing::new(self.run(&cmd_nv_read(index, size))?);
        parse_nv_read(&rsp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // 下面的向量：命令按 TPM 2.0 规范 Part 3 的格式手写；回复是 swtpm 0.7.3 的真实回复
    // （用 tpm2-tools 5.6 对它发同样的命令、TSS2_LOG=tcti+trace 抓下来的）

    #[test]
    fn get_capability_and_nv_read_public_commands() {
        assert_eq!(
            cmd_get_capability(TPM_CAP_HANDLES, 0x0100_0000, 254),
            unhex("8001 00000016 0000017a 00000001 01000000 000000fe")
        );
        assert_eq!(cmd_nv_read_public(0x0130_6d61), unhex("8001 0000000e 00000169 01306d61"));
        assert_eq!(
            cmd_get_capability(TPM_CAP_TPM_PROPERTIES, TPM_PT_PERMANENT, 1),
            unhex("8001 00000016 0000017a 00000006 00000200 00000001")
        );
    }

    #[test]
    fn define_space_command() {
        // 参数区和 tpm2_nvdefine 0x01306d61 -C o -s 32 -a "authread|authwrite|writedefine|no_da" 发出的一样：
        // auth 为空（0000），TPMS_NV_PUBLIC 14 字节：索引、SHA-256、属性 0x02042004、空策略、32 字节
        assert_eq!(KEY_ATTRS, 0x0204_2004);
        let c = cmd_nv_define_space(0x0130_6d61, 32, KEY_ATTRS);
        assert_eq!(
            c,
            unhex(
                "8002 0000002d 0000012a 40000001
                 00000009 40000009 0000 00 0000
                 0000 000e 01306d61 000b 02042004 0000 0020"
            )
        );
    }

    #[test]
    fn nv_commands_with_password_session() {
        assert_eq!(
            cmd_nv_undefine_space(0x0130_6d61),
            unhex("8002 0000001f 00000122 40000001 01306d61 00000009 40000009 0000 00 0000")
        );
        assert_eq!(
            cmd_nv_write(0x0130_6d61, &[0xAA, 0xBB]),
            unhex("8002 00000025 00000137 01306d61 01306d61 00000009 40000009 0000 00 0000 0002 aabb 0000")
        );
        assert_eq!(
            cmd_nv_write_lock(0x0130_6d61),
            unhex("8002 0000001f 00000138 01306d61 01306d61 00000009 40000009 0000 00 0000")
        );
        assert_eq!(
            cmd_nv_read(0x0130_6d61, 32),
            unhex("8002 00000023 0000014e 01306d61 01306d61 00000009 40000009 0000 00 0000 0020 0000")
        );
    }

    #[test]
    fn parses_real_swtpm_responses() {
        let rsp = unhex(
            "8001 0000003e 00000000 000e 01306d61 000b 02042004 0000 0020
             0022 000b 8cde04c79103cdbe81751e3ab5077ed887e4b3286589f0b11c87d147f1213a35",
        );
        // 后面还跟着 TPM2B_NAME：只看 TPM2B_NV_PUBLIC 本身
        let p = parse_nv_public(&rsp).unwrap();
        assert_eq!(
            p,
            NvPublic {
                index: 0x0130_6d61,
                name_alg: TPM_ALG_SHA256,
                attributes: KEY_ATTRS,
                auth_policy: vec![],
                data_size: 32
            }
        );
        // 截短了：长度和回复头对不上
        assert_eq!(parse_nv_public(&rsp[..rsp.len() - 36]), Err(TpmError::Malformed("长度和回复头不一致")));
        let rsp = unhex("8001 00000017 00000000 00 00000001 00000001 01306d61");
        assert_eq!(parse_handles(&rsp).unwrap(), vec![0x0130_6d61]);
    }

    #[test]
    fn errors_are_mapped() {
        // NV_Read 一个不存在的索引：TPM_RC_HANDLE + 第 1 个句柄（0x18b）
        let rsp = unhex("8001 0000000a 0000018b");
        let e = parse_nv_read(&rsp).unwrap_err();
        assert_eq!(e, TpmError::Rc(0x18b));
        assert!(is_missing(&e));
        assert_eq!(rc_name(0x18b), "HANDLE");
        // owner 口令不对：TPM_RC_BAD_AUTH + 第 1 个会话（0x9a2）
        assert_eq!(rc_name(0x9a2), "BAD_AUTH");
        assert!(!is_missing(&TpmError::Rc(0x9a2)));
        assert_eq!(rc_name(TPM_RC_NV_DEFINED), "NV_DEFINED");
        assert_eq!(rc_name(TPM_RC_NV_SPACE), "NV_SPACE");
        assert_eq!(rc_name(TPM_RC_LOCKOUT), "LOCKOUT");
        // 长度对不上、太短
        assert_eq!(parse_empty(&unhex("8002 0000000b 00000000")), Err(TpmError::Malformed("长度和回复头不一致")));
        assert_eq!(parse_empty(&unhex("8002 00")), Err(TpmError::Malformed("回复太短")));
    }

    /// 录好的回复：第一次回 RETRY，第二次成功
    struct Script(Vec<Vec<u8>>, usize);
    impl Transport for Script {
        fn transmit(&mut self, _cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
            self.1 += 1;
            Ok(self.0.remove(0))
        }
    }

    #[test]
    fn retries_when_the_tpm_is_busy() {
        let ok = unhex("8002 0000000e 00000000 00000000");
        let mut t = Tpm::new(Script(vec![unhex("8002 0000000a 00000922"), ok], 0));
        t.nv_write_lock(0x0130_6d61).unwrap();
        assert_eq!(t.t.1, 2);
    }
}
