//! 两个根分区轮流用（DESIGN.md §14.5、D135）：GRUB 的环境块（读、写、规则）、找两个根分区、写入新的根文件系统、
//! 清零、开机时按环境块该做什么。privd 的状态、安装的步骤在 firmware.rs。
//!
//! 环境块（`/boot/grub/grubenv`）是 GRUB 的格式：一行 `# GRUB Environment Block`，`键=值` 一行一个，`#` 补满
//! 1024 字节。GRUB 清空一个键时写成 `键=`（值为空），这里当成没有。privd 和 GRUB 一样原地改写这 1024 字节
//! （打开已有的文件、从头写、fsync）：GRUB 的 `save_env` 按文件原来的磁盘块写，文件不能换成新的。

use super::log;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 环境块的大小
pub const ENV_SIZE: usize = 1024;
const ENV_HEADER: &str = "# GRUB Environment Block\n";
/// 写入、清零一次一块
const CHUNK: usize = 1 << 20;
/// OpenWrt 的 fstools 在 squashfs 之后按这个对齐的位置挂这个系统的可写分区
pub const OVERLAY_ALIGN: u64 = 64 << 10;
/// 内核（bzImage）最小的长度：引导扇区之后还有 setup 头
const KERNEL_MIN: u64 = 0x210;
/// 块设备的 ioctl：BLKZEROOUT = _IO(0x12, 127)，BLKFLSBUF = _IO(0x12, 97)
const BLKZEROOUT: u64 = 0x127f;
const BLKFLSBUF: u64 = 0x1261;

/// 一个根分区
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn parse(s: &str) -> Option<Slot> {
        match s {
            "a" => Some(Slot::A),
            "b" => Some(Slot::B),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    fn index(self) -> usize {
        match self {
            Slot::A => 0,
            Slot::B => 1,
        }
    }
}

/// 环境块里 privd 用的键（§14.5）。值为空（GRUB 清空 try 时写的 `try=`）和没有这个键一样
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    /// 确认过的系统，平时开机启动它
    pub slot: Option<Slot>,
    /// 下一次开机试一次的系统（GRUB 启动时清空）
    pub try_: Option<Slot>,
    /// 正在试的系统
    pub trial: Option<Slot>,
    /// 要清零的根分区
    pub zero: Option<Slot>,
    /// 确认以后原来的系统（口令模式下等新系统第一次解锁以后再清零）
    pub prev: Option<Slot>,
}

impl Env {
    /// 读环境块。不是 1024 字节、开头不对、privd 的键的值不是 a、b、空，或者同一个键出现两次：不认
    pub fn parse(b: &[u8]) -> Result<Env, String> {
        if b.len() != ENV_SIZE || !b.starts_with(ENV_HEADER.as_bytes()) {
            return Err("不是 GRUB 的环境块（要 1024 字节，开头是 # GRUB Environment Block）".into());
        }
        let text = std::str::from_utf8(b).map_err(|_| "环境块里有不是 UTF-8 的字节".to_string())?;
        let mut env = Env::default();
        let mut seen = Vec::new();
        for line in text.lines() {
            // 注释（开头一行、grub-editenv 写的提示）和补齐用的 #
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err("环境块里有一行不是 键=值".into());
            };
            let field = match k {
                "slot" => &mut env.slot,
                "try" => &mut env.try_,
                "trial" => &mut env.trial,
                "zero" => &mut env.zero,
                "prev" => &mut env.prev,
                // 别的键（GRUB 自己的）privd 不用；改写环境块时不保留
                _ => continue,
            };
            if seen.contains(&k) {
                return Err(format!("环境块里 {k} 出现了两次"));
            }
            seen.push(k);
            *field = match v {
                "" => None,
                v => Some(Slot::parse(v).ok_or_else(|| format!("环境块里 {k} 的值不是 a、b"))?),
            };
        }
        Ok(env)
    }

    /// 写成 GRUB 的格式（1024 字节）。没有的键不写
    pub fn render(&self) -> [u8; ENV_SIZE] {
        let mut s = String::from(ENV_HEADER);
        for (k, v) in
            [("slot", self.slot), ("try", self.try_), ("trial", self.trial), ("zero", self.zero), ("prev", self.prev)]
        {
            if let Some(v) = v {
                s.push_str(&format!("{k}={}\n", v.name()));
            }
        }
        let mut b = [b'#'; ENV_SIZE];
        b[..s.len()].copy_from_slice(s.as_bytes());
        b
    }

    /// 不变的规则（§14.5）：zero、prev、trial 都不能是 slot；zero 不能是正在运行的系统。违反的规则（给日志）
    pub fn broken_rule(&self, running: Slot) -> Option<&'static str> {
        let slot = self.slot?;
        if self.zero == Some(slot) {
            Some("zero 是 slot")
        } else if self.zero == Some(running) {
            Some("zero 是正在运行的系统")
        } else if self.prev == Some(slot) {
            Some("prev 是 slot")
        } else if self.trial == Some(slot) {
            Some("trial 是 slot")
        } else {
            None
        }
    }

    /// 可以清零的分区：zero 指的、不是正在运行的、也不是 slot 指的（违反规则的不照着做）
    pub fn zero_target(&self, running: Slot) -> Option<Slot> {
        self.zero.filter(|z| *z != running && Some(*z) != self.slot)
    }

    /// 取消安装（失败、被取消、写好了没重启 privd 就被重启了）：去掉 try、trial，清零 X
    pub fn cancelled(&self, x: Slot) -> Env {
        Env { try_: None, trial: None, zero: Some(x), ..self.clone() }
    }

    /// 试过 X、没确认，回到了原来的系统：去掉 trial，清零 X
    pub fn rolled_back(&self, x: Slot) -> Env {
        Env { trial: None, zero: Some(x), ..self.clone() }
    }

    /// 新系统确认：slot 改成正在运行的，去掉 trial；原来的系统马上清零（`keep_prev` 为假），或者先记成 prev
    pub fn confirmed(&self, running: Slot, keep_prev: bool) -> Env {
        let old = self.slot.filter(|s| *s != running);
        Env {
            slot: Some(running),
            try_: None,
            trial: None,
            zero: if keep_prev { self.zero } else { old.or(self.zero) },
            prev: if keep_prev { old } else { None },
        }
    }

    /// 口令模式下新系统第一次解锁以后：prev 改成 zero
    pub fn prev_zeroed(&self) -> Env {
        Env { zero: self.prev.or(self.zero), prev: None, ..self.clone() }
    }

    /// 清零完了：去掉 zero（还是 X 的话）
    pub fn zeroed(&self, x: Slot) -> Env {
        Env { zero: self.zero.filter(|z| *z != x), ..self.clone() }
    }

    /// 写好了新固件：下一次开机试一次 X
    pub fn ready(running: Slot, x: Slot) -> Env {
        Env { slot: Some(running), try_: Some(x), trial: Some(x), zero: None, prev: None }
    }

    /// 紧急清除、胁迫口令（§11.7、§14.5）：以后只启动正在运行的系统，另一个清零
    pub fn wiped(running: Slot) -> Env {
        Env { slot: Some(running), try_: None, trial: None, zero: Some(running.other()), prev: None }
    }
}

/// 安装前（§14.5 安装的第 1 步）：slot 是正在运行的系统，没有 try、trial、zero、prev。返回要写的系统
pub fn install_target(env: &Env, running: Slot) -> Result<Slot, &'static str> {
    if env.slot != Some(running) {
        // 开机时在菜单里手动选了另一个系统：重启以后再装
        return Err("firmware_slot_state");
    }
    if env.try_.is_some() || env.trial.is_some() || env.zero.is_some() || env.prev.is_some() {
        // 清零还没完、口令模式下等第一次解锁
        return Err("busy");
    }
    Ok(running.other())
}

/// 开机时（privd 启动时）环境块说明了什么。先看 try：try 不空、不是自己，说明写好了还没重启
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    /// 平时：slot 是自己，没有在试的系统
    Normal,
    /// 写好了新固件（try）、还没重启 privd 就被重启了：照取消处理
    Unfinished(Slot),
    /// 正在试自己（新固件），等确认；`old` 是原来的系统
    Trial { old: Slot },
    /// 试过另一个、没确认，回到了自己
    RolledBack(Slot),
    /// slot 不是自己，也不在试（开机时在菜单里手动选了另一个系统）：不改环境块，也不能装
    Other,
}

pub fn classify(env: &Env, running: Slot) -> Boot {
    if let Some(t) = env.try_.filter(|t| *t != running) {
        return Boot::Unfinished(t);
    }
    match (env.slot, env.trial) {
        (Some(s), Some(t)) if t == running && s != running => Boot::Trial { old: s },
        (Some(s), Some(t)) if s == running && t != running => Boot::RolledBack(t),
        (Some(s), _) if s == running => Boot::Normal,
        _ => Boot::Other,
    }
}

/// 内核参数里的 `mask.slot=`
pub fn running_slot(cmdline: &str) -> Option<Slot> {
    cmdline.split_whitespace().find_map(|w| w.strip_prefix("mask.slot=")).and_then(Slot::parse)
}

/// 内核的检查（代替 sysupgrade -T）：引导扇区的标记 0x55AA、bzImage 的 setup 头 HdrS
pub fn kernel_ok(head: &[u8], len: u64) -> bool {
    len >= KERNEL_MIN && head.len() >= 0x206 && head[510..512] == [0x55, 0xaa] && &head[0x202..0x206] == b"HdrS"
}

/// squashfs 的检查：开头是 hsqs，它自己记的长度（超级块里偏移 40 的 64 位数）不超过文件。返回这个长度
pub fn squashfs_used(head: &[u8], len: u64) -> Option<u64> {
    if head.len() < 48 || &head[..4] != b"hsqs" {
        return None;
    }
    let used = u64::from_le_bytes(head[40..48].try_into().ok()?);
    (used > 0 && used <= len).then_some(used)
}

/// 新系统的可写分区多大：根分区的大小减去按 64 KiB 对齐的 squashfs
pub fn overlay_size(part: u64, squashfs_used: u64) -> u64 {
    part.saturating_sub(squashfs_used.div_ceil(OVERLAY_ALIGN) * OVERLAY_ALIGN)
}

/// 读文件开头的几个字节
pub fn read_head(path: &Path, n: usize) -> std::io::Result<(Vec<u8>, u64)> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut b = vec![0u8; n.min(len as usize)];
    f.read_exact(&mut b)?;
    Ok((b, len))
}

/// `--firmware-slots`：auto（设备上，按 /boot 所在的盘找分区 2、3），或者直接给两个路径（模拟环境里的文件）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotsArg {
    Auto,
    Paths([PathBuf; 2]),
}

/// 写入、清零没做完的原因
#[derive(Debug)]
pub enum Stop {
    /// 被取消了
    Cancelled,
    Failed(String),
}

impl From<std::io::Error> for Stop {
    fn from(e: std::io::Error) -> Stop {
        Stop::Failed(e.to_string())
    }
}

/// 设备上：/boot 所在的盘（mountinfo 里 /boot 的设备号 → /sys/dev/block → 它的盘）上分区号是 2、3 的分区。
/// 按 sysfs 里每个分区的 partition 文件找（nvme 的分区名是 p2，不拼名字）
pub fn discover(boot: &Path) -> Result<[PathBuf; 2], String> {
    let mi = fs::read_to_string("/proc/self/mountinfo").map_err(|e| format!("读 mountinfo：{e}"))?;
    let want = boot.to_string_lossy();
    let dev = mi
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f.len() > 4 && f[4] == want).then(|| f[2].to_string())
        })
        .next_back()
        .ok_or_else(|| format!("{want} 没有挂载"))?;
    let part = fs::canonicalize(format!("/sys/dev/block/{dev}")).map_err(|e| format!("/sys/dev/block/{dev}：{e}"))?;
    if !part.join("partition").exists() {
        return Err(format!("{want} 所在的设备不是一个分区"));
    }
    let disk = part.parent().ok_or("找不到分区所在的盘")?;
    let mut found: [Option<PathBuf>; 2] = [None, None];
    for e in fs::read_dir(disk).map_err(|e| format!("{}：{e}", disk.display()))?.flatten() {
        let n = fs::read_to_string(e.path().join("partition")).ok().and_then(|s| s.trim().parse::<u32>().ok());
        if let Some(i @ (2 | 3)) = n {
            found[(i - 2) as usize] = Some(PathBuf::from("/dev").join(e.file_name()));
        }
    }
    match found {
        [Some(a), Some(b)] => {
            for p in [&a, &b] {
                let m = fs::metadata(p).map_err(|e| format!("{}：{e}", p.display()))?;
                if !m.file_type().is_block_device() {
                    return Err(format!("{} 不是块设备", p.display()));
                }
            }
            Ok([a, b])
        }
        _ => Err("盘上没有第 2、3 分区".into()),
    }
}

/// 这个分区现在挂着（正在运行的系统的根文件系统挂在 /rom）：不能写、不能清零。和内核参数的 mask.slot 无关，
/// 单独再查一次。普通文件（模拟环境）不会挂着
fn mounted(part: &Path) -> Result<bool, String> {
    let m = fs::metadata(part).map_err(|e| format!("{}：{e}", part.display()))?;
    if !m.file_type().is_block_device() {
        return Ok(false);
    }
    let want = format!("{}:{}", libc::major(m.rdev()), libc::minor(m.rdev()));
    let mi = fs::read_to_string("/proc/self/mountinfo").map_err(|e| format!("读 mountinfo：{e}"))?;
    Ok(mi.lines().any(|l| l.split(' ').nth(2) == Some(want.as_str())))
}

/// 打开一个根分区，返回它和它的大小（块设备的 metadata 长度是 0：用 seek 到末尾）
fn open_part(part: &Path) -> Result<(File, u64), Stop> {
    if mounted(part).map_err(Stop::Failed)? {
        return Err(Stop::Failed(format!("{} 正挂着，不能写", part.display())));
    }
    let mut f = OpenOptions::new().read(true).write(true).custom_flags(libc::O_CLOEXEC).open(part)?;
    let size = f.seek(SeekFrom::End(0))?;
    Ok((f, size))
}

/// 一个根分区的大小
pub fn part_size(part: &Path) -> std::io::Result<u64> {
    File::open(part)?.seek(SeekFrom::End(0))
}

/// 把 [from, to) 清零：块设备用 BLKZEROOUT，文件打洞，都不行就写零。每块之前查取消
fn zero_range(f: &File, from: u64, to: u64, cancelled: &dyn Fn() -> bool) -> Result<(), Stop> {
    let blk = f.metadata()?.file_type().is_block_device();
    let zeros = vec![0u8; CHUNK];
    let mut off = from;
    while off < to {
        if cancelled() {
            return Err(Stop::Cancelled);
        }
        let n = (CHUNK as u64).min(to - off);
        let r = if blk {
            let range = [off, n];
            unsafe { libc::ioctl(f.as_raw_fd(), BLKZEROOUT as _, range.as_ptr()) }
        } else {
            unsafe {
                libc::fallocate(
                    f.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    off as libc::off_t,
                    n as libc::off_t,
                )
            }
        };
        if r != 0 {
            f.write_all_at(&zeros[..n as usize], off)?;
        }
        off += n;
    }
    Ok(())
}

/// 同步以后扔掉缓存：再读到的是盘上的，不是刚写进内存的
fn sync_and_drop_cache(f: &File) -> Result<(), Stop> {
    f.sync_all()?;
    if f.metadata()?.file_type().is_block_device() {
        unsafe { libc::ioctl(f.as_raw_fd(), BLKFLSBUF as _) };
    } else {
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
    Ok(())
}

/// 写入（§14.5 安装的第 4 步）：`data` 写在分区开头，分区剩下的部分写零，同步；再从盘上读回写进去的部分，
/// 返回它的 SHA-256（十六进制）
pub fn write_slot(part: &Path, data: &Path, cancelled: &dyn Fn() -> bool) -> Result<String, Stop> {
    let (f, size) = open_part(part)?;
    let mut src = File::open(data)?;
    let len = src.metadata()?.len();
    if len > size {
        return Err(Stop::Failed(format!("{len} 字节放不进 {size} 字节的分区")));
    }
    let mut buf = vec![0u8; CHUNK];
    let mut off = 0u64;
    while off < len {
        if cancelled() {
            return Err(Stop::Cancelled);
        }
        let n = (CHUNK as u64).min(len - off) as usize;
        src.read_exact(&mut buf[..n])?;
        f.write_all_at(&buf[..n], off)?;
        off += n as u64;
    }
    zero_range(&f, len, size, cancelled)?;
    sync_and_drop_cache(&f)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut off = 0u64;
    while off < len {
        let n = (CHUNK as u64).min(len - off) as usize;
        f.read_exact_at(&mut buf[..n], off)?;
        ctx.update(&buf[..n]);
        off += n as u64;
    }
    Ok(crate::release::hex(ctx.finish().as_ref()))
}

/// 整个分区清零
fn zero_slot(part: &Path) -> Result<(), Stop> {
    let (f, size) = open_part(part)?;
    zero_range(&f, 0, size, &|| false)?;
    f.sync_all()?;
    Ok(())
}

/// 整个引导分区写到盘上（syncfs）。引导分区没有日志（BIOS 下是 ext4）：fsync 一个文件只写它自己的数据和 inode，
/// 块和 inode 的分配表（位图）、组描述符要等后台回写（约 30 秒）。这之间断电，盘上的分配表说这些块是空的；下次开机
/// 删这个文件时内核发现"释放已经空的块"，按出错处理（只读，文件系统停用），环境块就读不了（发现 73）。
/// 改了引导分区上的文件（放进、删掉、改环境块）都要调用
pub fn sync_boot(dir: &Path) -> std::io::Result<()> {
    let d = File::open(dir)?;
    if unsafe { libc::syncfs(d.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// 把一个文件放进引导分区：先写临时文件、fsync、改名，再 fsync 目录，整个引导分区写到盘上
pub fn put_boot_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    let dir = dst.parent().unwrap_or(Path::new("/"));
    let tmp = dir.join(format!(".{}.tmp", dst.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()));
    {
        let mut from = File::open(src)?;
        let mut to = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        std::io::copy(&mut from, &mut to)?;
        to.flush()?;
        to.sync_all()?;
    }
    fs::rename(&tmp, dst)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    sync_boot(dir)
}

/// 两个根分区和引导分区上的东西。环境块的读改写、写根分区和清零各自只有一个在做
pub struct Slots {
    /// 引导分区里的 boot/（设备上的 /boot）
    pub boot: PathBuf,
    /// 根分区 A、B
    pub parts: [PathBuf; 2],
    /// 正在运行的系统（内核参数的 mask.slot）
    pub running: Slot,
    env_lock: Mutex<()>,
    part_lock: Mutex<()>,
    /// 清零的后台线程：（在跑，跑完以后要再看一遍）
    zeroing: Mutex<(bool, bool)>,
}

impl Slots {
    pub fn new(boot: PathBuf, parts: [PathBuf; 2], running: Slot) -> Slots {
        Slots {
            boot,
            parts,
            running,
            env_lock: Mutex::new(()),
            part_lock: Mutex::new(()),
            zeroing: Mutex::new((false, false)),
        }
    }

    pub fn env_path(&self) -> PathBuf {
        self.boot.join("grub").join("grubenv")
    }

    pub fn kernel(&self, x: Slot) -> PathBuf {
        self.boot.join(format!("vmlinuz-{}", x.name()))
    }

    pub fn backup(&self, x: Slot) -> PathBuf {
        self.boot.join(format!("sysupgrade-{}.tgz", x.name()))
    }

    pub fn part(&self, x: Slot) -> &Path {
        &self.parts[x.index()]
    }

    pub fn env(&self) -> Result<Env, String> {
        let _g = self.env_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.read_env()
    }

    fn read_env(&self) -> Result<Env, String> {
        let p = self.env_path();
        Env::parse(&fs::read(&p).map_err(|e| format!("读 {}：{e}", p.display()))?)
    }

    /// 读改写环境块：`f` 返回新的（None：不改）。违反规则的不写（§14.5）。原地写 1024 字节、fsync，整个引导分区写到盘上。返回写完以后的
    pub fn update(&self, f: impl FnOnce(&Env) -> Option<Env>) -> Result<Env, String> {
        let _g = self.env_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.read_env()?;
        let Some(new) = f(&now) else { return Ok(now) };
        if new == now {
            return Ok(now);
        }
        if let Some(rule) = new.broken_rule(self.running) {
            return Err(format!("改后的环境块违反规则（{rule}），没有写"));
        }
        let p = self.env_path();
        let file = OpenOptions::new().write(true).open(&p).map_err(|e| format!("打开 {}：{e}", p.display()))?;
        file.write_all_at(&new.render(), 0).map_err(|e| format!("写 {}：{e}", p.display()))?;
        file.sync_all().map_err(|e| format!("同步 {}：{e}", p.display()))?;
        sync_boot(&self.boot).map_err(|e| format!("同步引导分区：{e}"))?;
        Ok(new)
    }

    /// 写根分区的锁（写入新固件用；清零的后台线程也拿它）
    pub fn part_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.part_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 引导分区上上次留下的备份和临时文件：都擦掉（开机早期已经挪走了自己的那一个，剩下的都没用了）
    pub fn tidy_boot(&self) {
        let mut changed = false;
        for e in fs::read_dir(&self.boot).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            if name.starts_with("sysupgrade") || name.starts_with(".sysupgrade") {
                super::vault::shred(&p);
                changed = true;
            } else if name.starts_with(".vmlinuz-") && name.ends_with(".tmp") {
                let _ = fs::remove_file(&p);
                changed = true;
            }
        }
        if changed {
            self.sync();
        }
    }

    /// 改了引导分区上的文件以后：整个引导分区写到盘上（失败只记下，下一次改动再写）
    fn sync(&self) {
        if let Err(e) = sync_boot(&self.boot) {
            log(format!("固件升级：同步引导分区失败：{e}"));
        }
    }

    /// 擦掉 X 在引导分区上的备份，删掉它的内核
    pub fn drop_boot_files(&self, x: Slot, shred: bool) {
        let b = self.backup(x);
        if b.exists() {
            if shred {
                super::vault::shred(&b);
            } else {
                let _ = fs::remove_file(&b);
            }
        }
        let _ = fs::remove_file(self.kernel(x));
        self.sync();
    }

    /// 环境块里有要清零的分区：在后台清零（已经在做就让它做完以后再看一遍）。只有一个线程碰根分区
    pub fn kick_zero(self: &Arc<Self>) {
        {
            let mut z = self.zeroing.lock().unwrap_or_else(|e| e.into_inner());
            if z.0 {
                z.1 = true;
                return;
            }
            *z = (true, false);
        }
        let me = Arc::clone(self);
        let spawned = std::thread::Builder::new().name("slot-zero".into()).spawn(move || loop {
            me.zero_pending();
            let mut z = me.zeroing.lock().unwrap_or_else(|e| e.into_inner());
            if z.1 {
                z.1 = false;
                continue;
            }
            z.0 = false;
            break;
        });
        if spawned.is_err() {
            *self.zeroing.lock().unwrap_or_else(|e| e.into_inner()) = (false, false);
            log("固件升级：起不了清零的线程，下次开机再做");
        }
    }

    /// 清零环境块里 zero 指的分区（规则不允许的不做），完了去掉 zero
    fn zero_pending(&self) {
        let env = match self.env() {
            Ok(e) => e,
            Err(e) => return log(format!("固件升级：清零之前读不了环境块：{e}")),
        };
        if env.zero.is_some() && env.zero_target(self.running).is_none() {
            return log("固件升级：环境块要清零正在运行的系统或者 slot 指的系统，不照着做");
        }
        let Some(x) = env.zero_target(self.running) else { return };
        self.drop_boot_files(x, true);
        let _g = self.part_lock();
        match zero_slot(self.part(x)) {
            Ok(()) => match self.update(|e| Some(e.zeroed(x))) {
                Ok(_) => log(format!("固件升级：根分区 {} 已清零", x.name())),
                Err(e) => log(format!("固件升级：根分区 {} 已清零，改不了环境块：{e}", x.name())),
            },
            Err(Stop::Failed(e)) => log(format!("固件升级：清零根分区 {} 失败（下次开机再做）：{e}", x.name())),
            Err(Stop::Cancelled) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// grub-editenv create 以后 set slot=a 的样子（GRUB 2.12 多写一行提示）
    fn editenv(lines: &[&str]) -> Vec<u8> {
        let mut s = String::from(ENV_HEADER);
        s.push_str("# WARNING: Do not edit this file by tools other than grub-editenv!!!\n");
        for l in lines {
            s.push_str(l);
            s.push('\n');
        }
        let mut b = s.into_bytes();
        b.resize(ENV_SIZE, b'#');
        b
    }

    #[test]
    fn env_reads_grub_blocks_and_writes_them_back() {
        let e = Env::parse(&editenv(&["slot=a"])).unwrap();
        assert_eq!(e, Env { slot: Some(Slot::A), ..Env::default() });
        // GRUB 清空 try 时写成 try=：和没有一样
        let e = Env::parse(&editenv(&["slot=a", "try=", "trial=b"])).unwrap();
        assert_eq!(e, Env { slot: Some(Slot::A), trial: Some(Slot::B), ..Env::default() });
        // 没有提示行的（privd 写的）
        let all =
            Env { slot: Some(Slot::B), try_: Some(Slot::A), trial: Some(Slot::A), zero: None, prev: Some(Slot::A) };
        let b = all.render();
        assert_eq!(b.len(), ENV_SIZE);
        assert!(b.starts_with(b"# GRUB Environment Block\nslot=b\ntry=a\ntrial=a\nprev=a\n#"));
        assert!(b[60..].iter().all(|c| *c == b'#'));
        assert_eq!(Env::parse(&b).unwrap(), all);
        // GRUB 自己的键不用（改写时不留）
        assert_eq!(Env::parse(&editenv(&["slot=b", "saved_entry=x"])).unwrap().slot, Some(Slot::B));
        // 不认的：长度、开头、值、重复的键、不是 键=值 的行
        assert!(Env::parse(&b[..1023]).is_err());
        let mut bad = b;
        bad[0] = b'x';
        assert!(Env::parse(&bad).is_err());
        assert!(Env::parse(&editenv(&["slot=c"])).is_err());
        assert!(Env::parse(&editenv(&["slot=a", "slot=b"])).is_err());
        assert!(Env::parse(&editenv(&["slot"])).is_err());
    }

    fn env(slot: Slot, try_: Option<Slot>, trial: Option<Slot>, zero: Option<Slot>, prev: Option<Slot>) -> Env {
        Env { slot: Some(slot), try_, trial, zero, prev }
    }

    use Slot::{A, B};

    #[test]
    fn boot_is_classified_with_try_first() {
        assert_eq!(classify(&env(A, None, None, None, None), A), Boot::Normal);
        assert_eq!(classify(&env(A, None, None, Some(B), None), A), Boot::Normal);
        // 写好了、还没重启 privd 就被重启了：不是"试过没成功"
        assert_eq!(classify(&env(A, Some(B), Some(B), None, None), A), Boot::Unfinished(B));
        // GRUB 清空了 try、启动了 B
        assert_eq!(classify(&env(A, None, Some(B), None, None), B), Boot::Trial { old: A });
        // GRUB 没能清空 try（自己就是 try）：照样是试用
        assert_eq!(classify(&env(A, Some(B), Some(B), None, None), B), Boot::Trial { old: A });
        // B 没确认，回到了 A
        assert_eq!(classify(&env(A, None, Some(B), None, None), A), Boot::RolledBack(B));
        // 菜单里手动选了另一个系统
        assert_eq!(classify(&env(A, None, None, None, None), B), Boot::Other);
        assert_eq!(classify(&Env::default(), A), Boot::Other);
    }

    #[test]
    fn transitions_keep_the_rules() {
        let start = env(A, None, None, None, None);
        assert_eq!(install_target(&start, A), Ok(B));
        assert_eq!(install_target(&start, B), Err("firmware_slot_state"));
        for busy in [
            env(A, None, None, Some(B), None),
            env(A, None, None, None, Some(B)),
            env(A, None, Some(B), None, None),
            env(A, Some(B), None, None, None),
        ] {
            assert_eq!(install_target(&busy, A), Err("busy"), "{busy:?}");
        }
        // 安装：zero=B，写好以后 slot=A try=B trial=B
        let begun = Env { zero: Some(B), ..start.clone() };
        assert_eq!(begun.broken_rule(A), None);
        let ready = Env::ready(A, B);
        assert_eq!(ready, env(A, Some(B), Some(B), None, None));
        assert_eq!(ready.cancelled(B), env(A, None, None, Some(B), None));
        // B 启动（GRUB 清掉 try）、确认：设备绑定马上清零 A，口令模式先记成 prev
        let trying = Env { try_: None, ..ready };
        assert_eq!(trying.broken_rule(B), None);
        let device = trying.confirmed(B, false);
        assert_eq!(device, env(B, None, None, Some(A), None));
        assert_eq!(device.broken_rule(B), None);
        assert_eq!(device.zero_target(B), Some(A));
        let pass = trying.confirmed(B, true);
        assert_eq!(pass, env(B, None, None, None, Some(A)));
        assert_eq!(pass.prev_zeroed(), env(B, None, None, Some(A), None));
        assert_eq!(device.zeroed(A), env(B, None, None, None, None));
        // 没确认、回到 A
        assert_eq!(trying.rolled_back(B), env(A, None, None, Some(B), None));
        // 清除：试用期里 slot 还是 A，改成正在运行的 B
        assert_eq!(Env::wiped(B), env(B, None, None, Some(A), None));
        // 违反规则的 zero 不照着做
        let bad = env(A, None, None, Some(A), None);
        assert!(bad.broken_rule(A).is_some());
        assert_eq!(bad.zero_target(A), None);
        assert_eq!(env(A, None, None, Some(B), None).zero_target(B), None, "不清零正在运行的系统");
    }

    #[test]
    fn power_cut_after_each_install_step_leaves_a_bootable_old_system() {
        // 每一步之后断电：GRUB 照 grub.cfg 选系统（try 不空就试 try、清掉它），再看 privd 开机时怎么做。
        // 原来的系统 A 一直在；B 要么被清零，要么试一次
        let grub = |e: &Env| -> (Slot, Env) {
            match e.try_ {
                Some(t) => (t, Env { try_: None, ..e.clone() }),
                None => (e.slot.unwrap(), e.clone()),
            }
        };
        let steps = [env(A, None, None, None, None), env(A, None, None, Some(B), None), Env::ready(A, B)];
        for (i, before) in steps.iter().enumerate() {
            let (boot, after) = grub(before);
            match i {
                0 => assert_eq!((boot, classify(&after, boot)), (A, Boot::Normal)),
                1 => {
                    assert_eq!((boot, classify(&after, boot)), (A, Boot::Normal));
                    assert_eq!(after.zero_target(A), Some(B));
                }
                _ => {
                    assert_eq!((boot, classify(&after, boot)), (B, Boot::Trial { old: A }));
                    // 新系统崩溃、没确认：下一次开机 try 已经空了，回到 A
                    let (again, after2) = grub(&after);
                    assert_eq!((again, classify(&after2, again)), (A, Boot::RolledBack(B)));
                }
            }
        }
    }

    #[test]
    fn cmdline_kernel_and_squashfs_checks() {
        assert_eq!(running_slot("BOOT_IMAGE=/boot/vmlinuz-b root=PARTUUID=x-03 mask.slot=b"), Some(B));
        assert_eq!(running_slot("root=/dev/sda2 rootwait"), None);
        assert_eq!(running_slot("mask.slot=c"), None);
        let mut k = vec![0u8; 0x400];
        k[510] = 0x55;
        k[511] = 0xaa;
        k[0x202..0x206].copy_from_slice(b"HdrS");
        assert!(kernel_ok(&k, 6 << 20));
        assert!(!kernel_ok(&k, 0x100));
        k[0x203] = b'x';
        assert!(!kernel_ok(&k, 6 << 20));
        let mut s = vec![0u8; 96];
        s[..4].copy_from_slice(b"hsqs");
        s[40..48].copy_from_slice(&(40_000_000u64).to_le_bytes());
        assert_eq!(squashfs_used(&s, 40_005_632), Some(40_000_000));
        assert_eq!(squashfs_used(&s, 39_999_999), None, "记的长度比文件长");
        s[0] = b'x';
        assert_eq!(squashfs_used(&s, 40_005_632), None);
        // 512 MB 的根分区、38 MB 的 squashfs：可写分区约 473 MB（firmware/build.sh 打印的那个数）
        assert_eq!(overlay_size(512 << 20, 40_000_000), (512 << 20) - 40_042_496);
        assert_eq!(overlay_size(1 << 20, 2 << 20), 0);
    }

    #[test]
    fn slot_files_are_written_zeroed_and_read_back() {
        let dir = std::env::temp_dir().join(format!("privd-slots-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("boot/grub")).unwrap();
        let part = dir.join("b");
        // 分区里原来有东西（上一个系统）
        fs::write(&part, vec![7u8; 3 << 20]).unwrap();
        let data = dir.join("rootfs");
        let body: Vec<u8> = (0..(5 << 18)).map(|i| (i % 251) as u8).collect();
        fs::write(&data, &body).unwrap();
        let sha = write_slot(&part, &data, &|| false).unwrap();
        assert_eq!(sha, crate::release::hex(ring::digest::digest(&ring::digest::SHA256, &body).as_ref()));
        let now = fs::read(&part).unwrap();
        assert_eq!(now.len(), 3 << 20, "分区大小不变");
        assert_eq!(&now[..body.len()], &body[..]);
        assert!(now[body.len()..].iter().all(|b| *b == 0), "后面全零");
        assert_eq!(part_size(&part).unwrap(), 3 << 20);
        // 取消
        assert!(matches!(write_slot(&part, &data, &|| true), Err(Stop::Cancelled)));
        // 放不下
        fs::write(&data, vec![1u8; 4 << 20]).unwrap();
        assert!(matches!(write_slot(&part, &data, &|| false), Err(Stop::Failed(_))));
        // 环境块原地改写；清零的线程清零 zero 指的分区，删掉它的内核和备份，最后去掉 zero
        let slots = Arc::new(Slots::new(dir.join("boot"), [dir.join("a"), part.clone()], A));
        fs::write(dir.join("a"), vec![9u8; 1 << 20]).unwrap();
        fs::write(slots.env_path(), env(A, None, None, None, None).render()).unwrap();
        fs::write(slots.kernel(B), b"k").unwrap();
        fs::write(slots.backup(B), b"t").unwrap();
        let ino = fs::metadata(slots.env_path()).unwrap().ino();
        slots.update(|e| Some(Env { zero: Some(B), ..e.clone() })).unwrap();
        assert_eq!(fs::metadata(slots.env_path()).unwrap().ino(), ino, "原地改写，不换文件");
        slots.zero_pending();
        assert!(fs::read(&part).unwrap().iter().all(|b| *b == 0));
        assert!(!slots.kernel(B).exists() && !slots.backup(B).exists());
        assert_eq!(slots.env().unwrap(), env(A, None, None, None, None));
        // 违反规则的环境块不写；别人写进来的（zero 是正在运行的 A）不照着做
        assert!(slots.update(|e| Some(Env { zero: Some(A), ..e.clone() })).is_err());
        assert_eq!(slots.env().unwrap(), env(A, None, None, None, None));
        assert!(slots.update(|e| Some(Env { prev: Some(A), ..e.clone() })).is_err());
        fs::write(slots.env_path(), env(A, None, None, Some(A), None).render()).unwrap();
        slots.zero_pending();
        assert!(fs::read(dir.join("a")).unwrap().iter().all(|b| *b == 9));
        // 引导分区上的备份、临时文件
        fs::write(slots.boot.join("sysupgrade-a.tgz"), b"x").unwrap();
        fs::write(slots.boot.join(".sysupgrade-b.tgz.tmp"), b"x").unwrap();
        fs::write(slots.boot.join(".vmlinuz-b.tmp"), b"x").unwrap();
        fs::write(slots.kernel(A), b"k").unwrap();
        slots.tidy_boot();
        let left: Vec<String> = fs::read_dir(&slots.boot)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let mut left = left;
        left.sort();
        assert_eq!(left, ["grub", "vmlinuz-a"]);
        // 放进引导分区：临时文件、改名
        put_boot_file(&data, &slots.kernel(B)).unwrap();
        assert_eq!(fs::read(slots.kernel(B)).unwrap(), vec![1u8; 4 << 20]);
        assert!(!slots.boot.join(".vmlinuz-b.tmp").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
