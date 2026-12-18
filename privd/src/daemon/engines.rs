//! 装在设备上的引擎版本（DESIGN.md §14.1、D84）：固件自带的那个在只读的 squashfs 里（/usr/bin/mask-tunnel），
//! 升级装的放在可写分区的引擎目录里，按版本分目录，旧的不覆盖。
//!
//! ```text
//! <引擎目录>/
//!   releases/<序号>-<版本>/{mask-tunnel, manifest.json, manifest.json.sig}
//!   current  -> releases/...   正在用的（没有时用固件自带的）
//!   previous -> releases/...   上一个（回滚备份，§14.1）
//!   highest                    装过的最高发布序号（防降级，D84）
//!   .staging-*/                正在写的；开机时删掉
//! ```
//!
//! - 新版本先完整写进一个临时目录（fsync）、再改名成 releases/ 下的目录：目录要么完整，要么不存在
//! - 切换 = 原子地换掉 current 这个符号链接（先建临时链接再 rename，fsync 目录）；previous 同样
//! - 开机时重新验证 current（清单的签名、文件的 SHA-256）：不对就退回 previous，再不对就用固件自带的。
//!   固件自带的序号更高（固件升级带来了更新的引擎）时也用固件自带的
//! - 任何一步断电：current 要么还指着旧的（新版本还没切换过去），要么已经指着完整的新版本
//!
//! 装过的最高序号 = max(highest 文件, 固件自带的序号, current 的序号)：highest 文件写丢了也能从 current 找回来。
//! 紧急清除不删这个目录：引擎和序号都不是用户的数据，新的引擎是安全修复，序号是防止重放旧发布的底线（D84）。

use crate::release::{self, Manifest};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

pub const BINARY: &str = release::ENGINE;
const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "manifest.json.sig";

/// 一个可用的引擎
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    pub path: PathBuf,
    pub version: String,
    pub counter: u64,
    /// 固件自带的（不是升级装的）
    pub bundled: bool,
}

pub struct Store {
    dir: PathBuf,
    keys: Vec<[u8; 32]>,
}

fn fsync_dir(p: &Path) -> Result<(), String> {
    fs::File::open(p).and_then(|d| d.sync_all()).map_err(|e| format!("同步目录 {}：{e}", p.display()))
}

fn write_synced(p: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let mut f =
        fs::OpenOptions::new().write(true).create_new(true).open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", p.display()))?;
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

/// 原子地让 link 指向 target（相对路径）
fn swap_link(dir: &Path, link: &str, target: &str) -> Result<(), String> {
    let tmp = dir.join(format!(".{link}.new"));
    let _ = fs::remove_file(&tmp);
    symlink(target, &tmp).map_err(|e| format!("建符号链接 {link}：{e}"))?;
    fs::rename(&tmp, dir.join(link)).map_err(|e| format!("换上符号链接 {link}：{e}"))?;
    fsync_dir(dir)
}

impl Store {
    pub fn new(dir: &Path, keys: Vec<[u8; 32]>) -> Store {
        Store { dir: dir.to_path_buf(), keys }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn releases(&self) -> PathBuf {
        self.dir.join("releases")
    }

    /// 一个版本目录：清单验签、文件哈希都对才算数
    pub fn load(&self, rel: &Path) -> Option<(Engine, Manifest)> {
        let m = fs::read(rel.join(MANIFEST)).ok()?;
        let s = fs::read(rel.join(SIGNATURE)).ok()?;
        let manifest = release::verify_manifest(&m, &s, &self.keys).ok()?;
        let bin = rel.join(BINARY);
        release::check_binary_file(&bin, manifest.artifact()?).ok()?;
        Some((
            Engine { path: bin, version: manifest.version.clone(), counter: manifest.counter, bundled: false },
            manifest,
        ))
    }

    fn link(&self, name: &str) -> Option<PathBuf> {
        let t = fs::read_link(self.dir.join(name)).ok()?;
        Some(self.dir.join(t))
    }

    /// 开机时：删掉写了一半的临时目录
    pub fn tidy(&self) {
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(".staging-") {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }

    /// 现在该用哪个引擎：current（验证通过、比固件自带的新）→ previous → 固件自带的
    pub fn resolve(&self, bundled: &Engine) -> Engine {
        for name in ["current", "previous"] {
            if let Some((e, _)) = self.link(name).and_then(|p| self.load(&p)) {
                if e.counter > bundled.counter {
                    return e;
                }
            }
        }
        bundled.clone()
    }

    /// 装过的最高序号
    pub fn highest(&self, bundled: &Engine) -> u64 {
        let file = fs::read_to_string(self.dir.join("highest")).ok().and_then(|s| s.trim().parse::<u64>().ok());
        let current = self.link("current").and_then(|p| self.load(&p)).map(|(e, _)| e.counter);
        [file, current, Some(bundled.counter)].into_iter().flatten().max().unwrap_or(0)
    }

    /// 准备一个临时暂存目录 `.staging-<序号>-<版本>`（流式下载直接往里写引擎文件；开机 tidy 会清理残留）
    pub fn prepare_stage(&self, m: &Manifest) -> Result<PathBuf, String> {
        let rels = self.releases();
        fs::create_dir_all(&rels).map_err(|e| e.to_string())?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        let name = format!("{}-{}", m.counter, m.version);
        let tmp = self.dir.join(format!(".staging-{name}"));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp).map_err(|e| e.to_string())?;
        Ok(tmp)
    }

    /// 补齐清单和签名并原子改名进 `releases/`（引擎文件已经写进 `tmp/mask-tunnel` 并校验过）。
    /// `running`：当前正在运行的引擎二进制路径（损坏的 current 退回自带版时，只要目标不是正在运行的那个即可覆写修复）。
    pub fn commit_stage(
        &self,
        tmp: &Path,
        m: &Manifest,
        manifest: &[u8],
        sig: &[u8],
        running: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let rels = self.releases();
        let name = format!("{}-{}", m.counter, m.version);
        let target = rels.join(&name);
        fs::set_permissions(tmp.join(BINARY), fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        write_synced(&tmp.join(MANIFEST), manifest, 0o644)?;
        write_synced(&tmp.join(SIGNATURE), sig, 0o644)?;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        fsync_dir(tmp)?;
        // 同一个版本以前装过（例如固件升级以后再装一次，或 current 损坏回退后重装修复）：只要不是正在运行的文件就换掉旧目录
        let in_use = match running {
            Some(cur) => target.join(BINARY) == cur,
            None => self.link("current").as_deref() == Some(target.as_path()),
        };
        if target.exists() && !in_use {
            let _ = fs::remove_dir_all(&target);
        }
        fs::rename(tmp, &target).map_err(|e| format!("新版本目录改名：{e}"))?;
        fsync_dir(&rels)?;
        Ok(target)
    }

    /// 把验证过的新版本写进 releases/（还不切换）。返回版本目录
    pub fn stage(&self, m: &Manifest, manifest: &[u8], sig: &[u8], binary: &[u8]) -> Result<PathBuf, String> {
        let tmp = self.prepare_stage(m)?;
        write_synced(&tmp.join(BINARY), binary, 0o755)?;
        self.commit_stage(&tmp, m, manifest, sig, None)
    }

    /// 切换到新版本：先记下最高序号，再 previous ← 原来的 current，current ← 新的。
    /// 最高序号写不进去就失败，什么都不切换（D84：防降级的底线必须落盘；只靠 current 兜底的话，current 指着的版本
    /// 坏了、退回 previous 时底线就降了，发现 39 的 L2）。先写序号：之后切换失败或者断电，序号已经是新版本的、
    /// current 还是旧的，这时可以再装一次同一个版本（§14.1：等于最高序号、现在用着的更旧时可以再装）
    pub fn activate(&self, rel: &Path, counter: u64) -> Result<(), String> {
        let name = rel.file_name().ok_or("bad release dir")?.to_string_lossy().into_owned();
        self.write_highest(counter).map_err(|e| format!("记下最高序号：{e}"))?;
        if let Ok(old) = fs::read_link(self.dir.join("current")) {
            swap_link(&self.dir, "previous", &old.to_string_lossy())?;
        }
        swap_link(&self.dir, "current", &format!("releases/{name}"))
    }

    fn write_highest(&self, counter: u64) -> Result<(), String> {
        let p = self.dir.join("highest");
        let old = fs::read_to_string(&p).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        let tmp = self.dir.join(".highest.new");
        let _ = fs::remove_file(&tmp);
        write_synced(&tmp, format!("{}\n", old.max(counter)).as_bytes(), 0o644)?;
        fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
        fsync_dir(&self.dir)
    }

    /// 丢掉一个没切换过去的版本（校验、启动、健康检查没过）
    pub fn discard(&self, rel: &Path) {
        if self.link("current").as_deref() != Some(rel) && self.link("previous").as_deref() != Some(rel) {
            let _ = fs::remove_dir_all(rel);
            let _ = fsync_dir(&self.releases());
        }
    }

    /// 只留 current 和 previous（§14.1：保留上一版作为回滚备份，删掉更早的）
    pub fn prune(&self) {
        let keep: Vec<PathBuf> = ["current", "previous"].iter().filter_map(|n| self.link(n)).collect();
        if let Ok(rd) = fs::read_dir(self.releases()) {
            for e in rd.flatten() {
                if !keep.contains(&e.path()) {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }

    /// 可写分区上还剩多少字节（装新版本之前检查放不放得下）
    pub fn free_bytes(&self) -> Option<u64> {
        let _ = fs::create_dir_all(&self.dir);
        let c = std::ffi::CString::new(self.dir.as_os_str().as_encoded_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0).then(|| st.f_bavail as u64 * st.f_frsize as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        store: Store,
        pk8: Vec<u8>,
        bundled: Engine,
        dir: PathBuf,
    }

    fn fixture(name: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("privd-engines-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (pk8, pubhex) = release::keygen().unwrap();
        let key = release::parse_key(&pubhex).unwrap();
        Fixture {
            store: Store::new(&dir.join("engines"), vec![key]),
            pk8,
            bundled: Engine {
                path: "/usr/bin/mask-tunnel".into(),
                version: "1.0-mask".into(),
                counter: 3,
                bundled: true,
            },
            dir,
        }
    }

    impl Fixture {
        fn release(&self, counter: u64, body: &[u8]) -> (Manifest, Vec<u8>, Vec<u8>) {
            let sha = release::hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
            let m = serde_json::to_vec(&serde_json::json!({
                "format": 1, "engine": "mask-tunnel", "version": format!("1.{counter}-mask"), "counter": counter,
                "min_privd": "0.1.0",
                "artifacts": { std::env::consts::ARCH: { "file": "mask-tunnel", "sha256": sha, "size": body.len() } }
            }))
            .unwrap();
            let sig = release::sign(&m, &self.pk8).unwrap().into_bytes();
            let parsed = release::verify_manifest(&m, &sig, &self.store.keys).unwrap();
            (parsed, m, sig)
        }

        fn install(&self, counter: u64, body: &[u8]) -> PathBuf {
            let (m, mb, sig) = self.release(counter, body);
            let rel = self.store.stage(&m, &mb, &sig, body).unwrap();
            self.store.activate(&rel, counter).unwrap();
            rel
        }
    }

    #[test]
    fn install_switch_and_fall_back() {
        let f = fixture("switch");
        let s = &f.store;
        assert_eq!(s.resolve(&f.bundled), f.bundled);
        assert_eq!(s.highest(&f.bundled), 3);
        // 写进去但还没切换：还用固件自带的（模拟"切换之前断电"）
        let (m, mb, sig) = f.release(5, b"five");
        let rel5 = s.stage(&m, &mb, &sig, b"five").unwrap();
        assert_eq!(s.resolve(&f.bundled), f.bundled);
        s.activate(&rel5, 5).unwrap();
        let e = s.resolve(&f.bundled);
        assert_eq!((e.counter, e.bundled, e.path.clone()), (5, false, rel5.join(BINARY)));
        assert_eq!(fs::metadata(&e.path).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(s.highest(&f.bundled), 5);
        // 再升级一次：previous 是 5；文件被改坏了就退回 previous
        let rel6 = f.install(6, b"six");
        assert_eq!(s.resolve(&f.bundled).counter, 6);
        fs::write(rel6.join(BINARY), b"sIx").unwrap();
        assert_eq!(s.resolve(&f.bundled).counter, 5);
        // 第三次：最早的那个被清掉
        let rel7 = f.install(7, b"seven");
        s.prune();
        assert!(!rel5.exists() && rel6.exists() && rel7.exists());
        // highest 文件丢了：从 current 找回来
        fs::remove_file(s.dir().join("highest")).unwrap();
        assert_eq!(s.highest(&f.bundled), 7);
        // 固件升级带来了更新的引擎（序号 9）：用固件自带的；最高序号是 9
        let newer = Engine { counter: 9, ..f.bundled.clone() };
        assert_eq!(s.resolve(&newer), newer);
        assert_eq!(s.highest(&newer), 9);
        let _ = fs::remove_dir_all(&f.dir);
    }

    /// D84：最高序号写不进去，安装失败，current、previous 都不动，没切换过去的版本能丢掉（发现 39 的 L2）
    #[test]
    fn activation_fails_when_the_floor_cannot_be_persisted() {
        let f = fixture("floor");
        let s = &f.store;
        let rel5 = f.install(5, b"five");
        let (m, mb, sig) = f.release(6, b"six");
        let rel6 = s.stage(&m, &mb, &sig, b"six").unwrap();
        // 挡住写最高序号用的临时文件
        fs::create_dir(s.dir().join(".highest.new")).unwrap();
        fs::write(s.dir().join(".highest.new").join("x"), b"").unwrap();
        assert!(s.activate(&rel6, 6).is_err(), "最高序号写不进去，不能切换");
        assert_eq!(s.resolve(&f.bundled).counter, 5, "current 不动");
        assert_eq!(fs::read_to_string(s.dir().join("highest")).unwrap().trim(), "5");
        assert!(fs::read_link(s.dir().join("previous")).is_err(), "previous 不动");
        s.discard(&rel6);
        assert!(!rel6.exists() && rel5.exists());
        let _ = fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn half_written_and_foreign_releases_are_ignored() {
        let f = fixture("half");
        let s = &f.store;
        let rel = f.install(5, b"five");
        // 清单被换成别的密钥签的：不算数，退回固件自带的
        let (pk8, _) = release::keygen().unwrap();
        let m = fs::read(rel.join(MANIFEST)).unwrap();
        fs::write(rel.join(SIGNATURE), release::sign(&m, &pk8).unwrap()).unwrap();
        assert_eq!(s.resolve(&f.bundled), f.bundled);
        // 写了一半的临时目录开机时删掉
        fs::create_dir_all(s.dir().join(".staging-9-x")).unwrap();
        s.tidy();
        assert!(!s.dir().join(".staging-9-x").exists());
        // 没切换过去的版本丢掉；current 指着的不丢
        let (m, mb, sig) = f.release(8, b"eight");
        let rel8 = s.stage(&m, &mb, &sig, b"eight").unwrap();
        s.discard(&rel8);
        assert!(!rel8.exists());
        s.discard(&rel);
        assert!(rel.exists());
        assert!(s.free_bytes().unwrap() > 0);
        let _ = fs::remove_dir_all(&f.dir);
    }
}
