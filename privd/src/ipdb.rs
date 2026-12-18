//! 出口所属国家的离线 IP 库（D127，DESIGN.md §11.6"出口所属国家的做法"）。
//!
//! 设备上的文件（`privd-gen ipdb` 生成）：
//! - 文件头 16 字节：`MASKIPC1`，IPv4 表的条数、IPv6 表的条数（各 4 字节，大端）；
//! - IPv4 表：每条 6 字节，区间起点（4 字节，大端）和国家代码（2 个 ASCII 大写字母）；
//! - IPv6 表：每条 10 字节，/64 前缀（8 字节，大端）和国家代码。
//!
//! 一条管到下一条的起点；相邻同国家的合并；`ZZ` 是没有国家（保留地址、没分配的）。IPv6 表里没有 IPv4 映射段
//! （`::ffff:0:0/96`），IPv4 映射地址按 IPv4 查。查的时候在文件里二分查找（按位置读），不整个读进内存。

use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"MASKIPC1";
const HEAD: u64 = 16;
const REC4: u64 = 6;
const REC6: u64 = 10;
/// 没有国家
const NONE: [u8; 2] = *b"ZZ";

type Cc = [u8; 2];

fn cc_of(s: &str) -> Option<Cc> {
    let b = s.as_bytes();
    (b.len() == 2 && b.iter().all(u8::is_ascii_uppercase)).then(|| [b[0], b[1]])
}

fn mapped_v4(a: &Ipv6Addr) -> Option<Ipv4Addr> {
    a.to_ipv4_mapped()
}

/// 往表里加一条：和上一条同起点的替换掉它，和上一条同国家的不加
fn push<K: PartialEq + Copy>(out: &mut Vec<(K, Cc)>, k: K, cc: Cc) {
    if out.last().is_some_and(|l| l.0 == k) {
        out.pop();
    }
    if out.last().is_some_and(|l| l.1 == cc) {
        return;
    }
    out.push((k, cc));
}

/// 从文本生成设备上的文件。每行"区间起点 国家代码"（`#` 开头的和空行跳过），同一种地址按从小到大排；
/// 一行管到同一种地址的下一行。IPv4 映射段的 IPv6 行跳过。IPv6 按 /64：一个 /64 里国家变了的，这个 /64 算它开头
/// 那个地址的国家，下一个 /64 起算它末尾的国家
pub fn build(text: &str) -> Result<Vec<u8>, String> {
    let mut v4: Vec<(u32, Cc)> = Vec::new();
    let mut v6: Vec<(u128, Cc)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || format!("第 {} 行格式不对：{line}", i + 1);
        let mut it = line.split_whitespace();
        let (Some(a), Some(c), None) = (it.next(), it.next(), it.next()) else { return Err(bad()) };
        let cc = cc_of(c).ok_or_else(bad)?;
        match a.parse::<IpAddr>().map_err(|_| bad())? {
            IpAddr::V4(a) => {
                let k = u32::from(a);
                if v4.last().is_some_and(|l| l.0 >= k) {
                    return Err(format!("第 {} 行没有按地址从小到大排", i + 1));
                }
                v4.push((k, cc));
            }
            IpAddr::V6(a) => {
                if mapped_v4(&a).is_some() {
                    continue;
                }
                let k = u128::from(a);
                if v6.last().is_some_and(|l| l.0 >= k) {
                    return Err(format!("第 {} 行没有按地址从小到大排", i + 1));
                }
                v6.push((k, cc));
            }
        }
    }

    let mut t4: Vec<(u32, Cc)> = Vec::new();
    for (k, cc) in v4 {
        push(&mut t4, k, cc);
    }

    let mut t6: Vec<(u64, Cc)> = Vec::new();
    let mut cur = NONE;
    let mut i = 0;
    while i < v6.len() {
        let p = (v6[i].0 >> 64) as u64;
        let at_start = if v6[i].0 as u64 == 0 { v6[i].1 } else { cur };
        let mut last = cur;
        while i < v6.len() && (v6[i].0 >> 64) as u64 == p {
            last = v6[i].1;
            i += 1;
        }
        push(&mut t6, p, at_start);
        if last != at_start && p != u64::MAX {
            push(&mut t6, p + 1, last);
        }
        cur = last;
    }

    let n4 = u32::try_from(t4.len()).map_err(|_| "IPv4 表太大")?;
    let n6 = u32::try_from(t6.len()).map_err(|_| "IPv6 表太大")?;
    let mut out = Vec::with_capacity(HEAD as usize + t4.len() * REC4 as usize + t6.len() * REC6 as usize);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&n4.to_be_bytes());
    out.extend_from_slice(&n6.to_be_bytes());
    for (k, cc) in t4 {
        out.extend_from_slice(&k.to_be_bytes());
        out.extend_from_slice(&cc);
    }
    for (k, cc) in t6 {
        out.extend_from_slice(&k.to_be_bytes());
        out.extend_from_slice(&cc);
    }
    Ok(out)
}

/// 打开的库
pub struct IpCountry {
    f: File,
    n4: u64,
    n6: u64,
}

impl IpCountry {
    /// 打开并核对文件头和长度
    pub fn open(path: &Path) -> io::Result<IpCountry> {
        let f = File::open(path)?;
        let mut head = [0u8; HEAD as usize];
        f.read_exact_at(&mut head, 0)?;
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "不是 IP 库的文件");
        if &head[..8] != MAGIC {
            return Err(bad());
        }
        let n4 = u64::from(u32::from_be_bytes(head[8..12].try_into().unwrap()));
        let n6 = u64::from(u32::from_be_bytes(head[12..16].try_into().unwrap()));
        if f.metadata()?.len() != HEAD + n4 * REC4 + n6 * REC6 {
            return Err(bad());
        }
        Ok(IpCountry { f, n4, n6 })
    }

    /// 两张表的条数
    pub fn counts(&self) -> (u64, u64) {
        (self.n4, self.n6)
    }

    /// 地址所属的国家（ISO 3166-1 的两个字母）；没有国家、读不了的是 None
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let cc = match ip {
            IpAddr::V4(a) => self.find(HEAD, self.n4, REC4, u64::from(u32::from(a)))?,
            IpAddr::V6(a) => match mapped_v4(&a) {
                Some(v4) => return self.lookup(IpAddr::V4(v4)),
                None => self.find(HEAD + self.n4 * REC4, self.n6, REC6, (u128::from(a) >> 64) as u64)?,
            },
        };
        (cc != NONE).then(|| String::from_utf8_lossy(&cc).into_owned())
    }

    /// 起点不大于 key 的最后一条的国家
    fn find(&self, base: u64, n: u64, rec: u64, key: u64) -> Option<Cc> {
        let klen = (rec - 2) as usize;
        let read = |i: u64| -> Option<(u64, Cc)> {
            let mut b = [0u8; REC6 as usize];
            self.f.read_exact_at(&mut b[..rec as usize], base + i * rec).ok()?;
            let mut k = [0u8; 8];
            k[8 - klen..].copy_from_slice(&b[..klen]);
            Some((u64::from_be_bytes(k), [b[klen], b[klen + 1]]))
        };
        // 找第一条起点大于 key 的，取它前面那条
        let (mut lo, mut hi) = (0u64, n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if read(mid)?.0 <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        Some(read(lo - 1)?.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(text: &str) -> (IpCountry, std::path::PathBuf) {
        let bytes = build(text).unwrap();
        let dir = std::env::temp_dir().join(format!("privd-ipdb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let path = dir.join(format!("{}.bin", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::write(&path, bytes).unwrap();
        (IpCountry::open(&path).unwrap(), path)
    }

    fn q(d: &IpCountry, a: &str) -> Option<String> {
        d.lookup(a.parse().unwrap())
    }

    #[test]
    fn v4_ranges_reach_the_next_start() {
        let (d, p) = db("# 注释\n\n0.0.0.0 ZZ\n1.0.0.0 AU\n1.0.1.0 CN\n1.0.4.0 CN\n8.8.8.0 US\n8.8.9.0 ZZ\n");
        assert_eq!(q(&d, "0.255.255.255"), None);
        assert_eq!(q(&d, "1.0.0.0"), Some("AU".into()));
        assert_eq!(q(&d, "1.0.0.255"), Some("AU".into()));
        assert_eq!(q(&d, "1.0.1.0"), Some("CN".into()));
        assert_eq!(q(&d, "8.8.7.255"), Some("CN".into()));
        assert_eq!(q(&d, "8.8.8.8"), Some("US".into()));
        assert_eq!(q(&d, "8.8.9.0"), None);
        assert_eq!(q(&d, "255.255.255.255"), None);
        // 相邻同国家的合并（1.0.4.0 CN 并进 1.0.1.0）
        assert_eq!(d.counts(), (5, 0));
        // IPv4 映射地址按 IPv4 查
        assert_eq!(q(&d, "::ffff:8.8.8.8"), Some("US".into()));
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn before_the_first_entry_is_unknown() {
        let (d, p) = db("10.0.0.0 JP\n");
        assert_eq!(q(&d, "9.255.255.255"), None);
        assert_eq!(q(&d, "10.0.0.1"), Some("JP".into()));
        assert_eq!(q(&d, "2001:db8::1"), None);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn v6_is_kept_per_64_and_mapped_rows_are_dropped() {
        let text = "\
::ffff:1.0.0.0 AU
2001:db8:: JP
2001:db8:0:5:: SG
2001:db8:0:5:8000:: US
2001:db8:0:7:1:: DE
2001:db8:0:9:: ZZ
";
        let (d, p) = db(text);
        assert_eq!(q(&d, "::ffff:1.0.0.1"), None, "IPv4 映射的行不进 IPv6 表，IPv4 表里也没有");
        assert_eq!(q(&d, "2001:db8::1"), Some("JP".into()));
        assert_eq!(q(&d, "2001:db8:0:4:ffff::"), Some("JP".into()));
        // 这个 /64 开头是 SG，末尾变成 US：这个 /64 算 SG，下一个 /64 起是 US
        assert_eq!(q(&d, "2001:db8:0:5:ffff::"), Some("SG".into()));
        assert_eq!(q(&d, "2001:db8:0:6::"), Some("US".into()));
        // 一个 /64 中间才开始的 DE：这个 /64 开头还是 US，下一个 /64 起是 DE
        assert_eq!(q(&d, "2001:db8:0:7::"), Some("US".into()));
        assert_eq!(q(&d, "2001:db8:0:8::"), Some("DE".into()));
        assert_eq!(q(&d, "2001:db8:0:9::1"), None);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(build("1.0.0.0 AU\n0.0.0.0 ZZ\n").unwrap_err().contains("第 2 行"));
        assert!(build("1.0.0.0 AU\n1.0.0.0 CN\n").is_err());
        assert!(build("1.0.0.0 au\n").is_err());
        assert!(build("1.0.0.0 AUS\n").is_err());
        assert!(build("1.0.0 AU\n").is_err());
        assert!(build("1.0.0.0 AU x\n").is_err());
        assert!(build("2001:db8::1 JP\n2001:db8:: JP\n").is_err());
    }

    #[test]
    fn bad_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("privd-ipdb-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.bin");
        let mut good = build("1.0.0.0 AU\n2001:db8:: JP\n").unwrap();
        std::fs::write(&path, &good).unwrap();
        assert!(IpCountry::open(&path).is_ok());
        good.pop();
        std::fs::write(&path, &good).unwrap();
        assert!(IpCountry::open(&path).is_err(), "长度和条数对不上");
        let mut other = build("1.0.0.0 AU\n").unwrap();
        other[0] = b'X';
        std::fs::write(&path, &other).unwrap();
        assert!(IpCountry::open(&path).is_err(), "文件头不对");
        std::fs::write(&path, b"MASK").unwrap();
        assert!(IpCountry::open(&path).is_err(), "太短");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
