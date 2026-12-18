//! 登录和会话（R2，DESIGN.md §11.1、§12.3）。
//!
//! privweb（R3）是一个无特权的进程，只把浏览器的请求转给 privd 的 unix socket。认证、会话、
//! 胁迫口令的检查都在 privd 里：拿到 socket 的 privweb 自己什么特权操作都做不了。
//!
//! - 谁在 socket 上：每个连接用 SO_PEERCRED 认对端的 uid。root 是本机管理员（`privd ctl`），
//!   不需要会话；privweb 的 uid 要按请求分类（`api.rs` 的 `gate`）；别的 uid 一律拒绝。
//! - 会话：令牌是 32 个随机字节（十六进制），只在登录时返回一次；privd 只在内存里记它的 SHA-256，
//!   不写存储，privd 重启所有人都要重新登录。空闲超时、最长寿命、最多几个会话都可以配置。
//! - 口令检查（登录、解锁、带口令的紧急清除、换口令）共用一个限速器：一次只算一个 Argon2，
//!   失败后延迟回复，连续失败时延迟翻倍（1、2、4、8、16 倍基础延迟，封顶），成功一次就复位。
//!   不会锁死：最坏每 16 倍基础延迟能试一次。

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// 延迟最多翻到基础延迟的这么多倍
const MAX_DELAY_FACTOR: u32 = 16;

/// 对端进程的 uid（SO_PEERCRED）。取不到返回 None（按拒绝处理）。
pub fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0 && len as usize == std::mem::size_of::<libc::ucred>()).then_some(cred.uid)
}

/// 常数时间比较（长度不是秘密：长度不同直接返回 false）
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    subtle::ConstantTimeEq::ct_eq(a, b).into()
}

/// 令牌的 SHA-256。令牌必须是 64 个小写十六进制字符，否则不算令牌。
fn token_hash(token: &str) -> Option<[u8; 32]> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let d = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Some(out)
}

struct Session {
    hash: [u8; 32],
    created: Instant,
    last: Instant,
}

/// 会话表：只在内存里，只存令牌的哈希。
pub struct Sessions {
    list: Vec<Session>,
    idle: Duration,
    max_age: Duration,
    max: usize,
    /// 每次 clear() 加一：登录/解锁在耗时操作前后比对，避免在锁定/清除/换口令之后还签发新会话
    gen: u64,
}

impl Sessions {
    pub fn new(idle: Duration, max_age: Duration, max: usize) -> Self {
        Sessions { list: Vec::new(), idle, max_age, max: max.max(1), gen: 0 }
    }

    pub fn generation(&self) -> u64 {
        self.gen
    }

    /// 只有这期间没有发生过 clear() 才新建会话
    pub fn create_if_gen(&mut self, now: Instant, expected: u64) -> Option<String> {
        (self.gen == expected).then(|| self.create(now))
    }

    fn expire(&mut self, now: Instant) {
        let (idle, max_age) = (self.idle, self.max_age);
        self.list.retain(|s| now.duration_since(s.last) < idle && now.duration_since(s.created) < max_age);
    }

    /// 新建一个会话，返回令牌（只有这一次能看到它）。满了就丢掉最老的。
    pub fn create(&mut self, now: Instant) -> String {
        self.expire(now);
        while self.list.len() >= self.max {
            let oldest = (0..self.list.len()).min_by_key(|&i| self.list[i].created).unwrap();
            self.list.remove(oldest);
        }
        let token = super::sys::random_hex(32);
        let hash = token_hash(&token).expect("random_hex 输出的是小写十六进制");
        self.list.push(Session { hash, created: now, last: now });
        token
    }

    /// 令牌有效就刷新空闲时间、返回真。每次都和表里每一项比一遍（常数时间，不提前结束）。
    pub fn check(&mut self, token: &str, now: Instant) -> bool {
        self.expire(now);
        let Some(h) = token_hash(token) else { return false };
        let mut found = None;
        for (i, s) in self.list.iter().enumerate() {
            if ct_eq(&s.hash, &h) {
                found = Some(i);
            }
        }
        match found {
            Some(i) => {
                self.list[i].last = now;
                true
            }
            None => false,
        }
    }

    /// 登出：去掉这个会话
    pub fn remove(&mut self, token: &str) -> bool {
        let Some(h) = token_hash(token) else { return false };
        let before = self.list.len();
        self.list.retain(|s| !ct_eq(&s.hash, &h));
        self.list.len() != before
    }

    /// 锁定、紧急清除、换口令、紧急断网：所有会话作废
    pub fn clear(&mut self) {
        self.list.clear();
        self.gen = self.gen.wrapping_add(1);
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

/// 口令检查的限速器：连续失败的次数决定下一次失败后等多久。
pub struct Limiter {
    failures: u32,
    base: Duration,
}

impl Limiter {
    pub fn new(base: Duration) -> Self {
        Limiter { failures: 0, base }
    }

    /// 记一次失败，返回这次回复前要等多久：1、2、4、8、16 倍基础延迟，之后一直是 16 倍
    pub fn failed(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let factor = 1u32 << (self.failures - 1).min(MAX_DELAY_FACTOR.trailing_zeros());
        self.base * factor
    }

    pub fn succeeded(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn sessions_expire_when_idle_or_too_old() {
        let t0 = Instant::now();
        let mut s = Sessions::new(10 * S, 30 * S, 8);
        let a = s.create(t0);
        assert_eq!(a.len(), 64);
        assert!(s.check(&a, t0 + 9 * S), "空闲不到 10 秒");
        assert!(s.check(&a, t0 + 18 * S), "上次用过之后又不到 10 秒：刷新了空闲时间");
        assert!(!s.check(&a, t0 + 29 * S), "空闲超过 10 秒");
        let b = s.create(t0);
        for k in 1..=5 {
            assert!(s.check(&b, t0 + k * 5 * S), "一直在用");
        }
        assert!(!s.check(&b, t0 + 30 * S), "最长寿命 30 秒，再怎么用也到期");
        assert!(s.is_empty());
    }

    #[test]
    fn at_most_max_sessions_oldest_dropped() {
        let t0 = Instant::now();
        let mut s = Sessions::new(100 * S, 100 * S, 3);
        let toks: Vec<String> = (0..4).map(|i| s.create(t0 + i * S)).collect();
        assert_eq!(s.len(), 3);
        assert!(!s.check(&toks[0], t0 + 5 * S), "最老的被丢掉");
        assert!(toks[1..].iter().all(|t| s.check(t, t0 + 5 * S)));
    }

    #[test]
    fn logout_clear_and_garbage_tokens() {
        let t0 = Instant::now();
        let mut s = Sessions::new(100 * S, 100 * S, 8);
        let a = s.create(t0);
        let b = s.create(t0);
        assert!(s.remove(&a) && !s.check(&a, t0) && s.check(&b, t0));
        assert!(!s.remove(&a), "已经登出过");
        for bad in ["", "x", &a.to_uppercase(), &a[..63], &format!("{a}0"), &"g".repeat(64)] {
            assert!(!s.check(bad, t0), "{bad}");
        }
        // 只差一位的令牌不算
        let mut c = b.clone().into_bytes();
        c[10] = if c[10] == b'0' { b'1' } else { b'0' };
        assert!(!s.check(std::str::from_utf8(&c).unwrap(), t0));
        s.clear();
        assert!(!s.check(&b, t0));
    }

    #[test]
    fn tokens_are_random_and_only_hashes_are_kept() {
        let t0 = Instant::now();
        let mut s = Sessions::new(S, S, 8);
        let a = s.create(t0);
        let b = s.create(t0);
        assert_ne!(a, b);
        let h = token_hash(&a).unwrap();
        assert!(s.list.iter().any(|x| x.hash == h));
        assert!(!s.list.iter().any(|x| x.hash[..] == a.as_bytes()[..32]), "表里只有哈希");
    }

    #[test]
    fn limiter_doubles_to_a_cap_and_resets() {
        let mut l = Limiter::new(Duration::from_millis(100));
        let got: Vec<u128> = (0..7).map(|_| l.failed().as_millis()).collect();
        assert_eq!(got, [100, 200, 400, 800, 1600, 1600, 1600]);
        l.succeeded();
        assert_eq!(l.failed().as_millis(), 100, "成功一次就复位");
    }
}
