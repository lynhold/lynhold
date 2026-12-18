//! 资源上限：WiFi 上的一台设备不能把网关占满，也不能把 privd 的口令限速器堵死（§12.3）。
//!
//! - 连接：同时最多 `MAX_CONNS` 个，每个客户端地址最多 `MAX_CONNS_PER_IP` 个；超了直接关掉新连接。
//! - 口令检查（登录、解锁、带口令的清除、换口令、初始化）：同时最多 2 个、每个客户端地址最多 1 个，
//!   超了马上回 429，不排队。privd 的限速器一次只算一个、失败后在锁里等（最多 16 倍基础延迟）：
//!   一个乱猜的客户端最多占一个名额，另一个地址上的主人总有一个名额，最多等它一次失败的延迟。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub const MAX_CONNS: usize = 32;
pub const MAX_CONNS_PER_IP: usize = 8;
pub const MAX_PASSWORD: usize = 2;
pub const MAX_PASSWORD_PER_IP: usize = 1;
/// 大于 256 KiB 的请求体（备份恢复，S-2）：同时最多 2 个、每个客户端地址最多 1 个，读之前就要拿到名额，
/// 最坏占 2 × 3 MiB 内存
pub const MAX_BIG_UPLOADS: usize = 2;
pub const MAX_BIG_UPLOADS_PER_IP: usize = 1;

/// 按客户端地址计数的名额
pub struct Slots {
    total: usize,
    per_ip: usize,
    used: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// 拿到的名额，丢掉时还回去
pub struct Slot {
    slots: Arc<Slots>,
    ip: IpAddr,
}

impl Slots {
    pub fn new(total: usize, per_ip: usize) -> Arc<Slots> {
        Arc::new(Slots { total, per_ip, used: Mutex::new((0, HashMap::new())) })
    }

    pub fn try_take(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let mut g = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let mine = g.1.get(&ip).copied().unwrap_or(0);
        if g.0 >= self.total || mine >= self.per_ip {
            return None;
        }
        g.0 += 1;
        g.1.insert(ip, mine + 1);
        Some(Slot { slots: self.clone(), ip })
    }

    pub fn in_use(&self) -> usize {
        self.used.lock().unwrap_or_else(|e| e.into_inner()).0
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = self.slots.used.lock().unwrap_or_else(|e| e.into_inner());
        g.0 -= 1;
        if let Some(n) = g.1.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                g.1.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_and_per_address() {
        let s = Slots::new(MAX_PASSWORD, MAX_PASSWORD_PER_IP);
        let a: IpAddr = "10.88.1.100".parse().unwrap();
        let b: IpAddr = "10.88.1.101".parse().unwrap();
        let c: IpAddr = "10.88.1.102".parse().unwrap();
        let x = s.try_take(a).unwrap();
        assert!(s.try_take(a).is_none(), "同一个地址只能有一个");
        let y = s.try_take(b).unwrap();
        assert!(s.try_take(c).is_none(), "总共两个");
        drop(x);
        assert_eq!(s.in_use(), 1);
        let _z = s.try_take(c).unwrap();
        drop(y);
        assert!(s.try_take(a).is_some());
    }
}
