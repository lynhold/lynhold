//! 放弃特权（§11.1）：以 root 启动、绑好 443 和 80，然后在读网络上的第一个字节之前，永久地变成 privweb。
//!
//! 为什么这样，不用别的办法：
//! - 给可执行文件 CAP_NET_BIND_SERVICE（文件能力）：OpenWrt 的 squashfs 和 Image Builder 不方便保留 xattr，
//!   而且进程会一直带着这个能力；
//! - 改 `net.ipv4.ip_unprivileged_port_start`：全局的，所有用户都能绑低端口了；
//! - guard 把 443 重定向到高端口：多一条规则，而且高端口上的程序换成别的也认不出来。
//!
//! 顺序：在 root 下清空能力的边界集（以后 exec 什么都拿不回能力）→ 清空附加组 → gid → uid（三个都换，
//! 内核随之清空许可、有效、可继承、环境四个能力集）→ no_new_privs → 逐项核对，任何一项不对就退出。

fn last_cap() -> u64 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(63)
}

fn errno() -> String {
    std::io::Error::last_os_error().to_string()
}

pub fn drop_to(uid: u32, gid: u32) -> Result<(), String> {
    if uid == 0 || gid == 0 {
        return Err("不能放弃成 root".into());
    }
    unsafe {
        for cap in 0..=last_cap() {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::EINVAL) {
                    return Err(format!("清能力边界集 {cap}：{e}"));
                }
            }
        }
        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(format!("setgroups：{}", errno()));
        }
        if libc::setresgid(gid, gid, gid) != 0 {
            return Err(format!("setresgid：{}", errno()));
        }
        if libc::setresuid(uid, uid, uid) != 0 {
            return Err(format!("setresuid：{}", errno()));
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!("no_new_privs：{}", errno()));
        }
    }
    verify(uid, gid)
}

/// 核对：三个 uid、三个 gid 都对，没有附加组，五个能力集都是空的，no_new_privs 打开，变不回 root
pub fn verify(uid: u32, gid: u32) -> Result<(), String> {
    let (mut r, mut e, mut s) = (0, 0, 0);
    unsafe {
        libc::getresuid(&mut r, &mut e, &mut s);
    }
    if (r, e, s) != (uid, uid, uid) {
        return Err(format!("uid 是 {r}/{e}/{s}"));
    }
    unsafe {
        libc::getresgid(&mut r, &mut e, &mut s);
    }
    if (r, e, s) != (gid, gid, gid) {
        return Err(format!("gid 是 {r}/{e}/{s}"));
    }
    if unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0 {
        return Err("还有附加组".into());
    }
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    for field in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let v = status.lines().find_map(|l| l.strip_prefix(&format!("{field}:"))).map(str::trim);
        if v.is_some_and(|v| v.trim_start_matches('0').is_empty()) {
            continue;
        }
        return Err(format!("{field} 不是空的：{v:?}"));
    }
    if !status.lines().any(|l| l.starts_with("NoNewPrivs:") && l.ends_with('1')) {
        return Err("no_new_privs 没打开".into());
    }
    if unsafe { libc::setuid(0) } == 0 {
        return Err("还能变回 root".into());
    }
    Ok(())
}
