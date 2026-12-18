//! 设备的时钟会被往前往后调（经隧道对时、按浏览器校准、有人改了它，DESIGN.md §6.6、D85），所以 privd 和 privweb 里
//! 一切超时、会话的寿命、口令检查的限速、线路检查、配置事务的等待都只用单调时钟（`Instant`、`Condvar::wait_timeout`、
//! `thread::sleep`、套接字的超时），从不读墙上的时钟。墙上的时钟只在这几个地方读：
//! - privd/src/daemon/clock.rs：时钟本身（读、调、写 RTC）
//! - privd/src/model.rs 的 `unix_now`：只用来显示（订阅的更新时间、测速结果是多久以前的）
//!
//! 别处出现 `SystemTime`、`UNIX_EPOCH`、`CLOCK_REALTIME`、`gettimeofday` 这个测试就失败。

use std::fs;
use std::path::{Path, PathBuf};

const ALLOWED: &[&str] = &["privd/src/daemon/clock.rs", "privd/src/model.rs"];
const WALL_CLOCK: &[&str] = &["SystemTime", "UNIX_EPOCH", "CLOCK_REALTIME", "gettimeofday", "clock_settime"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_the_clock_module_reads_the_wall_clock() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for d in ["privd/src", "privweb/src"] {
        rust_files(&repo.join(d), &mut files);
    }
    assert!(files.len() > 30, "源码没找到：{}", files.len());
    let mut bad = Vec::new();
    for f in files {
        let rel = f.strip_prefix(repo).unwrap().to_string_lossy().into_owned();
        if ALLOWED.contains(&rel.as_str()) {
            continue;
        }
        for (i, line) in fs::read_to_string(&f).unwrap().lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if WALL_CLOCK.iter().any(|w| code.contains(w)) {
                bad.push(format!("{rel}:{}：{}", i + 1, line.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "这些地方读了墙上的时钟（超时、会话、限速要用单调时钟）：\n{}", bad.join("\n"));
}

#[test]
fn the_wall_clock_in_model_is_for_display_only() {
    // unix_now 的调用者：订阅的更新时间（导入时记下）、测速结果的时间（视图），都只用来显示
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    rust_files(&repo.join("privd/src"), &mut files);
    let mut users: Vec<String> = files
        .iter()
        .filter(|f| fs::read_to_string(f).unwrap().contains("unix_now()"))
        .map(|f| f.strip_prefix(repo).unwrap().to_string_lossy().into_owned())
        .collect();
    users.sort();
    assert_eq!(users, ["privd/src/daemon/import.rs", "privd/src/daemon/view.rs", "privd/src/model.rs"]);
}
