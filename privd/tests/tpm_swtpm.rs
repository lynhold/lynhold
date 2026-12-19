//! privd 自己拼的 TPM 2.0 命令对一块真的（软件）TPM 走一遍（D81）：swtpm 0.7 的套接字收发的就是
//! 原始的 TPM 命令。设备密钥的整个生命周期：定义、写、加写锁、读、核对属性、删；以及有人故意触发
//! 字典攻击锁定以后（用 tpm2-tools 对一个受保护的索引反复输错口令），设备密钥照样读得出、照样能定义新槽。
//!
//! 需要 swtpm 和 tpm2-tools；设置 PRIVD_SWTPM_TEST=1 才运行（CI 的 sim 任务装了它们，.github/workflows/sim.yml）。

use privd::tpm::{self, Tpm, TpmError, Transport};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// 经 Unix 套接字，不用 TCP：随便挑一个端口，碰上本机往外的连接正用着它，swtpm 就起不来
struct Swtpm {
    child: Child,
    sock: PathBuf,
    dir: PathBuf,
}

impl Swtpm {
    fn start() -> Swtpm {
        let dir = std::env::temp_dir().join(format!("privd-swtpm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // tpm2-tools 只要数据套接字的路径，控制套接字的名字固定是它加上 .ctrl
        let sock = dir.join("sock");
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let mut child = Command::new("swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg("--tpmstate")
            .arg(format!("dir={}", dir.display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", sock.display()))
            .arg("--ctrl")
            .arg(format!("type=unixio,path={}.ctrl", sock.display()))
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("启动 swtpm");
        for _ in 0..300 {
            if UnixStream::connect(&sock).is_ok() {
                return Swtpm { child, sock, dir };
            }
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        panic!("swtpm 没有起来（{:?}）：{log}", child.wait());
    }

    fn tools(&self, args: &[&str]) -> std::process::Output {
        Command::new(args[0])
            .args(&args[1..])
            .env("TPM2TOOLS_TCTI", format!("swtpm:path={}", self.sock.display()))
            .output()
            .unwrap()
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// swtpm 的数据套接字：每条命令一个连接，读回复头里的长度
struct Data(PathBuf);

impl Transport for Data {
    fn transmit(&mut self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut s = UnixStream::connect(&self.0).map_err(|e| TpmError::Io(e.to_string()))?;
        s.write_all(cmd).map_err(|e| TpmError::Io(e.to_string()))?;
        let mut head = [0u8; 10];
        s.read_exact(&mut head).map_err(|e| TpmError::Io(e.to_string()))?;
        let n = u32::from_be_bytes(head[2..6].try_into().unwrap()) as usize;
        let mut rest = vec![0u8; n.saturating_sub(10)];
        s.read_exact(&mut rest).map_err(|e| TpmError::Io(e.to_string()))?;
        Ok([head.as_slice(), &rest].concat())
    }
}

#[test]
fn device_key_lifecycle_on_swtpm() {
    if std::env::var("PRIVD_SWTPM_TEST").as_deref() != Ok("1") {
        eprintln!("未设置 PRIVD_SWTPM_TEST=1，跳过");
        return;
    }
    let sw = Swtpm::start();
    let mut t = Tpm::new(Data(sw.sock.clone()));
    let idx = 0x0130_6D61;

    let h = t.health().unwrap();
    assert!(h.family_2_0 && !h.owner_auth_set && !h.in_lockout, "{h:?}");
    assert!(tpm::is_missing(&t.nv_read_public(idx).unwrap_err()));

    // 定义、写、加写锁、读
    t.nv_define(idx, 32, tpm::KEY_ATTRS).unwrap();
    assert_eq!(
        t.nv_define(idx, 32, tpm::KEY_ATTRS).map_err(|e| match e {
            TpmError::Rc(rc) => tpm::rc_base(rc),
            _ => 0,
        }),
        Err(tpm::TPM_RC_NV_DEFINED)
    );
    let key = [0x5Au8; 32];
    t.nv_write(idx, &key).unwrap();
    t.nv_write_lock(idx).unwrap();
    let p = t.nv_read_public(idx).unwrap();
    assert_eq!(p.attributes & !tpm::STATE_ATTRS, tpm::KEY_ATTRS);
    assert_ne!(p.attributes & tpm::TPMA_NV_WRITTEN, 0);
    assert_ne!(p.attributes & tpm::TPMA_NV_WRITELOCKED, 0);
    assert_eq!((p.data_size, p.name_alg, p.auth_policy.len()), (32, tpm::TPM_ALG_SHA256, 0));
    assert_eq!(t.nv_read(idx, 32).unwrap().as_slice(), &key);
    // 写锁以后再也写不进去（直到删掉这个索引）
    let e = t.nv_write(idx, &[1u8; 32]).unwrap_err();
    assert_eq!(e, TpmError::Rc(tpm::TPM_RC_NV_LOCKED), "{e}");
    assert!(t.nv_indices().unwrap().contains(&idx));

    // tpm2-tools 看到的属性和我们定义的一样
    let out = sw.tools(&["tpm2_nvreadpublic", "0x01306d61"]);
    let text = String::from_utf8_lossy(&out.stdout);
    for a in ["authwrite", "writedefine", "authread", "no_da", "written", "writelocked"] {
        assert!(text.contains(a), "缺属性 {a}：{text}");
    }

    // 有人故意触发字典攻击锁定：对一个受保护（没有 NO_DA）的索引反复输错口令
    assert!(sw
        .tools(&["tpm2_nvdefine", "0x01306d70", "-C", "o", "-s", "8", "-p", "secret", "-a", "authread|authwrite"])
        .status
        .success());
    for _ in 0..40 {
        let _ = sw.tools(&["tpm2_nvread", "0x01306d70", "-C", "0x01306d70", "-P", "wrong", "-s", "8"]);
        if t.health().unwrap().in_lockout {
            break;
        }
    }
    assert!(t.health().unwrap().in_lockout, "应该进入了锁定");
    // 设备密钥带 NO_DA：锁定期间照样读得出；owner 层不受字典攻击保护：照样能定义、删除
    assert_eq!(t.nv_read(idx, 32).unwrap().as_slice(), &key);
    t.nv_define(idx + 1, 32, tpm::KEY_ATTRS).unwrap();
    t.nv_undefine(idx + 1).unwrap();

    // 删掉：再读就是"不存在"
    t.nv_undefine(idx).unwrap();
    assert!(tpm::is_missing(&t.nv_read(idx, 32).unwrap_err()));
    assert!(tpm::is_missing(&t.nv_undefine(idx).unwrap_err()));
    assert!(!t.nv_indices().unwrap().contains(&idx));

    // owner 层设了口令：privd 定义不了索引（这时设备绑定不可用），health 看得出来
    assert!(sw.tools(&["tpm2_changeauth", "-c", "o", "ownerpw"]).status.success());
    assert!(t.health().unwrap().owner_auth_set);
    let e = t.nv_define(idx, 32, tpm::KEY_ATTRS).unwrap_err();
    assert!(
        matches!(e, TpmError::Rc(rc) if tpm::rc_base(rc) == tpm::TPM_RC_BAD_AUTH || tpm::rc_base(rc) == tpm::TPM_RC_AUTH_FAIL),
        "{e}"
    );
}
