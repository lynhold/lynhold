//! OpenVPN 的 `.ovpn` 文件（D121）。
//!
//! 只接内嵌的证书和密钥（`<ca>`、`<cert>`、`<key>`、`<tls-auth>`、`<tls-crypt>`、`<tls-crypt-v2>`、
//! `<peer-fingerprint>`、`<auth-user-pass>`）；写成文件路径的跳过（`file_reference`：引擎不读设备上的文件，
//! 文件也不在导入的内容里）。一份文件一个节点：引擎启动时 VPN 端点就连上服务器，一个节点一个会话。
//! 第一行 `remote` 的主机是节点的主机；同一个主机的其余 `remote`（别的端口、别的协议）写进节点的
//! `remotes`，由引擎依次尝试；别的主机的 `remote` 略过（`ovpn_remote_unused`），在预览里列出。
//!
//! 有 `auth-user-pass`、没有内嵌账号时，用户名、密码先留空字符串，由 privd 用导入请求里的账号填上
//! （账号不进 privparse）；没填的由 privd 跳过（`ovpn_credentials_required`）。
//!
//! 跳过整份文件的：静态密钥模式、`dev tap`、开了压缩、`static-challenge`、认不出的指令。只影响本机的指令
//! （日志、重连、路由、DNS、脚本等）忽略，脚本一律不运行；服务器推的路由和 DNS 引擎也不接收（`route_no_pull`）。

use super::{clean_name, skip, Item, ParsedNode};
use crate::check::{OVPN_AUTH, OVPN_CIPHERS, OVPN_MAX_REMOTES};
use crate::model::{OvpnRemote, OvpnWrap, Protocol};

/// 内嵌块的最大字节数（证书链、密钥）
const MAX_BLOCK: usize = 16 * 1024;
/// 最多接多少行 `remote`
const MAX_REMOTES: usize = 64;

/// 只影响本机、和连接本身无关的指令：忽略
const IGNORED: &[&str] = &[
    "client",
    "tls-client",
    "pull",
    "nobind",
    "bind",
    "float",
    "persist-key",
    "persist-tun",
    "persist-remote-ip",
    "persist-local-ip",
    "resolv-retry",
    "remote-random",
    "remote-random-hostname",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "hand-window",
    "tls-timeout",
    "ping",
    "ping-restart",
    "ping-exit",
    "ping-timer-rem",
    "keepalive",
    "inactive",
    "explicit-exit-notify",
    "reneg-sec",
    "reneg-bytes",
    "reneg-pkts",
    "replay-window",
    "mute-replay-warnings",
    "verb",
    "mute",
    "log",
    "log-append",
    "status",
    "status-version",
    "writepid",
    "daemon",
    "syslog",
    "suppress-timestamps",
    "machine-readable-output",
    "user",
    "group",
    "chroot",
    "fast-io",
    "sndbuf",
    "rcvbuf",
    "txqueuelen",
    "tun-mtu-extra",
    "link-mtu",
    "mtu-disc",
    "mtu-test",
    "tun-ipv6",
    "route",
    "route-ipv6",
    "route-gateway",
    "route-metric",
    "route-delay",
    "route-method",
    "route-nopull",
    "route-noexec",
    "redirect-gateway",
    "redirect-private",
    "block-ipv6",
    "block-outside-dns",
    "dhcp-option",
    "dns",
    "pull-filter",
    "ifconfig-nowarn",
    "allow-pull-fqdn",
    "script-security",
    "up",
    "down",
    "up-delay",
    "up-restart",
    "down-pre",
    "route-up",
    "route-pre-down",
    "ipchange",
    "setenv",
    "setenv-safe",
    "push-peer-info",
    "auth-nocache",
    "auth-retry",
    "auth-token-user",
    "ignore-unknown-option",
    "allow-compression",
    "tls-version-min",
    "tls-version-max",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-groups",
    "tls-cert-profile",
    "ecdh-curve",
    "key-method",
    "keysize",
    "ncp-disable",
    "opt-verify",
    "management-query-passwords",
    "windows-driver",
    "disable-dco",
    "dev-node",
];

/// 文件内容像不像 `.ovpn`：有 `remote` 行，另外有 `client`、`dev tun`/`dev tap` 或内嵌的 `<ca>` 之一
pub fn looks_like(t: &str) -> bool {
    let mut remote = false;
    let mut other = false;
    for l in t.lines() {
        let l = l.trim();
        let w = l.split_whitespace().next().unwrap_or("").trim_start_matches("--");
        match w {
            "remote" => remote = true,
            "client" | "tls-client" | "dev" | "<ca>" | "auth-user-pass" => other = true,
            _ => {}
        }
    }
    remote && other
}

/// 一行的参数：按空白分开，支持双引号、单引号和反斜杠转义（OpenVPN 配置文件的写法）
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' => {
                has = true;
                for d in chars.by_ref() {
                    if d == c {
                        break;
                    }
                    cur.push(d);
                }
            }
            '\\' => {
                has = true;
                if let Some(d) = chars.next() {
                    cur.push(d);
                }
            }
            c if c.is_whitespace() => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            // 和 OpenVPN 相同：不在引号里、不在一个词中间的 `#`、`;` 开始注释，到行尾
            '#' | ';' if !has => break,
            c => {
                has = true;
                cur.push(c);
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

#[derive(Default)]
struct Conf {
    remotes: Vec<(String, Option<u16>, Option<String>)>,
    port: Option<u16>,
    proto: Option<String>,
    blocks: Vec<(String, String)>,
    peer_fingerprint: Vec<String>,
    tls_auth_dir: Option<String>,
    key_direction: Option<String>,
    auth_user_pass: bool,
    verify_name: Option<(String, String)>,
    data_ciphers: Option<Vec<String>>,
    fallback: Option<String>,
    cipher: Option<String>,
    auth: Option<String>,
    mtu: Option<u32>,
    mss_fix: Option<u32>,
    compress: Option<String>,
}

/// `udp`、`tcp`、`tcp-client`、`udp4`、`tcp6-client` 这类写法归成 udp 或 tcp
fn net(p: &str) -> Option<String> {
    match p.to_ascii_lowercase().as_str() {
        "udp" | "udp4" | "udp6" => Some("udp".into()),
        "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client" => Some("tcp".into()),
        _ => None,
    }
}

fn fingerprint(f: &str) -> Option<String> {
    let h: String = f.trim().chars().filter(|c| *c != ':').collect::<String>().to_ascii_lowercase();
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(h)
}

/// 读一遍文件；遇到要跳过整份文件的情况返回原因
fn read(t: &str) -> Result<Conf, String> {
    let mut c = Conf::default();
    let mut lines = t.lines();
    while let Some(raw) = lines.next() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // 内嵌块：<名字> … </名字>
        if let Some(tag) = line.strip_prefix('<').and_then(|l| l.strip_suffix('>')).filter(|l| !l.starts_with('/')) {
            let tag = tag.trim().to_ascii_lowercase();
            let end = format!("</{tag}>");
            let mut body = String::new();
            let mut closed = false;
            for l in lines.by_ref() {
                if l.trim().eq_ignore_ascii_case(&end) {
                    closed = true;
                    break;
                }
                body.push_str(l.trim_end());
                body.push('\n');
                if body.len() > MAX_BLOCK {
                    return Err("field_too_long".into());
                }
            }
            if !closed {
                return Err(format!("ovpn_option_unsupported:{tag}"));
            }
            match tag.as_str() {
                "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "auth-user-pass" => {
                    c.blocks.push((tag, body))
                }
                "peer-fingerprint" => {
                    for l in body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                        c.peer_fingerprint.push(fingerprint(l).ok_or("ovpn_option_unsupported:peer-fingerprint")?);
                    }
                }
                "secret" => return Err("ovpn_static_key_unsupported".into()),
                _ => return Err(format!("ovpn_option_unsupported:{tag}")),
            }
            continue;
        }
        let w = words(line);
        let Some(d) = w.first() else { continue };
        let d = d.trim_start_matches("--").to_ascii_lowercase();
        let arg = |i: usize| w.get(i).map(String::as_str);
        let inline = |i: usize| arg(i).is_none_or(|a| a == "[inline]");
        match d.as_str() {
            "remote" => {
                let Some(h) = arg(1) else { return Err("missing_server".into()) };
                let port = match arg(2) {
                    Some(p) => Some(p.parse().map_err(|_| "invalid_port")?),
                    None => None,
                };
                let proto = match arg(3) {
                    Some(p) => Some(net(p).ok_or_else(|| format!("ovpn_option_unsupported:proto {p}"))?),
                    None => None,
                };
                if c.remotes.len() < MAX_REMOTES {
                    c.remotes.push((h.to_string(), port, proto));
                }
            }
            "port" | "rport" => c.port = Some(arg(1).and_then(|p| p.parse().ok()).ok_or("invalid_port")?),
            "proto" => {
                let p = arg(1).unwrap_or("");
                c.proto = Some(net(p).ok_or_else(|| format!("ovpn_option_unsupported:proto {p}"))?);
            }
            "dev" => {
                if arg(1).is_some_and(|v| v.starts_with("tap")) {
                    return Err("ovpn_tap_unsupported".into());
                }
            }
            "dev-type" => {
                if arg(1) == Some("tap") {
                    return Err("ovpn_tap_unsupported".into());
                }
            }
            "secret" => return Err("ovpn_static_key_unsupported".into()),
            "static-challenge" => return Err("ovpn_challenge_unsupported".into()),
            "comp-lzo" => match arg(1) {
                Some("no") => c.compress = Some("lzo-no".into()),
                _ => return Err("ovpn_compression_unsupported".into()),
            },
            "compress" => match arg(1) {
                None | Some("stub") => c.compress = Some("stub".into()),
                Some("stub-v2") => c.compress = Some("stub-v2".into()),
                _ => return Err("ovpn_compression_unsupported".into()),
            },
            "ca" | "cert" | "key" | "tls-crypt" | "tls-crypt-v2" => {
                if !inline(1) {
                    return Err("file_reference".into());
                }
            }
            "tls-auth" => {
                if !inline(1) {
                    return Err("file_reference".into());
                }
                c.tls_auth_dir = arg(2).map(str::to_string);
            }
            "key-direction" => c.key_direction = arg(1).map(str::to_string),
            "peer-fingerprint" => {
                if let Some(f) = arg(1) {
                    c.peer_fingerprint.push(fingerprint(f).ok_or("ovpn_option_unsupported:peer-fingerprint")?);
                }
            }
            "auth-user-pass" => c.auth_user_pass = true,
            "remote-cert-tls" | "ns-cert-type" => {
                if arg(1) != Some("server") {
                    return Err(format!("ovpn_option_unsupported:{d}"));
                }
            }
            "verify-x509-name" => {
                let name = arg(1).ok_or("ovpn_option_unsupported:verify-x509-name")?;
                let ty = arg(2).unwrap_or("subject");
                if !["subject", "name", "name-prefix"].contains(&ty) {
                    return Err("ovpn_option_unsupported:verify-x509-name".into());
                }
                c.verify_name = Some((name.to_string(), ty.to_string()));
            }
            "data-ciphers" | "ncp-ciphers" => {
                c.data_ciphers = Some(arg(1).unwrap_or("").split(':').map(|x| x.trim().to_ascii_uppercase()).collect())
            }
            "data-ciphers-fallback" => c.fallback = arg(1).map(str::to_ascii_uppercase),
            "cipher" => c.cipher = arg(1).map(str::to_ascii_uppercase),
            "auth" => c.auth = arg(1).map(str::to_ascii_uppercase),
            "tun-mtu" => c.mtu = arg(1).and_then(|v| v.parse().ok()),
            // 不带数值的用引擎的默认值；0 是关掉，也用默认值
            "mssfix" => c.mss_fix = arg(1).and_then(|v| v.parse().ok()).filter(|v| *v != 0),
            d if IGNORED.contains(&d) => {}
            d => return Err(format!("ovpn_option_unsupported:{d}")),
        }
    }
    Ok(c)
}

/// 解析 `.ovpn` 的内容：一份文件一个节点
pub fn parse(t: &str) -> Vec<Item> {
    let name = "openvpn";
    let c = match read(t) {
        Ok(c) => c,
        Err(e) => return vec![skip(name, e)],
    };
    if c.remotes.is_empty() {
        return vec![skip(name, "missing_server")];
    }
    let block = |tag: &str| c.blocks.iter().find(|(t, _)| t == tag).map(|(_, b)| b.clone());
    let ca = block("ca");
    if ca.is_none() && c.peer_fingerprint.is_empty() {
        return vec![skip(name, "invalid_credentials")];
    }
    let (cert, key) = (block("cert"), block("key"));
    if cert.is_some() != key.is_some() {
        return vec![skip(name, "invalid_credentials")];
    }
    // 账号：内嵌的两行；没有内嵌时先留空，由 privd 用导入请求里的填上
    let (username, password) = match block("auth-user-pass") {
        Some(b) => {
            let mut l = b.lines();
            match (l.next().map(str::trim), l.next()) {
                (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => (Some(u.to_string()), Some(p.to_string())),
                _ => return vec![skip(name, "invalid_credentials")],
            }
        }
        None if c.auth_user_pass => (Some(String::new()), Some(String::new())),
        None => (None, None),
    };
    if cert.is_none() && username.is_none() {
        return vec![skip(name, "invalid_credentials")];
    }
    let tls_wrap = if let Some(k) = block("tls-crypt-v2") {
        Some(OvpnWrap { mode: "tls-crypt-v2".into(), key: k, direction: None })
    } else if let Some(k) = block("tls-crypt") {
        Some(OvpnWrap { mode: "tls-crypt".into(), key: k, direction: None })
    } else if let Some(k) = block("tls-auth") {
        let dir = match c.tls_auth_dir.as_deref().or(c.key_direction.as_deref()) {
            Some("1") => Some("client".to_string()),
            Some("0") => Some("server".to_string()),
            None => None,
            Some(_) => return vec![skip(name, "ovpn_option_unsupported:key-direction")],
        };
        Some(OvpnWrap { mode: "tls-auth".into(), key: k, direction: dir })
    } else {
        None
    };
    // data-ciphers 里认不出的算法去掉，一个都不剩时跳过；cipher（老的写法）只做回退，不支持的就不用它回退
    let data_ciphers = match &c.data_ciphers {
        Some(list) => {
            let ok: Vec<String> = list.iter().filter(|x| OVPN_CIPHERS.contains(&x.as_str())).cloned().collect();
            if ok.is_empty() {
                return vec![skip(name, "ovpn_cipher_unsupported")];
            }
            ok
        }
        None => vec![],
    };
    let fallback = match (&c.fallback, &c.cipher) {
        (Some(f), _) if !OVPN_CIPHERS.contains(&f.as_str()) => return vec![skip(name, "ovpn_cipher_unsupported")],
        (Some(f), _) => Some(f.clone()),
        (None, Some(x)) if OVPN_CIPHERS.contains(&x.as_str()) => Some(x.clone()),
        _ => None,
    };
    if c.auth.as_deref().is_some_and(|a| !OVPN_AUTH.contains(&a)) {
        return vec![skip(name, "ovpn_cipher_unsupported")];
    }
    // 节点用第一行 `remote` 的主机；同一个主机的其余入口留给引擎依次尝试，别的主机的略过
    let entry = |port: &Option<u16>, proto: &Option<String>| {
        (port.or(c.port).unwrap_or(1194), proto.clone().or(c.proto.clone()).unwrap_or_else(|| "udp".into()))
    };
    let (host, port, network) = {
        let (h, p, n) = &c.remotes[0];
        let (p, n) = entry(p, n);
        (h.clone(), p, n)
    };
    if port == 0 {
        return vec![skip(&host, "invalid_port")];
    }
    let mut out = Vec::new();
    let mut remotes: Vec<OvpnRemote> = Vec::new();
    for (h, p, n) in &c.remotes[1..] {
        let (p, n) = entry(p, n);
        if !h.eq_ignore_ascii_case(&host) {
            out.push(skip(&format!("{h} {n}/{p}"), "ovpn_remote_unused"));
        } else if p == 0 {
            out.push(skip(&format!("{h} {n}/{p}"), "invalid_port"));
        } else if (p, n.as_str()) != (port, network.as_str())
            && !remotes.iter().any(|r| r.port == p && r.network == n)
            && remotes.len() < OVPN_MAX_REMOTES
        {
            remotes.push(OvpnRemote { port: p, network: n });
        }
    }
    out.insert(
        0,
        Ok(ParsedNode {
            name: clean_name(&host),
            host,
            port,
            protocol: Protocol::Openvpn {
                network,
                remotes,
                ca,
                peer_fingerprint: c.peer_fingerprint.clone(),
                cert,
                key,
                username,
                password,
                verify_name: c.verify_name.as_ref().map(|v| v.0.clone()),
                verify_name_type: c.verify_name.as_ref().map(|v| v.1.clone()),
                tls_wrap,
                data_ciphers,
                data_ciphers_fallback: fallback,
                auth: c.auth.clone(),
                mtu: c.mtu,
                mss_fix: c.mss_fix,
                compress: c.compress.clone(),
            },
        }),
    );
    out
}
