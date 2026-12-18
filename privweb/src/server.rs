//! 监听、连接、分发（§11.1、§12.3）。每个连接一个线程，只处理一个请求就关。
//!
//! - 443：TLS 1.3（cert.rs），读一个请求（http.rs 的上限，加一个总的截止时间），检查 Host，静态页面或者 API；
//!   API 照路由表（routes.rs）拼出 privd 的请求，带上 Cookie 里的会话令牌，经 unix socket 发给 privd，
//!   回复只留界面要的字段，会话令牌从回复里拿掉、放进 Cookie。
//! - 80：只回 308，跳到 https://<这个监听的地址>/，别的什么都没有。

use crate::cert::Certs;
use crate::http::{self, Deadlined, Request, Response};
use crate::limits::{self, Slots};
use crate::routes::{self, Cost, Verb};
use privd::daemon::Request as PrivdRequest;
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 从接受连接到读完请求（含 TLS 握手）最多这么久：慢慢吐字节的客户端最多占一个连接这么久
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// 写回复最多这么久
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// 等 privd 回复最多这么久（导入、首次配置的引导解析、配置事务都可能要一会儿）
pub const PRIVD_TIMEOUT: Duration = Duration::from_secs(300);

/// 第三方软件的许可声明（D94、§17 R6）：固定的路径，纯文本，不要会话（每台装同一个镜像的设备都一样，不是机密）
pub const LICENSES_PATH: &str = "/licenses.txt";
/// 许可声明的文件最多这么大（镜像里的约 1 MB）：启动时整个读进内存，不能让一个意外的大文件占满内存
pub const LICENSES_MAX: u64 = 8 << 20;

pub struct Ctx {
    /// 网关地址：只在这些地址上监听，Host 头也必须是其中之一
    pub gateways: Vec<Ipv4Addr>,
    pub socket: PathBuf,
    pub certs: Certs,
    pub conns: Arc<Slots>,
    pub passwords: Arc<Slots>,
    /// 大请求体（备份恢复）的名额
    pub uploads: Arc<Slots>,
    /// `--licenses` 给的文件，启动时读一次（`load_licenses`）；没给、读不到时 `/licenses.txt` 是 404
    pub licenses: Option<&'static [u8]>,
}

impl Ctx {
    pub fn new(gateways: Vec<Ipv4Addr>, socket: PathBuf, certs: Certs, licenses: Option<&'static [u8]>) -> Ctx {
        Ctx {
            gateways,
            socket,
            certs,
            conns: Slots::new(limits::MAX_CONNS, limits::MAX_CONNS_PER_IP),
            passwords: Slots::new(limits::MAX_PASSWORD, limits::MAX_PASSWORD_PER_IP),
            uploads: Slots::new(limits::MAX_BIG_UPLOADS, limits::MAX_BIG_UPLOADS_PER_IP),
            licenses,
        }
    }
}

/// 启动时（放弃特权以后，以 privweb 的身份）读许可声明：只读这一个文件，路径来自命令行，和 URL 没有关系。
/// 超过 `LICENSES_MAX`、不是 UTF-8 都算读不到。整个进程里一直用它，所以放进 'static
pub fn load_licenses(path: &std::path::Path) -> io::Result<&'static [u8]> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("不是普通文件"));
    }
    let mut buf = Vec::new();
    f.take(LICENSES_MAX + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > LICENSES_MAX {
        return Err(io::Error::other(format!("超过 {LICENSES_MAX} 字节")));
    }
    if std::str::from_utf8(&buf).is_err() {
        return Err(io::Error::other("不是 UTF-8"));
    }
    Ok(Box::leak(buf.into_boxed_slice()))
}

/// 在一个地址上监听。IP_FREEBIND：开机时网桥上可能还没配好地址，照样能先绑上（只对这个套接字，
/// 不改全局的 sysctl）。
pub fn listen(addr: Ipv4Addr, port: u16) -> io::Result<TcpListener> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let l = TcpListener::from_raw_fd(fd);
        let one: libc::c_int = 1;
        for (level, opt) in [(libc::SOL_SOCKET, libc::SO_REUSEADDR), (libc::IPPROTO_IP, libc::IP_FREEBIND)] {
            let p = &one as *const libc::c_int as *const libc::c_void;
            if libc::setsockopt(fd, level, opt, p, std::mem::size_of::<libc::c_int>() as u32) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(addr).to_be() },
            sin_zero: [0; 8],
        };
        let sp = &sa as *const libc::sockaddr_in as *const libc::sockaddr;
        if libc::bind(fd, sp, std::mem::size_of::<libc::sockaddr_in>() as u32) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::listen(fd, 64) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(l)
    }
}

fn peer_ip(s: &TcpStream) -> Option<IpAddr> {
    s.peer_addr().ok().map(|a| a.ip())
}

fn local_v4(s: &TcpStream) -> Option<Ipv4Addr> {
    match s.local_addr().ok()? {
        SocketAddr::V4(a) => Some(*a.ip()),
        SocketAddr::V6(_) => None,
    }
}

/// 一个监听的接受循环。`tls`：443 还是 80
pub fn accept_loop(ctx: Arc<Ctx>, l: TcpListener, tls: bool) {
    for s in l.incoming() {
        let Ok(s) = s else {
            // accept 出错（例如文件描述符用完）：歇一下，不空转
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let Some(ip) = peer_ip(&s) else { continue };
        // 连接数超了：直接关掉，不握手、不读
        let Some(slot) = ctx.conns.try_take(ip) else { continue };
        let ctx = ctx.clone();
        let _ = std::thread::Builder::new().name("conn".into()).spawn(move || {
            let _slot = slot;
            if tls {
                handle_https(&ctx, s, ip);
            } else {
                handle_http(s);
            }
        });
    }
}

fn handle_http(s: TcpStream) {
    let Some(local) = local_v4(&s) else { return };
    let mut io = Deadlined { sock: s, deadline: Instant::now() + READ_TIMEOUT };
    let resp = match http::read_request(&mut io) {
        Ok(_) => redirect(local),
        Err(e) => match e.status() {
            Some(code) => Response::empty(code),
            None => return,
        },
    };
    io.deadline = Instant::now() + WRITE_TIMEOUT;
    let _ = io.write_all(&http::encode(&resp));
}

/// 80 端口的回复：跳到这个监听地址的 https（不看 Host、不带路径，不会被拿来跳到别处）
pub fn redirect(local: Ipv4Addr) -> Response {
    Response::empty(308).with("Location", format!("https://{local}/"))
}

fn handle_https(ctx: &Ctx, s: TcpStream, ip: IpAddr) {
    let Some(local) = local_v4(&s) else { return };
    ctx.certs.check();
    let Ok(conn) = rustls::ServerConnection::new(ctx.certs.config()) else { return };
    let io = Deadlined { sock: s, deadline: Instant::now() + READ_TIMEOUT };
    let mut tls = rustls::StreamOwned::new(conn, io);
    // 备份恢复的请求体可以大到 3 MiB：先拿名额，连接结束时还回去。名额用完时回 429（界面上是"稍后再试"），
    // 不是 413：文件本身不大
    let mut _upload = None;
    let mut no_slot = false;
    let read = http::read_request_with(&mut tls, |path| {
        let restore = path == crate::routes::BACKUP_RESTORE;
        _upload = restore.then(|| ctx.uploads.try_take(ip)).flatten();
        no_slot = restore && _upload.is_none();
        _upload.is_some()
    });
    let early = matches!(read, Err(http::ReadError::BodyTooLarge));
    let resp = match read {
        Ok(req) => dispatch(ctx, &req, ip, local),
        Err(http::ReadError::BodyTooLarge) if no_slot => err(429, "too_many_requests").with("Retry-After", "1"),
        Err(e) => match e.status() {
            Some(code) => Response::empty(code),
            None => return,
        },
    };
    tls.sock.deadline = Instant::now() + WRITE_TIMEOUT;
    let head = http::encode_head(&resp);
    if tls.write_all(&head).is_ok() && !resp.body.is_empty() {
        let _ = tls.write_all(&resp.body);
    }
    tls.conn.send_close_notify();
    let _ = tls.flush();
    if early {
        // 请求体还在路上（413、429）：读掉丢弃，对方才收得到这个回复（finding 71）。名额先还回去
        drop(_upload);
        tls.sock.deadline = Instant::now() + READ_TIMEOUT;
        http::linger(&mut tls.sock, http::MAX_BIG_BODY + 64 * 1024);
    }
}

// 管理界面的前端（web/dist，build.rs 编进来）；没编译过前端时 UI 是空的，`/` 是一页说明
include!(concat!(env!("OUT_DIR"), "/ui_assets.rs"));
const FALLBACK: &[u8] = include_bytes!("../assets/fallback.html");
// 开发用的控制台（R3a），只在 dev-console 特性打开时编入（模拟环境和手工测试用；固件关闭，§12.1 D36）
#[cfg(feature = "dev-console")]
const DEV_HTML: &[u8] = include_bytes!("../assets/dev.html");
#[cfg(feature = "dev-console")]
const DEV_JS: &[u8] = include_bytes!("../assets/dev.js");
#[cfg(feature = "dev-console")]
const DEV_CSS: &[u8] = include_bytes!("../assets/dev.css");

/// 内置的静态文件：只有编进程序里的这些，和 URL 里的路径没有任何关系（不读文件系统）
pub fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    #[cfg(feature = "dev-console")]
    match path {
        "/dev.html" => return Some(("text/html; charset=utf-8", DEV_HTML)),
        "/dev.js" => return Some(("text/javascript; charset=utf-8", DEV_JS)),
        "/dev.css" => return Some(("text/css; charset=utf-8", DEV_CSS)),
        _ => {}
    }
    let path = if path == "/index.html" { "/" } else { path };
    if let Some((_, ct, body)) = UI.iter().find(|(p, _, _)| *p == path) {
        return Some((ct, body));
    }
    (path == "/" && UI.is_empty()).then_some(("text/html; charset=utf-8", FALLBACK))
}

/// 有没有编进前端
pub fn ui_built() -> bool {
    !UI.is_empty()
}

fn err(status: u16, code: &str) -> Response {
    Response::json(status, &json!({ "ok": false, "error": code }))
}

/// 一个请求怎么处理（除了真正去问 privd 那一步，都在这里，可以单元测试）
pub enum Plan {
    Reply(Response),
    Privd { req: PrivdRequest, cost: Cost, session: Option<String>, route: &'static str },
}

pub fn plan(
    req: &Request,
    gateways: &[Ipv4Addr],
    local: Ipv4Addr,
    fingerprint: &str,
    licenses: Option<&'static [u8]>,
) -> Plan {
    // Host 必须是这个连接的网关地址（DNS 重绑定）
    if http::host_addr(req.header("host"), gateways, 443) != Some(local) {
        return Plan::Reply(Response::empty(421));
    }
    if let Some((ct, body)) = asset(&req.path) {
        if req.method != "GET" {
            return Plan::Reply(Response::empty(405).with("Allow", "GET"));
        }
        return Plan::Reply(Response {
            status: 200,
            content_type: Some(ct),
            headers: vec![],
            body: Cow::Borrowed(body),
        });
    }
    // 浏览器自己会要图标：给个空的（不报错，也不用 data: 之类 CSP 不放行的写法）
    if req.path == "/favicon.ico" && req.method == "GET" {
        return Plan::Reply(Response::empty(204));
    }
    if req.path == "/api/certificate" {
        if req.method != "GET" {
            return Plan::Reply(Response::empty(405).with("Allow", "GET"));
        }
        return Plan::Reply(Response::json(200, &json!({ "ok": true, "sha256": fingerprint })));
    }
    // 许可声明（D94）：只读、只有 GET，不问 privd、不要会话。和别的回复一样带安全头（nosniff：浏览器只当纯文本显示）
    if req.path == LICENSES_PATH {
        let Some(body) = licenses else { return Plan::Reply(err(404, "not_found")) };
        if req.method != "GET" {
            return Plan::Reply(Response::empty(405).with("Allow", "GET"));
        }
        return Plan::Reply(Response {
            status: 200,
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![],
            body: Cow::Borrowed(body),
        });
    }
    let Some(route) = routes::find(&req.path) else {
        return Plan::Reply(err(404, "not_found"));
    };
    let want = match route.verb {
        Verb::Get => "GET",
        Verb::Post => "POST",
    };
    if req.method != want {
        return Plan::Reply(err(405, "method_not_allowed").with("Allow", want));
    }
    if route.verb == Verb::Post {
        if !http::csrf_ok(req, local) {
            return Plan::Reply(err(403, "csrf"));
        }
        if !http::is_json(req) {
            return Plan::Reply(err(415, "bad_request"));
        }
    } else if !req.body.is_empty() {
        return Plan::Reply(err(400, "bad_request"));
    }
    match (route.build)(&req.body) {
        Ok((preq, cost)) => Plan::Privd { req: preq, cost, session: http::session_cookie(req), route: route.path },
        Err(code) => Plan::Reply(err(400, code)),
    }
}

/// privd 回复里给浏览器的字段（白名单）；会话令牌不在里面，它进 Cookie
const PASS: &[&str] = &[
    "ok",
    "status",
    "public_status",
    "view",
    "id",
    "refs",
    "error",
    "issues",
    "rolled_back",
    "import",
    "skipped",
    "bootstrap",
    "wifi",
    // 加入 WiFi 的二维码（W4）：名称、密码、加密方式
    "wifi_join",
    "engine_check",
    "firmware_check",
    // WiFi 上联的扫描结果（§6.8）：附近网络的名称、加密方式、信号、频段
    "wlup_scan",
    // 设备页（D131）：在线设备（MAC、名字、连接方式、IPv4、流量）和拉黑名单
    "devices",
    // 备份（S-2，D133）：导出的文件（base64，用管理员口令加密）、恢复前的摘要（数量）
    "backup",
    "backup_summary",
];

/// 错误码只留冒号前面的部分：后面可能是内部细节（文件路径、命令的输出），界面只按错误码翻译
fn code_only(v: &mut Value) {
    if let Some(s) = v.as_str() {
        let c = s.split(':').next().unwrap_or("").trim().to_string();
        *v = Value::String(c);
    }
}

fn http_status(code: &str) -> u16 {
    match code {
        "auth_required" | "auth_failed" => 401,
        "forbidden" => 403,
        "busy" | "conflict" => 409,
        "unavailable" => 503,
        _ => 422,
    }
}

/// 把 privd 的回复变成给浏览器的回复
pub fn shape(route: &str, v: &Value) -> Response {
    let mut out = Map::new();
    for k in PASS {
        if let Some(x) = v.get(*k) {
            out.insert((*k).to_string(), x.clone());
        }
    }
    if let Some(e) = out.get_mut("error") {
        code_only(e);
    }
    for (top, inner) in [("status", &["reason"][..]), ("public_status", &["reason"]), ("view", &["status", "reason"])] {
        let mut node = out.get_mut(top);
        for k in inner {
            node = node.and_then(|n| n.get_mut(*k));
        }
        if let Some(r) = node {
            code_only(r);
        }
    }
    let ok = out.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let code = out.get("error").and_then(Value::as_str).unwrap_or("").to_string();
    let status = if ok { 200 } else { http_status(&code) };
    let mut resp = Response::json(status, &Value::Object(out));
    let token = v
        .get("session")
        .and_then(Value::as_str)
        .filter(|t| t.len() == 64 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    if let Some(t) = token {
        resp = resp.with("Set-Cookie", http::set_cookie(t));
    } else if code == "auth_required"
        || (ok && ["/api/logout", "/api/lock", "/api/wipe", "/api/rekey"].contains(&route))
    {
        // 会话没了（过期、登出、锁定、清除、换密钥）：浏览器里的也删掉
        resp = resp.with("Set-Cookie", http::clear_cookie());
    }
    resp
}

fn dispatch(ctx: &Ctx, req: &Request, ip: IpAddr, local: Ipv4Addr) -> Response {
    match plan(req, &ctx.gateways, local, &ctx.certs.fingerprint(), ctx.licenses) {
        Plan::Reply(r) => r,
        Plan::Privd { req: preq, cost, session, route } => {
            // 登录窗口给的是发这个请求的设备：地址取 TCP 连接的对端，浏览器自己给不了（D114）
            let preq = match preq {
                privd::daemon::Request::PortalOpen { .. } => privd::daemon::Request::PortalOpen { peer: Some(ip) },
                // 设备页标出「这台设备」、不让拉黑自己：也按 TCP 连接的对端（D131）
                privd::daemon::Request::Devices { .. } => privd::daemon::Request::Devices { peer: Some(ip) },
                privd::daemon::Request::DeviceSet { mac, name, blocked, .. } => {
                    privd::daemon::Request::DeviceSet { mac, name, blocked, peer: Some(ip) }
                }
                // 备份恢复不会让发请求的这台设备被备份里的拉黑名单关在外面（D133）
                privd::daemon::Request::BackupRestore { data, password, apply, .. } => {
                    privd::daemon::Request::BackupRestore { data, password, apply, peer: Some(ip) }
                }
                other => other,
            };
            let _slot = match cost {
                Cost::Normal => None,
                Cost::Password => match ctx.passwords.try_take(ip) {
                    Some(s) => Some(s),
                    None => return err(429, "too_many_requests").with("Retry-After", "1"),
                },
            };
            match privd::daemon::ctl_session(&ctx.socket, &preq, session.as_deref(), PRIVD_TIMEOUT) {
                Ok(v) => {
                    let resp = shape(route, &v);
                    if route == "/api/wipe" && resp.status == 200 {
                        // privd 清除时删掉了证书：现在就换新的，不等下一个连接
                        ctx.certs.check();
                    }
                    resp
                }
                // privd 没在跑（重启中）：中性的 503，不带细节
                Err(_) => err(503, "unavailable"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: Ipv4Addr = Ipv4Addr::new(10, 88, 1, 1);

    fn req(method: &str, path: &str, hs: &[(&str, &str)], body: &str) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            headers: hs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// privd 回复（api.rs 的 Response）里的每个字段要么在 PASS 里给浏览器，要么有意不给：会话令牌进 Cookie，
    /// 完整的配置（model，有密码和密钥）和对时的细节（time）只给命令行，订阅检查、更新检查的逐项结果和沙箱探针
    /// 只有命令行和测试的请求会有（privweb 没有这几个路由）。新加的字段忘了放进 PASS 时界面收不到
    /// （WiFi 上联的扫描结果就这样丢过）
    #[test]
    fn every_privd_reply_field_is_passed_or_withheld_on_purpose() {
        const WITHHELD: &[&str] = &["session", "model", "time", "sub_check", "update_check", "sandbox_probe"];
        let src = include_str!("../../privd/src/daemon/api.rs");
        let body =
            src.split("pub struct Response {").nth(1).expect("api.rs 里有 Response").split("\n}").next().unwrap();
        let fields: Vec<&str> = body.lines().filter_map(|l| l.trim().strip_prefix("pub ")?.split(':').next()).collect();
        assert!(fields.len() > 15, "{fields:?}");
        for f in &fields {
            assert!(
                PASS.contains(f) || WITHHELD.contains(f),
                "privd 回复的字段 {f} 既不在 PASS 里，也没有写明不给浏览器"
            );
        }
        for f in PASS.iter().chain(WITHHELD) {
            assert!(fields.contains(f), "PASS、WITHHELD 里的 {f} 在 privd 的回复里已经没有了");
        }
    }

    fn reply(p: Plan) -> Response {
        match p {
            Plan::Reply(r) => r,
            Plan::Privd { route, .. } => panic!("不该去问 privd：{route}"),
        }
    }

    const POST: &[(&str, &str)] = &[
        ("host", "10.88.1.1"),
        ("x-csrf", "1"),
        ("origin", "https://10.88.1.1"),
        ("content-type", "application/json"),
    ];

    #[test]
    fn host_csrf_methods_and_assets() {
        let fp = "AA:BB";
        let p = |r: &Request| plan(r, &[GW], GW, fp, None);
        assert_eq!(reply(p(&req("GET", "/", &[("host", "evil.example")], ""))).status, 421);
        assert_eq!(reply(p(&req("GET", "/", &[], ""))).status, 421, "没有 Host");
        let page = reply(p(&req("GET", "/", &[("host", "10.88.1.1")], "")));
        assert_eq!((page.status, page.content_type), (200, Some("text/html; charset=utf-8")));
        assert!(String::from_utf8_lossy(&page.body).contains("<title>路由器</title>"));
        #[cfg(feature = "dev-console")]
        assert_eq!(
            reply(p(&req("GET", "/dev.js", &[("host", "10.88.1.1")], ""))).content_type.unwrap(),
            "text/javascript; charset=utf-8"
        );
        #[cfg(not(feature = "dev-console"))]
        for path in ["/dev.html", "/dev.js", "/dev.css"] {
            assert_eq!(reply(p(&req("GET", path, &[("host", "10.88.1.1")], ""))).status, 404, "{path}");
        }
        for path in ["/../etc/passwd", "/dev.js/", "/app.js", "/api", "/api/model", "/api/apply", "/assets/../dev.js"] {
            assert_eq!(reply(p(&req("GET", path, &[("host", "10.88.1.1")], ""))).status, 404, "{path}");
        }
        assert_eq!(reply(p(&req("POST", "/", POST, "{}"))).status, 405);
        assert_eq!(reply(p(&req("GET", "/api/login", &[("host", "10.88.1.1")], ""))).status, 405, "GET 不改东西");
        assert_eq!(reply(p(&req("POST", "/api/status", POST, "{}"))).status, 405);
        assert_eq!(reply(p(&req("OPTIONS", "/api/login", POST, ""))).status, 405, "不回应预检");
        let no_csrf = [("host", "10.88.1.1"), ("origin", "https://10.88.1.1"), ("content-type", "application/json")];
        assert_eq!(reply(p(&req("POST", "/api/logout", &no_csrf, "{}"))).status, 403);
        let cross = [
            ("host", "10.88.1.1"),
            ("x-csrf", "1"),
            ("origin", "https://evil.example"),
            ("content-type", "application/json"),
        ];
        assert_eq!(reply(p(&req("POST", "/api/logout", &cross, "{}"))).status, 403);
        let form =
            [("host", "10.88.1.1"), ("x-csrf", "1"), ("origin", "https://10.88.1.1"), ("content-type", "text/plain")];
        assert_eq!(reply(p(&req("POST", "/api/logout", &form, "{}"))).status, 415);
        assert_eq!(reply(p(&req("POST", "/api/login", POST, r#"{"password":"x","cmd":"apply"}"#))).status, 400);
        let cert = reply(p(&req("GET", "/api/certificate", &[("host", "10.88.1.1")], "")));
        assert_eq!(serde_json::from_slice::<Value>(&cert.body).unwrap()["sha256"], "AA:BB");
        // 合格的请求：去问 privd，带上 Cookie 里的令牌
        let tok = "c".repeat(64);
        let cookie = format!("__Host-sid={tok}");
        let mut hs = POST.to_vec();
        hs.push(("cookie", &cookie));
        match p(&req("POST", "/api/node_rename", &hs, r#"{"id":"a","name":"b"}"#)) {
            Plan::Privd { session, cost, route, .. } => {
                assert_eq!((session.as_deref(), cost, route), (Some(tok.as_str()), Cost::Normal, "/api/node_rename"));
            }
            Plan::Reply(r) => panic!("{r:?}"),
        }
        // 另一个网关地址的 Host 打到这个地址上：也不行
        let other = Ipv4Addr::new(10, 88, 2, 1);
        assert_eq!(reply(plan(&req("GET", "/", &[("host", "10.88.2.1")], ""), &[GW, other], GW, fp, None)).status, 421);
        // 没给许可声明的文件：和别的路径一样 404
        assert_eq!(reply(p(&req("GET", LICENSES_PATH, &[("host", "10.88.1.1")], ""))).status, 404);
    }

    /// 许可声明（D94）：只有 GET /licenses.txt 一个路径，纯文本，不问 privd、不要会话；路由表（routes.rs）不变
    #[test]
    fn licenses_is_one_read_only_get() {
        const TEXT: &[u8] =
            "Third-party software notices\nmask-tunnel 1.14.4-mask GPL-3.0-or-later\n第三方\n".as_bytes();
        let p = |r: &Request| plan(r, &[GW], GW, "AA:BB", Some(TEXT));
        let host = [("host", "10.88.1.1")];
        let r = reply(p(&req("GET", "/licenses.txt", &host, "")));
        assert_eq!((r.status, r.content_type), (200, Some("text/plain; charset=utf-8")));
        assert_eq!(r.body.as_ref(), TEXT);
        assert!(r.header("set-cookie").is_none());
        // 带着会话的 Cookie 也一样（不转给 privd）
        let cookie = format!("__Host-sid={}", "c".repeat(64));
        assert_eq!(reply(p(&req("GET", "/licenses.txt", &[host[0], ("cookie", &cookie)], ""))).body.as_ref(), TEXT);
        for m in ["POST", "PUT", "DELETE", "OPTIONS"] {
            let r = reply(p(&req(m, "/licenses.txt", POST, "{}")));
            assert_eq!((r.status, r.header("allow")), (405, Some("GET")), "{m}");
        }
        assert_eq!(reply(p(&req("GET", "/licenses.txt", &[("host", "evil.example")], ""))).status, 421);
        for path in [
            "/licenses.txt/",
            "/LICENSES.txt",
            "/licenses",
            "/api/licenses.txt",
            "/licenses.txt/../index.html",
            "/usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt",
            "/THIRD_PARTY_NOTICES.txt",
        ] {
            assert_eq!(reply(p(&req("GET", path, &host, ""))).status, 404, "{path}");
        }
        assert!(routes::find(LICENSES_PATH).is_none(), "不在 API 的路由表里");
        // 每个回复都带的安全头（CSP 不变）照样有
        let wire =
            String::from_utf8_lossy(&http::encode(&reply(p(&req("GET", "/licenses.txt", &host, ""))))).to_string();
        assert!(
            wire.contains("X-Content-Type-Options: nosniff")
                && wire.contains("Content-Security-Policy: default-src 'self';")
        );
    }

    #[test]
    fn loads_the_licenses_file_once() {
        let dir = std::env::temp_dir().join(format!("privweb-licenses-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("THIRD_PARTY_NOTICES.txt");
        std::fs::write(&f, "notices\n").unwrap();
        assert_eq!(load_licenses(&f).unwrap(), b"notices\n");
        assert!(load_licenses(&dir.join("missing")).is_err());
        assert!(load_licenses(&dir).is_err(), "目录");
        std::fs::write(&f, [0xff, 0xfe, 0x00]).unwrap();
        assert!(load_licenses(&f).is_err(), "不是 UTF-8");
        std::fs::write(&f, vec![b'a'; LICENSES_MAX as usize + 1]).unwrap();
        assert!(load_licenses(&f).is_err(), "太大");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shapes_privd_replies() {
        let tok = "a".repeat(64);
        let v = json!({ "ok": true, "session": tok, "public_status": { "state": "protected", "reason": "" },
                        "model": { "nodes": [] }, "extra": 1 });
        let r = shape("/api/login", &v);
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body, json!({ "ok": true, "public_status": { "state": "protected", "reason": "" } }));
        assert!(!String::from_utf8_lossy(&r.body).contains(&tok), "令牌只在 Cookie 里");
        assert_eq!(r.header("set-cookie"), Some(http::set_cookie(&tok).as_str()));
        // 错误：只留错误码和给机器读的东西；auth_required 时删 Cookie
        let v = json!({ "ok": false, "error": "auth_required" });
        let r = shape("/api/view", &v);
        assert_eq!((r.status, r.header("set-cookie")), (401, Some(http::clear_cookie().as_str())));
        let v = json!({ "ok": false, "error": "config_check_failed: /var/run/privd/run/engine.next.json: bad",
                        "issues": [{ "level": "error", "code": "x" }], "rolled_back": true,
                        "status": { "state": "protected", "reason": "health_check_failed: c2：回显地址返回 502" } });
        let r = shape("/api/chain_put", &v);
        let text = String::from_utf8_lossy(&r.body).to_string();
        assert!(!text.contains("/var/run") && !text.contains("502"), "{text}");
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["error"], "config_check_failed");
        assert_eq!(body["status"]["reason"], "health_check_failed");
        assert_eq!((r.status, r.header("set-cookie")), (422, None));
        assert_eq!(shape("/api/login", &json!({ "ok": false, "error": "auth_failed" })).status, 401);
        assert_eq!(shape("/api/chain_put", &json!({ "ok": false, "error": "busy" })).status, 409);
        let r = shape("/api/logout", &json!({ "ok": true }));
        assert_eq!(r.header("set-cookie"), Some(http::clear_cookie().as_str()));
        let r = shape("/api/rekey", &json!({ "ok": true }));
        assert_eq!(r.header("set-cookie"), Some(http::clear_cookie().as_str()));
        // 引导解析的计划、WiFi 的计划、refs 原样给
        let v = json!({ "ok": false, "error": "bootstrap_required", "bootstrap": { "names": ["a"] },
                        "refs": [{ "kind": "chain", "id": "c1" }] });
        let body: Value = serde_json::from_slice(&shape("/api/import", &v).body).unwrap();
        assert_eq!(body["bootstrap"]["names"][0], "a");
        assert_eq!(body["refs"][0]["id"], "c1");
    }

    #[test]
    fn redirect_goes_to_the_listener_address_only() {
        let r = redirect(GW);
        assert_eq!((r.status, r.header("location")), (308, Some("https://10.88.1.1/")));
        assert!(r.body.is_empty());
    }
}
