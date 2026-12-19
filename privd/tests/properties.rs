//! 性质测试：对大量随机的合法数据模型，检查生成的 sing-box 配置和 guard 集合
//! 始终满足安全性质（DESIGN.md §8.2"配置检查"、§7.2"白名单的范围"）。

mod common;

use privd::guard::{self, Entry, L4};
use privd::model::{Mode, Model, Policy, Protocol};
use privd::singbox::{self, Options};
use proptest::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

fn gen(m: &Model, ipv6: bool) -> Value {
    gen_x(m, ipv6).0
}

/// 引擎配置和给 Xray 的配置（D124）
fn gen_x(m: &Model, ipv6: bool) -> (Value, Option<Value>) {
    let opt = Options {
        clash_secret: "s".into(),
        ctl_password: "p".into(),
        xray_secret: "x".into(),
        ipv6,
        ..Options::default()
    };
    singbox::generate_with_xray(m, &opt).unwrap_or_else(|e| panic!("合法模型生成失败：{e:?}\n{m:#?}"))
}

/// 交给 Xray 的成员（D124）：引擎里是连 Xray 回环入站的 SOCKS 出站
fn xray_member(o: &Value) -> bool {
    let base = privd::xray::INBOUND_PORT_BASE as u64;
    o["type"] == "socks"
        && o["server"] == "127.0.0.1"
        && o["server_port"].as_u64().is_some_and(|p| p >= base && p < base + privd::xray::INBOUND_PORT_COUNT as u64)
}

/// Xray 配置里，引擎的成员 o 连的那个入站交给的出站
fn xray_outbound<'a>(x: &'a Value, o: &Value) -> &'a Value {
    let port = o["server_port"].as_u64().unwrap();
    let inb = x["inbounds"].as_array().unwrap().iter().find(|i| i["port"] == port).expect("Xray 里有这个入站");
    let rule = x["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["inboundTag"] == serde_json::json!([inb["tag"]]))
        .expect("入站有自己的路由规则");
    x["outbounds"].as_array().unwrap().iter().find(|ob| ob["tag"] == rule["outboundTag"]).expect("出站存在")
}

/// Xray 出站连的服务器
fn xray_server(ob: &Value) -> (IpAddr, u16) {
    let s = &ob["settings"];
    (s["address"].as_str().unwrap().parse().unwrap(), s["port"].as_u64().unwrap() as u16)
}

/// Xray 出站经哪一层连服务器：mKCP 和 XHTTP 的 HTTP/3 只用 UDP（D124）
fn xray_l4(ob: &Value) -> L4 {
    let st = &ob["streamSettings"];
    let h3 = st["network"] == "xhttp" && st["tlsSettings"]["alpn"] == serde_json::json!(["h3"]);
    if st["network"] == "kcp" || h3 {
        L4::Udp
    } else {
        L4::Tcp
    }
}

/// 所有出站和 endpoint，按标签索引。
fn by_tag(cfg: &Value) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    for key in ["outbounds", "endpoints"] {
        for o in cfg[key].as_array().into_iter().flatten() {
            let tag = o["tag"].as_str().unwrap().to_string();
            assert!(out.insert(tag.clone(), o.clone()).is_none(), "标签重复：{tag}");
        }
    }
    out
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().map(|x| x.as_str().unwrap().to_string()).collect()
}

/// 引擎的一个 DNS 服务器
fn dns_server<'a>(cfg: &'a Value, tag: &str) -> &'a Value {
    cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == tag)
        .unwrap_or_else(|| panic!("没有 DNS 服务器 {tag}"))
}

/// 从生成的配置反推：当前生效线路的第一跳会连哪些地址（和 guard 的白名单对照）。
/// Tailscale 做第一跳时，它能连的只有它的 hosts 解析器里的地址（声明的固定地址）；端口是声明里的
/// 当前生效的线路（网段、系统线路的选择器选的，和分流规则交给的）的出口标签
fn active_lines(cfg: &Value, tags: &HashMap<String, Value>) -> BTreeSet<String> {
    let mut lines = BTreeSet::new();
    for o in tags.values() {
        let tag = o["tag"].as_str().unwrap();
        if o["type"] == "selector" && (tag.starts_with("seg") || tag == "system") {
            lines.insert(o["default"].as_str().unwrap().to_string());
        }
    }
    // 分流规则（D99）交给的线路：客户端（tun-in）的路由规则直接指向线路的出口标签
    for r in cfg["route"]["rules"].as_array().unwrap() {
        if r["inbound"] == serde_json::json!(["tun-in"]) {
            if let Some(o) = r["outbound"].as_str().filter(|o| o.contains('.')) {
                lines.insert(o.to_string());
            }
        }
    }
    lines
}

/// 从两份配置反推：当前生效线路第一跳里交给 Xray 的成员会连哪些地址（和 guard 的 xr_entry 对照，D124）
fn xr_entries(cfg: &Value, x: Option<&Value>, tags: &HashMap<String, Value>) -> BTreeSet<Entry> {
    let mut out = BTreeSet::new();
    for line in active_lines(cfg, tags) {
        let chain = line.split('.').next().unwrap();
        for mem in strs(&tags[&format!("{chain}.h1")]["outbounds"]) {
            if xray_member(&tags[&mem]) {
                let ob = xray_outbound(x.expect("有交给 Xray 的成员就有 Xray 的配置"), &tags[&mem]);
                let (addr, port) = xray_server(ob);
                assert!(addr.is_ipv4(), "第一跳必须是 IPv4（D6）：{ob}");
                out.insert(Entry { addr, l4: xray_l4(ob), ports: (port, port) });
            }
        }
    }
    out
}

fn entries_from_config(m: &Model, cfg: &Value, tags: &HashMap<String, Value>) -> BTreeSet<Entry> {
    let lines = active_lines(cfg, tags);
    let mut out = BTreeSet::new();
    for line in lines {
        let chain = line.split('.').next().unwrap();
        let group = &tags[&format!("{chain}.h1")];
        for mem in strs(&group["outbounds"]) {
            let o = &tags[&mem];
            // 交给 Xray 的成员连的地址在 xr_entry 里（xr_entries）
            if xray_member(o) {
                continue;
            }
            if o["type"] == "tailscale" {
                let r = dns_server(cfg, o["domain_resolver"].as_str().unwrap());
                assert_eq!(r["type"], "hosts", "Tailscale 第一跳只能用声明的地址：{r}");
                let resolved: BTreeSet<Ipv4Addr> = r["predefined"]
                    .as_object()
                    .unwrap()
                    .values()
                    .flat_map(strs)
                    .map(|a| a.parse().expect("声明的地址是 IPv4"))
                    .collect();
                let node = m.node(mem.rsplit('.').next().unwrap()).unwrap();
                let Protocol::Tailscale { servers, .. } = &node.protocol else { panic!() };
                let declared: BTreeSet<Ipv4Addr> = servers.iter().map(|s| s.address).collect();
                assert_eq!(resolved, declared);
                for sv in servers {
                    out.insert(Entry { addr: sv.address.into(), l4: L4::Tcp, ports: (sv.tcp_port, sv.tcp_port) });
                    if let Some(p) = sv.stun_port {
                        out.insert(Entry { addr: sv.address.into(), l4: L4::Udp, ports: (p, p) });
                    }
                }
                continue;
            }
            // Shadowsocks + ShadowTLS（D120）：连服务器的是它的 <标签>.stls 出站
            let dialer = match o.get("detour").and_then(Value::as_str) {
                Some(d) => {
                    assert_eq!(d, singbox::shadow_tls_tag(&mem), "第一跳只能经自己的 ShadowTLS 出站：{o}");
                    &tags[d]
                }
                None => o,
            };
            // OpenVPN 有多个入口时（D121）：一个端点的 servers 列表，每项自己的地址、端口、协议
            if let Some(list) = o.get("servers") {
                assert_eq!(o["type"], "openvpn-client");
                assert!(o.get("server").is_none() && o.get("server_port").is_none(), "{o}");
                assert_eq!(o["handshake_window"], singbox::OVPN_MULTI_HANDSHAKE_WINDOW, "{o}");
                for sv in list.as_array().unwrap() {
                    let a: Ipv4Addr = sv["server"].as_str().unwrap().parse().expect("第一跳必须是 IPv4（D6）");
                    let p = sv["server_port"].as_u64().unwrap() as u16;
                    let l4 = match sv["network"].as_str().unwrap() {
                        "udp" => L4::Udp,
                        "tcp" => L4::Tcp,
                        n => panic!("OpenVPN 的 network 是 {n}"),
                    };
                    out.insert(Entry { addr: a.into(), l4, ports: (p, p) });
                }
                continue;
            }
            let oc;
            let (addr, port) = if o["type"] == "wireguard" {
                (o["peers"][0]["address"].as_str().unwrap(), o["peers"][0]["port"].as_u64().unwrap())
            } else if o["type"] == "openconnect" {
                // OpenConnect（D121）的服务器写成 https://<地址>:<端口>
                oc = o["server"].as_str().unwrap().strip_prefix("https://").expect("OpenConnect 用 https").to_string();
                let (a, p) = oc.rsplit_once(':').unwrap();
                (a, p.parse().unwrap())
            } else {
                (dialer["server"].as_str().unwrap(), dialer["server_port"].as_u64().unwrap())
            };
            let addr: Ipv4Addr = addr.parse().expect("第一跳必须是 IPv4（D6）");
            let port = port as u16;
            let mut add = |l4, ports| {
                out.insert(Entry { addr: addr.into(), l4, ports });
            };
            match o["type"].as_str().unwrap() {
                // UDP 也走 TCP（UDP over TCP 或 ShadowTLS）时只连 TCP
                "shadowsocks" => {
                    add(L4::Tcp, (port, port));
                    if o.get("udp_over_tcp").is_none() && o.get("detour").is_none() {
                        add(L4::Udp, (port, port));
                    }
                }
                "vless" | "trojan" | "vmess" | "anytls" | "snell" => add(L4::Tcp, (port, port)),
                "wireguard" | "tuic" => add(L4::Udp, (port, port)),
                // OpenVPN（D121）按 network 只连一种；OpenConnect 先 TCP（TLS），再试 UDP（DTLS）
                "openvpn-client" => match o["network"].as_str().unwrap() {
                    "udp" => add(L4::Udp, (port, port)),
                    "tcp" => add(L4::Tcp, (port, port)),
                    n => panic!("OpenVPN 的 network 是 {n}"),
                },
                "openconnect" => {
                    add(L4::Tcp, (port, port));
                    add(L4::Udp, (port, port));
                }
                "hysteria2" | "hysteria" => {
                    add(L4::Udp, (port, port));
                    for r in strs(&o["server_ports"]) {
                        let (a, b) = r.split_once(':').unwrap();
                        add(L4::Udp, (a.parse().unwrap(), b.parse().unwrap()));
                    }
                }
                t => panic!("第一跳出现了意外的类型 {t}"),
            }
        }
    }
    out
}

fn check_properties(m: &Model, ipv6: bool) {
    let (cfg, xcfg) = gen_x(m, ipv6);
    let tags = by_tag(&cfg);

    // P1：不存在直连出站；只允许这几种类型
    for o in tags.values() {
        let t = o["type"].as_str().unwrap();
        assert!(
            [
                "shadowsocks",
                "vless",
                "trojan",
                "vmess",
                "hysteria2",
                "wireguard",
                "tailscale",
                "tuic",
                "anytls",
                "hysteria",
                "snell",
                "shadowtls",
                "openvpn-client",
                "openconnect",
                "socks",
                "http",
                "ssh",
                "selector",
                "urltest"
            ]
            .contains(&t),
            "不允许的出站类型 {t}"
        );
    }
    // P1c：ShadowTLS 出站（D120）只给同名的 Shadowsocks 出站用：<标签>.stls，Shadowsocks 经它出去、自己不写服务器；
    // 它不在任何群组里，也没有别的出站经它
    for (tag, o) in &tags {
        if o["type"] == "shadowtls" {
            let ss = &tags[tag.strip_suffix(".stls").expect("ShadowTLS 出站的标签")];
            assert_eq!(ss["type"], "shadowsocks", "{o}");
            assert_eq!(ss["detour"].as_str(), Some(tag.as_str()));
            assert!(ss.get("server").is_none() && ss.get("plugin").is_none(), "{ss}");
            assert_eq!(o["version"], 3, "{o}");
            assert!(tags.values().all(|x| !strs(&x["outbounds"]).contains(tag)), "{tag} 在群组里");
            let users = tags.values().filter(|x| x.get("detour").and_then(Value::as_str) == Some(tag)).count();
            assert_eq!(users, 1, "{tag}");
        }
    }

    // P1b：引擎的日志不记访问目标（§11.1）：只有让引擎退出的致命错误
    assert_eq!(cfg["log"]["level"], "fatal", "引擎日志的级别");

    // P2：路由最后一条是拒绝；final 指向存在的出站；default_domain_resolver 指向经隧道的 remote-system
    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert_eq!(rules.last().unwrap(), &serde_json::json!({ "action": "reject" }));
    assert!(tags.contains_key(cfg["route"]["final"].as_str().unwrap()));
    assert_eq!(cfg["route"]["default_domain_resolver"], "remote-system");
    for r in rules {
        if let Some(o) = r.get("outbound") {
            assert!(tags.contains_key(o.as_str().unwrap()));
        }
    }
    // FakeIP 只匹配 dns-in，防止引擎内部解析误拿 FakeIP。指定了线路的设备（D148）的查询从 tun-in 进来，另有一条，
    // 只认它们的内部地址
    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    let fakeip: Vec<&Value> = dns_rules.iter().filter(|r| r["server"] == "fakeip").collect();
    assert_eq!(fakeip[0]["inbound"], serde_json::json!(["dns-in"]));
    let dev_addrs: Vec<(String, &str)> = m
        .device_lines()
        .flat_map(|(_, l)| {
            let mut v = vec![(format!("{}/32", privd::model::device_addr_v4(l.slot)), l.chain.as_str())];
            if ipv6 {
                v.push((format!("{}/128", privd::model::device_addr_v6(l.slot)), l.chain.as_str()));
            }
            v
        })
        .collect();
    assert_eq!(fakeip.len(), if dev_addrs.is_empty() { 1 } else { 2 });
    for (addr, chain) in &dev_addrs {
        let has = |r: &Value| strs(&r["source_ip_cidr"]).contains(addr);
        assert!(has(fakeip[1]) && fakeip[1]["inbound"] == serde_json::json!(["tun-in"]), "{addr}");
        // P2d：第一条按内部地址选出站、不看目的地址的规则就是它的线路；在它之前的只有分流规则（带域名或 IP 段），
        // 不会落到网段的规则上。分流规则对它也生效（网站的规则优先）
        let narrow = |r: &Value| {
            ["domain", "domain_suffix", "domain_keyword", "ip_cidr", "network"].iter().any(|k| r.get(k).is_some())
        };
        let first = rules.iter().find(|r| r.get("outbound").is_some() && has(r) && !narrow(r)).expect("设备的线路");
        assert_eq!(first["outbound"].as_str(), Some(singbox::line_tag(m, chain).as_str()), "{addr}");
        assert_eq!(first["inbound"], serde_json::json!(["tun-in"]));
        // P2e：它的 DNS（FakeIP 以外的）也经它的线路；IP 目的地在三层线路上先解析
        let d = dns_rules.iter().rfind(|r| has(r) && r["server"] != "fakeip" && !narrow(r)).expect("设备的 DNS 规则");
        assert_eq!(d["server"].as_str(), Some(format!("remote-line-{chain}").as_str()), "{addr}");
        let resolves = rules.iter().any(|r| r["action"] == "resolve" && has(r) && !narrow(r));
        assert_eq!(resolves, singbox::ends_in_l3(m, chain), "{addr}");
    }
    // P2b：最后一跳是 WireGuard、Tailscale 的线路，经它的客户端流量先在设备上解析（经这条线路自己的 DNS）；
    // 别的线路没有这一条（域名照旧交给出口服务器）
    for s in &m.segments {
        let want = singbox::ends_in_l3(m, m.segment_chain(s));
        let srv = format!("remote-seg{}", s.index);
        let has = rules.iter().any(|r| {
            r["inbound"] == serde_json::json!(["tun-in"]) && r["action"] == "resolve" && r["server"] == srv.as_str()
        });
        assert_eq!(has, want, "网段 {} 的 resolve 规则", s.index);
    }
    // resolve 用的 DNS 服务器必须经隧道（经网段选择器、system、对应线路出口标签，或者测三层节点出口的选择器发出的 udp，
    // D127），不能是 hosts、FakeIP 或直连的
    for r in rules.iter().filter(|r| r["action"] == "resolve") {
        let srv = r["server"].as_str().unwrap();
        let d =
            cfg["dns"]["servers"].as_array().unwrap().iter().find(|d| d["tag"] == srv).unwrap_or_else(|| panic!("{r}"));
        assert_eq!(d["type"], "udp", "{d}");
        let detour = d["detour"].as_str().expect("resolve 的 DNS 服务器必须有 detour");
        if let Some(cid) = srv.strip_prefix("remote-line-") {
            assert_eq!(detour, singbox::line_tag(m, cid), "{d}");
        } else if srv == "remote-probe-l3" {
            assert_eq!(detour, singbox::PROBE_L3_SELECTOR, "{d}");
        } else {
            assert!(detour == "system" || detour.starts_with("seg"), "{d}");
        }
    }

    // P3：引用都存在；选择器的默认值是它的成员；拨号依赖没有环
    for o in tags.values() {
        if let Some(d) = o.get("detour") {
            assert!(tags.contains_key(d.as_str().unwrap()), "detour 指向不存在的标签");
        }
        if o["type"] == "selector" || o["type"] == "urltest" {
            let mem = strs(&o["outbounds"]);
            assert!(!mem.is_empty());
            assert!(mem.iter().all(|t| tags.contains_key(t)));
            if let Some(d) = o.get("default") {
                assert!(mem.contains(&d.as_str().unwrap().to_string()));
            }
        }
    }
    fn deps(o: &Value) -> Vec<String> {
        let mut d = strs(&o["outbounds"]);
        if let Some(x) = o.get("detour").and_then(Value::as_str) {
            d.push(x.into());
        }
        d
    }
    fn acyclic(t: &str, tags: &HashMap<String, Value>, stack: &mut Vec<String>, done: &mut HashSet<String>) {
        if done.contains(t) {
            return;
        }
        assert!(!stack.iter().any(|s| s == t), "拨号依赖有环：{stack:?} -> {t}");
        stack.push(t.into());
        for d in deps(&tags[t]) {
            acyclic(&d, tags, stack, done);
        }
        stack.pop();
        done.insert(t.into());
    }
    let mut done = HashSet::new();
    for t in tags.keys() {
        acyclic(t, &tags, &mut Vec::new(), &mut done);
    }

    // P4：第一跳的节点出站不经过任何 detour（直接从上联口连）；后续跳都经过前一跳的群组
    for (tag, o) in &tags {
        let parts: Vec<&str> = tag.split('.').collect();
        if parts.len() < 3 || !parts[1].starts_with('h') {
            continue; // 群组或网段选择器
        }
        let hop: usize = parts[1][1..].parse().unwrap();
        if o["type"] == "shadowsocks" && o.get("server").is_none() {
            // 带 ShadowTLS：前一跳（或直接从上联口）写在 <标签>.stls 上，那个出站也在这里按同样的规则查
            assert_eq!(o["detour"].as_str().unwrap(), singbox::shadow_tls_tag(tag), "{o}");
            continue;
        }
        // 交给 Xray 的成员（D124）：引擎里只连 Xray 的回环入站；第一跳的 Xray 出站直接连服务器，后续跳的经回环的
        // VLESS 入站回到引擎、由前一跳的群组送出
        if xray_member(o) {
            assert!(o.get("detour").is_none(), "{o}");
            let x = xcfg.as_ref().expect("有交给 Xray 的成员就有 Xray 的配置");
            let ob = xray_outbound(x, o);
            let up = ob["streamSettings"]["sockopt"]["dialerProxy"].as_str();
            if hop == 1 {
                assert!(up.is_none(), "第一跳的 Xray 出站直接连服务器：{ob}");
                assert!(xray_server(ob).0.is_ipv4(), "第一跳必须用 IPv4：{ob}");
            } else {
                let up = up.expect("后续跳的 Xray 出站经前一跳");
                let upo = x["outbounds"].as_array().unwrap().iter().find(|u| u["tag"] == up).unwrap();
                let port = upo["settings"]["port"].as_u64().unwrap();
                assert_eq!(upo["settings"]["address"], "127.0.0.1");
                let inb = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["listen_port"] == port).unwrap();
                assert_eq!(inb["type"], "vless");
                assert_eq!(inb["listen"], "127.0.0.1");
                assert_eq!(inb["users"][0]["uuid"], upo["settings"]["id"]);
                let rule = rules.iter().find(|r| r["inbound"] == serde_json::json!([inb["tag"]])).unwrap();
                assert_eq!(rule["outbound"].as_str().unwrap(), format!("{}.h{}", parts[0], hop - 1));
            }
            continue;
        }
        if hop == 1 {
            assert!(o.get("detour").is_none(), "第一跳 {tag} 不应该有 detour");
            if o["type"] == "tailscale" {
                continue; // 它连的地址见 entries_from_config（只有 hosts 解析器里声明的地址）
            }
            // 只做内层的协议（D121）不会在第一跳上
            assert!(!["socks", "http", "ssh"].contains(&o["type"].as_str().unwrap()), "第一跳 {tag} 是只做内层的协议");
            // OpenVPN 有多个入口时是 servers 列表（D121），每一项都要是 IPv4
            if let Some(list) = o.get("servers") {
                for sv in list.as_array().unwrap() {
                    assert!(sv["server"].as_str().unwrap().parse::<Ipv4Addr>().is_ok(), "第一跳 {tag} 必须用 IPv4");
                }
                continue;
            }
            let server = o.get("server").or_else(|| o["peers"][0].get("address")).unwrap().as_str().unwrap();
            let server = server.strip_prefix("https://").and_then(|x| x.rsplit_once(':')).map_or(server, |x| x.0);
            assert!(server.parse::<Ipv4Addr>().is_ok(), "第一跳 {tag} 必须用 IPv4");
        } else {
            assert_eq!(o["detour"].as_str().unwrap(), format!("{}.h{}", parts[0], hop - 1));
        }
    }

    // P5：不发包的 DNS 服务器只有 FakeIP 和 hosts（没有 server、没有 detour）；别的每一个都有 detour，指向存在的标签。
    // 一般的经某条线路（网段选择器或 system）发出；Tailscale 端点自己用的：没声明固定地址时经它的前一跳发出，
    // 声明了时是只有声明地址的 hosts
    for s in cfg["dns"]["servers"].as_array().unwrap() {
        let ty = s["type"].as_str().unwrap();
        if ty == "fakeip" || ty == "hosts" {
            assert!(s.get("detour").is_none() && s.get("server").is_none(), "{s}");
            if ty == "hosts" {
                assert!(s["tag"].as_str().unwrap().starts_with("ts-dns."), "hosts 只给 Tailscale 端点用：{s}");
                assert!(!s["predefined"].as_object().unwrap().is_empty(), "{s}");
            }
            continue;
        }
        let d = s["detour"].as_str().expect("会发包的 DNS 服务器必须有 detour，否则会直连");
        assert!(tags.contains_key(d), "{s}");
        if let Some(t) = s["tag"].as_str().unwrap().strip_prefix("ts-dns.") {
            let ep = &tags[t];
            assert_eq!(ep["type"], "tailscale");
            assert_eq!(ep.get("detour").and_then(Value::as_str), Some(d), "经端点的前一跳：{s}");
        } else if let Some(cid) = s["tag"].as_str().unwrap().strip_prefix("remote-line-") {
            assert_eq!(d, singbox::line_tag(m, cid), "经该线路本身：{s}");
        } else if s["tag"] == "remote-probe-l3" {
            // 测三层节点出口（D127）：经测量的选择器现在选的那个节点
            assert_eq!(d, singbox::PROBE_L3_SELECTOR, "{s}");
        } else {
            assert!(d == "system" || d.starts_with("seg"), "{s}");
        }
    }
    // P1b：没有直连出站（出站和 endpoint 都算）
    assert!(tags.values().all(|o| o["type"] != "direct"));

    // P6：guard 白名单正好等于当前生效线路第一跳会连的地址，不多不少
    let sets = guard::desired(m, singbox::Family::V4, Default::default());
    assert_eq!(sets.sb_entry, entries_from_config(m, &cfg, &tags), "白名单和配置不一致");
    assert_eq!(sets.xr_entry, xr_entries(&cfg, xcfg.as_ref(), &tags), "Xray 的白名单和配置不一致");
    check_xray(m, &cfg, &tags, xcfg.as_ref());

    // P7：每个网段都有自己的路由规则和选择器，默认线路正确
    for s in &m.segments {
        let sel = &tags[&format!("seg{}", s.index)];
        assert_eq!(sel["default"].as_str().unwrap(), singbox::line_tag(m, m.segment_chain(s)));
        assert!(rules
            .iter()
            .any(|r| r["outbound"] == format!("seg{}", s.index) && strs(&r["source_ip_cidr"]).contains(&s.cidr_v4())));
        assert!(sets.client_ifaces.contains(&s.bridge()));
    }

    // P10：控制面 SOCKS 入站只监听回环地址、都要认证，路由到存在的出站；guard 的 ctl_socks 正好是每条线路的那些
    let ctl = singbox::control_inbounds(m);
    for c in &ctl {
        let ib = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == c.tag.as_str()).unwrap();
        assert_eq!(ib["listen"], "127.0.0.1");
        assert!(!ib["users"][0]["password"].as_str().unwrap().is_empty());
        // 端口在临时端口段（32768–60999）之外的固定一段里（D124）
        let range = singbox::CTL_PORT_BASE as usize..singbox::CTL_PORT_BASE as usize + singbox::CTL_PORT_COUNT;
        assert!(range.contains(&(c.port as usize)) && c.port < 32768, "{}", c.port);
        assert_eq!(ib["listen_port"], c.port);
        assert!(tags.contains_key(&c.target));
        assert!(rules.iter().any(|r| r["inbound"][0] == c.tag.as_str() && r["outbound"] == c.target.as_str()));
    }
    let lines: BTreeSet<u16> = ctl.iter().filter(|c| c.per_line).map(|c| c.port).collect();
    assert_eq!(sets.ctl_socks, lines);
    assert!(sets.lockdown.is_empty());

    // P10b：控制面入站的连接只由它自己的规则处理：在它前面的规则都限定了别的入站（分流规则、网段的规则只管 tun-in），
    // 所以经 ctl-probe 取出口 IP 时不会被分流规则交给别的线路
    let ctl_tags: HashSet<String> = ctl.iter().map(|c| c.tag.clone()).collect();
    if let Some(first) = rules.iter().position(|r| strs(&r["inbound"]).iter().any(|t| ctl_tags.contains(t))) {
        for r in &rules[..first] {
            let ib = strs(&r["inbound"]);
            assert!(!ib.is_empty() && ib.iter().all(|t| !ctl_tags.contains(t)), "{r}");
        }
    }

    // P10c：测节点出口（D127）。privd 测的（probe_members）只在生效的线路（和分流规则用的）上，所以经它们连的
    // 入口都在白名单里（第一跳的成员都在上面的 entries 里，后面的跳经前一跳出去）；每个节点一个；三层的节点在
    // probe-l3；生效线路上有能用的地址的节点都在里面。两个选择器的成员是全部线路上的（probe_outbounds）、都是引擎
    // 里有的出站：全局模式下切换线路不重启引擎，切到哪条线路，那时 privd 要测的出站都在选择器里；换成员时不中断
    // 别的连接
    let live: BTreeSet<String> =
        active_lines(&cfg, &tags).iter().map(|l| l.split('.').next().unwrap().to_string()).collect();
    let fam = Options::default().family;
    let probe = singbox::probe_members(m, fam);
    let mut probed = HashSet::new();
    for p in &probe {
        assert!(tags.contains_key(&p.tag), "探测成员不在引擎配置里：{}", p.tag);
        assert!(live.contains(p.tag.split('.').next().unwrap()), "探测成员不在生效的线路上：{}", p.tag);
        assert!(probed.insert(p.node.clone()), "同一个节点出现两次：{}", p.node);
        let l3 = m.node(&p.node).unwrap().protocol.is_l3();
        assert_eq!(p.selector, if l3 { singbox::PROBE_L3_SELECTOR } else { singbox::PROBE_SELECTOR });
    }
    let all = singbox::probe_outbounds(m, fam);
    for sel in [singbox::PROBE_SELECTOR, singbox::PROBE_L3_SELECTOR] {
        let o = &tags[sel];
        assert_eq!(o["type"], "selector");
        assert_eq!(o["interrupt_exist_connections"], false);
        let want: Vec<String> = all.iter().filter(|p| p.selector == sel).map(|p| p.tag.clone()).collect();
        let want = if want.is_empty() { vec![singbox::line_tag(m, m.system_line())] } else { want };
        let got = strs(&o["outbounds"]);
        assert_eq!(got, want);
        for t in &got {
            assert!(tags.contains_key(t), "探测选择器的成员不在引擎配置里：{t}");
        }
        let mut switched = vec![m.clone()];
        if m.exit_mode.mode == Mode::Global {
            for c in &m.chains {
                let mut x = m.clone();
                x.exit_mode.active = c.id.clone();
                switched.push(x);
            }
        }
        for x in &switched {
            for p in singbox::probe_members(x, fam).iter().filter(|p| p.selector == sel) {
                assert!(got.contains(&p.tag), "当前线路是 {} 时要测的 {} 不在 {sel} 里", x.exit_mode.active, p.tag);
            }
        }
    }
    for c in m.routed_chains() {
        for (k, gid) in c.hops.iter().enumerate() {
            for n in m.group(gid).unwrap().members.iter().filter_map(|id| m.node(id)) {
                if !singbox::member_tags(&c.id, k + 1, n, fam).is_empty() {
                    assert!(probed.contains(&n.id), "生效线路上的节点 {} 不在测出口的成员里", n.id);
                }
            }
        }
    }

    // P11：每个选择器的 default 都是它的成员；固定了节点的手动群组，每一跳的选择器默认选那个节点（group_select）
    for o in tags.values().filter(|o| o["type"] == "selector") {
        assert!(strs(&o["outbounds"]).contains(&o["default"].as_str().unwrap().to_string()), "{o}");
    }
    for c in &m.chains {
        for (k, gid) in c.hops.iter().enumerate() {
            let g = m.group(gid).unwrap();
            if let (Policy::Manual, Some(pin)) = (g.policy, &g.selected) {
                let d = tags[&singbox::hop_tag(&c.id, k + 1)]["default"].as_str().unwrap().to_string();
                let mine = singbox::member_tags(&c.id, k + 1, m.node(pin).unwrap(), singbox::Family::V4);
                assert_eq!(Some(&d), mine.first(), "{d} 不是固定的 {pin}");
            }
        }
    }

    // P12：Tailscale 端点（D86）：临时节点，状态目录在引擎目录里（相对路径），不宣布路由、不做出口节点
    for o in tags.values().filter(|o| o["type"] == "tailscale") {
        assert_eq!(o["ephemeral"], true);
        let state = o["state_directory"].as_str().unwrap();
        assert!(state.starts_with(singbox::TS_STATE_PREFIX) && !state.contains('/'), "{state}");
        assert!(o["control_url"].as_str().unwrap().starts_with("https://"));
        assert!(o.get("exit_node").is_some(), "在线路里的 Tailscale 节点都要有出口节点");
        for k in ["advertise_routes", "advertise_exit_node", "accept_routes", "udp_timeout", "system_interface"] {
            assert!(o.get(k).is_none(), "{k}");
        }
    }

    // P13：分流规则（D99）只管客户端网段来的连接：每一条 tun-in 的分流规则（嗅探、拒绝 UDP、解析、交给线路）都带着
    // 正好是所有网段地址的 source_ip_cidr；它们都在各网段的规则之前，交给的是规则线路的出口标签；A/AAAA 以外的查询
    // 命中规则域名的 DNS 规则同样只认客户端网段、经规则线路自己的 DNS 服务器
    let clients: BTreeSet<String> = m
        .segments
        .iter()
        .flat_map(|s| {
            let mut v = vec![s.cidr_v4()];
            if ipv6 {
                v.extend(m.segment_v6(s).map(|(n, _)| n));
            }
            v
        })
        .chain(dev_addrs.iter().map(|(a, _)| a.clone()))
        .collect();
    // 分流规则之后、网段的规则之前是指定了线路的设备的规则（D148）：源地址只有它们的内部地址
    let own: BTreeSet<&String> = dev_addrs.iter().map(|(a, _)| a).collect();
    let of_devices = |r: &Value| {
        let src = strs(&r["source_ip_cidr"]);
        !src.is_empty() && src.iter().all(|a| own.contains(a))
    };
    let first_seg = rules
        .iter()
        .position(|r| {
            r["outbound"].as_str().is_some_and(|o| o.starts_with("seg"))
                || r["server"].as_str().is_some_and(|x| x.starts_with("remote-seg"))
        })
        .expect("每个网段都有自己的规则");
    // 内部地址里没有对应规则的（防火墙和引擎的配置对不上时）落到最后的拒绝：从网段的规则开始，凡是 tun-in 能用到的规则
    // 都写着来源，来源都盖不住内部地址段（最后一条是拒绝，上面查过）
    let internal = [privd::model::device_addr_v4(200).to_string(), privd::model::device_addr_v6(200).to_string()];
    let covers = |net: &str, addr: &str| {
        let (n, len) = net.split_once('/').expect("来源写成网段");
        let (n, a): (IpAddr, IpAddr) = (n.parse().unwrap(), addr.parse().unwrap());
        let bits = |x: IpAddr| match x {
            IpAddr::V4(v) => u128::from(u32::from(v)) << 96,
            IpAddr::V6(v) => u128::from(v),
        };
        let len: u32 = len.parse().unwrap();
        n.is_ipv4() == a.is_ipv4() && (len == 0 || (bits(n) ^ bits(a)) >> (128 - len) == 0)
    };
    assert!(covers("172.19.0.0/16", &internal[0]) && !covers("172.19.0.0/24", &internal[0]));
    for r in &rules[first_seg..rules.len() - 1] {
        let from = strs(&r["inbound"]);
        if !from.is_empty() && !from.contains(&"tun-in".to_string()) {
            continue;
        }
        let src = strs(&r["source_ip_cidr"]);
        assert!(!src.is_empty(), "网段的规则之后有不看来源的规则：{r}");
        assert!(src.iter().all(|n| internal.iter().all(|a| !covers(n, a))), "网段的规则盖住了设备的内部地址：{r}");
    }
    // 最前面是给 Xray 的回环入站的规则（D124），接着是 DNS 劫持
    let lead = rules.iter().take_while(|r| r["inbound"][0].as_str().is_some_and(|t| t.starts_with("xr-up."))).count();
    assert_eq!(rules[lead]["action"], "hijack-dns");
    // 指定了线路的设备送进隧道的 DNS 也由引擎接管，在别的规则之前
    let hijack_dev = usize::from(!own.is_empty());
    if hijack_dev == 1 {
        let r = &rules[lead + 1];
        assert!(r["action"] == "hijack-dns" && of_devices(r), "{r}");
        assert_eq!(strs(&r["source_ip_cidr"]).len(), own.len(), "{r}");
    }
    let between = &rules[lead + 1 + hijack_dev..first_seg];
    let split_part = &between[..between.iter().position(of_devices).unwrap_or(between.len())];
    let dev_part = &between[split_part.len()..];
    assert!(dev_part.iter().all(|r| of_devices(r) && r["inbound"] == serde_json::json!(["tun-in"])), "{dev_part:?}");
    assert_eq!(dev_part.is_empty(), own.is_empty());
    assert_eq!(split_part.is_empty(), m.split_rules.is_empty(), "{split_part:?}");
    for r in split_part {
        assert_eq!(r["inbound"], serde_json::json!(["tun-in"]), "{r}");
        let src: BTreeSet<String> = strs(&r["source_ip_cidr"]).into_iter().collect();
        assert_eq!(src, clients, "分流规则只认客户端网段和指定了线路的设备：{r}");
        match (r["action"].as_str(), r["outbound"].as_str()) {
            (Some("sniff") | Some("reject") | Some("resolve"), None) => {}
            (None, Some(o)) => assert!(m.split_rules.iter().any(|x| singbox::line_tag(m, &x.chain) == o), "{r}"),
            _ => panic!("分流部分出现了意外的规则：{r}"),
        }
    }
    let outs: Vec<&str> = split_part.iter().filter_map(|r| r["outbound"].as_str()).collect();
    let want: Vec<String> = m.split_rules.iter().map(|x| singbox::line_tag(m, &x.chain)).collect();
    assert_eq!(outs, want, "每条分流规则按顺序一条交给线路的规则");
    let sniff: Vec<_> = split_part.iter().filter(|r| r["action"] == "sniff").collect();
    assert_eq!(sniff.len(), usize::from(m.split_rules.iter().any(|x| x.has_names())));
    // 只嗅探目的地址是 IP 的连接（经本设备解析的连接按客户端问的域名匹配，SNI、Host 盖不掉它）
    for r in &sniff {
        assert_eq!(r["ip_cidr"], serde_json::json!(["0.0.0.0/0", "::/0"]), "{r}");
    }
    for x in &m.split_rules {
        let l3 = singbox::ends_in_l3(m, &x.chain);
        let srv = format!("remote-line-{}", x.chain);
        assert_eq!(split_part.iter().any(|r| r["action"] == "resolve" && r["server"] == srv.as_str()), l3);
    }
    for d in cfg["dns"]["rules"].as_array().unwrap() {
        if let Some(cid) = d["server"].as_str().and_then(|x| x.strip_prefix("remote-line-")) {
            if of_devices(d) {
                assert!(m.device_lines().any(|(_, l)| l.chain == cid), "{d}");
                continue;
            }
            assert!(m.split_rules.iter().any(|x| x.chain == cid && x.has_names()), "{d}");
            let src: BTreeSet<String> = strs(&d["source_ip_cidr"]).into_iter().collect();
            assert_eq!(src, clients, "{d}");
            assert!(d.get("ip_cidr").is_none(), "DNS 规则不带 IP 段：{d}");
        }
    }
    // remote-line-<线路> 每条线路只有一个
    let tags_dns: Vec<&str> =
        cfg["dns"]["servers"].as_array().unwrap().iter().filter_map(|d| d["tag"].as_str()).collect();
    let uniq: BTreeSet<&&str> = tags_dns.iter().collect();
    assert_eq!(uniq.len(), tags_dns.len(), "DNS 服务器的标签重复：{tags_dns:?}");

    // P14：ECH（D117）。模型里开着 ECH 的节点，出站里都有 ECH，而且一定带着 PEM 的配置、不写查询用的名字：
    // 配置留空时引擎在握手时自己查 DNS（D63），空的配置列表会关掉 ECH
    for o in tags.values() {
        let Some(e) = o["tls"].get("ech") else { continue };
        assert_eq!(e["enabled"], true, "{o}");
        let lines = strs(&e["config"]);
        assert!(lines.len() >= 3, "{o}");
        assert_eq!(lines[0], "-----BEGIN ECH CONFIGS-----");
        assert_eq!(lines.last().unwrap(), "-----END ECH CONFIGS-----");
        assert!(lines[1..lines.len() - 1].iter().all(|l| !l.is_empty()), "{o}");
        assert!(e.get("query_server_name").is_none() && e.get("config_path").is_none(), "{o}");
    }

    // P8：同样的输入得到同样的输出
    assert_eq!(cfg, gen(m, ipv6));

    // P9：没有 IPv6 时，TUN 和所有地址都不带 IPv6
    if !ipv6 {
        let text = cfg.to_string();
        assert!(!text.contains("fdfe:dcba"), "没有 IPv6 时 TUN 不该有 IPv6 地址");
    }
}

/// P14（D124）：Xray 的配置只听回环、都要认证，入站和引擎的成员一一对应；不记访问目标；只有这几种出站，没有直连；
/// 从不跳过证书验证；证书哈希、证书的名字原样写进去；回环的 VLESS 入站只在引擎的回环上、端口在自己的一段里
fn check_xray(m: &Model, cfg: &Value, tags: &HashMap<String, Value>, x: Option<&Value>) {
    let members: Vec<&Value> = tags.values().filter(|o| xray_member(o)).collect();
    let Some(x) = x else {
        assert!(members.is_empty(), "有交给 Xray 的成员却没有 Xray 的配置");
        assert!(!m.nodes.iter().any(|n| n.protocol.xray()
            && m.groups.iter().any(|g| g.members.contains(&n.id))
            && m.chains.iter().any(|c| c.hops.iter().any(|h| m.group(h).is_some_and(|g| g.members.contains(&n.id))))));
        return;
    };
    assert!(!members.is_empty(), "Xray 的配置只在有交给它的成员时才有");
    assert!(!x.to_string().contains("allowInsecure"), "从不跳过证书验证");
    assert_eq!(x["log"], serde_json::json!({ "logLevel": "none", "access": "none", "dnsLog": false }));
    assert!(x.get("dns").is_none(), "Xray 自己从不解析");
    let range = privd::xray::INBOUND_PORT_BASE as u64
        ..privd::xray::INBOUND_PORT_BASE as u64 + privd::xray::INBOUND_PORT_COUNT as u64;
    let inbounds = x["inbounds"].as_array().unwrap();
    for i in inbounds {
        assert_eq!(i["listen"], "127.0.0.1", "{i}");
        assert_eq!(i["protocol"], "socks", "{i}");
        assert_eq!(i["settings"]["auth"], "password", "{i}");
        assert!(range.contains(&i["port"].as_u64().unwrap()), "{i}");
        let acc = &i["settings"]["accounts"][0];
        assert!(acc["user"].as_str().unwrap().len() >= 16 && acc["pass"].as_str().unwrap().len() >= 32, "{i}");
        // 每个入站至少有一个引擎的成员在用，用的是同一对用户名、口令
        let users: Vec<&&Value> = members.iter().filter(|o| o["server_port"] == i["port"]).collect();
        assert!(!users.is_empty(), "没有成员用的入站 {i}");
        for o in users {
            assert_eq!((&o["username"], &o["password"]), (&acc["user"], &acc["pass"]));
        }
    }
    for o in &members {
        assert!(inbounds.iter().any(|i| i["port"] == o["server_port"]), "{o}");
    }
    for ob in x["outbounds"].as_array().unwrap() {
        let p = ob["protocol"].as_str().unwrap();
        assert!(["blackhole", "vless", "vmess", "trojan"].contains(&p), "Xray 出站 {p}");
        if let Some(t) = ob["streamSettings"].get("tlsSettings") {
            assert!(t.get("allowInsecure").is_none());
        }
    }
    // 证书哈希、证书的名字（D124）：节点的原样写进它的每一个出站
    for o in &members {
        let ob = xray_outbound(x, o);
        let (addr, port) = xray_server(ob);
        let n = m
            .nodes
            .iter()
            .find(|n| n.protocol.xray() && n.port == port && n.addresses.contains(&addr))
            .unwrap_or_else(|| panic!("找不到节点：{ob}"));
        if let Some(t) = n.protocol.tls().filter(|t| !t.cert_sha256.is_empty()) {
            let pins = ob["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"].as_str().unwrap();
            assert_eq!(pins, t.cert_sha256.join(","));
        }
    }
    let up = privd::xray::UPSTREAM_PORT_BASE as u64
        ..privd::xray::UPSTREAM_PORT_BASE as u64 + privd::xray::UPSTREAM_PORT_COUNT as u64;
    for i in cfg["inbounds"].as_array().unwrap().iter().filter(|i| i["type"] == "vless") {
        assert_eq!(i["listen"], "127.0.0.1", "{i}");
        assert!(up.contains(&i["listen_port"].as_u64().unwrap()), "{i}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1000, failure_persistence: None, .. ProptestConfig::default() })]

    #[test]
    fn generated_config_is_safe(seed in any::<u64>(), ipv6 in any::<bool>()) {
        let m = common::model(seed);
        let issues = privd::check::check(&m);
        prop_assert!(!privd::check::has_errors(&issues), "随机模型应该是合法的：{issues:?}");
        check_properties(&m, ipv6);
    }
}

// ---------------- 校验：非法模型必须被拒绝 ----------------

fn base() -> Model {
    common::model(42)
}

fn rejects(m: &Model, code: &str) {
    let issues = privd::check::check(m);
    assert!(
        issues.iter().any(|i| i.code == code && i.level == privd::check::Level::Error),
        "应该报 {code}，实际：{issues:?}"
    );
    assert!(singbox::generate(m, &Options::default()).is_err(), "有错误时不能生成配置");
}

#[test]
fn rejects_more_lines_than_control_ports() {
    // 每个网段、system、每条线路一个控制面 SOCKS 入站（D124：24000–24999）
    let mut m = base();
    let c0 = m.chains[0].clone();
    // 再加测节点出口的两个（D127）
    let room = singbox::CTL_PORT_COUNT - m.segments.len() - 1 - 2;
    m.chains = (0..room).map(|i| privd::model::Chain { id: format!("l{i}"), ..c0.clone() }).collect();
    m.exit_mode.active = "l0".into();
    for s in &mut m.segments {
        s.chain = Some("l0".into());
    }
    m.system_chain = "l0".into();
    assert!(!privd::check::check(&m).iter().any(|i| i.code == "chain_too_many"));
    m.chains.push(privd::model::Chain { id: "one-more".into(), ..c0 });
    rejects(&m, "chain_too_many");
}

#[test]
fn probe_url_must_be_https_without_an_echo_url() {
    // 发现 63：Clash API 的延迟测试把 http:// 地址换成 sing-box 自己的默认地址，没有回显地址时健康检查永远不通
    let bad =
        ["http://cp.cloudflare.com/generate_204", "cp.cloudflare.com", "https://", "https://u@h/", "https://h/ x"];
    for u in bad {
        let mut m = base();
        m.echo_url = None;
        m.probe_url = u.into();
        rejects(&m, "probe_url_invalid");
    }
    let ok = |m: &Model| !privd::check::check(m).iter().any(|i| i.code == "probe_url_invalid");
    let mut m = base();
    m.echo_url = None;
    m.probe_url = "https://cp.cloudflare.com/generate_204".into();
    assert!(ok(&m));
    // 有回显地址时健康检查不用它，最低延迟群组直接访问 http:// 也行
    m.echo_url = Some("http://198.51.100.10/".into());
    m.probe_url = "http://93.184.216.34/".into();
    assert!(ok(&m));
    m.probe_url = "ftp://h/".into();
    rejects(&m, "probe_url_invalid");
}

#[test]
fn echo_url_is_plain_http_without_spaces() {
    // D136：回显地址能在管理界面上填，原样进 privd 自己发的请求行
    let ok = |u: &str| {
        let mut m = base();
        m.echo_url = Some(u.into());
        !privd::check::check(&m).iter().any(|i| i.code == "echo_url_invalid")
    };
    for u in ["http://198.51.100.10/", "http://echo.example.com:8080/ip?k=abc", "http://[2001:db8::1]/"] {
        assert!(ok(u), "{u}");
    }
    let long = format!("http://h/{}", "a".repeat(510));
    for u in [
        "https://198.51.100.10/",
        "198.51.100.10",
        "http://",
        "http://h/ x",
        "http://h/\r\nX-A: b",
        "http://h/%0d%0a\n",
        "http://u@h/",
        long.as_str(),
    ] {
        assert!(!ok(u), "{u:?}");
    }
}

#[test]
fn rejects_tag_injection_in_ids() {
    let mut m = base();
    m.nodes[0].id = "n0.h1.evil".into();
    rejects(&m, "id_invalid");
}

#[test]
fn selector_names_are_reserved_line_ids() {
    // 控制面入站叫 ctl-<名字>：线路的 id 和网段、系统、测出口的选择器重名时入站会重名（D127 加了 probe、probe-l3）
    for id in ["system", "seg1", "probe", "probe-l3"] {
        let mut m = base();
        let c0 = m.chains[0].clone();
        m.chains.push(privd::model::Chain { id: id.into(), ..c0 });
        rejects(&m, "id_invalid");
    }
}

#[test]
fn rejects_loopback_multicast_unspecified_addresses() {
    for a in ["127.0.0.1", "224.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "ff02::1"] {
        let mut m = base();
        m.nodes[0].addresses.push(a.parse().unwrap());
        rejects(&m, "node_address_invalid");
    }
}

#[test]
fn private_address_is_only_a_warning() {
    let mut m = base();
    m.nodes[0].addresses.push("192.168.1.20".parse().unwrap());
    let issues = privd::check::check(&m);
    assert!(issues.iter().any(|i| i.code == "node_address_local" && i.level == privd::check::Level::Warning));
    assert!(!privd::check::has_errors(&issues));
}

/// D6、D115（§6.10）：只有 IPv6 地址的入口是提示，配置照样生成；上联有 IPv4 时它没有可用的地址，
/// 留着 IPv6 地址（连不出去），只给 IPv6 时用它
#[test]
fn entry_without_ipv4_is_a_warning() {
    let mut m = base();
    let first_group = m.chains[0].hops[0].clone();
    let nid = m.group(&first_group).unwrap().members[0].clone();
    let n = m.nodes.iter_mut().find(|n| n.id == nid).unwrap();
    n.addresses = vec!["2001:db8::1".parse::<IpAddr>().unwrap()];
    let issues = privd::check::check(&m);
    assert!(issues.iter().any(|i| i.code == "entry_ipv6_only" && i.level == privd::check::Level::Warning));
    assert!(!privd::check::has_errors(&issues), "{issues:?}");
    let n = m.node(&nid).unwrap().clone();
    for fam in [singbox::Family::V4, singbox::Family::V6 { nat64: None }] {
        assert_eq!(singbox::usable_addresses(&n, 1, fam), n.addresses);
        assert!(singbox::generate(&m, &Options { family: fam, ..Options::default() }).is_ok());
    }
    assert!(!singbox::entry_usable(&n, singbox::Family::V4));
    assert!(singbox::entry_usable(&n, singbox::Family::V6 { nat64: None }));
}

#[test]
fn entry_over_nat64_on_an_ipv6_only_uplink() {
    // 第一跳的成员只有 IPv4 地址（D115，§6.10）
    let mut m = base();
    let first_group = m.chains[0].hops[0].clone();
    let nid = m.group(&first_group).unwrap().members[0].clone();
    let v4: std::net::Ipv4Addr = "198.51.100.7".parse().unwrap();
    m.nodes.iter_mut().find(|n| n.id == nid).unwrap().addresses = vec![IpAddr::V4(v4)];
    let n = m.node(&nid).unwrap().clone();
    let p = singbox::Nat64::new("64:ff9b::".parse().unwrap(), 96).unwrap();
    let synth = IpAddr::V6("64:ff9b::c633:6407".parse().unwrap());
    // 平时：IPv4 地址
    assert_eq!(singbox::usable_addresses(&n, 1, singbox::Family::V4), vec![IpAddr::V4(v4)]);
    // 只给 IPv6、不知道 NAT64 前缀：用不了（留着原来的地址，引擎连它马上失败）
    let none = singbox::Family::V6 { nat64: None };
    assert!(!singbox::entry_usable(&n, none));
    assert_eq!(singbox::usable_addresses(&n, 1, none), vec![IpAddr::V4(v4)]);
    // 知道前缀：换算成的 IPv6 地址，第一跳的白名单里也是它
    let fam = singbox::Family::V6 { nat64: Some(p) };
    assert!(singbox::entry_usable(&n, fam));
    assert_eq!(singbox::usable_addresses(&n, 1, fam), vec![synth]);
    let sets = privd::guard::desired(&m, fam, Default::default());
    assert!(sets.sb_entry.iter().any(|e| e.addr == synth));
    assert!(!sets.sb_entry.iter().any(|e| e.addr == IpAddr::V4(v4)));
    let cfg = singbox::generate(&m, &Options { family: fam, ..Options::default() }).unwrap().to_string();
    assert!(cfg.contains("64:ff9b::c633:6407"), "引擎连换算成的地址");
    // 后面几跳经前一跳的服务器连，地址不换算
    assert_eq!(singbox::usable_addresses(&n, 2, fam), vec![IpAddr::V4(v4)]);
    // 两族都有的节点：只给 IPv6 时用它自己的 IPv6 地址，不换算
    let own: IpAddr = "2001:db8:5::7".parse().unwrap();
    let both = privd::model::Node { addresses: vec![IpAddr::V4(v4), own], ..n.clone() };
    assert_eq!(singbox::usable_addresses(&both, 1, fam), vec![own]);
    assert_eq!(singbox::usable_addresses(&both, 1, singbox::Family::V4), vec![IpAddr::V4(v4)]);
}

#[test]
fn rejects_dangling_references() {
    let mut m = base();
    m.groups[0].members.push("missing".into());
    rejects(&m, "group_member_missing");

    let mut m = base();
    m.chains[0].hops.push("missing".into());
    rejects(&m, "chain_hop_missing");

    let mut m = base();
    m.exit_mode.active = "missing".into();
    rejects(&m, "active_chain_missing");
}

#[test]
fn rejects_unsupported_tor_exit_for_now() {
    let mut m = base();
    m.chains[0].exit = Some("tor".into());
    rejects(&m, "chain_exit_unsupported");
}

#[test]
fn rejects_weak_shadowsocks() {
    let mut m = base();
    m.nodes[0].protocol = privd::model::Protocol::shadowsocks("rc4-md5", "x");
    rejects(&m, "ss_method_unsupported");
}

// ---------------- nft 区间不重叠 ----------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, failure_persistence: None, .. ProptestConfig::default() })]

    /// 合并后：同一地址和协议上的端口段互不重叠、不相邻，覆盖的端口和合并前完全一样。
    #[test]
    fn merged_intervals_are_disjoint_and_equivalent(
        raw in proptest::collection::vec((0u8..3, any::<bool>(), 1u16..200, 0u16..40), 0..12)
    ) {
        // 两个 IPv4 地址、一个 IPv6 地址（只给 IPv6 的上联，D115）
        let ip = |a: u8| -> std::net::IpAddr {
            if a < 2 { Ipv4Addr::new(203, 0, 113, a).into() } else { "2001:db8:6::10".parse().unwrap() }
        };
        let set: BTreeSet<Entry> = raw.iter().map(|&(a, udp, lo, len)| Entry {
            addr: ip(a),
            l4: if udp { L4::Udp } else { L4::Tcp },
            ports: (lo, lo.saturating_add(len)),
        }).collect();
        let merged = guard::merge_intervals(&set);
        for w in merged.windows(2) {
            if w[0].addr == w[1].addr && w[0].l4 == w[1].l4 {
                prop_assert!(w[0].ports.1.saturating_add(1) < w[1].ports.0, "重叠或相邻：{:?}", w);
            }
        }
        for a in 0u8..3 {
            for l4 in [L4::Tcp, L4::Udp] {
                for p in 1u16..260 {
                    let addr = ip(a);
                    let before = set.iter().any(|e| e.contains(addr, l4, p));
                    let after = merged.iter().any(|e| e.contains(addr, l4, p));
                    prop_assert_eq!(before, after);
                }
            }
        }
    }
}

/// 生成器里的 DNS 端口必须和 guard 里重定向的目标端口一致，否则 DNS 全部失败。
#[test]
fn dns_port_matches_guard_redirect() {
    let guard = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../guard/guard.nft")).unwrap();
    let want = format!("redirect to :{}", singbox::DNS_PORT);
    assert_eq!(guard.matches(&want).count(), 2, "guard.nft 里应该有两处 `{want}`");
    assert!(!guard.contains("redirect to :53\n"));
}

// ---------------- Tailscale（D86） ----------------

/// 一份有 Tailscale 节点的模型：c0 = [g0, gts]（内层，经 c0.h1 出去）；first 为真时 gts 做第一跳（声明了固定地址）
fn ts_model(first: bool) -> Model {
    use privd::model::{Chain, Group, Node, TsServer};
    let mut m = base();
    let servers = if first {
        vec![
            TsServer {
                host: "hs.example.net".into(),
                address: "203.0.113.10".parse().unwrap(),
                tcp_port: 443,
                stun_port: Some(3478),
            },
            TsServer {
                host: "derp.example.net".into(),
                address: "198.51.100.7".parse().unwrap(),
                tcp_port: 8443,
                stun_port: None,
            },
        ]
    } else {
        vec![]
    };
    // 先去掉随机模型里可能有的 Tailscale 节点
    m.chains.iter_mut().for_each(|c| c.hops.retain(|h| h != "gts"));
    m.groups.retain(|g| g.id != "gts");
    m.nodes.retain(|n| n.id != "nts");
    m.nodes.push(Node {
        id: "nts".into(),
        name: "tailnet".into(),
        addresses: vec![],
        host: Some("hs.example.net".into()),
        port: 443,
        protocol: Protocol::Tailscale {
            control_url: "https://hs.example.net".into(),
            auth_key: "hskey-auth-secretsecret".into(),
            exit_node: Some("exit-1".into()),
            hostname: None,
            servers,
        },
        operator: None,
        exit_ipv6: false,
        renamed: false,
    });
    m.groups.push(Group {
        id: "gts".into(),
        name: "t".into(),
        members: vec!["nts".into()],
        policy: Policy::Failover,
        selected: None,
        exit_countries: Vec::new(),
    });
    let hops = if first { vec!["gts".into()] } else { vec!["g0".into(), "gts".into()] };
    m.chains.retain(|c| c.id != "cts");
    m.chains.push(Chain { id: "cts".into(), name: "t".into(), hops, exit: None });
    m.exit_mode.active = "cts".into();
    m.exit_mode.mode = privd::model::Mode::Global;
    m.system_chain = "cts".into();
    // 只看这一条线路（分流规则用到的线路也在白名单里，D99）
    m.split_rules.clear();
    m
}

fn ts_set(m: &mut Model, f: impl FnOnce(&mut Protocol)) {
    let n = m.nodes.iter_mut().find(|n| n.id == "nts").unwrap();
    f(&mut n.protocol);
}

#[test]
fn tailscale_models_are_valid_and_safe() {
    for first in [false, true] {
        let m = ts_model(first);
        let issues = privd::check::check(&m);
        assert!(!privd::check::has_errors(&issues), "{issues:?}");
        check_properties(&m, false);
        let cfg = gen(&m, false);
        let tags = by_tag(&cfg);
        let hop = if first { 1 } else { 2 };
        let ep = &tags[&format!("cts.h{hop}.nts")];
        let r = dns_server(&cfg, &format!("ts-dns.cts.h{hop}.nts"));
        if first {
            // 第一跳：不经任何出站；名字只按声明的地址解析，不发 DNS 请求；白名单正好是声明的地址和端口
            assert!(ep.get("detour").is_none());
            assert_eq!(r["type"], "hosts");
            assert_eq!(r["predefined"]["hs.example.net"], serde_json::json!(["203.0.113.10"]));
            let want: BTreeSet<Entry> = [
                Entry { addr: "203.0.113.10".parse().unwrap(), l4: L4::Tcp, ports: (443, 443) },
                Entry { addr: "203.0.113.10".parse().unwrap(), l4: L4::Udp, ports: (3478, 3478) },
                Entry { addr: "198.51.100.7".parse().unwrap(), l4: L4::Tcp, ports: (8443, 8443) },
            ]
            .into();
            assert_eq!(guard::desired(&m, singbox::Family::V4, Default::default()).sb_entry, want);
        } else {
            // 内层：协调服务器、DERP 的连接和它自己的 DNS 都经前一跳
            assert_eq!(ep["detour"], "cts.h1");
            assert_eq!(r["type"], "udp");
            assert_eq!(r["detour"], "cts.h1");
            assert!(guard::desired(&m, singbox::Family::V4, Default::default())
                .sb_entry
                .iter()
                .all(|e| e.addr.to_string() != "203.0.113.10"));
        }
        assert_eq!(ep["auth_key"], "hskey-auth-secretsecret");
        assert_eq!(ep["exit_node"], "exit-1");
        assert_eq!(ep["ephemeral"], true);
        // 预授权密钥只在 endpoint 里出现一次
        assert_eq!(cfg.to_string().matches("hskey-auth-secretsecret").count(), 1);
    }
}

#[test]
fn tailscale_state_dir_follows_server_and_key() {
    let m = ts_model(false);
    let a = singbox::ts_state_dirs(&m);
    let mut m2 = m.clone();
    ts_set(&mut m2, |p| {
        if let Protocol::Tailscale { auth_key, .. } = p {
            *auth_key = "hskey-auth-other".into();
        }
    });
    let b = singbox::ts_state_dirs(&m2);
    assert_eq!(a.len(), 1);
    assert_ne!(a, b);
    assert!(a[0].starts_with(singbox::TS_STATE_PREFIX) && !a[0].contains("hskey"));
}

#[test]
fn rejects_tailscale_first_hop_without_declared_addresses() {
    let mut m = ts_model(false);
    m.chains.last_mut().unwrap().hops = vec!["gts".into()];
    rejects(&m, "ts_first_hop_undeclared");
}

#[test]
fn rejects_tailscale_without_exit_node() {
    for first in [false, true] {
        let mut m = ts_model(first);
        ts_set(&mut m, |p| {
            if let Protocol::Tailscale { exit_node, .. } = p {
                *exit_node = None;
            }
        });
        rejects(&m, "ts_exit_node_missing");
    }
}

#[test]
fn rejects_two_tailscale_endpoints() {
    // 同一个节点用在两条线路上：引擎里会有两个端点
    let mut m = ts_model(false);
    m.chains[0].hops = vec!["g0".into(), "gts".into()];
    rejects(&m, "ts_one_endpoint");
}

#[test]
fn rejects_bad_tailscale_fields() {
    type Edit = Box<dyn Fn(&mut Protocol)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("ts_control_url_invalid", Box::new(|p| ts_field(p, "control_url", "http://hs.example.net"))),
        ("ts_control_url_invalid", Box::new(|p| ts_field(p, "control_url", "https://hs.example.net/path"))),
        ("ts_control_url_invalid", Box::new(|p| ts_field(p, "control_url", "https://u:p@hs.example.net"))),
        ("ts_control_url_invalid", Box::new(|p| ts_field(p, "control_url", "https://hs.example.net?x=1"))),
        ("credential_missing", Box::new(|p| ts_field(p, "auth_key", " "))),
        ("ts_auth_key_invalid", Box::new(|p| ts_field(p, "auth_key", "a b"))),
        ("ts_exit_node_invalid", Box::new(|p| ts_field(p, "exit_node", "exit/1"))),
        ("ts_hostname_invalid", Box::new(|p| ts_field(p, "hostname", "Router_1"))),
    ];
    for (code, f) in cases {
        let mut m = ts_model(false);
        ts_set(&mut m, f);
        rejects(&m, code);
    }
    // 声明了固定地址，但协调服务器不在里面
    let mut m = ts_model(true);
    ts_set(&mut m, |p| {
        if let Protocol::Tailscale { servers, .. } = p {
            servers.retain(|s| s.host != "hs.example.net");
        }
    });
    rejects(&m, "ts_control_undeclared");
    // 声明的地址不能是回环、组播
    let mut m = ts_model(true);
    ts_set(&mut m, |p| {
        if let Protocol::Tailscale { servers, .. } = p {
            servers[1].address = "127.0.0.1".parse().unwrap();
        }
    });
    rejects(&m, "node_address_invalid");
}

fn ts_field(p: &mut Protocol, k: &str, v: &str) {
    let Protocol::Tailscale { control_url, auth_key, exit_node, hostname, .. } = p else { panic!() };
    match k {
        "control_url" => *control_url = v.into(),
        "auth_key" => *auth_key = v.into(),
        "exit_node" => *exit_node = Some(v.into()),
        _ => *hostname = Some(v.into()),
    }
}

#[test]
fn official_tailscale_control_is_only_a_notice() {
    let mut m = ts_model(false);
    ts_set(&mut m, |p| ts_field(p, "control_url", "https://controlplane.tailscale.com"));
    let issues = privd::check::check(&m);
    assert!(issues.iter().any(|i| i.code == "ts_official_control" && i.level == privd::check::Level::Notice));
    assert!(!privd::check::has_errors(&issues), "{issues:?}");
}

/// 随机模型里两种用法都有（性质测试覆盖到了 Tailscale）
#[test]
fn random_models_cover_tailscale() {
    let (mut first, mut inner) = (0, 0);
    for seed in 0..400 {
        let m = common::model(seed);
        for c in &m.chains {
            for (k, g) in c.hops.iter().enumerate() {
                if g == "gts" {
                    if k == 0 {
                        first += 1
                    } else {
                        inner += 1
                    }
                }
            }
        }
    }
    assert!(first > 10 && inner > 10, "{first} {inner}");
}

// ---------------- 分流规则（D99，§8.6） ----------------

/// 两条线路：c0 是当前线路（入口 n0），c1 只给分流规则用（入口 n1、出口 n2）
fn split_model() -> Model {
    use privd::model::{Chain, ExitMode, Group, Mode, Node, Segment, SplitRule};
    let ss = |id: &str, a: &str| Node {
        id: id.into(),
        name: id.into(),
        addresses: vec![a.parse().unwrap()],
        host: None,
        port: 8388,
        protocol: Protocol::shadowsocks("2022-blake3-aes-128-gcm", "p"),
        operator: None,
        exit_ipv6: false,
        renamed: false,
    };
    let g = |id: &str, n: &str| Group {
        id: id.into(),
        name: id.into(),
        members: vec![n.into()],
        policy: Policy::Failover,
        selected: None,
        exit_countries: Vec::new(),
    };
    let mut m = Model::skeleton(vec!["eth0".into()]);
    m.nodes = vec![ss("n0", "198.51.100.10"), ss("n1", "203.0.113.30"), ss("n2", "192.0.2.20")];
    m.groups = vec![g("g0", "n0"), g("g1", "n1"), g("g2", "n2")];
    m.chains = vec![
        Chain { id: "c0".into(), name: "当前".into(), hops: vec!["g0".into()], exit: None },
        Chain { id: "c1".into(), name: "分流".into(), hops: vec!["g1".into(), "g2".into()], exit: None },
    ];
    m.exit_mode = ExitMode { mode: Mode::Global, active: "c0".into() };
    m.system_chain = "c0".into();
    m.segments = vec![
        Segment { id: "home".into(), index: 1, name: "家里".into(), chain: None, mgmt: true },
        Segment { id: "guest".into(), index: 2, name: "访客".into(), chain: None, mgmt: false },
    ];
    m.split_rules = vec![SplitRule {
        id: "rule-1".into(),
        name: "视频".into(),
        chain: "c1".into(),
        domains: vec!["www.example.com".into()],
        suffixes: vec!["example.net".into()],
        keywords: vec!["video".into()],
        cidrs: vec!["203.0.113.0/24".into()],
    }];
    m
}

#[test]
fn split_rules_route_matching_client_traffic_to_their_line() {
    let m = split_model();
    assert!(privd::check::check(&m).iter().all(|i| i.level != privd::check::Level::Error));
    for ipv6 in [false, true] {
        check_properties(&m, ipv6);
    }
    let cfg = gen(&m, false);
    let rules = cfg["route"]["rules"].as_array().unwrap();
    let clients = serde_json::json!(["10.88.1.0/24", "10.88.2.0/24"]);
    // hijack-dns、嗅探（只对目的地址是 IP 的连接）、交给规则线路，然后才是各网段
    assert_eq!(
        rules[1],
        serde_json::json!({
            "inbound": ["tun-in"], "source_ip_cidr": clients, "ip_cidr": ["0.0.0.0/0", "::/0"], "action": "sniff",
        })
    );
    assert_eq!(
        rules[2],
        serde_json::json!({
            "inbound": ["tun-in"], "source_ip_cidr": clients, "domain": ["www.example.com"],
            "domain_suffix": ["example.net"], "domain_keyword": ["video"], "ip_cidr": ["203.0.113.0/24"],
            "outbound": "c1.h2",
        })
    );
    assert_eq!(rules[3]["outbound"], "seg1");
    // 本机流量（tun 自己的地址）不受分流规则影响：照旧交给 system
    assert!(rules
        .iter()
        .any(|r| r["source_ip_cidr"] == serde_json::json!(["172.19.0.1/32"]) && r["outbound"] == "system"));
    // A/AAAA 以外的查询：命中规则域名的经规则线路自己的 DNS 服务器（经这条线路），只认客户端网段，不带 IP 段
    let dns = cfg["dns"]["rules"].as_array().unwrap();
    assert_eq!(dns[0]["server"], "fakeip");
    assert_eq!(
        dns[1],
        serde_json::json!({
            "inbound": ["dns-in"], "source_ip_cidr": clients, "domain": ["www.example.com"],
            "domain_suffix": ["example.net"], "domain_keyword": ["video"], "server": "remote-line-c1",
        })
    );
    assert_eq!(dns_server(&cfg, "remote-line-c1")["detour"], "c1.h2");
    // 白名单：当前线路和规则线路的入口；没有规则时只剩当前线路的
    let entry = |a: &str| Entry { addr: a.parse().unwrap(), l4: L4::Tcp, ports: (8388, 8388) };
    let sets = guard::desired(&m, singbox::Family::V4, Default::default());
    assert!(sets.sb_entry.contains(&entry("198.51.100.10")) && sets.sb_entry.contains(&entry("203.0.113.30")));
    assert!(!sets.sb_entry.iter().any(|e| e.addr.to_string() == "192.0.2.20"), "出口不在白名单里");
    let mut none = m.clone();
    none.split_rules.clear();
    let sets = guard::desired(&none, singbox::Family::V4, Default::default());
    assert!(
        !sets.sb_entry.iter().any(|e| e.addr.to_string() == "203.0.113.30"),
        "没有规则以后规则线路的入口不在白名单里"
    );
    let cfg = gen(&none, false);
    assert_eq!(cfg["route"]["rules"][1]["outbound"], "seg1");
    assert!(cfg["dns"]["servers"].as_array().unwrap().iter().all(|d| d["tag"] != "remote-line-c1"));
}

#[test]
fn split_rules_without_names_do_not_sniff_and_ip_rules_have_no_dns_rule() {
    let mut m = split_model();
    let r = &mut m.split_rules[0];
    (r.domains, r.suffixes, r.keywords) = (vec![], vec![], vec![]);
    check_properties(&m, true);
    let cfg = gen(&m, true);
    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().all(|r| r["action"] != "sniff"));
    assert_eq!(rules[1]["ip_cidr"], serde_json::json!(["203.0.113.0/24"]));
    assert!(cfg["dns"]["rules"].as_array().unwrap().iter().all(|d| d["server"] != "remote-line-c1"));
}

#[test]
fn split_rule_lines_ending_in_l3_resolve_through_their_own_line_once() {
    let mut m = split_model();
    m.nodes[2].protocol = Protocol::Wireguard {
        private_key: "YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=".into(),
        peer_public_key: "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=".into(),
        pre_shared_key: None,
        local_address: vec!["10.7.0.2/32".into()],
        mtu: None,
        awg: None,
    };
    let opt = Options { ctl_password: "x".into(), ..Options::default() };
    let cfg = singbox::generate(&m, &opt).unwrap();
    let rules = cfg["route"]["rules"].as_array().unwrap();
    let resolve =
        rules.iter().find(|r| r["inbound"] == serde_json::json!(["tun-in"]) && r["action"] == "resolve").unwrap();
    assert_eq!(resolve["server"], "remote-line-c1");
    assert_eq!(resolve["domain_suffix"], serde_json::json!(["example.net"]));
    // 控制面入站 ctl-c1 也要它：同一个服务器，只建一个
    assert!(rules.iter().any(|r| r["inbound"] == serde_json::json!(["ctl-c1"]) && r["server"] == "remote-line-c1"));
    let n = cfg["dns"]["servers"].as_array().unwrap().iter().filter(|d| d["tag"] == "remote-line-c1").count();
    assert_eq!(n, 1);
    check_properties(&m, false);
}

/// 按国家挑成员（D127）：自动选择的群组只有实测国家符合的成员，全部成员的出站照旧生成（probe 要测它们）；
/// 没测过的不算，一个都不符合时生成不出来（group_no_country_match）；手动固定了节点时不受影响
#[test]
fn country_filter_picks_group_members() {
    let mut m = privd::load(include_str!("../../sim/model.json")).unwrap();
    let mut b2 = m.node("vpsb").unwrap().clone();
    b2.id = "vpsb2".into();
    m.nodes.push(b2);
    let g = m.groups.iter_mut().find(|g| g.id == "g-exit").unwrap();
    (g.members, g.policy, g.selected) = (vec!["vpsb".into(), "vpsb2".into(), "vpsa".into()], Policy::Latency, None);
    g.exit_countries = vec!["DE".into()];
    let countries = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    };
    let gen = |m: &Model, countries| singbox::generate(m, &Options { countries, ..Options::default() });
    let tags = |m: &Model, id: &str| singbox::member_tags("c2", 2, m.node(id).unwrap(), singbox::Family::V4);
    let members = |cfg: &Value| -> Vec<String> {
        let g = cfg["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == singbox::hop_tag("c2", 2)).unwrap();
        g["outbounds"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().to_string()).collect()
    };
    let cfg = gen(&m, countries(&[("vpsb", "DE"), ("vpsb2", "JP"), ("vpsa", "JP")])).unwrap();
    assert_eq!(members(&cfg), tags(&m, "vpsb"));
    let outs = cfg["outbounds"].as_array().unwrap();
    for id in ["vpsb2", "vpsa"] {
        for t in tags(&m, id) {
            assert!(outs.iter().any(|o| o["tag"] == t.as_str()), "{t}");
        }
    }
    let cfg = gen(&m, countries(&[("vpsb", "DE"), ("vpsb2", "DE")])).unwrap();
    assert_eq!(members(&cfg), [tags(&m, "vpsb"), tags(&m, "vpsb2")].concat());
    let e = gen(&m, countries(&[("vpsb2", "JP")])).unwrap_err();
    assert!(e.iter().any(|i| i.code == "group_no_country_match" && i.object == "g-exit"), "{e:?}");
    let g = m.groups.iter_mut().find(|g| g.id == "g-exit").unwrap();
    (g.policy, g.selected) = (Policy::Manual, Some("vpsb2".into()));
    assert_eq!(members(&gen(&m, BTreeMap::new()).unwrap()).len(), 3);
}

/// 把一条合格的规则改坏的办法
type SplitEdit = fn(&mut privd::model::SplitRule);

#[test]
fn rejects_bad_split_rules() {
    let bad: [(&str, SplitEdit); 12] = [
        ("split_chain_missing", |r| r.chain = "nope".into()),
        ("split_rule_empty", |r| {
            (r.domains, r.suffixes, r.keywords, r.cidrs) = (vec![], vec![], vec![], vec![]);
        }),
        ("split_name_invalid", |r| r.name = " ".into()),
        ("split_name_invalid", |r| r.name = " 前后有空白 ".into()),
        ("split_domain_invalid", |r| r.domains = vec!["Upper.Example.com".into()]),
        ("split_domain_invalid", |r| r.suffixes = vec!["*.example.com".into()]),
        ("split_domain_invalid", |r| r.domains = vec!["192.0.2.1".into()]),
        ("split_keyword_invalid", |r| r.keywords = vec!["has space".into()]),
        ("split_cidr_invalid", |r| r.cidrs = vec!["203.0.113.5/24".into()]),
        ("split_cidr_invalid", |r| r.cidrs = vec!["203.0.113.0".into()]),
        ("split_cidr_reserved", |r| r.cidrs = vec!["198.18.4.0/24".into()]),
        ("id_invalid", |r| r.id = "Rule 1".into()),
    ];
    for (code, f) in bad {
        let mut m = split_model();
        f(&mut m.split_rules[0]);
        rejects(&m, code);
    }
    // 客户端网段、tun 的地址整个落在里面的 IP 段永远不会命中；包含它们的大段（公司的 10.0.0.0/8）可以
    for (c, ok) in [
        ("10.88.1.0/24", false),
        ("172.19.0.0/30", false),
        ("fc00::/18", false),
        ("10.0.0.0/8", true),
        ("0.0.0.0/0", true),
    ] {
        let mut m = split_model();
        m.split_rules[0].cidrs = vec![c.into()];
        let errs: Vec<_> =
            privd::check::check(&m).into_iter().filter(|i| i.level == privd::check::Level::Error).collect();
        assert_eq!(errs.is_empty(), ok, "{c}：{errs:?}");
    }
    // 提示里只有条目的序号，没有内容（条目是用户访问的网站）
    let mut m = split_model();
    m.split_rules[0].domains = vec!["secret-site.example".into(), "Bad.Example".into()];
    let i = privd::check::check(&m).into_iter().find(|i| i.code == "split_domain_invalid").unwrap();
    assert_eq!(i.detail, "domains[1]");
    // 同一个 id 两次
    let mut m = split_model();
    m.split_rules.push(m.split_rules[0].clone());
    rejects(&m, "id_duplicate");
    // 规则太多、条目太多
    let mut m = split_model();
    m.split_rules = (0..=privd::check::SPLIT_MAX_RULES)
        .map(|i| privd::model::SplitRule { id: format!("rule-{i}"), ..m.split_rules[0].clone() })
        .collect();
    rejects(&m, "split_too_many");
    let mut m = split_model();
    m.split_rules[0].suffixes = (0..=privd::check::SPLIT_MAX_ENTRIES).map(|i| format!("s{i}.example")).collect();
    rejects(&m, "split_too_large");
    let mut m = split_model();
    let long = format!("{}.example", "a".repeat(60));
    m.split_rules[0].suffixes = (0..600).map(|i| format!("x{i}.{long}.{long}")).collect();
    rejects(&m, "split_too_large");
}

// ---------------- 第一批协议（L1，D116） ----------------

fn tls(sni: &str) -> privd::model::Tls {
    privd::model::Tls {
        cert_sha256: vec![],
        verify_names: vec![],
        server_name: sni.into(),
        alpn: vec![],
        fingerprint: "chrome".into(),
        insecure: false,
        certificate: None,
        ech: None,
    }
}

fn trojan() -> Protocol {
    Protocol::Trojan { password: "pw".into(), tls: tls("t.example"), transport: privd::model::Transport::Tcp }
}

fn vmess(security: &str, tls_on: bool) -> Protocol {
    Protocol::Vmess {
        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
        security: security.into(),
        tls: tls_on.then(|| tls("v.example")),
        transport: privd::model::Transport::Ws { path: "/v".into(), host: None, early_data: None },
    }
}

fn vless(flow: Option<&str>, tls_on: bool, transport: privd::model::Transport) -> Protocol {
    Protocol::Vless {
        encryption: None,
        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
        flow: flow.map(Into::into),
        tls: tls_on.then(|| tls("l.example")),
        transport,
    }
}

/// 在随机模型上加一条线路 cl1：第 k 跳是一个群组 gl1k，里面只有协议是 protos[k] 的节点
fn l1_model(protos: Vec<Protocol>) -> Model {
    use privd::model::{Chain, Group, Node};
    let mut m = base();
    let mut hops = vec![];
    for (k, p) in protos.into_iter().enumerate() {
        m.nodes.push(Node {
            id: format!("nl1{k}"),
            name: format!("l1 {k}"),
            addresses: vec![format!("203.0.113.{}", 20 + k).parse().unwrap()],
            host: None,
            port: 443,
            protocol: p,
            operator: None,
            exit_ipv6: false,
            renamed: false,
        });
        m.groups.push(Group {
            id: format!("gl1{k}"),
            name: format!("l1 {k}"),
            members: vec![format!("nl1{k}")],
            policy: Policy::Failover,
            selected: None,
            exit_countries: Vec::new(),
        });
        hops.push(format!("gl1{k}"));
    }
    m.chains.push(Chain { id: "cl1".into(), name: "l1".into(), hops, exit: None });
    m.exit_mode.active = "cl1".into();
    m.exit_mode.mode = privd::model::Mode::Global;
    m.system_chain = "cl1".into();
    m
}

/// 线路或节点上的提示（单跳线路都有的 single_hop_sees_both 除外）
fn codes_on(m: &Model, object: &str) -> Vec<(privd::check::Level, &'static str)> {
    privd::check::check(m)
        .into_iter()
        .filter(|i| i.object == object && i.code != "single_hop_sees_both")
        .map(|i| (i.level, i.code))
        .collect()
}

#[test]
fn l1_protocols_are_valid_and_generate() {
    use privd::model::Transport;
    let m = l1_model(vec![
        trojan(),
        vmess("auto", true),
        vless(Some("xtls-rprx-vision"), true, Transport::Tcp),
        vless(None, true, Transport::Grpc { service_name: "svc".into() }),
    ]);
    let issues = privd::check::check(&m);
    assert!(!privd::check::has_errors(&issues), "{issues:?}");
    // 四跳都加密，第一跳带 TLS：没有明文、可识别的提示。最后一跳是 TLS + gRPC、地址是 IP、SNI 是域名，
    // 按经 CDN 算（D27、D117）
    assert_eq!(codes_on(&m, "cl1"), [(privd::check::Level::Notice, "cdn_sees_traffic")]);
    for ipv6 in [false, true] {
        check_properties(&m, ipv6);
    }
}

#[test]
fn rejects_bad_l1_fields() {
    use privd::model::Transport;
    let one = |p: Protocol| l1_model(vec![p]);
    rejects(&one(vmess("aes-256-cfb", true)), "vmess_security_unsupported");
    rejects(
        &one(Protocol::Trojan { password: "".into(), tls: tls("t"), transport: Transport::Tcp }),
        "credential_missing",
    );
    rejects(
        &one(Protocol::Trojan { password: "pw".into(), tls: tls(""), transport: Transport::Tcp }),
        "credential_missing",
    );
    let mut m = one(vless(None, true, Transport::Tcp));
    set_uuid(&mut m, "");
    rejects(&m, "credential_missing");
    // flow：只认 xtls-rprx-vision，只和 TCP、TLS 一起用
    rejects(&one(vless(Some("xtls-rprx-direct"), true, Transport::Tcp)), "vless_flow_unsupported");
    rejects(&one(vless(Some("xtls-rprx-vision"), false, Transport::Tcp)), "vless_flow_unsupported");
    rejects(
        &one(vless(Some("xtls-rprx-vision"), true, Transport::Grpc { service_name: "g".into() })),
        "vless_flow_unsupported",
    );
    // 指纹、SNI、ALPN
    let mut t = tls("t.example");
    t.fingerprint = "netscape".into();
    rejects(
        &one(Protocol::Trojan { password: "pw".into(), tls: t, transport: Transport::Tcp }),
        "tls_fingerprint_unsupported",
    );
    let mut t = tls("t.example");
    t.alpn = vec!["h2 x".into()];
    rejects(&one(Protocol::Trojan { password: "pw".into(), tls: t, transport: Transport::Tcp }), "tls_invalid");
    rejects(
        &one(Protocol::Trojan { password: "pw".into(), tls: tls("a b"), transport: Transport::Tcp }),
        "tls_invalid",
    );
    // 传输：路径以 / 开头，Host 和路径里不能有空白、控制字符
    for bad in [
        Transport::Ws { path: "ws".into(), host: None, early_data: None },
        Transport::Ws { path: "/ws".into(), host: Some("a\r\nX-Evil: 1".into()), early_data: None },
        Transport::Httpupgrade { path: "/a b".into(), host: None },
        Transport::Grpc { service_name: "a/b".into() },
    ] {
        rejects(&one(Protocol::Trojan { password: "pw".into(), tls: tls("t"), transport: bad }), "transport_invalid");
    }
    // REALITY 只和 TCP、gRPC 一起用
    let reality = |transport| Protocol::VlessReality {
        encryption: None,
        mldsa65_verify: None,
        spider_x: None,
        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
        flow: None,
        server_name: "www.example.com".into(),
        public_key: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into(),
        short_id: "01".into(),
        fingerprint: "chrome".into(),
        transport,
    };
    assert!(!privd::check::has_errors(&privd::check::check(&one(reality(Transport::Grpc {
        service_name: "g".into()
    })))));
    rejects(&one(reality(Transport::Ws { path: "/".into(), host: None, early_data: None })), "transport_unsupported");
}

fn set_uuid(m: &mut Model, v: &str) {
    for n in m.nodes.iter_mut().filter(|n| n.id.starts_with("nl1")) {
        if let Protocol::Vless { uuid, .. } | Protocol::Vmess { uuid, .. } = &mut n.protocol {
            *uuid = v.into();
        }
    }
}

/// D64、D116：明文的跳只提示，不拦；S1：第一跳是不带 TLS 的 VMess 时提示可识别
#[test]
fn plaintext_hops_are_notices() {
    use privd::check::Level::{Notice, Warning};
    use privd::model::Transport;
    let plain = || vless(None, false, Transport::Tcp);
    let all = l1_model(vec![plain(), plain()]);
    assert!(!privd::check::has_errors(&privd::check::check(&all)));
    let c = codes_on(&all, "cl1");
    assert_eq!(c, [(Warning, "chain_plaintext_all")], "第一跳的明文 VLESS 只算明文，不另外提示可识别");

    // 第一跳明文、第二跳加密
    let c = codes_on(&l1_model(vec![plain(), trojan()]), "cl1");
    assert_eq!(c, [(Notice, "chain_plaintext_entry")]);
    // 加密的第一跳后面跟着明文的出口
    let c = codes_on(&l1_model(vec![trojan(), plain()]), "cl1");
    assert_eq!(c, [(Notice, "chain_plaintext_hop")]);
    // 不带 TLS 但自己加密的 VMess 在第一跳：可识别（S1），不算明文。导入时写着 none、zero 的也加密（D151）
    for security in ["auto", "none", "zero"] {
        let c = codes_on(&l1_model(vec![vmess(security, false), trojan()]), "cl1");
        assert_eq!(c, [(Warning, "entry_protocol_identifiable")], "{security}");
    }
    // 群组里有一个明文成员，整跳按明文算
    let mut m = l1_model(vec![trojan()]);
    m.nodes.push(privd::model::Node { id: "nl1x".into(), protocol: plain(), ..m.node("nl10").unwrap().clone() });
    m.groups.iter_mut().find(|g| g.id == "gl10").unwrap().members.push("nl1x".into());
    assert_eq!(codes_on(&m, "cl1"), [(Warning, "chain_plaintext_all")]);
}

/// D117：开着 ECH 时配置一定不空、引擎能用；指纹只能是实测能和 ECH 一起用的那几种
#[test]
fn rejects_bad_ech() {
    use privd::model::{Ech, Transport};
    let with = |config: &str, fp: &str, q: Option<&str>| {
        let mut t = tls("hidden.cdn.example");
        t.fingerprint = fp.into();
        t.ech = Some(Ech { config: config.into(), query_name: q.map(Into::into) });
        l1_model(vec![Protocol::Trojan { password: "pw".into(), tls: t, transport: Transport::Tcp }])
    };
    let good = common::ECH_CONFIG;
    assert!(!privd::check::has_errors(&privd::check::check(&with(good, "chrome", Some("q.example")))));
    rejects(&with("", "chrome", None), "ech_config_missing");
    rejects(&with("AAA=", "chrome", None), "ech_config_invalid");
    rejects(&with("not base64!", "chrome", None), "ech_config_invalid");
    rejects(&with(&"A".repeat(20000), "chrome", None), "ech_config_invalid");
    for fp in ["safari", "ios", "edge", "random", "randomized"] {
        rejects(&with(good, fp, None), "ech_fingerprint_unsupported");
    }
    rejects(&with(good, "chrome", Some("1.2.3.4")), "tls_invalid");
}

/// D27、D117：经 CDN 的节点做单跳或最后一跳时提示 CDN 能看到访问的目的地；后面还有一跳时不提示
#[test]
fn cdn_last_hop_is_a_notice() {
    use privd::check::Level::Notice;
    use privd::model::{Ech, Transport};
    let ws = || Transport::Ws { path: "/w".into(), host: None, early_data: None };
    // 地址是 IP、SNI 是域名、WebSocket：经 CDN
    let cdn = || Protocol::Trojan { password: "pw".into(), tls: tls("hidden.cdn.example"), transport: ws() };
    let mut ech_tls = tls("hidden.cdn.example");
    ech_tls.ech = Some(Ech { config: common::ECH_CONFIG.into(), query_name: None });
    let ech_tcp = || Protocol::Trojan { password: "pw".into(), tls: ech_tls.clone(), transport: Transport::Tcp };
    for p in [cdn(), ech_tcp()] {
        assert_eq!(codes_on(&l1_model(vec![p.clone()]), "cl1"), [(Notice, "cdn_sees_traffic")]);
        assert_eq!(codes_on(&l1_model(vec![trojan(), p.clone()]), "cl1"), [(Notice, "cdn_sees_traffic")]);
        assert_eq!(codes_on(&l1_model(vec![p, trojan()]), "cl1"), []);
    }
    // TCP 上的普通 TLS、地址就是 SNI 的域名：不算
    assert_eq!(codes_on(&l1_model(vec![trojan()]), "cl1"), []);
    let mut m = l1_model(vec![cdn()]);
    m.nodes.iter_mut().find(|n| n.id == "nl10").unwrap().host = Some("hidden.cdn.example".into());
    assert_eq!(codes_on(&m, "cl1"), []);
    // 地址是"优选"的另一个域名：算
    m.nodes.iter_mut().find(|n| n.id == "nl10").unwrap().host = Some("fast.ip.example".into());
    assert_eq!(codes_on(&m, "cl1"), [(Notice, "cdn_sees_traffic")]);
}

#[test]
fn random_models_cover_ech() {
    let mut n = 0;
    for seed in 0..200 {
        let m = common::model(seed);
        let cfg = gen(&m, false);
        n += by_tag(&cfg).values().filter(|o| o["tls"].get("ech").is_some()).count();
    }
    assert!(n > 20, "{n}");
}

/// 随机模型里交给 Xray 的成员（D124）足够多：第一跳、后续跳，经 UDP 的（mKCP）都有
#[test]
fn random_models_cover_xray() {
    let (mut first, mut later, mut udp) = (0, 0, 0);
    for seed in 0..300 {
        let m = common::model(seed);
        let (cfg, x) = gen_x(&m, false);
        for (tag, o) in by_tag(&cfg) {
            if xray_member(&o) {
                if tag.split('.').nth(1) == Some("h1") {
                    first += 1;
                } else {
                    later += 1;
                }
                if xray_l4(xray_outbound(x.as_ref().unwrap(), &o)) == L4::Udp {
                    udp += 1;
                }
            }
        }
    }
    assert!(first > 20 && later > 10 && udp > 5, "{first} {later} {udp}");
}

/// 交给 Xray 的节点只改了 Xray 用的一项（XHTTP 的路径），引擎的配置也跟着变（入站的口令里带着出站的摘要，D124）：
/// 只比较 engine.json 的地方（只保存、只换选择器）不会把它当成没变
#[test]
fn xray_only_change_changes_engine_config() {
    let mut checked = 0;
    for seed in 0..300 {
        let m = common::model(seed);
        let (cfg, x) = gen_x(&m, false);
        let Some(x) = x else { continue };
        let mut m2 = m.clone();
        let n =
            m2.nodes.iter_mut().find(|n| matches!(n.protocol.transport(), Some(privd::model::Transport::Xhttp { .. })));
        let Some(n) = n else { continue };
        let (Protocol::Vless { transport, .. } | Protocol::VlessReality { transport, .. }) = &mut n.protocol else {
            continue;
        };
        let privd::model::Transport::Xhttp { path, .. } = transport else { continue };
        path.push_str("-changed");
        let (cfg2, x2) = gen_x(&m2, false);
        if x2.as_ref() == Some(&x) {
            continue; // 这个节点不在任何线路上
        }
        assert_ne!(cfg, cfg2, "seed {seed}");
        checked += 1;
    }
    assert!(checked > 10, "{checked}");
}

#[test]
fn insecure_tls_is_a_warning() {
    let mut t = tls("t.example");
    t.insecure = true;
    let m = l1_model(vec![Protocol::Trojan { password: "pw".into(), tls: t, transport: privd::model::Transport::Tcp }]);
    assert_eq!(codes_on(&m, "nl10"), [(privd::check::Level::Warning, "tls_insecure")]);
    assert!(!privd::check::has_errors(&privd::check::check(&m)));
}

// ---------------- 第二批协议（L4，D120） ----------------

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn tuic() -> Protocol {
    Protocol::Tuic {
        uuid: UUID.into(),
        password: "pw".into(),
        server_name: "q.example".into(),
        alpn: vec![],
        congestion_control: "bbr".into(),
        udp_relay_mode: "native".into(),
        certificate: None,
        insecure: false,
    }
}

fn anytls() -> Protocol {
    Protocol::Anytls { password: "pw".into(), tls: tls("a.example") }
}

fn hysteria(obfs: Option<&str>) -> Protocol {
    Protocol::Hysteria {
        auth: "token".into(),
        server_name: "h.example".into(),
        alpn: vec![],
        obfs: obfs.map(Into::into),
        up_mbps: 10,
        down_mbps: 50,
        hop_ports: Some("20000:20100".into()),
        certificate: None,
        insecure: false,
    }
}

fn snell(version: u8, obfs: Option<&str>, mode: Option<&str>) -> Protocol {
    Protocol::Snell {
        version,
        psk: "snell-psk-0123".into(),
        obfs: obfs.map(Into::into),
        obfs_host: None,
        mode: mode.map(Into::into),
    }
}

fn ss_extra(plugin: Option<privd::model::SsPlugin>, stls: bool, uot: Option<u8>) -> Protocol {
    Protocol::Shadowsocks {
        method: "aes-256-gcm".into(),
        password: "pw".into(),
        plugin,
        shadow_tls: stls.then(|| privd::model::ShadowTls {
            password: "stls".into(),
            server_name: "www.example.com".into(),
            fingerprint: "chrome".into(),
            certificate: None,
        }),
        udp_over_tcp: uot,
    }
}

fn obfs(mode: &str, host: Option<&str>) -> Option<privd::model::SsPlugin> {
    Some(privd::model::SsPlugin::Obfs { mode: mode.into(), host: host.map(Into::into) })
}

fn v2ray(host: Option<&str>, path: &str) -> Option<privd::model::SsPlugin> {
    Some(privd::model::SsPlugin::V2ray {
        tls: true,
        host: host.map(Into::into),
        path: path.into(),
        mux: false,
        certificate: None,
    })
}

#[test]
fn l4_protocols_are_valid_and_generate() {
    for protos in [
        vec![tuic(), anytls(), hysteria(Some("xplus")), snell(4, Some("http"), None)],
        vec![snell(6, None, Some("unshaped")), ss_extra(obfs("tls", Some("bing.com")), false, None)],
        vec![ss_extra(None, true, Some(2)), ss_extra(v2ray(Some("cdn.example"), "/ws"), false, None)],
        // ShadowTLS 在后面的跳：<标签>.stls 经前一跳
        vec![trojan(), ss_extra(None, true, Some(1)), ss_extra(None, true, None)],
    ] {
        let m = l1_model(protos);
        let issues = privd::check::check(&m);
        assert!(!privd::check::has_errors(&issues), "{issues:?}");
        for ipv6 in [false, true] {
            check_properties(&m, ipv6);
        }
    }
}

/// D120：ShadowTLS 的 Shadowsocks 出站经自己的 <标签>.stls 出去；前一跳写在 .stls 上
#[test]
fn shadow_tls_hop_dials_through_its_own_outbound() {
    let m = l1_model(vec![trojan(), ss_extra(None, true, Some(2))]);
    let cfg = gen(&m, false);
    let tags = by_tag(&cfg);
    let ss: Vec<&Value> = tags.values().filter(|o| o["type"] == "shadowsocks").collect();
    assert_eq!(ss.len(), 1);
    let ss_tag = ss[0]["tag"].as_str().unwrap();
    let stls = &tags[&singbox::shadow_tls_tag(ss_tag)];
    assert_eq!(ss[0]["detour"], singbox::shadow_tls_tag(ss_tag));
    assert_eq!(ss[0]["udp_over_tcp"], serde_json::json!({ "enabled": true, "version": 2 }));
    assert_eq!(stls["detour"], "cl1.h1");
    assert_eq!(stls["server"], "203.0.113.21");
    assert_eq!(stls["server_port"], 443);
    assert_eq!(stls["tls"]["server_name"], "www.example.com");
    assert_eq!(stls["tls"]["utls"]["fingerprint"], "chrome");
}

#[test]
fn rejects_xray_from_mitm() {
    // Xray 的 fromMitm 让服务器名变成空的（GO-2026-6651）：服务器名、核对证书的名字、ALPN 里写它的节点都跳过，不分大小写
    use privd::model::Transport;
    let one = |p: Protocol| l1_model(vec![p]);
    let xhttp = || Transport::Xhttp { path: "/x".into(), host: None, mode: "auto".into(), extra: Default::default() };
    let pinned = |f: fn(&mut privd::model::Tls)| {
        let mut t = tls("t.example");
        t.cert_sha256 = vec!["ab".repeat(32)];
        f(&mut t);
        one(Protocol::Trojan { password: "pw".into(), tls: t, transport: xhttp() })
    };
    assert!(
        privd::check::check(&pinned(|_| {})).iter().all(|i| i.level != privd::check::Level::Error),
        "{:?}",
        privd::check::check(&pinned(|_| {}))
    );
    rejects(&pinned(|t| t.server_name = "fromMitm".into()), "tls_invalid");
    let issues = privd::check::check(&pinned(|t| t.server_name = "fromMitm".into()));
    assert!(issues.iter().any(|i| i.code == "tls_invalid" && i.detail == "from_mitm"), "{issues:?}");
    rejects(&pinned(|t| t.server_name = "FROMMITM".into()), "tls_invalid");
    rejects(&pinned(|t| t.verify_names = vec!["a.example".into(), "frommitm".into()]), "tls_invalid");
    rejects(&pinned(|t| t.alpn = vec!["fromMitm".into()]), "tls_invalid");
    let mut t = tls("fromMitm");
    t.alpn = vec![];
    rejects(&one(Protocol::Trojan { password: "pw".into(), tls: t, transport: Transport::Tcp }), "tls_invalid");
}

#[test]
fn rejects_bad_l4_fields() {
    let one = |p: Protocol| l1_model(vec![p]);
    let set = |f: fn(&mut Protocol)| {
        let mut p = tuic();
        f(&mut p);
        one(p)
    };
    rejects(
        &set(|p| {
            if let Protocol::Tuic { uuid, .. } = p {
                *uuid = "".into()
            }
        }),
        "credential_missing",
    );
    rejects(
        &set(|p| {
            if let Protocol::Tuic { congestion_control, .. } = p {
                *congestion_control = "reno".into()
            }
        }),
        "tuic_option_invalid",
    );
    rejects(
        &set(|p| {
            if let Protocol::Tuic { udp_relay_mode, .. } = p {
                *udp_relay_mode = "x".into()
            }
        }),
        "tuic_option_invalid",
    );
    rejects(
        &set(|p| {
            if let Protocol::Tuic { alpn, .. } = p {
                *alpn = vec!["h3 x".into()]
            }
        }),
        "tls_invalid",
    );
    rejects(&one(Protocol::Anytls { password: "".into(), tls: tls("a.example") }), "credential_missing");
    rejects(&one(Protocol::Anytls { password: "pw".into(), tls: tls("") }), "credential_missing");
    let mut t = tls("a.example");
    t.fingerprint = "netscape".into();
    rejects(&one(Protocol::Anytls { password: "pw".into(), tls: t }), "tls_fingerprint_unsupported");
    let hy = |f: fn(&mut Protocol)| {
        let mut p = hysteria(Some("o"));
        f(&mut p);
        one(p)
    };
    rejects(
        &hy(|p| {
            if let Protocol::Hysteria { up_mbps, .. } = p {
                *up_mbps = 0
            }
        }),
        "hy_option_invalid",
    );
    rejects(
        &hy(|p| {
            if let Protocol::Hysteria { down_mbps, .. } = p {
                *down_mbps = 100_001
            }
        }),
        "hy_option_invalid",
    );
    rejects(
        &hy(|p| {
            if let Protocol::Hysteria { server_name, .. } = p {
                *server_name = "".into()
            }
        }),
        "credential_missing",
    );
    rejects(
        &hy(|p| {
            if let Protocol::Hysteria { hop_ports, .. } = p {
                *hop_ports = Some("30000:20000".into())
            }
        }),
        "hop_ports_invalid",
    );
    // Snell：版本 4 或 6，PSK 不超过 255 字节，v4 只有混淆、v6 只有模式
    rejects(&one(snell(3, None, None)), "snell_version_unsupported");
    rejects(&one(snell(4, Some("websocket"), None)), "snell_option_invalid");
    rejects(&one(snell(4, None, Some("default"))), "snell_option_invalid");
    rejects(&one(snell(6, Some("http"), None)), "snell_option_invalid");
    rejects(&one(snell(6, None, Some("raw"))), "snell_option_invalid");
    let mut p = snell(6, None, None);
    if let Protocol::Snell { psk, .. } = &mut p {
        *psk = "k".repeat(256);
    }
    rejects(&one(p), "snell_option_invalid");
    rejects(&one(snell(4, None, None).clone_with_psk("")), "credential_missing");
    // Shadowsocks 的插件、ShadowTLS、UDP over TCP：主机、路径、SNI 里不能有 `;`、空白
    rejects(&one(ss_extra(obfs("websocket", None), false, None)), "ss_plugin_invalid");
    rejects(&one(ss_extra(obfs("http", Some("a;b")), false, None)), "ss_plugin_invalid");
    rejects(&one(ss_extra(v2ray(None, "ws"), false, None)), "ss_plugin_invalid");
    rejects(&one(ss_extra(v2ray(Some("a b"), "/"), false, None)), "ss_plugin_invalid");
    rejects(&one(ss_extra(v2ray(None, "/a;mode=quic"), false, None)), "ss_plugin_invalid");
    rejects(&one(ss_extra(obfs("http", None), true, None)), "ss_plugin_invalid");
    rejects(&one(ss_extra(None, false, Some(3))), "ss_plugin_invalid");
    let mut p = ss_extra(None, true, None);
    if let Protocol::Shadowsocks { shadow_tls: Some(st), .. } = &mut p {
        st.server_name = "a;b".into();
    }
    rejects(&one(p), "ss_plugin_invalid");
    let mut p = ss_extra(None, true, None);
    if let Protocol::Shadowsocks { shadow_tls: Some(st), .. } = &mut p {
        st.password = "".into();
    }
    rejects(&one(p), "credential_missing");
    let mut p = ss_extra(None, true, None);
    if let Protocol::Shadowsocks { shadow_tls: Some(st), .. } = &mut p {
        st.fingerprint = "netscape".into();
    }
    rejects(&one(p), "tls_fingerprint_unsupported");
}

trait WithPsk {
    fn clone_with_psk(&self, v: &str) -> Protocol;
}

impl WithPsk for Protocol {
    fn clone_with_psk(&self, v: &str) -> Protocol {
        let mut p = self.clone();
        if let Protocol::Snell { psk, .. } = &mut p {
            *psk = v.into();
        }
        p
    }
}

/// D120（S1、D64）：第一跳上可识别的协议提示；没混淆的 Hysteria 提示；unsafe-raw 的 Snell 按明文算
#[test]
fn l4_entry_and_plaintext_hints() {
    use privd::check::Level::{Notice, Warning};
    let entry = |p: Protocol| codes_on(&l1_model(vec![p, trojan()]), "cl1");
    let ident = [(Warning, "entry_protocol_identifiable")];
    assert_eq!(entry(tuic()), ident);
    assert_eq!(entry(snell(4, None, None)), ident);
    assert_eq!(entry(snell(4, Some("none"), None)), ident);
    assert_eq!(entry(ss_extra(obfs("http", None), false, None)), ident);
    assert_eq!(entry(ss_extra(v2ray(None, "/"), false, None)), ident);
    for quiet in [
        anytls(),
        hysteria(Some("xplus")),
        snell(4, Some("tls"), None),
        snell(6, None, None),
        ss_extra(None, true, Some(2)),
    ] {
        assert_eq!(entry(quiet.clone()), [], "{quiet:?}");
    }
    // 没混淆的 Hysteria：节点上的提示
    let m = l1_model(vec![hysteria(None)]);
    assert_eq!(codes_on(&m, "nl10"), [(Warning, "hy_no_obfs")]);
    // Snell v6 的 unsafe-raw：这一跳按明文算
    let raw = || snell(6, None, Some("unsafe-raw"));
    assert!(!raw().encrypted() && snell(6, None, Some("default")).encrypted());
    assert_eq!(codes_on(&l1_model(vec![trojan(), raw()]), "cl1"), [(Notice, "chain_plaintext_hop")]);
}

/// D120（§8.5）：Shadowsocks + ShadowTLS 不开 UDP over TCP 时线路不承载 UDP：客户端的 UDP 被拒，
/// 白名单里这个入口只有 TCP；开着时承载
#[test]
fn shadow_tls_without_uot_carries_no_udp() {
    let without = l1_model(vec![ss_extra(None, true, None)]);
    let with = l1_model(vec![ss_extra(None, true, Some(2))]);
    assert!(!ss_extra(None, true, None).carries_udp());
    assert!(ss_extra(None, true, Some(1)).carries_udp());
    assert!(ss_extra(obfs("http", None), false, None).carries_udp());
    assert!(!guard::chain_carries_udp(&without, "cl1"));
    assert!(guard::chain_carries_udp(&with, "cl1"));
    assert_eq!(codes_on(&without, "cl1"), [(privd::check::Level::Notice, "chain_tcp_only")]);
    assert_eq!(codes_on(&with, "cl1"), []);
    let fam = singbox::Family::V4;
    assert!(!guard::desired(&without, fam, Default::default()).noudp_ifaces.is_empty());
    assert!(guard::desired(&with, fam, Default::default()).noudp_ifaces.is_empty());
    for m in [&without, &with] {
        let node: IpAddr = "203.0.113.20".parse().unwrap();
        let mine: Vec<_> =
            guard::desired(m, fam, Default::default()).sb_entry.into_iter().filter(|e| e.addr == node).collect();
        assert_eq!(mine, [Entry { addr: node, l4: L4::Tcp, ports: (443, 443) }]);
    }
}

// ---------------- 第三批协议（D121） ----------------

fn ovpn(network: &str) -> Protocol {
    Protocol::Openvpn {
        network: network.into(),
        remotes: vec![],
        ca: Some(common::OVPN_CA.into()),
        peer_fingerprint: vec![],
        cert: Some(common::OVPN_CERT.into()),
        key: Some(common::OVPN_KEY.into()),
        username: None,
        password: None,
        verify_name: Some("server".into()),
        verify_name_type: Some("name".into()),
        tls_wrap: Some(privd::model::OvpnWrap {
            mode: "tls-crypt".into(),
            key: common::OVPN_TLS_KEY.into(),
            direction: None,
        }),
        data_ciphers: vec!["AES-256-GCM".into()],
        data_ciphers_fallback: None,
        auth: None,
        mtu: None,
        mss_fix: None,
        compress: Some("lzo-no".into()),
    }
}

fn oc(pin: Option<&str>) -> Protocol {
    Protocol::Openconnect {
        username: "alice".into(),
        password: "pw".into(),
        group: Some("staff".into()),
        pin: pin.map(Into::into),
    }
}

fn socks5() -> Protocol {
    Protocol::Socks { username: Some("u".into()), password: Some("p".into()) }
}

fn http_proxy(tls_on: bool) -> Protocol {
    Protocol::Http { username: None, password: None, tls: tls_on.then(|| tls("proxy.example")) }
}

fn ssh(pinned: bool) -> Protocol {
    Protocol::Ssh {
        user: "tunnel".into(),
        password: None,
        private_key: Some(common::SSH_KEY.into()),
        private_key_passphrase: None,
        host_key: if pinned { vec![common::SSH_HOST_KEY.into()] } else { vec![] },
    }
}

#[test]
fn l9_protocols_are_valid_and_generate() {
    for protos in [
        vec![ovpn("udp"), socks5()],
        vec![oc(Some(&format!("sha256:{}", "ab".repeat(32)))), http_proxy(true)],
        vec![ovpn("tcp"), ssh(true)],
        // VPN 做内层：端点经前一跳
        vec![trojan(), ovpn("udp")],
        vec![trojan(), oc(None)],
    ] {
        let m = l1_model(protos);
        let issues = privd::check::check(&m);
        assert!(!privd::check::has_errors(&issues), "{issues:?}");
        for ipv6 in [false, true] {
            check_properties(&m, ipv6);
        }
    }
}

#[test]
fn l9_engine_config() {
    let pin = format!("pin-sha256:{}", "A".repeat(43) + "=");
    let m = l1_model(vec![ovpn("tcp"), socks5(), ssh(true)]);
    // 用到 VPN 节点的线路：切换到它时重启引擎、健康检查等它连上（D122）
    for c in &m.chains {
        let vpn = c.hops.iter().filter_map(|g| m.group(g)).flat_map(|g| &g.members).any(|n| {
            matches!(m.node(n).map(|n| &n.protocol), Some(Protocol::Openvpn { .. } | Protocol::Openconnect { .. }))
        });
        assert_eq!(singbox::chain_uses_vpn(&m, &c.id), vpn, "{}", c.id);
    }
    assert!(singbox::chain_uses_vpn(&m, "cl1"));
    assert!(!singbox::chain_uses_vpn(&m, "no-such-line"));
    let cfg = gen(&m, false);
    let tags = by_tag(&cfg);
    let o = &tags["cl1.h1.nl10"];
    assert_eq!(cfg["endpoints"].as_array().unwrap().iter().filter(|e| e["tag"] == "cl1.h1.nl10").count(), 1);
    assert_eq!((o["type"].as_str(), o["network"].as_str()), (Some("openvpn-client"), Some("tcp")));
    assert_eq!((o["route_no_pull"].as_bool(), o["allow_compression"].as_str()), (Some(true), Some("no")));
    assert!(o.get("handshake_window").is_none(), "{o}");
    assert_eq!(o["compression_lzo"], "no");
    assert_eq!(o["tls"]["remote_certificate_tls"], "server");
    assert_eq!(o["tls"]["control_wrap"]["type"], "tls_crypt");
    assert_eq!(
        (o["tls"]["server_name"].as_str(), o["tls"]["server_name_type"].as_str()),
        (Some("server"), Some("name"))
    );
    // 不写任何文件路径（引擎不读设备上的文件）
    let text = o.to_string();
    assert!(!text.contains("_path"), "{text}");
    let s = &tags["cl1.h2.nl11"];
    assert_eq!(
        (s["type"].as_str(), s["version"].as_str(), s["detour"].as_str()),
        (Some("socks"), Some("5"), Some("cl1.h1"))
    );
    let k = &tags["cl1.h3.nl12"];
    assert_eq!(k["type"], "ssh");
    assert_eq!(strs(&k["host_key"]), [common::SSH_HOST_KEY]);

    // 多个地址、多个入口的 OpenVPN（D121）：一个端点（一个会话），入口在前、地址在后排成 servers
    let mut multi = ovpn("udp");
    if let Protocol::Openvpn { remotes, .. } = &mut multi {
        *remotes = vec![privd::model::OvpnRemote { port: 1443, network: "tcp".into() }];
    }
    let mut m = l1_model(vec![multi]);
    m.nodes.last_mut().unwrap().addresses.push("203.0.113.40".parse().unwrap());
    let cfg = gen(&m, false);
    let eps: Vec<&Value> =
        cfg["endpoints"].as_array().unwrap().iter().filter(|e| e["type"] == "openvpn-client").collect();
    assert_eq!(eps.len(), 1);
    let servers: Vec<(String, u64, String)> = eps[0]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["server"].as_str().unwrap().into(),
                s["server_port"].as_u64().unwrap(),
                s["network"].as_str().unwrap().into(),
            )
        })
        .collect();
    let want = |a: &str, p: u64, n: &str| (a.to_string(), p, n.to_string());
    assert_eq!(
        servers,
        [
            want("203.0.113.20", 443, "udp"),
            want("203.0.113.40", 443, "udp"),
            want("203.0.113.20", 1443, "tcp"),
            want("203.0.113.40", 1443, "tcp")
        ]
    );
    assert!(eps[0].get("server").is_none());
    // 好几个入口时每个入口的握手最多等 15 秒（D123）；只有一个入口时用引擎的默认值
    assert_eq!(eps[0]["handshake_window"], singbox::OVPN_MULTI_HANDSHAKE_WINDOW);
    assert_eq!(strs(&by_tag(&cfg)["cl1.h1"]["outbounds"]), ["cl1.h1.nl10"]);
    let e = guard::desired(&m, singbox::Family::V4, Default::default()).sb_entry;
    assert_eq!(e.iter().filter(|x| x.addr.to_string().starts_with("203.0.113.")).count(), 4);

    // OpenConnect 有多个地址时只连第一个（一个会话，引擎只有一个 server）
    let mut m = l1_model(vec![oc(Some(&pin))]);
    m.nodes.last_mut().unwrap().host = Some("vpn.example".into());
    m.nodes.last_mut().unwrap().addresses.push("203.0.113.41".parse().unwrap());
    let cfg = gen(&m, false);
    assert_eq!(strs(&by_tag(&cfg)["cl1.h1"]["outbounds"]), ["cl1.h1.nl10"]);
    let o = &by_tag(&cfg)["cl1.h1.nl10"];
    assert_eq!(o["type"], "openconnect");
    assert_eq!(o["server"], "https://203.0.113.20:443");
    assert_eq!(o["tls"]["server_name"], "vpn.example");
    assert_eq!(strs(&o["tls"]["peer_fingerprint"]), std::slice::from_ref(&pin));
    assert_eq!((o["flavor"].as_str(), o["external_auth_disabled"].as_bool()), (Some("anyconnect"), Some(true)));
    for k in ["cookie", "token", "csd", "hip", "tncc"] {
        assert!(o.get(k).is_none(), "{k}");
    }
    // guard：OpenConnect 第一跳放行 TCP 和 UDP
    let e = guard::desired(&m, singbox::Family::V4, Default::default()).sb_entry;
    let oc_addr: IpAddr = "203.0.113.20".parse().unwrap();
    let l4: BTreeSet<_> = e.iter().filter(|x| x.addr == oc_addr).map(|x| (x.l4, x.ports)).collect();
    assert_eq!(l4, BTreeSet::from([(L4::Tcp, (443, 443)), (L4::Udp, (443, 443))]));
}

#[test]
fn l9_chain_rules_and_hints() {
    use privd::check::Level::*;
    // 只做内层的不能做第一跳
    rejects(&l1_model(vec![socks5()]), "inner_only_first_hop");
    rejects(&l1_model(vec![ssh(true), trojan()]), "inner_only_first_hop");
    // 经 UDP 连服务器的跳接在不承载 UDP 的跳后面
    rejects(&l1_model(vec![trojan(), http_proxy(false), hysteria(None)]), "udp_hop_after_tcp_only");
    rejects(&l1_model(vec![trojan(), ssh(true), ovpn("udp")]), "udp_hop_after_tcp_only");
    rejects(&l1_model(vec![ss_extra(None, true, None), tuic()]), "udp_hop_after_tcp_only");
    // TCP 的 OpenVPN、有 TCP 入口的 UDP OpenVPN、带 UDP over TCP 的 ShadowTLS 后面的、隔着一跳承载 UDP 的可以
    // （UDP 只由前一跳转发，D121）
    let mut udp_with_tcp = ovpn("udp");
    if let Protocol::Openvpn { remotes, .. } = &mut udp_with_tcp {
        *remotes = vec![privd::model::OvpnRemote { port: 443, network: "tcp".into() }];
    }
    for protos in [
        vec![trojan(), http_proxy(false), ovpn("tcp")],
        vec![trojan(), http_proxy(false), udp_with_tcp],
        vec![ss_extra(None, true, Some(2)), tuic()],
        vec![ss_extra(None, true, None), trojan(), tuic()],
    ] {
        let issues = privd::check::check(&l1_model(protos));
        assert!(!privd::check::has_errors(&issues), "{issues:?}");
    }
    // 只有部分成员这样：警告（前一跳选中只转发 TCP 的成员时，这个节点连不上）
    let mut m = l1_model(vec![trojan(), http_proxy(false), hysteria(None)]);
    let k = m.groups.len() - 2;
    m.groups[k].members.push("nl10".into());
    assert_eq!(
        codes_on(&m, "cl1").iter().filter(|c| c.1.starts_with("udp_hop")).collect::<Vec<_>>(),
        [&(Warning, "udp_hop_after_tcp_member")]
    );
    let mut m = l1_model(vec![trojan(), http_proxy(false), hysteria(None)]);
    m.groups.last_mut().unwrap().members.push("nl10".into());
    assert_eq!(
        codes_on(&m, "cl1").iter().filter(|c| c.1.starts_with("udp_hop")).collect::<Vec<_>>(),
        [&(Warning, "udp_hop_after_tcp_member")]
    );
    // 同一个 VPN 节点用在两条线路上：两个会话，警告
    let mut m = l1_model(vec![ovpn("udp")]);
    m.chains.push(privd::model::Chain { id: "cl2".into(), name: "l2".into(), hops: vec!["gl10".into()], exit: None });
    for c in ["cl1", "cl2"] {
        assert!(codes_on(&m, c).contains(&(Warning, "vpn_multiple_sessions")), "{:?}", codes_on(&m, c));
    }
    assert!(!codes_on(&l1_model(vec![ovpn("udp")]), "cl1").iter().any(|c| c.1 == "vpn_multiple_sessions"));
    // HTTP、SSH 不承载 UDP；没固定主机密钥是警告；明文的 SOCKS5、HTTP 是提示（D64）
    let m = l1_model(vec![trojan(), ssh(false)]);
    assert!(codes_on(&m, "cl1").contains(&(Notice, "chain_tcp_only")), "{:?}", codes_on(&m, "cl1"));
    assert!(codes_on(&m, "nl11").contains(&(Warning, "ssh_host_key_unpinned")));
    // 第一跳的 VPN 协议容易被识别
    let m = l1_model(vec![ovpn("udp")]);
    assert!(codes_on(&m, "cl1").contains(&(Warning, "entry_protocol_identifiable")), "{:?}", codes_on(&m, "cl1"));
}

#[test]
fn rejects_bad_l9_fields() {
    let with = |p: Protocol| l1_model(vec![trojan(), p]);
    let mut p = ovpn("udp");
    if let Protocol::Openvpn { data_ciphers, .. } = &mut p {
        *data_ciphers = vec!["BF-CBC".into()];
    }
    rejects(&with(p), "ovpn_cipher_unsupported");
    for f in [
        |p: &mut Protocol| {
            if let Protocol::Openvpn { network, .. } = p {
                *network = "sctp".into()
            }
        },
        |p: &mut Protocol| {
            if let Protocol::Openvpn { compress, .. } = p {
                *compress = Some("lz4".into())
            }
        },
        |p: &mut Protocol| {
            if let Protocol::Openvpn { key, .. } = p {
                *key = None
            }
        },
        |p: &mut Protocol| {
            if let Protocol::Openvpn { mtu, .. } = p {
                *mtu = Some(100)
            }
        },
        |p: &mut Protocol| {
            if let Protocol::Openvpn { tls_wrap: Some(w), .. } = p {
                w.direction = Some("client".into())
            }
        },
    ] {
        let mut p = ovpn("udp");
        f(&mut p);
        rejects(&with(p), "ovpn_option_invalid");
    }
    let mut p = ovpn("udp");
    if let Protocol::Openvpn { ca, cert, key, .. } = &mut p {
        (*ca, *cert, *key) = (None, None, None);
    }
    rejects(&with(p), "credential_missing");
    for bad in ["sha256:abcd", "pin-sha256:short", "sha1:0123456789abcdef0123456789abcdef01234567"] {
        rejects(&with(oc(Some(bad))), "oc_option_invalid");
    }
    rejects(
        &with(Protocol::Openconnect { username: "".into(), password: "p".into(), group: None, pin: None }),
        "credential_missing",
    );
    rejects(
        &with(Protocol::Socks { username: Some("u".repeat(256)), password: Some("p".into()) }),
        "proxy_option_invalid",
    );
    rejects(&with(Protocol::Socks { username: None, password: Some("p".into()) }), "credential_missing");
    let mut p = ssh(true);
    if let Protocol::Ssh { host_key, .. } = &mut p {
        *host_key = vec!["ssh-dss AAAA".into()];
    }
    rejects(&with(p), "ssh_option_invalid");
    rejects(
        &with(Protocol::Ssh {
            user: "u".into(),
            password: None,
            private_key: None,
            private_key_passphrase: None,
            host_key: vec![],
        }),
        "credential_missing",
    );
}
