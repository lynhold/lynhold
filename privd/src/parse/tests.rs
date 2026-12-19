use super::*;
use crate::model::{OvpnRemote, Protocol, Transport};
use proptest::prelude::*;

fn only(p: &Parsed) -> &ParsedNode {
    assert_eq!(p.nodes.len(), 1, "{p:#?}");
    &p.nodes[0]
}

fn reasons(p: &Parsed) -> Vec<(&str, &str)> {
    p.skipped.iter().map(|s| (s.name.as_str(), s.reason.as_str())).collect()
}

const REALITY: &str = "vless://c278aae8-8cbe-4688-a79e-3e7786a7fe9e@198.51.100.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.site.test&fp=firefox&pbk=Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE&sid=86569f7fe55c8725&type=tcp#%E6%97%A5%E6%9C%AC%2001";

#[test]
fn vless_reality_link() {
    let p = parse(REALITY).unwrap();
    assert_eq!(p.format, "share_links");
    let n = only(&p);
    assert_eq!((n.name.as_str(), n.host.as_str(), n.port), ("日本 01", "198.51.100.10", 443));
    let Protocol::VlessReality { uuid, flow, server_name, public_key, short_id, fingerprint, transport, .. } =
        &n.protocol
    else {
        panic!()
    };
    assert_eq!(uuid, "c278aae8-8cbe-4688-a79e-3e7786a7fe9e");
    assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(
        (server_name.as_str(), short_id.as_str(), fingerprint.as_str()),
        ("www.site.test", "86569f7fe55c8725", "firefox")
    );
    assert!(transport.is_tcp());
    assert_eq!(public_key, "Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE");
}

#[test]
fn ss_links_all_variants() {
    // SIP002，userinfo 是 base64url
    let a = format!("ss://{}@example.com:8388#A", b64::encode(b"aes-256-gcm:secret").trim_end_matches('='));
    // SIP002，2022 方法用百分号编码的明文
    let b = "ss://2022-blake3-aes-128-gcm:FDKK41s5QDHiFBfdDFmyCA%3D%3D@198.51.100.10:8388#B";
    // 老格式：整个 authority 是 base64
    let c = format!("ss://{}#C", b64::encode(b"chacha20-ietf-poly1305:pw@1.2.3.4:443"));
    let p = parse(&[a.as_str(), b, c.as_str()].join("\n")).unwrap();
    assert_eq!(p.nodes.len(), 3, "{p:#?}");
    let creds: Vec<(String, String, String, u16)> = p
        .nodes
        .iter()
        .map(|n| match &n.protocol {
            Protocol::Shadowsocks { method, password, .. } => {
                (method.clone(), password.clone(), n.host.clone(), n.port)
            }
            _ => panic!(),
        })
        .collect();
    assert_eq!(creds[0], ("aes-256-gcm".into(), "secret".into(), "example.com".into(), 8388));
    assert_eq!(
        creds[1],
        ("2022-blake3-aes-128-gcm".into(), "FDKK41s5QDHiFBfdDFmyCA==".into(), "198.51.100.10".into(), 8388)
    );
    assert_eq!(creds[2], ("chacha20-ietf-poly1305".into(), "pw".into(), "1.2.3.4".into(), 443));
}

#[test]
fn hysteria2_link_with_obfs_hopping_insecure() {
    let p = parse("hy2://hy2-sim-password@198.51.100.10:8443/?sni=hy2.test&obfs=salamander&obfs-password=o%26p&insecure=1&mport=20000-20100#HY").unwrap();
    let n = only(&p);
    let Protocol::Hysteria2 { password, server_name, obfs_password, hop_ports, insecure, .. } = &n.protocol else {
        panic!()
    };
    assert_eq!(password, "hy2-sim-password");
    assert_eq!(server_name, "hy2.test");
    assert_eq!(obfs_password.as_deref(), Some("o&p"));
    assert_eq!(hop_ports.as_deref(), Some("20000:20100"));
    assert!(insecure);
    // 端口写成 "443,20000-30000"
    let p = parse("hysteria2://pw@h.example:443,20000-30000/?sni=h.example#X").unwrap();
    let Protocol::Hysteria2 { hop_ports, .. } = &only(&p).protocol else { panic!() };
    assert_eq!((only(&p).port, hop_ports.as_deref()), (443, Some("20000:30000")));
}

#[test]
fn base64_subscription_with_placeholders_and_unsupported() {
    let vmess_old =
        format!("vmess://{}", b64::encode(br#"{"ps":"old","add":"1.2.3.4","port":"443","id":"x","aid":"64"}"#));
    let vmess_new =
        format!("vmess://{}", b64::encode(br#"{"ps":"new","add":"1.2.3.4","port":"443","id":"x","aid":"0"}"#));
    let list = [
        "ss://YWVzLTI1Ni1nY206eA@1.2.3.4:1#%E5%89%A9%E4%BD%99%E6%B5%81%E9%87%8F%EF%BC%9A10GB",
        "ss://YWVzLTI1Ni1nY206eA@1.2.3.4:1#%E5%A5%97%E9%A4%90%E5%88%B0%E6%9C%9F%EF%BC%9A2027-01-01",
        REALITY,
        "trojan://pw@1.2.3.4:443#T",
        "trojan://pw@1.2.3.4:443?security=none#T0",
        "ssr://abc#R",
        vmess_old.as_str(),
        vmess_new.as_str(),
        "vless://u@1.2.3.4:443?security=tls&type=ws#WS",
        "vless://u@1.2.3.4:443?security=tls&type=http#H2",
        "vless://u@1.2.3.4:443?security=tls&encryption=mlkem768x25519plus.native.0rtt.x#PQ",
        "ss://YWVzLTI1Ni1nY206eA@1.2.3.4:8388?plugin=kcptun%3Bkey%3Dx#P",
    ]
    .join("\r\n");
    let p = parse(&b64::encode(list.as_bytes())).unwrap();
    assert_eq!(p.format, "base64");
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["日本 01", "T", "new", "WS"]);
    let r = reasons(&p);
    assert!(r.contains(&("剩余流量：10GB", "placeholder")), "{r:?}");
    assert!(r.contains(&("套餐到期：2027-01-01", "placeholder")), "{r:?}");
    assert!(r.contains(&("T0", "trojan_security_unsupported:none")), "{r:?}");
    assert!(r.contains(&("R", "protocol_not_supported")), "{r:?}");
    assert!(r.contains(&("old", "vmess_legacy_alterid")), "{r:?}");
    assert!(r.contains(&("H2", "transport_unsupported:http")), "{r:?}");
    // VLESS Encryption 交给 Xray（D124），串不合 Xray 的规则的跳过
    assert!(r.contains(&("PQ", "vless_encryption_invalid")), "{r:?}");
    assert!(r.contains(&("P", "ss_plugin_unsupported:kcptun")), "{r:?}");
    // trojan:// 不写 security 就是 TLS；没有 SNI、域名和 Host 头时用节点的 IP 地址
    let Protocol::Trojan { tls, transport, .. } = &p.nodes[1].protocol else { panic!() };
    assert!(transport.is_tcp() && tls.fingerprint == "chrome" && !tls.insecure);
    assert_eq!(tls.server_name, "1.2.3.4");
    // 不带 TLS 的 VMess 能导入（加密靠 VMess 自己），检查会提示 S1
    let Protocol::Vmess { security, tls: None, .. } = &p.nodes[2].protocol else { panic!() };
    assert_eq!(security, "auto");
    let Protocol::Vless { tls: Some(_), transport: Transport::Ws { path, .. }, .. } = &p.nodes[3].protocol else {
        panic!()
    };
    assert_eq!(path, "/");
}

#[test]
fn trojan_vmess_vless_links() {
    // Trojan + WebSocket，路径里带早期数据，Host 头和 SNI 不同
    let p = parse("trojan://p%40ss@203.0.113.5:443?type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example&sni=front.example&alpn=h2,http/1.1&fp=Firefox&allowInsecure=1#Tw").unwrap();
    let n = only(&p);
    let Protocol::Trojan { password, tls, transport } = &n.protocol else { panic!() };
    assert_eq!(password, "p@ss");
    assert_eq!((tls.server_name.as_str(), tls.fingerprint.as_str(), tls.insecure), ("front.example", "firefox", true));
    assert_eq!(tls.alpn, ["h2", "http/1.1"]);
    assert_eq!(
        transport,
        &Transport::Ws { path: "/ws".into(), host: Some("cdn.example".into()), early_data: Some(2048) }
    );

    // VLESS + TLS + gRPC：SNI 不写就用节点的域名
    let p =
        parse("vless://c278aae8-8cbe-4688-a79e-3e7786a7fe9e@g.example:443?security=tls&type=grpc&serviceName=svc#G")
            .unwrap();
    let Protocol::Vless { tls: Some(tls), transport, flow: None, .. } = &only(&p).protocol else { panic!() };
    assert_eq!(tls.server_name, "g.example");
    assert_eq!(transport, &Transport::Grpc { service_name: "svc".into() });

    // VLESS + REALITY + gRPC
    let p = parse(
        "vless://u@198.51.100.10:443?security=reality&sni=www.site.test&pbk=pk&sid=ab&type=grpc&serviceName=g#RG",
    )
    .unwrap();
    let Protocol::VlessReality { transport: Transport::Grpc { service_name }, .. } = &only(&p).protocol else {
        panic!()
    };
    assert_eq!(service_name, "g");
    // REALITY 不和 WebSocket 一起用
    let p = parse("vless://u@198.51.100.10:443?security=reality&sni=s&pbk=pk&type=ws#RW").unwrap();
    assert_eq!(reasons(&p), [("RW", "transport_unsupported:ws")]);

    // HTTPUpgrade：SNI 不写、节点是 IP，就用 Host 头
    let p = parse("trojan://pw@203.0.113.5:443?type=httpupgrade&path=up&host=cdn.example#U").unwrap();
    let Protocol::Trojan { tls, transport, .. } = &only(&p).protocol else { panic!() };
    assert_eq!(tls.server_name, "cdn.example");
    assert_eq!(transport, &Transport::Httpupgrade { path: "/up".into(), host: Some("cdn.example".into()) });

    // VMess（v2rayN 的 JSON）：WebSocket + TLS，Host 是逗号分开的一串时取第一个
    let j = br#"{"v":"2","ps":"VM","add":"vm.example","port":"8443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"chacha20-poly1305","net":"ws","type":"none","host":"a.example,b.example","path":"/v","tls":"tls","sni":"","alpn":"","fp":""}"#;
    let p = parse(&format!("vmess://{}", b64::encode(j))).unwrap();
    let n = only(&p);
    assert_eq!((n.host.as_str(), n.port), ("vm.example", 8443));
    let Protocol::Vmess { security, tls: Some(tls), transport, .. } = &n.protocol else { panic!() };
    // SNI 没写：用 Host 头（经 CDN 的节点，v2rayN、mihomo 也这样）
    assert_eq!((security.as_str(), tls.server_name.as_str()), ("chacha20-poly1305", "a.example"));
    assert_eq!(transport, &Transport::Ws { path: "/v".into(), host: Some("a.example".into()), early_data: None });
    // TCP 伪装成 HTTP 的 VMess 交给 Xray（D124）：Host、路径可以有几个
    let j = br#"{"ps":"VH","add":"1.2.3.4","port":"80","id":"x","aid":"0","net":"tcp","type":"http","host":"a.example, b.example","path":"/a,b"}"#;
    let p = parse(&format!("vmess://{}", b64::encode(j))).unwrap();
    let n = only(&p);
    assert_eq!(
        n.protocol.transport(),
        Some(&Transport::TcpHttp {
            path: vec!["/a".into(), "/b".into()],
            host: vec!["a.example".into(), "b.example".into()]
        })
    );
    assert!(n.protocol.xray() && !n.protocol.xray_udp());
    let j = br#"{"ps":"VD","add":"1.2.3.4","port":"80","id":"x","aid":"0","net":"tcp","type":"dns"}"#;
    let p = parse(&format!("vmess://{}", b64::encode(j))).unwrap();
    assert_eq!(reasons(&p), [("VD", "tcp_header_unsupported:dns")]);
}

#[test]
fn clash_yaml() {
    let y = r#"
port: 7890
proxies:
  - name: "🇯🇵 东京 REALITY"
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: c278aae8-8cbe-4688-a79e-3e7786a7fe9e
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.site.test
    client-fingerprint: chrome
    reality-opts:
      public-key: Fo9D9pzTALlzDHtrNSZGFIGgFO1jbBTfQKdQ0cZ6fkE
      short-id: 86569f7fe55c8725
  - { name: ss, type: ss, server: 1.2.3.4, port: "8388", cipher: 2022-blake3-aes-128-gcm, password: "FDKK41s5QDHiFBfdDFmyCA==" }
  - name: hy
    type: hysteria2
    server: hy.example
    port: 443
    ports: 20000-30000
    password: pw
    sni: hy.example
    obfs: salamander
    obfs-password: op
    skip-cert-verify: true
  - name: wg
    type: wireguard
    server: 5.6.7.8
    port: 51820
    ip: 10.7.0.2
    ipv6: fd00::2
    private-key: YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=
    public-key: Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=
    mtu: 1380
  - { name: vm, type: vmess, server: 1.2.3.4, port: 443, uuid: x, alterId: 0 }
  - { name: vm-old, type: vmess, server: 1.2.3.4, port: 443, uuid: x, alterId: 64 }
  - name: tj
    type: trojan
    server: t.example
    port: 443
    password: pw
    network: ws
    ws-opts:
      path: /tj
      headers: { Host: cdn.example }
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
  - name: vl
    type: vless
    server: v.example
    port: 443
    uuid: u
    tls: true
    servername: front.example
    network: grpc
    grpc-opts: { grpc-service-name: svc }
  - name: up
    type: vless
    server: v.example
    port: 443
    uuid: u
    tls: true
    network: ws
    ws-opts: { path: /up, v2ray-http-upgrade: true }
  - { name: h2, type: vmess, server: 1.2.3.4, port: 443, uuid: x, alterId: 0, network: h2 }
proxy-groups: []
"#;
    let p = parse(y).unwrap();
    assert_eq!(p.format, "clash");
    assert_eq!(p.nodes.len(), 8, "{p:#?}");
    assert_eq!(p.nodes[0].name, "🇯🇵 东京 REALITY");
    assert!(matches!(&p.nodes[1].protocol, Protocol::Shadowsocks { .. }) && p.nodes[1].port == 8388);
    let Protocol::Hysteria2 { hop_ports, insecure, obfs_password, .. } = &p.nodes[2].protocol else { panic!() };
    assert_eq!((hop_ports.as_deref(), *insecure, obfs_password.as_deref()), (Some("20000:30000"), true, Some("op")));
    let Protocol::Wireguard { local_address, mtu, .. } = &p.nodes[3].protocol else { panic!() };
    assert_eq!(local_address, &vec!["10.7.0.2/32".to_string(), "fd00::2/128".to_string()]);
    assert_eq!(*mtu, Some(1380));
    let Protocol::Vmess { security, tls: None, .. } = &p.nodes[4].protocol else { panic!() };
    assert_eq!(security, "auto");
    let Protocol::Trojan { tls, transport, .. } = &p.nodes[5].protocol else { panic!() };
    assert_eq!(tls.server_name, "cdn.example", "SNI 没写：用 Host 头");
    assert_eq!(
        transport,
        &Transport::Ws { path: "/tj".into(), host: Some("cdn.example".into()), early_data: Some(2048) }
    );
    let Protocol::Vless { tls: Some(tls), transport, .. } = &p.nodes[6].protocol else { panic!() };
    assert_eq!(
        (tls.server_name.as_str(), transport),
        ("front.example", &Transport::Grpc { service_name: "svc".into() })
    );
    let Protocol::Vless { transport, .. } = &p.nodes[7].protocol else { panic!() };
    assert_eq!(transport, &Transport::Httpupgrade { path: "/up".into(), host: None });
    assert_eq!(reasons(&p), vec![("vm-old", "vmess_legacy_alterid"), ("h2", "transport_unsupported:h2")]);
}

#[test]
fn clash_yaml_supports_anchors_and_blocks_bombs() {
    let anchored = r#"
x-base: &base
  type: ss
  cipher: aes-256-gcm
  password: secret
x-host: &host 198.51.100.10
proxies:
  - <<: *base
    name: Anchor-1
    server: *host
    port: 8388
  - <<: *base
    name: Anchor-2
    server: *host
    port: 8389
rules:
  - DOMAIN,example.com,DIRECT
"#;
    let p = parse(anchored).unwrap();
    assert_eq!(p.format, "clash");
    assert_eq!(p.nodes.len(), 2, "{p:#?}");
    assert_eq!(
        (p.nodes[0].name.as_str(), p.nodes[0].host.as_str(), p.nodes[0].port),
        ("Anchor-1", "198.51.100.10", 8388)
    );
    assert_eq!(
        (p.nodes[1].name.as_str(), p.nodes[1].host.as_str(), p.nodes[1].port),
        ("Anchor-2", "198.51.100.10", 8389)
    );

    // Billion Laughs 锚点炸弹必须在节点预算内拒绝，不耗尽内存
    let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
    for (prev, cur) in [('a', 'b'), ('b', 'c'), ('c', 'd'), ('d', 'e'), ('e', 'f'), ('f', 'g'), ('g', 'h')] {
        bomb += &format!("{cur}: &{cur} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n");
    }
    bomb += "proxies:\n  - name: *h\n";
    assert_eq!(parse(&bomb).unwrap_err(), "invalid_yaml");
}

#[test]
fn singbox_json() {
    let j = r#"{
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "selector", "tag": "proxy", "outbounds": ["a"]},
        {"type": "shadowsocks", "tag": "a", "server": "1.2.3.4", "server_port": 8388,
         "method": "2022-blake3-aes-128-gcm", "password": "FDKK41s5QDHiFBfdDFmyCA=="},
        {"type": "vless", "tag": "b", "server": "198.51.100.10", "server_port": 443, "uuid": "u",
         "tls": {"enabled": true, "server_name": "www.site.test", "utls": {"enabled": true, "fingerprint": "chrome"},
                 "reality": {"enabled": true, "public_key": "pk", "short_id": "ab"}}},
        {"type": "hysteria2", "tag": "c", "server": "h.example", "server_port": 443, "password": "pw",
         "server_ports": ["20000:30000"], "obfs": {"type": "salamander", "password": "op"},
         "tls": {"enabled": true, "server_name": "h.example", "certificate": ["-----BEGIN CERTIFICATE-----", "MIIB", "-----END CERTIFICATE-----"]}},
        {"type": "trojan", "tag": "d", "server": "1.2.3.4", "server_port": 443, "password": "x"},
        {"type": "trojan", "tag": "f", "server": "t.example", "server_port": 443, "password": "x",
         "tls": {"enabled": true, "alpn": ["h2"], "insecure": true},
         "transport": {"type": "ws", "path": "/w", "headers": {"Host": "cdn.example"}, "max_early_data": 2048,
                       "early_data_header_name": "Sec-WebSocket-Protocol"}},
        {"type": "vmess", "tag": "g", "server": "1.2.3.4", "server_port": 80, "uuid": "u", "security": "aes-128-gcm",
         "alter_id": 0, "transport": {"type": "httpupgrade", "path": "/h", "host": "h.example"}},
        {"type": "vless", "tag": "h", "server": "v.example", "server_port": 443, "uuid": "u", "flow": "xtls-rprx-vision",
         "tls": {"enabled": true, "server_name": "s.example", "ech": {"enabled": true}}},
        {"type": "vless", "tag": "i", "server": "v.example", "server_port": 443, "uuid": "u",
         "tls": {"enabled": true}, "transport": {"type": "quic"}}
      ],
      "endpoints": [
        {"type": "wireguard", "tag": "e", "address": ["10.7.0.2/32"], "private_key": "sk",
         "peers": [{"address": "5.6.7.8", "port": 51820, "public_key": "pk", "pre_shared_key": "psk"}]}
      ]
    }"#;
    let p = parse(j).unwrap();
    assert_eq!(p.format, "singbox");
    assert_eq!(p.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["a", "b", "c", "f", "g", "h", "e"]);
    let Protocol::Hysteria2 { certificate, hop_ports, .. } = &p.nodes[2].protocol else { panic!() };
    assert!(certificate.as_deref().unwrap().contains("MIIB"));
    assert_eq!(hop_ports.as_deref(), Some("20000:30000"));
    assert_eq!((p.nodes[6].host.as_str(), p.nodes[6].port), ("5.6.7.8", 51820));
    // 开着 ECH、没给配置（D117）：配置留空，导入时经隧道查
    let tls = p.nodes[5].protocol.tls().unwrap();
    assert_eq!(tls.ech, Some(crate::model::Ech::default()));
    assert_eq!(tls.ech_lookup_name(), Some("s.example"));
    let Protocol::Trojan { tls, transport, .. } = &p.nodes[3].protocol else { panic!() };
    assert_eq!(
        (tls.server_name.as_str(), tls.insecure, tls.alpn.as_slice()),
        ("t.example", true, &["h2".to_string()][..])
    );
    assert_eq!(
        transport,
        &Transport::Ws { path: "/w".into(), host: Some("cdn.example".into()), early_data: Some(2048) }
    );
    let Protocol::Vmess { security, tls: None, transport, .. } = &p.nodes[4].protocol else { panic!() };
    assert_eq!(security, "aes-128-gcm");
    assert_eq!(transport, &Transport::Httpupgrade { path: "/h".into(), host: Some("h.example".into()) });
    assert_eq!(reasons(&p), vec![("d", "trojan_security_unsupported:none"), ("i", "transport_unsupported:quic")]);
}

/// D117：三种写法的 ECH。给了配置的统一成标准 base64；没给的留空（导入时查）；REALITY 带 ECH、Hysteria2 带 ECH、
/// 配置解不开的跳过；开着 ECH 时指纹不在能用的那几种之内的改用 chrome
#[test]
fn ech_in_all_formats() {
    let real = crate::ech::tests::REAL;
    let pem: Vec<String> = crate::ech::pem_lines(real).unwrap();
    let ech_of = |p: &Parsed, name: &str| {
        let n = p.nodes.iter().find(|n| n.name == name).unwrap_or_else(|| panic!("{name}: {p:#?}"));
        let t = n.protocol.tls().unwrap();
        (t.ech.clone().unwrap(), t.fingerprint.clone())
    };
    let e = |config: &str, q: Option<&str>| crate::model::Ech { config: config.into(), query_name: q.map(Into::into) };

    let j = serde_json::json!({ "outbounds": [
        {"type": "trojan", "tag": "pem", "server": "104.16.1.1", "server_port": 443, "password": "x",
         "tls": {"enabled": true, "server_name": "hidden.cdn.test", "utls": {"enabled": true, "fingerprint": "safari"},
                 "ech": {"enabled": true, "config": pem, "query_server_name": "q.cdn.test"}},
         "transport": {"type": "ws", "path": "/w"}},
        {"type": "vless", "tag": "one-string", "server": "104.16.1.1", "server_port": 443, "uuid": "u",
         "tls": {"enabled": true, "server_name": "hidden.cdn.test", "ech": {"enabled": true, "config": pem.join("\n")}}},
        {"type": "vless", "tag": "path", "server": "104.16.1.1", "server_port": 443, "uuid": "u",
         "tls": {"enabled": true, "server_name": "hidden.cdn.test", "ech": {"enabled": true, "config_path": "/etc/ech.pem"}}},
        {"type": "vless", "tag": "off", "server": "104.16.1.1", "server_port": 443, "uuid": "u",
         "tls": {"enabled": true, "server_name": "hidden.cdn.test", "ech": {"enabled": false, "config": ["junk"]}}},
        {"type": "trojan", "tag": "bad", "server": "104.16.1.1", "server_port": 443, "password": "x",
         "tls": {"enabled": true, "ech": {"enabled": true, "config": ["-----BEGIN CERTIFICATE-----", "MIIB", "-----END CERTIFICATE-----"]}}},
        {"type": "vless", "tag": "reality", "server": "1.2.3.4", "server_port": 443, "uuid": "u",
         "tls": {"enabled": true, "server_name": "www.site.test", "ech": {"enabled": true},
                 "reality": {"enabled": true, "public_key": "pk"}}},
        {"type": "hysteria2", "tag": "hy2", "server": "1.2.3.4", "server_port": 443, "password": "pw",
         "tls": {"enabled": true, "server_name": "h.example", "ech": {"enabled": true}}}
    ]});
    let p = parse(&j.to_string()).unwrap();
    assert_eq!(ech_of(&p, "pem"), (e(real, Some("q.cdn.test")), "chrome".into()));
    assert_eq!(ech_of(&p, "one-string").0, e(real, None));
    assert_eq!(ech_of(&p, "path").0, e("", None));
    assert!(p.nodes.iter().find(|n| n.name == "off").unwrap().protocol.tls().unwrap().ech.is_none());
    assert_eq!(
        reasons(&p),
        vec![("bad", "ech_config_invalid"), ("reality", "reality_ech_conflict"), ("hy2", "ech_unsupported")]
    );

    let url_safe = real.replace('+', "-").replace('/', "_");
    let clash = format!(
        r#"proxies:
  - {{name: c1, type: trojan, server: 104.16.1.1, port: 443, password: x, sni: hidden.cdn.test, client-fingerprint: firefox,
      network: ws, ws-opts: {{path: /w}}, ech-opts: {{enable: true, config: "{url_safe}", query-server-name: q.cdn.test}}}}
  - {{name: c2, type: vless, server: 104.16.1.1, port: 443, uuid: u, tls: true, servername: hidden.cdn.test,
      ech-opts: {{enable: true}}}}
  - {{name: c3, type: vmess, server: 104.16.1.1, port: 443, uuid: u, cipher: auto, tls: true, ech-opts: {{enable: false}}}}
  - {{name: c4, type: trojan, server: 104.16.1.1, port: 443, password: x, ech-opts: {{enable: true, config: "@@"}}}}
  - {{name: c5, type: vless, server: 1.2.3.4, port: 443, uuid: u, tls: true, servername: www.site.test,
      reality-opts: {{public-key: pk}}, ech-opts: {{enable: true}}}}
  - {{name: c6, type: hysteria2, server: 1.2.3.4, port: 443, password: pw, ech-opts: {{enable: true}}}}
"#
    );
    let p = parse(&clash).unwrap();
    assert_eq!(ech_of(&p, "c1"), (e(real, Some("q.cdn.test")), "firefox".into()));
    assert_eq!(ech_of(&p, "c2").0, e("", None));
    assert!(p.nodes.iter().find(|n| n.name == "c3").unwrap().protocol.tls().unwrap().ech.is_none());
    assert_eq!(
        reasons(&p),
        vec![("c4", "ech_config_invalid"), ("c5", "reality_ech_conflict"), ("c6", "ech_unsupported")]
    );

    // 分享链接：base64（链接里的 '+' 没编码，解成了空格，也认）、"域名+DNS 服务器"、只写了开关
    let pct = real.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    let links = [
        format!("trojan://x@104.16.1.1:443?security=tls&sni=hidden.cdn.test&type=ws&path=%2Fw&fp=ios&ech={pct}#l1"),
        format!("vless://u@104.16.1.1:443?security=tls&sni=hidden.cdn.test&ech={real}#l2"),
        "vless://u@104.16.1.1:443?security=tls&sni=hidden.cdn.test&ech=q.cdn.test%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query#l3"
            .to_string(),
        "trojan://x@104.16.1.1:443?security=tls&sni=hidden.cdn.test&ech=udp%3A%2F%2F8.8.8.8#l4".to_string(),
        "trojan://x@104.16.1.1:443?security=tls&sni=hidden.cdn.test&ech=#l5".to_string(),
        "vless://u@1.2.3.4:443?security=reality&sni=www.site.test&pbk=pk&ech=1#l6".to_string(),
        "hysteria2://pw@1.2.3.4:443?sni=h.example&ech=1#l7".to_string(),
    ];
    let p = parse(&links.join("\n")).unwrap();
    assert_eq!(ech_of(&p, "l1"), (e(real, None), "chrome".into()));
    assert_eq!(ech_of(&p, "l2").0, e(real, None));
    assert_eq!(ech_of(&p, "l3").0, e("", Some("q.cdn.test")));
    assert_eq!(ech_of(&p, "l4").0, e("", None));
    assert!(p.nodes.iter().find(|n| n.name == "l5").unwrap().protocol.tls().unwrap().ech.is_none());
    assert_eq!(reasons(&p), vec![("l6", "reality_ech_conflict"), ("l7", "ech_unsupported")]);
}

#[test]
fn sip008_json() {
    let j = r#"{"version": 1, "servers": [
        {"id": "1", "remarks": "S1", "server": "1.2.3.4", "server_port": 8388, "password": "p", "method": "aes-256-gcm"},
        {"id": "2", "remarks": "S2", "server": "1.2.3.5", "server_port": 8388, "password": "p", "method": "aes-256-gcm", "plugin": "obfs-local"},
        {"id": "3", "remarks": "S3", "server": "1.2.3.6", "server_port": 8388, "password": "p", "method": "aes-256-gcm", "plugin": "kcptun"}
    ]}"#;
    let p = parse(j).unwrap();
    // obfs-local 没写参数时是 http 混淆（D120）；认不出的插件跳过并写明名字
    assert_eq!((p.format.as_str(), p.nodes.len()), ("sip008", 2));
    assert_eq!(reasons(&p), vec![("S3", "ss_plugin_unsupported:kcptun")]);
}

/// AmneziaWG 的 .conf（D137）：参数进 `awg`，键名不分大小写；不接的参数、不合法的值跳过并写明是哪一个
#[test]
fn amneziawg_conf() {
    let base = "[Interface]\nPrivateKey = YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=\nAddress = 10.8.0.2/32\n{x}\n[Peer]\nPublicKey = Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n";
    let conf = |x: &str| base.replace("{x}", x);
    let p = parse(&conf("Jc = 4\njmin = 40\nJmax = 70\nS1 = 52\nS2 = 31\nH1 = 100-200\nH2 = 300\nH3 = 400-500\nH4 = 600\nI1 = <b 0xc0ff><r 16><c><t>")).unwrap();
    let n = only(&p);
    assert_eq!(n.protocol.kind(), "amneziawg");
    let Protocol::Wireguard { awg: Some(a), .. } = &n.protocol else { panic!() };
    assert_eq!((a.jc, a.jmin, a.jmax, a.s1, a.s2, a.s3), (Some(4), Some(40), Some(70), Some(52), Some(31), None));
    assert_eq!((a.h1.as_deref(), a.i1.as_deref()), (Some("100-200"), Some("<b 0xc0ff><r 16><c><t>")));
    // 没有 AmneziaWG 的参数：普通 WireGuard
    let p = parse(&conf("DNS = 1.1.1.1")).unwrap();
    assert_eq!(only(&p).protocol.kind(), "wireguard");
    for (x, why) in [
        ("Jc = 4\nJ1 = <b 0x01>", "awg_unsupported_key:J1"),
        ("itime = 60", "awg_unsupported_key:Itime"),
        ("HeaderProtectionKey = abc", "awg_unsupported_key:HeaderProtectionKey"),
        ("Jc = 129", "awg_param_invalid:Jc"),
        ("Jc = -1", "awg_param_invalid:Jc"),
        ("Jmin = 80\nJmax = 70", "awg_param_invalid:Jmax"),
        ("S1 = 10\nS2 = 66", "awg_param_invalid:S2"),
        ("H1 = 100-200\nH2 = 150", "awg_param_invalid:H2"),
        ("H1 = 200-100", "awg_param_invalid:H1"),
        ("I1 = <wt 10>", "awg_param_invalid:I1"),
        ("I1 = <b 0xabc>", "awg_param_invalid:I1"),
        ("I1 = junk<b 0x01>", "awg_param_invalid:I1"),
    ] {
        let p = parse(&conf(x)).unwrap();
        assert_eq!(reasons(&p), vec![("wireguard", why)], "{x}");
    }
}

/// mihomo 的 amnezia-wg-option（D137）；AmneziaVPN 的 vpn:// 链接不接
#[test]
fn amneziawg_clash_and_vpn_link() {
    let y = "proxies:\n  - name: awg\n    type: wireguard\n    server: 5.6.7.8\n    port: 51820\n    ip: 10.8.0.2\n    private-key: YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=\n    public-key: Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=\n    amnezia-wg-option:\n      jc: 5\n      jmin: 50\n      jmax: 100\n      s1: 30\n      s2: 40\n      h1: 123456\n      h2: \"67543\"\n      h3: 123123\n      h4: 32345\n  - name: awg15\n    type: wireguard\n    server: 5.6.7.8\n    port: 51820\n    ip: 10.8.0.3\n    private-key: YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=\n    public-key: Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=\n    amnezia-wg-option: { jc: 5, j1: \"<b 0x01>\" }\n";
    let p = parse(y).unwrap();
    let n = only(&p);
    let Protocol::Wireguard { awg: Some(a), .. } = &n.protocol else { panic!() };
    assert_eq!((a.jc, a.h1.as_deref(), a.h2.as_deref()), (Some(5), Some("123456"), Some("67543")));
    assert_eq!(reasons(&p), vec![("awg15", "awg_unsupported_key:J1")]);
    let p = parse("vpn://AAAAeJyrVkrLz1eyUkpKLFKqBQApvQU1").unwrap();
    assert_eq!(reasons(&p), vec![("vpn", "awg_vpn_link")]);
}

#[test]
fn wireguard_conf() {
    let c = "[Interface]\nPrivateKey = YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=\nAddress = 10.7.0.2/32, fd00::2/128\nDNS = 1.1.1.1\nMTU = 1420\n\n[Peer]\nPublicKey = Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=\nPresharedKey = 31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [2001:db8::1]:51820 # vps\n";
    let p = parse(c).unwrap();
    let n = only(&p);
    assert_eq!((n.host.as_str(), n.port), ("2001:db8::1", 51820));
    let Protocol::Wireguard { local_address, mtu, pre_shared_key, .. } = &n.protocol else { panic!() };
    assert_eq!(local_address.len(), 2);
    assert_eq!(*mtu, Some(1420));
    assert!(pre_shared_key.is_some());
}

#[test]
fn unknown_and_limits() {
    assert_eq!(parse("").unwrap_err(), "empty");
    assert_eq!(parse("hello world").unwrap_err(), "unknown_format");
    assert_eq!(parse("{\"a\":1}").unwrap_err(), "unknown_json");
    assert_eq!(parse("{broken").unwrap_err(), "invalid_json");
    assert_eq!(parse(&"x".repeat(MAX_INPUT + 1)).unwrap_err(), "input_too_large");
    // 节点名被清理和截断
    let long = format!("ss://YWVzLTI1Ni1nY206eA@1.2.3.4:1#{}", "%E5%90%8D".repeat(200));
    assert_eq!(only(&parse(&long).unwrap()).name.chars().count(), MAX_NAME);
    let ctrl = parse("ss://YWVzLTI1Ni1nY206eA@1.2.3.4:1#a%00b%0Ac").unwrap();
    assert_eq!(only(&ctrl).name, "abc");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3000, failure_persistence: None, .. ProptestConfig::default() })]

    /// 任意输入都不会让解析器崩溃（privparse 在沙箱里，但崩溃了导入就失败了）
    #[test]
    fn never_panics_on_arbitrary_text(s in ".{0,400}") {
        let _ = parse(&s);
    }

    /// 在合法链接上随机改动一些字符，也不会崩溃
    #[test]
    fn never_panics_on_mutated_links(idx in 0usize..4, pos in any::<prop::sample::Index>(), ch in any::<char>(), cut in any::<prop::sample::Index>()) {
        let links = [REALITY, "ss://2022-blake3-aes-128-gcm:FDKK41s5QDHiFBfdDFmyCA%3D%3D@198.51.100.10:8388#B",
                     "hy2://pw@1.2.3.4:443,20000-30000/?obfs=salamander&obfs-password=x#H",
                     "wireguard://sk@1.2.3.4:51820?publickey=pk&address=10.0.0.2#W"];
        let mut chars: Vec<char> = links[idx].chars().collect();
        let i = pos.index(chars.len());
        chars[i] = ch;
        let s: String = chars.into_iter().collect();
        let _ = parse(&s);
        let _ = parse(&s[..s.char_indices().nth(cut.index(s.chars().count())).map_or(s.len(), |(i, _)| i)]);
        let _ = parse(&b64::encode(s.as_bytes()));
    }

    /// 任意 YAML、JSON 结构的订阅也不会崩溃
    #[test]
    fn never_panics_on_structured_garbage(k in "[a-z-]{1,12}", v in ".{0,30}", n in 0i64..70000) {
        let _ = parse(&format!("proxies:\n  - {{ name: x, type: {v}, server: {k}, port: {n}, {k}: {v} }}\n"));
        let _ = parse(&format!("{{\"outbounds\":[{{\"type\":\"{k}\",\"server_port\":{n},\"{k}\":\"{v}\"}}]}}"));
        let _ = parse(&format!("[Interface]\n{k} = {v}\n[Peer]\nEndpoint = {v}:{n}\n"));
    }
}

// ---------------- 第二批协议（L4，D120） ----------------

#[test]
fn l4_share_links() {
    let list = [
        "tuic://6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f:tpw@t.example:443?sni=t.example&alpn=h3&congestion_control=bbr&udp_relay_mode=quic&allow_insecure=1#TU",
        "tuic://t.example:443?token=abc#TU4",
        "anytls://apw@a.example:443?sni=a.example&fp=firefox#AT",
        "hysteria://h.example:443,20000-30000?protocol=udp&auth=hauth&peer=h.example&upmbps=20&downmbps=100&obfs=xplus&obfsParam=hob&alpn=hysteria#HY",
        "hysteria://h.example:443?protocol=faketcp#HYF",
        "snell://spsk-long-enough@s.example:8443?version=5&obfs=http&obfs-host=www.bing.com#SN",
        "snell://spsk@s.example:8443?version=3#SN3",
        "ss://YWVzLTEyOC1nY206cHc@o.example:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dwww.bing.com#OB",
        "ss://YWVzLTEyOC1nY206cHc@v.example:8388?plugin=v2ray-plugin%3Btls%3Bhost%3Dv.example%3Bpath%3D%2Fws%3Bcert%3D%2Fetc%2Fshadow#V2",
        "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206cHc@st.example:443?plugin=shadow-tls%3Bhost%3Dcloud.tencent.com%3Bpassword%3Dstp%3Bversion%3D3#ST",
    ]
    .join("\n");
    let p = parse(&list).unwrap();
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["TU", "AT", "HY", "SN", "OB", "V2", "ST"], "{:?}", reasons(&p));
    let r = reasons(&p);
    assert!(r.contains(&("TU4", "tuic_v4_unsupported")), "{r:?}");
    assert!(r.contains(&("HYF", "hy1_protocol_unsupported:faketcp")), "{r:?}");
    assert!(r.contains(&("SN3", "snell_version_unsupported:3")), "{r:?}");
    let Protocol::Tuic { uuid, password, congestion_control, udp_relay_mode, insecure, alpn, .. } =
        &p.nodes[0].protocol
    else {
        panic!()
    };
    assert_eq!((uuid.as_str(), password.as_str()), ("6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f", "tpw"));
    assert_eq!((congestion_control.as_str(), udp_relay_mode.as_str(), *insecure), ("bbr", "quic", true));
    assert_eq!(alpn, &["h3"]);
    let Protocol::Anytls { password, tls } = &p.nodes[1].protocol else { panic!() };
    assert_eq!(
        (password.as_str(), tls.server_name.as_str(), tls.fingerprint.as_str()),
        ("apw", "a.example", "firefox")
    );
    let Protocol::Hysteria { auth, obfs, up_mbps, down_mbps, hop_ports, .. } = &p.nodes[2].protocol else { panic!() };
    assert_eq!((auth.as_str(), obfs.as_deref(), *up_mbps, *down_mbps), ("hauth", Some("hob"), 20, 100));
    assert_eq!(hop_ports.as_deref(), Some("20000:30000"));
    // 版本 5 按 4 连（v5 的服务端接受 v4 客户端）
    let Protocol::Snell { version, obfs, obfs_host, mode, .. } = &p.nodes[3].protocol else { panic!() };
    assert_eq!((*version, obfs.as_deref(), obfs_host.as_deref(), mode), (4, Some("http"), Some("www.bing.com"), &None));
    let Protocol::Shadowsocks { plugin: Some(crate::model::SsPlugin::Obfs { mode, host }), .. } = &p.nodes[4].protocol
    else {
        panic!()
    };
    assert_eq!((mode.as_str(), host.as_deref()), ("tls", Some("www.bing.com")));
    // 证书路径（cert）不用：只取结构化的几项
    let Protocol::Shadowsocks {
        plugin: Some(crate::model::SsPlugin::V2ray { tls, host, path, mux, certificate }), ..
    } = &p.nodes[5].protocol
    else {
        panic!()
    };
    assert_eq!(
        (*tls, host.as_deref(), path.as_str(), *mux, certificate),
        (true, Some("v.example"), "/ws", true, &None)
    );
    let Protocol::Shadowsocks { shadow_tls: Some(st), plugin: None, udp_over_tcp: None, .. } = &p.nodes[6].protocol
    else {
        panic!()
    };
    assert_eq!(
        (st.server_name.as_str(), st.password.as_str(), st.fingerprint.as_str()),
        ("cloud.tencent.com", "stp", "chrome")
    );
}

#[test]
fn l4_clash() {
    let yaml = r#"
proxies:
  - {name: TU, type: tuic, server: t.example, port: 443, uuid: 6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f, password: tpw, alpn: [h3], congestion-controller: bbr, udp-relay-mode: native, skip-cert-verify: true}
  - {name: TU4, type: tuic, server: t.example, port: 443, token: abc}
  - {name: TUE, type: tuic, server: t.example, port: 443, uuid: u, password: p, ech-opts: {enable: true}}
  - {name: AT, type: anytls, server: a.example, port: 443, password: apw, client-fingerprint: safari, sni: a.example}
  - {name: HY, type: hysteria, server: h.example, port: 443, auth-str: hauth, obfs: hob, protocol: udp, up: "30 Mbps", down: "1 Gbps", ports: "20000-30000"}
  - {name: HYB, type: hysteria, server: h.example, port: 443, auth: aGF1dGg=}
  - {name: SN, type: snell, server: s.example, port: 8443, psk: spsk-long-enough, version: 4, obfs-opts: {mode: tls, host: www.bing.com}}
  - {name: SN2, type: snell, server: s.example, port: 8443, psk: spsk, version: 2}
  - {name: OB, type: ss, server: o.example, port: 8388, cipher: aes-128-gcm, password: pw, plugin: obfs, plugin-opts: {mode: http, host: www.bing.com}}
  - {name: V2, type: ss, server: v.example, port: 8388, cipher: aes-128-gcm, password: pw, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: v.example, path: /ws, mux: false}}
  - {name: ST, type: ss, server: st.example, port: 443, cipher: 2022-blake3-aes-128-gcm, password: pw, client-fingerprint: firefox, udp-over-tcp: true, plugin: shadow-tls, plugin-opts: {host: cloud.tencent.com, password: stp, version: 3}}
  - {name: ST2, type: ss, server: st.example, port: 443, cipher: aes-128-gcm, password: pw, plugin: shadow-tls, plugin-opts: {host: h, password: p, version: 2}}
  - {name: RE, type: ss, server: r.example, port: 443, cipher: aes-128-gcm, password: pw, plugin: restls, plugin-opts: {}}
"#;
    let p = parse(yaml).unwrap();
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["TU", "AT", "HY", "HYB", "SN", "OB", "V2", "ST"], "{:?}", reasons(&p));
    let r = reasons(&p);
    for want in [
        ("TU4", "tuic_v4_unsupported"),
        ("TUE", "ech_unsupported"),
        ("SN2", "snell_version_unsupported:2"),
        ("ST2", "shadowtls_version_unsupported:2"),
        ("RE", "ss_plugin_unsupported:restls"),
    ] {
        assert!(r.contains(&want), "{want:?} {r:?}");
    }
    let Protocol::Tuic { insecure: true, .. } = &p.nodes[0].protocol else { panic!() };
    let Protocol::Anytls { tls, .. } = &p.nodes[1].protocol else { panic!() };
    assert_eq!(tls.fingerprint, "safari");
    let Protocol::Hysteria { up_mbps: 30, down_mbps: 1000, hop_ports: Some(h), .. } = &p.nodes[2].protocol else {
        panic!("{:?}", p.nodes[2].protocol)
    };
    assert_eq!(h, "20000:30000");
    let Protocol::Hysteria { auth, up_mbps: 10, down_mbps: 50, .. } = &p.nodes[3].protocol else { panic!() };
    assert_eq!(auth, "hauth");
    let Protocol::Snell { version: 4, obfs: Some(o), .. } = &p.nodes[4].protocol else { panic!() };
    assert_eq!(o, "tls");
    let Protocol::Shadowsocks { plugin: Some(crate::model::SsPlugin::V2ray { mux: false, tls: true, .. }), .. } =
        &p.nodes[6].protocol
    else {
        panic!()
    };
    // udp-over-tcp 没给版本时 1（mihomo 的默认值）
    let Protocol::Shadowsocks { shadow_tls: Some(st), udp_over_tcp: Some(1), .. } = &p.nodes[7].protocol else {
        panic!()
    };
    assert_eq!(st.fingerprint, "firefox");
}

#[test]
fn l4_singbox_and_sip008() {
    let json = r#"{"outbounds": [
        {"type": "tuic", "tag": "TU", "server": "t.example", "server_port": 443, "uuid": "u", "password": "p",
         "congestion_control": "bbr", "tls": {"enabled": true, "server_name": "t.example", "alpn": ["h3"]}},
        {"type": "anytls", "tag": "AT", "server": "a.example", "server_port": 443, "password": "p",
         "tls": {"enabled": true, "server_name": "a.example", "utls": {"enabled": true, "fingerprint": "chrome"}}},
        {"type": "hysteria", "tag": "HY", "server": "h.example", "server_port": 443, "up_mbps": 20, "down": "200 Mbps",
         "auth_str": "a", "obfs": "o", "tls": {"enabled": true, "server_name": "h.example"}},
        {"type": "snell", "tag": "SN", "server": "s.example", "server_port": 8443, "version": 6, "psk": "p", "mode": "unsafe-raw"},
        {"type": "shadowsocks", "tag": "ST", "method": "2022-blake3-aes-128-gcm", "password": "pw", "detour": "st-out",
         "udp_over_tcp": {"enabled": true}},
        {"type": "shadowtls", "tag": "st-out", "server": "st.example", "server_port": 443, "version": 3, "password": "stp",
         "tls": {"enabled": true, "server_name": "cloud.tencent.com", "utls": {"enabled": true, "fingerprint": "firefox"}}},
        {"type": "shadowsocks", "tag": "OB", "server": "o.example", "server_port": 8388, "method": "aes-128-gcm",
         "password": "pw", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=www.bing.com"}
    ]}"#;
    let p = parse(json).unwrap();
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    // 单独的 shadowtls 出站不算节点，也不列为跳过
    assert_eq!(names, ["TU", "AT", "HY", "SN", "ST", "OB"], "{:?}", reasons(&p));
    assert!(p.skipped.is_empty(), "{:?}", reasons(&p));
    let Protocol::Hysteria { up_mbps: 20, down_mbps: 200, .. } = &p.nodes[2].protocol else { panic!() };
    let Protocol::Snell { version: 6, mode: Some(m), .. } = &p.nodes[3].protocol else { panic!() };
    assert_eq!(m, "unsafe-raw");
    // 地址和端口取 shadowtls 出站的；udp_over_tcp 没给版本时 2（sing-box 的默认值）
    let st = &p.nodes[4];
    assert_eq!((st.host.as_str(), st.port), ("st.example", 443));
    let Protocol::Shadowsocks { shadow_tls: Some(t), udp_over_tcp: Some(2), .. } = &st.protocol else { panic!() };
    assert_eq!((t.server_name.as_str(), t.fingerprint.as_str()), ("cloud.tencent.com", "firefox"));
    let Protocol::Shadowsocks { plugin: Some(crate::model::SsPlugin::Obfs { .. }), .. } = &p.nodes[5].protocol else {
        panic!()
    };

    let sip = r#"{"version": 1, "servers": [
        {"id": "a", "remarks": "S1", "server": "1.2.3.4", "server_port": 8388, "method": "aes-128-gcm", "password": "pw",
         "plugin": "v2ray-plugin", "plugin_opts": "host=x.example;path=/p"}]}"#;
    let p = parse(sip).unwrap();
    let Protocol::Shadowsocks { plugin: Some(crate::model::SsPlugin::V2ray { tls: false, host, .. }), .. } =
        &only(&p).protocol
    else {
        panic!()
    };
    assert_eq!(host.as_deref(), Some("x.example"));
}

#[test]
fn l9_socks_links() {
    let v2rayn = b64::encode(b"bob:pw2");
    let list = [
        "socks5://alice:p%40ss@198.51.100.20:1080#R1".to_string(),
        format!("socks://{v2rayn}@198.51.100.21:1081#R2"),
        "socks5h://res.example:1082#R3".into(),
        "socks4://198.51.100.23:1080#R4".into(),
        "socks5://:pw@198.51.100.24:1080#R5".into(),
        "naive+https://u:p@n.example:443#N".into(),
    ]
    .join("\n");
    let p = parse(&list).unwrap();
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["R1", "R2", "R3"], "{:?}", reasons(&p));
    let r = reasons(&p);
    assert!(r.contains(&("R4", "socks_version_unsupported")), "{r:?}");
    assert!(r.contains(&("R5", "invalid_credentials")), "{r:?}");
    assert!(r.contains(&("N", "protocol_unsupported:naive+https")), "{r:?}");
    let Protocol::Socks { username: Some(u), password: Some(pw) } = &p.nodes[0].protocol else { panic!() };
    assert_eq!((u.as_str(), pw.as_str()), ("alice", "p@ss"));
    let Protocol::Socks { username: Some(u), .. } = &p.nodes[1].protocol else { panic!() };
    assert_eq!(u, "bob");
    assert!(matches!(&p.nodes[2].protocol, Protocol::Socks { username: None, password: None }));
    assert_eq!((p.nodes[2].host.as_str(), p.nodes[2].port), ("res.example", 1082));
}

#[test]
fn l9_clash_and_singbox() {
    let yaml = r#"
proxies:
  - {name: S5, type: socks5, server: 198.51.100.20, port: 1080, username: u, password: p, udp: true}
  - {name: S5T, type: socks5, server: s.example, port: 1080, tls: true}
  - {name: S5P, type: socks5, server: s.example, port: 1080, password: p}
  - {name: H, type: http, server: h.example, port: 3128, username: u, password: p}
  - {name: HT, type: http, server: h.example, port: 443, tls: true, sni: h.example}
  - name: SSH
    type: ssh
    server: ssh.example
    port: 2222
    username: root
    private-key: |
      -----BEGIN OPENSSH PRIVATE KEY-----
      b3BlbnNzaC1rZXk=
      -----END OPENSSH PRIVATE KEY-----
    host-key: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFQfk4TbePHHq9yF6To2tkibKw1qCmY7L/sGMu4isnzt"]
  - {name: SSHP, type: ssh, server: ssh.example, username: root, password: pw}
  - {name: SSHF, type: ssh, server: ssh.example, username: root, private-key: /root/.ssh/id_ed25519}
  - {name: SSHN, type: ssh, server: ssh.example, username: root}
"#;
    let p = parse(yaml).unwrap();
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["S5", "H", "HT", "SSH", "SSHP"], "{:?}", reasons(&p));
    let r = reasons(&p);
    for want in [
        ("S5T", "socks_tls_unsupported"),
        ("S5P", "invalid_credentials"),
        ("SSHF", "file_reference"),
        ("SSHN", "invalid_credentials"),
    ] {
        assert!(r.contains(&want), "{want:?} {r:?}");
    }
    let Protocol::Http { tls: None, username: Some(_), .. } = &p.nodes[1].protocol else { panic!() };
    let Protocol::Http { tls: Some(t), .. } = &p.nodes[2].protocol else { panic!() };
    assert_eq!(t.server_name, "h.example");
    let Protocol::Ssh { user, private_key: Some(k), host_key, password: None, .. } = &p.nodes[3].protocol else {
        panic!("{:?}", p.nodes[3].protocol)
    };
    assert!(user == "root" && k.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") && host_key.len() == 1);
    assert_eq!(p.nodes[3].port, 2222);
    // 不写端口的 SSH 用 22
    assert_eq!(p.nodes[4].port, 22);

    let json = r#"{"outbounds": [
        {"type": "socks", "tag": "S", "server": "198.51.100.20", "server_port": 1080, "version": "5", "username": "u", "password": "p"},
        {"type": "socks", "tag": "S4", "server": "198.51.100.20", "server_port": 1080, "version": "4a"},
        {"type": "http", "tag": "H", "server": "h.example", "server_port": 443,
         "tls": {"enabled": true, "server_name": "h.example"}},
        {"type": "ssh", "tag": "K", "server": "ssh.example", "user": "root",
         "private_key": ["-----BEGIN OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXk=", "-----END OPENSSH PRIVATE KEY-----"]},
        {"type": "ssh", "tag": "KF", "server": "ssh.example", "user": "root", "private_key_path": "/root/.ssh/id"}
    ], "endpoints": [
        {"type": "openvpn-client", "tag": "OV", "server": "198.51.100.30", "server_port": 1194},
        {"type": "openconnect", "tag": "OC", "server": "https://vpn.example"}
    ]}"#;
    let p = parse(json).unwrap();
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["S", "H", "K"], "{:?}", reasons(&p));
    let r = reasons(&p);
    for want in
        [("S4", "socks_version_unsupported"), ("KF", "file_reference"), ("OV", "ovpn_use_file"), ("OC", "oc_use_form")]
    {
        assert!(r.contains(&want), "{want:?} {r:?}");
    }
    let Protocol::Ssh { private_key: Some(k), .. } = &p.nodes[2].protocol else { panic!() };
    assert_eq!(k.lines().count(), 3);
    assert_eq!(p.nodes[2].port, 22);
}

/// 测试用的 PEM 块（解析只看格式，检查只看头尾）
fn pem(what: &str) -> String {
    format!("-----BEGIN {what}-----\nMIIB\n-----END {what}-----")
}

#[test]
fn l9_ovpn_account_file_with_several_remotes() {
    let text = format!(
        "# provider config\nclient\ndev tun\nproto udp\nremote vpn1.example 1194\nremote 198.51.100.31 443 tcp-client\n\
         remote vpn1.example 443 tcp # fallback\nremote VPN1.example ;same\nremote vpn1.example 1194 udp\n\
         remote-random\nresolv-retry infinite\nnobind\ncipher AES-256-GCM\nauth SHA512\nsetenv CLIENT_CERT 0\n\
         tun-mtu 1500\ntun-mtu-extra 32\nmssfix 0\npersist-key\npersist-tun\nreneg-sec 0\nping 15\nping-restart 0\n\
         ping-timer-rem\nremote-cert-tls server\nverify-x509-name \"C=US, CN=vpn1\"\nauth-user-pass\ncomp-lzo no\n\
         pull\nfast-io\nscript-security 2\nup /etc/openvpn/update-resolv-conf\ndown /etc/openvpn/update-resolv-conf\n\
         <ca>\n{}\n</ca>\nkey-direction 1\n<tls-auth>\n{}\n</tls-auth>\n",
        pem("CERTIFICATE"),
        pem("OpenVPN Static key V1")
    );
    let p = parse(&text).unwrap();
    assert_eq!(p.format, "ovpn");
    // 一份文件一个节点（一个会话）：同一个主机的其余入口留给引擎依次尝试（重复的去掉），别的主机的略过
    let names: Vec<&str> = p.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["vpn1.example"]);
    assert_eq!(reasons(&p), [("198.51.100.31 tcp/443", "ovpn_remote_unused")]);
    assert_eq!((p.nodes[0].host.as_str(), p.nodes[0].port), ("vpn1.example", 1194));
    let Protocol::Openvpn {
        network,
        remotes,
        ca: Some(_),
        username: Some(u),
        password: Some(pw),
        tls_wrap: Some(w),
        data_ciphers,
        data_ciphers_fallback,
        auth,
        verify_name,
        verify_name_type,
        mtu,
        mss_fix,
        compress,
        ..
    } = &p.nodes[0].protocol
    else {
        panic!("{:?}", p.nodes[0].protocol)
    };
    assert_eq!(network, "udp");
    assert_eq!(remotes, &[OvpnRemote { port: 443, network: "tcp".into() }]);
    // 账号留空，由 privd 用导入请求里的填上
    assert!(u.is_empty() && pw.is_empty());
    assert_eq!((w.mode.as_str(), w.direction.as_deref()), ("tls-auth", Some("client")));
    assert!(data_ciphers.is_empty());
    assert_eq!(data_ciphers_fallback.as_deref(), Some("AES-256-GCM"));
    assert_eq!(auth.as_deref(), Some("SHA512"));
    assert_eq!((verify_name.as_deref(), verify_name_type.as_deref()), (Some("C=US, CN=vpn1"), Some("subject")));
    assert_eq!((*mtu, *mss_fix, compress.as_deref()), (Some(1500), None, Some("lzo-no")));
}

#[test]
fn l9_ovpn_certificate_file_with_inline_account() {
    let text = format!(
        "client\ndev tun0\nremote vpn.example\nport 1195\nproto tcp\ndata-ciphers aes-256-gcm:BF-CBC:chacha20-poly1305\n\
         cipher BF-CBC\ncompress stub-v2\npeer-fingerprint AB:{}\n<ca>\n{}\n</ca>\n<cert>\n{}\n</cert>\n<key>\n{}\n</key>\n\
         <tls-crypt>\n{}\n</tls-crypt>\n<auth-user-pass>\nalice\ns3cret\n</auth-user-pass>\n",
        "CD:".repeat(30) + "EF",
        pem("CERTIFICATE"),
        pem("CERTIFICATE"),
        pem("PRIVATE KEY"),
        pem("OpenVPN Static key V1")
    );
    let p = parse(&text).unwrap();
    let n = only(&p);
    assert_eq!((n.name.as_str(), n.port), ("vpn.example", 1195));
    let Protocol::Openvpn {
        network,
        cert: Some(_),
        key: Some(_),
        username: Some(u),
        password: Some(pw),
        tls_wrap: Some(w),
        data_ciphers,
        data_ciphers_fallback: None,
        compress,
        peer_fingerprint,
        ..
    } = &n.protocol
    else {
        panic!("{:?}", n.protocol)
    };
    assert_eq!((network.as_str(), u.as_str(), pw.as_str()), ("tcp", "alice", "s3cret"));
    assert_eq!((w.mode.as_str(), w.direction.as_deref()), ("tls-crypt", None));
    // 认不出的算法去掉；不支持的 cipher 不做回退
    assert_eq!(data_ciphers, &["AES-256-GCM", "CHACHA20-POLY1305"]);
    assert_eq!(compress.as_deref(), Some("stub-v2"));
    assert_eq!(peer_fingerprint, &[format!("ab{}ef", "cd".repeat(30))]);
}

#[test]
fn l9_ovpn_files_that_are_skipped() {
    let base = |extra: &str| {
        format!("client\ndev tun\nremote vpn.example 1194\n{extra}\n<ca>\n{}\n</ca>\n", pem("CERTIFICATE"))
    };
    let reason = |text: String| {
        let p = parse(&text).unwrap();
        assert!(p.nodes.is_empty(), "{text}");
        assert_eq!(p.skipped.len(), 1, "{:?}", reasons(&p));
        p.skipped[0].reason.clone()
    };
    for (extra, want) in [
        ("auth-user-pass\ndev tap", "ovpn_tap_unsupported"),
        ("auth-user-pass\ndev-type tap", "ovpn_tap_unsupported"),
        ("secret static.key", "ovpn_static_key_unsupported"),
        ("auth-user-pass\ncomp-lzo", "ovpn_compression_unsupported"),
        ("auth-user-pass\ncomp-lzo yes", "ovpn_compression_unsupported"),
        ("auth-user-pass\ncompress lz4-v2", "ovpn_compression_unsupported"),
        ("auth-user-pass\nstatic-challenge \"Enter PIN\" 1", "ovpn_challenge_unsupported"),
        ("auth-user-pass\nhttp-proxy 10.0.0.1 8080", "ovpn_option_unsupported:http-proxy"),
        ("auth-user-pass\npkcs11-providers /usr/lib/p11.so", "ovpn_option_unsupported:pkcs11-providers"),
        ("auth-user-pass\nremote-cert-tls client", "ovpn_option_unsupported:remote-cert-tls"),
        ("auth-user-pass\nca /etc/openvpn/ca.crt", "file_reference"),
        ("auth-user-pass\ntls-auth ta.key 1", "file_reference"),
        ("auth-user-pass\ndata-ciphers BF-CBC:DES-CBC", "ovpn_cipher_unsupported"),
        ("auth-user-pass\nauth MD5", "ovpn_cipher_unsupported"),
        ("auth-user-pass\nproto udp-server", "ovpn_option_unsupported:proto udp-server"),
        // 既没有客户端证书也没有账号
        ("", "invalid_credentials"),
    ] {
        assert_eq!(reason(base(extra)), want, "{extra}");
    }
    // 没有 CA 也没有指纹
    let p = parse("client\ndev tun\nremote vpn.example\nauth-user-pass\n").unwrap();
    assert_eq!(reasons(&p), [("openvpn", "invalid_credentials")]);
    // 内嵌块没有结尾
    let p = parse("client\ndev tun\nremote vpn.example\nauth-user-pass\n<ca>\nxx\n").unwrap();
    assert_eq!(reasons(&p), [("openvpn", "ovpn_option_unsupported:ca")]);
    // 只有 remote、看不出是 .ovpn 的文字照旧认不出
    assert_eq!(parse("remote vpn.example 1194").unwrap_err(), "unknown_format");
}

/// D124：交给 Xray 的写法（分享链接、vmess JSON）
#[test]
fn xray_share_links() {
    use crate::model::KcpMask;
    use crate::xray::b64url_encode;
    use serde_json::json;
    let pct = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    // XHTTP + TLS：extra 里的 Host 头挪到 host，只给服务端用的选项去掉；ALPN 只有 h3 时经 UDP 连服务器
    let extra = json!({"headers": {"Host": "cdn.example", "User-Agent": "x"}, "xPaddingBytes": "100-1000",
        "xmux": {"maxConcurrency": "16-32"}, "scStreamUpServerSecs": "20-80"});
    let l = format!(
        "vless://u@1.2.3.4:443?security=tls&type=xhttp&path=%2Fxh&mode=packet-up&alpn=h3&sni=sni.example&extra={}#XH",
        pct(&extra.to_string())
    );
    let n = only(&parse(&l).unwrap()).clone();
    let Some(Transport::Xhttp { path, host, mode, extra }) = n.protocol.transport() else { panic!("{n:?}") };
    assert_eq!((path.as_str(), host.as_deref(), mode.as_str()), ("/xh", Some("cdn.example"), "packet-up"));
    assert_eq!(extra.keys().collect::<Vec<_>>(), ["headers", "xPaddingBytes", "xmux"]);
    assert_eq!(extra["headers"], json!({"User-Agent": "x"}));
    assert!(n.protocol.xray() && n.protocol.xray_udp());
    assert_eq!(n.protocol.tls().unwrap().server_name, "sni.example");
    // 认不出的选项、上下行分开、坏的 JSON、认不出的 mode 都跳过
    let skip1 = |l: String| reasons(&parse(&l).unwrap()).first().map(|r| r.1.to_string()).unwrap_or_default();
    let base = "vless://u@1.2.3.4:443?security=tls&type=xhttp";
    assert_eq!(skip1(format!("{base}&extra={}#A", pct(r#"{"foo":1}"#))), "xhttp_option_unsupported:foo");
    assert_eq!(
        skip1(format!("{base}&extra={}#A", pct(r#"{"downloadSettings":{}}"#))),
        "xhttp_download_split_unsupported"
    );
    assert_eq!(skip1(format!("{base}&extra=%7Bx#A")), "xhttp_option_invalid");
    assert_eq!(skip1(format!("{base}&mode=fast#A")), "xhttp_mode_unsupported:fast");
    // 取值 Xray 不认的、只有 packet-up 能用的：一个这样的节点会让整份 Xray 配置过不了预校验，导入时就跳过
    assert_eq!(
        skip1(format!("{base}&extra={}#A", pct(r#"{"scMaxEachPostBytes":"0-1000"}"#))),
        "xhttp_option_unsupported:scMaxEachPostBytes"
    );
    assert_eq!(
        skip1(format!("{base}&extra={}#A", pct(r#"{"uplinkHTTPMethod":"GET"}"#))),
        "xhttp_option_unsupported:uplinkHTTPMethod"
    );
    assert!(reasons(
        &parse(&format!("{base}&mode=packet-up&extra={}#A", pct(r#"{"uplinkHTTPMethod":"GET"}"#))).unwrap()
    )
    .is_empty());
    // finalmask 只接 mKCP 的
    assert_eq!(skip1(format!("{base}&fm={}#A", pct(r#"{"tcp":[{"type":"fragment"}]}"#))), "finalmask_unsupported");

    // 不带 TLS、Encryption 的 VLESS 交给 Xray 时跳过（Xray v26.11.9 拒绝）；走隧道程序的（WebSocket）照旧导入
    assert_eq!(skip1("vless://u@1.2.3.4:443?type=xhttp&path=%2Fx#P".to_string()), "xray_plaintext");
    assert_eq!(skip1("vless://u@1.2.3.4:443?type=kcp#P".to_string()), "xray_plaintext");
    assert!(reasons(&parse("vless://u@1.2.3.4:443?type=ws&path=%2Fw#P").unwrap()).is_empty());

    // 不校验证书：没有证书哈希的跳过，有的按哈希校验；指纹换成 Xray 认的
    let h = "AB:".repeat(31) + "AB";
    assert_eq!(skip1("trojan://p@1.2.3.4:443?type=xhttp&allowInsecure=1#T".to_string()), "xray_tls_insecure");
    let p = parse(&format!(
        "trojan://p@1.2.3.4:443?type=xhttp&allowInsecure=1&pcs={}&vcn=A.example&fp=chrome_psk#T",
        pct(&h)
    ))
    .unwrap();
    let t = only(&p).protocol.tls().unwrap().clone();
    assert!(!t.insecure);
    assert_eq!(t.cert_sha256, ["ab".repeat(32)]);
    assert_eq!((t.verify_names.as_slice(), t.fingerprint.as_str()), (&["a.example".to_string()][..], "chrome"));
    assert_eq!(skip1("trojan://p@1.2.3.4:443?type=xhttp&pcs=abcd#T".to_string()), "cert_sha256_invalid");
    // TCP + TLS 带证书哈希的也交给 Xray（sing-box 不能按哈希校验）；AnyTLS 不交给 Xray，哈希去掉
    let p = parse(&format!("trojan://p@1.2.3.4:443?pcs={}#T", "ab".repeat(32))).unwrap();
    assert!(only(&p).protocol.xray());
    let p = parse(&format!("anytls://p@1.2.3.4:443?pcs={}#A", "ab".repeat(32))).unwrap();
    assert!(!only(&p).protocol.xray() && only(&p).protocol.tls().unwrap().cert_sha256.is_empty());
    // 开 ECH 时 Xray 只能用 chrome、firefox
    let ech = crate::ech::tests::REAL.to_string();
    let p = parse(&format!("vless://u@1.2.3.4:443?security=tls&type=xhttp&fp=safari&ech={}#E", pct(&ech))).unwrap();
    assert_eq!(only(&p).protocol.tls().unwrap().fingerprint, "chrome");
    let p = parse(&format!("vless://u@1.2.3.4:443?security=tls&type=xhttp&fp=firefox&ech={}#E", pct(&ech))).unwrap();
    assert_eq!(only(&p).protocol.tls().unwrap().fingerprint, "firefox");

    // REALITY + XHTTP，spx、pqv
    let pqv = b64url_encode(&[3u8; 1952]);
    let l = format!(
        "vless://u@1.2.3.4:443?security=reality&type=xhttp&pbk=K&sid=ab&sni=r.example&fp=qq&spx=%2Fs&pqv={pqv}#R"
    );
    let pr = parse(&l).unwrap();
    let Protocol::VlessReality { transport, spider_x, mldsa65_verify, fingerprint, .. } = &only(&pr).protocol else {
        panic!()
    };
    assert!(matches!(transport, Transport::Xhttp { .. }));
    assert_eq!(
        (spider_x.as_deref(), mldsa65_verify.as_deref(), fingerprint.as_str()),
        (Some("/s"), Some(pqv.as_str()), "qq")
    );
    // 不交给 Xray 的 REALITY 节点去掉 spx、pqv
    let l = format!("vless://u@1.2.3.4:443?security=reality&type=tcp&pbk=K&sni=r.example&spx=%2Fs&pqv={pqv}#R");
    let Protocol::VlessReality { spider_x: None, mldsa65_verify: None, .. } = &only(&parse(&l).unwrap()).protocol
    else {
        panic!()
    };

    // VLESS Encryption：不带 TLS 也算加密，Vision 照用
    let enc = format!("mlkem768x25519plus.native.0rtt.{}", b64url_encode(&[9u8; 32]));
    let p = parse(&format!("vless://u@1.2.3.4:443?encryption={enc}&flow=xtls-rprx-vision&type=tcp#V")).unwrap();
    let n = only(&p);
    let Protocol::Vless { encryption: Some(e), tls: None, flow: Some(_), .. } = &n.protocol else { panic!() };
    assert_eq!(e, &enc);
    assert!(n.protocol.xray() && n.protocol.encrypted() && !n.protocol.xray_udp());

    // mKCP：v2rayN 的 vmess JSON（type 是头的类型，path 是 seed），换算成 finalmask
    let j = br#"{"ps":"K","add":"1.2.3.4","port":"9000","id":"x","aid":"0","net":"kcp","type":"wechat-video","path":"s33d"}"#;
    let p = parse(&format!("vmess://{}", b64::encode(j))).unwrap();
    let Some(Transport::Kcp { masks, .. }) = only(&p).protocol.transport() else { panic!() };
    assert_eq!(
        masks,
        &[
            KcpMask { kind: "header-wechat".into(), password: None },
            KcpMask { kind: "mkcp-aes128gcm".into(), password: Some("s33d".into()) }
        ]
    );
    assert!(only(&p).protocol.xray_udp());
    // 链接：headerType、seed；或者 v26 的 fm（VLESS 要带 Encryption，不带的 Xray 拒绝）
    let p = parse(&format!("vless://u@1.2.3.4:9000?type=kcp&headerType=none&encryption={}#K", pct(&enc))).unwrap();
    let Some(Transport::Kcp { masks, .. }) = only(&p).protocol.transport() else { panic!() };
    assert_eq!(masks, &[KcpMask { kind: "mkcp-original".into(), password: None }]);
    let fm = r#"{"udp":[{"type":"header-dtls"},{"type":"salamander","settings":{"password":"pw"}}]}"#;
    let p = parse(&format!("vless://u@1.2.3.4:9000?type=mkcp&fm={}&encryption={}#K", pct(fm), pct(&enc))).unwrap();
    let Some(Transport::Kcp { masks, .. }) = only(&p).protocol.transport() else { panic!() };
    assert_eq!(masks[1], KcpMask { kind: "salamander".into(), password: Some("pw".into()) });
    assert_eq!(
        skip1(format!("vless://u@1.2.3.4:9000?type=kcp&headerType=dns&encryption={}#K", pct(&enc))),
        "kcp_header_unsupported:dns"
    );
    assert_eq!(
        skip1(format!(
            "vless://u@1.2.3.4:9000?type=kcp&fm={}&encryption={}#K",
            pct(r#"{"udp":[{"type":"xicmp"}]}"#),
            pct(&enc)
        )),
        "kcp_mask_unsupported:xicmp"
    );
    // vmess JSON 的 xhttp：type 是 mode
    let j = br#"{"ps":"X","add":"1.2.3.4","port":"443","id":"x","aid":"0","net":"xhttp","type":"stream-one","path":"/p","host":"h.example","tls":"tls"}"#;
    let p = parse(&format!("vmess://{}", b64::encode(j))).unwrap();
    let Some(Transport::Xhttp { mode, path, host, .. }) = only(&p).protocol.transport() else { panic!() };
    assert_eq!((mode.as_str(), path.as_str(), host.as_deref()), ("stream-one", "/p", Some("h.example")));
}

/// D124：Clash（mihomo v1.19.35）的 xhttp-opts、mkcp-opts、http-opts、encryption、证书指纹
#[test]
fn xray_clash() {
    use crate::xray::b64url_encode;
    let enc = format!("mlkem768x25519plus.xorpub.1rtt.{}", b64url_encode(&[9u8; 32]));
    let y = format!(
        r#"
proxies:
  - {{name: XH, type: vless, server: 1.2.3.4, port: 443, uuid: u, tls: true, servername: s.example, network: xhttp,
      xhttp-opts: {{path: /x, host: h.example, mode: stream-up, headers: {{User-Agent: ua}}, x-padding-bytes: "100-1000",
      no-grpc-header: true, uplink-http-method: PUT, reuse-settings: {{max-connections: "4", h-keep-alive-period: 30}},
      max-receive-buffer-per-stream: 1024}}}}
  - {{name: DL, type: vless, server: 1.2.3.4, port: 443, uuid: u, tls: true, network: xhttp, xhttp-opts: {{download-settings: {{path: /d}}}}}}
  - {{name: K, type: vmess, server: 1.2.3.4, port: 9000, uuid: u, alterId: 0, cipher: auto, network: kcp,
      mkcp-opts: {{header: srtp, seed: sd, mtu: 1350, tti: 20, congestion: true, read-buffer: 2}}}}
  - {{name: H, type: vmess, server: 1.2.3.4, port: 80, uuid: u, alterId: 0, cipher: auto, network: http,
      http-opts: {{method: GET, path: [/a, /b], headers: {{Host: [a.example], Connection: [keep-alive]}}}}}}
  - {{name: HP, type: vmess, server: 1.2.3.4, port: 80, uuid: u, alterId: 0, cipher: auto, network: http,
      http-opts: {{method: POST}}}}
  - {{name: E, type: vless, server: 1.2.3.4, port: 443, uuid: u, encryption: "{enc}", flow: xtls-rprx-vision}}
  - {{name: PIN, type: trojan, server: 1.2.3.4, port: 443, password: p, skip-cert-verify: true, fingerprint: "{}"}}
  - {{name: INS, type: trojan, server: 1.2.3.4, port: 443, password: p, network: xhttp, skip-cert-verify: true}}
"#,
        "AB".repeat(32)
    );
    let p = parse(&y).unwrap();
    let r = reasons(&p);
    assert!(r.contains(&("DL", "xhttp_download_split_unsupported")), "{r:?}");
    assert!(r.contains(&("HP", "tcp_http_method_unsupported")), "{r:?}");
    assert!(r.contains(&("INS", "xray_tls_insecure")), "{r:?}");
    let by = |name: &str| p.nodes.iter().find(|n| n.name == name).unwrap_or_else(|| panic!("{name} {r:?}"));
    let Some(Transport::Xhttp { path, host, mode, extra }) = by("XH").protocol.transport() else { panic!() };
    assert_eq!((path.as_str(), host.as_deref(), mode.as_str()), ("/x", Some("h.example"), "stream-up"));
    assert_eq!(
        serde_json::to_value(extra).unwrap(),
        serde_json::json!({"headers": {"User-Agent": "ua"}, "xPaddingBytes": "100-1000", "noGRPCHeader": true,
            "uplinkHTTPMethod": "PUT", "xmux": {"maxConnections": "4", "hKeepAlivePeriod": 30}})
    );
    let Some(Transport::Kcp { masks, mtu, tti, congestion, .. }) = by("K").protocol.transport() else { panic!() };
    assert_eq!(masks.iter().map(|m| m.kind.as_str()).collect::<Vec<_>>(), ["header-srtp", "mkcp-aes128gcm"]);
    assert_eq!((*mtu, *tti, *congestion), (Some(1350), Some(20), true));
    assert_eq!(
        by("H").protocol.transport(),
        Some(&Transport::TcpHttp { path: vec!["/a".into(), "/b".into()], host: vec!["a.example".into()] })
    );
    let Protocol::Vless { encryption: Some(e), .. } = &by("E").protocol else { panic!() };
    assert_eq!(e, &enc);
    let pin = by("PIN").protocol.tls().unwrap();
    assert!(!pin.insecure && pin.cert_sha256 == ["ab".repeat(32)] && by("PIN").protocol.xray());
}
