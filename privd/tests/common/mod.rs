//! 测试用：从一个随机种子构造一份合法的数据模型。

#![allow(dead_code)]

use privd::model::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 简单的 xorshift，保证同一个种子得到同一份模型。
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15 | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
    pub fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

fn public_v4(r: &mut Rng) -> IpAddr {
    // 第一个字节取 11..=99、101..=126，避开私有、共享、回环等地址
    let mut a = r.range(11, 125) as u8;
    if a == 100 {
        a = 101;
    }
    IpAddr::V4(Ipv4Addr::new(a, r.below(256) as u8, r.below(256) as u8, r.range(1, 254) as u8))
}

fn public_v6(r: &mut Rng) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, r.below(65536) as u16, 0, 0, 0, 0, r.range(1, 65535) as u16))
}

/// `mask-tunnel generate ech-keypair cdn-ech.test` 生成的 ECHConfigList
pub const ECH_CONFIG: &str =
    "AEf+DQBDAAAgACDjNS7WY0MN9/lzuNBNPjkvRn2ElRRajfVdXp+UN18sWgAMAAEAAQABAAIAAQADAAxjZG4tZWNoLnRlc3QAAA==";

/// 第三批协议（D121）的测试材料：测试专用、不连任何真实服务器的 CA、客户端证书和密钥、tls-crypt 密钥、SSH 密钥
pub const OVPN_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIUHb7ND9/aSvU8Exo6QDnw7lUTV54wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMdGVzdC1vdnBuLWNhMCAXDTI2MTIxNDE5MDcwMloYDzIxMjYx
MTIwMTkwNzAyWjAXMRUwEwYDVQQDDAx0ZXN0LW92cG4tY2EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAATnE7WNQv/FbQKJ/JUAYnHwOYGe2LtnSOf5ZUrSlX5GFgid
nJkfCPayVBH+T9MFxOrj43U+Hbw2XGHoS1l6BtPgo1MwUTAdBgNVHQ4EFgQUXQqL
BYcRwL134aqPU04HPd8PUUYwHwYDVR0jBBgwFoAUXQqLBYcRwL134aqPU04HPd8P
UUYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiA5Ly6ksF+I+Bbh
nGBgcd5IIsovyquZyaNfPgXD7BZ11AIhAJXnMdCUybRnNb0E935J0P+B4QZyRObe
iLEk8eeRGG1b
-----END CERTIFICATE-----\n";
pub const OVPN_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBJDCBzAIUFWptI0SSgXU4l59lPoKgt9dzjaUwCgYIKoZIzj0EAwIwFzEVMBMG
A1UEAwwMdGVzdC1vdnBuLWNhMCAXDTI2MTIxNDE5MDcwMloYDzIxMjYxMTIwMTkw
NzAyWjASMRAwDgYDVQQDDAdjbGllbnQxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD
QgAEEVDrLrtAQdYJuDnH/yRGXj6UUnsKzbBvvJjYO4IhC2fiSXoHv8tn3H4FhXGx
uFFhAQhq6VGQptOB0Y1aUKf4GjAKBggqhkjOPQQDAgNHADBEAiBd1pGdUh8fhKti
ZXpb4JP/cL6IWhwPcUhxrg5fjkNqMwIgdeAcepoBgUoHtV+2I3Sh7Idwq2ylCgRI
AzB9JpyIDZU=
-----END CERTIFICATE-----\n";
pub const OVPN_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgj2Nldh8F3cRXBS/T
SR1QX1eJYlQSF0JpySwJDixGVk+hRANCAAQRUOsuu0BB1gm4Ocf/JEZePpRSewrN
sG+8mNg7giELZ+JJege/y2fcfgWFcbG4UWEBCGrpUZCm04HRjVpQp/ga
-----END PRIVATE KEY-----\n";
pub const OVPN_TLS_KEY: &str = "-----BEGIN OpenVPN Static key V1-----
876e25e1256000e2fe621f1ceda2e59a
686f7e643bee3ca11fc18874bffa53a6
8f403959704d34d0181aa26742f62b0b
a1cdd220175ad3831c68e62b95a8147b
d336e96d026002bf813a2d71b1524cb9
cb52ea06e4887bdb23bd13e5c865a66f
142f5e651415356030cf20157c352160
5d8c7d2e92cbba2a9056edcd708e0281
50e12b19301a7721b59d36ce5e55c3f3
0d207909202904c07b3d6c4ed08be9d7
bfd0f5eeef7b61659d2e9f134f8e159d
eded27b76212bafc5cb177ad6d8bcf27
6d04cd69fae813ff834c487b549ded28
897bcde8e26c20e3740e40a8be40c2c5
6f9b88eed6b0259ed2f9c986590d66b4
04a4f6846d3b4f92009d6ecb49064860
-----END OpenVPN Static key V1-----\n";
pub const SSH_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIO7J3kIuhgdtNLBv3KorOQskUIDK+2KkmO2efzV+Srtr
-----END PRIVATE KEY-----\n";
pub const SSH_HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFQfk4TbePHHq9yF6To2tkibKw1qCmY7L/sGMu4isnzt";

fn protocol(r: &mut Rng) -> Protocol {
    match r.below(7) {
        // 第三批协议里能做第一跳的（D121）
        6 => l9_l3_protocol(r),
        // 第二批协议（D120）
        5 => l4_protocol(r),
        0 => Protocol::shadowsocks("2022-blake3-aes-128-gcm", "FDKK41s5QDHiFBfdDFmyCA=="),
        1 => {
            let grpc = r.coin();
            Protocol::VlessReality {
                encryption: None,
                mldsa65_verify: None,
                spider_x: None,
                uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                // Vision 只和 TCP 一起用
                flow: (!grpc && r.coin()).then(|| "xtls-rprx-vision".into()),
                server_name: "www.example.com".into(),
                public_key: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into(),
                short_id: "0123456789abcdef".into(),
                fingerprint: "chrome".into(),
                transport: if grpc { Transport::Grpc { service_name: "g".into() } } else { Transport::Tcp },
            }
        }
        // 第一批协议（D116）：防火墙上都是 TCP
        3 => {
            let fingerprint = ["chrome", "firefox", "random"][r.below(3) as usize];
            let tls = Tls {
                cert_sha256: vec![],
                verify_names: vec![],
                server_name: "www.example.com".into(),
                alpn: if r.coin() { vec!["h2".into(), "http/1.1".into()] } else { vec![] },
                fingerprint: fingerprint.into(),
                insecure: r.coin(),
                certificate: None,
                // ECH（D117）：用 firefox 指纹的节点开着（不多抽随机数，别的种子生成的模型不变）
                ech: (fingerprint == "firefox").then(|| privd::model::Ech {
                    config: ECH_CONFIG.into(),
                    query_name: Some("cdn-ech.example.com".into()),
                }),
            };
            let transport = match r.below(4) {
                0 => Transport::Tcp,
                1 => Transport::Ws {
                    path: "/ws".into(),
                    host: r.coin().then(|| "cdn.example.com".into()),
                    early_data: r.coin().then_some(2048),
                },
                2 => Transport::Grpc { service_name: "svc".into() },
                _ => Transport::Httpupgrade { path: "/up".into(), host: r.coin().then(|| "cdn.example.com".into()) },
            };
            match r.below(3) {
                0 => Protocol::Trojan { password: "trojan-password".into(), tls, transport },
                1 => Protocol::Vmess {
                    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                    security: ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"][r.below(5) as usize].into(),
                    tls: r.coin().then_some(tls),
                    transport,
                },
                _ => {
                    let vision = transport.is_tcp() && r.coin();
                    Protocol::Vless {
                        encryption: None,
                        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                        flow: vision.then(|| "xtls-rprx-vision".into()),
                        tls: (vision || r.coin()).then_some(tls),
                        transport,
                    }
                }
            }
        }
        2 => {
            let lo = r.range(20000, 30000) as u16;
            Protocol::Hysteria2 {
                password: "hy2-password".into(),
                server_name: "hy2.example.com".into(),
                obfs_password: r.coin().then(|| "obfs-password".into()),
                hop_ports: r.coin().then(|| format!("{lo}:{}", lo + r.range(0, 5000) as u16)),
                certificate: None,
                insecure: r.coin(),
            }
        }
        _ => Protocol::Wireguard {
            private_key: "YNXtAzepDqRv9H52osJVDQnznT5AL11eVX/Rs9BIA2A=".into(),
            peer_public_key: "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=".into(),
            pre_shared_key: r.coin().then(|| "31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM=".into()),
            local_address: vec!["10.7.0.2/32".into()],
            mtu: r.coin().then_some(1380),
            awg: None,
        },
    }
}

/// 交给 Xray 的节点（D124）：XHTTP、mKCP、TCP 上的 HTTP 伪装，证书哈希（任何传输），REALITY 和 XHTTP、ML-DSA-65，
/// VLESS Encryption（也和 Vision 一起），ECH，固定的证书
fn xray_protocol(r: &mut Rng) -> Protocol {
    let uuid = || "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
    const ENC: &str = "mlkem768x25519plus.native.0rtt.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    // ECH 只配 chrome、firefox（D117、D124）
    let tls = |r: &mut Rng, pins: bool| {
        let ech = r.below(4) == 0;
        Tls {
            cert_sha256: if pins { vec!["ab".repeat(32)] } else { vec![] },
            verify_names: if pins && r.coin() { vec!["origin.example.com".into()] } else { vec![] },
            server_name: "www.example.com".into(),
            alpn: if r.coin() { vec!["h2".into()] } else { vec![] },
            fingerprint: if ech { "firefox" } else { ["chrome", "firefox", "safari", "ios"][r.below(4) as usize] }
                .into(),
            insecure: false,
            certificate: r.below(4).eq(&0).then(|| OVPN_CA.to_string()),
            ech: ech.then(|| privd::model::Ech { config: ECH_CONFIG.into(), query_name: None }),
        }
    };
    let xhttp = |r: &mut Rng| {
        let mut extra = std::collections::BTreeMap::new();
        if r.coin() {
            extra.insert("xPaddingBytes".to_string(), serde_json::json!("100-1000"));
        }
        if r.coin() {
            extra.insert("xmux".to_string(), serde_json::json!({ "maxConcurrency": "16-32", "hKeepAlivePeriod": 30 }));
        }
        Transport::Xhttp {
            path: "/xh".into(),
            host: r.coin().then(|| "cdn.example.com".into()),
            mode: ["auto", "packet-up", "stream-up", "stream-one"][r.below(4) as usize].into(),
            extra,
        }
    };
    // 证书哈希接在 sing-box 也有的传输上
    let plain = |r: &mut Rng| match r.below(4) {
        0 => Transport::Tcp,
        1 => Transport::Ws { path: "/ws".into(), host: r.coin().then(|| "cdn.example.com".into()), early_data: None },
        2 => Transport::Grpc { service_name: "svc".into() },
        _ => Transport::Httpupgrade { path: "/up".into(), host: None },
    };
    match r.below(8) {
        0 => Protocol::Vless {
            encryption: r.coin().then(|| ENC.into()),
            uuid: uuid(),
            flow: None,
            tls: Some(tls(r, false)),
            transport: xhttp(r),
        },
        1 => Protocol::Vmess {
            uuid: uuid(),
            security: "auto".into(),
            tls: None,
            transport: Transport::Kcp {
                masks: if r.coin() { vec![KcpMask { kind: "header-wechat".into(), password: None }] } else { vec![] },
                mtu: r.coin().then_some(1350),
                tti: None,
                uplink_capacity: None,
                downlink_capacity: None,
                congestion: r.coin(),
            },
        },
        2 => Protocol::Trojan { password: "trojan-password".into(), tls: tls(r, true), transport: plain(r) },
        3 => Protocol::VlessReality {
            encryption: None,
            mldsa65_verify: r.coin().then(|| MLDSA65.to_string()),
            spider_x: r.coin().then(|| "/".into()),
            uuid: uuid(),
            flow: None,
            server_name: "www.example.com".into(),
            public_key: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into(),
            short_id: "0123456789abcdef".into(),
            fingerprint: "chrome".into(),
            transport: xhttp(r),
        },
        4 => Protocol::Vmess {
            uuid: uuid(),
            security: "aes-128-gcm".into(),
            tls: Some(tls(r, true)),
            transport: plain(r),
        },
        5 => {
            Protocol::Vless { encryption: None, uuid: uuid(), flow: None, tls: Some(tls(r, true)), transport: plain(r) }
        }
        // VLESS Encryption 加 Vision，不带 TLS（Encryption 自己加密）
        6 => Protocol::Vless {
            encryption: Some(ENC.into()),
            uuid: uuid(),
            flow: Some("xtls-rprx-vision".into()),
            tls: None,
            transport: Transport::Tcp,
        },
        _ => Protocol::Vless {
            encryption: None,
            uuid: uuid(),
            flow: None,
            tls: Some(tls(r, false)),
            transport: Transport::TcpHttp { path: vec!["/".into()], host: vec!["a.example.com".into()] },
        },
    }
}

/// ML-DSA-65 的公钥（REALITY 的 mldsa65Verify）：1952 字节，base64url
pub const MLDSA65: &str = include_str!("mldsa65.txt");

/// 第三批协议里能做第一跳的（D121）：OpenVPN（UDP 或 TCP，证书或账号，带或不带 tls-crypt）和 OpenConnect
fn l9_l3_protocol(r: &mut Rng) -> Protocol {
    if r.coin() {
        return Protocol::Openconnect {
            username: "oc-user".into(),
            password: "oc-password".into(),
            group: r.coin().then(|| "staff".into()),
            pin: r.coin().then(|| format!("sha256:{}", "ab".repeat(32))),
        };
    }
    let certs = r.coin();
    let account = !certs || r.coin();
    Protocol::Openvpn {
        network: if r.coin() { "udp".into() } else { "tcp".into() },
        // 同一个主机的其余入口（D121）：有时一个 TCP 的、一个 UDP 的
        remotes: match r.below(3) {
            0 => vec![OvpnRemote { port: 443, network: "tcp".into() }],
            1 => vec![OvpnRemote { port: 443, network: "tcp".into() }, OvpnRemote { port: 53, network: "udp".into() }],
            _ => vec![],
        },
        ca: Some(OVPN_CA.into()),
        peer_fingerprint: vec![],
        cert: certs.then(|| OVPN_CERT.into()),
        key: certs.then(|| OVPN_KEY.into()),
        username: account.then(|| "ovpn-user".into()),
        password: account.then(|| "ovpn-password".into()),
        verify_name: r.coin().then(|| "server".into()),
        verify_name_type: None,
        tls_wrap: match r.below(3) {
            0 => None,
            1 => Some(OvpnWrap { mode: "tls-crypt".into(), key: OVPN_TLS_KEY.into(), direction: None }),
            _ => Some(OvpnWrap { mode: "tls-auth".into(), key: OVPN_TLS_KEY.into(), direction: Some("client".into()) }),
        },
        data_ciphers: if r.coin() { vec!["AES-256-GCM".into(), "CHACHA20-POLY1305".into()] } else { vec![] },
        data_ciphers_fallback: r.coin().then(|| "AES-256-CBC".into()),
        auth: r.coin().then(|| "SHA256".into()),
        mtu: r.coin().then_some(1400),
        mss_fix: None,
        compress: match r.below(4) {
            0 => Some("lzo-no".into()),
            1 => Some("stub".into()),
            2 => Some("stub-v2".into()),
            _ => None,
        },
    }
}

/// 只做内层的协议（D121）：SOCKS5、HTTP 代理（可带 TLS）、SSH
fn inner_only_protocol(r: &mut Rng) -> Protocol {
    match r.below(3) {
        0 => {
            let account = r.coin();
            Protocol::Socks {
                username: account.then(|| "socks-user".into()),
                password: account.then(|| "socks-password".into()),
            }
        }
        1 => {
            let account = r.coin();
            Protocol::Http {
                username: account.then(|| "http-user".into()),
                password: account.then(|| "http-password".into()),
                tls: r.coin().then(|| Tls {
                    cert_sha256: vec![],
                    verify_names: vec![],
                    server_name: "proxy.example.com".into(),
                    alpn: vec![],
                    fingerprint: "chrome".into(),
                    insecure: false,
                    certificate: None,
                    ech: None,
                }),
            }
        }
        _ => {
            let key = r.coin();
            Protocol::Ssh {
                user: "tunnel".into(),
                password: (!key).then(|| "ssh-password".into()),
                private_key: key.then(|| SSH_KEY.into()),
                private_key_passphrase: None,
                host_key: if r.coin() { vec![SSH_HOST_KEY.into()] } else { vec![] },
            }
        }
    }
}

/// 第二批协议（D120）：TUIC、AnyTLS、Hysteria v1、Snell v4 和 v6、Shadowsocks 带插件或 ShadowTLS
fn l4_protocol(r: &mut Rng) -> Protocol {
    let ss =
        |plugin: Option<SsPlugin>, shadow_tls: Option<ShadowTls>, udp_over_tcp: Option<u8>| Protocol::Shadowsocks {
            method: "2022-blake3-aes-128-gcm".into(),
            password: "FDKK41s5QDHiFBfdDFmyCA==".into(),
            plugin,
            shadow_tls,
            udp_over_tcp,
        };
    match r.below(8) {
        0 => Protocol::Tuic {
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            password: "tuic-password".into(),
            server_name: "tuic.example.com".into(),
            alpn: if r.coin() { vec!["h3".into()] } else { vec![] },
            congestion_control: ["cubic", "new_reno", "bbr"][r.below(3) as usize].into(),
            udp_relay_mode: ["native", "quic"][r.below(2) as usize].into(),
            certificate: None,
            insecure: r.coin(),
        },
        1 => {
            let fingerprint = ["chrome", "firefox"][r.below(2) as usize];
            Protocol::Anytls {
                password: "anytls-password".into(),
                tls: Tls {
                    cert_sha256: vec![],
                    verify_names: vec![],
                    server_name: "anytls.example.com".into(),
                    alpn: vec![],
                    fingerprint: fingerprint.into(),
                    insecure: r.coin(),
                    certificate: None,
                    // AnyTLS 和 Trojan 共用 TLS 对象，ECH 也交给引擎检查
                    ech: (fingerprint == "firefox")
                        .then(|| privd::model::Ech { config: ECH_CONFIG.into(), query_name: None }),
                },
            }
        }
        2 => {
            let lo = r.range(20000, 30000) as u16;
            Protocol::Hysteria {
                auth: if r.coin() { "hy-auth".into() } else { String::new() },
                server_name: "hy.example.com".into(),
                alpn: vec![],
                obfs: r.coin().then(|| "hy-obfs".into()),
                up_mbps: r.range(1, 1000) as u32,
                down_mbps: r.range(1, 1000) as u32,
                hop_ports: r.coin().then(|| format!("{lo}:{}", lo + r.range(0, 5000) as u16)),
                certificate: None,
                insecure: r.coin(),
            }
        }
        3 => {
            let obfs = ["none", "http", "tls"][r.below(3) as usize];
            Protocol::Snell {
                version: 4,
                psk: "snell-psk-long-enough".into(),
                obfs: (obfs != "none").then(|| obfs.into()),
                obfs_host: (obfs != "none" && r.coin()).then(|| "www.example.com".into()),
                mode: None,
            }
        }
        4 => Protocol::Snell {
            version: 6,
            psk: "snell-psk-long-enough".into(),
            obfs: None,
            obfs_host: None,
            mode: r.coin().then(|| ["default", "unshaped", "unsafe-raw"][r.below(3) as usize].into()),
        },
        5 => ss(
            Some(SsPlugin::Obfs {
                mode: ["http", "tls"][r.below(2) as usize].into(),
                host: r.coin().then(|| "www.example.com".into()),
            }),
            None,
            r.coin().then_some(2),
        ),
        6 => ss(
            Some(SsPlugin::V2ray {
                tls: r.coin(),
                host: r.coin().then(|| "v2.example.com".into()),
                path: "/v2".into(),
                mux: r.coin(),
                certificate: None,
            }),
            None,
            None,
        ),
        _ => ss(
            None,
            Some(ShadowTls {
                password: "shadowtls-password".into(),
                server_name: "www.example.com".into(),
                fingerprint: "chrome".into(),
                certificate: None,
            }),
            r.coin().then(|| r.range(1, 2) as u8),
        ),
    }
}

pub fn model(seed: u64) -> Model {
    let r = &mut Rng::new(seed);

    let n_nodes = r.range(1, 6) as usize;
    let nodes: Vec<Node> = (0..n_nodes)
        .map(|i| {
            // 第一个地址一定是 IPv4（任何节点都可能被放进第一跳群组）
            let mut addresses = vec![public_v4(r)];
            for _ in 0..r.below(3) {
                addresses.push(if r.coin() { public_v4(r) } else { public_v6(r) });
            }
            addresses.dedup();
            Node {
                id: format!("n{i}"),
                name: format!("节点 {i}"),
                addresses,
                host: r.coin().then(|| format!("node{i}.example.com")),
                port: r.range(1, 65535) as u16,
                protocol: protocol(r),
                operator: r.coin().then(|| r.pick(&["cloudflare", "vultr", "hetzner"]).to_string()),
                exit_ipv6: r.coin(),
                renamed: false,
            }
        })
        .collect();

    let n_groups = r.range(1, 4) as usize;
    let groups: Vec<Group> = (0..n_groups)
        .map(|i| {
            let mut members: Vec<String> = Vec::new();
            for _ in 0..r.range(1, 3) {
                let id = format!("n{}", r.below(n_nodes as u64));
                if !members.contains(&id) {
                    members.push(id);
                }
            }
            let policy = *r.pick(&[Policy::Manual, Policy::Failover, Policy::Latency, Policy::Rotate]);
            // 手动策略有一半固定用某个成员（group_select）
            let selected = (policy == Policy::Manual && r.coin()).then(|| r.pick(&members).clone());
            Group {
                id: format!("g{i}"),
                name: format!("群组 {i}"),
                members,
                policy,
                selected,
                exit_countries: Vec::new(),
            }
        })
        .collect();

    let n_chains = r.range(1, 4) as usize;
    let chains: Vec<Chain> = (0..n_chains)
        .map(|i| Chain {
            id: format!("c{i}"),
            name: format!("线路 {i}"),
            hops: (0..r.range(1, 3)).map(|_| format!("g{}", r.below(n_groups as u64))).collect(),
            exit: None,
        })
        .collect();

    let chain_id = |r: &mut Rng| format!("c{}", r.below(n_chains as u64));
    let n_segs = r.range(1, 3) as u8;
    let segments: Vec<Segment> = (1..=n_segs)
        .map(|i| Segment {
            id: format!("s{i}"),
            index: i * 3,
            name: format!("网段 {i}"),
            chain: r.coin().then(|| chain_id(r)),
            mgmt: r.coin(),
        })
        .collect();

    // 三分之一的模型里有一个只做内层的节点（D121），在它自己的群组里，插在某条线路的第 2 跳及以后
    let (mut nodes, mut groups, mut chains) = (nodes, groups, chains);
    if r.below(3) == 0 {
        nodes.push(Node {
            id: "nin".into(),
            name: "inner".into(),
            addresses: vec![public_v4(r)],
            host: None,
            port: r.range(1, 65535) as u16,
            protocol: inner_only_protocol(r),
            operator: None,
            exit_ipv6: false,
            renamed: false,
        });
        groups.push(Group {
            id: "gin".into(),
            name: "inner".into(),
            members: vec!["nin".into()],
            policy: Policy::Failover,
            selected: None,
            exit_countries: Vec::new(),
        });
        let c = &mut chains[r.below(n_chains as u64) as usize];
        let at = r.range(1, c.hops.len() as u64) as usize;
        c.hops.insert(at, "gin".into());
    }

    // 四分之一的模型里有一个 Tailscale 节点（D86），在它自己的群组里，只用在一条线路上（一个引擎只能有一个
    // tailscale 端点）：一半做这条线路的最后一跳，一半做第一跳（第一跳一定声明了固定地址，内层一半声明了）
    if r.below(4) == 0 {
        let first = r.coin();
        // 内层也可能声明了固定地址（这时它照样只按声明的地址解析，连接经前一跳）
        let servers = if first || r.coin() {
            let mut v = vec![TsServer {
                host: "hs.example.net".into(),
                address: Ipv4Addr::new(203, 0, 113, r.range(1, 254) as u8),
                tcp_port: 443,
                stun_port: r.coin().then_some(3478),
            }];
            if r.coin() {
                v.push(TsServer {
                    host: "derp.example.net".into(),
                    address: Ipv4Addr::new(198, 51, 100, r.range(1, 254) as u8),
                    tcp_port: r.range(1, 65535) as u16,
                    stun_port: Some(r.range(1, 65535) as u16),
                });
            }
            v
        } else {
            vec![]
        };
        nodes.push(Node {
            id: "nts".into(),
            name: "tailnet".into(),
            addresses: vec![],
            host: Some("hs.example.net".into()),
            port: 443,
            protocol: Protocol::Tailscale {
                control_url: "https://hs.example.net".into(),
                auth_key: "hskey-auth-0123456789abcdef".into(),
                exit_node: Some(if r.coin() { "exit-1".into() } else { "100.64.0.7".into() }),
                hostname: r.coin().then(|| "router".into()),
                servers,
            },
            operator: None,
            exit_ipv6: false,
            renamed: false,
        });
        groups.push(Group {
            id: "gts".into(),
            name: "tailnet".into(),
            members: vec!["nts".into()],
            policy: Policy::Failover,
            selected: None,
            exit_countries: Vec::new(),
        });
        let c = &mut chains[r.below(n_chains as u64) as usize];
        if first {
            c.hops.insert(0, "gts".into());
        } else {
            c.hops.push("gts".into());
        }
    }

    // 三分之一的模型里有 1–2 个交给 Xray 的节点（D124），放进已有的群组（第一跳、后面的跳都可能，和别的成员混在一起）。
    // 用另一个随机数序列：别的种子生成的模型其余部分不变
    let rx = &mut Rng::new(seed ^ 0x5852_4159_0000_0000);
    if rx.below(3) == 0 {
        for k in 0..rx.range(1, 3) {
            let id = format!("nx{k}");
            let mut addresses = vec![public_v4(rx)];
            if rx.coin() {
                addresses.push(public_v6(rx));
            }
            nodes.push(Node {
                id: id.clone(),
                name: format!("xray {k}"),
                addresses,
                host: rx.coin().then(|| format!("x{k}.example.com")),
                port: rx.range(1, 65535) as u16,
                protocol: xray_protocol(rx),
                operator: None,
                exit_ipv6: rx.coin(),
                renamed: false,
            });
            let g = rx.below(groups.len() as u64) as usize;
            groups[g].members.push(id);
        }
    }

    // 成员都只经 UDP 连服务器的跳不放在成员都只转发 TCP 的跳后面（D121 的 udp_hop_after_tcp_only）：去掉这样的跳。
    // 只有部分成员这样的留着（udp_hop_after_tcp_member 是警告）
    for c in &mut chains {
        let mut kept: Vec<String> = Vec::new();
        for h in std::mem::take(&mut c.hops) {
            let members = |g: &str| groups.iter().find(|x| x.id == g).map(|g| g.members.clone()).unwrap_or_default();
            let proto = |n: &String| &nodes.iter().find(|x| &x.id == n).unwrap().protocol;
            let all = |g: &str, f: &dyn Fn(&Protocol) -> bool| {
                let m = members(g);
                !m.is_empty() && m.iter().all(|n| f(proto(n)))
            };
            let prev_tcp_only = kept.last().is_some_and(|k| all(k, &|p| !p.carries_udp()));
            if !(prev_tcp_only && all(&h, &|p| p.dials_udp())) {
                kept.push(h);
            }
        }
        c.hops = kept;
    }

    Model {
        nodes,
        groups,
        chains,
        exit_mode: ExitMode { mode: if r.coin() { Mode::Global } else { Mode::PerSegment }, active: chain_id(r) },
        segments,
        system_chain: chain_id(r),
        ula_prefix: r.coin().then(|| "fdaa:bbbb:cccc::/48".into()),
        uplinks: vec!["eth0".into()],
        remote_dns: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        probe_url: "https://cp.cloudflare.com/generate_204".into(),
        echo_url: r.coin().then(|| "http://192.0.2.20:8080/ip".into()),
        subscriptions: vec![],
        uplink_macs: Default::default(),
        uplink_addr: Default::default(),
        wifi_networks: vec![],
        lockdown: r.coin(),
        // 一半的模型有 1–3 条分流规则（D99），各指向随便一条线路（可能就是当前线路）
        split_rules: split_rules(r, n_chains),
        auto_update: privd::model::AutoUpdate { security: r.below(2) == 1 },
        devices: devices(r, n_chains),
    }
}

/// 一半的模型有 1–3 台起了名字、拉黑了或者指定了线路的设备（D131、D148）。什么都没记的不合法，不会生成
fn devices(r: &mut Rng, n_chains: usize) -> Vec<privd::model::Device> {
    if r.coin() {
        return vec![];
    }
    (0..r.range(1, 3))
        .map(|i| {
            let name = r.coin().then(|| format!("device {i}"));
            let line = r.coin().then(|| privd::model::DeviceLine {
                chain: format!("c{}", r.below(n_chains as u64)),
                slot: 254 - i as u8,
            });
            let blocked = (name.is_none() && line.is_none()) || r.coin();
            privd::model::Device { mac: format!("02:00:00:00:10:{i:02x}"), name, blocked, line }
        })
        .collect()
}

fn split_rules(r: &mut Rng, n_chains: usize) -> Vec<SplitRule> {
    if r.coin() {
        return vec![];
    }
    (0..r.range(1, 3))
        .map(|i| {
            let mut x = SplitRule {
                id: format!("rule-{i}"),
                name: format!("规则 {i}"),
                chain: format!("c{}", r.below(n_chains as u64)),
                domains: vec![],
                suffixes: vec![],
                keywords: vec![],
                cidrs: vec![],
            };
            loop {
                match r.below(4) {
                    0 => x.domains.push(r.pick(&["www.example.com", "api.example.org"]).to_string()),
                    1 => x.suffixes.push(r.pick(&["example.net", "cn", "xn--fiqs8s"]).to_string()),
                    2 => x.keywords.push(r.pick(&["video", "cdn"]).to_string()),
                    _ => x.cidrs.push(r.pick(&["203.0.113.0/24", "2001:db8::/32", "8.8.8.8/32"]).to_string()),
                }
                if r.coin() {
                    break;
                }
            }
            for v in [&mut x.domains, &mut x.suffixes, &mut x.keywords, &mut x.cidrs] {
                v.dedup();
            }
            x
        })
        .collect()
}

/// 随机模型里第一个有这种节点、而且节点用在线路里的；返回模型和节点的位置
pub fn model_with(want: impl Fn(&Protocol) -> bool) -> (Model, usize) {
    for seed in 0..2000 {
        let m = model(seed);
        for (i, n) in m.nodes.iter().enumerate() {
            let used = m.chains.iter().flat_map(|c| &c.hops).filter_map(|g| m.group(g));
            if want(&n.protocol) && used.into_iter().any(|g| g.members.contains(&n.id)) {
                return (m, i);
            }
        }
    }
    panic!("随机模型里没有要的节点");
}
