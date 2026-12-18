//! ECH（D117，DESIGN §9"经 CDN 中转加 ECH 的做法"）：
//! - 核对 ECHConfigList（RFC 9849 §4）：规则和隧道程序（mask-tunnel 用的 uTLS）挑配置的规则一样，引擎按顺序用
//!   第一个能用的配置：版本 0xfe0d，密钥封装、密钥派生、加密算法引擎都支持，公钥长度对，没有必须理解的扩展，
//!   公共名称是合法的域名；
//! - base64 和引擎认的 PEM（`ECH CONFIGS`）之间的转换；
//! - 从 HTTPS 记录（RFC 9460，类型 65）的数据里取 `ech` 参数（键 5）；
//! - 分享链接里 `ech` 参数的几种写法。

use crate::parse::b64;

pub const VERSION: u16 = 0xfe0d;
/// HTTPS 记录的类型
pub const HTTPS_RR: u16 = 65;
/// HTTPS 记录里 ech 参数的键
const SVC_ECH: u16 = 5;

/// 引擎（uTLS 的 hpke）支持的密钥封装算法和公钥长度
const KEMS: &[(u16, usize)] = &[
    (0x0010, 65),   // DHKEM(P-256)，未压缩的点
    (0x0011, 97),   // DHKEM(P-384)
    (0x0012, 133),  // DHKEM(P-521)
    (0x0020, 32),   // DHKEM(X25519)
    (0x0041, 1184), // ML-KEM-768
    (0x0042, 1568), // ML-KEM-1024
    (0x647a, 1216), // ML-KEM-768 + X25519
    (0x0050, 1249), // ML-KEM-768 + P-256
    (0x0051, 1665), // ML-KEM-1024 + P-384
];
/// 密钥派生：HKDF-SHA256、SHA384、SHA512，SHAKE128、SHAKE256
const KDFS: &[u16] = &[0x0001, 0x0002, 0x0003, 0x0010, 0x0011];
/// 加密：AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305（0xffff 只能导出密钥，不能加密）
const AEADS: &[u16] = &[0x0001, 0x0002, 0x0003];

/// ECHConfigList 最长多少字节。Cloudflare 的一个配置约 70 字节；带后量子密钥的一个约 1.3 KB
pub const MAX_LIST: usize = 8192;

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn done(&self) -> bool {
        self.b.is_empty()
    }
}

/// 公共名称：和 uTLS 的 validDNSName 一样（至少两段，每段只有字母、数字和连字符，连字符不在两头），
/// 另外按 RFC 9849 §6.1.7 最后一段不能全是数字（那是 IPv4 地址）
pub fn valid_public_name(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    name.len() <= 253
        && labels.len() > 1
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && !labels.last().unwrap().bytes().all(|c| c.is_ascii_digit())
}

/// 一个版本为 0xfe0d 的配置：格式不对返回 Err；格式对、引擎用不了返回 Ok(None)；能用返回公共名称
fn config(body: &[u8]) -> Result<Option<String>, ()> {
    let mut r = Reader { b: body };
    let _config_id = r.u8().ok_or(())?;
    let kem = r.u16().ok_or(())?;
    let public_key = r.vec16().ok_or(())?;
    let suites = r.vec16().ok_or(())?;
    if suites.len() % 4 != 0 {
        return Err(());
    }
    let _max_name_len = r.u8().ok_or(())?;
    let public_name = r.vec8().ok_or(())?;
    let extensions = r.vec16().ok_or(())?;
    if !r.done() {
        return Err(());
    }
    let mut ext = Reader { b: extensions };
    let mut mandatory = false;
    while !ext.done() {
        let ty = ext.u16().ok_or(())?;
        ext.vec16().ok_or(())?;
        // 最高位是 1 的扩展必须理解；引擎一个扩展也不认，跳过这个配置
        mandatory |= ty & 0x8000 != 0;
    }
    let kem_ok = KEMS.iter().any(|&(id, len)| {
        id == kem && public_key.len() == len && (!matches!(id, 0x0010..=0x0012) || public_key[0] == 0x04)
    });
    let suite_ok = suites
        .chunks(4)
        .any(|s| KDFS.contains(&u16::from_be_bytes([s[0], s[1]])) && AEADS.contains(&u16::from_be_bytes([s[2], s[3]])));
    let name = std::str::from_utf8(public_name).ok().filter(|n| valid_public_name(n));
    Ok(match name {
        Some(n) if kem_ok && suite_ok && !mandatory => Some(n.to_ascii_lowercase()),
        _ => None,
    })
}

/// ECH 配置用不了的原因（检查 `ech_config_invalid` 的细节）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// 格式不对
    Malformed,
    /// 没有一个引擎能用的配置
    Unsupported,
}

impl Invalid {
    pub fn as_str(self) -> &'static str {
        match self {
            Invalid::Malformed => "malformed",
            Invalid::Unsupported => "unsupported",
        }
    }
}

/// 核对 ECHConfigList，返回引擎会用的那个配置的公共名称。错误：`malformed`（格式不对）、`unsupported`（没有一个
/// 引擎能用的配置）
pub fn public_name(list: &[u8]) -> Result<String, Invalid> {
    if list.len() > MAX_LIST {
        return Err(Invalid::Malformed);
    }
    let mut r = Reader { b: list };
    let body = r.vec16().ok_or(Invalid::Malformed)?;
    if !r.done() {
        return Err(Invalid::Malformed);
    }
    let mut r = Reader { b: body };
    let mut first = None;
    while !r.done() {
        let version = r.u16().ok_or(Invalid::Malformed)?;
        let contents = r.vec16().ok_or(Invalid::Malformed)?;
        // 别的版本跳过（引擎也跳过）
        if version != VERSION {
            continue;
        }
        let usable = config(contents).map_err(|()| Invalid::Malformed)?;
        if first.is_none() {
            first = usable;
        }
    }
    first.ok_or(Invalid::Unsupported)
}

/// 存下的配置（base64）的公共名称
pub fn public_name_b64(config: &str) -> Result<String, Invalid> {
    public_name(&b64::decode(config).ok_or(Invalid::Malformed)?)
}

/// 界面上显示的 ECH 公共名称（节点列表、导入的预览）：没开 ECH 是 None，配置坏了是空串
pub fn shown_public_name(node: &crate::model::Node) -> Option<String> {
    node.protocol.tls().and_then(|t| t.ech.as_ref()).map(|e| public_name_b64(&e.config).unwrap_or_default())
}

/// 统一成标准 base64（带填充），存在设备上的写法
pub fn normalize(list: &[u8]) -> String {
    b64::encode(list)
}

/// 引擎的 `tls.ech.config`：PEM 的各行
pub fn pem_lines(config: &str) -> Option<Vec<String>> {
    let raw = b64::decode(config)?;
    let body = b64::encode(&raw);
    let mut lines = vec!["-----BEGIN ECH CONFIGS-----".to_string()];
    lines.extend(body.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).into_owned()));
    lines.push("-----END ECH CONFIGS-----".to_string());
    Some(lines)
}

/// sing-box 的 `tls.ech.config`（PEM 的各行，或者整段 PEM 放在一个字符串里）
pub fn from_pem(lines: &[String]) -> Option<Vec<u8>> {
    let all = lines.join("\n");
    let begin = "-----BEGIN ECH CONFIGS-----";
    let end = "-----END ECH CONFIGS-----";
    let start = all.find(begin)? + begin.len();
    let stop = all[start..].find(end)? + start;
    b64::decode(&all[start..stop])
}

/// 分享链接的 `ech` 参数
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkValue {
    /// 给了 ECHConfigList
    Config(Vec<u8>),
    /// 只表示开 ECH，配置要查；`+` 前面是域名时用它查（Xray 的"域名+DNS 服务器"写法，DNS 服务器一律不用）
    Query(Option<String>),
}

pub fn link_value(v: &str) -> LinkValue {
    let v = v.trim();
    // base64 解得开、开头两字节正好是后面的长度：是 ECHConfigList
    if let Some(b) = b64::decode(v) {
        if b.len() >= 2 && u16::from_be_bytes([b[0], b[1]]) as usize == b.len() - 2 {
            return LinkValue::Config(b);
        }
    }
    let name = v.split_once('+').map(|(d, _)| d.trim().trim_end_matches('.').to_ascii_lowercase());
    LinkValue::Query(name.filter(|d| valid_public_name(d)))
}

/// 一条 HTTPS 记录的数据：（优先级，ech 参数）。别名形式（优先级 0）没有参数
pub fn https_rr_ech(rdata: &[u8]) -> Option<(u16, Option<Vec<u8>>)> {
    let mut r = Reader { b: rdata };
    let priority = r.u16()?;
    // 目标名称：记录数据里的名字不压缩（RFC 9460 §2.2）
    loop {
        let len = r.u8()? as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        r.take(len)?;
    }
    let mut ech = None;
    while !r.done() {
        let key = r.u16()?;
        let value = r.vec16()?;
        if key == SVC_ECH {
            ech = Some(value.to_vec());
        }
    }
    Some((priority, ech))
}

/// 一组 HTTPS 记录里取 ech：服务形式（优先级不是 0）里优先级数字最小、带 ech 的那条
pub fn pick_https_ech(records: &[Vec<u8>]) -> Option<Vec<u8>> {
    records
        .iter()
        .filter_map(|d| https_rr_ech(d))
        .filter(|(p, e)| *p != 0 && e.is_some())
        .min_by_key(|(p, _)| *p)
        .and_then(|(_, e)| e)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// 一个配置：X25519、HKDF-SHA256 + AES-128-GCM
    pub(crate) fn config_bytes(
        version: u16,
        kem: u16,
        key_len: usize,
        suites: &[(u16, u16)],
        name: &str,
        ext: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut c = vec![7u8];
        c.extend(kem.to_be_bytes());
        c.extend((key_len as u16).to_be_bytes());
        c.extend(std::iter::repeat_n(0x04u8, key_len));
        c.extend(((suites.len() * 4) as u16).to_be_bytes());
        for (k, a) in suites {
            c.extend(k.to_be_bytes());
            c.extend(a.to_be_bytes());
        }
        c.push(0);
        c.push(name.len() as u8);
        c.extend(name.as_bytes());
        let mut e = Vec::new();
        for (t, d) in ext {
            e.extend(t.to_be_bytes());
            e.extend((d.len() as u16).to_be_bytes());
            e.extend(*d);
        }
        c.extend((e.len() as u16).to_be_bytes());
        c.extend(e);
        let mut out = version.to_be_bytes().to_vec();
        out.extend((c.len() as u16).to_be_bytes());
        out.extend(c);
        out
    }

    pub(crate) fn list(configs: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = configs.concat();
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    pub(crate) fn good(name: &str) -> Vec<u8> {
        list(&[config_bytes(VERSION, 0x0020, 32, &[(1, 1)], name, &[])])
    }

    /// `mask-tunnel generate ech-keypair cdn-ech.test` 生成的配置
    pub(crate) const REAL: &str =
        "AEf+DQBDAAAgACDjNS7WY0MN9/lzuNBNPjkvRn2ElRRajfVdXp+UN18sWgAMAAEAAQABAAIAAQADAAxjZG4tZWNoLnRlc3QAAA==";

    #[test]
    fn accepts_engine_generated_config() {
        assert_eq!(public_name_b64(REAL), Ok("cdn-ech.test".into()));
        assert_eq!(public_name(&good("Public.Example.com")), Ok("public.example.com".into()));
    }

    #[test]
    fn first_usable_config_wins() {
        let l = list(&[
            config_bytes(0xfe0a, 0x0020, 32, &[(1, 1)], "old.example", &[]),
            config_bytes(VERSION, 0x9999, 32, &[(1, 1)], "kem.example", &[]),
            config_bytes(VERSION, 0x0020, 32, &[(1, 0xffff)], "aead.example", &[]),
            config_bytes(VERSION, 0x0020, 31, &[(1, 1)], "keylen.example", &[]),
            config_bytes(VERSION, 0x0020, 32, &[(1, 1)], "ext.example", &[(0x8001, b"x")]),
            config_bytes(VERSION, 0x0020, 32, &[(1, 1)], "1.2.3.4", &[]),
            config_bytes(VERSION, 0x0020, 32, &[(1, 1)], "ok.example", &[(0x0001, b"x")]),
            config_bytes(VERSION, 0x0020, 32, &[(1, 1)], "second.example", &[]),
        ]);
        assert_eq!(public_name(&l), Ok("ok.example".into()));
    }

    #[test]
    fn rejects_unusable_and_malformed() {
        assert_eq!(public_name(&list(&[])), Err(Invalid::Unsupported));
        assert_eq!(
            public_name(&list(&[config_bytes(VERSION, 0x0020, 32, &[(1, 1)], "nodot", &[])])),
            Err(Invalid::Unsupported)
        );
        assert_eq!(
            public_name(&list(&[config_bytes(VERSION, 0x0020, 32, &[], "a.example", &[])])),
            Err(Invalid::Unsupported)
        );
        // NIST 曲线的点要未压缩
        let mut c = config_bytes(VERSION, 0x0010, 65, &[(1, 1)], "p.example", &[]);
        assert_eq!(public_name(&list(std::slice::from_ref(&c))), Ok("p.example".into()));
        c[9] = 0x02;
        assert_eq!(public_name(&list(&[c])), Err(Invalid::Unsupported));
        let g = good("a.example");
        assert_eq!(public_name(&g[..g.len() - 1]), Err(Invalid::Malformed));
        let mut extra = g.clone();
        extra.push(0);
        assert_eq!(public_name(&extra), Err(Invalid::Malformed));
        // 内容比声明的长度短
        let mut short = good("a.example");
        short.truncate(short.len() - 2);
        let n = short.len() - 2;
        short[0..2].copy_from_slice(&(n as u16).to_be_bytes());
        short[4..6].copy_from_slice(&((n - 4) as u16).to_be_bytes());
        assert_eq!(public_name(&short), Err(Invalid::Malformed));
        assert_eq!(public_name(&[]), Err(Invalid::Malformed));
        assert_eq!(public_name_b64("not base64!"), Err(Invalid::Malformed));
    }

    #[test]
    fn pem_roundtrip() {
        let lines = pem_lines(REAL).unwrap();
        assert_eq!(lines[0], "-----BEGIN ECH CONFIGS-----");
        assert_eq!(lines.last().unwrap(), "-----END ECH CONFIGS-----");
        assert!(lines.iter().all(|l| l.len() <= 64));
        assert_eq!(normalize(&from_pem(&lines).unwrap()), REAL);
        assert_eq!(from_pem(&[lines.join("\n")]).unwrap(), b64::decode(REAL).unwrap());
        assert!(from_pem(&["-----BEGIN ECH KEYS-----".into()]).is_none());
    }

    #[test]
    fn link_values() {
        assert_eq!(link_value(REAL), LinkValue::Config(b64::decode(REAL).unwrap()));
        let url_safe = REAL.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
        assert_eq!(link_value(&url_safe), LinkValue::Config(b64::decode(REAL).unwrap()));
        assert_eq!(
            link_value("cloudflare-ech.com+https://1.1.1.1/dns-query"),
            LinkValue::Query(Some("cloudflare-ech.com".into()))
        );
        assert_eq!(link_value("udp://8.8.8.8"), LinkValue::Query(None));
        assert_eq!(link_value("1"), LinkValue::Query(None));
        assert_eq!(link_value("true"), LinkValue::Query(None));
    }

    fn https_rdata(priority: u16, target: &str, params: &[(u16, &[u8])]) -> Vec<u8> {
        let mut d = priority.to_be_bytes().to_vec();
        for l in target.split('.').filter(|l| !l.is_empty()) {
            d.push(l.len() as u8);
            d.extend(l.as_bytes());
        }
        d.push(0);
        for (k, v) in params {
            d.extend(k.to_be_bytes());
            d.extend((v.len() as u16).to_be_bytes());
            d.extend(*v);
        }
        d
    }

    #[test]
    fn https_records() {
        let ech = good("cdn-ech.test");
        let alpn: &[u8] = b"\x02h2";
        let a = https_rdata(0, "other.example", &[]);
        let b = https_rdata(2, ".", &[(1, alpn), (5, b"second")]);
        let c = https_rdata(1, ".", &[(1, alpn), (5, &ech)]);
        let d = https_rdata(1, "x.example", &[(1, alpn)]);
        assert_eq!(https_rr_ech(&c), Some((1, Some(ech.clone()))));
        assert_eq!(pick_https_ech(&[a.clone(), b.clone(), c, d.clone()]), Some(ech));
        assert_eq!(pick_https_ech(&[b]), Some(b"second".to_vec()));
        assert_eq!(pick_https_ech(&[a, d]), None);
        assert_eq!(https_rr_ech(&[0, 1, 0xc0, 12]), None);
        assert_eq!(https_rr_ech(&[0, 1, 0, 0, 5, 0, 9]), None);
    }
}
