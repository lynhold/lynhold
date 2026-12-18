//! base64 解码：标准字母表和 URL 安全字母表都接受，填充可有可无，忽略空白。
//! 订阅和分享链接里两种都常见，而且经常不带填充。

fn val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

pub fn decode(s: &str) -> Option<Vec<u8>> {
    let mut bits: u32 = 0;
    let mut nbits = 0;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut padding = false;
    for c in s.bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return None; // 填充后面不能再有数据
        }
        bits = (bits << 6) | val(c)? as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    // 剩下 6 位不够一个字节：数据长度不对
    if nbits >= 6 {
        return None;
    }
    Some(out)
}

/// 解码成 UTF-8 文本
pub fn decode_str(s: &str) -> Option<String> {
    String::from_utf8(decode(s)?).ok()
}

/// 编码（只给测试和导出用）
pub fn encode(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, &x)| acc | (x as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_variants() {
        assert_eq!(decode_str("aGVsbG8=").unwrap(), "hello");
        assert_eq!(decode_str("aGVsbG8").unwrap(), "hello");
        assert_eq!(decode("-_8").unwrap(), decode("+/8").unwrap());
        assert_eq!(decode_str("aGVs\nbG8=\n").unwrap(), "hello");
        assert!(decode("a").is_none());
        assert!(decode("aGVsbG8=x").is_none());
        assert!(decode("@@@@").is_none());
    }

    #[test]
    fn roundtrip() {
        for n in 0..40u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(decode(&encode(&data)).unwrap(), data);
        }
    }
}
