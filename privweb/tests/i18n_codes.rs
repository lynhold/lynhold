//! 页面的翻译表要覆盖 privd、privweb 能发出来的每一个码（错误码、状态原因、跳过原因、提示码、配置检查的提示）。
//!
//! 码的清单从 Rust 源码里扫出来：凡是放在"会变成码的地方"的字符串字面量都算——
//! `TxnError::new("…")`、`refused("…")`、`set_state(…, "…")`、`rollback(…, "…")`、`emergency("…")`、
//! `end_txn(…, "…")`、`skip(…, "…")`、`Err("…")`、`ok_or("…")`、`map_err(|_| "…")`、`write!(f, "…")`、privweb 的 `err(状态, "…")`、
//! privparse 拉发布文件时的 `fail("…", 细节)`、
//! 字段 `code: "…"`、`reason: "…"`、`notice = Some("…")`，以及名字以 `_DOWN` 结尾的字符串常量；
//! 中间隔着 `format!(…)` 也算（`"码: 细节"` 只取冒号前面）。`Issue::new(级别, "…")` 算配置检查的提示。
//! 测试代码（`#[cfg(test)]` 的条目和 tests.rs）不算。
//!
//! 新加一个码却没在 web/src/i18n/zh.json、en.json 里加 `code.<码>`（提示是 `issue.<码>`），这个测试就失败。
//! 反过来，翻译表里多出来、源码里已经没有的码也算失败（防止拼错了还以为有翻译）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 页面自己用的码（不是 privd、privweb 发的）：连不上、被限流时页面自己编的
const PAGE_CODES: &[&str] = &["offline", "_unknown"];

/// 源码里一个字符串字面量：在去掉注释和字面量内容以后的文字里的位置，和它的内容
struct Lit {
    at: usize,
    text: String,
}

/// 把源码切开：注释和字符串、字符字面量的内容都换成空格（长度不变），字面量单独记下来。
/// 这样往回找括号、分号时不会被字符串里的符号骗到
fn lex(src: &str) -> (Vec<char>, Vec<Lit>) {
    let s: Vec<char> = src.chars().collect();
    let mut out = s.clone();
    let mut lits = Vec::new();
    let mut i = 0;
    let blank = |out: &mut Vec<char>, a: usize, b: usize| {
        for c in &mut out[a..b] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    while i < s.len() {
        let c = s[i];
        let prev_ident = i > 0 && ident(s[i - 1]);
        if c == '/' && s.get(i + 1) == Some(&'/') {
            let e = s[i..].iter().position(|&c| c == '\n').map_or(s.len(), |p| i + p);
            blank(&mut out, i, e);
            i = e;
        } else if c == '/' && s.get(i + 1) == Some(&'*') {
            let (mut d, mut j) = (1, i + 2);
            while j < s.len() && d > 0 {
                if s[j] == '/' && s.get(j + 1) == Some(&'*') {
                    d += 1;
                    j += 2;
                } else if s[j] == '*' && s.get(j + 1) == Some(&'/') {
                    d -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if (c == 'r' || (c == 'b' && s.get(i + 1) == Some(&'r'))) && !prev_ident && {
            let k = if c == 'b' { i + 2 } else { i + 1 };
            let h = s[k..].iter().take_while(|&&c| c == '#').count();
            s.get(k + h) == Some(&'"')
        } {
            // 原始字符串 r"…"、r#"…"#
            let k = if c == 'b' { i + 2 } else { i + 1 };
            let h = s[k..].iter().take_while(|&&c| c == '#').count();
            let start = k + h + 1;
            let mut j = start;
            while j < s.len() && !(s[j] == '"' && s[j + 1..].iter().take(h).filter(|&&c| c == '#').count() == h) {
                j += 1;
            }
            lits.push(Lit { at: i, text: s[start..j].iter().collect() });
            blank(&mut out, i, j + 1 + h);
            i = j + 1 + h;
        } else if c == '"' {
            let mut j = i + 1;
            let mut text = String::new();
            while j < s.len() && s[j] != '"' {
                if s[j] == '\\' {
                    j += 1;
                }
                text.push(s[j]);
                j += 1;
            }
            lits.push(Lit { at: i, text });
            blank(&mut out, i, j + 1);
            i = j + 1;
        } else if c == '\'' {
            // 字符字面量 'a'、'\n'、'\''；不是的话就是生命周期 'a
            if s.get(i + 1) == Some(&'\\') {
                let e = s[i + 2..].iter().position(|&c| c == '\'').map_or(s.len(), |p| i + 3 + p);
                blank(&mut out, i, e);
                i = e;
            } else if s.get(i + 2) == Some(&'\'') {
                blank(&mut out, i, i + 3);
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    (out, lits)
}

/// `#[cfg(test)]` 后面那一项（到分号，或者到配对的右花括号）占的范围
fn test_ranges(m: &[char]) -> Vec<(usize, usize)> {
    let pat: Vec<char> = "#[cfg(test)]".chars().collect();
    let mut r = Vec::new();
    let mut i = 0;
    while i + pat.len() <= m.len() {
        if m[i..i + pat.len()] != pat[..] {
            i += 1;
            continue;
        }
        let mut j = i + pat.len();
        let mut depth = 0i32;
        while j < m.len() {
            match m[j] {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                ';' if depth == 0 => break,
                _ => {}
            }
            j += 1;
        }
        r.push((i, j));
        i = j;
    }
    r
}

/// 字面量所在的那一层调用：往回找第一个没配对的左括号，取它前面的名字。
/// 返回（名字，这是第几个参数）。中间隔着 format!(…) 就再往外一层。碰到 `{` `}` `;` 就停（不在调用里）
fn callee(m: &[char], at: usize) -> Option<(String, usize)> {
    let mut i = at;
    let mut depth = 0i32;
    let mut commas = 0;
    while i > 0 {
        i -= 1;
        match m[i] {
            ')' | ']' => depth += 1,
            '(' | '[' if depth > 0 => depth -= 1,
            ',' if depth == 0 => commas += 1,
            '{' | '}' | ';' if depth == 0 => return None,
            '(' => {
                let mut k = i;
                while k > 0 && (m[k - 1].is_alphanumeric() || "_:!".contains(m[k - 1])) {
                    k -= 1;
                }
                let name: String = m[k..i].iter().collect();
                if name == "Some" {
                    // notice = Some("码")：记下 Some 前面是什么
                    return Some((format!("Some@{}", before(m, k)), 0));
                }
                if name == "format!" {
                    // format!("码: {细节}")：看外面那一层，它在那一层是第几个参数
                    let (outer, _) = callee(m, k)?;
                    return Some((outer, commas_before(m, k)));
                }
                if m[i..at].iter().collect::<String>().trim_start_matches('(').trim().starts_with("|") {
                    // map_err(|_| "码")
                    return Some((name, 0));
                }
                return Some((name, commas));
            }
            _ => {}
        }
    }
    None
}

/// format!( 在外面那层调用里是第几个参数
fn commas_before(m: &[char], at: usize) -> usize {
    let mut i = at;
    let mut depth = 0i32;
    let mut commas = 0;
    while i > 0 {
        i -= 1;
        match m[i] {
            ')' | ']' => depth += 1,
            '(' | '[' if depth > 0 => depth -= 1,
            ',' if depth == 0 => commas += 1,
            '(' | '{' | '}' | ';' => break,
            _ => {}
        }
    }
    commas
}

/// 字面量（或 Some(、format!( ）前面紧挨着的那段文字，去掉空白
fn before(m: &[char], at: usize) -> String {
    let start = at.saturating_sub(120);
    let t: String = m[start..at].iter().collect();
    t.split(['{', '}', ';', ',', '\n']).next_back().unwrap_or("").trim().to_string()
}

/// 字面量看起来像不像一个码：小写字母开头，字母、数字、下划线；后面可以跟 ":细节"
fn code_of(text: &str) -> Option<String> {
    let base = text.split(':').next().unwrap().trim_end();
    let mut cs = base.chars();
    let ok = cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && (base.len() == text.len() || text[base.len()..].starts_with(':'));
    ok.then(|| base.to_string())
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") && p.file_name().unwrap() != "tests.rs" {
            out.push(p);
        }
    }
}

/// 扫一遍：码（错误、原因、提示）→ 出现在哪些文件，配置检查的提示码 → 文件
fn scan() -> (BTreeMap<String, BTreeSet<String>>, BTreeMap<String, BTreeSet<String>>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let mut files = Vec::new();
    rust_files(&root.join("privd/src"), &mut files);
    rust_files(&root.join("privweb/src"), &mut files);
    let (mut codes, mut issues) = (BTreeMap::new(), BTreeMap::new());
    for f in files {
        let src = fs::read_to_string(&f).unwrap();
        let (m, lits) = lex(&src);
        let skip = test_ranges(&m);
        let name = f.strip_prefix(&root).unwrap().display().to_string();
        for l in lits {
            if skip.iter().any(|&(a, b)| l.at >= a && l.at < b) {
                continue;
            }
            let Some(code) = code_of(&l.text) else { continue };
            let lead = before(&m, l.at);
            let is_code = match callee(&m, l.at) {
                Some((c, 1)) if c == "Issue::new" => {
                    issues.entry(code).or_insert_with(BTreeSet::new).insert(name.clone());
                    continue;
                }
                Some((c, _)) if c.starts_with("Some@") => c.ends_with("notice ="),
                Some((c, n)) => match if c == "TxnError::new" { &c } else { c.rsplit("::").next().unwrap() } {
                    "TxnError::new" | "refused" | "emergency" | "Err" | "ok_or" | "map_err" => true,
                    "set_state" => n == 2,
                    "end_txn" => n == 1,
                    "rollback" => n == 3,
                    "skip" | "err" => n == 1,
                    "fail" => n == 0,
                    "write!" => n == 1 && lead.is_empty(),
                    _ => lead.ends_with("code:") || lead.ends_with("reason:"),
                },
                None => {
                    lead.ends_with("code:")
                        || lead.ends_with("reason:")
                        || (lead.starts_with("pub const ") && lead.contains("_DOWN:"))
                }
            };
            if is_code {
                codes.entry(code).or_insert_with(BTreeSet::new).insert(name.clone());
            }
        }
    }
    (codes, issues)
}

/// 协议的种类：Protocol::kind() 里的那几个字（页面上显示成 proto.<种类>）
fn protocols() -> Vec<String> {
    let src = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../privd/src/model.rs")).unwrap();
    let body = src.split("impl Protocol {").nth(1).unwrap();
    let body = body.split("pub fn kind(&self) -> &'static str {").nth(1).unwrap();
    let body = &body[..body.find("\n    }\n").unwrap()];
    lex(body).1.into_iter().map(|l| l.text).collect()
}

fn table(lang: &str) -> BTreeMap<String, String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../web/src/i18n/{lang}.json"));
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn scanner_finds_the_codes_it_should() {
    // 扫描本身坏了（什么都扫不到）也要失败：抽查几种写法
    let (codes, issues) = scan();
    if std::env::var_os("I18N_CODES_DUMP").is_some() {
        println!("CODES {}", codes.keys().cloned().collect::<Vec<_>>().join(" "));
        println!("ISSUES {}", issues.keys().cloned().collect::<Vec<_>>().join(" "));
    }
    for c in [
        "auth_failed",                 // write!(f, …)
        "chain_in_use",                // refused(…)
        "health_check_failed",         // rollback(…)
        "engine_exited",               // set_state(…, format!("engine_exited: …"))
        "line_down",                   // pub const LINE_DOWN
        "too_many_requests",           // privweb err(429, …)
        "placeholder",                 // reason: "…"
        "transport_unsupported",       // skip(…, format!("…:{net}"))
        "guard_boot_entry_unexpected", // emergency(…)
        "language_invalid",            // TxnError::new
        "wifi_reverted",               // notice = Some(…)
    ] {
        assert!(codes.contains_key(c), "没扫到 {c}");
    }
    for c in ["single_hop_sees_both", "tls_insecure", "no_uplinks"] {
        assert!(issues.contains_key(c), "没扫到提示 {c}");
    }
    assert!(codes.len() > 100, "{}", codes.len());
    assert!(issues.len() > 30, "{}", issues.len());
    // 不是码的不要混进来
    for c in ["seg1", "sid", "system", "tag", "type", "ssr", "privd"] {
        assert!(!codes.contains_key(c), "{c} 不是码：{:?}", codes[c]);
    }
}

#[test]
fn every_code_has_a_translation_in_both_languages() {
    let (codes, issues) = scan();
    let protos = protocols();
    assert_eq!(protos.len(), 18, "{protos:?}");
    for lang in ["zh", "en"] {
        let t = table(lang);
        let missing: Vec<String> = codes
            .iter()
            .filter(|(c, _)| !t.contains_key(&format!("code.{c}")))
            .map(|(c, f)| format!("code.{c}（{}）", f.iter().cloned().collect::<Vec<_>>().join("，")))
            .chain(
                issues
                    .iter()
                    .filter(|(c, _)| !t.contains_key(&format!("issue.{c}")))
                    .map(|(c, f)| format!("issue.{c}（{}）", f.iter().cloned().collect::<Vec<_>>().join("，"))),
            )
            .chain(protos.iter().filter(|p| !t.contains_key(&format!("proto.{p}"))).map(|p| format!("proto.{p}")))
            .collect();
        assert!(missing.is_empty(), "{lang}.json 缺这些翻译：\n{}", missing.join("\n"));

        // 翻译表里有、源码里已经没有的码。升级结束时写进状态的码（UPGRADE_ERRORS、FIRMWARE_ERRORS）也算源码里有：
        // 有的只出现在列表和常量里（固件安装被取消时的 firmware_cancelled，firmware.rs 的 CANCEL_WIPE）
        // WiFi 上联"连接"的结果（wlup::WLUP_ERRORS）同样
        let in_status = |c: &str| {
            privd::daemon::upgrade::UPGRADE_ERRORS.contains(&c)
                || privd::daemon::firmware::FIRMWARE_ERRORS.contains(&c)
                || privd::daemon::wlup::WLUP_ERRORS.contains(&c)
        };
        let stale: Vec<&String> = t
            .keys()
            .filter(|k| match k.split_once('.') {
                Some(("code", c)) => !codes.contains_key(c) && !PAGE_CODES.contains(&c) && !in_status(c),
                Some(("issue", c)) => !issues.contains_key(c) && c != "_unknown",
                Some(("proto", p)) => !protos.iter().any(|x| x == p),
                _ => false,
            })
            .collect();
        assert!(stale.is_empty(), "{lang}.json 里这些码源码里已经没有了：{stale:?}");
    }
}

#[test]
fn both_languages_have_the_same_keys_and_no_empty_text() {
    let (zh, en) = (table("zh"), table("en"));
    let a: BTreeSet<_> = zh.keys().collect();
    let b: BTreeSet<_> = en.keys().collect();
    assert_eq!(a.difference(&b).collect::<Vec<_>>(), Vec::<&&String>::new(), "zh 有、en 没有");
    assert_eq!(b.difference(&a).collect::<Vec<_>>(), Vec::<&&String>::new(), "en 有、zh 没有");
    for (k, v) in zh.iter().chain(en.iter()) {
        assert!(!v.trim().is_empty(), "{k} 是空的");
    }
}

#[test]
fn every_engine_upgrade_error_has_a_translation() {
    // 引擎升级结束时写进状态的码（engine_upgrade.error，界面按 code.<码> 翻译）：列表在 privd 里
    for lang in ["zh", "en"] {
        let t = table(lang);
        let missing: Vec<&str> = privd::daemon::upgrade::UPGRADE_ERRORS
            .iter()
            .copied()
            .filter(|c| !t.contains_key(&format!("code.{c}")))
            .collect();
        assert!(missing.is_empty(), "{lang}.json 缺引擎升级的码：{missing:?}");
    }
}

#[test]
fn every_wifi_uplink_result_has_a_translation() {
    // WiFi 上联"连接"的结果（视图的 wlup.last.error，界面按 code.<码> 翻译）：列表在 privd 里（§6.8）
    for lang in ["zh", "en"] {
        let t = table(lang);
        let missing: Vec<&str> = privd::daemon::wlup::WLUP_ERRORS
            .iter()
            .copied()
            .filter(|c| !t.contains_key(&format!("code.{c}")))
            .collect();
        assert!(missing.is_empty(), "{lang}.json 缺 WiFi 上联的码：{missing:?}");
    }
}

#[test]
fn every_firmware_upgrade_error_has_a_translation() {
    // 固件升级结束时写进状态的码（firmware_upgrade.error，界面按 code.<码> 翻译）：列表在 privd 里（D96）
    for lang in ["zh", "en"] {
        let t = table(lang);
        let missing: Vec<&str> = privd::daemon::firmware::FIRMWARE_ERRORS
            .iter()
            .copied()
            .filter(|c| !t.contains_key(&format!("code.{c}")))
            .collect();
        assert!(missing.is_empty(), "{lang}.json 缺固件升级的码：{missing:?}");
    }
}
