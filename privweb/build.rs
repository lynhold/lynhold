//! 把管理界面的前端（web/ 里 `npm run build` 的输出 web/dist）编进 privweb。
//! 没编译过前端（只改 Rust 的检出）也能编译：这时 `/` 是一页说明（server.rs 的 FALLBACK）。

use std::fmt::Write;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn content_type(p: &Path) -> Option<&'static str> {
    Some(match p.extension()?.to_str()? {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" => "application/json",
        "png" => "image/png",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

fn main() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    let mut files = Vec::new();
    if dist.join("index.html").is_file() {
        walk(&dist, &mut files);
    }
    let mut code = String::from(
        "/// 前端的文件：(URL 路径, 类型, 内容)。空的说明前端没编译过\npub static UI: &[(&str, &str, &[u8])] = &[\n",
    );
    for f in &files {
        let rel = f.strip_prefix(&dist).unwrap().to_string_lossy().replace('\\', "/");
        let Some(ct) = content_type(f) else { continue };
        println!("cargo:rerun-if-changed={}", f.display());
        let url = if rel == "index.html" { "/".to_string() } else { format!("/{rel}") };
        let abs = f.canonicalize().unwrap();
        writeln!(code, "    ({url:?}, {ct:?}, include_bytes!({:?})),", abs.display().to_string()).unwrap();
    }
    code.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("ui_assets.rs");
    std::fs::write(out, code).unwrap();
}
