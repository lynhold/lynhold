"""生成官网（英文版）。只用 Python 标准库。

  python3 site/build.py --url https://lynhold.com        输出到 site/dist/，带 canonical、分享预览图、sitemap
  python3 site/build.py                                  不带域名（本地预览）

site/dist/ 整个目录就是网站，放到任何静态托管上即可。
"""
import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "gen"))
import common  # noqa: E402

# 画布里的画板引用画布上传的图；网站引用自己 assets/ 下的同一张图
common.IMG.update({"e_flow2": "assets/img/mask-render-e-flow2.webp", "e_phone": "assets/img/mask-render-e-phone2.webp"})
import page  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="生成官网")
    ap.add_argument("--url", default="", help="网站地址，https:// 开头，结尾不带 /")
    ap.add_argument("--out", default=str(ROOT / "dist"), help="输出目录")
    a = ap.parse_args()
    url = a.url.rstrip("/")
    if url and not url.startswith("https://"):
        sys.exit("--url 要以 https:// 开头")
    for s in list(common.C.values()):
        for x in (s if isinstance(s, (list, tuple)) else [s]):
            assert not any(ch in str(x) for ch in '"<>&'), ("文案里有要转义的字符", x)

    out = Path(a.out)
    if out.exists():
        if any(out.iterdir()) and not (out / "index.html").exists():
            sys.exit(f"{out} 不是空目录，也不像上次生成的网站，不删")
        shutil.rmtree(out)
    (out / "assets").mkdir(parents=True)
    (out / "index.html").write_text(page.build(url, "a"))   # 首页：A（分界线）
    (out / "b.html").write_text(page.build(url, "b"))       # B（密文海报），在 /b；不进搜索引擎
    (out / "404.html").write_text(page.not_found())
    (out / "_headers").write_text(page.headers())
    (out / "robots.txt").write_text("User-agent: *\nAllow: /\n" + (f"Sitemap: {url}/sitemap.xml\n" if url else ""))
    if url:
        (out / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n'
                                         '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                         f"<url><loc>{url}/</loc></url></urlset>\n")
    # 静态文件：字体、图片、脚本、图标。渲染图旁边的锚点（*.json）只给生成脚本用，不放进网站
    src = ROOT / "assets"
    for p in sorted(src.rglob("*")):
        if p.is_file() and p.suffix != ".json":
            dst = out / "assets" / p.relative_to(src)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, dst)
    (out / "assets" / "favicon.svg").write_text(page.favicon())
    for p in sorted(out.rglob("*")):
        if p.is_file():
            print(f"{p.stat().st_size:>8}  {p.relative_to(out)}")


if __name__ == "__main__":
    main()
