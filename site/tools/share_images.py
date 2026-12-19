"""重新生成官网的分享预览图（assets/og.png，1200×630）、主屏幕图标（assets/apple-touch-icon.png，180×180），
以及仓库 README 顶部的横幅（docs/img/lynhold-banner.png：和分享预览图同一个画面，两倍像素，高分屏上清楚）。

  python3 site/tools/share_images.py

文字取自 gen/common.py，字体和渲染图取自 assets/。需要 Node.js 和 Playwright 自带的 Chromium。
"""
import subprocess
import sys
import tempfile
from pathlib import Path

SITE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SITE / "gen"))
from common import C, ICON  # noqa: E402
from style_e import AC, INK, SOFT, ACS  # noqa: E402

A = (SITE / "assets").as_uri()
BANNER = SITE.parent / "docs" / "img" / "lynhold-banner.png"
FONT = f'@font-face{{font-family:Inter;font-weight:100 900;src:url({A}/fonts/inter-latin-wght-normal.woff2) format("woff2")}}'
MARK = (f'<svg viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="{{w}}" stroke-linecap="round" '
        f'stroke-linejoin="round" width="{{s}}" height="{{s}}">{ICON["shieldlock"]}</svg>')

OG = f"""<!doctype html><meta charset="utf-8"><style>{FONT}
body{{margin:0;width:1200px;height:630px;overflow:hidden;position:relative;font-family:Inter,sans-serif;color:{INK};
background:linear-gradient(180deg,#FFFFFF 0%,#EEF0F3 62%,{SOFT} 100%)}}
img{{position:absolute;left:400px;top:96px;width:960px;height:480px}}
.t{{position:absolute;left:72px;top:72px}}
.l{{display:flex;align-items:center;gap:14px;font-size:36px;line-height:44px;font-weight:700;letter-spacing:-.02em}}
.m{{width:44px;height:44px;border-radius:13px;background:{AC};display:flex;align-items:center;justify-content:center}}
.e{{display:inline-block;margin-top:112px;padding:8px 18px;border-radius:999px;background:{ACS};color:{AC};font-size:22px;line-height:30px;font-weight:600}}
h1{{margin:22px 0 0;font-size:54px;line-height:62px;font-weight:700;letter-spacing:-.02em}}
</style>
<img src="{A}/img/mask-render-e-flow2.webp" alt="">
<div class="t"><div class="l"><span class="m">{MARK.format(w=2, s=27)}</span>Lynhold</div>
<p class="e">{C["eyebrow"]}</p><h1>{C["h1a"]}<br>{C["h1b"]}</h1></div>
"""

ICON_HTML = f"""<!doctype html><meta charset="utf-8"><style>
body{{margin:0;width:180px;height:180px;background:{AC};display:flex;align-items:center;justify-content:center}}</style>
{MARK.format(w=1.9, s=112)}
"""


def main():
    with tempfile.TemporaryDirectory() as d:
        for html, out, w, h, scale in ((OG, SITE / "assets" / "og.png", 1200, 630, 1),
                                       (ICON_HTML, SITE / "assets" / "apple-touch-icon.png", 180, 180, 1),
                                       (OG, BANNER, 1200, 630, 2)):
            src = Path(d) / (out.name + ".html")
            src.write_text(html)
            out.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["node", str(SITE / "tools" / "shot.js"), str(src), str(out), str(w), str(h), str(scale)], check=True)
            print(out)


if __name__ == "__main__":
    main()
