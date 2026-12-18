#!/usr/bin/env python3
"""二维码导入（D91）的测试图片：web/src/lib/qr.test.ts（vitest）和 sim/tests/ui_e2e.js 的 import_qr 流程用。

    python3 -m pip install qrcode==8.2 pillow   # Pillow 12.3 上生成的
    python3 web/tests/qr/make_fixtures.py

输出（都是 8 位灰度的 PNG，内容由固定的随机种子决定，重新生成时不变）：
- share-link.txt  二维码里的文字：模拟环境的 REALITY 分享链接（sim/conf/subs/links.txt 的第一行）
- clean.png       只有二维码（截图那样）
- photo.png       像手机拍的照片：1800×1350（比界面第一次识别用的 1600 像素大，要先缩小），二维码印在一张纸上，
                  转了一个角度、透视变形、有点糊，只占画面的一部分；背景是渐变、杂物和噪点（撒的亮点暗点、32 级的色阶）
- not-qr.png      没有二维码的图片：渐变、方块、线条、圆和像文字的条纹
"""

from __future__ import annotations

import random
from pathlib import Path

import qrcode
from PIL import Image, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
LINK = (REPO / "sim" / "conf" / "subs" / "links.txt").read_text().splitlines()[0].strip()


def qr(box: int) -> Image.Image:
    q = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=box, border=4)
    q.add_data(LINK)
    q.make(fit=True)
    return q.make_image(fill_color="black", back_color="white").get_image().convert("L")


def clutter(img: Image.Image, rnd: random.Random, n: int) -> None:
    """随机的方块、线条、圆和像一行行文字的短条"""
    d = ImageDraw.Draw(img)
    w, h = img.size
    for _ in range(n):
        x, y = rnd.randrange(w), rnd.randrange(h)
        g = rnd.randrange(30, 230)
        k = rnd.random()
        if k < 0.3:
            d.rectangle([x, y, x + rnd.randrange(20, 260), y + rnd.randrange(10, 160)], fill=g)
        elif k < 0.55:
            d.line([x, y, x + rnd.randrange(-300, 300), y + rnd.randrange(-300, 300)], fill=g, width=rnd.randrange(1, 6))
        elif k < 0.75:
            r = rnd.randrange(8, 90)
            d.ellipse([x - r, y - r, x + r, y + r], outline=g, width=rnd.randrange(1, 5))
        else:
            for row in range(rnd.randrange(2, 6)):
                cx = x
                for _ in range(rnd.randrange(3, 9)):
                    ln = rnd.randrange(8, 40)
                    d.rectangle([cx, y + row * 18, cx + ln, y + row * 18 + 9], fill=g)
                    cx += ln + rnd.randrange(5, 12)


def gradient(w: int, h: int, a: int, b: int) -> Image.Image:
    """从左上 a 到右下 b 的灰度渐变"""
    small = Image.new("L", (2, 2))
    small.putdata([a, (a + b) // 2, (a + b) // 2, b])
    return small.resize((w, h), Image.BILINEAR)


def speckle(img: Image.Image, rnd: random.Random, density: int) -> Image.Image:
    """噪点：随机撒的亮点和暗点（每 density 个像素一个），再把灰度降到 32 级（像压缩过的照片那样有色阶）。
    比逐像素的高斯噪声小得多（PNG 压不动那种噪声，这张图就会有几百 KB）"""
    out = img.copy()
    px = out.load()
    w, h = out.size
    for _ in range(w * h // density):
        px[rnd.randrange(w), rnd.randrange(h)] = rnd.choice((15, 240))
    return Image.eval(out, lambda v: (v // 8) * 8 + 4)


def perspective_coeffs(src: list[tuple[float, float]], dst: list[tuple[float, float]]) -> list[float]:
    """PIL 的 PERSPECTIVE 变换要的 8 个系数：输出图上的点 dst[i] 取输入图上的 src[i]"""
    import numpy as np

    rows, rhs = [], []
    for (x, y), (u, v) in zip(dst, src):
        rows.append([x, y, 1, 0, 0, 0, -u * x, -u * y])
        rows.append([0, 0, 0, x, y, 1, -v * x, -v * y])
        rhs += [u, v]
    return list(np.linalg.solve(np.array(rows, float), np.array(rhs, float)))


def photo(rnd: random.Random) -> Image.Image:
    W, H = 1800, 1350
    bg = gradient(W, H, 170, 95)
    clutter(bg, rnd, 160)
    # 二维码印在一张纸上（白边、浅灰的纸），纸在画面里转了约 17°、透视变形
    code = qr(5)
    paper = Image.new("L", (code.width + 120, code.height + 160), 236)
    paper.paste(code, (60, 60))
    ImageDraw.Draw(paper).rectangle([60, code.height + 85, code.width + 20, code.height + 105], fill=120)
    pw, ph = paper.size
    rgba = paper.convert("LA")
    rgba = rgba.rotate(17, expand=True, resample=Image.BICUBIC, fillcolor=(0, 0))
    rw, rh = rgba.size
    # 透视：上边比下边窄一些（从下往上斜着拍）
    src = [(0, 0), (rw, 0), (rw, rh), (0, rh)]
    dst = [(rw * 0.08, rh * 0.04), (rw * 0.93, 0), (rw, rh), (0, rh * 0.97)]
    rgba = rgba.transform((rw, rh), Image.PERSPECTIVE, perspective_coeffs(src, dst), Image.BICUBIC, fillcolor=(0, 0))
    bg.paste(rgba.convert("L"), (980, 230), rgba.getchannel("A"))
    bg = bg.filter(ImageFilter.GaussianBlur(1.2))
    return speckle(bg, rnd, 400)


def not_qr(rnd: random.Random) -> Image.Image:
    img = gradient(640, 480, 210, 120)
    clutter(img, rnd, 90)
    # 几个像定位图形的方框（二维码的三个角那样，只有一个，凑不成二维码）
    d = ImageDraw.Draw(img)
    d.rectangle([40, 40, 110, 110], outline=0, width=10)
    d.rectangle([62, 62, 88, 88], fill=0)
    return speckle(img.filter(ImageFilter.GaussianBlur(0.8)), rnd, 400)


def main() -> None:
    rnd = random.Random(91)
    (HERE / "share-link.txt").write_text(LINK + "\n")
    qr(6).save(HERE / "clean.png", optimize=True)
    photo(rnd).save(HERE / "photo.png", optimize=True)
    not_qr(rnd).save(HERE / "not-qr.png", optimize=True)
    for f in ("clean.png", "photo.png", "not-qr.png"):
        im = Image.open(HERE / f)
        print(f, im.size, im.mode, (HERE / f).stat().st_size, "bytes")


if __name__ == "__main__":
    main()
