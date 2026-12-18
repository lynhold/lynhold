"""生成设计画布"mask teaser page"里 E 的两个画板（桌面 1440、手机 390），用来更新画布。

  python3 boards.py DIR    写 DIR/StyleE.dc.html 和 DIR/StyleEm.dc.html（图片引用画布里上传的图）

官网本身由 ../build.py 生成。
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import style_e  # noqa: E402
import style_em  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法：python3 boards.py DIR")
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, mod in (("StyleE", style_e), ("StyleEm", style_em)):
        (out / f"{name}.dc.html").write_text(mod.build())
        print(out / f"{name}.dc.html", mod.H)
