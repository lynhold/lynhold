"""firmware/ipcountry/convert.py 的测试：python3 -m pytest firmware/ipcountry"""

import gzip
import io
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import convert as c  # noqa: E402

VER = "v1.0.20261201"


def module_zip(path: Path, v4: list[tuple[int, bytes]], v6: list[tuple[int, bytes]], drop: str = "") -> Path:
    files = {
        "ipv4be.bin": b"".join(s.to_bytes(4, "big") for s, _ in v4),
        "ipv4.txt": b"".join(cc for _, cc in v4),
        "ipv6be.gz": gzip.compress(b"".join(s.to_bytes(16, "big") for s, _ in v6)),
        "ipv6.txt": b"".join(cc for _, cc in v6),
        "iploc.go": b"package iploc\n",
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            if name != drop:
                z.writestr(f"{c.MODULE}@{VER}/{name}", data)
    path.write_bytes(buf.getvalue())
    return path


def test_both_tables_become_sorted_lines(tmp_path):
    z = module_zip(tmp_path / "m.zip", [(0, b"ZZ"), (0x01000000, b"AU"), (0xCB007100, b"JP")],
                   [(0, b"ZZ"), (0x20010DB8 << 96, b"DE")])
    assert c.convert(str(z), VER) == "0.0.0.0 ZZ\n1.0.0.0 AU\n203.0.113.0 JP\n:: ZZ\n2001:db8:: DE\n"
    out = tmp_path / "out.txt"
    assert c.main([str(z), VER, str(out)]) == 0
    assert out.read_text().endswith("2001:db8:: DE\n")


@pytest.mark.parametrize("v4, v6, drop, msg", [
    ([(0, b"ZZ"), (5, b"jp")], [(0, b"ZZ")], "", "不是两个大写字母"),
    ([(0, b"ZZ"), (5, b"JP"), (5, b"US")], [(0, b"ZZ")], "", "没有按地址递增"),
    ([(1, b"ZZ")], [(0, b"ZZ")], "", "第一条的起点不是 0"),
    ([(0, b"ZZ")], [(0, b"ZZ")], "ipv6.txt", "模块包里没有"),
])
def test_bad_modules_are_refused(tmp_path, v4, v6, drop, msg):
    z = module_zip(tmp_path / "m.zip", v4, v6, drop)
    with pytest.raises(c.Fail, match=msg):
        c.convert(str(z), VER)
    assert c.main([str(z), VER, str(tmp_path / "o")]) == 1


def test_lengths_must_match(tmp_path):
    with pytest.raises(c.Fail, match="对不上"):
        c.ranges(b"\0\0\0\0\0", b"ZZ", 4, "IPv4")
    with pytest.raises(c.Fail, match="对不上"):
        c.ranges(b"\0" * 8, b"ZZ", 4, "IPv4")
