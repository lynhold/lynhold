#!/usr/bin/env python3
"""出口国家的离线库（DESIGN.md D127）：把 Go 模块 github.com/phuslu/iploc 的模块包转成 `privd-gen ipdb` 的文本输入。

模块包（Go 模块代理上的 zip）里的数据文件：
  ipv4be.bin  每个 IPv4 区间的起点，4 字节大端，按地址排序
  ipv4.txt    每个区间的国家代码，2 个 ASCII 大写字母，一个接一个（没有换行）
  ipv6be.gz   每个 IPv6 区间的起点，16 字节大端（gzip 压缩）
  ipv6.txt    同上
一个区间管到下一个区间的起点。输出每行"区间起点 国家代码"，先 IPv4 后 IPv6，各自按地址排序；
合并、IPv6 按 /64 收拢、去掉 IPv4 映射段都由 privd-gen ipdb 做。

用法：convert.py <模块包.zip> <版本，例如 v1.0.20261201> <输出文件>
只用标准库；读的是下载来的文件，用 python3 -I 运行。
"""

from __future__ import annotations

import gzip
import ipaddress
import sys
import zipfile

MODULE = "github.com/phuslu/iploc"


class Fail(Exception):
    pass


def ranges(starts: bytes, codes: bytes, width: int, family: str) -> list[tuple[int, str]]:
    if len(starts) % width or len(codes) % 2 or len(starts) // width != len(codes) // 2:
        raise Fail(f"{family}：起点 {len(starts)} 字节、国家代码 {len(codes)} 字节，对不上")
    out = []
    prev = -1
    for i in range(len(codes) // 2):
        start = int.from_bytes(starts[i * width:(i + 1) * width], "big")
        cc = codes[2 * i:2 * i + 2]
        if not (cc.isalpha() and cc.isupper()):
            raise Fail(f"{family}：第 {i + 1} 条的国家代码 {cc!r} 不是两个大写字母")
        if start <= prev:
            raise Fail(f"{family}：第 {i + 1} 条的起点没有按地址递增")
        prev = start
        out.append((start, cc.decode("ascii")))
    if not out or out[0][0] != 0:
        raise Fail(f"{family}：第一条的起点不是 0")
    return out


def convert(zip_path: str, version: str) -> str:
    pre = f"{MODULE}@{version}/"
    with zipfile.ZipFile(zip_path) as z:
        names = set(z.namelist())
        need = [pre + n for n in ("ipv4be.bin", "ipv4.txt", "ipv6be.gz", "ipv6.txt")]
        missing = [n for n in need if n not in names]
        if missing:
            raise Fail(f"模块包里没有 {', '.join(missing)}（版本对吗？）")
        v4 = ranges(z.read(need[0]), z.read(need[1]), 4, "IPv4")
        v6 = ranges(gzip.decompress(z.read(need[2])), z.read(need[3]), 16, "IPv6")
    lines = [f"{ipaddress.IPv4Address(s)} {cc}\n" for s, cc in v4]
    lines += [f"{ipaddress.IPv6Address(s)} {cc}\n" for s, cc in v6]
    return "".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    try:
        text = convert(argv[0], argv[1])
    except (Fail, zipfile.BadZipFile, OSError, EOFError) as e:
        print(f"ipcountry/convert.py：{e}", file=sys.stderr)
        return 1
    with open(argv[2], "w", encoding="ascii") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
