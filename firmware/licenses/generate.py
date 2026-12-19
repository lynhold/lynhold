#!/usr/bin/env python3
"""第三方软件的许可声明（DESIGN.md D94、§17 R6）：固件构建时生成镜像里的
/usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt，管理界面"系统"页经 privweb 的 /licenses.txt 打开。

一个自成一体的纯文本文件（privweb 只给这一个 GET）：源代码怎么取得、按来源分组的组件清单（名字、版本、许可证），
然后是每一种许可证的全文（各一次），最后是各组件自带的版权和许可证文件（内容一样的只出现一次）。

来源和做法：
- OpenWrt 软件包：Image Builder 的 manifest（本次镜像要装的包和版本）对照软件源索引（`apk adbdump --format json`）
  里同名同版本的那一项，取它的 license。二进制包不带许可证文件，按 license 里的标识附上全文（texts/，取自 SPDX
  license-list-data，data.json 里记着来源和 sha256）。元数据里没有许可证的（几个 linux-firmware 的包）按 data.json
  的 no_license（名字、版本都要对上）。镜像出来以后再拿根文件系统里 apk 的数据库核对一遍（verify）。
- 自己编的：kmod-tpm-crb、kmod-amneziawg、amneziawg-tools（firmware/feed），以及镜像里改过的 OpenWrt 文件。
- 隧道程序 mask-tunnel（本项目改过的 sing-box，D95）：`go version -m` 列出编进去的 Go 模块；许可证文件取自构建用的
  Go 模块缓存（缺的先 `go mod download`），Go 标准库和运行时取自同一版本的 Go 工具链。主模块（sing-box）列成
  "mask-tunnel — a modified version of sing-box"：上游的版权行、GPL-3.0-or-later、上游的 LICENSE 原文（第 4 部分，
  带着它在 GPL 之外加的那一段），以及本项目的改动（六个补丁，GPL-3.0 §5(a)）。打过补丁的模块（`=> ../x`）注明补丁
  （sim/<模块名>-*.patch）。
- Xray（D124，上游 Xray-core 原样编的，MPL-2.0）：和隧道程序一样按 `go version -m` 列出主模块和编进去的模块，
  许可证文件取自 Go 模块缓存；模块不能被替换（原样的上游）。
- Rust：`cargo tree -e normal`，和固件构建一样的目标（--target，默认 x86_64-unknown-linux-musl）和特性，privd、privweb 各一次再合起来；
  只算普通依赖（build-dependencies、dev-dependencies 不算，它们不进二进制），过程宏照样算（它们生成的代码编进了二进制）；
  工作区自己的包（UNLICENSED）不算。另有静态链接进来的 Rust 标准库（工具链自带的 COPYRIGHT-library）、musl 和 LLVM libunwind。
- 管理界面：web/node_modules/.mask/bundled-packages.json（vite.config.ts 的插件在编译时记下每个输出文件里有哪些包），
  每个包的 package.json 和许可证文件，版本和 package-lock.json 核对。
- 数据（D127）：出口国家的离线库（IP2Location LITE，CC BY-SA 4.0），带上要求的署名；给了 --ipcountry-version 才有。

组件的许可证属于 MIT、BSD、ISC 这一类（要带上版权声明）却找不到它自己的许可证文件、OpenWrt 软件包没有许可证信息、
用到的许可证标识没有全文：生成失败（退出码 1），构建跟着停。输出只由输入决定（不含时间、不含本机的绝对路径）。

用法（firmware/build.sh 调用）：
  generate.py build --out FILE --repo DIR --ib DIR --manifest FILE --openwrt-version V --singbox BIN
                    --singbox-version V --xray BIN --xray-version V [--features F] [--revision R]
                    [--source-date YYYY-MM-DD] [--ipcountry-version V]
    （--singbox 是固件里的隧道程序 mask-tunnel，--singbox-version 是它报的版本，例如 1.14.4-mask；
     --xray 是固件里的 Xray，--xray-version 是它报的版本，例如 26.11.9）
  generate.py verify --notices FILE --root DIR      # 镜像的根文件系统：每个装上的 OpenWrt 软件包都列着、文件一样、
                                                    # 镜像里的 mask-tunnel、xray 各有一节，有出口国家的库时有数据一节
"""

from __future__ import annotations

import argparse
import hashlib
import html
import html.parser
import json
import os
import re
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-musl"  # --target 换别的（D153）


class Fail(Exception):
    """生成失败：许可证信息不全。消息里写明是哪个组件、缺什么"""


# ---------------------------------------------------------------- 文字


def clean(text: str) -> str:
    """许可证文件的文字：统一换行、去掉行尾空白和首尾的空行（内容不改）"""
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    lines = [ln.rstrip() for ln in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def norm(text: str) -> str:
    """比较用：小写、去掉引号、空白合成一个空格"""
    text = text.lower()
    text = re.sub(r"[\"'`“”‘’]", "", text)
    return re.sub(r"\s+", " ", text).strip()


def read_text(p: Path) -> str:
    return clean(p.read_bytes().decode("utf-8", errors="replace"))


LICENSE_FILE = re.compile(r"^(licen[cs]e|copying|notice|patents|unlicense|copyright)([-._ ].*)?$", re.IGNORECASE)
NOT_TEXT = re.compile(r"\.(go|rs|js|mjs|cjs|ts|json|ya?ml|html?|sh|py|toml|c|h|s)$", re.IGNORECASE)


def license_files(d: Path) -> list[Path]:
    """一个包的目录（只看顶层）里的许可证、版权、NOTICE、PATENTS 文件"""
    out = []
    for p in sorted(d.iterdir(), key=lambda x: x.name):
        if p.is_file() and LICENSE_FILE.match(p.name) and not NOT_TEXT.search(p.name):
            out.append(p)
    return out


def classify(text: str) -> list[str]:
    """按许可证文件的文字认出是哪一种（只给 Go 模块用：它们没有许可证的元数据）。认不出时是空的"""
    t = norm(text)
    ids = []
    if "apache license" in t and "version 2.0" in t:
        ids.append("Apache-2.0")
    if "mozilla public license" in t and ("version 2.0" in t or "v. 2.0" in t):
        ids.append("MPL-2.0")
        # MPL-2.0 的定义 1.12（Secondary License）列着 GPL、LGPL、AGPL：不是这个文件的许可证
        t = re.sub(r"secondary license means either the gnu general public license.*?any later versions of those "
                   r"licenses\.", "", t)
    if "gnu lesser general public license" in t:
        ids.append("LGPL-3.0" if "version 3" in t else "LGPL-2.1" if "version 2.1" in t else "LGPL")
    elif "gnu general public license" in t:
        later = "any later version" in t
        if "version 3" in t:
            ids.append("GPL-3.0-or-later" if later else "GPL-3.0-only")
        elif "version 2" in t:
            ids.append("GPL-2.0-or-later" if later else "GPL-2.0-only")
    if "permission is hereby granted, free of charge" in t and "the above copyright notice and this permission notice" in t:
        ids.append("MIT")
    if re.search(r"permission to use, copy, modify, (and/or|and) distribute this software for any purpose with or without fee", t):
        ids.append("ISC")
    if "redistribution and use in source and binary forms" in t:
        if "all advertising materials mentioning" in t:
            ids.append("BSD-4-Clause")
        elif re.search(r"neither the name|names of (its|the) contributors may|name of the author may not be used", t):
            ids.append("BSD-3-Clause")
        else:
            ids.append("BSD-2-Clause")
    if "this is free and unencumbered software released into the public domain" in t:
        ids.append("Unlicense")
    if "cc0" in t and "creative commons" in t:
        ids.append("CC0-1.0")
    if "altered source versions must be plainly marked" in t and "provided as-is" in t.replace("provided as-is,", "provided as-is"):
        ids.append("Zlib")
    if "additional ip rights grant (patents)" in t:
        ids.append("patent grant")
    return ids


# 只有这几类的组件才要求带着它自己的许可证文件（文件里有版权声明）
ATTRIBUTION = re.compile(r"\b(MIT|BSD|ISC|Zlib|Unicode|CDLA|X11|0BSD|BSL|NCSA|OpenSSL)\b", re.IGNORECASE)

# 标准 Apache-2.0 / MPL-2.0 附录里自带的占位符与说明句（用于判断条款外有没有填写组件自己的版权声明）
_BOILERPLATE_COPYRIGHT = (
    "copyright [yyyy] [name of copyright owner]",
    "the copyright notice for easier",
    "notices of copyright ownership",
)


def _satisfiable_without_own(expr: str) -> bool:
    """SPDX 表达式能否仅靠非 ATTRIBUTION 分支满足（按 AND/OR/括号 求值，/ 视为 OR，, 视为 AND）"""
    toks = re.findall(r"[(),/]|[^\s(),/]+", expr)
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(toks) and (toks[pos] == "/" or toks[pos].upper() == "OR"):
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(toks) and (toks[pos] == "," or toks[pos].upper() == "AND"):
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(toks):
            return False
        if toks[pos] == "(":
            pos += 1
            val = parse_or()
            if pos < len(toks) and toks[pos] == ")":
                pos += 1
                return val
            return False
        if toks[pos] in (")", "/", ",") or toks[pos].upper() in ("AND", "OR", "WITH"):
            return False
        ident = toks[pos]
        pos += 1
        if pos < len(toks) and toks[pos].upper() == "WITH":
            pos += 1
            if pos >= len(toks):
                return False
            ident = f"{ident} WITH {toks[pos]}"
            pos += 1
        return not ATTRIBUTION.search(ident)

    if not toks:
        return False
    ok = parse_or()
    return ok and pos == len(toks)


class HtmlText(html.parser.HTMLParser):
    """Rust 工具链的 COPYRIGHT-library.html 转成纯文本：pre 原样，别的段落合并空白"""

    BLOCK = frozenset({"p", "h1", "h2", "h3", "li", "div", "details", "summary", "pre", "br", "ul", "title"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.pre = 0
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("head", "style", "script"):
            self.skip += 1
        if tag in self.BLOCK:
            self.out.append("\n\n" if tag in ("h1", "h2", "h3", "p", "pre", "details") else "\n")
        if tag == "pre":
            self.pre += 1
        if tag in ("h1", "h2", "h3"):
            self.out.append({"h1": "# ", "h2": "## ", "h3": "### "}[tag])

    def handle_endtag(self, tag):
        if tag in ("head", "style", "script"):
            self.skip -= 1
        if tag == "pre":
            self.pre -= 1
        if tag in self.BLOCK:
            self.out.append("\n\n" if tag in ("h1", "h2", "h3", "p", "pre", "details") else "\n")

    def handle_data(self, data):
        if self.skip:
            return
        self.out.append(data if self.pre else re.sub(r"\s+", " ", data))

    def text(self) -> str:
        t = "".join(self.out)
        t = "\n".join(ln.rstrip() if ln.strip() else "" for ln in t.split("\n"))
        return clean(re.sub(r"\n{3,}", "\n\n", t))


def html_to_text(src: str) -> str:
    p = HtmlText()
    p.feed(src)
    p.close()
    return p.text()


# ---------------------------------------------------------------- 结果


@dataclass
class Comp:
    name: str
    version: str
    license: str
    note: str = ""
    texts: list[str] = field(default_factory=list)  # 第 3 部分：许可证全文（texts/ 里的文件名）
    notices: list[str] = field(default_factory=list)  # 第 4 部分：组件自带的文件（按内容的哈希）
    origin: str = ""  # OpenWrt 软件包：源码在软件源里的位置（feeds/base/…）和上游的地址，给 source-bundle.sh
    url: str = ""


@dataclass
class Section:
    key: str
    title: str
    intro: str
    comps: list[Comp] = field(default_factory=list)


WIDTH = 95


def wrap(text: str, indent: str = "") -> list[str]:
    return textwrap.wrap(text, WIDTH, initial_indent=indent, subsequent_indent=indent, break_on_hyphens=False,
                         break_long_words=False)


class Notices:
    def __init__(self, data: dict, texts_dir: Path) -> None:
        self.data = data
        self.texts_dir = texts_dir
        self.sections: list[Section] = []
        # 组件自带的文件：哈希 → (文件名们, 文字)
        self.files: dict[str, tuple[set[str], str]] = {}
        # Apache、MPL 的标准全文：条款部分，和条款以外（标题、附录）的长度
        self.canon = {}
        for k in data["texts"]:
            if k.split("-")[0] in ("Apache", "MPL"):
                t = self.text(k)
                core = self._canon_core(t)
                self.canon[k] = (core, len(norm(t).replace(core, "")))

    # ---- 仓库里带着的全文
    def text(self, key: str) -> str:
        meta = self.data["texts"].get(key)
        if meta is None:
            raise Fail(f"firmware/licenses/data.json 的 texts 里没有 {key}")
        raw = (self.texts_dir / key).read_bytes()
        if hashlib.sha256(raw).hexdigest() != meta["sha256"]:
            raise Fail(f"firmware/licenses/texts/{key} 的 sha256 和 data.json 里记的不一样")
        return clean(raw.decode("utf-8"))

    def full_texts(self, ids: list[str], who: str) -> list[str]:
        """许可证标识对应的全文。认不出的标识：失败"""
        table = {k.lower(): v for k, v in self.data["spdx_ids"].items()}
        out: list[str] = []
        for i in ids:
            keys = table.get(i.lower())
            if keys is None:
                raise Fail(f"{who}：许可证标识 {i} 没有全文（firmware/licenses/data.json 的 spdx_ids、texts/）")
            out += [k for k in keys if k not in out]
        return out

    def family_texts(self, ids: list[str], who: str) -> list[str]:
        """GPL、LGPL、MPL、Apache 这几类：组件自带的文件以外再附上全文（有的只带一段声明）"""
        fam = [i for i in ids if any(i.startswith(f) for f in self.data["full_text_families"]) and i != "LGPL"]
        return self.full_texts(fam, who)

    # ---- 组件自带的文件
    @staticmethod
    def _canon_core(text: str) -> str:
        t = norm(text)
        a = t.find("terms and conditions")
        b = t.rfind("end of terms and conditions")
        if a < 0 or b < 0:  # MPL：从定义开始到附录
            a, b = t.find("1. definitions"), t.rfind("exhibit a")
        return t[a:b] if a >= 0 and b > a else ""

    def canonical(self, text: str) -> str | None:
        """Apache、MPL 的标准全文（条款一字不差、条款以外没有填写的版权行）：用第 3 部分的那一份，不再重复"""
        core = self._canon_core(text)
        if not core:
            return None
        for key, (c, rest_len) in self.canon.items():
            if c and core == c:
                rest = norm(text).replace(core, "")
                rest_clean = rest
                for phrase in _BOILERPLATE_COPYRIGHT:
                    rest_clean = rest_clean.replace(phrase, "")
                # 条款以外只有标题和附录（不长于标准全文的那部分），没有填写的版权行、没有别的许可证
                if len(rest) <= rest_len + 200 and not re.search(r"copyright\b|©|\(c\)\s*\S", rest_clean):
                    return key
        return None

    def add_files(self, comp: Comp, files: list[Path], label: str, cut: str | None = None) -> None:
        for p in files:
            text = read_text(p)
            if cut and cut in text:
                text = clean(text[: text.index(cut)])
            if not text:
                continue
            key = self.canonical(text)
            if key:
                if key not in comp.texts:
                    comp.texts.append(key)
                continue
            self.add_notice(comp, f"{label}/{p.name}", text)

    def add_notice(self, comp: Comp, name: str, text: str) -> None:
        h = hashlib.sha256(text.encode()).hexdigest()
        names, _ = self.files.setdefault(h, (set(), text))
        names.add(name)
        if h not in comp.notices:
            comp.notices.append(h)

    def need_own_text(self, comp: Comp, who: str) -> None:
        """MIT、BSD、ISC 这一类要带上版权声明：没有它自己的许可证文件就失败"""
        if ATTRIBUTION.search(comp.license) and not comp.notices:
            # 可以选的另一种许可证（例如 MIT OR Apache-2.0 只带了 Apache 的全文）不要求版权声明：照那一种
            if _satisfiable_without_own(comp.license) and comp.texts:
                return
            raise Fail(f"{who}：许可证是 {comp.license}，但找不到它自己的许可证文件（版权声明）")

    # ---- 输出
    def render(self, header: list[str], source: list[str]) -> str:
        # 全文和组件文件的编号：按在清单里第一次出现的顺序
        tnum: dict[str, int] = {}
        nnum: dict[str, int] = {}
        users_t: dict[str, list[str]] = {}
        users_n: dict[str, list[str]] = {}
        for s in self.sections:
            for c in s.comps:
                for k in c.texts:
                    tnum.setdefault(k, len(tnum) + 1)
                    users_t.setdefault(k, []).append(c.name)
                for h in c.notices:
                    nnum.setdefault(h, len(nnum) + 1)
                    users_n.setdefault(h, []).append(f"{c.name} {c.version}")
        out = [*header, ""]
        out += ["=" * 79, "PART 1. HOW TO OBTAIN THE SOURCE CODE", "=" * 79, "", *source, ""]
        out += ["=" * 79, "PART 2. COMPONENTS", "=" * 79, ""]
        out += ["Each line: name, version, license (as recorded by the component), notes, and the license",
                "texts (T…, part 3) and component notices (N…, part 4) that apply.", ""]
        for i, s in enumerate(self.sections, 1):
            out += [f"2.{i} {s.title} ({len(s.comps)})", "-" * 79]
            out += [*wrap(s.intro), ""] if s.intro else []
            for c in s.comps:
                refs = [f"T{tnum[k]}" for k in c.texts] + [f"N{nnum[h]}" for h in c.notices]
                note = f" ({c.note})" if c.note else ""
                line = wrap(f"{c.license or '-'}{note} [{', '.join(refs)}]", "      ")
                # 第一行是名字和版本（verify 按这一行找软件包），说明另起一行、缩进
                out += [f"  - {c.name} {c.version}:", *line]
            out.append("")
        out += ["=" * 79, "PART 3. LICENSE TEXTS", "=" * 79, ""]
        for k, n in sorted(tnum.items(), key=lambda x: x[1]):
            meta = self.data["texts"][k]
            out += ["-" * 79, f"[T{n}] {meta['title']}", f"Used by {len(users_t[k])} component(s) listed in part 2.",
                    "-" * 79, "", self.text(k), ""]
        out += ["=" * 79, "PART 4. COMPONENT NOTICES", "=" * 79, "",
                "Copyright and license files shipped with the components, each distinct text once.", ""]
        for h, n in sorted(nnum.items(), key=lambda x: x[1]):
            names, text = self.files[h]
            users = sorted(set(users_n[h]))
            out += ["-" * 79, f"[N{n}]", *wrap("Files: " + ", ".join(sorted(names))),
                    *wrap("Used by: " + ", ".join(users)), "-" * 79, "", text, ""]
        return "\n".join(out).rstrip() + "\n"


# ---------------------------------------------------------------- OpenWrt


def parse_manifest(text: str) -> list[tuple[str, str]]:
    out = []
    for ln in text.splitlines():
        if not ln.strip():
            continue
        m = re.match(r"^(\S+) - (\S+)$", ln.strip())
        if not m:
            raise Fail(f"manifest 里认不出的一行：{ln!r}")
        out.append((m.group(1), m.group(2)))
    return sorted(out)


def parse_index(text: str) -> list[dict]:
    return json.loads(text).get("packages", [])


def license_ids(expr: str) -> list[str]:
    """OpenWrt 的 PKG_LICENSE：空格分开的几个标识，也可能有 OR、AND、WITH 和括号"""
    toks = [t for t in re.split(r"[\s(),]+", expr) if t and t.upper() not in ("OR", "AND", "WITH")]
    return list(dict.fromkeys(toks))


def openwrt(n: Notices, manifest: list[tuple[str, str]], indexes: list[list[dict]], version: str,
            revision: str) -> tuple[Section, list[Comp]]:
    by = {}
    for idx in indexes:
        for p in idx:
            by.setdefault((p.get("name"), p.get("version")), p)
    sec = Section("openwrt", f"OpenWrt {version} packages",
                  f"Binary packages of the OpenWrt {version} release ({revision}) installed in this image, "
                  "as listed by the OpenWrt Image Builder. The license is the one recorded in each package's "
                  "metadata (OpenWrt binary packages carry no license files); the full text of every license "
                  "named is in part 3. Project: https://openwrt.org/")
    own: list[Comp] = []
    nolic = n.data["openwrt"]["no_license"]
    extra = n.data["openwrt"]["extra"]
    for name, ver in manifest:
        p = by.get((name, ver))
        if p is None:
            raise Fail(f"OpenWrt 软件包 {name} {ver}：软件源索引里没有这个版本（拿不到它的许可证信息）")
        lic = (p.get("license") or "").strip()
        note = ""
        if not lic:
            o = nolic.get(name)
            if o is None or o["version"] != ver:
                raise Fail(f"OpenWrt 软件包 {name} {ver}：元数据里没有许可证，data.json 的 openwrt.no_license 里也没有"
                           f"（{'有的是 ' + o['version'] + ' 的' if o else '没有'}）：核对它的许可证再加上")
            lic, note = o["license"], f"no license in the package metadata; from {o['why']}"
        c = Comp(name, ver, lic, note, origin=p.get("origin") or "", url=p.get("url") or "")
        c.texts = n.full_texts(license_ids(lic), f"OpenWrt 软件包 {name}")
        e = extra.get(name)
        if e:
            if e["version"] != ver:
                raise Fail(f"OpenWrt 软件包 {name}：data.json 的 openwrt.extra 是 {e['version']} 的，现在是 {ver}")
            for k in e["texts"]:
                n.text(k)
                n.add_notice(c, k, n.text(k))
            c.note = "; ".join(x for x in (c.note, e["note"]) if x)
        if (p.get("origin") or "").startswith("feeds/mask/"):
            c.note = "; ".join(x for x in ("built by this project", c.note) if x)
            own.append(c)
        else:
            sec.comps.append(c)
    return sec, own


SECTION_BOOT = "Boot loader"


def boot_section(n: Notices, grub_version: str) -> Section:
    """刷机镜像引导分区里的 GRUB（DESIGN.md §14.5、D135）：Ubuntu noble 的二进制包原样取来，构建时用同一个包里的
    grub-mkimage 组装 core.img、bootx64.efi。不是 OpenWrt 的软件包，apk 的数据库里没有"""
    sec = Section("boot", SECTION_BOOT, "The boot loader in the boot partition of the disk images (not part of the "
                  "root file system).")
    c = Comp("GRUB", grub_version, "GPL-3.0-or-later",
             "https://www.gnu.org/software/grub/; from the Ubuntu binary packages grub-common, grub-pc-bin and "
             "grub-efi-amd64-bin, unmodified: boot.img and the modules are as shipped, core.img and "
             "efi/boot/bootx64.efi are assembled from them by grub-mkimage of the same version. Source: the Ubuntu "
             "source packages grub2 and grub2-unsigned of this version (snapshot.ubuntu.com)")
    c.texts = n.full_texts(license_ids(c.license), c.name)
    sec.comps.append(c)
    return sec


# ---------------------------------------------------------------- Go


def parse_buildinfo(text: str) -> dict:
    """`go version -m` 的输出"""
    info = {"go": "", "path": "", "main": "", "main_version": "", "deps": [], "settings": {}}
    lines = text.splitlines()
    if lines:
        m = re.match(r"^\S+: (go\S+)$", lines[0])
        if not m:
            raise Fail(f"go version -m 的第一行认不出：{lines[0]!r}")
        info["go"] = m.group(1)
    for ln in lines[1:]:
        f = ln.strip("\n").split("\t")
        f = [x for x in f if x != ""] if f and f[0] == "" else f
        if not f:
            continue
        kind = f[0]
        if kind == "path":
            info["path"] = f[1]
        elif kind == "mod":
            info["main"] = f[1]
            info["main_version"] = f[2] if len(f) > 2 else ""
        elif kind == "dep":
            info["deps"].append({"path": f[1], "version": f[2], "sum": f[3] if len(f) > 3 else "", "replace": ""})
        elif kind == "=>":
            if not info["deps"]:
                raise Fail("go version -m：替换（=>）前面没有模块")
            info["deps"][-1]["replace"] = f[1] + (f" {f[2]}" if len(f) > 2 else "")
        elif kind == "build":
            k, _, v = f[1].partition("=")
            info["settings"][k] = v
    return info


def modcache_dir(cache: Path, path: str, version: str) -> Path:
    esc = lambda s: re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), s)
    return cache / f"{esc(path)}@{esc(version)}"


# 隧道程序的名字（D95）：本项目改过的 sing-box 不用 sing-box 这个名字
PROGRAM = "mask-tunnel"
SECTION_GO = f"{PROGRAM} (a modified sing-box) and its Go modules"


def go_section(n: Notices, info: dict, singbox_version: str, cache: Path, goroot: Path, repo: Path,
               source_date: str = "") -> Section:
    upstream = re.sub(r"-mask(\..*)?$", "", singbox_version)
    if upstream == singbox_version:
        raise Fail(f"{PROGRAM} 的版本 {singbox_version} 不是本项目编的（应以 -mask 结尾）")
    tags = info["settings"].get("-tags", "")
    sec = Section("singbox", SECTION_GO,
                  f"The tunnel program {PROGRAM} {singbox_version} is a modified version of sing-box {upstream} "
                  "(https://github.com/SagerNet/sing-box), built by this project from the upstream source with the "
                  f"patches named below (build tags: {tags.replace(',', ', ')}). Some Go modules are newer than the "
                  "versions required by the upstream go.mod (security fixes, listed in sim/build-singbox.sh); the "
                  "versions below are the ones built into the program. Modules marked \"modified\" are "
                  "patched by this project. License files are taken from the Go module cache of the build, and "
                  f"those of the Go standard library and runtime from the {info['go']} toolchain.")
    if info["main"] != "github.com/sagernet/sing-box":
        raise Fail(f"go version -m 的主模块是 {info['main']!r}，不是 github.com/sagernet/sing-box")
    patches = lambda mod: sorted((repo / "sim").glob(f"{mod.rsplit('/', 1)[-1]}-*.patch"))
    own = patches("sing-box")
    if not (repo / "sim" / "sing-box-name.patch").exists():
        raise Fail(f"sim/ 里没有 sing-box 本身的补丁（sim/sing-box-name.patch：程序叫 {PROGRAM}，D95）")
    mods = [{"path": info["main"], "version": f"v{upstream}", "replace": "(devel)", "main": True}] + info["deps"]
    for d in mods:
        who, files, ids, lic = go_module(cache, d)
        note = ""
        name, version = d["path"], d["version"]
        if d.get("main"):
            # GPL-3.0 §5(a)：改过的作品要醒目地写明改过、给出相关的日期。上游的版权行照 LICENSE 原样写出
            cr = next((ln.strip() for p in files for ln in read_text(p).splitlines()
                       if re.match(r"\s*Copyright\b", ln)), "")
            if not cr:
                raise Fail(f"{who}：LICENSE 里找不到版权行（Copyright …）")
            # 改名的补丁单独写；sing-box 本身另外的补丁（改功能的）写在后面
            changed = ", ".join(f"sim/{p.name}" for p in own if p.name != "sing-box-name.patch")
            patched_files = sorted(
                {p for dep in info["deps"] if dep["replace"] for p in patches(dep["path"])},
                key=lambda p: p.name,
            )
            patched = ", ".join(f"sim/{p.name}" for p in patched_files)
            when = f" as of {source_date}" if source_date else ""
            name, version = PROGRAM, f"{singbox_version} \u2014 a modified version of sing-box v{upstream}"
            suffix = f", with its modules patched ({patched})" if patched else ""
            changed = f", changed ({changed})" if changed else ""
            note = (f"upstream: sing-box, {cr}, Go module github.com/sagernet/sing-box; modified by this "
                    f"project{when}: built from the upstream v{upstream} source, renamed to {PROGRAM} "
                    f"(sim/sing-box-name.patch){changed}{suffix}")
        elif d["replace"]:
            if not d["replace"].startswith("../"):
                raise Fail(f"{who}：替换成了 {d['replace']}（只认本项目打补丁用的 ../<模块名>）")
            ps = patches(d["path"])
            if not ps:
                raise Fail(f"{who}：打了补丁（=> {d['replace']}），但 sim/ 里没有 {d['path'].rsplit('/', 1)[-1]}-*.patch")
            note = "modified by this project: " + ", ".join(f"sim/{p.name}" for p in ps)
        sec.comps.append(go_comp(n, d, who, files, ids, Comp(name, version, lic, note)))
    sec.comps.insert(1, go_stdlib(n, info, goroot))
    return sec


def go_module(cache: Path, d: dict) -> tuple[str, list[Path], list[str], str]:
    """一个 Go 模块在模块缓存里的许可证文件、认出的许可证：缺了就失败"""
    who = f"Go 模块 {d['path']} {d['version']}"
    mdir = modcache_dir(cache, d["path"], d["version"])
    if not mdir.is_dir():
        raise Fail(f"{who}：Go 模块缓存里没有（{cache} 下的 {mdir.name}），先 go mod download")
    files = license_files(mdir)
    if not files:
        raise Fail(f"{who}：模块里找不到许可证文件")
    ids: list[str] = []
    for p in files:
        ids += [i for i in classify(read_text(p)) if i not in ids]
    lic = ", ".join(i for i in ids if i != "patent grant")
    if not lic:
        raise Fail(f"{who}：认不出许可证文件（{', '.join(p.name for p in files)}）是哪一种许可证")
    return who, files, ids, lic


def go_comp(n: Notices, d: dict, who: str, files: list[Path], ids: list[str], c: Comp) -> Comp:
    c.texts = n.family_texts(ids, who)
    n.add_files(c, files, f"{d['path']}@{d['version']}")
    n.need_own_text(c, who)
    return c


def go_stdlib(n: Notices, info: dict, goroot: Path) -> Comp:
    """Go 标准库和运行时：许可证文件取自同一版本的 Go 工具链"""
    c = Comp("Go standard library and runtime", info["go"], "BSD-3-Clause")
    files = [p for p in (goroot / "LICENSE", goroot / "PATENTS") if p.is_file()]
    if not (goroot / "LICENSE").is_file():
        raise Fail(f"Go {info['go']} 工具链里没有 LICENSE（{goroot}）")
    n.add_files(c, files, f"go{info['go'].removeprefix('go')}")
    return c


# Xray（D124）：上游 Xray-core 原样编的（sim/build-xray.sh），装在 /usr/bin/xray
XRAY_MODULE = "github.com/xtls/xray-core"
SECTION_XRAY = "Xray and its Go modules"


def xray_section(n: Notices, info: dict, xray_version: str, cache: Path, goroot: Path) -> Section:
    if info["main"] != XRAY_MODULE:
        raise Fail(f"Xray：go version -m 的主模块是 {info['main']!r}，不是 {XRAY_MODULE}")
    mv = info["main_version"]
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", mv):
        raise Fail(f"Xray：主模块的版本是 {mv!r}（应是 Go 模块代理给的版本，sim/build-xray.sh 按发布标签的提交编）")
    changed = [d["path"] for d in info["deps"] if d["replace"]]
    if changed:
        raise Fail(f"Xray 是原样编的，模块不该被替换：{', '.join(changed)}")
    sec = Section("xray", SECTION_XRAY,
                  f"Xray {xray_version} (https://github.com/XTLS/Xray-core, release tag v{xray_version}, Go module "
                  f"{XRAY_MODULE} {mv}) is used unmodified: built by this project from the upstream source of that "
                  "release (sim/build-xray.sh). Some Go modules are newer than the versions required by the upstream "
                  "go.mod (security fixes, listed in sim/build-xray.sh); the versions below are the ones built into "
                  "the program. License files are taken from the Go module cache of the build, and those of the Go "
                  f"standard library and runtime from the {info['go']} toolchain.")
    main = {"path": XRAY_MODULE, "version": mv, "replace": ""}
    who, files, ids, lic = go_module(cache, main)
    sec.comps.append(go_comp(n, main, who, files, ids, Comp(
        "Xray", xray_version, lic, f"Xray-core, Go module {XRAY_MODULE} {mv}, unmodified")))
    sec.comps.append(go_stdlib(n, info, goroot))
    for d in info["deps"]:
        who, files, ids, lic = go_module(cache, d)
        sec.comps.append(go_comp(n, d, who, files, ids, Comp(d["path"], d["version"], lic)))
    return sec


# ---------------------------------------------------------------- 数据（D127）
# 出口国家的离线库：IP2Location LITE 的国家库，CC BY-SA 4.0，要求署名。firmware/build.sh 从 Go 模块
# github.com/phuslu/iploc 的模块包里取数据文件（模块自己的代码不进镜像），转成 /usr/share/mask/ipcountry.bin
SECTION_DATA = "Data"
IPCOUNTRY_FILE = "usr/share/mask/ipcountry.bin"


def data_section(n: Notices, ipcountry_version: str) -> Section:
    ip = n.data["ipcountry"]
    sec = Section("data", SECTION_DATA, f"Data files included in this image. {ip['attribution']}")
    c = Comp(ip["name"], ipcountry_version, ip["license"],
             f"{ip['url']}; {ip['attribution']} Converted by this project (firmware/ipcountry/convert.py, privd-gen ipdb) "
             f"into /{IPCOUNTRY_FILE} from the data files of the Go module {ip['module']} {ipcountry_version}, "
             "which republishes the IP2Location LITE data each month; the module's code is not included")
    c.texts = n.full_texts(license_ids(c.license), c.name)
    sec.comps.append(c)
    return sec


# ---------------------------------------------------------------- Rust


def parse_tree(text: str) -> set[tuple[str, str]]:
    """`cargo tree --prefix none --format '{p}'` 的输出"""
    out = set()
    for ln in text.splitlines():
        m = re.match(r"^(\S+) v(\S+)", ln.strip())
        if m:
            out.add((m.group(1), m.group(2)))
    return out


def rust_section(n: Notices, metadata: dict, trees: dict[str, str], sysroot: Path, rustc: str, llvm: str,
                 musl: str) -> Section:
    members = set(metadata.get("workspace_members", []))
    pkgs = {(p["name"], p["version"]): p for p in metadata["packages"]}
    want: set[tuple[str, str]] = set()
    for t in trees.values():
        want |= parse_tree(t)
    bins = ", ".join(sorted(trees))
    sec = Section("rust", f"Rust crates and libraries ({bins})",
                  f"Crates in the normal dependency graph of {bins} for the firmware target ({TARGET}) "
                  "and features, from Cargo.lock: build-dependencies and dev-dependencies are excluded; "
                  "procedural macros (marked) are included because the code they generate is compiled in. "
                  "License files are taken from the crate sources in the Cargo registry. The Rust standard "
                  "library, musl and LLVM libunwind are linked statically by the Rust toolchain.")
    for name, ver in sorted(want, key=lambda x: (x[0].lower(), x[1])):
        p = pkgs.get((name, ver))
        if p is None:
            raise Fail(f"Rust crate {name} {ver}：cargo metadata 里没有")
        if p["id"] in members:
            continue
        who = f"Rust crate {name} {ver}"
        lic = (p.get("license") or "").strip()
        d = Path(p["manifest_path"]).parent
        files = license_files(d)
        if p.get("license_file"):
            lf = d / p["license_file"]
            if lf.is_file() and lf not in files:
                files.append(lf)
            lic = lic or f"see {p['license_file']}"
        if not lic:
            raise Fail(f"{who}：Cargo.toml 里没有 license，也没有 license-file")
        macro = any("proc-macro" in t.get("kind", []) for t in p.get("targets", []))
        c = Comp(name, ver, lic, "proc-macro" if macro else "")
        c.texts = n.family_texts(license_ids(lic.replace("/", " ")), who)
        n.add_files(c, files, f"{name}-{ver}")
        n.need_own_text(c, who)
        sec.comps.append(c)
    # 工具链静态链接进来的
    doc = sysroot / "share" / "doc" / "rust"
    std = Comp("Rust standard library", rustc, "Apache-2.0 OR MIT (and the licenses in its COPYRIGHT-library notice)")
    cr = doc / "COPYRIGHT-library.html"
    if not cr.is_file():
        raise Fail(f"Rust 工具链里没有 {cr}")
    std.texts = ["Apache-2.0.txt"]
    n.add_notice(std, "rust/COPYRIGHT-library", html_to_text(cr.read_text(encoding="utf-8")))
    sec.comps.append(std)
    m = Comp("musl", musl, "MIT", "C library, statically linked into the Rust programs")
    key = n.data["rust"]["musl_copyright"].format(version=musl)
    n.add_notice(m, key, n.text(key))
    sec.comps.append(m)
    u = Comp("LLVM libunwind", llvm, "Apache-2.0 WITH LLVM-exception", "from the Rust toolchain")
    u.texts = ["Apache-2.0.txt"]
    exc = doc / "licenses" / "LLVM-exception.txt"
    if not exc.is_file():
        raise Fail(f"Rust 工具链里没有 {exc}")
    n.add_notice(u, "rust/licenses/LLVM-exception.txt", read_text(exc))
    sec.comps.append(u)
    return sec


# ---------------------------------------------------------------- 管理界面


def web_section(n: Notices, web: Path) -> Section:
    bundled = json.loads((web / "node_modules" / ".mask" / "bundled-packages.json").read_text())
    lock = json.loads((web / "package-lock.json").read_text())["packages"]
    sec = Section("web", "Web UI",
                  "Third-party code in the files of the web UI that the router serves to the administrator's "
                  "browser, as recorded by the build (web/vite.config.ts). License files are taken from "
                  "node_modules; versions are checked against package-lock.json.")
    where = {"main": "compiled into the main file", "jsQR": "loaded on demand as a separate file",
             "wifiqr": "loaded on demand as a separate file"}
    seen: dict[str, Comp] = {}
    emb = n.data["web"]["embedded"]
    for chunk in sorted(bundled):
        for pkg in bundled[chunk]:
            if pkg.startswith("unknown:"):
                raise Fail(f"管理界面的 {chunk} 里有认不出来源的代码：{pkg[8:]}")
            loc = where.get(chunk, f"in {chunk}")
            if pkg in seen:
                seen[pkg].note += f"; {loc}"
                continue
            who = f"管理界面的 {pkg}"
            if pkg in emb:
                e = emb[pkg]
                name, ver = pkg.rsplit("@", 1)
                c = Comp(name, ver, e["license"], f"{e['note']}; {loc}")
                n.add_notice(c, f"{name}@{ver}/LICENSE", n.text(e["text"]))
            elif re.match(r"^(@[^/]+/)?[^@]+@", pkg):
                raise Fail(f"{who}：不在 node_modules 里，data.json 的 web.embedded 里也没有")
            else:
                d = web / "node_modules" / pkg
                pj = json.loads((d / "package.json").read_text())
                ver = pj["version"]
                locked = lock.get(f"node_modules/{pkg}", {}).get("version")
                if locked != ver:
                    raise Fail(f"{who}：node_modules 里是 {ver}，package-lock.json 里是 {locked}")
                lic = pj.get("license") or ""
                if not lic:
                    raise Fail(f"{who}：package.json 里没有 license")
                c = Comp(pkg, ver, lic, loc)
                c.texts = n.family_texts(license_ids(lic.replace("/", " ")), who)
                n.add_files(c, license_files(d), f"{pkg}@{ver}", cut=n.data["web"]["cut"].get(pkg))
                n.need_own_text(c, who)
            seen[pkg] = c
    sec.comps = sorted(seen.values(), key=lambda c: c.name.lower())
    return sec


# ---------------------------------------------------------------- 自己编的、改过的


def own_section(n: Notices, kmods: list[Comp], kernel: str, manifest: list[tuple[str, str]]) -> Section:
    sec = Section("own", "Built or modified by this project",
                  "Components of this image that this project builds from third-party source, and OpenWrt files "
                  "it modifies (shell and ucode scripts, shipped in source form).")
    for c in kmods:
        if c.name == "kmod-tpm-crb":
            c.note = f"built by this project from the Linux {kernel} source (drivers/char/tpm/tpm_crb.c), recipe firmware/feed/tpm-crb"
        elif c.name == "kmod-amneziawg":
            c.note = ("built by this project from the upstream amneziawg-linux-kernel-module source, unmodified, "
                      f"against the Linux {kernel} kernel of this image, recipe firmware/feed/amneziawg")
        elif c.name == "amneziawg-tools":
            c.note = ("built by this project from the upstream amneziawg-tools source, unmodified (the awg program), "
                      "recipe firmware/feed/amneziawg-tools")
        sec.comps.append(c)
    versions = dict(manifest)
    lic = {c.name: c.license for c in ow.comps} if (ow := next((s for s in n.sections if s.key == "openwrt"), None)) else {}
    for pkg, path in [("netifd", "/lib/netifd/proto/dhcp.sh"), ("hostapd-common", "/etc/init.d/wpad"),
                      ("wifi-scripts", "/usr/share/ucode/wifi/supplicant.uc"),
                      ("odhcp6c", "/lib/netifd/dhcpv6.script")]:
        if pkg not in versions:
            raise Fail(f"manifest 里没有 {pkg}（firmware/build.sh 改了它的 {path}）")
        c = Comp(f"{pkg}: {path}", versions[pkg], lic.get(pkg, ""),
                 f"modified by this project (firmware/build.sh); part of the OpenWrt package {pkg} {versions[pkg]}")
        c.texts = n.full_texts(license_ids(c.license), c.name)
        sec.comps.append(c)
    return sec


# ---------------------------------------------------------------- 组装


# 本项目的源代码在哪里（D139）：仓库地址只写在这一处
REPO_URL = "https://github.com/lynhold/lynhold"
PROJECT_LICENSE = "GPL-3.0-or-later"


def source_part(info: dict) -> list[str]:
    return [
        *wrap("The programs of this project itself (privd, privparse, privweb, the web UI, the firewall rules and "
              "the platform scripts) are free software: you can redistribute them and modify them under the terms "
              "of the GNU General Public License as published by the Free Software Foundation, either version 3 "
              "of the License, or (at your option) any later version. They come with no warranty. The text of "
              "the GNU General Public License version 3 is in part 3. Their source code is published at "
              f"{REPO_URL} (source revision {info['revision']})."),
        "",
        *wrap("Some of the components listed in part 2 are licensed under the GNU General Public License "
              "(GPL), the GNU Lesser General Public License (LGPL) or the Mozilla Public License (MPL). The "
              "complete source code of this firmware build, including the source code of these components as "
              "used in this firmware, is published as a source code bundle next to the firmware image of each "
              "release, at:"),
        "",
        f"    {REPO_URL}/releases",
        "",
        *wrap("If you received this firmware and cannot download the source code bundle from that address, "
              f"ask for it at {REPO_URL}/issues. For at least three years after this firmware version was last "
              "distributed, a complete machine-readable copy of the source code is given to anyone who asks, "
              "for a charge no more than the cost of physically performing the distribution."),
        "",
        "For each firmware build, the source code bundle (assembled with firmware/source-bundle.sh) contains:",
        "- this project's source code at the source revision of the build (project/, an archive of the",
        "  repository);",
        (f"- {PROGRAM} (a modified version of sing-box): the upstream sing-box source of version "
         f"{info['singbox_upstream']}"),
        "  as published by its authors, the patches applied by this project (sim/*.patch), the build",
        f"  script (sim/build-singbox.sh), the Go toolchain version ({info['go']}) and the list of Go modules",
        "  with their checksums;",
        (f"- Xray, used unmodified: the upstream Xray-core source of version {info['xray']} (release tag"),
        f"  v{info['xray']}) as published by its authors, the build script (sim/build-xray.sh, which also names",
        f"  the modules taken at newer versions), the Go toolchain version ({info['xray_go']}) and the list of Go",
        "  modules with their checksums;",
        *(["- kmod-tpm-crb: the package recipe of this project (firmware/feed/tpm-crb) and the exact Linux",
           f"  kernel source ({info['kernel']}) and OpenWrt SDK it is built with;"] if info["tpm_crb"] else []),
        "- kmod-amneziawg and amneziawg-tools: the package recipes of this project (firmware/feed/amneziawg,",
        "  firmware/feed/amneziawg-tools), the upstream source at the pinned commits and the OpenWrt SDK they",
        "  are built with;",
        f"- the OpenWrt {info['openwrt']} packages, used unmodified: the OpenWrt release, its source revision",
        "  and the revisions of the package feeds, with download addresses and checksums.",
        "",
        (f"This firmware: OpenWrt {info['openwrt']} ({info['openwrt_revision']}), {TARGET.split('-')[0].replace('_', '-')}; "
         f"source revision {info['revision']}."),
    ]


def generate(data: dict, texts_dir: Path, *, manifest: list[tuple[str, str]], indexes: list[list[dict]],
             openwrt_version: str, openwrt_revision: str, kernel: str, buildinfo: dict, singbox_version: str,
             xray_buildinfo: dict, xray_version: str, gomodcache: Path, goroot: Path, repo: Path, metadata: dict, trees: dict[str, str], sysroot: Path,
             rustc: str, llvm: str, musl: str, web: Path, revision: str,
             grub: str = "", source_date: str = "", xray_goroot: Path | None = None,
             ipcountry_version: str = ""
             ) -> tuple[str, str]:
    """许可声明的全文，和 OpenWrt 软件包的表"""
    n = Notices(data, texts_dir)
    ow, own = openwrt(n, manifest, indexes, openwrt_version, openwrt_revision)
    n.sections = [ow]
    n.sections += [own_section(n, own, kernel, manifest),
                   go_section(n, buildinfo, singbox_version, gomodcache, goroot, repo, source_date),
                   xray_section(n, xray_buildinfo, xray_version, gomodcache, xray_goroot or goroot),
                   rust_section(n, metadata, trees, sysroot, rustc, llvm, musl),
                   web_section(n, web)]
    if ipcountry_version:
        n.sections.append(data_section(n, ipcountry_version))
    if grub:
        n.sections.append(boot_section(n, grub))
    # 第 1 部分说本项目的程序用 GPL-3.0，全文在第 3 部分：得真有这一份（隧道程序 mask-tunnel 用它，正常总在）
    if not any(k in c.texts for k in n.full_texts([PROJECT_LICENSE], "this project") for s in n.sections for c in s.comps):
        raise Fail("第 3 部分没有 GPL-3.0 的全文，第 1 部分说本项目的程序用它")
    total = ", ".join(f"{s.title} {len(s.comps)}" for s in n.sections)
    header = [
        "THIRD-PARTY SOFTWARE NOTICES",
        "=" * 79,
        "",
        *wrap("This firmware contains the third-party software listed in part 2, each component under its "
              "own license. Part 3 has the full text of each license named, each text once; part 4 has the "
              "copyright and license files shipped with individual components, each distinct text once. Part 1 "
              "has the license of this project's own programs and says how to obtain the source code."),
        "",
        *wrap(f"Components by origin: {total}."),
    ]
    info = {"singbox_upstream": re.sub(r"-mask(\..*)?$", "", singbox_version), "go": buildinfo["go"],
            "xray": xray_version, "xray_go": xray_buildinfo["go"],
            "kernel": f"Linux {kernel}", "openwrt": openwrt_version, "openwrt_revision": openwrt_revision,
            "revision": revision, "tpm_crb": any(name == "kmod-tpm-crb" for name, _ in manifest)}
    text = n.render(header, source_part(info))
    # OpenWrt 软件包的表（给 source-bundle.sh）：名字、版本、许可证、源码在软件源里的位置、上游的地址
    rows = sorted((c for s in n.sections if s.key in ("openwrt", "own") for c in s.comps if c.origin),
                  key=lambda c: c.name)
    return text, "".join(f"{c.name}\t{c.version}\t{c.license}\t{c.origin}\t{c.url}\n" for c in rows)


def counts(text: str) -> dict[str, int]:
    """生成的文件里每个来源的组件数（2.N 的标题）"""
    return {m.group(1): int(m.group(2)) for m in re.finditer(r"^2\.\d+ (.+) \((\d+)\)$", text, re.MULTILINE)}


# ---------------------------------------------------------------- 跑工具


def run(*cmd: str, cwd: Path | None = None, env: dict | None = None) -> str:
    r = subprocess.run(cmd, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise Fail(f"{' '.join(cmd)} 失败（{r.returncode}）：{r.stderr.strip()[-2000:]}")
    return r.stdout


def musl_version(sysroot: Path) -> str:
    """Rust 工具链给 musl 目标带的 libc.a 是哪个版本的 musl（库里有一个版本号字符串）"""
    lib = sysroot / "lib" / "rustlib" / TARGET / "lib" / "self-contained" / "libc.a"
    found = set(re.findall(rb"\x00(1\.\d+\.\d+)\x00", lib.read_bytes()))
    if len(found) != 1:
        raise Fail(f"认不出 {lib} 的 musl 版本：{sorted(found)}")
    return found.pop().decode()


def collect_and_generate(a: argparse.Namespace) -> tuple[str, str]:
    global TARGET
    TARGET = a.target
    repo, ib = Path(a.repo).resolve(), Path(a.ib).resolve()
    data = json.loads((HERE / "data.json").read_text())
    apk = ib / "staging_dir" / "host" / "bin" / "apk"
    manifest = parse_manifest(Path(a.manifest).read_text())
    idx_files = sorted((ib / "dl").glob("APKINDEX.*.tar.gz")) + [ib / "packages" / "packages.adb"]
    indexes = [parse_index(run(str(apk), "adbdump", "--format", "json", str(f))) for f in idx_files]
    m = re.search(r"^REVISION:=(\S+)$", (ib / "include" / "version.mk").read_text(), re.MULTILINE)
    if not m:
        raise Fail(f"Image Builder 的 include/version.mk 里没有 REVISION（{ib}）")
    rev = m.group(1)
    kernel = next((v.split("~")[0] for k, v in manifest if k == "kernel"), "")
    if not kernel:
        raise Fail("manifest 里没有 kernel")
    # 隧道程序（mask-tunnel）：编进去的模块都要在模块缓存里（沿用以前编好的引擎时缓存可能被清过）：缺的下载
    bi_text = run("go", "version", "-m", a.singbox)
    bi = parse_buildinfo(bi_text)
    goenv = {"GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "auto"}
    cache = Path(run("go", "env", "GOMODCACHE", env=goenv).strip())
    missing = [f"{d['path']}@{d['version']}" for d in bi["deps"] if not modcache_dir(cache, d["path"], d["version"]).is_dir()]
    upstream = re.sub(r"-mask(\..*)?$", "", a.singbox_version)
    if not modcache_dir(cache, "github.com/sagernet/sing-box", f"v{upstream}").is_dir():
        missing.append(f"github.com/sagernet/sing-box@v{upstream}")
    # Xray（原样的上游，D124）：主模块和编进去的模块
    xbi = parse_buildinfo(run("go", "version", "-m", a.xray))
    for d in [{"path": xbi["main"], "version": xbi["main_version"]}] + xbi["deps"]:
        if d["version"].startswith("v") and not modcache_dir(cache, d["path"], d["version"]).is_dir():
            missing.append(f"{d['path']}@{d['version']}")
    if missing:
        run("go", "mod", "download", *sorted(set(missing)), cwd=Path("/"), env=goenv)
    goroot = Path(run("go", "env", "GOROOT", cwd=Path("/"), env={**goenv, "GOTOOLCHAIN": bi["go"]}).strip())
    xgoroot = Path(run("go", "env", "GOROOT", cwd=Path("/"), env={**goenv, "GOTOOLCHAIN": xbi["go"]}).strip())
    # Rust：和 firmware/build.sh 的 cargo build 一样的目标和特性
    feats = ["--features", a.features] if a.features else []
    trees = {
        "privd, privparse": run("cargo", "tree", "-p", "privd", "--no-default-features", *feats, "--target", TARGET,
                                "-e", "normal", "--prefix", "none", "--format", "{p}", "--locked", cwd=repo),
        "privweb": run("cargo", "tree", "-p", "privweb", "--no-default-features", "--target", TARGET, "-e", "normal",
                       "--prefix", "none", "--format", "{p}", "--locked", cwd=repo),
    }
    metadata = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET,
                              cwd=repo))
    # 在仓库里运行：rust-toolchain.toml 定的版本（在别的目录里 rustup 用默认的工具链）
    sysroot = Path(run("rustc", "--print", "sysroot", cwd=repo).strip())
    vv = run("rustc", "-vV", cwd=repo)
    rustc = re.search(r"^release: (\S+)", vv, re.MULTILINE).group(1)
    llvm = re.search(r"^LLVM version: (\S+)", vv, re.MULTILINE).group(1)
    revision = a.revision or run("git", "-C", str(repo), "rev-parse", "HEAD").strip()
    # 改动的日期（GPL-3.0 §5(a)）：给了就用；否则用构建的 SOURCE_DATE_EPOCH（firmware/build.sh 设成这次提交的时间）
    source_date = a.source_date
    if not source_date and os.environ.get("SOURCE_DATE_EPOCH", "").isdigit():
        source_date = time.strftime("%Y-%m-%d", time.gmtime(int(os.environ["SOURCE_DATE_EPOCH"])))
    return generate(data, HERE / "texts", manifest=manifest, indexes=indexes, openwrt_version=a.openwrt_version,
                    openwrt_revision=rev, kernel=kernel, buildinfo=bi,
                    singbox_version=a.singbox_version, xray_buildinfo=xbi, xray_version=a.xray_version,
                    xray_goroot=xgoroot, gomodcache=cache, goroot=goroot, repo=repo, metadata=metadata,
                    trees=trees, sysroot=sysroot, rustc=rustc, llvm=llvm, musl=musl_version(sysroot),
                    web=repo / "web", revision=revision, grub=a.grub_version, source_date=source_date,
                    ipcountry_version=a.ipcountry_version)


def verify(notices: Path, root: Path) -> list[str]:
    """镜像的根文件系统里：许可声明就是生成的那一份，每个装上的 OpenWrt 软件包（apk 的数据库）都列着同一个版本"""
    text = (root / "usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt").read_text()
    problems = []
    if text != notices.read_text():
        problems.append("镜像里的 THIRD_PARTY_NOTICES.txt 和生成的不一样")
    # 镜像里的 Go 程序（隧道程序、Xray）：许可声明里要有它们那一节
    for prog, title in (("usr/bin/mask-tunnel", SECTION_GO), ("usr/bin/xray", SECTION_XRAY)):
        if (root / prog).exists() and not re.search(rf"^2\.\d+ {re.escape(title)} \(\d+\)$", text, re.MULTILINE):
            problems.append(f"镜像里有 /{prog}，许可声明里没有它那一节（{title}）")
    # 出口国家的离线库（D127）：要有数据那一节（署名）
    if (root / IPCOUNTRY_FILE).exists() and not re.search(rf"^2\.\d+ {SECTION_DATA} \(\d+\)$", text, re.MULTILINE):
        problems.append(f"镜像里有 /{IPCOUNTRY_FILE}，许可声明里没有数据那一节（IP2Location LITE 的署名）")
    db = (root / "lib/apk/db/installed").read_text()
    for block in db.split("\n\n"):
        f = {ln[0]: ln[2:] for ln in block.splitlines() if len(ln) > 1 and ln[1] == ":" and ln[0] in "PV"}
        if "P" in f and f"\n  - {f['P']} {f.get('V', '')}:\n" not in text:
            problems.append(f"装上的软件包 {f['P']} {f.get('V')} 不在许可声明里")
    return problems


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True)
    b.add_argument("--repo", required=True)
    b.add_argument("--ib", required=True, help="OpenWrt Image Builder 的目录")
    b.add_argument("--manifest", required=True, help="make manifest 的输出")
    b.add_argument("--openwrt-version", required=True)
    b.add_argument("--singbox", required=True, help="固件里的隧道程序 mask-tunnel（本项目改过的 sing-box，D95）")
    b.add_argument("--singbox-version", required=True, help="mask-tunnel version 报的版本（例如 1.14.4-mask）")
    b.add_argument("--xray", required=True, help="固件里的 Xray（上游原样编的，D124）")
    b.add_argument("--xray-version", required=True, help="xray version 报的版本（例如 26.11.9）")
    b.add_argument("--features", default="", help="privd 编译时加的特性（和 cargo build 一样）")
    b.add_argument("--ipcountry-version", default="", help="出口国家的离线库取自 github.com/phuslu/iploc 的哪个版本"
                   "（D127，例如 v1.0.20261201）；不给就没有数据那一节")
    b.add_argument("--target", default=TARGET, help="Rust 的目标（firmware/build.sh 的 RUST_TARGET）")
    b.add_argument("--grub-version", default="", help="刷机镜像引导分区里的 GRUB（Ubuntu 的二进制包）的版本，"
                   "例如 2.12-1ubuntu7.3（firmware/build.sh 的 GRUB_VERSION）")
    b.add_argument("--revision", default="", help="源代码的版本（默认 git rev-parse HEAD）")
    b.add_argument("--source-date", default="", help="改动的日期 YYYY-MM-DD（默认按 SOURCE_DATE_EPOCH；都没有就不写）")
    b.add_argument("--packages-out", default="", help="另外写一张 OpenWrt 软件包的表（名字、版本、许可证、源码位置、"
                   "上游地址，制表符分隔），给 firmware/source-bundle.sh")
    v = sub.add_parser("verify")
    v.add_argument("--notices", required=True)
    v.add_argument("--root", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "build":
            text, packages = collect_and_generate(a)
            Path(a.out).write_text(text)
            if a.packages_out:
                Path(a.packages_out).write_text(packages)
            c = counts(text)
            print(f"{a.out}：{len(text.encode())} 字节；" + "，".join(f"{k} {v}" for k, v in c.items()))
        else:
            problems = verify(Path(a.notices), Path(a.root))
            if problems:
                for p in problems:
                    print(p, file=sys.stderr)
                return 1
            print("镜像里的许可声明和装上的软件包一致")
    except Fail as e:
        print(f"许可声明：{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
