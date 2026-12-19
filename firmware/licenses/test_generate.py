"""firmware/licenses/generate.py 的测试（DESIGN.md D94、§15）：python3 -m pytest firmware/licenses

前一半用小的假输入测每一种来源的规则（缺许可证就失败、补丁要有文件、标准全文只出现一次、输出不含本机的路径、
两次输出一样）；后一半（test_real_*）用这台机器上真的输入（OpenWrt Image Builder、固件的 mask-tunnel、Cargo、
web/node_modules）跑一遍完整的生成，核对每个来源的每个组件都在。没有这些输入时跳过。
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
_spec = importlib.util.spec_from_file_location("generate", HERE / "generate.py")
g = importlib.util.module_from_spec(_spec)
sys.modules["generate"] = g
_spec.loader.exec_module(g)

DATA = json.loads((HERE / "data.json").read_text())
MIT = """MIT License

Copyright (c) 2020 {who}

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction.

The above copyright notice and this permission notice shall be included in all copies or substantial portions of
the Software.
"""
APACHE = (HERE / "texts" / "Apache-2.0.txt").read_text()
MPL = (HERE / "texts" / "MPL-2.0.txt").read_text()
BSD3 = """Copyright (c) 2009 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that ...
Neither the name of Google Inc. nor the names of its contributors may be used to endorse or promote products.
"""


def notices() -> g.Notices:
    return g.Notices(DATA, HERE / "texts")


# ---------------------------------------------------------------- 文字和分类


def test_classify_license_texts():
    assert g.classify(MIT.format(who="A")) == ["MIT"]
    assert g.classify(APACHE) == ["Apache-2.0"]
    assert g.classify(BSD3) == ["BSD-3-Clause"]
    assert g.classify("Redistribution and use in source and binary forms, with or without modification") == \
        ["BSD-2-Clause"]
    gpl = "GNU GENERAL PUBLIC LICENSE Version 3 ... either version 3 of the License, or (at your option) any later version."
    assert g.classify(gpl) == ["GPL-3.0-or-later"]
    assert g.classify("Permission to use, copy, modify, and/or distribute this software for any purpose with or "
                      "without fee is hereby granted") == ["ISC"]
    assert g.classify("Additional IP Rights Grant (Patents)") == ["patent grant"]
    assert g.classify("All rights reserved. Do not copy.") == []
    # MPL-2.0 的全文在定义 1.12（Secondary License）里提到 GPL、LGPL、AGPL：只认成 MPL-2.0
    assert g.classify(MPL) == ["MPL-2.0"]


def test_standard_apache_text_once_other_text_as_notice():
    n = notices()
    c = g.Comp("m", "1", "Apache-2.0")
    # 同一份条款、空白不同、附录里的占位符没填：用第 3 部分的标准全文
    assert n.canonical(APACHE) == "Apache-2.0.txt"
    assert n.canonical(re.sub(r"\n", "\n   ", APACHE)) == "Apache-2.0.txt"
    assert n.canonical((HERE / "texts" / "MPL-2.0.txt").read_text()) == "MPL-2.0.txt"
    # 后面接着别的许可证（gVisor 的 LICENSE 那样）、附录里填了版权：组件自己的文件
    assert n.canonical(APACHE + "\n------\nSome files carry the following license:\n" + MIT.format(who="X")) is None
    assert n.canonical(APACHE.replace("Copyright [yyyy] [name of copyright owner]", "Copyright 2019 Example Ltd")) \
        is None
    assert n.canonical(APACHE.replace("Copyright [yyyy] [name of copyright owner]", "©2024 Example Ltd")) is None
    assert n.canonical(APACHE.replace("Copyright [yyyy] [name of copyright owner]", "Copyright Example Ltd")) is None
    assert n.canonical(MIT.format(who="A")) is None
    n.add_notice(c, "a/LICENSE", MIT.format(who="A"))
    n.add_notice(c, "b/LICENSE", MIT.format(who="A"))
    assert len(n.files) == 1 and n.files[next(iter(n.files))][0] == {"a/LICENSE", "b/LICENSE"}


def test_vendored_texts_match_their_recorded_hashes():
    n = notices()
    for k in DATA["texts"]:
        assert n.text(k)
    listed = {p.name for p in (HERE / "texts").iterdir()}
    assert listed == set(DATA["texts"]), "texts/ 里的文件和 data.json 一一对应"
    for keys in DATA["spdx_ids"].values():
        assert set(keys) <= set(DATA["texts"])


def test_tampered_text_fails(tmp_path):
    d = tmp_path / "texts"
    d.mkdir()
    for k in DATA["texts"]:
        (d / k).write_bytes((HERE / "texts" / k).read_bytes())
    (d / "MIT.txt").write_text("changed")
    with pytest.raises(g.Fail, match="sha256"):
        g.Notices(DATA, d).text("MIT.txt")


# ---------------------------------------------------------------- OpenWrt

INDEX = [
    {"name": "busybox", "version": "1.37.0-r6", "license": "GPL-2.0", "origin": "feeds/base/utils/busybox"},
    {"name": "libbpf1", "version": "1.6.2-r1", "license": "LGPL-2.1 OR BSD-2-Clause", "origin": "feeds/base/libs"},
    {"name": "bnx2-firmware", "version": "20261019-r3", "license": "", "origin": "feeds/base/firmware/linux-firmware"},
    {"name": "kmod-tpm-crb", "version": "6.12.112-r1", "license": "GPL-2.0-only", "origin": "feeds/mask/feeds/mask/tpm-crb"},
    {"name": "libc", "version": "1.2.5-r5", "license": "GPL-3.0-with-GCC-exception", "origin": "feeds/base/libs/toolchain"},
    # 另一个版本（dl/ 里留着的旧索引）：不能拿来顶替
    {"name": "dnsmasq", "version": "2.90-r1", "license": "GPL-2.0", "origin": "feeds/base/network/services/dnsmasq"},
]


def test_openwrt_every_manifest_package_with_its_license():
    man = g.parse_manifest("busybox - 1.37.0-r6\nlibbpf1 - 1.6.2-r1\nbnx2-firmware - 20261019-r3\n"
                           "kmod-tpm-crb - 6.12.112-r1\nlibc - 1.2.5-r5\n")
    sec, own = g.openwrt(notices(), man, [INDEX], "25.12.6", "r1-abc")
    names = {c.name: c for c in sec.comps}
    assert set(names) == {"busybox", "libbpf1", "bnx2-firmware", "libc"}
    assert [c.name for c in own] == ["kmod-tpm-crb"], "自己编的不算 OpenWrt 的"
    assert names["libbpf1"].texts == ["LGPL-2.1-only.txt", "BSD-2-Clause.txt"]
    assert names["bnx2-firmware"].license == "LicenseRef-LICENCE.bnx2" and "WHENCE" in names["bnx2-firmware"].note
    assert names["libc"].texts == ["GPL-3.0-only.txt", "GCC-exception-3.1.txt"] and names["libc"].notices


def test_boot_loader_is_ubuntu_grub_with_gpl3_text():
    sec = g.boot_section(notices(), "2.12-1ubuntu7.3")
    assert sec.title == g.SECTION_BOOT
    [c] = sec.comps
    assert (c.name, c.version, c.license, c.texts) == ("GRUB", "2.12-1ubuntu7.3", "GPL-3.0-or-later", ["GPL-3.0-only.txt"])
    assert "grub-efi-amd64-bin" in c.note and "grub2-unsigned" in c.note


@pytest.mark.parametrize("index,manifest,msg", [
    (INDEX, "dnsmasq - 2.93-r2\n", "没有这个版本"),
    ([{"name": "x", "version": "1", "license": "", "origin": "feeds/base/x"}], "x - 1\n", "元数据里没有许可证"),
    ([{"name": "bnx2-firmware", "version": "20270101-r1", "license": "", "origin": "f"}], "bnx2-firmware - 20270101-r1\n",
     "没有许可证"),
    ([{"name": "x", "version": "1", "license": "Weird-1.0", "origin": "f"}], "x - 1\n", "没有全文"),
    ([{"name": "libc", "version": "1.2.6-r1", "license": "GPL-2.0", "origin": "f"}], "libc - 1.2.6-r1\n", "openwrt.extra"),
])
def test_openwrt_missing_license_information_fails(index, manifest, msg):
    with pytest.raises(g.Fail, match=msg):
        g.openwrt(notices(), g.parse_manifest(manifest), [index], "25.12.6", "r1")


def test_license_ids():
    assert g.license_ids("GPL-2.0 BSD-3-Clause") == ["GPL-2.0", "BSD-3-Clause"]
    assert g.license_ids("GPL-2.0-or-later OR LGPL-3.0-or-later") == ["GPL-2.0-or-later", "LGPL-3.0-or-later"]
    assert g.license_ids("(MIT OR Apache-2.0) AND Unicode-3.0") == ["MIT", "Apache-2.0", "Unicode-3.0"]


# ---------------------------------------------------------------- Go

BUILDINFO = """sing-box: go1.25.5
\tpath\tgithub.com/sagernet/sing-box/cmd/sing-box
\tmod\tgithub.com/sagernet/sing-box\t(devel)\t
\tdep\tgithub.com/Foo/bar\tv1.0.0\th1:aaa=
\tdep\tgithub.com/sagernet/sing-tun\tv0.9.7\th1:bbb=
\t=>\t../sing-tun\t(devel)\t
\tdep\tgolang.org/x/net\tv0.50.0\th1:ccc=
\tbuild\t-tags=with_quic,with_utls
\tbuild\tCGO_ENABLED=0
"""


def fake_go(tmp_path: Path, files: dict[str, dict[str, str]]) -> tuple[Path, Path, Path]:
    cache, goroot, repo = tmp_path / "mod", tmp_path / "goroot", tmp_path / "repo"
    for mod, fs in files.items():
        path, ver = mod.split("@")
        d = g.modcache_dir(cache, path, ver)
        d.mkdir(parents=True)
        for name, text in fs.items():
            (d / name).write_text(text)
    goroot.mkdir()
    (goroot / "LICENSE").write_text(BSD3)
    (goroot / "PATENTS").write_text("Additional IP Rights Grant (Patents)\n")
    (repo / "sim").mkdir(parents=True)
    (repo / "sim" / "sing-tun-fix.patch").write_text("--- a\n+++ b\n")
    (repo / "sim" / "sing-box-name.patch").write_text("--- a\n+++ b\n")
    (repo / "sim" / "sing-box-route-fix.patch").write_text("--- a\n+++ b\n")
    return cache, goroot, repo


GPL3_NOTICE = "This program is free software ... GNU General Public License ... version 3 ... any later version."
# sing-box 的 LICENSE：版权行、GPL 的声明，再加它自己的一段（D95）
SB_LICENSE = ("Copyright (C) 2022 by Upstream Author <a@example.org>\n\n" + GPL3_NOTICE +
              "\n\nIn addition, no derivative work may use the name or imply association\nwith this application "
              "without prior consent.\n")


def go_files():
    return {
        "github.com/sagernet/sing-box@v1.14.4": {"LICENSE": SB_LICENSE},
        "github.com/xtls/xray-core@v1.260327.1-0.20261109052709-676eaf66f8f0": {"LICENSE": MPL},
        "github.com/sagernet/sing@v0.5.1": {"LICENSE": GPL3_NOTICE},
        "github.com/Foo/bar@v1.0.0": {"LICENSE": MIT.format(who="Foo")},
        "github.com/sagernet/sing-tun@v0.9.7": {"LICENSE": GPL3_NOTICE},
        "golang.org/x/net@v0.50.0": {"LICENSE": BSD3, "PATENTS": "Additional IP Rights Grant (Patents)\n"},
    }


def test_go_buildinfo_and_modules(tmp_path):
    info = g.parse_buildinfo(BUILDINFO)
    assert info["go"] == "go1.25.5" and info["main"] == "github.com/sagernet/sing-box"
    assert [d["path"] for d in info["deps"]] == ["github.com/Foo/bar", "github.com/sagernet/sing-tun", "golang.org/x/net"]
    assert info["deps"][1]["replace"] == "../sing-tun (devel)" and info["deps"][0]["replace"] == ""
    assert info["settings"]["-tags"] == "with_quic,with_utls"
    cache, goroot, repo = fake_go(tmp_path, go_files())
    sec = g.go_section(notices(), info, "1.14.4-mask", cache, goroot, repo, "2026-11-30")
    by = {c.name: c for c in sec.comps}
    # 主模块是本项目的隧道程序（D95）：叫 mask-tunnel，写明是改过的 sing-box、上游的版权行、改动（补丁）和日期
    assert list(by)[:2] == ["mask-tunnel", "Go standard library and runtime"]
    main = by["mask-tunnel"]
    assert main.version == "1.14.4-mask \u2014 a modified version of sing-box v1.14.4"
    assert main.license == "GPL-3.0-or-later"
    assert main.texts == ["GPL-3.0-only.txt"], "只带一段声明：附上全文"
    assert "Copyright (C) 2022 by Upstream Author <a@example.org>" in main.note
    assert "modified by this project as of 2026-11-30" in main.note
    assert "renamed to mask-tunnel (sim/sing-box-name.patch), changed (sim/sing-box-route-fix.patch)" in main.note
    assert "sim/sing-tun-fix.patch" in main.note
    assert sec.title == "mask-tunnel (a modified sing-box) and its Go modules"
    assert "mask-tunnel 1.14.4-mask is a modified version of sing-box 1.14.4" in sec.intro
    # 上游的 LICENSE 原样进第 4 部分（带着在 GPL 之外加的那一段）
    n = notices()
    g.go_section(n, info, "1.14.4-mask", cache, goroot, repo)
    assert any("no derivative work may use the name" in t for _, t in n.files.values())
    assert "sim/sing-tun-fix.patch" in by["github.com/sagernet/sing-tun"].note
    assert by["github.com/Foo/bar"].license == "MIT" and by["github.com/Foo/bar"].notices
    assert len(by["golang.org/x/net"].notices) == 2, "LICENSE 和 PATENTS"


@pytest.mark.parametrize("change,msg", [
    (lambda f: f.pop("golang.org/x/net@v0.50.0"), "模块缓存里没有"),
    (lambda f: f["github.com/Foo/bar@v1.0.0"].clear(), "找不到许可证文件"),
    (lambda f: f["github.com/Foo/bar@v1.0.0"].update({"LICENSE": "All rights reserved."}), "认不出"),
])
def test_go_module_without_license_fails(tmp_path, change, msg):
    files = go_files()
    change(files)
    cache, goroot, repo = fake_go(tmp_path, files)
    with pytest.raises(g.Fail, match=msg):
        g.go_section(notices(), g.parse_buildinfo(BUILDINFO), "1.14.4-mask", cache, goroot, repo)


def test_go_replaced_module_needs_its_patch(tmp_path):
    cache, goroot, repo = fake_go(tmp_path, go_files())
    (repo / "sim" / "sing-tun-fix.patch").unlink()
    with pytest.raises(g.Fail, match="sing-tun-"):
        g.go_section(notices(), g.parse_buildinfo(BUILDINFO), "1.14.4-mask", cache, goroot, repo)
    with pytest.raises(g.Fail, match="-mask"):
        g.go_section(notices(), g.parse_buildinfo(BUILDINFO), "1.14.4", cache, goroot, repo)


# Xray（D124）：上游原样编的，go install 按发布标签的提交编，主模块是伪版本
BUILDINFO_XRAY = """xray: go1.25.5
\tpath\tgithub.com/xtls/xray-core/main
\tmod\tgithub.com/xtls/xray-core\tv1.260327.1-0.20261109052709-676eaf66f8f0\th1:xxx=
\tdep\tgithub.com/sagernet/sing\tv0.5.1\th1:ddd=
\tdep\tgolang.org/x/net\tv0.50.0\th1:ccc=
\tbuild\tCGO_ENABLED=0
"""


def test_xray_section_lists_xray_unmodified_and_its_modules(tmp_path):
    info = g.parse_buildinfo(BUILDINFO_XRAY)
    assert info["main"] == "github.com/xtls/xray-core" and info["main_version"] == "v1.260327.1-0.20261109052709-676eaf66f8f0"
    cache, goroot, repo = fake_go(tmp_path, go_files())
    sec = g.xray_section(notices(), info, "26.11.9", cache, goroot)
    assert sec.title == "Xray and its Go modules"
    assert "Xray 26.11.9" in sec.intro and "unmodified" in sec.intro and "v1.260327.1-0.20261109052709-676eaf66f8f0" in sec.intro
    assert "release tag v26.11.9" in sec.intro
    by = {c.name: c for c in sec.comps}
    assert list(by) == ["Xray", "Go standard library and runtime", "github.com/sagernet/sing", "golang.org/x/net"]
    xray = by["Xray"]
    assert xray.version == "26.11.9" and xray.license == "MPL-2.0" and "unmodified" in xray.note
    # 标准的 MPL-2.0 全文只进第 3 部分一次，不再当组件文件重复
    assert xray.texts == ["MPL-2.0.txt"] and xray.notices == []
    assert by["github.com/sagernet/sing"].license == "GPL-3.0-or-later"
    assert by["github.com/sagernet/sing"].texts == ["GPL-3.0-only.txt"]


@pytest.mark.parametrize("change,msg", [
    (lambda t: t.replace("\tdep\tgolang.org/x/net\tv0.50.0\th1:ccc=\n",
                         "\tdep\tgolang.org/x/net\tv0.50.0\th1:ccc=\n\t=>\t../net\t(devel)\t\n"), "不该被替换"),
    (lambda t: t.replace("v1.260327.1-0.20261109052709-676eaf66f8f0\th1:xxx=", "(devel)\t"), "主模块的版本"),
    (lambda t: t.replace("\tmod\tgithub.com/xtls/xray-core", "\tmod\tgithub.com/other/xray"), "不是 github.com/xtls"),
    (lambda t: t.replace("golang.org/x/net\tv0.50.0", "golang.org/x/net\tv0.51.0"), "模块缓存里没有"),
])
def test_xray_section_refuses_changed_or_missing_modules(tmp_path, change, msg):
    cache, goroot, repo = fake_go(tmp_path, go_files())
    with pytest.raises(g.Fail, match=msg):
        g.xray_section(notices(), g.parse_buildinfo(change(BUILDINFO_XRAY)), "26.11.9", cache, goroot)


def test_go_main_module_needs_the_rename_patch_and_a_copyright_line(tmp_path):
    """sing-box 本身要有改名的补丁（D95：程序叫 mask-tunnel）；它的 LICENSE 里要有上游的版权行（照原样写出）"""
    cache, goroot, repo = fake_go(tmp_path / "a", go_files())
    (repo / "sim" / "sing-box-name.patch").unlink()
    with pytest.raises(g.Fail, match="sing-box-name.patch"):
        g.go_section(notices(), g.parse_buildinfo(BUILDINFO), "1.14.4-mask", cache, goroot, repo)
    files = go_files()
    files["github.com/sagernet/sing-box@v1.14.4"]["LICENSE"] = GPL3_NOTICE
    cache, goroot, repo = fake_go(tmp_path / "b", files)
    with pytest.raises(g.Fail, match="版权行"):
        g.go_section(notices(), g.parse_buildinfo(BUILDINFO), "1.14.4-mask", cache, goroot, repo)
    # 没有日期时不写 "as of"
    cache, goroot, repo = fake_go(tmp_path / "c", go_files())
    sec = g.go_section(notices(), g.parse_buildinfo(BUILDINFO), "1.14.4-mask", cache, goroot, repo)
    assert "modified by this project: built from" in sec.comps[0].note


# ---------------------------------------------------------------- Rust


def fake_rust(tmp_path: Path, crates: dict[str, tuple[str, dict[str, str], bool]]):
    pkgs = [{"id": "path+file:///repo/privd#0.1.0", "name": "privd", "version": "0.1.0", "license": "UNLICENSED",
             "manifest_path": str(tmp_path / "privd" / "Cargo.toml"), "targets": [{"kind": ["lib"]}]}]
    for nv, (lic, files, macro) in crates.items():
        name, ver = nv.split("@")
        d = tmp_path / "registry" / f"{name}-{ver}"
        d.mkdir(parents=True)
        for f, t in files.items():
            (d / f).write_text(t)
        pkgs.append({"id": f"registry+x#{name}@{ver}", "name": name, "version": ver, "license": lic,
                     "license_file": None, "manifest_path": str(d / "Cargo.toml"),
                     "targets": [{"kind": ["proc-macro" if macro else "lib"]}]})
    meta = {"packages": pkgs, "workspace_members": ["path+file:///repo/privd#0.1.0"]}
    tree = "privd v0.1.0 (/repo/privd)\n" + "".join(
        f"{nv.split('@')[0]} v{nv.split('@')[1]}{' (proc-macro)' if c[2] else ''}\n{nv.split('@')[0]} "
        f"v{nv.split('@')[1]} (*)\n" for nv, c in crates.items())
    sysroot = tmp_path / "sysroot"
    doc = sysroot / "share" / "doc" / "rust"
    (doc / "licenses").mkdir(parents=True)
    (doc / "COPYRIGHT-library.html").write_text("<html><head><title>x</title></head><body><h1>Notices</h1>"
                                                "<p>Dual  licensed.</p><pre>  keep\n   this</pre></body></html>")
    (doc / "licenses" / "LLVM-exception.txt").write_text("LLVM Exceptions to the Apache 2.0 License\n")
    return meta, {"privd": tree}, sysroot


def test_rust_crates_of_the_shipped_graph(tmp_path):
    meta, trees, sysroot = fake_rust(tmp_path, {
        "serde@1.0.0": ("MIT OR Apache-2.0", {"LICENSE-MIT": MIT.format(who="Serde"), "LICENSE-APACHE": APACHE}, False),
        "serde_derive@1.0.0": ("MIT OR Apache-2.0", {"LICENSE-MIT": MIT.format(who="Serde")}, True),
        "yasna@0.5.2": ("MIT OR Apache-2.0", {"LICENSE-APACHE": APACHE}, False),
    })
    sec = g.rust_section(notices(), meta, trees, sysroot, "1.97.0", "22.1.6", "1.2.5")
    by = {c.name: c for c in sec.comps}
    assert "privd" not in by, "工作区自己的包不算"
    assert list(by) == ["serde", "serde_derive", "yasna", "Rust standard library", "musl", "LLVM libunwind"]
    assert by["serde_derive"].note == "proc-macro"
    assert by["serde"].texts == ["Apache-2.0.txt"] and len(by["serde"].notices) == 1
    assert by["yasna"].notices == [] and by["yasna"].texts == ["Apache-2.0.txt"], "MIT OR Apache：照 Apache"


def test_rust_mit_crate_without_its_license_file_fails(tmp_path):
    meta, trees, sysroot = fake_rust(tmp_path, {"zmij@1.0.0": ("MIT", {}, False)})
    with pytest.raises(g.Fail, match="zmij 1.0.0.*找不到它自己的许可证文件"):
        g.rust_section(notices(), meta, trees, sysroot, "1.97.0", "22.1.6", "1.2.5")
    meta, trees, sysroot = fake_rust(tmp_path / "b", {"x@1.0.0": ("", {}, False)})
    with pytest.raises(g.Fail, match="没有 license"):
        g.rust_section(notices(), meta, trees, sysroot, "1.97.0", "22.1.6", "1.2.5")


@pytest.mark.parametrize("expr,ok", [
    ("MIT OR Apache-2.0", True),
    ("MIT/Apache-2.0", True),
    ("MIT OR GPL-2.0-or-later", True),
    ("(MIT AND BSD-3-Clause) OR Apache-2.0", True),
    ("MIT AND (GPL-3.0-only OR Apache-2.0)", False),
    ("(MIT OR Apache-2.0) AND BSD-3-Clause", False),
    ("(MIT OR Apache-2.0) AND Unicode-3.0", False),
    ("MIT AND Apache-2.0", False),
])
def test_spdx_need_own_text(expr, ok):
    n = notices()
    c = g.Comp("pkg", "1.0.0", expr, texts=["Apache-2.0.txt"])
    if ok:
        n.need_own_text(c, "pkg")
    else:
        with pytest.raises(g.Fail, match="找不到它自己的许可证文件"):
            n.need_own_text(c, "pkg")


def test_go_dynamic_replaced_patches_and_own_section_scope(tmp_path):
    bi_extra = BUILDINFO + "\tdep\tgithub.com/example/extra\tv0.1.0\th1:ddd=\n\t=>\t../extra\t(devel)\t\n"
    files = go_files()
    files["github.com/example/extra@v0.1.0"] = {"LICENSE": MIT.format(who="Extra")}
    cache, goroot, repo = fake_go(tmp_path, files)
    (repo / "sim" / "extra-tweak.patch").write_text("--- a\n+++ b\n")
    sec = g.go_section(notices(), g.parse_buildinfo(bi_extra), "1.14.4-mask", cache, goroot, repo)
    assert "sim/extra-tweak.patch" in sec.comps[0].note
    # own_section 只给 kmod-tpm-crb 写 tpm_crb.c 说明，AmneziaWG 的两个写上游源码和配方
    n = notices()
    kmods = [
        g.Comp("kmod-tpm-crb", "6.12-r1", "GPL-2.0-only", "built by this project"),
        g.Comp("kmod-other", "6.12-r1", "GPL-2.0-only", "built by this project"),
        g.Comp("kmod-amneziawg", "3.1-r1", "GPL-2.0-only", "built by this project"),
        g.Comp("amneziawg-tools", "3.1-r1", "GPL-2.0-only", "built by this project"),
    ]
    man = [("netifd", "1"), ("hostapd-common", "1"), ("wifi-scripts", "1"), ("odhcp6c", "1")]
    n.sections = [g.Section("openwrt", "OpenWrt", "", [
        g.Comp("netifd", "1", "GPL-2.0"),
        g.Comp("hostapd-common", "1", "BSD-3-Clause"),
        g.Comp("wifi-scripts", "1", "GPL-2.0"),
        g.Comp("odhcp6c", "1", "GPL-2.0"),
    ])]
    own = g.own_section(n, kmods, "6.12", man)
    by = {c.name: c for c in own.comps}
    assert "tpm_crb.c" in by["kmod-tpm-crb"].note
    assert "tpm_crb.c" not in by["kmod-other"].note
    assert "firmware/feed/amneziawg," in by["kmod-amneziawg"].note + "," and "6.12" in by["kmod-amneziawg"].note
    assert "firmware/feed/amneziawg-tools" in by["amneziawg-tools"].note


def test_html_to_text():
    t = g.html_to_text("<html><head><title>T</title></head><body><h2>Short</h2>Dual\n  licensed"
                       "<pre>  a\n    b</pre><p>x &amp; y</p></body></html>")
    assert t == "## Short\n\nDual licensed\n\n  a\n    b\n\nx & y"


# ---------------------------------------------------------------- 管理界面


def fake_web(tmp_path: Path, bundled: dict, pkgs: dict[str, tuple[str, str, dict[str, str]]], lock_override=None):
    web = tmp_path / "web"
    (web / "node_modules" / ".mask").mkdir(parents=True)
    (web / "node_modules" / ".mask" / "bundled-packages.json").write_text(json.dumps(bundled))
    lock = {"packages": {}}
    for name, (ver, lic, files) in pkgs.items():
        d = web / "node_modules" / name
        d.mkdir(parents=True)
        (d / "package.json").write_text(json.dumps({"name": name, "version": ver, "license": lic}))
        for f, t in files.items():
            (d / f).write_text(t)
        lock["packages"][f"node_modules/{name}"] = {"version": ver}
    lock["packages"].update(lock_override or {})
    (web / "package-lock.json").write_text(json.dumps(lock))
    return web


WEB_PKGS = {
    "svelte": ("5.58.0", "MIT", {"LICENSE.md": MIT.format(who="Svelte")}),
    "clsx": ("2.1.1", "MIT", {"license": MIT.format(who="Luke")}),
    "jsqr": ("1.4.0", "Apache-2.0", {"LICENSE": APACHE}),
    "vite": ("8.3.8", "MIT", {"LICENSE.md": "# Vite core license\n" + MIT.format(who="Vite") +
                               "\n# Licenses of bundled dependencies\nlots of other text\n"}),
}


def test_web_ui_packages_from_the_bundle(tmp_path):
    web = fake_web(tmp_path, {"main": ["@oxc-project/runtime@0.156.0", "clsx", "svelte", "vite"], "jsQR": ["jsqr"]},
                   WEB_PKGS)
    n = notices()
    sec = g.web_section(n, web)
    by = {c.name: c for c in sec.comps}
    assert list(by) == ["@oxc-project/runtime", "clsx", "jsqr", "svelte", "vite"]
    assert by["jsqr"].note == "loaded on demand as a separate file" and by["jsqr"].texts == ["Apache-2.0.txt"]
    assert by["svelte"].note == "compiled into the main file"
    vite = n.files[by["vite"].notices[0]][1]
    assert "Vite" in vite and "lots of other text" not in vite, "Vite 的 LICENSE.md 只取它自己的那一段"


@pytest.mark.parametrize("bundled,override,msg", [
    ({"main": ["unknown:weird/helper.js"]}, None, "认不出来源"),
    ({"main": ["@x/y@1.0.0"]}, None, "web.embedded"),
    ({"main": ["svelte"]}, {"node_modules/svelte": {"version": "5.0.0"}}, "package-lock.json"),
])
def test_web_ui_unknown_code_fails(tmp_path, bundled, override, msg):
    web = fake_web(tmp_path, bundled, WEB_PKGS, override)
    with pytest.raises(g.Fail, match=msg):
        g.web_section(notices(), web)


def test_web_ui_mit_package_without_license_file_fails(tmp_path):
    pkgs = {**WEB_PKGS, "clsx": ("2.1.1", "MIT", {})}
    with pytest.raises(g.Fail, match="clsx"):
        g.web_section(notices(), fake_web(tmp_path, {"main": ["clsx"]}, pkgs))
    # 斜杠写法（MIT/Apache-2.0）和 rust_section 一样识别 Apache 全文
    pkgs_slash = {**WEB_PKGS, "dual": ("1.0.0", "MIT/Apache-2.0", {"LICENSE": APACHE})}
    sec = g.web_section(notices(), fake_web(tmp_path / "slash", {"main": ["dual"]}, pkgs_slash))
    assert sec.comps[0].texts == ["Apache-2.0.txt"]


# ---------------------------------------------------------------- 整份


def whole(tmp_path: Path, ipcountry: str = "") -> str:
    cache, goroot, repo = fake_go(tmp_path / "go", go_files())
    meta, trees, sysroot = fake_rust(tmp_path / "rust", {
        "serde@1.0.0": ("MIT OR Apache-2.0", {"LICENSE-MIT": MIT.format(who="Serde")}, False)})
    web = fake_web(tmp_path / "w", {"main": ["svelte"], "jsQR": ["jsqr"]}, WEB_PKGS)
    man = g.parse_manifest("busybox - 1.37.0-r6\nkmod-tpm-crb - 6.12.112-r1\nlibc - 1.2.5-r5\nkernel - 6.12.112~x-r1\n"
                           "netifd - 2026.02.26-r2\nhostapd-common - 2025.08.26-r7\nwifi-scripts - 1.0-r1\n"
                           "odhcp6c - 2026.06.27~10a52220-r3\n")
    index = INDEX + [{"name": "kernel", "version": "6.12.112~x-r1", "license": "GPL-2.0-only", "origin": "feeds/base/k"},
                     {"name": "netifd", "version": "2026.02.26-r2", "license": "GPL-2.0", "origin": "feeds/base/n"},
                     {"name": "hostapd-common", "version": "2025.08.26-r7", "license": "BSD-3-Clause",
                      "origin": "feeds/base/h"},
                     {"name": "wifi-scripts", "version": "1.0-r1", "license": "GPL-2.0", "origin": "feeds/base/w"},
                     {"name": "odhcp6c", "version": "2026.06.27~10a52220-r3", "license": "GPL-2.0",
                      "origin": "feeds/base/o"}]
    return g.generate(DATA, HERE / "texts", manifest=man, indexes=[index], openwrt_version="25.12.6",
                      openwrt_revision="r1-abc", kernel="6.12.112", buildinfo=g.parse_buildinfo(BUILDINFO),
                      singbox_version="1.14.4-mask", xray_buildinfo=g.parse_buildinfo(BUILDINFO_XRAY),
                      xray_version="26.11.9", gomodcache=cache, goroot=goroot, repo=repo, metadata=meta,
                      trees=trees, sysroot=sysroot, rustc="1.97.0", llvm="22.1.6", musl="1.2.5", web=web,
                      revision="0123abc", ipcountry_version=ipcountry)[0]


def test_whole_file_is_deterministic_and_has_no_local_paths(tmp_path):
    a = whole(tmp_path / "a")
    b = whole(tmp_path / "b")
    assert a == b, "同样的输入，同样的输出（两次的临时目录不一样）"
    assert str(tmp_path) not in a and "/root/" not in a and "/home/" not in a
    assert g.counts(a) == {"OpenWrt 25.12.6 packages": 7, "Built or modified by this project": 5,
                           "mask-tunnel (a modified sing-box) and its Go modules": 5,
                           "Xray and its Go modules": 4,
                           "Rust crates and libraries (privd)": 4, "Web UI": 2}
    # 第 1 部分：本项目的程序用 GPL-3.0 或更新版本，源代码在哪里、书面的提供承诺（D139）
    part1 = a[a.index("PART 1."):a.index("PART 2.")]
    assert "TODO" not in a and "mask-tunnel (a modified version of sing-box)" in part1
    flat = " ".join(part1.split())
    assert "either version 3 of the License, or (at your option) any later version" in flat
    assert f"published at {g.REPO_URL} (source revision " in flat
    assert f"    {g.REPO_URL}/releases\n" in part1 and f"ask for it at {g.REPO_URL}/issues" in flat
    assert "For at least three years after this firmware version was last distributed" in flat
    assert "- this project's source code at the source revision of the build (project/" in part1
    # 第 1 部分指向的 GPL-3.0 全文在第 3 部分
    assert "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007" in a[a.index("PART 3."):]
    assert "1.14.4" in part1
    # Xray（MPL-2.0）：源代码的取得方式也写在第 1 部分
    assert "Mozilla Public License" in part1 and "Xray, used unmodified" in part1 and "26.11.9 (release tag" in part1
    assert "sim/build-xray.sh" in part1
    # 隧道程序的那一行（D95）：mask-tunnel，改过的 sing-box
    assert "\n  - mask-tunnel 1.14.4-mask \u2014 a modified version of sing-box v1.14.4:\n" in a
    # 每一份全文只出现一次，每个引用都有对应的全文或文件
    assert a.count("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991") == 1
    refs = set(re.findall(r"\b([TN]\d+)\b", a[a.index("PART 2."):a.index("PART 3.")]))
    heads = set(re.findall(r"^\[([TN]\d+)\]", a, re.MULTILINE))
    assert refs == heads
    # verify 按 "  - 名字 版本:" 这一行找软件包
    assert "\n  - busybox 1.37.0-r6:\n" in a and "\n  - kmod-tpm-crb 6.12.112-r1:\n" in a


def test_verify_against_the_image_root(tmp_path):
    text = whole(tmp_path / "x")
    root = tmp_path / "root"
    (root / "usr/share/mask/licenses").mkdir(parents=True)
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt").write_text(text)
    gen = tmp_path / "generated.txt"
    gen.write_text(text)
    db = root / "lib/apk/db/installed"
    db.write_text("P:busybox\nV:1.37.0-r6\nL:GPL-2.0\n\nP:kmod-tpm-crb\nV:6.12.112-r1\n\n")
    assert g.verify(gen, root) == []
    db.write_text("P:busybox\nV:1.37.0-r7\n\nP:dnsmasq\nV:2.93-r2\n\n")
    assert len(g.verify(gen, root)) == 2
    gen.write_text(text + "x")
    assert "不一样" in g.verify(gen, root)[0]
    # 镜像里的 Go 程序：许可声明里要有它那一节（Xray 在镜像里、声明里少了 Xray 那一节就不行）
    db.write_text("P:busybox\nV:1.37.0-r6\n\nP:kmod-tpm-crb\nV:6.12.112-r1\n\n")
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/xray").write_bytes(b"\x7fELF")
    (root / "usr/bin/mask-tunnel").write_bytes(b"\x7fELF")
    gen.write_text(text)
    assert g.verify(gen, root) == []
    cut = text.replace("Xray and its Go modules (", "Other programs (")
    gen.write_text(cut)
    (root / "usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt").write_text(cut)
    assert g.verify(gen, root) == ["镜像里有 /usr/bin/xray，许可声明里没有它那一节（Xray and its Go modules）"]


def test_ip_country_data_has_its_section_and_attribution(tmp_path):
    # 出口国家的离线库（D127）：IP2Location LITE，CC BY-SA 4.0，署名写在那一节的开头和组件的说明里，附上许可证全文
    a = whole(tmp_path / "a", ipcountry="v1.0.20261201")
    assert g.counts(a)["Data"] == 1
    data = a[a.index("2.7 Data (1)"):a.index("PART 3.")]
    sentence = "This site or product includes IP2Location LITE data available from https://lite.ip2location.com."
    assert " ".join(data.split()).count(sentence) == 2
    assert "\n  - IP2Location LITE DB1 (IP-COUNTRY), IPv4 and IPv6 v1.0.20261201:\n" in a
    assert "github.com/phuslu/iploc v1.0.20261201" in " ".join(data.split())
    assert a.count("Creative Commons Attribution-ShareAlike 4.0 International Public License") >= 1
    refs = set(re.findall(r"\b([TN]\d+)\b", a[a.index("PART 2."):a.index("PART 3.")]))
    assert refs == set(re.findall(r"^\[([TN]\d+)\]", a, re.MULTILINE))
    # 没给版本就没有这一节
    assert "Data" not in g.counts(whole(tmp_path / "b"))
    # verify：镜像里有库、声明里没有数据那一节就不行
    root = tmp_path / "root"
    (root / "usr/share/mask/licenses").mkdir(parents=True)
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "lib/apk/db/installed").write_text("P:busybox\nV:1.37.0-r6\n\n")
    (root / "usr/share/mask/ipcountry.bin").write_bytes(b"MASKIPC1")
    gen = tmp_path / "generated.txt"
    for text, want in ((a, []), (whole(tmp_path / "c"),
                                 ["镜像里有 /usr/share/mask/ipcountry.bin，许可声明里没有数据那一节（IP2Location LITE 的署名）"])):
        gen.write_text(text)
        (root / "usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt").write_text(text)
        assert g.verify(gen, root) == want


# ---------------------------------------------------------------- 这台机器上真的输入

OWRT = Path(os.environ.get("OWRT", "/root/owrt"))
# OpenWrt 的版本和 firmware/build.sh 的一样（只写在那里）
OWRT_VERSION = re.search(r'^VER="\$\{OWRT_VERSION:-(.*)\}"$', (REPO / "firmware/build.sh").read_text(), re.M).group(1)
IB = OWRT / f"openwrt-imagebuilder-{OWRT_VERSION}-x86-64.Linux-x86_64"
SINGBOX = OWRT / "out" / "mask-tunnel"
XRAY = OWRT / "out" / "xray"
# 最近一次构建的在前：本地的 out*/ 里可能留着按旧的软件包列表构建的镜像
MANIFESTS = sorted((REPO / "firmware").glob("out*/openwrt-*-mask-x86-64-generic.manifest"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
real = pytest.mark.skipif(not (IB.is_dir() and SINGBOX.is_file() and XRAY.is_file() and MANIFESTS and
                               (REPO / "web/node_modules/.mask/bundled-packages.json").is_file()),
                          reason="没有 Image Builder、固件的 mask-tunnel 和 Xray、构建过的 manifest 或者编译过的管理界面")


@pytest.fixture(scope="module")
def real_notices(tmp_path_factory):
    out = []
    for i in range(2):
        f = tmp_path_factory.mktemp("real") / "THIRD_PARTY_NOTICES.txt"
        ver = subprocess.run([str(SINGBOX), "version"], capture_output=True, text=True, check=True).stdout
        xver = subprocess.run([str(XRAY), "version"], capture_output=True, text=True, check=True).stdout
        r = subprocess.run([sys.executable, "-I", str(HERE / "generate.py"), "build", "--out", str(f), "--repo",
                            str(REPO), "--ib", str(IB), "--manifest", str(MANIFESTS[0]), "--openwrt-version", OWRT_VERSION,
                            "--singbox", str(SINGBOX), "--singbox-version", ver.split()[2], "--xray", str(XRAY),
                            "--xray-version", xver.split()[1], "--revision", "test"],
                           capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stderr
        out.append(f.read_text())
    assert out[0] == out[1], "两次生成一样"
    return out[0]


def _section(text: str, title: str) -> str:
    """第 2 部分里的一节（到下一节或者第 3 部分为止）"""
    a = re.search(rf"^2\.\d+ {re.escape(title)}", text, re.MULTILINE).start()
    nxt = re.search(r"^2\.\d+ .* \(\d+\)$", text[a + 1:], re.MULTILINE)
    end = text.index("PART 3.")
    return text[a:min(end, a + 1 + nxt.start()) if nxt else end]


@real
def test_real_every_manifest_package_appears(real_notices):
    for ln in MANIFESTS[0].read_text().splitlines():
        name, ver = ln.split(" - ")
        assert f"\n  - {name} {ver}:\n" in real_notices, name


@real
def test_real_every_sing_box_module_appears(real_notices):
    info = g.parse_buildinfo(subprocess.run(["go", "version", "-m", str(SINGBOX)], capture_output=True, text=True,
                                            check=True).stdout)
    sec = _section(real_notices, "mask-tunnel (a modified sing-box) and its Go modules")
    for d in info["deps"]:
        assert f"\n  - {d['path']} {d['version']}:\n" in sec, d
    # 隧道程序（D95）：mask-tunnel，写明是改过的 sing-box、上游的版权行、六个补丁。版本从编好的引擎读
    # （换 sing-box 版本时测试不用改）
    ver = subprocess.run([str(SINGBOX), "version"], capture_output=True, text=True, check=True).stdout.split()[2]
    assert ver.endswith("-mask"), ver
    head = (f"\n  - mask-tunnel {ver} \u2014 a modified version of sing-box v{ver.removesuffix('-mask')}:\n"
            "      GPL-3.0-or-later (upstream: sing-box,")
    assert head in sec
    line = " ".join(sec[sec.index(head):].split("[")[0].split())
    assert "Copyright (C) 2022 by nekohasekai" in line and "modified by this project" in line
    for p in sorted((REPO / "sim").glob("*.patch")):
        assert f"sim/{p.name}" in line, p.name
    assert len(list((REPO / "sim").glob("*.patch"))) == 6
    assert "\n  - github.com/sagernet/sing-box " not in sec
    assert f"\n  - Go standard library and runtime {info['go']}:\n" in sec
    for mod in ("github.com/sagernet/sing-tun", "github.com/sagernet/tailscale"):
        line = sec[sec.index(f"\n  - {mod} "):]
        assert "modified by this project" in line[:400], mod


@real
def test_real_every_xray_module_appears(real_notices):
    info = g.parse_buildinfo(subprocess.run(["go", "version", "-m", str(XRAY)], capture_output=True, text=True,
                                            check=True).stdout)
    sec = _section(real_notices, "Xray and its Go modules")
    ver = subprocess.run([str(XRAY), "version"], capture_output=True, text=True, check=True).stdout.split()[1]
    # 长的伪版本号会折到下一行：按空白合并以后比
    flat = " ".join(sec.split())
    assert f"- Xray {ver}: MPL-2.0 (Xray-core, Go module github.com/xtls/xray-core {info['main_version']}" in flat
    for d in info["deps"]:
        assert f" - {d['path']} {d['version']}: " in flat, d
    assert f"\n  - Go standard library and runtime {info['go']}:\n" in sec
    # Xray 编进去的 GPL 模块（以前的版本有 sagernet/sing，v26.11.9 已经没有）：标着 GPL
    if any(d["path"] == "github.com/sagernet/sing" for d in info["deps"]):
        line = sec[sec.index("\n  - github.com/sagernet/sing "):][:300]
        assert "GPL-3.0" in line


@real
def test_real_every_shipped_crate_appears(real_notices):
    sec = _section(real_notices, "Rust crates and libraries")
    for args in (["-p", "privd", "--no-default-features"], ["-p", "privweb", "--no-default-features"]):
        tree = subprocess.run(["cargo", "tree", *args, "--target", g.TARGET, "-e", "normal", "--prefix", "none",
                               "--format", "{p}", "--locked"], cwd=REPO, capture_output=True, text=True, check=True).stdout
        for name, ver in g.parse_tree(tree):
            if name in ("privd", "privweb"):
                assert f"\n  - {name} " not in sec, "工作区自己的包不算"
            else:
                assert f"\n  - {name} {ver}:\n" in sec, name
    # 构建时才有的依赖（cc 是 ring 的 build-dependency）、测试才用的（proptest）不算
    assert "\n  - cc " not in sec and "\n  - proptest " not in sec
    for lib in ("Rust standard library", "musl", "LLVM libunwind"):
        assert f"\n  - {lib} " in sec, lib


@real
def test_real_web_ui_packages_appear(real_notices):
    sec = _section(real_notices, "Web UI")
    for pkg in ("jsqr 1.4.0", "svelte ", "clsx "):
        assert f"\n  - {pkg}" in sec, pkg
    assert "loaded on demand as a separate file" in sec[sec.index("\n  - jsqr "):][:200]


@real
def test_real_size_and_counts(real_notices):
    c = g.counts(real_notices)
    print(f"\n{len(real_notices.encode())} 字节；" + "，".join(f"{k} {v}" for k, v in c.items()))
    assert len(c) == 6 and all(v > 0 for v in c.values())
    assert len(real_notices.encode()) < 4 << 20, "privweb 读的上限是 8 MiB"
