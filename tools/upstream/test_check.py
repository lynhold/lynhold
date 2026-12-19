"""tools/upstream/check.py 的测试（D98）：全部离线，用构造的数据源。
运行：python3 -m pytest tools/upstream -q

重点是"没有条目"可信：已知受影响的版本一定报出来（正对照），数据源打不开、格式认不出、漏洞库太旧、缺输入时
算"没有完成"（退出码 2），一项失败不影响别的项"""

from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import io
import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

import check
from check import Report, SourceError

NOW = dt.datetime(2026, 12, 5, 8, 0, tzinfo=dt.timezone.utc)
FRESH = {"Last-Modified": email.utils.format_datetime(NOW - dt.timedelta(hours=4), usegmt=True)}


# ---------------- 构造数据 ----------------


def osv(id_, pkg, events=None, versions=None, aliases=(), withdrawn=False, informational=None, summary="问题"):
    a = {"package": {"name": pkg, "ecosystem": "Go"}}
    if events is not None:
        a["ranges"] = [{"type": "SEMVER", "events": events}]
    if versions is not None:
        a["versions"] = versions
    v = {"id": id_, "summary": summary, "aliases": list(aliases), "affected": [a]}
    if withdrawn:
        v["withdrawn"] = "2026-01-01T00:00:00Z"
    if informational:
        v["database_specific"] = {"informational": informational}
    return v


def osv_zip(vulns: list[dict], filler: int = 120) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for v in vulns:
            z.writestr(f"{v['id']}.json", json.dumps(v))
        for i in range(filler):
            z.writestr(f"FILLER-{i}.json", json.dumps(osv(f"FILLER-{i}", f"example.com/filler{i}", [{"introduced": "0"}])))
    return buf.getvalue()


def uvarint(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def buildinfo_blob(go: str, mod_text: str, extra: bytes = b"") -> bytes:
    """Go 1.18 以后的编译信息：16 字节对齐的头（魔数、指针大小、标志 2=字符串内联），后面是长度前缀的版本和模块信息
    （模块信息前后各有 16 字节的标记）"""
    header = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
    mod = bytes.fromhex("3077af0c9274080241e1c107e6d618e6") + mod_text.encode() + bytes.fromhex(
        "f932433186182072008242104116d8f2")
    # 前面放一个没对齐的假魔数：要跳过它
    return (b"xyz\xff Go buildinf:" + bytes(15) + header + uvarint(len(go)) + go.encode()
            + uvarint(len(mod)) + mod + extra)


MOD_TEXT = (
    "path\tgithub.com/sagernet/sing-box/cmd/sing-box\n"
    "mod\tgithub.com/sagernet/sing-box\t(devel)\t\n"
    "dep\tgolang.org/x/net\tv0.20.0\th1:abc=\n"
    "dep\tgithub.com/sagernet/sing-tun\tv0.9.7-0.20261023115432-040db71fcd33\t\n"
    "=>\t../sing-tun\t(devel)\t\n"
    "dep\tgithub.com/sagernet/quic-go\tv0.61.0-sing-box-mod.12\th1:x=\n"
    "dep\tgithub.com/sagernet/ws\tv0.0.0-20231204124109-acfe8907c854\th1:y=\n"
    "dep\tgithub.com/sagernet/sing\tv0.9.7\th1:z=\n"
    "build\t-tags=with_quic,with_utls\n"
    "build\tGOOS=linux\n"
)


# Xray（D124）：按发布标签的提交编（go install …@<提交>），主模块是伪版本；apernet 的 quic-go 是伪版本的分支
XRAY_COMMIT = "676eaf66f8f05d4d558ee7a74b4736623d3feeb9"
XRAY_PSEUDO = "v1.260327.1-0.20261109052709-676eaf66f8f0"
XRAY_MOD_TEXT = (
    "path\tgithub.com/xtls/xray-core/main\n"
    f"mod\tgithub.com/xtls/xray-core\t{XRAY_PSEUDO}\th1:m=\n"
    "dep\tgithub.com/apernet/quic-go\tv0.59.1-0.20260217092621-db4786c77a22\th1:a=\n"
    "dep\tgithub.com/sagernet/sing\tv0.5.1\th1:s=\n"
    "dep\tgolang.org/x/net\tv0.52.0\th1:n=\n"
    "build\tCGO_ENABLED=0\n"
)


class FakeNet:
    """按地址给出数据；没有的地址等于打不开"""

    def __init__(self, pages: dict[str, bytes | tuple[bytes, dict]]):
        self.pages = pages
        self.asked: list[str] = []

    def __call__(self, url: str):
        self.asked.append(url)
        if url not in self.pages:
            raise SourceError(f"打不开 {url}")
        p = self.pages[url]
        return p if isinstance(p, tuple) else (p, {})


# ---------------- 版本号 ----------------


def test_semver_order_follows_semver_and_go_pseudo_versions():
    order = ["0.0.0-20170330155735-e4e2799dd7aa", "0.0.0-20231218163308-9d2ee975ef9f", "0.0.0", "0.1.0-alpha",
             "0.1.0-alpha.2", "0.1.0-alpha.10", "0.1.0-beta", "0.1.0", "v0.17.0", "0.54.0", "1.14.7", "1.15.0-alpha.16",
             "1.15.0"]
    keys = [check.semver_key(v) for v in order]
    assert keys == sorted(keys) and len(set(keys)) == len(keys)
    assert check.semver_key("v2.0.3+incompatible") == check.semver_key("2.0.3")
    assert check.semver_key("1.2") == check.semver_key("1.2.0")
    assert check.is_prerelease("v1.15.0-alpha.16") and not check.is_prerelease("v1.14.7")
    with pytest.raises(ValueError):
        check.semver_key("latest")


def test_go_versions_use_the_vulnerability_database_spelling():
    assert check.go_semver("go1.25.5") == "1.25.5"
    assert check.go_semver("go1.26") == "1.26.0"
    assert check.go_semver("go1.26rc1") == "1.26.0-rc.1"
    assert check.semver_key(check.go_semver("go1.26rc1")) < check.semver_key(check.go_semver("go1.26"))
    with pytest.raises(ValueError):
        check.go_semver("devel")


# ---------------- OSV 的区间 ----------------


def test_osv_ranges_positive_and_negative_controls():
    a = osv("X", "m", [{"introduced": "0"}, {"fixed": "0.0.0-20170330155735-e4e2799dd7aa"}])["affected"][0]
    # "从最早的版本起"要排在伪版本前面：更早的伪版本受影响，修好以后的正式版本不受影响
    assert check.osv_affects(a, "v0.0.0-20160101000000-aaaaaaaaaaaa")
    assert not check.osv_affects(a, "v0.54.0")

    a = osv("X", "m", [{"introduced": "0.1.0"}, {"fixed": "0.17.0"}])["affected"][0]
    assert [check.osv_affects(a, v) for v in ("0.0.9", "0.1.0", "0.16.9", "0.17.0", "0.54.0")] == [
        False, True, True, False, False]

    a = osv("X", "m", [{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}])["affected"][0]
    assert [check.osv_affects(a, v) for v in ("0.9.0", "1.0.0", "1.2.0", "1.2.1")] == [False, True, True, False]

    # 两段区间；limit 不算
    a = {"package": {"name": "m"}, "ranges": [{"type": "SEMVER", "events": [
        {"introduced": "1.0.0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}, {"fixed": "2.0.5"}, {"limit": "3.0.0"}]}]}
    assert [check.osv_affects(a, v) for v in ("1.0.5", "1.5.0", "2.0.4", "2.0.5")] == [True, False, True, False]

    # 列出的版本；GIT 类型的区间不看
    a = {"package": {"name": "m"}, "versions": ["1.2.3"],
         "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
    assert check.osv_affects(a, "v1.2.3") and not check.osv_affects(a, "1.2.4")

    # 漏洞库里的版本号认不出时算受影响（宁可多报）
    a = osv("X", "m", [{"introduced": "0"}, {"fixed": "not-a-version"}])["affected"][0]
    assert check.affects(a, "m", "1.0.0") and not check.affects(a, "other", "1.0.0")


def test_osv_database_is_filtered_deduplicated_and_must_be_fresh():
    vulns = [
        osv("GO-1", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.23.0"}], aliases=["GHSA-aaaa", "CVE-1"]),
        osv("GHSA-aaaa", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.23.0"}], aliases=["CVE-1"]),
        osv("GO-2", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.23.0"}], withdrawn=True),
        osv("GO-3", "example.com/other", [{"introduced": "0"}]),
    ]
    # 同一个漏洞的两条 affected 指同一个包：只算一次
    vulns[0]["affected"].append(dict(vulns[0]["affected"][0]))
    url = check.OSV_ZIP.format(eco="Go")
    db, desc = check.load_osv(FakeNet({url: (osv_zip(vulns), FRESH)}), "Go", {"golang.org/x/net"}, NOW)
    assert [v["id"] for v in db["golang.org/x/net"]] == ["GO-1", "GHSA-aaaa"] and "example.com/other" not in db
    assert [v["id"] for v in check.matching_vulns(db["golang.org/x/net"], "golang.org/x/net", "v0.20.0")] == ["GO-1"]
    assert check.matching_vulns(db["golang.org/x/net"], "golang.org/x/net", "v0.23.0") == []
    assert "2026-12-05 04:00 UTC" in desc

    stale = {"Last-Modified": email.utils.format_datetime(NOW - dt.timedelta(days=4), usegmt=True)}
    for pages, why in [({url: (osv_zip(vulns), stale)}, "以后没有更新"), ({url: (osv_zip(vulns), {})}, "没有更新时间"),
                       ({url: (b"not a zip", FRESH)}, "格式认不出"), ({url: (osv_zip(vulns, filler=3), FRESH)}, "不完整"),
                       ({}, "打不开")]:
        with pytest.raises(SourceError, match=why):
            check.load_osv(FakeNet(pages), "Go", {"golang.org/x/net"}, NOW)


# ---------------- 引擎文件 ----------------


def test_buildinfo_is_read_like_go_version_m():
    info = check.go_buildinfo(buildinfo_blob("go1.25.5", MOD_TEXT))
    assert info["go"] == "go1.25.5" and info["main"] == "github.com/sagernet/sing-box"
    assert info["path"] == "github.com/sagernet/sing-box/cmd/sing-box"
    assert [(d["path"], d["version"]) for d in info["deps"]][:2] == [
        ("golang.org/x/net", "v0.20.0"), ("github.com/sagernet/sing-tun", "v0.9.7-0.20261023115432-040db71fcd33")]
    assert info["deps"][1]["replace"] == "../sing-tun (devel)" and info["deps"][0]["replace"] is None
    assert info["build"]["-tags"] == "with_quic,with_utls"
    with pytest.raises(SourceError, match="没有 Go 的编译信息"):
        check.go_buildinfo(b"\x7fELF" + bytes(100))
    old = bytearray(buildinfo_blob("go1.25.5", MOD_TEXT))
    old[32 + 15] = 0  # 标志位不是内联字符串（Go 1.18 以前的格式）
    with pytest.raises(SourceError, match="1.18 以前"):
        check.go_buildinfo(bytes(old))


def test_buildinfo_matches_go_version_m_on_a_real_engine():
    engine = Path(os.environ.get("UPSTREAM_TEST_ENGINE") or Path(__file__).resolve().parents[2] / "sim" / "bin" / "mask-tunnel")
    if not engine.is_file() or not shutil.which("go"):
        pytest.skip("没有编好的引擎或没有 go")
    out = subprocess.run(["go", "version", "-m", str(engine)], capture_output=True, text=True, check=True).stdout
    want = [tuple(line.split("\t")[2:4]) for line in out.splitlines() if line.startswith("\tdep\t")]
    info = check.go_buildinfo(engine.read_bytes())
    assert [(d["path"], d["version"]) for d in info["deps"]] == want
    assert out.split(": ", 1)[1].splitlines()[0] == info["go"]


def test_engine_version_is_the_one_written_by_the_build_script():
    assert check.engine_version(b"..\x001.14.4-mask\x00..1.14.4-mask.next..") == "1.14.4"
    assert check.engine_version(b"1.14.4-mask 1.14.5-mask") is None  # 两个不同的版本：认不出
    assert check.engine_version(b"21.14.4-maskx") is None


# ---------------- 各项检查 ----------------


def go_list(*versions):
    return " ".join(f"v{v}" for v in versions).encode()


def test_singbox_reports_newer_releases_and_ignores_prereleases():
    url = f"{check.GO_PROXY}/github.com/sagernet/sing-box/@v/list"
    rep = Report()
    check.check_singbox(FakeNet({url: go_list("1.14.3", "1.14.4", "1.14.5", "1.14.7", "1.15.0-alpha.16")}), rep, "1.14.4")
    assert [f.id for f in rep.findings] == ["sing-box@1.14.7"] and "共 2 个" in rep.findings[0].title
    rep = Report()
    check.check_singbox(FakeNet({url: go_list("1.14.4", "1.15.0", "1.15.1", "1.16.0-beta.1")}), rep, "1.14.4")
    assert [f.id for f in rep.findings] == ["sing-box@1.15.1"]
    rep = Report()
    check.check_singbox(FakeNet({url: go_list("1.14.4", "1.15.0-alpha.1")}), rep, "1.14.4")
    assert rep.findings == []
    with pytest.raises(SourceError, match="没有锁定的"):
        check.check_singbox(FakeNet({url: go_list("1.14.5")}), Report(), "1.14.4")


def test_iploc_reports_newer_monthly_versions():
    url = f"{check.GO_PROXY}/{check.IPLOC_MODULE}/@v/list"
    rep = Report()
    check.check_iploc(FakeNet({url: b"v1.0.20261101\nv1.0.20261201\nv1.0.20270101\nv1.0.20270201\nv0.9.1\n"}), rep,
                      "v1.0.20261201")
    assert [f.id for f in rep.findings] == ["iploc@v1.0.20270201"] and "新的有 2 个" in rep.findings[0].title
    assert "IPLOC_SHA256" in rep.findings[0].action
    rep = Report()
    check.check_iploc(FakeNet({url: b"v1.0.20261201\n"}), rep, "v1.0.20261201")
    assert rep.findings == [] and rep.examined == [("iploc", "锁定 v1.0.20261201（firmware/build.sh），上游最新的版本 v1.0.20261201")]
    with pytest.raises(SourceError, match="没有锁定的"):
        check.check_iploc(FakeNet({url: b"v1.0.20270101\n"}), Report(), "v1.0.20261201")


def test_go_support_window_and_newer_patches():
    url = f"{check.GO_PROXY}/golang.org/toolchain/@v/list"
    lst = " ".join(f"v0.0.1-go{v}.{os}" for v in ["1.25.5", "1.25.14", "1.26.0", "1.26.3", "1.27.4", "1.28rc1"]
                   for os in ("linux-amd64", "darwin-arm64")).encode()
    rep = Report()
    check.check_go(FakeNet({url: lst}), rep, "go1.25.5")
    assert [f.id for f in rep.findings] == ["go@1.25-unsupported", "go@1.25.14"]
    assert "1.26、1.27" in rep.findings[0].title  # 预发布的 1.28 不算一个系列
    rep = Report()
    check.check_go(FakeNet({url: lst}), rep, "go1.27.4")
    assert rep.findings == []
    with pytest.raises(SourceError):
        check.check_go(FakeNet({url: b"garbage"}), Report(), "go1.27.4")


def go_vuln_net(vulns):
    return FakeNet({check.OSV_ZIP.format(eco="Go"): (osv_zip(vulns), FRESH)})


def test_go_vulns_cover_modules_stdlib_and_forks():
    info = check.go_buildinfo(buildinfo_blob("go1.25.5", MOD_TEXT))
    vulns = [
        osv("GO-STD", "stdlib", [{"introduced": "0"}, {"fixed": "1.25.6"}]),
        osv("GO-NET", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.23.0"}]),
        osv("GO-NET-OLD", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.0.0-20190101000000-aaaaaaaaaaaa"}]),
        osv("GO-SB", "github.com/sagernet/sing-box", [{"introduced": "1.14.0"}, {"fixed": "1.14.5"}]),
        # 基于上游版本的分支：按它基于的版本（0.61.0）判断
        osv("GO-QUIC-HIT", "github.com/quic-go/quic-go", [{"introduced": "0"}, {"fixed": "0.61.1"}]),
        osv("GO-QUIC-OLD", "github.com/quic-go/quic-go", [{"introduced": "0"}, {"fixed": "0.48.2"}]),
        # 伪版本的分支：上游的全部漏洞人工复查
        osv("GO-WS", "github.com/gobwas/ws", [{"introduced": "0"}, {"fixed": "1.4.0"}]),
    ]
    rep = Report()
    check.check_go_vulns(go_vuln_net(vulns), rep, info, "1.14.4", NOW)
    got = {(f.id, f.manual) for f in rep.findings}
    assert got == {("GO-STD", False), ("GO-NET", False), ("GO-SB", False),
                   ("GO-QUIC-HIT@github.com/sagernet/quic-go", True), ("GO-WS@github.com/sagernet/ws", True)}

    # 修好的 Go 版本不再报标准库的漏洞
    rep = Report()
    check.check_go_vulns(go_vuln_net(vulns), rep, check.go_buildinfo(buildinfo_blob("go1.25.6", MOD_TEXT)), "1.14.5", NOW)
    assert "GO-STD" not in {f.id for f in rep.findings} and "GO-SB" not in {f.id for f in rep.findings}

    # 新加进来、没写明上游的分支：这一项没有完成
    unknown = MOD_TEXT + "dep\tgithub.com/metacubex/newfork\tv1.0.0\th1:q=\n"
    with pytest.raises(SourceError, match="metacubex/newfork"):
        check.check_go_vulns(go_vuln_net(vulns), Report(), check.go_buildinfo(buildinfo_blob("go1.25.5", unknown)),
                             "1.14.4", NOW)


def test_fork_base_versions():
    assert check.fork_base("v0.61.0-sing-box-mod.12") == "0.61.0"
    assert check.fork_base("v0.61.0-mod.3") == "0.61.0"
    # 伪版本看不出基于哪个上游版本
    assert check.fork_base("v0.59.1-0.20260217092621-db4786c77a22") is None


# 上游仓库的标签（git ls-remote）：发布标签 vYY.M.D，旧的 Go 模块标签 v1.YYMMDD.N，附注标签带 ^{}
XRAY_TAGS = {"v1.260327.0": "d2758a02" * 5, "v26.3.27": "d2758a02" * 5, "v26.11.9": XRAY_COMMIT,
             "v25.12.8": "a" * 40, "v26.12.1-rc1": "b" * 40}


def test_xray_reports_newer_releases_from_the_upstream_tags():
    rep = Report()
    check.check_xray({**XRAY_TAGS, "v26.11.20": "c" * 40, "v26.12.3": "d" * 40}, rep, "26.11.9", XRAY_COMMIT)
    assert [(f.id, f.title) for f in rep.findings] == [("xray@26.12.3", "Xray 有新的版本 26.12.3（比锁定的 26.11.9 新的有 2 个）")]
    assert "锁定 26.11.9（提交 676eaf66f8f0" in rep.examined[0][1] and "最新的版本 26.12.3" in rep.examined[0][1]
    rep = Report()
    check.check_xray(XRAY_TAGS, rep, "26.11.9", XRAY_COMMIT)
    assert rep.findings == []
    # 锁定的版本不在标签里、标签指向的提交和锁定的不同：这一项没有完成
    with pytest.raises(SourceError, match="没有锁定的 v26.11.10"):
        check.check_xray(XRAY_TAGS, Report(), "26.11.10", XRAY_COMMIT)
    with pytest.raises(SourceError, match="锁定的提交"):
        check.check_xray(XRAY_TAGS, Report(), "26.3.27", XRAY_COMMIT)


AWG_MOD = "63ed35de3d3f135b17e8eae0b84949e7700303be"
AWG_TOOLS = "ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"


def awg_feed(tmp_path, mod_ver="3.1.20261113.02", mod_commit=AWG_MOD):
    for d, url, ver, commit in [("amneziawg", "https://x.test/mod.git", mod_ver, mod_commit),
                                ("amneziawg-tools", "https://x.test/tools.git", "3.1.20260812", AWG_TOOLS)]:
        (tmp_path / d).mkdir(exist_ok=True)
        (tmp_path / d / "Makefile").write_text(f"PKG_NAME:={d}\nPKG_VERSION:={ver}\nPKG_SOURCE_URL:={url}\n"
                                               f"# 标签\nPKG_SOURCE_VERSION:={commit}\n")
    return tmp_path


def test_amneziawg_reports_newer_release_tags_and_checks_the_pinned_commit(tmp_path):
    mod = {"v3.1.20261113": "a" * 40, "v3.1.20261113-02": AWG_MOD, "v1.0.20260618-2": "b" * 40, "latest": "c" * 40}
    tools = {"v3.0.20260805": "d" * 40, "v3.1.20260812": AWG_TOOLS}
    repos = {"https://x.test/mod.git": mod, "https://x.test/tools.git": tools}
    rep = Report()
    check.check_amneziawg(repos.__getitem__, rep, awg_feed(tmp_path))
    assert rep.findings == []
    assert [d for c, d in rep.examined] == ["kmod-amneziawg 锁定 3.1.20261113.02（提交 63ed35de3d3f），上游最新的版本 3.1.20261113.02",
                                            "amneziawg-tools 锁定 3.1.20260812（提交 ee0f0a9aa34f），上游最新的版本 3.1.20260812"]
    # 同一天的 -03 比 -02 新，新的一天更新
    mod.update({"v3.1.20261113-03": "e" * 40, "v3.1.20261201": "f" * 40})
    rep = Report()
    check.check_amneziawg(repos.__getitem__, rep, awg_feed(tmp_path))
    assert [(f.id, f.title) for f in rep.findings] == [
        ("kmod-amneziawg@3.1.20261201", "kmod-amneziawg 有新的版本 3.1.20261201（比锁定的 3.1.20261113.02 新的有 2 个）")]
    # 锁定的提交和标签不一致、锁定的版本不在标签里：这一项没有完成
    with pytest.raises(SourceError, match="锁定的提交"):
        check.check_amneziawg(repos.__getitem__, Report(), awg_feed(tmp_path, mod_commit="0" * 40))
    with pytest.raises(SourceError, match="没有锁定的 kmod-amneziawg 3.1.20261114"):
        check.check_amneziawg(repos.__getitem__, Report(), awg_feed(tmp_path, mod_ver="3.1.20261114"))


def test_amneziawg_pins_in_the_repository_match_the_comments():
    # 仓库里的两个配方：版本号写法和注释里的标签对得上（-NN 写成 .NN）
    for d in check.AWG_FEED:
        mk = (check.REPO / "firmware" / "feed" / d / "Makefile").read_text()
        url, ver, commit = check.awg_pin(mk)
        tag = re.search(r"# 标签 (v\S+)", mk).group(1)
        assert tag[1:].replace("-", ".") == ver and len(commit) == 40 and url.startswith("https://github.com/")


_GIT_TAGS = check.git_tags


@pytest.fixture(autouse=True)
def offline_tags(monkeypatch):
    """全部离线：run() 用的上游标签换成构造的"""
    awg = {"https://x.test/mod.git": {"v3.1.20261113-02": AWG_MOD},
           "https://x.test/tools.git": {"v3.1.20260812": AWG_TOOLS}}
    monkeypatch.setattr(check, "git_tags", lambda url: dict(awg.get(url, XRAY_TAGS)))


def test_git_tags_take_the_commit_of_annotated_tags(monkeypatch):
    out = ("1111111111111111111111111111111111111111\trefs/tags/v26.11.9\n"
           "2222222222222222222222222222222222222222\trefs/tags/v26.11.9^{}\n"
           "3333333333333333333333333333333333333333\trefs/tags/v26.3.27\n")
    monkeypatch.setattr(check.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, stdout=out, stderr=""))
    assert _GIT_TAGS("x") == {"v26.11.9": "2" * 40, "v26.3.27": "3" * 40}
    monkeypatch.setattr(check.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a[0], 128, stdout="", stderr="fatal: unable"))
    with pytest.raises(SourceError, match="git ls-remote"):
        _GIT_TAGS("x")


def test_xray_vulns_cover_the_main_module_stdlib_and_the_quic_fork():
    info = check.go_buildinfo(buildinfo_blob("go1.27.4", XRAY_MOD_TEXT))
    assert (info["main"], info["main_version"]) == ("github.com/xtls/xray-core", XRAY_PSEUDO)
    vulns = [
        # 伪版本按语义化版本比较：修好的提交在锁定的之后，受影响；之前的不受影响
        osv("GO-XRAY", "github.com/xtls/xray-core", [{"introduced": "1.260113.0"},
                                                     {"fixed": "1.260327.1-0.20261201000000-aaaaaaaaaaaa"}]),
        osv("GO-XRAY-OLD", "github.com/xtls/xray-core", [{"introduced": "1.260113.0"},
                                                         {"fixed": "1.260327.1-0.20260710210335-64fada32b5b9"}]),
        osv("GO-STD", "stdlib", [{"introduced": "0"}, {"fixed": "1.27.5"}]),
        # 伪版本的分支：上游的全部漏洞人工复查
        osv("GO-QUIC-A", "github.com/quic-go/quic-go", [{"introduced": "0"}, {"fixed": "0.59.1"}]),
        osv("GO-QUIC-B", "github.com/quic-go/quic-go", [{"introduced": "0"}, {"fixed": "0.48.2"}]),
    ]
    rep = Report()
    check.check_xray_vulns(go_vuln_net(vulns), rep, info, NOW)
    # 名字前面加 xray:（复查记录和引擎的分开）
    assert {(f.check, f.id, f.manual) for f in rep.findings} == {
        ("xray-vulns", "xray:GO-XRAY", False), ("xray-vulns", "xray:GO-STD", False),
        ("xray-vulns", "xray:GO-QUIC-A@github.com/apernet/quic-go", True),
        ("xray-vulns", "xray:GO-QUIC-B@github.com/apernet/quic-go", True)}
    assert any("Xray的 Go 标准库" in f.title for f in rep.findings)


def test_engine_reviews_do_not_silence_xray_findings(tmp_path):
    rev = tmp_path / "reviewed.toml"
    rev.write_text('[[reviewed]]\nid = "GO-NET"\nreason = "引擎里用不到"\nuntil = 2027-01-01\n')
    rep = Report(findings=[check.Finding("go-vulns", "GO-NET", "x", "y"), check.Finding("xray-vulns", "xray:GO-NET", "x", "y")])
    check.apply_reviews(rep, rev, NOW.date())
    assert [bool(f.reviewed) for f in rep.findings] == [True, False]


def test_go_vulns_fail_when_a_versioned_fork_hides_its_base():
    bad = MOD_TEXT.replace("v0.61.0-sing-box-mod.12", "v0.0.0-20260101000000-abcdefabcdef")
    with pytest.raises(SourceError, match="quic-go"):
        check.check_go_vulns(go_vuln_net([]), Report(), check.go_buildinfo(buildinfo_blob("go1.25.5", bad)), "1.14.4", NOW)


def test_rust_vulns_from_cargo_lock(tmp_path):
    lock = tmp_path / "Cargo.lock"
    lock.write_text('version = 4\n\n[[package]]\nname = "privd"\nversion = "0.1.0"\n\n'
                    '[[package]]\nname = "time"\nversion = "0.3.1"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
                    '[[package]]\nname = "paste"\nversion = "1.0.15"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
    vulns = [osv("RUSTSEC-1", "time", [{"introduced": "0.3.0"}, {"fixed": "0.3.5"}]),
             osv("RUSTSEC-2", "paste", [{"introduced": "0"}], informational="unmaintained"),
             osv("RUSTSEC-3", "privd", [{"introduced": "0"}])]  # 本地的 crate 不查
    net = FakeNet({check.OSV_ZIP.format(eco="crates.io"): (osv_zip(vulns), FRESH)})
    rep = Report()
    check.check_rust_vulns(net, rep, lock, NOW)
    assert [f.id for f in rep.findings] == ["RUSTSEC-1", "RUSTSEC-2"] and "（不再维护）" in rep.findings[1].title
    assert "2 个 crate" in rep.examined[0][1]
    lock.write_text("not toml [")
    with pytest.raises(SourceError):
        check.check_rust_vulns(net, Report(), lock, NOW)


def test_npm_vulns_separate_shipped_and_build_time_packages(tmp_path, monkeypatch):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/svelte": {"version": "5.0.0"}, "node_modules/vite": {"version": "6.0.0", "dev": True}}}))
    audit = {"vulnerabilities": {
        "svelte": {"nodes": ["node_modules/svelte"], "via": [
            {"source": 1, "url": "https://github.com/advisories/GHSA-svel-te00-0000", "severity": "high", "title": "XSS"}]},
        "vite": {"nodes": ["node_modules/vite"], "via": [
            {"source": 2, "url": "https://github.com/advisories/GHSA-vite-0000-0000", "severity": "moderate", "title": "fs"},
            "esbuild"]}},
        "metadata": {"dependencies": {"prod": 1, "dev": 1, "total": 2}}}
    monkeypatch.setattr(check.shutil, "which", lambda _: "/usr/bin/npm")

    def runner(out, rc=1):
        return lambda *a, **k: subprocess.CompletedProcess(a, rc, out, "")

    rep = Report()
    check.check_npm_vulns(rep, tmp_path, runner(json.dumps(audit)))
    assert [(f.id, "编进管理界面" in f.title) for f in rep.findings] == [
        ("GHSA-svel-te00-0000", True), ("GHSA-vite-0000-0000", False)]
    for out in ["npm ERR! network", json.dumps({"error": {"code": "ENOTFOUND"}})]:
        with pytest.raises(SourceError):
            check.check_npm_vulns(Report(), tmp_path, runner(out))
    monkeypatch.setattr(check.shutil, "which", lambda _: None)
    with pytest.raises(SourceError, match="没有 npm"):
        check.check_npm_vulns(Report(), tmp_path, runner(json.dumps(audit)))


RELEASES_HTML = ('<a href="25.12.5/">25.12.5</a> <a href="25.12.6/">25.12.6</a> <a href="25.12.7/">25.12.7</a> '
                 '<a href="26.1.0-rc1/">26.1.0-rc1</a> <a href="packages-25.12/">p</a> <a href="24.10.4/">x</a>')


def test_openwrt_reports_newer_point_releases_and_series():
    net = FakeNet({f"{check.OPENWRT}/": RELEASES_HTML.encode()})
    rep = Report()
    check.check_openwrt(net, rep, "25.12.6")
    assert [f.id for f in rep.findings] == ["openwrt@25.12.7"]  # 26.1.0-rc1 是预发布版
    rep = Report()
    check.check_openwrt(FakeNet({f"{check.OPENWRT}/": (RELEASES_HTML + '<a href="26.1.0/">').encode()}), rep, "25.12.7")
    assert [f.id for f in rep.findings] == ["openwrt@26.1.0"]
    with pytest.raises(SourceError, match="没有锁定的"):
        check.check_openwrt(net, Report(), "25.12.9")


def openwrt_net(base_pkgs=None, broken=None):
    b = f"{check.OPENWRT}/25.12.6"
    prof = {"arch_packages": "x86_64", "linux_kernel": {"version": "6.12.112", "release": "1", "vermagic": "abc"}}
    pages = {f"{b}/targets/x86/64/profiles.json": json.dumps(prof).encode()}
    feeds = {f: {} for f in ["packages/x86_64/base", "packages/x86_64/packages", "packages/x86_64/luci",
                             "packages/x86_64/routing", "packages/x86_64/telephony", "packages/x86_64/video",
                             "targets/x86/64/packages", "targets/x86/64/kmods/6.12.112-1-abc"]}
    feeds["packages/x86_64/base"] = base_pkgs or {"dnsmasq": "2.93-r4", "busybox": "1.37.0-r6", "libubox": "2026.11.02-r1"}
    feeds["targets/x86/64/kmods/6.12.112-1-abc"] = {"kmod-tun": "6.12.112-r1"}
    for f, p in feeds.items():
        pages[f"{b}/{f}/index.json"] = json.dumps({"version": 2, "architecture": "x86_64", "packages": p}).encode()
    if broken:
        pages[f"{b}/{broken}/index.json"] = b"<html>"
    return FakeNet(pages)


def test_openwrt_packages_compare_the_image_with_the_feeds(tmp_path, monkeypatch):
    monkeypatch.setattr(check, "own_packages", lambda: {"kmod-tpm-crb"})
    man = tmp_path / "x.manifest"
    man.write_text("busybox - 1.37.0-r6\ndnsmasq - 2.93-r2\nlibubox20260213 - 2026.11.02-r1\n"
                   "kmod-tun - 6.12.112-r1\nkmod-tpm-crb - 6.12.112-r1\n")
    rep = Report()
    check.check_openwrt_packages(openwrt_net(), rep, "25.12.6", "x86/64", man)
    assert [(f.id, f.title) for f in rep.findings] == [
        ("openwrt-pkg:dnsmasq@2.93-r4", "dnsmasq：固件里是 2.93-r2，软件源里现在是 2.93-r4")]
    assert "本项目自己的 1 个不查" in rep.examined[0][1] and "8 个软件源" in rep.examined[0][1]

    man.write_text("busybox - 1.37.0-r6\nmystery - 1.0\n")
    with pytest.raises(SourceError, match="mystery"):
        check.check_openwrt_packages(openwrt_net(), Report(), "25.12.6", "x86/64", man)
    man.write_text("busybox - 1.37.0-r6\n")
    with pytest.raises(SourceError, match="luci"):
        check.check_openwrt_packages(openwrt_net(broken="packages/x86_64/luci"), Report(), "25.12.6", "x86/64", man)
    man.write_text("")
    with pytest.raises(SourceError, match="没有软件包"):
        check.check_openwrt_packages(openwrt_net(), Report(), "25.12.6", "x86/64", man)


def test_the_target_comes_from_the_platform_in_the_manifest_name():
    """每个平台（firmware/platforms/）的 manifest 都查它自己的软件源（D153）"""
    def t(name):
        return check.manifest_target(Path(name))
    assert t("openwrt-25.12.7-mask-x86-64-generic.manifest") == "x86/64"
    assert t("openwrt-25.12.7-mask-mediatek-filogic-glinet_gl-mt6000.manifest") == "mediatek/filogic"
    assert t("openwrt-25.12.7-mask-armsr-armv8-generic.manifest") == "armsr/armv8"
    assert t("manifest.txt") == "x86/64"
    for p in (check.REPO / "firmware" / "platforms").glob("*.sh"):
        assert t(f"openwrt-25.12.7-mask-{p.stem}.manifest"), p


def test_own_packages_are_read_from_the_feed():
    assert "kmod-tpm-crb" in check.own_packages()


# ---------------- 复查记录、整体 ----------------


def test_reviews_suppress_until_their_date(tmp_path):
    rev = tmp_path / "reviewed.toml"
    rev.write_text('[[reviewed]]\nid = "A"\nreason = "只影响 Windows"\nuntil = 2027-01-31\n\n'
                   '[[reviewed]]\nid = "B"\nreason = "等上游"\nuntil = 2026-11-30\n\n'
                   '[[reviewed]]\nid = "C"\nreason = "旧的"\nuntil = 2027-01-31\n')
    rep = Report(findings=[check.Finding("go-vulns", "A", "a", "x"), check.Finding("go-vulns", "B", "b", "x")])
    check.apply_reviews(rep, rev, NOW.date())
    assert rep.findings[0].reviewed.startswith("只影响 Windows") and not rep.findings[1].reviewed
    assert "2026-11-30 已过" in rep.findings[1].expired and rep.unused_reviews == ["C"]
    assert rep.exit_code() == 1
    rep.findings.pop()
    assert rep.exit_code() == 0

    rev.write_text('[[reviewed]]\nid = "A"\nuntil = 2027-01-31\n')  # 没写原因
    rep = Report()
    check.apply_reviews(rep, rev, NOW.date())
    assert rep.unchecked and rep.exit_code() == 2


def test_reviews_of_skipped_or_unfinished_checks_are_not_called_unused(tmp_path):
    rev = tmp_path / "reviewed.toml"
    ids = ["GO-2026-1", "GHSA-aaaa-bbbb-cccc", "GO-2023-1792@github.com/sagernet/cors", "xray:GO-2026-2",
           "openwrt-pkg:dnsmasq@2.93-r7", "sing-box@1.14.11", "go@1.27.6", "amneziawg-tools@1.0.20270101",
           "something@1.0"]
    rev.write_text("".join(f'[[reviewed]]\nid = "{i}"\nreason = "测试"\nuntil = 2027-01-31\n\n' for i in ids))
    assert check.review_checks("GO-2023-1792@github.com/sagernet/cors") == check.VULN_CHECKS
    assert check.review_checks("amneziawg-tools@1.0.20270101") == {"amneziawg"}
    assert check.review_checks("go@1.27.6") == {"go"}
    assert check.review_checks("kmod-amneziawg@1.0.20270101") == {"amneziawg"}
    assert check.review_checks("something@1.0") == set(check.CHECKS)

    # 固件的 CI：只查 openwrt-packages，别的检查的条目不列
    rep = Report(skipped=[c for c in check.CHECKS if c != "openwrt-packages"])
    check.apply_reviews(rep, rev, NOW.date())
    assert rep.unused_reviews == ["openwrt-pkg:dnsmasq@2.93-r7"]

    # 每天的检查：不查 openwrt-packages；npm-vulns 没有完成时漏洞编号的条目也不列
    rep = Report(skipped=["openwrt-packages"], unchecked=[("npm-vulns", "打不开")])
    check.apply_reviews(rep, rev, NOW.date())
    assert rep.unused_reviews == ["amneziawg-tools@1.0.20270101", "go@1.27.6", "sing-box@1.14.11", "xray:GO-2026-2"]

    # 全部查完：都列
    rep = Report()
    check.apply_reviews(rep, rev, NOW.date())
    assert rep.unused_reviews == sorted(ids)


def fake_repo(tmp_path: Path, engine_go="go1.27.4", sb="1.14.4") -> Path:
    (tmp_path / "sim" / "bin").mkdir(parents=True)
    (tmp_path / "sim" / "build-singbox.sh").write_text(f'VERSION="${{1:-{sb}}}"\n')
    (tmp_path / "sim" / "bin" / "mask-tunnel").write_bytes(buildinfo_blob(engine_go, MOD_TEXT, b"\x00" + sb.encode() + b"-mask\x00"))
    (tmp_path / "sim" / "build-xray.sh").write_text(f'VERSION="26.11.9"\nCOMMIT="{XRAY_COMMIT}"\nOLD_MODULE="v1.251208.0"\n')
    (tmp_path / "sim" / "bin" / "xray").write_bytes(buildinfo_blob(engine_go, XRAY_MOD_TEXT))
    (tmp_path / "firmware" / "out").mkdir(parents=True)
    (tmp_path / "firmware" / "feed" / "tpm-crb").mkdir(parents=True)
    (tmp_path / "firmware" / "feed" / "tpm-crb" / "Makefile").write_text("define KernelPackage/tpm-crb\nendef\n")
    awg_feed(tmp_path / "firmware" / "feed")
    (tmp_path / "firmware" / "platforms").mkdir()
    (tmp_path / "firmware" / "platforms" / "x86-64-generic.sh").write_text("ARCH=x86_64\nOWRT_TARGET=x86/64\n")
    (tmp_path / "firmware" / "build.sh").write_text(
        'VER="${OWRT_VERSION:-25.12.6}"\n'
        'IPLOC_VERSION="v1.0.20261201"\n')
    (tmp_path / "firmware" / "out" / "a.manifest").write_text("busybox - 1.37.0-r6\nkmod-tpm-crb - 1\n")
    (tmp_path / "Cargo.lock").write_text('[[package]]\nname = "time"\nversion = "0.3.9"\n'
                                         'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
    return tmp_path


def everything(go_vulns=(), drop=()):
    net = openwrt_net()
    net.pages.update({
        f"{check.GO_PROXY}/github.com/sagernet/sing-box/@v/list": go_list("1.14.4"),
        f"{check.GO_PROXY}/golang.org/toolchain/@v/list": b"v0.0.1-go1.26.3.linux-amd64 v0.0.1-go1.27.4.linux-amd64",
        check.OSV_ZIP.format(eco="Go"): (osv_zip(list(go_vulns)), FRESH),
        check.OSV_ZIP.format(eco="crates.io"): (osv_zip([]), FRESH),
        f"{check.OPENWRT}/": b'<a href="25.12.6/">',
        f"{check.GO_PROXY}/{check.IPLOC_MODULE}/@v/list": b"v1.0.20261101\nv1.0.20261201\n",
    })
    for d in drop:
        del net.pages[d]
    return net


def args(**kw):
    a = dict(engine=None, xray=None, firmware_manifest=None, skip=["npm-vulns"], reviewed="/nonexistent", json=None)
    a.update(kw)
    return argparse.Namespace(**a)


def test_run_end_to_end_exit_codes(tmp_path, monkeypatch):
    monkeypatch.setattr(check, "REPO", fake_repo(tmp_path))
    rep = check.run(args(), fetch=everything(), now=NOW)
    assert (rep.findings, rep.unchecked, rep.exit_code()) == ([], [], 0), check.render(rep, NOW)
    assert {c for c, _ in rep.examined} == {"sing-box", "engine", "go", "go-vulns", "xray", "xray-file", "xray-vulns", "amneziawg",
                                            "openwrt", "openwrt-packages", "iploc", "rust-vulns"}
    text = check.render(rep, NOW)
    assert "按参数跳过的检查：npm-vulns" in text and "结果：全部检查完成，没有需要处理的条目。" in text

    # 正对照：受影响的模块一路报到结果里
    rep = check.run(args(), fetch=everything([osv("GO-NET", "golang.org/x/net", [{"introduced": "0"}, {"fixed": "0.23.0"}])]),
                    now=NOW)
    assert [f.id for f in rep.findings] == ["GO-NET"] and rep.exit_code() == 1

    # 一个数据源打不开：那一项没有完成（退出码 2），别的项照常查完
    rep = check.run(args(), fetch=everything(drop=[check.OSV_ZIP.format(eco="crates.io")]), now=NOW)
    assert [c for c, _ in rep.unchecked] == ["rust-vulns"] and rep.exit_code() == 2
    assert {"go-vulns", "openwrt-packages"} <= {c for c, _ in rep.examined}
    assert "结果：有检查没有完成，结果不完整。" in check.render(rep, NOW)


def test_run_requires_the_engine_and_the_manifest(tmp_path, monkeypatch):
    repo = fake_repo(tmp_path)
    monkeypatch.setattr(check, "REPO", repo)
    (repo / "sim" / "bin" / "mask-tunnel").unlink()
    (repo / "sim" / "bin" / "xray").unlink()
    (repo / "firmware" / "out" / "a.manifest").unlink()
    rep = check.run(args(), fetch=everything(), now=NOW)
    assert sorted(c for c, _ in rep.unchecked) == ["go", "go-vulns", "openwrt-packages", "xray-vulns"]
    assert rep.exit_code() == 2
    # 明确跳过的不算没有完成
    rep = check.run(args(skip=["npm-vulns", "go", "go-vulns", "xray-vulns", "openwrt-packages"]), fetch=everything(),
                    now=NOW)
    assert rep.unchecked == [] and rep.exit_code() == 0


def test_run_rejects_an_engine_built_from_another_version(tmp_path, monkeypatch):
    repo = fake_repo(tmp_path)
    monkeypatch.setattr(check, "REPO", repo)
    (repo / "sim" / "bin" / "mask-tunnel").write_bytes(buildinfo_blob("go1.27.4", MOD_TEXT, b"\x001.14.3-mask\x00"))
    rep = check.run(args(), fetch=everything(), now=NOW)
    assert {c for c, _ in rep.unchecked} == {"go", "go-vulns"}
    assert "和锁定的 1.14.4 不同" in rep.unchecked[0][1]


def test_run_rejects_an_xray_that_is_not_the_pinned_or_is_modified(tmp_path, monkeypatch):
    repo = fake_repo(tmp_path)
    monkeypatch.setattr(check, "REPO", repo)
    (repo / "sim" / "bin" / "xray").write_bytes(buildinfo_blob("go1.27.4", XRAY_MOD_TEXT.replace(XRAY_PSEUDO, "v1.251208.0")))
    rep = check.run(args(), fetch=everything(), now=NOW)
    assert [c for c, _ in rep.unchecked] == ["xray-vulns"] and "不是锁定的" in rep.unchecked[0][1]
    (repo / "sim" / "bin" / "xray").write_bytes(buildinfo_blob(
        "go1.27.4", XRAY_MOD_TEXT.replace("\tv0.52.0\th1:n=\n", "\tv0.52.0\th1:n=\n=>\t../net\t(devel)\t\n")))
    rep = check.run(args(), fetch=everything(), now=NOW)
    assert [c for c, _ in rep.unchecked] == ["xray-vulns"] and "被替换的模块" in rep.unchecked[0][1]


def test_only_runs_just_the_named_checks():
    """--only：只做给出的几项，别的都算按参数跳过；和 --skip 一起用是参数错误"""
    a = check.parse_args(["--only", "openwrt-packages"])
    assert a.skip == [c for c in check.CHECKS if c != "openwrt-packages"]
    a = check.parse_args(["--only", "openwrt", "--only", "iploc"])
    assert sorted(set(check.CHECKS) - set(a.skip)) == ["iploc", "openwrt"]
    assert check.parse_args(["--skip", "go"]).skip == ["go"]
    with pytest.raises(SystemExit):
        check.parse_args(["--only", "openwrt", "--skip", "go"])
