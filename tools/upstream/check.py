#!/usr/bin/env python3
"""上游跟踪和漏洞扫描（D98，DESIGN.md §14.4）：开发方内部的工具，在开发方自己的机器或 CI 上运行，设备上不运行。

检查十一项（名字给 --skip 用）：
  sing-box          上游 sing-box 有没有比 sim/build-singbox.sh 锁定的更新的正式版本（proxy.golang.org）
  go                编译隧道程序用的 Go（从引擎文件里读）还有没有安全修复、同一系列有没有新的修订版
  go-vulns          引擎文件里编进去的 Go 模块和 Go 标准库，按 OSV 的漏洞库（Go）查；sagernet、metacubex 的
                    分支按它们的上游查，结果要人工复查
  xray              上游 Xray-core 有没有比 sim/build-xray.sh 锁定的更新的正式版本（D124）：看上游仓库的发布标签
                    （git ls-remote；Xray 从 26.4 起不再打 Go 模块的 v1.x 标签，proxy.golang.org 上看不到新版本），
                    并核对锁定的提交就是那个版本的标签
  xray-vulns        Xray 文件（sim/build-xray.sh 编的，和固件里的同一份）的 Go 模块和 Go 标准库，和 go-vulns 一样查；
                    条目的名字前面加 xray:，复查记录和引擎的分开（同一个漏洞对两个程序的影响不一定一样）
  openwrt           OpenWrt 有没有比 firmware/build.sh 锁定的更新的版本
  amneziawg         AmneziaWG 的内核模块和 awg（D137，firmware/feed/amneziawg*，上游原样编的）有没有比锁定的更新的发布
                    标签（git ls-remote），并核对锁定的提交就是那个版本的标签。OpenWrt 的软件源里没有这两个包，
                    openwrt-packages 不查它们
  iploc             出口国家的离线库（D127，IP2Location LITE，经 Go 模块 github.com/phuslu/iploc 每月重新发布）有没有比
                    firmware/build.sh 锁定的更新的版本（proxy.golang.org）
  openwrt-packages  固件里的软件包（固件构建输出的 manifest）和 OpenWrt 软件源里现在的版本比：软件源在小版本之间
                    还在更新（安全修复），重新编固件就会装上新的
  rust-vulns        Cargo.lock 里的 crate，按 OSV 的漏洞库（crates.io，即 RustSec）查
  npm-vulns         管理界面 web/package-lock.json 的 npm 包（npm audit）；编进界面的和只在编译时用的分开列

结果分三种：需要处理、需要人工复查、没有完成的检查（数据源打不开、格式认不出、漏洞库太旧、缺输入文件）。
"没有完成"不算通过：退出码 2。有需要处理或复查的条目退出码 1，全部检查完、什么都没有才是 0。
复查过、确认暂不处理的条目写进 tools/upstream/reviewed.toml（写明原因和复查日期，过了日期重新报告）。

用法：
  tools/upstream/check.py [--engine 引擎文件] [--xray Xray 文件] [--firmware-manifest 固件的 manifest] [--skip 检查项]...
  tools/upstream/check.py --only openwrt-packages [--firmware-manifest 固件的 manifest]（固件的 CI 编完镜像以后这样跑）
                          [--json 输出文件]
引擎文件默认 sim/bin/mask-tunnel（sim/build-singbox.sh 编的，和固件里的同一份代码、同一套编法），Xray 文件默认
sim/bin/xray（sim/build-xray.sh 编的）；manifest 默认找
firmware/out-release/、firmware/out/ 下面的 *.manifest。只用 Python 标准库和 git；要能访问 github.com（Xray 的发布标签）、proxy.golang.org、
osv-vulnerabilities.storage.googleapis.com、downloads.openwrt.org、npm 的软件源，npm audit 要装了 npm。
"""

from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import io
import json
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REVIEWED = Path(__file__).resolve().parent / "reviewed.toml"
CHECKS = ["sing-box", "go", "go-vulns", "xray", "xray-vulns", "openwrt", "amneziawg", "openwrt-packages", "iploc",
          "rust-vulns", "npm-vulns"]
# 出口国家的离线库（D127）：版本号是日期（v1.0.YYYYMMDD），每月一个
IPLOC_MODULE = "github.com/phuslu/iploc"
# Xray（D124）：上游 Xray-core 原样编的，按发布标签对应的提交编（go install …@<提交>，主模块是伪版本）
XRAY_MODULE = "github.com/xtls/xray-core"
XRAY_REPO = "https://github.com/XTLS/Xray-core"

GO_PROXY = "https://proxy.golang.org"
OSV_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
OPENWRT = "https://downloads.openwrt.org/releases"
OSV_MAX_AGE = dt.timedelta(days=3)
USER_AGENT = "upstream-check/1"

# 引擎里的分支模块（D98）：漏洞是按上游的模块路径登记的，分支的路径查不到。这里列出每个分支对应的上游；
# base=True 的分支版本号写着它基于的上游版本（例如 quic-go 的 v0.61.0-sing-box-mod.12 基于 v0.61.0），按那个版本
# 判断是否受影响；其余的（伪版本，或版本号和上游不对应）把上游的全部漏洞列出来人工复查。
# 两种结果都要人工复查：分支可能已经修了，也可能改出了上游没有的问题
FORKS = {
    "github.com/sagernet/quic-go": ("github.com/quic-go/quic-go", True),
    "github.com/sagernet/tailscale": ("tailscale.com", True),
    "github.com/sagernet/gvisor": ("gvisor.dev/gvisor", False),
    "github.com/sagernet/wireguard-go": ("golang.zx2c4.com/wireguard", False),
    "github.com/sagernet/netlink": ("github.com/vishvananda/netlink", False),
    "github.com/sagernet/nftables": ("github.com/google/nftables", False),
    "github.com/sagernet/bbolt": ("go.etcd.io/bbolt", False),
    "github.com/sagernet/cors": ("github.com/rs/cors", False),
    "github.com/sagernet/gliderssh": ("github.com/gliderlabs/ssh", False),
    "github.com/sagernet/smux": ("github.com/xtaci/smux", False),
    "github.com/sagernet/ws": ("github.com/gobwas/ws", False),
    "github.com/metacubex/utls": ("github.com/refraction-networking/utls", False),
    "github.com/tailscale/netlink": ("github.com/vishvananda/netlink", False),
    # Xray 里的（D124）：apernet 的 quic-go（伪版本，按上游的全部漏洞人工复查）
    "github.com/apernet/quic-go": ("github.com/quic-go/quic-go", False),
}
# 这两个名字空间下的模块要么在 FORKS 里，要么是 sing-box 作者自己的项目（下面的规则）；都不是就算"没有完成"，
# 免得新加进来的分支悄悄地查不到
FORK_NAMESPACES = ("github.com/sagernet/", "github.com/metacubex/", "github.com/apernet/")
ORIGINAL = re.compile(r"^github\.com/sagernet/(sing|sing-[a-z0-9-]+|fswatch)$")


@dataclass
class Finding:
    check: str
    id: str  # 在 reviewed.toml 里用的名字
    title: str
    action: str
    manual: bool = False  # 需要人工复查（不能自动判断是否受影响）
    reviewed: str = ""  # reviewed.toml 里写的原因（已复查、暂不处理）
    expired: str = ""  # reviewed.toml 里的复查日期已过


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    unchecked: list[tuple[str, str]] = field(default_factory=list)  # (检查项, 原因)
    skipped: list[str] = field(default_factory=list)
    examined: list[tuple[str, str]] = field(default_factory=list)  # (检查项, 查了什么)
    unused_reviews: list[str] = field(default_factory=list)

    def exit_code(self) -> int:
        if self.unchecked:
            return 2
        return 1 if any(not f.reviewed for f in self.findings) else 0


class SourceError(Exception):
    """数据源打不开、格式认不出：这一项检查没有完成"""


# ---------------- 版本号 ----------------


def semver_key(v: str):
    """语义化版本的先后（semver 2.0 的规则）：去掉开头的 v 和 +后面的构建信息，预发布版排在正式版前面，
    预发布的各段数字按数值、别的按字符比。Go 的伪版本（v0.0.0-日期-提交）是预发布版，按这个规则排对了"""
    v = v.strip().removeprefix("v").split("+", 1)[0]
    core, _, pre = v.partition("-")
    nums = core.split(".")
    if not 1 <= len(nums) <= 3 or not all(n.isdigit() for n in nums):
        raise ValueError(f"版本号认不出：{v!r}")
    c = tuple(int(n) for n in nums) + (0,) * (3 - len(nums))
    if not pre:
        return (c, (1,))
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (c, (0,) + parts)


def is_prerelease(v: str) -> bool:
    return "-" in v.strip().removeprefix("v").split("+", 1)[0]


def go_semver(go: str) -> str:
    """Go 的版本（go1.25.5、go1.26rc1、go1.26）写成 OSV 的 Go 漏洞库用的写法（1.25.5、1.26.0-rc.1）"""
    m = re.fullmatch(r"go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?", go.strip())
    if not m:
        raise ValueError(f"Go 版本认不出：{go!r}")
    a, b, c, pre, n = m.groups()
    return f"{a}.{b}.{c or 0}" + (f"-{pre}.{n}" if pre else "")


# ---------------- OSV ----------------


BEGINNING = ((-1, -1, -1), (0,))


def osv_affects(affected: dict, version: str) -> bool:
    """OSV 的一条 affected 是否包括这个版本：列出的版本，或者 SEMVER/ECOSYSTEM 类型的区间（按事件的先后，
    introduced 开始受影响，fixed 及以后不受影响，last_affected 之后不受影响）"""
    v = semver_key(version)
    for listed in affected.get("versions") or []:
        try:
            if semver_key(listed) == v:
                return True
        except ValueError:
            continue
    for r in affected.get("ranges") or []:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = []
        for e in r.get("events") or []:
            (kind, ver), = e.items()
            if kind == "limit":
                continue
            # introduced 0 是"从最早的版本起"，要排在一切版本前面（包括 0.0.0-日期-提交 这样的伪版本）
            events.append((BEGINNING if ver == "0" else semver_key(ver), kind))
        hit = False
        for key, kind in sorted(events, key=lambda x: x[0]):
            if key > v:
                break
            if kind == "introduced":
                hit = True
            elif kind == "fixed":
                hit = False
            elif kind == "last_affected" and key < v:
                hit = False
        if hit:
            return True
    return False


def load_osv(fetch, eco: str, names: set[str], now: dt.datetime) -> tuple[dict[str, list[dict]], str]:
    """下载 OSV 某个生态的全部漏洞（all.zip），只留下涉及 names 的条目：{包名: [漏洞]}。
    撤回了的条目不要。漏洞库超过 OSV_MAX_AGE 没更新就算没有完成（可能是镜像停了）"""
    body, headers = fetch(OSV_ZIP.format(eco=eco))
    stamp = headers.get("Last-Modified")
    if not stamp:
        raise SourceError(f"OSV {eco} 的漏洞库没有更新时间")
    updated = email.utils.parsedate_to_datetime(stamp)
    if now - updated > OSV_MAX_AGE:
        raise SourceError(f"OSV {eco} 的漏洞库 {updated:%Y-%m-%d} 以后没有更新")
    out: dict[str, list[dict]] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            files = z.namelist()
            for name in files:
                v = json.loads(z.read(name))
                if v.get("withdrawn"):
                    continue
                for p in {(a.get("package") or {}).get("name") for a in v.get("affected") or []} & names:
                    out.setdefault(p, []).append(v)
    except (zipfile.BadZipFile, json.JSONDecodeError, KeyError) as e:
        raise SourceError(f"OSV {eco} 的漏洞库格式认不出：{e}") from None
    if len(files) < 100:
        raise SourceError(f"OSV {eco} 的漏洞库只有 {len(files)} 条，不完整")
    return out, f"OSV {eco} 漏洞库（{len(files)} 条，{updated:%Y-%m-%d %H:%M} UTC 更新）"


def vuln_ids(v: dict) -> str:
    alias = [a for a in v.get("aliases") or [] if a.startswith(("CVE-", "GHSA-"))]
    return v["id"] + (f"（{'、'.join(sorted(alias)[:3])}）" if alias else "")


def vuln_title(v: dict) -> str:
    lines = (v.get("summary") or v.get("details") or "").strip().splitlines()
    return lines[0][:160] if lines else ""


def fixed_versions(v: dict, pkg: str) -> list[str]:
    out = []
    for a in v.get("affected") or []:
        if (a.get("package") or {}).get("name") != pkg:
            continue
        for r in a.get("ranges") or []:
            out += [e["fixed"] for e in r.get("events") or [] if "fixed" in e]
    try:
        return sorted(set(out), key=semver_key)
    except ValueError:
        return sorted(set(out))


def affects(a: dict, pkg: str, version: str) -> bool:
    """这条 affected 是不是这个包、包不包括这个版本。漏洞库里的版本号认不出时算受影响（宁可多报）"""
    if (a.get("package") or {}).get("name") != pkg:
        return False
    try:
        return osv_affects(a, version)
    except ValueError:
        return True


def matching_vulns(vulns: list[dict], pkg: str, version: str) -> list[dict]:
    """受影响的漏洞。同一个漏洞在库里常有两条（生态自己的 GO-、RUSTSEC- 和 GitHub 的 GHSA-，互相列为别名），
    只留生态自己的那条"""
    return dedupe([v for v in vulns if any(affects(a, pkg, version) for a in v.get("affected") or [])])


def dedupe(vulns: list[dict]) -> list[dict]:
    def alias_of_other(v: dict) -> bool:
        return v["id"].startswith("GHSA-") and any(
            not o["id"].startswith("GHSA-") and (v["id"] in (o.get("aliases") or []) or o["id"] in (v.get("aliases") or []))
            for o in vulns)

    return [v for v in vulns if not alias_of_other(v)]


# ---------------- Go 的引擎文件 ----------------


def read_uvarint(b: bytes, i: int) -> tuple[int, int]:
    x = s = 0
    while True:
        c = b[i]
        i += 1
        x |= (c & 0x7F) << s
        if c < 0x80:
            return x, i
        s += 7


def go_buildinfo(data: bytes) -> dict:
    """Go 程序里的编译信息（和 go version -m 一样；Go 1.18 以后的格式）：Go 版本、主模块、依赖（被 replace 的
    记原来的路径和版本，另外标出换成了什么）、编译参数"""
    magic = b"\xff Go buildinf:"
    i = data.find(magic)
    while i != -1 and i % 16:
        i = data.find(magic, i + 1)
    if i == -1:
        raise SourceError("引擎文件里没有 Go 的编译信息")
    if not data[i + 15] & 0x2:
        raise SourceError("引擎文件的编译信息是 Go 1.18 以前的格式")
    n, j = read_uvarint(data, i + 32)
    version = data[j:j + n].decode()
    n, j = read_uvarint(data, j + n)
    modb = data[j:j + n]
    if len(modb) >= 33 and modb[-17] == 0x0A:  # 前后各有 16 字节的标记
        modb = modb[16:-16]
    mod = modb.decode()
    info = {"go": version, "path": "", "main": "", "deps": [], "build": {}}
    for line in mod.splitlines():
        f = line.split("\t")
        if f[0] == "path":
            info["path"] = f[1]
        elif f[0] == "mod":
            info["main"] = f[1]
            info["main_version"] = f[2] if len(f) > 2 else ""
        elif f[0] == "dep":
            info["deps"].append({"path": f[1], "version": f[2], "replace": None})
        elif f[0] == "=>" and info["deps"]:
            info["deps"][-1]["replace"] = f[1] + (f" {f[2]}" if len(f) > 2 and f[2] else "")
        elif f[0] == "build":
            k, _, v = f[1].partition("=")
            info["build"][k] = v
    return info


def engine_version(data: bytes) -> str | None:
    """引擎自己报的版本（sim/build-singbox.sh 用 -X 写进去的 <上游版本>-mask）"""
    found = set(m.group(1).decode() for m in re.finditer(rb"(?<![0-9.])(\d+\.\d+\.\d+)-mask(?![0-9A-Za-z])", data))
    return found.pop() if len(found) == 1 else None


# ---------------- 各项检查 ----------------


def pinned(path: Path, pattern: str, what: str) -> str:
    m = re.search(pattern, path.read_text())
    if not m:
        raise SourceError(f"{path.relative_to(REPO)} 里找不到{what}")
    return m.group(1)


def check_singbox(fetch, rep: Report, pin: str) -> None:
    body, _ = fetch(f"{GO_PROXY}/github.com/sagernet/sing-box/@v/list")
    versions = [v for v in body.decode().split() if v.startswith("v") and not is_prerelease(v)]
    try:
        keys = {v: semver_key(v) for v in versions}
    except ValueError as e:
        raise SourceError(f"sing-box 的版本列表认不出：{e}") from None
    if not versions or f"v{pin}" not in versions:
        raise SourceError(f"sing-box 的版本列表里没有锁定的 v{pin}")
    cur = keys[f"v{pin}"]
    newer = sorted((v for v in versions if keys[v] > cur), key=keys.get)
    rep.examined.append(("sing-box", f"锁定 {pin}（sim/build-singbox.sh），上游最新的正式版本 {max(versions, key=keys.get)[1:]}"))
    same = [v for v in newer if keys[v][0][:2] == cur[0][:2]]
    if same:
        v = same[-1][1:]
        rep.findings.append(Finding("sing-box", f"sing-box@{v}", f"sing-box {pin} 所在的系列有新的修订版 {v}（共 {len(same)} 个）",
                                    "看上游的更新说明；有安全修复就按新版本重新编隧道程序（六个补丁要能打上）、跑全部测试、发布"))
    series = [v for v in newer if keys[v][0][:2] != cur[0][:2]]
    if series:
        v = series[-1][1:]
        rep.findings.append(Finding("sing-box", f"sing-box@{v}", f"sing-box 有新的版本系列 {v}",
                                    "评估升级（配置格式、补丁、引擎的检查都可能要改）；旧系列停止维护以前要换过去"))


def check_iploc(fetch, rep: Report, pin: str) -> None:
    body, _ = fetch(f"{GO_PROXY}/{IPLOC_MODULE}/@v/list")
    versions = sorted(v for v in body.decode().split() if re.fullmatch(r"v1\.0\.\d{8}", v))
    if pin not in versions:
        raise SourceError(f"{IPLOC_MODULE} 的版本列表里没有锁定的 {pin}")
    newer = [v for v in versions if v > pin]
    rep.examined.append(("iploc", f"锁定 {pin}（firmware/build.sh），上游最新的版本 {versions[-1]}"))
    if newer:
        v = newer[-1]
        rep.findings.append(Finding("iploc", f"iploc@{v}", f"出口国家的离线库有新的版本 {v}（比锁定的 {pin} 新的有 {len(newer)} 个）",
                                    "IP2Location LITE 每月更新：发版前把 firmware/build.sh 的 IPLOC_VERSION 和 IPLOC_SHA256"
                                    "（Go 模块代理上模块包的 SHA-256）换成新的，重新编固件"))


def check_go(fetch, rep: Report, go: str) -> None:
    body, _ = fetch(f"{GO_PROXY}/golang.org/toolchain/@v/list")
    rel = []
    for line in body.decode().split():
        m = re.fullmatch(r"v0\.0\.1-(go\d+\.\d+(?:\.\d+)?)\.linux-amd64", line)
        if m and not re.search(r"rc|beta", m.group(1)):
            rel.append(go_semver(m.group(1)))
    if not rel:
        raise SourceError("Go 工具链的版本列表认不出")
    keys = {v: semver_key(v) for v in rel}
    cur = semver_key(go_semver(go))
    minors = sorted({k[0][:2] for k in keys.values()})
    supported = minors[-2:]  # Go 只给最近两个系列发安全修复
    newest = max(rel, key=keys.get)
    rep.examined.append(("go", f"引擎用 {go} 编译，Go 最新 {newest}，有安全修复的系列 "
                               + "、".join(f"{a}.{b}" for a, b in supported)))
    if cur[0][:2] not in supported:
        rep.findings.append(Finding("go", f"go@{cur[0][0]}.{cur[0][1]}-unsupported",
                                    f"引擎用的 Go {cur[0][0]}.{cur[0][1]} 已经不再有安全修复（Go 只修最近两个系列："
                                    + "、".join(f"{a}.{b}" for a, b in supported) + "）",
                                    "换到有安全修复的 Go 系列重新编隧道程序（CI 的 setup-go 版本一起改），跑全部测试、发布"))
    same = sorted((v for v in rel if keys[v][0][:2] == cur[0][:2] and keys[v] > cur), key=keys.get)
    if same:
        rep.findings.append(Finding("go", f"go@{same[-1]}", f"Go {cur[0][0]}.{cur[0][1]} 有新的修订版 {same[-1]}（引擎用的是 {go}）",
                                    "Go 的修订版大多带安全修复：用新的修订版重新编隧道程序、发布"))


def check_go_vulns(fetch, rep: Report, info: dict, pin: str, now: dt.datetime) -> None:
    mods = [(d["path"], d["version"]) for d in info["deps"]]
    mods.append(("github.com/sagernet/sing-box", f"v{pin}"))  # 主模块是从源码目录编的（(devel)），按锁定的版本查
    scan_go(fetch, rep, "go-vulns", info, mods, now, "隧道程序",
            "看 sing-box 的新版本有没有升级这个模块；必要时在 build-singbox.sh 里替换版本", "")


def check_xray_vulns(fetch, rep: Report, info: dict, now: dt.datetime) -> None:
    mods = [(d["path"], d["version"]) for d in info["deps"]] + [(XRAY_MODULE, info["main_version"])]
    scan_go(fetch, rep, "xray-vulns", info, mods, now, "Xray",
            "看 Xray 的新版本有没有升级这个模块；Xray 用得到时在 sim/build-xray.sh 的 BUMPS 里换成修好的版本、重新编固件", "xray:")


def scan_go(fetch, rep: Report, name: str, info: dict, mods: list[tuple[str, str]], now: dt.datetime, program: str,
            action: str, prefix: str) -> None:
    """一个 Go 程序编进去的模块和 Go 标准库，按 OSV 的漏洞库（Go）查；分支按 FORKS 里的上游查，要人工复查。
    prefix 加在条目的名字前面：不同程序的复查记录分开"""
    unknown = [p for p, _ in mods if p.startswith(FORK_NAMESPACES) and p not in FORKS and not ORIGINAL.match(p)]
    if unknown:
        raise SourceError(f"{program}里有不认识的分支模块（要在 FORKS 里写明上游）：" + "、".join(unknown))
    names = {p for p, _ in mods} | {FORKS[p][0] for p, _ in mods if p in FORKS} | {"stdlib"}
    db, desc = load_osv(fetch, "Go", names, now)
    rep.examined.append((name, f"{program}：{len(mods)} 个 Go 模块和 Go 标准库（{info['go']}），{desc}"))
    for v in matching_vulns(db.get("stdlib", []), "stdlib", go_semver(info["go"])):
        fixed = fixed_versions(v, "stdlib")
        rep.findings.append(Finding(name, prefix + v["id"], f"{program}的 Go 标准库 {info['go']}：{vuln_ids(v)} {vuln_title(v)}",
                                    f"用修好的 Go 版本重新编{program}" + (f"（修好的版本：{'、'.join(fixed[-3:])}）" if fixed else "")))
    for path, ver in mods:
        for v in matching_vulns(db.get(path, []), path, ver):
            fixed = fixed_versions(v, path)
            rep.findings.append(Finding(name, prefix + v["id"], f"{path} {ver}：{vuln_ids(v)} {vuln_title(v)}",
                                        action + (f"（修好的版本：{'、'.join(fixed[-3:])}）" if fixed else "")))
        if path not in FORKS:
            continue
        up, base = FORKS[path]
        based = fork_base(ver) if base else None
        if base and not based:
            raise SourceError(f"{path} 的版本 {ver} 里看不出基于上游的哪个版本")
        for v in dedupe(db.get(up, [])):
            if base and not any(affects(a, up, based) for a in v.get("affected") or []):
                continue
            note = f"按它基于的上游版本 {based} 判断受影响" if base else "分支的版本和上游不对应，列出上游的全部漏洞"
            rep.findings.append(Finding(name, f"{prefix}{v['id']}@{path}", f"{path} {ver} 是 {up} 的分支：{vuln_ids(v)} {vuln_title(v)}",
                                        f"人工复查（{note}）：看分支有没有这个问题、修了没有", manual=True))


def fork_base(ver: str) -> str | None:
    """分支的版本基于上游的哪个版本：v0.61.0-sing-box-mod.12、v0.61.0-mod.3 是 0.61.0；伪版本认不出"""
    m = re.match(r"v?(\d+\.\d+\.\d+)-(?:sing-box|mod)", ver)
    return m.group(1) if m else None


def git_tags(url: str) -> dict[str, str]:
    """上游仓库的标签和它们指向的提交（附注标签取它指向的提交）"""
    try:
        r = subprocess.run(["git", "ls-remote", "--tags", url], capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SourceError(f"git ls-remote {url}：{e}") from None
    if r.returncode != 0:
        raise SourceError(f"git ls-remote {url} 失败：{r.stderr.strip()[-300:]}")
    tags: dict[str, str] = {}
    for line in r.stdout.splitlines():
        sha, _, ref = line.partition("\t")
        name = ref.removeprefix("refs/tags/")
        if name.endswith("^{}"):
            tags[name[:-3]] = sha
        else:
            tags.setdefault(name, sha)
    return tags


def xray_releases(tags: dict[str, str]) -> dict[str, tuple[tuple[int, ...], str]]:
    """Xray 的正式版本：标签 vYY.M.D（或 vYY.M.D.N）。Go 模块的 v1.YYMMDD.N 标签、预发布版本不算"""
    out = {}
    for t, sha in tags.items():
        m = re.fullmatch(r"v(\d{2})\.(\d{1,2})\.(\d{1,2})(?:\.(\d+))?", t)
        if m:
            out[t[1:]] = (tuple(int(x or 0) for x in m.groups()), sha)
    return out


def check_xray(tags: dict[str, str], rep: Report, pin: str, commit: str) -> None:
    rel = xray_releases(tags)
    if not rel:
        raise SourceError(f"{XRAY_REPO} 的标签里认不出 Xray 的版本")
    if pin not in rel:
        raise SourceError(f"{XRAY_REPO} 的标签里没有锁定的 v{pin}")
    if rel[pin][1] != commit:
        raise SourceError(f"标签 v{pin} 指向 {rel[pin][1]}，sim/build-xray.sh 锁定的提交是 {commit}：先核对再编")
    cur = rel[pin][0]
    newer = sorted((v for v in rel if rel[v][0] > cur), key=lambda v: rel[v][0])
    latest = max(rel, key=lambda v: rel[v][0])
    rep.examined.append(("xray", f"锁定 {pin}（提交 {commit[:12]}，sim/build-xray.sh），上游最新的版本 {latest}"))
    if newer:
        v = newer[-1]
        rep.findings.append(Finding("xray", f"xray@{v}", f"Xray 有新的版本 {v}（比锁定的 {pin} 新的有 {len(newer)} 个）",
                                    "看上游的更新说明；有安全修复就更新 sim/build-xray.sh 锁定的版本和提交，重新编固件，"
                                    "跑 L7 的测试（模拟环境和虚拟机）、发布"))


# AmneziaWG 的两个软件包（D137）：firmware/feed 里的配方锁定上游的一个提交，版本号跟着上游的发布标签
# （标签 v3.1.20261113-02 对应 PKG_VERSION 3.1.20261113.02）
AWG_FEED = {"amneziawg": "kmod-amneziawg", "amneziawg-tools": "amneziawg-tools"}


def awg_releases(tags: dict[str, str]) -> dict[str, tuple[tuple[int, ...], str]]:
    """AmneziaWG 的发布标签 vX.Y.YYYYMMDD（或者带 -NN）：键是 PKG_VERSION 的写法（-NN 换成 .NN）"""
    out = {}
    for t, sha in tags.items():
        m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d{8})(?:-(\d+))?", t)
        if m:
            ver = t[1:].replace("-", ".")
            out[ver] = (tuple(int(x or 0) for x in m.groups()), sha)
    return out


def awg_pin(makefile: str) -> tuple[str, str, str]:
    """配方里锁定的（上游仓库, 版本, 提交）"""
    def one(key: str) -> str:
        m = re.search(rf"(?m)^{key}:=(\S+)$", makefile)
        if not m:
            raise SourceError(f"配方里找不到 {key}")
        return m.group(1)
    return one("PKG_SOURCE_URL"), one("PKG_VERSION"), one("PKG_SOURCE_VERSION")


def check_amneziawg(tags, rep: Report, feed: Path) -> None:
    for d, pkg in AWG_FEED.items():
        mk = feed / d / "Makefile"
        if not mk.is_file():
            raise SourceError(f"没有 {pkg} 的配方 {mk}")
        url, pin, commit = awg_pin(mk.read_text())
        rel = awg_releases(tags(url))
        if pin not in rel:
            raise SourceError(f"{url} 的标签里没有锁定的 {pkg} {pin}")
        if rel[pin][1] != commit:
            raise SourceError(f"{pkg} {pin} 的标签指向 {rel[pin][1]}，firmware/feed/{d}/Makefile 锁定的提交是 {commit}："
                              "先核对再编")
        cur = rel[pin][0]
        newer = sorted((v for v in rel if rel[v][0] > cur), key=lambda v: rel[v][0])
        latest = max(rel, key=lambda v: rel[v][0])
        rep.examined.append(("amneziawg", f"{pkg} 锁定 {pin}（提交 {commit[:12]}），上游最新的版本 {latest}"))
        if newer:
            v = newer[-1]
            rep.findings.append(Finding("amneziawg", f"{pkg}@{v}",
                                        f"{pkg} 有新的版本 {v}（比锁定的 {pin} 新的有 {len(newer)} 个）",
                                        f"看上游的更新说明；有安全修复就更新 firmware/feed/{d}/Makefile 的版本、提交和 "
                                        "PKG_MIRROR_HASH，重新编固件，跑 L8 的虚拟机测试、发布"))


def check_rust_vulns(fetch, rep: Report, lock: Path, now: dt.datetime) -> None:
    try:
        pkgs = [(p["name"], p["version"]) for p in tomllib.loads(lock.read_text()).get("package", [])
                if str(p.get("source", "")).startswith("registry+")]
    except (tomllib.TOMLDecodeError, KeyError) as e:
        raise SourceError(f"Cargo.lock 认不出：{e}") from None
    if not pkgs:
        raise SourceError("Cargo.lock 里没有来自 crates.io 的 crate")
    db, desc = load_osv(fetch, "crates.io", {n for n, _ in pkgs}, now)
    rep.examined.append(("rust-vulns", f"Cargo.lock 的 {len(pkgs)} 个 crate，{desc}"))
    for name, ver in pkgs:
        for v in matching_vulns(db.get(name, []), name, ver):
            kind = ((v.get("database_specific") or {}).get("informational") or "")
            fixed = fixed_versions(v, name)
            label = {"unmaintained": "（不再维护）", "unsound": "（不健全）"}.get(kind, "")
            rep.findings.append(Finding("rust-vulns", v["id"], f"{name} {ver}{label}：{vuln_ids(v)} {vuln_title(v)}",
                                        "升级这个 crate（cargo update -p）或换掉它，跑全部测试"
                                        + (f"（修好的版本：{'、'.join(fixed[-3:])}）" if fixed else "")))


def check_npm_vulns(rep: Report, web: Path, runner=subprocess.run) -> None:
    if not shutil.which("npm"):
        raise SourceError("没有 npm")
    lock = json.loads((web / "package-lock.json").read_text())
    entries = lock.get("packages") or {}
    r = runner(["npm", "audit", "--package-lock-only", "--json"], cwd=web, capture_output=True, text=True, timeout=300)
    try:
        out = json.loads(r.stdout)
    except json.JSONDecodeError:
        raise SourceError(f"npm audit 没有给出结果（退出码 {r.returncode}）：{r.stderr.strip()[:200]}") from None
    if "error" in out or "vulnerabilities" not in out:
        raise SourceError(f"npm audit 没有完成：{json.dumps(out.get('error', out))[:200]}")
    deps = (out.get("metadata") or {}).get("dependencies") or {}
    rep.examined.append(("npm-vulns", f"web/package-lock.json 的 {deps.get('total', '?')} 个包（编进界面的 "
                                      f"{deps.get('prod', '?')} 个，编译时用的 {deps.get('dev', '?')} 个），npm audit"))
    for name, v in sorted(out["vulnerabilities"].items()):
        nodes = v.get("nodes") or [f"node_modules/{name}"]
        dev = all((entries.get(n) or {}).get("dev") or (entries.get(n) or {}).get("devOptional") for n in nodes)
        ver = (entries.get(nodes[0]) or {}).get("version", "?")
        where = "只在编译时用" if dev else "编进管理界面"
        for a in v.get("via") or []:
            if not isinstance(a, dict):
                continue  # 字符串是"经由别的包"，那个包自己有一条
            gid = (a.get("url") or "").rstrip("/").rsplit("/", 1)[-1] or str(a.get("source"))
            rep.findings.append(Finding("npm-vulns", gid, f"{name} {ver}（{where}，{a.get('severity', '?')}）：{gid} {a.get('title', '')}",
                                        "升级这个包（npm update / 改 package.json）；编进界面的要重新编界面、跑界面测试"))


def check_openwrt(fetch, rep: Report, pin: str) -> None:
    body, _ = fetch(f"{OPENWRT}/")
    versions = sorted(set(re.findall(r'href="(\d+\.\d+\.\d+)/"', body.decode())), key=semver_key)
    if pin not in versions:
        raise SourceError(f"OpenWrt 的版本列表里没有锁定的 {pin}")
    cur = semver_key(pin)
    rep.examined.append(("openwrt", f"锁定 {pin}（firmware/build.sh），OpenWrt 最新 {versions[-1]}"))
    same = [v for v in versions if semver_key(v)[0][:2] == cur[0][:2] and semver_key(v) > cur]
    if same:
        rep.findings.append(Finding("openwrt", f"openwrt@{same[-1]}", f"OpenWrt {pin} 所在的系列有新的版本 {same[-1]}",
                                    "看 OpenWrt 的发布说明（内核和基础软件包的安全修复）；按新版本重新编固件（firmware/build.sh "
                                    "的 OWRT_VERSION）、跑虚拟机测试、发布固件"))
    series = [v for v in versions if semver_key(v)[0][:2] > cur[0][:2]]
    if series:
        rep.findings.append(Finding("openwrt", f"openwrt@{series[-1]}", f"OpenWrt 有新的版本系列 {series[-1]}",
                                    "评估升级；旧系列停止维护以前要换过去"))


def strip_abi(name: str) -> str:
    """库的软件包在 manifest 里带着 ABI 版本（libubox20260213、libjson-c5），软件源的索引里是不带的名字"""
    return re.sub(r"\d+$", "", name)


def own_packages() -> set[str]:
    """本项目自己的 OpenWrt 软件包（firmware/feed，上游没有）"""
    out = set()
    for mk in (REPO / "firmware" / "feed").glob("*/Makefile"):
        t = mk.read_text()
        out |= {f"kmod-{n}" for n in re.findall(r"define KernelPackage/([\w.-]+)\s*$", t, re.M)}
        out |= set(re.findall(r"define Package/([\w.-]+)\s*$", t, re.M))
    return out


def manifest_target(manifest: Path) -> str:
    """这份 manifest 是哪个平台的固件的（D153）：文件名里有平台的名字，OpenWrt 的 target 在 firmware/platforms/<名字>.sh 里。
    从固件里取出来的 manifest（文件名里没有平台）算主平台的"""
    plats = sorted((REPO / "firmware" / "platforms").glob("*.sh"), key=lambda p: -len(p.stem))
    f = next((p for p in plats if p.stem in manifest.name), REPO / "firmware" / "platforms" / "x86-64-generic.sh")
    return pinned(f, r"(?m)^OWRT_TARGET=([a-z0-9_-]+/[a-z0-9_-]+)$", "固件的目标平台")


def check_openwrt_packages(fetch, rep: Report, pin: str, target: str, manifest: Path) -> None:
    man = {}
    for line in manifest.read_text().splitlines():
        name, sep, ver = line.partition(" - ")
        if sep:
            man[name.strip()] = ver.strip()
    if not man:
        raise SourceError(f"{manifest} 里没有软件包")
    base = f"{OPENWRT}/{pin}"
    prof, _ = fetch(f"{base}/targets/{target}/profiles.json")
    try:
        p = json.loads(prof)
        arch = p["arch_packages"]
        k = p["linux_kernel"]
        kmods = f"{k['version']}-{k['release']}-{k['vermagic']}"
    except (json.JSONDecodeError, KeyError) as e:
        raise SourceError(f"OpenWrt {target} 的 profiles.json 认不出：{e}") from None
    feeds = [f"packages/{arch}/{f}" for f in ("base", "packages", "luci", "routing", "telephony", "video")]
    feeds += [f"targets/{target}/packages", f"targets/{target}/kmods/{kmods}"]
    idx: dict[str, str] = {}
    for f in feeds:
        body, _ = fetch(f"{base}/{f}/index.json")
        try:
            d = json.loads(body)
            if d.get("version") != 2 or not isinstance(d.get("packages"), dict):
                raise KeyError("version/packages")
        except (json.JSONDecodeError, KeyError) as e:
            raise SourceError(f"OpenWrt 软件源 {f} 的索引认不出：{e}") from None
        for n, v in d["packages"].items():
            idx.setdefault(n, v)
    own = own_packages()
    missing, changed = [], []
    for name, ver in sorted(man.items()):
        if name in own:
            continue
        key = name if name in idx else strip_abi(name)
        if key not in idx:
            missing.append(name)
        elif idx[key] != ver:
            changed.append((name, ver, idx[key]))
    rep.examined.append(("openwrt-packages", f"{manifest.relative_to(REPO) if manifest.is_relative_to(REPO) else manifest} 的 "
                                             f"{len(man)} 个软件包（本项目自己的 {len(own & set(man))} 个不查），OpenWrt {pin} 的 {len(feeds)} 个软件源"))
    if missing:
        raise SourceError("固件里这些软件包在 OpenWrt 的软件源里找不到：" + "、".join(missing))
    for name, old, new in changed:
        rep.findings.append(Finding("openwrt-packages", f"openwrt-pkg:{name}@{new}",
                                    f"{name}：固件里是 {old}，软件源里现在是 {new}",
                                    "看这个软件包的更新原因（OpenWrt 软件源的提交记录）；有安全修复就重新编固件、跑虚拟机测试、发布固件"))


# ---------------- 复查记录、输出 ----------------


def apply_reviews(rep: Report, path: Path, today: dt.date) -> None:
    if not path.exists():
        return
    try:
        entries = tomllib.loads(path.read_text()).get("reviewed", [])
    except tomllib.TOMLDecodeError as e:
        rep.unchecked.append(("reviewed", f"{path.name} 认不出：{e}"))
        return
    by_id = {}
    for e in entries:
        if not (isinstance(e.get("id"), str) and isinstance(e.get("reason"), str) and e["reason"].strip()
                and isinstance(e.get("until"), dt.date)):
            rep.unchecked.append(("reviewed", f"{path.name} 里的条目要有 id、reason、until（日期）：{e}"))
            continue
        by_id[e["id"]] = e
    used = set()
    for f in rep.findings:
        e = by_id.get(f.id)
        if not e:
            continue
        used.add(f.id)
        if e["until"] >= today:
            f.reviewed = f"{e['reason'].strip()}（{e['until']} 前不再报告）"
        else:
            f.expired = f"复查日期 {e['until']} 已过：{e['reason'].strip()}"
    # 跳过的、没有完成的检查报不出它们的条目：那些条目这次不算"用不到"（固件的 CI 只查 openwrt-packages，
    # 每天的检查不查 openwrt-packages）
    incomplete = set(rep.skipped) | {c for c, _ in rep.unchecked}
    rep.unused_reviews = sorted(i for i in set(by_id) - used if not review_checks(i) & incomplete)


VULN_CHECKS = {"go-vulns", "rust-vulns", "npm-vulns"}


def review_checks(rid: str) -> set[str]:
    """复查记录里的一个 id 可能是哪些检查报的（按报告里 id 的写法）"""
    if rid.startswith("openwrt-pkg:"):
        return {"openwrt-packages"}
    if rid.startswith("xray:"):
        return {"xray-vulns"}
    head = rid.split("@", 1)[0]
    if "@" in rid and not re.match(r"[A-Z]+-", head):
        if head in CHECKS:
            return {head}
        if head in AWG_FEED.values():
            return {"amneziawg"}
        return set(CHECKS)  # 认不出的写法：有检查跳过或没有完成时不列
    return VULN_CHECKS


def render(rep: Report, now: dt.datetime) -> str:
    out = [f"上游跟踪和漏洞扫描（D98） {now:%Y-%m-%d %H:%M} UTC", "", "检查了："]
    out += [f"  [{c}] {d}" for c, d in rep.examined] or ["  （没有）"]

    def section(title: str, items: list[Finding]) -> None:
        out.extend(["", f"{title}（{len(items)}）："])
        if not items:
            out.append("  （没有）")
        for f in items:
            out.append(f"  [{f.check}] {f.title}")
            out.append(f"      处理：{f.action}")
            if f.expired:
                out.append(f"      {f.expired}")
            out.append(f"      复查记录用的名字：{f.id}")

    section("需要处理", [f for f in rep.findings if not f.manual and not f.reviewed])
    section("需要人工复查", [f for f in rep.findings if f.manual and not f.reviewed])
    reviewed = [f for f in rep.findings if f.reviewed]
    if reviewed:
        out.extend(["", f"已复查、暂不处理（{len(reviewed)}）："])
        out += [f"  [{f.check}] {f.title}\n      {f.reviewed}" for f in reviewed]
    out.extend(["", f"没有完成的检查（{len(rep.unchecked)}）："])
    out += [f"  [{c}] {r}" for c, r in rep.unchecked] or ["  （没有）"]
    if rep.skipped:
        out.extend(["", "按参数跳过的检查：" + "、".join(rep.skipped)])
    if rep.unused_reviews:
        out.extend(["", "reviewed.toml 里已经用不到的条目（可以删掉）：" + "、".join(rep.unused_reviews)])
    code = rep.exit_code()
    out.extend(["", {0: "结果：全部检查完成，没有需要处理的条目。",
                     1: "结果：全部检查完成，有需要处理或复查的条目。",
                     2: "结果：有检查没有完成，结果不完整。"}[code]])
    return "\n".join(out) + "\n"


def http_fetch(url: str) -> tuple[bytes, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read(), dict(r.headers)
        except OSError as e:
            last = e
    raise SourceError(f"打不开 {url}：{last}")


def run(args, fetch=http_fetch, now: dt.datetime | None = None, tags=None) -> Report:
    now = now or dt.datetime.now(dt.timezone.utc)
    tags = tags or git_tags
    rep = Report(skipped=sorted(set(args.skip)))
    want = [c for c in CHECKS if c not in rep.skipped]

    def attempt(name: str, fn) -> None:
        if name not in want:
            return
        try:
            fn()
        except SourceError as e:
            rep.unchecked.append((name, str(e)))

    pins = {}

    def pin(key: str, path: str, pattern: str, what: str) -> str:
        if key not in pins:
            pins[key] = pinned(REPO / path, pattern, what)
        return pins[key]

    sb = lambda: pin("sb", "sim/build-singbox.sh", r'VERSION="\$\{1:-([0-9.]+)\}"', "锁定的 sing-box 版本")  # noqa: E731
    ow = lambda: pin("ow", "firmware/build.sh", r'VER="\$\{OWRT_VERSION:-([0-9.]+)\}"', "锁定的 OpenWrt 版本")  # noqa: E731
    ipv = lambda: pin("ip", "firmware/build.sh", r'(?m)^IPLOC_VERSION="(v[0-9.]+)"', "锁定的出口国家离线库的版本")  # noqa: E731

    xv = lambda: pin("xv", "sim/build-xray.sh", r'(?m)^VERSION="([0-9.]+)"', "锁定的 Xray 版本")  # noqa: E731
    xc = lambda: pin("xc", "sim/build-xray.sh", r'(?m)^COMMIT="([0-9a-f]{40})"', "锁定的 Xray 提交")  # noqa: E731
    xinfo = {}

    def xray() -> dict:
        if not xinfo:
            path = Path(args.xray) if args.xray else REPO / "sim" / "bin" / "xray"
            if not path.is_file():
                raise SourceError(f"没有 Xray 文件 {path}（先用 sim/build-xray.sh 编，或者用 --xray 指定）")
            parsed = go_buildinfo(path.read_bytes())
            got = (parsed["main"], parsed.get("main_version", ""))
            if got[0] != XRAY_MODULE or not got[1].endswith("-" + xc()[:12]):
                raise SourceError(f"Xray 文件 {path} 的主模块是 {' '.join(got) or '（找不到）'}，不是锁定的 {XRAY_MODULE} "
                                  f"提交 {xc()[:12]}（v{xv()}），扫描结果不代表要发布的 Xray")
            changed = [d["path"] for d in parsed["deps"] if d["replace"]]
            if changed:
                raise SourceError(f"Xray 文件 {path} 里有被替换的模块（{'、'.join(changed)}）：固件里的 Xray 是原样编的")
            xinfo.update(parsed)
            rep.examined.append(("xray-file", f"{path}（Xray {xv()}，{xinfo['main_version']}，{xinfo['go']}，"
                                              f"{len(xinfo['deps'])} 个模块）"))
        return xinfo

    info = {}

    def engine() -> dict:
        if not info:
            path = Path(args.engine) if args.engine else REPO / "sim" / "bin" / "mask-tunnel"
            if not path.is_file():
                raise SourceError(f"没有引擎文件 {path}（先用 sim/build-singbox.sh 编，或者用 --engine 指定）")
            data = path.read_bytes()
            parsed = go_buildinfo(data)
            got = engine_version(data)
            if got != sb():
                raise SourceError(f"引擎文件 {path} 报的版本是 {got or '（找不到）'}，和锁定的 {sb()} 不同，"
                                  "扫描结果不代表要发布的引擎")
            info.update(parsed)  # 核对通过以后才记下：没通过时每一项用到它的检查都算没有完成
            rep.examined.append(("engine", f"{path}（mask-tunnel {got}-mask，{info['go']}，{len(info['deps'])} 个模块）"))
        return info

    attempt("sing-box", lambda: check_singbox(fetch, rep, sb()))
    attempt("go", lambda: check_go(fetch, rep, engine()["go"]))
    attempt("go-vulns", lambda: check_go_vulns(fetch, rep, engine(), sb(), now))
    attempt("xray", lambda: check_xray(tags(XRAY_REPO), rep, xv(), xc()))
    attempt("xray-vulns", lambda: check_xray_vulns(fetch, rep, xray(), now))
    attempt("openwrt", lambda: check_openwrt(fetch, rep, ow()))
    attempt("amneziawg", lambda: check_amneziawg(tags, rep, REPO / "firmware" / "feed"))

    def packages() -> None:
        if args.firmware_manifest:
            m = Path(args.firmware_manifest)
        else:
            found = sorted((REPO / "firmware" / "out-release").glob("*.manifest")) or sorted(
                (REPO / "firmware" / "out").glob("*.manifest"))
            if not found:
                raise SourceError("没有固件的 manifest（先编固件，或者用 --firmware-manifest 指定）")
            m = found[-1]
        if not m.is_file():
            raise SourceError(f"没有 {m}")
        check_openwrt_packages(fetch, rep, ow(), manifest_target(m), m)

    attempt("openwrt-packages", packages)
    attempt("iploc", lambda: check_iploc(fetch, rep, ipv()))
    attempt("rust-vulns", lambda: check_rust_vulns(fetch, rep, REPO / "Cargo.lock", now))
    attempt("npm-vulns", lambda: check_npm_vulns(rep, REPO / "web"))
    apply_reviews(rep, Path(args.reviewed), now.date())
    return rep


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="上游跟踪和漏洞扫描（D98，开发方内部的工具）")
    ap.add_argument("--engine", help="要扫描的隧道程序（默认 sim/bin/mask-tunnel）")
    ap.add_argument("--xray", help="要扫描的 Xray（默认 sim/bin/xray）")
    ap.add_argument("--firmware-manifest", help="固件的软件包清单（默认 firmware/out-release/ 或 firmware/out/ 下的 *.manifest）")
    ap.add_argument("--skip", action="append", default=[], choices=CHECKS, help="跳过某项检查（可以重复）")
    ap.add_argument("--only", action="append", default=[], choices=CHECKS,
                    help="只做某项检查（可以重复，和 --skip 不能一起用；固件的 CI 只查 openwrt-packages）")
    ap.add_argument("--reviewed", default=str(REVIEWED), help="复查记录（默认 tools/upstream/reviewed.toml）")
    ap.add_argument("--json", help="另外把结果写成 JSON")
    args = ap.parse_args(argv)
    if args.only:
        if args.skip:
            ap.error("--only 和 --skip 不能一起用")
        args.skip = [c for c in CHECKS if c not in args.only]
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc)
    rep = run(args, now=now)
    sys.stdout.write(render(rep, now))
    if args.json:
        Path(args.json).write_text(json.dumps({
            "time": now.isoformat(), "exit_code": rep.exit_code(),
            "findings": [asdict(f) for f in rep.findings],
            "unchecked": [{"check": c, "reason": r} for c, r in rep.unchecked],
            "skipped": rep.skipped, "examined": [{"check": c, "what": d} for c, d in rep.examined],
            "unused_reviews": rep.unused_reviews,
        }, ensure_ascii=False, indent=2) + "\n")
    return rep.exit_code()


if __name__ == "__main__":
    sys.exit(main())
