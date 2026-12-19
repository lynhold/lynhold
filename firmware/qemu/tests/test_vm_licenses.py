"""第三方软件的许可声明在真固件上（DESIGN.md D94、§15）。

- 镜像的只读部分（squashfs）里有构建时生成的 /usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt（0644，属于 root），
  和构建输出目录里的那一份一字不差；
- privweb 启动时（放弃特权以后）读它：手机经 HTTPS（证书按指纹钉住）不登录就能 GET /licenses.txt，纯文本，
  内容和文件一样；只有 GET；
- 里面列着隧道程序 mask-tunnel（和镜像里的版本一样，写明是改过的 sing-box、上游的版权行、六个补丁，D95）、
  它打了补丁的 Go 模块、Rust crate、管理界面的 jsQR，以及几个抽样的 OpenWrt 软件包，版本和镜像里 apk 的数据库一样；
- 镜像里的隧道程序叫 mask-tunnel（D95）：没有 /usr/bin/sing-box，`version`、`--help` 和进程名都是 mask-tunnel；
- 视图里的 setup_wifi_public 和镜像一致（D93：只有 SETUP_WIFI_PUBLIC=1 构建的镜像里有标记）。

    sudo python3 -m pytest firmware/qemu/tests/test_vm_licenses.py
（镜像是 VM_IMAGE 指定的那个，默认 firmware/out；它的输出目录里要有构建时留下的 THIRD_PARTY_NOTICES.txt）
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
from pathlib import Path

from conftest import REPO, simconf

_spec = importlib.util.spec_from_file_location("webclient", REPO / "sim" / "tests" / "webclient.py")
webclient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webclient)

NOTICES = "/usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt"
OUT = Path(os.environ.get("VM_IMAGE", REPO / "firmware" / "out" / "x")).parent
PUBLIC = os.environ.get("SETUP_WIFI_PUBLIC") == "1"
SAMPLE = ("busybox", "dnsmasq", "kernel", "wpad-basic-mbedtls", "hostapd-common", "libc", "zlib", "kmod-tpm-crb")


def test_notices_in_the_image_and_served_by_privweb(vm):
    assert vm.sh(f"ls -ln {NOTICES}").split()[:4] == ["-rw-r--r--", "1", "0", "0"]
    assert vm.rc(f"[ -f /rom{NOTICES} ]") == 0, "在镜像的只读部分里"
    local = (OUT / "THIRD_PARTY_NOTICES.txt").read_bytes()
    sha = vm.sh(f"sha256sum {NOTICES}").split()[0]
    assert sha == hashlib.sha256(local).hexdigest(), "和构建输出目录里的那一份一样"
    # 前面的测试刚紧急清除过的话，privweb 正在换新证书（2 秒内）
    assert simconf.wait_until(lambda: vm.rc("[ -s /etc/privweb/cert.pem ]") == 0, timeout=30, interval=1)
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    r = webclient.call("/licenses.txt", pin=pin, timeout=120)
    assert (r["status"], r["h"]["content-type"]) == (200, "text/plain; charset=utf-8"), r["h"]
    assert "set-cookie" not in r["h"] and r["h"]["x-content-type-options"] == "nosniff"
    body = r["body"]
    assert hashlib.sha256(body.encode()).hexdigest() == sha, "privweb 原样给出"
    assert webclient.call("/licenses.txt", "POST", {}, pin=pin)["status"] == 405
    # 隧道程序（D95）：mask-tunnel，镜像里的版本、改过的 sing-box 的上游版本、上游的版权行、六个补丁；
    # 上游的 LICENSE 原样在第 4 部分（带着它在 GPL 之外加的那一段）
    ver = vm.sh("mask-tunnel version | head -1").split()[2]
    upstream = re.sub(r"-mask.*$", "", ver)
    head = f"\n  - mask-tunnel {ver} \u2014 a modified version of sing-box v{upstream}:\n      GPL-3.0-or-later ("
    assert head in body and f"The tunnel program mask-tunnel {ver} is a modified version of sing-box" in " ".join(
        body.split())
    line = " ".join(body[body.index(head):].split("[")[0].split())
    assert "Copyright (C) 2022 by nekohasekai" in line and "modified by this project" in line, line
    for p in ("sing-box-name", "sing-box-resolve-off-read-loop", "sing-tun-preconfigured",
              "sing-tun-default-route-table", "sing-tun-flow-nat-ports", "tailscale-derp-detour"):
        assert f"sim/{p}.patch" in line, p
    assert "In addition, no derivative work may use the name or imply association" in body
    assert "\n  - github.com/sagernet/sing-box " not in body
    for mod in ("github.com/sagernet/sing-tun", "github.com/sagernet/tailscale"):
        i = body.index(f"\n  - {mod} ")
        assert "modified by this project" in body[i:i + 400], mod
    for want in ("\n  - ring ", "\n  - rustls ", "\n  - musl ", "\n  - jsqr 1.4.0:\n", "\n  - svelte ",
                 "https://github.com/lynhold/lynhold/releases"):
        assert want in body, want
    # 抽样的 OpenWrt 软件包：版本和镜像里装的一样
    for pkg in SAMPLE:
        v = vm.sh(f"sed -n '/^P:{pkg}$/{{n;s/^V://p}}' /lib/apk/db/installed").strip()
        assert v and f"\n  - {pkg} {v}:\n" in body, (pkg, v)


def test_setup_wifi_public_matches_the_image(vm):
    """D93：普通的镜像没有标记，视图里是 false；SETUP_WIFI_PUBLIC=1 的镜像有，是 true"""
    assert (vm.rc("[ -e /usr/share/mask/setup-wifi-public ]") == 0) is PUBLIC
    assert vm.ctl("view")["view"]["wifi"]["setup_wifi_public"] is PUBLIC


def test_image_ships_mask_tunnel_not_sing_box(vm):
    """D95：镜像里的隧道程序是 /usr/bin/mask-tunnel，没有 /usr/bin/sing-box，也没有名字带 sing-box 的文件；
    它的 `version`、`--help` 叫 mask-tunnel、没有 sing-box；privd 运行着的引擎的进程名是 mask-tunnel"""
    assert vm.rc("[ -x /rom/usr/bin/mask-tunnel ]") == 0, "在镜像的只读部分里"
    assert vm.rc("[ -e /usr/bin/sing-box ] || [ -e /rom/usr/bin/sing-box ]") != 0
    found = vm.sh("find / /rom -xdev \\( -iname '*sing-box*' -o -iname '*singbox*' \\) -print 2>/dev/null; echo end")
    assert found.split() == ["end"], found
    out = vm.sh("mask-tunnel version")
    assert out.startswith("mask-tunnel version ") and not re.search(r"sing-?box", out, re.I), out
    help_ = vm.sh("mask-tunnel --help")
    assert "mask-tunnel [command]" in help_ and not re.search(r"sing-?box", help_, re.I), help_
    assert vm.sh("grep -o -- '--engine [^ ]*' /etc/init.d/privd").strip() == "--engine /usr/bin/mask-tunnel"
    pid = vm.status()["engine_pid"]
    if pid:
        assert vm.sh(f"cat /proc/{pid}/comm").strip() == "mask-tunnel"
    assert vm.rc("pidof sing-box") != 0
