"""设置用 WiFi 是公开的（DESIGN.md D93、§15）：在 SETUP_WIFI_PUBLIC=1 构建的镜像上。

- 镜像的只读部分（squashfs）里有标记 /usr/share/mask/setup-wifi-public（0644，内容是 public）；设置用 WiFi
  （/etc/mask/setup-wifi）就是构建时明确给出的那一组；
- 视图里的 setup_wifi_public 是 true：root 的 privd ctl view、经 HTTPS 登录以后浏览器拿到的视图都一样；
- 紧急清除（回到设置用 WiFi）以后照样是 true。

只在这样构建的镜像上跑（输出目录和虚拟机的目录跟普通的镜像分开）：
    SETUP_WIFI_PUBLIC=1 SETUP_WIFI_SSID=Public-Setup_nomap SETUP_WIFI_PASSWORD=public-setup-pw \\
      OUT_DIR=firmware/out-public TEST_RELEASE_KEY=1 firmware/build.sh
    VM_IMAGE=$(ls firmware/out-public/openwrt-*-mask-x86-64-generic-squashfs-combined.img.gz) \\
      VM_DIR=firmware/out-public/vm SETUP_WIFI_PUBLIC=1 SETUP_WIFI_SSID=Public-Setup_nomap \\
      python3 -m pytest firmware/qemu/tests/test_vm_setup_wifi_public.py
"""

from __future__ import annotations

import importlib.util
import os

import pytest

from conftest import PASSWORD, REPO, simconf

_spec = importlib.util.spec_from_file_location("webclient", REPO / "sim" / "tests" / "webclient.py")
webclient = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(webclient)

pytestmark = pytest.mark.skipif(os.environ.get("SETUP_WIFI_PUBLIC") != "1",
                                reason="只在 SETUP_WIFI_PUBLIC=1 构建的镜像上跑")
MARKER = "/usr/share/mask/setup-wifi-public"


def test_marker_in_the_image(vm):
    assert vm.sh(f"ls -ln {MARKER}").split()[:4] == ["-rw-r--r--", "1", "0", "0"]
    assert vm.sh(f"cat {MARKER}").strip() == "public"
    assert vm.rc(f"[ -f /rom{MARKER} ]") == 0, "在镜像的只读部分里，紧急清除碰不到"
    if os.environ.get("SETUP_WIFI_SSID"):
        assert vm.sh("head -1 /etc/mask/setup-wifi").strip() == os.environ["SETUP_WIFI_SSID"]


def test_view_says_public_before_and_after_a_wipe(vm):
    w = vm.ctl("view")["view"]["wifi"]
    assert w["setup_wifi_public"] is True and w["setup"] is False and w["radio"] is False, w
    # 浏览器拿到的视图（privweb 原样转过来）
    vm.ctl("init", "passphrase", input=PASSWORD)
    pin = webclient.fingerprint(vm.sh("cat /etc/privweb/cert.pem"))
    r = webclient.call("/api/login", "POST", {"password": PASSWORD}, pin=pin, timeout=120)
    assert r["status"] == 200, r
    sid = r["cookies"][0].split(";")[0].split("=", 1)[1]
    w = webclient.call("/api/view", cookie=sid, pin=pin)["json"]["view"]["wifi"]
    assert w["setup_wifi_public"] is True, w
    # 紧急清除：回到首次启动，标记照样在
    vm.ctl("wipe", input=PASSWORD)
    assert vm.status()["unlock_method"] is None
    assert vm.ctl("view")["view"]["wifi"]["setup_wifi_public"] is True
    # privweb 换好新证书（2 秒内）再往下走：后面的测试按指纹连它
    assert simconf.wait_until(lambda: vm.rc("[ -s /etc/privweb/cert.pem ]") == 0, timeout=30, interval=1)
