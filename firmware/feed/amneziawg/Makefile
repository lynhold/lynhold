# kmod-amneziawg：AmneziaWG 的内核模块（amneziawg.ko），DESIGN.md §9"AmneziaWG 和内核 WireGuard 的做法"、D137。
#
# 发行版里没有这个软件包。这里用官方 SDK 对着发行版那个内核当外部模块编（和 kmod-tpm-crb 同一个办法，D82）：
# - 源码：上游 amneziawg-linux-kernel-module 固定到一个提交（PKG_SOURCE_VERSION），SDK 按 PKG_MIRROR_HASH 校验
#   它打出来的源码包；版本号跟着上游的标签走（D98 跟踪上游时比对标签和提交）
# - 编译：src/ 下的 Kbuild 对着 SDK 里配置好的内核树编，vermagic 和发行版的内核一样；
#   它用到的 udp_tunnel、chacha20poly1305、curve25519 都在发行版的内核模块里（和 kmod-wireguard 一样的依赖）
# - 不在开机时载入：privd 要建 AmneziaWG 接口时内核按接口类型自己载入（MODULE_ALIAS_RTNL_LINK）
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=amneziawg
PKG_VERSION:=3.1.20261113.02
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=COPYING

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git
# 标签 v3.1.20261113-02
PKG_SOURCE_VERSION:=63ed35de3d3f135b17e8eae0b84949e7700303be
PKG_MIRROR_HASH:=2bdc20dc17837e9961558b9c2189c6abefdefc82fe3410151572efb96b7f1558

include $(INCLUDE_DIR)/package.mk

define KernelPackage/amneziawg
  SUBMENU:=Network Support
  TITLE:=AmneziaWG (WireGuard with obfuscation) kernel module
  URL:=https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
  DEPENDS:=+kmod-udptunnel4 +kmod-udptunnel6 +kmod-crypto-lib-chacha20poly1305 +kmod-crypto-lib-curve25519
  FILES:=$(PKG_BUILD_DIR)/src/amneziawg.ko
endef

define KernelPackage/amneziawg/description
 AmneziaWG: WireGuard with junk packets, padded and relabelled
 handshake messages. Built out of tree against the release kernel.
endef

define Build/Compile
	+$(KERNEL_MAKE) $(PKG_JOBS) M="$(PKG_BUILD_DIR)/src" modules
endef

$(eval $(call KernelPackage,amneziawg))
