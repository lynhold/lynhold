# amneziawg-tools：AmneziaWG 的配置程序 awg（DESIGN.md §9"AmneziaWG 和内核 WireGuard 的做法"、D137）。
#
# 只装 awg 本身（privd 用 awg setconf 把配置交给内核），不装 awg-quick、netifd 的协议脚本：接口由 privd 建和删。
# 源码固定到上游的一个提交，SDK 按 PKG_MIRROR_HASH 校验。
include $(TOPDIR)/rules.mk

PKG_NAME:=amneziawg-tools
PKG_VERSION:=3.1.20260812
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=COPYING

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/amnezia-vpn/amneziawg-tools.git
# 标签 v3.1.20260812
PKG_SOURCE_VERSION:=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
PKG_MIRROR_HASH:=0c27841a3b4860c7fd085cd627c5b0f9c25653afdaef1e73fd3e350fb3445dab

include $(INCLUDE_DIR)/package.mk

MAKE_PATH:=src
MAKE_VARS += PLATFORM=linux

define Package/amneziawg-tools
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AmneziaWG configuration utility (awg)
  URL:=https://github.com/amnezia-vpn/amneziawg-tools
endef

define Package/amneziawg-tools/description
 The awg utility for configuring AmneziaWG interfaces.
endef

define Build/Compile
	+$(MAKE_VARS) $(MAKE) -C $(PKG_BUILD_DIR)/src $(MAKE_FLAGS) wg
endef

define Package/amneziawg-tools/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/src/wg $(1)/usr/bin/awg
endef

$(eval $(call BuildPackage,amneziawg-tools))
