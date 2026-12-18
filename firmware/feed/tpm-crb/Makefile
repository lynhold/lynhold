# kmod-tpm-crb：TPM 2.0 的 CRB 接口驱动（tpm_crb.ko），DESIGN.md §14、D82。
#
# Intel PTT（N100/N150 一类的固件 TPM，D71 的平台）只走 CRB 接口；OpenWrt 25.12 的 x86 内核里
# CONFIG_TCG_CRB 没打开，也没有这个软件包。这里用官方 SDK 对着发行版那个内核单独编出这一个模块：
# - 源码：和发行版内核同一个 linux-$(LINUX_VERSION).tar.xz（哈希用 SDK 里记的 LINUX_KERNEL_HASH 校验），
#   只取 drivers/char/tpm/ 下的 tpm_crb.c 和 tpm.h；OpenWrt 的内核补丁不碰这个目录（firmware/build-kmods.sh 检查）
# - 编译：对着 SDK 里配置好的内核树（同一份 .config 和 Module.symvers）当外部模块编，vermagic 和发行版的
#   内核一样；用到的 tpm 核心函数都在 kmod-tpm 的 tpm.ko 里导出（EXPORT_SYMBOL_GPL）
# - 软件包的内核依赖（kernel=版本~哈希）由 SDK 按同一份配置算出来，和 Image Builder 里的内核包一致
#   （firmware/build-kmods.sh 再核对一遍 vermagic 和这个依赖）
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=tpm-crb
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_SOURCE:=$(LINUX_SOURCE)
PKG_SOURCE_URL:=$(LINUX_SITE)
PKG_HASH:=$(LINUX_KERNEL_HASH)

include $(INCLUDE_DIR)/package.mk

define KernelPackage/tpm-crb
  SUBMENU:=Other modules
  TITLE:=TPM 2.0 CRB Interface (firmware TPMs such as Intel PTT)
  DEPENDS:=@TARGET_x86 +kmod-tpm
  FILES:=$(PKG_BUILD_DIR)/tpm_crb.ko
  # 和 kmod-tpm-tis 一样在开机早期载入（/etc/modules-boot.d），在 guard（START=15）、privd 之前
  AUTOLOAD:=$(call AutoLoad,20,tpm_crb,1)
endef

define KernelPackage/tpm-crb/description
 TPM 2.0 Command Response Buffer interface, as used by firmware TPMs
 (Intel PTT, AMD fTPM) and QEMU's tpm-crb device. Built out of tree
 from the release kernel's own source.
endef

# 整个内核源码不用解开：只取这一个驱动和它的私有头文件
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(TAR) -C $(PKG_BUILD_DIR) --strip-components=4 -xJf $(DL_DIR)/$(PKG_SOURCE) \
		linux-$(LINUX_VERSION)/drivers/char/tpm/tpm_crb.c \
		linux-$(LINUX_VERSION)/drivers/char/tpm/tpm.h
	echo 'obj-m += tpm_crb.o' > $(PKG_BUILD_DIR)/Kbuild
endef

define Build/Compile
	+$(KERNEL_MAKE) $(PKG_JOBS) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,tpm-crb))
