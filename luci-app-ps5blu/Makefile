include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-ps5blu
PKG_VERSION:=1.4.7
PKG_RELEASE:=1
PKG_URL:=https://github.com/ssfly33/openwrt-ps5blu
PKG_LICENSE:=GPL-3.0-only
PKG_MAINTAINER:=ssfly33 <ssfly33@users.noreply.github.com>

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/package.mk

# pldmgr.elf is a prebuilt PS5 payload. OpenWrt's packaging step runs RSTRIP
# over the staged files by default, which silently strips this ELF. Keep the
# bundled binary byte-for-byte identical to the official v0.6.7 release.
STRIP:=:
RSTRIP:=:

define Package/luci-app-ps5blu
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=PS5 Blu-Point jailbreak controller
  DEPENDS:=+luci-base +python3-light +python3-logging +cgi-io +curl
  # No compiled router-side binaries: ship as ipk arch=all / apk arch=noarch.
  PKGARCH:=all
endef

define Package/luci-app-ps5blu/description
 LuCI page and service files for controlling the PS5 Blu-Point DHCPv6
 exploit from an OpenWrt router. Supports targeting the PS5 by IPv4
 address or Ethernet MAC address, a login-friendly delay and manual
 trigger for automatic ELF delivery to elfldr after a successful
 jailbreak (including the bundled Payload Manager), an optional standby
 mode that monitors pldmgr/elfldr ports, and automatic disarm after a
 one-shot injection. The LuCI page also checks GitHub for Payload Manager
 updates and links to the project source.
endef

define Package/luci-app-ps5blu/conffiles
/etc/config/ps5blu
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./files/. $(PKG_BUILD_DIR)/
	$(CP) ./LICENSE $(PKG_BUILD_DIR)/LICENSE
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/luci-app-ps5blu/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/etc/config/ps5blu $(1)/etc/config/ps5blu

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/etc/init.d/ps5blu $(1)/etc/init.d/ps5blu

	$(INSTALL_DIR) $(1)/etc/ps5-blu-point/payloads
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/etc/ps5-blu-point/payloads/pldmgr.elf $(1)/etc/ps5-blu-point/payloads/pldmgr.elf

	$(INSTALL_DIR) $(1)/usr/libexec/ps5blu
	$(INSTALL_DIR) $(1)/usr/libexec/ps5blu/chains
	$(INSTALL_DIR) $(1)/usr/libexec/ps5blu/external
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/libexec/ps5blu/*.py $(1)/usr/libexec/ps5blu/
	echo '$(PKG_VERSION)' > $(1)/usr/libexec/ps5blu/version
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/libexec/ps5blu/firmwares.json $(1)/usr/libexec/ps5blu/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/libexec/ps5blu/upstream.json $(1)/usr/libexec/ps5blu/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/libexec/ps5blu/chains/*.py $(1)/usr/libexec/ps5blu/chains/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/libexec/ps5blu/external/* $(1)/usr/libexec/ps5blu/external/

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/rpcd/ucode/luci.ps5blu $(1)/usr/share/rpcd/ucode/luci.ps5blu

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/rpcd/acl.d/luci-app-ps5blu.json $(1)/usr/share/rpcd/acl.d/luci-app-ps5blu.json

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/luci/menu.d/luci-app-ps5blu.json $(1)/usr/share/luci/menu.d/luci-app-ps5blu.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/ps5blu
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/luci-static/resources/view/ps5blu/main.js $(1)/www/luci-static/resources/view/ps5blu/main.js

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/lib/upgrade/keep.d/luci-app-ps5blu $(1)/lib/upgrade/keep.d/luci-app-ps5blu

	$(INSTALL_DIR) $(1)/usr/share/licenses/luci-app-ps5blu
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/licenses/luci-app-ps5blu/NOTICE $(1)/usr/share/licenses/luci-app-ps5blu/NOTICE
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(1)/usr/share/licenses/luci-app-ps5blu/LICENSE
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/licenses/luci-app-ps5blu/pldmgr-LICENSE $(1)/usr/share/licenses/luci-app-ps5blu/pldmgr-LICENSE
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/licenses/luci-app-ps5blu/pldmgr-v0.6.7-source.tar.gz $(1)/usr/share/licenses/luci-app-ps5blu/pldmgr-v0.6.7-source.tar.gz
endef

define Package/luci-app-ps5blu/postinst
#!/bin/sh
if [ -n "$${IPKG_INSTROOT}" ]; then
	exit 0
fi
	mkdir -p /etc/ps5-blu-point/payloads
	[ -x /etc/init.d/ps5blu ] && /etc/init.d/ps5blu enable
	# Restart (not start) so an upgrade reloads the updated daemon immediately.
	[ -x /etc/init.d/ps5blu ] && /etc/init.d/ps5blu restart
	/etc/init.d/rpcd restart
rm -f /tmp/luci-indexcache*
rm -rf /tmp/luci-modulecache/*
exit 0
endef

define Package/luci-app-ps5blu/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	[ -x /etc/init.d/ps5blu ] && /etc/init.d/ps5blu stop
	[ -x /etc/init.d/ps5blu ] && /etc/init.d/ps5blu disable
fi
exit 0
endef

define Package/luci-app-ps5blu/postrm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	/etc/init.d/rpcd restart
	rm -f /tmp/luci-indexcache*
	rm -rf /tmp/luci-modulecache/*
fi
exit 0
endef

$(eval $(call BuildPackage,luci-app-ps5blu))
