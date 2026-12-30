#!/bin/bash

set -euo pipefail

group() {
  echo "::group::$1"
}

endgroup() {
  echo "::endgroup::"
}

group "SDK setup"
# The sdk image already has the SDK unpacked (RUN_SETUP=1). Only download it
# when a bare image is used instead.
if [ ! -d scripts ] && [ -f setup.sh ]; then
  bash setup.sh
fi
endgroup

FEEDNAME="${FEEDNAME:-action}"
mkdir -p /artifacts

group "feeds.conf"
if [ ! -f feeds.conf ]; then
  sed \
    -e 's,https://git.openwrt.org/feed/,https://github.com/openwrt/,' \
    -e 's,https://git.openwrt.org/openwrt/,https://github.com/openwrt/,' \
    -e 's,https://git.openwrt.org/project/,https://github.com/openwrt/,' \
    feeds.conf.default > feeds.conf
fi
if ! grep -q "^src-link ${FEEDNAME} " feeds.conf; then
  echo "src-link ${FEEDNAME} /feed/" >> feeds.conf
fi
cat feeds.conf
endgroup

group "feeds update"
# We only need package metadata from the base, packages and LuCI feeds, plus
# our own source-link feed. The base feed is required for liblua/libucode
# (lucihttp's build dependencies); avoid cloning routing/telephony/video/etc.
./scripts/feeds update base packages luci "$FEEDNAME"
endgroup

# OpenWrt's python3 package builds both host and target CPython with
# --enable-optimizations (PGO), which runs the full stdlib test suite as part
# of the build and dominates this workflow's runtime. Python is only a
# runtime dependency here, so build it without PGO/LTO.
if [ -f feeds/packages/lang/python/python3/Makefile ]; then
  echo "Disabling CPython PGO/LTO for faster dependency builds"
  sed -i '/--enable-optimizations/d; /--with-lto/d' \
    feeds/packages/lang/python/python3/Makefile
fi

group "make defconfig"
make defconfig
endgroup

for PKG in ${PACKAGES:-luci-app-ps5blu}; do
  group "feeds install ${PKG}"
  ./scripts/feeds install -p "$FEEDNAME" -f "$PKG"
  endgroup

  group "download ${PKG}"
  make "package/${PKG}/download" V=s
  endgroup

  group "check ${PKG}"
  make "package/${PKG}/check" V=s 2>&1 | tee logtmp
  if grep -qE "HASH does not match|HASH uses deprecated hash,|HASH is missing," logtmp; then
    echo "Package HASH check failed"
    exit 1
  fi
  endgroup

  group "compile ${PKG}"
  make "package/${PKG}/compile" V=s -j "$(nproc)"
  endgroup
done

if [ -d bin/ ]; then
  mv bin/ /artifacts/
fi
if [ -d logs/ ]; then
  mv logs/ /artifacts/
fi
