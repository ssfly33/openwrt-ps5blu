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
