# Third-party notices

This repository contains the LuCI package, service daemon and build scripts
for **luci-app-ps5blu**, licensed under GPL-3.0-only (see `LICENSE`), together
with code and payloads from the following upstream projects.

## PS5 Blu-Point exploit (Gl0ttis/ps5-blu-point)

- Source: https://github.com/Gl0ttis/ps5-blu-point
- License: no explicit license file was published with the upstream project
  at the time this package was assembled. The upstream README describes it as
  released for educational and research purposes. The exploit files in
  `luci-app-ps5blu/files/usr/libexec/ps5blu/` are included with local OpenWrt adaptations
  (AF_PACKET transport, target MAC filtering, RA profiles, and related
  changes); see `README.md`.

## ELF loader protocol (ps5-payload-dev/elfldr)

- Source: https://github.com/ps5-payload-dev/elfldr
- The bundled plugin only speaks the documented ELF loader protocol on TCP
  port 9021. See the upstream project for license terms.

## Payload Manager (itsPLK/ps5-payload-manager) v0.6.6

- Source: https://github.com/itsPLK/ps5-payload-manager
- Release: https://github.com/itsPLK/ps5-payload-manager/releases/tag/v0.6.6
- License: GPL-3.0. The unmodified `pldmgr.elf` is bundled at
  `luci-app-ps5blu/files/etc/ps5-blu-point/payloads/pldmgr.elf`. The license text and the
  corresponding source archive are installed under
  `/usr/share/licenses/luci-app-ps5blu/` (package copies live in
  `luci-app-ps5blu/files/usr/share/licenses/luci-app-ps5blu/`).

Payload Manager is Copyright (C) itsPLK and contributors. It is distributed
WITHOUT ANY WARRANTY; see the GPL-3.0 license text for details.
