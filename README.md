# luci-app-ps5blu

在 OpenWrt 24.10 / 25.12 上运行 [`ps5-blu-point`](https://github.com/Gl0ttis/ps5-blu-point) 的 LuCI 插件。项目主页：[`ssfly33/openwrt-ps5blu`](https://github.com/ssfly33/openwrt-ps5blu)，安装包见 [Releases](https://github.com/ssfly33/openwrt-ps5blu/releases)。插件只针对指定的 PS5（按 MAC 精确匹配）进行 DHCPv6 注入；越狱成功后先等待可配置的时间（给 PS5 登录/进入主界面留出时间），再通过 elfldr 自动发送 ELF，等待期间也可在页面手动触发。内置 Payload Manager，支持按 pldmgr / elfldr 端口状态自动待机或注入，并会检查 Payload Manager 是否有新版本。

> 仅用于你拥有的设备与受信任的局域网。上游漏洞利用本身有导致 PS5 崩溃或重启的风险。

## 1.3.1 更新

- 同步上游 `ps5-blu-point` 的 GOT leak 修复（`87255d2`）：扩展漏洞包长度以覆盖 `BUF+0x710` 的 FreeChunk 向后合并读取，修复在“正在探测 KASLR”阶段反复 GOT leak 失败的问题。
- 修正 PS5 2.00–2.50 的 `timer_mgr`、`session_head`、`build_request` 偏移。

## 1.3.0 更新

- 新增 Payload Manager 更新检测：页面通过路由器上的 `curl` 查询 GitHub 最新 Release（结果缓存 6 小时），显示内置版本、最新版本，并提供“检查更新”和发布页链接。
- “负载启动前等待”的默认值由 45 秒改为 **20 秒**；页面提示：如果 PS5 已开启“自动登录”，建议改为 **5 秒**。
- 页面底部和 README 增加项目、上游 exploit、elfldr、Payload Manager 的源码链接。
- 新增 OpenWrt 24.10（`ipk`）与 25.12（`apk`）构建工作流，安装包发布在 GitHub Releases。
- 新增依赖 `curl`（仅用于更新检测）。APK 使用项目签名密钥逐包签名；OpenWrt 25.12 自带安装器需要先导入对应公钥，详见“安装发布包”。
- 发布包采用自适应架构：路由器端没有编译二进制，`ipk` 标记为 `all`、`apk` 标记为 `noarch`，一个包适用于所有 ARM / MIPS / x86 / x86_64 路由器（依赖由包管理器按实际架构解析）。`ipk` 面向 OpenWrt 24.10.8，`apk` 面向 OpenWrt 25.12.2。

## 1.2.0 更新

- 新增“负载启动前等待”（`payload_start_delay`，1.2.0 时默认 45 秒，1.3.0 起默认 20 秒，范围 0–600）：漏洞成功后，daemon 在发送第一个 ELF 前等待；适合 PS5 启动后还需要按 PS 键选择用户、进入主界面的情况，避免 pldmgr 过早在用户选择界面启动，导致其 Autoload 列表中的负载失败。
- 新增状态区“立即发送负载”按钮：仅在等待发送负载阶段显示；在 PS5 上登录进入主界面后点击可跳过剩余等待。
- 页面会显示“等待发送负载”阶段和倒计时日志；一次性模式/待机模式都支持该等待。
- 说明：插件无法从网络可靠判断“PS5 是否已登录/进入主界面”，所以这里用的是可配置等待 + 手动触发。若希望完全自动，建议开启 PS5 自动登录，或把等待时间调得足够长。
- 1.1.0 的待机监控与内置 `pldmgr.elf` 不变；从 1.1.0 升级时若 `payload_start_delay` 不存在会按当前默认值处理（1.3.0 起为 20 秒），可在页面保存时写入配置。

## 1.1.0 更新

- 新增“待机监控”模式（默认开启）：持续探测 PS5 的 pldmgr（TCP 8084）和 elfldr（TCP 9021）端口。
  - 任一端口在线：保持待机，不发送 RA、不执行注入。
  - 两个端口都关闭且目标在线：进入注入；注入成功后发送勾选的 ELF，然后回到待机监控。
  - 注入结束回到待机后，若 pldmgr / elfldr 端口在线则保持待机，不重复注入；端口之后再次关闭（例如 PS5 重启）并过完冷却时间后会重新等待注入。
  - 该模式下 UCI `enabled` 保持为 1，PS5 重启后可再次自动注入；关闭该选项则仍是一次性注入，完成后自动关闭。
- 内置 `pldmgr.elf` v0.6.6（仅需勾选，无需另外上传），默认已勾选。
- 保留原来的低影响 RA、目标 MAC 过滤和网络影响控制等行为；关闭待机监控后仍是一次性注入，完成/失败后自动关闭。

> 从 1.0.0 / 更早版本手动升级时，路由器上已有的 `/etc/config/ps5blu` 可能还没有 `standby`、`payloads` 和 `payload_start_delay`。打开页面勾选 `pldmgr.elf` 与“待机监控”，填写“负载启动前等待”并保存，或在 SSH 中执行：
>
> ```sh
> uci set ps5blu.main.standby='1'
> uci add_list ps5blu.main.payloads='pldmgr.elf'
> uci set ps5blu.main.payload_start_delay='20'
> uci commit ps5blu
> ```
>
> 如果 `payloads` 已经包含 `pldmgr.elf`，不要重复添加。

## 功能

- LuCI 页面：`服务 → PS5 破解`，中文界面。
- 总开关与两种模式：
  - **待机监控**（`standby=1`，默认）：保持服务运行，只检测；端口状态决定待机或注入。详见下文“行为说明”。
  - **一次性注入**（`standby=0`）：等待目标上线并注入；越狱结束（成功、超时或失败）后立即把 UCI `enabled` 置 0。
- 目标定位：
  - 支持填写 IPv4、MAC，或两者都填。
  - 同时填写时，路由器会用 ARP 表严格校验两者属于同一台设备，不匹配则拒绝启动。
  - 注入在二层按目标 MAC 过滤，其他设备的 DHCPv6 请求不会进入漏洞代码。
  - 目标尚未出现在 ARP 表时会等待；只有 IP 时会周期性 ping 目标以促使 ARP 建立。
- 自动发送 ELF：
  - 破解成功后，先等待“负载启动前等待”设定时间，再连接到 PS5 的 elfldr（TCP 9021），按界面列表从上到下发送勾选的 ELF。
  - 本包内置 `pldmgr.elf`（v0.6.6），默认已勾选；通常不需要上传任何 ELF。
  - Payload Manager 启动后会按其自身的 Autoload 设置自动执行已配置的负载，详见“Payload Manager 与自启动”。
  - 如果 elfldr 未就绪，负载阶段会失败并记录在状态和日志中。一次性模式下注入本身已经成功后不会重试漏洞；待机模式会在端口关闭并过完冷却时间后再次尝试注入。
- 负载启动前等待：`payload_start_delay`（默认 20 秒）让 daemon 在漏洞成功后先等待，再发送 ELF；状态区会显示倒计时，等待期间可以在已登录 PS5 后点击“立即发送负载”跳过剩余等待。PS5 开启自动登录时建议设为 5 秒，页面会给出提示。
- 网络影响控制：
  - 目标解析完成前不发送 RA。
  - RA 先使用低影响模式（M=1、O=1、路由生存期 0、不发布前缀）；20 秒内没有收到 Solicit 才自动切换到上游的完整 RA 配置。
  - 注入结束后发送 RA 撤销（路由生存期 0、前缀生存期 0）。
  - 可选：注入期间暂停 `odhcpd`，结束后自动恢复。默认开启，避免 odhcpd 与插件的 DHCPv6/RA 竞争。局域网仍在使用 IPv6 时，这段时间会有短暂影响。
  - 待机监控只做 ARP 检查、ping（仅在端口均关闭后）和 TCP 端口探测，不发送 RA/DHCPv6。
- 页面显示运行日志、阶段、目标、每个 ELF 的发送结果、端口待机原因，以及“未能自动关闭”警告。
- Payload Manager 更新检测：显示内置版本和 GitHub 最新 Release（结果缓存 6 小时），可手动“检查更新”；只做提示，不会自动替换打包的 `pldmgr.elf`。
- 页面底部显示插件版本与项目、上游 exploit、elfldr、Payload Manager 的源码链接。
- 负载目录：`/etc/ps5-blu-point/payloads/`，升级时由 keep.d 保留。
- 可选详细日志：开启后传给 `exploit.py -v`。

## 固件支持

页面只列出上游支持完整越狱的版本（2.00–13.60，共 56 个）：

- 14.00 只有用户态漏洞部分，不在列表中。
- 14.42 已修复，不在列表中。

选择与 PS5 系统版本一致的固件后再启动；选错会导致偏移不匹配。

## 依赖与要求

- OpenWrt 25.12（其他带 procd、rpcd/ucode、LuCI 的版本应可构建）。
- 路由器 LAN 接口必须有 IPv6 链路本地地址（`fe80::/64`）。上游 IPv6 断开没有关系；这里需要的是局域网链路上的 link-local 和 NDP，而不是公网 IPv6。
- 插件依赖：`luci-base`、`python3-light`、`python3-logging`、`cgi-io`、`curl`。
- 其它 DHCPv6/RA 服务（常见为 `odhcpd`）如果仍在服务目标接口，可能抢在插件前响应。保持“注入期间暂停 odhcpd”开启通常可以避免。
- 防火墙必须允许 LAN 内 IPv6 邻居发现/ICMPv6；不要额外屏蔽链路本地 ICMPv6。
- PS5 需要执行一次网络连接测试（或重新联网）来触发 DHCPv6 Solicit。待机监控重启后可自动再次进入注入，但这只解决插件侧重试；PS5 侧是否自动发出 DHCPv6 请求取决于 PS5 自身行为。
- 目标 PS5 必须响应 ICMP ping（上游 `exploit.py` 的存活检测也依赖 ping）。

## 构建

仓库根目录本身不是 OpenWrt 包目录；`luci-app-ps5blu/` 子目录才是包目录。把它放到 OpenWrt 源码或 SDK 的 `package/` 下（需要已安装 LuCI feed，以便解析 `luci-base` 依赖）：

```sh
cp -r luci-app-ps5blu package/
./scripts/feeds update luci && ./scripts/feeds install -a -p luci   # 如尚未安装
make menuconfig
# 选择 LuCI -> 3. Applications -> luci-app-ps5blu
make package/luci-app-ps5blu/compile V=s
```

生成的包在 `bin/packages/<arch>/base/`（或 `luci/`）下；OpenWrt 25.12 使用 apk 格式（旧版本为 ipk）。GitHub Actions 使用同一份 Makefile 构建 24.10.8 的 `ipk` 和 25.12.2 的 `apk`；输出为 `all`/`noarch` 通用包，不依赖路由器架构。也可以直接把 `luci-app-ps5blu/files/` 中的文件复制到路由器上做手工测试：

```sh
# 在路由器上（示意，文件来自宿主机）
cp -r luci-app-ps5blu/files/etc/* /etc/
cp -r luci-app-ps5blu/files/usr/* /usr/
cp -r luci-app-ps5blu/files/www/* /www/
cp -r luci-app-ps5blu/files/lib/* /lib/
chmod 0755 /etc/init.d/ps5blu
/etc/init.d/ps5blu enable
chmod 0644 /usr/share/rpcd/ucode/luci.ps5blu /usr/share/rpcd/acl.d/luci-app-ps5blu.json /usr/share/luci/menu.d/luci-app-ps5blu.json /www/luci-static/resources/view/ps5blu/main.js
mkdir -p /etc/ps5-blu-point/payloads
/etc/init.d/rpcd restart
rm -f /tmp/luci-indexcache*
```

如果从旧的手工部署升级，建议备份 `/etc/config/ps5blu` 后覆盖 `luci-app-ps5blu/files/` 中的文件，再重启 rpcd。rpcd 插件文件**不能**是 0666 权限，否则 rpcd 会跳过加载（保持 0644）。

## 安装发布包

GitHub Releases 提供 OpenWrt 24.10.8（`ipk` / opkg）和 25.12.2（`apk` / apk）两组通用包，无需按路由器架构选择：

- `luci-app-ps5blu_1.3.1-r1_all.ipk`：OpenWrt 24.10.8（opkg）。在 LuCI → 系统 → 软件包 → 上传软件包中直接上传，或执行 `opkg install /tmp/ps5blu.ipk`。
- `luci-app-ps5blu-1.3.1-r1.apk`：OpenWrt 25.12.2（apk）。该版本自带的“上传软件包”不会给 `apk add` 传 `--allow-untrusted`，所以需要先让路由器信任本项目的 APK 公钥（只需一次）：

  ```sh
  mkdir -p /etc/apk/keys
  curl -fsSL -o /etc/apk/keys/ps5blu-apk.pem \
    https://raw.githubusercontent.com/ssfly33/openwrt-ps5blu/main/keys/ps5blu-apk.pem
  ```

  如果路由器暂时没有 `curl`，可用 `uclient-fetch -O /etc/apk/keys/ps5blu-apk.pem <上面的 URL>`。导入后即可在 LuCI 中上传对应的 `.apk` 安装；也可以在路由器上执行：

  ```sh
  apk add /tmp/luci-app-ps5blu-1.3.1-r1.apk
  ```

  公钥文件也随 Release 一起提供；未导入公钥时，自带安装器会报 `UNTRUSTED signature`。

包内只有 Python 脚本、ucode/JavaScript 页面、配置和给 PS5 的 ELF，路由器端没有编译二进制，因此一个包覆盖所有路由器架构（`ipk` 的 `Architecture: all` / `apk` 的 `noarch`）。依赖项由实际路由器架构的软件源解析。APK 由本项目的私钥逐包签名，与 OpenWrt 官方签名无关。发布页还提供 `SHA256SUMS`、`README.md`、`LICENSE` 和 `NOTICE.md`。

25.12.2 的通用 APK 已在 aarch64_generic 路由器上实测安装通过；24.10.8 的 IPK 由 SDK 构建并检查过包元数据，尚未在 24.10 设备上实机安装。

## 使用步骤

1. 打开 LuCI → 服务 → PS5 破解。
2. 确认负载列表里的 `pldmgr.elf` 已勾选（默认已勾选）；如需直接发送其他 ELF，再上传并勾选。
   - 新上传的文件会追加到列表末尾。
   - 列表顺序就是发送顺序。
3. 填写目标 PS5 的 IP 和/或 MAC，选择网络接口和固件版本。
   - 建议 IP + MAC 都填，这样在路由器的 ARP 表里可以互相校验。
   - 目标必须位于该接口的同一二层局域网内。
4. 保持“待机监控”勾选（默认），或取消它以使用一次性注入模式。
5. 点击总开关。服务开始等待目标上线。
6. 在 PS5 上执行一次“测试互联网连接”，触发 DHCPv6 请求。
7. 注入成功后，插件会先进入“等待发送负载”阶段（默认 20 秒）。请在 PS5 上按 PS 键选择用户并进入主界面；如果已经进入主界面，可以点击页面上的“立即发送负载”跳过剩余等待。若 PS5 已开启自动登录，建议在设置中把等待改为 5 秒。
8. 查看状态和日志。等待结束或点击按钮后，插件会连接 9021 发送负载；一次性模式下随后自动停止，待机模式下回到端口监控。
9. 如果 Payload Manager 已经配置了 Autoload，发送 `pldmgr.elf` 后它会自动执行那些 ELF。

## 行为说明

- **待机监控**：每 5 秒探测目标；先探测 8084（pldmgr），只有它关闭时才探测 9021（elfldr）。任一端口在线时状态为“待机监控”，不发送 RA，不执行注入。两个端口都关闭后，再 ping 目标；目标在线才进入注入，目标离线则继续等待。每次注入失败或成功后，至少等待 15 秒才会再次尝试注入，避免频繁触发。
- **一次性模式**：`standby=0` 时，`exploit.py` 进程结束（成功、超时、失败）后，daemon 立即把 `/etc/config/ps5blu` 的 `enabled` 置 0；随后仍会完成 RA 撤销、恢复 odhcpd 和负载发送。该模式适合“只破解一次”。
- **手动停止**：通过界面关闭时，后端先置 `enabled=0` 再停止服务；如果漏洞进程已经成功并进入负载阶段，当前正在发送的负载会完成文件写入，后续负载不再尝试；如果是在“等待发送负载”阶段停止，则不会开始发送负载。待机监控期间停止不会修改 UCI（界面停止路径本身会先置 0）。
- **等待阶段**：在目标 ARP 解析成功之前不发送任何 RA；等待时间不包含在“单次注入超时”内。待机模式会先判断 pldmgr / elfldr 端口，再决定是否注入。
- **负载启动前等待**：漏洞成功且配置了至少一个负载后，daemon 先进入 `payload_wait` 阶段，按 `payload_start_delay` 倒计时，再开始发送第一个 ELF。等待期间不发送 RA；一次性模式下 `enabled` 已在漏洞结束时置 0，待机模式下保持 1。等待期间点击“立即发送负载”会跳过剩余时间；`payload_start_delay=0` 时不等待。插件无法从网络判断 PS5 是否已登录/进入主界面，需要把等待时间设得足够长，或在登录后手动点击按钮。PS5 开启自动登录时可把等待设为 5 秒。
- **超时**：超时从 `exploit.py` 启动时开始计时，默认 900 秒，覆盖等待 Solicit、已触发后的重试和连接 9020/9021 的时间；负载启动前等待在注入结束后进行，不计入该超时。待机模式下超时后不会关闭开关，而是在 15 秒后重试。
- **失败处理**：一次性模式下配置错误、目标冲突、注入失败、超时、elfldr 失败都会自动关闭；待机模式下注入/负载失败不会关闭开关，会等待下一次重试。界面停止路径始终先把 `enabled` 置 0。如果一次性模式自动关闭 UCI 失败，状态中会出现“未能自动关闭”警告，此时请手动关闭开关。
- **RA 模式**：页面不提供选项，使用 `auto`：低影响 RA 20 秒 → 完整 RA；这已经能兼容上游流程。如果网络中有其他 IPv6 设备，注入窗口内仍可能看到路由通告；待机监控时不发送。
- **odhcpd**：仅在注入阶段暂停（默认开启）；等待目标或待机期间不会暂停，以免长时间影响 IPv6 服务。
- **端口探测说明**：对 9021 的探测是“连接后立即关闭”，不会发送 ELF 数据；elfldr 会接受连接并读取到提前结束的数据，因此其日志里可能出现一条 recv 错误。这不会触发任何负载；8084 打开时不会探测 9021。
- **PS5 重启**：待机监控模式下 UCI `enabled` 保持为 1，服务也会在路由器重启后由 init 脚本重新启动；PS5 重启使端口消失后，插件会等待其上线并再次尝试注入。一次性模式下每次都需要手动打开开关。
- **日志**：`/tmp/ps5blu/run.log`；每次启动重写；页面显示最后 32KB。状态文件为 `/tmp/ps5blu/state.json`。

## Payload Manager 与自启动

本包内置未修改的 Payload Manager v0.6.6（`itsPLK/ps5-payload-manager`，GPL-3.0），注入后插件把 `pldmgr.elf` 发送给 elfldr。pldmgr 启动后：

- 只要在其设置里开启了 Autoload 且自启动列表不为空，它会在每次启动时**自动**执行自启动列表，不需要在 PS5 浏览器里再点一次。
- 它默认会打开 PS5 浏览器显示管理页面（`auto_browser_open=1`）。如果希望尽量安静，请在 pldmgr 设置中关闭“自动打开浏览器”（`AUTO_BROWSER_OPEN=0`）。此时它会直接使用无浏览器的回退模式，仍会自动执行 Autoload。
- 完全“无任何提示”无法由本插件保证：关闭浏览器后，pldmgr 仍可能显示 PS5 系统通知（例如启动通知；当 `autoload_delay > 0` 时还可能有自启动倒计时通知）。把自启动延迟设为 0 可跳过倒计时，但启动通知仍可能由 pldmgr 自己发出。
- 这些设置保存在 PS5 侧 pldmgr 的配置中；本插件只负责发送 ELF，不能远程修改 pldmgr 的 Autoload / 浏览器设置。
- 1.2.0 的“负载启动前等待”/“立即发送负载”用于避免 pldmgr 启动过早：如果在 PS5 仍停留在用户选择界面时就发送 `pldmgr.elf`，它的 Autoload 会立即开始，排在前面的负载（例如 kstuff）可能因系统尚未进入主界面而失败。请先登录进入主界面后再发送。若登录后仍出现某个 ELF 未启动，请查看 pldmgr 的 Autoload 状态/日志确认原因；pldmgr 源码本身只跳过它自己，不会主动跳过 kstuff。

## 验证情况

在测试路由器（ImmortalWrt 25.12.2 r38135，aarch64，Linux 6.12.103，`python3-light` 3.13.18，LuCI 26.249 + nginx/uwsgi）上验证：

- LuCI 页面可打开，菜单、ACL、保存、总开关、ELF 上传/删除、日志刷新正常；页面无控制台错误或失败的请求。
- 目标 IP/MAC 解析、ARP 严格匹配、目标未在线时的等待、手动停止均正常。
- 1.1.0 用 `dummy0` 假目标验证待机监控：8084 在线时保持待机且不启动漏洞进程；关闭 8084 后进入注入；注入超时后保持待机并进入 15 秒重试冷却；9021 在线时也会待机；停止后 `enabled` 被后端置 0。RA 低影响/完整切换、RA 撤销、日志无报错。
- 用本地 TCP 监听器验证 elfldr 负载发送：150000 字节 ELF 完整发送且 SHA-256 一致；端口未就绪时按负载失败处理。
- 1.1.0 页面验证：新“待机监控”复选框、内置 `pldmgr.elf` 默认勾选、保存后配置保留，均正常。
- 1.2.0 本地验证：daemon 在发送负载前按 `payload_start_delay` 等待；`payload_start_delay=0`、自然倒计时结束、手动触发跳过等待、等待期间停止均按预期工作；重复测试收到 pldmgr.elf 且 SHA-256 一致。
- 1.2.0 路由器验证（dummy0 假目标）：一次性模式下等待 6 秒后发送；等待中通过 RPC 手动触发立即发送；待机模式下发送后回到待机；三种场景的 `enabled` 状态均符合预期（一次性自动关闭，待机保持开启）。
- 1.2.0 页面验证：新“负载启动前等待”字段可保存；“立即发送负载”按钮只在等待发送负载阶段显示，点击后成功发送并刷新状态；页面无控制台错误或失败请求。
- 1.3.0 的 OpenWrt 24.10.8 `ipk` 和 25.12.2 `apk` 由 GitHub Actions 的 OpenWrt SDK 构建为 `all`/`noarch` 通用包；工作流对 APK 使用项目私钥逐包签名，并在构建阶段用 `apk verify` 校验。
- 1.3.0 实机验证（aarch64_generic 路由器，安装通用 APK）：导入 `ps5blu-apk.pem` 后 `apk verify` 通过；卸载旧包后通过 LuCI 内置安装流程调用的 `/usr/libexec/package-manager-call install <apk>` 安装成功、服务自动运行，已有 `/etc/config/ps5blu` 配置与负载文件保持不被覆盖。

真实 PS5 上已确认 DHCPv6 越狱和 ELF 发送可用；1.1.0 的实机反馈显示，在 PS5 还停留在用户选择界面时发送 `pldmgr.elf` 会让它过早执行 Autoload，导致部分 ELF 未完整加载。1.2.0/1.3.0 已通过“负载启动前等待”（默认 20 秒）和“立即发送负载”来规避这一问题，建议在真实 PS5 上按“使用步骤”验证；2.00–13.60 各固件的偏移兼容性仍按上游说明自行测试并承担风险。

## 文件布局

```
openwrt-ps5blu/
├── .github/workflows/build.yml
├── LICENSE
├── NOTICE.md
├── README.md
├── keys/ps5blu-apk.pem
└── luci-app-ps5blu/
    ├── LICENSE
    ├── Makefile
    └── files/
        ├── etc/config/ps5blu
        ├── etc/init.d/ps5blu
        ├── etc/ps5-blu-point/payloads/pldmgr.elf
        ├── lib/upgrade/keep.d/luci-app-ps5blu
        ├── usr/libexec/ps5blu/          # 上游 exploit + daemon + firmwares.json
        ├── usr/share/luci/menu.d/luci-app-ps5blu.json
        ├── usr/share/rpcd/acl.d/luci-app-ps5blu.json
        ├── usr/share/rpcd/ucode/luci.ps5blu
        ├── usr/share/licenses/luci-app-ps5blu/{NOTICE,pldmgr-LICENSE,pldmgr-v0.6.6-source.tar.gz}
        └── www/luci-static/resources/view/ps5blu/main.js
```

## 上游与致谢

- 本项目（OpenWrt 插件、服务脚本与构建/发布文件）：[`ssfly33/openwrt-ps5blu`](https://github.com/ssfly33/openwrt-ps5blu)，GPL-3.0-only。
- 漏洞与 Python 利用代码：[Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point)（`exploit.py`、`poc.py`、`chains/`、`external/` 等取自上游，增加了 OpenWrt 适配：AF_PACKET 目标 MAC 过滤、RA 清理/低影响模式、BusyBox ping 兼容、/proc 读取 link-local、去掉 Linux RA 路径的 getaddrinfo 依赖）。
- ELF 加载协议：[ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr)（默认监听 9021）。
- Payload Manager：[itsPLK/ps5-payload-manager](https://github.com/itsPLK/ps5-payload-manager) v0.6.6，GPL-3.0。对应许可证与源码归档随包安装到 `/usr/share/licenses/luci-app-ps5blu/`。
- 本包的 `daemon.py`、`firmwares.json`、rpcd/ucode 后端、LuCI 页面，以及待机监控、负载启动前等待/手动触发、pldmgr 内置和 RA/端口适配为本包新增。

上游 ps5-blu-point 仓库未提供许可证文件；本包只是集成与适配，使用前请阅读上游仓库的说明并自行承担风险。
