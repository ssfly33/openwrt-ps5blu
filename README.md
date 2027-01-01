# luci-app-ps5blu

在 OpenWrt 24.10 / 25.12 上运行 [`ps5-blu-point`](https://github.com/Gl0ttis/ps5-blu-point) 的 LuCI 插件。项目主页：[`ssfly33/openwrt-ps5blu`](https://github.com/ssfly33/openwrt-ps5blu)，安装包见 [Releases](https://github.com/ssfly33/openwrt-ps5blu/releases)。插件只针对指定的 PS5（按 MAC 精确匹配）进行 DHCPv6 注入；越狱成功后先等待可配置的时间（给 PS5 登录/进入主界面留出时间），再通过 elfldr 自动发送 ELF，等待期间也可在页面手动触发。内置 Payload Manager，支持按 pldmgr / elfldr 端口状态自动待机或注入，并会检查本插件、Payload Manager 与上游 ps5-blu-point 是否有更新。

> 仅用于你拥有的设备与受信任的局域网。上游漏洞利用本身有导致 PS5 崩溃或重启的风险。

## 1.4.8 更新

修复 issue #2（开启待机监控后 PS5 待机一段时间再开机死机）：漏洞链、核心载荷与 pldmgr 均与 1.4.6 完全一致，仅调整待机监控的注入判断，并新增 DDP 待机状态探测。

- **DDP 待机门禁（可选开关，默认关闭）**：页面“启用注入”开关下方新增“DDP 待机检测”复选框（UCI `ddp_gate`，默认 0）。开启后，待机监控在端口 8084/9021 均关闭且 ping 目标在线时，再向 PS5 的设备发现协议（DDP，UDP 9302）发送只读 `SRCH` 探测：
  - 回复 `HTTP/1.1 620 Server Standby` → PS5 处于待机（仍在网络上）→ 暂停注入，5 秒后重试；
  - 回复 3 字节 `70 d8 13` → PS5 停在“上次未正常关机”提示界面，未就绪 → 暂停注入；
  - 回复 `HTTP/1.1 200 Ok` → 已开机 → 按原逻辑注入；
  - 无回复 → 可能已关机、待机且未保持网络，或 DDP 服务不可用 → 沿用原有端口/ping 判断。
  探测只发送 `SRCH`，不需要 Remote Play 凭证，不会唤醒或改变 PS5 状态。
- **待机唤醒稳定等待（仅开启 DDP 待机检测时）**：PS5 从待机唤醒后，网络和 DDP 会先于系统就绪（此时 pldmgr 可能还没重新监听），立刻注入会在 PS5 启动过程中反复重试 ASLR（实机一次耗时 66 秒）。现在识别到待机后，一旦 PS5 离开待机，会先等待 10 秒让系统就绪：期间每 2 秒复查 pldmgr（8084）/elfldr（9021）端口和 DDP 状态——端口在线（已越狱恢复）或 DDP 回到 `620`/未就绪时继续待机、不注入；10 秒后端口仍关闭才真正开始注入。这段等待同时计入“最短累计启动时间”（`payload_min_total`），不会在注入后再叠加一次完整等待。
- **PS5 设置要求（双开）**：开启 DDP 待机检测时，请在 PS5“设置 → 系统 → 节能 → 待机模式中可用的功能”中同时开启“保持网络连接”和“允许从网络开启 PS5”。两者不等价：保持网络可以单独开启用于待机下载/更新，而“允许从网络开启 PS5”（网络唤醒）必须同时开启“保持网络连接”才生效。插件无法远程读取这两个开关，只能通过 DDP 回复判断 PS5 当前是待机还是已开机；双开后待机识别最可靠。若 PS5 未开启“保持网络连接”，待机时会直接离线，无需开启本开关：保持关闭即遵循旧行为（只按端口/ping 判断），注入最快。
- 预检新增“DDP 待机检测 (UDP 9302)”检查项（关闭时显示“已关闭（遵循旧行为，不探测 DDP）”）；一键诊断包新增“DDP 状态”小节（关闭时标注“DDP 待机检测未启用”）；“DDP 待机检测”复选框位于“启用注入”开关下方并精简说明，“待机监控”说明只保留端口/ping 行为。
- **破解重试次数 15 → 5**：`exploit.py` 的 ASLR bypass / GOT leak 重试上限由 15 次降为 5 次（独立 PoC `poc.py` 同步）；正常首次即可注入成功，失败时更快结束、避免长时间反复重试。
- 相比 1.4.7：撤回了 1.4.7 的 Solicit 30 秒超时、`not_ready` / `payload_failed` 冷启动标记等改动（该版实机反馈容易失败），在 1.4.6 基础上只增加 DDP 门禁。

## 1.4.6 更新

基于 1.4.5 主版本做常规稳定性优化，漏洞链与核心载荷（`exploit.py`、`poc.py`、`rop.py`、`chains/`、`external/`、Wobkot elfldr）保持 1.4.5 原样不变：

- **冷启动门禁**：Relapse / 内核阶段失败后写入 `/tmp/ps5blu/needs_cold_boot.json`，状态转为 `needs_cold_boot`，停止自动注入；等 PS5 离线后重新上线，或点击页面“已重启 PS5（清除冷启动要求）”按钮（`cold_boot_ack`）后才允许下一次注入。Solicit / ASLR / GOT leak 等早期失败在待机模式下最多重试 2 次（间隔 5 秒），超过后同样进入冷启动要求。
- **预检（不注入）**：页面新增“预检（不注入）”按钮，调用 `ubus call luci.ps5blu preflight`，检查 raw socket/CAP_NET_RAW、UCI 配置、link-local、依赖（ubus/uci/ping/curl）、odhcpd 冲突、自启动负载、目标解析与 ping、8084/9021 端口、冷启动要求、状态目录可写等。
- **一键诊断包**：页面新增“一键诊断包”按钮，生成 `/www/ps5blu-diag-<时间>.txt`（MAC 已脱敏，保留最近 2 份），包含版本、配置、接口/邻居/防火墙/odhcpd、端口、状态、日志与上游快照等。
- **pldmgr 更新到 v0.6.7**：内置 `pldmgr.elf` 替换为官方 v0.6.7 原版未压缩文件（2,845,144 字节，SHA-256 `08a7d721f2f266f292cbb13d64d6b1e21f671b75e8d7c87b2cb098e9ccb844fb`），同步更新源码归档 `pldmgr-v0.6.7-source.tar.gz` 与 NOTICE；页面内置版本检测与说明同步改为 v0.6.7。
- daemon 新增 `--preflight` / `--diagnostics` 命令行模式，并支持 UCI CLI 回退加载配置。

## 1.4.5 更新

- 同步上游 `ps5-blu-point` 到 `cad94db`（合并 PR #18）：修复 13.60 等固件在 `ASLR bypass` 阶段反复失败的问题（从 pool 扫描 `buf_hdr` / `buf_data_off`，`recvfrom` 使用 `MSG_WAITALL`，改用 Solicit 中的 link-local 进行存活探测并移除 `--target-ip`）。对应插件 issue #1 的 `Exploit failed (ASLR bypass or GOT leak)`。
- 保留旧 Wobkot `elfldr` / SceRedisServer 加载链，不采用后续 `9e096c5` 的 `elfldr-ps5` / SceRemotePlay 加载器：后者会使 OnionHEN 自启动和 SysLang 的 ShellUI hook 出现“系统软件发生错误”/“无法确认安全的 ShellUI 等待点”。本地 13.60 + OnionHEN + SysLang 0.4b 实机验证正常。
- 负载发送配置和默认值保持不变（`payload_min_total=15`、`payload_start_delay=20`）；daemon 不再向 exploit 传递 `--target-ip`，目标设备仍按 IPv4 + MAC 匹配，`--target-mac` 过滤保留。

## 1.4.3 更新

- 新增“最短累计启动时间”（`payload_min_total`，默认 15 秒，范围 0–600，0 表示关闭）：从收到第一个 DHCPv6 Solicit 起计算，到发送第一个 ELF 为止至少等待该时间。daemon 解析上游 `exploit.py` 输出的 `Exploit time: X.Xs`，实际等待 = `max(payload_start_delay, payload_min_total - 本次 Exploit time)`。默认 15 秒来自 13.60 实机测试：`payload_start_delay=1` 时 kstuff 可正常启动，体感延迟约 3 秒。
- 原因：1.4.0 同步的上游 `ps5-blu-point` 加速后（v1.2.0 时序优化），本环境的 `Exploit time` 从约 10 秒缩短到约 4 秒。固定 5 秒等待时总时间约 9 秒，pldmgr 可能仍在 PS5 自动登录/进入主界面的过程中启动，随后管理页面被系统切走；固定 8 秒时总时间约 12 秒才稳定。新增选项让总等待时间不再随上游提速而缩短，也无需为了避免问题长期固定 60 秒。
- 页面移除“kstuff-ng 建议固定 60 秒”的旧提示，改为上面的最小累计时间字段；kstuff-ng 在 13.60 的 `core_main.c:162` 失败仍按其上游问题处理，详见下文。

## 1.4.2 更新

- 修复打包阶段 `RSTRIP` 误剥离内置 `pldmgr.elf` 的问题：OpenWrt 默认会对打包目录里的 ELF 运行 strip，生成的实际比官方原版小 1,244 字节（2,843,900 字节，SHA-256 `167abf…`）。1.4.2 在包 Makefile 中禁用 `STRIP`/`RSTRIP`，确保安装包内文件与官方 v0.6.6 原版字节一致（2,845,144 字节，SHA-256 `43817f3d8bc7ab7fde0d38b042b16bd5593999ffca00cbcceef0d9efde087e43`）。
- 安装/升级完成后重启已运行的服务，不再出现“文件已是新版本但 daemon 仍运行旧代码”的情况；UCI 中 `enabled` 为 0 时仍保持不启动。
- 运行日志改为最新在上方显示；状态刷新时保持当前阅读位置。
- 精简等待目标 PS5 上线日志：每 60 秒最多一条，并移除重复的目标 IP/MAC。
- “负载启动前等待”的页面提示补充：pldmgr 的 Autoload 列表包含 kstuff-ng 等早期负载时，建议设为 60 秒以上，或进入主界面后手动发送负载。（1.4.3 起改为按 `payload_min_total` 计算最短累计启动时间，旧的固定 60 秒提示已移除。）
- 内置 `pldmgr.elf` 为官方 v0.6.6 原版未压缩文件（SHA-256 `43817f3d8bc7ab7fde0d38b042b16bd5593999ffca00cbcceef0d9efde087e43`）。1.4.0 的 gzip 只是存储压缩，发送前会解压，并未修改或精简 pldmgr；`external/` 载荷继续使用 gzip 压缩。
- 补充 kstuff-ng 启动报错的上游已知问题说明，详见下文“Payload Manager 与自启动”。

## 1.4.0 更新

- 同步上游 `ps5-blu-point` main 到 `563a404`（包含 `v1.2.0` 速度优化及后续修正）：优化 DHCPv6 收包轮询与重传处理、TCP pivot 连接重试、KASLR/Relapse 等待时间，并缩小 Relapse 重载块；保留本插件自己的 AF_PACKET 目标 MAC 过滤、RA 策略与 RA 撤回适配。
- 新增“上游 ps5-blu-point 更新”检查：页面通过路由器的 `curl` 查询 GitHub 上游 main 最新提交（结果缓存 6 小时），显示当前同步的 tag/commit 和是否有新提交。这里只做提示，不会在路由器上直接覆盖已适配的上游脚本；同步上游改动随插件版本发布。
- 新增“插件更新”检查：页面查询本插件 GitHub Releases 的最新版本并显示当前版本（结果缓存 6 小时），发现新版本时给出发布页链接。
- 修复/诊断 raw socket 权限问题：daemon 启动时检查 root 与 `CAP_NET_RAW`，失败时页面状态会显示具体原因；exploit 的报错会区分“非 root”和“容器/沙箱缺少 NET_RAW”。
- 闪存与 tmpfs 优化：1.4.0 将内置 `pldmgr.elf` 和 `external/` 下的二进制载荷以 gzip 压缩存放（发送/加载时自动解压），安装后占用约减少 2MB；1.4.2 起 `pldmgr.elf` 为未压缩原版并禁用打包 strip。Python 以 `-B` 运行并禁止写 `.pyc`；单个运行日志文件上限 512KB 并保留 1 个轮转文件。
- 上游 offsets 补齐 14.00 用户态条目；本插件仍只列出支持完整越狱的 2.00–13.60（14.00 只有用户态漏洞）。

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

> 从 1.0.0 / 更早版本手动升级时，路由器上已有的 `/etc/config/ps5blu` 可能还没有 `standby`、`payloads`、`payload_start_delay` 和 `payload_min_total`。打开页面勾选 `pldmgr.elf` 与“待机监控”，填写“负载启动前等待”和“最短累计启动时间”并保存，或在 SSH 中执行：
>
> ```sh
> uci set ps5blu.main.standby='1'
> uci add_list ps5blu.main.payloads='pldmgr.elf'
> uci set ps5blu.main.payload_start_delay='20'
> uci set ps5blu.main.payload_min_total='15'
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
  - 破解成功后，等待 `max(payload_start_delay, payload_min_total - 本次 Exploit time)`，再连接到 PS5 的 elfldr（TCP 9021），按界面列表从上到下发送勾选的 ELF。
  - 本包内置 `pldmgr.elf`（v0.6.7）原版，默认已勾选；通常不需要上传任何 ELF。1.4.2 起不再压缩该文件，并禁用打包 strip（与官方 Release 的 SHA-256 一致）。
  - Payload Manager 启动后会按其自身的 Autoload 设置自动执行已配置的负载，详见“Payload Manager 与自启动”。
  - 如果 elfldr 未就绪，负载阶段会失败并记录在状态和日志中。一次性模式下注入本身已经成功后不会重试漏洞；待机模式会在端口关闭并过完冷却时间后再次尝试注入。
- 启动时机：`payload_start_delay`（破解成功后额外等待，默认 20 秒）与 `payload_min_total`（从收到第一个 Solicit 起到发送第一个 ELF 的最短累计时间，默认 15 秒）共同决定等待时间；实际等待还会受上游输出的 `Exploit time` 影响。状态区会显示倒计时，等待期间可以在已登录 PS5 后点击“立即发送负载”跳过剩余等待。
- 网络影响控制：
  - 目标解析完成前不发送 RA。
  - RA 先使用低影响模式（M=1、O=1、路由生存期 0、不发布前缀）；20 秒内没有收到 Solicit 才自动切换到上游的完整 RA 配置。
  - 注入结束后发送 RA 撤销（路由生存期 0、前缀生存期 0）。
  - 可选：注入期间暂停 `odhcpd`，结束后自动恢复。默认开启，避免 odhcpd 与插件的 DHCPv6/RA 竞争。局域网仍在使用 IPv6 时，这段时间会有短暂影响。
  - 待机监控只做 ARP 检查、ping（仅在端口均关闭后）和 TCP 端口探测，不发送 RA/DHCPv6。
- 页面显示运行日志、阶段、目标、每个 ELF 的发送结果、端口待机原因，以及“未能自动关闭”警告。
- 预检与诊断：页面“诊断与预检”区域提供“预检（不注入）”（只检查环境/配置/端口/冷启动要求，不启动注入）和“一键诊断包”（生成脱敏文本诊断文件，保留最近 2 份）。
- Payload Manager 更新检测：显示内置版本和 GitHub 最新 Release（结果缓存 6 小时），可手动“检查更新”；只做提示，不会自动替换打包的 `pldmgr.elf`。
- 插件更新检测：显示当前插件版本和 GitHub Releases 最新版本（结果缓存 6 小时），发现新版本后可从发布页下载安装。
- 上游 ps5-blu-point 更新检测：显示当前同步的 tag/commit 和上游 main 最新提交（结果缓存 6 小时），发现新提交时给出差异链接；只做提示，不会自动覆盖已适配的上游脚本。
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

## 权限问题排查

- 日志或页面出现 `Raw socket denied`、`CAP_NET_RAW`、`PermissionError` 时，确认服务是通过 `/etc/init.d/ps5blu start` 或 LuCI 开关启动的；不要在普通用户下手动运行 `python3 exploit.py`。
- 1.4.0 起，daemon 启动时会检查 `euid` 和 raw socket 能力；失败时页面会显示 `euid`、`CapEff` 和具体原因。
- Docker/LXC/proot 等受限环境里，即使 `id` 显示 root 也可能缺少 `CAP_NET_RAW`（例如 Docker 需要 `--cap-add NET_RAW`，并使用真实 LAN 网络）；这类环境无法靠插件代码绕过权限。
- 真实 OpenWrt 上该能力通常由 procd 以 root 启动服务自然获得，不需要额外配置。

## 资源占用

- 常驻服务是 Python `daemon.py`；开启待机监控时会持续占用约 10–20MB 内存。关闭“待机监控”使用一次性注入模式，完成后 daemon 会退出。
- 1.4.0 起，`external/` 载荷以 gzip 存储，发送或加载时流式解压，不会把解压结果写回闪存；内置 `pldmgr.elf` 自 1.4.2 起为未压缩原版。Python 以 `-B` 运行并禁止写 `.pyc`。
- 运行日志位于 `/tmp/ps5blu/run.log`（tmpfs），单个文件上限约 512KB，保留 1 个轮转文件，避免长时间待机时无限增长。
- 若要进一步降低内存，只能把 Python daemon/exploit 改为原生程序；当前版本的优化集中在闪存、tmpfs 和避免重复分配。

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

- `luci-app-ps5blu_1.4.8-r1_all.ipk`：OpenWrt 24.10.8（opkg）。在 LuCI → 系统 → 软件包 → 上传软件包中直接上传，或执行 `opkg install /tmp/ps5blu.ipk`。
- `luci-app-ps5blu-1.4.8-r1.apk`：OpenWrt 25.12.2（apk）。该版本自带的“上传软件包”不会给 `apk add` 传 `--allow-untrusted`，所以需要先让路由器信任本项目的 APK 公钥（只需一次）：

  ```sh
  mkdir -p /etc/apk/keys
  curl -fsSL -o /etc/apk/keys/ps5blu-apk.pem \
    https://raw.githubusercontent.com/ssfly33/openwrt-ps5blu/main/keys/ps5blu-apk.pem
  ```

  如果路由器暂时没有 `curl`，可用 `uclient-fetch -O /etc/apk/keys/ps5blu-apk.pem <上面的 URL>`。导入后即可在 LuCI 中上传对应的 `.apk` 安装；也可以在路由器上执行：

  ```sh
  apk add /tmp/luci-app-ps5blu-1.4.8-r1.apk
  ```

  公钥文件也随 Release 一起提供；未导入公钥时，自带安装器会报 `UNTRUSTED signature`。

包内只有 Python 脚本、ucode/JavaScript 页面、配置和给 PS5 的 ELF，路由器端没有编译二进制，因此一个包覆盖所有路由器架构（`ipk` 的 `Architecture: all` / `apk` 的 `noarch`）。依赖项由实际路由器架构的软件源解析。APK 由本项目的私钥逐包签名，与 OpenWrt 官方签名无关。发布页还提供 `SHA256SUMS`、`README.md`、`LICENSE` 和 `NOTICE.md`。

25.12.2 的通用 APK 已在 aarch64_generic 路由器上实测安装通过；24.10.8 的 IPK 由 SDK 构建并检查过包元数据，尚未在 24.10 设备上实机安装。1.4.8 的 APK 已在同一台路由器上本地构建并升级安装验证。

## 使用步骤

1. 打开 LuCI → 服务 → PS5 破解。
2. 确认负载列表里的 `pldmgr.elf` 已勾选（默认已勾选）；如需直接发送其他 ELF，再上传并勾选。
   - 新上传的文件会追加到列表末尾。
   - 列表顺序就是发送顺序。
3. 填写目标 PS5 的 IP 和/或 MAC，选择网络接口和固件版本。
   - 建议 IP + MAC 都填，这样在路由器的 ARP 表里可以互相校验。
   - 目标必须位于该接口的同一二层局域网内。
4. 保持“待机监控”勾选（默认），或取消它以使用一次性注入模式。若 PS5 开启了“保持网络连接”（待机时仍在网络上），请在“启用注入”开关下方勾选“DDP 待机检测”（默认关闭）；未开启保持网络连接的 PS5 待机时会直接离线，无需开启。
5. 点击总开关。服务开始等待目标上线。
6. 在 PS5 上执行一次“测试互联网连接”，触发 DHCPv6 请求。
7. 注入成功后，插件会进入“等待发送负载”阶段（默认按 `payload_min_total` 保证从 Solicit 起累计约 15 秒，同时不低于 `payload_start_delay`；从待机唤醒的 10 秒稳定等待也计入这 15 秒，不会叠加）。请在 PS5 上按 PS 键选择用户并进入主界面；如果已经进入主界面，可以点击页面上的“立即发送负载”跳过剩余等待。若仍出现过早发送，可适当增大“最短累计启动时间”。
8. 查看状态和日志。等待结束或点击按钮后，插件会连接 9021 发送负载；一次性模式下随后自动停止，待机模式下回到端口监控。
9. 如果 Payload Manager 已经配置了 Autoload，发送 `pldmgr.elf` 后它会自动执行那些 ELF。

## 行为说明

- **待机监控**：每 5 秒探测目标；先探测 8084（pldmgr），只有它关闭时才探测 9021（elfldr）。任一端口在线时状态为“待机监控”，不发送 RA，不执行注入。两个端口都关闭后，再 ping 目标；目标离线则继续等待。目标在线时：若开启了“DDP 待机检测”（`ddp_gate=1`），先用 DDP（UDP 9302）探测 PS5 状态——回复 `620 Server Standby` 或未就绪（3 字节 `70 d8 13`）时视为待机、暂停注入，回复 `200 Ok` 或无法判断时才进入注入；开启该检测时，从待机唤醒后会先等待 10 秒让系统就绪并复查端口/DDP（端口在线或 DDP 回到待机则继续待机、不注入），之后再进入注入。若关闭“DDP 待机检测”（默认），则不做 DDP 探测也不等待稳定窗口，两个端口关闭且目标在线即直接注入（旧行为，最快；适合未开启“保持网络连接”的 PS5，待机时它会直接离线）。每次注入失败或成功后，至少等待 15 秒才会再次尝试注入，避免频繁触发。
- **DDP 待机探测**：由页面“启用注入”开关下方的“DDP 待机检测”复选框控制（`ddp_gate`，默认关闭）。DDP（设备发现协议）是 PS5 的 UDP 9302 文本协议。插件只发送只读 `SRCH`，不需要 Remote Play 凭证，不会唤醒或改变 PS5 状态。回复 `620 Server Standby` 表示待机但仍在网络上（正是 issue #2 中“待机保持网络”的状态）；回复 `200 Ok` 表示已开机；`70 d8 13` 表示停在“上次未正常关机”提示界面；无回复则无法判断，按旧逻辑处理。网络唤醒（`WAKEUP`）需要 Remote Play 配对凭证，且要求“保持网络连接”与“允许从网络开启 PS5”同时开启，本插件不使用。该探测由页面“启用注入”开关下方的“DDP 待机检测”复选框控制（默认关闭）；PS5 开启了“保持网络连接”时建议开启，未开启时待机即离线，保持关闭即可获得最快注入。
- **一次性模式**：`standby=0` 时，`exploit.py` 进程结束（成功、超时、失败）后，daemon 立即把 `/etc/config/ps5blu` 的 `enabled` 置 0；随后仍会完成 RA 撤销、恢复 odhcpd 和负载发送。该模式适合“只破解一次”。
- **手动停止**：通过界面关闭时，后端先置 `enabled=0` 再停止服务；如果漏洞进程已经成功并进入负载阶段，当前正在发送的负载会完成文件写入，后续负载不再尝试；如果是在“等待发送负载”阶段停止，则不会开始发送负载。待机监控期间停止不会修改 UCI（界面停止路径本身会先置 0）。
- **等待阶段**：在目标 ARP 解析成功之前不发送任何 RA；等待时间不包含在“单次注入超时”内。待机模式会先判断 pldmgr / elfldr 端口，再决定是否注入。
- **负载启动前等待**：漏洞成功且配置了至少一个负载后，daemon 先进入 `payload_wait` 阶段。等待时间按本次破解输出的 `Exploit time` 计算：`max(payload_start_delay, payload_min_total - exploit_elapsed)`；只有 `payload_min_total=0` 且 `payload_start_delay=0` 时才完全不等待。等待期间不发送 RA；一次性模式下 `enabled` 已在漏洞结束时置 0，待机模式下保持 1。等待期间点击“立即发送负载”会跳过剩余时间。插件无法从网络可靠判断 PS5 是否已登录/进入主界面；若自动登录较慢或 pldmgr 页面仍被切走，可增大 `payload_min_total` 或改用登录后手动发送。
- **超时**：超时从 `exploit.py` 启动时开始计时，默认 900 秒，覆盖等待 Solicit、已触发后的重试和连接 9020/9021 的时间；负载启动前等待在注入结束后进行，不计入该超时。待机模式下超时后不会关闭开关，而是在 15 秒后重试。
- **冷启动门禁**：待机模式下，Solicit / ASLR / GOT leak 等早期失败最多自动重试 2 次（间隔 5 秒）；一旦进入 Relapse 内核阶段并失败，写入 `/tmp/ps5blu/needs_cold_boot.json`，状态转为 `needs_cold_boot` 并停止注入，等 PS5 离线再上线或点击“已重启 PS5（清除冷启动要求）”后才恢复。
- **失败处理**：一次性模式下配置错误、目标冲突、注入失败、超时、elfldr 失败都会自动关闭；待机模式下早期失败按上面的重试上限处理，Relapse 阶段失败进入冷启动门禁；负载失败会等待下一次重试。界面停止路径始终先把 `enabled` 置 0。如果一次性模式自动关闭 UCI 失败，状态中会出现“未能自动关闭”警告，此时请手动关闭开关。
- **RA 模式**：页面不提供选项，使用 `auto`：低影响 RA 20 秒 → 完整 RA；这已经能兼容上游流程。如果网络中有其他 IPv6 设备，注入窗口内仍可能看到路由通告；待机监控时不发送。
- **odhcpd**：仅在注入阶段暂停（默认开启）；等待目标或待机期间不会暂停，以免长时间影响 IPv6 服务。
- **端口探测说明**：对 9021 的探测是“连接后立即关闭”，不会发送 ELF 数据；elfldr 会接受连接并读取到提前结束的数据，因此其日志里可能出现一条 recv 错误。这不会触发任何负载；8084 打开时不会探测 9021。
- **PS5 重启**：待机监控模式下 UCI `enabled` 保持为 1，服务也会在路由器重启后由 init 脚本重新启动；PS5 重启使端口消失后，插件会等待其上线并再次尝试注入。一次性模式下每次都需要手动打开开关。
- **日志**：`/tmp/ps5blu/run.log`；每次启动重写；页面显示最后 32KB，最新日志在最上方。状态文件为 `/tmp/ps5blu/state.json`。

## Payload Manager 与自启动

本包内置未修改的 Payload Manager v0.6.7（`itsPLK/ps5-payload-manager`，GPL-3.0；官方 Release 的 SHA-256 为 `08a7d721f2f266f292cbb13d64d6b1e21f671b75e8d7c87b2cb098e9ccb844fb`），注入后插件把 `pldmgr.elf` 发送给 elfldr。pldmgr 启动后：

- 只要在其设置里开启了 Autoload 且自启动列表不为空，它会在每次启动时**自动**执行自启动列表，不需要在 PS5 浏览器里再点一次。
- 它默认会打开 PS5 浏览器显示管理页面（`auto_browser_open=1`）。如果希望尽量安静，请在 pldmgr 设置中关闭“自动打开浏览器”（`AUTO_BROWSER_OPEN=0`）。此时它会直接使用无浏览器的回退模式，仍会自动执行 Autoload。
- 完全“无任何提示”无法由本插件保证：关闭浏览器后，pldmgr 仍可能显示 PS5 系统通知（例如启动通知；当 `autoload_delay > 0` 时还可能有自启动倒计时通知）。把自启动延迟设为 0 可跳过倒计时，但启动通知仍可能由 pldmgr 自己发出。
- 这些设置保存在 PS5 侧 pldmgr 的配置中；本插件只负责发送 ELF，不能远程修改 pldmgr 的 Autoload / 浏览器设置。
- 1.2.0 的“负载启动前等待”/“立即发送负载”用于避免 pldmgr 启动过早：如果在 PS5 仍停留在用户选择界面时就发送 `pldmgr.elf`，它的 Autoload 会立即开始，排在前面的负载（例如 kstuff）可能因系统尚未进入主界面而失败。请先登录进入主界面后再发送。若登录后仍出现某个 ELF 未启动，请查看 pldmgr 的 Autoload 状态/日志确认原因；pldmgr 源码本身只跳过它自己，不会主动跳过 kstuff。
- **kstuff-ng 报 `problem encountered on core_main.c line 125/162`**：这是 kstuff-ng 自身的已知问题，不是 pldmgr 被精简或插件发送的 ELF 损坏。`core_main.c:162` 对应 `kmalloc_add_block()` 中 32 次内核内存分配都失败后的 `die()`；上游 [EchoStretch/kstuff-ng#100](https://github.com/EchoStretch/kstuff-ng/issues/100) 有 `ps5-blu-point` + 13.60 的相同报告，讨论认为与启动早期内存压力/时机有关。另见 [kstuff-ng v1.06 发布说明](https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.06)：13.60 的 `kstuff.elf` 在该版本尚未经实机测试，遇到问题可回退 v1.05。1.4.3 用 `payload_min_total` 避免 pldmgr 在 PS5 主界面就绪前启动，让总等待时间不随上游加速而缩短；它不改变 kstuff-ng 自身的内存分配行为。若 kstuff v1.05 在累计时间约 15 秒时仍失败，请带上 kstuff-ng 版本和 klog 到上游 issue 反馈。本插件只负责发送 ELF，无法修复 kstuff-ng 的内存分配问题。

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
- 1.4.0 离线验证：Python 语法/导入检查、全部 56 个固件的 GOT leak 包构造检查、LuCI JavaScript 语法检查通过；插件 Release 查询（`releases/latest` 重定向）与上游提交查询均已实际验证；raw socket 权限自检在受限环境返回正确的 `CAP_NET_RAW` 提示；gzip 载荷发送/解压的 SHA-256 与原始文件一致；日志轮转配置检查通过。1.4.0 同步上游 main `563a404`，尚未在本项目测试路由器上重新完成整套实机注入。
- 1.4.2 本地验证：GitHub Actions 的 24.10.8 `ipk` 与 25.12.2 `apk` 均构建为通用包；在 aarch64_generic 路由器上安装后 `pldmgr.elf` 与官方 v0.6.6 的 SHA-256 一致（`43817f...`），升级会自动重启 daemon；日志倒序、等待日志节流和提示文本在页面验证通过。
- 1.4.3 本地验证：daemon 能解析上游 `Exploit time` 输出并计算 `max(payload_start_delay, payload_min_total - exploit_elapsed)`，Python/JavaScript 语法检查与 7 个等待计算用例通过；页面显示“最短累计启动时间”字段。本地 13.60 实机测试（`payload_start_delay=1`、`payload_min_total=15`）kstuff 可正常启动，体感延迟约 3 秒。GitHub 版默认保持 `payload_start_delay=20`，`payload_min_total=15`。
- 1.4.5 本地验证：合并上游 `cad94db` 后在 13.60 上注入成功并正常发送 ELF；OnionHEN 自启动与 SysLang 0.4b 未再出现 ShellUI hook / 系统软件错误；保留旧 Wobkot elfldr 加载链。
- 1.4.6 本地验证（2027-01-01，aarch64_generic 路由器，ImmortalWrt 25.12.2）：基于 1.4.5 主版本 + 冷启动门禁/早期失败重试上限/预检/一键诊断包 + pldmgr v0.6.7，核心漏洞链与载荷保持 1.4.5 原样；本地构建安装后 `preflight`、`diagnostics`、冷启动门禁与 `cold_boot_ack` 均验证通过，`pldmgr.elf` 与官方 v0.6.7 SHA-256 一致（`08a7d7…`）；实机 13.60 注入待用户验证。
- 1.4.8 本地验证（2027-01-01，aarch64_generic 路由器，ImmortalWrt 25.12.2）：基于 1.4.6 主版本仅加入 DDP 待机门禁；本地构建安装后，PS5 开机时 DDP 返回 `200 Ok`、预检“DDP 状态”通过；用 dummy0 假目标 + 本地 UDP 9302 模拟 `620 Server Standby` 与 `70 d8 13` 时待机监控暂停注入、不启动漏洞进程；模拟 `200 Ok` 或 DDP 无回复时按旧逻辑进入注入；诊断包含 DDP 小节；`pldmgr.elf` SHA-256 仍为 `08a7d7…`。待机/唤醒实测由用户在真实 PS5 上完成；实机反馈“待机→开机后仍立即注入并长时间重试”，据此加入待机唤醒稳定窗口（每 2 秒复查端口/DDP）；实机再反馈窗口 25 秒 + 注入后等待 15 秒过长，据此把窗口缩短为 10 秒，并让窗口时长计入 `payload_min_total`（注入后等待 = max(payload_start_delay, payload_min_total − 破解耗时 − 稳定窗口)），dummy0 验证通过（窗口内 8084 上线则保持待机、窗口结束端口仍关闭才注入、唤醒后注入的负载等待显著缩短）；随后把 DDP 探测改为可选开关 `ddp_gate`（默认关闭）：关闭时不发 DDP、不等待稳定窗口，dummy0 验证直接注入；开启时 DDP `620` 暂停注入、唤醒后 10 秒窗口复查端口/DDP，均通过。ASLR bypass / GOT leak 重试上限由 15 次降为 5 次（`exploit.py` 与独立 PoC `poc.py` 同步）；“DDP 待机检测”复选框移至“启用注入”开关下方并精简说明。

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
        ├── usr/libexec/ps5blu/          # 上游 exploit + daemon + firmwares.json + upstream.json（构建时生成 version）
        ├── usr/share/luci/menu.d/luci-app-ps5blu.json
        ├── usr/share/rpcd/acl.d/luci-app-ps5blu.json
        ├── usr/share/rpcd/ucode/luci.ps5blu
        ├── usr/share/licenses/luci-app-ps5blu/{NOTICE,pldmgr-LICENSE,pldmgr-v0.6.7-source.tar.gz}
        └── www/luci-static/resources/view/ps5blu/main.js
```

## 上游与致谢

- 本项目（OpenWrt 插件、服务脚本与构建/发布文件）：[`ssfly33/openwrt-ps5blu`](https://github.com/ssfly33/openwrt-ps5blu)，GPL-3.0-only。
- 漏洞与 Python 利用代码：[Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point)（`exploit.py`、`poc.py`、`chains/`、`external/` 等取自上游，增加了 OpenWrt 适配：AF_PACKET 目标 MAC 过滤、RA 清理/低影响模式、BusyBox ping 兼容、/proc 读取 link-local、去掉 Linux RA 路径的 getaddrinfo 依赖）。当前同步快照记录在 `upstream.json`（main `cad94db`，对应 PR #18 合并；`v1.2.0` 之后的 ASLR/收包修复）。
- ELF 加载协议：[ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr)（默认监听 9021）。
- Payload Manager：[itsPLK/ps5-payload-manager](https://github.com/itsPLK/ps5-payload-manager) v0.6.7，GPL-3.0。对应许可证与源码归档随包安装到 `/usr/share/licenses/luci-app-ps5blu/`。
- 本包的 `daemon.py`、`firmwares.json`、rpcd/ucode 后端、LuCI 页面，以及待机监控、负载启动前等待/手动触发、pldmgr 内置和 RA/端口适配为本包新增。

上游 ps5-blu-point 仓库未提供许可证文件；本包只是集成与适配，使用前请阅读上游仓库的说明并自行承担风险。
