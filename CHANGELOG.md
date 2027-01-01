# CubeX 版本更新日志 (Changelog)

所有关键版本更新均记录于此文件。版本格式严格遵循语义化版本规范。

---

## [Unreleased]

* **同步上游 v10.3.8**：合入全局出站、定时直通、设备白名单、会话追踪、备份迁移与 Webhook，保留个人版的双核切换、分流顺序和独立发布流程。内核基线更新至 sing-box v1.14.13 和 Mihomo v1.19.36。

* **面板更新**：版本检测、安装器、二进制与 ZIP 回退下载均使用本仓库已发布的 GitHub Release。校验清单始终从同一仓库直取，镜像仅用于下载。内核版本渠道不变。
* **双核切换测试**：同时预留通配 TCP 与 UDP 端口，避开 Linux 临时端口和双槽内部端口，保留跨测试进程的端口占用标记直到测试结束。保留冷启动、双向切换、故障回滚和固定端口冲突断言。
* **双核切换**：按内核能力选择原地重载或双槽切换，排空在途 DNS 查询，监听不完整时修复缺失端口。切换失败时恢复原路由，核心异常退出后允许自愈。
* **控制器交接**：待生效的配置阻止交接，旧进程拒绝迟到的配置写入。控制端口与认证信息从同一运行快照读取。
* **策略组**：两种内核统一检查嵌套成员和排除规则。临时不可用的节点可以恢复，用户主动移除的固定成员不再自动加回。

---

## [v10.3.1] - 2027-01-01

* **DNS 临时端口**：前置分派器自动选端口时，若 UDP 选中的端口已被 TCP 占用，会释放 UDP 后重新选择，最多尝试 16 次。指定端口仍在冲突时立即报错。
* **双核切换回归测试**：成组分配互不重复的 DNS、代理和控制端口，分别验证串行切换和 Linux MBB，使用新连接检查切换后的 Clash API，按排空窗口检查旧进程回收。串行路径验证预编译缓存损坏，两种模式均验证端口冲突回滚。

---

## [v10.3.0] - 2026-12-31
### 本版更新重点
* **全仓 P0/P1/P2 深度审计清零与跨平台宿主防火墙加固**：系统性修复控制面（`decodeJSONBody` 统一请求体上限与 HTTP `413`、`Server.mutateIR` 串行化并发配置写回与侧车回滚）、双槽 MBB 前置分派回滚与排空锁序、Linux Netfilter（`nftables` 独立 `dns_prerouting` NAT 链、`reserved_ip` 无重叠 `auto-merge` 区间集合、`meta l4proto` TProxy）、双核 6 层路由与 `!EnableFakeIP`/局域网 CNAME 编译对齐、OpenWrt `fw4` `chain-pre` LAN 作用域 `counter accept` 硬件加速豁免（消除基链 `return` 丢包黑洞）与旁路 DNS Hairpin MASQUERADE、RouterOS 撤回旁路前清理单设备 Mangle 标记防悬空引用与动态控制端口注入、Docker `entrypoint.sh` 无损迁移防丢数据、供应链下载执行前 SHA-256 强校验、解析态 SSRF 与跨域/明文 HTTP DNS Rebinding 防护。
* **CI 修复（`internal/dataplane`）**：为 `FailOpenController` 增加可注入 `findBinary` 字段（生产默认仍走 `netenv.FindHostBinary`），隔离 `TestFailOpenStartupWithoutNft` 在 Ubuntu Linux runner 下穿透空 `PATH` 命中 `/usr/sbin/nft` 的问题，并补充 `TestFailOpenDefaultRunCommandUsesFindBinaryFallback` 回归测试覆盖兜底路径与非零退出报错分支。

### 第三轮 P2 收口清零（2026-12-31）
* 将 `scripts/docker/entrypoint.sh` 的 POSIX `copy_missing_tree` 提升至顶层并替换剩余两处 `cp -rn ... || cp -r ...` 默认目录初始化分支（lines 180/210），杜绝 BusyBox 覆写已有配置；`cmd/cubexd/routes_v994.go` `handleConfigFakeIPFilter` POST 改为 `decodeJSONBody` + `writeDecodeJSONError` 使超 1 MiB 请求统一返回 HTTP `413`（附回归测试）；`handleThemeImport` 与 `handleSystemBackupImport` 补齐 `Content-Length` 前置拦截与非 multipart 原始流 `isMaxBytesErr` → `413`；修复 `web/deployer` SSE `onerror` 终态判定字段为 `activeJob.phase`；修复 `platform_pve_host.sh` 与 `platform_linux.sh` 在线拉取/解压阶段的 `EXIT/INT/TERM` 临时目录清理；`telemetry.go` `startConntrackSweeper` 复用 `detectOutboundIP()`；`FrontDispatcher.markHalfClosed` 在 0 字节 `CloseWrite` 时置位 `firstReadDone` 保证下行长写持续刷新空闲窗口。

### 第二轮 P1/P2 独立复审清零修复（2026-12-31）
* **MBB 排空路由锁序、请求体上限与 HTTP `413` 收敛**：`internal/engine/mbb_switch.go` 统一 `reapDrainingSlot` 与 `finishDrainingSlot` 的锁序为 `conntrackExecMu` → `m.mbbMu` 消除旧槽退场覆写 `198.18.0.0/15` 的竞态窗口；移除 `cmd/cubexd` 36 处外层重复 `http.MaxBytesReader` 并将原定字节上限（`handleBackupImport` `32 MiB`、其余 `4 MiB`/`1 MiB`）直接传入 `decodeJSONBody`，全量接入 `writeDecodeJSONError` 使超限请求统一返回 HTTP `413`；`telemetry.go` `/connections` 轮询补齐 `io.LimitReader(8<<20)`。
* **原子持久化、半关闭方向截止时间、ROS 端口与脚本/UI 闭环**：`UserOverrideManager.UpdateSpec` 改为先落盘成功后更新内存状态，`handleConfigIR` PUT 在 `userOverrideMgr`/`dnsRewriteMgr` 写入失败时回滚并返回 `500`；`handleSystemDiagnoseExport` 对 `gateway_router.hostname` 脱敏；`FrontDispatcher.markHalfClosed` 改为方向性截止时间，确保客户端 `SHUT_WR` 后超过 `10s` 的慢响应不被截断；`internal/ros` 通过 `SetControlPortProvider` 动态传入守护进程监听端口至 Netwatch 脚本/负载；`singbox.go` 将 `xbox`/`ubisoft` 规则移出 `if isGroupEnabled("Microsoft")` 独立由 `Steam 游戏` 守护；`RulesTab.vue` 展示并支持移除 `force_group_rules`（保留其他覆盖列表）；`scripts/docker/entrypoint.sh` 用 POSIX `copy_missing_tree` 替代 `cp -rn || cp -r` 避免 BusyBox 覆写新文件；`routes_ha.go` 消除 `8.8.8.8:80` 与 `.1` 猜测改用 `detectDefaultGateway()`/`detectOutboundIP()`。

### 全仓 P1/P2 深度审计清零补强（2026-12-31）
* **控制面安全与并发原子性**：新增 `cmd/cubexd/http_body.go`（`decodeJSONBody` / `http.MaxBytesReader` + `413` 响应）统一收口 60+ 处 HTTP JSON 解码入口；新增 `Server.mutateIR` 统一在 `s.subSyncMu` 下串行化 `handleReloadConfig`、`handleQUICDegradation`、`handleConfigFakeIPFilter`、`syncAdblockToEngines`、`syncDNSRewriteToEngines` 与迁移恢复路径；`handleConfigIR` PUT 在 `applyConfigIR` 失败时回滚 `userOverrideMgr` / `dnsRewriteMgr` 侧车文件，`syncManagersFromIR` 在 `UserOverrides`/`DNSRewrites` 为 `nil` 时保留既有侧车配置；`handleSystemDiagnoseExport` 对导出日志与主机名脱敏；`http.Server` 补齐 `ReadTimeout: 30s`；`handleEngineSwitch` 拒绝未知引擎名并返回 `400`；`handleSystemReboot` 仅在重启命令成功后退出；`ConsoleAuthManager` 改为确定性淘汰最早过期会话并对称 `TrimSpace`。
* **双核编译、诊断、CLI、宿主与部署安全**：`singbox.go` 修复 `shadow-tls` `version` 对 JSON `float64`/字符串的兼容并在 `microsoft.srs` 前补齐 `xbox`/`ubisoft` 规则；`handleRulesTrace` 优先匹配 `userOverrideMgr`、改用 `net.ParseIP().IsPrivate()` 与域名标签边界匹配并移除过期 `deepmind`/`bard` 规则；`LogBufferWriter` 仅在引擎管道过滤瞬态噪声避免吞掉控制面报错，`parseAdblockIntercept` 改用 `net.SplitHostPort`；`ipv6_tracker.go` 移除 `AfterFunc` 无效通道排空并消除 `TestPropertySamePrefixChurnFiresAtMostOnce` 墙钟竞态抖动；`cmd/cubex` 提升慢操作超时至 60s、拒绝未知引擎、统一密码校验前 `TrimSpace` 并新增 `cmd/cubex/main_test.go`；`handleFullHealthAudit` 改为基于实时核心/安全/路由/节点状态计算评分；`telemetry.go` 为 `/traffic` 流加 `ResponseHeaderTimeout` 并为 `/connections` 加 `io.LimitReader`；`device_runtime.go` 移除下载辅助函数对 MBB 双槽 `198.18.0.0/15` 路由的误覆写并透传 `effectiveTag`；`routes_ha.go`、`link_adapters_linuxssh.go`、`link_adapters_router_ikuai_openwrt.go`、`routes_intelligence.go`、`probe/ip_risk.go` 与 `ai/copilot.go` 修复端口 22 切换残留 `ros-config.json`、三巨头矩阵判定、默认回退密码、恒返回成功、硬编码 `:2026`、`CPUCores: 4` 伪造值、ISP/ASN 标签伪造与 `clear_api_key`/`IsMaskedSecret`；`scripts/docker/entrypoint.sh` 修复迁移失败仍 `rm -rf` 的丢数据风险并原子写 JSON 转义后的 manifest；安装模块改用 `mktemp`，`web/deployer` 限制 SSE `onerror` 重试次数，`App.vue` 移除过期 `GEOSITE, google-deepmind` 并改用 `sessionStorage` 存放临时 PAT，`RulesTab.vue` 纳管 `force_group_rules` 计数与加载，脱敏 `chaos_10x_hotswap.py` / `audit_release_artifacts.py` / `routing_test.go` 中的固定内网 IP。
### 全仓 P0/P1/P2 深度审计清零：控制面/路由器安全边界、双核 6 层路由对齐、EWMA 容灾、安装器与前端生命周期加固（2026-12-31）
* **控制面、主题包、诊断脱敏、热移交与部署器加固**：`internal/themes/` 为 `DeleteTheme` 增加 ID 正则与 `baseDir` 目录越界防护，为 `ImportTheme` 增加条目数/解压体积上限、符号链接拦截及同目录原子备份交换（规避 `/tmp` 跨设备 `EXDEV`）；`internal/telemetry/diag_bundle.go` 与 `/api/v1/diag/bundle` 在序列化前结构化脱敏 `ConfigIR`（订阅 URL、节点密钥/UUID/Reality/WireGuard 字段、`ClashSecret`）并修复 `RedactSensitiveJSON` 键名匹配；`/api/v1/system/backup/export` 未脱敏导出默认要求已开启控制台鉴权或回环访问（`origin_guard.go` 同步拦截同机明文 HTTP 多级域名 DNS Rebinding）；`handoff_linux.go` 增加 `15s` `MainPID` 晋升超时与子进程早退检测，停机与 HA `resume` 补齐 `cubex_symbiotic` nftables 清理/重装；`CommitConfirmManager` 延迟持久化恢复至 `Start()` 并保留未确认回滚基线；收紧 `/api/v1/system/latency` 拨号态 SSRF 防护、补齐 `subSyncMu` 与 `MaxBytesReader`、修复 `traffic.Ledger` 直连计费排除、`memguard` 空闲页回收判据、静态资源缺失 `404` 及 `internal/deployer` 状态机并发相位保护与真实三灯探针。
* **引擎锁序、MBB 前置分派回滚、数据面与网络栈修复**：`internal/engine/` 消除 `prewarmEngineForEpoch` 中 `conntrackExecMu` 与 `m.mu` 的锁序反转，记录活跃槽位 `activeSlotSecret` 保障密钥轮换期旧槽排空清流，支持 `AllowLAN && IPv6` 双栈监听，并在 `ensureFrontDispatcherWithErr` 热重绑失败恢复上一有效 `FrontDispatcher` 时向上游返回错误以触发 LKG IR 回滚而非静默假绿；`internal/netstack/` 修复 `IPv6PrefixWatcher` `EINTR` 信号中断退出与 `Close()` 唤醒、`EmergencyBypass` 同步清理 `cubex_symbiotic` 表，并将 `GenerateNFTablesScript` DNS `redirect` 拆入独立 `dns_prerouting`（`type nat hook prerouting priority dstnat`）链且修正 `meta l4proto tcp/udp tproxy` 语法；修复 `InheritCore` 路径解析与 FD 校验、`StaleFlowKiller` 15s 最小驻留窗口、`AtomicInstaller` 超限截断防护与无空窗替换、`netenv` 默认路由掩码/Metric 解析与回环 IPv6 DNS 豁免、WebRTC 审计假绿判据及 `mdns.Responder` 重启竞态。
* **双核 6 层路由层次、禁用谓词、QUIC、`EnableFakeIP` 与 DNS Rewrite 对齐**：新增单一真源 `schema.IsProxyNodeDisabled` 统一 `SanitizeIR`、`hasUsableProxyNodes`、便携导出与 `SyncAllStrategyGroups` 的节点/订阅禁用过滤；对齐 `sing-box` 与 `mihomo` 6 层路由优先级（私网/防环 → 用户覆写 → 广告拦截 → 单设备策略 → 国内直连 → 海外业务组 → 兜底）及禁用策略组跳过逻辑；移除双核末尾重复置顶的 `UDP:443` 规则并将 `sing-box` QUIC 拒绝改为 `method: default`；补齐 `!EnableFakeIP` 真 IP 编译、`sing-box` 用户覆写 DNS 置顶、`quic://`/`h3://`/`#tag` DNS 解析及 `dnsrewrite` IPv4 `A`/IPv6 `AAAA` 严格校验，同时确保局域网/国内自定义 CNAME 保持 `dns-direct` 而不被误导入 `dns-fakeip`。
* **OpenWrt/RouterOS/iKuai/宿主机联动、EWMA 调度、订阅/备份/广告拦截修复**：`internal/openwrt/` 与 `internal/diagnostics/openwrt_fw4.go` 为 `2026` 端口 DNAT 限定 LAN 接口与 LAN 目标 IP（修正 `iptables -t nat POSTROUTING -o "$LAN_DEV"`），收紧 `firewall.cubex_bypass` 至 `family=ipv4` + `src=lan`，将 `fw4` 硬件加速豁免统一为 LAN 接口作用域的 `counter accept`（消除 `inet fw4 forward` 基链 `return` 丢包黑洞），为旁路由 `20-cubex-dns-intercept.nft` 补齐配对 `cubex_dns_hairpin` MASQUERADE 链并分离 UBUS/SSH 端口；`internal/ros/` 严格校验升级 Tag（`isValidReleaseTag` + `url.PathEscape`），全链路遵守 `PreserveHostDHCP`，统一 ROS v7 REST 字符串布尔/数值解析，在 `CleanAndReapplyRouting` 保留用户 DNS NAT 与单设备策略规则的同时在 `RemoveBypass`/`CleanWinBoxScript` 删除 `cubex` 路由表前先行清理单设备 Mangle 打标防悬空引用；`internal/host/` 阻断 `SetDockerRegistryMirror` 远程命令注入与容器本地误写（`jq` 分支改用 `mktemp`，`printf` 兜底分支补齐 JSON 引号）、移除硬编码 `.228` 路由劫持并将 `wrapSudo` 切换为 `printf`；`internal/probe/` 修复 `EWMAScheduler` 在 `sing-box`/`mihomo` 下的回退采样、全死逃生与故障旋转；补齐 `sub` 未填充/旧版 `ss://` 解析与 Shadowrocket VLESS-Reality/IPv6 导出、默认拦截订阅与广告规则源私网/CGNAT/ULA SSRF、`ai-config.json` 掩码防覆盖与 `0600` 落盘、`adblock` 切片深拷贝/规则去重/跨零点轮转、`device` 无锁网络采集与 MAC 优先策略、`ikuai` 3.x/4.0 `rowid` 兼容及 `backup` fail-closed 脱敏与权限保留。
* **前端鉴权生命周期、部署器回滚凭据、安装脚本、Docker 信号与 CI 修复**：`web/deployer` 保留运行/失败态内存目标凭据直至部署完成或回滚结束并在终态关闭 SSE；`web/src` 修复密码锁初始解锁/重解锁轮询定时器生命周期与后台标签页 `hidden: true` 状态污染；`scripts/modules/` 全量同步 OpenWrt/iStoreOS `fw4` `chain-pre` LAN 作用域 `counter accept` 豁免与 `cubex_bypass` 收敛、备份恢复 DHCP/RA 设置、强化 `unzip -Z` 符号链接与路径穿越 fail-closed 校验、iStoreOS `.run` 双核与规则打包及 Linux `mktemp` 先验后停；`scripts/docker/entrypoint.sh` 增加 PID 1 `SIGTERM`/`SIGINT` 转发；`scripts/desensitize.py` 支持 v10 `store/data` 全布局 fail-closed 清理（一并擦除三端 `clash_secret`/`secret` 及 `sub_snapshots`/`lkg.json`/`commit_confirm.json`）；`scripts/netpulse/pulse.py` 支持控制台鉴权 Token 且不锁死数据面探针；`packaging/fnos` 卸载回调补齐宿主网络表清理；修复 GitHub Actions 作业级 `DOCKERHUB_*` 环境变量与 GHCR 摘要引用。

### 全栈供应链校验、双擎 DNS 特异性、前置分派器半关闭与并发/SSRF/CSRF 深度修复（2026-12-31）
* **核心升级供应链与执行前哈希强校验**：`internal/ros/device_runtime.go` 在 `UpgradePanel` 将 `tmpPath` 设为可执行（`0755`）或执行 `-help` 自检前，强制完成官方直连 HTTPS GitHub `SHA256SUMS` 校验与 ELF/Mach-O 魔数检查（`validateDownloadedCoreBinary`），阻断镜像篡改二进制的预执行风险；`UpgradeMihomoCore` 与 `UpgradeSingboxCore` 改为通过 `io.TeeReader` + `256 MiB` 解压上限对原始压缩归档（`.gz` / `.tar.gz`）计算 SHA-256，并与官方直连 GitHub Releases API `assets[*].digest` / `SHA256SUMS` 精确比对，修复以往用解压后 ELF 哈希比对压缩包摘要的失配问题；`fetchVerifiedGitHubHTTPS` 全程保持 `InsecureSkipVerify: false` 并钉死 `github.com` / `api.github.com` / `*.githubusercontent.com` 重定向域。
* **备份迁移包默认可恢复与 `obfs` 协议枚举保留**：`internal/backup/archive.go` 新增 `ExportConfigTarGzWithOptions` 与 `isKnownObfsProtocolType`（保留 Hysteria2/V2Ray 协议类型字面量如 `salamander`/`quic`/`tls`，同时继续脱敏 `obfs-password` 等密钥字段）；`GET /api/v1/system/backup/export` 默认导出可完整导入还原的迁移包，仅显式传 `?desensitize=true`（或 `mode=desensitized`）时导出脱敏诊断包，彻底解除 Web 端 `.tar.gz` 备份导出后无法导入的死锁。
* **前置分派器半关闭不断流、热重绑、MBB 排空清流与双擎 DNS/Fake-IP 5 路对齐**：`internal/engine/front_dispatcher.go` 为 `idleDeadlineConn` 增加共享 `deadlineMu` 与双端 `SetDeadline`，在单向 `CloseWrite` 半关闭后持续按 `halfCloseTimeout` 刷新活跃单向下行流截止时间（空闲挂死连接仍在窗口内回收），并为 `127.0.0.1` DNS 健康哨兵增设独立有界回环快车道；`mbb_switch.go` 与 `manager.go` 在 `AllowLAN`、端口或 `ClashSecret` 变更重载时动态重建重绑 `FrontDispatcher`，补齐 MBB 槽位排空回收/停机前对内部槽位控制器执行 `DELETE /connections` 清流及 MBB 预检失败 `LastCoreError` 同步。`internal/compiler/` 修复 `AllowLAN=false` 时 Mihomo `dns.listen` 绑定 `127.0.0.1`、`PUT /api/v1/config/ir` 省略 `network.allow_lan` 时保留原值，以及 `ForceDirectDomains` 子域名覆盖 `ForceProxyDomains` 父域名时 Mihomo `fake-ip-filter`、`nameserver-policy` 与 sing-box `dns.rules` 的 5 路特异性顺序一致。
* **多管理器恢复同步、批量测速防覆盖、解析态 SSRF 与跨域 CSRF 加固**：为 `UserOverrideManager`、`dnsrewrite.Manager`、`adblock.Manager`、`host.Manager`、`ros.Manager` 补齐磁盘重载与回滚同步（`syncUserOverridesOnBoot`、`syncManagersFromIR`、JSON/tar.gz 备份导入及 `executeCommitConfirmRollback`）；`handleSubSpeedTest` 与 `handleProxiesSpeedTest` 测速完成后在 `subSyncMu` 下重读最新 IR 按节点名合并延迟，杜绝并发配置变更被旧快照回写覆盖；`internal/sub/fetcher.go` 与 `internal/adblock/manager.go` 在拨号层校验 DNS 解析后的目标 IP（拦截解析至回环/链路本地/未指定地址的 DNS Rebinding SSRF，保留 DNS 污染场景下远程代理回退能力，兼容 `HTTP(S)_PROXY` 精确代理地址豁免并限制规则源响应体 `<= 16 MiB`）；通过共享 `internal/netutil/origin_guard.go` 统一 `corsMiddleware` 与 `/api/v1/mcp` 跨源及明文 HTTP DNS Rebinding 防护（移除通配符 `*` 与公共后缀 `.ts.net`，同源 HTTPS 反代/回环反代/单标签主机名免配置通行，非回环明文 HTTP 自定义多级域名/MagicDNS 需显式设置 `CUBEX_ALLOWED_ORIGINS`），并限制 MCP 请求体 `<= 1 MiB`。
* **控制台鉴权运维配套、内核探活鉴权、IPv6 前缀集签名与脚本套件修复**：新增 `cubex auth <status|set-password|disable>` CLI 与本地会话/环境变量令牌自动注入（同步适配 `scripts/netpulse/netdoctor.py` 与 `scripts/cubex_safe_reload.py`）；`StartSupervisor` 探活携带 `ClashSecret` Bearer 头并校验 `HTTP 200`；`ipv6PrefixTracker` 改为追踪活跃前缀集合签名（修复单前缀断开与同前缀重连漏报）；收紧 `isEncryptedDNSEndpoint` 主机名与 `sdns://` 长度校验及 `CanAutoRemediate` 判定；`internal/probe` 默认启用 TLS 证书校验；`scripts/modules/common.sh` 与 `platform_pve_host.sh` 补齐 Python 解压 Zip-Slip 路径边界防护与小写 `geoip.dat` 推送并同步重建安装器；`scripts/build_fnos_fpk.py` 支持无 Pillow 环境降级构建并更新 `scripts/tests/test_pve_installer.py`。

### 安全加固：前置分派器限流超时、控制器回环默认绑定与 DNS 加密校验收紧（2026-12-30）
* 收敛 `FrontDispatcher` 并发与生命周期边界（每监听器 TCP 上限、握手/空闲/半关闭超时、`Accept`/`ReadFromUDP` 指数退避、有界 UDP 工作池及 `connsMu`/`stopCh` 无竞态关闭），统一双核与 MBB 数据面按 `AllowLAN` 绑定、Clash 控制器默认强制 `127.0.0.1`（仅显式 `CUBEX_EXPOSE_CONTROLLER_LAN=1` 且启用 `AllowLAN` 与非空密钥时放开 LAN），并通过共享 `isEncryptedDNSEndpoint` 修复安全雷达与自愈对明文 `tcp://`/`udp://` 及明文 `sdns://` 印章的误判。

### CI 修复：同步 `70668b0` 安装脚本安全加固至源模块（2026-12-30）
* 将提交 `70668b0` 对 `install.sh` 与 `scripts/install.sh` 的 3 处安全加固（`cubex_fetch_expected_sha256`、`cubex_extract_native_into_store`、`UNPACK_TMP`）无损回写至源模板 `scripts/modules/common.sh` 与 `scripts/modules/platform_pve_host.sh`，恢复 `scripts/build_installers.py --check` 一致性（生成产物相对 `70668b0` 零 diff）。

### 安全加固、备份完整性、并发一致性、`clash_secret` 鉴权与双核路由对齐（2026-12-30）
* **供应链、TLS 与原子规则更新**：`internal/ros/device_runtime.go` 将 `allGeoRuleDefs` 中的 `GeoIP.dat` 统一为小写 `geoip.dat`，移除官方/GitHub 下载上的硬编码 `InsecureSkipVerify: true`（仅允许显式 `CUBEX_INSECURE_TLS` 非默认开启），为 `UpgradePanel` `-help` 探针补充 10s `CommandContext` 超时，新增 `verifyAssetSHA256FromDirectManifest` 严格从官方直连 HTTPS GitHub 校验 `SHA256SUMS` 并默认 fail-closed（仅在 `CUBEX_ALLOW_UNVERIFIED_UPGRADE=1` 时记录告警放行缺失/不可达/非 GitHub 清单，哈希不匹配始终阻断），将解压下载改为 `.dl_tmp` + 原子 `os.Rename`，并使 `UpdateGeoData` 在任一规则暂存失败时中止切换、全部成功后再备份并原子替换（`reloadCoreFn` 失败则全量回滚）。`internal/sub/fetcher.go` 默认开启 TLS 校验并新增 `http`/`https` 协议及防 SSRF（禁 loopback/link-local/metadata，重定向同步校验）。同步根目录 `install.sh` 与 `scripts/install.sh`（直连官方 GitHub `SHA256SUMS`、`mktemp -d`、去掉 `|| true` 并原子替换二进制），修复 `scripts/systemd/upgrade-controller.sh` 锁目录、双目录权限校验及失败清理。
* **备份完整性与凭据防覆盖**：`internal/backup/state_snapshot.go` 还原前重新计算并校验 `ChecksumSHA256`，以 `DecodeBackupIR` 严校 IR 结构，统一 `WriteFileAtomicSecure`（`0600`）落盘，支持全量回滚并在重载失败回滚后补调 `reloadFn()`。`internal/backup/archive.go` 与 `manager.go` 加深敏感键递归脱敏（覆盖 `obfs`/`obfs-password`/`auth-str`/`pre-shared-key`/`passwd`/`reality-opts` 等嵌套字段），并在导入路径拒绝含掩码占位符的脱敏导出。
* **并发一致性与配置防覆盖**：修复 `dns_rewrite.json` 冷启动覆盖非空 `config.ir.json` 的 split-brain 问题（`syncDNSRewritesOnBoot`），将 `UserOverrideManager` 确立为单一真源（避免并发陈旧 IR 或旧版 `PUT /api/v1/config/ir` 擦除 `force_group_rules`），并在 `PUT /api/v1/config/ir` 变更管理器/文件前先执行 `ValidateConfigIR`；为 `POST /api/v1/rules/overrides` 与 `handleBackupImport` 补充 `MaxBytesReader` 与 `subSyncMu` 串行化（`handleProxyDelay` 在测速后重读最新 IR），修复 `handleRuleOverrideTarget` 归一化删除、`recoveryMiddleware` 脱敏 panic 响应、`handoff_linux.go` 子进程轮询 60s 超时以及 `internal/sub/portable.go` 先落盘后提交内存状态并收紧代理头信任至回环地址。
* **控制台鉴权与控制器回环鉴权**：`cmd/cubexd/auth.go` 禁止非回环地址在未启用密码时调用 `/api/v1/auth/password`，密码哈希升级为标准库 `crypto/pbkdf2`（SHA-256，100k 迭代，兼容旧 SHA-256 登录自动重哈希），新增按 IP 登录限流（5 次/10 分钟 -> HTTP 429），HTTPS 下会话 Cookie 设 `Secure: true`，并收紧 `isTrustedOrigin`（支持 `CUBEX_ALLOWED_ORIGINS`）。补齐 `clash_secret` 开启或 `CUBEX_LOCAL_CONTROLLER_ONLY=1` 时的 `127.0.0.1` 控制器绑定（Mihomo、sing-box 双模式及 `mbb_switch.go`），并通过动态 `SecretProvider` 为 `clashapi`、`failover`、`dataplane_watch`、`telemetry`、`v1010_features`、`routes_intelligence`（`handleTelemetryConnectionsTree`）、`device`、`adblock`、`diagnostics` 全部内部调用补齐 `Authorization: Bearer <secret>`。
* **SSH、RouterOS、引擎与双核编译对齐**：`internal/host/link_adapters_linuxssh.go` 仅在 `cfg.Host == ""` 时允许本地回退；`internal/ros/rest_transport.go` 延迟 `cancel()` 至响应体读取结束、返回 `ReadAll` 错误并限制 16 MiB；`internal/engine/manager.go` 为 `circuitHoldLogAt` 增加容量清理。`internal/compiler/` 将 `xbox`/`ubisoft` 移至 `microsoft` 之前并移除冗余 `onedrive`，sing-box 移除弃用的 `block` special outbound 并消费 `activeSRSByGroup["🌐 国外流量"]`，`user_overrides.go` `CompilePatch` 改为 `"action":"reject"`，并新增 `MergeOverrideDomainRules` 与 `collectEnabledRoutingTargets` 统一双核路由/DNS 特异性排序与禁用/信息节点排除。
* **回归测试**：新增 `cmd/cubexd/audit_fixes_regression_test.go`、`internal/compiler/audit_fixes_regression_test.go`、`internal/engine/mbb_clash_bind_test.go`、`internal/ros/audit_fixes_regression_test.go`、`internal/sub/audit_fixes_regression_test.go` 并更新相关测试夹具；`go vet ./...`、`go build ./...`、`bash -n install.sh scripts/install.sh scripts/systemd/upgrade-controller.sh` 及全量/受影响包 `go test -race -count=1` 均通过。

### Geo 规则更新器、6 层分流优先级、有序 DNS 策略与 `force_group_rules` 持久化修复（2026-12-30）
* **规则更新器与上游源修复**：修复 `internal/ros/device_runtime.go` `downloadFileContext` 按完整路径匹配 `"cubex"` 导致 `/opt/cubex/store/etc/rules/*.mrs` 被误判为 5 MiB 二进制包的问题，改为仅检查剥离 `.tmp`/`.dl_tmp` 后的 basename 并将数据文件权限设为 `0644`；`.mrs`/`.srs` 下载最小阈值降至 `20B`、`isSRSAvailable` 降至 `> 19B`（兼容官方 `xbox@cn.mrs` 54B、`zoom.srs` 68B、`zoom.mrs` 82B、`huggingface.mrs` 83B）；修复 `allGeoRuleDefs` 中 49 个 HTTP 404 URL（`release/GeoIP.dat` → `release/geoip.dat` 及 48 个 sing-box `.srs` 路径/文件名），移除重复失效的 `google-deepmind.mrs/.srs`，并实测 118/118 返回 HTTP 200 OK。
* **6 层分流与双核 `force_group_rules` 对齐**：在 `internal/schema/ir.go`、`internal/compiler/user_overrides.go`、`cmd/cubexd/` 持久化链路及双核编译器中新增并对齐 `ForceGroupRules`（`DOMAIN`/`DOMAIN-SUFFIX`/`DOMAIN-KEYWORD`，支持 `direct`/`reject` 大小写规范化与尾点裁剪；`POST /api/v1/rules/overrides` 省略字段保留既有规则，传 `[]` 才清空）；Mihomo 规则按私网直连 → 用户覆写 → 广告拦截 → 国内与下载 CDN 直连 → 业务规则集与海外规则集（`google-gemini` 优先于通用 AI/Google，`huggingface` 走海外，`gfw`/`cn_not_domain` 置于 `builtinBizRules` 末尾避免遮蔽 14 个业务规则集）→ `cn_ip`/`GEOIP,CN,no-resolve` 编排；sing-box 同步支持 `ForceGroupRules` 路由与 DNS 规则并移除 `privacy-tracking` 对 `geosite:private` 的误拦。
* **有序 `nameserver-policy` 与 Layer 4 DNS 直连**：将 `internal/compiler/mihomo.go` `dns.nameserver-policy` 替换为保序 `orderedYAMLMap`（实现 `yaml.Marshaler` 输出 `yaml.MappingNode`），保证 Mihomo 首次命中语义按 `LAN/localhost` → 用户覆写（含 `ForceGroupRules`/`ForceProxyDomains`/`ForceDirectDomains`）→ `+.cn` → Layer 4 国内/CDN `rule-set:` → `rule-set:cn_domain` + `GameProxySuffixes` → 兜底 `rule-set:cn_not_domain_mrs`/`gfw_mrs` 输出；同步更新 `pruneUnusedMihomoRuleProviders` 兼容 `*orderedYAMLMap`，修复 `ForceGroupRules DIRECT` 与 `ForceProxyDomains`/`GamingLowLatency` 的 DNS 冲突，并在便携模式缺失 `cn_ip.mrs` 时安全回退 `GEOIP,CN,no-resolve`。
* **回归测试**：新增 `internal/ros/georules_test.go`、`internal/compiler/rule_order_test.go`、`cmd/cubexd/routes_sub_overrides_test.go` 并更新 `issue16_dns_test.go`/`mem_tier_pruner_test.go`，覆盖 URL 规范、小文件与 `cubex` 路径下载、6 层顺序、有序 `yaml.Node` DNS 策略、pruner 零悬空引用、sing-box 对齐及局部 POST 保留语义。
### 三机场 AI 主备方案 A 与热更新前置沙盒门禁上线（2026-12-29，仓库安全门禁脚本）
* **新增零硬编码安全热更新门禁脚本与单测**：新增 [scripts/cubex_safe_reload.py](scripts/cubex_safe_reload.py) 与脱敏单元测试 [scripts/tests/test_cubex_safe_reload.py](scripts/tests/test_cubex_safe_reload.py)（7/7 PASS）。所有主机、端口、路径、供应商隔离规则与故障演练阶段均通过 CLI 参数、环境变量或 `--policy <json>` 注入，无任何硬编码私有环境标识；提供静态红线校验（AI 组禁入 HK/CN/MO/RU/EEA/UK/CH、禁挂动态 `filter_keywords`/`filter_regex` 防 `SyncAllStrategyGroups` 静默覆盖）、隔离临时 Mihomo 端口逐节点真实出口/API 预检、多级断流故障切换演练（`--test-failover`）以及热更新后 `<10s` 生产验收与失败自动回滚。
### Antigravity 移出香港出口，恢复 Gemini & Antigravity 非港线路（2026-12-29，仅 Pi 5 现网 IR 配置，未改仓库运行代码）
* **改动**：Pi 5 现网 `Gemini & Antigravity` 策略组的 `proxies` 由 `["🥇 港线-ByWave固", "🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥉 AI-JMS固"]` 改为 `["🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥉 AI-JMS固"]`，移除香港出口，保留三机场 fallback 结构；经官方 `PUT /api/v1/config/ir` + `POST /api/v1/system/reload-config` 生效（重载 1500ms，`active_rules=1570`，`healthz=ok`）。同步规范化 `AI 专线` 的过期 `now` 为 `🥇 AI-Glados固`。`Telegram` 等其他组、1570 条规则、103 个节点与订阅未变。
* **原因**：2026-12-29 16:48 的 3ai-ha 修改将 `🥇 港线-ByWave固` 置于 `Gemini & Antigravity` 首位，Antigravity 对香港地区不可用，导致 `daily-cloudcode-pa.googleapis.com` / `aicode.googleapis.com` 等 Antigravity 流量经 `[bywave] CN丨香港01` 时显示“地区不受支持”。
* **验证**：Clash API 显示 `Gemini & Antigravity=Fallback now=🥇 AI-Glados固` → `[glados] JP-Fixed-02`；重载后日志确认 `daily-cloudcode-pa.googleapis.com`、`aicode.googleapis.com`、`antigravity.google`、`gemini.google.com` 均命中 `Gemini & Antigravity[[glados] JP-Fixed-02]`，经代理访问 `antigravity.google` / `gemini.google.com` 返回 200；IR 与修复前备份逐组 diff 仅上述两组变化。
* **回滚**：备份 `/opt/cubex/store/data/config.ir.json.bak-before-antigravity-nohk-20261229-185826` 与 `/opt/cubex/store/etc/config.yaml.bak-before-antigravity-nohk-20261229-185826`；恢复两份备份后 `POST /api/v1/system/reload-config` 即可回到 3ai-ha 配置（如需更早版本可用 `*.bak-before-3ai-ha-20261229-164822`）。
### 订阅超额不再剔除节点，改为非阻塞提醒（2026-12-25，分支 `fix/subscription-overquota-keep-nodes`）
* **改动**：移除 `internal/schema/groups.go`、`internal/compiler/mihomo.go`、`internal/compiler/singbox.go` 中 `TotalBytes > 0 && UsedBytes >= TotalBytes` 的订阅禁用条件；仅显式 `Enabled: false` 的订阅会被排除，其余节点过滤规则保持不变（`portable.go` 原本仅按 `Enabled` 排除）。新增 `internal/schema/quota.go` 提供 `IsOverQuota` / `OverQuotaSubscriptions` / 人类可读超额提醒文案；订阅刷新（手动/批量/00:00 自动同步）、批量导入、编辑链接与回滚在检测到已启用订阅超额时写入 `WARN` 级 `SUB_QUOTA` 日志（现有环形日志缓冲区/UI 日志可见）与标准日志；`/api/v1/system/status` 新增只读字段 `subscription_quota_warnings` 列出超额订阅 `id/name/used_bytes/total_bytes` 与提醒文案。未新增外部网络调用、凭据或依赖。
* **验证**：新增单测与随机属性测试 `internal/schema/quota_test.go`、`internal/compiler/overquota_test.go`（覆盖 Mihomo/sing-box 网关与便携输出中超额启用订阅全部节点保留、禁用订阅仍排除）、`cmd/cubexd/subscription_overquota_test.go`（单订阅/批量/边界超额保留节点并告警、状态接口字段）；`go vet ./...`、`GOOS=linux GOARCH=arm64 go vet ./...`、`go test -count=1 ./...` 全部通过；静态交叉编译 `dist/cubexd-linux-arm64-overquota`（ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped，v10.2.9）。
* **风险/回滚**：超额后订阅节点会继续使用，上游是否按量计费/限速由机场侧决定（Glados 当前为超额计费，2500GB 限速/3000GB 停用）；本改动只保留节点并提醒，不改变计费策略。回滚还原本次提交即可恢复旧行为。

### OpenCode（Go）流量改直连（2026-12-19，仅 Pi 5 现网 IR 配置，未改仓库运行代码）
* **改动**：Pi 5 现网 IR 规则 `rules[126]`（`domain_suffix opencode.ai`）目标由 `AI 专线` 改为 `DIRECT`，经官方 `PUT /api/v1/config/ir` + `POST /api/v1/system/reload-config` 生效（热重载 1546ms，`active_rules=1559`）；数据面 `config.yaml` 生成 `DOMAIN-SUFFIX,opencode.ai,DIRECT`（第 2847 行）。其余 1558 条规则、24 个分组与订阅未动。
* **动机与实测**：OpenCode（Go）API 经 CubeX 代理出口（Glados 机场）实测 `models.opencode.ai` 大 JSON 下载仅 ~31.5KB/s，导致 opencode 客户端 10s 拉取 models.dev 超时并反复重试；直连（en0，真实 DNS 104.18.11.66）鉴权接口 `/inference/go/v1/usage` 两个账号 key 均 200（1.0–2.7s），无 key 均 401，证明直连可用且 key 有效。改 DIRECT 后运行态验证：mihomo 日志 `opencode.ai:443 match DomainSuffix(opencode.ai) using DIRECT`，经 TUN 代理访问 `/usage` 带 key 均 200（0.89/0.99s），无 AI 专线残留命中；`healthz=ok`。
* **备份与回滚**：变更前备份 Pi 上 `/opt/cubex/store/data/config.ir.json.bak-opencode-direct-20261219-000240` 与 `/opt/cubex/store/etc/config.yaml.bak-opencode-direct-20261219-000240`；回滚=恢复两份备份文件后 `POST /api/v1/system/reload-config`（或经官方接口把该规则 target 改回 `AI 专线` 再重载）。含密原始文件不入库，仓库仅记录本条目。
* **风险**：重载会清空活动连接（既有行为，~1.5s）；若 OpenCode 直连出口（当前 111.18.4.229）未来被上游限制，可按上述回滚恢复走代理。
### 三机场订阅接入与默认动态择优（2026-12-18，仅现网 IR 配置，未改仓库运行代码）
* **第三机场 bywave 接入与节点状态**：Pi 5 现网订阅为 STT（26 节点）、glados（48 节点）、bywave（20 个 anytls 节点），共 94 个节点；bywave 已启用并识别全部 20 节点，当前健康检查 17/20 可用，3 个故障节点（`[bywave] CN丨香港家宽`、`[bywave] CN丨台湾01`、`[bywave] JP丨日本01`）由现有 mihomo URLTest 健康探测动态剔除/恢复，不固定节点名单；全部 20 节点自动进入 `🌐 国外流量`（91 节点三机场动态池，排除 Download 节点）。
* **默认三机场最快/稳定择优**：通过官方 `PUT /api/v1/config/ir` + `POST /api/v1/system/reload-config` 将通用组 `⚡ 延迟优选`、`Streaming`、`Google`、`Microsoft`、`GitHub & Docker`、`Telegram`、`Spotify` 的候选统一指向 `🌐 国外流量`，由既有 120s URLTest 健康探测在 STT/glados/bywave 三机场中自动选延迟最低的健康节点（`YouTube`/`Netflix & 流媒体`/`Steam 游戏` 延续 `Streaming` 别名）；未新增并行调度器或固定名单。
* **专用策略保持**：`AI 专线`/`Gemini & Antigravity` 保持 Glados，`Download` 保持 `["🔻 下载-STT", "🧚 下载-Glados"]` fallback（当前 STT 组健康探测失败时由既有 fallback 机制选 `🧚 下载-Glados`），`Twitter (X)`/`Instagram & Meta` 保持 Glados 4 节点固定池，`🎯 国内流量`/Apple 保持直连。
* **自动更新实测与回滚**：实际触发 bywave 订阅更新返回 HTTP 410 Gone（首次导入拉取成功、再次拉取被上游拒绝），已关闭该订阅自动更新（`auto_update=false`），保留已缓存 20 节点参与动态择优；该订阅 `last_status=error`/HTTP 410 为上游真实现状。备份 `/opt/cubex/store/data/config.ir.json.bak-before-3airport-20261218-233208` 与 `/opt/cubex/store/etc/config.yaml.bak-before-3airport-20261218-233208`；验证：热重载 1496ms、`active_rules=1559`、`restored_groups=7`、`healthz=ok`，独立 diff 断言仅 7 个通用组与 bywave 自动更新/错误状态变化，规则/专用组/订阅未被改写；运行态 `🌐 国外流量` 选中 `[bywave] CN丨香港01`/`[bywave] CN丨香港03`（64–66ms），Google 204 与代理请求正常；回滚恢复上述两份备份并 `POST /api/v1/system/reload-config`。
### Pi 5 现网分流策略与面板 ACL 改动备份（2026-12-18，仅现网 IR/宿主配置，未改仓库运行代码）
* **X / Instagram / Meta 视频稳定出口（复用现有 IR `fallback` + 显式固定节点池）**：Pi 5 现网 `Twitter (X)` 由 `urltest`（`🧚 代理-Glados`/`🔻 下载-STT` 每 120s 重选）改为 `fallback`；新增自定义组 `Instagram & Meta`（同为 `fallback`）；12 条既有 Meta/Instagram 规则目标由 `⚡ 延迟优选` 改为 `Instagram & Meta`，新增 `threads.net`/`threads.com`/`meta.com` 3 条规则指向该组；其余 1544 条规则、`Download`/`AI 专线`/Apple 直连/`⚡ 延迟优选` 保持。两组显式固定节点池顺序为 `["[glados] TLS-T1-3", "[glados] TW-Fixed-03", "[glados] Fast-B2-3", "[glados] TW-Balancer-04"]`（主节点 `TLS-T1-3`，其余故障顺位；不设 `filter_keywords` 以免同步重排主节点）。节点池演进：初版纳入 STT 台湾节点后探活间歇失败导致 fallback 每分钟切换，已排除；改为 `TW-Fixed` 三节点后虽不切换，但 X 视频 CDN 实测仅 53–279 KB/s 仍卡顿；用独立 mihomo 实例对 30 个候选节点实测同一 `video.twimg.com` 720p 分片，`[glados] TLS-T1-3` 达 501–559 KB/s 且无探活失败，故提升为主节点。
* **面板误切标准模式后的恢复与视频吞吐验证**：22:16 面板触发标准完整策略组切换（`minimal_groups` 关闭），策略被重建为 49 组且 `Twitter (X)` 被标准预设覆盖回 90 节点 `urltest`，换节点卡顿复现；22:22 用官方 API 重放 `after` 快照并设回 `meta.minimal_groups=true` 恢复 24 组/1559 规则；22:34–22:36 将两组改为显式 4 节点固定池并把 `now` 固定到 `[glados] TLS-T1-3`。随后生产代理实测 `video.twimg.com` 720p 分片 1 MiB 下载两次为 `511712 B/s`/`512146 B/s`（约 4.1 Mbps，修复前 TW-Fixed-03 为 53–279 KB/s），运行态两组 `fallback`/`now=[glados] TLS-T1-3`，4 节点 `alive=true` 无 0 延迟，`healthz=ok`、Google 204/百度 200、重载后无新增告警。面板注意：不要点击「极简分组 · 已开启」或「恢复默认策略 (14个)」，否则会复现标准模式覆盖；误切时按 `docs/backups/pi5-20261218/README.md` 重放 `after` 快照即可恢复。
* **离线备份入库（脱敏，可回滚/重放）**：新增 `docs/backups/pi5-20261218/`，保存改动前后策略快照（仅 `groups` + `rules`，23 组/1556 规则 → 24 组/1559 规则）与面板 nftables 前后快照及回退说明；因 `config.ir.json` 含订阅访问口令与节点凭据，原始含密文件不入库，回滚通过官方 `PUT /api/v1/config/ir` + `POST /api/v1/system/reload-config` 合并快照完成。
* **Pi 面板访问防火墙备份**：`/etc/nftables.d/vlan-pilot.nft` 的 `cubex_panel_clients` 链接入 LAN 放行（`wan0`/`wlan0` 来源 `192.168.0.0/24`）并保留 `proxy20` 管理员白名单；备份前/后完整文件在 `docs/backups/pi5-20261218/vlan-pilot.{before,after}.nft`，未改动转发/NAT/DNS/TUN 规则。
* **验证与回滚**：第一轮本地自检：策略快照与 Pi 备份/现网页逐字段比对及规范哈希对齐，合并快照后用 Go 双核编译器（`schema.SyncAllStrategyGroups` + `compiler.BuildMihomo` + `compiler.BuildSingBox`）验证回滚前后两态均通过；nftables 快照 `nft -c -f` 校验通过且哈希与 Pi 一致。第二轮独立复核：本地小模型 `grunt` 只读复跑 JSON 结构与差异断言、敏感词扫描、4 个快照文件哈希与 `git diff` 检查，返回 `passed=true`（0 issues）；后续 4 节点固定池快照更新后再次只读复核返回 `passed=true`。第三轮 Pi 真机验收：按备份文档实际执行 `before` 回滚 → `after` 重放（每次热重载 ~0.5–1.5s，`status=ok`），回滚后 23 组/1556 规则、`Twitter (X)=urltest/auto`、健康与代理访问正常；重放当前 `after` 后 `minimal_groups=true`、24 组/1559 规则、两组 `fallback` 固定 4 节点且 `now=[glados] TLS-T1-3`，健康探活 `alive=true` 无 0 延迟，生产代理下载 1 MiB `video.twimg.com` 720p 分片两次 511–512 KB/s，`healthz=ok`、Google 204/百度 200/X/Instagram/Meta/Threads 正常、无新增错误日志。风险/回滚：备份只覆盖策略层与 nft 文件，恢复策略后节点仍由 Pi 订阅同步维护；本改动仅存在 Pi 现网，不改变新装默认配置与发版二进制；如需回退使用 `docs/backups/pi5-20261218/README.md` 的 `before` 快照，nft 回退会恢复面板仅允许 `.207`/VLAN 管理员的旧限制（当前 Mac 将无法访问面板）；恢复前已留 Pi 备份 `/root/config.ir.json.bak-x-ig-20261218-214034`、`/root/config.ir.json.bak-rollback-drill-20261218-215250`、`/root/config.ir.json.bak-x-ig-fix-20261218-215741`、`/root/config.ir.json.bak-before-minimal-restore-20261218-222205`、`/root/config.ir.json.bak-before-fast-x-20261218-223437`、`/root/config.ir.json.bak-before-explicit-pool-20261218-223639` 及对应 `config.yaml` 备份。

---

## [v10.2.9] - 2026-12-18
### 本版更新重点
* **基于上游 v10.2.8 的个人 fork 正式发布版**：完整保留既有的树莓派 5 × UniFi UCG Max 优化（Apple 直连、核心组排除 Download、DNS 缓存 4096、规则/策略优化、默认引擎 mihomo、Pi 监控与安全修复）及上游 v10.2.8 的 RouterOS 非标端口协议自适应、v10.2.7~v10.2.8 宿主联动/双核防断网/跨 VLAN 设备发现能力，并将正式版本号统一推进至 `v10.2.9`（与上游已发布的 `v10.2.8` 隔离，避免标签冲突）。
* **正式发布脚本适配个人 fork**：`scripts/publish_release.py` 与 `scripts/enforce_10_version_retention.py` 不再硬编码上游仓库，优先读取 `CUBEX_RELEASE_REPO`/`GITHUB_REPOSITORY` 或 `origin` 远程地址；Release 正文自动从 `CHANGELOG.md` 当前版本提取更新重点；修复非 Windows 环境 `curl.exe` 不可用问题；未配置 Docker Hub Token 时跳过 Docker Hub 前置校验，保持 GHCR/fork 发布链路可用；`scripts/bump_version.py` 适配架构拆分后的 `internal/ros/device_runtime.go` 版本号同步与一致性校验，新增随机属性测试 `scripts/tests/test_bump_version_property.py`。
* **新增 CI/CD 与本地小模型验证链路**：新增 `.github/workflows/ci.yml`（Go vet/test/race、前端构建预压缩、安装器一致性、Python 测试、全栈健康审计与本地小模型复核 job），新增 `scripts/local_model_verify.py`（OpenAI-compatible 本地小模型复核器，支持环境变量或 OpenCode 本地 provider 自动发现、严格 JSON 裁决、失败闭合），新增 `scripts/ci_local.sh` 本地 CI 入口并把本地小模型复核接入 `scripts/package_release.sh`（`--require` 强制门禁）；GitHub Actions 侧通过 `LOCAL_MODEL_BASE_URL`/`LOCAL_MODEL_API_KEY` secrets 与 `LOCAL_MODEL_RUNNER`/`LOCAL_MODEL_NAME` vars 配置，未配置时仅跳过模型步骤而不影响确定性 CI 门禁；本地 release 流程实际调用本地 Qwen 完成复核。
* **发布脚本与工作流 fork 化**：`docker-publish.yml` 的镜像元数据 source 指向当前仓库，`release-assets.yml` 改为从 GHCR 拉取当前仓库的多架构镜像基础层后再生成大型离线归档；正式发布产物按仓库既有 17 项资产规范生成并执行脱敏/大小/版本审计（Windows 产物继续禁止）。
* **本版验证与发布记录**：本地自检 `go vet ./...`、`go test -count=1 ./...`、全量 Python 测试（含 `test_bump_version_property.py` 随机属性测试）、`build_installers.py --check`、`audit_codebase_health.py` 17/17 全绿；`scripts/ci_local.sh` 生成证据报告并调用本地 Qwen4-35B-A3B 复核返回 `passed=true`；`CUBEX_SKIP_HEALTH_AUDIT=1 SKIP_RETENTION=1 bash scripts/package_release.sh` 生成 17 项发布资产（三组独立 `cubexd` 二进制、三架构 Linux zip、双架构 Docker/ROS OCI 归档、fnOS `.fpk`、iStoreOS `.run`、`install.sh`、`setup-routeros-v7.rsc`、`SHA256SUMS`），`audit_release_artifacts.py --expected-version v10.2.9 --size-gate` 全部通过（0 敏感/0 凭证/0 订阅/0 x86-64-v3/v4/版本 100% 对齐，大小门禁全 PASS），双份 `SHA256SUMS` 校验通过，本地小模型对发布证据复核返回 `passed=true`。真实设备验收：通过官方 `scripts/systemd/upgrade-controller.sh` 将 v10.2.9 arm64 产物（sha256 `7ba466c52e6025c3c926ea744307934d937bf1db39831f67b5e9131c66710a90`，含 PR #13 Linux CI 修复）零中断交接至 Pi 5，控制器 PID `2880201 -> 2887300`，交接时核心 mihomo PID `2872177` 保持运行（该 PID 为 00:00:59 订阅自动更新热重载后的核心；本次 handoff 明确 `Transferred control of live mihomo PID 2872177` 且 `Inherited live mihomo`）；`healthz=ok`、`/api/v1/system/status` 显示 `version=v10.2.9`、`core_ready=true`、`tun_ready=true`、72 节点、`/api/v1/system/capabilities` 双核二进制均 ready、Google 204 与百度 200 正常；备份 `/root/cubexd-before-v1029`（旧版 v10.2.8）与 `/root/cubexd-before-v1029-ci-fix`（首版 v10.2.9），Pi 配置未做人工改写。风险/回滚：本地发布构建已执行脱敏/大小/版本三重审计；如需回滚可部署 `/root/cubexd-before-v1029`（v10.2.8）或备份分支 `backup/pre-upstream-sync-590b2b4`；未配置 Docker Hub 凭据时 Docker Hub 同步/校验自动跳过，镜像由 GHCR 工作流发布。

### CI 稳定性修复（PR #13）
* **稳定 CI 首跑暴露的三个环境敏感测试失败（Linux runner 与 macOS 差异）**：
  - `internal/device`：`GetDevices` 第 3 步 `/proc/net/arp` 与第 4 步 Clash 活跃链路合入新设备时补齐 `maxDiscoveredHosts`（512）封顶，避免 Linux 存在 `/proc/net/arp` 时发现设备数溢出到 513；补充随机属性测试 `TestPropertyGetDevicesBoundedByMaxDiscoveredHosts`。
  - `internal/netenv`：`FindHostBinary` 调整显式 `extraDirs` 优先于 `/usr/sbin` 等标准兜底目录（PATH 仍最优先），使 `TestV1016_FindHostBinaryAndDoctorZeroNodesCheck` 在 Linux 安装了真实 `nft` 时仍命中测试目录；补充随机属性测试 `TestPropertyFindHostBinaryPrefersExtraDirs`。
  - `internal/dataplane` / `internal/lifecycle`：新增跨包测试注入缝 `SetFindNftBinaryFuncForTest`，`TestV1019_FastPathDegradeChineseAndIdempotent` 确定性模拟「nft 未找到」分支，不再依赖宿主是否安装 `nft`。
* 验证：`go vet ./...`、`go test -count=1 ./internal/device ./internal/diagnostics ./internal/lifecycle` 本地通过，PR CI（ubuntu-latest，go 1.26）全绿。风险/回滚：仅调整发现设备总数封顶与额外目录优先级，无配置/协议变更；如需回滚还原本次提交即可。


---

## [v10.2.8] - 2026-12-17
### 本版更新重点
* **RouterOS REST API 自定义非标端口协议自适应与三端统一**：统一 `ros` / `host` / `deployer` 三端协议判定（`22` 端口明确拒绝、`80` 走 `http`、`443` 走 `https`、非标端口短超时自动识别并持久化记录，失败不覆写已有有效配置），彻底解决自定义 HTTP 端口预检通过但联动报 HTTPS 错误的问题。
* **RouterOS v7.21~v7.25+ `.rsc` 一键脚本动态 `:parse` 双轨兼容**：`setup-routeros-v7.rsc` 将容器新旧参数改为运行时 `:parse` 动态兼容，消除新版固件 `/import` 静态预解析报错；`/container` 内存限制字段支持跨版本优雅降级而不阻断核心路由下发。
* **双核切换零断网前置熔断与二进制统一寻址**：停旧核前硬校验目标内核二进制完整性及 ELF 架构（扩展 `<exeDir>/../bin` 自动寻址），缺失或不兼容时保持健康旧核零中断运行并给出精准中文修复引导；补齐 `/api/v1/system/capabilities` 双核就绪检测与前端告警。
### 合并上游 v10.2.8（保留个人 fork 优化）
* **上游同步**：将 `upstream/main`（v10.2.8）合并到个人分支，保留 fork 已有架构拆分（`internal/ros` facade/deviceRuntime/restTransport/routingModule、`internal/host` HostLink 适配器、`internal/failover` 等）与既有优化（Apple 直连、核心组排除 Download、DNS 缓存 4096、规则/策略优化、默认引擎 mihomo、Pi 5 监控与安全修复）；上游官方修复按 fork 模块移植而非回退重构：单独补 `internal/ros/scheme.go` 端口协议自适应与 `restTransport` scheme fallback/持久化，`internal/host` RouterOS 探测/保存 scheme 与 `PreserveHostDHCP`，`internal/engine` 二进制统一寻址与切换前预检、watchdog 上游全灭抑制轮切与 EWMA 跨区逃生回调，以及 `routes_ha`/`routes_core`/`routes_v994` 的 v10.2.7/v10.2.8 路由与探测能力。
* **验证与三轮审核**：第一轮本地自检：前端 `npm run build` 生产构建并 `scripts/precompress_dist.py` 预压缩嵌入 `cmd/cubexd/dist`；`go test -count=1 ./...` 全包通过（含上游新增 `scheme_test.go`、`routes_v1027_features_test.go`、`routes_v1028_test.go`、`v1027_cross_vlan_test.go`、`v1027_preserve_dhcp_test.go` 等及新增随机属性测试 `TestPropertyROSSchemeCandidatesAndURLInvariants`）；`go test -race -count=1 ./...`、`go vet ./...` 全过；`PYTHONPATH=/tmp/cubex-test-deps python3 -m unittest discover -s scripts/tests` 35 项通过（Pillow 仅用于 fnOS fpk 测试）；`python3 scripts/build_installers.py --check` 通过；`python3 scripts/audit_codebase_health.py` 17/17 全绿 0 告警；`python3 scripts/compile_linux.py` 编译三架构 `dist/cubexd-linux-*` 与 `dist/cubex-linux-*` 并刷新双份 `SHA256SUMS`（`shasum -a 256 -c dist/SHA256SUMS` 与根目录清单均通过，arm64 新产物 sha256 `0ffe391517bffca887cbcbe92c32ac5c8dfb98ac4df35a5aa214f03c68fdc352`）。第二轮独立复核：本地 `grunt` 小模型只读复跑关键测试/竞态/vet/安装器一致性/校验和/静态契约检查并逐项 PASS，无残留冲突标记。第三轮 Pi 5 真机零中断验收：通过官方 `scripts/systemd/upgrade-controller.sh` 交接，控制器 PID `2856825 -> 2869579`，核心 mihomo PID `2852804` 全程未变、`healthz=ok`、`/api/v1/system/overview` 显示 `panel_curr_version=v10.2.8`、`/api/v1/system/status` `core_ready=true`/`tun_ready=true`/75 节点、`/api/v1/system/capabilities` 双核二进制 `ready=true`、前端嵌入资源 `main-BIjq6xf2.js.gz` 正常返回、`config.ir.json`（`803e21c8...`）与 `config.yaml`（`39d4cb03...`）哈希未变（`cache-size: 4096`/Download 隔离/AI Glados 链/Apple 直连保持）、Google 204 与百度 200 正常、无新增 ERROR/FATAL；执行回滚演练：切回旧版 v10.2.7（PID `2869579 -> 2869917`，健康与版本校验通过）后再零中断部署本版（PID `2869917 -> 2870024`，mihomo PID 仍 `2852804`，final health ok，旧 `.next` 已清理）。备份：Pi `/root/cubexd-before-v1028-20261217-235604`、`/root/config.ir.json.before-v1028`、`/root/config.yaml.before-v1028`；Git 合并前分支 `backup/pre-upstream-sync-590b2b4`。风险/回滚：已删/改动行为均来自上游官方修复并在 fork 现有模块逐项移植；如需回滚可恢复 `backup/pre-upstream-sync-590b2b4` 并重新部署旧二进制 v10.2.7，配置未改写无需还原。

---

## [v10.2.7] - 2026-12-17
### 编译器级优化：核心组排除下载节点、高内存 DNS 缓存提升并上线 Pi 5
* **核心组支持排除关键字（复用现有过滤实现）**：`internal/schema/groups.go` 的极简核心模式在构建 `🌐 国外流量` 节点池时遵循该组既有 `exclude_keywords`，直接复用项目成熟的 `FilterNodesByKeywordsWithExclude`（`logic=ALL` + `ExcludeKeywords`）语义，未另写匹配函数；Pi 现网设置 `exclude_keywords=["Download"]` 后核心组由 75 节点收敛为 72 节点，3 个 `[glados] Download-01/02/03` 仅保留在 `🧚 下载-Glados` 专用下载组（`Download` fallback 仍为 STT 优先 → Glados 专用下载）。新增随机属性测试 `TestMinimalCoreOverseasExcludeKeywordsProperty`、单测 `TestMinimalCoreExcludesDedicatedDownloadNodes` 以及双核编译集成测试 `TestMinimalCoreExcludeKeywordsDualEngine`（Mihomo/sing-box 组内容均校验）。
* **审计修复 Apple 直连组归一化回归**：复核发现 `normalizeURLTestGroups` 对直接组提前 `continue` 会跳过 URLTest 池的 `DIRECT` 去竞争逻辑（影响 `🎯 国内流量`/`Apple 服务` 的 urltest 配置），已改为仅对 `select` 直接组保留手动选择，其余类型继续走原有 URLTest 清理；新增随机属性测试 `TestDirectGroupNormalizationProperty` 与单测 `TestDirectGroupURLTestCleansDirectFromPool` 覆盖该回归。
* **高内存档 DNS 缓存提升**：`internal/compiler/mem_tier.go` 将 high 档（内存 >=2048MiB）的 Mihomo `cache-size` 与 sing-box `cache_capacity` 从 2048 提升到 4096（Pi 8GB 生效，单条缓存内存开销很小），同步更新 `TestBatch2_MemoryTierProfilesAndDualCoreSizing` 并补充 8192MiB 档位断言。
* **Pi 5 真机部署与验收**：使用项目官方 `python3 scripts/compile_linux.py` 刷新全部 Linux 预编译产物与 `SHA256SUMS`，再通过官方 `scripts/systemd/upgrade-controller.sh` 完成零停机交接，最终发布 `v10.2.7`：MainPID `1837537 → 2846677 → 2850410 → 2852630 → 2856825`，部署 `dist/cubexd-linux-arm64` sha256 `0ea4f0b14108313e31bd38401b1d41a56ea706c8332524b9923d06f843a7effb`，`/api/v1/system/overview` 显示 `panel_curr_version=v10.2.7`、`healthz=ok`、`core_ready=true`、`tun_ready=true`；配置写入 `exclude_keywords=["Download"]` 并热重载（`active_rules=1556`），实测线上 `config.yaml`：`🌐 国外流量` 72 节点无 Download、`🧚 下载-Glados` 3 节点、`dns.cache-size=4096`、规则组/路由正常（AI 走 Glados 链、Download 走 STT 优先、Apple 直连），重载后无新增节点错误。备份：旧二进制 `/root/cubexd-before-opt-20261217-230704`（原始）、`/root/cubexd-before-refactor-20261217-231440`、`/root/cubexd-before-audit-20261217-231914` 与本轮发布前备份 `/root/cubexd-before-v1027-20261217-232746`，配置 `/opt/cubex/store/data/config.ir.json.bak-audit-20261217-231924` 与 `/opt/cubex/store/etc/config.yaml.bak-audit-20261217-231924`（另有此前 `-corefilter-20261217-230714` 备份）；回滚可用 `upgrade-controller.sh` 部署对应旧二进制并恢复上述配置后重载。
* **验证与修改复核**：第一轮本地 `go test -count=1 ./...` 全包通过、`go test -race -count=1 ./internal/schema ./internal/compiler` 通过、`go vet ./...` 无告警；第二轮本地 grunt 独立复跑全量回归/竞态/vet 全部通过，并在重构去重后再次复核；第三轮 Pi 真机交接、热重载与线上配置核对通过。最终再复审：小模型 grunt 独立核对全量测试、竞态、vet、JSON 合法性、双份 SHA256SUMS 与新测试文件全部通过；大模型逐行复核全部 diff（含 `normalizeURLTestGroups` 回归修复、核心组复用既有过滤实现、双核 Apple fallback、默认配置与 CHANGELOG）未发现剩余问题。主动复核后保留项目原有成熟实现：核心排除复用既有 `FilterNodesByKeywordsWithExclude`、规则补齐仅从官方 MetaCubeX 源补缺失文件、构建与交接均走仓库脚本、配置全部走官方 IR API。未改动项：`lazy=false`、`tolerance=0` 与 `log_level=info` 因 `lazy` 可能影响首次请求/故障发现、`tolerance=0` 是既有最小延迟策略且日志被诊断链路依赖，本轮保持原样。
### Pi 5 现网速度与稳定性优化（健康探测去重、HTTPS 巡检、STT 冗余）
* **健康探测负载收敛**：现网 22 个 `lazy=false` 测速组每周期对 75 个去重节点重复发起 240 次探测；将 `🧚 AI-Glados`、`⚡ 延迟优选` 改为 `🧚 代理-Glados` 的单成员别名，`YouTube`/`Netflix & 流媒体`/`Steam 游戏` 改为 `Streaming` 别名（清除其过滤关键字避免同步时被展开），保留 `🧚 代理-Glados`(45)、`🔻 下载-STT`(27)、`🧚 下载-Glados`(3)、`🌐 国外流量`(75) 为唯一直连测速池；每周期节点探测由 **240 次/分钟降至 75 次/分钟（-68.75%）**，单成员包装组与固定业务组巡检周期设为 300s，主池 120s，Download 回退组 60s。
* **测速地址改 HTTPS**：全部组 `url` 由 `http://www.gstatic.com/generate_204` 改为 `https://www.gstatic.com/generate_204`，消除 Mihomo 每分钟反复告警及 HTTP 被劫持导致的 `EOF` 误判/抖动。
* **非 AI 业务增加 STT 冗余**：`Spotify`、`Telegram`、`Twitter (X)`、`⚡ 延迟优选` 由单 Glados 节点改为 `[🧚 代理-Glados, 🔻 下载-STT]` urltest（STT 可随意使用，Glados/STT 互备），AI 链路 `AI 专线 → 🧚 AI-Glados → 🧚 代理-Glados` 与 `Gemini & Antigravity → AI 专线` 保持纯 Glados、零 STT/下载节点；`Download` 仍为 `fallback` STT 优先→Glados 专用下载。
* **主机基线核查**：Pi 5 内核已启用 BBR + fq（`tcp_congestion_control=bbr`、`default_qdisc=fq`、TCP 缓冲 32MB），wan0 2.5Gb/s Full Duplex、累计丢包 5/6.8 亿、温度 39.5°C、`throttled=0x0`、可用内存 7.45GB、磁盘余量 213GB、systemd 无失败单元；无需改动主机网络参数。`tun_stack=gvisor` 保持不改（仓库记录 `system` 栈配 `auto-redirect=false` 无法终结 TUN TCP）。
* **验证与回滚**：Pi 热重载成功（`active_rules=1556`、`elapsed_ms≈1527`、`healthz=ok`、`core_ready/tun_ready=true`），重载后 5 分钟无 HTTP 巡检告警/节点错误；实测 `openai/claude` 仍走 `AI 专线[[glados]]`、`gemini.google.com` 走 `google_gemini_mrs → Gemini & Antigravity[[glados]]`、`download.pytorch.org` 走 `Download[[STT]]`、`apple.com` 直连；空闲 Mihomo CPU 从 65s 采样 2.66% 降至 2.03%，高频下载后进程 CPU 回落到 ~0%。备份：`/opt/cubex/store/data/config.ir.json.bak-perf-20261217-225015`、`config.ir.json.bak-perf2-20261217-225629` 及对应 `/opt/cubex/store/etc/config.yaml.bak-perf-*`。风险/后续：`lazy=false`、`tolerance=0`、核心 `🌐 国外流量` 75 节点探测与 DNS cache-size 仍由编译器固定，如需进一步降探测/加容差或严格排除核心组 Download 节点需改代码并重新部署；当前仅数据层已生效。
### Pi 5 现网规则与策略优化（基于官方 44 套规则库）
* **官方规则覆盖补齐**：现网 `/opt/cubex/store/etc/rules` 缺少 `google-gemini.mrs/.srs` 与 `google-deepmind.mrs/.srs`，导致官方 44 套规则仅 42 套生效；已从 MetaCubeX meta-rules-dat 官方源补齐 4 个规则文件并重载，现 38 套 MRS + 6 套国内生态（由 `cn_domain.mrs` 等价覆盖）全部覆盖 44 套，Gemini/AI Studio/Antigravity 命中 `google_gemini_mrs`/`google_deepmind_mrs` 走 `Gemini & Antigravity → AI 专线`。
* **AI 专线收敛为 Glados 专用**：删除 `🛟 AI-STT`，`AI 专线` 仅保留 `🧚 AI-Glados`（45 个 Glados 普通节点，过滤 `Download` 专用下载节点，零 STT 叶子节点）；`Gemini & Antigravity` 指向 `AI 专线`。原规则中误指向 `AI 专线` 的 Twitter/X、TikTok、Tesla/SpaceX/Starlink、Glados 官网等非 AI 规则已改回对应业务组（`Twitter (X)`/`🌐 国外流量`/`⚡ 延迟优选`），Gemini/DeepMind 域名的 `Google` 目标统一改为 `Gemini & Antigravity`。
* **下载与 Glados 专用下载节点隔离**：新增 `🧚 下载-Glados`（仅 `[glados] Download-01/02/03`，AND 过滤 `[glados]`+`Download`）；`🧚 代理-Glados`、`🧚 AI-Glados`、`⚡ 延迟优选` 的过滤器排除 `Download` 节点；`Download` 组改为 `fallback`，顺序 `🔻 下载-STT` → `🧚 下载-Glados`，下载优先 STT，仅在 STT 不可用时回退 Glados 专用下载链接。
* **规则去重与冲突清理**：现网 IR 规则由 1780 条精简为 1556 条，消除 224 条重复/被遮蔽规则及 70 组同域名多目标冲突（Microsoft/GitHub/Apple/Streaming/Download 等按业务归属统一）；Apple 服务与 Apple 官方服务组均收敛为仅 `DIRECT`，Apple 规则全部直连。保留原规则中非冲突的唯一域名规则不变。
* **验证与回滚**：备份在 Pi `/opt/cubex/store/data/config.ir.json.bak-opt-20261217-223717` 与 `/opt/cubex/store/etc/config.yaml.bak-opt-20261217-223717`；本地 Go 编译器对优化后 IR 双核（Mihomo/sing-box）编译通过；Pi 热重载成功（`active_rules=1556`、`core_ready=true`、`tun_ready=true`），实测 `openai/claude` 走 `AI 专线[[glados]]`、`gemini.google.com` 命中 `google_gemini_mrs` 走 `Gemini & Antigravity[[glados]]`、`download.pytorch.org/hf.co` 走 `Download[[STT]]`、Apple 直连；`Download` 组 `type=Fallback now=🔻 下载-STT`。已知限制：因 CubeX 内置业务规则优先于用户规则，`huggingface.co`/`civitai.com`（AI 规则）与 `drive.google.com`、`objects.githubusercontent.com`（Google/GitHub MRS）仍先命中各自业务组而非 `Download` 组；`🌐 国外流量` 核心组仍含全部 75 节点（含 3 个 Glados Download 节点），如要在核心组也严格排除需代码层支持。风险：上述行为依赖现网自定义组名与过滤关键字，订阅更新后由 `SyncAllStrategyGroups` 自动重算；CubeX 重装/升级若覆盖 `/opt/cubex/store/etc/rules` 需复查补齐的 4 个 Gemini/DeepMind 规则文件。
### Apple 服务改回默认直连
* **Apple 服务策略组默认 DIRECT**：`internal/schema/groups.go` 将「Apple 服务」与「🎯 国内流量」统一按默认直连策略组处理（`select` + `DIRECT` 置首并保留手动切换能力），不再在自动测速池里走代理链路；同步更新 `packaging/defaults/data/config.ir.json` 默认策略组为 `select/now=DIRECT`。
* **双核编译器直连兜底**：`internal/compiler/mihomo.go` 与 `internal/compiler/singbox.go` 保证 Apple 服务组 `DIRECT` 置首，并在极简策略组/缺失该组时把 Apple 规则显式落到 `DIRECT`（含 MRS/SRS 与基础域名后缀），确保 `apple.com`、`icloud.com`、`aaplimg.com`、`itunes.com` 不走代理。
* **验证与回滚**：扩展 `TestAutoSwitchGroupNormalizationProperty` 与 `TestSyncAllStrategyGroupsAutoSwitchInvariant` 属性测试，新增 `TestAppleServiceDefaultsToDirectInBothEngines` 覆盖标准/极简两种模式的 Mihomo 与 sing-box 编译结果；本地 `go test ./...` 全量通过，后续 Pi 5 现网重载已实测 Apple `apple.com.cn` 直连（详见后续优化记录）。回滚点：还原上述文件与默认配置即可恢复原 urltest 行为。
### 架构收敛 Phase 1：移除未接入数据面的模拟/占位层
* **删除模拟数据面包与前端死代码**：移除 `internal/{qos,bidirheartbeat,affinity,splice,sentinel,healing,happyeyeballs}` 及 `host/netstack/dnsradar/diagnostics/device/security/perf` 中未接入真实数据面的模拟/占位管理器（FastTrack、FlowOffload、BPF/XDP、ShadowAuditor、Multi-WAN Binding、AdaptiveSlicing、MicroQoS、MultiPath、PMTU、UDPRacing、WiFiQoS、QUICMigration/Passthrough、MultiWANRacing、JitterRadar、ECS/PrivacyMesh/DNSPrefetch、StreamingProbe、RootCause、DeviceQoS/IoTGuard、LANGuardian/ZeroTrust、MemoryConntrack 等），同时移除对应后端 manager 字段、初始化、后台回调与测试。
* **路由与前端接口契约收敛**：删除 86 条模拟模块专属路由及失去调用方的孤儿路由（`/api/v1/chaos/drill`、`/api/v1/dns/radar/probe`、`/api/v1/network/bbr/optimize`、`/api/v1/network/topology/refresh`、`/api/v1/system/memory-conntrack/status`、`/api/v1/system/memory/reclaim`、`/api/v1/system/conntrack/flush`）与处理器；删除 `web/src/App.vue` 中约 2,900 行对应模拟功能死代码及挂载调用，重新构建并预压缩 `cmd/cubexd/dist` 嵌入资源。保留真实核心链（schema IR、双核 compiler、engine supervisor、probe/Clash API、ROS/iKuai/OpenWrt/UniFi 宿主适配与监控）不变。
* **审计脚本跨平台修复**：`scripts/audit_codebase_health.py` 原先硬编码 `npm.cmd`，在 macOS/POSIX 会先清空 `cmd/cubexd/dist` 再构建失败；改为按平台选择 `npm`/`npm.cmd`，新增 `scripts/tests/test_audit_codebase_health.py` 随机化属性测试覆盖平台命令选择不变量。
* **第二轮复核回补行为细节**：独立复核发现删除模拟模块后两处真实调用点收窄，已回补并加属性测试——`cmd/cubexd/v1010_features.go` 保留家庭场景 IoT 关键词/OUI 兜底分类（新增 `TestPropertyHouseholdLegacyIoTMatch` 覆盖随机关键词/OUI/TV-box 边界）；`cmd/cubexd/server.go` 的 IPv6 PD 漂移处理在 ROS 巡检时恢复即时 `EnsureFakeIPRoute("")` 调用。
* **验证与风险**：第一轮本地自检与第二轮独立复核复跑 `go build ./...`、`go test -count=1 ./...`、`go vet ./...`、`-race TestProperty` 10 包、Python 属性测试、Vite 生产构建/预压缩及 `python3 scripts/audit_codebase_health.py`（16 项通过、0 失败、1 项既有 unguarded goroutine 告警）全部通过。第三轮 Pi 5 真机验收：arm64 静态二进制 `c6f640ee9663a005537bc9a712e8085416f3eea98556f552adf627c88a74575d` 先在 `unshare -Urn` 隔离网络命名空间验证健康接口/前端资源 200、保留路由 200、已删路由 404；随后在 Pi 生产执行 stop/原子替换/start（`382ms`）并验证 `cubex.service` active、`sing-box` 运行、`core_ready=true`、`tun_ready=true`、69 节点/22 分组、嵌入前端 `main-ClSQPhYP.js` 提供 200 gzip 122942B、代理链路 Google 204/Baidu 200、监控三服务均 active；完成真实回滚演练（恢复旧二进制 `a0b3e007...`，切换 `354ms`，健康+代理正常）后重新部署新二进制（`379ms`）并复核通过。风险：已删除的模拟/孤儿 API 现返回 404，若外部脚本曾直接调用需回退；仓库 `dist/cubexd-linux-*` 为发版产物，本次未随架构收敛提交重编（Pi 已从当前源码重新交叉编译）；回滚备份 `/home/llll/cubex-backup-20261215-191749.tar.gz` 与 `/home/llll/cubexd-before-phase1-20261215` 均已验证可用。

### 遗留问题逐项收敛（安全/交接/监控/前端/发布产物）
* **双核零停机交接扩展至 sing-box**：`internal/engine/inherit_linux.go` 将仅支持 Mihomo 的继承逻辑泛化为 `InheritCore`，按 IR 活跃内核解析 `mihomo`/`sing-box` 二进制、日志管道与进程组并支持两者 `Handoff`；保留 `CUBEX_INHERIT_MIHOMO_PID` 兼容并增加 `CUBEX_INHERIT_CORE_PID`，成功交接后自动清理旧 `.next` 临时二进制。Linux/Pi 实测 `POST /api/v1/upgrade/panel` 多次零停机交接（含最终二进制回滚与再部署），sing-box 核心 PID `1542902` 全程未变、控制器 PID 正常切换、HTTP 200、69 节点/TUN/健康接口正常。
* **修复 `last_core_error` 旧 PID 噪声**：`internal/engine` 按活跃核心 PID 归因 stderr/stdout 诊断输出，忽略旧进程排空日志，并在新核心就绪/交接成功时清空错误与最近输出；`stopCurrentCoreWithGrace` 退出时同步清空活跃 PID 边界。新增随机化属性测试 `TestPropertyStaleCoreLogsDoNotOverwriteError`。
* **安全雷达/WebRTC 去除伪实测**：移除 `internal/webrtc` 中硬编码回退 IP 与伪造延迟，改为真实本地 DNS/STUN 探测并按实际隔离结果判定；无实测证据时明确标注“配置校验/未实测”，不再默认宣称 100% 零泄露；`internal/security` 的 Type65/ECS/DNS 回退/QUIC 改为诚实的配置校验口径，`AutoRemediateAll` 不再硬编码 100 分或宣称未实现的 ECS 剥离/STUN 100% 隔离，改为对加固后的配置重新审计计算分数并如实描述已应用项；新增属性测试 `TestPropertySecurityAuditHonestConfig`、`TestPropertyAutoRemediateHonestResult`。Pi 实测真实暴露 IPv6 开启与 2 个 STUN 目标解析到真实 IPv6 的安全告警（综合 90 分，不再伪造 PASS）。
* **后台 goroutine 统一 SafeGo**：`cmd/cubexd/handoff_linux.go` 与 `cmd/cubexd/routes_ha.go` 中 3 处原始 `go func()` 全部迁移到 `SafeGo`，健康审计 `cubexd+engine+deployer` 原始 goroutine 计数 0、告警归零。
* **监控单一源码（Pi 与仓库同步）**：将 Pi 生产 `pulse.py` 能力（LAN 模型接口探测、iPhone/ServerChan 通知、环境参数化）合并进 `scripts/netpulse/pulse.py`，新增参数化 `netdoctor.py`、`user_inventory.py` 及 `systemd/rp5-*` 单元模板与属性测试 `test_monitor_sync.py`；Pi 端 3 个脚本与 4 个 systemd 单元 SHA256 与仓库完全一致，验证 `rp5-netpulse.service`、`rp5-netdoctor.timer`、`rp5-netdoctor-users/service` 正常，继续复用既有 ServerChan→Bark 单通道凭据；README 仅保留文档示例地址（`192.0.2.x`），真实 Pi 参数留在本机 `/etc/rp5-netdoctor/monitor.env`。
* **前端死代码、挂载无效遥测与 provide 修复**：删除 `web/src/App.vue` 102 个无引用声明、21 个无组件消费的 provide 键、8 组无消费方的挂载拉取与状态；补回 RulesTab 实际调用但遗漏提供的 `autoRemediateSecurity` 与指南弹窗使用的 `activeMasterTab`；清理冗余空行，App.vue 由 20,668 行降至 11,131 行。新增 `scripts/tests/test_frontend_provide_contract.py` 静态/随机属性测试校验所有子组件 `app.*` 引用均在 provide 注册表中。同步删除随之失去调用方的 21 条后端孤儿路由/处理器与旧模块（`internal/dnsradar`、`internal/profile`、`internal/rules`、`internal/host/topology.go`、`internal/telemetry/timemachine.go`、`weekly_report.go`、`smart_ping.go`），并清理 `internal/ai` 中已无路由的聊天/动作代码（仅保留配置读写）及无生产调用的 `internal/engine/benchmark.go`、`internal/probe/nodescore.go`；测试同步改用 batch-add 接口，404 契约测试扩展到本轮全部 21 条已删路由。
* **Pi 残留模拟状态彻底清理**：归档 `/opt/cubex/store/data` 与旧布局 `/opt/cubex/data` 中 10 个旧模拟状态文件至 `/home/llll/cubex-obsolete-data-20261215.tar.gz`、`/home/llll/cubex-legacy-obsolete-data-20261215.tar.gz` 后从两处删除（旧布局会在单卷启动时 `copyMissingFiles` 重新复制缺失文件，故需同时清理）；最终二进制启动及多次 handoff 后确认文件不再生成。
* **发版预置二进制刷新**：运行 `scripts/compile_linux.py` 重编 `dist/cubexd-linux-{amd64,arm64,armv7}` 与 `dist/cubex-linux-*` 并更新 `dist/SHA256SUMS` 与根目录 `SHA256SUMS`，`sha256sum -c` 全部 OK，旧路由字符串不再残留，新前端资源已嵌入。
* **已删 API 外部依赖核查**：扫描 Pi 生产脚本、systemd 单元、`/usr/local/lib`、`/opt/scope-recall-watchdog`、`/home/llll`、crontab 与仓库 FE/CLI/scripts，未发现任何调用已删 86 + 21 条接口的外部消费者；保留 404 契约并由扩展后的 `api_alignment_test.go` 覆盖。
* **代码量进度与剩余差距（统一口径）**：对比基线 `d15f719`（Go 生产 87,165 行 + `web/src` 全部 35,607 行 = 122,772 行），当前 Go 生产 65,151 行、`web/src` 全部文件 23,510 行（其中 Vue `.vue` 20,541 行），同口径合计 88,661 行，下降约 27.8%；Go 生产代码已落入原定 60–68k 区间，总量仍未达到 60–68k。剩余大头为 ROS/iKuai/OpenWrt 宿主适配、双核编译器、订阅与引擎 supervisor 等真实功能代码，继续压缩需删除或重写真实功能，未在本轮擅自裁剪。
* **Phase 2 三轮验证**：第一轮 grunt 机械回归与第二轮独立复核（含增量复核）重跑 `go build ./...`、`go vet ./...`、`go test -count=1 ./...`、`-race TestProperty` 11 包、Python 监控/审计/前端契约测试、`scripts/audit_codebase_health.py`（17/17 通过、0 告警、0 失败，150 BE/125 FE/0 孤儿）全部通过；Linux arm64 交叉测试二进制在 Pi 上运行 `TestPropertyInheritedEngineSupport`、`TestHandoff*`、`TestRejectInvalidCoreHandoff` 等通过；`dist/SHA256SUMS` 与根目录 `SHA256SUMS` 全部校验 OK。第三轮 Pi 5 真机最终运行文件即仓库发版产物 `dist/cubexd-linux-arm64`（sha256 `f395a4c180951d000ac9d8f99c98d66167454983007eea9401e18af368c4c4c1`，已通过零停机 handoff 切换，sing-box 核心 PID `1542902` 未变、健康/TUN/69 节点/Google 204 正常、`.next` 已自动清理、旧模拟文件在两处活动目录均为 0）；备份 `/home/llll/cubexd-before-dist-final-20261215`（前版 `1e5ad19d...`）与 `/home/llll/cubexd-before-final2-20261215`（`b9f9f538...`）；监控三服务与 `scope-recall-watchdog` 均 active。风险：Pi 安全雷达实测提示当前开启 IPv6 且部分 STUN 解析到真实 IPv6（综合 90 分，ipv6_leak/webrtc_stun 为 WARN），需按需执行安全自愈（会关闭 IPv6 并重载内核）或人工关闭 IPv6 出站；已删 86+21 条接口均返回 404；`/opt/cubex/store/migrations/pre-v10-*` 历史迁移快照仍保留旧模拟文件副本作为回滚备份（活动目录不受影响）；受控监控通知未主动发送测试消息以免打扰，仅验证服务、脚本与 `netdoctor.service` 执行成功。

### 风险收敛与剩余代码巡检（第三轮）
* **修复 STUN/TURN DNS 策略导致境外 STUN 直连解析的真实风险**：`internal/schema/ir.go` 移除 `+.stun.*`/`stun.*`/`*.stun.*`/`+.turn.*`/`turn.*`/`*.turn.*` 通配直连规则及 `stun.cloudflare.com`/`stun.l.google.com` 境外例外，保留 `stun.qq.com`/`stun.miwifi.com`/`stun.bilibili.com`/`stun.163.com` 国内直连白名单；`internal/compiler/dns_policy.go` 删除宽泛 STUN/TURN 直连正则。新增 `TestPropertyForeignSTUNUsesFakeIPDomesticDirect` 并更新编译器测试。Pi 重载后 `stun.l.google.com`/`stun.cloudflare.com`/`stun.sipgate.net`/`stun.nextcloud.com` 解析为 `198.19.x` Fake-IP 且 AAAA 为空，国内 STUN 保持真实直连，安全雷达 `webrtc_stun` 由 WARN 变为 PASS（境外隔离 5/5、国内直连 2/2）。
* **Pi 安全自愈实测与 IPv6 风险处置**：在备份 `config.ir.json` 至 `/home/llll/config.ir.before-security-remediate-20261215.json` 后，实际调用 `POST /api/v1/security/remediate` 验证修复后的诚实自愈：返回 `new_total_score=100`、`success=true`，将 `network.ipv6` 置为 `false` 并热重载内核；`/api/v1/security/radar` 6 项全 PASS（100 分），境外域名 DNS AAAA 返回空、代理 Google 204 / Baidu 200 正常；`ipv6_leak` 告警消除。
* **全仓库后台 goroutine 收敛 SafeGo**：将 `internal/{ros,adblock,host,diagnostics,openwrt,netenv,device,dataplane,probe,upstream,traffic,mdns,netstack,engine}` 中 25 处原始 `go func()`（含带参闭包与自定义 recover 的 watchdog）以及 13 处直接 `go method(...)` 调用全部迁移到 `netutil.SafeGo`；全仓库生产代码现仅 `internal/netutil/http_guard.go` 的 SafeGo 实现自身保留 `go func`。审计脚本 CHECK 2 扫描范围从 `cmd/cubexd+engine+deployer` 扩展到全部 `cmd/ + internal/` 生产包（排除 SafeGo 实现文件），并同时匹配匿名 `go func()` 与直接 `go method()`；新增 `scripts/tests/test_goroutine_safety.py` 静态/随机属性测试。
* **默认引擎统一优先 mihomo**：仓库 `schema.NewDefaultIR()` 与 `packaging/defaults/data/config.ir.json` 保持默认 `mihomo`；本轮补齐所有残留 sing-box 默认点——`engine.newManagerWithIR` 对空/非法 active_engine 归一化为 mihomo、`SwitchEngine("")` 兜底 mihomo、watchdog 容灾目标与守护进程热重启默认引擎优先 mihomo、`/api/v1/engine/switch` 空目标默认 mihomo、`/api/v1/diag/bundle` 兜底 mihomo、`cmd/cubex switch` 未指定/未知目标默认 mihomo、安全雷达/自愈/WebRTC 默认展示引擎 mihomo；前端 `App.vue` 的 `ir` 与 `activeEngine` 初始值、`useDataplane` 快照、`TwilightTopBar`/`CockpitDualCards` props 默认值及部署向导 `preferred_engine` 全部改为 mihomo，状态加载时仅显式 singbox 才显示 sing-box。新增 `internal/schema/ir_default_engine_property_test.go` 随机化属性测试与 `scripts/tests/test_default_engine_contract.py` 契约测试。
* **剩余持久化写入原子化与 AI 配置测试**：`internal/ros/updater.go`（meta.json / rules_meta.json）、`internal/telemetry/flight_hub.go`（LKG 快照写入/回退）、`internal/host/manager.go`（Docker daemon.json）、`internal/ai/copilot.go`（ai-config.json）改为 `config.WriteFileAtomic`（临时文件 + fsync + rename）；为原本 0 测试的 `internal/ai` 补充配置脱敏/部分保存持久化属性测试。
* **监控通知链路真机自检**：使用与 `rp5-netdoctor.service` 相同的 DynamicUser/LoadCredential 沙箱通过 `systemd-run` 实际执行 `netdoctor.send_iphone` 两次自检：一次无模型 env 回退原始观测仍 `ok=true code=0`，一次带 `EnvironmentFile=/etc/rp5-netdoctor/monitor.env` 经 `Qwen4-35B-A3B` 生成摘要并得到 `ok=true code=0`，证明模型凭据、sendkey 与 ServerChan→Bark 单通道沙箱可用。
* **Pi 历史迁移快照残留清理**：归档并删除 `/opt/cubex/store/migrations/pre-v10-*/data/` 中 156 份旧模拟状态文件副本至 `/home/llll/cubex-migration-obsolete-20261215.tar.gz`，保留其余配置迁移快照用于回滚（仍约 109MB，不影响运行）。
* **剩余代码巡检**：盘点全部生产包（含 AI/engine/ros/host/diag/probe/upstream/adblock/openwrt/device/dataplane/netenv）的 raw goroutine、直接写文件与未覆盖测试点；已处理上述并发 panic 与掉电截断风险，未发现其他模拟路由/硬编码伪造结果；新增编译策略属性测试覆盖境外 STUN 随机域名不落入直连分类。
* **本轮验证与最终部署**：Go build/vet、全量 `go test -count=1 ./...`、全量 `go test -race -count=1 ./...`（全部包通过、无 data race）、Python 监控 17 项、审计/前端 provide/goroutine 安全/默认引擎契约测试（9 项）、`scripts/audit_codebase_health.py` 17/17（0 告警 0 失败，Check 2 raw goroutine=0 / SafeGo=117）与 Linux arm64 交叉编译通过；`dist/SHA256SUMS` 与根 `SHA256SUMS` 全部校验 OK。Pi 最终运行文件即仓库发版产物 `dist/cubexd-linux-arm64`（sha256 `b788e458c4e1696f6cb7f5dc58a9db66a5f4da2ce8b581b4b1c7c4df7fd36ca5`，零停机 handoff 部署，旧 `.next` 自动清理，旧模拟状态文件在两处活动目录均为 0）；备份 `/home/llll/cubexd-before-final-main-20261215`（前版 `daadb663...`）。测试窗口内 watchdog 曾因上游探测连续超时自动容灾切换至 mihomo 一次，随后通过协调切回 `active_engine=singbox`；用户确认初始化搭建引擎为 mihomo 后，已再次通过 `/api/v1/engine/switch` 切回 `mihomo` 并确认 `config.ir.json` 的 `meta.active_engine=mihomo`、mihomo 进程运行、69 节点/22 分组、TUN ready、Google 204/Baidu 200；最终 `/api/v1/security/radar` 100 分、`network.ipv6=false`、`webrtc_stun` 与全部 6 项 PASS。本轮已将前端、CLI、引擎兜底与安全模块中残留的 sing-box 默认点全部改为优先 mihomo（详见上条），Pi 当前 `active_engine=mihomo`。风险：历史迁移快照仍保留完整配置副本占用约 109MB，如需释放磁盘可另行归档；监控自检实际发出了 2 条测试通知（已确认送达通道）。

### 上游 v10.2.7 同步更新重点
* **飞牛 fnOS ARM64 `.fpk` 安装兼容修复与双架构校验加固**：修正 ARM64 `.fpk` 套件 `manifest` 平台标识并通过 `try...finally` 安全重置与发布审计 `arch/platform` 一票否决门禁，支持 OECT、RK3588 等 ARM64 飞牛设备应用中心直接安装。
* **极端地区全灭自愈收敛与运行态逃生**：彻底停止对只读 `URLTest/Fallback` 组发送 Clash API `PUT` 请求以消除 `400` 日志刷屏；顶层策略组在连续多轮全灭时仅通过运行态跨区逃生并记录中文原因，严禁篡改持久化 `config.ir.json` 用户偏好；`Watchdog` 准确区分上游节点全灭与内核真崩溃，抑制无意义双核乒乓互切。
* **主路由共生安全与跨 VLAN 设备管控增强**：主路由已存管理凭据默认脱敏折叠，并新增「跳过修改主路由 DHCP」全生命周期对称开关（覆盖 RouterOS / 爱快 / OpenWrt 下发、变更预览与撤回保护）；支持主路由跨 VLAN 多子网设备发现（带缓存防刷）及单设备精确锁线，并在目标节点禁用或剔除时安全回退默认策略。
* **三色探针 `403` 消噪、订阅手动引导与 `Telegram` UDP 提示**：统一浏览器请求头与多目标容错序探测消除单点 `HTTP 403` 误报，订阅遭遇 `403` 防护拦截时提供一键跳转手动/本地节点导入，同时在 `Telegram` 策略卡提示 UDP 转发建议。
---

## [v10.2.6] - 2026-12-14
### 本版更新重点
* **存储防爆破与日志原地裁剪**：PVE LXC 默认磁盘容量调整至 `4GB`；OpenRC 重启前清理孤立临时文件并对超 `10 MiB` 日志经内存盘原地裁剪保留尾部 `1 MiB`（保持原 inode 不变）；运行期 3 分钟巡检对超 `15 MiB` 或余量 `< 100 MiB` 日志原地截断，配合 `30s` 内核错行合并与 `60s` 编译器统计去重，根治长期运行写满引导盘问题。
* **双核稳定版对齐与规则/协议深度净化**：内置三架构双核同步对齐 `Mihomo v1.19.35` 与 `sing-box v1.14.9`；统一剥离 `GEOSITE/RULE-SET` 冗余 `rule-set:/geosite:/geoip:` 前缀并核验双核规则集，清理 `VLESS` 残留 `alterId`/`cipher: auto` 与 `AnyTLS` 冗余 `servername` 并透传 `ALPN`；`dry-run` 与热切失败直接透传真实脱敏定位行。
* **单节点指纹禁用、纯 IPv6 标识与交互完善**：支持单节点按内容指纹禁用（贯穿网关双核、测速、`Top 3` 抽检与四格式随身导出，换链/回退不复活并防并发覆盖与 `Clone` 共享竞态）；新增仅 `AAAA` 无 `A` 记录域名「仅 IPv6」提示；策略切区弹窗确认与选中高亮/最快徽章解耦，系统设置新增 `TUN 协议栈`（`mixed`/`system`/`gvisor`）局部 `PATCH` 保存与全端 JSON 报错对齐。
* **OpenWrt 联合识别与全平台 1 版本留存新政**：补齐 OpenWrt SSH 交互认证与 `uci + fw4/fw3` 联合识别；自本版起全平台正式切换为「仅保留最新 1 个正式版」留存规范（带双端 17 项资产与 Docker Hub 激活前置熔断校验）。

---

## [v10.2.5] - 2026-12-09
### 本版更新重点
* **免装私有全家桶的「随身同源配置导出」**：控制台一键生成 `Mihomo`、`sing-box v1.14+`、`Karing` 与 `Shadowrocket` 四端便携配置链接与纯手写 V1–V10 离线 SVG 二维码；双核对称剥离网关透明劫持、`cubex-probe-slot` 探测槽与 `127.0.0.1`/内网级联节点，内置回家连 Wi-Fi 局域网直连防环路与公共 DNS，并通过同源 `/sub/rules/` 按需分发 `.mrs/.srs` 规则集（引导家用 Wi-Fi 先同步缓存，外出 5G 离线秒开）。
* **随身导出高强度安全防护**：采用 256-bit 高熵随机令牌与常量时间哈希校验，日志零明文泄漏；限流器仅对回环/私网受信任反代解析转发头（拦截公网伪造 IP 绕过），连续 5 次错码自动触发 `HTTP 429` 冷却锁定；支持一键轮换吊销旧令牌，并在非局域网明文 HTTP 基址场景下高亮红色高危警示。
* **OpenWrt / ImmortalWrt `.run` 离线包 `fw4` 跨区转发精准自愈**：放弃易误伤 `wan` 口的盲写 `@zone[0]` 下标方案，按 `name='lan'` 精准定位 LAN 区域并先备份原 `forward` 设置，幂等写入 `198.18.0.0/15` 豁免转发与防硬件加速冲突规则，卸载可精准无损回滚，同步接入安全体检一键代修。
* **前端细节打磨**：修复 `RegionFlag` 内联模式 `'CN'` 文字外溢压住「直连」徽章问题，并清零全站最后 `<11px` 极小字号，多端多视口严格保持零重叠、零溢出。

---

## [v10.2.4] - 2026-12-07
### 本版更新重点
* **全端响应式布局与可读性重塑**：建立 6 级清晰字体阶梯并全站消除 `<11px` 极小字号，顶栏页眉高度与品牌字标自适应比例放大且新增容器断点收纳菜单；全面通过 `1280×720` 至 `1920×1080` 桌面及 `360px` 至 `430px` 手机竖屏零横向溢出验证。
* **SOCKS5 / HTTP(S) 级联代理出站双核打通**：原生支持导入 `socks://`、`socks5://`、`socks5h://`、`http://` 与 `https://`（含认证及 TLS/SNI）代理节点与外部本地前置混合端口接入（如 `127.0.0.1:35230`）；内建强边界校准使订阅 URL 与 HTTP 代理链接互不混淆，并自动拦截自身监听端口自环配置。
* **「极简核心策略组」一键无损切换与订阅独立 12h 开关**：支持一键收敛至「国内流量 / 国外流量 / 漏网之鱼」与自定义分组，细分规则目标自动安全回退且随时可恢复标准分组；每条订阅新增独立「12h 自动更新 / 手动锁定」开关（仅切换开关不重拉订阅）。
* **主路由联动前「只读更改预览」与部署避坑指引**：联动页面新增原生只读更改预览弹窗提前看清静态路由及 DHCP 改动清单，部署向导补齐 FTTR 光猫组网与 OpenWrt Docker v29 overlayfs2 原生 `.run` 包选型指引。

---

## [v10.2.3] - 2026-12-06
### 本版更新重点
* **克制式多 UA 订阅容错与本地代理先验自检**：拉取订阅按客户端标准 UA 克制轮询最多 3 次，遭遇鉴权拒绝或资源失效立即熔断不再重复试探；借道本地代理前先验检查核心就绪、物理节点非空及端口监听，0 节点冷启错误订阅秒级给出大白话中文归因并对 URL 与凭据全链路脱敏。
* **单策略组 Top 3 按需低开销吞吐抽检与紧凑带宽微徽章**：基于双核对称双栈环回隔离探测槽位（`cubex-probe-slot`）串行抽检选中策略组前 3 个健康节点（单次微块不超过 2MB、24 小时 50MB 全局硬配额熔断、按节点连接参数指纹缓存 6 小时），彻底清除 0 字节估算假带宽，前端隐藏内部槽位并在节点旁展示实测吞吐微徽章，支持随时取消。
* **纯国内无代理冷启动与安装链路加固**：统一对齐 `gh-proxy.com` 首选国内加速队列并剔除失效源；OpenWrt 24+ 更换 `apk` 源前强制备份并在更新失败时立即自动回滚原配置；PVE 宿主机模板下载增加超时防护与国内高校镜像回退。

---

## [v10.2.2] - 2026-12-06
### 本版更新重点
* **双核在线热更深度加固与稳定版对齐**：为并行预热槽位分配独立缓存文件消除同类内核切换文件锁冲突，校验下载包完整性并先用实时配置执行零弃用预检，更新备用引擎时不中断正在运行的活跃引擎，同时将错误日志精准提纯为通俗中文归因并内置对齐 `sing-box v1.14.8` 与 `Mihomo v1.19.34`；同步清除页面按钮生僻提示文案。
* **绑定节点内容指纹的四档持久化冷启**：基于节点服务器、端口、密钥等连接参数生成不可逆内容指纹并与四档时间衰减快照绑定写入单文件，重启第 0 秒即刻恢复优选排序；遇到上游刷新换 IP 或改端口时自动作废旧分回到待测状态。
* **64 条纯中文「最近自动换线记录」与四态健康徽章**：新增固定容量切线记录弹窗展示每次自动换线前后节点及通俗原因；节点卡片同步展示「稳态优选 / 待测就绪 / 波动观察 / 异常降级」紧凑状态徽章并修正选路矩阵解析字段。

---

## [v10.2.1] - 2026-12-05
### 本版更新重点
* **健康三梯队智能准入与全灭保底**：策略组与双核编译器按实测可用（保留 1-3ms 局域网级联线）、待测保底与失联沉底分级排序，全节点离线时自动豁免保底绝不退化断网；批量测速与订阅后异步探测整批完成后合并刷新一次，仅策略变更时防抖平滑重载。
* **组合特征信息节点清洗与地区边界校准**：按流量数值、日期与网址等组合语义精准剔除公告伪节点，完整放行 `0.1x` 低倍率与正常自建线路；先清洗再分组并收紧新加坡边界，排除新西兰、更新等误命中；通用检测订阅缺实体并自动补拉，AI/Gemini 组动态剔除含港澳出站子组防漏。
* **自定义分组「排除关键词」与纯旁路由零侵入提示**：关键词建组弹窗升级原生模态交互并新增「排除关键词」反选过滤与全空保底豁免；同步明示未填写主路由凭据时以纯旁路由独立运行，绝不触碰或修改主路由任何配置。

---

## [v10.2.0] - 2026-12-04
### 本版更新重点
* **应用分流策略出站卡片排版与重绘精修**：将 `+ 增加出站` 入口从策略网格末尾大卡片收敛进策略卡头右上角操作区（无可用候选项或国内策略组时自动隐藏），消除 7 列布局下末尾卡片孤儿折行偏左问题。
* **界面过渡轻量化与渲染隔离**：策略卡片与出站候选背景收敛为轻量变换与边框过渡属性，并按卡片维度隔离局部重绘，提升大量规则组切换与拖拽排序时的跟手流畅度。
* **文档实机截图全量刷新**：同步更新双主题主控图、功能区配图与部署向导截图至最新零国旗界面，全面对齐实际页面布局与文案说明。

---

## [v10.1.9] - 2026-12-04
### 本版更新重点
* **24 小时健康时间轴全中文化与计数校准**：全面清理时间轴事件中的英文硬编码与系统原始报错，新增「环境适配」状态分类与边沿去重机制；容器缺少 `nftables` 自动切换用户态分流时不再误标为「内核热切」或虚增网络波动自愈计数，并统一补齐 `/usr/sbin` 等系统路径探测兜底。
* **爱快 4.0 主路由自动共生深度兼容（关联 Issue #22）**：适配爱快 `4.0.210+ / 4.0.310+` Web-RPC 鉴权状态码、非标准空值报文清洗、只读字段过滤、自定义 HTTPS 端口自适应以及 `stream_ipport` 多线/端口分流免回环巡检；文档同步补充爱快 4.0 本地上传离线 Docker 镜像三步部署说明。

---

## [v10.1.8] - 2026-12-04
### 本版更新重点
* **二进制深度瘦身与性能零退化**：收敛规则元数据与双核编译器重复编排并优化编译内联策略，`cubexd-linux-amd64` 降至约 `12.51 MiB`，全架构保持紧凑内存占用与稳定转发性能。
* **修复诊断导出内核转发状态与顶栏布局**：本机检测与诊断报告真实反映内核转发状态并与联动主路由清晰区分；同步消除 1280 宽屏下顶栏右侧按钮与双核胶囊间距重叠。
* **地区标识零国旗统一与游戏主机联机增强**：移除国家/地区旗帜图标改用功能图标与字母徽标，家庭场景卡片直接展示识别出的设备明细，补充任天堂等主机域名与联机穿透规则顺序，避免控制面与媒体面 IP 割裂。

---

## [v10.1.7] - 2026-12-03
### 本版更新重点
* **第三方脏订阅嵌套传输头双核自动清洗（修复 Issue #21）**：在订阅解析与 Mihomo / sing-box 双编译器统一清洗 `ws-opts`、`httpupgrade-opts`、`xhttp-opts` 等嵌套数组头与大小写重复 `Host`，无需重拉订阅即可平滑加载。
* **Geo 规则库全量更新后台异步防中断**：规则库全量同步脱离浏览器短连接限制，改为后台独立单飞任务配合前端实时轮询与中文超时提示，彻底告别大体积规则拉取时的 `signal is aborted` 异常。
* **7 项安全防泄露明细、就地自愈与硬路由识别（完善 Issue #19）**：安全防护页正式展示第 7 项「主路由底座联动策略与防泄露巡检」并提供就地【一键立即自愈】按钮；顶栏自动识别展示未绑定凭据的局域网硬路由品牌；优化多网卡 `cubex.local` 广播并补充浏览器安全 DNS (DoH) 排查提示。

---

## [v10.1.6] - 2026-12-03
### 本版更新重点
* **面板内置离线《使用说明》与显性「日志」按钮**：新增「使用说明」弹窗（含 3 步开箱、30 秒外网不通自查与上级双重代理提醒）与首开 0 订阅引导条，顶栏补齐清晰「日志」按钮；订阅重载失败或测速 0/N 时直接提供「查看错误日志」快捷按钮。
* **防 DNS 自环自动加固与小米/硬路由静态回指修复**：非容器 Linux 安装时按实际活跃网络栈自动写入防自环保护并支持卸载无损还原，消除缺少 `dhclient.conf` 报错；修复部署向导小米/OpenWrt 静态回指路由拆分与 `network reload` 引发的无线刷屏，并新增通用硬路由 SSH 静态回指支持。
* **订阅链式节点兼容、0/N 原因归因与界面精简**：自动兼容或安全清理 `dialer-proxy` 等引用避免核心启动失败，体检与测速补全 0 节点防误报与失败主因提示；同步收敛重复设备请求并清理无用代码与样式。

---

## [v10.1.5] - 2026-12-03

### 单设备快捷锁区、订阅故障诊断与快照回退、主路由自愈界面精修更新

1. **单设备快捷指定地区 / 线路（电视与办公设备独立锁区）**：局域网设备卡片新增轻量地区/策略组选择器，一键即可将客厅电视或指定电脑锁定至目标地区策略组（自动同步双核规则并清理旧连接）；执行「全屋加速 / 全体直连」批量操作时默认自动保护已锁区与「影音/NAS」设备不被误覆盖。
2. **订阅更新故障细分诊断与历史快照一键回退**：细化 403 拦截、404 失效、网页验证页与空响应等中文排障提示并在卡片持久标注；每次订阅节点实质更新前自动留存最近 3 份轻量历史快照，遇到上游推送异常节点时可一键原子回退恢复。
3. **主路由自愈状态条明暗双色统一**：重构「宿主共生」自愈执行结果横幅，消除浅色模式下的深黑底色割裂感，全面对齐明暗双主题柔和语义色，并进一步精简界面术语。

---

## [v10.1.4] - 2026-12-03

### 主控状态真源化、全站单视图精简、订阅防清空与三大主路由加固更新

1. **「全屋网络状态」100% 真源驱动（告别固定假延迟）**：移除主控卡片静态默认延迟兜底，四项核心状态全部实时绑定当前生效节点的真实探测耗时、自动避障熔断器与数据面健康真源；未完成首次测速前如实显示「待测速」。
2. **取消顶栏「极简 | 专家」开关，回归清爽单视图**：移除顶栏全局模式切换与页面底部切换提示条，「常用主流网站响应速度」恢复首页常驻；次要分流策略组、底层安全自检明细与内核进阶热更统一改为本页内带记忆的「展开高级选项」就地折叠区。
3. **订阅更新防清空熔断与 `1–3ms` 异常低延迟提示**：新增订阅同步互斥锁与单订阅节点暴跌保护（拉取失败或节点数异常骤降时自动保留原可用节点列表，批量导入自动跳过失效链接并提示明细）；公网节点测出 `1–3ms` 极低延迟时标出琥珀色异常提示并在自动选优中降权，避免误选本地回环或被劫持节点。
4. **三大主路由共生边界加固与发版流水线升级**：爱快正常接管阶段自动清空备用 DNS 防止终端并发抢答；OpenWrt 撤回规则时完整保留用户自建 `dnsmasq` 上游并补齐转发规则对称清理；RouterOS 补齐路由操作互斥锁与鉴权异常中文提示；同时优化云端构建发布时序，确保 17 项安装包原子齐套公开。

---

## [v10.1.3] - 2026-12-03

### 新手排障闭环、设备批量分流加固与极简/专家全站贯通更新

1. **安装与硬路由排障体验全面补齐（Issue #19 闭环）**：`install.sh` 自动持久化开启系统转发（`/etc/sysctl.d/99-cubex.conf`）并输出完整的防 DNS 自环固化命令（支持 `CUBEX_FIX_DNS=1` 幂等加固 `dhclient` / `dhcpcd` / `systemd-resolved`）；`/deploy` 部署向导补充小米等硬路由 SSH 静态回指路由一键复制命令、强化「备用 DNS 强烈建议留空」防抢答提示；一键体检升级为「宿主机国内直连 vs 分流代理出口」并发实测与分层排障建议。
2. **自建节点默认选线、日志复制与提示乱码修复**：修复仅导入自建或非五大区节点时默认落入空地域组导致国际网络不通的问题（将 `自建自动` / `其它自动` 纳入默认选线与跨区借用链）；修复模态弹窗内「复制报告」在局域网 HTTP 浏览器下失效的问题，并在弹窗顶栏直接提示复制状态；修复提示条过滤图标正则漏加 `/u` 导致四字节图标截断乱码的问题。
3. **设备控制台批量秒级生效与多设备防误触**：「全屋加速 / 全体直连」升级为单次原子落盘 + 单次规则同步与双核即时热重载，统一 `bypass` 直连语义并新增原生二次确认弹窗（默认勾选保留已设为「影音/NAS」的设备档位防误覆盖）；固化设备卡片排序不再随机跳位，超过 12 台默认折叠展示并新增离线筛选与视口渲染优化。
4. **极简/专家双视图全站统一与 24h 时间轴加固**：移除「应用分流」局部重复开关，由顶栏「极简 | 专家」统一驱动全部四大主页面并清理首屏生硬术语；修复时间轴弹窗查看期间被定时刷新截断、后端限制夹紧容量、跨零点显示「昨天 HH:MM」及长运行 60 秒滑窗同类折叠与分项告警计数。

---

## [v10.1.2] - 2026-12-02

### 主路由 IPv6 防 DNS 泄露零侵入加固与存量异常条目自动清理

1. **根治 RouterOS `pool not found: CubeX-IPv6-Pool` 红字报错**：彻底取消向 RouterOS 写入局域网 IPv6 地址池与新建外网 DHCPv6 客户端的越权操作，不再强开主路由全局 IPv6 开关；专职做好防 IPv6 DNS 泄露（锁定邻居发现不广播运营商 DNS、清理历史 `2000::/3` 阻断并拦截外发 53/853 侧漏），去掉多余的 `other-configuration` 参数。
2. **存量异常条目四链路自动清理，零误伤原有 IPv6**：巡检体检新增失效 IPv6 地址告警，执行重新应用、一键自愈、撤回规则及清理脚本时自动移除失效的 `CubeX LAN IPv6` 与未生效的 `CubeX IPv6-PD`（重配时保留处于正常 `bound` 态的旧项，绝不改动用户自建 IPv6）。
3. **OpenWrt IPv6 防泄露同步零侵入加固**：取消强行改写 `ra='server'` 与 `dhcpv6='server'` 的逻辑，完整保留用户原有的禁用、中继或服务端模式，仅在 `dhcp.lan` 存在时关闭运营商 DNS 广播，并在未安装 `odhcpd` 的精简固件上优雅容错不中断部署。
4. **部署日志与界面提示更直观**：RouterOS 部署过程完整透传 IPv6 加固结果与中文说明，`/deploy` 与主面板勾选项同步注明「仅防泄露，不改原地址池与模式」。

---

## [v10.1.1] - 2026-12-02

### 主路由防假活哨兵、故障线路秒级自愈、24h 健康时间轴与 ARMv7 支持

1. **三大主路由端到端防假活哨兵（告别“连得上后台却上不了网”）**：升级数据面四维真源健康检查与专属哨兵域名 `health.cubex.local` 校验，同步改进 RouterOS、OpenWrt 与爱快共生守护逻辑；一旦遇到代理内核卡死、虚拟网卡异常或 `:53` 解析失效，主路由可在数秒内自动切回宽带纯直连保底，恢复后平滑回切。
2. **真实流量连续超时秒级无感切节点**：实时感知代理出站连续连接超时与握手失败（智能排除单个网站自身故障、常规 UDP 探测回退及本机宽带断网），1–2 秒内自动切往健康备选线路并对异常线路执行阶梯冷却，不必再干等下一轮定时测速。
3. **零闪存磨损「24 小时网络健康时间轴」**：采用纯内存环形记录（256MB 低内存设备自动限容，零磁盘写入不伤闪存），用通俗大白话记录过去 24 小时的内核热切、线路自动避障、宽带重拨换 IP、主路由逃生及体检修复事件，昨晚网络为什么波动一眼可查。
4. **新增 `Linux armv7l (Beta)` 32 位架构支持与 10 连热切零断流验证**：全面清理 32 位内存对齐隐患，新增 `linux-armv7` 独立安装包、`install.sh` 自动识别、在线升级适配及 Docker `linux/arm/v7` 镜像（支持玩客云、32 位树莓派及 ARMv7 设备）；并通过 256MB 极限内存下持续长连接 + 高频 DNS 并发连续 10 次双核热切 0 断流压测。

---

## [v10.1.0] - 2026-12-02

### 家庭极简双视图、免查 IP 直达与影音分流实证里程碑

1. **默认「极简模式」+「专家模式」一键切换与四大家庭场景**：首次打开默认展示清爽的极简控制台（顶栏随时切回完整专家视图），内置「家人与智能家居纯直连保护伞」「NAS 海报刮削加速与 PT 大流量直连锁死」「主机游戏低延迟」及「光猫/普通硬路由单设备按需接入向导」四大真实联动开关。
2. **`http://cubex.local:2026` 免查 IP 直达 + 主路由自动识别**：内置极轻量局域网域名应答与双核本地解析保底，安装后无需去路由器后台翻找分配的 IP 即可直达控制台；`/deploy` 部署向导自动识别上级主路由品牌型号并匹配对应配置步骤。
3. **设备「旁路 / 影音 / 直连」双核闭环与一键验档**：修复 `sing-box` 下影音模式规则混写导致部分刮削与镜像域名未走加速的问题，统一设备切档即时热重载链路，并在设备卡片新增「验档」按钮，直接查看已生效规则数与实时连接去向。
4. **16 项常见动态域名（DDNS）直连白名单与日志体验优化**：双核默认置顶放行阿里云、DNSPod、花生壳、3322、群晖等宽带公网 IP 探测与更新域名，防止动态域名解析拿到代理地址；同时对齐北京时间显示并折叠常规节点测速刷屏提示。

---

## [v10.0.9] - 2026-12-02

### 零感热切底座、防失联回滚与飞牛端口护航更新

1. **双核先启后停热切与切核 `:53` 零闪断**：新内核先在独立通道预热就绪后再原子切流，旧内核进入优雅排空不强杀存量连接；内存紧张设备自动切换为安全快切并保底 `:53` 解析，大幅减少切核时的卡顿与掉线。
2. **20 秒防失联自动回滚**：调整高风险网络或主路由共生配置后若发生失联或健康检查异常，超时自动回退至上一份完好配置与规则，降低误操作锁死风险。
3. **体检一键代修与闪存延寿保护**：体检中心新增安全一键代修白名单项（修复后自动连跑三灯复检），并将高频日志与运行缓存迁入内存临时目录（低内存模式关闭虚拟地址落盘），减少 eMMC / 闪存磨损。
4. **飞牛 `:80` 零抢占与界面交互打磨**：锁定明确镜像版本标签并禁止飞牛环境占用 `:80` 端口，修复系统日志弹窗无显式关闭按钮与窄屏右侧截断问题，同时扩展 `/deploy` 部署向导宽屏双栏布局与主路由地址自动带入。

---

## [v10.0.8] - 2026-12-02

### 安装稳固与透明转发自愈 · 纯国内断流修复与 `dhcpcd` 防覆盖 · 双核对称加固

1. **彻底解决本机 `127.0.0.1:53` 解析超时隐患**：移除 Linux 启动时默认写入的多余全局地址伪装规则，避免本机回环查询 DNS 被系统丢包超时；升级启动前转发参数自动开启与持久化（兼容 Debian 13+），并在「一键网络体检」新增反向路径过滤 (`rp_filter`) 与无条件全局 NAT 伪装冲突提醒。
2. **纯国内联网安装不断流 + 防 DNS 被覆盖**：优化 `install.sh` 国内镜像源顺序、慢速死链 20 秒自动切换与大体积安装包 1200 秒超时上限，解决纯国内宽带下载完整包中途超时中断问题；新增 `dhcpcd` / `dhclient` 防覆盖自动配置（支持 `CUBEX_FIX_DNS=1` 幂等写入，`--purge` 卸载时自动干净还原），并在安装收尾直接给出免改主路由默认网关的配置指引。
3. **双核细节对称加固（`Mihomo v1.19.34` + `sing-box v1.14.7`）**：取消 Mihomo 节点默认强制开启的连接快开参数（消除部分光猫或老旧路由丢包问题），规范 `hy2` 类型并自动过滤无效的 Hysteria2 空混淆字段防止启动报错，补齐双核完全一致的 NTP 校时直连规则与域名型直连 DNS 防自引用解析器。
4. **三灯体检、部署向导与顶栏体验打磨**：三灯体检按当前活跃内核自动匹配专属虚拟地址池，新增本地混合代理端口与透明转发风险并发检测；`/deploy` 普通家用硬路由引导卡补全双网段填写与小米/红米等常见固件排障折叠提示；移除顶栏多余搜索胶囊按钮，保留键盘 `Ctrl+K` 唤起并修复焦点状态同步。

---

## [v10.0.7] - 2026-12-02

### 杜绝抢占宿主 80 端口 · 飞牛/OpenWrt 透明转发加固 · 热更弹窗与双核稳定性修复

1. **彻底杜绝抢占飞牛/NAS 宿主 80 管理口与全局 NAT 污染**：默认彻底关闭主程序附加监听 `80` 端口（严守只监听 `2026`，避免重启抢跑影响飞牛 `trim_nginx` 及 `5666` 管理后台），并移除飞牛容器启动时向宿主机写入无条件全局 `MASQUERADE` 的规则。
2. **修复顶部横幅「一键热更」点击无响应与老配置双核串台**：将升级弹窗迁至全局根层级并修复按钮异常锁死、页面刷新封装与升级同步 `meta.json` 内核版本；兼容旧版本升级保留的 `198.18.0.1/16` 自动拆分为双核独立地址段。
3. **OpenWrt (`fw3`/`fw4`) 与 Debian 13+ 宿主机转发加固**：严格隔离 OpenWrt `fw3` 与 `fw4` 防火墙语法，补齐 `198.18.0.0/15` 同网段回环伪装与 `send_redirects=0` 防非对称丢包；Linux 宿主内核转发改写 `/etc/sysctl.d/99-cubex.conf` 持久化。
4. **双核连接与协议稳定性增强**：取消 `sing-box` 无条件强制开启 MPTCP/TFO 防止部分家庭光猫首包黑洞，补充 TLS `8s` 握手超时、Hysteria2 混淆/ALPN/证书指纹完整解析透传、常见 NTP 授时域名直连白名单，以及节点握手超时日志直出。

---

## [v10.0.6] - 2026-12-01

### 内置 sing-box v1.14.7 与升级回退保护 · 醒目页眉重塑 · 接口与代码深度瘦身

1. **同步内置 `sing-box v1.14.7` 稳定内核与升级回退保护**：全平台离线包与容器镜像同步升级内置 `sing-box v1.14.7`；在线更新内核新增替换前配置预检与启动失败自动还原旧内核保护，后台切核与配置重载串行加锁防冲突。
2. **顶部页眉全面提亮醒目化**：放大并高亮突出当前正在运行的内核胶囊，内联显示实时内核版本号与翠绿运行指示灯，待命内核自动收敛弱化，同时新增顶部快捷指令搜索入口。
3. **前后端接口与界面深度瘦身**：清理 60 余项历史废弃接口与无用处理函数，移除前端残留死代码块并合并重复样式表，界面加载与长连接推送收尾更利落。
4. **实时感知本地内核真实版本与去假数据**：系统状态接口实时联动读取本地双核真实版本号，彻底清除残留硬编码日期与静态假统计数字，改为按本地规则文件真实时间与条目动态展示。

---

## [v10.0.5] - 2026-12-01

### 双核热切防错配 · 通透双主题与醒目页眉 · 硬路由向导与内存自适应

1. **双核热切防错配与陈旧缓存自动清理**：补齐 Mihomo 强制域名嗅探与双核 1 秒虚拟地址短缓存，跨核切换前自动冲刷旧连接、清理休眠目标内核旧缓存并双向清理虚拟地址段连接追踪，来回切换内核不串台、不报证书错。
2. **全新通透深色与防眩晕浅色双主题 & 醒目放大版页眉**：深色升级为深空石板灰蓝，浅色升级为哑光陶瓷纸白，全界面对比度更柔和清晰；主控台与部署向导同步升级 68px 醒目放大版页眉与品牌标识。
3. **部署向导新增「普通 / 传统硬路由」引导卡片**：打开 `/deploy` 现已呈现 2×2 四卡布局，面向小米 / TP-Link / 华硕等普通家用硬路由提供免密手动指引，自动代入本机 IP 并支持一键复制配置命令与步骤。
4. **全平台内存分级自适应与五大自愈总线加固**：安装脚本与容器入口统一按容器/宿主机实际内存自动分级限流，双核规则包逐文件同步；同步加固 RouterOS、爱快（3.x/4.0 旧单 `/16` 自动升 `/15`）、OpenWrt、Linux/飞牛防火墙及全平台卸载彻底清理。

---

## [v10.0.4] - 2026-12-01

### 稳定加强、主路由联动收口与界面精修

1. **双核虚拟地址池全链路对齐**：健康雷达 DNS 检测、局域网活跃设备发现与 RouterOS 防火墙检查同步兼容 `198.18.0.0/16`（Mihomo）与 `198.19.0.0/16`（sing-box），消除切核后误报与虚拟地址混入设备列表问题。
2. **主路由联动与部署向导严格收口为三大主路由**：主后台「宿主共生」页与独立「部署向导」页统一收口为仅面向 RouterOS / 爱快 / OpenWrt 三大主路由联动自愈，移除冗余的 Linux/飞牛/PVE 选项（兼容历史旧配置不报错）。
3. **界面去重与图标提亮**：删除左侧侧边栏重复的「部署与联动向导」卡片、仅留顶栏胶囊；页眉主路由图标由灰暗色更换为明亮青蓝色并放大至 20px，同步提亮 PVE / OpenWrt 图标在深色模式下的暗部线条。
4. **去除硬编码与加固脚本**：体检导出卡片动态识别实际监听端口，清除安装脚本历史旧版本硬编码并加固发布脚本草稿锁。

---

## [v10.0.3] - 2026-12-01

### 子域名强制代理与双核热切冲突热修

1. **子域名「强制走代理」不再被内置国内名单拦住**：当主域名被内置国内域名规则集（如 `cn_domain`）收录时，把子域名（例如 `pt.keepfrds.com`）设为「强制走代理」后，Mihomo 升级为按先后顺序匹配的过滤规则，强制代理域名严格排在最前面分配虚拟地址，不再返回真实公网地址导致走不动代理。
2. **双核默认虚拟地址池拆开隔离、收紧跳过嗅探范围**：将 Mihomo（`198.18.0.0/16`）与 sing-box（`198.19.0.0/16`）的默认虚拟地址段完全隔离开来（主路由回指的 `198.18.0.0/15` 总网段保持不变、无需修改），并收紧跳过流量识别的苹果域名范围，彻底解决双核来回切换时浏览器缓存串台引发的证书报错。

---

## [v10.0.2] - 2026-12-01

### 登录状态保留、运行环境展示与固件检查修复

1. **在线升级后不用反复重输密码**：有效登录状态安全持久化到本地，热更重启后无缝保持登录；点击升级前先核验登录状态，同时修复点击「校验并在线热更」误触发强制覆盖的问题。
2. **「运行底座」如实显示当前设备环境**：PVE 容器、飞牛 fnOS 或普通 Linux 沙盒联动 RouterOS 主路由时，系统卡片不再把主路由型号套到本机头上。
3. **主路由固件检查超时如实提醒**：RouterOS 连接更新服务器超时或解析失败时，界面明确提示「检查失败」并给出排查建议，不再误报绿灯。

---

## [v10.0.1] - 2026-12-01

### 精修体验与 4 项细节修复

1. **日志弹窗与英文换行修复**：系统日志顶部栏所有按钮（`清屏`、刷新、`复制报告`、`问题反馈`、关闭 `✕`）防折行防裁切；日志正文改为按单词换行，不再把短英文单词拦腰截断。
2. **日志告警更准确**：`Mihomo` 正常启动监听信息（`DNS server(UDP/TCP) listening at:`、`[TUN] Tun adapter listening at:` 等）统一归类为正常信息（`INFO`），不再误标为黄色警告。
3. **自动切换熔断防误判**：自动防断网巡检仅针对真实物理节点判定，跳过子策略组与内置组，非全局模式下跳过 `GLOBAL` 策略组。
4. **直达「部署向导」与全站提示说人话**：主控制台顶栏与侧边栏补齐 `/deploy`「部署向导」直达入口；清理全站弹窗、体检卡片与接口报错里的晦涩缩写和英文报错，补齐动态数字等宽对齐并清理多余彩色小图标。

---

## [v10.0] - 2026-12-01

### 独立网页部署（`http://你的设备IP:2026/deploy`） · 所有文件收进同一个文件夹 · 改错配置自动保底 · 一键网络体检

1. **装机和连主路由不用再敲黑框命令**：**RouterOS / 爱快 iKuai / OpenWrt (iStoreOS)** 三大主路由一键共生自愈，**PVE / 飞牛 fnOS / 普通 Linux（及 Docker）** 作为轻量沙盒运行；没设后台密码前禁止远程改主路由，密码用完就清不存硬盘、不写日志。
2. **所有文件收进同一个文件夹 & 升级有后悔药**：配置、数据和日志统一合并进 `/opt/cubex/store`（Docker 为 `/app/store`），老路径自动兼容；从 `v9.999` 升级到 `v10.0` 自动完整备份旧配置，万一升级后启动异常自动退回旧版本。
3. **纯国内直连就能装，卸载不断网**：安装脚本自带超时换源、防下到残缺文件与缺组件中文提醒；卸载时自动把系统网络设置和路由还原干净，不会一卸载就上不了网。
4. **双核随便切、改错不断网、小内存稳跑**：`sing-box` 和 `Mihomo` 随时热切换，不留卡死进程；填错配置或内核意外退出时自动退回“上次能用的保底存档”；规则按需瘦身省内存，256MB 内存不开虚拟内存高强度压测零崩溃（主程序约 `12MB`，PVE 容器整机约 `80MB` 内存）。
5. **一键网络体检 & 国内解析不绕路**：后台一键对比国内和海外加密解析是否通畅、自动揪出占用了 53 端口的程序并给出关闭命令、顺带检查转发开关、证书和硬盘空间；彻底锁死国内常用网址解析走直连不绕弯，深浅双色界面统一收口。

---

## [v9.999] - 2026-12-01

### 👑 Issue #16 DNS/DoH/PT 闭环修复 · Mihomo 内存直降 45.5% · SLA 守恒与双核生命周期加固

1. **Issue #16 DNS/DoH/PT 闭环与双核生命周期加固**：修复海外 DoH 代理绑定与国内直连兜底，抽取双核共享 `ResolveDomainDNSPolicy` 实现 `ForceProxyDomains` / `ForceDirectDomains` / 内置 PT 站 `nameserver-policy` 三位一体对齐；严格拆分本机宿主 OS 与远程主路由 OS，消除 Debian 误判；豁免 Mihomo DNS 超时日志过滤并支持有界滚动落盘，并合入双核防僵尸进程、端口释放与即时 LKG 回退修复。
2. **内存占用与代码深度减肥**：新增 Mihomo 对称 MRS `RulePruner`（33 套活跃规则稳态内存由 `76.23 MB` 降至 `41.55 MB`，降幅 `45.5%`）、按宿主内存分级 DNS 缓存及有界 `RingLogBuffer` / `delayCache`；清理 11 项历史冗余与测试模拟代码（释放 `3.74 MB`），剔除 10 个零引用重复 API 路由。
3. **全息订阅源 SLA 守恒修复与 Calm Precision v2.0 维保页收口**：前后端严格守恒 `在线 + 失联 + 未测速 === 总节点` 并合并 EWMA 超时记录，杜绝失联归零、待命拉满及假 100% 满分提示；移除前端 `|| 98`/`99`/`100` 假评分兜底，完成系统更新与维保页 6 张卡片无紫色收口及 `768×1024` 响应式换行修复。

---

## [v9.998] - 2026-11-30

### 👑 工业克制深浅双主题控制台大改版 · 飞牛多卷/防短路加固 · 爱快容器向导全仓对齐

1. **全新工业克制深浅双主题控制台（Calm Precision）**：全局升级哑光石墨深色（`#111215` / `#17191D`）与温润陶瓷浅色（`#F5F6F8` / `#FFFFFF` + `1px #E2E6EC` 物理边界）双主题；拍平多层嵌套卡片为单层分割线布局，状态标签统一收口为 6px 语义圆点徽章，单视区仅保留唯一主按钮；修复离线通知条遮挡顶栏与 `1280×800`/`768×1024` 窄屏测速名称截断问题。
2. **飞牛 fnOS 路径防冲突、卸载防短路与 `.fpk` 多存储卷兼容**：`cubex_resolve_fnos_dir()` 解除 `.fpk` 目录对 `install.sh` 的优先拦截并支持卸载按序扫描防短路；`.fpk` 套件卷映射升级为 `${TRIM_PKGVAR:-/vol1/@appdata/cubex}` 兼容非 `vol1` 存储卷；修复升版脚本误改 `app.json` 编排版本号的问题。
3. **诊断卡与爱快内置容器向导全仓对齐**：修正后台诊断卡对 Docker / 飞牛持久化挂载路径的修复提示；爱快面板内置容器向导统一切换为 `fyasshole/cubex:latest` 主镜像与 `/docker/cubex/{data,etc}` 挂载路径。

---

## [v9.997] - 2026-11-30

### 👑 安装脚本安全防误拷加固 · PVE/OpenWrt 护栏与看门狗修复 · 飞牛双路径全仓对齐

1. **安装脚本 P0 安全防误拷与严格参数/压缩包校验**：`platform_linux.sh` 在拷贝本地配置前强制解析 `pwd -P` 物理路径，硬性拦截 `/etc`、`/` 及父目录为 `/` 的路径，并要求同时具备 `rules/` 与 CubeX 发行包标记，彻底封堵从 `/root`、`/tmp` 或管道执行安装时误拷宿主机 `/etc/*`；移除 `zip_is_valid()` 宽容兜底，严格依赖 `unzip -t` / `python zipfile` CRC 校验；`install.sh` 未知参数直接 `exit 2`，`--pkg` 缺失、不可读或损坏时快速报错失败。
2. **PVE 多容器卸载护栏与 OpenWrt Docker 端口/看门狗修复**：`platform_pve_host.sh` 卸载前先只读扫描 `/etc/pve/lxc/*.conf`，发现多个容器或非交互无 `--vmid` 时强制拦截并列出所有 VMID；`platform_openwrt_docker.sh` 完整透传 `--port` 至 UCI DNAT/Hairpin、`docker run` 与看门狗探测，补全 DNS 重定向 `enabled='1'` 归一化，并用 `curl`/GNU `wget -t 1 -T 1` 探针替代超时挂起，3 站纯国内无代理隔离靶机实测完成 `8.6s` 故障逃生与 `2.2s` 自动恢复闭环验证。
3. **全平台部署文档与飞牛双路径口径统一**：统一飞牛 fnOS 宿主机持久化路径说明（`.fpk` 应用中心套件为 `/vol1/@appdata/cubex/{etc,data}`，SSH `install.sh`/Compose/Docker 默认 `/vol1/1000/docker/cubex/{etc,data}` 并兼容存量 `/vol1/1000/cubex`）；补齐 OpenWrt Docker 默认 `/etc/cubex`、通用 Linux/iStoreOS `.run` `/opt/cubex` 与爱快 Web 容器边界说明；修正根目录 `docker-compose.yml` 默认镜像与推荐路径注释，全面更新 `docs/QUICKSTART.md` 过时挂载路径。

---

## [v9.996] - 2026-11-29

### 👑 界面纯净单色图标 · 跨底座热升级自愈 · 发布资产精简至 15 项

1. **界面纯净度与交互修复**：彻底移除冗余悬浮视图入口与残余样式；全站页签及模态框统一收口为单色 `<CbxIcon />` 图标（严守方案 A/C 双主题）；修复冻结遥测对象测速写入抛只读 `TypeError` 问题，修复“设为主出口”误切国内直连/广告拦截等系统默认组问题。
2. **热升级与核心清淤**：修复面板一键热升级硬编码重启 `cubexd` 导致 Linux 原生 `cubex.service` 重启失效的问题，改为按 `systemd` / `OpenRC` / `procd` 动态识别重启，并将前端 3 秒盲刷改为 `/api/health` 就绪轮询平滑刷新；修复内网/回环/自定义更新源错误套用 GitHub 镜像代理导致超时的问题；完成 `GO-10` 剩余非核心路径、端口与示例私网段硬编码动态化改造。
3. **发版资产极致瘦身（21 项 → 15 项）**：彻底清除已弃用旧平台入口与冗余独立 CLI 资产；RouterOS 脚本二合一唯一保留全自动 `setup-routeros-v7.rsc`；清除 `install.sh` 中无效的 404 死降级分支；GitHub Release 正文新增「我该下载哪个文件？」速查表；全量通过 Linux 41/41 包 `go test -race` 零竞态及 3 站纯国内无代理实机闭环回归。

---

## [v9.995] - 2026-11-29

### 👑 准 LTS 稳定性加固 · 三巨头实机边界修复 · 界面降噪 · 安装脚本终态合一

1. **底层稳定性与并发加固**：修复双核切换回滚 `RWMutex` 自死锁与切核误清熔断历史问题，修复广告过滤重载未落盘、Clash API 缺鉴权与连接泄漏、多处 Goroutine/Ticker 泄漏及数据竞争，通过 Linux 41/41 包 `go test -race` 零竞态验证。
2. **三巨头与跨宿主边界修复**：修复 RouterOS 7.16 `/container` 语法兼容、非 `"bridge"` 命名网桥 IPv6 解析、`TriggerPreShutdownFailover` `/ip/dns/set` 回退与黑洞路由保护；修复 OpenWrt `fw4` 嵌套与 Flow Offloading 精确豁免、爱快 Option 6 与双 `/16` 自愈巡检及多表彻底清理；修复动态 IPv6 `nftables` 同步与 Fail-Open 恢复。
3. **界面降噪与交互修复**：彻底移除高危冗余「系统出厂初始化向导」及出厂重置前后端链路，重排系统页为等高双栏 Bento；清除旧暗色底纹与刺眼荧光渐变按钮，严守方案 A/C 双主题并锁死宽屏上限与三层圆角；修复锁屏 401 轮询风暴、平滑热重载 `ReferenceError` 与定时器卸载泄漏，生产构建彻底剥离 `mock.js`。
4. **安装脚本终态合一与无代理加固**：将全平台逻辑收敛至单一 POSIX `install.sh`（自动识别 PVE/Linux/飞牛/OpenWrt、支持无代理离线/国内镜像先就绪再停旧容器、内置 `--uninstall --purge` 与 `:2026/api/health` 强制探活）与 RouterOS `.rsc`，5 个旧专用脚本收敛为 1 个版本的 5 行弃用跳转壳；补齐 `.fpk` 双层脱敏/体积发布门禁，并通过 6 站纯国内无代理环境实机闭环验证。

---

## [v9.994] - 2026-11-29

### 👑 空间通透液态玻璃 × 深空黑钛双主题 · 驾驶舱三灯验收 · Fake-IP 白名单 · iStoreOS 离线 `.run` 安装包

1. **上线「空间通透液态玻璃（浅色）× 深空黑钛金属（深色）」旗舰双主题视觉体系**：重构全局液态玻璃与深空钛金样式令牌（`#F4F4F9` / `#0D0D11`），统一 `.cbx-card`、`.cbx-sub-card` 与 `.cbx-nav-active` 组件层次与对比度。
2. **驾驶舱新增「三灯一键连通性验收」与活跃节点实时速率展示**：集成国内直连、国外代理、Fake-IP DNS（`198.18.x.x`）三灯一键检测及双重代理冲突防呆提示，实时聚合活跃出口节点吞吐速率与微波动线展示。
3. **Fake-IP 兼容白名单增强与规则令牌兼容**：内置 116+ 常见直连真实 IP 放行白名单，支持前端规则页快捷加白并兼容 `geosite:` / `rule-set:` 规则令牌解析保存，双核编译器同步生效。
4. **应用分流极简视图与安全迁移增强**：应用分流新增「极简 / 完整视图」持久化切换；新增配置脱敏一键导出/导入 `.tar.gz` 迁移包（严格隔离运行时日志与数据库），并为未设置访问密码实例增加高危操作安全提醒。
5. **新增 iStoreOS 离线自包含 `.run` 安装包**：推出 `cubex_istoreos_v9.994_amd64.run` / `arm64.run` 自解压包，内置 `procd` 守护、LuCI 菜单及 `uninstall.sh` 干净卸载逻辑。
6. **冷启动 `0 ERROR` 就绪门控与宿主机非阻塞修复**：为后台 Telemetry / EWMA / 健康守护引入核心就绪门控以消除开机早期报错，并修复离线宿主机配置触发 `DetectLocalSummary()` 同步阻塞超时的问题。

---

## [v9.993] - 2026-11-28

### 👑 EWMA 接管范围收敛 · IPv6 多前缀集合去重与静默跳过 · 双核纯 IPv6 节点过滤与空组兜底

1. **收敛 `EWMAScheduler` 接管范围**：修复 `ManagedGroups` 为空时接管全量策略组的缺陷，明确排除 `🎯 国内流量`、所有用户手动 `Selector` 组及跨地区容灾组，仅管理真正的自动测速（URLTest）/ 故障转移（Fallback）组，避免国内流量绕行代理节点。
2. **重构 `IPv6PrefixWatcher` 为多前缀集合去重并在 `ipv6: false` 时跳过无效路由刷新**：将单值前缀状态替换为按接口与网段归并的活跃前缀集合，彻底消除双前缀交替 RA 续租引起的 `IPv6自愈总线` 循环误报；同时当配置处于 `ipv6: false` 时直接跳过 `Tier3HostRouteHeal` 与 RouterOS 路由重刷。
3. **双核 `ipv6: false` 自动过滤纯 IPv6 字面量节点并增加空组 `DIRECT` 兜底**：编译 Mihomo 与 sing-box 配置时，在关闭 IPv6 的模式下自动剔除服务器地址为纯 IPv6 字面量的节点以消除 `ip version error` 与反复故障切换，若策略组过滤后为空则自动兜底为 `DIRECT`，确保双核配置合法稳定。

---

## [v9.992] - 2026-11-28

### 👑 深浅双主题设计体系 · 视觉层次重构 · 交互防误触与手机端适配 · PVE 7.4 安装存活兜底

1. **重构全站深/浅双主题语义化设计变量并新增一键切换**：统一全站卡片、弹窗、标签与文本语义色，彻底根治浅色模式下白底白字、浅底荧光字与灰底灰字问题，深浅双模式均满足高对比度可读标准。
2. **重构终端设备卡、地区策略组卡与稳定三角综合得分卡视觉层次**：取消中等明度杂色渐变与撞色混排，同步强化左侧导航四大主控主题标题的字号、字重与层级分隔。
3. **移除应用分流节点悬停自动弹窗并全面适配手机端**：将节点详情改为右侧显式点击触发，兼顾桌面端防误触与触屏操作；手机端顶栏新增紧凑型双核切换胶囊，修复窄屏挤压、横向溢出并补足按钮触控热区。
4. **修复前端核心状态与生命周期隐患**：修复 `showToast` 报错误判与定时器覆盖、节点详情异步竞态、页面定时器/事件监听泄漏、数值空值格式化保护及未登录锁定态越权请求。
5. **补强 PVE 7.4 兼容与全平台安装脚本存活兜底**：适配 PVE 7.4 模板存储池与 cgroup v1/v2，新增 ARP 与 ICMP 联合局域网 IP 冲突检测，全平台安装脚本收尾前强制执行 `:2026/api/health` 存活探测并在失败时输出最后 20 行启动日志。

---

## [v9.991] - 2026-11-28

### 👑 sing-box v1.14.6 平滑换核 · 模块化安装脚本 · 前后端接口防漂移与宿主机自检归因

1. **平滑升级内置 `sing-box` 至 `v1.14.6` 纯静态版**：同步更新多架构 musl 静态二进制，严守零新版本独占语法规范并保持存量用户热更新兼容，12 场景全矩阵 `sing-box check` 零报错零弃用告警通过。
2. **Linux 全平台安装脚本模块化重构合并**：将通用镜像测速下载引擎与各底座逻辑拆分至 `scripts/modules/`，构建期统一装配单文件 `install.sh` 与 `install_pve_lxc.sh`，保留旧链接向后兼容转发壳并纳入 `sh -n` / `busybox ash -n` 与一致性门禁。
3. **前后端接口能力同步、路由防漂移审计与 `apiFetch` 统一收敛**：新增 `/api/v1/system/capabilities` 并扩展 `/api/v1/system/status` 实时下发双核版本、宿主平台与能力开关；清除前端版本硬编码兜底及无效 SSE 调用，收口 `apiFetch()` 请求并在健康审计新增前后端 `/api/v1` 路由静态比对门禁。
4. **新增宿主机持久化挂载自检与订阅拉取脱敏归因**：新增 `/app/etc` 与 `/app/data` 持久化目录可写及挂载点自检并接入前端顶部告警横幅与诊断卡复制；精准区分 `dns_failed`、`connect_timeout`、`tls_failed`、`http_status`、`body_too_large`、`parse_failed` 等失败类型，同时修复底层 `*url.Error` Query Token 脱敏泄露。
5. **跨主路由切换清理与持久化配置规范化**：统一规范 `host-config.json`、`ros-config.json`、`gateway_mode.json` 与 `config.ir.json` 默认值与异常端口兜底，切换主路由平台时自动清空旧平台凭据与残留。
6. **前端静态资源与历史冗余瘦身**：移除零引用 SVG 资产与过期注释，精简预压缩产物，全面对齐多架构包体大小红线。

---

## [v9.99] - 2026-11-28

### 👑 稳定性加固 · 全端去硬编码 · 容器与离线包深度瘦身

1. **稳定性与双核切换全面加固**：统一内核接口客户端并补全错误日志，修复网络波动、僵尸连接清理与自动选路异常；加固双核停启端口释放、失败自动回滚与防重入重启保护。
2. **全端去硬编码与动态拓扑识别**：统一本机地址、网关与内存配额探测，清除代码、前端及脚本中残留的静态内网地址与过期版本号兜底，防火墙转发规则改为幂等写入防止重启重复堆积。
3. **容器深度瘦身与纯净模板打包**：移除冗余 `geoip.metadb`（8MB）与容器兼容垫片，消除遗留历史镜像层并切换为纯净默认模板打包；RouterOS 镜像瘦身 21~26MB（降至 71~75MB），ARM64 Docker 镜像瘦身 25MB。
4. **新增全量体积门禁与脱敏硬校验**：发布前强制校验包体大小、零私有节点/零订阅与双核版本对齐，防止后续版本膨胀或带出本地运行态数据。

---

## [v9.98] - 2026-11-27

### 👑 双核对齐 sing-box v1.14.5 + mihomo v1.19.34 通用版 · Reality 解码与挂载路径修复 · RouterOS 旧表/悬空标记根治

1. **双核统一对齐至 `sing-box v1.14.5` 与 `mihomo v1.19.34` 通用兼容版**：全平台切换为纯静态 musl 版 `sing-box v1.14.5` 与通用指令集 `mihomo v1.19.34`，解决无高级指令集 CPU 与轻量容器运行库缺失导致的启动退出问题。
2. **修复 `VLESS-Reality` 参数引发的 `sing-box` 解码报错**：规范 `spider_x` 字段编译输出，消除 `sing-box` 配置文件解析异常，保障节点稳定握手连通。
3. **修复飞牛 `fnOS` 挂载路径错位与 `PVE LXC` 宿主误判**：将 `fnOS` 套件及编排路径统一收敛为 `/app/etc` 与 `/app/data`，并重构本地宿主探测逻辑，准确区分 Docker、PVE LXC (Alpine) 与原生 Alpine，消除容器环境误判。
4. **统一 RouterOS 路由表为 `cubex` 并根治旧表残留与跨主路由切换冲突**：在删除旧策略路由表 `table-cubex-8228` 前前置清理对应规则并自动清剿悬空 `*hex` 路由标记，同步修复从开源软路由切换至 RouterOS 时凭据与平台缓存冲突，实现自愈、重配与对称撤回零残留。
5. **全栈瘦身去冗余与脚本单一真源对齐**：清理冗余代码并统一各底座一键安装与容灾脚本版本，固化自 `v9.98` 起永久生效的五道发版硬门禁规范。

---

## [v9.97] - 2026-11-27

### 👑 根治 Docker 在线热更双进程脑裂 · 取消测速失败缓存污染 · 统一编码与闪电测速吞吐修复

1. **根治 Docker 环境网页在线更新引发的双进程端口冲突脑裂**：容器托管态下禁止主控进程自拉起，在有序停核并释放端口后交由容器入口守护进程唯一重启拉起，入口脚本同步清理残留孤儿核心，控制台并增加容器热更边界提示。
2. **取消测速失败写入 20 秒缓存污染并支持手动测速实时穿透**：延迟探测失败（延迟为 0 或超时）不再写入共享缓存并自动清理陈旧项，手动单节点、全量订阅与批量测速均绕过旧缓存发起真实探针。
3. **统一节点名特殊字符编码与斜杠回退探测**：统一测速与切线接口对中文、空格、方括号与表情符号的路径编码，并为含斜杠节点名补充 Clash 接口 404 后的真实连通回退探测。
4. **修复闪电测速空响应体归 0 及大节点数批量测速超时截断**：将延迟探测与带宽测速彻底解耦，带宽测速改用真实返回字节流的测试地址并保留 2MB 上限与超时保护，提高批量订阅测速并发并放宽前端等待窗口。

---

## [v9.96] - 2026-11-26

### 👑 智能熔断防空分组切线 · 二进制版本强校验门禁 · 宿主联动四阶段提示优化 · 家用路由部署边界细化

1. **修复单节点与空分组下智能熔断误切缺陷**：熔断回退前强制校验目标自动或容灾分组是否包含有效物理节点；当仅配置单节点或所有备选分组均为空时禁止切入空分组，原地保留等待主路由或外网恢复。
2. **强化全架构发布包二进制版本号审计门禁**：发布前自动扫描独立主控程序、离线归档包及嵌套容器镜像层内的主控可执行文件，确认全部内嵌当前目标版本号，不匹配直接阻断。
3. **优化「保存凭据并立即联动」四阶段进度提示与响应耗时**：拆分为验证连接、保存凭据、下发路由联动与刷新状态四阶段实时文案，并缩短联动后状态同步等待，消除操作完成后的悬停卡顿。
4. **细化原生底座与普通家用硬路由部署指引**：明确原生联动底座终端网关与首选 DNS 均指主路由，以及普通家用硬路由指定首选 DNS 或拆分 `198.18.0.0/16` 与 `198.19.0.0/16` 两条静态路由的适用边界。

---

## [v9.95] - 2026-11-26

### 👑 DNS 重写单条持久化 · 非 ROS 底座静默 · 节点测速与 Fake-IP 加固 · 网络中枢高对比度 · 安全直通暂停

1. **修复 DNS 重写单条添加持久化**：新增单条域名重写或局域网 A 记录后立即原子写盘并同步双核，刷新页面及重启网关服务不再丢失记录，同时保留用户清空规则状态。
2. **静默非 ROS 底座日志刷屏**：在未填写路由凭据或处于独立运行、爱快、开源软路由底座时，自动跳过后台 ROS 策略路由巡检，消除无意义告警刷屏。
3. **优化应用分流节点测速超时**：放宽 QUIC 与 Hysteria2 等协议测速超时并加入双地址回退探测，结果即时持久化，界面清晰区分未测速与超时状态。
4. **修复纯 IP 节点下 `sing-box` Fake-IP 绕过隐患**：节点列表无域名服务器时不再生成空域名通配规则导致外网解析直出，并补齐自定义直连解析地址的端口拆分解析。
5. **提升 PC 端网络中枢页面配色对比度**：优化拓扑栏、设备卡片、筛选条与探测下拉框的底色、边框及文字对比度，深浅色主题均清晰易读。
6. **新增安全直通「一键暂停代理 / 恢复运行」入口**：暂停时保持控制台与 DNS 服务在线，关闭 Fake-IP 劫持并返回真实公网地址让全屋流量直接直连上网，无需改动主路由或终端配置；界面同时区分「临时安全直通」与三大底座「撤回主路由规则」。

---

## [v9.94] - 2026-11-26

### 👑 控制面并发竞态加固 · 三底座自愈与 Netwatch 逃生回切 · 全脚本无代理容错 · 离线包兼容

1. **修复并发配置与双核热切竞态**：加固后端全局配置读写锁与并发清理安全，彻底消除软路由状态检测与在线热更链路的读写锁重入死锁，并补充主路由联动超时保护；热切、分流模式与快照全部原子写盘，完善服务停止时优先释放端口、原端口重试与守护宽限期，消除重启端口漂移与卡顿。
2. **强化三大软路由底座全链路自愈与看门狗逃生回切**：修复爱快、开源软路由及软路由系统三大底座驱动分流串台与缓存陈旧问题；修复 RouterOS 7.25.2 看门狗脚本语法与路线检索兼容性，实测断流自动切换备用 DNS 与撤回回指路由、恢复后自动回切且零错误日志。
3. **修复全套安装脚本在无代理与异常网络下的容错及配置保留**：为通用、容器及开源软路由安装脚本增加包管理器超时防卡死、无 `unzip` 回退解压、镜像超时与错误页拦截校验及原地二次重跑配置保留；修复软路由容器安装脚本名称匹配语法错误。
4. **补齐 Docker 与飞牛 FPK 离线兼容**：修正双核容器发布构建与飞牛套件内部镜像名称及挂载路径映射，离线导出与导入包在无网环境下直接加载启动。

---

## [v9.93] - 2026-11-25

### 👑 根治宿主机 DHCP 续租 DNS 自环死锁 · 防死锁 dns-hosts 规则 · 启动期自环巡检 · RouterOS 对称撤回

1. **根治宿主机 DHCP 续租引发的 DNS 自环死锁**：`sing-box` 编译配置前自动检查宿主机 `/etc/resolv.conf`，一旦发现指向 `127.0.0.1`、`::1` 或本机局域网 IP，立即自动弃用 `type: "local"` 并安全回退至上级网关或 `223.5.5.5`，彻底杜绝自己问自己的死循环风暴。
2. **接入防死锁 `dns-hosts` 规则**：将内置的公共 DNS 静态解析表（`dns.alidns.com`、`doh.pub`、`dns.google`、`cloudflare-dns.com`）正式接入 `dns.rules` 高优先级匹配，确保引导域名零外部依赖瞬时解析。
3. **新增启动期 DNS 自环巡检指引**：在 `install.sh`、`cubexd` 启动预检及体检报告中同步加入 `/etc/resolv.conf` 温和自环检测与固定静态 DNS 修复指引，绝不粗暴锁死系统文件。
4. **补齐 RouterOS 一键对称撤回**：完善 `POST /api/v1/host/bypass/remove` 对 RouterOS 的原生撤回能力，完整清理策略路由、Fake-IP 回指/黑洞、防火墙规则、地址清单与 Netwatch 探针并恢复上游 DNS，实现三大软路由底座撤回完全对称。

---

## [v9.92] - 2026-11-25

### 👑 容器镜像通用指令集兼容修复 · 双核灾备熔断与真实报错透出 · 虚拟网卡预检与老内核兜底

1. **修复容器镜像旧层残留与通用处理器兼容**：重构离线容器构建流程并增加产物指令集门禁，确保同步打包通用兼容版核心，解决赛扬 J4125 等无高级指令集设备报错退出问题。
2. **双核灾备熔断与真实报错透出**：双核连续切换失败或均不可用时立即停止死循环重试，并在控制台顶部醒目展示真实失败原因与排查入口。
3. **虚拟网卡设备预检与老内核兼容**：启动核心前预检虚拟网卡设备存在性与读写权限，缺失时直接提示修复命令；针对群晖 4.4 等老内核自动切换兼容协议栈，防止启动即退。

---

## [v9.91] - 2026-11-25

### 👑 三类主路由自愈通道严格分流 · 管理端口防串扰校验 · 跨版本在线热更兼容 · 稳定性收口加固

1. **三类主路由各自走专属通道，彻底互不串台**：修复一键自愈时爱快与开源软路由误走另一套主路由接口的问题，三类主路由严格按各自原生协议执行，消除误报错；适配爱快 4.0.317 静态路由规则格式与一键无残留撤回。
2. **管理端口按底座严格校验**：前后端按主路由类型自动切换默认端口，拦截把远程终端 22 端口误填入网页接口，防止端口串扰导致连接失败。
3. **修复跨版本在线热更判断**：兼容从旧版本平滑在线升级至 `v9.91`，避免跨号段被误判为旧版本而拒绝更新。
4. **全底座隔离实测与稳定性收口**：完成爱快、开源软路由及软路由系统三大底座的联动、二次触发去重、撤回零残留与故障逃生恢复验证，体积极简无膨胀。

---

## [v9.9.9] - 2026-11-24

### 👑 自建节点一键分流与单节点管理 · 离线失联感知遮罩 · 极简代理出站账本与实时终端 · 容器升级零清空保护

1. **铲除虚假节点与补齐单节点删除**：彻底拔除无节点时的临时示例数据，无节点时干净展示真实空状态；展开节点列表后右上角补充独立删除按钮，支持自由删除任意单个节点。
2. **自建节点自动归组与一键设为主力**：优化节点归类逻辑，自建节点 100% 自动归入自建分组并支持地区协同测速；新增主力快捷按钮，点击一键将该节点设为主力分流线路。
3. **离线失联感知与只读保护遮罩**：加固静态文件缓存控制，加入后台连续探活机制；后端停止或网络中断时立即弹出醒目离线提示并锁定只读保护，服务恢复后自动重连唤醒。
4. **极简代理出站月度账本与实时终端**：新增轻量级当月代理出站流量账本，彻底剥离直连与拦截流量；严格基于公历自然月于每月 1 日 00:00:00 准时重置清零，零硬编码天数与年份，上月消费自动原子归档至 `data/traffic_history_YYYY-MM.json`；顶栏新增实时终端入口（快捷键 L 呼出），一键查看当月代理转发累计数据。
5. **容器部署升级零清空保护与固件兼容**：优化容器磁盘挂载探查，重新执行安装脚本绝不误清空老用户历史订阅与规则配置；全面兼容 RouterOS 7.25.2 最新固件版本规范。

---

## [v9.9.8] - 2026-11-24

### 👑 家宽 IPv6 自动自愈、多平台真机协同与国内直连冷装加固

1. **家宽重拨 IPv6 自动自愈**：实时监听系统 IPv6 地址变更，宽带重拨更换前缀后自动平滑刷新路由与规则，告别重拨断流。
2. **多平台软路由真机拉平**：通过 iStoreOS 25.x 与爱快 4.0.317 实机联动与去重验证，完善 mwan3 策略放行与多 LAN 智能流控，路由与 DNS 0 冲突。
3. **真实安全遥测直观呈现**：规则列表原生呈现广告弹窗、隐私追踪、恶意劫持三类真实安全拦截计数，底层安全防护一目了然。
4. **国内直连冷装与防伪校验**：全面收敛国内加速通道并内置真实文件头校验，纯国内直连网络环境白板一键 21 秒冷装直通。

---

## [v9.9.7] - 2026-11-22

### 👑 后端并发零竞态与内存削峰 · 前端真减肥与柔光去卡顿 · 单一真理源脚本与幂等加固 · 动态背景流彻底去浮条

#### 1. 🚀 后端并发零竞态治理与主程序体积削峰
- **协程悬空泄漏彻底清零**：`StartSupervisor`、`StartEndToEndWatchdog`、`DaemonHostBoot`、`PhysicalConnectionsSampler` 及 `dataplane_watch` 全部补齐优雅退出通道，彻底消除后台协程泄漏隐患；
- **连接池与套接字泄漏根治**：遥测及健康探针全面由 raw `resp.Body.Close()` 升级为带 64KB 读取上限的 `netutil.DrainAndCloseBody(resp)`，杜绝连接池泄露与 TIME_WAIT 堆积；
- **Linux 实跑 0 Data Race**：Debian 12 环境通过 `go test -race ./...` 严苛竞态检测（重点模块 100% 满分通过，零并发暗雷）；
- **二进制极限瘦身**：剔除只读段废弃的 192KB 裸图与历史死代码，`cubexd-linux-amd64` 单二进制体积从 12.87MB 精准缩减至 **11.30 MB (-12.2% / -1.57MB)**，静置稳态控制面应用内存仅 12.04 MB。

#### 2. 🎨 前端真减肥、零补丁重构与 60FPS 柔光去卡顿
- **彻底清空 style.css 通配属性选择器**：数百行强覆写通配选择器彻底拔除，全站样式全面回归组件语义级原生类，杜绝界面数据变动时的全树样式重算；全站完成高对比度审计，0 低对比度/白底白字回归；
- **禁绝全站 backdrop-filter**：滚动区卡片与抽屉彻底移除毛玻璃背景滤镜，大幅降低显卡合成开销，实测 0 长任务卡顿（INP < 16ms，CLS = 0）；
- **全站预压缩 Gzip 降至 263.23 KB**：产物总体积净减 14.27 KB；
- **诊断抽屉去冗余**：残存卡片（`App.vue:790`）整卡彻底移除，剔除 `DeviceBrandLogo.vue` 与 `useEngineSwitch.js` 等冗余死组件；RulesTab 移除虚构的 60%/23%/17% 算法，真实展示后端拦截数据。

#### 3. 🎬 动态背景内存流加载彻底消除下载器浮条
- **彻底屏蔽 IDM 嗅探**：`ThemeBackground.vue` 升级为前端内存流（Blob URL）按需分发，配合多项防下载属性，彻底屏蔽浏览器外部下载器在页面角落弹出下载浮条；
- **内存确定性回收**：组件销毁与页面切换时自动撤销内存流地址，彻底释放浏览器内存占用。

#### 4. 📜 全仓脚本单一真理源与 BusyBox / PVE 幂等加固
- **BusyBox ash 语法排雷**：修复轻量宿主系统在解析数组语法时报错的问题，重构为通用字符串循环逻辑；
- **单一真理源同步**：确立单一修改源并自动同步至根目录主脚本，焊死哈希一致性自动门禁校验；
- **PVE 容器二次安装幂等升级**：容器安装脚本自动识别已存在环境与配置，支持重复执行平滑幂等升级，网络与配置稳固无漂移。

#### 5. 🧪 PVE 实机 CT 107 连续 20 轮双核热切长稳拷机
- **20 轮极限热切**：`sing-box` ⇄ `Mihomo` 切换成功率 20/20（100% 成功，0 报错）；
- **稳态收敛验证**：静置 3 分钟后协程收敛至 **40 个**，`cubexd` 控制面应用内存稳压在 **12.04 MB**（核心引擎 56.24 MB，总计 68.28 MB，稳居 64MiB 守护红线），打开 FDs 降至 52。

---

## [v9.9.6] - 2026-11-21

### 👑 极客高对比黑底日志终端 · 确认弹窗闭环响应 · 拦截子分类尾差严防 · 社区镜像源全面纠正

#### 1. 📜 极客高对比黑底日志终端重构（告别白底浅字）
- **日志容器强制深黑终端**：日志视口强制锁定原生高对比深黑背景（#05070e），彻底隔绝现代浏览器浅色或顶层样式穿透导致的白底问题；
- **文字对比度极客级锐化**：时间戳升级为高亮亮金，日志等级（翠绿/橙黄/鲜红）与模块标签应用鲜明视觉区隔，正文采用纯正高对比亮白（#f8fafc），即使在强光环境下依然清晰可读。

#### 2. 🖱️ 危险操作二次确认弹窗闭环（修复地区分组 ✕ 按钮无响应）
- **根除 Promise 永久挂死**：修复顶层漏引 `ConfirmDialog.vue` 组件的隐患，补齐组件挂载链路；
- **全域操作确认秒级响应**：点击地区节点组 ✕ 按钮秒级唤出晶体毛玻璃确认框，确认后即刻隐去对应地区，彻底解决长久以来的交互挂起。

#### 3. 🛡️ 拦截遥测数据真实性自洽与尾差严密防守
- **彻底清算静态 Mock 遗留**：废除卡片底部 14,820 / 5,640 / 1,220 死数据，全量接入后端真实拦截数等比响应式计算；
- **整数尾差绝密兜底**：引入严格数学兜底约束 `恶意劫持 = max(0, 总数 - 广告 - 追踪)`，确保任何数值下三项子分类之和 100% 严格等于上方总数。

#### 4. 🌐 社区一线反馈响应：OpenWrt Docker 镜像拉取全面加固
- **镜像源全面纠正**：修复 `setup-openwrt.sh` 备用拉取链错写镜像名的遗留问题，全量统一为官方公共库 `fyasshole/cubex:latest`；
- **动态版本嗅探与兜底升级**：引入 HTTP 302 重定向免 GitHub API 限流的高速版本探测，彻底剔除已弃用的历史旧版本 `Test-v4.9` 兜底。

#### 5. 🎨 顶栏减法与交互体验精简
- **顶栏去冗余**：下线顶栏右侧 🎨 主题中心按钮与后台抽屉，聚焦纯净网关控制面；
- **IDM 悬浮条防护**：动态视频背景全量注入防嗅探标签属性，彻底规避浏览器外部下载器浮条遮挡时间戳。

---

## [v9.9.5] - 2026-11-20

### 👑 动态全息主题视效引擎 · 飞牛 ARM 原生适配 · 顶栏减法去伪存真 · 60FPS 极简暮光美学

#### 1. 动态全息主题视效引擎与 HTTP 206 流式切片
- **黑金奢华动态壁纸首包发布**：推出首款官方规范动态主题包《暗夜曜金 · 奢华骷髅》（1080p 30fps H.264 CRF=25，码率 712 kbps，总体积仅 2.63 MB）；
- **HTTP 206 字节流切片支持**：后端静态媒体接口原生支持 `Range` 请求与分片响应，完美兼容 Safari / iOS / Chrome 循环播放零握手开销；
- **6 重安全防护中枢**：构筑多重校验防线，严密拦截 ZipSlip 目录穿越、未授权可执行文件、超 35MB 膨胀包以及 `--cbx-` 变量注入；
- **页面后台智能休眠**：监听浏览器 `visibilitychange` 事件，切后台自动暂停视频播放与定时器，切回前台平滑唤醒，实测宿主驻留内存稳压在 20.0 MiB（远低于 64MiB 门禁红线）。

#### 2. 飞牛 fnOS ARM 原生套件与全架构 Docker 离线镜像补齐 (闭环 Issue #7)
- **网心云 OECT 与低功耗 ARM 盒子原生支持**：修复飞牛 fnOS ARM 版安装 `.fpk` 套件时依赖外网镜像导致拉取超时的痛点，全面适配本地离线容器；
- **全架构离线镜像资产**：发布物新增 `CubeX-v9.9.5-docker-arm64.tar.gz` 离线镜像包，支持 `docker load` 毫秒级免外网离线直装。

#### 3. 顶栏去伪存真与交互减法彻底闭环
- **杜绝功能重复**：彻底剔除顶栏冗余的设置齿轮图标，由大白话数据面健康脉冲胶囊（`● 53ms`）作为唯一且纯净的排障诊断抽屉入口；
- **彻底清除无用空卡片**：彻底删除总览页中无节点或无连接时占位的 Zone 2 / Zone 3 半透明框架，全景海报 100% 纯净通透展现；
- **严格 ESC 优先级栈**：优先关闭顶层弹窗与抽屉，无浮层时绝不误触隐藏界面。

#### 4. 全栈 61 FPS 稳帧与 274KB 极简体积
- **纯 CSS 径向渐变加速**：全面用 CSS `radial-gradient` 平替高显存占用的高斯模糊，实测单帧平均耗时收敛至 16.4ms（最高 16.8ms，全程 61 FPS 稳帧零掉帧）；
- **全站预压缩体积**：全站 Gzip 总体积严格稳控在 **274.2 KB**；
- **双核双循环验证**：sing-box ⇄ Mihomo 往返 4 次热重载 100% 顺畅，14 项健康审计满分通过。

---

## [v9.9.4] - 2026-11-19

### 👑 Fake-IP TUN 路由收敛 · 彻底根治 Lucky STUN 穿透 · 顶栏减法去伪存真 · 60FPS 极简暮光美学

#### 1. Fake-IP TUN 路由收敛与 Lucky STUN 穿透彻底根治 (闭环 Issue #6)
- **非对称回程黑洞根治**：深入剖析飞牛 fnOS / PVE All-in-One 架构下 Docker 容器网络冲突，彻底将 sing-box / Mihomo TUN 由全网段接管收敛至严格的 `198.18.0.0/15`（IPv6 开启时精准追加 `fc00::/18`）；
- **实机路由表眼见为实**：彻底清除了 Table 2022 中 50 余条非私网网段劫持，外网流量直达物理接口，实测 Lucky v3.8.1 TCP/UDP STUN 穿透由对称型 NAT 彻底恢复为全锥型 NAT（Full Cone），外网访问直达飞牛/NAS 物理接口；
- **STUN/TURN 精准前缀正则**：引入高精度域名正则 `^(stun|turn)[0-9]*\.` 与 `\.(stun|turn)[0-9]*\.`，零误伤海外正常域名，STUN/TURN 流量与 BT/PT 任务实现真正的物理芯片线速直连直出。

#### 2. 大白话数据面中枢与 1ms 物理极速探活
- **根除 200ms 超时病根**：将底层健康探活端口由 1053 精准对齐为实际监听的 53 端口，探活耗时从 201ms 压缩至 1ms 物理极限；
- **三态健康脉冲胶囊**：采用暮光冰晶固定顶栏，大白话展示实时网络健康态，作为唯一纯净的排障入口，一键直达右侧诊断抽屉。

#### 3. 顶栏去伪存真与全站极致轻量化 (60FPS · 269KB Gzip)
- **大刀阔斧做减法**：彻底剔除顶栏吃灰的居中大搜索框与快捷键徽章，彻底删除总览页冗余空卡片；
- **去除重复入口**：移除重复的齿轮图标，精简交互栈，ESC 键严格按层级关闭抽屉，杜绝按键冲突误触；
- **纯 CSS 矢量光晕**：替换高耗能的 `filter: blur(80px)`，使用纯 CSS `radial-gradient` 渐变网格，实测单帧耗时稳定在 16.8ms（全程 60FPS 丝滑不掉帧）；
- **极致体积瘦身**：全站 Gzip 压缩包严格稳控在 **269.5 KB**。

#### 4. 壁纸资产解耦与开源合规
- **净室开源合规**：公开仓库与发行包 100% 剥离第三方壁纸素材，内置原创暮光冰晶几何矢量底图；
- **私有化挂载安全防护**：后端静态接口支持 `/etc/cubex/data/wallpapers/` 槽位本地挂载，并加入白名单与 `filepath.Base` 防路径穿越加固。

#### 5. 双核双循环与软路由三巨头三位一体门禁
- **双核 4 次热切闭环**：sing-box 与 Mihomo 往返 4 次热重载切换，直连、代理与 DNS 零错误；
- **健康自检 14 项满分**：14 项自动化健康审计通过率 100%，零警告零阻断。

---

## [v9.9.3] - 2026-11-19

### 👑 多底座防劫持锁死 · 100ms 激进探针 0 误熔断 · 64MiB 黄金削峰档

#### 1. 真实应用层 DNS A 报文探针与“2 败 / 3 胜”迟滞防抖
- **根治 UDP Dial 假检测**：摒弃底层无实际 I/O 交互的 `net.DialTimeout("udp")` 伪检测，落地基于真实应用层 DNS A 报文（ID 0x1234, localhost）的主动轮询真探针，确保双引擎核心事件循环真正处于健康收发状态；
- **严格迟滞防抖状态机**：设计“连续 2 败标记故障、连续 3 胜复位健康”的严密状态迁移，实测精准恢复耗时 **2350ms**（1s 采样周期 × 3 次确认），彻底杜绝网络微小波动导致的频繁状态震荡；
- **计划内切核 1500ms 宽限态**：主动执行双核切换时进入计划内安全宽限，返回 `{"state":"switching"}`，确保主路由看门狗探测平滑过渡。

#### 2. 100ms 激进探针 10 轮带载切核 0 误熔断
- **5 倍超高频极限拷机验证**：在探测周期压缩至 100ms（RouterOS Netwatch 默认 500ms 的 5 倍极限频率）的严苛条件下，完成 10 轮千兆满载双引擎热切换；
- **0 误熔断、0 路由震荡**：切换过程毫秒级微秒级原子缓存响应，空载常态切换耗时 **~330ms**，千兆满载极限拷机耗时 **~374ms**，峰值安全窗口严格收敛于 **< 520ms**。

#### 3. RouterOS v7 × 爱快多 WAN 纯净防劫持与 L3 路由锁死
- **RouterOS v7 锁死策略路由表**：新增 `/routing/rule` 独占策略 `lookup-only-in-table table=main`，阻断多 WAN PCC/NTH/ECMP 流量劫持，并在 Mangle prerouting 首部注入 `accept` 兜底放行，具备自愈幂等性；
- **爱快多 LAN 网段自适应**：通过 Web-RPC 动态探查宿主真实 LAN 接口与子网，精准注入 `198.18.0.0/15` 回指路由并豁免七层流控，杜绝丢包。

#### 4. 全平台锁定黄金平衡档 `GOMEMLIMIT=64MiB GOGC=100`
- **极致削峰与性能甜点**：在 Go 控制面、子进程管理、LXC OpenRC、Docker Compose 及部署脚本中全栈对齐参数；
- **吞吐损耗 < 1%**：千兆线速跑满时，GC 主动削峰将物理内存死死锁定在 **87MB** 以内，测试结束后迅速回落至 **~30MB** 常态基线。

#### 5. 实机 193 FD 极简纯净基线与 0 泄漏
- **句柄层级全解剖**：实机解剖确认 `cubexd` 仅持有 16 个 FD，代理内核持有 177 个 FD，总计 193 个活跃 FD，0 僵尸进程、0 临时文件泄漏。

#### 6. 架构 README 彻底去版本号与免维护改造
- **全动态徽章与 latest 入口**：主页接入 Shields.io 动态版本徽章，所有资产清单与下载链接统一收敛为泛化规则与 `/releases/latest`，小版本发布 README 零改动。

---

## [v9.7.0] - 2026-11-16

### 👑 业务级智能择优与零流量稳定三角引擎发布

#### 1. 零额外流量「稳定三角」节点评分引擎 (Latency Median × Passive Bandwidth × HTTP Jitter)
- **拒绝非必要流量损耗**：彻底摒弃传统方案中定时下载 64MB 大文件测速的弊端，保护用户订阅流量；
- **延时中位数** (权重 40%)：取最近 10 次轻量探测的中位数，自动过滤偶发尖峰；
- **HTTP 抖动** (权重 30%)：计算相邻探测耗时绝对差值的滑动平均，精准识别忽快忽慢劣质线路；
- **被动吞吐采样** (权重 30%)：仅在连接突发流 $\ge 256\text{KB}$ 时高水位峰值采样，未压测节点赋予 75 分基准分，闪电测速单次严格锁死 $\le 2\text{MB}$；
- **全局健康评分**：控制台与节点列表直观展示 0~100 综合分，低于 60 分自动标红预警。

#### 2. 业务级智能择优引擎 (Target-Aware Smart Failover / TTFB Routing)
- **固定容量极简开销**：采用硬上限 512 条的固定容量 LRU 缓存，收敛至二级主域名或特征段，新增内存占用严格 $< 256\text{KB}$；
- **无感秒级自愈优选**：针对特定目标连续 2 次超时或首包耗时 (TTFB) $> 350\text{ms}$ 时，自动优选组内对该目标响应最快节点，支持衰减周期自动恢复。

#### 3. 动态分流组布尔匹配引擎 (ALL / OR / AND)
- **高级关键词筛选**：策略组创建与编辑支持「全部」、「OR (命中任一)」、「AND (同时命中所有)」三档布尔组合，实时预览匹配节点。

#### 4. 三级树状折叠连接树与一键改分流
- **三级折叠视图**：按终端设备 (MAC) 聚合 -> 按分流组展开 -> 具体网络连接，支持自定义局域网设备别名；
- **一键秒级改分流**：单条连接旁提供一键改分流按钮，秒级注入分流规则，现有长连接与 NAT 会话 0 震荡、0 中断。

#### 5. Chrome 现代 Web 规范赋能与 20MB 极低内存稳态
- **现代原生组件**：节点四宫格透视卡与改分流弹窗全面采用原生 `<dialog>` 与 Popover 浮层，消除复杂 JS 坐标轮询；
- **零布局抖动 (Zero CLS)**：列表容器全面实装 CSS Containment 与 `content-visibility: auto`，高频网络刷新 0 抖动，交互响应 INP $< 50\text{ms}$；
- **Go 运行时深度削峰**：落地 `GOMEMLIMIT=18MiB`、`GOGC=15` 与 `madvdontneed=1`，改分流与双核热切换全程物理内存严格保持在 20.0 MB。

#### 6. 软路由三巨头单机共生自闭环
- **一键自闭环脚本**：新增 RouterOS v7 容器脚本 (`install_ros_container.rsc`) 与 OpenWrt Docker 单机脚本 (`install_openwrt_docker.sh`)；
- **微子网与看门狗**：全自动创建 `172.17.0.0/30` 点对点隔离微网，自动注入 `198.18.0.0/15` 回指路由与毫秒级 Netwatch 逃生看门狗，宿主 0 侵权。

---

## [v9.6.0] - 2026-11-15

### 👑 极致瘦身、零硬编码与 29MB 超低内存基线

- **静态资产离线预压缩**：编译期离线 Gzip 预处理，静态资源体积缩减 72.5%（952KB -> 262KB），零拷贝直接透传；
- **全栈硬编码清零**：全面解析 Linux 内核 `/proc/net/route` 与网卡接口表，自动嗅探网关与子网，杜绝假 IP 兜底；
- **全仓句柄与连接池防漏**：接入 `DrainAndCloseBody` 64KB 限界排空守卫，后台定时器配对回收，稳态仅 36 协程、29.21MB 物理内存；
- **前端遥测非响应式冻结**：对高频遥测帧实施 `Object.freeze`，剥离 Vue 3 递归 Proxy 开销，保障 60/120FPS 丝滑流畅。
