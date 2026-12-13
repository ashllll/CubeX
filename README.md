# CubeX：Raspberry Pi 5 网关 × UniFi Cloud Gateway Max

[ashllll/CubeX](https://github.com/ashllll/CubeX) 是面向 **Raspberry Pi 5 与 Ubiquiti UniFi Cloud Gateway Max（UCG Max）** 的 CubeX 部署与适配分支。**UCG 继续做主路由；只有接入受管 VLAN 的设备才把 Pi 当网关和 DNS。** 要让一台电脑使用分流，把它接入受管网络即可；不必为了这台电脑，把电视、智能插座和全家的 DNS 一起迁到 Pi。

> 上游对 CubeX 的介绍：“轻量双核透明网关（支持 Mihomo 和 sing-box 两大内核）”。——[zyeyefyass/CubeX，v10.2.5 README](https://github.com/zyeyefyass/CubeX/blob/v10.2.5/README.md)

本分支从上游 `v10.2.5`（`a7b5a73`）演进，不是 Ubiquiti 官方产品，也不是在 UCG 上安装另一个代理内核。下文区分**仓库代码、现场配置和实测结果**；上游其他平台的安装包、性能数字和断网恢复承诺不作为本拓扑的验收依据。

## 1. 网络架构：谁发地址，谁决定出口

| 范围 | 网关与 DNS | 数据实际怎么走 | Pi 停机意味着什么 |
| --- | --- | --- | --- |
| 主网：电视、智能家居、普通终端 | UCG 提供 DHCP，默认网关、DNS 自动下发；抽查主网终端两者均为 UCG | 终端到 UCG，再走 UCG 的 WAN；没有把主网指向 Pi 的策略路由或静态路由 | 所查 UCG 配置没有把 Pi 放在必经路径上。未做断电演练；设备自行设定的代理或 DNS 不在此结论内 |
| 受管网络：VLAN 20 | UniFi 侧为仅 VLAN 网络；Pi 上的 dnsmasq 只发 DHCP（`port=0`），客户端的网关和 DNS 均指向 Pi 的 VLAN 接口 | 客户端经 `proxy20` 到 Pi，CubeX DNS 按规则返回真实 IP 或 Fake-IP；受管流量按宿主路由、TUN 和内核规则直连、代理或拒绝 | 该 VLAN 依赖 Pi；两个订阅间的切换不能替代 DHCP、DNS 或网关，不保证 Pi 离线后自动回到 UCG |
| 下载直连例外 | 仍在受管网络，不是把整台 NAS 移到主网 | 匹配宿主例外的包查 Linux `main` 路由表，经 Pi 的上联 `wan0` 做 NAT，再交给 UCG。这里的 `wan0` 是 **Pi 的接口**，不是运营商公网接口 | 直连绕过代理节点，不绕过 Pi 或 UCG |

**UCG 的职责。** 管理主网、AP/交换端口的 VLAN 归属和互联网出口。已核对的安装有两个 WAN，IPv4/IPv6 DNS 均选“自动”；策略表中策略路由、静态路由、DNS 记录均为 0，两个 WAN 都有主网的源地址转换规则。在线电视、智能插座和智能家居网关列在主网。这说明的是该安装的默认路径，不代表必须有两条宽带，也不代表已读出运营商动态分配的 DNS 地址。

**Pi 的职责。** ARM64 Linux 提供受管接口、转发、宿主防火墙和回程 NAT；CubeX 提供 DNS、透明代理与管理面。受管 VLAN 已把 Pi 作为网关，因此不需要为此方案把主网的 `198.18.0.0/15` 指回 Pi。若改成同一子网的按设备接管，必须另外设计 DNS 指向、Fake-IP 回程、ACL 和 IPv6 路径；只加一条静态路由不能接管绕开 DNS 或访问真实 IP 的连接。

## 2. 软件架构：从配置到一个实际连接

| 部件 | 入口 | 职责 |
| --- | --- | --- |
| Web 控制台、CLI、守护进程 | [Vue 界面](web/src/)、[cubex](cmd/cubex/)、[cubexd](cmd/cubexd/) | 面板和 CLI 调用同一控制面 API。已构建的面板由 [Go embed](cmd/cubexd/embed.go) 嵌入守护进程，运行面板不要求 Pi 启动 Node.js 服务 |
| 配置与订阅 | [配置模型](internal/schema/ir.go)、[策略组](internal/schema/groups.go)、[订阅解析器](internal/sub/parser.go) | IR（统一中间表示）保存网络、档位、订阅、节点、组和规则。刷新先解析、净化节点，再同步组成员和规则目标；不要把生成的内核配置当成配置源 |
| 编译与运行 | [编译器](internal/compiler/)、[引擎管理](internal/engine/manager.go) | 同一份 IR 可生成 Mihomo 或 sing-box 配置。切换有预检：新配置未通过 dry-run 时，不先停正在运行的内核。保存成功不等于运行中内核已经加载成功 |
| 数据面与主机识别 | [数据面](internal/dataplane/)、[网关指纹](internal/netenv/router_fingerprint.go)、[主路由状态接口](cmd/cubexd/routes_ha.go) | 宿主把需要接管的流量送入 TUN；活动内核按规则选出站。识别 UniFi OS 用于正确显示主路由状态，不会代替管理员向 UCG 下发路由 |

现场使用 `cubex.service` 管理 `/opt/cubex/bin/cubexd`，工作目录为 `/opt/cubex`，持久配置采用 `single_store`（`/opt/cubex/store`）。Linux 服务、接口名和防火墙规则是这套部署的组成部分，**不是把本仓库克隆到 Pi 后就会生成的配置**。切换记录中的内核为 Mihomo v1.19.28 和备用 sing-box v1.14.8；下文的实流验收针对 Mihomo，不代表两套内核同时处理同一连接。

该安装的端口：DNS `53`、混合代理 `7890`、重定向 `7892`、TProxy `7893`、内核控制 API `9090`、CubeX 面板/API `2026`。混合代理供显式代理客户端使用，和“整个 VLAN 把 Pi 当网关”是不同入口。端口监听不等于主网能访问；不要把面板、内核控制 API 或开放代理暴露到 WAN。为面板启用鉴权，并在宿主或网络边界限制管理来源。

## 3. 分支相对上游改了什么

| 提交 | 改动与边界 |
| --- | --- |
| [39a4b5a](https://github.com/ashllll/CubeX/commit/39a4b5a0118babd27c7be98cac460830b540ddd5) | 通过网关 OUI 和 HTTP/HTTPS 指纹识别 UniFi OS，不再把检测到的 UCG 当作 RouterOS 探测；状态页区分旁路模式与 Netwatch。增加当前档位的 QUIC 降级开关和 API、gVisor TUN 默认值、启动后异步订阅刷新，并更新嵌入式面板 |
| [7b3036a](https://github.com/ashllll/CubeX/commit/7b3036a9e84f3d623728b2ebac30012905ea8e65) | 对齐代码与打包默认配置；修复订阅改名后 AI 组失效、仅含内建目标的空壳组抢占 AI 路由，以及手动订阅被启动刷新拉取的问题；用属性测试锁定这些约束 |
| [97e5b90](https://github.com/ashllll/CubeX/commit/97e5b90c6f2845e327cb49ed9b7765341ebf714c) | 加入 [Pi 5 切换记录](docs/CUBEX_PI5_DEPLOY_LOG.md)。它是历史快照，记录并行实例、灰度、切换、修复和当时的规模，不是新的默认配置或一键安装脚本 |
| [5c77fb7](https://github.com/ashllll/CubeX/commit/5c77fb7c7db259a7f5aad98b356c83b594cf7876) | 把结构净化前移到订阅解析层，避免非法条目先计入节点数、IR 和策略组；覆盖 Clash YAML、sing-box JSON 和 URI/编码订阅入口。新增[回归测试](internal/sub/parser_structure_gate_test.go)。该改动已包含在下文记录的 `4293dfe` 部署中 |

### QUIC 与 TUN

- 新建配置的 TUN 栈为 `gvisor`，现场接口为 `cubex-tun`。新默认值不是要求覆盖已有安装的手动选择。
- 系统页控制当前档位的 `quic_block`：[接口](cmd/cubexd/routes_core.go) `GET /api/v1/network/quic-degradation` 可查；显式保存档位或通过该接口 POST 时，开启映射为 `smart`，关闭映射为 `direct`。普通启动读取旧配置不会借此重写已有策略。API 区分已保存、已应用和保存后重载告警。
- 在此 [Mihomo 编译路径](internal/compiler/mihomo.go) 中，智能模式针对 UDP 443/8443：国内 IP 有直连分支，YouTube/Google 有针对性拒绝规则，让支持回退的客户端改用 TCP。它不是封锁所有 UDP，也不保证所有应用都会回退。现场撤掉了宿主对该 VLAN 这两个端口的一刀切拒绝，否则包会在进入内核规则前被丢弃；未因此取消下载例外或其他防火墙边界。

### 订阅、AI 路由与故障切换

- 守护进程启动约 10 秒后异步尝试刷新；后台刷新只拉取已启用、允许自动更新且配置了地址的订阅。仅手动更新的订阅保留缓存，按需从面板刷新。结构清洗会过滤公告、空地址、非法端口、不可用的本地回环目标等，并给重名节点分配不同名称；**不会**通过一次探活删除暂时不通的节点，也不会修改供应方的订阅链接。
- [同步保护](internal/sub/auto_sync.go)区分空结果、节点数异常下降和内容未变：原有效数至少为 10 且新数低于原数的 30% 时，常规更新触发保护；节点指纹不变可跳过重载。检查日志和生效配置，不要仅凭按钮返回“已保存”判断成功。
- [AI 分组逻辑](internal/compiler/quic_ai.go)保留仍有效的用户成员。订阅改名导致成员全部失效且有合适候选时才补组；自动候选排除内地、香港、澳门。两个编译器在 `AI 专线`、`AI`、`OpenAI` 等候选中优先选仍有非内建有效成员的组。这里的“有效”是配置能引用，不等于延迟测试通过或某服务保证可用。
- **现场分流不是项目默认值。** 该安装使用两个订阅池：AI 与主要外网业务优先池 A，下载/视频优先池 B；兜底选择与显式业务规则要分别看。池内 URLTest 周期为 300 秒，保留订阅有效成员，不把某一次测速的胜者写死。跨池主备用 fallback 或现场配置的选择组表达；手动 select 不是自动故障切换。由 CubeX 与当前内核调度，没有另装常驻脚本改组。规则按顺序匹配，同一域名最终去向取决于第一条命中和实际组成员。

## 4. 在 Pi 5 上构建、部署和升级

以下为 **Linux arm64** 的构建方式和迁移顺序，不是覆盖现网的无人值守脚本。准备 64 位 Linux、systemd、可用的 `/dev/net/tun`、IP 转发、正确的 VLAN 接口，以及与所选内核版本匹配的二进制、规则集和地理数据。确认 UCG、交换端口和 AP 对受管 VLAN 的标签一致；同一广播域只能保留预期的 DHCP 服务。主网网关和 DNS 不用改。

**构建本分支，而非下载同版本号的上游二进制。** 在干净检出中使用满足 [go.mod](go.mod) 的工具链（声明为 Go 1.26.0），记录提交号：

```sh
git clone https://github.com/ashllll/CubeX.git
cd CubeX
git rev-parse HEAD
go test ./internal/schema ./internal/sub ./internal/compiler ./internal/netenv ./cmd/cubexd
out=$(mktemp -d)  # 在仓库外构建，避免未跟踪的产物影响 VCS 标记
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$out/cubexd" ./cmd/cubexd
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$out/cubex" ./cmd/cubex
go version -m "$out/cubexd"
```

以上使用仓库已提交的面板资源，产物是控制面和 CLI，**不包含外部代理内核或完整系统镜像**。若修改 Web 界面，还需按 [前端配置](web/package.json) 构建并更新守护进程嵌入的资源。不要仅凭面板版本或上游 Release 标签判断 Pi 上运行的是哪个提交。

1. **留退路。** 在 UCG 和 Pi 上分别保存可恢复的基线；在 Pi 上保存现用二进制、完整 store、与 store 独立的旧 data 和 etc 目录、内核/规则资源、服务单元、DHCP、nftables、路由表和策略路由。记录校验和、权限和持久化位置。备份会包含订阅与凭据，限制访问，不放进 Git。保留独立于受管 VLAN 的管理通道。
2. **先并行，后切换。** 在隔离目录、备用监听端口验证新构建；首次试跑不接管 TUN，不启动第二个正式 DHCP。原迁移先用 netns 和一台客户端验证 LAN、DNS、直连和代理，再扩大到 VLAN，并设定时回退。历史操作脚本和现场网段不是仓库的通用安装器。
3. **正式布局。** 将已校验的 `cubexd`、`cubex` 和内核置于部署目录对应位置；保留 store、规则资源和配置所有权。现场服务命令为 `/opt/cubex/bin/cubexd -dir /opt/cubex -listen 0.0.0.0:2026`（实际绑定所有接口，访问权限需单独限制），使用 `CUBEX_STORAGE_MODE=single_store`、`CUBEX_STORE_DIR=/opt/cubex/store`、`CUBEX_MIHOMO_BIN=/opt/cubex/bin/mihomo`、`CUBEX_ENABLE_HOST_MASQUERADE=1`、`CUBEX_DISABLE_MBB=1` 和 systemd 的 `Restart=always`。监听范围应按管理网设置，不能把绑定所有地址当作访问控制。替换和重启安排在维护窗口。
4. **迁移宿主规则。** 受管 VLAN 的 dnsmasq 只做 DHCP；CubeX 接管 DNS。迁移原先独立运行的 Mihomo、DNS 服务、旧 TUN、透明转发和路由优先级时逐项确认归属；不能为了清理而停掉 CubeX 正在使用的 Mihomo，或清空整机 nftables。现场 VLAN IPv6 与主网配置不同，宿主仍有限制；不要从主网启用 IPv6 推断 VLAN IPv6 已接管或无泄漏。
5. **保留下载例外。** 现场按专用下载源子网，或 NAS 发布地址与指定 TCP/UDP **源端口**识别一部分直连流量，继而经 `main` 和 `wan0` NAT。接口、源地址及端口按自己的部署确定。不要泛化为“整台 NAS 全直连”；同机的下载中心、独立 qB WebUI、RPC 提交端口和公网 Peer 端口不是同一个对象。

### systemd 下升级 CubeX 控制面

适用于 Linux cgroup v2、systemd、单槽 Mihomo（`CUBEX_DISABLE_MBB=1`）。需要支持 pidfd 和原子文件交换的 Linux、curl、flock、sha256sum 和 GNU coreutils。主服务和程序目录由 root 管理，`bin` 目录为 root 所有、权限 0755。服务使用 [cubex-handoff.conf](scripts/systemd/cubex-handoff.conf) 作为 `cubex.service.d/50-live.conf`，由 systemd 管理整个服务组。普通启动保持原有模式，交接功能仅在已启用该配置的兼容控制面生效。

首次启用时，须在启动兼容控制面前安装上述配置并重读 systemd 单元。给正在运行的旧守护进程加配置无法解除已有内核的父进程死亡信号。若原内核由旧控制面启动，必须保留其父进程直至该内核退出。不要手动结束、恢复或按名称清理旧进程。

已启用交接的服务可用 [升级脚本](scripts/systemd/upgrade-controller.sh) 交付可信的新版控制程序。下例在已核实来源的 ARM64 构建目录执行。先独立核对发布来源及预期 SHA-256，再用脚本暂存并触发交接。

```sh
expected=$(awk '$2 == "dist/cubexd-linux-arm64" {print $1}' SHA256SUMS)
sudo sh scripts/systemd/upgrade-controller.sh dist/cubexd-linux-arm64 "$expected"
systemctl show cubex.service -p MainPID -p NRestarts
curl --fail --silent --show-error http://127.0.0.1:2026/healthz/dataplane
```

脚本校验文件并执行 `systemctl reload cubex.service`。旧控制面将面板监听套接字和日志管道传给候选进程，候选进程连续三次通过内核、Clash API、TUN 与合成 DNS 健康检查后才允许切换。程序文件原子交换，systemd 确认新主进程后旧控制面退出。接管期间沿用现有运行规则和连接，不触发启动订阅刷新。启用此模式后，两处面板升级入口只激活已暂存的兼容版本。

候选文件位于 `bin/cubexd.next`，校验文件是同名文件加 `.sha256`，仅含十六进制摘要。更新成功后 `cubexd.next` 保留上一版，校验文件移除。校验或启动失败时保留在用控制面，先核查服务日志与暂存文件。手动替换暂存文件前须确认没有进行中的升级。以 systemd 的 `MainPID` 和 `/proc/<PID>/exe` 验证生效版本。常规 restart、重装、重启设备及替换代理内核均不属于此交接流程。

## 5. 验收：怎样判断配置真的生效

先在 Pi 本机运行只读检查，再分别从主网和受管 VLAN 测试。按现场设置调整服务名、端口和接口；分享日志前去除订阅、域名访问记录和设备标识。

```sh
systemctl is-active cubex.service
curl -fsS http://127.0.0.1:2026/healthz
curl -fsS http://127.0.0.1:2026/healthz/dataplane
ip -brief link show cubex-tun
ip rule show
ip route show table main
ss -lntu
```

### 2026-12-11 19:18（UTC+8）｜Pi 5 部署验收

**上线版本：**从 `97e5b90` 升级到部署时的 [main 提交 `4293dfe22308204a1093927fff91e0054069e541`](https://github.com/ashllll/CubeX/commit/4293dfe22308204a1093927fff91e0054069e541)。干净工作树构建 Linux ARM64 产物（`vcs.modified=false`），替换 `cubexd` 和 `cubex`。重启后从运行进程读取的 `cubexd` SHA-256 与构建产物一致：`1872c4cb57aff072711b76ea784bc1de878ded7a8e2c5c63c9028fb2169fd608`。Mihomo 内核文件及 systemd 单元未变，未修改 UCG Max 配置。

| 检查 | 部署后实测结果 |
| --- | --- |
| 服务健康 | `/healthz` 返回 200 和 `ok`；数据面报告健康，Mihomo、TUN 和内核控制 API 均已就绪。 |
| 手动更新订阅 | 两个已启用订阅均拉取成功，失败 0；两者更新时间均推进，仍为手动更新。两池分别为 19、48 个节点；67 个节点和 22 个配置组均能在运行内核中找到。数量是本次快照，不是健康阈值。 |
| 配置与规则 | 持久化网络、DNS、档位和 IR 规则与备份一致；生效配置中 1668 条编译规则的顺序和内容未变，运行内核也报告 1668 条。命中次数和时间戳随流量变化，不参与规则内容比较。 |
| 双网 DNS 与国内访问 | 同一外部 API 域名在主网得到非 Fake-IP，在受管 VLAN 得到 Fake-IP；两网访问百度均为 HTTP 200。 |
| AI 分流 | 从受管 VLAN 发起 HTTPS 请求，并按该连接的源端口核对内核记录：OpenAI 命中「AI 专线」，经订阅池 A；未带凭据访问 `/v1/models` 得到预期的 401。这证明请求到达服务端，不代表账号鉴权成功。 |
| 视频分流 | 用相同方法核对 YouTube 连接：命中「YouTube」组，经订阅池 B，返回 HTTP 200。该结果描述本次连接，不固定今后的出站节点。 |

**当天较早的独立检查，不计入本次升级复测：**UniFi 显示受检电视和 IoT 在主网，主网终端抽样所得网关、DNS 均为 UCG；YouTube UDP/443 与 Google UDP/8443 曾实际命中 REJECT，国内 IP 的 QUIC DIRECT 分支仅确认已加载；飞牛下载中心的一个活跃 Peer 曾在 VLAN 和 `wan0` 上匹配到同一双向连接，未据此认定所有下载或独立 qB 客户端都直出。

## 6. 故障定位和回滚

- **面板正常、VLAN 断网：**先看客户端是否拿到正确的 VLAN 网关/DNS、Pi 是否转发、TUN 和接口方向是否正确，再查宿主防火墙是否在内核规则之前丢包。不要通过修改主网 DHCP 来“修复”受管 VLAN。
- **订阅更新或保存后流量没变：**区分手动模式、解析失败、同步保护和已保存但重载失败。检查活动内核日志及 dry-run；曾遇到缺失 `GeoSite.dat` 后等待下载导致预检超时。应先验证规则/数据文件可用和新配置能编译，而不是先停止可用内核。

- **已知未验证项：**两个订阅同时故障、Pi 断电后的全设备表现、受管 VLAN 全量 IPv6、独立 qB 的所有连接以及两套内核的完全等价行为。升级会中断部分连接；控制面预检或桌面浏览器测试不能替代故障演练。

### 回滚此次部署（仅在需要时执行）

**本次已校验备份，未执行回滚。** 部署前在 Pi 上创建了仅 root 可访问（`0700`）的目录 `/var/backups/cubex-before-4293dfe-3q1eyu4r`。其 `cubex/` 是整份 `/opt/cubex` 的副本，包含旧程序、内核、store 和规则资源；目录另存 `cubex.service` 与 `manifest.json`。切换前已对照源目录核验 2104 个常规文件的 SHA-256、权限和属主，并确认服务单元内容一致、备份 IR 可解析。备份含私有配置，不应上传或粘贴到工单。

1. **先准备，不停服务。** 从独立管理通道登录 Pi，确认备份可读、磁盘空间够用。在 `/opt` 同一文件系统内建一个新的 root 私有暂存目录，用 `cp -a` 将备份中的整棵 `cubex/` 复制进去。按清单复核暂存树；旧 `bin/cubexd` 的 SHA-256 应为 `438aa652393aba3a69266703016a42e05930cf1820d5f5722e7452a206c7bc08`。不匹配就停止，不切换。恢复整个 store 会撤销备份之后的订阅刷新和配置修改。
2. **在维护窗口切换。** 执行 `systemctl stop cubex.service`，把当前 `/opt/cubex` 重命名到同文件系统内一个未占用的位置留存，再将已校验的暂存树重命名为 `/opt/cubex`。不要覆盖式混拷新旧文件。若第二次重命名失败，先将刚移走的目录放回原位再启动服务。本次服务单元未变；若待恢复现场的单元已变，先留存该单元，再从同一备份恢复并运行 `systemctl daemon-reload`。
3. **启动并复验。** 执行 `systemctl start cubex.service`，等待上节两项健康检查通过，核对运行进程的可执行文件哈希与旧版一致。再对照上表复测订阅、双网 DNS、国内 HTTPS、AI 和视频策略链。若恢复版仍不健康，保留日志及两套目录排查，不启动第二套 DHCP 或 DNS，也不通过修改 UCG 来补救。

## 来源与署名

原作者 **zyeyefyass**；本仓库维护的是 Pi 5 + UCG Max 的非官方分支，不改变原项目和第三方内核的归属。上游 [版本与历史](CHANGELOG.md) 和 [早期 Pi 迁移记录](docs/CUBEX_PI5_DEPLOY_LOG.md) 分别用于追溯版本和现场切换，后者的旧组数、服务状态不应当作当前默认值。仓库同时保留 [LICENSE](LICENSE)、[COPYRIGHT.md](COPYRIGHT.md) 和 [DECLARATION.md](DECLARATION.md)；其中对许可的表述不一致，本分支不另作重新授权或官方背书的声明。
