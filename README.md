<div align="center">

<img src="assets/logo.png" width="88" height="88" alt="CubeX">

# CubeX · 树莓派 5 × UniFi UCG Max

[![CubeX 版本](https://img.shields.io/badge/Version-v10.2.9-007AFF?style=flat-square)](meta.json)

**主网由 UCG 管理，需要分流的设备接入专用 Wi-Fi 或网口。**

[网络拓扑](#网络拓扑) · [配套环境](#配套环境) · [分支特性](#分支特性) · [构建与接入](#构建与接入) · [控制面升级](#控制面升级) · [监控与验收](#监控与验收) · [故障定位与回滚](#故障定位与回滚)

</div>

感谢原作者 **[@zyeyefyass](https://github.com/zyeyefyass)** 和 [CubeX 上游项目](https://github.com/zyeyefyass/CubeX) 的贡献者。得益于你们开发的 Web 控制台、订阅管理和规则编译器，用户可以用同一套配置管理 Mihomo 和 sing-box 两种代理内核。

[ashllll/CubeX](https://github.com/ashllll/CubeX) 基于上游 [v10.2.8](https://github.com/zyeyefyass/CubeX/tree/v10.2.8)。CubeX 运行在树莓派 5 上，配合 UniFi Cloud Gateway Max（UCG Max）使用。电脑连上专用 Wi-Fi 后，树莓派负责解析域名并决定哪些连接直连、哪些走代理。电视和智能家居留在主网，继续使用 UCG。本分支与 Ubiquiti 无官方关联。

## 网络拓扑

主网设备直接使用 UCG Max。需要分流的设备接入独立的虚拟局域网（VLAN 20，下文称为受管网），由树莓派提供网关和 DNS。图中箭头表示设备访问互联网时的流量方向。

![主网设备经交换机或 AP 到达 UCG Max。受管设备通过 VLAN 20 进入树莓派的 proxy20，分流后经同一根网线的 wan0 回到主网，由 UCG Max 选择互联网出口。](assets/network-topology.svg)

**一根网线怎样同时进出？** 树莓派的物理网口 `wan0` 接到交换机。带 VLAN 20 标签的流量由子接口 `proxy20` 接收，CubeX 按规则选择直连或代理，再通过 `wan0` 不带标签地发往 UCG。第二个网口 `lan0` 未启用。

- **域名解析**由 CubeX 按规则返回真实地址或临时映射地址（Fake-IP）。受管设备的网关就是树莓派，访问映射地址时流量自然回到树莓派，主网无需额外设置静态路由。
- **下载直连**按专用下载源网段，或 NAS 地址与指定 TCP/UDP **源端口**匹配。命中后查 Linux `main` 路由表，经 `wan0` 做 NAT 再交给 UCG。NAS 的其他连接仍按各自规则处理。
- **IPv6** 在主网上联可用，受管接口 `proxy20` 已关闭 IPv6。要在受管网启用双栈，需单独验证路由通告、DNS、转发和防火墙策略。

> [!IMPORTANT]
> VLAN 20 依赖树莓派提供 DHCP、DNS 和网关。切换订阅只能更换代理出口。树莓派离线时，受管设备没有自动回到 UCG 的保障。请保留主网管理入口，先用一台设备测试。

## 配套环境

两张网分别通过 DHCP 给设备分配地址、网关和 DNS。下表列出实际使用的设备和软件，以及复用这套接法需要确认的条件。

| 组件 | 当前部署 | 复用时需要确认 |
| --- | --- | --- |
| 主路由 | UCG Max、UniFi Network、双 WAN | 主网继续由 UCG 提供 DHCP、网关和 DNS。为受管设备建立仅 VLAN 网络，避免两台设备同时发地址 |
| 交换机与 AP | 主网不带标签，受管网络使用 VLAN 20 | 树莓派上联端口允许带标签的 VLAN 20。给客户端分配对应的 SSID 或无标签接入口 |
| 网关主机 | Raspberry Pi 5 Model B，8 GB，NVMe，`wan0` 协商速率 2.5 Gb/s | 单根上联网线即可。协商速率仅表示链路速率，代理吞吐量需另测 |
| 宿主系统 | Debian GNU/Linux 13（trixie），ARM64，内核 `6.18.34+rpt-rpi-2712`，systemd 257 | 启用 `/dev/net/tun` 和 IPv4 转发，配置 VLAN 子接口、nftables、策略路由及回程 NAT |
| 地址和解析 | dnsmasq 2.91 在 `proxy20` 上只发 DHCP（`port=0`），CubeX 提供 DNS | DHCP 下发树莓派的 VLAN 地址作为网关和 DNS。DNS 的 53 端口留给 CubeX |
| 控制面 | `cubex.service` 原生运行 `cubexd`，安装于 `/opt/cubex`，配置存于 `/opt/cubex/store` | 通过 systemd 管理进程。面板已嵌入守护进程，运行时无需 Docker 或 Node.js |
| 代理内核 | Mihomo v1.19.28，`rule` 模式，`gvisor` + `cubex-tun`，DNS 使用 `fake-ip` | 准备对应架构的内核、规则集和地理数据。现场另备 sing-box v1.14.8，下文的分流实测使用 Mihomo |

8 GB 内存、NVMe、2.5 Gb/s 链路和双 WAN 都是这套部署的选配。VLAN 编号与接口名称也可以按实际网络调整。

## 分支特性

| 场景 | 实际行为 |
| --- | --- |
| [识别 UniFi](internal/netenv/router_fingerprint.go) | 结合网关 MAC 厂商信息与 HTTP/HTTPS 特征识别 UniFi OS，供[主路由状态页](cmd/cubexd/routes_ha.go)显示。UCG 的网络设置仍由管理员维护 |
| [TUN 与 QUIC](cmd/cubexd/routes_core.go) | 新配置默认使用 `mixed`，可在系统设置中切换 `system` / `gvisor`。在面板保存当前档位时，开启 `quic_block` 对应 `smart`，关闭对应 `direct`。重启保留已有策略。[Mihomo 智能规则](internal/compiler/mihomo.go)允许国内 IP 直连，对特定 YouTube/Google 流量拒绝 UDP 443/8443，让支持回退的客户端改用 TCP |
| [订阅刷新](internal/sub/auto_sync.go) | 启动约 10 秒后异步刷新已启用、允许自动更新且有地址的订阅。手动订阅沿用缓存。[解析器](internal/sub/parser.go)先过滤无效条目。原有效节点至少 10 个且新数量不足原来的 30% 时，常规更新触发保护。内容未变可跳过重载 |
| [AI 分组](internal/compiler/quic_ai.go) | 保留仍有效的自选成员。订阅改名等原因导致成员全部失效时，从合适的候选中补组，自动候选排除内地、香港和澳门。只有内建目标的组不会抢占有可用节点的组 |
| [出口选择](internal/probe/scheduler_fallback.go) | `URLTest` 在组内按探测结果选节点，受管 `fallback` 按优先级取健康成员，`select` 保留手动选择。现场把 AI 和视频分别优先交给两个订阅池，具体出口由首条命中规则与实际组成员决定 |

<details>
<summary>从面板保存到流量生效，代码经过哪些环节？</summary>

1. [Web 面板](web/src/) 和 [CLI](cmd/cubex/) 调用 [cubexd](cmd/cubexd/) 的控制接口。[配置模型](internal/schema/ir.go)保存网络、订阅、节点和规则，[策略组](internal/schema/groups.go)同步成员引用。
2. [编译器](internal/compiler/)将配置生成 Mihomo 或 sing-box 规则。[引擎管理器](internal/engine/manager.go)先预检候选配置，预检失败时保留在用内核。排查时分别确认保存结果、重载结果和运行中的规则。
3. [数据面](internal/dataplane/)将需要分流的连接送入虚拟网卡（TUN），活动内核执行规则。可用 `GET /api/v1/network/quic-degradation` 查看当前档位的 QUIC 设置，并用实际连接验证规则命中。
4. 如果启用了故障直通，CubeX 会在[健康检查](cmd/cubexd/dataplane_watch.go)连续三次通过，且内核、控制 API、TUN 和 DNS 哨兵均就绪后尝试恢复分流。

</details>

## 构建与接入

### 构建 Linux ARM64 程序

使用符合 [go.mod](go.mod) 的 Go 工具链（声明版本为 1.26.0）。在干净工作树中运行，输出写入仓库外的临时目录。

```sh
git clone https://github.com/ashllll/CubeX.git
cd CubeX
git rev-parse HEAD
go test ./internal/schema ./internal/sub ./internal/compiler ./internal/netenv ./internal/dataplane ./internal/engine ./cmd/cubexd
out=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$out/cubexd" ./cmd/cubexd
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$out/cubex" ./cmd/cubex
go version -m "$out/cubexd"
```

`$out/cubexd` 是包含[内嵌面板](cmd/cubexd/embed.go)的守护进程，`$out/cubex` 是 CLI。外部代理内核、订阅、宿主网络和 systemd 服务需要另行准备。

<details>
<summary>修改了 Web 面板时，先重新构建资源</summary>

在独立工作副本中安装 Node.js、npm 和 Python 3，再从仓库根目录执行以下命令。Vite 会清空并重建 [cmd/cubexd/dist](cmd/cubexd/dist/)，[预压缩脚本](scripts/precompress_dist.py)会改写生成的资源。完成后重新构建 `cubexd`。

```sh
npm --prefix web ci --registry=https://registry.npmmirror.com --ignore-scripts --no-audit --no-fund
npm --prefix web run build
python3 scripts/precompress_dist.py
```

示例使用 [锁文件](web/package-lock.json)记录的镜像源。使用其他源时，先确认依赖来源符合本地策略。

</details>

### 接入受管网络

1. **留好恢复入口。** 备份 UCG 配置和树莓派的安装目录、独立的 `data` 与 `etc`、服务单元及覆盖配置、DHCP、nftables、路由表和策略路由。记录文件摘要、权限与属主，限制备份访问。订阅、凭据、备份和原始日志留在本地。
2. **准备网络。** 在 UniFi 配好 VLAN、上联端口和客户端入口。在树莓派上创建相同 VLAN ID 的子接口，配置转发与回程 NAT。核对已有 DHCP、DNS、TUN 和防火墙规则的归属，避免端口冲突和重复接管。
3. **隔离试跑。** 用独立目录和备用监听端口检查配置、内核与规则文件。首次试跑先不接管生产 TUN。确认管理入口可达后，在维护窗口切换服务，保留定时回退措施。
4. **逐台接入。** 先让一台测试设备加入专用网络并重新获取租约，按[验收清单](#监控与验收)核对两侧网络，再接入其他设备。

<details>
<summary>参考部署的服务参数与端口</summary>

`cubex.service` 启动 `/opt/cubex/bin/cubexd -dir /opt/cubex -listen 0.0.0.0:2026`，设置 `Restart=always`。以下是这套安装使用的环境变量。

```ini
CUBEX_STORAGE_MODE=single_store
CUBEX_STORE_DIR=/opt/cubex/store
CUBEX_MIHOMO_BIN=/opt/cubex/bin/mihomo
CUBEX_ENABLE_HOST_MASQUERADE=1
CUBEX_DISABLE_MBB=1
```

| 端口 | 用途 |
| --- | --- |
| `53`、`67/udp` | CubeX DNS、dnsmasq DHCP |
| `7890`、`7892`、`7893` | 显式混合代理、重定向、TProxy |
| `2026`、`9090` | CubeX 面板与 API、Mihomo 控制 API |

`0.0.0.0` 会监听所有 IPv4 接口。应按管理网选择绑定地址、启用面板鉴权并限制来源，避免向 WAN 开放管理接口或代理端口。

</details>

## 控制面升级

已有兼容服务可在**保留当前 Mihomo 进程和连接**的情况下交接 `cubexd`。这条路径只更新控制面。更换代理内核、普通 `restart` 和整机重启仍可能中断连接。

- 使用 systemd、cgroup v2、单槽 Mihomo（`CUBEX_DISABLE_MBB=1`）及支持 pidfd 和原子文件交换的 Linux。准备 curl、flock、sha256sum 和 GNU coreutils。程序目录由 root 管理，`bin` 权限为 `0755`。
- 在启动兼容控制面前，将 [cubex-handoff.conf](scripts/systemd/cubex-handoff.conf) 安装为 `/etc/systemd/system/cubex.service.d/50-live.conf`，重读 systemd 单元。确认 `/run/cubex.service.handoff/<MainPID>.sock` 存在。
- 旧内核如果绑定了父进程退出信号，仅执行 `daemon-reload` 无法解除绑定。保留原父进程直到该内核退出，避免手动结束旧进程。

先通过可信渠道核对候选文件和[校验清单](SHA256SUMS)中的 SHA-256，再使用[升级脚本](scripts/systemd/upgrade-controller.sh)。以下命令针对仓库的 ARM64 预编译文件，**会触发正在运行的服务交接**。

```sh
expected=$(awk '$2 == "dist/cubexd-linux-arm64" {print $1}' SHA256SUMS)
sudo sh scripts/systemd/upgrade-controller.sh dist/cubexd-linux-arm64 "$expected"
systemctl show cubex.service -p MainPID -p NRestarts
curl -fsS http://127.0.0.1:2026/healthz/dataplane
```

脚本取得维护锁后校验并暂存 `bin/cubexd.next` 与 `bin/cubexd.next.sha256`，执行 `systemctl reload cubex.service`。候选进程接收监听套接字和日志管道，连续三次通过内核、Clash API、TUN 和合成 DNS 检查后才交换程序文件。成功后 `cubexd.next` 保留上一版。如果维护锁被占用，等当前维护结束后再检查状态。交接失败时先核查日志、暂存文件和 `MainPID`，避免并发替换。

**核对版本时看文件摘要和构建信息。** 树莓派上的 `cubexd` 和 `cubex` 与 [c2d83c3 的 ARM64 校验清单](https://github.com/ashllll/CubeX/blob/c2d83c3331d2918a7456d8e4e34b5d4a0ba11ed0/SHA256SUMS)一致。预编译 `cubexd` 的 `go version -m` 显示 `vcs.modified=true`，仅凭版本号或摘要无法证明它来自当前提交的干净工作树。升级后应核对 `/proc/<MainPID>/exe` 与候选文件的摘要。

## 监控与验收

先在树莓派上做只读检查。按实际安装调整端口、服务名和接口名。

```sh
systemctl is-active cubex.service
curl -fsS http://127.0.0.1:2026/healthz
curl -fsS http://127.0.0.1:2026/healthz/dataplane
ip -brief link show cubex-tun
ip rule show
ip route show table main
ss -lntu
```

| 检查位置 | 通过条件 |
| --- | --- |
| 树莓派 | 服务为 `active`，`/healthz` 返回 `ok`。数据面同时报告内核、API、TUN 和 DNS 健康 |
| 主网设备 | 租约、默认网关和 DNS 仍来自 UCG，常用站点能正常访问 |
| VLAN 20 设备 | 网关和 DNS 均为树莓派的 VLAN 地址。分别查询已知直连和代理域名，按规则检查真实地址与 Fake-IP，再验证两类 HTTPS 请求 |
| 分流与下载 | 按时间、客户端地址和源端口关联实际连接，核对命中规则、策略组与出口。下载例外应在受管接口和上联找到对应连接 |
| 订阅更新后 | 检查生效节点、组成员和规则顺序。保存成功后仍需确认活动内核已加载配置 |

### 可选的 NetPulse 告警

[NetPulse 安装与配置](scripts/netpulse/README.md)适用于有双栈上联的 Linux 网关，需要 Python 3.11+、`ping`、`dig` 和可读的网络计数器。它独立检查网关、公网、DNS、CubeX、直连和代理 HTTPS。公开版本将通知写入标准输出，可用 `journalctl -u cubex-netpulse.service` 查看。探测会产生少量网络流量。

脚本约每秒采样一次。TCP 重传量至少 20 段且达到同期 `OutSegs` 增量的 8% 才记为异常。同一事件累计 10 个异常样本时提醒一次，连续两次正常结束该段异常。已告警事件在恢复后观察 60 秒，期间复发会合并汇总。这个比值不能直接换算为线路丢包率。DNS、HTTPS 和 CubeX 故障仍独立提醒，脚本不会改路由或重启服务。

```sh
python3 -B -m unittest discover -s scripts/netpulse -v
```

<details>
<summary>如何解读一次实际验收的结果</summary>

在 [4293dfe](https://github.com/ashllll/CubeX/commit/4293dfe22308204a1093927fff91e0054069e541) 的 Pi 5 验收中，两个手动订阅共 67 个节点、22 个配置组和 1668 条规则与运行内核一致。主网与 VLAN 20 对同一代理域名分别得到真实地址与 Fake-IP，两网访问国内站点均返回 HTTP 200。

按连接源端口复核时，OpenAI 请求命中 AI 专线和池 A，未带凭据返回 401，只能说明请求到达服务端。YouTube 请求经池 B 返回 200。独立检查还观察到特定 QUIC 请求命中拒绝规则，以及一个下载 Peer 双向直连。国内 QUIC 直连分支仅确认规则已加载。以上为样本，节点数量和出口不作为其他部署的验收阈值。

</details>

## 故障定位与回滚

| 现象 | 先查哪里 |
| --- | --- |
| 面板可用，受管设备断网 | 先看客户端租约和 VLAN 标签，再看转发、TUN、DNS、回程 NAT 和防火墙计数。保留主网 DHCP，不清空整机 nftables |
| 保存或刷新成功，连接仍走旧规则 | 核对手动更新模式、解析日志、节点下降保护和内核预检。确认 `GeoSite.dat` 等依赖就绪，再检查重载结果 |
| TCP 重传频繁提醒 | 对齐同一时段的网关、公网、直连和代理探测，结合连接流量看异常范围。单个累计计数器无法定位到某条线路或节点 |
| 控制面升级失败 | 查看 `journalctl -u cubex.service`、主进程路径和校验结果。先确认是否已交接，再决定是否回滚 |

**需要整套回滚时**，从独立管理通道操作。恢复整个 `store` 会撤销备份之后的订阅刷新与配置变更。

1. 在同一文件系统的私有目录暂存完整备份，核对摘要、权限、属主、配置和服务单元，确认空间充足后再停服。
2. 在维护窗口停止 `cubex.service`，将现用目录改名保留，再把已核验的目录移到原位。移入失败时先放回原目录。若服务单元或覆盖配置有变，恢复对应版本并执行 `systemctl daemon-reload`。
3. 启动服务，复核运行文件摘要和两项健康检查，再从主网、受管网复测 DNS、直连与代理。保留两套目录和日志直到验收完成。

仍需单独演练的场景包括树莓派断电、两个订阅同时不可用、受管网完整 IPv6 路径、独立 qBittorrent 的全部下载连接，以及切换到 sing-box 后的规则表现。

---

[上游版本记录](CHANGELOG.md) · [Pi 5 迁移记录](docs/CUBEX_PI5_DEPLOY_LOG.md) · [LICENSE](LICENSE) · [COPYRIGHT.md](COPYRIGHT.md) · [DECLARATION.md](DECLARATION.md)

仓库保留上游署名和声明。各文件中的许可表述存在差异，使用和分发前请查阅原文及所用内核的许可条款。
