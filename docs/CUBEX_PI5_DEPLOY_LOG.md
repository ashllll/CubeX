# CubeX 网关搭建与配置完成记录（树莓派 5）

> 记录范围：2026-12-09 21:35 — 2026-12-10 11:04（代码收敛），最终状态于 2026-12-10 23:59 实测复核。
> 目标机：树莓派 5，`192.168.0.117`；主路由 UCG Max `192.168.0.1`；受管 VLAN20 `192.168.20.0/24`。
> 本文只记录实际发生过的步骤；未执行或无法验证的事项单列在末尾。

## 一、结果

- 原 `mihomo + mosdns + dnsmasq-vlan-pilot` 栈已替换为 **CubeX v10.2.5**（mihomo 内核 `v1.19.28`，sing-box `v1.14.8` 热备）。
- 线上健康检查 `ok`，`core_ready=true`，TUN `cubex-tun`（gvisor），DNS `:53`，混合代理 `:7890`，Clash API `:9090`，面板 `:2026`。
- 当前配置：68 个节点 / 2 个手动订阅（Glados、STT）/ 27 个策略组 / 1776 条规则。
- 旧服务已 `stop + disable + mask`；切换前备份在 `/root/cubex-cutover-<时间戳>`。
- 代码侧补了 2 个提交，把部署中暴露的 QUIC 默认值、AI 组失效、手动订阅被自动刷新等问题固化为默认值和属性测试。

## 二、时间线

### 1. 仓库与只读评审（12/09 21:35 — 22:01）

- `git clone https://github.com/zyeyefyass/CubeX.git`，落在 `/Volumes/U/CODE/CUBEX`，HEAD `a7b5a73` / `v10.2.5`。
- 用 archify 做只读架构评审（`.archify/architecture-cubex-takeover-20261209-215945/`），确认了这台 Pi 的接管边界与风险：
  - `:53 / :1053 / :5335 / :7890 / :9090` 已被旧栈占用；
  - `ip rule 9000-9010` 把 VLAN 流量锁进 `table 2022`；
  - nft `rp_filter` 的 `forward policy drop` 会压过 iptables 的 ACCEPT；
  - 面板默认零鉴权，`route_all_traffic` 没有可用的开启入口。

### 2. 目标机现状摸底（22:15 — 23:13）

- `baseline.txt` 记录切换前基线：旧 mihomo PID、ip rule、main 路由、nft 表（`rp_filter / rp_nat / qb_guard / dns_bypass / mihomo`）、DNS 监听与 53 端口占用。
- `inv.sh / inv2.sh / preflight.sh` 补全：systemd 单元、dnsmasq 配置、iptables、`/dev/net/tun` 与 netns 能力、`ip_forward`、VLAN DHCP 租约。
- 结论：不能直接停旧栈，必须先在旁边起一个不接管流量的实例做验证。

### 3. 并行实例（22:27 — 23:36）

- 本地构建 arm64 产物并打包 stage（`bin/cubex`、`bin/cubexd`、`etc/rules`，22:27），解到 `/opt/cubex-parallel`。
- `start.sh` 用 `systemd-run` 起临时单元 `cubex-parallel`（`CUBEX_DISABLE_TUN=1`、`CUBEX_DISABLE_MBB=1`），面板 `127.0.0.1:2027`，DNS/混合/Clash 用 15353/17890/19090 等备用端口，完全不碰旧栈。
- 导入订阅：Glados（`p1.py`）、STT（`s1_stt_sub.py`，先清掉过期/广告/无效条目）；得到 68 个节点。
- 组与规则迁移（`s3_groups.py` 等）：
  - 新建 `⚡ 延迟优选`（全节点 urltest）、`🧚 AI-Glados`、`🧚 AI-STT`、`🧚 AI 主备`（fallback）；
  - 规则目标重映射：`Default Proxy → ⚡ 延迟优选`、`OpenAI / Claude → 🧚 AI 主备`、`🎯 全球直连 → DIRECT`；
  - 把内置 `gfw_domain.mrs`、`cn_not_domain.mrs` 移出 `etc/rules`（`hide.sh / hide2.sh`），避免与现网分流策略打架；
  - 用 `p2.py … p21.py` 对比旧 mihomo 配置与新编译配置的组类型、规则首匹配和下载/流媒体分组行为。
- `verify.sh / s4_verify.sh … s6_verify.sh` 验证：组存在且成员数正确、延迟探测可用、混合端口可出网（google / openai）、连接链走对组。

### 4. 灰盒验证（23:13 — 23:29）

- `gray-infra.sh`：建 netns `cubex-gray` + veth（`10.200.0.0/30`）+ NAT；`gray-start.sh` 在 netns 内起 CubeX（面板 `:2028`，Clash `:19091`）。
- `wire.sh / gray-wire107.sh`：先把单台客户端 `192.168.20.107` 的 DNS 与默认路由导进 netns，验证 LAN、直连、TUN、代理四条路径。
- `wire-subnet.sh`：扩到整个 VLAN20（`ip rule prio 8000 → table 800`，DNS DNAT 到 `10.200.0.2:53`），并起 30 分钟自动回退计时器 `cubex-gray-revert`（后续复核时改为 60 分钟）；`vlan-fix.sh` 保留 qBittorrent `192.168.20.193` 走 main 的例外。
- `gray-test.sh / gray-verify2.sh / vlan-check.sh`：google/baidu、TUN 地址、连接来源分布均正常后，才进入正式切换。

### 5. 正式切换（23:33 — 23:41）

- `p1_phase0.sh`：
  - 备份到 `/root/cubex-cutover-<时间戳>`：`/etc/mihomo`、`/etc/mosdns`、dnsmasq 配置、相关 systemd 单元、nft ruleset、`resolv.conf`、ip rule/路由表、iptables、mihomo 二进制；
  - `/opt/cubex-parallel → /opt/cubex`，IR 端口改为 `53 / 7890 / 7892 / 7893 / 9090`、`allow_lan=true`、`tun_interface=cubex-tun`，删掉旧 store 强制重编译。
- `phase1.sh`：
  - 新建 `cubex.service`（`CUBEX_STORAGE_MODE=single_store`、`CUBEX_ENABLE_HOST_MASQUERADE=1`、`CUBEX_DISABLE_MBB=1`、`Restart=always`）；
  - 停旧栈 `mihomo / mihomo-traffic / mihomo-measurement-budget / mosdns / dnsmasq / dnsmasq-vlan-pilot`；
  - `dnsmasq-vlan-pilot` 改成只发 DHCP（`port=0`）；
  - 删 `inet mihomo`、`inet dns_bypass` 表，`rp_filter forward` 改回 `policy accept`；
  - 清 `ip rule 7999-9010`、`table 800/2022`、iptables `PREROUTING` 残留；
  - 启动 CubeX 并验证 tun / 53 / 7890 / 198.18 路由 / health。
- `fix2.sh`：
  - 停掉并清理 gray/parallel 测试实例、netns、旧数据面；
  - 旧栈单元 `stop + disable + mask`；
  - 宿主自身 DNS、`ip_forward` 持久化、`/etc/nftables.conf` 的 forward policy 改 accept；
  - 再验 tun、198.18 路由、DNS、google/baidu、health。

### 6. 切换后修缺（12/10 00:42 — 01:33）

- `fix_vlan_nft.py`：更新 `/etc/nftables.d/vlan-pilot.nft`，删掉绑定旧 `"Mihomo"` 设备的规则，补 `proxy20` 与 `cubex-tun` 的 forward accept，`nft -f` 重载。
- `fix_group2.sh`：调整 `⚡ 延迟优选` 成员顺序（健康节点放最前，剔除连不上的 STT ATLS 节点），保证重启后 selector 默认选中可用节点。
- `fix_fakeip.sh`：`fake_ip_filter` 增加 `+.gstatic.com`、`+.google.com`；reload 后验证 delay API 与 youtube/chatgpt 出网。
- 同期修复旧 mihomo 的健康检查：原自定义构建的 measurement budget 把探测全量拒绝，替换为官方 `v1.19.28`（备份 `mihomo.budget-v3.bak`），delay API 恢复 200，雷达评分恢复。

### 7. 代码收敛（12/10 10:03、11:04）

- `39a4b5a`：QUIC 降级开关（API + 系统页）、profile 的 `quic_block` 驱动 `quic_policy`、TUN 默认 gvisor、启动后 10s 非阻塞刷新订阅、UniFi OS 指纹适配（跳过三角/混沌适配）。
- `7b3036a`：默认 `quic_policy=smart`（新装即固定点）、AI 组按实时节点池自愈（避免订阅改名后成员失效被清成 `["DIRECT"]`）、优先选择“有可用成员”的 AI 组、启动刷新只拉 `auto_update=true` 的订阅，并补了 `testing/quick` 属性测试。

### 8. 线上复核（12/10 23:59）

- 面板在线 HTML 引用 `main-ZG5VEcIn.js`，与 `39a4b5a` 构建产物一致，说明至少该构建已上机。
- 线上 IR：`tun_stack=gvisor`、`quic_policy=smart`、两个订阅均 `auto_update=false`、AI 组均有可用成员——行为与 `7b3036a` 的修复一致。

## 三、最终状态（12/10 23:59 实测）

| 项目 | 值 |
| --- | --- |
| 健康 | `{"status":"ok","healthy":true}` |
| 引擎 / 配置档 | mihomo / balanced |
| 内核版本 | mihomo `v1.19.28`，sing-box `v1.14.8` |
| 端口 | DNS `:53`，混合 `:7890`，Clash API `:9090`，面板 `:2026` |
| TUN | `cubex-tun`，gvisor |
| 规模 | 68 节点 / 2 订阅 / 27 组 / 1776 规则 |
| AI 组 | `🧚 AI-Glados` 9 人、`🧚 AI-STT` 3 人、`🧚 AI 主备` fallback 2 人，当前指向 AI-Glados |
| 延迟组 | `⚡ 延迟优选` select 61 人，当前 `[Glados] Fast-B2-1` |
| Fake-IP 过滤 | 18 条 |
| Doctor | 全项 PASS；国内直连 97 ms，国际分流出口 948 ms；磁盘余量 217 GB |
| 内存 | 面板进程约 11 MB，内核约 57 MB |

## 四、回滚与维护

- 回滚素材在 `/root/cubex-cutover-<时间戳>`：旧栈配置、单元、nft、ip rule/路由、iptables、`resolv.conf`、旧 mihomo 二进制。
- 旧服务处于 masked 状态，回滚第一步是 `systemctl unmask` 对应单元，再恢复备份并重放 nft/ip rule。
- 订阅是手动模式（`auto_update=false`），CubeX 不会自动刷新；需要新节点时在面板手动更新。
- 内置规则文件 `gfw_domain.mrs`、`cn_not_domain.mrs` 当前被移出（`/tmp/mrsbak`，重启会丢，但属内置可再生成文件）；CubeX 升级/重装后要复查是否被装回并再次移出。
- 面板目前 **无鉴权**，且 `:2026` 在局域网可达（本次只读核查直接取到了 `/api/v1/config/ir`）。若 LAN 不完全可信，建议在主后台设置访问密码。

## 五、未验证 / 遗留

- `7b3036a` 的二进制是否逐字节上机无法从外部证明（前端哈希只能证明 `39a4b5a` 的产物在线）；线上行为与其修复一致。
- 旧 mihomo 二进制替换的精确时间只记录在任务卡（T3），本仓库脚本没有时间戳。
- 旧栈的 mask 状态与 `/root/cubex-cutover-*` 备份内容未在本次复核中逐项读取，依据是 `fix2.sh` 与任务记录。
- `rp_filter` 的宽松模式、宿主自身 DNS 指向、UCG 上游 DNS 的最终形态来自 Doctor 读数，未逐项手工复核。
- 本次记录依据 `.cubex-parallel/` 下的操作脚本与线上只读接口整理；该目录未纳入版本控制。
