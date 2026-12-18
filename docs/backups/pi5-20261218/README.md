# Pi 5 现网配置备份（2026-12-18）

目标机：树莓派 5（`192.168.0.117`，CubeX v10.2.9 / mihomo）。
本目录保存 2026-12-18 在 Pi 上直接生效的两项配置改动的前后快照，便于以后从 GitHub 回退，不依赖本地临时文件。

> 安全说明：原始 `config.ir.json` 含订阅链接访问口令与节点凭据，**不入库**。本目录只保存策略层（`groups` + `rules`），不含节点、订阅、网络、DNS 等含敏感信息的字段；回滚时用官方 API 将快照合并回当前 IR，节点与订阅仍由 Pi 现网同步逻辑维护。

## 1. X / Instagram / Meta 分流策略

- 改动：
  - `Twitter (X)`：由 `urltest`（`🧚 代理-Glados` / `🔻 下载-STT`，每 120s 重新选路）改为 `fallback`，显式固定节点池顺序 `["[glados] TLS-T1-3", "[glados] TW-Fixed-03", "[glados] Fast-B2-3", "[glados] TW-Balancer-04"]`（主节点 `[glados] TLS-T1-3`，其余为故障顺位备选）；不设 `filter_keywords`，避免同步按延迟重排把主节点换回低吞吐节点。
  - 新增自定义组 `Instagram & Meta`：同样为 `fallback` + 同一 4 节点固定池，主节点 `[glados] TLS-T1-3`。
  - 节点池演进：初版曾纳入 STT 台湾节点，实测其对 `https://www.gstatic.com/generate_204` 探活间歇失败且 X 视频 CDN 0 字节/超时；随后改用 `[glados] TW-Fixed-*` 三节点，虽能稳定不切换但实际播放 `video.twimg.com` 720p 仅约 53–279 KB/s，仍会黑屏/卡顿。用独立 mihomo 实例对 30 个候选节点实测同一 X 视频分片：`[glados] TLS-T1-3` 达 501–559 KB/s 且无探活失败，故提升为主节点；备选 `TW-Fixed-03`/`Fast-B2-3`/`TW-Balancer-04` 实测约 155–328 KB/s。
  - 12 条既有 Meta/Instagram 规则（`facebook.com`、`fbcdn.net`、`fb.com`、`fb.me`、`fbsbx.com`、`facebook.net`、`tfbnw.net`、`instagram.com`、`cdninstagram.com`、`instagr.am`、`domain_keyword facebook`、`domain_keyword instagram`）目标由 `⚡ 延迟优选` 改为 `Instagram & Meta`。
  - 新增 3 条规则：`threads.net`、`threads.com`、`meta.com` → `Instagram & Meta`。
- 快照：
  - `x-instagram-meta.before.json`：改动前策略（23 组 / 1556 条规则），来自 Pi `/root/config.ir.json.bak-x-ig-20261218-214034`。
  - `x-instagram-meta.after.json`：当前最终策略（24 组 / 1559 条规则，含上述 4 节点固定池），来自 Pi 当前 `/opt/cubex/store/data/config.ir.json`。

> ⚠️ 面板操作提醒：Pi 当前为极简核心分组模式。不要在面板点击「极简分组 · 已开启」或「恢复默认策略 (14个)」；关闭极简模式会恢复 49 组标准策略并把 `Twitter (X)` 覆盖回 90 节点 `urltest`（视频卡顿/黑屏会复现）。若误切，按下方命令重放 `after` 快照即可（脚本已同时设回 `minimal_groups=true`）。

### 回滚 / 重放策略

在 Pi 上执行（把 `SNAPSHOT` 改成要恢复的快照路径；回滚用 `before`，重新应用改动用 `after`）：

```bash
python3 - <<'PY'
import json, urllib.request

BASE = "http://127.0.0.1:2026"
SNAPSHOT = "/tmp/x-instagram-meta.before.json"

with open(SNAPSHOT, encoding="utf-8") as f:
    snap = json.load(f)

with urllib.request.urlopen(BASE + "/api/v1/config/ir", timeout=15) as r:
    ir = json.load(r)
ir["groups"] = snap["groups"]
ir["rules"] = snap["rules"]
ir.setdefault("meta", {})["minimal_groups"] = True

req = urllib.request.Request(
    BASE + "/api/v1/config/ir",
    data=json.dumps(ir, ensure_ascii=False).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="PUT",
)
print("PUT:", urllib.request.urlopen(req, timeout=30).read().decode())

req = urllib.request.Request(BASE + "/api/v1/system/reload-config", data=b"", method="POST")
print("RELOAD:", urllib.request.urlopen(req, timeout=60).read().decode())
PY
```

回滚后用官方接口核对：

```bash
curl -fsS http://127.0.0.1:2026/healthz; echo
curl -fsS http://127.0.0.1:2026/api/v1/config/ir | python3 -c '
import sys, json
d = json.load(sys.stdin)
print("minimal_groups", d.get("meta", {}).get("minimal_groups"), "groups", len(d["groups"]), "rules", len(d["rules"]))
print([(g["name"], g["type"], g["policy"], g.get("now"), g.get("proxies")) for g in d["groups"] if g["name"] in ("Twitter (X)", "Instagram & Meta")])
'
```

预期：回滚后 23 组 / 1556 条规则，`Twitter (X)` 为 `urltest/auto` 且无 `Instagram & Meta`；重放 `after` 后 `minimal_groups=true`、24 组 / 1559 条规则，两组均为 `fallback/fallback`，固定 4 节点池 `[glados] TLS-T1-3/ TW-Fixed-03/ Fast-B2-3/ TW-Balancer-04`，活动节点 `[glados] TLS-T1-3`。

## 2. Pi 面板访问防火墙（nftables）

- 改动：`/etc/nftables.d/vlan-pilot.nft` 的 `cubex_panel_clients` 链由仅放行旧设备 `.207` 与 VLAN 管理员 `.144`，改为放行整个主网段 `192.168.0.0/24`（`wan0` / `wlan0`）并保留 VLAN 管理员规则；未改转发/NAT/DNS/TUN 规则。
- 快照：`vlan-pilot.before.nft`（改动前，来自 `/etc/nftables.d/vlan-pilot.nft.bak-20261218-210736`）、`vlan-pilot.after.nft`（改动后）。
- 注意：回滚防火墙到 `before` 会把面板访问重新限制为旧设备 `.207` 和 VLAN 管理员 `192.168.20.144`，当前 Mac（`192.168.0.116`）将无法访问面板。

恢复文件（重启后仍生效）：

```bash
sudo cp vlan-pilot.before.nft /etc/nftables.d/vlan-pilot.nft   # 重放改动则用 after
sudo nft -c -f /etc/nftables.conf                              # 只校验，不应用
```

如需立即生效且不重建整张 `rp_filter` 表，只恢复面板链（示例为回滚到 `before`；重放改动参考 `vlan-pilot.after.nft`）：

```bash
sudo nft -f - <<'NFT'
flush chain inet rp_filter cubex_panel_clients
add rule inet rp_filter cubex_panel_clients ct state invalid counter drop
add rule inet rp_filter cubex_panel_clients iifname "wan0" ip saddr 192.168.0.207 ether saddr f4:d4:88:69:b1:e6 counter accept
add rule inet rp_filter cubex_panel_clients iifname "proxy20" ip saddr 192.168.20.144 ether saddr 80:f9:b7:00:03:3d counter accept
add rule inet rp_filter cubex_panel_clients counter drop
NFT
```

## 文件校验（SHA-256）

```text
803111231a265712a6931e450dba71ef70ea41455cfc8b06296a19062555cb32  vlan-pilot.before.nft
e889eae64bd96942970a4567f694ee0e2104ef6ede8dc74e0ae0693193a90020  vlan-pilot.after.nft
a53c1d4929b9455391bbf68fcaee215d8941006acf945d9d1c879243cbb92444  x-instagram-meta.before.json
cb27faa833aeea337f62c4e8a78411d035367152fb4d187f41246ef444716c77  x-instagram-meta.after.json
```

## 验证记录（2026-12-18）

- 快照对齐：`before` / `after` 与 Pi 备份/现网 `config.ir.json` 的 `groups + rules` 逐字段一致（规范 SHA-256 分别为 `73a063eb…` / `f1f1bb6a…`），`vlan-pilot.*.nft` 与 Pi 文件 SHA-256 一致。策略差异仅涉及 `Twitter (X)` 与新增 `Instagram & Meta`；`Download` 等 fallback 组的 `now` 是运行时选路字段，跨快照可能漂移（如 `Download` 的 `now` 在 `🧚 下载-Glados` / `🔻 下载-STT` 间变化，type/policy/proxies 未变），不属于策略改动。
- 回滚演练：按本文命令在 Pi 上先恢复 `before`（23 组 / 1556 条规则，`Twitter (X)=urltest/auto`，健康与代理访问正常），再重放 `after`（24 组 / 1559 条规则，两组 `fallback/fallback`）；两次 `PUT /api/v1/config/ir` + `POST /api/v1/system/reload-config` 均返回 `status=ok`。
- 误切恢复与吞吐调优验证：
  - 22:16 面板触发标准完整策略组切换（`minimal_groups` 关闭），`Twitter (X)` 被覆盖为 90 节点 `urltest` 并复现换节点卡顿；22:22 用同一备份 API 重放 `after` 并设回 `minimal_groups=true`，恢复 24 组 / 1559 条规则。
  - 22:34–22:36 将两组改为显式 4 节点固定池并把 `now` 固定到 `[glados] TLS-T1-3`；当前运行态两组均为 `fallback`、`now=[glados] TLS-T1-3`，4 个节点健康探活 `alive=true` 且无 0 延迟。
  - 生产代理实测 `video.twimg.com` 720p 分片 1 MiB 下载两次：`511712 B/s` / `512146 B/s`（约 4.1 Mbps，修复前 TW-Fixed-03 为 53–279 KB/s）；`healthz=ok`，Google 204 / 百度 200，重载后无新增告警。
