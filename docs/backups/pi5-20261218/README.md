# Pi 5 现网配置备份（2026-12-18）

目标机：树莓派 5（`192.168.0.117`，CubeX v10.2.9 / mihomo）。
本目录保存 2026-12-18 在 Pi 上直接生效的两项配置改动的前后快照，便于以后从 GitHub 回退，不依赖本地临时文件。

> 安全说明：原始 `config.ir.json` 含订阅链接访问口令与节点凭据，**不入库**。本目录只保存策略层（`groups` + `rules`），不含节点、订阅、网络、DNS 等含敏感信息的字段；回滚时用官方 API 将快照合并回当前 IR，节点与订阅仍由 Pi 现网同步逻辑维护。

## 1. X / Instagram / Meta 分流策略

- 改动：
  - `Twitter (X)`：由 `urltest`（`🧚 代理-Glados` / `🔻 下载-STT`，每 120s 重新选路）改为 `fallback` + 既有 `filter_keywords` 节点池，避免视频播放期间频繁切节点。
  - 新增自定义组 `Instagram & Meta`：同样为 `fallback` + 同一稳定节点池（`filter_keywords=["[glados] TW-Fixed"]`，当前匹配 `[glados] TW-Fixed-03/02/01` 3 个节点，活动节点 `TW-Fixed-03`）。
  - STT 台湾节点也属于旧 urltest 链路，但实测对 `https://www.gstatic.com/generate_204` 探活间歇失败，纳入 fallback 池会导致每分钟在 STT/Glados 间反复切换，因此稳定池只保留 Glados TW-Fixed 三节点。
  - 12 条既有 Meta/Instagram 规则（`facebook.com`、`fbcdn.net`、`fb.com`、`fb.me`、`fbsbx.com`、`facebook.net`、`tfbnw.net`、`instagram.com`、`cdninstagram.com`、`instagr.am`、`domain_keyword facebook`、`domain_keyword instagram`）目标由 `⚡ 延迟优选` 改为 `Instagram & Meta`。
  - 新增 3 条规则：`threads.net`、`threads.com`、`meta.com` → `Instagram & Meta`。
- 快照：
  - `x-instagram-meta.before.json`：改动前策略（23 组 / 1556 条规则），来自 Pi `/root/config.ir.json.bak-x-ig-20261218-214034`。
  - `x-instagram-meta.after.json`：改动后策略（24 组 / 1559 条规则），来自 Pi 当前 `/opt/cubex/store/data/config.ir.json`。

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
print("groups", len(d["groups"]), "rules", len(d["rules"]))
print([(g["name"], g["type"], g["policy"]) for g in d["groups"] if g["name"] in ("Twitter (X)", "Instagram & Meta")])
'
```

预期：回滚后 23 组 / 1556 条规则，`Twitter (X)` 为 `urltest/auto` 且无 `Instagram & Meta`；重放 `after` 后 24 组 / 1559 条规则，两组均为 `fallback/fallback`，成员为 `[glados] TW-Fixed-03/02/01`，活动节点 `[glados] TW-Fixed-03`。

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
886a17aac77e9d1ee962f432f469569083fb23a0ee7e2ce60abed7e48713251f  x-instagram-meta.after.json
```

## 验证记录（2026-12-18）

- 快照对齐：`before` / `after` 与 Pi 备份/现网 `config.ir.json` 的 `groups + rules` 逐字段一致（规范 SHA-256 分别为 `73a063eb…` / `1dd877eb…`），`vlan-pilot.*.nft` 与 Pi 文件 SHA-256 一致。
- 回滚演练：按本文命令在 Pi 上先恢复 `before`（23 组 / 1556 条规则，`Twitter (X)=urltest/auto`，健康与代理访问正常），再重放改动中的 `after` 版本（24 组 / 1559 条规则，两组 `fallback/fallback`）；两次 `PUT /api/v1/config/ir` + `POST /api/v1/system/reload-config` 均返回 `status=ok`。
- 稳定性修正与观察：初版节点池包含 STT 台湾节点，实测其对 `generate_204` 探活间歇失败，导致 fallback 每分钟在 STT/Glados 间切换；将两组 `filter_keywords` 收敛为 `["[glados] TW-Fixed"]` 后通过同一 API 保存并热重载（即当前 `after` 快照）。此后跨多个 60s 探活周期（约 3 分钟）两组 `now` 均保持 `[glados] TW-Fixed-03`，`healthz=ok`，Google 204 / 百度 200 / X / Instagram / Meta / Threads 访问正常，重载预热后无新增告警。
