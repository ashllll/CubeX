# CubeX 网关监控

本目录是网关监控（`pulse.py`）与树莓派诊断服务（`netdoctor.py`、`user_inventory.py`）的单一源码仓库；Pi 生产从本目录同步部署，不再维护私有副本。

## 文件说明

- `pulse.py`：只读网关探测（Linux 网络计数器、网关/公网 ICMP、DNS、CubeX 数据面、直连/代理 HTTPS、可选局域网模型接口）；通知发送到 stdout 或通过 `netdoctor.send_iphone` 走既有 ServerChan → Bark 单通道。
- `netdoctor.py`：只读故障诊断与手机通知（复用同一通知通道与 `serverchan.key`）。
- `user_inventory.py`：收集 systemd 用户实例失败单元快照。
- `systemd/rp5-{netpulse.service,netdoctor.service,netdoctor-users.service,netdoctor.timer}`：Pi 生产单元模板；通用网关仍可使用 `cubex-netpulse.service`。
- `test_pulse.py`、`test_monitor_sync.py`：离线单元/属性测试。

## 通知确认与降噪

- `pulse.py` 的即时探针（公共出口、DNS、CubeX 数据面、直连/代理 HTTPS 等）单次失败只记入历史，不发送通知。同一探针持续失败至少 30 秒且出现至少 2 个失败样本后才确认异常并提醒；持续期间只提醒一次，恢复需要连续两次探测正常。确认前恢复的短暂波动保持静默。
- TCP 重传沿用独立阈值：约每秒采样一次，重传增量至少为 20 且达到同期 `OutSegs` 增量的 8% 时记为一次异常；同一段累计 10 个异常样本才单独提醒，连续两次正常结束一段，恢复后观察 60 秒，期间复发会合并。
- `netdoctor.py` 首次发现故障只静默观察；连续两轮巡检都失败才发送一次「发现异常」，不再发送「复测首次通过」。只有已通知过的故障连续两轮恢复才发送「恢复已确认」；单轮瞬态故障完全静默。
- 持续故障的只读诊断报告仍会生成并调用模型；诊断成功只发送「只读诊断结果」，诊断暂时失败只记录重试，不额外发送「故障已记录」「诊断等待重试」。
- `cubex-tun` 接口编号变化只记录到 `interval_events` 供排查，不推送手机通知；真实链路掉线、数据面健康异常、服务失败等仍按原规则提醒。

## 运行条件

适用于双栈 Linux 网关，需要 Python 3.11 及以上版本、`/usr/bin/ping`、`/usr/bin/dig`、可读的 `/proc` 网络计数器和连接跟踪统计。服务用户需要能使用无特权 ICMP。脚本不会切换节点、重启服务、修改路由或触发自动修复；`netdoctor.py` 只发送只读诊断通知。

脚本按本机 CubeX API `127.0.0.1:2026`、混合代理 `127.0.0.1:7890` 和 `cubex-tun` 接口检查。DNS 哨兵 `health.cubex.local` 应返回 `127.0.20.26`，直连域名应返回公网地址，代理域名应返回 `198.18.0.0/15` 内的 Fake-IP。

## 配置和离线测试

```sh
python3 -B -m unittest discover -s scripts/netpulse -v
```

通用网关的 `/etc/cubex-netpulse.env` 示例（地址请替换为实际值，文件留在本机）：

```ini
NETPULSE_GATEWAY=192.0.2.1
NETPULSE_DNS=192.0.2.53
NETPULSE_WAN=wan0
NETPULSE_LAN=lan0
```

Pi 生产使用本目录的 `systemd/rp5-*.service|timer`，环境文件 `/etc/rp5-netdoctor/monitor.env`（本机配置，不入库）：

```ini
NETPULSE_GATEWAY=192.0.2.1
NETPULSE_DNS=192.0.2.53
NETPULSE_WAN=wan0
NETPULSE_LAN=lan0
NETPULSE_NOTIFY=iphone
NETPULSE_MODEL_HOST=192.0.2.10:8080
NETPULSE_MODEL=Qwen4-35B-A3B
NETDOCTOR_MODEL_HOST=192.0.2.10:8080
NETDOCTOR_MODEL=Qwen4-35B-A3B
NETDOCTOR_WAN=wan0
NETDOCTOR_LAN=lan0
```

从仓库同步到 Pi 网关：

```sh
sudo install -d -m 0755 /usr/local/lib/rp5-netdoctor
for f in pulse.py netdoctor.py user_inventory.py; do
  sudo install -m 0644 "scripts/netpulse/$f" "/usr/local/lib/rp5-netdoctor/$f"
done
for u in rp5-netpulse.service rp5-netdoctor.service rp5-netdoctor-users.service rp5-netdoctor.timer; do
  sudo install -m 0644 "scripts/netpulse/systemd/$u" "/etc/systemd/system/$u"
done
sudo install -m 0644 scripts/netpulse/cubex-netpulse.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rp5-netdoctor.timer rp5-netpulse.service
```

凭据继续复用现有 `LoadCredential`：`/etc/rp5-netdoctor/model-key` 与 `/etc/scope-recall-watchdog/serverchan.key`（通知经既有 ServerChan → Bark 通道，不新增第二通道）。

`/run/rp5-netpulse/live.json` 保存最近一分钟的探测统计；`/var/lib/rp5-netpulse/state.json` 保存当前异常、最近 512 条状态变化和待发通知。发送函数返回 `{"ok": True}` 表示成功，返回 `{"ok": False}` 时保留消息并退避重试。返回内容会写入状态文件，请勿包含凭据。
