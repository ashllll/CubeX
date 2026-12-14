# CubeX 网关监控

`pulse.py` 在网关上独立运行，读取 Linux 网络计数器，并检查网关、公网、DNS、CubeX 数据面、直连和代理 HTTPS。它把通知写入标准输出，在 systemd 下可用 `journalctl` 查看。脚本不会切换节点、重启服务或修改路由。

## TCP 重传提醒

- 约每秒采样一次。重传增量至少为 20 且达到同期 `OutSegs` 增量的 8% 时，记为一次异常。这个比值不能直接当作线路丢包率。
- 同一段累计 10 个异常样本才单独提醒。连续两次正常结束一段。已告警的事件在恢复后观察 60 秒，期间复发会合并，最后一段恢复满 60 秒后发送一次汇总。
- 与重传重叠的单次公网 ICMP 无回包，若推送前已确认恢复，只记录历史。网关故障、持续无回包、探测执行失败、DNS、HTTPS 和 CubeX 故障保留独立提醒。

## 运行条件

适用于双栈 Linux 网关，需要 Python 3.11 及以上版本、`/usr/bin/ping`、`/usr/bin/dig`、可读的 `/proc` 网络计数器和连接跟踪统计。服务用户需要能使用无特权 ICMP。

脚本按本机 CubeX API `127.0.0.1:2026`、混合代理 `127.0.0.1:7890` 和 `cubex-tun` 接口检查。DNS 哨兵 `health.cubex.local` 应返回 `127.0.20.26`，直连域名应返回公网地址，代理域名应返回 `198.18.0.0/15` 内的 Fake-IP。公网 ICMP 和 HTTPS 会产生少量流量，代理出口可能按流量计费。

## 配置和启动

在仓库根目录运行离线测试。测试不需要生产配置。

```sh
python3 -B -m unittest discover -s scripts/netpulse -v
```

在网关本机创建 `/etc/cubex-netpulse.env`。下列地址仅供示例，请替换为实际的上游网关、CubeX DNS 地址和接口名。配置文件留在本机。

```ini
NETPULSE_GATEWAY=192.0.2.1
NETPULSE_DNS=192.0.2.53
NETPULSE_WAN=wan0
NETPULSE_LAN=lan0
```

在使用 systemd 的网关上安装并启动独立服务。

```sh
sudo install -D -m 0644 scripts/netpulse/pulse.py /usr/local/lib/cubex-netpulse/pulse.py
sudo install -m 0644 scripts/netpulse/cubex-netpulse.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cubex-netpulse.service
sudo journalctl -u cubex-netpulse.service -f
```

`/run/cubex-netpulse/live.json` 保存最近一分钟的探测统计。`/var/lib/cubex-netpulse/state.json` 保存当前异常、最近 512 条状态变化和待发通知。需要接入其他通知渠道时，可向 `Pulse.run(sender)` 传入同步函数 `sender(title, body)`，返回 `{"ok": True}` 表示成功，返回 `{"ok": False}` 时保留消息并退避重试。返回内容会写入状态文件，请勿包含凭据。
