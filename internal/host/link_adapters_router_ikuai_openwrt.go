package host

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/ikuai"
	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/openwrt"
	"github.com/zyeyefyass/CubeX/internal/ros"
)

type routerOSLinkAdapter struct{}

func (a *routerOSLinkAdapter) Platform() string { return "routeros" }

func (a *routerOSLinkAdapter) Preview(req HostLinkRequest, localIP string, configured bool) (HostLinkPreview, bool) {
	cfg := req.Config
	_ = configured
	items := []string{
		fmt.Sprintf("新增/校准静态回指路由：198.18.0.0/15 -> %s（仅分流虚拟地址池走旁路，国内大流量直出）", localIP),
		fmt.Sprintf("创建/校验独立路由表 table cubex 与 Mangle 标记，不修改原默认网关 (%s)", cfg.Host),
	}
	if cfg.PreserveHostDHCP {
		items = append(items, fmt.Sprintf("已开启「跳过修改主路由 DHCP」：保留主路由原生 DNS 与 DHCP 网络配置，仅维护路由回指（请确保指定终端 DNS 指向 %s）", localIP))
	} else {
		items = append(items, fmt.Sprintf("配置 DHCP / DNS 指向 %s 并注册 Netwatch 探针，容器离线毫秒级无缝切回直连", localIP))
	}
	return HostLinkPreview{
		Title:        "RouterOS v7 主路由联动变更预览",
		Items:        items,
		RollbackNote: "随时可点击「撤回主路由规则」一键零残留清除全部回指与 Netwatch 联动。",
	}, true
}

func (a *routerOSLinkAdapter) Probe(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	_ = ctx
	cfg := req.Config
	var ports []string
	if cfg.Port > 0 && cfg.Port != 22 {
		ports = append(ports, strconv.Itoa(cfg.Port))
	}
	for _, p := range []string{"80", "443"} {
		found := false
		for _, ep := range ports {
			if ep == p {
				found = true
				break
			}
		}
		if !found {
			ports = append(ports, p)
		}
	}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: transport,
	}
	var lastErr error
	for _, p := range ports {
		prefScheme := ""
		if p == strconv.Itoa(cfg.Port) {
			prefScheme = cfg.Scheme
		}
		for _, scheme := range ros.ResolveROSSchemeCandidates(p, prefScheme) {
			baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(cfg.Host, p))
			url := fmt.Sprintf("%s/rest/system/resource", baseURL)
			httpReq, err := http.NewRequest(http.MethodGet, url, nil)
			if err != nil {
				lastErr = err
				continue
			}
			httpReq.SetBasicAuth(cfg.User, cfg.Password)
			resp, err := client.Do(httpReq)
			if err != nil {
				lastErr = fmt.Errorf("无法连接至 RouterOS REST API (端口 %s/%s): %w", p, scheme, err)
				if ros.IsROSProtocolMismatchErr(err) {
					continue
				}
				break
			}
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				_ = resp.Body.Close()
				return nil, nil, fmt.Errorf("RouterOS 鉴权失败: 用户名或密码错误 (HTTP %d Unauthorized)", resp.StatusCode)
			}
			if resp.StatusCode >= 400 {
				_ = resp.Body.Close()
				lastErr = fmt.Errorf("RouterOS 返回错误状态 (HTTP %d)", resp.StatusCode)
				continue
			}
			var res struct {
				Platform         string `json:"platform"`
				ArchitectureName string `json:"architecture-name"`
				BoardName        string `json:"board-name"`
				Version          string `json:"version"`
				CpuCount         string `json:"cpu-count"`
				CpuLoad          string `json:"cpu-load"`
				TotalMemory      string `json:"total-memory"`
				FreeMemory       string `json:"free-memory"`
				Uptime           string `json:"uptime"`
			}
			decodeErr := json.NewDecoder(resp.Body).Decode(&res)
			_ = resp.Body.Close()
			if decodeErr == nil && (res.Platform == "MikroTik" || res.Version != "") {
				cores, _ := strconv.Atoi(res.CpuCount)
				if cores <= 0 {
					cores = 1
				}
				var totalMB, freeMB float64
				memTotalStr := ""
				if totalBytes, err := strconv.ParseFloat(res.TotalMemory, 64); err == nil {
					if totalBytes > 1000000 {
						totalMB = totalBytes / 1024 / 1024
					} else {
						totalMB = totalBytes
					}
					memTotalStr = fmt.Sprintf("%.0fMiB", totalMB)
				}
				if freeBytes, err := strconv.ParseFloat(res.FreeMemory, 64); err == nil {
					if freeBytes > 1000000 {
						freeMB = freeBytes / 1024 / 1024
					} else {
						freeMB = freeBytes
					}
				}
				memUsedStr := ""
				if totalMB > 0 && freeMB > 0 {
					used := totalMB - freeMB
					if used < 0 {
						used = 0
					}
					memUsedStr = fmt.Sprintf("%.0fMiB", used)
				}
				loadStr := ""
				if res.CpuLoad != "" {
					loadStr = res.CpuLoad + "%"
				}
				result := map[string]any{
					"ok":                  true,
					"connected":           true,
					"os_pretty":           fmt.Sprintf("MikroTik RouterOS %s", res.Version),
					"os_name":             "MikroTik RouterOS",
					"arch":                res.ArchitectureName,
					"platform_id":         "routeros",
					"scheme":              scheme,
					"ip_forward":          true,
					"kernel":              res.Version,
					"cpu_cores":           cores,
					"cpu_load":            loadStr,
					"memory_used":         memUsedStr,
					"memory_total":        memTotalStr,
					"uptime":              res.Uptime,
					"firewall_configured": true,
				}
				metrics := localMetricsSnapshot{}
				if deps.LocalMetrics != nil {
					metrics = deps.LocalMetrics()
				}
				hInfo := &HostInfo{
					Connected:          true,
					OSName:             fmt.Sprintf("MikroTik RouterOS %s", res.Version),
					PlatformID:         "routeros",
					KernelVersion:      res.Version,
					Arch:               res.ArchitectureName,
					HostName:           res.BoardName,
					Uptime:             res.Uptime,
					IPForward:          true,
					FirewallConfigured: true,
					LinkedGateway:      fmt.Sprintf("MikroTik RouterOS %s", res.Version),
					GatewayMemoryUsed:  memUsedStr,
					GatewayMemoryTotal: memTotalStr,
					IsContainer:        metrics.IsContainer,
					ContainerType:      metrics.ContainerType,
					LocalOSName:        metrics.OSName,
					CPUCores:           cores,
					CPULoad:            loadStr,
					MemoryUsed:         memUsedStr,
					MemoryTotal:        memTotalStr,
				}
				if metrics.IsContainer {
					if memUsedStr != "" && memTotalStr != "" {
						hInfo.MemoryUsed = memUsedStr
						hInfo.MemoryTotal = memTotalStr
						hInfo.CPUCores = cores
						hInfo.CPULoad = loadStr
					} else {
						hInfo.CPUCores = metrics.CPUCores
						hInfo.CPULoad = metrics.CPULoad
						hInfo.MemoryUsed = metrics.MemoryUsed
						hInfo.MemoryTotal = metrics.MemoryTotal
					}
					if metrics.KernelVersion != "" {
						hInfo.KernelVersion = metrics.KernelVersion
					}
				} else {
					hInfo.KernelVersion = fmt.Sprintf("RouterOS v%s", res.Version)
				}
				wanList := probeRouterOSWANList(client, baseURL, cfg.User, cfg.Password)
				hInfo.WANList = wanList
				hInfo.MultiWANEnabled = len(wanList) >= 2
				if deps.SaveROSScheme != nil {
					if portNum, convErr := strconv.Atoi(p); convErr == nil {
						deps.SaveROSScheme(cfg.Host, portNum, scheme)
					}
				}
				return result, hInfo, nil
			}
		}
	}
	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, fmt.Errorf("RouterOS REST API 连接失败 (尝试端口 80/443)")
}

func (a *routerOSLinkAdapter) Apply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	_ = ctx
	_ = deps
	if req.Config.Host != "" {
		return nil, fmt.Errorf("当前连接的宿主为 MikroTik RouterOS（无需 iptables）。请直接使用【一键巡检 ROS 配置及全量重新配置】。若宿主机为独立 Linux / 飞牛 NAS，请在【宿主共生凭据】中填入其 SSH 凭据")
	}
	return nil, fmt.Errorf("RouterOS 联动未配置")
}

func (a *routerOSLinkAdapter) Sync(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = req
	_ = deps
	return nil, nil
}

func (a *routerOSLinkAdapter) Withdraw(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = req
	_ = deps
	return []string{"当前宿主类型无待撤回的 iKuai/OpenWrt 旁路注入项"}, nil
}

func (a *routerOSLinkAdapter) Rollback(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	logs, err := a.Withdraw(ctx, req, deps)
	if err != nil {
		return nil, err
	}
	return &FirewallResult{Success: true, Logs: logs}, nil
}

type ikuaiLinkAdapter struct{}

func (a *ikuaiLinkAdapter) Platform() string { return "ikuai" }

func (a *ikuaiLinkAdapter) Preview(req HostLinkRequest, localIP string, configured bool) (HostLinkPreview, bool) {
	_ = configured
	cfg := req.Config
	items := []string{
		fmt.Sprintf("通过 Web-RPC 新增静态路由：198.18.0.0/15 -> %s（不改动现有多 WAN 拨号规则）", localIP),
	}
	if cfg.PreserveHostDHCP {
		items = append(items, fmt.Sprintf("已开启「跳过修改主路由 DHCP」：保留爱快原有 DHCP 首选/备选 DNS 与 Option 6，仅注入 198.18.0.0/15 静态回指路由（手动分流终端请将 DNS 指向 %s）", localIP))
	} else {
		items = append(items, fmt.Sprintf("校准 LAN DHCP 首选 DNS 指向 %s（并清空备选 DNS 防抢答绕过 Fake-IP），保留默认网关为爱快主路由本身", localIP))
	}
	return HostLinkPreview{
		Title:        "爱快 iKuai 主路由 Web-RPC 联动预览",
		Items:        items,
		RollbackNote: "随时可点击「撤回主路由规则」自动删除爱快静态路由并恢复原 DHCP DNS。",
	}, true
}

func (a *ikuaiLinkAdapter) newClient(cfg HostConfig, port int) *ikuai.Client {
	return ikuai.NewClient(ikuai.Config{Host: cfg.Host, Port: port, User: cfg.User, Password: cfg.Password, RouteTelegramCIDRs: cfg.RouteTelegramCIDRs, PreserveHostDHCP: cfg.PreserveHostDHCP})
}

func (a *ikuaiLinkAdapter) Probe(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	ports := []int{80, 443}
	if cfg.Port > 0 && cfg.Port != 22 {
		ports = []int{cfg.Port, 80, 443}
	}
	for _, p := range ports {
		client := a.newClient(cfg, p)
		stat, err := client.GetSysStat()
		if err == nil && stat != nil {
			result := map[string]any{
				"ok":                  true,
				"connected":           true,
				"os_pretty":           fmt.Sprintf("爱快 iKuai %s", stat.Version),
				"os_name":             "爱快 iKuai 企业级路由",
				"arch":                stat.Arch,
				"platform_id":         "ikuai",
				"ip_forward":          true,
				"kernel":              stat.Version,
				"hostname":            stat.SysName,
				"uptime":              stat.Uptime,
				"cpu_cores":           0,
				"cpu_load":            stat.CPULoad,
				"memory_used":         stat.MemoryUsed,
				"memory_total":        stat.MemoryTot,
				"firewall_configured": true,
			}
			info := &HostInfo{
				Connected:          true,
				OSName:             fmt.Sprintf("爱快 iKuai %s", stat.Version),
				PlatformID:         "ikuai",
				KernelVersion:      stat.Version,
				Arch:               stat.Arch,
				HostName:           stat.SysName,
				Uptime:             stat.Uptime,
				IPForward:          true,
				FirewallConfigured: true,
				CPUCores:           0,
				CPULoad:            stat.CPULoad,
				MemoryUsed:         stat.MemoryUsed,
				MemoryTotal:        stat.MemoryTot,
				LinkedGateway:      fmt.Sprintf("爱快 iKuai %s", stat.Version),
			}
			return result, info, nil
		}
	}
	return nil, nil, fmt.Errorf("爱快 iKuai Web-RPC 连接失败 (尝试端口 80/443)")
}

func (a *ikuaiLinkAdapter) Apply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	client := a.newClient(cfg, cfg.Port)
	logs, err := client.ApplyBypass(req.CubexIP)
	if err != nil {
		return nil, fmt.Errorf("爱快一键自愈与加固失败: %w", err)
	}
	return &FirewallResult{
		Success: true,
		Logs:    append([]string{"[IKUAI] 成功连接爱快主路由 Web-RPC", fmt.Sprintf("[IKUAI] 探测到 CubeX 宿主直连 IP 为: %s", req.CubexIP), "[IKUAI] 下发 Fake-IP 回指与策略联动配置"}, logs...),
	}, nil
}

func (a *ikuaiLinkAdapter) Sync(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).SyncSelfHealing(req.CubexIP)
}

func (a *ikuaiLinkAdapter) Withdraw(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).RemoveBypass(req.CubexIP, req.BackupDNS)
}

func (a *ikuaiLinkAdapter) Rollback(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	logs, err := a.Withdraw(ctx, req, deps)
	if err != nil {
		return nil, err
	}
	return &FirewallResult{Success: true, Logs: logs}, nil
}

func (a *ikuaiLinkAdapter) SetEscape(ctx context.Context, req HostLinkRequest, deps HostLinkDeps, escape bool) ([]string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).SetBypassEscape(req.CubexIP, "223.5.5.5", escape)
}

func (a *ikuaiLinkAdapter) InspectLinkage(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (bool, bool, string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).InspectRouting(req.CubexIP)
}

func (a *ikuaiLinkAdapter) ProbeMatrix(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*TriadNodeResult, error) {
	_ = ctx
	targetIP := req.TargetIP
	if targetIP == "" {
		targetIP = strings.TrimSpace(os.Getenv("IKUAI_HOST"))
	}
	if targetIP == "" {
		topo := netenv.DetectHostTopology("", "")
		targetIP = topo.GatewayIP
	}
	if targetIP == "" {
		return &TriadNodeResult{Name: "爱快 iKuai 4.0/3.x", Platform: "ikuai", Online: false, Details: "未指定或未探测到爱快主机 IP"}, fmt.Errorf("未指定或未探测到爱快主机 IP")
	}
	port := req.Port
	if port <= 0 {
		port = 443
	}
	user := req.User
	if user == "" {
		user = "admin"
	}
	pass := req.Password
	if pass == "" && deps.GetConfig != nil {
		cfg := deps.GetConfig()
		if cfg.Host == targetIP && cfg.Password != "" {
			pass = cfg.Password
		}
	}
	if pass == "" {
		pass = strings.TrimSpace(os.Getenv("IKUAI_PASS"))
	}
	if pass == "" {
		return &TriadNodeResult{Name: "爱快 iKuai 4.0/3.x", Platform: "ikuai", IP: targetIP, Online: false, Details: "未配置爱快管理密码"}, fmt.Errorf("未配置爱快管理密码")
	}
	cubexIP := req.CubexIP
	if cubexIP == "" && deps.OutboundIP != nil {
		cubexIP = deps.OutboundIP(targetIP)
	}
	start := time.Now()
	cfg := HostConfig{Host: targetIP, Port: port, User: user, Password: pass}
	client := a.newClient(cfg, port)
	stat, err := client.GetSysStat()
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		if port == 443 {
			client80 := a.newClient(cfg, 80)
			if stat80, err80 := client80.GetSysStat(); err80 == nil {
				client = client80
				stat = stat80
				err = nil
			}
		}
	}
	if err != nil || stat == nil {
		return &TriadNodeResult{Name: "爱快 iKuai 4.0/3.x", Platform: "ikuai", IP: targetIP, Online: false, LatencyMs: latency, Details: "未探查到 iKuai 活跃实例"}, err
	}
	hasRoute, hasDNS, details, inspErr := client.InspectRouting(cubexIP)
	if inspErr != nil && details == "" {
		details = "路由巡检异常: " + inspErr.Error()
	}
	return &TriadNodeResult{Name: "爱快 iKuai " + stat.Version, Platform: "ikuai", IP: targetIP, Online: true, HasRoute: hasRoute, HasDNS: hasDNS, Version: stat.Version, Details: details, LatencyMs: latency}, nil
}

type openwrtLinkAdapter struct{}

func (a *openwrtLinkAdapter) Platform() string { return "openwrt" }

func (a *openwrtLinkAdapter) Preview(req HostLinkRequest, localIP string, configured bool) (HostLinkPreview, bool) {
	_ = configured
	cfg := req.Config
	items := []string{
		fmt.Sprintf("通过 UCI 写入 198.18.0.0/15 静态回指 -> %s", localIP),
	}
	if cfg.PreserveHostDHCP {
		items = append(items, "已开启「跳过修改主路由 DHCP」：不改动 dhcp.lan Option 6 与 dnsmasq 上游，仅加固 Flow Offloading 豁免与静态回指")
	} else {
		items = append(items, fmt.Sprintf("配置 dnsmasq 上游转发与 DHCP Option 6 指向 %s（跳过 127.0.0.1 环路），并豁免 nftables Flow Offloading 防断流", localIP))
	}
	return HostLinkPreview{
		Title:        "OpenWrt / iStoreOS 协同自愈预览",
		Items:        items,
		RollbackNote: "随时可点击「撤回主路由规则」自动恢复原始 dnsmasq 与防火墙配置。",
	}, true
}

func (a *openwrtLinkAdapter) newClient(cfg HostConfig, port int) *openwrt.Client {
	return openwrt.NewClient(openwrt.Config{Host: cfg.Host, Port: port, User: cfg.User, Password: cfg.Password, RouteTelegramCIDRs: cfg.RouteTelegramCIDRs, PreserveHostDHCP: cfg.PreserveHostDHCP})
}

func (a *openwrtLinkAdapter) Probe(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	ports := []int{80, 443, 22}
	if cfg.Port > 0 {
		ports = []int{cfg.Port, 80, 443, 22}
	}
	var lastErr error
	for _, p := range ports {
		client := a.newClient(cfg, p)
		info, err := client.Probe()
		if err == nil && info != nil {
			result := map[string]any{
				"ok":                  true,
				"connected":           true,
				"os_pretty":           info.Release,
				"os_name":             "OpenWrt 智能路由",
				"arch":                "amd64",
				"platform_id":         "openwrt",
				"ip_forward":          true,
				"kernel":              info.Kernel,
				"hostname":            info.Hostname,
				"model":               info.Model,
				"firewall_configured": true,
				"firewall_ver":        info.FirewallVer,
				"memory_total":        info.MemoryTotalMB,
				"memory_free":         info.MemoryFreeMB,
			}
			hInfo := &HostInfo{
				Connected:          true,
				OSName:             info.Release,
				PlatformID:         "openwrt",
				KernelVersion:      info.Kernel,
				Arch:               "amd64",
				HostName:           info.Hostname,
				IPForward:          true,
				FirewallConfigured: true,
				LinkedGateway:      info.Release,
			}
			return result, hInfo, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, nil, fmt.Errorf("OpenWrt 连接失败: %w", lastErr)
	}
	return nil, nil, fmt.Errorf("OpenWrt 连接失败: 无法通过 UBUS / SSH 访问")
}

func (a *openwrtLinkAdapter) Apply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	client := a.newClient(cfg, cfg.Port)
	logs, err := client.ApplyBypass(req.CubexIP)
	if err != nil {
		return nil, fmt.Errorf("OpenWrt 一键自愈与加固失败: %w", err)
	}
	fwLogs, fwErr := client.ApplyFirewall()
	logs = append(logs, fwLogs...)
	if fwErr != nil {
		logs = append(logs, fmt.Sprintf("[OPENWRT] ⚠️ 防火墙规则附加失败: %v", fwErr))
		return &FirewallResult{
			Success: false,
			Logs:    append([]string{"[OPENWRT] 成功连接 OpenWrt 主路由", fmt.Sprintf("[OPENWRT] 探测到 CubeX 宿主直连 IP 为: %s", req.CubexIP)}, logs...),
		}, fmt.Errorf("OpenWrt 防火墙规则应用失败: %w", fwErr)
	}
	return &FirewallResult{
		Success: true,
		Logs:    append([]string{"[OPENWRT] 成功连接 OpenWrt 主路由", fmt.Sprintf("[OPENWRT] 探测到 CubeX 宿主直连 IP 为: %s", req.CubexIP), "[OPENWRT] 下发 Fake-IP 回指、DHCP Option 6 引导与毫秒逃生看门狗配置"}, logs...),
	}, nil
}

func (a *openwrtLinkAdapter) Sync(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	client := a.newClient(cfg, cfg.Port)
	hasRoute, hasDNS, details, err := client.InspectRouting(req.CubexIP)
	if err == nil && hasRoute && (hasDNS || cfg.PreserveHostDHCP) && !strings.Contains(details, "待自愈") {
		return []string{"✓ OpenWrt 静态回指路由、策略放行及 Flow Offloading 豁免状态健康"}, nil
	}
	logs, err := client.ApplyBypass(req.CubexIP)
	if err == nil {
		fwLogs, fwErr := client.ApplyFirewall()
		logs = append(logs, fwLogs...)
		if fwErr != nil {
			err = fmt.Errorf("OpenWrt 防火墙同步失败: %w", fwErr)
		}
	}
	return logs, err
}

func (a *openwrtLinkAdapter) Withdraw(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).RemoveBypass(req.BackupDNS)
}

func (a *openwrtLinkAdapter) Rollback(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	logs, err := a.Withdraw(ctx, req, deps)
	if err != nil {
		return nil, err
	}
	return &FirewallResult{Success: true, Logs: logs}, nil
}

func (a *openwrtLinkAdapter) InspectLinkage(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (bool, bool, string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).InspectRouting(req.CubexIP)
}

func (a *openwrtLinkAdapter) SetupIPv6(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	return a.newClient(cfg, cfg.Port).ApplyIPv6Hardening()
}

func (a *openwrtLinkAdapter) OpenWrtInspect(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	client := a.newClient(cfg, cfg.Port)
	sysInfo, probeErr := client.Probe()
	hasRoute, hasDNS, details, inspectErr := client.InspectRouting(req.CubexIP)
	resp := map[string]any{
		"host_ip":   cfg.Host,
		"port":      cfg.Port,
		"cubex_ip":  req.CubexIP,
		"has_route": hasRoute,
		"has_dns":   hasDNS,
		"details":   details,
		"connected": probeErr == nil || inspectErr == nil,
	}
	if sysInfo != nil {
		resp["hostname"] = sysInfo.Hostname
		resp["model"] = sysInfo.Model
		resp["release"] = sysInfo.Release
		resp["kernel"] = sysInfo.Kernel
		resp["firewall_ver"] = sysInfo.FirewallVer
		resp["memory_total_mb"] = sysInfo.MemoryTotalMB
		resp["memory_free_mb"] = sysInfo.MemoryFreeMB
	}
	if probeErr != nil {
		resp["probe_warning"] = probeErr.Error()
	}
	if inspectErr != nil {
		resp["inspect_warning"] = inspectErr.Error()
	}
	return resp, nil
}

func (a *openwrtLinkAdapter) OpenWrtApply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*OpenWrtApplyResult, error) {
	_ = ctx
	_ = deps
	cfg := req.Config
	client := a.newClient(cfg, cfg.Port)
	bypassLogs, err1 := client.ApplyBypass(req.CubexIP)
	fwLogs, err2 := client.ApplyFirewall()
	ipv6Logs, err3 := client.ApplyIPv6Hardening()
	allLogs := append([]string{}, bypassLogs...)
	allLogs = append(allLogs, fwLogs...)
	allLogs = append(allLogs, ipv6Logs...)
	success := err1 == nil && err2 == nil && err3 == nil
	errMsg := ""
	if err1 != nil {
		errMsg = err1.Error()
	} else if err2 != nil {
		errMsg = err2.Error()
	} else if err3 != nil {
		errMsg = err3.Error()
	}
	return &OpenWrtApplyResult{Success: success, Logs: allLogs, Error: errMsg, CubexIP: req.CubexIP}, nil
}

func (a *openwrtLinkAdapter) ProbeMatrix(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*TriadNodeResult, error) {
	_ = ctx
	targetIP := req.TargetIP
	if targetIP == "" {
		targetIP = strings.TrimSpace(os.Getenv("OPENWRT_HOST"))
	}
	if targetIP == "" {
		topo := netenv.DetectHostTopology("", "")
		targetIP = topo.GatewayIP
	}
	if targetIP == "" {
		return &TriadNodeResult{Name: "iStoreOS / OpenWrt", Platform: "openwrt", Online: false, Details: "未指定或未探测到 OpenWrt 主机 IP"}, fmt.Errorf("未指定或未探测到 OpenWrt 主机 IP")
	}
	port := req.Port
	if port <= 0 {
		port = 22
	}
	user := req.User
	if user == "" {
		user = "root"
	}
	pass := req.Password
	if pass == "" && deps.GetConfig != nil {
		cfg := deps.GetConfig()
		if cfg.Host == targetIP && cfg.Password != "" {
			pass = cfg.Password
		}
	}
	if pass == "" {
		pass = strings.TrimSpace(os.Getenv("OPENWRT_PASS"))
	}
	if pass == "" {
		return &TriadNodeResult{Name: "iStoreOS / OpenWrt", Platform: "openwrt", IP: targetIP, Online: false, Details: "未配置 OpenWrt 管理密码"}, fmt.Errorf("未配置 OpenWrt 管理密码")
	}
	cubexIP := req.CubexIP
	if cubexIP == "" && deps.OutboundIP != nil {
		cubexIP = deps.OutboundIP(targetIP)
	}
	start := time.Now()
	cfg := HostConfig{Host: targetIP, Port: port, User: user, Password: pass}
	client := a.newClient(cfg, port)
	sysInfo, err := client.Probe()
	latency := int(time.Since(start).Milliseconds())
	if err != nil || sysInfo == nil {
		return &TriadNodeResult{Name: "iStoreOS / OpenWrt", Platform: "openwrt", IP: targetIP, Online: false, LatencyMs: latency, Details: "未探查到 OpenWrt 活跃实例"}, err
	}
	hasRoute, hasDNS, details, inspErr := client.InspectRouting(cubexIP)
	if inspErr != nil && details == "" {
		details = "路由巡检异常: " + inspErr.Error()
	}
	ver := sysInfo.Release
	if ver == "" {
		ver = sysInfo.Model
	}
	return &TriadNodeResult{Name: "iStoreOS / OpenWrt", Platform: "openwrt", IP: targetIP, Online: true, HasRoute: hasRoute, HasDNS: hasDNS, Version: ver, Details: details, LatencyMs: latency}, nil
}
