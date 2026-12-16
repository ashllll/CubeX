package host

import (
	"context"
	"fmt"
	"strings"
)

type genericRouterLinkAdapter struct{}

func (a *genericRouterLinkAdapter) Platform() string { return "generic_router" }

func (a *genericRouterLinkAdapter) Preview(req HostLinkRequest, localIP string, configured bool) (HostLinkPreview, bool) {
	_ = req
	_ = configured
	return HostLinkPreview{
		Title: "通用硬路由 SSH 静态回指预览",
		Items: []string{
			fmt.Sprintf("仅通过 SSH 写入 198.18.0.0/15 -> %s 静态路由表项（不触碰 dnsmasq、防火墙与无线设置）", localIP),
			fmt.Sprintf("DHCP 首选 DNS 需按 2 步引导在路由器 Web 页手动填入 %s", localIP),
		},
		RollbackNote: "支持随时一键「撤回主路由规则」清理该静态路由表项。",
	}, true
}

func (a *genericRouterLinkAdapter) Probe(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	_ = ctx
	cfg := req.Config
	out, err := deps.RunCommand(cfg, "uname -m; if command -v uci >/dev/null 2>&1; then echo HAS_UCI=1; else echo HAS_UCI=0; fi; ip route show 198.18.0.0/15 2>/dev/null || true")
	if err != nil {
		return nil, nil, fmt.Errorf("普通硬路由 SSH 连接失败 (端口 %d): %w", cfg.Port, err)
	}
	arch := "unknown"
	hasUCI := strings.Contains(out, "HAS_UCI=1")
	hasRoute := strings.Contains(out, "198.18.0.0/15")
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "x86_64" || trim == "aarch64" || trim == "arm64" || strings.HasPrefix(trim, "armv7") || trim == "mips" || trim == "mipsel" {
			arch = trim
			break
		}
	}
	osName := "普通硬路由 / 小米 (SSH 静态回指)"
	if hasUCI {
		osName = "普通硬路由 / 小米 UCI (SSH 静态回指)"
	}
	info := &HostInfo{
		Connected:          true,
		OSName:             osName,
		PlatformID:         "generic_router",
		Arch:               arch,
		IPForward:          true,
		FirewallConfigured: hasRoute,
		LinkedGateway:      osName,
	}
	return map[string]any{
		"ok":                  true,
		"connected":           true,
		"os_pretty":           osName,
		"os_name":             osName,
		"platform_id":         "generic_router",
		"arch":                arch,
		"ip_forward":          true,
		"firewall_configured": hasRoute,
		"has_uci":             hasUCI,
		"has_route":           hasRoute,
	}, info, nil
}

func (a *genericRouterLinkAdapter) Apply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	_ = ctx
	cfg := req.Config
	cubexIP := req.CubexIP
	if cubexIP == "" && deps.OutboundIP != nil {
		cubexIP = deps.OutboundIP(cfg.Host)
	}
	script, err := BuildGenericRouterStaticRouteScript(cubexIP)
	if err != nil {
		return nil, fmt.Errorf("普通硬路由 SSH 静态回指下发失败: %w", err)
	}
	out, err := deps.RunCommand(cfg, script)
	if err != nil {
		return nil, fmt.Errorf("普通硬路由 SSH 静态回指下发失败: %w", err)
	}
	logs := []string{
		fmt.Sprintf("[GENERIC_ROUTER] 成功连接主路由 SSH (%s:%d)", cfg.Host, cfg.Port),
		fmt.Sprintf("[GENERIC_ROUTER] 已写入 198.18.0.0/15 -> %s 内核静态回指路由（未触动 dnsmasq 与防火墙，不中断 WiFi）", cubexIP),
	}
	if strings.Contains(out, "UCI_PERSISTED=1") {
		logs = append(logs, "[GENERIC_ROUTER] 已持久化 UCI network.cubex_fakeip (target='198.18.0.0', netmask='255.254.0.0')")
	} else {
		logs = append(logs, "[GENERIC_ROUTER] 当前固件未检测到 UCI，已写入运行时内核静态回指路由")
	}
	if deps.GetCached != nil && deps.SetCached != nil {
		if cached := deps.GetCached(); cached != nil {
			cp := *cached
			cp.FirewallConfigured = true
			deps.SetCached(&cp)
		}
	}
	return &FirewallResult{Success: true, Logs: logs}, nil
}

func (a *genericRouterLinkAdapter) Sync(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = req
	_ = deps
	return nil, nil
}

func (a *genericRouterLinkAdapter) Withdraw(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	cfg := req.Config
	script := BuildGenericRouterWithdrawScript()
	out, err := deps.RunCommand(cfg, script)
	if err != nil {
		return []string{out}, err
	}
	logs := []string{fmt.Sprintf("[GENERIC_ROUTER] 已从主路由 %s 撤回 198.18.0.0/15 内核静态回指路由", cfg.Host)}
	if strings.Contains(out, "UCI_REMOVED=1") {
		logs = append(logs, "[GENERIC_ROUTER] 已清理 UCI network.cubex_fakeip 并提交配置")
	}
	if deps.GetCached != nil && deps.SetCached != nil {
		if cached := deps.GetCached(); cached != nil {
			cp := *cached
			cp.FirewallConfigured = false
			deps.SetCached(&cp)
		}
	}
	return logs, nil
}

func (a *genericRouterLinkAdapter) Rollback(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	logs, err := a.Withdraw(ctx, req, deps)
	if err != nil {
		return nil, err
	}
	return &FirewallResult{Success: true, Logs: logs}, nil
}
