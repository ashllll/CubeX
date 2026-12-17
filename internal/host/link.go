package host

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type localMetricsSnapshot struct {
	IsContainer   bool
	ContainerType string
	OSName        string
	CPUCores      int
	CPULoad       string
	MemoryUsed    string
	MemoryTotal   string
	KernelVersion string
}

type HostLinkRequest struct {
	Config            HostConfig
	Cached            *HostInfo
	Baseline          *HostInfo
	SSHClient         *ssh.Client
	Mode              string
	EnablePenetration bool
	CubexIP           string
	BackupDNS         string
	TargetIP          string
	Port              int
	User              string
	Password          string
}

type HostLinkPreview struct {
	OK               bool     `json:"ok"`
	Platform         string   `json:"platform"`
	Configured       bool     `json:"configured"`
	LocalIP          string   `json:"local_ip"`
	RouterHost       string   `json:"router_host"`
	PreserveHostDHCP bool     `json:"preserve_host_dhcp"`
	Title            string   `json:"title"`
	Items            []string `json:"items"`
	RollbackNote     string   `json:"rollback_note"`
}

type OpenWrtApplyResult struct {
	Success bool     `json:"success"`
	Logs    []string `json:"logs"`
	Error   string   `json:"error"`
	CubexIP string   `json:"cubex_ip"`
}

type HostSetupResult struct {
	OK       bool   `json:"ok"`
	HostType string `json:"host_type"`
	Message  string `json:"message"`
	Result   any    `json:"result"`
}

type HostLinkDeps struct {
	GetConfig           func() HostConfig
	GetCached           func() *HostInfo
	SetCached           func(*HostInfo)
	OutboundIP          func(string) string
	DialSSH             func(HostConfig) (*ssh.Client, error)
	RunCommand          func(HostConfig, string) (string, error)
	SyncROSConfig       func(HostConfig) error
	ReadROSConfigTarget func() (host string, port int, user, password string)
	SaveROSScheme       func(host string, port int, scheme string)
	LocalMetrics        func() localMetricsSnapshot
	DetectLocalHost     func() (osName, platformID string)
	RouterOSConfigured  func() bool
	RouterOSConnected   func() bool
	ApplyRouterOS       func() (any, error)
	GOOS                string
	Now                 func() time.Time
}

type HostLinkAdapter interface {
	Platform() string
	Probe(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error)
	Apply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error)
	Sync(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error)
	Withdraw(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error)
	Rollback(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error)
}

type hostLinkPreviewer interface {
	Preview(req HostLinkRequest, localIP string, configured bool) (HostLinkPreview, bool)
}

type hostLinkEscaper interface {
	SetEscape(ctx context.Context, req HostLinkRequest, deps HostLinkDeps, escape bool) ([]string, error)
}

type hostLinkMatrixProber interface {
	ProbeMatrix(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*TriadNodeResult, error)
}

type hostLinkOpenWrtManager interface {
	OpenWrtInspect(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, error)
	OpenWrtApply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*OpenWrtApplyResult, error)
	SetupIPv6(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error)
}

type hostLinkInspector interface {
	InspectLinkage(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (bool, bool, string, error)
}

type hostLinkSSHProber interface {
	ProbeSSH(ctx context.Context, cfg HostConfig, client *ssh.Client, deps HostLinkDeps) (map[string]any, *HostInfo, error)
}

type HostLink struct {
	deps       HostLinkDeps
	adapters   []HostLinkAdapter
	linkMu     sync.Mutex
	escapeMu   sync.Mutex
	escaped    bool
	lastEscape time.Time
}

func newHostLink(deps HostLinkDeps) *HostLink {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	h := &HostLink{deps: deps}
	h.adapters = []HostLinkAdapter{
		&routerOSLinkAdapter{},
		&ikuaiLinkAdapter{},
		&openwrtLinkAdapter{},
		&genericRouterLinkAdapter{},
		&linuxLinkAdapter{},
	}
	return h
}

func (h *HostLink) setAdapters(adapters []HostLinkAdapter) {
	h.adapters = adapters
}

func (h *HostLink) adapter(name string) HostLinkAdapter {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "istoreos" || name == "openwrt" {
		name = "openwrt"
	}
	if IsGenericRouterPlatform(name) {
		name = "generic_router"
	}
	if name == "" || name == "auto" {
		name = "linux"
	}
	for _, adapter := range h.adapters {
		platform := adapter.Platform()
		if platform == "istoreos" {
			platform = "openwrt"
		}
		if IsGenericRouterPlatform(platform) {
			platform = "generic_router"
		}
		if platform == name {
			return adapter
		}
	}
	return nil
}

func (h *HostLink) setCached(info *HostInfo) {
	if h.deps.SetCached != nil && info != nil {
		h.deps.SetCached(info)
	}
}

func (h *HostLink) cachedOrReq(req HostLinkRequest) *HostInfo {
	if req.Cached != nil {
		return req.Cached
	}
	if h.deps.GetCached != nil {
		return h.deps.GetCached()
	}
	return nil
}

func (h *HostLink) outboundIP(host string) string {
	if h.deps.OutboundIP != nil {
		return h.deps.OutboundIP(host)
	}
	return ""
}

func (h *HostLink) probeNamed(ctx context.Context, name string, cfg HostConfig) (map[string]any, *HostInfo, error) {
	adapter := h.adapter(name)
	if adapter == nil {
		return nil, nil, fmt.Errorf("未注册平台适配器: %s", name)
	}
	res, info, err := adapter.Probe(ctx, HostLinkRequest{Config: cfg}, h.deps)
	if err == nil && info != nil {
		h.setCached(info)
		if name == "routeros" && h.deps.SyncROSConfig != nil {
			_ = h.deps.SyncROSConfig(cfg)
		}
	}
	return res, info, err
}

// Test implements the host credential probe with the historical priority ladder
// (explicit platform -> RouterOS REST -> iKuai RPC -> OpenWrt -> SSH fallback).
func (h *HostLink) Test(ctx context.Context, cfg HostConfig) (map[string]any, error) {
	if isSelfLANIP(cfg.Host) {
		return nil, fmt.Errorf("检测到输入的 IP (%s) 为 CubeX 容器/本机自身 IP！此处必须填写上级主路由的管理 IP (例如主路由的真实 LAN IP，如 192.168.88.1 或当前网关)，切勿填写 CubeX 自身 IP", cfg.Host)
	}
	if normPort, err := ValidateHostPortForPlatform(cfg.PlatformType, cfg.Port); err != nil {
		return nil, err
	} else {
		cfg.Port = normPort
	}
	if cfg.PlatformType == "ikuai" {
		res, _, err := h.probeNamed(ctx, "ikuai", cfg)
		return res, err
	}
	if cfg.PlatformType == "openwrt" {
		res, _, err := h.probeNamed(ctx, "openwrt", cfg)
		return res, err
	}
	if IsGenericRouterPlatform(cfg.PlatformType) {
		res, _, err := h.probeNamed(ctx, "generic_router", cfg)
		return res, err
	}
	if cfg.Port == 80 || cfg.Port == 443 || cfg.PlatformType == "routeros" {
		restRes, _, restErr := h.probeNamed(ctx, "routeros", cfg)
		if restErr == nil && restRes != nil {
			return restRes, nil
		}
		if cfg.PlatformType == "routeros" {
			return nil, fmt.Errorf("RouterOS REST API 连接失败 (端口 %d): %w", cfg.Port, restErr)
		}
		ikRes, _, ikErr := h.probeNamed(ctx, "ikuai", cfg)
		if ikErr == nil && ikRes != nil {
			return ikRes, nil
		}
		owRes, _, owErr := h.probeNamed(ctx, "openwrt", cfg)
		if owErr == nil && owRes != nil {
			return owRes, nil
		}
		sshCfg := cfg
		sshCfg.Port = 22
		if client, err := h.deps.DialSSH(sshCfg); err == nil {
			defer client.Close()
			if prober, ok := h.adapter("linux").(hostLinkSSHProber); ok {
				res, info, pErr := prober.ProbeSSH(ctx, sshCfg, client, h.deps)
				if pErr == nil {
					h.setCached(info)
					if info != nil && info.PlatformID == "routeros" && h.deps.SyncROSConfig != nil {
						_ = h.deps.SyncROSConfig(sshCfg)
					}
					return res, nil
				}
				return nil, pErr
			}
		}
		return nil, fmt.Errorf("无法连接至主路由 %s:%d (已自动探测 RouterOS / 爱快 / OpenWrt 均未通过认证)。请检查主路由 IP 是否正确、管理密码是否输入准确，以及主路由是否开放了 Web/API 端口 (爱快排查:%v)", cfg.Host, cfg.Port, ikErr)
	}
	client, err := h.deps.DialSSH(cfg)
	if err != nil {
		if restRes, _, restErr := h.probeNamed(ctx, "routeros", cfg); restErr == nil && restRes != nil {
			return restRes, nil
		} else if restErr != nil && strings.Contains(restErr.Error(), "鉴权失败") {
			return nil, restErr
		}
		if ikRes, _, ikErr := h.probeNamed(ctx, "ikuai", cfg); ikErr == nil && ikRes != nil {
			return ikRes, nil
		}
		return nil, fmt.Errorf("宿主 SSH 连接失败 (端口 %d): %w", cfg.Port, err)
	}
	defer client.Close()
	if prober, ok := h.adapter("linux").(hostLinkSSHProber); ok {
		res, info, pErr := prober.ProbeSSH(ctx, cfg, client, h.deps)
		if pErr != nil {
			return nil, pErr
		}
		h.setCached(info)
		if res != nil && res["platform_id"] == "routeros" && h.deps.SyncROSConfig != nil {
			_ = h.deps.SyncROSConfig(cfg)
		}
		return res, nil
	}
	return nil, errors.New("宿主机 SSH 适配器不可用")
}

// ProbeRemote probes the linked upstream gateway without touching local telemetry
// identity. The caller owns the local baseline/fallback fields.
func (h *HostLink) ProbeRemote(ctx context.Context, cfg HostConfig, baseline *HostInfo) (*HostInfo, error) {
	if baseline == nil {
		baseline = &HostInfo{PlatformID: "linux", OSName: "Linux Host"}
	}
	targetHost := cfg.Host
	targetPort := cfg.Port
	targetUser := cfg.User
	targetPass := cfg.Password
	if targetHost == "" && h.deps.ReadROSConfigTarget != nil {
		rh, rp, ru, rw := h.deps.ReadROSConfigTarget()
		targetHost, targetPort, targetUser, targetPass = rh, rp, ru, rw
	}
	if cfg.Enabled && targetHost != "" && targetUser != "" {
		hostCfg := HostConfig{Host: targetHost, Port: targetPort, User: targetUser, Password: targetPass, PlatformType: cfg.PlatformType}
		if cfg.PlatformType == "ikuai" {
			if _, info, err := h.probeNamed(ctx, "ikuai", hostCfg); err == nil && info != nil {
				return info, nil
			}
		}
		if cfg.PlatformType == "openwrt" {
			if _, info, err := h.probeNamed(ctx, "openwrt", hostCfg); err == nil && info != nil {
				return info, nil
			}
		}
		if IsGenericRouterPlatform(cfg.PlatformType) {
			if _, info, err := h.probeNamed(ctx, "generic_router", hostCfg); err == nil && info != nil {
				return info, nil
			}
		}
		if restRes, restInfo, err := h.probeNamed(ctx, "routeros", hostCfg); err == nil && restRes != nil {
			osPretty, _ := restRes["os_pretty"].(string)
			kernelVer, _ := restRes["kernel"].(string)
			baseline.Connected = true
			baseline.PlatformID = "routeros"
			baseline.OSName = osPretty
			if !baseline.IsContainer || baseline.KernelVersion == "" {
				baseline.KernelVersion = fmt.Sprintf("RouterOS v%s", kernelVer)
			}
			if a, ok := restRes["arch"].(string); ok && a != "" {
				baseline.Arch = a
			}
			baseline.IPForward = true
			baseline.FirewallConfigured = true
			baseline.LinkedGateway = osPretty
			if u, ok := restRes["memory_used"].(string); ok {
				baseline.GatewayMemoryUsed = u
			}
			if t, ok := restRes["memory_total"].(string); ok {
				baseline.GatewayMemoryTotal = t
			}
			if c, ok := restRes["cpu_cores"].(int); ok && c > 0 {
				baseline.CPUCores = c
			}
			if l, ok := restRes["cpu_load"].(string); ok && l != "" {
				baseline.CPULoad = l
			}
			if u, ok := restRes["memory_used"].(string); ok && u != "" {
				baseline.MemoryUsed = u
			}
			if t, ok := restRes["memory_total"].(string); ok && t != "" {
				baseline.MemoryTotal = t
			}
			_ = restInfo
			h.setCached(baseline)
			return baseline, nil
		}
		if _, info, err := h.probeNamed(ctx, "ikuai", hostCfg); err == nil && info != nil {
			return info, nil
		}
		if hostCfg.PlatformType != "fnos" && hostCfg.PlatformType != "linux" && hostCfg.PlatformType != "pve" {
			if _, info, err := h.probeNamed(ctx, "openwrt", hostCfg); err == nil && info != nil {
				return info, nil
			}
		}
	}
	if !cfg.Enabled || cfg.Host == "" {
		return nil, nil
	}
	client, err := h.deps.DialSSH(cfg)
	if err != nil {
		baseline.RawError = err.Error()
		return baseline, err
	}
	defer client.Close()
	linux := h.adapter("linux")
	req := HostLinkRequest{Config: cfg, Baseline: baseline, SSHClient: client}
	_, info, probeErr := linux.Probe(ctx, req, h.deps)
	if probeErr != nil {
		return info, probeErr
	}
	if info == nil {
		info = baseline
	}
	h.setCached(info)
	return info, nil
}

func (h *HostLink) Preview(req HostLinkRequest) HostLinkPreview {
	cfg := req.Config
	cached := h.cachedOrReq(req)
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	if plat == "" || plat == "auto" {
		if cached != nil && cached.Connected && strings.TrimSpace(cached.PlatformID) != "" {
			plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
		} else if h.deps.RouterOSConfigured != nil && h.deps.RouterOSConfigured() {
			plat = "routeros"
		}
	}
	localIP := req.CubexIP
	if localIP == "" {
		localIP = h.outboundIP("")
	}
	if localIP == "" {
		localIP = "<本机探测IP>"
	}
	configured := strings.TrimSpace(cfg.Host) != "" && strings.TrimSpace(cfg.User) != ""
	if adapter := h.adapter(plat); adapter != nil {
		if previewer, ok := adapter.(hostLinkPreviewer); ok {
			if preview, supported := previewer.Preview(req, localIP, configured); supported {
				preview.OK = true
				preview.Platform = plat
				preview.Configured = configured
				preview.LocalIP = localIP
				preview.RouterHost = cfg.Host
				preview.PreserveHostDHCP = cfg.PreserveHostDHCP
				return preview
			}
		}
	}
	return HostLinkPreview{
		OK:               true,
		Platform:         plat,
		Configured:       configured,
		LocalIP:          localIP,
		RouterHost:       cfg.Host,
		PreserveHostDHCP: cfg.PreserveHostDHCP,
		Title:            "当前为纯单臂旁路由模式（零改动主路由）",
		Items:            []string{"未检测到已填写的主路由管理凭据，CubeX 不会主动访问或修改主路由任何配置。", fmt.Sprintf("若需旁路分流，可按设备把网关/DNS 设为 %s，或在填好主路由凭据后再执行一键联动。", localIP)},
		RollbackNote:     "纯旁路由停用服务即恢复直连，零残留。",
	}
}

func (h *HostLink) selectApplyPlatform(cfg HostConfig, cached *HostInfo) string {
	cachedPlat := ""
	if cached != nil {
		cachedPlat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	if cfg.Host != "" {
		if cachedPlat == "routeros" {
			return "routeros"
		}
		if cachedPlat == "ikuai" || plat == "ikuai" {
			return "ikuai"
		}
		if cachedPlat == "openwrt" || plat == "openwrt" {
			return "openwrt"
		}
		if (cached != nil && IsGenericRouterPlatform(cachedPlat)) || IsGenericRouterPlatform(plat) {
			return "generic_router"
		}
	}
	return "linux"
}

func (h *HostLink) ApplyFirewall(ctx context.Context, req HostLinkRequest) (*FirewallResult, error) {
	h.linkMu.Lock()
	defer h.linkMu.Unlock()
	cfg := req.Config
	cached := h.cachedOrReq(req)
	if cached == nil && cfg.Enabled && cfg.Host != "" {
		if info, err := h.ProbeRemote(ctx, cfg, h.newBaseline()); err == nil && info != nil {
			cached = info
		}
		if cached == nil && h.deps.GetCached != nil {
			cached = h.deps.GetCached()
		}
	}
	platform := h.selectApplyPlatform(cfg, cached)
	adapter := h.adapter(platform)
	if adapter == nil {
		return nil, fmt.Errorf("未找到宿主平台适配器: %s", platform)
	}
	req.Config = cfg
	req.Cached = cached
	req.Baseline = nil
	req.SSHClient = nil
	if req.CubexIP == "" {
		req.CubexIP = h.outboundIP(cfg.Host)
	}
	return adapter.Apply(ctx, req, h.deps)
}

func (h *HostLink) newBaseline() *HostInfo {
	return &HostInfo{PlatformID: "linux", OSName: "Linux Host"}
}

func (h *HostLink) SyncHostBypass(ctx context.Context, req HostLinkRequest) ([]string, error) {
	h.linkMu.Lock()
	defer h.linkMu.Unlock()
	cfg := req.Config
	cached := h.cachedOrReq(req)
	if !cfg.Enabled || cfg.Host == "" {
		return nil, nil
	}
	if req.CubexIP == "" {
		req.CubexIP = h.outboundIP(cfg.Host)
	}
	req.Config = cfg
	req.Cached = cached
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	cachedPlat := ""
	if cached != nil {
		cachedPlat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	if cachedPlat == "ikuai" || plat == "ikuai" {
		return h.adapter("ikuai").Sync(ctx, req, h.deps)
	}
	if cachedPlat == "openwrt" || plat == "openwrt" {
		return h.adapter("openwrt").Sync(ctx, req, h.deps)
	}
	if cachedPlat == "linux" || cachedPlat == "fnos" || cachedPlat == "pve" || plat == "linux" {
		req.Mode = "permissive"
		req.EnablePenetration = true
		res, err := h.adapter("linux").Apply(ctx, req, h.deps)
		if err != nil {
			return nil, err
		}
		if res == nil {
			return nil, nil
		}
		return res.Logs, nil
	}
	return nil, nil
}

func (h *HostLink) selectPlatformByConfig(cfg HostConfig, cached *HostInfo) string {
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	if plat == "" && cached != nil {
		plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	if IsGenericRouterPlatform(plat) {
		return "generic_router"
	}
	if plat == "istoreos" {
		return "openwrt"
	}
	if plat == "" || plat == "auto" {
		return "linux"
	}
	return plat
}

func (h *HostLink) RemoveHostBypass(ctx context.Context, req HostLinkRequest) ([]string, error) {
	h.linkMu.Lock()
	defer h.linkMu.Unlock()
	cfg := req.Config
	cached := h.cachedOrReq(req)
	if !cfg.Enabled || cfg.Host == "" {
		return nil, fmt.Errorf("宿主机或主路由连接未配置")
	}
	if req.CubexIP == "" {
		req.CubexIP = h.outboundIP(cfg.Host)
	}
	req.Config = cfg
	req.Cached = cached
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	if plat == "" && cached != nil {
		plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	switch plat {
	case "ikuai", "openwrt", "generic_router", "generic", "routeros":
		adapter := h.adapter(plat)
		if adapter == nil {
			return nil, fmt.Errorf("未找到宿主平台适配器: %s", plat)
		}
		return adapter.Withdraw(ctx, req, h.deps)
	default:
		return []string{"当前宿主类型无待撤回的 iKuai/OpenWrt 旁路注入项"}, nil
	}
}

func (h *HostLink) Rollback(ctx context.Context, req HostLinkRequest, platform string) (*FirewallResult, error) {
	h.linkMu.Lock()
	defer h.linkMu.Unlock()
	cfg := req.Config
	cached := h.cachedOrReq(req)
	if platform == "" {
		platform = h.selectPlatformByConfig(cfg, cached)
	}
	req.Config = cfg
	req.Cached = cached
	if req.CubexIP == "" {
		req.CubexIP = h.outboundIP(cfg.Host)
	}
	adapter := h.adapter(platform)
	if adapter == nil {
		return nil, fmt.Errorf("未找到宿主平台适配器: %s", platform)
	}
	return adapter.Rollback(ctx, req, h.deps)
}

func (h *HostLink) SetDataplaneEscape(ctx context.Context, req HostLinkRequest, escape bool) (bool, string, []string, error) {
	cfg := req.Config
	cached := h.cachedOrReq(req)
	isIKuai := (cached != nil && cached.PlatformID == "ikuai") || strings.EqualFold(cfg.PlatformType, "ikuai")
	if !cfg.Enabled || cfg.Host == "" || !isIKuai {
		return false, "", nil, nil
	}
	h.escapeMu.Lock()
	defer h.escapeMu.Unlock()
	if escape && h.escaped {
		return false, "", nil, nil
	}
	if !escape && !h.escaped {
		return false, "", nil, nil
	}
	if !h.lastEscape.IsZero() && h.deps.Now().Sub(h.lastEscape) < 60*time.Second {
		return false, "爱快主路由联动处于 60 秒防抖冷却期，跳过重复切换", nil, nil
	}
	if strings.TrimSpace(cfg.Password) == "" {
		if escape {
			return false, "数据面异常，但进程重启后内存未缓存爱快凭据，已优雅降级由爱快 DHCP 备用 DNS 自动兜底直连", nil, nil
		}
		return false, "", nil, nil
	}
	cubexIP := req.CubexIP
	if cubexIP == "" {
		cubexIP = h.outboundIP(cfg.Host)
	}
	if cubexIP == "" {
		return false, "无法探测本机局域网 IP，爱快假活逃生交由 DHCP 备用 DNS 兜底", nil, nil
	}
	adapter := h.adapter("ikuai")
	escaper, ok := adapter.(hostLinkEscaper)
	if !ok {
		return false, "爱快主路由自动逃生未完成，已由 DHCP 备用 DNS 兜底", nil, fmt.Errorf("ikuai adapter does not support dataplane escape")
	}
	req.Config = cfg
	req.Cached = cached
	req.CubexIP = cubexIP
	opLogs, opErr := escaper.SetEscape(ctx, req, h.deps, escape)
	if opErr != nil {
		return false, fmt.Sprintf("爱快主路由自动%s未完成，已由 DHCP 备用 DNS 兜底", map[bool]string{true: "逃生", false: "恢复"}[escape]), opLogs, opErr
	}
	h.escaped = escape
	h.lastEscape = h.deps.Now()
	if escape {
		return true, "检测到数据面假活，已自动通知爱快临时停用回指路由并切换备用 DNS（规则完好保留）", opLogs, nil
	}
	return true, "数据面已连续恢复稳定，已自动通知爱快重新启用回指路由与 CubeX DNS", opLogs, nil
}

func (h *HostLink) ProbeMatrix(ctx context.Context, platform string, req HostLinkRequest) (*TriadNodeResult, error) {
	adapter := h.adapter(platform)
	if adapter == nil {
		return nil, fmt.Errorf("未找到矩阵探测适配器: %s", platform)
	}
	prober, ok := adapter.(hostLinkMatrixProber)
	if !ok {
		return nil, fmt.Errorf("平台适配器 %s 不支持矩阵探测", platform)
	}
	req.Cached = h.cachedOrReq(req)
	return prober.ProbeMatrix(ctx, req, h.deps)
}

func (h *HostLink) SetupOpenWrtIPv6(ctx context.Context, cfg HostConfig) ([]string, error) {
	adapter := h.adapter("openwrt")
	mgr, ok := adapter.(hostLinkOpenWrtManager)
	if !ok {
		return nil, errors.New("OpenWrt 适配器不可用")
	}
	return mgr.SetupIPv6(ctx, HostLinkRequest{Config: cfg}, h.deps)
}

func (h *HostLink) OpenWrtInspect(ctx context.Context, req HostLinkRequest) (map[string]any, error) {
	adapter := h.adapter("openwrt")
	mgr, ok := adapter.(hostLinkOpenWrtManager)
	if !ok {
		return nil, errors.New("OpenWrt 适配器不可用")
	}
	req.Cached = h.cachedOrReq(req)
	return mgr.OpenWrtInspect(ctx, req, h.deps)
}

func (h *HostLink) OpenWrtApply(ctx context.Context, req HostLinkRequest) (*OpenWrtApplyResult, error) {
	adapter := h.adapter("openwrt")
	mgr, ok := adapter.(hostLinkOpenWrtManager)
	if !ok {
		return nil, errors.New("OpenWrt 适配器不可用")
	}
	req.Cached = h.cachedOrReq(req)
	return mgr.OpenWrtApply(ctx, req, h.deps)
}

func (h *HostLink) InspectLinkage(ctx context.Context, req HostLinkRequest) (string, bool, bool, string, error) {
	cfg := req.Config
	cached := h.cachedOrReq(req)
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	cachedPlat := ""
	if cached != nil {
		cachedPlat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	platform := ""
	if plat == "ikuai" || cachedPlat == "ikuai" {
		platform = "ikuai"
	} else if plat == "openwrt" || plat == "istoreos" || cachedPlat == "openwrt" {
		platform = "openwrt"
	}
	if platform == "" {
		return "", false, false, "", nil
	}
	adapter := h.adapter(platform)
	inspector, ok := adapter.(hostLinkInspector)
	if !ok {
		return platform, false, false, "", fmt.Errorf("平台适配器 %s 不支持联动巡检", platform)
	}
	req.Config = cfg
	req.Cached = cached
	if req.CubexIP == "" {
		req.CubexIP = h.outboundIP(cfg.Host)
	}
	hasRoute, hasDNS, details, err := inspector.InspectLinkage(ctx, req, h.deps)
	return platform, hasRoute, hasDNS, details, err
}

func (h *HostLink) AutoSetup(ctx context.Context, req HostLinkRequest) (*HostSetupResult, error) {
	cfg := req.Config
	cached := h.cachedOrReq(req)
	req.Mode = "permissive"
	req.EnablePenetration = true
	isIKuai := (cached != nil && cached.PlatformID == "ikuai") || cfg.PlatformType == "ikuai"
	if isIKuai {
		req.Config = cfg
		req.Cached = cached
		if fwRes, err := h.ApplyFirewall(ctx, req); err == nil {
			return &HostSetupResult{OK: true, HostType: "ikuai", Message: "爱快 iKuai 原生联动完成：198.18.0.0/15 静态回指路由与 DHCP DNS 已校准生效。", Result: fwRes}, nil
		}
	}
	if (cached != nil && IsGenericRouterPlatform(cached.PlatformID)) || IsGenericRouterPlatform(cfg.PlatformType) {
		req.Config = cfg
		req.Cached = cached
		if fwRes, err := h.ApplyFirewall(ctx, req); err == nil {
			return &HostSetupResult{OK: true, HostType: "generic_router", Message: "普通硬路由 SSH 静态回指已生效：198.18.0.0/15 回指路由已写入（未触动 dnsmasq 与防火墙）。", Result: fwRes}, nil
		}
	}
	if h.deps.RouterOSConnected != nil && h.deps.RouterOSConnected() && h.deps.ApplyRouterOS != nil {
		if res, err := h.deps.ApplyRouterOS(); err == nil {
			return &HostSetupResult{OK: true, HostType: "routeros", Message: "RouterOS 原生联动完成：策略路由与防 DNS 泄露规则已校准生效。", Result: res}, nil
		}
	}
	if cached != nil && cached.Connected {
		req.Config = cfg
		req.Cached = cached
		if fwRes, err := h.ApplyFirewall(ctx, req); err == nil {
			return &HostSetupResult{OK: true, HostType: cached.PlatformID, Message: fmt.Sprintf("%s 宿主机联动完成：内核数据包转发 (ip_forward=1) 与防火墙放行规则已生效。", cached.OSName), Result: fwRes}, nil
		}
	}
	if h.deps.ApplyRouterOS != nil {
		if res, err := h.deps.ApplyRouterOS(); err == nil {
			return &HostSetupResult{OK: true, HostType: "routeros", Message: "RouterOS 原生联动已生效。", Result: res}, nil
		}
	}
	return nil, errors.New("未能自动探测到有效宿主连接。请在「宿主共生」凭据中配置 RouterOS 或宿主机 SSH 凭证后再试。")
}

func (h *HostLink) SetRouterOSHooks(configured func() bool, connected func() bool, apply func() (any, error)) {
	if configured != nil {
		h.deps.RouterOSConfigured = configured
	}
	if connected != nil {
		h.deps.RouterOSConnected = connected
	}
	if apply != nil {
		h.deps.ApplyRouterOS = apply
	}
}
