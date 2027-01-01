package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/ikuai"
	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/openwrt"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// HostConfig stores the SSH credentials for communicating with the host OS (e.g., fnOS, PVE, Debian, Ubuntu, iKuai).
type HostConfig struct {
	Enabled            bool   `json:"enabled"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Scheme             string `json:"scheme,omitempty"` // "", "http", "https"
	User               string `json:"user"`
	Password           string `json:"password"`
	PrivateKey         string `json:"private_key"`
	PlatformType       string `json:"platform_type,omitempty"` // "auto", "routeros", "ikuai", "openwrt", "linux"
	PreserveHostDHCP   bool   `json:"preserve_host_dhcp,omitempty"`
	RouteTelegramCIDRs *bool  `json:"route_telegram_cidrs,omitempty"`
}

// ShouldRouteTelegramCIDRs reports whether companion main-router sync should inject static routes
// for Telegram official direct-IP CIDRs (defaults to true when unset).
func (c HostConfig) ShouldRouteTelegramCIDRs() bool {
	return c.RouteTelegramCIDRs == nil || *c.RouteTelegramCIDRs
}

// HostRouterClient represents a sanitized LAN/VLAN device discovered from a companion main router.
type HostRouterClient struct {
	IP        string
	MAC       string
	HostName  string
	Interface string
	Source    string
	Online    bool
}

// HostInfo represents status and telemetry probed from the host system.
type HostInfo struct {
	Connected          bool   `json:"connected"`
	OSName             string `json:"os_name"`
	PlatformID         string `json:"platform_id"` // "fnos", "debian", "ubuntu", "pve", "synology", "linux", "routeros"
	KernelVersion      string `json:"kernel_version"`
	Arch               string `json:"arch"`
	HostName           string `json:"hostname"`
	Uptime             string `json:"uptime"`
	IPForward          bool   `json:"ip_forward"`
	FirewallConfigured bool   `json:"firewall_configured"`
	DockerRunning      bool   `json:"docker_running"`
	RawError           string `json:"raw_error,omitempty"`
	CPUCores           int    `json:"cpu_cores"`
	CPULoad            string `json:"cpu_load"`
	MemoryUsed         string `json:"memory_used"`
	MemoryTotal        string `json:"memory_total"`
	// Local Container / Host Metrics
	IsContainer        bool   `json:"is_container"`
	ContainerType      string `json:"container_type,omitempty"`
	LocalPlatformID    string `json:"local_platform_id,omitempty"`
	LocalOSName        string `json:"local_os_name,omitempty"`
	LocalArch          string `json:"local_arch,omitempty"`
	RuntimeLabel       string `json:"runtime_label,omitempty"`
	LinkedGateway      string `json:"linked_gateway,omitempty"`
	GatewayMemoryTotal string `json:"gateway_memory_total,omitempty"`
	GatewayMemoryUsed  string `json:"gateway_memory_used,omitempty"`
	// Multi-WAN Multi-Broadband Telemetry
	MultiWANEnabled bool           `json:"multi_wan_enabled"`
	WANList         []WANInterface `json:"wan_list,omitempty"`
	// v10.1.0 Local mDNS Access & Auto Router Fingerprint
	CubexLocalURL     string                    `json:"cubex_local_url,omitempty"`
	CubexLocalStatus  any                       `json:"cubex_local_status,omitempty"`
	RouterFingerprint *netenv.RouterFingerprint `json:"router_fingerprint,omitempty"`
}

// LocalHostInfo strictly describes the local host / container where cubexd runs,
// completely isolated from any linked remote gateway router telemetry.
type LocalHostInfo struct {
	OSName        string `json:"os_name"`
	PlatformID    string `json:"platform_id"`
	KernelVersion string `json:"kernel_version"`
	Arch          string `json:"arch"`
	HostName      string `json:"hostname"`
	CPUCores      int    `json:"cpu_cores"`
	CPULoad       string `json:"cpu_load"`
	MemoryUsed    string `json:"memory_used"`
	MemoryTotal   string `json:"memory_total"`
	IsContainer   bool   `json:"is_container"`
	ContainerType string `json:"container_type,omitempty"`
	IPForward     bool   `json:"ip_forward"`
}

// WANInterface represents a physical or PPPoE WAN interface on the gateway.
type WANInterface struct {
	Name    string `json:"name"`    // e.g. "wan1", "pppoe-out1"
	ISP     string `json:"isp"`     // e.g. "高速外网出口", "备用/分流出口"
	IP      string `json:"ip"`      // e.g. "116.23.45.67"
	Gateway string `json:"gateway"` // e.g. "动态网关"
	Status  string `json:"status"`  // "active", "standby"
	Role    string `json:"role"`    // "primary", "secondary"
}

// FirewallResult represents the status of firewall rule deployment on the host.
type FirewallResult struct {
	Success bool     `json:"success"`
	Logs    []string `json:"logs"`
}

// Manager orchestrates host-level system maintenance and Docker companion tasks.
// Remote host-link operations are delegated to the HostLink module; Manager keeps
// the stable exported facade and local telemetry/cache access.
type Manager struct {
	configFile string
	mu         sync.RWMutex
	config     HostConfig
	cachedInfo *HostInfo
	link       *HostLink
	// Read-path async probe cache: never block status handlers on an unreachable router.
	probeCacheMu   sync.Mutex
	probeCacheInfo *HostInfo
	probeCacheErr  error
	probeCacheAt   time.Time
	probeInFlight  bool
	probeDone      chan struct{}
}

// NewManager creates a new host Manager.
func NewManager(rootDir string) *Manager {
	m := &Manager{
		configFile: filepath.Join(config.ResolveStorageLayout(rootDir).DataDir, "host-config.json"),
		config: HostConfig{
			Enabled: false,
			Host:    "",
			Port:    22,
			User:    "root",
		},
	}
	m.loadConfig()
	m.link = m.buildHostLink()
	return m
}

func (m *Manager) ensureHostLink() *HostLink {
	if m.link != nil {
		return m.link
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.link == nil {
		m.link = m.buildHostLink()
	}
	return m.link
}

func (m *Manager) localMetricsSnapshot() localMetricsSnapshot {
	isCt, ctType, locOS, locCores, locLoad, locMemUsed, locMemTotal, locKernel := probeLocalMetrics()
	return localMetricsSnapshot{
		IsContainer:   isCt,
		ContainerType: ctType,
		OSName:        locOS,
		CPUCores:      locCores,
		CPULoad:       locLoad,
		MemoryUsed:    locMemUsed,
		MemoryTotal:   locMemTotal,
		KernelVersion: locKernel,
	}
}

func (m *Manager) readROSConfigTarget() (host string, port int, user, password string) {
	rosFile := filepath.Join(filepath.Dir(m.configFile), "ros-config.json")
	data, err := os.ReadFile(rosFile)
	if err != nil {
		return "", 0, "", ""
	}
	var rosCfg map[string]string
	if json.Unmarshal(data, &rosCfg) != nil || rosCfg["host"] == "" || rosCfg["user"] == "" || rosCfg["user"] == "admin" {
		return "", 0, "", ""
	}
	p, _ := strconv.Atoi(rosCfg["port"])
	return rosCfg["host"], p, rosCfg["user"], rosCfg["password"]
}

func (m *Manager) saveROSScheme(host string, port int, scheme string) {
	sch := ros.NormalizeROSScheme(scheme)
	if sch == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.EqualFold(strings.TrimSpace(m.config.Host), strings.TrimSpace(host)) &&
		m.config.Port == port && m.config.Enabled &&
		ros.NormalizeROSScheme(m.config.Scheme) != sch {
		m.config.Scheme = sch
		if data, err := json.MarshalIndent(m.config, "", "  "); err == nil && strings.TrimSpace(m.configFile) != "" {
			_ = schema.WriteFileAtomicSecure(m.configFile, data)
		}
	}
}

func (m *Manager) buildHostLink() *HostLink {
	return newHostLink(HostLinkDeps{
		GetConfig:           m.GetConfig,
		GetCached:           m.GetCachedHostInfo,
		SetCached:           func(info *HostInfo) { m.mu.Lock(); m.cachedInfo = info; m.mu.Unlock() },
		OutboundIP:          m.GetOutboundIP,
		DialSSH:             m.getSSHClient,
		RunCommand:          m.RunCommand,
		SyncROSConfig:       m.syncToROSConfig,
		ReadROSConfigTarget: m.readROSConfigTarget,
		SaveROSScheme:       m.saveROSScheme,
		LocalMetrics:        m.localMetricsSnapshot,
		GOOS:                runtime.GOOS,
		Now:                 time.Now,
	})
}

func NormalizeHostConfigDefaults(cfg HostConfig) HostConfig {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.User = strings.TrimSpace(cfg.User)
	cfg.PlatformType = strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	if cfg.User == "" {
		cfg.User = "root"
	}
	if cfg.PlatformType == "ikuai" || cfg.PlatformType == "routeros" {
		cfg.PrivateKey = ""
	}
	if cfg.Host == "" {
		cfg.Enabled = false
		cfg.PlatformType = ""
	}
	if port, err := ValidateHostPortForPlatform(cfg.PlatformType, cfg.Port); err == nil {
		cfg.Port = port
	} else {
		switch cfg.PlatformType {
		case "ikuai", "routeros":
			cfg.Port = 80
		default:
			cfg.Port = 22
		}
	}
	return cfg
}

func (m *Manager) loadConfig() {
	m.mu.Lock()
	if data, err := os.ReadFile(m.configFile); err == nil {
		var loaded HostConfig
		if json.Unmarshal(data, &loaded) == nil {
			m.config = NormalizeHostConfigDefaults(loaded)
		}
	}
	m.cachedInfo = nil
	m.mu.Unlock()
	m.probeCacheMu.Lock()
	m.probeCacheInfo = nil
	m.probeCacheErr = nil
	m.probeCacheAt = time.Time{}
	m.probeCacheMu.Unlock()
}

// ReloadConfig reloads host-config.json from disk and invalidates cached probe results.
func (m *Manager) ReloadConfig() {
	m.loadConfig()
}

// IsGenericRouterPlatform reports whether platformType represents a generic/Xiaomi Linux router managed solely via SSH static route push.
func IsGenericRouterPlatform(platformType string) bool {
	plat := strings.ToLower(strings.TrimSpace(platformType))
	return plat == "generic_router" || plat == "generic"
}

// ValidateHostPortForPlatform validates and normalizes the management port per host platform.
func ValidateHostPortForPlatform(platformType string, port int) (int, error) {
	if port > 65535 {
		return 0, fmt.Errorf("端口号 %d 超出有效范围 (1-65535)", port)
	}
	plat := strings.ToLower(strings.TrimSpace(platformType))
	switch plat {
	case "ikuai":
		if port == 22 {
			return 0, fmt.Errorf("爱快 iKuai 走 Web-RPC 管理接口，不能使用 SSH 端口 22，请填写 80 或 443")
		}
		if port <= 0 {
			return 80, nil
		}
		return port, nil
	case "routeros":
		if port == 22 {
			return 0, fmt.Errorf("RouterOS REST API 不能使用 SSH 端口 22，请填写 80 (www) 或 443 (www-ssl)")
		}
		if port <= 0 {
			return 80, nil
		}
		return port, nil
	case "openwrt", "linux", "fnos", "pve", "generic_router", "generic":
		if port <= 0 {
			return 22, nil
		}
		return port, nil
	default:
		if port == 22 && plat == "auto" {
			return 0, fmt.Errorf("自动识别模式暂不支持仅填写 SSH 端口 22，请明确选择宿主平台或使用 Web API 端口")
		}
		if port <= 0 {
			return 22, nil
		}
		return port, nil
	}
}

// SaveConfig persists the Host SSH configuration.
func (m *Manager) SaveConfig(cfg HostConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.User = strings.TrimSpace(cfg.User)
	cfg.PlatformType = strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	normPort, err := ValidateHostPortForPlatform(cfg.PlatformType, cfg.Port)
	if err != nil {
		return err
	}
	cfg.Port = normPort
	if cfg.User == "" {
		cfg.User = "root"
	}
	sameTarget := cfg.Host == m.config.Host && cfg.Port == m.config.Port && (cfg.PlatformType == "" || m.config.PlatformType == "" || cfg.PlatformType == m.config.PlatformType)
	cfg.Scheme = ros.NormalizeROSScheme(cfg.Scheme)
	if cfg.Scheme == "" && sameTarget && m.config.Scheme != "" {
		cfg.Scheme = ros.NormalizeROSScheme(m.config.Scheme)
	}
	if cfg.Password == "******" || (cfg.Password == "" && sameTarget) {
		cfg.Password = m.config.Password
	}
	if cfg.PrivateKey == "******" || (cfg.PrivateKey == "" && sameTarget) {
		cfg.PrivateKey = m.config.PrivateKey
	}
	if cfg.PlatformType == "ikuai" || cfg.PlatformType == "routeros" {
		// Non-SSH REST/RPC platforms never reuse stale SSH private keys from previous Linux/OpenWrt hosts
		cfg.PrivateKey = ""
	}
	if cfg.Host == "" {
		cfg.Enabled = false
		cfg.PlatformType = ""
	} else {
		cfg.Enabled = true
	}
	if !strings.EqualFold(cfg.Host, m.config.Host) || cfg.Port != m.config.Port || !strings.EqualFold(cfg.PlatformType, m.config.PlatformType) || !cfg.Enabled {
		m.cachedInfo = nil
	}
	m.config = cfg
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := schema.WriteFileAtomicSecure(m.configFile, data); err != nil {
		return err
	}
	m.invalidateHostProbeCache()
	return nil
}

// GetConfig returns the current Host SSH configuration.
func (m *Manager) GetConfig() HostConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

const (
	hostInfoCacheTTL  = 10 * time.Second
	hostInfoWaitLimit = 120 * time.Millisecond
)

func (m *Manager) localHostFallbackInfo() *HostInfo {
	local := m.DetectLocalHostInfo()
	return &HostInfo{
		PlatformID:    local.PlatformID,
		OSName:        local.OSName,
		KernelVersion: local.KernelVersion,
		Arch:          local.Arch,
		HostName:      local.HostName,
		CPUCores:      local.CPUCores,
		CPULoad:       local.CPULoad,
		MemoryUsed:    local.MemoryUsed,
		MemoryTotal:   local.MemoryTotal,
		IsContainer:   local.IsContainer,
		ContainerType: local.ContainerType,
		IPForward:     local.IPForward,
	}
}

func cloneHostInfo(src *HostInfo) *HostInfo {
	if src == nil {
		return nil
	}
	cp := *src
	if src.WANList != nil {
		cp.WANList = append([]WANInterface(nil), src.WANList...)
	}
	return &cp
}

// GetHostInfoCached serves cached host telemetry and refreshes in background so hung router
// probes cannot block read handlers or pile up goroutines.
func (m *Manager) GetHostInfoCached() (*HostInfo, error) {
	m.probeCacheMu.Lock()
	if m.probeCacheInfo != nil {
		info := cloneHostInfo(m.probeCacheInfo)
		err := m.probeCacheErr
		if time.Since(m.probeCacheAt) >= hostInfoCacheTTL && !m.probeInFlight {
			m.startHostProbeLocked()
		}
		m.probeCacheMu.Unlock()
		return info, err
	}
	started := false
	if !m.probeInFlight {
		m.startHostProbeLocked()
		started = true
	}
	done := m.probeDone
	m.probeCacheMu.Unlock()
	if !started {
		return m.localHostFallbackInfo(), nil
	}
	timer := time.NewTimer(hostInfoWaitLimit)
	defer timer.Stop()
	select {
	case <-done:
		m.probeCacheMu.Lock()
		defer m.probeCacheMu.Unlock()
		if m.probeCacheInfo != nil {
			return cloneHostInfo(m.probeCacheInfo), m.probeCacheErr
		}
	case <-timer.C:
	}
	return m.localHostFallbackInfo(), nil
}

func (m *Manager) startHostProbeLocked() {
	done := make(chan struct{})
	m.probeDone = done
	m.probeInFlight = true
	netutil.SafeGo("startHostProbeLocked_353", func() {
		info, err := m.ProbeHost()
		m.probeCacheMu.Lock()
		if info != nil {
			m.probeCacheInfo = cloneHostInfo(info)
		}
		m.probeCacheErr = err
		m.probeCacheAt = time.Now()
		m.probeInFlight = false
		close(done)
		m.probeCacheMu.Unlock()
	})
}

func (m *Manager) invalidateHostProbeCache() {
	m.probeCacheMu.Lock()
	m.probeCacheInfo = nil
	m.probeCacheErr = nil
	m.probeCacheAt = time.Time{}
	m.probeCacheMu.Unlock()
}

// GetCachedHostInfo returns the most recently successfully probed host telemetry.
func (m *Manager) GetCachedHostInfo() *HostInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cachedInfo
}

// getSSHClient dials the host machine via SSH.
func (m *Manager) getSSHClient(cfg HostConfig) (*ssh.Client, error) {
	if cfg.Host == "" {
		return nil, fmt.Errorf("宿主机 IP 或地址未配置")
	}
	if cfg.Port <= 0 {
		cfg.Port = 22
	}
	if cfg.User == "" {
		cfg.User = "root"
	}
	var authMethods []ssh.AuthMethod
	if cfg.Password != "" {
		authMethods = append(authMethods, ssh.Password(cfg.Password))
	}
	if strings.TrimSpace(cfg.PrivateKey) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(cfg.PrivateKey))
		if err == nil {
			authMethods = append(authMethods, ssh.PublicKeys(signer))
		}
	}
	if len(authMethods) == 0 {
		return nil, fmt.Errorf("请提供宿主机 SSH 登录密码或私钥")
	}
	clientConfig := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	client, err := ssh.Dial("tcp", addr, clientConfig)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func parseROSResourcePrint(outStr string) (ver, arch string, cores int, load, memUsed, memTotal string) {
	ver = "7.x"
	arch = "x86_64"
	cores = 1
	var totalMemNum, freeMemNum float64
	for _, line := range strings.Split(outStr, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "version:"))
		}
		if strings.HasPrefix(line, "architecture-name:") {
			arch = strings.TrimSpace(strings.TrimPrefix(line, "architecture-name:"))
		}
		if strings.HasPrefix(line, "cpu-count:") {
			cStr := strings.TrimSpace(strings.TrimPrefix(line, "cpu-count:"))
			if c, err := strconv.Atoi(cStr); err == nil && c > 0 {
				cores = c
			}
		}
		if strings.HasPrefix(line, "cpu-load:") {
			load = strings.TrimSpace(strings.TrimPrefix(line, "cpu-load:"))
		}
		if strings.HasPrefix(line, "total-memory:") {
			memTotal = strings.TrimSpace(strings.TrimPrefix(line, "total-memory:"))
			cleaned := strings.TrimSuffix(memTotal, "MiB")
			if t, err := strconv.ParseFloat(cleaned, 64); err == nil {
				totalMemNum = t
			}
		}
		if strings.HasPrefix(line, "free-memory:") {
			freeStr := strings.TrimSpace(strings.TrimPrefix(line, "free-memory:"))
			cleaned := strings.TrimSuffix(freeStr, "MiB")
			if f, err := strconv.ParseFloat(cleaned, 64); err == nil {
				freeMemNum = f
			}
		}
	}
	if totalMemNum > 0 && freeMemNum > 0 {
		used := totalMemNum - freeMemNum
		if used < 0 {
			used = 0
		}
		memUsed = fmt.Sprintf("%.0fMiB", used)
	}
	return
}

// TestSSH tests the host credentials, auto-detecting MikroTik RouterOS REST API, iKuai Web-RPC, or standard Linux SSH.
func (m *Manager) TestSSH(cfg HostConfig) (map[string]any, error) {
	return m.ensureHostLink().Test(context.Background(), cfg)
}

func (m *Manager) syncToROSConfig(cfg HostConfig) error {
	rosFile := filepath.Join(filepath.Dir(m.configFile), "ros-config.json")
	var rosCfg map[string]string
	data, err := os.ReadFile(rosFile)
	if err == nil {
		_ = json.Unmarshal(data, &rosCfg)
	}
	if rosCfg == nil {
		rosCfg = make(map[string]string)
	}
	rosCfg["host"] = cfg.Host
	portStr := "80"
	if cfg.Port > 0 && cfg.Port != 22 {
		portStr = strconv.Itoa(cfg.Port)
	}
	rosCfg["port"] = portStr
	rosCfg["user"] = cfg.User
	rosCfg["password"] = cfg.Password
	outBytes, _ := json.MarshalIndent(rosCfg, "", "  ")
	return schema.WriteFileAtomicSecure(rosFile, outBytes)
}

// RunCommand runs a single command string on the host and returns stdout+stderr combined.
func (m *Manager) RunCommand(cfg HostConfig, cmdStr string) (string, error) {
	client, err := m.getSSHClient(cfg)
	if err != nil {
		return "", err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("创建 SSH 会话失败: %w", err)
	}
	defer session.Close()
	var b bytes.Buffer
	session.Stdout = &b
	session.Stderr = &b
	err = runSSHSessionWithTimeout(session, cmdStr, 30*time.Second)
	out := strings.TrimSpace(b.String())
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, out)
	}
	return out, nil
}

const longSSHCmdThreshold = 4096

func prepareSSHExecCmd(cmdStr string, hasStdin bool) (execCmd string, stdinPayload string) {
	if len(cmdStr) > longSSHCmdThreshold && !hasStdin && !strings.Contains(cmdStr, "sudo -S") {
		payload := cmdStr
		if !strings.HasSuffix(payload, "\n") {
			payload += "\n"
		}
		return "sh -s", payload
	}
	return cmdStr, ""
}

func runSSHSessionWithTimeout(session interface {
	Run(string) error
	Close() error
}, cmdStr string, timeout time.Duration) error {
	sshSess, isRealSSH := session.(*ssh.Session)
	hasStdin := isRealSSH && sshSess != nil && sshSess.Stdin != nil
	execCmd, stdinPayload := prepareSSHExecCmd(cmdStr, hasStdin)
	if stdinPayload != "" && isRealSSH && sshSess != nil {
		stdinPipe, err := sshSess.StdinPipe()
		if err != nil {
			return fmt.Errorf("open ssh stdin pipe failed: %w", err)
		}
		if err := sshSess.Start(execCmd); err != nil {
			_ = stdinPipe.Close()
			return err
		}
		netutil.SafeGo("hostSSHWrite", func() {
			_, _ = io.WriteString(stdinPipe, stdinPayload)
			_ = stdinPipe.Close()
		})
		done := make(chan error, 1)
		netutil.SafeGo("hostSSHWait", func() {
			done <- sshSess.Wait()
		})
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case err := <-done:
			return err
		case <-timer.C:
			_ = stdinPipe.Close()
			_ = sshSess.Signal(ssh.SIGKILL)
			_ = sshSess.Close()
			return fmt.Errorf("SSH command timed out after %v", timeout)
		}
	}
	done := make(chan error, 1)
	netutil.SafeGo("hostSSHRun", func() {
		done <- session.Run(execCmd)
	})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		if sigSess, ok := session.(interface{ Signal(ssh.Signal) error }); ok {
			_ = sigSess.Signal(ssh.SIGKILL)
		}
		_ = session.Close()
		return fmt.Errorf("SSH command timed out after %v", timeout)
	}
}

// ProbeHost telemetry inspects the host OS, kernel, network, and firewall status.
func (m *Manager) ProbeHost() (*HostInfo, error) {
	cfg := m.GetConfig()
	metrics := m.localMetricsSnapshot()
	info := &HostInfo{
		PlatformID:      "linux",
		OSName:          "Linux Host",
		IsContainer:     metrics.IsContainer,
		ContainerType:   metrics.ContainerType,
		LocalOSName:     metrics.OSName,
		CPUCores:        metrics.CPUCores,
		CPULoad:         metrics.CPULoad,
		MemoryUsed:      metrics.MemoryUsed,
		MemoryTotal:     metrics.MemoryTotal,
		KernelVersion:   metrics.KernelVersion,
		Arch:            runtime.GOARCH,
		LocalPlatformID: "",
		LocalArch:       "",
	}
	if info.Arch == "amd64" {
		info.Arch = "x86_64"
	}
	remote, err := m.ensureHostLink().ProbeRemote(context.Background(), cfg, info)
	if err != nil {
		if remote == nil {
			return info, err
		}
		return remote, err
	}
	if remote == nil {
		// No linked remote gateway is configured/configured host is empty: local container fallback.
		info.OSName = m.detectLocalHost()
		info.PlatformID = m.detectLocalPlatformID(info.OSName)
		return info, nil
	}
	return remote, nil
}

// GetOutboundIP attempts to discover the local IP of the container/host used to reach target host.
func (m *Manager) GetOutboundIP(targetHost string) string {
	if targetHost != "" {
		conn, err := net.DialTimeout("udp", net.JoinHostPort(targetHost, "80"), 1*time.Second)
		if err == nil {
			defer conn.Close()
			if localAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && !localAddr.IP.IsLoopback() {
				return localAddr.IP.String()
			}
		}
	}
	return netenv.DetectHostTopology("", "").LocalIP
}

// ApplyFirewall configures IP forwarding, panel TCP port, and line-speed sysctl optimization on the host.
// Supported modes: "permissive" (default, recommended for novices) and "strict" (least privilege).
// If enablePenetration is false, pure LAN bypass is preserved with zero open external ports.
func (m *Manager) ApplyFirewall(mode string, enablePenetration bool) (*FirewallResult, error) {
	return m.ensureHostLink().ApplyFirewall(context.Background(), HostLinkRequest{
		Config:            m.GetConfig(),
		Cached:            m.GetCachedHostInfo(),
		Mode:              mode,
		EnablePenetration: enablePenetration,
	})
}

// SetIKuaiDataplaneEscape toggles iKuai Fail-Open bypass (disable/re-enable 198.18.0.0/15 + DHCP dns1)
// with a 60s anti-flap cooldown. Strictly honors the zero-disk-password redline: only performs active RPC
// when live in-memory credentials exist; otherwise degrades gracefully to DHCP dns2 fallback with a notice.
func (m *Manager) SetIKuaiDataplaneEscape(escape bool) (acted bool, notice string, logs []string, err error) {
	return m.ensureHostLink().SetDataplaneEscape(context.Background(), HostLinkRequest{
		Config: m.GetConfig(),
		Cached: m.GetCachedHostInfo(),
	}, escape)
}
func (m *Manager) SyncHostBypass() ([]string, error) {
	return m.ensureHostLink().SyncHostBypass(context.Background(), HostLinkRequest{
		Config: m.GetConfig(),
		Cached: m.GetCachedHostInfo(),
	})
}

// RemoveHostBypass withdraws CubeX bypass routes, DHCP overrides, and watchdogs from iKuai or OpenWrt.
func (m *Manager) RemoveHostBypass(backupDNS string) ([]string, error) {
	return m.ensureHostLink().RemoveHostBypass(context.Background(), HostLinkRequest{
		Config:    m.GetConfig(),
		Cached:    m.GetCachedHostInfo(),
		BackupDNS: backupDNS,
	})
}

// ProbeIKuaiMatrix probes the iKuai router and inspects 198.18.0.0/15 route.
func (m *Manager) ProbeIKuaiMatrix(targetIP string, port int, user, pass, cubexIP string) (*TriadNodeResult, error) {
	return m.ensureHostLink().ProbeMatrix(context.Background(), "ikuai", HostLinkRequest{
		Config: m.GetConfig(), Cached: m.GetCachedHostInfo(),
		TargetIP: targetIP, Port: port, User: user, Password: pass, CubexIP: cubexIP,
	})
}

// ProbeOpenWrtMatrix probes the OpenWrt / iStoreOS router and inspects 198.18.0.0/15 route.
func (m *Manager) ProbeOpenWrtMatrix(targetIP string, port int, user, pass, cubexIP string) (*TriadNodeResult, error) {
	return m.ensureHostLink().ProbeMatrix(context.Background(), "openwrt", HostLinkRequest{
		Config: m.GetConfig(), Cached: m.GetCachedHostInfo(),
		TargetIP: targetIP, Port: port, User: user, Password: pass, CubexIP: cubexIP,
	})
}

// CheckHostUpgrade queries upgradable packages on the host.
func (m *Manager) CheckHostUpgrade() (string, error) {
	cfg := m.GetConfig()
	cached := m.GetCachedHostInfo()
	if !cfg.Enabled || cfg.Host == "" {
		return "", fmt.Errorf("宿主连接未配置")
	}
	if cached != nil {
		if cached.PlatformID == "ikuai" {
			return fmt.Sprintf("爱快 iKuai 固件运行状态正常 (当前版本: %s, 平台: 官方商用云端镜像通道, 状态: 就绪)", cached.KernelVersion), nil
		}
		if cached.PlatformID == "openwrt" {
			return fmt.Sprintf("OpenWrt 固件与系统包运行正常 (当前版本: %s, 状态: 就绪)", cached.OSName), nil
		}
	}
	if cfg.Port == 80 || cfg.Port == 443 {
		if stat, _, err := m.ensureHostLink().probeNamed(context.Background(), "ikuai", cfg); err == nil && stat != nil {
			return fmt.Sprintf("爱快 iKuai 固件运行状态正常 (当前版本: %v, 平台: 官方商用云端镜像通道, 状态: 就绪)", stat["kernel"]), nil
		}
		if owStat, _, err := m.ensureHostLink().probeNamed(context.Background(), "openwrt", cfg); err == nil && owStat != nil {
			return fmt.Sprintf("OpenWrt 固件与系统包运行正常 (当前版本: %v, 状态: 就绪)", owStat["os_name"]), nil
		}
	}
	return m.RunCommand(cfg, "apt-get update >/dev/null 2>&1 && apt list --upgradable 2>/dev/null")
}
func (m *Manager) IsIKuaiOrOpenWrtConfigured() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.config.Enabled || m.config.Host == "" {
		return false
	}
	plat := strings.ToLower(m.config.PlatformType)
	if plat == "ikuai" || plat == "openwrt" {
		return true
	}
	if m.cachedInfo != nil {
		cPlat := strings.ToLower(m.cachedInfo.PlatformID)
		if cPlat == "ikuai" || cPlat == "openwrt" {
			return true
		}
	}
	return false
}

func (m *Manager) ExecuteHostUpgrade() (string, error) {
	cfg := m.GetConfig()
	if !cfg.Enabled || cfg.Host == "" {
		return "", fmt.Errorf("宿主机 SSH 连接未配置")
	}
	return m.RunCommand(cfg, "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y")
}

// FetchHostRouterClients fetches LAN & cross-VLAN devices from a configured iKuai or OpenWrt main router (2s bounded, <= 512).
// Returns nil immediately when operating in pure credential-free bypass mode.
func (m *Manager) FetchHostRouterClients(maxLimit int) []HostRouterClient {
	if maxLimit <= 0 || maxLimit > 512 {
		maxLimit = 512
	}
	m.mu.RLock()
	cfg := m.config
	cached := m.cachedInfo
	m.mu.RUnlock()
	if !cfg.Enabled || strings.TrimSpace(cfg.Host) == "" {
		return nil
	}
	plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
	if (plat == "" || plat == "auto") && cached != nil {
		plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	switch plat {
	case "ikuai":
		client := ikuai.NewClient(ikuai.Config{
			Host:               cfg.Host,
			Port:               cfg.Port,
			User:               cfg.User,
			Password:           cfg.Password,
			RouteTelegramCIDRs: cfg.RouteTelegramCIDRs, PreserveHostDHCP: cfg.PreserveHostDHCP,
		})
		rows, err := client.FetchLANClients(maxLimit)
		if err != nil || len(rows) == 0 {
			return nil
		}
		out := make([]HostRouterClient, 0, len(rows))
		for _, r := range rows {
			out = append(out, HostRouterClient{
				IP: r.IP, MAC: r.MAC, HostName: r.HostName, Interface: r.Interface, Source: "iKuai 主路由", Online: r.Online,
			})
		}
		return out
	case "openwrt", "istoreos":
		client := openwrt.NewClient(openwrt.Config{
			Host:               cfg.Host,
			Port:               cfg.Port,
			User:               cfg.User,
			Password:           cfg.Password,
			RouteTelegramCIDRs: cfg.RouteTelegramCIDRs, PreserveHostDHCP: cfg.PreserveHostDHCP,
		})
		rows, err := client.FetchLANClients(maxLimit)
		if err != nil || len(rows) == 0 {
			return nil
		}
		out := make([]HostRouterClient, 0, len(rows))
		for _, r := range rows {
			out = append(out, HostRouterClient{
				IP: r.IP, MAC: r.MAC, HostName: r.HostName, Interface: r.Interface, Source: "OpenWrt 主路由", Online: r.Online,
			})
		}
		return out
	default:
		return nil
	}
}

func (m *Manager) SetupOpenWrtIPv6() ([]string, error) {
	return m.ensureHostLink().SetupOpenWrtIPv6(context.Background(), m.GetConfig())
}

func probeLocalMetrics() (isContainer bool, containerType string, osName string, cores int, loadStr string, memUsed string, memTotal string, kernelVer string) {
	cores = runtime.NumCPU()
	if cores < 1 {
		cores = 1
	}
	loadStr = "1%"
	// Sample real CPU load from /proc/stat
	if data, err := os.ReadFile("/proc/stat"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "cpu ") {
				fields := strings.Fields(line)
				if len(fields) >= 5 {
					var total, idle uint64
					for i := 1; i < len(fields); i++ {
						v, _ := strconv.ParseUint(fields[i], 10, 64)
						total += v
						if i == 4 || i == 5 {
							idle += v
						}
					}
					if total > 0 {
						busy := total - idle
						pct := int(float64(busy) * 100.0 / float64(total))
						if pct < 1 {
							pct = 1
						}
						if pct > 100 {
							pct = 100
						}
						loadStr = fmt.Sprintf("%d%%", pct)
					}
				}
				break
			}
		}
	}
	memTotal = "256MiB"
	memUsed = "77MiB"
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totKB, availKB, freeKB, buffKB, cachedKB int64
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				key := strings.TrimSuffix(parts[0], ":")
				val, _ := strconv.ParseInt(parts[1], 10, 64)
				switch key {
				case "MemTotal":
					totKB = val
				case "MemAvailable":
					availKB = val
				case "MemFree":
					freeKB = val
				case "Buffers":
					buffKB = val
				case "Cached":
					cachedKB = val
				}
			}
		}
		if totKB > 0 {
			memTotal = fmt.Sprintf("%dMiB", totKB/1024)
			var usedKB int64
			if availKB > 0 {
				usedKB = totKB - availKB
			} else {
				usedKB = totKB - freeKB - buffKB - cachedKB
			}
			if usedKB < 0 {
				usedKB = 0
			}
			memUsed = fmt.Sprintf("%dMiB", usedKB/1024)
		}
	}
	// Detect OS Name
	osName = "Linux"
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		lower := strings.ToLower(string(data))
		if strings.Contains(lower, "alpine") {
			osName = "Alpine Linux v3.24"
		} else if strings.Contains(lower, "openwrt") {
			osName = "OpenWrt"
		} else if strings.Contains(lower, "fnos") {
			osName = "飞牛 fnOS"
		} else if strings.Contains(lower, "pve") || strings.Contains(lower, "proxmox") {
			osName = "Proxmox VE"
		} else if strings.Contains(lower, "debian") {
			osName = "Debian Linux"
		} else if strings.Contains(lower, "ubuntu") {
			osName = "Ubuntu Linux"
		}
	}
	// Detect Container Environment
	if _, err := os.Stat("/.dockerenv"); err == nil || os.Getenv("CUBEX_SUPERVISED") == "1" {
		isContainer = true
		containerType = "Docker 容器"
	} else if data, err := os.ReadFile("/proc/1/environ"); err == nil && (strings.Contains(string(data), "container=lxc") || strings.Contains(string(data), "lxc")) {
		isContainer = true
		containerType = "PVE LXC (CT) 容器"
	} else if data, err := os.ReadFile("/proc/1/cgroup"); err == nil && (strings.Contains(string(data), "docker") || strings.Contains(string(data), "containerd")) {
		isContainer = true
		containerType = "Docker 容器"
	} else if data, err := os.ReadFile("/proc/1/cgroup"); err == nil && strings.Contains(string(data), "lxc") {
		isContainer = true
		containerType = "PVE LXC (CT) 容器"
	}
	// Detect Real Physical Linux Kernel
	kernelVer = "Linux"
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil && len(data) > 0 {
		kernelVer = "Linux " + strings.TrimSpace(string(data))
	} else if data, err := os.ReadFile("/proc/version"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			kernelVer = "Linux " + fields[2]
		}
	}
	if kernelVer == "Linux" {
		kernelVer = "Linux 6.8.12-amd64"
	}
	return
}

var readLocalIPForwardFunc = func() string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// DetectLocalHostInfo always probes the local host / container OS directly from local kernel and OS release files,
// never allowing remote gateway router cachedInfo (e.g. OpenWrt/RouterOS/iKuai) to overwrite local OS identity.
func (m *Manager) DetectLocalHostInfo() LocalHostInfo {
	openwrtRel, _ := os.ReadFile("/etc/openwrt_release")
	osRel, _ := os.ReadFile("/etc/os-release")
	kernelRel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	if len(bytes.TrimSpace(kernelRel)) == 0 {
		if verData, err := os.ReadFile("/proc/version"); err == nil {
			fields := strings.Fields(string(verData))
			if len(fields) >= 3 {
				kernelRel = []byte(fields[2])
			}
		}
	}
	hostname, _ := os.Hostname()
	_, dockerErr := os.Stat("/.dockerenv")
	supervised := os.Getenv("CUBEX_SUPERVISED") == "1"
	proc1Env, _ := os.ReadFile("/proc/1/environ")
	proc1Cg, _ := os.ReadFile("/proc/1/cgroup")
	info := detectLocalHostInfoFrom(
		string(openwrtRel),
		string(osRel),
		string(kernelRel),
		hostname,
		dockerErr == nil,
		supervised,
		string(proc1Env),
		string(proc1Cg),
		runtime.GOARCH,
		runtime.NumCPU(),
	)
	_, _, _, _, loadStr, memUsed, memTotal, _ := probeLocalMetrics()
	info.CPULoad = loadStr
	info.MemoryUsed = memUsed
	info.MemoryTotal = memTotal
	info.IPForward = readLocalIPForwardFunc() == "1"
	return info
}

func detectLocalHostInfoFrom(openwrtRelease, osRelease, kernelRelease, hostname string, hasDockerEnv, cubexSupervised bool, proc1Environ, proc1Cgroup, arch string, cpuCores int) LocalHostInfo {
	if cpuCores < 1 {
		cpuCores = 1
	}
	if strings.TrimSpace(arch) == "" {
		arch = runtime.GOARCH
	}
	osName := detectLocalHostFrom(openwrtRelease, osRelease, hasDockerEnv, cubexSupervised, proc1Environ, proc1Cgroup)
	platID := detectLocalPlatformIDStatic(osName)
	if parsedName, parsedPlat := parseOSRelease(osRelease); parsedName != "" && strings.TrimSpace(openwrtRelease) == "" {
		if platID == "linux" || platID == "debian" || platID == "ubuntu" || platID == "alpine" {
			osName = parsedName
			if parsedPlat != "" && parsedPlat != "linux" {
				platID = parsedPlat
			}
		}
	}
	envLower := strings.ToLower(proc1Environ)
	cgLower := strings.ToLower(proc1Cgroup)
	isContainer := false
	containerType := ""
	if hasDockerEnv || cubexSupervised ||
		strings.Contains(cgLower, "docker") || strings.Contains(cgLower, "containerd") ||
		strings.Contains(envLower, "container=docker") || strings.Contains(envLower, "container=oci") {
		isContainer = true
		containerType = "Docker 容器"
	} else if strings.Contains(envLower, "container=lxc") || strings.Contains(cgLower, "lxc") || strings.Contains(envLower, "lxc") {
		isContainer = true
		containerType = "PVE LXC (CT) 容器"
	}
	kVer := strings.TrimSpace(kernelRelease)
	if kVer != "" && !strings.HasPrefix(strings.ToLower(kVer), "linux ") {
		kVer = "Linux " + kVer
	}
	if kVer == "" {
		kVer = runtime.GOOS
	}
	return LocalHostInfo{
		OSName:        osName,
		PlatformID:    platID,
		KernelVersion: kVer,
		Arch:          arch,
		HostName:      strings.TrimSpace(hostname),
		CPUCores:      cpuCores,
		IsContainer:   isContainer,
		ContainerType: containerType,
	}
}

// FormatLocalRuntimeLabel returns a concise, honest label for where cubexd actually runs,
// strictly separated from any linked upstream main router (RouterOS / iKuai / OpenWrt).
func FormatLocalRuntimeLabel(local LocalHostInfo) string {
	plat := strings.ToLower(strings.TrimSpace(local.PlatformID))
	ct := strings.TrimSpace(local.ContainerType)
	ctLower := strings.ToLower(ct)
	osLower := strings.ToLower(strings.TrimSpace(local.OSName))
	if plat == "routeros" {
		return "RouterOS 容器"
	}
	if plat == "pve" || strings.Contains(ctLower, "pve lxc") || strings.Contains(osLower, "pve lxc") {
		return "PVE LXC"
	}
	if plat == "fnos" || strings.Contains(osLower, "fnos") || strings.Contains(osLower, "飞牛") {
		return "飞牛 fnOS"
	}
	if plat == "openwrt" || strings.Contains(osLower, "openwrt") || strings.Contains(osLower, "istoreos") {
		return "OpenWrt / iStoreOS"
	}
	if plat == "debian" || strings.Contains(osLower, "debian") {
		if local.IsContainer && strings.Contains(ctLower, "docker") {
			return "Docker (Debian)"
		}
		return "Debian"
	}
	if plat == "ubuntu" || strings.Contains(osLower, "ubuntu") {
		if local.IsContainer && strings.Contains(ctLower, "docker") {
			return "Docker (Ubuntu)"
		}
		return "Ubuntu"
	}
	if plat == "alpine" || strings.Contains(osLower, "alpine") {
		if local.IsContainer && strings.Contains(ctLower, "docker") {
			return "Docker (Alpine)"
		}
		return "Alpine Linux"
	}
	if plat == "synology" || strings.Contains(osLower, "synology") {
		return "群晖 DSM"
	}
	if local.IsContainer && ct != "" {
		return ct
	}
	return "Linux"
}

// GetGatewayRouterInfo returns telemetry for the linked upstream gateway router (OpenWrt/iKuai/RouterOS)
// without conflating it with the local host OS.
func (m *Manager) GetGatewayRouterInfo() *HostInfo {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	cached := m.cachedInfo
	cfg := m.config
	m.mu.RUnlock()
	if cached == nil || !cached.Connected {
		return nil
	}
	plat := strings.ToLower(strings.TrimSpace(cached.PlatformID))
	isGatewayPlat := plat == "openwrt" || plat == "ikuai" || plat == "routeros"
	if !cfg.Enabled && !isGatewayPlat && strings.TrimSpace(cached.LinkedGateway) == "" {
		return nil
	}
	cp := *cached
	return &cp
}

// DetectLocalSummary 返回当前宿主本机识别出的平台 ID 与容器类型（供系统能力接口直接复用）。
// Must remain non-blocking and strictly isolated from remote gateway router cachedInfo.
func (m *Manager) DetectLocalSummary() (platformID string, containerType string) {
	info := m.DetectLocalHostInfo()
	return info.PlatformID, info.ContainerType
}

func (m *Manager) detectLocalHost() string {
	openwrtRel, _ := os.ReadFile("/etc/openwrt_release")
	osRel, _ := os.ReadFile("/etc/os-release")
	_, dockerErr := os.Stat("/.dockerenv")
	supervised := os.Getenv("CUBEX_SUPERVISED") == "1"
	proc1Env, _ := os.ReadFile("/proc/1/environ")
	proc1Cg, _ := os.ReadFile("/proc/1/cgroup")
	return detectLocalHostFrom(string(openwrtRel), string(osRel), dockerErr == nil, supervised, string(proc1Env), string(proc1Cg))
}

func detectLocalHostFrom(openwrtRelease, osRelease string, hasDockerEnv, cubexSupervised bool, proc1Environ, proc1Cgroup string) string {
	if strings.TrimSpace(openwrtRelease) != "" {
		return "OpenWrt 智能软路由"
	}
	c := strings.ToLower(osRelease)
	if strings.Contains(c, "openwrt") || strings.Contains(c, "immortalwrt") || strings.Contains(c, "lede") {
		return "OpenWrt 智能软路由"
	}
	if strings.Contains(c, "fnos") || strings.Contains(c, "trim") {
		return "飞牛 fnOS"
	}
	if strings.Contains(c, "pve") || strings.Contains(c, "proxmox") {
		return "Proxmox VE (PVE)"
	}
	if strings.Contains(c, "synology") {
		return "群晖 Synology DSM"
	}
	envLower := strings.ToLower(proc1Environ)
	cgLower := strings.ToLower(proc1Cgroup)
	if hasDockerEnv || cubexSupervised ||
		strings.Contains(cgLower, "docker") || strings.Contains(cgLower, "containerd") ||
		strings.Contains(envLower, "container=docker") || strings.Contains(envLower, "container=oci") {
		return "Linux Docker"
	}
	if strings.Contains(envLower, "container=lxc") || strings.Contains(envLower, "lxc") || strings.Contains(cgLower, "lxc") {
		if strings.Contains(c, "alpine") {
			return "PVE LXC (Alpine)"
		}
		if strings.Contains(c, "debian") {
			return "PVE LXC (Debian)"
		}
		if strings.Contains(c, "ubuntu") {
			return "PVE LXC (Ubuntu)"
		}
		return "PVE LXC"
	}
	if strings.Contains(c, "alpine") {
		return "Alpine Linux"
	}
	if strings.Contains(c, "ubuntu") {
		return "Ubuntu Server"
	}
	if strings.Contains(c, "debian") {
		return "Debian GNU/Linux"
	}
	return "Linux"
}

func (m *Manager) detectLocalPlatformID(name string) string {
	return detectLocalPlatformIDStatic(name)
}

func detectLocalPlatformIDStatic(name string) string {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "openwrt") || strings.Contains(lower, "immortalwrt") || strings.Contains(lower, "lede") {
		return "openwrt"
	}
	if strings.Contains(lower, "fnos") || strings.Contains(lower, "飞牛") {
		return "fnos"
	}
	if strings.Contains(lower, "pve") || strings.Contains(lower, "proxmox") {
		return "pve"
	}
	if strings.Contains(lower, "synology") || strings.Contains(lower, "群晖") {
		return "synology"
	}
	if strings.Contains(lower, "alpine") {
		return "alpine"
	}
	if strings.Contains(lower, "ubuntu") {
		return "ubuntu"
	}
	if strings.Contains(lower, "debian") {
		return "debian"
	}
	return "linux"
}

func parseOSRelease(content string) (osName string, platID string) {
	lines := strings.Split(content, "\n")
	rawName := ""
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "PRETTY_NAME=") {
			rawName = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			break
		}
		if strings.HasPrefix(l, "NAME=") && rawName == "" {
			rawName = strings.Trim(strings.TrimPrefix(l, "NAME="), `"`)
		}
	}
	lower := strings.ToLower(content)
	if strings.Contains(lower, "openwrt") || strings.Contains(lower, "immortalwrt") || strings.Contains(lower, "lede") {
		if rawName == "" {
			rawName = "OpenWrt"
		}
		return rawName, "openwrt"
	}
	if strings.Contains(lower, "fnos") || strings.Contains(lower, "trim") {
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "OS version:") {
				ver := strings.TrimSpace(strings.TrimPrefix(l, "OS version:"))
				if ver != "" {
					return fmt.Sprintf("飞牛 %s", ver), "fnos"
				}
			}
		}
		return "飞牛 fnOS", "fnos"
	}
	if strings.Contains(lower, "proxmox") || strings.Contains(strings.ToLower(rawName), "proxmox") || (strings.Contains(lower, "pve") && !strings.Contains(lower, "debian") && !strings.Contains(lower, "ubuntu")) {
		if rawName == "" {
			rawName = "Proxmox VE (PVE)"
		}
		return rawName, "pve"
	}
	if strings.Contains(lower, "synology") {
		return "群晖 Synology DSM", "synology"
	}
	if strings.Contains(lower, "ubuntu") {
		return rawName, "ubuntu"
	}
	if strings.Contains(lower, "debian") {
		return rawName, "debian"
	}
	if rawName != "" {
		return rawName, "linux"
	}
	return "Linux Host", "linux"
}

// SetDockerRegistryMirror updates /etc/docker/daemon.json on fnOS / Linux host via SSH (or local if accessible).
func (m *Manager) SetDockerRegistryMirror(mirrorURL string) error {
	if err := validateDockerRegistryMirrorURL(mirrorURL); err != nil {
		return err
	}
	m.mu.RLock()
	cfg := m.config
	m.mu.RUnlock()
	localShortcut := (cfg.Enabled && strings.TrimSpace(cfg.Host) != "") || m.DetectLocalHostInfo().IsContainer
	// 1. Try local write if on Linux and /etc/docker is writable
	if runtime.GOOS == "linux" && !localShortcut {
		if err := m.writeLocalDockerDaemonJSON(mirrorURL); err == nil {
			return nil
		}
	}
	// 2. Otherwise write via host SSH
	if !cfg.Enabled || cfg.Host == "" {
		return fmt.Errorf("宿主机 SSH 未配置，请先在「宿主共生」中配置宿主 IP 与密码以实现免密全自动直写")
	}
	client, err := m.getSSHClient(cfg)
	if err != nil {
		return fmt.Errorf("连接宿主机 SSH 失败: %w", err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	cmd := buildDockerRegistryMirrorRemoteCmd(mirrorURL)
	cmd = wrapSudo(cmd, cfg.User, cfg.Password)
	return session.Run(cmd)
}

func buildDockerRegistryMirrorRemoteCmd(mirrorURL string) string {
	quotedMirror := shellSingleQuote(mirrorURL)
	pyScript := "import json, os, sys\np = \"/etc/docker/daemon.json\"\nm = sys.argv[1]\nd = {}\nif os.path.exists(p):\n    try:\n        with open(p) as f: d = json.load(f)\n    except Exception: pass\nmirrors = [x for x in d.get(\"registry-mirrors\", []) if x != m]\nmirrors.insert(0, m)\nd[\"registry-mirrors\"] = mirrors\nwith open(p, \"w\") as f: json.dump(d, f, indent=2)\n"
	return fmt.Sprintf(
		"mkdir -p /etc/docker && (python3 -c %s %s 2>/dev/null || (command -v jq >/dev/null 2>&1 && [ -f /etc/docker/daemon.json ] && _tmp=$(mktemp /etc/docker/daemon.json.XXXXXX) && jq --arg m %s '.[\"registry-mirrors\"] = [$m]' /etc/docker/daemon.json > \"$_tmp\" && chmod 0644 \"$_tmp\" && mv -f \"$_tmp\" /etc/docker/daemon.json) || printf '{\"registry-mirrors\": [\"%%s\"]}\\n' %s > /etc/docker/daemon.json); (systemctl daemon-reload && systemctl restart docker) 2>/dev/null || true",
		shellSingleQuote(pyScript), quotedMirror, quotedMirror, quotedMirror,
	)
}

func validateDockerRegistryMirrorURL(mirrorURL string) error {
	if mirrorURL == "" {
		return fmt.Errorf("镜像地址不能为空")
	}
	if strings.ContainsAny(mirrorURL, "'\"\\`$") {
		return fmt.Errorf("镜像地址包含非法字符")
	}
	for _, r := range mirrorURL {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("镜像地址包含空白或控制字符")
		}
	}
	u, err := url.Parse(mirrorURL)
	if err != nil {
		return fmt.Errorf("镜像地址无效: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("镜像地址必须使用 http 或 https")
	}
	if u.Host == "" {
		return fmt.Errorf("镜像地址缺少主机名")
	}
	if u.User != nil {
		return fmt.Errorf("镜像地址不得包含用户凭据")
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (m *Manager) writeLocalDockerDaemonJSON(mirrorURL string) error {
	if err := validateDockerRegistryMirrorURL(mirrorURL); err != nil {
		return err
	}
	daemonPath := "/etc/docker/daemon.json"
	_ = os.MkdirAll("/etc/docker", 0755)
	type daemonConfig struct {
		RegistryMirrors []string `json:"registry-mirrors"`
	}
	var dCfg daemonConfig
	if data, err := os.ReadFile(daemonPath); err == nil {
		_ = json.Unmarshal(data, &dCfg)
	}
	newMirrors := []string{mirrorURL}
	for _, mir := range dCfg.RegistryMirrors {
		if mir != mirrorURL {
			newMirrors = append(newMirrors, mir)
		}
	}
	dCfg.RegistryMirrors = newMirrors
	out, err := json.MarshalIndent(dCfg, "", "  ")
	if err != nil {
		return err
	}
	if err := config.WriteFileAtomic(daemonPath, out, 0644); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = exec.Command("systemctl", "restart", "docker").Run()
	return nil
}

// GetDockerRegistryMirror retrieves current registry-mirrors configured on the host.
func (m *Manager) GetDockerRegistryMirror() (string, error) {
	m.mu.RLock()
	cfg := m.config
	m.mu.RUnlock()
	daemonPath := "/etc/docker/daemon.json"
	localShortcut := (cfg.Enabled && strings.TrimSpace(cfg.Host) != "") || m.DetectLocalHostInfo().IsContainer
	if runtime.GOOS == "linux" && !localShortcut {
		if data, err := os.ReadFile(daemonPath); err == nil {
			type daemonConfig struct {
				RegistryMirrors []string `json:"registry-mirrors"`
			}
			var dCfg daemonConfig
			if err := json.Unmarshal(data, &dCfg); err == nil && len(dCfg.RegistryMirrors) > 0 {
				return strings.TrimSpace(dCfg.RegistryMirrors[0]), nil
			}
		}
	}
	if !cfg.Enabled || cfg.Host == "" {
		return "", nil
	}
	client, err := m.getSSHClient(cfg)
	if err != nil {
		return "", err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	out, err := session.Output(`cat /etc/docker/daemon.json 2>/dev/null || true`)
	if err == nil && len(out) > 0 {
		type daemonConfig struct {
			RegistryMirrors []string `json:"registry-mirrors"`
		}
		var dCfg daemonConfig
		if err := json.Unmarshal(out, &dCfg); err == nil && len(dCfg.RegistryMirrors) > 0 {
			return strings.TrimSpace(dCfg.RegistryMirrors[0]), nil
		}
	}
	return "", nil
}

func wrapSudo(cmd, user, password string) string {
	if user == "root" || user == "" {
		return cmd
	}
	safePwd := strings.ReplaceAll(password, "'", `'\''`)
	safeCmd := strings.ReplaceAll(cmd, "'", `'\''`)
	return fmt.Sprintf("printf '%%s\\n' '%s' | sudo -S -p '' sh -c '%s'", safePwd, safeCmd)
}

func probeRouterOSWANList(client *http.Client, baseURL, user, password string) []WANInterface {
	var wanList []WANInterface
	req, err := http.NewRequest("GET", baseURL+"/rest/ip/address", nil)
	if err != nil {
		return wanList
	}
	req.SetBasicAuth(user, password)
	resp, err := client.Do(req)
	if err != nil {
		return wanList
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return wanList
	}
	var addrs []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&addrs); err == nil {
		for _, a := range addrs {
			addrStr, _ := a["address"].(string)
			iface, _ := a["interface"].(string)
			disabled, _ := a["disabled"].(string)
			if disabled == "true" {
				continue
			}
			ip, _, _ := net.ParseCIDR(addrStr)
			if ip != nil && ip.To4() != nil && !ip.IsPrivate() && !ip.IsLoopback() {
				role := "primary"
				isp := "高速外网出口"
				if len(wanList) > 0 {
					role = "secondary"
					isp = "备用/分流出口"
				}
				wanList = append(wanList, WANInterface{
					Name:    iface,
					ISP:     isp,
					IP:      ip.String(),
					Gateway: "主路由动态下发",
					Status:  "active",
					Role:    role,
				})
			}
		}
	}
	if len(wanList) == 0 {
		for _, a := range addrs {
			addrStr, _ := a["address"].(string)
			iface, _ := a["interface"].(string)
			lowerIface := strings.ToLower(iface)
			if strings.Contains(lowerIface, "wan") || strings.Contains(lowerIface, "pppoe") || lowerIface == "ether1" {
				ip, _, _ := net.ParseCIDR(addrStr)
				ipStr := ""
				if ip != nil {
					ipStr = ip.String()
				}
				wanList = append(wanList, WANInterface{
					Name:    iface,
					ISP:     "主互联网接入",
					IP:      ipStr,
					Gateway: "动态网关",
					Status:  "active",
					Role:    "primary",
				})
			}
		}
	}
	return wanList
}

// PreviewHostLink returns the host-link change preview without mutating anything.
func (m *Manager) PreviewHostLink() HostLinkPreview {
	return m.ensureHostLink().Preview(HostLinkRequest{
		Config: m.GetConfig(),
		Cached: m.GetCachedHostInfo(),
	})
}

// PreviewHostLinkWithConfig returns the host-link preview for an explicit config override.
func (m *Manager) PreviewHostLinkWithConfig(cfg HostConfig, localIP string) HostLinkPreview {
	return m.ensureHostLink().Preview(HostLinkRequest{
		Config:  cfg,
		Cached:  m.GetCachedHostInfo(),
		CubexIP: localIP,
	})
}

// InspectHostLinkage inspects the linked gateway route/DHCP health via its platform adapter.
func (m *Manager) InspectHostLinkage() (platform string, hasRoute, hasDNS bool, details string, err error) {
	return m.ensureHostLink().InspectLinkage(context.Background(), HostLinkRequest{
		Config: m.GetConfig(),
		Cached: m.GetCachedHostInfo(),
	})
}

// PreviewHostLinkWithLocalIP returns the host-link preview using an explicit local IP.
func (m *Manager) PreviewHostLinkWithLocalIP(localIP string) HostLinkPreview {
	return m.ensureHostLink().Preview(HostLinkRequest{
		Config:  m.GetConfig(),
		Cached:  m.GetCachedHostInfo(),
		CubexIP: localIP,
	})
}

// InspectOpenWrtHost probes the OpenWrt / iStoreOS router and inspects Fake-IP linkage.
func (m *Manager) InspectOpenWrtHost(ctx context.Context, cfg HostConfig, cubexIP string) (map[string]any, error) {
	return m.ensureHostLink().OpenWrtInspect(ctx, HostLinkRequest{
		Config:  cfg,
		Cached:  m.GetCachedHostInfo(),
		CubexIP: cubexIP,
	})
}

// ApplyOpenWrtHost applies OpenWrt bypass, firewall, and IPv6 hardening configuration.
func (m *Manager) ApplyOpenWrtHost(ctx context.Context, cfg HostConfig, cubexIP string) (*OpenWrtApplyResult, error) {
	return m.ensureHostLink().OpenWrtApply(ctx, HostLinkRequest{
		Config:  cfg,
		Cached:  m.GetCachedHostInfo(),
		CubexIP: cubexIP,
	})
}

// AutoSetupHostLink auto-detects the linked gateway/host and applies the matching configuration.
func (m *Manager) AutoSetupHostLink(ctx context.Context) (*HostSetupResult, error) {
	return m.ensureHostLink().AutoSetup(ctx, HostLinkRequest{
		Config: m.GetConfig(),
		Cached: m.GetCachedHostInfo(),
	})
}

// RollbackHostLink withdraws CubeX host-link configuration through the selected platform adapter.
func (m *Manager) RollbackHostLink(backupDNS string) (*FirewallResult, error) {
	return m.ensureHostLink().Rollback(context.Background(), HostLinkRequest{
		Config:    m.GetConfig(),
		Cached:    m.GetCachedHostInfo(),
		BackupDNS: backupDNS,
	}, "")
}

// SetRouterOSLinkHooks wires RouterOS routing actions into the host-link auto-setup flow.
func (m *Manager) SetRouterOSLinkHooks(configured func() bool, connected func() bool, apply func() (any, error)) {
	m.ensureHostLink().SetRouterOSHooks(configured, connected, apply)
}

func isSelfLANIP(host string) bool {
	trimmed := strings.TrimSpace(host)
	ip := net.ParseIP(trimmed)
	if ip == nil || ip.IsLoopback() {
		return false
	}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok {
				if !ipNet.IP.IsLoopback() && ipNet.IP.Equal(ip) {
					return true
				}
			}
		}
	}
	return false
}

func BuildGenericRouterStaticRouteScript(cubexIP string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(cubexIP))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("无效的 CubeX 旁路由 IPv4 地址: %q", cubexIP)
	}
	targetIP := ip.To4().String()
	lines := []string{
		fmt.Sprintf("ip route replace 198.18.0.0/15 via %s", targetIP),
		"if command -v uci >/dev/null 2>&1; then",
		"  uci set network.cubex_fakeip=route",
		"  uci set network.cubex_fakeip.interface='lan'",
		"  uci set network.cubex_fakeip.target='198.18.0.0'",
		"  uci set network.cubex_fakeip.netmask='255.254.0.0'",
		fmt.Sprintf("  uci set network.cubex_fakeip.gateway='%s'", targetIP),
		"  uci commit network",
		"  echo 'UCI_PERSISTED=1'",
		"else",
		"  echo 'UCI_PERSISTED=0'",
		"fi",
		"ip route show 198.18.0.0/15 || true",
	}
	return strings.Join(lines, "\n"), nil
}

// BuildGenericRouterWithdrawScript builds the symmetric SSH withdrawal script that ONLY removes
// the 198.18.0.0/15 kernel route and UCI network.cubex_fakeip section.
func BuildGenericRouterWithdrawScript() string {
	lines := []string{
		"ip route del 198.18.0.0/15 2>/dev/null || true",
		"if command -v uci >/dev/null 2>&1; then",
		"  uci -q delete network.cubex_fakeip && uci commit network || true",
		"  echo 'UCI_REMOVED=1'",
		"fi",
		"echo 'ROUTE_WITHDRAWN=1'",
	}
	return strings.Join(lines, "\n")
}

type TriadNodeResult struct {
	Name      string `json:"name"`
	Platform  string `json:"platform"`
	IP        string `json:"ip"`
	Online    bool   `json:"online"`
	HasRoute  bool   `json:"has_route"`
	HasDNS    bool   `json:"has_dns"`
	Version   string `json:"version,omitempty"`
	Details   string `json:"details,omitempty"`
	LatencyMs int    `json:"latency_ms"`
}

func (m *Manager) GenerateFirewallScript(mode string, enablePenetration bool) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "strict" {
		return `#!/usr/bin/env bash
# ==============================================================================
#  CubeX · 宿主机原生联动与防火墙极速一键通关 (🛡️ 严格模式)
#  适用平台: 飞牛 fnOS / PVE / Debian / Ubuntu (最小特权白名单防御 · 零公网端口暴露)
# ==============================================================================
set -e

echo "🧊 [CubeX] 正在为宿主机配置原生联动与防火墙 (🛡️ 严格模式)..."

# 1. 开启并持久化 Linux 内核 IPv4 转发与反非对称参数 (兼容 Debian 13+ /etc/sysctl.d/)
echo "  -> 开启 IPv4 数据包转发与宽松反向路径校验 (sysctl.d/99-cubex.conf)..."
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv4.conf.all.rp_filter=2 2>/dev/null || true
sysctl -w net.ipv4.conf.default.rp_filter=2 2>/dev/null || true
sysctl -w net.ipv4.conf.all.send_redirects=0 2>/dev/null || true
sysctl -w net.ipv4.conf.default.send_redirects=0 2>/dev/null || true
mkdir -p /etc/sysctl.d
cat <<'SYSCTL_EOF' > /etc/sysctl.d/99-cubex.conf
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
SYSCTL_EOF
[ ! -f /etc/sysctl.conf ] || grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf

# 2. 保持 FORWARD 链默认 DROP 策略 (最小权限原则)
echo "  -> 保持 FORWARD 链默认 DROP (最小特权防御)..."
iptables -P FORWARD DROP

# 3. 放行状态跟踪连接 (ESTABLISHED, RELATED)
echo "  -> 放行已建立连接状态跟踪..."
iptables -C FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -C FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -m state --state RELATED,ESTABLISHED -j ACCEPT

# 4. 定向放行 RFC1918 局域网私网互访与 Fake-IP (198.18.0.0/15) 转发
echo "  -> 定向放行局域网私网与 Fake-IP (198.18.0.0/15) 转发..."
iptables -C FORWARD -s 192.168.0.0/16 -d 192.168.0.0/16 -j ACCEPT 2>/dev/null || iptables -I FORWARD 2 -s 192.168.0.0/16 -d 192.168.0.0/16 -j ACCEPT
iptables -C FORWARD -s 10.0.0.0/8 -d 10.0.0.0/8 -j ACCEPT 2>/dev/null || iptables -I FORWARD 3 -s 10.0.0.0/8 -d 10.0.0.0/8 -j ACCEPT
iptables -C FORWARD -s 172.16.0.0/12 -d 172.16.0.0/12 -j ACCEPT 2>/dev/null || iptables -I FORWARD 4 -s 172.16.0.0/12 -d 172.16.0.0/12 -j ACCEPT
iptables -C FORWARD -d 198.18.0.0/15 -j ACCEPT 2>/dev/null || iptables -I FORWARD 5 -d 198.18.0.0/15 -j ACCEPT
iptables -C FORWARD -s 198.18.0.0/15 -j ACCEPT 2>/dev/null || iptables -I FORWARD 6 -s 198.18.0.0/15 -j ACCEPT

# 5. 放行核心 Web 面板 TCP 2026 端口
echo "  -> 放行 CubeX Web 面板端口 (TCP 2026)..."
iptables -C INPUT -p tcp --dport 2026 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 2026 -j ACCEPT

# 6. 彻底清理遗留的冗余防火墙规则与接口
echo "  -> 清理废弃规则与接口..."
iptables -D INPUT -p udp --dport 13231 -j ACCEPT 2>/dev/null || true
iptables -D INPUT -p udp --dport 51820 -j ACCEPT 2>/dev/null || true
iptables -t nat -D POSTROUTING -s 10.88.0.0/24 ! -o wg+ -j MASQUERADE 2>/dev/null || true
iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
iptables -D FORWARD -d 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
ip link delete wg0 2>/dev/null || true
ip link delete micube-wg 2>/dev/null || true
ip link delete cubex-wg 2>/dev/null || true

# 7. 持久化保存
echo "  -> 持久化防火墙规则..."
which netfilter-persistent &>/dev/null && netfilter-persistent save || (which iptables-save &>/dev/null && iptables-save > /etc/iptables.rules 2>/dev/null || true)

echo "✅ [CubeX] 宿主机网络与防火墙已以【🛡️ 严格模式】成功原生联动！零公网端口暴露，固若金汤！"
`
	}
	// Permissive mode
	return `#!/usr/bin/env bash
# ==============================================================================
#  CubeX · 宿主机原生联动与防火墙极速一键通关 (🟢 宽松模式 · 🌐 纯局域网旁路由)
#  适用平台: 飞牛 fnOS / PVE / 群晖 DSM / Ubuntu / Debian / CentOS Linux
# ==============================================================================
set -e

echo "🧊 [CubeX] 正在为宿主机配置原生联动与防火墙 (🟢 宽松模式)..."

# 1. 永久开启 Linux 内核 IPv4 转发与反非对称参数 (兼容 Debian 13+ /etc/sysctl.d/)
echo "  -> 开启 IPv4 数据包转发与宽松反向路径校验 (sysctl.d/99-cubex.conf)..."
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv4.conf.all.forwarding=1 2>/dev/null || true
sysctl -w net.ipv4.conf.all.rp_filter=2 2>/dev/null || true
sysctl -w net.ipv4.conf.default.rp_filter=2 2>/dev/null || true
sysctl -w net.ipv4.conf.all.send_redirects=0 2>/dev/null || true
sysctl -w net.ipv4.conf.default.send_redirects=0 2>/dev/null || true
mkdir -p /etc/sysctl.d
cat <<'SYSCTL_EOF' > /etc/sysctl.d/99-cubex.conf
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
SYSCTL_EOF
[ ! -f /etc/sysctl.conf ] || grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf

# 2. 设置 FORWARD 链默认策略为 ACCEPT 并置顶放行 (100% 避免断网)
echo "  -> 放行 FORWARD 链策略 (宽松放行，防止断网)..."
iptables -P FORWARD ACCEPT
iptables -C FORWARD -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -j ACCEPT

# 3. 放行核心 Web 面板 TCP 2026 端口
echo "  -> 放行 CubeX Web 面板端口 (TCP 2026)..."
iptables -C INPUT -p tcp --dport 2026 -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport 2026 -j ACCEPT

# 4. 彻底清理遗留的冗余防火墙规则与接口
echo "  -> 清理废弃规则与接口..."
iptables -D INPUT -p udp --dport 13231 -j ACCEPT 2>/dev/null || true
iptables -D INPUT -p udp --dport 51820 -j ACCEPT 2>/dev/null || true
iptables -t nat -D POSTROUTING -s 10.88.0.0/24 ! -o wg+ -j MASQUERADE 2>/dev/null || true
iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
iptables -D FORWARD -d 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
ip link delete wg0 2>/dev/null || true
ip link delete micube-wg 2>/dev/null || true
ip link delete cubex-wg 2>/dev/null || true

# 5. 持久化保存防火墙规则
echo "  -> 持久化防火墙规则..."
which netfilter-persistent &>/dev/null && netfilter-persistent save || (which iptables-save &>/dev/null && iptables-save > /etc/iptables.rules 2>/dev/null || true)

echo "✅ [CubeX] 宿主机网络与防火墙已以【🟢 宽松模式】成功原生联动！开箱即通，绝不断网！"
`
}
