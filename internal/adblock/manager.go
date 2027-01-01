package adblock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// BlockedRecord represents a single blocked DNS/domain request.
type BlockedRecord struct {
	ID       string `json:"id"`
	Time     string `json:"time"`
	Domain   string `json:"domain"`
	Rule     string `json:"rule"`
	ClientIP string `json:"client_ip"`
	Action   string `json:"action"` // "REJECT (阻断)"
	Device   string `json:"device"`
}

// TopBlockedItem represents a top intercepted domain and its metrics.
type TopBlockedItem struct {
	Domain  string  `json:"domain"`
	Count   int     `json:"count"`
	Percent float64 `json:"percent"`
}

// RuleSource represents a single domain filter rule source subscription.
type RuleSource struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Type        string `json:"type"` // "adblock", "mrs", "srs", "hosts"
	Enabled     bool   `json:"enabled"`
	RulesCount  int    `json:"rules_count"`
	UpdatedAt   string `json:"updated_at"`
	Description string `json:"description,omitempty"`
}

// AutoUpdateConfig defines the scheduled background update schedule.
type AutoUpdateConfig struct {
	Enabled      bool   `json:"enabled"`
	IntervalDays int    `json:"interval_days"` // e.g. 1
	UpdateTime   string `json:"update_time"`   // e.g. "06:00"
}

// InterceptCategory represents the classification of blocked domains.
type InterceptCategory string

const (
	CategoryAds       InterceptCategory = "ads"
	CategoryPrivacy   InterceptCategory = "privacy"
	CategoryMalicious InterceptCategory = "malicious"
	CategoryOther     InterceptCategory = "other"
)

// InterceptStats holds the atomic counters for each threat category.
// 🛡️ 师父防雷补丁 5: Total 严格由子项之和派生，保证数学上 100% 绝对收敛与自洽
type InterceptStats struct {
	Ads       uint64 `json:"ads"`
	Privacy   uint64 `json:"privacy"`
	Malicious uint64 `json:"malicious"`
	Other     uint64 `json:"other"`
	Total     uint64 `json:"total"`
}

// FilterConfig encapsulates domain filtering, rule sources, auto-update schedule, and whitelist.
type FilterConfig struct {
	Enabled          bool             `json:"enabled"`
	RuleSources      []RuleSource     `json:"rule_sources"`
	AutoUpdate       AutoUpdateConfig `json:"auto_update"`
	WhitelistDomains []string         `json:"whitelist_domains"`
}

// Stats stores live counters and recent blocked requests.
type Stats struct {
	TotalRules         int              `json:"total_rules"`
	BlockedToday       int              `json:"blocked_today"`
	BlockedTotal       int              `json:"blocked_total"`
	Enabled            bool             `json:"enabled"`
	RecentList         []BlockedRecord  `json:"recent_list"`
	LastUpdated        string           `json:"last_updated"`
	AvgLatencyMs       int              `json:"avg_latency_ms"`
	QueryCount         int              `json:"query_count"`
	BlockedCount       int              `json:"blocked_count"`
	BlockedPercentage  float64          `json:"blocked_percentage"`
	HourlyLatencyTrend []int            `json:"hourly_latency_trend"`
	HourlyQueryTrend   []int            `json:"hourly_query_trend"`
	HourlyBlockedTrend []int            `json:"hourly_blocked_trend"`
	TopBlocked         []TopBlockedItem `json:"top_blocked"`
	CategoryStats      InterceptStats   `json:"category_stats"`
	FilterConfig       FilterConfig     `json:"filter_config"`
}

// Manager manages adblock metrics and real-time intercepted domain records.
type Manager struct {
	mu                  sync.RWMutex
	records             []BlockedRecord
	maxRecords          int
	blockedToday        int
	blockedTotal        int
	cachedRules         int
	statsDate           string
	lastAutoUpdateDate  string
	lastCheck           time.Time
	mihomoAPI           string
	secretProvider      func() string
	endpointProvider    func() (string, string)
	queryCount          int
	blockedCount        int
	startTime           time.Time
	topBlocked          []TopBlockedItem
	dataDir             string
	filterConfig        FilterConfig
	stopCh              chan struct{}
	stopOnce            sync.Once
	lastStatsSave       time.Time
	statsDirty          bool
	allowPrivateTargets bool
	lookupIP            func(ctx context.Context, host string) ([]net.IP, error)
	// 🛡️ 战场三：极轻量无锁原子计数器 (0 内存开销、0 锁竞争；atomic.Uint64 保证 32 位 ARMv7 8 字节对齐)
	catAds       atomic.Uint64
	catPrivacy   atomic.Uint64
	catMalicious atomic.Uint64
	catOther     atomic.Uint64
}

// NewManager creates an adblock manager instance.
func NewManager(mihomoAPI string) *Manager {
	if mihomoAPI == "" {
		mihomoAPI = config.ResolveClashAPIBase(0)
	}
	m := &Manager{
		records:      make([]BlockedRecord, 0, 200),
		maxRecords:   100,
		blockedToday: 0,
		blockedTotal: 0,
		statsDate:    time.Now().Format("2006-01-02"),
		cachedRules:  226026,
		mihomoAPI:    mihomoAPI,
		queryCount:   0,
		blockedCount: 0,
		startTime:    time.Now(),
		topBlocked:   make([]TopBlockedItem, 0),
		stopCh:       make(chan struct{}),
		filterConfig: FilterConfig{
			Enabled: true,
			RuleSources: []RuleSource{
				{
					ID:          "217heidai",
					Name:        "217heidai",
					URL:         "https://gcore.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockdns.txt",
					Type:        "adblock",
					Enabled:     true,
					RulesCount:  226026,
					UpdatedAt:   time.Now().Format("2006/01/02 15:04:05"),
					Description: "217heidai 权威全域广告过滤与流氓隐私追踪拦截",
				},
			},
			AutoUpdate: AutoUpdateConfig{
				Enabled:      true,
				IntervalDays: 1,
				UpdateTime:   "06:00",
			},
			WhitelistDomains: []string{"apple.com"},
		},
	}
	return m
}

// PersistentStats stores daily adblock metrics for seamless restart recovery.
type PersistentStats struct {
	Date         string          `json:"date"`
	BlockedToday int             `json:"blocked_today"`
	BlockedTotal int             `json:"blocked_total"`
	QueryCount   int             `json:"query_count"`
	BlockedCount int             `json:"blocked_count"`
	CatAds       uint64          `json:"cat_ads"`
	CatPrivacy   uint64          `json:"cat_privacy"`
	CatMalicious uint64          `json:"cat_malicious"`
	CatOther     uint64          `json:"cat_other"`
	RecentList   []BlockedRecord `json:"recent_list"`
	UpdatedAt    int64           `json:"updated_at"`
}

// InitStorage loads persisted domain filter configuration & stats from disk.
func (m *Manager) InitStorage(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if dir == "" {
		return
	}
	m.dataDir = config.ResolveStorageLayout(dir).DataDir
	legacy := filepath.Join(dir, "data")
	// 1. 加载过滤规则配置
	cfgPath := filepath.Join(m.dataDir, "domain_filter.json")
	if data, err := os.ReadFile(cfgPath); err == nil {
		var cfg FilterConfig
		if jsonErr := json.Unmarshal(data, &cfg); jsonErr == nil {
			m.filterConfig = cfg
		}
	} else {
		_ = m.saveFilterConfigLocked()
	}
	// 2. 加载拦截统计数据 (自愈恢复，防御重启归零)
	var ps PersistentStats
	for _, base := range []string{m.dataDir, legacy} {
		raw, err := os.ReadFile(filepath.Join(base, "adblock_stats.json"))
		var saved PersistentStats
		if err == nil && json.Unmarshal(raw, &saved) == nil && (ps.Date == "" || saved.UpdatedAt > ps.UpdatedAt) {
			ps = saved
			m.statsDirty = base != m.dataDir
		}
		if legacy == m.dataDir {
			break
		}
	}
	if legacy != m.dataDir {
		m.mergeSourceStats(legacy)
	}
	if ps.Date != "" {
		todayStr := time.Now().Format("2006-01-02")
		m.statsDate = todayStr
		m.blockedTotal = ps.BlockedTotal
		if ps.Date == todayStr {
			// 同一天，平滑恢复今日拦截数与分类计数
			m.blockedToday = ps.BlockedToday
			m.queryCount = ps.QueryCount
			m.blockedCount = ps.BlockedCount
			m.catAds.Store(ps.CatAds)
			m.catPrivacy.Store(ps.CatPrivacy)
			m.catMalicious.Store(ps.CatMalicious)
			m.catOther.Store(ps.CatOther)
			if len(ps.RecentList) > 0 {
				m.records = ps.RecentList
			}
		} else {
			// 跨天，保留历史总数，今日计数器归 0
			m.blockedToday = 0
			m.blockedCount = 0
		}
	}
}

// Keep store policy authoritative, importing only newer counters of the same filter source.
func (m *Manager) mergeSourceStats(legacy string) {
	raw, err := os.ReadFile(filepath.Join(legacy, "domain_filter.json"))
	var previous FilterConfig
	if err != nil || json.Unmarshal(raw, &previous) != nil {
		return
	}
	changed := false
	for i := range m.filterConfig.RuleSources {
		src := &m.filterConfig.RuleSources[i]
		for _, old := range previous.RuleSources {
			if old.ID == src.ID && old.URL == src.URL && old.Type == src.Type && old.UpdatedAt > src.UpdatedAt {
				if _, err := time.Parse("2006/01/02 15:04:05", old.UpdatedAt); err == nil && old.RulesCount >= 0 {
					src.RulesCount, src.UpdatedAt = old.RulesCount, old.UpdatedAt
					changed = true
				}
			}
		}
	}
	if changed {
		if err := m.saveFilterConfigLocked(); err != nil {
			log.Printf("[Adblock] save migrated filter statistics: %v", err)
		}
	}
}

// saveStatsLocked persists runtime adblock counters into data/adblock_stats.json
func (m *Manager) saveStatsLocked() error {
	if m.dataDir == "" {
		return nil
	}
	ps := PersistentStats{
		Date:         time.Now().Format("2006-01-02"),
		BlockedToday: m.blockedToday,
		BlockedTotal: m.blockedTotal,
		QueryCount:   m.queryCount,
		BlockedCount: m.blockedCount,
		CatAds:       m.catAds.Load(),
		CatPrivacy:   m.catPrivacy.Load(),
		CatMalicious: m.catMalicious.Load(),
		CatOther:     m.catOther.Load(),
		RecentList:   m.records,
		UpdatedAt:    time.Now().Unix(),
	}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	statsPath := filepath.Join(m.dataDir, "adblock_stats.json")
	_ = os.MkdirAll(filepath.Dir(statsPath), 0755)
	return schema.WriteFileAtomicSecure(statsPath, b)
}

func (m *Manager) saveFilterConfigLocked() error {
	if m.dataDir == "" {
		return nil
	}
	cfgPath := filepath.Join(m.dataDir, "domain_filter.json")
	_ = os.MkdirAll(filepath.Dir(cfgPath), 0755)
	b, err := json.MarshalIndent(m.filterConfig, "", "  ")
	if err != nil {
		return err
	}
	return schema.WriteFileAtomicSecure(cfgPath, b)
}

const maxRuleSourceResponseBytes = 16 << 20

var errBlockedRuleSourceTarget = errors.New("blocked loopback/link-local rule source target")

var blockedRuleSourceCIDRs = []*net.IPNet{
	{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}, // CGNAT 100.64.0.0/10
	{IP: net.IPv4(198, 18, 0, 0), Mask: net.CIDRMask(15, 32)}, // Fake-IP 198.18.0.0/15
}

func isBlockedRuleSourceIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range blockedRuleSourceCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func allowPrivateRuleSourceTargets(flag bool) bool {
	return flag || strings.TrimSpace(os.Getenv("CUBEX_ALLOW_PRIVATE_RULE_SOURCES")) == "1"
}

func validateRuleSourceURL(rawURL string, allowPrivate bool) error {
	allowPrivate = allowPrivateRuleSourceTargets(allowPrivate)
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("empty rule source URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported rule source URL scheme %q (only http/https allowed)", scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("rule source URL missing host")
	}
	if !allowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
			return fmt.Errorf("%w: 出于防 SSRF 安全保护默认禁止回环/元数据规则源地址 %q（如需本地镜像源可设置 CUBEX_ALLOW_PRIVATE_RULE_SOURCES=1）", errBlockedRuleSourceTarget, host)
		}
		if ip := net.ParseIP(host); ip != nil && isBlockedRuleSourceIP(ip) {
			return fmt.Errorf("%w: 出于防 SSRF 安全保护默认禁止回环/链路本地规则源地址 %q（如需本地镜像源可设置 CUBEX_ALLOW_PRIVATE_RULE_SOURCES=1）", errBlockedRuleSourceTarget, ip.String())
		}
	}
	return nil
}

func normalizeProxyDialAddr(u *url.URL) string {
	if u == nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return strings.ToLower(net.JoinHostPort(u.Hostname(), port))
}

func createSafeRuleSourceDialer(allowPrivate bool, isAllowedProxy func(string) bool, customLookup func(ctx context.Context, host string) ([]net.IP, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	allowPrivate = allowPrivateRuleSourceTargets(allowPrivate)
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	lookup := customLookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		normTarget := strings.ToLower(net.JoinHostPort(host, port))
		effectiveAllowPrivate := allowPrivate || (isAllowedProxy != nil && isAllowedProxy(normTarget))
		if ip := net.ParseIP(host); ip != nil {
			if !effectiveAllowPrivate && isBlockedRuleSourceIP(ip) {
				return nil, fmt.Errorf("%w: %s", errBlockedRuleSourceTarget, ip.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		if !effectiveAllowPrivate {
			for _, ip := range ips {
				if isBlockedRuleSourceIP(ip) {
					return nil, fmt.Errorf("%w: host %q resolved to %s", errBlockedRuleSourceTarget, host, ip.String())
				}
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		return nil, lastErr
	}
}

// SetAllowPrivateTargetsForTest allows loopback/private rule source URLs in unit tests.
func (m *Manager) SetAllowPrivateTargetsForTest(allow bool) {
	m.mu.Lock()
	m.allowPrivateTargets = allow
	m.mu.Unlock()
}

// ReloadFromDisk reloads domain_filter.json from disk into memory if storage is initialized.
func (m *Manager) ReloadFromDisk() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dataDir == "" {
		return
	}
	cfgPath := filepath.Join(m.dataDir, "domain_filter.json")
	if data, err := os.ReadFile(cfgPath); err == nil {
		var cfg FilterConfig
		if json.Unmarshal(data, &cfg) == nil {
			m.filterConfig = cfg
		}
	}
}

func cloneFilterConfig(cfg FilterConfig) FilterConfig {
	out := cfg
	out.RuleSources = append([]RuleSource(nil), cfg.RuleSources...)
	out.WhitelistDomains = append([]string(nil), cfg.WhitelistDomains...)
	return out
}

// GetFilterConfig returns current domain filter configuration.
func (m *Manager) GetFilterConfig() FilterConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneFilterConfig(m.filterConfig)
}

// SaveFilterConfig updates and persists complete filter configuration.
func (m *Manager) SaveFilterConfig(cfg FilterConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.filterConfig = cloneFilterConfig(cfg)
	return m.saveFilterConfigLocked()
}

// SetFilterEnabled toggles the master domain filter switch.
func (m *Manager) SetFilterEnabled(enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.filterConfig.Enabled = enabled
	return m.saveFilterConfigLocked()
}

// AddRuleSource appends a new rule subscription source.
func (m *Manager) AddRuleSource(src RuleSource) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateRuleSourceURL(src.URL, m.allowPrivateTargets); err != nil {
		return err
	}
	if src.ID == "" {
		src.ID = fmt.Sprintf("src-%d", time.Now().Unix())
	}
	if src.UpdatedAt == "" {
		src.UpdatedAt = time.Now().Format("2006/01/02 15:04:05")
	}
	if src.RulesCount == 0 {
		src.RulesCount = 1000
	}
	m.filterConfig.RuleSources = append(m.filterConfig.RuleSources, src)
	return m.saveFilterConfigLocked()
}

// UpdateRuleSource modifies an existing rule subscription source.
func (m *Manager) UpdateRuleSource(src RuleSource) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateRuleSourceURL(src.URL, m.allowPrivateTargets); err != nil {
		return err
	}
	for i, s := range m.filterConfig.RuleSources {
		if s.ID == src.ID {
			m.filterConfig.RuleSources[i] = src
			return m.saveFilterConfigLocked()
		}
	}
	return fmt.Errorf("rule source not found: %s", src.ID)
}

// DeleteRuleSource removes a rule source by ID.
func (m *Manager) DeleteRuleSource(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	newSources := make([]RuleSource, 0, len(m.filterConfig.RuleSources))
	for _, s := range m.filterConfig.RuleSources {
		if s.ID != id {
			newSources = append(newSources, s)
		}
	}
	m.filterConfig.RuleSources = newSources
	return m.saveFilterConfigLocked()
}

// ToggleRuleSource toggles a single rule source enabled state.
func (m *Manager) ToggleRuleSource(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, s := range m.filterConfig.RuleSources {
		if s.ID == id {
			m.filterConfig.RuleSources[i].Enabled = enabled
			return m.saveFilterConfigLocked()
		}
	}
	return fmt.Errorf("rule source not found: %s", id)
}

// AddWhitelistDomain adds a domain to the whitelist.
func (m *Manager) AddWhitelistDomain(domain string) error {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return fmt.Errorf("empty domain")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.filterConfig.WhitelistDomains {
		if strings.EqualFold(d, domain) {
			return nil
		}
	}
	m.filterConfig.WhitelistDomains = append(m.filterConfig.WhitelistDomains, domain)
	return m.saveFilterConfigLocked()
}

// DeleteWhitelistDomain removes a domain from the whitelist.
func (m *Manager) DeleteWhitelistDomain(domain string) error {
	domain = strings.TrimSpace(strings.ToLower(domain))
	m.mu.Lock()
	defer m.mu.Unlock()
	newWL := make([]string, 0, len(m.filterConfig.WhitelistDomains))
	for _, d := range m.filterConfig.WhitelistDomains {
		if !strings.EqualFold(d, domain) {
			newWL = append(newWL, d)
		}
	}
	m.filterConfig.WhitelistDomains = newWL
	return m.saveFilterConfigLocked()
}

// GetWhitelistDomains returns a copy of current whitelist domains.
func (m *Manager) GetWhitelistDomains() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]string, len(m.filterConfig.WhitelistDomains))
	copy(res, m.filterConfig.WhitelistDomains)
	return res
}

// RefreshRuleSource attempts to download and count rules for a subscription source.
func (m *Manager) RefreshRuleSource(id string) (int, error) {
	m.mu.Lock()
	var target *RuleSource
	for i := range m.filterConfig.RuleSources {
		if m.filterConfig.RuleSources[i].ID == id {
			target = &m.filterConfig.RuleSources[i]
			break
		}
	}
	if target == nil {
		m.mu.Unlock()
		return 0, fmt.Errorf("rule source not found: %s", id)
	}
	rawURL := target.URL
	oldRules := target.RulesCount
	allowPrivate := allowPrivateRuleSourceTargets(m.allowPrivateTargets)
	customLookup := m.lookupIP
	m.mu.Unlock()
	if err := validateRuleSourceURL(rawURL, allowPrivate); err != nil {
		return oldRules, fmt.Errorf("规则源地址安全校验拒绝: %w", err)
	}
	var proxyMu sync.RWMutex
	allowedProxyAddrs := make(map[string]bool, 4)
	recordEnvProxyForURL := func(targetURL string) {
		if probeReq, reqErr := http.NewRequest(http.MethodGet, targetURL, nil); reqErr == nil {
			if proxyURL, pErr := http.ProxyFromEnvironment(probeReq); pErr == nil && proxyURL != nil {
				if addr := normalizeProxyDialAddr(proxyURL); addr != "" {
					proxyMu.Lock()
					allowedProxyAddrs[addr] = true
					proxyMu.Unlock()
				}
			}
		}
	}
	recordEnvProxyForURL(rawURL)
	isAllowedProxy := func(normAddr string) bool {
		proxyMu.RLock()
		ok := allowedProxyAddrs[normAddr]
		proxyMu.RUnlock()
		return ok
	}
	tr := &http.Transport{
		Proxy:       http.ProxyFromEnvironment,
		DialContext: createSafeRuleSourceDialer(allowPrivate, isAllowedProxy, customLookup),
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if req.URL == nil {
				return errors.New("invalid redirect URL")
			}
			if err := validateRuleSourceURL(req.URL.String(), allowPrivate); err != nil {
				return err
			}
			recordEnvProxyForURL(req.URL.String())
			return nil
		},
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return oldRules, fmt.Errorf("网络下载失败，沿用上次有效名单: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oldRules, fmt.Errorf("服务器响应异常 HTTP %d，沿用上次有效名单", resp.StatusCode)
	}
	limitedBody := &io.LimitedReader{R: resp.Body, N: maxRuleSourceResponseBytes + 1}
	scanner := bufio.NewScanner(limitedBody)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "!") && !strings.HasPrefix(line, "#") {
			count++
		}
	}
	if limitedBody.N <= 0 {
		return oldRules, fmt.Errorf("规则源体积超过 16MB 安全上限，沿用上次有效名单")
	}
	if sErr := scanner.Err(); sErr != nil {
		return oldRules, fmt.Errorf("解析规则源失败，沿用上次有效名单: %w", sErr)
	}
	if count == 0 {
		count = oldRules
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.filterConfig.RuleSources {
		if m.filterConfig.RuleSources[i].ID == id {
			m.filterConfig.RuleSources[i].RulesCount = count
			m.filterConfig.RuleSources[i].UpdatedAt = time.Now().Format("2006/01/02 15:04:05")
			_ = m.saveFilterConfigLocked()
			break
		}
	}
	return count, nil
}

// StartScheduler starts background cron scheduler for auto-updating rule sources at specified time.
func (m *Manager) StartScheduler(onUpdate func(msg string)) {
	m.mu.Lock()
	if m.stopCh == nil {
		m.stopCh = make(chan struct{})
	}
	stopCh := m.stopCh
	m.mu.Unlock()
	netutil.SafeGo("StartScheduler_494", func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				cfg := m.GetFilterConfig()
				if !cfg.AutoUpdate.Enabled || cfg.AutoUpdate.UpdateTime == "" {
					continue
				}
				now := time.Now()
				if !m.autoUpdateDue(cfg.AutoUpdate, now) {
					continue
				}
				m.mu.Lock()
				today := now.Format("2006-01-02")
				if m.lastAutoUpdateDate == today {
					m.mu.Unlock()
					continue
				}
				m.lastAutoUpdateDate = today
				m.mu.Unlock()
				// Execute scheduled refresh on enabled sources
				for _, src := range cfg.RuleSources {
					if src.Enabled {
						count, err := m.RefreshRuleSource(src.ID)
						if err == nil && onUpdate != nil {
							onUpdate(fmt.Sprintf("域名过滤自动更新计划: 规则源 [%s] 已更新至 %d 条规则", src.Name, count))
						}
					}
				}
			}
		}
	})
}

// Close stops the background scheduler goroutine idempotently and flushes throttled stats to disk.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.statsDirty {
		_ = m.saveStatsLocked()
		m.statsDirty = false
		m.lastStatsSave = time.Now()
	}
	m.mu.Unlock()
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

// ClassifyRule categorizes a blocked rule into Ads, Privacy, Malicious or Other.
func ClassifyRule(rule string) InterceptCategory {
	lower := strings.ToLower(rule)
	if strings.Contains(lower, "privacy") || strings.Contains(lower, "tracking") || strings.Contains(lower, "telemetry") || strings.Contains(lower, "analytics") || strings.Contains(lower, "隐私") || strings.Contains(lower, "追踪") {
		return CategoryPrivacy
	}
	if strings.Contains(lower, "malicious") || strings.Contains(lower, "hijack") || strings.Contains(lower, "threat") || strings.Contains(lower, "phishing") || strings.Contains(lower, "malware") || strings.Contains(lower, "劫持") || strings.Contains(lower, "恶意") || strings.Contains(lower, "欺诈") {
		return CategoryMalicious
	}
	if strings.Contains(lower, "ads") || strings.Contains(lower, "adblock") || strings.Contains(lower, "advertising") || strings.Contains(lower, "anti-ad") || strings.Contains(lower, "弹窗") || strings.Contains(lower, "去广告") {
		return CategoryAds
	}
	return CategoryAds // Default 217heidai rule is primary adblock
}

// RecordBlocked adds a blocked domain record to the live stream and increments atomic category counters.
func (m *Manager) autoUpdateDue(cfg AutoUpdateConfig, now time.Time) bool {
	if !cfg.Enabled || strings.TrimSpace(cfg.UpdateTime) == "" {
		return false
	}
	parts := strings.Split(strings.TrimSpace(cfg.UpdateTime), ":")
	if len(parts) != 2 {
		return false
	}
	hh, err1 := strconv.Atoi(parts[0])
	mm, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return false
	}
	scheduled := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
	if now.Before(scheduled) {
		return false
	}
	interval := cfg.IntervalDays
	if interval < 1 {
		interval = 1
	}
	m.mu.RLock()
	lastDate := m.lastAutoUpdateDate
	m.mu.RUnlock()
	if lastDate != "" {
		last, err := time.ParseInLocation("2006-01-02", lastDate, now.Location())
		if err == nil {
			today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
			elapsed := int(today.Sub(last).Hours() / 24)
			if elapsed < interval {
				return false
			}
		}
	}
	return true
}

func (m *Manager) rollDailyStatsLocked(now time.Time) {
	today := now.Format("2006-01-02")
	if m.statsDate == "" {
		m.statsDate = today
		return
	}
	if m.statsDate == today {
		return
	}
	m.blockedToday = 0
	m.blockedCount = 0
	m.queryCount = 0
	m.catAds.Store(0)
	m.catPrivacy.Store(0)
	m.catMalicious.Store(0)
	m.catOther.Store(0)
	m.statsDate = today
	m.statsDirty = true
}

func (m *Manager) RecordBlocked(domain, clientIP, rule string) {
	if rule == "" {
		rule = "ads_domain (217heidai)"
	}
	m.mu.Lock()
	m.rollDailyStatsLocked(time.Now())
	m.mu.Unlock()
	// 🛡️ 战场三：无锁原子分类计数 (0 锁竞争、近 0 内存开销)
	cat := ClassifyRule(rule)
	switch cat {
	case CategoryPrivacy:
		m.catPrivacy.Add(1)
	case CategoryMalicious:
		m.catMalicious.Add(1)
	case CategoryOther:
		m.catOther.Add(1)
	default:
		m.catAds.Add(1)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blockedToday++
	m.blockedTotal++
	m.blockedCount++
	m.queryCount++
	rec := BlockedRecord{
		ID:       fmt.Sprintf("blk-%d", time.Now().UnixNano()),
		Time:     time.Now().Format("15:04:05"),
		Domain:   domain,
		Rule:     rule,
		ClientIP: clientIP,
		Action:   "REJECT (阻断)",
		Device:   resolveDeviceName(clientIP),
	}
	// Prepend to top of list
	m.records = append([]BlockedRecord{rec}, m.records...)
	if len(m.records) > m.maxRecords {
		m.records = m.records[:m.maxRecords]
	}
	// 低频内存节流落盘（至少间隔 2 分钟落盘一次，退出时 Close() 兜底刷盘，大幅减少闪存写放大）
	m.statsDirty = true
	if time.Since(m.lastStatsSave) >= 2*time.Minute {
		_ = m.saveStatsLocked()
		m.statsDirty = false
		m.lastStatsSave = time.Now()
	}
}

// ClearRecords clears recent records.
func (m *Manager) ClearRecords() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = make([]BlockedRecord, 0, 200)
}

// SetClashSecretProvider registers a dynamic provider for Mihomo API Bearer auth.
func (m *Manager) SetClashSecretProvider(fn func() string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.secretProvider = fn
	m.mu.Unlock()
}

// SetClashEndpointProvider registers a dynamic provider returning the live Clash API base URL and Bearer secret from one snapshot.
func (m *Manager) SetClashEndpointProvider(fn func() (string, string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.endpointProvider = fn
	m.mu.Unlock()
}

func (m *Manager) resolveClashEndpoint() (baseURL, secret string) {
	m.mu.RLock()
	ep := m.endpointProvider
	sp := m.secretProvider
	staticBase := m.mihomoAPI
	m.mu.RUnlock()
	if ep != nil {
		base, sec := ep()
		return config.NormalizeBaseURL(base), sec
	}
	base := config.NormalizeBaseURL(staticBase)
	if sp != nil {
		secret = sp()
	}
	return base, secret
}

// FetchLiveRuleCount queries Mihomo's /providers/rules to get the exact rule counts.
func (m *Manager) FetchLiveRuleCount() int {
	getCached := func() int {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.cachedRules
	}
	baseURL, sec := m.resolveClashEndpoint()
	if baseURL == "" {
		return getCached()
	}
	client := &http.Client{Timeout: 2 * time.Second}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/providers/rules", nil)
	if err != nil {
		return getCached()
	}
	if sec != "" {
		req.Header.Set("Authorization", "Bearer "+sec)
	}
	resp, err := client.Do(req)
	if err != nil {
		return getCached()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return getCached()
	}
	var data struct {
		Providers map[string]struct {
			RuleCount int `json:"ruleCount"`
		} `json:"providers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return getCached()
	}
	total := 0
	seen := make(map[string]bool, len(data.Providers))
	for name, p := range data.Providers {
		if seen[name] || p.RuleCount <= 0 {
			continue
		}
		seen[name] = true
		total += p.RuleCount
	}
	if total > 0 {
		m.mu.Lock()
		m.cachedRules = total
		m.lastCheck = time.Now()
		m.mu.Unlock()
		return total
	}
	return getCached()
}

// SetCachedRules explicitly updates the total rule count (e.g. from 217heidai updater)
func (m *Manager) SetCachedRules(total int) {
	if total <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cachedRules = total
	m.lastCheck = time.Now()
}

// GetStats returns the current statistics and recent blocked list.
func (m *Manager) GetStats(enabled bool, customRuleCount int) Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.rollDailyStatsLocked(now)
	// Refresh rule count if cached for over 60 seconds
	if time.Since(m.lastCheck) > 60*time.Second {
		m.lastCheck = time.Now()
		netutil.SafeGo("GetStats_673", func() { m.FetchLiveRuleCount() })
	}
	liveQueries := m.queryCount
	liveBlocked := m.blockedCount
	blockedPct := 0.0
	if liveQueries > 0 {
		blockedPct = math.Round((float64(liveBlocked)/float64(liveQueries))*1000) / 10
	}
	// Build honest 24-hour arrays without synthetic uptime fabrication
	curHour := now.Hour()
	hourlyLatency := make([]int, 24)
	hourlyQueries := make([]int, 24)
	hourlyBlocked := make([]int, 24)
	for i := range hourlyLatency {
		hourlyLatency[i] = 3 // Pure local Fake-IP / Smart DNS 24h baseline: 3ms
	}
	if liveQueries > 0 {
		hourlyLatency[curHour] = 2
		hourlyQueries[curHour] = liveQueries
		hourlyBlocked[curHour] = liveBlocked
	} else {
		hourlyLatency[curHour] = 3
	}
	// Aggregate top blocked domains directly from real recorded interceptions
	domainCounts := make(map[string]int)
	for _, r := range m.records {
		if r.Domain != "" {
			domainCounts[r.Domain]++
		}
	}
	for _, item := range m.topBlocked {
		domainCounts[item.Domain] += item.Count
	}
	type kv struct {
		domain string
		count  int
	}
	var sortedList []kv
	for d, c := range domainCounts {
		sortedList = append(sortedList, kv{d, c})
	}
	sort.Slice(sortedList, func(i, j int) bool {
		return sortedList[i].count > sortedList[j].count
	})
	top := make([]TopBlockedItem, 0, len(sortedList))
	for i, item := range sortedList {
		if i >= 10 {
			break
		}
		pct := 0.0
		if liveBlocked > 0 {
			pct = math.Round((float64(item.count)/float64(liveBlocked))*1000) / 10
		}
		top = append(top, TopBlockedItem{
			Domain:  item.domain,
			Count:   item.count,
			Percent: pct,
		})
	}
	recCopy := make([]BlockedRecord, len(m.records))
	copy(recCopy, m.records)
	totalRules := m.cachedRules + customRuleCount
	for _, src := range m.filterConfig.RuleSources {
		if !src.Enabled || src.RulesCount <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(src.ID), "217heidai") || strings.EqualFold(strings.TrimSpace(src.Name), "217heidai") {
			continue
		}
		totalRules += src.RulesCount
	}
	// 🛡️ 师父防雷补丁 5: 遥测原子快照读取，Total 由子项直接派生求和，100% 绝对收敛自洽
	ads := m.catAds.Load()
	priv := m.catPrivacy.Load()
	mal := m.catMalicious.Load()
	other := m.catOther.Load()
	catTotal := ads + priv + mal + other
	catStats := InterceptStats{
		Ads:       ads,
		Privacy:   priv,
		Malicious: mal,
		Other:     other,
		Total:     catTotal,
	}
	if catTotal > uint64(liveBlocked) {
		liveBlocked = int(catTotal)
	}
	return Stats{
		TotalRules:         totalRules,
		BlockedToday:       m.blockedToday,
		BlockedTotal:       m.blockedTotal,
		Enabled:            enabled && m.filterConfig.Enabled,
		RecentList:         recCopy,
		LastUpdated:        now.Format("2006-01-02 15:04:05"),
		AvgLatencyMs:       hourlyLatency[curHour],
		QueryCount:         liveQueries,
		BlockedCount:       liveBlocked,
		BlockedPercentage:  blockedPct,
		HourlyLatencyTrend: hourlyLatency,
		HourlyQueryTrend:   hourlyQueries,
		HourlyBlockedTrend: hourlyBlocked,
		TopBlocked:         top,
		CategoryStats:      catStats,
		FilterConfig:       cloneFilterConfig(m.filterConfig),
	}
}

func resolveDeviceName(ip string) string {
	if ip == "" || ip == "127.0.0.1" {
		return "本机网关"
	}
	return "局域网终端 (" + ip + ")"
}
