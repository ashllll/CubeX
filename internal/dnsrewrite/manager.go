package dnsrewrite

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// Config represents the persisted DNS rewrite configuration.
type Config struct {
	Enabled bool                    `json:"enabled"`
	Rules   []schema.DNSRewriteRule `json:"rules"`
}

// Manager manages domain alias (CNAME) and static IP (A) rewrites.
type Manager struct {
	mu       sync.RWMutex
	filePath string
	cfg      Config
}

// DefaultConfig returns the production defaults (Google Play fix included).
func DefaultConfig() Config {
	return Config{
		Enabled: true,
		Rules: []schema.DNSRewriteRule{
			{
				ID:        "rw_google_play_services",
				Domain:    "services.googleapis.cn",
				Type:      schema.DNSRewriteTypeCNAME,
				Target:    "services.googleapis.com",
				Comment:   "解决 Google Play 无法下载 App 问题 (0% 卡顿)",
				Enabled:   true,
				CreatedAt: "2026-10-22T00:00:00Z",
			},
			{
				ID:        "rw_google_developers",
				Domain:    "developers.google.cn",
				Type:      schema.DNSRewriteTypeCNAME,
				Target:    "developers.google.com",
				Comment:   "重定向至 Google 开发者海外官方全功能域",
				Enabled:   true,
				CreatedAt: "2026-10-22T00:00:00Z",
			},
			{
				ID:        "rw_example_a_record",
				Domain:    "nas.lan",
				Type:      schema.DNSRewriteTypeA,
				Target:    "192.0.2.100",
				Comment:   "局域网 A 记录静态映射示例 (如将自定义域名直连私有 NAS 或服务器)",
				Enabled:   false,
				CreatedAt: "2026-10-25T00:00:00Z",
			},
		},
	}
}

// NewManager creates a new DNS Rewrite manager with persistent disk storage.
func NewManager(workDir string) *Manager {
	dir := config.ResolveStorageLayout(workDir).DataDir
	_ = os.MkdirAll(dir, 0755)
	p := filepath.Join(dir, "dns_rewrite.json")
	m := &Manager{
		filePath: p,
		cfg:      DefaultConfig(),
	}
	m.loadLocked()
	return m
}

func (m *Manager) loadLocked() {
	if _, err := os.Stat(m.filePath); os.IsNotExist(err) {
		_ = m.saveLocked()
		return
	}
	data, err := os.ReadFile(m.filePath)
	if err != nil {
		return
	}
	var loaded Config
	if err := json.Unmarshal(data, &loaded); err == nil {
		if loaded.Rules == nil {
			loaded.Rules = []schema.DNSRewriteRule{}
		}
		m.cfg = loaded
	}
}

func (m *Manager) saveLocked() error {
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	return schema.WriteFileAtomicSecure(m.filePath, data)
}

// GetConfig returns a deep copy of the DNS rewrite configuration.
func (m *Manager) GetConfig() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	copied := Config{
		Enabled: m.cfg.Enabled,
		Rules:   make([]schema.DNSRewriteRule, len(m.cfg.Rules)),
	}
	copy(copied.Rules, m.cfg.Rules)
	return copied
}

func (m *Manager) saveCandidateLocked(candidate Config) error {
	data, err := json.MarshalIndent(candidate, "", "  ")
	if err != nil {
		return err
	}
	if err := schema.WriteFileAtomicSecure(m.filePath, data); err != nil {
		return err
	}
	m.cfg = candidate
	return nil
}

// SaveConfig updates and saves the DNS rewrite configuration atomically.
func (m *Manager) SaveConfig(cfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveCandidateLocked(cfg)
}

// ReloadFromDisk reloads dns_rewrite.json from disk into memory.
func (m *Manager) ReloadFromDisk() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
}

// IsEnabled returns true if DNS rewriting is globally active.
func (m *Manager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Enabled
}

// SetEnabled toggles the global DNS rewrite engine.
func (m *Manager) SetEnabled(enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cand := m.cfg
	cand.Enabled = enabled
	return m.saveCandidateLocked(cand)
}

// GetAllRules returns all configured rewrite rules.
func (m *Manager) GetAllRules() []schema.DNSRewriteRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]schema.DNSRewriteRule, len(m.cfg.Rules))
	copy(res, m.cfg.Rules)
	return res
}

// GetActiveRules returns only enabled rewrite rules when global switch is ON.
func (m *Manager) GetActiveRules() []schema.DNSRewriteRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.cfg.Enabled {
		return nil
	}
	var res []schema.DNSRewriteRule
	for _, r := range m.cfg.Rules {
		if r.Enabled && r.Domain != "" && r.Target != "" {
			res = append(res, r)
		}
	}
	return res
}

func normalizeAndValidateRule(domain string, rType schema.DNSRewriteType, target, comment string) (string, schema.DNSRewriteType, string, string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	target = strings.TrimSpace(target)
	comment = strings.TrimSpace(comment)
	if domain == "" || target == "" {
		return "", "", "", "", fmt.Errorf("domain and target cannot be empty")
	}
	normType := schema.DNSRewriteType(strings.ToUpper(strings.TrimSpace(string(rType))))
	switch normType {
	case "":
		if ip := net.ParseIP(target); ip != nil {
			if ip.To4() != nil {
				normType = schema.DNSRewriteTypeA
			} else {
				normType = schema.DNSRewriteTypeAAAA
			}
		} else {
			normType = schema.DNSRewriteTypeCNAME
		}
	case schema.DNSRewriteTypeA:
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil {
			return "", "", "", "", fmt.Errorf("invalid IPv4 address for A record: %s", target)
		}
	case schema.DNSRewriteTypeAAAA:
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() != nil {
			return "", "", "", "", fmt.Errorf("invalid IPv6 address for AAAA record: %s", target)
		}
	case schema.DNSRewriteTypeCNAME:
		// Domain alias target
	default:
		return "", "", "", "", fmt.Errorf("unsupported DNS rewrite type: %s", rType)
	}
	return domain, normType, target, comment, nil
}

// AddRule creates a new rewrite rule.
func (m *Manager) AddRule(domain string, rType schema.DNSRewriteType, target, comment string) (*schema.DNSRewriteRule, error) {
	var err error
	domain, rType, target, comment, err = normalizeAndValidateRule(domain, rType, target, comment)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Check duplicates
	for _, r := range m.cfg.Rules {
		if strings.EqualFold(r.Domain, domain) {
			return nil, fmt.Errorf("rewrite rule for domain %s already exists", domain)
		}
	}
	newRule := schema.DNSRewriteRule{
		ID:        fmt.Sprintf("rw_%d", time.Now().UnixNano()),
		Domain:    domain,
		Type:      rType,
		Target:    target,
		Comment:   comment,
		Enabled:   true,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	cand := Config{Enabled: m.cfg.Enabled, Rules: append(append([]schema.DNSRewriteRule(nil), m.cfg.Rules...), newRule)}
	if err := m.saveCandidateLocked(cand); err != nil {
		return nil, err
	}
	return &newRule, nil
}

// UpdateRule updates an existing rewrite rule.
func (m *Manager) UpdateRule(id, domain string, rType schema.DNSRewriteType, target, comment string, enabled bool) error {
	var err error
	domain, rType, target, comment, err = normalizeAndValidateRule(domain, rType, target, comment)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cand := Config{Enabled: m.cfg.Enabled, Rules: append([]schema.DNSRewriteRule(nil), m.cfg.Rules...)}
	found := false
	for i := range cand.Rules {
		if cand.Rules[i].ID == id {
			// Check domain collision with other rules
			for j := range cand.Rules {
				if j != i && strings.EqualFold(cand.Rules[j].Domain, domain) {
					return fmt.Errorf("another rule for domain %s already exists", domain)
				}
			}
			cand.Rules[i].Domain = domain
			cand.Rules[i].Type = rType
			cand.Rules[i].Target = target
			cand.Rules[i].Comment = comment
			cand.Rules[i].Enabled = enabled
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("rule %s not found", id)
	}
	return m.saveCandidateLocked(cand)
}

// DeleteRule removes a rewrite rule by ID.
func (m *Manager) DeleteRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, r := range m.cfg.Rules {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("rule %s not found", id)
	}
	rules := append([]schema.DNSRewriteRule(nil), m.cfg.Rules...)
	cand := Config{Enabled: m.cfg.Enabled, Rules: append(rules[:idx], rules[idx+1:]...)}
	return m.saveCandidateLocked(cand)
}

// ToggleRule enables or disables a single rewrite rule.
func (m *Manager) ToggleRule(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cand := Config{Enabled: m.cfg.Enabled, Rules: append([]schema.DNSRewriteRule(nil), m.cfg.Rules...)}
	found := false
	for i := range cand.Rules {
		if cand.Rules[i].ID == id {
			cand.Rules[i].Enabled = enabled
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("rule %s not found", id)
	}
	return m.saveCandidateLocked(cand)
}

// ResetDefaults restores the default Google Play rules.
func (m *Manager) ResetDefaults() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveCandidateLocked(DefaultConfig())
}
