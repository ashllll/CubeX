package adblock

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRuleSourceSSRFBlocksPrivateCGNATFakeIPMulticastAndULA(t *testing.T) {
	blocked := []net.IP{
		net.IPv4(192, 168, 1, 10),
		net.IPv4(10, 2, 3, 4),
		net.IPv4(172, 20, 1, 1),
		net.IPv4(100, 64, 0, 1),
		net.IPv4(198, 18, 0, 1),
		net.IPv4(224, 0, 0, 1),
		net.IPv4(127, 0, 0, 1),
		net.IPv4(169, 254, 1, 1),
		net.IPv4(0, 0, 0, 0),
		net.ParseIP("fd12:3456::1"),
	}
	for _, ip := range blocked {
		if !isBlockedRuleSourceIP(ip) {
			t.Fatalf("expected isBlockedRuleSourceIP(%s) true", ip)
		}
		raw := "http://" + net.JoinHostPort(ip.String(), "80") + "/rules.txt"
		if err := validateRuleSourceURL(raw, false); err == nil {
			t.Fatalf("expected private rule source URL %s blocked", raw)
		}
	}
	if isBlockedRuleSourceIP(net.IPv4(198, 51, 100, 10)) {
		t.Fatal("public TEST-NET IP must not be blocked")
	}
	for _, ip := range []net.IP{net.IPv4(10, 2, 3, 4), net.IPv4(100, 64, 0, 1), net.ParseIP("fd12:3456::1")} {
		dial := createSafeRuleSourceDialer(false, nil, func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{ip}, nil
		})
		_, err := dial(context.Background(), "tcp", "example.test:80")
		if err == nil || !errors.Is(err, errBlockedRuleSourceTarget) {
			t.Fatalf("expected resolved %s blocked by dialer, got err=%v", ip, err)
		}
	}
	t.Setenv("CUBEX_ALLOW_PRIVATE_RULE_SOURCES", "1")
	raw := "http://" + net.JoinHostPort(net.IPv4(10, 2, 3, 4).String(), "80") + "/rules.txt"
	if err := validateRuleSourceURL(raw, false); err != nil {
		t.Fatalf("env override should allow private rule source: %v", err)
	}
	u, _ := url.Parse(raw)
	if u == nil {
		t.Fatal("invalid test URL")
	}
}

func TestGetFilterConfigAndStatsDeepCopySlices(t *testing.T) {
	m := NewManager("http://example.invalid:9090")
	m.lastCheck = time.Now()
	cfg := m.GetFilterConfig()
	if len(cfg.RuleSources) == 0 || len(cfg.WhitelistDomains) == 0 {
		t.Fatal("expected default sources and whitelist")
	}
	cfg.RuleSources[0].Name = "mutated"
	cfg.WhitelistDomains[0] = "mutated.example"
	if m.filterConfig.RuleSources[0].Name == "mutated" || m.filterConfig.WhitelistDomains[0] == "mutated.example" {
		t.Fatal("GetFilterConfig must deep-copy slices")
	}
	st := m.GetStats(false, 0)
	st.FilterConfig.RuleSources[0].Name = "mutated-stats"
	st.FilterConfig.WhitelistDomains[0] = "mutated-stats.example"
	if m.filterConfig.RuleSources[0].Name == "mutated-stats" || m.filterConfig.WhitelistDomains[0] == "mutated-stats.example" {
		t.Fatal("GetStats FilterConfig must deep-copy slices")
	}
}

func TestGetStatsDoesNotDoubleCountBuiltin217heidai(t *testing.T) {
	m := NewManager("http://example.invalid:9090")
	m.lastCheck = time.Now()
	m.SetCachedRules(226026)
	stats := m.GetStats(true, 0)
	if stats.TotalRules != 226026 {
		t.Fatalf("built-in 217heidai must not be double counted: got %d, want 226026", stats.TotalRules)
	}
	m.mu.Lock()
	m.filterConfig.RuleSources = append(m.filterConfig.RuleSources, RuleSource{ID: "custom", Name: "custom", Enabled: true, RulesCount: 50})
	m.mu.Unlock()
	stats = m.GetStats(true, 0)
	if stats.TotalRules != 226076 {
		t.Fatalf("custom source should be added once: got %d, want 226076", stats.TotalRules)
	}
}

func TestGetStatsAndRecordBlockedRollDailyCounters(t *testing.T) {
	m := NewManager("http://example.invalid:9090")
	m.lastCheck = time.Now()
	m.statsDate = "2000-01-01"
	m.blockedToday = 7
	m.blockedCount = 5
	m.queryCount = 6
	m.catAds.Store(3)
	m.RecordBlocked("ads.example", "198.51.100.10", "ads_domain")
	stats := m.GetStats(true, 0)
	if stats.BlockedToday != 1 {
		t.Fatalf("BlockedToday after rollover = %d, want 1", stats.BlockedToday)
	}
	if stats.QueryCount != 1 {
		t.Fatalf("QueryCount after rollover = %d, want 1", stats.QueryCount)
	}
	if stats.CategoryStats.Ads != 1 {
		t.Fatalf("daily category counter after rollover = %d, want 1", stats.CategoryStats.Ads)
	}
	if m.statsDate != time.Now().Format("2006-01-02") {
		t.Fatalf("statsDate not updated: %q", m.statsDate)
	}
	m2 := NewManager("http://example.invalid:9090")
	m2.lastCheck = time.Now()
	m2.statsDate = "2000-01-01"
	m2.blockedToday = 9
	m2.blockedCount = 8
	stats2 := m2.GetStats(true, 0)
	if stats2.BlockedToday != 0 || stats2.BlockedCount != 0 {
		t.Fatalf("expected GetStats rollover reset, got today=%d count=%d", stats2.BlockedToday, stats2.BlockedCount)
	}
}

func TestAutoUpdateScheduleHonorsIntervalDays(t *testing.T) {
	m := NewManager("http://example.invalid:9090")
	cfg := AutoUpdateConfig{Enabled: true, IntervalDays: 3, UpdateTime: "06:00"}
	day := func(month time.Month, d, hour, min int) time.Time {
		return time.Date(2026, month, d, hour, min, 0, 0, time.Local)
	}
	if !m.autoUpdateDue(cfg, day(12, 31, 6, 0)) {
		t.Fatal("first scheduled run at exact time should be due")
	}
	if m.autoUpdateDue(cfg, day(12, 31, 5, 59)) {
		t.Fatal("must not be due before scheduled time")
	}
	m.lastAutoUpdateDate = "2026-12-30"
	if m.autoUpdateDue(cfg, day(12, 31, 6, 0)) {
		t.Fatal("must wait for IntervalDays=3")
	}
	m.lastAutoUpdateDate = "2026-12-28"
	if !m.autoUpdateDue(cfg, day(12, 31, 6, 1)) {
		t.Fatal("should be due after 3 elapsed days")
	}
	m.lastAutoUpdateDate = "2026-12-31"
	if m.autoUpdateDue(cfg, day(12, 31, 7, 0)) {
		t.Fatal("must fire only once per scheduled day")
	}
	cfg.IntervalDays = 0
	m.lastAutoUpdateDate = "2026-12-30"
	if !m.autoUpdateDue(cfg, day(12, 31, 6, 0)) {
		t.Fatal("IntervalDays<=0 must default to 1")
	}
	if m.autoUpdateDue(AutoUpdateConfig{Enabled: false, IntervalDays: 1, UpdateTime: "06:00"}, day(12, 31, 6, 0)) {
		t.Fatal("disabled auto-update must never be due")
	}
	if strings.TrimSpace(m.lastAutoUpdateDate) == "" {
		t.Fatal("lastAutoUpdateDate should remain inspectable")
	}
}

func TestFetchLiveRuleCountHotRebindEndpointAndEmptyBoundary(t *testing.T) {
	var oldMu, newMu sync.Mutex
	var oldAuths, newAuths []string

	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oldMu.Lock()
		oldAuths = append(oldAuths, r.Header.Get("Authorization"))
		oldMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providers": map[string]any{"ads": map[string]any{"ruleCount": 101}},
		})
	}))
	defer oldSrv.Close()

	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		newMu.Lock()
		newAuths = append(newAuths, r.Header.Get("Authorization"))
		newMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providers": map[string]any{"ads": map[string]any{"ruleCount": 202}},
		})
	}))
	defer newSrv.Close()

	curBase, curSecret := oldSrv.URL, "secret-v1"
	m := NewManager(oldSrv.URL)
	m.SetClashEndpointProvider(func() (string, string) {
		return curBase, curSecret
	})

	if cnt := m.FetchLiveRuleCount(); cnt != 101 {
		t.Fatalf("phase1 count = %d, want 101", cnt)
	}

	// Hot-rebind to newSrv with new secret.
	oldMu.Lock()
	oldAuths = nil
	oldMu.Unlock()
	curBase, curSecret = strings.TrimPrefix(newSrv.URL, "http://")+"/", "secret-v2"

	if cnt := m.FetchLiveRuleCount(); cnt != 202 {
		t.Fatalf("phase2 count = %d, want 202", cnt)
	}

	// Empty base from provider must NOT fall back to stale startup mihomoAPI.
	curBase, curSecret = "", "secret-v3"
	if cnt := m.FetchLiveRuleCount(); cnt != 202 {
		t.Fatalf("phase3 cached count = %d, want 202", cnt)
	}

	oldMu.Lock()
	leaked := append([]string(nil), oldAuths...)
	oldMu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("oldSrv received auth headers after rebind: %v", leaked)
	}

	newMu.Lock()
	gotNew := append([]string(nil), newAuths...)
	newMu.Unlock()
	if len(gotNew) != 1 || gotNew[0] != "Bearer secret-v2" {
		t.Fatalf("unexpected newSrv auths: %v", gotNew)
	}
}
