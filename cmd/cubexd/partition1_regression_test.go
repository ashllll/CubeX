package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/themes"
)

func TestDeleteTheme_EmptyIDReturns400(t *testing.T) {
	srv := newTestServerWithDir(t)
	tm, err := themes.NewManagerFromWorkDir(srv.workDir)
	if err != nil {
		t.Fatal(err)
	}
	srv.themeMgr = tm
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/themes/", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty theme id DELETE, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestScrubIRForDiagnostics_DoesNotMutateOriginalAndRedactsAllSecrets(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Network.ClashSecret = "super-clash-secret"
	ir.Subscriptions = []schema.Subscription{
		{ID: "s1", Name: "ProviderA", URL: "https://example.com/sub?token=abc123"},
	}
	ir.Proxies = []schema.ProxyNode{
		{
			Name:     "WG-Node",
			Type:     "wireguard",
			Server:   "wg.example.com",
			Port:     51820,
			Password: "node-password",
			UUID:     "11111111-2222-3333-4444-555555555555",
			RawConfig: map[string]any{
				"private-key":   "priv-key-secret",
				"preshared-key": "psk-secret",
				"auth_str":      "hy-auth",
				"obfs-password": "obfs-secret",
				"reality-opts": map[string]any{
					"short-id":   "deadbeef",
					"public-key": "pub-key-keep",
				},
				"sni": "cdn.example.com",
			},
		},
	}

	scrubbed := scrubIRForDiagnostics(ir)
	// Original must remain untouched
	if ir.Network.ClashSecret != "super-clash-secret" ||
		ir.Subscriptions[0].URL != "https://example.com/sub?token=abc123" ||
		ir.Proxies[0].Password != "node-password" ||
		ir.Proxies[0].UUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatal("scrubIRForDiagnostics mutated original IR")
	}

	b, err := json.Marshal(scrubbed)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, secret := range []string{
		"super-clash-secret",
		"token=abc123",
		"node-password",
		"11111111-2222-3333-4444-555555555555",
		"priv-key-secret",
		"psk-secret",
		"hy-auth",
		"obfs-secret",
		"deadbeef",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked in scrubbed diagnostic IR", secret)
		}
	}
	if !strings.Contains(out, "pub-key-keep") || !strings.Contains(out, "cdn.example.com") {
		t.Error("non-sensitive fields should remain intact in scrubbed IR")
	}
}

func TestCommitConfirm_PreservesOriginalBaselineAcrossNestedBegin(t *testing.T) {
	mgr := NewCommitConfirmManager(t.TempDir(), nil, func() (bool, string) { return true, "ok" })
	defer mgr.Close()

	orig := []byte(`{"meta":{"proxy_mode":"rule"}}`)
	intermediate := []byte(`{"meta":{"proxy_mode":"global"}}`)

	st1 := mgr.Begin("step1", "ir_only", "", orig, 10*time.Second)
	if st1.State != CommitStatePendingConfirm {
		t.Fatalf("expected pending_confirm, got %s", st1.State)
	}
	st2 := mgr.Begin("step2", "ir_only", "", intermediate, 10*time.Second)
	if st2.State != CommitStatePendingConfirm {
		t.Fatalf("expected pending_confirm, got %s", st2.State)
	}

	mgr.mu.Lock()
	gotSnap := string(mgr.tx.IRSnapshotJSON)
	mgr.mu.Unlock()
	if gotSnap != string(orig) {
		t.Fatalf("expected original IR baseline %s preserved, got %s", orig, gotSnap)
	}
}

func TestRecordTrafficSample_MonthRolloverArchivesPreviousTotals(t *testing.T) {
	srv := newTestServerWithDir(t)
	prevMonth := "2020-01"
	srv.trafficMu.Lock()
	srv.trafficMonth = prevMonth
	srv.monthOutboundBytes = 123456
	srv.monthInboundBytes = 654321
	srv.lastCoreOutboundBytes = 1000
	srv.lastCoreInboundBytes = 2000
	srv.trafficMu.Unlock()

	out, in := srv.recordTrafficSample(50, 80)
	if out != 0 || in != 0 {
		t.Fatalf("expected zeroed counters after rollover, got out=%d in=%d", out, in)
	}
	archPath := filepath.Join(srv.dataDir(), fmt.Sprintf("traffic_archive_%s.json", prevMonth))
	raw, err := os.ReadFile(archPath)
	if err != nil {
		t.Fatalf("expected archive file %s: %v", archPath, err)
	}
	var archived TrafficMonthState
	if err := json.Unmarshal(raw, &archived); err != nil {
		t.Fatal(err)
	}
	if archived.YearMonth != prevMonth || archived.OutboundBytes != 123456 || archived.InboundBytes != 654321 {
		t.Fatalf("unexpected archived totals: %+v", archived)
	}
}

func TestIsBlockedProbeIP_BlocksInternalAndAllowsPublicDocIP(t *testing.T) {
	blocked := []net.IP{
		net.IPv4(127, 0, 0, 1),
		net.IPv4(10, 0, 0, 1),
		net.IPv4(172, 16, 0, 1),
		net.IPv4(192, 168, 1, 1),
		net.IPv4(169, 254, 169, 254),
		net.IPv4(100, 64, 0, 1),
		net.IPv4(198, 18, 0, 1),
		net.IPv4(0, 0, 0, 0),
		net.IPv4(224, 0, 0, 1),
		net.ParseIP("fd00::1"),
		net.ParseIP("fe80::1"),
		net.ParseIP("::1"),
	}
	for _, ip := range blocked {
		if !isBlockedProbeIP(ip) {
			t.Errorf("expected IP %s to be blocked", ip)
		}
	}
	allowed := []net.IP{
		net.ParseIP("192.0.2.10"),
		net.ParseIP("203.0.113.20"),
		net.ParseIP("2001:db8::1"),
	}
	for _, ip := range allowed {
		if isBlockedProbeIP(ip) {
			t.Errorf("expected public/doc IP %s to be allowed", ip)
		}
	}
}

func TestHandleSystemLatency_BlocksMetadataAndLoopback(t *testing.T) {
	srv := newTestServerWithDir(t)
	// Direct URL pointing to cloud metadata or loopback must not return target_ok=true
	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:2026/healthz",
		"http://100.64.0.1/",
		"http://198.18.0.1/",
		"http://[fd00::1]/",
	} {
		if _, ok := isSafePublicProbeURL(target); ok {
			t.Errorf("expected %s to be rejected by isSafePublicProbeURL", target)
		}
	}
	rec := httptest.NewRecorder()
	srv.handleSystemLatency(rec, httptest.NewRequest(http.MethodGet, "/api/v1/system/latency?id=direct&url=http://169.254.169.254/latest/meta-data/", nil))
	if strings.Contains(rec.Body.String(), `"target_ok":true`) {
		t.Fatalf("metadata probe must not succeed: %s", rec.Body.String())
	}
}

func TestHandleProxyReadOnlyGET_DoesNotMutateTriangleAndCapsIPCache(t *testing.T) {
	srv := newTestServerWithDir(t)
	srv.triangleEngine = probe.NewTriangleEngine(0.40, 0.30, 0.30)
	srv.delayCache = map[string]delayCacheEntry{
		"Test-Node-1": {result: NodeDelayResult{Delay: 42}, testedAt: time.Now()},
	}

	// GET /api/v1/config/proxies/triangle-scores must not record latency samples
	rec1 := httptest.NewRecorder()
	srv.handleProxyTriangleScores(rec1, httptest.NewRequest(http.MethodGet, "/api/v1/config/proxies/triangle-scores?node=Test-Node-1", nil))
	if got := srv.triangleEngine.GetNodeScore("Test-Node-1").DelayCount; got != 0 {
		t.Fatalf("read-only GET triangle-scores mutated engine: DelayCount=%d", got)
	}

	// GET /api/v1/config/proxies/ip-perspective must not record latency samples
	ipPerspectiveMu.Lock()
	ipPerspectiveCache = make(map[string]ipPerspectiveEntry)
	ipPerspectiveMu.Unlock()

	rec2 := httptest.NewRecorder()
	srv.handleProxyIPPerspective(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/config/proxies/ip-perspective?node=Test-Node-1&refresh=1", nil))
	if got := srv.triangleEngine.GetNodeScore("Test-Node-1").DelayCount; got != 0 {
		t.Fatalf("read-only GET ip-perspective mutated engine: DelayCount=%d", got)
	}

	// Cache cap <= 256 entries
	for i := 0; i < maxIPPerspectiveCacheEntries+20; i++ {
		name := fmt.Sprintf("HK-Cap-%d", i)
		rec := httptest.NewRecorder()
		srv.handleProxyIPPerspective(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config/proxies/ip-perspective?node="+name, nil))
	}
	ipPerspectiveMu.RLock()
	cacheLen := len(ipPerspectiveCache)
	ipPerspectiveMu.RUnlock()
	if cacheLen > maxIPPerspectiveCacheEntries {
		t.Fatalf("ipPerspectiveCache exceeded cap %d: got %d", maxIPPerspectiveCacheEntries, cacheLen)
	}
}

func TestHandleSubEdit_PreservesAutoUpdateWhenURLChanges(t *testing.T) {
	mockSub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ss://YWVzLTI1Ni1nY206cGFzcw==@node.example.com:8388#HK-New"))
	}))
	defer mockSub.Close()

	srv := newTestServerWithDir(t)
	srv.allowPrivateSubTargets = true
	autoFalse := false
	ir := srv.engMgr.GetIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "sub-edit-1", Name: "ProvA", URL: "http://127.0.0.1:1/old", Enabled: true, AutoUpdate: &autoFalse},
	}
	if err := srv.applyConfigIR(ir); err != nil {
		t.Fatal(err)
	}

	body := fmt.Sprintf(`{"id":"sub-edit-1","name":"ProvA-Updated","url":%q,"auto_update":false}`, mockSub.URL)
	rec := httptest.NewRecorder()
	srv.handleSubEdit(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/subscriptions/edit", strings.NewReader(body)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("handleSubEdit failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	afterIR := srv.engMgr.GetIR()
	if len(afterIR.Subscriptions) != 1 {
		t.Fatalf("expected 1 subscription, got %d", len(afterIR.Subscriptions))
	}
	if afterIR.Subscriptions[0].IsAutoUpdateEnabled() {
		t.Fatalf("expected auto_update=false preserved when URL changed")
	}
}

func TestShouldUseLiveUpgradeDirectly_RequiresStagedNextBinary(t *testing.T) {
	srv := newTestServerWithDir(t)
	srv.rosMgr = ros.NewManager(srv.workDir)
	defer srv.rosMgr.Close()
	srv.liveUpgrade = func() error { return nil }

	if srv.shouldUseLiveUpgradeDirectly() {
		t.Fatal("expected shouldUseLiveUpgradeDirectly=false when cubexd.next does not exist")
	}
	binDir := filepath.Join(srv.workDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "cubexd.next"), []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if !srv.shouldUseLiveUpgradeDirectly() {
		t.Fatal("expected shouldUseLiveUpgradeDirectly=true when cubexd.next exists")
	}
}

func TestResolveListenPort(t *testing.T) {
	s := &Server{listenAddr: "0.0.0.0:3030"}
	if got := s.resolveListenPort(); got != 3030 {
		t.Fatalf("expected 3030, got %d", got)
	}
	s.listenAddr = "[::]:4040"
	if got := s.resolveListenPort(); got != 4040 {
		t.Fatalf("expected 4040, got %d", got)
	}
	s.listenAddr = ""
	if got := s.resolveListenPort(); got != 2026 {
		t.Fatalf("expected fallback 2026, got %d", got)
	}
}
