package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/adblock"
	"github.com/zyeyefyass/CubeX/internal/clashapi"
	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/diagnostics"
	"github.com/zyeyefyass/CubeX/internal/dnsrewrite"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestSyncDNSRewritesOnBoot_PreservesConfigIRWhenFileIsStale(t *testing.T) {
	dir := t.TempDir()
	rwMgr := dnsrewrite.NewManager(dir)
	// Seed a stale/empty dns_rewrite.json on disk.
	if err := rwMgr.SaveConfig(dnsrewrite.Config{Enabled: true, Rules: []schema.DNSRewriteRule{}}); err != nil {
		t.Fatal(err)
	}
	ir := schema.NewDefaultIR()
	ir.DNSRewriteEnabled = true
	ir.DNSRewrites = []schema.DNSRewriteRule{
		{ID: "rw1", Domain: "app.example.com", Type: schema.DNSRewriteTypeA, Target: "192.0.2.10", Enabled: true},
	}

	syncDNSRewritesOnBoot(ir, rwMgr)

	if len(ir.DNSRewrites) != 1 || ir.DNSRewrites[0].Domain != "app.example.com" {
		t.Fatalf("expected cfgIR.DNSRewrites preserved during cold boot, got %+v", ir.DNSRewrites)
	}
	reloaded := rwMgr.GetConfig()
	if len(reloaded.Rules) != 1 || reloaded.Rules[0].Domain != "app.example.com" {
		t.Fatalf("expected stale dns_rewrite.json migrated from cfgIR, got %+v", reloaded.Rules)
	}
}

func TestApplyUserOverrides_ManagerAuthoritativeAndPUTPreservesForceGroupRules(t *testing.T) {
	dir := t.TempDir()
	ir := schema.NewDefaultIR()
	engMgr := engine.NewManager(dir, ir)
	uoMgr := compiler.NewUserOverrideManager(dir)
	if err := uoMgr.UpdateSpec(compiler.UserOverrideSpec{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN-SUFFIX", Pattern: "service.example.com", Group: "AI"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		workDir:         dir,
		engMgr:          engMgr,
		userOverrideMgr: uoMgr,
		dnsRewriteMgr:   dnsrewrite.NewManager(dir),
		logBuffer:       NewRingLogBuffer(32),
	}

	// 1. Stale IR with empty UserOverrides must NOT wipe manager's force_group_rules.
	staleIR := engMgr.GetIR()
	staleIR.UserOverrides = &schema.UserOverrideRules{}
	if err := srv.applyConfigIR(staleIR); err != nil {
		t.Fatalf("applyConfigIR failed: %v", err)
	}
	afterStale := uoMgr.GetSpec()
	if len(afterStale.ForceGroupRules) != 1 || afterStale.ForceGroupRules[0].Pattern != "service.example.com" {
		t.Fatalf("stale IR wiped force_group_rules: %+v", afterStale.ForceGroupRules)
	}

	// 2. Legacy PUT /api/v1/config/ir omitting force_group_rules must preserve it.
	putMap := map[string]any{}
	staleBytes, _ := json.Marshal(staleIR)
	_ = json.Unmarshal(staleBytes, &putMap)
	putMap["user_overrides"] = map[string]any{"force_direct_domains": []string{"direct.example.com"}}
	bodyBytes, _ := json.Marshal(putMap)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/config/ir", bytes.NewReader(bodyBytes))
	rec := httptest.NewRecorder()
	srv.handleConfigIR(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/config/ir failed: %d %s", rec.Code, rec.Body.String())
	}
	afterPut := uoMgr.GetSpec()
	if len(afterPut.ForceGroupRules) != 1 || afterPut.ForceGroupRules[0].Pattern != "service.example.com" {
		t.Fatalf("legacy PUT wiped force_group_rules: %+v", afterPut.ForceGroupRules)
	}
}

func TestHandleRuleOverrides_ConcurrentAndNullClear(t *testing.T) {
	dir := t.TempDir()
	engMgr := engine.NewManager(dir, schema.NewDefaultIR())
	srv := &Server{
		workDir:         dir,
		engMgr:          engMgr,
		userOverrideMgr: compiler.NewUserOverrideManager(dir),
		logBuffer:       NewRingLogBuffer(32),
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload, _ := json.Marshal(map[string]any{
				"force_direct_domains": []string{"d.example.com"},
			})
			if idx%2 == 0 {
				payload, _ = json.Marshal(map[string]any{
					"force_proxy_domains": []string{"p.example.com"},
				})
			}
			rec := httptest.NewRecorder()
			srv.handleRuleOverrides(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rules/overrides", bytes.NewReader(payload)))
			if rec.Code != http.StatusOK {
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}(i)
	}
	wg.Wait()
	spec := srv.userOverrideMgr.GetSpec()
	if len(spec.ForceDirectDomains) != 1 || len(spec.ForceProxyDomains) != 1 {
		t.Fatalf("lost concurrent override update: %+v", spec)
	}
	// Explicit null clears field.
	rec := httptest.NewRecorder()
	srv.handleRuleOverrides(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rules/overrides", bytes.NewBufferString(`{"force_proxy_domains":null}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("null clear failed: %d %s", rec.Code, rec.Body.String())
	}
	if len(srv.userOverrideMgr.GetSpec().ForceProxyDomains) != 0 {
		t.Fatalf("expected explicit null to clear force_proxy_domains, got %+v", srv.userOverrideMgr.GetSpec().ForceProxyDomains)
	}
	// Let detached reload goroutines drain before t.TempDir cleanup.
	time.Sleep(150 * time.Millisecond)
}

func TestRecoveryMiddleware_DoesNotLeakPanicDetails(t *testing.T) {
	handler := recoveryMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("sensitive internal stack secret")
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "sensitive internal stack secret") {
		t.Fatalf("panic detail leaked in response: %s", rec.Body.String())
	}
}

func TestAuthHardening_PBKDF2RateLimitLoopbackSecureOrigin(t *testing.T) {
	dir := t.TempDir()
	authMgr := NewConsoleAuthManager(dir)
	srv := &Server{authMgr: authMgr}

	// 1. Non-loopback bootstrap when disabled must be forbidden.
	reqLAN := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", bytes.NewBufferString(`{"new_password":"strongpass"}`))
	reqLAN.RemoteAddr = "192.0.2.50:12345"
	recLAN := httptest.NewRecorder()
	srv.handleAuthPassword(recLAN, reqLAN)
	if recLAN.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback password bootstrap, got %d", recLAN.Code)
	}

	// 2. Legacy SHA-256 hash verifies and transparently upgrades to PBKDF2-SHA256 on login.
	legacySalt := "00112233445566778899aabbccddeeff"
	legacyJSON, _ := json.Marshal(consoleAuthConfig{
		Enabled:      true,
		Salt:         legacySalt,
		PasswordHash: hashLegacySHA256Password(legacySalt, "oldsecret"),
	})
	authPath := filepath.Join(dir, "data", "console-auth.json")
	if err := os.MkdirAll(filepath.Dir(authPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authPath, legacyJSON, 0600); err != nil {
		t.Fatal(err)
	}
	authMgr.load()
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"password":"oldsecret"}`))
	loginReq.RemoteAddr = "127.0.0.1:4567"
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginRec := httptest.NewRecorder()
	srv.handleAuthLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected legacy login ok, got %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].Secure {
		t.Fatalf("expected Secure cookie on HTTPS request, got %+v", cookies)
	}
	if !strings.HasPrefix(authMgr.cfg.PasswordHash, consolePBKDF2Prefix) {
		t.Fatalf("expected legacy SHA-256 hash upgraded to PBKDF2, got %q", authMgr.cfg.PasswordHash)
	}

	// 3. Per-IP login rate limiting locks out after 5 failures.
	for i := 0; i < authMaxFailedAttempts; i++ {
		badReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"password":"wrong"}`))
		badReq.RemoteAddr = "198.51.100.77:9999"
		badRec := httptest.NewRecorder()
		srv.handleAuthLogin(badRec, badReq)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, badRec.Code)
		}
	}
	lockReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"password":"oldsecret"}`))
	lockReq.RemoteAddr = "198.51.100.77:9999"
	lockRec := httptest.NewRecorder()
	srv.handleAuthLogin(lockRec, lockReq)
	if lockRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failed attempts, got %d", lockRec.Code)
	}

	// 4. isTrustedOrigin must NOT trust arbitrary Origin echoing attacker Host.
	if isTrustedOrigin("https://evil.example.com", "evil.example.com") {
		t.Fatalf("isTrustedOrigin blindly trusted attacker-controlled Host header")
	}
	if !isTrustedOrigin("http://127.0.0.1:2026", "127.0.0.1:2026") {
		t.Fatalf("expected loopback origin trusted")
	}
}

func TestClashSecretBearerPropagation(t *testing.T) {
	var seenAuths []string
	var mu sync.Mutex
	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuths = append(seenAuths, r.URL.Path+"="+r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.Path {
		case "/providers/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{"ads": map[string]any{"ruleCount": 123}}})
		case "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []any{}})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockClash.Close()

	// Dynamic SecretProvider updates on rotation.
	curSecret := "secret-v1"
	provider := func() string { return curSecret }

	c := clashapi.NewClient(mockClash.URL, "stale-boot-secret", nil)
	c.SecretProvider = provider
	if _, err := c.GetConnections(t.Context()); err != nil {
		t.Fatalf("GetConnections failed: %v", err)
	}
	curSecret = "secret-v2"
	if _, err := c.GetConnections(t.Context()); err != nil {
		t.Fatalf("GetConnections v2 failed: %v", err)
	}

	// adblock manager uses SecretProvider.
	adMgr := adblock.NewManager(mockClash.URL)
	adMgr.SetClashSecretProvider(provider)
	if cnt := adMgr.FetchLiveRuleCount(); cnt != 123 {
		t.Fatalf("expected ruleCount 123, got %d", cnt)
	}

	// diagnostics self-heal attaches Bearer token.
	diag := diagnostics.NewEngine()
	if _, err := diag.TriggerFastSelfHealWithAuth(mockClash.URL, "secret-v2"); err != nil {
		t.Fatalf("TriggerFastSelfHealWithAuth failed: %v", err)
	}
	// Empty secret omits header.
	if _, err := diag.TriggerFastSelfHealWithAuth(mockClash.URL, ""); err != nil {
		t.Fatalf("TriggerFastSelfHealWithAuth empty failed: %v", err)
	}

	want := map[string]bool{
		"/connections=Bearer secret-v1":       false,
		"/connections=Bearer secret-v2":       false,
		"/providers/rules=Bearer secret-v2":   false,
		"/cache/fakeip/flush=Bearer secret-v2": false,
		"/cache/fakeip/flush=":                false,
	}
	mu.Lock()
	for _, entry := range seenAuths {
		if _, ok := want[entry]; ok {
			want[entry] = true
		}
	}
	mu.Unlock()
	for k, ok := range want {
		if !ok {
			t.Fatalf("missing expected auth call %q; saw %v", k, seenAuths)
		}
	}
}

func TestHandleTelemetryConnectionsTree_SendsBearerHeader(t *testing.T) {
	var gotAuth string
	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if gotAuth != "Bearer conn-tree-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"downloadTotal": 100,
			"uploadTotal":   200,
			"connections":   []any{},
		})
	}))
	defer mockClash.Close()

	port := 0
	if _, portStr, ok := strings.Cut(strings.TrimPrefix(mockClash.URL, "http://"), ":"); ok {
		for _, ch := range portStr {
			port = port*10 + int(ch-'0')
		}
	}
	ir := schema.NewDefaultIR()
	ir.Network.ClashAPIPort = port
	ir.Network.ClashSecret = "conn-tree-secret"
	srv := &Server{
		engMgr:     engine.NewManager(t.TempDir(), ir),
		httpClient: &http.Client{},
	}
	rec := httptest.NewRecorder()
	srv.handleTelemetryConnectionsTree(rec, httptest.NewRequest(http.MethodGet, "/api/v1/telemetry/connections", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer conn-tree-secret" {
		t.Fatalf("expected Bearer conn-tree-secret, got %q", gotAuth)
	}
}

func TestConfigIRPUT_RejectsInvalidPayloadBeforeMutatingManagers(t *testing.T) {
	dir := t.TempDir()
	ir := schema.NewDefaultIR()
	uoMgr := compiler.NewUserOverrideManager(dir)
	if err := uoMgr.UpdateSpec(compiler.UserOverrideSpec{
		ForceDirectDomains: []string{"keep.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	rwMgr := dnsrewrite.NewManager(dir)
	if err := rwMgr.SaveConfig(dnsrewrite.Config{
		Enabled: true,
		Rules:   []schema.DNSRewriteRule{{ID: "rw1", Domain: "keep.lan", Type: schema.DNSRewriteTypeA, Target: "192.0.2.5", Enabled: true}},
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		workDir:         dir,
		engMgr:          engine.NewManager(dir, ir),
		userOverrideMgr: uoMgr,
		dnsRewriteMgr:   rwMgr,
		logBuffer:       NewRingLogBuffer(16),
	}
	badBody := `{"meta":{"active_engine":"mihomo"},"network":{"mixed_port":99999,"dns_port":53,"clash_api_port":9090},"user_overrides":{"force_direct_domains":["wiped.example.com"]},"dns_rewrites":[]}`
	rec := httptest.NewRecorder()
	srv.handleConfigIR(rec, httptest.NewRequest(http.MethodPut, "/api/v1/config/ir", bytes.NewBufferString(badBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid port, got %d %s", rec.Code, rec.Body.String())
	}
	if got := uoMgr.GetSpec().ForceDirectDomains; len(got) != 1 || got[0] != "keep.example.com" {
		t.Fatalf("userOverrideMgr was mutated on rejected 400 PUT: %+v", got)
	}
	if got := rwMgr.GetConfig().Rules; len(got) != 1 || got[0].Domain != "keep.lan" {
		t.Fatalf("dns_rewrite.json was mutated on rejected 400 PUT: %+v", got)
	}
}
