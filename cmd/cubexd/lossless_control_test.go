package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

type stubAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c stubAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestScheduleConfigReloadSerializesUnderSubSyncMu(t *testing.T) {
	t.Run("waits_for_lock_and_coalesces_superseded", func(t *testing.T) {
		var reloads atomic.Int32
		srv := &Server{
			logBuffer:  NewRingLogBuffer(16),
			stopCh:     make(chan struct{}),
			reloadHook: func() { reloads.Add(1) },
		}
		t.Cleanup(srv.Close)

		srv.subSyncMu.Lock()
		srv.scheduleConfigReload(5 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
		// Supersede with a second timer while subSyncMu is still held.
		srv.scheduleConfigReload(5 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
		if reloads.Load() != 0 {
			srv.subSyncMu.Unlock()
			t.Fatalf("debounced reload bypassed subSyncMu while lock was held: reloads=%d", reloads.Load())
		}
		srv.subSyncMu.Unlock()

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && reloads.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(30 * time.Millisecond)
		if reloads.Load() != 1 {
			t.Fatalf("expected coalesced reload to run exactly once after unlock, got %d", reloads.Load())
		}
	})

	t.Run("cancelled_or_draining_skips_after_unlock", func(t *testing.T) {
		for _, mode := range []string{"cancel", "draining"} {
			ir := schema.NewDefaultIR()
			mgr := engine.NewManager(t.TempDir(), ir)
			t.Cleanup(mgr.Stop)

			var reloads atomic.Int32
			srv := &Server{
				engMgr:     mgr,
				logBuffer:  NewRingLogBuffer(16),
				stopCh:     make(chan struct{}),
				reloadHook: func() { reloads.Add(1) },
			}
			t.Cleanup(srv.Close)

			srv.subSyncMu.Lock()
			srv.scheduleConfigReload(5 * time.Millisecond)
			time.Sleep(25 * time.Millisecond)
			if mode == "cancel" {
				srv.cancelScheduledConfigReload()
			} else {
				srv.draining.Store(true)
			}
			srv.subSyncMu.Unlock()
			time.Sleep(40 * time.Millisecond)
			if reloads.Load() != 0 {
				t.Fatalf("mode=%s: expected 0 reloads after unlock, got %d", mode, reloads.Load())
			}
			if mode == "draining" {
				if _, _, err := srv.mutateIR(ConfigApplyPersistOnly, 0, func(*schema.ConfigIR) error { return nil }); err == nil {
					t.Fatalf("expected mutateIR to reject writes when server is draining")
				}
			}
		}
	})

	t.Run("quick_override_uses_unified_scheduler", func(t *testing.T) {
		dir := t.TempDir()
		ir := schema.NewDefaultIR()
		mgr := engine.NewManager(dir, ir)
		t.Cleanup(mgr.Stop)

		srv := &Server{
			workDir:         dir,
			engMgr:          mgr,
			userOverrideMgr: compiler.NewUserOverrideManager(dir),
			logBuffer:       NewRingLogBuffer(16),
			stopCh:          make(chan struct{}),
		}
		t.Cleanup(srv.Close)

		body := `{"target":"example.com","outbound":"DIRECT"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/intelligence/override", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		srv.handleRuleOverrideTarget(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleRuleOverrideTarget failed: code=%d body=%s", rec.Code, rec.Body.String())
		}
		if !srv.hasPendingConfigReload() {
			t.Fatalf("expected handleRuleOverrideTarget to schedule through unified srv.reloadTimer")
		}
		srv.cancelScheduledConfigReload()
	})
}

func TestQueuedOverrideWritesRejectedWithoutMutatingDiskOrMemoryWhenDraining(t *testing.T) {
	dir := t.TempDir()
	layout, err := config.EnsureStoreLayout(dir)
	if err != nil {
		t.Fatal(err)
	}
	ir := schema.NewDefaultIR()
	mgr := engine.NewManager(dir, ir)
	t.Cleanup(mgr.Stop)

	uoMgr := compiler.NewUserOverrideManager(dir)
	if err := uoMgr.UpdateSpec(compiler.UserOverrideSpec{
		ForceProxyDomains: []string{"initial.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	initIR := mgr.GetIR()
	initIR.UserOverrides = &schema.UserOverrideRules{
		ForceProxyDomains: []string{"initial.example.com"},
	}
	if err := mgr.UpdateIRWithErr(initIR); err != nil {
		t.Fatal(err)
	}

	overridePath := filepath.Join(layout.DataDir, "user_overrides.json")
	irPath := filepath.Join(layout.DataDir, "config.ir.json")
	beforeOverrideDisk, err := os.ReadFile(overridePath)
	if err != nil {
		t.Fatal(err)
	}
	beforeIRDisk, err := os.ReadFile(irPath)
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{
		workDir:         dir,
		engMgr:          mgr,
		userOverrideMgr: uoMgr,
		logBuffer:       NewRingLogBuffer(16),
		stopCh:          make(chan struct{}),
	}
	t.Cleanup(srv.Close)

	// Simulate in-progress controller handoff holding subSyncMu, then marking draining=true before unlock.
	srv.subSyncMu.Lock()
	var wg sync.WaitGroup
	rec1 := httptest.NewRecorder()
	rec2 := httptest.NewRecorder()
	wg.Add(2)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/intelligence/override",
			bytes.NewBufferString(`{"target":"late1.example.org","outbound":"DIRECT"}`))
		srv.handleRuleOverrideTarget(rec1, req)
	}()
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "/api/rules/overrides",
			bytes.NewBufferString(`{"force_direct_domains":["late2.example.org"]}`))
		srv.handleRuleOverrides(rec2, req)
	}()

	// Give both handlers time to decode JSON and queue on subSyncMu.Lock().
	time.Sleep(35 * time.Millisecond)
	srv.draining.Store(true)
	srv.subSyncMu.Unlock()
	wg.Wait()

	if rec1.Code != http.StatusConflict || rec2.Code != http.StatusConflict {
		t.Fatalf("expected queued override writes rejected with 409 Conflict once draining, got code1=%d (%s) code2=%d (%s)",
			rec1.Code, rec1.Body.String(), rec2.Code, rec2.Body.String())
	}
	afterOverrideDisk, err := os.ReadFile(overridePath)
	if err != nil {
		t.Fatal(err)
	}
	afterIRDisk, err := os.ReadFile(irPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeOverrideDisk, afterOverrideDisk) {
		t.Fatalf("user_overrides.json mutated on disk after controller entered draining:\nbefore: %s\nafter:  %s",
			string(beforeOverrideDisk), string(afterOverrideDisk))
	}
	if !bytes.Equal(beforeIRDisk, afterIRDisk) {
		t.Fatalf("config.ir.json mutated on disk after controller entered draining")
	}
	memSpec := uoMgr.GetSpec()
	if len(memSpec.ForceDirectDomains) != 0 || len(memSpec.ForceProxyDomains) != 1 || memSpec.ForceProxyDomains[0] != "initial.example.com" {
		t.Fatalf("in-memory UserOverrideManager mutated after draining: %+v", memSpec)
	}
	memIR := mgr.GetIR()
	if memIR.UserOverrides == nil || len(memIR.UserOverrides.ForceDirectDomains) != 0 {
		t.Fatalf("in-memory ConfigIR.UserOverrides mutated after draining: %+v", memIR.UserOverrides)
	}
}

func TestPanelActiveClientTrackingAndHTTPUpgradeSelfExclusion(t *testing.T) {
	srv := &Server{stopCh: make(chan struct{})}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	loConn := stubAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41000}}
	lanConn := stubAddrConn{Conn: c2, remote: &net.TCPAddr{IP: net.IPv4(198, 51, 100, 25), Port: 51420}}

	// Idle loopback probe must NOT block handoff.
	srv.trackPanelConnState(loConn, http.StateIdle)
	if srv.hasActivePanelClients() {
		t.Fatalf("idle loopback keep-alive connection falsely reported panel busy")
	}

	// Active loopback request MUST block handoff until idle/closed.
	srv.trackPanelConnState(loConn, http.StateActive)
	if !srv.hasActivePanelClients() {
		t.Fatalf("active loopback HTTP request did not report panel busy")
	}
	srv.trackPanelConnState(loConn, http.StateIdle)
	if srv.hasActivePanelClients() {
		t.Fatalf("loopback connection returned to idle should not block handoff")
	}

	// Open non-loopback dashboard connection MUST block handoff even when idle between clicks.
	srv.trackPanelConnState(lanConn, http.StateIdle)
	if !srv.hasActivePanelClients() {
		t.Fatalf("open non-loopback panel session failed to block handoff")
	}
	srv.trackPanelConnState(lanConn, http.StateHijacked)
	if srv.hasActivePanelClients() {
		t.Fatalf("hijacked socket leaked in panelConns after handler completion")
	}

	// End-to-end HTTP test through real registerHTTPServer (ConnState + ConnContext) and panelActivityMiddleware
	// covering both handleUpgradePanel and handleUpstreamUpgrade.
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "cubexd.next"), []byte("staged"), 0755); err != nil {
		t.Fatal(err)
	}

	var upgrades atomic.Int32
	slowEntered := make(chan struct{})
	releaseSlow := make(chan struct{})

	httpSrv := &Server{
		workDir:   dir,
		logBuffer: NewRingLogBuffer(16),
		stopCh:    make(chan struct{}),
	}
	t.Cleanup(httpSrv.Close)

	httpSrv.liveUpgradeWithReq = func(r *http.Request, force bool) error {
		callerConn := panelConnFromRequest(r)
		var excludeReqs int64
		if r != nil {
			excludeReqs = 1
		}
		if !force && httpSrv.hasActivePanelClientsExcluding(callerConn, excludeReqs) {
			return fmt.Errorf("active panel session in use, deferring controller handoff")
		}
		upgrades.Add(1)
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/system/upgrade-panel", httpSrv.handleUpgradePanel)
	mux.HandleFunc("/api/v1/system/upstream/upgrade", httpSrv.handleUpstreamUpgrade)
	mux.HandleFunc("/api/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case slowEntered <- struct{}{}:
		default:
		}
		<-releaseSlow
		w.WriteHeader(http.StatusNoContent)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	realServer := &http.Server{
		Handler: httpSrv.panelActivityMiddleware(mux),
	}
	httpSrv.registerHTTPServer(realServer)
	go func() { _ = realServer.Serve(ln) }()
	defer realServer.Close()

	baseURL := "http://" + ln.Addr().String()
	newShortClient := func() *http.Client {
		return &http.Client{
			Timeout:   2 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
	}

	// 1. Single initiating client via /api/system/upgrade-panel must NOT block itself!
	resp1, err := newShortClient().Post(baseURL+"/api/system/upgrade-panel", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var out1 map[string]any
	_ = json.NewDecoder(resp1.Body).Decode(&out1)
	_ = resp1.Body.Close()
	if out1["status"] != "upgraded" || upgrades.Load() != 1 {
		t.Fatalf("single client handleUpgradePanel self-blocked: out=%+v upgrades=%d", out1, upgrades.Load())
	}

	// 2. Single initiating client via /api/v1/system/upstream/upgrade must NOT block itself!
	resp2, err := newShortClient().Post(baseURL+"/api/v1/system/upstream/upgrade", "application/json",
		strings.NewReader(`{"provider_id":"control.cubexd"}`))
	if err != nil {
		t.Fatal(err)
	}
	var out2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&out2)
	_ = resp2.Body.Close()
	if out2["ok"] != true || upgrades.Load() != 2 {
		t.Fatalf("single client handleUpstreamUpgrade self-blocked: out=%+v upgrades=%d", out2, upgrades.Load())
	}

	// 3. Second concurrent HTTP request in flight MUST block non-forced upgrade!
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		if r, e := newShortClient().Get(baseURL + "/api/slow"); e == nil && r != nil {
			_ = r.Body.Close()
		}
	}()
	<-slowEntered

	resp3, err := newShortClient().Post(baseURL+"/api/system/upgrade-panel", "application/json", nil)
	if err != nil {
		close(releaseSlow)
		t.Fatal(err)
	}
	var out3 map[string]any
	_ = json.NewDecoder(resp3.Body).Decode(&out3)
	_ = resp3.Body.Close()
	if out3["status"] != "error" || upgrades.Load() != 2 {
		close(releaseSlow)
		t.Fatalf("expected second concurrent request to block non-forced upgrade, got out=%+v upgrades=%d", out3, upgrades.Load())
	}

	// 4. Explicit force=true overrides busy check when requested by operator.
	resp4, err := newShortClient().Post(baseURL+"/api/system/upgrade-panel?force=true", "application/json", nil)
	if err != nil {
		close(releaseSlow)
		t.Fatal(err)
	}
	var out4 map[string]any
	_ = json.NewDecoder(resp4.Body).Decode(&out4)
	_ = resp4.Body.Close()
	close(releaseSlow)
	<-slowDone
	if out4["status"] != "upgraded" || upgrades.Load() != 3 {
		t.Fatalf("expected explicit force=true to allow upgrade, got out=%+v upgrades=%d", out4, upgrades.Load())
	}
}

func TestBackgroundSubProbeRetriesSingleTransientFailureForHealthyNode(t *testing.T) {
	var delayCalls atomic.Int32
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := delayCalls.Add(1)
		if call == 1 {
			// First background probe hits a transient blip.
			http.Error(w, `{"message":"transient timeout"}`, http.StatusGatewayTimeout)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]int{"delay": 48})
	}))
	defer clashSrv.Close()

	_, portStr, err := net.SplitHostPort(clashSrv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var clashPort int
	for i := 0; i < len(portStr); i++ {
		clashPort = clashPort*10 + int(portStr[i]-'0')
	}

	ir := schema.NewDefaultIR()
	ir.Network.ClashAPIPort = clashPort
	ir.Subscriptions = []schema.Subscription{{ID: "sub-1", Name: "ProviderA", Enabled: true}}
	ir.Proxies = []schema.ProxyNode{
		{
			Name:        "[ProviderA] SG-01",
			SubID:       "sub-1",
			Type:        "ss",
			Server:      "198.51.100.21",
			Port:        443,
			Cipher:      "aes-128-gcm",
			Password:    "pw",
			Delay:       40,
			DelayStatus: "ok",
		},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := engine.NewManager(t.TempDir(), ir)
	t.Cleanup(mgr.Stop)
	srv := &Server{
		engMgr:     mgr,
		httpClient: &http.Client{Timeout: 2 * time.Second},
		logBuffer:  NewRingLogBuffer(16),
		stopCh:     make(chan struct{}),
	}
	t.Cleanup(srv.Close)

	srv.scheduleBackgroundSubNodesProbe([]string{"sub-1"})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && delayCalls.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	// Wait briefly for the post-probe IR update under subSyncMu to commit.
	time.Sleep(80 * time.Millisecond)

	if delayCalls.Load() != 2 {
		t.Fatalf("expected 1 transient failure + 1 retry = 2 probe calls, got %d", delayCalls.Load())
	}
	gotIR := mgr.GetIR()
	if len(gotIR.Proxies) != 1 || gotIR.Proxies[0].Delay != 48 || schema.IsBrokenDelayStatus(gotIR.Proxies[0].DelayStatus) {
		t.Fatalf("expected transient blip to recover on retry without demoting node, got %+v", gotIR.Proxies)
	}
}

func TestRouterOSFakeIPConnectionsPreservedAcrossLosslessFailedAndInheritedOperations(t *testing.T) {
	var mu sync.Mutex
	conns := []map[string]any{
		{".id": "*101", "src-address": "192.0.2.20:53100", "dst-address": "198.18.0.50:443"},
		{".id": "*102", "src-address": "192.0.2.21:53101", "dst-address": "198.19.0.60:443"},
	}
	var deletedIDs []string

	rosREST := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/system/resource":
			_, _ = w.Write([]byte(`{"version":"7.16"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/route":
			_, _ = w.Write([]byte(`[{".id":"*R1","dst-address":"198.18.0.0/15","gateway":"198.51.100.10","disabled":"false","comment":"CubeX-FakeIP-Backtrack"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/nat":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/connection":
			mu.Lock()
			cp := make([]map[string]any, len(conns))
			copy(cp, conns)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(cp)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/connection/"):
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/firewall/connection/")
			mu.Lock()
			deletedIDs = append(deletedIDs, id)
			kept := conns[:0]
			for _, c := range conns {
				if c[".id"] != id {
					kept = append(kept, c)
				}
			}
			conns = kept
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer rosREST.Close()

	rosHost, rosPort, err := net.SplitHostPort(rosREST.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rosMgr := ros.NewManager(dir)
	if err := rosMgr.SaveConfig(map[string]any{
		"host":               rosHost,
		"port":               rosPort,
		"scheme":             "http",
		"user":               "admin",
		"password":           "test-secret",
		"preserve_host_dhcp": true,
	}); err != nil {
		t.Fatalf("rosMgr.SaveConfig failed: %v", err)
	}
	if !rosMgr.IsConfigured() {
		t.Fatalf("expected rosMgr to report configured")
	}

	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	mgr := engine.NewManager(dir, ir)
	t.Cleanup(mgr.Stop)

	var hookRes *engine.SwitchResult
	var hookErr error

	srv := &Server{
		workDir:   dir,
		engMgr:    mgr,
		rosMgr:    rosMgr,
		logBuffer: NewRingLogBuffer(32),
		stopCh:    make(chan struct{}),
	}
	t.Cleanup(srv.Close)

	assertNoDeletes := func(stage string) {
		t.Helper()
		mu.Lock()
		gotDel := append([]string(nil), deletedIDs...)
		gotCount := len(conns)
		mu.Unlock()
		if len(gotDel) != 0 || gotCount != 2 {
			t.Fatalf("%s: unexpected RouterOS Fake-IP connection deletes=%v remaining=%d", stage, gotDel, gotCount)
		}
	}

	// 1. Real preflight failure in handleHostHotRestart (missing core binary in temp dir) must NOT purge RouterOS connections!
	recRealFail := httptest.NewRecorder()
	srv.handleHostHotRestart(recRealFail, httptest.NewRequest(http.MethodPost, "/api/host/hot-restart", nil))
	assertNoDeletes("real_failed_hot_restart")

	srv.switchEngineFn = func(target schema.EngineType) (*engine.SwitchResult, error) {
		return hookRes, hookErr
	}

	// 2. Lossless in-place reload via handleHostHotRestart & handleReloadConfig must NOT purge RouterOS connections!
	hookErr = nil
	hookRes = &engine.SwitchResult{
		FromEngine:      schema.EngineMihomo,
		ToEngine:        schema.EngineMihomo,
		InPlaceReloaded: true,
		Success:         true,
	}
	recInPlace := httptest.NewRecorder()
	srv.handleHostHotRestart(recInPlace, httptest.NewRequest(http.MethodPost, "/api/host/hot-restart", nil))
	assertNoDeletes("inplace_hot_restart")

	recReload := httptest.NewRecorder()
	srv.handleReloadConfig(recReload, httptest.NewRequest(http.MethodPost, "/api/config/reload", nil))
	time.Sleep(350 * time.Millisecond)
	assertNoDeletes("normal_rule_mode_reload_config")

	// 3. Same-engine handleEngineSwitch AND MBB parallel draining handleEngineSwitch must NOT purge RouterOS connections!
	for _, tc := range []struct {
		name string
		res  *engine.SwitchResult
		body string
	}{
		{
			name: "panel_same_core_switch",
			body: `{"engine":"mihomo"}`,
			res:  &engine.SwitchResult{FromEngine: schema.EngineMihomo, ToEngine: schema.EngineMihomo, InPlaceReloaded: true, Success: true},
		},
		{
			name: "mbb_draining_cross_core_switch",
			body: `{"engine":"singbox"}`,
			res:  &engine.SwitchResult{FromEngine: schema.EngineMihomo, ToEngine: schema.EngineSingbox, MBBUsed: true, MBBDraining: true, Success: true},
		},
	} {
		hookRes = tc.res
		hookErr = nil
		rec := httptest.NewRecorder()
		srv.handleEngineSwitch(rec, httptest.NewRequest(http.MethodPost, "/api/engine/switch", strings.NewReader(tc.body)))
		time.Sleep(220 * time.Millisecond)
		assertNoDeletes(tc.name)
	}

	// 4. Inherited-core startup & periodic 10-minute ConntrackSweeper patrol must NOT purge live Fake-IP sessions!
	srv.inheritedCore.Store(true)
	srv.runColdBootROSPrePurge(true)
	srv.runROSPatrolSweepOnce("startup", false, true)
	srv.runROSPatrolSweepOnce("periodic", true, true)
	assertNoDeletes("inherited_core_startup_and_sweeper")

	// 5. Contrast: classic non-MBB cross-engine stop-and-replace (mihomo -> singbox) purges ONLY outgoing 198.18.*
	// and preserves newly opened 198.19.* sessions!
	srv.inheritedCore.Store(false)
	hookRes = &engine.SwitchResult{
		FromEngine: schema.EngineMihomo,
		ToEngine:   schema.EngineSingbox,
		MBBUsed:    false,
		Success:    true,
	}
	recClassic := httptest.NewRecorder()
	srv.handleEngineSwitch(recClassic, httptest.NewRequest(http.MethodPost, "/api/engine/switch", strings.NewReader(`{"engine":"singbox"}`)))
	time.Sleep(230 * time.Millisecond)
	mu.Lock()
	gotDel := append([]string(nil), deletedIDs...)
	rem := append([]map[string]any(nil), conns...)
	mu.Unlock()
	if len(gotDel) != 1 || gotDel[0] != "*101" || len(rem) != 1 || rem[0][".id"] != "*102" {
		t.Fatalf("expected classic cross-engine switch to purge only outgoing 198.18.* (*101) and keep 198.19.* (*102), deleted=%v remaining=%v", gotDel, rem)
	}

	// 6. Rapid switch-back (Mihomo -> sing-box -> Mihomo within 30ms < 150ms delayed purge) MUST cancel/skip
	// the stale Epoch 1 purge and preserve restored Mihomo 198.18.0.x sessions!
	mu.Lock()
	deletedIDs = nil
	conns = []map[string]any{
		{".id": "*201", "src-address": "192.0.2.30:54100", "dst-address": "198.18.0.88:443"},
		{".id": "*202", "src-address": "192.0.2.31:54101", "dst-address": "198.19.0.99:443"},
	}
	mu.Unlock()

	hookRes = &engine.SwitchResult{
		FromEngine:    schema.EngineMihomo,
		ToEngine:      schema.EngineSingbox,
		OldFakeIPCIDR: "198.18.0.0/16",
		NewFakeIPCIDR: "198.19.0.0/16",
		Success:       true,
	}
	recAB := httptest.NewRecorder()
	srv.handleEngineSwitch(recAB, httptest.NewRequest(http.MethodPost, "/api/engine/switch", strings.NewReader(`{"engine":"singbox"}`)))
	time.Sleep(30 * time.Millisecond)

	// Immediately switch back to Mihomo (superseded via MBB/lossless so second switch itself schedules no purge).
	hookRes = &engine.SwitchResult{
		FromEngine:      schema.EngineSingbox,
		ToEngine:        schema.EngineMihomo,
		InPlaceReloaded: false,
		MBBUsed:         true,
		MBBDraining:     true,
		OldFakeIPCIDR:   "198.19.0.0/16",
		NewFakeIPCIDR:   "198.18.0.0/16",
		Success:         true,
	}
	recBA := httptest.NewRecorder()
	srv.handleEngineSwitch(recBA, httptest.NewRequest(http.MethodPost, "/api/engine/switch", strings.NewReader(`{"engine":"mihomo"}`)))
	time.Sleep(240 * time.Millisecond)
	assertNoDeletes("rapid_switch_back_cancels_stale_ros_purge")

	// 7. Shared custom Fake-IP CIDR (e.g. 198.19.0.0/17 used by BOTH sing-box and Mihomo) MUST skip purge!
	customIR := mgr.GetIR()
	customIR.DNS.FakeIPRange = "198.19.0.0/17"
	if err := mgr.UpdateIRWithErr(customIR); err != nil {
		t.Fatal(err)
	}
	hookRes = &engine.SwitchResult{
		FromEngine:    schema.EngineSingbox,
		ToEngine:      schema.EngineMihomo,
		OldFakeIPCIDR: "198.19.0.0/17",
		NewFakeIPCIDR: "198.19.0.0/17",
		MBBUsed:       false,
		Success:       true,
	}
	recSharedPool := httptest.NewRecorder()
	srv.handleEngineSwitch(recSharedPool, httptest.NewRequest(http.MethodPost, "/api/engine/switch", strings.NewReader(`{"engine":"mihomo"}`)))
	time.Sleep(230 * time.Millisecond)
	assertNoDeletes("shared_custom_fakeip_pool_cross_engine_switch")
}

func TestColdBootROSPurgeEnforcesShortDeadlineAndStopsLateDeletes(t *testing.T) {
	var deleteHits atomic.Int32
	var lateDeletesAfterReturn atomic.Int32
	var bootReturned atomic.Bool

	rosStall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/connection":
			items := make([]map[string]any, 0, 12)
			for i := 1; i <= 12; i++ {
				items = append(items, map[string]any{
					".id":         fmt.Sprintf("*%d", i),
					"src-address": fmt.Sprintf("192.0.2.%d:55000", i),
					"dst-address": fmt.Sprintf("198.18.0.%d:443", i),
				})
			}
			_ = json.NewEncoder(w).Encode(items)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/connection/"):
			deleteHits.Add(1)
			if bootReturned.Load() {
				lateDeletesAfterReturn.Add(1)
			}
			// Simulate hung RouterOS DELETE handler that only unblocks when client cancels HTTP request or after 5s.
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer rosStall.Close()

	host, port, err := net.SplitHostPort(rosStall.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rosMgr := ros.NewManager(dir)
	if err := rosMgr.SaveConfig(map[string]any{
		"host":               host,
		"port":               port,
		"scheme":             "http",
		"user":               "admin",
		"password":           "test-secret",
		"preserve_host_dhcp": true,
	}); err != nil {
		t.Fatal(err)
	}

	mgr := engine.NewManager(dir, schema.NewDefaultIR())
	t.Cleanup(mgr.Stop)
	srv := &Server{
		workDir:                 dir,
		engMgr:                  mgr,
		rosMgr:                  rosMgr,
		coldBootROSPurgeTimeout: 180 * time.Millisecond,
		logBuffer:               NewRingLogBuffer(16),
		stopCh:                  make(chan struct{}),
	}
	t.Cleanup(srv.Close)

	start := time.Now()
	srv.runColdBootROSPrePurge(false)
	bootReturned.Store(true)
	elapsed := time.Since(start)
	if elapsed > 650*time.Millisecond {
		t.Fatalf("cold-boot RouterOS pre-purge blocked core startup for %v (budget=180ms)", elapsed)
	}
	if deleteHits.Load() > 2 {
		t.Fatalf("expected stalled DELETE to abort loop immediately on shared deadline, got %d DELETE attempts", deleteHits.Load())
	}
	time.Sleep(250 * time.Millisecond)
	if lateDeletesAfterReturn.Load() != 0 {
		t.Fatalf("observed %d late RouterOS DELETE calls after cold-boot pre-purge returned", lateDeletesAfterReturn.Load())
	}
}

func TestROSPatrolSweeperNeverDeletesAfterCoreReadyOrSwitchStartsDuringBlockedQuery(t *testing.T) {
	for _, mode := range []string{"core_ready_mid_query", "switch_fence_mid_query"} {
		t.Run(mode, func(t *testing.T) {
			var deleteHits atomic.Int32
			var blockConnsGet atomic.Bool
			blockConnsGet.Store(true)
			getEntered := make(chan struct{}, 1)
			releaseGet := make(chan struct{})

			rosSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/connection":
					if blockConnsGet.Load() {
						select {
						case getEntered <- struct{}{}:
						default:
						}
						select {
						case <-releaseGet:
						case <-r.Context().Done():
							return
						}
					}
					_ = json.NewEncoder(w).Encode([]map[string]any{
						{".id": "*501", "src-address": "192.0.2.50:54321", "dst-address": "198.18.0.50:443"},
						{".id": "*502", "src-address": "192.0.2.51:54322", "dst-address": "198.19.0.51:443"},
					})
				case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/connection/"):
					deleteHits.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					_, _ = w.Write([]byte(`[]`))
				}
			}))
			defer rosSlow.Close()

			host, port, err := net.SplitHostPort(rosSlow.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			rosMgr := ros.NewManager(dir)
			if err := rosMgr.SaveConfig(map[string]any{
				"host":               host,
				"port":               port,
				"scheme":             "http",
				"user":               "admin",
				"password":           "test-secret",
				"preserve_host_dhcp": true,
			}); err != nil {
				t.Fatal(err)
			}

			mgr := engine.NewManager(dir, schema.NewDefaultIR())
			t.Cleanup(mgr.Stop)
			mgr.SetCoreReady(false)

			srv := &Server{
				workDir:                 dir,
				engMgr:                  mgr,
				rosMgr:                  rosMgr,
				coldBootROSPurgeTimeout: 1500 * time.Millisecond,
				logBuffer:               NewRingLogBuffer(16),
				stopCh:                  make(chan struct{}),
				switchEngineFn: func(target schema.EngineType) (*engine.SwitchResult, error) {
					mgr.SetCoreReady(true)
					return &engine.SwitchResult{
						FromEngine:      schema.EngineMihomo,
						ToEngine:        target,
						InPlaceReloaded: true,
						Success:         true,
					}, nil
				},
			}
			t.Cleanup(srv.Close)

			sweepDone := make(chan int, 1)
			go func() {
				sweepDone <- srv.purgeROSConntrackInSweeper()
			}()

			select {
			case <-getEntered:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for sweeper RouterOS GET /ip/firewall/connection")
			}

			if mode == "core_ready_mid_query" {
				// Core finishes startup and establishes new Fake-IP connections BEFORE RouterOS GET returns!
				mgr.SetCoreReady(true)
				close(releaseGet)
			} else {
				// Server begins a switch transaction (canceling rosPurgeCtx and draining rosPurgeMu) while GET is in flight!
				swDone := make(chan error, 1)
				go func() {
					_, _, e := srv.switchEngine(schema.EngineMihomo)
					swDone <- e
				}()
				select {
				case sErr := <-swDone:
					if sErr != nil {
						t.Fatalf("switchEngine failed: %v", sErr)
					}
				case <-time.After(700 * time.Millisecond):
					close(releaseGet)
					t.Fatalf("beginServerSwitchFence hung instead of canceling in-flight sweeper")
				}
				close(releaseGet)
			}

			select {
			case purged := <-sweepDone:
				if purged != 0 {
					t.Fatalf("expected sweeper to purge 0 connections after %s, purged=%d", mode, purged)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for sweeper to exit in %s", mode)
			}
			if got := deleteHits.Load(); got != 0 {
				t.Fatalf("sweeper sent %d RouterOS DELETE requests after %s (must be 0)", got, mode)
			}
		})
	}
}

func TestHandleEnginePauseDrainTimeoutReturnsSavedWithWarningAndKeepsPersistedIR(t *testing.T) {
	dir := t.TempDir()
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Meta.ProxyPaused = false
	ir.Meta.ProxyMode = schema.ModeRule
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.25", Port: 443, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := engine.NewManager(dir, ir)
	t.Cleanup(mgr.Stop)

	srv := &Server{
		workDir:   dir,
		engMgr:    mgr,
		logBuffer: NewRingLogBuffer(16),
		stopCh:    make(chan struct{}),
		switchEngineFn: func(target schema.EngineType) (*engine.SwitchResult, error) {
			return &engine.SwitchResult{
				FromEngine:     schema.EngineSingbox,
				ToEngine:       target,
				Success:        false,
				RolledBack:     false,
				LifecycleState: engine.LifecycleRunning,
				ErrorMessage:   "共享 Fake-IP 地址池旧槽仍有活跃连接未排空，已推迟替换以保护现存转发会话",
			}, fmt.Errorf("drain deferred")
		},
	}
	t.Cleanup(srv.Close)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/engine/pause", strings.NewReader(`{"paused":true}`))
	srv.handleEnginePause(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 saved_with_warning, got %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "saved_with_warning" || body["proxy_paused"] != true {
		t.Fatalf("expected status=saved_with_warning and proxy_paused=true, got %+v", body)
	}
	if gotIR := mgr.GetIR(); gotIR == nil || !gotIR.Meta.ProxyPaused || gotIR.Meta.ProxyMode != schema.ModeDirect {
		t.Fatalf("expected saved pending pause state preserved in memory IR, got %+v", gotIR)
	}
	rawDisk, err := os.ReadFile(filepath.Join(dir, "store", "data", "config.ir.json"))
	if err != nil {
		rawDisk, err = os.ReadFile(filepath.Join(dir, "data", "config.ir.json"))
	}
	if err != nil {
		t.Fatalf("read persisted config.ir.json: %v", err)
	}
	var diskIR schema.ConfigIR
	if err := json.Unmarshal(rawDisk, &diskIR); err != nil {
		t.Fatal(err)
	}
	if !diskIR.Meta.ProxyPaused || diskIR.Meta.ProxyMode != schema.ModeDirect {
		t.Fatalf("expected disk config.ir.json to preserve proxy_paused=true, got %+v", diskIR.Meta)
	}
}

func TestDrainingControllerRejectsDNSWrite(t *testing.T) {
	s := newPinRemovalTestServer(t, schema.NewDefaultIR())
	s.draining.Store(true)
	w := httptest.NewRecorder()
	s.handleConfigFakeIPFilter(w, httptest.NewRequest(http.MethodPost, "/api/v1/config/fake-ip-filter", strings.NewReader(`{"custom_domains":["example.com"]}`)))
	if w.Code != http.StatusConflict {
		t.Fatalf("write during handoff returned %d, want conflict", w.Code)
	}
}

func TestSupersededSwitchKeepsOwnFence(t *testing.T) {
	s := &Server{}
	s.switchEngineFn = func(schema.EngineType) (*engine.SwitchResult, error) {
		s.beginServerSwitchFence()
		return &engine.SwitchResult{Success: true}, nil
	}
	res, seq, err := s.switchEngine(schema.EngineMihomo)
	if err != nil || seq == 0 || seq != res.SwitchEpoch || seq == s.rosPurgeSeq.Load() {
		t.Fatalf("wrong switch fence %d, current %d", seq, s.rosPurgeSeq.Load())
	}
	s.rosPurgeCancel()
}
