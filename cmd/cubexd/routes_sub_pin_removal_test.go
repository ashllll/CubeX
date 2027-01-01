package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func newPinRemovalTestServer(t *testing.T, ir *schema.ConfigIR) *Server {
	t.Helper()
	store := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", store)
	workDir := t.TempDir()
	mgr := engine.NewManager(workDir, ir)
	mgr.Stop()
	srv := &Server{
		workDir:                workDir,
		engMgr:                 mgr,
		logBuffer:              NewRingLogBuffer(50),
		stopCh:                 make(chan struct{}),
		allowPrivateSubTargets: true,
	}
	t.Cleanup(srv.Close)
	srv.userOverrideMgr = compiler.NewUserOverrideManager(workDir)
	return srv
}

func findIRGroup(t *testing.T, ir *schema.ConfigIR, name string) schema.StrategyGroup {
	t.Helper()
	for _, g := range ir.Groups {
		if g.Name == name {
			return g
		}
	}
	t.Fatalf("group %q not found in IR", name)
	return schema.StrategyGroup{}
}

func TestHandleNodeDeleteAndSubDeleteClearPinnedAndAutoPrunedMembers(t *testing.T) {
	t.Run("node_delete_clears_pins_and_blocks_same_name_reentry", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Subscriptions = []schema.Subscription{
			{ID: "sub-beta", Name: "Beta", URL: "https://example.invalid/beta", Enabled: true},
		}
		ir.Proxies = []schema.ProxyNode{
			{Name: "[自建] JP-Pin", Type: "socks5", Server: "198.51.100.10", Port: 1080, SubID: "custom"},
			{Name: "[Beta] US-01", Type: "socks5", Server: "198.51.100.11", Port: 1080, SubID: "sub-beta"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[自建] JP-Pin"}},
		}
		srv := newPinRemovalTestServer(t, ir)
		if err := srv.applyConfigIR(srv.engMgr.GetIR()); err != nil {
			t.Fatalf("initial applyConfigIR failed: %v", err)
		}
		aiBefore := findIRGroup(t, srv.engMgr.GetIR(), "AI")
		if !reflect.DeepEqual(aiBefore.Proxies, []string{"[自建] JP-Pin"}) || !reflect.DeepEqual(aiBefore.PinnedProxies, []string{"[自建] JP-Pin"}) {
			t.Fatalf("unexpected initial AI state: %+v", aiBefore)
		}

		// Delete the pinned node via HTTP handler.
		delRec := httptest.NewRecorder()
		srv.handleNodeDelete(delRec, httptest.NewRequest(http.MethodPost, "/api/v1/config/subscriptions/node/delete", bytes.NewReader([]byte(`{"name":"[自建] JP-Pin"}`))))
		if delRec.Code != http.StatusOK {
			t.Fatalf("handleNodeDelete returned %d: %s", delRec.Code, delRec.Body.String())
		}
		aiAfterDel := findIRGroup(t, srv.engMgr.GetIR(), "AI")
		if !reflect.DeepEqual(aiAfterDel.Proxies, []string{"REJECT"}) || len(aiAfterDel.PinnedProxies) != 0 || len(aiAfterDel.AutoPrunedProxies) != 0 {
			t.Fatalf("handleNodeDelete left stale pin metadata: %+v", aiAfterDel)
		}

		// Re-add a node with the exact same name -> MUST NOT re-enter AI!
		addBody := `{"name":"[自建] JP-Pin","link":"socks5://198.51.100.12:1080"}`
		addRec := httptest.NewRecorder()
		srv.handleNodeAdd(addRec, httptest.NewRequest(http.MethodPost, "/api/v1/config/subscriptions/node/add", bytes.NewReader([]byte(addBody))))
		if addRec.Code != http.StatusOK {
			t.Fatalf("handleNodeAdd returned %d: %s", addRec.Code, addRec.Body.String())
		}
		aiAfterReadd := findIRGroup(t, srv.engMgr.GetIR(), "AI")
		if !reflect.DeepEqual(aiAfterReadd.Proxies, []string{"REJECT"}) || len(aiAfterReadd.PinnedProxies) != 0 || len(aiAfterReadd.AutoPrunedProxies) != 0 {
			t.Fatalf("same-named re-added node re-entered AI: %+v", aiAfterReadd)
		}
	})

	t.Run("sub_delete_clears_active_and_autopruned_pins_and_blocks_same_name_reentry", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Subscriptions = []schema.Subscription{
			{ID: "sub-alpha", Name: "Alpha", URL: "https://example.invalid/alpha", Enabled: true},
			{ID: "sub-beta", Name: "Beta", URL: "https://example.invalid/beta", Enabled: true},
		}
		ir.Proxies = []schema.ProxyNode{
			{Name: "[Alpha] JP-01", Type: "socks5", Server: "198.51.100.20", Port: 1080, SubID: "sub-alpha"},
			{Name: "[Alpha] SG-01", Type: "socks5", Server: "198.51.100.21", Port: 1080, SubID: "sub-alpha"},
			{Name: "[Beta] US-01", Type: "socks5", Server: "198.51.100.22", Port: 1080, SubID: "sub-beta"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[Alpha] JP-01", "[Alpha] SG-01"}},
		}
		srv := newPinRemovalTestServer(t, ir)
		if err := srv.applyConfigIR(srv.engMgr.GetIR()); err != nil {
			t.Fatalf("initial applyConfigIR failed: %v", err)
		}

		// Simulate SG-01 temporarily absent from Alpha before subscription deletion (sitting in AutoPrunedProxies).
		cur := srv.engMgr.GetIR()
		filteredProxies := make([]schema.ProxyNode, 0, len(cur.Proxies))
		for _, p := range cur.Proxies {
			if p.Name != "[Alpha] SG-01" {
				filteredProxies = append(filteredProxies, p)
			}
		}
		cur.Proxies = filteredProxies
		if err := srv.applyConfigIR(cur); err != nil {
			t.Fatalf("outage applyConfigIR failed: %v", err)
		}
		aiOutage := findIRGroup(t, srv.engMgr.GetIR(), "AI")
		if !reflect.DeepEqual(aiOutage.AutoPrunedProxies, []string{"[Alpha] SG-01"}) {
			t.Fatalf("expected [Alpha] SG-01 in AutoPrunedProxies before sub delete, got %+v", aiOutage)
		}

		// Delete subscription sub-alpha.
		delRec := httptest.NewRecorder()
		srv.handleSubDelete(delRec, httptest.NewRequest(http.MethodPost, "/api/v1/config/subscriptions/delete", bytes.NewReader([]byte(`{"id":"sub-alpha"}`))))
		if delRec.Code != http.StatusOK {
			t.Fatalf("handleSubDelete returned %d: %s", delRec.Code, delRec.Body.String())
		}
		aiAfterDel := findIRGroup(t, srv.engMgr.GetIR(), "AI")
		if !reflect.DeepEqual(aiAfterDel.Proxies, []string{"REJECT"}) || len(aiAfterDel.PinnedProxies) != 0 || len(aiAfterDel.AutoPrunedProxies) != 0 {
			t.Fatalf("handleSubDelete left stale pin metadata: %+v", aiAfterDel)
		}

		// Re-add a new subscription with the same name and node names -> MUST NOT re-enter AI!
		cur = srv.engMgr.GetIR()
		cur.Subscriptions = append(cur.Subscriptions, schema.Subscription{
			ID: "sub-alpha-2", Name: "Alpha", URL: "https://example.invalid/alpha2", Enabled: true,
		})
		cur.Proxies = append(cur.Proxies,
			schema.ProxyNode{Name: "[Alpha] JP-01", Type: "socks5", Server: "198.51.100.25", Port: 1080, SubID: "sub-alpha-2"},
			schema.ProxyNode{Name: "[Alpha] SG-01", Type: "socks5", Server: "198.51.100.26", Port: 1080, SubID: "sub-alpha-2"},
		)
		if err := srv.applyConfigIR(cur); err != nil {
			t.Fatalf("re-add applyConfigIR failed: %v", err)
		}
		aiAfterReadd := findIRGroup(t, srv.engMgr.GetIR(), "AI")
		if !reflect.DeepEqual(aiAfterReadd.Proxies, []string{"REJECT"}) || len(aiAfterReadd.PinnedProxies) != 0 || len(aiAfterReadd.AutoPrunedProxies) != 0 {
			t.Fatalf("same-named nodes from re-added subscription re-entered AI: %+v", aiAfterReadd)
		}
	})

	t.Run("config_ir_get_remove_last_member_put_preserves_removal", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			proxies []string
		}{
			{name: "explicit_empty", proxies: []string{}},
			{name: "explicit_reject", proxies: []string{"REJECT"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ir := schema.NewDefaultIR()
				ir.Proxies = []schema.ProxyNode{
					{Name: "[ProviderA] JP-01", Type: "socks5", Server: "198.51.100.30", Port: 1080, SubID: "sub-a"},
					{Name: "[ProviderB] US-01", Type: "socks5", Server: "198.51.100.31", Port: 1080, SubID: "sub-b"},
				}
				ir.Groups = []schema.StrategyGroup{
					{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
				}
				srv := newPinRemovalTestServer(t, ir)
				if err := srv.applyConfigIR(srv.engMgr.GetIR()); err != nil {
					t.Fatalf("initial applyConfigIR failed: %v", err)
				}

				// User reads config via GET /api/v1/config/ir.
				getRec := httptest.NewRecorder()
				srv.handleConfigIR(getRec, httptest.NewRequest(http.MethodGet, "/api/v1/config/ir", nil))
				if getRec.Code != http.StatusOK {
					t.Fatalf("GET /api/v1/config/ir returned %d: %s", getRec.Code, getRec.Body.String())
				}
				var loaded schema.ConfigIR
				if err := json.Unmarshal(getRec.Body.Bytes(), &loaded); err != nil {
					t.Fatalf("unmarshal GET response: %v", err)
				}
				// User removes last member from healthy AI while keeping returned PinnedProxies/Policy metadata.
				for i := range loaded.Groups {
					if loaded.Groups[i].Name == "AI" {
						loaded.Groups[i].Proxies = append([]string(nil), tc.proxies...)
					}
				}
				putBody, err := json.Marshal(&loaded)
				if err != nil {
					t.Fatalf("marshal PUT payload: %v", err)
				}
				putRec := httptest.NewRecorder()
				srv.handleConfigIR(putRec, httptest.NewRequest(http.MethodPut, "/api/v1/config/ir", bytes.NewReader(putBody)))
				if putRec.Code != http.StatusOK {
					t.Fatalf("PUT /api/v1/config/ir returned %d: %s", putRec.Code, putRec.Body.String())
				}

				aiAfter := findIRGroup(t, srv.engMgr.GetIR(), "AI")
				if !reflect.DeepEqual(aiAfter.Proxies, []string{"REJECT"}) || len(aiAfter.PinnedProxies) != 0 || len(aiAfter.AutoPrunedProxies) != 0 {
					t.Fatalf("PUT removal of last AI member (%s) was undone: %+v", tc.name, aiAfter)
				}
			})
		}
	})
}
