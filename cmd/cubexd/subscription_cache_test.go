package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/sub"
)

// Exercise the full refresh path without launching a process on a developer host.
func successfulRefresh(s *Server) *subscriptionRefresher {
	r := s.newSubscriptionRefresher()
	r.reloadWithNotice = nil
	r.reload = func() error { return nil }
	return r
}

func TestDisabledSubscriptionRefreshKeepsCacheOutOfActiveGroups(t *testing.T) {
	var hits atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "proxies:\n  - {name: Japan, type: ss, server: 198.51.100.10, port: 8388, cipher: aes-128-gcm, password: test}\n")
	}))
	defer remote.Close()
	t.Setenv("CUBEX_STORE_DIR", t.TempDir())
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "off", Name: "Off", URL: remote.URL, Enabled: false, NodeCount: 1},
		{ID: "on", Name: "On", URL: remote.URL, Enabled: true, NodeCount: 1},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "[Off] Japan", Type: "ss", Server: "198.51.100.12", Port: 8388, Cipher: "aes-128-gcm", Password: "test", SubID: "off"},
		{Name: "[On] Japan", Type: "ss", Server: "198.51.100.11", Port: 8388, Cipher: "aes-128-gcm", Password: "test", SubID: "on"},
	}
	ir.Groups = []schema.StrategyGroup{{Name: "Gemini & Antigravity", Type: "select", Proxies: []string{"[Off] Japan", "[On] Japan"}, Now: "[Off] Japan"}}
	mgr := engine.NewManager(t.TempDir(), ir)
	mgr.Stop()
	srv := &Server{engMgr: mgr, logBuffer: NewRingLogBuffer(128), autoSyncGuard: sub.NewAutoSyncGuard(), allowPrivateSubTargets: true}
	srv.autoSyncGuard.SetInitialState(ir.Proxies)
	rec := httptest.NewRecorder()
	srv.handleSubUpdate(rec, httptest.NewRequest(http.MethodPost, "/api/v1/sub/update", strings.NewReader(`{"id":"off"}`)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "skipped") || hits.Load() != 0 || len(mgr.GetIR().Proxies) != 2 {
		t.Fatalf("disabled update: %d %s", rec.Code, rec.Body.String())
	}
	n, _, failures, err := srv.updateAllSubscriptionsWithOptions(false)
	if n != 1 || len(failures) != 0 || hits.Load() != 1 || err == nil || !strings.Contains(err.Error(), "engine manager is stopping") {
		t.Fatalf("expected one successful fetch before the stopped engine refused reload, n=%d err=%v", n, err)
	}
	if nodes := collectSubProxies(mgr.GetIR().Proxies, "on"); len(nodes) != 1 || nodes[0].Server != "198.51.100.11" {
		t.Fatal("failed reload changed active cache")
	}
	if n, _, failures, err := successfulRefresh(srv).UpdateAll(t.Context(), false); err != nil || n != 1 || len(failures) != 0 || hits.Load() != 2 {
		t.Fatalf("retry failed: %v %v", err, failures)
	}
	got := mgr.GetIR()
	for id, want := range map[string]string{"off": "198.51.100.12", "on": "198.51.100.10"} {
		nodes := collectSubProxies(got.Proxies, id)
		if len(nodes) != 1 || nodes[0].Server != want {
			t.Fatalf("incorrect cached nodes for %s", id)
		}
	}
	for _, group := range got.Groups {
		if group.Now == "[Off] Japan" {
			t.Fatal("disabled node still selected")
		}
		for _, name := range group.Proxies {
			if name == "[Off] Japan" {
				t.Fatal("disabled node present in an active group")
			}
		}
	}
}
