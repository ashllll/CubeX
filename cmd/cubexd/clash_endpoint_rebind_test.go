package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/clashapi"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

type recordedClashReq struct {
	Method string
	Path   string
	Auth   string
}

type mockClashEndpoint struct {
	srv         *httptest.Server
	port        int
	mu          sync.Mutex
	reqs        []recordedClashReq
	ruleCount   int
	clientIP    string
	connID      string
	activeNode  string
	backupNode  string
	targetGroup string
}

func newMockClashEndpoint(t *testing.T, ruleCount int, clientIP, connID, activeNode, backupNode string) *mockClashEndpoint {
	t.Helper()
	m := &mockClashEndpoint{
		ruleCount:   ruleCount,
		clientIP:    clientIP,
		connID:      connID,
		activeNode:  activeNode,
		backupNode:  backupNode,
		targetGroup: "🇯🇵 日本故转",
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.reqs = append(m.reqs, recordedClashReq{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
		})
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{
					"ads": map[string]any{"ruleCount": m.ruleCount},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			var entry clashapi.ConnectionEntry
			entry.ID = m.connID
			entry.Chains = []string{m.targetGroup, m.activeNode}
			entry.Metadata.SourceIP = m.clientIP
			_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{
				Connections: []clashapi.ConnectionEntry{entry},
			})
		case r.Method == http.MethodDelete && (r.URL.Path == "/connections" || strings.HasPrefix(r.URL.Path, "/connections/")):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			alive := true
			_ = json.NewEncoder(w).Encode(clashapi.ProxiesResponse{
				Proxies: map[string]clashapi.ProxyEntry{
					m.targetGroup: {
						Name: m.targetGroup,
						Type: "Selector",
						Now:  m.activeNode,
						All:  []string{m.activeNode, m.backupNode},
					},
					m.activeNode: {Name: m.activeNode, Type: "Shadowsocks", Alive: &alive},
					m.backupNode: {Name: m.backupNode, Type: "Shadowsocks", Alive: &alive},
				},
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.srv.Close)
	m.port = m.srv.Listener.Addr().(*net.TCPAddr).Port
	return m
}

func (m *mockClashEndpoint) reset() {
	m.mu.Lock()
	m.reqs = nil
	m.mu.Unlock()
}

func (m *mockClashEndpoint) snapshot() []recordedClashReq {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedClashReq, len(m.reqs))
	copy(out, m.reqs)
	return out
}

func TestHotRebindClashPortAndSecret_AllLongLivedClientsTargetNewPortOnly(t *testing.T) {
	prevLogOut := log.Writer()
	t.Cleanup(func() { log.SetOutput(prevLogOut) })

	if config.GlobalRuntimeSpec != nil {
		prevAddr := config.GlobalRuntimeSpec.ClashAPIAddr
		config.GlobalRuntimeSpec.ClashAPIAddr = ""
		t.Cleanup(func() { config.GlobalRuntimeSpec.ClashAPIAddr = prevAddr })
	}

	oldSrv := newMockClashEndpoint(t, 111, "198.51.100.11", "conn-old", "Node-Old-A", "Node-Old-B")
	newSrv := newMockClashEndpoint(t, 222, "203.0.113.22", "conn-new", "Node-New-A", "Node-New-B")

	dir := t.TempDir()
	layout, err := config.EnsureStoreLayout(dir)
	if err != nil {
		t.Fatalf("EnsureStoreLayout failed: %v", err)
	}
	bootIR := schema.NewDefaultIR()
	bootIR.Network.ClashAPIPort = oldSrv.port
	bootIR.Network.ClashSecret = "secret-v1"
	rawIR, err := json.Marshal(bootIR)
	if err != nil {
		t.Fatalf("marshal boot IR failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(layout.DataDir, "config.ir.json"), rawIR, 0600); err != nil {
		t.Fatalf("write boot IR failed: %v", err)
	}

	srv, err := NewServer(dir, 0)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	t.Cleanup(srv.Close)

	ctx := context.Background()

	// Phase 1: before rebind, all long-lived clients hit oldSrv with secret-v1.
	if got := srv.adblockMgr.FetchLiveRuleCount(); got != 111 {
		t.Fatalf("phase1 adblock rule count = %d, want 111", got)
	}
	devs1 := srv.devMgr.GetDevices()
	foundOldIP := false
	for _, d := range devs1 {
		if d.IP == "198.51.100.11" {
			foundOldIP = true
			break
		}
	}
	if !foundOldIP {
		t.Fatalf("phase1 device manager did not discover %s from oldSrv", "198.51.100.11")
	}
	if err := srv.wanHealer.FlushStaleConnections(ctx, "phase1"); err != nil {
		t.Fatalf("phase1 WANHealer failed: %v", err)
	}
	if killed, err := srv.staleFlowKiller.KillNodeConnections(ctx, "Node-Old-A"); err != nil || killed != 1 {
		t.Fatalf("phase1 StaleFlowKiller killed=%d err=%v, want 1 nil", killed, err)
	}
	if _, next := srv.ewmaSched.PenalizeAndRotateNode("Node-Old-A", "phase1", time.Second); next != "Node-Old-B" {
		t.Fatalf("phase1 EWMAScheduler next=%q, want Node-Old-B", next)
	}
	for _, req := range oldSrv.snapshot() {
		if req.Auth != "Bearer secret-v1" {
			t.Fatalf("phase1 oldSrv received unexpected auth %q on %s %s", req.Auth, req.Method, req.Path)
		}
	}
	if got := newSrv.snapshot(); len(got) != 0 {
		t.Fatalf("phase1 newSrv should receive 0 requests, got %+v", got)
	}

	// Phase 2: hot-rebind Clash API port and secret in live runtime IR.
	reboundIR := srv.engMgr.GetIR()
	reboundIR.Network.ClashAPIPort = newSrv.port
	reboundIR.Network.ClashSecret = "secret-v2"
	srv.engMgr.UpdateIR(reboundIR)

	oldSrv.reset()
	newSrv.reset()

	if got := srv.adblockMgr.FetchLiveRuleCount(); got != 222 {
		t.Fatalf("phase2 adblock rule count = %d, want 222", got)
	}
	devs2 := srv.devMgr.GetDevices()
	foundNewIP := false
	for _, d := range devs2 {
		if d.IP == "203.0.113.22" {
			foundNewIP = true
			break
		}
	}
	if !foundNewIP {
		t.Fatalf("phase2 device manager did not discover %s from newSrv", "203.0.113.22")
	}
	if err := srv.wanHealer.FlushStaleConnections(ctx, "phase2"); err != nil {
		t.Fatalf("phase2 WANHealer failed: %v", err)
	}
	if killed, err := srv.staleFlowKiller.KillNodeConnections(ctx, "Node-New-A"); err != nil || killed != 1 {
		t.Fatalf("phase2 StaleFlowKiller killed=%d err=%v, want 1 nil", killed, err)
	}
	if _, next := srv.ewmaSched.PenalizeAndRotateNode("Node-New-A", "phase2", time.Second); next != "Node-New-B" {
		t.Fatalf("phase2 EWMAScheduler next=%q, want Node-New-B", next)
	}

	// Old port MUST receive zero requests and zero Authorization headers after rebind.
	if leaked := oldSrv.snapshot(); len(leaked) != 0 {
		t.Fatalf("old port received %d requests after hot-rebind (credential leak!): %+v", len(leaked), leaked)
	}

	// New port MUST receive every client request with the new Bearer secret.
	newReqs := newSrv.snapshot()
	wantPaths := map[string]bool{
		"GET /providers/rules":         false,
		"GET /connections":             false,
		"DELETE /connections":          false,
		"DELETE /connections/conn-new": false,
		"GET /proxies":                 false,
		"PUT /proxies/":                false,
	}
	for _, req := range newReqs {
		if req.Auth != "Bearer secret-v2" {
			t.Fatalf("phase2 newSrv received unexpected auth %q on %s %s", req.Auth, req.Method, req.Path)
		}
		key := req.Method + " " + req.Path
		if _, ok := wantPaths[key]; ok {
			wantPaths[key] = true
		}
		if req.Method == http.MethodPut && strings.HasPrefix(req.Path, "/proxies/") {
			wantPaths["PUT /proxies/"] = true
		}
	}
	for k, seen := range wantPaths {
		if !seen {
			t.Fatalf("phase2 newSrv missing expected request %q; saw %+v", k, newReqs)
		}
	}

	// Phase 3: clear secret while staying on newSrv; Authorization header must be omitted and oldSrv remains untouched.
	clearedIR := srv.engMgr.GetIR()
	clearedIR.Network.ClashAPIPort = newSrv.port
	clearedIR.Network.ClashSecret = ""
	srv.engMgr.UpdateIR(clearedIR)

	oldSrv.reset()
	newSrv.reset()

	if got := srv.adblockMgr.FetchLiveRuleCount(); got != 222 {
		t.Fatalf("phase3 adblock rule count = %d, want 222", got)
	}
	if err := srv.wanHealer.FlushStaleConnections(ctx, "phase3"); err != nil {
		t.Fatalf("phase3 WANHealer failed: %v", err)
	}
	if leaked := oldSrv.snapshot(); len(leaked) != 0 {
		t.Fatalf("phase3 oldSrv received %d requests: %+v", len(leaked), leaked)
	}
	phase3Reqs := newSrv.snapshot()
	if len(phase3Reqs) < 2 {
		t.Fatalf("phase3 expected >=2 requests on newSrv, got %+v", phase3Reqs)
	}
	for _, req := range phase3Reqs {
		if req.Auth != "" {
			t.Fatalf("phase3 expected empty Authorization after clearing secret, got %q on %s %s", req.Auth, req.Method, req.Path)
		}
	}
}
