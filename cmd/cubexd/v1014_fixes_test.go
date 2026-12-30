package main

import (
	"bytes"
	"encoding/json"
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

func TestV1014_PublicNodeServerAndSuspectLowDelayMarking(t *testing.T) {
	if !isPublicNodeServer("example.com") || !isPublicNodeServer("1.1.1.1") {
		t.Fatalf("expected public domain/IP to be classified as public")
	}
	for _, priv := range []string{"", "localhost", "nas.local", "router.lan", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fc00::1"} {
		if isPublicNodeServer(priv) {
			t.Fatalf("expected %q to NOT be classified as public server", priv)
		}
	}

	var fakeDelay atomic.Int64
	fakeDelay.Store(2)
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/proxies/") && strings.HasSuffix(r.URL.Path, "/delay"):
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": fakeDelay.Load()})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer clashSrv.Close()

	var clashPort int
	_, _ = fmt.Sscanf(strings.TrimPrefix(clashSrv.URL, "http://127.0.0.1:"), "%d", &clashPort)

	srv := &Server{
		delayCache:   make(map[string]delayCacheEntry),
		delaySFGroup: make(map[string]*delayFlightCall),
		logBuffer:    NewRingLogBuffer(16),
	}

	pubNode := schema.ProxyNode{Name: "HK-Public", Type: "vless", Server: "hk.example.com", Port: 443}
	res := srv.executeNodeRealDelayProbe(pubNode, clashPort, "")
	if res.Delay != 2 || res.Status != "ok_suspect_low" {
		t.Fatalf("expected public node with 2ms to be marked ok_suspect_low, got %+v", res)
	}

	privNode := schema.ProxyNode{Name: "LAN-Relay", Type: "vless", Server: "192.168.1.2", Port: 443}
	resPriv := srv.executeNodeRealDelayProbe(privNode, clashPort, "")
	if resPriv.Delay != 2 || resPriv.Status != "ok" {
		t.Fatalf("expected private node with 2ms to stay ok, got %+v", resPriv)
	}

	fakeDelay.Store(48)
	resNormal := srv.executeNodeRealDelayProbe(pubNode, clashPort, "")
	if resNormal.Delay != 48 || resNormal.Status != "ok" {
		t.Fatalf("expected public node with 48ms to stay ok, got %+v", resNormal)
	}
}

func TestV1014_SubBatchAddSkipsFailedAndSingleSubDropGuardPreservesMeta(t *testing.T) {
	// 1. Mock upstream subscription servers: one good (12 nodes), one failing (500)
	var goodNodeCount = 12
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "upstream maintenance", http.StatusBadGateway)
			return
		}
		var sb strings.Builder
		sb.WriteString("proxies:\n")
		for i := 1; i <= goodNodeCount; i++ {
			fmt.Fprintf(&sb, "  - {name: Node-%02d, type: ss, server: %d.example.com, port: 443, cipher: aes-128-gcm, password: pwd}\n", i, i)
		}
		_, _ = w.Write([]byte(sb.String()))
	}))
	defer subSrv.Close()

	dir := t.TempDir()
	ir := schema.NewDefaultIR()
	engMgr := engine.NewManager(dir, ir)
	guard := sub.NewAutoSyncGuard()
	srv := &Server{
		workDir:                dir,
		engMgr:                 engMgr,
		autoSyncGuard:          guard,
		logBuffer:              NewRingLogBuffer(32),
		allowPrivateSubTargets: true,
	}

	// Test batch-add skips /bad and returns failed_items
	batchBody, _ := json.Marshal(map[string]any{
		"items": []map[string]string{
			{"name": "GoodSub", "url": subSrv.URL + "/good"},
			{"name": "BadSub", "url": subSrv.URL + "/bad"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/config/subscriptions/batch-add", bytes.NewReader(batchBody))
	rec := httptest.NewRecorder()
	srv.handleSubBatchAdd(rec, req)

	var batchResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &batchResp); err != nil {
		t.Fatal(err)
	}
	if batchResp["ok"] != true || int(batchResp["added_subs"].(float64)) != 1 || int(batchResp["failed_count"].(float64)) != 1 {
		t.Fatalf("unexpected batch-add response: %+v", batchResp)
	}
	guard.SetInitialState(engMgr.GetIR().Proxies)

	// Add a big secondary subscription directly so global count stays high (>100), testing per-sub drop guard
	curIR := engMgr.GetIR()
	subID := curIR.Subscriptions[0].ID
	for i := 1; i <= 100; i++ {
		curIR.Proxies = append(curIR.Proxies, schema.ProxyNode{
			Name: fmt.Sprintf("[Anchor] A-%d", i), Type: "ss", Server: "a.example.com", Port: 443, SubID: "sub_anchor",
		})
	}
	curIR.Subscriptions = append(curIR.Subscriptions, schema.Subscription{ID: "sub_anchor", Name: "Anchor", Enabled: true, NodeCount: 100})
	engMgr.UpdateIR(curIR)
	guard.SetInitialState(engMgr.GetIR().Proxies)

	// Now GoodSub drops from 12 nodes to 1 node (8.3% < 30%)
	goodNodeCount = 1
	updBody, _ := json.Marshal(map[string]any{"id": subID, "force": false})
	reqUpd := httptest.NewRequest(http.MethodPost, "/api/v1/config/subscriptions/update", bytes.NewReader(updBody))
	recUpd := httptest.NewRecorder()
	srv.handleSubUpdate(recUpd, reqUpd)

	var updResp map[string]any
	if err := json.Unmarshal(recUpd.Body.Bytes(), &updResp); err != nil {
		t.Fatal(err)
	}
	if updResp["status"] != "circuit_broken" {
		t.Fatalf("expected single-sub drop circuit_broken, got %+v", updResp)
	}
	afterIR := engMgr.GetIR()
	if afterIR.Subscriptions[0].NodeCount != 12 {
		t.Fatalf("expected preserved NodeCount=12 after circuit break, got %d", afterIR.Subscriptions[0].NodeCount)
	}
}
