package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/sub"
)

func overQuotaFetchResult(names ...string) *sub.FetchResult {
	nodes := make([]schema.ProxyNode, 0, len(names))
	for _, n := range names {
		nodes = append(nodes, schema.ProxyNode{Name: n, Type: "ss", Server: strings.ToLower(strings.ReplaceAll(n, " ", "-")) + ".example.com", Port: 443})
	}
	return &sub.FetchResult{Nodes: nodes, NodeCount: len(nodes), Upload: 400, Download: 200, Total: 500, Expire: 5000}
}

func TestSubscriptionRefresherSingleOverQuotaKeepsNodesAndWarns(t *testing.T) {
	h := newRefreshHarness(refreshBaseIR())
	h.fetcher.results["https://sub.example.com/auto"] = overQuotaFetchResult("Over New 1", "Over New 2")
	res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if res.Err != nil || res.Body["status"] != "updated" {
		t.Fatalf("over-quota update should succeed without error, got err=%v body=%v", res.Err, res.Body)
	}
	if h.guard.calls != 1 || len(h.guard.nodes) == 0 {
		t.Fatalf("expected guard to load nodes, calls=%d nodes=%d", h.guard.calls, len(h.guard.nodes))
	}
	if len(h.applied) != 1 || len(collectSubProxies(h.applied[0].Proxies, "auto-on")) != 2 {
		t.Fatalf("expected all over-quota subscription nodes retained, applied=%d", len(h.applied))
	}
	if !h.hasLog("WARN", "SUB_QUOTA", "Auto Sub") {
		t.Fatalf("expected over-quota warning log with subscription name, entries=%v", h.logger.entries)
	}
	if !h.hasLog("WARN", "SUB_QUOTA", "600 B") || !h.hasLog("WARN", "SUB_QUOTA", "500 B") {
		t.Fatalf("expected over-quota warning log with used/total, entries=%v", h.logger.entries)
	}
}

func TestSubscriptionRefresherBatchOverQuotaKeepsNodesAndWarns(t *testing.T) {
	h := newRefreshHarness(refreshBaseIR())
	h.guard = nil
	h.refresher.guard = nil
	h.fetcher.results["https://sub.example.com/auto"] = overQuotaFetchResult("Over New 1", "Over New 2")
	h.fetcher.results["https://sub.example.com/manual"] = newAutoSubResult("Manual New")
	updated, _, failures, err := h.refresher.UpdateAll(context.Background(), false)
	if err != nil || len(failures) != 0 || updated != 2 {
		t.Fatalf("batch over-quota update should succeed, updated=%d failures=%v err=%v", updated, failures, err)
	}
	if len(h.applied) != 1 || len(collectSubProxies(h.applied[0].Proxies, "auto-on")) != 2 {
		t.Fatalf("expected all over-quota batch nodes retained")
	}
	if !h.hasLog("WARN", "SUB_QUOTA", "Auto Sub") {
		t.Fatalf("expected batch over-quota warning log, entries=%v", h.logger.entries)
	}
}

func TestSubscriptionRefresherOverQuotaExactBoundaryKeepsNodesAndWarns(t *testing.T) {
	h := newRefreshHarness(refreshBaseIR())
	res := overQuotaFetchResult("Boundary Node")
	res.Upload, res.Download, res.Total = 500, 0, 500
	h.fetcher.results["https://sub.example.com/auto"] = res
	got := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if got.Err != nil || got.Body["status"] != "updated" {
		t.Fatalf("boundary over-quota update failed: err=%v body=%v", got.Err, got.Body)
	}
	if len(collectSubProxies(h.applied[0].Proxies, "auto-on")) != 1 {
		t.Fatalf("expected boundary over-quota node retained")
	}
	if !h.hasLog("WARN", "SUB_QUOTA", "Auto Sub") {
		t.Fatalf("expected boundary over-quota warning log, entries=%v", h.logger.entries)
	}
}

func TestSystemStatusExposesOverQuotaWarningsWithoutAffectingNodes(t *testing.T) {
	tmpDir := t.TempDir()
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "glados", Name: "Glados", Enabled: true, UsedBytes: 542819137492, TotalBytes: 536870912000},
		{ID: "ok", Name: "OKSub", Enabled: true, UsedBytes: 1, TotalBytes: 100},
		{ID: "off", Name: "OffSub", Enabled: false, UsedBytes: 999, TotalBytes: 100},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "DIRECT", Type: "direct"},
		{Name: "[Glados] A", Type: "trojan", Server: "203.0.113.1", Port: 443, Password: "pw", SubID: "glados"},
	}
	engMgr := engine.NewManager(tmpDir, ir)
	srv := &Server{workDir: tmpDir, engMgr: engMgr, logBuffer: NewRingLogBuffer(20)}

	rec := httptest.NewRecorder()
	srv.handleSystemStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from handleSystemStatus, got %d", rec.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(st["subscription_quota_warnings"])
	var warnings []schema.OverQuotaSubscription
	if err := json.Unmarshal(raw, &warnings); err != nil {
		t.Fatalf("decode subscription_quota_warnings: %v (raw=%s)", err, raw)
	}
	if len(warnings) != 1 || warnings[0].ID != "glados" || warnings[0].Name != "Glados" ||
		warnings[0].UsedBytes != 542819137492 || warnings[0].TotalBytes != 536870912000 {
		t.Fatalf("unexpected quota warnings: %+v", warnings)
	}
	if st["total_proxies"] != float64(2) {
		t.Fatalf("expected over-quota nodes still present in IR, total_proxies=%v", st["total_proxies"])
	}
}
