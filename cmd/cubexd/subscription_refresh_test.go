package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/sub"
)

type fakeSubFetcher struct {
	calls   []string
	results map[string]*sub.FetchResult
	errs    map[string]error
}

func (f *fakeSubFetcher) FetchWithContext(_ context.Context, url string) (*sub.FetchResult, error) {
	f.calls = append(f.calls, url)
	if err := f.errs[url]; err != nil {
		return nil, err
	}
	if res, ok := f.results[url]; ok {
		return res, nil
	}
	return &sub.FetchResult{}, nil
}

type fakeSnapshotWriter struct {
	calls []snapshotSaveCall
}

type snapshotSaveCall struct {
	subMeta  schema.Subscription
	oldNodes []schema.ProxyNode
	reason   string
}

func (f *fakeSnapshotWriter) SaveIfChanged(subMeta schema.Subscription, oldNodes []schema.ProxyNode, reason string) (bool, error) {
	f.calls = append(f.calls, snapshotSaveCall{subMeta: subMeta, oldNodes: append([]schema.ProxyNode(nil), oldNodes...), reason: reason})
	return true, nil
}

type fakeRefreshLogger struct {
	entries []refreshLogEntry
}

type refreshLogEntry struct {
	level  string
	module string
	msg    string
}

func (f *fakeRefreshLogger) Add(level, module, msg string) {
	f.entries = append(f.entries, refreshLogEntry{level: level, module: module, msg: msg})
}

type fakeRefreshGuard struct {
	calls   int
	nodes   []schema.ProxyNode
	quota   sub.QuotaTelemetry
	force   bool
	outcome sub.SyncOutcome
	message string
	err     error
}

func (g *fakeRefreshGuard) EvaluateAndSync(ctx context.Context, validNodes []schema.ProxyNode, quota sub.QuotaTelemetry, forceReload bool, reloadEngineFn func(context.Context, []schema.ProxyNode) error) (*sub.SyncExecutionReport, error) {
	g.calls++
	g.nodes = append([]schema.ProxyNode(nil), validNodes...)
	g.quota = quota
	g.force = forceReload
	if g.err != nil {
		return nil, g.err
	}
	outcome := g.outcome
	if outcome == "" {
		outcome = sub.OutcomeAppliedAndReload
	}
	if outcome == sub.OutcomeAppliedAndReload {
		if err := reloadEngineFn(ctx, validNodes); err != nil {
			return nil, err
		}
	}
	return &sub.SyncExecutionReport{Outcome: outcome, Message: g.message}, nil
}

type refreshHarness struct {
	refresher         *subscriptionRefresher
	fetcher           *fakeSubFetcher
	guard             *fakeRefreshGuard
	snapshots         *fakeSnapshotWriter
	logger            *fakeRefreshLogger
	ir                *schema.ConfigIR
	applied           []*schema.ConfigIR
	reloadCalls       int
	reloadNoticeCalls int
	gcCalls           int
	locks             int
	unlocks           int
	probes            [][]string
	reloadErr         error
	applyErr          error
	events            []string
	logs              []string
	now               time.Time
}

func newRefreshHarness(ir *schema.ConfigIR) *refreshHarness {
	h := &refreshHarness{
		fetcher:   &fakeSubFetcher{results: map[string]*sub.FetchResult{}, errs: map[string]error{}},
		guard:     &fakeRefreshGuard{},
		snapshots: &fakeSnapshotWriter{},
		logger:    &fakeRefreshLogger{},
		ir:        ir,
		now:       time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	r := &subscriptionRefresher{
		fetcher:   h.fetcher,
		guard:     h.guard,
		snapshots: h.snapshots,
		logger:    h.logger,
		lock: func() {
			h.locks++
			h.events = append(h.events, "lock")
		},
		unlock: func() {
			h.unlocks++
			h.events = append(h.events, "unlock")
		},
		getIR: func() *schema.ConfigIR { return h.ir },
		apply: func(ir *schema.ConfigIR) error {
			h.events = append(h.events, "apply")
			if h.applyErr != nil {
				return h.applyErr
			}
			h.applied = append(h.applied, ir.Clone())
			return nil
		},
		reload: func() error {
			h.events = append(h.events, "reload")
			h.reloadCalls++
			return h.reloadErr
		},
		reloadWithNotice: func(resp map[string]any) error {
			h.events = append(h.events, "reload_with_notice")
			h.reloadNoticeCalls++
			if h.reloadErr != nil {
				resp["reload_error"] = h.reloadErr.Error()
				resp["warning"] = "订阅更新已保存，但代理内核重载异常: " + h.reloadErr.Error()
			}
			return h.reloadErr
		},
		scheduleProbe: func(ids []string) {
			h.events = append(h.events, "probe")
			h.probes = append(h.probes, append([]string(nil), ids...))
		},
		gc: func() {
			h.events = append(h.events, "gc")
			h.gcCalls++
		},
		logf: func(format string, args ...any) {
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
		},
		now: func() time.Time { return h.now },
	}
	h.refresher = r
	return h
}

func (h *refreshHarness) eventIndex(name string) int {
	for i, e := range h.events {
		if e == name {
			return i
		}
	}
	return -1
}

func (h *refreshHarness) hasLog(level, module, substr string) bool {
	for _, e := range h.logger.entries {
		if e.level == level && e.module == module && strings.Contains(e.msg, substr) {
			return true
		}
	}
	return false
}

func refreshBaseIR() *schema.ConfigIR {
	ir := schema.NewDefaultIR()
	manual := false
	ir.Subscriptions = []schema.Subscription{
		{ID: "auto-on", Name: "Auto Sub", URL: "https://sub.example.com/auto", Enabled: true, NodeCount: 2},
		{ID: "auto-off", Name: "Manual Sub", URL: "https://sub.example.com/manual", Enabled: true, AutoUpdate: &manual, NodeCount: 1},
		{ID: "disabled", Name: "Disabled Sub", URL: "https://sub.example.com/disabled", Enabled: false, NodeCount: 1},
		{ID: "empty-url", Name: "Empty URL", URL: "", Enabled: true, NodeCount: 0},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "DIRECT", Type: "direct"},
		{Name: "REJECT", Type: "reject"},
		{Name: "[Auto Sub] A", Type: "ss", SubID: "auto-on", Server: "a.example.com", Port: 443},
		{Name: "[Auto Sub] B", Type: "ss", SubID: "auto-on", Server: "b.example.com", Port: 443},
		{Name: "[Manual Sub] M", Type: "ss", SubID: "auto-off", Server: "m.example.com", Port: 443},
		{Name: "[Disabled Sub] D", Type: "ss", SubID: "disabled", Server: "d.example.com", Port: 443},
	}
	return ir
}

func refreshCollapseIR() *schema.ConfigIR {
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{{ID: "auto-on", Name: "Auto Sub", URL: "https://sub.example.com/auto", Enabled: true, NodeCount: 12}}
	ir.Proxies = []schema.ProxyNode{{Name: "DIRECT", Type: "direct"}}
	for i := 1; i <= 12; i++ {
		ir.Proxies = append(ir.Proxies, schema.ProxyNode{
			Name: fmt.Sprintf("[Auto Sub] Old-%02d", i), Type: "ss", SubID: "auto-on",
			Server: fmt.Sprintf("old%d.example.com", i), Port: 443,
		})
	}
	return ir
}

func newAutoSubResult(names ...string) *sub.FetchResult {
	nodes := make([]schema.ProxyNode, 0, len(names))
	for _, n := range names {
		nodes = append(nodes, schema.ProxyNode{Name: n, Type: "ss", Server: strings.ToLower(strings.ReplaceAll(n, " ", "-")) + ".example.com", Port: 443})
	}
	return &sub.FetchResult{Nodes: nodes, NodeCount: len(nodes), Upload: 100, Download: 200, Total: 1000, Expire: 5000}
}

func TestSubscriptionRefresherSingleFetchFailurePreservesCache(t *testing.T) {
	ir := refreshBaseIR()
	h := newRefreshHarness(ir)
	h.fetcher.errs["https://sub.example.com/auto"] = &sub.FetchError{Category: "http_status", Domain: "sub.example.com", HTTPStatus: 503, Message: "upstream 503"}
	res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if res.Err != nil || res.NotFound {
		t.Fatalf("expected fetch_failed body, got err=%v notFound=%v", res.Err, res.NotFound)
	}
	if res.Body["ok"] != false || res.Body["status"] != "fetch_failed" || res.Body["error_category"] != "http_status" {
		t.Fatalf("unexpected failure body: %v", res.Body)
	}
	if fmt.Sprintf("%v", res.Body["total_nodes"]) != "2" || fmt.Sprintf("%v", res.Body["http_status"]) != "503" {
		t.Fatalf("expected preserved node count and http status in body: %v", res.Body)
	}
	if len(h.applied) != 1 {
		t.Fatalf("expected one apply preserving subscription record, got %d", len(h.applied))
	}
	applied := h.applied[0]
	if len(collectSubProxies(applied.Proxies, "auto-on")) != 2 {
		t.Fatalf("expected old cached nodes preserved, got %v", applied.Proxies)
	}
	if applied.Subscriptions[0].LastStatus != "error" || applied.Subscriptions[0].LastErrorCategory != "http_status" || applied.Subscriptions[0].LastErrorHTTP != 503 {
		t.Fatalf("expected fetch error record, got %+v", applied.Subscriptions[0])
	}
	if h.guard.calls != 0 || h.reloadCalls != 0 || h.reloadNoticeCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
		t.Fatalf("expected no guard/reload/probe/gc/snapshot on fetch failure, guard=%d reload=%d notice=%d probes=%v gc=%d snaps=%d", h.guard.calls, h.reloadCalls, h.reloadNoticeCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
	}
	if h.locks != 1 || h.unlocks != 1 {
		t.Fatalf("expected lock pair around update, locks=%d unlocks=%d", h.locks, h.unlocks)
	}
	if !h.hasLog("WARN", "SUB", "已保留现有节点") {
		t.Fatalf("expected fetch failure log, entries=%v", h.logger.entries)
	}
}

func TestSubscriptionRefresherSingleCollapseCircuitAndForceOverride(t *testing.T) {
	// Default update: 12 -> 1 collapses and keeps cached nodes.
	h := newRefreshHarness(refreshCollapseIR())
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1")
	res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if res.Err != nil || res.Body["status"] != "circuit_broken" || fmt.Sprintf("%v", res.Body["total_nodes"]) != "12" {
		t.Fatalf("expected collapse circuit break body, got err=%v body=%v", res.Err, res.Body)
	}
	if !strings.Contains(fmt.Sprintf("%v", res.Body["message"]), "节点异常暴跌") {
		t.Fatalf("expected collapse message, got %v", res.Body["message"])
	}
	if len(h.applied) != 1 || len(collectSubProxies(h.applied[0].Proxies, "auto-on")) != 12 {
		t.Fatalf("expected old 12 nodes preserved on collapse")
	}
	if h.applied[0].Subscriptions[0].LastStatus != "circuit_broken" || h.applied[0].Subscriptions[0].LastErrorCategory != "circuit_broken" {
		t.Fatalf("expected circuit broken record, got %+v", h.applied[0].Subscriptions[0])
	}
	if h.guard.calls != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
		t.Fatalf("expected collapse path to stop before guard/reload/snapshot, guard=%d reload=%d probes=%v gc=%d snaps=%d", h.guard.calls, h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
	}
	if !h.hasLog("WARN", "SUB_GUARD", "节点异常暴跌") {
		t.Fatalf("expected circuit break log, entries=%v", h.logger.entries)
	}

	// Force update bypasses collapse protection, writes snapshot, applies/reloads/probes/gc in order.
	ir := refreshCollapseIR()
	h = newRefreshHarness(ir)
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1")
	res = h.refresher.UpdateOne(context.Background(), "auto-on", true)
	if res.Err != nil || res.Body["status"] != "updated" || fmt.Sprintf("%v", res.Body["total_nodes"]) != "1" {
		t.Fatalf("expected forced update success, got err=%v body=%v", res.Err, res.Body)
	}
	if h.guard.calls != 1 || !h.guard.force {
		t.Fatalf("expected guard called with force=true, calls=%d force=%v", h.guard.calls, h.guard.force)
	}
	if h.guard.quota.Upload != 100 || h.guard.quota.Download != 200 || h.guard.quota.Total != 1000 || h.guard.quota.Expire != 5000 {
		t.Fatalf("expected quota passed to guard, got %+v", h.guard.quota)
	}
	if len(h.snapshots.calls) != 1 || h.snapshots.calls[0].subMeta.ID != "auto-on" || len(h.snapshots.calls[0].oldNodes) != 12 || h.snapshots.calls[0].reason != "订阅更新前自动备份" {
		t.Fatalf("expected pre-update snapshot of old nodes, got %+v", h.snapshots.calls)
	}
	if len(h.applied) != 1 {
		t.Fatalf("expected one apply, got %d", len(h.applied))
	}
	newNodes := collectSubProxies(h.applied[0].Proxies, "auto-on")
	if len(newNodes) != 1 || newNodes[0].Name != "[Auto Sub] New-1" {
		t.Fatalf("expected prefixed new node, got %+v", newNodes)
	}
	if h.applied[0].Subscriptions[0].UpdatedAt != h.now || h.applied[0].Subscriptions[0].LastStatus != "ok" {
		t.Fatalf("expected updated metadata at fixed now, got %+v", h.applied[0].Subscriptions[0])
	}
	if h.reloadCalls != 1 || h.reloadNoticeCalls != 0 || len(h.probes) != 1 || len(h.probes[0]) != 1 || h.probes[0][0] != "auto-on" || h.gcCalls != 1 {
		t.Fatalf("expected reload/probe/gc once, reload=%d notice=%d probes=%v gc=%d", h.reloadCalls, h.reloadNoticeCalls, h.probes, h.gcCalls)
	}
	if h.eventIndex("lock") > h.eventIndex("apply") || h.eventIndex("apply") > h.eventIndex("reload") || h.eventIndex("reload") > h.eventIndex("probe") || h.eventIndex("probe") > h.eventIndex("gc") || h.eventIndex("gc") > h.eventIndex("unlock") {
		t.Fatalf("unexpected event order: %v", h.events)
	}
}

func TestSubscriptionRefresherGuardOutcomesAndErrors(t *testing.T) {
	cases := []struct {
		name         string
		outcome      sub.SyncOutcome
		status       string
		appliedCount int
		reloadCount  int
		probeCount   int
		gcCount      int
		logLevel     string
		logSubstr    string
	}{
		{"applied", sub.OutcomeAppliedAndReload, "updated", 1, 1, 1, 1, "INFO", "单订阅更新已平滑生效"},
		{"skipped_unchanged", sub.OutcomeSkippedUnchanged, "skipped_unchanged", 1, 0, 0, 1, "INFO", "单订阅防抖静默跳过"},
		{"circuit_broken", sub.OutcomeCircuitBroken, "circuit_broken", 0, 0, 0, 1, "WARN", "单订阅熔断保护"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRefreshHarness(refreshBaseIR())
			h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
			h.guard.outcome = tc.outcome
			h.guard.message = "guard decided"
			res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
			if res.Err != nil || res.Body["status"] != tc.status || res.Body["message"] != "guard decided" {
				t.Fatalf("unexpected result err=%v body=%v", res.Err, res.Body)
			}
			if len(h.applied) != tc.appliedCount || h.reloadCalls != tc.reloadCount || len(h.probes) != tc.probeCount || h.gcCalls != tc.gcCount {
				t.Fatalf("unexpected side effects applied=%d reload=%d probes=%v gc=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls)
			}
			if h.guard.calls != 1 {
				t.Fatalf("expected guard call, got %d", h.guard.calls)
			}
			if !h.hasLog(tc.logLevel, "SUB_GUARD", tc.logSubstr) {
				t.Fatalf("expected guard log %s/%s, entries=%v", tc.logLevel, tc.logSubstr, h.logger.entries)
			}
			if len(h.snapshots.calls) != 0 && tc.outcome != sub.OutcomeAppliedAndReload {
				t.Fatalf("expected no snapshot for non-applied guard outcome, got %d", len(h.snapshots.calls))
			}
		})
	}

	t.Run("guard_error", func(t *testing.T) {
		h := newRefreshHarness(refreshBaseIR())
		h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
		h.guard.err = errors.New("guard failed")
		res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
		if res.Err == nil || res.Err.Error() != "guard failed" {
			t.Fatalf("expected guard error, got %v", res.Err)
		}
		if len(h.applied) != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
			t.Fatalf("expected no apply/reload/probe/gc after guard error, applied=%d reload=%d probes=%v gc=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls)
		}
	})

	t.Run("apply_failure_stops_guard_callback", func(t *testing.T) {
		h := newRefreshHarness(refreshBaseIR())
		h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
		h.applyErr = errors.New("persist failed")
		res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
		if res.Err == nil || res.Err.Error() != "persist failed" {
			t.Fatalf("expected apply error propagation, got %v", res.Err)
		}
		if h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
			t.Fatalf("expected callback to stop before reload/probe/gc, reload=%d probes=%v gc=%d", h.reloadCalls, h.probes, h.gcCalls)
		}
	})
}

func TestSubscriptionRefresherEntityMismatchForcesGuardAndSkips(t *testing.T) {
	// Enabled subscription declares nodes but has zero local entities -> force guard self-heal.
	ir := refreshBaseIR()
	filtered := make([]schema.ProxyNode, 0, len(ir.Proxies))
	for _, p := range ir.Proxies {
		if p.SubID != "auto-on" {
			filtered = append(filtered, p)
		}
	}
	ir.Proxies = filtered
	h := newRefreshHarness(ir)
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
	res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if res.Err != nil || res.Body["status"] != "updated" {
		t.Fatalf("expected self-heal update, got err=%v body=%v", res.Err, res.Body)
	}
	if h.guard.calls != 1 || !h.guard.force {
		t.Fatalf("expected guard force=true on entity mismatch, calls=%d force=%v", h.guard.calls, h.guard.force)
	}
	if !h.hasLog("INFO", "SUB_GUARD", "已绕过防抖强制自愈补拉") {
		t.Fatalf("expected entity mismatch log, entries=%v", h.logger.entries)
	}

	// Normal subscription with force=false keeps guard force false.
	h = newRefreshHarness(refreshBaseIR())
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
	if res := h.refresher.UpdateOne(context.Background(), "auto-on", false); res.Err != nil {
		t.Fatalf("normal update failed: %v", res.Err)
	}
	if h.guard.calls != 1 || h.guard.force {
		t.Fatalf("expected guard force=false without mismatch, calls=%d force=%v", h.guard.calls, h.guard.force)
	}

	// Disabled, empty URL and missing subscriptions are skipped without upstream fetch.
	h = newRefreshHarness(refreshBaseIR())
	for _, id := range []string{"disabled", "empty-url"} {
		res := h.refresher.UpdateOne(context.Background(), id, false)
		if res.Err != nil || res.Body["status"] != "skipped" || fmt.Sprintf("%v", res.Body["total_nodes"]) != "6" {
			t.Fatalf("expected skipped result for %s, got err=%v body=%v", id, res.Err, res.Body)
		}
	}
	if res := h.refresher.UpdateOne(context.Background(), "missing", false); !res.NotFound || res.Err != nil {
		t.Fatalf("expected not found result for missing subscription, got %+v", res)
	}
	if len(h.fetcher.calls) != 0 {
		t.Fatalf("expected zero upstream requests for skipped/missing subscriptions, got %v", h.fetcher.calls)
	}
	if len(h.applied) != 0 || h.reloadCalls != 0 || h.guard.calls != 0 {
		t.Fatalf("expected no apply/reload/guard for skipped subscriptions")
	}
}

func TestSubscriptionRefresherNoGuardUsesReloadNotice(t *testing.T) {
	h := newRefreshHarness(refreshBaseIR())
	h.guard = nil
	h.refresher.guard = nil
	h.reloadErr = errors.New("reload boom")
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
	res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if res.Err != nil || res.Body["ok"] != true || res.Body["status"] != "updated" {
		t.Fatalf("expected updated body despite notice error, got err=%v body=%v", res.Err, res.Body)
	}
	if !strings.Contains(fmt.Sprintf("%v", res.Body["warning"]), "reload boom") || !strings.Contains(fmt.Sprintf("%v", res.Body["reload_error"]), "reload boom") {
		t.Fatalf("expected reload notice fields in response, body=%v", res.Body)
	}
	if h.reloadNoticeCalls != 1 || h.reloadCalls != 0 || len(h.applied) != 1 || len(h.snapshots.calls) != 1 || len(h.probes) != 1 || h.gcCalls != 1 {
		t.Fatalf("unexpected no-guard side effects notice=%d reload=%d applied=%d snapshots=%d probes=%v gc=%d", h.reloadNoticeCalls, h.reloadCalls, len(h.applied), len(h.snapshots.calls), h.probes, h.gcCalls)
	}
	if got := strings.Join(h.events, ","); got != "lock,apply,reload_with_notice,probe,gc,unlock" {
		t.Fatalf("unexpected event order: %s", got)
	}
}

func TestSubscriptionRefresherBatchSelectionAndProbe(t *testing.T) {
	h := newRefreshHarness(refreshBaseIR())
	h.guard = nil
	h.refresher.guard = nil
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("Auto New")
	h.fetcher.results["https://sub.example.com/manual"] = newAutoSubResult("Manual New")
	updated, total, failures, err := h.refresher.UpdateAll(context.Background(), true)
	if err != nil || len(failures) != 0 || updated != 1 || total != 3 {
		t.Fatalf("unexpected auto-only batch result updated=%d total=%d failures=%v err=%v", updated, total, failures, err)
	}
	if len(h.fetcher.calls) != 1 || h.fetcher.calls[0] != "https://sub.example.com/auto" {
		t.Fatalf("expected only auto-on fetch in cron/startup mode, calls=%v", h.fetcher.calls)
	}
	if len(h.applied) != 1 || h.reloadCalls != 1 || len(h.snapshots.calls) != 1 || len(h.probes) != 1 || len(h.probes[0]) != 1 || h.probes[0][0] != "auto-on" || h.gcCalls != 1 {
		t.Fatalf("unexpected auto-only batch side effects applied=%d reload=%d snaps=%d probes=%v gc=%d", len(h.applied), h.reloadCalls, len(h.snapshots.calls), h.probes, h.gcCalls)
	}
	if len(collectSubProxies(h.applied[0].Proxies, "auto-off")) != 1 || len(collectSubProxies(h.applied[0].Proxies, "disabled")) != 1 {
		t.Fatalf("expected cached manual/disabled nodes preserved, proxies=%v", h.applied[0].Proxies)
	}
	if h.applied[0].Subscriptions[0].UpdatedAt != h.now || h.applied[0].Subscriptions[0].UsedBytes != 300 {
		t.Fatalf("unexpected updated metadata for auto-on: %+v", h.applied[0].Subscriptions[0])
	}

	// Full batch (manual API) includes manual auto_update=false subscription but still skips disabled/empty-url.
	h = newRefreshHarness(refreshBaseIR())
	h.guard = nil
	h.refresher.guard = nil
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("Auto New")
	h.fetcher.results["https://sub.example.com/manual"] = newAutoSubResult("Manual New")
	updated, total, failures, err = h.refresher.UpdateAll(context.Background(), false)
	if err != nil || len(failures) != 0 || updated != 2 || total != 3 {
		t.Fatalf("unexpected full batch result updated=%d total=%d failures=%v err=%v", updated, total, failures, err)
	}
	if strings.Join(h.fetcher.calls, ",") != "https://sub.example.com/auto,https://sub.example.com/manual" {
		t.Fatalf("expected auto-on and auto-off fetches only, calls=%v", h.fetcher.calls)
	}
	if len(h.snapshots.calls) != 2 || len(h.probes) != 1 || strings.Join(h.probes[0], ",") != "auto-on,auto-off" {
		t.Fatalf("expected snapshots and probe ids for both updated subs, snaps=%d probes=%v", len(h.snapshots.calls), h.probes)
	}
}

func TestSubscriptionRefresherBatchGuardOutcomes(t *testing.T) {
	cases := []struct {
		name         string
		outcome      sub.SyncOutcome
		appliedCount int
		reloadCount  int
		probeCount   int
		gcCount      int
		returnNodes  int
		logLevel     string
		logSubstr    string
	}{
		{"applied", sub.OutcomeAppliedAndReload, 1, 1, 1, 1, 3, "INFO", "批量订阅已加载"},
		{"skipped_unchanged", sub.OutcomeSkippedUnchanged, 1, 0, 0, 0, 6, "INFO", "批量订阅无变更"},
		{"circuit_broken", sub.OutcomeCircuitBroken, 1, 0, 0, 0, 6, "WARN", "批量订阅触发熔断拦截"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRefreshHarness(refreshBaseIR())
			h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("Auto New")
			h.fetcher.results["https://sub.example.com/manual"] = newAutoSubResult("Manual New")
			h.guard.outcome = tc.outcome
			h.guard.message = "batch guard"
			updated, total, failures, err := h.refresher.UpdateAll(context.Background(), false)
			if err != nil || len(failures) != 0 || updated != 2 || total != tc.returnNodes {
				t.Fatalf("unexpected batch guard result updated=%d total=%d failures=%v err=%v", updated, total, failures, err)
			}
			if h.guard.calls != 1 || h.guard.force {
				t.Fatalf("expected guard call force=false, calls=%d force=%v", h.guard.calls, h.guard.force)
			}
			if h.guard.quota.Upload != 200 || h.guard.quota.Download != 400 || h.guard.quota.Total != 2000 || h.guard.quota.Expire != 5000 {
				t.Fatalf("unexpected aggregated quota passed to guard: %+v", h.guard.quota)
			}
			if len(h.applied) != tc.appliedCount || h.reloadCalls != tc.reloadCount || len(h.probes) != tc.probeCount || h.gcCalls != tc.gcCount {
				t.Fatalf("unexpected side effects applied=%d reload=%d probes=%v gc=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls)
			}
			if tc.probeCount > 0 && strings.Join(h.probes[0], ",") != "auto-on,auto-off" {
				t.Fatalf("expected probe ids for updated subscriptions, probes=%v", h.probes)
			}
			if !h.hasLog(tc.logLevel, "SUB_GUARD", tc.logSubstr) {
				t.Fatalf("expected batch guard log %s/%s, entries=%v", tc.logLevel, tc.logSubstr, h.logger.entries)
			}
		})
	}

	t.Run("guard_error", func(t *testing.T) {
		h := newRefreshHarness(refreshBaseIR())
		h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("Auto New")
		h.fetcher.results["https://sub.example.com/manual"] = newAutoSubResult("Manual New")
		h.guard.err = errors.New("batch guard failed")
		updated, total, failures, err := h.refresher.UpdateAll(context.Background(), false)
		if err == nil || err.Error() != "batch guard failed" || updated != 2 || total != 3 || len(failures) != 0 {
			t.Fatalf("unexpected guard error result updated=%d total=%d failures=%v err=%v", updated, total, failures, err)
		}
		if len(h.applied) != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
			t.Fatalf("expected no side effects after batch guard error")
		}
	})

	t.Run("no_guard_reload_failure_propagates", func(t *testing.T) {
		h := newRefreshHarness(refreshBaseIR())
		h.guard = nil
		h.refresher.guard = nil
		h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("Auto New")
		h.fetcher.results["https://sub.example.com/manual"] = newAutoSubResult("Manual New")
		h.reloadErr = errors.New("batch reload failed")
		updated, total, failures, err := h.refresher.UpdateAll(context.Background(), false)
		if err == nil || err.Error() != "batch reload failed" || updated != 2 || total != 3 || len(failures) != 0 {
			t.Fatalf("unexpected reload error result updated=%d total=%d failures=%v err=%v", updated, total, failures, err)
		}
		if len(h.applied) != 1 || len(h.snapshots.calls) != 2 || h.reloadCalls != 1 || len(h.probes) != 0 || h.gcCalls != 0 {
			t.Fatalf("unexpected reload failure side effects applied=%d snaps=%d reload=%d probes=%v gc=%d", len(h.applied), len(h.snapshots.calls), h.reloadCalls, h.probes, h.gcCalls)
		}
	})
}

func TestSubscriptionRefresherBatchFailureAndCollapsePreserveOldNodes(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "fail-sub", Name: "Fail Sub", URL: "https://sub.example.com/fail", Enabled: true, NodeCount: 3},
		{ID: "drop-sub", Name: "Drop Sub", URL: "https://sub.example.com/drop", Enabled: true, NodeCount: 12},
	}
	ir.Proxies = []schema.ProxyNode{{Name: "DIRECT", Type: "direct"}}
	for i := 1; i <= 3; i++ {
		ir.Proxies = append(ir.Proxies, schema.ProxyNode{Name: fmt.Sprintf("[Fail Sub] F%d", i), Type: "ss", SubID: "fail-sub", Server: fmt.Sprintf("f%d.example.com", i), Port: 443})
	}
	for i := 1; i <= 12; i++ {
		ir.Proxies = append(ir.Proxies, schema.ProxyNode{Name: fmt.Sprintf("[Drop Sub] D%d", i), Type: "ss", SubID: "drop-sub", Server: fmt.Sprintf("d%d.example.com", i), Port: 443})
	}
	oldProxyCount := len(ir.Proxies)
	h := newRefreshHarness(ir)
	h.fetcher.errs["https://sub.example.com/fail"] = &sub.FetchError{Category: "connect_timeout", Domain: "sub.example.com", Message: "connect timeout"}
	h.fetcher.results["https://sub.example.com/drop"] = newAutoSubResult("Drop New")
	updated, total, failures, err := h.refresher.UpdateAll(context.Background(), true)
	if err != nil || updated != 0 || total != oldProxyCount || len(failures) != 2 {
		t.Fatalf("unexpected failure batch result updated=%d total=%d failures=%v err=%v", updated, total, failures, err)
	}
	byID := map[string]subSyncFailureItem{}
	for _, f := range failures {
		byID[f.ID] = f
	}
	if f := byID["fail-sub"]; f.Category != "connect_timeout" || f.Hint == "" || f.Error != "connect timeout" {
		t.Fatalf("unexpected fail-sub failure item: %+v", f)
	}
	if f := byID["drop-sub"]; f.Category != "circuit_broken" || !strings.Contains(f.Error, "节点数异常暴跌") || f.Hint == "" {
		t.Fatalf("unexpected drop-sub collapse failure item: %+v", f)
	}
	if len(ir.Proxies) != oldProxyCount || len(collectSubProxies(ir.Proxies, "fail-sub")) != 3 || len(collectSubProxies(ir.Proxies, "drop-sub")) != 12 {
		t.Fatalf("expected all old nodes preserved, proxies=%v", ir.Proxies)
	}
	if len(h.applied) != 1 || h.applied[0].Subscriptions[0].LastStatus != "error" || h.applied[0].Subscriptions[1].LastStatus != "circuit_broken" {
		t.Fatalf("expected recorded failure and circuit records, applied=%d subs=%+v", len(h.applied), h.applied[0].Subscriptions)
	}
	if h.guard.calls != 0 || h.reloadCalls != 0 || len(h.snapshots.calls) != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
		t.Fatalf("expected no guard/reload/snapshot/probe/gc when no sub updated, guard=%d reload=%d snaps=%d probes=%v gc=%d", h.guard.calls, h.reloadCalls, len(h.snapshots.calls), h.probes, h.gcCalls)
	}
}

func TestSubscriptionRefresherStartupAndCronZeroFetchForManualOrDisabled(t *testing.T) {
	manual := false
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "auto-off", Name: "Manual Sub", URL: "https://sub.example.com/manual", Enabled: true, AutoUpdate: &manual, NodeCount: 1},
		{ID: "disabled", Name: "Disabled Sub", URL: "https://sub.example.com/disabled", Enabled: false, NodeCount: 1},
		{ID: "empty-url", Name: "Empty URL", URL: "", Enabled: true, NodeCount: 0},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "DIRECT", Type: "direct"},
		{Name: "[Manual Sub] M", Type: "ss", SubID: "auto-off", Server: "m.example.com", Port: 443},
		{Name: "[Disabled Sub] D", Type: "ss", SubID: "disabled", Server: "d.example.com", Port: 443},
	}
	h := newRefreshHarness(ir)
	h.refresher.RefreshStartup()
	if len(h.fetcher.calls) != 0 {
		t.Fatalf("expected zero upstream fetches for manual/disabled/empty-url subscriptions, calls=%v", h.fetcher.calls)
	}
	if len(h.applied) != 0 || h.reloadCalls != 0 || len(h.snapshots.calls) != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
		t.Fatalf("expected no apply/reload/snapshot/probe/gc for skipped startup refresh, applied=%d reload=%d snaps=%d probes=%v gc=%d", len(h.applied), h.reloadCalls, len(h.snapshots.calls), h.probes, h.gcCalls)
	}
	if len(collectSubProxies(ir.Proxies, "auto-off")) != 1 || len(collectSubProxies(ir.Proxies, "disabled")) != 1 {
		t.Fatalf("expected cached nodes preserved")
	}
	if !h.hasLog("INFO", "SUB", "没有符合自动更新条件的订阅") {
		t.Fatalf("expected auto refresh skip log, entries=%v", h.logger.entries)
	}

	// No enabled+URL subscription at all -> startup logs skip without any fetcher/guard activity.
	ir = schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{{ID: "disabled", Name: "Disabled Sub", URL: "https://sub.example.com/disabled", Enabled: false, NodeCount: 1}}
	ir.Proxies = []schema.ProxyNode{{Name: "DIRECT", Type: "direct"}}
	h = newRefreshHarness(ir)
	h.refresher.RefreshStartup()
	if len(h.fetcher.calls) != 0 || len(h.applied) != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
		t.Fatalf("expected zero activity without enabled subscription, calls=%v applied=%d reload=%d probes=%v gc=%d", h.fetcher.calls, len(h.applied), h.reloadCalls, h.probes, h.gcCalls)
	}
	if !h.hasLog("INFO", "SUB", "开机首轮订阅更新跳过，无已启用订阅") {
		t.Fatalf("expected no-enabled-subscription startup log, entries=%v", h.logger.entries)
	}
}

func TestSubscriptionRefresherSnapshotStoreIntegration(t *testing.T) {
	store := sub.NewSnapshotStore(t.TempDir())
	h := newRefreshHarness(refreshBaseIR())
	h.guard = nil
	h.refresher.guard = nil
	h.refresher.snapshots = store
	h.fetcher.results["https://sub.example.com/auto"] = newAutoSubResult("New-1", "New-2")
	res := h.refresher.UpdateOne(context.Background(), "auto-on", false)
	if res.Err != nil || res.Body["status"] != "updated" {
		t.Fatalf("expected update success, got err=%v body=%v", res.Err, res.Body)
	}
	summaries, err := store.ListSummaries("auto-on")
	if err != nil || len(summaries) != 1 {
		t.Fatalf("expected one snapshot written for rollback, summaries=%v err=%v", summaries, err)
	}
	if summaries[0].NodeCount != 2 || summaries[0].Reason != "订阅更新前自动备份" {
		t.Fatalf("unexpected snapshot summary: %+v", summaries[0])
	}
	snap, err := store.GetSnapshot("auto-on", summaries[0].SnapshotID)
	if err != nil || snap == nil || len(snap.Nodes) != 2 {
		t.Fatalf("expected retrievable old nodes snapshot, snap=%+v err=%v", snap, err)
	}
	if snap.Nodes[0].Name != "[Auto Sub] A" || snap.Nodes[1].Name != "[Auto Sub] B" || snap.SubName != "Auto Sub" || snap.SubURL != "https://sub.example.com/auto" {
		t.Fatalf("unexpected snapshot payload: %+v", snap)
	}
}
