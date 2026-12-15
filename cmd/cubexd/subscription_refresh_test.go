package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/sub"
)

type fakeSubFetcher struct {
	results map[string]*sub.FetchResult
	errs    map[string]error
	calls   []string
}

func newFakeSubFetcher() *fakeSubFetcher {
	return &fakeSubFetcher{results: map[string]*sub.FetchResult{}, errs: map[string]error{}}
}

func (f *fakeSubFetcher) FetchWithContext(ctx context.Context, url string) (*sub.FetchResult, error) {
	f.calls = append(f.calls, url)
	if err, ok := f.errs[url]; ok {
		return nil, err
	}
	if res, ok := f.results[url]; ok {
		return res, nil
	}
	return nil, fmt.Errorf("unexpected fetch %s", url)
}

type fakeSnapshotCall struct {
	SubID     string
	NodeCount int
	Reason    string
	OldNames  []string
}

type fakeSnapshotWriter struct {
	calls  []fakeSnapshotCall
	err    error
	onSave func()
}

func (f *fakeSnapshotWriter) SaveIfChanged(subMeta schema.Subscription, oldNodes []schema.ProxyNode, reason string) (bool, error) {
	names := make([]string, len(oldNodes))
	for i := range oldNodes {
		names[i] = oldNodes[i].Name
	}
	f.calls = append(f.calls, fakeSnapshotCall{SubID: subMeta.ID, NodeCount: len(oldNodes), Reason: reason, OldNames: names})
	if f.onSave != nil {
		f.onSave()
	}
	if f.err != nil {
		return false, f.err
	}
	return len(oldNodes) > 0, nil
}

type fakeRefreshLogEntry struct {
	level  string
	module string
	msg    string
}

type fakeRefreshLogger struct {
	entries []fakeRefreshLogEntry
}

func (l *fakeRefreshLogger) Add(level, module, msg string) {
	l.entries = append(l.entries, fakeRefreshLogEntry{level: level, module: module, msg: msg})
}

func (l *fakeRefreshLogger) has(level, module, substr string) bool {
	for _, entry := range l.entries {
		if entry.level == level && entry.module == module && strings.Contains(entry.msg, substr) {
			return true
		}
	}
	return false
}

type fakeRefreshGuard struct {
	outcome sub.SyncOutcome
	message string
	err     error
	calls   int
	forces  []bool
	nodes   []schema.ProxyNode
	quotas  []sub.QuotaTelemetry
}

func (g *fakeRefreshGuard) EvaluateAndSync(ctx context.Context, validNodes []schema.ProxyNode, quota sub.QuotaTelemetry, forceReload bool, reloadEngineFn func(context.Context, []schema.ProxyNode) error) (*sub.SyncExecutionReport, error) {
	g.calls++
	g.forces = append(g.forces, forceReload)
	g.nodes = append([]schema.ProxyNode(nil), validNodes...)
	g.quotas = append(g.quotas, quota)
	if g.err != nil {
		return nil, g.err
	}
	outcome := g.outcome
	if outcome == "" {
		outcome = sub.OutcomeAppliedAndReload
	}
	if outcome == sub.OutcomeAppliedAndReload && reloadEngineFn != nil {
		if err := reloadEngineFn(ctx, validNodes); err != nil {
			return nil, err
		}
	}
	msg := g.message
	if msg == "" {
		msg = "guard:" + string(outcome)
	}
	return &sub.SyncExecutionReport{Outcome: outcome, PrevNodeCount: len(g.nodes), NewNodeCount: len(validNodes), Message: msg}, nil
}

type refreshHarness struct {
	refresher         *subscriptionRefresher
	fetcher           *fakeSubFetcher
	guard             *fakeRefreshGuard
	snapshots         *fakeSnapshotWriter
	logger            *fakeRefreshLogger
	ir                *schema.ConfigIR
	applied           []*schema.ConfigIR
	applyErr          error
	reloadCalls       int
	reloadErr         error
	reloadNoticeCalls int
	probes            []string
	gcCalls           int
	locks             int
	unlocks           int
	logs              []string
	events            []string
	now               time.Time
}

func newRefreshHarness(ir *schema.ConfigIR) *refreshHarness {
	h := &refreshHarness{
		fetcher:   newFakeSubFetcher(),
		guard:     &fakeRefreshGuard{outcome: sub.OutcomeAppliedAndReload},
		snapshots: &fakeSnapshotWriter{},
		logger:    &fakeRefreshLogger{},
		ir:        ir,
		now:       time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	h.snapshots.onSave = func() { h.events = append(h.events, "snapshot") }
	h.refresher = &subscriptionRefresher{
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
		apply: func(v *schema.ConfigIR) error {
			h.applied = append(h.applied, v.Clone())
			h.events = append(h.events, "apply")
			return h.applyErr
		},
		reload: func() error {
			h.reloadCalls++
			h.events = append(h.events, "reload")
			return h.reloadErr
		},
		reloadWithNotice: func(resp map[string]any) error {
			h.reloadNoticeCalls++
			h.events = append(h.events, "reload_notice")
			if h.reloadErr != nil {
				resp["warning"] = "reload warning"
				resp["reload_error"] = "reload error"
				return h.reloadErr
			}
			return nil
		},
		scheduleProbe: func(ids []string) {
			h.probes = append(h.probes, ids...)
			h.events = append(h.events, "probe")
		},
		gc: func() {
			h.gcCalls++
			h.events = append(h.events, "gc")
		},
		logf: func(format string, args ...any) {
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
		},
		now: func() time.Time { return h.now },
	}
	return h
}

func refreshTestNode(name, subID string, idx int) schema.ProxyNode {
	return schema.ProxyNode{Name: name, Type: "ss", Server: fmt.Sprintf("node%d.example.com", idx), Port: 10000 + idx, Password: "secret", SubID: subID}
}

func refreshTestBuiltin() schema.ProxyNode {
	return schema.ProxyNode{Name: "DIRECT", Type: "direct"}
}

func refreshTestIR(subs []schema.Subscription, proxies []schema.ProxyNode) *schema.ConfigIR {
	return &schema.ConfigIR{Subscriptions: subs, Proxies: proxies}
}

func refreshBoolPtr(v bool) *bool { return &v }

func refreshNodeNames(nodes []schema.ProxyNode) []string {
	out := make([]string, len(nodes))
	for i := range nodes {
		out[i] = nodes[i].Name
	}
	return out
}

func refreshHasNode(nodes []schema.ProxyNode, name string) bool {
	for _, n := range nodes {
		if n.Name == name {
			return true
		}
	}
	return false
}

func refreshRequireEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

func refreshRequireBody(t *testing.T, body map[string]any, key string, want any) {
	t.Helper()
	got, ok := body[key]
	if !ok {
		t.Fatalf("body missing key %q: %#v", key, body)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("body[%q] = %#v, want %#v", key, got, want)
	}
}

func TestSubscriptionRefresherSingleFailureAndEmptyPreserveCache(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fetchErr error
		emptyRes bool
		wantErr  string
		wantCat  string
	}{
		{name: "fetch_error", fetchErr: errors.New("upstream timeout"), wantErr: "upstream timeout"},
		{name: "empty_body", emptyRes: true, wantErr: "far-end returned 0 valid nodes", wantCat: "empty_body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subRec := schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 2}
			old1 := refreshTestNode("Old-1", "sub1", 1)
			old2 := refreshTestNode("Old-2", "sub1", 2)
			other := refreshTestNode("Other-1", "sub2", 3)
			ir := refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin(), old1, old2, other})
			h := newRefreshHarness(ir)
			if tc.emptyRes {
				h.fetcher.results[subRec.URL] = &sub.FetchResult{Nodes: nil, NodeCount: 0}
			} else {
				h.fetcher.errs[subRec.URL] = tc.fetchErr
			}
			res := h.refresher.UpdateOne(context.Background(), "sub1", false)
			if res.NotFound || res.Err != nil {
				t.Fatalf("UpdateOne() = %+v", res)
			}
			body := res.Body
			refreshRequireBody(t, body, "ok", false)
			refreshRequireBody(t, body, "status", "fetch_failed")
			refreshRequireBody(t, body, "error", tc.wantErr)
			refreshRequireBody(t, body, "total_nodes", 2)
			bodyCategory, _ := body["error_category"].(string)
			if bodyCategory == "" {
				t.Fatalf("body missing error_category: %#v", body)
			}
			if tc.wantCat != "" && bodyCategory != tc.wantCat {
				t.Fatalf("error_category = %q, want %q", bodyCategory, tc.wantCat)
			}
			if len(h.applied) != 1 {
				t.Fatalf("applied = %d, want 1", len(h.applied))
			}
			applied := h.applied[0]
			if got := refreshNodeNames(applied.Proxies); !slices.Equal(got, refreshNodeNames(ir.Proxies)) {
				t.Fatalf("cached proxies changed: %v", got)
			}
			if applied.Subscriptions[0].LastStatus != "error" || applied.Subscriptions[0].LastErrorCategory != bodyCategory || applied.Subscriptions[0].LastErrorMessage != tc.wantErr {
				t.Fatalf("subscription error record = %+v", applied.Subscriptions[0])
			}
			if h.guard.calls != 0 || h.reloadCalls != 0 || h.reloadNoticeCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
				t.Fatalf("unexpected side effects: guard=%d reload=%d notice=%d probes=%v gc=%d snaps=%d", h.guard.calls, h.reloadCalls, h.reloadNoticeCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
			}
			if h.locks != 1 || h.unlocks != 1 {
				t.Fatalf("locks=%d unlocks=%d, want 1/1", h.locks, h.unlocks)
			}
			if !h.logger.has("WARN", "SUB", "已保留现有节点") {
				t.Fatalf("missing preserve-cache log: %#v", h.logger.entries)
			}
		})
	}
}

func TestSubscriptionRefresherSingleCollapseAndForce(t *testing.T) {
	newSub := func() schema.Subscription {
		return schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 12}
	}
	newIR := func() *schema.ConfigIR {
		proxies := []schema.ProxyNode{refreshTestBuiltin()}
		for i := 1; i <= 12; i++ {
			proxies = append(proxies, refreshTestNode(fmt.Sprintf("Old-%d", i), "sub1", i))
		}
		return refreshTestIR([]schema.Subscription{newSub()}, proxies)
	}
	fetchResult := &sub.FetchResult{
		Nodes:     []schema.ProxyNode{refreshTestNode("New-1", "", 101), refreshTestNode("New-2", "", 102)},
		NodeCount: 2,
		Upload:    100,
		Download:  200,
		Total:     1000,
		Expire:    12345,
	}
	t.Run("collapse_blocks_without_force", func(t *testing.T) {
		ir := newIR()
		h := newRefreshHarness(ir)
		h.fetcher.results["https://air.example/sub"] = fetchResult
		res := h.refresher.UpdateOne(context.Background(), "sub1", false)
		if res.NotFound || res.Err != nil {
			t.Fatalf("UpdateOne() = %+v", res)
		}
		refreshRequireBody(t, res.Body, "ok", true)
		refreshRequireBody(t, res.Body, "status", "circuit_broken")
		refreshRequireBody(t, res.Body, "total_nodes", 12)
		msg, _ := res.Body["message"].(string)
		if !strings.Contains(msg, "节点异常暴跌") {
			t.Fatalf("message = %q, want collapse notice", msg)
		}
		if len(h.applied) != 1 {
			t.Fatalf("applied = %d, want 1", len(h.applied))
		}
		applied := h.applied[0]
		if applied.Subscriptions[0].LastStatus != "circuit_broken" || applied.Subscriptions[0].LastErrorCategory != "circuit_broken" {
			t.Fatalf("subscription collapse record = %+v", applied.Subscriptions[0])
		}
		if !slices.Equal(refreshNodeNames(applied.Proxies), refreshNodeNames(ir.Proxies)) {
			t.Fatalf("collapse changed cached proxies: %v", refreshNodeNames(applied.Proxies))
		}
		if h.guard.calls != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
			t.Fatalf("unexpected side effects on collapse: guard=%d reload=%d probes=%v gc=%d snaps=%d", h.guard.calls, h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
		}
		if !h.logger.has("WARN", "SUB_GUARD", "单订阅熔断") {
			t.Fatalf("missing collapse log: %#v", h.logger.entries)
		}
	})
	t.Run("force_bypasses_collapse_and_saves_snapshot", func(t *testing.T) {
		ir := newIR()
		wantOldNames := refreshNodeNames(ir.Proxies)[1:]
		h := newRefreshHarness(ir)
		h.fetcher.results["https://air.example/sub"] = fetchResult
		res := h.refresher.UpdateOne(context.Background(), "sub1", true)
		if res.NotFound || res.Err != nil {
			t.Fatalf("UpdateOne() = %+v", res)
		}
		refreshRequireBody(t, res.Body, "ok", true)
		refreshRequireBody(t, res.Body, "status", "updated")
		refreshRequireBody(t, res.Body, "total_nodes", 2)
		if h.guard.calls != 1 || len(h.guard.forces) != 1 || !h.guard.forces[0] {
			t.Fatalf("guard calls=%d forces=%v, want one forced call", h.guard.calls, h.guard.forces)
		}
		wantQuota := sub.QuotaTelemetry{Upload: 100, Download: 200, Total: 1000, Expire: 12345}
		if len(h.guard.quotas) != 1 || h.guard.quotas[0] != wantQuota {
			t.Fatalf("guard quota = %+v, want %+v", h.guard.quotas, wantQuota)
		}
		if len(h.snapshots.calls) != 1 {
			t.Fatalf("snapshot calls = %d, want 1", len(h.snapshots.calls))
		}
		call := h.snapshots.calls[0]
		if call.SubID != "sub1" || call.NodeCount != 12 || call.Reason != "订阅更新前自动备份" || !slices.Equal(call.OldNames, wantOldNames) {
			t.Fatalf("snapshot call = %+v", call)
		}
		if len(h.applied) != 1 {
			t.Fatalf("applied = %d, want 1", len(h.applied))
		}
		applied := h.applied[0]
		subAfter := applied.Subscriptions[0]
		if subAfter.NodeCount != 2 || subAfter.UsedBytes != 300 || subAfter.TotalBytes != 1000 || subAfter.ExpireAt != 12345 || !subAfter.UpdatedAt.Equal(h.now) || subAfter.LastStatus != "ok" {
			t.Fatalf("updated subscription = %+v", subAfter)
		}
		if !refreshHasNode(applied.Proxies, "[Air] New-1") || !refreshHasNode(applied.Proxies, "[Air] New-2") {
			t.Fatalf("new proxies = %v", refreshNodeNames(applied.Proxies))
		}
		if h.reloadCalls != 1 || !slices.Equal(h.probes, []string{"sub1"}) || h.gcCalls != 1 || h.locks != 1 || h.unlocks != 1 {
			t.Fatalf("reload=%d probes=%v gc=%d locks=%d unlocks=%d", h.reloadCalls, h.probes, h.gcCalls, h.locks, h.unlocks)
		}
		refreshRequireEvents(t, h.events, "lock", "snapshot", "apply", "reload", "probe", "gc", "unlock")
		if !h.logger.has("INFO", "SUB_GUARD", "单订阅更新已平滑生效") {
			t.Fatalf("missing applied log: %#v", h.logger.entries)
		}
	})
}

func TestSubscriptionRefresherSingleGuardOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		outcome   sub.SyncOutcome
		msg       string
		status    string
		applied   int
		reloads   int
		probes    int
		gcCalls   int
		snapshots int
		logLevel  string
		logText   string
	}{
		{name: "applied", outcome: sub.OutcomeAppliedAndReload, msg: "reloaded", status: "updated", applied: 1, reloads: 1, probes: 1, gcCalls: 1, snapshots: 1, logLevel: "INFO", logText: "单订阅更新已平滑生效"},
		{name: "skipped", outcome: sub.OutcomeSkippedUnchanged, msg: "unchanged", status: "skipped_unchanged", applied: 1, reloads: 0, probes: 0, gcCalls: 1, snapshots: 0, logLevel: "INFO", logText: "单订阅防抖静默跳过"},
		{name: "circuit", outcome: sub.OutcomeCircuitBroken, msg: "collapsed", status: "circuit_broken", applied: 0, reloads: 0, probes: 0, gcCalls: 1, snapshots: 0, logLevel: "WARN", logText: "单订阅熔断保护"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subRec := schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 1}
			old := refreshTestNode("Old-1", "sub1", 1)
			ir := refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin(), old})
			h := newRefreshHarness(ir)
			h.guard.outcome = tc.outcome
			h.guard.message = tc.msg
			h.fetcher.results[subRec.URL] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-1", "", 2)}, NodeCount: 1}
			res := h.refresher.UpdateOne(context.Background(), "sub1", false)
			if res.NotFound || res.Err != nil {
				t.Fatalf("UpdateOne() = %+v", res)
			}
			refreshRequireBody(t, res.Body, "ok", true)
			refreshRequireBody(t, res.Body, "status", tc.status)
			refreshRequireBody(t, res.Body, "message", tc.msg)
			if len(h.applied) != tc.applied || h.reloadCalls != tc.reloads || len(h.probes) != tc.probes || h.gcCalls != tc.gcCalls || len(h.snapshots.calls) != tc.snapshots {
				t.Fatalf("side effects: applied=%d reload=%d probes=%v gc=%d snaps=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
			}
			if h.guard.calls != 1 {
				t.Fatalf("guard calls = %d, want 1", h.guard.calls)
			}
			if !h.logger.has(tc.logLevel, "SUB_GUARD", tc.logText) {
				t.Fatalf("missing %s log %q: %#v", tc.logLevel, tc.logText, h.logger.entries)
			}
		})
	}
	t.Run("guard_error_propagates", func(t *testing.T) {
		subRec := schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 1}
		ir := refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-1", "sub1", 1)})
		h := newRefreshHarness(ir)
		h.guard.err = errors.New("guard failure")
		h.fetcher.results[subRec.URL] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-1", "", 2)}, NodeCount: 1}
		res := h.refresher.UpdateOne(context.Background(), "sub1", false)
		if res.Err == nil || res.Err.Error() != "guard failure" {
			t.Fatalf("UpdateOne() err = %v, want guard failure", res.Err)
		}
		if len(h.applied) != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
			t.Fatalf("unexpected side effects: applied=%d reload=%d probes=%v gc=%d snaps=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
		}
		if h.locks != 1 || h.unlocks != 1 {
			t.Fatalf("locks=%d unlocks=%d, want 1/1", h.locks, h.unlocks)
		}
	})
}

func TestSubscriptionRefresherSingleNoGuardUsesNoticeAndProbe(t *testing.T) {
	newIR := func() *schema.ConfigIR {
		subRec := schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 1}
		ir := refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-1", "sub1", 1)})
		return ir
	}
	t.Run("success", func(t *testing.T) {
		ir := newIR()
		h := newRefreshHarness(ir)
		h.refresher.guard = nil
		h.fetcher.results[ir.Subscriptions[0].URL] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-1", "", 2)}, NodeCount: 1}
		res := h.refresher.UpdateOne(context.Background(), "sub1", false)
		if res.NotFound || res.Err != nil {
			t.Fatalf("UpdateOne() = %+v", res)
		}
		refreshRequireBody(t, res.Body, "status", "updated")
		if len(h.applied) != 1 || h.reloadNoticeCalls != 1 || h.reloadCalls != 0 || !slices.Equal(h.probes, []string{"sub1"}) || h.gcCalls != 1 || len(h.snapshots.calls) != 1 {
			t.Fatalf("side effects: applied=%d notice=%d reload=%d probes=%v gc=%d snaps=%d", len(h.applied), h.reloadNoticeCalls, h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
		}
		refreshRequireEvents(t, h.events, "lock", "snapshot", "apply", "reload_notice", "probe", "gc", "unlock")
	})
	t.Run("reload_notice_surfaces_warning", func(t *testing.T) {
		ir := newIR()
		h := newRefreshHarness(ir)
		h.refresher.guard = nil
		h.reloadErr = errors.New("reload boom")
		h.fetcher.results[ir.Subscriptions[0].URL] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-1", "", 2)}, NodeCount: 1}
		res := h.refresher.UpdateOne(context.Background(), "sub1", false)
		if res.NotFound || res.Err != nil {
			t.Fatalf("UpdateOne() = %+v", res)
		}
		refreshRequireBody(t, res.Body, "status", "updated")
		refreshRequireBody(t, res.Body, "warning", "reload warning")
		refreshRequireBody(t, res.Body, "reload_error", "reload error")
		if h.reloadNoticeCalls != 1 || h.reloadCalls != 0 {
			t.Fatalf("notice=%d reload=%d", h.reloadNoticeCalls, h.reloadCalls)
		}
	})
}

func TestSubscriptionRefresherSingleEntityMismatchForcesGuard(t *testing.T) {
	subRec := schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 2}
	ir := refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin()})
	h := newRefreshHarness(ir)
	h.fetcher.results[subRec.URL] = &sub.FetchResult{
		Nodes:     []schema.ProxyNode{refreshTestNode("New-1", "", 1), refreshTestNode("New-2", "", 2)},
		NodeCount: 2,
	}
	res := h.refresher.UpdateOne(context.Background(), "sub1", false)
	if res.NotFound || res.Err != nil {
		t.Fatalf("UpdateOne() = %+v", res)
	}
	refreshRequireBody(t, res.Body, "status", "updated")
	if h.guard.calls != 1 || len(h.guard.forces) != 1 || !h.guard.forces[0] {
		t.Fatalf("entity mismatch guard calls=%d forces=%v, want forced", h.guard.calls, h.guard.forces)
	}
	if !h.logger.has("INFO", "SUB_GUARD", "绕过防抖强制自愈补拉") {
		t.Fatalf("missing entity mismatch log: %#v", h.logger.entries)
	}
}

func TestSubscriptionRefresherBatchSelectionForAutoAndManual(t *testing.T) {
	build := func() (*schema.ConfigIR, map[string]string) {
		subs := []schema.Subscription{
			{ID: "auto-on", Name: "On", URL: "https://auto-on.example/sub", Enabled: true, NodeCount: 1},
			{ID: "auto-off", Name: "Off", URL: "https://auto-off.example/sub", Enabled: true, NodeCount: 1, AutoUpdate: refreshBoolPtr(false)},
			{ID: "disabled", Name: "Disabled", URL: "https://disabled.example/sub", Enabled: false, NodeCount: 1},
			{ID: "empty-url", Name: "Empty", URL: "", Enabled: true, NodeCount: 1},
		}
		proxies := []schema.ProxyNode{
			refreshTestBuiltin(),
			refreshTestNode("Old-On", "auto-on", 1),
			refreshTestNode("Old-Off", "auto-off", 2),
			refreshTestNode("Old-Disabled", "disabled", 3),
			refreshTestNode("Old-Empty", "empty-url", 4),
		}
		return refreshTestIR(subs, proxies), map[string]string{
			"auto-on":  "https://auto-on.example/sub",
			"auto-off": "https://auto-off.example/sub",
		}
	}
	t.Run("auto_only_fetches_enabled_auto_update", func(t *testing.T) {
		ir, urls := build()
		h := newRefreshHarness(ir)
		h.fetcher.results[urls["auto-on"]] = &sub.FetchResult{
			Nodes: []schema.ProxyNode{refreshTestNode("New-On", "", 10)}, NodeCount: 1,
			Upload: 10, Download: 20, Total: 1000, Expire: 777,
		}
		h.fetcher.results[urls["auto-off"]] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-Off", "", 11)}, NodeCount: 1}
		subsUpdated, totalNodes, failures, err := h.refresher.UpdateAll(context.Background(), true)
		if err != nil || subsUpdated != 1 || totalNodes != 4 || len(failures) != 0 {
			t.Fatalf("UpdateAll(auto) = updated=%d nodes=%d failures=%v err=%v", subsUpdated, totalNodes, failures, err)
		}
		if !slices.Equal(h.fetcher.calls, []string{urls["auto-on"]}) {
			t.Fatalf("fetched URLs = %v, want only auto-on", h.fetcher.calls)
		}
		if len(h.snapshots.calls) != 1 {
			t.Fatalf("snapshot calls = %d, want 1", len(h.snapshots.calls))
		}
		snapCall := h.snapshots.calls[0]
		if snapCall.SubID != "auto-on" || snapCall.NodeCount != 1 || snapCall.Reason != "订阅更新前自动备份" || !slices.Equal(snapCall.OldNames, []string{"Old-On"}) {
			t.Fatalf("snapshot call = %+v", snapCall)
		}
		if h.guard.calls != 1 || len(h.guard.forces) != 1 || h.guard.forces[0] {
			t.Fatalf("guard calls=%d forces=%v, want unforced", h.guard.calls, h.guard.forces)
		}
		wantQuota := sub.QuotaTelemetry{Upload: 10, Download: 20, Total: 1000, Expire: 777}
		if h.guard.quotas[0] != wantQuota {
			t.Fatalf("guard quota = %+v, want %+v", h.guard.quotas[0], wantQuota)
		}
		if len(h.applied) != 1 {
			t.Fatalf("applied = %d, want 1", len(h.applied))
		}
		applied := h.applied[0]
		autoOn := applied.Subscriptions[0]
		if autoOn.NodeCount != 1 || autoOn.UsedBytes != 30 || autoOn.TotalBytes != 1000 || autoOn.ExpireAt != 777 || !autoOn.UpdatedAt.Equal(h.now) || autoOn.LastStatus != "ok" {
			t.Fatalf("auto-on metadata = %+v", autoOn)
		}
		if !applied.Subscriptions[1].UpdatedAt.IsZero() || !applied.Subscriptions[2].UpdatedAt.IsZero() || !applied.Subscriptions[3].UpdatedAt.IsZero() {
			t.Fatalf("non-selected subscription metadata changed: %+v", applied.Subscriptions[1:])
		}
		if !refreshHasNode(applied.Proxies, "[On] New-On") || !refreshHasNode(applied.Proxies, "Old-Off") || !refreshHasNode(applied.Proxies, "Old-Disabled") || !refreshHasNode(applied.Proxies, "Old-Empty") || refreshHasNode(applied.Proxies, "Old-On") {
			t.Fatalf("proxies = %v", refreshNodeNames(applied.Proxies))
		}
		if h.reloadCalls != 1 || !slices.Equal(h.probes, []string{"auto-on"}) || h.gcCalls != 1 || h.locks != 1 || h.unlocks != 1 {
			t.Fatalf("reload=%d probes=%v gc=%d locks=%d unlocks=%d", h.reloadCalls, h.probes, h.gcCalls, h.locks, h.unlocks)
		}
		refreshRequireEvents(t, h.events, "lock", "snapshot", "apply", "reload", "probe", "gc", "unlock")
		if !h.logger.has("INFO", "SUB_GUARD", "批量订阅已加载") {
			t.Fatalf("missing batch applied log: %#v", h.logger.entries)
		}
	})
	t.Run("manual_fetches_enabled_regardless_of_auto_update", func(t *testing.T) {
		ir, urls := build()
		h := newRefreshHarness(ir)
		h.fetcher.results[urls["auto-on"]] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-On", "", 10)}, NodeCount: 1}
		h.fetcher.results[urls["auto-off"]] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-Off", "", 11)}, NodeCount: 1, Upload: 5, Download: 7, Total: 2000, Expire: 888}
		subsUpdated, totalNodes, failures, err := h.refresher.UpdateAll(context.Background(), false)
		if err != nil || subsUpdated != 2 || totalNodes != 4 || len(failures) != 0 {
			t.Fatalf("UpdateAll(manual) = updated=%d nodes=%d failures=%v err=%v", subsUpdated, totalNodes, failures, err)
		}
		if !slices.Equal(h.fetcher.calls, []string{urls["auto-on"], urls["auto-off"]}) {
			t.Fatalf("fetched URLs = %v", h.fetcher.calls)
		}
		if len(h.snapshots.calls) != 2 || h.snapshots.calls[0].SubID != "auto-on" || h.snapshots.calls[1].SubID != "auto-off" {
			t.Fatalf("snapshot calls = %+v", h.snapshots.calls)
		}
		applied := h.applied[0]
		autoOff := applied.Subscriptions[1]
		if autoOff.NodeCount != 1 || autoOff.UsedBytes != 12 || autoOff.TotalBytes != 2000 || autoOff.ExpireAt != 888 || !autoOff.UpdatedAt.Equal(h.now) {
			t.Fatalf("auto-off metadata = %+v", autoOff)
		}
		if !refreshHasNode(applied.Proxies, "[On] New-On") || !refreshHasNode(applied.Proxies, "[Off] New-Off") || !refreshHasNode(applied.Proxies, "Old-Disabled") || !refreshHasNode(applied.Proxies, "Old-Empty") {
			t.Fatalf("proxies = %v", refreshNodeNames(applied.Proxies))
		}
		if h.reloadCalls != 1 || !slices.Equal(h.probes, []string{"auto-on", "auto-off"}) || h.gcCalls != 1 {
			t.Fatalf("reload=%d probes=%v gc=%d", h.reloadCalls, h.probes, h.gcCalls)
		}
	})
}

func TestSubscriptionRefresherStartupOnlyRefreshesAutoUpdate(t *testing.T) {
	t.Run("startup_with_only_auto_update_disabled_makes_no_upstream_request", func(t *testing.T) {
		subs := []schema.Subscription{{ID: "auto-off", Name: "Off", URL: "https://auto-off.example/sub", Enabled: true, NodeCount: 1, AutoUpdate: refreshBoolPtr(false)}}
		ir := refreshTestIR(subs, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-Off", "auto-off", 1)})
		h := newRefreshHarness(ir)
		h.refresher.RefreshAutomatic("开机首轮订阅自动更新")
		if len(h.fetcher.calls) != 0 {
			t.Fatalf("fetched URLs = %v, want none", h.fetcher.calls)
		}
		if len(h.applied) != 0 || h.reloadCalls != 0 || h.reloadNoticeCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || h.guard.calls != 0 {
			t.Fatalf("unexpected side effects: applied=%d reload=%d notice=%d probes=%v gc=%d guard=%d", len(h.applied), h.reloadCalls, h.reloadNoticeCalls, h.probes, h.gcCalls, h.guard.calls)
		}
		if got := refreshNodeNames(ir.Proxies); !slices.Equal(got, []string{"DIRECT", "Old-Off"}) {
			t.Fatalf("cached proxies changed: %v", got)
		}
		if !h.logger.has("INFO", "SUB", "开机首轮订阅自动更新跳过，没有符合自动更新条件的订阅") {
			t.Fatalf("missing skip log: %#v", h.logger.entries)
		}
	})
	t.Run("startup_without_enabled_subscription_skips_entirely", func(t *testing.T) {
		subs := []schema.Subscription{{ID: "disabled", Name: "Disabled", URL: "https://disabled.example/sub", Enabled: false, NodeCount: 1}}
		ir := refreshTestIR(subs, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-Disabled", "disabled", 1)})
		h := newRefreshHarness(ir)
		h.refresher.RefreshStartup()
		if len(h.fetcher.calls) != 0 || h.locks != 0 || len(h.applied) != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 {
			t.Fatalf("unexpected side effects: fetches=%v locks=%d applied=%d reload=%d probes=%v gc=%d", h.fetcher.calls, h.locks, len(h.applied), h.reloadCalls, h.probes, h.gcCalls)
		}
		if !h.logger.has("INFO", "SUB", "开机首轮订阅更新跳过，无已启用订阅") {
			t.Fatalf("missing no-enabled log: %#v", h.logger.entries)
		}
	})
	t.Run("startup_refreshes_only_auto_update_subscription", func(t *testing.T) {
		subs := []schema.Subscription{
			{ID: "auto-on", Name: "On", URL: "https://auto-on.example/sub", Enabled: true, NodeCount: 1},
			{ID: "auto-off", Name: "Off", URL: "https://auto-off.example/sub", Enabled: true, NodeCount: 1, AutoUpdate: refreshBoolPtr(false)},
		}
		ir := refreshTestIR(subs, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-On", "auto-on", 1), refreshTestNode("Old-Off", "auto-off", 2)})
		h := newRefreshHarness(ir)
		h.fetcher.results["https://auto-on.example/sub"] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-On", "", 3)}, NodeCount: 1}
		h.refresher.RefreshStartup()
		if !slices.Equal(h.fetcher.calls, []string{"https://auto-on.example/sub"}) {
			t.Fatalf("fetched URLs = %v", h.fetcher.calls)
		}
		if len(h.applied) != 1 || h.reloadCalls != 1 || !slices.Equal(h.probes, []string{"auto-on"}) || h.gcCalls != 1 {
			t.Fatalf("side effects: applied=%d reload=%d probes=%v gc=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls)
		}
		if !refreshHasNode(h.applied[0].Proxies, "[On] New-On") || !refreshHasNode(h.applied[0].Proxies, "Old-Off") {
			t.Fatalf("proxies = %v", refreshNodeNames(h.applied[0].Proxies))
		}
	})
}

func TestSubscriptionRefresherBatchFailureAndCollapsePreserveCache(t *testing.T) {
	subs := []schema.Subscription{
		{ID: "bad-fail", Name: "BadFail", URL: "https://bad-fail.example/sub", Enabled: true, NodeCount: 2},
		{ID: "bad-collapse", Name: "BadCollapse", URL: "https://bad-collapse.example/sub", Enabled: true, NodeCount: 12},
	}
	proxies := []schema.ProxyNode{refreshTestBuiltin()}
	for i := 1; i <= 2; i++ {
		proxies = append(proxies, refreshTestNode(fmt.Sprintf("OldFail-%d", i), "bad-fail", i))
	}
	for i := 1; i <= 12; i++ {
		proxies = append(proxies, refreshTestNode(fmt.Sprintf("OldCollapse-%d", i), "bad-collapse", i))
	}
	ir := refreshTestIR(subs, proxies)
	h := newRefreshHarness(ir)
	h.fetcher.errs["https://bad-fail.example/sub"] = errors.New("upstream down")
	h.fetcher.results["https://bad-collapse.example/sub"] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("Only-One", "", 200)}, NodeCount: 1}
	subsUpdated, totalNodes, failures, err := h.refresher.UpdateAll(context.Background(), false)
	if err != nil || subsUpdated != 0 || totalNodes != len(proxies) || len(failures) != 2 {
		t.Fatalf("UpdateAll() = updated=%d nodes=%d failures=%d err=%v", subsUpdated, totalNodes, len(failures), err)
	}
	if failures[0].ID != "bad-fail" || failures[0].Category == "" || failures[0].Category == "circuit_broken" || failures[0].Error != "upstream down" {
		t.Fatalf("fetch failure item = %+v", failures[0])
	}
	if failures[1].ID != "bad-collapse" || failures[1].Category != "circuit_broken" || !strings.Contains(failures[1].Error, "节点数异常暴跌") || failures[1].Hint == "" {
		t.Fatalf("collapse failure item = %+v", failures[1])
	}
	if len(h.applied) != 1 {
		t.Fatalf("applied = %d, want 1", len(h.applied))
	}
	applied := h.applied[0]
	if applied.Subscriptions[0].LastStatus != "error" {
		t.Fatalf("bad-fail record = %+v", applied.Subscriptions[0])
	}
	if applied.Subscriptions[1].LastStatus != "circuit_broken" || applied.Subscriptions[1].LastErrorCategory != "circuit_broken" || applied.Subscriptions[1].NodeCount != 12 {
		t.Fatalf("bad-collapse record = %+v", applied.Subscriptions[1])
	}
	if !slices.Equal(refreshNodeNames(applied.Proxies), refreshNodeNames(proxies)) {
		t.Fatalf("cached proxies changed: %v", refreshNodeNames(applied.Proxies))
	}
	if h.guard.calls != 0 || h.reloadCalls != 0 || h.reloadNoticeCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
		t.Fatalf("unexpected side effects: guard=%d reload=%d notice=%d probes=%v gc=%d snaps=%d", h.guard.calls, h.reloadCalls, h.reloadNoticeCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
	}
	if h.locks != 1 || h.unlocks != 1 {
		t.Fatalf("locks=%d unlocks=%d, want 1/1", h.locks, h.unlocks)
	}
	if !h.logger.has("WARN", "SUB_GUARD", "节点数异常暴跌") {
		t.Fatalf("missing guard collapse log: %#v", h.logger.entries)
	}
	joinedLogs := strings.Join(h.logs, "\n")
	if !strings.Contains(joinedLogs, "Failed to fetch sub 'BadFail'") || !strings.Contains(joinedLogs, "Preserving existing nodes.") {
		t.Fatalf("missing batch failure log: %v", h.logs)
	}
}

func TestSubscriptionRefresherBatchGuardOutcomes(t *testing.T) {
	newIR := func() *schema.ConfigIR {
		subRec := schema.Subscription{ID: "auto-on", Name: "On", URL: "https://auto-on.example/sub", Enabled: true, NodeCount: 1}
		return refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-On", "auto-on", 1)})
	}
	for _, tc := range []struct {
		name      string
		outcome   sub.SyncOutcome
		msg       string
		wantTotal int
		applied   int
		reloads   int
		probes    int
		gcCalls   int
		snapshots int
		logLevel  string
		logText   string
	}{
		{name: "applied", outcome: sub.OutcomeAppliedAndReload, msg: "batch reloaded", wantTotal: 1, applied: 1, reloads: 1, probes: 1, gcCalls: 1, snapshots: 1, logLevel: "INFO", logText: "批量订阅已加载"},
		{name: "skipped", outcome: sub.OutcomeSkippedUnchanged, msg: "batch unchanged", wantTotal: 2, applied: 1, reloads: 0, probes: 0, gcCalls: 0, snapshots: 0, logLevel: "INFO", logText: "批量订阅无变更"},
		{name: "circuit", outcome: sub.OutcomeCircuitBroken, msg: "batch collapsed", wantTotal: 2, applied: 1, reloads: 0, probes: 0, gcCalls: 0, snapshots: 0, logLevel: "WARN", logText: "批量订阅触发熔断拦截"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ir := newIR()
			h := newRefreshHarness(ir)
			h.guard.outcome = tc.outcome
			h.guard.message = tc.msg
			h.fetcher.results["https://auto-on.example/sub"] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-On", "", 2)}, NodeCount: 1}
			subsUpdated, totalNodes, failures, err := h.refresher.UpdateAll(context.Background(), false)
			if err != nil || subsUpdated != 1 || len(failures) != 0 || totalNodes != tc.wantTotal {
				t.Fatalf("UpdateAll() = updated=%d nodes=%d failures=%v err=%v, want nodes=%d", subsUpdated, totalNodes, failures, err, tc.wantTotal)
			}
			if len(h.applied) != tc.applied || h.reloadCalls != tc.reloads || len(h.probes) != tc.probes || h.gcCalls != tc.gcCalls || len(h.snapshots.calls) != tc.snapshots {
				t.Fatalf("side effects: applied=%d reload=%d probes=%v gc=%d snaps=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
			}
			if h.guard.calls != 1 {
				t.Fatalf("guard calls = %d, want 1", h.guard.calls)
			}
			if !h.logger.has(tc.logLevel, "SUB_GUARD", tc.logText) {
				t.Fatalf("missing %s log %q: %#v", tc.logLevel, tc.logText, h.logger.entries)
			}
		})
	}
	t.Run("guard_error_propagates", func(t *testing.T) {
		ir := newIR()
		h := newRefreshHarness(ir)
		h.guard.err = errors.New("batch guard failed")
		h.fetcher.results["https://auto-on.example/sub"] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-On", "", 2)}, NodeCount: 1}
		subsUpdated, totalNodes, failures, err := h.refresher.UpdateAll(context.Background(), false)
		if err == nil || err.Error() != "batch guard failed" || subsUpdated != 1 || totalNodes != 1 || len(failures) != 0 {
			t.Fatalf("UpdateAll() = updated=%d nodes=%d failures=%v err=%v", subsUpdated, totalNodes, failures, err)
		}
		if len(h.applied) != 0 || h.reloadCalls != 0 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 0 {
			t.Fatalf("unexpected side effects: applied=%d reload=%d probes=%v gc=%d snaps=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
		}
	})
	t.Run("no_guard_reload_error_is_returned", func(t *testing.T) {
		ir := newIR()
		h := newRefreshHarness(ir)
		h.refresher.guard = nil
		h.reloadErr = errors.New("batch reload boom")
		h.fetcher.results["https://auto-on.example/sub"] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-On", "", 2)}, NodeCount: 1}
		subsUpdated, totalNodes, failures, err := h.refresher.UpdateAll(context.Background(), false)
		if err == nil || err.Error() != "batch reload boom" || subsUpdated != 1 || totalNodes != 1 || len(failures) != 0 {
			t.Fatalf("UpdateAll() = updated=%d nodes=%d failures=%v err=%v", subsUpdated, totalNodes, failures, err)
		}
		if len(h.applied) != 1 || h.reloadCalls != 1 || len(h.probes) != 0 || h.gcCalls != 0 || len(h.snapshots.calls) != 1 {
			t.Fatalf("side effects: applied=%d reload=%d probes=%v gc=%d snaps=%d", len(h.applied), h.reloadCalls, h.probes, h.gcCalls, len(h.snapshots.calls))
		}
	})
}

func TestSubscriptionRefresherSnapshotWritebackFeedsRollbackLookup(t *testing.T) {
	subRec := schema.Subscription{ID: "sub1", Name: "Air", URL: "https://air.example/sub", Enabled: true, NodeCount: 1}
	ir := refreshTestIR([]schema.Subscription{subRec}, []schema.ProxyNode{refreshTestBuiltin(), refreshTestNode("Old-Snap", "sub1", 1)})
	h := newRefreshHarness(ir)
	h.refresher.guard = nil
	store := sub.NewSnapshotStore(t.TempDir())
	h.refresher.snapshots = store
	h.fetcher.results[subRec.URL] = &sub.FetchResult{Nodes: []schema.ProxyNode{refreshTestNode("New-Snap", "", 2)}, NodeCount: 1}
	res := h.refresher.UpdateOne(context.Background(), "sub1", false)
	if res.NotFound || res.Err != nil {
		t.Fatalf("UpdateOne() = %+v", res)
	}
	refreshRequireBody(t, res.Body, "status", "updated")
	summaries, err := store.ListSummaries("sub1")
	if err != nil || len(summaries) != 1 || summaries[0].NodeCount != 1 {
		t.Fatalf("ListSummaries() = %+v, %v", summaries, err)
	}
	snap, err := store.GetSnapshot("sub1", summaries[0].SnapshotID)
	if err != nil || snap == nil {
		t.Fatalf("GetSnapshot() = %+v, %v", snap, err)
	}
	if snap.Reason != "订阅更新前自动备份" || len(snap.Nodes) != 1 || snap.Nodes[0].Name != "Old-Snap" {
		t.Fatalf("snapshot = %+v", snap)
	}
}
