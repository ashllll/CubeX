package failover

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/clashapi"
	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/telemetry"
)

type logEntry struct{ level, module, msg string }
type testLog struct{ entries []logEntry }

func (l *testLog) Add(level, module, msg string) {
	l.entries = append(l.entries, logEntry{level, module, msg})
}
func (l *testLog) has(level, module, substr string) bool {
	for _, e := range l.entries {
		if e.level == level && e.module == module && strings.Contains(e.msg, substr) {
			return true
		}
	}
	return false
}

type testTelemetry struct {
	cats   []telemetry.EventCategory
	levels []string
	msgs   []string
}

func (t *testTelemetry) Record(cat telemetry.EventCategory, level, summary string, _ int64) {
	t.cats = append(t.cats, cat)
	t.levels = append(t.levels, level)
	t.msgs = append(t.msgs, summary)
}
func (t *testTelemetry) has(cat telemetry.EventCategory, level, substr string) bool {
	for i := range t.cats {
		if t.cats[i] == cat && t.levels[i] == level && strings.Contains(t.msgs[i], substr) {
			return true
		}
	}
	return false
}

type testBreaker struct {
	backoff time.Duration
	storm   bool
	records []string
}

func (b *testBreaker) CurrentBackoff(string) time.Duration { return b.backoff }
func (b *testBreaker) IsInStormCooldown() bool             { return b.storm }
func (b *testBreaker) RecordHandshakeFailure(node, target, kind string) (bool, time.Duration) {
	b.records = append(b.records, node+"|"+target+"|"+kind)
	return false, 0
}

type testScheduler struct {
	calls []string
	next  string
}

func (s *testScheduler) PenalizeAndRotateNode(node, reason string, cooldown time.Duration) ([]string, string) {
	s.calls = append(s.calls, node+"|"+reason+"|"+cooldown.String())
	return nil, s.next
}

type testCleaner struct {
	nodes  []string
	killed int
	err    error
}

func (c *testCleaner) KillNodeConnections(_ context.Context, node string) (int, error) {
	c.nodes = append(c.nodes, node)
	return c.killed, c.err
}

type testWAN struct {
	reasons []string
	err     error
}

func (w *testWAN) FlushStaleConnections(_ context.Context, reason string) error {
	w.reasons = append(w.reasons, reason)
	return w.err
}

type testFailOpen struct {
	reasons []string
	ranges  []string
	err     error
}

func (f *testFailOpen) TriggerFailOpen(_ context.Context, reason string, ranges ...string) error {
	f.reasons = append(f.reasons, reason)
	f.ranges = append(f.ranges, ranges...)
	return f.err
}

type testCore struct{ ir *schema.ConfigIR }

func (c *testCore) GetActiveEngine() schema.EngineType                              { return schema.EngineMihomo }
func (c *testCore) GetIR() *schema.ConfigIR                                         { return c.ir }
func (c *testCore) IsCoreReady() bool                                               { return true }
func (c *testCore) SetCoreLogObserver(func(schema.EngineType, string))              {}
func (c *testCore) SetFaultCallbacks(func(string), func(schema.EngineType, string)) {}

func TestHandlersOnTripRotatesNodeLogsTelemetryAndCleansFlows(t *testing.T) {
	logs := &testLog{}
	tel := &testTelemetry{}
	breaker := &testBreaker{backoff: 40 * time.Second}
	sched := &testScheduler{next: "Edge-B"}
	cleaner := &testCleaner{killed: 2}
	h := NewHandlers(Adapters{CircuitBreaker: breaker, Scheduler: sched, StaleFlowCleaner: cleaner, Log: logs, Telemetry: tel})
	h.onTrip("Edge-A", "握手超时")
	if len(sched.calls) != 1 || sched.calls[0] != "Edge-A|握手超时|40s" {
		t.Fatalf("scheduler calls = %v", sched.calls)
	}
	if !logs.has("WARN", "AutoPilot", "Edge-B") || !logs.has("WARN", "AutoPilot", "40s") {
		t.Fatalf("missing rotation log: %+v", logs.entries)
	}
	if !tel.has(telemetry.CatEWMARoute, "WARN", "Edge-B") {
		t.Fatalf("telemetry = %+v", tel.cats)
	}
	if len(cleaner.nodes) != 1 || cleaner.nodes[0] != "Edge-A" {
		t.Fatalf("cleaner nodes = %v", cleaner.nodes)
	}
	if !logs.has("INFO", "StaleKiller", "2") {
		t.Fatalf("missing cleaner log: %+v", logs.entries)
	}
}

func TestHandlersOnTripHoldsWithoutAlternativeAndHandlesCleanerError(t *testing.T) {
	logs := &testLog{}
	cleaner := &testCleaner{err: errors.New("clash down")}
	storm := &testBreaker{storm: true}
	h := NewHandlers(Adapters{CircuitBreaker: storm, Scheduler: &testScheduler{}, StaleFlowCleaner: cleaner, Log: logs})
	h.onTrip("Edge-A", "timeout")
	if !logs.has("WARN", "AutoPilot", "30 秒防震荡冷静期") {
		t.Fatalf("missing storm log: %+v", logs.entries)
	}
	if !logs.has("WARN", "StaleKiller", "clash down") {
		t.Fatalf("missing cleaner error log: %+v", logs.entries)
	}
	logs2 := &testLog{}
	h2 := NewHandlers(Adapters{CircuitBreaker: &testBreaker{backoff: 5 * time.Minute}, Scheduler: &testScheduler{}, Log: logs2})
	h2.onTrip("Edge-A", "timeout")
	if !logs2.has("WARN", "AutoPilot", "已隔离冷却") {
		t.Fatalf("missing hold log: %+v", logs2.entries)
	}
}

func TestHandlersOnRecoverLogsAndRecordsTelemetry(t *testing.T) {
	logs := &testLog{}
	tel := &testTelemetry{}
	NewHandlers(Adapters{Log: logs, Telemetry: tel}).onRecover("Edge-A")
	if !logs.has("INFO", "AutoPilot", "试探恢复正常") {
		t.Fatalf("logs = %+v", logs.entries)
	}
	if !tel.has(telemetry.CatEWMARoute, "INFO", "试探恢复正常") {
		t.Fatalf("telemetry = %+v", tel.cats)
	}
}

func TestHandlersOnSwitchRecordsHistoryAndTriggersSideEffects(t *testing.T) {
	logs := &testLog{}
	cleaner := &testCleaner{killed: 1}
	wan := &testWAN{}
	h := NewHandlers(Adapters{StaleFlowCleaner: cleaner, WANConnectionHealer: wan, Log: logs})
	h.onSwitch(probe.SwitchEvent{Group: "G", FromNode: "A", ToNode: "B", PriorityFallback: true})
	if h.History.Count() != 1 || len(cleaner.nodes) != 0 || len(wan.reasons) != 0 {
		t.Fatalf("priority fallback side effects: history=%d cleaner=%v wan=%v", h.History.Count(), cleaner.nodes, wan.reasons)
	}
	h.onSwitch(probe.SwitchEvent{Group: "G", FromNode: "A", ToNode: "B"})
	if h.History.Count() != 2 || len(cleaner.nodes) != 1 || cleaner.nodes[0] != "A" || len(wan.reasons) != 0 {
		t.Fatalf("normal switch side effects: history=%d cleaner=%v wan=%v", h.History.Count(), cleaner.nodes, wan.reasons)
	}
	wan.err = errors.New("flush failed")
	h.onSwitch(probe.SwitchEvent{Group: "G2", FromNode: "", ToNode: "B", Emergency: true})
	if len(wan.reasons) != 1 || !strings.Contains(wan.reasons[0], "EWMA紧急熔断切换 [G2]") {
		t.Fatalf("wan reasons = %v", wan.reasons)
	}
	if !logs.has("WARN", "WAN_HEALER", "flush failed") || !logs.has("INFO", "EWMA", "G2") {
		t.Fatalf("logs = %+v", logs.entries)
	}
}

func TestHandlersObserveCoreLogAndFailOpen(t *testing.T) {
	breaker := &testBreaker{}
	h := NewHandlers(Adapters{CircuitBreaker: breaker})
	h.observeCoreLog(schema.EngineMihomo, `[TCP] dial 国际出口(HK-BGP-01) api.github.com:443 error: dial tcp 1.2.3.4:443: i/o timeout`)
	if len(breaker.records) != 1 || breaker.records[0] != "HK-BGP-01|api.github.com|握手超时" {
		t.Fatalf("handshake records = %v", breaker.records)
	}
	logs := &testLog{}
	fo := &testFailOpen{err: errors.New("nft failed")}
	core := &testCore{ir: &schema.ConfigIR{DNS: schema.DNSConfig{FakeIPRange: "198.18.0.0/15"}}}
	h2 := NewHandlers(Adapters{Core: core, FailOpen: fo, Log: logs})
	h2.allCoresDown("all cores down")
	if len(fo.reasons) != 1 || fo.reasons[0] != "all cores down" || len(fo.ranges) != 1 || fo.ranges[0] != "198.18.0.0/15" {
		t.Fatalf("fail-open call = reasons=%v ranges=%v", fo.reasons, fo.ranges)
	}
	if !logs.has("ERROR", "FAIL_OPEN", "nft failed") {
		t.Fatalf("logs = %+v", logs.entries)
	}
}

func TestRuntimeNewWiresComposition(t *testing.T) {
	logs := &testLog{}
	tel := &testTelemetry{}
	runtime := New(Config{Core: &testCore{}, EWMA: probe.NewEWMAManager(), ClashAPIBase: "http://127.0.0.1:1", ManagedGroups: []string{"x"}, Log: logs, Telemetry: tel})
	if runtime.WANHealer == nil || runtime.StaleFlowKiller == nil || runtime.CircuitBreaker == nil || runtime.EWMAScheduler == nil || runtime.SwitchHistory == nil || runtime.FailOpenCtrl == nil {
		t.Fatalf("runtime has nil components: %+v", runtime)
	}
}

func TestRuntimeNewWithoutCoreDoesNotPanic(t *testing.T) {
	runtime := New(Config{})
	if runtime.WANHealer == nil || runtime.StaleFlowKiller == nil || runtime.CircuitBreaker == nil || runtime.EWMAScheduler == nil || runtime.SwitchHistory == nil || runtime.FailOpenCtrl == nil {
		t.Fatalf("runtime has nil components: %+v", runtime)
	}
}

func TestRuntimeEndpointProviderHotRebindAllClients(t *testing.T) {
	type reqRec struct {
		method string
		path   string
		auth   string
	}
	var oldMu, newMu sync.Mutex
	var oldReqs, newReqs []reqRec

	makeSrv := func(mu *sync.Mutex, dst *[]reqRec, connID, clientIP, activeNode, backupNode string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			*dst = append(*dst, reqRec{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization")})
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/connections":
				var c clashapi.ConnectionEntry
				c.ID = connID
				c.Chains = []string{"GroupA", activeNode}
				c.Metadata.SourceIP = clientIP
				_ = json.NewEncoder(w).Encode(clashapi.ConnectionsResponse{Connections: []clashapi.ConnectionEntry{c}})
			case r.Method == http.MethodDelete && (r.URL.Path == "/connections" || strings.HasPrefix(r.URL.Path, "/connections/")):
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodGet && r.URL.Path == "/proxies":
				alive := true
				_ = json.NewEncoder(w).Encode(clashapi.ProxiesResponse{
					Proxies: map[string]clashapi.ProxyEntry{
						"GroupA":   {Name: "GroupA", Type: "URLTest", Now: activeNode, All: []string{activeNode, backupNode}},
						activeNode: {Name: activeNode, Type: "Shadowsocks", Alive: &alive},
						backupNode: {Name: backupNode, Type: "Shadowsocks", Alive: &alive},
					},
				})
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/delay"):
				_ = json.NewEncoder(w).Encode(map[string]int{"delay": 35})
			case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	}

	oldSrv := makeSrv(&oldMu, &oldReqs, "c-old", "198.51.100.50", "OldA", "OldB")
	defer oldSrv.Close()
	newSrv := makeSrv(&newMu, &newReqs, "c-new", "203.0.113.50", "NewA", "NewB")
	defer newSrv.Close()

	var epMu sync.RWMutex
	curBase := oldSrv.URL
	curSecret := "secret-v1"
	provider := func() (string, string) {
		epMu.RLock()
		defer epMu.RUnlock()
		return curBase, curSecret
	}

	rt := New(Config{
		Core:                     &testCore{},
		EWMA:                     probe.NewEWMAManager(),
		ClashAPIBase:             oldSrv.URL,
		ClashAPISecret:           "boot-secret",
		ClashAPIEndpointProvider: provider,
	})
	ctx := context.Background()

	if err := rt.WANHealer.FlushStaleConnections(ctx, "phase1"); err != nil {
		t.Fatalf("phase1 WANHealer failed: %v", err)
	}
	if killed, err := rt.StaleFlowKiller.KillNodeConnections(ctx, "OldA"); err != nil || killed != 1 {
		t.Fatalf("phase1 StaleFlowKiller killed=%d err=%v", killed, err)
	}
	rt.EWMAScheduler.RunSingleCycle(ctx)

	// Hot-rebind port and secret.
	epMu.Lock()
	curBase = newSrv.URL
	curSecret = "secret-v2"
	epMu.Unlock()

	oldMu.Lock()
	oldReqs = nil
	oldMu.Unlock()

	if err := rt.WANHealer.FlushStaleConnections(ctx, "phase2"); err != nil {
		t.Fatalf("phase2 WANHealer failed: %v", err)
	}
	if killed, err := rt.StaleFlowKiller.KillNodeConnections(ctx, "NewA"); err != nil || killed != 1 {
		t.Fatalf("phase2 StaleFlowKiller KillNodeConnections killed=%d err=%v", killed, err)
	}
	if killed, err := rt.StaleFlowKiller.KillClientConnections(ctx, "203.0.113.50"); err != nil || killed != 1 {
		t.Fatalf("phase2 StaleFlowKiller KillClientConnections killed=%d err=%v", killed, err)
	}
	rt.EWMAScheduler.RunSingleCycle(ctx)

	oldMu.Lock()
	leaked := append([]reqRec(nil), oldReqs...)
	oldMu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("oldSrv received %d requests after rebind: %+v", len(leaked), leaked)
	}

	newMu.Lock()
	gotNew := append([]reqRec(nil), newReqs...)
	newMu.Unlock()
	want := map[string]bool{
		"DELETE /connections":       false,
		"GET /connections":          false,
		"DELETE /connections/c-new": false,
		"GET /proxies":              false,
		"GET /proxies/delay":        false,
	}
	for _, r := range gotNew {
		if r.auth != "Bearer secret-v2" {
			t.Fatalf("newSrv received unexpected auth %q on %s %s", r.auth, r.method, r.path)
		}
		key := r.method + " " + r.path
		if _, ok := want[key]; ok {
			want[key] = true
		}
		if r.method == http.MethodGet && strings.HasSuffix(r.path, "/delay") {
			want["GET /proxies/delay"] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Fatalf("newSrv missing expected request %q; saw %+v", k, gotNew)
		}
	}

	// Dynamic-only runtime (empty static ClashAPIBase) also functions end-to-end.
	rtDyn := New(Config{
		Core:                     &testCore{},
		EWMA:                     probe.NewEWMAManager(),
		ClashAPIEndpointProvider: provider,
	})
	if err := rtDyn.WANHealer.FlushStaleConnections(ctx, "dyn-only"); err != nil {
		t.Fatalf("dynamic-only WANHealer failed: %v", err)
	}
	if killed, err := rtDyn.StaleFlowKiller.KillNodeConnections(ctx, "NewA"); err != nil || killed != 1 {
		t.Fatalf("dynamic-only StaleFlowKiller killed=%d err=%v", killed, err)
	}
	rtDyn.EWMAScheduler.RunSingleCycle(ctx)
}
