package failover

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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
