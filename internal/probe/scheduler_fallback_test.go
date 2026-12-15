package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFallbackNestedPriorityFailoverAndRecovery(t *testing.T) {
	var mu sync.Mutex
	proxies := map[string]clashProxyItem{
		"Download": {Type: "Selector", Now: "PoolB", All: []string{"PoolB", "PoolA"}},
		"PoolB":    {Type: "Selector", Now: "B1", All: []string{"B1", "B2"}},
		"PoolA":    {Type: "URLTest", Now: "A1", All: []string{"A1"}},
		"Manual":   {Type: "Selector", Now: "B1", All: []string{"B1", "A1"}},
		"B1":       {Type: "Shadowsocks"}, "B2": {Type: "Shadowsocks"}, "A1": {Type: "Shadowsocks"},
	}
	delays := map[string]int{"B1": 200, "B2": 50, "A1": 10}
	var switches []string
	failPUT := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/proxies" {
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": proxies})
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/proxies/")
		if strings.HasSuffix(name, "/delay") {
			name = strings.TrimSuffix(name, "/delay")
			for depth := 0; proxies[name].Now != "" && depth < 10; depth++ {
				name = proxies[name].Now
			}
			if delays[name] <= 0 {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]int{"delay": delays[name]})
			return
		}
		if r.Method == http.MethodPut {
			if failPUT {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var body struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				return
			}
			item := proxies[name]
			item.Now = body.Name
			proxies[name] = item
			switches = append(switches, name+"->"+body.Name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	enabled := true
	var events []SwitchEvent
	sched := NewEWMAScheduler(SchedulerConfig{ClashAPIBase: srv.URL, FallbackGroups: func() []string {
		if !enabled {
			return nil
		}
		return []string{"Download", "PoolB"}
	}}, NewEWMAManager(), func(ev SwitchEvent) { events = append(events, ev) })
	cycle := func() { t.Helper(); sched.RunSingleCycle(context.Background()) }
	check := func(parent, child string, count int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if proxies["Download"].Now != parent || proxies["PoolB"].Now != child || len(switches) != count {
			t.Fatalf("got parent=%s child=%s switches=%v; want %s %s, %d switches", proxies["Download"].Now, proxies["PoolB"].Now, switches, parent, child, count)
		}
		for _, ev := range events {
			if !ev.PriorityFallback {
				t.Fatalf("fallback event could trigger shared connection cleanup: %+v", ev)
			}
		}
		if len(events) != count {
			t.Fatalf("switch events %v do not match successful writes: %v", events, switches)
		}
		if proxies["Manual"].Now != "B1" {
			t.Fatal("manual selector changed")
		}
	}
	cycle()
	check("PoolB", "B1", 0) // A healthy primary wins over faster backups.
	mu.Lock()
	delays["B1"] = 0
	mu.Unlock()
	cycle()
	check("PoolB", "B2", 1) // Repair nested child before testing its parent.
	mu.Lock()
	delays["B2"] = 0
	mu.Unlock()
	cycle()
	check("PoolA", "B2", 2)
	mu.Lock()
	delays["A1"] = 0
	mu.Unlock()
	cycle()
	check("PoolA", "B2", 2) // All-down must preserve the current path.
	mu.Lock()
	delays["B1"] = 200
	failPUT = true
	mu.Unlock()
	cycle()
	check("PoolA", "B2", 2) // A rejected switch must not be treated as recovery.
	mu.Lock()
	failPUT = false
	mu.Unlock()
	cycle()
	check("PoolB", "B1", 4) // Recover both child and parent in priority order.
	mu.Lock()
	delays["B1"] = 0
	delays["A1"] = 10
	mu.Unlock()
	enabled = false
	cycle()
	check("PoolB", "B1", 4) // An engine/configuration change removes fallback management.
	enabled = true
	sched.pausedUntil.Store(time.Now().Add(time.Hour).UnixNano())
	cycle()
	check("PoolB", "B1", 4)
	sched.pausedUntil.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sched.RunSingleCycle(ctx)
	check("PoolB", "B1", 4)
	cycle()
	check("PoolA", "B1", 5)
}

func TestFallbackRegistrationLeavesNativeAndManualGroupsAlone(t *testing.T) {
	sched := NewEWMAScheduler(SchedulerConfig{
		FallbackGroups: func() []string { return []string{"Custom", "Native", "Missing"} },
	}, NewEWMAManager(), nil)
	proxies := map[string]clashProxyItem{
		"Custom": {Type: "Selector", All: []string{"A", "B"}},
		"Native": {Type: "Fallback", All: []string{"A", "B"}},
		"Manual": {Type: "Selector", All: []string{"A", "B"}},
	}
	registered := sched.fallbackGroups(proxies)
	if len(registered) != 1 || !registered["Custom"] {
		t.Fatalf("registered=%v", registered)
	}
	managed := sched.filterManagedGroups(proxies)
	if len(managed) != 1 || managed[0].Name != "Native" {
		t.Fatalf("EWMA groups changed: %v", managed)
	}
}

func TestFallbackCycleRejectsCyclicGroups(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	sched := NewEWMAScheduler(SchedulerConfig{
		ClashAPIBase:   srv.URL,
		FallbackGroups: func() []string { return []string{"A", "B"} },
	}, NewEWMAManager(), nil)
	sched.runFallbackCycle(context.Background(), map[string]clashProxyItem{
		"A": {Type: "Selector", All: []string{"B"}},
		"B": {Type: "Selector", All: []string{"A"}},
	})
	if calls != 0 {
		t.Fatalf("cyclic groups made %d API calls", calls)
	}
}

func TestFallbackCycleReusesSharedCandidateProbes(t *testing.T) {
	var mu sync.Mutex
	probes := map[string]int{}
	healthy := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/proxies" {
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]clashProxyItem{
				"A":      {Type: "Selector", Now: "Shared", All: []string{"Shared", "Other"}},
				"B":      {Type: "Selector", Now: "Shared", All: []string{"Shared", "Other"}},
				"Speed":  {Type: "Fallback", Now: "Shared", All: []string{"Shared", "Other"}},
				"Shared": {Type: "Shadowsocks"}, "Other": {Type: "Shadowsocks"},
			}})
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
		probes[name]++
		if !healthy {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]int{"delay": 100})
	}))
	defer srv.Close()
	sched := NewEWMAScheduler(SchedulerConfig{
		ClashAPIBase:   srv.URL,
		ManagedGroups:  []string{"Speed"},
		FallbackGroups: func() []string { return []string{"A", "B"} },
	}, NewEWMAManager(), nil)
	for cycle := 1; cycle <= 3; cycle++ {
		if cycle == 3 {
			mu.Lock()
			healthy = false
			mu.Unlock()
		}
		sched.RunSingleCycle(context.Background())
		mu.Lock()
		shared, other := probes["Shared"], probes["Other"]
		mu.Unlock()
		if shared != cycle || other != cycle {
			t.Fatalf("cycle %d probed Shared=%d Other=%d; want one fresh sample per candidate per cycle", cycle, shared, other)
		}
	}
}

func TestPriorityFallbackHistoryPreservesPolicy(t *testing.T) {
	ev := SwitchEvent{Group: "Download", FromNode: "Backup", ToNode: "Primary", PriorityFallback: true}
	ring := NewSwitchHistoryRing(16)
	ring.Record(ev)
	history := ring.ListNewestFirst(1)
	if len(history) != 1 || !history[0].PriorityFallback {
		t.Fatalf("lost fallback event metadata: %+v", history)
	}
	if !strings.Contains(history[0].Reason, "主备优先级") || strings.Contains(history[0].Reason, "更快") {
		t.Fatalf("misleading fallback reason: %s", history[0].Reason)
	}
}
