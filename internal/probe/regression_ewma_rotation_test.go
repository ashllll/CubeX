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

func newProbeStateServer(t *testing.T, initial map[string]any, delays map[string]int, onPut func(group, target string)) (*httptest.Server, func() map[string]any) {
	t.Helper()
	var mu sync.Mutex
	state := make(map[string]any, len(initial))
	for k, v := range initial {
		state[k] = v
	}
	clone := func() map[string]any {
		raw, _ := json.Marshal(state)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/proxies" {
			mu.Lock()
			snap := clone()
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": snap})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/") && strings.HasSuffix(r.URL.Path, "/delay") {
			node := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
			mu.Lock()
			d := delays[node]
			mu.Unlock()
			if d <= 0 {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]int{"delay": d})
			return
		}
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/") {
			grp := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if item, ok := state[grp].(map[string]any); ok {
				item["now"] = body.Name
				state[grp] = item
			}
			mu.Unlock()
			if onPut != nil {
				onPut(grp, body.Name)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	return srv, func() map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return clone()
	}
}

func TestRunSingleCycleRecordsFallbackSamplesAndEscapesDeadRegionWithoutTargetGroups(t *testing.T) {
	initial := map[string]any{
		"HK-自动":    map[string]any{"name": "HK-自动", "type": "Selector", "now": "HK-Dead", "all": []string{"HK-Dead", "HK-Dead2"}},
		"JP-自动":    map[string]any{"name": "JP-自动", "type": "Selector", "now": "JP-01", "all": []string{"JP-01", "JP-02"}},
		"Main":     map[string]any{"name": "Main", "type": "Selector", "now": "HK-自动", "all": []string{"HK-自动", "JP-自动"}},
		"HK-Dead":  map[string]any{"name": "HK-Dead", "type": "Shadowsocks"},
		"HK-Dead2": map[string]any{"name": "HK-Dead2", "type": "Shadowsocks"},
		"JP-01":    map[string]any{"name": "JP-01", "type": "Shadowsocks", "history": []map[string]int{{"delay": 20}}},
		"JP-02":    map[string]any{"name": "JP-02", "type": "Shadowsocks", "history": []map[string]int{{"delay": 25}}},
	}
	switched := false
	srv, stateFn := newProbeStateServer(t, initial, map[string]int{"JP-01": 20, "JP-02": 25}, func(group, target string) {
		if group == "Main" && target == "JP-自动" {
			switched = true
		}
	})
	defer srv.Close()
	ewma := NewEWMAManager()
	sched := NewEWMAScheduler(SchedulerConfig{
		ClashAPIBase:   srv.URL,
		ManagedGroups:  []string{"HK-自动"},
		FallbackGroups: func() []string { return []string{"HK-自动"} },
		EscapeCooldown: time.Millisecond,
	}, ewma, nil)
	for i := 0; i < 2; i++ {
		sched.RunSingleCycle(context.Background())
	}
	snap, ok := ewma.GetNodeSnapshot("HK-Dead")
	if !ok || snap.ConsecutiveFails == 0 {
		t.Fatalf("expected fallback sample recorded into EWMA even with empty target groups, got ok=%v snap=%+v", ok, snap)
	}
	if !switched {
		t.Fatalf("expected dead-region escape to switch Main to JP-自动, state=%v", stateFn())
	}
}

func TestPenalizeAndRotateNodeCoversFallbackAndTopLevelSelectors(t *testing.T) {
	initial := map[string]any{
		"Fallback":  map[string]any{"name": "Fallback", "type": "Selector", "now": "Dead", "all": []string{"Dead", "B1"}},
		"TopManual": map[string]any{"name": "TopManual", "type": "Selector", "now": "Dead", "all": []string{"Dead", "B2"}},
		"TopRegion": map[string]any{"name": "TopRegion", "type": "Selector", "now": "HK-自动", "all": []string{"HK-自动", "JP-自动"}},
		"HK-自动":     map[string]any{"name": "HK-自动", "type": "Selector", "now": "Dead", "all": []string{"Dead", "B3"}},
		"JP-自动":     map[string]any{"name": "JP-自动", "type": "Selector", "now": "JP-OK", "all": []string{"JP-OK"}},
		"Dead":      map[string]any{"name": "Dead", "type": "Shadowsocks"},
		"B1":        map[string]any{"name": "B1", "type": "Shadowsocks"},
		"B2":        map[string]any{"name": "B2", "type": "Shadowsocks"},
		"B3":        map[string]any{"name": "B3", "type": "Shadowsocks"},
		"JP-OK":     map[string]any{"name": "JP-OK", "type": "Shadowsocks"},
	}
	var switched []string
	var mu sync.Mutex
	srv, _ := newProbeStateServer(t, initial, map[string]int{}, func(group, target string) {
		mu.Lock()
		switched = append(switched, group+"->"+target)
		mu.Unlock()
	})
	defer srv.Close()
	sched := NewEWMAScheduler(SchedulerConfig{
		ClashAPIBase:   srv.URL,
		ManagedGroups:  []string{"Fallback"},
		FallbackGroups: func() []string { return []string{"Fallback"} },
	}, NewEWMAManager(), nil)
	rotated, next := sched.PenalizeAndRotateNode("Dead", "handshake failure", time.Minute)
	if next == "" {
		t.Fatalf("expected rotation next node, switched=%v rotated=%v", switched, rotated)
	}
	got := strings.Join(switched, ",")
	for _, want := range []string{"Fallback->B1", "TopManual->B2", "TopRegion->JP-自动"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %s in switched set, got %q (rotated=%v)", want, got, rotated)
		}
	}
}

func TestPenalizeAndRotateActiveWorksOnSingboxAndMihomo(t *testing.T) {
	t.Run("sing-box fallback selector", func(t *testing.T) {
		initial := map[string]any{
			"Fallback": map[string]any{"name": "Fallback", "type": "Selector", "now": "Dead", "all": []string{"Dead", "Backup"}},
			"Dead":     map[string]any{"name": "Dead", "type": "Shadowsocks"},
			"Backup":   map[string]any{"name": "Backup", "type": "Shadowsocks"},
		}
		var switched string
		srv, _ := newProbeStateServer(t, initial, map[string]int{}, func(group, target string) { switched = group + "->" + target })
		defer srv.Close()
		sched := NewEWMAScheduler(SchedulerConfig{
			ClashAPIBase:   srv.URL,
			ManagedGroups:  []string{"Fallback"},
			FallbackGroups: func() []string { return []string{"Fallback"} },
		}, NewEWMAManager(), nil)
		prev, next := sched.PenalizeAndRotateActive("PassiveStallBlackhole")
		if prev != "Dead" || next != "Backup" || switched != "Fallback->Backup" {
			t.Fatalf("unexpected sing-box rotation prev=%q next=%q switched=%q", prev, next, switched)
		}
	})
	t.Run("mihomo top-level selector pointing to regional subgroup", func(t *testing.T) {
		initial := map[string]any{
			"HK-自动":   map[string]any{"name": "HK-自动", "type": "URLTest", "now": "Dead", "all": []string{"Dead", "Backup1"}},
			"JP-自动":   map[string]any{"name": "JP-自动", "type": "URLTest", "now": "JP-OK", "all": []string{"JP-OK"}},
			"Proxy":   map[string]any{"name": "Proxy", "type": "Selector", "now": "HK-自动", "all": []string{"HK-自动", "JP-自动"}},
			"Dead":    map[string]any{"name": "Dead", "type": "Shadowsocks"},
			"Backup1": map[string]any{"name": "Backup1", "type": "Shadowsocks"},
			"JP-OK":   map[string]any{"name": "JP-OK", "type": "Shadowsocks"},
		}
		var switched string
		srv, _ := newProbeStateServer(t, initial, map[string]int{}, func(group, target string) { switched = group + "->" + target })
		defer srv.Close()
		sched := NewEWMAScheduler(SchedulerConfig{ClashAPIBase: srv.URL}, NewEWMAManager(), nil)
		prev, next := sched.PenalizeAndRotateActive("PassiveStallBlackhole")
		if prev != "Dead" || next != "JP-自动" || switched != "Proxy->JP-自动" {
			t.Fatalf("unexpected mihomo rotation prev=%q next=%q switched=%q", prev, next, switched)
		}
	})
}
