package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/adblock"
	"github.com/zyeyefyass/CubeX/internal/backup"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/traffic"
)

func TestRuntimeSingleStore(t *testing.T) {
	work, store := t.TempDir(), t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", store)
	now := time.Now()
	for n, root := range []string{store, work} {
		files := map[string]string{
			"config.ir.json":       fmt.Sprintf(`{"id":%d}`, n),
			"traffic_monthly.json": fmt.Sprintf(`{"year_month":"%s","uplink":%d,"updated_at":%d}`, now.Format("2006-01"), 10+n, 10+n),
			"adblock_stats.json":   fmt.Sprintf(`{"date":"%s","blocked_total":%d,"updated_at":%d}`, now.Format("2006-01-02"), 20+n, 20+n),
			"domain_filter.json":   fmt.Sprintf(`{"enabled":%t,"rule_sources":[{"id":"a","url":"https://a.test","rules_count":%d,"updated_at":"2026/01/0%d 00:00:00"}]}`, n == 0, 40+n, 1+n),
		}
		for name, raw := range files {
			if err := config.WriteFileAtomic(filepath.Join(root, "data", name), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := config.EnsureStoreLayout(work); err != nil {
		t.Fatal(err)
	}
	b, err := backup.NewManager(work).ExportBackup("test")
	if err != nil || string(b.IR) != `{"id":0}` {
		t.Errorf("backup used legacy IR: %v", err)
	}
	l := traffic.NewMonthlyLedger(work)
	defer l.Close()
	if l.GetMonthlySummary().Uplink != 11 {
		t.Error("lost current monthly counters")
	}
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	m := adblock.NewManager("http://127.0.0.1:1")
	defer m.Close()
	m.InitStorage(work)
	f := m.GetFilterConfig()
	if !f.Enabled || len(f.RuleSources) != 1 || f.RuleSources[0].RulesCount != 41 {
		t.Errorf("filter settings or latest metadata lost: %+v", f)
	}
	m.RecordBlocked("example.test", "127.0.0.1", "ads")
	m.Close()
	for name, want := range map[string]int{"traffic_monthly.json": 11, "adblock_stats.json": 22} {
		for _, dir := range []string{store, work} {
			raw, err := os.ReadFile(filepath.Join(dir, "data", name))
			var r struct {
				Uplink  int
				Blocked int   `json:"blocked_total"`
				Updated int64 `json:"updated_at"`
			}
			if err != nil || json.Unmarshal(raw, &r) != nil {
				t.Fatal("missing state", name, err)
			}
			if dir == store && (r.Uplink+r.Blocked != want || r.Updated < now.Unix()) || dir == work && r.Updated > 21 {
				t.Errorf("wrong write location for %s in %s: %+v", name, dir, r)
			}
		}
	}
}
