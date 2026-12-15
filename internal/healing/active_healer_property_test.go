package healing

import (
	"fmt"
	"path/filepath"
	"testing"
	"testing/quick"
)

// 属性：任意数量、任意顺序、不同时间戳与 tier 的历史自愈事件，重启加载后必须恢复
// 最新事件的时间与 tier，不能退化成“暂无自愈事件”。
func TestPropertyHealerLoadRestoresLatestHistoryEvent(t *testing.T) {
	dir := t.TempDir()
	tiers := []HealingTier{Tier1ConntrackFlush, Tier2WANFailover, Tier3HostRouteHeal, Tier4EngineReload}

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%6)
		base := int64(1700000000 + (u%1000)*3600)
		events := make([]ActiveHealingEvent, 0, n)
		for i := 0; i < n; i++ {
			// Strictly increasing distinct timestamps before optional reversal.
			ts := base + int64(i*1000) + int64((u+uint64(i))%500)
			events = append(events, ActiveHealingEvent{
				ID:        fmt.Sprintf("HEAL-%d-%d", u, i),
				Timestamp: "12:00:00",
				UnixTime:  ts,
				Tier:      tiers[(u+uint64(i))%uint64(len(tiers))],
				Result:    "RESOLVED",
			})
		}
		if u%2 == 1 {
			for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
				events[i], events[j] = events[j], events[i]
			}
		}
		latest := events[0]
		for _, ev := range events[1:] {
			if ev.UnixTime > latest.UnixTime {
				latest = ev
			}
		}

		path := filepath.Join(dir, fmt.Sprintf("healer-%d.json", u))
		writer := &ActiveHealerManager{
			storePath:          path,
			mode:               ModeAutonomous,
			maxEvents:          50,
			totalInterventions: uint64(n),
			successfulHeals:    uint64(n),
			events:             events,
		}
		if err := writer.saveUnlocked(); err != nil {
			return false
		}
		loaded := &ActiveHealerManager{storePath: path, maxEvents: 50}
		loaded.load()
		return len(loaded.events) == n &&
			loaded.lastInterventionTime.Unix() == latest.UnixTime &&
			loaded.lastTierTriggered == latest.Tier
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 30}); err != nil {
		t.Fatal(err)
	}
}
