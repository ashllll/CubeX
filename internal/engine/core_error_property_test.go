package engine

import (
	"fmt"
	"math/rand"
	"testing"
)

func TestPropertyStaleCoreLogsDoNotOverwriteError(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	m := &Manager{}
	for i := 0; i < 200; i++ {
		active := 1000 + rng.Intn(60000)
		stale := 1000 + rng.Intn(60000)
		if stale == active {
			continue
		}
		m.corePID.Store(int64(active))
		m.lastCoreError = ""
		m.recentStderr = nil
		line := fmt.Sprintf("ERROR stale pid %d probe failed", stale)
		m.captureCoreOutputFrom(stale, "stderr", line)
		if m.lastCoreError != "" || len(m.recentStderr) != 0 {
			t.Fatalf("stale pid %d overwrote diagnostics for active pid %d", stale, active)
		}
		live := fmt.Sprintf("ERROR active pid %d bind failed", active)
		m.captureCoreOutputFrom(active, "stderr", live)
		if m.lastCoreError == "" {
			t.Fatalf("active pid %d error was not captured", active)
		}
		m.clearLastCoreError()
		m.captureCoreOutputFrom(stale, "stderr", line)
		if m.lastCoreError != "" {
			t.Fatalf("cleared diagnostics were polluted by stale pid %d", stale)
		}
	}
}
