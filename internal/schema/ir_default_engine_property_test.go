package schema

import (
	"math/rand"
	"strings"
	"testing"
)

func TestPropertyDefaultEnginePrefersMihomo(t *testing.T) {
	if got := NewDefaultIR().Meta.ActiveEngine; got != EngineMihomo {
		t.Fatalf("NewDefaultIR default engine = %q, want mihomo", got)
	}
	rng := rand.New(rand.NewSource(20261215))
	invalid := []string{"", "   ", "sing", "sing-box-x", "unknown", "hybrid", "direct", "vmess"}
	for i := 0; i < 200; i++ {
		raw := invalid[rng.Intn(len(invalid))]
		if rng.Intn(2) == 0 {
			raw = strings.Repeat(" ", rng.Intn(4)) + raw + strings.Repeat(" ", rng.Intn(4))
		}
		ir := NewDefaultIR()
		ir.Meta.ActiveEngine = EngineType(raw)
		ir.NormalizeDefaults()
		if ir.Meta.ActiveEngine != EngineMihomo {
			t.Fatalf("invalid/empty active engine %q normalized to %q, want mihomo", raw, ir.Meta.ActiveEngine)
		}
	}
	for _, alias := range []string{"singbox", "sing-box", " SING_BOX "} {
		ir := NewDefaultIR()
		ir.Meta.ActiveEngine = EngineType(alias)
		ir.NormalizeDefaults()
		if ir.Meta.ActiveEngine != EngineSingbox {
			t.Fatalf("explicit sing-box alias %q normalized to %q", alias, ir.Meta.ActiveEngine)
		}
	}
}
