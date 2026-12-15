//go:build linux

package engine

import (
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestPropertyInheritedEngineSupport(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	if !inheritedEngineSupported(schema.EngineMihomo) || !inheritedEngineSupported(schema.EngineSingbox) {
		t.Fatal("both engines must be supported for live handoff")
	}
	if inheritedBinaryName(schema.EngineMihomo) != "mihomo" || inheritedBinaryName(schema.EngineSingbox) != "sing-box" {
		t.Fatal("unexpected engine binary mapping")
	}
	for _, alias := range []string{"mihomo", "Mihomo", "singbox", "sing-box", "sing_box", " SING-BOX "} {
		if eng := schema.NormalizeEngineType(schema.EngineType(alias)); !inheritedEngineSupported(eng) {
			t.Fatalf("supported engine alias %q rejected", alias)
		}
	}
	alphabet := "abcdefghijklmnopqrstuvwxyz-_ "
	for i := 0; i < 300; i++ {
		raw := strings.Builder{}
		for n := rng.Intn(12); n >= 0; n-- {
			raw.WriteByte(alphabet[rng.Intn(len(alphabet))])
		}
		eng := schema.NormalizeEngineType(schema.EngineType(raw.String()))
		want := eng == schema.EngineMihomo || eng == schema.EngineSingbox
		if inheritedEngineSupported(eng) != want {
			t.Fatalf("support mismatch for %q -> %q", raw.String(), eng)
		}
	}
	if inheritedEngineSupported(schema.EngineHybrid) {
		t.Fatal("hybrid engine must not be accepted for live handoff")
	}
}

func TestHandoffAcceptsBothEngines(t *testing.T) {
	for _, eng := range []schema.EngineType{schema.EngineMihomo, schema.EngineSingbox} {
		m := &Manager{activeEngine: eng, currentProc: func() *os.Process { p, _ := os.FindProcess(os.Getpid()); return p }(), procDone: make(chan struct{}), logPipes: [2]*os.File{os.Stdin, os.Stdin}}
		m.coreReady.Store(true)
		called := false
		err := m.Handoff(func(pid int, pipes [2]*os.File) error { called = true; return nil })
		if err != nil || !called {
			t.Fatalf("handoff rejected %s: %v", eng, err)
		}
	}
}
