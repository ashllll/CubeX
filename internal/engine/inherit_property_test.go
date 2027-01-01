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

func TestHandoffRejectsUnappliedRules(t *testing.T) {
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	m := &Manager{ir: ir.Clone(), runtimeIR: ir.Clone(), lastKnownGoodIR: ir.Clone(), activeEngine: ir.Meta.ActiveEngine, currentProc: p, procDone: make(chan struct{}), logPipes: [2]*os.File{os.Stdin, os.Stdin}}
	m.coreReady.Store(true)
	m.ir.Meta.ProxyMode = schema.ModeGlobal
	m.runtimeIR.Meta.ProxyMode = schema.ModeRule
	m.lastKnownGoodIR.Meta.ProxyMode = schema.ModeRule
	called := false
	err = m.Handoff(func(int, [2]*os.File) error { called = true; return nil })
	if err == nil || called {
		t.Fatal("handoff accepted an unapplied policy")
	}
	if m.runtimeIR.Meta.ProxyMode != schema.ModeRule || m.lastKnownGoodIR.Meta.ProxyMode != schema.ModeRule || m.ir.Meta.ProxyMode != schema.ModeGlobal {
		t.Fatal("handoff changed configuration")
	}
	m.ir = m.runtimeIR.Clone()
	if err = m.Handoff(func(int, [2]*os.File) error { return nil }); err != nil {
		t.Fatalf("synchronized handoff failed: %v", err)
	}
}

func TestHandoffProbeMetadataAndEmptySlices(t *testing.T) {
	for _, variant := range []string{"empty", "probe", "token"} {
		t.Run(variant, func(t *testing.T) {
			p, err := os.FindProcess(os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = schema.EngineMihomo
			ir.Proxies = []schema.ProxyNode{{Name: "ProviderA", Server: "example.com"}}
			m := &Manager{ir: ir.Clone(), activeEngine: ir.Meta.ActiveEngine, currentProc: p, procDone: make(chan struct{}), logPipes: [2]*os.File{os.Stdin, os.Stdin}}
			m.coreReady.Store(true)
			m.publishRuntimeIRLocked(m.ir, m.activeEngine)
			switch variant {
			case "empty":
				m.ir.DNS.NoAAAADomains = []string{}
				m.runtimeIR.DNS.NoAAAADomains = nil
			case "probe":
				m.ir.Proxies[0].Delay = 42
				m.ir.Proxies[0].DelayStatus = "ok"
				m.ir.Proxies[0].DelayText = "ok"
				m.ir.UpdatedAt = m.ir.UpdatedAt.Add(1)
			case "token":
				m.ir.Network.ClashSecret += "changed"
			}
			called := false
			err = m.Handoff(func(int, [2]*os.File) error { called = true; return nil })
			if called != (variant != "token") || (err == nil) != called {
				t.Fatalf("handoff called=%t err=%v", called, err)
			}
		})
	}
}
