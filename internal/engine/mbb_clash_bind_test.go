package engine

import (
	"net"
	"os"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestFrontDispatcherDataBindHost(t *testing.T) {
	if got := frontDispatcherDataBindHost(nil); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 for nil IR, got %q", got)
	}
	ir := schema.NewDefaultIR()
	ir.Network.AllowLAN = false
	if got := frontDispatcherDataBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when AllowLAN=false, got %q", got)
	}
	ir.Network.AllowLAN = true
	ir.Network.IPv6 = false
	if got := frontDispatcherDataBindHost(ir); got != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 when AllowLAN=true and IPv6=false, got %q", got)
	}
	ir.Network.IPv6 = true
	if got := frontDispatcherDataBindHost(ir); got != "" {
		t.Fatalf("expected empty dual-stack host when AllowLAN=true and IPv6=true, got %q", got)
	}
}

func TestFrontDispatcher_MatchesConfiguredAddrsDualStack(t *testing.T) {
	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer disp.Close()
	disp.mu.Lock()
	disp.cfgDNSAddr = ":53"
	disp.cfgMixedAddr = "[::]:7890"
	disp.cfgClashAddr = "127.0.0.1:9090"
	disp.mu.Unlock()
	if !disp.MatchesConfiguredAddrs("[::]:53", ":7890", "127.0.0.1:9090") {
		t.Fatal("expected :53 and [::]:53 to match as dual-stack")
	}
	if disp.MatchesConfiguredAddrs("0.0.0.0:53", ":7890", "127.0.0.1:9090") {
		t.Fatal("expected 0.0.0.0:53 not to match dual-stack :53")
	}
	dCfg, mCfg, cCfg := disp.ConfiguredAddrs()
	if dCfg != ":53" || mCfg != "[::]:7890" || cCfg != "127.0.0.1:9090" {
		t.Fatalf("unexpected ConfiguredAddrs: %q %q %q", dCfg, mCfg, cCfg)
	}
}

func TestManager_ResolveOutgoingSlotSecretRotation(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Network.ClashSecret = "rotated-secret"
	lkg := ir.Clone()
	lkg.Network.ClashSecret = "lkg-secret"
	m := &Manager{ir: ir, lastKnownGoodIR: lkg}
	// Fallback order: activeSlotSecret -> lastKnownGoodIR -> ir
	if got := m.resolveOutgoingSlotSecretLocked(); got != "lkg-secret" {
		t.Fatalf("expected lkg-secret fallback, got %q", got)
	}
	m.mbbMu.Lock()
	m.activeSlotSecret = "slot-secret-v1"
	m.mbbMu.Unlock()
	if got := m.resolveOutgoingSlotSecretLocked(); got != "slot-secret-v1" {
		t.Fatalf("expected activeSlotSecret slot-secret-v1, got %q", got)
	}
	m.mbbMu.Lock()
	m.activeSlotSecret = ""
	m.mbbMu.Unlock()
	m.lastKnownGoodIR = nil
	if got := m.resolveOutgoingSlotSecretLocked(); got != "rotated-secret" {
		t.Fatalf("expected ir fallback rotated-secret, got %q", got)
	}
}

func TestFrontDispatcherClashBindHost(t *testing.T) {
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "")
	t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", "")
	if got := frontDispatcherClashBindHost(nil); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 for nil IR, got %q", got)
	}
	ir := schema.NewDefaultIR()
	ir.Network.AllowLAN = true
	ir.Network.ClashSecret = ""
	if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when secret empty and env unset, got %q", got)
	}
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "0")
	t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", "1")
	if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when secret empty even if CUBEX_EXPOSE_CONTROLLER_LAN=1, got %q", got)
	}

	ir.Network.ClashSecret = "test-secret"
	t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", "")
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "")
	if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 by default when clash_secret set, got %q", got)
	}
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "0")
	if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 even when CUBEX_LOCAL_CONTROLLER_ONLY=0 without explicit LAN opt-in, got %q", got)
	}
	for _, truthy := range []string{"1", "true", "TRUE", "yes", "Yes", "  true  "} {
		t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", truthy)
		t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", "1")
		if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
			t.Fatalf("expected 127.0.0.1 when CUBEX_LOCAL_CONTROLLER_ONLY=%q overrides expose flag, got %q", truthy, got)
		}
	}
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "")
	for _, optIn := range []string{"1", "true", "YES"} {
		t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", optIn)
		ir.Network.AllowLAN = false
		if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
			t.Fatalf("expected 127.0.0.1 when AllowLAN=false and expose=%q, got %q", optIn, got)
		}
		ir.Network.AllowLAN = true
		if got := frontDispatcherClashBindHost(ir); got != "0.0.0.0" {
			t.Fatalf("expected 0.0.0.0 when AllowLAN=true, secret set, and expose=%q, got %q", optIn, got)
		}
	}
}

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestEnsureFrontDispatcherWithErr_RebindFailureRestoresPreviousAndReturnsError(t *testing.T) {
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "1")

	dnsPort := reserveFreeTCPPort(t)
	mixedPort := reserveFreeTCPPort(t)
	clashPort := reserveFreeTCPPort(t)

	ir := schema.NewDefaultIR()
	ir.Network.AllowLAN = false
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort

	m := &Manager{ir: ir.Clone(), lastKnownGoodIR: ir.Clone()}
	useMBB, err := m.ensureFrontDispatcherForOS(ir, "linux")
	if err != nil || !useMBB {
		t.Fatalf("initial FrontDispatcher bind failed: useMBB=%v err=%v", useMBB, err)
	}
	defer func() {
		m.mbbMu.Lock()
		if m.frontDisp != nil {
			m.frontDisp.Close()
			m.frontDisp = nil
		}
		m.mbbMu.Unlock()
	}()

	m.mbbMu.Lock()
	m.activeSlot = "a"
	m.frontDisp.SetUpstreams("127.0.0.1:15301", "127.0.0.1:17891", "127.0.0.1:19091")
	origDNS, origMixed, origClash := m.frontDisp.ConfiguredAddrs()
	m.mbbMu.Unlock()
	m.setCurrentProc(&os.Process{Pid: os.Getpid()})

	// Occupy a new TCP port so rebind to newIR fails while activeSlot "a" is live.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	defer blocker.Close()
	occupiedPort := blocker.Addr().(*net.TCPAddr).Port

	newIR := ir.Clone()
	newIR.Network.MixedPort = occupiedPort

	useMBB2, rebindErr := m.ensureFrontDispatcherForOS(newIR, "linux")
	if useMBB2 || rebindErr == nil {
		t.Fatalf("expected rebind failure to return (false, non-nil error), got useMBB=%v err=%v", useMBB2, rebindErr)
	}

	m.mbbMu.Lock()
	defer m.mbbMu.Unlock()
	if m.frontDisp == nil || !m.frontDisp.IsStarted() {
		t.Fatal("expected previous FrontDispatcher to be recovered and running after rebind failure")
	}
	gotDNS, gotMixed, gotClash := m.frontDisp.ConfiguredAddrs()
	if gotDNS != origDNS || gotMixed != origMixed || gotClash != origClash {
		t.Fatalf("expected ConfiguredAddrs restored to (%s, %s, %s), got (%s, %s, %s)",
			origDNS, origMixed, origClash, gotDNS, gotMixed, gotClash)
	}
	upDNS, upMixed, upClash := m.frontDisp.CurrentUpstreams()
	if upDNS != "127.0.0.1:15301" || upMixed != "127.0.0.1:17891" || upClash != "127.0.0.1:19091" {
		t.Fatalf("expected upstreams preserved after rollback, got (%s, %s, %s)", upDNS, upMixed, upClash)
	}
}
