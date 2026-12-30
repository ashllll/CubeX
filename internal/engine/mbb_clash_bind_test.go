package engine

import (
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
	if got := frontDispatcherDataBindHost(ir); got != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 when AllowLAN=true, got %q", got)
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
