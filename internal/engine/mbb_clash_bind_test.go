package engine

import (
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestFrontDispatcherClashBindHost(t *testing.T) {
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "")
	ir := schema.NewDefaultIR()
	if got := frontDispatcherClashBindHost(ir); got != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 when secret empty and env unset, got %q", got)
	}
	ir.Network.ClashSecret = "test-secret"
	if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when clash_secret set, got %q", got)
	}
	ir.Network.ClashSecret = ""
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "1")
	if got := frontDispatcherClashBindHost(ir); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when CUBEX_LOCAL_CONTROLLER_ONLY=1, got %q", got)
	}
}
