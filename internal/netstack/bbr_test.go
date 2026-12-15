package netstack

import (
	"testing"
)

func TestBBRManager(t *testing.T) {
	mgr := GetBBRManager()
	status := mgr.Detect()
	if status.CurrentAlgorithm == "" {
		t.Errorf("expected non-empty CurrentAlgorithm, got empty")
	}

	optStatus, err := mgr.Optimize()
	if err != nil {
		t.Logf("optimize returned: %v (expected on non-root or non-linux)", err)
	}
	if optStatus.CurrentAlgorithm == "" {
		t.Errorf("expected non-empty optStatus.CurrentAlgorithm")
	}
}
