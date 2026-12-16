package probe

import "testing"

func TestSelectCircuitBreakerFallbackUsesTierPriorityAndUsability(t *testing.T) {
	candidates := []string{"🌐 国外流量", "容灾线路", "自动选择", "自动备用"}
	got := SelectCircuitBreakerFallback(candidates, func(name string) bool { return name != "自动选择" })
	if got != "自动备用" {
		t.Fatalf("fallback = %q, want highest-priority usable automatic group", got)
	}
	if got := SelectCircuitBreakerFallback(candidates, func(string) bool { return false }); got != "" {
		t.Fatalf("fallback without usable alternatives = %q, want empty", got)
	}
}
