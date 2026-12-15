package probe

import "strings"

// SelectCircuitBreakerFallback applies the shared patrol fallback tiers while
// leaving candidate availability and ordering to the caller.
func SelectCircuitBreakerFallback(candidates []string, hasUsableAlternative func(string) bool) string {
	if hasUsableAlternative == nil {
		return ""
	}
	for _, tier := range []func(string) bool{
		func(name string) bool { return strings.Contains(name, "自动") },
		func(name string) bool { return strings.Contains(name, "故转") || strings.Contains(name, "容灾") },
		func(name string) bool { return name == "🌐 国外流量" },
	} {
		for _, name := range candidates {
			if tier(name) && hasUsableAlternative(name) {
				return name
			}
		}
	}
	return ""
}
