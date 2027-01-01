package schema_test

import (
	"slices"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestAutoSensitiveGroupWithRuleTargetIsNotSilentlyPinnedAcrossSyncs(t *testing.T) {
	t.Run("rule_targeted_auto_ai_and_gemini_discover_new_regions_and_survive_initial_region_outage", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		// Initial subscription has only HK + JP (lacks SG/TW/US/KR, so SG & TW borrow HK-01 and are excluded on Run 1).
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.71", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.72", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Rules = append([]schema.Rule{
			{Type: "domain_suffix", Value: "claude.ai", Target: "AI"},
			{Type: "domain_suffix", Value: "gemini.google.com", Target: "Gemini & Antigravity"},
		}, ir.Rules...)

		// Run 1 & Run 2 (with JSON round-trip) must keep Policy="auto" without silently promoting to strict-sensitive.
		for pass := 1; pass <= 3; pass++ {
			schema.SyncAllStrategyGroups(ir)
			ir = roundTripIR(t, ir)
			for _, name := range []string{"AI", "Gemini & Antigravity"} {
				g := findGroupByName(t, ir.Groups, name)
				if g.Policy != "auto" {
					t.Fatalf("pass %d: group %q silently changed Policy to %q (want auto); pinned=%v", pass, name, g.Policy, g.PinnedProxies)
				}
				if len(g.PinnedProxies) != 0 || len(g.AutoPrunedProxies) != 0 {
					t.Fatalf("pass %d: auto group %q unexpectedly froze pins: pinned=%v auto_pruned=%v", pass, name, g.PinnedProxies, g.AutoPrunedProxies)
				}
				if slices.Contains(g.Proxies, "[ProviderA] HK-01") || slices.Contains(g.Proxies, "DIRECT") {
					t.Fatalf("pass %d: group %q leaked restricted node: %v", pass, name, g.Proxies)
				}
			}
		}

		// Later, initial JP-01 goes offline while a new subscription adds SG-01 alongside HK-01.
		// Because AI and Gemini & Antigravity stayed Policy="auto", they must discover SG-01 and compile cleanly!
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.71", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] SG-01", Type: "ss", Server: "198.51.100.73", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)

		for _, name := range []string{"AI", "Gemini & Antigravity"} {
			g := findGroupByName(t, ir.Groups, name)
			if g.Policy != "auto" {
				t.Fatalf("after SG arrival: group %q Policy = %q, want auto", name, g.Policy)
			}
			if !slices.Contains(g.Proxies, "🇸🇬 新加坡自动") || !slices.Contains(g.Proxies, "[ProviderB] SG-01") {
				t.Fatalf("after SG arrival: group %q failed to discover SG-01 / 🇸🇬 新加坡自动: %v", name, g.Proxies)
			}
			assertDualCoreGroupReachesOnly(t, ir, name, []string{"[ProviderB] SG-01"})
		}
	})

	t.Run("policy_auto_with_subset_of_regions_only_stays_auto_and_discovers_new_regions", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.81", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.82", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", Policy: "auto", Proxies: []string{"🇯🇵 日本自动"}},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)

		ai := findGroupByName(t, ir.Groups, "AI")
		if ai.Policy != "auto" || len(ai.PinnedProxies) != 0 {
			t.Fatalf("Policy=auto group with region subset was promoted to pinned: %+v", ai)
		}

		// Add SG-01 and drop JP-01 -> auto group discovers SG-01 and compiles cleanly.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.81", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] SG-01", Type: "ss", Server: "198.51.100.83", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		assertDualCoreGroupReachesOnly(t, ir, "AI", []string{"[ProviderB] SG-01"})
	})

	t.Run("explicit_non_auto_single_region_pin_still_stays_strict", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.91", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] SG-01", Type: "ss", Server: "198.51.100.92", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Rules = append([]schema.Rule{{Type: "domain_suffix", Value: "claude.ai", Target: "AI"}}, ir.Rules...)
		// Policy is empty (hand-pinned to Japan, not Policy="auto").
		ir.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", Proxies: []string{"🇯🇵 日本自动"}},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)

		ai := findGroupByName(t, ir.Groups, "AI")
		if ai.Policy != "strict-sensitive" {
			t.Fatalf("explicit non-auto single-region pin should stay strict-sensitive, got %+v", ai)
		}
		assertDualCoreGroupReachesOnly(t, ir, "AI", []string{"[ProviderA] JP-01"})

		// When Japan goes offline, explicit pin must still reject compile rather than expanding to SG-01.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderB] SG-01", Type: "ss", Server: "198.51.100.92", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		if _, err := compiler.BuildMihomo(ir); err == nil {
			t.Fatal("expected BuildMihomo to reject exhausted explicit non-auto single-region pin")
		}
		if _, err := compiler.BuildSingBox(ir); err == nil {
			t.Fatal("expected BuildSingBox to reject exhausted explicit non-auto single-region pin")
		}
	})
}
