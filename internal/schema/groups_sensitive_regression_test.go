package schema_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func roundTripIR(t *testing.T, src *schema.ConfigIR) *schema.ConfigIR {
	t.Helper()
	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatalf("marshal ConfigIR: %v", err)
	}
	var dst schema.ConfigIR
	if err := json.Unmarshal(raw, &dst); err != nil {
		t.Fatalf("unmarshal ConfigIR: %v", err)
	}
	dst.NormalizeDefaults()
	return &dst
}

func findGroupByName(t *testing.T, groups []schema.StrategyGroup, name string) schema.StrategyGroup {
	t.Helper()
	for _, g := range groups {
		if g.Name == name {
			return g
		}
	}
	t.Fatalf("group %q not found", name)
	return schema.StrategyGroup{}
}

func collectReachableLeaves(groupMembers map[string][]string, start string) []string {
	visited := make(map[string]bool)
	var leaves []string
	var walk func(cur string)
	walk = func(cur string) {
		if visited[cur] {
			return
		}
		visited[cur] = true
		if members, isGrp := groupMembers[cur]; isGrp {
			for _, m := range members {
				walk(m)
			}
			return
		}
		leaves = append(leaves, cur)
	}
	walk(start)
	return leaves
}

func assertDualCoreGroupReachesOnly(t *testing.T, ir *schema.ConfigIR, groupName string, wantLeaves []string) {
	t.Helper()

	mhRaw, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	var mhCfg struct {
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(mhRaw, &mhCfg); err != nil {
		t.Fatalf("unmarshal mihomo yaml: %v", err)
	}
	mhGroups := make(map[string][]string, len(mhCfg.ProxyGroups))
	for _, pg := range mhCfg.ProxyGroups {
		mhGroups[pg.Name] = pg.Proxies
	}
	if got := collectReachableLeaves(mhGroups, groupName); !reflect.DeepEqual(got, wantLeaves) {
		t.Fatalf("Mihomo group %q reached leaves %v, want %v (members=%v)", groupName, got, wantLeaves, mhGroups[groupName])
	}

	sbRaw, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var sbCfg struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	sbGroups := make(map[string][]string)
	for _, ob := range sbCfg.Outbounds {
		if len(ob.Outbounds) > 0 {
			sbGroups[ob.Tag] = ob.Outbounds
		}
	}
	if got := collectReachableLeaves(sbGroups, groupName); !reflect.DeepEqual(got, wantLeaves) {
		t.Fatalf("sing-box group %q reached leaves %v, want %v (members=%v)", groupName, got, wantLeaves, sbGroups[groupName])
	}
}

func TestExplicitPinRemovalVsTemporaryExhaustionRecovery(t *testing.T) {
	t.Run("explicit_clear_and_reject_on_healthy_strict_groups", func(t *testing.T) {
		cases := []struct {
			name        string
			groupName   string
			initGroups  []schema.StrategyGroup
			editedValue []string
		}{
			{
				name:      "standard_urltest_explicit_empty",
				groupName: "AI",
				initGroups: []schema.StrategyGroup{
					{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
				},
				editedValue: []string{},
			},
			{
				name:      "standard_urltest_explicit_reject",
				groupName: "AI",
				initGroups: []schema.StrategyGroup{
					{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
				},
				editedValue: []string{"REJECT"},
			},
			{
				name:      "standard_loadbalance_explicit_empty",
				groupName: "AI",
				initGroups: []schema.StrategyGroup{
					{Name: "PoolJP", Type: "urltest", IsCustom: true, Proxies: []string{"[ProviderA] JP-01"}},
					{Name: "AI", Type: "loadbalance", Strategy: "round-robin", Policy: "strict-sensitive", Proxies: []string{"PoolJP"}},
				},
				editedValue: []string{},
			},
			{
				name:      "standard_loadbalance_explicit_reject",
				groupName: "AI",
				initGroups: []schema.StrategyGroup{
					{Name: "PoolJP", Type: "urltest", IsCustom: true, Proxies: []string{"[ProviderA] JP-01"}},
					{Name: "AI", Type: "loadbalance", Strategy: "round-robin", Policy: "strict-sensitive", Proxies: []string{"PoolJP"}},
				},
				editedValue: []string{"REJECT"},
			},
			{
				name:      "custom_static_sensitive_explicit_empty",
				groupName: "Claude-VIP",
				initGroups: []schema.StrategyGroup{
					{Name: "Claude-VIP", Type: "urltest", IsCustom: true, Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
				},
				editedValue: []string{},
			},
			{
				name:      "custom_static_sensitive_explicit_reject",
				groupName: "Claude-VIP",
				initGroups: []schema.StrategyGroup{
					{Name: "Claude-VIP", Type: "urltest", IsCustom: true, Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
				},
				editedValue: []string{"REJECT"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ir := schema.NewDefaultIR()
				ir.Proxies = []schema.ProxyNode{
					{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.11", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
					{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.12", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
				}
				ir.Groups = tc.initGroups

				// Initial sync establishes healthy persisted PinnedProxies and empty AutoPrunedProxies.
				schema.SyncAllStrategyGroups(ir)
				ir = roundTripIR(t, ir)
				healthy := findGroupByName(t, ir.Groups, tc.groupName)
				if len(healthy.PinnedProxies) != 1 || len(healthy.AutoPrunedProxies) != 0 {
					t.Fatalf("unexpected initial pinned metadata: %+v", healthy)
				}

				// Simulate user reading config, removing the last active member while preserving metadata, and saving.
				for i := range ir.Groups {
					if ir.Groups[i].Name == tc.groupName {
						ir.Groups[i].Proxies = append([]string(nil), tc.editedValue...)
					}
				}
				for pass := 0; pass < 2; pass++ {
					schema.SyncAllStrategyGroups(ir)
					ir = roundTripIR(t, ir)
				}

				after := findGroupByName(t, ir.Groups, tc.groupName)
				if !reflect.DeepEqual(after.Proxies, []string{"REJECT"}) {
					t.Fatalf("explicitly cleared group %q restored members: got %v, want [REJECT]", tc.groupName, after.Proxies)
				}
				if len(after.PinnedProxies) != 0 {
					t.Fatalf("explicitly cleared group %q kept stale PinnedProxies: %v", tc.groupName, after.PinnedProxies)
				}
				if len(after.AutoPrunedProxies) != 0 {
					t.Fatalf("explicitly cleared group %q kept stale AutoPrunedProxies: %v", tc.groupName, after.AutoPrunedProxies)
				}
				if after.Policy != "strict-sensitive" {
					t.Fatalf("expected Policy=strict-sensitive preserved, got %q", after.Policy)
				}
			})
		}
	})

	t.Run("partial_exhaustion_only_restores_auto_pruned_member", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.21", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] SG-01", Type: "ss", Server: "198.51.100.22", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01", "[ProviderB] SG-01"}},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)

		// SG-01 temporarily vanishes -> auto-pruned while JP-01 remains healthy.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.21", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		ai := findGroupByName(t, ir.Groups, "AI")
		if !reflect.DeepEqual(ai.Proxies, []string{"[ProviderA] JP-01"}) || !reflect.DeepEqual(ai.AutoPrunedProxies, []string{"[ProviderB] SG-01"}) {
			t.Fatalf("unexpected partial exhaustion state: %+v", ai)
		}

		// User explicitly removes healthy JP-01 while preserving persisted metadata.
		for i := range ir.Groups {
			if ir.Groups[i].Name == "AI" {
				ir.Groups[i].Proxies = []string{}
			}
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		ai = findGroupByName(t, ir.Groups, "AI")
		if !reflect.DeepEqual(ai.Proxies, []string{"REJECT"}) {
			t.Fatalf("expected AI to reject after removing healthy JP-01 while SG-01 is still offline, got %v", ai.Proxies)
		}
		if !reflect.DeepEqual(ai.PinnedProxies, []string{"[ProviderB] SG-01"}) || !reflect.DeepEqual(ai.AutoPrunedProxies, []string{"[ProviderB] SG-01"}) {
			t.Fatalf("expected only auto-pruned SG-01 to remain pinned, got pinned=%v auto_pruned=%v", ai.PinnedProxies, ai.AutoPrunedProxies)
		}

		// SG-01 returns while JP-01 is still present -> ONLY SG-01 recovers, explicitly removed JP-01 stays gone.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.21", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] SG-01", Type: "ss", Server: "198.51.100.22", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		ai = findGroupByName(t, ir.Groups, "AI")
		if !reflect.DeepEqual(ai.Proxies, []string{"[ProviderB] SG-01"}) {
			t.Fatalf("expected only auto-pruned SG-01 to recover, got %v", ai.Proxies)
		}
		if !reflect.DeepEqual(ai.PinnedProxies, []string{"[ProviderB] SG-01"}) || len(ai.AutoPrunedProxies) != 0 {
			t.Fatalf("unexpected post-recovery pin metadata: pinned=%v auto_pruned=%v", ai.PinnedProxies, ai.AutoPrunedProxies)
		}
	})

	t.Run("genuine_temporary_exhaustion_still_recovers_on_return", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.31", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.32", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"🇯🇵 日本自动"}},
			{Name: "Claude-VIP", Type: "urltest", IsCustom: true, Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)

		// Temporary outage: JP-01 disappears while US-01 remains.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.32", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		for pass := 0; pass < 2; pass++ {
			schema.SyncAllStrategyGroups(ir)
			ir = roundTripIR(t, ir)
		}
		ai := findGroupByName(t, ir.Groups, "AI")
		vip := findGroupByName(t, ir.Groups, "Claude-VIP")
		if !reflect.DeepEqual(ai.Proxies, []string{"REJECT"}) || !reflect.DeepEqual(ai.AutoPrunedProxies, []string{"🇯🇵 日本自动"}) {
			t.Fatalf("expected AI auto-pruned during outage, got %+v", ai)
		}
		if !reflect.DeepEqual(vip.Proxies, []string{"REJECT"}) || !reflect.DeepEqual(vip.AutoPrunedProxies, []string{"[ProviderA] JP-01"}) {
			t.Fatalf("expected Claude-VIP auto-pruned during outage, got %+v", vip)
		}
		if _, err := compiler.BuildMihomo(ir); err == nil {
			t.Fatal("expected BuildMihomo to reject exhausted strict-sensitive groups during outage")
		}
		if _, err := compiler.BuildSingBox(ir); err == nil {
			t.Fatal("expected BuildSingBox to reject exhausted strict-sensitive groups during outage")
		}

		// Recovery: JP-01 returns alongside US-01 -> both groups recover automatically without pulling US-01.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.31", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.32", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		ai = findGroupByName(t, ir.Groups, "AI")
		vip = findGroupByName(t, ir.Groups, "Claude-VIP")
		if !reflect.DeepEqual(ai.Proxies, []string{"🇯🇵 日本自动"}) || len(ai.AutoPrunedProxies) != 0 {
			t.Fatalf("expected AI to recover 🇯🇵 日本自动, got %+v", ai)
		}
		if !reflect.DeepEqual(vip.Proxies, []string{"[ProviderA] JP-01"}) || len(vip.AutoPrunedProxies) != 0 {
			t.Fatalf("expected Claude-VIP to recover [ProviderA] JP-01, got %+v", vip)
		}
		assertDualCoreGroupReachesOnly(t, ir, "AI", []string{"[ProviderA] JP-01"})
		assertDualCoreGroupReachesOnly(t, ir, "Claude-VIP", []string{"[ProviderA] JP-01"})
	})

	t.Run("minimal_groups_custom_static_sensitive_explicit_clear", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Meta.MinimalGroups = true
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.41", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "Claude-VIP", Type: "urltest", IsCustom: true, Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}},
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		vipBefore := findGroupByName(t, ir.Groups, "Claude-VIP")
		if !reflect.DeepEqual(vipBefore.PinnedProxies, []string{"[ProviderA] JP-01"}) || len(vipBefore.AutoPrunedProxies) != 0 {
			t.Fatalf("expected initial minimal mode custom sensitive pins recorded, got %+v", vipBefore)
		}

		for i := range ir.Groups {
			if ir.Groups[i].Name == "Claude-VIP" {
				ir.Groups[i].Proxies = []string{}
			}
		}
		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		vip := findGroupByName(t, ir.Groups, "Claude-VIP")
		if !reflect.DeepEqual(vip.Proxies, []string{"REJECT"}) || len(vip.PinnedProxies) != 0 || len(vip.AutoPrunedProxies) != 0 {
			t.Fatalf("minimal mode custom sensitive explicit clear failed: %+v", vip)
		}
	})
}

func TestLegacySensitiveGroupMigrationPreservesStrictScopeAndDualCoreCompile(t *testing.T) {
	legacyNames := []string{"OpenAI", "OpenAI & AI", "OpenAI / Claude", "ChatGPT"}
	for _, legacyName := range legacyNames {
		t.Run(legacyName, func(t *testing.T) {
			ir := schema.NewDefaultIR()
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.51", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.52", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			ir.Groups = []schema.StrategyGroup{
				{
					Name:            legacyName,
					Type:            "urltest",
					Policy:          "strict-sensitive",
					Proxies:         []string{"🇯🇵 日本自动"},
					ExcludeKeywords: []string{"SlowTag"},
				},
			}

			// 1. Initial migration + repeated syncs while JP & US are both healthy:
			// Both AI and Gemini & Antigravity MUST inherit JP-only pin, strict-sensitive policy, and ExcludeKeywords.
			for pass := 0; pass < 3; pass++ {
				schema.SyncAllStrategyGroups(ir)
				ir = roundTripIR(t, ir)
			}
			for _, targetName := range []string{"AI", "Gemini & Antigravity"} {
				g := findGroupByName(t, ir.Groups, targetName)
				if !reflect.DeepEqual(g.Proxies, []string{"🇯🇵 日本自动"}) {
					t.Fatalf("legacy %q -> %q expanded beyond JP pin: got %v", legacyName, targetName, g.Proxies)
				}
				if g.Policy != "strict-sensitive" {
					t.Fatalf("legacy %q -> %q lost strict-sensitive policy: got %q", legacyName, targetName, g.Policy)
				}
				if !reflect.DeepEqual(g.PinnedProxies, []string{"🇯🇵 日本自动"}) || len(g.AutoPrunedProxies) != 0 {
					t.Fatalf("legacy %q -> %q unexpected pins: pinned=%v auto_pruned=%v", legacyName, targetName, g.PinnedProxies, g.AutoPrunedProxies)
				}
				if !reflect.DeepEqual(g.ExcludeKeywords, []string{"SlowTag"}) {
					t.Fatalf("legacy %q -> %q lost ExcludeKeywords: got %v", legacyName, targetName, g.ExcludeKeywords)
				}
				assertDualCoreGroupReachesOnly(t, ir, targetName, []string{"[ProviderA] JP-01"})
			}

			// 2. Japan node exhaustion while US-01 remains healthy + repeated syncs:
			// Neither AI nor Gemini & Antigravity may borrow US-01, and both compilers MUST reject!
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.52", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			for pass := 0; pass < 2; pass++ {
				schema.SyncAllStrategyGroups(ir)
				ir = roundTripIR(t, ir)
			}
			for _, targetName := range []string{"AI", "Gemini & Antigravity"} {
				g := findGroupByName(t, ir.Groups, targetName)
				if !reflect.DeepEqual(g.Proxies, []string{"REJECT"}) {
					t.Fatalf("legacy %q -> %q during JP exhaustion got %v, want [REJECT]", legacyName, targetName, g.Proxies)
				}
				if !reflect.DeepEqual(g.PinnedProxies, []string{"🇯🇵 日本自动"}) || !reflect.DeepEqual(g.AutoPrunedProxies, []string{"🇯🇵 日本自动"}) {
					t.Fatalf("legacy %q -> %q during JP exhaustion lost pin records: pinned=%v auto_pruned=%v", legacyName, targetName, g.PinnedProxies, g.AutoPrunedProxies)
				}
			}
			if _, err := compiler.BuildMihomo(ir); err == nil {
				t.Fatalf("legacy %q: expected BuildMihomo to reject migrated strict-sensitive groups during JP exhaustion", legacyName)
			}
			if _, err := compiler.BuildSingBox(ir); err == nil {
				t.Fatalf("legacy %q: expected BuildSingBox to reject migrated strict-sensitive groups during JP exhaustion", legacyName)
			}

			// 3. Recovery when JP node returns alongside US-01:
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] JP-02", Type: "ss", Server: "198.51.100.53", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.52", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			for pass := 0; pass < 2; pass++ {
				schema.SyncAllStrategyGroups(ir)
				ir = roundTripIR(t, ir)
			}
			for _, targetName := range []string{"AI", "Gemini & Antigravity"} {
				g := findGroupByName(t, ir.Groups, targetName)
				if !reflect.DeepEqual(g.Proxies, []string{"🇯🇵 日本自动"}) || len(g.AutoPrunedProxies) != 0 {
					t.Fatalf("legacy %q -> %q failed to recover cleanly: %+v", legacyName, targetName, g)
				}
				assertDualCoreGroupReachesOnly(t, ir, targetName, []string{"[ProviderA] JP-02"})
			}
		})
	}

	t.Run("legacy_single_region_without_policy_stays_strict_through_exhaustion", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.59", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.60", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "OpenAI", Type: "select", Proxies: []string{"🇯🇵 日本自动"}},
		}
		schema.SyncAllStrategyGroups(ir)
		schema.SyncAllStrategyGroups(ir)
		for _, targetName := range []string{"AI", "Gemini & Antigravity"} {
			g := findGroupByName(t, ir.Groups, targetName)
			if !reflect.DeepEqual(g.Proxies, []string{"🇯🇵 日本自动"}) || g.Policy != "strict-sensitive" {
				t.Fatalf("legacy single-region without Policy -> %q expanded: %+v", targetName, g)
			}
			assertDualCoreGroupReachesOnly(t, ir, targetName, []string{"[ProviderA] JP-01"})
		}

		// Exhaust Japan while US remains -> both compilers must reject.
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.60", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		schema.SyncAllStrategyGroups(ir)
		schema.SyncAllStrategyGroups(ir)
		if _, err := compiler.BuildMihomo(ir); err == nil {
			t.Fatal("expected BuildMihomo to reject migrated single-region OpenAI after JP exhaustion")
		}
		if _, err := compiler.BuildSingBox(ir); err == nil {
			t.Fatal("expected BuildSingBox to reject migrated single-region OpenAI after JP exhaustion")
		}
	})

	t.Run("legacy_loadbalance_and_exclude_enforcement", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.61", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] JP-Blocked", Type: "ss", Server: "198.51.100.62", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			{Name: "[ProviderC] US-01", Type: "ss", Server: "198.51.100.63", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "SafePoolJP", Type: "urltest", IsCustom: true, Proxies: []string{"[ProviderA] JP-01"}},
			{Name: "MixedPoolJP", Type: "urltest", IsCustom: true, Proxies: []string{"[ProviderA] JP-01", "[ProviderB] JP-Blocked"}},
			{
				Name:            "OpenAI",
				Type:            "loadbalance",
				Strategy:        "consistent-hashing",
				Proxies:         []string{"SafePoolJP", "MixedPoolJP"},
				ExcludeKeywords: []string{"Blocked"},
			},
		}

		schema.SyncAllStrategyGroups(ir)
		ir = roundTripIR(t, ir)
		for _, targetName := range []string{"AI", "Gemini & Antigravity"} {
			g := findGroupByName(t, ir.Groups, targetName)
			if g.Type != "loadbalance" || g.Strategy != "consistent-hashing" || g.Policy != "strict-sensitive" {
				t.Fatalf("%q did not inherit loadbalance/strict-sensitive config: %+v", targetName, g)
			}
			if !reflect.DeepEqual(g.Proxies, []string{"SafePoolJP"}) {
				t.Fatalf("%q failed to enforce inherited ExcludeKeywords on migrated loadbalance group: got %v", targetName, g.Proxies)
			}
			if !reflect.DeepEqual(g.ExcludeKeywords, []string{"Blocked"}) {
				t.Fatalf("%q lost ExcludeKeywords: got %v", targetName, g.ExcludeKeywords)
			}
			assertDualCoreGroupReachesOnly(t, ir, targetName, []string{"[ProviderA] JP-01"})
		}
	})
}
