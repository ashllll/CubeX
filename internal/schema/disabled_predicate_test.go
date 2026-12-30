package schema

import "testing"

func TestIsProxyNodeDisabledUnified(t *testing.T) {
	subs := []Subscription{
		{ID: "sub-off", Name: "OffSub", Enabled: false},
		{ID: "sub-on", Name: "OnSub", Enabled: true, DisabledNodes: []string{"Blocked-Node"}},
	}

	cases := []struct {
		name string
		node ProxyNode
		want bool
	}{
		{
			name: "explicit_flag",
			node: ProxyNode{Name: "N1", SubID: "sub-on", Disabled: true},
			want: true,
		},
		{
			name: "disabled_sub_by_id",
			node: ProxyNode{Name: "N2", SubID: "sub-off"},
			want: true,
		},
		{
			name: "disabled_sub_by_prefix_when_subid_empty",
			node: ProxyNode{Name: "[OffSub] N3"},
			want: true,
		},
		{
			name: "enabled_sub_by_prefix_when_subid_empty",
			node: ProxyNode{Name: "[OnSub] N4"},
			want: false,
		},
		{
			name: "should_disable_node_with_subid",
			node: ProxyNode{Name: "[OnSub] Blocked-Node", SubID: "sub-on"},
			want: true,
		},
		{
			name: "should_disable_node_with_empty_subid",
			node: ProxyNode{Name: "Blocked-Node"},
			want: true,
		},
		{
			name: "enabled_node_in_enabled_sub",
			node: ProxyNode{Name: "[OnSub] Good-Node", SubID: "sub-on"},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsProxyNodeDisabled(tc.node, subs); got != tc.want {
				t.Fatalf("IsProxyNodeDisabled(%+v) = %v, want %v", tc.node, got, tc.want)
			}
		})
	}
}

func TestSyncAllStrategyGroups_ExcludesDisabledBeforeFilterAndMigration(t *testing.T) {
	// 1. MinimalGroups: disabled node matching exclude filter must NOT make enabled pool look empty or leak in.
	irMin := NewDefaultIR()
	irMin.Meta.MinimalGroups = true
	irMin.Subscriptions = []Subscription{
		{ID: "sub-off", Name: "OffSub", Enabled: false},
		{ID: "sub-on", Name: "OnSub", Enabled: true},
	}
	irMin.Proxies = []ProxyNode{
		{Name: "[OffSub] JP-Disabled", Type: "ss", Server: "198.51.100.1", Port: 443, SubID: "sub-off"},
		{Name: "[OnSub] HK-Excluded", Type: "ss", Server: "198.51.100.2", Port: 443, SubID: "sub-on"},
		{Name: "[OnSub] SG-Allowed", Type: "ss", Server: "198.51.100.3", Port: 443, SubID: "sub-on"},
	}
	irMin.Groups = []StrategyGroup{
		{Name: "🌐 国外流量", Type: "urltest", ExcludeKeywords: []string{"HK"}},
		{Name: "Custom-JP", Type: "urltest", IsCustom: true, FilterKeywords: []string{"JP"}},
	}
	SyncAllStrategyGroups(irMin)

	for _, g := range irMin.Groups {
		for _, m := range g.Proxies {
			if m == "[OffSub] JP-Disabled" {
				t.Fatalf("disabled node leaked into MinimalGroups group %q: %v", g.Name, g.Proxies)
			}
		}
		if g.Name == "Custom-JP" && (len(g.Proxies) != 1 || g.Proxies[0] != "DIRECT") {
			t.Fatalf("Custom-JP should fall back to DIRECT when only matching node is disabled, got %v", g.Proxies)
		}
	}

	// 2. MinimalGroups: all enabled nodes excluded still triggers all-excluded safety fallback WITHOUT disabled nodes.
	irAllEx := NewDefaultIR()
	irAllEx.Meta.MinimalGroups = true
	irAllEx.Subscriptions = []Subscription{
		{ID: "sub-off", Name: "OffSub", Enabled: false},
		{ID: "sub-on", Name: "OnSub", Enabled: true},
	}
	irAllEx.Proxies = []ProxyNode{
		{Name: "[OffSub] US-Disabled", Type: "ss", Server: "198.51.100.4", Port: 443, SubID: "sub-off"},
		{Name: "[OnSub] HK-Only", Type: "ss", Server: "198.51.100.5", Port: 443, SubID: "sub-on"},
	}
	irAllEx.Groups = []StrategyGroup{
		{Name: "🌐 国外流量", Type: "urltest", ExcludeKeywords: []string{"HK"}},
	}
	SyncAllStrategyGroups(irAllEx)
	for _, g := range irAllEx.Groups {
		if g.Name == "🌐 国外流量" {
			if len(g.Proxies) != 1 || g.Proxies[0] != "[OnSub] HK-Only" {
				t.Fatalf("expected all-excluded fallback to keep only enabled HK-Only, got %v", g.Proxies)
			}
		}
	}

	// 3. Standard mode: migrating legacy "OpenAI & AI" group filters out disabled/invalid members via mergeProxiesFiltered.
	irMig := NewDefaultIR()
	irMig.Subscriptions = []Subscription{
		{ID: "sub-off", Name: "OffSub", Enabled: false},
		{ID: "sub-on", Name: "OnSub", Enabled: true},
	}
	irMig.Proxies = []ProxyNode{
		{Name: "[OffSub] US-Disabled", Type: "ss", Server: "198.51.100.6", Port: 443, SubID: "sub-off"},
		{Name: "[OnSub] SG-OK", Type: "ss", Server: "198.51.100.7", Port: 443, SubID: "sub-on"},
	}
	irMig.Groups = []StrategyGroup{
		{Name: "OpenAI & AI", Type: "select", Proxies: []string{"[OffSub] US-Disabled", "NonExistent-Ghost", "[OnSub] SG-OK"}},
	}
	SyncAllStrategyGroups(irMig)
	for _, g := range irMig.Groups {
		if g.Name == "AI" {
			for _, m := range g.Proxies {
				if m == "[OffSub] US-Disabled" || m == "NonExistent-Ghost" {
					t.Fatalf("migrated AI group retained invalid/disabled member %q: %v", m, g.Proxies)
				}
			}
		}
	}
}
