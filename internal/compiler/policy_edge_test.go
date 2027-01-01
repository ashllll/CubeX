package compiler_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func TestDirectPassthroughSkipsExhaustedRequiredSensitiveGroupRejection(t *testing.T) {
	modes := []struct {
		name      string
		paused    bool
		proxyMode schema.ProxyMode
	}{
		{name: "proxy_paused", paused: true, proxyMode: schema.ModeRule},
		{name: "mode_direct", paused: false, proxyMode: schema.ModeDirect},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			ir := schema.NewDefaultIR()
			// Japan outage: only HK node remains while AI is strictly pinned to Japan and Claude-VIP is a custom sensitive group.
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.10", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			}
			ir.Groups = []schema.StrategyGroup{
				{Name: "AI", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"🇯🇵 日本自动"}, PinnedProxies: []string{"🇯🇵 日本自动"}},
				{Name: "Claude-VIP", Type: "urltest", IsCustom: true, Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-01"}, PinnedProxies: []string{"[ProviderA] JP-01"}},
			}
			schema.SyncAllStrategyGroups(ir)

			// Control: normal ModeRule without pause still rejects exhausted required sensitive groups.
			if _, err := compiler.CompilePolicy(ir, nil, compiler.PolicyOptions{}); err == nil {
				t.Fatal("expected CompilePolicy to reject exhausted strict-sensitive groups in normal ModeRule")
			}
			if _, err := compiler.BuildMihomo(ir); err == nil {
				t.Fatal("expected BuildMihomo to reject exhausted strict-sensitive groups in normal ModeRule")
			}
			if _, err := compiler.BuildSingBox(ir); err == nil {
				t.Fatal("expected BuildSingBox to reject exhausted strict-sensitive groups in normal ModeRule")
			}

			// DirectPassthrough (ProxyPaused or ModeDirect) must allow compiling without leaking sensitive groups to DIRECT.
			ir.Meta.ProxyPaused = tc.paused
			ir.Meta.ProxyMode = tc.proxyMode

			pol, err := compiler.CompilePolicy(ir, nil, compiler.PolicyOptions{})
			if err != nil {
				t.Fatalf("CompilePolicy failed under %s: %v", tc.name, err)
			}
			if !pol.DirectPassthrough {
				t.Fatalf("expected DirectPassthrough=true under %s", tc.name)
			}

			mhRaw, err := compiler.BuildMihomo(ir)
			if err != nil {
				t.Fatalf("BuildMihomo failed under %s: %v", tc.name, err)
			}
			assertNoSensitiveLeakInMihomoYAML(t, mhRaw)
			var mhCfg struct {
				Mode        string `yaml:"mode"`
				ProxyGroups []struct {
					Name    string   `yaml:"name"`
					Proxies []string `yaml:"proxies"`
				} `yaml:"proxy-groups"`
				Rules []string `yaml:"rules"`
			}
			if err := yaml.Unmarshal(mhRaw, &mhCfg); err != nil {
				t.Fatalf("unmarshal Mihomo YAML: %v", err)
			}
			if mhCfg.Mode != string(schema.ModeDirect) || len(mhCfg.Rules) != 1 || mhCfg.Rules[0] != "MATCH,DIRECT" {
				t.Fatalf("unexpected Mihomo direct passthrough output: mode=%q rules=%v", mhCfg.Mode, mhCfg.Rules)
			}
			for _, g := range mhCfg.ProxyGroups {
				if schema.IsAIOrSensitiveGroupName(g.Name) {
					t.Fatalf("exhausted sensitive group %q should be omitted in Mihomo under %s, got proxies=%v", g.Name, tc.name, g.Proxies)
				}
			}

			sbRaw, err := compiler.BuildSingBox(ir)
			if err != nil {
				t.Fatalf("BuildSingBox failed under %s: %v", tc.name, err)
			}
			assertNoSensitiveLeakInSingBoxJSON(t, sbRaw)
			var sbCfg struct {
				Outbounds []struct {
					Tag       string   `json:"tag"`
					Outbounds []string `json:"outbounds"`
				} `json:"outbounds"`
				Route struct {
					Final string `json:"final"`
				} `json:"route"`
			}
			if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
				t.Fatalf("unmarshal sing-box JSON: %v", err)
			}
			if sbCfg.Route.Final != "direct" {
				t.Fatalf("expected sing-box route.final=direct under %s, got %q", tc.name, sbCfg.Route.Final)
			}
			for _, ob := range sbCfg.Outbounds {
				if schema.IsAIOrSensitiveGroupName(ob.Tag) {
					t.Fatalf("exhausted sensitive group %q should be omitted in sing-box under %s, got outbounds=%v", ob.Tag, tc.name, ob.Outbounds)
				}
			}
		})
	}
}

func TestDirectPassthroughSkipsEngineSpecificUnsupportedProtocolSensitiveRejection(t *testing.T) {
	// Node passes CompilePolicy (non-restricted name), but its protocol is unsupported by Mihomo/sing-box
	// so the required sensitive group becomes empty inside BuildMihomo/BuildSingBox.
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] JP-Unsupported", Type: "unsupportedproto", Server: "198.51.100.15", Port: 443},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "🌐 国外流量", Type: "select", Proxies: []string{"[ProviderA] JP-Unsupported"}},
		{Name: "Claude-VIP", Type: "urltest", IsCustom: true, Policy: "strict-sensitive", Proxies: []string{"[ProviderA] JP-Unsupported"}},
	}

	if _, err := compiler.BuildMihomo(ir); err == nil {
		t.Fatal("expected BuildMihomo to reject unsupported-only required sensitive group in normal ModeRule")
	}
	if _, err := compiler.BuildSingBox(ir); err == nil {
		t.Fatal("expected BuildSingBox to reject unsupported-only required sensitive group in normal ModeRule")
	}

	ir.Meta.ProxyPaused = true
	mhRaw, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed under ProxyPaused with engine-filtered sensitive group: %v", err)
	}
	assertNoSensitiveLeakInMihomoYAML(t, mhRaw)

	sbRaw, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed under ProxyPaused with engine-filtered sensitive group: %v", err)
	}
	assertNoSensitiveLeakInSingBoxJSON(t, sbRaw)
}

func TestDisabledAutoSensitiveRoutingWithoutSafeNodes(t *testing.T) {
	cases := []struct {
		name    string
		proxies []schema.ProxyNode
	}{
		{
			name:    "zero_proxies",
			proxies: nil,
		},
		{
			name: "hk_only_proxies",
			proxies: []schema.ProxyNode{
				{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.20", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ir := schema.NewDefaultIR()
			ir.Proxies = tc.proxies
			ir.Groups = []schema.StrategyGroup{
				{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}, Now: "DIRECT"},
				{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"[ProviderA] HK-01"}},
				{Name: "TikTok", Type: "urltest", Policy: "auto", IsCustom: false, RuleDisabled: true, Proxies: []string{"[ProviderA] HK-01"}},
				{Name: "🐟 漏网之鱼", Type: "urltest", Policy: "auto", Proxies: []string{"🌐 国外流量"}},
			}

			if _, err := compiler.CompilePolicy(ir, nil, compiler.PolicyOptions{}); err != nil {
				t.Fatalf("CompilePolicy unexpectedly rejected unpinned Policy=auto TikTok (%s): %v", tc.name, err)
			}
			mhRaw, err := compiler.BuildMihomo(ir)
			if err != nil {
				t.Fatalf("BuildMihomo unexpectedly rejected unpinned Policy=auto TikTok (%s): %v", tc.name, err)
			}
			assertNoSensitiveLeakInMihomoYAML(t, mhRaw)
			var mhCfg struct {
				ProxyGroups []struct {
					Name    string   `yaml:"name"`
					Proxies []string `yaml:"proxies"`
				} `yaml:"proxy-groups"`
			}
			if err := yaml.Unmarshal(mhRaw, &mhCfg); err != nil {
				t.Fatalf("unmarshal Mihomo YAML: %v", err)
			}
			for _, g := range mhCfg.ProxyGroups {
				if g.Name == "TikTok" {
					t.Fatalf("empty unpinned TikTok group must be omitted instead of leaking DIRECT/HK, got %v", g.Proxies)
				}
			}

			sbRaw, err := compiler.BuildSingBox(ir)
			if err != nil {
				t.Fatalf("BuildSingBox unexpectedly rejected unpinned Policy=auto TikTok (%s): %v", tc.name, err)
			}
			assertNoSensitiveLeakInSingBoxJSON(t, sbRaw)
		})
	}

	// A group without dedicated reject rules must not disappear and fall through to a foreign proxy.
	for _, control := range []struct {
		name  string
		group schema.StrategyGroup
		rule  *schema.Rule
	}{
		{
			name:  "enabled_without_reject_fallback",
			group: schema.StrategyGroup{Name: "TikTok", Type: "urltest", Policy: "auto", Proxies: []string{"[ProviderA] HK-01"}},
		},
		{
			name:  "custom_tiktok_still_blocks",
			group: schema.StrategyGroup{Name: "TikTok", Type: "urltest", Policy: "auto", IsCustom: true, Proxies: []string{"[ProviderA] HK-01"}},
		},
		{
			name:  "strict_sensitive_tiktok_still_blocks",
			group: schema.StrategyGroup{Name: "TikTok", Type: "urltest", Policy: "strict-sensitive", Proxies: []string{"[ProviderA] HK-01"}},
		},
		{
			name:  "rule_targeted_tiktok_still_blocks",
			group: schema.StrategyGroup{Name: "TikTok", Type: "urltest", Policy: "auto", Proxies: []string{"[ProviderA] HK-01"}},
			rule:  &schema.Rule{Type: "domain_suffix", Value: "tiktok.com", Target: "TikTok"},
		},
	} {
		for _, disabled := range []bool{false, true} {
			if disabled && control.name == "enabled_without_reject_fallback" {
				continue
			}
			g := control.group
			g.RuleDisabled = disabled
			label := control.name
			if disabled {
				label += "/builtin_rules_off"
			}
			t.Run(label, func(t *testing.T) {
				ir := schema.NewDefaultIR()
				ir.Proxies = []schema.ProxyNode{
					{Name: "[ProviderA] HK-01", Type: "ss", Server: "198.51.100.21", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
				}
				ir.Groups = []schema.StrategyGroup{
					{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"[ProviderA] HK-01"}},
					g,
				}
				if control.rule != nil {
					ir.Rules = append([]schema.Rule{*control.rule}, ir.Rules...)
				}
				if _, err := compiler.BuildMihomo(ir); err == nil {
					t.Fatalf("%s: expected BuildMihomo to reject", control.name)
				}
				if _, err := compiler.BuildSingBox(ir); err == nil {
					t.Fatalf("%s: expected BuildSingBox to reject", control.name)
				}
			})
		}
	}
}

func TestRuleDisabledSensitiveGroupsBypassRulesWithoutRejectBlackhole(t *testing.T) {
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{
		"cn_domain.mrs", "cn_ip.mrs", "google.mrs", "google-gemini.mrs", "openai.mrs",
		"anthropic.mrs", "category-ai-chat-!cn.mrs", "tiktok.mrs", "gfw_domain.mrs", "cn_not_domain.mrs",
		"geosite-cn.srs", "geoip-cn.srs", "google.srs", "google-gemini.srs", "openai.srs", "tiktok.srs", "gfw.srs", "cn_not_domain.srs",
	} {
		if err := os.WriteFile(filepath.Join(rulesDir, fn), make([]byte, 128), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CUBEX_STORE_DIR", store)

	buildBaseIR := func() *schema.ConfigIR {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] US-01", Type: "ss", Server: "203.0.113.10", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] HK-01", Type: "ss", Server: "203.0.113.11", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		schema.SyncAllStrategyGroups(ir)
		return ir
	}

	t.Run("ai_rule_disabled_only", func(t *testing.T) {
		ir := buildBaseIR()
		for i := range ir.Groups {
			if ir.Groups[i].Name == "AI" {
				ir.Groups[i].RuleDisabled = true
			}
		}

		mhBytes, err := compiler.BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo failed: %v", err)
		}
		var mhParsed struct {
			Rules []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"openai.com", "claude.ai", "onorca.dev"} {
			got := firstMihomoDomainTarget(mhParsed.Rules, host)
			if got == "REJECT" || got == "AI" {
				t.Fatalf("Mihomo AI RuleDisabled=true: %q resolved to %q, expected bypass (not REJECT/AI)", host, got)
			}
		}
		if got := firstMihomoDomainTarget(mhParsed.Rules, "gemini.google.com"); got != "Gemini & Antigravity" {
			t.Fatalf("Mihomo Gemini should remain active when only AI is RuleDisabled, got %q", got)
		}

		sbBytes, err := compiler.BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox failed: %v", err)
		}
		var sbParsed map[string]any
		if err := json.Unmarshal(sbBytes, &sbParsed); err != nil {
			t.Fatal(err)
		}
		sbRoute, _ := sbParsed["route"].(map[string]any)
		for _, host := range []string{"openai.com", "claude.ai", "onorca.dev"} {
			got := firstSingBoxDomainTarget(sbRoute, host)
			if got == "REJECT" || got == "AI" {
				t.Fatalf("sing-box AI RuleDisabled=true: %q resolved to %q, expected bypass (not REJECT/AI)", host, got)
			}
		}
		if got := firstSingBoxDomainTarget(sbRoute, "gemini.google.com"); got != "Gemini & Antigravity" {
			t.Fatalf("sing-box Gemini should remain active when only AI is RuleDisabled, got %q", got)
		}
		// Ensure bypassing AI rules does not cause foreign gfw-srs to shadow specific groups like Google.
		if got := firstSingBoxDomainTarget(sbRoute, "www.google.com"); got != "Google" {
			t.Fatalf("sing-box www.google.com = %q, want Google (must not be shadowed)", got)
		}
	})

	t.Run("gemini_rule_disabled_only", func(t *testing.T) {
		ir := buildBaseIR()
		for i := range ir.Groups {
			if ir.Groups[i].Name == "Gemini & Antigravity" {
				ir.Groups[i].RuleDisabled = true
			}
		}

		mhBytes, err := compiler.BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo failed: %v", err)
		}
		var mhParsed struct {
			Rules []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"gemini.google.com", "antigravity.dev", "aistudio.google.com"} {
			got := firstMihomoDomainTarget(mhParsed.Rules, host)
			if got == "REJECT" || got == "Gemini & Antigravity" {
				t.Fatalf("Mihomo Gemini RuleDisabled=true: %q resolved to %q, expected bypass (not REJECT/Gemini)", host, got)
			}
		}
		for _, r := range mhParsed.Rules {
			if strings.Contains(r, "google_gemini_mrs,REJECT") {
				t.Fatalf("Mihomo must not emit RULE-SET,google_gemini_mrs,REJECT when Gemini RuleDisabled=true: %q", r)
			}
		}
		if got := firstMihomoDomainTarget(mhParsed.Rules, "openai.com"); got != "AI" {
			t.Fatalf("Mihomo AI should remain active when only Gemini is RuleDisabled, got %q", got)
		}

		sbBytes, err := compiler.BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox failed: %v", err)
		}
		var sbParsed map[string]any
		if err := json.Unmarshal(sbBytes, &sbParsed); err != nil {
			t.Fatal(err)
		}
		sbRoute, _ := sbParsed["route"].(map[string]any)
		for _, host := range []string{"gemini.google.com", "antigravity.dev", "aistudio.google.com"} {
			got := firstSingBoxDomainTarget(sbRoute, host)
			if got == "REJECT" || got == "Gemini & Antigravity" {
				t.Fatalf("sing-box Gemini RuleDisabled=true: %q resolved to %q, expected bypass (not REJECT/Gemini)", host, got)
			}
		}
		if got := firstSingBoxDomainTarget(sbRoute, "openai.com"); got != "AI" {
			t.Fatalf("sing-box AI should remain active when only Gemini is RuleDisabled, got %q", got)
		}
	})

	t.Run("both_rule_disabled_even_on_hk_only_does_not_reject", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderB] HK-01", Type: "ss", Server: "203.0.113.19", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		}
		schema.SyncAllStrategyGroups(ir)
		for i := range ir.Groups {
			if ir.Groups[i].Name == "AI" || ir.Groups[i].Name == "Gemini & Antigravity" {
				ir.Groups[i].RuleDisabled = true
			}
		}

		mhBytes, err := compiler.BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo HK-only with RuleDisabled failed: %v", err)
		}
		assertNoSensitiveLeakInMihomoYAML(t, mhBytes)
		var mhParsed struct {
			Rules []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"openai.com", "onorca.dev", "gemini.google.com", "antigravity.dev"} {
			if got := firstMihomoDomainTarget(mhParsed.Rules, host); got == "REJECT" {
				t.Fatalf("Mihomo RuleDisabled=true must not blackhole %q with REJECT", host)
			}
		}

		sbBytes, err := compiler.BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox HK-only with RuleDisabled failed: %v", err)
		}
		assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)
		var sbParsed map[string]any
		if err := json.Unmarshal(sbBytes, &sbParsed); err != nil {
			t.Fatal(err)
		}
		sbRoute, _ := sbParsed["route"].(map[string]any)
		for _, host := range []string{"openai.com", "onorca.dev", "gemini.google.com", "antigravity.dev"} {
			if got := firstSingBoxDomainTarget(sbRoute, host); got == "REJECT" {
				t.Fatalf("sing-box RuleDisabled=true must not blackhole %q with REJECT", host)
			}
		}
	})
}
