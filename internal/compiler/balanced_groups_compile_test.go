package compiler_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/quick"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func assertNoSensitiveLeakInMihomoYAML(t *testing.T, yamlBytes []byte) {
	t.Helper()
	var parsed struct {
		Proxies []struct {
			Name string `yaml:"name"`
		} `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(yamlBytes, &parsed); err != nil {
		t.Fatalf("unmarshal Mihomo YAML: %v", err)
	}
	concrete := make(map[string]bool, len(parsed.Proxies))
	for _, p := range parsed.Proxies {
		concrete[p.Name] = true
	}
	groups := make(map[string][]string, len(parsed.ProxyGroups))
	for _, g := range parsed.ProxyGroups {
		groups[g.Name] = g.Proxies
	}
	if err := schema.VerifyCompiledSensitiveGroupsIsolation(groups, concrete); err != nil {
		t.Fatalf("Mihomo YAML leaked direct or restricted target from sensitive group: %v", err)
	}
}

func assertNoSensitiveLeakInSingBoxJSON(t *testing.T, jsonBytes []byte) {
	t.Helper()
	var parsed struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Type      string   `json:"type"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Fatalf("unmarshal sing-box JSON: %v", err)
	}
	concrete := make(map[string]bool)
	groups := make(map[string][]string)
	for _, ob := range parsed.Outbounds {
		switch ob.Type {
		case "selector", "urltest":
			groups[ob.Tag] = ob.Outbounds
		case "direct", "block", "dns":
		default:
			if ob.Tag != "" && !strings.EqualFold(ob.Tag, "direct") && !strings.EqualFold(ob.Tag, "block") {
				concrete[ob.Tag] = true
			}
		}
	}
	if err := schema.VerifyCompiledSensitiveGroupsIsolation(groups, concrete); err != nil {
		t.Fatalf("sing-box JSON leaked direct or restricted target from sensitive group: %v", err)
	}
}

func TestBalancedMultiProviderBusinessAndCustomGroupsSurviveSync(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "sub-a", Name: "ProviderA", Enabled: true},
		{ID: "sub-b", Name: "ProviderB", Enabled: true},
		{ID: "sub-c", Name: "ProviderC", Enabled: true},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", SubID: "sub-a", Type: "ss", Server: "198.51.100.11", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		{Name: "[ProviderB] JP-01", SubID: "sub-b", Type: "ss", Server: "198.51.100.12", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		{Name: "[ProviderC] US-01", SubID: "sub-c", Type: "ss", Server: "198.51.100.13", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
		{Name: "[ProviderA] HK-01", SubID: "sub-a", Type: "ss", Server: "198.51.100.14", Port: 443, Cipher: "aes-128-gcm", Password: "p4"},
	}
	ir.Groups = []schema.StrategyGroup{
		{
			Name:     "SubA-Auto",
			Type:     "urltest",
			Proxies:  []string{"[ProviderA] SG-01"},
			IsCustom: true,
		},
		{
			Name:     "SubB-Auto",
			Type:     "urltest",
			Proxies:  []string{"[ProviderB] JP-01"},
			IsCustom: true,
		},
		{
			Name:     "SubC-Auto",
			Type:     "urltest",
			Proxies:  []string{"[ProviderC] US-01"},
			IsCustom: true,
		},
		{
			Name:     "HK-Custom",
			Type:     "urltest",
			Proxies:  []string{"[ProviderA] HK-01"},
			IsCustom: true,
		},
		{
			Name:     "🌐 国外流量",
			Type:     "load-balance",
			Strategy: "round-robin",
			Now:      "SubC-Auto",
			Proxies:  []string{"SubA-Auto", "SubB-Auto", "SubC-Auto", "DIRECT"},
		},
		{
			Name:     "Netflix & 流媒体",
			Type:     "loadbalance",
			Strategy: "consistent-hashing",
			Proxies:  []string{"SubA-Auto", "SubB-Auto", "SubC-Auto"},
		},
		{
			Name:     "AI",
			Type:     "loadbalance",
			Strategy: "consistent-hashing",
			Proxies:  []string{"HK-Custom", "SubA-Auto", "SubB-Auto", "DIRECT"},
		},
	}

	schema.SyncAllStrategyGroups(ir)

	groupByName := make(map[string]schema.StrategyGroup, len(ir.Groups))
	for _, g := range ir.Groups {
		groupByName[g.Name] = g
	}

	foreign := groupByName["🌐 国外流量"]
	wantTri := []string{"SubA-Auto", "SubB-Auto", "SubC-Auto"}
	if foreign.Type != "loadbalance" || foreign.Strategy != "round-robin" || foreign.Now != "" || !reflect.DeepEqual(foreign.Proxies, wantTri) {
		t.Fatalf("foreign load-balance group corrupted by SyncAllStrategyGroups: %+v", foreign)
	}

	media := groupByName["Netflix & 流媒体"]
	if media.Type != "loadbalance" || media.Strategy != "consistent-hashing" || !reflect.DeepEqual(media.Proxies, wantTri) {
		t.Fatalf("media load-balance group corrupted by SyncAllStrategyGroups: %+v", media)
	}

	aiGrp := groupByName["AI"]
	wantAI := []string{"SubA-Auto", "SubB-Auto"}
	if aiGrp.Type != "loadbalance" || !reflect.DeepEqual(aiGrp.Proxies, wantAI) {
		t.Fatalf("AI load-balance group failed to strip HK custom subgroup or DIRECT: %+v", aiGrp)
	}

	// Verify Mihomo & sing-box output preserve strategies and contain 0 reachable DIRECT/HK outbounds from sensitive groups.
	yamlBytes, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	yamlText := string(yamlBytes)
	if !strings.Contains(yamlText, "strategy: round-robin") || !strings.Contains(yamlText, "strategy: consistent-hashing") {
		t.Fatalf("expected both round-robin and consistent-hashing strategies in Mihomo YAML")
	}
	assertNoSensitiveLeakInMihomoYAML(t, yamlBytes)

	sbBytes, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)

	// Property: repeated SyncAllStrategyGroups calls on randomized load-balance strategies remain idempotent.
	prop := func(roundRobin bool, orderSeed uint8) bool {
		cp := ir.Clone()
		strat := "consistent-hashing"
		if roundRobin {
			strat = "round-robin"
		}
		perm := []string{"SubA-Auto", "SubB-Auto", "SubC-Auto"}
		rot := int(orderSeed) % len(perm)
		rotated := append(append([]string(nil), perm[rot:]...), perm[:rot]...)
		for i := range cp.Groups {
			if cp.Groups[i].Name == "🌐 国外流量" {
				cp.Groups[i].Strategy = strat
				cp.Groups[i].Proxies = rotated
			}
		}
		schema.SyncAllStrategyGroups(cp)
		snap1 := fmt.Sprintf("%+v", cp.Groups)
		schema.SyncAllStrategyGroups(cp)
		snap2 := fmt.Sprintf("%+v", cp.Groups)
		return snap1 == snap2
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatalf("balanced group idempotence property failed: %v", err)
	}
}

func TestSensitiveGroupGraphIsolationBlocksIndirectDirectVanishedCyclesAndDisasters(t *testing.T) {
	baseNodes := []schema.ProxyNode{
		{Name: "[ProviderA] US-01", Type: "ss", Server: "198.51.100.41", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		{Name: "[ProviderB] HK-01", Type: "ss", Server: "198.51.100.42", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
	}

	t.Run("custom_pool_pointing_to_standard_domestic_group_rejected_when_sole_candidate", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = append([]schema.ProxyNode(nil), baseNodes...)
		ir.Groups = []schema.StrategyGroup{
			{Name: "Pool", Type: "urltest", Proxies: []string{"🎯 国内流量"}, IsCustom: true},
			{Name: "AI", Type: "loadbalance", Strategy: "round-robin", Proxies: []string{"Pool"}},
		}
		schema.SyncAllStrategyGroups(ir)
		if _, err := compiler.BuildMihomo(ir); err == nil {
			t.Fatalf("expected BuildMihomo to reject AI load-balance whose sole subgroup Pool reaches 🎯 国内流量 -> DIRECT")
		}
		if _, err := compiler.BuildSingBox(ir); err == nil {
			t.Fatalf("expected BuildSingBox to reject AI load-balance whose sole subgroup Pool reaches 🎯 国内流量 -> DIRECT")
		}
	})

	t.Run("vanished_pool_reconciled_to_direct_pruned_when_healthy_pool_exists_and_rejected_when_alone", func(t *testing.T) {
		// Partial survival: PoolVanished loses its sole node -> ReconcilePolicyGroups turns PoolVanished into [DIRECT],
		// while PoolHealthy still points to [ProviderA] US-01. AI must prune PoolVanished and never reach DIRECT.
		irPartial := schema.NewDefaultIR()
		irPartial.Proxies = append([]schema.ProxyNode(nil), baseNodes...)
		irPartial.Groups = []schema.StrategyGroup{
			{Name: "PoolVanished", Type: "urltest", Proxies: []string{"[ProviderC] Vanished-JP-99"}, IsCustom: true},
			{Name: "PoolHealthy", Type: "urltest", Proxies: []string{"[ProviderA] US-01"}, IsCustom: true},
			{Name: "AI", Type: "loadbalance", Strategy: "consistent-hashing", Proxies: []string{"PoolVanished", "PoolHealthy"}},
		}
		mhBytes, err := compiler.BuildMihomo(irPartial)
		if err != nil {
			t.Fatalf("expected partial healthy AI pool to compile cleanly after pruning vanished pool: %v", err)
		}
		assertNoSensitiveLeakInMihomoYAML(t, mhBytes)
		sbBytes, err := compiler.BuildSingBox(irPartial)
		if err != nil {
			t.Fatalf("expected partial healthy AI pool to compile cleanly in sing-box: %v", err)
		}
		assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)

		// Total collapse: PoolVanished was AI's ONLY pool -> must reject rather than routing AI to DIRECT!
		irCollapsed := schema.NewDefaultIR()
		irCollapsed.Proxies = append([]schema.ProxyNode(nil), baseNodes...)
		irCollapsed.Groups = []schema.StrategyGroup{
			{Name: "PoolVanished", Type: "urltest", Proxies: []string{"[ProviderC] Vanished-JP-99"}, IsCustom: true},
			{Name: "AI", Type: "loadbalance", Strategy: "consistent-hashing", Proxies: []string{"PoolVanished"}},
		}
		if _, err := compiler.BuildMihomo(irCollapsed); err == nil {
			t.Fatalf("expected BuildMihomo to reject AI group when sole PoolVanished degraded to DIRECT")
		}
		if _, err := compiler.BuildSingBox(irCollapsed); err == nil {
			t.Fatalf("expected BuildSingBox to reject AI group when sole PoolVanished degraded to DIRECT")
		}
	})

	t.Run("regional_disaster_and_group_cycles_blocked", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = append([]schema.ProxyNode(nil), baseNodes...)
		ir.Groups = []schema.StrategyGroup{
			{Name: "CycleA", Type: "urltest", Proxies: []string{"CycleB"}, IsCustom: true},
			{Name: "CycleB", Type: "urltest", Proxies: []string{"CycleA"}, IsCustom: true},
			{Name: "AI", Type: "loadbalance", Proxies: []string{"CycleA", "🇺🇸 美国容灾", "🇭🇰 香港自动"}},
		}
		if _, err := compiler.BuildMihomo(ir); err == nil {
			t.Fatalf("expected BuildMihomo to reject AI load-balance containing only cycles, *容灾, and HK groups")
		}
		if _, err := compiler.BuildSingBox(ir); err == nil {
			t.Fatalf("expected BuildSingBox to reject AI load-balance containing only cycles, *容灾, and HK groups")
		}
	})
}

func TestConfigDrivenExcludeKeywordsWithAnonymousProvider(t *testing.T) {
	makeBaseIR := func(excludes []string) *schema.ConfigIR {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA-JP] 🇯🇵 Tokyo Reality", Type: "ss", Server: "198.51.100.51", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] 🇹🇼 台湾 01", Type: "ss", Server: "198.51.100.52", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			{Name: "[ProviderB] 🇯🇵 日本 02", Type: "ss", Server: "198.51.100.53", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
		}
		ir.Groups = []schema.StrategyGroup{
			{
				Name:            "台湾自定义池",
				Type:            "urltest",
				Proxies:         []string{"[ProviderA-JP] 🇯🇵 Tokyo Reality", "[ProviderB] 🇹🇼 台湾 01"},
				Now:             "[ProviderA-JP] 🇯🇵 Tokyo Reality",
				ExcludeKeywords: excludes,
				IsCustom:        true,
			},
			{
				Name:            "🇯🇵 日本自动",
				Type:            "urltest",
				ExcludeKeywords: excludes,
			},
		}
		return ir
	}

	// 1. Without ExcludeKeywords configured: no provider literal is dropped automatically.
	irNoExcl := makeBaseIR(nil)
	schema.SyncAllStrategyGroups(irNoExcl)
	for _, g := range irNoExcl.Groups {
		if g.Name == "台湾自定义池" {
			want := []string{"[ProviderA-JP] 🇯🇵 Tokyo Reality", "[ProviderB] 🇹🇼 台湾 01"}
			if !reflect.DeepEqual(g.Proxies, want) {
				t.Fatalf("expected static custom group untouched when ExcludeKeywords is empty, got %v", g.Proxies)
			}
		}
		if g.Name == "🇯🇵 日本自动" && len(g.Proxies) != 2 {
			t.Fatalf("expected both JP nodes in 🇯🇵 日本自动 without ExcludeKeywords, got %v", g.Proxies)
		}
	}

	// 2. With ExcludeKeywords configured: matching provider nodes are excluded cleanly via config.
	irWithExcl := makeBaseIR([]string{"ProviderA-JP"})
	schema.SyncAllStrategyGroups(irWithExcl)
	for _, g := range irWithExcl.Groups {
		if g.Name == "台湾自定义池" {
			want := []string{"[ProviderB] 🇹🇼 台湾 01"}
			if !reflect.DeepEqual(g.Proxies, want) {
				t.Fatalf("expected configured ExcludeKeywords to filter static custom group, got %v", g.Proxies)
			}
		}
		if g.Name == "🇯🇵 日本自动" {
			want := []string{"[ProviderB] 🇯🇵 日本 02"}
			if !reflect.DeepEqual(g.Proxies, want) || !reflect.DeepEqual(g.ExcludeKeywords, []string{"ProviderA-JP"}) {
				t.Fatalf("expected 🇯🇵 日本自动 to preserve and apply ExcludeKeywords, got proxies=%v excludes=%v", g.Proxies, g.ExcludeKeywords)
			}
		}
	}
}

func TestRestrictedRegionLabelsAndNestedPoolsBlockedWithoutFalsePositives(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		// Restricted labels (must all be stripped from AI and Gemini & Antigravity, both direct and nested)
		{Name: "[ProviderA] MO-01", Type: "ss", Server: "198.51.100.101", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		{Name: "[ProviderA] CN-01-中国", Type: "ss", Server: "198.51.100.102", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		{Name: "🇨🇳 深圳 BGP 01", Type: "ss", Server: "198.51.100.103", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
		{Name: "[HK] Edge 02", Type: "ss", Server: "198.51.100.104", Port: 443, Cipher: "aes-128-gcm", Password: "p4"},
		// Safe overseas nodes whose names contain English substrings like "mo" / "cn2" / "中国台湾" (must NOT false-positive!)
		{Name: "🇺🇸 US-LA [CN2 GIA]", Type: "ss", Server: "198.51.100.111", Port: 443, Cipher: "aes-128-gcm", Password: "p5"},
		{Name: "[ProviderA] Tokyo-Demo-01", Type: "ss", Server: "198.51.100.112", Port: 443, Cipher: "aes-128-gcm", Password: "p6"},
		{Name: "[ProviderA] Modern-SG-01", Type: "ss", Server: "198.51.100.113", Port: 443, Cipher: "aes-128-gcm", Password: "p7"},
		{Name: "🇹🇼 中国台湾 01", Type: "ss", Server: "198.51.100.114", Port: 443, Cipher: "aes-128-gcm", Password: "p8"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "NestedMacauPool", Type: "urltest", Proxies: []string{"[ProviderA] MO-01"}, IsCustom: true},
		{Name: "NestedCNPool", Type: "urltest", Proxies: []string{"[ProviderA] CN-01-中国", "🇨🇳 深圳 BGP 01"}, IsCustom: true},
		{Name: "NestedSafePool", Type: "urltest", Proxies: []string{"🇺🇸 US-LA [CN2 GIA]", "[ProviderA] Tokyo-Demo-01", "[ProviderA] Modern-SG-01", "🇹🇼 中国台湾 01"}, IsCustom: true},
		{
			Name:    "AI",
			Type:    "urltest",
			Proxies: []string{"[ProviderA] MO-01", "[ProviderA] CN-01-中国", "🇨🇳 深圳 BGP 01", "NestedMacauPool", "NestedCNPool", "NestedSafePool"},
		},
		{
			Name:    "Gemini & Antigravity",
			Type:    "select",
			Proxies: []string{"[ProviderA] MO-01", "[ProviderA] CN-01-中国", "🇨🇳 深圳 BGP 01", "[HK] Edge 02", "🇺🇸 US-LA [CN2 GIA]", "[ProviderA] Tokyo-Demo-01", "[ProviderA] Modern-SG-01", "🇹🇼 中国台湾 01"},
		},
	}

	mhBytes, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	assertNoSensitiveLeakInMihomoYAML(t, mhBytes)

	sbBytes, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)

	var sbCfg struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Type      string   `json:"type"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(sbBytes, &sbCfg); err != nil {
		t.Fatal(err)
	}
	for _, ob := range sbCfg.Outbounds {
		if ob.Tag == "Gemini & Antigravity" {
			want := []string{"🇺🇸 US-LA [CN2 GIA]", "[ProviderA] Tokyo-Demo-01", "[ProviderA] Modern-SG-01", "🇹🇼 中国台湾 01"}
			if !reflect.DeepEqual(ob.Outbounds, want) {
				t.Fatalf("unexpected Gemini & Antigravity outbounds in sing-box:\ngot:  %v\nwant: %v", ob.Outbounds, want)
			}
		}
		if ob.Tag == "AI" {
			want := []string{"NestedSafePool"}
			if !reflect.DeepEqual(ob.Outbounds, want) {
				t.Fatalf("unexpected AI outbounds in sing-box:\ngot:  %v\nwant: %v", ob.Outbounds, want)
			}
		}
	}
}

func firstMihomoDomainTarget(rules []string, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	ruleSetContains := func(tag, h string) bool {
		switch tag {
		case "google_mrs":
			return h == "google.com" || strings.HasSuffix(h, ".google.com") ||
				strings.HasSuffix(h, ".googleapis.com") || strings.HasSuffix(h, ".goog") ||
				strings.HasSuffix(h, ".google")
		case "google_gemini_mrs":
			return h == "gemini.google.com" || h == "aistudio.google.com" ||
				h == "generativelanguage.googleapis.com" || strings.HasSuffix(h, ".antigravity.dev") ||
				h == "antigravity.dev"
		case "openai_mrs", "anthropic_mrs", "category_ai_chat_not_cn_mrs":
			return h == "openai.com" || strings.HasSuffix(h, ".openai.com") ||
				h == "claude.ai" || strings.HasSuffix(h, ".claude.ai")
		case "gfw_mrs", "cn_not_domain_mrs":
			return true
		default:
			return false
		}
	}
	for _, raw := range rules {
		parts := strings.Split(raw, ",")
		if len(parts) < 2 {
			continue
		}
		switch parts[0] {
		case "DOMAIN":
			if len(parts) >= 3 && strings.ToLower(parts[1]) == host {
				return parts[2]
			}
		case "DOMAIN-SUFFIX":
			if len(parts) >= 3 {
				suf := strings.ToLower(parts[1])
				if host == suf || strings.HasSuffix(host, "."+suf) {
					return parts[2]
				}
			}
		case "DOMAIN-KEYWORD":
			if len(parts) >= 3 && strings.Contains(host, strings.ToLower(parts[1])) {
				return parts[2]
			}
		case "RULE-SET":
			if len(parts) >= 3 && ruleSetContains(parts[1], host) {
				return parts[2]
			}
		case "GEOSITE":
			if len(parts) >= 3 {
				switch strings.ToLower(parts[1]) {
				case "google-gemini":
					if strings.Contains(host, "gemini") || strings.Contains(host, "aistudio") || strings.Contains(host, "generativelanguage") {
						return parts[2]
					}
				case "google":
					if strings.HasSuffix(host, ".google.com") || strings.HasSuffix(host, ".googleapis.com") || strings.HasSuffix(host, ".goog") {
						return parts[2]
					}
				case "openai":
					if host == "openai.com" || strings.HasSuffix(host, ".openai.com") {
						return parts[2]
					}
				}
			}
		case "MATCH":
			return parts[1]
		}
	}
	return ""
}

func firstSingBoxDomainTarget(route map[string]any, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	srsContains := func(tag, h string) bool {
		switch tag {
		case "google-srs":
			return h == "google.com" || strings.HasSuffix(h, ".google.com") ||
				strings.HasSuffix(h, ".googleapis.com") || strings.HasSuffix(h, ".goog") ||
				strings.HasSuffix(h, ".google")
		case "google-gemini-srs":
			return h == "gemini.google.com" || h == "aistudio.google.com" ||
				h == "generativelanguage.googleapis.com" || h == "antigravity.dev"
		case "openai-srs":
			return h == "openai.com" || strings.HasSuffix(h, ".openai.com")
		case "gfw-srs", "cn_not_domain-srs":
			return true
		default:
			return false
		}
	}
	rawRules, _ := route["rules"].([]any)
	for _, item := range rawRules {
		r, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if _, hasClashMode := r["clash_mode"]; hasClashMode {
			continue
		}
		if _, hasInbound := r["inbound"]; hasInbound {
			continue
		}
		if _, hasProto := r["protocol"]; hasProto {
			continue
		}
		if _, hasPort := r["port"]; hasPort {
			continue
		}
		if _, hasNet := r["network"]; hasNet {
			continue
		}
		if _, hasSrc := r["source_ip_cidr"]; hasSrc {
			continue
		}
		matched := false
		if doms, ok := r["domain"].([]any); ok {
			for _, d := range doms {
				if strings.EqualFold(fmt.Sprint(d), host) {
					matched = true
					break
				}
			}
		}
		if !matched {
			if sufs, ok := r["domain_suffix"].([]any); ok {
				for _, s := range sufs {
					suf := strings.ToLower(fmt.Sprint(s))
					if host == suf || strings.HasSuffix(host, "."+suf) {
						matched = true
						break
					}
				}
			}
		}
		if !matched {
			if sets, ok := r["rule_set"].([]any); ok {
				for _, rs := range sets {
					if srsContains(fmt.Sprint(rs), host) {
						matched = true
						break
					}
				}
			}
		}
		if matched {
			if act, _ := r["action"].(string); act == "reject" {
				return "REJECT"
			}
			if ob, _ := r["outbound"].(string); ob != "" {
				return ob
			}
		}
	}
	if fin, _ := route["final"].(string); fin != "" {
		return fin
	}
	return ""
}

func TestGeminiExhaustedIndependentlyNeverFallsOpenWhileAIHealthy(t *testing.T) {
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Populate broad google/gfw/cn_not_domain rule-sets WITHOUT google-gemini.{mrs,srs} (matching bundled defaults!)
	// to prove explicit Gemini & Antigravity REJECT rules beat broad google_mrs/google-srs and gfw sets in BOTH engines.
	for _, fn := range []string{
		"cn_domain.mrs", "cn_ip.mrs", "google.mrs", "openai.mrs", "gfw_domain.mrs", "cn_not_domain.mrs",
		"geosite-cn.srs", "geoip-cn.srs", "google.srs", "openai.srs", "gfw.srs", "cn_not_domain.srs",
	} {
		if err := os.WriteFile(filepath.Join(rulesDir, fn), make([]byte, 128), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CUBEX_STORE_DIR", store)

	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] US-01", Type: "ss", Server: "198.51.100.121", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		{Name: "[ProviderB] HK-01", Type: "ss", Server: "198.51.100.122", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		{Name: "[ProviderB] MO-01", Type: "ss", Server: "198.51.100.123", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "🌐 国外流量", Type: "select", Proxies: []string{"[ProviderB] HK-01", "[ProviderA] US-01"}, Now: "[ProviderB] HK-01"},
		{Name: "Google", Type: "select", Proxies: []string{"[ProviderB] HK-01", "[ProviderA] US-01"}, Now: "[ProviderB] HK-01"},
		{Name: "AI", Type: "select", Proxies: []string{"[ProviderA] US-01"}, Now: "[ProviderA] US-01"},
		// Gemini & Antigravity only has restricted HK/MO members -> candidates exhausted while AI stays healthy!
		{Name: "Gemini & Antigravity", Type: "select", Proxies: []string{"[ProviderB] HK-01", "[ProviderB] MO-01"}},
		{Name: "🐟 漏网之鱼", Type: "select", Proxies: []string{"🌐 国外流量"}, Now: "🌐 国外流量"},
	}

	mhBytes, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	assertNoSensitiveLeakInMihomoYAML(t, mhBytes)
	var mhParsed struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
		t.Fatal(err)
	}

	sbBytes, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)
	var sbParsed map[string]any
	if err := json.Unmarshal(sbBytes, &sbParsed); err != nil {
		t.Fatal(err)
	}
	sbRoute, _ := sbParsed["route"].(map[string]any)

	for _, geminiHost := range []string{
		"gemini.google.com",
		"aistudio.google.com",
		"generativelanguage.googleapis.com",
		"antigravity.dev",
		"antigravity-unleash.goog",
		"notebooklm.google.com",
	} {
		if gotMH := firstMihomoDomainTarget(mhParsed.Rules, geminiHost); gotMH != "REJECT" {
			t.Fatalf("Mihomo first-match target for %q = %q, want REJECT (must never fall open to Google/foreign)", geminiHost, gotMH)
		}
		if gotSB := firstSingBoxDomainTarget(sbRoute, geminiHost); gotSB != "REJECT" {
			t.Fatalf("sing-box first-match target for %q = %q, want REJECT (must never fall open to Google/foreign)", geminiHost, gotSB)
		}
	}

	// Meanwhile AI remains active on safe US-01 and ordinary Google domains still route to Google.
	for _, aiHost := range []string{"openai.com", "claude.ai"} {
		if gotMH := firstMihomoDomainTarget(mhParsed.Rules, aiHost); gotMH != "AI" {
			t.Fatalf("Mihomo first-match target for %q = %q, want AI", aiHost, gotMH)
		}
		if gotSB := firstSingBoxDomainTarget(sbRoute, aiHost); gotSB != "AI" {
			t.Fatalf("sing-box first-match target for %q = %q, want AI", aiHost, gotSB)
		}
	}
	if gotMH := firstMihomoDomainTarget(mhParsed.Rules, "www.google.com"); gotMH != "Google" {
		t.Fatalf("Mihomo first-match target for www.google.com = %q, want Google", gotMH)
	}
	if gotSB := firstSingBoxDomainTarget(sbRoute, "www.google.com"); gotSB != "Google" {
		t.Fatalf("sing-box first-match target for www.google.com = %q, want Google", gotSB)
	}
}

func TestAIExhaustedWhileGeminiHealthyEmitsUniqueGeminiSRSTagAndRoutesToGemini(t *testing.T) {
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{
		"google-gemini.mrs", "google-gemini.srs", "openai.mrs", "openai.srs",
		"google.mrs", "google.srs", "geosite-cn.srs", "geoip-cn.srs",
	} {
		if err := os.WriteFile(filepath.Join(rulesDir, fn), make([]byte, 128), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CUBEX_STORE_DIR", store)

	// FR-01 is safe (non-HK/MO/CN) so Gemini & Antigravity stays healthy, while SelectAICompliantNodes does not
	// auto-extract France ("FR") into AI, leaving AI exhausted when its sole configured node is HK-01!
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "🇫🇷 法国巴黎 FR-01", Type: "ss", Server: "198.51.100.141", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		{Name: "[ProviderB] HK-01", Type: "ss", Server: "198.51.100.142", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "🌐 国外流量", Type: "select", Proxies: []string{"[ProviderB] HK-01", "🇫🇷 法国巴黎 FR-01"}, Now: "[ProviderB] HK-01"},
		{Name: "AI", Type: "select", Proxies: []string{"[ProviderB] HK-01"}},
		{Name: "Gemini & Antigravity", Type: "select", Proxies: []string{"🇫🇷 法国巴黎 FR-01"}, Now: "🇫🇷 法国巴黎 FR-01"},
		{Name: "Google", Type: "select", Proxies: []string{"[ProviderB] HK-01"}, Now: "[ProviderB] HK-01"},
		{Name: "🐟 漏网之鱼", Type: "select", Proxies: []string{"🌐 国外流量"}, Now: "🌐 国外流量"},
	}

	sbBytes, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)

	var sbParsed map[string]any
	if err := json.Unmarshal(sbBytes, &sbParsed); err != nil {
		t.Fatal(err)
	}
	sbRoute, _ := sbParsed["route"].(map[string]any)
	rawSets, _ := sbRoute["rule_set"].([]any)
	seenTags := make(map[string]int, len(rawSets))
	for _, item := range rawSets {
		rs, _ := item.(map[string]any)
		tag, _ := rs["tag"].(string)
		seenTags[tag]++
	}
	if seenTags["google-gemini-srs"] != 1 {
		t.Fatalf("expected google-gemini-srs declared exactly once in sing-box route.rule_set, got count=%d (all=%v)",
			seenTags["google-gemini-srs"], seenTags)
	}
	for tag, cnt := range seenTags {
		if cnt > 1 {
			t.Fatalf("duplicate sing-box rule_set tag %q declared %d times", tag, cnt)
		}
	}
	if got := firstSingBoxDomainTarget(sbRoute, "gemini.google.com"); got != "Gemini & Antigravity" {
		t.Fatalf("expected gemini.google.com to route to healthy Gemini & Antigravity, got %q", got)
	}
	if got := firstSingBoxDomainTarget(sbRoute, "openai.com"); got != "REJECT" {
		t.Fatalf("expected exhausted AI domain openai.com to route to REJECT, got %q", got)
	}

	mhBytes, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	assertNoSensitiveLeakInMihomoYAML(t, mhBytes)
	var mhParsed struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
		t.Fatal(err)
	}
	if got := firstMihomoDomainTarget(mhParsed.Rules, "gemini.google.com"); got != "Gemini & Antigravity" {
		t.Fatalf("expected Mihomo gemini.google.com -> Gemini & Antigravity, got %q", got)
	}
	if got := firstMihomoDomainTarget(mhParsed.Rules, "openai.com"); got != "REJECT" {
		t.Fatalf("expected Mihomo openai.com -> REJECT, got %q", got)
	}
}

func TestMinimalGroupsModeWithBundledGeminiMRSDoesNotRejectGeminiTraffic(t *testing.T) {
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"google-gemini.mrs", "google-gemini.srs", "cn_domain.mrs", "cn_ip.mrs"} {
		if err := os.WriteFile(filepath.Join(rulesDir, fn), make([]byte, 128), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CUBEX_STORE_DIR", store)

	ir := schema.NewDefaultIR()
	ir.Meta.MinimalGroups = true
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] US-01", Type: "ss", Server: "198.51.100.151", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mhBytes, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo in MinimalGroups mode failed: %v", err)
	}
	var mhParsed struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
		t.Fatal(err)
	}
	for _, r := range mhParsed.Rules {
		if r == "RULE-SET,google_gemini_mrs,REJECT" {
			t.Fatalf("MinimalGroups mode falsely emitted RULE-SET,google_gemini_mrs,REJECT when overseas proxy is healthy")
		}
	}
	if got := firstMihomoDomainTarget(mhParsed.Rules, "gemini.google.com"); got == "REJECT" || got == "DIRECT" || got == "" {
		t.Fatalf("expected MinimalGroups gemini.google.com to fall back to overseas proxy path, got %q", got)
	}
}

func TestRequiredSelectAndURLTestAIGroupsReferencingFailedCustomPoolRejectCompile(t *testing.T) {
	for _, gType := range []string{"select", "urltest"} {
		t.Run(gType, func(t *testing.T) {
			// 1. Both direct compile AND production pre-compile SyncAllStrategyGroups (once and repeated x3)
			// must reject compile when all configured custom pools collapsed, never auto-filling external US-01!
			for _, syncPasses := range []int{0, 1, 3} {
				ir := schema.NewDefaultIR()
				ir.Proxies = []schema.ProxyNode{
					{Name: "[ProviderA] US-01", Type: "ss", Server: "198.51.100.161", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
				}
				ir.Groups = []schema.StrategyGroup{
					{Name: "CustomVanishedPool", Type: "urltest", Proxies: []string{"[ProviderC] Deleted-99"}, IsCustom: true},
					{Name: "AI", Type: gType, Proxies: []string{"CustomVanishedPool"}},
				}
				for i := 0; i < syncPasses; i++ {
					schema.SyncAllStrategyGroups(ir)
				}
				if _, err := compiler.BuildMihomo(ir); err == nil {
					t.Fatalf("gType=%s syncPasses=%d: expected BuildMihomo to reject AI group whose sole configured custom pool collapsed (must not auto-fill external US-01)", gType, syncPasses)
				}
				if _, err := compiler.BuildSingBox(ir); err == nil {
					t.Fatalf("gType=%s syncPasses=%d: expected BuildSingBox to reject AI group whose sole configured custom pool collapsed", gType, syncPasses)
				}
			}

			// 2. Partial custom-pool failure with repeated SyncAllStrategyGroups (x3):
			// Surviving custom pool (HealthyPoolA) must keep AI working while NEVER expanding to unconfigured external US-99 or regional groups;
			// and if HealthyPoolA later collapses too, subsequent SyncAllStrategyGroups + compile MUST still reject!
			irPartial := schema.NewDefaultIR()
			irPartial.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] US-PoolA", Type: "ss", Server: "198.51.100.162", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
				{Name: "[ProviderB] US-Unconfigured-99", Type: "ss", Server: "198.51.100.163", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			irPartial.Groups = []schema.StrategyGroup{
				{Name: "HealthyPoolA", Type: "urltest", Proxies: []string{"[ProviderA] US-PoolA"}, IsCustom: true},
				{Name: "VanishedPoolC", Type: "urltest", Proxies: []string{"[ProviderC] Deleted-99"}, IsCustom: true},
				{Name: "AI", Type: gType, Proxies: []string{"HealthyPoolA", "VanishedPoolC"}},
			}
			for pass := 0; pass < 3; pass++ {
				schema.SyncAllStrategyGroups(irPartial)
			}
			mhRaw, err := compiler.BuildMihomo(irPartial)
			if err != nil {
				t.Fatalf("gType=%s partial pool survival BuildMihomo failed: %v", gType, err)
			}
			var mhParsed struct {
				ProxyGroups []struct {
					Name    string   `yaml:"name"`
					Proxies []string `yaml:"proxies"`
				} `yaml:"proxy-groups"`
			}
			if err := yaml.Unmarshal(mhRaw, &mhParsed); err != nil {
				t.Fatal(err)
			}
			var mhAIMembers []string
			for _, pg := range mhParsed.ProxyGroups {
				if pg.Name == "AI" {
					mhAIMembers = pg.Proxies
					break
				}
			}
			if len(mhAIMembers) != 1 || mhAIMembers[0] != "HealthyPoolA" {
				t.Fatalf("gType=%s: expected Mihomo AI restricted strictly to [HealthyPoolA], got %v", gType, mhAIMembers)
			}

			sbRaw, err := compiler.BuildSingBox(irPartial)
			if err != nil {
				t.Fatalf("gType=%s partial pool survival BuildSingBox failed: %v", gType, err)
			}
			var sbParsed struct {
				Outbounds []struct {
					Tag       string   `json:"tag"`
					Outbounds []string `json:"outbounds"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal(sbRaw, &sbParsed); err != nil {
				t.Fatal(err)
			}
			var sbAIMembers []string
			for _, ob := range sbParsed.Outbounds {
				if ob.Tag == "AI" {
					sbAIMembers = ob.Outbounds
					break
				}
			}
			if len(sbAIMembers) != 1 || sbAIMembers[0] != "HealthyPoolA" {
				t.Fatalf("gType=%s: expected sing-box AI restricted strictly to [HealthyPoolA], got %v", gType, sbAIMembers)
			}

			// Now simulate HealthyPoolA's node disappearing as well while unconfigured US-Unconfigured-99 remains!
			irPartial.Proxies = []schema.ProxyNode{
				{Name: "[ProviderB] US-Unconfigured-99", Type: "ss", Server: "198.51.100.163", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			schema.SyncAllStrategyGroups(irPartial)
			schema.SyncAllStrategyGroups(irPartial)
			if _, err := compiler.BuildMihomo(irPartial); err == nil {
				t.Fatalf("gType=%s: expected BuildMihomo to reject once last configured custom pool collapsed after repeated syncs", gType)
			}
			if _, err := compiler.BuildSingBox(irPartial); err == nil {
				t.Fatalf("gType=%s: expected BuildSingBox to reject once last configured custom pool collapsed after repeated syncs", gType)
			}
		})
	}
}

func TestRuleTargetedSensitiveGroupPinnedToSingleStandardRegionNeverExpands(t *testing.T) {
	for _, gType := range []string{"select", "urltest"} {
		t.Run(gType, func(t *testing.T) {
			ir := schema.NewDefaultIR()
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.165", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.166", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			// Explicit rule targeting AI, while AI is configured with ONLY a single standard regional group (🇯🇵 日本自动),
			// without Policy="strict-sensitive" and without custom subgroups.
			ir.Rules = append([]schema.Rule{{Type: "domain_suffix", Value: "claude.ai", Target: "AI"}}, ir.Rules...)
			ir.Groups = []schema.StrategyGroup{
				{Name: "AI", Type: gType, Proxies: []string{"🇯🇵 日本自动"}},
			}

			// 1. Two consecutive SyncAllStrategyGroups passes while JP-01 & US-01 are both healthy:
			// AI MUST remain restricted strictly to [🇯🇵 日本自动] and NEVER expand to 🇺🇸 美国自动 or [ProviderB] US-01!
			schema.SyncAllStrategyGroups(ir)
			schema.SyncAllStrategyGroups(ir)

			mhRaw, err := compiler.BuildMihomo(ir)
			if err != nil {
				t.Fatalf("gType=%s healthy single-region BuildMihomo failed: %v", gType, err)
			}
			var mhParsed struct {
				ProxyGroups []struct {
					Name    string   `yaml:"name"`
					Proxies []string `yaml:"proxies"`
				} `yaml:"proxy-groups"`
			}
			if err := yaml.Unmarshal(mhRaw, &mhParsed); err != nil {
				t.Fatal(err)
			}
			var mhAIMembers []string
			for _, pg := range mhParsed.ProxyGroups {
				if pg.Name == "AI" {
					mhAIMembers = pg.Proxies
					break
				}
			}
			if len(mhAIMembers) != 1 || mhAIMembers[0] != "🇯🇵 日本自动" {
				t.Fatalf("gType=%s: expected Mihomo AI restricted strictly to [🇯🇵 日本自动], got %v", gType, mhAIMembers)
			}

			sbRaw, err := compiler.BuildSingBox(ir)
			if err != nil {
				t.Fatalf("gType=%s healthy single-region BuildSingBox failed: %v", gType, err)
			}
			var sbParsed struct {
				Outbounds []struct {
					Tag       string   `json:"tag"`
					Outbounds []string `json:"outbounds"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal(sbRaw, &sbParsed); err != nil {
				t.Fatal(err)
			}
			var sbAIMembers []string
			for _, ob := range sbParsed.Outbounds {
				if ob.Tag == "AI" {
					sbAIMembers = ob.Outbounds
					break
				}
			}
			if len(sbAIMembers) != 1 || sbAIMembers[0] != "🇯🇵 日本自动" {
				t.Fatalf("gType=%s: expected sing-box AI restricted strictly to [🇯🇵 日本自动], got %v", gType, sbAIMembers)
			}

			// 2. Now all Japan nodes fail/vanish while US-01 remains healthy, followed by two consecutive SyncAllStrategyGroups passes:
			// AI MUST NOT borrow US-01 via cross-region failover or expand into 🇺🇸 美国自动, and both compilers MUST reject!
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.166", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			schema.SyncAllStrategyGroups(ir)
			schema.SyncAllStrategyGroups(ir)

			if _, err := compiler.BuildMihomo(ir); err == nil {
				t.Fatalf("gType=%s: expected BuildMihomo to reject rule-targeted AI pinned to 🇯🇵 日本自动 when Japan has 0 native nodes", gType)
			}
			if _, err := compiler.BuildSingBox(ir); err == nil {
				t.Fatalf("gType=%s: expected BuildSingBox to reject rule-targeted AI pinned to 🇯🇵 日本自动 when Japan has 0 native nodes", gType)
			}
		})
	}
}

func TestSensitiveGroupExcludeKeywordsEnforcedAcrossRegionalAndCustomSubgroups(t *testing.T) {
	t.Run("partial_provider_exclusion_preserves_shared_region_for_general_groups_and_isolates_AI", func(t *testing.T) {
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.171", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
			{Name: "[ProviderB] JP-02", Type: "ss", Server: "198.51.100.172", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
		}
		ir.Groups = []schema.StrategyGroup{
			{Name: "MixedPool", Type: "urltest", Proxies: []string{"[ProviderA] JP-01", "[ProviderB] JP-02"}, IsCustom: true},
			{Name: "SafePoolB", Type: "urltest", Proxies: []string{"[ProviderB] JP-02"}, IsCustom: true},
			{
				Name:            "AI",
				Type:            "urltest",
				Proxies:         []string{"🇯🇵 日本自动", "MixedPool", "SafePoolB", "[ProviderA] JP-01", "[ProviderB] JP-02"},
				ExcludeKeywords: []string{"ProviderA"},
			},
		}
		schema.SyncAllStrategyGroups(ir)

		// Shared regional group 🇯🇵 日本自动 must remain intact (2 nodes) for non-AI business groups like YouTube.
		for _, g := range ir.Groups {
			if g.Name == "🇯🇵 日本自动" && len(g.Proxies) != 2 {
				t.Fatalf("shared 🇯🇵 日本自动 was unexpectedly mutated: %v", g.Proxies)
			}
		}

		mhBytes, err := compiler.BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo failed: %v", err)
		}
		var mhCfg struct {
			Proxies []struct {
				Name string `yaml:"name"`
			} `yaml:"proxies"`
			ProxyGroups []struct {
				Name    string   `yaml:"name"`
				Proxies []string `yaml:"proxies"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal(mhBytes, &mhCfg); err != nil {
			t.Fatal(err)
		}
		concrete := map[string]bool{}
		for _, p := range mhCfg.Proxies {
			concrete[p.Name] = true
		}
		grpMap := map[string][]string{}
		for _, g := range mhCfg.ProxyGroups {
			grpMap[g.Name] = g.Proxies
		}
		if err := schema.VerifyCompiledSensitiveGroupsIsolationWithExcludes(grpMap, concrete, map[string][]string{"AI": {"ProviderA"}}); err != nil {
			t.Fatalf("Mihomo AI group leaked excluded ProviderA via shared subgroup: %v (AI=%v)", err, grpMap["AI"])
		}

		sbBytes, err := compiler.BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox failed: %v", err)
		}
		assertNoSensitiveLeakInSingBoxJSON(t, sbBytes)
	})

	t.Run("all_excluded_and_upsert_respect_exclude_keywords", func(t *testing.T) {
		gotUpsert := compiler.UpsertAICompliantGroup(
			[]schema.StrategyGroup{{Name: "AI", Type: "urltest", ExcludeKeywords: []string{"ProviderA"}}},
			[]string{"[ProviderA] US-01", "[ProviderB] JP-02"},
		)
		if !reflect.DeepEqual(gotUpsert[0].Proxies, []string{"[ProviderB] JP-02"}) {
			t.Fatalf("UpsertAICompliantGroup ignored ExcludeKeywords: %+v", gotUpsert[0])
		}

		// All available nodes belong to excluded ProviderA -> AI must NOT use ProviderA, and openai.com must REJECT!
		irAllExcluded := schema.NewDefaultIR()
		irAllExcluded.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.173", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
		}
		irAllExcluded.Groups = []schema.StrategyGroup{
			{Name: "AI", Type: "urltest", ExcludeKeywords: []string{"ProviderA"}},
		}
		schema.SyncAllStrategyGroups(irAllExcluded)
		mhBytes, err := compiler.BuildMihomo(irAllExcluded)
		if err != nil {
			t.Fatalf("BuildMihomo all-excluded AI failed: %v", err)
		}
		var mhParsed struct {
			Rules []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(mhBytes, &mhParsed); err != nil {
			t.Fatal(err)
		}
		if got := firstMihomoDomainTarget(mhParsed.Rules, "openai.com"); got != "REJECT" {
			t.Fatalf("expected all-excluded AI to emit REJECT for openai.com, got %q", got)
		}
	})
}

func TestDeepSharedSubgroupDAGRunsInLinearVisitsAndDetectsCycles(t *testing.T) {
	const depth = 40 // Unmemoized Fibonacci walk would require > 2.6 * 10^8 recursive visits!
	validConcrete := map[string]bool{"[ProviderA] US-01": true}
	groups := make([]schema.StrategyGroup, 0, depth+5)
	groups = append(groups,
		schema.StrategyGroup{Name: "Layer_0", Type: "urltest", Proxies: []string{"[ProviderA] US-01"}, IsCustom: true},
		schema.StrategyGroup{Name: "Layer_1", Type: "urltest", Proxies: []string{"Layer_0", "[ProviderA] US-01"}, IsCustom: true},
	)
	totalEdges := 3
	for k := 2; k < depth; k++ {
		groups = append(groups, schema.StrategyGroup{
			Name:     fmt.Sprintf("Layer_%d", k),
			Type:     "urltest",
			Proxies:  []string{fmt.Sprintf("Layer_%d", k-1), fmt.Sprintf("Layer_%d", k-2)},
			IsCustom: true,
		})
		totalEdges += 2
	}
	// Add a cyclic pair alongside the deep valid DAG.
	groups = append(groups,
		schema.StrategyGroup{Name: "Cycle_X", Type: "urltest", Proxies: []string{"Cycle_Y"}, IsCustom: true},
		schema.StrategyGroup{Name: "Cycle_Y", Type: "urltest", Proxies: []string{"Cycle_X"}, IsCustom: true},
		schema.StrategyGroup{
			Name:    "AI",
			Type:    "urltest",
			Proxies: []string{fmt.Sprintf("Layer_%d", depth-1), "Cycle_X"},
		},
		schema.StrategyGroup{
			Name:    "Gemini & Antigravity",
			Type:    "urltest",
			Proxies: []string{fmt.Sprintf("Layer_%d", depth-1), fmt.Sprintf("Layer_%d", depth-2)},
		},
	)
	totalEdges += 6

	sanitized, visits := schema.SanitizeSensitiveGroupsGraphWithStats(groups, validConcrete)
	// At most 2 passes (pass 1 prunes Cycle_X, pass 2 confirms fixed point), each visiting at most V+1 vertices.
	maxLinearVisits := int64(3 * (len(groups) + totalEdges))
	if visits > maxLinearVisits {
		t.Fatalf("expected linear O(V+E) graph walk (<= %d visits), got %d visits", maxLinearVisits, visits)
	}
	for _, g := range sanitized {
		if g.Name == "AI" {
			want := []string{fmt.Sprintf("Layer_%d", depth-1)}
			if !reflect.DeepEqual(g.Proxies, want) {
				t.Fatalf("expected Cycle_X pruned and deep DAG root preserved in AI, got %v", g.Proxies)
			}
		}
	}
}

func TestPinnedSensitiveNestedCustomSubgroupRejectsBorrowedRegionAndRecoversOriginalPin(t *testing.T) {
	roundTripPersistedIR := func(t *testing.T, src *schema.ConfigIR) *schema.ConfigIR {
		t.Helper()
		raw, err := json.Marshal(src)
		if err != nil {
			t.Fatalf("marshal persisted ConfigIR: %v", err)
		}
		var loaded schema.ConfigIR
		if err := json.Unmarshal(raw, &loaded); err != nil {
			t.Fatalf("unmarshal persisted ConfigIR: %v", err)
		}
		loaded.NormalizeDefaults()
		return &loaded
	}

	assertCompiledOnlyReachesJapan := func(t *testing.T, ir *schema.ConfigIR, wantJPNode string) {
		t.Helper()
		mhRaw, err := compiler.BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo failed: %v", err)
		}
		assertNoSensitiveLeakInMihomoYAML(t, mhRaw)
		var mhCfg struct {
			Proxies []struct {
				Name string `yaml:"name"`
			} `yaml:"proxies"`
			ProxyGroups []struct {
				Name    string   `yaml:"name"`
				Proxies []string `yaml:"proxies"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal(mhRaw, &mhCfg); err != nil {
			t.Fatal(err)
		}
		mhGroups := make(map[string][]string, len(mhCfg.ProxyGroups))
		for _, pg := range mhCfg.ProxyGroups {
			mhGroups[pg.Name] = pg.Proxies
		}
		// Walk reachable concrete leaves from AI in compiled Mihomo config.
		visited := map[string]bool{}
		var walk func(cur string)
		var leaves []string
		walk = func(cur string) {
			if visited[cur] {
				return
			}
			visited[cur] = true
			if members, isGrp := mhGroups[cur]; isGrp {
				for _, m := range members {
					walk(m)
				}
				return
			}
			leaves = append(leaves, cur)
		}
		walk("AI")
		if len(leaves) != 1 || leaves[0] != wantJPNode {
			t.Fatalf("expected Mihomo AI to reach ONLY [%s], got leaves=%v (AI=%v)", wantJPNode, leaves, mhGroups["AI"])
		}

		sbRaw, err := compiler.BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox failed: %v", err)
		}
		assertNoSensitiveLeakInSingBoxJSON(t, sbRaw)
		var sbCfg struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
			t.Fatal(err)
		}
		sbGroups := make(map[string][]string)
		for _, ob := range sbCfg.Outbounds {
			if len(ob.Outbounds) > 0 {
				sbGroups[ob.Tag] = ob.Outbounds
			}
		}
		visitedSB := map[string]bool{}
		var leavesSB []string
		var walkSB func(cur string)
		walkSB = func(cur string) {
			if visitedSB[cur] {
				return
			}
			visitedSB[cur] = true
			if members, isGrp := sbGroups[cur]; isGrp {
				for _, m := range members {
					walkSB(m)
				}
				return
			}
			leavesSB = append(leavesSB, cur)
		}
		walkSB("AI")
		if len(leavesSB) != 1 || leavesSB[0] != wantJPNode {
			t.Fatalf("expected sing-box AI to reach ONLY [%s], got leaves=%v (AI=%v)", wantJPNode, leavesSB, sbGroups["AI"])
		}
	}

	for _, mode := range []string{"nested_custom_subgroup", "direct_single_region"} {
		t.Run(mode, func(t *testing.T) {
			// Stage 1 (Normal): Japan ([ProviderA] JP-01) and US ([ProviderB] US-01) are both healthy.
			ir := schema.NewDefaultIR()
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.181", Port: 443, Cipher: "aes-128-gcm", Password: "p1"},
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.182", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			ir.Rules = append([]schema.Rule{{Type: "domain_suffix", Value: "claude.ai", Target: "AI"}}, ir.Rules...)
			if mode == "nested_custom_subgroup" {
				ir.Groups = []schema.StrategyGroup{
					{Name: "CustomJPPool", Type: "urltest", Proxies: []string{"🇯🇵 日本自动"}, IsCustom: true},
					{Name: "AI", Type: "urltest", Proxies: []string{"CustomJPPool"}},
				}
			} else {
				ir.Groups = []schema.StrategyGroup{
					{Name: "AI", Type: "urltest", Proxies: []string{"🇯🇵 日本自动"}},
				}
			}

			schema.SyncAllStrategyGroups(ir)
			ir = roundTripPersistedIR(t, ir)
			assertCompiledOnlyReachesJapan(t, ir, "[ProviderA] JP-01")

			// Stage 2 (Temporary Outage): Japan nodes vanish while US-01 remains healthy.
			// General business groups still borrow US-01 for cross-region failover, while pinned AI MUST reject
			// (even through CustomJPPool -> 🇯🇵 日本自动) across repeated SyncAllStrategyGroups + JSON persistence passes!
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.182", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			for pass := 0; pass < 2; pass++ {
				schema.SyncAllStrategyGroups(ir)
				ir = roundTripPersistedIR(t, ir)
			}
			// Verify 🇯🇵 日本自动 still borrowed US-01 for non-sensitive business groups (failover behavior unchanged).
			foundBorrowedJP := false
			for _, g := range ir.Groups {
				if g.Name == "🇯🇵 日本自动" {
					foundBorrowedJP = g.BorrowedCrossRegion && reflect.DeepEqual(g.Proxies, []string{"[ProviderB] US-01"})
				}
			}
			if !foundBorrowedJP {
				t.Fatalf("expected 🇯🇵 日本自动 to retain cross-region failover to US-01 for general groups during outage")
			}
			if _, err := compiler.BuildMihomo(ir); err == nil {
				t.Fatalf("mode=%s: expected BuildMihomo to reject pinned AI during Japan outage instead of borrowing US-01", mode)
			}
			if _, err := compiler.BuildSingBox(ir); err == nil {
				t.Fatalf("mode=%s: expected BuildSingBox to reject pinned AI during Japan outage instead of borrowing US-01", mode)
			}

			// Verify disabling AI allows general business groups to compile cleanly with US-01 failover.
			irGeneralCheck := ir.Clone()
			irGeneralCheck.Rules = irGeneralCheck.Rules[1:]
			for i := range irGeneralCheck.Groups {
				if schema.IsAIOrSensitiveGroupName(irGeneralCheck.Groups[i].Name) {
					irGeneralCheck.Groups[i].Disabled = true
				}
			}
			if _, err := compiler.BuildMihomo(irGeneralCheck); err != nil {
				t.Fatalf("expected general business groups to compile cleanly when AI is disabled: %v", err)
			}
			if _, err := compiler.BuildSingBox(irGeneralCheck); err != nil {
				t.Fatalf("expected general business groups to compile cleanly in sing-box when AI is disabled: %v", err)
			}

			// Stage 3 (Recovery on the SAME persisted ConfigIR): Japan node [ProviderA] JP-02 comes back alongside US-01!
			// AI MUST recover automatically and route ONLY to Japan ([ProviderA] JP-02), NEVER expanding to US-01!
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] JP-02", Type: "ss", Server: "198.51.100.183", Port: 443, Cipher: "aes-128-gcm", Password: "p3"},
				{Name: "[ProviderB] US-01", Type: "ss", Server: "198.51.100.182", Port: 443, Cipher: "aes-128-gcm", Password: "p2"},
			}
			schema.SyncAllStrategyGroups(ir)
			ir = roundTripPersistedIR(t, ir)
			assertCompiledOnlyReachesJapan(t, ir, "[ProviderA] JP-02")
		})
	}
}
