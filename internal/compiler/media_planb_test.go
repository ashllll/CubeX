package compiler

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func buildMediaPlanBTestIR(groups []schema.StrategyGroup) *schema.ConfigIR {
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "DIRECT", Type: "direct"},
		{Name: "REJECT", Type: "block"},
		{Name: "STT-US-01", Type: "vless", Server: "stt-us.example.net", Port: 443, UUID: "11111111-1111-1111-1111-111111111111"},
		{Name: "Bywave-JP-01", Type: "trojan", Server: "bw-jp.example.net", Port: 443, Password: "pw"},
		{Name: "JMS-US-01", Type: "ss", Server: "jms-us.example.net", Port: 443, Cipher: "aes-128-gcm", Password: "pw"},
		{Name: "Glados-US-01", Type: "trojan", Server: "gl-us.example.net", Port: 443, Password: "pw"},
	}
	ir.Groups = groups
	ir.DevicePolicies = []schema.DevicePolicy{
		{Name: "fnOS-NAS", IP: "192.168.20.193", Mode: "media"},
	}
	return ir
}

func parseMihomoYAMLForPlanB(t *testing.T, raw []byte) (rules []string, groupNames map[string]bool) {
	t.Helper()
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal mihomo yaml: %v", err)
	}
	groupNames = map[string]bool{
		"DIRECT":     true,
		"REJECT":     true,
		"PASS":       true,
		"COMPATIBLE": true,
	}
	if proxies, ok := cfg["proxies"].([]any); ok {
		for _, p := range proxies {
			if m, ok := p.(map[string]any); ok {
				if name, ok := m["name"].(string); ok && name != "" {
					groupNames[name] = true
				}
			}
		}
	}
	if groups, ok := cfg["proxy-groups"].([]any); ok {
		for _, g := range groups {
			if m, ok := g.(map[string]any); ok {
				if name, ok := m["name"].(string); ok && name != "" {
					groupNames[name] = true
				}
			}
		}
	}
	rawRules, ok := cfg["rules"].([]any)
	if !ok {
		t.Fatalf("mihomo config missing rules slice")
	}
	rules = make([]string, 0, len(rawRules))
	for _, r := range rawRules {
		s, ok := r.(string)
		if !ok {
			t.Fatalf("non-string mihomo rule: %#v", r)
		}
		rules = append(rules, s)
	}
	return rules, groupNames
}

func assertAllMihomoRuleTargetsValid(t *testing.T, rules []string, validTargets map[string]bool) {
	t.Helper()
	for _, r := range rules {
		parts := strings.Split(r, ",")
		target := parts[len(parts)-1]
		if target == "no-resolve" && len(parts) >= 2 {
			target = parts[len(parts)-2]
		}
		if !validTargets[target] {
			t.Fatalf("mihomo rule %q references non-existent target %q", r, target)
		}
	}
}

func TestMediaPlanB_MihomoRoutesBulkToLB3AndMetadataToForeignWithDirectTail(t *testing.T) {
	ir := buildMediaPlanBTestIR([]schema.StrategyGroup{
		{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
		{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01", "JMS-US-01"}},
		{Name: "⚖️ 三机场均衡", Type: "loadbalance", Proxies: []string{"STT-US-01", "Bywave-JP-01", "JMS-US-01"}},
		{Name: "GitHub & Docker", Type: "select", Proxies: []string{"⚖️ 三机场均衡"}},
		{Name: "🧚 代理-Glados", Type: "urltest", Policy: "auto", Proxies: []string{"Glados-US-01"}},
		{Name: "AI 专线", Type: "select", Proxies: []string{"🧚 代理-Glados"}},
		{Name: "🐟 漏网之鱼", Type: "urltest", Policy: "auto", Proxies: []string{"🌐 国外流量"}},
	})
	ir.FamilyScenes = &schema.FamilyScenesConfig{
		CustomMediaDomains: []string{"quay.io", "radarr.video"},
	}

	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	rules, validTargets := parseMihomoYAMLForPlanB(t, raw)
	assertAllMihomoRuleTargetsValid(t, rules, validTargets)

	const nasPrefix = "192.168.20.193/32"
	nasIndices := make([]int, 0, 32)
	ruleIndex := make(map[string]int, len(rules))
	for i, r := range rules {
		if _, dup := ruleIndex[r]; !dup {
			ruleIndex[r] = i
		}
		if strings.Contains(r, nasPrefix) {
			nasIndices = append(nasIndices, i)
		}
	}

	directRule := "SRC-IP-CIDR,192.168.20.193/32,DIRECT"
	directIdx, ok := ruleIndex[directRule]
	if !ok {
		t.Fatalf("missing mandatory NAS fallback direct rule %q", directRule)
	}
	if len(nasIndices) == 0 || nasIndices[len(nasIndices)-1] != directIdx {
		t.Fatalf("expected %q to be the last NAS rule, got indices %v (directIdx=%d)", directRule, nasIndices, directIdx)
	}

	// Verify NAS media block stays strictly ahead of AI/business/MATCH rules.
	for i, r := range rules {
		if strings.Contains(r, ",AI 专线") || strings.Contains(r, "openai.com") || strings.HasPrefix(r, "MATCH,") {
			if directIdx >= i {
				t.Fatalf("NAS direct tail (idx=%d) must precede rule %q (idx=%d)", directIdx, r, i)
			}
			break
		}
	}

	// Container & GitHub bulk suffixes must route to ⚖️ 三机场均衡 before DIRECT tail.
	wantBulk := []string{
		"docker.io",
		"docker.com",
		"ghcr.io",
		"quay.io",
		"lscr.io",
		"github.com",
		"githubusercontent.com",
	}
	for _, suf := range wantBulk {
		want := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX," + suf + ")),⚖️ 三机场均衡"
		idx, found := ruleIndex[want]
		if !found {
			t.Fatalf("missing bulk rule %q", want)
		}
		if idx >= directIdx {
			t.Fatalf("bulk rule %q (idx=%d) must precede DIRECT tail (idx=%d)", want, idx, directIdx)
		}
		// Must not also be duplicated to 🌐 国外流量.
		dupMeta := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX," + suf + ")),🌐 国外流量"
		if _, dup := ruleIndex[dupMeta]; dup {
			t.Fatalf("bulk suffix %q must not duplicate into metadata target: %q", suf, dupMeta)
		}
	}

	// Metadata scraping suffixes (including new sonarr.tv + custom radarr.video) & keywords stay on 🌐 国外流量.
	wantMeta := []string{
		"themoviedb.org",
		"tmdb.org",
		"thetvdb.com",
		"opensubtitles.org",
		"opensubtitles.com",
		"fanart.tv",
		"trakt.tv",
		"plex.tv",
		"emby.media",
		"jellyfin.org",
		"bgm.tv",
		"bangumi.tv",
		"anidb.net",
		"musicbrainz.org",
		"sonarr.tv",
		"radarr.video",
	}
	for _, suf := range wantMeta {
		want := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX," + suf + ")),🌐 国外流量"
		idx, found := ruleIndex[want]
		if !found {
			t.Fatalf("missing metadata rule %q", want)
		}
		if idx >= directIdx {
			t.Fatalf("metadata rule %q (idx=%d) must precede DIRECT tail (idx=%d)", want, idx, directIdx)
		}
	}
	for _, kw := range BuiltinMediaKeywords {
		want := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-KEYWORD," + kw + ")),🌐 国外流量"
		idx, found := ruleIndex[want]
		if !found {
			t.Fatalf("missing media keyword rule %q", want)
		}
		if idx >= directIdx {
			t.Fatalf("keyword rule %q (idx=%d) must precede DIRECT tail (idx=%d)", want, idx, directIdx)
		}
	}
}

func TestMediaPlanB_FallbackResolutionWhenLB3AbsentOrDisabled(t *testing.T) {
	cases := []struct {
		name           string
		groups         []schema.StrategyGroup
		wantBulkTarget string
		wantMetaTarget string
	}{
		{
			name: "fallback_to_emoji_github_docker",
			groups: []schema.StrategyGroup{
				{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
				{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01"}},
				{Name: "💻 GitHub & Docker", Type: "select", Proxies: []string{"STT-US-01"}},
			},
			wantBulkTarget: "💻 GitHub & Docker",
			wantMetaTarget: "🌐 国外流量",
		},
		{
			name: "fallback_to_builtin_github_docker_when_lb3_disabled",
			groups: []schema.StrategyGroup{
				{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
				{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01"}},
				{Name: "⚖️ 三机场均衡", Type: "loadbalance", Disabled: true, Proxies: []string{"STT-US-01"}},
				{Name: "GitHub & Docker", Type: "select", Proxies: []string{"STT-US-01"}},
			},
			wantBulkTarget: "GitHub & Docker",
			wantMetaTarget: "🌐 国外流量",
		},
		{
			name: "fallback_to_foreign_group_when_no_lb3_or_github_group",
			groups: []schema.StrategyGroup{
				{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
				{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01"}},
			},
			wantBulkTarget: "🌐 国外流量",
			wantMetaTarget: "🌐 国外流量",
		},
		{
			name: "fallback_to_foreign_group_when_both_lb3_and_github_disabled",
			groups: []schema.StrategyGroup{
				{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
				{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01"}},
				{Name: "⚖️ 三机场均衡", Type: "loadbalance", Disabled: true, Proxies: []string{"STT-US-01"}},
				{Name: "GitHub & Docker", Type: "select", Disabled: true, Proxies: []string{"STT-US-01"}},
			},
			wantBulkTarget: "🌐 国外流量",
			wantMetaTarget: "🌐 国外流量",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ir := buildMediaPlanBTestIR(tc.groups)
			raw, err := BuildMihomo(ir)
			if err != nil {
				t.Fatalf("BuildMihomo failed: %v", err)
			}
			rules, validTargets := parseMihomoYAMLForPlanB(t, raw)
			assertAllMihomoRuleTargetsValid(t, rules, validTargets)

			wantBulk := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX,docker.io))," + tc.wantBulkTarget
			wantQuay := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX,quay.io))," + tc.wantBulkTarget
			wantLscr := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX,lscr.io))," + tc.wantBulkTarget
			wantSonarr := "AND,((SRC-IP-CIDR,192.168.20.193/32),(DOMAIN-SUFFIX,sonarr.tv))," + tc.wantMetaTarget
			wantDirect := "SRC-IP-CIDR,192.168.20.193/32,DIRECT"

			for _, want := range []string{wantBulk, wantQuay, wantLscr, wantSonarr, wantDirect} {
				if !slices.Contains(rules, want) {
					t.Fatalf("missing expected rule %q", want)
				}
			}
		})
	}
}

func TestMediaPlanB_SingboxSplitsMetadataAndBulkTargetsCleanly(t *testing.T) {
	ir := buildMediaPlanBTestIR([]schema.StrategyGroup{
		{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
		{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01", "JMS-US-01"}},
		{Name: "⚖️ 三机场均衡", Type: "loadbalance", Proxies: []string{"STT-US-01", "Bywave-JP-01", "JMS-US-01"}},
		{Name: "GitHub & Docker", Type: "select", Proxies: []string{"⚖️ 三机场均衡"}},
	})

	sbBytes, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(sbBytes, &cfg); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}

	var kwIdx, metaIdx, bulkIdx, directIdx = -1, -1, -1, -1
	var metaSufs, bulkSufs []string
	for idx, r := range cfg.Route.Rules {
		srcs, _ := r["source_ip_cidr"].([]any)
		if !slices.ContainsFunc(srcs, func(v any) bool { return v == "192.168.20.193/32" }) {
			continue
		}
		_, hasKw := r["domain_keyword"]
		rawSuf, hasSuf := r["domain_suffix"]
		outbound, _ := r["outbound"].(string)
		if hasKw && hasSuf {
			t.Fatalf("sing-box media rule #%d mixed domain_keyword and domain_suffix", idx)
		}
		switch {
		case hasKw && outbound == "🌐 国外流量":
			kwIdx = idx
		case hasSuf && outbound == "🌐 国外流量":
			metaIdx = idx
			for _, x := range rawSuf.([]any) {
				metaSufs = append(metaSufs, x.(string))
			}
		case hasSuf && outbound == "⚖️ 三机场均衡":
			bulkIdx = idx
			for _, x := range rawSuf.([]any) {
				bulkSufs = append(bulkSufs, x.(string))
			}
		case !hasKw && !hasSuf && outbound == "direct":
			directIdx = idx
		}
	}

	if kwIdx < 0 || metaIdx < 0 || bulkIdx < 0 || directIdx < 0 {
		t.Fatalf("missing expected sing-box media rules: kw=%d meta=%d bulk=%d direct=%d", kwIdx, metaIdx, bulkIdx, directIdx)
	}
	if !(kwIdx < directIdx && metaIdx < directIdx && bulkIdx < directIdx) {
		t.Fatalf("expected all media rules before direct fallback: kw=%d meta=%d bulk=%d direct=%d", kwIdx, metaIdx, bulkIdx, directIdx)
	}
	for _, want := range []string{"themoviedb.org", "sonarr.tv"} {
		if !slices.Contains(metaSufs, want) {
			t.Fatalf("sing-box metadata suffixes missing %q: %v", want, metaSufs)
		}
	}
	for _, want := range []string{"docker.io", "docker.com", "ghcr.io", "quay.io", "lscr.io", "github.com", "githubusercontent.com"} {
		if !slices.Contains(bulkSufs, want) {
			t.Fatalf("sing-box bulk suffixes missing %q: %v", want, bulkSufs)
		}
	}
}

func TestMediaPlanB_ExplicitBoundNodePreserved(t *testing.T) {
	ir := buildMediaPlanBTestIR([]schema.StrategyGroup{
		{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}},
		{Name: "🌐 国外流量", Type: "urltest", Policy: "auto", Proxies: []string{"Bywave-JP-01"}},
		{Name: "⚖️ 三机场均衡", Type: "loadbalance", Proxies: []string{"STT-US-01"}},
	})
	ir.DevicePolicies = []schema.DevicePolicy{
		{Name: "Pinned-NAS", IP: "192.168.20.194", Mode: "media", BoundNode: "JMS-US-01"},
	}

	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	rules, validTargets := parseMihomoYAMLForPlanB(t, raw)
	assertAllMihomoRuleTargetsValid(t, rules, validTargets)

	for _, want := range []string{
		"AND,((SRC-IP-CIDR,192.168.20.194/32),(DOMAIN-SUFFIX,sonarr.tv)),JMS-US-01",
		"AND,((SRC-IP-CIDR,192.168.20.194/32),(DOMAIN-SUFFIX,docker.io)),JMS-US-01",
		"SRC-IP-CIDR,192.168.20.194/32,DIRECT",
	} {
		if !slices.Contains(rules, want) {
			t.Fatalf("expected pinned media rule %q", want)
		}
	}
}
