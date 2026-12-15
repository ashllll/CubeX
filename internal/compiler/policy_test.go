package compiler

import (
	"reflect"
	"slices"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestCompilePolicyProducesEngineNeutralDecisions(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Meta.ProxyPaused = true
	ir.Proxies = []schema.ProxyNode{{Name: "Edge", Type: "ss", Server: "edge.example.net", Port: 443}}
	ir.Groups = []schema.StrategyGroup{
		{Name: "DIRECT", Proxies: []string{"DIRECT"}},
		{Name: "🚀 国外", Proxies: []string{"Edge"}},
	}
	ir.DNSRewriteEnabled = true
	ir.DNSRewrites = []schema.DNSRewriteRule{{ID: "rewrite-1", Domain: "nas.lan", Type: schema.DNSRewriteTypeA, Target: "192.0.2.9", Enabled: true}}
	ir.FamilyScenes = &schema.FamilyScenesConfig{CustomMediaDomains: []string{"media.example.org"}}
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceProxyDomains:  []string{" EXAMPLE.com ", "example.com"},
		ForceDirectDomains: []string{"sub.example.org"},
		ForceRejectDomains: []string{" ADS.example.net ", ".ads.example.net"},
	}
	ir.Rules = append(ir.Rules, schema.Rule{Type: "rule-set", Value: " rule-set:custom-set ", Target: "PROXY"})
	originalRuleCount := len(ir.Rules)
	slot := &SlotCompileOptions{Enabled: true, SlotName: "b", TunInterface: "cubex-tun-b", DNSPort: 15302, PortableMode: true, RuleBaseURL: "https://rules.example.net"}

	policy, err := CompilePolicy(ir, slot, PolicyOptions{})
	if err != nil {
		t.Fatalf("CompilePolicy: %v", err)
	}
	if !policy.DirectPassthrough || !policy.HasUsableProxies || policy.HasProxyPath {
		t.Fatalf("passthrough/proxy decisions = (%v,%v,%v)", policy.DirectPassthrough, policy.HasUsableProxies, policy.HasProxyPath)
	}
	if policy.ForeignGroup != "🚀 国外" {
		t.Fatalf("ForeignGroup = %q", policy.ForeignGroup)
	}
	if !policy.Portable || policy.SlotEnabled || policy.IR.Network.TunInterface == "cubex-tun-b" {
		t.Fatalf("portable/slot decisions = portable:%v slot:%v tun:%q", policy.Portable, policy.SlotEnabled, policy.IR.Network.TunInterface)
	}
	if policy.IR.Rules[len(policy.IR.Rules)-1].Value != "custom-set" {
		t.Fatalf("sanitized rule value = %q", policy.IR.Rules[len(policy.IR.Rules)-1].Value)
	}
	if !reflect.DeepEqual(policy.DNSPolicy.ForceProxyDomains, []string{"example.com"}) || !reflect.DeepEqual(policy.DNSPolicy.ForceDirectDomains, []string{"sub.example.org"}) || !reflect.DeepEqual(policy.DNSPolicy.ForceRejectDomains, []string{"ads.example.net"}) {
		t.Fatalf("normalized overrides: proxy=%v direct=%v reject=%v", policy.DNSPolicy.ForceProxyDomains, policy.DNSPolicy.ForceDirectDomains, policy.DNSPolicy.ForceRejectDomains)
	}
	if policy.HealthSentinelHost != CubexHealthSentinelHost || policy.HealthSentinelIPv4 != CubexHealthSentinelIPv4 {
		t.Fatalf("health sentinel = %q/%q", policy.HealthSentinelHost, policy.HealthSentinelIPv4)
	}
	if len(policy.MediaKeywords) == 0 || !slices.Contains(policy.MediaSuffixes, "media.example.org") {
		t.Fatalf("media domains were not resolved: %v / %v", policy.MediaKeywords, policy.MediaSuffixes)
	}
	if policy.MihomoFakeIPRange != MihomoDefaultFakeIPRange || policy.SingboxFakeIPRange != SingboxDefaultFakeIPRange {
		t.Fatalf("FakeIP ranges = %q / %q", policy.MihomoFakeIPRange, policy.SingboxFakeIPRange)
	}
	if policy.Slot.RuleBaseURL != slot.RuleBaseURL {
		t.Fatalf("slot options were not retained: %+v", policy.Slot)
	}
	if len(ir.Rules) != originalRuleCount || ir.Meta.ProxyPaused != true {
		t.Fatalf("CompilePolicy mutated source IR")
	}
}

func TestCompilePolicySelectsFallbackGroupAndRejectsNilIR(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.DNSRewriteEnabled = true
	ir.DNSRewrites = []schema.DNSRewriteRule{
		{ID: "rewrite-1", Domain: "nas.lan", Type: schema.DNSRewriteTypeA, Target: "192.0.2.9", Enabled: true},
		{ID: "rewrite-2", Domain: "off.lan", Type: schema.DNSRewriteTypeA, Target: "192.0.2.10", Enabled: false},
		{ID: "rewrite-3", Domain: "", Type: schema.DNSRewriteTypeA, Target: "192.0.2.11", Enabled: true},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "DIRECT", Proxies: []string{"DIRECT"}},
		{Name: "Ads", Disabled: true, Proxies: []string{"REJECT"}},
		{Name: "Custom Proxy", Proxies: []string{"DIRECT"}},
	}
	slot := DefaultSlotOptions("b")
	policy, err := CompilePolicy(ir, &slot, PolicyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if policy.ForeignGroup != "Custom Proxy" {
		t.Fatalf("fallback ForeignGroup = %q", policy.ForeignGroup)
	}
	if !policy.DNSRewriteEnabled || len(policy.DNSRewrites) != 1 || policy.DNSRewrites[0].Target != "192.0.2.9" {
		t.Fatalf("DNS rewrites = enabled:%v rows:%v", policy.DNSRewriteEnabled, policy.DNSRewrites)
	}
	if !policy.SlotEnabled || policy.IR.Network.TunInterface != slot.TunInterface || policy.IR.Network.DNSPort != slot.DNSPort {
		t.Fatalf("slot was not applied: enabled:%v network:%+v", policy.SlotEnabled, policy.IR.Network)
	}
	if _, err := CompilePolicy(nil, nil, PolicyOptions{}); err == nil {
		t.Fatal("CompilePolicy(nil) succeeded")
	}
}
func TestCompilePolicyNormalizesRulesAndOverrideTargets(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Groups = []schema.StrategyGroup{
		{Name: "🌐 国外流量", Proxies: []string{"DIRECT"}},
		{Name: "CustomGroup", Proxies: []string{"DIRECT"}},
		{Name: "DisabledGroup", Disabled: true, Proxies: []string{"DIRECT"}},
	}
	ir.Proxies = []schema.ProxyNode{{Name: "Edge", Type: "ss", Server: "edge.example.net", Port: 443}}
	ir.Rules = []schema.Rule{
		{Type: "domain", Value: "exact.example.com", Target: "CustomGroup"},
		{Type: "domain_suffix", Value: "disabled.example.com", Target: "DisabledGroup"},
		{Type: "DOMAIN-KEYWORD", Value: "kw", Target: "拦截节点"},
		{Type: "IP-CIDR", Value: "192.0.2.0/24", Target: "直连节点"},
		{Type: "src-ip-cidr", Value: "198.51.100.0/24", Target: "UnknownGroup"},
		{Type: "geosite", Value: "GEOSITE:OPENAI", Target: "REJECT"},
		{Type: "geoip", Value: "telegram", Target: "CustomGroup"},
		{Type: "rule-set", Value: "rule-set:Custom_Set", Target: "CustomGroup"},
		{Type: "final", Value: "final-value", Target: "🐟 漏网之鱼"},
	}
	ir.Meta.ProxyPaused = true
	policy, err := CompilePolicy(ir, nil, PolicyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	validTargets := map[string]bool{"DIRECT": true, "REJECT": true, "🌐 国外流量": true, "🐟 漏网之鱼": true, "CustomGroup": true, "DisabledGroup": true}
	got := policy.NormalizeRules(validTargets)
	want := []NormalizedRule{
		{Type: "domain", Value: "exact.example.com", Target: RuleTarget{Kind: RuleTargetGroup, Group: "CustomGroup"}},
		{Type: "domain_suffix", Value: "disabled.example.com", Target: RuleTarget{Kind: RuleTargetDirect}},
		{Type: "domain_keyword", Value: "kw", Target: RuleTarget{Kind: RuleTargetReject}},
		{Type: "ip_cidr", Value: "192.0.2.0/24", Target: RuleTarget{Kind: RuleTargetDirect}},
		{Type: "src_ip_cidr", Value: "198.51.100.0/24", Target: RuleTarget{Kind: RuleTargetGroup, Group: "🌐 国外流量"}},
		{Type: "geosite", Value: "openai", Target: RuleTarget{Kind: RuleTargetGroup, Group: "REJECT"}},
		{Type: "geoip", Value: "TELEGRAM", Target: RuleTarget{Kind: RuleTargetGroup, Group: "CustomGroup"}},
		{Type: "rule_set", Value: "custom_set", Target: RuleTarget{Kind: RuleTargetGroup, Group: "CustomGroup"}},
		{Type: "match", Value: "final-value", Target: RuleTarget{Kind: RuleTargetGroup, Group: "🐟 漏网之鱼"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeRules = %#v, want %#v", got, want)
	}
	if target := policy.OverrideProxyTarget(validTargets); target.Kind != RuleTargetDirect {
		t.Fatalf("passthrough override target = %+v, want direct", target)
	}
	policy.HasProxyPath = true
	policy.ForeignGroup = "CustomGroup"
	if target := policy.OverrideProxyTarget(validTargets); target != (RuleTarget{Kind: RuleTargetGroup, Group: "CustomGroup"}) {
		t.Fatalf("override target = %+v", target)
	}
	delete(validTargets, "CustomGroup")
	if target := policy.OverrideProxyTarget(validTargets); target.Kind != RuleTargetDirect {
		t.Fatalf("invalid override target = %+v, want direct", target)
	}
}
