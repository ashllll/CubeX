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
		ForceRejectDomains: []string{" ads.example.net "},
	}
	ir.Rules = append(ir.Rules, schema.Rule{Type: "rule-set", Value: " rule-set:custom-set ", Target: "PROXY"})
	originalRuleCount := len(ir.Rules)
	slot := &SlotCompileOptions{Enabled: true, SlotName: "b", TunInterface: "cubex-tun-b", DNSPort: 15302, PortableMode: true, RuleBaseURL: "https://rules.example.net"}

	policy, err := CompilePolicy(ir, slot)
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
	if !reflect.DeepEqual(policy.DNSPolicy.ForceProxyDomains, []string{"example.com"}) || !reflect.DeepEqual(policy.DNSPolicy.ForceDirectDomains, []string{"sub.example.org"}) {
		t.Fatalf("normalized overrides: proxy=%v direct=%v", policy.DNSPolicy.ForceProxyDomains, policy.DNSPolicy.ForceDirectDomains)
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
	ir.DNSRewrites = []schema.DNSRewriteRule{{ID: "rewrite-1", Domain: "nas.lan", Type: schema.DNSRewriteTypeA, Target: "192.0.2.9", Enabled: true}}
	ir.Groups = []schema.StrategyGroup{
		{Name: "DIRECT", Proxies: []string{"DIRECT"}},
		{Name: "Ads", Disabled: true, Proxies: []string{"REJECT"}},
		{Name: "Custom Proxy", Proxies: []string{"DIRECT"}},
	}
	slot := DefaultSlotOptions("b")
	policy, err := CompilePolicy(ir, &slot)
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
	if _, err := CompilePolicy(nil, nil); err == nil {
		t.Fatal("CompilePolicy(nil) succeeded")
	}
}
