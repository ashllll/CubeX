package compiler

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func policyCharacterizationIR() *schema.ConfigIR {
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "DIRECT", Type: "direct"},
		{Name: "REJECT", Type: "block"},
		{Name: "Edge-A", Type: "ss", Server: "edge-a.example.net", Port: 443, Cipher: "aes-128-gcm", Password: "pw"},
		{Name: "Edge-B", Type: "ss", Server: "edge-b.example.net", Port: 443, Cipher: "aes-128-gcm", Password: "pw"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "🌐 国外流量", Type: "select", Proxies: []string{"Edge-A", "Edge-B", "DIRECT"}, Now: "Edge-A"},
		{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT", "Edge-A"}, Now: "DIRECT"},
		{Name: "🎯 全球直连", Type: "select", Proxies: []string{"DIRECT"}, Now: "DIRECT"},
		{Name: "🛑 广告拦截", Type: "select", Proxies: []string{"REJECT", "DIRECT"}, Now: "REJECT"},
		{Name: "🐟 漏网之鱼", Type: "select", Proxies: []string{"🌐 国外流量", "DIRECT"}, Now: "🌐 国外流量"},
		{Name: "CustomGroup", Type: "select", Proxies: []string{"Edge-B", "DIRECT"}, Now: "Edge-B"},
		{Name: "DisabledGroup", Type: "select", Disabled: true, Proxies: []string{"Edge-A"}, Now: "Edge-A"},
		{Name: "AI 专线", Type: "select", Proxies: []string{"Edge-A"}},
	}
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceRejectDomains: []string{"ads.example.com", "track.example.net"},
		ForceProxyDomains:  []string{"proxy.example.com"},
		ForceDirectDomains: []string{"proxy.example.com", "direct.example.com"},
	}
	ir.DNSRewriteEnabled = true
	ir.DNSRewrites = []schema.DNSRewriteRule{
		{ID: "r1", Domain: "nas.lan", Type: schema.DNSRewriteTypeA, Target: "192.168.50.10", Enabled: true},
		{ID: "r2", Domain: "off.lan", Type: schema.DNSRewriteTypeA, Target: "192.168.50.11", Enabled: false},
	}
	ir.Rules = append(ir.Rules,
		schema.Rule{Type: "domain", Value: "exact.example.com", Target: "CustomGroup"},
		schema.Rule{Type: "domain_suffix", Value: "disabled.example.com", Target: "DisabledGroup"},
		schema.Rule{Type: "DOMAIN-KEYWORD", Value: "rejectme", Target: "REJECT"},
		schema.Rule{Type: "src_ip_cidr", Value: "198.51.100.0/24", Target: "UnknownGroup"},
	)
	return ir
}

func assertRouteRuleFields(t *testing.T, rules []any, want map[string]any) {
	t.Helper()
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		matched := true
		for key, value := range want {
			if !reflect.DeepEqual(rule[key], value) {
				matched = false
				break
			}
		}
		if matched {
			return
		}
	}
	t.Fatalf("no route rule matching %#v", want)
}

func TestBuildersConsumeSharedPolicyCharacterization(t *testing.T) {
	ir := policyCharacterizationIR()
	slot := &SlotCompileOptions{Enabled: true, SlotName: "b", TunInterface: "cubex-tun-b", TunIPv4: "172.19.1.1/30", DNSPort: 15302, MixedPort: 17892, ClashAPIPort: 19092}
	for name, opts := range map[string]*SlotCompileOptions{"standard": nil, "slot": slot} {
		mihomo, err := BuildMihomoWithSlot(ir, opts)
		if err != nil {
			t.Fatalf("%s mihomo: %v", name, err)
		}
		var mihomoCfg map[string]any
		if err := yaml.Unmarshal(mihomo, &mihomoCfg); err != nil {
			t.Fatalf("%s mihomo yaml: %v", name, err)
		}
		var mihomoRules []string
		for _, raw := range mihomoCfg["rules"].([]any) {
			mihomoRules = append(mihomoRules, raw.(string))
		}
		for _, want := range []string{
			"DOMAIN-SUFFIX,ads.example.com,REJECT",
			"DOMAIN-SUFFIX,proxy.example.com,🌐 国外流量",
			"DOMAIN-SUFFIX,direct.example.com,DIRECT",
			"DOMAIN,exact.example.com,CustomGroup",
			"DOMAIN-SUFFIX,disabled.example.com,DIRECT",
			"DOMAIN-KEYWORD,rejectme,REJECT",
			"SRC-IP-CIDR,198.51.100.0/24,🌐 国外流量",
		} {
			found := false
			for _, rule := range mihomoRules {
				if rule == want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s mihomo rules missing %q", name, want)
			}
		}
		hosts, _ := mihomoCfg["hosts"].(map[string]any)
		if hosts["nas.lan"] != "192.168.50.10" {
			t.Fatalf("%s mihomo hosts = %v", name, hosts)
		}
		if _, exists := hosts["off.lan"]; exists {
			t.Fatalf("%s mihomo kept disabled DNS rewrite: %v", name, hosts)
		}

		singbox, err := BuildSingBoxWithResolvConfAndSlot(ir, "/etc/resolv.conf", nil, "", opts)
		if err != nil {
			t.Fatalf("%s singbox: %v", name, err)
		}
		var singboxCfg map[string]any
		if err := json.Unmarshal(singbox, &singboxCfg); err != nil {
			t.Fatalf("%s singbox json: %v", name, err)
		}
		singboxRules := singboxCfg["route"].(map[string]any)["rules"].([]any)
		assertRouteRuleFields(t, singboxRules, map[string]any{"action": "reject", "domain_suffix": []any{"ads.example.com", "track.example.net"}})
		assertRouteRuleFields(t, singboxRules, map[string]any{"outbound": "🌐 国外流量", "domain_suffix": []any{"proxy.example.com"}})
		assertRouteRuleFields(t, singboxRules, map[string]any{"outbound": "direct", "domain_suffix": []any{"direct.example.com"}})
		assertRouteRuleFields(t, singboxRules, map[string]any{"outbound": "CustomGroup", "domain": []any{"exact.example.com"}})
		assertRouteRuleFields(t, singboxRules, map[string]any{"outbound": "direct", "domain_suffix": []any{"disabled.example.com"}})
		assertRouteRuleFields(t, singboxRules, map[string]any{"action": "reject", "domain_keyword": []any{"rejectme"}})
		assertRouteRuleFields(t, singboxRules, map[string]any{"outbound": "🌐 国外流量", "source_ip_cidr": []any{"198.51.100.0/24"}})
		dnsRules := singboxCfg["dns"].(map[string]any)["rules"].([]any)
		assertRouteRuleFields(t, dnsRules, map[string]any{"action": "predefined", "domain": []any{"nas.lan"}})
		if strings.Contains(string(singbox), "off.lan") {
			t.Fatalf("%s singbox kept disabled DNS rewrite", name)
		}
	}
}
