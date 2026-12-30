package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func TestPartition3_QUICPolicyNoIndex0OverrideAndICMPDefault(t *testing.T) {
	for _, mode := range []string{"block", "smart"} {
		ir := newTestCompilerIR(false)
		ir.Network.QUICPolicy = mode
		ir.AdBlockEnabled = true
		ir.DevicePolicies = []schema.DevicePolicy{
			{IP: "192.0.2.50", Mode: "bypass"},
		}
		ir.UserOverrides = &schema.UserOverrideRules{
			ForceDirectDomains: []string{"direct-quic.example.com"},
		}

		mhRaw, err := BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo(%s): %v", mode, err)
		}
		_, mhRules := decodeMihomoRules(t, mhRaw)
		if strings.Contains(mhRules[0], "REJECT") {
			t.Fatalf("Mihomo(%s) must not prepend unconditional QUIC REJECT at index 0: %s", mode, mhRules[0])
		}
		if mode == "block" {
			idxDirect := ruleIndex(mhRules, "DOMAIN-SUFFIX,direct-quic.example.com,DIRECT")
			idxBypass := ruleIndex(mhRules, "SRC-IP-CIDR,192.0.2.50/32,DIRECT")
			idxReject := ruleIndex(mhRules, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443)))),REJECT")
			if idxDirect < 0 || idxBypass < 0 || idxReject < 0 {
				t.Fatalf("Mihomo(block) missing expected rules: direct=%d bypass=%d reject=%d", idxDirect, idxBypass, idxReject)
			}
			if idxReject <= idxDirect || idxReject <= idxBypass {
				t.Fatalf("Mihomo(block) QUIC REJECT (%d) must sit below ForceDirectDomains (%d) and bypass (%d)", idxReject, idxDirect, idxBypass)
			}
		}

		sbRaw, err := BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox(%s): %v", mode, err)
		}
		var sbCfg struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
			t.Fatalf("unmarshal sing-box(%s): %v", mode, err)
		}
		if sbCfg.Route.Rules[0]["action"] != "sniff" {
			t.Fatalf("sing-box(%s) route.rules[0] must be sniff, got %+v", mode, sbCfg.Route.Rules[0])
		}
		foundQUICReject := false
		for i, r := range sbCfg.Route.Rules {
			if r["action"] == "reject" {
				if nets, ok := r["network"].([]any); ok && len(nets) == 1 && nets[0] == "udp" {
					foundQUICReject = true
					if r["method"] != "default" {
						t.Fatalf("sing-box(%s) QUIC reject rule at %d must use method=default, got %+v", mode, i, r)
					}
					if i == 0 {
						t.Fatalf("sing-box(%s) QUIC reject rule must not sit at index 0", mode)
					}
				}
			}
		}
		if !foundQUICReject {
			t.Fatalf("sing-box(%s) missing UDP QUIC reject rule", mode)
		}
	}
}

func TestPartition3_DisabledSubscriptionUnifiedPredicate(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "sub-disabled", Name: "DisabledSub", Enabled: false},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "[DisabledSub] Node-1", Type: "trojan", Server: "198.51.100.10", Port: 443, Password: "pw", SubID: "sub-disabled"},
		{Name: "[DisabledSub] Node-NoSubID", Type: "trojan", Server: "198.51.100.11", Port: 443, Password: "pw"},
	}
	policy, err := CompilePolicy(ir, nil, PolicyOptions{})
	if err != nil {
		t.Fatalf("CompilePolicy: %v", err)
	}
	if policy.HasUsableProxies || policy.HasProxyPath {
		t.Fatalf("expected HasUsableProxies=false and HasProxyPath=false when all subs disabled, got usable=%v path=%v", policy.HasUsableProxies, policy.HasProxyPath)
	}

	filtered, removed := FilterProxiesForPortableWithSubs(ir.Proxies, ir.Subscriptions)
	if len(filtered) != 0 || !removed["[DisabledSub] Node-1"] || !removed["[DisabledSub] Node-NoSubID"] {
		t.Fatalf("FilterProxiesForPortableWithSubs leaked disabled-sub nodes: filtered=%+v removed=%+v", filtered, removed)
	}

	mhRaw, err := BuildMihomoWithSlot(ir, nil)
	if err != nil {
		t.Fatalf("BuildMihomoWithSlot: %v", err)
	}
	if strings.Contains(string(mhRaw), "https://1.1.1.1/dns-query") {
		t.Fatalf("Mihomo must not route DoH 1.1.1.1 when all subscriptions are disabled")
	}
	sbRaw, err := BuildSingBoxWithSlot(ir, nil)
	if err != nil {
		t.Fatalf("BuildSingBoxWithSlot: %v", err)
	}
	if strings.Contains(string(sbRaw), `"server": "1.1.1.1"`) && strings.Contains(string(sbRaw), `"tag": "dns-remote"`) {
		var sbCfg struct {
			DNS struct {
				Servers []map[string]any `json:"servers"`
			} `json:"dns"`
		}
		_ = json.Unmarshal(sbRaw, &sbCfg)
		for _, srv := range sbCfg.DNS.Servers {
			if srv["tag"] == "dns-remote" && srv["server"] == "1.1.1.1" {
				t.Fatalf("sing-box dns-remote must not use overseas 1.1.1.1 when all subscriptions are disabled: %+v", srv)
			}
		}
	}
}

func TestPartition3_SingboxSixLayerHierarchyAndDisabledGroups(t *testing.T) {
	ir := newTestCompilerIR(false)
	ir.Groups = append(ir.Groups,
		schema.StrategyGroup{Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT"}, Now: "DIRECT"},
		schema.StrategyGroup{Name: "YouTube", Type: "select", Disabled: true, Proxies: []string{"Node-A"}, Now: "Node-A"},
		schema.StrategyGroup{Name: "Telegram", Type: "select", Proxies: []string{"Node-A"}, Now: "Node-A"},
		schema.StrategyGroup{Name: "Apple 服务", Type: "select", Disabled: true, Proxies: []string{"DIRECT"}, Now: "DIRECT"},
		schema.StrategyGroup{Name: "DisabledFG", Type: "select", Disabled: true, Proxies: []string{"Node-A"}, Now: "Node-A"},
	)
	ir.Proxies = append(ir.Proxies, schema.ProxyNode{
		Name: "Domain-Node", Type: "trojan", Server: "proxy-host.example.org", Port: 443, Password: "pw",
	})
	ir.DevicePolicies = []schema.DevicePolicy{
		{IP: "192.0.2.10", Mode: "bypass"},
		{IP: "192.0.2.20", Mode: "block"},
	}
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceDirectDomains: []string{"cloudflare.com", "google.com"},
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "disabled-fg.example.com", Group: "DisabledFG"},
		},
	}

	// Verify selectForeignGroup skips disabled groups & 🎯 国内流量
	if got := selectForeignGroup([]schema.StrategyGroup{
		{Name: "🌐 国外流量", Disabled: true},
		{Name: "🎯 国内流量"},
		{Name: "CustomForeign"},
	}); got != "CustomForeign" {
		t.Fatalf("selectForeignGroup = %q, want CustomForeign", got)
	}

	sbRaw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox: %v", err)
	}
	var sbCfg struct {
		DNS struct {
			Rules []map[string]any `json:"rules"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
		t.Fatalf("unmarshal sing-box: %v", err)
	}

	// User overrides in DNS rules must precede hardcoded google.com/cloudflare.com Fake-IP rule
	idxOverrideDirect, idxHardcodedFakeIP := -1, -1
	for i, r := range sbCfg.DNS.Rules {
		ds, _ := r["domain_suffix"].([]any)
		hasCF := false
		for _, v := range ds {
			if v == "cloudflare.com" {
				hasCF = true
			}
		}
		if hasCF && r["server"] == "dns-direct" && idxOverrideDirect < 0 {
			idxOverrideDirect = i
		}
		if hasCF && r["server"] == "dns-fakeip" && idxHardcodedFakeIP < 0 {
			idxHardcodedFakeIP = i
		}
	}
	if idxOverrideDirect < 0 || idxHardcodedFakeIP < 0 || idxOverrideDirect >= idxHardcodedFakeIP {
		t.Fatalf("sing-box DNS user override (%d) must precede hardcoded overseas rule (%d)", idxOverrideDirect, idxHardcodedFakeIP)
	}

	findRoute := func(pred func(map[string]any) bool) int {
		for i, r := range sbCfg.Route.Rules {
			if pred(r) {
				return i
			}
		}
		return -1
	}
	idxSniff := findRoute(func(r map[string]any) bool { return r["action"] == "sniff" })
	idxPrivate := findRoute(func(r map[string]any) bool { return r["ip_is_private"] == true })
	idxNodeLoop := findRoute(func(r map[string]any) bool {
		ds, _ := r["domain"].([]any)
		for _, v := range ds {
			if v == "proxy-host.example.org" {
				return true
			}
		}
		return false
	})
	idxOverride := findRoute(func(r map[string]any) bool {
		ds, _ := r["domain_suffix"].([]any)
		return len(ds) == 1 && ds[0] == "cloudflare.com" && r["outbound"] == "direct"
	})
	idxAds := findRoute(func(r map[string]any) bool {
		rs, _ := r["rule_set"].([]any)
		return len(rs) == 1 && rs[0] == "217heidai-ads"
	})
	idxBypass := findRoute(func(r map[string]any) bool {
		ips, _ := r["source_ip_cidr"].([]any)
		return len(ips) == 1 && ips[0] == "192.0.2.10/32" && r["outbound"] == "direct"
	})
	idxBlock := findRoute(func(r map[string]any) bool {
		ips, _ := r["source_ip_cidr"].([]any)
		return len(ips) == 1 && ips[0] == "192.0.2.20/32" && r["action"] == "reject"
	})
	idxCN := findRoute(func(r map[string]any) bool {
		rs, _ := r["rule_set"].([]any)
		return len(rs) == 1 && rs[0] == "geosite-cn"
	})
	idxGemini := findRoute(func(r map[string]any) bool { return r["outbound"] == "Gemini & Antigravity" })
	idxMS := findRoute(func(r map[string]any) bool { return r["outbound"] == "Microsoft" })

	if !(idxSniff < idxPrivate && idxPrivate < idxNodeLoop && idxNodeLoop < idxOverride &&
		idxOverride < idxAds && idxAds < idxBypass && idxBypass < idxBlock &&
		idxBlock < idxCN && idxCN < idxGemini && idxGemini < idxMS) {
		t.Fatalf("sing-box 6-layer order violated: sniff=%d private=%d node=%d override=%d ads=%d bypass=%d block=%d cn=%d gemini=%d ms=%d",
			idxSniff, idxPrivate, idxNodeLoop, idxOverride, idxAds, idxBypass, idxBlock, idxCN, idxGemini, idxMS)
	}

	// Disabled groups must NOT receive routing rules in either sing-box or Mihomo
	for _, r := range sbCfg.Route.Rules {
		if ob, _ := r["outbound"].(string); ob == "YouTube" || ob == "Apple 服务" || ob == "DisabledFG" {
			t.Fatalf("sing-box emitted rule targeting disabled group %q: %+v", ob, r)
		}
		if doms, ok := r["domain"].([]any); ok {
			for _, d := range doms {
				if d == "disabled-fg.example.com" {
					t.Fatalf("sing-box emitted ForceGroupRule for disabled group: %+v", r)
				}
			}
		}
	}

	mhRaw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo: %v", err)
	}
	_, mhRules := decodeMihomoRules(t, mhRaw)
	for _, r := range mhRules {
		if strings.HasSuffix(r, ",YouTube") || strings.HasSuffix(r, ",Apple 服务") || strings.HasSuffix(r, ",DisabledFG") || strings.Contains(r, "disabled-fg.example.com") {
			t.Fatalf("Mihomo emitted rule targeting disabled group: %s", r)
		}
	}
}

func TestPartition3_DisableFakeIPAndMakeSingboxDNSServerAndRewrites(t *testing.T) {
	// 1. makeSingboxDNSServer parsing edge cases
	sQUIC := makeSingboxDNSServer("d1", "QUIC://[2001:db8::53]#DIRECT", "direct")
	if sQUIC["type"] != "quic" || sQUIC["server"] != "2001:db8::53" || sQUIC["server_port"] != 853 {
		t.Fatalf("unexpected quic server: %+v", sQUIC)
	}
	sH3 := makeSingboxDNSServer("d2", "H3://dns.example.com/dns-query#Proxy&disable-qtype-65=true", "Proxy")
	if sH3["type"] != "h3" || sH3["server"] != "dns.example.com" || sH3["server_port"] != 443 || sH3["path"] != "/dns-query" {
		t.Fatalf("unexpected h3 server: %+v", sH3)
	}
	sV6 := makeSingboxDNSServer("d3", "[2001:db8::10]#frag", "direct")
	if sV6["type"] != "udp" || sV6["server"] != "2001:db8::10" || sV6["server_port"] != 53 {
		t.Fatalf("unexpected bare IPv6 server: %+v", sV6)
	}

	// 2. EnableFakeIP = false + AAAA + .cn -> non-.cn CNAME rewrite
	ir := newTestCompilerIR(false)
	ir.DNS.EnableFakeIP = false
	ir.DNSRewriteEnabled = true
	ir.DNSRewrites = []schema.DNSRewriteRule{
		{ID: "r1", Domain: "services.googleapis.cn", Type: schema.DNSRewriteTypeCNAME, Target: "services.googleapis.com", Enabled: true},
		{ID: "r2", Domain: "nas6.lan", Type: schema.DNSRewriteTypeAAAA, Target: "2001:db8::50", Enabled: true},
		{ID: "r3", Domain: "bad-v4.lan", Type: schema.DNSRewriteTypeA, Target: "2001:db8::51", Enabled: true},
	}

	mhRaw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo(!EnableFakeIP): %v", err)
	}
	var mhCfg struct {
		DNS   map[string]any `yaml:"dns"`
		Hosts map[string]any `yaml:"hosts"`
	}
	if err := yaml.Unmarshal(mhRaw, &mhCfg); err != nil {
		t.Fatal(err)
	}
	if mhCfg.DNS["enhanced-mode"] != "normal" {
		t.Fatalf("Mihomo enhanced-mode = %v, want normal", mhCfg.DNS["enhanced-mode"])
	}
	for _, forbidden := range []string{"fake-ip-range", "fake-ip-filter", "fake-ip-filter-mode", "fake-ip-ttl"} {
		if _, exists := mhCfg.DNS[forbidden]; exists {
			t.Fatalf("Mihomo must omit %q when EnableFakeIP=false", forbidden)
		}
	}
	if mhCfg.Hosts["nas6.lan"] != "2001:db8::50" {
		t.Fatalf("Mihomo hosts missing AAAA nas6.lan: %+v", mhCfg.Hosts)
	}
	if _, exists := mhCfg.Hosts["bad-v4.lan"]; exists {
		t.Fatalf("Mihomo hosts leaked invalid A record bad-v4.lan: %+v", mhCfg.Hosts)
	}

	sbRaw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox(!EnableFakeIP): %v", err)
	}
	var sbCfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Rules   []map[string]any `json:"rules"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
		t.Fatal(err)
	}
	for _, srv := range sbCfg.DNS.Servers {
		if srv["tag"] == "dns-fakeip" || srv["type"] == "fakeip" {
			t.Fatalf("sing-box must not register dns-fakeip when EnableFakeIP=false: %+v", srv)
		}
	}
	foundAAAA, foundCNAMERemote := false, false
	for _, r := range sbCfg.DNS.Rules {
		if r["server"] == "dns-fakeip" {
			t.Fatalf("sing-box must not emit dns-fakeip rule when EnableFakeIP=false: %+v", r)
		}
		if r["action"] == "predefined" {
			if ans, ok := r["answer"].([]any); ok {
				for _, a := range ans {
					if s, _ := a.(string); strings.Contains(s, "nas6.lan. 300 IN AAAA 2001:db8::50") {
						foundAAAA = true
					}
					if s, _ := a.(string); strings.Contains(s, "IN CNAME") {
						t.Fatalf("sing-box must not emit bare predefined CNAME RR: %s", s)
					}
					if s, _ := a.(string); strings.Contains(s, "bad-v4.lan") {
						t.Fatalf("sing-box leaked invalid A record: %s", s)
					}
				}
			}
		}
		if r["server"] == "dns-remote" {
			if doms, ok := r["domain"].([]any); ok {
				for _, d := range doms {
					if d == "services.googleapis.cn" {
						foundCNAMERemote = true
					}
				}
			}
		}
	}
	if !foundAAAA || !foundCNAMERemote {
		t.Fatalf("sing-box missing expected rules: foundAAAA=%v foundCNAMERemote=%v", foundAAAA, foundCNAMERemote)
	}

	// 3. With EnableFakeIP = true, Mihomo must exempt services.googleapis.cn from +.cn real-ip filter & direct DNS
	ir.DNS.EnableFakeIP = true
	pol := ResolveDomainDNSPolicy(ir, true)
	idxCNAMEFake := ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN,services.googleapis.cn,fake-ip")
	idxCNReal := ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,cn,real-ip")
	if idxCNAMEFake < 0 || idxCNReal < 0 || idxCNAMEFake >= idxCNReal {
		t.Fatalf("Mihomo Fake-IP filter must exempt services.googleapis.cn (%d) before +.cn (%d)", idxCNAMEFake, idxCNReal)
	}
}
