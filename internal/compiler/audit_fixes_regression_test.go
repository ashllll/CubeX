package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func TestMediaPolicy_XboxAndUbisoftPrecedeMicrosoft(t *testing.T) {
	idxXbox, idxUbisoft, idxMS := -1, -1, -1
	for i, s := range builtinBizRules {
		switch s.slug {
		case "xbox":
			idxXbox = i
		case "ubisoft":
			idxUbisoft = i
		case "microsoft":
			idxMS = i
		case "onedrive":
			t.Fatalf("redundant onedrive entry should be removed from builtinBizRules")
		}
	}
	if idxXbox < 0 || idxUbisoft < 0 || idxMS < 0 {
		t.Fatalf("missing expected rules: xbox=%d ubisoft=%d microsoft=%d", idxXbox, idxUbisoft, idxMS)
	}
	if idxXbox >= idxMS || idxUbisoft >= idxMS {
		t.Fatalf("xbox (%d) and ubisoft (%d) must precede microsoft (%d)", idxXbox, idxUbisoft, idxMS)
	}
}

func TestDNSPolicy_SpecificityAndProxyNodeTargetParity(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-A", Type: "ss", Server: "node-a.example.com", Port: 443},
	}
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN-SUFFIX", Pattern: "example.com", Group: "DIRECT"},
			{Type: "DOMAIN-SUFFIX", Pattern: "node-only.example.org", Group: "Node-A"},
		},
		ForceProxyDomains:  []string{"a.example.com"},
		ForceDirectDomains: []string{"direct.example.net"},
	}
	ir.UserOverrides.ForceProxyDomains = append(ir.UserOverrides.ForceProxyDomains, "example.net")

	pol := ResolveDomainDNSPolicy(ir, true)

	foundProxySub := false
	for _, d := range pol.ForceProxyDomains {
		if d == "a.example.com" {
			foundProxySub = true
		}
	}
	if !foundProxySub {
		t.Fatalf("more specific ForceProxyDomains a.example.com was dropped by broader DIRECT example.com: %+v", pol.ForceProxyDomains)
	}
	foundDirectSub := false
	for _, d := range pol.ForceDirectDomains {
		if d == "direct.example.net" {
			foundDirectSub = true
		}
	}
	if !foundDirectSub {
		t.Fatalf("more specific ForceDirectDomains direct.example.net was dropped by broader PROXY example.net: %+v", pol.ForceDirectDomains)
	}
	foundNodeDNS := false
	for _, d := range pol.MihomoProxyNSPolicyDomains {
		if d == "+.node-only.example.org" {
			foundNodeDNS = true
		}
	}
	if !foundNodeDNS {
		t.Fatalf("ForceGroupRules targeting proxy node Node-A missing from MihomoProxyNSPolicyDomains: %+v", pol.MihomoProxyNSPolicyDomains)
	}
}

func TestSingBox_NoLegacyBlockOutboundAndConsumesForeignSRS(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-A", Type: "trojan", Server: "node-a.example.com", Port: 443, Password: "pw"},
	}
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceRejectDomains: []string{"ads.example.com"},
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN-SUFFIX", Pattern: "node-dns.example.org", Group: "Node-A"},
		},
	}
	raw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
		DNS       struct {
			Rules []map[string]any `json:"rules"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal sing-box config: %v", err)
	}
	for _, ob := range cfg.Outbounds {
		if ob["type"] == "block" {
			t.Fatalf("sing-box config must not emit deprecated block outbound: %+v", ob)
		}
	}
	foundRejectAction := false
	for _, r := range cfg.Route.Rules {
		if r["outbound"] == "block" || r["outbound"] == "REJECT" {
			t.Fatalf("sing-box route rule still uses legacy block outbound: %+v", r)
		}
		if r["action"] == "reject" {
			foundRejectAction = true
		}
	}
	if !foundRejectAction {
		t.Fatalf("expected action:reject rule for ForceRejectDomains")
	}
	foundNodeFakeIP := false
	for _, r := range cfg.DNS.Rules {
		if r["server"] == "dns-fakeip" {
			if ds, ok := r["domain_suffix"].([]any); ok {
				for _, v := range ds {
					if v == "node-dns.example.org" {
						foundNodeFakeIP = true
					}
				}
			}
		}
	}
	if !foundNodeFakeIP {
		t.Fatalf("expected sing-box DNS rule routing node-targeted ForceGroupRule to dns-fakeip")
	}
}

func TestUserOverrideCompilePatch_UsesActionReject(t *testing.T) {
	mgr := NewUserOverrideManager(t.TempDir())
	if err := mgr.UpdateSpec(UserOverrideSpec{
		ForceRejectDomains: []string{"bad.example.com"},
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN-SUFFIX", Pattern: "deny.example.com", Group: "REJECT"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	patch := mgr.CompilePatch("Proxy")
	for _, rule := range patch.SingBoxPrependRules {
		if _, hasOutbound := rule["outbound"]; hasOutbound {
			t.Fatalf("reject rule must not use deprecated outbound:block: %+v", rule)
		}
		if rule["action"] != "reject" {
			t.Fatalf("expected action:reject, got %+v", rule)
		}
	}
}

func TestMihomo_BindsControllerToLoopbackWhenSecretSet(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Network.ClashAPIPort = 9090
	ir.Network.ClashSecret = "test-secret"
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-A", Type: "trojan", Server: "node-a.example.com", Port: 443, Password: "pw"},
	}
	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal mihomo yaml: %v", err)
	}
	ctrl, _ := cfg["external-controller"].(string)
	if !strings.HasPrefix(ctrl, "127.0.0.1:") {
		t.Fatalf("expected external-controller bound to 127.0.0.1 when clash_secret is set, got %q", ctrl)
	}
}

func TestSingBox_BindsControllerToLoopbackWhenSecretSet(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Network.ClashAPIPort = 9090
	ir.Network.ClashSecret = "test-secret"
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-A", Type: "trojan", Server: "node-a.example.com", Port: 443, Password: "pw"},
	}
	raw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var cfg struct {
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	if !strings.HasPrefix(cfg.Experimental.ClashAPI.ExternalController, "127.0.0.1:") {
		t.Fatalf("expected sing-box external_controller bound to 127.0.0.1 when clash_secret is set, got %q", cfg.Experimental.ClashAPI.ExternalController)
	}
}

func TestDualEngine_NeverExposeUnauthenticatedControllerAndHonorAllowLAN(t *testing.T) {
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "0")
	t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", "")
	ir := schema.NewDefaultIR()
	ir.Network.ClashAPIPort = 9090
	ir.Network.ClashSecret = ""
	ir.Network.AllowLAN = true
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-A", Type: "trojan", Server: "node-a.example.com", Port: 443, Password: "pw"},
	}

	mRaw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	var mCfg map[string]any
	if err := yaml.Unmarshal(mRaw, &mCfg); err != nil {
		t.Fatalf("unmarshal mihomo yaml: %v", err)
	}
	if ctrl, _ := mCfg["external-controller"].(string); !strings.HasPrefix(ctrl, "127.0.0.1:") {
		t.Fatalf("expected mihomo external-controller bound to 127.0.0.1 when secret empty, got %q", ctrl)
	}

	ir.Network.AllowLAN = false
	mRawNoLAN, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo(AllowLAN=false) failed: %v", err)
	}
	var mCfgNoLAN struct {
		AllowLAN bool `yaml:"allow-lan"`
		DNS      struct {
			Listen string `yaml:"listen"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(mRawNoLAN, &mCfgNoLAN); err != nil {
		t.Fatalf("unmarshal mihomo AllowLAN=false yaml: %v", err)
	}
	if mCfgNoLAN.AllowLAN || !strings.HasPrefix(mCfgNoLAN.DNS.Listen, "127.0.0.1:") {
		t.Fatalf("expected Mihomo allow-lan=false and dns.listen on 127.0.0.1 when AllowLAN=false, got allow-lan=%v listen=%q", mCfgNoLAN.AllowLAN, mCfgNoLAN.DNS.Listen)
	}

	sRaw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var sCfg struct {
		Inbounds []map[string]any `json:"inbounds"`
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(sRaw, &sCfg); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	if !strings.HasPrefix(sCfg.Experimental.ClashAPI.ExternalController, "127.0.0.1:") {
		t.Fatalf("expected sing-box external_controller bound to 127.0.0.1 when secret empty, got %q", sCfg.Experimental.ClashAPI.ExternalController)
	}
	for _, in := range sCfg.Inbounds {
		tag, _ := in["tag"].(string)
		if tag == "mixed-in" || tag == "dns-in" {
			if listen, _ := in["listen"].(string); listen != "127.0.0.1" {
				t.Fatalf("expected sing-box inbound %s bound to 127.0.0.1 when AllowLAN=false, got %q", tag, listen)
			}
		}
	}
}

func TestDualEngineRoutingSpecificityAndDisabledNodeExclusions(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "sub1", Name: "Sub1", Enabled: true, DisabledNodes: []string{"Disabled-By-Sub"}},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-Valid", Type: "trojan", Server: "valid.example.com", Port: 443, Password: "pw", SubID: "sub1"},
		{Name: "Node-Disabled", Type: "trojan", Server: "dis.example.com", Port: 443, Password: "pw", Disabled: true, SubID: "sub1"},
		{Name: "Disabled-By-Sub", Type: "trojan", Server: "dsub.example.com", Port: 443, Password: "pw", SubID: "sub1"},
		{Name: "剩余流量：100GB", Type: "trojan", Server: "info.example.com", Port: 443, Password: "pw", SubID: "sub1"},
	}
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceDirectDomains: []string{"example.com", "direct.example.net"},
		ForceProxyDomains:  []string{"a.example.com", "example.net"},
	}

	targets := collectEnabledRoutingTargets(ir)
	if _, ok := targets["Node-Valid"]; !ok {
		t.Fatalf("expected Node-Valid in DNS targets")
	}
	for _, excluded := range []string{"Node-Disabled", "Disabled-By-Sub", "剩余流量：100GB"} {
		if _, ok := targets[excluded]; ok {
			t.Fatalf("expected excluded node %q absent from DNS targets", excluded)
		}
	}

	// Mihomo routing order: a.example.com (PROXY) before example.com (DIRECT);
	// direct.example.net (DIRECT) before example.net (PROXY).
	mihomoRaw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	var mCfg struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(mihomoRaw, &mCfg); err != nil {
		t.Fatal(err)
	}
	idxOf := func(prefix string) int {
		for i, r := range mCfg.Rules {
			if strings.HasPrefix(r, prefix) {
				return i
			}
		}
		return -1
	}
	idxA := idxOf("DOMAIN-SUFFIX,a.example.com,")
	idxEx := idxOf("DOMAIN-SUFFIX,example.com,DIRECT")
	idxDNet := idxOf("DOMAIN-SUFFIX,direct.example.net,DIRECT")
	idxNet := idxOf("DOMAIN-SUFFIX,example.net,")
	if idxA < 0 || idxEx < 0 || idxA >= idxEx {
		t.Fatalf("Mihomo specificity broken: a.example.com(%d) must precede example.com(%d)", idxA, idxEx)
	}
	if idxDNet < 0 || idxNet < 0 || idxDNet >= idxNet {
		t.Fatalf("Mihomo specificity broken: direct.example.net(%d) must precede example.net(%d)", idxDNet, idxNet)
	}

	// sing-box routing order matches identically.
	sbRaw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var sbCfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(sbRaw, &sbCfg); err != nil {
		t.Fatal(err)
	}
	sbIdx := func(dom string, wantDirect bool) int {
		for i, r := range sbCfg.Route.Rules {
			ds, ok := r["domain_suffix"].([]any)
			if !ok || len(ds) != 1 || ds[0] != dom {
				continue
			}
			ob, _ := r["outbound"].(string)
			isDirect := ob == "direct"
			if isDirect == wantDirect {
				return i
			}
		}
		return -1
	}
	sA := sbIdx("a.example.com", false)
	sEx := sbIdx("example.com", true)
	sDNet := sbIdx("direct.example.net", true)
	sNet := sbIdx("example.net", false)
	if sA < 0 || sEx < 0 || sA >= sEx {
		t.Fatalf("sing-box specificity broken: a.example.com(%d) must precede example.com(%d)", sA, sEx)
	}
	if sDNet < 0 || sNet < 0 || sDNet >= sNet {
		t.Fatalf("sing-box specificity broken: direct.example.net(%d) must precede example.net(%d)", sDNet, sNet)
	}

	// Verify 5-way DNS & Fake-IP specificity parity: direct.example.net (real-ip / directDNS / dns-direct)
	// MUST precede example.net (fake-ip / fallbackDNS / dns-fakeip) in BOTH Mihomo and sing-box!
	var mDNSCheck struct {
		DNS struct {
			FakeIPFilter []string  `yaml:"fake-ip-filter"`
			NSPolicy     yaml.Node `yaml:"nameserver-policy"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(mihomoRaw, &mDNSCheck); err != nil {
		t.Fatal(err)
	}
	fIdx := func(rule string) int {
		for i, r := range mDNSCheck.DNS.FakeIPFilter {
			if strings.EqualFold(r, rule) {
				return i
			}
		}
		return -1
	}
	fDirect := fIdx("DOMAIN-SUFFIX,direct.example.net,real-ip")
	fProxy := fIdx("DOMAIN-SUFFIX,example.net,fake-ip")
	if fDirect < 0 || fProxy < 0 || fDirect >= fProxy {
		t.Fatalf("Mihomo fake-ip-filter specificity broken: direct.example.net(%d) must precede example.net(%d) in %v", fDirect, fProxy, mDNSCheck.DNS.FakeIPFilter[:min(10, len(mDNSCheck.DNS.FakeIPFilter))])
	}
	nsKeyIdx := func(wantKey string) int {
		for i := 0; i+1 < len(mDNSCheck.DNS.NSPolicy.Content); i += 2 {
			if mDNSCheck.DNS.NSPolicy.Content[i].Value == wantKey {
				return i / 2
			}
		}
		return -1
	}
	nsDirect := nsKeyIdx("+.direct.example.net")
	nsProxy := nsKeyIdx("+.example.net")
	if nsDirect < 0 || nsProxy < 0 || nsDirect >= nsProxy {
		t.Fatalf("Mihomo nameserver-policy specificity broken: +.direct.example.net(%d) must precede +.example.net(%d)", nsDirect, nsProxy)
	}

	var sbDNSCheck struct {
		DNS struct {
			Rules []map[string]any `json:"rules"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(sbRaw, &sbDNSCheck); err != nil {
		t.Fatal(err)
	}
	sbDNSIdx := func(dom, wantServer string) int {
		for i, r := range sbDNSCheck.DNS.Rules {
			if r["server"] != wantServer {
				continue
			}
			if ds, ok := r["domain_suffix"].([]any); ok {
				for _, v := range ds {
					if v == dom {
						return i
					}
				}
			}
		}
		return -1
	}
	sdDirect := sbDNSIdx("direct.example.net", "dns-direct")
	sdProxy := sbDNSIdx("example.net", "dns-fakeip")
	if sdDirect < 0 || sdProxy < 0 || sdDirect >= sdProxy {
		t.Fatalf("sing-box dns.rules specificity broken: direct.example.net@dns-direct(%d) must precede example.net@dns-fakeip(%d)", sdDirect, sdProxy)
	}
}
