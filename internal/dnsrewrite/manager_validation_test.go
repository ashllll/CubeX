package dnsrewrite

import (
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestDNSRewriteValidationAndAAAAAutoDetect(t *testing.T) {
	mgr := NewManager(t.TempDir())

	// Auto-detect IPv4 -> A
	v4Rule, err := mgr.AddRule("v4.example.test", "", "192.0.2.40", "auto v4")
	if err != nil {
		t.Fatalf("AddRule auto v4 failed: %v", err)
	}
	if v4Rule.Type != schema.DNSRewriteTypeA {
		t.Fatalf("auto v4 type = %q, want %q", v4Rule.Type, schema.DNSRewriteTypeA)
	}

	// Auto-detect IPv6 -> AAAA
	v6Rule, err := mgr.AddRule("v6.example.test", "", "2001:db8::40", "auto v6")
	if err != nil {
		t.Fatalf("AddRule auto v6 failed: %v", err)
	}
	if v6Rule.Type != schema.DNSRewriteTypeAAAA {
		t.Fatalf("auto v6 type = %q, want %q", v6Rule.Type, schema.DNSRewriteTypeAAAA)
	}

	// Auto-detect hostname -> CNAME
	cnRule, err := mgr.AddRule("alias.example.test", "", "target.example.test", "auto cname")
	if err != nil {
		t.Fatalf("AddRule auto cname failed: %v", err)
	}
	if cnRule.Type != schema.DNSRewriteTypeCNAME {
		t.Fatalf("auto cname type = %q, want %q", cnRule.Type, schema.DNSRewriteTypeCNAME)
	}

	// Reject mismatched IP families and unsupported types
	invalidCases := []struct {
		domain string
		rType  schema.DNSRewriteType
		target string
	}{
		{"bad-a-v6.example.test", schema.DNSRewriteTypeA, "2001:db8::1"},
		{"bad-a-host.example.test", schema.DNSRewriteTypeA, "not-an-ip.example.test"},
		{"bad-aaaa-v4.example.test", schema.DNSRewriteTypeAAAA, "198.51.100.1"},
		{"bad-aaaa-host.example.test", schema.DNSRewriteTypeAAAA, "not-an-ip.example.test"},
		{"bad-type.example.test", schema.DNSRewriteType("TXT"), "hello"},
	}
	for _, tc := range invalidCases {
		if _, err := mgr.AddRule(tc.domain, tc.rType, tc.target, ""); err == nil {
			t.Errorf("AddRule(%q, %q, %q) expected validation error, got nil", tc.domain, tc.rType, tc.target)
		}
	}

	// UpdateRule also validates A/AAAA strictly
	if err := mgr.UpdateRule(v4Rule.ID, v4Rule.Domain, schema.DNSRewriteTypeA, "2001:db8::99", "bad", true); err == nil {
		t.Fatalf("UpdateRule accepted IPv6 target for A record")
	}
	if err := mgr.UpdateRule(v6Rule.ID, v6Rule.Domain, schema.DNSRewriteTypeAAAA, "192.0.2.99", "bad", true); err == nil {
		t.Fatalf("UpdateRule accepted IPv4 target for AAAA record")
	}
	if err := mgr.UpdateRule(v6Rule.ID, v6Rule.Domain, "", "203.0.113.5", "switch to v4", true); err != nil {
		t.Fatalf("UpdateRule auto-detect v4 failed: %v", err)
	}
	updated := false
	for _, r := range mgr.GetAllRules() {
		if r.ID == v6Rule.ID && r.Type == schema.DNSRewriteTypeA && r.Target == "203.0.113.5" {
			updated = true
		}
	}
	if !updated {
		t.Fatalf("expected updated rule to switch type to A with target 203.0.113.5")
	}
}
