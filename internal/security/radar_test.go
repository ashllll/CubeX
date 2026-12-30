package security

import (
	"encoding/base64"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/webrtc"
)

func TestSecurityRadarAudit(t *testing.T) {
	ir := schema.NewDefaultIR()

	report := RunSecurityAudit(ir)
	if report == nil {
		t.Fatalf("expected non-nil report")
	}

	if len(report.Items) != 6 {
		t.Errorf("expected 6 security test items, got %d", len(report.Items))
	}

	if report.TotalScore <= 0 || report.TotalScore > 100 {
		t.Errorf("expected total score between 1 and 100, got %d", report.TotalScore)
	}

	if len(report.AuditLogs) == 0 {
		t.Errorf("expected audit logs to be populated")
	}
}

func TestAutoRemediateAll(t *testing.T) {
	origTargets := webrtc.DefaultSTUNTags
	webrtc.DefaultSTUNTags = nil
	defer func() { webrtc.DefaultSTUNTags = origTargets }()
	ir := schema.NewDefaultIR()
	ir.Network.IPv6 = true // artificially make it vulnerable

	res := AutoRemediateAll(ir)
	if !res.Success {
		t.Errorf("expected remediation to succeed")
	}

	if res.NewTotalScore != 100 {
		t.Errorf("expected new score 100, got %d", res.NewTotalScore)
	}

	if ir.Network.IPv6 != false {
		t.Errorf("expected IPv6 to be disabled after remediation")
	}

	if ir.Network.QUICPolicy != "smart" {
		t.Errorf("expected QUICPolicy=smart after remediation so both cores compile UDP 443/8443 degradation, got %q", ir.Network.QUICPolicy)
	}
	for _, r := range ir.Rules {
		if r.Type == "port" && r.Value == "443" {
			t.Errorf("unexpected uncompiled legacy port=443 rule left in ir.Rules after remediation: %+v", r)
		}
	}

	// Re-audit to verify 100% pass
	report := RunSecurityAudit(ir)
	if report.TotalScore != 100 {
		t.Errorf("expected 100 score after remediation, got %d", report.TotalScore)
	}
}

func makeTestSDNS(proto byte) string {
	return "sdns://" + base64.RawURLEncoding.EncodeToString([]byte{proto, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
}

func TestIsEncryptedDNSEndpoint(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"https://dns.example.com/dns-query", true},
		{"  HTTPS://cloudflare-dns.com/dns-query  ", true},
		{"tls://dns.example.com:853", true},
		{"quic://dns.example.com:853", true},
		{"h3://dns.example.com/dns-query", true},
		{makeTestSDNS(0x01), true},  // DNSCrypt
		{makeTestSDNS(0x02), true},  // DoH
		{makeTestSDNS(0x03), true},  // DoT
		{makeTestSDNS(0x04), true},  // DoQ
		{makeTestSDNS(0x05), true},  // ODoH
		{makeTestSDNS(0x00), false}, // Plain DNS stamp
		{"sdns://!!!invalid!!!", false},
		{"tcp://8.8.8.8", false},
		{"TCP://1.1.1.1:53", false},
		{"udp://8.8.8.8", false},
		{"8.8.8.8", false},
		{"https://", false},
		{"https:///dns-query", false},
		{"tls://:853", false},
		{"https://#Proxy", false},
		{"https://dns.example.com/dns-query#Proxy", true},
		{"sdns://AQ", false},
		{"tls://", false},
		{"   ", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isEncryptedDNSEndpoint(tc.raw); got != tc.want {
			t.Errorf("isEncryptedDNSEndpoint(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestSecurityRadar_RejectsPlaintextTCPAndUDP(t *testing.T) {
	origTargets := webrtc.DefaultSTUNTags
	webrtc.DefaultSTUNTags = nil
	defer func() { webrtc.DefaultSTUNTags = origTargets }()

	ir := schema.NewDefaultIR()
	ir.Network.IPv6 = false
	ir.Network.QUICPolicy = "smart"
	ir.DNS.EnableFakeIP = true
	ir.DNS.RemoteDNS = []string{"tcp://8.8.8.8"}
	ir.DNS.FallbackDNS = []string{"tcp://8.8.8.8", "  HTTPS://cloudflare-dns.com/dns-query ", "h3://dns.example.com/dns-query"}

	report := RunSecurityAudit(ir)
	byID := make(map[string]SecurityTestItem, len(report.Items))
	for _, item := range report.Items {
		byID[item.ID] = item
	}
	if byID["apple_type65"].Status == StatusPass {
		t.Fatalf("expected apple_type65 to reject tcp://8.8.8.8, got %+v", byID["apple_type65"])
	}
	if byID["ecs_privacy"].Status == StatusPass {
		t.Fatalf("expected ecs_privacy to reject tcp://8.8.8.8, got %+v", byID["ecs_privacy"])
	}
	if byID["dns_fallback"].Status == StatusPass {
		t.Fatalf("expected dns_fallback to reject tcp://8.8.8.8, got %+v", byID["dns_fallback"])
	}

	res := AutoRemediateAll(ir)
	if len(ir.DNS.FallbackDNS) != 2 {
		t.Fatalf("expected remediation to keep only HTTPS and h3 fallback entries, got %+v", ir.DNS.FallbackDNS)
	}
	if res.NewTotalScore == 100 {
		t.Fatalf("expected score < 100 when RemoteDNS still has tcp://8.8.8.8, got %d", res.NewTotalScore)
	}
	post := RunSecurityAudit(ir)
	if post.CanAutoRemediate {
		t.Fatalf("expected CanAutoRemediate=false after all auto-remediable items are fixed and only user RemoteDNS remains plaintext")
	}
	for _, item := range post.Items {
		if item.ID == "dns_fallback" && item.Status != StatusPass {
			t.Fatalf("expected dns_fallback pass after stripping tcp:// fallback with trimmed HTTPS and h3, got %+v", item)
		}
	}
}
