package netstack

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

func TestGenerateNFTablesScript_AtomicAndInetQualified(t *testing.T) {
	c := NewController(7893, 53, "cubex-tun")
	script := c.GenerateNFTablesScript()

	for _, want := range []string{
		"table inet cubex\ndelete table inet cubex",
		"flags interval\n        auto-merge",
		"chain dns_prerouting {",
		"type nat hook prerouting priority dstnat; policy accept;",
		"meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 redirect to :53",
		"meta l4proto { tcp, udp } th dport 53 return",
		"meta nfproto ipv4 meta l4proto tcp tproxy ip to :7893 meta mark set 0x2026 accept",
		"meta nfproto ipv4 meta l4proto udp tproxy ip to :7893 meta mark set 0x2026 accept",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected nftables script to contain %q, got:\n%s", want, script)
		}
	}
	for _, forbidden := range []string{
		"tproxy to :53",
		"redirect to :53 accept",
		"meta nfproto ipv4 tcp tproxy",
		"meta nfproto ipv4 udp tproxy",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("nftables script must not contain invalid statement %q:\n%s", forbidden, script)
		}
	}

	// Verify reserved_ip interval set has strictly disjoint CIDR prefixes (e.g. no 255.255.255.255/32 inside 240.0.0.0/4).
	cidrRe := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	matches := cidrRe.FindAllString(script, -1)
	if len(matches) < 8 {
		t.Fatalf("expected reserved_ip CIDRs in script, found %v", matches)
	}
	prefixes := make([]netip.Prefix, 0, len(matches))
	for _, raw := range matches {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			t.Fatalf("invalid CIDR %q in nftables script: %v", raw, err)
		}
		for _, prev := range prefixes {
			if prev.Overlaps(pfx) {
				t.Fatalf("overlapping interval CIDRs in reserved_ip (%s overlaps %s) rejected by nft -f", prev, pfx)
			}
		}
		prefixes = append(prefixes, pfx)
	}
}

func TestController_EmergencyBypassState(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	c := NewController(7893, 53, "cubex-tun")
	if err := c.EmergencyBypass(); err != nil {
		t.Fatalf("EmergencyBypass failed: %v", err)
	}
	st := c.GetStatus()
	if !st.EmergencyBypass || st.NFTablesActive {
		t.Fatalf("expected bypass active and nftables inactive, got %+v", st)
	}
}
