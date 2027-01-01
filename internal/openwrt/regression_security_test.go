package openwrt

import (
	"os"
	"strings"
	"testing"
)

func TestBuildIPv6HardeningScript_OffloadExemptionAndScopedDNAT(t *testing.T) {
	script := buildIPv6HardeningScript()
	for _, want := range []string{
		"/usr/share/nftables.d/chain-pre/forward/10-cubex-offload-exempt.nft",
		`iifname { "${LAN_DEV}", "macvlan-shim" } ip daddr 198.18.0.0/15 counter accept`,
		`iifname { "${LAN_DEV}", "macvlan-shim" } ip saddr 198.18.0.0/15 counter accept`,
		"ip saddr != ${CUBEX_GW} meta l4proto { tcp, udp } th dport 53 counter dnat ip to ${CUBEX_GW}:53",
		"chain cubex_dns_hairpin {",
		`oifname \"${LAN_DEV}\" ip daddr ${CUBEX_GW} meta l4proto { tcp, udp } th dport 53 counter masquerade`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("hardening script missing %q", want)
		}
	}
	if strings.Contains(script, "counter return") {
		t.Fatalf("hardening script must never emit fw4 base-chain counter return:\n%s", script)
	}
	preserve := buildIPv6HardeningScriptFor(true)
	if !strings.Contains(preserve, "10-cubex-offload-exempt.nft") {
		t.Fatal("preserve script must still persist fw4 offload exemption")
	}
	for _, forbidden := range []string{"20-cubex-dns-intercept.nft", "dnat ip to", "th dport 53 counter", "cubex_dns_hairpin"} {
		if strings.Contains(preserve, forbidden) {
			t.Fatalf("preserve script must skip DNS intercept, found %q", forbidden)
		}
	}
}

func TestApplyBypassScopedDNATAndRemoveBypassCleanup(t *testing.T) {
	src, err := os.ReadFile("client.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"LAN_IP=$(uci -q get network.lan.ipaddr",
		"LAN_DEV=$(uci -q get network.lan.device",
		"if [ -n \"$LAN_IP\" ] && [ \"$LAN_IP\" != \"%[1]s\" ]; then",
		"uci set firewall.cubex_dnat.src_dip=\"$LAN_IP\"",
		"iptables -t nat -I PREROUTING 1 -i \"$LAN_DEV\" -d \"$LAN_IP\" -p tcp --dport 2026",
		"iptables -t nat -C POSTROUTING -o \"$LAN_DEV\" -p tcp -d %[1]s --dport 2026",
		"iptables -t nat -I POSTROUTING 1 -o \"$LAN_DEV\" -p tcp -d %[1]s --dport 2026",
		"iptables -I FORWARD 1 -i \"$LAN_DEV\" -p tcp -d %[1]s --dport 2026",
		"OLD_LAN_IP=$(uci -q get firewall.cubex_dnat.src_dip",
		"iptables -t nat -D PREROUTING -i \"$LAN_DEV\" -d \"$OLD_LAN_IP\" -p tcp --dport 2026",
		"iptables -t nat -D POSTROUTING -o \"$LAN_DEV\" -p tcp -d \"$OLD_CUBEX_IP\" --dport 2026",
		"/usr/share/nftables.d/chain-pre/forward/10-cubex-offload-exempt.nft",
		"uci set firewall.cubex_bypass.family='ipv4'",
		"uci set firewall.cubex_bypass.src='lan'",
		`nft insert rule inet fw4 forward iifname "$LAN_DEV" ip daddr 198.18.0.0/15 counter accept comment \"cubex_exempt\"`,
		`nft insert rule inet fw4 forward iifname "$LAN_DEV" ip saddr 198.18.0.0/15 counter accept comment \"cubex_exempt\"`,
		"nft delete chain inet fw4 cubex_dns_hairpin",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("client.go missing scoped DNAT/cleanup marker %q", want)
		}
	}
	for _, forbidden := range []string{
		"POSTROUTING -i ",
		"POSTROUTING 1 -i ",
		"firewall.cubex_bypass.src='*'",
		"counter return",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("client.go must not contain %q", forbidden)
		}
	}
}

func TestOpenWrtPortHandlingSkipsUbusOnSSHAndFallsBackTo22(t *testing.T) {
	src, err := os.ReadFile("client.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"if c.cfg.Port != 22 {",
		"c.cfg.Port != 80 && c.cfg.Port != 443 && c.cfg.Port != 8080 && c.cfg.Port != 8443",
		"if err != nil && sshPort != 22 {",
		"dialSSH(22)",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("client.go missing SSH port handling marker %q", want)
		}
	}
}

func TestPanelRedirectIsOnlyInstalledForLAN(t *testing.T) {
	raw, err := os.ReadFile("client.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(raw), "func (c *Client) ApplyBypass(")
	body, _, _ = strings.Cut(body, "ip rule del to 198.18.")
	if !ok || strings.Count(body, "uci set firewall.cubex_dnat=redirect") != 1 || !strings.Contains(body, "LAN_IP=$(uci") || !strings.Contains(body, "LAN_DEV=$(uci") {
		t.Fatal("missing LAN discovery or duplicate redirect")
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "iptables ") && strings.Contains(line, "--dport 2026") {
			if !strings.Contains(line, `"$LAN_DEV"`) || strings.Contains(line, "PREROUTING") && !strings.Contains(line, `-d "$LAN_IP"`) {
				t.Fatalf("unscoped panel rule: %s", line)
			}
		}
	}
}
