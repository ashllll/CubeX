package sub_test

import (
	"testing"

	"github.com/zyeyefyass/CubeX/internal/sub"
)

// Subscription updates must drop structurally invalid or notice entries before they
// reach the IR and the node count; previously they survived until compile time.
func TestParseSubscriptionDropsStructurallyInvalidNodes(t *testing.T) {
	payload := `
proxies:
  - name: "HK-01"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: ok
  - name: "DUP-A"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-128-gcm
    password: ok
  - name: "DUP-A"
    type: ss
    server: 198.51.100.12
    port: 8388
    cipher: aes-128-gcm
    password: ok
  - name: "ZERO-PORT"
    type: ss
    server: 198.51.100.13
    port: 0
    cipher: aes-128-gcm
    password: ok
  - name: "NO-SERVER"
    type: vmess
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
  - name: "SELF-LOOPBACK"
    type: socks5
    server: 127.0.0.1
    port: 7890
  - name: "BAD-HOST"
    type: vless
    server: "bad host"
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
  - name: "剩余流量：1023.5 GB"
    type: vmess
    server: 198.51.100.14
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
`
	nodes, err := sub.ParseSubscription([]byte(payload))
	if err != nil {
		t.Fatalf("ParseSubscription failed: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 clean nodes, got %d: %+v", len(nodes), nodes)
	}
	seen := map[string]bool{}
	for _, n := range nodes {
		seen[n.Name] = true
		if n.Server == "" || n.Port <= 0 || n.Server == "127.0.0.1" {
			t.Errorf("structurally invalid node survived: %+v", n)
		}
	}
	for _, want := range []string{"HK-01", "DUP-A", "DUP-A 2"} {
		if !seen[want] {
			t.Errorf("missing expected node %q, got %v", want, seen)
		}
	}
	for _, junk := range []string{"ZERO-PORT", "NO-SERVER", "SELF-LOOPBACK", "BAD-HOST", "剩余流量：1023.5 GB"} {
		if seen[junk] {
			t.Errorf("junk node %q was not dropped", junk)
		}
	}
}

func TestParseSubscriptionNoticeOnlyPayloadFails(t *testing.T) {
	payload := `
proxies:
  - name: "SELF-LOOPBACK"
    type: socks5
    server: 127.0.0.1
    port: 7890
  - name: "ZERO-PORT"
    type: ss
    server: 198.51.100.13
    port: 0
    cipher: aes-128-gcm
    password: ok
`
	if nodes, err := sub.ParseSubscription([]byte(payload)); err == nil {
		t.Fatalf("expected error for payload with no valid nodes, got %d nodes", len(nodes))
	}
}
