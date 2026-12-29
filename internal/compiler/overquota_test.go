package compiler

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func overQuotaTestIR() *schema.ConfigIR {
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "over", Name: "Glados", Enabled: true, UsedBytes: 506 << 30, TotalBytes: 500 << 30},
		{ID: "disabled", Name: "DisabledSub", Enabled: false, UsedBytes: 10, TotalBytes: 500},
	}
	ir.Proxies = []schema.ProxyNode{
		{Name: "OverQuota-HK", Type: "trojan", Server: "203.0.113.60", Port: 443, Password: "pw", SubID: "over"},
		{Name: "OverQuota-JP", Type: "trojan", Server: "203.0.113.61", Port: 443, Password: "pw", SubID: "over"},
		{Name: "Disabled-Quota-Node", Type: "trojan", Server: "203.0.113.62", Port: 443, Password: "pw", SubID: "disabled"},
	}
	schema.SyncAllStrategyGroups(ir)
	return ir
}

func TestOverQuotaEnabledSubscriptionKeepsAllNodes(t *testing.T) {
	ir := overQuotaTestIR()

	mh, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo over-quota failed: %v", err)
	}
	sb, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox over-quota failed: %v", err)
	}
	mhPort, err := BuildMihomoPortable(ir, PortableCompileOptions{})
	if err != nil {
		t.Fatalf("BuildMihomoPortable over-quota failed: %v", err)
	}
	sbPort, err := BuildSingBoxPortable(ir, PortableCompileOptions{})
	if err != nil {
		t.Fatalf("BuildSingBoxPortable over-quota failed: %v", err)
	}

	outputs := []struct {
		name string
		data string
	}{
		{"mihomo", string(mh)},
		{"singbox", string(sb)},
		{"mihomo-portable", string(mhPort)},
		{"singbox-portable", string(sbPort)},
	}
	for _, out := range outputs {
		for _, node := range []string{"OverQuota-HK", "OverQuota-JP"} {
			if !strings.Contains(out.data, node) {
				t.Fatalf("%s output missing over-quota enabled node %q", out.name, node)
			}
		}
		if strings.Contains(out.data, "Disabled-Quota-Node") {
			t.Fatalf("%s output leaked disabled subscription node", out.name)
		}
	}

	usable, _ := CountPortableFilteredProxies(ir)
	if usable != 2 {
		t.Fatalf("expected 2 portable usable over-quota nodes, got %d", usable)
	}
}

func TestPropertyOverQuotaNeverDropsEnabledNodes(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	for iter := 0; iter < 20; iter++ {
		ir := schema.NewDefaultIR()
		var enabledTokens []string
		var subs []schema.Subscription
		var proxies []schema.ProxyNode
		nSubs := 1 + rng.Intn(3)
		for s := 0; s < nSubs; s++ {
			subID := fmt.Sprintf("sub-%d", s)
			name := fmt.Sprintf("OverSub%d", s)
			total := 1 + rng.Int63n(500<<30)
			used := total + rng.Int63n(50<<30)
			subs = append(subs, schema.Subscription{ID: subID, Name: name, Enabled: true, UsedBytes: used, TotalBytes: total})
			nNodes := 1 + rng.Intn(4)
			for n := 0; n < nNodes; n++ {
				token := fmt.Sprintf("Q%02dS%02dN%02d", iter, s, n)
				enabledTokens = append(enabledTokens, token)
				proxies = append(proxies, schema.ProxyNode{
					Name: token, Type: "trojan",
					Server: fmt.Sprintf("203.0.113.%d", 1+(s*5+n)%200), Port: 443, Password: "pw", SubID: subID,
				})
			}
		}
		disabledToken := fmt.Sprintf("Q%02dDisabled", iter)
		subs = append(subs, schema.Subscription{ID: "off", Name: "OffSub", Enabled: false, UsedBytes: 1 << 40, TotalBytes: 1})
		proxies = append(proxies, schema.ProxyNode{Name: disabledToken, Type: "trojan", Server: "203.0.113.250", Port: 443, Password: "pw", SubID: "off"})
		ir.Subscriptions = subs
		ir.Proxies = proxies
		schema.SyncAllStrategyGroups(ir)

		mh, err := BuildMihomo(ir)
		if err != nil {
			t.Fatalf("iter %d: BuildMihomo: %v", iter, err)
		}
		sb, err := BuildSingBox(ir)
		if err != nil {
			t.Fatalf("iter %d: BuildSingBox: %v", iter, err)
		}
		mhPort, err := BuildMihomoPortable(ir, PortableCompileOptions{})
		if err != nil {
			t.Fatalf("iter %d: BuildMihomoPortable: %v", iter, err)
		}
		sbPort, err := BuildSingBoxPortable(ir, PortableCompileOptions{})
		if err != nil {
			t.Fatalf("iter %d: BuildSingBoxPortable: %v", iter, err)
		}
		for outName, data := range map[string]string{
			"mihomo": string(mh), "singbox": string(sb),
			"mihomo-portable": string(mhPort), "singbox-portable": string(sbPort),
		} {
			for _, token := range enabledTokens {
				if !strings.Contains(data, token) {
					t.Fatalf("iter %d: %s missing enabled over-quota node %s", iter, outName, token)
				}
			}
			if strings.Contains(data, disabledToken) {
				t.Fatalf("iter %d: %s leaked disabled node %s", iter, outName, disabledToken)
			}
		}
		usable, _ := CountPortableFilteredProxies(ir)
		if usable != len(enabledTokens) {
			t.Fatalf("iter %d: usable=%d want %d", iter, usable, len(enabledTokens))
		}
	}
}
