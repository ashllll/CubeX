package compiler

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func TestPropertyForeignSTUNUsesFakeIPDomesticDirect(t *testing.T) {
	ir := schema.NewDefaultIR()
	pol := ResolveDomainDNSPolicy(ir, true)
	domestic := map[string]bool{"stun.qq.com": false, "stun.miwifi.com": false, "stun.bilibili.com": false, "stun.163.com": false}
	for _, s := range pol.SingboxDirectSuffixes {
		if _, ok := domestic[s]; ok {
			domestic[s] = true
		}
	}
	for name, ok := range domestic {
		if !ok {
			t.Fatalf("domestic STUN %s must stay direct", name)
		}
	}
	for _, s := range pol.SingboxDirectSuffixes {
		low := strings.ToLower(s)
		if strings.Contains(low, "stun") || strings.Contains(low, "turn") {
			if _, ok := domestic[low]; !ok {
				t.Fatalf("unexpected STUN/TURN direct suffix: %s", s)
			}
		}
	}
	for _, r := range pol.SingboxDirectRegexes {
		low := strings.ToLower(r)
		if strings.Contains(low, "stun") || strings.Contains(low, "turn") {
			t.Fatalf("broad STUN/TURN direct regex must be absent: %s", r)
		}
	}

	mh, err := BuildMihomo(ir)
	if err != nil {
		t.Fatal(err)
	}
	var mm map[string]any
	if err := yaml.Unmarshal(mh, &mm); err != nil {
		t.Fatal(err)
	}
	filters, _ := mm["dns"].(map[string]any)["fake-ip-filter"].([]any)
	for _, raw := range filters {
		s, _ := raw.(string)
		if strings.Contains(s, "stun.*") || strings.Contains(s, "turn.*") || s == "DOMAIN,stun.l.google.com,real-ip" || s == "DOMAIN,stun.cloudflare.com,real-ip" {
			t.Fatalf("foreign/broad STUN real-ip rule must be absent in Mihomo: %s", s)
		}
	}
	sb, err := BuildSingBox(ir)
	if err != nil {
		t.Fatal(err)
	}
	var sm map[string]any
	if err := json.Unmarshal(sb, &sm); err != nil {
		t.Fatal(err)
	}
	rules, _ := sm["dns"].(map[string]any)["rules"].([]any)
	blob, _ := json.Marshal(rules)
	if strings.Contains(string(blob), `"stun.l.google.com"`) || strings.Contains(string(blob), `"stun.cloudflare.com"`) || strings.Contains(string(blob), "stun.*") {
		t.Fatalf("foreign STUN leaked into direct DNS rule: %s", string(blob))
	}
	// Randomized foreign STUN names must never be classified direct.
	rng := rand.New(rand.NewSource(20261215))
	for i := 0; i < 200; i++ {
		host := fmt.Sprintf("stun.%s.example", strings.Repeat("a", 1+rng.Intn(6)))
		for _, suffix := range pol.SingboxDirectSuffixes {
			if strings.HasSuffix(host, "."+strings.TrimPrefix(suffix, ".")) || host == suffix {
				t.Fatalf("foreign STUN %s classified direct by %s", host, suffix)
			}
		}
	}
}
