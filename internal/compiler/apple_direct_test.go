package compiler_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func TestAppleServiceDefaultsToDirectInBothEngines(t *testing.T) {
	for _, minimal := range []bool{false, true} {
		ir := schema.NewDefaultIR()
		ir.Meta.MinimalGroups = minimal
		ir.Proxies = append(ir.Proxies, schema.ProxyNode{
			Name: "🇯🇵 日本-01", Type: "ss", Server: "198.51.100.60", Port: 8388, SubID: "sub_test",
		})
		schema.SyncAllStrategyGroups(ir)

		if !minimal {
			var apple *schema.StrategyGroup
			for i := range ir.Groups {
				if ir.Groups[i].Name == "Apple 服务" {
					apple = &ir.Groups[i]
					break
				}
			}
			if apple == nil {
				t.Fatalf("Apple 服务 group missing")
			}
			if apple.Type != "select" || apple.Now != "DIRECT" {
				t.Fatalf("Apple 服务 must stay manual direct group, got %+v", *apple)
			}
		}

		mBytes, err := compiler.BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo(minimal=%v): %v", minimal, err)
		}
		var mCfg struct {
			ProxyGroups []struct {
				Name    string   `yaml:"name"`
				Type    string   `yaml:"type"`
				Proxies []string `yaml:"proxies"`
			} `yaml:"proxy-groups"`
			Rules []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(mBytes, &mCfg); err != nil {
			t.Fatalf("unmarshal mihomo: %v", err)
		}
		appleRuleFound := false
		foreignTargets := map[string]bool{"🌐 国外流量": true, "🐟 漏网之鱼": true, "🇯🇵 日本自动": true, "🇯🇵 日本-01": true}
		for _, rule := range mCfg.Rules {
			parts := strings.Split(rule, ",")
			target := parts[len(parts)-1]
			if target == "no-resolve" && len(parts) >= 2 {
				target = parts[len(parts)-2]
			}
			if strings.Contains(rule, "apple.com") || strings.Contains(rule, "icloud.com") {
				appleRuleFound = true
				if target != "DIRECT" && target != "Apple 服务" {
					t.Fatalf("mihomo apple rule routed to %q: %s", target, rule)
				}
				if foreignTargets[target] {
					t.Fatalf("mihomo apple rule routed to proxy target %q: %s", target, rule)
				}
			}
		}
		if !appleRuleFound {
			t.Fatalf("mihomo minimal=%v emitted no apple rules", minimal)
		}
		for _, g := range mCfg.ProxyGroups {
			if g.Name != "Apple 服务" {
				continue
			}
			if g.Type != "select" || len(g.Proxies) == 0 || g.Proxies[0] != "DIRECT" {
				t.Fatalf("mihomo Apple 服务 group must select DIRECT first, got %+v", g)
			}
		}

		sbBytes, err := compiler.BuildSingBox(ir)
		if err != nil {
			t.Fatalf("BuildSingBox(minimal=%v): %v", minimal, err)
		}
		var sbCfg struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Type      string   `json:"type"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(sbBytes, &sbCfg); err != nil {
			t.Fatalf("unmarshal sing-box: %v", err)
		}
		for _, ob := range sbCfg.Outbounds {
			if ob.Tag != "Apple 服务" {
				continue
			}
			if len(ob.Outbounds) == 0 || ob.Outbounds[0] != "DIRECT" {
				t.Fatalf("sing-box Apple 服务 must select DIRECT first, got %+v", ob)
			}
		}
		for _, rule := range sbCfg.Route.Rules {
			suffixes, _ := rule["domain_suffix"].([]any)
			matched := false
			for _, s := range suffixes {
				if str, ok := s.(string); ok && (str == "apple.com" || str == "icloud.com") {
					matched = true
				}
			}
			if !matched {
				continue
			}
			ob, _ := rule["outbound"].(string)
			if ob != "direct" && ob != "Apple 服务" {
				t.Fatalf("sing-box apple rule routed to %q: %+v", ob, rule)
			}
		}
	}
}
