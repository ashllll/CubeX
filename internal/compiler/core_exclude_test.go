package compiler_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func TestMinimalCoreExcludeKeywordsDualEngine(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Meta.MinimalGroups = true
	ir.Proxies = append(ir.Proxies,
		schema.ProxyNode{Name: "[glados] Fast-B2-1", Type: "anytls", Server: "198.51.100.1", Port: 443},
		schema.ProxyNode{Name: "[glados] Download-01", Type: "anytls", Server: "198.51.100.2", Port: 443},
		schema.ProxyNode{Name: "[STT] HY 日本-02", Type: "hysteria2", Server: "198.51.100.3", Port: 443},
	)
	ir.Groups = append(ir.Groups,
		schema.StrategyGroup{Name: "🌐 国外流量", Type: "urltest", ExcludeKeywords: []string{"Download"}, Interval: 120},
		schema.StrategyGroup{
			Name: "🧚 下载-Glados", Type: "urltest", IsCustom: true, Category: "business",
			FilterKeywords: []string{"[glados]", "Download"}, FilterLogic: "AND", Interval: 120,
		},
	)
	schema.SyncAllStrategyGroups(ir)

	for _, name := range []string{"🌐 国外流量", "🧚 下载-Glados"} {
		g := findGroup(ir.Groups, name)
		if g == nil {
			t.Fatalf("missing group %s", name)
		}
		if name == "🌐 国外流量" {
			if len(g.Proxies) != 2 || containsString(g.Proxies, "[glados] Download-01") {
				t.Fatalf("core group must exclude Download node, got %v", g.Proxies)
			}
		} else if len(g.Proxies) != 1 || g.Proxies[0] != "[glados] Download-01" {
			t.Fatalf("dedicated download group must keep Download node, got %v", g.Proxies)
		}
	}

	mBytes, err := compiler.BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo: %v", err)
	}
	var mCfg struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(mBytes, &mCfg); err != nil {
		t.Fatalf("unmarshal mihomo: %v", err)
	}
	checkGroups := func(label string, got map[string][]string) {
		t.Helper()
		if containsString(got["🌐 国外流量"], "[glados] Download-01") || len(got["🌐 国外流量"]) != 2 {
			t.Fatalf("%s core group got %v", label, got["🌐 国外流量"])
		}
		if len(got["🧚 下载-Glados"]) != 1 || got["🧚 下载-Glados"][0] != "[glados] Download-01" {
			t.Fatalf("%s download group got %v", label, got["🧚 下载-Glados"])
		}
	}
	mGroups := map[string][]string{}
	for _, g := range mCfg.Groups {
		mGroups[g.Name] = g.Proxies
	}
	checkGroups("mihomo", mGroups)

	sbBytes, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox: %v", err)
	}
	var sbCfg struct {
		Outbounds []struct {
			Tag       string   `json:"tag"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(sbBytes, &sbCfg); err != nil {
		t.Fatalf("unmarshal sing-box: %v", err)
	}
	sbGroups := map[string][]string{}
	for _, ob := range sbCfg.Outbounds {
		if strings.TrimSpace(ob.Tag) != "" {
			sbGroups[ob.Tag] = ob.Outbounds
		}
	}
	checkGroups("sing-box", sbGroups)
}

func findGroup(groups []schema.StrategyGroup, name string) *schema.StrategyGroup {
	for i := range groups {
		if groups[i].Name == name {
			return &groups[i]
		}
	}
	return nil
}

func containsString(items []string, want string) bool {
	for _, it := range items {
		if it == want {
			return true
		}
	}
	return false
}
