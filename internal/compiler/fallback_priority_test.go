package compiler_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestSingBoxFallbackPreservesConfiguredPriority(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{
		{Name: "Primary", Type: "ss", Server: "192.0.2.1", Port: 8388, Cipher: "aes-128-gcm", Password: "test", Delay: 200, DelayStatus: "ok"},
		{Name: "Backup", Type: "ss", Server: "192.0.2.2", Port: 8388, Cipher: "aes-128-gcm", Password: "test", Delay: 10, DelayStatus: "ok"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "PoolB", Type: "fallback", Proxies: []string{"Primary", "Backup"}},
		{Name: "PoolA", Type: "url-test", Proxies: []string{"Backup"}},
		{Name: "YouTube", Type: "fallback", Proxies: []string{"PoolB", "PoolA"}},
	}
	data, err := compiler.BuildSingBox(ir)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []struct {
			Tag       string
			Type      string
			Outbounds []string
		}
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, group := range ir.Groups {
		if group.Type != "fallback" {
			continue
		}
		found := false
		for _, out := range cfg.Outbounds {
			if out.Tag != group.Name {
				continue
			}
			found = true
			if out.Type != "selector" || !reflect.DeepEqual(out.Outbounds, group.Proxies) {
				t.Errorf("fallback %s must expose ordered members to health scheduler: got %s %v, want %v", group.Name, out.Type, out.Outbounds, group.Proxies)
			}
		}
		if !found {
			t.Fatalf("missing %s", group.Name)
		}
	}
}
