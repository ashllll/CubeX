package schema

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/quick"
)

// 属性 1：QUIC 收敛是投影 —— 任意档位 × 任意起始策略，结果恒等于 QuicBlock 的语义，且幂等。
func TestPropertyQUICPolicyConvergesToProfile(t *testing.T) {
	policies := []string{"", "smart", "block", "direct"}
	check := func(seed int64) bool {
		u := uint64(seed)
		ir := NewDefaultIR()
		p := ir.Profiles[u%uint64(len(ir.Profiles))]
		ir.Meta.ActiveProfile = p.ID
		ir.Network.QUICPolicy = policies[(u/7)%uint64(len(policies))]
		want := "direct"
		if p.QuicBlock {
			want = "smart"
		}
		ir.ApplyQUICPolicyFromActiveProfile()
		if ir.Network.QUICPolicy != want {
			return false
		}
		ir.ApplyQUICPolicyFromActiveProfile()
		return ir.Network.QUICPolicy == want
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatal(err)
	}
}

// 属性 2：未知档位不得改动已存策略 —— 加载旧配置不能悄悄翻转开关。
func TestPropertyQUICPolicyLeavesUnknownProfileAlone(t *testing.T) {
	policies := []string{"", "smart", "block", "direct"}
	check := func(seed int64) bool {
		u := uint64(seed)
		ir := NewDefaultIR()
		ir.Meta.ActiveProfile = fmt.Sprintf("missing-%d", u%7)
		start := policies[u%uint64(len(policies))]
		ir.Network.QUICPolicy = start
		ir.ApplyQUICPolicyFromActiveProfile()
		return ir.Network.QUICPolicy == start
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatal(err)
	}
}

// 属性 3：所有随包默认值都已是收敛后的不动点 —— 全新安装不可能出现「开关为开、策略却是 direct」。
func TestPropertyShippedDefaultsAreQUICConverged(t *testing.T) {
	type defaultIR struct {
		name string
		ir   *ConfigIR
	}
	defaults := []defaultIR{{name: "NewDefaultIR()", ir: NewDefaultIR()}}

	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "defaults", "data", "config.ir.json"))
	if err != nil {
		t.Fatalf("read packaged default: %v", err)
	}
	var packaged ConfigIR
	if err := json.Unmarshal(raw, &packaged); err != nil {
		t.Fatalf("parse packaged default: %v", err)
	}
	defaults = append(defaults, defaultIR{name: "packaging/defaults/data/config.ir.json", ir: &packaged})

	for _, d := range defaults {
		before := d.ir.Network.QUICPolicy
		d.ir.ApplyQUICPolicyFromActiveProfile()
		if d.ir.Network.QUICPolicy != before {
			t.Errorf("%s ships unconverged: quic_policy %q -> %q", d.name, before, d.ir.Network.QUICPolicy)
		}
		if d.ir.Meta.ActiveProfile == "balanced" && d.ir.Network.QUICPolicy != "smart" {
			t.Errorf("%s: balanced has quic_block=true, so quic_policy must be smart, got %q", d.name, d.ir.Network.QUICPolicy)
		}
	}
}
