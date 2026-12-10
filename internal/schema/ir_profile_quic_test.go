package schema

import "testing"

func TestApplyQUICPolicyFromActiveProfile(t *testing.T) {
	profiles := []Profile{
		{ID: "balanced", Name: "家庭日常平衡", QuicBlock: true},
		{ID: "gaming", Name: "游戏低延迟专线", QuicBlock: false},
	}

	cases := []struct {
		name   string
		active string
		policy string
		want   string
	}{
		{"switch_on_writes_smart_over_direct", "balanced", "direct", "smart"},
		{"switch_on_writes_smart_over_empty", "balanced", "", "smart"},
		{"switch_on_keeps_smart", "balanced", "smart", "smart"},
		{"switch_on_downgrades_block_to_smart", "balanced", "block", "smart"},
		{"switch_off_writes_direct_over_smart", "gaming", "smart", "direct"},
		{"switch_off_keeps_direct", "gaming", "direct", "direct"},
		{"switch_off_downgrades_block_to_direct", "gaming", "block", "direct"},
		{"unknown_profile_preserves_policy", "unknown", "direct", "direct"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ir := &ConfigIR{
				Meta:     MetaConfig{ActiveProfile: tc.active},
				Network:  NetworkConfig{QUICPolicy: tc.policy},
				Profiles: profiles,
			}
			ir.ApplyQUICPolicyFromActiveProfile()
			if ir.Network.QUICPolicy != tc.want {
				t.Fatalf("active=%q policy=%q: got %q, want %q", tc.active, tc.policy, ir.Network.QUICPolicy, tc.want)
			}
		})
	}
}

// NormalizeDefaults runs on every load; it must not apply the profile switch or startup would
// rewrite a manually chosen quic_policy on every boot.
func TestNormalizeDefaultsDoesNotApplyProfileQUICPolicy(t *testing.T) {
	ir := &ConfigIR{
		Meta:     MetaConfig{ActiveProfile: "balanced"},
		Network:  NetworkConfig{QUICPolicy: "direct"},
		Profiles: []Profile{{ID: "balanced", QuicBlock: true}},
	}
	ir.NormalizeDefaults()
	if ir.Network.QUICPolicy != "direct" {
		t.Fatalf("NormalizeDefaults must not converge quic_policy, got %q", ir.Network.QUICPolicy)
	}
}
