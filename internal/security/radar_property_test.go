package security

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/webrtc"
)

func TestPropertySecurityAuditHonestConfig(t *testing.T) {
	origTargets := webrtc.DefaultSTUNTags
	webrtc.DefaultSTUNTags = nil
	defer func() { webrtc.DefaultSTUNTags = origTargets }()
	rng := rand.New(rand.NewSource(20261215))
	policies := []string{"", "smart", "block", "off", "raw"}
	for i := 0; i < 120; i++ {
		ir := schema.NewDefaultIR()
		ir.Network.IPv6 = rng.Intn(2) == 1
		ir.Network.QUICPolicy = policies[rng.Intn(len(policies))]
		ir.DNS.EnableFakeIP = rng.Intn(2) == 1
		if rng.Intn(2) == 1 {
			ir.DNS.RemoteDNS = append(ir.DNS.RemoteDNS, "223.5.5.5")
		}
		if rng.Intn(3) == 0 {
			ir.DNS.FallbackDNS = append(ir.DNS.FallbackDNS, "119.29.29.29")
		}
		report := RunSecurityAudit(ir)
		if len(report.Items) != 6 || report.TotalScore < 0 || report.TotalScore > 100 {
			t.Fatalf("invalid report shape/score: %+v", report)
		}
		for _, item := range report.Items {
			if item.Score < 0 || item.Score > 100 {
				t.Fatalf("invalid item score: %+v", item)
			}
		}
		for _, line := range report.AuditLogs {
			if strings.Contains(line, "模拟") {
				t.Fatalf("fabricated simulation wording remained in audit log: %s", line)
			}
			if strings.Contains(line, "198.18.0.x") {
				t.Fatalf("hardcoded fake probe result remained in audit log: %s", line)
			}
		}
		for _, item := range report.Items {
			if item.ID == "ecs_privacy" && ir.DNS.RemoteDNS[len(ir.DNS.RemoteDNS)-1] == "223.5.5.5" && item.Status == StatusPass {
				t.Fatalf("plaintext remote DNS was reported as ECS pass")
			}
		}
	}
}

func TestPropertyAutoRemediateHonestResult(t *testing.T) {
	origTargets := webrtc.DefaultSTUNTags
	webrtc.DefaultSTUNTags = nil
	defer func() { webrtc.DefaultSTUNTags = origTargets }()
	rng := rand.New(rand.NewSource(20261216))
	for i := 0; i < 60; i++ {
		ir := schema.NewDefaultIR()
		ir.Network.IPv6 = rng.Intn(2) == 1
		ir.Network.QUICPolicy = []string{"", "smart", "block", "off"}[rng.Intn(4)]
		ir.DNS.EnableFakeIP = rng.Intn(2) == 1
		if rng.Intn(2) == 0 {
			ir.DNS.RemoteDNS = append(ir.DNS.RemoteDNS, "223.5.5.5")
		}
		if rng.Intn(2) == 0 {
			ir.DNS.FallbackDNS = append(ir.DNS.FallbackDNS, "119.29.29.29")
		}
		res := AutoRemediateAll(ir)
		if res == nil || !res.Success {
			t.Fatalf("remediation failed: %+v", res)
		}
		fresh := RunSecurityAudit(ir)
		if res.NewTotalScore != fresh.TotalScore {
			t.Fatalf("reported score %d != fresh audit %d", res.NewTotalScore, fresh.TotalScore)
		}
		if strings.Contains(res.Message, "100/100") && res.NewTotalScore != 100 {
			t.Fatalf("message claims 100/100 while score is %d: %s", res.NewTotalScore, res.Message)
		}
		for _, item := range res.RemediatedItems {
			if strings.Contains(item, "强制剥离") || strings.Contains(item, "100% Fake-IP") {
				t.Fatalf("overstated remediation claim remained: %s", item)
			}
		}
	}
}
