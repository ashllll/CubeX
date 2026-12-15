package webrtc

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// 属性：任意数量（2..4）的 STUN 目标审计必须并发执行（峰值并发至少 2），
// 且结果仍按 DefaultSTUNTags 顺序一一对应，不能因并发丢项或错序。
func TestPropertyWebRTCAuditParallelAndOrdered(t *testing.T) {
	orig := append([]STUNTarget(nil), DefaultSTUNTags...)
	defer func() { DefaultSTUNTags = orig }()

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 2 + int(u%3)
		targets := make([]STUNTarget, 0, n)
		conns := make([]net.PacketConn, 0, n)
		var active, peak atomic.Int32
		defer func() {
			for _, pc := range conns {
				_ = pc.Close()
			}
		}()

		for i := 0; i < n; i++ {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return false
			}
			conns = append(conns, pc)
			port := pc.LocalAddr().(*net.UDPAddr).Port
			region := "domestic"
			if i%2 == 1 {
				region = "international"
			}
			targets = append(targets, STUNTarget{
				Name: fmt.Sprintf("T-%d-%d", u%97, i), Host: "127.0.0.1", Port: port,
				Region: region, Provider: "local-test",
			})
			go func(pc net.PacketConn) {
				buf := make([]byte, 512)
				for {
					_, from, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					cur := active.Add(1)
					for {
						old := peak.Load()
						if cur <= old || peak.CompareAndSwap(old, cur) {
							break
						}
					}
					time.Sleep(20 * time.Millisecond)
					_, _ = pc.WriteTo(make([]byte, 20), from)
					active.Add(-1)
				}
			}(pc)
		}

		DefaultSTUNTags = targets
		report := RunWebRTCAudit(schema.NewDefaultIR())
		if report == nil || len(report.Probes) != n {
			return false
		}
		for i, target := range targets {
			probe := report.Probes[i]
			if probe.Name != target.Name || probe.Endpoint != fmt.Sprintf("%s:%d", target.Host, target.Port) {
				return false
			}
			if probe.ResolvedIP != "127.0.0.1" || probe.LatencyMs < 0 {
				return false
			}
		}
		if n >= 2 && peak.Load() < 2 {
			return false
		}
		return report.DomesticDirectRate == "100%" && report.OverseasProtectionRate == "100%"
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 4}); err != nil {
		t.Fatal(err)
	}
}
