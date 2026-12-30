package webrtc

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// 属性：任意数量（2..4）的 STUN 目标审计必须并发执行（峰值并发至少 2），
// 且结果仍按 DefaultSTUNTags 顺序一一对应，不能因并发丢项或错序。
func TestPropertyWebRTCAuditParallelAndOrdered(t *testing.T) {
	reason := ""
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
			reason = fmt.Sprintf("probes len %d n %d", len(report.Probes), n)
			return false
		}
		for i, target := range targets {
			probe := report.Probes[i]
			if probe.Name != target.Name || probe.Endpoint != fmt.Sprintf("%s:%d", target.Host, target.Port) {
				reason = fmt.Sprintf("order mismatch %s vs %s", probe.Name, target.Name)
				return false
			}
			if probe.ResolvedIP != "127.0.0.1" || probe.LatencyMs < 0 {
				reason = fmt.Sprintf("probe=%+v", probe)
				return false
			}
		}
		if n >= 2 && peak.Load() < 2 {
			reason = fmt.Sprintf("peak=%d", peak.Load())
			return false
		}
		for _, probe := range report.Probes {
			// 127.0.0.1 is a real non-fake address: an international probe must never
			// be fabricated as shielded, and loopback cannot be treated as Fake-IP.
			if probe.Region == "international" && (probe.LeakShielded || probe.IsFakeIP) {
				reason = fmt.Sprintf("international fabricated shield: %+v", probe)
				return false
			}
		}
		if report.OverallSecurity == "STRICT_LEAK_PROOF" || report.FullConeNAT {
			reason = fmt.Sprintf("overall=%s fullcone=%v", report.OverallSecurity, report.FullConeNAT)
			return false
		}
		if report.ResolvedCount != n || report.Probes[0].LatencyMs < 0 {
			reason = fmt.Sprintf("resolved=%d n=%d first=%+v", report.ResolvedCount, n, report.Probes[0])
			return false
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 4}); err != nil {
		t.Fatalf("%v; reason=%s", err, reason)
	}
}

func TestWebRTCAudit_NoFalseGreenAndCustomFakeIPRange(t *testing.T) {
	if !isFakeIPAddressInRange("198.20.0.5", netip.MustParsePrefix("198.20.0.0/15")) {
		t.Fatal("expected custom Fake-IP range match")
	}
	if isFakeIPAddressInRange("198.18.0.5", netip.MustParsePrefix("198.20.0.0/15")) {
		t.Fatal("expected default range IP not to match custom 198.20.0.0/15 range")
	}

	// Start a minimal local DNS responder that answers domestic.example with 203.0.113.10
	// and returns NXDOMAIN for overseas.example so overseasVerified == 0 while verified == 1.
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := dnsConn.ReadFrom(buf)
			if err != nil || n < 12 {
				return
			}
			// Find end of question section
			idx := 12
			var labels []string
			for idx < n && buf[idx] != 0 {
				l := int(buf[idx])
				idx++
				if idx+l > n {
					break
				}
				labels = append(labels, string(buf[idx:idx+l]))
				idx += l
			}
			qEnd := idx + 5
			if qEnd > n {
				continue
			}
			resp := make([]byte, qEnd)
			copy(resp, buf[:qEnd])
			qname := ""
			for i, lb := range labels {
				if i > 0 {
					qname += "."
				}
				qname += lb
			}
			if qname == "domestic.example" {
				binary.BigEndian.PutUint16(resp[2:4], 0x8180) // NOERROR
				binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
				ans := []byte{
					0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
					0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
					203, 0, 113, 10,
				}
				resp = append(resp, ans...)
			} else {
				binary.BigEndian.PutUint16(resp[2:4], 0x8183) // NXDOMAIN
			}
			_, _ = dnsConn.WriteTo(resp, from)
		}
	}()

	orig := append([]STUNTarget(nil), DefaultSTUNTags...)
	defer func() { DefaultSTUNTags = orig }()
	DefaultSTUNTags = []STUNTarget{
		{Name: "Overseas Fail", Host: "overseas.example", Port: 3478, Region: "international", Provider: "test"},
		{Name: "Domestic OK", Host: "domestic.example", Port: 3478, Region: "domestic", Provider: "test"},
	}

	ir := schema.NewDefaultIR()
	ir.Network.DNSPort = dnsConn.LocalAddr().(*net.UDPAddr).Port
	ir.DNS.FakeIPRange = "198.20.0.0/15"
	report := RunWebRTCAudit(ir)
	if report.OverallSecurity == "VERIFIED_LEAK_SHIELD" {
		t.Fatalf("must not report VERIFIED_LEAK_SHIELD when overseasVerified==0: %+v", report)
	}
	if report.VerifiedCount != 1 || report.DomesticDirect != 1 {
		t.Fatalf("expected 1 verified domestic direct probe via custom DNSPort, got %+v", report)
	}
}
