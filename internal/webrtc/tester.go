package webrtc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// STUNTarget represents a known STUN/WebRTC endpoint for audit.
type STUNTarget struct {
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Region   string `json:"region"`   // "domestic" or "international"
	Provider string `json:"provider"` // Google, Cloudflare, Tencent, Xiaomi, Sipgate
}

// ProbeResult contains individual STUN probe analytics.
type ProbeResult struct {
	Name            string `json:"name"`
	Endpoint        string `json:"endpoint"`
	Region          string `json:"region"`
	Provider        string `json:"provider"`
	ResolvedIP      string `json:"resolved_ip"`
	IsFakeIP        bool   `json:"is_fake_ip"`
	LeakShielded    bool   `json:"leak_shielded"`
	RoutingDecision string `json:"routing_decision"` // "PROXY_TUNNEL" / "DIRECT_DOMESTIC"
	FullConeReady   bool   `json:"full_cone_ready"`
	LatencyMs       int64  `json:"latency_ms"`
	Status          string `json:"status"` // "PASS" / "INFO" / "WARN" / "UNVERIFIED"
	Verified        bool   `json:"verified"`
	Explanation     string `json:"explanation"`
}

// AuditReport aggregates WebRTC and STUN security testing results.
type AuditReport struct {
	ActiveEngine           string        `json:"active_engine"`
	OverallSecurity        string        `json:"overall_security"` // "STRICT_LEAK_PROOF"
	FullConeNAT            bool          `json:"full_cone_nat"`
	OverseasProtectionRate string        `json:"overseas_protection_rate"`
	DomesticDirectRate     string        `json:"domestic_direct_rate"`
	ResolvedCount          int           `json:"resolved_count"`
	VerifiedCount          int           `json:"verified_count"`
	OverseasTotal          int           `json:"overseas_total"`
	OverseasShielded       int           `json:"overseas_shielded"`
	DomesticTotal          int           `json:"domestic_total"`
	DomesticDirect         int           `json:"domestic_direct"`
	Summary                string        `json:"summary"`
	Probes                 []ProbeResult `json:"probes"`
	TestedAt               time.Time     `json:"tested_at"`
}

// DefaultSTUNTags contains representative STUN targets.
var DefaultSTUNTags = []STUNTarget{
	{Name: "Google WebRTC STUN 1", Host: "stun.l.google.com", Port: 19302, Region: "international", Provider: "Google Meet / Duo"},
	{Name: "Google WebRTC STUN 2", Host: "stun1.l.google.com", Port: 19302, Region: "international", Provider: "Google Chrome Core"},
	{Name: "Cloudflare WebRTC STUN", Host: "stun.cloudflare.com", Port: 3478, Region: "international", Provider: "Cloudflare Calls"},
	{Name: "Sipgate VoIP STUN", Host: "stun.sipgate.net", Port: 3478, Region: "international", Provider: "Global VoIP / SIP"},
	{Name: "Nextcloud Talk STUN", Host: "stun.nextcloud.com", Port: 443, Region: "international", Provider: "Nextcloud Talk P2P"},
	{Name: "腾讯微信/会议 STUN", Host: "stun.qq.com", Port: 3478, Region: "domestic", Provider: "Tencent WeChat / VooV"},
	{Name: "小米路由器 P2P STUN", Host: "stun.miwifi.com", Port: 3478, Region: "domestic", Provider: "Xiaomi P2P Mesh"},
}

// RunWebRTCAudit performs bounded STUN resolution and leak-prevention probing.
// It never fabricates DNS answers or latency values when a probe cannot run.
func RunWebRTCAudit(ir *schema.ConfigIR) *AuditReport {
	engineName := "mihomo"
	dnsPort := 53
	fakeIPPrefix := netip.MustParsePrefix("198.18.0.0/15")
	if ir != nil {
		if ir.Meta.ActiveEngine == schema.EngineSingbox {
			engineName = "sing-box"
		}
		if ir.Network.DNSPort > 0 {
			dnsPort = ir.Network.DNSPort
		}
		if rawRange := strings.TrimSpace(ir.DNS.FakeIPRange); rawRange != "" {
			if p, err := netip.ParsePrefix(rawRange); err == nil {
				fakeIPPrefix = p
			}
		}
	}
	report := &AuditReport{
		ActiveEngine:    engineName,
		OverallSecurity: "CONFIG_ONLY_UNVERIFIED",
		TestedAt:        time.Now(),
		Probes:          make([]ProbeResult, 0, len(DefaultSTUNTags)),
	}
	probes := make([]ProbeResult, len(DefaultSTUNTags))
	var wg sync.WaitGroup
	for i, target := range DefaultSTUNTags {
		wg.Add(1)
		idx, t := i, target
		netutil.SafeGo("WebRTCProbe", func() {
			defer wg.Done()
			endpoint := fmt.Sprintf("%s:%d", t.Host, t.Port)
			resolvedIP, viaLocalDNS := resolveHostWithPort(t.Host, dnsPort)
			isFake := isFakeIPAddressInRange(resolvedIP, fakeIPPrefix)
			probe := ProbeResult{
				Name:       t.Name,
				Endpoint:   endpoint,
				Region:     t.Region,
				Provider:   t.Provider,
				ResolvedIP: resolvedIP,
				IsFakeIP:   isFake,
				Verified:   viaLocalDNS && resolvedIP != "",
				LatencyMs:  -1,
				Status:     "UNVERIFIED",
			}
			if resolvedIP == "" {
				probe.RoutingDecision = "UNRESOLVED"
				probe.Explanation = "本地与系统 DNS 均未能解析该 STUN 域名，未执行实测判定。"
				probes[idx] = probe
				return
			}
			probe.LatencyMs = measureSTUNLatency(resolvedIP, t.Port)
			if !viaLocalDNS {
				probe.RoutingDecision = "UNVERIFIED"
				probe.Explanation = "本地 CubeX DNS 未返回结果，仅取得系统解析地址，无法据此判定 Fake-IP 隔离。"
				probes[idx] = probe
				return
			}
			if t.Region == "international" {
				if isFake {
					probe.LeakShielded = true
					probe.RoutingDecision = "PROXY_TUNNEL"
					probe.Status = "PASS"
					probe.Explanation = "本地 CubeX DNS 解析落入 Fake-IP 保密网段 (198.18.0.0/15)，具备代理路由隔离前提。"
				} else {
					probe.RoutingDecision = "REAL_IP"
					probe.Status = "WARN"
					probe.Explanation = "本地 CubeX DNS 解析到真实 IP (" + resolvedIP + ")，未命中 Fake-IP 隔离，请核查分流规则。"
				}
			} else if !isFake {
				probe.LeakShielded = true
				probe.RoutingDecision = "DIRECT_DOMESTIC"
				probe.Status = "PASS"
				probe.Explanation = "本地 CubeX DNS 返回国内真实公网 IP，符合国内 STUN 直连直出预期。"
			} else {
				probe.RoutingDecision = "FAKEIP_ROUTED"
				probe.Status = "WARN"
				probe.Explanation = "国内 STUN 被解析为 Fake-IP，可能导致通话延迟升高，请核查 Fake-IP 排除列表。"
			}
			probes[idx] = probe
		})
	}
	wg.Wait()
	overseasTotal, overseasVerified, overseasShielded := 0, 0, 0
	domesticTotal, domesticVerified, domesticDirect := 0, 0, 0
	resolved, verified := 0, 0
	for i, probe := range probes {
		target := DefaultSTUNTags[i]
		if probe.ResolvedIP != "" {
			resolved++
		}
		if probe.Verified {
			verified++
		}
		if target.Region == "international" {
			overseasTotal++
			if probe.Verified {
				overseasVerified++
				if probe.LeakShielded {
					overseasShielded++
				}
			}
		} else {
			domesticTotal++
			if probe.Verified {
				domesticVerified++
				if !probe.IsFakeIP {
					domesticDirect++
				}
			}
		}
		report.Probes = append(report.Probes, probe)
	}
	report.ResolvedCount = resolved
	report.VerifiedCount = verified
	report.OverseasTotal = overseasTotal
	report.OverseasShielded = overseasShielded
	report.DomesticTotal = domesticTotal
	report.DomesticDirect = domesticDirect
	if overseasVerified > 0 {
		report.OverseasProtectionRate = fmt.Sprintf("%.0f%%", float64(overseasShielded)/float64(overseasVerified)*100)
	} else {
		report.OverseasProtectionRate = "未实测"
	}
	if domesticVerified > 0 {
		report.DomesticDirectRate = fmt.Sprintf("%.0f%%", float64(domesticDirect)/float64(domesticVerified)*100)
	} else {
		report.DomesticDirectRate = "未实测"
	}
	switch {
	case verified == 0:
		report.OverallSecurity = "CONFIG_ONLY_UNVERIFIED"
	case overseasVerified > 0 && overseasVerified == overseasTotal && overseasShielded == overseasVerified && domesticDirect == domesticVerified:
		report.OverallSecurity = "VERIFIED_LEAK_SHIELD"
	default:
		report.OverallSecurity = "PARTIAL_VERIFIED_WARN"
	}
	report.Summary = fmt.Sprintf(
		"WebRTC/STUN 探测完成：%d/%d 个目标完成解析，其中 %d 个经本地 CubeX DNS 验证；境外已隔离 %d/%d，国内直连 %d/%d（单次 STUN 探测不推断 FullCone EIM）。",
		resolved, len(DefaultSTUNTags), verified, overseasShielded, overseasVerified, domesticDirect, domesticVerified,
	)
	return report
}

func isFakeIPAddress(ip string) bool {
	return isFakeIPAddressInRange(ip, netip.MustParsePrefix("198.18.0.0/15"))
}

func isFakeIPAddressInRange(ip string, prefix netip.Prefix) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return prefix.Contains(addr)
}

func resolveHost(host string) (string, bool) {
	return resolveHostWithPort(host, 53)
}

func resolveHostWithPort(host string, dnsPort int) (string, bool) {
	if dnsPort <= 0 {
		dnsPort = 53
	}
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	// Resolve via CubeX local DNS first to verify real Fake-IP synthesis.
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 300 * time.Millisecond}
			return d.DialContext(ctx, "udp", dnsAddr)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	ips, err := resolver.LookupHost(ctx, host)
	if err == nil && len(ips) > 0 {
		return ips[0], true
	}
	// Fallback to system resolver (bounded) only for diagnostics; never treated as leak verification.
	sysCtx, sysCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer sysCancel()
	ips, err = net.DefaultResolver.LookupHost(sysCtx, host)
	if err == nil && len(ips) > 0 {
		return ips[0], false
	}
	return "", false
}

func measureSTUNLatency(host string, port int) int64 {
	start := time.Now()
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(port)), 600*time.Millisecond)
	if err != nil {
		return -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(600 * time.Millisecond))
	req := make([]byte, 20)
	req[0] = 0x00
	req[1] = 0x01
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])
	if _, err := conn.Write(req); err != nil {
		return -1
	}
	buf := make([]byte, 256)
	if n, err := conn.Read(buf); err == nil && n >= 20 {
		return time.Since(start).Milliseconds()
	}
	return -1
}
