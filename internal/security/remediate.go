package security

import (
	"fmt"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// AutoRemediateAll applies configuration hardening fixes across ConfigIR and
// reports the score from a fresh post-change audit rather than a hardcoded value.
func AutoRemediateAll(ir *schema.ConfigIR) *RemediateResult {
	if ir == nil {
		ir = schema.NewDefaultIR()
	}
	remediatedItems := make([]string, 0)
	// 1. IPv6 Ghost Leak Hardening
	if ir.Network.IPv6 {
		ir.Network.IPv6 = false
		remediatedItems = append(remediatedItems, "IPv6 幽灵侧漏: 全局关闭公网 IPv6 穿透，强制境外流量走 IPv4 隧道与 AAAA 阻断")
	} else {
		remediatedItems = append(remediatedItems, "IPv6 幽灵侧漏: 已保持 IPv4-Only 出站与 AAAA 阻断策略")
	}
	// 2. Apple Type 65 Bypass Shield Hardening
	type65Updated := 0
	for i, u := range ir.DNS.RemoteDNS {
		lower := strings.ToLower(strings.TrimSpace(u))
		if (strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "tls://")) && !strings.Contains(u, "#") {
			ir.DNS.RemoteDNS[i] = u + "#disable-qtype-65=true"
			type65Updated++
		}
	}
	remediatedItems = append(remediatedItems, fmt.Sprintf("Apple Type 65: 已为 %d 个加密远程 DNS 补齐 disable-qtype-65 标记（由编译器阻断 HTTPS/SVCB 查询）", type65Updated))
	// 3. WebRTC / STUN Protection Hardening
	if !ir.DNS.EnableFakeIP {
		ir.DNS.EnableFakeIP = true
		remediatedItems = append(remediatedItems, "WebRTC STUN: 已启用 Fake-IP 模式用于境外 STUN 域名隔离")
	}
	if strings.TrimSpace(ir.DNS.FakeIPRange) == "" {
		ir.DNS.FakeIPRange = "198.18.0.0/15"
	}
	stunDirect := false
	for _, f := range ir.DNS.FakeIPFilter {
		if strings.Contains(f, "stun.qq.com") && strings.Contains(strings.Join(ir.DNS.FakeIPFilter, ","), "miwifi.com") {
			stunDirect = true
			break
		}
	}
	if !stunDirect {
		ir.DNS.FakeIPFilter = append(ir.DNS.FakeIPFilter, "stun.qq.com", "stun.miwifi.com")
		remediatedItems = append(remediatedItems, "WebRTC STUN: 已将国内会议 STUN (stun.qq.com/stun.miwifi.com) 加入 Fake-IP 直连排除列表；境外 STUN 隔离效果以复测为准")
	} else {
		remediatedItems = append(remediatedItems, "WebRTC STUN: 国内会议 STUN 直连排除配置已存在；境外 STUN 隔离效果以复测为准")
	}
	// 4. EDNS0 Client Subnet (ECS) status: there is no explicit IR field to write,
	// so do not claim to have stripped ECS at the client; keep remote DNS encrypted.
	ecsEncrypted := 0
	ecsPlain := 0
	for _, dnsStr := range ir.DNS.RemoteDNS {
		s := strings.ToLower(strings.TrimSpace(dnsStr))
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "tls://") ||
			strings.HasPrefix(s, "quic://") || strings.HasPrefix(s, "h3://") || strings.HasPrefix(s, "tcp://") {
			ecsEncrypted++
		} else {
			ecsPlain++
		}
	}
	if ecsEncrypted > 0 && ecsPlain == 0 {
		remediatedItems = append(remediatedItems, "EDNS0 ECS: 远程 DNS 已全部为加密端点；无显式 ECS 剥离配置可写入，上游 ECS 行为未在本次验证")
	} else {
		remediatedItems = append(remediatedItems, "EDNS0 ECS: 仍存在明文或不完整远程 DNS 配置，无法确认 ECS 隐私保护")
	}
	// 5. DNS 0-Plaintext Fallback Fuse Hardening
	cleanFallback := make([]string, 0)
	for _, fb := range ir.DNS.FallbackDNS {
		if strings.HasPrefix(fb, "https://") || strings.HasPrefix(fb, "tls://") || strings.HasPrefix(fb, "quic://") {
			cleanFallback = append(cleanFallback, fb)
		}
	}
	if len(cleanFallback) == 0 {
		cleanFallback = append(cleanFallback, "https://cloudflare-dns.com/dns-query#disable-qtype-65=true")
	}
	ir.DNS.FallbackDNS = cleanFallback
	remediatedItems = append(remediatedItems, "DNS 熔断机制: 清除所有明文 Fallback，仅保留加密上游")
	// 6. QUIC / UDP 443 Traffic Shaping Hardening (compiled natively by both Mihomo & sing-box via Network.QUICPolicy)
	qp := strings.ToLower(strings.TrimSpace(ir.Network.QUICPolicy))
	if qp != "smart" && qp != "block" {
		ir.Network.QUICPolicy = "smart"
	}
	// Prune legacy dead uncompiled port=443 rules if present so ir.Rules stays clean
	if len(ir.Rules) > 0 {
		cleanedRules := make([]schema.Rule, 0, len(ir.Rules))
		for _, r := range ir.Rules {
			if r.Type == "port" && r.Value == "443" && (r.Target == "🛑 广告拦截" || r.Target == "REJECT" || r.Target == "block") {
				continue
			}
			cleanedRules = append(cleanedRules, r)
		}
		ir.Rules = cleanedRules
	}
	remediatedItems = append(remediatedItems, "QUIC 智能降级: 已配置双核 UDP 443/8443 智能降级策略 (QUICPolicy=smart/block)")
	ir.UpdatedAt = time.Now()
	engineName := "mihomo"
	if ir.Meta.ActiveEngine == schema.EngineSingbox {
		engineName = "sing-box"
	}
	// Re-audit the updated configuration rather than claiming a fixed score.
	report := RunSecurityAudit(ir)
	message := fmt.Sprintf("安全配置加固完成：%s 内核配置已更新并触发热重载，复测安全评分为 %d/100。", engineName, report.TotalScore)
	if report.TotalScore == 100 {
		message = fmt.Sprintf("安全配置加固完成：%s 内核配置已更新并触发热重载，复测安全评分为 100/100。", engineName)
	}
	return &RemediateResult{
		Success:         true,
		RemediatedItems: remediatedItems,
		NewTotalScore:   report.TotalScore,
		RestartedEngine: engineName,
		Message:         message,
		RemediatedAt:    time.Now(),
	}
}
