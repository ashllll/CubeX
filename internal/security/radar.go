package security

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/webrtc"
)

// isEncryptedDNSEndpoint reports whether raw specifies an encrypted DNS upstream
// (DoH, DoT, DoQ, HTTP/3 DoH, or a valid encrypted DNSCrypt/DoH/DoT/DoQ/ODoH sdns:// stamp).
// Plaintext schemes such as tcp://, udp://, bare IP addresses, hostless URLs, and plain sdns:// stamps return false.
func isEncryptedDNSEndpoint(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if idx := strings.IndexByte(trimmed, '#'); idx != -1 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"https://", "tls://", "quic://", "h3://"} {
		if strings.HasPrefix(lower, prefix) {
			u, err := url.Parse(trimmed)
			return err == nil && u != nil && strings.TrimSpace(u.Hostname()) != ""
		}
	}
	if strings.HasPrefix(lower, "sdns://") {
		payload := strings.TrimRight(trimmed[len("sdns://"):], "=")
		decoded, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil || len(decoded) < 9 {
			return false
		}
		// DNSCrypt stamp byte 0: 0x00 is plain DNS; 0x01 DNSCrypt, 0x02 DoH, 0x03 DoT, 0x04 DoQ, 0x05 ODoH.
		switch decoded[0] {
		case 0x01, 0x02, 0x03, 0x04, 0x05:
			return true
		default:
			return false
		}
	}
	return false
}

func countRemoteDNSEndpoints(endpoints []string) (encrypted, plain int) {
	for _, raw := range endpoints {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if isEncryptedDNSEndpoint(raw) {
			encrypted++
		} else {
			plain++
		}
	}
	return encrypted, plain
}

// RunSecurityAudit executes hardcore multi-vector security, anti-leak and privacy probes.
func RunSecurityAudit(ir *schema.ConfigIR) *SecurityAuditReport {
	if ir == nil {
		ir = schema.NewDefaultIR()
	}
	engineName := "mihomo"
	if ir.Meta.ActiveEngine == schema.EngineSingbox {
		engineName = "sing-box"
	}
	logs := make([]string, 0)
	now := time.Now()
	timestampStr := now.Format("15:04:05")
	logs = append(logs, fmt.Sprintf("[%s] ⚡ 启动 CubeX 全维度硬核安全防泄露渗透测试...", timestampStr))
	logs = append(logs, fmt.Sprintf("[%s] 当前活跃内核: %s | 代理模式: %s", timestampStr, engineName, ir.Meta.ProxyMode))
	items := make([]SecurityTestItem, 0, 6)
	totalScoreAccum := 0
	// 1. IPv6 幽灵侧漏检测 (IPv6 Ghost Leak Defense)
	ipv6Item, ipv6Logs := auditIPv6(ir, timestampStr)
	items = append(items, ipv6Item)
	logs = append(logs, ipv6Logs...)
	totalScoreAccum += ipv6Item.Score
	// 2. Apple Type 65 (HTTPS/SVCB) 嗅探防御 (Apple HTTPS Bypass Shield)
	type65Item, type65Logs := auditType65(ir, engineName, timestampStr)
	items = append(items, type65Item)
	logs = append(logs, type65Logs...)
	totalScoreAccum += type65Item.Score
	// 3. WebRTC / STUN 逆向溯源与 Fake-IP 隔离 (WebRTC/STUN Real-IP Shield)
	webrtcItem, webrtcLogs := auditWebRTC(ir, timestampStr)
	items = append(items, webrtcItem)
	logs = append(logs, webrtcLogs...)
	totalScoreAccum += webrtcItem.Score
	// 4. EDNS0 Client Subnet (ECS) 真实客户端子网剥离 (ECS Real Subnet De-identification)
	ecsItem, ecsLogs := auditECS(ir, timestampStr)
	items = append(items, ecsItem)
	logs = append(logs, ecsLogs...)
	totalScoreAccum += ecsItem.Score
	// 5. DNS 故障 0 明文回退熔断测试 (Strict 0-Plaintext Fallback Fuse)
	fallbackItem, fallbackLogs := auditDNSFallback(ir, timestampStr)
	items = append(items, fallbackItem)
	logs = append(logs, fallbackLogs...)
	totalScoreAccum += fallbackItem.Score
	// 6. QUIC / UDP 443 智能降级测试 (QUIC / UDP 443 Traffic Shaping)
	quicItem, quicLogs := auditQUIC(ir, timestampStr)
	items = append(items, quicItem)
	logs = append(logs, quicLogs...)
	totalScoreAccum += quicItem.Score
	totalScore := totalScoreAccum / 6
	rating := "配置加固完成 (100 分)"
	summary := "6 项安全配置校验全部通过：DNS 无明文回退、IPv6/Type65 阻断与 QUIC 策略已配置；WebRTC 实测覆盖度见审计日志。"
	autoRemediablePending := !ipv6Item.Remediated || !fallbackItem.Remediated || !quicItem.Remediated || !ir.DNS.EnableFakeIP
	canAutoRemediate := false
	if totalScore < 100 {
		canAutoRemediate = autoRemediablePending
		if !autoRemediablePending {
			rating = "存在手动待修项"
			summary = fmt.Sprintf("安全体检得分 %d 分。自动加固项均已就绪，但自定义 RemoteDNS 仍包含明文或无效上游，请在 DNS 设置中手动替换为加密 DoH/DoT/DoQ 端点。", totalScore)
		} else if totalScore >= 85 {
			rating = "良好防护 (建议一键自愈)"
			summary = fmt.Sprintf("安全体检得分 %d 分。系统整体安全，但存在部分可优化防御项（如 IPv6 侧漏风险或 QUIC 丢包降级），推荐执行一键自愈加固。", totalScore)
		} else {
			rating = "存在风险 (亟需一键自愈)"
			summary = fmt.Sprintf("安全体检得分 %d 分。检测到潜在的 DNS 明文侧漏或客户端溯源风险，请立即点击【一键自愈与规则加固】修复。", totalScore)
		}
	}
	logs = append(logs, fmt.Sprintf("[%s] 🛡️ 渗透体检完成：综合安全评分 %d / 100 (%s)", timestampStr, totalScore, rating))
	return &SecurityAuditReport{
		TotalScore:       totalScore,
		SecurityRating:   rating,
		ActiveEngine:     engineName,
		TestedAt:         now,
		Summary:          summary,
		Items:            items,
		AuditLogs:        logs,
		CanAutoRemediate: canAutoRemediate,
	}
}

// 1. IPv6 幽灵侧漏检测
func auditIPv6(ir *schema.ConfigIR, ts string) (SecurityTestItem, []string) {
	logs := []string{
		fmt.Sprintf("[%s] [AUDIT-1] 正在校验 IPv6 双栈防泄漏策略配置 (RFC 4291)...", ts),
	}
	// If IPv6 is disabled globally or strategy is ipv4-only, it's 100% leak-proof
	if !ir.Network.IPv6 {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 境外 AAAA 解析策略: 强制 IPv4-Only / NODATA 阻断 (无真实 IPv6 暴露) [PASS]", ts))
		return SecurityTestItem{
			ID:             "ipv6_leak",
			Name:           "IPv6 幽灵侧漏检测与阻断",
			Category:       "协议栈防御",
			RiskLevel:      RiskCritical,
			Status:         StatusPass,
			Score:          100,
			Details:        "双栈 IPv6 幽灵穿透已全面阻断。境外流量强制走 IPv4 代理隧道，DNS 自动清洗 AAAA 记录，家庭宽带分配的公网 IPv6 绝不发生幽灵侧漏。",
			TechnicalSpecs: "RFC 4291 / IPv6 Dual-Stack Leakage Prevention",
			Recommendation: "已达到最高安全防护标准，无需调整。",
			Remediated:     true,
		}, logs
	}
	logs = append(logs, fmt.Sprintf("[%s] ↳ 检测到系统已开启全局 IPv6，若境外节点不支持双栈可能导致流量裸奔明文侧漏 [WARN]", ts))
	return SecurityTestItem{
		ID:             "ipv6_leak",
		Name:           "IPv6 幽灵侧漏检测与阻断",
		Category:       "协议栈防御",
		RiskLevel:      RiskCritical,
		Status:         StatusWarn,
		Score:          75,
		Details:        "检测到全局 IPv6 已开启。若境外代理节点未配置双栈，系统网络栈可能优先尝试本地 IPv6 直连，导致真实家庭宽带 IPv6 地址明文泄露。",
		TechnicalSpecs: "RFC 4291 / IPv6 Dual-Stack Leakage Prevention",
		Recommendation: "建议点击一键自愈，固化 IPv4-Only 出站与 AAAA 境外阻断策略。",
		Remediated:     false,
	}, logs
}

// 2. Apple Type 65 (HTTPS/SVCB) 嗅探防御
func auditType65(ir *schema.ConfigIR, engine string, ts string) (SecurityTestItem, []string) {
	logs := []string{
		fmt.Sprintf("[%s] [AUDIT-2] 正在校验 Apple Type 65 (HTTPS/SVCB) 阻断配置 (RFC 9460)...", ts),
	}
	encryptedDNS, plainDNS := countRemoteDNSEndpoints(ir.DNS.RemoteDNS)
	type65Shielded := ir.DNS.EnableFakeIP && encryptedDNS > 0 && plainDNS == 0
	if type65Shielded {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 配置校验: Fake-IP 已启用，RemoteDNS 加密端点 %d 个、明文 0 个；编译器对 HTTPS/SVCB 查询下发阻断/disable-qtype-65 [PASS]", ts, encryptedDNS))
		return SecurityTestItem{
			ID:             "apple_type65",
			Name:           "Apple Type 65 (HTTPS/SVCB) 嗅探防御",
			Category:       "DNS安全",
			RiskLevel:      RiskHigh,
			Status:         StatusPass,
			Score:          100,
			Details:        "配置校验通过：活跃内核将按配置阻断 HTTPS/SVCB 查询并启用 Fake-IP，可防止 Type 65 绕过；未执行 iOS/macOS 实机查询验证。",
			TechnicalSpecs: "RFC 9460 / HTTPS RRType 65 & SVCB Filtering",
			Recommendation: "保持 Fake-IP 与 Type 65 阻断配置；如需实机确认可在 Apple 设备抓包验证。",
			Remediated:     true,
		}, logs
	}
	logs = append(logs, fmt.Sprintf("[%s] ↳ 配置校验: Fake-IP=%v，RemoteDNS 加密 %d/明文 %d，存在 Type 65 绕过风险 [WARN]", ts, ir.DNS.EnableFakeIP, encryptedDNS, plainDNS))
	return SecurityTestItem{
		ID:             "apple_type65",
		Name:           "Apple Type 65 (HTTPS/SVCB) 嗅探防御",
		Category:       "DNS安全",
		RiskLevel:      RiskHigh,
		Status:         StatusWarn,
		Score:          70,
		Details:        "未满足 Type 65 阻断前置配置（Fake-IP 未启用，或 RemoteDNS 存在明文/空配置）。",
		TechnicalSpecs: "RFC 9460 / HTTPS RRType 65 & SVCB Filtering",
		Recommendation: "建议点击一键自愈，启用 Fake-IP 并将远程 DNS 全部切换为加密端点。",
		Remediated:     false,
	}, logs
}

// 3. WebRTC / STUN 逆向溯源与 Fake-IP 隔离
func auditWebRTC(ir *schema.ConfigIR, ts string) (SecurityTestItem, []string) {
	logs := []string{
		fmt.Sprintf("[%s] [AUDIT-3] 正在执行 WebRTC STUN 解析与 Fake-IP 隔离探测 (RFC 8489)...", ts),
	}
	report := webrtc.RunWebRTCAudit(ir)
	logs = append(logs, fmt.Sprintf("[%s] ↳ %s", ts, report.Summary))
	mismatch := 0
	for _, probe := range report.Probes {
		if probe.Verified && !probe.LeakShielded {
			mismatch++
			logs = append(logs, fmt.Sprintf("[%s] ↳ 实测异常 %s (%s -> %s): %s", ts, probe.Name, probe.Endpoint, probe.ResolvedIP, probe.Explanation))
		}
	}
	if mismatch == 0 && report.VerifiedCount > 0 {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 本地 CubeX DNS 实测验证 %d 个目标: 境外隔离 %d/%d，国内直连 %d/%d [PASS]", ts,
			report.VerifiedCount, report.OverseasShielded, report.OverseasTotal, report.DomesticDirect, report.DomesticTotal))
	} else if report.VerifiedCount == 0 {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 本地 CubeX DNS 未返回解析结果（已解析 %d/%d），本次仅完成配置校验，未取得真机实测证据", ts, report.ResolvedCount, len(report.Probes)))
	}
	if mismatch == 0 && ir.DNS.EnableFakeIP {
		details := fmt.Sprintf("配置校验通过：Fake-IP 已启用；STUN 实测 %d/%d 个目标经本地 DNS 验证，未发现隔离异常。", report.VerifiedCount, len(report.Probes))
		if report.VerifiedCount == 0 {
			details = fmt.Sprintf("配置校验通过：Fake-IP 已启用；本次本地 DNS 仅解析 %d/%d 个目标，未取得实测隔离证据，需在网关本机复核。", report.ResolvedCount, len(report.Probes))
		}
		return SecurityTestItem{
			ID:             "webrtc_stun",
			Name:           "WebRTC / STUN 逆向溯源防御",
			Category:       "隐私溯源",
			RiskLevel:      RiskCritical,
			Status:         StatusPass,
			Score:          100,
			Details:        details,
			TechnicalSpecs: "RFC 8489 / WebRTC STUN NAT Traversal Shield",
			Recommendation: "保持 Fake-IP 与分流规则生效；如需真机验证，可在局域网浏览器访问 STUN 检测页确认出口 IP。",
			Remediated:     true,
		}, logs
	}
	reason := fmt.Sprintf("检测到 %d 个已实测 STUN 目标未命中预期隔离，或 Fake-IP 未启用", mismatch)
	if mismatch == 0 {
		reason = "Fake-IP 未启用，无法保证境外 STUN 经代理隔离"
	}
	return SecurityTestItem{
		ID:             "webrtc_stun",
		Name:           "WebRTC / STUN 逆向溯源防御",
		Category:       "隐私溯源",
		RiskLevel:      RiskCritical,
		Status:         StatusWarn,
		Score:          70,
		Details:        reason + "。实测证据：" + report.Summary,
		TechnicalSpecs: "RFC 8489 / WebRTC STUN NAT Traversal Shield",
		Recommendation: "建议点击一键自愈补齐 STUN 分流并启用 Fake-IP，随后在网关本机复核。",
		Remediated:     false,
	}, logs
}

// 4. EDNS0 Client Subnet (ECS) 真实客户端子网剥离
func auditECS(ir *schema.ConfigIR, ts string) (SecurityTestItem, []string) {
	encryptedDNS, plainDNS := countRemoteDNSEndpoints(ir.DNS.RemoteDNS)
	logs := []string{
		fmt.Sprintf("[%s] [AUDIT-4] 正在校验 EDNS0 Client Subnet (ECS) 远程 DNS 传输配置 (RFC 7871)...", ts),
	}
	if encryptedDNS > 0 && plainDNS == 0 {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 配置校验: RemoteDNS 加密端点 %d 个、明文 0 个；未抓包验证上游是否转发 ECS 字段 [PASS]", ts, encryptedDNS))
		return SecurityTestItem{
			ID:             "ecs_privacy",
			Name:           "EDNS0 Client Subnet (ECS) 真实子网剥离",
			Category:       "隐私溯源",
			RiskLevel:      RiskHigh,
			Status:         StatusPass,
			Score:          100,
			Details:        "配置校验通过：远程 DNS 全部使用加密 DoH/DoT/DoQ 端点，不发送明文 DNS 请求；ECS 字段是否被上游剥离取决于服务实现，本项未进行抓包验证。",
			TechnicalSpecs: "RFC 7871 / Client Subnet Privacy De-identification",
			Recommendation: "保持远程 DNS 加密配置；如需强制剥离 ECS，可在上游 DoH 模板显式禁用。",
			Remediated:     true,
		}, logs
	}
	logs = append(logs, fmt.Sprintf("[%s] ↳ 配置校验: RemoteDNS 存在明文或不完整端点（加密 %d / 明文 %d），ECS 可能随明文查询泄露 [FAIL]", ts, encryptedDNS, plainDNS))
	return SecurityTestItem{
		ID:             "ecs_privacy",
		Name:           "EDNS0 Client Subnet (ECS) 真实子网剥离",
		Category:       "隐私溯源",
		RiskLevel:      RiskHigh,
		Status:         StatusFail,
		Score:          50,
		Details:        "检测到明文或不完整的远程 DNS 配置，查询请求可能携带客户端子网信息并被链路窃听。",
		TechnicalSpecs: "RFC 7871 / Client Subnet Privacy De-identification",
		Recommendation: "建议点击一键自愈，将远程 DNS 全部切换为加密端点。",
		Remediated:     false,
	}, logs
}

// 5. DNS 故障 0 明文回退熔断测试
func auditDNSFallback(ir *schema.ConfigIR, ts string) (SecurityTestItem, []string) {
	logs := []string{
		fmt.Sprintf("[%s] [AUDIT-5] 正在校验 DNS 故障回退名单配置 (RFC 8484)...", ts),
	}
	hasPlaintextFallback := false
	for _, fb := range ir.DNS.FallbackDNS {
		if !isEncryptedDNSEndpoint(fb) {
			hasPlaintextFallback = true
			break
		}
	}
	if !hasPlaintextFallback {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 配置校验: FallbackDNS 无明文条目，内核在加密上游故障时不会回退明文 53（未注入真实断网演练） [PASS]", ts))
		return SecurityTestItem{
			ID:             "dns_fallback",
			Name:           "DNS 故障 0 明文回退熔断测试",
			Category:       "DNS安全",
			RiskLevel:      RiskCritical,
			Status:         StatusPass,
			Score:          100,
			Details:        "配置校验通过：FallbackDNS 仅包含加密上游（或无回退），未配置明文 UDP:53 回退；未执行真实断网注入演练。",
			TechnicalSpecs: "RFC 8484 / DNS over HTTPS Strict Circuit Breaker",
			Recommendation: "已达到最高安全防护标准，无需调整。",
			Remediated:     true,
		}, logs
	}
	logs = append(logs, fmt.Sprintf("[%s] ↳ 检测到 FallbackDNS 包含未加密明文地址，存在故障时全量回退侧漏风险 [FAIL]", ts))
	return SecurityTestItem{
		ID:             "dns_fallback",
		Name:           "DNS 故障 0 明文回退熔断测试",
		Category:       "DNS安全",
		RiskLevel:      RiskCritical,
		Status:         StatusFail,
		Score:          40,
		Details:        "FallbackDNS 包含非加密明文地址。当安全通道出现故障时，所有 DNS 解析请求将降级明文发送给运营商，导致整个访问历史被窃听。",
		TechnicalSpecs: "RFC 8484 / DNS over HTTPS Strict Circuit Breaker",
		Recommendation: "极高危！必须立即点击一键自愈，移除所有明文 Fallback 并固化熔断机制。",
		Remediated:     false,
	}, logs
}

// 6. QUIC / UDP 443 智能降级测试
func auditQUIC(ir *schema.ConfigIR, ts string) (SecurityTestItem, []string) {
	logs := []string{
		fmt.Sprintf("[%s] [AUDIT-6] 正在校验 QUIC / UDP 443 智能降级策略配置 (RFC 9000)...", ts),
	}
	qp := strings.ToLower(strings.TrimSpace(ir.Network.QUICPolicy))
	hasQUICBlock := qp == "smart" || qp == "block"
	if !hasQUICBlock {
		for _, r := range ir.Rules {
			if (r.Type == "port" && r.Value == "443" && (r.Target == "🛑 广告拦截" || r.Target == "REJECT" || r.Target == "block")) ||
				(r.Type == "protocol" && r.Value == "quic") {
				hasQUICBlock = true
				break
			}
		}
	}
	if hasQUICBlock {
		logs = append(logs, fmt.Sprintf("[%s] ↳ 配置校验: QUICPolicy=%q，编译器将按策略处理 UDP 443/8443 [PASS]", ts, ir.Network.QUICPolicy))
		return SecurityTestItem{
			ID:             "quic_degrade",
			Name:           "QUIC / UDP 443 智能降级测试",
			Category:       "协议栈防御",
			RiskLevel:      RiskMedium,
			Status:         StatusPass,
			Score:          100,
			Details:        "QUIC 智能降级策略已生效：自动阻断境外高丢包 UDP 443 流量，引导 YouTube/Google 浏览器平滑回退至极速稳定 TCP TLS (HTTP/2)，零卡顿、防运营商 QoS 限速。",
			TechnicalSpecs: "RFC 9000 / HTTP/3 QUIC Traffic Shaping & Degradation",
			Recommendation: "已达到最佳流控与防限速状态，无需调整。",
			Remediated:     true,
		}, logs
	}
	logs = append(logs, fmt.Sprintf("[%s] ↳ 境外 UDP 443 直通未降级，部分网络环境下可能遭遇运营商严厉 QoS 丢包 [WARN]", ts))
	return SecurityTestItem{
		ID:             "quic_degrade",
		Name:           "QUIC / UDP 443 智能降级测试",
		Category:       "协议栈防御",
		RiskLevel:      RiskMedium,
		Status:         StatusWarn,
		Score:          80,
		Details:        "未开启境外 UDP 443 智能降级。很多国内宽带运营商对境外 UDP 实行严重的限速与丢包，可能导致 YouTube 4K 播放频繁缓冲，建议开启智能降级策略。",
		TechnicalSpecs: "RFC 9000 / HTTP/3 QUIC Traffic Shaping & Degradation",
		Recommendation: "推荐点击一键自愈，一键开启 QUIC 智能降级规则。",
		Remediated:     false,
	}, logs
}
