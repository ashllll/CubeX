package compiler

import (
	"fmt"

	stdnet "net"

	"log"

	"os"
	"regexp"

	"strings"

	"github.com/zyeyefyass/CubeX/internal/schema"

	"gopkg.in/yaml.v3"
)

// ResolveClashControllerBindHost determines the listen host for the Clash API controller.
// It always binds to 127.0.0.1 by default (whether ClashSecret is empty or set) and only
// binds to 0.0.0.0 when ALL LAN-exposure safeguards are explicitly satisfied:
// non-slot mode, AllowLAN enabled, a non-empty ClashSecret configured,
// CUBEX_LOCAL_CONTROLLER_ONLY not truthy, and CUBEX_EXPOSE_CONTROLLER_LAN explicitly truthy
// ("1"/"true"/"yes", case-insensitive). Unauthenticated controllers are never exposed on 0.0.0.0.
func ResolveClashControllerBindHost(netCfg schema.NetworkConfig, slotActive bool) string {
	if slotActive || !netCfg.AllowLAN || strings.TrimSpace(netCfg.ClashSecret) == "" {
		return "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_LOCAL_CONTROLLER_ONLY"))) {
	case "1", "true", "yes":
		return "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_EXPOSE_CONTROLLER_LAN"))) {
	case "1", "true", "yes":
		return "0.0.0.0"
	default:
		return "127.0.0.1"
	}
}

// isMRSAvailable checks whether a compiled binary Mihomo rule set exists on disk (>= 20 bytes).
// Small official sets such as xbox@cn.mrs are ~54 bytes upstream.
func isMRSAvailable(ruleFilename string) bool {
	return isRuleSetAvailable(ruleFilename, 19)
}

// BuildMihomo transcompiles CubeX Universal IR to production Mihomo config.yaml

func BuildMihomo(ir *schema.ConfigIR) ([]byte, error) {
	return BuildMihomoWithSlot(ir, nil)
}

// BuildMihomoWithSlot 支持传入 Make-Before-Break 瞬态双槽隔离参数（绝不污染持久化 config.ir.json）
func BuildMihomoWithSlot(ir *schema.ConfigIR, slot *SlotCompileOptions) ([]byte, error) {
	if ir == nil {
		return nil, fmt.Errorf("config IR is nil")
	}
	portableActive := slot != nil && slot.PortableMode
	hasCNDomainMRS := isMRSAvailable("./rules/cn_domain.mrs")
	if portableActive && strings.TrimSpace(slot.RuleBaseURL) == "" {
		hasCNDomainMRS = false
	}
	policy, err := CompilePolicy(ir, slot, PolicyOptions{HasCNDomainMRS: hasCNDomainMRS})
	if err != nil {
		return nil, err
	}
	ir = policy.IR
	hadOrigProxies, disabledNodes := policy.hadOriginalProxies, policy.disabledNodeNames
	net := ir.Network
	if net.MixedPort <= 0 {
		net.MixedPort = 7890
	}
	if net.RedirPort <= 0 {
		net.RedirPort = 7892
	}
	if net.TProxyPort <= 0 {
		net.TProxyPort = 7893
	}
	if net.ClashAPIPort <= 0 {
		net.ClashAPIPort = 9090
	}
	slotActive := policy.SlotEnabled
	dns := ir.DNS
	if strings.TrimSpace(dns.FakeIPRange) == "" {
		dns.FakeIPRange = "198.18.0.0/15"
	}
	proxyMode := string(ir.Meta.ProxyMode)
	if proxyMode == "" {
		proxyMode = string(schema.ModeRule)
	}
	isDirectPassthrough := policy.DirectPassthrough
	if isDirectPassthrough {
		proxyMode = string(schema.ModeDirect)
	}
	logLevel := "info"
	if ir.Meta.LogLevel != "" {
		logLevel = ir.Meta.LogLevel
	}
	extCtrlHost := ResolveClashControllerBindHost(net, slotActive)
	cfg := map[string]any{
		"mixed-port":          net.MixedPort,
		"allow-lan":           net.AllowLAN && !portableActive,
		"mode":                proxyMode,
		"log-level":           logLevel,
		"ipv6":                net.IPv6,
		"unified-delay":       true,
		"tcp-concurrent":      true,
		"geodata-mode":        true,
		"geodata-loader":      ResolveMemoryTierProfile().MihomoGeodataLoader,
		"find-process-mode":   "off",
		"keep-alive-idle":     30,
		"keep-alive-interval": 15,
	}
	if !portableActive {
		cfg["external-controller"] = fmt.Sprintf("%s:%d", extCtrlHost, net.ClashAPIPort)
		cfg["secret"] = net.ClashSecret
	}
	if slotActive {
		cfg["bind-address"] = "127.0.0.1"
	}
	if !portableActive && (!slotActive || !slot.DisableTProxy) {
		cfg["redir-port"] = net.RedirPort
		cfg["tproxy-port"] = net.TProxyPort
	}
	tunMTU := net.TunMTU
	if tunMTU <= 0 || tunMTU > 1400 {
		tunMTU = 1400
	}
	tunStack := net.TunStack
	if tunStack == "" {
		tunStack = "mixed"
	}
	legacyKernel, legacyRel := IsLegacyLinuxKernel()
	tunGSO := true
	tunEndpointIndepNAT := true
	if legacyKernel {
		// Linux 4.4.x kernels lack full TUN GSO / VirtioNetHdr offload support.
		tunStack = "gvisor"
		tunGSO = false
		tunEndpointIndepNAT = false
		log.Printf("[Compiler] 检测到 Linux 老内核 (%s)，Mihomo TUN 自动启用 gvisor 兼容模式并关闭 GSO", legacyRel)
	}
	// TUN Configuration (Zero-copy gvisor/mixed stack with local subnet bypass)
	tunEnabled := true
	if envDisable := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_DISABLE_TUN"))); envDisable == "1" || envDisable == "true" {
		tunEnabled = false
	}
	tunAutoRoute := true
	if slotActive && slot.DisableAutoRoute {
		tunAutoRoute = false
	}
	tunCfg := map[string]any{
		"enable":                   tunEnabled,
		"stack":                    tunStack,
		"auto-route":               tunAutoRoute,
		"auto-redirect":            false,
		"auto-detect-interface":    true,
		"strict-route":             false,
		"dns-mode":                 "hijack",
		"mtu":                      tunMTU,
		"gso":                      tunGSO,
		"gso-max-size":             65536,
		"udp-timeout":              60,
		"endpoint-independent-nat": tunEndpointIndepNAT,
	}
	if !portableActive && net.TunInterface != "" {
		tunCfg["device"] = net.TunInterface
	}
	if slotActive && net.TunIPv4 != "" {
		tunCfg["inet4-address"] = []string{net.TunIPv4}
	}
	// 飞牛 / NAS 宿主机共生零冲突架构：
	// 默认收敛 TUN 路由至 Fake-IP 网段 (198.18.0.0/15 与 fc00::/18)，不再强占宿主机 0.0.0.0/0。
	// 便携随身模式下放开全局代理接管并显式排除家庭/企业内网网段，防止回到 Wi-Fi 时产生流量环路。
	if portableActive {
		excl := portableLANBypassCIDRs()
		if net.IPv6 && (!legacyKernel || HasKernelIPv6Stack()) {
			excl = append(excl, "fc00::/7", "fe80::/10", "::1/128")
		}
		tunCfg["route-exclude-address"] = excl
	} else if !net.RouteAllTraffic {
		routeAddrs := []string{"198.18.0.0/15"}
		if net.IPv6 && (!legacyKernel || HasKernelIPv6Stack()) {
			routeAddrs = append(routeAddrs, "fc00::/18")
		}
		tunCfg["route-address"] = routeAddrs
	} else {
		tunCfg["route-exclude-address"] = portableLANBypassCIDRs()
	}
	tunCfg["dns-hijack"] = []string{
		"tcp://any:53",
		"udp://any:53",
	}
	cfg["tun"] = tunCfg
	// Sniffer (Optimized for zero Fake-IP corruption & preserving true TLS/HTTP/QUIC SNI)
	// Note: In Mihomo, force-dns-mapping=true forces SNI/Host sniffing & destination override even when
	// traffic matched a Fake-IP/DNS mapping, eliminating stale cache.db collisions after dual-core hot-switches.
	// parse-pure-ip=true simultaneously sniffs traffic targeting sing-box's orthogonal Fake-IP pool (198.19.0.0/16).
	cfg["sniffer"] = map[string]any{
		"enable":               true,
		"force-dns-mapping":    true,
		"parse-pure-ip":        true,
		"override-destination": true,
		"sniff": map[string]any{
			"HTTP": map[string]any{
				"ports":                []any{80, "8080-8880"},
				"override-destination": true,
			},
			"TLS": map[string]any{
				"ports":                []int{443, 8443},
				"override-destination": true,
			},
			"QUIC": map[string]any{
				"ports":                []int{443, 8443},
				"override-destination": true,
			},
		},
		"skip-domain": []string{
			"dlg.io.mi.com",
			"+.mijia.tech",
			"+.io.mi.com",
			"+.homekit.apple.com",
			"+.push.apple.com",
		},
	}
	// Profile for persistent selection storage (<=256MB 关闭 store-fake-ip 防双倍占用物理内存)
	memProf := ResolveMemoryTierProfile()
	cfg["profile"] = map[string]any{
		"store-selected": true,
		"store-fake-ip":  memProf.StoreFakeIPPersist,
	}
	// Determine outbound proxy group for remote DoH queries
	foreignGroup := policy.ForeignGroup
	if foreignGroup == "" {
		foreignGroup = "DIRECT"
	}
	// DNS Configuration (Mihomo v1.19+ anti-leak & proxy-server bootstrap)
	dnsPort := net.DNSPort
	if dnsPort == 0 || dnsPort == 1053 {
		dnsPort = 53
	}
	hasCNIPMRS := isMRSAvailable("./rules/cn_ip.mrs")
	hasCNNotDomainMRS := isMRSAvailable("./rules/cn_not_domain.mrs")
	hasGFWMRS := isMRSAvailable("./rules/gfw_domain.mrs")
	if portableActive && strings.TrimSpace(slot.RuleBaseURL) == "" {
		hasCNDomainMRS = false
		hasCNIPMRS = false
		hasCNNotDomainMRS = false
		hasGFWMRS = false
	}
	var availableLayer4DirectTags []string
	if !(portableActive && strings.TrimSpace(slot.RuleBaseURL) == "") {
		for _, d := range mihomoLayer4DirectMRSSets {
			if isMRSAvailable(d.filename) {
				availableLayer4DirectTags = append(availableLayer4DirectTags, d.tag)
			}
		}
	}
	directDNSList := []string{
		"223.5.5.5",
		"119.29.29.29",
	}
	if len(dns.DirectDNS) > 0 {
		customDirect := make([]string, 0, len(dns.DirectDNS))
		for _, d := range dns.DirectDNS {
			if s := strings.TrimSpace(d); s != "" {
				customDirect = append(customDirect, s)
			}
		}
		if len(customDirect) > 0 {
			directDNSList = customDirect
		}
	}
	for i, d := range directDNSList {
		if !isOverseasDNSEndpoint(d) {
			directDNSList[i] = FormatMihomoDirectDNS(d)
		}
	}
	hasRealProxy := policy.HasUsableProxies
	hasProxyPath := policy.HasProxyPath
	var fallbackDNSList []string
	if hasProxyPath {
		rawRemote := dns.RemoteDNS
		if len(rawRemote) == 0 {
			rawRemote = dns.FallbackDNS
		}
		if len(rawRemote) > 0 {
			customRemote := make([]string, 0, len(rawRemote))
			for _, d := range rawRemote {
				s := FormatMihomoDoHWithProxy(d, foreignGroup)
				if s != "" {
					customRemote = append(customRemote, s)
				}
			}
			if len(customRemote) > 0 {
				fallbackDNSList = customRemote
			}
		}
		if len(fallbackDNSList) == 0 {
			fallbackDNSList = []string{
				FormatMihomoDoHWithProxy("https://1.1.1.1/dns-query", foreignGroup),
				FormatMihomoDoHWithProxy("https://8.8.8.8/dns-query", foreignGroup),
			}
		}
	} else {
		// Pure-direct or zero-proxy mode: NEVER dial overseas DoH directly or downgrade to plaintext UDP 1.1.1.1:53.
		seenFallback := make(map[string]struct{})
		addFallback := func(ep string) {
			ep = strings.TrimSpace(ep)
			if ep == "" {
				return
			}
			if _, dup := seenFallback[ep]; !dup {
				seenFallback[ep] = struct{}{}
				fallbackDNSList = append(fallbackDNSList, ep)
			}
		}
		addFallback(FormatMihomoDirectDNS("https://dns.alidns.com/dns-query"))
		for _, d := range directDNSList {
			if !isOverseasDNSEndpoint(d) {
				addFallback(FormatMihomoDirectDNS(d))
			}
		}
	}
	dnsPolicy := policy.DNSPolicy
	cleanFakeIPFilterRules := insertLayer4FakeIPRealIPRules(dnsPolicy.MihomoFakeIPFilterRules, availableLayer4DirectTags, dnsPolicy.MihomoUserFakeIPPrefixLen)
	dnsListenHost := "0.0.0.0"
	effectiveDNSPort := dnsPort
	if slotActive || !net.AllowLAN {
		dnsListenHost = "127.0.0.1"
	} else if portableActive {
		dnsListenHost = "127.0.0.1"
		effectiveDNSPort = 1053
	}
	dnsMap := map[string]any{
		"enable":            true,
		"cache-algorithm":   "arc",
		"cache-size":        ResolveMemoryTierProfile().MihomoDNSCacheSize,
		"serve-stale":       true,
		"independent-cache": true,
		"prefer-h3":         false,
		"strategy":          "prefer_ipv4",
		"listen":            fmt.Sprintf("%s:%d", dnsListenHost, effectiveDNSPort),
		"ipv6":              net.IPv6,
		"default-nameserver": []string{
			"223.5.5.5",
			"119.29.29.29",
		},
		"proxy-server-nameserver": []string{
			"223.5.5.5",
			"119.29.29.29",
		},
		"direct-nameserver": directDNSList,
	}
	enabledTargets := collectEnabledRoutingTargets(ir)
	if isDirectPassthrough {
		// 安全直通暂停模式：保持 53 端口在线并关闭 Fake-IP，直接由直连 DNS 返回真实公网 IP
		dnsMap["enhanced-mode"] = "normal"
		dnsMap["nameserver"] = directDNSList
		dnsMap["respect-rules"] = false
		dnsMap["use-hosts"] = true
		dnsMap["use-system-hosts"] = false
	} else {
		if dns.EnableFakeIP {
			dnsMap["enhanced-mode"] = "fake-ip"
			dnsMap["fake-ip-range"] = policy.MihomoFakeIPRange
			dnsMap["fake-ip-ttl"] = 1
			dnsMap["fake-ip-filter-mode"] = "rule"
			dnsMap["fake-ip-filter"] = cleanFakeIPFilterRules
		} else {
			dnsMap["enhanced-mode"] = "normal"
		}
		// Ordered insertion guarantees Mihomo's first-match-wins nameserver-policy matches:
		//   (a) LAN / localhost / internal static keys -> directDNSList
		//   (b) User override keys (ForceGroupRules, specificity-ordered ForceProxyDomains/ForceDirectDomains, PT/DDNS) -> strictly above all rule-set: keys
		//   (c) Layer 4 download/CN rule-set: keys -> directDNSList
		//   (d) rule-set:cn_domain -> directDNSList (plus GameProxySuffixes after Layer 4)
		//   (e) Catch-all rule-set:cn_not_domain_mrs & rule-set:gfw_mrs -> fallbackDNSList (strictly last)
		applyUserOverridesNSPolicy := func(nsPolicy *orderedYAMLMap) {
			for _, fg := range dnsPolicy.ForceGroupRules {
				if fg.Group == "REJECT" || (fg.Type != "DOMAIN" && fg.Type != "DOMAIN-SUFFIX") {
					continue
				}
				key := fg.Pattern
				if fg.Type == "DOMAIN-SUFFIX" {
					key = "+." + fg.Pattern
				}
				if fg.Group == "DIRECT" {
					nsPolicy.SetIfAbsent(key, directDNSList)
				} else if _, ok := enabledTargets[fg.Group]; ok {
					nsPolicy.SetIfAbsent(key, fallbackDNSList)
				}
			}
			for _, entry := range MergeOverrideDomainRules(dnsPolicy.ForceProxyDomains, dnsPolicy.ForceDirectDomains) {
				if entry.IsProxy {
					nsPolicy.SetIfAbsent("+."+entry.Domain, fallbackDNSList)
				} else {
					nsPolicy.SetIfAbsent("+."+entry.Domain, directDNSList)
				}
			}
			for _, pat := range dnsPolicy.MihomoProxyNSPolicyDomains {
				nsPolicy.SetIfAbsent(pat, fallbackDNSList)
			}
			for _, pat := range dnsPolicy.MihomoDirectNSPolicyDomains {
				nsPolicy.SetIfAbsent(pat, directDNSList)
			}
		}
		applyLayer4NSPolicy := func(nsPolicy *orderedYAMLMap) {
			for _, tag := range availableLayer4DirectTags {
				nsPolicy.SetIfAbsent("rule-set:"+tag, directDNSList)
			}
		}
		applyGameProxyNSPolicy := func(nsPolicy *orderedYAMLMap) {
			if hasProxyPath {
				for _, pat := range dnsPolicy.MihomoGameProxyNSPolicyDomains {
					nsPolicy.SetIfAbsent(pat, fallbackDNSList)
				}
			}
		}
		if hasCNDomainMRS {
			nsPolicy := newOrderedYAMLMap(len(availableLayer4DirectTags) + len(dnsPolicy.MihomoDirectNSPolicyDomains) + len(dnsPolicy.MihomoProxyNSPolicyDomains) + 16)
			// (a) LAN / localhost / internal static keys
			for _, k := range []string{"*.lan", "*.local", "*.home", "*.internal", "*.home.arpa", "*.localdomain", "localhost"} {
				nsPolicy.Set(k, directDNSList)
			}
			// (b) Explicit user overrides (strictly above +.cn and all rule-set: keys)
			applyUserOverridesNSPolicy(nsPolicy)
			// (c) +.cn and Layer 4 download/CN rule-set: keys
			nsPolicy.SetIfAbsent("+.cn", directDNSList)
			applyLayer4NSPolicy(nsPolicy)
			// (d) Domestic cn_domain + GameProxySuffixes (below Layer 4 CDN direct)
			nsPolicy.SetIfAbsent("rule-set:cn_domain", directDNSList)
			applyGameProxyNSPolicy(nsPolicy)
			// (e) Catch-all overseas rule-set: keys (strictly last)
			if hasProxyPath && hasCNNotDomainMRS {
				nsPolicy.SetIfAbsent("rule-set:cn_not_domain_mrs", fallbackDNSList)
			}
			if hasProxyPath && hasGFWMRS {
				nsPolicy.SetIfAbsent("rule-set:gfw_mrs", fallbackDNSList)
			}
			dnsMap["nameserver"] = fallbackDNSList
			dnsMap["respect-rules"] = true
			dnsMap["use-hosts"] = true
			dnsMap["use-system-hosts"] = false
			dnsMap["nameserver-policy"] = nsPolicy
		} else {
			dnsMap["nameserver"] = directDNSList
			dnsMap["fallback"] = fallbackDNSList
			dnsMap["respect-rules"] = true
			dnsMap["use-hosts"] = true
			dnsMap["use-system-hosts"] = false
			dnsMap["fallback-filter"] = map[string]any{
				"geoip":      true,
				"geoip-code": "CN",
				"ipcidr": []string{
					"240.0.0.0/4",
				},
			}
			nsPolicy := newOrderedYAMLMap(len(availableLayer4DirectTags) + len(dnsPolicy.MihomoDirectNSPolicyDomains) + len(dnsPolicy.MihomoProxyNSPolicyDomains) + 8)
			// (a) Private / LAN
			nsPolicy.Set("geosite:private", directDNSList)
			// (b) Explicit user overrides
			applyUserOverridesNSPolicy(nsPolicy)
			// (c) Layer 4 download/CN rule-set: keys
			applyLayer4NSPolicy(nsPolicy)
			// (d) Domestic geosite + GameProxySuffixes
			nsPolicy.SetIfAbsent("geosite:cn,private", directDNSList)
			nsPolicy.SetIfAbsent("geosite:cn", directDNSList)
			applyGameProxyNSPolicy(nsPolicy)
			// (e) Overseas catch-all (strictly last)
			nsPolicy.SetIfAbsent("geosite:geolocation-!cn", fallbackDNSList)
			dnsMap["nameserver-policy"] = nsPolicy
		}
	}
	cfg["dns"] = dnsMap
	// Static DNS bootstrap hosts mapping & DNS Rewrite rules
	hostsMap := map[string]any{
		"dns.google":         []string{"8.8.8.8", "8.8.4.4"},
		"cloudflare-dns.com": []string{"1.1.1.1", "1.0.0.1"},
		"dns.alidns.com":     []string{"223.5.5.5", "223.6.6.6"},
		"doh.pub":            []string{"1.12.12.12", "120.53.53.53"},
	}
	if !portableActive {
		hostsMap["probe.test"] = "127.0.0.1"
		hostsMap["probe.internal"] = "127.0.0.1"
		hostsMap[policy.HealthSentinelHost] = policy.HealthSentinelIPv4
		if lanIP := ResolveCubexLocalIPv4(ir.Network.LocalLANIP); lanIP != "" {
			hostsMap[CubexLocalHostname] = lanIP
		}
	}
	for _, rw := range policy.DNSRewrites {
		domainClean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rw.Domain)), ".")
		targetClean := strings.TrimSuffix(strings.TrimSpace(rw.Target), ".")
		if domainClean == "" || targetClean == "" {
			continue
		}
		switch schema.DNSRewriteType(strings.ToUpper(strings.TrimSpace(string(rw.Type)))) {
		case schema.DNSRewriteTypeA:
			if ip := stdnet.ParseIP(targetClean); ip != nil && ip.To4() != nil {
				hostsMap[domainClean] = ip.To4().String()
			}
		case schema.DNSRewriteTypeAAAA:
			if ip := stdnet.ParseIP(targetClean); ip != nil && ip.To4() == nil {
				hostsMap[domainClean] = ip.String()
			}
		default:
			hostsMap[domainClean] = targetClean
		}
	}
	cfg["hosts"] = hostsMap
	// Proxies (Preserve RawConfig for VLESS Reality, AnyTLS, Hysteria 2, and TUIC)
	proxiesList := make([]map[string]any, 0, len(ir.Proxies))
	for _, p := range ir.Proxies {
		if schema.IsProxyNodeDisabled(p, ir.Subscriptions) {
			continue
		}
		ptype := strings.ToLower(p.Type)
		if ptype == "direct" || ptype == "block" || ptype == "reject" || ptype == "" {
			continue
		}
		if p.Server == "" || p.Port <= 0 || p.Name == "" {
			continue
		}
		if schema.IsInformationalOrInvalidNode(p.Name) {
			continue
		}
		if !net.IPv6 && isProxyIPv6Literal(p) {
			continue
		}
		pMap := make(map[string]any)
		for k, v := range p.RawConfig {
			pMap[k] = v
		}
		if pMap["type"] == nil && p.Type != "" {
			pMap["type"] = p.Type
		}
		if p.UUID != "" && pMap["uuid"] == nil {
			pMap["uuid"] = p.UUID
		}
		if p.Password != "" && pMap["password"] == nil && pMap["psk"] == nil {
			pMap["password"] = p.Password
		}
		if p.Cipher != "" && pMap["cipher"] == nil {
			pMap["cipher"] = p.Cipher
		}
		if p.TLS {
			if _, ok := pMap["tls"]; !ok {
				pMap["tls"] = true
			}
			if p.SNI != "" && pMap["servername"] == nil && pMap["sni"] == nil {
				pMap["servername"] = p.SNI
			}
			pMap["skip-cert-verify"] = true // 🛡️ 强制跳过验证，免疫节点多域名证书不匹配断网
			if len(p.ALPN) > 0 && pMap["alpn"] == nil {
				pMap["alpn"] = p.ALPN
			}
		}
		if p.Network != "" && pMap["network"] == nil && pMap["transport"] == nil {
			pMap["network"] = p.Network
		}
		netNorm := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", pMap["network"])))
		if pMap["network"] == nil {
			netNorm = strings.ToLower(strings.TrimSpace(p.Network))
		}
		if netNorm == "grpc" {
			grpcOpts, ok := pMap["grpc-opts"].(map[string]any)
			if !ok {
				grpcOpts = make(map[string]any)
			}
			if p.Path != "" && grpcOpts["grpc-service-name"] == nil {
				grpcOpts["grpc-service-name"] = p.Path
			}
			if sanitized, ok := sanitizeTransportNestedOpts("grpc-opts", grpcOpts); ok {
				pMap["grpc-opts"] = sanitized
			} else {
				pMap["grpc-opts"] = grpcOpts
			}
		} else if netNorm == "ws" {
			wsOpts, ok := pMap["ws-opts"].(map[string]any)
			if !ok {
				wsOpts = make(map[string]any)
			}
			if p.Path != "" && wsOpts["path"] == nil {
				wsOpts["path"] = p.Path
			}
			if sanitized, ok := sanitizeTransportNestedOpts("ws-opts", wsOpts); ok {
				pMap["ws-opts"] = sanitized
			} else {
				pMap["ws-opts"] = wsOpts
			}
		} else if netNorm == "httpupgrade" {
			huOpts, ok := pMap["httpupgrade-opts"].(map[string]any)
			if !ok {
				huOpts = make(map[string]any)
			}
			if p.Path != "" && huOpts["path"] == nil {
				huOpts["path"] = p.Path
			}
			if sanitized, ok := sanitizeTransportNestedOpts("httpupgrade-opts", huOpts); ok {
				pMap["httpupgrade-opts"] = sanitized
			} else {
				pMap["httpupgrade-opts"] = huOpts
			}
		} else if netNorm == "xhttp" || netNorm == "splithttp" {
			pMap["network"] = "xhttp"
			xhOpts, ok := pMap["xhttp-opts"].(map[string]any)
			if !ok {
				xhOpts = make(map[string]any)
			}
			if p.Path != "" && xhOpts["path"] == nil {
				xhOpts["path"] = p.Path
			}
			if sanitized, ok := sanitizeTransportNestedOpts("xhttp-opts", xhOpts); ok {
				pMap["xhttp-opts"] = sanitized
			} else {
				pMap["xhttp-opts"] = xhOpts
			}
		}
		if p.Flow != "" && pMap["flow"] == nil {
			pMap["flow"] = p.Flow
		}
		pMap["name"] = p.Name
		pMap["server"] = p.Server
		pMap["port"] = p.Port
		pMap["udp"] = true
		ptypeLower := strings.ToLower(p.Type)
		if ptypeLower == "vless" || ptypeLower == "vmess" || ptypeLower == "trojan" || ptypeLower == "shadowsocks" || ptypeLower == "ss" {
			// Align with singbox.go: pass through tfo only when explicitly enabled in RawConfig
			// so residential ISP ONTs / legacy routers do not drop TFO SYN packets.
			if tfo, ok := p.RawConfig["tfo"].(bool); ok && tfo {
				pMap["tfo"] = true
			} else {
				delete(pMap, "tfo")
			}
		}
		// Sanitize sing-box / raw config artifacts for Mihomo
		if tlsMap, ok := pMap["tls"].(map[string]any); ok {
			pMap["tls"] = true
			if en, exists := tlsMap["enabled"].(bool); exists && !en {
				delete(pMap, "tls")
			}
			if sni, exists := tlsMap["server_name"].(string); exists && sni != "" {
				pMap["servername"] = sni
			}
			pMap["skip-cert-verify"] = true // 🛡️ 强制跳过证书验证
			if alpn, exists := tlsMap["alpn"].([]any); exists && len(alpn) > 0 {
				pMap["alpn"] = alpn
			}
			if reality, exists := tlsMap["reality"].(map[string]any); exists {
				if rEn, ok := reality["enabled"].(bool); ok && rEn {
					realityOpts := make(map[string]any)
					if pk, ok := reality["public_key"].(string); ok && pk != "" {
						realityOpts["public-key"] = pk
					}
					if sid, ok := reality["short_id"].(string); ok && sid != "" {
						realityOpts["short-id"] = sid
						if spx, ok := reality["spider_x"].(string); ok && spx != "" {
							realityOpts["spider-x"] = spx
						} else if spx, ok := reality["spider-x"].(string); ok && spx != "" {
							realityOpts["spider-x"] = spx
						}
					}
					pMap["reality-opts"] = realityOpts
				}
			}
			if utls, exists := tlsMap["utls"].(map[string]any); exists {
				if fp, ok := utls["fingerprint"].(string); ok && fp != "" {
					pMap["client-fingerprint"] = fp
				}
			}
		} else if _, ok := pMap["tls"].(bool); !ok {
			if p.TLS {
				pMap["tls"] = true
			} else {
				delete(pMap, "tls")
			}
		}
		if transport, ok := pMap["transport"].(map[string]any); ok {
			if tType, ok := transport["type"].(string); ok && tType != "" {
				tNorm := strings.ToLower(strings.TrimSpace(tType))
				if tNorm == "splithttp" {
					tNorm = "xhttp"
				}
				pMap["network"] = tNorm
				switch tNorm {
				case "ws":
					wsOpts := make(map[string]any)
					if path := UnwrapScalarString(transport["path"]); path != "" {
						wsOpts["path"] = path
					}
					if hdrs := normalizeRawStringHeaderMap(transport["headers"]); len(hdrs) > 0 {
						wsOpts["headers"] = hdrs
					}
					pMap["ws-opts"] = wsOpts
				case "grpc":
					grpcOpts := make(map[string]any)
					if sn := UnwrapScalarString(transport["service_name"]); sn != "" {
						grpcOpts["grpc-service-name"] = sn
					}
					pMap["grpc-opts"] = grpcOpts
				case "httpupgrade":
					huOpts := make(map[string]any)
					if path := UnwrapScalarString(transport["path"]); path != "" {
						huOpts["path"] = path
					}
					if host := UnwrapScalarString(transport["host"]); host != "" {
						huOpts["host"] = host
					}
					if hdrs := normalizeRawStringHeaderMap(transport["headers"]); len(hdrs) > 0 {
						huOpts["headers"] = hdrs
					}
					pMap["httpupgrade-opts"] = huOpts
				case "xhttp":
					xhOpts := make(map[string]any)
					if path := UnwrapScalarString(transport["path"]); path != "" {
						xhOpts["path"] = path
					}
					if host := UnwrapScalarString(transport["host"]); host != "" {
						xhOpts["host"] = host
					}
					if mode := UnwrapScalarString(transport["mode"]); mode != "" {
						xhOpts["mode"] = mode
					}
					if hdrs := normalizeRawStringHeaderMap(transport["headers"]); len(hdrs) > 0 {
						xhOpts["headers"] = hdrs
					}
					pMap["xhttp-opts"] = xhOpts
				}
			}
			delete(pMap, "transport")
		}
		// Clean sing-box specific outbounds keys that crash Mihomo
		delete(pMap, "tag")
		delete(pMap, "server_port")
		delete(pMap, "utls")
		delete(pMap, "security")
		// Normalize method to cipher for Mihomo
		if m, ok := pMap["method"].(string); ok && m != "" {
			if _, ok := pMap["cipher"]; !ok || pMap["cipher"] == "" {
				pMap["cipher"] = m
			}
			delete(pMap, "method")
		}
		if p.Cipher != "" {
			if _, ok := pMap["cipher"]; !ok || pMap["cipher"] == "" {
				pMap["cipher"] = p.Cipher
			}
		}
		// Normalize Type for Mihomo (Clash Meta)
		if ptype == "shadowsocks" {
			ptype = "ss"
		} else if ptype == "shadowsocksr" {
			ptype = "ssr"
		} else if ptype == "socks" || ptype == "socks5h" {
			ptype = "socks5"
		} else if ptype == "https" {
			ptype = "http"
			pMap["tls"] = true
		}
		pMap["type"] = ptype
		// Mihomo strict validation fixes
		if ptype == "vmess" {
			if p.UUID == "" {
				continue
			}
			if _, ok := pMap["cipher"]; !ok || pMap["cipher"] == "" {
				pMap["cipher"] = "auto"
			}
			if _, ok := pMap["alterId"]; !ok {
				pMap["alterId"] = 0
			}
		} else if ptype == "vless" {
			if p.UUID == "" {
				continue
			}
			delete(pMap, "alterId")
			if cStr, ok := pMap["cipher"].(string); ok {
				cTrim := strings.TrimSpace(cStr)
				if cTrim == "" || strings.EqualFold(cTrim, "auto") {
					delete(pMap, "cipher")
				}
			}
		} else if ptype == "ss" {
			cipher := ""
			if c, ok := pMap["cipher"].(string); ok && c != "" {
				cipher = strings.ToLower(c)
			} else if p.Cipher != "" {
				cipher = strings.ToLower(p.Cipher)
			}
			if !ValidSSCiphers[cipher] {
				log.Printf("[Compiler] Skipping invalid SS proxy %s: unsupported cipher %s", p.Name, cipher)
				continue
			}
			pMap["cipher"] = cipher
			pwd, _ := pMap["password"].(string)
			if pwd == "" {
				pwd = p.Password
			}
			if pwd == "" {
				log.Printf("[Compiler] Skipping SS proxy %s: missing password", p.Name)
				continue
			}
			if strings.HasPrefix(cipher, "2022-") {
				cleanPwd, ok := CleanSS2022Password(cipher, pwd)
				if !ok {
					log.Printf("[Compiler] Skipping SS-2022 proxy %s: invalid or multi-user password %s", p.Name, pwd)
					continue
				}
				pMap["password"] = cleanPwd
			} else {
				pMap["password"] = pwd
			}
		} else if ptype == "ssr" {
			if m, ok := pMap["method"].(string); ok && m != "" {
				pMap["cipher"] = m
				delete(pMap, "method")
			}
		} else if ptype == "hysteria2" || ptype == "hy2" {
			pMap["type"] = "hysteria2"
			ptype = "hysteria2"
			ports := p.Ports
			if ports == "" && p.RawConfig != nil {
				if pts, ok := p.RawConfig["ports"].(string); ok && pts != "" {
					ports = pts
				} else if mpt, ok := p.RawConfig["mport"].(string); ok && mpt != "" {
					ports = mpt
				}
			}
			if ports != "" {
				mihomoPorts := strings.ReplaceAll(ports, ":", "-")
				pMap["ports"] = mihomoPorts
				pMap["mport"] = mihomoPorts
				pMap["hop-interval"] = 30
			}
			// 🛡️ 修复：若 obfs 为 map (如 sing-box 订阅解析出的 {"type":"salamander","password":"..."})，转换为 Mihomo 格式
			if obfsMap, ok := pMap["obfs"].(map[string]any); ok {
				oType, _ := obfsMap["type"].(string)
				oType = strings.TrimSpace(oType)
				if oType != "" {
					pMap["obfs"] = oType
				} else {
					delete(pMap, "obfs")
				}
				if oPwd, ok := obfsMap["password"].(string); ok && strings.TrimSpace(oPwd) != "" {
					pMap["obfs-password"] = strings.TrimSpace(oPwd)
				}
			}
			if obfsPass, ok := pMap["obfs-password"].(string); !ok || strings.TrimSpace(obfsPass) == "" {
				if altPass, ok := pMap["obfs_password"].(string); ok && strings.TrimSpace(altPass) != "" {
					pMap["obfs-password"] = strings.TrimSpace(altPass)
					delete(pMap, "obfs_password")
				}
			}
			// 🛡️ 防护：obfs 为 "none"（忽略大小写）或缺少非空 obfs-password 时移除 obfs 与 obfs-password，防止劣质订阅报错中断启动
			obfsType, _ := pMap["obfs"].(string)
			obfsType = strings.TrimSpace(obfsType)
			obfsPass, _ := pMap["obfs-password"].(string)
			obfsPass = strings.TrimSpace(obfsPass)
			if obfsType == "" || strings.EqualFold(obfsType, "none") || obfsPass == "" {
				delete(pMap, "obfs")
				delete(pMap, "obfs-password")
				delete(pMap, "obfs_password")
			} else {
				pMap["obfs"] = obfsType
				pMap["obfs-password"] = obfsPass
			}
		} else if ptype == "anytls" {
			pMap["type"] = "anytls"
			if pwd, ok := pMap["password"].(string); !ok || pwd == "" {
				pMap["password"] = p.Password
			}
			sni := p.SNI
			if sni == "" {
				if s, ok := pMap["sni"].(string); ok && s != "" {
					sni = s
				} else if s, ok := pMap["servername"].(string); ok && s != "" {
					sni = s
				}
			}
			if sni != "" {
				pMap["sni"] = sni
			}
			delete(pMap, "servername")
			if len(p.ALPN) > 0 && pMap["alpn"] == nil {
				pMap["alpn"] = p.ALPN
			}
			explicitSkipSet := false
			explicitSkipVal := false
			if p.RawConfig != nil {
				if rawVal, has := p.RawConfig["skip-cert-verify"]; has {
					if b, ok := rawVal.(bool); ok {
						explicitSkipSet = true
						explicitSkipVal = b
					}
				}
			}
			if p.SkipCertVerify {
				pMap["skip-cert-verify"] = true
			} else if explicitSkipSet {
				pMap["skip-cert-verify"] = explicitSkipVal
			}
			pMap["udp"] = true
			if _, ok := pMap["client-fingerprint"]; !ok && p.RawConfig != nil {
				if fp, ok := p.RawConfig["client-fingerprint"].(string); ok && fp != "" {
					pMap["client-fingerprint"] = fp
				}
			}
		} else if ptype == "snell" {
			pMap["type"] = "snell"
			if psk, ok := pMap["psk"].(string); !ok || psk == "" {
				if pwd, ok := pMap["password"].(string); ok && pwd != "" {
					pMap["psk"] = pwd
				} else if p.Password != "" {
					pMap["psk"] = p.Password
				}
			}
			delete(pMap, "password")
			delete(pMap, "udp_over_tcp")
			if _, ok := pMap["version"]; !ok {
				pMap["version"] = 6
			}
		} else if ptype == "socks5" || ptype == "http" {
			delete(pMap, "version")
			if u, ok := pMap["username"].(string); !ok || strings.TrimSpace(u) == "" {
				if p.RawConfig != nil {
					if ru, ok := p.RawConfig["username"].(string); ok && strings.TrimSpace(ru) != "" {
						pMap["username"] = strings.TrimSpace(ru)
					}
				}
			}
			if pwd, ok := pMap["password"].(string); !ok || pwd == "" {
				if p.Password != "" {
					pMap["password"] = p.Password
				}
			}
			if ptype == "socks5" {
				if _, ok := pMap["udp"]; !ok {
					pMap["udp"] = true
				}
			} else if p.TLS {
				pMap["tls"] = true
				if p.SNI != "" {
					pMap["sni"] = p.SNI
				}
				if p.SkipCertVerify {
					pMap["skip-cert-verify"] = true
				}
			}
		}
		// Filter out protocols that Mihomo cannot parse to avoid daemon abort
		switch ptype {
		case "ss", "ssr", "vmess", "vless", "trojan", "socks5", "http", "snell", "wireguard", "tuic", "hysteria", "hysteria2", "anytls":
			proxiesList = append(proxiesList, pMap)
		default:
			// Unsupported protocol in Mihomo - safely skip
			continue
		}
	}
	cfg["proxies"] = proxiesList
	// Build set of all known valid target names (proxies + group names)
	validTargets := make(map[string]bool)
	validTargets["DIRECT"] = true
	validTargets["REJECT"] = true
	validTargets["COMPATIBLE"] = true
	validTargets["PASS"] = true
	for _, p := range proxiesList {
		if name, ok := p["name"].(string); ok {
			validTargets[name] = true
		}
	}
	enabledGroups := make(map[string]bool, len(ir.Groups))
	disabledGroups := make(map[string]bool, len(ir.Groups))
	for _, g := range ir.Groups {
		if g.Name == "" {
			continue
		}
		validTargets[g.Name] = true
		if g.Disabled {
			disabledGroups[g.Name] = true
		} else {
			enabledGroups[g.Name] = true
		}
	}
	isGroupEnabled := func(name string) bool {
		return enabledGroups[name] && validTargets[name]
	}
	subNameByID := make(map[string]string, len(ir.Subscriptions))
	for _, s := range ir.Subscriptions {
		if s.ID != "" && s.Name != "" {
			subNameByID[s.ID] = s.Name
		}
	}
	proxySubByName := make(map[string]string, len(ir.Proxies))
	for _, pr := range ir.Proxies {
		if pr.Name != "" && pr.SubID != "" {
			proxySubByName[pr.Name] = pr.SubID
		}
	}
	for _, pMap := range proxiesList {
		pName, _ := pMap["name"].(string)
		subID := proxySubByName[pName]
		for _, field := range []string{"dialer-proxy", "underlying-proxy"} {
			if rawRef, exists := pMap[field]; exists && rawRef != nil {
				rawStr := strings.TrimSpace(fmt.Sprintf("%v", rawRef))
				resolved, remapped, ok := ResolveDialerProxyTarget(pName, subID, rawStr, subNameByID, validTargets)
				if !ok {
					delete(pMap, field)
					if rawStr != "" {
						log.Printf("⚠️ [Mihomo] 节点 [%s] 的前置链式目标 %s=%q 不存在，已自动剥离以防内核启动失败", pName, field, rawStr)
					}
				} else if remapped {
					pMap[field] = resolved
				}
			}
		}
	}
	// Proxy Groups
	groupsList := make([]map[string]any, 0, len(ir.Groups))
	for _, g := range ir.Groups {
		gType := g.Type
		if gType == "select" {
			gType = "select"
		} else if gType == "urltest" {
			gType = "url-test"
		} else if gType == "loadbalance" {
			gType = "load-balance"
		}
		proxies := make([]string, 0, len(g.Proxies))
		for _, p := range g.Proxies {
			if p != g.Name && validTargets[p] && !schema.IsInformationalOrInvalidNode(p) {
				proxies = append(proxies, p)
			}
		}
		if len(proxies) == 0 {
			// Multi-active disaster fallback: borrow healthy proxy nodes if this group's nodes were unsupported in Mihomo (e.g. AnyTLS)
			if g.Name != "🎯 国内流量" && g.Name != "Apple 服务" && g.Name != "Microsoft" {
				for _, p := range proxiesList {
					if n, ok := p["name"].(string); ok && n != "" && n != g.Name {
						proxies = append(proxies, n)
						if len(proxies) >= 10 {
							break
						}
					}
				}
			}
			if len(proxies) == 0 {
				proxies = append(proxies, "DIRECT")
			}
		}
		// Health-tiered + quality sort proxies for url-test/fallback so healthy & dedicated lines sit at index 0
		// while preserving 1-3ms LAN/cascade nodes, STANDBY nodes, and all-dead exemption.
		if gType == "url-test" || gType == "fallback" {
			schema.SortNodeNamesByHealthAndQuality(proxies, ir.Proxies)
		}
		// Guarantee direct-first groups default to DIRECT at index 0 unless explicitly overridden
		if (g.Name == "🎯 国内流量" || g.Name == "Apple 服务") && (g.Now == "" || strings.EqualFold(g.Now, "DIRECT")) {
			reordered := []string{"DIRECT"}
			for _, p := range proxies {
				if !strings.EqualFold(p, "DIRECT") {
					reordered = append(reordered, p)
				}
			}
			proxies = reordered
		} else if gType != "url-test" && gType != "fallback" && g.Now != "" && validTargets[g.Now] && !schema.IsInformationalOrInvalidNode(g.Now) {
			reordered := []string{g.Now}
			for _, p := range proxies {
				if p != g.Now {
					reordered = append(reordered, p)
				}
			}
			proxies = reordered
		}
		gMap := map[string]any{
			"name":    g.Name,
			"type":    gType,
			"proxies": proxies,
		}
		if gType == "url-test" || gType == "fallback" || gType == "load-balance" {
			gMap["url"] = g.URL
			if gMap["url"] == nil || gMap["url"] == "" {
				gMap["url"] = "https://www.gstatic.com/generate_204"
			}
			// Health-check interval: load-balance defaults to 120s to prevent provider rate-limits; url-test/fallback default to 60s
			if gType == "load-balance" {
				if g.Interval > 0 {
					gMap["interval"] = g.Interval
				} else {
					gMap["interval"] = 120 // ⚡ 负载均衡优选 120s 巡检间隔，保护上游节点防封
				}
				strategy := g.Strategy
				if strategy == "" {
					strategy = "consistent-hashing" // ⚡ 负载均衡采用一致性哈希，故障隔离与低延迟节点分配，杜绝频繁漂移
				}
				gMap["strategy"] = strategy
			} else {
				if g.Interval > 0 {
					gMap["interval"] = g.Interval
				} else {
					gMap["interval"] = 60 // ⚡ 60秒快速巡检
				}
			}
			gMap["lazy"] = false
			// 单节点健康检测默认超时统一为 5 秒 (5000ms)，避免跨境长链路或公网轻度抖动误判
			if g.Timeout > 0 {
				gMap["timeout"] = g.Timeout
			} else {
				gMap["timeout"] = 5000
			}
			gMap["max-failed"] = 2
			gMap["expected-status"] = "204"
			if g.Policy == "auto" {
				gMap["tolerance"] = 0
			} else if g.Tolerance > 0 {
				gMap["tolerance"] = g.Tolerance
			} else if gType == "url-test" {
				gMap["tolerance"] = 50
			}
			gMap["interrupt-exist-connections"] = false
		}
		groupsList = append(groupsList, gMap)
	}
	if !portableActive {
		probeSlotMembers := make([]string, 0, len(proxiesList)+1)
		if foreignGroup != "" && foreignGroup != "DIRECT" && foreignGroup != "REJECT" && validTargets[foreignGroup] {
			probeSlotMembers = append(probeSlotMembers, foreignGroup)
		}
		for _, p := range proxiesList {
			if name, ok := p["name"].(string); ok && name != "" && name != foreignGroup {
				probeSlotMembers = append(probeSlotMembers, name)
			}
		}
		if len(probeSlotMembers) == 0 {
			probeSlotMembers = append(probeSlotMembers, "DIRECT")
		}
		groupsList = append(groupsList, map[string]any{
			"name":    schema.ProbeSlotGroupName,
			"type":    "select",
			"proxies": probeSlotMembers,
		})
		validTargets[schema.ProbeSlotGroupName] = true
	}
	cfg["proxy-groups"] = groupsList
	// 217heidai MRS Adaptive Rule Providers for Mihomo (Full Dual-Engine Coverage)
	ruleProviders := map[string]any{}
	addRuleProvider := func(tag, behavior, localPath string) {
		if portableActive {
			if strings.TrimSpace(slot.RuleBaseURL) == "" || !isMRSAvailable(localPath) {
				return
			}
			if prov, ok := newPortableMihomoRuleProvider(behavior, localPath, slot.RuleBaseURL, slot.ExportToken); ok {
				ruleProviders[tag] = prov
			}
			return
		}
		ruleProviders[tag] = newMihomoMRSProvider(behavior, localPath)
	}
	addRuleProvider("217heidai_ads", "domain", "./rules/ads_domain.mrs")
	// Layer 1 private domain/IP rule-sets (optional on disk; never mapped to REJECT).
	// Legacy privacy_domain.mrs is actually geosite:private on existing deployments, so fall back to it as DIRECT.
	privateDomainTag := ""
	if isMRSAvailable("./rules/private.mrs") {
		addRuleProvider("private_mrs", "domain", "./rules/private.mrs")
		if _, ok := ruleProviders["private_mrs"]; ok {
			privateDomainTag = "private_mrs"
		}
	} else if isMRSAvailable("./rules/privacy_domain.mrs") {
		addRuleProvider("privacy_domain", "domain", "./rules/privacy_domain.mrs")
		if _, ok := ruleProviders["privacy_domain"]; ok {
			privateDomainTag = "privacy_domain"
		}
	}
	if isMRSAvailable("./rules/geoip-private.mrs") {
		addRuleProvider("geoip_private_mrs", "ipcidr", "./rules/geoip-private.mrs")
	}
	addRuleProvider("cn_domain", "domain", "./rules/cn_domain.mrs")
	addRuleProvider("cn_ip", "ipcidr", "./rules/cn_ip.mrs")
	for _, d := range mihomoLayer4DirectMRSSets {
		if isMRSAvailable(d.filename) {
			addRuleProvider(d.tag, "domain", d.filename)
		}
	}
	domesticGroup := "DIRECT"
	if isGroupEnabled("🎯 国内流量") {
		domesticGroup = "🎯 国内流量"
	} else if isGroupEnabled("🎯 全球直连") {
		domesticGroup = "🎯 全球直连"
	}
	aiTargetGroup := MatchAIGroupName(ir.Groups, func(name string) bool {
		_, ok := enabledTargets[name]
		return ok
	})
	if aiTargetGroup == "" {
		aiTargetGroup = foreignGroup
	}
	bizMRSMappings := buildMihomoBizRuleMappings(foreignGroup, domesticGroup, aiTargetGroup)
	for _, m := range bizMRSMappings {
		if isMRSAvailable(m.filename) {
			addRuleProvider(m.tag, m.behavior, m.filename)
		}
	}
	cfg["rule-providers"] = ruleProviders
	// Rules compilation in strict priority order:
	//   Layer 1: Private / LAN DIRECT + essential DNS/NTP/infra bootstrap + AdBlock whitelist
	//   Layer 2: Ads REJECT (217heidai_ads only; never privacy_domain)
	//   Layer 3: Explicit User Overrides (force_group_rules, reject, proxy, direct) + Device Policies + NAS/PT guard
	//   Layer 4: Domestic & Download CDN DIRECT (strictly above overseas .mrs and gaming console overrides)
	//   Layer 5: QUIC strategy + Orca + GamingLowLatency (when enabled) + Overseas .mrs (github_mrs above microsoft_mrs) & fallback service suffixes
	//   Layer 6: GeoIP CN DIRECT,no-resolve + ir.Rules + Final MATCH
	rulesList := make([]string, 0)
	proxyOverrideSet := make(map[string]struct{}, len(dnsPolicy.ForceProxyDomains))
	for _, pd := range dnsPolicy.ForceProxyDomains {
		proxyOverrideSet[pd] = struct{}{}
	}
	// Layer 1: Private / LAN DIRECT
	if privateDomainTag != "" {
		rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,DIRECT", privateDomainTag))
	}
	if _, ok := ruleProviders["geoip_private_mrs"]; ok {
		rulesList = append(rulesList, "RULE-SET,geoip_private_mrs,DIRECT,no-resolve")
	}
	// Note: Omit GEOIP,private,DIRECT as it matches 198.18.0.0/15 (Fake-IP range) and breaks proxy routing
	rulesList = append(rulesList, "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
	rulesList = append(rulesList, "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
	rulesList = append(rulesList, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
	rulesList = append(rulesList, "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
	rulesList = append(rulesList, "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve")
	// Domestic & Overseas DNS IP-CIDR routing rules (prevents bypass/timeout when respect-rules=true)
	seenDirectDNSIP := make(map[string]struct{}, 4)
	addDirectDNSIPRule := func(ip string) {
		if ip == "" {
			return
		}
		if _, dup := seenDirectDNSIP[ip]; dup {
			return
		}
		seenDirectDNSIP[ip] = struct{}{}
		rulesList = append(rulesList, fmt.Sprintf("IP-CIDR,%s/32,DIRECT,no-resolve", ip))
	}
	addDirectDNSIPRule("223.5.5.5")
	addDirectDNSIPRule("223.6.6.6")
	addDirectDNSIPRule("119.29.29.29")
	addDirectDNSIPRule("119.28.28.28")
	addDirectDNSIPRule("1.12.12.12")
	addDirectDNSIPRule("120.53.53.53")
	for _, ep := range directDNSList {
		if !isOverseasDNSEndpoint(ep) {
			addDirectDNSIPRule(extractDNSIPv4Host(ep))
		}
	}
	rulesList = append(rulesList, "DOMAIN,dns.alidns.com,DIRECT", "DOMAIN,doh.pub,DIRECT")
	for _, ddns := range BuiltinDDNSDirectDomains {
		if !isCoveredByDomainSet(ddns, proxyOverrideSet) {
			rulesList = append(rulesList, fmt.Sprintf("DOMAIN,%s,DIRECT", ddns))
		}
	}
	if !portableActive && hasProxyPath && validTargets[schema.ProbeSlotGroupName] {
		// 控制面双栈环回隔离规则：仅命中本机 127.0.0.0/8 与 ::1/128 访问 speed.cloudflare.com 的 CONNECT 抽检流，零影响局域网客户端
		rulesList = append(rulesList,
			fmt.Sprintf("AND,((SRC-IP-CIDR,127.0.0.0/8,no-resolve),(DOMAIN,speed.cloudflare.com)),%s", schema.ProbeSlotGroupName),
			fmt.Sprintf("AND,((SRC-IP-CIDR,::1/128,no-resolve),(DOMAIN,speed.cloudflare.com)),%s", schema.ProbeSlotGroupName),
		)
	}
	if portableActive {
		// 随身便携模式显式放行全部局域网网段，防止回到家中 Wi-Fi 时发生内网流量回流环路
		for _, lanCIDR := range portableLANBypassCIDRs() {
			rulesList = append(rulesList, fmt.Sprintf("IP-CIDR,%s,DIRECT,no-resolve", lanCIDR))
		}
		if net.IPv6 {
			rulesList = append(rulesList, "IP-CIDR6,fc00::/7,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve", "IP-CIDR6,::1/128,DIRECT,no-resolve")
		}
	}
	if hasProxyPath && validTargets[foreignGroup] {
		seenDoHIP := make(map[string]struct{}, 4)
		addDoHIPRule := func(ip string) {
			if ip == "" {
				return
			}
			if _, dup := seenDoHIP[ip]; dup {
				return
			}
			seenDoHIP[ip] = struct{}{}
			rulesList = append(rulesList, fmt.Sprintf("IP-CIDR,%s/32,%s,no-resolve", ip, foreignGroup))
		}
		addDoHIPRule("1.1.1.1")
		addDoHIPRule("8.8.8.8")
		for _, ep := range fallbackDNSList {
			if isOverseasDNSEndpoint(ep) {
				addDoHIPRule(extractDNSIPv4Host(ep))
			}
		}
	}
	// Top-Priority Infrastructure Direct Rules (NTP, RouterOS Cloud - Prevents reboot deadlock)
	rulesList = append(rulesList, "AND,((NETWORK,UDP),(DST-PORT,123)),DIRECT")
	rulesList = append(rulesList, "DST-PORT,123,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,pool.ntp.org,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.windows.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.apple.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.google.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,ntp.nasa.gov,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.nist.gov,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.android.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.cloudflare.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,time.aws.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,ntp.ubuntu.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,ntp.aliyun.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,ntp.tencent.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,cloud.mikrotik.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,routeros.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,mikrotik.com,DIRECT")
	// Layer 1b: Explicit User Overrides (ForceGroupRules > Reject > ForceProxyDomains > ForceDirectDomains)
	// Placed strictly ABOVE 217heidai_ads so owner overrides can never be shadowed by ad lists.
	for _, fg := range dnsPolicy.ForceGroupRules {
		_, fgEnabled := enabledTargets[fg.Group]
		if fg.Group == "DIRECT" || fg.Group == "REJECT" || (fgEnabled && validTargets[fg.Group]) {
			rulesList = append(rulesList, fmt.Sprintf("%s,%s,%s", fg.Type, fg.Pattern, fg.Group))
		} else if ShouldLogCompilerStat("ForceGroupRuleUnknownGroup", fg.Group) {
			log.Printf("[UserOverrides] Skipped force_group_rules entry %s,%s targeting unknown/disabled group %q", fg.Type, fg.Pattern, fg.Group)
		}
	}
	for _, d := range dnsPolicy.ForceRejectDomains {
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,REJECT", d))
	}
	mergedOverrides := MergeOverrideDomainRules(dnsPolicy.ForceProxyDomains, dnsPolicy.ForceDirectDomains)
	if len(mergedOverrides) > 0 {
		proxyTarget := mihomoRuleTarget(policy.OverrideProxyTarget(validTargets))
		for _, entry := range mergedOverrides {
			if entry.IsProxy {
				rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", entry.Domain, proxyTarget))
			} else {
				rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,DIRECT", entry.Domain))
			}
		}
	}
	// Domain Filter Whitelist (放行域名 / 优先直连放行，彻底消除误杀)
	for _, d := range ir.AdBlockWhitelist {
		d = strings.TrimSpace(d)
		if d != "" {
			rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,DIRECT", d))
		}
	}
	// Layer 2: Ads REJECT (217heidai_ads only; privacy_domain is geosite:private and handled in Layer 1 as DIRECT)
	if ir.AdBlockEnabled {
		rulesList = append(rulesList, "RULE-SET,217heidai_ads,REJECT")
	}
	// Device Policies (Per-device overrides)
	for _, dev := range ir.DevicePolicies {
		ip := strings.TrimSpace(dev.IP)
		if ip == "" || ip == "-" {
			continue
		}
		cidr := ip
		if !strings.Contains(cidr, "/") {
			if parsed := stdnet.ParseIP(cidr); parsed == nil {
				continue
			}
			if strings.Contains(cidr, ":") {
				cidr = cidr + "/128"
			} else {
				cidr = cidr + "/32"
			}
		} else if _, _, err := stdnet.ParseCIDR(cidr); err != nil {
			continue
		}
		if dev.Mode == "block" {
			rulesList = append(rulesList, fmt.Sprintf("SRC-IP-CIDR,%s,REJECT", cidr))
		} else if dev.Mode == "bypass" || dev.Mode == "direct" || (dev.Mode == "node" && strings.EqualFold(strings.TrimSpace(dev.BoundNode), "DIRECT")) {
			rulesList = append(rulesList, fmt.Sprintf("SRC-IP-CIDR,%s,DIRECT", cidr))
		} else if dev.Mode == "node" && strings.TrimSpace(dev.BoundNode) != "" {
			target := strings.TrimSpace(dev.BoundNode)
			if disabledNodes[target] || disabledGroups[target] || ((hasRealProxy || hadOrigProxies) && !validTargets[target]) || schema.IsInformationalOrInvalidNode(target) {
				if foreignGroup != "" && isGroupEnabled(foreignGroup) {
					target = foreignGroup
				} else {
					target = "DIRECT"
				}
			}
			rulesList = append(rulesList, fmt.Sprintf("SRC-IP-CIDR,%s,%s", cidr, target))
		} else if dev.Mode == "media" {
			target := foreignGroup
			if dev.BoundNode != "" && validTargets[dev.BoundNode] {
				target = dev.BoundNode
			} else if target == "" || !validTargets[target] {
				target = "DIRECT"
			}
			bulkTarget := target
			if (dev.BoundNode == "" || !validTargets[dev.BoundNode]) && target != "DIRECT" {
				bulkTarget = policy.ResolveMediaBulkTarget(validTargets, target)
			}
			mediaKeywords := policy.MediaKeywords
			mediaMetadataSuffixes := policy.MediaMetadataSuffixes
			mediaBulkSuffixes := policy.MediaBulkSuffixes
			// 影音/NAS 专属模式：海报刮削/字幕元数据走外网稳态组，容器镜像与 GitHub 大流量走高吞吐均衡/GitHub 组
			for _, kw := range mediaKeywords {
				rulesList = append(rulesList, fmt.Sprintf("AND,((SRC-IP-CIDR,%s),(DOMAIN-KEYWORD,%s)),%s", cidr, kw, target))
			}
			for _, suf := range mediaMetadataSuffixes {
				rulesList = append(rulesList, fmt.Sprintf("AND,((SRC-IP-CIDR,%s),(DOMAIN-SUFFIX,%s)),%s", cidr, suf, target))
			}
			for _, suf := range mediaBulkSuffixes {
				rulesList = append(rulesList, fmt.Sprintf("AND,((SRC-IP-CIDR,%s),(DOMAIN-SUFFIX,%s)),%s", cidr, suf, bulkTarget))
			}
			// 紧随其后：该设备所有其他流量（含 PT/BT 下载、P2P 保种与本地大流量传输）100% 物理直连
			rulesList = append(rulesList, fmt.Sprintf("SRC-IP-CIDR,%s,DIRECT", cidr))
		}
	}
	// Household Family Scenes: NAS/PT Guard
	if ir.FamilyScenes != nil && ir.FamilyScenes.NASMediaPTGuard {
		rulesList = append(rulesList, "DST-PORT,6881-6889,DIRECT")
		for _, ptDom := range ir.FamilyScenes.CustomPTDomains {
			cleanPT := normalizeBaseDomain(ptDom)
			if cleanPT != "" && !isCoveredByDomainSet(cleanPT, proxyOverrideSet) {
				rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,DIRECT", cleanPT))
			}
		}
	}
	// Layer 4: Domestic & Download CDN DIRECT (strictly above all broad overseas .mrs and game-console overrides)
	for _, d := range mihomoLayer4DirectMRSSets {
		if _, ok := ruleProviders[d.tag]; ok {
			rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,DIRECT", d.tag))
		}
	}
	cnOutbound := "DIRECT"
	if isGroupEnabled("🎯 国内流量") {
		cnOutbound = "🎯 国内流量"
	}
	if _, ok := ruleProviders["cn_domain"]; ok {
		rulesList = append(rulesList, fmt.Sprintf("RULE-SET,cn_domain,%s", cnOutbound))
	}
	// Household Family Scenes: Gaming Low-Latency (placed below Layer 4 so download CDNs stay DIRECT)
	if ir.FamilyScenes != nil && ir.FamilyScenes.GamingLowLatency {
		gameTarget := "DIRECT"
		if hasProxyPath && isGroupEnabled(foreignGroup) {
			gameTarget = foreignGroup
		}
		for _, gIP := range ir.FamilyScenes.GamingDeviceIPs {
			trimmed := strings.TrimSpace(gIP)
			if trimmed == "" || stdnet.ParseIP(trimmed) == nil {
				continue
			}
			gCIDR := trimmed + "/32"
			if strings.Contains(trimmed, ":") {
				gCIDR = trimmed + "/128"
			}
			rulesList = append(rulesList, fmt.Sprintf("AND,((SRC-IP-CIDR,%s),(NETWORK,UDP),(DST-PORT,3478-3479)),DIRECT", gCIDR))
		}
		for _, gs := range BuiltinGameConsoleSuffixes {
			if !isCoveredByDomainSet(gs, proxyOverrideSet) {
				rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", gs, gameTarget))
			}
		}
	}
	// Orca 域名应先于 Telegram 及 QUIC cn_ip 规则集命中，避免中继连接等待 DNS 解析。
	if aiTargetGroup != "" && isGroupEnabled(aiTargetGroup) {
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,onorca.dev,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,orca.dev,%s", aiTargetGroup))
	}
	// Intelligent QUIC Strategy (Smart Fallback / Full Block / Direct Pass-through)
	quicPolicy := ir.Network.QUICPolicy
	if quicPolicy == "" {
		quicPolicy = "direct"
	}
	_, cnIPProvOK := ruleProviders["cn_ip"]
	cnQUICRule := "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(GEOIP,CN)),DIRECT"
	if hasCNIPMRS && cnIPProvOK {
		cnQUICRule = "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(RULE-SET,cn_ip,no-resolve)),DIRECT"
	}
	if quicPolicy == "block" {
		rulesList = append(rulesList, cnQUICRule)
		rulesList = append(rulesList, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443)))),REJECT")
	} else if quicPolicy == "smart" {
		rulesList = append(rulesList, cnQUICRule)
		if _, ok := ruleProviders["youtube_mrs"]; ok {
			rulesList = append(rulesList, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(RULE-SET,youtube_mrs)),REJECT")
		} else {
			rulesList = append(rulesList, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(DOMAIN-SUFFIX,googlevideo.com)),REJECT")
			rulesList = append(rulesList, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(DOMAIN-SUFFIX,youtube.com)),REJECT")
		}
		if _, ok := ruleProviders["google_mrs"]; ok {
			rulesList = append(rulesList, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(RULE-SET,google_mrs)),REJECT")
		} else {
			rulesList = append(rulesList, "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(DOMAIN-SUFFIX,google.com)),REJECT")
		}
	}
	// High-Performance Dynamic MRS Business Rules (Dual-Engine Symmetrical RulePruner)
	for _, m := range bizMRSMappings {
		if _, ok := ruleProviders[m.tag]; !ok {
			continue
		}
		// Overseas global rule-sets only apply when a real proxy path is active
		if m.tag == "gfw_mrs" || m.tag == "cn_not_domain_mrs" {
			if !hasProxyPath || !isGroupEnabled(foreignGroup) {
				continue
			}
			rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", m.tag, foreignGroup))
			continue
		}
		// Domestic ecosystem MRS sets are redundant when cn_domain.mrs is active
		if hasCNDomainMRS && m.outbound == domesticGroup {
			continue
		}
		// Keep huggingface_mrs emitted above category_ai_chat_not_cn_mrs even when gfw_mrs + cn_not_domain_mrs are active
		// because upstream category-ai-chat-!cn includes huggingface.co/hf.co.
		if m.tag == "huggingface_mrs" {
			if !hasProxyPath || !isGroupEnabled(foreignGroup) {
				continue
			}
			rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", m.tag, foreignGroup))
			continue
		}
		// Generic overseas MRS sets targeting foreignGroup are redundant when gfw_mrs + cn_not_domain_mrs are active
		if m.outbound == foreignGroup && (!hasProxyPath || (hasCNNotDomainMRS && hasGFWMRS)) {
			continue
		}
		if disabledGroups[m.outbound] {
			continue
		}
		if isGroupEnabled(m.outbound) {
			rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", m.tag, m.outbound))
		} else if m.tag == "apple_mrs" {
			rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,DIRECT", m.tag))
		} else if hasProxyPath && isGroupEnabled(foreignGroup) && !(hasCNNotDomainMRS && hasGFWMRS) {
			rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", m.tag, foreignGroup))
		}
	}
	// 2a. YouTube Video Streaming High-Speed Direct Rules
	if isGroupEnabled("YouTube") {
		rulesList = append(rulesList, "DOMAIN-SUFFIX,googlevideo.com,YouTube")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,ytimg.com,YouTube")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,youtube.com,YouTube")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,youtu.be,YouTube")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,ggpht.com,YouTube")
		rulesList = append(rulesList, "DOMAIN-KEYWORD,googlevideo,YouTube")
		rulesList = append(rulesList, "DOMAIN-KEYWORD,sponsorblock,YouTube")
		rulesList = append(rulesList, "DOMAIN,youtubei.googleapis.com,YouTube")
	}
	// High-Priority Line-Speed Benchmark / Speedtest Fast-Path Rule
	// 1. Domestic Line-Speed Benchmark -> DIRECT (精准直连测试真实国内宽带)
	rulesList = append(rulesList, "DOMAIN-SUFFIX,speedtest.cn,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,speedtest5.cn,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,10010.com,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,189.cn,DIRECT")
	rulesList = append(rulesList, "DOMAIN-SUFFIX,10086.cn,DIRECT")
	rulesList = append(rulesList, "DOMAIN,speed.neu.edu.cn,DIRECT")
	rulesList = append(rulesList, "DOMAIN,test.ustc.edu.cn,DIRECT")
	// 2. Overseas Line-Speed Benchmark -> foreignGroup (精准测试真实节点落地吞吐)
	if isGroupEnabled(foreignGroup) {
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN,speed.cloudflare.com,%s", foreignGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN,challenges.cloudflare.com,%s", foreignGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,fast.com,%s", foreignGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,speedtest.net,%s", foreignGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,ooklaserver.net,%s", foreignGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,speedtestcustom.com,%s", foreignGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,ookla.com,%s", foreignGroup))
	}
	// 2a-2. AI (OpenAI / Claude / Perplexity / Copilot / Grok / LLMs)
	if aiTargetGroup != "" && isGroupEnabled(aiTargetGroup) {
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,openai.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,chatgpt.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,oaistatic.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,oaiusercontent.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,sora.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,claude.ai,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,claude.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,anthropic.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,claudecdn.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,claudecontent.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,perplexity.ai,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,x.ai,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,grok.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,copilot.microsoft.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,sydney.bing.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,mistral.ai,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,poe.com,%s", aiTargetGroup))
		rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,midjourney.com,%s", aiTargetGroup))
	}
	// 2a-3. Gemini & Antigravity (Google Gemini / Antigravity / AI Studio / DeepMind)
	if isGroupEnabled("Gemini & Antigravity") {
		rulesList = append(rulesList, "DOMAIN,antigravity-unleash.goog,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,antigravity.dev,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,antigravity.dev,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,antigravity.google,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,antigravity-unleash.goog,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,generativelanguage.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,generativelanguage.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,daily-cloudcode-pa.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,cloudcode-pa.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,aiplatform.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,aiplatform.googleapis.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,alkalimakersuite-pa.clients6.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,aistudio.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,aistudio.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,makersuite.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,makersuite.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,bard.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,bard.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,gemini.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,gemini.google.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN,gemini.google,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,gemini.google,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,ai.studio,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,deepmind.google,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,deepmind.com,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,notebooklm.google,Gemini & Antigravity")
		rulesList = append(rulesList, "DOMAIN-SUFFIX,notebooklm.google.com,Gemini & Antigravity")
	}
	// 2b. High-Speed Business Service Rules (Native Domain-Suffix + MRS-first with GEOSITE fallback only when MRS absent)
	bizRules := []struct {
		group    string
		suffixes []string
		geosite  string
		mrsTag   string
	}{
		{"AI", []string{"openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "claude.com", "claudecdn.com", "claudecontent.com", "oaistatic.com", "oaiusercontent.com", "sora.com", "perplexity.ai", "x.ai", "grok.com", "copilot.microsoft.com", "sydney.bing.com", "mistral.ai", "poe.com", "midjourney.com"}, "openai", "openai_mrs"},
		{"Gemini & Antigravity", []string{"gemini.google.com", "gemini.google", "aistudio.google.com", "ai.studio", "deepmind.google", "deepmind.com", "antigravity.dev", "antigravity.google", "notebooklm.google"}, "google-gemini", ""},
		{"YouTube", []string{"youtube.com", "ytimg.com", "googlevideo.com", "youtu.be", "youtubei.googleapis.com", "yt3.ggpht.com", "yt4.ggpht.com", "gvt1.com", "1e100.net", "googleusercontent.com"}, "youtube", "youtube_mrs"},
		{"Google", []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com", "goog", "run.app", "1e100.net", "gvt1.com"}, "google", "google_mrs"},
		{"GitHub & Docker", []string{"github.com", "githubusercontent.com", "docker.com", "docker.io", "ghcr.io"}, "github", "github_mrs"},
		{"Telegram", []string{"telegram.org", "t.me", "telegram.me", "telegra.ph"}, "telegram", "telegram_mrs"},
		{"Twitter (X)", []string{"twitter.com", "x.com", "twimg.com", "t.co"}, "twitter", "twitter_mrs"},
		{"Netflix & 流媒体", []string{"netflix.com", "netflix.net", "nflximg.net", "nflxvideo.net", "nflxso.net", "nflxext.com", "disneyplus.com", "hbo.com"}, "netflix", "netflix_mrs"},
		{"Spotify", []string{"spotify.com", "scdn.co", "spoti.fi"}, "spotify", "spotify_mrs"},
		{"Steam 游戏", []string{"steampowered.com", "steamcommunity.com", "steamgames.com", "steamusercontent.com", "steamcontent.com"}, "steam", "steam_mrs"},
		{"Apple 服务", []string{"apple.com", "icloud.com", "aaplimg.com", "itunes.com"}, "apple", "apple_mrs"},
		{"Microsoft", []string{"microsoft.com", "windows.com", "live.com", "office.com", "azure.com", "msftconnecttest.com"}, "microsoft", "microsoft_mrs"},
	}
	for _, br := range bizRules {
		if disabledGroups[br.group] {
			continue
		}
		target := br.group
		if !isGroupEnabled(target) && target == "Apple 服务" {
			target = "DIRECT"
		}
		if isGroupEnabled(br.group) || target == "DIRECT" {
			for _, s := range br.suffixes {
				rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", s, target))
			}
			_, hasMRS := ruleProviders[br.mrsTag]
			if br.geosite != "" && !hasMRS && !hasCNDomainMRS {
				rulesList = append(rulesList, fmt.Sprintf("GEOSITE,%s,%s", br.geosite, target))
			}
			if br.group == "Telegram" {
				if _, hasTgIP := ruleProviders["telegram_ip_mrs"]; !hasTgIP && !hasCNIPMRS {
					rulesList = append(rulesList, "GEOIP,telegram,Telegram")
				}
			}
		}
	}
	// Layer 6: GeoIP CN DIRECT,no-resolve & Final MATCH
	if cnIPProvOK {
		rulesList = append(rulesList, fmt.Sprintf("RULE-SET,cn_ip,%s,no-resolve", cnOutbound))
	}
	if !hasCNIPMRS || !cnIPProvOK {
		rulesList = append(rulesList, fmt.Sprintf("GEOIP,CN,%s,no-resolve", cnOutbound))
	}
	// 3. Generic Rules
	for _, r := range policy.NormalizeRules(validTargets) {
		target := mihomoRuleTarget(r.Target)
		switch r.Type {
		case "domain":
			rulesList = append(rulesList, fmt.Sprintf("DOMAIN,%s,%s", r.Value, target))
		case "domain_suffix":
			rulesList = append(rulesList, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", r.Value, target))
		case "domain_keyword":
			rulesList = append(rulesList, fmt.Sprintf("DOMAIN-KEYWORD,%s,%s", r.Value, target))
		case "geosite":
			val := r.Value
			if hasCNDomainMRS {
				switch val {
				case "category-ads-all":
					// AdBlock rules are strictly gated by ir.AdBlockEnabled in section 2 above.
				case "cn":
					// Already emitted by RULE-SET,cn_domain in section 2c
				case "geolocation-!cn":
					if _, ok := ruleProviders["cn_not_domain_mrs"]; ok {
						rulesList = append(rulesList, fmt.Sprintf("RULE-SET,cn_not_domain_mrs,%s", target))
					}
				default:
					matched := false
					altFile := "./rules/" + strings.ReplaceAll(val, "_", "-") + ".mrs"
					expectedFile := "./rules/" + val + ".mrs"
					for _, m := range bizMRSMappings {
						if m.filename == expectedFile || m.filename == altFile {
							if _, ok := ruleProviders[m.tag]; ok {
								rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", m.tag, target))
								matched = true
							}
							break
						}
					}
					if !matched {
						candTag := strings.ReplaceAll(val, "-", "_") + "_mrs"
						if _, ok := ruleProviders[val]; ok {
							rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", val, target))
							matched = true
						} else if _, ok := ruleProviders[candTag]; ok {
							rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", candTag, target))
							matched = true
						}
					}
					if !matched && ShouldLogCompilerStat("RuleSanitizerUnmapped", val) {
						log.Printf("[RuleSanitizer] Skipped unmapped Mihomo GEOSITE rule '%s' (no local .mrs provider)", val)
					}
				}
			} else {
				rulesList = append(rulesList, fmt.Sprintf("GEOSITE,%s,%s", val, target))
			}
		case "geoip":
			val := r.Value
			if val == "PRIVATE" {
				// Explicitly omitted: GEOIP,private matches Fake-IP range 198.18.0.0/15 and private CIDRs are emitted in section 1c
			} else if val == "CN" && hasCNIPMRS {
				// Already emitted by RULE-SET,cn_ip in section 2c
			} else if val == "TELEGRAM" {
				if _, ok := ruleProviders["telegram_ip_mrs"]; ok {
					rulesList = append(rulesList, fmt.Sprintf("RULE-SET,telegram_ip_mrs,%s", target))
				} else if !hasCNIPMRS {
					rulesList = append(rulesList, fmt.Sprintf("GEOIP,%s,%s", val, target))
				}
			} else {
				rulesList = append(rulesList, fmt.Sprintf("GEOIP,%s,%s", val, target))
			}
		case "ip_cidr":
			rulesList = append(rulesList, fmt.Sprintf("IP-CIDR,%s,%s", r.Value, target))
		case "src_ip_cidr":
			rulesList = append(rulesList, fmt.Sprintf("SRC-IP-CIDR,%s,%s", r.Value, target))
		case "rule_set":
			rsVal := r.Value
			candTag := strings.ReplaceAll(rsVal, "-", "_") + "_mrs"
			if _, ok := ruleProviders[rsVal]; ok {
				rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", rsVal, target))
			} else if _, ok := ruleProviders[candTag]; ok {
				rulesList = append(rulesList, fmt.Sprintf("RULE-SET,%s,%s", candTag, target))
			} else if ShouldLogCompilerStat("MihomoUnmappedRuleSet", rsVal) {
				log.Printf("[RuleSanitizer] Skipped unregistered Mihomo RULE-SET '%s'", rsVal)
			}
		case "match":
			rulesList = append(rulesList, fmt.Sprintf("MATCH,%s", target))
		}
	}
	// Fallback MATCH if not present
	hasMatch := false
	for _, r := range rulesList {
		if strings.HasPrefix(r, "MATCH,") {
			hasMatch = true
			break
		}
	}
	if !hasMatch {
		if isGroupEnabled("🐟 漏网之鱼") {
			rulesList = append(rulesList, "MATCH,🐟 漏网之鱼")
		} else {
			rulesList = append(rulesList, "MATCH,DIRECT")
		}
	}
	if portableActive {
		rulesList = filterMihomoRulesForActiveProviders(rulesList, ruleProviders)
	}
	// Compact Radix Tree Optimization for Mihomo rules
	optimizedRules, stats := OptimizeMihomoRules(rulesList)
	if stats.PrunedCount > 0 && ShouldLogCompilerStat("MihomoRuleOptimizer", fmt.Sprintf("%d:%d->%d", stats.PrunedCount, stats.OriginalCount, stats.OptimizedCount)) {
		log.Printf("[RuleOptimizer] Mihomo Radix Tree pruned %d redundant rules (%.1f%% reduction, %d -> %d)",
			stats.PrunedCount, stats.CompressionPct, stats.OriginalCount, stats.OptimizedCount)
	}
	if isDirectPassthrough {
		directRules := []string{"MATCH,DIRECT"}
		prunedProviders := pruneUnusedMihomoRuleProviders(ruleProviders, dnsMap, directRules)
		if len(prunedProviders) == 0 {
			delete(cfg, "rule-providers")
		} else {
			cfg["rule-providers"] = prunedProviders
		}
		cfg["rules"] = directRules
		return yaml.Marshal(cfg)
	}
	prunedProviders := pruneUnusedMihomoRuleProviders(ruleProviders, dnsMap, optimizedRules)
	if len(prunedProviders) == 0 {
		delete(cfg, "rule-providers")
	} else {
		cfg["rule-providers"] = prunedProviders
	}
	cfg["rules"] = optimizedRules
	return yaml.Marshal(cfg)
}

var mihomoRuleSetRefRegex = regexp.MustCompile(`RULE-SET,([A-Za-z0-9_.-]+)`)

func mihomoRuleTarget(t RuleTarget) string {
	switch t.Kind {
	case RuleTargetDirect:
		return "DIRECT"
	case RuleTargetReject:
		return "REJECT"
	default:
		if t.Group != "" {
			return t.Group
		}
		return "DIRECT"
	}
}

// pruneUnusedMihomoRuleProviders prunes Mihomo rule-providers that are not referenced by any active rule or DNS policy.
func pruneUnusedMihomoRuleProviders(allProviders map[string]any, dnsMap map[string]any, rules []string) map[string]any {
	if len(allProviders) == 0 {
		return allProviders
	}
	referenced := make(map[string]struct{}, 32)
	for _, r := range rules {
		for _, m := range mihomoRuleSetRefRegex.FindAllStringSubmatch(r, -1) {
			if len(m) >= 2 && m[1] != "" {
				referenced[m[1]] = struct{}{}
			}
		}
	}
	collectDNSRuleSet := func(raw string) {
		for _, m := range mihomoRuleSetRefRegex.FindAllStringSubmatch(raw, -1) {
			if len(m) >= 2 && m[1] != "" {
				referenced[m[1]] = struct{}{}
			}
		}
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "rule-set:") {
				tag := strings.TrimSpace(strings.TrimPrefix(part, "rule-set:"))
				if tag != "" {
					referenced[tag] = struct{}{}
				}
			}
		}
	}
	if dnsMap != nil {
		if filters, ok := dnsMap["fake-ip-filter"].([]string); ok {
			for _, f := range filters {
				collectDNSRuleSet(f)
			}
		}
		switch nsPolicy := dnsMap["nameserver-policy"].(type) {
		case *orderedYAMLMap:
			for _, e := range nsPolicy.entries {
				collectDNSRuleSet(e.key)
			}
		case map[string]any:
			for k := range nsPolicy {
				collectDNSRuleSet(k)
			}
		}
	}
	pruned := make(map[string]any, len(referenced))
	for tag, val := range allProviders {
		if _, used := referenced[tag]; used {
			pruned[tag] = val
		}
	}
	if len(allProviders) > len(pruned) && ShouldLogCompilerStat("MihomoRulePruner", fmt.Sprintf("%d->%d", len(allProviders), len(pruned))) {
		log.Printf("[RulePruner] Mihomo rule-providers pruned from %d to %d active sets (saved %d unused .mrs sets from cold deserialization)",
			len(allProviders), len(pruned), len(allProviders)-len(pruned))
	}
	return pruned
}

type orderedYAMLEntry struct {
	key string
	val any
}

// orderedYAMLMap preserves exact key insertion order when marshaling to YAML
// so Mihomo's sequential first-match-wins nameserver-policy matches intended precedence.
type orderedYAMLMap struct {
	entries []orderedYAMLEntry
	index   map[string]int
}

func newOrderedYAMLMap(capHint int) *orderedYAMLMap {
	return &orderedYAMLMap{
		entries: make([]orderedYAMLEntry, 0, capHint),
		index:   make(map[string]int, capHint),
	}
}

func (m *orderedYAMLMap) Set(key string, val any) {
	if i, exists := m.index[key]; exists {
		m.entries[i].val = val
		return
	}
	m.index[key] = len(m.entries)
	m.entries = append(m.entries, orderedYAMLEntry{key: key, val: val})
}

func (m *orderedYAMLMap) SetIfAbsent(key string, val any) {
	if _, exists := m.index[key]; exists {
		return
	}
	m.index[key] = len(m.entries)
	m.entries = append(m.entries, orderedYAMLEntry{key: key, val: val})
}

func (m *orderedYAMLMap) MarshalYAML() (any, error) {
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	node.Content = make([]*yaml.Node, 0, len(m.entries)*2)
	for _, e := range m.entries {
		var valNode yaml.Node
		if err := valNode.Encode(e.val); err != nil {
			return nil, err
		}
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: e.key},
			&valNode,
		)
	}
	return node, nil
}
