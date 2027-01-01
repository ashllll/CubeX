package compiler

import (
	"encoding/json"

	"fmt"

	"log"

	"net"

	stdnet "net"

	"net/url"

	"os"
	"path/filepath"
	"runtime"

	"strconv"

	"strings"

	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func detectDefaultInterface() string {
	if topo := netenv.DetectHostTopology("", ""); strings.TrimSpace(topo.Interface) != "" {
		ifaceName := strings.TrimSpace(topo.Interface)
		low := strings.ToLower(ifaceName)
		if !strings.HasPrefix(low, "tun") && !strings.HasPrefix(low, "cubex") && !strings.HasPrefix(low, "wg") {
			return ifaceName
		}
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		var fallback string
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			name := strings.ToLower(iface.Name)
			if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "cubex") || strings.HasPrefix(name, "wg") {
				continue
			}
			addrs, _ := iface.Addrs()
			if len(addrs) == 0 {
				continue
			}
			if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "virbr") {
				if fallback == "" {
					fallback = iface.Name
				}
				continue
			}
			return iface.Name
		}
		if fallback != "" {
			return fallback
		}
	}
	return "veth-cubex"
}

func isIPAddress(s string) bool {
	return net.ParseIP(s) != nil
}

func stripIPv6Brackets(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return h[1 : len(h)-1]
	}
	return h
}

func parseDNSHostPort(rest string, defaultPort int) (string, int) {
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		rest = rest[:idx]
	}
	rest = strings.TrimSpace(rest)
	if h, pStr, err := net.SplitHostPort(rest); err == nil && h != "" {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return stripIPv6Brackets(h), p
		}
		return stripIPv6Brackets(h), defaultPort
	}
	return stripIPv6Brackets(rest), defaultPort
}

func makeSingboxDNSServer(tag, rawAddr, detour string) map[string]any {
	serverMap := map[string]any{
		"tag": tag,
	}
	if detour != "" {
		serverMap["detour"] = detour
	}
	cleanAddr := strings.TrimSpace(rawAddr)
	if idx := strings.IndexByte(cleanAddr, '#'); idx >= 0 {
		cleanAddr = strings.TrimSpace(cleanAddr[:idx])
	}
	lower := strings.ToLower(cleanAddr)
	switch {
	case strings.HasPrefix(lower, "https://"):
		serverMap["type"] = "https"
		serverMap["server_port"] = 443
		if u, err := url.Parse(cleanAddr); err == nil && u.Hostname() != "" {
			serverMap["server"] = stripIPv6Brackets(u.Hostname())
			if u.Port() != "" {
				if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p > 0 {
					serverMap["server_port"] = p
				}
			}
			if u.Path != "" {
				serverMap["path"] = u.Path
			}
		} else {
			h, p := parseDNSHostPort(cleanAddr[len("https://"):], 443)
			serverMap["server"] = h
			serverMap["server_port"] = p
		}
	case strings.HasPrefix(lower, "h3://"):
		serverMap["type"] = "h3"
		serverMap["server_port"] = 443
		if u, err := url.Parse(cleanAddr); err == nil && u.Hostname() != "" {
			serverMap["server"] = stripIPv6Brackets(u.Hostname())
			if u.Port() != "" {
				if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p > 0 {
					serverMap["server_port"] = p
				}
			}
			if u.Path != "" {
				serverMap["path"] = u.Path
			}
		} else {
			h, p := parseDNSHostPort(cleanAddr[len("h3://"):], 443)
			serverMap["server"] = h
			serverMap["server_port"] = p
		}
	case strings.HasPrefix(lower, "quic://"):
		serverMap["type"] = "quic"
		h, p := parseDNSHostPort(cleanAddr[len("quic://"):], 853)
		serverMap["server"] = h
		serverMap["server_port"] = p
	case strings.HasPrefix(lower, "tls://"):
		serverMap["type"] = "tls"
		h, p := parseDNSHostPort(cleanAddr[len("tls://"):], 853)
		serverMap["server"] = h
		serverMap["server_port"] = p
	case strings.HasPrefix(lower, "tcp://"):
		serverMap["type"] = "tcp"
		h, p := parseDNSHostPort(cleanAddr[len("tcp://"):], 53)
		serverMap["server"] = h
		serverMap["server_port"] = p
	default:
		serverMap["type"] = "udp"
		if detour != "" && detour != "direct" && detour != "DIRECT" {
			serverMap["type"] = "tcp"
		}
		rest := cleanAddr
		if strings.HasPrefix(lower, "udp://") {
			rest = cleanAddr[len("udp://"):]
		}
		h, p := parseDNSHostPort(rest, 53)
		serverMap["server"] = h
		serverMap["server_port"] = p
	}
	return serverMap
}

// isSRSAvailable checks whether a compiled binary sing-box rule set exists on disk.
func isSRSAvailable(ruleFilename string) bool {
	return isRuleSetAvailable(ruleFilename, 19)
}

// buildSingboxFakeIPBypassRules collects deduplicated domain_suffix and domain_regex rules for dns-direct
// from the shared ResolveDomainDNSPolicy source of truth (ForceProxyDomains > ForceDirectDomains > Builtin).
func buildSingboxFakeIPBypassRules(ir *schema.ConfigIR) (suffixes []string, regexes []string) {
	policy := ResolveDomainDNSPolicy(ir, false)
	return policy.SingboxDirectSuffixes, policy.SingboxDirectRegexes
}

// BuildSingBox transcompiles CubeX Universal IR to sing-box v1.14.5+ config.json
func BuildSingBox(ir *schema.ConfigIR) ([]byte, error) {
	return BuildSingBoxWithResolvConfAndSlot(ir, "/etc/resolv.conf", nil, schema.DetectDefaultGateway(), nil)
}

func slotIsolatedCacheDBPath(basePath string, slot *SlotCompileOptions) string {
	if slot == nil || !slot.Enabled {
		return basePath
	}
	tag := strings.TrimSpace(slot.SlotName)
	if tag == "" {
		tag = "slot"
	}
	ext := filepath.Ext(basePath)
	if ext == "" {
		return basePath + ".slot-" + tag
	}
	return strings.TrimSuffix(basePath, ext) + ".slot-" + tag + ext
}

// BuildSingBoxWithSlot 支持传入 Make-Before-Break 瞬态双槽隔离参数（绝不污染持久化 config.ir.json）
func BuildSingBoxWithSlot(ir *schema.ConfigIR, slot *SlotCompileOptions) ([]byte, error) {
	return BuildSingBoxWithResolvConfAndSlot(ir, "/etc/resolv.conf", nil, schema.DetectDefaultGateway(), slot)
}

// resolveSafeLocalDNSServer builds the dns-local server entry while preventing DNS self-loops
// if the host resolv.conf points to loopback (127.0.0.1 / ::1) or one of the host's own LAN IPs.
func resolveSafeLocalDNSServer(resolvConfPath string, localIPs []string, gatewayIP string) (map[string]any, netenv.ResolvConfAudit) {
	audit := netenv.AuditResolvConf(resolvConfPath, localIPs, gatewayIP)
	if audit.HasSelfLoop {
		log.Printf("⚠️ [DNS防自环] 检测到宿主机 %s 存在本机/回环 nameserver (%s)，已自动弃用 dns-local (type: local) 并安全回退至 %s",
			audit.Path, strings.Join(audit.LoopedAddrs, ", "), audit.FallbackDNS)
		return map[string]any{
			"tag":         "dns-local",
			"type":        "udp",
			"server":      audit.FallbackDNS,
			"server_port": 53,
			"detour":      "direct",
		}, audit
	}
	return map[string]any{
		"tag":  "dns-local",
		"type": "local",
	}, audit
}

func singboxRuleTarget(t RuleTarget) string {
	switch t.Kind {
	case RuleTargetDirect:
		return "direct"
	case RuleTargetReject:
		return "block"
	default:
		if t.Group != "" {
			return t.Group
		}
		return "direct"
	}
}

// BuildSingBoxWithResolvConf compiles CubeX IR into sing-box JSON using the supplied resolv.conf path,
// local interface IP list, and upstream gateway IP for deterministic DNS self-loop immunity.
func BuildSingBoxWithResolvConf(ir *schema.ConfigIR, resolvConfPath string, localIPs []string, gatewayIP string) ([]byte, error) {
	return BuildSingBoxWithResolvConfAndSlot(ir, resolvConfPath, localIPs, gatewayIP, nil)
}

func BuildSingBoxWithResolvConfAndSlot(ir *schema.ConfigIR, resolvConfPath string, localIPs []string, gatewayIP string, slot *SlotCompileOptions) ([]byte, error) {
	policy, err := CompilePolicy(ir, slot, PolicyOptions{})
	if err != nil {
		return nil, err
	}
	ir = policy.IR
	hadOrigProxies, disabledNodes := policy.hadOriginalProxies, policy.disabledNodeNames
	portableActive := policy.Portable
	slotActive := policy.SlotEnabled
	net := ir.Network
	if strings.TrimSpace(net.TunInterface) == "" {
		net.TunInterface = "cubex-tun"
	}
	if strings.TrimSpace(net.TunIPv4) == "" {
		net.TunIPv4 = "172.19.0.1/30"
	}
	if net.MixedPort <= 0 {
		net.MixedPort = 7890
	}
	if net.ClashAPIPort <= 0 {
		net.ClashAPIPort = 9090
	}
	dns := ir.DNS
	// Root config map with optimized log throttling
	// Set to "info" to enable DNS and router rule match & reject telemetry callbacks
	singboxLogLevel := "info"
	if ir.Meta.LogLevel == "debug" || ir.Meta.LogLevel == "trace" {
		singboxLogLevel = ir.Meta.LogLevel
	} else if ir.Meta.LogLevel == "error" || ir.Meta.LogLevel == "fatal" || ir.Meta.LogLevel == "panic" || ir.Meta.LogLevel == "warn" {
		singboxLogLevel = ir.Meta.LogLevel
	}
	cfg := map[string]any{
		"log": map[string]any{
			"level":     singboxLogLevel,
			"timestamp": true,
		},
	}
	isDirectPassthrough := policy.DirectPassthrough

	isGlobalMode := !isDirectPassthrough && ir.Meta.ProxyMode == schema.ModeGlobal
	whitelistActive := IsDeviceWhitelistActive(ir) && !isDirectPassthrough
	whitelistCIDRs := CollectWhitelistDeviceCIDRs(ir)
	whitelistEmpty := whitelistActive && len(whitelistCIDRs) == 0

	// 1. DNS Section (v1.14+ compliant)
	directDNSAddr := "223.5.5.5"
	if len(dns.DirectDNS) > 0 {
		directDNSAddr = dns.DirectDNS[0]
	}
	remoteDNSAddr := "tcp://1.1.1.1"
	if len(dns.RemoteDNS) > 0 {
		remoteDNSAddr = dns.RemoteDNS[0]
	}
	// Find foreign outbound group tag for remote DNS tunnel detour
	foreignDetour := policy.ForeignGroup
	if foreignDetour == "" {
		foreignDetour = "direct"
	}

	preValidSBTargets := map[string]bool{"direct": true, "DIRECT": true}
	for _, g := range ir.Groups {
		if !g.Disabled && g.Name != "" {
			preValidSBTargets[g.Name] = true
		}
	}
	for _, p := range ir.Proxies {
		if p.Disabled || p.Name == "" || p.Server == "" || p.Port <= 0 || schema.IsInformationalOrInvalidNode(p.Name) {
			continue
		}
		pt := strings.ToLower(p.Type)
		if pt == "direct" || pt == "block" || pt == "reject" || pt == "" {
			continue
		}
		preValidSBTargets[p.Name] = true
	}
	resolveSBGlobalTarget := func(validSet map[string]bool) string {
		if !isGlobalMode {
			return foreignDetour
		}
		cand := strings.TrimSpace(ir.Meta.GlobalTarget)
		if cand != "" && cand != schema.ProbeSlotGroupName && !strings.EqualFold(cand, "REJECT") && !strings.EqualFold(cand, "block") {
			if strings.EqualFold(cand, "DIRECT") || strings.EqualFold(cand, "direct") {
				return "direct"
			}
			if validSet[cand] {
				return cand
			}
		}
		if foreignDetour != "" && validSet[foreignDetour] {
			return foreignDetour
		}
		return "direct"
	}
	preGlobalDetour := resolveSBGlobalTarget(preValidSBTargets)

	directServer := makeSingboxDNSServer("dns-direct", directDNSAddr, "direct")
	if directServer["type"] == "udp" && directServer["server_port"] == nil {
		directServer["server_port"] = 53
	}
	if srvHost, ok := directServer["server"].(string); ok && srvHost != "" && !isIPAddress(srvHost) {
		directServer["domain_resolver"] = "dns-bootstrap"
	}

	hasRealProxy := hasUsableProxyNodes(ir)
	remoteDNSDetourTarget := foreignDetour
	if isGlobalMode && preGlobalDetour != "" && preGlobalDetour != "direct" && preGlobalDetour != "DIRECT" {
		remoteDNSDetourTarget = preGlobalDetour
	}
	hasProxyPath := !isDirectPassthrough && hasRealProxy && remoteDNSDetourTarget != "" && remoteDNSDetourTarget != "direct" && remoteDNSDetourTarget != "DIRECT"

	effectiveRemoteAddr := remoteDNSAddr
	effectiveRemoteDetour := remoteDNSDetourTarget
	if !hasProxyPath {
		effectiveRemoteDetour = "direct"
		if isOverseasDNSEndpoint(effectiveRemoteAddr) || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(effectiveRemoteAddr)), "https://") {
			effectiveRemoteAddr = "https://dns.alidns.com/dns-query"
		}
	}
	remoteServer := makeSingboxDNSServer("dns-remote", effectiveRemoteAddr, effectiveRemoteDetour)
	if remoteServer["type"] == "https" && remoteServer["server_port"] == nil {
		remoteServer["server_port"] = 443
	}
	if srvHost, ok := remoteServer["server"].(string); ok && srvHost != "" && !isIPAddress(srvHost) {
		remoteServer["domain_resolver"] = "dns-hosts"
	}
	dnsPolicy := policy.DNSPolicy

	ecsCIDR := ""
	if !portableActive && dns.ECSEnabled {
		if normalizedECS, err := schema.ValidateAndNormalizeECSSubnet(dns.ECSSubnet); err == nil && normalizedECS != "" {
			ecsCIDR = normalizedECS
		}
	}
	withDirectECS := func(rule map[string]any) map[string]any {
		if ecsCIDR != "" && rule != nil {
			if srv, _ := rule["server"].(string); srv == "dns-direct" {
				rule["client_subnet"] = ecsCIDR
			}
		}
		return rule
	}

	// Collect all proxy server domains & camouflage SNIs so they NEVER resolve to Fake-IP
	proxyDirectDomains := make([]string, 0)
	proxyDirectDomainMap := make(map[string]bool)
	for _, p := range ir.Proxies {
		if p.Server != "" && !isIPAddress(p.Server) && !proxyDirectDomainMap[p.Server] {
			proxyDirectDomainMap[p.Server] = true
			proxyDirectDomains = append(proxyDirectDomains, p.Server)
		}
		if p.SNI != "" && !isIPAddress(p.SNI) && !proxyDirectDomainMap[p.SNI] {
			proxyDirectDomainMap[p.SNI] = true
			proxyDirectDomains = append(proxyDirectDomains, p.SNI)
		}
	}
	var localDNSServer map[string]any
	if portableActive {
		localDNSServer = map[string]any{
			"tag":         "dns-local",
			"type":        "udp",
			"server":      "223.5.5.5",
			"server_port": 53,
			"detour":      "direct",
		}
	} else {
		localDNSServer, _ = resolveSafeLocalDNSServer(resolvConfPath, localIPs, gatewayIP)
	}
	dnsServers := []map[string]any{
		localDNSServer,
		{
			"tag":  "dns-hosts",
			"type": "hosts",
			"predefined": func() map[string]any {
				pre := map[string]any{
					"dns.alidns.com":     []string{"223.5.5.5", "223.6.6.6"},
					"doh.pub":            []string{"1.12.12.12", "120.53.53.53"},
					"dns.google":         []string{"8.8.8.8", "8.8.4.4"},
					"cloudflare-dns.com": []string{"1.1.1.1", "1.0.0.1"},
					"1.1.1.1":            []string{"1.1.1.1"},
					"8.8.8.8":            []string{"8.8.8.8"},
				}
				if !portableActive {
					pre["probe.test"] = []string{"127.0.0.1"}
					pre["probe.internal"] = []string{"127.0.0.1"}
					pre[policy.HealthSentinelHost] = []string{policy.HealthSentinelIPv4}
					if lanIP := ResolveCubexLocalIPv4(ir.Network.LocalLANIP); lanIP != "" {
						pre[CubexLocalHostname] = []string{lanIP}
					}
				}
				return pre
			}(),
		},
		{
			"tag":         "dns-bootstrap",
			"type":        "udp",
			"server":      "223.5.5.5",
			"server_port": 53,
			"detour":      "direct",
		},
		{
			"tag":         "dns-bootstrap-backup",
			"type":        "udp",
			"server":      "119.29.29.29",
			"server_port": 53,
			"detour":      "direct",
		},
		directServer,
		remoteServer,
	}
	useFakeIP := !isDirectPassthrough && !whitelistEmpty && dns.EnableFakeIP
	if useFakeIP {
		dnsServers = append(dnsServers, map[string]any{
			"tag":         "dns-fakeip",
			"type":        "fakeip",
			"inet4_range": policy.SingboxFakeIPRange,
		})
	}
	proxyDNSServer := "dns-remote"
	if useFakeIP {
		proxyDNSServer = "dns-fakeip"
	}
	makeProxyDNSRule := func(extra map[string]any) map[string]any {
		extra["server"] = proxyDNSServer
		if useFakeIP {
			extra["rewrite_ttl"] = 1
		}
		return extra
	}
	enabledTargets := collectEnabledRoutingTargets(ir)
	cfg["dns"] = map[string]any{
		"servers": dnsServers,
		"rules": func() []map[string]any {
			rules := make([]map[string]any, 0)
			var cnameRewriteRules []map[string]any
			for _, rw := range policy.DNSRewrites {
				domainClean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rw.Domain)), ".")
				targetClean := strings.TrimSuffix(strings.TrimSpace(rw.Target), ".")
				if domainClean == "" || targetClean == "" {
					continue
				}
				rType := schema.DNSRewriteType(strings.ToUpper(strings.TrimSpace(string(rw.Type))))
				switch rType {
				case schema.DNSRewriteTypeA:
					if ip := stdnet.ParseIP(targetClean); ip != nil && ip.To4() != nil {
						rules = append(rules, map[string]any{
							"domain": []string{domainClean},
							"action": "predefined",
							"rcode":  "NOERROR",
							"answer": []string{fmt.Sprintf("%s. 300 IN A %s", domainClean, ip.To4().String())},
						})
					}
				case schema.DNSRewriteTypeAAAA:
					if ip := stdnet.ParseIP(targetClean); ip != nil && ip.To4() == nil {
						rules = append(rules, map[string]any{
							"domain": []string{domainClean},
							"action": "predefined",
							"rcode":  "NOERROR",
							"answer": []string{fmt.Sprintf("%s. 300 IN AAAA %s", domainClean, ip.String())},
						})
					}
				case schema.DNSRewriteTypeCNAME:
					// Route CN->overseas CNAME rewrite source domains through Fake-IP or remote resolver,
					// while keeping LAN/domestic CNAME rules on dns-direct so local domains are never hijacked into Fake-IP.
					if !isDirectPassthrough && !whitelistEmpty && policy.HasProxyPath && isCNToOverseasCNAMERewrite(rw) {
						cnameRewriteRules = append(cnameRewriteRules, makeProxyDNSRule(map[string]any{
							"domain": []string{domainClean},
						}))
					} else {
						cnameRewriteRules = append(cnameRewriteRules, map[string]any{
							"domain": []string{domainClean},
							"server": "dns-direct",
						})
					}
				default:
					if ip := stdnet.ParseIP(targetClean); ip != nil {
						if ip.To4() != nil {
							rules = append(rules, map[string]any{
								"domain": []string{domainClean},
								"action": "predefined",
								"rcode":  "NOERROR",
								"answer": []string{fmt.Sprintf("%s. 300 IN A %s", domainClean, ip.To4().String())},
							})
						} else {
							rules = append(rules, map[string]any{
								"domain": []string{domainClean},
								"action": "predefined",
								"rcode":  "NOERROR",
								"answer": []string{fmt.Sprintf("%s. 300 IN AAAA %s", domainClean, ip.String())},
							})
						}
					} else if !isDirectPassthrough && !whitelistEmpty && policy.HasProxyPath && isCNToOverseasCNAMERewrite(rw) {
						cnameRewriteRules = append(cnameRewriteRules, makeProxyDNSRule(map[string]any{
							"domain": []string{domainClean},
						}))
					} else {
						cnameRewriteRules = append(cnameRewriteRules, map[string]any{
							"domain": []string{domainClean},
							"server": "dns-direct",
						})
					}
				}
			}
			rules = append(rules, map[string]any{
				"domain": []string{policy.HealthSentinelHost},
				"action": "predefined",
				"rcode":  "NOERROR",
				"answer": []string{fmt.Sprintf("%s. 5 IN A %s", policy.HealthSentinelHost, policy.HealthSentinelIPv4)},
			})
			cubexLocalIP := ResolveCubexLocalIPv4(ir.Network.LocalLANIP)
			if cubexLocalIP != "" {
				rules = append(rules, map[string]any{
					"domain": []string{CubexLocalHostname},
					"action": "predefined",
					"rcode":  "NOERROR",
					"answer": []string{fmt.Sprintf("%s. 60 IN A %s", CubexLocalHostname, cubexLocalIP)},
				})
			}

			if len(dnsPolicy.NoAAAADomains) > 0 {
				rules = append(rules, map[string]any{
					"domain_suffix": dnsPolicy.NoAAAADomains,
					"query_type":    []string{"AAAA"},
					"action":        "predefined",
					"rcode":         "NOERROR",
				})
			}

			if isDirectPassthrough || whitelistEmpty {
				// 安全直通暂停或 0 台白名单模式：保留 53 端口在线与 DNS 重写，彻底关闭 Fake-IP 劫持，全部解析走 dns-direct 返回真实公网 IP
				directPassthroughRules := []map[string]any{
					{
						"domain": []string{"probe.test", "probe.internal"},
						"action": "predefined",
						"rcode":  "NOERROR",
						"answer": []string{"probe.test. 60 IN A 127.0.0.1", "probe.internal. 60 IN A 127.0.0.1"},
					},
					{
						"query_type": func() []string {
							qt := []string{"HTTPS", "SVCB"}
							if !net.IPv6 {
								qt = append(qt, "AAAA")
							}
							return qt
						}(),
						"action": "predefined",
						"rcode":  "NOERROR",
					},
					{
						"domain_suffix": []string{".lan", ".local", ".home", ".internal", ".home.arpa", ".test"},
						"server":        "dns-local",
					},
					{
						"domain_regex": []string{"^[^.]+$"},
						"server":       "dns-local",
					},
				}
				directPassthroughRules = append(directPassthroughRules, cnameRewriteRules...)
				if ecsCIDR != "" {
					directPassthroughRules = append(directPassthroughRules, withDirectECS(map[string]any{
						"query_type": []string{"A", "AAAA"},
						"server":     "dns-direct",
					}))
				}
				return append(rules, directPassthroughRules...)
			}
			baseRules := []map[string]any{
				{
					"domain": []string{"probe.test", "probe.internal"},
					"action": "predefined",
					"rcode":  "NOERROR",
					"answer": []string{"probe.test. 60 IN A 127.0.0.1", "probe.internal. 60 IN A 127.0.0.1"},
				},
				{
					"query_type": func() []string {
						qt := []string{"HTTPS", "SVCB"}
						if !net.IPv6 {
							qt = append(qt, "AAAA")
						}
						return qt
					}(),
					"action": "predefined",
					"rcode":  "NOERROR",
				},
				{
					"domain": []string{
						"dns.alidns.com",
						"doh.pub",
						"dns.google",
						"cloudflare-dns.com",
					},
					"server": "dns-hosts",
				},
				{
					"domain_suffix": []string{".lan", ".local", ".home", ".internal", ".home.arpa", ".test"},
					"server":        "dns-local",
				},
				{
					"domain_regex": []string{"^[^.]+$"},
					"server":       "dns-local",
				},
			}
			if len(proxyDirectDomains) > 0 {
				baseRules = append(baseRules, map[string]any{
					"domain": proxyDirectDomains,
					"server": "dns-bootstrap",
				})
			}
			if whitelistActive && len(whitelistCIDRs) > 0 {
				// 白名单 DNS 隔离：仅放行白名单设备及转发器源 IP（回环/默认网关/SHIM_IP/OpenWrt 宿主）进入 Fake-IP 规则，其余直连解析真实 IP
				exemptCIDRs := CollectDNSForwarderExemptCIDRs(ir, gatewayIP)
				allowedDNS := make([]string, 0, len(whitelistCIDRs)+len(exemptCIDRs))
				seenDNS := make(map[string]struct{}, len(whitelistCIDRs)+len(exemptCIDRs))
				for _, c := range append(append([]string(nil), whitelistCIDRs...), exemptCIDRs...) {
					if _, dup := seenDNS[c]; !dup {
						seenDNS[c] = struct{}{}
						allowedDNS = append(allowedDNS, c)
					}
				}
				baseRules = append(baseRules, withDirectECS(map[string]any{
					"source_ip_cidr": allowedDNS,
					"invert":         true,
					"server":         "dns-direct",
				}))
			}
			baseRules = append(baseRules, []map[string]any{
				withDirectECS(map[string]any{

					"clash_mode": "direct",

					"server": "dns-direct",
				}),

				makeProxyDNSRule(map[string]any{
					"clash_mode": "global",
				}),
			}...)
			if isGlobalMode {
				baseRules = append(baseRules, makeProxyDNSRule(map[string]any{"query_type": []string{"A", "AAAA"}}))
				return append(rules, baseRules...)
			}
			// User override DNS rules strictly precede hardcoded overseas domain suffixes
			// so adding e.g. cloudflare.com / google.com to ForceDirectDomains returns real IP.
			for _, fg := range dnsPolicy.ForceGroupRules {
				if fg.Group == "REJECT" || (fg.Type != "DOMAIN" && fg.Type != "DOMAIN-SUFFIX") {
					continue
				}
				field := "domain"
				if fg.Type == "DOMAIN-SUFFIX" {
					field = "domain_suffix"
				}
				if fg.Group == "DIRECT" {
					baseRules = append(baseRules, map[string]any{
						field:    []string{fg.Pattern},
						"server": "dns-direct",
					})
				} else if _, ok := enabledTargets[fg.Group]; ok {
					baseRules = append(baseRules, makeProxyDNSRule(map[string]any{
						field: []string{fg.Pattern},
					}))
				}
			}
			mergedDNSOverrides := MergeOverrideDomainRules(dnsPolicy.ForceProxyDomains, dnsPolicy.ForceDirectDomains)
			overrideHandled := make(map[string]struct{}, len(mergedDNSOverrides))
			for i := 0; i < len(mergedDNSOverrides); {
				isProxy := mergedDNSOverrides[i].IsProxy
				var batch []string
				for i < len(mergedDNSOverrides) && mergedDNSOverrides[i].IsProxy == isProxy {
					d := mergedDNSOverrides[i].Domain
					batch = append(batch, d)
					overrideHandled[d] = struct{}{}
					i++
				}
				if isProxy {
					baseRules = append(baseRules, makeProxyDNSRule(map[string]any{
						"domain_suffix": batch,
					}))
				} else {
					baseRules = append(baseRules, map[string]any{
						"domain_suffix": batch,
						"server":        "dns-direct",
					})
				}
			}
			// Route CNAME rewrite source domains strictly above hardcoded overseas suffixes / SingboxDirectSuffixes / geosite-cn.
			baseRules = append(baseRules, cnameRewriteRules...)
			// 1. Google / YouTube / GStatic / Media / AI Strict Fake-IP Protection (Overrides geosite-cn to prevent DNS leak/pollution)
			baseRules = append(baseRules, makeProxyDNSRule(map[string]any{
				"domain_suffix": []string{
					"google.com",
					"googleapis.com",
					"gstatic.com",
					"googleusercontent.com",
					"googlevideo.com",
					"ggpht.com",
					"youtube.com",
					"ytimg.com",
					"youtu.be",
					"youtubei.googleapis.com",
					"cloudflare.com",
					"openai.com",
					"chatgpt.com",
					"onorca.dev",
					"orca.dev",
					"anthropic.com",
					"claude.ai",
					"deepmind.google",
					"deepmind.com",
					"antigravity-unleash.goog",
					"antigravity.dev",
					"gemini.google.com",
					"aistudio.google.com",
					"makersuite.google.com",
					"generativelanguage.googleapis.com",
					"sora.com",
					"perplexity.ai",
					"x.ai",
					"grok.com",
					"copilot.microsoft.com",
					"mistral.ai",
					"poe.com",
					"midjourney.com",
					"huggingface.co",
					"goog",
					"run.app",
					"1e100.net",
					"gvt1.com",
				},
			}))
			if hasProxyPath && len(dnsPolicy.GameProxySuffixes) > 0 {
				baseRules = append(baseRules, makeProxyDNSRule(map[string]any{
					"domain_suffix": dnsPolicy.GameProxySuffixes,
				}))
			}
			var remainingDirectSuffixes []string
			for _, s := range dnsPolicy.SingboxDirectSuffixes {
				if _, already := overrideHandled[s]; !already {
					remainingDirectSuffixes = append(remainingDirectSuffixes, s)
				}
			}
			fakeIPRegexes := dnsPolicy.SingboxDirectRegexes
			if len(remainingDirectSuffixes) > 0 {
				baseRules = append(baseRules, map[string]any{
					"domain_suffix": remainingDirectSuffixes,
					"server":        "dns-direct",
				})
			}
			if len(fakeIPRegexes) > 0 {
				baseRules = append(baseRules, map[string]any{
					"domain_regex": fakeIPRegexes,
					"server":       "dns-direct",
				})
			}
			hasGeositeCNSRS := !(portableActive && strings.TrimSpace(slot.RuleBaseURL) == "") &&
				(isSRSAvailable("rules/geosite-cn.srs") || isSRSAvailable("rules/cn_domain.srs"))
			if hasGeositeCNSRS {
				baseRules = append(baseRules, withDirectECS(map[string]any{
					"rule_set": []string{"geosite-cn"},
					"server":   "dns-direct",
				}))
			}

			if useFakeIP {
				baseRules = append(baseRules, map[string]any{
					"query_type": []string{"A", "AAAA"},

					"server": "dns-fakeip",

					"rewrite_ttl": 1,
				})
			}
			return append(rules, baseRules...)
		}(),
		"final": func() string {
			if isDirectPassthrough || whitelistEmpty {
				return "dns-direct"
			}
			return "dns-remote"
		}(),
		"reverse_mapping": true,
		"strategy": func() string {
			if !net.IPv6 {
				return "ipv4_only"
			}
			return "prefer_ipv4"
		}(),
		"cache_capacity": ResolveMemoryTierProfile().SingboxDNSCacheCap,
		"optimistic": map[string]any{
			"enabled": true,
		},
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
	if legacyKernel {
		// Linux 4.4.x (e.g. Synology DS920+ DSM 4.4.60) lacks modern mixed/system socket options;
		// force pure userspace gvisor stack and disable endpoint_independent_nat for crash-free startup.
		tunStack = "gvisor"
		log.Printf("[Compiler] 检测到 Linux 老内核 (%s)，sing-box TUN 自动切换为 gvisor 兼容协议栈", legacyRel)
	}
	tproxyPort := net.TProxyPort
	if tproxyPort == 0 {
		tproxyPort = 7893
	}
	redirPort := net.RedirPort
	if redirPort == 0 {
		redirPort = 7892
	}
	dnsPort := net.DNSPort
	if dnsPort == 0 || dnsPort == 1053 {
		dnsPort = 53
	}
	inbounds := make([]map[string]any, 0)
	tunDisabledByEnv := false
	if envDisable := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_DISABLE_TUN"))); envDisable == "1" || envDisable == "true" {
		tunDisabledByEnv = true
	}
	if !tunDisabledByEnv && (portableActive || runtime.GOOS != "windows" || strings.TrimSpace(os.Getenv("CUBEX_KERNEL_RELEASE")) != "") {
		tunAutoRoute := true
		if slotActive && slot.DisableAutoRoute {
			tunAutoRoute = false
		}
		tunInbound := map[string]any{
			"type":                     "tun",
			"tag":                      "tun-in",
			"address":                  []string{net.TunIPv4},
			"mtu":                      tunMTU,
			"auto_route":               tunAutoRoute,
			"auto_redirect":            false,
			"strict_route":             false,
			"stack":                    tunStack,
			"udp_timeout":              "30s",
			"endpoint_independent_nat": !legacyKernel,
		}
		if !portableActive && net.TunInterface != "" {
			tunInbound["interface_name"] = net.TunInterface
		}
		// 飞牛 / NAS 宿主机共生零冲突架构：
		// 默认收敛 TUN 路由至 Fake-IP 网段 (198.18.0.0/15 与 fc00::/18)，不再强占宿主机 0.0.0.0/0。
		// 随身便携模式下剥离网关 198.18.0.0/15 绑定并排除局域网网段，杜绝返回家庭 Wi-Fi 环路。
		if portableActive {
			excl := portableLANBypassCIDRs()
			if net.IPv6 && (!legacyKernel || HasKernelIPv6Stack()) {
				excl = append(excl, "fc00::/7", "fe80::/10", "::1/128")
			}
			tunInbound["route_exclude_address"] = excl
		} else if !net.RouteAllTraffic {
			routeAddrs := []string{"198.18.0.0/15"}
			if net.IPv6 && (!legacyKernel || HasKernelIPv6Stack()) {
				routeAddrs = append(routeAddrs, "fc00::/18")
			}
			tunInbound["route_address"] = routeAddrs
		} else {
			tunInbound["route_exclude_address"] = portableLANBypassCIDRs()
		}
		inbounds = append(inbounds, tunInbound)
		if !portableActive && (!slotActive || !slot.DisableTProxy) {
			inbounds = append(inbounds,
				map[string]any{
					"type":        "tproxy",
					"tag":         "tproxy-in",
					"listen":      "0.0.0.0",
					"listen_port": tproxyPort,
					"network":     []string{"tcp", "udp"},
				},
				map[string]any{
					"type":        "redirect",
					"tag":         "redir-in",
					"listen":      "0.0.0.0",
					"listen_port": redirPort,
				},
			)
		}
	}
	listenBind := "0.0.0.0"
	if slotActive || portableActive || !net.AllowLAN {
		listenBind = "127.0.0.1"
	}
	inbounds = append(inbounds,
		map[string]any{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      listenBind,
			"listen_port": net.MixedPort,
		},
	)
	if !portableActive {
		inbounds = append(inbounds, map[string]any{
			"type":        "direct",
			"tag":         "dns-in",
			"listen":      listenBind,
			"listen_port": dnsPort,
			"network":     []string{"tcp", "udp"},
		})
	}
	cfg["inbounds"] = inbounds
	// 3. Outbounds Section
	outbounds := make([]map[string]any, 0)
	// Built-in fixed endpoints
	outbounds = append(outbounds, map[string]any{
		"type":            "direct",
		"tag":             "direct",
		"tcp_fast_open":   true,
		"domain_resolver": "dns-direct",
	})
	outbounds = append(outbounds, map[string]any{
		"type":            "direct",
		"tag":             "DIRECT",
		"tcp_fast_open":   true,
		"domain_resolver": "dns-direct",
	})
	// Note: legacy {"type":"block"} special outbounds were removed in sing-box 1.13+;
	// reject routing uses modern {"action":"reject","method":"drop"} rules instead.
	// Add user proxy nodes
	nodeTags := make([]string, 0, len(ir.Proxies))
	for _, p := range ir.Proxies {
		if schema.IsProxyNodeDisabled(p, ir.Subscriptions) {
			continue
		}
		pType := strings.ToLower(p.Type)
		if pType == "direct" || pType == "block" || pType == "reject" || pType == "" {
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
		pNet := strings.ToLower(strings.TrimSpace(p.Network))
		if pNet == "" && p.RawConfig != nil {
			if n := UnwrapScalarString(p.RawConfig["network"]); n != "" {
				pNet = strings.ToLower(n)
			} else if tr, ok := toStringKeyMap(p.RawConfig["transport"]); ok {
				if t := UnwrapScalarString(tr["type"]); t != "" {
					pNet = strings.ToLower(t)
				}
			}
		}
		if pNet == "xhttp" || pNet == "splithttp" {
			log.Printf("[Singbox] Skipping %s transport proxy unsupported by sing-box v1.14+: %s", pNet, p.Name)
			continue
		}
		nodeMap := map[string]any{
			"tag":         p.Name,
			"server":      p.Server,
			"server_port": p.Port,
		}
		switch pType {
		case "vless", "vmess", "trojan", "shadowsocks", "ss", "socks", "socks5", "socks5h", "http", "https":
			// Avoid forcing tcp_multi_path (MPTCP) / TFO unconditionally: residential ISP ONTs and
			// legacy routers frequently blackhole SYN packets carrying MPTCP/TFO TCP options.
			if p.RawConfig != nil {
				if tfo, ok := p.RawConfig["tfo"].(bool); ok && tfo {
					nodeMap["tcp_fast_open"] = true
				}
				if mptcp, ok := p.RawConfig["mptcp"].(bool); ok && mptcp {
					nodeMap["tcp_multi_path"] = true
				}
			}
		}
		valid := true
		switch pType {
		case "vless":
			if p.UUID == "" {
				continue
			}
			nodeMap["type"] = "vless"
			nodeMap["uuid"] = p.UUID
			if p.Flow != "" {
				nodeMap["flow"] = p.Flow
			} else {
				nodeMap["packet_encoding"] = "xudp"
			}
		case "vmess":
			if p.UUID == "" {
				continue
			}
			nodeMap["type"] = "vmess"
			nodeMap["uuid"] = p.UUID
			nodeMap["security"] = "auto"
		case "trojan":
			nodeMap["type"] = "trojan"
			nodeMap["password"] = p.Password
		case "shadowsocks", "ss":
			cipher := strings.ToLower(p.Cipher)
			if cipher == "" && p.RawConfig != nil {
				if m, ok := p.RawConfig["method"].(string); ok && m != "" {
					cipher = strings.ToLower(m)
				} else if c, ok := p.RawConfig["cipher"].(string); ok && c != "" {
					cipher = strings.ToLower(c)
				}
			}
			pwd := p.Password
			if pwd == "" && p.RawConfig != nil {
				if pw, ok := p.RawConfig["password"].(string); ok {
					pwd = pw
				}
			}
			if pwd == "" || !ValidSSCiphers[cipher] {
				valid = false
			} else if strings.HasPrefix(cipher, "2022-") {
				cleanPwd, ok := CleanSS2022Password(cipher, pwd)
				if !ok {
					valid = false
				} else {
					nodeMap["type"] = "shadowsocks"
					nodeMap["method"] = cipher
					nodeMap["password"] = cleanPwd
				}
			} else {
				nodeMap["type"] = "shadowsocks"
				nodeMap["method"] = cipher
				nodeMap["password"] = pwd
			}
			// Shadow-TLS plugin support in Sing-box (via detour to companion shadowtls outbound)
			if valid && p.RawConfig != nil {
				if plugin, ok := p.RawConfig["plugin"].(string); ok && plugin == "shadow-tls" {
					if pluginOpts, ok := p.RawConfig["plugin-opts"].(map[string]any); ok {
						stlsTag := p.Name + "-shadowtls"
						stlsMap := map[string]any{
							"type":        "shadowtls",
							"tag":         stlsTag,
							"server":      p.Server,
							"server_port": p.Port,
						}
						if pwd, ok := pluginOpts["password"].(string); ok {
							stlsMap["password"] = pwd
						}
						ver := 3
						switch v := pluginOpts["version"].(type) {
						case int:
							if v > 0 {
								ver = v
							}
						case int64:
							if v > 0 {
								ver = int(v)
							}
						case uint64:
							if v > 0 {
								ver = int(v)
							}
						case float64:
							if v > 0 {
								ver = int(v)
							}
						case string:
							if parsed, pErr := strconv.Atoi(strings.TrimSpace(v)); pErr == nil && parsed > 0 {
								ver = parsed
							}
						}
						stlsMap["version"] = ver
						stlsHost := p.Server
						if h, ok := pluginOpts["host"].(string); ok && h != "" {
							stlsHost = h
						}
						tlsObj := map[string]any{
							"enabled":     true,
							"server_name": stlsHost,
						}
						if fp, ok := p.RawConfig["client-fingerprint"].(string); ok && fp != "" {
							tlsObj["utls"] = map[string]any{
								"enabled":     true,
								"fingerprint": fp,
							}
						}
						stlsMap["tls"] = tlsObj
						outbounds = append(outbounds, stlsMap)
						nodeMap["detour"] = stlsTag
						delete(nodeMap, "server")
						delete(nodeMap, "server_port")
					}
				}
			}
		case "hysteria2", "hy2":
			nodeMap["type"] = "hysteria2"
			nodeMap["password"] = p.Password
			if p.RawConfig != nil {
				if up := parseBandwidthMbps(p.RawConfig["up"]); up > 0 {
					nodeMap["up_mbps"] = up
				}
				if down := parseBandwidthMbps(p.RawConfig["down"]); down > 0 {
					nodeMap["down_mbps"] = down
				}
				if obfsType, ok := p.RawConfig["obfs"].(string); ok && strings.TrimSpace(obfsType) != "" && !strings.EqualFold(strings.TrimSpace(obfsType), "none") {
					obfsPass, _ := p.RawConfig["obfs-password"].(string)
					if strings.TrimSpace(obfsPass) == "" {
						obfsPass, _ = p.RawConfig["obfs_password"].(string)
					}
					if strings.TrimSpace(obfsPass) != "" {
						nodeMap["obfs"] = map[string]any{
							"type":     strings.TrimSpace(obfsType),
							"password": strings.TrimSpace(obfsPass),
						}
					}
				}
			}
			// Port hopping support (server_ports) for Hysteria2
			ports := p.Ports
			if ports == "" && p.RawConfig != nil {
				if pts, ok := p.RawConfig["ports"].(string); ok && pts != "" {
					ports = pts
				} else if mpt, ok := p.RawConfig["mport"].(string); ok && mpt != "" {
					ports = mpt
				}
			}
			if ports != "" {
				portList, _ := SanitizePortRange(ports, ":")
				if len(portList) > 0 {
					nodeMap["server_ports"] = portList
					delete(nodeMap, "server_port")
					nodeMap["hop_interval"] = "30s"
				}
			}
		case "tuic":
			nodeMap["type"] = "tuic"
			nodeMap["uuid"] = p.UUID
			nodeMap["password"] = p.Password
			nodeMap["congestion_control"] = "bbr"
			if p.RawConfig != nil {
				if cc, ok := p.RawConfig["congestion-controller"].(string); ok && cc != "" {
					nodeMap["congestion_control"] = cc
				}
				if urm, ok := p.RawConfig["udp-relay-mode"].(string); ok && urm != "" {
					nodeMap["udp_relay_mode"] = urm
				}
				if rtt, ok := p.RawConfig["reduce-rtt"].(bool); ok {
					nodeMap["zero_rtt_handshake"] = rtt
				}
			}
		case "anytls":
			nodeMap["type"] = "anytls"
			nodeMap["password"] = p.Password
			if p.RawConfig != nil {
				for _, optKey := range []string{"idle_session_check_interval", "idle_session_timeout", "min_idle_session"} {
					if v, exists := p.RawConfig[optKey]; exists && v != nil {
						nodeMap[optKey] = v
					}
				}
			}
		case "snell":
			psk := p.Password
			ver := 0
			if p.RawConfig != nil {
				if psk == "" {
					if s, ok := p.RawConfig["psk"].(string); ok {
						psk = s
					}
				}
				switch v := p.RawConfig["version"].(type) {
				case int:
					ver = v
				case float64:
					ver = int(v)
				case string:
					if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
						ver = parsed
					}
				}
			}
			if ver == 0 {
				ver = 6
			}
			if psk == "" || (ver != 4 && ver != 6) {
				log.Printf("[Singbox] Skipping incompatible snell proxy (version=%d, sing-box supports v4/v6): %s", ver, p.Name)
				valid = false
			} else {
				nodeMap["type"] = "snell"
				nodeMap["psk"] = psk
				nodeMap["version"] = ver
			}
		case "socks", "socks5", "socks5h":
			nodeMap["type"] = "socks"
			nodeMap["version"] = "5"
			if p.RawConfig != nil {
				if u, ok := p.RawConfig["username"].(string); ok && strings.TrimSpace(u) != "" {
					nodeMap["username"] = strings.TrimSpace(u)
				}
			}
			pwd := p.Password
			if pwd == "" && p.RawConfig != nil {
				if pw, ok := p.RawConfig["password"].(string); ok {
					pwd = pw
				}
			}
			if pwd != "" {
				nodeMap["password"] = pwd
			}
		case "http", "https":
			nodeMap["type"] = "http"
			if p.RawConfig != nil {
				if u, ok := p.RawConfig["username"].(string); ok && strings.TrimSpace(u) != "" {
					nodeMap["username"] = strings.TrimSpace(u)
				}
			}
			pwd := p.Password
			if pwd == "" && p.RawConfig != nil {
				if pw, ok := p.RawConfig["password"].(string); ok {
					pwd = pw
				}
			}
			if pwd != "" {
				nodeMap["password"] = pwd
			}
		default:
			valid = false
		}
		if !valid || nodeMap["type"] == "" {
			log.Printf("[Singbox] Skipping invalid or unsupported proxy: %s (%s)", p.Name, pType)
			continue
		}
		nodeTags = append(nodeTags, p.Name)
		// Mandatory TLS protocols in Sing-box
		isTLSRequired := (pType == "hysteria2" || pType == "hy2" || pType == "tuic" || pType == "trojan" || pType == "anytls")
		if pType == "vless" && p.Flow != "" {
			isTLSRequired = true
		}
		isHTTPSProxy := pType == "https"
		allowTLSBlock := pType != "socks" && pType != "socks5" && pType != "socks5h"
		if allowTLSBlock && (p.TLS || isTLSRequired || isHTTPSProxy) {
			tlsMap := map[string]any{
				"enabled":           true,
				"handshake_timeout": "8s",
			}
			sni := p.SNI
			if sni == "" {
				sni = p.Server
			}
			tlsMap["server_name"] = sni
			tlsMap["insecure"] = true // 🛡️ 强制开启 insecure 免疫证书域名不匹配断网
			// ALPN handling
			var alpnList []string
			if len(p.ALPN) > 0 {
				alpnList = p.ALPN
			} else if p.RawConfig != nil {
				if rawAlpn, ok := p.RawConfig["alpn"].([]any); ok {
					for _, a := range rawAlpn {
						if as, ok := a.(string); ok && as != "" {
							alpnList = append(alpnList, as)
						}
					}
				} else if rawAlpnStr, ok := p.RawConfig["alpn"].([]string); ok {
					alpnList = rawAlpnStr
				} else if rawAlpnComma, ok := p.RawConfig["alpn"].(string); ok && strings.TrimSpace(rawAlpnComma) != "" {
					for _, part := range strings.Split(rawAlpnComma, ",") {
						if ps := strings.TrimSpace(part); ps != "" {
							alpnList = append(alpnList, ps)
						}
					}
				}
			}
			if len(alpnList) == 0 && (pType == "tuic" || pType == "hysteria2" || pType == "hy2") {
				alpnList = []string{"h3"}
			}
			if len(alpnList) > 0 {
				tlsMap["alpn"] = alpnList
			}
			// Reality opts
			if realityOpts, ok := p.RawConfig["reality-opts"].(map[string]any); ok {
				realityMap := map[string]any{
					"enabled": true,
				}
				if pk, ok := realityOpts["public-key"].(string); ok && pk != "" {
					realityMap["public_key"] = pk
				}
				if sid, ok := realityOpts["short-id"].(string); ok && sid != "" {
					realityMap["short_id"] = sid
				}
				tlsMap["reality"] = realityMap
			}
			// 1. Client fingerprint (uTLS)
			clientFp := ""
			if val, ok := p.RawConfig["client-fingerprint"].(string); ok && val != "" {
				clientFp = val
			} else if val, ok := p.RawConfig["fingerprint"].(string); ok && val != "" {
				if !strings.Contains(val, ":") && len(val) != 64 {
					clientFp = val
				}
			}
			if clientFp != "" {
				tlsMap["utls"] = map[string]any{
					"enabled":     true,
					"fingerprint": clientFp,
				}
			}
			// 2. Certificate Fingerprint Pinning / Self-Signed Bypass
			certFp := ""
			if val, ok := p.RawConfig["fingerprint"].(string); ok && val != "" {
				if strings.Contains(val, ":") || len(val) == 64 {
					certFp = val
				}
			} else if val, ok := p.RawConfig["certificate-sha256"].(string); ok && val != "" {
				certFp = val
			}
			if certFp != "" {
				// Custom / self-signed certificate fingerprint detected in subscription.
				// In sing-box, certificate_public_key_sha256 expects SPKI hash (not x509 cert hash).
				// We set insecure=true so sing-box accepts the custom certificate without error.
				tlsMap["insecure"] = true
			}
			nodeMap["tls"] = tlsMap
		}
		if pNet == "ws" {
			wsMap := map[string]any{
				"type": "ws",
			}
			wsPath := p.Path
			if wsOpts, ok := toStringKeyMap(p.RawConfig["ws-opts"]); ok {
				if path := UnwrapScalarString(wsOpts["path"]); path != "" {
					wsPath = path
				}
				if wsHeaders := NormalizeStringHeaderMap(wsOpts["headers"]); len(wsHeaders) > 0 {
					wsMap["headers"] = wsHeaders
				}
			}
			if wsPath != "" {
				wsMap["path"] = wsPath
			}
			nodeMap["transport"] = wsMap
		} else if pNet == "httpupgrade" {
			huMap := map[string]any{
				"type": "httpupgrade",
			}
			huPath := p.Path
			huHost := ""
			var huHeaders map[string]string
			if huOpts, ok := toStringKeyMap(p.RawConfig["httpupgrade-opts"]); ok {
				if path := UnwrapScalarString(huOpts["path"]); path != "" {
					huPath = path
				}
				if host := UnwrapScalarString(huOpts["host"]); host != "" {
					huHost = host
				}
				if norm := NormalizeStringHeaderMap(huOpts["headers"]); len(norm) > 0 {
					huHeaders = norm
					if huHost == "" && norm["Host"] != "" {
						huHost = norm["Host"]
					}
				}
			} else if trOpts, ok := toStringKeyMap(p.RawConfig["transport"]); ok {
				if path := UnwrapScalarString(trOpts["path"]); path != "" {
					huPath = path
				}
				if host := UnwrapScalarString(trOpts["host"]); host != "" {
					huHost = host
				}
				if norm := NormalizeStringHeaderMap(trOpts["headers"]); len(norm) > 0 {
					huHeaders = norm
					if huHost == "" && norm["Host"] != "" {
						huHost = norm["Host"]
					}
				}
			}
			if huPath != "" {
				huMap["path"] = huPath
			}
			if huHost != "" {
				huMap["host"] = huHost
			}
			if len(huHeaders) > 0 {
				huMap["headers"] = huHeaders
			}
			nodeMap["transport"] = huMap
		} else if pNet == "grpc" {
			grpcMap := map[string]any{
				"type": "grpc",
			}
			serviceName := p.Path
			if serviceName == "" {
				if grpcOpts, ok := toStringKeyMap(p.RawConfig["grpc-opts"]); ok {
					if sn := UnwrapScalarString(grpcOpts["grpc-service-name"]); sn != "" {
						serviceName = sn
					}
				}
			}
			if serviceName != "" {
				grpcMap["service_name"] = serviceName
			}
			nodeMap["transport"] = grpcMap
		}
		outbounds = append(outbounds, nodeMap)
	}
	// Build set of valid outbounds (built-ins + user nodes + group tags)
	validOutbounds := make(map[string]bool)
	validOutbounds["direct"] = true
	validOutbounds["DIRECT"] = true
	compiledProxyTags := make([]string, 0, len(outbounds))
	compiledConcreteNodes := make(map[string]bool, len(outbounds))
	for _, ob := range outbounds {
		if tag, ok := ob["tag"].(string); ok && tag != "" {
			validOutbounds[tag] = true
			if obType, _ := ob["type"].(string); obType != "direct" && obType != "block" && obType != "dns" && tag != "direct" && tag != "block" && tag != "dns-out" && tag != "DIRECT" {
				compiledProxyTags = append(compiledProxyTags, tag)
				compiledConcreteNodes[tag] = true
			}
		}
	}
	ir.Groups = schema.SanitizeSensitiveGroupsGraph(ir.Groups, compiledConcreteNodes)
	filteredGroups := make([]schema.StrategyGroup, 0, len(ir.Groups))
	for _, g := range ir.Groups {
		if !g.Disabled && schema.IsAIOrSensitiveGroupName(g.Name) && len(g.Proxies) == 0 {
			if !isDirectPassthrough && policy.requiredSensitiveGroups[g.Name] {
				return nil, fmt.Errorf("sensitive strategy group %q has no safe sing-box-supported proxy outbounds", g.Name)
			}
			delete(enabledTargets, g.Name)
			continue
		}
		filteredGroups = append(filteredGroups, g)
	}
	ir.Groups = filteredGroups
	enabledGroups := make(map[string]bool, len(ir.Groups))
	disabledGroups := make(map[string]bool, len(ir.Groups))
	for _, g := range ir.Groups {
		if g.Name == "" {
			continue
		}
		validOutbounds[g.Name] = true
		if g.Disabled {
			disabledGroups[g.Name] = true
		} else {
			enabledGroups[g.Name] = true
		}
	}
	isGroupEnabled := func(name string) bool {
		return enabledGroups[name] && validOutbounds[name] && !ir.IsGroupRuleRoutingDisabled(name)
	}
	subNameByID := make(map[string]string, len(ir.Subscriptions))
	for _, s := range ir.Subscriptions {
		if s.ID != "" && s.Name != "" {
			subNameByID[s.ID] = s.Name
		}
	}
	proxyMetaByName := make(map[string]schema.ProxyNode, len(ir.Proxies))
	for _, pr := range ir.Proxies {
		if pr.Name != "" {
			proxyMetaByName[pr.Name] = pr
		}
	}
	sbNodeDialer := make(map[string]string)
	for _, ob := range outbounds {
		tag, _ := ob["tag"].(string)
		if tag == "" {
			continue
		}
		pr, found := proxyMetaByName[tag]
		if !found {
			continue
		}
		rawDetour := schema.ExtractProxyDialerTarget(pr)
		if rawDetour == "" {
			continue
		}
		resolved, _, ok := ResolveDialerProxyTarget(tag, pr.SubID, rawDetour, subNameByID, validOutbounds)
		if !ok || schema.IsReservedChainTarget(resolved) {
			delete(ob, "detour")
			log.Printf("⚠️ [Singbox] 节点 [%s] 的前置链式目标 %q 不存在或不可链路化，已自动剥离以防内核启动失败", tag, rawDetour)
		} else {
			ob["detour"] = resolved
			sbNodeDialer[tag] = resolved
		}
	}
	// Strategy groups -> sing-box selector / urltest
	compiledGroupMembers := make(map[string][]string, len(ir.Groups))
	compiledGroupExcludes := make(map[string][]string, len(ir.Groups))
	for _, g := range ir.Groups {
		isSens := schema.IsAIOrSensitiveGroupName(g.Name)
		proxies := make([]string, 0, len(g.Proxies))
		for _, p := range g.Proxies {
			if p != g.Name && validOutbounds[p] && !schema.IsInformationalOrInvalidNode(p) {
				if isSens && schema.IsRestrictedForSensitiveGroupNode(p) {
					continue
				}
				proxies = append(proxies, p)
			}
		}
		if len(proxies) == 0 {
			if isSens {
				if !isDirectPassthrough && policy.requiredSensitiveGroups[g.Name] {
					return nil, fmt.Errorf("sensitive strategy group %q has no safe reachable proxy outbounds", g.Name)
				}
				delete(validOutbounds, g.Name)
				delete(enabledGroups, g.Name)
				delete(enabledTargets, g.Name)
				continue
			}
			// Multi-active disaster fallback: borrow healthy proxy nodes so the proxy group never degrades to direct
			if g.Name != "🎯 国内流量" && g.Name != "Apple 服务" && g.Name != "Microsoft" {
				for _, p := range ir.Proxies {
					if p.Type != "direct" && p.Type != "block" && p.Type != "reject" && validOutbounds[p.Name] && p.Name != g.Name {
						proxies = append(proxies, p.Name)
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
		gType := "selector"
		if g.Type == "urltest" || g.Type == "url-test" {
			gType = "urltest"
			schema.SortNodeNamesByHealthAndQuality(proxies, ir.Proxies)
		}
		// Fallback selectors retain priority order for the daemon's health scheduler.
		// Guarantee direct-first groups default to direct at index 0 unless explicitly overridden
		if (g.Name == "🎯 国内流量" || g.Name == "Apple 服务") && (g.Now == "" || strings.EqualFold(g.Now, "DIRECT")) {
			reordered := []string{"DIRECT"}
			for _, p := range proxies {
				if !strings.EqualFold(p, "DIRECT") {
					reordered = append(reordered, p)
				}
			}
			proxies = reordered
		} else if g.Type != "urltest" && g.Type != "url-test" && g.Type != "fallback" && g.Now != "" && validOutbounds[g.Now] && !schema.IsInformationalOrInvalidNode(g.Now) {
			reordered := []string{g.Now}
			for _, p := range proxies {
				if p != g.Now {
					reordered = append(reordered, p)
				}
			}
			proxies = reordered
		}
		// v1.14.4 strict syntax requirement: reject duplicate tags in outbound groups
		seenTags := make(map[string]bool, len(proxies))
		dedupProxies := make([]string, 0, len(proxies))
		for _, p := range proxies {
			if !seenTags[p] {
				seenTags[p] = true
				dedupProxies = append(dedupProxies, p)
			}
		}
		proxies = dedupProxies
		gOutbound := map[string]any{
			"type":      gType,
			"tag":       g.Name,
			"outbounds": proxies,
		}
		if gType == "urltest" {
			url := g.URL
			if url == "" {
				url = "https://www.gstatic.com/generate_204"
			}
			interval := g.Interval
			if interval == 0 {
				if g.Type == "loadbalance" || g.Type == "load-balance" {
					interval = 120 // ⚡ 负载均衡优选 120s 巡检
				} else {
					interval = 60 // ⚡ urltest 默认 60s 快速巡检
				}
			}
			gOutbound["url"] = url
			gOutbound["interval"] = fmt.Sprintf("%ds", interval)
			if g.Policy == "auto" {
				// sing-box treats tolerance 0 as unset and falls back to 50ms; 1ms is the minimum effective tolerance.
				gOutbound["tolerance"] = 1
			} else if g.Tolerance > 0 {
				gOutbound["tolerance"] = g.Tolerance
			} else {
				gOutbound["tolerance"] = 50
			}
			gOutbound["idle_timeout"] = "30m"
			gOutbound["interrupt_exist_connections"] = false
		}
		compiledGroupMembers[g.Name] = append([]string(nil), proxies...)
		if len(g.ExcludeKeywords) > 0 {
			compiledGroupExcludes[g.Name] = append([]string(nil), g.ExcludeKeywords...)
		}
		outbounds = append(outbounds, gOutbound)
	}

	if len(sbNodeDialer) > 0 {
		sbGroupMembers := make(map[string][]string, len(ir.Groups))
		for _, ob := range outbounds {
			obType, _ := ob["type"].(string)
			if obType != "selector" && obType != "urltest" {
				continue
			}
			tag, _ := ob["tag"].(string)
			if tag == "" {
				continue
			}
			if members, ok := ob["outbounds"].([]string); ok {
				sbGroupMembers[tag] = members
			}
		}
		if strippedCycles := BreakDialerCycles(sbNodeDialer, sbGroupMembers); len(strippedCycles) > 0 {
			for _, ob := range outbounds {
				tag, _ := ob["tag"].(string)
				if oldHop, bad := strippedCycles[tag]; bad {
					delete(ob, "detour")
					log.Printf("⚠️ [Singbox] 检测到链式代理环路，已自动剥离节点 [%s] 的前置中转 %q", tag, oldHop)
				}
			}
		}
	}

	if err := schema.VerifyCompiledSensitiveGroupsIsolationWithExcludes(compiledGroupMembers, compiledConcreteNodes, compiledGroupExcludes); err != nil {
		return nil, err
	}
	if !portableActive {
		defaultSlot := "direct"
		if foreignDetour != "" && foreignDetour != "direct" && foreignDetour != "DIRECT" && foreignDetour != "block" && foreignDetour != "REJECT" && validOutbounds[foreignDetour] {
			defaultSlot = foreignDetour
		}
		probeSlotMembers := make([]string, 0, len(compiledProxyTags)+1)
		if defaultSlot != "" {
			probeSlotMembers = append(probeSlotMembers, defaultSlot)
		}
		for _, tag := range compiledProxyTags {
			if tag != "" && tag != defaultSlot {
				probeSlotMembers = append(probeSlotMembers, tag)
			}
		}
		if len(probeSlotMembers) == 0 {
			probeSlotMembers = append(probeSlotMembers, "direct")
			defaultSlot = "direct"
		}
		outbounds = append(outbounds, map[string]any{
			"tag":       schema.ProbeSlotGroupName,
			"type":      "selector",
			"outbounds": probeSlotMembers,
			"default":   defaultSlot,
		})
		validOutbounds[schema.ProbeSlotGroupName] = true
	}
	cfg["outbounds"] = outbounds
	// 4. Route Section with Adaptive sing-box Rule-Sets (.srs)

	ruleSets := make([]map[string]any, 0, 16)
	hasActiveSRS := make(map[string]bool, 16)
	addLocalSRS := func(tag, path string) {
		if isSRSAvailable(path) {
			ruleSets = append(ruleSets, newSingboxLocalSRS(tag, path))
			hasActiveSRS[tag] = true
		} else if !portableActive {
			log.Printf("⚠️ [Singbox] 本地规则集 %s 缺失，已自动降级跳过引用（建议前往控制台「规则管理」同步规则库）", path)
		}
	}
	addLocalSRS("217heidai-ads", "rules/adblocksingbox.srs")
	addLocalSRS("privacy-tracking", "rules/privacy.srs")
	if isSRSAvailable("rules/geosite-cn.srs") {
		addLocalSRS("geosite-cn", "rules/geosite-cn.srs")
	} else {
		addLocalSRS("geosite-cn", "rules/cn_domain.srs")
	}
	if isSRSAvailable("rules/geoip-cn.srs") {
		addLocalSRS("geoip-cn", "rules/geoip-cn.srs")
	} else {
		addLocalSRS("geoip-cn", "rules/cn_ip.srs")
	}
	// Dynamically register available business strategy SRS rule sets
	aiTargetGroup := MatchAIGroupName(ir.Groups, func(name string) bool {
		_, ok := enabledTargets[name]
		return ok
	})
	aiRuleRoutingDisabled := (aiTargetGroup != "" && ir.IsGroupRuleRoutingDisabled(aiTargetGroup)) ||
		policy.ruleDisabledSensitiveGroups["AI"] ||
		policy.ruleDisabledSensitiveGroups["AI 专线"] ||
		policy.ruleDisabledSensitiveGroups["OpenAI"]
	if aiTargetGroup != "" && !isGroupEnabled(aiTargetGroup) {
		aiTargetGroup = ""
	}
	hadEnabledAIGroup := policy.enabledSensitiveGroups["AI"] ||
		policy.enabledSensitiveGroups["AI 专线"] ||
		policy.enabledSensitiveGroups["OpenAI"]
	aiRejectOnly := false
	if aiTargetGroup == "" {
		if hadEnabledAIGroup && !isDirectPassthrough {
			aiRejectOnly = true
		} else if !aiRuleRoutingDisabled {
			aiTargetGroup = foreignDetour
		}
	}
	geminiRejectOnly := !isDirectPassthrough &&
		policy.enabledSensitiveGroups["Gemini & Antigravity"] &&
		!isGroupEnabled("Gemini & Antigravity")
	shouldRejectGemini := !isGroupEnabled("Gemini & Antigravity") &&
		(geminiRejectOnly || (aiRejectOnly && policy.enabledSensitiveGroups["Gemini & Antigravity"]))
	hasRuleSetTag := func(sets []map[string]any, want string) bool {
		for _, rs := range sets {
			if tag, _ := rs["tag"].(string); strings.EqualFold(tag, want) {
				return true
			}
		}
		return false
	}
	activeSRSByGroup := make(map[string][]string)
	ruleSets = populateSingboxBizRuleSets(ruleSets, activeSRSByGroup, aiTargetGroup, enabledGroups)
	if shouldRejectGemini && isSRSAvailable("rules/google-gemini.srs") && !hasRuleSetTag(ruleSets, "google-gemini-srs") {
		ruleSets = append(ruleSets, newSingboxLocalSRS("google-gemini-srs", "rules/google-gemini.srs"))
	}
	if aiRejectOnly && isSRSAvailable("rules/openai.srs") && !hasRuleSetTag(ruleSets, "openai-srs") {
		ruleSets = append(ruleSets, newSingboxLocalSRS("openai-srs", "rules/openai.srs"))
	}
	if portableActive {
		if strings.TrimSpace(slot.RuleBaseURL) == "" {
			ruleSets = nil
		} else {
			portableSets := make([]map[string]any, 0, len(ruleSets))
			for _, rs := range ruleSets {
				tag, _ := rs["tag"].(string)
				localPath, _ := rs["path"].(string)
				if tag != "" && localPath != "" && isSRSAvailable(localPath) {
					if rem, ok := newPortableSingboxRemoteSRS(tag, localPath, slot.RuleBaseURL, slot.ExportToken); ok {
						portableSets = append(portableSets, rem)
					}
				}
			}
			ruleSets = portableSets
		}
	}
	declaredRuleSets := make(map[string]struct{}, len(ruleSets))
	for _, rs := range ruleSets {
		if tag, ok := rs["tag"].(string); ok && tag != "" {
			declaredRuleSets[strings.ToLower(tag)] = struct{}{}
		}
	}
	routeRules := make([]map[string]any, 0)
	// Layer 0: Inbound Sniff, DNS Hijack & clash_mode: direct (sing-box 1.14+ action format)
	sniffInbounds := make([]string, 0, len(inbounds))
	for _, inb := range inbounds {
		if tag, ok := inb["tag"].(string); ok && tag != "" && tag != "dns-in" {
			sniffInbounds = append(sniffInbounds, tag)
		}
	}
	if len(sniffInbounds) > 0 {
		routeRules = append(routeRules, map[string]any{
			"inbound": sniffInbounds,
			"action":  "sniff",
			"sniffer": []string{"http", "tls", "quic"},
			"timeout": "150ms",
		})
	}
	if !portableActive {
		routeRules = append(routeRules,
			map[string]any{
				"inbound": []string{"dns-in"},
				"action":  "hijack-dns",
			},
			map[string]any{
				"port":   []int{53, dnsPort},
				"action": "hijack-dns",
			},
		)
	}
	routeRules = append(routeRules,
		map[string]any{
			"protocol": "dns",
			"action":   "hijack-dns",
		},
		map[string]any{
			"clash_mode": "direct",
			"outbound":   "direct",
		},
	)
	// Layer 1: Private IP, Domestic DNS/NTP/DDNS direct, Probe Slot, Overseas DoH, Proxy Server Loop Guard
	routeRules = append(routeRules, map[string]any{
		"ip_is_private": true,
		"outbound":      "direct",
	})

	resolveValidSBDeviceCIDR := func(rawIP string) (string, bool) {
		ip := strings.TrimSpace(rawIP)
		if ip == "" || ip == "-" {
			return "", false
		}
		if !strings.Contains(ip, "/") {
			if parsed := stdnet.ParseIP(ip); parsed == nil {
				return "", false
			}
			if strings.Contains(ip, ":") {
				return ip + "/128", true
			}
			return ip + "/32", true
		}
		if _, _, err := stdnet.ParseCIDR(ip); err != nil {
			return "", false
		}
		return ip, true
	}

	// Global and whitelist modes may return before the normal device layer.
	if !isDirectPassthrough {
		for _, dev := range ir.DevicePolicies {
			if dev.Mode == "block" {
				if isGlobalMode || whitelistActive {
					if cidr, ok := resolveValidSBDeviceCIDR(dev.IP); ok {
						routeRules = append(routeRules, map[string]any{"source_ip_cidr": []string{cidr}, "action": "reject", "method": "default"})
					}
				}
				continue
			}
			if !dev.BypassAdblock && !strings.EqualFold(strings.TrimSpace(dev.SceneTag), "office") {
				continue
			}
			if cidr, ok := resolveValidSBDeviceCIDR(dev.IP); ok {
				routeRules = append(routeRules, map[string]any{
					"source_ip_cidr": []string{cidr},
					"outbound":       "direct",
				})
			}
		}
	}

	// Domestic DNS IP-CIDR & domain direct routing rules (prevents bypass/detour even if 🎯 国内流量 is non-DIRECT)
	routeRules = append(routeRules, map[string]any{
		"ip_cidr": []string{
			"223.5.5.5/32",
			"223.6.6.6/32",
			"119.29.29.29/32",
			"119.28.28.28/32",
			"1.12.12.12/32",
			"120.53.53.53/32",
		},
		"outbound": "direct",
	})
	routeRules = append(routeRules, map[string]any{
		"domain": []string{
			"dns.alidns.com",
			"doh.pub",
		},
		"outbound": "direct",
	})
	sbProxyOverrideSet := make(map[string]struct{}, len(dnsPolicy.ForceProxyDomains))
	for _, pd := range dnsPolicy.ForceProxyDomains {
		sbProxyOverrideSet[pd] = struct{}{}
	}
	ddnsDirectList := make([]string, 0, len(BuiltinDDNSDirectDomains))
	for _, ddns := range BuiltinDDNSDirectDomains {
		if !isCoveredByDomainSet(ddns, sbProxyOverrideSet) {
			ddnsDirectList = append(ddnsDirectList, ddns)
		}
	}
	if len(ddnsDirectList) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain":   ddnsDirectList,
			"outbound": "direct",
		})
	}
	if !portableActive && hasProxyPath && validOutbounds[schema.ProbeSlotGroupName] {
		// 控制面双栈环回隔离规则：仅 127.0.0.0/8 与 ::1/128 访问抽检端点走隔离槽位，零影响局域网终端
		routeRules = append(routeRules, map[string]any{
			"source_ip_cidr": []string{"127.0.0.0/8", "::1/128"},
			"domain":         []string{"speed.cloudflare.com", "cloudflare.com"},
			"outbound":       schema.ProbeSlotGroupName,
		})
	}
	// Overseas DoH IP-CIDR proxy routing rule (prevents direct timeout when proxy path is active)
	dohTarget := foreignDetour
	if isGlobalMode && validOutbounds[remoteDNSDetourTarget] {
		dohTarget = remoteDNSDetourTarget
	}
	if hasProxyPath && validOutbounds[dohTarget] {
		dohCIDRs := []string{"1.1.1.1/32", "8.8.8.8/32"}
		if srvIP, ok := remoteServer["server"].(string); ok && srvIP != "" && srvIP != "1.1.1.1" && srvIP != "8.8.8.8" && isIPAddress(srvIP) && !strings.Contains(srvIP, ":") {
			dohCIDRs = append(dohCIDRs, srvIP+"/32")
		}
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  dohCIDRs,
			"outbound": dohTarget,
		})
	}

	if whitelistActive {
		routeRules = append(routeRules,
			map[string]any{"ip_is_private": true, "outbound": "direct"},
			map[string]any{"network": []string{"udp"}, "port": []int{123}, "outbound": "direct"},
			map[string]any{
				"domain_suffix": []string{"pool.ntp.org", "ntp.org", "time.windows.com", "time.apple.com", "time.google.com", "time.cloudflare.com", "time.edu.cn", "ntp.aliyun.com", "ntp.tencent.com", "cloud.mikrotik.com", "routeros.com", "mikrotik.com"},
				"outbound":      "direct",
			},
		)
		if whitelistEmpty {
			var dnsCfgMap map[string]any
			if dMap, ok := cfg["dns"].(map[string]any); ok {
				dnsCfgMap = dMap
			}
			availSet := make(map[string]struct{}, len(ruleSets))
			for _, rs := range ruleSets {
				if tag, _ := rs["tag"].(string); tag != "" {
					availSet[tag] = struct{}{}
				}
			}
			routeRules = filterSingboxRulesForActiveSets(routeRules, availSet)
			if dnsCfgMap != nil {
				if dr, ok := dnsCfgMap["rules"].([]map[string]any); ok {
					dnsCfgMap["rules"] = filterSingboxRulesForActiveSets(dr, availSet)
				}
			}
			optEmpty, _ := OptimizeSingboxRules(routeRules)
			activeEmptyRS := pruneUnusedSingboxRuleSets(ruleSets, dnsCfgMap, optEmpty)
			routeObj := map[string]any{
				"auto_detect_interface":   portableActive,
				"default_domain_resolver": "dns-direct",
				"rules":                   optEmpty,
				"final":                   "direct",
			}
			if !portableActive {
				routeObj["default_interface"] = detectDefaultInterface()
			}
			if len(activeEmptyRS) > 0 {
				routeObj["rule_set"] = activeEmptyRS
			}
			cfg["route"] = routeObj
			memProf := ResolveMemoryTierProfile()
			clashCtrlHost := "0.0.0.0"
			cacheDBPath := memProf.SingboxCacheDBPath
			if slotActive {
				clashCtrlHost = "127.0.0.1"
				cacheDBPath = slotIsolatedCacheDBPath(cacheDBPath, slot)
			} else if portableActive {
				cacheDBPath = "cache.db"
			}
			expObj := map[string]any{
				"cache_file": map[string]any{
					"enabled":      true,
					"path":         cacheDBPath,
					"store_fakeip": false,
					"store_dns":    true,
				},
			}
			if !portableActive {
				expObj["cache_file"].(map[string]any)["store_fakeip"] = memProf.StoreFakeIPPersist
				expObj["clash_api"] = map[string]any{
					"external_controller": fmt.Sprintf("%s:%d", clashCtrlHost, net.ClashAPIPort),
					"secret":              net.ClashSecret,
					"default_mode":        string(schema.ModeRule),
				}
			}
			cfg["experimental"] = expObj
			return json.MarshalIndent(cfg, "", "  ")
		}
		routeRules = append(routeRules, map[string]any{
			"source_ip_cidr": AppendLoopbackCIDRs(whitelistCIDRs),
			"invert":         true,
			"outbound":       "direct",
		})
	}

	if isGlobalMode {
		// 全局出站模式（保留直连/办公设备、私有网段/NTP/引导DNS/代理节点自身防自环，其余全量经 globalTarget 出站）
		for _, dev := range ir.DevicePolicies {
			if dev.Mode != "direct" && dev.Mode != "bypass" && !(dev.Mode == "node" && strings.EqualFold(strings.TrimSpace(dev.BoundNode), "DIRECT")) {
				continue
			}
			if dev.BypassAdblock || strings.EqualFold(strings.TrimSpace(dev.SceneTag), "office") {
				// Already prepended at top of routeRules
				continue
			}
			if cidr, ok := resolveValidSBDeviceCIDR(dev.IP); ok {
				routeRules = append(routeRules, map[string]any{
					"source_ip_cidr": []string{cidr},
					"outbound":       "direct",
				})
			}
		}
		routeRules = append(routeRules,
			map[string]any{"ip_is_private": true, "outbound": "direct"},
			map[string]any{"network": []string{"udp"}, "port": []int{123}, "outbound": "direct"},
			map[string]any{
				"domain_suffix": []string{"pool.ntp.org", "ntp.org", "time.windows.com", "time.apple.com", "time.google.com", "time.cloudflare.com", "time.edu.cn", "ntp.aliyun.com", "ntp.tencent.com", "cloud.mikrotik.com", "routeros.com", "mikrotik.com"},
				"outbound":      "direct",
			},
		)
		var gNodeDomains, gNodeIPs []string
		for _, p := range ir.Proxies {
			if p.Server == "" {
				continue
			}
			if isIPAddress(p.Server) {
				cidr := p.Server
				if !strings.Contains(cidr, "/") {
					if strings.Contains(cidr, ":") {
						cidr += "/128"
					} else {
						cidr += "/32"
					}
				}
				gNodeIPs = append(gNodeIPs, cidr)
			} else {
				gNodeDomains = append(gNodeDomains, p.Server)
			}
			if p.SNI != "" && !isIPAddress(p.SNI) {
				gNodeDomains = append(gNodeDomains, p.SNI)
			}
		}
		if len(gNodeDomains) > 0 || len(gNodeIPs) > 0 {
			nr := map[string]any{"outbound": "direct"}
			if len(gNodeDomains) > 0 {
				nr["domain"] = gNodeDomains
			}
			if len(gNodeIPs) > 0 {
				nr["ip_cidr"] = gNodeIPs
			}
			routeRules = append(routeRules, nr)
		}

		globalSBFinal := resolveSBGlobalTarget(validOutbounds)
		if !validOutbounds[globalSBFinal] {
			globalSBFinal = "direct"
		}
		var dnsCfgMap map[string]any
		if dMap, ok := cfg["dns"].(map[string]any); ok {
			dnsCfgMap = dMap
		}
		availSet := make(map[string]struct{}, len(ruleSets))
		for _, rs := range ruleSets {
			if tag, _ := rs["tag"].(string); tag != "" {
				availSet[tag] = struct{}{}
			}
		}
		routeRules = filterSingboxRulesForActiveSets(routeRules, availSet)
		if dnsCfgMap != nil {
			if dr, ok := dnsCfgMap["rules"].([]map[string]any); ok {
				dnsCfgMap["rules"] = filterSingboxRulesForActiveSets(dr, availSet)
			}
		}
		_ = hasActiveSRS
		optimizedGlobalRules, _ := OptimizeSingboxRules(routeRules)
		var activeGlobalRuleSets []map[string]any
		routeObj := map[string]any{
			"auto_detect_interface":   portableActive,
			"default_domain_resolver": "dns-direct",
			"rules":                   optimizedGlobalRules,
			"final":                   globalSBFinal,
		}
		if !portableActive {
			routeObj["default_interface"] = detectDefaultInterface()
		}
		if len(activeGlobalRuleSets) > 0 {
			routeObj["rule_set"] = activeGlobalRuleSets
		}
		cfg["route"] = routeObj
		memProf := ResolveMemoryTierProfile()
		clashCtrlHost := "0.0.0.0"
		cacheDBPath := memProf.SingboxCacheDBPath
		if slotActive {
			clashCtrlHost = "127.0.0.1"
			cacheDBPath = slotIsolatedCacheDBPath(cacheDBPath, slot)
		} else if portableActive {
			cacheDBPath = "cache.db"
		}
		expObj := map[string]any{
			"cache_file": map[string]any{
				"enabled":      true,
				"path":         cacheDBPath,
				"store_fakeip": false,
				"store_dns":    true,
			},
		}
		if !portableActive {
			expObj["cache_file"].(map[string]any)["store_fakeip"] = memProf.StoreFakeIPPersist
			expObj["clash_api"] = map[string]any{
				"external_controller": fmt.Sprintf("%s:%d", clashCtrlHost, net.ClashAPIPort),
				"secret":              net.ClashSecret,
				"default_mode":        string(schema.ModeRule),
			}
		}
		cfg["experimental"] = expObj
		return json.MarshalIndent(cfg, "", "  ")
	}

	// C. Direct Private IP & NTP (Port 123)

	routeRules = append(routeRules, map[string]any{
		"network":  []string{"udp"},
		"port":     []int{123},
		"outbound": "direct",
	})
	routeRules = append(routeRules, map[string]any{
		"domain_suffix": []string{
			"pool.ntp.org",
			"ntp.org",
			"time.windows.com",
			"time.apple.com",
			"time.google.com",
			"time.cloudflare.com",
			"time.edu.cn",
			"ntp.aliyun.com",
			"ntp.tencent.com",
			"cloud.mikrotik.com",
			"routeros.com",
			"mikrotik.com",
		},
		"outbound": "direct",
	})
	// Node Server Domains & IPs Anti-Looping Bypass
	nodeDomains := make([]string, 0)
	nodeIPs := make([]string, 0)
	for _, p := range ir.Proxies {
		if p.Server == "" {
			continue
		}
		if isIPAddress(p.Server) {
			cidr := p.Server
			if !strings.Contains(cidr, "/") {
				if strings.Contains(cidr, ":") {
					cidr = cidr + "/128"
				} else {
					cidr = cidr + "/32"
				}
			}
			nodeIPs = append(nodeIPs, cidr)
		} else {
			nodeDomains = append(nodeDomains, p.Server)
		}
		if p.SNI != "" && !isIPAddress(p.SNI) {
			nodeDomains = append(nodeDomains, p.SNI)
		}
	}
	if len(nodeDomains) > 0 || len(nodeIPs) > 0 {
		nodeRule := map[string]any{
			"outbound": "direct",
		}
		if len(nodeDomains) > 0 {
			nodeRule["domain"] = nodeDomains
		}
		if len(nodeIPs) > 0 {
			nodeRule["ip_cidr"] = nodeIPs
		}
		routeRules = append(routeRules, nodeRule)
	}
	if hasProxyPath && isGroupEnabled(foreignDetour) {
		routeRules = append(routeRules, map[string]any{
			"clash_mode": "global",
			"outbound":   foreignDetour,
		})
	}
	// Layer 1b: User Custom Overrides (Strict Priority: ForceGroupRules > Reject > ForceProxyDomains > ForceDirectDomains > AdBlockWhitelist)
	for _, fg := range dnsPolicy.ForceGroupRules {
		var field string
		switch fg.Type {
		case "DOMAIN":
			field = "domain"
		case "DOMAIN-SUFFIX":
			field = "domain_suffix"
		case "DOMAIN-KEYWORD":
			field = "domain_keyword"
		default:
			continue
		}
		if fg.Group == "DIRECT" {
			routeRules = append(routeRules, map[string]any{
				field:      []string{fg.Pattern},
				"outbound": "direct",
			})
		} else if fg.Group == "REJECT" {
			routeRules = append(routeRules, map[string]any{
				field:    []string{fg.Pattern},
				"action": "reject",
				"method": "drop",
			})
		} else if _, ok := enabledTargets[fg.Group]; ok && validOutbounds[fg.Group] {
			routeRules = append(routeRules, map[string]any{
				field:      []string{fg.Pattern},
				"outbound": fg.Group,
			})
		} else if ShouldLogCompilerStat("ForceGroupRuleUnknownGroup", fg.Group) {
			log.Printf("[UserOverrides] Skipped sing-box force_group_rules entry %s,%s targeting unknown/disabled group %q", fg.Type, fg.Pattern, fg.Group)
		}
	}
	if len(dnsPolicy.ForceRejectDomains) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": dnsPolicy.ForceRejectDomains,
			"action":        "reject",
			"method":        "drop",
		})
	}
	mergedOverrides := MergeOverrideDomainRules(dnsPolicy.ForceProxyDomains, dnsPolicy.ForceDirectDomains)
	if len(mergedOverrides) > 0 {
		proxyTarget := policy.OverrideProxyTarget(validOutbounds)
		for _, entry := range mergedOverrides {
			if entry.IsProxy {
				if proxyTarget.Kind == RuleTargetReject {
					routeRules = append(routeRules, map[string]any{
						"domain_suffix": []string{entry.Domain},
						"action":        "reject",
						"method":        "drop",
					})
				} else {
					routeRules = append(routeRules, map[string]any{
						"domain_suffix": []string{entry.Domain},
						"outbound":      singboxRuleTarget(proxyTarget),
					})
				}
			} else {
				routeRules = append(routeRules, map[string]any{
					"domain_suffix": []string{entry.Domain},
					"outbound":      "direct",
				})
			}
		}
	}
	// Domain Filter Whitelist (放行域名 / 优先直连放行，彻底消除误杀)
	if len(ir.AdBlockWhitelist) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": ir.AdBlockWhitelist,
			"outbound":      "direct",
		})
	}
	// Layer 2: Ads REJECT (Adblock native sing-box; privacy.srs maps to private.srs so never reject it)
	if ir.AdBlockEnabled && !ir.IsGroupRuleRoutingDisabled("🛑 广告拦截") {
		routeRules = append(routeRules, map[string]any{
			"rule_set": []string{"217heidai-ads"},
			"action":   "reject",
		})
	}
	// Layer 3: Device Policies (block / bypass / node / media / direct) + NASMediaPTGuard
	for _, dev := range ir.DevicePolicies {
		if dev.Mode != "block" && (dev.BypassAdblock || strings.EqualFold(strings.TrimSpace(dev.SceneTag), "office")) {
			// Already prepended before UserOverrides & all adblock filters
			continue
		}
		cidr, ok := resolveValidSBDeviceCIDR(dev.IP)
		if !ok {
			continue
		}
		if dev.Mode == "block" {
			if whitelistActive {
				continue
			}
			routeRules = append(routeRules, map[string]any{
				"source_ip_cidr": []string{cidr},
				"action":         "reject",
				"method":         "default",
			})
		} else if dev.Mode == "bypass" || dev.Mode == "direct" || (dev.Mode == "node" && strings.EqualFold(strings.TrimSpace(dev.BoundNode), "DIRECT")) {
			routeRules = append(routeRules, map[string]any{
				"source_ip_cidr": []string{cidr},
				"outbound":       "direct",
			})
		} else if dev.Mode == "node" && strings.TrimSpace(dev.BoundNode) != "" {
			target := strings.TrimSpace(dev.BoundNode)
			if disabledNodes[target] || disabledGroups[target] || ((hasRealProxy || hadOrigProxies) && !validOutbounds[target]) || schema.IsInformationalOrInvalidNode(target) {
				if foreignDetour != "" && isGroupEnabled(foreignDetour) {
					target = foreignDetour
				} else {
					target = "direct"
				}
			}
			routeRules = append(routeRules, map[string]any{
				"source_ip_cidr": []string{cidr},
				"outbound":       target,
			})
		} else if dev.Mode == "media" {
			target := foreignDetour
			if dev.BoundNode != "" && validOutbounds[dev.BoundNode] && !disabledGroups[dev.BoundNode] && !disabledNodes[dev.BoundNode] {
				target = dev.BoundNode
			} else if target == "" || !isGroupEnabled(target) {
				target = "direct"
			}
			bulkTarget := target
			if (dev.BoundNode == "" || !validOutbounds[dev.BoundNode]) && target != "direct" {
				bulkTarget = policy.ResolveMediaBulkTarget(validOutbounds, target)
			}
			mediaKeywords := policy.MediaKeywords
			mediaMetadataSuffixes := policy.MediaMetadataSuffixes
			mediaBulkSuffixes := policy.MediaBulkSuffixes
			// 影音/NAS 专属模式：拆分为独立 domain_keyword 与 domain_suffix 规则，确保 sing-box 语义为逻辑 OR
			if len(mediaKeywords) > 0 {
				routeRules = append(routeRules, map[string]any{
					"source_ip_cidr": []string{cidr},
					"domain_keyword": mediaKeywords,
					"outbound":       target,
				})
			}
			if bulkTarget == target {
				if len(policy.MediaSuffixes) > 0 {
					routeRules = append(routeRules, map[string]any{
						"source_ip_cidr": []string{cidr},
						"domain_suffix":  policy.MediaSuffixes,
						"outbound":       target,
					})
				}
			} else {
				if len(mediaMetadataSuffixes) > 0 {
					routeRules = append(routeRules, map[string]any{
						"source_ip_cidr": []string{cidr},
						"domain_suffix":  mediaMetadataSuffixes,
						"outbound":       target,
					})
				}
				if len(mediaBulkSuffixes) > 0 {
					routeRules = append(routeRules, map[string]any{
						"source_ip_cidr": []string{cidr},
						"domain_suffix":  mediaBulkSuffixes,
						"outbound":       bulkTarget,
					})
				}
			}
			// 紧随其后：该设备所有其他流量（PT/BT 下载、P2P 保种与大流量媒体传输）100% 直连
			routeRules = append(routeRules, map[string]any{
				"source_ip_cidr": []string{cidr},
				"outbound":       "direct",
			})
		}
	}
	if ir.FamilyScenes != nil && ir.FamilyScenes.NASMediaPTGuard {
		routeRules = append(routeRules, map[string]any{
			"port_range": []string{"6881:6889"},
			"outbound":   "direct",
		})
		var customPT []string
		for _, ptDom := range ir.FamilyScenes.CustomPTDomains {
			cleanPT := normalizeBaseDomain(ptDom)
			if cleanPT != "" && !isCoveredByDomainSet(cleanPT, sbProxyOverrideSet) {
				customPT = append(customPT, cleanPT)
			}
		}
		if len(customPT) > 0 {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": customPT,
				"outbound":      "direct",
			})
		}
	}
	// Orca domains must match before domestic geosite-cn and Telegram IP rules so relay lookups never stall.
	if aiRejectOnly {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"onorca.dev", "orca.dev"},
			"action":        "reject",
			"method":        "default",
		})
	} else if aiTargetGroup != "" && isGroupEnabled(aiTargetGroup) {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"onorca.dev", "orca.dev"},
			"outbound":      aiTargetGroup,
		})
	}
	// Layer 4: Domestic Direct (🎯 国内流量 / geosite-cn + domestic download CDNs & speedtests)
	domesticTarget := "direct"
	if isGroupEnabled("🎯 国内流量") {
		domesticTarget = "🎯 国内流量"
	}
	if tags, ok := activeSRSByGroup["🎯 国内流量"]; ok && len(tags) > 0 {
		routeRules = append(routeRules, map[string]any{
			"rule_set": tags,
			"outbound": domesticTarget,
		})
	}
	routeRules = append(routeRules, map[string]any{
		"rule_set": []string{"geosite-cn"},
		"outbound": domesticTarget,
	})
	routeRules = append(routeRules, map[string]any{
		"domain": []string{
			"speed.neu.edu.cn",
			"test.ustc.edu.cn",
		},
		"domain_suffix": []string{
			"speedtest.cn",
			"speedtest5.cn",
			"10010.com",
			"189.cn",
			"10086.cn",
		},
		"outbound": "direct",
	})
	// Layer 5: GamingLowLatency + CN-exempt QUICPolicy + Overseas Speedtest + Overseas Business Strategy Groups
	if ir.FamilyScenes != nil && ir.FamilyScenes.GamingLowLatency {
		var gameCIDRs []string
		for _, gIP := range ir.FamilyScenes.GamingDeviceIPs {
			trimmed := strings.TrimSpace(gIP)
			if trimmed == "" || stdnet.ParseIP(trimmed) == nil {
				continue
			}
			if strings.Contains(trimmed, ":") {
				gameCIDRs = append(gameCIDRs, trimmed+"/128")
			} else {
				gameCIDRs = append(gameCIDRs, trimmed+"/32")
			}
		}
		if len(gameCIDRs) > 0 {
			routeRules = append(routeRules, map[string]any{
				"source_ip_cidr": gameCIDRs,
				"network":        []string{"udp"},
				"port_range":     []string{"3478:3479"},
				"outbound":       "direct",
			})
		}
		gameTarget := "direct"
		if hasProxyPath && isGroupEnabled(foreignDetour) {
			gameTarget = foreignDetour
		}
		var gameSuffixes []string
		for _, gs := range BuiltinGameConsoleSuffixes {
			if !isCoveredByDomainSet(gs, sbProxyOverrideSet) {
				gameSuffixes = append(gameSuffixes, gs)
			}
		}
		if len(gameSuffixes) > 0 {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": gameSuffixes,
				"outbound":      gameTarget,
			})
		}
	}
	quicPolicy := ir.Network.QUICPolicy
	if quicPolicy == "" {
		quicPolicy = "direct"
	}
	if quicPolicy == "block" {
		if tags, ok := activeSRSByGroup["🎯 国内流量"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"network":  []string{"udp"},
				"port":     []int{443, 8443},
				"rule_set": tags,
				"outbound": "direct",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"network":  []string{"udp"},
			"port":     []int{443, 8443},
			"rule_set": []string{"geoip-cn"},
			"outbound": "direct",
		})
		routeRules = append(routeRules, map[string]any{
			"network": []string{"udp"},
			"port":    []int{443, 8443},
			"action":  "reject",
			"method":  "default",
		})
	} else if quicPolicy == "smart" {
		quicDropRule := map[string]any{
			"network": []string{"udp"},
			"port":    []int{443, 8443},
			"domain_suffix": []string{
				"googlevideo.com",
				"youtube.com",
				"ytimg.com",
				"youtu.be",
				"youtubei.googleapis.com",
				"google.com",
				"googleapis.com",
				"1e100.net",
			},
			"action": "reject",
			"method": "default",
		}
		var ytTags []string
		if tags, ok := activeSRSByGroup["YouTube"]; ok {
			ytTags = append(ytTags, tags...)
		}
		if tags, ok := activeSRSByGroup["Google"]; ok {
			ytTags = append(ytTags, tags...)
		}
		if len(ytTags) > 0 {
			quicDropRule["rule_set"] = ytTags
		}
		routeRules = append(routeRules, quicDropRule)
	}
	if foreignDetour != "" && isGroupEnabled(foreignDetour) {
		routeRules = append(routeRules, map[string]any{
			"domain": []string{
				"speed.cloudflare.com",
				"challenges.cloudflare.com",
			},
			"domain_suffix": []string{
				"fast.com",
				"speedtest.net",
				"ooklaserver.net",
				"speedtestcustom.com",
				"ookla.com",
			},
			"outbound": foreignDetour,
		})
	}
	// Overseas Business Strategy Groups
	if isGroupEnabled("Gemini & Antigravity") {
		if tags, ok := activeSRSByGroup["Gemini & Antigravity"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Gemini & Antigravity",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain": []string{
				"antigravity-unleash.goog",
				"antigravity.dev",
				"generativelanguage.googleapis.com",
				"daily-cloudcode-pa.googleapis.com",
				"cloudcode-pa.googleapis.com",
				"aiplatform.googleapis.com",
				"alkalimakersuite-pa.clients6.google.com",
				"aistudio.google.com",
				"makersuite.google.com",
				"bard.google.com",
				"gemini.google.com",
				"gemini.google",
				"deepmind.google",
				"deepmind.com",
				"ai.studio",
				"notebooklm.google",
				"notebooklm.google.com",
			},
			"domain_suffix": []string{
				"antigravity.dev",
				"antigravity.google",
				"antigravity-unleash.goog",
				"gemini.google.com",
				"gemini.google",
				"aistudio.google.com",
				"ai.studio",
				"deepmind.google",
				"deepmind.com",
				"notebooklm.google",
				"notebooklm.google.com",
				"generativelanguage.googleapis.com",
				"daily-cloudcode-pa.googleapis.com",
				"cloudcode-pa.googleapis.com",
				"aiplatform.googleapis.com",
				"alkalimakersuite-pa.clients6.google.com",
				"makersuite.google.com",
				"bard.google.com",
			},
			"outbound": "Gemini & Antigravity",
		})
	} else if shouldRejectGemini {
		if _, ok := declaredRuleSets["google-gemini-srs"]; ok {
			routeRules = append(routeRules, map[string]any{
				"rule_set": []string{"google-gemini-srs"},
				"action":   "reject",
				"method":   "default",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain": []string{
				"antigravity-unleash.goog",
				"antigravity.dev",
				"generativelanguage.googleapis.com",
				"daily-cloudcode-pa.googleapis.com",
				"cloudcode-pa.googleapis.com",
				"aiplatform.googleapis.com",
				"alkalimakersuite-pa.clients6.google.com",
				"aistudio.google.com",
				"makersuite.google.com",
				"bard.google.com",
				"gemini.google.com",
				"gemini.google",
				"deepmind.google",
				"deepmind.com",
				"ai.studio",
				"notebooklm.google",
				"notebooklm.google.com",
			},
			"domain_suffix": []string{
				"antigravity.dev",
				"antigravity.google",
				"antigravity-unleash.goog",
				"gemini.google.com",
				"gemini.google",
				"aistudio.google.com",
				"ai.studio",
				"deepmind.google",
				"deepmind.com",
				"notebooklm.google",
				"notebooklm.google.com",
				"generativelanguage.googleapis.com",
				"daily-cloudcode-pa.googleapis.com",
				"cloudcode-pa.googleapis.com",
				"aiplatform.googleapis.com",
				"alkalimakersuite-pa.clients6.google.com",
				"makersuite.google.com",
				"bard.google.com",
			},
			"action": "reject",
			"method": "default",
		})
	}
	if aiRejectOnly {
		if _, ok := declaredRuleSets["openai-srs"]; ok {
			routeRules = append(routeRules, map[string]any{
				"rule_set": []string{"openai-srs"},
				"action":   "reject",
				"method":   "default",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{
				"openai.com",
				"chatgpt.com",
				"onorca.dev",
				"orca.dev",
				"anthropic.com",
				"claude.ai",
				"claude.com",
				"claudecdn.com",
				"claudecontent.com",
				"oaistatic.com",
				"oaiusercontent.com",
				"sora.com",
				"perplexity.ai",
				"x.ai",
				"grok.com",
				"copilot.microsoft.com",
				"sydney.bing.com",
				"mistral.ai",
				"poe.com",
				"midjourney.com",
				"huggingface.co",
				"hf.space",
				"civitai.com",
			},
			"action": "reject",
			"method": "default",
		})
	} else if aiTargetGroup != "" && isGroupEnabled(aiTargetGroup) {
		if tags, ok := activeSRSByGroup[aiTargetGroup]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": aiTargetGroup,
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{
				"openai.com",
				"chatgpt.com",
				"onorca.dev",
				"orca.dev",
				"anthropic.com",
				"claude.ai",
				"claude.com",
				"claudecdn.com",
				"claudecontent.com",
				"oaistatic.com",
				"oaiusercontent.com",
				"sora.com",
				"perplexity.ai",
				"x.ai",
				"grok.com",
				"copilot.microsoft.com",
				"sydney.bing.com",
				"mistral.ai",
				"poe.com",
				"midjourney.com",
				"huggingface.co",
				"hf.space",
				"civitai.com",
			},
			"outbound": aiTargetGroup,
		})
	}
	if isGroupEnabled("YouTube") {
		if tags, ok := activeSRSByGroup["YouTube"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "YouTube",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix":  []string{"youtube.com", "ytimg.com", "googlevideo.com", "youtu.be", "youtubei.googleapis.com", "yt3.ggpht.com", "yt4.ggpht.com", "gvt1.com", "1e100.net", "googleusercontent.com"},
			"domain_keyword": []string{"googlevideo", "sponsorblock"},
			"outbound":       "YouTube",
		})
	}
	if isGroupEnabled("Google") {
		if tags, ok := activeSRSByGroup["Google"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Google",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com", "goog", "run.app", "1e100.net", "gvt1.com"},
			"outbound":      "Google",
		})
	}
	if isGroupEnabled("Netflix & 流媒体") {
		if tags, ok := activeSRSByGroup["Netflix & 流媒体"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Netflix & 流媒体",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"netflix.com", "netflix.net", "nflximg.net", "nflxvideo.net", "nflxso.net", "nflxext.com", "disneyplus.com", "hbo.com"},
			"outbound":      "Netflix & 流媒体",
		})
	}
	if isGroupEnabled("Telegram") {
		if tags, ok := activeSRSByGroup["Telegram"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Telegram",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"telegram.org", "t.me", "telegram.me", "telegra.ph"},
			"outbound":      "Telegram",
		})
	}
	if isGroupEnabled("Twitter (X)") {
		if tags, ok := activeSRSByGroup["Twitter (X)"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Twitter (X)",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"twitter.com", "x.com", "twimg.com", "t.co"},
			"outbound":      "Twitter (X)",
		})
	}
	if isGroupEnabled("GitHub & Docker") {
		if tags, ok := activeSRSByGroup["GitHub & Docker"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "GitHub & Docker",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"github.com", "githubusercontent.com", "docker.com", "docker.io", "ghcr.io"},
			"outbound":      "GitHub & Docker",
		})
	}
	if isGroupEnabled("Steam 游戏") {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{
				"xbox.com", "xboxlive.com", "xboxservices.com", "xboxab.com",
				"mojang.com", "minecraft.net", "minecraftservices.com",
				"bethesda.net", "bethesdagamestudios.com",
				"ubisoft.com", "ubi.com", "uplay.com", "ubisoftconnect.com",
			},
			"outbound": "Steam 游戏",
		})
	}
	if isGroupEnabled("Microsoft") {
		if tags, ok := activeSRSByGroup["Microsoft"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Microsoft",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"microsoft.com", "windows.com", "live.com", "office.com", "azure.com", "msftconnecttest.com"},
			"outbound":      "Microsoft",
		})
	}
	if !disabledGroups["Apple 服务"] {
		appleOutbound := "Apple 服务"
		if !isGroupEnabled(appleOutbound) {
			appleOutbound = "direct"
		}
		if isGroupEnabled("Apple 服务") {
			if tags, ok := activeSRSByGroup["Apple 服务"]; ok && len(tags) > 0 {
				routeRules = append(routeRules, map[string]any{
					"rule_set": tags,
					"outbound": appleOutbound,
				})
			}
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"apple.com", "icloud.com", "aaplimg.com", "itunes.com"},
			"outbound":      appleOutbound,
		})
	}
	if isGroupEnabled("Steam 游戏") {
		if tags, ok := activeSRSByGroup["Steam 游戏"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Steam 游戏",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"steampowered.com", "steamcommunity.com", "steamgames.com", "steamusercontent.com", "steamcontent.com"},
			"outbound":      "Steam 游戏",
		})
	}
	if isGroupEnabled("Spotify") {
		if tags, ok := activeSRSByGroup["Spotify"]; ok && len(tags) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": "Spotify",
			})
		}
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{"spotify.com", "scdn.co", "spoti.fi"},
			"outbound":      "Spotify",
		})
	}
	// Layer 6: Pure-IP geoip-cn Direct + foreignTarget (gfw/geolocation-!cn) + Custom ir.Rules
	routeRules = append(routeRules, map[string]any{
		"type":   "logical",
		"mode":   "and",
		"invert": false,
		"rules": []map[string]any{
			{
				"domain_regex": []string{"^[^:]*[a-z][^:]*$"},
				"invert":       true,
			},
			{
				"rule_set": []string{"geoip-cn"},
			},
		},
		"outbound": domesticTarget,
	})
	if tags, ok := activeSRSByGroup["🌐 国外流量"]; ok && len(tags) > 0 {
		foreignTarget := ""
		switch {
		case isGroupEnabled("🌐 国外流量"):
			foreignTarget = "🌐 国外流量"
		case isGroupEnabled("PROXY"):
			foreignTarget = "PROXY"
		case isGroupEnabled("🐟 漏网之鱼"):
			foreignTarget = "🐟 漏网之鱼"
		}
		if foreignTarget != "" {
			routeRules = append(routeRules, map[string]any{
				"rule_set": tags,
				"outbound": foreignTarget,
			})
		}
	}
	resolveSingboxRuleSetTag := func(rawVal string) (string, bool) {
		norm := strings.ToLower(NormalizeGeoRuleValue(rawVal))
		if !IsSafeGeoRuleName(norm) {
			return "", false
		}
		hyphen := strings.ReplaceAll(norm, "_", "-")
		candidates := []string{
			norm,
			hyphen,
			hyphen + "-srs",
			norm + "-srs",
			"geosite-" + hyphen,
			"geosite-" + norm,
			"geoip-" + hyphen,
		}
		for _, c := range candidates {
			if _, ok := declaredRuleSets[c]; ok {
				for _, rs := range ruleSets {
					if t, ok2 := rs["tag"].(string); ok2 && strings.EqualFold(t, c) {
						return t, true
					}
				}
				return c, true
			}
		}
		return "", false
	}
	// I. Custom / User Defined Generic Rules (Deduplicated)

	for _, r := range policy.NormalizeRules(validOutbounds) {
		// Deduplicate built-in rules
		val := strings.ToLower(NormalizeGeoRuleValue(r.Value))
		isBuiltinAdGeosite := val == "ad" || val == "ads" || val == "category-ads" || val == "category-ads-all" || val == "adblock"
		if (r.Type == "geosite" && (val == "cn" || isBuiltinAdGeosite)) ||
			(r.Type == "geoip" && (val == "cn" || val == "private")) ||
			r.Type == "match" {
			continue
		}
		ruleMap := map[string]any{}
		isReject := r.Target.Kind == RuleTargetReject ||
			(r.Target.Kind == RuleTargetGroup && (strings.EqualFold(r.Target.Group, "block") || strings.EqualFold(r.Target.Group, "REJECT")))
		if isReject {
			ruleMap["action"] = "reject"
			ruleMap["method"] = "drop"
		} else {
			ruleMap["outbound"] = singboxRuleTarget(r.Target)
		}
		switch r.Type {
		case "domain":
			ruleMap["domain"] = []string{r.Value}
		case "domain_suffix":
			ruleMap["domain_suffix"] = []string{r.Value}
		case "domain_keyword":
			ruleMap["domain_keyword"] = []string{r.Value}
		case "ip_cidr":
			ruleMap["ip_cidr"] = []string{r.Value}
		case "src_ip_cidr":
			ruleMap["source_ip_cidr"] = []string{r.Value}
		case "geosite", "rule_set":
			if matchedTag, ok := resolveSingboxRuleSetTag(r.Value); ok {
				ruleMap["rule_set"] = []string{matchedTag}
			} else if ShouldLogCompilerStat("SingboxUnmappedRule", r.Value) {
				log.Printf("[RuleSanitizer] Skipped unmapped Sing-box %s rule '%s' (no matching registered rule_set)", r.Type, r.Value)
			}
		}
		if len(ruleMap) > 1 {
			routeRules = append(routeRules, ruleMap)
		}
	}
	if isDirectPassthrough {
		// 安全直通暂停模式：保留 sniff 与 hijack-dns 维持 53 端口解析在线，其余流量 100% 直出 direct
		passthroughRules := make([]map[string]any, 0, 5)
		if len(sniffInbounds) > 0 {
			passthroughRules = append(passthroughRules, map[string]any{
				"inbound": sniffInbounds,
				"action":  "sniff",
				"sniffer": []string{"http", "tls", "quic"},
				"timeout": "150ms",
			})
		}
		if !portableActive {
			passthroughRules = append(passthroughRules,
				map[string]any{"inbound": []string{"dns-in"}, "action": "hijack-dns"},
				map[string]any{"port": []int{53, dnsPort}, "action": "hijack-dns"},
			)
		}
		passthroughRules = append(passthroughRules, map[string]any{"protocol": "dns", "action": "hijack-dns"})
		var dnsCfgMap map[string]any
		if dMap, ok := cfg["dns"].(map[string]any); ok {
			dnsCfgMap = dMap
		}
		if portableActive {
			availSet := make(map[string]struct{}, len(ruleSets))
			for _, rs := range ruleSets {
				if tag, _ := rs["tag"].(string); tag != "" {
					availSet[tag] = struct{}{}
				}
			}
			if dnsCfgMap != nil {
				if dr, ok := dnsCfgMap["rules"].([]map[string]any); ok {
					dnsCfgMap["rules"] = filterSingboxRulesForActiveSets(dr, availSet)
				}
			}
		}
		activeRuleSets := pruneUnusedSingboxRuleSets(ruleSets, dnsCfgMap, passthroughRules)
		routeObj := map[string]any{
			"auto_detect_interface":   portableActive,
			"default_domain_resolver": "dns-direct",
			"rules":                   passthroughRules,
			"final":                   "direct",
		}
		if !portableActive {
			routeObj["default_interface"] = detectDefaultInterface()
		}
		if len(activeRuleSets) > 0 {
			routeObj["rule_set"] = activeRuleSets
		}
		cfg["route"] = routeObj
		clashDefaultMode := string(schema.ModeDirect)
		memProf := ResolveMemoryTierProfile()
		clashCtrlHost := ResolveClashControllerBindHost(net, slotActive)
		cacheDBPath := memProf.SingboxCacheDBPath
		if slotActive {
			cacheDBPath = slotIsolatedCacheDBPath(cacheDBPath, slot)
		} else if portableActive {
			cacheDBPath = "cache.db"
		}
		expObj := map[string]any{
			"cache_file": map[string]any{
				"enabled":      true,
				"path":         cacheDBPath,
				"store_fakeip": false,
				"store_dns":    true,
			},
		}
		if !portableActive {
			expObj["clash_api"] = map[string]any{
				"external_controller": fmt.Sprintf("%s:%d", clashCtrlHost, net.ClashAPIPort),
				"secret":              net.ClashSecret,
				"default_mode":        clashDefaultMode,
			}
		}
		cfg["experimental"] = expObj
		return json.MarshalIndent(cfg, "", "  ")
	}
	finalOutbound := "direct"
	if isGroupEnabled("🌐 国外流量") {
		finalOutbound = "🌐 国外流量"
	} else if isGroupEnabled("PROXY") {
		finalOutbound = "PROXY"
	} else if isGroupEnabled("🐟 漏网之鱼") {
		finalOutbound = "🐟 漏网之鱼"
	}

	availSet := make(map[string]struct{}, len(ruleSets))
	for _, rs := range ruleSets {
		if tag, _ := rs["tag"].(string); tag != "" {
			availSet[tag] = struct{}{}
		}
	}
	routeRules = filterSingboxRulesForActiveSets(routeRules, availSet)
	if dMap, ok := cfg["dns"].(map[string]any); ok {
		if dr, ok := dMap["rules"].([]map[string]any); ok {
			dMap["rules"] = filterSingboxRulesForActiveSets(dr, availSet)
		}
	}
	// Compact Radix Tree Optimization for route rules
	optimizedRouteRules, stats := OptimizeSingboxRules(routeRules)
	if stats.PrunedCount > 0 && ShouldLogCompilerStat("SingboxRuleOptimizer", fmt.Sprintf("%d", stats.PrunedCount)) {
		log.Printf("[RuleOptimizer] Singbox Radix Tree pruned %d redundant rule entries (%.1f%% reduction)",
			stats.PrunedCount, stats.CompressionPct)
	}
	// Active Rule-Set Pruning: eliminate unused .srs declarations to accelerate cold startup & reduce memory
	var dnsCfgMap map[string]any
	if dMap, ok := cfg["dns"].(map[string]any); ok {
		dnsCfgMap = dMap
	}
	activeRuleSets := pruneUnusedSingboxRuleSets(ruleSets, dnsCfgMap, optimizedRouteRules)
	routeObj := map[string]any{
		"auto_detect_interface":   portableActive,
		"default_domain_resolver": "dns-direct",
		"rules":                   optimizedRouteRules,
		"final":                   finalOutbound,
	}
	if !portableActive {
		routeObj["default_interface"] = detectDefaultInterface()
	}
	if len(activeRuleSets) > 0 {
		routeObj["rule_set"] = activeRuleSets
	}
	cfg["route"] = routeObj
	// 5. Experimental Clash API & Cache DB (闪存延寿：>256MB 优先迁入 /run/cubex/cache；<=256MB 关闭 store_fakeip)
	memProf := ResolveMemoryTierProfile()
	clashCtrlHost := ResolveClashControllerBindHost(net, slotActive)
	cacheDBPath := memProf.SingboxCacheDBPath
	if slotActive {
		cacheDBPath = slotIsolatedCacheDBPath(cacheDBPath, slot)
	} else if portableActive {
		cacheDBPath = "cache.db"
	}
	expObj := map[string]any{
		"cache_file": map[string]any{
			"enabled":      true,
			"path":         cacheDBPath,
			"store_fakeip": false,
			"store_dns":    true,
		},
	}
	if !portableActive {
		expObj["cache_file"].(map[string]any)["store_fakeip"] = memProf.StoreFakeIPPersist
		expObj["clash_api"] = map[string]any{
			"external_controller": fmt.Sprintf("%s:%d", clashCtrlHost, net.ClashAPIPort),
			"secret":              net.ClashSecret,
			"default_mode":        string(ir.Meta.ProxyMode),
		}
	}
	cfg["experimental"] = expObj
	return json.MarshalIndent(cfg, "", "  ")
}

func parseBandwidthMbps(val any) int {
	if val == nil {
		return 0
	}
	switch v := val.(type) {
	case int:
		return v
	case float64:
		return int(v)
	case string:
		v = strings.TrimSpace(strings.ToLower(v))
		v = strings.TrimSuffix(v, "mbps")
		v = strings.TrimSuffix(v, "mb/s")
		v = strings.TrimSuffix(v, "m")
		v = strings.TrimSpace(v)
		var n int
		fmt.Sscanf(v, "%d", &n)
		return n
	}
	return 0
}

// pruneUnusedSingboxRuleSets prunes rule_set declarations that are not referenced by dns.rules or route.rules.
func pruneUnusedSingboxRuleSets(allRuleSets []map[string]any, dnsCfg map[string]any, routeRules []map[string]any) []map[string]any {
	referencedTags := make(map[string]struct{}, 64)
	// Collect from DNS rules
	if dnsCfg != nil {
		if dnsRules, ok := dnsCfg["rules"].([]map[string]any); ok {
			for _, r := range dnsRules {
				extractRuleSetTags(r, referencedTags)
			}
		} else if dnsRulesAny, ok := dnsCfg["rules"].([]any); ok {
			for _, item := range dnsRulesAny {
				if r, ok := item.(map[string]any); ok {
					extractRuleSetTags(r, referencedTags)
				}
			}
		}
	}
	// Collect from Route rules
	for _, r := range routeRules {
		extractRuleSetTags(r, referencedTags)
	}
	// Always guarantee baseline system GeoData sets
	referencedTags["geosite-cn"] = struct{}{}
	referencedTags["geoip-cn"] = struct{}{}
	pruned := make([]map[string]any, 0, len(referencedTags))
	for _, rs := range allRuleSets {
		if tag, ok := rs["tag"].(string); ok {
			if _, used := referencedTags[tag]; used {
				pruned = append(pruned, rs)
			}
		}
	}
	if len(allRuleSets) > len(pruned) && ShouldLogCompilerStat("SingboxRulePruner", fmt.Sprintf("%d->%d", len(allRuleSets), len(pruned))) {
		log.Printf("[RulePruner] Sing-box rule_sets pruned from %d to %d active sets (saved %d unused .srs sets from cold deserialization)",
			len(allRuleSets), len(pruned), len(allRuleSets)-len(pruned))
	}
	return pruned
}

func extractRuleSetTags(rule map[string]any, out map[string]struct{}) {
	if val, ok := rule["rule_set"]; ok {
		switch v := val.(type) {
		case string:
			if v != "" {
				out[v] = struct{}{}
			}
		case []string:
			for _, tag := range v {
				if tag != "" {
					out[tag] = struct{}{}
				}
			}
		case []any:
			for _, item := range v {
				if tag, ok := item.(string); ok && tag != "" {
					out[tag] = struct{}{}
				}
			}
		}
	}
	// Support nested logical rules (e.g. type: logical, rules: [...])
	if subRules, ok := rule["rules"].([]map[string]any); ok {
		for _, sub := range subRules {
			extractRuleSetTags(sub, out)
		}
	} else if subAny, ok := rule["rules"].([]any); ok {
		for _, item := range subAny {
			if sub, ok := item.(map[string]any); ok {
				extractRuleSetTags(sub, out)
			}
		}
	}
}
