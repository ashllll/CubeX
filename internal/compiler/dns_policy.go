package compiler

import (
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

const (
	// DefaultFakeIPSupernet is the /15 route-address supernet routed by host gateways (198.18.0.0/15).
	DefaultFakeIPSupernet = "198.18.0.0/15"
	// MihomoDefaultFakeIPRange allocates Mihomo Fake-IPs strictly from the lower /16 half.
	MihomoDefaultFakeIPRange = "198.18.0.0/16"
	// SingboxDefaultFakeIPRange allocates sing-box Fake-IPs strictly from the upper /16 half.
	SingboxDefaultFakeIPRange = "198.19.0.0/16"
)

// ResolveCoreFakeIPRange splits the default 198.18.0.0/15 supernet (as well as legacy v9.x defaults
// like 198.18.0.1/16 or 198.18.0.0/16) into two non-overlapping /16 pools
// (Mihomo: 198.18.0.0/16, sing-box: 198.19.0.0/16) so hot-swapping cores can never collide on stale
// client Fake-IP mappings (e.g. github.com mapping to an Apple cert after switching cores).
// Explicit custom non-default CIDRs configured in IR are preserved verbatim.
func ResolveCoreFakeIPRange(configured string, engine schema.EngineType) string {
	trimmed := strings.TrimSpace(configured)
	if trimmed == "" || trimmed == DefaultFakeIPSupernet || trimmed == "198.18.0.1/16" || trimmed == MihomoDefaultFakeIPRange {
		if schema.NormalizeEngineType(engine) == schema.EngineSingbox {
			return SingboxDefaultFakeIPRange
		}
		return MihomoDefaultFakeIPRange
	}
	return trimmed
}

// BuiltinPTDirectDomains lists built-in PT tracker domains that must resolve via domestic direct DNS
// and populate Mihomo nameserver-policy unless explicitly overridden by ForceProxyDomains.
var BuiltinPTDirectDomains = []string{
	"m-team.cc",
	"chdbits.co",
	"hdchina.org",
	"ourbits.club",
	"springsunday.net",
	"audiences.me",
	"pterclub.com",
	"keepfrds.com",
	"opencd.cc",
	"totheglory.im",
	"hdsky.me",
}

// DomainDNSPolicy holds the single-source-of-truth domain/DNS resolution policy shared by Mihomo and sing-box.
// Precedence is strictly enforced: ForceProxyDomains > ForceDirectDomains > Builtin PT / FakeIPFilter.
type DomainDNSPolicy struct {
	ForceGroupRules                []schema.ForceGroupRule
	ForceProxyDomains              []string
	ForceDirectDomains             []string
	ForceRejectDomains             []string
	GameProxySuffixes              []string
	MihomoFakeIPFilter             []string
	MihomoFakeIPFilterRules        []string
	MihomoUserFakeIPPrefixLen      int
	MihomoDirectNSPolicyDomains    []string
	MihomoProxyNSPolicyDomains     []string
	MihomoGameProxyNSPolicyDomains []string
	NoAAAADomains                  []string
	NoAAAADomesticDomains          []string
	NoAAAARemoteDomains            []string
	SingboxDirectSuffixes          []string
	SingboxDirectRegexes           []string
	SingboxProxySuffixes           []string
}

func hasUsableProxyNodes(ir *schema.ConfigIR) bool {
	if ir == nil {
		return false
	}
	for _, p := range ir.Proxies {
		if schema.IsProxyNodeDisabled(p, ir.Subscriptions) || strings.EqualFold(p.Type, "direct") || strings.EqualFold(p.Type, "block") || strings.EqualFold(p.Type, "reject") {
			continue
		}
		if strings.TrimSpace(p.Server) != "" && p.Port > 0 {
			return true
		}
	}
	return false
}

// isCNToOverseasCNAMERewrite reports whether rw is an enabled CNAME rewrite from a .cn domain
// to a non-.cn domain (e.g. services.googleapis.cn -> services.googleapis.com).
func isCNToOverseasCNAMERewrite(rw schema.DNSRewriteRule) bool {
	if !rw.Enabled {
		return false
	}
	domainClean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rw.Domain)), ".")
	targetClean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rw.Target)), ".")
	if domainClean == "" || targetClean == "" {
		return false
	}
	rType := schema.DNSRewriteType(strings.ToUpper(strings.TrimSpace(string(rw.Type))))
	isCNAME := rType == schema.DNSRewriteTypeCNAME || (rType == "" && net.ParseIP(targetClean) == nil)
	if !isCNAME {
		return false
	}
	return strings.HasSuffix(domainClean, ".cn") && !strings.HasSuffix(targetClean, ".cn")
}

// AppendMihomoDNSParams merges key=value fragment options onto a Mihomo DNS endpoint URL,
// strictly ensuring a single '#' delimiter followed by '&'-joined tokens (never emitting double '#').
func AppendMihomoDNSParams(rawURL string, extraKV ...string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	base := s
	frag := ""
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		base = s[:idx]
		frag = strings.ReplaceAll(s[idx+1:], "#", "&")
	}

	var groupSeg string
	kvOrder := make([]string, 0, 4)
	kvMap := make(map[string]string, 4)
	addToken := func(tok string) {
		t := strings.TrimSpace(tok)
		if t == "" {
			return
		}
		if eqIdx := strings.IndexByte(t, '='); eqIdx > 0 {
			k := strings.TrimSpace(t[:eqIdx])
			v := strings.TrimSpace(t[eqIdx+1:])
			if k == "" {
				return
			}
			lk := strings.ToLower(k)
			if _, exists := kvMap[lk]; !exists {
				kvOrder = append(kvOrder, lk)
			}
			kvMap[lk] = k + "=" + v
		} else if groupSeg == "" {
			groupSeg = t
		}
	}

	if frag != "" {
		for _, part := range strings.Split(frag, "&") {
			addToken(part)
		}
	}
	for _, extra := range extraKV {
		addToken(extra)
	}

	params := make([]string, 0, len(kvOrder)+1)
	if groupSeg != "" {
		params = append(params, groupSeg)
	}
	for _, lk := range kvOrder {
		if pair := kvMap[lk]; pair != "" {
			params = append(params, pair)
		}
	}
	if len(params) == 0 {
		return base
	}
	return base + "#" + strings.Join(params, "&")
}

// FormatMihomoDoHWithProxy binds a Mihomo encrypted DNS endpoint to proxyGroup using RFC-3986 path escaping
// (url.PathEscape) so spaces become %20 rather than '+' (which causes Mihomo "interface not found" errors).
func FormatMihomoDoHWithProxy(rawURL, proxyGroup string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	isEncrypted := strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "tls://") ||
		strings.HasPrefix(lower, "quic://") ||
		strings.HasPrefix(lower, "h3://") ||
		strings.HasPrefix(lower, "tcp://")
	if !isEncrypted {
		return s
	}

	var extras []string
	if escapedGroup := url.PathEscape(strings.TrimSpace(proxyGroup)); escapedGroup != "" {
		if !strings.Contains(s, "#") || strings.Contains(strings.SplitN(s, "#", 2)[1], "=") && !hasNonKVFragmentSeg(s) {
			extras = append(extras, escapedGroup)
		}
	}
	if strings.HasPrefix(lower, "https://") {
		extras = append(extras, "disable-qtype-65=true")
	}
	return AppendMihomoDNSParams(s, extras...)
}

func hasNonKVFragmentSeg(rawURL string) bool {
	idx := strings.IndexByte(rawURL, '#')
	if idx < 0 {
		return false
	}
	frag := strings.ReplaceAll(rawURL[idx+1:], "#", "&")
	for _, part := range strings.Split(frag, "&") {
		p := strings.TrimSpace(part)
		if p != "" && !strings.Contains(p, "=") {
			return true
		}
	}
	return false
}

// FormatMihomoDirectDNS binds a domestic DNS endpoint explicitly to #DIRECT under respect-rules: true,
// and attaches disable-qtype-65=true for HTTPS DoH endpoints.
func FormatMihomoDirectDNS(rawEndpoint string) string {
	s := strings.TrimSpace(rawEndpoint)
	if s == "" {
		return ""
	}
	base := s
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		base = s[:idx]
	}
	var extras []string
	if !hasNonKVFragmentSeg(s) {
		extras = append(extras, "DIRECT")
	}
	if strings.HasPrefix(strings.ToLower(base), "https://") {
		extras = append(extras, "disable-qtype-65=true")
	}
	return AppendMihomoDNSParams(s, extras...)
}

func isOverseasDNSEndpoint(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	host := extractDNSHost(s)
	switch strings.ToLower(host) {
	case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
		"cloudflare-dns.com", "one.one.one.one", "dns.google", "dns.quad9.net":
		return true
	}
	return false
}

func extractDNSHost(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return h
	}
	return s
}

func extractDNSIPv4Host(raw string) string {
	host := extractDNSHost(raw)
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.To4().String()
}

func normalizeBaseDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "+.")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}

func isCoveredByDomainSet(candidate string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	cand := normalizeBaseDomain(candidate)
	if cand == "" {
		return false
	}
	if _, ok := set[cand]; ok {
		return true
	}
	for d := range set {
		if strings.HasSuffix(cand, "."+d) {
			return true
		}
	}
	return false
}

// isParentOfAnyInDomainSet reports whether a multi-label candidate domain (e.g. "keepfrds.com")
// is a parent domain of any entry in set (e.g. "pt.keepfrds.com").
// Single-label TLDs such as "cn" or "local" are excluded so broad bypass rules are never stripped.
func isParentOfAnyInDomainSet(candidate string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	cand := normalizeBaseDomain(candidate)
	if cand == "" || !strings.Contains(cand, ".") {
		return false
	}
	suffix := "." + cand
	for d := range set {
		if strings.HasSuffix(d, suffix) {
			return true
		}
	}
	return false
}

// formatMihomoFakeIPRealIPRule converts a legacy fake-ip-filter pattern into a Mihomo
// `fake-ip-filter-mode: rule` real-ip rule so ForceProxyDomains can strictly precede RULE-SET,cn_domain.
func formatMihomoFakeIPRealIPRule(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "rule-set:") {
		tag := strings.TrimSpace(trimmed[len("rule-set:"):])
		if tag == "" {
			return ""
		}
		return "RULE-SET," + tag + ",real-ip"
	}
	if strings.HasPrefix(lower, "geosite:") {
		tag := strings.TrimSpace(trimmed[len("geosite:"):])
		if tag == "" {
			return ""
		}
		return "GEOSITE," + tag + ",real-ip"
	}
	if strings.Contains(trimmed, "*") {
		return "DOMAIN-WILDCARD," + trimmed + ",real-ip"
	}
	if strings.HasPrefix(trimmed, "+.") {
		rest := strings.TrimPrefix(trimmed, "+.")
		if rest == "" {
			return ""
		}
		return "DOMAIN-SUFFIX," + rest + ",real-ip"
	}
	if strings.HasPrefix(trimmed, ".") {
		rest := strings.TrimPrefix(trimmed, ".")
		if rest == "" {
			return ""
		}
		return "DOMAIN-SUFFIX," + rest + ",real-ip"
	}
	return "DOMAIN," + trimmed + ",real-ip"
}

// OverrideDomainEntry represents a single merged ForceProxy/ForceDirect suffix rule sorted by specificity.
type OverrideDomainEntry struct {
	Domain  string
	IsProxy bool
}

// MergeOverrideDomainRules combines ForceProxyDomains and ForceDirectDomains, deduplicates exact
// matches (proxy wins exact ties), preserves ForceProxy > ForceDirect precedence for unrelated
// domains, and guarantees any more-specific subdomain precedes every broader ancestor suffix of
// the opposite action (supporting arbitrary nesting depth).
func MergeOverrideDomainRules(forceProxy, forceDirect []string) []OverrideDomainEntry {
	byDomain := make(map[string]OverrideDomainEntry, len(forceProxy)+len(forceDirect))
	for _, d := range forceDirect {
		if d == "" {
			continue
		}
		byDomain[d] = OverrideDomainEntry{Domain: d, IsProxy: false}
	}
	for _, d := range forceProxy {
		if d == "" {
			continue
		}
		byDomain[d] = OverrideDomainEntry{Domain: d, IsProxy: true}
	}
	proxySet := make(map[string]struct{}, len(forceProxy))
	for _, e := range byDomain {
		if e.IsProxy {
			proxySet[e.Domain] = struct{}{}
		}
	}
	isStrictSubdomain := func(child, parent string) bool {
		return len(child) > len(parent) && strings.HasSuffix(child, "."+parent)
	}
	hasOppositeAncestor := func(e OverrideDomainEntry) bool {
		if e.IsProxy {
			return false
		}
		for pd := range proxySet {
			if isStrictSubdomain(e.Domain, pd) {
				return true
			}
		}
		return false
	}
	sortBySpecificity := func(items []OverrideDomainEntry) {
		sort.Slice(items, func(i, j int) bool {
			if len(items[i].Domain) != len(items[j].Domain) {
				return len(items[i].Domain) > len(items[j].Domain)
			}
			return items[i].Domain < items[j].Domain
		})
	}
	var promotedDirect, proxies, directs []OverrideDomainEntry
	for _, e := range byDomain {
		if e.IsProxy {
			proxies = append(proxies, e)
		} else if hasOppositeAncestor(e) {
			promotedDirect = append(promotedDirect, e)
		} else {
			directs = append(directs, e)
		}
	}
	sortBySpecificity(promotedDirect)
	sortBySpecificity(proxies)
	sortBySpecificity(directs)
	out := make([]OverrideDomainEntry, 0, len(byDomain))
	out = append(out, promotedDirect...)
	out = append(out, proxies...)
	out = append(out, directs...)
	// Handle 3+ level alternating chains (e.g. a.b.c PROXY -> b.c DIRECT -> c PROXY):
	// ensure every strict subdomain precedes any ancestor of the opposite action.
	for i := 0; i < len(out); i++ {
		for j := 0; j < i; j++ {
			if out[i].IsProxy != out[j].IsProxy && isStrictSubdomain(out[i].Domain, out[j].Domain) {
				moved := out[i]
				copy(out[j+1:i+1], out[j:i])
				out[j] = moved
				break
			}
		}
	}
	return out
}

// collectEnabledRoutingTargets returns enabled group names and enabled, valid proxy node names,
// excluding disabled subscriptions, p.Disabled, IsInformationalOrInvalidNode, and sub.DisabledNodes.
func collectEnabledRoutingTargets(ir *schema.ConfigIR) map[string]struct{} {
	if ir == nil {
		return map[string]struct{}{}
	}
	targets := make(map[string]struct{}, len(ir.Groups)+len(ir.Proxies))
	for _, g := range ir.Groups {
		if !g.Disabled && g.Name != "" {
			targets[g.Name] = struct{}{}
		}
	}
	for _, p := range ir.Proxies {
		if schema.IsProxyNodeDisabled(p, ir.Subscriptions) || p.Name == "" || schema.IsInformationalOrInvalidNode(p.Name) {
			continue
		}
		pt := strings.ToLower(strings.TrimSpace(p.Type))
		if pt == "" || pt == "direct" || pt == "block" || pt == "reject" {
			continue
		}
		targets[p.Name] = struct{}{}
	}
	return targets
}

// ResolveDomainDNSPolicy computes the unified DNS & fake-ip-filter policy for both Mihomo and sing-box.
// Priority: ForceProxyDomains > ForceDirectDomains > Builtin PT / FakeIPFilter.
func ResolveDomainDNSPolicy(ir *schema.ConfigIR, hasCNDomainMRS bool) DomainDNSPolicy {
	var policy DomainDNSPolicy
	if ir == nil {
		return policy
	}
	proxySet := make(map[string]struct{})
	directSet := make(map[string]struct{})
	rejectSet := make(map[string]struct{})
	fgProxyExact := make(map[string]struct{})
	var fgDirectRules []schema.ForceGroupRule
	var fgRulesForDNS []schema.ForceGroupRule
	fgDirectSuffixSet := make(map[string]struct{})
	fgDirectExact := make(map[string]struct{})
	if ir.UserOverrides != nil {
		// Align valid DNS targets with routing targets (excluding disabled/informational/DisabledNodes).
		enabledGroups := collectEnabledRoutingTargets(ir)
		policy.ForceGroupRules = NormalizeForceGroupRules(ir.UserOverrides.ForceGroupRules)
		for _, fg := range policy.ForceGroupRules {
			// Skip DOMAIN-KEYWORD for DNS policy (Mihomo nameserver-policy/fake-ip-filter do not support keyword syntax).
			if fg.Type != "DOMAIN" && fg.Type != "DOMAIN-SUFFIX" {
				continue
			}
			if fg.Group == "REJECT" {
				continue
			}
			if fg.Group == "DIRECT" {
				fgDirectRules = append(fgDirectRules, fg)
				fgRulesForDNS = append(fgRulesForDNS, fg)
				if fg.Type == "DOMAIN" {
					fgDirectExact[fg.Pattern] = struct{}{}
				} else {
					fgDirectSuffixSet[fg.Pattern] = struct{}{}
				}
				continue
			}
			if _, ok := enabledGroups[fg.Group]; !ok {
				continue
			}
			fgRulesForDNS = append(fgRulesForDNS, fg)
			if fg.Type == "DOMAIN" {
				fgProxyExact[fg.Pattern] = struct{}{}
				policy.MihomoProxyNSPolicyDomains = append(policy.MihomoProxyNSPolicyDomains, fg.Pattern)
			} else {
				policy.MihomoProxyNSPolicyDomains = append(policy.MihomoProxyNSPolicyDomains, "+."+fg.Pattern)
				if _, dup := proxySet[fg.Pattern]; !dup {
					proxySet[fg.Pattern] = struct{}{}
				}
			}
		}
		for _, raw := range ir.UserOverrides.ForceRejectDomains {
			d := normalizeBaseDomain(raw)
			if d == "" {
				continue
			}
			if _, dup := rejectSet[d]; !dup {
				rejectSet[d] = struct{}{}
				policy.ForceRejectDomains = append(policy.ForceRejectDomains, d)
			}
		}
		for _, raw := range ir.UserOverrides.ForceProxyDomains {
			d := normalizeBaseDomain(raw)
			if d == "" {
				continue
			}
			// Only drop exact duplicate overridden by higher-priority ForceGroupRules DIRECT suffix;
			// preserve more specific ForceProxyDomains subdomains (e.g. a.example.com vs example.com).
			if _, exact := fgDirectSuffixSet[d]; exact {
				continue
			}
			if _, dup := proxySet[d]; !dup {
				proxySet[d] = struct{}{}
				policy.ForceProxyDomains = append(policy.ForceProxyDomains, d)
				policy.SingboxProxySuffixes = append(policy.SingboxProxySuffixes, d)
				policy.MihomoProxyNSPolicyDomains = append(policy.MihomoProxyNSPolicyDomains, "+."+d)
			}
		}
		for _, raw := range ir.UserOverrides.ForceDirectDomains {
			d := normalizeBaseDomain(raw)
			if d == "" {
				continue
			}
			// Only drop exact duplicate overridden by higher-priority ForceProxyDomains;
			// preserve more specific ForceDirectDomains subdomains (e.g. direct.example.com vs example.com).
			if _, exact := proxySet[d]; exact {
				continue
			}
			if _, dup := directSet[d]; !dup {
				directSet[d] = struct{}{}
				policy.ForceDirectDomains = append(policy.ForceDirectDomains, d)
			}
		}
	}
	// When GamingLowLatency + proxy path are active, keep game console domains (and their media
	// subdomains) inside Fake-IP / proxy DNS instead of letting explicit direct exceptions split them.
	if ir.FamilyScenes != nil && ir.FamilyScenes.GamingLowLatency && !ir.Meta.ProxyPaused && ir.Meta.ProxyMode != schema.ModeDirect && hasUsableProxyNodes(ir) {
		seenGame := make(map[string]struct{}, len(BuiltinGameConsoleSuffixes))
		for _, raw := range BuiltinGameConsoleSuffixes {
			gs := normalizeBaseDomain(raw)
			if gs == "" || isCoveredByDomainSet(gs, directSet) || isCoveredByDomainSet(gs, fgDirectSuffixSet) {
				continue
			}
			if _, dup := seenGame[gs]; dup {
				continue
			}
			seenGame[gs] = struct{}{}
			policy.GameProxySuffixes = append(policy.GameProxySuffixes, gs)
			policy.MihomoGameProxyNSPolicyDomains = append(policy.MihomoGameProxyNSPolicyDomains, "+."+gs)
		}
	}
	// Mihomo Fake-IP filter (with ForceProxyDomains strictly exempted & redundant duplicates pruned)
	seenFakeIP := make(map[string]struct{}, len(schema.BuiltinFakeIPFilterDomains)+len(ir.DNS.FakeIPFilter)+16)
	appendFakeIP := func(item string) {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			return
		}
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "geosite:") && !strings.HasPrefix(lower, "rule-set:") && !strings.Contains(trimmed, "*") {
			if isCoveredByDomainSet(trimmed, proxySet) || isParentOfAnyInDomainSet(trimmed, proxySet) {
				return
			}
		}
		if _, dup := seenFakeIP[lower]; dup {
			return
		}
		seenFakeIP[lower] = struct{}{}
		policy.MihomoFakeIPFilter = append(policy.MihomoFakeIPFilter, trimmed)
	}
	if ir.DNS.IsFakeIPBuiltinEnabled() {
		if hasCNDomainMRS {
			appendFakeIP("rule-set:cn_domain")
		} else if isGeoSiteDataAvailable() {
			appendFakeIP("geosite:private")
			appendFakeIP("geosite:cn")
		} else {
			appendFakeIP("+.cn")
		}
		for _, builtin := range schema.BuiltinFakeIPFilterDomains {
			// Skip exact host duplicate when "+.<host>" is already present in BuiltinFakeIPFilterDomains
			if strings.EqualFold(strings.TrimSpace(builtin), "pool.ntp.org") {
				continue
			}
			appendFakeIP(builtin)
		}
		for _, ddns := range BuiltinDDNSDirectDomains {
			appendFakeIP(ddns)
		}
		appendFakeIP(CubexLocalHostname)
		appendFakeIP(CubexHealthSentinelHost)
	}
	for _, f := range ir.DNS.FakeIPFilter {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if hasCNDomainMRS && (lower == "geosite:private" || lower == "geosite:cn" || lower == "geosite:geolocation-!cn") {
			continue
		}
		if !hasCNDomainMRS && !isGeoSiteDataAvailable() && strings.HasPrefix(lower, "geosite:") {
			continue
		}
		appendFakeIP(trimmed)
	}
	for _, p := range ir.Proxies {
		if p.Server != "" && net.ParseIP(p.Server) == nil {
			appendFakeIP("+." + p.Server)
		}
	}
	mergedOverrides := MergeOverrideDomainRules(policy.ForceProxyDomains, policy.ForceDirectDomains)
	hasLaterProxyInMerged := make([]bool, len(mergedOverrides))
	seenLaterProxy := false
	for i := len(mergedOverrides) - 1; i >= 0; i-- {
		hasLaterProxyInMerged[i] = seenLaterProxy
		if mergedOverrides[i].IsProxy {
			seenLaterProxy = true
		}
	}
	for _, d := range policy.ForceDirectDomains {
		if isParentOfAnyInDomainSet(d, proxySet) {
			continue
		}
		lower := "+." + strings.ToLower(strings.TrimSpace(d))
		if _, dup := seenFakeIP[lower]; !dup {
			seenFakeIP[lower] = struct{}{}
			policy.MihomoFakeIPFilter = append(policy.MihomoFakeIPFilter, "+."+d)
		}
	}
	for _, fg := range fgDirectRules {
		if fg.Type == "DOMAIN" {
			if _, blocked := fgProxyExact[fg.Pattern]; blocked {
				continue
			}
			if _, ok := fgDirectExact[fg.Pattern]; ok {
				// Preserve exact ForceGroupRules DIRECT even when ForceProxyDomains covers the suffix.
				lower := strings.ToLower(strings.TrimSpace(fg.Pattern))
				if _, dup := seenFakeIP[lower]; !dup {
					seenFakeIP[lower] = struct{}{}
					policy.MihomoFakeIPFilter = append(policy.MihomoFakeIPFilter, fg.Pattern)
				}
				continue
			}
			appendFakeIP(fg.Pattern)
		} else {
			appendFakeIP("+." + fg.Pattern)
		}
	}
	// Build ordered Mihomo `fake-ip-filter-mode: rule` entries:
	//   1. ForceGroupRules in declaration order (fake-ip for non-DIRECT, real-ip for DIRECT)
	//   2. ForceProxyDomains -> fake-ip (strictly overrides RULE-SET,cn_domain and any parent direct domain)
	//   3. GameProxySuffixes -> fake-ip
	//   4. Bypass / cn_domain / ForceDirectDomains / DIRECT ForceGroupRules -> real-ip
	//   5. MATCH,fake-ip
	seenFilterRule := make(map[string]struct{}, len(policy.ForceProxyDomains)+len(fgRulesForDNS)+len(policy.MihomoFakeIPFilter)+2)
	appendFilterRule := func(rule string) {
		if rule == "" {
			return
		}
		key := strings.ToLower(rule)
		if _, dup := seenFilterRule[key]; dup {
			return
		}
		seenFilterRule[key] = struct{}{}
		policy.MihomoFakeIPFilterRules = append(policy.MihomoFakeIPFilterRules, rule)
	}
	for _, fg := range fgRulesForDNS {
		if fg.Group == "DIRECT" {
			appendFilterRule(fg.Type + "," + fg.Pattern + ",real-ip")
		} else {
			appendFilterRule(fg.Type + "," + fg.Pattern + ",fake-ip")
		}
	}
	// Exempt enabled .cn -> non-.cn CNAME rewrites (e.g. services.googleapis.cn -> services.googleapis.com)
	// from Mihomo's +.cn real-ip filter & direct DNS so they resolve via Fake-IP / remote DoH.
	var cnToOverseasCNAMEDomains []string
	if ir.DNSRewriteEnabled {
		seenCNAME := make(map[string]struct{})
		for _, rw := range ir.DNSRewrites {
			if !isCNToOverseasCNAMERewrite(rw) {
				continue
			}
			d := normalizeBaseDomain(rw.Domain)
			if d == "" || isCoveredByDomainSet(d, directSet) || isCoveredByDomainSet(d, fgDirectSuffixSet) {
				continue
			}
			if _, exact := fgDirectExact[d]; exact {
				continue
			}
			if _, dup := seenCNAME[d]; dup {
				continue
			}
			seenCNAME[d] = struct{}{}
			cnToOverseasCNAMEDomains = append(cnToOverseasCNAMEDomains, d)
			policy.MihomoProxyNSPolicyDomains = append(policy.MihomoProxyNSPolicyDomains, d)
		}
	}
	for i, entry := range mergedOverrides {
		if entry.IsProxy {
			appendFilterRule("DOMAIN-SUFFIX," + entry.Domain + ",fake-ip")
		} else if hasLaterProxyInMerged[i] && !isParentOfAnyInDomainSet(entry.Domain, proxySet) {
			// Emit promoted direct subdomain ahead of its broader proxy ancestor so real-ip wins first-match.
			appendFilterRule("DOMAIN-SUFFIX," + entry.Domain + ",real-ip")
		}
	}
	for _, d := range cnToOverseasCNAMEDomains {
		appendFilterRule("DOMAIN," + d + ",fake-ip")
	}
	policy.MihomoUserFakeIPPrefixLen = len(policy.MihomoFakeIPFilterRules)
	for _, gs := range policy.GameProxySuffixes {
		appendFilterRule("DOMAIN-SUFFIX," + gs + ",fake-ip")
	}
	for _, raw := range policy.MihomoFakeIPFilter {
		appendFilterRule(formatMihomoFakeIPRealIPRule(raw))
	}
	appendFilterRule("MATCH,fake-ip")
	// Mihomo nameserver-policy direct domains: ForceDirectDomains + DIRECT ForceGroupRules + Builtin PT domains (not overridden by proxy rules)
	seenNSDirect := make(map[string]struct{})
	appendNSDirect := func(d string) {
		norm := normalizeBaseDomain(d)
		if norm == "" || isCoveredByDomainSet(norm, proxySet) {
			return
		}
		key := "+." + norm
		if _, dup := seenNSDirect[key]; dup {
			return
		}
		seenNSDirect[key] = struct{}{}
		policy.MihomoDirectNSPolicyDomains = append(policy.MihomoDirectNSPolicyDomains, key)
	}
	for _, fg := range fgDirectRules {
		if fg.Type == "DOMAIN" {
			if _, blocked := fgProxyExact[fg.Pattern]; blocked {
				continue
			}
			if _, dup := seenNSDirect[fg.Pattern]; !dup {
				seenNSDirect[fg.Pattern] = struct{}{}
				policy.MihomoDirectNSPolicyDomains = append(policy.MihomoDirectNSPolicyDomains, fg.Pattern)
			}
		} else {
			appendNSDirect(fg.Pattern)
		}
	}
	for _, d := range policy.ForceDirectDomains {
		key := "+." + d
		if _, dup := seenNSDirect[key]; !dup {
			seenNSDirect[key] = struct{}{}
			policy.MihomoDirectNSPolicyDomains = append(policy.MihomoDirectNSPolicyDomains, key)
		}
	}
	if ir.DNS.IsFakeIPBuiltinEnabled() {
		for _, pt := range BuiltinPTDirectDomains {
			appendNSDirect(pt)
		}
		for _, ddns := range BuiltinDDNSDirectDomains {
			appendNSDirect(ddns)
		}
	}
	// sing-box direct suffixes & regexes (with ForceProxyDomains strictly exempted)
	seenSuffix := make(map[string]struct{})
	seenRegex := make(map[string]struct{})
	addSuffix := func(s string) {
		if s == "" || isCoveredByDomainSet(s, proxySet) {
			return
		}
		if _, dup := seenSuffix[s]; dup {
			return
		}
		seenSuffix[s] = struct{}{}
		policy.SingboxDirectSuffixes = append(policy.SingboxDirectSuffixes, s)
	}
	addRegex := func(r string) {
		if r == "" {
			return
		}
		if _, dup := seenRegex[r]; dup {
			return
		}
		seenRegex[r] = struct{}{}
		policy.SingboxDirectRegexes = append(policy.SingboxDirectRegexes, r)
	}
	addPattern := func(raw string) {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			return
		}
		lower := strings.ToLower(clean)
		if strings.HasPrefix(lower, "geosite:") || strings.HasPrefix(lower, "rule-set:") {
			return
		}
		clean = strings.TrimPrefix(clean, "+.")
		clean = strings.TrimPrefix(clean, "*.")
		clean = strings.TrimPrefix(clean, ".")
		if clean == "" {
			return
		}
		if strings.Contains(clean, "*") {
			escaped := strings.ReplaceAll(clean, ".", `\.`)
			escaped = strings.ReplaceAll(escaped, "*", `.*`)
			addRegex(`^(?:.*\.)?` + escaped + `$`)
			return
		}
		if clean == "cn" {
			addSuffix(".cn")
			return
		}
		addSuffix(clean)
	}
	if ir.DNS.IsFakeIPBuiltinEnabled() {
		for _, builtin := range schema.BuiltinFakeIPFilterDomains {
			addPattern(builtin)
		}
		for _, ddns := range BuiltinDDNSDirectDomains {
			addPattern(ddns)
		}
	}
	for _, f := range ir.DNS.FakeIPFilter {
		addPattern(f)
	}
	for _, d := range policy.ForceDirectDomains {
		if d == "" {
			continue
		}
		if _, dup := seenSuffix[d]; !dup {
			seenSuffix[d] = struct{}{}
			policy.SingboxDirectSuffixes = append(policy.SingboxDirectSuffixes, d)
		}
	}

	if cleanNoAAAA, err := schema.NormalizeNoAAAADomains(ir.DNS.NoAAAADomains); err == nil && len(cleanNoAAAA) > 0 {
		policy.NoAAAADomains = cleanNoAAAA
		domesticFilterSet := make(map[string]struct{}, len(schema.BuiltinFakeIPFilterDomains)+len(policy.ForceDirectDomains)+16)
		for _, fd := range policy.ForceDirectDomains {
			domesticFilterSet[fd] = struct{}{}
		}
		for _, pt := range BuiltinPTDirectDomains {
			domesticFilterSet[normalizeBaseDomain(pt)] = struct{}{}
		}
		for _, ddns := range BuiltinDDNSDirectDomains {
			domesticFilterSet[normalizeBaseDomain(ddns)] = struct{}{}
		}
		for _, builtin := range schema.BuiltinFakeIPFilterDomains {
			if nb := normalizeBaseDomain(builtin); nb != "" && !strings.Contains(nb, "*") {
				domesticFilterSet[nb] = struct{}{}
			}
		}
		for _, d := range cleanNoAAAA {
			if isCoveredByDomainSet(d, proxySet) {
				policy.NoAAAARemoteDomains = append(policy.NoAAAARemoteDomains, d)
			} else if d == "cn" || strings.HasSuffix(d, ".cn") || isCoveredByDomainSet(d, domesticFilterSet) {
				policy.NoAAAADomesticDomains = append(policy.NoAAAADomesticDomains, d)
			} else {
				policy.NoAAAARemoteDomains = append(policy.NoAAAARemoteDomains, d)
			}
		}
	}

	return policy
}

// insertLayer4FakeIPRealIPRules inserts RULE-SET,<tag>,real-ip entries for Layer 4 domestic/CDN sets
// strictly after the explicit user-override prefix (ForceGroupRules + ForceProxyDomains) and strictly
// before GameProxySuffixes / MATCH,fake-ip.
func insertLayer4FakeIPRealIPRules(baseRules, layer4Tags []string, userOverridePrefixLen int) []string {
	if len(layer4Tags) == 0 {
		return baseRules
	}
	seen := make(map[string]struct{}, len(baseRules)+len(layer4Tags))
	for _, r := range baseRules {
		seen[strings.ToLower(r)] = struct{}{}
	}
	l4Rules := make([]string, 0, len(layer4Tags))
	for _, tag := range layer4Tags {
		rule := "RULE-SET," + tag + ",real-ip"
		if _, dup := seen[strings.ToLower(rule)]; !dup {
			seen[strings.ToLower(rule)] = struct{}{}
			l4Rules = append(l4Rules, rule)
		}
	}
	if len(l4Rules) == 0 {
		return baseRules
	}
	insertAt := userOverridePrefixLen
	if insertAt < 0 {
		insertAt = 0
	}
	if insertAt > len(baseRules) {
		insertAt = len(baseRules)
	}
	out := make([]string, 0, len(baseRules)+len(l4Rules))
	out = append(out, baseRules[:insertAt]...)
	out = append(out, l4Rules...)
	out = append(out, baseRules[insertAt:]...)
	return out
}
