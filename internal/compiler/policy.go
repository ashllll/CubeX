package compiler

import (
	"fmt"
	"strings"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// CompilerPolicy contains decisions shared by the Mihomo and sing-box renderers.
// IR is a sanitized, portable-prepared copy when requested; it never aliases caller state.
type CompilerPolicy struct {
	IR                    *schema.ConfigIR
	DirectPassthrough     bool
	ForeignGroup          string
	HasUsableProxies      bool
	HasProxyPath          bool
	Portable              bool
	SlotEnabled           bool
	Slot                  SlotCompileOptions
	DNSPolicy             DomainDNSPolicy
	DNSRewriteEnabled     bool
	MihomoFakeIPRange     string
	SingboxFakeIPRange    string
	DNSRewrites           []schema.DNSRewriteRule
	MediaKeywords         []string
	MediaSuffixes         []string
	MediaMetadataSuffixes []string
	MediaBulkSuffixes     []string
	HealthSentinelHost    string
	HealthSentinelIPv4    string
	hadOriginalProxies    bool
	disabledNodeNames     map[string]bool
}

// PolicyOptions carries host/environment inputs that affect engine-neutral decisions.
type PolicyOptions struct {
	HasCNDomainMRS bool
}

// CompilePolicy computes the engine-neutral policy inputs from IR and transient compile options.
func CompilePolicy(ir *schema.ConfigIR, slot *SlotCompileOptions, opts PolicyOptions) (*CompilerPolicy, error) {
	if ir == nil {
		return nil, fmt.Errorf("config IR is nil")
	}
	prepared := ir.Clone()
	hadOrigProxies, disabledNodes := collectPreSanitizeDeviceTargetState(prepared)
	SanitizeIR(prepared)
	portable := slot != nil && slot.PortableMode
	if portable {
		prepareIRForPortable(prepared)
	}
	slotEnabled := slot != nil && slot.Enabled && !portable
	if slotEnabled {
		if slot.TunInterface != "" {
			prepared.Network.TunInterface = slot.TunInterface
		}
		if slot.TunIPv4 != "" {
			prepared.Network.TunIPv4 = slot.TunIPv4
		}
		if slot.DNSPort > 0 {
			prepared.Network.DNSPort = slot.DNSPort
		}
		if slot.MixedPort > 0 {
			prepared.Network.MixedPort = slot.MixedPort
		}
		if slot.ClashAPIPort > 0 {
			prepared.Network.ClashAPIPort = slot.ClashAPIPort
		}
	}
	foreign := selectForeignGroup(prepared.Groups)
	direct := prepared.Meta.ProxyPaused || prepared.Meta.ProxyMode == schema.ModeDirect
	hasProxies := hasUsableProxyNodes(prepared)
	hasProxyPath := !direct && hasProxies && foreign != "" && foreign != "DIRECT" && foreign != "direct" && foreign != "REJECT" && foreign != "block"
	var extraMedia []string
	if ir.FamilyScenes != nil {
		extraMedia = ir.FamilyScenes.CustomMediaDomains
	}
	keywords, metadataSuffixes, bulkSuffixes := ResolveMediaDomainsSplit(extraMedia)
	suffixes := make([]string, 0, len(metadataSuffixes)+len(bulkSuffixes))
	suffixes = append(suffixes, metadataSuffixes...)
	suffixes = append(suffixes, bulkSuffixes...)
	var slotOptions SlotCompileOptions
	if slot != nil {
		slotOptions = *slot
	}
	rewrites := make([]schema.DNSRewriteRule, 0, len(prepared.DNSRewrites))
	if prepared.DNSRewriteEnabled {
		for _, rw := range prepared.DNSRewrites {
			if !rw.Enabled || rw.Domain == "" || rw.Target == "" {
				continue
			}
			rewrites = append(rewrites, rw)
		}
	}
	return &CompilerPolicy{
		IR:                    prepared,
		DirectPassthrough:     direct,
		ForeignGroup:          foreign,
		HasUsableProxies:      hasProxies,
		HasProxyPath:          hasProxyPath,
		Portable:              portable,
		SlotEnabled:           slotEnabled,
		Slot:                  slotOptions,
		DNSPolicy:             ResolveDomainDNSPolicy(prepared, opts.HasCNDomainMRS),
		DNSRewriteEnabled:     prepared.DNSRewriteEnabled,
		MihomoFakeIPRange:     ResolveCoreFakeIPRange(prepared.DNS.FakeIPRange, schema.EngineMihomo),
		SingboxFakeIPRange:    ResolveCoreFakeIPRange(prepared.DNS.FakeIPRange, schema.EngineSingbox),
		DNSRewrites:           rewrites,
		MediaKeywords:         keywords,
		MediaSuffixes:         suffixes,
		MediaMetadataSuffixes: metadataSuffixes,
		MediaBulkSuffixes:     bulkSuffixes,
		HealthSentinelHost:    CubexHealthSentinelHost,
		HealthSentinelIPv4:    CubexHealthSentinelIPv4,
		hadOriginalProxies:    hadOrigProxies,
		disabledNodeNames:     disabledNodes,
	}, nil
}

func selectForeignGroup(groups []schema.StrategyGroup) string {
	for _, g := range groups {
		if g.Disabled || g.Name == "🎯 国内流量" {
			continue
		}
		switch g.Name {
		case "🌐 国外流量", "🚀 国外", "PROXY", "🐟 漏网之鱼":
			return g.Name
		}
	}
	for _, g := range groups {
		if !g.Disabled && g.Name != "🎯 国内流量" && g.Name != "DIRECT" && g.Name != "REJECT" && g.Name != "🎯 全球直连" && g.Name != "🛑 广告拦截" {
			return g.Name
		}
	}
	return ""
}

// RuleTargetKind identifies the engine-neutral destination of a normalized rule.
type RuleTargetKind string

const (
	RuleTargetGroup  RuleTargetKind = "group"
	RuleTargetDirect RuleTargetKind = "direct"
	RuleTargetReject RuleTargetKind = "reject"
)

// RuleTarget is the resolved rule destination before engine-specific rendering.
type RuleTarget struct {
	Kind  RuleTargetKind
	Group string
}

// NormalizedRule is a sanitized rule with a canonical type, value and resolved target.
type NormalizedRule struct {
	Type   string
	Value  string
	Target RuleTarget
}

func normalizeRuleType(raw string) (string, bool) {
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "-", "_") {
	case "domain":
		return "domain", true
	case "domain_suffix":
		return "domain_suffix", true
	case "domain_keyword":
		return "domain_keyword", true
	case "geosite":
		return "geosite", true
	case "geoip":
		return "geoip", true
	case "ip_cidr":
		return "ip_cidr", true
	case "src_ip_cidr":
		return "src_ip_cidr", true
	case "rule_set":
		return "rule_set", true
	case "match", "final":
		return "match", true
	}
	return "", false
}

// NormalizeRules resolves generic rule types, values and targets against the engine's valid target set.
func (p *CompilerPolicy) NormalizeRules(validTargets map[string]bool) []NormalizedRule {
	if p == nil || p.IR == nil {
		return nil
	}
	disabledGroups := make(map[string]bool, len(p.IR.Groups))
	for _, g := range p.IR.Groups {
		if g.Disabled {
			disabledGroups[g.Name] = true
		}
	}
	out := make([]NormalizedRule, 0, len(p.IR.Rules))
	for _, r := range p.IR.Rules {
		rType, ok := normalizeRuleType(r.Type)
		if !ok {
			continue
		}
		val := strings.TrimSpace(r.Value)
		switch rType {
		case "geosite", "rule_set":
			val = strings.ToLower(NormalizeGeoRuleValue(val))
			if !IsSafeGeoRuleName(val) {
				continue
			}
		case "geoip":
			val = strings.ToUpper(val)
		}
		out = append(out, NormalizedRule{
			Type:   rType,
			Value:  val,
			Target: resolveRuleTarget(r.Target, disabledGroups, validTargets),
		})
	}
	return out
}

func resolveRuleTarget(target string, disabledGroups, validTargets map[string]bool) RuleTarget {
	if disabledGroups[target] {
		return RuleTarget{Kind: RuleTargetDirect}
	}
	if validTargets[target] {
		return RuleTarget{Kind: RuleTargetGroup, Group: target}
	}
	upper := strings.ToUpper(target)
	if strings.Contains(target, "拦截") || strings.Contains(upper, "REJECT") || strings.Contains(upper, "BLOCK") {
		return RuleTarget{Kind: RuleTargetReject}
	}
	if strings.Contains(target, "直连") || strings.Contains(upper, "DIRECT") {
		return RuleTarget{Kind: RuleTargetDirect}
	}
	if validTargets["🌐 国外流量"] {
		return RuleTarget{Kind: RuleTargetGroup, Group: "🌐 国外流量"}
	}
	if validTargets["🐟 漏网之鱼"] {
		return RuleTarget{Kind: RuleTargetGroup, Group: "🐟 漏网之鱼"}
	}
	return RuleTarget{Kind: RuleTargetDirect}
}

// OverrideProxyTarget resolves the ForceProxyDomains destination without engine-specific fallback syntax.
func (p *CompilerPolicy) OverrideProxyTarget(validTargets map[string]bool) RuleTarget {
	if p == nil || !p.HasProxyPath || p.ForeignGroup == "" || !validTargets[p.ForeignGroup] {
		return RuleTarget{Kind: RuleTargetDirect}
	}
	return RuleTarget{Kind: RuleTargetGroup, Group: p.ForeignGroup}
}

// ResolveMediaBulkTarget resolves the target group for NAS/Media container registry and GitHub
// bulk download domains. It validates both group existence in IR (not disabled) and presence in
// validTargets so generated configs never reference non-existent groups.
// Resolution priority: "⚖️ 三机场均衡" -> "💻 GitHub & Docker" -> "GitHub & Docker" -> fallbackTarget.
func (p *CompilerPolicy) ResolveMediaBulkTarget(validTargets map[string]bool, fallbackTarget string) string {
	if p == nil || p.IR == nil {
		return fallbackTarget
	}
	enabledGroups := make(map[string]bool, len(p.IR.Groups))
	for _, g := range p.IR.Groups {
		if !g.Disabled && g.Name != "" {
			enabledGroups[g.Name] = true
		}
	}
	for _, cand := range []string{"⚖️ 三机场均衡", "💻 GitHub & Docker", "GitHub & Docker"} {
		if enabledGroups[cand] && validTargets[cand] {
			return cand
		}
	}
	return fallbackTarget
}
