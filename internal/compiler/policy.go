package compiler

import (
	"fmt"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// CompilerPolicy contains decisions shared by the Mihomo and sing-box renderers.
// IR is a sanitized, portable-prepared copy when requested; it never aliases caller state.
type CompilerPolicy struct {
	IR                 *schema.ConfigIR
	DirectPassthrough  bool
	ForeignGroup       string
	HasUsableProxies   bool
	HasProxyPath       bool
	Portable           bool
	SlotEnabled        bool
	Slot               SlotCompileOptions
	DNSPolicy          DomainDNSPolicy
	DNSRewriteEnabled  bool
	MihomoFakeIPRange  string
	SingboxFakeIPRange string
	DNSRewrites        []schema.DNSRewriteRule
	MediaKeywords      []string
	MediaSuffixes      []string
	HealthSentinelHost string
	HealthSentinelIPv4 string
}

// CompilePolicy computes the engine-neutral policy inputs from IR and transient compile options.
func CompilePolicy(ir *schema.ConfigIR, slot *SlotCompileOptions) (*CompilerPolicy, error) {
	if ir == nil {
		return nil, fmt.Errorf("config IR is nil")
	}
	prepared := ir.Clone()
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
	if prepared.FamilyScenes != nil {
		extraMedia = prepared.FamilyScenes.CustomMediaDomains
	}
	keywords, suffixes := ResolveMediaDomains(extraMedia)
	var slotOptions SlotCompileOptions
	if slot != nil {
		slotOptions = *slot
	}
	return &CompilerPolicy{
		IR:                 prepared,
		DirectPassthrough:  direct,
		ForeignGroup:       foreign,
		HasUsableProxies:   hasProxies,
		HasProxyPath:       hasProxyPath,
		Portable:           portable,
		SlotEnabled:        slotEnabled,
		Slot:               slotOptions,
		DNSPolicy:          ResolveDomainDNSPolicy(prepared, false),
		DNSRewriteEnabled:  prepared.DNSRewriteEnabled,
		MihomoFakeIPRange:  ResolveCoreFakeIPRange(prepared.DNS.FakeIPRange, schema.EngineMihomo),
		SingboxFakeIPRange: ResolveCoreFakeIPRange(prepared.DNS.FakeIPRange, schema.EngineSingbox),
		DNSRewrites:        append([]schema.DNSRewriteRule(nil), prepared.DNSRewrites...),
		MediaKeywords:      keywords,
		MediaSuffixes:      suffixes,
		HealthSentinelHost: CubexHealthSentinelHost,
		HealthSentinelIPv4: CubexHealthSentinelIPv4,
	}, nil
}

func selectForeignGroup(groups []schema.StrategyGroup) string {
	for _, g := range groups {
		switch g.Name {
		case "🌐 国外流量", "🚀 国外", "PROXY", "🐟 漏网之鱼":
			return g.Name
		}
	}
	for _, g := range groups {
		if !g.Disabled && g.Name != "DIRECT" && g.Name != "REJECT" && g.Name != "🎯 全球直连" && g.Name != "🛑 广告拦截" {
			return g.Name
		}
	}
	return ""
}
