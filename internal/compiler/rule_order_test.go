package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

func writeFakeMRSFiles(t *testing.T, names ...string) string {
	t.Helper()
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 128)
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(rulesDir, name), payload, 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CUBEX_STORE_DIR", store)
	return store
}

func newTestCompilerIR(gamingLowLatency bool) *schema.ConfigIR {
	ir := schema.NewDefaultIR()
	ir.AdBlockEnabled = true
	ir.Proxies = []schema.ProxyNode{
		{Name: "Node-A", Type: "ss", Server: "198.51.100.10", Port: 443, Cipher: "aes-128-gcm", Password: "pw"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "🌐 国外流量", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "AI", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "Gemini & Antigravity", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "Google", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "GitHub & Docker", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "Microsoft", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "Steam 游戏", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "TARGET_GROUP", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		{Name: "🐟 漏网之鱼", Type: "select", Proxies: []string{"🌐 国外流量", "DIRECT"}, Now: "🌐 国外流量"},
	}
	ir.FamilyScenes = &schema.FamilyScenesConfig{
		GamingLowLatency: gamingLowLatency,
	}
	return ir
}

func decodeMihomoRules(t *testing.T, raw []byte) (map[string]any, []string) {
	t.Helper()
	var cfg struct {
		RuleProviders map[string]any `yaml:"rule-providers"`
		Rules         []string       `yaml:"rules"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	return cfg.RuleProviders, cfg.Rules
}

func ruleIndex(rules []string, want string) int {
	for i, r := range rules {
		if r == want {
			return i
		}
	}
	return -1
}

func ruleIndexPrefix(rules []string, prefix string) int {
	for i, r := range rules {
		if strings.HasPrefix(r, prefix) {
			return i
		}
	}
	return -1
}

func TestMihomoRuleLayersAndOrdering(t *testing.T) {
	// Also write gfw_domain.mrs and cn_not_domain.mrs to verify huggingface_mrs is NOT skipped by redundancy pruning.
	writeFakeMRSFiles(t,
		"ads_domain.mrs",
		"private.mrs",
		"geoip-private.mrs",
		"cn_domain.mrs",
		"cn_ip.mrs",
		"gfw_domain.mrs",
		"cn_not_domain.mrs",
		"category-game-platforms-download.mrs",
		"win-update.mrs",
		"microsoft@cn.mrs",
		"steam@cn.mrs",
		"category-games@cn.mrs",
		"apple@cn.mrs",
		"nvidia@cn.mrs",
		"xbox@cn.mrs",
		"openai.mrs",
		"anthropic.mrs",
		"category-ai-chat-!cn.mrs",
		"huggingface.mrs",
		"google.mrs",
		"google-gemini.mrs",
		"google-deepmind.mrs",
		"github.mrs",
		"docker.mrs",
		"microsoft.mrs",
		"steam.mrs",
		"epicgames.mrs",
		"xbox.mrs",
		"ubisoft.mrs",
	)

	ir := newTestCompilerIR(true)
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "domain", Pattern: "redeem.example.com", Group: "TARGET_GROUP"},
			{Type: "domain_suffix", Pattern: "sub.example.org", Group: "AI"},
			{Type: "domain-keyword", Pattern: "api-override", Group: "Google"},
			{Type: "domain", Pattern: "empty-group.example.com", Group: ""},
			{Type: "domain", Pattern: "unknown-group.example.com", Group: "DOES_NOT_EXIST"},
			{Type: "unsupported", Pattern: "bad.example.com", Group: "TARGET_GROUP"},
			{Type: "domain", Pattern: "bad,comma.example.com", Group: "TARGET_GROUP"},
		},
		ForceDirectDomains: []string{"direct.example.com"},
		ForceProxyDomains:  []string{"proxy.example.com"},
		ForceRejectDomains: []string{"reject.example.com"},
	}

	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	providers, rules := decodeMihomoRules(t, raw)

	// Layer 1: private.mrs & geoip-private.mrs -> DIRECT (with no-resolve on geoip-private)
	idxPriv := ruleIndex(rules, "RULE-SET,private_mrs,DIRECT")
	idxGeoPriv := ruleIndex(rules, "RULE-SET,geoip_private_mrs,DIRECT,no-resolve")
	if idxPriv < 0 || idxGeoPriv < 0 {
		t.Fatalf("missing Layer 1 private rules: private=%d geoip_private=%d", idxPriv, idxGeoPriv)
	}
	for _, r := range rules {
		if strings.Contains(r, "private_mrs,REJECT") || strings.Contains(r, "privacy_domain,REJECT") {
			t.Fatalf("private/privacy rule-set must never map to REJECT: %s", r)
		}
	}

	// Duplicate google_deepmind_mrs must be absent
	if _, exists := providers["google_deepmind_mrs"]; exists {
		t.Fatalf("google_deepmind_mrs must not be registered as a duplicate provider")
	}

	// New overseas .mrs providers must be wired and not pruned
	for _, tag := range []string{
		"anthropic_mrs",
		"category_ai_chat_not_cn_mrs",
		"huggingface_mrs",
		"docker_mrs",
		"xbox_mrs",
		"ubisoft_mrs",
	} {
		if _, ok := providers[tag]; !ok {
			t.Fatalf("expected provider %q to remain active", tag)
		}
		if ruleIndexPrefix(rules, "RULE-SET,"+tag+",") < 0 {
			t.Fatalf("expected rule for %q to be emitted", tag)
		}
	}

	// Layer 2: ads below user overrides (Layer 3 -> moved strictly above ads so owner overrides always win)
	idxAds := ruleIndex(rules, "RULE-SET,217heidai_ads,REJECT")
	if idxAds < 0 || idxAds <= idxPriv {
		t.Fatalf("expected 217heidai_ads after Layer 1 private rules: priv=%d ads=%d", idxPriv, idxAds)
	}

	// Explicit user overrides: force_group_rules / force_proxy / force_direct emitted cleanly, invalid entries skipped,
	// and all strictly ABOVE 217heidai_ads,REJECT and BELOW Layer 1 private rules.
	idxFG := ruleIndex(rules, "DOMAIN,redeem.example.com,TARGET_GROUP")
	idxFGSuf := ruleIndex(rules, "DOMAIN-SUFFIX,sub.example.org,AI")
	idxFGKw := ruleIndex(rules, "DOMAIN-KEYWORD,api-override,Google")
	idxForceProxy := ruleIndex(rules, "DOMAIN-SUFFIX,proxy.example.com,🌐 国外流量")
	idxForceDirect := ruleIndex(rules, "DOMAIN-SUFFIX,direct.example.com,DIRECT")
	if idxFG < 0 || idxFGSuf < 0 || idxFGKw < 0 || idxForceProxy < 0 || idxForceDirect < 0 {
		t.Fatalf("missing expected user override rules: domain=%d suffix=%d kw=%d proxy=%d direct=%d", idxFG, idxFGSuf, idxFGKw, idxForceProxy, idxForceDirect)
	}
	for _, r := range rules {
		if strings.Contains(r, "empty-group.example.com") ||
			strings.Contains(r, "unknown-group.example.com") ||
			strings.Contains(r, "bad.example.com") ||
			strings.Contains(r, "bad,comma.example.com") {
			t.Fatalf("invalid force_group_rules entry leaked into Mihomo rules: %s", r)
		}
	}
	for name, idx := range map[string]int{
		"force_group_domain": idxFG,
		"force_group_suffix": idxFGSuf,
		"force_group_kw":     idxFGKw,
		"force_proxy":        idxForceProxy,
		"force_direct":       idxForceDirect,
	} {
		if idx <= idxPriv || idx <= idxGeoPriv {
			t.Fatalf("expected %s (%d) below Layer 1 private rules (priv=%d geoip=%d)", name, idx, idxPriv, idxGeoPriv)
		}
		if idx >= idxAds {
			t.Fatalf("expected %s (%d) strictly above 217heidai_ads (%d)", name, idx, idxAds)
		}
	}

	// Layer 4: domestic & download CDN DIRECT strictly above overseas .mrs and gaming overrides
	layer4Rules := []string{
		"RULE-SET,category_game_platforms_download_mrs,DIRECT",
		"RULE-SET,win_update_mrs,DIRECT",
		"RULE-SET,microsoft_cn_mrs,DIRECT",
		"RULE-SET,steam_cn_mrs,DIRECT",
		"RULE-SET,category_games_cn_mrs,DIRECT",
		"RULE-SET,apple_cn_mrs,DIRECT",
		"RULE-SET,nvidia_cn_mrs,DIRECT",
		"RULE-SET,xbox_cn_mrs,DIRECT",
		"RULE-SET,cn_domain,DIRECT",
	}
	maxLayer4 := -1
	for _, l4 := range layer4Rules {
		idx := ruleIndex(rules, l4)
		if idx < 0 {
			t.Fatalf("missing Layer 4 rule %q", l4)
		}
		if idx <= idxFG {
			t.Fatalf("expected Layer 3 force_group_rules (%d) above %q (%d)", idxFG, l4, idx)
		}
		if idx > maxLayer4 {
			maxLayer4 = idx
		}
	}

	// Layer 5: google_gemini_mrs strictly above anthropic_mrs, category_ai_chat_not_cn_mrs, and google_mrs;
	// huggingface_mrs routed to foreign group and strictly above category_ai_chat_not_cn_mrs;
	// github_mrs strictly above microsoft_mrs; overseas sets below Layer 4
	idxGemini := ruleIndexPrefix(rules, "RULE-SET,google_gemini_mrs,")
	idxHF := ruleIndex(rules, "RULE-SET,huggingface_mrs,🌐 国外流量")
	idxAnthropic := ruleIndexPrefix(rules, "RULE-SET,anthropic_mrs,")
	idxAIChat := ruleIndexPrefix(rules, "RULE-SET,category_ai_chat_not_cn_mrs,")
	idxGitHub := ruleIndexPrefix(rules, "RULE-SET,github_mrs,")
	idxMS := ruleIndexPrefix(rules, "RULE-SET,microsoft_mrs,")
	idxSteam := ruleIndexPrefix(rules, "RULE-SET,steam_mrs,")
	idxEpic := ruleIndexPrefix(rules, "RULE-SET,epicgames_mrs,")
	idxOpenAI := ruleIndexPrefix(rules, "RULE-SET,openai_mrs,")
	idxGoogle := ruleIndexPrefix(rules, "RULE-SET,google_mrs,")
	for name, idx := range map[string]int{
		"google_gemini_mrs":           idxGemini,
		"huggingface_mrs":             idxHF,
		"anthropic_mrs":               idxAnthropic,
		"category_ai_chat_not_cn_mrs": idxAIChat,
		"github_mrs":                  idxGitHub,
		"microsoft_mrs":               idxMS,
		"steam_mrs":                   idxSteam,
		"epicgames_mrs":               idxEpic,
		"openai_mrs":                  idxOpenAI,
		"google_mrs":                  idxGoogle,
	} {
		if idx < 0 {
			t.Fatalf("missing Layer 5 rule %s", name)
		}
		if idx <= maxLayer4 {
			t.Fatalf("expected %s (%d) strictly below Layer 4 max (%d)", name, idx, maxLayer4)
		}
		if idx <= idxFG {
			t.Fatalf("expected force_group_rules (%d) strictly above %s (%d)", idxFG, name, idx)
		}
	}
	if idxGemini >= idxAnthropic || idxGemini >= idxAIChat || idxGemini >= idxGoogle {
		t.Fatalf("google_gemini_mrs (%d) must appear strictly above anthropic_mrs (%d), category_ai_chat_not_cn_mrs (%d), and google_mrs (%d)", idxGemini, idxAnthropic, idxAIChat, idxGoogle)
	}
	if idxHF >= idxAIChat {
		t.Fatalf("huggingface_mrs (%d) must appear strictly above category_ai_chat_not_cn_mrs (%d)", idxHF, idxAIChat)
	}
	if ruleIndex(rules, "DOMAIN-SUFFIX,huggingface.co,AI") >= 0 || ruleIndex(rules, "DOMAIN-SUFFIX,civitai.com,AI") >= 0 {
		t.Fatalf("hardcoded huggingface.co / civitai.com -> AI rules must not be emitted")
	}
	if idxGitHub >= idxMS {
		t.Fatalf("github_mrs (%d) must appear strictly above microsoft_mrs (%d)", idxGitHub, idxMS)
	}

	// When gaming_low_latency=true, BuiltinGameConsoleSuffixes appear below Layer 4 download DIRECT rules
	idxSteamContentGame := ruleIndexPrefix(rules, "DOMAIN-SUFFIX,steamcontent.com,")
	if idxSteamContentGame <= maxLayer4 {
		t.Fatalf("steamcontent.com gaming override (%d) must not shadow Layer 4 rules (max=%d)", idxSteamContentGame, maxLayer4)
	}

	// Layer 6: cn_ip has no-resolve
	idxCNIP := ruleIndex(rules, "RULE-SET,cn_ip,DIRECT,no-resolve")
	if idxCNIP < 0 {
		t.Fatalf("expected RULE-SET,cn_ip,DIRECT,no-resolve, rules tail=%v", rules[max(0, len(rules)-10):])
	}
}

func TestMihomoLegacyPrivacyDomainMapsToDirect(t *testing.T) {
	writeFakeMRSFiles(t, "ads_domain.mrs", "privacy_domain.mrs", "cn_domain.mrs", "cn_ip.mrs")
	ir := newTestCompilerIR(false)
	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	_, rules := decodeMihomoRules(t, raw)
	if ruleIndex(rules, "RULE-SET,privacy_domain,DIRECT") < 0 {
		t.Fatalf("expected legacy privacy_domain.mrs to map to DIRECT")
	}
	if ruleIndex(rules, "RULE-SET,privacy_domain,REJECT") >= 0 {
		t.Fatalf("legacy privacy_domain.mrs must NEVER map to REJECT")
	}
}

func TestMihomoGamingLowLatencyDisabledAndMissingOptionalMRS(t *testing.T) {
	// Only the required CN domain fixture is present.
	writeFakeMRSFiles(t, "cn_domain.mrs")
	ir := newTestCompilerIR(false)
	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed with missing optional MRS files: %v", err)
	}
	providers, rules := decodeMihomoRules(t, raw)
	for _, optTag := range []string{
		"private_mrs",
		"geoip_private_mrs",
		"category_game_platforms_download_mrs",
		"win_update_mrs",
		"microsoft_cn_mrs",
		"anthropic_mrs",
		"category_ai_chat_not_cn_mrs",
		"huggingface_mrs",
		"docker_mrs",
		"xbox_mrs",
		"ubisoft_mrs",
	} {
		if _, ok := providers[optTag]; ok {
			t.Fatalf("optional missing provider %q must not be registered", optTag)
		}
	}
	for _, gs := range BuiltinGameConsoleSuffixes {
		// Ignore bizRules fallback entries for steampowered.com / steamcontent.com which sit in Layer 5
		if gs == "steampowered.com" || gs == "steamcontent.com" {
			continue
		}
		if idx := ruleIndexPrefix(rules, "DOMAIN-SUFFIX,"+gs+","); idx >= 0 {
			t.Fatalf("gaming_low_latency=false must not emit game console override %q (found at %d: %s)", gs, idx, rules[idx])
		}
	}
	// Check specifically that none of BuiltinGameConsoleSuffixes are emitted before cn_domain when disabled
	idxCNDomain := ruleIndexPrefix(rules, "RULE-SET,cn_domain,")
	if idxCNDomain < 0 {
		t.Fatalf("missing RULE-SET,cn_domain")
	}
	for _, gs := range BuiltinGameConsoleSuffixes {
		if idx := ruleIndexPrefix(rules, "DOMAIN-SUFFIX,"+gs+","); idx >= 0 && idx < idxCNDomain {
			t.Fatalf("gaming_low_latency=false emitted top override %s above cn_domain", rules[idx])
		}
	}
}

func TestForceGroupRulesIRJSONRoundTrip(t *testing.T) {
	ir := newTestCompilerIR(false)
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "redeem.example.com", Group: "TARGET_GROUP"},
			{Type: "DOMAIN-SUFFIX", Pattern: "app.example.org", Group: "AI"},
			{Type: "DOMAIN-KEYWORD", Pattern: "custom-kw", Group: "Google"},
		},
	}
	data, err := json.Marshal(ir)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var loaded schema.ConfigIR
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	loaded.NormalizeDefaults()
	cloned := loaded.Clone()
	if cloned.UserOverrides == nil || len(cloned.UserOverrides.ForceGroupRules) != 3 {
		t.Fatalf("force_group_rules lost on JSON round-trip / Clone: %+v", cloned.UserOverrides)
	}
	if cloned.UserOverrides.ForceGroupRules[0] != (schema.ForceGroupRule{Type: "DOMAIN", Pattern: "redeem.example.com", Group: "TARGET_GROUP"}) {
		t.Fatalf("unexpected round-tripped entry: %+v", cloned.UserOverrides.ForceGroupRules[0])
	}
	// Mutating clone must not mutate loaded
	cloned.UserOverrides.ForceGroupRules[0].Group = "MUTATED"
	if loaded.UserOverrides.ForceGroupRules[0].Group != "TARGET_GROUP" {
		t.Fatalf("Clone aliased ForceGroupRules slice")
	}
}

func TestForceGroupRulesDNSPolicy(t *testing.T) {
	ir := newTestCompilerIR(false)
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "redeem.example.com", Group: "TARGET_GROUP"},
			{Type: "DOMAIN-SUFFIX", Pattern: "proxy-fg.example.org", Group: "AI"},
			{Type: "DOMAIN", Pattern: "direct-exact.example.cn", Group: "DIRECT"},
			{Type: "DOMAIN-SUFFIX", Pattern: "direct-fg.example.cn", Group: "DIRECT"},
			{Type: "DOMAIN-KEYWORD", Pattern: "kw-only", Group: "TARGET_GROUP"},
		},
	}

	pol := ResolveDomainDNSPolicy(ir, true)

	// Non-DIRECT rules get fake-ip filter entries BEFORE RULE-SET,cn_domain,real-ip
	idxExactFake := ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN,redeem.example.com,fake-ip")
	idxSufFake := ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,proxy-fg.example.org,fake-ip")
	idxCNReal := ruleIndex(pol.MihomoFakeIPFilterRules, "RULE-SET,cn_domain,real-ip")
	if idxExactFake < 0 || idxSufFake < 0 || idxCNReal < 0 {
		t.Fatalf("missing fake-ip-filter entries: exact=%d suf=%d cn=%d rules=%v", idxExactFake, idxSufFake, idxCNReal, pol.MihomoFakeIPFilterRules[:min(10, len(pol.MihomoFakeIPFilterRules))])
	}
	if idxExactFake >= idxCNReal || idxSufFake >= idxCNReal {
		t.Fatalf("force_group_rules fake-ip entries must precede cn_domain real-ip")
	}

	// DIRECT rules get real-ip filter entries and direct nameserver-policy domains
	if ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN,direct-exact.example.cn,real-ip") < 0 {
		t.Fatalf("expected direct exact DOMAIN in fake-ip-filter real-ip rules")
	}
	if ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,direct-fg.example.cn,real-ip") < 0 {
		t.Fatalf("expected direct DOMAIN-SUFFIX in fake-ip-filter real-ip rules")
	}

	hasString := func(list []string, want string) bool {
		for _, item := range list {
			if item == want {
				return true
			}
		}
		return false
	}
	if !hasString(pol.MihomoProxyNSPolicyDomains, "redeem.example.com") || !hasString(pol.MihomoProxyNSPolicyDomains, "+.proxy-fg.example.org") {
		t.Fatalf("expected proxy NS policy domains for non-DIRECT ForceGroupRules, got %v", pol.MihomoProxyNSPolicyDomains)
	}
	if !hasString(pol.MihomoDirectNSPolicyDomains, "direct-exact.example.cn") || !hasString(pol.MihomoDirectNSPolicyDomains, "+.direct-fg.example.cn") {
		t.Fatalf("expected direct NS policy domains for DIRECT ForceGroupRules, got %v", pol.MihomoDirectNSPolicyDomains)
	}

	// DOMAIN-KEYWORD must not leak into DNS fake-ip-filter or nameserver-policy
	for _, entry := range append(append([]string(nil), pol.MihomoFakeIPFilterRules...), append(pol.MihomoProxyNSPolicyDomains, pol.MihomoDirectNSPolicyDomains...)...) {
		if strings.Contains(entry, "kw-only") || strings.Contains(entry, "DOMAIN-KEYWORD") {
			t.Fatalf("DOMAIN-KEYWORD leaked into DNS policy: %s", entry)
		}
	}
}

func TestMihomoBusinessSetsAboveCatchAllOverseas(t *testing.T) {
	writeFakeMRSFiles(t,
		"ads_domain.mrs",
		"cn_domain.mrs",
		"cn_ip.mrs",
		"gfw_domain.mrs",
		"cn_not_domain.mrs",
		"whatsapp.mrs",
		"line.mrs",
		"signal.mrs",
		"primevideo.mrs",
		"hbo.mrs",
		"twitch.mrs",
		"bahamut.mrs",
		"playstation.mrs",
		"nintendo.mrs",
		"ea.mrs",
		"blizzard.mrs",
		"gitlab.mrs",
		"notion.mrs",
		"zoom.mrs",
	)
	ir := newTestCompilerIR(false)
	ir.Groups = append(ir.Groups,
		schema.StrategyGroup{Name: "Telegram", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
		schema.StrategyGroup{Name: "Netflix & 流媒体", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
	)
	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	_, rules := decodeMihomoRules(t, raw)
	idxGFW := ruleIndexPrefix(rules, "RULE-SET,gfw_mrs,")
	idxCNNot := ruleIndexPrefix(rules, "RULE-SET,cn_not_domain_mrs,")
	if idxGFW < 0 || idxCNNot < 0 {
		t.Fatalf("expected both gfw_mrs (%d) and cn_not_domain_mrs (%d)", idxGFW, idxCNNot)
	}
	mustBeatCatchAll := []string{
		"whatsapp_mrs", "line_mrs", "signal_mrs",
		"primevideo_mrs", "hbo_mrs", "twitch_mrs", "bahamut_mrs",
		"playstation_mrs", "nintendo_mrs", "ea_mrs", "blizzard_mrs",
		"gitlab_mrs", "notion_mrs", "zoom_mrs",
	}
	for _, tag := range mustBeatCatchAll {
		idx := ruleIndexPrefix(rules, "RULE-SET,"+tag+",")
		if idx < 0 {
			t.Fatalf("missing specific business rule-set %s", tag)
		}
		if idx >= idxGFW || idx >= idxCNNot {
			t.Fatalf("%s (%d) must appear strictly above gfw_mrs (%d) and cn_not_domain_mrs (%d)", tag, idx, idxGFW, idxCNNot)
		}
	}
}

func TestMihomoLayer4DNSPolicyAndUserOverridePrecedence(t *testing.T) {
	writeFakeMRSFiles(t,
		"ads_domain.mrs",
		"cn_domain.mrs",
		"cn_ip.mrs",
		"category-game-platforms-download.mrs",
		"win-update.mrs",
		"microsoft@cn.mrs",
		"steam@cn.mrs",
		"category-games@cn.mrs",
		"apple@cn.mrs",
		"nvidia@cn.mrs",
		"xbox@cn.mrs",
	)
	ir := newTestCompilerIR(true)
	ir.Groups = append(ir.Groups, schema.StrategyGroup{
		Name: "JP-Redeem", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A",
	})
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "displaycatalog.mp.microsoft.com", Group: "JP-Redeem"},
			{Type: "DOMAIN", Pattern: "storeedgefd.dsx.mp.microsoft.com", Group: "JP-Redeem"},
			{Type: "DOMAIN", Pattern: "direct-exact.example.cn", Group: "direct"},
		},
		ForceProxyDomains: []string{"override-proxy.example.com"},
	}
	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	var cfg struct {
		DNS struct {
			FakeIPFilter     []string            `yaml:"fake-ip-filter"`
			NameserverPolicy map[string][]string `yaml:"nameserver-policy"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	idxRedeem1 := ruleIndex(cfg.DNS.FakeIPFilter, "DOMAIN,displaycatalog.mp.microsoft.com,fake-ip")
	idxRedeem2 := ruleIndex(cfg.DNS.FakeIPFilter, "DOMAIN,storeedgefd.dsx.mp.microsoft.com,fake-ip")
	idxForceProxy := ruleIndex(cfg.DNS.FakeIPFilter, "DOMAIN-SUFFIX,override-proxy.example.com,fake-ip")
	idxGameXbox := ruleIndex(cfg.DNS.FakeIPFilter, "DOMAIN-SUFFIX,xboxlive.com,fake-ip")
	if idxRedeem1 < 0 || idxRedeem2 < 0 || idxForceProxy < 0 || idxGameXbox < 0 {
		t.Fatalf("missing expected fake-ip rules: r1=%d r2=%d fp=%d gx=%d", idxRedeem1, idxRedeem2, idxForceProxy, idxGameXbox)
	}
	for _, d := range mihomoLayer4DirectMRSSets {
		wantFilter := "RULE-SET," + d.tag + ",real-ip"
		idx := ruleIndex(cfg.DNS.FakeIPFilter, wantFilter)
		if idx < 0 {
			t.Fatalf("missing Layer 4 DNS fake-ip rule %q", wantFilter)
		}
		if idx <= idxRedeem1 || idx <= idxRedeem2 || idx <= idxForceProxy {
			t.Fatalf("%s (%d) must be strictly below explicit user overrides (r1=%d r2=%d fp=%d)", wantFilter, idx, idxRedeem1, idxRedeem2, idxForceProxy)
		}
		if idx >= idxGameXbox {
			t.Fatalf("%s (%d) must be strictly above GameProxySuffixes (%d)", wantFilter, idx, idxGameXbox)
		}
		if ns, ok := cfg.DNS.NameserverPolicy["rule-set:"+d.tag]; !ok || len(ns) == 0 || !strings.Contains(ns[0], "DIRECT") {
			t.Fatalf("expected direct domestic DNS for nameserver-policy[rule-set:%s], got %v", d.tag, ns)
		}
	}
	for _, redeemHost := range []string{"displaycatalog.mp.microsoft.com", "storeedgefd.dsx.mp.microsoft.com"} {
		ns, ok := cfg.DNS.NameserverPolicy[redeemHost]
		if !ok || len(ns) == 0 || strings.Contains(ns[0], "#DIRECT") {
			t.Fatalf("expected remote DoH for nameserver-policy[%s], got %v", redeemHost, ns)
		}
	}
}

func TestMihomoRealisticAllMRSInvariants(t *testing.T) {
	// Populate every .mrs file referenced by mihomo.go / media_policy.go with small 54-byte dummy payloads.
	allMRS := []string{
		"ads_domain.mrs", "private.mrs", "geoip-private.mrs", "cn_domain.mrs", "cn_ip.mrs",
		"gfw_domain.mrs", "cn_not_domain.mrs", "telegram_ip.mrs",
	}
	for _, d := range mihomoLayer4DirectMRSSets {
		allMRS = append(allMRS, filepath.Base(d.filename))
	}
	for _, spec := range builtinBizRules {
		if spec.srsOnly {
			continue
		}
		if spec.mrsFile != "" {
			allMRS = append(allMRS, spec.mrsFile)
		} else {
			allMRS = append(allMRS, spec.slug+".mrs")
		}
	}
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	tiny54 := make([]byte, 54)
	for _, name := range allMRS {
		if err := os.WriteFile(filepath.Join(rulesDir, name), tiny54, 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CUBEX_STORE_DIR", store)

	for _, withCNGroup := range []bool{false, true} {
		ir := newTestCompilerIR(true)
		ir.Groups = append(ir.Groups,
			schema.StrategyGroup{Name: "Balanced", Type: "loadbalance", Proxies: []string{"Node-A"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Foreign", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Direct", Type: "select", Proxies: []string{"DIRECT"}, Now: "DIRECT"},
			schema.StrategyGroup{Name: "JP-Redeem", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "YouTube", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Telegram", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Twitter (X)", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Netflix & 流媒体", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Spotify", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A"},
			schema.StrategyGroup{Name: "Apple 服务", Type: "select", Proxies: []string{"DIRECT", "Node-A"}, Now: "DIRECT"},
		)
		if withCNGroup {
			ir.Groups = append(ir.Groups, schema.StrategyGroup{
				Name: "🎯 国内流量", Type: "select", Proxies: []string{"DIRECT", "Node-A"}, Now: "DIRECT",
			})
		}
		raw, err := BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo (withCNGroup=%v) failed: %v", withCNGroup, err)
		}
		providers, rules := decodeMihomoRules(t, raw)
		for tag := range providers {
			if strings.ContainsAny(tag, "!@") {
				t.Fatalf("invalid provider tag %q contains ! or @", tag)
			}
		}
		if _, bad := providers["google_deepmind_mrs"]; bad {
			t.Fatalf("google_deepmind_mrs must never be emitted")
		}
		wantCNOut := "DIRECT"
		if withCNGroup {
			wantCNOut = "🎯 国内流量"
		}
		if ruleIndex(rules, "RULE-SET,cn_domain,"+wantCNOut) < 0 {
			t.Fatalf("withCNGroup=%v: expected RULE-SET,cn_domain,%s", withCNGroup, wantCNOut)
		}
		if ruleIndex(rules, "RULE-SET,cn_ip,"+wantCNOut+",no-resolve") < 0 {
			t.Fatalf("withCNGroup=%v: expected RULE-SET,cn_ip,%s,no-resolve", withCNGroup, wantCNOut)
		}
		// Verify zero dangling RULE-SET references across rules
		for _, r := range rules {
			if strings.HasPrefix(r, "RULE-SET,") {
				parts := strings.Split(r, ",")
				if len(parts) < 2 {
					t.Fatalf("malformed RULE-SET rule: %s", r)
				}
				if _, ok := providers[parts[1]]; !ok {
					t.Fatalf("dangling RULE-SET provider %q in rule %q", parts[1], r)
				}
			}
			if strings.Contains(r, "privacy_domain,REJECT") {
				t.Fatalf("privacy_domain,REJECT must never be emitted")
			}
		}
	}
}

func TestMihomoPortableMissingCNIPHasNoDanglingRuleSet(t *testing.T) {
	store := writeFakeMRSFiles(t, "cn_domain.mrs", "ads_domain.mrs") // intentionally omit cn_ip.mrs
	t.Chdir(store)                                                   // avoid picking up repo-local ../../etc/rules/cn_ip.mrs
	ir := newTestCompilerIR(false)
	raw, err := BuildMihomoWithSlot(ir, &SlotCompileOptions{
		Enabled:      true,
		PortableMode: true,
		RuleBaseURL:  "https://gw.example.com/sub",
		ExportToken:  "tok_test",
	})
	if err != nil {
		t.Fatalf("BuildMihomoWithSlot failed: %v", err)
	}
	providers, rules := decodeMihomoRules(t, raw)
	if _, ok := providers["cn_ip"]; ok {
		t.Fatalf("cn_ip provider should not exist when cn_ip.mrs is absent in portable mode")
	}
	for _, r := range rules {
		if strings.Contains(r, "RULE-SET,cn_ip") {
			t.Fatalf("dangling RULE-SET,cn_ip emitted in portable mode: %s", r)
		}
	}
	if ruleIndex(rules, "GEOIP,CN,DIRECT,no-resolve") < 0 {
		t.Fatalf("expected fallback GEOIP,CN,DIRECT,no-resolve when cn_ip provider is absent")
	}
}

func TestForceGroupRulesEdgeCasesAndDNSConsistency(t *testing.T) {
	// NormalizeForceGroupRules: lowercase direct/reject and trailing dot
	norm := NormalizeForceGroupRules([]schema.ForceGroupRule{
		{Type: "domain-suffix", Pattern: "Example.COM.", Group: "direct"},
		{Type: "domain", Pattern: "bad.example.com.", Group: "reject"},
	})
	if len(norm) != 2 {
		t.Fatalf("expected 2 normalized rules, got %+v", norm)
	}
	if norm[0].Pattern != "example.com" || norm[0].Group != "DIRECT" {
		t.Fatalf("unexpected norm[0]: %+v", norm[0])
	}
	if norm[1].Pattern != "bad.example.com" || norm[1].Group != "REJECT" {
		t.Fatalf("unexpected norm[1]: %+v", norm[1])
	}

	// Conflict: ForceGroupRules DIRECT vs ForceProxyDomains & GamingLowLatency
	ir := newTestCompilerIR(true)
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN-SUFFIX", Pattern: "playstation.net", Group: "direct"},
			{Type: "DOMAIN-SUFFIX", Pattern: "direct-wins.example.com", Group: "DIRECT"},
			{Type: "DOMAIN", Pattern: "exact-direct.example.org", Group: "DIRECT"},
			{Type: "DOMAIN-SUFFIX", Pattern: "trailing.example.net.", Group: "AI"},
			{Type: "DOMAIN-SUFFIX", Pattern: "blocked.example.com", Group: "REJECT"},
		},
		ForceProxyDomains: []string{"direct-wins.example.com", "example.org"},
	}
	pol := ResolveDomainDNSPolicy(ir, true)

	// ForceGroupRules DIRECT must beat ForceProxyDomains for direct-wins.example.com
	if ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,direct-wins.example.com,real-ip") < 0 {
		t.Fatalf("expected ForceGroupRules DIRECT to win real-ip over ForceProxyDomains")
	}
	if ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,direct-wins.example.com,fake-ip") >= 0 {
		t.Fatalf("ForceProxyDomains must not emit fake-ip when ForceGroupRules DIRECT covers same suffix")
	}
	// Exact ForceGroupRules DIRECT must precede parent ForceProxyDomains fake-ip
	idxExactDir := ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN,exact-direct.example.org,real-ip")
	idxParentProxy := ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,example.org,fake-ip")
	if idxExactDir < 0 || idxParentProxy < 0 || idxExactDir >= idxParentProxy {
		t.Fatalf("exact DIRECT (%d) must precede parent ForceProxyDomains (%d)", idxExactDir, idxParentProxy)
	}
	// ForceGroupRules DIRECT must suppress GamingLowLatency fake-ip for playstation.net
	if ruleIndex(pol.MihomoFakeIPFilterRules, "DOMAIN-SUFFIX,playstation.net,fake-ip") >= 0 {
		t.Fatalf("GamingLowLatency must not override ForceGroupRules DIRECT for playstation.net")
	}
	// Verify no double "+.+." or trailing dot in NS policy keys
	for _, k := range append(append([]string(nil), pol.MihomoProxyNSPolicyDomains...), pol.MihomoDirectNSPolicyDomains...) {
		if strings.Contains(k, "+.+.") || strings.HasSuffix(k, ".") {
			t.Fatalf("malformed Mihomo nameserver-policy key: %q", k)
		}
	}
}

func TestSingBoxForceGroupRulesParityAndSmallSRS(t *testing.T) {
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "zoom.srs"), make([]byte, 68), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUBEX_STORE_DIR", store)
	if !isSRSAvailable("rules/zoom.srs") {
		t.Fatalf("isSRSAvailable must accept valid 68-byte zoom.srs")
	}

	ir := newTestCompilerIR(false)
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "redeem.example.com", Group: "TARGET_GROUP"},
			{Type: "DOMAIN-SUFFIX", Pattern: "direct-fg.example.cn", Group: "direct"},
			{Type: "DOMAIN-KEYWORD", Pattern: "badkw", Group: "reject"},
			{Type: "DOMAIN", Pattern: "ghost.example.com", Group: "NO_SUCH_GROUP"},
		},
		ForceRejectDomains: []string{"legacy-reject.example.com"},
		ForceProxyDomains:  []string{"direct-fg.example.cn"},
	}
	raw, err := BuildSingBox(ir)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	var cfg struct {
		DNS struct {
			Rules []map[string]any `json:"rules"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	var dnsFakeRedeem, dnsDirectFG bool
	for _, dr := range cfg.DNS.Rules {
		rawDR, _ := json.Marshal(dr)
		s := string(rawDR)
		if strings.Contains(s, "redeem.example.com") && dr["server"] == "dns-fakeip" {
			dnsFakeRedeem = true
		}
		if strings.Contains(s, "direct-fg.example.cn") && dr["server"] == "dns-direct" {
			dnsDirectFG = true
		}
	}
	if !dnsFakeRedeem || !dnsDirectFG {
		t.Fatalf("missing sing-box DNS ForceGroupRules parity: fakeRedeem=%v directFG=%v", dnsFakeRedeem, dnsDirectFG)
	}
	var foundTarget, foundDirect, foundReject, foundLegacyReject bool
	idxTarget, idxLegacyReject := -1, -1
	for i, r := range cfg.Route.Rules {
		rawRule, _ := json.Marshal(r)
		s := string(rawRule)
		if strings.Contains(s, "ghost.example.com") {
			t.Fatalf("unknown group rule leaked into sing-box route rules: %s", s)
		}
		if strings.Contains(s, "privacy-tracking") {
			t.Fatalf("privacy-tracking must not be rejected in sing-box route rules: %s", s)
		}
		if strings.Contains(s, "redeem.example.com") && r["outbound"] == "TARGET_GROUP" {
			foundTarget = true
			idxTarget = i
		}
		if strings.Contains(s, "direct-fg.example.cn") && r["outbound"] == "direct" {
			foundDirect = true
		}
		if strings.Contains(s, "badkw") && r["action"] == "reject" {
			foundReject = true
		}
		if strings.Contains(s, "legacy-reject.example.com") && r["action"] == "reject" {
			foundLegacyReject = true
			idxLegacyReject = i
		}
	}
	if !foundTarget || !foundDirect || !foundReject || !foundLegacyReject {
		t.Fatalf("missing sing-box ForceGroupRules: target=%v direct=%v reject=%v legacyReject=%v", foundTarget, foundDirect, foundReject, foundLegacyReject)
	}
	if idxTarget >= idxLegacyReject {
		t.Fatalf("sing-box ForceGroupRules (%d) must precede ForceRejectDomains (%d)", idxTarget, idxLegacyReject)
	}
}

func extractYAMLMappingKeys(t *testing.T, root *yaml.Node, path ...string) []string {
	t.Helper()
	cur := root
	if cur.Kind == yaml.DocumentNode && len(cur.Content) > 0 {
		cur = cur.Content[0]
	}
	for _, seg := range path {
		if cur.Kind != yaml.MappingNode {
			t.Fatalf("expected MappingNode at %q, got kind %d", seg, cur.Kind)
		}
		var next *yaml.Node
		for i := 0; i+1 < len(cur.Content); i += 2 {
			if cur.Content[i].Value == seg {
				next = cur.Content[i+1]
				break
			}
		}
		if next == nil {
			t.Fatalf("missing YAML key %q in path %v", seg, path)
		}
		cur = next
	}
	if cur.Kind != yaml.MappingNode {
		t.Fatalf("expected MappingNode at %v, got kind %d", path, cur.Kind)
	}
	keys := make([]string, 0, len(cur.Content)/2)
	for i := 0; i+1 < len(cur.Content); i += 2 {
		keys = append(keys, cur.Content[i].Value)
	}
	return keys
}

func TestMihomoNameserverPolicyYAMLOrderAndPruner(t *testing.T) {
	writeFakeMRSFiles(t,
		"ads_domain.mrs",
		"cn_domain.mrs",
		"cn_ip.mrs",
		"cn_not_domain.mrs",
		"gfw_domain.mrs",
		"category-game-platforms-download.mrs",
		"win-update.mrs",
		"microsoft@cn.mrs",
		"steam@cn.mrs",
		"category-games@cn.mrs",
		"apple@cn.mrs",
		"nvidia@cn.mrs",
		"xbox@cn.mrs",
	)
	ir := newTestCompilerIR(true)
	ir.Groups = append(ir.Groups, schema.StrategyGroup{
		Name: "JP-Redeem", Type: "select", Proxies: []string{"Node-A", "DIRECT"}, Now: "Node-A",
	})
	ir.UserOverrides = &schema.UserOverrideRules{
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "storeedgefd.dsx.mp.microsoft.com", Group: "JP-Redeem"},
			{Type: "DOMAIN", Pattern: "displaycatalog.mp.microsoft.com", Group: "JP-Redeem"},
			{Type: "DOMAIN", Pattern: "direct-exact.example.cn", Group: "DIRECT"},
		},
		ForceProxyDomains:  []string{"override-proxy.example.com"},
		ForceDirectDomains: []string{"force-direct.example.cn"},
	}

	raw, err := BuildMihomo(ir)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal into Node failed: %v", err)
	}
	keys := extractYAMLMappingKeys(t, &doc, "dns", "nameserver-policy")
	providers, _ := decodeMihomoRules(t, raw)

	firstRuleSetIdx := -1
	for i, k := range keys {
		if strings.HasPrefix(k, "rule-set:") {
			if firstRuleSetIdx < 0 {
				firstRuleSetIdx = i
			}
			tag := strings.TrimPrefix(k, "rule-set:")
			if _, ok := providers[tag]; !ok {
				t.Fatalf("rule-set provider %q referenced in nameserver-policy was pruned or missing", tag)
			}
		}
	}
	if firstRuleSetIdx < 0 {
		t.Fatalf("no rule-set: entries found in nameserver-policy: %v", keys)
	}

	idxCNNot := ruleIndex(keys, "rule-set:cn_not_domain_mrs")
	idxGFW := ruleIndex(keys, "rule-set:gfw_mrs")
	idxCNDomain := ruleIndex(keys, "rule-set:cn_domain")
	if idxCNDomain < 0 || idxCNNot < 0 || idxGFW < 0 {
		t.Fatalf("missing required rule-set keys: cn_domain=%d cn_not=%d gfw=%d keys=%v", idxCNDomain, idxCNNot, idxGFW, keys)
	}
	if idxCNDomain >= idxCNNot || idxCNDomain >= idxGFW {
		t.Fatalf("rule-set:cn_domain (%d) must precede cn_not_domain_mrs (%d) and gfw_mrs (%d)", idxCNDomain, idxCNNot, idxGFW)
	}

	// All user overrides must precede every rule-set: key (especially storeedgefd.dsx.mp.microsoft.com before rule-set:microsoft_cn_mrs).
	for _, userKey := range []string{
		"storeedgefd.dsx.mp.microsoft.com",
		"displaycatalog.mp.microsoft.com",
		"direct-exact.example.cn",
		"+.override-proxy.example.com",
		"+.force-direct.example.cn",
	} {
		idx := ruleIndex(keys, userKey)
		if idx < 0 {
			t.Fatalf("missing user override key %q in nameserver-policy: %v", userKey, keys)
		}
		if idx >= firstRuleSetIdx {
			t.Fatalf("user override key %q (%d) must precede first rule-set: key (%d)", userKey, idx, firstRuleSetIdx)
		}
	}

	// Every Layer 4 rule-set: key must appear strictly before catch-alls rule-set:cn_not_domain_mrs and rule-set:gfw_mrs.
	for _, d := range mihomoLayer4DirectMRSSets {
		rsKey := "rule-set:" + d.tag
		idx := ruleIndex(keys, rsKey)
		if idx < 0 {
			t.Fatalf("missing Layer 4 key %q in nameserver-policy", rsKey)
		}
		if idx >= idxCNNot || idx >= idxGFW {
			t.Fatalf("%s (%d) must appear strictly before cn_not_domain_mrs (%d) and gfw_mrs (%d)", rsKey, idx, idxCNNot, idxGFW)
		}
		if idx >= idxCNDomain {
			t.Fatalf("%s (%d) must appear strictly before rule-set:cn_domain (%d)", rsKey, idx, idxCNDomain)
		}
	}

	// storeedgefd.dsx.mp.microsoft.com must strictly precede rule-set:microsoft_cn_mrs.
	idxStore := ruleIndex(keys, "storeedgefd.dsx.mp.microsoft.com")
	idxMSCN := ruleIndex(keys, "rule-set:microsoft_cn_mrs")
	if idxStore >= idxMSCN {
		t.Fatalf("storeedgefd.dsx.mp.microsoft.com (%d) must precede rule-set:microsoft_cn_mrs (%d)", idxStore, idxMSCN)
	}
}

func TestIsMRSAvailableAcceptsSmallOfficialFile(t *testing.T) {
	store := t.TempDir()
	rulesDir := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Official xbox@cn.mrs is ~54 bytes upstream
	if err := os.WriteFile(filepath.Join(rulesDir, "xbox@cn.mrs"), make([]byte, 54), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "too-tiny.mrs"), make([]byte, 19), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUBEX_STORE_DIR", store)

	if !isMRSAvailable("./rules/xbox@cn.mrs") {
		t.Fatalf("isMRSAvailable must accept 54-byte official .mrs file")
	}
	if isMRSAvailable("./rules/too-tiny.mrs") {
		t.Fatalf("isMRSAvailable must reject files < 20 bytes")
	}
}

func TestMihomoQUICRuleIncludesNoResolve(t *testing.T) {
	writeFakeMRSFiles(t, "cn_domain.mrs", "cn_ip.mrs")
	for _, mode := range []string{"smart", "block"} {
		ir := newTestCompilerIR(false)
		ir.Network.QUICPolicy = mode
		raw, err := BuildMihomo(ir)
		if err != nil {
			t.Fatalf("BuildMihomo(%s) failed: %v", mode, err)
		}
		_, rules := decodeMihomoRules(t, raw)
		want := "AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443))),(RULE-SET,cn_ip,no-resolve)),DIRECT"
		if ruleIndex(rules, want) < 0 {
			t.Fatalf("mode=%s missing QUIC cn_ip no-resolve rule %q", mode, want)
		}
	}
}

func TestMihomoBlockedAndDirectDevicePolicy(t *testing.T) {
	ir := newTestCompilerIR(false)
	ir.DevicePolicies = []schema.DevicePolicy{{IP: "192.0.2.10", Mode: "block"}, {IP: "192.0.2.11", Mode: "direct"}}
	b, err := BuildMihomo(ir)
	if err != nil {
		t.Fatal(err)
	}
	_, rules := decodeMihomoRules(t, b)
	for _, want := range []string{"SRC-IP-CIDR,192.0.2.10/32,REJECT", "SRC-IP-CIDR,192.0.2.11/32,DIRECT"} {
		if ruleIndexPrefix(rules, want) < 0 {
			t.Errorf("missing %s", want)
		}
	}
}
