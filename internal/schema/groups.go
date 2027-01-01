package schema

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// RegionDef defines standard geographic routing clusters.
type RegionDef struct {
	ID           string
	Name         string
	Flag         string
	Regex        *regexp.Regexp
	AutoName     string
	FallName     string
	DisasterName string
}

// StandardRegions defines standard geographic and custom node routing clusters.
var StandardRegions = []RegionDef{
	{
		ID:           "HK",
		Name:         "香港",
		Flag:         "🇭🇰",
		Regex:        regexp.MustCompile(`(?i)(🇭🇰|港|hk|hong\s*kong|hkt|cmi)`),
		AutoName:     "🇭🇰 香港自动",
		FallName:     "🇭🇰 香港故转",
		DisasterName: "🇭🇰 香港容灾",
	},
	{
		ID:           "TW",
		Name:         "台湾",
		Flag:         "🇹🇼",
		Regex:        regexp.MustCompile(`(?i)(🇹🇼|台|tw|taiwan|taipei|hinet|台北|新北|台中|高雄)`),
		AutoName:     "🇹🇼 台湾自动",
		FallName:     "🇹🇼 台湾故转",
		DisasterName: "🇹🇼 台湾容灾",
	},
	{
		ID:           "JP",
		Name:         "日本",
		Flag:         "🇯🇵",
		Regex:        regexp.MustCompile(`(?i)(🇯🇵|日|jp|japan|tokyo|osaka|saitama|yokohama|fukuoka|东京|大阪|埼玉|横滨|名古屋|福冈)`),
		AutoName:     "🇯🇵 日本自动",
		FallName:     "🇯🇵 日本故转",
		DisasterName: "🇯🇵 日本容灾",
	},
	{
		ID:           "KR",
		Name:         "韩国",
		Flag:         "🇰🇷",
		Regex:        regexp.MustCompile(`(?i)(🇰🇷|韩|kr|korea|seoul|incheon|首尔|仁川|春川)`),
		AutoName:     "🇰🇷 韩国自动",
		FallName:     "🇰🇷 韩国故转",
		DisasterName: "🇰🇷 韩国容灾",
	},
	{
		ID:           "SG",
		Name:         "新加坡",
		Flag:         "🇸🇬",
		Regex:        regexp.MustCompile(`(?i)(🇸🇬|新|sg|singapore|lion\s*city|狮城)`),
		AutoName:     "🇸🇬 新加坡自动",
		FallName:     "🇸🇬 新加坡故转",
		DisasterName: "🇸🇬 新加坡容灾",
	},
	{
		ID:           "US",
		Name:         "美国",
		Flag:         "🇺🇸",
		Regex:        regexp.MustCompile(`(?i)(🇺🇸|美|us|usa|united\s*states|america|los\s*angeles|silicon\s*valley|seattle|dallas|new\s*york|san\s*jose|chicago|phoenix|atlanta|virginia|oregon|portland|miami|denver|boston|houston|洛杉矶|硅谷|西雅图|达拉斯|纽约|圣何塞|芝加哥|凤凰城|亚特兰大|弗吉尼亚|俄勒冈|波特兰|迈阿密|丹佛|波士顿|休斯顿)`),
		AutoName:     "🇺🇸 美国自动",
		FallName:     "🇺🇸 美国故转",
		DisasterName: "🇺🇸 美国容灾",
	},
	{
		ID:           "CUSTOM",
		Name:         "自建",
		Flag:         "🏠",
		Regex:        nil, // Handled specifically for manually added nodes
		AutoName:     "🏠 自建自动",
		FallName:     "🏠 自建故转",
		DisasterName: "🏠 自建容灾",
	},
	{
		ID:           "OTHERS",
		Name:         "其它",
		Flag:         "🌐",
		Regex:        nil, // Catch-all for non-HK/TW/JP/KR/SG/US airport nodes
		AutoName:     "🌐 其它自动",
		FallName:     "🌐 其它故转",
		DisasterName: "🌐 其它容灾",
	},
}

// RegionalFailoverOrder defines the cross-region multi-active disaster failover priority
var RegionalFailoverOrder = map[string][]string{
	"HK":     {"TW", "SG", "JP", "KR", "US", "CUSTOM", "OTHERS"},
	"TW":     {"HK", "JP", "SG", "KR", "US", "CUSTOM", "OTHERS"},
	"JP":     {"KR", "SG", "HK", "TW", "US", "CUSTOM", "OTHERS"},
	"KR":     {"JP", "HK", "SG", "TW", "US", "CUSTOM", "OTHERS"},
	"SG":     {"HK", "JP", "TW", "KR", "US", "CUSTOM", "OTHERS"},
	"US":     {"TW", "JP", "KR", "SG", "CUSTOM", "OTHERS"},
	"CUSTOM": {"HK", "JP", "SG", "TW", "KR", "US", "OTHERS"},
	"OTHERS": {"HK", "JP", "SG", "TW", "KR", "US", "CUSTOM"},
}

// StandardBusinessGroups defines standard application routing groups matching user's config.yaml.
var StandardBusinessGroups = []struct {
	Name string
	Icon string
}{
	{Name: "🎯 国内流量", Icon: "direct"},
	{Name: "🌐 国外流量", Icon: "globe"},
	{Name: "AI", Icon: "openai"},
	{Name: "Gemini & Antigravity", Icon: "google"},
	{Name: "YouTube", Icon: "youtube"},
	{Name: "Google", Icon: "google"},
	{Name: "GitHub & Docker", Icon: "github"},
	{Name: "Telegram", Icon: "telegram"},
	{Name: "Twitter (X)", Icon: "twitter"},
	{Name: "Netflix & 流媒体", Icon: "netflix"},
	{Name: "Apple 服务", Icon: "apple"},
	{Name: "Microsoft", Icon: "microsoft"},
	{Name: "Spotify", Icon: "spotify"},
	{Name: "Steam 游戏", Icon: "steam"},
	{Name: "🐟 漏网之鱼", Icon: "fish"},
}

// AlignNodeAirportPrefixes prepends subscription/airport name to proxy node names if not already present.
func AlignNodeAirportPrefixes(ir *ConfigIR) {
	if ir == nil || len(ir.Proxies) == 0 {
		return
	}
	subNameMap := make(map[string]string)
	for _, sub := range ir.Subscriptions {
		if sub.ID != "" && sub.Name != "" {
			subNameMap[sub.ID] = sub.Name
		}
	}
	renameMap := make(map[string]string)
	for i := range ir.Proxies {
		p := &ir.Proxies[i]
		if p.Type == "direct" || p.Type == "block" || p.Type == "reject" {
			continue
		}
		if p.SubID == "custom" || strings.HasPrefix(p.Name, "[自建]") || (p.SubID == "" && strings.Contains(strings.ToLower(p.Name), "自建")) {
			if !strings.HasPrefix(p.Name, "[") {
				oldName := p.Name
				newName := fmt.Sprintf("[自建] %s", oldName)
				p.Name = newName
				renameMap[oldName] = newName
			}
			continue
		}
		airportName := ""
		if p.SubID != "" && subNameMap[p.SubID] != "" {
			airportName = subNameMap[p.SubID]
		}
		if airportName != "" {
			prefix := fmt.Sprintf("[%s]", airportName)
			if !strings.HasPrefix(p.Name, "[") {
				oldName := p.Name
				newName := fmt.Sprintf("%s %s", prefix, oldName)
				p.Name = newName
				renameMap[oldName] = newName
			}
		}
	}
	if len(renameMap) == 0 {
		return
	}
	// Also update groups referencing old node names
	for gi := range ir.Groups {
		g := &ir.Groups[gi]
		if newNow, exists := renameMap[g.Now]; exists {
			g.Now = newNow
		}
		for pi := range g.Proxies {
			if newP, exists := renameMap[g.Proxies[pi]]; exists {
				g.Proxies[pi] = newP
			}
		}
		for pi := range g.PinnedProxies {
			if newP, exists := renameMap[g.PinnedProxies[pi]]; exists {
				g.PinnedProxies[pi] = newP
			}
		}
		for pi := range g.AutoPrunedProxies {
			if newP, exists := renameMap[g.AutoPrunedProxies[pi]]; exists {
				g.AutoPrunedProxies[pi] = newP
			}
		}
	}
}

// IsProxyNodeDisabled reports whether a proxy node is disabled directly, belongs to a disabled
// subscription (matching by SubID, or "[sub.Name]" prefix when SubID is empty), or matches any
// matching subscription's DisabledNodes entry.
func IsProxyNodeDisabled(p ProxyNode, subs []Subscription) bool {
	if p.Disabled {
		return true
	}
	if len(subs) == 0 {
		return false
	}
	if p.SubID != "" {
		for _, sub := range subs {
			if sub.ID == p.SubID {
				if !sub.Enabled || sub.ShouldDisableNode(p) {
					return true
				}
			}
		}
		return false
	}
	for _, sub := range subs {
		if sub.Name != "" && !sub.Enabled && strings.HasPrefix(p.Name, fmt.Sprintf("[%s]", sub.Name)) {
			return true
		}
		if sub.ShouldDisableNode(p) {
			return true
		}
	}
	return false
}

// SyncAllStrategyGroups dynamically aligns region clusters (24 groups) and business routing groups.
func SyncAllStrategyGroups(ir *ConfigIR) {
	if ir == nil {
		return
	}
	// 0. Ensure standard DNS port is strictly 53 (never leak or divert to 1053)
	if ir.Network.DNSPort == 0 || ir.Network.DNSPort == 1053 {
		ir.Network.DNSPort = 53
	}
	// 1. Ensure all nodes have airport prefixes
	AlignNodeAirportPrefixes(ir)
	// Build disabled subscription prefixes for checking previously saved strategy group tags
	disabledSubPrefixes := make([]string, 0)
	for _, sub := range ir.Subscriptions {
		if !sub.Enabled && sub.Name != "" {
			disabledSubPrefixes = append(disabledSubPrefixes, fmt.Sprintf("[%s]", sub.Name))
		}
	}
	isProxyDisabled := func(p *ProxyNode) bool {
		if p == nil {
			return true
		}
		return IsProxyNodeDisabled(*p, ir.Subscriptions)
	}
	isTagDisabled := func(tag string) bool {
		for _, pfx := range disabledSubPrefixes {
			if strings.HasPrefix(tag, pfx) {
				return true
			}
		}
		return false
	}
	enabledProxies := make([]ProxyNode, 0, len(ir.Proxies))
	for _, p := range ir.Proxies {
		if !IsProxyNodeDisabled(p, ir.Subscriptions) {
			enabledProxies = append(enabledProxies, p)
		}
	}
	// 1. Classify all proxies into regional buckets
	regionNodes := make(map[string][]string)
	for _, reg := range StandardRegions {
		regionNodes[reg.ID] = make([]string, 0)
	}
	for _, p := range ir.Proxies {
		if p.Type == "direct" || p.Type == "block" || p.Type == "reject" || isProxyDisabled(&p) {
			continue
		}
		name := p.Name
		if IsInformationalOrInvalidNode(name) {
			continue
		}
		// Check if it's a manually added custom node
		if p.SubID == "custom" || strings.HasPrefix(name, "[自建]") || (p.SubID == "" && strings.Contains(strings.ToLower(name), "自建")) {
			regionNodes["CUSTOM"] = append(regionNodes["CUSTOM"], name)
			continue
		}
		matched := false
		for _, reg := range StandardRegions {
			if reg.ID == "CUSTOM" || reg.ID == "OTHERS" {
				continue
			}
			if matchRegionDef(reg, name) {
				regionNodes[reg.ID] = append(regionNodes[reg.ID], name)
				matched = true
				break
			}
		}
		if !matched {
			if p.SubID == "custom" || strings.HasPrefix(name, "[自建]") || strings.Contains(name, "自建") {
				regionNodes["CUSTOM"] = append(regionNodes["CUSTOM"], name)
			} else {
				regionNodes["OTHERS"] = append(regionNodes["OTHERS"], name)
			}
		}
	}
	// Universal Health Tiering + Quality Sorting: healthy tested nodes first, STANDBY preserved, broken demoted
	for regID, nList := range regionNodes {
		SortNodeNamesByHealthAndQuality(nList, ir.Proxies)
		regionNodes[regID] = nList
	}
	// Existing groups map for preserving selections and custom additions
	existingMap := make(map[string]StrategyGroup)
	stdGroupNameSet := make(map[string]bool, len(StandardRegions)*3+len(StandardBusinessGroups))
	for _, reg := range StandardRegions {
		stdGroupNameSet[reg.AutoName] = true
		stdGroupNameSet[reg.FallName] = true
		stdGroupNameSet[reg.DisasterName] = true
	}
	for _, bg := range StandardBusinessGroups {
		stdGroupNameSet[bg.Name] = true
	}
	nonStdInputGroupNames := make(map[string]bool)
	for _, g := range ir.Groups {
		existingMap[g.Name] = g
		if g.Name != "" && (g.IsCustom || !stdGroupNameSet[g.Name]) {
			nonStdInputGroupNames[g.Name] = true
		}
	}
	newGroups := make([]StrategyGroup, 0)
	validConcreteMap := make(map[string]bool, len(enabledProxies))
	for _, p := range enabledProxies {
		pt := strings.ToLower(strings.TrimSpace(p.Type))
		if pt == "direct" || pt == "block" || pt == "reject" || p.Name == "" || IsInformationalOrInvalidNode(p.Name) {
			continue
		}
		validConcreteMap[p.Name] = true
	}
	// Minimal core groups mode: keep only core domestic/overseas/fallback groups + user custom groups.
	// Built-in & custom rules pointing to pruned groups safely resolve to 🌐 国外流量 / 🐟 漏网之鱼 at compile time.
	if ir.Meta.MinimalGroups {
		overseasExcludes := existingMap["🌐 国外流量"].ExcludeKeywords
		var overseasAllowed map[string]bool
		if len(overseasExcludes) > 0 {
			allowed := FilterNodesByKeywordsWithExclude(enabledProxies, nil, overseasExcludes, "ALL", "")
			overseasAllowed = make(map[string]bool, len(allowed))
			for _, name := range allowed {
				overseasAllowed[name] = true
			}
		}
		concreteNodes := make([]string, 0)
		for _, p := range ir.Proxies {
			if p.Type != "direct" && p.Type != "block" && p.Type != "reject" && !isProxyDisabled(&p) {
				if IsInformationalOrInvalidNode(p.Name) {
					continue
				}
				if overseasAllowed != nil && !overseasAllowed[p.Name] {
					continue
				}
				concreteNodes = append(concreteNodes, p.Name)
			}
		}
		SortNodeNamesByHealthAndQuality(concreteNodes, ir.Proxies)
		overseasMembers := append([]string(nil), concreteNodes...)
		if len(overseasMembers) == 0 {
			overseasMembers = []string{"DIRECT"}
		}
		domesticGrp := StrategyGroup{
			Name:     "🎯 国内流量",
			Type:     "select",
			Proxies:  []string{"DIRECT"},
			Now:      "DIRECT",
			Category: "business",
			Icon:     "direct",
		}
		if eg, ok := existingMap["🎯 国内流量"]; ok && eg.Now != "" && containsString(domesticGrp.Proxies, eg.Now) {
			domesticGrp.Now = eg.Now
		}
		overseasGrp := StrategyGroup{
			Name:     "🌐 国外流量",
			Type:     "urltest",
			Proxies:  overseasMembers,
			URL:      "https://www.gstatic.com/generate_204",
			Interval: 300,
			Policy:   "auto",
			Category: "business",
			Icon:     "globe",
		}
		if len(overseasExcludes) > 0 {
			overseasGrp.ExcludeKeywords = append([]string(nil), overseasExcludes...)
		}
		catchAllGrp := StrategyGroup{
			Name:     "🐟 漏网之鱼",
			Type:     "urltest",
			Proxies:  []string{"🌐 国外流量"},
			URL:      "https://www.gstatic.com/generate_204",
			Interval: 300,
			Policy:   "auto",
			Category: "business",
			Icon:     "fish",
		}
		// Keep automatic routes across subscription updates without racing DIRECT against proxies.
		if g := existingMap[overseasGrp.Name]; g.Type == "urltest" || g.Type == "url-test" {
			g.Type, g.Policy, g.Proxies, g.Now = "urltest", "auto", overseasMembers, ""
			overseasGrp = g
		}
		if g := existingMap[catchAllGrp.Name]; g.Type == "urltest" || g.Type == "url-test" {
			g.Type, g.Policy, g.Proxies, g.Now = "urltest", "auto", []string{overseasGrp.Name}, ""
			catchAllGrp = g
		}
		newGroups = append(newGroups, domesticGrp, overseasGrp, catchAllGrp)
		for _, g := range ir.Groups {
			if !g.IsCustom || strings.Contains(g.Name, "??") || strings.Contains(g.Name, "\ufffd") || strings.TrimSpace(g.Name) == "" {
				continue
			}
			hasDynamicCustomInclude := len(g.FilterKeywords) > 0 ||
				strings.TrimSpace(g.FilterRegex) != "" ||
				strings.EqualFold(strings.TrimSpace(g.FilterLogic), "ALL")
			var staticCustomPins []string
			if IsAIOrSensitiveGroupName(g.Name) && !hasDynamicCustomInclude {
				staticCustomPins = resolvePinnedSensitiveMembers(g.Proxies, g.PinnedProxies, g.AutoPrunedProxies)
				if len(staticCustomPins) > 0 {
					g.Proxies = append([]string(nil), staticCustomPins...)
				}
			}
			applyCustomGroupFiltering(&g, enabledProxies, ir.Proxies)
			if IsAIOrSensitiveGroupName(g.Name) {
				if !hasDynamicCustomInclude {
					if len(staticCustomPins) > 0 {
						g.Policy = "strict-sensitive"
						g.PinnedProxies = append([]string(nil), staticCustomPins...)
						g.AutoPrunedProxies = computeAutoPrunedPins(staticCustomPins, g.Proxies)
					} else if g.Policy == "strict-sensitive" || len(g.PinnedProxies) > 0 || len(g.AutoPrunedProxies) > 0 {
						g.Policy = "strict-sensitive"
						g.PinnedProxies = nil
						g.AutoPrunedProxies = nil
					}
				} else {
					g.PinnedProxies = nil
					g.AutoPrunedProxies = nil
				}
			}
			if g.Type == "urltest" || g.Type == "url-test" || g.Type == "loadbalance" || g.Type == "load-balance" {
				g.Now = ""
			}
			found := false
			for _, ng := range newGroups {
				if ng.Name == g.Name {
					found = true
					break
				}
			}
			if !found {
				newGroups = append(newGroups, g)
			}
		}
		normalizeURLTestGroups(newGroups)
		enforceChainCycleAvoidance(ir, newGroups)
		newGroups = SanitizeSensitiveGroupsGraph(newGroups, validConcreteMap)
		fillEmptySensitiveGroupsWithReject(newGroups)
		ir.Groups = newGroups
		return
	}
	regionGroupMembers := make(map[string][]string, len(StandardRegions)*3)
	stdRegionAutoOrFallNames := make(map[string]bool, len(StandardRegions)*2)
	nativeRegionHasNodes := make(map[string]bool, len(StandardRegions)*2)
	// 3. Ensure all Regional Strategy Groups exist (Sorted: 地区自动 -> 地区故转 -> 地区容灾)
	for _, reg := range StandardRegions {
		stdRegionAutoOrFallNames[reg.AutoName] = true
		stdRegionAutoOrFallNames[reg.FallName] = true
		hasNativeNodes := len(regionNodes[reg.ID]) > 0
		if hasNativeNodes {
			nativeRegionHasNodes[reg.AutoName] = true
			nativeRegionHasNodes[reg.FallName] = true
		}
		nodes := regionNodes[reg.ID]
		if len(nodes) == 0 {
			// Multi-active cross-region failover: borrow healthy regional nodes rather than prematurely falling back to DIRECT
			if failoverRegions, ok := RegionalFailoverOrder[reg.ID]; ok {
				for _, fRegID := range failoverRegions {
					if fNodes, fOk := regionNodes[fRegID]; fOk && len(fNodes) > 0 {
						for _, fn := range fNodes {
							if fn != "DIRECT" && !containsString(nodes, fn) {
								nodes = append(nodes, fn)
							}
						}
					}
				}
			}
			if len(nodes) == 0 {
				nodes = []string{"DIRECT"}
			} else {
				SortNodeNamesByHealthAndQuality(nodes, ir.Proxies)
			}
		}
		// (1) 地区自动 (url-test 最优延迟)
		autoExcludes := existingMap[reg.AutoName].ExcludeKeywords
		autoNodes := filterNamesWithExcludeFallback(append([]string(nil), nodes...), autoExcludes, false)
		autoGrp := StrategyGroup{
			Name:                reg.AutoName,
			Type:                "urltest",
			Proxies:             autoNodes,
			Now:                 autoNodes[0],
			URL:                 "https://www.gstatic.com/generate_204",
			Interval:            300,
			Tolerance:           50,
			Category:            "region",
			Region:              reg.ID,
			Policy:              "auto",
			Icon:                reg.Flag,
			ExcludeKeywords:     append([]string(nil), autoExcludes...),
			BorrowedCrossRegion: !hasNativeNodes,
		}
		newGroups = append(newGroups, autoGrp)
		regionGroupMembers[reg.AutoName] = autoGrp.Proxies
		// (2) 地区故转 (fallback 顺位主备)
		fallExcludes := existingMap[reg.FallName].ExcludeKeywords
		fallNodes := filterNamesWithExcludeFallback(append([]string(nil), nodes...), fallExcludes, false)
		fallGrp := StrategyGroup{
			Name:                reg.FallName,
			Type:                "fallback",
			Proxies:             fallNodes,
			Now:                 fallNodes[0],
			URL:                 "https://www.gstatic.com/generate_204",
			Interval:            300,
			Category:            "region",
			Region:              reg.ID,
			Policy:              "fallback",
			Icon:                reg.Flag,
			ExcludeKeywords:     append([]string(nil), fallExcludes...),
			BorrowedCrossRegion: !hasNativeNodes,
		}
		newGroups = append(newGroups, fallGrp)
		regionGroupMembers[reg.FallName] = fallGrp.Proxies
		// (3) 地区容灾 (disaster 跨区多活容灾兜底: 健康节点前置，明确失联/熔断节点下沉至容灾尾端)
		disasterExcludes := existingMap[reg.DisasterName].ExcludeKeywords
		disasterNodes := append([]string{}, nodes...)
		if failoverRegions, ok := RegionalFailoverOrder[reg.ID]; ok {
			for _, fRegID := range failoverRegions {
				if fNodes, fOk := regionNodes[fRegID]; fOk && len(fNodes) > 0 {
					for _, fn := range fNodes {
						if fn != "DIRECT" && !containsString(disasterNodes, fn) {
							disasterNodes = append(disasterNodes, fn)
						}
					}
				}
			}
		}
		disasterNodes = filterNamesWithExcludeFallback(disasterNodes, disasterExcludes, false)
		SortNodeNamesByHealthAndQuality(disasterNodes, ir.Proxies)
		if !containsString(disasterNodes, "DIRECT") {
			disasterNodes = append(disasterNodes, "DIRECT")
		}
		disasterGrp := StrategyGroup{
			Name:            reg.DisasterName,
			Type:            "fallback",
			Proxies:         disasterNodes,
			Now:             disasterNodes[0],
			URL:             "https://www.gstatic.com/generate_204",
			Interval:        180,
			Category:        "region",
			Region:          reg.ID,
			Policy:          "disaster",
			Icon:            reg.Flag,
			ExcludeKeywords: append([]string(nil), disasterExcludes...),
		}
		newGroups = append(newGroups, disasterGrp)
		regionGroupMembers[reg.DisasterName] = disasterGrp.Proxies
	}
	// 4. Ensure Business Routing Groups exist (Order: 地区自动, 地区故转, 地区容灾)
	allRegionalCandidateProxies := make([]string, 0)
	for _, reg := range StandardRegions {
		allRegionalCandidateProxies = append(allRegionalCandidateProxies, reg.AutoName, reg.FallName, reg.DisasterName)
	}
	// Append concrete proxy nodes as well for granular manual override (with quality sorting)
	concreteNodes := make([]string, 0)
	for _, p := range ir.Proxies {
		if p.Type != "direct" && p.Type != "block" && p.Type != "reject" && !isProxyDisabled(&p) {
			if IsInformationalOrInvalidNode(p.Name) {
				continue
			}
			concreteNodes = append(concreteNodes, p.Name)
		}
	}
	SortNodeNamesByHealthAndQuality(concreteNodes, ir.Proxies)
	allRegionalCandidateProxies = append(allRegionalCandidateProxies, concreteNodes...)
	groupContainsUnsafeForSensitive := func(groupName string) bool {
		if strings.HasSuffix(groupName, "容灾") || isDirectStrategyGroup(groupName) {
			return true
		}
		members, ok := regionGroupMembers[groupName]
		if !ok {
			return false
		}
		if len(members) == 0 {
			return true
		}
		for _, m := range members {
			if IsRestrictedForSensitiveGroupNode(m) || !validConcreteMap[m] {
				return true
			}
		}
		return false
	}
	isAIOrSensitiveGroup := IsAIOrSensitiveGroupName
	// Pre-resolve user custom groups so standard business groups (e.g. balanced multi-provider
	// overseas/media/catch-all groups) can safely reference custom provider sub-groups while
	// still enforcing strict full-graph HK/MO/DIRECT exclusion for AI/sensitive business groups.
	resolvedCustomGroups := make([]StrategyGroup, 0)
	customGroupMembers := make(map[string][]string)
	for _, g := range ir.Groups {
		if !g.IsCustom {
			continue
		}
		if strings.Contains(g.Name, "??") || strings.Contains(g.Name, "\ufffd") || strings.TrimSpace(g.Name) == "" {
			continue
		}
		hasDynamicCustomInclude := len(g.FilterKeywords) > 0 ||
			strings.TrimSpace(g.FilterRegex) != "" ||
			strings.EqualFold(strings.TrimSpace(g.FilterLogic), "ALL")
		var staticCustomPins []string
		if isAIOrSensitiveGroup(g.Name) && !hasDynamicCustomInclude {
			staticCustomPins = resolvePinnedSensitiveMembers(g.Proxies, g.PinnedProxies, g.AutoPrunedProxies)
			if len(staticCustomPins) > 0 {
				g.Proxies = append([]string(nil), staticCustomPins...)
			}
		}
		applyCustomGroupFiltering(&g, enabledProxies, ir.Proxies)
		if isAIOrSensitiveGroup(g.Name) {
			filteredProxies := make([]string, 0, len(g.Proxies))
			for _, px := range g.Proxies {
				if px == g.Name || IsRestrictedForSensitiveGroupNode(px) || groupContainsUnsafeForSensitive(px) {
					continue
				}
				if len(staticCustomPins) > 0 && stdRegionAutoOrFallNames[px] && !nativeRegionHasNodes[px] {
					continue
				}
				filteredProxies = append(filteredProxies, px)
			}
			g.Proxies = filteredProxies
			if len(staticCustomPins) > 0 {
				g.Policy = "strict-sensitive"
				g.PinnedProxies = append([]string(nil), staticCustomPins...)
				g.AutoPrunedProxies = computeAutoPrunedPins(staticCustomPins, g.Proxies)
			} else if !hasDynamicCustomInclude && (g.Policy == "strict-sensitive" || len(g.PinnedProxies) > 0 || len(g.AutoPrunedProxies) > 0) {
				g.Policy = "strict-sensitive"
				g.PinnedProxies = nil
				g.AutoPrunedProxies = nil
			} else if hasDynamicCustomInclude {
				g.PinnedProxies = nil
				g.AutoPrunedProxies = nil
			}
			if !containsString(g.Proxies, g.Now) {
				if len(g.Proxies) > 0 {
					g.Now = g.Proxies[0]
				} else {
					g.Now = ""
				}
			}
		}
		if g.Type == "urltest" || g.Type == "url-test" || g.Type == "loadbalance" || g.Type == "load-balance" {
			g.Now = ""
		}
		if _, dup := customGroupMembers[g.Name]; !dup {
			resolvedCustomGroups = append(resolvedCustomGroups, g)
			customGroupMembers[g.Name] = append([]string(nil), g.Proxies...)
		}
	}
	preGraphMap := make(map[string]StrategyGroup, len(newGroups)+len(resolvedCustomGroups)+len(StandardBusinessGroups))
	for _, rg := range newGroups {
		preGraphMap[rg.Name] = rg
	}
	for _, cg := range resolvedCustomGroups {
		preGraphMap[cg.Name] = cg
	}
	for _, bg := range StandardBusinessGroups {
		if isDirectStrategyGroup(bg.Name) {
			preGraphMap[bg.Name] = StrategyGroup{Name: bg.Name, Type: "select", Proxies: []string{"DIRECT"}, Now: "DIRECT"}
		} else if eg, ok := existingMap[bg.Name]; ok {
			preGraphMap[bg.Name] = eg
		}
	}

	stdRegionalGroupNames := make(map[string]bool, len(StandardRegions)*3)
	for _, reg := range StandardRegions {
		stdRegionalGroupNames[reg.AutoName] = true
		stdRegionalGroupNames[reg.FallName] = true
		stdRegionalGroupNames[reg.DisasterName] = true
	}
	ruleTargetedGroupNames := make(map[string]bool)
	for _, r := range ir.Rules {
		if t := strings.TrimSpace(r.Target); t != "" {
			ruleTargetedGroupNames[t] = true
		}
	}
	if ir.UserOverrides != nil {
		for _, fg := range ir.UserOverrides.ForceGroupRules {
			if t := strings.TrimSpace(fg.Group); t != "" {
				ruleTargetedGroupNames[t] = true
			}
		}
	}
	for _, dp := range ir.DevicePolicies {
		if t := strings.TrimSpace(dp.BoundNode); t != "" {
			ruleTargetedGroupNames[t] = true
		}
	}

	preEval := newSensitiveGraphEvaluator(preGraphMap, validConcreteMap)
	strictPreEval := newSensitiveGraphEvaluatorWithPolicy(preGraphMap, validConcreteMap, true)

	for _, bg := range StandardBusinessGroups {
		eg, exists := existingMap[bg.Name]
		if !exists && (bg.Name == "AI" || bg.Name == "Gemini & Antigravity") {
			for _, oldName := range []string{"OpenAI & AI", "OpenAI / Claude", "OpenAI", "ChatGPT"} {
				if legacy, ok := existingMap[oldName]; ok {
					eg = legacy
					exists = true
					break
				}
			}
		}
		candidates := append([]string{}, allRegionalCandidateProxies...)
		bizExcludes := eg.ExcludeKeywords
		// 严格合规隔离与专属优化：AI与敏感服务 (Gemini / Antigravity / OpenAI / Claude / TikTok)
		// 严格禁止中国大陆、中国香港、中国澳门、任何可达 DIRECT/*容灾 的间接路径，以及命中 ExcludeKeywords 的可达叶节点
		if isAIOrSensitiveGroup(bg.Name) {
			aiCandidates := make([]string, 0, len(candidates))
			aiSpecialNodes := make([]string, 0)
			otherNodes := make([]string, 0)
			// Preferred low-latency AI regions (NEVER include *容灾 disaster groups, which contain DIRECT & cross-region HK)
			preferredAIRegions := []string{
				"🇸🇬 新加坡自动", "🇯🇵 日本自动", "🇹🇼 台湾自动", "🇺🇸 美国自动", "🇰🇷 韩国自动",
				"🇸🇬 新加坡故转", "🇯🇵 日本故转", "🇹🇼 台湾故转", "🇺🇸 美国故转",
			}
			safeCandidateSet := make(map[string]bool, len(candidates))
			for _, c := range candidates {
				if IsRestrictedForSensitiveGroupNode(c) || strings.HasSuffix(c, "容灾") || groupContainsUnsafeForSensitive(c) {
					continue
				}
				if _, isRegGrp := regionGroupMembers[c]; isRegGrp {
					if !preEval.isSafe(c, bizExcludes) {
						continue
					}
				} else if !validConcreteMap[c] || (len(bizExcludes) > 0 && MatchesExcludeKeywords(c, bizExcludes)) {
					continue
				}
				safeCandidateSet[c] = true
				cLower := strings.ToLower(c)
				if containsString(preferredAIRegions, c) {
					continue // Added in priority order below
				}
				if strings.Contains(cLower, "ai") || strings.Contains(cLower, "openai") ||
					strings.Contains(cLower, "claude") || strings.Contains(cLower, "chatgpt") ||
					strings.Contains(c, "流媒体") || strings.Contains(cLower, "mpls") {
					aiSpecialNodes = append(aiSpecialNodes, c)
				} else {
					otherNodes = append(otherNodes, c)
				}
			}
			for _, pref := range preferredAIRegions {
				if safeCandidateSet[pref] {
					aiCandidates = append(aiCandidates, pref)
				}
			}
			aiCandidates = append(aiCandidates, aiSpecialNodes...)
			aiCandidates = append(aiCandidates, otherNodes...)
			candidates = aiCandidates
		}
		toDirect := isDirectStrategyGroup(bg.Name)
		if toDirect {
			candidates = append(candidates, "DIRECT")
		}
		if len(bizExcludes) > 0 && !toDirect {
			candidates = filterNamesWithExcludeFallback(candidates, bizExcludes, isAIOrSensitiveGroup(bg.Name))
		}
		bizGrp := StrategyGroup{
			Name:            bg.Name,
			Type:            "urltest",
			Proxies:         candidates,
			URL:             "https://www.gstatic.com/generate_204",
			Interval:        300,
			Policy:          "auto",
			Category:        "business",
			Icon:            bg.Icon,
			IsCustom:        false,
			ExcludeKeywords: append([]string(nil), bizExcludes...),
		}
		if toDirect {
			bizGrp.Type, bizGrp.Now, bizGrp.URL, bizGrp.Interval, bizGrp.Policy = "select", "DIRECT", "", 0, ""
		}
		validCandidateMap := make(map[string]bool, len(candidates)+len(customGroupMembers))
		for _, c := range candidates {
			validCandidateMap[c] = true
		}
		isAI := isAIOrSensitiveGroup(bg.Name)
		for custName := range customGroupMembers {
			if custName == bg.Name {
				continue
			}
			if isAI && !preEval.isSafe(custName, bizExcludes) {
				continue
			}
			validCandidateMap[custName] = true
		}
		if exists {
			if toDirect && eg.Now != "" && containsString(candidates, eg.Now) && !isTagDisabled(eg.Now) && !IsInformationalOrInvalidNode(eg.Now) {
				bizGrp.Now = eg.Now
			} else if !toDirect && (eg.Type == "loadbalance" || eg.Type == "load-balance") {
				// Preserve explicit multi-provider load-balance configuration (round-robin / consistent-hashing)
				// and ordered provider sub-group members across subscription refreshes and temporary regional outages.
				sourceMembers := eg.Proxies
				if isAI {
					sourceMembers = resolvePinnedSensitiveMembers(eg.Proxies, eg.PinnedProxies, eg.AutoPrunedProxies)
				}
				filtered := make([]string, 0, len(sourceMembers))
				seen := make(map[string]bool, len(sourceMembers))
				for _, m := range sourceMembers {
					if m == bg.Name || (eg.Name != "" && m == eg.Name) || m == "DIRECT" || m == "REJECT" || m == "block" || seen[m] {
						continue
					}
					if isTagDisabled(m) || IsInformationalOrInvalidNode(m) || !validCandidateMap[m] {
						continue
					}
					if isAI && !strictPreEval.isSafe(m, bizExcludes) {
						continue
					}
					if len(bizExcludes) > 0 && MatchesExcludeKeywords(m, bizExcludes) {
						continue
					}
					seen[m] = true
					filtered = append(filtered, m)
				}
				bizGrp.Type = "loadbalance"
				bizGrp.Strategy = eg.Strategy
				bizGrp.Now = ""
				bizGrp.Policy = eg.Policy
				if eg.URL != "" {
					bizGrp.URL = eg.URL
				}
				if eg.Interval > 0 {
					bizGrp.Interval = eg.Interval
				}
				if eg.Timeout > 0 {
					bizGrp.Timeout = eg.Timeout
				}
				if eg.Tolerance > 0 {
					bizGrp.Tolerance = eg.Tolerance
				}
				if isAI && bizGrp.Policy == "" {
					bizGrp.Policy = "strict-sensitive"
				}
				if isAI {
					bizGrp.PinnedProxies = append([]string(nil), sourceMembers...)
					bizGrp.AutoPrunedProxies = computeAutoPrunedPins(sourceMembers, filtered)
				}
				if isAI || len(filtered) > 0 {
					// For sensitive loadbalance groups, never silently substitute unconfigured members
					// when all configured pools collapsed to unsafe/DIRECT targets.
					bizGrp.Proxies = filtered
				}
			} else if len(eg.Proxies) > 0 || len(eg.PinnedProxies) > 0 || (isAI && eg.Policy == "strict-sensitive") {
				sourceCheckMembers := resolvePinnedSensitiveMembers(eg.Proxies, eg.PinnedProxies, eg.AutoPrunedProxies)
				if !isAI || (len(eg.PinnedProxies) == 0 && len(sourceCheckMembers) == 0) {
					sourceCheckMembers = eg.Proxies
				}
				hadCustomSubRef := false
				hasNonPlaceholderMember := false
				hasConcreteMemberInExisting := false
				presentDefaultRegions := make(map[string]bool, 5)
				for _, m := range sourceCheckMembers {
					if m == bg.Name || (eg.Name != "" && m == eg.Name) {
						continue
					}
					if _, isCust := customGroupMembers[m]; isCust || nonStdInputGroupNames[m] {
						hadCustomSubRef = true
					} else if !stdRegionalGroupNames[m] && !IsForbiddenSensitiveBuiltin(m) {
						hasConcreteMemberInExisting = true
					}
					if stdRegionalGroupNames[m] {
						presentDefaultRegions[m] = true
					}
					if !IsForbiddenSensitiveBuiltin(m) {
						hasNonPlaceholderMember = true
					}
				}
				hasAllDefaultAIRegions := true
				for _, defReg := range []string{"🇸🇬 新加坡自动", "🇯🇵 日本自动", "🇹🇼 台湾自动", "🇺🇸 美国自动", "🇰🇷 韩国自动"} {
					if !presentDefaultRegions[defReg] {
						hasAllDefaultAIRegions = false
						break
					}
				}
				hadRestrictedRegionOnlyScope := isAI && eg.Policy != "auto" && hasNonPlaceholderMember && !hasAllDefaultAIRegions && !hasConcreteMemberInExisting
				hadRuleTargetedRestrictedScope := isAI && eg.Policy != "auto" && (ruleTargetedGroupNames[bg.Name] || (eg.Name != "" && ruleTargetedGroupNames[eg.Name])) &&
					hasNonPlaceholderMember && !hasAllDefaultAIRegions
				pinnedSensitive := isAI && (eg.Policy == "strict-sensitive" || len(eg.PinnedProxies) > 0 ||
					hadCustomSubRef || hadRestrictedRegionOnlyScope || hadRuleTargetedRestrictedScope)
				if pinnedSensitive {
					// Pinned sensitive group (referencing custom pools, restricted region pins, or marked strict-sensitive):
					// NEVER merge global candidates outside the user's configured member set, and recursively reject any direct
					// or nested subgroup reaching a regional auto/fallback group that currently has 0 native nodes (holding only
					// cross-region borrowed failover nodes), while preserving PinnedProxies across temporary regional outages!
					sourcePins := resolvePinnedSensitiveMembers(eg.Proxies, eg.PinnedProxies, eg.AutoPrunedProxies)
					pinnedCandidates := make(map[string]bool, len(validCandidateMap))
					for k, ok := range validCandidateMap {
						if !ok {
							continue
						}
						if !strictPreEval.isSafe(k, bizExcludes) {
							continue
						}
						pinnedCandidates[k] = true
					}
					onlyConfigured := mergeProxiesFiltered(pinnedCandidates, nil, sourcePins)
					if len(bizExcludes) > 0 && !toDirect {
						onlyConfigured = filterNamesWithExcludeFallback(onlyConfigured, bizExcludes, true)
					}
					bizGrp.Proxies = onlyConfigured
					bizGrp.Policy = "strict-sensitive"
					bizGrp.PinnedProxies = append([]string(nil), sourcePins...)
					bizGrp.AutoPrunedProxies = computeAutoPrunedPins(sourcePins, onlyConfigured)
				} else {
					merged := mergeProxiesFiltered(validCandidateMap, candidates, eg.Proxies)
					if len(bizExcludes) > 0 && !toDirect {
						merged = filterNamesWithExcludeFallback(merged, bizExcludes, isAI)
					}
					bizGrp.Proxies = merged
				}
			}
		}
		newGroups = append(newGroups, bizGrp)
		preGraphMap[bizGrp.Name] = bizGrp
	}
	// 5. Append pre-resolved user custom business groups (deduplicated against standard groups)
	for _, g := range resolvedCustomGroups {
		found := false
		for _, ng := range newGroups {
			if ng.Name == g.Name {
				found = true
				break
			}
		}
		if !found {
			newGroups = append(newGroups, g)
		}
	}
	normalizeURLTestGroups(newGroups)
	enforceChainCycleAvoidance(ir, newGroups)
	newGroups = SanitizeSensitiveGroupsGraph(newGroups, validConcreteMap)
	fillEmptySensitiveGroupsWithReject(newGroups)
	ir.Groups = newGroups
}

// isDirectStrategyGroup reports groups that default to DIRECT and stay manually selectable.
func isDirectStrategyGroup(name string) bool {
	return name == "🎯 国内流量" || name == "Apple 服务"
}

// normalizeURLTestGroups enforces minimum-latency automatic switching for every group except
// direct groups, normalizes load-balance groups, and keeps DIRECT from racing proxy nodes.
func normalizeURLTestGroups(groups []StrategyGroup) {
	for i := range groups {
		g := &groups[i]
		if g.Type == "url-test" {
			g.Type = "urltest"
		} else if g.Type == "load-balance" {
			g.Type = "loadbalance"
		}
		if isDirectStrategyGroup(g.Name) && g.Type == "select" {
			if g.Now == "" {
				g.Now = "DIRECT"
			}
			continue
		}
		if g.Type == "select" {
			g.Type = "urltest"
			if g.Policy == "" {
				g.Policy = "auto"
			}
		}
		if g.Type == "loadbalance" {
			g.Now = ""
			proxies := make([]string, 0, len(g.Proxies))
			for _, member := range g.Proxies {
				if member != "DIRECT" {
					proxies = append(proxies, member)
				}
			}
			if IsAIOrSensitiveGroupName(g.Name) || len(proxies) > 0 {
				g.Proxies = proxies
			}
			continue
		}
		if g.Type != "urltest" {
			continue
		}
		g.Now = ""
		if g.Policy == "" {
			g.Policy = "auto"
		}
		proxies := make([]string, 0, len(g.Proxies))
		for _, member := range g.Proxies {
			if member != "DIRECT" {
				proxies = append(proxies, member)
			}
		}
		if IsAIOrSensitiveGroupName(g.Name) || len(proxies) > 0 {
			g.Proxies = proxies
		}
	}
}

func buildNormalizedNodeDialerMap(ir *ConfigIR) (map[string]string, map[string]bool) {
	nodeDialer := make(map[string]string)
	activeNodes := make(map[string]bool)
	if ir == nil {
		return nodeDialer, activeNodes
	}
	subNameByID := make(map[string]string, len(ir.Subscriptions))
	disabledSubIDs := make(map[string]bool)
	for _, s := range ir.Subscriptions {
		if s.ID != "" && s.Name != "" {
			subNameByID[s.ID] = s.Name
		}
		if !s.Enabled || (s.TotalBytes > 0 && s.UsedBytes >= s.TotalBytes) {
			disabledSubIDs[s.ID] = true
		}
	}
	for _, p := range ir.Proxies {
		if p.Name == "" || p.Disabled || (p.SubID != "" && disabledSubIDs[p.SubID]) {
			continue
		}
		pt := strings.ToLower(strings.TrimSpace(p.Type))
		if pt == "" || pt == "direct" || pt == "block" || pt == "reject" {
			continue
		}
		activeNodes[p.Name] = true
	}
	for _, p := range ir.Proxies {
		if !activeNodes[p.Name] {
			continue
		}
		rawTarget := ExtractProxyDialerTarget(p)
		if rawTarget == "" || IsReservedChainTarget(rawTarget) || rawTarget == p.Name {
			continue
		}
		target := rawTarget
		if p.SubID != "" {
			if sn := strings.TrimSpace(subNameByID[p.SubID]); sn != "" {
				prefixed := fmt.Sprintf("[%s] %s", sn, rawTarget)
				if activeNodes[prefixed] {
					target = prefixed
				}
			}
		}
		if !IsReservedChainTarget(target) && target != p.Name {
			nodeDialer[p.Name] = target
		}
	}
	return nodeDialer, activeNodes
}

func nodeDependsOnTargetGroup(startNode, targetGroup string, nodeDialer map[string]string, groupMembers map[string][]string) bool {
	visited := make(map[string]bool, 16)
	var dfs func(cur string, viaDialer bool) bool
	dfs = func(cur string, viaDialer bool) bool {
		if cur == "" || IsReservedChainTarget(cur) {
			return false
		}
		if viaDialer && cur == targetGroup {
			return true
		}
		key := cur
		if visited[key] {
			return false
		}
		visited[key] = true
		if next, ok := nodeDialer[cur]; ok && next != "" {
			if dfs(next, true) {
				return true
			}
		}
		if members, ok := groupMembers[cur]; ok {
			for _, m := range members {
				if dfs(m, true) {
					return true
				}
			}
		}
		return false
	}
	if firstHop, ok := nodeDialer[startNode]; ok && firstHop != "" {
		visited[startNode] = true
		return dfs(firstHop, true)
	}
	return false
}

// enforceChainCycleAvoidance prevents implicit cross-group cycles by removing any chained landing node
// from groups that it depends on directly or transitively as a dialer/detour hop.
func enforceChainCycleAvoidance(ir *ConfigIR, groups []StrategyGroup) {
	if ir == nil || len(groups) == 0 {
		return
	}
	nodeDialer, activeNodes := buildNormalizedNodeDialerMap(ir)
	if len(nodeDialer) == 0 {
		return
	}

	maxIter := len(groups) + 2
	for iter := 0; iter < maxIter; iter++ {
		changed := false
		groupMembers := make(map[string][]string, len(groups))
		for _, g := range groups {
			groupMembers[g.Name] = g.Proxies
		}
		for i := range groups {
			g := &groups[i]
			filtered := make([]string, 0, len(g.Proxies))
			removedNow := false
			for _, member := range g.Proxies {
				if activeNodes[member] && nodeDependsOnTargetGroup(member, g.Name, nodeDialer, groupMembers) {
					if g.Now == member {
						removedNow = true
					}
					changed = true
					continue
				}
				filtered = append(filtered, member)
			}
			if len(filtered) != len(g.Proxies) {
				if len(filtered) == 0 {
					filtered = []string{"DIRECT"}
				}
				g.Proxies = filtered
				if removedNow || g.Now == "" || !containsString(filtered, g.Now) {
					g.Now = filtered[0]
				}
			}
		}
		if !changed {
			break
		}
	}
}

var (
	aiWordBoundaryRegex = regexp.MustCompile(`(?i)(?:^|[^a-z])ai(?:$|[^a-z])`)
	// restrictedSensitiveRegionRegex matches delimited HK/MO/CN English markers and 2-letter codes
	// without colliding with ordinary words (e.g. Tokyo, Demo, Modern, Monaco, Domain).
	restrictedSensitiveRegionRegex = regexp.MustCompile(
		`(?i)(?:^|[^a-z0-9])(?:hk|hkt|hkbn|hkg|mo)(?:$|[^a-z])|` +
			`(?:^|[^a-z])(?:hong\s*kong|hongkong|macau|macao|china|prc|mainland|beijing|shanghai|shenzhen|guangzhou)(?:$|[^a-z])`,
	)
	// restrictedCNCodeRegex matches delimited "CN" region codes (e.g. CN-01, [CN], CN01, CN20, Node-CN)
	// while excluding overseas China Telecom "CN2" / "CN2 GIA" / "CN2 GT" carrier labels and "CDN".
	restrictedCNCodeRegex     = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])cn(?:$|(?:[^a-z0-9]|0\d|[13-9]\d*|2\d+))`)
	taiwanChinaPrefixReplacer = strings.NewReplacer(
		"中国台湾", "台湾",
		"中國台灣", "台灣",
		"中国台北", "台北",
		"中國台北", "台北",
	)
)

// IsAIOrSensitiveGroupName reports whether a strategy group represents an AI or geo-sensitive service
// (such as AI, AI 专线, OpenAI, Claude, ChatGPT, Gemini & Antigravity, TikTok) without false-positing
// ordinary English words like "Taiwan", "Domain", "Main", or "Failover".
func IsAIOrSensitiveGroupName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "gemini") ||
		strings.Contains(lower, "antigravity") ||
		strings.Contains(lower, "openai") ||
		strings.Contains(lower, "claude") ||
		strings.Contains(lower, "chatgpt") ||
		strings.Contains(lower, "anthropic") ||
		strings.Contains(lower, "tiktok") {
		return true
	}
	return aiWordBoundaryRegex.MatchString(trimmed)
}

// IsForbiddenSensitiveBuiltin reports built-in direct/reject/virtual outbounds that must never be
// reachable from a sensitive strategy group.
func IsForbiddenSensitiveBuiltin(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "BLOCK", "GLOBAL", "DNS-OUT":
		return true
	default:
		return false
	}
}

// IsRestrictedForSensitiveGroupNode reports whether a concrete node or built-in tag is restricted
// (direct, reject/block, HK/MO, CN/domestic, or informational pseudo-node) for sensitive strategy groups.
func IsRestrictedForSensitiveGroupNode(name string) bool {
	if IsForbiddenSensitiveBuiltin(name) || IsInformationalOrInvalidNode(name) || containsHKOrMONodeName(name) {
		return true
	}
	if strings.Contains(name, "🇨🇳") ||
		strings.Contains(name, "国内") || strings.Contains(name, "國內") ||
		strings.Contains(name, "大陆") || strings.Contains(name, "大陸") ||
		strings.Contains(name, "内地") || strings.Contains(name, "內地") ||
		strings.Contains(name, "直连") || strings.Contains(name, "直連") ||
		strings.Contains(name, "回国") || strings.Contains(name, "回國") ||
		strings.Contains(name, "北京") || strings.Contains(name, "上海") ||
		strings.Contains(name, "广州") || strings.Contains(name, "廣州") ||
		strings.Contains(name, "深圳") {
		return true
	}
	cleaned := taiwanChinaPrefixReplacer.Replace(name)
	if strings.Contains(cleaned, "中国") || strings.Contains(cleaned, "中國") {
		return true
	}
	return restrictedSensitiveRegionRegex.MatchString(name) || restrictedCNCodeRegex.MatchString(name)
}

// MatchesExcludeKeywords reports whether name matches any configured case-insensitive exclusion substring.
func MatchesExcludeKeywords(name string, excludes []string) bool {
	if name == "" || len(excludes) == 0 {
		return false
	}
	lower := strings.ToLower(name)
	for _, raw := range excludes {
		kw := strings.ToLower(strings.TrimSpace(raw))
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func filterNamesWithExcludeFallback(names []string, excludes []string, allowEmpty bool) []string {
	if len(excludes) == 0 || len(names) == 0 {
		return names
	}
	filtered := make([]string, 0, len(names))
	for _, n := range names {
		if !MatchesExcludeKeywords(n, excludes) {
			filtered = append(filtered, n)
		}
	}
	if len(filtered) == 0 && !allowEmpty {
		return names
	}
	return filtered
}

func applyCustomGroupFiltering(g *StrategyGroup, enabledProxies, allProxies []ProxyNode) {
	if g == nil {
		return
	}
	hasDynamicInclude := len(g.FilterKeywords) > 0 ||
		strings.TrimSpace(g.FilterRegex) != "" ||
		strings.EqualFold(strings.TrimSpace(g.FilterLogic), "ALL")
	isSens := IsAIOrSensitiveGroupName(g.Name)
	if hasDynamicInclude {
		matchedNodes := FilterNodesByKeywordsWithExclude(enabledProxies, g.FilterKeywords, g.ExcludeKeywords, g.FilterLogic, g.FilterRegex)
		if isSens && len(g.ExcludeKeywords) > 0 {
			// Sensitive groups must never recover excluded restricted nodes via all-excluded fallback.
			strict := make([]string, 0, len(matchedNodes))
			for _, m := range matchedNodes {
				if !MatchesExcludeKeywords(m, g.ExcludeKeywords) {
					strict = append(strict, m)
				}
			}
			matchedNodes = strict
		}
		if len(matchedNodes) > 0 {
			SortNodeNamesByHealthAndQuality(matchedNodes, allProxies)
			g.Proxies = matchedNodes
		} else if isSens {
			g.Proxies = nil
		} else {
			g.Proxies = []string{"DIRECT"}
		}
	} else if len(g.ExcludeKeywords) > 0 && len(g.Proxies) > 0 {
		filtered := make([]string, 0, len(g.Proxies))
		for _, m := range g.Proxies {
			if !MatchesExcludeKeywords(m, g.ExcludeKeywords) {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) > 0 || isSens {
			g.Proxies = filtered
		}
	}
	if len(g.Proxies) == 0 {
		g.Now = ""
	} else if g.Now == "" || !containsString(g.Proxies, g.Now) {
		g.Now = g.Proxies[0]
	}
}

func extractNonPlaceholderSensitiveMembers(members []string) []string {
	if len(members) == 0 {
		return nil
	}
	out := make([]string, 0, len(members))
	seen := make(map[string]bool, len(members))
	for _, raw := range members {
		m := strings.TrimSpace(raw)
		if m == "" || IsForbiddenSensitiveBuiltin(m) || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

// resolvePinnedSensitiveMembers reconciles a sensitive group's active Proxies against its persisted
// PinnedProxies and AutoPrunedProxies so only members recorded in AutoPrunedProxies are auto-restored
// across temporary regional outages, while explicit user edits (including clearing or setting REJECT) apply cleanly.
func resolvePinnedSensitiveMembers(existingProxies, existingPinned, existingAutoPruned []string) []string {
	cur := extractNonPlaceholderSensitiveMembers(existingProxies)
	pinned := extractNonPlaceholderSensitiveMembers(existingPinned)
	if len(pinned) == 0 {
		return cur
	}
	pinnedSet := make(map[string]bool, len(pinned))
	for _, p := range pinned {
		pinnedSet[p] = true
	}
	for _, c := range cur {
		if !pinnedSet[c] {
			// Caller introduced a new member outside existingPinned -> explicit user edit of member list.
			return cur
		}
	}
	curSet := make(map[string]bool, len(cur))
	for _, c := range cur {
		curSet[c] = true
	}
	prunedSet := make(map[string]bool, len(existingAutoPruned))
	for _, p := range existingAutoPruned {
		if t := strings.TrimSpace(p); t != "" {
			prunedSet[t] = true
		}
	}
	reconciled := make([]string, 0, len(pinned))
	for _, p := range pinned {
		if curSet[p] || prunedSet[p] {
			reconciled = append(reconciled, p)
		}
	}
	if len(reconciled) == 0 {
		return nil
	}
	return reconciled
}

func computeAutoPrunedPins(sourcePins, activeMembers []string) []string {
	if len(sourcePins) == 0 {
		return nil
	}
	activeSet := make(map[string]bool, len(activeMembers))
	for _, m := range activeMembers {
		if !IsForbiddenSensitiveBuiltin(m) {
			activeSet[m] = true
		}
	}
	var pruned []string
	for _, p := range sourcePins {
		if !activeSet[p] {
			pruned = append(pruned, p)
		}
	}
	return pruned
}

func classifyValidConcreteNativeRegions(validConcreteNodes map[string]bool) (map[string]string, map[string]bool) {
	stdAutoOrFallRegion := make(map[string]string, len(StandardRegions)*2)
	for _, reg := range StandardRegions {
		stdAutoOrFallRegion[reg.AutoName] = reg.ID
		stdAutoOrFallRegion[reg.FallName] = reg.ID
	}
	regionHasNative := make(map[string]bool, len(StandardRegions))
	for name, ok := range validConcreteNodes {
		if !ok || name == "" || IsInformationalOrInvalidNode(name) {
			continue
		}
		if strings.HasPrefix(name, "[自建]") || strings.Contains(strings.ToLower(name), "自建") {
			regionHasNative["CUSTOM"] = true
			continue
		}
		matched := false
		for _, reg := range StandardRegions {
			if reg.ID == "CUSTOM" || reg.ID == "OTHERS" {
				continue
			}
			if matchRegionDef(reg, name) {
				regionHasNative[reg.ID] = true
				matched = true
				break
			}
		}
		if !matched {
			regionHasNative["OTHERS"] = true
		}
	}
	return stdAutoOrFallRegion, regionHasNative
}

type sensitiveGraphEvaluator struct {
	groupMap              map[string]StrategyGroup
	validConcreteNodes    map[string]bool
	rejectBorrowedRegions bool
	stdAutoOrFallRegion   map[string]string
	regionHasNative       map[string]bool
	statesByExcludeKey    map[string]map[string]uint8 // 0=unvisited, 1=visiting, 2=safe, 3=unsafe
	nodeVisits            int64
}

func newSensitiveGraphEvaluator(groupMap map[string]StrategyGroup, validConcreteNodes map[string]bool) *sensitiveGraphEvaluator {
	return newSensitiveGraphEvaluatorWithPolicy(groupMap, validConcreteNodes, false)
}

func newSensitiveGraphEvaluatorWithPolicy(
	groupMap map[string]StrategyGroup,
	validConcreteNodes map[string]bool,
	rejectBorrowedRegions bool,
) *sensitiveGraphEvaluator {
	var stdMap map[string]string
	var nativeMap map[string]bool
	if rejectBorrowedRegions {
		stdMap, nativeMap = classifyValidConcreteNativeRegions(validConcreteNodes)
	}
	return &sensitiveGraphEvaluator{
		groupMap:              groupMap,
		validConcreteNodes:    validConcreteNodes,
		rejectBorrowedRegions: rejectBorrowedRegions,
		stdAutoOrFallRegion:   stdMap,
		regionHasNative:       nativeMap,
		statesByExcludeKey:    make(map[string]map[string]uint8, 2),
	}
}

func canonicalExcludeKeywordsKey(excludes []string) (string, []string) {
	if len(excludes) == 0 {
		return "", nil
	}
	cleaned := make([]string, 0, len(excludes))
	for _, raw := range excludes {
		kw := strings.ToLower(strings.TrimSpace(raw))
		if kw != "" {
			cleaned = append(cleaned, kw)
		}
	}
	if len(cleaned) == 0 {
		return "", nil
	}
	sort.Strings(cleaned)
	dedup := cleaned[:0]
	for _, kw := range cleaned {
		if len(dedup) == 0 || dedup[len(dedup)-1] != kw {
			dedup = append(dedup, kw)
		}
	}
	return strings.Join(dedup, "\x00"), dedup
}

func (e *sensitiveGraphEvaluator) isSafe(target string, extraExcludes []string) bool {
	key, normExcludes := canonicalExcludeKeywordsKey(extraExcludes)
	states, ok := e.statesByExcludeKey[key]
	if !ok {
		states = make(map[string]uint8, len(e.groupMap)+16)
		e.statesByExcludeKey[key] = states
	}
	var dfs func(cur string) bool
	dfs = func(cur string) bool {
		cur = strings.TrimSpace(cur)
		if cur == "" || IsForbiddenSensitiveBuiltin(cur) || IsInformationalOrInvalidNode(cur) {
			return false
		}
		if len(normExcludes) > 0 && MatchesExcludeKeywords(cur, normExcludes) {
			return false
		}
		switch states[cur] {
		case 2:
			return true
		case 1, 3:
			return false
		}
		e.nodeVisits++
		if grp, isGrp := e.groupMap[cur]; isGrp {
			if grp.Disabled || isDirectStrategyGroup(grp.Name) || strings.HasSuffix(grp.Name, "容灾") || grp.Policy == "disaster" {
				states[cur] = 3
				return false
			}
			if e.rejectBorrowedRegions {
				if grp.BorrowedCrossRegion {
					states[cur] = 3
					return false
				}
				if regID := e.stdAutoOrFallRegion[grp.Name]; regID != "" && !e.regionHasNative[regID] {
					states[cur] = 3
					return false
				}
			}
			if len(grp.Proxies) == 0 {
				states[cur] = 3
				return false
			}
			states[cur] = 1
			for _, member := range grp.Proxies {
				if member == cur || !dfs(member) {
					states[cur] = 3
					return false
				}
			}
			states[cur] = 2
			return true
		}
		safe := e.validConcreteNodes[cur] && !IsRestrictedForSensitiveGroupNode(cur)
		if safe {
			states[cur] = 2
		} else {
			states[cur] = 3
		}
		return safe
	}
	return dfs(target)
}

// IsSensitiveTargetGraphSafe performs a memoized O(V+E) directed-graph traversal from target across all
// strategy groups and validConcreteNodes. It returns true iff target reaches at least one concrete node in
// validConcreteNodes and CANNOT reach any DIRECT/builtin outbound, HK/MO/CN restricted node, disaster/direct
// group, dangling reference, or cycle.
func IsSensitiveTargetGraphSafe(
	target string,
	groupMap map[string]StrategyGroup,
	validConcreteNodes map[string]bool,
) bool {
	return newSensitiveGraphEvaluator(groupMap, validConcreteNodes).isSafe(target, nil)
}

// SanitizeSensitiveGroupsGraphWithStats iteratively prunes any member of any sensitive strategy group that
// can directly or transitively reach DIRECT, HK/MO/CN restricted nodes, leaves matching the group's
// ExcludeKeywords, empty/dangling targets, or cycles, returning the sanitized slice and total graph node visits.
func SanitizeSensitiveGroupsGraphWithStats(groups []StrategyGroup, validConcreteNodes map[string]bool) ([]StrategyGroup, int64) {
	if len(groups) == 0 {
		return groups, 0
	}
	out := make([]StrategyGroup, len(groups))
	for i := range groups {
		out[i] = groups[i]
		out[i].Proxies = append([]string(nil), groups[i].Proxies...)
	}
	var totalVisits int64
	maxPasses := len(out) + 1
	for pass := 0; pass < maxPasses; pass++ {
		groupMap := make(map[string]StrategyGroup, len(out))
		for _, g := range out {
			if g.Name != "" {
				groupMap[g.Name] = g
			}
		}
		eval := newSensitiveGraphEvaluator(groupMap, validConcreteNodes)
		strictEval := newSensitiveGraphEvaluatorWithPolicy(groupMap, validConcreteNodes, true)
		changed := false
		for i := range out {
			if !IsAIOrSensitiveGroupName(out[i].Name) {
				continue
			}
			activeEval := eval
			if out[i].Policy == "strict-sensitive" || len(out[i].PinnedProxies) > 0 {
				activeEval = strictEval
			}
			kept := make([]string, 0, len(out[i].Proxies))
			seen := make(map[string]bool, len(out[i].Proxies))
			for _, m := range out[i].Proxies {
				if m == out[i].Name || seen[m] {
					changed = true
					continue
				}
				if !activeEval.isSafe(m, out[i].ExcludeKeywords) {
					changed = true
					continue
				}
				seen[m] = true
				kept = append(kept, m)
			}
			if len(kept) != len(out[i].Proxies) {
				changed = true
			}
			out[i].Proxies = kept
			if len(out[i].PinnedProxies) > 0 {
				out[i].AutoPrunedProxies = computeAutoPrunedPins(out[i].PinnedProxies, kept)
			}
			if out[i].Now != "" && !containsString(kept, out[i].Now) {
				if len(kept) > 0 && out[i].Type != "urltest" && out[i].Type != "loadbalance" {
					out[i].Now = kept[0]
				} else {
					out[i].Now = ""
				}
			}
		}
		totalVisits += eval.nodeVisits + strictEval.nodeVisits
		if !changed {
			break
		}
	}
	return out, totalVisits
}

// SanitizeSensitiveGroupsGraph iteratively prunes any member of any sensitive strategy group that can
// directly or transitively reach DIRECT, HK/MO/CN restricted nodes, excluded leaves, empty/dangling targets, or cycles.
func SanitizeSensitiveGroupsGraph(groups []StrategyGroup, validConcreteNodes map[string]bool) []StrategyGroup {
	sanitized, _ := SanitizeSensitiveGroupsGraphWithStats(groups, validConcreteNodes)
	return sanitized
}

func fillEmptySensitiveGroupsWithReject(groups []StrategyGroup) {
	for i := range groups {
		if IsAIOrSensitiveGroupName(groups[i].Name) && len(groups[i].Proxies) == 0 {
			groups[i].Proxies = []string{"REJECT"}
			groups[i].Now = ""
		}
	}
}

// VerifyCompiledSensitiveGroupsIsolation asserts that every emitted sensitive group in compiledGroups
// has at least one member and cannot reach DIRECT/reject/HK/MO/CN/dangling/cyclic targets through any hop.
func VerifyCompiledSensitiveGroupsIsolation(compiledGroups map[string][]string, compiledConcreteNodes map[string]bool) error {
	return VerifyCompiledSensitiveGroupsIsolationWithExcludes(compiledGroups, compiledConcreteNodes, nil)
}

// VerifyCompiledSensitiveGroupsIsolationWithExcludes asserts full-graph isolation plus per-group ExcludeKeywords
// across all reachable leaf nodes in O(V+E) time.
func VerifyCompiledSensitiveGroupsIsolationWithExcludes(
	compiledGroups map[string][]string,
	compiledConcreteNodes map[string]bool,
	groupExcludes map[string][]string,
) error {
	groupMap := make(map[string]StrategyGroup, len(compiledGroups))
	for name, members := range compiledGroups {
		groupMap[name] = StrategyGroup{
			Name:            name,
			Proxies:         members,
			ExcludeKeywords: groupExcludes[name],
		}
	}
	eval := newSensitiveGraphEvaluator(groupMap, compiledConcreteNodes)
	for name, members := range compiledGroups {
		if !IsAIOrSensitiveGroupName(name) {
			continue
		}
		if len(members) == 0 {
			return fmt.Errorf("compiled sensitive group %q has empty outbounds", name)
		}
		excludes := groupExcludes[name]
		for _, m := range members {
			if m == name || !eval.isSafe(m, excludes) {
				return fmt.Errorf("compiled sensitive group %q reaches forbidden direct/restricted/excluded/invalid target via %q", name, m)
			}
		}
	}
	return nil
}

// DetectChainCycle reports a descriptive cycle chain if the IR's DialerProxy graph contains any cycle
// across direct node hops or strategy group memberships.
func DetectChainCycle(ir *ConfigIR) (string, bool) {
	if ir == nil {
		return "", false
	}
	nodeDialer, activeNodes := buildNormalizedNodeDialerMap(ir)
	if len(nodeDialer) == 0 {
		return "", false
	}
	groupMembers := make(map[string][]string, len(ir.Groups))
	for _, g := range ir.Groups {
		groupMembers[g.Name] = g.Proxies
	}

	// 0=unvisited, 1=visiting, 2=done
	color := make(map[string]int, len(nodeDialer)+len(groupMembers))
	stack := make([]string, 0, 16)

	var dfs func(u string) (string, bool)
	dfs = func(u string) (string, bool) {
		color[u] = 1
		stack = append(stack, u)
		var nexts []string
		if activeNodes[u] {
			if t := nodeDialer[u]; t != "" {
				nexts = []string{t}
			}
		} else if members, ok := groupMembers[u]; ok {
			nexts = members
		}
		for _, v := range nexts {
			if IsReservedChainTarget(v) {
				continue
			}
			if color[v] == 1 {
				start := 0
				for idx, s := range stack {
					if s == v {
						start = idx
						break
					}
				}
				chain := append(append([]string(nil), stack[start:]...), v)
				return strings.Join(chain, " -> "), true
			}
			if color[v] == 0 {
				if desc, cyclic := dfs(v); cyclic {
					return desc, true
				}
			}
		}
		stack = stack[:len(stack)-1]
		color[u] = 2
		return "", false
	}

	for n := range nodeDialer {
		if color[n] == 0 {
			if desc, cyclic := dfs(n); cyclic {
				return desc, true
			}
		}
	}
	return "", false
}

// GetRegionSummary returns statistics for the 7 geographic regions.
type RegionStat struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Flag          string   `json:"flag"`
	TotalNodes    int      `json:"total_nodes"`
	ActiveNode    string   `json:"active_node"`
	LatencyMs     int      `json:"latency_ms"`
	AutoGroup     string   `json:"auto_group"`
	FallGroup     string   `json:"fall_group"`
	DisasterGroup string   `json:"disaster_group"`
	NodeNames     []string `json:"node_names"`
}

func ExtractRegionStats(ir *ConfigIR) []RegionStat {
	if ir == nil {
		return nil
	}
	SyncAllStrategyGroups(ir)
	stats := make([]RegionStat, 0, len(StandardRegions))
	groupMap := make(map[string]StrategyGroup)
	for _, g := range ir.Groups {
		groupMap[g.Name] = g
	}
	for _, reg := range StandardRegions {
		autoGrp := groupMap[reg.AutoName]
		nodes := make([]string, 0)
		for _, p := range autoGrp.Proxies {
			if p != "DIRECT" && p != "REJECT" {
				nodes = append(nodes, p)
			}
		}
		stat := RegionStat{
			ID:            reg.ID,
			Name:          reg.Name,
			Flag:          reg.Flag,
			TotalNodes:    len(nodes),
			ActiveNode:    autoGrp.Now,
			LatencyMs:     32, // calculated or default
			AutoGroup:     reg.AutoName,
			FallGroup:     reg.FallName,
			DisasterGroup: reg.DisasterName,
			NodeNames:     nodes,
		}
		if stat.ActiveNode == "" && len(nodes) > 0 {
			stat.ActiveNode = nodes[0]
		}
		stats = append(stats, stat)
	}
	return stats
}

func mergeProxiesUnique(base, extra []string) []string {
	seen := make(map[string]bool)
	res := make([]string, 0, len(base)+len(extra))
	for _, item := range base {
		if strings.HasSuffix(item, "容灾") {
			continue
		}
		if !seen[item] {
			seen[item] = true
			res = append(res, item)
		}
	}
	for _, item := range extra {
		if strings.HasSuffix(item, "容灾") {
			continue
		}
		if !seen[item] {
			seen[item] = true
			res = append(res, item)
		}
	}
	return res
}

func mergeProxiesFiltered(validCandidates map[string]bool, base, extra []string) []string {
	seen := make(map[string]bool)
	res := make([]string, 0, len(base)+len(extra))
	for _, item := range base {
		if strings.HasSuffix(item, "容灾") || IsInformationalOrInvalidNode(item) {
			continue
		}
		if !seen[item] {
			seen[item] = true
			res = append(res, item)
		}
	}
	for _, item := range extra {
		if strings.HasSuffix(item, "容灾") || IsInformationalOrInvalidNode(item) {
			continue
		}
		if validCandidates[item] && !seen[item] {
			seen[item] = true
			res = append(res, item)
		}
	}
	return res
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

var (
	// 组合特征伪节点识别正则：对"更新/重置/到期/流量/官方/备用/额度"等高碰撞词必须匹配公告/数值/日期/网址语境，
	// 严禁仅凭孤立汉字或 "|0.1x" 等低倍率标识误杀正常自建与高性价比线路。
	pseudoNodeComboPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:更新|升级).{0,8}(?:客户端|订阅|软件|版本|app)`),
		regexp.MustCompile(`(?i)(?:客户端|软件|版本).{0,6}(?:更新|太旧|过旧|升级)`),
		regexp.MustCompile(`(?i)(?:剩余|已用|可用|本月|重置|套餐|总计|共).{0,6}(?:流量|额度|traffic|balance)`),
		regexp.MustCompile(`(?i)(?:流量|traffic|balance)\s*[:：]\s*(?:\d|未知|不限)`),
		regexp.MustCompile(`(?i)\b(?:traffic|balance)\b.{0,12}\d+(?:\.\d+)?\s*(?:kb|mb|gb|tb|pb|g|t|m)`),
		regexp.MustCompile(`(?i)(?:到期|过期|有效期|重置|续费).{0,10}(?:\d{4}[-/年]\d{1,2}|\d+\s*(?:天|日|小时|个月)|[:：]\s*\S+)`),
		regexp.MustCompile(`(?i)(?:官网|官方|客服|群组|频道|网站|网址|通知|公告|教程|返利)\s*[:：]\s*\S+`),
		regexp.MustCompile(`(?i)(?:官网|官方|网址|网站|群组|频道|客服)\s*(?:https?://|[a-z0-9-]+\.[a-z]{2,})`),
		regexp.MustCompile(`(?i)(?:访问|前往|点击|加入|关注|联系|查看).{0,6}(?:官网|网站|网址|群组|频道|客服|通知|公告|教程)`),
		regexp.MustCompile(`(?i)备用\s*(?:网址|地址|域名|官网|群组)`),
	}
	sgFalsePositiveReplacer = strings.NewReplacer(
		"新西兰", " ",
		"new zealand", " ",
		"更新", " ",
		"最新", " ",
		"创新", " ",
		"刷新", " ",
		"新增", " ",
		"全新", " ",
		"新颖", " ",
	)
)

func matchRegionDef(reg RegionDef, name string) bool {
	if reg.Regex == nil {
		return false
	}
	if reg.ID == "SG" {
		normalized := sgFalsePositiveReplacer.Replace(strings.ToLower(name))
		return reg.Regex.MatchString(normalized)
	}
	return reg.Regex.MatchString(name)
}

func containsHKOrMONodeName(name string) bool {
	if strings.Contains(name, "香港") || strings.Contains(name, "🇭🇰") ||
		strings.Contains(name, "澳门") || strings.Contains(name, "澳門") ||
		strings.Contains(name, "🇲🇴") {
		return true
	}
	return restrictedSensitiveRegionRegex.MatchString(name)
}

var informationalNodeCache sync.Map // node name -> bool; pure predicate, re-evaluated many times per sync

// IsInformationalOrInvalidNode filters out airport notices, traffic balance notices, and expired tags
// using unambiguous phrases and combined contextual features (never false-positing low-multiplier or custom nodes).
func IsInformationalOrInvalidNode(name string) bool {
	if cached, ok := informationalNodeCache.Load(name); ok {
		return cached.(bool)
	}
	result := isInformationalOrInvalidNodeUncached(name)
	informationalNodeCache.Store(name, result)
	return result
}

func isInformationalOrInvalidNodeUncached(name string) bool {
	lower := strings.ToLower(name)
	explicitNotices := []string{
		"剩余流量", "套餐到期", "下次重置", "距离下次重置", "到期时间", "过期时间",
		"订阅地址失效", "请重新复制", "如果只显示此节点", "客户端太旧",
		"更新客户端", "防失联", "重置剩余", "请到网站", "使用教程",
		"expire date", "expiredate", "↓↓", "↑↑", "打开下面",
		"最新网址", "最新地址", "永久官网", "永久域名",
	}
	for _, kw := range explicitNotices {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	for _, pat := range pseudoNodeComboPatterns {
		if pat.MatchString(lower) {
			return true
		}
	}
	return false
}

// IsBrokenDelayStatus reports whether a node probe status represents an explicit outage or loop error.
func IsBrokenDelayStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "timeout", "dns_failed", "conn_refused", "resource_limit", "tls_failed", "conn_reset", "error", "loopback_error", "not_found":
		return true
	default:
		return false
	}
}

// ClassifyProxyHealthTier classifies a node into:
//   - Tier 0: healthy & reachable (preserving 1-3ms LAN/cascade nodes in Tier 0)
//   - Tier 1: STANDBY untested nodes (preserved available before first probe)
//   - Tier 2: explicitly broken / failed / loopback-error nodes (demoted to disaster tail)
func ClassifyProxyHealthTier(p *ProxyNode) (tier int, subTier int) {
	if p == nil {
		return 1, 0
	}
	if IsBrokenDelayStatus(p.DelayStatus) {
		return 2, 0
	}
	if p.Delay > 0 {
		switch strings.ToLower(strings.TrimSpace(p.DelayStatus)) {
		case "", "ok":
			return 0, 0
		case "ok_tcp_fallback", "ok_suspect_low":
			// Keep reachable 1-3ms cascade and TCP-fallback nodes in Tier 0, ordered gently after normal ok probes.
			return 0, 1
		default:
			return 0, 0
		}
	}
	return 1, 0
}

// SortNodeNamesByHealthAndQuality orders outbound targets by health tier, quality score, and delay,
// keeping STANDBY nodes eligible and applying all-dead exemption when every concrete node is down.
func SortNodeNamesByHealthAndQuality(names []string, proxies []ProxyNode) {
	if len(names) <= 1 {
		return
	}
	proxyMap := make(map[string]*ProxyNode, len(proxies))
	for i := range proxies {
		if proxies[i].Name != "" {
			proxyMap[proxies[i].Name] = &proxies[i]
		}
	}
	concreteCount := 0
	brokenConcreteCount := 0
	for _, name := range names {
		if strings.EqualFold(name, "DIRECT") || strings.EqualFold(name, "REJECT") || strings.EqualFold(name, "block") {
			continue
		}
		concreteCount++
		if p, ok := proxyMap[name]; ok {
			t, _ := ClassifyProxyHealthTier(p)
			if t == 2 {
				brokenConcreteCount++
			}
		}
	}
	// All-dead exemption: when every concrete candidate is broken, sort by quality score only and preserve all nodes.
	allBrokenExempt := concreteCount > 0 && brokenConcreteCount == concreteCount
	sort.SliceStable(names, func(i, j int) bool {
		ni, nj := names[i], names[j]
		di := strings.EqualFold(ni, "DIRECT") || strings.EqualFold(ni, "REJECT")
		dj := strings.EqualFold(nj, "DIRECT") || strings.EqualFold(nj, "REJECT")
		if di != dj {
			return !di // keep DIRECT/REJECT at the end of sorted proxy lists
		}
		if !allBrokenExempt {
			ti, sti := ClassifyProxyHealthTier(proxyMap[ni])
			tj, stj := ClassifyProxyHealthTier(proxyMap[nj])
			if ti != tj {
				return ti < tj
			}
			if sti != stj {
				return sti < stj
			}
		}
		qi, qj := getNodeQualityScore(ni), getNodeQualityScore(nj)
		if qi != qj {
			return qi < qj
		}
		pi, pj := proxyMap[ni], proxyMap[nj]
		if pi != nil && pj != nil && pi.Delay > 0 && pj.Delay > 0 && pi.Delay != pj.Delay {
			return pi.Delay < pj.Delay
		}
		return false
	})
}

// SortNodesByQuality prioritizes high-speed, dedicated, low-latency nodes
func SortNodesByQuality(nodes []string) {
	sort.SliceStable(nodes, func(i, j int) bool {
		return getNodeQualityScore(nodes[i]) < getNodeQualityScore(nodes[j])
	})
}

func getNodeQualityScore(name string) int {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "mpls") || strings.Contains(lower, "iplc") || strings.Contains(lower, "专线") {
		return 0
	}
	if strings.Contains(lower, "优化") || strings.Contains(lower, "bgp") || strings.Contains(lower, "cn2") || strings.Contains(lower, "gia") || strings.Contains(lower, "9929") {
		return 1
	}
	if strings.Contains(lower, "reality") || strings.Contains(lower, "vless") || strings.Contains(lower, "trojan") {
		return 2
	}
	if strings.Contains(lower, "hy2") || strings.Contains(lower, "hysteria") || strings.Contains(lower, "tuic") {
		return 3
	}
	if strings.Contains(lower, "原生") || strings.Contains(lower, "直连") {
		return 4
	}
	return 5
}

// FilterNodesByKeywords dynamically filters a proxy node list using comma-separated keywords with OR / AND / ALL logic.
func FilterNodesByKeywords(proxies []ProxyNode, keywords []string, logic string, regexStr string) []string {
	return FilterNodesByKeywordsWithExclude(proxies, keywords, nil, logic, regexStr)
}

// FilterNodesByKeywordsWithExclude filters proxy nodes using inclusion keywords/logic/regex plus optional exclusion keywords.
// When exclusion keywords remove all otherwise-matched candidates, an all-excluded exemption falls back to the pre-exclusion matches
// to prevent empty strategy groups and traffic outages.
func FilterNodesByKeywordsWithExclude(proxies []ProxyNode, keywords, excludeKeywords []string, logic string, regexStr string) []string {
	if len(proxies) == 0 {
		return nil
	}
	cleanKws := make([]string, 0, len(keywords))
	for _, kw := range keywords {
		kw = strings.TrimSpace(kw)
		if kw != "" {
			cleanKws = append(cleanKws, strings.ToLower(kw))
		}
	}
	cleanExcludes := make([]string, 0, len(excludeKeywords))
	for _, ex := range excludeKeywords {
		ex = strings.TrimSpace(ex)
		if ex != "" {
			cleanExcludes = append(cleanExcludes, strings.ToLower(ex))
		}
	}
	logic = strings.ToUpper(strings.TrimSpace(logic))
	if logic != "AND" && logic != "ALL" {
		logic = "OR"
	}
	if len(cleanKws) == 0 && strings.TrimSpace(regexStr) == "" && logic != "ALL" {
		return nil
	}
	var compiledRegex *regexp.Regexp
	if strings.TrimSpace(regexStr) != "" {
		compiledRegex, _ = regexp.Compile(strings.TrimSpace(regexStr))
	}
	baseMatched := make([]string, 0)
	seen := make(map[string]bool)
	for _, p := range proxies {
		pType := strings.ToLower(p.Type)
		if pType == "direct" || pType == "block" || pType == "reject" || p.Name == "" {
			continue
		}
		if IsInformationalOrInvalidNode(p.Name) {
			continue
		}
		lowerName := strings.ToLower(p.Name)
		matched := false
		if logic == "ALL" {
			matched = true
		} else if len(cleanKws) > 0 {
			if logic == "AND" {
				matched = true
				for _, kw := range cleanKws {
					if !strings.Contains(lowerName, kw) {
						matched = false
						break
					}
				}
			} else { // "OR"
				for _, kw := range cleanKws {
					if strings.Contains(lowerName, kw) {
						matched = true
						break
					}
				}
			}
		} else {
			matched = true
		}
		if matched && compiledRegex != nil {
			if !compiledRegex.MatchString(p.Name) {
				matched = false
			}
		}
		if matched && !seen[p.Name] {
			seen[p.Name] = true
			baseMatched = append(baseMatched, p.Name)
		}
	}
	if len(cleanExcludes) == 0 || len(baseMatched) == 0 {
		return baseMatched
	}
	filtered := make([]string, 0, len(baseMatched))
	for _, name := range baseMatched {
		lowerName := strings.ToLower(name)
		excluded := false
		for _, ex := range cleanExcludes {
			if strings.Contains(lowerName, ex) {
				excluded = true
				break
			}
		}
		if !excluded {
			filtered = append(filtered, name)
		}
	}
	// All-excluded safety exemption: never return an empty list if baseMatched had valid candidates.
	if len(filtered) == 0 {
		return baseMatched
	}
	return filtered
}
