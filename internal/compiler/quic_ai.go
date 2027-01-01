package compiler

import (
	"strings"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// InjectQUICDegradationRule 在双擎路由表最前端插入海外 UDP 443 拒绝规则，触发浏览器 0ms 回退 TCP HTTP/2
func InjectQUICDegradationRule(
	disableQUIC bool,
	mihomoRules []string,
	singBoxRules []map[string]any,
) ([]string, []map[string]any) {
	if !disableQUIC {
		return mihomoRules, singBoxRules
	}
	// Mihomo: 拦截非直连的 UDP 443 流量并发送 ICMP 拒绝
	mihomoQUICRule := "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
	mihomoOut := append([]string{mihomoQUICRule}, mihomoRules...)
	// sing-box v1.14+: 使用 method "default" 发送 ICMP Port Unreachable，严禁使用 drop 以免浏览器干等超时
	sbQUICRule := map[string]any{
		"network": []string{"udp"},
		"port":    []int{443},
		"action":  "reject",
		"method":  "default",
	}
	sbOut := append([]map[string]any{sbQUICRule}, singBoxRules...)
	return mihomoOut, sbOut
}

// SelectAICompliantNodes 提取美、日、新、台、韩、英等合规节点，并严格隔离国内/香港/澳门
func SelectAICompliantNodes(validNodes []string) []string {
	var out []string
	for _, n := range validNodes {
		if schema.IsRestrictedForSensitiveGroupNode(n) {
			continue
		}
		lower := strings.ToLower(n)
		if strings.Contains(n, "美") || strings.Contains(lower, "us") ||
			strings.Contains(n, "日") || strings.Contains(lower, "jp") ||
			strings.Contains(n, "新") || strings.Contains(lower, "sg") ||
			strings.Contains(n, "台") || strings.Contains(lower, "tw") ||
			strings.Contains(n, "韩") || strings.Contains(lower, "kr") ||
			strings.Contains(n, "英") || strings.Contains(lower, "uk") || strings.Contains(lower, "gb") {
			out = append(out, n)
		}
	}
	return out
}

// UpsertAICompliantGroup 自动提炼合规节点，幂等注入或补全「AI 专线」策略组。
// 成员仍有效的 AI 组（AI 专线 / OpenAI / AI）原样保留，绝不被自动候选节点覆盖；
// 成员全部失效（如订阅节点改名）的组按空组补全，避免 ReconcilePolicyGroups 把它清成 DIRECT。
func UpsertAICompliantGroup(groups []schema.StrategyGroup, validNodes []string) []schema.StrategyGroup {
	const aiGroupName = "AI 专线"
	live := make(map[string]bool, len(validNodes)+len(groups)+8)
	for _, n := range validNodes {
		live[n] = true
	}
	for i := range groups {
		live[groups[i].Name] = true
	}
	for _, b := range []string{"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "direct", "block"} {
		live[b] = true
	}
	hasLiveMember := func(g schema.StrategyGroup) bool {
		for _, m := range g.Proxies {
			if !live[m] {
				continue
			}
			if len(g.ExcludeKeywords) > 0 && schema.MatchesExcludeKeywords(m, g.ExcludeKeywords) {
				continue
			}
			return true
		}
		return false
	}
	emptyIdx := -1
	for i := range groups {
		if groups[i].Name != aiGroupName && groups[i].Name != "OpenAI" && groups[i].Name != "AI" {
			continue
		}
		if hasLiveMember(groups[i]) {
			return groups // 用户已有有效成员：保留用户选择
		}
		if emptyIdx < 0 {
			emptyIdx = i // 记住第一个空 AI 组，仅补全它
		}
	}
	aiNodes := SelectAICompliantNodes(validNodes)
	if len(aiNodes) == 0 {
		return groups
	}
	if emptyIdx >= 0 {
		if len(groups[emptyIdx].ExcludeKeywords) > 0 {
			filtered := make([]string, 0, len(aiNodes))
			for _, n := range aiNodes {
				if !schema.MatchesExcludeKeywords(n, groups[emptyIdx].ExcludeKeywords) {
					filtered = append(filtered, n)
				}
			}
			aiNodes = filtered
		}
		groups[emptyIdx].Proxies = aiNodes
		return groups
	}
	aiGroup := schema.StrategyGroup{
		Name:    aiGroupName,
		Type:    "urltest",
		Policy:  "auto",
		Proxies: aiNodes,
	}
	return append([]schema.StrategyGroup{aiGroup}, groups...)
}

// MatchAIGroupName 探查目标策略组集合中存在的 AI 出站组名称，支持 "AI 专线"、"AI"、"OpenAI"。
// 优先返回仍有有效成员的组：被净化为 ["DIRECT"] 的空壳组不得劫持 AI 路由。
func MatchAIGroupName(groups []schema.StrategyGroup, memberValid func(string) bool) string {
	fallback := ""
	for _, cand := range []string{"AI 专线", "AI", "OpenAI"} {
		for i := range groups {
			if groups[i].Disabled || groups[i].Name != cand {
				continue
			}
			if fallback == "" {
				fallback = cand
			}
			if hasUsableAIMember(groups[i].Proxies, memberValid) {
				return cand
			}
		}
	}
	return fallback
}

// hasUsableAIMember reports whether the group still routes somewhere real (not a builtin
// fallback that ReconcilePolicyGroups injects into an emptied group).
func hasUsableAIMember(members []string, valid func(string) bool) bool {
	for _, m := range members {
		switch m {
		case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "direct", "block":
			continue
		}
		if valid(m) {
			return true
		}
	}
	return false
}
