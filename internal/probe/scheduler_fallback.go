package probe

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func (s *EWMAScheduler) fallbackGroups(proxies map[string]clashProxyItem) map[string]bool {
	groups := make(map[string]bool)
	if s.cfg.FallbackGroups != nil {
		for _, name := range s.cfg.FallbackGroups() {
			// Only selectors explicitly emitted for the active sing-box IR are controlled here.
			if item, ok := proxies[name]; ok && strings.EqualFold(item.Type, "Selector") {
				groups[name] = true
			}
		}
	}
	return groups
}

type fallbackProbeResult struct {
	delayMs int
	healthy bool
}

// runFallbackCycle repairs nested groups before probing their parents' actual selected paths.
func (s *EWMAScheduler) runFallbackCycle(ctx context.Context, proxies map[string]clashProxyItem) map[string]fallbackProbeResult {
	results := make(map[string]fallbackProbeResult)
	groups := s.fallbackGroups(proxies)
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	visited := make(map[string]uint8)
	stopped := func() bool {
		return ctx.Err() != nil || time.Now().UnixNano() < s.pausedUntil.Load() ||
			(s.cfg.ReadinessCheck != nil && !s.cfg.ReadinessCheck())
	}
	var visit func(string) bool
	visit = func(name string) bool {
		if stopped() {
			return false
		}
		if visited[name] != 0 {
			return visited[name] == 2
		}
		visited[name] = 1
		group := proxies[name]
		for _, child := range group.All {
			if isPolicyGroupType(proxies[child].Type) && !visit(child) {
				visited[name] = 3
				return false
			}
		}
		visited[name] = 2
		if !groups[name] {
			return true
		}
		for _, candidate := range group.All {
			if stopped() {
				return false
			}
			if _, exists := proxies[candidate]; !exists || candidate == name {
				continue
			}
			// Probe the child group itself so health describes its selected route, not an unused leaf.
			result, sampled := results[candidate]
			if !sampled {
				result.delayMs, result.healthy = s.probeNodeDelay(ctx, candidate)
				results[candidate] = result
			}
			if !result.healthy {
				continue
			}
			if candidate == group.Now {
				return true
			}
			if stopped() || !s.fallbackGroups(proxies)[name] {
				return false
			}
			if err := s.switchClashGroup(ctx, name, candidate); err != nil {
				s.logErrorThrottled(fmt.Sprintf("主备切换策略组 [%s -> %s] 失败", name, candidate), err)
				return true
			}
			s.recordSwitch(name, group.Now, candidate, "按配置优先级选择首个健康线路", false, true)
			group.Now = candidate
			proxies[name] = group
			return true
		}
		return true // All candidates failed: retain the selected path without inventing a healthy backup.
	}
	for _, name := range names {
		visit(name)
	}
	return results
}
