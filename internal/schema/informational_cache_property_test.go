package schema

import (
	"testing"
	"testing/quick"
)

// 属性：伪节点识别加入缓存后，对任意节点名称都必须与无缓存语义完全一致且幂等，
// 缓存不能改变或污染判定结果。
func TestPropertyInformationalNodeCacheMatchesUncached(t *testing.T) {
	parts := []string{
		"香港", "新加坡", "更新客户端", "剩余流量 10GB", "flow", "0.1x", "自建", "节点",
		"到期时间 2026-01-01", "traffic: 1.5GB", "", "🇭🇰", "IPLC", "AI", "官网 https://example.com",
	}
	check := func(seed int64, suffix string) bool {
		u := uint64(seed)
		name := parts[u%uint64(len(parts))] + parts[(u/7)%uint64(len(parts))] + "-" + suffix
		got := IsInformationalOrInvalidNode(name)
		want := isInformationalOrInvalidNodeUncached(name)
		if got != want {
			return false
		}
		return IsInformationalOrInvalidNode(name) == got
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatal(err)
	}
}
