package compiler

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestInjectQUICDegradationRule(t *testing.T) {
	mihomoBase := []string{"MATCH,DIRECT"}
	sbBase := []map[string]any{{"action": "route", "outbound": "direct"}}

	// When disabled
	mOut, sbOut := InjectQUICDegradationRule(false, mihomoBase, sbBase)
	if len(mOut) != 1 || len(sbOut) != 1 {
		t.Fatalf("Expected unchanged rules when disabled")
	}

	// When enabled
	mOut, sbOut = InjectQUICDegradationRule(true, mihomoBase, sbBase)
	if len(mOut) != 2 || mOut[0] != "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" {
		t.Errorf("Unexpected Mihomo QUIC rule: %v", mOut)
	}
	if len(sbOut) != 2 || sbOut[0]["action"] != "reject" || sbOut[0]["method"] != "default" {
		t.Errorf("Unexpected sing-box QUIC rule: %v", sbOut)
	}
}

func TestSelectAICompliantNodes(t *testing.T) {
	input := []string{
		"HK-01-香港专线",
		"US-01-美国BGP",
		"JP-Tokyo-原生",
		"SG-Singapore-01",
		"MO-Macau-01",
		"CN-Bypass-直连",
		"UK-London-01",
	}

	compliant := SelectAICompliantNodes(input)
	for _, n := range compliant {
		if n == "HK-01-香港专线" || n == "MO-Macau-01" || n == "CN-Bypass-直连" {
			t.Fatalf("Restricted node found in AI pool: %s", n)
		}
	}
	if len(compliant) != 4 {
		t.Fatalf("Expected 4 compliant nodes (US, JP, SG, UK), got: %d (%v)", len(compliant), compliant)
	}
}

func TestUpsertAICompliantGroup(t *testing.T) {
	candidates := []string{"US-01-美国", "JP-01-日本", "SG-01-新加坡", "HK-01-香港"}
	wantCandidates := []string{"US-01-美国", "JP-01-日本", "SG-01-新加坡"}

	// 1. 用户已有非空 AI 组（任意别名）：原样保留，不被候选人覆盖
	for _, alias := range []string{"AI 专线", "OpenAI", "AI"} {
		userProxies := make([]string, 13)
		for i := range userProxies {
			userProxies[i] = fmt.Sprintf("user-node-%02d", i)
		}
		groups := []schema.StrategyGroup{
			{Name: alias, Type: "select", Proxies: append([]string(nil), userProxies...)},
		}

		got := UpsertAICompliantGroup(groups, candidates)
		if len(got) != 1 {
			t.Fatalf("%s: expected 1 group, got %d (%+v)", alias, len(got), got)
		}
		if !slices.Equal(got[0].Proxies, userProxies) {
			t.Errorf("%s: user group was overwritten: %v", alias, got[0].Proxies)
		}
	}

	// 2. 存在的空 AI 组：补全为合规候选人
	groups := []schema.StrategyGroup{
		{Name: "PROXY", Type: "select", Proxies: []string{"US-01-美国"}},
		{Name: "OpenAI", Type: "select"},
	}
	got := UpsertAICompliantGroup(groups, candidates)
	if len(got) != 2 || got[1].Name != "OpenAI" {
		t.Fatalf("empty AI group: unexpected groups %+v", got)
	}
	if !slices.Equal(got[1].Proxies, wantCandidates) {
		t.Errorf("empty AI group not filled with compliant nodes: %v", got[1].Proxies)
	}

	// 3. 无 AI 组：注入 AI 专线，且仅含合规节点
	got = UpsertAICompliantGroup(
		[]schema.StrategyGroup{{Name: "PROXY", Type: "select", Proxies: []string{"US-01-美国"}}},
		candidates,
	)
	if len(got) != 2 || got[0].Name != "AI 专线" || got[0].Type != "urltest" {
		t.Fatalf("expected injected AI 专线 group at index 0, got %+v", got)
	}
	if !slices.Equal(got[0].Proxies, wantCandidates) {
		t.Errorf("unexpected AI 专线 nodes: %v", got[0].Proxies)
	}

	// 4. 候选人全被过滤（仅港/澳/直连）：不注入
	restricted := []string{"HK-01-香港", "MO-01-澳门", "CN-Bypass-直连"}
	got = UpsertAICompliantGroup([]schema.StrategyGroup{{Name: "PROXY"}}, restricted)
	if len(got) != 1 || got[0].Name != "PROXY" {
		t.Errorf("expected no AI group injection when no compliant candidate, got %+v", got)
	}

	// 4b. 空 AI 组 + 无候选人：保持空池，不写入空组
	got = UpsertAICompliantGroup([]schema.StrategyGroup{{Name: "AI", Type: "select"}}, restricted)
	if len(got[0].Proxies) != 0 {
		t.Errorf("empty AI group must stay empty without candidates, got %v", got[0].Proxies)
	}

	// 5. 幂等：重复调用结果不变
	first := UpsertAICompliantGroup([]schema.StrategyGroup{{Name: "OpenAI", Type: "select"}}, candidates)
	second := UpsertAICompliantGroup(first, candidates)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("not idempotent: first=%+v second=%+v", first, second)
	}
}

func TestAIRulesTargetAlignment(t *testing.T) {
	// Scenario 1: Fresh config without existing AI group -> dynamically creates "AI 专线" and targets it
	irFresh := schema.NewDefaultIR()
	irFresh.Groups = nil // clear predefined groups
	irFresh.Proxies = []schema.ProxyNode{
		{Name: "US-01-美国", Type: "ss", Server: "1.1.1.1", Port: 8388, Cipher: "aes-128-gcm", Password: "pwd"},
		{Name: "HK-01-香港", Type: "ss", Server: "2.2.2.2", Port: 8388, Cipher: "aes-128-gcm", Password: "pwd"},
	}

	mBytes, err := BuildMihomo(irFresh)
	if err != nil {
		t.Fatalf("BuildMihomo failed: %v", err)
	}
	mStr := string(mBytes)
	if !strings.Contains(mStr, "name: AI 专线") {
		t.Errorf("Mihomo expected group 'AI 专线' generated")
	}
	if !strings.Contains(mStr, "DOMAIN-SUFFIX,openai.com,AI 专线") {
		t.Errorf("Mihomo expected AI rule targeting 'AI 专线'")
	}

	sbBytes, err := BuildSingBox(irFresh)
	if err != nil {
		t.Fatalf("BuildSingBox failed: %v", err)
	}
	sbStr := string(sbBytes)
	if !strings.Contains(sbStr, `"tag": "AI 专线"`) {
		t.Errorf("sing-box expected group 'AI 专线' generated")
	}
	if !strings.Contains(sbStr, `"outbound": "AI 专线"`) {
		t.Errorf("sing-box expected route rule targeting 'AI 专线'")
	}

	// Scenario 2: Config with existing "AI" group -> keeps user members and targets "AI"
	irExisting := schema.NewDefaultIR()
	irExisting.Proxies = []schema.ProxyNode{
		{Name: "US-02-美国专线", Type: "ss", Server: "3.3.3.3", Port: 8388, Cipher: "aes-128-gcm", Password: "pwd"},
	}
	mBytes2, err := BuildMihomo(irExisting)
	if err != nil {
		t.Fatalf("BuildMihomo with existing AI failed: %v", err)
	}
	if !strings.Contains(string(mBytes2), "DOMAIN-SUFFIX,openai.com,AI") {
		t.Errorf("Mihomo expected AI rule targeting existing group 'AI'")
	}
}
