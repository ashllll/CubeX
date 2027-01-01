package compiler

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

var (
	propAINodes = []string{
		"US-美东 01", "JP-东京 02", "SG-新加坡 03", "TW-台北 04",
		"KR-首尔 05", "UK-伦敦 06", "HK-香港 07", "MO-澳门 08",
		"国内-中转 09", "ghost-deleted-01", "ghost-deleted-02",
	}
	propAIAliases  = []string{"AI 专线", "AI", "OpenAI"}
	propAIBuiltins = []string{"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "direct", "block"}
)

func TestPropertyOrcaAIRoutingBeforeIP(t *testing.T) {
	store := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", store)
	rules := filepath.Join(store, "etc", "rules")
	if err := os.MkdirAll(rules, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "cn_ip.mrs"), make([]byte, 256), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "telegram_ip.mrs"), make([]byte, 256), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "geosite-cn.srs"), make([]byte, 128), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "telegram_ip.srs"), make([]byte, 128), 0644); err != nil {
		t.Fatal(err)
	}
	// 不论 AI 组名和已有自定义规则，Orca 都应像 Codex 一样在 IP 判定前命中。
	check := func(seed uint8, custom bool) bool {
		target := propAIAliases[int(seed)%len(propAIAliases)]
		ir := schema.NewDefaultIR()
		ir.Proxies = []schema.ProxyNode{{Name: "US-01-美国", Type: "ss", Server: "1.1.1.1", Port: 8388, Cipher: "aes-128-gcm", Password: "pwd"}}
		ir.Groups = []schema.StrategyGroup{
			{Name: target, Type: "select", Proxies: []string{ir.Proxies[0].Name}},
			{Name: "Telegram", Type: "select", Proxies: []string{ir.Proxies[0].Name}},
		}
		domains := []string{"onorca.dev", "orca.dev"}
		if custom {
			for _, d := range domains {
				ir.Rules = append(ir.Rules, schema.Rule{Type: "domain_suffix", Value: d, Target: target})
			}
		}
		m, err := BuildMihomo(ir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ipSet := range []string{"telegram_ip_mrs", "cn_ip"} {
			beforeIP, _, found := strings.Cut(string(m), "RULE-SET,"+ipSet+",")
			if !found {
				t.Fatalf("missing IP rule set %s", ipSet)
			}
			for _, d := range domains {
				if !strings.Contains(beforeIP, "DOMAIN-SUFFIX,"+d+","+target+"\n") {
					t.Logf("Mihomo missing %s -> %s before %s", d, target, ipSet)
					return false
				}
			}
		}
		b, err := BuildSingBox(ir)
		if err != nil {
			t.Fatal(err)
		}
		var sb struct {
			DNS, Route struct {
				Rules []struct {
					Suffixes         []string `json:"domain_suffix"`
					RuleSets         []string `json:"rule_set"`
					Server, Outbound string
				}
			}
		}
		if err := json.Unmarshal(b, &sb); err != nil {
			t.Fatal(err)
		}
		var dns bool
		for _, r := range sb.DNS.Rules {
			if slices.Contains(r.Suffixes, "chatgpt.com") && slices.Contains(r.Suffixes, domains[0]) && slices.Contains(r.Suffixes, domains[1]) {
				dns = dns || r.Server == "dns-fakeip"
			}
		}
		routeIndex, telegramIPRuleIndex, domesticRuleIndex := -1, -1, -1
		for i, r := range sb.Route.Rules {
			if slices.Contains(r.Suffixes, domains[0]) && slices.Contains(r.Suffixes, domains[1]) && r.Outbound == target {
				routeIndex = i
			}
			if slices.Contains(r.RuleSets, "telegram_ip-srs") {
				telegramIPRuleIndex = i
			}
			if slices.Contains(r.RuleSets, "geosite-cn") {
				domesticRuleIndex = i
			}
		}
		return dns && routeIndex >= 0 && telegramIPRuleIndex >= 0 && domesticRuleIndex >= 0 && routeIndex < telegramIPRuleIndex && routeIndex < domesticRuleIndex
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 16, Rand: rand.New(rand.NewSource(1))}); err != nil {
		t.Fatal(err)
	}

	ir := schema.NewDefaultIR()
	ir.Proxies = []schema.ProxyNode{{Name: "CN-01-中国", Type: "ss", Server: "1.1.1.1", Port: 8388, Cipher: "aes-128-gcm", Password: "pwd"}}
	ir.Groups = []schema.StrategyGroup{{Name: "🚀 国外", Type: "select", Proxies: []string{ir.Proxies[0].Name}}}
	b, err := BuildSingBox(ir)
	if err != nil {
		t.Fatal(err)
	}
	var sb struct {
		Route struct {
			Rules []struct {
				Suffixes []string `json:"domain_suffix"`
				Outbound string   `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(b, &sb); err != nil {
		t.Fatal(err)
	}
	for _, r := range sb.Route.Rules {
		if slices.Contains(r.Suffixes, "onorca.dev") && slices.Contains(r.Suffixes, "orca.dev") {
			if r.Outbound != "🚀 国外" {
				t.Fatalf("Orca fallback outbound = %q, want %q", r.Outbound, "🚀 国外")
			}
			return
		}
	}
	t.Fatal("Sing-box missing Orca route when no AI group exists")
}

func propAIBuiltinSet() map[string]bool {
	m := make(map[string]bool, len(propAIBuiltins))
	for _, b := range propAIBuiltins {
		m[b] = true
	}
	return m
}

// propAICase 由 seed 构造任意「有效节点池 + 策略组集合」，覆盖空组、失效成员、内置成员与合规/受限节点。
func propAICase(seed int64) ([]string, []schema.StrategyGroup) {
	r := rand.New(rand.NewSource(seed))
	var valid []string
	for _, n := range propAINodes {
		if r.Intn(2) == 0 {
			valid = append(valid, n)
		}
	}
	groups := make([]schema.StrategyGroup, 0, 4)
	for i := 0; i < r.Intn(4); i++ {
		g := schema.StrategyGroup{Name: propAIAliases[r.Intn(len(propAIAliases))], Type: "select"}
		for j := 0; j < r.Intn(4); j++ {
			pool := append(append([]string{}, valid...), propAIBuiltins...)
			pool = append(pool, "ghost-deleted-01", "ghost-deleted-02")
			g.Proxies = append(g.Proxies, pool[r.Intn(len(pool))])
		}
		groups = append(groups, g)
	}
	return valid, groups
}

func propAIClone(groups []schema.StrategyGroup) []schema.StrategyGroup {
	out := make([]schema.StrategyGroup, len(groups))
	copy(out, groups)
	for i := range out {
		out[i].Proxies = append([]string(nil), groups[i].Proxies...)
	}
	return out
}

func propAIIsAI(name string) bool {
	for _, ai := range propAIAliases {
		if name == ai {
			return true
		}
	}
	return false
}

// 属性 1：Upsert 只补全没有存活成员的 AI 组 —— 有存活成员的用户组原样保留，失效/空组用合规节点补全，
// 受限节点永不注入，重复调用幂等。
func TestPropertyUpsertAICompliantGroup(t *testing.T) {
	builtins := propAIBuiltinSet()
	check := func(seed int64) bool {
		valid, generated := propAICase(seed)
		input := propAIClone(generated)
		got := UpsertAICompliantGroup(input, valid)
		candidates := SelectAICompliantNodes(valid)

		live := make(map[string]bool, len(valid)+len(generated)+len(builtins))
		for _, n := range valid {
			live[n] = true
		}
		for _, g := range generated {
			live[g.Name] = true
		}
		for b := range builtins {
			live[b] = true
		}

		aiHasLive, firstAI := false, -1
		for i, g := range generated {
			if !propAIIsAI(g.Name) {
				continue
			}
			if firstAI < 0 {
				firstAI = i
			}
			for _, m := range g.Proxies {
				if live[m] {
					aiHasLive = true
				}
			}
		}

		switch {
		case aiHasLive:
			if !reflect.DeepEqual(got, generated) {
				return false
			}
		case len(candidates) == 0:
			if !reflect.DeepEqual(got, generated) {
				return false
			}
		case firstAI >= 0:
			want := propAIClone(generated)
			want[firstAI].Proxies = append([]string(nil), candidates...)
			if !reflect.DeepEqual(got, want) {
				return false
			}
		default:
			if len(got) != len(generated)+1 || got[0].Name != "AI 专线" || got[0].Type != "urltest" {
				return false
			}
			if !slices.Equal(got[0].Proxies, candidates) || !reflect.DeepEqual(got[1:], generated) {
				return false
			}
		}

		for _, c := range candidates {
			low := strings.ToLower(c)
			for _, banned := range []string{"hk", "香港", "macau", "澳门", "直连", "国内", "china"} {
				if strings.Contains(low, banned) {
					return false
				}
			}
		}
		return reflect.DeepEqual(UpsertAICompliantGroup(propAIClone(got), valid), got)
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatal(err)
	}
}

// 属性 2：Match 必须选「仍有可用成员」的最高优先级 AI 组，只有全部为空壳时才回退第一个存在的组；
// 无 AI 组返回空。空壳 ["DIRECT"] 永不得压过有真实节点的组。
func TestPropertyMatchAIGroupNamePrefersUsable(t *testing.T) {
	builtins := propAIBuiltinSet()
	order := propAIAliases // 优先级 AI 专线 > AI > OpenAI，与实现契约一致
	check := func(seed int64) bool {
		valid, generated := propAICase(seed)
		validSet := make(map[string]bool, len(valid))
		for _, n := range valid {
			validSet[n] = true
		}
		memberValid := func(name string) bool { return builtins[name] || validSet[name] }
		got := MatchAIGroupName(generated, memberValid)

		usable := func(g schema.StrategyGroup) bool {
			for _, m := range g.Proxies {
				if !builtins[m] && validSet[m] {
					return true
				}
			}
			return false
		}
		var existing []string
		for _, name := range order {
			for _, g := range generated {
				if g.Name == name {
					existing = append(existing, name)
					break
				}
			}
		}
		want := ""
		for _, name := range order {
			for _, g := range generated {
				if g.Name == name && usable(g) {
					want = name
					break
				}
			}
			if want != "" {
				break
			}
		}
		if want == "" && len(existing) > 0 {
			want = existing[0]
		}
		return got == want
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatal(err)
	}
}
