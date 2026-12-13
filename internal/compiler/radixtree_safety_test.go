package compiler

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestOptimizeSingboxRulesNeverBroadensOrMutatesRules(t *testing.T) {
	rules := []map[string]any{
		{"domain_suffix": []string{"example.com"}, "outbound": "Direct"},
		{"domain_suffix": []string{"mail.example.com"}, "outbound": "Direct"},
		{"outbound": "Proxy"},
	}
	before, _ := json.Marshal(rules)
	got, _ := OptimizeSingboxRules(rules)
	want := []map[string]any{rules[0], {"outbound": "Proxy"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pruning broadened a domain rule: got %#v, want %#v", got, want)
	}
	after, _ := json.Marshal(rules)
	if string(before) != string(after) {
		t.Fatalf("optimizer mutated input: %s -> %s", before, after)
	}
}

func TestOptimizeSingboxRulesPreservesConditionalScopes(t *testing.T) {
	for _, extra := range []map[string]any{
		{"source_ip_cidr": []string{"192.0.2.0/24"}},
		{"port": []int{443}}, {"network": []string{"udp"}}, {"invert": true},
		{"ip_cidr": []string{"198.51.100.0/24"}},
	} {
		t.Run(reflect.ValueOf(extra).MapKeys()[0].String(), func(t *testing.T) {
			first := map[string]any{"domain_suffix": []string{"example.com"}, "outbound": "Direct"}
			for k, v := range extra {
				first[k] = v
			}
			rules := []map[string]any{first, {"domain_suffix": []string{"mail.example.com"}, "outbound": "Direct"}}
			before, _ := json.Marshal(rules)
			got, _ := OptimizeSingboxRules(rules)
			after, _ := json.Marshal(got)
			if string(before) != string(after) {
				t.Fatalf("different matching scopes merged: %s -> %s", before, after)
			}
		})
	}
}

func TestOptimizeSingboxRulesPreservesActionsAndPriority(t *testing.T) {
	cases := map[string][]map[string]any{
		"reject": {
			{"domain_suffix": []string{"example.com"}, "action": "reject"},
			{"domain_suffix": []string{"mail.example.com"}, "action": "reject"},
		},
		"priority": {
			{"domain": []string{"mail.example.com"}, "outbound": "Special"},
			{"domain_suffix": []string{"example.com"}, "outbound": "General"},
			{"domain_suffix": []string{"sub.example.com"}, "outbound": "Other"},
		},
		"leading-dot": {
			{"domain_suffix": []string{".example.com"}, "outbound": "Direct"},
			{"domain": []string{"example.com"}, "outbound": "Direct"},
		},
		"unconditional": {{"outbound": "Direct"}, {"action": "reject"}},
	}
	for name, rules := range cases {
		t.Run(name, func(t *testing.T) {
			before, _ := json.Marshal(rules)
			got, _ := OptimizeSingboxRules(rules)
			after, _ := json.Marshal(got)
			if string(before) != string(after) {
				t.Fatalf("route semantics changed: %s -> %s", before, after)
			}
		})
	}
}

func TestOptimizeMihomoRulesPreservesResolveOptions(t *testing.T) {
	rules := []string{
		"IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
		"IP-CIDR,192.0.2.42/32,DIRECT",
		"DOMAIN,exception.example.com,Special",
		"DOMAIN-SUFFIX,example.com,General",
		"MATCH,Default",
	}
	got, _ := OptimizeMihomoRules(rules)
	if !reflect.DeepEqual(got, rules) {
		t.Fatalf("conditional CIDR rule removed a resolving rule: %v", got)
	}
}

func TestOptimizeSingboxRulesPartialPruningKeepsUncoveredValues(t *testing.T) {
	for _, tc := range []struct{ field, parent, covered, uncovered string }{
		{"domain_suffix", "example.com", "mail.example.com", "unrelated.test"},
		{"ip_cidr", "192.0.2.0/24", "192.0.2.42/32", "198.51.100.0/24"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			rules := []map[string]any{
				{tc.field: []string{tc.parent}, "outbound": "Direct"},
				{tc.field: []string{tc.covered, tc.uncovered}, "outbound": "Direct"},
			}
			before, _ := json.Marshal(rules)
			got, _ := OptimizeSingboxRules(rules)
			if len(got) != 2 || !reflect.DeepEqual(got[1][tc.field], []string{tc.uncovered}) {
				t.Fatalf("partial prune lost uncovered values: %#v", got)
			}
			after, _ := json.Marshal(rules)
			if string(before) != string(after) {
				t.Fatal("partial pruning mutated source rules")
			}
		})
	}
}
