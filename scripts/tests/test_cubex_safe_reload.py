import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import cubex_safe_reload as gate


def make_test_policy():
    policy = copy.deepcopy(gate.DEFAULT_POLICY)
    policy["isolated_provider_rules"] = [
        {"node_prefix": "[ProviderA]", "disallowed_groups": ["🌐 国外流量", "Download"]}
    ]
    policy["subscription_auto_update_disabled"] = ["ProviderB"]
    return policy


def make_clean_ir():
    url = gate.DEFAULT_POLICY["required_health_url"]
    return {
        "subscriptions": [
            {"id": "sub-1", "name": "ProviderA", "auto_update": True},
            {"id": "sub-2", "name": "ProviderB", "auto_update": False},
            {"id": "sub-3", "name": "ProviderC", "auto_update": True},
        ],
        "proxies": [
            {"name": "[ProviderA] TW-Node-01"},
            {"name": "[ProviderA] JP-Node-01"},
            {"name": "[ProviderB] TW-Res-01"},
            {"name": "[ProviderB] US-Res-01"},
            {"name": "[ProviderB] HK-Edge-01"},
            {"name": "[ProviderC] JP-Node-01"},
            {"name": "[ProviderC] US-Node-01"},
        ],
        "groups": [
            {
                "name": "Tier1-AI",
                "type": "fallback",
                "url": url,
                "proxies": ["[ProviderA] TW-Node-01", "[ProviderA] JP-Node-01"],
                "now": "[ProviderA] TW-Node-01",
            },
            {
                "name": "Tier2-AI",
                "type": "fallback",
                "url": url,
                "proxies": ["[ProviderB] TW-Res-01", "[ProviderB] US-Res-01"],
                "now": "[ProviderB] TW-Res-01",
            },
            {
                "name": "Tier3-AI",
                "type": "fallback",
                "url": url,
                "proxies": ["[ProviderC] JP-Node-01", "[ProviderC] US-Node-01"],
                "now": "[ProviderC] JP-Node-01",
            },
            {
                "name": "TG-Primary",
                "type": "fallback",
                "url": url,
                "proxies": ["[ProviderB] HK-Edge-01"],
                "now": "[ProviderB] HK-Edge-01",
            },
            {
                "name": "AI 专线",
                "type": "fallback",
                "url": url,
                "proxies": ["Tier1-AI", "Tier2-AI", "Tier3-AI"],
                "now": "Tier1-AI",
            },
            {
                "name": "Gemini & Antigravity",
                "type": "fallback",
                "url": url,
                "proxies": ["Tier1-AI", "Tier2-AI", "Tier3-AI"],
                "now": "Tier1-AI",
            },
            {
                "name": "Telegram",
                "type": "fallback",
                "url": url,
                "proxies": ["TG-Primary", "Tier2-AI", "Tier1-AI", "Tier3-AI"],
                "now": "TG-Primary",
            },
            {
                "name": "🌐 国外流量",
                "type": "urltest",
                "url": url,
                "proxies": ["[ProviderB] TW-Res-01", "[ProviderC] JP-Node-01"],
            },
        ],
        "rules": [
            {"type": "domain_suffix", "value": "daily-cloudcode-pa.googleapis.com", "target": "Gemini & Antigravity"},
            {"type": "domain_suffix", "value": "openai.com", "target": "AI 专线"},
        ],
    }


def make_clean_probes():
    ok = lambda loc, ip: {
        "alive": True,
        "cf_loc": loc,
        "chatgpt_loc": loc,
        "claude_loc": loc,
        "cf_ip": ip,
        "chatgpt_ip": ip,
        "claude_ip": ip,
        "same_ai_ip": True,
        "ag_ok": True,
        "ag_code": 401,
        "openai_ok": True,
        "openai_code": 401,
        "anthropic_ok": True,
        "anthropic_code": 401,
        "tg_ok": True,
        "tg_code": 401,
    }
    return {
        "[ProviderA] TW-Node-01": ok("TW", "198.51.100.1"),
        "[ProviderA] JP-Node-01": ok("JP", "198.51.100.2"),
        "[ProviderB] TW-Res-01": ok("TW", "198.51.100.3"),
        "[ProviderB] US-Res-01": ok("US", "198.51.100.4"),
        "[ProviderC] JP-Node-01": ok("JP", "198.51.100.5"),
        "[ProviderC] US-Node-01": ok("US", "198.51.100.6"),
        "[ProviderB] HK-Edge-01": {**ok("HK", "198.51.100.7"), "tg_ok": True},
    }


class TestCubeXSafeReloadGate(unittest.TestCase):
    def test_clean_ir_and_probes_pass(self):
        ir = make_clean_ir()
        policy = make_test_policy()
        self.assertEqual(gate.validate_ir_static(ir, policy), [])
        passed, fails = gate.evaluate_probe_results(ir, make_clean_probes(), policy)
        self.assertTrue(passed, f"Unexpected failures: {fails}")

    def test_rejects_hk_eea_uk_and_balancer_in_ai_group(self):
        policy = make_test_policy()
        for bad_node in [
            "[ProviderB] HK-Edge-02",
            "[ProviderB] DE丨Node",
            "[ProviderB] UK丨Node",
            "[ProviderA] TW-Balancer-01",
            "[ProviderB] 香港节点-01",
        ]:
            ir = make_clean_ir()
            ir["proxies"].append({"name": bad_node})
            ir["groups"][0]["proxies"].append(bad_node)
            errs = gate.validate_ir_static(ir, policy)
            self.assertTrue(any("forbidden node" in e for e in errs), f"Should reject {bad_node}, got {errs}")

    def test_rejects_stale_now_provider_isolation_and_auto_update_violation(self):
        ir = make_clean_ir()
        policy = make_test_policy()
        ir["groups"][5]["now"] = "TG-Primary"
        ir["groups"][7]["proxies"].append("[ProviderA] TW-Node-01")
        ir["subscriptions"][1]["auto_update"] = True
        errs = gate.validate_ir_static(ir, policy)
        self.assertTrue(any("stale now" in e for e in errs), errs)
        self.assertTrue(any("provider isolation" in e for e in errs), errs)
        self.assertTrue(any("auto_update=false" in e for e in errs), errs)

    def test_rejects_filter_regex_or_keywords_on_fixed_ai_group(self):
        ir = make_clean_ir()
        ir["groups"][0]["filter_regex"] = "(?i)(TW-Node)"
        errs = gate.validate_ir_static(ir, make_test_policy())
        self.assertTrue(any("filter_keywords/filter_regex" in e for e in errs), errs)

    def test_probe_gate_rejects_blocked_regions_and_split_routing(self):
        ir = make_clean_ir()
        policy = make_test_policy()
        for blocked_loc in ("HK", "CN", "DE", "NL", "GB", "CH", "RU"):
            probes = make_clean_probes()
            probes["[ProviderA] TW-Node-01"]["cf_loc"] = blocked_loc
            probes["[ProviderA] TW-Node-01"]["chatgpt_loc"] = blocked_loc
            probes["[ProviderA] TW-Node-01"]["claude_loc"] = blocked_loc
            passed, fails = gate.evaluate_probe_results(ir, probes, policy)
            self.assertFalse(passed, f"Should block {blocked_loc}")
            self.assertTrue(any("region gate" in f for f in fails), fails)

        probes2 = make_clean_probes()
        probes2["[ProviderB] TW-Res-01"]["cf_loc"] = "HK"
        passed2, fails2 = gate.evaluate_probe_results(ir, probes2, policy)
        self.assertFalse(passed2)
        self.assertTrue(any("split routing" in f or "region gate" in f for f in fails2), fails2)

    def test_probe_gate_rejects_primary_ip_drift(self):
        ir = make_clean_ir()
        probes = make_clean_probes()
        probes["[ProviderA] TW-Node-01"]["same_ai_ip"] = False
        passed, fails = gate.evaluate_probe_results(ir, probes, make_test_policy())
        self.assertFalse(passed)
        self.assertTrue(any("sameIP" in f for f in fails), fails)

    def test_dynamic_failover_stage_derivation(self):
        ir = make_clean_ir()
        ai_entry, tg_entry, needed, stages = gate.build_default_failover_stages(ir, make_test_policy())
        self.assertEqual(ai_entry, "Gemini & Antigravity")
        self.assertEqual(tg_entry, "Telegram")
        self.assertEqual(len(stages), 3)
        self.assertEqual(stages[0]["disabled"], [])
        self.assertEqual(stages[1]["disabled"], ["Tier1-AI", "TG-Primary"])
        self.assertEqual(stages[2]["disabled"], ["Tier1-AI", "TG-Primary", "Tier2-AI"])
        self.assertIn("Tier3-AI", needed)


if __name__ == "__main__":
    unittest.main()
