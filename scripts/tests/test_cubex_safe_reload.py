import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import cubex_safe_reload as gate


def make_clean_ir():
    return {
        "subscriptions": [
            {"id": "s1", "name": "glados", "auto_update": True},
            {"id": "s2", "name": "bywave", "auto_update": False},
            {"id": "s3", "name": "Just My Socks", "auto_update": True},
        ],
        "proxies": [
            {"name": "[glados] TW-Fixed-02"},
            {"name": "[glados] JP-Fixed-01"},
            {"name": "[bywave] CN丨台湾家宽"},
            {"name": "[bywave] US丨纽约丨家宽"},
            {"name": "[bywave] CN丨香港03"},
            {"name": "[Just My Socks] c2s4"},
            {"name": "[Just My Socks] c2s1"},
        ],
        "groups": [
            {
                "name": "🥇 AI-Glados固",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["[glados] TW-Fixed-02", "[glados] JP-Fixed-01"],
                "now": "[glados] TW-Fixed-02",
            },
            {
                "name": "🥈 AI-ByWave家宽",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["[bywave] CN丨台湾家宽", "[bywave] US丨纽约丨家宽"],
                "now": "[bywave] CN丨台湾家宽",
            },
            {
                "name": "🥉 AI-JMS固",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["[Just My Socks] c2s4", "[Just My Socks] c2s1"],
                "now": "[Just My Socks] c2s4",
            },
            {
                "name": "🥇 港线-ByWave固",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["[bywave] CN丨香港03"],
                "now": "[bywave] CN丨香港03",
            },
            {
                "name": "AI 专线",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥉 AI-JMS固"],
                "now": "🥇 AI-Glados固",
            },
            {
                "name": "Gemini & Antigravity",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥉 AI-JMS固"],
                "now": "🥇 AI-Glados固",
            },
            {
                "name": "Telegram",
                "type": "fallback",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["🥇 港线-ByWave固", "🥈 AI-ByWave家宽"],
                "now": "🥇 港线-ByWave固",
            },
            {
                "name": "🌐 国外流量",
                "type": "urltest",
                "url": gate.REQUIRED_HEALTH_URL,
                "proxies": ["[bywave] CN丨台湾家宽", "[Just My Socks] c2s4"],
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
        "[glados] TW-Fixed-02": ok("TW", "1.1.1.1"),
        "[glados] JP-Fixed-01": ok("JP", "2.2.2.2"),
        "[bywave] CN丨台湾家宽": ok("TW", "3.3.3.3"),
        "[bywave] US丨纽约丨家宽": ok("US", "4.4.4.4"),
        "[Just My Socks] c2s4": ok("JP", "5.5.5.5"),
        "[Just My Socks] c2s1": ok("US", "6.6.6.6"),
        "[bywave] CN丨香港03": {**ok("HK", "7.7.7.7"), "tg_ok": True},
    }


class TestCubeXSafeReloadGate(unittest.TestCase):
    def test_clean_ir_and_probes_pass(self):
        ir = make_clean_ir()
        self.assertEqual(gate.validate_ir_static(ir), [])
        passed, fails = gate.evaluate_probe_results(ir, make_clean_probes())
        self.assertTrue(passed, f"Unexpected failures: {fails}")

    def test_rejects_hk_eea_uk_and_balancer_in_ai_group(self):
        for bad_node in [
            "[bywave] CN丨香港01",
            "[bywave] DE丨德国",
            "[bywave] UK丨英国",
            "[glados] Fast-B2-1",
            "[glados] TW-Fixed-01",
            "[Just My Socks] c2s5",
        ]:
            ir = make_clean_ir()
            ir["proxies"].append({"name": bad_node})
            ir["groups"][0]["proxies"].append(bad_node)
            errs = gate.validate_ir_static(ir)
            self.assertTrue(any("forbidden node" in e for e in errs), f"Should reject {bad_node}, got {errs}")

    def test_rejects_stale_now_and_glados_in_general_pool(self):
        ir = make_clean_ir()
        ir["groups"][5]["now"] = "🥇 港线-ByWave固"
        ir["groups"][7]["proxies"].append("[glados] TW-Fixed-02")
        errs = gate.validate_ir_static(ir)
        self.assertTrue(any("stale now" in e for e in errs), errs)
        self.assertTrue(any("must not contain GLaDOS" in e for e in errs), errs)

    def test_probe_gate_rejects_blocked_regions_and_split_routing(self):
        ir = make_clean_ir()
        for blocked_loc in ("HK", "CN", "DE", "NL", "GB", "CH", "RU"):
            probes = make_clean_probes()
            probes["[glados] TW-Fixed-02"]["cf_loc"] = blocked_loc
            probes["[glados] TW-Fixed-02"]["chatgpt_loc"] = blocked_loc
            probes["[glados] TW-Fixed-02"]["claude_loc"] = blocked_loc
            passed, fails = gate.evaluate_probe_results(ir, probes)
            self.assertFalse(passed, f"Should block {blocked_loc}")
            self.assertTrue(any("region gate" in f for f in fails), fails)

        # Split routing (e.g., HK ordinary egress -> TW AI proxy)
        probes2 = make_clean_probes()
        probes2["[bywave] CN丨台湾家宽"]["cf_loc"] = "HK"
        passed2, fails2 = gate.evaluate_probe_results(ir, probes2)
        self.assertFalse(passed2)
        self.assertTrue(any("split routing" in f or "region gate" in f for f in fails2), fails2)

    def test_rejects_filter_regex_or_keywords_on_fixed_ai_group(self):
        ir = make_clean_ir()
        ir["groups"][0]["filter_regex"] = "(?i)(TW-Fixed|Fast-B2-1)"
        errs = gate.validate_ir_static(ir)
        self.assertTrue(any("filter_keywords/filter_regex" in e for e in errs), errs)

    def test_probe_gate_rejects_primary_ip_drift(self):
        ir = make_clean_ir()
        probes = make_clean_probes()
        probes["[glados] TW-Fixed-02"]["same_ai_ip"] = False
        passed, fails = gate.evaluate_probe_results(ir, probes)
        self.assertFalse(passed)
        self.assertTrue(any("sameIP" in f for f in fails), fails)


if __name__ == "__main__":
    unittest.main()
