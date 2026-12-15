#!/usr/bin/env python3
"""Contract test: default configuration and UI placeholders prefer mihomo."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class DefaultEngineContractTest(unittest.TestCase):
    def test_frontend_defaults_prefer_mihomo(self):
        app = (ROOT / "web/src/App.vue").read_text(encoding="utf-8")
        self.assertIn("active_engine: 'mihomo'", app)
        self.assertIn("const activeEngine = ref('mihomo')", app)
        self.assertRegex(app, r"activeEngine\.value\s*=\s*eng\s*===\s*'singbox'\s*\?\s*'singbox'\s*:\s*'mihomo'")

        dataplane = (ROOT / "web/src/composables/useDataplane.js").read_text(encoding="utf-8")
        self.assertIn("active_engine: 'mihomo'", dataplane)

        topbar = (ROOT / "web/src/components/TwilightTopBar.vue").read_text(encoding="utf-8")
        self.assertRegex(topbar, r"activeEngine:\s*\{[^}]*default:\s*'mihomo'", re.S)
        cards = (ROOT / "web/src/components/CockpitDualCards.vue").read_text(encoding="utf-8")
        self.assertIn("activeEngine: { type: String, default: 'mihomo' }", cards)
        deployer = (ROOT / "web/deployer/composables/useDeployerState.js").read_text(encoding="utf-8")
        self.assertIn("preferred_engine: 'mihomo'", deployer)

    def test_packaged_default_ir_prefers_mihomo(self):
        import json

        default_ir = json.loads((ROOT / "packaging/defaults/data/config.ir.json").read_text(encoding="utf-8"))
        self.assertEqual(default_ir["meta"]["active_engine"], "mihomo")

    def test_go_defaults_no_singbox_fallbacks(self):
        ir_go = (ROOT / "internal/schema/ir.go").read_text(encoding="utf-8")
        self.assertRegex(ir_go, r"NewDefaultIR\(\)[\s\S]*?ActiveEngine:\s+EngineMihomo")
        manager = (ROOT / "internal/engine/manager.go").read_text(encoding="utf-8")
        # Fallback in SwitchEngine must be mihomo, not sing-box.
        fallback = re.search(r"else \{\s*target = schema\.(Engine\w+)\s*\}", manager)
        self.assertIsNotNone(fallback)
        self.assertEqual(fallback.group(1), "EngineMihomo")


if __name__ == "__main__":
    unittest.main()
