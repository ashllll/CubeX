#!/usr/bin/env python3
"""Static/property contract tests for the App.vue cubexApp provide registry."""

import random
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "web" / "src" / "App.vue"
COMPONENTS = ROOT / "web" / "src" / "components"


def provide_keys(app_text: str) -> set:
    match = re.search(r"provide\('cubexApp',\s*reactive\(\{([\s\S]*?)\}\)\)", app_text)
    if not match:
        raise AssertionError("provide('cubexApp', reactive({...})) not found")
    keys = set()
    for part in match.group(1).split(","):
        part = part.strip()
        if not part:
            continue
        keys.add(part.split(":", 1)[0].strip())
    return keys


def extract_app_keys(text: str) -> set:
    keys = set(re.findall(r"\bapp\??\.([A-Za-z_$][\w$]*)", text))
    keys.update(re.findall(r"app\??\[['\"]([A-Za-z_$][\w$]*)['\"]\]", text))
    for match in re.finditer(r"const\s*\{([^}]*)\}\s*=\s*inject\(['\"]cubexApp['\"]", text):
        for part in match.group(1).split(","):
            name = part.strip().split(":", 1)[0].strip()
            if name:
                keys.add(name)
    return keys


class ProvideContractTest(unittest.TestCase):
    def test_log_primary_tabs(self):
        logs = (COMPONENTS / "modals/LogsModal.vue").read_text(encoding="utf-8")
        tabs = logs.split("connViewMode = 'device'", 1)[1].split("</div>", 1)[0]
        for mode in ("domain", "flat"):
            self.assertIn(f"connViewMode = '{mode}'", tabs)

    def test_provided_shorthand_keys_have_setup_bindings(self):
        text = APP.read_text(encoding="utf-8")
        setup = text.split("<script setup>")[-1].split("provide('cubexApp'")[0]
        declared = set(re.findall(r"^(?:const|let|(?:async )?function|import)\s+(\w+)", setup, re.M))
        for group in re.findall(r"^(?:const|let|import)\s*\{([^}]+)\}", setup, re.M):
            for item in group.split(","):
                declared.add(item.split(":")[-1].split(" as ")[-1].strip())
        self.assertFalse(provide_keys(text) - declared, sorted(provide_keys(text) - declared))

    def test_consumers_only_reference_provided_keys(self):
        app_text = APP.read_text(encoding="utf-8")
        provided = provide_keys(app_text)
        self.assertIn("autoRemediateSecurity", provided)
        self.assertIn("activeMasterTab", provided)
        for path in sorted(COMPONENTS.rglob("*.vue")):
            used = extract_app_keys(path.read_text(encoding="utf-8"))
            missing = used - provided
            self.assertFalse(missing, f"{path.relative_to(ROOT)} references missing provide keys: {sorted(missing)}")

    def test_random_component_key_extraction_property(self):
        rng = random.Random(20261215)
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
        for _ in range(150):
            names = set()
            while len(names) < rng.randint(1, 8):
                names.add(rng.choice(alphabet) + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12))))
            names = sorted(names)
            parts = []
            for name in names:
                form = rng.choice(("dot", "bracket", "optional"))
                if form == "dot":
                    parts.append("app." + name)
                elif form == "bracket":
                    parts.append("app['" + name + "']")
                else:
                    parts.append("app?." + name)
            self.assertEqual(extract_app_keys(" ".join(parts)), set(names))


if __name__ == "__main__":
    unittest.main()
