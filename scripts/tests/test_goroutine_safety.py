#!/usr/bin/env python3
"""Ensure all production background goroutines go through panic-safe SafeGo."""

import os
import random
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SAFEGO_HELPER = ROOT / "internal" / "netutil" / "http_guard.go"
RAW_GO_FUNC = re.compile(r"(?m)^\s*go\s+(?:func\(|[A-Za-z_][\w.]*\s*\()")


def raw_goroutine_lines(text: str) -> list:
    # Ignore the single implementation goroutine inside netutil.SafeGo itself.
    if text.lstrip().startswith("// SafeGo") or "func SafeGo(name string, fn func())" in text:
        return []
    return [i + 1 for i, line in enumerate(text.splitlines()) if RAW_GO_FUNC.match(line)]


class GoroutineSafetyTest(unittest.TestCase):
    def test_no_raw_go_func_outside_safego(self):
        offenders = []
        for base in (ROOT / "cmd", ROOT / "internal"):
            for path in sorted(base.rglob("*.go")):
                if path.name.endswith("_test.go") or path == SAFEGO_HELPER:
                    continue
                lines = raw_goroutine_lines(path.read_text(encoding="utf-8"))
                if lines:
                    offenders.append(f"{path.relative_to(ROOT)}:{lines}")
        self.assertEqual(offenders, [], f"raw goroutines must use netutil.SafeGo: {offenders}")

    def test_safego_implementation_exists_and_excludes_self(self):
        self.assertTrue(SAFEGO_HELPER.exists())
        text = SAFEGO_HELPER.read_text(encoding="utf-8")
        self.assertIn("func SafeGo(name string, fn func())", text)
        self.assertIn("recover()", text)
        self.assertEqual(raw_goroutine_lines(text), [])

    def test_random_raw_goroutine_detector_property(self):
        rng = random.Random(20261215)
        for _ in range(120):
            lines = []
            expected = []
            for i in range(rng.randint(1, 12)):
                roll = rng.random()
                if roll < 0.20:
                    lines.append("\tgo func() {")
                    expected.append(i + 1)
                elif roll < 0.35:
                    lines.append("\tgo worker(ctx)")
                    expected.append(i + 1)
                elif roll < 0.55:
                    lines.append('\tnetutil.SafeGo("task", func() {')
                else:
                    lines.append("\t_ = 1")
            self.assertEqual(raw_goroutine_lines("\n".join(lines)), expected)


if __name__ == "__main__":
    unittest.main()
