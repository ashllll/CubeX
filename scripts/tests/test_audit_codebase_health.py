#!/usr/bin/env python3
"""Property test for portable npm command selection in health audit script."""

import ast
import os
import random
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT = ROOT / "scripts" / "audit_codebase_health.py"


def load_npm_command():
    tree = ast.parse(AUDIT.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "npm_command")
    ns = {"os": os}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(AUDIT), "exec"), ns)
    return ns["npm_command"]


class AuditNpmCommandPropertyTest(unittest.TestCase):
    def test_platform_command_property(self):
        npm_command = load_npm_command()
        rng = random.Random(20261215)
        # Randomized platform names: only Windows ("nt") may pick the cmd shim.
        alphabet = "abcdefghijklmnopqrstuvwxyz_"
        for _ in range(200):
            platform = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
            if rng.random() < 0.1:
                platform = "nt"
            expected = "npm.cmd" if platform == "nt" else "npm"
            self.assertEqual(npm_command(platform), expected)
        self.assertEqual(npm_command(), "npm.cmd" if os.name == "nt" else "npm")


if __name__ == "__main__":
    unittest.main()
