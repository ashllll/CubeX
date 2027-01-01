import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class CompileLinuxTest(unittest.TestCase):
    def test_failed_batch_leaves_previous_files_and_success_hashes_all_targets(self):
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("compile_linux", root / "compile_linux.py")
        build = importlib.util.module_from_spec(spec)
        self.addCleanup(os.chdir, os.getcwd())
        spec.loader.exec_module(build)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chdir(root)
            build.ROOT = tmp
            (root / "meta.json").write_text('{"version":"1.2.3"}')
            dist = root / "dist"
            dist.mkdir()
            prior = dist / "cubexd-linux-amd64"
            prior.write_bytes(b"previous")
            fail = True

            def compile_one(cmd, **kwargs):
                out = Path(cmd[cmd.index("-o") + 1])
                if fail and out.name.endswith("-arm64"):
                    return subprocess.CompletedProcess(cmd, 1, stderr="expected failure")
                out.write_bytes(out.name.encode())
                return subprocess.CompletedProcess(cmd, 0)

            with patch.object(build, "detect_go_version_output", return_value="go version go1.27.0 linux/amd64"), patch.object(build.subprocess, "run", side_effect=compile_one):
                self.assertEqual(build.main(), 1)
                self.assertEqual(prior.read_bytes(), b"previous")
                fail = False
                self.assertEqual(build.main(), 0)
            names = {f"{binary}-linux-{arch}" for binary in ("cubex", "cubexd")
                     for arch in ("amd64", "arm64", "armv7")}
            for base in (root, dist):
                entries = (base / "SHA256SUMS").read_text().splitlines()
                self.assertEqual(len(entries), 6)
                self.assertEqual({Path(row.split()[1]).name for row in entries}, names)
                for entry in entries:
                    digest, path = entry.split()
                    self.assertEqual(hashlib.sha256((base / path).read_bytes()).hexdigest(), digest)
