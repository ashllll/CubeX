#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bump_version.py 版本号解析/校验规则的属性测试（固定 seed 随机生成）。

验证不变量：
- 合法的 major.minor.patch（major 可多位，minor/patch 均为 0-9 单数字，
  可带 v/Test- 等前缀）应被接受（exit 0，且完成全文件同步）；
- minor 或 patch 长度 > 1 的版本号应被拒绝（exit 2）。

bump_version.py 的 ROOT 由 __file__ 解析，因此复制到临时目录并配 stub
文件运行，绝不触碰真实仓库。
"""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BUMP_SRC = os.path.join(REPO_ROOT, "scripts", "bump_version.py")

SEED = 20261218
ROUNDS = 30


def _put(root, relpath, content):
    path = os.path.join(root, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def build_stub_repo(root):
    """在 root 构造 bump_version.py 能完整跑通的临时仓库骨架（stub 内容按其正则构造）。"""
    old = "v10.0.0"
    _put(root, "cmd/cubexd/main.go", (
        "package main\n\n"
        f'var version = "{old}"\n\n'
        "func main() {\n"
        "\tsrv := new(server)\n"
        f'\tsrv.mcpServer = mcp.NewServer(srv, "{old}")\n'
        "}\n"
    ))
    _put(root, "internal/ros/device_runtime.go", (
        "package ros\n\n"
        "type deviceRuntime struct{}\n\n"
        "func (m *deviceRuntime) getLocalPanelVersion() string {\n"
        f'\treturn "{old}"\n'
        "}\n"
    ))
    _put(root, "meta.json", json.dumps({"name": "stub", "version": old}, ensure_ascii=False) + "\n")
    _put(root, "web/package.json", '{"name": "cubex-web", "version": "10.0.0"}\n')
    _put(root, "web/src/App.vue", "<template><div>cubex_version: '" + old + "'</div></template>\n")
    _put(root, "scripts/modules/common.sh", f'CUBEX_DEFAULT_TAG="{old}"\n')
    _put(root, "scripts/modules/ros/common.rsc", f"/interface add CubeX-{old}-ros-test\n")
    _put(root, "scripts/fnos/app.json", json.dumps({"version": old}) + "\n")
    _put(root, "scripts/fnos/docker-compose.yml", (
        "services:\n"
        "  cubex:\n"
        f"    image: fyasshole/cubex:{old}\n"
    ))
    _put(root, "README.md", (
        "# CubeX\n\n"
        f"[![Version](https://img.shields.io/badge/Version-{old}-blue.svg)](README.md)\n"
    ))
    _put(root, "scripts/install.sh", '#!/bin/sh\nREL_TAG="%s"\n' % old)
    _put(root, "install.sh", '#!/bin/sh\nREL_TAG="%s"\n' % old)
    # build_installers.py stub：不做真实构建，仅从 meta.json 同步两份 install.sh 的 REL_TAG
    _put(root, "scripts/build_installers.py", (
        "#!/usr/bin/env python3\n"
        "import json, re\n"
        'with open("meta.json", encoding="utf-8") as f:\n'
        '    ver = json.load(f)["version"]\n'
        'for p in ("scripts/install.sh", "install.sh"):\n'
        '    with open(p, encoding="utf-8") as f:\n'
        "        c = f.read()\n"
        '    c2 = re.sub(r\'REL_TAG="[^"]*"\', f\'REL_TAG="{ver}"\', c)\n'
        "    if c2 != c:\n"
        '        with open(p, "w", encoding="utf-8", newline="") as f:\n'
        "            f.write(c2)\n"
        "raise SystemExit(0)\n"
    ))


class BumpVersionPropertyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="cubex-bump-prop-")
        build_stub_repo(cls.tmpdir)
        shutil.copyfile(BUMP_SRC, os.path.join(cls.tmpdir, "scripts", "bump_version.py"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def run_bump(self, version):
        return subprocess.run(
            [sys.executable, os.path.join(self.tmpdir, "scripts", "bump_version.py"), version],
            cwd=self.tmpdir,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_valid_versions_accepted(self):
        """随机合法版本号（minor/patch 单数字，可带前缀）必须 exit 0。"""
        rng = random.Random(SEED)
        for i in range(ROUNDS):
            major = rng.randint(0, 99)
            minor = rng.randint(0, 9)
            patch = rng.randint(0, 9)
            prefix = rng.choice(["", "v", "Test-", "Test-v"])
            version = f"{prefix}{major}.{minor}.{patch}"
            with self.subTest(case=i, version=version):
                proc = self.run_bump(version)
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_multigit_minor_or_patch_rejected(self):
        """随机 minor 或 patch 长度 > 1 的版本号必须 exit 2（单数字进位铁律）。"""
        rng = random.Random(SEED + 1)
        for i in range(ROUNDS):
            major = rng.randint(0, 99)
            if rng.random() < 0.5:
                minor, patch = str(rng.randint(10, 999)), str(rng.randint(0, 9))
            else:
                minor, patch = str(rng.randint(0, 9)), str(rng.randint(10, 999))
            version = f"v{major}.{minor}.{patch}"
            with self.subTest(case=i, version=version):
                proc = self.run_bump(version)
                self.assertEqual(proc.returncode, 2, msg=proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
