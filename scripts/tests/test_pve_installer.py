#!/usr/bin/env python3
"""Local regression tests for standalone PVE release ZIP verification."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "dist/pve-lxc/install-pve.sh"
START = "# PVE release archive verification helpers. Tests extract this bounded block and use local fixtures."
END = "# END PVE release package verification helpers"


def helper_shell():
    text = INSTALLER.read_text(encoding="utf-8")
    return text.split(START, 1)[1].split(END, 1)[0]


def make_zip(path):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("bin/cubexd", b"fixture control plane")
        archive.writestr("bin/mihomo", b"fixture core")


def write_sums(path, archive, digest=None):
    digest = digest or hashlib.sha256(Path(archive).read_bytes()).hexdigest()
    Path(path).write_text(f"{digest}  {Path(archive).name}\n", encoding="ascii")


class PVEInstallerReleaseTest(unittest.TestCase):
    def test_manifest_hash_and_zip_are_both_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "CubeX-v10.2.5-linux-amd64.zip"
            sums = Path(tmp) / "SHA256SUMS"
            make_zip(archive)
            write_sums(sums, archive)
            script = helper_shell() + f'''\npve_verify_release_zip {archive} {sums}\n'''
            ok = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            sums.write_text("0" * 64 + "  " + archive.name + "\n", encoding="ascii")
            mismatch = subprocess.run(
                ["bash", "-c", helper_shell() + f'''\npve_verify_release_zip {archive} {sums}\n'''],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(mismatch.returncode, 0)

            write_sums(sums, archive)
            archive.write_bytes(b"not a ZIP")
            invalid_zip = subprocess.run(
                ["bash", "-c", helper_shell() + f'''\npve_verify_release_zip {archive} {sums}\n'''],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(invalid_zip.returncode, 0)

    def test_only_matching_trusted_directory_entries_are_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            release_dir = Path(tmp) / "dist" / "release"
            release_dir.mkdir(parents=True)
            archive = release_dir / "CubeX-v10.2.5-linux-amd64.zip"
            make_zip(archive)
            write_sums(release_dir / "SHA256SUMS", archive)
            command = helper_shell() + f'''\nfound=$(pve_find_local_release {release_dir} "" amd64) || exit 1\n[ "$found" = {archive} ]\n'''
            result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

            (release_dir / "SHA256SUMS").write_text("", encoding="ascii")
            result = subprocess.run(
                ["bash", "-c", helper_shell() + f'''\npve_find_local_release {release_dir} "" amd64\n'''],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)

    def test_download_uses_pinned_manifest_and_rejects_bad_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "CubeX-v10.2.5-linux-amd64.zip"
            make_zip(archive)
            sums = Path(tmp) / "source.SHA256SUMS"
            write_sums(sums, archive, digest=hashlib.sha256(archive.read_bytes()).hexdigest())
            script = helper_shell() + f'''
curl() {{
    local output url
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "-o" ]; then shift; output="$1"; fi
        url="$1"
        shift
    done
    case "$url" in
        */SHA256SUMS) cp "{sums}" "$output" ;;
        *) cp "{archive}" "$output" ;;
    esac
}}
downloaded=$(pve_fetch_release_zip v10.2.5 amd64 "{tmp}") || exit 1
pve_verify_release_zip "$downloaded" "{tmp}/SHA256SUMS"
'''
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

            bad_sums = Path(tmp) / "bad.SHA256SUMS"
            write_sums(bad_sums, archive, digest="0" * 64)
            bad_script = helper_shell() + f'''
curl() {{
    local output url
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "-o" ]; then shift; output="$1"; fi
        url="$1"
        shift
    done
    case "$url" in
        */SHA256SUMS) cp "{bad_sums}" "$output" ;;
        *) cp "{archive}" "$output" ;;
    esac
}}
pve_fetch_release_zip v10.2.5 amd64 "{tmp}"
'''
            result = subprocess.run(["bash", "-c", bad_script], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)

    def test_remote_extract_block_rechecks_before_writing(self):
        text = INSTALLER.read_text(encoding="utf-8")
        remote = text.split("cat <<'REMOTE_EOF'\n", 1)[1].split("\nREMOTE_EOF", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "CubeX-v10.2.5-linux-amd64.zip"
            sums = Path(tmp) / "SHA256SUMS"
            target = Path(tmp) / "extract"
            make_zip(archive)
            write_sums(sums, archive)
            remote = remote.replace("/tmp/CubeX.SHA256SUMS", str(sums))
            remote = remote.replace("/opt/CubeX/", str(target) + "/")
            remote_dir = Path(tmp) / "remote"
            remote_dir.mkdir()
            remote_zip = remote_dir / archive.name
            remote_zip.write_bytes(archive.read_bytes())
            result = subprocess.run(
                ["bash", "-c", helper_shell() + "\n" + remote, "remote-check", str(remote_zip)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertTrue((target / "bin/cubexd").is_file())

            target2 = Path(tmp) / "rejected"
            bad_remote = remote.replace(str(target), str(target2))
            remote_bad_dir = Path(tmp) / "remote-bad"
            remote_bad_dir.mkdir()
            remote_zip2 = remote_bad_dir / archive.name
            remote_zip2.write_bytes(archive.read_bytes())
            bad_sums = Path(tmp) / "bad-SHA256SUMS"
            bad_sums.write_text("0" * 64 + "  " + remote_zip2.name + "\n", encoding="ascii")
            bad_remote = bad_remote.replace(str(sums), str(bad_sums))
            result = subprocess.run(
                ["bash", "-c", helper_shell() + "\n" + bad_remote, "remote-check", str(remote_zip2)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(target2.exists())

    def test_no_stale_tag_or_unverified_binary_fallback_remains(self):
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertNotIn("v9.9.3", text)
        self.assertNotIn("v9.9.2", text)
        self.assertNotIn("dist/cubexd-linux-${PVE_ARCH}", text)
        self.assertNotIn("/root/cubexd", text)
        self.assertNotIn("/opt/cubex/bin/cubexd", text)
        self.assertNotIn("/tmp/CubeX-*-linux-", text)
        self.assertIn('pve_find_local_release "$PVE_RELEASE_DIR"', text)
        self.assertIn("pct exec \"$CT_ID\" -- sh /tmp/cubex-verify-and-extract.sh", text)
        verified = text.index('pve_verify_release_zip "$CHOSEN_ZIP" "$CHOSEN_SUMS"')
        reset = text.index("# 检查容器 ID 冲突自愈")
        create = text.index('pct create "$CT_ID"')
        self.assertLess(verified, reset)
        self.assertLess(reset, create)


if __name__ == "__main__":
    unittest.main()
