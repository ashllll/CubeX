#!/usr/bin/env python3
"""Regression tests for modular PVE installer SHA-256 verification, Zip-Slip hardening, and geodata parity."""

import hashlib
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
COMMON_SH = ROOT / "scripts" / "modules" / "common.sh"
PVE_SH = ROOT / "scripts" / "modules" / "platform_pve_host.sh"


def make_zip(path: Path, extra_entries=None):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("bin/cubexd", b"fixture control plane")
        archive.writestr("bin/mihomo", b"fixture core")
        archive.writestr("etc/geoip.dat", b"fixture geoip")
        for name, payload in (extra_entries or []):
            archive.writestr(name, payload)


class PVEInstallerReleaseTest(unittest.TestCase):
    def test_sha256_and_zip_validation_both_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "CubeX-v10.2.9-linux-amd64.zip"
            make_zip(archive)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()

            script = f"""
set -e
. "{COMMON_SH}"
zip_is_valid "{archive}"
cubex_verify_sha256 "{archive}" "{digest}"
"""
            ok = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)

            bad_sha = subprocess.run(
                [
                    "sh",
                    "-c",
                    f'. "{COMMON_SH}"\ncubex_verify_sha256 "{archive}" "{"0" * 64}"\n',
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_sha.returncode, 0)

            archive.write_bytes(b"not a zip archive")
            bad_zip = subprocess.run(
                ["sh", "-c", f'. "{COMMON_SH}"\nzip_is_valid "{archive}"\n'],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_zip.returncode, 0)

    def test_download_verifies_against_official_github_sha256sums(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "CubeX-v10.2.9-linux-amd64.zip"
            make_zip(archive)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            sums = Path(tmp) / "SHA256SUMS"
            sums.write_text(f"{digest}  {archive.name}\n", encoding="ascii")
            out_zip = Path(tmp) / "downloaded.zip"

            script = f"""
set -e
. "{COMMON_SH}"
CUBEX_RELEASE_REPO=example-owner/CubeX
REL_TAG="v10.2.9"
CUBEX_GH_MIRRORS="DIRECT"
CUBEX_FASTEST_MIRROR="DIRECT"
_cubex_http_get() {{
    case "$1" in
        https://github.com/example-owner/CubeX/releases/download/v10.2.9/SHA256SUMS)
            cat "{sums}"
            return 0
            ;;
    esac
    return 1
}}
curl() {{
    _out=""
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "-o" ]; then
            shift
            _out="$1"
        fi
        shift
    done
    cp "{archive}" "$_out"
}}
cubex_download_with_mirrors "https://github.com/example-owner/CubeX/releases/download/v10.2.9/{archive.name}" "{out_zip}" "zip_is_valid" "30" "0"
"""
            ok = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
            self.assertTrue(out_zip.is_file())

            sums.write_text(f"{'0' * 64}  {archive.name}\n", encoding="ascii")
            out_bad = Path(tmp) / "tampered.zip"
            bad = subprocess.run(
                ["sh", "-c", script.replace(str(out_zip), str(out_bad))],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(out_bad.exists())

    def test_python_zip_extractors_block_zip_slip_traversal(self):
        pve_text = PVE_SH.read_text(encoding="utf-8")
        pve_py = pve_text.split("if python3 -c '\n", 1)[1].split("\n' \"$CHOSEN_ZIP\"", 1)[0]

        with tempfile.TemporaryDirectory() as tmp:
            safe_zip = Path(tmp) / "safe.zip"
            make_zip(safe_zip)
            safe_out = Path(tmp) / "safe-out"
            ok = subprocess.run(
                ["python3", "-c", pve_py, str(safe_zip), str(safe_out)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue((safe_out / "bin" / "cubexd").is_file())
            self.assertTrue((safe_out / "etc" / "geoip.dat").is_file())

            # Symlinked sub-directory (e.g. /opt/cubex/etc -> external store volume) must succeed.
            sym_root = Path(tmp) / "sym-install"
            ext_vol_etc = Path(tmp) / "external-store-etc"
            sym_root.mkdir()
            ext_vol_etc.mkdir()
            (sym_root / "etc").symlink_to(ext_vol_etc)
            ok_sym = subprocess.run(
                ["python3", "-c", pve_py, str(safe_zip), str(sym_root)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_sym.returncode, 0, ok_sym.stderr)
            self.assertTrue((ext_vol_etc / "geoip.dat").is_file())

            slip_zip = Path(tmp) / "slip.zip"
            escaped_file = Path(tmp) / "escaped.txt"
            make_zip(slip_zip, extra_entries=[("sub/../../escaped.txt", b"pwned")])
            slip_out = Path(tmp) / "nested"
            bad = subprocess.run(
                ["python3", "-c", pve_py, str(slip_zip), str(slip_out)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(escaped_file.exists())

    def test_pve_module_pushes_lowercase_geoip_dat(self):
        pve_text = PVE_SH.read_text(encoding="utf-8")
        self.assertIn('"$UNPACK_ROOT/etc/geoip.dat" /opt/cubex/etc/geoip.dat', pve_text)
        self.assertIn('"$UNPACK_ROOT/etc/geosite.dat" /opt/cubex/etc/geosite.dat', pve_text)

    def test_unzip_fallback_rejects_symlink_entries_fail_closed(self):
        pve_text = PVE_SH.read_text(encoding="utf-8")
        self.assertIn('unzip -Z -l "$CHOSEN_ZIP"', pve_text)
        self.assertIn("awk 'NR>2 && $1 ~ /^l/ {found=1} END {exit !found}'", pve_text)
        self.assertIn(
            'if [ "$_pve_znames_rc" -ne 0 ] || [ -z "$_pve_znames" ] || [ "$_pve_zmodes_rc" -ne 0 ] || [ -z "$_pve_zmodes" ]; then',
            pve_text,
        )
        common_text = COMMON_SH.read_text(encoding="utf-8")
        self.assertIn('unzip -Z -l "$_zep_zf"', common_text)
        self.assertIn("awk 'NR>2 && $1 ~ /^l/ {found=1} END {exit !found}'", common_text)
        self.assertIn('|| [ -z "$_zep_modes" ]; then', common_text)

        unzip_bin = shutil.which("unzip")
        if not unzip_bin:
            self.skipTest("unzip binary not available")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            for tool in ("unzip", "grep", "awk"):
                src = shutil.which(tool)
                self.assertIsNotNone(src, f"missing {tool}")
                (fake_bin / tool).symlink_to(src)
            env = dict(os.environ)
            env["PATH"] = str(fake_bin)

            symlink_zip = tmp_path / "symlink.zip"
            with zipfile.ZipFile(symlink_zip, "w") as archive:
                info = zipfile.ZipInfo("bin/link")
                info.external_attr = 0o120777 << 16
                archive.writestr(info, "target")
            sym_out = tmp_path / "sym-out"
            sym_script = f'. "{COMMON_SH}"\nzip_extract_pkg "{symlink_zip}" "{sym_out}" "0"\n'
            sym_res = subprocess.run(
                ["/bin/sh", "-c", sym_script], capture_output=True, text=True, env=env
            )
            self.assertNotEqual(sym_res.returncode, 0)
            self.assertFalse((sym_out / "bin" / "link").exists())

            safe_zip = tmp_path / "safe.zip"
            make_zip(safe_zip)
            safe_out = tmp_path / "safe-out"
            safe_script = f'. "{COMMON_SH}"\nzip_extract_pkg "{safe_zip}" "{safe_out}" "0"\n'
            safe_res = subprocess.run(
                ["/bin/sh", "-c", safe_script], capture_output=True, text=True, env=env
            )
            self.assertEqual(safe_res.returncode, 0, safe_res.stderr + safe_res.stdout)
            self.assertTrue((safe_out / "bin" / "cubexd").is_file())

            branch_start = pve_text.index("        elif command -v unzip >/dev/null 2>&1; then\n")
            pve_branch = pve_text[branch_start:].split("\n", 1)[1].split("\n        fi\n\n        UNPACK_ROOT=", 1)[0]

            def run_pve_fallback(zip_path, out_dir):
                script = (
                    f'CHOSEN_ZIP="{zip_path}"\n'
                    f'UNPACK_TMP="{out_dir}"\n'
                    'mkdir -p "$UNPACK_TMP"\n'
                    'UNPACKED=0\n'
                    'if command -v unzip >/dev/null 2>&1; then\n'
                    f'{pve_branch}\n'
                    'fi\n'
                    '[ "$UNPACKED" -eq 1 ]\n'
                )
                return subprocess.run(
                    ["/bin/sh", "-c", script], capture_output=True, text=True, env=env
                )

            pve_sym_out = tmp_path / "pve-sym-out"
            pve_sym_res = run_pve_fallback(symlink_zip, pve_sym_out)
            self.assertNotEqual(pve_sym_res.returncode, 0)
            self.assertFalse((pve_sym_out / "bin" / "link").exists())
            pve_safe_out = tmp_path / "pve-safe-out"
            pve_safe_res = run_pve_fallback(safe_zip, pve_safe_out)
            self.assertEqual(pve_safe_res.returncode, 0, pve_safe_res.stderr + pve_safe_res.stdout)
            self.assertTrue((pve_safe_out / "bin" / "cubexd").is_file())

    def test_pve_download_and_unpack_tempdirs_cleaned_on_success_and_failure(self):
        pve_text = PVE_SH.read_text(encoding="utf-8")
        start_marker = '    CHOSEN_ZIP=""\n'
        end_marker = '\n    if [ "$UNPACKED_OK" -eq 0 ] && [ "${OFFLINE_MODE:-0}" -ne 1 ]; then'
        snippet = pve_text.split(start_marker, 1)[1].split(end_marker, 1)[0]
        full_block = start_marker + snippet + "\n    CLEANUP_PVE_PKG_TMP\n    trap - EXIT INT TERM\n"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture_zip = tmp_path / "fixture.zip"
            make_zip(fixture_zip)
            user_pkg = tmp_path / "user-custom.zip"
            make_zip(user_pkg)
            sandbox_tmp = tmp_path / "tmp"
            sandbox_tmp.mkdir()

            def run_block(extra_env, pct_should_fail=False, pct_send_sigterm=False):
                if pct_send_sigterm:
                    pct_body = 'if [ "$1" = "exec" ]; then kill -TERM "$$"; fi; return 0'
                elif pct_should_fail:
                    pct_body = 'if [ "$1" = "push" ]; then return 1; fi; return 0'
                else:
                    pct_body = "return 0"
                script = f"""
set -e
. "{COMMON_SH}"
PVE_ARCH="amd64"
CT_ID="107"
cubex_resolve_latest_tag() {{ REL_TAG="v10.3.0"; }}
cubex_download_with_mirrors() {{ cp "{fixture_zip}" "$2"; return 0; }}
pct() {{
    {pct_body}
}}
{full_block}
printf 'POST_BLOCK_REACHED:%s\\n' "$UNPACKED_OK"
"""
                env = dict(os.environ, TMPDIR=str(sandbox_tmp), **extra_env)
                return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, env=env)

            # 1. Online download success leaves zero cubex-pve-dl.* or cubex_unpack.* residue.
            ok_res = run_block({"OFFLINE_MODE": "0"})
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr + ok_res.stdout)
            self.assertIn("POST_BLOCK_REACHED:1", ok_res.stdout)
            self.assertEqual(list(sandbox_tmp.iterdir()), [])

            # 2. Mid-push failure under set -e still cleans up both temp dirs via EXIT trap.
            fail_res = run_block({"OFFLINE_MODE": "0"}, pct_should_fail=True)
            self.assertNotEqual(fail_res.returncode, 0)
            self.assertNotIn("POST_BLOCK_REACHED", fail_res.stdout)
            self.assertEqual(list(sandbox_tmp.iterdir()), [])

            # 3. SIGTERM during '|| true'-guarded pct exec cleans up temp dirs AND aborts with exit 143 (never swallows signal).
            term_res = run_block({"OFFLINE_MODE": "0"}, pct_send_sigterm=True)
            self.assertEqual(term_res.returncode, 143, term_res.stderr + term_res.stdout)
            self.assertNotIn("POST_BLOCK_REACHED", term_res.stdout)
            self.assertEqual(list(sandbox_tmp.iterdir()), [])

            # 4. Custom --pkg archive is never deleted while UNPACK_TMP is cleaned up.
            pkg_res = run_block({"CUSTOM_PKG": str(user_pkg), "OFFLINE_MODE": "1"})
            self.assertEqual(pkg_res.returncode, 0, pkg_res.stderr + pkg_res.stdout)
            self.assertTrue(user_pkg.is_file())
            self.assertEqual(list(sandbox_tmp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
