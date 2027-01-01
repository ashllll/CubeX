#!/usr/bin/env python3
"""Local shell checks for release checksum enforcement; all downloads are fake."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
COMMON = os.path.join(ROOT, "scripts", "modules", "common.sh")
PAYLOAD_SHA256 = "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5"


class InstallerSHA256Test(unittest.TestCase):
    def run_shell(self, body, env=None):
        script = f'. "{COMMON}"\n{body}'
        return subprocess.run(["sh", "-c", script], text=True, capture_output=True, env=env)

    def test_installer_uses_published_fork_release_and_direct_checksum(self):
        installer = Path(ROOT, "install.sh").read_text()
        prefix = installer.split("cubex_sha256_file()", 1)[0]
        cmd = prefix + """
CUBEX_FASTEST_MIRROR=DIRECT
CUBEX_GH_MIRRORS=DIRECT
_cubex_http_get() {
    case "$1" in
        */main/meta.json) echo '{"version":"v99.0.0"}' ;;
        https://api.github.com/repos/ashllll/CubeX/releases/latest) echo '{"tag_name":"v1.2.3"}' ;;
        *) return 1 ;;
    esac
}
curl() { return 1; }
cubex_resolve_latest_tag ""
[ "$REL_TAG" = "v1.2.3" ]
"""
        proc = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(installer, Path(ROOT, "scripts/install.sh").read_text())
        self.assertIn('https://github.com/${CUBEX_RELEASE_REPO}/releases/download/${_cfes_tag}/SHA256SUMS', installer)

    def test_unsafe_release_tags_are_rejected_before_download(self):
        result = self.run_shell("""
CUBEX_RELEASE_REPO=example-owner/CubeX
CUBEX_FASTEST_MIRROR=DIRECT
CUBEX_GH_MIRRORS=DIRECT
_cubex_http_get() {
    case "$1" in
        */releases/latest) printf '{"tag_name":"%s"}' "$bad" ;;
        *) echo "unexpected checksum fetch" >&2; return 1 ;;
    esac
}
curl() { printf 'Location: https://example.com/releases/tag/%s\\r\\n' "$bad"; }
for bad in v1..2 v1/invalid v1?preview v2. 'v2 bad' 'v1#test'; do
    cubex_resolve_latest_tag "" || exit 1
    [ "$REL_TAG" = "$CUBEX_DEFAULT_TAG" ] || exit 2
    if cubex_resolve_latest_tag "$bad"; then exit 3; fi
    if cubex_fetch_expected_sha256 "$bad" CubeX.zip; then exit 4; fi
done
_cubex_http_get() { return 1; }
bad=v3.2.1
cubex_resolve_latest_tag "" && [ "$REL_TAG" = v3.2.1 ] || exit 5
cubex_resolve_latest_tag v1.2.3-rc.1 && [ "$REL_TAG" = v1.2.3-rc.1 ]
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("unexpected checksum fetch", result.stderr)

    def test_missing_or_malformed_expected_hash_fails_closed(self):
        for expected in ("", "abcd", "g" * 64):
            with self.subTest(expected=expected):
                result = self.run_shell(
                    f'''REL_TAG=v10.0
cubex_fetch_expected_sha256() {{ printf '%s' '{expected}'; }}
cubex_ordered_mirrors() {{ printf 'DIRECT\\n'; }}
cubex_probe_fastest_mirror() {{ :; }}
curl() {{ echo called > "$CURL_MARKER"; return 1; }}
CURL_MARKER="$(mktemp)"
rm -f "$CURL_MARKER"
if cubex_download_with_mirrors https://example.invalid/CubeX.zip "$CURL_MARKER.zip" zip_is_valid 1 0; then exit 21; fi
[ ! -e "$CURL_MARKER" ]
'''
                )
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_expected_hash_fetch_requires_an_exact_asset_entry(self):
        result = self.run_shell(
            f'''cubex_ordered_mirrors() {{ printf 'DIRECT\\n'; }}
_cubex_http_get() {{ printf '%s  %s\\n' '{PAYLOAD_SHA256}' 'CubeX.zip'; }}
[ "$(cubex_fetch_expected_sha256 v10.0 CubeX.zip)" = "{PAYLOAD_SHA256}" ]
if cubex_fetch_expected_sha256 v10.0 missing.zip; then exit 22; fi
'''
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_matching_hash_download_is_accepted_and_mismatch_discarded(self):
        for expected, wanted_rc, wanted_file in (
            (PAYLOAD_SHA256, 0, True),
            ("0" * 64, 1, False),
        ):
            with self.subTest(expected=expected):
                with tempfile.TemporaryDirectory() as tmp:
                    dest = os.path.join(tmp, "package.zip")
                    result = self.run_shell(
                        f'''REL_TAG=v10.0
cubex_fetch_expected_sha256() {{ printf '%s' '{expected}'; }}
cubex_ordered_mirrors() {{ printf 'DIRECT\\n'; }}
cubex_probe_fastest_mirror() {{ :; }}
curl() {{ while [ "$#" -gt 0 ]; do if [ "$1" = "-o" ]; then shift; printf payload > "$1"; return 0; fi; shift; done; return 1; }}
zip_is_valid() {{ [ -s "$1" ]; }}
cubex_download_with_mirrors https://example.invalid/CubeX.zip "{dest}" zip_is_valid 1 0
'''
                    )
                    self.assertEqual(result.returncode, wanted_rc, result.stderr + result.stdout)
                    self.assertEqual(os.path.exists(dest), wanted_file)

    def test_hash_tool_failure_is_not_a_success(self):
        with tempfile.TemporaryDirectory() as empty_path, tempfile.NamedTemporaryFile() as payload:
            env = os.environ.copy()
            env["EMPTY_TOOL_PATH"] = empty_path
            result = self.run_shell(
                f'''PATH="$EMPTY_TOOL_PATH"
if cubex_verify_sha256 "{payload.name}" "{PAYLOAD_SHA256}"; then exit 31; fi
''',
                env,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_hash_program_failure_with_valid_looking_output_fails(self):
        with tempfile.TemporaryDirectory() as tools_dir, tempfile.NamedTemporaryFile() as payload:
            fake = os.path.join(tools_dir, "sha256sum")
            with open(fake, "w", encoding="utf-8") as f:
                f.write(f"#!/bin/sh\nprintf '%s  %s\\n' '{PAYLOAD_SHA256}' \"$1\"\nexit 1\n")
            os.chmod(fake, 0o755)
            env = os.environ.copy()
            env["PATH"] = tools_dir + os.pathsep + env["PATH"]
            result = self.run_shell(
                f'''if cubex_verify_sha256 "{payload.name}" "{PAYLOAD_SHA256}"; then exit 32; fi
''',
                env,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_failed_atomic_move_does_not_report_download_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "package.zip")
            result = self.run_shell(
                f'''REL_TAG=v10.0
cubex_fetch_expected_sha256() {{ printf '%s' '{PAYLOAD_SHA256}'; }}
cubex_ordered_mirrors() {{ printf 'DIRECT\\n'; }}
cubex_probe_fastest_mirror() {{ :; }}
curl() {{ while [ "$#" -gt 0 ]; do if [ "$1" = "-o" ]; then shift; printf payload > "$1"; return 0; fi; shift; done; return 1; }}
zip_is_valid() {{ [ -s "$1" ]; }}
mv() {{ return 1; }}
if cubex_download_with_mirrors https://example.invalid/CubeX.zip "{dest}" zip_is_valid 1 0; then exit 33; fi
[ ! -e "{dest}" ]
'''
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_explicit_offline_zip_remains_usable_and_dist_is_not_auto_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = os.path.join(tmp, "offline.zip")
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("bin/cubexd", "fixture")
            result = self.run_shell(
                f'''OFFLINE_MODE=1
CUSTOM_PKG="{package}"
[ -f "$CUSTOM_PKG" ] && [ -r "$CUSTOM_PKG" ] && zip_is_valid "$CUSTOM_PKG"
'''
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

        linux = Path(ROOT, "scripts/modules/platform_linux.sh").read_text()
        pve = Path(ROOT, "scripts/modules/platform_pve_host.sh").read_text()
        self.assertNotIn("../dist/release/CubeX-", linux + pve)
        self.assertNotIn("../dist/cubexd-linux-", linux + pve)
        self.assertIn("NEED_DOWNLOAD=0", linux)
        self.assertIn("cubex_download_with_mirrors", linux)
        self.assertIn("cubex_download_with_mirrors", pve)


if __name__ == "__main__":
    unittest.main()
