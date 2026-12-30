#!/usr/bin/env python3
"""Regression tests for installer shell hardening, Docker entrypoint, workflows, safe reload, and fnOS packaging."""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import build_installers  # noqa: E402
import build_fnos_fpk  # noqa: E402
import cubex_safe_reload  # noqa: E402


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


class InstallerShellHardeningTest(unittest.TestCase):
    def test_firewall_bypass_restricted_in_openwrt_and_istoreos(self):
        for rel in (
            "scripts/modules/platform_openwrt_docker.sh",
            "scripts/modules/platform_istoreos_run.sh",
        ):
            text = read(rel)
            start = text.index("firewall.cubex_bypass=rule")
            end_marker = "firewall.cubex_bypass.target='ACCEPT'"
            end = text.index(end_marker, start) + len(end_marker)
            block = text[start:end]
            self.assertIn("firewall.cubex_bypass.family='ipv4'", block, rel)
            self.assertIn("firewall.cubex_bypass.src='lan'", block, rel)
            self.assertIn("firewall.cubex_bypass.dest='*'", block, rel)
            self.assertIn("firewall.cubex_bypass.dest_ip='198.18.0.0/15'", block, rel)
            self.assertIn("firewall.cubex_bypass.proto='all'", block, rel)
            self.assertIn("firewall.cubex_bypass.target='ACCEPT'", block, rel)
            self.assertNotIn("firewall.cubex_bypass.src='*'", block, rel)
            self.assertNotIn("counter return", text, rel)
            self.assertIn("/usr/share/nftables.d/chain-pre/forward/10-cubex-offload-exempt.nft", text, rel)

    def test_openwrt_dhcp_dns_backup_restore_and_watchdog_route(self):
        text = read("scripts/modules/platform_openwrt_docker.sh")
        backup_idx = text.index('if [ ! -f "${OW_DATA_DIR}/dhcp_dns.cubex.bak" ]')
        modify_idx = text.index("uci set dhcp.@dnsmasq[0].rebind_protection='0'")
        self.assertLess(backup_idx, modify_idx)
        backup_block = text[backup_idx:modify_idx]
        for key in (
            "dhcp.@dnsmasq[0].rebind_protection",
            "dhcp.lan.dns_service",
            "dhcp.lan.ra_dns",
        ):
            self.assertIn(key, backup_block)
        self.assertIn("printf '%s\\n%s\\n%s\\n'", backup_block)
        uninstall = text[text.index('cat <<EOF > "${OW_DATA_DIR}/uninstall.sh"'):]
        self.assertIn("dhcp_dns.cubex.bak", uninstall)
        self.assertIn("dhcp.@dnsmasq[0].rebind_protection=", uninstall)
        self.assertIn("dhcp.lan.dns_service=", uninstall)
        self.assertIn("dhcp.lan.ra_dns=", uninstall)
        self.assertIn('SHIM_IP="${SHIM_IP}"', text)
        self.assertIn('ROUTER_IP="${ROUTER_IP}"', text)
        self.assertIn(
            'docker exec "${CONTAINER_NAME}" ip route replace "${ROUTER_IP}/32" via "${SHIM_IP}" dev eth0 >/dev/null 2>&1 || true',
            text,
        )

    def test_istoreos_mktemp_and_core_copy_warning(self):
        text = read("scripts/modules/platform_istoreos_run.sh")
        self.assertIn('mktemp -d "${TMPDIR:-/tmp}/cubex_istore_run.XXXXXX"', text)
        self.assertNotIn("cubex_istore_run_$$", text)
        self.assertIn("for _stage_core in mihomo sing-box; do", text)
        self.assertIn("chmod 0755", text)
        self.assertIn("for _stage_geo in geoip.dat GeoIP.dat geoip.metadb geosite.dat; do", text)
        self.assertIn("chmod 0644", text)
        self.assertIn("no proxy core (mihomo / sing-box) was found in the payload; dataplane is NOT ready", text)

    def test_build_installers_bundles_staged_cores_geodata(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "dist"))
            os.makedirs(os.path.join(tmp, "packaging", "defaults", "data"))
            os.makedirs(os.path.join(tmp, "etc", "rules"))
            os.makedirs(os.path.join(tmp, "bin", "amd64"))
            os.makedirs(os.path.join(tmp, "modules"))
            with open(os.path.join(tmp, "dist", "cubexd-linux-amd64"), "wb") as f:
                f.write(b"control-plane")
            with open(os.path.join(tmp, "dist", "cubex-linux-amd64"), "wb") as f:
                f.write(b"cli")
            with open(os.path.join(tmp, "meta.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "v10.2.9"}, f)
            with open(os.path.join(tmp, "packaging", "defaults", "data", "config.ir.json"), "w", encoding="utf-8") as f:
                json.dump({"meta": {}}, f)
            with open(os.path.join(tmp, "modules", "istoreos_uninstall.sh"), "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexit 0\n")
            with open(os.path.join(tmp, "etc", "rules", "demo.srs"), "wb") as f:
                f.write(b"rule")
            with open(os.path.join(tmp, "bin", "amd64", "mihomo"), "wb") as f:
                f.write(b"mihomo-bytes")
            with open(os.path.join(tmp, "bin", "amd64", "sing-box"), "wb") as f:
                f.write(b"singbox-bytes")
            for geo_name in ("GeoIP.dat", "geosite.dat", "geoip.dat"):
                with open(os.path.join(tmp, "etc", geo_name), "wb") as f:
                    f.write(geo_name.encode())

            old_root, old_mod = build_installers.ROOT, build_installers.MODULES_DIR
            build_installers.ROOT = tmp
            build_installers.MODULES_DIR = os.path.join(tmp, "modules")
            try:
                payload = build_installers._build_istoreos_payload_tgz("amd64")
            finally:
                build_installers.ROOT = old_root
                build_installers.MODULES_DIR = old_mod

            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}
            self.assertIn("bin/mihomo", members)
            self.assertIn("bin/sing-box", members)
            self.assertEqual(members["bin/mihomo"].mode, 0o755)
            self.assertIn("etc/GeoIP.dat", members)
            self.assertIn("etc/geosite.dat", members)
            self.assertIn("etc/geoip.dat", members)
            self.assertEqual(members["etc/geosite.dat"].mode, 0o644)
            self.assertGreater(
                build_installers.ISTOREOS_RUN_SIZE_LIMIT_BYTES_WITH_CORES,
                build_installers.ISTOREOS_RUN_SIZE_LIMIT_BYTES,
            )

    def test_docker_entrypoint_forwards_signals(self):
        text = read("scripts/docker/entrypoint.sh")
        self.assertIn("trap '_forward_signal' TERM INT QUIT", text)
        self.assertIn("_STOP=1", text)
        self.assertIn('kill -TERM "$_CHILD_PID"', text)
        self.assertIn('/app/bin/cubexd -dir /app -listen ":${LISTEN_PORT}" "$@" &', text)
        self.assertIn('wait "$_CHILD_PID" || _rc=$?', text)
        self.assertIn('if [ "$_STOP" -eq 1 ]; then', text)
        res = subprocess.run(["sh", "-n", os.path.join(ROOT, "scripts", "docker", "entrypoint.sh")])
        self.assertEqual(res.returncode, 0)

    def test_workflows_job_env_ref_and_curl_fail(self):
        dp = read(".github/workflows/docker-publish.yml")
        dp_job = dp.split("    steps:", 1)[0]
        self.assertIn("DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}", dp_job)
        self.assertIn("DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}", dp_job)
        self.assertNotIn("curl -sL", dp)
        self.assertNotIn("curl -sLo", dp)
        self.assertIn("curl -fsSLo etc/geosite.dat", dp)
        self.assertIn("curl -fsSLo etc/GeoIP.dat", dp)

        ra = read(".github/workflows/release-assets.yml")
        ra_job = ra.split("    steps:", 1)[0]
        self.assertIn("DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}", ra_job)
        self.assertIn("DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}", ra_job)
        self.assertIn('ref = f"{image}@{digest}"', ra)
        self.assertNotIn("fyasshole/cubex@{digest}", ra)

        dd = read(".github/workflows/dockerhub-description.yml")
        dd_job = dd.split("    steps:", 1)[0]
        self.assertIn("DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}", dd_job)
        self.assertIn("DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}", dd_job)
        for workflow in (dp, ra, dd):
            self.assertRegex(workflow, r"if: env\.DOCKERHUB_USERNAME != ''")

    def test_platform_linux_temp_staging_and_wrapper(self):
        text = read("scripts/modules/platform_linux.sh")
        self.assertNotIn('TMP_ZIP="/tmp/${ZIP_NAME}"', text)
        self.assertIn('TMP_DL_DIR=$(mktemp -d "${TMPDIR:-/tmp}/cubex-native.XXXXXX")', text)
        dl_idx = text.index('cubex_resolve_latest_tag "${CUSTOM_VER:-}"')
        dl_branch = text[dl_idx:]
        self.assertLess(dl_branch.index("_pl_verified=1"), dl_branch.index("systemctl stop cubex"))
        self.assertIn('zip_extract_pkg "$TMP_ZIP" "$_pl_stage" "0"', text)
        self.assertIn('exec docker exec cubex /app/bin/cubex "$@"', text)
        self.assertIn("_curl_api()", text)
        self.assertIn("--config -", text)
        self.assertIn("curl -fsS", text)
        self.assertIn("Authorization: Bearer %s", text)
        self.assertNotIn('curl -s http://127.0.0.1:${APP_PORT}', text)

    def test_safe_reload_uses_mkdtemp(self):
        text = read("scripts/cubex_safe_reload.py")
        self.assertNotIn("/tmp/cubex-safe-reload-probe-", text)
        self.assertNotIn("/tmp/cubex-safe-reload-failover-", text)
        self.assertIn('tempfile.mkdtemp(prefix="cubex-safe-reload-probe-")', text)
        self.assertIn('tempfile.mkdtemp(prefix="cubex-safe-reload-failover-")', text)
        compile(cubex_safe_reload.REMOTE_SANDBOX_PROBE_PY, "probe.py", "exec")
        compile(cubex_safe_reload.REMOTE_FAILOVER_DRILL_PY, "failover.py", "exec")


class FnosPackagingTest(unittest.TestCase):
    def test_paths_are_root_anchored(self):
        text = read("scripts/build_fnos_fpk.py")
        self.assertIn('tools_dir = os.path.join(ROOT_DIR, "tools")', text)
        self.assertIn('pkg_dir = os.path.join(ROOT_DIR, "packaging", "fnos")', text)
        self.assertIn('src_logo = os.path.join(ROOT_DIR, "assets", "logo.png")', text)
        self.assertIn('dist_dir = os.path.join(ROOT_DIR, "dist-fpk")', text)

    def test_fnpack_binary_magic_and_sha_validation(self):
        if sys.platform == "win32":
            magic = b"MZ"
        elif sys.platform == "darwin":
            magic = b"\xcf\xfa\xed\xfe"
        else:
            magic = b"\x7fELF"
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "fnpack")
            with open(bin_path, "wb") as f:
                f.write(magic + b"fnpack-payload")
            with open(bin_path, "rb") as rf:
                digest = hashlib.sha256(rf.read()).hexdigest()
            with mock.patch.dict(build_fnos_fpk.FNPACK_SHA256_PINS, {"win32": "", "darwin": "", "linux": ""}):
                with mock.patch.dict(os.environ, {"CUBEX_FNPACK_SHA256": digest}, clear=False):
                    ok, _ = build_fnos_fpk._verify_fnpack_binary(bin_path)
                    self.assertTrue(ok)
                with mock.patch.dict(os.environ, {"CUBEX_FNPACK_SHA256": "0" * 64}, clear=False):
                    ok, info = build_fnos_fpk._verify_fnpack_binary(bin_path)
                    self.assertFalse(ok)
                    self.assertIn("sha256", info)
                with mock.patch.dict(os.environ, {}, clear=True):
                    ok, _ = build_fnos_fpk._verify_fnpack_binary(bin_path)
                    self.assertTrue(ok)
            with open(bin_path, "wb") as f:
                f.write(b"not-an-executable")
            with mock.patch.dict(os.environ, {}, clear=True):
                ok, info = build_fnos_fpk._verify_fnpack_binary(bin_path)
                self.assertFalse(ok)
                self.assertIn("magic", info)

    def test_prepare_tree_anchors_root_and_writes_uninstall_cleanup(self):
        with tempfile.TemporaryDirectory() as root_tmp, tempfile.TemporaryDirectory() as cwd_tmp:
            old_root = build_fnos_fpk.ROOT_DIR
            old_cwd = os.getcwd()
            build_fnos_fpk.ROOT_DIR = root_tmp
            os.chdir(cwd_tmp)
            try:
                pkg = build_fnos_fpk.prepare_fnos_project_tree(arch="x86_64", platform="x86")
                self.assertEqual(pkg, os.path.join(root_tmp, "packaging", "fnos"))
                self.assertFalse(os.path.exists(os.path.join(cwd_tmp, "packaging", "fnos")))
                cb_path = os.path.join(pkg, "cmd", "uninstall_callback")
                with open(cb_path, encoding="utf-8") as f:
                    cb = f.read()
                for line in (
                    "nft delete table inet cubex_symbiotic 2>/dev/null || true",
                    "nft delete table inet cubex 2>/dev/null || true",
                    "ip rule del table 2022 2>/dev/null || true",
                    "ip link del cubex-tun 2>/dev/null || true",
                    "ip link del cubex-tun-a 2>/dev/null || true",
                    "ip link del cubex-tun-b 2>/dev/null || true",
                ):
                    self.assertIn(line, cb)
            finally:
                build_fnos_fpk.ROOT_DIR = old_root
                os.chdir(old_cwd)

    def test_repo_uninstall_callback_contains_cleanup(self):
        text = read("packaging/fnos/cmd/uninstall_callback")
        self.assertIn("nft delete table inet cubex_symbiotic 2>/dev/null || true", text)
        self.assertIn("ip link del cubex-tun-b 2>/dev/null || true", text)


if __name__ == "__main__":
    unittest.main()
