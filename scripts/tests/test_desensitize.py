#!/usr/bin/env python3
"""Fail-closed and multi-layout tests for scripts/desensitize.py."""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import desensitize  # noqa: E402


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)


def _write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class DesensitizeTest(unittest.TestCase):
    def _populate_layout(self, root, personal_cidr, idx):
        data_dir = os.path.join(root, "data")
        etc_dir = os.path.join(root, "etc")
        os.makedirs(data_dir, exist_ok=True)
        os.makedirs(etc_dir, exist_ok=True)
        _write_json(os.path.join(data_dir, "config.ir.json"), {
            "subscriptions": [{"name": "sub"}],
            "proxies": [{"name": f"Node{idx}"}],
            "device_policies": [{"name": "pc"}],
            "network": {"clash_secret": f"clash-sec-{idx}", "mixed_port": 7890},
            "groups": [
                {"name": "香港自动", "category": "region", "proxies": [f"Node{idx}"], "now": f"Node{idx}"},
                {"name": "AI", "category": "business", "proxies": [f"Node{idx}", "DIRECT"], "now": f"Node{idx}"},
            ],
        })
        _write_json(os.path.join(etc_dir, "config.json"), {
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": f"sb-sec-{idx}"}},
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": [f"Node{idx}", "direct"]},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {
                "rules": [
                    {"source_ip_cidr": [personal_cidr]},
                    {"domain": ["example.com"]},
                ]
            },
        })
        _write_text(
            os.path.join(etc_dir, "config.yaml"),
            "secret: mh-sec-{0}\nproxies:\n  - name: Node{0}\n    type: ss\nproxy-groups:\n  - name: proxy\nrules:\n  - SRC-IP-CIDR,{1},DIRECT\n  - DOMAIN,example.com,DIRECT\n".format(
                idx, personal_cidr
            ),
        )
        _write_json(os.path.join(data_dir, "wireguard.json"), {
            "config": {"private_key": "sec", "public_key": "pub", "endpoint_host": "host", "cloud_ddns": "ddns"},
            "peers": [{"public_key": "peer"}],
        })
        _write_json(os.path.join(data_dir, "host-config.json"), {"password": "pw", "host": "router"})
        _write_json(os.path.join(data_dir, "ros-config.json"), {"password": "pw", "host": "router", "private_key": "k"})
        _write_json(os.path.join(data_dir, "glados-config.json"), {
            "cookie": "c", "sub_url": "https://example.com/sub", "email": "a@example.com",
            "points": 42, "left_days": "10", "synced_nodes": 3, "last_checkin_status": "ok", "enabled": True,
        })
        for name in (
            "console-auth.json", "console-sessions.json", "ai-config.json",
            "portable_export.json", "portable_sub.json", "portable_sub_abc.json",
            "lkg.json", "config.last-known-good.json", "commit_confirm.json",
            "cache.db", "singbox_cache.db", "singbox_cache.db-wal",
        ):
            _write_text(os.path.join(data_dir, name), "secret")
        _write_json(os.path.join(data_dir, "sub_snapshots", "snap_1.json"), {
            "sub_url": "https://example.com/private-sub-token",
            "nodes": [{"name": f"Node{idx}", "password": "raw"}],
        })
        _write_text(os.path.join(data_dir, "keep.json"), json.dumps({"keep": True}))
        _write_text(os.path.join(data_dir, "app.log"), "log")

    def test_scrubs_all_layouts_and_removes_v10_secrets(self):
        personal_cidr = "192." + "168.55.10/32"
        with tempfile.TemporaryDirectory() as tmp:
            for idx, base in enumerate(("", "store", "app", os.path.join("app", "store"))):
                root = os.path.join(tmp, base) if base else tmp
                self._populate_layout(root, personal_cidr, idx)
            backup_dir = os.path.join(tmp, "ros_backup")
            _write_text(os.path.join(backup_dir, "old.txt"), "old")
            desensitize.desensitize(tmp)

            self.assertFalse(os.path.exists(backup_dir))
            for base in ("", "store", "app", os.path.join("app", "store")):
                root = os.path.join(tmp, base) if base else tmp
                data_dir = os.path.join(root, "data")
                etc_dir = os.path.join(root, "etc")
                for name in (
                    "console-auth.json", "console-sessions.json", "ai-config.json",
                    "portable_export.json", "portable_sub.json", "portable_sub_abc.json",
                    "lkg.json", "config.last-known-good.json", "commit_confirm.json",
                    "sub_snapshots",
                    "cache.db", "singbox_cache.db", "singbox_cache.db-wal", "app.log",
                ):
                    self.assertFalse(os.path.exists(os.path.join(data_dir, name)), name)
                self.assertTrue(os.path.isfile(os.path.join(data_dir, "keep.json")))

                with open(os.path.join(data_dir, "config.ir.json"), encoding="utf-8") as f:
                    ir = json.load(f)
                self.assertEqual(ir["subscriptions"], [])
                self.assertEqual(ir["proxies"], [])
                self.assertEqual(ir["device_policies"], [])
                self.assertEqual(ir["network"]["clash_secret"], "")
                self.assertEqual(ir["groups"][0]["proxies"], ["DIRECT"])
                self.assertEqual(ir["groups"][1]["proxies"], ["DIRECT"])

                with open(os.path.join(etc_dir, "config.json"), encoding="utf-8") as f:
                    sb = json.load(f)
                self.assertEqual(sb["experimental"]["clash_api"]["secret"], "")
                self.assertEqual(len(sb["route"]["rules"]), 1)
                self.assertEqual(sb["route"]["rules"][0], {"domain": ["example.com"]})
                selector = [o for o in sb["outbounds"] if o["type"] == "selector"][0]
                self.assertEqual(selector["outbounds"], ["direct"])

                with open(os.path.join(etc_dir, "config.yaml"), encoding="utf-8") as f:
                    yaml_text = f.read()
                self.assertIn('secret: ""', yaml_text)
                self.assertNotIn("mh-sec-", yaml_text)
                self.assertIn("proxies: []", yaml_text)
                self.assertNotIn("SRC-IP-CIDR," + personal_cidr, yaml_text)
                self.assertIn("DOMAIN,example.com,DIRECT", yaml_text)

                with open(os.path.join(data_dir, "wireguard.json"), encoding="utf-8") as f:
                    wg = json.load(f)
                self.assertEqual(wg["config"]["private_key"], "")
                self.assertEqual(wg["peers"], [])
                with open(os.path.join(data_dir, "host-config.json"), encoding="utf-8") as f:
                    host = json.load(f)
                self.assertEqual(host["password"], "")
                self.assertEqual(host["host"], "")
                with open(os.path.join(data_dir, "glados-config.json"), encoding="utf-8") as f:
                    glados = json.load(f)
                self.assertEqual(glados["cookie"], "")
                self.assertEqual(glados["enabled"], False)

    def test_fails_closed_on_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "data"))
            _write_text(os.path.join(tmp, "data", "config.ir.json"), "{not-json")
            with self.assertRaises(Exception):
                desensitize.desensitize(tmp)

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "data"))
            _write_text(os.path.join(tmp, "data", "host-config.json"), "{not-json")
            with self.assertRaises(Exception):
                desensitize.desensitize(tmp)

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "data"))
            _write_text(os.path.join(tmp, "data", "glados-config.json"), "{not-json")
            with self.assertRaises(Exception):
                desensitize.desensitize(tmp)

    def test_fails_closed_when_secret_removal_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            _write_text(os.path.join(data_dir, "console-auth.json"), "secret")
            target = os.path.abspath(os.path.join(data_dir, "console-auth.json"))
            real_remove = os.remove

            def guarded_remove(path):
                if os.path.abspath(path) == target:
                    raise PermissionError("simulated removal failure")
                return real_remove(path)

            with mock.patch.object(desensitize.os, "remove", side_effect=guarded_remove):
                with self.assertRaises(RuntimeError):
                    desensitize.desensitize(tmp)

    def test_discover_layouts_finds_all_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            for base in ("", "store", "app", os.path.join("app", "store")):
                os.makedirs(os.path.join(tmp, base, "data") if base else os.path.join(tmp, "data"))
            layouts = desensitize.discover_layouts(tmp)
            self.assertEqual(len(layouts), 4)


if __name__ == "__main__":
    unittest.main()
