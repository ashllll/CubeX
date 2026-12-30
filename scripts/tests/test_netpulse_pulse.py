#!/usr/bin/env python3
"""Tests for scripts/netpulse/pulse.py auth, paused gate, and timestamp parsing."""

import asyncio
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NETPULSE_DIR = os.path.join(ROOT, "scripts", "netpulse")
if NETPULSE_DIR not in sys.path:
    sys.path.insert(0, NETPULSE_DIR)

import pulse  # noqa: E402


class PulseAuthTest(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def test_token_env_precedence(self):
        with mock.patch.dict(os.environ, {
            "NETPULSE_CUBEX_TOKEN": "pulse-tok",
            "NETDOCTOR_CUBEX_TOKEN": "doctor-tok",
            "CUBEX_API_TOKEN": "api-tok",
        }, clear=True):
            self.assertEqual(pulse._resolve_cubex_token(), "pulse-tok")
        with mock.patch.dict(os.environ, {
            "NETDOCTOR_CUBEX_TOKEN": "doctor-tok",
            "CUBEX_API_TOKEN": "api-tok",
        }, clear=True):
            self.assertEqual(pulse._resolve_cubex_token(), "doctor-tok")
        with mock.patch.dict(os.environ, {"CUBEX_API_TOKEN": "api-tok"}, clear=True):
            self.assertEqual(pulse._resolve_cubex_token(), "api-tok")

    def test_token_from_credentials_directory(self):
        cred_dir = os.path.join(self._tmp.name, "creds")
        os.makedirs(cred_dir)
        with open(os.path.join(cred_dir, "cubex-token"), "w", encoding="utf-8") as f:
            f.write("cred-tok\n")
        with mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": cred_dir}, clear=True):
            self.assertEqual(pulse._resolve_cubex_token(), "cred-tok")

    def test_token_from_local_console_sessions(self):
        sessions_path = os.path.join(self._tmp.name, "store", "data", "console-sessions.json")
        os.makedirs(os.path.dirname(sessions_path))
        with open(sessions_path, "w", encoding="utf-8") as f:
            f.write('{"sessions": {"expired": "2000-01-01T00:00:00Z", "valid": "2099-01-01T00:00:00.123456789Z"}}')
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(pulse._resolve_cubex_token(), "valid")

    def test_fetch_sends_bearer_header(self):
        seen = []

        class FakeResponse:
            status = 200

            def read(self, n):
                return b'{"proxy_paused": false}'

        class FakeConnection:
            def __init__(self, host, timeout=None):
                self.host = host

            def request(self, method, path, headers=None, **kwargs):
                seen.append((method, path, dict(headers or {})))

            def getresponse(self):
                return FakeResponse()

            def close(self):
                pass

        with mock.patch.dict(os.environ, {"NETPULSE_CUBEX_TOKEN": "secret-token"}, clear=True):
            with mock.patch.object(pulse.http.client, "HTTPConnection", FakeConnection):
                result = pulse.fetch("/api/v1/system/status")
        self.assertEqual(result["proxy_paused"], False)
        self.assertEqual(seen[0][0], "GET")
        self.assertEqual(seen[0][2].get("Authorization"), "Bearer secret-token")

    def test_timestamp_normalizes_rfc3339nano_and_z(self):
        expected = datetime(2026, 12, 31, 2, 47, 47, 123456, tzinfo=timezone.utc).timestamp()
        self.assertAlmostEqual(pulse.timestamp("2026-12-31T02:47:47.123456789Z"), expected, places=6)
        expected_plain = datetime(2026, 12, 31, 2, 47, 47, tzinfo=timezone.utc).timestamp()
        self.assertAlmostEqual(pulse.timestamp("2026-12-31T02:47:47Z"), expected_plain, places=6)
        self.assertEqual(pulse.timestamp("not-a-date"), 0)
        self.assertEqual(pulse.timestamp(None), 0)

    def test_probe_runs_when_paused_state_unknown(self):
        ran = []
        sleep_calls = {"n": 0}

        async def fake_sleep(delay):
            sleep_calls["n"] += 1
            if sleep_calls["n"] == 1:
                return
            raise asyncio.CancelledError()

        def check():
            ran.append(True)
            return 1.0

        monitor = pulse.Pulse({})
        monitor.paused = None
        with mock.patch.object(pulse.asyncio, "sleep", side_effect=fake_sleep):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(monitor.probe("DNS代理", 2, 500, check, proxy=True))
        self.assertTrue(ran, "dataplane probe must run when paused state is unknown")

    def test_probe_skips_when_paused_true(self):
        ran = []
        sleep_calls = {"n": 0}

        async def fake_sleep(delay):
            sleep_calls["n"] += 1
            if sleep_calls["n"] == 1:
                return
            raise asyncio.CancelledError()

        def check():
            ran.append(True)
            return 1.0

        monitor = pulse.Pulse({})
        monitor.paused = True
        with mock.patch.object(pulse.asyncio, "sleep", side_effect=fake_sleep):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(monitor.probe("DNS代理", 2, 500, check, proxy=True))
        self.assertEqual(ran, [])

    def test_service_unit_has_supplementary_group(self):
        unit = os.path.join(ROOT, "scripts", "netpulse", "systemd", "rp5-netdoctor.service")
        with open(unit, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("SupplementaryGroups=rp5-netdoctor", text)


if __name__ == "__main__":
    unittest.main()
