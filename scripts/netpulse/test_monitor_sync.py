import asyncio
import json
import os
import random
import unittest
from pathlib import Path
from unittest.mock import patch

import netdoctor
import pulse as p
import user_inventory as ui


class MonitorHelpersPropertyTest(unittest.TestCase):
    def test_parse_failed_property(self):
        rng = random.Random(20261215)
        for _ in range(150):
            units = []
            names = []
            for i in range(rng.randrange(0, 8)):
                name = f"demo-{rng.randrange(1000)}.service"
                names.append(name)
                units.append({"active": "failed", "unit": name})
            raw = json.dumps(units)
            self.assertEqual(ui.parse_failed(raw), sorted(names))
            bad = list(units)
            if bad:
                bad[rng.randrange(len(bad))]["active"] = rng.choice(["active", "inactive", ""])
                self.assertIsNone(ui.parse_failed(json.dumps(bad)))
        for raw in ["not json", "[]", "{}", json.dumps([{"active": "failed", "unit": "bad name"}])]:
            expected = [] if raw == "[]" else None
            self.assertEqual(ui.parse_failed(raw), expected)

    def test_notification_sender_selection(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIs(p.notification_sender(), p.log_notice)
        with patch.dict(os.environ, {"NETPULSE_NOTIFY": "iphone"}):
            self.assertIs(p.notification_sender(), netdoctor.send_iphone)

    def test_env_parameterization(self):
        self.assertTrue(hasattr(netdoctor, "WAN") and hasattr(netdoctor, "LAN"))
        self.assertTrue(hasattr(p, "MODEL_HOST") and hasattr(p, "MODEL"))

    def test_ai_is_read_only_notification_only(self):
        self.assertFalse(hasattr(netdoctor, "refresh_auto"))
        self.assertFalse(hasattr(netdoctor, "repair"))
        self.assertNotIn("REFRESH_AUTO", netdoctor.PROMPT)
        self.assertNotIn("OBSERVE", netdoctor.PROMPT)
        state = {"reports": [{"id": 1, "faults": [netdoctor.PROXY_FAULT], "attempts": 0}], "outbox": []}
        original = json.dumps(state, ensure_ascii=False, sort_keys=True)
        self.assertTrue(netdoctor.deliver(state, 1000, lambda report: "代理出口探测失败，建议人工核查代理链路。"))
        report = state["reports"][0]
        self.assertEqual(report["diagnosis"], "代理出口探测失败，建议人工核查代理链路。")
        self.assertNotIn("refresh_requested", report)
        self.assertNotIn("repair", report)
        self.assertEqual(state["outbox"][-1]["title"], "只读诊断结果")
        self.assertNotIn("自动", state["outbox"][-1]["body"].split("\n\n", 1)[1])
        self.assertNotEqual(original, json.dumps(state, ensure_ascii=False, sort_keys=True))

    def test_ai_output_cannot_request_actions(self):
        with patch.object(netdoctor, "model_answer", return_value="正常标题\nREFRESH_AUTO\n建议人工核查。") as answer:
            with self.assertRaises(ValueError):
                netdoctor.ai_notice("测试", "观测记录正常")
        answer.assert_called_once()

    def base_obs(self):
        return {"paused": False, "domestic": {"cn": "ok"}, "mixed_proxy": {"proxy": "ok"},
                "dataplane": {"state": "healthy"}, "failed_services": [], "failed_user_services": {},
                "last_switch": {}}

    def new_state(self):
        return {"watch": {}, "reports": [], "notifications_started": True}

    def titles(self, state):
        return [item["title"] for item in state.get("outbox", [])]

    def test_transient_netdoctor_fault_stays_silent(self):
        state = self.new_state()
        netdoctor.record(state, 1000, self.base_obs(), {netdoctor.PROXY_FAULT}, lambda obs, now: {})
        self.assertFalse(state.get("outbox"))
        self.assertEqual(state["watch"][netdoctor.PROXY_FAULT]["fails"], 1)
        self.assertFalse(state["watch"][netdoctor.PROXY_FAULT]["notified"])
        netdoctor.record(state, 1060, self.base_obs(), set(), lambda obs, now: {})
        self.assertFalse(state.get("outbox"))
        self.assertIn(netdoctor.PROXY_FAULT, state["watch"])
        netdoctor.record(state, 1120, self.base_obs(), set(), lambda obs, now: {})
        self.assertFalse(state.get("outbox"))
        self.assertNotIn(netdoctor.PROXY_FAULT, state["watch"])
        self.assertFalse(state["reports"])

    def test_sustained_netdoctor_fault_notifies_once_and_recovers_once(self):
        state = self.new_state()
        for now in (1000, 1060, 1120, 1180, 1240, 1300, 1360, 1420, 1480):
            netdoctor.record(state, now, self.base_obs(), {netdoctor.PROXY_FAULT}, lambda obs, now: {})
        self.assertEqual(self.titles(state), ["发现异常"])
        self.assertEqual(len(state["reports"]), 1)
        state["outbox"].clear()
        netdoctor.record(state, 1540, self.base_obs(), {netdoctor.PROXY_FAULT}, lambda obs, now: {})
        self.assertEqual(self.titles(state), [])
        netdoctor.record(state, 1600, self.base_obs(), set(), lambda obs, now: {})
        self.assertEqual(self.titles(state), [])
        netdoctor.record(state, 1660, self.base_obs(), set(), lambda obs, now: {})
        self.assertEqual(self.titles(state), ["恢复已确认"])
        self.assertNotIn(netdoctor.PROXY_FAULT, state["watch"])
        self.assertIn("recovered", state["reports"][0])

    def test_report_delivery_failure_is_silent_and_success_is_notified(self):
        state = self.new_state()
        for now in (1000, 1060, 1120, 1180, 1240, 1300, 1360, 1420, 1480):
            netdoctor.record(state, now, self.base_obs(), {netdoctor.PROXY_FAULT}, lambda obs, now: {})
        state["outbox"].clear()
        self.assertTrue(netdoctor.deliver(state, 1500, lambda report: (_ for _ in ()).throw(ValueError("offline"))))
        self.assertEqual(self.titles(state), [])
        self.assertEqual(state["reports"][0]["attempts"], 1)
        self.assertIn("retry_at", state["reports"][0])
        self.assertTrue(netdoctor.deliver(state, 1600, lambda report: "代理出口探测失败，建议人工核查代理链路。"))
        self.assertEqual(self.titles(state), ["只读诊断结果"])

    def test_legacy_watch_without_notified_is_compatible(self):
        state = self.new_state()
        state["watch"][netdoctor.PROXY_FAULT] = {"since": 100, "samples": 1, "last": 100, "good": 0}
        netdoctor.record(state, 1000, self.base_obs(), {netdoctor.PROXY_FAULT}, lambda obs, now: {})
        self.assertTrue(state["watch"][netdoctor.PROXY_FAULT]["notified"])
        self.assertEqual(self.titles(state), [])
        netdoctor.record(state, 1060, self.base_obs(), set(), lambda obs, now: {})
        netdoctor.record(state, 1120, self.base_obs(), set(), lambda obs, now: {})
        self.assertEqual(self.titles(state), ["恢复已确认"])
        self.assertNotIn(netdoctor.PROXY_FAULT, state["watch"])

    def check_link_state(self, old_links, new_links, events=()):
        state = {"watch": {}, "reports": [], "latest": {"time": 940}, "interval_start": 940,
                 "link_counters": {"boot": "boot-1", "links": old_links}}
        with patch.object(netdoctor, "read_snapshot", return_value={"events": []}), \
                patch.object(netdoctor, "link_counters", return_value={"boot": "boot-1", "links": new_links}), \
                patch.object(netdoctor, "cubex", return_value={"data": {"events": list(events)}}):
            netdoctor.check_intervals(state, 1000, self.base_obs(), set())
        return state

    def test_cubex_tun_rebuild_is_silent_but_real_link_and_plane_faults_notify(self):
        state = self.check_link_state(
            {"wan0": [1, 0], "proxy20": [2, 0], "cubex-tun": [10, 0]},
            {"wan0": [1, 0], "proxy20": [2, 0], "cubex-tun": [11, 0]})
        self.assertIn("cubex-tun 接口已重建", [e["key"] for e in state["interval_events"]])
        self.assertFalse(state.get("outbox"))
        event = {"category": "HA_WATCHDOG", "level": "CRIT", "summary": "检测到数据面异常",
                 "ts_ms": 970000, "seq": 1, "repeat_count": 1}
        state = self.check_link_state(
            {"wan0": [1, 0], "proxy20": [2, 0], "cubex-tun": [11, 0]},
            {"wan0": [1, 0], "proxy20": [2, 1], "cubex-tun": [12, 0]}, events=[event])
        titles = self.titles(state)
        self.assertEqual(titles, ["巡检间隔内的异常"])
        body = state["outbox"][0]["body"]
        self.assertIn("proxy20 链路曾断开", body)
        self.assertIn("数据面健康检查异常", body)
        self.assertNotIn("cubex-tun", body)


class RepositoryMonitorSyncTest(unittest.TestCase):
    def test_systemd_units_reference_repo_monitor_scripts(self):
        root = Path(__file__).resolve().parent
        expected = {"rp5-netpulse.service": "pulse.py", "rp5-netdoctor.service": "netdoctor.py",
                    "rp5-netdoctor-users.service": "user_inventory.py", "rp5-netdoctor.timer": None}
        actual = {p.name for p in (root / "systemd").iterdir() if p.is_file()}
        self.assertEqual(actual, set(expected))
        for unit, script in expected.items():
            text = (root / "systemd" / unit).read_text()
            if script:
                self.assertIn(f"/usr/local/lib/rp5-netdoctor/{script}", text)
            else:
                self.assertIn("OnUnitActiveSec=60s", text)
        self.assertTrue((root / "cubex-netpulse.service").is_file())
        self.assertNotIn("restart cubex", (root / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
