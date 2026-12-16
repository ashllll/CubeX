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


if __name__ == "__main__":
    unittest.main()
