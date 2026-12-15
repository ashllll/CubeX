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


if __name__ == "__main__":
    unittest.main()
