#!/usr/bin/env python3
"""Regression tests for netdoctor RFC3339Nano timestamp parsing and locked-console reporting."""

import unittest
import netdoctor


class NetdoctorAuthTimestampTest(unittest.TestCase):
    def test_timestamp_parses_go_rfc3339_nano_and_5digit_fractional_z(self):
        # 9-digit nanoseconds with trailing Z (Go time.Time UTC JSON)
        ts9 = netdoctor.timestamp("2027-01-06T17:02:03.123456789Z")
        self.assertGreater(ts9, 1790000000)

        # 5-digit trailing-zero-trimmed fractional seconds (breaks raw Python <3.11 fromisoformat)
        ts5 = netdoctor.timestamp("2027-01-07T01:02:03.12345+08:00")
        self.assertAlmostEqual(ts9, ts5, places=4)

        # Plain second precision
        ts0 = netdoctor.timestamp("2027-01-06T17:02:03Z")
        self.assertGreater(ts0, 1790000000)


if __name__ == "__main__":
    unittest.main()
