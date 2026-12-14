import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pulse as p


class Detection(unittest.TestCase):
    def setUp(self):
        self.m = p.Pulse({})

    def test_invalid_addresses_stop_before_probing(self):
        with patch.dict(p.PINGS, {"网关": ""}):
            with self.assertRaisesRegex(ValueError, "NETPULSE_GATEWAY"):
                asyncio.run(self.m.run(p.log_notice))
        with patch.dict(p.PINGS, {"网关": "192.0.2.1"}), patch.object(p, "DNS_SERVER", "bad"):
            with self.assertRaisesRegex(ValueError, "NETPULSE_DNS"):
                asyncio.run(self.m.run(p.log_notice))

    def test_log_delivery_retries_write_failure(self):
        self.m.record("直连HTTPS", 100, "超时", 2000)
        self.m.prepare(104)
        with patch("builtins.print", side_effect=OSError()):
            self.assertTrue(p.flush_notices(self.m.state, 104, p.log_notice))
        self.assertEqual(len(self.m.state["outbox"]), 1)
        with patch("builtins.print") as write:
            self.assertFalse(p.flush_notices(self.m.state, 110, p.log_notice))
            self.assertTrue(p.flush_notices(self.m.state, 164, p.log_notice))
        write.assert_called_once()
        self.assertIn("直连HTTPS 超时", write.call_args.args[1])
        self.assertFalse(self.m.state["outbox"])

    def quick(self, name, t):
        self.m.record(name, t, "无回包", 800)
        self.m.record(name, t+1, "", 20)
        self.assertIn(name, self.m.active)
        self.m.record(name, t+2, "", 20)
        self.assertNotIn(name, self.m.active)

    def test_transient_and_rate_limit(self):
        name = "公网IPv4甲 ICMP"
        self.quick(name, 100)
        self.m.prepare(102)
        self.assertNotIn("outbox", self.m.state)
        self.m.prepare(103)
        body = self.m.state["outbox"].pop()["body"]
        self.assertIn("无回包", body)
        self.assertIn("连续两次", body)
        self.quick(name, 115)
        self.m.prepare(118)
        self.assertFalse(self.m.state["outbox"])
        self.m.record("代理HTTPS", 120, "TimeoutError", 2000)
        self.m.prepare(124)
        self.assertIn("尚未确认恢复", self.m.state["outbox"][0]["body"])
        self.assertEqual(len(self.m.state["history"]), 5)
        s = self.m.snapshot(125)["probes"][name]
        self.assertEqual((s["no_reply"],s["samples"],s["max_ms"]),(2,6,800))
        self.assertNotIn(name, self.m.snapshot(200)["probes"])

    def test_offline_does_not_lose_recovery_or_grow_queue(self):
        self.m.record("DNS", 100, "超时", 1000)
        self.m.prepare(104)
        p.flush_notices(self.m.state, 104, lambda *_: {"ok": False})
        self.m=p.Pulse(json.loads(json.dumps(self.m.state)))
        self.m.record("DNS", 106, "", 50)
        self.m.record("DNS", 108, "", 60)
        self.m.prepare(165)
        self.assertEqual(len(self.m.state["outbox"]), 1)
        self.assertIn("DNS", self.m.waiting)
        p.flush_notices(self.m.state, 165, lambda *_: {"ok": True})
        self.m.prepare(166)
        self.assertIn("连续两次", self.m.state["outbox"][0]["body"])

    def test_host_errors_restart_and_wrap(self):
        a = {"Tcp:CurrEstab":3, "Tcp:OutSegs":100, "Tcp:RetransSegs":20, "Udp6InErrors":2,
             **{k+".rx":1 for k in p.INTERFACES}}
        b = dict(a, **{"Tcp:OutSegs":300,"Tcp:RetransSegs":45,"Udp6InErrors":3})
        self.assertEqual(p.network_stats(a, {})[1], {})
        self.m.update_metrics("network", 1, *p.network_stats(b, a))
        self.assertEqual(set(self.m.active), {"TCP重传","Udp6InErrors"})
        self.m=p.Pulse(json.loads(json.dumps(self.m.state)))
        for i in (2,3):
            self.m.update_metrics("network", i, *p.network_stats(a, b))
        self.assertFalse(self.m.active)

    def test_tcp_bursts_are_recorded_without_push(self):
        for start in (100, 115, 130):
            for t in range(start, start+11):
                self.m.record("TCP重传", t, "重传增加50" if t < start+9 else None, group="network")
                self.m.prepare(t)
        self.m.prepare(300)
        self.assertFalse(self.m.state.get("outbox"))
        self.assertEqual(len(self.m.state["history"]), 6)
        self.assertEqual(self.m.state["history"][-1]["count"], 9)
        self.assertFalse(self.m.active)

    def test_tcp_one_alert_and_quiet_recovery_across_restart(self):
        for t in range(100, 115):
            self.m.record("TCP重传", t, "重传增加50", group="network")
            self.m.prepare(t)
            if t < 109:
                self.assertFalse(self.m.state.get("outbox"))
            if t == 109:
                self.assertIn("尚未确认恢复", self.m.state["outbox"].pop()["body"])
        for t in (115, 116):
            self.m.record("TCP重传", t, None, group="network")
        self.m = p.Pulse(json.loads(json.dumps(self.m.state)))
        for t in range(130, 142):
            self.m.record("TCP重传", t, "重传增加60" if t < 140 else None, group="network")
            self.m.prepare(t)
        self.m.prepare(200)
        self.assertFalse(self.m.state["outbox"])
        self.m.prepare(201)
        body = self.m.state["outbox"].pop()["body"]
        self.assertIn("共2段", body)
        self.assertIn("连续两次复测正常", body)
        self.m.prepare(300)
        self.assertFalse(self.m.state["outbox"])

    def test_tcp_offline_replay_does_not_promote_a_new_spike(self):
        self.m.record("DNS直连", 90, "超时", 1200)
        self.m.prepare(93)
        for t in range(100, 112):
            self.m.record("TCP重传", t, "重传增加50" if t < 110 else None, group="network")
            self.m.prepare(t)
        self.m = p.Pulse(json.loads(json.dumps(self.m.state)))
        self.assertIn("DNS直连", self.m.state["outbox"].pop()["body"])
        self.m.record("TCP重传", 120, "重传增加20", group="network")
        self.m.prepare(121)
        self.assertFalse(self.m.state["outbox"])
        for t in (121, 122):
            self.m.record("TCP重传", t, None, group="network")
        self.m.record("CubeX数据面", 123, "健康异常", 50)
        self.m.prepare(126)
        self.assertIn("CubeX数据面", self.m.state["outbox"].pop()["body"])
        self.m.prepare(182)
        self.assertIn("共2段", self.m.state["outbox"].pop()["body"])

    def test_tcp_threshold_survives_restart_from_disk(self):
        with tempfile.TemporaryDirectory() as d, patch.object(p, "STATE", Path(d)/"state.json"):
            for t in range(100, 109):
                self.m.record("TCP重传", t, "重传增加20", group="network")
                self.m.commit()
            self.m = p.Pulse(json.loads(p.STATE.read_text()))
            self.m.record("TCP重传", 109, "重传增加20", group="network")
            self.m.prepare(109)
            self.assertIn("异常10次", self.m.state["outbox"][0]["body"])

    def test_dns_and_probe_results(self):
        with patch.object(p, "run", side_effect=[(0,"time=8.0 ms"),(1,""),(0,"198.18.0.42"),(0,"127.0.0.1")]):
            self.assertEqual(p.ping("test"),8)
            with self.assertRaises(ValueError):
                p.ping("test")
            p.dns(p.DNS["DNS代理"])
            with self.assertRaises(ValueError):
                p.dns(p.DNS["DNS直连"])

    def test_tcp_with_single_ping_vs_access_failure(self):
        self.m.record("TCP重传", 100, "重传增加50", group="network")
        self.quick("公网IPv4甲 ICMP", 101)
        self.m.record("TCP重传", 102, None, group="network")
        self.m.record("TCP重传", 103, None, group="network")
        self.m.prepare(104)
        self.assertFalse(self.m.state.get("outbox"))
        self.assertEqual(len(self.m.state["history"]), 4)
        self.m.record("TCP重传", 110, "重传增加30", group="network")
        self.m.record("代理HTTPS", 111, "超时", 2000)
        self.m.record("TCP重传", 112, None, group="network")
        self.m.record("TCP重传", 113, None, group="network")
        self.m.prepare(114)
        body = self.m.state["outbox"].pop()["body"]
        self.assertIn("代理HTTPS 超时", body)
        self.assertIn("TCP重传", body)

    def test_tcp_does_not_mask_repeated_ping_failure_or_gateway_failure(self):
        name = "公网IPv6 ICMP"
        self.m.record(name, 100, "无回包", 800)
        self.m.record("TCP重传", 100.2, "重传增加50", group="network")
        self.m.record("公网IPv4乙 ICMP", 100.5, "探测执行失败", 2)
        self.m.record("公网IPv4乙 ICMP", 101.5, "", 20)
        self.m.record("公网IPv4乙 ICMP", 102.5, "", 20)
        self.m.record(name, 101, "无回包", 800)
        self.m.record(name, 102, "", 10)
        self.m.record(name, 103, "", 10)
        self.quick("网关 ICMP", 101)
        self.m.prepare(104)
        body = self.m.state["outbox"].pop()["body"]
        self.assertIn(name, body)
        self.assertIn("网关 ICMP", body)
        self.assertIn("探测执行失败", body)

    def test_endpoint_rotation_and_reuse(self):
        with patch.object(p.http.client,"HTTPSConnection") as factory:
            c=factory.return_value
            c.request.side_effect=[TimeoutError(),None,None]
            c.getresponse.return_value.status=204
            c.getresponse.return_value.read.return_value=b""
            check=p.HTTPS(p.PROXY,True)
            with self.assertRaises(TimeoutError):
                check()
            check()
            check()
            self.assertEqual(factory.call_count,2)
            self.assertEqual([v.args[0] for v in c.set_tunnel.call_args_list],["www.gstatic.com","cp.cloudflare.com"])

    def test_paused_and_slow_sender(self):
        async def scenario():
            skipped=Mock()
            def send(*args):
                time.sleep(1)
                return {"ok":True}
            self.m.paused=True
            self.m.record("模拟",1,"超时",800)
            tasks=[asyncio.create_task(self.m.probe("暂停",1,500,skipped,proxy=True)),
                   asyncio.create_task(self.m.probe("其他",0.16,100,lambda:10)),
                   asyncio.create_task(self.m.notify(send))]
            try:
                await asyncio.sleep(1.8)
                skipped.assert_not_called()
                self.assertGreaterEqual(len(self.m.window["其他"]),9)
                self.assertFalse(self.m.state["outbox"])
            finally:
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
        with tempfile.TemporaryDirectory() as d, patch.object(p,"STATE",Path(d)/"state.json"):
            asyncio.run(scenario())
