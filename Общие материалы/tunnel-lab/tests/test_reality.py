import unittest

from agent.driver_vless import Reality


class RealityTest(unittest.TestCase):
    def test_isolated_config_and_identity(self):
        cfg = Reality.config({"7": "fixture"}, "server-key", "aa", "192.168.1.80", "tls.lab.test")
        self.assertEqual(cfg["inbounds"][0]["settings"]["clients"][0]["email"], "7@lab.test")
        self.assertEqual(cfg["outbounds"][0]["protocol"], "blackhole")
        self.assertEqual(cfg["routing"]["rules"][0]["port"], "8088")
        with self.assertRaises(ValueError):
            Reality.config({}, "", "", "8.8.8.8", "tls.lab.test")
        with self.assertRaises(ValueError):
            Reality.config({}, "", "", "10.0.0.8", "example.com")