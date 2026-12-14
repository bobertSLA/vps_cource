import tempfile
import unittest
from pathlib import Path

from agent.driver_openvpn import OpenVPN
from agent.main import Agent, FileDriver
from control.core import Store


class CounterTest(unittest.TestCase):
    def test_reads_status_v3_byte_columns(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "status.tsv").write_text(
                "CLIENT_LIST\tdevice-2\t10.0.0.2:1111\t10.8.0.3\t\t120\t30\tUTC\t1000\tUNDEF\t11\t5\tAES-256-GCM\n")
            self.assertEqual(OpenVPN(root).samples(), [(2, "1000:11", 150)])

    def test_quota_removal_reaches_node_driver(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = Store(root / "test.sqlite")
            store.request("POST", "users", {"name": "Student"}, "admin")
            store.request("POST", "devices", {"user_id": 1, "protocol": "vless"}, "admin")
            store.request("PUT", "policies", {"max_devices": 1, "daily_bytes": 100}, "admin")
            driver = FileDriver(root / "node")

            def send(route, body):
                return store.request("POST", "agent/" + route, body, "agent")[1]

            agent = Agent(send, {"vless": driver}, "test")
            agent.step()
            self.assertTrue((root / "node/1.json").exists())
            send("usage", {"device_id": 1, "session": "counter", "bytes": 100})
            agent.step()
            self.assertFalse((root / "node/1.json").exists())
            self.assertEqual(store.request("GET", "devices", {}, "admin")[1][0]["applied"], "blocked")