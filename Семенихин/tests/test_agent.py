import tempfile
import unittest
from pathlib import Path

from agent.main import Agent, FileDriver, WireGuard
from control.core import Store


class AgentTest(unittest.TestCase):
    def test_queue_and_file_driver(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = Store(root / "lab.sqlite")
            store.request("POST", "users", {"name": "Alice"}, "admin")
            store.request("POST", "devices", {"user_id": 1, "protocol": "vless"}, "admin")
            driver = FileDriver(root / "node")

            def send(route, body):
                return store.request("POST", "agent/" + route, body, "agent")[1]

            agent = Agent(send, {"vless": driver}, "test")
            agent.step()
            self.assertTrue((root / "node/1.json").exists())
            store.request("POST", "devices/1/revoke", {}, "admin")
            agent.step()
            self.assertFalse((root / "node/1.json").exists())
            self.assertIsNone(agent.step())

    def test_wireguard_arguments_without_kernel(self):
        calls = []
        driver = WireGuard("wglab", lambda *args: calls.append(args))
        device = {"id": 2, "material": "fixture-pub"}
        driver.apply(device)
        driver.remove(device)
        self.assertEqual(calls, [
            ("wg", "set", "wglab", "peer", "fixture-pub", "allowed-ips", "10.18.0.3/32"),
            ("wg", "set", "wglab", "peer", "fixture-pub", "remove"),
        ])