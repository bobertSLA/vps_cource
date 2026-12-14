import base64
import tempfile
import unittest
from pathlib import Path

from control.core import Problem, Store


class CoreTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / "lab.sqlite")
        self.request("POST", "users", {"name": "Student"})

    def request(self, method, path, body=None, actor="admin", key=None):
        return self.store.request(method, path, body or {}, actor, key)

    def enroll(self):
        return self.request("POST", "devices", {"user_id": 1, "protocol": "vless"})[1]["id"]

    def agent(self, route, body=None):
        return self.request("POST", "agent/" + route, body, "agent")[1]

    def test_create_idempotent_and_conflict(self):
        body = {"name": "Alice"}
        self.assertEqual(self.request("POST", "users", body, key="a"),
                         self.request("POST", "users", body, key="a"))
        with self.assertRaises(Problem) as failure:
            self.request("POST", "users", {"name": "Bob"}, key="a")
        self.assertEqual(failure.exception.status, 409)

    def test_role_boundaries(self):
        for method, route, role in (("POST", "users", "viewer"), ("GET", "users", "agent"),
                                     ("POST", "agent/poll", "admin")):
            with self.assertRaises(Problem) as failure:
                self.request(method, route, actor=role)
            self.assertEqual(failure.exception.status, 403)

    def test_old_ack_does_not_override_revocation(self):
        ident = self.enroll()
        task = self.agent("poll")
        self.request("POST", f"devices/{ident}/revoke")
        self.agent("ack", {"task_id": task["task_id"]})
        self.assertEqual(self.request("GET", "devices")[1][0]["applied"], "pending")
        removal = self.agent("poll")
        self.assertEqual(removal["action"], "remove")
        self.agent("ack", {"task_id": removal["task_id"]})
        self.assertEqual(self.request("GET", "devices")[1][0]["applied"], "revoked")

    def test_quota_and_counter_replays(self):
        ident = self.enroll()
        self.request("PUT", "policies", {"max_devices": 1, "daily_bytes": 100})
        with self.assertRaises(Problem):
            self.enroll()
        for count in (60, 60, 50, 80):
            self.agent("usage", {"device_id": ident, "session": "a", "bytes": count})
        self.agent("usage", {"device_id": ident, "session": "b", "bytes": 20})
        self.assertEqual(self.request("GET", "usage")[1][0]["bytes"], 100)
        self.assertEqual(self.request("GET", "devices")[1][0]["desired"], "blocked")

    def test_device_contract_rejects_private_field(self):
        public = base64.b64encode(bytes(range(32))).decode()
        with self.assertRaises(Problem):
            self.request("POST", "devices", {"user_id": 1, "protocol": "wireguard",
                                             "public_material": public, "private_key": "do not store"})
        self.assertEqual(self.request("GET", "devices")[1], [])
        self.request("POST", "devices", {"user_id": 1, "protocol": "wireguard",
                                         "public_material": public})
        self.assertEqual(self.request("GET", "devices/1/keys")[1]["material"], public)