import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from agent.main import Agent, FileDriver, http_transport
from control.core import Store
from control.http import Identity, server


class HttpTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        identity = Identity("test-secret", {"admin": "admin-pass", "viewer": "viewer-pass"})
        srv = server(Store(self.root / "sample.sqlite"), ("127.0.0.1", 0), identity, "agent-pass")
        self.addCleanup(srv.server_close)
        thread = threading.Thread(target=srv.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"

    def req(self, method, path, body=None, token=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": "Bearer " + token} if token else {}
        req = Request(self.base + path, data=data, method=method, headers=headers)
        with urlopen(req, timeout=4) as response:
            return response.status, response.read()

    def test_http_panel_assets_and_admin_flow(self):
        self.assertIn(b'/panel.js', self.req("GET", "/")[1])
        self.assertIn(b"Idempotency-Key", self.req("GET", "/panel.js")[1])
        token = json.loads(self.req("POST", "/api/v1/login",
                                    {"username": "admin", "password": "admin-pass"})[1])["token"]
        self.assertEqual(self.req("POST", "/api/v1/users", {"name": "<b>Alice</b>"}, token)[0], 201)
        device = {"user_id": 1, "protocol": "vless"}
        self.assertEqual(self.req("POST", "/api/v1/devices", device, token)[0], 201)
        transport = http_transport(self.base, "agent-pass")
        agent = Agent(transport, {"vless": FileDriver(self.root / "node")}, "test")
        agent.step()
        self.assertEqual(json.loads(self.req("GET", "/api/v1/devices", token=token)[1])[0]["applied"], "active")
        self.req("POST", "/api/v1/devices/1/revoke", {}, token)
        agent.step()
        self.assertIn(b"task.remove", self.req("GET", "/api/v1/audit", token=token)[1])
        self.assertEqual(json.loads(self.req("GET", "/api/v1/devices", token=token)[1])[0]["applied"], "revoked")

    def test_http_auth_roles_and_rate_limit(self):
        token = json.loads(self.req("POST", "/api/v1/login",
                                    {"username": "viewer", "password": "viewer-pass"})[1])["token"]
        with self.assertRaises(HTTPError) as failure:
            self.req("POST", "/api/v1/users", {"name": "Viewer"}, token)
        self.assertEqual(failure.exception.code, 403)
        codes = []
        for _ in range(16):
            try:
                self.req("POST", "/api/v1/login", {"username": "viewer", "password": "bad"})
            except HTTPError as error:
                codes.append(error.code)
                error.close()
        self.assertIn(429, codes)