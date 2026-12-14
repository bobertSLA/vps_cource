import json
import os
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from control import ports
from control.core import Store
from control.outbox import deliver


class PortTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / "lab.sqlite")

    def test_entitlements_and_local_directory(self):
        self.store.request("POST", "users", {"name": "Student"}, "admin")
        with closing(self.store.connect()) as db, db:
            port: ports.EntitlementsPort = ports.Entitlements(db)
            port.grant(1, "2030-01-02T00:00:00Z")
            self.assertTrue(port.active(1, "2030-01-01T00:00:00Z"))
            self.assertFalse(port.active(1, "2030-01-03T00:00:00Z"))
            node = ports.Provisioner(db).create("extra-node")
            self.assertEqual(db.execute("SELECT name FROM nodes WHERE id=?", (node,)).fetchone()[0], "extra-node")
            self.assertEqual(ports.Reputation(db).check("10.0.0.4"), "clean")
            self.assertEqual(ports.Fraud(db).score("Student"), 0)
            self.assertEqual(db.execute("SELECT count(*) FROM audit_log").fetchone()[0], 4)
            ticket = ports.Tickets(db).create("Test")
            ports.Tickets(db).close(ticket)
            self.assertEqual(db.execute("SELECT closed FROM tickets WHERE id=?", (ticket,)).fetchone()[0], 1)
        self.assertTrue(ports.Otp().verify("000000"))
        self.assertFalse(ports.Otp().verify("000001"))
        self.assertEqual(ports.Geo().lookup("10.0.0.4"), "RU")
        self.assertNotEqual(ports.AddressPool().allocate(1), ports.AddressPool().allocate(2))
        self.assertIn("Не оферта", ports.Legal().document())

    def test_outbox_mail_alert_and_blobs(self):
        with closing(self.store.connect()) as db, db:
            mailer: ports.MailerPort = ports.Mailer(db)
            ident = mailer.send("student@lab.test", "access")
            ports.Alerts(db).emit("quota")
        self.assertEqual(deliver(self.store, self.root), 1)
        self.assertEqual(deliver(self.store, self.root), 0)
        self.assertEqual(json.loads((self.root / f"outbox/{ident}.json").read_bytes())["message"], "access")
        self.assertIn("quota", (self.root / "events.log").read_text())
        blobs: ports.BlobStorePort = ports.BlobStore(self.root / "blobs")
        blobs.put("sample", b"test")
        self.assertEqual(blobs.get("sample"), b"test")
        blobs.delete("sample")
        with self.assertRaises(FileNotFoundError):
            blobs.get("sample")

    def test_secrets_and_packaging(self):
        with patch.dict(os.environ, {"KEY_TEST": "sentinel"}), self.assertLogs(level="INFO") as logs:
            self.assertEqual(ports.Secrets().get("KEY_TEST"), "sentinel")
        self.assertNotIn("sentinel", str(logs.output))
        path = self.root / "client.zip"
        ports.Store().package(Path(__file__).resolve().parents[1], path)
        with zipfile.ZipFile(path) as archive:
            self.assertIn("clients/cli.py", archive.namelist())
            self.assertIn("clients/desktop.py", archive.namelist())