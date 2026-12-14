import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from agent.driver_openvpn import OpenVPN
from agent.main import command


@unittest.skipUnless(os.getenv("OPENSSL") or shutil.which("openssl"), "OpenSSL unavailable")
class PkiTest(unittest.TestCase):
    def test_issue_repeat_revoke_and_verify_crl(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            restarts = []

            def run(*args):
                if args[0] == "systemctl":
                    restarts.append(args)
                    return ""
                return command(*args)

            pki = OpenVPN(root / "pki", run)
            pki.initialize()
            csr = root / "client.csr"
            pki.openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=ignored",
                        "-keyout", str(root / "client.key"), "-out", str(csr))
            device = {"id": 1, "material": csr.read_text(), "desired": "active"}
            issued = pki.apply(device)
            self.assertEqual(pki.apply(device), issued)
            self.assertNotIn("PRIVATE KEY", issued["certificate"])
            args = ("verify", "-CAfile", str(pki.path / "ca.crt"), "-crl_check", "-CRLfile",
                    str(pki.path / "clients.crl"), str(pki.path / "device-1.crt"))
            self.assertIn("OK", pki.openssl(*args))
            device["desired"] = "revoked"
            pki.remove(device)
            pki.remove(device)
            self.assertEqual(len(restarts), 2)
            self.assertFalse((pki.path / "ccd/device-1").exists())
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                pki.openssl(*args)
            self.assertIn("certificate revoked", failure.exception.stderr)