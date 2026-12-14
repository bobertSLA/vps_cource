import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from clients.profile import reality, wireguard
from clients.session import Session


class ClientTest(unittest.TestCase):
    def test_cli_imports_all_three_profile_types(self):
        with tempfile.TemporaryDirectory() as folder:
            for protocol, suffix in (("openvpn", ".ovpn"), ("vless", ".json"), ("wireguard", ".conf")):
                profile = Path(folder) / ("lab" + suffix)
                profile.write_text("fixture")
                run = subprocess.run([sys.executable, "-m", "clients.cli", "check", protocol, str(profile)],
                                     capture_output=True, check=True, text=True)
                self.assertIn("Profile imported", run.stdout)

    def test_profile_only_routes_private_lab_destinations(self):
        key = "a" * 43 + "="
        conf = wireguard(1, key, key, "192.168.10.1")
        self.assertIn("AllowedIPs = 10.18.0.0/24", conf)
        with self.assertRaises(ValueError):
            wireguard(1, key, key, "198.51.100.11")
        profile = reality("12f54bb8-3a4d-4193-9db6-0d8c54334818", "key", "0123456789abcdef", "10.1.1.5")
        self.assertEqual(profile["inbounds"][0]["settings"]["autoSystemRoutingTable"], ["10.77.0.10/32"])

    def test_initial_session_status(self):
        self.assertFalse(Session().running())