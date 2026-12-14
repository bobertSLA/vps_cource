import ipaddress
import json
import os
from pathlib import Path

from agent.main import command, write_json


class Reality:
    def __init__(self, path, run=command):
        self.path = path
        self.run = run
        self.peers = path / "clients.json"
        path.mkdir(mode=0o700, parents=True, exist_ok=True)

    @staticmethod
    def config(peers, private, short_id, lab_ip, server_name):
        address = ipaddress.IPv4Address(lab_ip)
        if not any(address in ipaddress.ip_network(net) for net in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("use an RFC1918 address on the isolated node")
        if not server_name.endswith(".test"):
            raise ValueError("use a reserved .test name")
        return {
            "inbounds": [{
                "listen": lab_ip, "port": 8443, "protocol": "vless",
                "settings": {"decryption": "none", "clients": [
                    {"id": value, "email": f"{ident}@lab.test", "flow": "xtls-rprx-vision"}
                    for ident, value in peers.items()]},
                "streamSettings": {"network": "raw", "security": "reality",
                                   "realitySettings": {"target": "127.0.0.1:9443",
                                                       "serverNames": [server_name],
                                                       "privateKey": private, "shortIds": [short_id]}}
            }],
            "outbounds": [{"tag": "deny", "protocol": "blackhole"},
                          {"tag": "lab", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:8088"}}],
            "routing": {"rules": [{"type": "field", "ip": ["10.77.0.10"],
                                   "port": "8088", "outboundTag": "lab"}]},
            "stats": {},
            "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}},
            "api": {"tag": "api", "listen": "127.0.0.1:10085", "services": ["StatsService"]},
        }

    def replace(self, device, add):
        peers = json.loads(self.peers.read_text()) if self.peers.exists() else {}
        ident = str(device["id"])
        if add:
            peers[ident] = device["material"]
        else:
            peers.pop(ident, None)
        config = self.config(peers, os.environ["REALITY_PRIVATE_KEY"], os.environ["REALITY_SHORT_ID"],
                             os.environ["REALITY_BIND"], os.getenv("REALITY_NAME", "tls.lab.test"))
        candidate = self.path / "candidate.json"
        write_json(candidate, config)
        self.run("xray", "run", "-test", "-config", str(candidate))
        candidate.replace(self.path / "config.json")
        self.run("systemctl", "restart", "coursework-xray.service")
        write_json(self.peers, peers)

    def apply(self, device):
        self.replace(device, True)

    def remove(self, device):
        self.replace(device, False)

    def samples(self):
        if not self.peers.exists():
            return []
        values = json.loads(self.run("xray", "api", "statsquery", "--server=127.0.0.1:10085"))
        cumulative = {}
        for stat in values.get("stat", []):
            parts = stat["name"].split(">>>")
            if len(parts) == 4 and parts[0] == "user" and parts[1].endswith("@lab.test"):
                ident = int(parts[1].split("@")[0])
                cumulative[ident] = cumulative.get(ident, 0) + int(stat["value"])
        epoch = str(self.peers.stat().st_mtime_ns)
        return [(ident, epoch, total) for ident, total in cumulative.items()]