import json
import os
import subprocess
from urllib.request import Request, urlopen

from clients.profile import validate


class Session:
    def __init__(self):
        self.profile = None
        self.protocol = None
        self.process = None
        self.wg_up = False

    def load(self, protocol, filename):
        if self.running():
            raise ValueError("disconnect before importing another profile")
        self.profile = validate(protocol, filename)
        self.protocol = protocol

    def running(self):
        return self.wg_up or (self.process is not None and self.process.poll() is None)

    def start(self):
        if self.profile is None or self.running():
            raise ValueError("import a profile and disconnect any existing session")
        if self.protocol == "wireguard":
            subprocess.run(["wg-quick", "up", str(self.profile)], check=True, timeout=15)
            self.wg_up = True
        else:
            args = (["openvpn", "--config", str(self.profile), "--script-security", "1"]
                    if self.protocol == "openvpn" else ["xray", "run", "-config", str(self.profile)])
            self.process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(self):
        if self.wg_up:
            subprocess.run(["wg-quick", "down", str(self.profile)], check=True, timeout=15)
            self.wg_up = False
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def status(self):
        if self.running():
            return "Движок запущен. Для проверки туннеля нужен сетевой запрос."
        if self.process is not None:
            return f"Движок завершился с кодом {self.process.returncode}."
        return "Профиль загружен." if self.profile else "Профиль не загружен."


def device_status(device_id):
    base = os.getenv("CONTROL_URL", "http://127.0.0.1:8080")
    token = os.environ.get("LAB_API_TOKEN")
    if not token:
        raise ValueError("set LAB_API_TOKEN to a lab admin/viewer JWT")
    req = Request(base + "/api/v1/devices", headers={"Authorization": "Bearer " + token})
    with urlopen(req, timeout=4) as response:
        devices = json.load(response)
    device = next((row for row in devices if row["id"] == device_id), None)
    if not device:
        raise ValueError("device not found")
    return device