import json
import os
import subprocess
import time
from pathlib import Path
from urllib.request import Request, urlopen


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=12).stdout


def write_json(path, value):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as file:
        json.dump(value, file)
    tmp.replace(path)


class FileDriver:
    """STUB: record applied state without creating a tunnel."""

    def __init__(self, path):
        self.path = path
        path.mkdir(parents=True, exist_ok=True)

    def apply(self, device):
        write_json(self.path / f"{device['id']}.json", {"id": device["id"]})

    def remove(self, device):
        (self.path / f"{device['id']}.json").unlink(missing_ok=True)

    def samples(self):
        return []


class WireGuard:
    def __init__(self, interface, run=command):
        self.interface = interface
        self.run = run

    def apply(self, device):
        self.run("wg", "set", self.interface, "peer", device["material"],
                 "allowed-ips", f"10.18.0.{device['id'] + 1}/32")

    def remove(self, device):
        self.run("wg", "set", self.interface, "peer", device["material"], "remove")

    def samples(self):
        rows = self.run("wg", "show", self.interface, "dump").splitlines()[1:]
        readings = []
        for row in rows:
            public, _, _, allowed, _, rx, tx, _ = row.split("\t")
            ident = int(allowed.split("/")[0].split(".")[-1]) - 1
            readings.append((ident, public, int(rx) + int(tx)))
        return readings


class Agent:
    def __init__(self, transmit, drivers, session):
        self.transmit = transmit
        self.drivers = drivers
        self.session = session
        self.last = {}

    def step(self):
        task = self.transmit("poll", {})
        if not task:
            return None

        driver = self.drivers[task["protocol"]]

        # Поколение изменилось — просто подтверждаем устаревшую задачу
        if task["generation"] != task["current_generation"]:
            self._ack_task(task["task_id"])
            return task

        try:
            result = self._apply_or_remove(driver, task)
            self._ack_task(task["task_id"], result)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            self.transmit("fail", {"task_id": task["task_id"]})
            raise

        return task

    def _apply_or_remove(self, driver, task):
        if task["action"] == "apply":
            return driver.apply(task)
        if task["action"] == "remove":
            driver.remove(task)
            return None
        raise ValueError(f"unknown action: {task['action']}")

    def _ack_task(self, task_id, result=None):
        payload = {"task_id": task_id}
        if result:
            payload.update(result)
        self.transmit("ack", payload)

    def usage(self):
        for protocol, driver in self.drivers.items():
            try:
                self._collect_samples(protocol, driver)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                print(f"sample: {protocol}: {type(exc).__name__}", flush=True)

    def _collect_samples(self, protocol, driver):
        for ident, source, total in driver.samples():
            key = (protocol, ident, source)
            previous, epoch = self.last.get(key, (0, 0))
            if total < previous:
                epoch += 1
            self.transmit("usage", {
                "device_id": ident,
                "bytes": total,
                "session": f"{protocol}:{self.session}:{source}:{epoch}"
            })
            self.last[key] = (total, epoch)


def http_transport(base, token):
    def transmit(route, payload):
        req = Request(
            base + "/api/v1/agent/" + route,
            json.dumps(payload).encode(),
            {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        )
        with urlopen(req, timeout=5) as response:
            return json.load(response)
    return transmit


def build_drivers(root):
    """Создание драйверов в зависимости от режима."""
    protocols = ("wireguard", "vless", "openvpn")

    if os.getenv("AGENT_MODE", "stub") == "linux":
        from agent.driver_openvpn import OpenVPN
        from agent.driver_vless import Reality
        return {
            "wireguard": WireGuard(os.getenv("WG_INTERFACE", "wglab")),
            "openvpn": OpenVPN(root / "openvpn"),
            "vless": Reality(root / "xray"),
        }

    print("adapter=stub tunnel drivers", flush=True)
    return {p: FileDriver(root / p) for p in protocols}


def main():
    os.umask(0o077)
    root = Path(os.getenv("AGENT_STATE", "state"))
    drivers = build_drivers(root)
    endpoint = os.getenv("CONTROL_URL", "http://127.0.0.1:8080")
    agent = Agent(
        http_transport(endpoint, os.environ["AGENT_TOKEN"]),
        drivers,
        os.getenv("NODE_COUNTER_EPOCH", "lab")
    )
    while True:
        try:
            agent.step()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            print(f"task: {type(exc).__name__}", flush=True)
        agent.usage()
        time.sleep(2)


if __name__ == "__main__":
    main()
