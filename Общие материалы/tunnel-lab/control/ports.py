"""Local adapters for coursework integrations. See docs/stubs.md."""

import hashlib
import json
import logging
import os
import re
import zipfile
from pathlib import Path
from typing import Protocol

from control.core import audit, now
from agent.driver_openvpn import OpenVPN


class EntitlementsPort(Protocol):
    def grant(self, user: int, until: str) -> None: ...
    def active(self, user: int, at: str) -> bool: ...


class MailerPort(Protocol):
    def send(self, recipient: str, message: str) -> int: ...


class OtpPort(Protocol):
    def verify(self, code: str) -> bool: ...


class IdentityPort(Protocol):
    def login(self, body: dict) -> str: ...
    def actor(self, token: str) -> str: ...


class ReputationPort(Protocol):
    def check(self, ip: str) -> str: ...


class GeoPort(Protocol):
    def lookup(self, ip: str) -> str: ...


class ProvisionerPort(Protocol):
    def create(self, name: str) -> int: ...


class AddressPoolPort(Protocol):
    def allocate(self, device: int) -> str: ...


class CertificatesPort(Protocol):
    def issue(self, device: dict) -> dict: ...
    def remove(self, device: dict) -> None: ...


class SecretsPort(Protocol):
    def get(self, name: str) -> str: ...


class BlobStorePort(Protocol):
    def put(self, name: str, data: bytes) -> None: ...
    def get(self, name: str) -> bytes: ...
    def delete(self, name: str) -> None: ...


class AlertsPort(Protocol):
    def emit(self, event: str) -> None: ...


class TicketsPort(Protocol):
    def create(self, subject: str) -> int: ...
    def close(self, ident: int) -> None: ...


class StorePort(Protocol):
    def package(self, source: Path, target: Path) -> None: ...


class FraudPort(Protocol):
    def score(self, name: str) -> int: ...


class LegalPort(Protocol):
    def document(self) -> str: ...


class Entitlements:
    """STUB: local trial grants with UTC expiry."""

    def __init__(self, db):
        self.db = db

    def grant(self, user, until):
        self.db.execute("INSERT OR REPLACE INTO entitlement VALUES(?,?)", (user, until))

    def active(self, user, at):
        return self.db.execute("SELECT 1 FROM entitlement WHERE user_id=? AND expires>?", (user, at)).fetchone() is not None


class Mailer:
    """STUB: enqueue a message for local delivery by the outbox worker."""

    def __init__(self, db):
        self.db = db

    def send(self, recipient, message):
        return self.db.execute("INSERT INTO outbox(kind,body) VALUES('mail',?)",
                               (json.dumps({"to": recipient, "message": message}),)).lastrowid


class Otp:
    """STUB: development-only fixed code."""

    def verify(self, code):
        return code == "000000"


class Reputation:
    """STUB: return clean and audit the lookup without storing the raw IP."""

    def __init__(self, db):
        self.db = db

    def check(self, ip):
        digest = hashlib.sha256(ip.encode()).hexdigest()[:12]
        audit(self.db, "stub", "reputation.check." + digest)
        return "clean"


class Geo:
    """STUB: return a fixed example country code."""

    def lookup(self, ip):
        return "RU"


class Provisioner:
    """STUB: insert local node metadata."""

    def __init__(self, db):
        self.db = db

    def create(self, name):
        return self.db.execute("INSERT INTO nodes(name) VALUES(?)", (name,)).lastrowid


class AddressPool:
    """STUB: static lab pools keyed by unique integer device ID."""

    def __init__(self, prefix="10.8.0."):
        self.prefix = prefix

    def allocate(self, device):
        if not 1 <= device <= 253:
            raise ValueError("address pool exhausted")
        return f"{self.prefix}{device + 1}"


class Certificates(OpenVPN):
    """STUB: local CA with real signatures and local revocation."""


class Secrets:
    """STUB: environment-backed secrets."""

    def get(self, name):
        logging.info("adapter=stub secret name=%s value=****", name)
        return os.environ[name]


class BlobStore:
    """STUB: isolated flat local blob directory."""

    def __init__(self, root):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)

    def path(self, name):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}", name):
            raise ValueError("invalid blob name")
        return self.root / name

    def put(self, name, data):
        temporary = self.path(name).with_name("." + name)
        temporary.write_bytes(data)
        temporary.replace(self.path(name))

    def get(self, name):
        return self.path(name).read_bytes()

    def delete(self, name):
        self.path(name).unlink(missing_ok=True)


class Alerts:
    """STUB: queue a local alert."""

    def __init__(self, db):
        self.db = db

    def emit(self, event):
        self.db.execute("INSERT INTO outbox(kind,body) VALUES('alert',?)",
                        (json.dumps({"event": event, "time": now()}),))


class Tickets:
    """STUB: create and close a local ticket."""

    def __init__(self, db):
        self.db = db

    def create(self, subject):
        return self.db.execute("INSERT INTO tickets(subject) VALUES(?)", (subject,)).lastrowid

    def close(self, ident):
        self.db.execute("UPDATE tickets SET closed=1 WHERE id=?", (ident,))


class Store:
    """STUB: package a local desktop and CLI source build."""

    def package(self, source, target):
        with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted((source / "clients").glob("*.py")):
                archive.write(path, path.relative_to(source))
            archive.write(source / "README.md", "README.md")


class Fraud:
    """STUB: audit registration and return zero risk."""

    def __init__(self, db):
        self.db = db

    def score(self, name):
        audit(self.db, "stub", "fraud.score")
        return 0


class Legal:
    """STUB: local legal placeholder."""

    def document(self):
        return "Учебный стенд. Не оферта."