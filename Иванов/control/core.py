import base64
import binascii
import json
import re
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


class Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def now():
    return datetime.now(timezone.utc).isoformat()


def integer(value, low=1, high=10**15):
    if type(value) is not int or not low <= value <= high:
        raise Problem(400, "invalid integer")
    return value


def audit(db, actor, action, target=None):
    db.execute("INSERT INTO audit_log(time,actor,action,target) VALUES(?,?,?,?)",
               (now(), actor, action, target))


def query(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args)]


def one(db, sql, args=()):
    rows = query(db, sql, args)
    if not rows:
        raise Problem(404, "not found")
    return rows[0]


def enqueue(db, device, state):
    generation = device["generation"] + 1
    db.execute("UPDATE devices SET desired=?,generation=? WHERE id=?",
               (state, generation, device["id"]))
    db.execute("INSERT INTO node_task(device_id,generation,action) VALUES(?,?,?)",
               (device["id"], generation, "apply" if state == "active" else "remove"))


def public_material(protocol, body):
    material = body.get("public_material")
    if protocol == "vless":
        if material is not None:
            raise Problem(400, "VLESS credential is generated on the server")
        return str(uuid.uuid4())
    if not isinstance(material, str) or len(material) > 8192:
        raise Problem(400, "public material is required")
    if protocol == "wireguard":
        try:
            raw = base64.b64decode(material, validate=True)
        except (ValueError, binascii.Error):
            raw = b""
        if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != material:
            raise Problem(400, "invalid WireGuard public key")
    elif not re.fullmatch(r"-----BEGIN CERTIFICATE REQUEST-----\r?\n"
                          r"[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*", material):
        raise Problem(400, "a PEM CSR is required")
    return material.strip()


class Store:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db, db:
            db.executescript(Path(__file__).with_name("schema.sql").read_text())

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def request(self, method, path, body, actor, idem=None):
        db = self.connect()
        try:
            with db:
                if method != "GET":
                    db.execute("BEGIN IMMEDIATE")
                canonical = json.dumps(body, sort_keys=True)
                if idem and method == "POST":
                    existing = db.execute("SELECT body,result FROM idempotency WHERE actor=? AND path=? AND key=?",
                                          (actor, path, idem)).fetchone()
                    if existing:
                        if canonical != existing["body"]:
                            raise Problem(409, "idempotency key conflict")
                        return tuple(json.loads(existing["result"]))
                result = self.dispatch(db, method, path, body, actor)
                if idem and method == "POST":
                    db.execute("INSERT INTO idempotency VALUES(?,?,?,?,?)",
                               (actor, path, idem, canonical, json.dumps(result)))
                return result
        except sqlite3.IntegrityError as exc:
            raise Problem(409, "conflicting record") from exc
        finally:
            db.close()

    def dispatch(self, db, method, path, body, actor):
        if path.startswith("agent/"):
            if actor != "agent":
                raise Problem(403, "agent token required")
            return self.agent(db, method, path, body)
        if actor not in {"admin", "viewer"} or (actor == "viewer" and method != "GET"):
            raise Problem(403, "insufficient role")
        tables = {"users": "users", "devices": "devices", "nodes": "nodes",
                  "policies": "policies", "usage": "usage_daily", "audit": "audit_log"}
        if method == "GET" and path in tables:
            return 200, query(db, f"SELECT * FROM {tables[path]}")
        match = re.fullmatch(r"devices/([1-9][0-9]{0,8})/(keys|revoke|restore)", path)
        if match:
            device = one(db, "SELECT * FROM devices WHERE id=?", (int(match[1]),))
            if method == "GET" and match[2] == "keys" and actor == "admin":
                return 200, one(db, "SELECT k.*,i.certificate,i.ca FROM keys k LEFT JOIN issued i "
                                "ON i.device_id=k.device_id WHERE k.device_id=?", (device["id"],))
            if method == "POST" and match[2] == "revoke":
                if device["desired"] != "revoked":
                    enqueue(db, device, "revoked")
                    audit(db, actor, "device.revoke", device["id"])
                return 202, {"id": device["id"]}
            if method == "POST" and match[2] == "restore":
                if device["desired"] != "blocked":
                    raise Problem(409, "only quota blocks are restorable")
                self.check_limits(db, device["user_id"], device["id"])
                enqueue(db, device, "active")
                audit(db, actor, "device.restore", device["id"])
                return 202, {"id": device["id"]}
        if method == "POST" and path == "users":
            name = body.get("name")
            if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
                raise Problem(400, "invalid name")
            ident = db.execute("INSERT INTO users(name) VALUES(?)", (name.strip(),)).lastrowid
            from control.ports import Fraud
            Fraud(db).score(name)
            audit(db, actor, "user.create", ident)
            return 201, {"id": ident}
        if method == "POST" and path == "devices":
            user = integer(body.get("user_id"))
            one(db, "SELECT id FROM users WHERE id=?", (user,))
            self.check_limits(db, user)
            protocol = body.get("protocol")
            if protocol not in ("wireguard", "vless", "openvpn"):
                raise Problem(400, "invalid protocol")
            if set(body) - {"user_id", "protocol", "public_material"}:
                raise Problem(400, "unexpected device field")
            material = public_material(protocol, body)
            ident = db.execute("INSERT INTO devices VALUES(NULL,?,1,?,'active','pending',1)",
                               (user, protocol)).lastrowid
            if ident > 253:
                raise Problem(409, "address pool exhausted")
            db.execute("INSERT INTO keys VALUES(?,?)", (ident, material))
            db.execute("INSERT INTO node_task(device_id,generation,action) VALUES(?,1,'apply')", (ident,))
            audit(db, actor, "device.create", ident)
            return 201, {"id": ident}
        if method == "PUT" and path == "policies":
            devices = integer(body.get("max_devices"), high=253)
            traffic = integer(body.get("daily_bytes"))
            db.execute("UPDATE policies SET max_devices=?,daily_bytes=? WHERE id=1", (devices, traffic))
            for device in query(db, "SELECT d.* FROM devices d JOIN usage_daily u ON u.device_id=d.id "
                                "WHERE d.desired='active' AND u.day=? AND u.bytes>=?", (now()[:10], traffic)):
                enqueue(db, device, "blocked")
                audit(db, actor, "quota.block", device["id"])
            audit(db, actor, "policy.update", 1)
            return 200, {"max_devices": devices, "daily_bytes": traffic}
        raise Problem(404, "route not found")

    @staticmethod
    def check_limits(db, user, device=None):
        policy = one(db, "SELECT * FROM policies WHERE id=1")
        count = db.execute("SELECT count(*) FROM devices WHERE user_id=? AND desired='active'", (user,)).fetchone()[0]
        if count >= policy["max_devices"]:
            raise Problem(409, "device quota reached")
        usage = db.execute("SELECT bytes FROM usage_daily WHERE device_id=? AND day=?",
                           (device, now()[:10])).fetchone()
        if usage and usage[0] >= policy["daily_bytes"]:
            raise Problem(409, "traffic quota reached")

    @staticmethod
    def agent(db, method, path, body):
        if method == "POST" and path == "agent/poll":
            db.execute("UPDATE nodes SET seen=? WHERE id=1", (now(),))
            rows = query(db, "SELECT t.id AS task_id,t.action,t.generation,d.id,d.protocol,"
                         "d.desired,d.generation AS current_generation,k.material FROM node_task t JOIN devices d ON t.device_id=d.id "
                         "JOIN keys k ON k.device_id=d.id LEFT JOIN task_failures f ON f.task_id=t.id WHERE t.done=0 AND NOT EXISTS (SELECT 1 FROM node_task older WHERE older.device_id=d.id AND older.done=0 AND older.id<t.id) ORDER BY coalesce(f.failures,0),t.id LIMIT 1")
            return 200, rows[0] if rows else None
        if method == "POST" and path == "agent/fail":
            ident = integer(body.get("task_id"))
            one(db, "SELECT id FROM node_task WHERE id=? AND done=0", (ident,))
            db.execute("INSERT INTO task_failures VALUES(?,1) ON CONFLICT DO UPDATE SET failures=failures+1", (ident,))
            return 200, {"ok": True}
        if method == "POST" and path == "agent/ack":
            task = one(db, "SELECT * FROM node_task WHERE id=?", (integer(body.get("task_id")),))
            if not task["done"]:
                device = one(db, "SELECT * FROM devices WHERE id=?", (task["device_id"],))
                db.execute("UPDATE node_task SET done=1 WHERE id=?", (task["id"],))
                if device["generation"] == task["generation"]:
                    if task["action"] == "apply" and device["protocol"] == "openvpn" and body.get("certificate"):
                        cert, ca = body.get("certificate"), body.get("ca")
                        for pem in (cert, ca):
                            if not isinstance(pem, str) or not re.fullmatch(
                                    r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*", pem):
                                raise Problem(400, "invalid certificate")
                        db.execute("INSERT OR REPLACE INTO issued VALUES(?,?,?)", (device["id"], cert, ca))
                    db.execute("UPDATE devices SET applied=? WHERE id=?", (device["desired"], device["id"]))
                audit(db, "agent", "task." + task["action"], device["id"])
            return 200, {"ok": True}
        if method == "POST" and path == "agent/usage":
            ident = integer(body.get("device_id"))
            device = one(db, "SELECT * FROM devices WHERE id=?", (ident,))
            total = integer(body.get("bytes"), low=0)
            session = body.get("session")
            if not isinstance(session, str) or not 1 <= len(session) <= 128:
                raise Problem(400, "invalid counter session")
            row = db.execute("SELECT bytes FROM samples WHERE device_id=? AND session=?", (ident, session)).fetchone()
            delta = max(0, total - (row[0] if row else 0))
            day = now()[:10]
            db.execute("INSERT INTO samples VALUES(?,?,?) ON CONFLICT DO UPDATE SET bytes=max(bytes,excluded.bytes)",
                       (ident, session, total))
            db.execute("INSERT INTO usage_daily VALUES(?,?,?) ON CONFLICT DO UPDATE SET bytes=bytes+excluded.bytes",
                       (ident, day, delta))
            usage = one(db, "SELECT bytes FROM usage_daily WHERE device_id=? AND day=?", (ident, day))["bytes"]
            limit = one(db, "SELECT daily_bytes FROM policies WHERE id=1")["daily_bytes"]
            if usage >= limit and device["desired"] == "active":
                enqueue(db, device, "blocked")
                audit(db, "agent", "quota.block", ident)
            return 200, {"day": day, "bytes": usage}
        raise Problem(404, "agent route not found")