import base64
import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from control.core import Problem, Store


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def secret_equal(first, second):
    return hmac.compare_digest(first.encode(), second.encode())


class Identity:
    """STUB: local administrative accounts with HS256 JWT."""

    def __init__(self, key, accounts):
        self.key = key.encode()
        self.accounts = accounts

    def login(self, body):
        role = body.get("username")
        password = body.get("password")
        if not isinstance(role, str) or role not in self.accounts or not isinstance(password, str):
            raise Problem(401, "invalid credentials")
        if not secret_equal(password, self.accounts[role]):
            raise Problem(401, "invalid credentials")
        payload = encoded(json.dumps({"sub": role, "exp": int(time.time()) + 900}).encode())
        token = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + payload
        return (token + b"." + encoded(hmac.digest(self.key, token, "sha256"))).decode()

    def actor(self, token):
        try:
            content, signature = token.encode().rsplit(b".", 1)
            if not hmac.compare_digest(signature, encoded(hmac.digest(self.key, content, "sha256"))):
                raise ValueError()
            payload = content.split(b".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))
            if claims["exp"] <= time.time() or claims["sub"] not in self.accounts:
                raise ValueError()
            return claims["sub"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise Problem(401, "invalid or expired token") from None


def server(store, address, identity, agent_token):
    attempts = {}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def respond(self, status, payload, kind="application/json"):
            data = json.dumps(payload, ensure_ascii=False).encode() if kind == "application/json" else payload
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_request(self):
            try:
                if self.command == "GET" and self.path in ("/", "/panel.js"):
                    name = "index.html" if self.path == "/" else "panel.js"
                    asset = Path(__file__).resolve().parents[1] / "web" / name
                    kind = "text/html" if name.endswith(".html") else "text/javascript"
                    return self.respond(200, asset.read_bytes(), kind + "; charset=utf-8")
                if not self.path.startswith("/api/v1/"):
                    raise Problem(404, "route not found")
                path = self.path.removeprefix("/api/v1/")
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= 16384:
                    raise Problem(413, "request too large")
                body = json.loads(self.rfile.read(length)) if length else {}
                if not isinstance(body, dict):
                    raise Problem(400, "expected JSON object")
                if path == "login" and self.command == "POST":
                    minute = int(time.monotonic() // 60)
                    with lock:
                        if attempts.get("minute") != minute:
                            attempts.clear()
                            attempts["minute"] = minute
                        addr = self.client_address[0]
                        attempts[addr] = attempts.get(addr, 0) + 1
                        if attempts[addr] > 15:
                            raise Problem(429, "try again in a minute")
                    return self.respond(200, {"token": identity.login(body)})
                if path == "legal" and self.command == "GET":
                    from control.ports import Legal
                    return self.respond(200, {"text": Legal().document()})
                header = self.headers.get("Authorization", "")
                if not header.startswith("Bearer "):
                    raise Problem(401, "bearer token required")
                token = header[7:]
                actor = "agent" if secret_equal(token, agent_token) else identity.actor(token)
                idem = self.headers.get("Idempotency-Key")
                if idem and len(idem) > 128:
                    raise Problem(400, "idempotency key too long")
                return self.respond(*store.request(self.command, path, body, actor, idem))
            except Problem as exc:
                self.respond(exc.status, {"error": str(exc)})
            except (ValueError, UnicodeError):
                self.respond(400, {"error": "invalid request"})

        do_GET = do_POST = do_PUT = handle_request

    return ThreadingHTTPServer(address, Handler)


def main():
    if os.getenv("MODE", "dev") != "dev":
        raise SystemExit("Local adapters require MODE=dev")
    required = ("JWT_SECRET", "ADMIN_PASSWORD", "AGENT_TOKEN")
    if any(len(os.getenv(name, "")) < 16 for name in required):
        raise SystemExit("Set JWT_SECRET, ADMIN_PASSWORD and AGENT_TOKEN (16+ characters each)")
    users = {"admin": os.environ["ADMIN_PASSWORD"]}
    if os.getenv("VIEWER_PASSWORD"):
        users["viewer"] = os.environ["VIEWER_PASSWORD"]
    identity = Identity(os.environ["JWT_SECRET"], users)
    print("adapter=stub identity", flush=True)
    store = Store(os.getenv("LAB_DB", "lab.sqlite"))
    with server(store, (os.getenv("LAB_BIND", "127.0.0.1"), int(os.getenv("LAB_PORT", "8080"))), identity,
                os.environ["AGENT_TOKEN"]) as http:
        http.serve_forever()


if __name__ == "__main__":
    main()