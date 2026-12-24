#!/usr/bin/env python3
"""BSE license server (stdlib only).

Run:
  ADMIN_PASSWORD='change-me' PORT=8080 python3 server.py

Put it behind HTTPS (reverse proxy such as Caddy or nginx) before publishing.

API
  POST /api/admin/login            {"password": "..."}                -> {"token": "..."}
  GET  /api/admin/licenses         (Authorization: Bearer <token>)    -> {"licenses": [...]}
  POST /api/admin/licenses         {"nick": "...", "expires_at": ISO} -> {"license": {...}}
  POST /api/admin/licenses/revoke  {"key": "..."}                     -> {"ok": true}
  POST /api/admin/licenses/extend  {"key": "...", "expires_at": ISO}  -> {"license": {...}}
  POST /api/client/check           {"key": "...", "nick": "..."}      -> {"valid": bool, "reason": "...", "expires_at": ISO}
"""
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "licenses.db"))
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
PORT = int(os.environ.get("PORT", "8080"))
TOKEN_TTL = 12 * 3600

_db_lock = threading.Lock()
_tokens = {}  # token -> expiry epoch
_tokens_lock = threading.Lock()


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _db_lock, db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS licenses (
                key TEXT PRIMARY KEY,
                nick TEXT NOT NULL DEFAULT '',
                expires_epoch INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_epoch INTEGER NOT NULL
            )"""
        )


def parse_expires(value):
    """ISO 8601 with timezone, e.g. 2027-01-31T23:59:00+03:00 -> epoch seconds."""
    if not isinstance(value, str) or not value:
        raise ValueError("expires_at is required")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("expires_at must include a timezone offset")
    return int(dt.timestamp())


def new_key():
    raw = secrets.token_hex(10).upper()
    return "-".join(raw[i:i + 5] for i in range(0, len(raw), 5))


def license_view(row):
    exp = int(row["expires_epoch"])
    return {
        "key": row["key"],
        "nick": row["nick"],
        "expires_at": datetime.fromtimestamp(exp, timezone.utc).isoformat(),
        "revoked": bool(row["revoked"]),
        "active": (not row["revoked"]) and time.time() < exp,
    }


def token_valid(token):
    with _tokens_lock:
        exp = _tokens.get(token)
        if not exp:
            return False
        if time.time() > exp:
            del _tokens[token]
            return False
        return True


class Handler(BaseHTTPRequestHandler):
    server_version = "BSELicense/1.0"

    def log_message(self, fmt, *args):  # keep logs short
        print("%s - %s" % (self.address_string(), fmt % args))

    # ---- helpers ----
    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 64 * 1024:
            raise ValueError("bad body size")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def require_admin(self):
        auth = self.headers.get("Authorization") or ""
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not token or not token_valid(token):
            self.send_json(401, {"error": "unauthorized"})
            return False
        return True

    # ---- routes ----
    def do_OPTIONS(self):
        self.send_json(204, {})

    def do_GET(self):
        if self.path == "/api/health":
            return self.send_json(200, {"ok": True})
        if self.path == "/api/admin/licenses":
            if not self.require_admin():
                return
            with _db_lock, db() as conn:
                rows = conn.execute("SELECT * FROM licenses ORDER BY created_epoch DESC").fetchall()
            return self.send_json(200, {"licenses": [license_view(r) for r in rows]})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        try:
            data = self.read_json()
        except Exception:
            return self.send_json(400, {"error": "invalid json"})

        if self.path == "/api/admin/login":
            pwd = str(data.get("password") or "")
            if not ADMIN_PASSWORD or not hmac.compare_digest(pwd.encode(), ADMIN_PASSWORD.encode()):
                time.sleep(1)  # slow down guessing
                return self.send_json(401, {"error": "wrong password"})
            token = secrets.token_urlsafe(32)
            with _tokens_lock:
                _tokens[token] = time.time() + TOKEN_TTL
            return self.send_json(200, {"token": token})

        if self.path == "/api/client/check":
            return self.client_check(data)

        if not self.require_admin():
            return

        try:
            if self.path == "/api/admin/licenses":
                nick = str(data.get("nick") or "").strip()[:64]
                exp = parse_expires(data.get("expires_at"))
                key = new_key()
                now = int(time.time())
                with _db_lock, db() as conn:
                    conn.execute(
                        "INSERT INTO licenses (key, nick, expires_epoch, revoked, created_epoch) VALUES (?,?,?,0,?)",
                        (key, nick, exp, now),
                    )
                    row = conn.execute("SELECT * FROM licenses WHERE key=?", (key,)).fetchone()
                return self.send_json(200, {"license": license_view(row)})

            if self.path == "/api/admin/licenses/revoke":
                key = str(data.get("key") or "")
                with _db_lock, db() as conn:
                    cur = conn.execute("UPDATE licenses SET revoked=1 WHERE key=?", (key,))
                if cur.rowcount == 0:
                    return self.send_json(404, {"error": "license not found"})
                return self.send_json(200, {"ok": True})

            if self.path == "/api/admin/licenses/extend":
                key = str(data.get("key") or "")
                exp = parse_expires(data.get("expires_at"))
                with _db_lock, db() as conn:
                    cur = conn.execute(
                        "UPDATE licenses SET expires_epoch=?, revoked=0 WHERE key=?", (exp, key)
                    )
                    if cur.rowcount == 0:
                        return self.send_json(404, {"error": "license not found"})
                    row = conn.execute("SELECT * FROM licenses WHERE key=?", (key,)).fetchone()
                return self.send_json(200, {"license": license_view(row)})
        except ValueError as e:
            return self.send_json(400, {"error": str(e)})

        return self.send_json(404, {"error": "not found"})

    def client_check(self, data):
        key = str(data.get("key") or "").strip().upper()
        nick = str(data.get("nick") or "").strip()
        if not key:
            return self.send_json(200, {"valid": False, "reason": "no_key", "expires_at": None})
        with _db_lock, db() as conn:
            row = conn.execute("SELECT * FROM licenses WHERE key=?", (key,)).fetchone()
        if row is None:
            return self.send_json(200, {"valid": False, "reason": "unknown_key", "expires_at": None})
        view = license_view(row)
        if row["revoked"]:
            return self.send_json(200, {"valid": False, "reason": "revoked", "expires_at": view["expires_at"]})
        if time.time() >= int(row["expires_epoch"]):
            return self.send_json(200, {"valid": False, "reason": "expired", "expires_at": view["expires_at"]})
        if row["nick"] and nick and nick.lower() != row["nick"].lower():
            return self.send_json(200, {"valid": False, "reason": "nick_mismatch", "expires_at": view["expires_at"]})
        return self.send_json(200, {"valid": True, "reason": "ok", "expires_at": view["expires_at"]})


if __name__ == "__main__":
    if not ADMIN_PASSWORD:
        raise SystemExit("Set ADMIN_PASSWORD environment variable first")
    init_db()
    print(f"BSE license server on :{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
