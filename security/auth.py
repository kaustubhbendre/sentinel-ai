"""
security/auth.py
Salted PBKDF2-SHA256 authentication, HMAC-SHA256 expiring session tokens, and RBAC.
Self-registration never grants admin privileges.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Optional

from utils.incident_log import get_data_dir

PBKDF2_ITERATIONS = 200_000
TOKEN_TTL_SECONDS = 24 * 3600
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


class Role(Enum):
    VIEWER = "viewer"
    STANDARD = "standard"
    TECHNICIAN = "technician"
    ADMIN = "admin"


ROLE_PERMISSIONS: dict[Role, set[str]] = {
    Role.VIEWER: {"scan:read", "report:read", "kb:read"},
    Role.STANDARD: {"scan:read", "scan:run", "repair:level1", "repair:approve_level2", "report:read", "kb:read"},
    Role.TECHNICIAN: {
        "scan:read", "scan:run", "repair:level1", "repair:approve_level2",
        "report:read", "kb:read", "kb:learn", "audit:read",
    },
    Role.ADMIN: {
        "scan:read", "scan:run", "repair:level1", "repair:approve_level2",
        "report:read", "kb:read", "kb:learn", "audit:read", "users:manage",
    },
}


def has_permission(role_value: str, permission: str) -> bool:
    try:
        role = Role(role_value)
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS.get(role, set())


def hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not password or ":" not in stored_hash:
        return False
    salt_hex, expected_hex = stored_hash.split(":", 1)
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS).hex()
    return hmac.compare_digest(candidate, expected_hex)


class AuthService:
    """SQLite-backed user accounts with brute-force lockout protection and HMAC session tokens."""

    def __init__(self, db_path: Optional[str] = None, secret_key: Optional[str] = None):
        self.db_path = Path(db_path) if db_path else (get_data_dir() / "security.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._secret = self._load_secret(secret_key)
        self._login_attempts: dict[str, list[float]] = {}
        self._init_db()

    def _load_secret(self, explicit: Optional[str]) -> bytes:
        if explicit and len(explicit) >= 16:
            return explicit.encode("utf-8")
        env_secret = os.getenv("SENTINEL_AUTH_SECRET", "").strip()
        if len(env_secret) >= 16:
            return env_secret.encode("utf-8")
        secret_file = self.db_path.parent / ".auth.secret"
        if secret_file.exists():
            raw = secret_file.read_bytes()
            if len(raw) >= 32:
                return raw
        generated = secrets.token_bytes(32)
        secret_file.write_bytes(generated)
        try:
            os.chmod(secret_file, 0o600)
        except OSError:
            pass
        return generated

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    last_login REAL
                )
                """
            )
            conn.commit()

    def user_count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def register(self, username: str, password: str, role: str = Role.STANDARD.value) -> dict:
        clean_user = str(username or "").strip()
        if not _USERNAME_RE.match(clean_user):
            raise ValueError("Username must be 3-32 characters (letters, numbers, _, ., -).")
        if not isinstance(password, str) or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")

        # First local account created on a fresh install becomes admin; later self-registrations cannot.
        if self.user_count() == 0 and role == Role.ADMIN.value:
            assigned_role = Role.ADMIN.value
        elif role in (Role.STANDARD.value, Role.VIEWER.value):
            assigned_role = role
        else:
            raise ValueError("Only 'standard' or 'viewer' roles are allowed for self-registration.")

        pw_hash = hash_password(password)
        now = time.time()
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (clean_user, pw_hash, assigned_role, now),
                )
                conn.commit()
        except sqlite3.IntegrityError:
            raise ValueError("That username is already registered.")

        return {"username": clean_user, "role": assigned_role}

    def is_rate_limited(self, key: str, max_attempts: int = 8, window_seconds: int = 60) -> bool:
        now = time.time()
        recent = [ts for ts in self._login_attempts.get(key, []) if now - ts < window_seconds]
        self._login_attempts[key] = recent
        return len(recent) >= max_attempts

    def _record_failed_attempt(self, key: str) -> None:
        self._login_attempts.setdefault(key, []).append(time.time())

    def authenticate(self, username: str, password: str, client_key: str = "local") -> Optional[dict]:
        clean_user = str(username or "").strip()
        rate_key = f"{client_key}:{clean_user.lower()}"
        if self.is_rate_limited(rate_key):
            raise PermissionError("Too many failed login attempts. Please wait 1 minute and try again.")

        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (clean_user,)).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                self._record_failed_attempt(rate_key)
                return None
            conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (time.time(), row["id"]))
            conn.commit()

        self._login_attempts.pop(rate_key, None)
        user = {"username": row["username"], "role": row["role"]}
        token = self.issue_token(user)
        return {"user": user, "token": token}

    def issue_token(self, user: dict, ttl_seconds: int = TOKEN_TTL_SECONDS) -> str:
        payload = json.dumps({
            "sub": user["username"],
            "role": user["role"],
            "exp": int(time.time()) + ttl_seconds,
        }, separators=(",", ":")).encode("utf-8")
        encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{encoded}.{sig_b64}"

    def verify_token(self, token: str) -> Optional[dict]:
        if not token or "." not in token:
            return None
        encoded, provided_sig = token.split(".", 1)
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if int(data.get("exp", 0)) < int(time.time()):
                return None
            return {"username": data["sub"], "role": data["role"]}
        except Exception:
            return None

    def list_users(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, role, created_at, last_login FROM users ORDER BY id ASC"
            ).fetchall()
        return [dict(r) for r in rows]
