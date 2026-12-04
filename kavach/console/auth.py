"""Accounts, roles, sessions and login throttling for the Kavach console.

Standard library only:
  * passwords: PBKDF2-HMAC-SHA256, 16-byte random salt, 260 000 iterations,
    compared in constant time; plain passwords are never stored or logged;
  * users file: JSON, written atomically (temp file + replace);
  * sessions: random 32-byte ids in an HttpOnly, SameSite=Strict cookie, a
    separate CSRF token for every state-changing request, idle and absolute
    timeouts;
  * throttling: 5 failed logins in 5 minutes lock that account (and that
    client) for 5 minutes.

Roles are ordered; each one includes the rights of the ones below it:
  viewer   - sees everything, uses the read-only Guard tools
  operator - also runs and stops scenes, switches to observe / suggest
  approver - also approves or rejects changes, switches to enforce
  admin    - also manages accounts and reads the console audit log
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from enum import IntEnum
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ITERATIONS = 260_000
MIN_PASSWORD = 10
NAME = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")


class Role(IntEnum):
    VIEWER = 1
    OPERATOR = 2
    APPROVER = 3
    ADMIN = 4

    @classmethod
    def parse(cls, text: str) -> "Role":
        try:
            return cls[str(text).strip().upper()]
        except KeyError:
            raise ValueError(f"unknown role {text!r}: use viewer, operator, approver or admin") from None

    @property
    def label(self) -> str:
        return self.name.lower()


class AuthError(ValueError):
    """A user-facing reason (bad name, weak password, ...)."""


@dataclass
class User:
    name: str
    role: str
    salt: str
    hash: str
    iterations: int = ITERATIONS
    created: float = 0.0
    disabled: bool = False

    @property
    def level(self) -> Role:
        return Role.parse(self.role)

    def public(self) -> Dict[str, object]:
        return {"name": self.name, "role": self.role, "created": self.created, "disabled": self.disabled}


def _hash(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def check_password_policy(password: str, name: str = "") -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"the password needs at least {MIN_PASSWORD} characters")
    if name and name.lower() in password.lower():
        raise AuthError("the password must not contain the user name")
    if len(set(password)) < 5:
        raise AuthError("the password needs more different characters")


class UserStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._dummy_salt = secrets.token_bytes(16)

    def _load(self) -> Dict[str, User]:
        if not self.path.exists():
            return {}
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        return {u["name"]: User(**u) for u in raw.get("users", [])}

    def _save(self, users: Dict[str, User]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "users": [asdict(u) for u in users.values()]}, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:  # Windows: ACLs, not mode bits
            pass

    # ---------------------------------------------------------------- admin
    def users(self) -> List[User]:
        with self._lock:
            return sorted(self._load().values(), key=lambda u: u.name)

    def add(self, name: str, password: str, role: str) -> User:
        if not NAME.match(name or ""):
            raise AuthError("user names are 2-32 characters: lower-case letters, digits, '.', '_' or '-', "
                            "starting with a letter")
        level = Role.parse(role)
        check_password_policy(password, name)
        with self._lock:
            users = self._load()
            if name in users:
                raise AuthError(f"user {name!r} already exists")
            salt = secrets.token_bytes(16)
            users[name] = User(name, level.label, salt.hex(), _hash(password, salt, ITERATIONS), ITERATIONS,
                               round(time.time(), 3))
            self._save(users)
            return users[name]

    def set_password(self, name: str, password: str) -> None:
        check_password_policy(password, name)
        with self._lock:
            users = self._load()
            u = self._require(users, name)
            salt = secrets.token_bytes(16)
            u.salt, u.hash, u.iterations = salt.hex(), _hash(password, salt, ITERATIONS), ITERATIONS
            self._save(users)

    def set_role(self, name: str, role: str) -> None:
        level = Role.parse(role)
        with self._lock:
            users = self._load()
            u = self._require(users, name)
            if u.level is Role.ADMIN and level is not Role.ADMIN:
                self._keep_one_admin(users, name)
            u.role = level.label
            self._save(users)

    def set_disabled(self, name: str, disabled: bool) -> None:
        with self._lock:
            users = self._load()
            u = self._require(users, name)
            if disabled and u.level is Role.ADMIN:
                self._keep_one_admin(users, name)
            u.disabled = bool(disabled)
            self._save(users)

    def remove(self, name: str) -> None:
        with self._lock:
            users = self._load()
            u = self._require(users, name)
            if u.level is Role.ADMIN:
                self._keep_one_admin(users, name)
            del users[name]
            self._save(users)

    @staticmethod
    def _require(users: Dict[str, User], name: str) -> User:
        if name not in users:
            raise AuthError(f"no user {name!r}")
        return users[name]

    @staticmethod
    def _keep_one_admin(users: Dict[str, User], leaving: str) -> None:
        if not any(u.level is Role.ADMIN and not u.disabled and u.name != leaving for u in users.values()):
            raise AuthError("this is the last active admin: add another admin first")

    # ----------------------------------------------------------------- login
    def verify(self, name: str, password: str) -> Optional[User]:
        with self._lock:
            u = self._load().get(name)
        if u is None:  # same work as a real check: do not reveal which names exist
            _hash(password, self._dummy_salt, ITERATIONS)
            return None
        ok = hmac.compare_digest(_hash(password, bytes.fromhex(u.salt), u.iterations), u.hash)
        return u if ok and not u.disabled else None

    def get(self, name: str) -> Optional[User]:
        with self._lock:
            return self._load().get(name)


@dataclass
class Session:
    sid: str
    csrf: str
    user: str
    created: float
    seen: float


class Sessions:
    """Signed-in sessions. With a `path`, they survive a console restart: the file holds only a
    SHA-256 digest of each session id (never the cookie value), is written atomically with
    owner-only rights, and expired sessions are dropped on load. Without a path: memory only."""

    SAVE_EVERY_S = 30.0  # how often a "last seen" change is written (sign-in and sign-out save at once)

    def __init__(self, idle_s: float = 30 * 60, absolute_s: float = 8 * 3600, path: Optional[Path] = None):
        self.idle_s, self.absolute_s = idle_s, absolute_s
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._by_digest: Dict[str, Session] = {}  # digest -> record (record.sid holds the digest)
        self._saved_at = 0.0
        if self.path and self.path.exists():
            now = time.time()
            for r in json.loads(self.path.read_text(encoding="utf-8")).get("sessions", []):
                rec = Session(**r)
                if not self._expired(rec, now):
                    self._by_digest[rec.sid] = rec

    @staticmethod
    def _digest(sid: str) -> str:
        return hashlib.sha256((sid or "").encode("utf-8")).hexdigest()

    def _expired(self, rec: Session, now: float) -> bool:
        return now - rec.seen > self.idle_s or now - rec.created > self.absolute_s

    def _save(self, force: bool = False) -> None:
        """Caller holds the lock."""
        if not self.path or (not force and time.time() - self._saved_at < self.SAVE_EVERY_S):
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "sessions": [asdict(r) for r in self._by_digest.values()]}), encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self._saved_at = time.time()

    def create(self, user: str, now: Optional[float] = None) -> Session:
        now = time.time() if now is None else now
        sid = secrets.token_urlsafe(32)
        rec = Session(self._digest(sid), secrets.token_urlsafe(24), user, now, now)
        with self._lock:
            self._by_digest[rec.sid] = rec
            self._save(force=True)
        return Session(sid, rec.csrf, user, now, now)

    def get(self, sid: str, now: Optional[float] = None, touch: bool = True) -> Optional[Session]:
        now = time.time() if now is None else now
        d = self._digest(sid)
        with self._lock:
            rec = self._by_digest.get(d)
            if rec is None or not sid:
                return None
            if self._expired(rec, now):
                del self._by_digest[d]
                self._save(force=True)
                return None
            if touch:
                rec.seen = now
                self._save()
            return Session(sid, rec.csrf, rec.user, rec.created, rec.seen)

    def destroy(self, sid: str) -> None:
        with self._lock:
            if self._by_digest.pop(self._digest(sid), None) is not None:
                self._save(force=True)

    def destroy_user(self, user: str) -> int:
        """Log a user out everywhere (role change, account disabled or removed)."""
        with self._lock:
            gone = [k for k, r in self._by_digest.items() if r.user == user]
            for k in gone:
                del self._by_digest[k]
            if gone:
                self._save(force=True)
            return len(gone)


class LoginThrottle:
    def __init__(self, max_failures: int = 5, window_s: float = 300, lock_s: float = 300):
        self.max_failures, self.window_s, self.lock_s = max_failures, window_s, lock_s
        self._lock = threading.Lock()
        self._fails: Dict[str, List[float]] = {}
        self._locked_until: Dict[str, float] = {}

    def locked(self, keys: Tuple[str, ...], now: Optional[float] = None) -> float:
        """Seconds left on the longest lock among keys (0 = free)."""
        now = time.time() if now is None else now
        with self._lock:
            return max([0.0] + [self._locked_until.get(k, 0.0) - now for k in keys])

    def failed(self, keys: Tuple[str, ...], now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            for k in keys:
                fails = [t for t in self._fails.get(k, []) if now - t <= self.window_s] + [now]
                self._fails[k] = fails
                if len(fails) >= self.max_failures:
                    self._locked_until[k] = now + self.lock_s
                    self._fails[k] = []

    def succeeded(self, keys: Tuple[str, ...]) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)


class ConsoleAudit:
    """Append-only log of what people did in the console (who, what, when)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def record(self, user: str, action: str, **detail: object) -> None:
        row = {"ts": round(time.time(), 3), "user": user, "action": action, **detail}
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, default=str) + "\n")

    def tail(self, n: int = 200) -> List[Dict[str, object]]:
        if not self.path.exists():
            return []
        with self._lock, open(self.path, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
        return rows[-n:][::-1]
