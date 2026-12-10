"""Postgres stores, so several Kavach replicas share one audit log, incident memory and autonomy ledger.

    PostgresAuditLog       AuditLog: append-only table (a trigger refuses UPDATE, DELETE and TRUNCATE),
                           JSONB payload, indexes on stage and incident; entries() in insert order
    PostgresMemoryStore    store for IncidentMemory(sie, store=...): load() / append()
    PostgresAutonomyLedger AutonomyLedger: each record() is one transaction with SELECT ... FOR UPDATE on the
                           remedy's row, so concurrent replicas never lose an update

DSN: argument or env KAVACH_POSTGRES_DSN, URL form (postgresql://user:pass@host:5432/db?sslmode=require)
or key=value form (host=... user=... sslmode=verify-full sslrootcert=/ca.pem). sslmode as libpq:
disable | allow/prefer (try TLS, else plain) | require (TLS, no certificate check) | verify-ca | verify-full.
An explicit ssl_context argument overrides sslmode.

Schema creation is idempotent (CREATE ... IF NOT EXISTS) and serialized across replicas by an advisory
lock; kavach_schema_version records the version, and a database with a NEWER schema is refused.
Driver: pg8000 (pure Python). One connection per store object, guarded by a lock; a broken connection is
dropped and the next call reconnects (a failed write is NOT retried, so it is never written twice).
"""
from __future__ import annotations

import json
import logging
import os
import ssl
import threading
import time
from typing import Any, Callable, Iterable
from urllib.parse import parse_qsl, unquote, urlsplit

from kavach.incident_memory import Memory
from kavach.ports import AuditLog
from kavach.safety.autonomy import AutonomyLedger, apply_outcome, new_entry

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1
_LOCK_KEY = 0x6B617661  # "kava": advisory lock id for schema changes

_SCHEMA = f"""
SELECT pg_advisory_xact_lock({_LOCK_KEY});
CREATE TABLE IF NOT EXISTS kavach_schema_version (
    component  TEXT PRIMARY KEY,
    version    INTEGER NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS kavach_audit (
    id       BIGSERIAL PRIMARY KEY,
    ts       DOUBLE PRECISION NOT NULL,
    stage    TEXT NOT NULL,
    incident TEXT,
    writer   TEXT NOT NULL DEFAULT '',
    payload  JSONB NOT NULL,
    raw      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS kavach_audit_stage_idx ON kavach_audit (stage, id);
CREATE INDEX IF NOT EXISTS kavach_audit_incident_idx ON kavach_audit (incident, id) WHERE incident IS NOT NULL;
CREATE OR REPLACE FUNCTION kavach_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
    RAISE EXCEPTION 'kavach_audit is append-only';
END
$f$;
DO $d$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'kavach_audit_no_change') THEN
        CREATE TRIGGER kavach_audit_no_change BEFORE UPDATE OR DELETE ON kavach_audit
            FOR EACH ROW EXECUTE FUNCTION kavach_audit_append_only();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'kavach_audit_no_truncate') THEN
        CREATE TRIGGER kavach_audit_no_truncate BEFORE TRUNCATE ON kavach_audit
            FOR EACH STATEMENT EXECUTE FUNCTION kavach_audit_append_only();
    END IF;
END
$d$;
CREATE TABLE IF NOT EXISTS kavach_incident_memory (
    id       BIGSERIAL PRIMARY KEY,
    incident TEXT NOT NULL,
    summary  TEXT NOT NULL,
    remedy   TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    ts       DOUBLE PRECISION NOT NULL,
    vector   JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS kavach_autonomy (
    remedy     TEXT PRIMARY KEY,
    entry      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO kavach_schema_version (component, version) VALUES ('kavach', {SCHEMA_VERSION})
    ON CONFLICT (component) DO NOTHING;
"""  # noqa: S608  (only a constant lock id is put in)


class SchemaTooNew(RuntimeError):
    """The database was migrated by a newer Kavach; this version must not write to it."""


# ------------------------------------------------------------------ DSN / TLS
def _ssl_context(mode: str, rootcert: str = ""):
    mode = (mode or "prefer").lower()
    if mode == "disable":
        return False
    if mode in ("allow", "prefer"):
        return None  # pg8000: try TLS, fall back to plain
    if mode == "require":
        return True  # pg8000: TLS, certificate not checked (libpq "require")
    if mode in ("verify-ca", "verify-full"):
        ctx = ssl.create_default_context(cafile=rootcert or None)
        ctx.check_hostname = mode == "verify-full"
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    raise ValueError(f"unknown sslmode {mode!r}")


def parse_dsn(dsn: str) -> dict[str, Any]:
    """pg8000.native.Connection keyword arguments from a libpq URL or key=value DSN."""
    dsn = (dsn or "").strip()
    if not dsn:
        raise ValueError("no Postgres DSN: set KAVACH_POSTGRES_DSN")
    opts: dict[str, str] = {}
    if "://" in dsn:
        u = urlsplit(dsn)
        if u.scheme not in ("postgres", "postgresql"):
            raise ValueError(f"not a Postgres URL: {u.scheme}://")
        opts.update({k: v for k, v in (("user", unquote(u.username or "")), ("password", unquote(u.password or "")),
                                        ("host", u.hostname or ""), ("port", str(u.port or "")),
                                        ("dbname", unquote(u.path.lstrip("/")))) if v})
        opts.update(dict(parse_qsl(u.query)))
    else:
        for part in dsn.split():
            k, _, v = part.partition("=")
            opts[k.strip()] = v.strip().strip("'")
    if not opts.get("user"):
        raise ValueError("the Postgres DSN has no user")
    kw: dict[str, Any] = {"user": opts["user"], "host": opts.get("host") or "localhost",
                          "port": int(opts.get("port") or 5432), "database": opts.get("dbname") or None,
                          "password": opts.get("password") or None,
                          "ssl_context": _ssl_context(opts.get("sslmode", "prefer"), opts.get("sslrootcert", "")),
                          "application_name": opts.get("application_name") or "kavach"}
    if opts.get("connect_timeout"):
        kw["timeout"] = float(opts["connect_timeout"])
    return kw


def _redact(kw: dict[str, Any]) -> str:
    return f"{kw['user']}@{kw['host']}:{kw['port']}/{kw.get('database') or ''}"


# ------------------------------------------------------------- connection
class PostgresDb:
    """One pg8000 connection with a lock; ensures the schema on first connect."""

    def __init__(self, dsn: str | None = None, ssl_context=None, connect: Callable[..., Any] | None = None):
        self.kw = parse_dsn(dsn if dsn is not None else os.environ.get("KAVACH_POSTGRES_DSN", ""))
        if ssl_context is not None:
            self.kw["ssl_context"] = ssl_context
        self.kw.setdefault("timeout", 10.0)
        if connect is None:
            import pg8000.native

            connect = pg8000.native.Connection
        self._connect = connect
        self._con = None
        self._lock = threading.RLock()
        with self._lock:
            self._conn()

    def __repr__(self) -> str:  # never print the password
        return f"PostgresDb({_redact(self.kw)})"

    def _conn(self):
        if self._con is None:
            con = self._connect(**self.kw)
            try:
                ensure_schema(con)
            except Exception:
                con.close()
                raise
            self._con = con
        return self._con

    def _drop(self) -> None:
        try:
            if self._con is not None:
                self._con.close()
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)
        self._con = None

    def run(self, sql: str, **params) -> list[list[Any]]:
        with self._lock:
            try:
                return self._conn().run(sql, **params) or []
            except Exception as e:
                if _connection_lost(e):
                    self._drop()
                raise

    def transaction(self, fn: Callable[[Any], Any]) -> Any:
        """fn(con) inside one transaction; rolled back if it raises."""
        with self._lock:
            con = self._conn()
            try:
                con.run("START TRANSACTION")
                out = fn(con)
                con.run("COMMIT")
                return out
            except Exception as e:
                if _connection_lost(e):
                    self._drop()
                else:
                    try:
                        con.run("ROLLBACK")
                    except Exception:
                        self._drop()
                raise

    def close(self) -> None:
        with self._lock:
            self._drop()


def _connection_lost(e: Exception) -> bool:
    import pg8000.exceptions

    return isinstance(e, (pg8000.exceptions.InterfaceError, OSError))


def ensure_schema(con) -> int:
    """Create every table if missing (safe to run from many replicas at once). Returns the stored version."""
    con.run("START TRANSACTION")
    try:
        con.run(_SCHEMA)
        con.run("COMMIT")
    except Exception:
        con.run("ROLLBACK")
        raise
    version = con.run("SELECT version FROM kavach_schema_version WHERE component = 'kavach'")[0][0]
    if version > SCHEMA_VERSION:
        raise SchemaTooNew(f"database schema version {version} is newer than this Kavach ({SCHEMA_VERSION})")
    return version


# ----------------------------------------------------------------- helpers
def _jsonb_safe(x: Any) -> Any:
    """JSONB refuses NUL and lone surrogates: replace them in the queryable copy (raw keeps the exact text)."""
    if isinstance(x, str):
        return x.replace("\x00", "�").encode("utf-8", "replace").decode("utf-8")
    if isinstance(x, dict):
        return {_jsonb_safe(k): _jsonb_safe(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_jsonb_safe(v) for v in x]
    return x


def _db(dsn: str | None, db: PostgresDb | None, ssl_context) -> PostgresDb:
    return db if db is not None else PostgresDb(dsn, ssl_context=ssl_context)


# ------------------------------------------------------------------- audit
class PostgresAuditLog(AuditLog):
    """Same entries as JsonlAuditLog ({"ts", "stage", **payload}); `writer` (the pod name) tells replicas apart."""

    def __init__(self, dsn: str | None = None, writer: str = "", db: PostgresDb | None = None, ssl_context=None):
        self.db, self.writer = _db(dsn, db, ssl_context), writer

    def record(self, stage: str, payload: dict[str, Any]) -> None:
        entry = {"ts": time.time(), "stage": stage, **payload}
        raw = json.dumps(entry, default=str)  # ASCII (escapes), so no NUL byte reaches the TEXT column
        incident = entry.get("incident")
        self.db.run("INSERT INTO kavach_audit (ts, stage, incident, writer, payload, raw) "
                    "VALUES (:ts, :stage, :incident, :writer, CAST(:payload AS jsonb), :raw)",
                    ts=float(entry["ts"]) if isinstance(entry["ts"], (int, float)) else time.time(),
                    stage=str(entry["stage"]), incident=None if incident is None else str(incident),
                    writer=self.writer, payload=json.dumps(_jsonb_safe(json.loads(raw))), raw=raw)

    def entries(self, stage: str | None = None, incident: str | None = None) -> Iterable[dict[str, Any]]:
        where, params = [], {}
        if stage is not None:
            where.append("stage = :stage")
            params["stage"] = stage
        if incident is not None:
            where.append("incident = :incident")
            params["incident"] = incident
        # constant column fragments only; every value is a bound :parameter
        sql = "SELECT raw FROM kavach_audit" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id"  # noqa: S608
        return [json.loads(r[0]) for r in self.db.run(sql, **params)]


# ---------------------------------------------------------- incident memory
class PostgresMemoryStore:
    """IncidentMemory(sie, store=PostgresMemoryStore(...)): every replica reads what any replica learnt."""

    def __init__(self, dsn: str | None = None, db: PostgresDb | None = None, ssl_context=None):
        self.db = _db(dsn, db, ssl_context)

    def load(self) -> list[Memory]:
        rows = self.db.run("SELECT incident, summary, remedy, outcome, ts, vector::text FROM kavach_incident_memory "
                           "ORDER BY id")
        return [Memory(i, s, r, o, float(ts), [float(v) for v in json.loads(vec)]) for i, s, r, o, ts, vec in rows]

    def append(self, m: Memory) -> None:
        self.db.run("INSERT INTO kavach_incident_memory (incident, summary, remedy, outcome, ts, vector) "
                    "VALUES (:i, :s, :r, :o, :ts, CAST(:v AS jsonb))",
                    i=m.incident, s=m.summary, r=m.remedy, o=m.outcome, ts=float(m.ts), v=json.dumps(list(m.vector)))


# -------------------------------------------------------------- autonomy
class PostgresAutonomyLedger(AutonomyLedger):
    """AutonomyLedger whose rows live in Postgres. Reads are always fresh (a new leader sees the old
    leader's streaks); record() locks the remedy's row, so concurrent records all count."""

    def __init__(self, dsn: str | None = None, db: PostgresDb | None = None, ssl_context=None):
        self.path = None
        self.db = _db(dsn, db, ssl_context)

    @property
    def data(self) -> dict[str, dict]:
        return {r: json.loads(e) for r, e in self.db.run("SELECT remedy, entry::text FROM kavach_autonomy ORDER BY remedy")}

    def streak(self, remedy: str) -> int:
        rows = self.db.run("SELECT (entry->>'streak')::int FROM kavach_autonomy WHERE remedy = :r", r=remedy)
        return int(rows[0][0] or 0) if rows else 0

    def record(self, remedy: str, verified: bool, incident: str = "") -> None:
        def tx(con):
            con.run("INSERT INTO kavach_autonomy (remedy, entry) VALUES (:r, CAST(:e AS jsonb)) "
                    "ON CONFLICT (remedy) DO NOTHING", r=remedy, e=json.dumps(new_entry()))
            entry = json.loads(con.run("SELECT entry::text FROM kavach_autonomy WHERE remedy = :r FOR UPDATE",
                                       r=remedy)[0][0])
            apply_outcome(entry, verified, incident)
            con.run("UPDATE kavach_autonomy SET entry = CAST(:e AS jsonb), updated_at = now() WHERE remedy = :r",
                    r=remedy, e=json.dumps(entry))

        self.db.transaction(tx)

    def save(self) -> None:
        """Every record() is already committed."""
