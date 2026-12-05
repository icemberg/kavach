"""Postgres stores (kavach/adapters/postgres.py) against a throw-away postgres:16-alpine container (with TLS).
Skipped when Docker is not available. Each test gets its own fresh database."""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from kavach.adapters.postgres import (PostgresAuditLog, PostgresAutonomyLedger, PostgresDb, PostgresMemoryStore,
                                      SchemaTooNew, ensure_schema, parse_dsn)
from kavach.incident_memory import IncidentMemory, JsonlMemoryStore, Memory
from kavach.safety.autonomy import AutonomyLedger, EarnedAutonomyPolicy
from kavach.domain.models import Risk

CONTAINER, PORT = "kavach-pg-test", 55432


# ------------------------------------------------------------ no database
def test_parse_dsn_url_and_keyword_forms():
    kw = parse_dsn("postgresql://kav%40ach:p%3Ass@db.example:6543/audit?sslmode=disable&application_name=k1")
    assert (kw["user"], kw["password"], kw["host"], kw["port"], kw["database"]) == ("kav@ach", "p:ss", "db.example", 6543, "audit")
    assert kw["ssl_context"] is False and kw["application_name"] == "k1"
    kw = parse_dsn("host=10.0.0.5 user=kavach password=x dbname=k sslmode=require")
    assert (kw["host"], kw["port"], kw["database"], kw["ssl_context"]) == ("10.0.0.5", 5432, "k", True)
    assert parse_dsn("postgres://u@h/d")["ssl_context"] is None  # prefer, as libpq
    full = parse_dsn("postgres://u@h/d?sslmode=verify-full")["ssl_context"]
    assert full.check_hostname and full.verify_mode.name == "CERT_REQUIRED"
    assert not parse_dsn("postgres://u@h/d?sslmode=verify-ca")["ssl_context"].check_hostname
    for bad in ("", "mysql://u@h/d", "postgres://h/d", "postgres://u@h/d?sslmode=maybe"):
        with pytest.raises(ValueError):
            parse_dsn(bad)


def test_jsonl_memory_store_is_the_unchanged_default(tmp_path):
    class Sie:
        def encode(self, text):
            return [1.0, 0.0]

    path = tmp_path / "m.jsonl"
    mem = IncidentMemory(Sie(), path)
    assert isinstance(mem.store, JsonlMemoryStore)
    mem.remember("i1", "crash loop", "rollout_restart", "fixed and verified")
    line = json.loads(path.read_text(encoding="utf-8"))
    assert line["incident"] == "i1" and line["vector"] == [1.0, 0.0]
    assert IncidentMemory(Sie(), path).items == mem.items
    assert IncidentMemory(Sie()).store is None


# --------------------------------------------------------------- container
def _docker():
    for cand in (os.environ.get("KAVACH_DOCKER"), shutil.which("docker"),
                 r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"):
        if cand and Path(cand).exists():
            try:
                if subprocess.run([cand, "info"], capture_output=True, timeout=30).returncode == 0:
                    return cand
            except (OSError, subprocess.TimeoutExpired):
                pass
    return None


def _self_signed(tmp: Path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    (tmp / "ca.pem").write_bytes(cert_pem)
    return cert_pem, key_pem


@pytest.fixture(scope="session")
def pg(tmp_path_factory):
    docker = _docker()
    if docker is None:
        pytest.skip("Docker is not available")
    try:
        import pg8000.native  # noqa: F401
    except ImportError:
        pytest.skip("pg8000 is not installed")
    tmp = tmp_path_factory.mktemp("pg")
    password = secrets.token_urlsafe(18)
    tls = True
    try:
        cert, key = _self_signed(tmp)
    except ImportError:
        tls = False
    subprocess.run([docker, "rm", "-f", CONTAINER], capture_output=True)
    cmd = [docker, "run", "-d", "--rm", "--name", CONTAINER, "-e", f"POSTGRES_PASSWORD={password}",
           "-p", f"127.0.0.1:{PORT}:5432"]
    if tls:
        cmd += ["-e", "TLS_CERT=" + base64.b64encode(cert).decode(), "-e", "TLS_KEY=" + base64.b64encode(key).decode(),
                "--entrypoint", "sh", "postgres:16-alpine", "-c",
                'echo "$TLS_CERT" | base64 -d > /tmp/server.crt && echo "$TLS_KEY" | base64 -d > /tmp/server.key && '
                'chown postgres:postgres /tmp/server.crt /tmp/server.key && chmod 600 /tmp/server.key && '
                'exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key']
    else:
        cmd += ["postgres:16-alpine"]
    run = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if run.returncode != 0:
        pytest.skip(f"could not start Postgres: {run.stderr[:300]}")
    admin = f"postgresql://postgres:{password}@127.0.0.1:{PORT}/postgres?sslmode=disable"
    try:
        import pg8000.native

        end = time.time() + 90
        while True:  # during init the server listens on the unix socket only: TCP success = final server
            try:
                con = pg8000.native.Connection(**parse_dsn(admin))
                con.run("SELECT 1")
                con.close()
                break
            except Exception:  # noqa: BLE001
                if time.time() > end:
                    logs = subprocess.run([docker, "logs", CONTAINER], capture_output=True, text=True).stderr[-1500:]
                    pytest.fail(f"Postgres did not start:\n{logs}")
                time.sleep(0.5)
        yield {"admin": admin, "password": password, "tls": tls, "ca": str(tmp / "ca.pem")}
    finally:
        subprocess.run([docker, "rm", "-f", CONTAINER], capture_output=True)


@pytest.fixture
def dsn(pg):
    """A fresh database per test."""
    import pg8000.native

    name = "t_" + secrets.token_hex(6)
    con = pg8000.native.Connection(**parse_dsn(pg["admin"]))
    con.run(f"CREATE DATABASE {name}")
    con.close()
    return f"postgresql://postgres:{pg['password']}@127.0.0.1:{PORT}/{name}?sslmode=disable"


# ------------------------------------------------------------------- tests
def test_audit_round_trip_and_order(dsn):
    log = PostgresAuditLog(dsn, writer="kavach-0")
    for i in range(30):
        log.record(["signals", "incident", "approval"][i % 3], {"incident": f"inc-{i % 4}", "n": i, "f": i / 7,
                                                                "nested": {"list": [1, None, True, "x"]}})
    got = list(log.entries())
    assert [e["n"] for e in got] == list(range(30))
    assert all(e["stage"] == ["signals", "incident", "approval"][e["n"] % 3] for e in got)
    assert got[5] == {"ts": got[5]["ts"], "stage": "approval", "incident": "inc-1", "n": 5, "f": 5 / 7,
                      "nested": {"list": [1, None, True, "x"]}}
    assert [e["ts"] for e in got] == sorted(e["ts"] for e in got)
    assert [e["n"] for e in log.entries(stage="incident")] == list(range(1, 30, 3))
    assert [e["n"] for e in log.entries(incident="inc-2")] == list(range(2, 30, 4))
    idx = {r[0] for r in log.db.run("SELECT indexname FROM pg_indexes WHERE tablename = 'kavach_audit'")}
    assert {"kavach_audit_stage_idx", "kavach_audit_incident_idx"} <= idx


def test_audit_is_append_only(dsn):
    log = PostgresAuditLog(dsn)
    log.record("execute", {"incident": "i"})
    for sql in ("UPDATE kavach_audit SET stage = 'x'", "DELETE FROM kavach_audit", "TRUNCATE kavach_audit"):
        with pytest.raises(Exception, match="append-only"):
            log.db.run(sql)
    assert [e["stage"] for e in log.entries()] == ["execute"]


def test_odd_characters_round_trip_exactly(dsn):
    log = PostgresAuditLog(dsn)
    odd = {"incident": "inc'; DROP TABLE kavach_audit; --", "nul": "a\x00b", "quote": 'say "hi" \\ back\\slash',
           "unicode": "naïve ✓ 漢字 😀", "surrogate": "\ud800x", "newline": "l1\nl2\r\n\t", "empty": "",
           "dollar": "$f$ $$ :param ?", "when": dt.datetime(2026, 12, 5, 10, 0), "big": 2 ** 62, "neg": -1.5e-300,
           "keys": {"a\x00": 1, "ü": [{"x": None}]}}
    log.record("investigation", odd)
    got = list(log.entries())[0]
    expect = json.loads(json.dumps({"ts": got["ts"], "stage": "investigation", **odd}, default=str))
    assert got == expect
    assert list(log.entries(incident="inc'; DROP TABLE kavach_audit; --"))[0]["nul"] == "a\x00b"
    # the JSONB copy is queryable (NUL replaced there only)
    assert log.db.run("SELECT payload->>'unicode', payload->>'nul' FROM kavach_audit")[0] == ["naïve ✓ 漢字 😀", "a\ufffdb"]


def test_two_writers_concurrently(dsn):
    logs = [PostgresAuditLog(dsn, writer=f"kavach-{i}") for i in range(2)]
    errors = []

    def write(log, t):
        try:
            for i in range(40):
                log.record("signals", {"thread": f"{log.writer}/{t}", "seq": i})
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=write, args=(log, t)) for log in logs for t in range(3)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    got = list(PostgresAuditLog(dsn).entries())
    assert len(got) == 2 * 3 * 40
    by_thread = {}
    for e in got:
        by_thread.setdefault(e["thread"], []).append(e["seq"])
    assert len(by_thread) == 6 and all(seqs == list(range(40)) for seqs in by_thread.values())  # per-writer order kept
    writers = {r[0] for r in logs[0].db.run("SELECT DISTINCT writer FROM kavach_audit")}
    assert writers == {"kavach-0", "kavach-1"}


def test_ledger_has_no_lost_updates_under_concurrency(dsn):
    ledgers = [PostgresAutonomyLedger(dsn) for _ in range(3)]  # three replicas, each its own connection
    errors = []

    def work(ledger, t):
        try:
            for i in range(20):
                ledger.record("rollout_restart", True, f"r{t}-{i}")
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=work, args=(l, t)) for t, l in enumerate(ledgers * 2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    e = PostgresAutonomyLedger(dsn).data["rollout_restart"]
    assert e["verified"] == 6 * 20 and e["streak"] == 120 and e["rolled_back"] == 0 and len(e["events"]) == 20
    ledgers[0].record("rollout_restart", False, "bad")
    assert ledgers[1].streak("rollout_restart") == 0  # fresh read from another replica
    assert ledgers[2].data["rollout_restart"]["rolled_back"] == 1


def test_ledger_behaves_like_the_file_ledger(dsn, tmp_path):
    pgl, filel = PostgresAutonomyLedger(dsn), AutonomyLedger(tmp_path / "a.json")
    for verified in (True, True, False, True, True, True):
        pgl.record("scale_deployment", verified, "i")
        filel.record("scale_deployment", verified, "i")
    strip = lambda d: {k: {**v, "events": [{**x, "ts": 0} for x in v["events"]]} for k, v in d.items()}  # noqa: E731
    assert strip(pgl.data) == strip(filel.data)
    policy = EarnedAutonomyPolicy(pgl, earn_after=3)
    assert not policy.needs_approval("scale_deployment", Risk.MEDIUM)
    assert pgl.streak("unknown") == 0


def test_incident_memory_shared_between_replicas(dsn):
    class Sie:
        def encode(self, text):
            return [0.6, 0.8] if "crash" in text else [1.0, 0.0]

    a = IncidentMemory(Sie(), store=PostgresMemoryStore(dsn))
    b = IncidentMemory(Sie(), store=PostgresMemoryStore(dsn))
    a.remember("i1", "crash loop, pod subject", "rollout_restart", "fix failed and was undone")
    assert b.items == []
    b.refresh()  # e.g. on_started_leading
    assert b.items == a.items and b.items[0].vector == [0.6, 0.8]
    assert b.known_bad("crash loop, pod subject", "rollout_restart").incident == "i1"
    c = IncidentMemory(Sie(), store=PostgresMemoryStore(dsn))
    assert c.items == a.items


def test_schema_is_idempotent_and_safe_to_create_concurrently(dsn):
    errors = []

    def boot():
        try:
            PostgresAuditLog(dsn).record("boot", {})
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=boot) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    db = PostgresDb(dsn)
    assert ensure_schema(db._con) == 1 and ensure_schema(db._con) == 1
    assert db.run("SELECT component, version FROM kavach_schema_version") == [["kavach", 1]]
    assert db.run("SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'kavach_audit_no_%'")[0][0] == 2
    assert len(list(PostgresAuditLog(db=db).entries())) == 6
    db.run("UPDATE kavach_schema_version SET version = 99")
    with pytest.raises(SchemaTooNew):
        PostgresDb(dsn)


def test_tls_require_and_verify_full(pg, dsn):
    if not pg["tls"]:
        pytest.skip("no TLS certificate (cryptography missing)")
    plain = PostgresDb(dsn)
    assert plain.run("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()") == [[False]]
    req = PostgresDb(dsn.replace("sslmode=disable", "sslmode=require"))
    assert req.run("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()") == [[True]]
    full = dsn.replace("sslmode=disable", f"sslmode=verify-full&sslrootcert={pg['ca']}").replace("127.0.0.1", "localhost")
    log = PostgresAuditLog(full)
    log.record("tls", {"ok": True})
    assert log.db.run("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()") == [[True]]
    import ssl

    with pytest.raises(Exception):  # a wrong CA is refused
        PostgresDb(dsn.replace("sslmode=disable", "sslmode=verify-full"), ssl_context=ssl.create_default_context())


def test_reconnects_after_the_connection_drops(dsn):
    log = PostgresAuditLog(dsn)
    log.record("a", {})
    pid = log.db.run("SELECT pg_backend_pid()")[0][0]
    PostgresDb(dsn).run("SELECT pg_terminate_backend(:p)", p=pid)
    with pytest.raises(Exception):
        log.record("lost", {})  # not retried: never written twice
    log.record("b", {})  # next call reconnects
    assert [e["stage"] for e in log.entries()] == ["a", "b"]


def test_dsn_from_environment(dsn, monkeypatch):
    monkeypatch.setenv("KAVACH_POSTGRES_DSN", dsn)
    PostgresAuditLog().record("env", {"x": 1})
    assert [e["x"] for e in PostgresAuditLog().entries()] == [1]
