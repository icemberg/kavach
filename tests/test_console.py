"""Web console: accounts, sessions, roles, the approval gate, the incident rail,
the scene runner, the evidence views, the HTTP layer and the live stream.

No cluster and no browser are needed: the demo is replaced by FakeDemo, which
follows the real Demo's contract (it asks the approval port like the agent does).
"""
from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from kavach.console.auth import AuthError, ConsoleAudit, LoginThrottle, Role, Sessions, UserStore
from kavach.console.fakes import FakeDemo
from kavach.console.server import COOKIE, ConsoleApp, make_server
from kavach.console.session import ClusterWatch, ConsoleSession, WebApproval, pods_from_json
from kavach.console.views import incident_rail
from kavach.controller import Mode
from kavach.demo import DemoConfig
from kavach.domain.models import RemedyPlan, Subject, SubjectKind

PLAN = RemedyPlan("isolate_pod", Subject(SubjectKind.POD, "batch-0", "shop"), {"pod": "batch-0"}, "port scan")
SUMMARY = "isolate_pod [high] on pod:shop/batch-0\nwhy: port scan\nparams: {}"
PW = "Steel-and-bronze-7"


def wait_for(cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


def ask_in_thread(approval):
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("answer", approval.request(PLAN, SUMMARY)))
    t.start()
    assert wait_for(lambda: approval.pending is not None)
    return t, out


# =================================================================== accounts
@pytest.fixture
def users(tmp_path):
    u = UserStore(tmp_path / "users.json")
    for name, role in (("vera", "viewer"), ("otto", "operator"), ("asha", "approver"), ("adam", "admin")):
        u.add(name, PW, role)
    return u


def test_passwords_are_hashed_not_stored(users, tmp_path):
    raw = (tmp_path / "users.json").read_text()
    assert PW not in raw and '"iterations": 260000' in raw
    assert users.verify("asha", PW).role == "approver"
    assert users.verify("asha", "wrong-password-1") is None
    assert users.verify("nobody", PW) is None


@pytest.mark.parametrize("name,password,why", [
    ("Asha", PW, "lower-case"), ("a", PW, "2-32"), ("ok-name", "short", "10 characters"),
    ("ravi", "ravi-is-my-password", "user name"), ("rina", "aaaaaaaaaaaa", "different characters"),
])
def test_account_rules(users, name, password, why):
    with pytest.raises(AuthError, match=why):
        users.add(name, password, "viewer")


def test_duplicate_and_unknown_role(users):
    with pytest.raises(AuthError, match="already exists"):
        users.add("asha", PW, "viewer")
    with pytest.raises(ValueError, match="unknown role"):
        users.add("newbie", PW, "superuser")


def test_disabled_account_cannot_sign_in_and_last_admin_is_kept(users):
    users.set_disabled("asha", True)
    assert users.verify("asha", PW) is None
    with pytest.raises(AuthError, match="last active admin"):
        users.remove("adam")
    with pytest.raises(AuthError, match="last active admin"):
        users.set_role("adam", "viewer")
    users.add("ada2", PW, "admin")
    users.set_role("adam", "viewer")  # now allowed: another admin exists
    assert users.get("adam").level is Role.VIEWER


def test_sessions_expire_when_idle_or_too_old():
    s = Sessions(idle_s=60, absolute_s=300)
    a = s.create("asha", now=1000)
    assert s.get(a.sid, now=1050).user == "asha"
    assert s.get(a.sid, now=1111) is None  # idle > 60 s since the last use at 1050
    b = s.create("asha", now=2000)
    for t in range(2050, 2300, 50):
        assert s.get(b.sid, now=t) is not None
    assert s.get(b.sid, now=2301) is None  # absolute limit
    c, d = s.create("otto"), s.create("otto")
    assert s.destroy_user("otto") == 2 and s.get(c.sid) is None and s.get(d.sid) is None


def test_login_throttle_locks_then_releases():
    t = LoginThrottle(max_failures=3, window_s=60, lock_s=120)
    keys = ("user:asha", "ip:1.2.3.4")
    for i in range(3):
        assert t.locked(keys, now=100 + i) == 0
        t.failed(keys, now=100 + i)
    assert t.locked(keys, now=103) > 100
    assert t.locked(keys, now=223) == 0


# ============================================================== WebApproval
def test_approval_approve_records_account_and_note():
    a = WebApproval(timeout_s=5)
    t, out = ask_in_thread(a)
    p = a.pending
    assert p["remedy"] == "isolate_pod" and p["risk"] == "high" and p["subject"] == "pod:shop/batch-0"
    assert a.answer(p["id"], True, "asha (approver)", "  checked   in Hubble <b>  ")
    t.join(2)
    assert out["answer"] is True
    assert a.who == "asha (approver) (Kavach console)" and a.note == "checked in Hubble <b>"
    assert a.pending is None


def test_approval_timeout_is_a_rejection():
    a = WebApproval(timeout_s=0.2)
    assert a.request(PLAN, SUMMARY) is False
    assert "rejected for safety" in a.who and a.note == ""


def test_approval_stale_or_second_answer_is_refused():
    a = WebApproval(timeout_s=5)
    t, out = ask_in_thread(a)
    rid = a.pending["id"]
    assert not a.answer("not-the-id", True, "x")
    assert a.answer(rid, False, "first")
    assert not a.answer(rid, True, "second")  # cannot flip an answer
    t.join(2)
    assert out["answer"] is False


def test_approval_context_failure_does_not_block_the_question():
    def broken():
        raise RuntimeError("no audit")

    a = WebApproval(timeout_s=5, context=broken)
    t, out = ask_in_thread(a)
    a.answer(a.pending["id"], True, "x")
    t.join(2)
    assert out["answer"] is True


def test_approval_rejects_bad_timeout():
    with pytest.raises(ValueError):
        WebApproval(timeout_s=0)


# ================================================================ DemoConfig
def _cfg_file(tmp_path, **changes):
    raw = json.loads(Path("deploy/demo/scenes.json").read_text(encoding="utf-8"))
    raw.update(changes)
    p = tmp_path / "scenes.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    return p


def test_demo_config_loads_scenes_and_expected_approvals():
    c = DemoConfig.load()
    assert c.context and c.namespace and c.tick_seconds > 0
    scan = next(s for s in c.scenes if s.n == 2)
    assert scan.expect_approvals[0].matches("isolate_pod", f"pod:{c.namespace}/batch-768c")
    assert not scan.expect_approvals[0].matches("rollout_restart", f"pod:{c.namespace}/cart-1")


def test_demo_config_overrides(tmp_path):
    c = DemoConfig.load(_cfg_file(tmp_path), context="other", namespace="team-a")
    assert (c.context, c.namespace) == ("other", "team-a")
    assert next(s for s in c.scenes if s.n == 2).expect_approvals[0].subject == "pod:team-a/batch-"


@pytest.mark.parametrize("changes", [
    {"scenes": [{"n": 1, "title": "a", "what": "b", "expect": "c"}, {"n": 1, "title": "a", "what": "b", "expect": "c"}]},
    {"scenes": [{"n": 99, "title": "no code", "what": "b", "expect": "c"}]},
    {"namespace": "shop; rm -rf /"},
    {"context": "Bad Context"},
    {"tick_seconds": 0},
])
def test_demo_config_rejects_bad_input(tmp_path, changes):
    with pytest.raises(ValueError):
        DemoConfig.load(_cfg_file(tmp_path, **changes))


# ============================================================== incident rail
def _ev(stage, ts, **kw):
    return {"stage": stage, "ts": ts, "incident": "i1", **kw}


INC = _ev("incident", 1, subject="pod:shop/b", detectors=["attack_type_rules"],
          diagnosis={"category": "network_attack", "attack_type": "PortScan"})
GUARDS = _ev("guards", 2, remedy="isolate_pod", verdicts=[{"guard": "blast_radius", "allowed": True, "reason": "ok"}])


def states(rail):
    return [s["state"] for s in rail]


def test_rail_for_a_verified_fix():
    ev = [INC, GUARDS, _ev("approval", 3, approved=True, by="asha"), _ev("execute", 4, dry_run=False, changes=[{}]),
          _ev("verify_immediate", 5, passed=True), _ev("verify_eventual", 6)]
    assert states(incident_rail(ev)) == ["done"] * 6


def test_rail_while_waiting_and_after_rejection():
    assert states(incident_rail([INC, GUARDS], waiting_for_approval=True)) == ["done", "done", "done", "active", "waiting", "waiting"]
    rej = incident_rail([INC, GUARDS, _ev("approval", 3, approved=False, by="asha"), _ev("escalate", 4, reason="no")])
    assert states(rej) == ["done", "done", "done", "failed", "skipped", "skipped"]


def test_rail_for_escalation_block_and_dry_run():
    esc = incident_rail([INC, _ev("escalate", 2, reason="node down")])
    assert states(esc) == ["done", "done", "skipped", "skipped", "skipped", "skipped"]
    assert esc[-1]["detail"] == "sent to a person"
    blocked = incident_rail([INC, _ev("guards", 2, verdicts=[{"guard": "blast_radius", "allowed": False, "reason": "cuts"}])])
    assert states(blocked)[2:] == ["failed", "skipped", "skipped", "skipped"]
    dry = incident_rail([INC, GUARDS, _ev("execute", 3, dry_run=True, changes=[])])
    assert states(dry)[3:5] == ["skipped", "skipped"]
    rolled = incident_rail([INC, GUARDS, _ev("approval", 3, approved=True), _ev("execute", 4, dry_run=False),
                            _ev("rollback", 5, reason="alarms kept firing")])
    assert states(rolled)[-1] == "failed" and "alarms kept firing" in rolled[-1]["detail"]


# ================================================================ cluster view
def test_pods_from_json_reads_status_and_quarantine():
    doc = {"items": [{"metadata": {"name": "batch-0", "labels": {"app": "batch", "kavach.io/quarantine": "true"}},
                      "status": {"phase": "Running", "containerStatuses": [
                          {"ready": True, "restartCount": 2, "state": {"running": {}}}]}},
                     {"metadata": {"name": "leaky-0", "labels": {"app": "leaky"}},
                      "status": {"phase": "Running", "containerStatuses": [
                          {"ready": False, "restartCount": 5, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}}]}
    a, b = pods_from_json(doc)
    assert a == {"name": "batch-0", "app": "batch", "phase": "Running", "ready": "1/1", "restarts": 2, "quarantined": True}
    assert b["phase"] == "CrashLoopBackOff" and b["ready"] == "0/1"


def test_cluster_watch_turns_probe_errors_into_state_and_reports_changes():
    calls = []

    def boom():
        raise OSError("kubectl not found")

    w = ClusterWatch(probe=boom)
    w.on_change = lambda: calls.append(1)
    w.refresh()
    w.refresh()
    assert w.state["reachable"] is False and "kubectl not found" in w.state["detail"]
    assert calls == [1]  # only the first refresh changed anything


# ==================================================================== session
@pytest.fixture
def session(tmp_path):
    cfg = DemoConfig.load()
    watch = ClusterWatch(probe=lambda: {"reachable": True, "detail": "fake", "pods": []})
    watch.refresh()
    s = ConsoleSession(lambda ap, emit: FakeDemo(ap, emit, tmp_path / "runs" / "demo-test"), cfg, cluster=watch,
                       runs_dir=tmp_path / "runs", approval_timeout_s=5)
    yield s
    s.stop()
    s.wait_idle(15)


def test_session_runs_scenes_and_sets_status(session):
    r = session.start([1, 3, 5, 6])
    assert r["ok"], r
    assert session.wait_idle(15)
    st = {x["n"]: x["status"] for x in session.state()["scenes"]}
    assert st[1] == "pass" and st[3] == "error" and st[5] == "fail" and st[6] == "done" and st[2] == "idle"
    kinds = [e["kind"] for e in session.events_since(0)]
    assert "say" in kinds and "error" in kinds and kinds[-1] == "idle"


def test_session_refuses_bad_or_busy_or_unreachable(session):
    assert not session.start([])["ok"]
    assert not session.start(["x"])["ok"]
    assert not session.start([42])["ok"]
    assert session.start([4])["ok"]
    assert wait_for(lambda: session.scene_status[4] == "running")
    assert not session.start([1])["ok"]  # one scene at a time
    session.stop()
    assert session.wait_idle(15)
    assert session.scene_status[4] == "stopped"
    session.cluster.state = {"reachable": False, "detail": "minikube is stopped", "pods": []}
    r = session.start([1])
    assert not r["ok"] and "minikube is stopped" in r["message"]


def test_session_mode_is_the_kill_switch(session):
    assert not session.set_mode("yolo")["ok"]
    assert session.start([1])["ok"] and session.wait_idle(15)
    assert session.set_mode("observe")["ok"]
    assert session.demo.c.mode is Mode.OBSERVE and session.state()["mode"] == "observe"


def test_stop_rejects_an_open_approval_at_once(session):
    assert session.start([2])["ok"]
    assert wait_for(lambda: session.approval.pending is not None)
    session.stop()
    assert session.wait_idle(15)
    assert session.demo.answers == [False]
    assert "stopped the demo" in session.approval.who  # Stop, not the approval timeout
    assert session.approval.cancel("again") is False


def test_session_version_wakes_waiters(session):
    v = session.version
    threading.Timer(0.1, lambda: session.emit("line", "hello")).start()
    assert session.wait_change(v, 5) > v


@pytest.mark.parametrize("bad", ["..", "../runs", "a/b", "", "demo-test/../../x", "C:\\Windows"])
def test_session_evidence_rejects_path_tricks(session, bad):
    assert session.incidents(bad) == []
    assert session.receipt(bad, "x") is None


def test_session_event_buffer_is_bounded(session, monkeypatch):
    import kavach.console.session as mod

    monkeypatch.setattr(mod, "MAX_EVENTS", 10)
    for i in range(25):
        session.emit("line", str(i))
    ev = session.events_since(0)
    assert len(ev) == 10 and ev[-1]["text"] == "24"


# ================================================================ app (routes)
@pytest.fixture
def app(session, users, tmp_path):
    calls = []

    def guard_call(name, args):
        calls.append((name, args))
        if name == "check_action":
            return json.dumps({"decision": "deny", "reasons": ["DENY: deletes a namespace"]})
        return "SAFE: cuts none of the 3 distinct flows"

    a = ConsoleApp(session, guard_call, users, ConsoleAudit(tmp_path / "console_audit.jsonl"),
                   throttle=LoginThrottle(max_failures=3))
    a.calls = calls
    return a


class Client:
    """Calls ConsoleApp.handle like the browser does: cookie + CSRF header."""

    def __init__(self, app, name=None, password=PW):
        self.app, self.cookies, self.csrf = app, {}, ""
        if name:
            status, body, headers = self.post("/api/login", {"name": name, "password": password})
            assert status == 200, body
            self.cookies[COOKIE] = headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
            self.csrf = body["csrf"]

    def get(self, path, **query):
        return self.app.handle("GET", path, {k: str(v) for k, v in query.items()}, {}, self.cookies, {}, "127.0.0.1")[:2]

    def post(self, path, body=None, csrf=True):
        headers = {"x-csrf-token": self.csrf} if csrf else {}
        return self.app.handle("POST", path, {}, body or {}, self.cookies, headers, "127.0.0.1")


def test_everything_needs_a_session(app):
    anon = Client(app)
    assert anon.get("/healthz")[0] == 200
    for path in ("/api/state", "/api/me", "/api/runs", "/api/users"):
        assert anon.get(path)[0] == 401
    assert anon.post("/api/run", {"scenes": [1]})[0] == 401


def test_login_cookie_is_hardened_and_failures_are_throttled(app):
    status, body, headers = Client(app).post("/api/login", {"name": "asha", "password": PW})
    cookie = headers["Set-Cookie"]
    assert status == 200 and "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Secure" not in cookie
    assert body["can"] == {"run": True, "approve": True, "enforce": True, "admin": False}
    bad = Client(app)
    for _ in range(3):
        assert bad.post("/api/login", {"name": "otto", "password": "nope-nope-nope"})[0] == 401
    status, body, _ = bad.post("/api/login", {"name": "otto", "password": PW})
    assert status == 429 and "try again" in body["error"]  # locked, even with the right password
    rows = app.audit.tail()
    assert [r["action"] for r in rows[:2]] == ["login_locked", "login_failed"]


def test_state_changes_need_the_csrf_token(app):
    c = Client(app, "otto")
    status, body, _ = c.post("/api/mode", {"mode": "observe"}, csrf=False)
    assert status == 403 and "reload" in body["error"]
    assert c.post("/api/mode", {"mode": "observe"})[0] == 200


@pytest.mark.parametrize("user,path,body,expected", [
    ("vera", "/api/run", {"scenes": [1]}, 403),
    ("vera", "/api/mode", {"mode": "observe"}, 403),
    ("vera", "/api/check", {"command": "kubectl get pods"}, 200),
    ("otto", "/api/mode", {"mode": "suggest"}, 200),
    ("otto", "/api/mode", {"mode": "enforce"}, 403),
    ("otto", "/api/approval", {"id": "x", "approve": True}, 403),
    ("asha", "/api/mode", {"mode": "enforce"}, 200),
    ("asha", "/api/users", {"action": "add", "name": "zed", "password": PW, "role": "viewer"}, 403),
    ("adam", "/api/users", {"action": "add", "name": "zed", "password": PW, "role": "viewer"}, 200),
])
def test_roles(app, user, path, body, expected):
    assert Client(app, user).post(path, body)[0] == expected


def test_admin_only_views(app):
    assert Client(app, "asha").get("/api/console-audit")[0] == 403
    status, body = Client(app, "adam").get("/api/users")
    assert status == 200 and {u["name"] for u in body["users"]} >= {"asha", "adam"}
    assert all("hash" not in u and "salt" not in u for u in body["users"])


def test_admin_changes_end_the_other_persons_sessions(app):
    otto, adam = Client(app, "otto"), Client(app, "adam")
    assert otto.get("/api/me")[0] == 200
    assert adam.post("/api/users", {"action": "role", "name": "otto", "role": "approver"})[0] == 200
    assert otto.get("/api/me")[0] == 401  # signs in again to get the new rights
    assert adam.post("/api/users", {"action": "remove", "name": "adam"})[1]["error"].startswith("you cannot remove")
    assert adam.post("/api/users", {"action": "disable", "name": "adam"})[1]["error"].startswith("you cannot disable")
    vera = Client(app, "vera")
    adam.post("/api/users", {"action": "disable", "name": "vera"})
    assert vera.get("/api/state")[0] == 401


def test_logout_ends_the_session(app):
    c = Client(app, "vera")
    status, _, headers = c.post("/api/logout")
    assert status == 200 and "Max-Age=0" in headers["Set-Cookie"]
    assert c.get("/api/me")[0] == 401


def test_approval_through_the_app_uses_the_signed_in_name(app, session):
    asha = Client(app, "asha")
    assert asha.post("/api/run", {"scenes": [2]})[1]["ok"]
    assert wait_for(lambda: session.approval.pending is not None)
    pending = asha.get("/api/state")[1]["approval"]
    assert [g["guard"] for g in pending["guards"]] == ["protected_namespace", "blast_radius", "content_guard"]
    assert asha.post("/api/approval", {"id": "stale", "approve": True})[0] == 409
    status, _, _ = asha.post("/api/approval", {"id": pending["id"], "approve": True, "who": "someone else",
                                               "note": "scan confirmed"})
    assert status == 200
    assert session.wait_idle(15)
    st = asha.get("/api/state")[1]
    inc = st["incidents"][0]
    assert inc["outcome"] == "FIXED AND VERIFIED" and [s["state"] for s in inc["rail"]] == ["done"] * 6
    md = asha.get("/api/receipt", run=st["run"], incident=inc["incident"])[1]["markdown"]
    assert "approved by asha (approver) (Kavach console)" in md  # never the 'who' sent by the page
    assert "Note from the approver: scan confirmed" in md
    assert app.audit.tail()[0]["action"] == "approve"


def test_guard_tools(app, session):
    v = Client(app, "vera")
    assert v.post("/api/check", {"command": "kubectl delete ns shop"})[1]["decision"] == "deny"
    assert v.post("/api/check", {"command": "  "})[0] == 400
    assert v.post("/api/whatif", {"policy_yaml": "kind: NetworkPolicy", "minutes": 500})[1]["report"].startswith("SAFE")
    assert app.calls[-1] == ("whatif_networkpolicy", {"policy_yaml": "kind: NetworkPolicy", "minutes": 60})  # clamped
    assert v.post("/api/whatif", {"policy_yaml": "x", "minutes": "many"})[0] == 400
    session.cluster.state = {"reachable": False, "detail": "stopped", "pods": []}
    assert "not reachable" in v.post("/api/whatif", {"policy_yaml": "kind: NetworkPolicy"})[1]["report"]


# =============================================================== HTTP layer
@pytest.fixture
def http(app):
    srv = make_server(app, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", app
    srv.shutdown()
    srv.server_close()


def req(url, body=None, cookie="", csrf="", headers=None, timeout=5):
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    r = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if cookie:
        r.add_header("Cookie", f"{COOKIE}={cookie}")
    if csrf:
        r.add_header("X-CSRF-Token", csrf)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def http_login(base, name="asha"):
    status, headers, body = req(base + "/api/login", {"name": name, "password": PW})
    assert status == 200
    return headers["Set-Cookie"].split(";")[0].split("=", 1)[1], json.loads(body)["csrf"]


def test_http_page_and_security_headers(http):
    base, _ = http
    status, headers, body = req(base + "/")
    assert status == 200 and b'id="login-view"' in body
    csp = headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert headers["X-Frame-Options"] == "DENY" and headers["Referrer-Policy"] == "no-referrer"
    assert b"style=" not in body  # inline styles would be blocked by the CSP


def test_http_static_types(http):
    base, _ = http
    for path, ctype in (("/static/js/app.js", "javascript"), ("/static/style.css", "text/css"),
                        ("/static/fonts/ibm-plex-sans-latin-400-normal.woff2", "font/woff2"),
                        ("/assets/banner.svg", "image/svg+xml")):
        status, headers, _ = req(base + path)
        assert status == 200 and ctype in headers["Content-Type"], path


@pytest.mark.parametrize("path", ["/static/../server.py", "/static/..%2fserver.py", "/assets/../../README.md",
                                  "/static/", "/static/js/../../server.py", "/nope"])
def test_http_blocks_traversal_and_unknown(http, path):
    base, _ = http
    assert req(base + path)[0] == 404


def test_http_host_origin_and_body_checks(http):
    base, _ = http
    cookie, csrf = http_login(base)
    assert req(base + "/api/state", cookie=cookie, headers={"Host": "evil.example:8765"})[0] == 403  # DNS rebinding
    assert req(base + "/api/mode", {"mode": "observe"}, cookie, csrf, headers={"Origin": "http://evil.example"})[0] == 403
    assert req(base + "/api/mode", {"mode": "observe"}, cookie, csrf)[0] == 200
    assert req(base + "/api/run", b"{not json", cookie, csrf)[0] == 400
    assert req(base + "/api/run", b"[1, 2]", cookie, csrf)[0] == 400
    assert req(base + "/api/run", b"x" * (300 * 1024), cookie, csrf)[0] == 413


def test_http_live_stream_pushes_state_and_log(http):
    base, app = http
    assert req(base + "/api/stream")[0] == 401
    cookie, _ = http_login(base)
    r = urllib.request.Request(base + "/api/stream", headers={"Cookie": f"{COOKIE}={cookie}"})
    resp = urllib.request.urlopen(r, timeout=5)
    assert resp.headers["Content-Type"].startswith("text/event-stream")
    first = resp.readline().decode()
    assert first.startswith("event: state")
    assert json.loads(resp.readline().decode()[len("data: "):])["target"]["namespace"]
    app.session.emit("line", "pushed line")
    seen = ""
    end = time.time() + 5
    while "pushed line" not in seen and time.time() < end:
        seen += resp.readline().decode()
    assert "event: log" in seen and "pushed line" in seen
    resp.close()


def test_serving_beyond_this_machine_needs_tls(app):
    with pytest.raises(ValueError, match="tls"):
        make_server(app, 0, host="0.0.0.0")


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is needed to make a test certificate")
def test_https_sets_secure_cookie(app, tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    srv = make_server(app, 0, tls_cert=str(cert), tls_key=str(key))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ctx = ssl.create_default_context(cafile=str(cert))
        ctx.check_hostname = False
        r = urllib.request.Request(f"https://127.0.0.1:{srv.server_address[1]}/api/login",
                                   data=json.dumps({"name": "asha", "password": PW}).encode(),
                                   headers={"Content-Type": "application/json", "Host": "localhost"})
        with urllib.request.urlopen(r, context=ctx, timeout=5) as resp:
            assert "Secure" in resp.headers["Set-Cookie"]
            assert "max-age" in resp.headers["Strict-Transport-Security"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_sessions_survive_a_restart_without_storing_the_cookie(tmp_path):
    path = tmp_path / "sessions.json"
    a = Sessions(path=path)
    s = a.create("asha")
    raw = path.read_text()
    assert s.sid not in raw and s.user == "asha"  # only a digest of the session id is on disk
    b = Sessions(path=path)  # the console restarted
    again = b.get(s.sid)
    assert again is not None and again.user == "asha" and again.csrf == s.csrf and again.sid == s.sid
    b.destroy(s.sid)
    assert Sessions(path=path).get(s.sid) is None  # sign-out is saved at once


def test_expired_sessions_are_dropped_on_load(tmp_path):
    path = tmp_path / "sessions.json"
    a = Sessions(idle_s=60, path=path)
    s = a.create("asha", now=time.time() - 3600)
    assert Sessions(idle_s=60, path=path).get(s.sid) is None
