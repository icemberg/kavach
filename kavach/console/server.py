"""Kavach console: a web interface to run the demo, approve fixes and read the proof.

    python -m kavach users add asha --role approver      # once: create accounts
    python -m kavach ui                                  # http://127.0.0.1:8765
    python -m kavach ui --host 0.0.0.0 --tls-cert c.pem --tls-key k.pem   # team use, HTTPS only

Single sign-on (OpenID Connect, kavach/console/oidc.py) is optional: GET /auth/login and GET /auth/callback.

Standard library only (http.server, ssl). Security model:
  * every page except sign-in needs a session (HttpOnly, SameSite=Strict cookie;
    Secure when served over TLS); every state change needs the session's CSRF token;
  * roles decide what a person may do (viewer < operator < approver < admin);
    the approver's name in a receipt comes from the signed-in account;
  * listens on 127.0.0.1 unless TLS is configured; the Host header must be one of
    the allowed names (DNS rebinding); a strict Content-Security-Policy;
  * failed sign-ins are throttled; every console action is written to an audit log;
  * an SSO sign-in ends in the same session as a password sign-in; its state is bound to the browser
    by a short-lived cookie (Path=/auth/, SameSite=Lax), and the role comes from the IdP's claim.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import mimetypes
import ssl
import threading
import time
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from kavach.console.auth import (
    AuthError, ConsoleAudit, LoginThrottle, Role, Session, Sessions, UserStore,
)
from kavach.console.oidc import SSO_PREFIX, OidcClient, OidcConfig, OidcError, SsoUser
from kavach.demo import ROOT

VERSION = "2.0.0"
STATIC = Path(__file__).resolve().parent / "static"
ASSETS = ROOT / "docs" / "assets"
MAX_BODY = 256 * 1024
DRAIN_LIMIT = 4 * MAX_BODY  # an error answer reads and drops a body up to this size
COOKIE = "kavach_session"
OIDC_COOKIE = "kavach_oidc"  # binds a started SSO sign-in to the browser that started it
# Only the console's own files run; no inline script, no other origin.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

# minimum role per action (GET routes need VIEWER)
POST_ROLES = {"/api/run": Role.OPERATOR, "/api/stop": Role.OPERATOR, "/api/mode": Role.OPERATOR,
              "/api/approval": Role.APPROVER, "/api/check": Role.VIEWER, "/api/whatif": Role.VIEWER,
              "/api/users": Role.ADMIN, "/api/logout": Role.VIEWER}
ADMIN_GETS = {"/api/users", "/api/console-audit"}

Response = Tuple[int, Any, Dict[str, str]]


def _resp(status: int, obj: Any, headers: Optional[Dict[str, str]] = None) -> Response:
    return status, obj, headers or {}


class ConsoleApp:
    """All routes and rules, apart from the HTTP transport, so tests can call `handle` directly."""

    def __init__(self, session, guard_call: Callable[[str, Dict[str, Any]], str], users: UserStore,
                 audit: ConsoleAudit, sessions: Optional[Sessions] = None, throttle: Optional[LoginThrottle] = None,
                 secure_cookie: bool = False, oidc: Optional[OidcClient] = None):
        self.session = session
        self.guard_call = guard_call
        self.users = users
        self.audit = audit
        self.sessions = sessions or Sessions()
        self.throttle = throttle or LoginThrottle()
        self.secure_cookie = secure_cookie
        self.oidc = oidc
        self._sso: Dict[str, Tuple[SsoUser, float]] = {}  # sha256(session id) -> (person, signed in at); memory only
        self._sso_lock = threading.Lock()
        self.started = time.time()

    # ------------------------------------------------------------ identity
    def authenticate(self, cookies: Dict[str, str]) -> Tuple[Optional[Session], Optional[Any]]:
        s = self.sessions.get(cookies.get(COOKIE, ""))
        if s is None:
            return None, None
        u = self._sso_user(s.sid) if s.user.startswith(SSO_PREFIX) else self.users.get(s.user)
        if u is None or u.disabled:
            self.sessions.destroy(s.sid)
            return None, None
        return s, u

    @staticmethod
    def _sid_key(sid: str) -> str:
        return hashlib.sha256(sid.encode("utf-8")).hexdigest()

    def _sso_user(self, sid: str) -> Optional[SsoUser]:
        with self._sso_lock:
            rec = self._sso.get(self._sid_key(sid))
        return rec[0] if rec else None  # after a console restart: none, so the person signs in again

    def _cookie(self, value: str, max_age: Optional[int]) -> str:
        parts = [f"{COOKIE}={value}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        if self.secure_cookie:
            parts.append("Secure")
        return "; ".join(parts)

    def _oidc_cookie(self, value: str, max_age: int) -> str:
        # Lax, not Strict: the IdP sends the browser back with a cross-site redirect, and the cookie must come along.
        parts = [f"{OIDC_COOKIE}={value}", "Path=/auth/", "HttpOnly", "SameSite=Lax", f"Max-Age={max_age}"]
        if self.secure_cookie:
            parts.append("Secure")
        return "; ".join(parts)

    def me(self, s: Session, u) -> Dict[str, Any]:
        lvl = u.level
        return {"name": u.name, "role": u.role, "csrf": s.csrf,
                "can": {"run": lvl >= Role.OPERATOR, "approve": lvl >= Role.APPROVER,
                        "enforce": lvl >= Role.APPROVER, "admin": lvl >= Role.ADMIN},
                "idle_timeout_s": self.sessions.idle_s}

    # -------------------------------------------------------------- routes
    def handle(self, method: str, path: str, query: Dict[str, str], body: Dict[str, Any],
               cookies: Dict[str, str], headers: Dict[str, str], client: str = "") -> Response:
        if method == "GET" and path == "/healthz":
            return _resp(200, {"ok": True, "version": VERSION, "uptime_s": round(time.time() - self.started)})
        if method == "POST" and path == "/api/login":
            return self.login(body, client)
        if method == "GET" and path == "/api/login-options":
            return _resp(200, {"password": True, "sso": self.oidc is not None,
                               "sso_label": self.oidc.config.label if self.oidc else ""})
        if method == "GET" and path == "/auth/login":
            return self.sso_begin(client)
        if method == "GET" and path == "/auth/callback":
            return self.sso_finish(query, cookies, client)
        s, u = self.authenticate(cookies)
        if s is None:
            return _resp(401, {"error": "sign in to use the console"})
        if method == "GET":
            if path == "/api/me":
                return _resp(200, self.me(s, u))
            if path in ADMIN_GETS and u.level < Role.ADMIN:
                return self._forbidden(Role.ADMIN)
            return self.get(path, query)
        need = POST_ROLES.get(path)
        if need is None:
            return _resp(404, {"error": "not found"})
        if headers.get("x-csrf-token", "") != s.csrf:
            return _resp(403, {"error": "the page is out of date: reload it and try again"})
        if u.level < need:
            return self._forbidden(need)
        return self.post(path, body, s, u)

    @staticmethod
    def _forbidden(need: Role) -> Response:
        return _resp(403, {"error": f"this needs the {need.label} role or higher"})

    def login(self, body: Dict[str, Any], client: str) -> Response:
        name = str(body.get("name", "")).strip().lower()[:64]
        password = str(body.get("password", ""))
        keys = (f"user:{name}", f"ip:{client}")
        wait = self.throttle.locked(keys)
        if wait > 0:
            self.audit.record(name or "?", "login_locked", client=client)
            return _resp(429, {"error": f"too many failed sign-ins: try again in {int(wait) + 1} s"})
        user = self.users.verify(name, password) if name and password else None
        if user is None:
            self.throttle.failed(keys)
            self.audit.record(name or "?", "login_failed", client=client)
            return _resp(401, {"error": "the name or password is not correct"})
        self.throttle.succeeded(keys)
        s = self.sessions.create(user.name)
        self.audit.record(user.name, "login", client=client)
        return _resp(200, self.me(s, user), {"Set-Cookie": self._cookie(s.sid, int(self.sessions.absolute_s))})

    # ------------------------------------------------------------- single sign-on
    def sso_begin(self, client: str) -> Response:
        if self.oidc is None:
            return _resp(404, {"error": "single sign-on is not set up"})
        try:
            url, state = self.oidc.begin()
        except OidcError as e:
            self.audit.record("?", "sso_login_failed", client=client, reason=e.detail)
            return _resp(302, {"location": "/?sso=failed"}, {"Location": "/?sso=failed"})
        return _resp(302, {"location": url}, {"Location": url,
                                              "Set-Cookie": self._oidc_cookie(state, int(self.oidc.config.login_ttl_s))})

    def sso_finish(self, query: Dict[str, str], cookies: Dict[str, str], client: str) -> Response:
        if self.oidc is None:
            return _resp(404, {"error": "single sign-on is not set up"})
        clear = self._oidc_cookie("", 0)
        try:
            person = self.oidc.finish(query.get("state", ""), query.get("code", ""), cookies.get(OIDC_COOKIE, ""),
                                      query.get("error", ""))
        except OidcError as e:
            self.audit.record(e.user, "sso_login_failed", client=client, reason=e.detail)
            where = f"/?sso={e.code}"
            return _resp(302, {"location": where}, {"Location": where, "Set-Cookie": clear})
        s = self.sessions.create(person.name)
        now = time.time()
        with self._sso_lock:
            for k in [k for k, (_, t) in self._sso.items() if now - t > self.sessions.absolute_s]:
                del self._sso[k]
            self._sso[self._sid_key(s.sid)] = (person, now)
        self.audit.record(person.name, "login", client=client, via="sso", role=person.role, subject=person.subject,
                          issuer=person.issuer)
        return _resp(302, {"location": "/"}, {"Location": "/", "Set-Cookie": [
            self._cookie(s.sid, int(self.sessions.absolute_s)), clear]})

    def get(self, path: str, query: Dict[str, str]) -> Response:
        s = self.session
        if path == "/api/state":
            return _resp(200, s.state())
        if path == "/api/events":
            try:
                since = int(query.get("since", "0") or 0)
            except ValueError:
                return _resp(400, {"error": "since must be a number"})
            return _resp(200, {"events": s.events_since(since)})
        if path == "/api/runs":
            return _resp(200, {"runs": s.runs()})
        if path == "/api/incidents":
            return _resp(200, {"incidents": s.incidents(query.get("run", ""))})
        if path == "/api/receipt":
            md = s.receipt(query.get("run", ""), query.get("incident", ""))
            return _resp(200, {"markdown": md}) if md else _resp(404, {"error": "no such receipt"})
        if path == "/api/selftest":
            return _resp(200, s.selftest())
        if path == "/api/users":
            return _resp(200, {"users": [x.public() for x in self.users.users()]})
        if path == "/api/console-audit":
            return _resp(200, {"rows": self.audit.tail(300)})
        return _resp(404, {"error": "not found"})

    def post(self, path: str, body: Dict[str, Any], sess: Session, u) -> Response:
        s = self.session
        if path == "/api/logout":
            self.sessions.destroy(sess.sid)
            with self._sso_lock:
                self._sso.pop(self._sid_key(sess.sid), None)
            self.audit.record(u.name, "logout")
            return _resp(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
        if path == "/api/run":
            r = s.start(body.get("scenes") or [])
            self.audit.record(u.name, "run", scenes=body.get("scenes"), ok=r["ok"])
            return _resp(200, r)
        if path == "/api/stop":
            self.audit.record(u.name, "stop")
            return _resp(200, s.stop())
        if path == "/api/mode":
            mode = str(body.get("mode", ""))
            if mode == "enforce" and u.level < Role.APPROVER:
                return self._forbidden(Role.APPROVER)
            r = s.set_mode(mode)
            self.audit.record(u.name, "mode", mode=mode, ok=r["ok"])
            return _resp(200, r)
        if path == "/api/approval":
            approve = bool(body.get("approve"))
            pending = s.approval.pending or {}
            ok = s.approval.answer(str(body.get("id", "")), approve, f"{u.name} ({u.role})",
                                   str(body.get("note", "")))
            if not ok:
                return _resp(409, {"ok": False, "message": "this request is no longer open"})
            self.audit.record(u.name, "approve" if approve else "reject", remedy=pending.get("remedy"),
                              subject=pending.get("subject"), incident=pending.get("incident"),
                              note=str(body.get("note", ""))[:300])
            return _resp(200, {"ok": True})
        if path == "/api/check":
            cmd = str(body.get("command", "")).strip()
            if not cmd:
                return _resp(400, {"error": "type a kubectl command"})
            return _resp(200, json.loads(self.guard_call("check_action", {"command": cmd,
                                                                          "manifest": str(body.get("manifest", ""))})))
        if path == "/api/whatif":
            text = str(body.get("policy_yaml", "")).strip()
            if not text:
                return _resp(400, {"error": "paste a NetworkPolicy"})
            if s.cluster.state.get("reachable") is False:
                return _resp(200, {"report": "The cluster is not reachable, so there is no live traffic to replay. "
                                             "Start it with `minikube start -p kavach`."})
            try:
                minutes = max(1, min(60, int(body.get("minutes", 10))))
            except (TypeError, ValueError):
                return _resp(400, {"error": "minutes must be a number"})
            return _resp(200, {"report": self.guard_call("whatif_networkpolicy",
                                                         {"policy_yaml": text, "minutes": minutes})})
        if path == "/api/users":
            return self.manage_users(body, u)
        return _resp(404, {"error": "not found"})

    def manage_users(self, body: Dict[str, Any], admin) -> Response:
        action, name = str(body.get("action", "")), str(body.get("name", "")).strip().lower()
        try:
            if action == "add":
                self.users.add(name, str(body.get("password", "")), str(body.get("role", "viewer")))
            elif action == "role":
                self.users.set_role(name, str(body.get("role", "")))
                self.sessions.destroy_user(name)  # new rights apply at the next sign-in
            elif action in ("disable", "enable"):
                if name == admin.name and action == "disable":
                    raise AuthError("you cannot disable your own account")
                self.users.set_disabled(name, action == "disable")
                self.sessions.destroy_user(name)
            elif action == "remove":
                if name == admin.name:
                    raise AuthError("you cannot remove your own account")
                self.users.remove(name)
                self.sessions.destroy_user(name)
            elif action == "password":
                self.users.set_password(name, str(body.get("password", "")))
                self.sessions.destroy_user(name)
            else:
                return _resp(400, {"error": f"unknown action {action!r}"})
        except AuthError as e:
            return _resp(400, {"error": str(e)})
        except ValueError as e:
            return _resp(400, {"error": str(e)})
        self.audit.record(admin.name, f"user_{action}", target=name, role=body.get("role"))
        return _resp(200, {"ok": True, "users": [x.public() for x in self.users.users()]})


def _cookies(header: str) -> Dict[str, str]:
    c = SimpleCookie()
    try:
        c.load(header or "")
    except Exception:  # noqa: BLE001 - a broken cookie header means "no session"
        return {}
    return {k: m.value for k, m in c.items()}


def make_handler(app: ConsoleApp, allowed_hosts: Iterable[str]):
    hosts = {h.lower() for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = f"KavachConsole/{VERSION}"
        sys_version = ""

        def log_message(self, fmt, *args):  # quiet: the console has its own audit log
            pass

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host.startswith("["):
                host = host[1:].split("]", 1)[0]
            else:
                host = host.rsplit(":", 1)[0]
            return host in hosts

        def _headers(self) -> Dict[str, str]:
            return {k.lower(): v for k, v in self.headers.items()}

        def _send(self, status: int, body: bytes, ctype: str, extra: Optional[Dict[str, str]] = None,
                  cache: str = "no-store") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            if app.secure_cookie:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in (extra or {}).items():
                for one in (v if isinstance(v, list) else [v]):  # several Set-Cookie headers
                    self.send_header(k, one)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, obj: Any, extra: Optional[Dict[str, str]] = None) -> None:
            self._send(status, json.dumps(obj, default=str).encode("utf-8"), "application/json; charset=utf-8", extra)

        def _file(self, folder: Path, name: str) -> None:
            p = (folder / name).resolve()
            if folder.resolve() not in p.parents or not p.is_file():
                return self._json(404, {"error": "not found"})
            ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
            if p.suffix == ".svg":
                ctype = "image/svg+xml"
            elif p.suffix == ".js":
                ctype = "text/javascript"
            elif p.suffix == ".woff2":
                ctype = "font/woff2"
            cache = "public, max-age=86400" if p.suffix == ".woff2" else "no-cache"
            self._send(200, p.read_bytes(), ctype + ("; charset=utf-8" if ctype.startswith("text/") else ""),
                       cache=cache)

        def do_HEAD(self):  # noqa: N802
            self.do_GET()

        def do_GET(self):  # noqa: N802
            if not self._host_ok():
                return self._json(403, {"error": "this host name is not allowed"})
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                return self._file(STATIC, "index.html")
            if url.path.startswith("/static/"):
                return self._file(STATIC, url.path[len("/static/"):])
            if url.path.startswith("/assets/"):
                return self._file(ASSETS, url.path[len("/assets/"):])
            if url.path == "/api/stream":
                return self._stream()
            if url.path.startswith("/api/") or url.path in ("/healthz", "/auth/login", "/auth/callback"):
                query = {k: v[-1] for k, v in parse_qs(url.query).items()}
                try:
                    status, obj, extra = app.handle("GET", url.path, query, {}, _cookies(self.headers.get("Cookie")),
                                                    self._headers(), self.client_address[0])
                except Exception as e:  # noqa: BLE001
                    status, obj, extra = 500, {"error": f"{type(e).__name__}: {e}"}, {}
                return self._json(status, obj, extra)
            return self._json(404, {"error": "not found"})

        def _stream(self) -> None:
            """Server-Sent Events: a 'state' event whenever anything changes, 'log' events for new
            agent output, and a comment every 15 s so proxies keep the connection open."""
            s, u = app.authenticate(_cookies(self.headers.get("Cookie")))
            if s is None:
                return self._json(401, {"error": "sign in to use the console"})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.close_connection = True
            session = app.session
            try:
                seq = int(self.headers.get("Last-Event-ID") or 0)
            except ValueError:
                seq = 0
            version, last_state, last_beat = -1, None, time.time()
            try:
                while True:
                    if app.sessions.get(s.sid, touch=False) is None:  # signed out or expired
                        self.wfile.write(b"event: signed-out\ndata: {}\n\n")
                        self.wfile.flush()
                        return
                    version = session.wait_change(version, 1.0)
                    out = []
                    events = session.events_since(seq)
                    if events:
                        seq = events[-1]["seq"]
                        out.append(f"id: {seq}\nevent: log\ndata: {json.dumps(events, default=str)}\n\n")
                    st = json.dumps(session.state(), default=str)
                    if st != last_state:
                        last_state = st
                        out.append(f"event: state\ndata: {st}\n\n")
                    if not out and time.time() - last_beat > 15:
                        out.append(": keep-alive\n\n")
                    if out:
                        self.wfile.write("".join(out).encode("utf-8"))
                        self.wfile.flush()
                        last_beat = time.time()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                return

        def _refuse(self, status: int, error: str, length: int) -> None:
            """Answer an error before reading the body. A small unread body is read and dropped,
            so the client is not cut off while it still sends; a big one closes the connection."""
            if 0 < length <= DRAIN_LIMIT:
                self.rfile.read(length)
            elif length > DRAIN_LIMIT:
                self.close_connection = True
            self._json(status, {"error": error})

        def do_POST(self):  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length < 0:
                    raise ValueError
            except ValueError:
                self.close_connection = True
                return self._json(400, {"error": "bad Content-Length"})
            if not self._host_ok():
                return self._refuse(403, "this host name is not allowed", length)
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc.lower() != (self.headers.get("Host") or "").lower():
                return self._refuse(403, "cross-site request refused", length)
            if length > MAX_BODY:
                return self._refuse(413, "request too large", length)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("body must be a JSON object")
            except ValueError as e:
                return self._json(400, {"error": f"bad JSON: {e}"})
            try:
                status, obj, extra = app.handle("POST", urlparse(self.path).path, {}, body,
                                                _cookies(self.headers.get("Cookie")), self._headers(),
                                                self.client_address[0])
            except Exception as e:  # noqa: BLE001
                status, obj, extra = 500, {"error": f"{type(e).__name__}: {e}"}, {}
            return self._json(status, obj, extra)

    return Handler


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _data() -> Path:
    from kavach.bootstrap import DATA  # runs/ here; KAVACH_DATA in a container

    return DATA


def make_server(app: ConsoleApp, port: int = 8765, host: str = "127.0.0.1", tls_cert: Optional[str] = None,
                tls_key: Optional[str] = None, allowed_hosts: Iterable[str] = (),
                insecure_http: bool = False) -> ThreadingHTTPServer:
    """Port 0 picks a free port (tests). A non-loopback address needs TLS (or an explicit insecure_http)."""
    if not _is_loopback(host) and not (tls_cert and tls_key) and not insecure_http:
        raise ValueError("serving beyond this machine needs --tls-cert and --tls-key (passwords and cookies "
                         "must not travel in clear text)")
    names = {"127.0.0.1", "localhost", "::1"} | set(allowed_hosts)
    if app.oidc is not None:  # the IdP sends the browser back to this name
        names.add((urlparse(app.oidc.config.redirect_uri).hostname or "").lower())
    if not _is_loopback(host) and host not in ("0.0.0.0", "::"):
        names.add(host)
    httpd = ThreadingHTTPServer((host, port), make_handler(app, names))
    httpd.daemon_threads = True
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls_cert, tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        app.secure_cookie = True
    return httpd


def build_app(config, users_path: Path, sie_mode: Optional[str] = None, approval_timeout_s: float = 300.0,
              audit_path: Optional[Path] = None, oidc: Optional[OidcConfig] = None) -> ConsoleApp:
    """Composition root for the real console: live cluster, real demo, Kavach Guard tools."""
    from kavach.console.session import ClusterWatch, ConsoleSession
    from kavach.demo import Demo
    from kavach.mcp_server import GuardServer

    users = UserStore(users_path)
    if not users.users() and oidc is None:
        raise SystemExit(f"No console accounts yet. Create the first admin (or set up single sign-on):\n"
                         f"  python -m kavach users --file {users_path} add <name> --role admin")
    watch = ClusterWatch(context=config.context, namespace=config.namespace).start()
    session = ConsoleSession(lambda approval, emit: Demo(approval, emit, sie=sie_mode, config=config), config,
                             cluster=watch, approval_timeout_s=approval_timeout_s)
    return ConsoleApp(session, GuardServer().call, users,
                      ConsoleAudit(audit_path or _data() / "console_audit.jsonl"),
                      sessions=Sessions(path=Path(users_path).parent / "console_sessions.json"),
                      oidc=OidcClient(oidc) if oidc is not None else None)


def serve(httpd: ThreadingHTTPServer, open_browser: bool = True) -> None:
    scheme = "https" if isinstance(httpd.socket, ssl.SSLSocket) else "http"
    host, port = httpd.server_address[:2]
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    url = f"{scheme}://{shown}:{port}/"
    print(f"Kavach console: {url}  (Ctrl+C to stop)", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
