"""Single sign-on for the console (OpenID Connect, code flow with PKCE) against a fake identity provider.

The fake IdP runs in a thread: discovery, a JWKS with a fresh RSA key, an authorize endpoint that signs the
person in at once, and a token endpoint that checks the code, the PKCE verifier and the client secret.
Each test can make the IdP misbehave (another nonce, an expired token, another audience, ...).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from kavach.console.auth import ConsoleAudit, LoginThrottle, Role, UserStore
from kavach.console.fakes import FakeDemo
from kavach.console.oidc import OidcClient, OidcConfig, OidcError, parse_role_map
from kavach.console.server import COOKIE, OIDC_COOKIE, ConsoleApp, make_server
from kavach.console.session import ClusterWatch, ConsoleSession
from kavach.demo import DemoConfig

CLIENT_ID, SECRET = "kavach-console", "s3cret-for-tests"
ROLES = {"kavach-viewers": "viewer", "kavach-ops": "operator", "kavach-approvers": "approver", "kavach-admins": "admin"}
PW = "Steel-and-bronze-7"


# ================================================================== fake IdP
class FakeIdP:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec_key = ec.generate_private_key(ec.SECP256R1())
        self.codes = {}
        self.person = {"sub": "u-123", "preferred_username": "asha", "email": "asha@example.org",
                       "groups": ["kavach-approvers"]}
        self.override = {}  # claims to change in the next ID token
        self.sign_with = None  # (alg, key, kid) to sign the next ID token differently
        self.token_requests = []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def jwks(self):
        rsa_jwk = RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        ec_jwk = ECAlgorithm.to_jwk(self.ec_key.public_key(), as_dict=True)
        enc = dict(rsa_jwk, kid="enc-1", use="enc")  # an encryption key must never verify a signature
        return {"keys": [dict(rsa_jwk, kid="rsa-1", use="sig", alg="RS256"), dict(ec_jwk, kid="ec-1", use="sig"), enc]}

    def id_token(self, nonce):
        now = int(time.time())
        claims = dict(self.person, iss=self.base, aud=CLIENT_ID, iat=now, exp=now + 300, nonce=nonce)
        claims.update(self.override)
        claims = {k: v for k, v in claims.items() if v is not None}
        alg, key, kid = self.sign_with or ("RS256", self.key, "rsa-1")
        if alg == "HS256":  # by hand: PyJWT itself refuses a PEM public key as an HMAC secret
            b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")  # noqa: E731
            signing_input = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode()) + b"." + \
                b64(json.dumps(claims).encode())
            return (signing_input + b"." + b64(hmac.new(key, signing_input, hashlib.sha256).digest())).decode()
        return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})

    def _handler(self):
        idp = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, status, obj):
                body = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = urllib.parse.urlparse(self.path)
                if u.path == "/.well-known/openid-configuration":
                    return self._json(200, {"issuer": idp.base, "authorization_endpoint": idp.base + "/authorize",
                                            "token_endpoint": idp.base + "/token", "jwks_uri": idp.base + "/jwks"})
                if u.path == "/jwks":
                    return self._json(200, idp.jwks())
                if u.path == "/authorize":  # the person is already signed in at the IdP
                    q = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
                    code = "code-" + str(len(idp.codes))
                    idp.codes[code] = q
                    self.send_response(302)
                    self.send_header("Location", q["redirect_uri"] + "?" + urllib.parse.urlencode(
                        {"code": code, "state": q["state"]}))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return None
                return self._json(404, {})

            def do_POST(self):
                form = {k: v[-1] for k, v in urllib.parse.parse_qs(
                    self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                idp.token_requests.append((dict(form), self.headers.get("Authorization")))
                want = "Basic " + base64.b64encode(f"{CLIENT_ID}:{SECRET}".encode()).decode()
                if self.headers.get("Authorization") != want:
                    return self._json(401, {"error": "invalid_client"})
                q = idp.codes.pop(form.get("code"), None)
                if q is None or form.get("redirect_uri") != q["redirect_uri"]:
                    return self._json(400, {"error": "invalid_grant"})
                challenge = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                if q.get("code_challenge_method") != "S256" or challenge.rstrip(b"=").decode() != q["code_challenge"]:
                    return self._json(400, {"error": "invalid_grant", "error_description": "PKCE"})
                return self._json(200, {"access_token": "at", "token_type": "Bearer",
                                        "id_token": idp.id_token(q["nonce"])})

        return H

    def authorize(self, url):
        """What the browser does at the IdP: open the authorize URL, return the callback URL it is sent to."""
        status, headers, _ = fetch(url)
        assert status == 302, status
        return headers["Location"]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url, cookies=None, body=None, headers=None):
    r = urllib.request.Request(url, data=body)
    if cookies:
        r.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with OPENER.open(r, timeout=10) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


# ================================================================== fixtures
@pytest.fixture
def idp():
    i = FakeIdP()
    yield i
    i.close()


@pytest.fixture
def session(tmp_path):
    watch = ClusterWatch(probe=lambda: {"reachable": True, "detail": "fake", "pods": []})
    watch.refresh()
    s = ConsoleSession(lambda ap, emit: FakeDemo(ap, emit, tmp_path / "runs" / "demo-test"), DemoConfig.load(),
                       cluster=watch, runs_dir=tmp_path / "runs", approval_timeout_s=5)
    yield s
    s.stop()
    s.wait_idle(15)


def make_config(idp, port=8765, **changes):
    kw = dict(issuer=idp.base, client_id=CLIENT_ID, client_secret=SECRET,
              redirect_uri=f"http://127.0.0.1:{port}/auth/callback", role_map=parse_role_map(ROLES))
    kw.update(changes)
    return OidcConfig(**kw)


def make_app(session, tmp_path, config, clock=time.time):
    users = UserStore(tmp_path / "users.json")
    users.add("adam", PW, "admin")
    return ConsoleApp(session, lambda name, args: "{}", users, ConsoleAudit(tmp_path / "console_audit.jsonl"),
                      throttle=LoginThrottle(), oidc=OidcClient(config, clock=clock))


@pytest.fixture
def app(session, tmp_path, idp):
    return make_app(session, tmp_path, make_config(idp))


def cookie_value(set_cookie, name):
    for c in set_cookie if isinstance(set_cookie, list) else [set_cookie]:
        if c.startswith(name + "="):
            return c.split(";")[0].split("=", 1)[1]
    return None


def start(app):
    """GET /auth/login through the app: (IdP URL, state cookie value)."""
    status, _, headers = app.handle("GET", "/auth/login", {}, {}, {}, {}, "127.0.0.1")
    assert status == 302
    return headers["Location"], cookie_value(headers["Set-Cookie"], OIDC_COOKIE)


def callback(app, callback_url, browser_state):
    q = {k: v[-1] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(callback_url).query).items()}
    cookies = {OIDC_COOKIE: browser_state} if browser_state else {}
    return app.handle("GET", "/auth/callback", q, {}, cookies, {}, "127.0.0.1")


def sign_in(app, idp):
    url, state = start(app)
    return callback(app, idp.authorize(url), state)


def refused(app, response, code="failed"):
    status, _, headers = response
    assert status == 302 and headers["Location"] == f"/?sso={code}"
    assert cookie_value(headers["Set-Cookie"], COOKIE) is None  # no session
    row = app.audit.tail()[0]
    assert row["action"] == "sso_login_failed"
    return row["reason"]


# ===================================================================== tests
def test_full_flow_over_http_gives_the_same_session_as_a_password_login(session, tmp_path, idp):
    app = make_app(session, tmp_path, make_config(idp))
    srv = make_server(app, 0)
    port = srv.server_address[1]
    app.oidc = OidcClient(make_config(idp, port=port))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    try:
        status, _, body = fetch(base + "/api/login-options")
        assert status == 200 and json.loads(body) == {"password": True, "sso": True, "sso_label": "SSO"}

        status, headers, _ = fetch(base + "/auth/login")
        assert status == 302
        url = headers["Location"]
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        assert url.startswith(idp.base + "/authorize?") and q["code_challenge_method"] == ["S256"]
        assert q["scope"] == ["openid profile email"] and q["client_id"] == [CLIENT_ID] and q["nonce"][0]
        bind = [c for c in headers.get_all("Set-Cookie") if c.startswith(OIDC_COOKIE + "=")][0]
        assert "HttpOnly" in bind and "SameSite=Lax" in bind and "Path=/auth/" in bind and "Max-Age=300" in bind
        state = cookie_value(bind, OIDC_COOKIE)
        assert q["state"] == [state]

        back = idp.authorize(url)
        assert back.startswith(base + "/auth/callback?")
        status, headers, _ = fetch(back, cookies={OIDC_COOKIE: state})
        assert status == 302 and headers["Location"] == "/"
        cookies = headers.get_all("Set-Cookie")
        sso_cookie = [c for c in cookies if c.startswith(COOKIE + "=")][0]
        assert any(c.startswith(OIDC_COOKIE + "=;") and "Max-Age=0" in c for c in cookies)  # binding cleared
        form, auth = idp.token_requests[-1]
        assert auth.startswith("Basic ") and "client_secret" not in form and form["code_verifier"]

        status, headers, _ = fetch(base + "/api/login", body=json.dumps({"name": "adam", "password": PW}).encode(),
                                   headers={"Content-Type": "application/json"})
        pw_cookie = headers["Set-Cookie"]
        strip = lambda c: [p for p in c.split("; ")[1:]]  # noqa: E731 - every attribute but the value
        assert strip(sso_cookie) == strip(pw_cookie) == ["Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=28800"]

        sid = cookie_value(sso_cookie, COOKIE)
        status, _, body = fetch(base + "/api/me", cookies={COOKIE: sid})
        me = json.loads(body)
        assert status == 200 and me["name"] == "sso:asha" and me["role"] == "approver"
        assert me["can"] == {"run": True, "approve": True, "enforce": True, "admin": False}
        row = app.audit.tail()[1]  # [0] is the password login above
        assert row["action"] == "login" and row["user"] == "sso:asha" and row["via"] == "sso"
        assert row["role"] == "approver" and row["subject"] == "u-123" and row["issuer"] == idp.base

        status, _, body = fetch(base + "/api/mode", cookies={COOKIE: sid}, body=json.dumps({"mode": "enforce"}).encode(),
                                headers={"Content-Type": "application/json", "X-CSRF-Token": me["csrf"]})
        assert status == 200 and json.loads(body)["ok"]
        status, _, _ = fetch(base + "/api/logout", cookies={COOKIE: sid}, body=b"{}",
                             headers={"Content-Type": "application/json", "X-CSRF-Token": me["csrf"]})
        assert status == 200 and fetch(base + "/api/me", cookies={COOKIE: sid})[0] == 401
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("groups,role", [
    (["kavach-viewers"], "viewer"), (["kavach-ops"], "operator"), (["kavach-ops", "kavach-admins", "other"], "admin"),
    ("kavach-approvers", "approver"),  # a single string, not a list
])
def test_role_mapping_takes_the_highest_mapped_role(app, idp, groups, role):
    idp.person["groups"] = groups
    status, _, headers = sign_in(app, idp)
    assert status == 302 and headers["Location"] == "/"
    sid = cookie_value(headers["Set-Cookie"], COOKIE)
    status, me, _ = app.handle("GET", "/api/me", {}, {}, {COOKIE: sid}, {}, "127.0.0.1")
    assert status == 200 and me["role"] == role


def test_unknown_group_is_denied_or_gets_the_default_role(session, tmp_path, idp, app):
    idp.person["groups"] = ["somebody-else"]
    reason = refused(app, sign_in(app, idp), "denied")
    assert "no console role" in reason and app.audit.tail()[0]["user"] == "sso:asha"
    idp.person.pop("groups")
    refused(app, sign_in(app, idp), "denied")

    viewer_app = make_app(session, tmp_path / "2", make_config(idp, default_role=Role.VIEWER))
    status, _, headers = sign_in(viewer_app, idp)
    sid = cookie_value(headers["Set-Cookie"], COOKIE)
    assert viewer_app.handle("GET", "/api/me", {}, {}, {COOKIE: sid}, {}, "")[1]["role"] == "viewer"


def test_dotted_role_claim_and_username_claim(session, tmp_path, idp):
    idp.person.update({"realm_access": {"roles": ["kavach-ops"]}, "email": "ravi@example.org"})
    app = make_app(session, tmp_path, make_config(idp, role_claim="realm_access.roles", username_claim="email"))
    sid = cookie_value(sign_in(app, idp)[2]["Set-Cookie"], COOKIE)
    me = app.handle("GET", "/api/me", {}, {}, {COOKIE: sid}, {}, "")[1]
    assert me["name"] == "sso:ravi@example.org" and me["role"] == "operator"


def test_wrong_state_is_refused(app, idp):
    url, state = start(app)
    back = idp.authorize(url)
    forged = back.replace(f"state={state}", "state=made-up")
    assert "made-up" in forged
    assert "unknown" in refused(app, callback(app, forged, "made-up"))
    # the right state but another browser (login CSRF: an attacker's code sent to a victim)
    assert "not the one this browser started" in refused(app, callback(app, back, "another-browsers-state"))
    url, _ = start(app)
    assert "not the one this browser started" in refused(app, callback(app, idp.authorize(url), None))  # no cookie
    # a state works once only, even with the right cookie
    url, state = start(app)
    back = idp.authorize(url)
    assert callback(app, back, state)[2]["Location"] == "/"
    assert "used before" in refused(app, callback(app, back, state))


def test_wrong_nonce_is_refused(app, idp):
    idp.override = {"nonce": "an-old-nonce"}
    assert "nonce" in refused(app, sign_in(app, idp))
    idp.override = {"nonce": None}
    assert "nonce" in refused(app, sign_in(app, idp))


def test_expired_token_is_refused(app, idp):
    now = int(time.time())
    idp.override = {"iat": now - 900, "exp": now - 600}
    assert "expired" in refused(app, sign_in(app, idp))


def test_wrong_audience_and_issuer_are_refused(app, idp):
    idp.override = {"aud": "another-client"}
    assert "another client" in refused(app, sign_in(app, idp))
    idp.override = {"aud": [CLIENT_ID, "another-client"]}  # several audiences need azp = this client
    assert "azp" in refused(app, sign_in(app, idp))
    idp.override = {"aud": [CLIENT_ID, "another-client"], "azp": CLIENT_ID}
    assert sign_in(app, idp)[2]["Location"] == "/"
    idp.override = {"iss": "https://evil.example"}
    assert "issuer" in refused(app, sign_in(app, idp))


def test_bad_signatures_are_refused(app, idp):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp.sign_with = ("RS256", other, "rsa-1")  # right key id, wrong key
    assert "not valid" in refused(app, sign_in(app, idp))
    pem = idp.key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    idp.sign_with = ("HS256", pem, "rsa-1")  # algorithm confusion: HMAC "signed" with the public key
    assert "not allowed" in refused(app, sign_in(app, idp))
    idp.sign_with = ("RS256", idp.key, "enc-1")  # a key published for encryption only
    assert "no key" in refused(app, sign_in(app, idp))
    idp.sign_with = ("ES256", idp.ec_key, "ec-1")  # ES256 with the published EC key works
    assert sign_in(app, idp)[2]["Location"] == "/"


def test_unsigned_token_is_refused(app, idp):
    oidc = app.oidc
    now = int(time.time())
    token = jwt.encode({"iss": idp.base, "aud": CLIENT_ID, "sub": "x", "iat": now, "exp": now + 60, "nonce": "n"},
                       None, algorithm="none")
    with pytest.raises(OidcError, match="not allowed"):
        oidc.validate_id_token(token, "n")


def test_a_slow_sign_in_expires(session, tmp_path, idp):
    t = [1000.0]
    app = make_app(session, tmp_path, make_config(idp), clock=lambda: t[0])
    url, state = start(app)
    back = idp.authorize(url)
    t[0] += 301
    refused(app, callback(app, back, state), "expired")


def test_idp_error_and_missing_config(app, idp, session, tmp_path):
    url, state = start(app)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    back = f"http://127.0.0.1:8765/auth/callback?error=access_denied&state={q['state'][0]}"
    assert "access_denied" in refused(app, callback(app, back, state))
    plain = ConsoleApp(session, lambda n, a: "{}", UserStore(tmp_path / "u.json"), ConsoleAudit(tmp_path / "a.jsonl"))
    assert plain.handle("GET", "/auth/login", {}, {}, {}, {}, "")[0] == 404
    assert plain.handle("GET", "/api/login-options", {}, {}, {}, {}, "")[1]["sso"] is False


def test_idp_down_sends_the_browser_back_with_a_message(session, tmp_path):
    cfg = OidcConfig(issuer="http://127.0.0.1:9/", client_id=CLIENT_ID, redirect_uri="http://127.0.0.1:1/auth/callback",
                     role_map={"g": Role.VIEWER})
    app = make_app(session, tmp_path, cfg)
    status, _, headers = app.handle("GET", "/auth/login", {}, {}, {}, {}, "127.0.0.1")
    assert status == 302 and headers["Location"] == "/?sso=failed"
    assert "does not answer" in app.audit.tail()[0]["reason"]


def test_sso_session_ends_when_the_console_restarts(app, idp, session, tmp_path):
    sid = cookie_value(sign_in(app, idp)[2]["Set-Cookie"], COOKIE)
    again = ConsoleApp(session, lambda n, a: "{}", app.users, app.audit, sessions=app.sessions, oidc=app.oidc)
    assert again.handle("GET", "/api/me", {}, {}, {COOKIE: sid}, {}, "")[0] == 401  # the role is not on disk


@pytest.mark.parametrize("changes,why", [
    ({"issuer": "http://idp.example.org"}, "https"),
    ({"redirect_uri": "http://console.example.org/auth/callback"}, "https"),
    ({"redirect_uri": "https://console.example.org/elsewhere"}, "/auth/callback"),
    ({"algorithms": ("HS256",)}, "not allowed"),
    ({"algorithms": ("none",)}, "not allowed"),
    ({"role_map": {}, "default_role": None}, "nobody could sign in"),
    ({"client_id": ""}, "client id"),
])
def test_config_rules(changes, why):
    kw = dict(issuer="https://idp.example.org", client_id=CLIENT_ID,
              redirect_uri="https://console.example.org/auth/callback", role_map={"g": Role.VIEWER})
    kw.update(changes)
    with pytest.raises(ValueError, match=why):
        OidcConfig(**kw)


def test_config_from_settings_and_environment():
    env = {"KAVACH_OIDC_ISSUER": "https://idp.example.org/realms/k", "KAVACH_OIDC_CLIENT_ID": "kc",
           "KAVACH_OIDC_REDIRECT_URI": "https://kavach.example.org/auth/callback",
           "KAVACH_OIDC_ROLES": "ops=operator, admins=admin", "KAVACH_OIDC_CLIENT_SECRET": "from-env"}
    cfg = OidcConfig.from_settings({"scopes": "profile groups", "label": "Acme SSO"}, env)
    assert cfg.client_secret == "from-env" and cfg.scopes == ("openid", "profile", "groups")
    assert cfg.role_map == {"ops": Role.OPERATOR, "admins": Role.ADMIN} and cfg.default_role is None
    assert cfg.label == "Acme SSO" and cfg.algorithms == ("RS256", "ES256")
    assert OidcConfig.from_settings({}, {}) is None  # no issuer: SSO is off
    with pytest.raises(ValueError, match="environment variable"):
        OidcConfig.from_settings({"client_secret": "in-a-file"}, env)
    with pytest.raises(ValueError, match="unknown role"):
        parse_role_map("ops=superuser")
    with pytest.raises(ValueError, match="<claim value>=<role>"):
        parse_role_map("ops")
    assert OidcConfig.from_settings({"default_role": "viewer", "roles": {}}, env).default_role is Role.VIEWER


def test_the_redirect_host_is_an_allowed_host(session, tmp_path, idp):
    app = make_app(session, tmp_path, make_config(idp))
    app.oidc = OidcClient(OidcConfig(issuer=idp.base, client_id=CLIENT_ID,
                                     redirect_uri="https://kavach.example.org/auth/callback", role_map={"g": Role.VIEWER}))
    srv = make_server(app, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        assert fetch(base + "/healthz", headers={"Host": "kavach.example.org"})[0] == 200
        assert fetch(base + "/healthz", headers={"Host": "evil.example.org"})[0] == 403
    finally:
        srv.shutdown()
        srv.server_close()
