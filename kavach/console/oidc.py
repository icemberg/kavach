"""Single sign-on for the Kavach console: OpenID Connect, authorization code flow with PKCE (S256).

    GET /auth/login     the console makes a random state, nonce and PKCE verifier, keeps them on the server
                        for a short time (5 minutes), puts the state in a browser cookie, and sends the
                        browser to the identity provider (IdP)
    GET /auth/callback  the IdP sends the browser back with a code; the console checks that the state is one
                        it issued, not used before, not expired, and the same as this browser's cookie; it
                        exchanges the code (with the PKCE verifier) for an ID token at the token endpoint;
                        it checks the token's signature with the IdP's published keys (JWKS) and its iss,
                        aud, exp, iat and nonce; it maps a claim (for example "groups") to a console role

Only asymmetric signatures are accepted (RS*, PS*, ES*; default RS256 and ES256): never "none" or HS*.
The client secret is read from an environment variable, never from a file. The IdP's address must be
https (plain http only on this machine, for tests).

A person who signs in with SSO gets the same session as a password sign-in (the same cookie, the same
CSRF token, the same idle and absolute timeouts). Their console name is "sso:<name>", so it can never
be the same as a local account (local names cannot contain ':'). Their role comes from the IdP at every
sign-in; it is not stored on disk.

Standard library plus PyJWT (with cryptography) for the ID token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

import jwt
from jwt import PyJWK

from kavach.adapters.httpjson import check_url
from kavach.console.auth import Role

SSO_PREFIX = "sso:"
DEFAULT_SECRET_ENV = "KAVACH_OIDC_CLIENT_SECRET"
DEFAULT_SCOPES = ("openid", "profile", "email")
DEFAULT_ALGORITHMS = ("RS256", "ES256")
ALLOWED_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
MAX_RESPONSE = 1024 * 1024  # bytes read from the IdP for one answer

# fetch(url, data, headers) -> (HTTP status, body). data=None is a GET.
Fetch = Callable[[str, Optional[bytes], Dict[str, str]], Tuple[int, bytes]]


class OidcError(Exception):
    """A refused SSO sign-in. `code` is all the page may show (failed, denied, expired); `detail` is for the
    console audit log only; `user` is the console name when the IdP already told us who it is."""

    def __init__(self, detail: str, code: str = "failed", user: str = "?"):
        super().__init__(detail)
        self.detail, self.code, self.user = detail, code, user


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_secure_url(url: str, what: str) -> None:
    u = urllib.parse.urlparse(str(url or ""))
    if u.scheme == "https" and u.hostname:
        return
    if u.scheme == "http" and u.hostname and _is_loopback(u.hostname):
        return
    raise ValueError(f"{what} must be an https URL (plain http only on this machine): {url!r}")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce_challenge(verifier: str) -> str:
    """RFC 7636 S256: BASE64URL(SHA256(ASCII(verifier)))."""
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def parse_role_map(value: Any) -> dict[str, Role]:
    """{"kavach-admins": "admin"} or the text "kavach-admins=admin,kavach-ops=operator"."""
    if not value:
        return {}
    if isinstance(value, Mapping):
        pairs = list(value.items())
    else:
        pairs = []
        for item in str(value).split(","):
            if not item.strip():
                continue
            if "=" not in item:
                raise ValueError(f"role mapping {item.strip()!r} needs the form <claim value>=<role>")
            k, v = item.rsplit("=", 1)
            pairs.append((k, v))
    out: dict[str, Role] = {}
    for k, v in pairs:
        k = str(k).strip()
        if not k:
            raise ValueError("a role mapping has an empty claim value")
        out[k] = Role.parse(v)
    return out


def parse_default_role(value: Any) -> Role | None:
    """None, "" or "deny" = no role (the sign-in is refused); else a role name."""
    if value is None or str(value).strip().lower() in ("", "deny", "none"):
        return None
    return Role.parse(value)


@dataclass
class OidcConfig:
    issuer: str
    client_id: str
    redirect_uri: str
    client_secret: str = ""  # from the environment (client_secret_env); empty = public client (PKCE only)
    scopes: tuple[str, ...] = DEFAULT_SCOPES
    role_claim: str = "groups"  # a dotted path is followed: "realm_access.roles"
    role_map: dict[str, Role] = field(default_factory=dict)
    default_role: Role | None = None  # None = deny a person whose claim maps to no role
    username_claim: str = "preferred_username"
    algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS
    label: str = "SSO"
    ca_file: str | None = None
    login_ttl_s: float = 300.0  # how long a started sign-in stays valid
    leeway_s: float = 60.0  # clock skew allowed for exp / iat

    def __post_init__(self) -> None:
        self.issuer = str(self.issuer or "").strip()
        self.client_id = str(self.client_id or "").strip()
        self.redirect_uri = str(self.redirect_uri or "").strip()
        require_secure_url(self.issuer, "the OIDC issuer")
        require_secure_url(self.redirect_uri, "the OIDC redirect URI")
        if urllib.parse.urlparse(self.redirect_uri).path != "/auth/callback":
            raise ValueError("the OIDC redirect URI must end in /auth/callback (the console's callback route)")
        if not self.client_id:
            raise ValueError("the OIDC client id is empty")
        scopes = tuple(s for s in (self.scopes.split() if isinstance(self.scopes, str) else self.scopes) if s)
        self.scopes = scopes if "openid" in scopes else ("openid",) + scopes
        algs = tuple(self.algorithms.replace(",", " ").split() if isinstance(self.algorithms, str) else self.algorithms)
        bad = [a for a in algs if a not in ALLOWED_ALGORITHMS]
        if bad or not algs:
            raise ValueError(f"ID token algorithms {bad or '(none)'} are not allowed: use {', '.join(ALLOWED_ALGORITHMS)}")
        self.algorithms = algs
        if not self.role_claim:
            raise ValueError("the OIDC role claim is empty")
        if not self.role_map and self.default_role is None:
            raise ValueError("no OIDC role mapping and no default role: nobody could sign in")

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any] | None = None,
                      env: Mapping[str, str] | None = None) -> OidcConfig | None:
        """From a settings mapping (keys below), with KAVACH_OIDC_* environment variables as fallback.
        None when no issuer is set (SSO off). Keys: issuer, client_id, redirect_uri, client_secret_env,
        scopes, role_claim, roles, default_role, username_claim, algorithms, label, ca_file."""
        s = dict(settings or {})
        env = os.environ if env is None else env

        def pick(key: str, default: Any = None) -> Any:
            v = s.get(key)
            if v in (None, ""):
                v = env.get("KAVACH_OIDC_" + key.upper())
            return default if v in (None, "") else v

        issuer = pick("issuer")
        if not issuer:
            return None
        if s.get("client_secret"):
            raise ValueError("put the OIDC client secret in an environment variable (client_secret_env), "
                             "not in the settings file")
        secret_env = str(s.get("client_secret_env") or DEFAULT_SECRET_ENV)
        return cls(issuer=issuer, client_id=pick("client_id", ""), redirect_uri=pick("redirect_uri", ""),
                   client_secret=env.get(secret_env, ""), scopes=pick("scopes", DEFAULT_SCOPES),
                   role_claim=pick("role_claim", "groups"), role_map=parse_role_map(pick("roles")),
                   default_role=parse_default_role(pick("default_role", "deny")),
                   username_claim=pick("username_claim", "preferred_username"),
                   algorithms=pick("algorithms", DEFAULT_ALGORITHMS), label=str(pick("label", "SSO"))[:40],
                   ca_file=pick("ca_file"))


@dataclass(frozen=True)
class SsoUser:
    """A person signed in through SSO. Looks like auth.User where the console needs it."""
    name: str
    level: Role
    subject: str
    issuer: str
    disabled: bool = False

    @property
    def role(self) -> str:
        return self.level.label


@dataclass
class _Attempt:
    nonce: str
    verifier: str
    created: float


class OidcClient:
    DISCOVERY_TTL_S = 3600.0
    JWKS_TTL_S = 3600.0
    JWKS_MIN_REFRESH_S = 30.0  # an unknown key id refreshes the JWKS at most this often (key rotation)
    MAX_PENDING = 1000  # started sign-ins kept at once; the oldest go first

    def __init__(self, config: OidcConfig, fetch: Fetch | None = None, clock: Callable[[], float] = time.time):
        self.config = config
        self._clock = clock
        self._ctx = ssl.create_default_context(cafile=config.ca_file) if config.ca_file else ssl.create_default_context()
        self._fetch = fetch or self._urllib_fetch
        self._lock = threading.Lock()
        self._pending: OrderedDict[str, _Attempt] = OrderedDict()
        self._meta: dict[str, Any] | None = None
        self._meta_at = 0.0
        self._jwks: list[dict[str, Any]] | None = None
        self._jwks_at = -1e18

    # ------------------------------------------------------------- transport
    def _urllib_fetch(self, url: str, data: bytes | None, headers: dict[str, str]) -> tuple[int, bytes]:
        check_url(url, secret=data is not None)  # the token request carries the client secret
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")  # noqa: S310  (checked above)
        ctx = self._ctx if url.startswith("https:") else None
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:  # noqa: S310  (checked by check_url)
                return r.status, r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            return e.code, e.read(MAX_RESPONSE + 1)
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise OidcError(f"the identity provider does not answer ({url}): {e}") from None

    def _json(self, url: str, data: bytes | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
        status, body = self._fetch(url, data, dict(headers or {}, Accept="application/json"))
        if len(body) > MAX_RESPONSE:
            raise OidcError(f"{url}: the answer is too large")
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            obj = None
        if status != 200:
            err = obj.get("error") if isinstance(obj, dict) else ""
            raise OidcError(f"{url}: HTTP {status} {err}".strip())
        if not isinstance(obj, dict):
            raise OidcError(f"{url}: the answer is not a JSON object")
        return obj

    # -------------------------------------------------------------- metadata
    def metadata(self) -> dict[str, Any]:
        """The IdP's discovery document (cached for an hour)."""
        now = self._clock()
        with self._lock:
            if self._meta is not None and now - self._meta_at < self.DISCOVERY_TTL_S:
                return self._meta
        meta = self._json(self.config.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if meta.get("issuer") != self.config.issuer:
            raise OidcError(f"discovery: the issuer is {meta.get('issuer')!r}, not {self.config.issuer!r}")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            try:
                require_secure_url(meta.get(key), f"discovery {key}")
            except ValueError as e:
                raise OidcError(str(e)) from None
        with self._lock:
            self._meta, self._meta_at = meta, now
        return meta

    def _keys(self, force: bool) -> list[dict[str, Any]] | None:
        """The JWKS keys (cached). force=True refetches, unless that happened in the last 30 s (then None)."""
        now = self._clock()
        with self._lock:
            age = now - self._jwks_at
            if self._jwks is not None and not force and age < self.JWKS_TTL_S:
                return self._jwks
            if force and age < self.JWKS_MIN_REFRESH_S:
                return None
        doc = self._json(self.metadata()["jwks_uri"])
        keys = doc.get("keys")
        if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
            raise OidcError("the JWKS has no list of keys")
        with self._lock:
            self._jwks, self._jwks_at = keys, now
        return keys

    def _key_for(self, kid: str | None, alg: str) -> Any:
        for force in (False, True):
            keys = self._keys(force)
            if keys is None:
                break
            found = []
            for d in keys:
                if kid is not None and d.get("kid") != kid:
                    continue
                if d.get("use") not in (None, "sig") or d.get("alg") not in (None, alg):
                    continue
                try:
                    found.append(PyJWK(d, algorithm=alg).key)  # fails when the key type does not fit alg
                except (jwt.PyJWTError, ValueError, TypeError):
                    continue
            if len(found) == 1:
                return found[0]
            if len(found) > 1:
                raise OidcError("the JWKS has more than one key for this ID token (no key id)")
        raise OidcError(f"no key in the IdP's JWKS fits this ID token (kid {kid!r}, {alg})")

    # ------------------------------------------------------------- the flow
    def begin(self) -> tuple[str, str]:
        """Start a sign-in: (the IdP's URL for the browser, the state). The state also goes in a cookie."""
        meta = self.metadata()
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
        now = self._clock()
        with self._lock:
            for k in [k for k, a in self._pending.items() if now - a.created > self.config.login_ttl_s]:
                del self._pending[k]
            while len(self._pending) >= self.MAX_PENDING:
                self._pending.popitem(last=False)
            self._pending[state] = _Attempt(nonce, verifier, now)
        params = {"response_type": "code", "client_id": self.config.client_id,
                  "redirect_uri": self.config.redirect_uri, "scope": " ".join(self.config.scopes),
                  "state": state, "nonce": nonce, "code_challenge": pkce_challenge(verifier),
                  "code_challenge_method": "S256"}
        endpoint = meta["authorization_endpoint"]
        return endpoint + ("&" if "?" in endpoint else "?") + urllib.parse.urlencode(params), state

    def finish(self, state: str, code: str, browser_state: str, error: str = "") -> SsoUser:
        """Complete a sign-in from the callback's query and this browser's state cookie."""
        with self._lock:
            attempt = self._pending.pop(state, None) if state else None  # one use only
        if attempt is None:
            raise OidcError("the sign-in state is unknown or was used before")
        if not browser_state or not hmac.compare_digest(browser_state.encode(), state.encode()):
            raise OidcError("the sign-in state is not the one this browser started")
        if self._clock() - attempt.created > self.config.login_ttl_s:
            raise OidcError("the sign-in took too long", "expired")
        if error:
            raise OidcError(f"the identity provider answered: {error[:100]}")
        if not code:
            raise OidcError("the callback has no code")
        try:
            tokens = self._exchange(code, attempt.verifier)
            claims = self.validate_id_token(tokens.get("id_token"), attempt.nonce)
        except (ValueError, KeyError, TypeError) as e:  # an odd answer from the IdP: refuse, do not crash
            raise OidcError(f"the identity provider's answer cannot be used: {type(e).__name__}: {e}") from None
        name = self.username(claims)
        return SsoUser(name, self.role_for(claims, name), str(claims["sub"]), str(claims["iss"]))

    def _exchange(self, code: str, verifier: str) -> dict[str, Any]:
        cfg = self.config
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": cfg.redirect_uri,
                "code_verifier": verifier}
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if cfg.client_secret:  # client_secret_basic (RFC 6749 2.3.1: form-encode, then base64)
            pair = f"{urllib.parse.quote_plus(cfg.client_id)}:{urllib.parse.quote_plus(cfg.client_secret)}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode("utf-8")).decode("ascii")
        else:
            form["client_id"] = cfg.client_id
        return self._json(self.metadata()["token_endpoint"], urllib.parse.urlencode(form).encode("ascii"), headers)

    def validate_id_token(self, token: Any, nonce: str) -> dict[str, Any]:
        cfg = self.config
        if not isinstance(token, str) or token.count(".") != 2:
            raise OidcError("the token endpoint sent no ID token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise OidcError(f"the ID token is malformed: {e}") from None
        alg = header.get("alg")
        if alg not in cfg.algorithms:
            raise OidcError(f"the ID token algorithm {alg!r} is not allowed")
        key = self._key_for(header.get("kid"), alg)
        try:
            claims = jwt.decode(token, key, algorithms=[alg], audience=cfg.client_id, issuer=cfg.issuer,
                                leeway=cfg.leeway_s, options={"require": ["iss", "aud", "exp", "iat", "sub"]})
        except jwt.ExpiredSignatureError:
            raise OidcError("the ID token has expired") from None
        except jwt.InvalidAudienceError:
            raise OidcError("the ID token is for another client (aud)") from None
        except jwt.InvalidIssuerError:
            raise OidcError("the ID token is from another issuer (iss)") from None
        except jwt.PyJWTError as e:
            raise OidcError(f"the ID token is not valid: {e}") from None
        aud = claims["aud"]
        if ((isinstance(aud, list) and len(aud) > 1) or "azp" in claims) and claims.get("azp") != cfg.client_id:
            raise OidcError("the ID token was issued to another party (azp)")
        got = claims.get("nonce")
        if not isinstance(got, str) or not hmac.compare_digest(got.encode(), nonce.encode()):
            raise OidcError("the ID token's nonce is not the one this sign-in sent")
        return claims

    # ---------------------------------------------------------------- claims
    def username(self, claims: Mapping[str, Any]) -> str:
        for c in (self.config.username_claim, "preferred_username", "email", "sub"):
            v = claims.get(c)
            if isinstance(v, (str, int)) and str(v).strip():
                clean = "".join(ch for ch in str(v).strip() if ch.isprintable() and ch not in "<>\"'`")
                if clean:
                    return SSO_PREFIX + clean[:64]
        raise OidcError("the ID token names nobody")

    def claim_values(self, claims: Mapping[str, Any]) -> list[str]:
        v: Any = claims
        for part in self.config.role_claim.split("."):
            v = v.get(part) if isinstance(v, Mapping) else None
        if isinstance(v, (str, int)):
            return [str(v)]
        if isinstance(v, (list, tuple)):
            return [str(x) for x in v if isinstance(x, (str, int))]
        return []

    def role_for(self, claims: Mapping[str, Any], name: str = "?") -> Role:
        """The highest role any claim value maps to; else the default role; else the sign-in is refused."""
        mapped = [self.config.role_map[x] for x in self.claim_values(claims) if x in self.config.role_map]
        if mapped:
            return max(mapped)
        if self.config.default_role is not None:
            return self.config.default_role
        raise OidcError(f"no console role for this account ({self.config.role_claim} maps to none)", "denied", name)
