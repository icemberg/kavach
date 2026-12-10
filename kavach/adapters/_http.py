"""Small JSON-over-HTTP client for the Prometheus and Loki sources (stdlib urllib only).

* optional bearer token, given directly or read from a file at EACH request (projected
  ServiceAccount tokens rotate);
* optional CA file for a Prometheus/Loki behind TLS with a private CA;
* redirects are refused: urllib would otherwise send the Authorization header to the new host;
* environment proxies are ignored unless `proxies` is given (in a cluster, a proxy is a surprise);
* responses are capped at `max_bytes` (the agent runs with little memory).
Every failure is raised as HttpSourceError, so a caller can let the controller record it.
"""
from __future__ import annotations

import json
import logging
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

log = logging.getLogger(__name__)


class HttpSourceError(RuntimeError):
    """The server could not be reached, refused the request or sent something that is not JSON."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError for the 3xx


class JsonHttpClient:
    def __init__(self, base_url: str, timeout: float = 10.0, bearer_token: str | None = None,
                 bearer_token_file: str | None = None, ca_file: str | None = None,
                 insecure_skip_verify: bool = False, headers: Mapping[str, str] | None = None,
                 max_bytes: int = 32 * 2**20, proxies: dict[str, str] | None = None):
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"base URL must be http(s)://host[:port][/prefix], got {base_url!r}")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.bearer_token, self.bearer_token_file = bearer_token, bearer_token_file
        self.headers = dict(headers or {})
        self.max_bytes = max_bytes
        handlers = [urllib.request.ProxyHandler(proxies or {}), _NoRedirect()]
        if parsed.scheme == "https":
            ctx = ssl.create_default_context(cafile=ca_file)
            if insecure_skip_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)

    def _token(self) -> str | None:
        if self.bearer_token_file:
            with open(self.bearer_token_file, encoding="utf-8") as f:
                return f.read().strip()
        return self.bearer_token

    def get(self, path: str, params: Mapping[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{path}?{urllib.parse.urlencode(params)}"
        return self._send(urllib.request.Request(url, method="GET"))  # noqa: S310  (scheme checked in __init__)

    def post_form(self, path: str, params: Mapping[str, Any]) -> dict[str, Any]:
        body = urllib.parse.urlencode(params).encode()
        req = urllib.request.Request(f"{self.base_url}{path}", data=body, method="POST")  # noqa: S310  (scheme checked in __init__)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        return self._send(req)

    def _send(self, req: urllib.request.Request) -> dict[str, Any]:
        req.add_header("Accept", "application/json")
        for k, v in self.headers.items():
            req.add_header(k, v)
        token = self._token()
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        where = req.full_url.split("?", 1)[0]
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(self.max_bytes + 1)
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                body = json.loads(e.read(65536) or b"{}")
                detail = str(body.get("error") or body.get("message") or "")[:200]
            except Exception:
                log.debug("ignored a failed best-effort step", exc_info=True)
            raise HttpSourceError(f"{where}: HTTP {e.code} {detail}".strip(), e.code) from None
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise HttpSourceError(f"{where}: {type(e).__name__}: {reason}") from None
        if len(data) > self.max_bytes:
            raise HttpSourceError(f"{where}: response larger than {self.max_bytes} bytes")
        try:
            doc = json.loads(data)
        except ValueError:
            raise HttpSourceError(f"{where}: response is not JSON") from None
        if not isinstance(doc, dict):
            raise HttpSourceError(f"{where}: response is not a JSON object")
        return doc
