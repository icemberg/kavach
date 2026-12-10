"""One small JSON-over-HTTP helper (stdlib urllib only) for the GitHub, Slack and PagerDuty adapters."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def check_url(url: str, *, secret: bool = False) -> str:
    """Only http(s) URLs with a host may be opened: urllib would also open file: and custom schemes. With
    `secret=True` (the request carries a key or token), plain http is allowed only to this machine."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"not an http(s) URL: {url[:80]!r}")
    if secret and parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS:
        raise ValueError(f"refusing to send a key over plain http to {parts.hostname}: use https")
    return url


class HttpError(RuntimeError):
    """A non-2xx answer or a network failure. `status` is 0 when no answer came back."""

    def __init__(self, status: int, message: str, retry_after: float | None = None):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status
        self.retry_after = retry_after


def request_json(method: str, url: str, body: Mapping[str, Any] | None = None,
                 headers: Mapping[str, str] | None = None, query: Mapping[str, Any] | None = None,
                 timeout: float = 15.0) -> dict[str, Any]:
    """Send `body` as JSON, return the decoded JSON answer ({} for an empty body). Raises HttpError."""
    check_url(url, secret=any(k.lower() in ("authorization", "private-token") for k in (headers or {})))
    if query:
        url = f"{url}?{urllib.parse.urlencode(query)}"
    data = None
    hdrs = {"Accept": "application/json", "User-Agent": "kavach"}
    hdrs.update(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)  # noqa: S310  (checked by check_url above)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  (checked by check_url above)
            raw = resp.read()
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")[:500]
        retry = e.headers.get("Retry-After") if e.headers else None
        try:
            retry_after = float(retry) if retry else None
        except ValueError:
            retry_after = None
        raise HttpError(e.code, text, retry_after) from None
    except (urllib.error.URLError, OSError) as e:
        raise HttpError(0, f"{method} {url} failed: {e}") from None
    if not raw.strip():
        return {}
    try:
        out = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise HttpError(200, f"answer is not JSON: {raw[:200]!r}") from None
    return out if isinstance(out, dict) else {"data": out}
