"""One small JSON-over-HTTP helper (stdlib urllib only) for the GitHub, Slack and PagerDuty adapters."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Mapping, Optional


class HttpError(RuntimeError):
    """A non-2xx answer or a network failure. `status` is 0 when no answer came back."""

    def __init__(self, status: int, message: str, retry_after: Optional[float] = None):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status
        self.retry_after = retry_after


def request_json(method: str, url: str, body: Optional[Mapping[str, Any]] = None,
                 headers: Optional[Mapping[str, str]] = None, query: Optional[Mapping[str, Any]] = None,
                 timeout: float = 15.0) -> Dict[str, Any]:
    """Send `body` as JSON, return the decoded JSON answer ({} for an empty body). Raises HttpError."""
    if query:
        url = f"{url}?{urllib.parse.urlencode(query)}"
    data = None
    hdrs = {"Accept": "application/json", "User-Agent": "kavach"}
    hdrs.update(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (URL comes from config)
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
