"""The preview behind a TLS proxy (a Hugging Face Space): one public host name is accepted, others are not,
and the session cookie is marked Secure."""
from __future__ import annotations

import http.client
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = "owner-kavach.hf.space"


def _request(port, method, path, host, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Host": host}
    if body is not None:
        headers.update({"Content-Type": "application/json", "Origin": f"https://{host}"})
    conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
    r = conn.getresponse()
    r.read()
    return r.status, r.getheader("Set-Cookie") or ""


def test_preview_accepts_only_its_public_host_and_marks_the_cookie_secure():
    proc = subprocess.Popen([sys.executable, "-m", "kavach", "preview", "--port", "0", "--no-browser",
                             "--public-host", PUBLIC.upper()],
                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        port, lines, deadline = None, [], time.time() + 60
        while port is None and time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            lines.append(line)
            m = re.search(r"http://127\.0\.0\.1:(\d+)/", line)
            if m and "console" in line.lower():
                port = int(m.group(1))
        assert port, "".join(lines)
        assert any(f"PREVIEW https://{PUBLIC}/" in x for x in lines)
        assert _request(port, "GET", "/healthz", PUBLIC)[0] == 200
        assert _request(port, "GET", "/healthz", "evil.example")[0] == 403
        status, cookie = _request(port, "POST", "/api/login", PUBLIC, {"name": "viewer", "password": "Kavach-preview-2026"})
        assert status == 200
        assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    finally:
        proc.kill()
        proc.wait(timeout=10)
