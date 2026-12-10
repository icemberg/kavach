"""The Kavach console without a cluster: the scenes are stand-ins (kavach/console/fakes.py); the Guard tools and
the recorded runs in runs/ are real.

    python -m kavach preview                     # http://127.0.0.1:8766, opens a browser
    docker run --rm -p 127.0.0.1:8766:8766 ghcr.io/icemberg/kavach:0.8.1 preview --host 0.0.0.0

It creates throw-away accounts in a temporary folder, one per role, and prints them:
    viewer / operator / approver / admin, all with the password "Kavach-preview-2026"
They exist only in this preview. The live console uses `python -m kavach users`.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

PODS = [{"name": n, "app": n.split("-")[0], "phase": "Running", "ready": "1/1", "restarts": 0, "quarantined": False}
        for n in ("batch-0", "cart-0", "frontend-0", "redis-0")]
ROLES = ("viewer", "operator", "approver", "admin")
PASSWORD = "Kavach-preview-2026"  # preview only: throw-away accounts in a temp folder


def run(port: int = 8766, host: str = "127.0.0.1", step: float = 0.3, approval_timeout: float = 120.0,
        emit_markup: bool = False, open_browser: bool = True, public_host: str = "") -> int:
    """public_host: the name a TLS proxy in front of the container serves (a Hugging Face Space:
    <owner>-<space>.hf.space). The Host check accepts that one name, and the cookie is marked Secure,
    because the browser reaches the proxy over HTTPS."""
    from kavach.console.auth import ConsoleAudit, UserStore
    from kavach.console.fakes import FakeDemo
    from kavach.console.server import ConsoleApp, make_server, serve
    from kavach.console.session import ClusterWatch, ConsoleSession
    from kavach.demo import DemoConfig
    from kavach.mcp_server import GuardServer

    cfg = DemoConfig.load()
    tmp = Path(tempfile.mkdtemp(prefix="kavach-preview-"))
    users = UserStore(tmp / "users.json")
    for role in ROLES:
        users.add(role, PASSWORD, role)
    watch = ClusterWatch(probe=lambda: {"reachable": True, "detail": "preview: stand-in cluster", "pods": PODS})
    watch.refresh()
    session = ConsoleSession(lambda approval, emit: FakeDemo(approval, emit, tmp / "demo-preview", step), cfg,
                             cluster=watch, approval_timeout_s=approval_timeout)
    if emit_markup:
        session.emit("line", '<img src=x onerror="window.__xss=1"><b>not bold</b>')
    app = ConsoleApp(session, GuardServer().call, users, ConsoleAudit(tmp / "console_audit.jsonl"))
    # In a container the console must listen on all interfaces; Docker then publishes the port on the host's
    # 127.0.0.1 only (see the README). Throw-away accounts, so plain HTTP is acceptable here.
    inside_container = host in ("0.0.0.0", "::")  # noqa: S104  (a comparison, not a bind)
    public_host = public_host.strip().lower()
    httpd = make_server(app, port, host, insecure_http=inside_container,
                        allowed_hosts=[public_host] if public_host else ())
    if public_host:
        app.secure_cookie = True
        print(f"PREVIEW https://{public_host}/", flush=True)
    else:
        print(f"PREVIEW http://127.0.0.1:{httpd.server_address[1]}/", flush=True)
    print(f"accounts: {', '.join(ROLES)}; password {PASSWORD}", flush=True)
    serve(httpd, open_browser=open_browser and not inside_container)
    return 0
