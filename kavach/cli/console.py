"""Console commands: the web console, its cluster-free preview, and its user accounts."""
from __future__ import annotations

import argparse
import collections

import pandas as pd
import json
import re
import subprocess
import logging
import os
import sys
import socket
import time
from pathlib import Path

from kavach.bootstrap import DATA, ROOT, Settings, build_approval_policy, build_controller, build_registry


DEFAULT_USERS = Path.home() / ".kavach" / "console_users.json"


def cmd_preview(args) -> int:
    """The console without a cluster: stand-in scenes, real Guard tools and recorded runs."""
    from kavach.console.preview import run

    return run(args.port, args.host, args.step, open_browser=not args.no_browser, public_host=args.public_host)


def cmd_ui(args) -> int:
    from kavach.console.server import build_app, make_server, serve
    from kavach.demo import DemoConfig

    config = DemoConfig.load(args.scenes, context=args.context, namespace=args.namespace)
    from kavach.console.oidc import OidcConfig

    try:  # empty values fall back to the KAVACH_OIDC_* environment variables; nothing set = SSO off
        oidc = OidcConfig.from_settings({
            "issuer": args.oidc_issuer, "client_id": args.oidc_client_id, "redirect_uri": args.oidc_redirect_uri,
            "client_secret_env": args.oidc_client_secret_env, "scopes": args.oidc_scopes,
            "role_claim": args.oidc_role_claim, "roles": ",".join(args.oidc_role),
            "default_role": args.oidc_default_role, "username_claim": args.oidc_username_claim,
            "label": args.oidc_label, "ca_file": args.oidc_ca_file})
    except ValueError as e:
        print(f"refusing to start: {e}")
        return 2
    app = build_app(config, args.users, sie_mode=args.sie, approval_timeout_s=args.approval_timeout, oidc=oidc)
    try:
        httpd = make_server(app, args.port, args.host, args.tls_cert, args.tls_key, args.allowed_host,
                            args.insecure_http)
    except ValueError as e:
        print(f"refusing to start: {e}")
        return 2
    serve(httpd, open_browser=not args.no_browser)
    return 0


def cmd_users(args) -> int:
    """Console accounts. Passwords are read without echo (or from stdin with --password-stdin)."""
    import getpass

    from kavach.console.auth import AuthError, UserStore

    store = UserStore(args.file)

    def password() -> str:
        if args.password_stdin:
            return sys.stdin.readline().rstrip("\r\n")  # a pipe from Windows PowerShell ends the line with \r\n
        first = getpass.getpass("New password: ")
        if first != getpass.getpass("Repeat it: "):
            raise AuthError("the two passwords are not the same")
        return first

    try:
        if args.action == "list":
            for u in store.users():
                print(f"{u.name:20s} {u.role:9s} {'disabled' if u.disabled else 'active'}")
            return 0
        if args.action == "add":
            store.add(args.name, password(), args.role)
        elif args.action == "password":
            store.set_password(args.name, password())
        elif args.action == "role":
            store.set_role(args.name, args.role)
        elif args.action in ("disable", "enable"):
            store.set_disabled(args.name, args.action == "disable")
        elif args.action == "remove":
            store.remove(args.name)
    except (AuthError, ValueError) as e:
        print(f"error: {e}")
        return 1
    print(f"ok: {args.action} {args.name or ''} ({store.path})")
    return 0
