"""Command line.

    python -m kavach models
        Load every detector from models/manifest.json and report status + metrics.

    python -m kavach replay [--mode suggest] [--ticks 30] [--seconds-per-tick 60]
        Run the full loop offline on the legacy datasets (NetFlow, pod, resource)
        against an in-memory twin of the cluster. Audit log -> runs/<ts>/audit.jsonl
"""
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


# The commands live in kavach/cli/ by topic; imported here so `python -m kavach` and older imports
# (from kavach.__main__ import ...) keep working.
from kavach.cli.checks import cmd_changes, cmd_check_change, cmd_migrate_ingress, cmd_whatif  # noqa: E402,F401
from kavach.cli.console import DEFAULT_USERS, cmd_preview, cmd_ui, cmd_users  # noqa: E402,F401
from kavach.cli.run import (_network_precision, _scheduled_redteam, _twin_from_flows, cmd_calibrate,  # noqa: E402,F401
                            cmd_live, cmd_models, cmd_replay)
from kavach.cli.safety import cmd_autonomy, cmd_proof, cmd_propose, cmd_receipt, cmd_redteam  # noqa: E402,F401


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["proof"] and argv[1:2] and argv[1] in ("keygen", "sign", "verify", "fingerprint"):
        from kavach.proof_signing import main as signing_main  # kavach proof keygen|sign|verify|fingerprint

        return signing_main(argv[1:])
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="kavach")
    p.add_argument("--config", type=Path, default=None, help="JSON settings file")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("models")
    r = sub.add_parser("replay")
    r.add_argument("--mode", choices=["observe", "suggest", "enforce"], default="suggest")
    r.add_argument("--ticks", type=int, default=20)
    r.add_argument("--seconds-per-tick", type=float, default=60.0)
    r.add_argument("--flows", default="elastic_may2022_data.csv")
    r.add_argument("--rows", type=int, default=200_000, help="rows of the NetFlow CSV to load (0 = all)")
    r.add_argument("--start-at", default=None, help="ISO time to start the replay at")
    r.add_argument("--approve", action="store_true", help="auto-approve MEDIUM/HIGH plans (demo only)")
    lv = sub.add_parser("live")
    lv.add_argument("--context", default="kavach")
    lv.add_argument("--namespaces", default="shop")
    lv.add_argument("--mode", choices=["observe", "suggest", "enforce"], default="suggest")
    lv.add_argument("--ticks", type=int, default=10)
    lv.add_argument("--interval", type=float, default=15.0)
    lv.add_argument("--sie", choices=["local", "serverless"], default=None, help="override config (serverless spends credits)")
    lv.add_argument("--metrics-port", type=int, default=None,
                    help="Prometheus /metrics port (0 = off; default env KAVACH_METRICS_PORT)")
    lv.add_argument("--approve", action="store_true", help="auto-approve MEDIUM/HIGH (demo only)")
    lv.add_argument("--deny-all", action="store_true", help="answer every approval with no")
    lv.add_argument("--calibration", default=None, help="site calibration JSON to apply")
    lv.add_argument("--in-cluster", action="store_true", help="run inside the cluster (ServiceAccount, no kubectl context)")
    cb = sub.add_parser("calibrate")
    cb.add_argument("--context", default="kavach")
    cb.add_argument("--namespaces", default="shop")
    cb.add_argument("--ticks", type=int, default=20)
    cb.add_argument("--interval", type=float, default=15.0)
    cb.add_argument("--out", default=str(ROOT / "models" / "site_calibration.kavach.json"))
    pr = sub.add_parser("propose")
    pr.add_argument("--context", default="kavach")
    pr.add_argument("--namespaces", default="shop")
    pr.add_argument("--interval", type=float, default=10.0)
    pr.add_argument("--sie", choices=["local", "serverless"], default=None)
    pv = sub.add_parser("preview", help="the web console without a cluster (stand-in scenes; nothing to install)")
    pv.add_argument("--port", type=int, default=8766)
    pv.add_argument("--host", default="127.0.0.1", help="0.0.0.0 inside a container (publish it on 127.0.0.1 only)")
    pv.add_argument("--step", type=float, default=0.3, help="seconds per stand-in agent tick")
    pv.add_argument("--no-browser", action="store_true")
    pv.add_argument("--public-host", default="", help="host name served by a TLS proxy in front of the container "
                    "(a Hugging Face Space: $SPACE_HOST); accepted by the Host check, cookie marked Secure")
    pf = sub.add_parser("proof", help="check offline proof bundles of network fixes (folders, or a proofs/ folder)")
    pf.add_argument("bundle", nargs="+")
    pf.add_argument("--pubkey", action="append", default=[], help="trusted Ed25519 public key PEM (repeatable)")
    rc = sub.add_parser("receipt")
    rc.add_argument("audit", help="path to an audit.jsonl")
    rc.add_argument("--incident", default=None)
    rc.add_argument("--out", default=None)
    sub.add_parser("autonomy")
    rt = sub.add_parser("redteam", help="attack Kavach's own guards; a weaker guard revokes autonomy")
    rt.add_argument("--seed", type=int, default=None, help="repeat a run (default: a new seed every hour)")
    rt.add_argument("--per-channel", type=int, default=40)
    rt.add_argument("--sie", choices=["local", "serverless"], default=None)
    rt.add_argument("--accept", action="store_true", help="accept the current classifier rates as the baseline")
    mi = sub.add_parser("migrate-ingress", help="Ingress -> Gateway API HTTPRoutes with a routing proof")
    mi.add_argument("-f", "--file", required=True)
    mi.add_argument("-o", "--out", default="httproutes.yaml")
    mi.add_argument("--gateway", default="kavach-migrated")
    mi.add_argument("--requests", default="", help="file with 'host path' per line (e.g. from an access log)")
    cc = sub.add_parser("check-change", help="check manifests before they ship; exit 1 on a FAIL")
    cc.add_argument("-f", "--file", required=True)
    cc.add_argument("--namespace", default="shop")
    cc.add_argument("--context", default="kavach")
    chg = sub.add_parser("changes", help="what changed recently and which specs are wrong; exit 1 on a spec problem")
    chg.add_argument("-n", "--namespace", default="shop")
    chg.add_argument("--minutes", type=int, default=60)
    wi = sub.add_parser("whatif")
    wi.add_argument("-f", "--file", required=True, help="YAML with one or more NetworkPolicies")
    wi.add_argument("--minutes", type=int, default=10, help="how much recent traffic to replay")
    wi.add_argument("--context", default="kavach")
    wi.add_argument("--namespaces", default="shop", help="extra namespaces whose traffic to include")
    ui = sub.add_parser("ui", help="web console: run the demo and approve fixes in a browser")
    ui.add_argument("--port", type=int, default=8765)
    ui.add_argument("--sie", choices=["local", "serverless"], default=None, help="override config (serverless spends credits)")
    ui.add_argument("--approval-timeout", type=float, default=300.0, help="seconds before an unanswered approval is rejected")
    ui.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    ui.add_argument("--scenes", type=Path, default=None, help="scene catalogue JSON (default deploy/demo/scenes.json)")
    ui.add_argument("--context", default=None, help="override the kubectl context of the scene catalogue")
    ui.add_argument("--namespace", default=None, help="override the demo namespace of the scene catalogue")
    ui.add_argument("--users", type=Path, default=DEFAULT_USERS, help=f"accounts file (default {DEFAULT_USERS})")
    ui.add_argument("--host", default="127.0.0.1", help="address to listen on; beyond this machine needs TLS")
    ui.add_argument("--tls-cert", default=None, help="PEM certificate: serve HTTPS")
    ui.add_argument("--tls-key", default=None, help="PEM private key for --tls-cert")
    ui.add_argument("--allowed-host", action="append", default=[], help="extra Host name the console answers to")
    ui.add_argument("--insecure-http", action="store_true", help="allow plain HTTP beyond this machine (not advised)")
    ui.add_argument("--oidc-issuer", help="single sign-on: the OIDC issuer URL (or env KAVACH_OIDC_ISSUER)")
    ui.add_argument("--oidc-client-id")
    ui.add_argument("--oidc-redirect-uri", help="https://<console>/auth/callback")
    ui.add_argument("--oidc-client-secret-env", default="KAVACH_OIDC_CLIENT_SECRET",
                    help="name of the env variable that holds the client secret")
    ui.add_argument("--oidc-scopes")
    ui.add_argument("--oidc-role-claim", help="claim with the groups, e.g. groups or realm_access.roles")
    ui.add_argument("--oidc-role", action="append", default=[], help="<claim value>=<viewer|operator|approver|admin>")
    ui.add_argument("--oidc-default-role", help="deny (default) or a role")
    ui.add_argument("--oidc-username-claim")
    ui.add_argument("--oidc-label", help="text of the sign-in button")
    ui.add_argument("--oidc-ca-file")
    us = sub.add_parser("users", help="console accounts: list, add, password, role, disable, enable, remove")
    us.add_argument("--file", type=Path, default=DEFAULT_USERS, help=f"accounts file (default {DEFAULT_USERS})")
    us.add_argument("action", choices=["list", "add", "password", "role", "disable", "enable", "remove"])
    us.add_argument("name", nargs="?", default="")
    us.add_argument("--role", default="viewer", help="viewer | operator | approver | admin")
    us.add_argument("--password-stdin", action="store_true", help="read the password from stdin (scripts)")
    args = p.parse_args(argv)
    return {"models": cmd_models, "replay": cmd_replay, "live": cmd_live, "calibrate": cmd_calibrate,
            "propose": cmd_propose, "receipt": cmd_receipt, "autonomy": cmd_autonomy,
            "whatif": cmd_whatif, "check-change": cmd_check_change, "changes": cmd_changes, "migrate-ingress": cmd_migrate_ingress, "ui": cmd_ui, "users": cmd_users, "redteam": cmd_redteam, "proof": cmd_proof, "preview": cmd_preview}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
