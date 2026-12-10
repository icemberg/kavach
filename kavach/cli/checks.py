"""Change checks: check a manifest before it ships, what changed recently, NetworkPolicy what-if, Ingress to Gateway API migration."""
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


def cmd_check_change(args) -> int:
    """Check manifests before they ship (kavach/change_check.py); exit 1 on a FAIL (a CI step)."""
    import yaml

    from kavach.adapters.k8s_sources import cpu_cores, memory_mib
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.change_check import check, report

    docs = [d for d in yaml.safe_load_all(Path(args.file).read_text(encoding="utf-8")) if d]
    change = [i for d in docs for i in (d.get("items", []) if d.get("kind") == "List" else [d])]
    ns = args.namespace
    for o in change:
        o.setdefault("metadata", {}).setdefault("namespace", ns)
    from kubernetes import client, config

    config.load_kube_config(context=args.context)
    core, cluster = client.CoreV1Api(), KubernetesCluster()
    pods = []
    for p in core.list_namespaced_pod(ns).items:
        owner = (p.metadata.labels or {}).get("app") or ""
        for ref in p.metadata.owner_references or []:
            if ref.kind == "ReplicaSet":
                owner = ref.name.rsplit("-", 1)[0]
        pods.append({"name": p.metadata.name, "owner": owner, "labels": dict(p.metadata.labels or {}), "ready": True,
                     "containers": [{"name": c.name, "ports": [{"name": cp.name, "containerPort": cp.container_port,
                                                                "protocol": cp.protocol} for cp in c.ports or []]}
                                    for c in p.spec.containers]})
    services = [{"name": sv.metadata.name, "selector": dict(sv.spec.selector or {})}
                for sv in core.list_namespaced_service(ns).items]
    used = {}
    try:
        for item in client.CustomObjectsApi().list_namespaced_custom_object("metrics.k8s.io", "v1beta1", ns, "pods")["items"]:
            owner = next((p["owner"] for p in pods if p["name"] == item["metadata"]["name"]), "")
            used[owner] = max(used.get(owner, 0.0), sum(memory_mib(c["usage"]["memory"]) for c in item["containers"]))
    except Exception:  # noqa: BLE001 - no metrics-server: no memory check
        pass
    nodes = core.list_node().items
    alloc = {"cpu": max((cpu_cores(n.status.allocatable.get("cpu")) for n in nodes), default=0),
             "memory_mib": max((memory_mib(n.status.allocatable.get("memory")) for n in nodes), default=0)}
    errors = []
    # the API server's own check, as `kubectl apply` would do it (create or update), without changing anything
    dry = subprocess.run(["kubectl", "--context", args.context, "-n", ns, "apply", "--dry-run=server", "-f", args.file],
                         capture_output=True, text=True, timeout=120)
    for line in dry.stderr.splitlines():
        if line.strip():
            errors.append({"object": "kubectl apply --dry-run=server", "error": line.strip()[:240]})
    result = check(change, {"namespace": ns, "pods": pods, "services": services, "memory_used_mib": used,
                            "node_allocatable": alloc, "dry_run_errors": errors})
    # the spec check (kavach/spec_check.py): the change's workloads against the live nodes and Services
    from kavach.spec_check import check_specs

    ser = client.ApiClient().sanitize_for_serialization
    live_nodes = []
    for n in nodes:
        conds = {c.type: c.status for c in n.status.conditions or []}
        live_nodes.append({"name": n.metadata.name, "labels": dict(n.metadata.labels or {}),
                           "taints": [f"{t.key}{'=' + t.value if t.value else ''}:{t.effect}" for t in n.spec.taints or []],
                           "ready": conds.get("Ready") == "True", "unschedulable": bool(n.spec.unschedulable),
                           "allocatable": dict(n.status.allocatable or {})})
    changed_svcs = {o["metadata"]["name"] for o in change if o.get("kind") == "Service"}
    svcs = [o for o in change if o.get("kind") == "Service"] + [
        ser(sv) for sv in core.list_namespaced_service(ns).items if sv.metadata.name not in changed_svcs]
    workloads = [o for o in change if o.get("kind") in ("Deployment", "StatefulSet", "DaemonSet")]
    if workloads:
        sc = check_specs(workloads, live_nodes, svcs, [{"name": p["name"], "labels": p["labels"], "node": ""} for p in pods])
        for line in sc["problems"]:
            port = re.search(r"Probe \(\w+\) uses port (\d+)", line)
            dup = port and any(f"uses port {port.group(1)}" in f["finding"] for f in result["findings"])
            if line != "no spec problem found" and not dup and not any(line in f["finding"] for f in result["findings"]):
                result["findings"].append({"level": "FAIL", "object": "spec check", "finding": line})
        if any(f["level"] == "FAIL" for f in result["findings"]):
            result["verdict"] = "FAIL"
    print(report(result))
    return 1 if result["verdict"] == "FAIL" else 0


def cmd_changes(args) -> int:
    """What changed in a namespace recently, by whom, with each new revision's pod-template diff (kavach/changes.py),
    and each workload's spec checked against the cluster (kavach/spec_check.py). Read-only."""
    from kavach.adapters.k8s_reader import LiveReader

    r = LiveReader()
    ch = r.recent_changes(args.namespace, args.minutes)
    print(f"changes in {args.namespace}, last {args.minutes} min (newest first):")
    for c in ch["changes"] or []:
        print(f"  {c['minutes_ago']:>6} min ago  {c['object']:<36} {c['by']:<22} {'; '.join(c['fields'][:4])}")
    if not ch["changes"]:
        print("  none")
    sp = r.check_workload_specs(args.namespace)
    print("spec check:")
    for line in sp["problems"]:
        print(f"  {line}")
    return 1 if sp["problems"] != ["no spec problem found"] else 0


def cmd_migrate_ingress(args) -> int:
    """Ingress -> Gateway API HTTPRoutes, with a proof that routing stays the same (kavach/migrate_ingress.py)."""
    import yaml

    from kavach.migrate_ingress import proof, translate

    docs = [d for d in yaml.safe_load_all(Path(args.file).read_text(encoding="utf-8")) if d]
    ings = [i for d in docs for i in (d.get("items", []) if d.get("kind") == "List" else [d]) if i.get("kind") == "Ingress"]
    if not ings:
        print("no Ingress in the file")
        return 2
    requests = None
    if args.requests:  # one "host path" per line, e.g. from the ingress controller's access log
        requests = [tuple(line.split()[:2]) for line in Path(args.requests).read_text(encoding="utf-8").splitlines()
                    if len(line.split()) >= 2]
    routes, flags = translate(ings, args.gateway)
    p = proof(ings, routes, requests)
    Path(args.out).write_text(yaml.safe_dump_all(routes, sort_keys=False), encoding="utf-8")
    Path(args.out).with_suffix(".proof.json").write_text(json.dumps(p, indent=1), encoding="utf-8")
    print(f"{len(routes)} HTTPRoute(s) -> {args.out}; proof -> {Path(args.out).with_suffix('.proof.json')}")
    print(f"routing: {p['verdict']} ({p['same']}/{p['requests']} requests reach the same backend)")
    for d in p["different"][:10]:
        print(f"  {d['host']}{d['path']}: ingress -> {d['ingress']}, gateway -> {d['gateway']}")
    for f in flags:
        print(f"  needs a person: {f}")
    return 0 if not p["different"] else 1


def cmd_whatif(args) -> int:
    """Replay recent real traffic against a NetworkPolicy file before it is applied."""
    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.whatif import load_policies, report, what_if

    policies = load_policies(Path(args.file).read_text(encoding="utf-8"))
    if not policies:
        print("no NetworkPolicy in the file")
        return 2
    ns = sorted({p["metadata"]["namespace"] for p in policies} | set(args.namespaces.split(",")))
    flows = HubbleFlowSource(ns, context=args.context, since=f"{args.minutes}m").poll()
    cut, considered = what_if(KubernetesCluster(), flows, policies)
    print(report(policies, cut, considered, f"{args.minutes} min"))
    return 1 if cut else 0
