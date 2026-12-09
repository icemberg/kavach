"""Check a change BEFORE it ships: most incidents start with a recent change, and Kavach's own demo faults (a Service
selector typo, a probe on a wrong port, a memory limit too low) are all visible in the manifest before it is applied.

`check(change, live)` is pure: `change` is the list of objects to apply, `live` the cluster's current state
(pods with labels and ports, the Services and Deployments, the memory each workload uses now, node allocatable).
Each finding is FAIL (the change breaks something that works now), WARN (risky) or OK. The command
`kavach check-change -f change.yaml` fills `live` from the cluster, adds the API server's dry run and, for
NetworkPolicies, the replay of recent real traffic (`kavach whatif`), and exits 1 on any FAIL: usable as a CI step.
"""
from __future__ import annotations

from typing import Any, Dict, List

from kavach import diagnostics as dg


def _containers(dep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return (((dep.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []


def _template_labels(dep: Dict[str, Any]) -> Dict[str, str]:
    return dict((((dep.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("labels") or {})


def _mib(q) -> float:
    from kavach.adapters.k8s_sources import memory_mib

    return memory_mib(q) if q else 0.0


def _cores(q) -> float:
    from kavach.adapters.k8s_sources import cpu_cores

    return cpu_cores(q) if q else 0.0


def _pods_after(change: List[Dict[str, Any]], live: Dict[str, Any], ns: str) -> List[Dict[str, Any]]:
    """The pods the namespace will have: live pods, with those of a changed Deployment replaced by its new template."""
    changed = {o["metadata"]["name"]: o for o in change if o.get("kind") == "Deployment"
               and o["metadata"].get("namespace", ns) == ns}
    pods = [p for p in live.get("pods", []) if p.get("owner") not in changed]
    for name, dep in changed.items():
        pods.append({"name": f"{name}-<new>", "owner": name, "labels": _template_labels(dep), "ready": True,
                     "containers": [{"name": c.get("name"), "ports": c.get("ports") or []} for c in _containers(dep)]})
    return pods


def check(change: List[Dict[str, Any]], live: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    def add(level, obj, text):
        findings.append({"level": level, "object": obj, "finding": text})

    for o in change:
        kind, name = o.get("kind"), o.get("metadata", {}).get("name")
        ns = o.get("metadata", {}).get("namespace", live.get("namespace", "default"))
        ref = f"{kind}/{ns}/{name}"
        if kind == "Service":
            wiring = dg.service_wiring([{"name": name, "selector": (o.get("spec") or {}).get("selector") or {},
                                         "ports": (o.get("spec") or {}).get("ports") or [], "ready_endpoints": None}],
                                       _pods_after(change, live, ns))
            for p in wiring["problems"]:
                if p != "no wiring problem found":
                    add("FAIL", ref, p.split(": ", 1)[-1])
        if kind == "Deployment":
            cs = _containers(o)
            ports = {(p.get("name"), p.get("containerPort")) for c in cs for p in c.get("ports") or []}
            for c in cs:
                for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
                    pr = c.get(probe) or {}
                    port = (pr.get("httpGet") or pr.get("tcpSocket") or pr.get("grpc") or {}).get("port")
                    if port is not None and ports:
                        ok = any(port == n or port == num for n, num in ports)
                        if not ok:
                            add("FAIL", ref, f"{c.get('name')}: {probe} uses port {port}, which the container does not declare "
                                             f"({sorted(str(num) for _, num in ports)})")
                if str(c.get("image", "")).endswith(":latest") or ":" not in str(c.get("image", "")).split("/")[-1]:
                    add("WARN", ref, f"{c.get('name')}: image {c.get('image')!r} has no fixed tag: a rollback cannot return to it")
                lim = (c.get("resources") or {}).get("limits") or {}
                used = (live.get("memory_used_mib") or {}).get(name)
                if lim.get("memory") and used and _mib(lim["memory"]) < used:
                    add("FAIL", ref, f"{c.get('name')}: memory limit {lim['memory']} is below what it uses now "
                                     f"({used:.0f} MiB): the kernel would kill it (OOM)")
                req = (c.get("resources") or {}).get("requests") or {}
                biggest = live.get("node_allocatable") or {}
                if req.get("cpu") and biggest.get("cpu") and _cores(req["cpu"]) > biggest["cpu"]:
                    add("FAIL", ref, f"{c.get('name')}: requests {req['cpu']} CPU, but the largest node can give "
                                     f"{biggest['cpu']:g}: the pod would never be scheduled")
                if req.get("memory") and biggest.get("memory_mib") and _mib(req["memory"]) > biggest["memory_mib"]:
                    add("FAIL", ref, f"{c.get('name')}: requests {req['memory']} memory, more than any node has: never scheduled")
            # a Service that selects this workload today must still select it after the change
            new_labels = _template_labels(o)
            for svc in live.get("services", []):
                sel = svc.get("selector") or {}
                if not sel:
                    continue
                selects_now = any(p.get("owner") == name and all((p.get("labels") or {}).get(k) == v for k, v in sel.items())
                                  for p in live.get("pods", []))
                if selects_now and not all(new_labels.get(k) == v for k, v in sel.items()):
                    add("FAIL", ref, f"Service {svc['name']} selects {sel} and would lose these pods (new labels {new_labels})")
        if kind == "NetworkPolicy":
            add("WARN", ref, "NetworkPolicy: replay recent traffic against it (kavach whatif) before it is applied")
    for e in live.get("dry_run_errors", []):
        add("FAIL", e["object"], f"the API server refuses it: {e['error']}")
    verdict = "FAIL" if any(f["level"] == "FAIL" for f in findings) else ("WARN" if findings else "PASS")
    return {"verdict": verdict, "findings": findings}


def report(result: Dict[str, Any]) -> str:
    lines = [f"kavach check-change: {result['verdict']}"]
    for f in result["findings"]:
        lines.append(f"  {f['level']:4}  {f['object']}: {f['finding']}")
    if not result["findings"]:
        lines.append("  no problem found")
    return "\n".join(lines)
