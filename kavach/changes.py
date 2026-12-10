"""What changed shortly before the incident, and who changed it.

Most incidents follow a change (a vendor survey puts it at 79 %: see docs/DETECTION_EVAL.md §36). Kubernetes already
records the facts: every object's `metadata.managedFields` says which client (field manager) changed which fields and
when, and each Deployment revision is a ReplicaSet with its own pod template. This module puts them in time order
and diffs each new revision against the one before it, so the investigator (and a person) sees "frontend: image
v0.10.2 -> v0.10_3, 4 minutes before the alarm, by kubectl-edit" instead of searching for it.

recent_changes(objects, replicasets, now, window_s) -> {"changes": [...], "problems": [...]}
  objects      any objects with metadata (Deployments, Services, ConfigMaps, NetworkPolicies, ResourceQuotas, ...)
  replicasets  ReplicaSets with metadata.ownerReferences, the deployment.kubernetes.io/revision annotation, and
               spec.template
Read-only; Secret objects are not passed in (their data is never read).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

WATCHED = ("image", "env", "ports", "livenessProbe", "readinessProbe", "startupProbe", "resources", "command", "args",
           "volumeMounts")
POD_FIELDS = ("nodeSelector", "affinity", "tolerations", "serviceAccountName", "volumes", "imagePullSecrets")


def _ts(v: Any) -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, datetime):
        return v.replace(tzinfo=v.tzinfo or timezone.utc).timestamp()
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _short(v: Any, n: int = 80) -> str:
    s = str(v)
    return s if len(s) <= n else s[: n - 3] + "..."


def template_diff(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """The pod-template fields a person changes, old -> new."""
    out = []
    os_, ns_ = (old or {}).get("spec") or {}, (new or {}).get("spec") or {}
    oc = {c.get("name"): c for c in os_.get("containers") or []}
    for c in ns_.get("containers") or []:
        o = oc.get(c.get("name"), {})
        for f in WATCHED:
            if o.get(f) != c.get(f):
                out.append(f"{c.get('name')}.{f}: {_short(o.get(f))} -> {_short(c.get(f))}")
    for f in POD_FIELDS:
        if os_.get(f) != ns_.get(f):
            out.append(f"{f}: {_short(os_.get(f))} -> {_short(ns_.get(f))}")
    ol, nl = ((old or {}).get("metadata") or {}).get("labels") or {}, ((new or {}).get("metadata") or {}).get("labels") or {}
    if {k: v for k, v in ol.items() if k != "pod-template-hash"} != {k: v for k, v in nl.items() if k != "pod-template-hash"}:
        out.append(f"labels: {_short(ol)} -> {_short(nl)}")
    return out


def recent_changes(objects: Iterable[Dict[str, Any]], replicasets: Iterable[Dict[str, Any]] = (),
                   now: Optional[float] = None, window_s: float = 3600,
                   gitops: Iterable[Dict[str, Any]] = ()) -> Dict[str, Any]:
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    rows: List[Dict[str, Any]] = []
    for o in objects:
        meta = o.get("metadata") or {}
        ref = f"{o.get('kind', '?')}/{meta.get('name', '?')}"
        for m in meta.get("managedFields") or []:
            t = _ts(m.get("time"))
            if t is None or now - t > window_s or m.get("subresource") == "status":
                continue
            top = sorted(((m.get("fieldsV1") or {}).get("f:spec") or {}).keys())[:6] if m.get("fieldsV1") else []
            rows.append({"when": t, "object": ref, "by": m.get("manager", "?"), "operation": m.get("operation", ""),
                         "fields": [k.replace("f:", "") for k in top]})
    by_dep: Dict[str, List[Dict[str, Any]]] = {}
    for rs in replicasets:
        owners = [r.get("name") for r in (rs.get("metadata") or {}).get("ownerReferences") or [] if r.get("kind") == "Deployment"]
        if owners:
            by_dep.setdefault(owners[0], []).append(rs)
    for dep, sets in by_dep.items():
        def rev(r):
            return int(((r.get("metadata") or {}).get("annotations") or {}).get("deployment.kubernetes.io/revision", 0) or 0)
        sets = sorted(sets, key=rev)
        for prev, cur in zip(sets, sets[1:]):
            t = _ts((cur.get("metadata") or {}).get("creationTimestamp"))
            if t is None or now - t > window_s:
                continue
            diff = template_diff((prev.get("spec") or {}).get("template") or {}, (cur.get("spec") or {}).get("template") or {})
            rows.append({"when": t, "object": f"Deployment/{dep}", "by": "new revision", "operation": f"revision {rev(cur)}",
                         "fields": diff or ["pod template changed (no watched field)"]})
    rows += list(gitops)  # rows from deploys(): Argo CD syncs and Flux applies, with their Git revision
    rows.sort(key=lambda r: -r["when"])
    for r in rows:
        r["minutes_ago"] = round((now - r.pop("when")) / 60, 1)
    problems = [f"{r['object']} changed {r['minutes_ago']} min ago ({r['by']}"
                + (f", {r['operation']}" if r["by"] != "new revision" else "") + f"): {'; '.join(r['fields'][:3])}"
                for r in rows if r["by"] in ("new revision", "argocd sync", "flux apply")][:5]
    return {"changes": rows[:30], "problems": problems or [f"no new revision in the last {int(window_s // 60)} minutes"]}


def deploys(argo_apps: Iterable[Dict[str, Any]] = (), flux: Iterable[Dict[str, Any]] = (), namespace: str = "",
            now: Optional[float] = None, window_s: float = 3600) -> List[Dict[str, Any]]:
    """GitOps deploys into `namespace` in the window: which Git revision was synced, and when.

    Argo CD Application: spec.destination.namespace, status.history[] {revision, deployedAt, source{repoURL, path}}.
    Flux Kustomization: spec.targetNamespace (or the object's own namespace), status.lastAppliedRevision and the
    Ready condition's lastTransitionTime. Field names as in the Argo CD and Flux APIs; checked with unit tests, not yet
    against a live Argo CD or Flux."""
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    rows: List[Dict[str, Any]] = []
    for app in argo_apps:
        spec, status = app.get("spec") or {}, app.get("status") or {}
        if namespace and (spec.get("destination") or {}).get("namespace") not in (namespace, None, ""):
            continue
        name = (app.get("metadata") or {}).get("name", "?")
        for h in status.get("history") or []:
            t = _ts(h.get("deployedAt"))
            if t is None or now - t > window_s:
                continue
            src = h.get("source") or spec.get("source") or {}
            rows.append({"when": t, "object": f"Argo CD Application/{name}", "by": "argocd sync",
                         "operation": f"revision {str(h.get('revision', '?'))[:12]}",
                         "fields": [f"{src.get('repoURL', '?')} {src.get('path', '')}".strip()]})
    for k in flux:
        spec, status, meta = k.get("spec") or {}, k.get("status") or {}, k.get("metadata") or {}
        target = spec.get("targetNamespace") or meta.get("namespace")
        if namespace and target != namespace:
            continue
        ready = next((c for c in status.get("conditions") or [] if c.get("type") == "Ready"), {})
        t = _ts(ready.get("lastTransitionTime"))
        if t is None or now - t > window_s or not status.get("lastAppliedRevision"):
            continue
        rows.append({"when": t, "object": f"Flux Kustomization/{meta.get('name', '?')}", "by": "flux apply",
                     "operation": f"revision {str(status['lastAppliedRevision'])[:40]}",
                     "fields": [f"path {spec.get('path', '?')}"]})
    return rows
