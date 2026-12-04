"""In-memory adapters: a fake cluster, audit log and approvals for tests and
offline demos. They honour the same contracts as the real adapters (LSP)."""
from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from kavach.ports import ApprovalPort, AuditLog, ClusterPort, PodInfo

Key = Tuple[str, str, str]  # kind, namespace, name


def _ingress_services(ing: Dict[str, Any]) -> set:
    """Service names an Ingress routes to (rules and default backend)."""
    spec = ing.get("spec") or {}
    names = {((spec.get("defaultBackend") or {}).get("service") or {}).get("name")}
    for rule in spec.get("rules") or []:
        for path in ((rule.get("http") or {}).get("paths") or []):
            names.add(((path.get("backend") or {}).get("service") or {}).get("name"))
    return {n for n in names if n}


def _merge(base: Any, patch: Any) -> Any:
    """RFC 7386 JSON merge patch."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = dict(base) if isinstance(base, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = _merge(out.get(k), v)
    return out


class InMemoryCluster(ClusterPort):
    def __init__(self) -> None:
        self.objects: Dict[Key, Dict[str, Any]] = {}
        self.calls: List[Tuple[str, Key, bool]] = []  # (verb, key, dry_run) for assertions

    # ------------------------------------------------------------ seeding
    def add_pod(self, name: str, namespace: str, ip: str, labels: Optional[Dict[str, str]] = None, workload: str = "") -> None:
        self.objects[("Pod", namespace, name)] = {
            "kind": "Pod",
            "metadata": {"name": name, "namespace": namespace, "labels": dict(labels or {})},
            "status": {"podIP": ip},
            "_workload": workload,
        }

    def add_deployment(self, name: str, namespace: str, replicas: int = 1, containers: Optional[List[Dict]] = None) -> None:
        self.objects[("Deployment", namespace, name)] = {
            "kind": "Deployment",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {"replicas": replicas, "template": {"metadata": {}, "spec": {"containers": containers or [{"name": name}]}}},
        }

    def add_ingress(self, name: str, namespace: str, service: str = "") -> None:
        spec = ({"rules": [{"http": {"paths": [{"path": "/", "backend": {"service": {"name": service, "port": {"number": 80}}}}]}}]}
                if service else {})
        self.objects[("Ingress", namespace, name)] = {"kind": "Ingress", "metadata": {"name": name, "namespace": namespace},
                                                      "spec": spec}

    def add_node(self, name: str, ready: bool = True, unschedulable: bool = False) -> None:
        self.objects[("Node", "", name)] = {
            "kind": "Node", "metadata": {"name": name}, "spec": {"unschedulable": True} if unschedulable else {},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}

    def add_rollout_history(self, deployment: str, namespace: str, versions: List[Dict[str, Any]]) -> None:
        """One ReplicaSet per version (oldest first; each a dict of container fields); the Deployment
        runs the last one, like `kubectl rollout history`."""
        dep = self.objects[("Deployment", namespace, deployment)]
        base = dep["spec"]["template"]["spec"]["containers"][0]
        for rev, fields in enumerate(versions, start=1):
            tmpl = {"metadata": {"labels": {"app": deployment, "pod-template-hash": f"h{rev}"}},
                    "spec": {"containers": [{**base, **fields}]}}
            self.objects[("ReplicaSet", namespace, f"{deployment}-h{rev}")] = {
                "kind": "ReplicaSet",
                "metadata": {"name": f"{deployment}-h{rev}", "namespace": namespace,
                             "annotations": {"deployment.kubernetes.io/revision": str(rev)},
                             "ownerReferences": [{"kind": "Deployment", "name": deployment}]},
                "spec": {"template": tmpl}}
        last = {k: v for k, v in tmpl["metadata"]["labels"].items() if k != "pod-template-hash"}
        dep["spec"]["template"] = {"metadata": {"labels": last}, "spec": copy.deepcopy(tmpl["spec"])}
        dep["metadata"]["annotations"] = {"deployment.kubernetes.io/revision": str(len(versions))}

    def add_service(self, name: str, namespace: str, selector: Dict[str, str], cluster_ip: str = "") -> None:
        self.objects[("Service", namespace, name)] = {"kind": "Service", "metadata": {"name": name, "namespace": namespace},
                                                      "spec": {"selector": dict(selector), "clusterIP": cluster_ip}}

    def resolve_service_ip(self, ip: str):
        for (kind, ns, _), o in self.objects.items():
            if kind == "Service" and ip and o["spec"].get("clusterIP") == ip:
                return ns, dict(o["spec"].get("selector") or {})
        return None

    def add_network_policy(self, obj: Dict[str, Any]) -> None:
        self.objects[("NetworkPolicy", obj["metadata"]["namespace"], obj["metadata"]["name"])] = copy.deepcopy(obj)

    # --------------------------------------------------------------- port
    def resolve_ip(self, ip: str) -> Optional[PodInfo]:
        return next((p for p in self.pods() if p.ip == ip), None)

    def pods(self, namespace: Optional[str] = None) -> List[PodInfo]:
        return [
            PodInfo(o["metadata"]["name"], ns, o["status"]["podIP"], dict(o["metadata"].get("labels", {})), o.get("_workload", ""))
            for (kind, ns, _), o in self.objects.items()
            if kind == "Pod" and (namespace is None or ns == namespace)
        ]

    def get(self, kind: str, name: str, namespace: str) -> Optional[Dict[str, Any]]:
        o = self.objects.get((kind, namespace, name))
        return copy.deepcopy(o) if o is not None else None

    def apply(self, obj: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        key = (obj["kind"], obj["metadata"]["namespace"], obj["metadata"]["name"])
        obj = copy.deepcopy(obj)
        k, v = self.MANAGED_LABEL
        obj["metadata"].setdefault("labels", {})[k] = v
        self.calls.append(("apply", key, dry_run))
        if not dry_run:
            self.objects[key] = obj
        return obj

    def patch(self, kind: str, name: str, namespace: str, patch: Dict[str, Any], dry_run: bool = False) -> Dict[str, Any]:
        key = (kind, namespace, name)
        if key not in self.objects:
            raise KeyError(f"{kind} {namespace}/{name} not found")
        merged = _merge(self.objects[key], patch)
        self.calls.append(("patch", key, dry_run))
        if not dry_run:
            self.objects[key] = merged
        return copy.deepcopy(merged)

    def serves_traffic(self, pod: str, namespace: str) -> bool:
        p = self.objects.get(("Pod", namespace, pod))
        if p is None:
            return False
        labels = p["metadata"].get("labels", {})
        selectors = [o["spec"].get("selector") or {} for (kind, ns, _), o in self.objects.items()
                     if kind == "Service" and ns == namespace]
        return any(sel and all(labels.get(k) == v for k, v in sel.items()) for sel in selectors)

    def list_network_policies(self, namespace: Optional[str] = None) -> List[Dict[str, Any]]:
        return [copy.deepcopy(o) for (kind, ns, _), o in self.objects.items()
                if kind == "NetworkPolicy" and (namespace is None or ns == namespace)]

    def nodes(self) -> List[Dict[str, Any]]:
        return [copy.deepcopy(o) for (kind, _, _), o in self.objects.items() if kind == "Node"]

    def replica_sets(self, deployment: str, namespace: str) -> List[Dict[str, Any]]:
        return [copy.deepcopy(o) for (kind, ns, _), o in self.objects.items() if kind == "ReplicaSet" and ns == namespace
                and any(r.get("name") == deployment for r in o["metadata"].get("ownerReferences", []))]

    def services_for_pod(self, pod: str, namespace: str) -> List[str]:
        p = self.objects.get(("Pod", namespace, pod))
        labels = (p or {}).get("metadata", {}).get("labels", {})
        return sorted(name for (kind, ns, name), o in self.objects.items() if kind == "Service" and ns == namespace and p
                      and (o["spec"].get("selector") or {}) and all(labels.get(k) == v for k, v in o["spec"]["selector"].items()))

    def ingresses_for_service(self, service: str, namespace: str) -> List[str]:
        return sorted(name for (kind, ns, name), o in self.objects.items() if kind == "Ingress" and ns == namespace
                      and service in _ingress_services(o))

    def remove_managed(self, kind: str, name: str, namespace: str) -> None:
        key = (kind, namespace, name)
        obj = self.objects.get(key)
        if obj is None:
            return
        k, v = self.MANAGED_LABEL
        if obj["metadata"].get("labels", {}).get(k) != v:
            raise PermissionError(f"refusing to remove {kind} {namespace}/{name}: not created by Kavach")
        self.calls.append(("remove", key, False))
        del self.objects[key]


class MemoryAuditLog(AuditLog):
    def __init__(self) -> None:
        self._entries: List[Dict[str, Any]] = []

    def record(self, stage: str, payload: Dict[str, Any]) -> None:
        self._entries.append({"ts": time.time(), "stage": stage, **payload})

    def entries(self) -> Iterable[Dict[str, Any]]:
        return list(self._entries)


class JsonlAuditLog(AuditLog):
    """Append-only; one JSON object per line. Never rewritten."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, stage: str, payload: Dict[str, Any]) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": time.time(), "stage": stage, **payload}, default=str) + "\n")

    def entries(self) -> Iterable[Dict[str, Any]]:
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]


class StaticApproval(ApprovalPort):
    """Always answers the same; records what it was asked."""

    def __init__(self, answer: bool, who: str = ""):
        self.answer = answer
        self.asked: List[str] = []
        self.who = who or ("automatic demo approval (--approve)" if answer else "automatic demo rejection")

    def request(self, plan, summary: str) -> bool:
        self.asked.append(summary)
        return self.answer


class ConsoleApproval(ApprovalPort):
    who = "a person at the console"

    def request(self, plan, summary: str) -> bool:
        reply = input(f"\n[kavach] APPROVAL NEEDED\n{summary}\nApprove? [y/N] ")
        return reply.strip().lower() in ("y", "yes")
