"""Real ClusterPort over the official kubernetes Python client.

Uses the dynamic client: server-side apply for creates (with dry_run=All
support), JSON merge patch for patches. `remove_managed` re-reads the object
and refuses to delete anything without Kavach's managed-by label.

Status: unit-tested only through the InMemoryCluster contract; exercise it
against a kind cluster before enabling `enforce` mode.
"""
from __future__ import annotations

from typing import Any

from kavach.ports import ClusterPort, PodInfo

_API_VERSION = {
    "Pod": "v1",
    "Service": "v1",
    "Deployment": "apps/v1",
    "ReplicaSet": "apps/v1",
    "Node": "v1",
    "NetworkPolicy": "networking.k8s.io/v1",
    "Ingress": "networking.k8s.io/v1",
    "ResourceQuota": "v1",  # learned fixes (kavach/learning.py); a write still needs RBAC that allows it
    "LimitRange": "v1",
}


class KubernetesCluster(ClusterPort):
    def __init__(self, in_cluster: bool = False, field_manager: str = "kavach"):
        from kubernetes import client, config, dynamic

        (config.load_incluster_config if in_cluster else config.load_kube_config)()
        self.in_cluster = in_cluster
        self._dyn = dynamic.DynamicClient(client.ApiClient())
        self._fm = field_manager

    def _api(self, kind: str):
        if kind not in _API_VERSION:
            raise ValueError(f"Kavach does not manage kind {kind}")
        return self._dyn.resources.get(api_version=_API_VERSION[kind], kind=kind)

    def resolve_ip(self, ip: str) -> PodInfo | None:
        items = self._api("Pod").get(field_selector=f"status.podIP={ip}").items
        return _pod_info(items[0]) if items else None

    def pods(self, namespace: str | None = None) -> list[PodInfo]:
        return [_pod_info(p) for p in self._api("Pod").get(namespace=namespace).items]

    def get(self, kind: str, name: str, namespace: str) -> dict[str, Any] | None:
        from kubernetes.dynamic.exceptions import NotFoundError

        try:
            return self._api(kind).get(name=name, namespace=namespace or None).to_dict()  # Node: no namespace
        except NotFoundError:
            return None

    def apply(self, obj: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
        k, v = self.MANAGED_LABEL
        obj = {**obj, "metadata": {**obj["metadata"], "labels": {**obj["metadata"].get("labels", {}), k: v}}}
        return self._api(obj["kind"]).server_side_apply(
            body=obj, namespace=obj["metadata"]["namespace"], field_manager=self._fm,
            dry_run="All" if dry_run else None).to_dict()

    def patch(self, kind: str, name: str, namespace: str, patch: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
        return self._api(kind).patch(
            name=name, namespace=namespace or None, body=patch, content_type="application/merge-patch+json",
            dry_run="All" if dry_run else None).to_dict()

    def resolve_service_ip(self, ip: str):
        import time

        now = time.time()
        if now - getattr(self, "_svc_at", 0) > 30:  # one list per 30 s, not one call per IP
            # the dynamic client keeps the JSON field names (clusterIP, not cluster_ip): found on the production-app
            # test (2026-12-11), every Service IP was unresolved on a live cluster
            self._svc = {s.spec.clusterIP: (s.metadata.namespace, dict(s.spec.selector or {}))
                         for s in self._api("Service").get().items if s.spec.clusterIP not in (None, "None", "")}
            self._svc_at = now
        return self._svc.get(ip)

    def serves_traffic(self, pod: str, namespace: str) -> bool:
        p = self.get("Pod", pod, namespace)
        if p is None:
            return False
        labels = p["metadata"].get("labels") or {}
        for svc in self._api("Service").get(namespace=namespace).items:
            sel = dict(svc.spec.selector or {})
            if sel and all(labels.get(k) == v for k, v in sel.items()):
                return True
        return False

    def list_network_policies(self, namespace: str | None = None) -> list[dict[str, Any]]:
        return [p.to_dict() for p in self._api("NetworkPolicy").get(namespace=namespace).items]

    def nodes(self) -> list[dict[str, Any]]:
        return [n.to_dict() for n in self._api("Node").get().items]

    def replica_sets(self, deployment: str, namespace: str) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._api("ReplicaSet").get(namespace=namespace).items
                if any(o.kind == "Deployment" and o.name == deployment for o in (r.metadata.ownerReferences or []))]

    def services_for_pod(self, pod: str, namespace: str) -> list[str]:
        p = self.get("Pod", pod, namespace)
        if p is None:
            return []
        labels = p["metadata"].get("labels") or {}
        return sorted(svc.metadata.name for svc in self._api("Service").get(namespace=namespace).items
                      if dict(svc.spec.selector or {}) and all(labels.get(k) == v for k, v in dict(svc.spec.selector).items()))

    def ingresses_for_service(self, service: str, namespace: str) -> list[str]:
        from kavach.adapters.memory import _ingress_services

        return sorted(i.metadata.name for i in self._api("Ingress").get(namespace=namespace).items
                      if service in _ingress_services(i.to_dict()))

    def remove_managed(self, kind: str, name: str, namespace: str) -> None:
        obj = self.get(kind, name, namespace)
        if obj is None:
            return
        k, v = self.MANAGED_LABEL
        if (obj["metadata"].get("labels") or {}).get(k) != v:
            raise PermissionError(f"refusing to remove {kind} {namespace}/{name}: not created by Kavach")
        self._api(kind).delete(name=name, namespace=namespace)


def _pod_info(p) -> PodInfo:
    meta = p.metadata
    owners = meta.ownerReferences or []
    workload = owners[0].name.rsplit("-", 1)[0] if owners and owners[0].kind == "ReplicaSet" else ""
    return PodInfo(meta.name, meta.namespace, p.status.podIP or "", dict(meta.labels or {}), workload)
