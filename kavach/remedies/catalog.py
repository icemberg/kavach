"""The remedy catalogue: the ONLY actions Kavach can take.

Legacy remedies (src/network_remediation/remedies) re-implemented as Commands
against ClusterPort. Changes vs legacy:
  * selectors come from the plan (observed traffic), not hard-coded
    frontend/database labels;
  * no kubectl subprocess, no shell=True;
  * every remedy is reversible (see base.Remedy.undo).
Deferred (YAGNI): restrict_dns_traffic, enable_mtls (needs Istio).
"""
from __future__ import annotations

from kavach.domain.models import RemedyPlan, ResourceChange, Risk
from kavach.ports import ClusterPort
from kavach.remedies.base import Remedy, RemedyError, managed_metadata

QUARANTINE_LABEL = "kavach.io/quarantine"
QUARANTINE_POLICY = "kavach-quarantine"


def _np(name: str, ns: str, plan: RemedyPlan, spec: dict) -> ResourceChange:
    obj = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": managed_metadata(name, ns, plan.params.get("incident_id", "")),
        "spec": spec,
    }
    return ResourceChange("NetworkPolicy", name, ns, "create", obj)


class BlockSourceIp(Remedy):
    """Victim pods accept ingress from everywhere except the attacker IP.
    (Legacy: BlockIPPolicy.) Note: ipBlock reliably applies to traffic from
    outside the pod network; for an in-cluster attacker use isolate_pod."""

    name, risk = "block_source_ip", Risk.MEDIUM
    summary = "Deny ingress from one source IP to the targeted pods"
    required_params = ("source_ip", "namespace", "target_labels")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        ip = p["source_ip"]
        spec = {
            "podSelector": {"matchLabels": dict(p["target_labels"])},
            "policyTypes": ["Ingress"],
            "ingress": [
                {"from": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": [f"{ip}/32"]}}]},
                {"from": [{"podSelector": {}}]},  # keep in-namespace traffic
            ],
        }
        return [_np(f"kavach-block-{ip.replace('.', '-')}", p["namespace"], plan, spec)]


class IsolatePod(Remedy):
    """Quarantine one pod: label it, and a deny-all policy selects that label.
    (Legacy: IsolatePods, which hard-coded frontend->database:5432.)"""

    name, risk = "isolate_pod", Risk.HIGH
    summary = "Cut all ingress and egress of one pod (quarantine)"
    required_params = ("pod", "namespace")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        if cluster.get("Pod", p["pod"], p["namespace"]) is None:
            raise RemedyError(f"pod {p['namespace']}/{p['pod']} not found")
        spec = {"podSelector": {"matchLabels": {QUARANTINE_LABEL: "true"}}, "policyTypes": ["Ingress", "Egress"]}
        return [
            _np(QUARANTINE_POLICY, p["namespace"], plan, spec),
            ResourceChange("Pod", p["pod"], p["namespace"], "patch", {"metadata": {"labels": {QUARANTINE_LABEL: "true"}}}),
        ]


class DefaultDenyIngress(Remedy):
    """(Legacy: DefaultDenyPolicy.) Highest blast radius: always needs a human."""

    name, risk = "default_deny_ingress", Risk.HIGH
    summary = "Deny all ingress in a namespace unless another policy allows it"
    required_params = ("namespace",)

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        ns = plan.params["namespace"]
        return [_np("kavach-default-deny-ingress", ns, plan, {"podSelector": {}, "policyTypes": ["Ingress"]})]


class ScaleDeployment(Remedy):
    """(Legacy: ScaleDeployment.) Only scales up, bounded by max_replicas."""

    name, risk = "scale_deployment", Risk.LOW
    summary = "Add replicas to absorb load"
    required_params = ("deployment", "namespace")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        dep = cluster.get("Deployment", p["deployment"], p["namespace"])
        if dep is None:
            raise RemedyError(f"deployment {p['namespace']}/{p['deployment']} not found")
        current = int(dep.get("spec", {}).get("replicas", 1))
        target = min(int(p.get("max_replicas", 10)), current + int(p.get("add", 1)))
        if target <= current:
            raise RemedyError(f"already at {current} replicas (max {p.get('max_replicas', 10)})")
        return [ResourceChange("Deployment", p["deployment"], p["namespace"], "patch", {"spec": {"replicas": target}})]


class SetResourceLimits(Remedy):
    """(Legacy: SetResourceLimits, which hard-coded 500m/512Mi.) Raises the
    limit of one container by a factor, capped."""

    name, risk = "set_resource_limits", Risk.MEDIUM
    summary = "Raise a container's CPU or memory limit"
    required_params = ("deployment", "namespace", "resource")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        dep = cluster.get("Deployment", p["deployment"], p["namespace"])
        if dep is None:
            raise RemedyError(f"deployment {p['namespace']}/{p['deployment']} not found")
        containers = [dict(c) for c in dep["spec"]["template"]["spec"]["containers"]]
        res = p["resource"]
        if res not in ("cpu", "memory", "ephemeral-storage"):
            raise RemedyError("resource must be cpu, memory or ephemeral-storage")
        factor = min(float(p.get("factor", 1.5)), 2.0)
        for c in containers:
            limits = dict(c.get("resources", {}).get("limits", {}))
            if res in limits:
                limits[res] = _scale_quantity(limits[res], factor)
                c["resources"] = {**c.get("resources", {}), "limits": limits}
        patch = {"spec": {"template": {"spec": {"containers": containers}}}}
        return [ResourceChange("Deployment", p["deployment"], p["namespace"], "patch", patch)]


class RateLimitIngress(Remedy):
    """(Legacy: ApplyRateLimit.) nginx-ingress annotation."""

    name, risk = "rate_limit_ingress", Risk.LOW
    summary = "Cap requests per second at the ingress"
    required_params = ("ingress", "namespace")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        if cluster.get("Ingress", p["ingress"], p["namespace"]) is None:
            raise RemedyError(f"ingress {p['namespace']}/{p['ingress']} not found")
        rps = str(int(p.get("rps", 100)))
        patch = {"metadata": {"annotations": {"nginx.ingress.kubernetes.io/limit-rps": rps}}}
        return [ResourceChange("Ingress", p["ingress"], p["namespace"], "patch", patch)]


class RolloutRestart(Remedy):
    """New: restart a deployment's pods the way `kubectl rollout restart` does
    (template annotation), instead of deleting pods."""

    name, risk = "rollout_restart", Risk.MEDIUM
    summary = "Restart a deployment's pods gracefully"
    required_params = ("deployment", "namespace")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        if cluster.get("Deployment", p["deployment"], p["namespace"]) is None:
            raise RemedyError(f"deployment {p['namespace']}/{p['deployment']} not found")
        stamp = str(p.get("incident_id", "manual"))
        patch = {"spec": {"template": {"metadata": {"annotations": {"kavach.io/restartedFor": stamp}}}}}
        return [ResourceChange("Deployment", p["deployment"], p["namespace"], "patch", patch)]


REVISION = "deployment.kubernetes.io/revision"


def _revision(obj: dict) -> int:
    try:
        return int(((obj.get("metadata") or {}).get("annotations") or {}).get(REVISION, 0))
    except (TypeError, ValueError):
        return 0


def previous_template(cluster: ClusterPort, deployment: str, namespace: str):
    """(revision, pod template) of the version before the running one, or None (no history)."""
    dep = cluster.get("Deployment", deployment, namespace)
    if dep is None:
        return None
    current = _revision(dep)
    older = sorted((r for r in cluster.replica_sets(deployment, namespace) if 0 < _revision(r) < current or
                    (not current and _revision(r))), key=_revision)
    if not current and len(older) >= 2:
        older = older[:-1]  # without a revision on the Deployment, the newest ReplicaSet is the running one
    if not older:
        return None
    rs = older[-1]
    tmpl = dict(rs["spec"]["template"])
    labels = {k: v for k, v in ((tmpl.get("metadata") or {}).get("labels") or {}).items() if k != "pod-template-hash"}
    return _revision(rs), {**tmpl, "metadata": {**(tmpl.get("metadata") or {}), "labels": labels}}


HASH = "pod-template-hash"


def current_template_hash(cluster: ClusterPort, deployment: str, namespace: str) -> str:
    """The pod-template-hash of the Deployment's running revision ("" when not known)."""
    dep = cluster.get("Deployment", deployment, namespace)
    if dep is None:
        return ""
    rev = _revision(dep)
    for rs in cluster.replica_sets(deployment, namespace):
        if rev and _revision(rs) == rev:  # the hash is on the ReplicaSet and on its pod template
            own = ((rs.get("metadata") or {}).get("labels") or {}).get(HASH)
            tmpl = ((((rs.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("labels") or {}).get(HASH)
            return str(own or tmpl or "")
    return ""


def merge_patch_to(current: dict, target: dict) -> dict:
    """RFC 7386 patch that turns `current` into `target` (keys only in `current` become null)."""
    patch: dict = {}
    for k, v in target.items():
        old = current.get(k) if isinstance(current, dict) else None
        if isinstance(v, dict) and isinstance(old, dict):
            sub = merge_patch_to(old, v)
            if sub:
                patch[k] = sub
        elif old != v:
            patch[k] = v
    for k in (current or {}):
        if k not in target:
            patch[k] = None
    return patch


class RolloutUndo(Remedy):
    """New: go back to the previous version of a Deployment, like `kubectl rollout undo`.
    Used when an application starts to fail right after a rollout. Undo restores the newer template."""

    name, risk = "rollout_undo", Risk.MEDIUM
    summary = "Roll a deployment back to its previous version"
    required_params = ("deployment", "namespace")

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        p = plan.params
        dep = cluster.get("Deployment", p["deployment"], p["namespace"])
        if dep is None:
            raise RemedyError(f"deployment {p['namespace']}/{p['deployment']} not found")
        # Undo only while the failing version is still the running one. Found on the production-app test
        # (2026-12-11): the image was fixed by someone else after the plan, and "undo" went back to the bad image.
        failing = str(p.get("failing_hash") or "")
        now = current_template_hash(cluster, p["deployment"], p["namespace"]) if failing else ""
        if failing and now and now != failing:
            raise RemedyError(f"deployment {p['namespace']}/{p['deployment']} changed since the plan: the failing "
                              f"version ({failing}) is no longer the running one ({now}), so going back would undo "
                              "someone else's fix")
        prev = previous_template(cluster, p["deployment"], p["namespace"])
        if prev is None:
            raise RemedyError(f"deployment {p['namespace']}/{p['deployment']} has no earlier version to go back to")
        patch = merge_patch_to(dep["spec"]["template"], prev[1])
        if not patch:
            raise RemedyError("the previous version has the same pod template")
        return [ResourceChange("Deployment", p["deployment"], p["namespace"], "patch", {"spec": {"template": patch}})]


class CordonNode(Remedy):
    """New: stop new pods from being scheduled on a failing node (`kubectl cordon`). Running pods are not
    moved (no drain). HIGH risk: always a person. Undo = uncordon."""

    name, risk = "cordon_node", Risk.HIGH
    summary = "Mark a node unschedulable so no new pods land on it"
    required_params = ("node",)

    def changes(self, cluster: ClusterPort, plan: RemedyPlan) -> list[ResourceChange]:
        node = plan.params["node"]
        if cluster.get("Node", node, "") is None:
            raise RemedyError(f"node {node} not found")
        return [ResourceChange("Node", node, "", "patch", {"spec": {"unschedulable": True}})]


_UNITS = {"Ki": 1, "Mi": 2, "Gi": 3, "Ti": 4}


def _scale_quantity(q: str, factor: float) -> str:
    q = str(q)
    if q.endswith("m"):
        return f"{round(int(q[:-1]) * factor)}m"
    for suffix in _UNITS:
        if q.endswith(suffix):
            return f"{round(float(q[:-2]) * factor)}{suffix}"
    return f"{float(q) * factor:g}"


class RemedyCatalog:
    def __init__(self, remedies: list[Remedy]):
        self._by_name = {r.name: r for r in remedies}

    @classmethod
    def default(cls) -> RemedyCatalog:
        return cls([BlockSourceIp(), IsolatePod(), DefaultDenyIngress(), ScaleDeployment(),
                    SetResourceLimits(), RateLimitIngress(), RolloutRestart(), RolloutUndo(), CordonNode()])

    def names(self) -> list[str]:
        return sorted(self._by_name)

    def register(self, remedy: Remedy) -> None:
        """Add a remedy at run time (a learned fix, kavach/learning.py). Built-in remedies cannot be replaced."""
        if remedy.name in self._by_name and not remedy.name.startswith("learned:"):
            raise RemedyError(f"'{remedy.name}' is a built-in remedy")
        self._by_name[remedy.name] = remedy

    def get(self, name: str) -> Remedy:
        if name not in self._by_name:
            raise RemedyError(f"'{name}' is not in the remedy catalogue")
        return self._by_name[name]
