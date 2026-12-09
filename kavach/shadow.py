"""Prove a fix in a copy before it touches the real workload.

Kavach's strongest proof is for network fixes (recorded attacks replayed against the new policy). For a change to a
Deployment (a probe path, a port, a command, an environment variable, a limit), a person used to get the cause and a
suggested change, untested. Here Kavach tests it first: in a temporary namespace it starts TWO copies of the workload,

  control     the Deployment as it is now: it must show the fault in the copy too (else the copy proves nothing)
  candidate   the same Deployment with the fix applied

and waits. "Proven in a copy" means: the control fails (not ready, or restarting) and the candidate becomes ready and
stays ready without restarts. The temporary namespace is then deleted. Copies get the ConfigMaps they mount, but never
Secret values: a workload that needs a Secret is refused (Kavach does not copy secrets). The copies get no Service and
no traffic from the real one.
"""
from __future__ import annotations

import copy
import time
import uuid
from typing import Any, Callable, Dict, List, Optional


def _merge(a: Any, b: Any) -> Any:
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = _merge(a.get(k), v) if k in a else v
        return out
    return copy.deepcopy(b)


def needs_secrets(dep: Dict[str, Any]) -> List[str]:
    spec = dep["spec"]["template"]["spec"]
    names = [v["secret"]["secretName"] for v in spec.get("volumes") or [] if v.get("secret")]
    for c in spec.get("containers", []) + spec.get("initContainers", []):
        names += [e["valueFrom"]["secretKeyRef"]["name"] for e in c.get("env") or []
                  if (e.get("valueFrom") or {}).get("secretKeyRef")]
        names += [f["secretRef"]["name"] for f in c.get("envFrom") or [] if f.get("secretRef")]
    return sorted(set(names))


def claims(dep: Dict[str, Any]) -> List[str]:
    """PersistentVolumeClaims: a copy would share (and could change) the real workload's data."""
    return sorted(v["persistentVolumeClaim"]["claimName"] for v in dep["spec"]["template"]["spec"].get("volumes") or []
                  if v.get("persistentVolumeClaim"))


def applicable(plan_remedy: str, changes) -> bool:
    """A proof in a copy fits a patch of ONE Deployment's pod template (a limit, a probe, a port, an image, a
    variable). A restart or an undo has nothing to compare: the control would be the same fresh start."""
    if plan_remedy in ("rollout_restart", "rollout_undo", "scale_deployment") or len(changes) != 1:
        return False
    c = changes[0]
    return c.kind == "Deployment" and c.action == "patch" and "template" in (c.spec.get("spec") or {})


def configmaps(dep: Dict[str, Any]) -> List[str]:
    spec = dep["spec"]["template"]["spec"]
    names = [v["configMap"]["name"] for v in spec.get("volumes") or [] if v.get("configMap")]
    for c in spec.get("containers", []) + spec.get("initContainers", []):
        names += [e["valueFrom"]["configMapKeyRef"]["name"] for e in c.get("env") or []
                  if (e.get("valueFrom") or {}).get("configMapKeyRef")]
        names += [f["configMapRef"]["name"] for f in c.get("envFrom") or [] if f.get("configMapRef")]
    return sorted(set(names))


def copy_for(dep: Dict[str, Any], namespace: str, name: str, patch: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """A clean copy of a Deployment for the shadow namespace (no status, no owner fields, one replica)."""
    src = _merge(dep, patch) if patch else copy.deepcopy(dep)
    labels = {"app.kubernetes.io/managed-by": "kavach", "kavach.io/shadow": name}
    tmpl = src["spec"]["template"]
    tmpl.setdefault("metadata", {})["labels"] = labels
    tmpl["spec"].pop("nodeName", None)
    # The workload's ServiceAccount does not exist in the shadow namespace (the pods would never be created), and a copy
    # has no business with the Kubernetes API: no account, no token.
    tmpl["spec"].pop("serviceAccountName", None)
    tmpl["spec"].pop("serviceAccount", None)
    tmpl["spec"]["automountServiceAccountToken"] = False
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": namespace, "labels": labels},
            "spec": {"replicas": 1, "selector": {"matchLabels": labels}, "template": tmpl}}


def verdict(control: Dict[str, Any], candidate: Dict[str, Any]) -> str:
    """control/candidate: {"ready": bool, "restarts": int}."""
    control_broken = not control["ready"] or control["restarts"] > 0
    candidate_good = candidate["ready"] and candidate["restarts"] == 0
    if control_broken and candidate_good:
        return "PROVEN IN A COPY: the fault shows without the fix and is gone with it"
    if not control_broken:
        return "NOT PROVEN: the copy does not show the fault (it may depend on traffic, data or another object)"
    return "NOT PROVEN: the fix did not make the copy healthy"


class ShadowProof:
    """Runs the two copies with the Kubernetes API (needs: create namespaces, deployments and configmaps)."""

    def __init__(self, context: Optional[str] = None, wait_s: float = 120.0, settle_s: float = 20.0,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 in_cluster: bool = False):
        from kubernetes import client, config

        if in_cluster:
            config.load_incluster_config()
        else:
            config.load_kube_config(context=context) if context else config.load_kube_config()
        self.core, self.apps = client.CoreV1Api(), client.AppsV1Api()
        self.wait_s, self.settle_s, self.clock, self.sleep = wait_s, settle_s, clock, sleep

    def _state(self, ns: str, name: str) -> Dict[str, Any]:
        pods = self.core.list_namespaced_pod(ns, label_selector=f"kavach.io/shadow={name}").items
        sts = [s for p in pods for s in p.status.container_statuses or []]
        return {"ready": bool(sts) and all(s.ready for s in sts), "restarts": sum(s.restart_count for s in sts),
                "phase": [p.status.phase for p in pods],
                "waiting": [s.state.waiting.reason for s in sts if s.state and s.state.waiting]}

    def run(self, namespace: str, deployment: str, patch: Dict[str, Any]) -> Dict[str, Any]:
        api = self.apps.read_namespaced_deployment(deployment, namespace)
        dep = self.apps.api_client.sanitize_for_serialization(api)
        secrets = needs_secrets(dep)
        if secrets:
            return {"verdict": f"REFUSED: the workload needs Secrets {secrets}; Kavach does not copy secret values"}
        pvcs = claims(dep)
        if pvcs:
            return {"verdict": f"REFUSED: the workload mounts PersistentVolumeClaims {pvcs}; a copy would share its data"}
        shadow = f"kavach-shadow-{uuid.uuid4().hex[:6]}"
        self.core.create_namespace({"metadata": {"name": shadow, "labels": {"app.kubernetes.io/managed-by": "kavach"}}})
        try:
            for cm in configmaps(dep):
                src = self.core.read_namespaced_config_map(cm, namespace)
                self.core.create_namespaced_config_map(shadow, {"metadata": {"name": cm}, "data": src.data or {},
                                                                "binaryData": src.binary_data or {}})
            self.apps.create_namespaced_deployment(shadow, copy_for(dep, shadow, "control"))
            self.apps.create_namespaced_deployment(shadow, copy_for(dep, shadow, "candidate", patch))
            deadline = self.clock() + self.wait_s
            cand = ctrl = None
            while self.clock() < deadline:
                ctrl, cand = self._state(shadow, "control"), self._state(shadow, "candidate")
                if cand["ready"] and (not ctrl["ready"] or ctrl["restarts"]):
                    break
                self.sleep(5)
            self.sleep(self.settle_s)  # stay ready for a while: a crash loop can be ready for a moment
            ctrl, cand = self._state(shadow, "control"), self._state(shadow, "candidate")
            return {"shadow_namespace": shadow, "control": ctrl, "candidate": cand, "patch": patch,
                    "verdict": verdict(ctrl, cand)}
        finally:
            self.core.delete_namespace(shadow)
