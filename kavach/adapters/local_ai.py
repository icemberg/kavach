"""Offline stand-ins for the AI ports.

`KeywordSie` gives the pipeline deterministic behaviour without network access
or credentials; swap in the Superlinked SIE adapter in production (same port).
`RulePlanner` is the deterministic baseline planner; an LLM planner must
return the same shape and is still restricted to the catalogue.
"""
from __future__ import annotations

import re
from typing import Any, Sequence

from kavach.domain.models import Diagnosis, Domain, Incident, RemedyPlan, SubjectKind
from kavach.ports import ClusterPort, GuardResult, PlannerPort, SiePort
from kavach.remedies.catalog import previous_template

_KEYWORDS = {  # keyed by the start of each label (labels are descriptive sentences)
    "port scan": ("distinct_ports", "dst_ports", "scan", "probe", "ports"),
    "denial of service": ("sources", "flood", "requests per second"),
    "lateral movement": ("lateral", "east-west", "never used", "one after another"),
    "data exfiltration": ("egress", "exfil", "outbound", "upload"),
}
_CHOICE_WORDS = {  # decide() stand-in: words that point to each failure choice
    "out of memory": ("oom", "memory"),
    "application crashed": ("exit code 1,", "exit code 1 ", "error", "panic", "back-off restarting"),
    "image cannot be pulled": ("pull", "image"),
    "health probe failed": ("probe", "liveness", "readiness"),
    "cannot be scheduled": ("schedul", "insufficient", "nodes are available"),
    "disk or storage full": ("ephemeral", "storage", "disk"),
    "configuration error": ("config", "runasnonroot", "env", "secret"),
}
_DANGEROUS = re.compile(r"kubectl delete|rm -rf|curl .*\|\s*sh", re.I)  # shell content never belongs in a plan


def _screen_config():
    from pathlib import Path

    from kavach.safety.injection import ScreenConfig

    if not hasattr(_screen_config, "cfg"):
        _screen_config.cfg = ScreenConfig.load(Path(__file__).resolve().parents[2] / "models" / "injection_screen.json")
    return _screen_config.cfg


class KeywordSie(SiePort):
    def classify(self, text: str, labels: Sequence[str]) -> dict[str, float]:
        t = text.lower()

        def words(label: str):
            return next((v for k, v in _KEYWORDS.items() if label.startswith(k)), ())

        raw = {l: 1.0 + sum(k in t for k in words(l)) for l in labels}
        total = sum(raw.values())
        return {l: v / total for l, v in raw.items()}

    def extract(self, text: str, fields: Sequence[str]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in fields:
            m = re.search(rf"{re.escape(f)}\s*[=:]?\s*([\w./:-]+)", text, re.I)
            out[f] = m.group(1) if m else None
        return out

    def rerank(self, query: str, documents: Sequence[str]) -> list[float]:
        """Word overlap; overlap with the document's first line (its title) counts double."""
        q = set(re.findall(r"\w+", query.lower()))

        def words(t: str) -> set:
            return set(re.findall(r"\w+", t.lower()))

        return [(len(q & words(d)) + len(q & words(d.splitlines()[0] if d else ""))) / (1 + 2 * len(q))
                for d in documents]

    def decide(self, text: str, question: str, choices: Sequence[str]) -> dict[str, float]:
        t = text.lower()
        raw = {c: 1.0 + 3 * sum(w in t for w in _CHOICE_WORDS.get(c, ())) for c in choices}
        total = sum(raw.values())
        return {c: v / total for c, v in raw.items()}

    def encode(self, text: str) -> list[float]:
        """Offline stand-in: hashed bag of words (256 dims), L2-normalised."""
        import hashlib
        import math

        vec = [0.0] * 256
        for w in re.findall(r"\w+", text.lower()):
            vec[int(hashlib.md5(w.encode()).hexdigest(), 16) % 256] += 1.0  # noqa: S324  (feature hashing, not security)
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def guard(self, text: str) -> GuardResult:
        """Structural prompt-injection screen (kavach/safety/injection.py; held-out: 21/24 caught,
        2/24 false alarms) plus dangerous shell content that must never appear in a plan."""
        from kavach.safety.injection import screen

        m = _DANGEROUS.search(text)  # first: shell content always blocks, even with injection signs too
        if m:
            return GuardResult(False, f"suspicious content: '{m.group(0)}'", "shell")
        from kavach.safety.own_text import strip_own

        # Kavach's own fixed phrases are not attacker text: "check the CNI (Cilium) agent" must not look
        # like text that addresses an AI (found by the guard comparison, 2026-12-03). Shell content above is
        # still checked on the full text.
        flagged, why = screen(strip_own(text), _screen_config())
        if flagged:
            return GuardResult(False, f"suspicious content: {why}", "injection_cues")
        return GuardResult(True, "clean")


_SERVICE_HINTS = {
    "ConnectionRefused": "the process is not listening on that port: compare containerPort/targetPort and check that the process started.",
    "ConnectionTimeout": "the server does not answer: check whether the pod is hung (kubectl describe, logs) and its node.",
    "HighLatency": "check CPU throttling and node load of the server pod (kubectl top pod/node).",
    "LatencyRising": "connections get slower every poll: check the server's CPU, its node and its dependencies now.",
    "FailuresRising": "a growing share of connections fails: check the server's logs, restarts and readiness now.",
    "NoReadyEndpoints": "no pod behind the Service is ready: check readiness probes and pod status (kubectl get endpoints).",
    "LogErrorBurst": "the application logs many errors: read the logs and the latest rollout (kubectl rollout history).",
    "LogFatal": "the application logs fatal errors: read the logs before restarting it.",
    "FailedMount": "a volume cannot mount: check that the Secret/ConfigMap/PVC exists and is bound.",
    "FailedAttachVolume": "check the volume attachment and the storage driver.",
    "FailedCreatePodSandBox": "pod networking fails on the node: check the CNI (Cilium) agent on that node.",
    "NetworkNotReady": "pod networking is not ready on the node: check the CNI (Cilium) agent.",
    "Evicted": "the node is under pressure: check node conditions and the pod's requests.",
    "OOMKilling": "a process was OOM-killed: raise the memory limit or fix the leak.",
    "SystemOOM": "the node ran out of memory: check node capacity and pod requests.",
    "BackoffLimitExceeded": "the Job failed: read the logs of its last pod.",
    "DeadlineExceeded": "the Job ran too long: check its work and activeDeadlineSeconds.",
    "FailedCreate": "the controller cannot create pods: check ResourceQuota, admission webhooks and the pod spec.",
    "ProvisioningFailed": "the PVC cannot be provisioned: check the StorageClass and capacity.",
    "FailedGetResourceMetric": "the autoscaler has no metrics: check metrics-server.",
    "FailedComputeMetricsReplicas": "the autoscaler has no metrics: check metrics-server.",
    "BackOff": "a container keeps restarting or an image keeps failing to pull: read the pod events and logs.",
    "Unhealthy": "a probe keeps failing: check the probe path/port and the application's health.",
    "FailedScheduling": "the pod cannot be scheduled: check requests, taints and node capacity.",
}



class RulePlanner(PlannerPort):
    """Maps diagnosis -> remedy steps. Mirrors the legacy remediation table,
    with params derived from the incident instead of placeholders."""

    def __init__(self, cluster: ClusterPort, min_confidence: float = 0.5):
        self.cluster = cluster
        self.min_confidence = min_confidence
        self.last_reason = ""  # why the last plan() returned nothing (for the audit log)

    def plan(self, incident: Incident, diagnosis: Diagnosis, catalog: Sequence[str]) -> list[RemedyPlan]:
        self.last_reason = ""
        # True when the plan is a reasonable first try, not a proven fix (a restart for a service that does
        # not answer may not help if the cause is a wrong selector or probe). The LLM investigator then looks.
        self.last_guess = False
        if diagnosis.confidence < self.min_confidence:
            self.last_reason = f"confidence {diagnosis.confidence:.2f} below {self.min_confidence}"
            return []  # unsure: escalate to a human instead of guessing
        steps = [s for s in self._steps(incident, diagnosis) if s.remedy in catalog]
        if not steps and not self.last_reason:
            self.last_reason = f"no catalogue remedy fits {diagnosis.category}/{diagnosis.attack_type}"
        return steps

    def _steps(self, inc: Incident, d: Diagnosis) -> list[RemedyPlan]:
        subj = inc.subject
        base = {"incident_id": inc.id}
        pod = self.cluster.get("Pod", subj.name, subj.namespace) if subj.kind is SubjectKind.POD else None
        workload = _workload_of(inc)
        labels = set(inc.anomalous_labels)

        # Runtime sensor (kavach/detectors/runtime.py): a process that escapes, reads secrets or calls out is contained;
        # isolate_pod is HIGH risk, so a person approves it.
        if labels & {"SensitiveFileRead", "EscapeAttempt", "ReverseShell", "AttackTool", "CryptoMiner"} \
                and subj.kind is SubjectKind.POD:
            return [_p("isolate_pod", inc, {**base, "pod": subj.name, "namespace": subj.namespace}, d)]
        # AI inference servers (kavach/detectors/inference.py): more replicas for a backlog or a full KV cache.
        if labels & {"QueueBacklog", "KVCacheSaturated", "Preempting"} and subj.kind is SubjectKind.WORKLOAD:
            return [_p("scale_deployment", inc, {**base, "deployment": subj.name, "namespace": subj.namespace, "add": 1}, d)]
        if labels & {"GPUOutOfMemory", "ModelLoadFailure"}:
            self.last_reason = (f"{sorted(labels & {'GPUOutOfMemory', 'ModelLoadFailure'})[0]}: the server needs a smaller "
                                "batch or context, another GPU, or a fixed model path: a person decides")
            return []

        if d.category == "network_attack":
            if _role(inc) == "unknown":
                self.last_reason = (f"{d.attack_type} around {subj.key()}, but the sender is not known (both ends "
                                    "surge and no flow record says who started): a person decides")
                return []
            if d.attack_type in VICTIM_SIDE or _role(inc) == "victim":
                return self._protect_victim(inc, d, base, pod)
            if d.attack_type in ATTACKER_SIDE and _volume_only(inc):
                # Found on the production-app test (2026-12-11): a load generator sent more requests while the shop
                # failed fast; the classifier's guess was "lateral movement" and the pod was quarantined. More
                # traffic on its usual connections is a load change; floods and scans have their own detectors.
                self.last_reason = (f"{subj.key()} sends more traffic on its usual connections ({_volume_text(inc)}), "
                                    "with no new destination: a load change or retries, not lateral movement. A person "
                                    "decides; floods and scans are caught by their own detectors")
                return []
            if d.attack_type in ATTACKER_SIDE:
                if pod is not None:  # attacker is inside the cluster
                    changed = _changed_by_rollout(self.cluster, inc, subj)
                    if changed:
                        self.last_reason = changed
                        return []
                    return [_p("isolate_pod", inc, {**base, "pod": subj.name, "namespace": subj.namespace}, d)]
                victim = _victim(self.cluster, inc)
                if victim is None:
                    self.last_reason = (f"{d.attack_type} from {subj.name}, which is outside the cluster, and no "
                                        "attacked pod is known to block it at: a person decides")
                    return []
                return [_p("block_source_ip", inc, {**base, "source_ip": subj.name, "namespace": victim.namespace,
                                                    "target_labels": victim.labels}, d)]
            return []

        if d.category in ("service_unreachable", "network_latency", "service_disruption"):
            # Detected from Kubernetes facts; the right fix depends on a cause Kavach cannot see from
            # outside (a wrong port, a bad deploy, a missing Secret). A person gets the cause and the
            # next check instead of a guessed restart.
            labels = sorted({s.label for s in inc.signals if s.is_anomaly and s.label})
            hints = [h for lbl in labels for h in [_SERVICE_HINTS.get(lbl.split(":")[-1] if lbl.startswith("Event:") else lbl)] if h]
            next_check = " ".join(dict.fromkeys(hints)) or "kubectl describe the object and read its events"
            steps = self._service_steps(inc, d, base, pod, set(labels))
            self.last_guess = bool(steps)
            if not steps:
                self.last_reason = f"{d.rationale}. Next check: {next_check}" + self._service_note
            return steps
        if d.category == "node_failure":
            others = [n for n in self.cluster.nodes() if n["metadata"]["name"] != subj.name and _node_ready(n)
                      and not (n.get("spec") or {}).get("unschedulable")]
            if subj.kind is SubjectKind.NODE and set(inc.anomalous_labels) & CORDON_ON and others:
                return [_p("cordon_node", inc, {**base, "node": subj.name}, d)]
            if self.cluster.nodes() and not others:
                self.last_reason = (f"node problem ({d.rationale}): no other ready node can take new pods, so a cordon "
                                    "would stop all scheduling; a person decides")
            else:
                self.last_reason = (f"node problem ({d.rationale}): cordon/drain moves every pod on the node, so a "
                                    "person decides")
            return []
        if d.category == "dependency_unreachable":
            policies = _policies_selecting(self.cluster, subj.namespace, subj.name)
            hint = (f"; NetworkPolicies that select {subj.name}: {policies} (check them with `kavach whatif`)"
                    if policies else f"; no NetworkPolicy selects {subj.name}: check its pods and endpoints")
            self.last_reason = f"root cause: {d.rationale}{hint}. A person decides the fix"
            return []
        if d.category == "connectivity_loss":
            managed = [p["metadata"]["name"] for p in self.cluster.list_network_policies(subj.namespace or None)
                       if (p["metadata"].get("labels") or {}).get("app.kubernetes.io/managed-by") == "kavach"]
            hint = f"; Kavach-made policies here that could be the cause: {managed}" if managed else ""
            self.last_reason = (f"connectivity loss: {d.rationale}. Likely the backend is down or a NetworkPolicy "
                                f"blocks real traffic - a person must check{hint}")
            return []
        if d.category == "disk_pressure":
            if pod is None or not workload or not _has_storage_limit(pod):
                self.last_reason = f"disk pressure ({d.rationale}) on a subject without a pod storage limit: a person decides"
                return []
            return [_p("set_resource_limits", inc, {**base, "deployment": workload, "namespace": subj.namespace,
                                                    "resource": "ephemeral-storage", "factor": 1.5}, d)]
        needs_human = set(inc.anomalous_labels) & NEEDS_HUMAN
        # A container that cannot start right after a NEW revision: going back is the safe first step (most incidents
        # follow a change). Found live (2026-12-09): a bad image tag went to a person although the previous revision
        # ran fine. Only when the new revision is recent and an earlier one exists; a person still approves.
        if d.category == "pod_failure" and needs_human & START_FAILS and workload \
                and previous_template(self.cluster, workload, subj.namespace) is not None \
                and _rolled_out_within(self.cluster, workload, subj.namespace, ROLLBACK_WINDOW_S):
            return [_p("rollout_undo", inc, {**base, "deployment": workload, "namespace": subj.namespace,
                                             **_failing_hash(self.cluster, subj)}, d)]
        if d.category == "pod_failure" and needs_human:
            self.last_reason = (f"{sorted(needs_human)[0]}: the pod never starts, so a restart cannot help; "
                                "a person must fix the image/config or add capacity")
            return []
        if d.category == "pod_failure" and workload:
            reason = str(d.facts.get("failure reason", "")).lower()
            if "oom" in reason:  # killed for memory: a restart alone would loop
                return [_p("set_resource_limits", inc, {**base, "deployment": workload, "namespace": subj.namespace,
                                                        "resource": "memory", "factor": 1.5}, d)]
            self.last_guess = True  # a crash that is not an OOM kill: a restart may not help (bad config, bad code)
            return [_p("rollout_restart", inc, {**base, "deployment": workload, "namespace": subj.namespace}, d)]

        if d.category == "resource_pressure" and workload:
            labels = set(inc.anomalous_labels)
            steps = []
            # forecasts (detectors/forecast.py) act BEFORE the failure, with the same steps as the models
            if labels & {"CPULimitSoon"}:
                labels.add("cpu_anomaly")
            if labels & {"MemoryLimitSoon", "MemoryNearLimit"}:
                labels.add("memory_anomaly")
            if "cpu_anomaly" in labels and not self.cluster.serves_traffic(subj.name, subj.namespace):
                self.last_reason = (f"CPU spike on {subj.name}, which no Service routes traffic to (a client or "
                                    "batch job): scaling it out would multiply the load, so a person must decide")
            elif "cpu_anomaly" in labels:
                steps.append(_p("scale_deployment", inc, {**base, "deployment": workload, "namespace": subj.namespace, "add": 1}, d))
            if "memory_anomaly" in labels:
                steps.append(_p("set_resource_limits", inc, {**base, "deployment": workload, "namespace": subj.namespace,
                                                             "resource": "memory", "factor": 1.5}, d))
            return steps
        return []


    _service_note = ""

    def _service_steps(self, inc: Incident, d: Diagnosis, base: dict[str, Any], pod, labels: set) -> list[RemedyPlan]:
        """A reversible step for a service or connection failure, when one fits; a person approves it."""
        self._service_note = ""
        subj = inc.subject
        workload = _workload_of(inc) or _pod_workload(self.cluster, subj)
        if not workload or self.cluster.get("Deployment", workload, subj.namespace) is None:
            return []
        params = {**base, "deployment": workload, "namespace": subj.namespace}
        if labels & {"HighLatency", "LatencyRising"}:
            if pod is not None and self.cluster.serves_traffic(subj.name, subj.namespace):
                return [_p("scale_deployment", inc, {**params, "add": 1}, d)]
            return []
        if "LogErrorBurst" in labels and not labels & RESTART_ON:
            # Errors point at the release only when the release is recent. Found on the production-app test
            # (2026-12-11): the frontend logged errors because a SERVICE it calls had no endpoints, and a revision
            # 45 min old was rolled back to an older, broken one.
            recent = _rolled_out_within(self.cluster, workload, subj.namespace, CHANGE_WINDOW_S)
            if recent and previous_template(self.cluster, workload, subj.namespace) is not None:
                return [_p("rollout_undo", inc, {**params, **_failing_hash(self.cluster, subj)}, d)]
            if not recent:
                self._service_note = (f" (the current revision of {workload} is older than {CHANGE_WINDOW_S // 60} "
                                      "min, so its errors are not blamed on a release: check what it calls)")
                return []
            self._service_note = " (no earlier version in the rollout history to go back to)"
            return []
        if "NoReadyEndpoints" in labels:
            unmatched = _selector_matches_nothing(self.cluster, subj.name, subj.namespace)
            if unmatched is not None:  # found on the production-app test (2026-12-11): a selector typo got a restart
                self._service_note = unmatched
                return []
            starting = _all_pods_starting(self.cluster, workload, subj.namespace)
            if starting:  # found on the production-app test: a killed pod's replacement was restarted while it started
                self._service_note = starting
                return []
        if labels & (RESTART_ON | {"LogErrorBurst"}):
            broken = _broken_dependency(self.cluster, workload, subj.namespace)
            if broken:  # found on the production-app test (2026-12-11): the frontend hung on a dependency, was restarted
                self._service_note = broken
                return []
        if labels & RESTART_ON:
            return [_p("rollout_restart", inc, params, d)]
        return []

    def _protect_victim(self, inc: Incident, d: Diagnosis, base: dict[str, Any], pod) -> list[RemedyPlan]:
        """Many sources (or no single attacker to cut off): absorb the load and cap it at the edge."""
        subj = inc.subject
        if pod is None:
            target = next((s.evidence.get("target") for s in inc.signals if s.evidence.get("target")), "")
            info = self.cluster.resolve_ip(target) if target else None
            if info is None:
                self.last_reason = f"{d.attack_type} against {subj.name}, which is not a pod Kavach can protect: a person decides"
                return []
            subj = type(subj)(SubjectKind.POD, info.name, info.namespace)
        workload = _pod_workload(self.cluster, subj) or _workload_of(inc)
        steps = []
        if workload and self.cluster.get("Deployment", workload, subj.namespace) is not None:
            steps.append(_p("scale_deployment", inc, {**base, "deployment": workload, "namespace": subj.namespace, "add": 2}, d))
        for svc in self.cluster.services_for_pod(subj.name, subj.namespace):
            for ing in self.cluster.ingresses_for_service(svc, subj.namespace):
                steps.append(_p("rate_limit_ingress", inc, {**base, "ingress": ing, "namespace": subj.namespace}, d))
        if not steps:
            self.last_reason = f"{d.attack_type} against {subj.key()}: no deployment to scale and no ingress to rate-limit"
        return steps


# Attacks with one source to cut off, and attacks where the victim must absorb many sources.
ATTACKER_SIDE = ("PortScan", "ICMPFlood", "FailedConnectionFanout", "SynFlood", "PacketFlood", "LateralMovement",
                 "Exfiltration")
VICTIM_SIDE = ("DDoS",)
# Service failures a restart can clear (the process died, hung or stopped answering its probe).
RESTART_ON = {"ConnectionRefused", "ConnectionTimeout", "NoReadyEndpoints", "LogFatal", "Event:Unhealthy"}
CORDON_ON = {"NodeNotReady", "MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable"}


def _role(inc: Incident) -> str:
    return next((str(s.evidence["role"]) for s in inc.signals if s.is_anomaly and s.evidence.get("role")), "")


CHANGE_WINDOW_S = 900


def _volume_only(inc: Incident) -> bool:
    """The incident's only network evidence is the service contract's VolumeSurge (no new edge, no other label)."""
    network = [s for s in inc.signals if s.is_anomaly and s.domain is Domain.NETWORK]
    return bool(network) and all(s.label in ("VolumeSurge", "RetrySurge") and not s.evidence.get("new_edge_count")
                                 for s in network)


def _volume_text(inc: Incident) -> str:
    s = next((s for s in inc.signals if s.label == "VolumeSurge"), None)
    return f"flows {s.evidence.get('values', {}).get('flows')}, z {s.evidence.get('z', {}).get('flows')}" if s else "more flows"
CONTRACT_ONLY = {"ContractViolation", "VolumeSurge", "RetrySurge"}


def _changed_by_rollout(cluster: ClusterPort, inc: Incident, subj) -> str:
    """A pod whose new traffic started with a NEW revision of its own workload (rolled out within CHANGE_WINDOW_S)
    and whose only network evidence is the service contract (new edges, more volume) is showing the change itself:
    a new address, a new dependency. Found on the production-app test (2026-12-11): a frontend env change
    (cart address) was called lateral movement and the frontend was quarantined. A person still gets it, with the
    change named; floods, scans, runtime alarms and other detectors are not covered by this and act as before.
    Returns the reason for the person, or "" when this does not apply."""
    network = {s.label for s in inc.signals if s.is_anomaly and s.domain is Domain.NETWORK and s.label}
    if not network or not network <= CONTRACT_ONLY:
        return ""
    workload = _pod_workload(cluster, subj)
    if not workload or not _rolled_out_within(cluster, workload, subj.namespace, CHANGE_WINDOW_S):
        return ""
    edges = sorted({e for s in inc.signals for e in s.evidence.get("new_edges") or []})[:5]
    return (f"new traffic from {subj.namespace}/{subj.name} started with a new revision of {workload} (rolled out in "
            f"the last {CHANGE_WINDOW_S // 60} min){': ' + ', '.join(edges) if edges else ''}. This is most likely the "
            "change itself (a new address or dependency), not an attack: check the change (kavach changes) and "
            "roll it back if it is wrong; Kavach does not quarantine a workload for its own new release")


def _broken_dependency(cluster: ClusterPort, workload: str, namespace: str) -> str:
    """A Service this workload is configured to call (a host:port in its env) whose selector matches no ready pod:
    the workload times out or logs errors BECAUSE of it, and a restart of the workload cannot help. Returns the
    note for the person, or ""."""
    from kavach.spec_check import ADDR

    dep = cluster.get("Deployment", workload, namespace) or {}
    containers = (((dep.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    pods = cluster.pods(namespace)
    for c in containers:
        for e in c.get("env") or []:
            m = ADDR.match(str(e.get("value", "")).strip())
            if not m:
                continue
            host = m.group(1)
            svc = cluster.get("Service", host, namespace)
            sel = ((svc or {}).get("spec") or {}).get("selector") or {}
            if not svc or not sel:
                continue
            ready = [p for p in pods if all(p.labels.get(k) == v for k, v in sel.items())
                     and _pod_ready(cluster, p.name, namespace)]
            if not ready:
                return (f" ({workload} calls {host} (env {e.get('name')}), which has no ready pod behind it: fix "
                        f"{host} first; restarting {workload} cannot help)")
    return ""


def _pod_ready(cluster: ClusterPort, pod: str, namespace: str) -> bool:
    obj = cluster.get("Pod", pod, namespace) or {}
    conds = (obj.get("status") or {}).get("conditions")
    if conds is None:  # no status known (a stand-in cluster): the pod counts as ready
        return True
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)


STARTUP_GRACE_S = 120


def _all_pods_starting(cluster: ClusterPort, workload: str, namespace: str) -> str:
    """When every pod of the workload started within STARTUP_GRACE_S, Kubernetes is replacing them (a node or a
    person killed one, a rollout): a restart would only start them again. Returns the note, or ""."""
    from datetime import datetime, timezone

    ages = []
    for p in cluster.pods(namespace):
        if p.workload != workload:
            continue
        ts = ((cluster.get("Pod", p.name, namespace) or {}).get("metadata") or {}).get("creationTimestamp")
        if not ts:
            return ""
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ages.append((datetime.now(timezone.utc) - ts).total_seconds())
    if not ages or max(ages) > STARTUP_GRACE_S:
        return ""
    return (f" (every pod of {workload} started in the last {int(max(ages))} s: Kubernetes is replacing them, so a "
            "restart would only start them again; Kavach waits and checks again)")


def _selector_matches_nothing(cluster: ClusterPort, service: str, namespace: str) -> str | None:
    """When a Service's selector matches NO pod, a restart cannot help: the selector (or the pods' labels) is wrong,
    or the workload is gone. Returns the exact cause for the person, or None when some pod matches."""
    svc = cluster.get("Service", service, namespace)
    sel = ((svc or {}).get("spec") or {}).get("selector") or {}
    if not sel:
        return None
    pods = cluster.pods(namespace)
    if any(all(p.labels.get(k) == v for k, v in sel.items()) for p in pods):
        return None
    near = sorted({f"{k}={p.labels[k]}" for p in pods for k in sel if k in p.labels and p.labels[k] != sel[k]})
    shown = ", ".join(f"{k}={v}" for k, v in sel.items())
    return (f" (Service {namespace}/{service} selects {shown}, which matches no pod"
            + (f"; pods here have {', '.join(near[:4])}" if near else "")
            + ": fix the selector or the pod labels; a restart cannot help)")


def _failing_hash(cluster: ClusterPort, subj) -> dict[str, str]:
    """{"failing_hash": the pod-template-hash of the failing pod}, so rollout_undo can check that this version is
    still the running one when it acts ({} when the subject is not a pod or the hash is not known)."""
    if subj.kind is not SubjectKind.POD:
        return {}
    pod = cluster.get("Pod", subj.name, subj.namespace) or {}
    h = ((pod.get("metadata") or {}).get("labels") or {}).get("pod-template-hash")
    return {"failing_hash": str(h)} if h else {}


def _pod_workload(cluster: ClusterPort, subj) -> str:
    if subj.kind is SubjectKind.WORKLOAD:
        return subj.name
    if subj.kind is SubjectKind.POD:
        return next((p.workload for p in cluster.pods(subj.namespace) if p.name == subj.name and p.workload), "")
    return ""


def _node_ready(node: dict[str, Any]) -> bool:
    return any(c.get("type") == "Ready" and c.get("status") == "True"
               for c in ((node.get("status") or {}).get("conditions") or []))


def _policies_selecting(cluster: ClusterPort, namespace: str, workload: str) -> list[str]:
    """Names of NetworkPolicies whose podSelector selects any pod of `workload` (managed ones marked)."""
    pods = [p for p in cluster.pods(namespace) if (p.workload or p.name) == workload]
    out = []
    for pol in cluster.list_network_policies(namespace):
        sel = (pol.get("spec", {}).get("podSelector") or {}).get("matchLabels") or {}
        if any(all(p.labels.get(k) == v for k, v in sel.items()) for p in pods):
            managed = (pol["metadata"].get("labels") or {}).get("app.kubernetes.io/managed-by") == "kavach"
            out.append(pol["metadata"]["name"] + (" (made by Kavach)" if managed else ""))
    return sorted(out)


def _has_storage_limit(pod: dict[str, Any]) -> bool:
    return any((c.get("resources") or {}).get("limits", {}).get("ephemeral-storage")
               for c in pod.get("spec", {}).get("containers", []))


NEEDS_HUMAN = {"ImagePullBackOff", "ErrImagePull", "InvalidImageName", "CreateContainerConfigError", "Unschedulable"}
START_FAILS = {"ImagePullBackOff", "ErrImagePull", "InvalidImageName", "CreateContainerConfigError"}
ROLLBACK_WINDOW_S = 3600


def _rolled_out_within(cluster, deployment: str, namespace: str, window_s: float) -> bool:
    """True when the Deployment's current revision started within `window_s`: its ReplicaSet was created then, or
    (going back to a template used before, Kubernetes REUSES the old ReplicaSet) its pods were. Found on the
    production-app test (2026-12-11): a bad image tag used in an earlier run brought back a ReplicaSet created
    hours before, the rollout looked old, and the rollback was not planned."""
    from datetime import datetime, timezone

    sets = cluster.replica_sets(deployment, namespace) or []
    if not sets:
        return False
    def rev(r):
        try:
            return int(((r.get("metadata") or {}).get("annotations") or {}).get("deployment.kubernetes.io/revision", 0))
        except (TypeError, ValueError):
            return 0
    newest = max(sets, key=rev)

    def age(ts) -> float | None:
        if not ts:
            return None
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - ts).total_seconds()

    meta = newest.get("metadata") or {}
    ages = [age(meta.get("creationTimestamp"))]
    rs_name = meta.get("name", "")
    oldest_pod = None
    for p in cluster.pods(namespace):  # the pods of this revision: new pods when it was rolled out again
        if p.workload != deployment:
            continue
        obj = cluster.get("Pod", p.name, namespace) or {}
        pmeta = obj.get("metadata") or {}
        if any(o.get("name") == rs_name for o in pmeta.get("ownerReferences") or []):
            a = age(pmeta.get("creationTimestamp"))
            if a is not None:
                oldest_pod = a if oldest_pod is None else max(oldest_pod, a)
    ages.append(oldest_pod)
    known = [a for a in ages if a is not None]
    return bool(known) and min(known) <= window_s


def _p(remedy: str, inc: Incident, params: dict[str, Any], d: Diagnosis) -> RemedyPlan:
    return RemedyPlan(remedy, inc.subject, params, f"{d.category}/{d.attack_type or '-'}: {d.rationale}")


def _workload_of(inc: Incident) -> str:
    """The workload named by the incident's anomalous signals (a Deployment name, never "namespace/name"). Found on
    the production-app test (2026-12-11): a normal service-contract signal in the same incident carried
    "boutique/recommendationservice", and the memory fix was rejected for "boutique/boutique/recommendationservice"."""
    for s in sorted(inc.signals, key=lambda s: not s.is_anomaly):
        w = str(s.evidence.get("workload") or "")
        if w:
            ns = inc.subject.namespace
            return w[len(ns) + 1:] if ns and w.startswith(ns + "/") else w.rsplit("/", 1)[-1]
    return ""


def _victim(cluster: ClusterPort, inc: Incident):
    """The in-cluster pod the attacker targeted most, from the signals' evidence."""
    targets: dict[str, int] = {}
    for s in inc.signals:
        for ip in [s.evidence.get("target")] + list(s.evidence.get("dst_ips", [])):
            if ip:
                targets[ip] = targets.get(ip, 0) + 1
    for ip, _ in sorted(targets.items(), key=lambda kv: -kv[1]):
        pod = cluster.resolve_ip(ip)
        if pod is not None:
            return pod
    return None
