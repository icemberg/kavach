"""Signals -> incidents -> diagnosis.

Correlator: resolves IPs to pods and groups every signal about the same subject
into one Incident, so 7 detectors agreeing on one pod become one alert with
high confidence instead of 7 alerts.

Diagnoser: names what is wrong. Attack type comes from the rule detector when
it fired; otherwise SIE classifies a text description of the evidence.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Sequence

from kavach.domain.models import Diagnosis, Domain, Incident, Signal, Subject, SubjectKind
from kavach.ports import ClusterPort, SiePort

ATTACK_LABELS = ("PortScan", "DDoS", "ICMPFlood", "FailedConnectionFanout", "SynFlood", "PacketFlood")
# Detector labels that name an attack type directly (no model guess needed). The service contract
# flags a pod that talks to destinations or ports it never used: lateral movement (live: section 11).
ATTACK_ALIASES = {"ContractViolation": "LateralMovement"}
RUNTIME_LABELS = ("SensitiveFileRead", "EscapeAttempt", "ReverseShell", "AttackTool", "CryptoMiner")
INFERENCE_LABELS = ("QueueBacklog", "KVCacheSaturated", "Preempting", "GPUOutOfMemory", "ModelLoadFailure")
# Descriptive, clearly distinct labels: the SIE classify example shows overlapping
# short labels confuse GLiClass.
SIE_CATEGORIES = (
    "port scan: one source probes many ports or hosts",
    "denial of service: a flood of traffic or requests overwhelms a service",
    "lateral movement: a pod reaches internal services it never used before",
    "data exfiltration: a large outbound transfer to an unknown host",
    "benign: normal, expected traffic",
)
_SIE_TO_ATTACK = {
    SIE_CATEGORIES[0]: "PortScan",
    SIE_CATEGORIES[1]: "DDoS",
    SIE_CATEGORIES[2]: "LateralMovement",
    SIE_CATEGORIES[3]: "Exfiltration",
}
# SIE decide (typed choice) for "why is this pod failing" -> the code the planner acts on.
FAILURE_CHOICES = {
    "out of memory": "OOMKilled",
    "application crashed": "AppError",
    "image cannot be pulled": "ImagePullBackOff",
    "health probe failed": "ProbeFailed",
    "cannot be scheduled": "Unschedulable",
    "disk or storage full": "StorageFull",
    "configuration error": "ConfigError",
}
FAILURE_QUESTION = "Why is this Kubernetes pod failing?"
# Termination reasons the kubelet reports as a field (pod status), mapped to planner codes.
REPORTED_REASONS = {"oomkilled": "OOMKilled", "error": "AppError", "containercannotrun": "ConfigError",
                    "createcontainerconfigerror": "ConfigError", "evicted": "StorageFull"}


def _reported_reason(text: str):
    import re

    m = re.search(r"failure reason (\w+)", text, re.I)  # written by the pod source from status.lastState
    return REPORTED_REASONS.get(m.group(1).lower()) if m else None


class Correlator:
    """`min_agreement` distinct anomalous detectors are needed to open an
    incident, unless one of them is in `sufficient_alone` (high-precision
    detectors). No single noisy model can page a human or trigger an action."""

    def __init__(self, cluster: ClusterPort, min_agreement: int = 2,
                 sufficient_alone: Sequence[str] = ("attack_type_rules", "pod_status_rules", "pod_failure_lstm",
                                                    "node_conditions", "disk_forecast", "connectivity_baseline",
                                                    # resource_anomaly:cpu is a supporting vote only: alone it opened 3 incidents
                                                    # live, all noise; a real CPU hog is caught first by exhaustion_forecast
                                                    # (54 s, before the CPU model; eval section 27)
                                                    "resource_anomaly:memory",
                                                    # live: 5/5 attacks, 0 innocent hosts, 0/52 benign ticks
                                                    # (docs/DETECTION_EVAL.md section 11); network fixes are
                                                    # HIGH risk, so a person still approves every one
                                                    "service_contract",
                                                    # Kubernetes facts (events, endpoints, TCP handshakes) and
                                                    # per-pod log baselines; their incidents go to a person
                                                    "tcp_handshake", "k8s_events", "service_endpoints",
                                                    # runtime sensor rules name the process: high precision
                                                    "runtime_sensor", "inference_health",
                                                    # kernel packet counters vs each pod's own rate (section 14)
                                                    "packet_rate",
                                                    # a trend to a fixed container limit (like disk_forecast)
                                                    "exhaustion_forecast",
                                                    "log_errors")):
        self.cluster = cluster
        self.min_agreement = min_agreement
        self.sufficient_alone = set(sufficient_alone)

    def _actionable(self, signals: Sequence[Signal]) -> bool:
        # Cluster-wide signals (traffic-graph model) do not name a host, so they
        # may raise confidence but never count as a vote ON a host. Measured on
        # May-2022: counting them made every host the RandomForest flagged during
        # an attack minute an incident (32 innocent hosts in 90 min).
        voters = {s.detector for s in signals if s.is_anomaly and s.subject.kind is not SubjectKind.CLUSTER}
        return len(voters) >= self.min_agreement or bool(voters & self.sufficient_alone)

    def _canonical(self, s: Subject) -> Subject:
        if s.kind is SubjectKind.IP:
            pod = self.cluster.resolve_ip(s.name)
            if pod is not None:
                return Subject(SubjectKind.POD, pod.name, pod.namespace)
        return s

    def group(self, signals: Sequence[Signal]) -> dict[Subject, list[Signal]]:
        """All signals per canonical subject, unfiltered. Cluster-wide signals
        (traffic-graph model) are attached to every network subject and also
        kept under the cluster subject."""
        by_subject: dict[Subject, list[Signal]] = defaultdict(list)
        cluster_wide: list[Signal] = []
        for sig in signals:
            if sig.subject.kind is SubjectKind.CLUSTER:
                cluster_wide.append(sig)
            else:
                by_subject[self._canonical(sig.subject)].append(sig)
        for sigs in by_subject.values():
            if any(s.domain is Domain.NETWORK for s in sigs):
                sigs.extend(cluster_wide)
        if cluster_wide:
            by_subject[Subject(SubjectKind.CLUSTER, "traffic")] = list(cluster_wide)
        return dict(by_subject)

    # A server that stops answering makes its clients retry: their flow volume jumps. Found on the production-app
    # test (Online Boutique, 2026-12-11): the frontend stalled for a moment, the load generator's retries looked like
    # a "volume surge" to the service contract, and the load generator was planned for quarantine as lateral movement.
    UNANSWERED = ("ConnectionTimeout", "ConnectionRefused", "FailuresRising")

    def _retry_symptoms(self, signals: Sequence[Signal]) -> list[Signal]:
        """A client of a server that does not answer (same tick), whose ONLY contract anomaly is more traffic (no new
        edge, port or host), is retrying: a symptom of the server, not an attack. Its VolumeSurge is kept as
        evidence (label RetrySurge) but does not vote. Every other detector on that client still votes, so a flood,
        a scan or a new edge still opens an incident."""
        stalled: dict[str, str] = {}
        for s in signals:
            if s.is_anomaly and s.detector == "tcp_handshake" and s.label in self.UNANSWERED:
                for client in s.evidence.get("clients") or []:
                    stalled[str(client)] = s.subject.name
            if s.is_anomaly and s.label == "ConnectivityLoss" and s.subject.kind is SubjectKind.IP:
                stalled.setdefault(s.subject.name, ",".join(s.evidence.get("dst_ips") or []) or "its server")
        if not stalled:
            return list(signals)
        out = []
        for s in signals:
            if (s.is_anomaly and s.label == "VolumeSurge" and s.subject.kind is SubjectKind.IP
                    and s.subject.name in stalled and not s.evidence.get("new_edge_count")):
                s = replace(s, is_anomaly=False, label="RetrySurge",
                            evidence={**s.evidence, "symptom_of": stalled[s.subject.name]})
            out.append(s)
        return out

    def correlate(self, signals: Sequence[Signal]) -> list[Incident]:
        grouped = self.group(self._retry_symptoms(signals))
        cluster_key = Subject(SubjectKind.CLUSTER, "traffic")
        incidents = [Incident(s, sigs) for s, sigs in grouped.items() if s != cluster_key and self._actionable(sigs)]
        cluster_sigs = grouped.get(cluster_key, [])
        if not any(Domain.NETWORK in i.domains for i in incidents) and any(s.is_anomaly for s in cluster_sigs):
            incidents.append(Incident(cluster_key, list(cluster_sigs)))
        return incidents


class Diagnoser:
    def __init__(self, sie: SiePort, runbooks: dict[str, str] | None = None, min_confidence: float = 0.5):
        self.sie = sie
        self.runbooks = runbooks or {}
        self.min_confidence = min_confidence

    def diagnose(self, inc: Incident) -> Diagnosis:
        anomalous = [s for s in inc.signals if s.is_anomaly]
        domains = {s.domain for s in anomalous}
        # Rules that name the process or the metric (runtime sensor, inference servers) are high precision: their
        # own category and full confidence. Found live (2026-12-09): runtime alarms went through the network-attack
        # branch, which does not know their labels, got confidence 0.20, and every one went to a person unplanned.
        runtime = [s for s in anomalous if s.label in RUNTIME_LABELS]
        inference = [s for s in anomalous if s.label in INFERENCE_LABELS]
        if runtime:
            s = runtime[0]
            ev = s.evidence
            why = (f"{s.label}: {ev.get('meaning', '')} (process {ev.get('binary', '?')}"
                   + (f", file {ev['path']}" if ev.get("path") else "") + ")")
            return Diagnosis(inc.id, "runtime_threat", s.label, 1.0, why, self._runbook(inc, "runtime_threat", s.label))
        if inference:
            why = "; ".join(f"{s.label}: {s.evidence.get('meaning', '')}" for s in inference)
            return Diagnosis(inc.id, "inference_overload", None, 1.0, why, self._runbook(inc, "inference_overload", None))
        if Domain.NETWORK in domains:
            category, attack, conf, why = self._network(inc, anomalous)
        elif any(s.label == "DependencyUnreachable" for s in anomalous):
            ev = next(s.evidence for s in anomalous if s.label == "DependencyUnreachable")
            category, attack, conf = "dependency_unreachable", None, 1.0
            ports = ev["ports"]
            shown = ", ".join(map(str, ports[:5])) + (f" and {len(ports) - 5} more" if len(ports) > 5 else "")
            why = (f"{len(ev['clients'])} client(s) can no longer reach {inc.subject.namespace}/{inc.subject.name} "
                   f"on port(s) {shown}: one cause, not {len(ev['clients'])} separate problems")
        elif any(s.label == "ConnectivityLoss" for s in anomalous):
            ev = next(s.evidence for s in anomalous if s.label == "ConnectivityLoss")
            category, attack, conf = "connectivity_loss", None, 1.0
            why = (f"traffic to port {ev['dst_port']} that worked {ev['last_worked_ticks_ago']} tick(s) ago is now "
                   f"dropped ({ev['dropped']} attempts)")
        elif Domain.NODE in domains:
            ev = next(s.evidence for s in anomalous if s.domain is Domain.NODE)
            category, attack, conf, why = "node_failure", None, 1.0, f"node conditions: {ev['conditions']}"
        elif Domain.STORAGE in domains and Domain.POD_HEALTH not in domains:
            ev = next(s.evidence for s in anomalous if s.domain is Domain.STORAGE)
            category, attack, conf = "disk_pressure", None, 1.0
            eta = ev["minutes_to_full"]
            why = (f"disk {ev['used_mib']}/{ev['limit_mib']} MiB ({ev['used_ratio']:.0%})"
                   + (f", growing {ev['growth_mib_per_min']} MiB/min, full in {eta} min" if eta is not None
                      else ", not growing now"))
        elif Domain.POD_HEALTH in domains:
            facts = self._event_facts(anomalous)
            category, attack, conf = "pod_failure", None, inc.confidence
            why = "pod-failure model flagged the pod" + (f"; events say {facts}" if facts else "")
            runbook = self._runbook(inc, category, attack, extra=str(facts.get("failure reason", "")))
            return Diagnosis(inc.id, category, attack, round(conf, 3), why, runbook, facts)
        elif Domain.RESOURCE in domains or not (domains & {Domain.CONNECTIVITY, Domain.SERVICE}):
            labels = sorted({s.label for s in anomalous if s.label})
            category, attack, conf, why = "resource_pressure", None, inc.confidence, f"resource model flagged {labels}"
            # A forecast that the limit is minutes away, with use already near it, is a measured trend to a fixed
            # limit: strong on its own (found on the production-app test, 2026-12-11: 417 of 450 MiB, 0.2 min to the
            # limit, was sent to a person at confidence 0.33 because no other model had voted yet)
            if any(s.label in ("MemoryLimitSoon", "CPULimitSoon") and float(s.evidence.get("used_ratio") or 0) >= 0.85
                   and float(s.evidence.get("minutes_to_limit") or 99) <= 10 for s in anomalous):
                conf = 1.0
                why += " (the limit is minutes away)"
        elif Domain.CONNECTIVITY in domains:  # TCP handshakes: refused, unanswered or slow
            sig = next(s for s in anomalous if s.domain is Domain.CONNECTIVITY)
            ev = sig.evidence
            slow = sig.label in ("HighLatency", "LatencyRising")
            category = "network_latency" if slow else "service_unreachable"
            attack, conf = None, 1.0
            detail = (f"handshake {ev['handshake_ms']} ms, usual {ev['usual_ms']} ms" if slow else
                      f"{ev['refused']} refused and {ev['unanswered']} unanswered of {ev['attempts']} attempts")
            why = f"{sig.label} on port {ev['port']}: {ev['meaning']} ({detail}; clients {ev['clients']})"
        else:  # Domain.SERVICE: Kubernetes events, Service endpoints, log error bursts
            sigs = [s for s in anomalous if s.domain is Domain.SERVICE]
            category, attack, conf = "service_disruption", None, 1.0
            why = "; ".join(f"{s.label}: {s.evidence.get('meaning', '')}" for s in sigs)
        return Diagnosis(inc.id, category, attack, round(conf, 3), why, self._runbook(inc, category, attack))

    EVENT_FIELDS = ("container name", "exit code")

    def _event_facts(self, anomalous: list[Signal]) -> dict[str, object]:
        """Kubernetes event text (free text) -> facts the planner acts on.
        SIE decide answers "why is it failing" as a choice (measured: span
        extraction of a 'failure reason' got 1/12); SIE extract pulls named
        fields (container, exit code) for the receipt."""
        texts = [t for s in anomalous for t in s.evidence.get("events", [])]
        if not texts:
            return {}
        text = " ".join(texts)[:1500]
        reported = _reported_reason(text)
        if reported:  # Kubernetes reported the reason as a field: a fact beats any model guess
            facts: dict[str, object] = {"failure reason": reported, "failure reason source": "kubernetes"}
        else:  # free-text events only: SIE decide answers "why is it failing" as a choice
            probs = self.sie.decide(text, FAILURE_QUESTION, list(FAILURE_CHOICES))
            best = max(probs, key=probs.get)
            facts = {"failure reason": FAILURE_CHOICES[best], "failure reason source": "SIE decide",
                     "failure reason confidence": round(probs[best], 2)}
        extracted = self.sie.extract(text, self.EVENT_FIELDS)
        facts.update({k: extracted[k] for k in self.EVENT_FIELDS if extracted.get(k)})  # only what was asked
        return facts

    def _network(self, inc: Incident, anomalous: list[Signal]):
        typed = [ATTACK_ALIASES.get(s.label, s.label) for s in anomalous if s.label in ATTACK_LABELS or s.label in ATTACK_ALIASES]
        if typed:
            attack = max(set(typed), key=typed.count)
            return "network_attack", attack, max(inc.confidence, 0.8), f"rule detector matched {attack}"
        scores = self.sie.classify(_describe(inc), SIE_CATEGORIES)
        best = max(scores, key=scores.get)
        attack = _SIE_TO_ATTACK.get(best)
        why = f"no rule matched; SIE classified evidence as '{best.split(':')[0]}' ({scores[best]:.2f})"
        return "network_attack" if attack else "network_anomaly", attack, scores[best] * inc.confidence, why

    def _runbook(self, inc: Incident, category: str, attack: str | None, extra: str = "") -> str | None:
        """SIE rerank picks the runbook that best matches the incident type. The
        query holds no per-incident numbers, so repeated incident types hit the
        adapter cache and cost no extra credits."""
        if not self.runbooks:
            return None
        names = list(self.runbooks)
        words = [category, attack or "", extra] + [l for l in inc.anomalous_labels if l != attack]
        query = " ".join(_plain_words(w) for w in words if w)
        scores = self.sie.rerank(query, [self.runbooks[n] for n in names])
        return names[max(range(len(names)), key=scores.__getitem__)]


def _plain_words(name: str) -> str:
    """'PortScan' -> 'port scan', 'cpu_anomaly' -> 'cpu anomaly'."""
    import re

    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name).replace("_", " ").lower()


def _describe(inc: Incident) -> str:
    """Plain-text evidence for SIE. Built only from numbers and our own field
    names - never raw log text - so it cannot carry an injected instruction."""
    parts = [f"subject {inc.subject.kind.value} in namespace '{inc.subject.namespace}'"]
    for s in inc.signals:
        if s.is_anomaly:
            ev = ", ".join(f"{k}={v}" for k, v in sorted(s.evidence.items()) if isinstance(v, (int, float, list)))
            parts.append(f"{s.detector} score {s.score:.2f}: {ev}")
    return "; ".join(parts)
