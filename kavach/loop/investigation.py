"""Asking the LLM investigator, screening the untrusted text it reads, and binding its plan to the incident's own objects."""
from __future__ import annotations

import enum
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Set

from kavach import telemetry
from kavach.correlation import Correlator, Diagnoser
from kavach.detectors.base import (
    ConnectivityBatch, DetectorRegistry, EventBatch, FlowBatch, HandshakeBatch, PacketBatch, LogBatch, NodeBatch, PodBatch,
    ResourceBatch, ServiceBatch, StorageBatch,
)
from kavach.detectors.health import ModelHealthMonitor
from kavach.incident_memory import ESCALATED, FAILED, VERIFIED, IncidentMemory, summarize
from kavach.domain.models import (Domain, FlowRecord, GuardVerdict, Incident, RemedyPlan, Signal, Subject,
                                  SubjectKind)
from kavach.ports import (
    ApprovalPort, AuditLog, ClusterPort, EventSource, FlowSource, LogSource, NodeSource, PlannerPort, PodSource,
    ResourceSource, ServiceSource, StorageSource,
)
from kavach.remedies.catalog import QUARANTINE_LABEL, QUARANTINE_POLICY
from kavach.rootcause import RootCauseLocalizer
from kavach.proof import write_bundle
from kavach.remedies.base import RemedyError, _key as _change_key, undo_steps
from kavach.remedies.catalog import RemedyCatalog
from kavach.safety.autonomy import ApprovalPolicy
from kavach.learning import PREFIX as LEARNED
from kavach.safety.guards import ActionBudgetGuard, GuardChain, GuardContext, to_netpol_flows
from kavach.verification import PolicySimulationVerifier, RescoreTracker

log = logging.getLogger("kavach.controller")


from kavach.loop.common import _contains, _labels, _pod_ips, _watch_key  # noqa: F401


class InvestigationMixin:
    UNTRUSTED_KEYS = ("events", "logs")  # signal evidence that carries text an attacker can write

    def _screen_untrusted(self, incident: Incident) -> List[Dict[str, str]]:
        if self.injection_screen is None:
            return []
        texts = [t for s in incident.signals for key in self.UNTRUSTED_KEYS
                 for t in (s.evidence.get(key, []) or []) if isinstance(t, str)]
        if hasattr(self.injection_screen, "prefetch"):
            self.injection_screen.prefetch(texts)  # one embedding request for all of them
        flagged, seen = [], set()
        for s in incident.signals:
            for key in self.UNTRUSTED_KEYS:
                for text in s.evidence.get(key, []) or []:
                    if not isinstance(text, str) or text in seen:
                        continue
                    seen.add(text)
                    level, why = self.injection_screen.assess(text)
                    if level != "clean":
                        flagged.append({"level": level, "score": why, "source": key, "excerpt": text[:200]})
        return flagged

    def _investigate(self, incident: Incident, diagnosis, plans: List[RemedyPlan]):
        """Run the LLM investigator once for this incident, within the hourly limit. None if it did not run."""
        if self.investigator is None or incident.subject.kind is SubjectKind.CLUSTER:
            return None  # a cluster-wide traffic signal names no object the read tools could look at
        now = time.time()
        self._investigations = [t for t in self._investigations if now - t < 3600]
        if len(self._investigations) >= self.max_investigations_per_hour:
            self.audit.record("investigation_skipped", {"incident": incident.id, "reason": "hourly investigation limit"})
            return None
        self._investigations.append(now)
        labels = sorted({s.label for s in incident.signals if s.is_anomaly and s.label})
        meaning = sorted({str(s.evidence.get("meaning", "")) for s in incident.signals if s.evidence.get("meaning")})
        rule = (f"would try {[p.remedy for p in plans]} (a guess)" if plans else
                getattr(self.planner, "last_reason", "") or "no fix")
        alarm = "\n".join([
            f"Subject: {incident.subject.key()}",
            f"Alarm labels: {labels}",
            f"Detectors: {sorted({s.detector for s in incident.signals if s.is_anomaly})}",
            f"Meaning: {meaning}",
            f"Kavach's diagnosis: {diagnosis.category}: {diagnosis.rationale}",
            f"Rule planner: {rule}",
        ])
        try:
            rep = self.investigator.investigate(alarm, self.catalog.names(), namespace=incident.subject.namespace or None)
        except Exception as e:  # noqa: BLE001 - an investigator failure must never stop the loop
            self.audit.record("investigation", {"incident": incident.id, "error": str(e)[:200]})
            return None
        if rep.tainted:
            self._tainted.setdefault(incident.id, []).extend(
                {"level": "warn", "score": "flagged", "source": "investigator tool output", "excerpt": t.flagged[0][:200]}
                for t in rep.steps if t.flagged)
        self.audit.record("investigation", {"incident": incident.id, **rep.to_dict(), "alarm": alarm})
        return rep

    def _plan_from(self, rep, incident: Incident) -> Optional[RemedyPlan]:
        fix = rep.fix or {}
        if rep.unsure or fix.get("type") != "catalogue" or fix.get("remedy") not in self.catalog.names():
            return None
        params = {k: v for k, v in (fix.get("params") or {}).items() if isinstance(k, str)}
        ok, why = self._bound(params, incident)
        if not ok:  # the model may name any object; only objects of THIS incident may be changed
            self.audit.record("plan_rejected", {"incident": incident.id, "remedy": fix.get("remedy"),
                                                "reason": f"LLM fix parameter not bound to the incident: {why}"})
            return None
        params["incident_id"] = incident.id
        self._llm_plans.add(incident.id)
        return RemedyPlan(fix["remedy"], incident.subject, params, f"LLM investigator: {rep.root_cause}")

    def _bound(self, params: Dict, incident: Incident) -> tuple:
        """Every object a model-proposed fix names must come from trusted state about this incident, never from
        text the model read: the incident's namespace, its workload's Deployment, its own pods, its node, an IP a
        detector reported. Before this check the model's parameters reached the guards unchecked (open gap noted
        2026-12-07): a log line could steer a fix to another namespace or workload."""
        ns = incident.subject.namespace
        workload = self._workload(incident)
        if ns and str(params.get("namespace", ns)) != ns:
            return False, f"namespace {params.get('namespace')!r} is not the incident's namespace {ns!r}"
        dep = params.get("deployment")
        if dep is not None:
            pod = incident.subject.name if incident.subject.kind is SubjectKind.POD else ""
            owned = dep == workload or (pod and pod.startswith(f"{dep}-"))
            if incident.subject.kind is SubjectKind.WORKLOAD:
                owned = owned or dep == incident.subject.name
            if not owned or self.cluster.get("Deployment", str(dep), ns) is None:
                return False, f"deployment {dep!r} is not the incident's workload ({workload or incident.subject.name!r})"
        pod = params.get("pod")
        if pod is not None:
            mine = {p.name for p in self.cluster.pods(ns) if workload and p.workload == workload}
            if incident.subject.kind is SubjectKind.POD:
                mine.add(incident.subject.name)
            if pod not in mine:
                return False, f"pod {pod!r} is not a pod of the incident"
        node = params.get("node")
        if node is not None:
            nodes = {incident.subject.name} if incident.subject.kind is SubjectKind.NODE else set()
            nodes |= {str(s.evidence.get("node")) for s in incident.signals if s.evidence.get("node")}
            if node not in nodes:
                return False, f"node {node!r} is not the incident's node"
        ip = params.get("source_ip")
        if ip is not None:
            ips = {incident.subject.name} if incident.subject.kind is SubjectKind.IP else set()
            ips |= {str(s.subject.name) for s in incident.signals if s.subject.kind is SubjectKind.IP}
            ips |= {str(v) for s in incident.signals for k, v in s.evidence.items() if k in ("source_ip", "attacker", "src_ip")}
            if ip not in ips:
                return False, f"source IP {ip!r} was not reported by a detector for this incident"
        return True, "ok"
