"""Is a pod or a change already contained: quarantine checks, and whether an earlier Kavach change is still on the cluster."""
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


class ContainmentMixin:
    def change_still_applied(self, key: str) -> Optional[bool]:
        """Is the last fix with this budget key still in the cluster? True / False (someone undid it) / None (not
        known, or Kavach undid it itself because it failed)."""
        changes = self._applied.get(key)
        if not changes:
            return None
        for c in changes:
            live = self.cluster.get(c.kind, c.name, c.namespace)
            if live is None:
                return False
            if c.action == "patch" and not _contains(live, c.spec):
                return False
        return True

    def _contained(self, incident: Incident) -> bool:
        """A pod under Kavach's own quarantine is contained: what it still does (an attack that keeps running uses
        CPU, its traffic is dropped) is the incident already fixed, not a new one. Found live (2026-12-06): the SYN
        flood kept the quarantined pod's CPU high and Kavach opened a second incident for it. Noted once in the audit
        log; a person lifts the quarantine, and from then on the pod is watched as usual."""
        subj = incident.subject
        if subj.kind is not SubjectKind.POD:
            return False
        try:
            live = self.cluster.get("Pod", subj.name, subj.namespace) or {}
        except Exception:  # noqa: BLE001 - not known: handle the incident as usual
            return False
        labelled = ((live.get("metadata") or {}).get("labels") or {}).get(QUARANTINE_LABEL) == "true"
        if not labelled or self.cluster.get("NetworkPolicy", QUARANTINE_POLICY, subj.namespace) is None:
            self._contained_noted.discard(subj.key())  # not (or no longer fully) quarantined: watched as usual
            return False
        if subj.key() not in self._contained_noted:
            self._contained_noted.add(subj.key())
            self.audit.record("contained", {"incident": incident.id, "subject": subj.key(),
                                            "labels": sorted(_labels(incident.signals)),
                                            "reason": "the pod is under Kavach's quarantine: further alarms are the "
                                                      "contained problem, not a new one (a person lifts the quarantine)"})
        return True

    def _not_quarantined(self, dropped, now: Optional[float] = None):
        """Traffic Kavach itself cut (quarantined pods) is a fix working, not an outage.
        That includes drops reported shortly AFTER the quarantine was lifted (found live)."""
        now = time.time() if now is None else now

        def quarantined(ip: str) -> bool:
            pod = self.cluster.resolve_ip(ip)
            if pod is not None and pod.labels.get(QUARANTINE_LABEL) == "true":
                self._quarantined_seen[ip] = now
                self._released_seen.pop(ip, None)
                return True
            if ip not in self._quarantined_seen:
                return False
            # The grace starts when Kavach first SEES the quarantine gone, not at the last tick that saw it: ticks
            # can be 40 s apart (an investigation), and the first poll after the release still holds the drops
            # of the quarantine (found live, 2026-12-06: "connectivity loss" on the pod a person had just released).
            released = self._released_seen.setdefault(ip, now)
            return now - released <= self.quarantine_grace_s

        return {k: n for k, n in dropped.items() if not quarantined(k[0]) and not quarantined(k[2])}
