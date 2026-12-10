"""Small helpers shared by the controller and its parts."""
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




def _contains(live, want) -> bool:
    """Does the live object still carry this patch? Dicts by key (None = the key was removed), lists of named
    items (containers) by name, other values by equality (as text: quantities like "96Mi")."""
    if isinstance(want, dict):
        return isinstance(live, dict) and all(_contains(live.get(k), v) for k, v in want.items())
    if isinstance(want, list):
        if not isinstance(live, list):
            return False
        for w in want:
            if isinstance(w, dict) and "name" in w:
                if not any(isinstance(x, dict) and x.get("name") == w["name"] and _contains(x, w) for x in live):
                    return False
            elif w not in live:
                return False
        return True
    if want is None:
        return live is None
    return live == want or str(live) == str(want)


def _labels(signals: List[Signal]) -> Set[str]:
    return {s.label for s in signals if s.is_anomaly and s.label}


def _watch_key(subject: Subject, signals: List[Signal]) -> str:
    """What a fix is verified against. Pod-health and resource fixes replace the
    pod (new name), so they are verified on the workload - every pod of it must
    stay quiet, not just the old pod that no longer exists. Network fixes
    (quarantine) keep the same pod and are verified on it."""
    if subject.kind is SubjectKind.POD:
        for s in signals:
            workload = s.evidence.get("workload")
            if workload and s.domain is not Domain.NETWORK:
                return Subject(SubjectKind.WORKLOAD, str(workload), subject.namespace).key()
    return subject.key()


def _pod_ips(cluster: ClusterPort, subject: Subject) -> Set[str]:
    if subject.kind is SubjectKind.POD:
        return {p.ip for p in cluster.pods(subject.namespace) if p.name == subject.name}
    return {subject.name} if subject.kind is SubjectKind.IP else set()
