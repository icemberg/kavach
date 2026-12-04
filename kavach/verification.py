"""Proving a fix worked.

Two kinds of proof, composed:
  * immediate - PolicySimulationVerifier: the attack flows we recorded are now
    denied by the cluster's actual NetworkPolicies (and the remedy really
    landed). Catches "applied but ineffective", e.g. another policy still
    allows the traffic.
  * eventual - RescoreTracker: the detectors that raised the incident stay
    quiet for N consecutive ticks; if they still fire after the deadline, the
    fix failed and the controller rolls back.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set

from kavach.domain.models import ExecutionRecord, FlowRecord, Signal, VerificationReport
from kavach.ports import ClusterPort
from kavach.safety import netpol
from kavach.safety.guards import to_netpol_flows


class PolicySimulationVerifier:
    def __init__(self, cluster: ClusterPort):
        self.cluster = cluster

    def verify(self, record: ExecutionRecord, attack_flows: List[FlowRecord]) -> VerificationReport:
        checks: Dict[str, bool] = {}
        details: Dict[str, object] = {}
        for c in record.changes:
            live = self.cluster.get(c.kind, c.name, c.namespace)
            checks[f"applied:{c.kind}/{c.name}"] = live is not None
        if any(c.kind == "NetworkPolicy" for c in record.changes) and attack_flows:
            policies = self.cluster.list_network_policies()
            flows = to_netpol_flows(self.cluster, attack_flows)
            still_allowed = [f for f in flows if netpol.allowed(policies, f)]
            checks["attack_flows_denied"] = not still_allowed
            details["attack_flows"] = len(flows)
            details["still_allowed"] = len(still_allowed)
        return VerificationReport(all(checks.values()), checks, details)


@dataclass
class _Pending:
    records: List[ExecutionRecord]
    detectors: Set[str]
    subject_key: str
    deadline_ticks: int
    quiet_needed: int
    quiet: int = 0
    age: int = 0


@dataclass
class RescoreTracker:
    quiet_ticks: int = 2
    deadline_ticks: int = 5
    pending: Dict[str, _Pending] = field(default_factory=dict)

    def watch(self, incident_id: str, record: ExecutionRecord, detectors: Set[str], subject_key: str) -> None:
        """Multi-step plans add each executed step to the same incident."""
        if incident_id in self.pending:
            self.pending[incident_id].records.append(record)
            return
        self.pending[incident_id] = _Pending([record], detectors, subject_key, self.deadline_ticks, self.quiet_ticks)

    def tick(self, signals_by_subject: Dict[str, List[Signal]]):
        """Returns (verified, failed) lists of (incident_id, [records in execution order])."""
        verified, failed = [], []
        for iid, p in list(self.pending.items()):
            p.age += 1
            firing = any(s.is_anomaly and s.detector in p.detectors for s in signals_by_subject.get(p.subject_key, []))
            p.quiet = 0 if firing else p.quiet + 1
            if p.quiet >= p.quiet_needed:
                verified.append((iid, p.records))
                del self.pending[iid]
            elif p.age >= p.deadline_ticks:
                failed.append((iid, p.records))
                del self.pending[iid]
        return verified, failed
