"""What happens around a fix: offline proof bundles, temporary fixes as debt, proof in a copy before approval, and learning new fixes from what people do."""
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


class FollowUpMixin:
    def _write_proof(self, incident: Incident, plan: RemedyPlan, record, attacker_ips: Set[str]) -> None:
        """The offline proof bundle of a network fix that passed its immediate check (kavach/proof.py).
        A failure here never stops the loop: the fix is already proved on the cluster."""
        try:
            after = self.cluster.list_network_policies()
            changed = {_change_key(c): c for c in record.changes if c.kind == "NetworkPolicy"}

            def key(p):
                return f"NetworkPolicy/{p['metadata'].get('namespace', '')}/{p['metadata']['name']}"

            before = [p for p in after if key(p) not in changed]
            before += [record.snapshot[k] for k in changed if record.snapshot.get(k)]  # policies that existed
            attack = to_netpol_flows(self.cluster, self.flow_window.involving(attacker_ips))
            benign = [f for f in to_netpol_flows(self.cluster, self.flow_window.benign(set(getattr(self, "suspicious_ips", set())) | attacker_ips))
                      if f.src.ip not in attacker_ips and f.dst.ip not in attacker_ips]
            out = write_bundle(self.proof_dir, incident.id, plan.remedy, incident.subject.key(), before, after,
                               attack, benign, signer=getattr(self, "proof_signer", None))
            r = out["result"]
            path = Path(out["path"])
            audit_path = getattr(self.audit, "path", None)
            if audit_path and Path(audit_path).parent in path.parents:  # relative to the run folder: portable
                path = path.relative_to(Path(audit_path).parent)
            self.audit.record("proof_bundle", {
                "incident": incident.id, "path": path.as_posix(), "digest": out["digest"], "holds": out["holds"],
                "attack_denied": r["attack_denied"], "attack_total": r["attack_total"],
                "benign_cut": len(r["benign_cut"]), "benign_total": r["benign_total"], "problems": out["problems"],
                "signed_by": out.get("signed_by"), "key_id": out.get("key_id")})
        except Exception as e:  # noqa: BLE001
            log.warning("proof bundle for %s failed: %s", incident.id, e)
            self.audit.record("proof_bundle", {"incident": incident.id, "error": f"{type(e).__name__}: {str(e)[:200]}"})

    # ---------------------------------------------------------------- temporary fixes as debt (kavach/fix_debt.py)
    def _debt_outcome(self, record, iid: str) -> None:
        plan = record.plan
        if plan.remedy == "revert_temporary_fix":  # the revert held: the debt is paid
            self.debts.mark(plan.params.get("debt", ""), "reverted", f"verified after incident {iid}")
            return
        before = next((v for k, v in (record.snapshot or {}).items() if v and v.get("kind", "Deployment") == "Deployment"), None)
        after = self.cluster.get("Deployment", plan.params.get("deployment", ""), plan.params.get("namespace", ""))
        d = self.debts.register(iid, plan, before, after)
        if d is not None:
            self.audit.record("fix_debt", {"incident": iid, "debt": d.id, "what": d.history[-1], "review_at": d.review_at})

    def _shadow_proof(self, incident: Incident, plan: RemedyPlan, changes) -> Optional[Dict[str, Any]]:
        """Try the fix on a copy of the workload first (kavach/shadow.py). Only for a patch of one Deployment's pod
        template; any error leaves the normal path (guards, approval, verification) unchanged."""
        if self.shadow is None:
            return None
        from kavach.shadow import applicable

        if not applicable(plan.remedy, changes):
            return None
        c = changes[0]
        try:
            proof = self.shadow.run(c.namespace, c.name, c.spec)
        except Exception as e:  # noqa: BLE001 - the proof is extra evidence, never a reason to crash the loop
            proof = {"verdict": f"NOT RUN: {type(e).__name__}: {str(e)[:160]}"}
        self.audit.record("shadow_proof", {"incident": incident.id, "remedy": plan.remedy, "deployment":
                                           f"{c.namespace}/{c.name}", "verdict": proof.get("verdict"),
                                           "control": proof.get("control"), "candidate": proof.get("candidate")})
        return proof

    def review_debts(self, report) -> None:
        """Propose reverts of temporary fixes that are no longer needed (called once per tick)."""
        from kavach.controller import Mode  # here, not at the top: kavach.controller imports this module

        if self.debts is None or self.mode is Mode.OBSERVE:
            return
        for d in self.debts.due():
            subject = Subject(SubjectKind.WORKLOAD, d.deployment, d.namespace)
            plan = RemedyPlan("revert_temporary_fix", subject, {"debt": d.id, "namespace": d.namespace,
                                                                "deployment": d.deployment},
                              f"temporary fix no longer needed: {d.resource} back to {d.original:g} "
                              f"(peak since the fix {d.peak:g}, {d.peak / d.original:.0%} of it)")
            self.debts.mark(d.id, "proposed")
            incident = Incident(subject, [])
            self.audit.record("fix_debt_review", {"debt": d.id, "plan": plan.rationale})
            if not self._run_plan(incident, plan, report):
                self.debts.mark(d.id, "open", "revert not applied (blocked or rejected); reviewed again later")
                d.review_at = self.debts.clock() + self.debts.review_after_s

    # ---------------------------------------------------------------- learning from people (kavach/learning.py)
    @staticmethod
    def _signature(incident: Incident) -> str:
        return "|".join(sorted(_labels(incident.signals))) or incident.subject.kind.value

    def _workload(self, incident: Incident) -> str:
        return next((str(s.evidence["workload"]) for s in incident.signals if s.evidence.get("workload")), "")

    def _learn_targets(self, incident: Incident, inv) -> List[tuple]:
        """Objects a person may change to fix this incident: the culprit the investigator named, the workload's
        Deployment and the Services that select its pods. Trusted API state only: names come from the API or
        from the investigator's grounded culprit, never from log text."""
        ns = incident.subject.namespace
        out = []
        cul = (getattr(inv, "culprit", None) or {}) if inv is not None and not getattr(inv, "unsure", True) else {}
        if cul.get("kind") and cul.get("name") and cul.get("namespace", ns) == ns:
            out.append((cul["kind"], cul["name"], ns))
        workload = self._workload(incident)
        if workload:
            out.append(("Deployment", workload, ns))
        # Objects Kubernetes itself names in its event messages (typed slots, kavach/safety/provenance.py), when the
        # API confirms they exist: "exceeded quota: team-quota" names the quota a person will raise.
        from kavach.safety.provenance import typed

        for s in incident.signals:
            for text in s.evidence.get("events", []) or []:
                slot = typed(str(text), set()).get("slots", {})
                if slot.get("quota") and self.cluster.get("ResourceQuota", slot["quota"], ns) is not None:
                    out.append(("ResourceQuota", slot["quota"], ns))
        services = getattr(self.cluster, "services_for_pod", None)
        if services and incident.subject.kind is SubjectKind.POD:
            try:
                out += [("Service", n, ns) for n in services(incident.subject.name, ns)]
            except Exception:  # noqa: BLE001 - optional context
                pass
        return list(dict.fromkeys(out))

    def _learn_context(self, namespace: str, workload: str) -> Dict:
        """Fields of the workload that a learned rule may copy (labels and container ports), from the API."""
        dep = self.cluster.get("Deployment", workload, namespace) if workload else None
        tmpl = ((dep or {}).get("spec") or {}).get("template") or {}
        ports = [{"name": p.get("name") or c.get("name"), "containerPort": p.get("containerPort")}
                 for c in (tmpl.get("spec") or {}).get("containers", []) for p in c.get("ports", []) or []]
        return {"labels": dict(((tmpl.get("metadata") or {}).get("labels")) or {}), "ports": ports}

    def _learn_watch(self, incident: Incident, inv) -> None:
        targets = self._learn_targets(incident, inv)
        if targets:
            self.learner.watch(self.cluster, incident.id, self._signature(incident),
                               _watch_key(incident.subject, incident.signals), targets,
                               self._learn_context(incident.subject.namespace, self._workload(incident)))

    def _learned_plan(self, incident: Incident, inv) -> Optional[RemedyPlan]:
        from kavach.learning import LearnedRemedy

        sig = self._signature(incident)
        for kind, name, ns in self._learn_targets(incident, inv):
            cand = self.learner.candidate_for(sig, kind)
            if cand is None:
                continue
            workload = self._workload(incident)
            self.catalog.register(LearnedRemedy(cand, lambda plan, ns=ns, w=workload: self._learn_context(ns, w)))
            self.audit.record("learned_fix_proposed", {"incident": incident.id, "remedy": cand.remedy,
                                                       "candidate_stage": cand.stage, "people_fixed": len(cand.support),
                                                       "verified": len(cand.verified), "target": f"{kind}/{ns}/{name}"})
            return RemedyPlan(cand.remedy, incident.subject, {"kind": kind, "name": name, "namespace": ns,
                                                              "incident_id": incident.id},
                              f"learned from {len(cand.support)} fixes by people ({cand.stage}, "
                              f"{len(cand.verified)} verified uses)")
        return None
