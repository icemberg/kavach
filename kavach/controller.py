"""The control loop (Facade over the pipeline).

    poll sources -> detectors -> correlate -> diagnose -> plan
      -> guards -> approval (by risk) -> execute (snapshot) -> verify -> audit
      -> later ticks: eventual verification, rollback on failure

Modes (the kill switch):
    observe  detect and report only
    suggest  also plan and run guards, never change the cluster (dry runs)
    enforce  execute approved plans
"""
from __future__ import annotations

import enum
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from kavach import telemetry
from kavach.correlation import Correlator, Diagnoser
from kavach.detectors.base import (
    ConnectivityBatch,
    DetectorRegistry,
    EventBatch,
    FlowBatch,
    HandshakeBatch,
    LogBatch,
    NodeBatch,
    PacketBatch,
    PodBatch,
    ResourceBatch,
    ServiceBatch,
    StorageBatch,
)
from kavach.detectors.health import ModelHealthMonitor
from kavach.domain.models import FlowRecord, GuardVerdict, Incident, RemedyPlan, Signal, SubjectKind
from kavach.incident_memory import ESCALATED, FAILED, VERIFIED, IncidentMemory, summarize
from kavach.learning import PREFIX as LEARNED
from kavach.loop.common import _contains, _labels, _pod_ips, _watch_key  # noqa: F401
from kavach.loop.containment import ContainmentMixin
from kavach.loop.followups import FollowUpMixin
from kavach.loop.investigation import InvestigationMixin
from kavach.ports import (
    ApprovalPort,
    AuditLog,
    ClusterPort,
    EventSource,
    FlowSource,
    LogSource,
    NodeSource,
    PlannerPort,
    PodSource,
    ResourceSource,
    ServiceSource,
    StorageSource,
)
from kavach.remedies.base import RemedyError, undo_steps
from kavach.remedies.catalog import RemedyCatalog
from kavach.rootcause import RootCauseLocalizer
from kavach.safety.autonomy import ApprovalPolicy
from kavach.safety.guards import ActionBudgetGuard, GuardChain, GuardContext
from kavach.verification import PolicySimulationVerifier, RescoreTracker

log = logging.getLogger(__name__)


class Mode(str, enum.Enum):
    OBSERVE = "observe"
    SUGGEST = "suggest"
    ENFORCE = "enforce"


@dataclass
class Sources:
    flows: FlowSource | None = None
    pods: PodSource | None = None
    resources: ResourceSource | None = None
    nodes: NodeSource | None = None
    storage: StorageSource | None = None
    events: EventSource | None = None  # service disruptions: Kubernetes events
    services: ServiceSource | None = None  # service disruptions: ready endpoints
    logs: LogSource | None = None  # service disruptions: pod log error bursts
    runtime: object | None = None  # runtime sensor: Tetragon process and file events (kavach/detectors/runtime.py)
    inference: object | None = None  # AI inference servers' metrics (kavach/detectors/inference.py)


@dataclass
class TickReport:
    signals: int = 0
    incidents: list[str] = field(default_factory=list)
    executed: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    escalated: list[str] = field(default_factory=list)
    verified: list[str] = field(default_factory=list)
    rolled_back: list[str] = field(default_factory=list)


class FlowWindow:
    """Recent flows: benign ones feed the blast-radius guard, attack ones feed verification."""

    def __init__(self, seconds: float = 600):
        self.seconds = seconds
        self._flows: deque[FlowRecord] = deque()

    def add(self, flows: list[FlowRecord]) -> None:
        self._flows.extend(flows)
        if self._flows:
            newest = max(f.timestamp for f in self._flows)
            while self._flows and self._flows[0].timestamp < newest - self.seconds:
                self._flows.popleft()

    def benign(self, suspicious_ips: set[str]) -> list[FlowRecord]:
        return [f for f in self._flows if f.src_ip not in suspicious_ips and f.dst_ip not in suspicious_ips]

    def involving(self, ips: set[str]) -> list[FlowRecord]:
        return [f for f in self._flows if f.src_ip in ips]


def _revision(incident: Incident) -> str:
    """The revision of a Deployment pod subject, from its name (<deployment>-<pod-template-hash>-<suffix>); "" else."""
    subj = incident.subject
    if subj.kind is not SubjectKind.POD:
        return ""
    parts = subj.name.rsplit("-", 2)
    return parts[1] if len(parts) == 3 and parts[1].isalnum() and len(parts[1]) >= 8 else ""


def _small(evidence: dict, limit: int = 300) -> dict:
    """Evidence for the audit log: scalars and short lists as they are, anything long cut (the log stays readable)."""
    out = {}
    for k, v in list(evidence.items())[:12]:
        if isinstance(v, (int, float, bool)) or v is None:
            out[k] = v
        else:
            text = v if isinstance(v, str) else repr(v)
            out[k] = text if len(text) <= limit else text[:limit] + "..."
    return out


class Controller(InvestigationMixin, FollowUpMixin, ContainmentMixin):
    def __init__(
        self,
        *,
        mode: Mode,
        sources: Sources,
        registry: DetectorRegistry,
        cluster: ClusterPort,
        correlator: Correlator,
        diagnoser: Diagnoser,
        planner: PlannerPort,
        catalog: RemedyCatalog,
        guards: GuardChain,
        budget: ActionBudgetGuard,
        risk: ApprovalPolicy,
        approval: ApprovalPort,
        audit: AuditLog,
        flow_window: FlowWindow,
        rescore: RescoreTracker | None = None,
        memory: IncidentMemory | None = None,
        injection_screen=None,
        investigator=None,
        max_investigations_per_hour: int = 6,
        proof_dir: Path | None = None,
        learner=None,
        debts=None,
        shadow=None,
    ):
        self.mode = mode
        # Proof in a copy (kavach/shadow.py) before a person approves a pod-template patch; None: off.
        self.shadow = shadow
        # Proof-gated learning of new fixes from what people do (kavach/learning.py); None: off.
        self.learner = learner
        # Temporary fixes as debt (kavach/fix_debt.py): reviewed later, reverted when no longer needed; None: off.
        self.debts = debts
        if debts is not None:
            from kavach.fix_debt import RevertTemporaryFix

            catalog.register(RevertTemporaryFix(debts))
        self.can_act: Callable[[], bool] = lambda: True  # leader election sets this to the elector's is_leader
        # Offline proof bundles of network fixes (kavach/proof.py): next to the audit log unless given.
        audit_path = getattr(audit, "path", None)
        self.proof_dir = Path(proof_dir) if proof_dir else (Path(audit_path).parent / "proofs" if audit_path else None)
        # LLM investigator (kavach/investigator.py): runs when the rule planner escalates or only guesses.
        self.investigator = investigator
        self.max_investigations_per_hour = max_investigations_per_hour
        self._investigations: list[float] = []
        self._llm_plans: set[str] = set()  # incident ids whose plan the LLM proposed: a person always decides
        # Taint tracking: text an attacker can write (event and termination messages) reaches the
        # diagnosis through SIE. It is screened where it enters, not only in the plan description.
        self.injection_screen = injection_screen
        self._tainted: dict[str, list[dict[str, str]]] = {}  # incident id -> flagged untrusted texts
        self.sources, self.registry, self.cluster = sources, registry, cluster
        self.correlator, self.diagnoser, self.planner = correlator, diagnoser, planner
        self.catalog, self.guards, self.budget, self.risk = catalog, guards, budget, risk
        self.approval, self.audit, self.flow_window = approval, audit, flow_window
        self.policy_verifier = PolicySimulationVerifier(cluster)
        self._flows_polled_at: float | None = None  # monotonic time of the last flow poll
        self._applied: dict[str, list] = {}  # budget key -> the changes of the last fix that stayed (cooldown check)
        if getattr(budget, "still_applied", "absent") is None:
            budget.still_applied = self.change_still_applied
        self.rescore = rescore or RescoreTracker()
        self.memory = memory
        self.rootcause = RootCauseLocalizer(cluster)
        self._summaries: dict[str, str] = {}  # incident id -> type-level summary (for memory)
        self._open: dict[str, str] = {}  # subject key -> incident id (dedupe while a fix is pending)
        self._escalated: dict[str, float] = {}  # subject key -> time a person was last told
        # subject key -> the alarm labels that person was told about. None (missing) = everything about
        # that subject waits for the cooldown (a fix failed or came back: a person must look first).
        self._escalated_labels: dict[str, set[str]] = {}
        self._escalated_rev: dict[str, str] = {}  # subject key -> the revision (pod-template-hash) a person was told about
        self.health = ModelHealthMonitor()
        self._reported_drift: set[str] = set()
        self.escalation_cooldown_s = budget.cooldown_s
        self.suspicious_ips: set[str] = set()
        self.last_signals: list[Signal] = []
        # Cilium keeps enforcing a quarantine for ~10 s after its label is removed, and the next
        # Hubble poll reports those drops: treat a released pod's drops as "the fix working" for
        # this long (Cilium lag + one 15 s tick). Kept short so real outages after release still count.
        self.quarantine_grace_s = 30.0
        self._quarantined_seen: dict[str, float] = {}  # pod IP -> last time it was seen quarantined
        self._released_seen: dict[str, float] = {}  # pod IP -> when Kavach first saw its quarantine lifted
        self._contained_noted: set[str] = set()  # quarantined pods whose further alarms were noted once

    # ------------------------------------------------------------------ loop
    def run_forever(self, interval_s: float = 15.0) -> None:
        while True:
            started = time.time()
            try:
                self.tick()
            except Exception:
                log.exception("tick failed")
            time.sleep(max(0.0, interval_s - (time.time() - started)))

    def tick(self) -> TickReport:
        with telemetry.tick(mode=self.mode.value) as span:  # a no-op when metrics and tracing are off
            report = self._tick()
            span.set_attribute("kavach.signals", report.signals)
            span.set_attribute("kavach.incidents", len(report.incidents))
            return report

    def _tick(self) -> TickReport:
        report = TickReport()
        with telemetry.span("kavach.detect"):
            signals = self._detect()
        report.signals = len(signals)
        self._verify_pending(signals, report)
        self.review_debts(report)
        if self.learner is not None:
            active = {_watch_key(s.subject, [s]) for s in signals if s.is_anomaly}
            for res in self.learner.observe(self.cluster, active):
                self.audit.record("learned_resolution", res)
        incidents, causes = self.rootcause.localize(self.correlator.correlate(signals))
        for rc in causes:
            self.audit.record("root_cause", {"incident": rc.root_incident, "root": rc.root, "symptoms": list(rc.symptoms),
                                             "symptom_subjects": list(rc.symptom_subjects), "chain": list(rc.chain),
                                             "reason": rc.reason})
        for incident in incidents:
            key = _watch_key(incident.subject, incident.signals)
            if key in self._open:
                continue  # a fix for this subject is already being verified
            if self._contained(incident):
                continue  # Kavach quarantined this pod: it is contained and waits for a person
            if time.time() - self._escalated.get(key, float("-inf")) < self.escalation_cooldown_s:
                told = self._escalated_labels.get(key)
                # A new revision of the workload is new evidence (found on the production-app test, 2026-12-11: a
                # frontend release with a wrong address was held back as "the same alarm" a person had 9 min before)
                same_revision = self._escalated_rev.get(key, "") in ("", _revision(incident))
                if same_revision and (told is None or _labels(incident.signals) <= told):
                    continue  # a person already has this one: do not repeat it (or spend SIE credits) every tick
                # New evidence on the same workload (found live: BackOff first, OOMKilled a tick later):
                # it can have a fix that the first alarm did not have, so it is handled.
            with telemetry.span("kavach.handle", incident=incident.id, subject=incident.subject.key()):
                self._handle(incident, report)
        return report


    # ---------------------------------------------------------------- stages
    def _detect(self) -> list[Signal]:
        signals: list[Signal] = []
        if self.sources.flows:
            flows = self._poll("flows", self.sources.flows)
            self.flow_window.add(flows)
            # A source returns everything since its last poll: after a long pause the batch is longer than a tick,
            # and volume detectors must know it (found live: a 60 s pause looked like a surge on every pod).
            now = time.monotonic()
            window = getattr(self.sources.flows, "last_window_s", None)
            if window is None and self._flows_polled_at is not None:
                window = now - self._flows_polled_at
            self._flows_polled_at = now
            flow_signals = self.registry.run(FlowBatch(
                flows, window_s=window, handshakes=list(getattr(self.sources.flows, "last_handshakes", None) or ()),
                dropped=dict(getattr(self.sources.flows, "last_dropped", None) or {})))
            signals += flow_signals
            # The connectivity baseline must not learn an attacker's scan as "working" traffic.
            attackers = {s.subject.name for s in flow_signals if s.is_anomaly and s.subject.kind is SubjectKind.IP}
            own = getattr(self.sources.flows, "last_own_drops", set()) or set()
            dropped = self._to_live_destinations(self._not_quarantined(
                {k: n for k, n in (getattr(self.sources.flows, "last_dropped", {}) or {}).items() if k not in own}))
            signals += self.registry.run(ConnectivityBatch([f for f in flows if f.src_ip not in attackers], dropped))
        if self.sources.nodes:
            signals += self.registry.run(NodeBatch(self._poll("nodes", self.sources.nodes)))
        if self.sources.storage:
            signals += self.registry.run(StorageBatch(self._poll("storage", self.sources.storage)))
        if self.sources.pods:
            signals += self.registry.run(PodBatch(self._poll("pods", self.sources.pods)))
        if getattr(self.sources, "inference", None):
            from kavach.detectors.inference import InferenceBatch

            signals += self.registry.run(InferenceBatch(self._poll("inference", self.sources.inference)))
        if getattr(self.sources, "runtime", None):
            from kavach.detectors.runtime import RuntimeBatch

            signals += self.registry.run(RuntimeBatch(self._poll("runtime", self.sources.runtime)))
        if self.sources.resources:
            samples = self._poll("resources", self.sources.resources)
            signals += self.registry.run(ResourceBatch(samples))
            if self.debts is not None:  # temporary fixes: the peak use since the fix decides a revert later
                for smp in samples:
                    if smp.workload:
                        self.debts.observe(smp.namespace, smp.workload, "memory", smp.memory_usage)
                        self.debts.observe(smp.namespace, smp.workload, "cpu", smp.cpu_usage)
        if self.sources.flows and getattr(self.sources.flows, "last_handshakes", None) is not None:
            signals += self.registry.run(HandshakeBatch(list(self.sources.flows.last_handshakes)))
        if self.sources.flows and getattr(self.sources.flows, "last_packets", None):
            signals += self.registry.run(PacketBatch(list(self.sources.flows.last_packets),
                                                     list(getattr(self.sources.flows, "last_initiators", []))))
        if self.sources.events:
            signals += self.registry.run(EventBatch(self._poll("events", self.sources.events)))
        if self.sources.services:
            signals += self.registry.run(ServiceBatch(self._poll("services", self.sources.services)))
        if self.sources.logs:
            signals += self.registry.run(LogBatch(self._poll("logs", self.sources.logs)))
        self.last_signals = signals  # this tick's signals, for evaluation tools and the console
        telemetry.signals(signals)
        self.suspicious_ips = {s.subject.name for s in signals if s.is_anomaly and s.subject.kind is SubjectKind.IP}
        votes: dict[str, list[str]] = {}
        for s in signals:
            if s.is_anomaly:
                votes.setdefault(s.detector, []).append(s.subject.key())
        self.audit.record("signals", {"total": len(signals), "anomalous_by_detector": votes})
        self.health.observe(signals)
        drifting = set(self.health.drifting())
        for det in sorted(drifting - self._reported_drift):  # report each change once, not every tick
            self.audit.record("model_health", {"detector": det, "status": "drifting",
                                               "advice": "recalibrate while the cluster is healthy"})
        for det in sorted(self._reported_drift - drifting):
            self.audit.record("model_health", {"detector": det, "status": "ok"})
        self._reported_drift = drifting
        return signals

    def _poll(self, name: str, source) -> list:
        """One failing source must not stop the others (same rule as for detectors)."""
        try:
            return source.poll()
        except Exception as e:
            log.warning("source %s failed: %s", name, e)
            self.audit.record("source_error", {"source": name, "error": f"{type(e).__name__}: {str(e)[:200]}"})
            return []

    def _handle(self, incident: Incident, report: TickReport) -> None:
        report.incidents.append(incident.id)
        tainted = self._screen_untrusted(incident)
        if tainted:
            self._tainted[incident.id] = tainted
            self.audit.record("untrusted_input", {"incident": incident.id, "flagged": tainted})
        diagnosis = self.diagnoser.diagnose(incident)
        summary = summarize(incident, diagnosis)
        self._summaries[incident.id] = summary
        similar = self.memory.similar(summary) if self.memory else []
        self.audit.record("incident", {
            "incident": incident.id, "subject": incident.subject.key(), "confidence": incident.confidence,
            "detectors": sorted({s.detector for s in incident.signals if s.is_anomaly}),
            # what each detector saw (label and small evidence): a person, and a later review, can check the
            # alarm itself and not only its name (found on the production-app test: a wrong quarantine could not be
            # explained from the audit log alone)
            "signals": [{"detector": s.detector, "label": s.label, "subject": s.subject.key(), "score": round(s.score, 3),
                         "evidence": _small(s.evidence)} for s in incident.signals if s.is_anomaly][:8],
            "diagnosis": diagnosis.__dict__, "summary": summary, "symptoms": list(incident.symptoms),
            "similar": [m.__dict__ for m in similar],
        })
        if self.mode is Mode.OBSERVE:
            return
        plans = self.planner.plan(incident, diagnosis, self.catalog.names())
        review = getattr(self.planner, "last_review", None)
        if review:
            self.audit.record("plan_review", {"incident": incident.id, **review})
        known_bad = next(((p, m) for p in plans for m in [self.memory.known_bad(summary, p.remedy)] if m),
                         None) if self.memory else None
        inv_reason = ""
        inv = None
        if not known_bad and (not plans or getattr(self.planner, "last_guess", False)):
            inv = self._investigate(incident, diagnosis, plans)
            if inv is not None:
                inv_reason = inv.summary()
                proposal = self._plan_from(inv, incident)
                if proposal is not None:
                    plans = [proposal]
                elif not inv.unsure:  # a proven cause that no catalogue fix solves: drop the guessed fix
                    plans = []
        if not plans and not known_bad and self.learner is not None:
            learned = self._learned_plan(incident, inv)
            if learned is not None:
                plans = [learned]
        if not plans or known_bad:
            if self.learner is not None and not known_bad:
                self._learn_watch(incident, inv)
            report.escalated.append(incident.id)
            self._note_escalated_for(incident, _labels(incident.signals))
            if known_bad:
                p, m = known_bad
                reason = (f"{p.remedy} failed for a very similar incident ({m.incident}, similarity "
                          f"{m.similarity}) and never worked for one: not repeating a known-bad fix")
            else:
                reason = getattr(self.planner, "last_reason", "") or "no confident automatic remedy"
                if inv_reason:
                    reason = f"{inv_reason} | rule check: {reason}"
            self.audit.record("escalate", {"incident": incident.id, "subject": incident.subject.key(), "reason": reason})
            self._remember(incident.id, "none", ESCALATED)
            return
        for plan in plans:
            ok = self._run_plan(incident, plan, report)
            if self.learner is not None and plan.remedy.startswith(LEARNED):
                self.learner.gate(plan.remedy, "guards, dry run and a person's approval", ok, incident=incident.id)
            if not ok:
                break  # later steps assume earlier ones succeeded
        else:
            if self.mode is Mode.SUGGEST:
                # Suggest mode applies nothing, so no fix is "open" and the same plan came back every tick
                # (found in the cluster: 10 identical dry runs in 3 minutes). A person has the suggestion
                # now: the same alarms wait for the cooldown; new evidence is still handled.
                self._note_escalated_for(incident, _labels(incident.signals))

    def _run_plan(self, incident: Incident, plan: RemedyPlan, report: TickReport) -> bool:
        try:
            remedy = self.catalog.get(plan.remedy)
            remedy.validate(plan)
            changes = remedy.changes(self.cluster, plan)
        except RemedyError as e:
            self.audit.record("plan_rejected", {"incident": incident.id, "remedy": plan.remedy, "reason": str(e)})
            report.blocked.append(incident.id)
            return False

        ok, verdicts = self.guards.evaluate(GuardContext(plan, remedy, changes))
        # Shown on the approval card and forces a person below. Put first, so verdicts[-1] stays
        # the guard that blocked (if one did).
        verdicts = [GuardVerdict(True, "untrusted_input",
                                 f"WARNING: {'likely' if t['level'] == 'block' else 'possible'} prompt injection "
                                 f"in {t['source']} text ({t['score']}), which shaped the diagnosis: '{t['excerpt']}'")
                    for t in self._tainted.get(incident.id, [])] + list(verdicts)
        if incident.id in self._llm_plans:  # a model chose this plan: a person always decides
            verdicts = [GuardVerdict(True, "investigator", "WARNING: proposed by the LLM investigator, not by a fixed "
                                     "rule: check its evidence before you approve")] + verdicts
        self.audit.record("guards", {"incident": incident.id, "remedy": plan.remedy,
                                     "verdicts": [v.__dict__ for v in verdicts]})
        if not ok:
            report.blocked.append(incident.id)
            last = verdicts[-1]
            if last.guard == "action_budget" and last.reason.startswith("cooldown"):
                # The same remedy ran on this subject minutes ago and the problem is back:
                # tell a person once instead of re-planning every tick.
                self._note_escalated_for(incident)
                report.escalated.append(incident.id)
                self.audit.record("escalate", {"incident": incident.id, "subject": incident.subject.key(),
                                               "reason": f"back again soon after {plan.remedy} ({last.reason}): "
                                                         "a person must look at why the fix did not hold"})
            return False

        proof = self._shadow_proof(incident, plan, changes)
        if proof is not None:
            if proof["verdict"].startswith("NOT PROVEN: the fix did not"):
                report.blocked.append(incident.id)
                self._note_escalated_for(incident)
                report.escalated.append(incident.id)
                self.audit.record("escalate", {"incident": incident.id, "subject": incident.subject.key(),
                                               "reason": f"{plan.remedy} was tried in a copy first and did not make it "
                                                         f"healthy: a person must look ({proof['verdict']})"})
                return False
            verdicts = [GuardVerdict(True, "shadow_proof", proof["verdict"])] + list(verdicts)

        dry_run = self.mode is not Mode.ENFORCE
        autonomy = self.risk.reason(plan.remedy, remedy.risk)
        flagged = [v.reason for v in verdicts if v.allowed and v.reason.startswith("WARNING")]
        if flagged:  # flagged text never runs without a person, whatever the autonomy rule says
            autonomy = f"a safety check raised a warning, so a person decides ({autonomy})"
        if not dry_run and (flagged or self.risk.needs_approval(plan.remedy, remedy.risk)):
            summary = f"{plan.remedy} [{remedy.risk.value}] on {plan.subject.key()}\nwhy: {plan.rationale}\nparams: {plan.params}"
            if proof is not None:
                summary += f"\nproof in a copy: {proof['verdict']}"
            approved = self.approval.request(plan, summary)
            self.audit.record("approval", {"incident": incident.id, "remedy": plan.remedy, "approved": approved,
                                           "by": self.approval.who, "autonomy": autonomy,
                                           "note": getattr(self.approval, "note", "")})
            if not approved:
                # A "no" is an answer: the same alarms must not bring the same request back every tick (found live,
                # 2026-12-06: a rejected restart was asked again 10 times). New evidence is still handled.
                self._note_escalated_for(incident, _labels(incident.signals))
                report.escalated.append(incident.id)
                return False
        elif not dry_run:
            self.audit.record("approval", {"incident": incident.id, "remedy": plan.remedy, "approved": True,
                                           "automatic": True, "autonomy": autonomy})

        if not dry_run and not self.can_act():
            # Leader election fence: this replica lost its Lease during the tick; another one may act now.
            self.audit.record("fenced", {"incident": incident.id, "remedy": plan.remedy,
                                         "reason": "this replica is no longer the leader: no change made"})
            return False
        getattr(self.cluster, "set_incident", lambda _i: None)(incident.id)  # GitOps: the PR names the incident
        with telemetry.span("kavach.execute", remedy=plan.remedy, dry_run=dry_run):
            record = remedy.execute(self.cluster, plan, dry_run=dry_run)
        self.audit.record("execute", {"incident": incident.id, "remedy": plan.remedy, "dry_run": dry_run,
                                      "changes": [c.__dict__ for c in record.changes],
                                      "undo": [] if dry_run else undo_steps(record)})
        if dry_run:
            return True
        if getattr(self.cluster, "proposes_changes", False):
            # GitOps: the change is a pull request; nothing is on the cluster until a person merges it, so there
            # is nothing to check now and nothing to undo. The same alarms wait while the PR is reviewed.
            prs = [p for p in getattr(self.cluster, "proposals", []) if p.get("incident") == incident.id]
            self.audit.record("proposed", {"incident": incident.id, "remedy": plan.remedy,
                                           "pull_requests": [p.get("url") for p in prs if p.get("url")]})
            self._note_escalated_for(incident, _labels(incident.signals))
            report.escalated.append(incident.id)
            return True

        self.budget.commit(plan)
        self._applied[ActionBudgetGuard.key(plan)] = list(record.changes)
        report.executed.append(incident.id)
        attacker_ips = {plan.params["source_ip"]} if "source_ip" in plan.params else _pod_ips(self.cluster, incident.subject)
        check = self.policy_verifier.verify(record, self.flow_window.involving(attacker_ips))
        self.audit.record("verify_immediate", {"incident": incident.id, "passed": check.passed, "checks": check.checks, **check.details})
        if not check.passed:
            remedy.undo(self.cluster, record)
            self._applied.pop(ActionBudgetGuard.key(plan), None)  # undone by Kavach: the fix failed
            self.risk.record_outcome(plan.remedy, verified=False, incident=incident.id)
            self._remember(incident.id, plan.remedy, FAILED)
            if self.learner is not None:
                self.learner.outcome(plan.remedy, incident.id, verified=False)
            self.audit.record("rollback", {"incident": incident.id, "reason": "immediate verification failed"})
            report.rolled_back.append(incident.id)
            return False

        if self.proof_dir is not None and any(c.kind == "NetworkPolicy" for c in record.changes):
            self._write_proof(incident, plan, record, attacker_ips)
        key = _watch_key(incident.subject, incident.signals)
        self._open[key] = incident.id
        detectors = {s.detector for s in incident.signals if s.is_anomaly}
        self.rescore.watch(incident.id, record, detectors, key)
        return True

    def _verify_pending(self, signals: list[Signal], report: TickReport) -> None:
        # Unfiltered grouping: even ONE detector still firing means "not fixed".
        by_subject: dict[str, list[Signal]] = {}
        for subj, sigs in self.correlator.group(signals).items():
            by_subject.setdefault(subj.key(), []).extend(sigs)
            wkey = _watch_key(subj, sigs)
            if wkey != subj.key():  # roll pod signals up to their workload
                by_subject.setdefault(wkey, []).extend(sigs)
        verified, failed = self.rescore.tick(by_subject)
        for iid, records in verified:
            for record in records:
                self.risk.record_outcome(record.plan.remedy, verified=True, incident=iid)
                if self.debts is not None:
                    self._debt_outcome(record, iid)
                self._remember(iid, record.plan.remedy, VERIFIED)
                if self.learner is not None:
                    self.learner.outcome(record.plan.remedy, iid, verified=True)
            self._close(iid)
            report.verified.append(iid)
            self.audit.record("verify_eventual", {"incident": iid, "passed": True})
        for iid, records in failed:
            for record in reversed(records):
                self.catalog.get(record.plan.remedy).undo(self.cluster, record)
                self._applied.pop(ActionBudgetGuard.key(record.plan), None)
                self.risk.record_outcome(record.plan.remedy, verified=False, incident=iid)
                self._remember(iid, record.plan.remedy, FAILED)
                if self.learner is not None:
                    self.learner.outcome(record.plan.remedy, iid, verified=False)
            keys = [k for k, v in self._open.items() if v == iid]
            self._close(iid)
            report.rolled_back.append(iid)
            self.audit.record("rollback", {"incident": iid, "reason": "detectors still firing after deadline"})
            # The automatic fix did not work: hand it to a person now instead of
            # retrying the same remedy after the cooldown.
            for key in keys:
                self._note_escalated(key)
            report.escalated.append(iid)
            self.audit.record("escalate", {"incident": iid, "subject": keys[0] if keys else "",
                                           "reason": "the automatic fix was applied, did not work, and was undone"})

    def _note_escalated_for(self, incident: Incident, labels: set[str] | None = None) -> None:
        """A person was told about this incident: its workload's alarms wait for the cooldown, for this revision."""
        key = _watch_key(incident.subject, incident.signals)
        self._note_escalated(key, labels)
        self._escalated_rev[key] = _revision(incident)

    def _note_escalated(self, key: str, labels: set[str] | None = None) -> None:
        """A person was told about `key`. With labels: only those alarms wait for the cooldown.
        Without: every alarm on `key` waits (a fix failed, or the problem came back after one)."""
        recent = time.time() - self._escalated.get(key, float("-inf")) < self.escalation_cooldown_s
        self._escalated[key] = time.time()
        if labels is None:
            self._escalated_labels.pop(key, None)
        elif not recent or key in self._escalated_labels:
            self._escalated_labels[key] = set(labels) | (self._escalated_labels.get(key, set()) if recent else set())

    def _remember(self, incident_id: str, remedy: str, outcome: str) -> None:
        if self.memory and incident_id in self._summaries:
            self.memory.remember(incident_id, self._summaries[incident_id], remedy, outcome)

    def _close(self, incident_id: str) -> None:
        self._open = {k: v for k, v in self._open.items() if v != incident_id}


