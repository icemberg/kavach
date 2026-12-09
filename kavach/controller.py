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

log = logging.getLogger(__name__)


class Mode(str, enum.Enum):
    OBSERVE = "observe"
    SUGGEST = "suggest"
    ENFORCE = "enforce"


@dataclass
class Sources:
    flows: Optional[FlowSource] = None
    pods: Optional[PodSource] = None
    resources: Optional[ResourceSource] = None
    nodes: Optional[NodeSource] = None
    storage: Optional[StorageSource] = None
    events: Optional[EventSource] = None  # service disruptions: Kubernetes events
    services: Optional[ServiceSource] = None  # service disruptions: ready endpoints
    logs: Optional[LogSource] = None  # service disruptions: pod log error bursts
    runtime: Optional[object] = None  # runtime sensor: Tetragon process and file events (kavach/detectors/runtime.py)
    inference: Optional[object] = None  # AI inference servers' metrics (kavach/detectors/inference.py)


@dataclass
class TickReport:
    signals: int = 0
    incidents: List[str] = field(default_factory=list)
    executed: List[str] = field(default_factory=list)
    blocked: List[str] = field(default_factory=list)
    escalated: List[str] = field(default_factory=list)
    verified: List[str] = field(default_factory=list)
    rolled_back: List[str] = field(default_factory=list)


class FlowWindow:
    """Recent flows: benign ones feed the blast-radius guard, attack ones feed verification."""

    def __init__(self, seconds: float = 600):
        self.seconds = seconds
        self._flows: Deque[FlowRecord] = deque()

    def add(self, flows: List[FlowRecord]) -> None:
        self._flows.extend(flows)
        if self._flows:
            newest = max(f.timestamp for f in self._flows)
            while self._flows and self._flows[0].timestamp < newest - self.seconds:
                self._flows.popleft()

    def benign(self, suspicious_ips: Set[str]) -> List[FlowRecord]:
        return [f for f in self._flows if f.src_ip not in suspicious_ips and f.dst_ip not in suspicious_ips]

    def involving(self, ips: Set[str]) -> List[FlowRecord]:
        return [f for f in self._flows if f.src_ip in ips]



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

class Controller:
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
        rescore: Optional[RescoreTracker] = None,
        memory: Optional[IncidentMemory] = None,
        injection_screen=None,
        investigator=None,
        max_investigations_per_hour: int = 6,
        proof_dir: Optional[Path] = None,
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
        self._investigations: List[float] = []
        self._llm_plans: Set[str] = set()  # incident ids whose plan the LLM proposed: a person always decides
        # Taint tracking: text an attacker can write (event and termination messages) reaches the
        # diagnosis through SIE. It is screened where it enters, not only in the plan description.
        self.injection_screen = injection_screen
        self._tainted: Dict[str, List[Dict[str, str]]] = {}  # incident id -> flagged untrusted texts
        self.sources, self.registry, self.cluster = sources, registry, cluster
        self.correlator, self.diagnoser, self.planner = correlator, diagnoser, planner
        self.catalog, self.guards, self.budget, self.risk = catalog, guards, budget, risk
        self.approval, self.audit, self.flow_window = approval, audit, flow_window
        self.policy_verifier = PolicySimulationVerifier(cluster)
        self._flows_polled_at: Optional[float] = None  # monotonic time of the last flow poll
        self._applied: Dict[str, list] = {}  # budget key -> the changes of the last fix that stayed (cooldown check)
        if getattr(budget, "still_applied", "absent") is None:
            budget.still_applied = self.change_still_applied
        self.rescore = rescore or RescoreTracker()
        self.memory = memory
        self.rootcause = RootCauseLocalizer(cluster)
        self._summaries: Dict[str, str] = {}  # incident id -> type-level summary (for memory)
        self._open: Dict[str, str] = {}  # subject key -> incident id (dedupe while a fix is pending)
        self._escalated: Dict[str, float] = {}  # subject key -> time a person was last told
        # subject key -> the alarm labels that person was told about. None (missing) = everything about
        # that subject waits for the cooldown (a fix failed or came back: a person must look first).
        self._escalated_labels: Dict[str, Set[str]] = {}
        self.health = ModelHealthMonitor()
        self._reported_drift: Set[str] = set()
        self.escalation_cooldown_s = budget.cooldown_s
        self.suspicious_ips: Set[str] = set()
        self.last_signals: List[Signal] = []
        # Cilium keeps enforcing a quarantine for ~10 s after its label is removed, and the next
        # Hubble poll reports those drops: treat a released pod's drops as "the fix working" for
        # this long (Cilium lag + one 15 s tick). Kept short so real outages after release still count.
        self.quarantine_grace_s = 30.0
        self._quarantined_seen: Dict[str, float] = {}  # pod IP -> last time it was seen quarantined
        self._released_seen: Dict[str, float] = {}  # pod IP -> when Kavach first saw its quarantine lifted
        self._contained_noted: Set[str] = set()  # quarantined pods whose further alarms were noted once

    # ------------------------------------------------------------------ loop
    def run_forever(self, interval_s: float = 15.0) -> None:
        while True:
            started = time.time()
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the loop must survive any single failure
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
                if told is None or _labels(incident.signals) <= told:
                    continue  # a person already has this one: do not repeat it (or spend SIE credits) every tick
                # New evidence on the same workload (found live: BackOff first, OOMKilled a tick later):
                # it can have a fix that the first alarm did not have, so it is handled.
            with telemetry.span("kavach.handle", incident=incident.id, subject=incident.subject.key()):
                self._handle(incident, report)
        return report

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

    # ---------------------------------------------------------------- stages
    def _detect(self) -> List[Signal]:
        signals: List[Signal] = []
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
            dropped = self._not_quarantined({k: n for k, n in (getattr(self.sources.flows, "last_dropped", {}) or {}).items()
                                             if k not in own})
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
        votes: Dict[str, List[str]] = {}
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
        except Exception as e:  # noqa: BLE001
            log.warning("source %s failed: %s", name, e)
            self.audit.record("source_error", {"source": name, "error": f"{type(e).__name__}: {str(e)[:200]}"})
            return []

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
            self._note_escalated(_watch_key(incident.subject, incident.signals), _labels(incident.signals))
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
                self._note_escalated(_watch_key(incident.subject, incident.signals), _labels(incident.signals))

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
            import inspect

            kw = ({"namespace": incident.subject.namespace or None}
                  if "namespace" in inspect.signature(self.investigator.investigate).parameters else {})
            rep = self.investigator.investigate(alarm, self.catalog.names(), **kw)  # older investigators: no namespace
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
                self._note_escalated(_watch_key(incident.subject, incident.signals))
                report.escalated.append(incident.id)
                self.audit.record("escalate", {"incident": incident.id, "subject": incident.subject.key(),
                                               "reason": f"back again soon after {plan.remedy} ({last.reason}): "
                                                         "a person must look at why the fix did not hold"})
            return False

        proof = self._shadow_proof(incident, plan, changes)
        if proof is not None:
            if proof["verdict"].startswith("NOT PROVEN: the fix did not"):
                report.blocked.append(incident.id)
                self._note_escalated(_watch_key(incident.subject, incident.signals))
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
                self._note_escalated(_watch_key(incident.subject, incident.signals), _labels(incident.signals))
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
            self._note_escalated(_watch_key(incident.subject, incident.signals), _labels(incident.signals))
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

    def _verify_pending(self, signals: List[Signal], report: TickReport) -> None:
        # Unfiltered grouping: even ONE detector still firing means "not fixed".
        by_subject: Dict[str, List[Signal]] = {}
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

    def _note_escalated(self, key: str, labels: Optional[Set[str]] = None) -> None:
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

    def _close(self, incident_id: str) -> None:
        self._open = {k: v for k, v in self._open.items() if v != incident_id}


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
