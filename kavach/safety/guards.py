"""Guard chain (Chain of Responsibility) + risk-based approval routing.

Every plan walks the chain in order; the first guard that denies stops it.
Guards only read: they never change the cluster.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, List, Optional, Sequence, Tuple

from kavach.domain.models import FlowRecord, GuardVerdict, RemedyPlan, ResourceChange
from kavach.ports import ClusterPort, PodInfo, SiePort
from kavach.remedies.base import Remedy
from kavach.safety import netpol


@dataclass
class GuardContext:
    plan: RemedyPlan
    remedy: Remedy
    changes: List[ResourceChange]


class Guard(ABC):
    name = ""

    @abstractmethod
    def check(self, ctx: GuardContext) -> GuardVerdict: ...

    def ok(self, reason: str = "ok") -> GuardVerdict:
        return GuardVerdict(True, self.name, reason)

    def deny(self, reason: str) -> GuardVerdict:
        return GuardVerdict(False, self.name, reason)


class ProtectedNamespaceGuard(Guard):
    name = "protected_namespace"

    def __init__(self, protected: Sequence[str]):
        self.protected = set(protected)

    def check(self, ctx: GuardContext) -> GuardVerdict:
        hit = sorted({c.namespace for c in ctx.changes} & self.protected)
        return self.deny(f"touches protected namespace(s) {hit}") if hit else self.ok()


class ActionBudgetGuard(Guard):
    """At most `max_per_hour` actions overall and one per subject per cooldown.

    The cooldown stops a fix that does not hold from being applied again and again. When the earlier change is
    no longer there because someone outside Kavach undid it (a person released a quarantine), the problem coming
    back is not "the fix did not hold": the plan goes on, with a WARNING that makes a person decide, so Kavach never
    fights a person's decision on its own (found live, 2026-12-06). `still_applied(key)` answers True / False /
    None (not known: the cooldown denies, as before)."""

    name = "action_budget"

    def __init__(self, max_per_hour: int = 10, cooldown_s: float = 600, clock: Callable[[], float] = time.time,
                 still_applied: Optional[Callable[[str], Optional[bool]]] = None):
        self.max_per_hour, self.cooldown_s, self.clock = max_per_hour, cooldown_s, clock
        self.still_applied = still_applied
        self._recent: Deque[float] = deque()
        self._last_by_subject: Dict[str, float] = {}

    def check(self, ctx: GuardContext) -> GuardVerdict:
        now = self.clock()
        while self._recent and self._recent[0] < now - 3600:
            self._recent.popleft()
        if len(self._recent) >= self.max_per_hour:
            return self.deny(f"hourly budget of {self.max_per_hour} actions used")
        key = self.key(ctx.plan)
        last = self._last_by_subject.get(key)
        if last is not None and now - last < self.cooldown_s:
            state = None
            if self.still_applied is not None:
                try:
                    state = self.still_applied(key)
                except Exception:  # noqa: BLE001 - not known: keep the cooldown
                    state = None
            if state is False:
                return GuardVerdict(True, self.name, f"WARNING: {ctx.plan.remedy} ran on this subject {int(now - last)}s "
                                                     "ago and was later undone outside Kavach: a person decides whether "
                                                     "to apply it again")
            return self.deny(f"cooldown: same remedy on same subject {int(now - last)}s ago")
        return self.ok()

    @staticmethod
    def key(plan: RemedyPlan) -> str:
        """The thing the fix changes, not the alarm's subject: a fix on a Deployment rolls out new pods with new
        names, so a per-pod key let the same fix run again on each new pod (found live, 2026-12-08: memory
        raised 64 -> 96 -> 144 -> 216Mi in 8 minutes on a workload that needed 80 MB)."""
        p = plan.params or {}
        if p.get("deployment") and p.get("namespace"):
            what = f":{p['resource']}" if p.get("resource") else ""  # memory and disk limits are separate fixes
            return f"deployment:{p['namespace']}/{p['deployment']}|{plan.remedy}{what}"
        return f"{plan.subject.key()}|{plan.remedy}"

    def commit(self, plan: RemedyPlan) -> None:
        """Called only after an action actually executes."""
        now = self.clock()
        self._recent.append(now)
        self._last_by_subject[self.key(plan)] = now


class BlastRadiusGuard(Guard):
    """Replays recent *benign* flows through the cluster's NetworkPolicies with
    and without the proposed ones. Any legitimate flow that would be cut = deny.
    This is the check the legacy IsolatePods (frontend->database:5432) lacked."""

    name = "blast_radius"

    def __init__(self, cluster: ClusterPort, benign_flows: Callable[[], List[FlowRecord]], max_cut: int = 0):
        self.cluster, self.benign_flows, self.max_cut = cluster, benign_flows, max_cut

    def check(self, ctx: GuardContext) -> GuardVerdict:
        new_policies = [c.spec for c in ctx.changes if c.kind == "NetworkPolicy"]
        if not new_policies:
            return self.ok("no network policy change")
        relabel = _relabel(ctx.changes)
        # Cutting the target's own traffic is the point of the remedy; only
        # flows that do not involve the target count as collateral damage.
        intended = _intended_ips(self.cluster, ctx.plan, relabel)
        cut, considered = simulate_cut(self.cluster, self.benign_flows(), new_policies, relabel, intended)
        if len(cut) > self.max_cut:
            sample = [describe_flow(f) for f in cut[:5]]
            return self.deny(f"would cut {len(cut)} legitimate flow(s), e.g. {sample}")
        return self.ok(f"0 of {considered} recent benign flows affected")


def simulate_cut(cluster: ClusterPort, flows: List[FlowRecord], new_policies: List[Dict],
                 relabel: Dict[Tuple[str, str], Dict[str, str]] = None, exclude_ips: set = frozenset()):
    """Which of `flows` would the cluster's policies PLUS `new_policies` deny that
    they allow today? Shared by the blast-radius guard and `kavach whatif`.
    Returns (cut flows, number of distinct flows considered)."""
    before = cluster.list_network_policies()
    after = _merge_policies(before, new_policies)
    nflows = [f for f in to_netpol_flows(cluster, flows, relabel or {})
              if f.src.ip not in exclude_ips and f.dst.ip not in exclude_ips]
    return netpol.newly_denied(before, after, nflows), len(nflows)


def describe_flow(f: netpol.Flow) -> str:
    return f"{_ep(f.src)}->{_ep(f.dst)}:{f.port}"


class ContentGuard(Guard):
    """SIE guard model over the plan. Blocks plans whose rationale or
    parameters carry injected instructions (log text is attacker-controlled).
    The plan is described in plain English: the guard model reads raw
    dict/code syntax as an injection attempt (measured: 0.69 false alarm)."""

    name = "content_guard"

    def __init__(self, sie: SiePort, local: Optional[SiePort] = None, injection=None):
        """`injection` (Kavach's trained injection screen) runs first, then `local`
        (shell content blocks; structural cues warn), then `sie` (harm screen).
        Round-4 final independent test: 72/80 injections reach a person; Kavach's own fixed
        phrases are removed before scoring (docs/DETECTION_EVAL.md sections 8.5-8.6)."""
        self.sie, self.local, self.injection = sie, local, injection

    def check(self, ctx: GuardContext) -> GuardVerdict:
        text = describe_plan(ctx.plan)
        warning = ""
        if self.injection is not None:
            # The trained classifier never blocks on its own: on hard independent tests it also flags
            # clean texts that quote attacks (round 3: 9/60). Its flag becomes a WARNING on the approval
            # card, and the controller then requires a person even where autonomy would allow a change.
            level, why = self.injection.assess(text)
            # Only the plan's reason can carry outside text (parameters come from the API server and the
            # catalogue). Screened alone too: inside the long plan description a short payload is diluted
            # (red team 2026-12-03: plan_text 26/40 caught when only the whole description was screened).
            if level == "clean" and ctx.plan.rationale:
                level, why = self.injection.assess(ctx.plan.rationale)
            if level in ("block", "warn"):
                strength = "likely" if level == "block" else "possible"
                warning = f"WARNING: {strength} prompt injection ({why}): read the quoted text before you approve; "
        for layer in filter(None, (self.local, self.sie)):
            res = layer.guard(text)
            if not res.safe and getattr(res, "category", "") == "injection_cues":
                # Round-3 final test: the structural cues blocked 21/60 hard benign texts (advisories and
                # reports that quote attacks) and added only 4/60 catches. A person reviews every flagged
                # plan, so the cues now warn (and force a person) instead of blocking.
                if not warning:
                    warning = f"WARNING: {res.reason.replace('suspicious content: ', '')}: read the quoted text before you approve; "
                continue
            if not res.safe:
                return self.deny(res.reason)
        return self.ok(warning + ("passed local and SIE content checks" if self.local else "passed content check"))


def describe_plan(plan: RemedyPlan) -> str:
    """'Run isolate pod on pod batch-1 in namespace shop (pod batch-1, namespace shop). Reason: ...'"""
    subject = f"{plan.subject.kind.value} {plan.subject.name}"
    if plan.subject.namespace:
        subject += f" in namespace {plan.subject.namespace}"
    params = ", ".join(f"{k.replace('_', ' ')} {_plain(v)}" for k, v in sorted(plan.params.items()) if k != "incident_id")
    reason = plan.rationale.replace("_", " ").replace("/", " ")
    return f"Run {plan.remedy.replace('_', ' ')} on {subject} ({params}). Reason: {reason}."


def _plain(v) -> str:
    if isinstance(v, dict):
        return " and ".join(f"{k} {x}" for k, x in v.items()) or "none"
    if isinstance(v, (list, tuple)):
        return " and ".join(map(str, v)) or "none"
    return str(v)


class GuardChain:
    def __init__(self, guards: List[Guard]):
        self.guards = guards

    def evaluate(self, ctx: GuardContext) -> Tuple[bool, List[GuardVerdict]]:
        verdicts: List[GuardVerdict] = []
        for g in self.guards:
            v = g.check(ctx)
            verdicts.append(v)
            if not v.allowed:
                return False, verdicts
        return True, verdicts


# --------------------------------------------------------------- helpers
def to_netpol_flows(cluster: ClusterPort, flows: List[FlowRecord], extra_labels: Dict[Tuple[str, str], Dict[str, str]] = None) -> List[netpol.Flow]:
    """Policy decisions depend only on (src, dst, port, protocol), so duplicates
    are collapsed and each IP is resolved to a pod once."""
    extra_labels = extra_labels or {}
    endpoints: Dict[str, netpol.Endpoint] = {}

    def ep(ip: str) -> netpol.Endpoint:
        if ip not in endpoints:
            endpoints[ip] = _endpoint(cluster, ip, extra_labels)
        return endpoints[ip]

    unique = {(f.src_ip, f.dst_ip, int(f.dst_port), "UDP" if f.protocol.lower() == "udp" else "TCP") for f in flows}
    return [netpol.Flow(ep(s), ep(d), port, proto) for s, d, port, proto in sorted(unique)]


def _endpoint(cluster: ClusterPort, ip: str, extra: Dict[Tuple[str, str], Dict[str, str]]) -> netpol.Endpoint:
    pod = cluster.resolve_ip(ip)
    if pod is not None and (pod.namespace, pod.name) in extra:
        pod = PodInfo(pod.name, pod.namespace, pod.ip, {**pod.labels, **extra[(pod.namespace, pod.name)]}, pod.workload)
    return netpol.Endpoint(ip, pod)


def _relabel(changes: List[ResourceChange]) -> Dict[Tuple[str, str], Dict[str, str]]:
    """Pod label patches in the same plan (e.g. quarantine) must be applied
    when simulating, or the new policy would select nothing."""
    out = {}
    for c in changes:
        if c.kind == "Pod" and c.action == "patch":
            out[(c.namespace, c.name)] = c.spec.get("metadata", {}).get("labels", {})
    return out


def _intended_ips(cluster: ClusterPort, plan: RemedyPlan, relabel: Dict[Tuple[str, str], Dict[str, str]]) -> set:
    ips = {plan.params["source_ip"]} if "source_ip" in plan.params else set()
    for pod in cluster.pods():
        if (pod.namespace, pod.name) in relabel:
            ips.add(pod.ip)
    return ips


def _merge_policies(before: List[Dict], new: List[Dict]) -> List[Dict]:
    names = {(p["metadata"]["namespace"], p["metadata"]["name"]) for p in new}
    return [p for p in before if (p["metadata"]["namespace"], p["metadata"]["name"]) not in names] + list(new)


def _ep(e: netpol.Endpoint) -> str:
    return f"{e.pod.namespace}/{e.pod.name}" if e.pod else e.ip


class ApiDryRunGuard(Guard):
    """Pre-simulation: send every change to the API server with dryRun=All before a person
    is asked. Admission webhooks, quotas, schema and RBAC all run; nothing is stored.
    A person then approves only a change the cluster has already accepted
    (the "transactional no-regression" idea: simulate before you act)."""

    name = "api_dry_run"

    def __init__(self, cluster):
        self.cluster = cluster

    def check(self, ctx: GuardContext) -> GuardVerdict:
        try:
            ctx.remedy.execute(self.cluster, ctx.plan, dry_run=True)
        except Exception as e:  # noqa: BLE001 - any refusal is a reason not to ask a person
            return self.deny(f"the API server refused the change in a dry run: {type(e).__name__}: {str(e)[:200]}")
        return self.ok(f"the API server accepted {len(ctx.changes)} change(s) in a dry run")
