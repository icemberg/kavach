"""Temporary fixes as debt: a raised limit or extra replicas buys time, and nothing took it back (waste grows: the
average cluster uses a small share of the CPU it reserves). Each verified temporary fix is recorded with a review time.
At the review, Kavach compares the real peak use since the fix with the ORIGINAL value:

  * the workload stayed well below the original limit (peak <= `safe_share` of it) -> a revert is proposed. It goes
    through the same guards, server dry run, approval and verification as any fix: if the alarm comes back, the revert
    is undone and the debt is closed as "needed";
  * otherwise the fix is kept, with the reason ("peak 88 % of the old limit: the extra room is used"), and reviewed again.

Only resource limits and replica counts are debt. A quarantine or a block is a security decision and is never reverted
here.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from kavach.domain.models import RemedyPlan, ResourceChange, Risk
from kavach.remedies.base import Remedy, RemedyError

TEMPORARY = {"set_resource_limits", "scale_deployment"}


@dataclass
class Debt:
    id: str
    incident: str
    remedy: str
    namespace: str
    deployment: str
    resource: str                 # "memory", "cpu", "ephemeral-storage" or "replicas"
    original: float               # the value before the fix (MiB, cores or replicas)
    raised: float                 # the value after the fix
    applied_at: float
    review_at: float
    restore: Dict[str, Any]       # the merge patch that restores the original value
    peak: float = 0.0             # highest use seen since the fix (same unit as original)
    state: str = "open"           # open -> proposed -> reverted | needed | kept
    history: List[str] = field(default_factory=list)


class FixDebt:
    def __init__(self, path: Optional[Path] = None, review_after_s: float = 24 * 3600, safe_share: float = 0.7,
                 clock: Callable[[], float] = time.time):
        self.path, self.review_after_s, self.safe_share, self.clock = path, review_after_s, safe_share, clock
        self.items: Dict[str, Debt] = {}
        if path is not None and path.exists():
            self.items = {d["id"]: Debt(**d) for d in json.loads(path.read_text(encoding="utf-8"))}

    def save(self) -> None:
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps([asdict(d) for d in self.items.values()], indent=1), encoding="utf-8")

    # ---------------------------------------------------------------- recording
    def register(self, incident: str, plan: RemedyPlan, before: Optional[Dict[str, Any]],
                 after: Optional[Dict[str, Any]]) -> Optional[Debt]:
        """After a VERIFIED fix: record it if it is temporary. `before`/`after` are the Deployment objects."""
        if plan.remedy not in TEMPORARY or not before or not after:
            return None
        ns, dep = plan.params.get("namespace"), plan.params.get("deployment")
        if plan.remedy == "scale_deployment":
            o, r = before["spec"].get("replicas", 1), after["spec"].get("replicas", 1)
            restore, res = {"spec": {"replicas": o}}, "replicas"
        else:
            res = plan.params.get("resource", "memory")
            co, ca = before["spec"]["template"]["spec"]["containers"], after["spec"]["template"]["spec"]["containers"]
            o = _sum_limit(co, res)
            r = _sum_limit(ca, res)
            restore = {"spec": {"template": {"spec": {"containers": co}}}}
        if not o or r <= o:
            return None
        d = Debt(uuid.uuid4().hex[:10], incident, plan.remedy, ns, dep, res, float(o), float(r), self.clock(),
                 self.clock() + self.review_after_s, restore)
        d.history.append(f"recorded: {res} {o:g} -> {r:g}")
        self.items[d.id] = d
        self.save()
        return d

    def observe(self, namespace: str, workload: str, resource: str, value: float) -> None:
        """Called with each usage sample (memory MiB, CPU cores) of the workload's pods."""
        for d in self.items.values():
            if d.state == "open" and d.namespace == namespace and d.deployment == workload and d.resource == resource:
                d.peak = max(d.peak, float(value))

    # ---------------------------------------------------------------- review
    def due(self) -> List[Debt]:
        now = self.clock()
        out = []
        for d in self.items.values():
            if d.state != "open" or now < d.review_at:
                continue
            share = d.peak / d.original if d.original else 1.0
            if d.resource == "replicas" or share <= self.safe_share:
                out.append(d)
            else:
                d.history.append(f"kept: peak {share:.0%} of the old limit, the extra room is used")
                d.review_at = now + self.review_after_s
        self.save()
        return out

    def mark(self, debt_id: str, state: str, note: str = "") -> None:
        d = self.items.get(debt_id)
        if d is not None:
            d.state = state
            d.history.append(f"{state}: {note}" if note else state)
            self.save()

    def report(self) -> List[Dict[str, Any]]:
        return [{"id": d.id, "deployment": f"{d.namespace}/{d.deployment}", "what": f"{d.resource} {d.original:g} -> {d.raised:g}",
                 "peak": round(d.peak, 2), "state": d.state, "last": d.history[-1] if d.history else ""}
                for d in self.items.values()]


def _sum_limit(containers: List[Dict[str, Any]], resource: str) -> float:
    from kavach.adapters.k8s_sources import cpu_cores, memory_mib

    total = 0.0
    for c in containers:
        v = ((c.get("resources") or {}).get("limits") or {}).get(resource)
        if v is not None:
            total += memory_mib(v) if resource in ("memory", "ephemeral-storage") else cpu_cores(v)
    return total


class RevertTemporaryFix(Remedy):
    """Restore the value a temporary fix had raised. MEDIUM risk: a person approves by default."""

    name, risk = "revert_temporary_fix", Risk.MEDIUM
    summary = "Take back a temporary fix that is no longer needed"
    required_params = ("debt", "namespace", "deployment")

    def __init__(self, debts: FixDebt):
        self.debts = debts

    def changes(self, cluster, plan: RemedyPlan) -> List[ResourceChange]:
        d = self.debts.items.get(plan.params["debt"])
        if d is None or d.state not in ("open", "proposed"):
            raise RemedyError(f"no open fix debt {plan.params['debt']}")
        if cluster.get("Deployment", d.deployment, d.namespace) is None:
            raise RemedyError(f"deployment {d.namespace}/{d.deployment} not found")
        return [ResourceChange("Deployment", d.deployment, d.namespace, "patch", d.restore)]
