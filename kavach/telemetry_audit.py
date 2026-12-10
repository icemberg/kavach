"""Metrics from the audit log: every stage the controller records also moves its Prometheus counter.

The audit log is the single source of truth: one wrapper here instead of a metric call next to every audit call in
the controller, so a metric cannot disagree with the record it counts. kavach/telemetry.py is a no-op when metrics
are off, so this wrapper costs nothing then.
"""
from __future__ import annotations

import logging
from typing import Any, Iterable

from kavach import telemetry
from kavach.ports import AuditLog

log = logging.getLogger(__name__)


class TelemetryAuditLog(AuditLog):
    def __init__(self, inner: AuditLog):
        self.inner = inner
        self._remedy: dict[str, str] = {}  # incident -> remedy actually applied (for the fix outcome)
        self.path = getattr(inner, "path", None)  # proof bundles go next to the audit log

    def record(self, stage: str, payload: dict[str, Any]) -> None:
        self.inner.record(stage, payload)
        try:
            self._count(stage, payload)
        except Exception:
            log.debug("ignored a failed best-effort step", exc_info=True)

    def entries(self) -> Iterable[dict[str, Any]]:
        return self.inner.entries()

    def __getattr__(self, name: str) -> Any:  # anything else the wrapped log offers
        return getattr(self.inner, name)

    def _count(self, stage: str, p: dict[str, Any]) -> None:
        iid = str(p.get("incident", ""))
        if stage == "incident":
            telemetry.incident(str((p.get("diagnosis") or {}).get("category", "unknown")))
        elif stage == "guards":
            telemetry.plan(str(p.get("remedy", "")))
            blocked = [v for v in p.get("verdicts", []) if not v.get("allowed", True)]
            if blocked:
                telemetry.guard_block(str(blocked[-1].get("guard", "")))
        elif stage == "approval":
            telemetry.approval("automatic" if p.get("automatic") else ("approved" if p.get("approved") else "rejected"))
        elif stage == "execute" and not p.get("dry_run"):
            self._remedy[iid] = str(p.get("remedy", ""))
        elif stage == "verify_eventual" and p.get("passed"):
            telemetry.fix(self._remedy.pop(iid, "unknown"), "verified")
        elif stage == "rollback":
            outcome = "failed" if "immediate" in str(p.get("reason", "")) else "rolled_back"
            telemetry.fix(self._remedy.pop(iid, "unknown"), outcome)
        elif stage == "escalate":
            telemetry.escalation()
        elif stage == "investigation":
            outcome = "error" if "error" in p else ("unsure" if p.get("unsure") else "proven")
            telemetry.investigation(str(p.get("model", "unknown")), outcome)
        elif stage == "investigation_skipped":
            telemetry.investigation("unknown", "skipped")
