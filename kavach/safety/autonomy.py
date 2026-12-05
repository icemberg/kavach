"""Earned autonomy: trust is given per remedy, from measured results.

Each remedy type starts at its static risk level (LOW runs alone, MEDIUM/HIGH
ask a person). A MEDIUM remedy *earns* automatic mode after `earn_after`
consecutive fixes that were executed AND verified. Any rollback resets its
streak to zero, so it must earn trust again. HIGH-risk remedies (quarantine,
namespace-wide deny) never earn automatic mode.

The ledger is a small JSON file, so trust survives restarts and can be
inspected (`python -m kavach autonomy`).
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, Optional

from kavach.domain.models import Risk

_ORDER = {Risk.LOW: 0, Risk.MEDIUM: 1, Risk.HIGH: 2}


def new_entry() -> Dict:
    return {"verified": 0, "rolled_back": 0, "streak": 0, "events": []}


def apply_outcome(e: Dict, verified: bool, incident: str = "") -> Dict:
    """One verified fix or one rollback, applied to a ledger entry (shared by the file and Postgres ledgers)."""
    if verified:
        e["verified"] += 1
        e["streak"] += 1
    else:
        e["rolled_back"] += 1
        e["streak"] = 0
    e["events"] = (e["events"] + [{"ts": time.time(), "verified": verified, "incident": incident}])[-20:]
    return e


class AutonomyLedger:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else None
        self.data: Dict[str, Dict] = {}
        if self.path and self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))

    def _entry(self, remedy: str) -> Dict:
        return self.data.setdefault(remedy, new_entry())

    def record(self, remedy: str, verified: bool, incident: str = "") -> None:
        apply_outcome(self._entry(remedy), verified, incident)
        self.save()

    def streak(self, remedy: str) -> int:
        return int(self.data.get(remedy, {}).get("streak", 0))

    def save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")


class ApprovalPolicy:
    """Static policy: LOW runs alone, anything above `auto_max` asks a person."""

    def __init__(self, auto_max: Risk = Risk.LOW):
        self.auto_max = auto_max

    def needs_approval(self, remedy: str, risk: Risk) -> bool:
        return _ORDER[risk] > _ORDER[self.auto_max]

    def reason(self, remedy: str, risk: Risk) -> str:
        return f"{risk.value} risk: " + ("ask a person" if self.needs_approval(remedy, risk) else "automatic")

    def record_outcome(self, remedy: str, verified: bool, incident: str = "") -> None:
        """Static policy does not learn."""


class PersonApprovesEverything(ApprovalPolicy):
    """Every change waits for a person, whatever its risk. Infer-a-Thon Track 2:
    "have a person approve before it changes a system". Default for the hackathon."""

    def needs_approval(self, remedy: str, risk: Risk) -> bool:
        return True

    def reason(self, remedy: str, risk: Risk) -> str:
        return f"{risk.value} risk: strict mode, a person approves every change"


class EarnedAutonomyPolicy(ApprovalPolicy):
    def __init__(self, ledger: AutonomyLedger, auto_max: Risk = Risk.LOW, earn_after: int = 3,
                 max_earnable: Risk = Risk.MEDIUM):
        super().__init__(auto_max)
        self.ledger, self.earn_after, self.max_earnable = ledger, earn_after, max_earnable

    def needs_approval(self, remedy: str, risk: Risk) -> bool:
        if not super().needs_approval(remedy, risk):
            return False
        if _ORDER[risk] > _ORDER[self.max_earnable]:
            return True  # HIGH never runs without a person
        return self.ledger.streak(remedy) < self.earn_after

    def reason(self, remedy: str, risk: Risk) -> str:
        streak = self.ledger.streak(remedy)
        if not super().needs_approval(remedy, risk):
            return f"{risk.value} risk: automatic"
        if _ORDER[risk] > _ORDER[self.max_earnable]:
            return f"{risk.value} risk: always asks a person"
        if streak >= self.earn_after:
            return f"earned: {streak} verified fixes in a row with no rollback"
        return f"ask a person: {streak}/{self.earn_after} verified fixes needed to earn automatic mode"

    def record_outcome(self, remedy: str, verified: bool, incident: str = "") -> None:
        self.ledger.record(remedy, verified, incident)
