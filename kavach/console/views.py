"""View models for the console: what the page shows, computed from the audit log.

The incident rail is the console's main picture of an incident: six steps,
in the order the agent takes them, each one done, failed, skipped, waiting or
not reached. It is derived only from audit events, so it shows what really
happened, and a receipt and the rail can never disagree.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from kavach.reporting import outcome

STEPS = (
    ("detected", "Detected"),
    ("diagnosed", "Diagnosed"),
    ("checked", "Checked"),
    ("approved", "Approved"),
    ("applied", "Applied"),
    ("proved", "Proved"),
)
DONE, FAILED, SKIPPED, ACTIVE, WAITING = "done", "failed", "skipped", "active", "waiting"


def _first(events: List[Dict[str, Any]], stage: str) -> Optional[Dict[str, Any]]:
    return next((e for e in events if e["stage"] == stage), None)


def incident_rail(events: List[Dict[str, Any]], waiting_for_approval: bool = False) -> List[Dict[str, Any]]:
    inc = _first(events, "incident") or {}
    d = inc.get("diagnosis", {})
    guards = _first(events, "guards")
    approval = _first(events, "approval")
    execute = _first(events, "execute")
    proof = next((e for e in events if e["stage"] in ("verify_eventual", "rollback")), None)
    escalate = _first(events, "escalate")
    rejected_plan = _first(events, "plan_rejected")
    handed_off = escalate is not None and execute is None

    def step(key: str, state: str, ts: Optional[float] = None, detail: str = "") -> Dict[str, Any]:
        return {"key": key, "label": dict(STEPS)[key], "state": state, "ts": ts, "detail": detail}

    rail = [step("detected", DONE if inc else WAITING, inc.get("ts"),
                 ", ".join(inc.get("detectors", [])) or ""),
            step("diagnosed", DONE if d else WAITING, inc.get("ts"),
                 " · ".join(x for x in (d.get("category"), d.get("attack_type")) if x))]

    if guards is not None:
        blocked = [v for v in guards.get("verdicts", []) if not v.get("allowed")]
        rail.append(step("checked", FAILED if blocked else DONE, guards["ts"],
                         f"blocked by {blocked[-1]['guard']}" if blocked
                         else f"{len(guards.get('verdicts', []))} checks passed"))
    elif handed_off or rejected_plan:
        rail.append(step("checked", SKIPPED, None, "no change was planned"))
    else:
        rail.append(step("checked", WAITING))

    if approval is not None:
        if approval.get("automatic"):
            rail.append(step("approved", DONE, approval["ts"], "automatic (low risk)"))
        else:
            who = approval.get("by", "")
            rail.append(step("approved", DONE if approval.get("approved") else FAILED, approval["ts"],
                             f"{'approved' if approval.get('approved') else 'rejected'} by {who}"))
    elif execute is not None and execute.get("dry_run"):
        rail.append(step("approved", SKIPPED, None, "suggest mode: no approval needed"))
    elif waiting_for_approval:
        rail.append(step("approved", ACTIVE, None, "waiting for a person"))
    elif handed_off or rejected_plan or (guards is not None and rail[-1]["state"] == FAILED):
        rail.append(step("approved", SKIPPED))
    else:
        rail.append(step("approved", WAITING))

    if execute is not None:
        rail.append(step("applied", SKIPPED if execute.get("dry_run") else DONE, execute["ts"],
                         "dry run: nothing changed" if execute.get("dry_run")
                         else f"{len(execute.get('changes', []))} change(s)"))
    elif rail[-1]["state"] in (FAILED, SKIPPED):
        rail.append(step("applied", SKIPPED))
    else:
        rail.append(step("applied", WAITING))

    if proof is not None:
        ok = proof["stage"] == "verify_eventual"
        rail.append(step("proved", DONE if ok else FAILED, proof["ts"],
                         "the alarms stayed quiet" if ok else f"rolled back: {proof.get('reason', '')}"))
    elif handed_off:
        rail.append(step("proved", SKIPPED, escalate["ts"], "sent to a person"))
    elif execute is not None and not execute.get("dry_run"):
        imm = _first(events, "verify_immediate")
        rail.append(step("proved", ACTIVE, imm["ts"] if imm else None,
                         "immediate check passed; watching" if imm and imm.get("passed") else "watching"))
    elif rail[-1]["state"] == SKIPPED:
        rail.append(step("proved", SKIPPED))
    else:
        rail.append(step("proved", WAITING))
    return rail


def incident_row(iid: str, events: List[Dict[str, Any]], waiting_for: Optional[str] = None) -> Dict[str, Any]:
    inc = _first(events, "incident") or {}
    d = inc.get("diagnosis", {})
    esc = _first(events, "escalate")
    return {"incident": iid, "subject": inc.get("subject"), "category": d.get("category"),
            "attack_type": d.get("attack_type"), "reason": d.get("rationale"),
            "outcome": "WAITING FOR A DECISION" if waiting_for == iid else outcome(events), "time": inc.get("ts"),
            "symptoms": inc.get("symptoms", []), "escalation": esc.get("reason") if esc else None,
            "rail": incident_rail(events, waiting_for_approval=waiting_for == iid)}
