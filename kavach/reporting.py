"""Fix receipts: one plain-English page per incident, built only from the
append-only audit log (so a receipt can never claim more than was recorded).

A receipt answers what an on-call engineer, a reviewer or an auditor asks:
what was seen, which models agreed, what Kavach decided and why, which safety
checks ran, who approved, what changed, how the fix was proven, and the exact
commands to undo it.
"""
from __future__ import annotations

import datetime as dt
from collections import OrderedDict
from typing import Any, Dict, Iterable, List

from kavach.remedies.base import kubectl_command

_OUTCOMES = (
    ("rollback", "ROLLED BACK"),
    ("verify_eventual", "FIXED AND VERIFIED"),
    ("proposed", "PROPOSED AS A PULL REQUEST"),
    ("escalate", "SENT TO A PERSON"),
)


def group_by_incident(entries: Iterable[Dict[str, Any]]) -> "OrderedDict[str, List[Dict[str, Any]]]":
    out: "OrderedDict[str, List[Dict[str, Any]]]" = OrderedDict()
    for e in entries:
        iid = e.get("incident")
        if iid:
            out.setdefault(iid, []).append(e)
    return out


def outcome(events: List[Dict[str, Any]]) -> str:
    stages = {e["stage"] for e in events}
    for stage, label in _OUTCOMES:
        if stage in stages:
            return label
    if any(e["stage"] == "guards" and not all(v["allowed"] for v in e["verdicts"]) for e in events):
        return "BLOCKED BY A SAFETY CHECK"
    if "plan_rejected" in stages:
        return "PLAN REJECTED"
    if any(e["stage"] == "execute" and e.get("dry_run") for e in events):
        return "SUGGESTED (DRY RUN, NO CHANGE)"
    if "execute" in stages:
        return "FIX APPLIED, VERIFICATION PENDING"
    return "DETECTED ONLY"


def _when(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def receipt(incident_id: str, events: List[Dict[str, Any]]) -> str:
    first = {}
    for e in events:
        first.setdefault(e["stage"], e)
    inc = first.get("incident", {})
    d = inc.get("diagnosis", {})
    lines = [f"# Fix receipt: incident {incident_id}", "",
             f"**Outcome: {outcome(events)}**", ""]
    if inc:
        lines += ["## 1. What Kavach saw",
                  f"- Time: {_when(inc['ts'])}",
                  f"- Subject: `{inc['subject']}`",
                  f"- Models that raised an alarm: {', '.join(inc.get('detectors', [])) or '-'}",
                  f"- Agreement among models of the same kind: {inc.get('confidence', 0):.2f}", "",
                  "## 2. Diagnosis",
                  f"- Category: {d.get('category', '-')}" + (f", attack type: {d['attack_type']}" if d.get("attack_type") else ""),
                  f"- Confidence: {d.get('confidence', '-')}",
                  f"- Reason: {d.get('rationale', '-')}"]
        if d.get("facts"):
            lines.append("- Facts read from Kubernetes events (SIE extract): "
                         + ", ".join(f"{k} = {v}" for k, v in d["facts"].items()))
        if d.get("runbook"):
            lines.append(f"- Runbook (chosen by SIE rerank): `runbooks/{d['runbook']}.md`")
        if inc.get("symptoms"):
            lines.append(f"- Root cause of {len(inc['symptoms'])} other alarm(s), handled here once: "
                         + ", ".join(f"`{x}`" for x in inc["symptoms"]))
        for e in events:
            if e["stage"] == "plan_review":
                lines.append(f"- Model review of the plan (SIE Decide): {e['verdict']}"
                             + (f", P={e['p']} for '{e['model_choice']}'" if "p" in e else ""))
        if inc.get("similar"):
            lines.append("- Similar past incidents (SIE encode):")
            for m in inc["similar"]:
                lines.append(f"  - {m['incident']} (similarity {m['similarity']}): {m['remedy']} -> {m['outcome']}")
        lines.append("")
    for e in events:
        if e["stage"] == "escalate":
            lines += ["## 3. Decision", f"Kavach did not act. It sent the incident to a person because: {e['reason']}", ""]
        if e["stage"] == "plan_rejected":
            lines += ["## 3. Decision", f"The plan `{e['remedy']}` was rejected: {e['reason']}", ""]
    guards = [e for e in events if e["stage"] == "guards"]
    if guards:
        lines += ["## 3. Plan and safety checks"]
        for g in guards:
            lines.append(f"Plan: `{g['remedy']}`")
            for v in g["verdicts"]:
                lines.append(f"- {'PASS' if v['allowed'] else 'BLOCK'} {v['guard']}: {v['reason']}")
        lines.append("")
    for e in events:
        if e["stage"] == "approval":
            by = e.get("by", "an unrecorded approver")
            who = "automatic (no approval needed)" if e.get("automatic") else (
                f"approved by {by}" if e["approved"] else f"REJECTED by {by}")
            lines += ["## 4. Approval", f"- `{e['remedy']}`: {who}", f"- Autonomy rule: {e.get('autonomy', '-')}"]
            if e.get("note"):
                lines.append(f"- Note from the approver: {e['note']}")
            lines.append("")
    for e in events:
        if e["stage"] == "execute":
            lines += ["## 5. What changed" + (" (dry run: nothing was changed)" if e.get("dry_run") else "")]
            for c in e.get("changes", []):
                lines.append(f"- {c['action']} {c['kind']} `{c['namespace']}/{c['name']}`")
            if e.get("undo"):
                lines += ["", "To undo by hand (newest change first):", "```"]
                lines += [kubectl_command(s) for s in e["undo"]]
                lines += ["```"]
            lines.append("")
    proof = [e for e in events if e["stage"] in ("verify_immediate", "proof_bundle", "proposed", "verify_eventual", "rollback")]
    if proof:
        lines.append("## 6. Proof")
        for e in proof:
            if e["stage"] == "verify_immediate":
                extra = ""
                if "attack_flows" in e:
                    extra = f" ({e['attack_flows']} recorded attack flows, {e['still_allowed']} still allowed)"
                lines.append(f"- Immediate check: {'PASS' if e['passed'] else 'FAIL'}{extra}")
            elif e["stage"] == "proposed":
                prs = ", ".join(e.get("pull_requests") or []) or "no link recorded"
                lines.append(f"- Proposed as a pull request (GitOps): {prs}. Nothing changes on the cluster until a "
                             "person merges it and Argo CD or Flux applies it.")
            elif e["stage"] == "proof_bundle":
                if "error" in e:
                    lines.append(f"- Offline proof bundle: not written ({e['error']})")
                else:
                    lines.append(f"- Offline proof bundle: {e['attack_denied']}/{e['attack_total']} attack flows denied, "
                                 f"{e['benign_cut']}/{e['benign_total']} benign flows cut, "
                                 f"{'holds' if e['holds'] else 'DOES NOT HOLD'}. Anyone can check it again without "
                                 f"Kavach or the cluster, in the run folder: `python -I {e['path']}/verify.py` "
                                 f"(digest `{e['digest'][:16]}…`)")
            elif e["stage"] == "verify_eventual":
                lines.append(f"- Follow-up check at {_when(e['ts'])}: the models that raised the alarm stayed quiet. PASS")
            else:
                lines.append(f"- ROLLED BACK at {_when(e['ts'])}: {e['reason']}")
        lines.append("")
    return "\n".join(lines)


def index(groups: "OrderedDict[str, List[Dict[str, Any]]]") -> str:
    rows = ["# Kavach incidents", "", "| Incident | Subject | Outcome |", "|---|---|---|"]
    for iid, events in groups.items():
        inc = next((e for e in events if e["stage"] == "incident"), {})
        rows.append(f"| [{iid}]({iid}.md) | `{inc.get('subject', '?')}` | {outcome(events)} |")
    return "\n".join(rows) + "\n"
