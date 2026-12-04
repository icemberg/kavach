"""How often does the model review (kavach/planning.py) veto a fix that was PROVEN to work?

Every incident in runs/*/audit.jsonl that ended "fixed and verified" on the live
cluster is replayed through RankedPlanner with SIE Serverless: the rule's plan is
the remedy that was really applied. A veto here is a false veto (the cost of the
review: a working fix goes to a person instead). Identical cases (same kind of
problem, same remedy, same facts) are counted once.

    python tools/plan_review_eval.py
"""
from __future__ import annotations

import glob
import json
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.local_ai import KeywordSie  # noqa: E402
from kavach.adapters.sie import SieServerless  # noqa: E402
from kavach.domain.models import Diagnosis, Domain, Incident, RemedyPlan, Signal, Subject, SubjectKind  # noqa: E402
from kavach.planning import RankedPlanner  # noqa: E402
from kavach.ports import PlannerPort  # noqa: E402
from kavach.reporting import group_by_incident  # noqa: E402


class Fixed(PlannerPort):
    def __init__(self, plan):
        self.p, self.last_reason = plan, ""

    def plan(self, incident, diagnosis, catalog):
        return [self.p]


def cases():
    seen, out = set(), []
    for f in sorted(glob.glob(str(ROOT / "runs" / "*" / "audit.jsonl"))):
        entries = [json.loads(l) for l in open(f, encoding="utf-8") if l.strip()]
        for iid, ev in group_by_incident(entries).items():
            stages = {e["stage"] for e in ev}
            if "verify_eventual" not in stages or "execute" not in stages or "incident" not in stages:
                continue
            inc = next(e for e in ev if e["stage"] == "incident")
            exe = next(e for e in ev if e["stage"] == "execute")
            if exe.get("dry_run"):
                continue
            d = inc.get("diagnosis", {})
            key = (d.get("category"), d.get("attack_type"), exe["remedy"], json.dumps(d.get("facts", {}), sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            out.append((Path(f).parent.name, iid, inc, exe, d))
    return out


def main() -> int:
    sie = SieServerless.from_env(KeywordSie(), max_requests_per_hour=200)
    sie.wait_budget_s = 120.0
    rows = []
    for run, iid, inc, exe, d in cases():
        kind, rest = inc["subject"].split(":", 1)
        ns, name = rest.split("/", 1) if "/" in rest else ("", rest)
        subj = Subject(SubjectKind(kind), name, ns)
        incident = Incident(subj, [Signal(det, Domain.POD_HEALTH, subj, 1.0, True, "", {}) for det in inc.get("detectors", [])])
        diag = Diagnosis(iid, d.get("category", ""), d.get("attack_type"), float(d.get("confidence", 0.8)),
                         d.get("rationale", ""), d.get("runbook"), d.get("facts", {}))
        params = {}
        for c in exe.get("changes", []):
            if c.get("kind") == "Deployment":
                params["deployment"] = c["name"]
        planner = RankedPlanner(Fixed(RemedyPlan(exe["remedy"], subj, params, d.get("rationale", ""))), sie)
        planner.plan(incident, diag, [])
        r = planner.last_review or {}
        rows.append({"run": run, "incident": iid, "category": d.get("category"), "remedy": exe["remedy"],
                     "verdict": r.get("verdict"), "p": r.get("p"), "model_choice": r.get("model_choice")})
        print(f"{run:24s} {exe['remedy']:20s} {d.get('category', ''):18s} -> {r.get('verdict')} (P={r.get('p')})")
    n = len(rows)
    count = {v: sum(r["verdict"] == v for r in rows) for v in ("agreed", "abstained", "vetoed", "unavailable")}
    print(f"\n{n} distinct verified fixes: {count}  (a veto here is a FALSE veto)")
    print(f"SIE usage: {sie.stats}")
    out = ROOT / "runs" / f"plan_review_eval_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"rows": rows, "counts": count}, indent=2))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
