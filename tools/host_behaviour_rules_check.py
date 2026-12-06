"""Would TODAY's network rules have caught the attacks in a behaviour-model recording? (tools/host_behaviour_live.py)

Replays the recorded polls (15 s each) against the thresholds of Kavach's existing network detectors:
  port scan rule        one source -> one target, >= 10 distinct ports in a poll   (attack_type_rules)
  failed fan-out        one client with failures and >= 10 distinct (target, port) in a poll   (tcp_handshake; the
                        recording sums failures per workload, so this is "possible", an upper bound)
  contract violation    a known workload, >= 2 (peer, port) pairs it never used while learning, in a poll
                        (service_contract; outside addresses count double, as in the detector)
  volume surge          flows, peers or ports >= 6 robust z above the learned median and >= 5 above it
                        (service_contract)
The learning period is the same warm-up the behaviour model uses.

    python tools/host_behaviour_rules_check.py --data runs/hb2/live.jsonl --attacks runs/hb2/attacks.jsonl --warm-minutes 90
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kavach.detectors.host_behaviour import read_jsonl  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--attacks", required=True)
    ap.add_argument("--warm-minutes", type=int, default=0)
    ap.add_argument("--out", default=str(ROOT / "runs" / "host_behaviour_rules_check.json"))
    a = ap.parse_args()
    recs = sorted(read_jsonl(Path(a.data)), key=lambda r: r["t"])
    attacks = read_jsonl(Path(a.attacks))
    if a.warm_minutes <= 0:  # the same warm-up as the behaviour model: up to one minute before the first attack
        warm_end = (int(min(x["start"] for x in attacks) // 60) - 1) * 60
    else:
        warm_end = recs[0]["t"] + a.warm_minutes * 60
    learned = defaultdict(set)
    vols = defaultdict(lambda: {"flows": [], "peers": [], "ports": []})
    per_poll = []
    for r in recs:
        by_src = defaultdict(lambda: {"edges": set(), "flows": 0, "ports_to": defaultdict(set)})
        for s, d, p, n, _c in r["edges"]:
            e = by_src[s]
            e["edges"].add((d, p))
            e["flows"] += n
            e["ports_to"][d].add(p)
        fails = {s: u + rs for s, u, rs in r["tcp"]}
        if r["t"] < warm_end:
            for s, e in by_src.items():
                learned[s] |= e["edges"]
                vols[s]["flows"].append(e["flows"])
                vols[s]["peers"].append(len({d for d, _p in e["edges"]}))
                vols[s]["ports"].append(len({p for _d, p in e["edges"]}))
            continue
        for s, e in by_src.items():
            fired = []
            if any(len(ports) >= 10 for ports in e["ports_to"].values()):
                fired.append("port scan rule")
            if fails.get(s, 0) > 0 and len(e["edges"]) >= 10:
                fired.append("failed fan-out (possible)")
            if s in learned:
                new = e["edges"] - learned[s]
                weight = len(new) + sum(1 for d, _p in new if str(d).startswith("ext:"))
                if weight >= 2:
                    fired.append("contract violation")
                now = {"flows": e["flows"], "peers": len({d for d, _p in e["edges"]}), "ports": len({p for _d, p in e["edges"]})}
                for m, v in now.items():
                    xs = vols[s][m]
                    if len(xs) >= 5:
                        med = statistics.median(xs)
                        mad = statistics.median([abs(x - med) for x in xs]) * 1.4826
                        if (v - med) / max(mad, 1.0, 0.1 * med) >= 6 and v - med >= 5:
                            fired.append("volume surge")
                            break
            if fired:
                per_poll.append({"t": r["t"], "src": s, "fired": fired})
    report = {"attacks": [], "false_alarm_polls": 0}
    in_attack = lambda p, at: p["src"] == at["src"] and at["start"] <= p["t"] <= at["end"] + 60  # noqa: E731
    for at in attacks:
        hits = [p for p in per_poll if in_attack(p, at)]
        rules = sorted({f for p in hits for f in p["fired"]})
        report["attacks"].append({"name": at["name"], "src": at["src"], "caught": bool(hits), "rules": rules,
                                  "seconds_to_detect": round(min(p["t"] for p in hits) - at["start"]) if hits else None})
    report["false_alarm_polls"] = sum(1 for p in per_poll if not any(in_attack(p, at) for at in attacks))
    report["false_alarm_workloads"] = sorted({p["src"] for p in per_poll if not any(in_attack(p, at) for at in attacks)})
    Path(a.out).write_text(json.dumps(report, indent=1), encoding="utf-8")
    for x in report["attacks"]:
        print(f"  {'CAUGHT' if x['caught'] else 'missed':6s} {x['name']:20s} {x['src']:16s} by {x['rules']} after {x['seconds_to_detect']} s")
    print(f"today's rules: {sum(x['caught'] for x in report['attacks'])}/{len(attacks)} attacks; false alarms in "
          f"{report['false_alarm_polls']} polls on {report['false_alarm_workloads']}")


if __name__ == "__main__":
    main()
