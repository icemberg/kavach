"""Network detection, measured the way remediation needs it: per attacker.

Remediation acts on a host, not on a flow. So for each detector, and for the
agreement policy that actually opens incidents, this reports:
  * attackers caught      - attacker IPs flagged at least once while attacking
  * time to detect        - minutes from an attacker's first malicious flow to its first flag
  * attack-minute recall  - share of (attacker, active minute) pairs flagged
                            (sustained detection matters for verification)
  * false hosts           - flagged hosts never involved in malicious traffic
  * false host-minutes/h  - false alarms per hour of traffic
The traffic-graph model (one score per minute, cluster-wide) is scored per
minute: was the minute malicious?

    python tools/network_detection_eval.py --flows elastic_may2022_data.csv \
        --start-at 2022-05-04T15:50:00 --end-at 2022-05-04T17:25:00
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.adapters.memory import InMemoryCluster  # noqa: E402
from kavach.adapters.replay import CsvFlowReplay  # noqa: E402
from kavach.bootstrap import Settings, build_registry  # noqa: E402
from kavach.correlation import Correlator  # noqa: E402
from kavach.detectors.base import FlowBatch  # noqa: E402
from kavach.detectors.features import FLOW_COLUMNS as C  # noqa: E402
from kavach.domain.models import SubjectKind  # noqa: E402

NETWORK = ["flow_ann", "flow_random_forest", "flow_isolation_forest", "attack_type_rules", "traffic_gnn_lstm"]
POLICY = "AGREEMENT POLICY (opens incidents)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", default="elastic_may2022_data.csv")
    ap.add_argument("--start-at", default=None)
    ap.add_argument("--end-at", default=None)
    a = ap.parse_args()

    src = CsvFlowReplay(ROOT / "legacy/Guidewire_Hackathon/datasets" / a.flows, start_at=a.start_at, end_at=a.end_at)
    df = src.frame
    bad = df[df["label"].astype(str).str.lower() == "malicious"]
    attackers = set(bad[C["src_ip"]].astype(str))
    involved = attackers | set(bad[C["dst_ip"]].astype(str))
    first_bad = bad.groupby(C["src_ip"])["_ts"].min().to_dict()
    minutes = (df["_ts"].iloc[-1] - df["_ts"].iloc[0]).total_seconds() / 60 if len(df) else 0
    print(f"{a.flows} {a.start_at or 'start'}..{a.end_at or 'end'}: {len(df)} flows, {len(bad)} malicious, "
          f"{len(attackers)} attacker IPs, {len(involved)} involved IPs, {minutes:.0f} min", flush=True)

    reg = build_registry(Settings(detectors=NETWORK))  # dataset thresholds, no live-site calibration
    corr = Correlator(InMemoryCluster())  # no pods: subjects stay IPs
    first_flag = {d: {} for d in NETWORK + [POLICY]}
    att_minutes, flagged_att_minutes = 0, collections.Counter()
    false_hosts = {d: set() for d in NETWORK + [POLICY]}
    false_host_minutes = collections.Counter()
    gnn = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    t0 = time.time()
    tick = 0
    while True:
        flows = src.poll()
        if not flows:
            break
        tick += 1
        tick_bad = [f for f in flows if str(f.label).lower() == "malicious"]
        active = {f.src_ip for f in tick_bad}
        att_minutes += len(active)
        now = max(f.timestamp for f in flows)
        signals = reg.run(FlowBatch(flows))
        per_det = collections.defaultdict(set)
        for s in signals:
            if s.is_anomaly and s.subject.kind is SubjectKind.IP:
                per_det[s.detector].add(s.subject.name)
            if s.detector == "traffic_gnn_lstm":
                key = ("tp" if s.is_anomaly else "fn") if tick_bad else ("fp" if s.is_anomaly else "tn")
                gnn[key] += 1
        per_det[POLICY] = {i.subject.name for i in corr.correlate(signals) if i.subject.kind is SubjectKind.IP}
        for det, ips in per_det.items():
            for ip in ips:
                if ip in attackers and ip not in first_flag[det]:
                    first_flag[det][ip] = now
                if ip in active:
                    flagged_att_minutes[det] += 1
                if ip not in involved:
                    false_hosts[det].add(ip)
                    false_host_minutes[det] += 1
        if tick % 10 == 0:
            print(f"  tick {tick} ({time.time() - t0:.0f}s)", flush=True)

    rows = []
    for det in NETWORK + [POLICY]:
        if det == "traffic_gnn_lstm":
            continue  # cluster-wide: scored per minute below
        delays = [(first_flag[det][ip] - first_bad[ip].timestamp()) / 60 for ip in first_flag[det]]
        rows.append({
            "detector": det,
            "attackers_caught": f"{len(first_flag[det])}/{len(attackers)}",
            "minutes_to_detect": [round(max(0.0, d), 1) for d in delays],
            "attack_minute_recall": round(flagged_att_minutes[det] / att_minutes, 3) if att_minutes else None,
            "false_hosts": len(false_hosts[det]),
            "false_host_minutes_per_hour": round(false_host_minutes[det] / max(minutes, 1) * 60, 1),
        })
    g = gnn
    rows.append({"detector": "traffic_gnn_lstm (per minute)",
                 "minute_recall": round(g["tp"] / max(1, g["tp"] + g["fn"]), 3),
                 "minute_precision": round(g["tp"] / max(1, g["tp"] + g["fp"]), 3), **g})
    print(f"\n{'detector':38s} {'caught':>7s} {'min to detect':>16s} {'att-min recall':>14s} {'false hosts':>11s} {'false/h':>8s}")
    for r in rows:
        if "attackers_caught" in r:
            print(f"{r['detector']:38s} {r['attackers_caught']:>7s} {str(r['minutes_to_detect']):>16s} "
                  f"{r['attack_minute_recall']!s:>14s} {r['false_hosts']:>11d} {r['false_host_minutes_per_hour']:>8}")
        else:
            print(f"{r['detector']:38s} minute recall {r['minute_recall']}, precision {r['minute_precision']} "
                  f"(tp={r['tp']} fp={r['fp']} fn={r['fn']} tn={r['tn']})")
    out = ROOT / "runs" / f"network_eval_{Path(a.flows).stem}_{time.strftime('%H%M%S')}.json"
    out.write_text(json.dumps({"capture": a.flows, "start": a.start_at, "end": a.end_at, "rows": rows}, indent=2))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
