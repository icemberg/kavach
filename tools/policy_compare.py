"""Compare alarm policies on the detector votes recorded by a replay run.

Ground truth comes from the dataset labels: an IP is an attacker if it sent
labelled-malicious traffic, a victim if it received it.

    python tools/policy_compare.py runs/<replay run>/audit.jsonl \
        --start-at 2022-05-04T16:30:00 --end-at 2022-05-04T17:00:00
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.__main__ import _twin_from_flows  # noqa: E402
from kavach.adapters.replay import CsvFlowReplay  # noqa: E402
from kavach.detectors.features import FLOW_COLUMNS as C  # noqa: E402

ML = {"flow_ann", "flow_random_forest", "flow_isolation_forest", "traffic_gnn_lstm"}
POLICIES = {
    "any single detector": lambda ds: len(ds) >= 1,
    "current (>=2 agree, or a rule alone)": lambda ds: len(ds) >= 2 or "attack_type_rules" in ds,
    ">=2 agree, rules may not act alone": lambda ds: len(ds) >= 2,
    ">=2 ML models agree": lambda ds: len(ds & ML) >= 2,
    "port-scan rule alone": lambda ds: "attack_type_rules" in ds,
    "random forest alone": lambda ds: "flow_random_forest" in ds,
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("audit")
    ap.add_argument("--flows", default=str(ROOT / "legacy/Guidewire_Hackathon/datasets/elastic_may2022_data.csv"))
    ap.add_argument("--start-at", required=True)
    ap.add_argument("--end-at", required=True)
    a = ap.parse_args()

    df = CsvFlowReplay(Path(a.flows), start_at=a.start_at, end_at=a.end_at).frame
    bad = df[df["label"].astype(str).str.lower() == "malicious"]
    attackers, victims = set(bad[C["src_ip"]].astype(str)), set(bad[C["dst_ip"]].astype(str))
    pod_ip = {f"pod:{p.namespace}/{p.name}": p.ip for p in _twin_from_flows(df).pods()}

    def ip_of(key: str):
        return key[len("ip:/"):] if key.startswith("ip:/") else pod_ip.get(key)

    entries = [json.loads(line) for line in open(a.audit, encoding="utf-8")]
    ticks = [e["anomalous_by_detector"] for e in entries if e["stage"] == "signals"]
    print(f"flows={len(df)} malicious={len(bad)} attacker IPs={len(attackers)} victim IPs={len(victims)}")
    print(f"{'policy':40s} {'flagged':>7s} {'in attack':>9s} {'precision':>9s} {'attackers':>9s}")
    for name, rule in POLICIES.items():
        flagged = set()
        for votes in ticks:
            per = collections.defaultdict(set)
            for det, keys in votes.items():
                for k in keys:
                    if k.startswith(("ip:", "pod:replay/")):
                        per[k].add(det)
            flagged |= {ip_of(k) for k, ds in per.items() if rule(ds)} - {None}
        hit = len(flagged & (attackers | victims))
        prec = f"{hit / len(flagged):.2f}" if flagged else "-"
        print(f"{name:40s} {len(flagged):7d} {hit:9d} {prec:>9s} {len(flagged & attackers):>6d}/{len(attackers)}")


if __name__ == "__main__":
    main()
