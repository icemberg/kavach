"""Train and check the per-workload behaviour model on a live cluster.

  collect   record Hubble traffic per source workload every 15 s (JSON lines; nothing in the cluster changes)
  run       train on the first --warm-minutes of normal traffic (no labels), then score everything after it,
            and report: each attack caught or not and how fast, false alarms per hour, AUC, and why each alarm fired

    python tools/host_behaviour_live.py collect --minutes 120 --out runs/hb/normal.jsonl
    python tools/host_behaviour_live.py run --data runs/hb/normal.jsonl,runs/hb/eval.jsonl --warm-minutes 115 \
        --attacks runs/hb/attacks.jsonl
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.detectors import host_behaviour as hb  # noqa: E402


def _kubectl(ctx: str, *args: str) -> dict:
    out = subprocess.run(["kubectl", "--context", ctx, *args, "-o", "json"], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=60)
    return json.loads(out.stdout) if out.returncode == 0 and out.stdout else {"items": []}


def workload_map(ctx: str) -> dict:
    """Pod and Service IPs -> a stable workload name (pod IPs change on restart; the workload does not)."""
    m = {}
    for p in _kubectl(ctx, "get", "pods", "-A")["items"]:
        ip, ns = p["status"].get("podIP"), p["metadata"]["namespace"]
        labels = p["metadata"].get("labels") or {}
        name = labels.get("app") or labels.get("k8s-app") or "-".join(p["metadata"]["name"].split("-")[:-2]) or p["metadata"]["name"]
        if ip:
            m[ip] = f"{ns}/{name}"
    for s in _kubectl(ctx, "get", "svc", "-A")["items"]:
        ip = s["spec"].get("clusterIP")
        if ip and ip != "None":
            m[ip] = f"svc:{s['metadata']['namespace']}/{s['metadata']['name']}"
    return m


def collect(args) -> None:
    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.detectors.contract import is_request

    src = HubbleFlowSource(args.namespaces.split(","), context=args.context, max_window_s=60)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    names, names_at = workload_map(args.context), time.time()
    name = lambda ip: names.get(ip, f"ext:{ip}")  # noqa: E731
    mine = tuple(f"{n}/" for n in args.namespaces.split(","))
    end = time.time() + args.minutes * 60
    with out.open("a", encoding="utf-8") as fh:
        while time.time() < end:
            t0 = time.time()
            if t0 - names_at > 60:
                names, names_at = workload_map(args.context), t0
            try:
                flows = src.poll()
            except Exception as e:  # noqa: BLE001 - one failed poll is a gap, not the end of the recording
                print("poll failed:", str(e)[:120], flush=True)
                time.sleep(args.interval)
                continue
            edges = defaultdict(lambda: [0, 0])
            for f in flows:
                if not is_request(f):
                    continue
                s = name(f.src_ip)
                if not s.startswith(mine):
                    continue
                e = edges[(s, name(f.dst_ip), int(f.dst_port))]
                e[0] += max(1, int(f.packets or 1))
                e[1] += 1
            tcp = defaultdict(lambda: [0, 0])
            for h in src.last_handshakes:
                s = name(h.src)
                if s.startswith(mine):
                    tcp[s][0] += max(0, h.syn - h.synack - h.rst)
                    tcp[s][1] += h.rst
            drops = defaultdict(int)
            for k, n in (src.last_dropped or {}).items():
                s = name(k[0])
                if s.startswith(mine):
                    drops[s] += int(n)
            rec = {"t": round(t0, 1), "edges": [[s, d, p, v[0], v[1]] for (s, d, p), v in edges.items()],
                   "tcp": [[s, v[0], v[1]] for s, v in tcp.items()], "drops": [[s, n] for s, n in drops.items()]}
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            time.sleep(max(0.0, args.interval - (time.time() - t0)))
    print("recorded", out)


def run(args) -> None:
    import numpy as np
    from sklearn.metrics import roc_auc_score

    records = [r for p in args.data.split(",") for r in hb.read_jsonl(Path(p))]
    records.sort(key=lambda r: r["t"])
    windows = hb.windows_from_records(records)
    keys = sorted(windows)
    start = keys[0]
    attacks = hb.read_jsonl(Path(args.attacks)) if args.attacks else []
    if args.warm_minutes <= 0:  # train on everything up to one minute before the first attack
        args.warm_minutes = int(min(a["start"] for a in attacks) // 60) - 1 - start
    warm_end = start + args.warm_minutes
    rows, _hist = hb.feature_rows(windows, learn_until=warm_end)
    fit_from = start + args.warm_minutes // 3  # the first third only builds the history
    train = [r for r in rows if fit_from <= r["window"] < warm_end]
    test = [r for r in rows if r["window"] >= warm_end]
    model = hb.HostBehaviourModel(budget=args.budget).fit(train, warm_minutes=args.warm_minutes,
                                                          train_from=fit_from * 60, train_to=warm_end * 60)
    if args.save:
        model.save(Path(args.save))
    scores = model.score(test)
    flagged = scores >= model.threshold

    def attack_of(r):
        for a in attacks:
            if r["src"] == a["src"] and int(a["start"] // 60) <= r["window"] <= int(a["end"] // 60) + 1:
                return a["name"]
        return None
    labels = np.array([1 if attack_of(r) else 0 for r in test])
    report = {"warm_minutes": args.warm_minutes, "train_rows": len(train), "test_rows": len(test),
              "test_minutes": len({r["window"] for r in test}), "threshold": round(model.threshold, 4),
              "workloads": sorted({r["src"] for r in rows}), "attacks": [], "false_alarms": []}
    for a in attacks:
        hits = [(r, s) for r, s, f in zip(test, scores, flagged) if f and attack_of(r) == a["name"]]
        first = min(hits, key=lambda h: h[0]["window"]) if hits else None
        best = max(((r, s) for r, s in zip(test, scores) if attack_of(r) == a["name"]), key=lambda h: h[1], default=None)
        report["attacks"].append({
            "name": a["name"], "src": a["src"], "caught": bool(hits),
            "minutes_to_detect": (first[0]["window"] - int(a["start"] // 60)) if first else None,
            "why": model.explain(first[0]) if first else (model.explain(best[0]) if best else []),
            "best_score_vs_threshold": round(float(best[1] / model.threshold), 2) if best else None})
    for r, s, f in zip(test, scores, flagged):
        if f and not attack_of(r):
            report["false_alarms"].append({"window": r["window"], "src": r["src"], "why": model.explain(r)})
    minutes = max(1, report["test_minutes"])
    normal = [r for r in test if not attack_of(r)]
    report["false_alarm_minutes_per_hour"] = round(len(report["false_alarms"]) / minutes * 60, 2)
    report["false_alarm_workloads"] = sorted({f["src"] for f in report["false_alarms"]})
    report["normal_workload_minutes"] = len(normal)
    report["auc"] = round(float(roc_auc_score(labels, scores)), 3) if 0 < labels.sum() < len(labels) else None
    out = Path(args.report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    caught = sum(a["caught"] for a in report["attacks"])
    print(f"trained on {len(train)} normal workload-minutes; tested {len(test)} workload-minutes over {minutes} min")
    for a in report["attacks"]:
        print(f"  {'CAUGHT' if a['caught'] else 'missed':6s} {a['name']:28s} {a['src']:22s} "
              f"after {a['minutes_to_detect']} min | {'; '.join(a['why'][:3])}")
    print(f"attacks caught {caught}/{len(attacks)}; false alarms {len(report['false_alarms'])} workload-minutes "
          f"({report['false_alarm_minutes_per_hour']}/h) on {report['false_alarm_workloads']}; AUC {report['auc']}")
    print("report", out)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--context", default="kavach")
    c.add_argument("--namespaces", default="shop")
    c.add_argument("--minutes", type=float, default=120)
    c.add_argument("--interval", type=float, default=15)
    c.add_argument("--out", required=True)
    r = sub.add_parser("run")
    r.add_argument("--data", required=True)
    r.add_argument("--warm-minutes", type=int, default=0, help="0 = up to one minute before the first attack")
    r.add_argument("--attacks", default="")
    r.add_argument("--budget", type=float, default=0.005)
    r.add_argument("--save", default="")
    r.add_argument("--report", default=str(ROOT / "runs" / "host_behaviour_live_report.json"))
    a = ap.parse_args()
    {"collect": collect, "run": run}[a.cmd](a)


if __name__ == "__main__":
    main()
