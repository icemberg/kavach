"""Real training data for the CPU / memory models, and a fair comparison with the synthetic ones.

  collect   R rounds on the live cluster. Each round deploys, with sizes that change per round:
              cpuhog    a busy loop at its CPU limit              -> cpu_anomaly = 1
              memhigh   memory held at ~75 % of its limit         -> memory_anomaly = 1
              cpulight  short bursts with sleeps (hard negative)  -> 0
              memok     memory held at ~30 % of its limit (hard)  -> 0
              healthy   an idle web server                         -> 0
            plus the shop pods (all 0). One ResourceSample per pod per 15 s tick.
  evaluate  leave-one-round-out: a gradient-boosting model trained on the real rounds it has not
            seen, against the current model trained on synthetic data (with its rescaling and the
            site calibration), on the same 21 features. Pod-level: a positive pod is caught if any
            of its ticks is flagged; a negative pod is a false alarm if any tick is flagged.

    python tools/real_resource_data.py collect --rounds 3
    python tools/real_resource_data.py evaluate runs/real_resource_<ts>.csv [--save]
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from kavach.detectors import features as F  # noqa: E402

NS, CTX, TICK = "realdata", "kavach", 15.0
STRESS, BUSYBOX = "polinux/stress:1.0.4", "busybox:1.36"


def kubectl(*args, input_text=None):
    out = subprocess.run(["kubectl", "--context", CTX, *args], input=input_text, capture_output=True, text=True, timeout=180)
    return (out.stdout + out.stderr).strip()


def round_manifest(rnd: int) -> tuple:
    rng = random.Random(1000 + rnd)
    cpu_lim = rng.choice(["200m", "300m", "500m"])
    mem_lim = rng.choice([64, 96, 128])
    items = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}]

    def dep(name, spec):
        items.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
                      "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}},
                               "template": {"metadata": {"labels": {"app": name}},
                                            "spec": {"containers": [{"name": name, **spec}]}}}})
    dep("cpuhog", {"image": BUSYBOX, "command": ["sh", "-c", "yes > /dev/null"],
                   "resources": {"requests": {"cpu": "50m"}, "limits": {"cpu": cpu_lim, "memory": "32Mi"}}})
    dep("memhigh", {"image": STRESS, "command": ["stress", "--vm", "1", "--vm-bytes", f"{int(mem_lim * 0.75)}M", "--vm-hang", "0"],
                    "resources": {"requests": {"memory": "16Mi"}, "limits": {"cpu": "100m", "memory": f"{mem_lim}Mi"}}})
    dep("cpulight", {"image": BUSYBOX, "command": ["sh", "-c", "while :; do i=0; while [ $i -lt 3000 ]; do i=$((i+1)); done; sleep 2; done"],
                     "resources": {"limits": {"cpu": cpu_lim, "memory": "32Mi"}}})
    dep("memok", {"image": STRESS, "command": ["stress", "--vm", "1", "--vm-bytes", f"{int(mem_lim * 0.3)}M", "--vm-hang", "0"],
                  "resources": {"limits": {"cpu": "100m", "memory": f"{mem_lim}Mi"}}})
    dep("healthy", {"image": "nginx:1.27-alpine", "resources": {"limits": {"cpu": "100m", "memory": f"{mem_lim}Mi"}}})
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items}), {"cpu_limit": cpu_lim, "memory_limit_mi": mem_lim}


def collect(rounds: int, ticks: int) -> Path:
    from kavach.adapters.k8s_sources import KubernetesResourceSource

    src = KubernetesResourceSource([NS, "shop"])
    rows = []
    for rnd in range(rounds):
        text, sizes = round_manifest(rnd)
        print(f"round {rnd}: {sizes}", flush=True)
        kubectl("apply", "-f", "-", input_text=text)
        kubectl("-n", NS, "rollout", "status", "deploy", "--timeout=180s")
        time.sleep(45)  # let usage settle; metrics-server needs ~1 scrape
        for t in range(ticks):
            t0 = time.time()
            for s in src.poll():
                app = s.workload or s.pod
                row = dict(s.__dict__, round=rnd, tick=t, app=app,
                           cpu_anomaly=int(s.namespace == NS and app == "cpuhog"),
                           memory_anomaly=int(s.namespace == NS and app == "memhigh"))
                rows.append(row)
            time.sleep(max(0.0, TICK - (time.time() - t0)))
        kubectl("delete", "namespace", NS, "--wait=true")
    out = ROOT / "runs" / f"real_resource_{time.strftime('%Y%m%d-%H%M%S')}.csv"
    pd.DataFrame(rows).to_csv(out, index=False)
    print(f"wrote {out} ({len(rows)} samples)")
    return out


def features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.sort_values(["round", "namespace", "pod", "timestamp"]).rename(columns={"pod": "pod_name"})
    df["pod_name"] = df["round"].astype(str) + ":" + df["pod_name"]  # a pod's history never crosses rounds
    feats = F.resource_features(df, group_by=("namespace", "pod_name"))
    return feats.dropna(subset=list(F.RESOURCE_FEATURES))


def pod_level(frame: pd.DataFrame, flag_col: str, label: str) -> dict:
    g = frame.groupby(["round", "namespace", "pod_name"]).agg(flag=(flag_col, "max"), y=(label, "max"))
    pos, neg = g[g.y == 1], g[g.y == 0]
    return {"caught": int(pos.flag.sum()), "positives": len(pos), "false_alarm_pods": int(neg.flag.sum()), "negatives": len(neg)}


def evaluate(csv: Path, save: bool) -> int:
    import joblib
    from sklearn.ensemble import GradientBoostingClassifier

    from kavach.detectors.calibration import SiteCalibration
    from kavach.detectors.repository import ModelRepository
    from kavach.detectors.workload import ResourceAnomalyDetector

    df = pd.read_csv(csv)
    feats = features(df)
    X = feats[list(F.RESOURCE_FEATURES)].to_numpy(dtype="float32")
    rounds = sorted(feats["round"].unique())
    repo = ModelRepository(ROOT / "models")
    old = ResourceAnomalyDetector(repo)
    old.load()
    cal = SiteCalibration.load(ROOT / "models" / "site_calibration.kavach.json")
    report = {}
    for target, short in (("cpu_anomaly", "cpu"), ("memory_anomaly", "memory")):
        y = feats[target].to_numpy()
        # current model: rescale each sample like the live detector does, then its threshold or the site one
        scaled = df.copy()
        samples = [old._rescaled(_sample(r)) for r in scaled.itertuples(index=False)]
        sf = features(pd.DataFrame([dict(s.__dict__, round=r.round, tick=r.tick, app=r.app, cpu_anomaly=r.cpu_anomaly,
                                         memory_anomaly=r.memory_anomaly) for s, r in zip(samples, scaled.itertuples(index=False))]))
        p_old = old._models[target].predict_proba(sf[list(F.RESOURCE_FEATURES)].to_numpy(dtype="float32"))[:, 1]
        thr = cal.thresholds.get(f"resource_anomaly:{short}")
        threshold = thr.threshold if thr else old._thresholds[target]
        sf["flag_old"] = (p_old > threshold).astype(int)
        # real model: leave one round out
        feats[f"flag_real_{short}"] = 0
        for r in rounds:
            tr, te = feats["round"] != r, feats["round"] == r
            m = GradientBoostingClassifier(random_state=0).fit(X[tr.to_numpy()], y[tr.to_numpy()])
            feats.loc[te, f"flag_real_{short}"] = (m.predict_proba(X[te.to_numpy()])[:, 1] >= 0.5).astype(int)
        report[target] = {"synthetic_model": pod_level(sf, "flag_old", target),
                          "real_model_leave_one_round_out": pod_level(feats, f"flag_real_{short}", target),
                          "synthetic_threshold": round(float(threshold), 4)}
        if save:
            final = GradientBoostingClassifier(random_state=0).fit(X, y)
            path = ROOT / "models" / f"resource_{target}_real.joblib"
            joblib.dump(final, path)
            report[target]["saved"] = str(path.relative_to(ROOT))
    print(json.dumps(report, indent=2))
    out = ROOT / "runs" / f"real_resource_eval_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"data": str(csv), "rounds": len(rounds), "samples": len(feats), "report": report}, indent=2))
    print(f"wrote {out}")
    return 0


def _sample(r):
    from kavach.domain.models import ResourceSample

    return ResourceSample(r.namespace, r.pod, r.cpu_request, r.cpu_limit, r.memory_request, r.memory_limit, r.cpu_usage,
                          r.memory_usage, int(r.restart_count), r.timestamp, r.workload if isinstance(r.workload, str) else "")


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--rounds", type=int, default=3)
    c.add_argument("--ticks", type=int, default=12)
    e = sub.add_parser("evaluate")
    e.add_argument("csv", type=Path)
    e.add_argument("--save", action="store_true")
    a = ap.parse_args()
    if a.cmd == "collect":
        collect(a.rounds, a.ticks)
        return 0
    return evaluate(a.csv, a.save)


if __name__ == "__main__":
    sys.exit(main())
