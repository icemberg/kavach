"""The original project's CPU/memory RandomForest (legacy src/notebooks/resource.ipynb) on REAL faults.

resource.ipynb trained a RandomForest (and XGBoost) on kubernetes_resource_allocation_dataset.csv with labels
`cpu_anomaly = cpu_utilization > its 95th percentile` (same for memory), while cpu_utilization is also an input, and
it applied SMOTE before the train/test split; it reported F1 ~0.99 and kept the RandomForest. Here the RandomForest is
retrained the same way (features and labels as in the notebook; balanced class weights instead of SMOTE, which is
not installed and leaked test rows into training anyway) and tested on the real faults injected on the live cluster
(runs/real_resource_*.csv, tools/real_resource_data.py), per pod, next to:
  * Kavach's current CPU/memory model (gradient boosting on synthetic data, rescaled and site-calibrated), and
  * a one-line rule: utilization above 90 % of the limit.

    python tools/resource_rf_check.py
"""
from __future__ import annotations

import glob
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import real_resource_data as R  # noqa: E402

TRAIN = ROOT / "legacy" / "Guidewire_Hackathon" / "datasets" / "kubernetes_resource_allocation_dataset.csv"
STATUS = {"Failed": 0, "Pending": 1, "Running": 2, "Succeeded": 3, "Unknown": 4}  # LabelEncoder order (alphabetical)
FEATS = ["cpu_usage", "memory_usage", "cpu_request", "cpu_limit", "memory_request", "memory_limit", "pod_status",
         "restart_count", "cpu_utilization", "memory_utilization", "cpu_usage_ma", "memory_usage_ma"]


def notebook_frame(df: pd.DataFrame, by=None) -> pd.DataFrame:
    """resource.ipynb cell 0: utilizations and 5-sample moving averages (per pod for the real data)."""
    d = df.copy()
    d["cpu_utilization"] = d["cpu_usage"] / d["cpu_limit"]
    d["memory_utilization"] = d["memory_usage"] / d["memory_limit"]
    roll = (lambda s: s.groupby(by).transform(lambda x: x.rolling(5, min_periods=1).mean())) if by else (lambda s: s.rolling(5).mean())
    d["cpu_usage_ma"] = roll(d["cpu_usage"])
    d["memory_usage_ma"] = roll(d["memory_usage"])
    return d


def main() -> None:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler

    train = notebook_frame(pd.read_csv(TRAIN))
    train["pod_status"] = train["pod_status"].map(STATUS).fillna(2)
    train = train.fillna(train.mean(numeric_only=True))
    for m in ("cpu", "memory"):
        train[f"{m}_anomaly"] = (train[f"{m}_utilization"] > train[f"{m}_utilization"].quantile(0.95)).astype(int)
    real_csv = sorted(glob.glob(str(ROOT / "runs" / "real_resource_*.csv")))[-1]
    real = pd.read_csv(real_csv)
    real = notebook_frame(real.sort_values(["round", "pod", "timestamp"]), by=[real["round"], real["pod"]])
    real["pod_status"] = STATUS["Running"]
    report = {"train_rows": len(train), "real_samples": len(real), "real_data": Path(real_csv).name}
    for target, short in (("cpu_anomaly", "cpu"), ("memory_anomaly", "memory")):
        scaler = StandardScaler().fit(train[FEATS])
        rf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced").fit(
            scaler.transform(train[FEATS]), train[target])
        flag = rf.predict(scaler.transform(real[FEATS].fillna(0)))
        rule = (real[f"{short}_utilization"] > 0.9).astype(int)
        g = real.assign(rf=flag, rule=rule).groupby(["round", "pod"]).agg(rf=("rf", "max"), rule=("rule", "max"), y=(target, "max"))
        pos, neg = g[g.y == 1], g[g.y == 0]
        q95 = float(train[f"{short}_utilization"].quantile(0.95))
        imp = dict(sorted(zip(FEATS, rf.feature_importances_), key=lambda kv: -kv[1])[:3])
        report[target] = {
            "notebook label threshold (95th percentile of utilization)": round(q95, 3),
            "random forest (resource.ipynb)": f"{int(pos.rf.sum())}/{len(pos)} fault pods, {int(neg.rf.sum())}/{len(neg)} false alarm pods",
            "rule: utilization > 90 %": f"{int(pos.rule.sum())}/{len(pos)} fault pods, {int(neg.rule.sum())}/{len(neg)} false alarm pods",
            "random forest top features": {k: round(float(v), 3) for k, v in imp.items()},
        }
    print(json.dumps(report, indent=1))
    out = ROOT / "runs" / f"resource_rf_check_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("written", out, "| the current model's numbers on the same data: python tools/real_resource_data.py evaluate")


if __name__ == "__main__":
    main()
