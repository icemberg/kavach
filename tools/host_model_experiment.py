"""Does more attacker variety make the host-behaviour model generalise?

  A: train May-2021            -> threshold on Feb-2022     -> test May-2022 (first try)
  B: train May-2021 + Feb-2022 -> threshold by out-of-fold CV -> test May-2022

Host-minute samples are cached in runs/ so variants are cheap.
"""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402
from sklearn.model_selection import GroupKFold  # noqa: E402

from train_host_model import best_threshold, load, per_attacker, samples  # noqa: E402
from kavach.detectors import features as F  # noqa: E402

X = list(F.HOST_FEATURES)
CACHE = ROOT / "runs" / "host_samples.pkl"


def get():
    if CACHE.exists():
        return pd.read_pickle(CACHE)
    d = {"may21": samples(load("elastic_may2021_malicious_data.csv")),
         "feb22": samples(load("elastic_february2022_data.csv")),
         "may22": samples(load("elastic_may2022_data.csv", "2022-05-04T15:50:00", "2022-05-04T17:20:00"))}
    pd.to_pickle(d, CACHE)
    return d


def model():
    return HistGradientBoostingClassifier(random_state=42, class_weight="balanced", max_iter=300)


def main():
    d = get()
    out = {}
    # A
    m = model().fit(d["may21"][X], d["may21"]["y"])
    thr = best_threshold(d["feb22"]["y"], m.predict_proba(d["feb22"][X])[:, 1])
    p = m.predict_proba(d["may22"][X])[:, 1]
    out["A_train_may21"] = {"feb22_auc": round(roc_auc_score(d["feb22"]["y"], m.predict_proba(d["feb22"][X])[:, 1]), 3),
                            "may22_auc": round(roc_auc_score(d["may22"]["y"], p), 3), "threshold": thr,
                            "may22": per_attacker(d["may22"], p >= thr)}
    # B
    tr = pd.concat([d["may21"].assign(cap="may21"), d["feb22"].assign(cap="feb22")], ignore_index=True)
    groups = tr["src_ip_group"] = tr[F.FLOW_COLUMNS["src_ip"]].astype("category").cat.codes  # hosts never split
    oof = np.zeros(len(tr))
    for tri, vai in GroupKFold(n_splits=5).split(tr, tr["y"], groups):
        oof[vai] = model().fit(tr.iloc[tri][X], tr.iloc[tri]["y"]).predict_proba(tr.iloc[vai][X])[:, 1]
    thr = best_threshold(tr["y"], oof)
    m = model().fit(tr[X], tr["y"])
    p = m.predict_proba(d["may22"][X])[:, 1]
    out["B_train_may21_feb22"] = {"oof_auc": round(roc_auc_score(tr["y"], oof), 3),
                                  "may22_auc": round(roc_auc_score(d["may22"]["y"], p), 3), "threshold": thr,
                                  "may22": per_attacker(d["may22"], p >= thr)}
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    main()
