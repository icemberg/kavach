"""Train the host-behaviour network model and compare it, per attacker, with the
current ensemble.

  train      elastic_may2021_malicious_data.csv (benign + attacks)
  threshold  elastic_february2022_data.csv      (max F1 on host-minutes)
  test       elastic_may2022_data.csv 15:50-17:20 (held out; same window as docs/DETECTION_EVAL.md)

A sample is one (minute, source host). Label: the host sent labelled-malicious
traffic in that minute. Features: kavach.detectors.features.HOST_FEATURES
(counts only, no bytes, so the model also runs on live Hubble data).

    python tools/train_host_model.py
"""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "model_audit"))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from audit import metrics  # noqa: E402
from kavach.detectors import features as F  # noqa: E402
from kavach.detectors.repository import ArtefactSpec, ModelRepository  # noqa: E402

DATA = ROOT / "legacy" / "Guidewire_Hackathon" / "datasets"
C = F.FLOW_COLUMNS
SEED = 42


def load(name, start=None, end=None) -> pd.DataFrame:
    path = DATA / name
    with open(path, encoding="utf-8", errors="ignore") as fh:
        sep = ";" if fh.readline().count(";") > 1 else ","
    cols = [C["src_ip"], C["dst_ip"], C["src_port"], C["dst_port"], C["timestamp"], "label"]
    parts = []
    for chunk in pd.read_csv(path, sep=sep, usecols=cols, chunksize=300_000, low_memory=False):
        chunk["_ts"] = pd.to_datetime(chunk[C["timestamp"]], errors="coerce", utc=True)
        keep = chunk["_ts"].notna()
        if start:
            keep &= chunk["_ts"] >= pd.Timestamp(start, tz="UTC")
        if end:
            keep &= chunk["_ts"] < pd.Timestamp(end, tz="UTC")
        parts.append(chunk[keep])
    df = pd.concat(parts)
    df["_minute"] = df["_ts"].dt.floor("min")
    return df


def samples(df: pd.DataFrame) -> pd.DataFrame:
    feats = F.host_minute_features(df)
    bad = df[df["label"].astype(str).str.lower() == "malicious"][["_minute", C["src_ip"]]].drop_duplicates()
    bad["y"] = 1
    out = feats.merge(bad, on=["_minute", C["src_ip"]], how="left")
    out["y"] = out["y"].fillna(0).astype(int)
    return out


def best_threshold(y, s) -> float:
    from sklearn.metrics import precision_recall_curve

    prec, rec, thr = precision_recall_curve(y, s)
    f1 = 2 * prec[:-1] * rec[:-1] / np.clip(prec[:-1] + rec[:-1], 1e-9, None)
    return float(thr[int(np.argmax(f1))])


def per_attacker(test: pd.DataFrame, flagged: np.ndarray) -> dict:
    t = test.assign(flag=flagged)
    attackers = set(t.loc[t.y == 1, C["src_ip"]])
    caught = set(t.loc[(t.y == 1) & t.flag, C["src_ip"]])
    first_bad = t[t.y == 1].groupby(C["src_ip"])["_minute"].min()
    first_flag = t[(t.y == 1) & t.flag].groupby(C["src_ip"])["_minute"].min()
    delays = sorted(round((first_flag[a] - first_bad[a]).total_seconds() / 60, 1) for a in caught)
    innocent = set(t[C["src_ip"]]) - attackers
    false_hosts = set(t.loc[t.flag & t[C["src_ip"]].isin(innocent), C["src_ip"]])
    minutes = max(1.0, (t["_minute"].max() - t["_minute"].min()).total_seconds() / 60 + 1)
    return {"attackers_caught": f"{len(caught)}/{len(attackers)}", "minutes_to_detect": delays,
            "attack_minute_recall": round(float(t.loc[t.y == 1, "flag"].mean()), 3),
            "false_hosts": len(false_hosts),
            "false_host_minutes_per_hour": round(float((t.flag & t[C["src_ip"]].isin(innocent)).sum()) / minutes * 60, 1)}


def main() -> None:
    from sklearn.ensemble import HistGradientBoostingClassifier

    print("building samples ...", flush=True)
    train = samples(load("elastic_may2021_malicious_data.csv"))
    cal = samples(load("elastic_february2022_data.csv"))
    test = samples(load("elastic_may2022_data.csv", "2022-05-04T15:50:00", "2022-05-04T17:20:00"))
    for n, d in (("train", train), ("calibration", cal), ("test", test)):
        print(f"  {n:11s} host-minutes={len(d):6d} malicious={int(d.y.sum())}")
    X = list(F.HOST_FEATURES)
    model = HistGradientBoostingClassifier(random_state=SEED, class_weight="balanced", max_iter=300)
    model.fit(train[X], train["y"])
    thr = best_threshold(cal["y"], model.predict_proba(cal[X])[:, 1])
    res = {}
    for name, d in (("feb2022_calibration", cal), ("may2022_holdout", test)):
        p = model.predict_proba(d[X])[:, 1]
        res[name] = {"host_minute": metrics(d["y"], p >= thr, p), "per_attacker": per_attacker(d, p >= thr)}
    print(json.dumps(res, indent=2, default=str))

    dst = ROOT / "models" / "network"
    joblib.dump(model, dst / "host_behavior.joblib")
    ModelRepository(ROOT / "models").register(ArtefactSpec(
        name="host_behavior", framework="sklearn", files={"model": "network/host_behavior.joblib"}, sha256={},
        features=X, threshold=thr, trained_on="elastic_may2021_malicious (host-minutes)", metrics=res,
        options={"window_seconds": 60},
        notes="New model: one sample per (minute, source host); counts only, so it runs on Hubble data too."))
    print(f"registered host_behavior, threshold {thr:.4f}")


if __name__ == "__main__":
    main()
