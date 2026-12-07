"""Why do the flow ANN, the flow RandomForest and the traffic GNN+LSTM not work on the live cluster?

  live     feed real Hubble flows through each model's own feature pipeline: what they see, what they output
  offline  on the labelled AssureMOSS captures: accuracy with the real inputs, and with the inputs Hubble gives
           (bytes and durations are 0: Hubble does not report them), plus what the RandomForest relies on

    python tools/network_models_check.py live --polls 16
    python tools/network_models_check.py offline
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kavach.detectors import features as F  # noqa: E402
from kavach.detectors.base import FlowBatch  # noqa: E402
from kavach.detectors.network import FlowAnnDetector, FlowRandomForestDetector, TrafficGraphDetector  # noqa: E402
from kavach.detectors.repository import ModelRepository  # noqa: E402

DATA = ROOT / "legacy" / "Guidewire_Hackathon" / "datasets"
C = F.FLOW_COLUMNS
HUBBLE_ZERO = [C["bytes"], C["duration"]]  # what Kavach fills with 0 for every live flow


def detectors():
    repo = ModelRepository(ROOT / "models")
    ann, rf, gnn = FlowAnnDetector(repo), FlowRandomForestDetector(repo), TrafficGraphDetector(repo)
    for d in (ann, rf, gnn):
        d.load()
    return ann, rf, gnn


def ann_scores(ann, df):
    return np.asarray(ann._predict(ann._scaler.transform(df[list(F.FLOW_FEATURES)]))).ravel()


def rf_scores(rf, df):
    return np.asarray(rf._scores(df[rf._features])).ravel()


def gnn_scores(gnn, frame):
    seqs, wids, labels = F.graph_window_arrays(frame, gnn.history)
    p = np.array([gnn._onnx.score(s) for s in seqs])
    return (1.0 - p if gnn._invert else p), np.asarray(labels)


def live(args) -> None:
    from kavach.adapters.hubble import HubbleFlowSource

    ann, rf, gnn = detectors()
    src = HubbleFlowSource(["shop"], context="kavach")
    flows = []
    for i in range(args.polls):
        t0 = time.time()
        flows += src.poll()
        time.sleep(max(0.0, 15 - (time.time() - t0)))
    df = F.flow_features(F.flows_to_frame(flows))
    out = {"flows": len(df)}
    for col in (C["bytes"], C["duration"], "session_bytes_total", "session_duration_total"):
        out[f"share of flows with {col} == 0"] = round(float((df[col] == 0).mean()), 3)
    for name, det, s in (("flow_ann", ann, ann_scores(ann, df)), ("flow_random_forest", rf, rf_scores(rf, df))):
        out[name] = {"threshold": round(float(det._threshold), 4), "score min/median/max":
                     [round(float(x), 4) for x in (s.min(), np.median(s), s.max())],
                     "distinct scores": int(len(np.unique(np.round(s, 6)))),
                     "share flagged": round(float((s > det._threshold).mean()), 4)}
    frame = F.flows_to_frame(flows)
    p, _ = gnn_scores(gnn, frame)
    out["traffic_gnn_lstm"] = {"windows": int(len(p)), "threshold": round(float(gnn._threshold), 4),
                               "scores": [round(float(x), 4) for x in p]}
    print(json.dumps(out, indent=1))
    (ROOT / "runs" / "network_models_live_check.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


def load(name, start=None, end=None, n=None):
    path = DATA / name
    with open(path, encoding="utf-8", errors="ignore") as fh:
        sep = ";" if fh.readline().count(";") > 1 else ","
    cols = [C[k] for k in ("flow_id", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "bytes", "duration", "timestamp")] + ["label"]
    df = pd.read_csv(path, sep=sep, usecols=cols, low_memory=False)
    ts = pd.to_datetime(df[C["timestamp"]], errors="coerce", utc=True)
    keep = ts.notna()
    if start:
        keep &= ts >= pd.Timestamp(start, tz="UTC")
    if end:
        keep &= ts < pd.Timestamp(end, tz="UTC")
    df = df[keep]
    return df.sample(n=min(n, len(df)), random_state=42) if n else df


def auc(y, s):
    from sklearn.metrics import roc_auc_score

    return round(float(roc_auc_score(y, s)), 3) if 0 < y.sum() < len(y) else None


def offline(args) -> None:
    ann, rf, gnn = detectors()
    out = {}
    caps = {"feb22 (tuning capture)": ("elastic_february2022_data.csv", None, None),
            "may22 (held out)": ("elastic_may2022_data.csv", "2022-05-04T15:50:00", "2022-05-04T17:20:00")}
    for cap, (f, a, b) in caps.items():
        raw = load(f, a, b)
        sample = raw.sample(n=min(300_000, len(raw)), random_state=42)
        real = F.flow_features(sample)
        hub = F.flow_features(sample.assign(**{c: 0 for c in HUBBLE_ZERO}))
        y, y_hub = F.flow_labels(real), F.flow_labels(hub)  # zeroing makes more rows duplicates (dropped)
        r = {"flows": len(real), "malicious": int(y.sum()), "flows as Hubble sees them": len(hub)}
        for name, fn, det in (("flow_ann", ann_scores, ann), ("flow_random_forest", rf_scores, rf)):
            s_real, s_hub = fn(det, real), fn(det, hub)
            r[name] = {"AUC with real inputs": auc(y, s_real), "AUC as Hubble sees it (bytes, duration = 0)": auc(y_hub, s_hub),
                       "flagged share real / Hubble": [round(float((s_real > det._threshold).mean()), 4),
                                                      round(float((s_hub > det._threshold).mean()), 4)],
                       "distinct scores real / Hubble": [int(len(np.unique(np.round(s_real, 6)))),
                                                        int(len(np.unique(np.round(s_hub, 6))))]}
        g_real, gy = gnn_scores(gnn, raw)
        g_hub, _ = gnn_scores(gnn, raw.assign(**{C["bytes"]: 0}))
        r["traffic_gnn_lstm (per minute)"] = {"AUC with real inputs": auc(gy, g_real),
                                              "AUC as Hubble sees it (bytes = 0)": auc(gy, g_hub),
                                              "minutes": int(len(gy)), "attack minutes": int(gy.sum())}
        out[cap] = r
        print(cap, json.dumps(r, indent=1), flush=True)
    est = rf._pipe.steps[-1][1] if hasattr(rf._pipe, "steps") else rf._pipe
    if hasattr(est, "feature_importances_"):
        out["random_forest_feature_importance"] = {f: round(float(v), 3) for f, v in
                                                   sorted(zip(rf._features, est.feature_importances_), key=lambda kv: -kv[1])}
        print("RF importance", out["random_forest_feature_importance"])
    (ROOT / "runs" / "network_models_offline_check.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    lv = sub.add_parser("live")
    lv.add_argument("--polls", type=int, default=16)
    sub.add_parser("offline")
    a = ap.parse_args()
    {"live": live, "offline": offline}[a.cmd](a)
