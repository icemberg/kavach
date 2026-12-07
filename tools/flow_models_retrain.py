"""Can the flow ANN and the flow RandomForest be fixed by retraining on inputs that mean the same on any network?

The current models fail for two reasons (tools/network_models_check.py): the ANN learned one network's IP addresses
and ports, and the RandomForest's only signal that transferred was bytes and durations, which Hubble does not give.
Here both are retrained per flow on identity-free inputs Hubble gives:
  protocol, destination-port class (well-known / registered / ephemeral), source-port class, and context in the same
  minute: flows, peers and ports of this source; flows and ports of this (source, destination) pair; sources of this
  destination.
Deployment rules, as in tools/model_bakeoff.py: leave one capture out (trained on the other two captures' labels),
threshold = the score that flags 0.5 % of benign host-minutes in training, a host-minute's score = its highest flow
score, results per attacker host.

    python tools/flow_models_retrain.py
"""
from __future__ import annotations

import json
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import model_bakeoff as B  # noqa: E402
from kavach.detectors import features as F  # noqa: E402

C = F.FLOW_COLUMNS
SRC, DST = C["src_ip"], C["dst_ip"]
FEATS = ["proto", "dport_class", "sport_class", "src_flows", "src_dsts", "src_dports", "pair_flows", "pair_dports", "dst_srcs"]
CACHE = ROOT / "runs" / "flow_retrain_samples.pkl"
TEST = {"may21": ("2021-05-23T00:00:00", None), "feb22": ("2022-02-25T13:14:00", None),
        "may22": ("2022-05-04T15:50:00", "2022-05-04T17:20:00")}


def port_class(p: pd.Series) -> pd.Series:
    p = pd.to_numeric(p, errors="coerce").fillna(-1)
    return np.select([p < 0, p < 1024, p < 49152], [0, 1, 2], 3)


def capture(files, per_capture=400_000) -> pd.DataFrame:
    parts = []
    for f in files:
        path = B.DATA / f
        with open(path, encoding="utf-8", errors="ignore") as fh:
            sep = ";" if fh.readline().count(";") > 1 else ","
        cols = [SRC, DST, C["src_port"], C["dst_port"], C["protocol"], C["timestamp"], "label"]
        for ch in pd.read_csv(path, sep=sep, usecols=cols, chunksize=400_000, low_memory=False):
            ch = ch[F.request_mask(ch)]
            ch = ch.assign(_minute=pd.to_datetime(ch[C["timestamp"]], errors="coerce", utc=True).dt.floor("min")).dropna(subset=["_minute"])
            parts.append(ch)
    d = pd.concat(parts, ignore_index=True)
    d["proto"] = d[C["protocol"]].astype(str).str.lower().map({"tcp": 0, "udp": 1}).fillna(2)
    d["dport_class"], d["sport_class"] = port_class(d[C["dst_port"]]), port_class(d[C["src_port"]])
    d["y"] = d["label"].astype(str).str.lower().eq("malicious").astype(int)
    g = d.groupby(["_minute", SRC])
    d["src_flows"] = g[SRC].transform("size")
    d["src_dsts"] = g[DST].transform("nunique")
    d["src_dports"] = g[C["dst_port"]].transform("nunique")
    gp = d.groupby(["_minute", SRC, DST])
    d["pair_flows"] = gp[SRC].transform("size")
    d["pair_dports"] = gp[C["dst_port"]].transform("nunique")
    d["dst_srcs"] = d.groupby(["_minute", DST])[SRC].transform("nunique")
    keep = ["_minute", SRC, "y"] + FEATS
    d = d[keep]
    # many identical rows: keep the per-(minute, host) structure but sample for training speed
    return d.sample(n=min(per_capture, len(d)), random_state=42) if len(d) > per_capture else d


def build():
    if CACHE.exists():
        return pd.read_pickle(CACHE)
    out = {}
    for cap, (files, _w, _t0, _t1) in B.CAPTURES.items():
        t = time.time()
        files = [f for f in files if "benign" not in f]  # labelled attack files (May-2021's benign file has no attacks)
        out[cap] = capture(files)
        print(f"{cap}: {len(out[cap]):,} request flows sampled ({time.time() - t:.0f} s)", flush=True)
    pd.to_pickle(out, CACHE)
    return out


def host_minutes(d: pd.DataFrame, score: np.ndarray) -> pd.DataFrame:
    return d.assign(s=score).groupby(["_minute", SRC]).agg(s=("s", "max"), y=("y", "max")).reset_index()


def main() -> None:
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.neural_network import MLPClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import FunctionTransformer, StandardScaler

    data = build()
    models = {
        "RandomForest, identity-free Hubble inputs": lambda: RandomForestClassifier(
            n_estimators=200, min_samples_leaf=5, class_weight="balanced", n_jobs=4, random_state=42),
        "MLP (ANN), identity-free Hubble inputs": lambda: make_pipeline(
            FunctionTransformer(np.log1p), StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=200, early_stopping=True, random_state=42)),
        "Gradient boosting, identity-free Hubble inputs": lambda: HistGradientBoostingClassifier(
            class_weight="balanced", max_iter=300, random_state=42),
    }
    results = {}
    for name, make in models.items():
        per = {}
        for cap in data:
            tr = pd.concat([data[c] for c in data if c != cap], ignore_index=True)
            m = make().fit(tr[FEATS].values, tr["y"].values)
            hm_tr = host_minutes(tr, m.predict_proba(tr[FEATS].values)[:, 1])
            thr = np.quantile(hm_tr.loc[hm_tr.y == 0, "s"], 1 - B.BUDGET)
            t0, t1 = TEST[cap]
            te = data[cap][data[cap]["_minute"] >= pd.Timestamp(t0, tz="UTC")]
            if t1:
                te = te[te["_minute"] < pd.Timestamp(t1, tz="UTC")]
            hm = host_minutes(te, m.predict_proba(te[FEATS].values)[:, 1])
            per[cap] = B.host_result(hm, (hm["s"] >= thr).values, hm["s"].values)
        tot = {k: sum(p[k] for p in per.values()) for k in ("caught", "attackers", "innocent_hosts")}
        results[name] = {"total": tot, "per_capture": per}
        print(f"{name:48s} caught {tot['caught']:2d}/{tot['attackers']}  innocent hosts {tot['innocent_hosts']:3d} | "
              + "  ".join(f"{c} {per[c]['caught']}/{per[c]['attackers']} inn {per[c]['innocent_hosts']} auc {per[c]['auc']}" for c in per),
              flush=True)
    out = ROOT / "runs" / f"flow_models_retrain_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"features": FEATS, "budget": B.BUDGET, "results": results}, indent=1, default=str), encoding="utf-8")
    print("written", out)


if __name__ == "__main__":
    main()
