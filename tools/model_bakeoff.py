"""Which network model would help Kavach on traffic it has never seen? A bake-off under deployment rules.

Rules (the way Kavach runs on a real cluster):
  * Features Hubble can give live: per source host and minute, counts of flows, peers and ports (no bytes).
  * "Learned normal" models see only this cluster's own normal traffic before the test window (warm-up), and pick their
    threshold from warm-up scores alone: no labels.
  * Supervised models are trained on the OTHER captures' labels (leave one capture out) and pick their threshold from
    the training captures' benign scores.
  * Every model gets the same false-alarm budget: its threshold flags 0.5 % of normal host-minutes where it was set.
  * Results per attacker HOST, because Kavach acts on hosts: attackers caught, minutes to detect, innocent hosts
    flagged, false host-minutes per hour.

Captures (AssureMOSS, Kubernetes, CC BY 4.0): May-2021 (warm-up: the separate benign file of 20 May), Feb-2022 (warm-up:
the first 55 min), May-2022 (warm-up: about 25 h before the test window). 12 attacker hosts in the three test windows.

    python tools/model_bakeoff.py            # writes runs/model_bakeoff_<time>.json
"""
from __future__ import annotations

import json
import sys
import time
import warnings
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from kavach.detectors import features as F  # noqa: E402

DATA = ROOT / "legacy" / "Guidewire_Hackathon" / "datasets"
CACHE = ROOT / "runs" / "bakeoff_samples.pkl"
C = F.FLOW_COLUMNS
SRC = C["src_ip"]
BASE = list(F.HOST_FEATURES)
NOVEL = ["new_edges", "new_dsts", "new_ports", "unknown_host", "rel_flows"]
BUDGET = 0.005  # share of normal host-minutes a threshold may flag where it is set

# capture -> (files in time order, warm-up end, test start, test end)
CAPTURES = {
    "may21": (["elastic_may2021_benign_data.csv", "elastic_may2021_malicious_data.csv"], "2021-05-23T00:00:00", "2021-05-23T00:00:00", None),
    "feb22": (["elastic_february2022_data.csv"], "2022-02-25T13:14:00", "2022-02-25T13:14:00", None),
    "may22": (["elastic_may2022_data.csv"], "2022-05-04T15:50:00", "2022-05-04T15:50:00", "2022-05-04T17:20:00"),
}


def flows(name: str) -> pd.DataFrame:
    path = DATA / name
    with open(path, encoding="utf-8", errors="ignore") as fh:
        sep = ";" if fh.readline().count(";") > 1 else ","
    cols = [C["src_ip"], C["dst_ip"], C["src_port"], C["dst_port"], C["timestamp"], "label"]
    parts = []
    for ch in pd.read_csv(path, sep=sep, usecols=cols, chunksize=400_000, low_memory=False):
        ch = ch[F.request_mask(ch)]
        ch = ch.assign(_ts=pd.to_datetime(ch[C["timestamp"]], errors="coerce", utc=True)).dropna(subset=["_ts"])
        ch["_minute"] = ch["_ts"].dt.floor("min")
        ch["_dp"] = pd.to_numeric(ch[C["dst_port"]], errors="coerce").fillna(-1).astype(int)
        ch["_bad"] = ch["label"].astype(str).str.lower().eq("malicious")
        parts.append(ch[["_minute", SRC, C["dst_ip"], C["src_port"], "_dp", "_bad"]])
    return pd.concat(parts, ignore_index=True)


def host_minutes(df: pd.DataFrame, warm_end: pd.Timestamp) -> pd.DataFrame:
    """Base counts per (minute, host) plus novelty against this host's own past. During warm-up the history grows
    minute by minute (causal); from warm_end on it is frozen, like the live service contract."""
    base = F.host_minute_features(df.rename(columns={"_dp": C["dst_port"]}).assign(**{C["dst_port"]: df["_dp"]}))
    bad = df[df["_bad"]][["_minute", SRC]].drop_duplicates().assign(y=1)
    base = base.merge(bad, on=["_minute", SRC], how="left").fillna({"y": 0})
    edges = df[["_minute", SRC, C["dst_ip"], "_dp"]].drop_duplicates()
    hist_edges, hist_dsts, hist_ports = defaultdict(set), defaultdict(set), defaultdict(set)
    flows_hist = defaultdict(list)
    nflows = base.set_index(["_minute", SRC])["n_flows"].to_dict()
    rows = []
    for minute, g in edges.groupby("_minute", sort=True):
        learning = minute < warm_end
        for src, e in g.groupby(SRC):
            es = set(zip(e[C["dst_ip"]], e["_dp"]))
            ds, ps = set(e[C["dst_ip"]]), set(e["_dp"])
            known = src in hist_edges
            past = flows_hist[src]
            med = float(np.median(past)) if past else 0.0
            rows.append((minute, src, len(es - hist_edges[src]), len(ds - hist_dsts[src]), len(ps - hist_ports[src]),
                         0 if known else 1, nflows.get((minute, src), 0) / (med + 1.0)))
            if learning:
                hist_edges[src] |= es
                hist_dsts[src] |= ds
                hist_ports[src] |= ps
                past.append(nflows.get((minute, src), 0))
    nov = pd.DataFrame(rows, columns=["_minute", SRC] + NOVEL)
    return base.merge(nov, on=["_minute", SRC], how="left").fillna(0)


def build() -> dict:
    if CACHE.exists():
        return pd.read_pickle(CACHE)
    out = {}
    for cap, (files, warm, _t0, _t1) in CAPTURES.items():
        t = time.time()
        df = pd.concat([flows(f) for f in files], ignore_index=True)
        out[cap] = host_minutes(df, pd.Timestamp(warm, tz="UTC"))
        print(f"{cap}: {len(df):,} request flows -> {len(out[cap]):,} host-minutes ({time.time() - t:.0f} s)", flush=True)
        del df
    pd.to_pickle(out, CACHE)
    return out


def split(d: pd.DataFrame, cap: str):
    _f, warm, t0, t1 = CAPTURES[cap]
    warm_d = d[d["_minute"] < pd.Timestamp(warm, tz="UTC")]
    warm_d = warm_d[warm_d["_minute"] >= warm_d["_minute"].min() + (warm_d["_minute"].max() - warm_d["_minute"].min()) / 3]
    test = d[d["_minute"] >= pd.Timestamp(t0, tz="UTC")]
    if t1:
        test = test[test["_minute"] < pd.Timestamp(t1, tz="UTC")]
    return warm_d[warm_d["y"] == 0], test


def host_result(test: pd.DataFrame, flag: np.ndarray, score: np.ndarray) -> dict:
    from sklearn.metrics import roc_auc_score

    t = test.assign(flag=flag)
    att = set(t.loc[t.y == 1, SRC])
    caught = set(t.loc[(t.y == 1) & t.flag, SRC])
    first_bad = t[t.y == 1].groupby(SRC)["_minute"].min()
    first_flag = t[(t.y == 1) & t.flag].groupby(SRC)["_minute"].min()
    innocent = t[~t[SRC].isin(att)]
    minutes = max(1.0, (t["_minute"].max() - t["_minute"].min()).total_seconds() / 60 + 1)
    return {"caught": len(caught), "attackers": len(att),
            "minutes_to_detect": sorted(round((first_flag[a] - first_bad[a]).total_seconds() / 60, 1) for a in caught),
            "innocent_hosts": int(innocent.loc[innocent.flag, SRC].nunique()),
            "false_host_minutes_per_h": round(float(innocent.flag.sum()) / minutes * 60, 1),
            "auc": round(float(roc_auc_score(t.y, score)), 3) if t.y.nunique() == 2 else None}


def ecod(train: np.ndarray, x: np.ndarray) -> np.ndarray:
    """Empirical-CDF outlier score (ECOD idea): how far in the tails each feature is, summed over features."""
    s = np.zeros(len(x))
    for j in range(train.shape[1]):
        col = np.sort(train[:, j])
        right = 1.0 - np.searchsorted(col, x[:, j], side="left") / (len(col) + 1)
        left = np.searchsorted(col, x[:, j], side="right") / (len(col) + 1)
        s += -np.log(np.clip(np.minimum(left, right), 1e-6, 1.0))
    return s


def main() -> None:
    from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import FunctionTransformer, StandardScaler

    data = build()
    caps = list(CAPTURES)
    parts = {c: split(data[c], c) for c in caps}
    for c in caps:
        w, t = parts[c]
        print(f"{c}: warm-up {len(w):,} normal host-minutes | test {len(t):,} host-minutes, "
              f"{t.loc[t.y == 1, SRC].nunique()} attacker hosts, {t[SRC].nunique()} hosts")
    log = FunctionTransformer(np.log1p)

    def learned_normal(feats, make):
        def run(cap):
            w, t = parts[cap]
            m = make().fit(w[feats].values)
            sw, st = -m.score_samples(w[feats].values), -m.score_samples(t[feats].values)
            return st, np.quantile(sw, 1 - BUDGET)
        return run

    def ecod_run(feats):
        def run(cap):
            w, t = parts[cap]
            sw, st = ecod(w[feats].values, w[feats].values), ecod(w[feats].values, t[feats].values)
            return st, np.quantile(sw, 1 - BUDGET)
        return run

    def novelty_rule(cap):  # no training: new connections a host opens in a minute, against its own past
        w, t = parts[cap]
        s = lambda d: d["new_edges"].values + d["new_ports"].values + 3 * d["unknown_host"].values  # noqa: E731
        return s(t), np.quantile(s(w), 1 - BUDGET)

    def supervised(feats, make):
        def run(cap):
            tr = pd.concat([data[c] for c in caps if c != cap], ignore_index=True)
            m = make().fit(tr[feats].values, tr["y"].values)
            _w, t = parts[cap]
            p_tr = m.predict_proba(tr[feats].values)[:, 1]
            return m.predict_proba(t[feats].values)[:, 1], np.quantile(p_tr[tr["y"].values == 0], 1 - BUDGET)
        return run

    iforest = lambda: IsolationForest(n_estimators=300, random_state=42)  # noqa: E731
    hgb = lambda: HistGradientBoostingClassifier(random_state=42, class_weight="balanced", max_iter=300)  # noqa: E731
    logreg = lambda: make_pipeline(log, StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000))  # noqa: E731
    models = {
        "IsolationForest, counts (learned normal)": learned_normal(BASE, iforest),
        "IsolationForest, counts + novelty (learned normal)": learned_normal(BASE + NOVEL, iforest),
        "ECOD-style tails, counts + novelty (learned normal)": ecod_run(BASE + NOVEL),
        "Novelty rule: new connections (no training)": novelty_rule,
        "Gradient boosting, counts (other captures' labels)": supervised(BASE, hgb),
        "Gradient boosting, counts + novelty (other captures' labels)": supervised(BASE + NOVEL, hgb),
        "Logistic regression, counts + novelty (other captures' labels)": supervised(BASE + NOVEL, logreg),
    }
    results = {}
    for name, run in models.items():
        per = {}
        for cap in caps:
            score, thr = run(cap)
            per[cap] = host_result(parts[cap][1], score >= thr, score)
        tot = {"caught": sum(p["caught"] for p in per.values()), "attackers": sum(p["attackers"] for p in per.values()),
               "innocent_hosts": sum(p["innocent_hosts"] for p in per.values()),
               "false_host_minutes_per_h": round(float(np.mean([p["false_host_minutes_per_h"] for p in per.values()])), 1)}
        results[name] = {"total": tot, "per_capture": per}
        print(f"{name:64s} caught {tot['caught']:2d}/{tot['attackers']}  innocent hosts {tot['innocent_hosts']:3d}  "
              f"false host-min/h {tot['false_host_minutes_per_h']:6.1f}  | "
              + "  ".join(f"{c} {per[c]['caught']}/{per[c]['attackers']} auc {per[c]['auc']}" for c in caps), flush=True)
    out = ROOT / "runs" / f"model_bakeoff_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"budget": BUDGET, "captures": {c: CAPTURES[c][1:] for c in caps}, "results": results},
                              indent=1, default=str), encoding="utf-8")
    print("written", out)


if __name__ == "__main__":
    main()
