"""Reproducible audit of every legacy ML model in legacy/Guidewire_Hackathon.

Each audit loads the saved artefact (or retrains with the original
hyper-parameters when no artefact was saved), evaluates on data the model
did not train on, and records metrics. One failing audit never stops the
others: failures are captured with their traceback.

Run (legacy env has TF 2.13 + torch 2.1 + torch_geometric):
    C:/Users/ASUS/anaconda3/envs/newenv38/python.exe tools/model_audit/audit.py
"""
from __future__ import annotations

import json
import os
import sys
import time
import traceback
import warnings
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parents[2]
LEGACY = ROOT / "legacy" / "Guidewire_Hackathon"
DATA = LEGACY / "datasets"
MODELS = LEGACY / "src" / "models"
OUT = ROOT / "docs" / "model_audit"
OUT.mkdir(parents=True, exist_ok=True)
SEED = 42
# Large NetFlow files are sampled so the whole audit runs in minutes.
NETFLOW_SAMPLE = int(os.environ.get("AUDIT_NETFLOW_SAMPLE", "300000"))

sys.path.insert(0, str(LEGACY / "src"))
sys.path.insert(0, str(LEGACY / "hybrid_model"))


# ---------------------------------------------------------------- helpers
def _legacy_module(rel: str):
    """Import a legacy file by path: src/ and hybrid_model/ both define
    data_preprocessing.py, so sys.path imports are ambiguous."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(f"legacy_{rel.replace('/', '_')[:-3]}", LEGACY / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def metrics(y_true, y_pred, y_score=None) -> dict:
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    out = {
        "n": int(len(y_true)),
        "positives": int(y_true.sum()),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix[[tn,fp],[fn,tp]]": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }
    if y_score is not None and len(set(y_true)) > 1:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_score)), 4)
    return out


def read_netflow(name: str) -> pd.DataFrame:
    path = DATA / name
    with open(path, encoding="utf-8", errors="ignore") as fh:
        head = fh.readline()
    sep = ";" if head.count(";") > head.count(",") else ","
    return pd.read_csv(path, sep=sep, low_memory=False)


def sample(df: pd.DataFrame, n: int) -> pd.DataFrame:
    return df if len(df) <= n else df.sample(n=n, random_state=SEED)


def flow_features(df: pd.DataFrame) -> pd.DataFrame:
    """Same pipeline as legacy src/main.py (DataPreprocessor + FeatureExtractor)."""
    pre = _legacy_module("src/data_preprocessing.py").DataPreprocessor(file_path=None)
    df = pre.drop_duplicates(df)
    df = pre.create_missing_flags(df)
    df = pre.convert_timestamp(df)
    df = pre.set_timestamp_index(df)
    df, _ = pre.aggregate_sessions(df)
    df = pre.convert_ips(df)
    df = pre.fill_missing(df)
    # Exact legacy encoding (src/feature_extraction_collection.py::add_protocol_numeric)
    proto = {"tcp": 0, "udp": 1}
    df["protocol_numeric"] = df["_source_network_transport"].map(proto).fillna(-1).astype(int)
    return df


ANN_FEATURES = [
    "source_ip_numeric",
    "_source_source_port",
    "destination_ip_numeric",
    "_source_destination_port",
    "_source_network_bytes",
    "_source_event_duration",
    "protocol_numeric",
    "session_bytes_total",
    "session_duration_total",
]


def y_of(df: pd.DataFrame) -> np.ndarray:
    return (df["label"].astype(str).str.lower() != "benign").astype(int).to_numpy()


# ----------------------------------------------------------------- audits
def audit_network_ann() -> dict:
    """Saved Keras ANN (trained_ann_model.keras) + saved scaler."""
    import joblib
    from tensorflow.keras.models import load_model

    model = load_model(MODELS / "trained_ann_model.keras")
    scaler = joblib.load(LEGACY / "src" / "scalars" / "ann_model_scaler.pkl")
    res = {"artefact": "src/models/trained_ann_model.keras", "input_shape": str(model.input_shape)}
    for name in ["elastic_may2022_data.csv", "elastic_february2022_data.csv"]:
        df = flow_features(sample(read_netflow(name), NETFLOW_SAMPLE))
        X = scaler.transform(df[ANN_FEATURES])
        p = model.predict(X, verbose=0).ravel()
        r = metrics(y_of(df), p > 0.5, p)
        # Generalisation probe: does the model depend on raw IP integers?
        Xs = df[ANN_FEATURES].copy()
        rng = np.random.default_rng(SEED)
        for col in ("source_ip_numeric", "destination_ip_numeric"):
            Xs[col] = rng.permutation(Xs[col].to_numpy())
        ps = model.predict(scaler.transform(Xs), verbose=0).ravel()
        r["f1_with_ips_shuffled"] = metrics(y_of(df), ps > 0.5)["f1"]
        res[name] = r
    return res


def audit_network_ann_h5() -> dict:
    """Older ANN artefact (trained_ann_model.h5): check it loads and what it expects."""
    from tensorflow.keras.models import load_model

    model = load_model(MODELS / "trained_ann_model.h5", compile=False)
    res = {"artefact": "src/models/trained_ann_model.h5", "input_shape": str(model.input_shape)}
    if model.input_shape[-1] == len(ANN_FEATURES):
        res["note"] = "Same 9-feature input as the .keras ANN; no scaler saved for it, so evaluated with the .keras scaler."
        import joblib

        scaler = joblib.load(LEGACY / "src" / "scalars" / "ann_model_scaler.pkl")
        df = flow_features(sample(read_netflow("elastic_may2022_data.csv"), NETFLOW_SAMPLE))
        p = model.predict(scaler.transform(df[ANN_FEATURES]), verbose=0).ravel()
        res["elastic_may2022_data.csv"] = metrics(y_of(df), p > 0.5, p)
    else:
        res["note"] = "Input width differs from the 9 documented flow features; training code for it was not found."
    return res


def _train_test_flows():
    train = flow_features(sample(read_netflow("elastic_may2021_malicious_data.csv"), NETFLOW_SAMPLE))
    test = flow_features(sample(read_netflow("elastic_may2022_data.csv"), NETFLOW_SAMPLE))
    return train, test


def audit_network_rf_if() -> dict:
    """RF and IsolationForest were never saved (paths point to missing .pkl files).
    Retrain with the exact legacy hyper-parameters on May-2021, test on May-2022
    (a later capture, so this is an honest out-of-time test)."""
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler

    train, test = _train_test_flows()
    feats_no_ip = [f for f in ANN_FEATURES if "ip_numeric" not in f]
    res = {"artefact": "none saved - retrained with legacy hyper-parameters", "train": "may2021 (sample)", "test": "may2022 (sample)"}
    for label, feats in [("with_ip_features", ANN_FEATURES), ("without_ip_features", feats_no_ip)]:
        sc = StandardScaler().fit(train[feats])
        Xtr, Xte = sc.transform(train[feats]), sc.transform(test[feats])
        rf = RandomForestClassifier(random_state=SEED, n_jobs=-1).fit(Xtr, y_of(train))
        pr = rf.predict_proba(Xte)[:, 1]
        iso = IsolationForest(contamination=0.2, random_state=SEED, n_jobs=-1).fit(Xtr)
        s = -iso.decision_function(Xte)
        res[label] = {
            "random_forest": metrics(y_of(test), pr > 0.5, pr),
            "isolation_forest": metrics(y_of(test), iso.predict(Xte) == -1, s),
        }
    return res


def audit_rule_classifier() -> dict:
    """Rule-based attack typing. Dataset has no attack-type ground truth, so we
    can only report coverage (how many malicious flows get a specific type)."""
    from Anomalyclassifier import AnomalyClassifier

    df = sample(read_netflow("elastic_may2022_data.csv"), NETFLOW_SAMPLE)
    df = df[df["label"].str.lower() == "malicious"].reset_index(drop=True)
    df = df.rename(
        columns={
            "_source_source_ip": "src_ip",
            "_source_destination_ip": "dst_ip",
            "_source_destination_port": "dst_port",
            "_source_network_transport": "protocol",
            "_source_network_bytes": "packet_bytes",
        }
    )
    df["label"] = df["label"].str.lower()
    out = AnomalyClassifier(df).classify_anomalies()
    counts = out["anomaly_type"].value_counts(dropna=False).to_dict()
    return {
        "malicious_flows": int(len(df)),
        "type_counts": {str(k): int(v) for k, v in counts.items()},
        "note": "protocol column is a string ('tcp'/'udp'/'icmp') but the rule compares to integer 1, so ICMPFlood can never fire.",
        "protocol_values": df["protocol"].astype(str).value_counts().head(5).to_dict(),
    }


def _graph_windows(df: pd.DataFrame, m: int = 3):
    """Vectorised version of legacy hybrid_model/testing.py windowing."""
    import torch
    from torch_geometric.data import Data

    df = df[["_source_source_ip", "_source_destination_ip", "_source_network_bytes", "_source_@timestamp", "label"]].copy()
    df["ts"] = pd.to_datetime(df["_source_@timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["ts"])
    df["wid"] = df["ts"].dt.floor("min").astype("int64") // 10**9 // 60
    df["_source_network_bytes"] = pd.to_numeric(df["_source_network_bytes"], errors="coerce").fillna(0)
    graphs, labels = {}, {}
    for wid, w in df.groupby("wid"):
        ips = pd.unique(w[["_source_source_ip", "_source_destination_ip"]].values.ravel("K"))
        idx = {ip: i for i, ip in enumerate(ips)}
        sent = w.groupby("_source_source_ip")["_source_network_bytes"].agg(["size", "sum"])
        recv = w.groupby("_source_destination_ip")["_source_network_bytes"].agg(["size", "sum"])
        x = np.zeros((len(ips), 4), dtype=np.float32)
        for ip, i in idx.items():
            if ip in sent.index:
                x[i, 0], x[i, 1] = sent.loc[ip, "size"], sent.loc[ip, "sum"]
            if ip in recv.index:
                x[i, 2], x[i, 3] = recv.loc[ip, "size"], recv.loc[ip, "sum"]
        e = np.stack([w["_source_source_ip"].map(idx).to_numpy(), w["_source_destination_ip"].map(idx).to_numpy()]).astype(np.int64)
        graphs[wid] = Data(x=torch.from_numpy(np.log1p(x)), edge_index=torch.from_numpy(e))
        labels[wid] = int((w["label"].astype(str).str.lower() == "malicious").any())
    empty = Data(x=torch.zeros((1, 4)), edge_index=torch.empty((2, 0), dtype=torch.long))
    wids = sorted(graphs)
    X, y = [], []
    for k in range(m, len(wids)):
        cur = wids[k]
        X.append([graphs.get(cur - i, empty) for i in range(m, 0, -1)])
        y.append(labels[cur])
    return X, np.array(y)


def _calibrate_polarity(probs_by_set: dict) -> dict:
    """Pick polarity + threshold on Feb-2022 (max F1), apply unchanged to May-2022."""
    from sklearn.metrics import precision_recall_curve

    cal_p, cal_y = probs_by_set["elastic_february2022_data.csv"]
    test_p, test_y = probs_by_set["elastic_may2022_data.csv"]
    flip = roc_auc_score(cal_y, cal_p) < 0.5
    cal_s, test_s = (1 - cal_p, 1 - test_p) if flip else (cal_p, test_p)
    prec, rec, thr = precision_recall_curve(cal_y, cal_s)
    f1 = 2 * prec[:-1] * rec[:-1] / np.clip(prec[:-1] + rec[:-1], 1e-9, None)
    t = float(thr[int(np.argmax(f1))])
    return {"score_inverted": bool(flip), "threshold": round(t, 6), "may2022": metrics(test_y, test_s >= t, test_s)}


def audit_hybrid_gnn_lstm() -> dict:
    import torch
    from GNN import GNN
    from LSTM import LSTMModel

    variants = {}
    for prefix in ["trained_hybrid_model_fixed", "trained_hybrid_model.pth", "trained_hybrid_model(1).pth"]:
        g, l = MODELS / f"{prefix}_gnn.pth", MODELS / f"{prefix}_lstm.pth"
        if g.exists() and l.exists():
            variants[prefix] = (g, l)
    data = {}
    for name in ["elastic_may2022_data.csv", "elastic_february2022_data.csv"]:
        data[name] = _graph_windows(read_netflow(name))
    res = {}
    for prefix, (g, l) in variants.items():
        r = {}
        try:
            gs = torch.load(g, map_location="cpu")
            ls = torch.load(l, map_location="cpu")
            hidden = ls["lstm.weight_hh_l0"].shape[1]
            r["lstm_hidden_size"] = int(hidden)
            gnn, lstm = GNN(), LSTMModel(input_size=32, hidden_size=hidden)
            gnn.load_state_dict(gs)
            lstm.load_state_dict(ls)
            gnn.eval(), lstm.eval()
            for name, (X, y) in data.items():
                probs = []
                with torch.no_grad():
                    for seq in X:
                        emb = torch.stack([gnn(d).squeeze(0) for d in seq]).unsqueeze(0)
                        probs.append(float(lstm(emb)))
                probs = np.array(probs)
                r.setdefault("_probs", {})[name] = (probs, y)
                r[name] = metrics(y, probs > 0.5, probs)
                r[name]["windows"] = int(len(y))
                r[name]["predicts_all_one_class"] = bool(len(set((probs > 0.5).astype(int))) == 1)
        except Exception as e:  # keep auditing other variants
            r["error"] = f"{type(e).__name__}: {e}"
        if "error" not in r:
            r["calibrated_on_feb2022_tested_on_may2022"] = _calibrate_polarity(r.pop("_probs"))
        res[prefix] = r
    for prefix in ["trained_hybrid_model_gnn.h5", "trained_hybrid_model_lstm.h5"]:
        res[prefix] = {"note": "TensorFlow-era weights of the hybrid (notebooks hybrid*.ipynb); the custom TF GNN class is notebook-only, so not loadable standalone."}
    return res


def load_pod_lstm(path: Path):
    """The .h5 was written by Keras 3.8; TF 2.13's loader rejects its config
    ('batch_shape'). Rebuild the exact notebook architecture and copy weights
    tensor-by-tensor (LSTM gate order i,f,c,o is identical in Keras 2 and 3)."""
    import h5py
    from tensorflow.keras import Sequential
    from tensorflow.keras.layers import LSTM, Dense, Dropout, Input

    model = Sequential([
        Input(shape=(1, 12)),
        LSTM(64, return_sequences=True), Dropout(0.4),
        LSTM(32), Dropout(0.3),
        Dense(16, activation="relu"), Dense(1, activation="sigmoid"),
    ])
    with h5py.File(path, "r") as f:
        w = f["model_weights"]

        def lstm(name):
            c = w[f"{name}/sequential_1/{name}/lstm_cell"]
            return [c["kernel"][()], c["recurrent_kernel"][()], c["bias"][()]]

        def dense(name):
            d = w[f"{name}/sequential_1/{name}"]
            return [d["kernel"][()], d["bias"][()]]

        trainable = [l for l in model.layers if l.weights]
        for layer, ws in zip(trainable, [lstm("lstm_2"), lstm("lstm_3"), dense("dense_2"), dense("dense_3")]):
            layer.set_weights(ws)
    return model


def audit_pod_failure_lstm() -> dict:
    """Saved Keras LSTM (input (1,12)). The training CSV it used (1M rows with a
    'target' column) is NOT on disk; the on-disk k8s_raw_dataset.csv has 13
    columns incl. 'label'. Best-effort reconstruction: label-encode the 12
    non-label columns + MinMax scale, as the notebook's drop(columns='target')
    implies."""
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import LabelEncoder, MinMaxScaler

    model = load_pod_lstm(MODELS / "lstm_pod_failure_model.h5")
    df = pd.read_csv(DATA / "k8s_raw_dataset.csv")
    y = df.pop("label").to_numpy()
    for c in df.columns:
        if df[c].dtype == object:
            df[c] = LabelEncoder().fit_transform(df[c].astype(str))
    X = MinMaxScaler().fit_transform(df).reshape(len(df), 1, df.shape[1])
    _, Xte, _, yte = train_test_split(X, y, test_size=0.15, stratify=y, random_state=SEED)
    p = model.predict(Xte, verbose=0).ravel()
    res = {
        "artefact": "src/models/lstm_pod_failure_model.h5",
        "input_shape": str(model.input_shape),
        "reconstructed_eval_on_k8s_raw_dataset": metrics(yte, p > 0.5, p),
        "notebook_reported": {"accuracy": 0.83, "f1": 0.83, "note": "on a 1M-row dataset not present on disk"},
    }
    raw = pd.read_csv(DATA / "k8s_raw_dataset.csv")
    res["label_leakage"] = {
        "label_equals_status_in_CrashLoopBackOff_or_Failed": bool(
            ((raw["status"].isin(["CrashLoopBackOff", "Failed"])).astype(int) == raw["label"]).all()
        ),
        "uptime_max_when_label1": int(raw.loc[raw["label"] == 1, "uptime_seconds"].max()),
        "uptime_min_when_label0": int(raw.loc[raw["label"] == 0, "uptime_seconds"].min()),
    }
    return res


def _resource_frame():
    """Exact feature + label engineering from legacy notebooks/finalcode.ipynb."""
    df = pd.read_csv(DATA / "kubernetes_resource_allocation_dataset.csv")
    for c in ["cpu_usage", "cpu_limit", "memory_usage", "memory_limit", "restart_count"]:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df["cpu_utilization"] = df["cpu_usage"] / df["cpu_limit"]
    df["memory_utilization"] = df["memory_usage"] / df["memory_limit"]
    df["cpu_request_diff"] = df["cpu_usage"] - df["cpu_request"]
    df["memory_request_diff"] = df["memory_usage"] - df["memory_request"]
    df["cpu_request_ratio"] = df["cpu_request"] / df["cpu_limit"]
    df["cpu_mem_interaction"] = df["cpu_usage"] * df["memory_usage"]
    for col in ["cpu_usage", "memory_usage"]:
        s = df[col].shift(1)
        df[f"{col}_var"] = s.rolling(7, min_periods=1).var()
        df[f"{col}_ema"] = s.ewm(span=5).mean()
        df[f"{col}_min"] = s.rolling(7, min_periods=1).min()
        df[f"{col}_max"] = s.rolling(7, min_periods=1).max()
    df["cpu_usage_lag1"] = df["cpu_usage"].shift(1)
    df["memory_usage_lag1"] = df["memory_usage"].shift(1)

    def label(part):
        p = part.copy()
        for m in ["cpu", "memory"]:
            s = p[f"{m}_usage"].shift(1)
            p[f"{m}_ma"] = s.rolling(7, min_periods=1).mean()
            p[f"{m}_std"] = s.rolling(7, min_periods=1).std()
        p["cpu_anomaly"] = (p["cpu_usage"] > p["cpu_ma"] + 1.5 * p["cpu_std"]).astype(int)
        p["memory_anomaly"] = (p["memory_usage"] > p["memory_ma"] + 1.5 * p["memory_std"]).astype(int)
        return p.dropna()

    cut = int(0.8 * len(df))
    return label(df.iloc[:cut]), label(df.iloc[cut:])


RESOURCE_FEATURES = [
    "cpu_usage", "memory_usage", "cpu_utilization", "memory_utilization",
    "cpu_request_diff", "memory_request_diff", "restart_count", "cpu_limit",
    "memory_limit", "cpu_mem_interaction", "cpu_request_ratio", "cpu_usage_var",
    "memory_usage_var", "cpu_usage_ema", "memory_usage_ema", "cpu_usage_min",
    "memory_usage_min", "cpu_usage_max", "memory_usage_max", "cpu_usage_lag1",
    "memory_usage_lag1",
]


def audit_resource_anomaly() -> dict:
    """No artefact saved. The notebook's XGB+LGBM stack is not installable in the
    legacy env, so we retrain sklearn's HistGradientBoosting on the same
    features/labels and also score the label rule itself (rolling z-score)."""
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier

    train, test = _resource_frame()
    res = {"artefact": "none saved - retrained", "notebook_reported": {"cpu_anomaly_f1": 0.83, "memory_anomaly_f1": 0.82}}
    for target in ["cpu_anomaly", "memory_anomaly"]:
        Xtr, Xte = train[RESOURCE_FEATURES], test[RESOURCE_FEATURES]
        ytr, yte = train[target], test[target]
        hgb = HistGradientBoostingClassifier(random_state=SEED, class_weight="balanced").fit(Xtr, ytr)
        rf = RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1, class_weight="balanced").fit(Xtr, ytr)
        ph, pr = hgb.predict_proba(Xte)[:, 1], rf.predict_proba(Xte)[:, 1]
        res[target] = {
            "hist_gradient_boosting": metrics(yte, ph > 0.5, ph),
            "random_forest": metrics(yte, pr > 0.5, pr),
            "label_definition": f"{target.split('_')[0]}_usage > rolling_mean(7) + 1.5*rolling_std(7) of previous rows",
        }
    return res


def audit_dqn() -> dict:
    """The DQN in hybrid_model/RL.py is trained inside the GNN+LSTM loop with
    reward = 'did action equal the label'. Its output is never used for
    inference or remediation, and no DQN weights were saved."""
    from RL import DQNAgent

    agent = DQNAgent(state_size=32, action_size=2)
    return {
        "loads": True,
        "weights_saved": False,
        "action_space": "2 actions = {benign, malicious} (a classifier, not a remediation policy)",
        "used_at_inference": False,
        "params": int(sum(p.numel() for p in agent.q_network.parameters())),
    }


AUDITS = {
    "network_ann_keras": audit_network_ann,
    "network_ann_h5": audit_network_ann_h5,
    "network_rf_and_isolation_forest": audit_network_rf_if,
    "network_rule_classifier": audit_rule_classifier,
    "network_hybrid_gnn_lstm": audit_hybrid_gnn_lstm,
    "pod_failure_lstm": audit_pod_failure_lstm,
    "resource_anomaly_cpu_memory": audit_resource_anomaly,
    "hybrid_dqn": audit_dqn,
}


def main(selected: list[str]) -> None:
    results_path = OUT / "results.json"
    results = json.loads(results_path.read_text()) if results_path.exists() else {}
    for name, fn in AUDITS.items():
        if selected and name not in selected:
            continue
        t0 = time.time()
        print(f"[audit] {name} ...", flush=True)
        try:
            results[name] = {"status": "ok", **fn()}
        except Exception as e:
            results[name] = {"status": "failed", "error": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()[-3000:]}
        results[name]["seconds"] = round(time.time() - t0, 1)
        print(f"[audit] {name} -> {results[name]['status']} ({results[name]['seconds']}s)", flush=True)
        results_path.write_text(json.dumps(results, indent=2, default=str))
    print(f"wrote {results_path}")


if __name__ == "__main__":
    main(sys.argv[1:])
