"""Build every model artefact Kavach loads, and register it in models/manifest.json.

What happens to each legacy model (evidence: docs/model_audit/REPORT.md):
  flow_ann               legacy weights + scaler copied as-is
  flow_random_forest     legacy recipe retrained (was never saved); no raw-IP features
  flow_isolation_forest  legacy recipe retrained on BENIGN traffic only; no raw-IP features
  traffic_gnn_lstm       legacy weights copied; polarity + threshold calibrated on Feb-2022
  pod_failure_lstm       legacy architecture retrained on non-leaky features
                         (original weights' feature pipeline is lost)
  resource_cpu_anomaly / resource_memory_anomaly
                         legacy features + labels, gradient boosting (was never saved)

Every model is evaluated on data it did not train on; metrics go in the manifest.

    C:/Users/ASUS/anaconda3/envs/newenv38/python.exe tools/train_models.py [name ...]
"""
from __future__ import annotations

import os
import shutil
import sys
import warnings
from pathlib import Path

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
warnings.filterwarnings("ignore")

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "model_audit"))

from audit import metrics  # noqa: E402  (one metrics helper for audit + training: DRY)
from kavach.detectors import features as F  # noqa: E402
from kavach.detectors.repository import ArtefactSpec, ModelRepository  # noqa: E402

LEGACY = ROOT / "legacy" / "Guidewire_Hackathon"
DATA = LEGACY / "datasets"
MODELS = ROOT / "models"
SEED = 42
SAMPLE = int(os.environ.get("TRAIN_NETFLOW_SAMPLE", "300000"))
repo = ModelRepository(MODELS)


def netflow(name: str, n: int = SAMPLE) -> pd.DataFrame:
    path = DATA / name
    with open(path, encoding="utf-8", errors="ignore") as fh:
        sep = ";" if fh.readline().count(";") > 1 else ","
    df = pd.read_csv(path, sep=sep, low_memory=False)
    return df if len(df) <= n else df.sample(n=n, random_state=SEED)


def calibration() -> pd.DataFrame:
    """Feb-2022: used ONLY to pick thresholds, never for training or final scores."""
    return F.flow_features(netflow("elastic_february2022_data.csv"))


def best_threshold(y, s) -> float:
    """Threshold that maximises F1 on the calibration set."""
    from sklearn.metrics import precision_recall_curve

    prec, rec, thr = precision_recall_curve(y, s)
    f1 = 2 * prec[:-1] * rec[:-1] / np.clip(prec[:-1] + rec[:-1], 1e-9, None)
    return float(thr[int(np.argmax(f1))])


def holdout() -> pd.DataFrame:
    """May-2022: a later capture than any training data (out-of-time test)."""
    return F.flow_features(netflow("elastic_may2022_data.csv"))


# ------------------------------------------------------------------ builders
def flow_ann() -> None:
    from tensorflow.keras.models import load_model

    dst = MODELS / "network"
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copy2(LEGACY / "src/models/trained_ann_model.keras", dst / "flow_ann.keras")
    shutil.copy2(LEGACY / "src/scalars/ann_model_scaler.pkl", dst / "flow_ann_scaler.pkl")
    model, scaler = load_model(dst / "flow_ann.keras"), joblib.load(dst / "flow_ann_scaler.pkl")
    score = lambda df: model.predict(scaler.transform(df[list(F.FLOW_FEATURES)]), verbose=0).ravel()  # noqa: E731
    cal, test = calibration(), holdout()
    t = best_threshold(F.flow_labels(cal), score(cal))
    p = score(test)
    repo.register(ArtefactSpec(
        name="flow_ann", framework="tensorflow.keras",
        files={"model": "network/flow_ann.keras", "scaler": "network/flow_ann_scaler.pkl"}, sha256={},
        features=list(F.FLOW_FEATURES), threshold=t, trained_on="legacy (elastic_may2021)",
        metrics={"threshold_calibrated_on": "elastic_february2022",
                 "may2022_holdout": metrics(F.flow_labels(test), p > t, p),
                 "may2022_at_0.5": metrics(F.flow_labels(test), p > 0.5, p)},
        notes="Legacy weights unchanged. Uses raw IP integers as features: re-check on a new cluster."))


def flow_random_forest() -> None:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    train = F.flow_features(netflow("elastic_may2021_malicious_data.csv"))
    feats = list(F.FLOW_FEATURES_NO_IP)
    pipe = make_pipeline(StandardScaler(), RandomForestClassifier(random_state=SEED, n_jobs=-1))
    pipe.fit(train[feats], F.flow_labels(train))
    cal, test = calibration(), holdout()
    t = best_threshold(F.flow_labels(cal), pipe.predict_proba(cal[feats])[:, 1])
    p = pipe.predict_proba(test[feats])[:, 1]
    _save_sklearn("flow_random_forest", pipe, feats, t, "elastic_may2021_malicious (sample)",
                  {"threshold_calibrated_on": "elastic_february2022",
                   "may2022_holdout": metrics(F.flow_labels(test), p > t, p),
                   "may2022_at_0.5": metrics(F.flow_labels(test), p > 0.5, p)},
                  "Legacy RandomForestTrainer defaults; raw-IP features dropped so it transfers to new clusters.")


def flow_isolation_forest() -> None:
    from sklearn.ensemble import IsolationForest
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    benign = F.flow_features(netflow("elastic_may2021_benign_data.csv"))
    feats = list(F.FLOW_FEATURES_NO_IP)
    pipe = make_pipeline(StandardScaler(), IsolationForest(contamination=0.05, random_state=SEED, n_jobs=-1))
    pipe.fit(benign[feats])
    squash = lambda df: 1.0 / (1.0 + np.exp(-(-pipe.decision_function(df[feats])) * 10.0))  # noqa: E731  same as detector
    cal, test = calibration(), holdout()
    # A novelty detector is calibrated by its false-alarm budget, not max-F1
    # (max-F1 collapsed to "flag everything"): 1% FPR on benign Feb-2022 flows.
    t = float(np.quantile(squash(cal[F.flow_labels(cal) == 0]), 0.99))
    p = squash(test)
    _save_sklearn("flow_isolation_forest", pipe, feats, t, "elastic_may2021_benign (sample, benign only)",
                  {"threshold_calibrated_on": "elastic_february2022 benign, 1% FPR",
                   "may2022_holdout": metrics(F.flow_labels(test), p > t, p),
                   "may2022_at_0.5": metrics(F.flow_labels(test), p > 0.5, p)},
                  "Unsupervised: fitted on benign traffic only, so it flags anything unlike normal.")


def traffic_gnn_lstm() -> None:
    import torch
    from sklearn.metrics import precision_recall_curve, roc_auc_score

    from kavach.detectors.gnn_lstm import GNN, LSTMModel

    dst = MODELS / "network"
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copy2(LEGACY / "src/models/trained_hybrid_model_fixed_gnn.pth", dst / "traffic_gnn.pth")
    shutil.copy2(LEGACY / "src/models/trained_hybrid_model_fixed_lstm.pth", dst / "traffic_lstm.pth")
    gnn, lstm = GNN(), LSTMModel(input_size=32, hidden_size=128)
    gnn.load_state_dict(torch.load(dst / "traffic_gnn.pth", map_location="cpu"))
    lstm.load_state_dict(torch.load(dst / "traffic_lstm.pth", map_location="cpu"))
    gnn.eval(), lstm.eval()

    def score(name):
        seqs, _, y = F.graph_windows(netflow(name, n=10**9))
        with torch.no_grad():
            p = np.array([float(lstm(torch.stack([gnn(g).squeeze(0) for g in s]).unsqueeze(0))) for s in seqs])
        return p, y

    cal_p, cal_y = score("elastic_february2022_data.csv")
    invert = roc_auc_score(cal_y, cal_p) < 0.5
    cal_s = 1 - cal_p if invert else cal_p
    prec, rec, thr = precision_recall_curve(cal_y, cal_s)
    f1 = 2 * prec[:-1] * rec[:-1] / np.clip(prec[:-1] + rec[:-1], 1e-9, None)
    threshold = float(thr[int(np.argmax(f1))])
    test_p, test_y = score("elastic_may2022_data.csv")
    test_s = 1 - test_p if invert else test_p
    repo.register(ArtefactSpec(
        name="traffic_gnn_lstm", framework="torch+torch_geometric",
        files={"gnn": "network/traffic_gnn.pth", "lstm": "network/traffic_lstm.pth"}, sha256={},
        threshold=threshold, options={"invert_score": bool(invert), "history_minutes": 3},
        trained_on="legacy (elastic_may2021_malicious)",
        metrics={"calibrated_on": "elastic_february2022", "may2022_holdout": metrics(test_y, test_s >= threshold, test_s),
                 "uncalibrated_may2022": metrics(test_y, test_p > 0.5, test_p)},
        notes="Legacy 'fixed' weights. Raw output ranks windows in reverse; polarity + threshold calibrated on Feb-2022 only."))


def pod_failure_lstm() -> None:
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import MinMaxScaler
    from tensorflow.keras import Sequential
    from tensorflow.keras.layers import LSTM, Dense, Dropout, Input
    from tensorflow.keras.optimizers import Adam
    import tensorflow as tf

    tf.random.set_seed(SEED)
    df = pd.read_csv(DATA / "k8s_raw_dataset.csv")
    feats = list(F.POD_FEATURES)
    X, y = df[feats].to_numpy(dtype="float32"), df["label"].to_numpy()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.15, stratify=y, random_state=SEED)
    scaler = MinMaxScaler().fit(Xtr)
    shape = lambda a: scaler.transform(a).reshape(len(a), 1, len(feats))  # noqa: E731
    model = Sequential([Input(shape=(1, len(feats))), LSTM(64, return_sequences=True), Dropout(0.4),
                        LSTM(32), Dropout(0.3), Dense(16, activation="relu"), Dense(1, activation="sigmoid")])
    model.compile(optimizer=Adam(learning_rate=0.0008), loss="binary_crossentropy", metrics=["accuracy"])
    model.fit(shape(Xtr), ytr, validation_split=0.15, epochs=5, batch_size=256, verbose=0)
    p = model.predict(shape(Xte), verbose=0).ravel()
    dst = MODELS / "workload"
    dst.mkdir(parents=True, exist_ok=True)
    model.save(dst / "pod_failure_lstm.keras")
    joblib.dump(scaler, dst / "pod_failure_scaler.pkl")
    repo.register(ArtefactSpec(
        name="pod_failure_lstm", framework="tensorflow.keras",
        files={"model": "workload/pod_failure_lstm.keras", "scaler": "workload/pod_failure_scaler.pkl"}, sha256={},
        features=feats, threshold=0.5, trained_on="k8s_raw_dataset.csv (synthetic) minus status/uptime",
        metrics={"holdout_15pct": metrics(yte, p > 0.5, p)},
        notes="Legacy architecture. status/uptime excluded (they are the label). Synthetic data: validate on a live cluster."))


def resource_models() -> None:
    from sklearn.ensemble import HistGradientBoostingClassifier

    raw = pd.read_csv(DATA / "kubernetes_resource_allocation_dataset.csv")
    cut = int(0.8 * len(raw))
    parts = []
    for part in (raw.iloc[:cut], raw.iloc[cut:]):  # label each split separately: no leakage across the cut
        f = F.resource_features(part)
        parts.append(f.join(F.resource_labels(f)).dropna(subset=list(F.RESOURCE_FEATURES) + ["_cpu_usage_std"]))
    train, test = parts
    for target in ("cpu_anomaly", "memory_anomaly"):
        model = HistGradientBoostingClassifier(random_state=SEED, class_weight="balanced")
        model.fit(train[list(F.RESOURCE_FEATURES)], train[target])
        p = model.predict_proba(test[list(F.RESOURCE_FEATURES)])[:, 1]
        _save_sklearn(f"resource_{target}", model, list(F.RESOURCE_FEATURES), 0.5,
                      "kubernetes_resource_allocation_dataset.csv first 80%",
                      {"last_20pct": metrics(test[target], p > 0.5, p)},
                      "Legacy features/labels (finalcode.ipynb). Gradient boosting stands in for the XGB+LGBM stack.",
                      folder="workload",
                      # live pods are rescaled to this size (ratios kept) - see ResourceAnomalyDetector._rescaled
                      options={"rescale_to": {"cpu_limit": float(raw["cpu_limit"].median()),
                                              "memory_limit": float(raw["memory_limit"].median())},
                               "rescale_note": "median limits of kubernetes_resource_allocation_dataset.csv"})


def _save_sklearn(name, model, feats, threshold, trained_on, mets, notes, folder="network", options=None):
    dst = MODELS / folder
    dst.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, dst / f"{name}.joblib")
    repo.register(ArtefactSpec(name=name, framework="sklearn", files={"model": f"{folder}/{name}.joblib"}, sha256={},
                               features=feats, threshold=threshold, trained_on=trained_on, metrics=mets, notes=notes,
                               options=options or {}))


BUILDERS = {
    "flow_ann": flow_ann,
    "flow_random_forest": flow_random_forest,
    "flow_isolation_forest": flow_isolation_forest,
    "traffic_gnn_lstm": traffic_gnn_lstm,
    "pod_failure_lstm": pod_failure_lstm,
    "resource": resource_models,
}

if __name__ == "__main__":
    for name in sys.argv[1:] or list(BUILDERS):
        print(f"[train] {name} ...", flush=True)
        BUILDERS[name]()
        print(f"[train] {name} done", flush=True)
