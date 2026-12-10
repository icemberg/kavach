"""The ONNX models (models/onnx, made by tools/convert_onnx.py) give the same scores as the saved Keras / PyTorch
models, and the joblib models give the same scores on this Python as on the Python 3.8 that saved them.

Two kinds of check:
  * live comparison (needs TensorFlow / torch: the Python 3.8 env of requirements.txt): original vs ONNX on the
    scenario flows / pods, random inputs in the valid range and real dataset rows when present
    (KAVACH_LEGACY_DATASETS); and each detector run with KAVACH_ONNX=0 vs with ONNX gives the same signals;
  * replay (any Python, only onnxruntime + scikit-learn): tests/fixtures/model_reference_py38.json holds inputs
    and the outputs the original frameworks gave on Python 3.8 (tools/convert_onnx.py --reference).

Bound: max |difference| < 1e-4 on every score AND the same decision at the detector threshold for every sample.
Run with -s to see the measured maximum differences.
"""
from __future__ import annotations

import dataclasses
import importlib.util
import json
from pathlib import Path

import model_inputs as mi
import numpy as np
import pandas as pd
import pytest

from kavach.detectors import features as F
from kavach.detectors import onnx_runtime
from kavach.detectors.base import FlowBatch, PodBatch
from kavach.detectors.repository import ArtefactError, ModelRepository

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"
REFERENCE = ROOT / "tests" / "fixtures" / "model_reference_py38.json"
TOL = 1e-4

HAS_ORT = importlib.util.find_spec("onnxruntime") is not None
HAS_TF = importlib.util.find_spec("tensorflow") is not None
HAS_TORCH = importlib.util.find_spec("torch") is not None and importlib.util.find_spec("torch_geometric") is not None

needs_ort = pytest.mark.skipif(not HAS_ORT, reason="onnxruntime is not installed")
needs_tf = pytest.mark.skipif(not (HAS_TF and HAS_ORT), reason="TensorFlow not installed (no TF in the Python 3.12 "
                              "runtime): Keras-vs-ONNX runs in the Python 3.8 env; the replay tests cover this env")
needs_torch = pytest.mark.skipif(not (HAS_TORCH and HAS_ORT), reason="torch / torch-geometric not installed (none in "
                                 "the Python 3.12 runtime): torch-vs-ONNX runs in the Python 3.8 env; replay covers this")


@pytest.fixture(scope="module")
def repo() -> ModelRepository:
    return ModelRepository(MODELS)


@pytest.fixture(scope="module")
def ref() -> dict:
    return json.loads(REFERENCE.read_text(encoding="utf-8"))


def _check(name: str, original, onnx, threshold: float, tol: float = TOL) -> float:
    original, onnx = np.asarray(original, dtype=np.float64).ravel(), np.asarray(onnx, dtype=np.float64).ravel()
    assert original.shape == onnx.shape and len(original) > 0
    diff = float(np.max(np.abs(original - onnx)))
    flips = int(np.sum((original > threshold) != (onnx > threshold)))
    print(f"\n  EQUIV {name}: n={len(original)} max|diff|={diff:.3g} decision flips at {threshold:.4g}: {flips}")
    assert diff < tol, f"{name}: max |diff| {diff}"
    assert flips == 0, f"{name}: {flips} decisions differ at the threshold"
    return diff


# ------------------------------------------------------------------ registration (any Python)
def test_every_onnx_file_is_registered_and_hash_checked(repo):
    roles = {"flow_ann": ["onnx"], "pod_failure_lstm": ["onnx"], "traffic_gnn_lstm": ["gnn_onnx", "lstm_onnx"]}
    for artefact, rs in roles.items():
        for role in rs:
            assert repo.spec(artefact).files[role].startswith("onnx/")
            assert repo.path(artefact, role).exists()  # raises on a sha256 mismatch


def test_a_changed_onnx_file_is_refused_not_replaced_by_the_fallback(tmp_path, monkeypatch):
    import shutil

    shutil.copytree(MODELS, tmp_path / "models")
    (tmp_path / "models" / "onnx" / "flow_ann.onnx").write_bytes(b"not the registered model")
    monkeypatch.setattr(onnx_runtime, "available", lambda: True)
    with pytest.raises(ArtefactError, match="sha256 mismatch"):
        onnx_runtime.load(ModelRepository(tmp_path / "models"), "flow_ann")


def test_a_missing_onnx_file_or_kavach_onnx_0_means_the_old_path(tmp_path, monkeypatch, repo):
    import shutil

    shutil.copytree(MODELS, tmp_path / "models")
    (tmp_path / "models" / "onnx" / "flow_ann.onnx").unlink()
    assert onnx_runtime.path_if_present(ModelRepository(tmp_path / "models"), "flow_ann") is None
    monkeypatch.setenv("KAVACH_ONNX", "0")
    assert onnx_runtime.load(repo, "flow_ann") is None


# ------------------------------------------------------------------ replay of the Python 3.8 outputs (any Python)
@needs_ort
def test_replay_flow_ann_onnx_equals_tensorflow_on_py38(repo, ref):
    import joblib

    flows = pd.DataFrame(ref["flow"]["rows"], columns=ref["flow"]["columns"])
    scaled = joblib.load(repo.path("flow_ann", "scaler")).transform(flows)
    np.testing.assert_allclose(scaled, ref["flow"]["ann_scaled"], rtol=1e-12, atol=1e-12)  # the scaler on this sklearn
    p = onnx_runtime.load(repo, "flow_ann").predict(scaled)
    _check("flow_ann replay (ONNX here vs TF on 3.8)", ref["flow"]["flow_ann_tf"], p, repo.spec("flow_ann").threshold)


@needs_ort
def test_replay_pod_failure_onnx_equals_tensorflow_on_py38(repo, ref):
    import joblib

    pods = np.asarray(ref["pod"]["rows"], dtype=np.float32)
    scaled = joblib.load(repo.path("pod_failure_lstm", "scaler")).transform(pods)
    np.testing.assert_allclose(scaled, ref["pod"]["scaled"], rtol=1e-6, atol=1e-7)
    p = onnx_runtime.load(repo, "pod_failure_lstm").predict(scaled.reshape(len(pods), 1, pods.shape[1]))
    _check("pod_failure_lstm replay (ONNX here vs TF on 3.8)", ref["pod"]["pod_failure_tf"], p,
           repo.spec("pod_failure_lstm").threshold)


@needs_ort
def test_replay_traffic_gnn_lstm_onnx_equals_torch_on_py38(repo, ref):
    model = onnx_runtime.TrafficGraphOnnx.load(repo, "traffic_gnn_lstm")
    seqs = [[(np.asarray(g["x"], dtype=np.float32), np.asarray(g["edge_index"], dtype=np.int64).reshape(2, -1))
             for g in s] for s in ref["traffic"]["sequences"]]
    emb = np.concatenate([np.stack([model.embed(g) for g in s]) for s in seqs])
    _check("traffic_gnn embeddings replay (ONNX here vs torch_geometric on 3.8)",
           np.concatenate(ref["traffic"]["embeddings_torch"]), emb, np.inf)
    spec = repo.spec("traffic_gnn_lstm")
    _check("traffic_gnn_lstm score replay (ONNX here vs torch on 3.8)", 1 - np.array(ref["traffic"]["scores_torch"]),
           1 - np.array([model.score(s) for s in seqs]), spec.threshold)  # inverted, as the detector does


def test_replay_joblib_models_predict_as_on_py38(repo, ref):
    """scikit-learn models saved with 1.3.2 on Python 3.8: the same probabilities on this Python."""
    import joblib

    flows = pd.DataFrame(ref["flow"]["rows"], columns=ref["flow"]["columns"])
    no_ip = list(repo.spec("flow_random_forest").features)
    rf = joblib.load(repo.path("flow_random_forest", "model"))
    _check("flow_random_forest replay", ref["flow"]["flow_random_forest"], rf.predict_proba(flows[no_ip])[:, 1],
           repo.spec("flow_random_forest").threshold, tol=1e-12)
    iso = joblib.load(repo.path("flow_isolation_forest", "model"))
    sq = lambda d: 1.0 / (1.0 + np.exp(-(-np.asarray(d)) * 10.0))  # noqa: B002  FlowIsolationForestDetector._scores (the double minus mirrors the detector)
    _check("flow_isolation_forest replay", sq(ref["flow"]["flow_isolation_forest_decision"]),
           sq(iso.decision_function(flows[no_ip])), repo.spec("flow_isolation_forest").threshold, tol=1e-12)
    res = pd.DataFrame(ref["resource"]["rows"], columns=ref["resource"]["columns"])
    for t in ("cpu_anomaly", "memory_anomaly"):
        m = joblib.load(repo.path(f"resource_{t}", "model"))
        _check(f"resource_{t} replay", ref["resource"][t], m.predict_proba(res)[:, 1],
               repo.spec(f"resource_{t}").threshold, tol=1e-12)
    inj, r = joblib.load(MODELS / "injection_classifier.joblib"), ref["injection"]
    _check("injection tfidf replay", r["tfidf_p"], inj["tfidf_clf"].predict_proba(inj["vec"].transform(r["texts"]))[:, 1],
           inj["fallback_threshold"], tol=1e-12)
    _check("injection stack replay", r["stack_p"], inj["stack_clf"].predict_proba(np.array(r["stack_in"]))[:, 1],
           inj["threshold"], tol=1e-12)
    _check("injection embed replay", r["embed_p"],
           inj["embed_clf"].predict_proba(np.array(r["embed_in"], dtype=np.float32))[:, 1], 0.5, tol=1e-12)


# ------------------------------------------------------------------ the detectors on ONNX (any Python with onnxruntime)
@needs_ort
def test_detectors_run_on_onnx_without_tensorflow_or_torch(repo):
    from kavach.detectors.network import FlowAnnDetector, TrafficGraphDetector
    from kavach.detectors.workload import PodFailureDetector

    ann, gnn, pod = FlowAnnDetector(repo), TrafficGraphDetector(repo), PodFailureDetector(repo)
    flows = mi.scenario_flows()
    assert ann.detect(FlowBatch(flows)) and ann.runtime == "onnx"
    sig = gnn.detect(FlowBatch(flows))
    assert gnn.runtime == "onnx" and len(sig) == 1 and 0.0 <= sig[0].score <= 1.0
    out = pod.detect(PodBatch(mi.scenario_pods()))
    assert pod.runtime == "onnx" and len(out) == len(mi.scenario_pods())
    assert all(0.0 <= s.score <= 1.0 for s in out)


@needs_ort
def test_replay_every_model_detector_end_to_end_as_on_py38(repo, ref):
    """Features + model + signal, on this Python / pandas / runtime, vs the original frameworks on Python 3.8."""
    now = mi.run_scenario_detectors(repo)
    assert set(now) == set(ref["detectors"])
    for name, old in ref["detectors"].items():
        new = [[s.detector, s.subject.name, s.label, s.score, s.is_anomaly] for s in now[name]]
        assert [o[:3] + o[4:] for o in old] == [n[:3] + n[4:] for n in new], name  # who, what, decision
        diff = max(abs(o[3] - n[3]) for o, n in zip(old, new))
        print(f"\n  EQUIV detector replay {name}: {len(new)} signals, same decisions, max |score diff| {diff:.3g}")
        assert diff < TOL, name


# ------------------------------------------------------------------ live comparison (Python 3.8: TF / torch present)
@pytest.fixture(scope="module")
def keras_models(repo):
    from kavach.detectors.keras_compat import load_keras

    return {a: load_keras(repo.path(a, "model")) for a in ("flow_ann", "pod_failure_lstm")}


def _ann_inputs(repo):
    import joblib

    scaler = joblib.load(repo.path("flow_ann", "scaler"))
    sets = {"scenario": F.flow_features(F.flows_to_frame(mi.scenario_flows()))[list(F.FLOW_FEATURES)],
            "random": mi.random_flow_features(np.random.default_rng(1), 5000)}
    real = mi.real_flow_frame()
    if real is not None:
        sets["real feb2022"] = F.flow_features(real)[list(F.FLOW_FEATURES)]
    return {k: scaler.transform(v) for k, v in sets.items()}


@needs_tf
def test_flow_ann_keras_vs_onnx(repo, keras_models):
    onnx = onnx_runtime.load(repo, "flow_ann")
    for name, X in _ann_inputs(repo).items():
        _check(f"flow_ann {name}", keras_models["flow_ann"].predict(X, verbose=0).ravel(), onnx.predict(X),
               repo.spec("flow_ann").threshold)


@needs_tf
def test_pod_failure_keras_vs_onnx(repo, keras_models):
    import joblib

    scaler = joblib.load(repo.path("pod_failure_lstm", "scaler"))
    sets = {"scenario": F.pods_to_frame(mi.scenario_pods())[list(F.POD_FEATURES)].to_numpy(dtype="float32"),
            "random": mi.random_pod_features(np.random.default_rng(2), 5000, scaler)}
    real = mi.real_pod_features()
    if real is not None:
        sets["real k8s_raw"] = real
    onnx = onnx_runtime.load(repo, "pod_failure_lstm")
    for name, X in sets.items():
        X = scaler.transform(X).reshape(len(X), 1, X.shape[1])
        _check(f"pod_failure_lstm {name}", keras_models["pod_failure_lstm"].predict(X, verbose=0).ravel(),
               onnx.predict(X), repo.spec("pod_failure_lstm").threshold)


def _torch_models(repo):
    import torch

    from kavach.detectors.gnn_lstm import GNN, LSTMModel, PlainGNN

    gnn_state = torch.load(repo.path("traffic_gnn_lstm", "gnn"), map_location="cpu")
    lstm_state = torch.load(repo.path("traffic_gnn_lstm", "lstm"), map_location="cpu")
    gnn, plain = GNN(), PlainGNN()
    gnn.load_state_dict(gnn_state)
    plain.load_state_dict(gnn_state)
    lstm = LSTMModel(32, int(lstm_state["lstm.weight_hh_l0"].shape[1]))
    lstm.load_state_dict(lstm_state)
    return gnn.eval(), plain.eval(), lstm.eval()


@needs_torch
def test_traffic_gnn_lstm_torch_vs_plain_torch_vs_onnx(repo):
    import torch
    from torch_geometric.data import Data

    gnn, plain, lstm = _torch_models(repo)
    onnx = onnx_runtime.TrafficGraphOnnx.load(repo, "traffic_gnn_lstm")
    rng = np.random.default_rng(3)
    graphs = [mi.random_graph(rng, 80) for _ in range(300)] + [mi.empty_graph()]
    seqs = {"random": [graphs[i:i + 3] for i in range(0, len(graphs) - 3, 3)] + [[mi.empty_graph()] * 3],
            "scenario": F.graph_window_arrays(F.flows_to_frame(mi.scenario_flows()), 3)[0]}
    real = mi.real_flow_frame(nrows=100000)
    if real is not None:
        seqs["real feb2022"] = F.graph_window_arrays(real, 3)[0]
    spec = repo.spec("traffic_gnn_lstm")
    with torch.no_grad():
        for name, ss in seqs.items():
            assert ss, name
            uniq = {id(g): g for s in ss for g in s}.values()
            pyg = np.stack([gnn(Data(x=torch.from_numpy(x), edge_index=torch.from_numpy(e))).squeeze(0).numpy()
                            for x, e in uniq])
            pl = np.stack([plain(torch.from_numpy(x), torch.from_numpy(e)).squeeze(0).numpy() for x, e in uniq])
            _check(f"traffic_gnn {name}: torch_geometric vs plain torch", pyg, pl, np.inf)
            _check(f"traffic_gnn {name}: torch_geometric vs ONNX", pyg, np.stack([onnx.embed(g) for g in uniq]), np.inf)
            p_torch = []
            for s in ss:
                emb = torch.stack([gnn(Data(x=torch.from_numpy(x), edge_index=torch.from_numpy(e))).squeeze(0)
                                   for x, e in s]).unsqueeze(0)
                p_torch.append(float(lstm(emb)))
            p_onnx = [onnx.score(s) for s in ss]
            _check(f"traffic_gnn_lstm {name} score (inverted)", 1 - np.array(p_torch), 1 - np.array(p_onnx),
                   spec.threshold)


def _signals_equal(a, b, name):
    assert len(a) == len(b), name
    diff = 0.0
    for x, y in zip(a, b):
        assert (x.subject, x.label, x.is_anomaly, x.evidence) == (y.subject, y.label, y.is_anomaly, y.evidence), name
        diff = max(diff, abs(x.score - y.score))
    print(f"\n  EQUIV detector {name}: {len(a)} signals identical, max |score diff| {diff:.3g}")
    assert diff < TOL


@pytest.mark.skipif(not (HAS_TF and HAS_TORCH and HAS_ORT), reason="needs TensorFlow + torch + onnxruntime (Python 3.8)")
def test_each_detector_gives_the_same_signals_on_onnx_and_on_the_old_path(repo, monkeypatch):
    from kavach.detectors.network import FlowAnnDetector, TrafficGraphDetector
    from kavach.detectors.workload import PodFailureDetector

    flows, pods = mi.scenario_flows(), mi.scenario_pods()
    later = [dataclasses.replace(p, restarts=p.restarts + 1, timestamp=p.timestamp + 15) for p in pods]

    def run(cls, batches):
        det = cls(repo)
        return det, [s for b in batches for s in det.detect(b)]

    for cls, batches in ((FlowAnnDetector, [FlowBatch(flows)]),
                         (TrafficGraphDetector, [FlowBatch(flows[: len(flows) // 2]), FlowBatch(flows[len(flows) // 2:])]),
                         (PodFailureDetector, [PodBatch(pods), PodBatch(later)])):
        monkeypatch.setenv("KAVACH_ONNX", "0")
        old, a = run(cls, batches)
        monkeypatch.delenv("KAVACH_ONNX")
        new, b = run(cls, batches)
        assert old.runtime in ("tensorflow", "torch") and new.runtime == "onnx"
        _signals_equal(a, b, cls.__name__)
