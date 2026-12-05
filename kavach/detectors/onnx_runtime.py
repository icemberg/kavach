"""ONNX runtime for the neural detectors: no TensorFlow, no torch.

tools/convert_onnx.py writes models/onnx/*.onnx from the saved Keras / PyTorch models and registers each file
as one more role of the same artefact in models/manifest.json (flow_ann/onnx, pod_failure_lstm/onnx,
traffic_gnn_lstm/gnn_onnx + lstm_onnx), so the threshold and features stay in one place and every file is
sha256-checked on load like the others (ModelRepository.path). tests/test_onnx_equivalence.py proves the
ONNX models give the same scores as the originals.

A detector uses the ONNX model when onnxruntime can be imported and the .onnx file is registered and present;
otherwise `load` returns None and the detector keeps its TensorFlow / torch path. A registered file whose
sha256 does not match is refused (ArtefactError), never silently replaced by the fallback.
KAVACH_ONNX=0 turns the ONNX path off.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

import numpy as np

from kavach.detectors.repository import ModelRepository


def available() -> bool:
    """True when onnxruntime can be imported and KAVACH_ONNX is not "0"."""
    if os.environ.get("KAVACH_ONNX", "1").strip() == "0":
        return False
    try:
        import onnxruntime  # noqa: F401
    except ImportError:
        return False
    return True


class OnnxModel:
    """One ONNX graph on the CPU. Inputs are given in the graph's input order."""

    def __init__(self, path: Path, threads: int = 1):
        import onnxruntime as ort

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads  # the models are small: one thread is fast and keeps the pod light
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3
        self.path = Path(path)
        self._session = ort.InferenceSession(str(path), sess_options=opts, providers=["CPUExecutionProvider"])
        self.inputs: List[str] = [i.name for i in self._session.get_inputs()]

    def run(self, *arrays: np.ndarray) -> np.ndarray:
        """First output of the graph."""
        if len(arrays) != len(self.inputs):
            raise ValueError(f"{self.path.name} takes {len(self.inputs)} inputs, got {len(arrays)}")
        return self._session.run(None, dict(zip(self.inputs, arrays)))[0]

    def predict(self, X) -> np.ndarray:
        """Like keras `model.predict(X).ravel()`: float32 input, one score per row."""
        return self.run(np.ascontiguousarray(X, dtype=np.float32)).ravel()


def path_if_present(repo: ModelRepository, artefact: str, role: str = "onnx") -> Optional[Path]:
    """The checked path of the ONNX file, or None when onnxruntime or the file is not there."""
    if repo is None or not available():
        return None
    rel = repo.spec(artefact).files.get(role)
    if rel is None or not (repo.root / rel).exists():
        return None
    return repo.path(artefact, role)  # sha256 check: a changed file raises ArtefactError


def load(repo: ModelRepository, artefact: str, role: str = "onnx") -> Optional[OnnxModel]:
    p = path_if_present(repo, artefact, role)
    return OnnxModel(p) if p is not None else None


Graph = Tuple[np.ndarray, np.ndarray]  # (x float32 [nodes, 4], edge_index int64 [2, edges])


class TrafficGraphOnnx:
    """GCN per minute graph (traffic_gnn.onnx), then the LSTM over the last minutes (traffic_lstm.onnx)."""

    def __init__(self, gnn: OnnxModel, lstm: OnnxModel):
        self.gnn, self.lstm = gnn, lstm

    @classmethod
    def load(cls, repo: ModelRepository, artefact: str) -> Optional["TrafficGraphOnnx"]:
        gnn, lstm = path_if_present(repo, artefact, "gnn_onnx"), path_if_present(repo, artefact, "lstm_onnx")
        if gnn is None or lstm is None:
            return None
        return cls(OnnxModel(gnn), OnnxModel(lstm))

    def embed(self, graph: Graph) -> np.ndarray:
        x, edges = graph
        return self.gnn.run(np.ascontiguousarray(x, dtype=np.float32),
                            np.ascontiguousarray(edges, dtype=np.int64))[0]  # [32]

    def score(self, sequence: Sequence[Graph]) -> float:
        emb = np.stack([self.embed(g) for g in sequence])[None].astype(np.float32)  # [1, minutes, 32]
        return float(self.lstm.run(emb).ravel()[0])
