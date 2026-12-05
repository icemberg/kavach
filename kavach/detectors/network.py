"""Network detectors: every NetFlow model from the legacy project.

- FlowAnnDetector            legacy Keras ANN, used as saved (+ its scaler)
- FlowRandomForestDetector   legacy RF recipe, retrained (never saved before)
- FlowIsolationForestDetector legacy IF recipe, retrained on benign traffic only
- AttackTypeDetector         legacy rule classifier, bugs fixed, vectorised
- TrafficGraphDetector       legacy GNN+LSTM hybrid, saved weights
"""
from __future__ import annotations

from collections import deque
from typing import Deque, List

import numpy as np
import pandas as pd

from kavach.detectors import features as F
from kavach.detectors.base import Detector, FlowBatch
from kavach.domain.models import Domain, FlowRecord, Signal, Subject, SubjectKind


def _per_source_signals(name: str, df: pd.DataFrame, scores: np.ndarray, threshold: float) -> List[Signal]:
    """Collapse per-flow scores into one signal per source IP (DRY for all flow models)."""
    df = df.assign(_score=scores)
    out: List[Signal] = []
    for src, g in df.groupby(F.FLOW_COLUMNS["src_ip"]):
        flagged = g[g["_score"] > threshold]
        top = float(g["_score"].max())
        out.append(
            Signal(
                detector=name,
                domain=Domain.NETWORK,
                subject=Subject(SubjectKind.IP, str(src)),
                score=top,
                is_anomaly=len(flagged) > 0,
                evidence={
                    "flows": int(len(g)),
                    "flagged_flows": int(len(flagged)),
                    "dst_ips": sorted(map(str, flagged[F.FLOW_COLUMNS["dst_ip"]].unique()))[:10],
                    "dst_ports": sorted(map(int, flagged[F.FLOW_COLUMNS["dst_port"]].unique()))[:20],
                },
            )
        )
    return out


class FlowAnnDetector(Detector):
    name = "flow_ann"
    domain = Domain.NETWORK
    consumes = FlowBatch
    artefact = "flow_ann"

    runtime = ""  # "onnx" or "tensorflow", set on load

    def _load(self) -> None:
        import joblib

        from kavach.detectors import onnx_runtime

        onnx = onnx_runtime.load(self.repo, self.artefact)
        if onnx is not None:
            self._predict, self.runtime = onnx.predict, "onnx"
        else:
            from kavach.detectors.keras_compat import load_keras as load_model  # Windows-saved files on Linux

            model = load_model(self.repo.path(self.artefact, "model"))
            self._predict, self.runtime = (lambda X: model.predict(X, verbose=0).ravel()), "tensorflow"
        self._scaler = joblib.load(self.repo.path(self.artefact, "scaler"))
        self._threshold = self.repo.spec(self.artefact).threshold

    def _detect(self, batch: FlowBatch) -> List[Signal]:
        df = F.flow_features(F.flows_to_frame(batch.flows))
        if df.empty:
            return []
        X = self._scaler.transform(df[list(F.FLOW_FEATURES)])
        p = self._predict(X)
        return _per_source_signals(self.name, df, p, self._threshold)


class _SklearnFlowDetector(Detector):
    """Shared loader for joblib pipelines (scaler + estimator)."""

    consumes = FlowBatch
    domain = Domain.NETWORK

    def _load(self) -> None:
        import joblib

        spec = self.repo.spec(self.artefact)
        self._pipe = joblib.load(self.repo.path(self.artefact, "model"))
        self._features = list(spec.features)
        self._threshold = spec.threshold

    def _scores(self, X: pd.DataFrame) -> np.ndarray:
        raise NotImplementedError

    def _detect(self, batch: FlowBatch) -> List[Signal]:
        df = F.flow_features(F.flows_to_frame(batch.flows))
        if df.empty:
            return []
        return _per_source_signals(self.name, df, self._scores(df[self._features]), self._threshold)


class FlowRandomForestDetector(_SklearnFlowDetector):
    name = "flow_random_forest"
    artefact = "flow_random_forest"

    def _scores(self, X: pd.DataFrame) -> np.ndarray:
        return self._pipe.predict_proba(X)[:, 1]


class FlowIsolationForestDetector(_SklearnFlowDetector):
    """Unsupervised: learned only what *normal* looks like, so it can flag
    attacks no labelled dataset contained. Scores are squashed to 0..1."""

    name = "flow_isolation_forest"
    artefact = "flow_isolation_forest"

    def _scores(self, X: pd.DataFrame) -> np.ndarray:
        raw = -self._pipe.decision_function(X)  # > 0 means more anomalous than the fitted offset
        return 1.0 / (1.0 + np.exp(-raw * 10.0))

    def is_normal(self, flows: List[FlowRecord]) -> np.ndarray:
        """Per-flow normality, used by the blast-radius guard to pick benign traffic."""
        self.load()
        df = F.flow_features(F.flows_to_frame(flows))
        return self._scores(df[self._features]) <= self._threshold


class AttackTypeDetector(Detector):
    """Names the attack so the planner can pick a remedy.

    Fixes vs legacy src/Anomalyclassifier.py:
      * legacy wrote labels via the index of a `merge()` result (a fresh 0..n
        index), so labels landed on the wrong rows;
      * legacy compared the protocol *string* to integer 1, so ICMP never fired;
      * legacy DDoS needed only 2 sources, which flags any shared service;
      * server replies are excluded (a reply's "destination port" is the
        client's temporary port, so a busy SSH/MySQL server looked like a
        scanner: up to 410 "ports"/minute in normal AssureMOSS traffic). With
        replies excluded, normal pairs reach at most 5-7 ports/minute in both
        captures, so the threshold is 10 (legacy: 5);
      * DDoS / ICMP thresholds were 2 sources / 5 KB in legacy; normal
        Feb-2022 traffic (the calibration capture) reaches 15 sources per
        service per minute and 11.4 KB ICMP per host per minute, so the
        defaults are ~2x those maxima. Checked on May-2022 (not used for
        tuning): normal max 14 sources, 14.9 KB ICMP -> no false alarms.
    """

    name = "attack_type_rules"
    domain = Domain.NETWORK
    consumes = FlowBatch

    def __init__(self, repo, port_scan_ports: int = 10, ddos_sources: int = 30,
                 ddos_bytes: float = 10_000, icmp_bytes: float = 25_000,
                 ddos_packets: float = 2_000, icmp_packets: float = 300, one_source_share: float = 0.8,
                 window_s: float = 15.0):
        """Live Hubble flows carry packet counts but no bytes (bytes = 0), so the byte rules could never
        fire on the live cluster (found 2026-12-03). Without bytes, the packet thresholds are used:
        per 15 s poll, a health ping is about 15 ICMP packets; 300 is 20 per second."""
        super().__init__(repo)
        self.port_scan_ports = port_scan_ports
        self.ddos_sources = ddos_sources
        self.ddos_bytes, self.ddos_packets = ddos_bytes, ddos_packets
        self.icmp_bytes, self.icmp_packets = icmp_bytes, icmp_packets
        self.one_source_share = one_source_share
        self.window_s = window_s  # the poll length the volume limits are for

    def _load(self) -> None:  # rules have no artefact
        pass

    def _detect(self, batch: FlowBatch) -> List[Signal]:
        df = F.flows_to_frame(batch.flows)
        c = F.FLOW_COLUMNS
        df[c["bytes"]] = pd.to_numeric(df[c["bytes"]], errors="coerce").fillna(0)
        df[c["packets"]] = pd.to_numeric(df[c["packets"]], errors="coerce").fillna(0)
        proto = df[c["protocol"]].astype(str).str.lower()
        out: List[Signal] = []
        requests = df[F.request_mask(df)]
        # Volume limits are per poll: a longer batch (a pause between polls) holds more normal traffic.
        k = max(1.0, (batch.window_s or self.window_s) / self.window_s)
        ddos_bytes, ddos_packets = self.ddos_bytes * k, self.ddos_packets * k
        icmp_bytes, icmp_packets = self.icmp_bytes * k, self.icmp_packets * k

        scans = requests.groupby([c["src_ip"], c["dst_ip"]])[c["dst_port"]].nunique()
        for (src, dst), ports in scans[scans >= self.port_scan_ports].items():
            out.append(self._sig(SubjectKind.IP, src, "PortScan", min(1.0, ports / (4 * self.port_scan_ports)),
                                 {"target": dst, "distinct_ports": int(ports)}))

        fan_in = requests.groupby([c["dst_ip"], c["dst_port"]]).agg(
            sources=(c["src_ip"], "nunique"), total=(c["bytes"], "sum"), packets=(c["packets"], "sum"))
        for (dst, port), row in fan_in[fan_in["sources"] >= self.ddos_sources].iterrows():
            by_bytes = row["total"] > 0
            volume, limit = (row["total"], ddos_bytes) if by_bytes else (row["packets"], ddos_packets)
            if volume > limit:
                out.append(self._sig(SubjectKind.IP, dst, "DDoS", min(1.0, row["sources"] / (4 * self.ddos_sources)),
                                     {"port": int(port), "sources": int(row["sources"]), "role": "victim", "target": dst,
                                      ("bytes" if by_bytes else "packets"): float(volume)}))

        icmp = df[proto == "icmp"]
        for dst, g in icmp.groupby(c["dst_ip"]):
            by_bytes = g[c["bytes"]].sum() > 0
            col, limit = (c["bytes"], icmp_bytes) if by_bytes else (c["packets"], icmp_packets)
            per_src = g.groupby(c["src_ip"])[col].sum().sort_values(ascending=False)
            total = float(per_src.sum())
            if total <= limit:
                continue
            unit = "icmp_bytes" if by_bytes else "icmp_packets"
            top, top_n = str(per_src.index[0]), float(per_src.iloc[0])
            if top_n >= self.one_source_share * total:  # one source: name the attacker, the victim is the target
                out.append(self._sig(SubjectKind.IP, top, "ICMPFlood", min(1.0, total / (4 * limit)),
                                     {unit: total, "role": "attacker", "target": dst}))
            else:
                out.append(self._sig(SubjectKind.IP, dst, "ICMPFlood", min(1.0, total / (4 * limit)),
                                     {unit: total, "role": "victim", "target": dst, "sources": int(len(per_src)),
                                      "top_source": top}))
        return out

    def _sig(self, kind, name, label, score, evidence) -> Signal:
        return Signal(self.name, Domain.NETWORK, Subject(kind, str(name)), float(score), True, label, evidence)


class TrafficGraphDetector(Detector):
    """Legacy hybrid: a GCN embeds each minute's who-talks-to-whom graph, an
    LSTM reads the last `history` minutes. Sees patterns that span many hosts
    and minutes (fan-out, lateral movement) which single-flow models miss.
    Stateful: keeps a rolling buffer of recent flows."""

    name = "traffic_gnn_lstm"
    domain = Domain.NETWORK
    consumes = FlowBatch
    artefact = "traffic_gnn_lstm"

    def __init__(self, repo, history: int = 3, buffer_minutes: int = 6):
        super().__init__(repo)
        self.history = history
        self._buffer: Deque[FlowRecord] = deque()
        self._buffer_seconds = buffer_minutes * 60

    runtime = ""  # "onnx" or "torch", set on load

    def _load(self) -> None:
        from kavach.detectors.onnx_runtime import TrafficGraphOnnx

        spec = self.repo.spec(self.artefact)
        self._onnx = TrafficGraphOnnx.load(self.repo, self.artefact)
        if self._onnx is not None:
            self.runtime = "onnx"
        else:
            import torch

            from kavach.detectors.gnn_lstm import GNN, LSTMModel

            lstm_state = torch.load(self.repo.path(self.artefact, "lstm"), map_location="cpu")
            hidden = int(lstm_state["lstm.weight_hh_l0"].shape[1])
            self._gnn, self._lstm = GNN(), LSTMModel(input_size=32, hidden_size=hidden)
            self._gnn.load_state_dict(torch.load(self.repo.path(self.artefact, "gnn"), map_location="cpu"))
            self._lstm.load_state_dict(lstm_state)
            self._gnn.eval()
            self._lstm.eval()
            self.runtime = "torch"
        self._threshold = spec.threshold
        # The audit found the saved weights rank windows correctly but with
        # inverted polarity; the manifest records the calibrated orientation.
        self._invert = bool(spec.options.get("invert_score", False))

    def _detect(self, batch: FlowBatch) -> List[Signal]:
        self._buffer.extend(batch.flows)
        newest = max(f.timestamp for f in self._buffer)
        while self._buffer and self._buffer[0].timestamp < newest - self._buffer_seconds:
            self._buffer.popleft()
        frame = F.flows_to_frame(self._buffer)
        if self._onnx is not None:
            seqs, wids, _ = F.graph_window_arrays(frame, self.history)
            if not seqs:
                return []
            p = self._onnx.score(seqs[-1])
        else:
            import torch

            seqs, wids, _ = F.graph_windows(frame, self.history)
            if not seqs:
                return []
            with torch.no_grad():
                emb = torch.stack([self._gnn(g).squeeze(0) for g in seqs[-1]]).unsqueeze(0)
                p = float(self._lstm(emb))
        if self._invert:
            p = 1.0 - p
        return [Signal(self.name, Domain.NETWORK, Subject(SubjectKind.CLUSTER, "traffic"), p,
                       p > self._threshold, "TrafficPatternAnomaly", {"window_minute": int(wids[-1])})]
