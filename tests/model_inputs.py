"""Inputs for the model-equivalence checks (tests/test_onnx_equivalence.py, tools/convert_onnx.py --reference).

Three kinds: a small fixed scenario (the flows / pods the detector tests use: normal shop traffic, a port
scan, an ICMP flood, a DDoS, crash-looping pods), random inputs in each model's valid range, and real rows of
the legacy datasets when they are on disk (KAVACH_LEGACY_DATASETS, or legacy/Guidewire_Hackathon/datasets).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

import numpy as np
import pandas as pd

from kavach.detectors import features as F
from kavach.domain.models import FlowRecord, PodSample, ResourceSample

ROOT = Path(__file__).resolve().parents[1]
T0 = 1_700_000_000.0


def datasets_dir() -> Optional[Path]:
    for d in (os.environ.get("KAVACH_LEGACY_DATASETS"), ROOT / "legacy" / "Guidewire_Hackathon" / "datasets"):
        if d and (Path(d) / "elastic_february2022_data.csv").exists():
            return Path(d)
    return None


def _flow(src, dst, dport, ts, proto="tcp", nbytes=600.0, sport=40000, duration=0.01, packets=0.0) -> FlowRecord:
    return FlowRecord(f"{src}-{dst}-{dport}-{sport}-{ts}", src, dst, sport, dport, proto, nbytes, duration, ts, packets)


def scenario_flows(minutes: int = 6) -> List[FlowRecord]:
    """Shop traffic every 20 s for `minutes`, then attacks in the last two minutes."""
    out: List[FlowRecord] = []
    for m in range(minutes):
        for s in (0, 20, 40):
            ts = T0 + 60 * m + s
            out += [_flow("10.0.0.10", "10.0.0.20", 8080, ts, nbytes=600 + 10 * m, sport=41000 + s),
                    _flow("10.0.0.20", "10.0.0.30", 6379, ts, nbytes=300 + s, sport=42000 + m),
                    _flow("10.0.0.66", "10.0.0.30", 6379, ts, proto="udp", nbytes=90, sport=43000),
                    _flow("10.0.9.2", "10.0.0.10", 53, ts, proto="udp", nbytes=120, sport=53)]
    end = T0 + 60 * (minutes - 2)
    out += [_flow("10.0.0.66", "10.0.0.30", p, end + 1, nbytes=60, sport=50000 + p) for p in range(20, 45)]
    out += [_flow(f"198.51.100.{i}", "10.0.0.10", 0, end + 61, proto="icmp", nbytes=1000) for i in range(40)]
    out += [_flow(f"203.0.113.{i}", "10.0.0.10", 443, end + 62, nbytes=2000 + i, sport=45000 + i) for i in range(40)]
    out += [_flow("2001:db8::66", "2001:db8::30", 22, end + 63, nbytes=5e6, duration=4.2)]  # IPv6, a big flow
    return out


def scenario_pods() -> List[PodSample]:
    rows = [("cart-0", "Running", 0, 1, 0.05, 120.0), ("cart-1", "Running", 6, 1, 0.04, 110.0),
            ("leaky-0", "Running", 9, 2, 0.9, 2100.0), ("crash-0", "CrashLoopBackOff", 7, 1, 0.0, 0.0),
            ("oom-0", "OOMKilled", 4, 1, 1.4, 2190.0), ("new-0", "Pending", 0, 3, 0.0, 0.0),
            ("batch-0", "Succeeded", 0, 1, 0.01, 50.0), ("web-0", "Running", 2, 5, 0.3, 700.0)]
    return [PodSample("shop", n, "node-1", st, r, 600.0, c, cpu, mem, T0, n.split("-")[0])
            for n, st, r, c, cpu, mem in rows]


def scenario_resources() -> List[ResourceSample]:
    out = []
    for k in range(6):
        ts = T0 + 15 * k
        out += [ResourceSample("shop", "cart-0", 0.1, 0.5, 128, 512, 0.05 + 0.01 * k, 200 + k, 0, ts, "cart"),
                ResourceSample("shop", "hog-0", 0.1, 0.5, 128, 512, 0.2 + 0.06 * k, 300, 0, ts, "hog"),
                ResourceSample("shop", "leak-0", 0.1, 0.5, 128, 512, 0.05, 250 + 50 * k, 1, ts, "leak")]
    return out


def run_scenario_detectors(repo) -> dict:
    """Every model-backed detector on the scenario, end to end (features included): name -> signals."""
    import dataclasses

    from kavach.detectors.base import FlowBatch, PodBatch, ResourceBatch
    from kavach.detectors.network import (FlowAnnDetector, FlowIsolationForestDetector, FlowRandomForestDetector,
                                          TrafficGraphDetector)
    from kavach.detectors.workload import PodFailureDetector, ResourceAnomalyDetector

    flows, pods, res = scenario_flows(), scenario_pods(), scenario_resources()
    later = [dataclasses.replace(p, restarts=p.restarts + 1, timestamp=p.timestamp + 15) for p in pods]
    half = len(flows) // 2
    runs = {FlowAnnDetector: [FlowBatch(flows)], FlowRandomForestDetector: [FlowBatch(flows)],
            FlowIsolationForestDetector: [FlowBatch(flows)],
            TrafficGraphDetector: [FlowBatch(flows[:half]), FlowBatch(flows[half:])],
            PodFailureDetector: [PodBatch(pods), PodBatch(later)],
            ResourceAnomalyDetector: [ResourceBatch([s for s in res if s.timestamp == t])
                                      for t in sorted({s.timestamp for s in res})]}
    out = {}
    for cls, batches in runs.items():
        det = cls(repo)
        out[cls.__name__] = [s for b in batches for s in det.detect(b)]
    return out


# ------------------------------------------------------------------------ random, in the valid range
def _log_uniform(rng, hi: float, n: int) -> np.ndarray:
    return np.expm1(rng.uniform(0, np.log1p(hi), n))


def random_flow_features(rng: np.random.Generator, n: int) -> pd.DataFrame:
    """Raw flow features (F.FLOW_FEATURES) as the feature pipeline makes them: IPv4 and IPv6 integers, ports,
    protocol code -1/0/1, bytes up to 10 GB, durations up to 1e15 ns, a few legacy "missing" (-2) values."""
    ip = lambda: np.where(rng.random(n) < 0.8, rng.uniform(0, 2.0**32, n), rng.uniform(0, 2.0**128, n))  # noqa: E731
    nbytes, dur = _log_uniform(rng, 1e10, n), _log_uniform(rng, 1e15, n)
    df = pd.DataFrame({
        "source_ip_numeric": ip(),
        "_source_source_port": rng.integers(0, 65536, n).astype(float),
        "destination_ip_numeric": ip(),
        "_source_destination_port": rng.integers(0, 65536, n).astype(float),
        "_source_network_bytes": nbytes,
        "_source_event_duration": dur,
        "protocol_numeric": rng.integers(-1, 2, n),
        "session_bytes_total": nbytes * rng.uniform(1, 5, n),
        "session_duration_total": dur * rng.uniform(1, 5, n),
    })
    missing = rng.random((n, 9)) < 0.03
    missing[:, 6] = False
    return df.mask(missing, -2.0)[list(F.FLOW_FEATURES)]


def random_pod_features(rng: np.random.Generator, n: int, scaler) -> np.ndarray:
    """F.POD_FEATURES from 0 up to 1.5x the largest training value (MinMaxScaler.data_max_)."""
    hi = scaler.data_max_ * 1.5
    X = rng.uniform(0, 1, (n, len(hi))) * hi
    X[:, 2:] = np.round(X[:, 2:])  # restarts, container_count are counts
    X[:, 3] = np.maximum(X[:, 3], 1)
    return X.astype(np.float32)


def random_resource_features(rng: np.random.Generator, n: int) -> pd.DataFrame:
    """F.RESOURCE_FEATURES around the training scale (cpu 0-4.5 cores, memory 0-8400 MiB, as rescaled)."""
    cpu_lim, mem_lim = rng.uniform(0.5, 4.5, n), rng.uniform(256, 8400, n)
    cpu_req, mem_req = cpu_lim * rng.uniform(0.1, 1, n), mem_lim * rng.uniform(0.1, 1, n)
    cpu, mem = cpu_lim * rng.uniform(0, 1.3, n), mem_lim * rng.uniform(0, 1.2, n)
    hist = lambda v, s: v * rng.uniform(1 - s, 1 + s, n)  # noqa: E731
    d = {"cpu_usage": cpu, "memory_usage": mem, "cpu_utilization": cpu / cpu_lim, "memory_utilization": mem / mem_lim,
         "cpu_request_diff": cpu - cpu_req, "memory_request_diff": mem - mem_req,
         "restart_count": rng.integers(0, 10, n).astype(float), "cpu_limit": cpu_lim, "memory_limit": mem_lim,
         "cpu_mem_interaction": cpu * mem, "cpu_request_ratio": cpu / cpu_req,
         "cpu_usage_var": (cpu * rng.uniform(0, 0.5, n)) ** 2, "memory_usage_var": (mem * rng.uniform(0, 0.3, n)) ** 2,
         "cpu_usage_ema": hist(cpu, 0.3), "memory_usage_ema": hist(mem, 0.2), "cpu_usage_min": cpu * rng.uniform(0, 1, n),
         "memory_usage_min": mem * rng.uniform(0.5, 1, n), "cpu_usage_max": cpu * rng.uniform(1, 2, n),
         "memory_usage_max": mem * rng.uniform(1, 1.5, n), "cpu_usage_lag1": hist(cpu, 0.3),
         "memory_usage_lag1": hist(mem, 0.2)}
    return pd.DataFrame(d)[list(F.RESOURCE_FEATURES)]


def random_graph(rng: np.random.Generator, max_nodes: int = 40):
    """(x, edge_index) as F.graph_window_arrays makes them; duplicate edges and self loops included."""
    n = int(rng.integers(1, max_nodes + 1))
    e = int(rng.integers(0, 4 * n + 1))
    edges = rng.integers(0, n, (2, e)).astype(np.int64)
    flows = np.zeros((n, 4))
    np.add.at(flows[:, 0], edges[0], 1)
    np.add.at(flows[:, 2], edges[1], 1)
    flows[:, 1] = flows[:, 0] * _log_uniform(rng, 1e6, n)
    flows[:, 3] = flows[:, 2] * _log_uniform(rng, 1e6, n)
    return np.log1p(flows.astype(np.float32)), edges


def empty_graph():
    return np.zeros((1, 4), dtype=np.float32), np.empty((2, 0), dtype=np.int64)


# ------------------------------------------------------------------------ real rows
def real_flow_frame(nrows: int = 20000) -> Optional[pd.DataFrame]:
    d = datasets_dir()
    return None if d is None else pd.read_csv(d / "elastic_february2022_data.csv", nrows=nrows, low_memory=False)


def real_pod_features(nrows: int = 20000) -> Optional[np.ndarray]:
    d = datasets_dir()
    if d is None or not (d / "k8s_raw_dataset.csv").exists():
        return None
    return pd.read_csv(d / "k8s_raw_dataset.csv", nrows=nrows)[list(F.POD_FEATURES)].to_numpy(dtype="float32")
