"""Feature pipelines, one per input stream.

Training scripts and runtime detectors import these same functions, so a model
can never be served features built differently from the ones it learned on.
The flow pipeline reproduces legacy src/data_preprocessing.py +
feature_extraction_collection.py exactly (verified in tests).
"""
from __future__ import annotations

import ipaddress
from typing import Iterable, Sequence

import numpy as np
import pandas as pd

from kavach.domain.models import FlowRecord, PodSample, ResourceSample

# ---------------------------------------------------------------- NetFlow
FLOW_COLUMNS = {
    "flow_id": "_source_flow_id",
    "src_ip": "_source_source_ip",
    "dst_ip": "_source_destination_ip",
    "src_port": "_source_source_port",
    "dst_port": "_source_destination_port",
    "protocol": "_source_network_transport",
    "bytes": "_source_network_bytes",
    "duration": "_source_event_duration",
    "timestamp": "_source_@timestamp",
    "packets": "_source_network_packets",
    "label": "label",
}

FLOW_FEATURES: tuple[str, ...] = (
    "source_ip_numeric",
    "_source_source_port",
    "destination_ip_numeric",
    "_source_destination_port",
    "_source_network_bytes",
    "_source_event_duration",
    "protocol_numeric",
    "session_bytes_total",
    "session_duration_total",
)
# IsolationForest / RF are trained without raw IP integers so they transfer to
# a new cluster whose address space differs from the training capture.
FLOW_FEATURES_NO_IP: tuple[str, ...] = tuple(f for f in FLOW_FEATURES if "ip_numeric" not in f)

_PROTOCOL_CODE = {"tcp": 0, "udp": 1}  # legacy encoding; anything else -> -1
_MISSING = -2  # legacy fillna value


def flows_to_frame(records: Iterable[FlowRecord]) -> pd.DataFrame:
    rows = [
        {
            FLOW_COLUMNS["flow_id"]: r.flow_id,
            FLOW_COLUMNS["src_ip"]: r.src_ip,
            FLOW_COLUMNS["dst_ip"]: r.dst_ip,
            FLOW_COLUMNS["src_port"]: r.src_port,
            FLOW_COLUMNS["dst_port"]: r.dst_port,
            FLOW_COLUMNS["protocol"]: r.protocol,
            FLOW_COLUMNS["bytes"]: r.bytes,
            FLOW_COLUMNS["duration"]: r.duration,
            FLOW_COLUMNS["timestamp"]: pd.Timestamp(r.timestamp, unit="s", tz="UTC"),
            FLOW_COLUMNS["packets"]: r.packets,
            FLOW_COLUMNS["label"]: r.label,
        }
        for r in records
    ]
    return pd.DataFrame(rows, columns=list(FLOW_COLUMNS.values()))


def _ip_to_int(ip: object) -> float:
    try:
        return float(int(ipaddress.ip_address(str(ip))))
    except ValueError:
        return np.nan


def flow_features(df: pd.DataFrame) -> pd.DataFrame:
    """Legacy pipeline: dedupe -> parse time -> per-flow-id session totals ->
    numeric IPs -> fill missing with -2 -> protocol code. Row order is preserved
    for the rows that survive (rows with unparseable timestamps are dropped)."""
    out = df.drop_duplicates().copy()
    ts = FLOW_COLUMNS["timestamp"]
    out[ts] = pd.to_datetime(out[ts], errors="coerce", utc=True)
    out = out[out[ts].notnull()]
    for col in (FLOW_COLUMNS["bytes"], FLOW_COLUMNS["duration"]):
        out[col] = pd.to_numeric(out[col], errors="coerce")
    session = out.groupby(FLOW_COLUMNS["flow_id"]).agg(
        session_bytes_total=(FLOW_COLUMNS["bytes"], "sum"),
        session_duration_total=(FLOW_COLUMNS["duration"], "sum"),
    )
    out = out.join(session, on=FLOW_COLUMNS["flow_id"])
    out["source_ip_numeric"] = out[FLOW_COLUMNS["src_ip"]].map(_ip_to_int)
    out["destination_ip_numeric"] = out[FLOW_COLUMNS["dst_ip"]].map(_ip_to_int)
    out = out.fillna(_MISSING)
    out["protocol_numeric"] = out[FLOW_COLUMNS["protocol"]].map(_PROTOCOL_CODE).fillna(-1).astype(int)
    return out


def flow_labels(df: pd.DataFrame) -> np.ndarray:
    return (df["label"].astype(str).str.lower() == "malicious").astype(int).to_numpy()


# ------------------------------------------------------- traffic graphs (GNN)
def graph_windows(df: pd.DataFrame, history: int = 3):
    """Per-minute communication graphs, as in legacy hybrid_model/testing.py.

    Returns (sequences, window_ids, labels): sequences[k] is `history` graphs
    ending one minute before window_ids[k]. Node features per IP:
    log1p([flows_sent, bytes_sent, flows_received, bytes_received]).
    The graphs are torch_geometric `Data`; `graph_window_arrays` gives the same graphs as numpy arrays.
    """
    import torch
    from torch_geometric.data import Data

    seqs, out_wids, out_labels = graph_window_arrays(df, history)
    as_data: dict[int, Data] = {}  # one Data per graph, shared by the sequences that contain it

    def data(g: tuple[np.ndarray, np.ndarray]) -> Data:
        if id(g) not in as_data:
            as_data[id(g)] = Data(x=torch.from_numpy(g[0]), edge_index=torch.from_numpy(g[1]))
        return as_data[id(g)]

    return [[data(g) for g in s] for s in seqs], out_wids, out_labels


def graph_window_arrays(df: pd.DataFrame, history: int = 3):
    """`graph_windows` without torch: each graph is (x float32 [nodes, 4], edge_index int64 [2, edges])."""
    src, dst = FLOW_COLUMNS["src_ip"], FLOW_COLUMNS["dst_ip"]
    b, ts = FLOW_COLUMNS["bytes"], FLOW_COLUMNS["timestamp"]
    w = df[[src, dst, b, ts] + (["label"] if "label" in df else [])].copy()
    w[ts] = pd.to_datetime(w[ts], errors="coerce", utc=True)
    w = w.dropna(subset=[ts])
    w[b] = pd.to_numeric(w[b], errors="coerce").fillna(0)
    w["wid"] = w[ts].dt.floor("min").astype("int64") // 10**9 // 60

    graphs: dict[int, tuple[np.ndarray, np.ndarray]] = {}
    labels: dict[int, int] = {}
    for wid, g in w.groupby("wid"):
        ips = pd.unique(g[[src, dst]].values.ravel("K"))
        idx = {ip: i for i, ip in enumerate(ips)}
        sent = g.groupby(src)[b].agg(["size", "sum"]).reindex(ips, fill_value=0)
        recv = g.groupby(dst)[b].agg(["size", "sum"]).reindex(ips, fill_value=0)
        x = np.column_stack([sent["size"], sent["sum"], recv["size"], recv["sum"]]).astype(np.float32)
        edges = np.stack([g[src].map(idx).to_numpy(), g[dst].map(idx).to_numpy()]).astype(np.int64)
        graphs[int(wid)] = (np.log1p(x), edges)
        if "label" in g:
            labels[int(wid)] = int((g["label"].astype(str).str.lower() == "malicious").any())

    empty = (np.zeros((1, 4), dtype=np.float32), np.empty((2, 0), dtype=np.int64))
    wids = sorted(graphs)
    seqs, out_wids, out_labels = [], [], []
    for k in range(history, len(wids)):
        cur = wids[k]
        seqs.append([graphs.get(cur - i, empty) for i in range(history, 0, -1)])
        out_wids.append(cur)
        out_labels.append(labels.get(cur, 0))
    return seqs, out_wids, np.array(out_labels)


# -------------------------------------------------------------- pod health
POD_FEATURES: tuple[str, ...] = (
    "cpu_usage_cores",
    "memory_usage_mb",
    "restarts",
    "container_count",
)
# `status` and `uptime_seconds` are deliberately excluded: in the legacy
# dataset they *are* the label (see docs/model_audit/REPORT.md, leakage).


def pods_to_frame(samples: Iterable[PodSample]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "namespace": s.namespace,
                "pod_name": s.pod,
                "workload": s.workload,
                "cpu_usage_cores": s.cpu_cores,
                "memory_usage_mb": s.memory_mb,
                "restarts": s.restarts,
                "container_count": s.container_count,
                "status": s.status,
                "uptime_seconds": s.uptime_seconds,
                "timestamp": s.timestamp,
                "events": list(s.events),
            }
            for s in samples
        ]
    )


# ---------------------------------------------------------------- resource
RESOURCE_FEATURES: tuple[str, ...] = (
    "cpu_usage", "memory_usage", "cpu_utilization", "memory_utilization",
    "cpu_request_diff", "memory_request_diff", "restart_count", "cpu_limit",
    "memory_limit", "cpu_mem_interaction", "cpu_request_ratio", "cpu_usage_var",
    "memory_usage_var", "cpu_usage_ema", "memory_usage_ema", "cpu_usage_min",
    "memory_usage_min", "cpu_usage_max", "memory_usage_max", "cpu_usage_lag1",
    "memory_usage_lag1",
)
RESOURCE_WINDOW = 7


def resources_to_frame(samples: Iterable[ResourceSample]) -> pd.DataFrame:
    return pd.DataFrame([s.__dict__ for s in samples]).rename(columns={"pod": "pod_name"})


def resource_features(df: pd.DataFrame, group_by: Sequence[str] = ()) -> pd.DataFrame:
    """Legacy notebooks/finalcode.ipynb features. Rolling stats use only
    *previous* rows (shift(1)), so there is no look-ahead. With `group_by`
    (e.g. pod) the history is per pod - the legacy notebook used one global
    sequence because its dataset had no time order per pod."""
    out = df.copy()
    for c in ("cpu_usage", "cpu_limit", "memory_usage", "memory_limit", "restart_count", "cpu_request", "memory_request"):
        out[c] = pd.to_numeric(out[c], errors="coerce")
    out["cpu_utilization"] = out["cpu_usage"] / out["cpu_limit"]
    out["memory_utilization"] = out["memory_usage"] / out["memory_limit"]
    out["cpu_request_diff"] = out["cpu_usage"] - out["cpu_request"]
    out["memory_request_diff"] = out["memory_usage"] - out["memory_request"]
    out["cpu_request_ratio"] = out["cpu_request"] / out["cpu_limit"]
    out["cpu_mem_interaction"] = out["cpu_usage"] * out["memory_usage"]

    # Grouped operations, not a copy per group (measured 2026-12-11: 6-8x faster on 60 pods; equal to the per-group
    # loop within 1e-9, NaNs and column order included: tests/test_features.py)
    keys = list(group_by)
    for col in ("cpu_usage", "memory_usage"):
        if keys:
            prev = out.groupby(keys, sort=False)[col].shift(1)
            grouped = prev.groupby([out[k] for k in keys], sort=False)
            roll = grouped.rolling(RESOURCE_WINDOW, min_periods=1)

            def back(s: pd.Series) -> pd.Series:  # drop the group keys again, in the frame's own row order
                return s.reset_index(level=list(range(len(keys))), drop=True).loc[out.index]

            stats = {"var": back(roll.var()), "ema": back(grouped.ewm(span=5).mean()), "min": back(roll.min()),
                     "max": back(roll.max()), "ma": back(roll.mean()), "std": back(roll.std())}
        else:
            prev = out[col].shift(1)
            roll = prev.rolling(RESOURCE_WINDOW, min_periods=1)
            stats = {"var": roll.var(), "ema": prev.ewm(span=5).mean(), "min": roll.min(), "max": roll.max(),
                     "ma": roll.mean(), "std": roll.std()}
        out[f"{col}_var"] = stats["var"]
        out[f"{col}_ema"] = stats["ema"]
        out[f"{col}_min"] = stats["min"]
        out[f"{col}_max"] = stats["max"]
        out[f"{col}_lag1"] = prev
        out[f"_{col}_ma"] = stats["ma"]
        out[f"_{col}_std"] = stats["std"]
    return out


def resource_labels(feats: pd.DataFrame) -> pd.DataFrame:
    """The legacy label definition: usage above its own recent mean + 1.5 std."""
    lab = pd.DataFrame(index=feats.index)
    for m in ("cpu", "memory"):
        lab[f"{m}_anomaly"] = (
            feats[f"{m}_usage"] > feats[f"_{m}_usage_ma"] + 1.5 * feats[f"_{m}_usage_std"]
        ).astype(int)
    return lab


# ------------------------------------------------- host behaviour (per minute)
HOST_FEATURES: tuple[str, ...] = (
    "n_flows", "n_dst_ips", "n_dst_ports", "n_src_ports", "top_dport_share", "wellknown_share",
)


def request_mask(df: pd.DataFrame) -> pd.Series:
    """True for flows in the request direction. A server's reply carries the
    client's temporary port as its "destination port": low port -> temporary
    port, or well-known port -> any higher port. Shared by the attack rules and
    the host model (measured: replies made busy SSH/MySQL servers look like
    scanners)."""
    sp = pd.to_numeric(df[FLOW_COLUMNS["src_port"]], errors="coerce").fillna(-1)
    dp = pd.to_numeric(df[FLOW_COLUMNS["dst_port"]], errors="coerce").fillna(-1)
    reply = ((sp < 1024) & (sp >= 0) & (dp >= 1024)) | ((dp >= 32768) & (sp < dp))
    return ~reply


def host_minute_features(df: pd.DataFrame, minute_col: str = "_minute") -> pd.DataFrame:
    """One row per (minute, source host) from request-direction flows. Count
    based only (no bytes), so it works on Packetbeat captures and on Hubble."""
    c = FLOW_COLUMNS
    d = df[request_mask(df)].copy()
    if d.empty:
        return pd.DataFrame(columns=[minute_col, c["src_ip"], *HOST_FEATURES])
    d["_dp"] = pd.to_numeric(d[c["dst_port"]], errors="coerce").fillna(-1).astype(int)
    keys = [minute_col, c["src_ip"]]
    g = d.groupby(keys)
    out = g.agg(n_flows=("_dp", "size"), n_dst_ips=(c["dst_ip"], "nunique"),
                n_dst_ports=("_dp", "nunique"), n_src_ports=(c["src_port"], "nunique"))
    top = d.groupby(keys + ["_dp"]).size().groupby(level=[0, 1]).max()
    out["top_dport_share"] = top / out["n_flows"]
    out["wellknown_share"] = d.assign(_wk=(d["_dp"] >= 0) & (d["_dp"] < 1024)).groupby(keys)["_wk"].mean()
    return out.reset_index()
