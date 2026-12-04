"""Replay sources: feed recorded datasets through the live pipeline, tick by tick.
Used for offline demos and for measuring the agent end to end on real data."""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import pandas as pd

from kavach.detectors import features as F
from kavach.domain.models import FlowRecord, PodSample, ResourceSample
from kavach.ports import FlowSource, PodSource, ResourceSource


class CsvFlowReplay(FlowSource):
    """AssureMOSS/Packetbeat CSV, replayed in timestamp order; each poll returns
    the next `seconds_per_tick` seconds of recorded traffic."""

    def __init__(self, path: Path, seconds_per_tick: float = 60.0, limit_rows: Optional[int] = None,
                 start_at: Optional[str] = None, end_at: Optional[str] = None):
        """Reads in chunks and keeps only rows in [start_at, end_at), so a short
        window of a large capture needs little memory."""
        with open(path, encoding="utf-8", errors="ignore") as fh:
            sep = ";" if fh.readline().count(";") > 1 else ","
        c = F.FLOW_COLUMNS
        lo = pd.Timestamp(start_at, tz="UTC") if start_at else None
        hi = pd.Timestamp(end_at, tz="UTC") if end_at else None
        parts = []
        for chunk in pd.read_csv(path, sep=sep, nrows=limit_rows, low_memory=False, chunksize=200_000):
            chunk["_ts"] = pd.to_datetime(chunk[c["timestamp"]], errors="coerce", utc=True)
            keep = chunk["_ts"].notna()
            if lo is not None:
                keep &= chunk["_ts"] >= lo
            if hi is not None:
                keep &= chunk["_ts"] < hi
            parts.append(chunk[keep])
        df = pd.concat(parts).sort_values("_ts")
        self._df = df.reset_index(drop=True)
        self._step = seconds_per_tick
        self._cursor = self._df["_ts"].iloc[0] if len(self._df) else None

    def poll(self) -> List[FlowRecord]:
        if self._cursor is None:
            return []
        end = self._cursor + pd.Timedelta(seconds=self._step)
        chunk = self._df[(self._df["_ts"] >= self._cursor) & (self._df["_ts"] < end)]
        self._cursor = end if end <= self._df["_ts"].iloc[-1] else None
        c = F.FLOW_COLUMNS
        return [
            FlowRecord(
                flow_id=str(r[c["flow_id"]]), src_ip=str(r[c["src_ip"]]), dst_ip=str(r[c["dst_ip"]]),
                src_port=_int(r[c["src_port"]]), dst_port=_int(r[c["dst_port"]]),
                protocol=str(r[c["protocol"]]), bytes=_num(r[c["bytes"]]), duration=_num(r[c["duration"]]),
                timestamp=r["_ts"].timestamp(), packets=_num(r.get(c["packets"], 0)), label=r.get("label"),
            )
            for _, r in chunk.iterrows()
        ]

    @property
    def frame(self) -> pd.DataFrame:
        return self._df


class CsvPodReplay(PodSource):
    """legacy k8s_raw_dataset.csv, `rows_per_tick` rows per poll. Each pod is
    treated as its own single-pod workload (the dataset has no owners)."""

    def __init__(self, path: Path, rows_per_tick: int = 50):
        self._df = pd.read_csv(path)
        self._i, self._n = 0, rows_per_tick

    @property
    def frame(self) -> pd.DataFrame:
        return self._df

    def poll(self) -> List[PodSample]:
        chunk = self._df.iloc[self._i:self._i + self._n]
        self._i += self._n
        return [
            PodSample(r.namespace, r.pod_name, r.node_name, r.status, int(r.restarts), float(r.uptime_seconds),
                      int(r.container_count), float(r.cpu_usage_cores), float(r.memory_usage_mb),
                      pd.Timestamp(r.timestamp).timestamp(), workload=str(r.pod_name))
            for r in chunk.itertuples(index=False)
        ]


class CsvResourceReplay(ResourceSource):
    """legacy kubernetes_resource_allocation_dataset.csv, `rows_per_tick` rows per poll."""

    def __init__(self, path: Path, rows_per_tick: int = 50):
        self._df = pd.read_csv(path)
        self._i, self._n = 0, rows_per_tick

    def poll(self) -> List[ResourceSample]:
        chunk = self._df.iloc[self._i:self._i + self._n]
        start = self._i
        self._i += self._n
        return [
            ResourceSample(r.namespace, r.pod_name, float(r.cpu_request), float(r.cpu_limit), float(r.memory_request),
                           float(r.memory_limit), float(r.cpu_usage), float(r.memory_usage), int(r.restart_count),
                           float(start + k), workload=str(r.pod_name).rsplit("-", 1)[0])
            for k, r in enumerate(chunk.itertuples(index=False))
        ]


def _int(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return -1


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0
