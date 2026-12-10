"""resource_features: the grouped version must equal the original per-group loop (the models were trained on it)."""
import numpy as np
import pandas as pd

from kavach.detectors import features as F

COLS = ("cpu_usage", "cpu_limit", "memory_usage", "memory_limit", "restart_count", "cpu_request", "memory_request")


def reference(df: pd.DataFrame, group_by=()) -> pd.DataFrame:
    """The code before 2026-12-11: one copy and one rolling window per group."""
    out = df.copy()
    for c in COLS:
        out[c] = pd.to_numeric(out[c], errors="coerce")
    out["cpu_utilization"] = out["cpu_usage"] / out["cpu_limit"]
    out["memory_utilization"] = out["memory_usage"] / out["memory_limit"]
    out["cpu_request_diff"] = out["cpu_usage"] - out["cpu_request"]
    out["memory_request_diff"] = out["memory_usage"] - out["memory_request"]
    out["cpu_request_ratio"] = out["cpu_request"] / out["cpu_limit"]
    out["cpu_mem_interaction"] = out["cpu_usage"] * out["memory_usage"]
    groups = [g for _, g in out.groupby(list(group_by), sort=False)] if group_by else [out]
    parts = []
    for g in groups:
        g = g.copy()
        for col in ("cpu_usage", "memory_usage"):
            prev = g[col].shift(1)
            roll = prev.rolling(F.RESOURCE_WINDOW, min_periods=1)
            g[f"{col}_var"] = roll.var()
            g[f"{col}_ema"] = prev.ewm(span=5).mean()
            g[f"{col}_min"] = roll.min()
            g[f"{col}_max"] = roll.max()
            g[f"{col}_lag1"] = prev
            g[f"_{col}_ma"] = roll.mean()
            g[f"_{col}_std"] = roll.std()
        parts.append(g)
    return pd.concat(parts).loc[out.index]


def frame(n=1500, seed=3) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({"pod": rng.choice([f"p{i}" for i in range(25)], n), "namespace": rng.choice(["a", "b"], n)})
    for c in COLS:
        v = rng.random(n) * 100
        v[rng.random(n) < 0.05] = np.nan  # missing samples
        df[c] = v
    df.index = rng.permutation(n) + 500  # rows not in order, index not 0..n
    return df


def test_grouped_features_equal_the_per_group_loop():
    df = frame()
    for group_by in [(), ("pod",), ("namespace", "pod")]:
        got, want = F.resource_features(df, group_by), reference(df, group_by)
        assert list(got.columns) == list(want.columns)
        pd.testing.assert_frame_equal(got, want, check_exact=False, rtol=1e-9, atol=1e-12)


def test_single_row_groups():
    df = frame(n=30, seed=5)
    df["pod"] = [f"solo{i}" for i in range(len(df))]  # every pod seen once: no history at all
    pd.testing.assert_frame_equal(F.resource_features(df, ("pod",)), reference(df, ("pod",)), check_exact=False,
                                  rtol=1e-9, atol=1e-12)
