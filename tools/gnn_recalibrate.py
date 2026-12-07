"""Does the traffic GNN+LSTM work if its threshold is set from THIS cluster's normal minutes?

Its weights are kept (bytes barely matter to it: tools/network_models_check.py); its threshold (0.0022) was set on the
AssureMOSS Feb-2022 score scale, and live it sits right at that threshold on normal traffic. Here the threshold is the
score that flags 0.5 % of the capture's own normal warm-up minutes (no labels), with byte counts at 0 as Hubble gives
them. Per minute: attack minutes caught, normal minutes flagged.

    python tools/gnn_recalibrate.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import network_models_check as N  # noqa: E402

C = N.C
CAPS = {  # file, warm-up start, test start, test end (the same windows as the bake-off)
    "feb22": ("elastic_february2022_data.csv", None, "2022-02-25T13:14:00", None),
    "may22": ("elastic_may2022_data.csv", "2022-05-04T09:00:00", "2022-05-04T15:50:00", "2022-05-04T17:20:00"),
}


def main() -> None:
    _ann, _rf, gnn = N.detectors()
    out = {}
    for cap, (f, warm_from, t0, t1) in CAPS.items():
        raw = N.load(f, warm_from, t1).assign(**{C["bytes"]: 0})  # Hubble gives no bytes
        s, y = N.gnn_scores(gnn, raw)
        seqs, wids, _ = N.F.graph_window_arrays(raw, gnn.history)
        minute = pd.to_datetime(np.array(wids) * 60, unit="s", utc=True)
        warm = (minute < pd.Timestamp(t0, tz="UTC")) & (y == 0)
        test = minute >= pd.Timestamp(t0, tz="UTC")
        site_thr = float(np.quantile(s[warm], 0.995))

        def rates(thr):
            flag = s[test] > thr
            yt = y[test]
            return {"attack minutes caught": f"{int((flag & (yt == 1)).sum())}/{int(yt.sum())}",
                    "normal minutes flagged": f"{int((flag & (yt == 0)).sum())}/{int((yt == 0).sum())}"}
        out[cap] = {"warm-up normal minutes": int(warm.sum()), "test minutes": int(test.sum()),
                    "test AUC": N.auc(y[test], s[test]),
                    "old threshold (AssureMOSS Feb-2022)": {"threshold": gnn._threshold, **rates(gnn._threshold)},
                    "site threshold (own normal minutes, 0.5 %)": {"threshold": round(site_thr, 6), **rates(site_thr)}}
        print(cap, json.dumps(out[cap], indent=1), flush=True)
    path = ROOT / "runs" / f"gnn_recalibrate_{time.strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("written", path)


if __name__ == "__main__":
    main()
