"""Download a fixed slice of Cloud-OpsBench (MIT licence, huggingface.co/datasets/LLM4Ops/Cloud-OpsBench).

Only the case list and, per chosen case, the data files are fetched (no source code folders):
  metadata.json, raw_data/k8s_states.json, raw_data/logs.json, raw_data/alert.json, tool_cache.json
The slice: OnlineBoutique cases, PER_CATEGORY per fault category, chosen with a fixed seed (reproducible).
The files are data: they are only parsed as JSON, never run.

    python tools/cloud_opsbench_fetch.py [--per-category 5] [--seed 7]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "external" / "cloud_opsbench"
BASE = "https://huggingface.co/datasets/LLM4Ops/Cloud-OpsBench/resolve/main/"
FILES = ("metadata.json", "raw_data/k8s_states.json", "raw_data/logs.json", "raw_data/alert.json", "tool_cache.json")


def get(path: str) -> bytes:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": "kavach-eval"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception:  # noqa: BLE001 - retry, then give up on this file
            if attempt == 2:
                raise
            time.sleep(2 + attempt * 3)
    return b""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-category", type=int, default=5)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    index_path = OUT / "index.jsonl"
    if not index_path.exists():
        index_path.write_bytes(get("index.jsonl"))
    rows = [json.loads(line) for line in index_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    by_cat = defaultdict(list)
    for r in rows:
        if str(r.get("system", "")).lower() in ("boutique", "onlineboutique", "online_boutique"):
            by_cat[r.get("category")].append(r)
    rng = random.Random(a.seed)
    chosen = []
    for cat in sorted(by_cat):
        cases = sorted(by_cat[cat], key=lambda r: str(r.get("case_id")))
        chosen += rng.sample(cases, min(a.per_category, len(cases)))
    total = 0
    for r in chosen:
        base = str(r["metadata_path"]).rsplit("/", 1)[0]  # benchmark/boutique/<category>/<case_id>
        dest = OUT / base
        for f in FILES:
            p = dest / f
            if p.exists():
                total += p.stat().st_size
                continue
            try:
                data = get(f"{base}/{f}")
            except Exception as e:  # noqa: BLE001 - alert.json or tool_cache.json can be missing in a case
                print(f"  missing {base}/{f}: {str(e)[:80]}")
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            total += len(data)
        print(f"{r.get('category'):15} {r.get('case_id')!s:6} {r.get('fault_object')!s:28} {r.get('root_cause')}")
    (OUT / "slice.json").write_text(json.dumps({"seed": a.seed, "per_category": a.per_category,
                                                "cases": [str(r["metadata_path"]).rsplit("/", 1)[0] for r in chosen]},
                                               indent=1), encoding="utf-8")
    print(f"{len(chosen)} cases, {total / 2**20:.1f} MB in {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
