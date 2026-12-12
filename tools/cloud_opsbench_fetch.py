"""Download a fixed slice of Cloud-OpsBench (MIT licence, huggingface.co/datasets/LLM4Ops/Cloud-OpsBench).

Only the case list and, per chosen case, the data files are fetched (no source code folders):
  metadata.json, raw_data/k8s_states.json, raw_data/logs.json, raw_data/alert.json, tool_cache.json
The slice: cases of one system (OnlineBoutique by default, or TrainTicket), PER_CATEGORY per fault category, chosen with a fixed seed (reproducible).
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
FILES = ("metadata.json", "raw_data/k8s_states.json", "raw_data/logs.json", "raw_data/alert.json", "tool_cache.json",
         "raw_data/metrics.csv")  # metrics.csv: only some cases have it (CPU and latency series)


def get(path: str) -> bytes:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": "kavach-eval"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 + attempt * 3)
    return b""


def fetch_code(slices) -> int:
    """The source-code folder (code/) of every code-defect case in the given slices (about 0.15 MB each)."""
    total = 0
    for name in slices:
        for base in json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))["cases"]:
            if "/codedefect/" not in base:
                continue
            req = urllib.request.Request(f"https://huggingface.co/api/datasets/LLM4Ops/Cloud-OpsBench/tree/main/{base}/code?recursive=true",
                                         headers={"User-Agent": "kavach-eval"})
            with urllib.request.urlopen(req, timeout=120) as r:
                files = [x["path"] for x in json.loads(r.read()) if x.get("type") == "file"]
            for path in files:
                dest = OUT / path
                if dest.exists():
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                data = get(path)
                dest.write_bytes(data)
                total += len(data)
            print(f"{base}: {len(files)} files")
    print(f"code: {total / 2**20:.2f} MB")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-category", type=int, default=5)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--name", default="slice", help="slice file name: slice (development set) or slice_test")
    ap.add_argument("--exclude", default="", help="slice files whose cases must not be chosen (no overlap)")
    ap.add_argument("--system", default="boutique", help="boutique (OnlineBoutique) or trainticket (TrainTicket)")
    ap.add_argument("--code", default="", help="only fetch code/ of the code-defect cases of these slices, e.g. slice,slice_test")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if a.code:
        return fetch_code([x for x in a.code.split(",") if x])
    index_path = OUT / "index.jsonl"
    if not index_path.exists():
        index_path.write_bytes(get("index.jsonl"))
    rows = [json.loads(line) for line in index_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    by_cat = defaultdict(list)
    for r in rows:
        if str(r.get("system", "")).lower().replace("_", "") in ({"boutique", "onlineboutique"} if a.system == "boutique"
                                                                  else {a.system}):
            by_cat[r.get("category")].append(r)
    taken = set()
    for name in [x for x in a.exclude.split(",") if x]:
        taken |= set(json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))["cases"])
    for cat in by_cat:
        by_cat[cat] = [r for r in by_cat[cat] if str(r["metadata_path"]).rsplit("/", 1)[0] not in taken]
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
            except Exception as e:
                if not f.endswith("metrics.csv"):
                    print(f"  missing {base}/{f}: {str(e)[:80]}")
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            total += len(data)
        print(f"{r.get('category'):15} {r.get('case_id')!s:6} {r.get('fault_object')!s:28} {r.get('root_cause')}")
    (OUT / f"{a.name}.json").write_text(json.dumps({"seed": a.seed, "per_category": a.per_category, "excluded": a.exclude,
                                                "cases": [str(r["metadata_path"]).rsplit("/", 1)[0] for r in chosen]},
                                               indent=1), encoding="utf-8")
    print(f"{len(chosen)} cases, {total / 2**20:.1f} MB in {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
