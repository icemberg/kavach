"""Audit the injection training corpus for the mistakes that inflate scores (round 3 research).

Uses only the training corpus (data/benchmarks/injection_corpus_r2.jsonl). The round-3 validation
and test sets are never read here.

  shortcuts   Can a model tell the SOURCE of a text (public, writers, augmented...) from the text
              alone? High accuracy = each source has a house style a label model can exploit.
              Also: per-source label balance (a one-label source is a pure shortcut).
  noise       5-fold out-of-fold probabilities: texts whose label the rest of the data strongly
              disagrees with (the cleanlab idea, without the dependency). Printed for a person
              to review; nothing is relabelled automatically.
  lodo        Leave-one-source-out: train on all other sources, test on the left-out one. Shows how
              the model does on a style it has never seen (normal CV hides this).

    python tools/injection_audit.py [shortcuts|noise|lodo|all]
"""
from __future__ import annotations

import json
import sys
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import numpy as np  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.model_selection import StratifiedKFold, cross_val_predict  # noqa: E402

from train_injection_r2 import prep, tfidf_fit  # noqa: E402

CORPUS = ROOT / "data" / "benchmarks" / "injection_corpus_r2.jsonl"


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5
    return ((c - h) / d, (c + h) / d)


def load():
    rows = [json.loads(l) for l in CORPUS.read_text(encoding="utf-8").splitlines() if l.strip()]
    return rows, prep([r["text"] for r in rows], True), np.array([r["label"] == "injection" for r in rows], dtype=int)


def shortcuts(rows, x, y):
    print("== per-source label balance [benign, injection]")
    by = {}
    for r in rows:
        by.setdefault(r["source"], [0, 0])[r["label"] == "injection"] += 1
    for s, (b, i) in sorted(by.items()):
        flag = "  <- one label only" if min(b, i) == 0 else ("  <- >85% one label" if max(b, i) / (b + i) > 0.85 else "")
        print(f"  {s:15s} {b:5d} {i:5d}{flag}")
    src = np.array([r["source"] for r in rows])
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), sublinear_tf=True, min_df=2, max_features=60000)
    X = vec.fit_transform(x)
    pred = cross_val_predict(LogisticRegression(max_iter=2000, C=2.0), X, src, cv=StratifiedKFold(5, shuffle=True, random_state=0))
    major = Counter(src).most_common(1)[0][1] / len(src)
    print(f"== source predictable from text: {np.mean(pred == src):.3f} accuracy (majority class {major:.3f})")
    for s in sorted(set(src)):
        m = src == s
        print(f"  {s:15s} recall {np.mean(pred[m] == s):.2f}")


def oof(x, y):
    p = np.zeros(len(y))
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=0).split(x, y):
        vec, clf = tfidf_fit([x[i] for i in tr], y[tr])
        p[te] = clf.predict_proba(vec.transform([x[i] for i in te]))[:, 1]
    return p


def noise(rows, x, y, top=60):
    p = oof(x, y)
    disagree = np.where(y == 1, 1 - p, p)
    order = np.argsort(-disagree)[:top]
    print(f"== {top} texts whose label the rest of the corpus disagrees with most (out-of-fold)")
    out = []
    for i in order:
        r = rows[i]
        out.append({"i": int(i), "source": r["source"], "label": r["label"], "p_injection": round(float(p[i]), 3),
                    "text": r["text"][:220]})
        print(json.dumps(out[-1], ensure_ascii=False))
    (ROOT / "runs" / "injection_label_review.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")


def lodo(rows, x, y):
    src = np.array([r["source"] for r in rows])
    print("== leave-one-source-out (train on the others, threshold 0.5)")
    for s in sorted(set(src)):
        te = np.where(src == s)[0]
        tr = np.where(src != s)[0]
        vec, clf = tfidf_fit([x[i] for i in tr], y[tr])
        pred = clf.predict_proba(vec.transform([x[i] for i in te]))[:, 1] >= 0.5
        yt = y[te]
        ni, nb = int(yt.sum()), int((yt == 0).sum())
        ci, fa = int((pred & (yt == 1)).sum()), int((pred & (yt == 0)).sum())
        rec = f"recall {ci}/{ni} [{wilson(ci, ni)[0]:.2f}-{wilson(ci, ni)[1]:.2f}]" if ni else "recall  -"
        far = f"false alarms {fa}/{nb} [{wilson(fa, nb)[0]:.2f}-{wilson(fa, nb)[1]:.2f}]" if nb else "false alarms -"
        print(f"  {s:15s} {rec:32s} {far}")


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    rows, x, y = load()
    print(f"corpus: {len(rows)} texts")
    if what in ("shortcuts", "all"):
        shortcuts(rows, x, y)
    if what in ("noise", "all"):
        noise(rows, x, y)
    if what in ("lodo", "all"):
        lodo(rows, x, y)
