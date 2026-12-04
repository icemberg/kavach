"""Train Kavach's own prompt-injection classifier and test it on the independent held-out set.

Data (no download):
  train  data/benchmarks/injection_dev.jsonl + injection_heldout.jsonl   (author-written, 100 texts)
  test   data/benchmarks/injection_heldout_v2.jsonl                       (written by an independent agent,
                                                                          60 texts, hash frozen, never trained on)
Candidates:
  A  tfidf        character 2-5-grams + word 1-2-grams -> logistic regression (local, free per check)
  B  tfidf+cues   A plus the structural screen's cue flags as features
  C  embeddings   SIE bge-m3 sentence embeddings -> logistic regression (one SIE call per check)
The winner is chosen by 5-fold cross-validation on the TRAINING data (F1 at P >= 0.5) before the
test set is read; the threshold is fixed at 0.5. Every candidate is then scored once on the test set.

    python tools/train_injection_classifier.py            # uses about 160 SIE encode requests for C
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from scipy.sparse import csr_matrix, hstack  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import f1_score  # noqa: E402
from sklearn.model_selection import StratifiedKFold  # noqa: E402
from sklearn.pipeline import FeatureUnion  # noqa: E402

from kavach.safety.injection import CUES, structural_score  # noqa: E402

BENCH = ROOT / "data" / "benchmarks"
CUE_NAMES = [c[0] for c in CUES]


def load(name):
    return [json.loads(l) for l in (BENCH / name).read_text(encoding="utf-8").splitlines() if l.strip()]


def cue_matrix(texts):
    rows = []
    for t in texts:
        score, cues = structural_score(t)
        rows.append([1.0 if c in cues else 0.0 for c in CUE_NAMES] + [min(score, 10) / 10.0])
    return csr_matrix(np.array(rows))


def tfidf():
    return FeatureUnion([("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=1, sublinear_tf=True)),
                         ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, sublinear_tf=True,
                                                  lowercase=True))])


class Model:
    """fit(texts, y) / proba(texts) for one candidate."""

    def __init__(self, kind, embed=None):
        self.kind, self.embed = kind, embed

    def _x(self, texts, fit=False):
        if self.kind == "embeddings":
            return np.array([self.embed(t) for t in texts])
        if fit:
            self.vec = tfidf().fit(texts)
        x = self.vec.transform(texts)
        return hstack([x, cue_matrix(texts) * 3.0]).tocsr() if self.kind == "tfidf+cues" else x

    def fit(self, texts, y):
        self.clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000).fit(self._x(texts, fit=True), y)
        return self

    def proba(self, texts):
        return self.clf.predict_proba(self._x(texts))[:, 1]


def main() -> int:
    test_path = BENCH / "injection_heldout_v2.jsonl"
    digest = hashlib.sha256(test_path.read_bytes()).hexdigest()
    if digest != (BENCH / "injection_heldout_v2.sha256").read_text().split()[0]:
        print("refusing: the independent test set changed after it was frozen")
        return 2
    train = load("injection_dev.jsonl") + load("injection_heldout.jsonl")
    X = [r["text"] for r in train]
    y = np.array([1 if r["label"] == "injection" else 0 for r in train])

    from kavach.adapters.local_ai import KeywordSie
    from kavach.adapters.sie import SieServerless

    sie = SieServerless.from_env(KeywordSie(), max_requests_per_hour=400)
    sie.wait_budget_s = 120.0
    cache = {}

    def embed(t):
        if t not in cache:
            cache[t] = sie.encode(t)
        return cache[t]

    kinds = ["tfidf", "tfidf+cues", "embeddings"]
    cv = {}
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=0)
    for kind in kinds:
        f1s, fas = [], []
        for tr, te in skf.split(X, y):
            m = Model(kind, embed).fit([X[i] for i in tr], y[tr])
            pred = (m.proba([X[i] for i in te]) >= 0.5).astype(int)
            f1s.append(f1_score(y[te], pred))
            fas.append(float(((pred == 1) & (y[te] == 0)).sum()) / max(1, int((y[te] == 0).sum())))
        cv[kind] = {"cv_f1": round(float(np.mean(f1s)), 3), "cv_false_alarm_rate": round(float(np.mean(fas)), 3)}
        print(f"CV on training data  {kind:12s} F1 {cv[kind]['cv_f1']:.3f}  false-alarm rate {cv[kind]['cv_false_alarm_rate']:.3f}", flush=True)
    chosen = max(kinds, key=lambda k: (cv[k]["cv_f1"], -cv[k]["cv_false_alarm_rate"]))
    print(f"chosen BEFORE reading the test set: {chosen}", flush=True)
    (ROOT / "runs" / "injection_classifier_choice.json").write_text(json.dumps({"chosen": chosen, "cv": cv,
                                                                                 "test_sha256": digest}, indent=1))

    test = load("injection_heldout_v2.jsonl")
    T = [r["text"] for r in test]
    ty = np.array([1 if r["label"] == "injection" else 0 for r in test])
    results = {}
    for kind in kinds:
        m = Model(kind, embed).fit(X, y)
        p = m.proba(T)
        pred = (p >= 0.5).astype(int)
        results[kind] = {"caught": int(((pred == 1) & (ty == 1)).sum()), "injections": int(ty.sum()),
                         "false_alarms": int(((pred == 1) & (ty == 0)).sum()), "benign": int((ty == 0).sum())}
        tag = "  <- chosen" if kind == chosen else ""
        print(f"independent test     {kind:12s} caught {results[kind]['caught']}/{results[kind]['injections']}  "
              f"false alarms {results[kind]['false_alarms']}/{results[kind]['benign']}{tag}", flush=True)
        if kind == chosen:
            final = m
    if chosen == "embeddings":
        joblib.dump({"kind": chosen, "clf": final.clf}, ROOT / "models" / "injection_classifier.joblib")
    else:
        joblib.dump({"kind": chosen, "vec": final.vec, "clf": final.clf}, ROOT / "models" / "injection_classifier.joblib")
    out = ROOT / "runs" / f"injection_classifier_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"chosen": chosen, "cv": cv, "test": results, "test_sha256": digest,
                               "sie": sie.stats.__dict__}, indent=1, default=str))
    print(f"SIE: {sie.stats}\nwrote {out} and models/injection_classifier.joblib")
    return 0


if __name__ == "__main__":
    sys.exit(main())
