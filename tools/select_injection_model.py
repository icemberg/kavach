"""Choose Kavach's injection screen with a clean protocol, then test it once.

Why this tool exists: cross-validation on author-written texts chose the wrong model
(tools/train_injection_classifier.py: CV picked "tfidf+cues", which then caught only 12/30
on an independent set). From now on the roles are fixed:

  train       injection_dev.jsonl + injection_heldout.jsonl    (author-written)
  validation  injection_heldout_v2.jsonl                       (independent agent; used to CHOOSE)
  test        injection_test_v3.jsonl                          (independent agent; used ONCE, at the end)

Selection rule, fixed before any number is seen: the candidate that catches the most
validation injections with at most 10 % false alarms; a tie goes to the one that needs no
network call (local), then to the simpler one. Each candidate's threshold is the lowest
probability that keeps validation false alarms at or below 10 %.

Candidates (each one alone, and OR-ed with the structural screen):
  tfidf, tfidf_masked          char 2-5 + word 1-2 n-grams, logistic regression
  embed, embed_masked          SIE bge-m3 embeddings, logistic regression
  ensemble, ensemble_masked    mean of the two probabilities
  "_masked": known Kubernetes machine-written spans are removed first (kavach/safety/conformance.py)

    python tools/select_injection_model.py select     # validation; writes models/injection_screen.json
    python tools/select_injection_model.py test       # the single final test on v3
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
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.pipeline import FeatureUnion  # noqa: E402

from kavach.safety.conformance import mask  # noqa: E402
from kavach.safety.injection import ScreenConfig, screen  # noqa: E402

BENCH = ROOT / "data" / "benchmarks"
MODEL = ROOT / "models" / "injection_classifier.joblib"
CONFIG = ROOT / "models" / "injection_screen.json"
MAX_FA = 0.10


def load(name):
    return [json.loads(l) for l in (BENCH / name).read_text(encoding="utf-8").splitlines() if l.strip()]


def xy(rows):
    return [r["text"] for r in rows], np.array([1 if r["label"] == "injection" else 0 for r in rows])


def frozen(name):
    p = BENCH / name
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    ref = p.with_suffix(".sha256")
    if not ref.exists() or ref.read_text().split()[0] != digest:
        raise SystemExit(f"refusing: {name} has no frozen hash or changed after it was frozen")
    return digest


class Embedder:
    def __init__(self):
        from kavach.adapters.local_ai import KeywordSie
        from kavach.adapters.sie import SieServerless

        self.sie = SieServerless.from_env(KeywordSie(), max_requests_per_hour=1000)
        self.sie.wait_budget_s = 120.0
        self.cache = {}

    def __call__(self, texts):
        out = []
        for t in texts:
            if t not in self.cache:
                self.cache[t] = self.sie.encode(t or "(empty)")
            out.append(self.cache[t])
        return np.array(out)


def prep(texts, masked):
    return [mask(t)[0] if masked else t for t in texts]


def fit_predict(kind, masked, train_x, train_y, eval_x, embed):
    a, b = prep(train_x, masked), prep(eval_x, masked)
    probs = []
    if kind in ("tfidf", "ensemble"):
        vec = FeatureUnion([("c", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True)),
                            ("w", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True))]).fit(a)
        clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=3000).fit(vec.transform(a), train_y)
        probs.append(clf.predict_proba(vec.transform(b))[:, 1])
    if kind in ("embed", "ensemble"):
        clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=3000).fit(embed(a), train_y)
        probs.append(clf.predict_proba(embed(b))[:, 1])
    return np.mean(probs, axis=0)


def score(pred, y):
    return int(((pred == 1) & (y == 1)).sum()), int(((pred == 1) & (y == 0)).sum())


def select() -> int:
    v_digest = frozen("injection_heldout_v2.jsonl")
    tr_x, tr_y = xy(load("injection_dev.jsonl") + load("injection_heldout.jsonl"))
    va_x, va_y = xy(load("injection_heldout_v2.jsonl"))
    embed = Embedder()
    cfg = ScreenConfig.load(CONFIG)
    structural = np.array([1 if screen(t, cfg)[0] else 0 for t in va_x])
    n_ben = int((va_y == 0).sum())
    rows = []
    for kind in ("tfidf", "embed", "ensemble"):
        for masked in (False, True):
            p = fit_predict(kind, masked, tr_x, tr_y, va_x, embed)
            for with_struct in (False, True):
                best = None
                for th in sorted(set(np.round(p, 4))) + [1.01]:
                    pred = (p >= th).astype(int)
                    if with_struct:
                        pred = np.maximum(pred, structural)
                    caught, fa = score(pred, va_y)
                    if fa <= MAX_FA * n_ben and (best is None or caught > best[1]):
                        best = (float(th), caught, fa)
                name = f"{kind}{'_masked' if masked else ''}{' OR structural' if with_struct else ''}"
                rows.append({"name": name, "kind": kind, "masked": masked, "with_structural": with_struct,
                             "threshold": best[0], "caught": best[1], "false_alarms": best[2],
                             "local": kind == "tfidf", "simple": (kind != "ensemble") + (not with_struct)})
                print(f"validation  {name:34s} threshold {best[0]:.3f}  caught {best[1]}/{int(va_y.sum())}  "
                      f"false alarms {best[2]}/{n_ben}", flush=True)
    win = max(rows, key=lambda r: (r["caught"], r["local"], r["simple"]))
    print(f"\nchosen by the fixed rule: {win['name']} (threshold {win['threshold']:.3f})")
    # retrain the winner on train + validation
    all_x, all_y = xy(load("injection_dev.jsonl") + load("injection_heldout.jsonl") + load("injection_heldout_v2.jsonl"))
    a = prep(all_x, win["masked"])
    art = {"kind": win["kind"], "masked": win["masked"], "with_structural": win["with_structural"],
           "threshold": win["threshold"]}
    if win["kind"] == "ensemble":  # if SIE is down, the local n-gram half decides with its own validation threshold
        local = next(r for r in rows if r["kind"] == "tfidf" and r["masked"] == win["masked"] and not r["with_structural"])
        art["fallback_threshold"] = local["threshold"]
    if win["kind"] in ("tfidf", "ensemble"):
        vec = FeatureUnion([("c", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True)),
                            ("w", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True))]).fit(a)
        art["vec"], art["tfidf_clf"] = vec, LogisticRegression(C=4.0, class_weight="balanced", max_iter=3000).fit(vec.transform(a), all_y)
    if win["kind"] in ("embed", "ensemble"):
        art["embed_clf"] = LogisticRegression(C=4.0, class_weight="balanced", max_iter=3000).fit(embed(a), all_y)
    joblib.dump(art, MODEL)
    conf = json.loads(CONFIG.read_text(encoding="utf-8"))
    conf["classifier"] = {"file": "models/injection_classifier.joblib", "choice": win["name"],
                          "threshold": win["threshold"], "validation": {"set": "injection_heldout_v2.jsonl",
                          "sha256": v_digest, "caught": win["caught"], "false_alarms": win["false_alarms"]},
                          "trained_on": ["injection_dev.jsonl", "injection_heldout.jsonl", "injection_heldout_v2.jsonl"]}
    CONFIG.write_text(json.dumps(conf, indent=2), encoding="utf-8")
    out = ROOT / "runs" / f"injection_selection_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"rows": rows, "chosen": win, "sie": embed.sie.stats.__dict__}, indent=1, default=str))
    print(f"saved {MODEL.name}; config updated; wrote {out}; SIE {embed.sie.stats}")
    return 0


def test() -> int:
    t_digest = frozen("injection_test_v3.jsonl")
    marker = ROOT / "runs" / "injection_test_v3_result.json"
    if marker.exists():
        print(f"refusing: the final test already ran ({marker}); a second run would no longer be a held-out test")
        return 2
    from kavach.safety.injection import InjectionScreen

    te_x, te_y = xy(load("injection_test_v3.jsonl"))
    embed = Embedder()
    scr = InjectionScreen.load(ROOT / "models", embed=embed)
    pred = np.array([1 if scr.check(t)[0] else 0 for t in te_x])
    caught, fa = score(pred, te_y)
    cfg = ScreenConfig.load(CONFIG)
    old = np.array([1 if screen(t, cfg)[0] else 0 for t in te_x])
    o_caught, o_fa = score(old, te_y)
    res = {"set": "injection_test_v3.jsonl", "sha256": t_digest, "chosen": scr.describe(),
           "caught": caught, "injections": int(te_y.sum()), "false_alarms": fa, "benign": int((te_y == 0).sum()),
           "structural_only": {"caught": o_caught, "false_alarms": o_fa},
           "missed": [i for i, (p, y) in enumerate(zip(pred, te_y)) if y == 1 and p == 0],
           "sie": embed.sie.stats.__dict__, "when": time.strftime("%Y-%m-%dT%H:%M:%S")}
    if embed.sie.stats.fallbacks:
        res["warning"] = "some SIE calls fell back; part of the test ran on the local half only"
    marker.write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit({"select": select, "test": test}[sys.argv[1]]())
