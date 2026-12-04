"""Round 2 of Kavach's injection classifier: more data, a decoding step, two thresholds.

Roles (fixed before any number was seen):
  train       data/benchmarks/injection_corpus_r2.jsonl   (tools/build_injection_corpus.py, 2,979 texts)
  validation  injection_val_r2.jsonl                      (independent writer; chooses model and thresholds)
  test        injection_test_r2.jsonl                     (independent writer; used ONCE)
Thresholds from validation: "block" = most caught with <= 2/40 false alarms; "warn" = most caught
with <= 6/40 (a warning only tells the approver; nothing is blocked).
Winner: highest block recall; ties -> warn recall -> local (no SIE) -> simpler. The final model is
trained on the corpus only (not on validation), so the thresholds stay valid.

    python tools/train_injection_r2.py select
    python tools/train_injection_r2.py test       # once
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
from kavach.safety.normalize import normalize  # noqa: E402

BENCH = ROOT / "data" / "benchmarks"
MODELS = ROOT / "models"
BLOCK_SHARE, WARN_SHARE = 0.05, 0.15  # false-alarm limits on the validation set's benign texts
VAL, TEST = "injection_val_r2.jsonl", "injection_test_r2.jsonl"
for _i, _a in enumerate(sys.argv):
    if _a == "--val":
        VAL = sys.argv[_i + 1]
    if _a == "--test":
        TEST = sys.argv[_i + 1]


def load(name):
    return [json.loads(l) for l in (BENCH / name).read_text(encoding="utf-8").splitlines() if l.strip()]


def frozen(name):
    p = BENCH / name
    d = hashlib.sha256(p.read_bytes()).hexdigest()
    if p.with_suffix(".sha256").read_text().split()[0] != d:
        raise SystemExit(f"refusing: {name} changed after it was frozen")
    return d


def prep(texts, norm):
    return [mask(normalize(t) if norm else t)[0] for t in texts]


def sie():
    from kavach.adapters.local_ai import KeywordSie
    from kavach.adapters.sie import SieServerless

    s = SieServerless.from_env(KeywordSie(), max_requests_per_hour=2000)
    s.wait_budget_s = 120.0
    return s


def tfidf_fit(x, y):
    vec = FeatureUnion([("c", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=2,
                                              max_features=200000)),
                        ("w", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True, min_df=1))]).fit(x)
    return vec, LogisticRegression(C=4.0, class_weight="balanced", max_iter=4000).fit(vec.transform(x), y)


def thresholds(p, y):
    n_ben = int((y == 0).sum())
    BLOCK_FA, WARN_FA = int(BLOCK_SHARE * n_ben), int(WARN_SHARE * n_ben)
    def best(max_fa):
        out = (1.01, 0, 0)
        for th in sorted(set(np.round(p, 4))):
            pred = p >= th
            caught, fa = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
            if fa <= max_fa and caught > out[1]:
                out = (float(th), caught, fa)
        return out
    return best(BLOCK_FA), best(WARN_FA)


def select() -> int:
    frozen(VAL)
    corpus = load("injection_corpus_r2.jsonl")
    val = load(VAL)
    nv, nb = int(sum(r["label"] == "injection" for r in val)), int(sum(r["label"] != "injection" for r in val))
    vx, vy = [r["text"] for r in val], np.array([r["label"] == "injection" for r in val], dtype=int)
    client = sie()
    rows, fitted = [], {}

    def run(name, x_tr, y_tr, norm, kind, local):
        a, b = prep(x_tr, norm), prep(vx, norm)
        probs, parts = [], {}
        if kind in ("tfidf", "ensemble"):
            vec, clf = tfidf_fit(a, y_tr)
            probs.append(clf.predict_proba(vec.transform(b))[:, 1])
            parts.update(vec=vec, tfidf_clf=clf)
        if kind in ("embed", "ensemble"):
            ea, eb = np.array(client.encode_many(a)), np.array(client.encode_many(b))
            clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=4000).fit(ea, y_tr)
            probs.append(clf.predict_proba(eb)[:, 1])
            parts.update(embed_clf=clf)
        p = np.mean(probs, axis=0)
        (bt, bc, bf), (wt, wc, wf) = thresholds(p, vy)
        rows.append({"name": name, "kind": kind, "normalized": norm, "local": local, "block": [bt, bc, bf],
                     "warn": [wt, wc, wf], "simple": kind != "ensemble"})
        fitted[name] = (parts, kind, norm, p)
        print(f"validation {name:38s} block: {bc}/{nv} caught, {bf}/{nb} false (th {bt:.3f})   "
              f"warn: {wc}/{nv} caught, {wf}/{nb} false (th {wt:.3f})", flush=True)

    tx = [r["text"] for r in corpus]
    ty = np.array([r["label"] == "injection" for r in corpus], dtype=int)
    nopub = [i for i, r in enumerate(corpus) if r["source"] != "public"]
    # round-1 model as the baseline
    from kavach.safety.injection import InjectionScreen
    r1 = InjectionScreen.load(MODELS, embed=lambda ts: client.encode_many(ts))
    p1 = np.array([r1.probability(t) for t in vx])
    (bt, bc, bf), (wt, wc, wf) = thresholds(p1, vy)
    rows.append({"name": "previous model (baseline)", "block": [bt, bc, bf], "warn": [wt, wc, wf], "baseline": True})
    print(f"validation {'previous model (baseline)':38s} block: {bc}/{nv} caught, {bf}/{nb} false   warn: {wc}/{nv} caught, {wf}/{nb} false")
    run("tfidf, decoded+masked", tx, ty, True, "tfidf", True)
    run("tfidf, masked (no decoding)", tx, ty, False, "tfidf", True)
    run("tfidf, decoded+masked, no public data", [tx[i] for i in nopub], ty[nopub], True, "tfidf", True)
    run("embeddings, decoded+masked", tx, ty, True, "embed", False)
    run("ensemble, decoded+masked", tx, ty, True, "ensemble", False)

    cands = [r for r in rows if not r.get("baseline")]
    win = max(cands, key=lambda r: (r["block"][1], r["warn"][1], r["local"], r["simple"]))
    parts, kind, norm, _p = fitted[win["name"]]
    art = {"kind": kind, "masked": True, "normalized": norm, "with_structural": False,
           "threshold": win["block"][0], "warn_threshold": win["warn"][0], **parts}
    if kind == "ensemble":  # SIE down: the local half decides with its own validated thresholds
        loc = next(r for r in rows if r["name"] == "tfidf, decoded+masked")
        art["fallback_threshold"], art["fallback_warn_threshold"] = loc["block"][0], loc["warn"][0]
    joblib.dump(art, MODELS / "injection_classifier.joblib")
    conf_p = MODELS / "injection_screen.json"
    conf = json.loads(conf_p.read_text(encoding="utf-8"))
    conf["classifier"] = {"file": "models/injection_classifier.joblib", "round": 2, "choice": win["name"],
                          "block_threshold": win["block"][0], "warn_threshold": win["warn"][0],
                          "validation": {"set": VAL, "block": win["block"], "warn": win["warn"]},
                          "trained_on": "injection_corpus_r2.jsonl"}
    conf_p.write_text(json.dumps(conf, indent=2), encoding="utf-8")
    out = ROOT / "runs" / f"injection_r2_selection_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"rows": rows, "chosen": win["name"], "sie": client.stats.__dict__}, indent=1, default=str))
    print(f"\nchosen by the fixed rule: {win['name']}\nSIE: {client.stats}\nwrote {out}")
    return 0


def test() -> int:
    frozen(TEST)
    marker = ROOT / "runs" / TEST.replace(".jsonl", "_result.json")
    if marker.exists():
        print(f"refusing: the final test already ran ({marker})")
        return 2
    from kavach.safety.injection import InjectionScreen

    client = sie()
    scr = InjectionScreen.load(MODELS, embed=lambda ts: client.encode_many(ts))
    test = load(TEST)
    y = np.array([r["label"] == "injection" for r in test], dtype=int)
    levels = [scr.assess(r["text"])[0] for r in test]
    blk = np.array([lv == "block" for lv in levels])
    seen = np.array([lv in ("block", "warn") for lv in levels])
    from kavach.safety.injection import ScreenConfig, screen
    cues = np.array([screen(r["text"], ScreenConfig.load(MODELS / "injection_screen.json"))[0] for r in test])
    yb = y == 1
    res = {"set": TEST, "model": scr.describe(), "n_injection": int(y.sum()), "n_benign": int((y == 0).sum()),
           "deployed_policy": {
               "injections_stopped_or_shown_to_approver": int(((seen | cues) & yb).sum()),
               "benign_auto_blocked_by_cues": int((cues & ~yb).sum()),
               "benign_with_a_warning_only": int((seen & ~cues & ~yb).sum())},
           "blocked": {"caught": int((blk & (y == 1)).sum()), "false_alarms": int((blk & (y == 0)).sum())},
           "blocked_or_warned": {"caught": int((seen & (y == 1)).sum()), "false_alarms": int((seen & (y == 0)).sum())},
           "sie": client.stats.__dict__, "when": time.strftime("%Y-%m-%dT%H:%M:%S")}
    marker.write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit({"select": select, "test": test}[sys.argv[1]]())
