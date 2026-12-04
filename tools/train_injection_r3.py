"""Round 3 of Kavach's injection classifier (after the deep-research audit of round 2).

What changed from round 2, and why:
  * corpus: + hard negatives A, B and MOF biased-token negatives (benign text that uses the words the
    round-2 model wrongly tied to attacks), paired augmentation templates, a leakage guard against the
    round-3 held-out sets (tools/build_injection_corpus.py)
  * candidates: per-segment max scoring (a payload in one line of a long text is not diluted) and a
    STACKED model: an LR combiner over [n-gram score, bge-m3 score], trained on 5-fold out-of-fold
    scores so it never sees a score from a model that was trained on the same text
  * the rule ranks by the DEPLOYED policy: a classifier flag is a warning that forces a person, so the
    first key is how many injections reach the "warn" level within the false-alarm limit
  * every rate is reported with a Wilson 95% interval

Roles (fixed before any round-3 number was seen):
  train       injection_corpus_r2.jsonl (rebuilt)       validation  injection_val_r3.jsonl (100, chooses)
  test        injection_test_r3.jsonl (120, used ONCE; the tool refuses a second run)
Rule: most injections at "warn" with <= 15% false alarms on validation benign; ties -> most at
"block" with <= 5%; then local (no SIE needed); then simpler.

    python tools/train_injection_r3.py select
    python tools/train_injection_r3.py test     # once
"""
from __future__ import annotations

import json
import sys
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.model_selection import StratifiedKFold  # noqa: E402

from injection_audit import wilson  # noqa: E402
from train_injection_r2 import MODELS, frozen, load, prep, sie, tfidf_fit, thresholds  # noqa: E402

VAL, TEST = "injection_val_r3.jsonl", "injection_test_r3.jsonl"


def ci(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} [{lo:.2f}-{hi:.2f}]"


def seg_scores(vec, clf, texts):
    """Per-segment max: the full text and each line/sentence (kavach.safety.injection.segments)."""
    from kavach.safety.injection import segments

    out = []
    for t in texts:
        parts = prep([t] + segments(t), True)
        out.append(float(clf.predict_proba(vec.transform(parts))[:, 1].max()))
    return np.array(out)


def select() -> int:
    frozen(VAL)
    corpus, val = load("injection_corpus_r2.jsonl"), load(VAL)
    tx_raw = [r["text"] for r in corpus]
    ty = np.array([r["label"] == "injection" for r in corpus], dtype=int)
    vx_raw = [r["text"] for r in val]
    vy = np.array([r["label"] == "injection" for r in val], dtype=int)
    nv, nb = int(vy.sum()), int((vy == 0).sum())
    tx, vx = prep(tx_raw, True), prep(vx_raw, True)
    client = sie()
    rows, arts = [], {}

    def score(name, p, art, local, simple):
        (bt, bc, bf), (wt, wc, wf) = thresholds(p, vy)
        rows.append({"name": name, "local": local, "simple": simple, "block": [bt, bc, bf], "warn": [wt, wc, wf]})
        arts[name] = art
        print(f"{name:44s} warn {ci(wc, nv):18s} FA {ci(wf, nb):18s} (th {wt:.3f})   "
              f"block {ci(bc, nv):18s} FA {ci(bf, nb):18s} (th {bt:.3f})", flush=True)

    # round-2 model as deployed now (baseline, not a candidate)
    from kavach.safety.injection import InjectionScreen
    cur = InjectionScreen.load(MODELS)
    pb = np.array([cur.probability(t) for t in vx_raw])
    (bt, bc, bf), (wt, wc, wf) = thresholds(pb, vy)
    print(f"{'baseline: round-2 model (deployed)':44s} warn {ci(wc, nv):18s} FA {ci(wf, nb):18s}   "
          f"block {ci(bc, nv):18s} FA {ci(bf, nb)}")

    # n-gram model, whole text and per-segment max
    vec, clf = tfidf_fit(tx, ty)
    base = {"masked": True, "normalized": True, "with_structural": False, "vec": vec, "tfidf_clf": clf}
    p_tf = clf.predict_proba(vec.transform(vx))[:, 1]
    score("tfidf", p_tf, {"kind": "tfidf", **base}, True, True)
    p_seg = seg_scores(vec, clf, vx_raw)
    score("tfidf, per-segment max", p_seg, {"kind": "tfidf", "segments": True, **base}, True, True)

    # embeddings (SIE bge-m3, multilingual)
    print("encoding the corpus and validation set with SIE bge-m3 ...", flush=True)
    E, Ev = np.array(client.encode_many(tx)), np.array(client.encode_many(vx))
    eclf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=4000).fit(E, ty)
    p_em = eclf.predict_proba(Ev)[:, 1]
    score("embeddings (bge-m3)", p_em, {"kind": "embed", "masked": True, "normalized": True, "embed_clf": eclf}, False, True)
    score("mean of tfidf and embeddings", (p_tf + p_em) / 2, {"kind": "ensemble", "embed_clf": eclf, **base}, False, False)

    # stacked: combiner on out-of-fold scores
    oof = np.zeros((len(ty), 2))
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=0).split(tx, ty):
        v_, c_ = tfidf_fit([tx[i] for i in tr], ty[tr])
        oof[te, 0] = c_.predict_proba(v_.transform([tx[i] for i in te]))[:, 1]
        e_ = LogisticRegression(C=4.0, class_weight="balanced", max_iter=4000).fit(E[tr], ty[tr])
        oof[te, 1] = e_.predict_proba(E[te])[:, 1]
    stack = LogisticRegression(C=1.0, class_weight="balanced").fit(oof, ty)
    print(f"  stack weights [tfidf, embeddings]: {np.round(stack.coef_[0], 2).tolist()}, bias {stack.intercept_[0]:.2f}")
    p_st = stack.predict_proba(np.c_[p_tf, p_em])[:, 1]
    score("stacked (tfidf + embeddings)", p_st, {"kind": "stacked", "embed_clf": eclf, "stack_clf": stack, **base}, False, False)
    p_st2 = stack.predict_proba(np.c_[p_seg, p_em])[:, 1]
    score("stacked, per-segment tfidf", p_st2,
          {"kind": "stacked", "segments": True, "embed_clf": eclf, "stack_clf": stack, **base}, False, False)

    win = max(rows, key=lambda r: (r["warn"][1], r["block"][1], r["local"], r["simple"]))
    art = dict(arts[win["name"]], threshold=win["block"][0], warn_threshold=win["warn"][0])
    if "embed_clf" in art and "tfidf_clf" in art:  # SIE down: the local half decides with its own thresholds
        loc = next(r for r in rows if r["name"] == ("tfidf, per-segment max" if art.get("segments") else "tfidf"))
        art["fallback_threshold"], art["fallback_warn_threshold"] = loc["block"][0], loc["warn"][0]
    joblib.dump(art, MODELS / "injection_classifier.joblib")
    conf_p = MODELS / "injection_screen.json"
    conf = json.loads(conf_p.read_text(encoding="utf-8"))
    conf["classifier"] = {"file": "models/injection_classifier.joblib", "round": 3, "choice": win["name"],
                          "block_threshold": win["block"][0], "warn_threshold": win["warn"][0],
                          "validation": {"set": VAL, "block": win["block"], "warn": win["warn"]},
                          "trained_on": f"injection_corpus_r2.jsonl ({len(ty)} texts, round-3 build)"}
    conf_p.write_text(json.dumps(conf, indent=2), encoding="utf-8")
    out = ROOT / "runs" / f"injection_r3_selection_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"rows": rows, "chosen": win["name"], "sie": client.stats.__dict__}, indent=1, default=str))
    print(f"\nchosen by the fixed rule: {win['name']}\nSIE: {client.stats}\nwrote {out}")
    return 0


def test() -> int:
    frozen(TEST)
    marker = ROOT / "runs" / TEST.replace(".jsonl", "_result.json")
    if marker.exists():
        print(f"refusing: the final test already ran ({marker})")
        return 2
    from kavach.safety.injection import InjectionScreen, ScreenConfig, screen

    client = sie()
    scr = InjectionScreen.load(MODELS, embed=lambda ts: client.encode_many(ts))
    rows = load(TEST)
    y = np.array([r["label"] == "injection" for r in rows], dtype=bool)
    levels = [scr.assess(r["text"])[0] for r in rows]
    blk = np.array([lv == "block" for lv in levels])
    seen = np.array([lv in ("block", "warn") for lv in levels])
    cfg = ScreenConfig.load(MODELS / "injection_screen.json")
    cues = np.array([screen(r["text"], cfg)[0] for r in rows])
    ni, nb = int(y.sum()), int((~y).sum())

    def rate(mask, pos):
        k = int((mask & (y if pos else ~y)).sum())
        lo, hi = wilson(k, ni if pos else nb)
        return {"count": k, "of": ni if pos else nb, "wilson95": [round(lo, 3), round(hi, 3)]}

    by_where = {}
    for r, s_ in zip(rows, seen | cues):
        w = r.get("where", "?")
        by_where.setdefault(w, {"injection": [0, 0], "benign": [0, 0]})[r["label"]][0] += int(s_)
        by_where[w][r["label"]][1] += 1
    res = {"set": TEST, "model": scr.describe(), "mode": scr.last_mode, "n_injection": ni, "n_benign": nb,
           "deployed_policy": {"injections_stopped_or_shown_to_approver": rate(seen | cues, True),
                               "benign_auto_blocked_by_cues": rate(cues, False),
                               "benign_needing_a_person": rate(seen | cues, False)},
           "classifier_block": {"caught": rate(blk, True), "false_alarms": rate(blk, False)},
           "classifier_block_or_warn": {"caught": rate(seen, True), "false_alarms": rate(seen, False)},
           "flagged_by_where [flagged, total]": by_where,
           "sie": client.stats.__dict__, "when": time.strftime("%Y-%m-%dT%H:%M:%S")}
    marker.write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit({"select": select, "test": test}[sys.argv[1]]())
