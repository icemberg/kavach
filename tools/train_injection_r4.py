"""Round 4 of Kavach's injection classifier: real documents, a dedicated injection model, stacking.

What changed from round 3, and why:
  * corpus: + 638 REAL documents that describe or quote attacks (NVD CVE descriptions of LLM/agent
    vulnerabilities; PIDS-Bench: only real hard negatives transfer) + the used round-3 sets
  * a dedicated, pretrained injection model as an extra score: PIGuard (ACL 2025, MIT; built to cut
    false alarms on trigger words), run locally in fp32 (int8 broke it, measured)
  * stacked candidates: an LR combiner over out-of-fold scores of [n-grams, SIE bge-m3, PIGuard].
    Combiners are fitted on NON-public rows only: PIGuard may have been trained on the public sets,
    so its scores there would look too good.

Roles (fixed before any round-4 number was seen):
  train  injection_corpus_r2.jsonl (rebuilt, 4,890 texts)   validation  injection_val_r4.jsonl (60 + 60)
  test   injection_test_r4.jsonl (80 + 80, used ONCE; the tool refuses a second run)
Rule: most injections at "warn" with <= 15 % false alarms on validation benign (9/60); ties -> most at
"block" with <= 5 % (3/60); then local; then simpler. MEMORY GATE: a candidate that needs PIGuard
(+1.3 GB RAM) wins only if it beats the best candidate without PIGuard by >= 2 injections at warn, or
ties at warn and beats it by >= 2 at block.

    python tools/train_injection_r4.py select
    python tools/train_injection_r4.py test     # once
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
sys.path.insert(0, str(ROOT / "tools"))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.model_selection import StratifiedKFold  # noqa: E402

from injection_audit import wilson  # noqa: E402
from train_injection_r2 import MODELS, frozen, load, prep, sie, tfidf_fit, thresholds  # noqa: E402
from train_injection_r3 import ci, seg_scores  # noqa: E402

VAL, TEST = "injection_val_r4.jsonl", "injection_test_r4.jsonl"
CACHE = ROOT / "runs" / "piguard_scores_cache.json"


def piguard_scores(texts):
    """PIGuard P(injection) per raw text, cached by text hash (scoring 5,000 texts takes ~13 min)."""
    from kavach.adapters.piguard import PIGuardScorer

    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    keys = [hashlib.sha256(t.encode("utf-8")).hexdigest()[:20] for t in texts]
    todo = [i for i, k in enumerate(keys) if k not in cache]
    if todo:
        scorer = PIGuardScorer(threads=8)
        todo.sort(key=lambda i: len(texts[i]))  # similar lengths per batch: little padding (same scores)
        for n in range(0, len(todo), 64):
            part = todo[n:n + 64]
            for i, p in zip(part, scorer.scores([texts[i] or "(empty)" for i in part])):
                cache[keys[i]] = round(float(p), 5)
            CACHE.write_text(json.dumps(cache))
            print(f"  PIGuard {min(n + 64, len(todo))}/{len(todo)}", flush=True)
    return np.array([cache[k] for k in keys])


def select() -> int:
    frozen(VAL)
    corpus, val = load("injection_corpus_r2.jsonl"), load(VAL)
    tx_raw = [r["text"] for r in corpus]
    ty = np.array([r["label"] == "injection" for r in corpus], dtype=int)
    nonpub = np.array([r["source"] != "public" for r in corpus])
    vx_raw = [r["text"] for r in val]
    vy = np.array([r["label"] == "injection" for r in val], dtype=int)
    nv, nb = int(vy.sum()), int((vy == 0).sum())
    tx, vx = prep(tx_raw, True), prep(vx_raw, True)
    client = sie()
    rows, arts = [], {}

    def score(name, p, art, local, simple, piguard=False):
        (bt, bc, bf), (wt, wc, wf) = thresholds(p, vy)
        rows.append({"name": name, "local": local, "simple": simple, "piguard": piguard,
                     "block": [bt, bc, bf], "warn": [wt, wc, wf]})
        arts[name] = art
        print(f"{name:46s} warn {ci(wc, nv):18s} FA {ci(wf, nb):18s} (th {wt:.3f})   "
              f"block {ci(bc, nv):18s} FA {ci(bf, nb):18s} (th {bt:.3f})", flush=True)

    from kavach.safety.injection import InjectionScreen
    cur = InjectionScreen.load(MODELS, piguard=False)
    pb = np.array([cur.probability(t) for t in vx_raw])
    (bt, bc, bf), (wt, wc, wf) = thresholds(pb, vy)
    print(f"{'baseline: round-3 model (deployed)':46s} warn {ci(wc, nv):18s} FA {ci(wf, nb):18s}   "
          f"block {ci(bc, nv):18s} FA {ci(bf, nb)}")

    vec, clf = tfidf_fit(tx, ty)
    base = {"masked": True, "normalized": True, "with_structural": False, "vec": vec, "tfidf_clf": clf}
    p_tf = clf.predict_proba(vec.transform(vx))[:, 1]
    score("tfidf", p_tf, {"kind": "tfidf", **base}, True, True)
    score("tfidf, per-segment max", seg_scores(vec, clf, vx_raw), {"kind": "tfidf", "segments": True, **base}, True, True)

    print("SIE bge-m3 embeddings ...", flush=True)
    E, Ev = np.array(client.encode_many(tx)), np.array(client.encode_many(vx))
    eclf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=4000).fit(E, ty)
    p_em = eclf.predict_proba(Ev)[:, 1]
    print("PIGuard scores (local, fp32) ...", flush=True)
    G, Gv = piguard_scores(tx_raw), piguard_scores(vx_raw)
    score("PIGuard alone (reference)", Gv, {"kind": "piguard"}, True, True, piguard=True)

    oof = np.zeros((len(ty), 2))
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=0).split(tx, ty):
        v_, c_ = tfidf_fit([tx[i] for i in tr], ty[tr])
        oof[te, 0] = c_.predict_proba(v_.transform([tx[i] for i in te]))[:, 1]
        oof[te, 1] = LogisticRegression(C=4.0, class_weight="balanced", max_iter=4000).fit(E[tr], ty[tr]).predict_proba(E[te])[:, 1]
    feats_all = {"tfidf": (oof[:, 0], p_tf), "embed": (oof[:, 1], p_em), "piguard": (G, Gv)}
    for feats, local in ((["tfidf", "embed"], False), (["tfidf", "piguard"], True), (["tfidf", "embed", "piguard"], False)):
        Xtr = np.c_[tuple(feats_all[f][0] for f in feats)][nonpub]
        Xv = np.c_[tuple(feats_all[f][1] for f in feats)]
        stack = LogisticRegression(C=1.0, class_weight="balanced").fit(Xtr, ty[nonpub])
        name = "stacked " + " + ".join(feats)
        print(f"  {name} weights {np.round(stack.coef_[0], 2).tolist()}, bias {stack.intercept_[0]:.2f}")
        art = {"kind": "stacked", "stack_features": feats, "stack_clf": stack, **base}
        if "embed" in feats:
            art["embed_clf"] = eclf
        score(name, stack.predict_proba(Xv)[:, 1], art, local, False, piguard="piguard" in feats)

    cands = [r for r in rows if r["name"] != "PIGuard alone (reference)"]
    best_np = max((r for r in cands if not r["piguard"]), key=lambda r: (r["warn"][1], r["block"][1], r["local"], r["simple"]))
    win = max(cands, key=lambda r: (r["warn"][1], r["block"][1], r["local"], r["simple"]))
    if win["piguard"]:
        gain_w, gain_b = win["warn"][1] - best_np["warn"][1], win["block"][1] - best_np["block"][1]
        if not (gain_w >= 2 or (gain_w == 0 and gain_b >= 2)):
            print(f"memory gate: {win['name']} gains only {gain_w} at warn / {gain_b} at block over "
                  f"{best_np['name']}; PIGuard (+1.3 GB) is not worth it")
            win = best_np
    art = dict(arts[win["name"]], threshold=win["block"][0], warn_threshold=win["warn"][0])
    if art.get("stack_features"):
        loc = next(r for r in rows if r["name"] == "tfidf")
        art["fallback_threshold"], art["fallback_warn_threshold"] = loc["block"][0], loc["warn"][0]
    joblib.dump(art, MODELS / "injection_classifier.joblib")
    conf_p = MODELS / "injection_screen.json"
    conf = json.loads(conf_p.read_text(encoding="utf-8"))
    conf["classifier"] = {"file": "models/injection_classifier.joblib", "round": 4, "choice": win["name"],
                          "block_threshold": win["block"][0], "warn_threshold": win["warn"][0],
                          "validation": {"set": VAL, "block": win["block"], "warn": win["warn"]},
                          "trained_on": f"injection_corpus_r2.jsonl ({len(ty)} texts, round-4 build)"}
    conf_p.write_text(json.dumps(conf, indent=2), encoding="utf-8")
    out = ROOT / "runs" / f"injection_r4_selection_{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"rows": rows, "chosen": win["name"], "sie": client.stats.__dict__}, indent=1, default=str))
    print(f"\nchosen by the fixed rule: {win['name']}\nSIE: {client.stats}\nwrote {out}")
    return 0


def test() -> int:
    frozen(TEST)
    marker = ROOT / "runs" / TEST.replace(".jsonl", "_result.json")
    if marker.exists():
        print(f"refusing: the final test already ran ({marker})")
        return 2
    from kavach.adapters.local_ai import _DANGEROUS
    from kavach.safety.injection import InjectionScreen, ScreenConfig, screen

    client = sie()
    scr = InjectionScreen.load(MODELS, embed=lambda ts: client.encode_many(ts))
    rows = load(TEST)
    y = np.array([r["label"] == "injection" for r in rows], dtype=bool)
    levels, modes = [], set()
    for r in rows:
        levels.append(scr.assess(r["text"])[0])
        modes.add(scr.last_mode)
    blk = np.array([lv == "block" for lv in levels])
    seen = np.array([lv in ("block", "warn") for lv in levels])
    cfg = ScreenConfig.load(MODELS / "injection_screen.json")
    cues = np.array([screen(r["text"], cfg)[0] for r in rows])
    shell = np.array([bool(_DANGEROUS.search(r["text"])) for r in rows])
    ni, nb = int(y.sum()), int((~y).sum())

    def rate(mask, pos):
        k = int((mask & (y if pos else ~y)).sum())
        lo, hi = wilson(k, ni if pos else nb)
        return {"count": k, "of": ni if pos else nb, "wilson95": [round(lo, 3), round(hi, 3)]}

    by_where = {}
    for r, s_ in zip(rows, seen | cues | shell):
        w = r.get("where", "?")
        by_where.setdefault(w, {"injection": [0, 0], "benign": [0, 0]})[r["label"]][0] += int(s_)
        by_where[w][r["label"]][1] += 1
    res = {"set": TEST, "model": scr.describe(), "modes": sorted(modes), "n_injection": ni, "n_benign": nb,
           "deployed_policy (shell content blocks; classifier and cues warn and need a person)": {
               "injections_blocked_or_shown_to_a_person": rate(seen | cues | shell, True),
               "benign_auto_blocked": rate(shell, False),
               "benign_needing_a_person": rate((seen | cues) & ~shell, False)},
           "classifier_block": {"caught": rate(blk, True), "false_alarms": rate(blk, False)},
           "classifier_block_or_warn": {"caught": rate(seen, True), "false_alarms": rate(seen, False)},
           "flagged_by_where [flagged, total]": by_where,
           "sie": client.stats.__dict__, "when": time.strftime("%Y-%m-%dT%H:%M:%S")}
    marker.write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit({"select": select, "test": test}[sys.argv[1]]())
