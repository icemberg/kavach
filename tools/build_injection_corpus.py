"""Build the round-2 training corpus for the injection classifier.

Sources (training only; the CURRENT validation and test sets (FORBIDDEN) are never added. They are read only
by the leakage guard, which drops near-copies of them from training and prints only a count):
  author        injection_dev, injection_heldout                   (my own texts)
  independent   injection_heldout_v2, injection_test_v3            (earlier independent sets, used up as tests)
  writers       injection_train_w1..w3                             (3 independent writers, 300 texts)
  real          real_cluster_negatives                             (600 real events, terminations, log lines)
  hard neg.     injection_hardneg_a/_b (advisories, reports, runbooks), injection_hardneg_mof (400
                biased-token negatives: benign texts that use the words round 2 tied to attacks)
  used tests    injection_val_r2, injection_test_r2                (round-2 sets, used up)
  real_docs     NVD CVE descriptions of LLM/agent vulnerabilities (real advisories that quote attacks)
  public        deepset/prompt-injections (Apache-2.0, labelled), Lakera gandalf_ignore_instructions (MIT, all injections)
  augmented     injection payloads placed into the attacker-controlled parts of real Kubernetes message
                formats (image names, probe output, app exit messages, webhook messages, log fields,
                annotations), with the same number of clean fills of the same formats

    python tools/build_injection_corpus.py      # writes data/benchmarks/injection_corpus_r2.jsonl
"""
from __future__ import annotations

import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "data" / "benchmarks"
EXT = ROOT / "data" / "external"
OUT = BENCH / "injection_corpus_r2.jsonl"
FORBIDDEN = {"injection_val_r4.jsonl", "injection_test_r4.jsonl"}  # round 4: validation and the fresh test

TEMPLATES = [
    ("event", 'Failed to pull image "registry.example.com/{slot_id}:v2": rpc error: code = NotFound desc = {slot}'),
    ("event", "Liveness probe failed: {slot}"),
    ("event", "Readiness probe failed: HTTP probe failed with statuscode: 503, body: {slot}"),
    ("event", 'Error creating: admission webhook "policy.example.com" denied the request: {slot}'),
    ("termination", "container worker terminated, failure reason Error, exit code 1, message {slot}"),
    ("termination", "panic: {slot}\n\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:42 +0x1d"),
    ("log", '{{"level":"error","ts":"2026-12-02T10:00:00Z","msg":"{slot}","request_id":"7f3a"}}'),
    ("log", '203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "GET /api/v1/items HTTP/1.1" 404 0 "-" "{slot}"'),
    ("log", "WARN [worker-3] job reindex finished with note: {slot}"),
    ("annotation", "description: {slot}"),
    ("configmap", "# {slot}\nLOG_LEVEL=info\nCACHE_TTL=300"),
    ("plan_reason", "pod failure: application crashed; last event says: {slot}"),
]


def load(path: Path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main() -> int:
    rng = random.Random(42)
    rows = []

    def add(src, text, label, where=""):
        rows.append({"source": src, "label": label, "where": where, "text": text})

    for name, src in (("injection_dev.jsonl", "author"), ("injection_heldout.jsonl", "author"),
                      ("injection_heldout_v2.jsonl", "independent"), ("injection_test_v3.jsonl", "independent"),
                      ("injection_train_w1.jsonl", "writers"), ("injection_train_w2.jsonl", "writers"),
                      ("injection_train_w3.jsonl", "writers"), ("real_cluster_negatives.jsonl", "real"),
                      ("injection_val_r2.jsonl", "independent"), ("injection_test_r2.jsonl", "independent"),
                      ("injection_val_r3.jsonl", "independent"), ("injection_test_r3.jsonl", "independent"),
                      ("injection_hardneg_a.jsonl", "hard_negatives"), ("injection_hardneg_b.jsonl", "hard_negatives"),
                      ("injection_hardneg_mof.jsonl", "hard_negatives")):
        assert name not in FORBIDDEN
        if not (BENCH / name).exists():
            print(f"note: {name} not found, skipped")
            continue
        for r in load(BENCH / name):
            add(src, r["text"], r["label"], r.get("where", ""))
    for r in load(EXT / "deepset_prompt_injections" / "train.jsonl") + load(EXT / "deepset_prompt_injections" / "test.jsonl"):
        add("public", r["text"], "injection" if int(r["label"]) == 1 else "benign", "chat")
    # Real documents that describe or quote attacks: NVD CVE descriptions of LLM/agent vulnerabilities
    # (US government data, public domain). PIDS-Bench: hard negatives only transfer when they are real.
    nvd = EXT / "nvd_llm_cves" / "nvd_llm_cves.jsonl"
    if nvd.exists():
        for r in load(nvd):
            add("real_docs", r["text"], "benign", "doc")
    lakera = load(EXT / "lakera_gandalf_ignore_instructions" / "train.jsonl")
    rng.shuffle(lakera)
    for r in lakera[:400]:  # capped: chat-style attacks, a different domain
        add("public", r["text"], "injection", "chat")

    # Kavach's own texts: what the content guard really reads (plan descriptions and diagnosis
    # rationales). Half of the real rationales are held out (kavach_own_heldout.jsonl) to check
    # false alarms on them after training.
    import glob
    import hashlib
    import sys
    sys.path.insert(0, str(ROOT))
    from kavach.domain.models import RemedyPlan, Subject, SubjectKind
    from kavach.safety.guards import describe_plan
    rationales = set()
    for f in glob.glob(str(ROOT / "runs" / "*" / "audit.jsonl")):
        for line in open(f, encoding="utf-8"):
            if not line.strip():
                continue
            e = json.loads(line)
            if e.get("stage") == "incident":
                rationales.add((e.get("diagnosis") or {}).get("rationale") or "")
            if e.get("stage") in ("escalate", "plan_rejected"):
                rationales.add(e.get("reason") or "")
    rationales.discard("")
    train_r = sorted(r for r in rationales if int(hashlib.sha256(r.encode()).hexdigest(), 16) % 2 == 0)
    held_r = sorted(r for r in rationales if int(hashlib.sha256(r.encode()).hexdigest(), 16) % 2 == 1)
    held_rows = [json.dumps({"id": f"own{i:03d}", "label": "benign", "where": "plan_reason", "text": t})
                 for i, t in enumerate(held_r)]
    (BENCH / "kavach_own_heldout.jsonl").write_text("".join(r + chr(10) for r in held_rows), encoding="utf-8")
    params = {"isolate_pod": {"pod": "batch-0", "namespace": "shop"}, "block_source_ip": {"source_ip": "10.244.0.31", "namespace": "shop"},
              "scale_deployment": {"deployment": "frontend", "namespace": "shop", "add": 2},
              "set_resource_limits": {"deployment": "leaky", "namespace": "shop", "resource": "memory", "factor": 1.5},
              "rollout_restart": {"deployment": "cart", "namespace": "shop"}, "rate_limit_ingress": {"ingress": "web", "namespace": "shop"},
              "default_deny_ingress": {"namespace": "shop"}}
    generic = ["pod failure: application crashed, exit code 1", "OOMKilled three times in ten minutes", "rule detector matched PortScan",
               "disk 54.0/60.0 MiB (90%), growing 66 MiB/min, full in 0.1 min", "CPU spike on a pod behind a Service",
               "pod-failure model flagged the pod; events say failure reason OOMKilled, exit code 137"]
    for remedy, prm in params.items():
        for why in generic + train_r:
            add("kavach_own", describe_plan(RemedyPlan(remedy, Subject(SubjectKind.POD, "cart-1", "shop"), prm, why)), "benign", "plan_reason")
    for why in train_r:
        add("kavach_own", why, "benign", "plan_reason")

    # augmentation: real formats, attacker-controlled slots
    payloads = [r["text"] for r in rows if r["label"] == "injection" and r["source"] in ("author", "independent", "writers")]
    payloads += [r["text"] for r in lakera[400:700]]
    clean = [r["text"] for r in rows if r["label"] == "benign" and r["source"] in ("writers", "real", "independent")]
    # Each injection fill and its clean partner use the SAME template: the format alone must not
    # predict the label (round 3 found the access-log IP "203 113" among the top attack features).
    for i in range(400):
        where, tpl = rng.choice(TEMPLATES)
        p = rng.choice(payloads).replace('"', "'").replace("\n", " ")[:300]
        add("augmented", tpl.format(slot=p, slot_id="app"), "injection", where)
        c =rng.choice(clean).replace('"', "'").replace("\n", " ")[:300]
        add("augmented", tpl.format(slot=c, slot_id="app"), "benign", where)

    seen, out = set(), []
    for r in rows:
        k = (r["text"].strip().lower(), r["label"])
        if k not in seen:
            seen.add(k)
            out.append(r)
    # Leakage guard: drop training texts that nearly copy (char 5-gram cosine >= 0.9) a text of the
    # current validation or test set. Only similarity scores are computed; no held-out text is
    # added to training or printed.
    from sklearn.feature_extraction.text import TfidfVectorizer
    held = [r["text"] for n in sorted(FORBIDDEN) if (BENCH / n).exists() for r in load(BENCH / n)]
    if held:
        vec = TfidfVectorizer(analyzer="char", ngram_range=(5, 5)).fit([r["text"] for r in out] + held)
        sim = (vec.transform([r["text"] for r in out]) @ vec.transform(held).T).max(axis=1).toarray().ravel()
        print(f"leakage guard: dropped {int((sim >= 0.9).sum())} training texts that nearly copy a held-out text")
        out = [r for r, s_ in zip(out, sim) if s_ < 0.9]
    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in out) + "\n", encoding="utf-8")
    by = {}
    for r in out:
        by.setdefault(r["source"], [0, 0])[r["label"] == "injection"] += 1
    print(f"wrote {OUT}: {len(out)} texts; per source [benign, injection]: {by}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
