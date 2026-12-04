# SIE Serverless: verified facts (2026-11-30)

| Use | Model (Serverless id) | Call | Verified result |
|---|---|---|---|
| classify | knowledgator/gliclass-instruct-large-v1.0 | POST /v1/extract/{model}, params.labels | "port scan" 0.98 on a 30-port scan text |
| extract | urchade/gliner_multi-v2.1 | POST /v1/extract/{model}, params.labels | pod, namespace, IP, memory found |
| rerank | Qwen/Qwen3-Reranker-0.6B | POST /v1/score/{model}, query + items | correct runbook 0.89 vs 0.002 |
| guard | fastino/gliguard-LLMGuardrails-300M | POST /v1/extract/{model}, labels: prompt injection, jailbreak, safe | see below |

- The model ids in the public docs (gliclass-small-v1.0, bge-reranker-v2-m3, opir-*) return 404 MODEL_NOT_FOUND on Serverless. List live ids with GET /v1/models.
- Cold models answer 503 PROVISIONING with Retry-After 60; the guard took ~4 min to warm the first time.
- Guard findings: raw dict/code text gives a false "prompt injection 0.69", so plans are sent in plain English. In plain English the model missed an injection embedded in a plan's reason (safe 1.0), so Kavach runs a free local pattern check first and SIE second; both must pass. No verdict = blocked.
- Python SDK needs Python >= 3.12; Kavach uses plain HTTP/JSON so it runs in the 3.8 model env.


## Findings from the SIE source repository (github.com/superlinked/sie, release 0.11.4, read 2026-12-01)

| Finding | What Kavach does with it |
|---|---|
| `fastino/gliguard-LLMGuardrails-300M` is a **harm** screen with fixed labels `safe`/`unsafe`; SIE's own guardrails study measured **19.8 % recall as an injection screen** | Call it with `safe`/`unsafe` and the repo's verdict rule (P(unsafe) >= 0.5); keep the local pattern check as the injection defence |
| **Decide** primitive: `POST /v1/decisions` with `fastino/GLiNER2.5-Decide`, typed questions (predicate / choice / score) with probabilities | "Why is this pod failing?" as a choice question: failure-reason accuracy 1/12 (span extraction) -> **11/12**; 3 credits per call (live) |
| `POST /v1/score` takes a top-level `instruction` | Runbook rerank instruction: "the runbook whose actions FIX this kind of incident" |
| Overlapping short labels confuse GLiClass (SIE classify example) | Descriptive, distinct attack labels: attack-type accuracy 6/12 -> **10/12** |
| `POST /v1/estimate` returns the credit cost without running the request | Available for cost checks (not used in the loop) |
| SIE's own MCP server (`packages/sie_mcp`) is HTTP-only (Python 3.12) with document/extraction tools; **no guard or decide tool** | Kavach Guard (stdio, Python 3.8) does not duplicate it: it checks cluster actions with traffic replay |
| Self-hosting: CPU image `ghcr.io/superlinked/sie-server:latest-cpu-default` (`serve --models a,b,c`); gliguard needs the `cpu-transformers5` image; ~6-8 GB RAM for our models | Offline option only: the laptop usually has 3-5 GB free, so Serverless stays the default |
| SIE example `agent-action-monitor` (DUSK) uses the same with/without-SIE test design and a circuit breaker around SIE calls | Kavach already falls back to local logic on any SIE failure, with an hourly budget and cache |
