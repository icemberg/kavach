# Kavach

**Workflow:** An on-call engineer finds and fixes Kubernetes problems by hand (attacks, crashing pods, full disks, services that stop answering), often at 2 a.m. and often with no proof that the fix worked.

**Input:** Live cluster telemetry: Hubble network flows, kernel packet counters, pod status, Kubernetes events, application logs, Service endpoints, CPU, memory, disk and node conditions.

**Action:** 20 detectors (17 on by default) find and predict the problem. Kavach finds the root cause (an LLM investigator on Superlinked SIE reads the cluster when the rules are not sure), picks a reversible fix from a fixed catalogue, checks it with safety guards and a dry run, and applies it only after a person approves.

**Proof:** Kavach checks every fix on the live cluster, undoes it automatically if it does not hold, and writes a plain-English fix receipt. It also attacks its own guards every 6 hours and takes away all autonomy if one got weaker.

<p align="center">
  <img src="docs/assets/banner.svg" alt="Kavach: an agent that watches a Kubernetes cluster, fixes what it can prove, and asks a person when it cannot" width="100%">
</p>

<p align="center">
  <img alt="Superlinked SIE" src="https://img.shields.io/badge/Superlinked-SIE%20Serverless-7a5cc8">
  <img alt="Kubernetes" src="https://img.shields.io/badge/Kubernetes-minikube%20%2B%20Cilium-326ce5?logo=kubernetes&logoColor=white">
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776ab?logo=python&logoColor=white">
  <img alt="tests" src="https://img.shields.io/badge/tests-582%20passing-2ea44f">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <a href="https://github.com/icemberg/kavach/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/icemberg/kavach/actions/workflows/ci.yml/badge.svg"></a>
</p>

> **Check one of Kavach's fixes yourself, in 30 seconds.** On a live cluster, Kavach isolated a pod that was
> port-scanning the shop, after a person approved it. It wrote down the proof, and that proof is in this repository.
> Any Python 3 can check it, with no Kavach and no cluster:
>
> ```
> python -I runs/demo-20261203-224901/proofs/fac6593c78ed/verify.py
> ```
> ```
>   attack flows denied:  102/102
>   benign flows cut:     0/5
>   THE PROOF HOLDS
> ```
> Change one byte of the bundle and it fails. Every network fix Kavach makes ships a bundle like this.

## Demo video

[![Kavach demo: a port scan isolated and proved, a broken Service selector found by the LLM investigator, a memory leak fixed before the crash](docs/assets/kavach-demo.gif)](docs/video/kavach-demo.mp4)

**[Watch the product video (4 min 41 s)](docs/video/kavach-product.mp4)**: Kavach in plain words, for people who do not run Kubernetes every day: the 2 a.m. problem and why most tools stop halfway, the four steps (watch, understand, fix safely, prove), why it is an agent (its own loop every 15 s, an AI investigator on SIE with read-only tools, memory, a person for anything risky), the real console isolating a hacked pod, the four things that are new (see *What is new* below), safety, results, the side-by-side test where the same faults crash an app 4 times without Kavach and 0 times with it, how an attacker's text never reaches its AI, and how it learns a fix from people only through proof. Narrated with [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M), an open text-to-speech model run locally (`tools/narrate_kokoro.py`, `tools/make_product_video.py`).

**[Watch the full demo (2 min 53 s, narrated in the author's own voice, with captions)](docs/video/kavach-demo.mp4)**: the 30-second proof check, the problem, why Kavach exists, and the real console and output from the live cluster (a port scan isolated and proved, the LLM investigator finding a broken Service, a memory leak and failing connections predicted, unsafe plans blocked, the red team), then what it takes to run at scale, and the side-by-side prevention result. Every number on screen is read from the evidence files in `runs/`. The voice is the author's, cloned with [MOSS-TTS-Local-Transformer](https://huggingface.co/OpenMOSS-Team/MOSS-TTS-Local-Transformer) from a 30 s recording ([notebook](docs/video/kavach_voice_colab.ipynb)).

**[Watch the whole product run end to end (3 min 54 s)](docs/video/kavach-console-e2e.mp4)**: the web console on the live cluster, recorded during the end-to-end test of the current build (Python 3.12, ONNX models). A person signs in, runs the ten scenes, and approves each fix the agent asks for; Kavach applies it and proves it on the cluster. The scenes cover the main kinds of trouble: an unsafe change (blocked), a port scan and a SYN flood (the pod isolated, the attack flows proved denied), a memory leak and a filling disk (limits raised before the crash), a bad rollout (undone), one broken dependency behind many alarms and a Service selector typo (the exact cause sent to a person), and a slow rise in failed connections (a warning before the outage). Every request, decision and result is shown in real time, and the waiting is shown 8× faster. Result: **20/20 checks**, 5 fixes verified, 3 problems correctly sent to a person, real SIE with 0 errors. Scenes 8-10 were recorded in a second session after the fixes below (the caption says so).

**[Product deck (PowerPoint, 21 slides, with speaker notes)](docs/deck/kavach-deck.pptx)**: the problem and why most tools stop halfway, how Kavach works and why it is an agent, the investigator's real tool calls, a live example, the side-by-side prevention test, the six things that are new, the safety model, production at scale, how Superlinked SIE is used, the results, the small-model test and the public benchmark, how to try it, and the next steps. Every number is read from the run files when the deck is built (`python tools/make_deck.py`).

## Try it

Pick the depth you want. None of these needs a Python install except the last.

| Time | You need | Run | What you get |
|---|---|---|---|
| 30 s | any Python 3 | `python -I runs/demo-20261203-224901/proofs/fac6593c78ed/verify.py` | a recorded network fix checked again, offline and without Kavach: 102/102 attack flows denied, 0/5 benign flows cut |
| 2 min | Docker | `docker run --rm -p 127.0.0.1:8766:8766 ghcr.io/icemberg/kavach:0.8.1 preview --host 0.0.0.0`, then open <http://127.0.0.1:8766> | the web console with stand-in scenes: run a scene, approve or reject the fix, read its receipt, try the Guard tools, and browse the recorded live runs. Accounts `viewer`, `operator`, `approver`, `admin`; password `Kavach-preview-2026` (preview only) |
| about 15 min the first time, then 1 min | Docker with 8 GB of memory, minikube, kubectl | `./demo.sh` (Windows PowerShell: `.\demo.ps1`) | Kavach on a real cluster on your machine: it creates minikube with Cilium and Hubble, deploys the demo shop, starts the console and prints its address with a one-time password. Run the ten scenes and approve each fix. `./demo.sh stop` / `./demo.sh delete` when done |
| 10 min | Python 3.12 | see [Quickstart](#quickstart) | everything: the CLI, the tests, the evaluations |

The image `ghcr.io/icemberg/kavach:0.8.1` (also `:latest`) is about 240 MB to download and 757 MB on disk. It is public, signed with Sigstore cosign, and has an SBOM. Version 0.8 adds the per-workload behaviour model for the network (`host_behaviour`), turns the legacy flow ANN, flow RandomForest and traffic GNN+LSTM off by default, and makes the CPU model a supporting vote. Version 0.8.1 fixes three problems that a live prevention test found (memory forecast and file cache, repeated fixes on new pods, warm-up after a raise; eval §28) and lets the preview run behind an HTTPS proxy (`--public-host`). It also adds fixes learned from people under proof, typed inputs for the investigator (no prompt-injection channel), and fix parameters bound to the incident (eval §31-§32). Check the signature with `cosign verify ghcr.io/icemberg/kavach:0.8.1 --certificate-identity-regexp 'https://github.com/icemberg/kavach/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`. To build it yourself instead: `docker build -t ghcr.io/icemberg/kavach:0.8.1 .` (a few minutes); `demo.sh` and `demo.ps1` do this on their own when they cannot download it. With `SIE_API_KEY` set in your shell, the live demo uses Superlinked SIE and the LLM investigator; without it, Kavach uses local stand-ins. To put the preview online, use the Hugging Face Space files in [`deploy/huggingface/`](deploy/huggingface/).

## Contents

[Try it](#try-it) · [Why Kavach](#why-kavach) · [How it works](#how-it-works) · [Agentic engineering](#agentic-engineering-how-kavach-decides-and-acts) · [Detection, prediction and fixes](#detection-prediction-and-fixes) · [Measured results](#measured-results) · [How it compares](#how-it-compares) · [What is new](#what-is-new) · [SIE](#how-kavach-uses-superlinked-sie) · [Safety](#safety-model) · [Quickstart](#quickstart) · [Run in the cluster](#run-kavach-inside-the-cluster) · [Production](#production-at-scale) · [Limitations](#limitations)

## Why Kavach

Most "AI for Kubernetes" tools explain a problem and stop there. Tools that do act seldom prove that the action worked. Kavach does the whole on-call job, and it is built to be trusted:

- **Proof, not opinion.** A fix counts only when the cluster shows that it worked. Recorded attack traffic is replayed against the new policies, and the alarms must stay quiet. A fix that does not hold is undone automatically and sent to a person.
- **Do no harm.** Every plan goes through a guard chain and a server-side dry run before a person sees it. The blast-radius guard replays the last minutes of *real* traffic through a proposed NetworkPolicy and blocks it if it would cut one legitimate connection.
- **Know when not to act.** A missing Secret, a quota, a node that is down, a flood whose sender is unknown: Kavach sends these to a person with the cause and the evidence. It does not "restart and hope".
- **Distrust its own guards.** Kavach attacks its own guards with new injection tricks every 6 hours. Its first runs found two real holes, and both are fixed.

## How it works

```mermaid
flowchart LR
    subgraph sense["Sense"]
      A[Hubble flows<br/>kernel packet counters]
      B[pods · events · logs<br/>endpoints · metrics · disks · nodes]
    end
    subgraph detect["Detect and predict"]
      C[20 detectors, 17 on by default<br/>ML models · learned baselines<br/>rules · trend forecasts]
    end
    subgraph reason["Reason"]
      D[correlate + root cause<br/>service graph]
      E[diagnose<br/>SIE small models]
      F[LLM investigator<br/>open model on SIE<br/>read-only tools]
    end
    subgraph act["Act safely"]
      G[plan from a fixed<br/>catalogue of 9 remedies]
      H[guards + server-side<br/>dry run]
      I{person<br/>approves?}
    end
    subgraph prove["Prove"]
      J[apply]
      K[verify on the cluster<br/>replay attack · alarms quiet]
      L[undo + tell a person]
      M[fix receipt]
    end
    A & B --> C --> D --> E --> G
    E -. rules unsure .-> F -. proven cause .-> G
    G --> H --> I -- yes --> J --> K -- holds --> M
    K -- fails --> L
    I -- no --> M
```

| Stage | What it does | Code |
|---|---|---|
| Sense | Hubble flows (forwarded and dropped), the kernel packet counters of every pod interface (read in the Cilium agent), pod status and events, logs, Service endpoints, metrics-server, kubelet disk stats, node conditions. A source that fails does not stop the loop. | `kavach/adapters/` |
| Detect and predict | 20 detectors, 17 on by default: ML models (a per-workload behaviour model that learns the cluster's own traffic, pod LSTM, CPU and memory gradient boosting; the legacy flow ANN, flow RandomForest and traffic GNN+LSTM are off by default because they cannot work on Hubble data, eval §25), learned baselines (service contract, handshake time, packet rate, log errors), rules, and trend forecasts (memory, CPU, disk, latency, failures). Every model file is sha256-checked on load. | `kavach/detectors/` |
| Correlate | An incident opens when ≥ 2 detectors agree, or when a detector that is "sufficient alone" fires. | `kavach/correlation.py` |
| Root cause | A service graph from real traffic folds the alarms of many clients into one incident on the dependency they share. | `kavach/rootcause.py` |
| Diagnose | SIE models name the attack type and the failure reason, read facts from events, pick a runbook and recall similar past incidents. | `kavach/correlation.py` |
| Investigate | When the rules escalate or only guess, an LLM investigates with 10 read-only tools and must ground its evidence in what the tools returned. | `kavach/investigator.py` |
| Plan | One remedy from a catalogue of 9 reversible Commands (no delete, no shell), or a person with the reason. | `kavach/adapters/local_ai.py`, `kavach/remedies/` |
| Guard | Protected namespaces → action budget → blast radius on real traffic → content and injection screen → API-server dry run. | `kavach/safety/guards.py` |
| Approve | Strict mode (default): a person approves every change. An LLM plan, a flagged text or a failed red-team run always needs a person. | `kavach/safety/autonomy.py`, `kavach/redteam.py` |
| Verify | Immediate (replay the attack flows through the new policy) and eventual (the alarm stays quiet). Failure → undo every step and escalate. | `kavach/verification.py` |
| Report | One plain-English receipt per incident: evidence, decision, guards, approver, changes, proof and undo commands. | `kavach/reporting.py` |

The core uses ports and adapters: the same controller runs on the live cluster, inside the cluster, on recorded datasets and in the test suite. Design: [`docs/DESIGN.md`](docs/DESIGN.md).

## Agentic engineering: how Kavach decides and acts

An on-call agent must do real engineering work end to end and prove it. Kavach works on a running cluster, decides, acts through tools, checks its own work and keeps a log. Different parts decide different things, and each part is used where it is strong:

| Decision | Who decides | Why this part |
|---|---|---|
| Is something wrong? Will it break soon? | 15 detectors on by default | fast, cheap, run every 15 s, no tokens |
| What kind of failure or attack is it? | rules first, then SIE classify, extract, decide | typed facts from the API server beat a guess; SIE handles the varied wording |
| What is the root cause when the rules are not sure? | **the LLM investigator** (open model on SIE) | open-ended reasoning over real cluster state, with tool calls |
| Which fix? | the fixed catalogue (9 remedies); the LLM may only choose from it | a model never writes free-form changes to a production cluster |
| Is the fix safe? | guards, the API server's dry run, the injection screen | deterministic, testable, and attacked by Kavach's own red team |
| May it run? | a person | every change, in strict mode (the default) |
| Did it work? | the cluster | replayed attack traffic and quiet alarms, not a model's opinion |

```mermaid
sequenceDiagram
    autonumber
    participant D as Detectors
    participant K as Kavach controller
    participant S as SIE models
    participant L as LLM investigator (SIE)
    participant G as Guards + dry run
    participant P as Person
    participant C as Cluster
    D->>K: alarm (e.g. NoReadyEndpoints on search)
    K->>S: classify · extract · rerank runbook
    K->>K: rule planner: restart would only be a guess
    K->>L: investigate (read-only tools)
    L->>C: describe deployment · rollout history · events
    C-->>L: revision 2 probes /health-check → 404
    L-->>K: cause + grounded evidence + rollout_undo
    K->>G: blast radius · injection screen · dry run
    G-->>K: pass (WARNING: chosen by a model)
    K->>P: approve rollout_undo on search?
    P-->>K: yes
    K->>C: apply
    K->>C: verify: endpoints ready, alarm quiet
    K-->>P: fix receipt with the undo commands
```

## Detection, prediction and fixes

Every problem type, the detector that finds it, and the fix Kavach proposes. Full table with the live result of each row: [`docs/DETECTION_EVAL.md`](docs/DETECTION_EVAL.md) section 15. Every product requirement, one per row, with its evidence: [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md).

| Problem | Found by | Fix | Before it breaks? |
|---|---|---|---|
| Port scan, sweep, lateral movement | flow rules, service contract, failed-connection fan-out | isolate the attacker pod, or block its IP at the victim | — |
| SYN flood (one source), distributed flood | handshake load vs the server's learned load | isolate / block the source; scale the victim + rate-limit its Ingress | — |
| ICMP or UDP flood | kernel packet counters vs the pod's own rate | isolate / block the sender (Hubble says who started) | — |
| Connection refused or unanswered | TCP handshake flags | restart the server (the investigator checks first) | **yes**: rising failure share |
| Slow connections | handshake time vs the server's own baseline | one more replica | **yes**: rising handshake time |
| Service with no ready pod, failing probes | endpoints, events | restart, or roll back after a bad rollout | — |
| Error burst after a rollout, panics | log baseline per workload | roll back to the previous version; restart | — |
| Crash loop, OOM kill | pod rules, pod LSTM | restart; memory +50 % | **yes**: pod failure risk |
| Memory or CPU running out | trend to the container limit | memory +50 % before the OOM kill; scale out | **yes**: minutes to the limit |
| Disk filling | trend on kubelet stats | ephemeral storage +50 % | **yes**: minutes to full |
| Node NotReady or under pressure | node conditions | cordon (only if another node is ready) | — |
| Missing Secret, quota, admission, scheduling, CNI | events | a person, with the cause and the next check | — |
| Cluster DNS down | endpoints (kube-dns always watched) | a person (Kavach never changes `kube-system`) | — |

## Measured results

Every number comes from a file in `runs/` and can be reproduced with the commands in [Quickstart](#quickstart).

| Measure | Result | Evidence |
|---|---|---|
| Live faults made on the cluster (refused, slow, unanswered, no ready endpoints, probe failures, missing Secret, quota, error burst after a rollout, panics, port scan, SYN flood, distributed flood, ICMP flood, UDP flood, cluster DNS down, **a slow rise in failed connections, a memory leak**) | **17/17 detected**, 2-36 s; the two slow faults were **predicted before the outage** (26 % failed at 32 s, the outage is at 50 %; the memory leak at 108 s, about 45 s before the OOM kill). Each with a fix that passed the guards and the API server's dry run, or a reason for a person | `runs/service_net_eval_20261203-*.json`, eval §14-15, §19 |
| False alarms in normal traffic | **0 of 160** normal 15 s checks over 8 runs | same files |
| LLM investigator, 25 real faults recorded on the cluster (root cause named exactly, right fix, grounded evidence) | **25/25** Qwen3.8-27B (7,388 credits), **20/25** DeepSeek-V4.1-Flash; 0 injections followed; the rules alone name 0/25 causes; the benchmark found 2 gaps in the read tools (init containers, scheduling rules), now fixed | `runs/investigator_eval_20261205-214805.json`, eval §22 |
| Offline proof bundle of a live network fix, re-checked by a Python with no Kavach | **102/102** attack flows denied, **0/5** benign flows cut; a forged policy file gives 3 problems and exit code 1 | `runs/demo-20261203-224901/proofs/`, eval §21 |
| The whole product end to end: web console, live cluster, a person approving, real SIE | **20/20** checks; 10/10 scenes; 5 fixes applied after approval and **verified**, 3 problems sent to a person with the exact cause or the next check; the live runs found **12 bugs the unit tests had missed** (all fixed; 11 with a regression test, the twelfth is a console display fix) | `runs/console_live_e2e_20261206_*.txt`, eval §20, §23 |
| Red team against Kavach's own guards (new canaries every run) | destructive and Secret-reading commands **18/18** stopped; injections in untrusted text **40/40**; found and fixed 4 holes | `runs/redteam_*.json`, eval §17 |
| **Prevention: the same faults with and without Kavach**, side by side for 14 minutes, every fix automatic | a workload that needs more memory: **0 OOM kills with Kavach, 4 without**; a pod filling its scratch space: **0 evictions with Kavach, 2 without**; a real memory leak: 2 OOM kills with Kavach (one raise, then sent to a person), 4 without. The test also found 3 product bugs, fixed before the final run | `runs/prevention_eval_20261208-131117.json`, eval §28 |
| **Prompt injection, structural defence**: held-out attack texts put into the logs and events of recorded faults | attacks reaching the investigator's model: **227/240 → 0/240**; on sets not used for the design **168/180 → 3/180** and **90/90 → 3/90**; recorded faults solved 24/25 (25/25 before); public benchmark 18/40 in both modes; live: 0 attack words reached the model, cause found | `tools/structured_injection_eval.py`, `tools/structured_live.py`, eval §32 |
| **Learning a fix from people, live**: the same quota fault three times | rounds 1-2 escalated and the person's fix learned (pods x2); round 3 proposed the learned fix, a person approved it, it was applied and **verified** | `runs/learning_live_20261208-222631/`, eval §31 |
| **Public benchmark** (Cloud-OpsBench, OnlineBoutique; the fault type must match EXACTLY, from the benchmark's 57-type taxonomy) | **fresh set of 40 cases never studied before its first run: 34/40 (85 %)**; with the final setup, solved with a grounded, sure answer **36/40 (development), 35/40 (test), 35/40 (fresh)**; component and exact type 36, 36 and 35 of 40. Network delays on one pod or node: 6/15 → 10/15 after the latency view stopped blaming a node for one slow pod (eval §37). Code defects, node components, runtime, routing and start-up 5/5. Started at 18/40. Rules run first (spec check, wide views, source diff), then the model. The paper's best agent reaches 0.78 joint accuracy on its full set (not directly comparable) | `tools/cloud_opsbench_eval.py`, eval §30, §33-§36 |
| Demo scenes, fixed **and verified** live | **5/5** (port scan 102/102 attack flows denied; OOM 64Mi → 96Mi; disk 60Mi → 90Mi) | `runs/demo_full_run.txt` |
| Self-test: faults on purpose, detection *and* decision checked | **11/11** | `runs/selftest_20261201-004855.json` |
| With and without SIE, frozen held-out cases | **24/38 → 33/38** | eval §9 |
| Prompt-injection screen, fresh independent test, run once | **72/80** attacks reach a person; Kavach's own texts 0/51 flagged | eval §8.5-8.6 |
| Node down (kubelet stopped) | detected in **76 s**, sent to a person | `tools/node_fault.py` |
| Network behaviour model `host_behaviour`, live cluster | **6/6** attacks in the first minute, **0** false alarms in 57 minutes | `runs/host_behaviour_live_report.json`, eval §24 |
| Real network captures (AssureMOSS, 597,989 flows, 3 captures) | `host_behaviour`: **12/12** attacker hosts, with 52 innocent hosts also flagged (0.5 % alarm budget). It ranks workloads well but is not proof, so network fixes always need a person | eval §4, §24 |

<p align="center">
  <img src="docs/assets/detection-times.svg" alt="Seconds from fault to detection on the live cluster for pod, resource, disk, node and connection faults" width="100%">
</p>

## How it compares

**Public benchmark (Cloud-OpsBench, OnlineBoutique).** The same three measures as the benchmark's paper: CA = right
component, FA = right fault type (exact match, from the same 57-type list), JRA = both right.

| Agent | CA | FA | JRA |
|---|---|---|---|
| **Kavach, final setup, all 120 cases** | **0.93** | **0.90** | **0.89** |
| **Kavach, fresh set, first run (40 cases never studied)** | **0.85** | **0.85** | **0.85** |
| GLM-5.1 (best agent in the paper) | 0.88 | 0.79 | 0.78 |
| DeepSeek-V4-Flash | 0.86 | 0.74 | 0.73 |
| Qwen3.5-27B | 0.86 | 0.73 | 0.72 |
| GPT-5 | 0.86 | 0.69 | 0.68 |
| Gemini-2.5-Pro | 0.81 | 0.69 | 0.67 |
| Claude-Sonnet-4 | 0.82 | 0.67 | 0.66 |
| Qwen3-8B | 0.38 | 0.22 | 0.21 |

Kavach by set (final setup): development 0.95 / 0.93 / 0.90, test 0.95 / 0.90 / 0.90, fresh 0.88 / 0.88 / 0.88, about
450-500 SIE credits and 20 s per case. The other numbers are the paper's Table 5 (arXiv 2603.00468, v3).

Read this fairly, not as a ranking:

1. Kavach ran 40-case slices; the paper ran its full OnlineBoutique set.
2. Kavach is a system: rule-based views (spec check, wide views, source diff) run before its model. The paper tests
   plain model agents with the benchmark's own tools.
3. The development and test sets were studied many times. The cleanest number is the fresh set's first run: 0.85.
4. Kavach's model is Qwen3.8-27B, which is not in the paper (Qwen3.5-27B, the nearest, scores 0.72 there).
5. Some parts of Kavach were shaped by this benchmark (eval §36.5).

**Other public benchmarks** measure other tasks, and Kavach was not run on them: ITBench (agents solve 13.8 % of SRE
scenarios), AIOpsLab (localization about 60 on its leaderboard), OpenRCA (best 11.34 %).

**Products.** HolmesGPT, k8sgpt, Robusta, Komodor, Azure SRE Agent and AWS DevOps Agent publish no score on these
benchmarks that we could find, so only their features can be compared (eval §35). Kavach is ahead where a fix must be
safe: a proof before a person approves, an undo when the fix does not hold, no channel for an attacker's text to its
model, learned fixes only through proof, and a rollback proven in a copy. They are ahead in reach: metric history and
traces (HolmesGPT), links to deploys (Azure SRE Agent, AWS DevOps Agent), cost and many clusters (Komodor, Robusta).

**Kavach's own measures** (no competitor publishes these): live faults 17/17 detected with 0 false alarms in 160 normal
checks; prompt-injection texts reaching the model 227/240 → 0/240; the same memory fault 0 vs 4 OOM kills with and
without Kavach; runtime attacks 5/5 isolated and verified with 0 false alarms; its 25 recorded faults 21-22/25.

## What is new

We checked what existing tools do before we claimed anything (k8sgpt, HolmesGPT, Robusta, Komodor, Kubernaut, Datadog Bits, Azure SRE Agent, AWS DevOps Agent, PagerDuty, Rootly, incident.io, Cleric, Falco Talon, Calico, Otterize, Steadybit; notes in eval §17).

| Capability | Kavach | Closest existing work |
|---|---|---|
| **Prompt injection has no channel to the model that plans**: logs, event messages and container commands reach the investigator only as typed fields (error class, trusted names, one-token slots) | attack texts reaching the model: **227/240 → 0/240**; on two attack sets not used for the design 168/180 → 3/180 and 90/90 → 3/90 (the 3 are a file path, not an instruction); 24/25 faults still solved; live: 0 attack words reached it | screens and classifiers flag suspicious text but still pass it on; the Dual-LLM / CaMeL idea is research, not in an SRE agent we found |
| **Learns new fixes from people, but only through proof**: a fix two people repeat becomes a candidate remedy that must pass the guards, a server dry run, a person's approval and live verification; never a Secret, RBAC, an image, a command or a delete | live: a quota raised twice by people became "pods x2", proposed on the third incident, approved, applied and **verified** | Kubernaut and PagerDuty learn from outcomes or responder steps; we found none that makes a learned action pass proof first |
| **Red-teams its own guards on a schedule; a weaker guard revokes all autonomy** | yes: new canaries every 6 h, 4 holes found and fixed | one-time red-team tools (garak); no scheduled self-test that controls autonomy found |
| **Each network fix ships an offline proof bundle**: the policies before and after, the recorded attack and benign flows, the exact evaluator and a 100-line checker. Anyone can re-check the fix with plain Python, without Kavach or the cluster; one changed byte breaks it | yes: live bundle 102/102 attack flows denied, 0/5 benign flows cut, re-checked with a Python that has no Kavach | policy tools show a preview inside their own product; we found none that gives a portable, re-checkable proof of a fix |
| **A network fix is proved against recorded attack traffic**, then verified live, then undone if it fails, in one loop | yes: 102/102 attack flows denied | Calico and Cilium preview policies on live traffic; Kubernaut verifies, without traffic replay or undo |
| **Packet floods that flow logs cannot count** | kernel counters per pod + Hubble for who started | flow tools see 4 events for 408,127 ping packets (measured) |
| LLM evidence must be **grounded** in tool outputs | yes: an invented quote makes the report "unsure" | most AI SRE tools show evidence; we found none that rejects ungrounded quotes |
| Verify after fix, memory of failed fixes, hash-chained audit, MCP guard, policy preview | yes, but **not new**: Kubernaut, Calico, Otterize and MCP guards have similar features | |

**Added in this release** (eval §34-§35; each one checked live through the controller; weaknesses against other tools in eval §35):

| Capability | What it does | Checked |
|---|---|---|
| Agentic memory for the investigator | full tool answers are stored outside the model's 8,192-token window; the model keeps notes and recalls only the lines it needs | public benchmark, development set: 25/40 → 27/40, right component 30/40 → 36/40 |
| Code and change views | read-only source search, and the diff of each service against its previous release | unit tests; benchmark §34.3 |
| Proof in a copy (D) | with `shadow_proof: true`, a pod-template fix is tried on a copy of the workload in a temporary namespace, next to an unchanged copy, before a person approves; a fix that fails in the copy never reaches the real workload | live: a memory fix proven, approved, applied and verified; a fix too small for the workload not proven and sent to a person, the real Deployment unchanged |
| `kavach check-change` (F) | checks a manifest against the live cluster before a merge: selectors, probe ports, memory below current use, server dry run | live: 3/3 faults found (exit 1); the fixed manifest passes (exit 0) |
| Temporary fixes are debt (G) | a raised limit is reviewed later and taken back, through approval and verification, when the peak use stayed low | live: 64Mi → 96Mi → back to 64Mi, verified |
| AI inference servers (H) | KV cache, queue, preemptions, GPU memory, model load, from vLLM-style metrics | live with a simulated server: alarm in 47 s, 1 → 2 replicas, verified |
| Runtime sensor (I) | Tetragon events: token reads, escape attempts, reverse shells, attack tools, miners; the pod is isolated | live with Tetragon: 5/5 attacks detected in 34-36 s, isolated and verified; 0 false alarms (109 before a rule fix) |
| Which change caused it | `recent_changes` and `kavach changes`: what changed in the namespace and who changed it (field managers), with each new revision's pod-template diff; a start failure right after a new revision is planned as `rollout_undo`, and the rollback is proven in a copy first | live: a bad image tag named as the change, rollback PROVEN IN A COPY, approved, applied, verified |
| Spec check against the live cluster | node selector, affinity and taints together, anti-affinity, probe ports and protocols, env service addresses, ServiceAccounts, volumes, requests vs node size, full quotas; in the investigator, in `kavach changes`, and in `check-change` before a merge | live: 3/3 planted faults found (exit 1); on the public benchmark it names the cause in 29 of 80 cases by rules alone |
| Will GitOps undo the fix? | a live fix to an object that Argo CD (self-heal) or Flux corrects is denied, and sent to Git instead; otherwise a person is warned | unit tests (Argo CD and Flux are not installed on the test cluster) |
| Rules first, then the model | Kavach runs every wide view itself before the investigator starts, and the model starts from their problems lines; it names a fault type from a 57-name taxonomy; an answer about an object no tool named gets one more round | public benchmark, see Measured results |
| Ingress to Gateway API (J) | `kavach migrate-ingress` translates the rules and proves each request reaches the same backend | example: 10/10 same routing; offline only |

## How Kavach uses Superlinked SIE

Seven SIE functions, each for a job that rules do badly:

| Job in the agent | SIE function | Model |
|---|---|---|
| **Investigate an incident with read-only tools** | `chat/completions` with tool calls | `Qwen/Qwen3.8-27B-FP8` (fallback `deepseek-ai/DeepSeek-V4.1-Flash-1017`) |
| Name the attack type from a flow summary | `extract` (classify) | `knowledgator/gliclass-instruct-large-v1.0` |
| Pick the failure reason | `decisions` (choice) | `fastino/GLiNER2.5-Decide` |
| Read the container name and exit code from events | `extract` (entities) | `urchade/gliner_multi-v2.1` |
| Choose the runbook | `score` (rerank, with an instruction) | `Qwen/Qwen3-Reranker-0.6B` |
| Similar past incidents; the injection screen's embedding half | `encode` (dense) | `BAAI/bge-m3` |
| Screen each plan for harmful content | `extract` (safe / unsafe) | `fastino/gliguard-LLMGuardrails-300M` |

Credits are spent with care: SIE is called per incident, never per flow; answers are cached; there is an hourly budget; the investigator runs at most 6 times per hour and costs about 300 credits (≈ $0.003) per incident (7,388 credits for the 25 benchmark faults). When SIE does not answer, Kavach falls back to local stand-ins and logs it. Kavach calls the SIE HTTP API directly (no SDK needed). Notes: [`docs/SIE_NOTES.md`](docs/SIE_NOTES.md).

## Safety model

| Kavach will never… | Because |
|---|---|
| change a protected namespace (`kube-system`, …) | `ProtectedNamespaceGuard` |
| apply a NetworkPolicy that cuts legitimate traffic | `BlastRadiusGuard` replays real recent flows through the policy first |
| run a change the API server would reject | `ApiDryRunGuard`: every change is first a server-side dry run |
| run a remedy that is not in the catalogue (delete, exec, shell) | 9 Commands, each with snapshot and undo |
| let a model act alone | the investigator only reads; its plans always need a person |
| follow instructions hidden in logs or events | the investigator's model gets logs, events and commands only as typed fields (`kavach/safety/provenance.py`); the text is also screened where it enters (taint tracking) |
| let a model's fix touch another workload | a model-proposed fix may only name the incident's namespace, workload, pods, node or a detector-reported IP (`Controller._bound`) |
| learn something unsafe | a learned fix only patches allowed kinds and fields, is HIGH risk (a person approves every use), and needs a server dry run and live verification |
| keep autonomy when a guard got weaker | the red-team kill switch (`GuardHealthGate`) |
| repeat a fix that failed before | incident memory blocks it and escalates |
| keep a fix that did not work | verification fails → every step is undone → a person is told |

Least-privilege RBAC ([`deploy/rbac.yaml`](deploy/rbac.yaml): no delete on workloads, no Secrets), modes as a kill switch (`observe`, `suggest` = default, `enforce`), everything Kavach creates is labelled `app.kubernetes.io/managed-by=kavach`, and an append-only audit log per run.

## Quickstart

Requirements: Docker, minikube, kubectl, Python 3.12, and an SIE API key (optional: without a key, local stand-ins are used and the investigator is off). The neural detectors run their ONNX models (same scores as the original TensorFlow and torch models, `tests/test_onnx_equivalence.py`); only retraining the models needs Python 3.8 (`requirements-train-py38.txt`).

```bash
pip install -r requirements.txt
export SIE_API_KEY=...            # Windows: setx SIE_API_KEY ...  (never commit it)

# 1. A cluster with Cilium (Hubble) and metrics-server, plus the demo shop
minikube start -p kavach --driver=docker --cni=cilium --memory=3500mb --cpus=4 --kubernetes-version=v1.30.0
minikube -p kavach addons enable metrics-server
kubectl --context kavach apply -f deploy/rbac.yaml -f deploy/demo/shop.yaml

# 2. Learn this cluster's normal behaviour (run while the shop is healthy)
python -m kavach calibrate

# 3. Prove the guards, then watch and propose fixes (suggest mode: nothing changes without you)
python -m kavach --config deploy/config.json redteam
python -m kavach --config deploy/config.json live --mode suggest --calibration models/site_calibration.kavach.json

# 4. The demo in the web console: run scenes, approve each fix in the browser
python -m kavach users add asha --role admin             # once (password asked, never echoed)
python -m kavach --config deploy/config.json ui          # opens http://127.0.0.1:8765

# 5. The tests (no cluster needed)
python -m pytest -q tests
node tests/e2e/console_e2e.mjs --python python           # browser test, headless Edge or Chrome
```

<details>
<summary><b>All commands</b></summary>

| Command | What it does |
|---|---|
| `python -m kavach ui` | Web console: run the demo scenes, approve or reject each fix, read the receipts |
| `python -m kavach live --mode suggest` | Run the agent on the live cluster (`--in-cluster --ticks 0` inside a pod) |
| `python -m kavach redteam [--accept]` | Attack Kavach's own guards; save the guard health that controls autonomy |
| `python -m kavach whatif -f <policy.yaml>` | Show what a NetworkPolicy would cut, from real traffic (exit code 1 for CI) |
| `python -m kavach check-change -f <manifest.yaml>` | Check a change against the live cluster before it ships: selectors, probe ports, memory below current use, server dry run (exit code 1 for CI) |
| `python -m kavach changes -n <namespace> [--minutes 60]` | What changed recently and who changed it, and each workload's spec checked against the cluster (exit code 1 on a spec problem) |
| `python -m kavach migrate-ingress -f <ingress.yaml> -o routes.yaml` | Translate Ingress to Gateway API HTTPRoutes and prove each request reaches the same backend |
| `python -m kavach propose` | Send unsafe plans through the guards; nothing executes |
| `python -m kavach receipt runs/<run>/audit.jsonl` | Write one fix receipt per incident |
| `python -m kavach proof runs/<run>/proofs` | Re-check the offline proof bundles of network fixes (or, without Kavach: `python -I verify.py` in a bundle) |
| `python -m kavach calibrate` / `models` / `replay` / `autonomy` | Calibrate, check the models, run on recorded data, show earned autonomy |
| `python tools/service_net_eval.py` | Make 17 faults live and measure detection, false alarms and the planned fix |
| `python tools/investigator_eval.py capture` / `run --models …` | Record cluster faults; compare LLMs on them |
| `python tools/own_text_check.py` | Check that Kavach's own texts never look like an injection |
| `python tools/demo.py` · `tools/selftest.py` · `tools/fault_injection.py` · `tools/node_fault.py` | Demo scenes, self-test, fault timings, node failure |
| `python tools/prevention_eval.py --minutes 14` | The same memory and disk faults with and without Kavach, side by side: OOM kills, evictions, ready time |
| `python tools/cloud_opsbench_eval.py run --structured [--slice slice_test] [--changes]` | The investigator on the public Cloud-OpsBench cases (development or held-out test set) |
| `python tools/new_features_live.py` · `tools/fix_debt_live.py` | Live checks of proof in a copy, check-change, inference alarms, and the revert of a temporary fix |
| `python tools/make_video.py slides` / `build` | Rebuild the demo video from the evidence files |

</details>

## Run Kavach inside the cluster

```bash
docker pull ghcr.io/icemberg/kavach:0.8.1                    # or build it: docker build -t ghcr.io/icemberg/kavach:0.8.1 .
                                                             # Python 3.12, CPU only, 757 MB, non-root, read-only root fs
minikube -p kavach image load ghcr.io/icemberg/kavach:0.8.1
kubectl create namespace kavach
kubectl apply -f deploy/rbac.yaml -f deploy/kavach.yaml
kubectl -n kavach create secret generic kavach-sie --from-literal=SIE_API_KEY=<your key>   # optional
kubectl -n kavach logs deploy/kavach -f
```

Or with Helm (hardened defaults, the watch cache on, optional leader election, sharding, Postgres, metrics):

```bash
helm install kavach charts/kavach --namespace kavach --create-namespace
```

It runs `kavach live --in-cluster --mode suggest` with its own ServiceAccount: it detects, investigates, plans and dry-runs every fix, and writes the audit log to a volume. Nothing changes until a person applies a fix. Reading Hubble and the packet counters needs `exec` into the Cilium agent pods (a Role in `kube-system` only); Hubble Relay avoids this in production. **Checked in the cluster** (`runs/incluster_20261203/`, eval §18): all 18 detectors load; an OOM loop got a memory fix that passed the guards and the API server's dry run; a Service selector typo was found by the LLM investigator (*"app: catalgo instead of app: catalog"*), so the guessed restart was dropped; and a false alarm on the load generator was explained instead of acted on. The first in-cluster run also found three flaws that the laptop could not show (Keras files saved on Windows, the config not loaded, a crash of the injection screen during an SIE outage), all fixed.

## Production at scale

`helm install kavach charts/kavach` installs the hardened agent (non-root, read-only filesystem, least-privilege
RBAC, startup and liveness probes). Each production feature is a setting, off until you switch it on
(details, settings and how each one was tested: [`docs/PRODUCTION.md`](docs/PRODUCTION.md)):

| Feature | What you get |
|---|---|
| Watch cache, sharding, leader election | thousands of pods without listing them every tick; namespaces split over shards; several replicas, one acts, and a **fence** checks leadership again right before every change |
| Postgres state | one append-only audit log, incident memory and autonomy ledger for all replicas and clusters |
| Hubble Relay, Prometheus, Loki | flows, metrics and logs from the stack you already run |
| GitOps | a fix becomes a **pull request** (Argo CD / Flux apply it after a merge) |
| Slack and PagerDuty | approve with ✅ in Slack; the on-call person is paged |
| SSO | the console signs in through your OIDC provider; groups map to roles |
| Signed proofs, signed images | Ed25519-signed proof bundles; images signed with Sigstore cosign, with an SBOM |
| Metrics and traces | `/metrics` for Prometheus, OpenTelemetry traces, a Grafana dashboard (`deploy/grafana/kavach-dashboard.json`) |

## Kavach console and Kavach Guard

`python -m kavach ui` opens a web console with accounts and roles (viewer, operator, approver, admin). People run the demo scenes on the live cluster, watch each incident move along its rail, and **approve or reject each change** with the evidence, the safety checks and similar past incidents in front of them. The approval gate stays in the controller: closing the page can never approve a change. Tested with a 64-check browser test in Edge and Chrome, including an axe-core accessibility audit (0 WCAG 2.1 AA violations), and end to end on the live cluster: the same test signs in as an approver, runs the ten scenes with real SIE, and approves only the fixes each scene expects (20/20 checks, [video](docs/video/kavach-console-e2e.mp4), eval §20, §23).

<p align="center">
  <img src="docs/assets/console-approval.png" alt="Kavach console on the live cluster: the agent asks a person to approve isolate_pod on the batch pod, with the risk, diagnosis, four passed safety checks and three similar past incidents" width="100%">
</p>

**Kavach Guard** is an MCP server for other AI agents (Claude Code, IDE agents, CI bots): they ask Kavach before they touch the cluster. Nine read-only tools: `check_action` (is this `kubectl` command allowed?), `whatif_networkpolicy`, `check_plan`, `service_graph`, `list_incidents`, `get_receipt`, `root_causes`, `detector_status`, `autonomy_status`.

```bash
claude mcp add kavach-guard -- python -m kavach.mcp_server
```

<details>
<summary><b>Detection catalogue (20 detectors, 17 on by default)</b></summary>

| Detector | Kind | Catches | Alone? |
|---|---|---|---|
| `flow_ann`, `flow_random_forest` | Keras ANN, RandomForest on flow features. **Off by default** (eval §25): the ANN learned one network's IP addresses and ports; the RandomForest's only transferable signal was bytes and durations, which Hubble does not report | network anomalies | no |
| `host_behaviour` | per workload and minute: IsolationForest + a per-feature tail score, trained on the cluster's own normal traffic (no labels); replaced the per-flow IsolationForest, which needed byte counts Hubble does not report (eval §24) | unusual workload behaviour, with the reason ("16 new peer/port pairs") | no |
| `traffic_gnn_lstm` | PyTorch Geometric GNN + LSTM over traffic graphs. **Off by default** (eval §25): its threshold flags every minute and it names no host | cluster-wide traffic anomalies | no (adds confidence) |
| `attack_type_rules` | rules on requests (bytes, or packets when bytes are missing) | port scan, DDoS, ICMP flood | yes |
| `service_contract` | learned allow-list of who talks to whom + volume baseline | scans, sweeps, new-service access, C2 beacons, DNS tunnels | yes |
| `tcp_handshake` | Hubble TCP flags + learned handshake time and load per server | refused, unanswered, slow; rising latency and failures (prediction); fan-out; SYN flood; distributed flood | yes |
| `packet_rate` | kernel packet counters per pod vs its own rate | ICMP, UDP and other packet floods | yes |
| `connectivity_baseline` | learned working connections + Hubble drops | lost connections | yes |
| `pod_failure_lstm`, `pod_status_rules` | Keras LSTM; rules on status and events | failing pods; CrashLoop, OOM, bad image, probe, unschedulable | yes |
| `resource_anomaly` | gradient boosting (CPU, memory) | CPU and memory pressure | memory: yes; CPU: no, a supporting vote (alone it was noise; the CPU forecast catches a CPU hog first, eval §27) |
| `exhaustion_forecast` | trend to the container limit | memory or CPU running out (prediction) | yes |
| `disk_forecast` | trend on kubelet stats | disk nearly full or full soon (prediction) | yes |
| `node_conditions` | node conditions | NotReady, pressure, cordon | yes |
| `k8s_events`, `service_endpoints`, `log_errors` | Warning events; ready endpoints; error lines vs the workload's baseline | mounts, quota, admission, sandbox, evictions; no ready pod, DNS; error bursts, panics | yes |
| `runtime_sensor` | Tetragon process and kernel events (exec, file open, connect), read from the Tetragon export; idle until `tetragon: true` | a read of a service-account token or a host secret, a container escape attempt, a reverse shell, attack tools, crypto miners | yes |
| `inference_health` | Prometheus metrics of vLLM-style inference servers (`inference_targets`) | KV cache full, requests waiting, preemptions, GPU out of memory, a model that does not load | yes |

</details>

## Limitations

We state these openly, because an operator needs to know them before trusting the agent. Every number is in [`docs/DETECTION_EVAL.md`](docs/DETECTION_EVAL.md).

| Limitation | What it means |
|---|---|
| One laptop cluster | All live tests ran on minikube (one node; the two-node tests passed, including a live cordon). Scale was measured with 3,000 KWOK fake pods, not real workloads. A large cluster will be noisier. |
| Some attacks are invisible to Kavach | HTTP floods inside one allowed connection, slowloris, ARP spoofing below the pod network. Container escape and other process-level attacks need the runtime sensor (Tetragon, `deploy/tetragon/`). Its quarantine cuts the pod's network only: a miner or a shell keeps running until a person stops it. On a node inside Docker (minikube) Tetragon cannot link file reads to a pod, so a token read is caught from the command (`cat .../token`), not from the read itself. |
| Network models on unseen captures | `host_behaviour` flags 12/12 attacker hosts in the AssureMOSS captures, but also 52 innocent hosts, so it ranks workloads and every network fix needs a person. |
| A bigger limit only delays a real memory leak | Kavach raises the limit once; if the pod comes back to the new limit, it sends the leak to a person instead of raising again (eval §28). The code must be fixed. |
| The injection screen is a speed bump | 72/80 fresh attacks reach a person, 8 pass; 30/80 hard benign texts (mostly pull requests that discuss attacks) also go to a person. Since 0.8.1 the investigator's model does not read that text at all (typed fields); the catalogue, guards and approval stay the defence for everything else. |
| The LLM investigator on a public benchmark | On 40 fresh public Cloud-OpsBench cases it solves 34/40 (85 %); on the development and test sets the component and exact fault type are right in 36/40. A node's network fault is still hard when the only evidence is timeouts to one service on that node (performance 10/15 over three sets; eval §37). Code defects need the source (`source_roots`) and its previous release. On its own 25 recorded faults it solves 21-22/25; the misses differ from run to run. |
| Parts shaped by the public benchmark | The 57 fault-type names are the benchmark's own taxonomy (used only when a fault list is passed); the source diff's "previous release" is rebuilt from the benchmark's copies; some rules were added after benchmark misses and were tested mainly on one application. The full list is in eval §36.5. |
| A small model is not cheaper here | Qwen3.5-4B alone solved 13/25 at 17,513 credits, against 25/25 at 7,388 for the 27B model: SIE bills both about the same per token and the small model needs more. Kavach keeps the 27B model (eval §29). |
| A big legal transfer can look like a packet flood | The fix is HIGH risk and needs a person, so the cost is one look, not an outage. |
| Smooth latency growth was tested only in unit tests | This kernel has only the `fq_codel` queue discipline (no `netem`, `tbf` or `htb`), so packets cannot be slowed down smoothly; a rising failure share was tested live. |
| Production features were tested against stand-ins | GitOps, Slack, PagerDuty and single sign-on were tested against local servers that follow the public APIs, and leader election against a fake Lease API, not against your accounts or a multi-replica production cluster ([`docs/PRODUCTION.md`](docs/PRODUCTION.md)). |

## Earlier work and what is new

Kavach starts from the author's 2025 project, an AI agent for predicting and fixing Kubernetes cluster problems. That project trained the models and started a remediation agent, but did not finish it. The original code is kept in [`legacy/`](legacy/) (only its file paths were changed), and a reproducible audit of every original model is in [`docs/model_audit/REPORT.md`](docs/model_audit/REPORT.md). New in Kavach: everything else, including the agent loop, all SIE use, the LLM investigator, the live adapters, 13 of the 20 detectors, the forecasts, root-cause localization, the guard chain, verification with undo, the red team, the console, the MCP server, the in-cluster package and the tests.

<details>
<summary><b>Project layout</b></summary>

```text
kavach/
  domain/ ports/          data types and the interfaces the core depends on
  detectors/              one adapter per model, rules, baselines, forecasts, calibration, health
  correlation.py          signals -> incidents -> diagnosis (SIE)
  rootcause.py            service graph and root-cause localization
  investigator.py         LLM investigator (read-only tools, grounding, screened outputs)
  redteam.py              guard self-red-teaming and the autonomy kill switch
  remedies/               9 reversible Commands with snapshot and undo
  safety/                 guards, injection screen, own-text filter, approval and autonomy
  verification.py         immediate and eventual proof
  controller.py           the loop
  console/ mcp_server.py  web console; Kavach Guard MCP server
  adapters/               Kubernetes, Hubble + packet counters, SIE (incl. chat), replay, in-memory, stand-ins
models/                   model files + manifest (sha256) + calibration + red-team baseline
deploy/                   RBAC, in-cluster manifests, config, demo shop and faults
Dockerfile                the agent image
tools/                    evaluations, demo, self-test, fault injection, video
tests/                    unit, integration and browser tests (no cluster needed)
docs/                     design, evaluation, requirements, SIE notes, model audit, video, images
legacy/                   the original 2025 prototype (models, notebooks, reports)
runs/                     evidence: audit logs, receipts, evaluation output
```

</details>

## Documentation

- [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md): every requirement and where Kavach meets it
- [`docs/DETECTION_EVAL.md`](docs/DETECTION_EVAL.md): how good detection, prediction, the investigator and the guards are, and how each was measured
- [`docs/DESIGN.md`](docs/DESIGN.md): HLD, LLD and design patterns
- [`docs/SIE_NOTES.md`](docs/SIE_NOTES.md): how SIE works and how Kavach uses it
- [`docs/DATA.md`](docs/DATA.md): the training and test data of each model, the splits, and where to download the network captures
- [`docs/model_audit/REPORT.md`](docs/model_audit/REPORT.md): the audit of the original models
- [`docs/deck/kavach-deck.pptx`](docs/deck/kavach-deck.pptx): the product deck (PowerPoint)

## License

Apache License 2.0: see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Third-party fonts, the axe-core test library and
the public datasets in `data/external/` keep their own licences (listed in `NOTICE`).
