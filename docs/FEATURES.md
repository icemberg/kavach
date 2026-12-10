# How Kavach works, and what is new

The design, the agent loop, every detector and fix, what is new against existing tools, and the safety model. Back to the [README](../README.md).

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

The core uses ports and adapters: the same controller runs on the live cluster, inside the cluster, on recorded datasets and in the test suite. Design: [`docs/DESIGN.md`](DESIGN.md).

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

Every problem type, the detector that finds it, and the fix Kavach proposes. Full table with the live result of each row: [`docs/DETECTION_EVAL.md`](DETECTION_EVAL.md) section 15. Every product requirement, one per row, with its evidence: [`docs/REQUIREMENTS.md`](REQUIREMENTS.md).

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
| Will GitOps undo the fix? | a live fix to an object that Argo CD (self-heal) or Flux corrects is denied, and sent to Git instead; otherwise a person is warned | live with Argo CD v3.6.6: self-heal undid a hand change in 2.2 s, and the live fix was denied; Flux in unit tests only |
| Rules first, then the model | Kavach runs every wide view itself before the investigator starts, and the model starts from their problems lines; it names a fault type from a 57-name taxonomy; an answer about an object no tool named gets one more round | public benchmark, see Measured results |
| Ingress to Gateway API (J) | `kavach migrate-ingress` translates the rules and proves each request reaches the same backend | example: 10/10 same routing; offline only |
| GitOps: the fix goes to Git by itself | when a planned fix touches an object that Argo CD or Flux owns, Kavach opens a pull request instead of changing the cluster (`gitops_route_owned`, on by default when a repository is set); other objects are changed live as before | live with Argo CD v3.6.6: the fix became a pull request (sent to a local stand-in for the GitHub API) and the cluster was unchanged |
| GitLab merge requests | the same Git flow on GitLab (`gitops_provider: gitlab`): open, check, close and comment on a merge request through the GitLab API v4 | tests against a local server that follows the GitLab API |
| Links to deploys | `recent_changes` also lists Argo CD syncs (with the Git revision) and Flux applies in the namespace | live: the Argo CD sync at revision 8727e1628d14 was listed; Flux in unit tests |
| Metric history | the investigator can read the last hour of CPU, memory, restarts, network errors, HTTP 5xx and p95 latency from Prometheus (read-only range queries), and sees jumps against the earlier median | unit tests (no Prometheus on the test cluster) |
| Latency per node pair | handshake latency for each pair of pods: when most servers on one node are slow, Kavach names the node and the side (receiving or sending), not one pod | live on 2 nodes with a simulated fault (dropped SYNs, because this kernel has no `netem`): "node kavach-m02: 2 of its 2 servers are slow … receiving side"; a fault on one pod of a node was not clear enough and is not claimed |
| A cleaner core | the CLI and the controller are split into small modules; detectors and readers are joined in one place (`connect()`, `registry.get()`), and the investigator has a typed port | 658 tests pass; `__main__` 834 → 157 lines, controller 921 → 566 lines |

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

Credits are spent with care: SIE is called per incident, never per flow; answers are cached; there is an hourly budget; the investigator runs at most 6 times per hour and costs about 300 credits (≈ $0.003) per incident (7,388 credits for the 25 benchmark faults). When SIE does not answer, Kavach falls back to local stand-ins and logs it. Kavach calls the SIE HTTP API directly (no SDK needed). Notes: [`docs/SIE_NOTES.md`](SIE_NOTES.md).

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

Least-privilege RBAC ([`deploy/rbac.yaml`](../deploy/rbac.yaml): no delete on workloads, no Secrets), modes as a kill switch (`observe`, `suggest` = default, `enforce`), everything Kavach creates is labelled `app.kubernetes.io/managed-by=kavach`, and an append-only audit log per run.

## Earlier work and what is new

Kavach starts from the author's 2025 project, an AI agent for predicting and fixing Kubernetes cluster problems. That project trained the models and started a remediation agent, but did not finish it. The original code is kept in [`legacy/`](../legacy/) (only its file paths were changed), and a reproducible audit of every original model is in [`docs/model_audit/REPORT.md`](model_audit/REPORT.md). New in Kavach: everything else, including the agent loop, all SIE use, the LLM investigator, the live adapters, 13 of the 20 detectors, the forecasts, root-cause localization, the guard chain, verification with undo, the red team, the console, the MCP server, the in-cluster package and the tests.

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
