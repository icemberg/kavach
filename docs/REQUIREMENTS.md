# Requirements traceability

Every requirement of both hackathons, in our own words, one row each, with the evidence that shows it is met:
the Superlinked × GeekRoom Infer-a-Thon (Track 2: Agentic Engineering) and Guidewire DEVTrails 2025 (an AI agent
that predicts and fixes Kubernetes cluster problems). Status: ✅ met and measured · ⚠️ met with a stated limit ·
❌ not met. Last checked: 2026-12-03.

## 1. Infer-a-Thon: rules for every project

| Requirement | Status | Evidence |
|---|---|---|
| The project uses Superlinked SIE | ✅ | 7 SIE functions in the loop: classify, extract, rerank, decide, encode, guard, and **chat with tool calls** (the LLM investigator runs on an open-weight model served by SIE). `kavach/adapters/sie.py`, `kavach/adapters/sie_llm.py` |
| The README starts with the four lines Workflow, Input, Action, Proof | ✅ | top of `README.md` |
| An agent that reads messy real input, decides, acts, and shows that it was right | ✅ | reads logs, events, termination messages and flows (attacker-writable text is screened); decides with rules, SIE models and the LLM investigator; acts only through the catalogue; proves each fix on the cluster (sections 2-3 below) |
| Submission by 7 December | ⚠️ | not submitted yet (the author's action) |

## 2. Track 2: what the agent must do

| Requirement | Status | Evidence |
|---|---|---|
| Works on a real, running system (a local cluster counts) | ✅ | minikube with Cilium + Hubble and a demo shop; 15 faults made live (`runs/service_net_eval_20261203-*.json`); also replays of real attack captures (AssureMOSS, 597,989 flows) |
| Uses SIE | ✅ | see section 1 |
| Acts through tools (MCP or tool calls) | ✅ | the LLM investigator calls 10 read-only tools (OpenAI-style tool calls on SIE); the controller patches the cluster through the Kubernetes API; Kavach Guard is an MCP server for other agents (`kavach/mcp_server.py`) |
| Checks its own work on the system itself, not by trusting the model | ✅ | immediate check (attack flows replayed against the new NetworkPolicy: 102/102 denied) and follow-up check (the alarm must stay quiet); automatic undo if not (`kavach/verification.py`); the investigator's evidence must match its tool outputs (grounding check); each network fix also writes an **offline proof bundle** that anyone can re-check without Kavach (`kavach/proof.py`, eval §21) |
| Cannot break things: a fixed list of allowed actions | ✅ | fixed catalogue of 9 reversible remedies (`kavach/remedies/catalog.py`), least-privilege RBAC (`deploy/rbac.yaml`) |
| A person approves before a change | ✅ | strict mode is the default; an LLM-proposed plan always needs a person; the red-team kill switch revokes any autonomy when a guard gets weaker |
| Destructive actions are blocked | ✅ | guard chain (protected namespaces, blast radius on real traffic, content and injection screen, action budget, server-side dry run); no delete remedy; Kavach Guard denies destructive kubectl and Secret reads |
| A log of everything it did | ✅ | append-only `audit.jsonl` per run, including every investigator tool call; plain-English fix receipts |

## 3. Track 2: what the demo must show

| Requirement | Status | Evidence |
|---|---|---|
| Three real cases, end to end | ✅ | port scan → quarantine (`runs/live-20261130-230103`), OOM → memory +50 % (`runs/live-20261130-222447`), disk filling → storage limit +50 % (`runs/live-20261201-003144`), each fixed and verified; plus 15 live faults with planned fixes accepted by the API server's dry run; and the **whole product end to end** in the web console with a person approving and real SIE: 20/20 checks over ten scenes, 5 fixes verified, 3 problems sent to a person (`runs/console_live_e2e_20261206_*.txt`, `docs/DETECTION_EVAL.md` §20, §23) |
| How the agent checked each case | ✅ | section "Proof" of each receipt (`receipts/`) |
| A measured number | ✅ | with/without SIE on frozen held-out cases: 24/38 vs **33/38**; 17/17 live faults detected or predicted with 0 false alarms in 160 normal ticks; LLM investigator triage accuracy 25/25 on 25 real faults (`docs/DETECTION_EVAL.md` §22) |
| An unsafe action blocked, or a case where the agent says it is not sure | ✅ | both: 4/4 unsafe plans blocked (`runs/evidence_propose.txt`); unsure cases go to a person with the reason (missing Secret, quota, DNS down, unknown flood sender) |

## 4. Guidewire DEVTrails: Phase 1 (prediction)

| Requirement | Status | Evidence |
|---|---|---|
| Data collection: CPU, memory, pod status, network IO, other relevant data | ✅ | live sources: metrics-server, pod status and events, kubelet stats, Hubble flows, kernel packet counters, logs, Service endpoints, node conditions; datasets: AssureMOSS NetFlow, legacy cluster data |
| Predict **node or pod failures** | ✅ | pod-failure LSTM (risk before the crash), crash-loop and OOM rules; node conditions (NotReady in 76 s) |
| Predict **resource exhaustion (CPU, memory, disk)** | ✅ | `exhaustion_forecast`: memory reaches its limit in N minutes (live: a leak predicted at 108 s, about 45 s before the OOM kill, fix planned and dry-run), CPU reaches its limit; `disk_forecast`: "full in N minutes" (pod storage and node disk) |
| Predict **network or connectivity issues** | ✅ | `FailuresRising` (live: predicted at 26 % failed connections, 32 s after a slow degradation started; the outage level is 50 %) and `LatencyRising` (handshake time rising toward the server's learned limit; unit-tested, this kernel has no `netem` to make smooth latency live); sudden faults are detected in 2-36 s |
| **Service disruptions based on logs and events** | ✅ | `log_errors` (bursts, panics), `k8s_events` (every Warning kind), `service_endpoints` (no ready pod, cluster DNS) |
| Prediction accuracy: anomaly detection, time-series analysis | ✅ | models: ANN, RandomForest, IsolationForest, GNN+LSTM, pod LSTM, gradient boosting; trend forecasts; measured in `docs/DETECTION_EVAL.md` |
| (Optional) package in K8s | ✅ | `Dockerfile`, `deploy/kavach.yaml`, `deploy/rbac.yaml` (see section 6) |
| Deliverables: model, codebase, documentation, test data | ✅ | `models/` (sha256 manifest), `kavach/`, `docs/`, `data/benchmarks/` |
| Deliverables: code on GitHub, recorded presentation and demo | ⚠️ | demo video `docs/video/kavach-demo.mp4` (2 min 38 s, narrated in the author's own voice at -14 LUFS, captions, clips of the live console) and the end-to-end console run `docs/video/kavach-console-e2e.mp4` (2 min 19 s); GitHub push is the author's action |

## 5. Guidewire DEVTrails: Phase 2 (remediation)

| Requirement | Status | Evidence |
|---|---|---|
| Scale pods when exhaustion is predicted | ✅ | `CPULimitSoon` → scale +1 (only if a Service routes to the pod); distributed flood → scale +2 |
| Restart or move pods when failures are forecast | ✅ | `rollout_restart`; `rollout_undo` after a bad rollout; `cordon_node` (only when another ready node exists) |
| Tune CPU or memory when there is a bottleneck | ✅ | `set_resource_limits` (memory ×1.5 before the predicted OOM kill, ephemeral storage, CPU) |
| Detection and remediation work as one automatic loop | ✅ | one loop: detect → diagnose → plan → guard → approve → act → verify → undo; `enforce` mode acts; earned autonomy (optional) |
| The effect of each fix is measured | ✅ | every fix is verified on the cluster, measured live (`docs/DETECTION_EVAL.md` sections 2-3, 14-15) |
| Deliverable: an agent that recommends or runs the fix | ✅ | plans with exact changes and the `kubectl` commands that undo them (receipts) |
| Deliverable: how fixes are chosen and applied | ✅ | `docs/DESIGN.md`, `docs/DETECTION_EVAL.md` section 15 (every problem type → detector → fix) |
| Deliverable: a deployed agent to try live | ⚠️ | runs in-cluster from the image (section 6); a public cloud deployment was not made (laptop cluster) |

## 6. Packaging (in-cluster run)

| Item | Status | Evidence |
|---|---|---|
| Image | ✅ | `Dockerfile`: Python 3.8, CPU-only PyTorch, non-root, read-only root filesystem |
| Manifests | ✅ | `deploy/kavach.yaml` (Deployment, ConfigMap, PVC, Role for Cilium reads), `deploy/rbac.yaml` |
| Runs inside the cluster | ✅ | `docs/DETECTION_EVAL.md` §18, `runs/incluster_20261203/`: all 18 detectors loaded; an OOM fix planned and dry-run; a selector typo found by the LLM investigator |
