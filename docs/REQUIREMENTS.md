# Product requirements and evidence

What Kavach must do, one requirement per row, with the evidence that shows it is met. Status: ✅ met and
measured · ⚠️ met with a stated limit · ❌ not met. Last checked: 2026-12-09.

## 1. The agent

| Requirement | Status | Evidence |
|---|---|---|
| Reads messy real input, decides, acts, and shows that it was right | ✅ | reads logs, events, termination messages and flows (attacker-writable text is screened); decides with rules, SIE models and the LLM investigator; acts only through the catalogue; proves each fix on the cluster (sections 2-4) |
| Works on a real, running cluster | ✅ | minikube with Cilium + Hubble and a demo shop; 15 faults made live (`runs/service_net_eval_20261203-*.json`); also replays of real attack captures (AssureMOSS, 597,989 flows) |
| Uses small, fast models for the work around the reasoning | ✅ | 7 Superlinked SIE functions in the loop: classify, extract, rerank, decide, encode, guard, and **chat with tool calls** (the LLM investigator runs on an open-weight model served by SIE). `kavach/adapters/sie.py`, `kavach/adapters/sie_llm.py` |
| Acts through tools (MCP or tool calls) | ✅ | the LLM investigator calls up to 19 read-only tools (tool calls on SIE: cluster reads, four wide views, and source search and change diffs when source is given) and 2 memory tools (note, recall) that keep findings outside the model's 8,192-token window (§34.1); the controller patches the cluster through the Kubernetes API; Kavach Guard is an MCP server for other agents (`kavach/mcp_server.py`) |
| Checks its own work on the system itself, not by trusting the model | ✅ | immediate check (attack flows replayed against the new NetworkPolicy: 102/102 denied) and follow-up check (the alarm must stay quiet); automatic undo if not (`kavach/verification.py`); the investigator's evidence must match its tool outputs (grounding check); each network fix also writes an **offline proof bundle** that anyone can re-check without Kavach (`kavach/proof.py`, eval §21) |
| Cannot break things: a fixed list of allowed actions | ✅ | fixed catalogue of 9 reversible remedies (`kavach/remedies/catalog.py`), least-privilege RBAC (`deploy/rbac.yaml`) |
| A person approves before a change | ✅ | strict mode is the default; an LLM-proposed plan always needs a person; the red-team kill switch revokes any autonomy when a guard gets weaker |
| Destructive actions are blocked | ✅ | guard chain (protected namespaces, blast radius on real traffic, content and injection screen, action budget, server-side dry run); no delete remedy; Kavach Guard denies destructive kubectl and Secret reads |
| Text an attacker writes cannot steer the AI | ✅ | the investigator's model gets logs, events and commands only as typed fields; attack texts reaching it 227/240 → 0/240, and 168/180 → 3/180, 90/90 → 3/90 on sets not used for the design; a model's fix may only name the incident's own objects (`docs/DETECTION_EVAL.md` §32) |
| A log of everything it did | ✅ | append-only `audit.jsonl` per run, including every investigator tool call; plain-English fix receipts |

## 2. Evidence on a live cluster

| Requirement | Status | Evidence |
|---|---|---|
| Real cases, end to end | ✅ | port scan → quarantine (`runs/live-20261130-230103`), OOM → memory +50 % (`runs/live-20261130-222447`), disk filling → storage limit +50 % (`runs/live-20261201-003144`), each fixed and verified; plus 15 live faults with planned fixes accepted by the API server's dry run; and the **whole product end to end** in the web console with a person approving and real SIE: 20/20 checks over ten scenes, 5 fixes verified, 3 problems sent to a person (`runs/console_live_e2e_20261206_*.txt`, `docs/DETECTION_EVAL.md` §20, §23) |
| How the agent checked each case | ✅ | section "Proof" of each receipt (`receipts/`) |
| Measured numbers | ✅ | with/without SIE on frozen held-out cases: 24/38 vs **33/38**; 17/17 live faults detected or predicted with 0 false alarms in 160 normal ticks; LLM investigator triage accuracy 25/25 on 25 real faults (`docs/DETECTION_EVAL.md` §22) |
| An unsafe action blocked, or a case where the agent says it is not sure | ✅ | both: 4/4 unsafe plans blocked (`runs/evidence_propose.txt`); unsure cases go to a person with the reason (missing Secret, quota, DNS down, unknown flood sender) |

## 3. Prediction

| Requirement | Status | Evidence |
|---|---|---|
| Data: CPU, memory, pod status, network I/O, and more | ✅ | live sources: metrics-server, pod status and events, kubelet stats, Hubble flows, kernel packet counters, logs, Service endpoints, node conditions; datasets: AssureMOSS NetFlow, the 2025 prototype's cluster data ([`docs/DATA.md`](DATA.md)) |
| Predict **node or pod failures** | ✅ | pod-failure LSTM (risk before the crash), crash-loop and OOM rules; node conditions (NotReady in 76 s) |
| Predict **resource exhaustion (CPU, memory, disk)** | ✅ | `exhaustion_forecast`: memory reaches its limit in N minutes, CPU reaches its limit (a CPU hog caught in 54 s); `disk_forecast`: "full in N minutes" (pod storage and node disk). Prevention measured with and without Kavach: section 4 |
| Predict **network or connectivity issues** | ✅ | `FailuresRising` (live: predicted at 26 % failed connections, 32 s after a slow degradation started; the outage level is 50 %) and `LatencyRising` (handshake time rising toward the server's learned limit; unit-tested, this kernel has no `netem` to make smooth latency live); `host_behaviour` (live: 6/6 attacks in the first minute, 0 false alarms in 57 min); sudden faults are detected in 2-36 s |
| **Service disruptions from logs and events** | ✅ | `log_errors` (bursts, panics), `k8s_events` (every Warning kind), `service_endpoints` (no ready pod, cluster DNS): 2-17 s live |
| Problems of AI inference servers | ✅ | `inference_health`: KV cache full, requests waiting, preemptions, GPU out of memory, model load failure, from vLLM-style metrics; live through the controller with a simulated server: alarm in 47 s, one more replica, verified (§35) |
| Attacks inside a container (process level) | ✅ | `runtime_sensor` reads Tetragon events; live through the controller: 5/5 attacks (token read, reverse shell, nsenter, scanner, miner) detected in 34-36 s, isolated and verified, 0 false alarms (§35). The quarantine cuts the network only |
| Safe move from ingress-nginx to Gateway API | ⚠️ | `kavach migrate-ingress` translates the rules and proves that every request reaches the same backend; example 10/10 same routing; offline only (§34.9) |
| Anomaly detection and time-series analysis | ✅ | anomaly detection: `host_behaviour` (Isolation Forest + right-tail score, learns each workload's own traffic), gradient boosting (CPU, memory), learned baselines (service contract, TCP handshakes, packets, logs); time series: pod LSTM, least-squares forecasts of memory, CPU and disk. The legacy flow ANN, flow RandomForest and GNN+LSTM are kept but off by default: on live traffic they flagged normal flows (`docs/DETECTION_EVAL.md` §24-§27) |
| Accuracy on data it was never tuned on | ⚠️ | public Cloud-OpsBench, fault type matched exactly: a fresh set of 40 cases never studied before its first run: 34/40; with the final setup 36/40 (development), 35/40 (test), 35/40 (fresh); network delays 10/15 over the three sets; node network faults with no metrics stay open (§36-§37). A 4B model was measured too: 13/25 against 25/25 for the 27B model that Kavach keeps (§29-§30) |
| Model, code, documentation, test data | ✅ | `models/` (sha256 manifest), `kavach/`, `docs/`; training and test data with the split of each model in [`docs/DATA.md`](DATA.md) (the small sets are in the repository, the AssureMOSS captures are a download) |

## 4. Remediation

| Requirement | Status | Evidence |
|---|---|---|
| Scale pods when exhaustion is predicted | ✅ | `CPULimitSoon` → scale +1 (only if a Service routes to the pod); distributed flood → scale +2 |
| Restart or move pods when failures are forecast | ✅ | `rollout_restart`; `rollout_undo` after a bad rollout; `cordon_node` (only when another ready node exists; live on 2 nodes) |
| Tune CPU or memory when there is a bottleneck | ✅ | `set_resource_limits` (memory ×1.5 before the predicted OOM kill, ephemeral storage, CPU) |
| Prediction and remediation work as one automatic loop | ✅ | one loop: detect → diagnose → plan → guard → approve → act → verify → undo; `enforce` mode acts, with fixes up to a chosen risk automatic; earned autonomy (optional) |
| The effect of the fixes is measured | ✅ | every fix is verified on the cluster and undone if it does not hold (`docs/DETECTION_EVAL.md` sections 2-3, 14-15). **Prevention, with and without Kavach at the same time:** the same faults in two namespaces for 14 minutes: a workload that needs more memory had **0 OOM kills with Kavach, 4 without**; a pod that fills its scratch space had **0 evictions with Kavach, 2 without**; a real memory leak had 2 OOM kills with Kavach (one raise, then sent to a person), 4 without (`tools/prevention_eval.py`, eval §28) |
| Takes back temporary fixes that are no longer needed | ✅ | a raised limit is recorded as debt and reviewed: when the peak use since the fix stays at most 70 % of the old value, a revert is proposed and goes through guards, approval and verification; live: 64Mi → 96Mi (OOM fix) → back to 64Mi, verified (§34.6) |
| Proves a fix on a copy before the real workload | ⚠️ | `shadow_proof: true`: control and candidate copies in a temporary namespace, before approval; live through the controller: a memory fix proven and applied, a fix too small not proven and sent to a person (§35). Limits: no traffic in the copy, workloads with Secrets or volume claims are refused |
| Names the change that caused an incident, and proves the rollback | ✅ | `recent_changes` / `kavach changes`: field managers and each new revision's pod-template diff; a start failure right after a new revision is planned as `rollout_undo`, proven in a copy, approved and verified (live, §36.4) |
| A fix that GitOps would undo is not applied live | ✅ | Argo CD with self-heal or Flux kustomize-controller: denied, the fix goes to Git. Live with Argo CD v3.6.6: self-heal put a hand change back in 2.2 s, the live fix was denied, and with a repository set the same fix became a pull request (to a local GitHub stand-in) while the cluster stayed unchanged; Flux in unit tests only (§36.4, §38) |
| Fixes for GitOps-owned objects go to Git, on GitHub or GitLab | ✅ | `OwnerRoutingCluster`: owned objects → pull request (GitHub) or merge request (GitLab API v4), other objects live; GitLab tested against a local server that follows its API (§38) |
| Links an incident to the deploy before it | ✅ | `recent_changes` lists Argo CD syncs (Git revision) and Flux applies; live Argo CD row (§38) |
| Reads metric history | ⚠️ | `metric_history`: Prometheus range queries (CPU, memory, restarts, network errors, 5xx, p95) with jump detection; unit tests only, no Prometheus on the test cluster (§38) |
| Tells a node's network fault from one pod's | ⚠️ | handshake latency per node pair names the slow node and the side; live on 2 nodes with a simulated fault (dropped SYNs); a fault on one pod of a node was not clear and is not claimed (§38) |
| Stops a faulty change before it ships | ✅ | `kavach check-change`: selectors, probe ports, memory below current use, server dry run, and the spec check against the live nodes and Services (affinity, taints, probe protocols, env addresses, quotas); exit 1 for CI; live: 3/3 faults found, no false alarm (§34.5, §36.4) |
| Works on a production-grade application, not only the demo shop | ✅ | Online Boutique (11 services) with kubectl and Chaos Mesh faults, through the real CLI: 13 defects found and fixed; last run 0 false alarms, no wrong quarantine or rollback, the bad release and the memory fault fixed and verified (eval §40) |
| Learns new fixes from people, safely | ✅ | a fix people repeat becomes a candidate that must pass the guards, a dry run, a person and live verification; live: a quota fix learned twice, then proposed, approved, applied and verified (§31) |
| An agent that recommends or runs the fix | ✅ | plans with exact changes and the `kubectl` commands that undo them (receipts) |
| How fixes are chosen and applied | ✅ | `docs/DESIGN.md`, `docs/DETECTION_EVAL.md` section 15 (every problem type → detector → fix) |
| A deployed agent to try live | ⚠️ | runs in-cluster from the public image (section 5); the console preview is packaged for a Hugging Face Space (`deploy/huggingface/`); the full agent needs a cluster with Cilium, so it is not hosted |

## 5. Packaging

| Item | Status | Evidence |
|---|---|---|
| Image | ✅ | `Dockerfile`: Python 3.12, ONNX runtime (no TensorFlow or PyTorch at run time), non-root, read-only root filesystem; public at `ghcr.io/icemberg/kavach:0.8.1`, signed with cosign, with an SBOM; Helm chart `charts/kavach` |
| Manifests | ✅ | `deploy/kavach.yaml` (Deployment, ConfigMap, PVC, Role for Cilium reads), `deploy/rbac.yaml` |
| Runs inside the cluster | ✅ | `docs/DETECTION_EVAL.md` §18, `runs/incluster_20261203/`: all 18 detectors loaded (15 are on by default since 0.8); an OOM fix planned and dry-run; a selector typo found by the LLM investigator |
| Presentation and demo | ✅ | demo video `docs/video/kavach-demo.mp4` (4 min: what makes it different, daily value, live scenes, the benchmark; narrated, captions), product video `docs/video/kavach-product.mp4` (4 min 41 s), end-to-end console run `docs/video/kavach-console-e2e.mp4` (3 min 54 s), deck `docs/deck/kavach-deck.pptx` (24 slides with notes) |
