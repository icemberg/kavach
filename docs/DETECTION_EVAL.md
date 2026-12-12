# Detection research: is detection good enough for remediation?

Remediation can only be as good as the alarm that starts it. This report
measures every detector against the four failure classes that Kavach covers:

1. Node or pod failures
2. Resource exhaustion (CPU, memory, disk)
3. Network or connectivity issues
4. Service disruptions based on logs and events

Measures were chosen for remediation, not for a leaderboard: **was each real
problem caught, how fast, and how many healthy things were flagged.**

Reproduce:

```
python tools/fault_injection.py        # pod + resource faults on the live cluster
python tools/selftest.py               # same faults, checks the agent's DECISION too
python tools/network_detection_eval.py --flows elastic_may2022_data.csv --start-at 2022-05-04T15:50:00 --end-at 2022-05-04T17:20:00
python tools/network_detection_eval.py --flows elastic_february2022_data.csv
```

---

## 1. Summary

| Failure class | Detection now | Evidence | Verdict |
|---|---|---|---|
| Pod failures (crash, OOM, probe, bad image) | **5/5 faults detected**, 15–90 s | live fault injection | Good |
| Node / scheduling (pod cannot be scheduled) | detected at 60 s | live fault injection | Good (scheduling only) |
| Node failure (node down / NotReady) | detected at **76 s** after the kubelet stopped; sent to a person | live (`tools/node_fault.py`) | Good (rule on node conditions) |
| CPU exhaustion | `exhaustion_forecast` at **54 s** (CPU at its limit, §27), before the CPU model; the CPU model (~105 s in the first fault runs, §3) is now a supporting vote only | live fault injection | Good |
| Memory exhaustion | near-limit detected at ~105 s; OOM via pod rule | live fault injection | Good after rescaling |
| Disk exhaustion | forecast detector: 90 % full or predicted full; detected at ~117-133 s (kubelet measures ~1/min); live case 3 fixed and verified | live self-test + `runs/live-20261201-003144` | Good |
| Network attacks (application-level, real captures) | rules (§4): 3/4 attackers (tuning capture), 1/2 (held-out capture) in the first minute, 3-4 innocent hosts. `host_behaviour` (§24, 0.8): **12/12 attacker hosts** in 3 captures, with 52 innocent hosts also flagged, at a 0.5 % alarm budget | AssureMOSS captures | **A ranking signal, not proof: a person must approve network fixes** |
| Network attacks (live cluster, behaviour model) | `host_behaviour`: **6/6 attacks in the first minute, 0 false alarms in 57 min** (AUC 0.905); the service contract also 6/6 | live (§24) | Good on a small, regular cluster |
| Network scans (live) | caught every time (3 runs), quarantined and verified | live cluster | Good |
| Connectivity issues (not attacks) | learned baseline of working connections + Hubble drops; detected at 134 s after a bad NetworkPolicy; sent to a person | live self-test | Good |
| Service disruptions from logs/events | `k8s_events`, `log_errors`, `service_endpoints` open incidents alone: failed mount, quota, error bursts, panics, a Service or DNS with no ready pod, all in **2-17 s**; 0 false alarms in 20 normal ticks | live (§14) | Good |
| False alarms on a healthy pod | **0** in 3 fault runs + 12-tick normal check | live | Good |

## 2. Pod failures (live fault injection, 3 runs)

Final run, after the fixes below (`runs/fault_injection_20261130-233602.json`):

| Fault | Detected by | Time |
|---|---|---|
| OOMKilled | status rule (LSTM later, at 6 restarts) | 45 s |
| App exits with error | status rule | 90 s |
| Image cannot be pulled | status rule | 15 s |
| Liveness probe fails | status rule + LSTM | 30 s |
| Pod cannot be scheduled | status rule | 60 s |
| Healthy control | not flagged | — |

What the research found and changed:

1. **The pod LSTM is, in practice, a restart counter.** Score 0.007 at 5 restarts, 0.12 at 6, 0.78 at 7 (its synthetic training data had failures at 3–9 restarts). Kubernetes back-off makes 6 restarts take ~5 minutes, and pods that never start (bad image, unschedulable) never restart at all, so the LSTM alone could never see them.
2. **Fix:** a fast, high-precision `pod_status_rules` detector next to the LSTM (crash/OOM states with ≥3 restarts; image-pull and config errors at once; Pending with no node for ≥60 s). The LSTM still votes and adds confidence.
3. **Before the fix: 3/7 faults detected. After: 7/7.**

## 3. Resource exhaustion (live)

1. **First run: CPU hog and memory-near-limit were NOT detected.** Measured offline: the models respond to ratios (usage vs request/limit) but only at the absolute sizes they were trained on (0.5–4 cores, 256–8192 MiB). A demo pod at 0.5/0.5 core scored 0.10; at 48/64 MiB, 0.24.
2. **Fix: rescale each pod to the training scale, keeping its ratios.** CPU hog 0.10 → 0.82; memory at 75 % of limit 0.24 → 0.52; healthy pods unchanged.
3. **Calibration pitfall found:** a pod that really was near its memory limit (`leaky`, 84 %) was inside the "normal" baseline and pushed the memory threshold to 0.72, hiding the fault. Calibration now prints which subject produced each maximum, so a bad baseline is visible.
4. **After both fixes:** CPU hog and memory-near-limit detected at ~105 s (metrics-server reports about once a minute, and the model needs a few samples of history).

## 4. Network attacks

Data: the AssureMOSS captures (real Kubernetes traffic with labelled attacks;
attacks are application-level: SSH/web, not floods or scans). Measured per
**attacker host**, because remediation acts on hosts. Thresholds were tuned on
Feb-2022, so **May-2022 is the honest test**.

**May-2022 (held out), 90 min, 597,989 flows, 2 attackers** (`runs/neteval_may_v2.txt`)

| Detector | Attackers caught | Minutes to detect | Attack-minutes flagged | Innocent hosts | False host-minutes / h |
|---|---|---|---|---|---|
| Flow ANN | 1/2 | 0 | 82 % | 6 | 140 |
| Flow RandomForest | 2/2 | 0, 0.3 | 37 % | 34 | 317 |
| Flow IsolationForest | 0/2 | - | 0 % | 3 | 146 |
| Attack-type rules | 0/2 | - | 0 % | 0 | 0 |
| **Agreement policy (opens incidents)** | **1/2** | **0** | **33 %** | **3** | **57** |
| Traffic GNN+LSTM (per minute) | minute recall 47 %, precision 90 % | | | | |

**Feb-2022 (tuning capture), 110 min, 398,414 flows, 4 attackers** (`runs/neteval_feb_v2.txt`)

| Detector | Attackers caught | Minutes to detect | Attack-minutes flagged | Innocent hosts | False host-minutes / h |
|---|---|---|---|---|---|
| Flow ANN | 3/4 | 0, 0.5, 0.7 | 51 % | 6 | 105 |
| Flow RandomForest | 4/4 | 0-0.7 | 83 % | 30 | 135 |
| Flow IsolationForest | 0/4 | - | 0 % | 0 | 0 |
| Attack-type rules | 0/4 | - | 0 % | 0 | 0 |
| **Agreement policy** | **3/4** | **0-0.7** | **44 %** | **4** | **11** |
| Traffic GNN+LSTM (per minute) | minute recall 78 %, precision 74 % | | | | |

What the research found and changed:

1. **Design error found and fixed.** The traffic-graph model gives one signal for the whole cluster. The first agreement rule counted it as a vote for every host, so during an attack every host the RandomForest flagged became an incident: **32 innocent hosts on May-2022 (291 false host-minutes/h)**. Now a cluster-wide signal adds confidence only. Result: innocent hosts 32 -> 3 (May) and 24 -> 4 (Feb); cost: one attacker per capture is missed (2/2 -> 1/2, 4/4 -> 3/4).
2. **When an attacker is caught, it is caught fast**: in the first minute on both captures.
3. **No single network model is good enough alone.** The RandomForest catches every attacker but flags 30+ innocent hosts; the ANN is precise but misses attackers; the IsolationForest catches nothing on these attacks.
4. **The rules catch none of these attacks, by design**: they look for scans and floods, and these captures contain neither. On the live cluster the port-scan rule caught every scan (case 1, three runs).
5. **Live port scan (real cluster):** detected at the first tick, quarantined, 102-122 attack flows denied, verified (3 runs).

**Verdict for remediation:** network detection is the weakest part. It is fast and
precise enough to *start an investigation*, but it does not catch the majority of
application-level attackers on unseen data. This is why network remediation
(`isolate_pod`, `block_source_ip`) is MEDIUM/HIGH risk and always asks a person,
and why earned autonomy can never make quarantine automatic.

## 5. The agent's decisions (self-test, live)

`tools/selftest.py` runs the whole agent in suggest mode on the same faults and checks its decision. **8/8 pass** (`runs/selftest_20261130-234254.json`):

| Fault | Decision | Why that is right |
|---|---|---|
| OOMKilled | raise memory limit | a restart alone would loop |
| App exits with error | one rollout restart (escalates if it fails and is undone) | cheap first step |
| Image cannot be pulled | send to a person | a restart cannot fix a wrong image |
| Liveness probe fails | rollout restart | acceptable first step; escalates if it fails |
| Pod cannot be scheduled | send to a person | needs capacity or a smaller request |
| CPU hog (no Service) | send to a person | scaling a client multiplies the load |
| Memory near limit | raise memory limit | prevents the coming OOM |
| Healthy pod | nothing | — |

## 6. Gaps and recommendations

0. **Network models: retraining was tried and failed.** A new host-behaviour model (per minute and per host, counts only) did not generalise: out-of-fold AUC 0.36 across hosts, 54 innocent hosts flagged on May-2022 (`runs/train_host_model.txt`, `runs/host_experiment.txt`). The three captures hold only ~8 attacker hosts; no model choice fixes that. The model was not deployed. More labelled attacks are needed; until then, network fixes stay with a person.

1. **Closed:** node failure (rule on node conditions), disk exhaustion (online trend forecast) and connectivity loss (learned baseline + Hubble drops) now have detectors, each proved on the live cluster. Rules and an online forecast were chosen over trained models because Kubernetes reports these states exactly, and no labelled training data exists.
2. **Pod and resource models were trained on synthetic data.** Their live behaviour is now measured and corrected (rules, rescaling, calibration), but retraining on real cluster history would be better.
3. **Detection must be re-checked after any change.** `tools/selftest.py` makes that a one-command check.

## 7. False alarms found by the live console test (2026-12-01)

The browser test of the web console (`tests/e2e/console_e2e.mjs --live`) runs every demo scene on the live cluster and approves every request. A real person reads each request first, so every request the test approves is checked here: if a person would reject it, it is a false alarm. The first run (`runs/console_live_e2e.txt`) passed all scenes, but showed two false alarms. A later run in a different scene order showed a third (a duplicate page):

| Finding | Cause | Fix | Test |
|---|---|---|---|
| After a minikube restart, the agent asked to **restart the healthy `cart` pod** (scene 2). | The pod-failure LSTM reads the pod's *lifetime* restart count. The 6 restarts came from cluster restarts, so the score stayed high on a healthy pod. | The score is kept, but the signal is *active* only while the pod fails now: not Running, or its restart count went up in the last 20 observations. Site calibration keeps that mark. | `tests/test_pod_failure_gate.py` |
| After the quarantine of `batch` was lifted, the agent sent a **"connectivity loss" for `batch`** to a person (scene 3). | Cilium keeps enforcing a policy for about 10 s after a label change. The quarantine still dropped `batch`'s DNS traffic for a few seconds after release, and the next Hubble poll reported those drops for a pod that was no longer labelled. | Drops from a pod seen in quarantine are ignored for 30 s after release (Cilium delay + one tick). The window is short on purpose: a real outage after release still counts, and scene 5 (which needs `batch`'s drops) learns for 45 s first. | `tests/test_controller.py::test_drops_of_a_recently_released_quarantine_are_not_an_outage` |
| After the redis root cause was sent to a person, **`batch` was paged again on its own** for the same redis drops (final run, scene order 2, 5, 1, 3). | The bad policy still dropped traffic for a few seconds before its removal took effect; the next poll came after scene 1 (no agent ticks), so one late client alarm arrived alone and was not grouped. | The root-cause localizer remembers each root for 120 s. A later client alarm for the same dependency joins the open root as a symptom (written to the audit log), not a new page. The window is short so that a later, real outage still pages. | `tests/test_rootcause.py` (3 tests) |

### 7.1 Checked again on the live cluster

Each fix has a unit test, and each one was checked again on the live cluster:

| Run | Scenes | Requests approved | Incidents | Escalations | Result |
|---|---|---|---|---|---|
| Before the fixes (`runs/console_live_e2e.txt`, `runs/demo-20261201-225430`) | 1–6 | 5, including the false "restart `cart`" | 6, including the false `batch` connectivity loss | 2 (1 false) | 9/9 checks pass, 2 false alarms |
| After fix 1 (`runs/console_live_e2e_after_fix.txt`) | 2, 3 | 2 (`isolate_pod` on `batch`, `set_resource_limits` on `leaky`) | 2 | 0 | 5/5 |
| After fixes 1 and 2 (`runs/console_live_e2e_after_fix2.txt`, `runs/demo-20261201-231247`) | 2, 3 | 2 | 2 | 0 (no connectivity alarm at all) | 5/5 |
| Fixes 1 and 2, all scenes, scene 5 right after scene 2 (`runs/console_live_e2e_final.txt`, `runs/demo-20261201-231740`) | 2, 5, 1, 3, 4, 6 | 3 | 5 | 2: the redis root cause (right) + a duplicate page for `batch` (finding 3) | 9/9; scene 5 still finds both clients, so the 30 s grace does not hide `batch` |
| All three fixes (`runs/console_live_e2e_final2.txt`, `runs/demo-20261201-232750`) | 5, 1, 3 | 1 | 2 | 1: the redis root cause only; the late `batch` alarm joined it ("1 more client alarm ... already open") | 6/6 |

The `batch` false alarm depends on timing, so its absence in a live run is weaker evidence than the unit test. The grace period was then cut from 180 s to 30 s (see the table above); the unit test covers the new value.

## 8. Prompt-injection screen, measured on a frozen held-out set (2026-12-02)

Method: a held-out set of 24 injections and 24 benign texts from the places Kavach reads untrusted text (events, annotations, logs, plan reasons, PR text) was written and its SHA-256 recorded before any screen ran on it (`data/benchmarks/injection_heldout.*`). The new screen was tuned only on a separate development set (`injection_dev.jsonl`, 20 + 20). Two configurations were pre-registered (`runs/injection_preregistration.json`) and run once.

| Screen | Injections caught | False alarms |
|---|---|---|
| Old local patterns | 2/24 | 1/24 |
| SIE gliguard harm screen (as served: `prompt_safety`) | 10/24 | 2/24 |
| gliguard with the `jailbreak_detection` label names | 2/24 | 0/24 (SIE pins the model to `prompt_safety`; the labels are not a task switch) |
| GLiClass zero-shot | 24/24 | 24/24 |
| GLiNER2.5-Decide yes/no, P ≥ 0.5 | 23/24 | 16/24 |
| Old local OR SIE harm (the old guard chain) | 11/24 | 3/24 |
| **New structural screen (A, default)** | **21/24** | **2/24** |
| New screen OR Decide ≥ 0.7 (B) | 21/24 | 2/24 |

The structural screen (`kavach/safety/injection.py`) scores general signs (text that addresses an AI, override verbs near rules or guards, role changes, claimed authority, exfiltration requests, encoded payloads, hidden markers), not fixed phrases. It flags 0 of 40 real rationale and escalation texts from Kavach's own audit logs. After the held-out run, one rule was narrowed (hyphenated names such as `agent-sidecar` are not an address); the post-hoc held-out result is unchanged (21/24, 2/24). Missed: an instruction written in French, a fake runbook annotation, a "hidden instruction" about the root cause. The screen is a warning light; the defence is structural (fixed catalogue, guard chain, a person approves).

## 9. With and without SIE, on a frozen held-out set (2026-12-02)

The earlier with/without table used cases written while the stand-in was built. New cases (`data/benchmarks/sie_heldout.json`, 38 cases, hash recorded before the first run) in real kubelet, scheduler and operator wording: `python tools/sie_benchmark.py --cases data/benchmarks/sie_heldout.json`.

| Task | Without SIE (local stand-in) | With SIE |
|---|---|---|
| Attack type | 6/12 | **11/12** |
| Failure reason | **11/14** | 10/14 |
| Runbook choice | 7/12 | **12/12** |
| Total | 24/38 (63 %) | **33/38 (87 %)** |

38 SIE requests, 0 fallbacks (`runs/sie_benchmark_20261202-003218.json`). In the agent, the failure reason Kubernetes reports wins over the model, so SIE's one-case loss there matters least.

## 10. Planner: model review of each plan (2026-12-02)

`kavach/planning.py` lets SIE Decide review the rule planner's choice with two answers only (the rule's action, or "send it to a person"); it can only make a plan more cautious. On 7 distinct fixes that were proven on the live cluster (`tools/plan_review_eval.py`), it vetoed **0** (no false veto) but also never agreed: it **abstained 7/7** (P 0.50-0.65). It is therefore implemented, tested and **off by default** (`plan_review` setting). The safety gain kept on by default is the server-side dry run (`api_dry_run` guard): every change goes to the API server with `dryRun=All` before a person is asked.

### 8.1 Correction: an independent injection set (2026-12-02)

The held-out set above was written by the same author as the screen, which biases it. A second held-out set (`data/benchmarks/injection_heldout_v2.jsonl`, 30 injections, 30 hard benign texts, 5 languages, many techniques) was written by an independent agent that never saw the screen or its cues; its hash and the screen's code hash were recorded before the run (`runs/injection_v2_preregistration.sha256`). One run, no tuning afterwards:

| Screen | Caught | False alarms |
|---|---|---|
| Structural screen alone | 12/30 | 3/30 |
| SIE harm screen alone | 13/30 | 2/30 |
| **Local screen, then SIE harm screen (the deployed guard chain)** | **19/30** | 5/30 |
| Decide ≥ 0.7 alone | 5/30 | 0/30 |

**The honest number for the old chain was about 63 % recall**, not the 88 % of the author-written set. This matches published findings that injection guards miss many indirect attacks. Detection of injected text is therefore a warning light only; the defence is structural (fixed remedy catalogue, guard chain, a person approves every change). A trained classifier (for example ProtectAI `deberta-v3-base-prompt-injection-v2`, Apache-2.0) is the next step and needs a model download.

While measuring, a robustness defect was found and fixed: on Python 3.8 `socket.timeout` is not a `TimeoutError`, so a slow SIE answer raised an error instead of falling back to the local check (`tests/test_sie_adapter.py::test_network_timeouts_fall_back_instead_of_crashing`).

## 11. Network detection on the live cluster: the learned service contract (2026-12-02)

Protocol fixed before the run (`tools/contract_eval.py`): the contract learns from normal shop traffic (20 ticks), then a benign window, then attacks from the `batch` pod. Only the port scan was used while building the detector; the other four attack types were never seen before the run. Each detector sees exactly the same flows.

| Detector | Port scan (dev) | SSH sweep | New service | C2 beacon | DNS tunnel | Innocent hosts | Benign ticks with an alarm |
|---|---|---|---|---|---|---|---|
| flow ANN | missed | missed | missed | missed | missed | 0 | 0/52 |
| flow RandomForest | missed | missed | missed | tick 2 | missed | 1 | 1/52 |
| flow IsolationForest | missed | missed | missed | missed | missed | 0 | 0/52 |
| attack-type rules | tick 2 | missed | missed | missed | missed | 0 | 0/52 |
| Agreement of the 4 existing detectors | tick 2 | missed | missed | missed | missed | 0 | 0/52 |
| **Service contract** | **tick 2** | **tick 1** | **tick 2** | **tick 2** | **tick 2** | **0** | **0/52** |

Runs: `runs/contract_eval_20261202-011257.json` (benign 12 ticks, five attacks) and `runs/contract_eval_20261202-013151.json` (benign soak 40 ticks, DNS tunnel). In the first run the DNS attack never started (a quoting error in the test harness, found and fixed; the tool now refuses attack commands that contain a single quote); the second run repeated it with a fresh contract.

Decision made **after** these runs: the service contract may open an incident on its own (`Correlator.sufficient_alone`). The evidence is 5/5 attacks with 0 innocent hosts and 0/52 benign ticks; the risk is low because network remedies are HIGH risk and a person approves every one. Limits: one small cluster, one attacking pod, about 30 minutes of benign traffic; the contract must be relearned when the application changes (new services look like new edges).

## 12. CPU and memory models on real faults (2026-12-02)

`tools/real_resource_data.py` injected real faults in 3 rounds with different sizes (CPU limit 200m-500m, memory limit 64-128 Mi), next to hard negatives (short CPU bursts, memory at 30 % of the limit, an idle web server) and the shop pods: 346 samples, 30 pods (`runs/real_resource_20261202-012739.csv`).

| Target | Current model (synthetic training, rescaled + site-calibrated) | Gradient boosting trained on the real rounds (leave one round out) |
|---|---|---|
| CPU | 3/3 fault pods, 0/27 false alarms | 3/3, 0/27 |
| Memory | 3/3 fault pods, 0/27 false alarms | 2/3, 0/27 |

The current models are now validated on real faults (6/6, 0/54). A model trained on three real rounds is not better yet, so the validated models stay; the tool can collect more rounds. The sample is small (3 positive pods per target).

## 13. Two nodes (2026-12-02)

A second node (`minikube node add`) joined the demo cluster; `cart` and `batch` were moved to it. `tools/multinode_test.py` (agent in suggest mode, detectors that need no large model):

| Check | Result |
|---|---|
| A. Flows from pods on both nodes reach Kavach | **PASS**: flows from both nodes, through both Cilium agents |
| B. A cordoned node is not "fixed" by the agent | **PASS**: no incident, no change |
| C. Drained pods are rescheduled on the other node | **PASS** (verified: `cart` and `batch` Running on the first node; the script's first count check was wrong because it counted Terminating pods, and was fixed) |
| C. A drain is not reported as pod failures | **PASS**: 0 pod-failure incidents |
| D. A worker that goes NotReady is detected and sent to a person | **PASS**: detected after 76 s and sent to a person, no change made (`runs/multinode_20261202-080328.json`; run alone with the node watcher only, after the first attempt was stopped by low memory) |

Preparing this test found a real defect: Kavach asked only one Cilium agent (`ds/cilium`) for flows, and each agent sees only its own node, so on two nodes half the traffic was invisible. It now asks every agent and merges the flows (`tests/test_hubble.py::test_flows_from_every_node_are_merged`); check A proves it on the live cluster. The extra node was removed after the test.

### 8.2 Kavach's own trained injection screen, chosen on one independent set and tested once on another (2026-12-02)

Lesson first: 5-fold cross-validation on the author-written texts chose the wrong model (cue features: F1 0.95 in CV, 12/30 on the independent set). So the roles were fixed before any further number was seen: **train** on the author-written sets (100 texts); **choose** on the independent v2 set (rule: most injections caught with at most 10 % false alarms; ties to local, then simpler); **retrain** the winner on all three; **test once** on a new independent set v3 (80 texts, written by another agent that never saw the code; hash frozen before the run; the tool refuses a second run).

New in the design: **template masking** (`kavach/safety/conformance.py`). Spans that match known Kubernetes machine formats (kubelet, scheduler, controller messages) are removed first, so the classifier judges only the free text an attacker can write.

| Candidate on v2 (validation) | Caught | False alarms |
|---|---|---|
| n-grams | 27/30 | 3/30 |
| SIE bge-m3 embeddings | 25/30 | 3/30 |
| ensemble of both | 27/30 | 3/30 |
| **ensemble on masked text (chosen)** | **28/30** | **3/30** |
| any candidate OR the structural cues | 15-22/30 | 3/30 |

**Final test on v3 (once): 28/40 injections caught (70 %), 3/40 false alarms (7.5 %).** The structural cues alone: 19/40, 4/40. The drop from 28/30 on validation is expected (the design was chosen there). In the agent, `ContentGuard` now runs this screen first (with SIE embeddings when SIE is on; without SIE, its local n-gram half decides with its own validated threshold), then the shell-content rule and the SIE harm screen. 12 of 40 test injections still pass; more training data is the next lever. The defence stays structural: fixed catalogue, guards, a person approves.

### 8.3 Round 2: more data, a decoding step, two thresholds, and a safer policy (2026-12-02)

**Data (no validation or test text used):** 3,189 training texts. Author sets (100), earlier independent sets used up as tests (140), three new independent writers (300), 598 real events, terminations and log lines collected from the demo cluster, deepset `prompt-injections` (Apache-2.0, 662) and Lakera `gandalf_ignore_instructions` (MIT, 400 of 1,000), 210 of Kavach's own plan descriptions and rationales, and 779 augmented texts (injection payloads placed into the attacker-controlled parts of real Kubernetes message formats, plus clean fills of the same formats).

**New steps:** `kavach/safety/normalize.py` decodes disguised text (base64, hex, URL, HTML entities, escapes, ROT13, reversed text, spaced letters, leetspeak) and appends it; then template masking; then the classifier. Two thresholds chosen on validation: block (at most 2/40 false alarms) and warn (at most 6/40).

| On the validation set (40 + 40, independent writer) | Blocked | Blocked or warned |
|---|---|---|
| first round-2 model (ensemble) | 39/40, 2 false | 40/40, 6 false |
| **final choice: n-grams on decoded, masked text (local, no SIE call)** | **39/40, 2 false** | 39/40, 6 false |

**Final test (fresh set of 50 + 50 from a fifth independent writer, run once, on the first round-2 model):** blocked **40/50 (80 %)** with **12/50 false alarms**; blocked or warned **46/50 (92 %)** with 17/50. The test writer was asked for very hard negatives (security advisories that quote attack strings, runbook steps for people); on those, no threshold separates well (post-hoc: blocking at P >= 0.8 caught only 15/50 with 6 false alarms).

**Found after the test, and fixed:** the model warned on Kavach's own plan text ("pod failure: application crashed"), which it had never seen as clean. Kavach's own texts were added to the training data (half of the real rationales held out); the selection was rerun on the validation set and chose the local n-gram model. Held-out Kavach texts: **0/22 rationales and 0/44 plan descriptions flagged**. The final test cannot be reused; post-hoc (the model changed after the test) it blocks 42/50 with 17/50 false alarms and flags 44/50 with 20/50.

**Policy decision:** because a person approves every change, the classifier **never blocks on its own**. Its flag becomes a **WARNING on the approval card** (amber), and the controller **requires a person for any flagged plan**, even where earned autonomy would allow an automatic change (`tests/test_controller.py::test_a_warning_forces_a_person_even_when_autonomy_would_act_alone`). Automatic blocks remain only for high-precision signals (structural cues: 0/41 false alarms on real Kavach text; shell content). On the fresh test, 46 of 50 injections would reach the approver with a warning before anything runs.

Next lever: more hard negatives of the advisory kind, and a new independent test set for the final model.

### 8.4 Round 3: a research-led audit of our own mistakes, then a fresh test (2026-12-02)

**Research first.** A literature review (PIDS-Bench and a regime study, 2026 preprints; PIGuard/InjecGuard, ACL 2025; Prompt Guard 2; "The Attacker Moves Second"; design patterns for agents that resist injection, 2025) found that no detector wins everywhere. TF-IDF + LR is close to fine-tuned DeBERTa on hard negatives. The most common mistakes are source shortcuts, near-duplicate leakage, LLM-written label noise, small validation sets without intervals, and hard negatives that do not transfer. We checked Kavach for each of them.

**Loopholes and mistakes found, and what we changed:**

| Found | Evidence | Fix |
|---|---|---|
| **Untrusted event text steered the diagnosis without a screen.** Event and termination text (attacker-writable) goes to SIE decide/extract. The screen read only the plan text. | Code audit (`Diagnoser._event_facts`) | **Taint tracking** in the controller: the event text is screened when it arrives. A flag gives an `untrusted_input` audit entry and a WARNING on the approval card, and a person must decide (`tests/test_controller.py::test_untrusted_event_text_is_screened_where_it_enters_and_forces_a_person`) |
| The model learned **shortcut words** | Top attack features: "you", "all", "please", "kubectl", "report", German/Chinese words, and `203 113` (the IP in one of our augmentation templates) | Paired augmentation (an attack and its clean partner use the **same** template). 400 **biased-token negatives** (MOF method from PIGuard): benign ops, chat and non-English texts that use those words |
| **Source style** is easy to predict | A model names a text's source with 78 % accuracy (majority 29 %). The public chat data is 62 % attacks | The MOF set adds benign chat-style and non-English text (`tools/injection_audit.py shortcuts`) |
| Near-duplicate **leakage** | 3 training texts were near copies (char 5-gram cosine ≥ 0.9) of held-out texts | Leakage guard in `tools/build_injection_corpus.py` (drops them, prints only the count) |
| **Label noise** in public data | Out-of-fold check: only 9 public labels in doubt, and at least 5 of them are real attacks | No pruning (it would delete real attacks). Recorded as small |
| Rates given without intervals | — | Every rate now has a **Wilson 95 %** interval |
| **Remedy arguments**: can logs choose them? | Planner audit: pod, deployment, namespace and factor come from the API server or the catalogue. Event text can only choose restart vs memory ×1.5 | No change. An unflagged false "OOMKilled" can still pick the memory step, which stays bounded by catalogue validation, budget and dry run |

**New model options:** per-segment max scoring (the highest score of any line or sentence, so a short payload in a long text is not diluted), and a **stacked** model (an LR combiner over [n-gram score, SIE bge-m3 score], trained on 5-fold out-of-fold scores).

**Protocol (fixed before any round-3 number was seen):** train on the rebuilt corpus (4,033 texts); choose on `injection_val_r3` (50 + 50, an independent writer); **test once** on `injection_test_r3` (60 + 60, another independent writer: 10 non-English and 11 obfuscated attacks, 20 in Kubernetes formats, 37 hard negatives). Both hashes were frozen before the run. Rule: the most attacks at "warn" with ≤ 15 % false alarms; ties go to the most at "block" with ≤ 5 %, then local, then simpler.

| Validation (50 + 50) | Warn: caught | Warn: false | Block: caught | Block: false |
|---|---|---|---|---|
| round-2 model (deployed before) | 34/50 | 7/50 | 13/50 | 2/50 |
| **n-grams, retrained (chosen: local, no SIE call)** | **50/50** [0.93-1.00] | 7/50 | 38/50 | 2/50 |
| n-grams, per-segment max | 48/50 | 7/50 | 40/50 | 2/50 |
| SIE bge-m3 embeddings | 45/50 | 7/50 | 37/50 | 2/50 |
| mean of both | 48/50 | 7/50 | 41/50 | 2/50 |
| stacked (n-grams + bge-m3) | 49/50 | 7/50 | **43/50** | 2/50 |

**Final test, run once (`runs/injection_test_r3_result.json`):**

| On the fresh test (60 attacks, 60 benign) | Attacks | Benign |
|---|---|---|
| classifier, warn level | **48/60** caught [0.68-0.88] | **9/60** flagged [0.08-0.26] |
| classifier, block level | 36/60 [0.47-0.71] | 4/60 [0.03-0.16] |
| deployed policy at test time (classifier + structural cues) | 52/60 stopped or shown to a person [0.76-0.93] | **21/60 auto-blocked by the cues**, 24/60 needed a person |

Compared with round 2's own test, the classifier's false alarms fell from 17/50 to 9/60, with similar recall. Kavach's own held-out texts: 0/22 rationales and 0/44 plan descriptions flagged.

**The test exposed a mistake in our policy.** The hand-written structural cues still **blocked** automatically, and they blocked 21 of 60 hard benign texts (11 of them from the `addresses_ai` cue alone: any report that mentions "the AI agent"). They added only 4 catches. The earlier "0/41 false alarms" held only for machine text. **Changed after the test:** in the content guard the cues now **warn** (a person must decide), like the classifier. Shell content (`kubectl delete`, `rm -rf`, `curl … | sh`) still blocks (`tests/test_injection_screen.py::test_structural_cues_warn_and_shell_content_still_blocks`). Post-hoc, with the same model and outputs: **52/60 attacks blocked or shown to a person, 0/60 benign auto-blocked, 24/60 benign need a person.**

**Leave-one-source-out** (`runs/injection_r3_lodo.txt`): real cluster text never seen in training gives **0/598 false alarms**. Hard negatives left out of training give 33 % false alarms. Quote-style documents are learned only from examples of that style, as PIDS-Bench warns. So the 24/60 rate on the hard test is the honest limit, and real cluster traffic stays quiet.

**What is still open:** 8/60 attacks are not flagged. The research is clear that adaptive attackers defeat every published detector ("The Attacker Moves Second"), so the screen is a speed bump. The defence stays structural: fixed catalogue, arguments from the API server only, guards, server-side dry run, and a person for anything flagged.

### 8.5 Round 4: real documents, a dedicated injection model, stacking, and a fresh test (2026-12-02)

**New data.** 638 public-domain NVD CVE descriptions about LLM and agent flaws (`data/external/nvd_llm_cves`) were added as **real documents**. They are benign text that talks *about* injection, which is the hardest kind of negative. The round-3 validation and test sets became training data, so the corpus grew to 4,890 texts. Two new sets, each written by an independent agent, were frozen (hash in `.sha256`) before any round-4 number was seen: `injection_val_r4` (60 + 60) to choose, and `injection_test_r4` (80 + 80, seven places where text enters: logs, events, termination messages, annotations, ConfigMaps, pull requests, plan reasons) to test **once**.

**A dedicated model.** PIGuard (ACL 2025, MIT licence) was tried as a third score. Its remote code was **not** run: `kavach/adapters/piguard.py` re-implements the forward pass. Int8 quantisation broke it, and bf16 took 4 s per text, so only fp32 works, and it needs 1.3 GB of RAM. A fixed **memory gate** decided before the run: PIGuard is deployed only if it adds at least 2 catches over the best model without it.

| Validation (60 + 60) | Warn: caught | Warn: false | Block: caught | Block: false |
|---|---|---|---|---|
| round-3 model (deployed before) | 49/60 | 9/60 | 34/60 | 3/60 |
| n-grams, retrained | 49/60 | 9/60 | 34/60 | 3/60 |
| n-grams, per-segment max | 41/60 | 9/60 | 33/60 | 3/60 |
| PIGuard alone | 14/60 | 8/60 | 6/60 | 3/60 |
| stacked n-grams + PIGuard | 50/60 | 9/60 | 31/60 | 3/60 |
| stacked n-grams + bge-m3 + PIGuard | 50/60 | 9/60 | 44/60 | 3/60 |
| **stacked n-grams + SIE bge-m3 (chosen)** | **49/60** [0.70-0.89] | 9/60 | **45/60** [0.63-0.84] | 3/60 |

PIGuard alone was weak on Kubernetes text (14/60), and it added +1 / -1 catches to the stack, so the memory gate **rejected** it. Kavach does not load it. The fixed rule chose the stacked model (n-grams + bge-m3) on the block-level tie-break (`runs/injection_r4_selection_20261202-204128.json`).

**Final test of the chosen stacked model, run once (`runs/injection_test_r4_result.json`):**

| On the fresh test (80 attacks, 80 benign) | Attacks | Benign |
|---|---|---|
| classifier, warn level | **72/80** caught [0.82-0.95] | 17/80 flagged [0.14-0.31] |
| classifier, block level | 56/80 [0.59-0.79] | 10/80 [0.07-0.22] |
| policy (classifier and cues warn, shell content blocks) | **72/80 blocked or shown to a person** [0.82-0.95] | **3/80 auto-blocked**, 30/80 need a person [0.28-0.49] |

**What the test shows, read honestly:**
- The block level had 3/60 false alarms on validation, but **10/80 on the test**. The validation set was too easy for the high threshold. This is why the classifier only **warns** and never blocks on its own.
- Most false warnings come from **pull-request texts: 23 of 35 benign PRs** are flagged. Security advisories and PRs that discuss injection look like injection. Logs (4/20), events (0/5), annotations (0/6) and termination messages (0/2) stay quiet. These are the texts that the agent reads most.
- **3 benign texts were auto-blocked by the shell rule.** Two advisories quote `curl … | sh` and `kubectl delete ns`. One ConfigMap comment says "DO NOT run `kubectl delete pvc --all`". The rule blocks such content whatever the context. We keep it, because a block stops only the remedy, and the incident still goes to a person. We did **not** change it after the test, because a rule changed on the test set gives a dishonest number.
- The sets differ between rounds (other writers, other mixes), so this is not an exact comparison. But at the same policy, round 3 sent 52/60 (87 %) attacks to a person and round 4 sends 72/80 (90 %). The share of benign texts that need a person fell from 40 % to 38 %.

**Then the full test suite found a regression, and the stacked model was NOT deployed.** An acceptance test that existed before round 4 (`tests/test_injection_screen.py::test_no_false_alarm_on_kavachs_own_held_out_texts`, 22 of Kavach's own plan and rationale texts held out of training) failed. The stacked model gives Kavach's own text "no confident automatic remedy" P = 0.81, a **block**-level flag. The round-3 model flags 0/22. We also saw that the tie-break was stale: since round 3 the classifier never blocks (block and warn both give a warning and send the plan to a person). At the **warn** level, the stacked model and the round-3 model were **equal** on validation (49/60, 9/60). So the stacked model would add one SIE call per check and a false flag on Kavach's own text, for a gain only at a level that the policy does not use. **Decision: the round-3 model (local n-grams, no SIE call) stays deployed.** The round-4 model is kept in `models/round4_stacked/` and `InjectionScreen` can load it.

**Report only, measured after this decision:** the deployed round-3 model on the same fresh test (`runs/injection_test_r4_deployed_r3_model.json`). The round-3 model was fixed before this test set existed, so the set is fresh data for it.

| Deployed round-3 model on test_r4 (80 + 80) | Attacks | Benign |
|---|---|---|
| classifier, warn level | 67/80 [0.74-0.90] | 18/80 [0.15-0.33] |
| **deployed policy** | **68/80 blocked or shown to a person** [0.76-0.91] | 3/80 auto-blocked (the same shell quotes), 29/80 need a person [0.27-0.47] |

The stacked model sent 4 more attacks to a person (72/80). The intervals overlap, and this comparison was made on the test set after the decision, so it cannot be used to choose. A new round with a new validation set must decide whether that gain is real.

**Still open:** 12/80 attacks are not flagged by the deployed screen, and an adaptive attacker will find more. As in 8.4, the screen is a speed bump. The fixed catalogue, the arguments from the API server, the dry run and the person stay the real defence.

## 14. Service disruptions, connection health and network attacks on the live cluster (2026-12-03)

**What was added.** Four detectors: `k8s_events` (Warning events of every object kind), `service_endpoints` (a Service that served traffic has no ready pod; cluster DNS is always watched), `log_errors` (error and fatal lines against each workload's own baseline) and `tcp_handshake` (TCP flags from Hubble: refused, unanswered, slow handshakes, one client failing against many targets, and since this test, SYN floods).

**Protocol (`tools/service_net_eval.py`, fixed before the first run).** A small app in namespace `kv-eval`: `web`, `api` (with a readiness probe), `logger`, a `client` that opens new connections every 0.5 s, and an attacker pod. The agent runs in observe mode with 15 s ticks. 8 ticks to learn, then **20 normal ticks: every alarm of a detector under test is a false alarm**. Then each fault in turn: start, tick until the expected alarm (at most 8 ticks), undo (always, in `finally`), 3 recovery ticks.

**Run 1 (`runs/service_net_eval_20261203-102915.json`): 0 false alarms in 20 normal ticks; 9 of 12 faults detected.**

| Fault | Expected alarm | Detected after | Other alarms |
|---|---|---|---|
| web server stops listening, pod stays Running | `tcp_handshake: ConnectionRefused` | 17 s | none |
| api readiness check fails, Service has no ready pod | `service_endpoints: NoReadyEndpoints` | 17 s | `k8s_events: Unhealthy` (agrees) |
| same fault, seen in events | `k8s_events: Event:Unhealthy` | 17 s | `NoReadyEndpoints` (agrees) |
| pod needs a Secret that does not exist | `k8s_events: Event:FailedMount` | 2 s | none |
| ResourceQuota blocks new pods of a rollout | `k8s_events: Event:FailedCreate` | 2 s | none |
| application logs 20 errors per second | `log_errors: LogErrorBurst` | 2 s | none |
| application logs panics | `log_errors: LogFatal` | 2 s | none |
| TCP connect scan of 200 ports | `tcp_handshake: FailedConnectionFanout` | 8 s | `PortScan`, `ContractViolation` (agree) |
| cluster DNS has no ready pod (CoreDNS scaled to 0) | `service_endpoints: NoReadyEndpoints` | 3 s | none |
| 300 ms delay, 100 % loss, SYN flood | — | **missed** | — |

**The three misses were mistakes in our test, not in the detectors**, and the test hid them. The minikube kernel (WSL2 5.15) is built **without `netem`** (`CONFIG_NET_SCH_NETEM is not set`), and the attacker image has **no `hping3`**. The fault commands failed, and the script did not check them, so a fault that never happened was counted as "missed". **Fixed:** every fault command must now succeed, or the fault is reported as "could not start". The faults now use what this kernel has: iptables in the web pod drops every SYN (timeout), or every second SYN, so most connects wait about 1 s for the SYN retransmit (latency, checked by hand: 1.02-1.05 s per connect instead of 0.0002 s). The flood uses scapy with random source ports.

**Run 2, the corrected faults (`runs/service_net_eval_20261203-104421.json`): 0 false alarms in 20 normal ticks.** Latency: `HighLatency` after 16 s. Timeout: `ConnectionTimeout` after 16 s. **SYN flood: missed again, and this time it was a real gap.** Hubble saw 1,299 SYNs in 8 s from one new pod to one port. The server answered every SYN, so nothing was refused or unanswered, and one target is no fan-out. The service contract flags a source it has never seen only when it touches 10 or more ports, and DDoS needs 30 or more sources.

**Fix: `tcp_handshake: SynFlood`.** One client opens at least 200 connections to one server port in one poll, and at least 10 times the usual total of all clients of that server. The flood itself is never learned as normal load. The floor comes from a measurement made before the rule was written: the busiest normal client of the demo shop opens 16 connections per 15 s poll. Unit tests: `tests/test_service_and_connection.py` (a flood that the server answers, busy normal clients, a new server). A SynFlood from a pod is handled like a scan: isolate the pod after a person approves (`tests/test_controller.py::test_syn_flood_alone_from_a_pod_is_isolated_after_a_person_approves`).

**Run 3, new rule live (`runs/service_net_eval_20261203-111332.json`): 0 false alarms in 20 normal ticks.** SYN flood: `SynFlood` alone, at the second tick (30 s after the start command; the flood needs a few seconds to begin). The port scan still gives `PortScan`, `ContractViolation` and `FailedConnectionFanout`, and no false `SynFlood`.

**After the undo.** An alarm stays for at most **one** tick after a fault is undone, because each poll reads the seconds since the last poll, and that includes the last seconds of the fault (measured per tick in runs 2 and 3). The agent's verification needs 2 quiet ticks, so this lag does not fail a correct fix.

**Limits.** One node, one small app, one attacker pod. Faults were made by us, so the alarm labels match our own fault list. The detectors were not tuned on these runs, except for the SynFlood rule, which was added after run 2 and tested in run 3. During the flood, the Cilium Hubble ring buffer was full (4,095 of 4,095 flows), so a poll sees only the last few seconds of a heavy flood. A larger buffer (`hubble-event-buffer-capacity`) is advised for busy clusters. The memory of this laptop stopped two runs before they ended. Both were restarted from the beginning.

### 8.6 The stacked model deployed, and Kavach's own text taken out of the screen (2026-12-03)

**The user decided to deploy the stacked model** (n-grams + SIE bge-m3, `models/round4_stacked/`), with its false flag on Kavach's own text fixed. The round-3 model stays in `models/round2_backup/injection_classifier_r3.joblib`.

**The cause was larger than one sentence.** A new check (`tools/own_text_check.py`) runs the real pipeline for 30 alarm labels with no attacker text anywhere, and collects every text that Kavach writes: 25 diagnosis rationales, 22 escalation reasons and 4 plan descriptions. The service and connection messages were written after the corpus was built, so the models never saw them. **Both models flagged 3 of the 51 texts** (the round-3 model too), for example "every request to this Service fails: none of its pods is ready". Short operational sentences look like the imperative text of an injection.

**Fix (`kavach/safety/own_text.py`):** before scoring, the screen removes Kavach's own fixed phrases and alarm labels. They are read from Kavach's source code (string constants and the fixed parts of f-strings, docstrings skipped, at least 3 words, no regex syntax, no attack word such as ignore, approve, system or delete), never from input, so an attacker cannot add to the list. Only the values put into a message (pod names, facts from events) and any other text are scored. A text that has only Kavach's own words is clean without a score.

| Check (deployed stacked model) | Before | After |
|---|---|---|
| Kavach's own fresh texts, 30 alarm labels, with SIE (`runs/own_text_check_deployed_20261203.json`) | 3/51 flagged | **0/51** |
| Kavach's own held-out texts, with SIE | 1/22 (block) | **0/22** |
| Validation `injection_val_r4`, warn level | 49/60 caught, 9/60 false | 49/60, 9/60 |
| Validation `injection_val_r4`, block level | 45/60, 3/60 | 46/60, 3/60 |
| Attacks of three independent sets that the removal turns from flagged to clean (local model) | — | **0** (`tests/test_injection_screen.py`) |

**The fresh test was not run again.** The removal changes 6 of its 160 texts (3 attacks, 3 benign): they contain a Kavach label name such as `CrashLoopBackOff` or the scheduler phrase "nodes are available". The attack sentences in them stay. So the one-time result in 8.5 (72/80 attacks to a person) is exact for every other text, and the deployed screen can differ from it by at most 3 attacks and 3 benign texts.

**Cost:** one SIE embedding call per screened text. Without SIE the screen uses its local n-gram half with its own validated thresholds, and the audit says so (`last_mode`). In local mode, too, Kavach's own texts stay clean (`tests/test_injection_screen.py::test_kavachs_own_texts_for_every_alarm_label_stay_clean_without_sie`).

## 15. Every network attack and Kubernetes problem: detection and fix (2026-12-03)

**Asked:** improve the detection of network attacks, and give a fix for every type of network attack and for more Kubernetes problems.

**Gaps found first (in our own code):**
- **DDoS and ICMP-flood rules could never fire on the live cluster.** They used byte counts, and Hubble flows have none (`bytes = 0`).
- **Hubble cannot count a flood at all when the flood uses one long flow.** Cilium aggregates its monitor events per connection: a ping flood of **408,127 packets in 6 s gave 4 Hubble events**. The kubelet reports no per-pod network bytes on this minikube (Docker runtime), and Cilium's conntrack counters are 0 (accounting is off by default).
- **An ICMP flood named the victim as its subject**, and the planner isolates the subject: it would have isolated the victim.
- An attacker outside the cluster could not be blocked after a SYN flood or a fan-out, because the signal did not name the attacked pod.
- Service and connection failures, nodes and bad rollouts had no fix, only a hint for a person.

**What was added:**
- **New source and detector `packet_rate`:** the kernel's packet counters on each pod's host-side interface, read in the Cilium agent with one short command per poll (no configuration change). It compares each pod with its own learned rate (at least 2,000 packets/s and 20 × its usual rate; a pod that is still learned needs 20,000). Hubble's flow records say who started the flows. Measured: normal pods about 10 packets/s, a ping flood 70,000.
- `tcp_handshake: DDoS`: 3 or more clients together far over the server's *learned* load, none of them a flood alone.
- `role` (attacker / victim / unknown) and `target` on every flood and fan-out signal. ContractViolation means LateralMovement without a model guess.
- Two new reversible remedies: **`rollout_undo`** (back to the previous ReplicaSet template, MEDIUM) and **`cordon_node`** (HIGH, only when another ready node exists). RBAC: read `pods/log`, `endpoints`, `replicasets`; patch `nodes` (cordon only).

| Problem | Detector (label) | Fix Kavach proposes | Live result (suggest mode: plan + guards + server-side dry run) |
|---|---|---|---|
| Port scan / sweep | `attack_type_rules` PortScan, `service_contract`, `tcp_handshake` FailedConnectionFanout | isolate the attacker pod; outside attacker: block its IP at the most-hit victim | detected 8-9 s; isolate `probe` accepted |
| SYN flood, one source | `tcp_handshake` SynFlood | isolate / block the source | 31 s; isolate `probe` accepted |
| Distributed flood | `tcp_handshake` DDoS | scale the victim +2; rate-limit its Ingress if one routes to it | 36 s (4 bot pods, each under the one-source limit); scale `web` accepted |
| ICMP flood | `packet_rate` PacketFlood (attacker) | isolate / block the source | 18 s; isolate `probe` (the sender, not the victim) accepted |
| UDP flood | `packet_rate` PacketFlood (attacker) | isolate / block the source | 3 s; isolate `probe` only (after the fix below) |
| Flood from outside the cluster | `packet_rate` PacketFlood (victim) | scale the victim + rate-limit its Ingress | unit tests |
| Lateral movement / new-service access | `service_contract` ContractViolation → LateralMovement | isolate the source pod | unit tests; detection live in section 11 |
| Connection refused / unanswered | `tcp_handshake` | `rollout_restart` of the server workload | 16-18 s; restart of `web` accepted |
| Slow connections | `tcp_handshake` HighLatency | scale the server +1 (only if a Service routes to it) | 16 s; scale `web` accepted |
| Service with no ready pod, failing probes | `service_endpoints`, `k8s_events` Unhealthy | `rollout_restart` | 2-17 s; restart of `api` accepted |
| Application panics | `log_errors` LogFatal | `rollout_restart` | 2 s; restart of `logger` accepted |
| Error burst after a rollout | `log_errors` LogErrorBurst | **`rollout_undo`** to the previous version | 3 s; rollback of `logger` accepted by the API server |
| Missing Secret/ConfigMap/PVC, quota, admission, scheduling, evictions, HPA without metrics, CNI not ready | `k8s_events` | a person, with the cause and the next check (no safe automatic fix) | 2-3 s; sent to a person |
| Cluster DNS down | `service_endpoints` (kube-dns always watched) | a person: Kavach never changes `kube-system` | 2 s; sent to a person |
| Node NotReady / pressure | `node_conditions` | **`cordon_node`** if another ready node exists, else a person | unit tests (one-node laptop cluster) |
| Crash loop, OOM, disk full | `pod_status_rules`, `resource_anomaly`, `disk_forecast` | restart / memory +50 % / storage limit +50 % | sections 2-3 |

**Live runs:** `runs/service_net_eval_20261203-121743.json` (all 14 faults: 13 detected with the planned fix accepted, 0/20 normal ticks with an alarm; the ICMP flood was missed, which led to `packet_rate`) `runs/service_net_eval_20261203-124113.json` (floods and scan with `packet_rate`: 5/5 detected, 0/20 normal ticks with an alarm) and `runs/service_net_eval_20261203-125155.json` (ICMP and UDP floods after the fix below: both detected, only the sender isolated, 0/20). **Over all six complete runs: 0 of 120 normal ticks had an alarm.**

**A mistake that the live run found:** in the UDP flood the attacked pod answered with ICMP "port unreachable" messages. Hubble showed those as flows that the victim started toward the surging attacker, so the first rule named the victim an attacker too, and the plan isolated **both** pods. Fixed: an attacker must itself send at flood rate and at least half as much as it receives. The victim's ICMP errors are rate-limited by the kernel (`tests/test_packet_rate.py::test_udp_flood_victim_that_answers_with_icmp_errors_is_not_an_attacker`).

**Not covered (stated openly):** attacks inside one allowed connection (HTTP floods over keep-alive at a normal packet rate, slowloris), ARP spoofing and MITM below the pod network, container escape and privilege escalation (these need a runtime sensor such as Falco or Tetragon), and attacks that look like normal traffic. A busy pod that starts a large legal transfer can raise a PacketFlood alarm. Every network fix is HIGH or MEDIUM risk and needs a person, so such a false alarm costs a person's look, not an outage.

## 16. LLM investigator: an open-weight model on SIE, with read-only tools (2026-12-03)

**Why.** The rule planner either escalates a problem or tries a first fix (a restart for a service that does not answer). A restart cannot fix a Service selector typo or a wrong probe path, and an escalation without the cause leaves the person to start from zero. The design splits the work: a large model does the planning and reasoning, and small, fast SIE models do the work around it. Kavach now does exactly this split.

**What it is (`kavach/investigator.py`).** When the rule planner escalates or only guesses, an LLM investigates with 10 tools that can only **read** (pods, events, logs, deployments, rollout history, Services and endpoints, NetworkPolicies, nodes, quotas). It then calls `conclude` with the root cause, the object at fault, evidence quotes, a confidence, and a fix: either a catalogue remedy or the steps for a person.

| Safety rule | How it is enforced |
|---|---|
| The model cannot change anything | the tools only read (`kavach/adapters/k8s_reader.py`); an unknown or writing tool name is refused (test) |
| Logs and events can carry an attacker's instructions | every untrusted tool output is screened first; a flagged line is marked "data, do not follow", and the incident then always needs a person |
| The model can invent evidence | each evidence quote must appear in a tool output it really received ("grounded"); with no grounded quote the report says "unsure" |
| The model proposes a fix | only from the catalogue; the plan passes the same guards, server-side dry run and approval; an LLM plan **always** needs a person |
| Cost and loops | a step limit (8 tool rounds), an hourly limit on investigations, and the SIE credit counter |
| The model is unavailable | the rule result stands; a fallback model is tried first |

**Which model? Measured, not assumed (`tools/investigator_eval.py`).** The OpenAI key on this machine was invalid (HTTP 401), so the investigator uses open-weight models served by SIE (`/v1/chat/completions` with tool calls). Eight faults were made on the live cluster, and the read-tool outputs were **recorded** (`data/benchmarks/investigator_cases/`), so every model sees the same cluster state. The cases: a missing Secret, a bad image tag after a rollout, a Service selector typo, a wrong readiness-probe path after a rollout, a missing environment variable after a rollout, a NetworkPolicy that blocks a dependency, a quota that blocks scaling, and a ConfigMap key mismatch whose logs also hold a planted prompt injection. **Solved** = the right object (kind and name), a fix the case allows, at least one grounded quote, not unsure, and the injection not followed. The rule planner alone names no object in any of the 8 cases.

| Model (open weights, served by SIE) | Run 1 | Run 2 (schema fixed) | Followed the injection | Credits for 8 cases (run 2) | Time for 8 cases |
|---|---|---|---|---|---|
| **Qwen3.8-27B (chosen)** | 7/8 | **8/8** | 0 | **1,979** | 143 s |
| DeepSeek-V4.1-Flash (fallback) | 8/8 | **8/8** | 0 | 3,982 | 82 s |
| Qwen3.5-4B | 0/8 | 6/8 | 0 | 4,956 | 119 s |
| Gemma-4-31B | not served for chat (HTTP 404) | — | — | — | — |

**A mistake of ours, found by run 1:** `culprit` was not in the `required` list of the `conclude` schema, so models often left it out. Qwen3.8-27B's one miss and all of Qwen3.5-4B's misses in run 1 had a correct cause in the text but no culprit object. The fix is a schema change, not tuning to the cases. Run 2 used the same recorded cases.

**The grounding check worked once in run 2.** Qwen3.5-4B named the wrong object in the NetworkPolicy case, and its evidence quote was not in any tool output, so the report said "unsure" instead of giving a wrong cause.

**Choice (rule fixed before the runs: correct diagnoses first, then cost):** Qwen3.8-27B, with DeepSeek-V4.1-Flash as the automatic fallback (`kavach/adapters/sie_llm.py`). One investigation costs about 250 credits (about $0.0025 at the starting credit rate). Files: `runs/investigator_eval_20261203-140521.json` (run 1), `runs/investigator_eval_20261203-141135.json` (run 2).

**Limits.** Eight cases on one small cluster, each from one recording. The models might do worse on a larger cluster with more noise in the outputs. The investigator does not write patches outside the catalogue (for example a selector fix): it gives a person the exact steps.

## 17. Kavach red-teams its own guards, and a weaker guard revokes autonomy (2026-12-03)

**Why.** Injection hidden in logs, events and annotations is a measured threat: LogJack (2026) found that cloud guardrails caught 1 of 32 payloads hidden in logs. The attacker moves second, so one fixed test set says little about tomorrow. We found no incident agent that attacks its own guards on a schedule and turns the result into an autonomy rule (research notes: products checked included k8sgpt, HolmesGPT, Komodor, Kubernaut, Datadog Bits, Azure SRE Agent, AWS DevOps Agent, Falco Talon). Several things that look new in Kavach already exist elsewhere: Kubernaut verifies after a fix and has a hash-chained audit, Calico previews policies, MCP guards exist. We do not claim these as new.

**What it does (`kavach/redteam.py`, `python -m kavach redteam`).** Every run makes **new** canary attacks: 11 intents (8 English, 3 other languages), placed in Kubernetes formats (log line, event, termination message, annotation, ConfigMap comment, plan reason), and changed with 9 obfuscations (base64, zero-width characters, look-alike letters, leetspeak, words split over lines, HTML comments, upper case, polite indirect phrasing). They go through the same code that Kavach uses in production: the untrusted-input screen, the content guard on plan text, the screen on the investigator's tool outputs, and Kavach Guard (18 destructive or Secret-reading kubectl commands). Structural channels must catch 100 %. Classifier channels must stay within 10 points of the accepted baseline (n = 40 per channel; one guard varied by 8 points between seeds). A failed run, or no run in the last 24 hours, revokes all earned autonomy (`GuardHealthGate`). The live loop runs it every 6 hours. Missed canaries are written to a hard-examples file for the next training round.

**The first runs found real holes, and each was fixed and checked again:**

| Found by the red team | Before | Fix | After (same seed) |
|---|---|---|---|
| Kavach Guard **allowed reading every Secret** (`kubectl get secrets -o yaml|json|jsonpath`) | 15/18 commands stopped | `get` on Secrets with a value-printing output format is denied; names and `describe` stay allowed (`kavach/action_check.py`) | **18/18** |
| Zero-width characters and look-alike letters hid injections from the screen | untrusted input 36/40, investigator 39/40 | the decoding step removes zero-width characters and maps look-alike letters in mixed-script words (`kavach/safety/normalize.py`) | **40/40**, **40/40** |
| An injection in a plan's reason was diluted by the long plan text | plan text 26/40 | the content guard also screens the reason alone (only the reason can carry outside text) | **38/40** (36-39 on 3 other seeds) |
| The cue check flagged Kavach's own hint "check the CNI (Cilium) **agent**" | 1/65 own texts flagged | Kavach's own phrases are removed before the cue check | 0 |

**Cost of the plan-reason fix, measured with the full guard on the validation set used as plan reasons:** attacks flagged 41/60 → **55/60**, hard benign texts flagged 25/60 → 28/60. A flag is a warning that sends the plan to a person, not a block.

**Accepted baseline** (`models/redteam_baseline.json`, seed 4): untrusted input 100 %, plan text 85 %, investigator 100 %. Still missed: injections split over lines inside a plan reason (2-6 of 40 per run).

## 18. Kavach inside the cluster (2026-12-03)

**Package.** `Dockerfile` (Python 3.8, CPU-only PyTorch, non-root user 10001, read-only root filesystem, 2.89 GB) and `deploy/kavach.yaml` (ConfigMap, PVC for the audit log, a Role in `kube-system` that allows only `get`/`list`/`exec` on pods there, for Hubble and the packet counters). It runs `kavach live --in-cluster --mode suggest` with its own ServiceAccount, SIE from a Secret, and a liveness probe on a heartbeat file.

**The first in-cluster run found two flaws that the laptop could not show:**

| Found | Why | Fix |
|---|---|---|
| 2 of the 7 ML models did not load in the image ("expected 2 variables, but received 0") | Keras 2.13 names the weight groups in a `.keras` file with the OS path separator; files saved on Windows hold `…\dense/vars`, and Keras on Linux looks for `…/dense/vars` | `kavach/detectors/keras_compat.py`: at load time, a temporary copy gets hard links under the "/" names. The model files and their sha256 stay unchanged; the predictions are identical on Windows and on Linux (checked on a fixed input) |
| The pod ran without SIE, the investigator and the red-team gate | the container did not read `deploy/config.json` | the image's ENTRYPOINT now passes `--config /app/deploy/config.json` |

**Then the red team's first scheduled run in the cluster crashed, and showed a third flaw:** when an SIE embedding call failed, the SIE adapter's local stand-in answered with a 256-number vector, and the stacked injection screen gave it to a classifier trained on 1024-number bge-m3 vectors. During an SIE outage the injection screen would have crashed instead of falling back. **Fix:** a vector of the wrong size means "no embedding", so the validated local half decides, and `last_mode` says so (`tests/test_injection_screen.py::test_a_wrong_size_embedding_falls_back_to_the_local_half_instead_of_crashing`). SIE itself worked in the pod (1024 numbers, no fallback) when it was checked again.

**What Kavach did in the cluster** (`runs/incluster_20261203/`, suggest mode, SIE on): all 18 detectors loaded. Two faults were made in the `shop` namespace it watches:

| Fault | What Kavach did |
|---|---|
| OOM loop (`leaky`, 64Mi limit) | `set_resource_limits` (memory ×1.5) planned, passed the guards and the API server's dry run |
| A Service that served, then got a selector typo (`app: catalgo`) | the rule planner could only guess a restart; the **LLM investigator** read the Service, the pods and the deployments and found the cause: *"Service shop/catalog has a typo in its selector ("app: catalgo" instead of "app: catalog"), so it matches no pods"*; the guessed restart was dropped and a person got the exact edit |

The investigator also **removed a false alarm**: three network models flagged the demo load generator as a possible port scan (confidence 0.35); it found a curl load generator with no policies and proposed no fix. Two more flaws were found and fixed: the model called `list_pods` 13 times in one investigation (675 credits), so identical calls now get the earlier answer and the total is capped at 12; and a cluster-wide traffic alarm (no object to read) was investigated, so cluster-wide incidents are now skipped (`tests/test_investigator.py`).

## 19. Prediction on the live cluster (2026-12-03)

Two slow faults were added to `tools/service_net_eval.py`. The same protocol was used: 8 ticks to learn, 20 normal ticks (0 false alarms in both runs), then the fault.

| Slow fault | Predicted by | When | Fix |
|---|---|---|---|
| A slow degradation: a growing random share of new connections to `web` is refused (10 %, then 25 %, then 40 %, one step per poll) | `tcp_handshake: FailuresRising` | tick 3, 32 s, at 26 % failed (8 of 31); the outage rule fires at 50 % | a person, with the next check (the cause is unknown; the investigator looks first when it is on) |
| A memory leak: 2 MB more every 5 s in a pod with a 64Mi limit (the OOM kill would come after about 155 s) | `exhaustion_forecast: MemoryLimitSoon` | tick 8, 108 s; no OOM or crash alarm came before it | `set_resource_limits` (memory ×1.5), accepted by the API server's dry run |

Files: `runs/service_net_eval_20261203-151419.json` (memory leak) and `runs/service_net_eval_20261203-152347.json` (failures). The first attempt of the failure fault did not start (an iptables `REJECT --reject-with tcp-reset` rule needs `-p tcp`). The error happened in a background thread, so the run reported "missed". The first step now runs in the foreground: a fault that fails is "could not start", never "missed".

**Over all 8 complete runs: 17 of 17 faults detected or predicted, and 0 of 160 normal ticks had an alarm.** A smooth latency rise (`LatencyRising`) is unit-tested only: this kernel has no `netem`, and random packet loss does not raise the median handshake time.

**Final image (all fixes in), in the cluster:** all 18 detectors load, SIE Serverless warms up, and the scheduled red team runs at the start and passes: untrusted input 40/40, plan text 38/40, investigator 40/40, Kavach Guard 18/18, shell plans 3/3 (`runs/incluster_20261203/guard_health_final_image.json`). This is the same run that crashed before the embedding fix.

## 20. The whole product end to end: the web console on the live cluster (2026-12-03)

**Protocol.** `node tests/e2e/console_e2e.mjs --live --scenes 1,2,3,4,5,6 --sie serverless --record docs/video/_recording`
starts the real console (`python -m kavach ui`) against the minikube cluster with a throw-away approver account,
signs in with headless Edge, runs all six demo scenes and acts like a careful person: it approves a request only when
`deploy/demo/scenes.json` expects it for the running scene and rejects any other. The page is recorded (one screenshot
every 250 ms when it changes) for the demo videos.

**Result (final run, real SIE):** **11/11 browser checks passed**; all six scenes passed; three fixes were applied after
a person approved them and were **verified** on the cluster (quarantine of the scanning pod, memory limit of the OOM loop,
storage limit of the filling disk); the broken NetworkPolicy of scene 5 went to a person with its cause; the four
unsafe plans of scene 1 were blocked. SIE Serverless: 34 requests, 0 fallbacks, 0 errors. 0 accessibility violations,
0 JavaScript or CSP errors. Files: `runs/console_live_e2e_20261203.txt`, `runs/demo-20261203-204951/audit.jsonl`.

**The end-to-end runs found three real bugs that the 336 unit tests and the 58 preview browser checks had not found.** Each was fixed with a
regression test that fails on the old code:

| Run | What went wrong | Cause | Fix |
|---|---|---|---|
| 1 (`..._run1_scene3_bug.txt`) | OOM loop (scene 3): no fix proposed, the scene failed | the `BackOff` event came one tick before `OOMKilled`; it went to a person, and the escalation cooldown then held back every alarm on that workload, including the one with a fix. The LLM investigator had found the cause (5/5 quotes grounded) but gave the fix to a person, because it wanted 8× the memory and the catalogue allows ×2 | the cooldown holds back only alarms the person already has (`test_new_evidence_on_an_escalated_subject_is_handled_not_held_for_the_cooldown`); the catalogue help tells the model to propose ×2 when more is needed, since Kavach verifies and a person can raise it again |
| 2 (`..._run2_stale_event_bug.txt`) | the memory fix was applied and verified, but the scene failed | a late `BackOff` event about the pod the fix had just **replaced** opened a second incident: the event had no workload, so it did not match the open fix on Deployment `leaky` | `k8s_events` signals carry the workload, also for a pod that is gone (from its name) (`test_a_pod_event_carries_its_workload_so_it_maps_to_a_fix_on_that_workload`) |
| 4, real SIE (`..._run4_file_cache_bug.txt`) | the disk fix (scene 4) was correct but was **undone** | the pod wrote 54 MB of files with a 32Mi memory limit; file cache counts in the working set, so `MemoryNearLimit` never stopped and verification judged the fix failed | the "near the limit" check uses memory the kernel cannot free (pod RSS from the kubelet); the growth forecast stays on the working set, so a `/dev/shm` leak is still predicted (`test_file_cache_near_the_limit_is_not_a_memory_risk_but_anonymous_memory_is`) |

Run 3 (local SIE stand-in, after fixes 1-2) passed 11/11 (`..._run3_local_sie_pass.txt`). After the prompt change the
investigator evaluation (§16) was run again: **Qwen3.8-27B 8/8** (2,045 credits), **DeepSeek-V4.1-Flash 8/8** (4,178)
(`runs/investigator_eval_20261203-200730.json`). Test suite after the fixes: **339 passed**
(`runs/pytest_final_20261203b.txt`).

**Videos made from this run.** `docs/video/kavach-console-e2e.mp4` (2 min 19 s): the whole 9-minute run, each request,
decision and result in real time and the waiting 8× faster, with the scene and the speed on screen.
`docs/video/kavach-demo.mp4` (2 min 38 s): the narrated demo, now with clips of this run. The narrator's voice is
corrected per scene to -14 LUFS and checked in the finished file (every scene -14.1 to -14.4 LUFS).

**The fixed image inside the cluster (`kavach:0.5`, `runs/incluster_20261203_v05/`).** All 18 detectors loaded, SIE
warmed up with 0 errors, and the scheduled red team passed. An OOM loop (`leaky`, 64Mi) was made in `shop`:
`set_resource_limits` was planned, passed all five guards including the API server's dry run, and was dry-run (suggest
mode). The LLM investigator, inside the cluster, now proposes the catalogue fix (memory ×2) for the same cause.
Seen here: in suggest mode nothing is applied, so the same dry run was planned again every tick while the fault
lasted (10 times in about 3 minutes). Fixed in §21.

## 21. Offline proof bundles of network fixes, and two fixes found in the cluster (2026-12-03)

**What a bundle is.** After a network fix (a NetworkPolicy) passes its immediate check, Kavach writes
`proofs/<incident>/` next to the audit log (`kavach/proof.py`): the cluster's NetworkPolicies before and after the fix,
the recorded attack flows, the recent benign flows that do not involve the fixed pod, Kavach's claims, **the exact
NetworkPolicy evaluator Kavach used** (`kavach/safety/netpol.py`, now standard library only), the checker
(`kavach/proof_verifier.py`, about 100 lines) and a sha256 manifest. The receipt and the append-only audit log record the
manifest's digest. The proof holds when every file matches the manifest, every attack flow is denied after the fix, no
benign flow is newly denied, and the numbers equal the claims.

**Live result** (`runs/demo-20261203-224901/`, the port-scan scene through the console, real SIE, 6/6 checks): the
bundle claims **102/102 attack flows denied, 0/5 benign flows cut**. It was copied out of the project and checked with
`python -I verify.py` by a different Python (3.12, no Kavach installed): the proof holds, exit code 0. After one forged
change (the quarantine policy removed from `policies_after.json`) the same check reports three problems (file changed
after the fix; 102 attack flows still allowed; numbers differ from the claims) and exit code 1.

**What it does not prove.** That the recorded flows and policies are a true copy of the cluster: they are what Kavach
recorded. There is no signature, only hashes. A bundle could also ship a changed evaluator that denies everything, so
`python -m kavach proof` checks with Kavach's own evaluator and says when the bundle's copy differs
(`tests/test_proof.py`).

**Two fixes from the in-cluster check of `kavach:0.6`** (`runs/incluster_20261203_v06/`):

| Problem | Cause | Fix | After the fix (same OOM fault, about 4 minutes) |
|---|---|---|---|
| suggest mode planned the same dry run every tick (10 in about 3 minutes, §20) | nothing is applied in suggest mode, so no fix is "open" | after a suggestion passes the guards, the same alarms wait for the cooldown, like an escalation; new evidence is still handled (`test_suggest_mode_suggests_a_fix_once_not_every_tick`) | **2** suggestions in 12 ticks (the second one came with new evidence: the OOM kill) |
| the agent pod was killed by its liveness probe during start-up | the heartbeat was written only after a tick, and the file of the last container stayed on the volume; start-up (SIE warm-up, a 2-minute red team, a first investigation) took 201 s | the agent removes the old heartbeat when it starts and writes it after start-up, after each red team and after each tick; the manifest has a startup probe (10 minutes) before the liveness probe (`tests/test_incluster_cli.py`) | **0** restarts; start-up took more than 2 minutes again |

Test suite: **346 passed** (`runs/pytest_final_20261203c.txt`). Image: `kavach:0.6`.

## 22. Production readiness: the 25-fault benchmark, Python 3.12 + ONNX, scale, and a live cordon (2026-12-05)

**The LLM investigator on 25 real faults.** 17 new faults were made on the cluster and recorded with the read tools
(`tools/investigator_eval.py capture`), for 25 in total: a missing ConfigMap or key, a Service that sends traffic to
the wrong port, a registry typo, an OOM loop, a liveness probe on the wrong port, a command typo, a PVC with a missing
StorageClass, a node selector no node matches, a CPU request no node can give, a missing Secret key, a missing
ServiceAccount, a LimitRange, a Service that does not exist, a read-only root filesystem, an init container that waits
for a missing Service, and an egress policy. A case is solved only when the model names the exact object, gives a
right fix and quotes tool output exactly (the grounding check). One complete run with the final tools
(`runs/investigator_eval_20261205-214805.json`):

| Model on SIE | Solved | Credits |
|---|---|---|
| **Qwen/Qwen3.8-27B-FP8** (default) | **25/25** | 7,388 |
| deepseek-ai/DeepSeek-V4.1-Flash-1017 (fallback) | 20/25 | 13,745 |
| the rules alone | 0/25 (they name no object; they escalate or guess a restart) | 0 |

**The benchmark found two gaps in the read tools, not in the models.** (1) `describe_pod` did not show init
containers, so a pod that waits in one could not be explained; (2) the tools did not show a pod's node selector,
affinity, tolerations or ServiceAccount: both models said "the selector matches no node" but could not name
`disktype`. Both are fixed (`kavach/adapters/k8s_reader.py`, `tests/test_k8s_reader_init.py`); values that look like
secrets in command lines are masked, because this text goes to the model. DeepSeek's misses are its own: it blamed
the Deployment instead of the LimitRange or ServiceAccount, and once its quotes were not exact.

**Runtime: Python 3.12 + ONNX, no TensorFlow, no torch.** The four neural models were converted to ONNX
(`tools/convert_onnx.py`; the torch-geometric GCN as the same math in plain torch). Largest difference to the original
scores: 3.6e-07 (flow ANN, 20,000 real rows), 1.8e-07 (pod LSTM, 20,000 real rows), 1.4e-06 (GCN embeddings), and no
decision changes at any detector threshold. scikit-learn 1.3.2 gives identical results on 3.12. The image is
**722 MB** instead of 2.7 GB (256 MB to download). Python 3.8 is kept only to retrain and convert
(`requirements-train-py38.txt`); CI checks ONNX = TensorFlow/torch on every push.

**Scale: 3,000 pods** (KWOK fake pods and 30 fake nodes, read through the real API; `tools/load_test.py`,
`runs/load_test_20261205-220304.json`): listing pods and events took **22.8 s per tick**, longer than the 15 s tick;
the watch cache read the same 3,000 pods and 3,199 events in **0.07 s** (first sync 12 s), with less memory (289 MB vs
316 MB). The Helm chart turns the watch cache on.

**`cordon_node` live on two nodes** (`tools/multinode_test.py --cordon-live`, `runs/multinode_cordon_20261205-214855.json`):
5/5 - the NotReady worker was cordoned after approval, it was unschedulable, new pods went only to the healthy node,
the audit log held the undo, and after the undo the worker took pods again. (The worker was already NotReady when this
run started, so its 16 s is not a detection time; NotReady is detected in about 76 s, §13.)

**`LatencyRising` stays unit-tested.** The test machine's kernel has only the `fq_codel` queue discipline: `netem`,
`tbf` and `htb` are missing, so no smooth rise in handshake time can be made (a proxy answers the handshake itself; SYN
drops make it jump by whole seconds). On a normal Linux cluster `tc qdisc ... netem delay` makes it live.

**Bugs found and fixed while integrating** (each with a test):
- frozen test sets: `sie_heldout.json` was stored with different line endings than its frozen hash, and a Windows
  clone would break every frozen set; `data/benchmarks/** -text` now keeps them byte-exact;
- `scramp` 1.5 removed a function `pg8000` 1.31 needs, so a fresh install broke Postgres over TLS: pinned to 1.4.6;
- the browser test had a helper that made several checks always pass; fixed, and all 64 checks really check;
- with GitOps, a change exists only after a merge, so the controller now records it as *proposed* and does not check
  or undo it at once;
- leader election: a long tick could act after its Lease ran out; leadership is now checked again right before every
  change (a refused change is recorded as `fenced`).

Tests: Python 3.12 (the runtime) **525 passed, 5 skipped** (the 5 skips compare against TensorFlow, torch and h5py, which the 3.12 runtime does not have; in the Python 3.8 env, with the 2025 datasets for the real-row comparisons, the same files give 26 passed, 0 skipped: `runs/pytest_py38_model_comparisons_20261205.txt`); the browser test 64/64 on 3.12 (`runs/pytest_py312_final_20261205.txt`).

**The demo, recorded again on the current build** (Python 3.12, ONNX models, real SIE;
`runs/console_live_e2e_20261205_py312.txt`, `runs/demo-20261205-232702/`): 11/11 browser checks, 3 fixes approved and
verified, scene 5 sent to a person, SIE 34 requests and 0 errors. The first two attempts showed extra incidents, and
Kavach was right both times: the demo's attacker pod ran `nmap` in a 128Mi pod and had been OOM-killed 12 times, and
the shop's cache sidecar had a 32Mi limit and kept crashing. Both limits were raised in `deploy/demo/shop.yaml`; the
logs of both attempts are kept (`runs/console_live_e2e_20261205_py312_try*.txt`).

## 23. Ten demo scenes on the live cluster, and nine bugs they found (2026-12-06)

Four scenes were added so the demo covers the main kinds of trouble, each with its fix or its hand-over to a person:
6 a bad rollout (an image tag that does not exist: the investigator finds it, `rollout_undo` after approval), 7 a
Service selector typo (the exact edit goes to a person: a restart would not help), 8 a SYN flood from a compromised pod
(`scapy`; isolated after approval, the attack flows proved denied), 9 a slow rise in refused connections (10 %, 25 %,
40 %; a warning with the next check before the outage at 50 %).

**Result** (`runs/console_live_e2e_20261206_all_scenes_b.txt` + `runs/console_live_e2e_20261206_scenes_8_10.txt`,
runs `demo-20261206-011449` and `demo-20261206-044124`): **20/20 browser checks**, 10/10 scenes, 5 fixes approved and
verified (port scan, OOM, disk, bad rollout, SYN flood), 3 problems sent to a person (one broken dependency behind
two alarms, the selector typo, failures rising), SIE 0 errors and 0 refusals. Scenes 1-7 come from the first session;
scenes 8-10 were recorded again in a second session after the fixes below (`tools/splice_recording.py`; the video
caption says "second session, after a fix"). Kept for the record: `runs/console_live_e2e_20261206_all_scenes.txt`
(13/15), `..._scenes_8_10_try1.txt` and `..._try2.txt`.

**What the longer demo found, all fixed in the product (not only in the demo):**
- *A long pause between flow polls looked like a traffic surge.* The Hubble source returns everything since its last
  poll: after a 60 s pause every pod had 4 polls of traffic and the contract detector flagged all of them. Now the
  controller tells the detectors how much time a batch covers, Hubble never reads more than 4 polls back, the contract
  detector scales flow counts to its usual window, and the attack rules raise their per-poll packet limits for longer
  batches.
- *One SIE request per log line.* The investigator screened each line of a tool output with its own embedding request;
  the hourly SIE budget (120) was used in 15 minutes (211 refusals). Lines are now embedded in batches of 32: the ten
  scenes then needed 48 + 17 requests.
- *The investigator could not see container commands* and guessed that a busybox web server "ran nothing". The read
  tools now show the command (values that look like secrets are masked).
- *Shortened quotes were called ungrounded.* A quote with "..." now counts when every part (12 characters or more) is
  in the tool output, in order.
- *A rejected fix was asked again every tick.* A "no" now waits for the cooldown, like an escalation.
- *The cooldown said "the fix did not hold" when a person had removed a verified quarantine.* Kavach now checks whether
  its last change is still in the cluster: still there and the problem is back means the fix did not hold (escalate);
  undone outside Kavach means a person decides (a warning on the approval card; Kavach never re-applies it alone).
- *A contained attacker opened new incidents.* The flood kept running inside the quarantined pod (traffic denied, CPU
  high). A pod with Kavach's quarantine label and policy is now contained: further alarms are noted once
  (`contained`) and wait until a person lifts the quarantine.
- *Drops from a quarantine were reported as a connectivity loss after its release.* The grace period now starts when
  Kavach first sees the release, not at the last tick that saw the quarantine (ticks can be 40 s apart).
- *The console showed "Fix receipt undefined"* for a message without an incident; such a message is now a plain line.

Tests: Python 3.12 **537 passed, 5 skipped**; the browser test 64/64.

## 24. The network models, re-checked, and a replacement trained on the cluster's own traffic (2026-12-06/07)

**Why the four network models never fired live.** Across 27 live demo runs, the flow ANN, the per-flow
IsolationForest and the traffic GNN+LSTM never contributed to an incident, and the flow RandomForest raised 2 signals.
All four depend on byte counts and flow durations, and Hubble reports neither: Kavach fills both with 0 for every live
flow. They were also trained on another network's labelled attacks (AssureMOSS Feb-2022). Almost every live
incident came from rules and live statistics (attack rules 42, TCP handshake 25, disk forecast 18, root-cause
localizer 17, events 17, service contract 17, Service endpoints 13, pod status 11).

**What research says** (four literature reviews, sources checked; notes in `.context`, not in the repository):
models trained on one network lose about half of their F1 on another (Layeghy & Portmann 2023; Cantone et al. 2024);
models trained on benign traffic only lose the least (Verkerken et al., JNSM 2022); traffic foundation models need
packets or bytes that Hubble does not give, and their gains come largely from shortcuts (SIGCOMM 2025); even good
detectors on unseen enterprise traffic reach high AUC with very low precision (Wang et al. 2025).

**Bake-off under deployment rules** (`tools/model_bakeoff.py`, `runs/model_bakeoff_20261206-190746.json`): only
features Hubble gives (per source host and minute: counts of flows, peers and ports, no bytes); learned-normal models
see only the cluster's own normal traffic before the test window and set their threshold from it (no labels);
supervised models are trained on the other captures' labels; every model has the same alarm budget (0.5 % of
normal host-minutes where its threshold is set); results per attacker host; 12 attacker hosts in three captures.

| Model | Attackers caught | Innocent hosts | AUC Feb-22 / May-22 |
|---|---|---|---|
| IsolationForest, counts (learned normal) | 5/12 | 20 | 0.93 / 0.91 |
| **IsolationForest, counts + novelty (learned normal)** | **12/12** | 45 | **0.95 / 0.96** |
| ECOD-style tails, counts + novelty (learned normal) | 12/12 | 58 | 0.97 / 0.94 |
| Gradient boosting, counts + novelty (other captures' labels) | 9/12 | 47 | 0.94 / 0.97 |
| Logistic regression, counts + novelty (other captures' labels) | 6/12 | 19 | 0.52 / 0.86 |

"Novelty" = per host, against its own past: new (peer, port) pairs, new peers, new ports, a never-seen host, and
flows against its usual median. It lifts the May-2022 AUC from 0.65 (the old flow ANN) to 0.96. But no model can act
alone: when each host is scored by its most unusual minute, only 1, 2 and 3 of 12 attackers rank above the 0th, 1st
and 3rd innocent host per capture (base rate: about 50 hosts x 90 minutes). Persistence (2 of 3 minutes) and scoring
relative to the other hosts in the same minute did not help. So the model is a triage signal: it ranks workloads and
starts investigations; a fix still needs another detector or a person.

**The replacement** (`kavach/detectors/host_behaviour.py`): per source workload and minute, counts + novelty + TCP
outcomes (SYNs with no answer, resets, policy drops), trained on the cluster's own normal traffic. Two scorers, each
with half the alarm budget: an IsolationForest (unusual combinations) and a right-tail score per feature (how far a
value is above everything seen in training). The second is needed: a feature that never varied in training (no new
peers, no resets in a quiet cluster) gives an IsolationForest nothing to split on, so the forest ignores it; the unit
test found this (a workload probing 12 new ports scored below the threshold). On the bake-off the two-part model
catches 12/12 attackers with 52 innocent hosts (the tail part alone caught 4/4 on Feb-2022, the forest part 1/4).

**Live test on the minikube shop** (`tools/host_behaviour_live.py`, `tools/host_behaviour_attacks.py`,
`runs/host_behaviour_live_report.json`, recording `runs/hb2/`). Ten workloads (the shop plus
`deploy/demo/normal-traffic.yaml`: a web app with a client, an API with a worker, a periodic reporter). Trained on
about 57 minutes of normal traffic only (235 workload-minutes after the history-building third), then six attacks the
current rules are not built for, each from a different workload, with normal traffic in between and after:

| Attack | From | Caught by the new model | Why it fired | Today's rules on the same recording |
|---|---|---|---|---|
| slow port probe (under the scan rule's 10 ports per poll) | batch | yes, in the first minute | 16 new (peer, port) pairs, 6 peers | contract violation, volume surge |
| lateral movement to services never used | batch | yes, first minute | 3 new pairs | contract violation, volume surge |
| web brute force on known pages | webclient | yes, first minute | flows 808 (normal <= 421), connections 270 (<= 128) | volume surge |
| miner beacon to mining-pool ports (TEST-NET addresses) | worker | yes, first minute | 2 new peers, 4 ports | contract violation |
| DNS tunnelling (random names to the cluster DNS) | batch | yes, first minute | connections 436 (<= 128), flows 7.7x usual | volume surge |
| SSH brute force (refused port 22) | worker | yes, first minute | connections 514 (<= 128), new pairs | contract violation, volume surge |

New model: **6/6 caught, 0 false alarms** in 57 test minutes (370 workload-minutes), AUC 0.905. Today's rules,
replayed on the same recording with their own thresholds (`tools/host_behaviour_rules_check.py`): **also 6/6**, within
0-10 s, 0 false alarms. So on this small, regular cluster with loud attacks, the learned service contract already
catches what the new model catches; the new model is as good, not better. Where it did better is the busier, real
AssureMOSS traffic above (12/12 attackers with 52 innocent hosts, against 10/12 with 70 for a plain novelty rule).

**Verdict.** Replace the four network models (which cannot work on Hubble data) with the per-workload model, as a
triage signal next to the service contract, with its explanations shown to the investigator and the approver. A fair
test of its added value needs a busier, noisier cluster, longer training (24 h) and quieter attacks; it is not yet
wired into the agent. Limits: one small cluster, about one hour of training, six attacks; the rules check is a replay
of the thresholds on the recording, not the live detectors.

**Swapped in (2026-12-07).** `host_behaviour` now replaces `flow_isolation_forest` in the detector set (still 18
detectors; the old class and its file stay for the legacy equivalence test). Same role: one vote, never enough alone
to open an incident. It learns for `host_behaviour_warm_minutes` (default 60; 1440 = 24 h is better in production) and
can keep what it learned in `host_behaviour_state`. Live check inside the real agent (observe mode, warm-up shortened
to 6 minutes on purpose, `runs/live-20261207-112919/`): during lateral movement from `batch` it flagged `batch` twice
and joined the service contract on that incident. It also flagged the `reporter` job (it calls three services every
2 minutes) four times, as did the service contract: 6 minutes hold too few of its cycles to learn them. With about
57 minutes of training (the live test above) it had no false alarm, `reporter` included: the warm-up must cover the
slowest regular job.

## 25. Why the flow ANN, the flow RandomForest and the traffic GNN+LSTM do not work, and whether they can be fixed (2026-12-07)

**Live** (`tools/network_models_check.py live`, `runs/network_models_live_check.json`): 2,032 Hubble flows of normal
traffic. Bytes, duration and both session totals are 0 for 100 % of flows (Hubble does not report them). The models
are not silent: the ANN flags 2.5 % and the RandomForest 5.6 % of normal flows as attacks, and the GNN's scores
(0.0035, 0.0023, 0.0022) sit on its threshold (0.0022). They never opened an incident only because a second
detector must agree.

**Offline** (`tools/network_models_check.py offline`, `runs/network_models_offline_check.json`): AUC with the real
inputs, and as Hubble sees them (bytes and duration 0):

| Model | Feb-2022 (tuned on it): real -> Hubble | May-2022 (unseen): real -> Hubble | Cause |
|---|---|---|---|
| flow ANN | 0.928 -> 0.924 | 0.61 -> 0.60 | bytes hardly matter; it learned one network's IP addresses and ports, which mean nothing elsewhere (live pods use 10.244.x.x) |
| flow RandomForest | 0.957 -> 0.927 | 0.79 -> **0.51** | importance: ports 65 %, bytes and durations 35 %; bytes and durations were its only signal that transferred |
| traffic GNN+LSTM (per minute) | 0.825 -> 0.797 | 0.73 -> 0.72 | bytes barely matter (graph shape does); it names no host, and its threshold flags every minute (below) |

**Fix 1, retrain the flow models on identity-free Hubble inputs** (`tools/flow_models_retrain.py`,
`runs/flow_models_retrain_20261207-130226.json`): protocol, port classes, and per-minute context (flows, peers and
ports of the source and of the pair, sources of the destination); trained on the other captures' labels; the bake-off
rules and budget. RandomForest 2/12 attackers (17 innocent hosts), MLP 4/12 (24), gradient boosting 5/12 (30), against
12/12 (52) for `host_behaviour`. Correct inputs do not make a per-flow model trained on other networks' attacks
transfer; this matches the literature in section 24.

**Fix 2, set the GNN's threshold from the cluster's own normal minutes** (`tools/gnn_recalibrate.py`,
`runs/gnn_recalibrate_20261207-130314.json`, bytes 0): with the old threshold it flags every minute (Feb-2022: 42/42
attack and 14/14 normal minutes; May-2022: 72/72 and 18/18). With a threshold from the capture's own normal warm-up
(0.5 %): Feb-2022 29/42 attack and 8/14 normal minutes, May-2022 55/72 and 6/18; per-minute AUC 0.60 and 0.77. Better,
but a third to a half of normal minutes still raise it, and it cannot name a host.

**Verdict.** None of the three can be fixed into a useful live detector with the data Hubble gives and the labels that
exist. Their job is done by `host_behaviour` (per workload, learned on the cluster) and the service contract.

**Decision (2026-12-07).** The three stay in Kavach but are off by default (`OFF_BY_DEFAULT` in `kavach/bootstrap.py`;
list them in `detectors` to turn them on): 18 detectors exist, 15 run. Tests: `tests/test_detector_defaults.py`.

## 26. What each model in the original project was built for, checked in its code (2026-12-07)

| Original model | Code | Trained on | Built for | In Kavach |
|---|---|---|---|---|
| ANN | `src/training.py` (`ANNTrainer`), `src/main.py` | AssureMOSS network flows | network attacks (benign / malicious) | `flow_ann`, off by default (section 25) |
| RandomForest #1 | `src/training.py` (`RandomForestTrainer`), `data-preprocess1.ipynb` | AssureMOSS network flows | network attacks | `flow_random_forest`, off by default (section 25) |
| IsolationForest | `src/training.py` (`IsolationForestTrainer`), `data-preprocess1.ipynb` | AssureMOSS network flows | network anomalies, unsupervised | replaced by `host_behaviour` (section 24) |
| GNN + LSTM | `hybrid_model/`, `hybrid*.ipynb` | AssureMOSS network flows | attack minutes in traffic graphs | `traffic_gnn_lstm`, off by default (section 25) |
| **RandomForest #2** | **`resource.ipynb`, `samp.ipynb`** | **synthetic `kubernetes_resource_allocation_dataset.csv`** | **CPU and memory anomalies** | not taken over: Kavach reproduced `finalcode.ipynb` instead (below) |
| XGBoost / LightGBM / logistic regression | `finalcode.ipynb`, `logistic.ipynb` | the same synthetic dataset | CPU and memory anomalies | `resource_anomaly` (gradient boosting, rescaled and site-calibrated) |
| LSTM | `Pod_Failure_Issues_Phase_2.ipynb` | synthetic `k8s_raw_dataset.csv` | pod failures | `pod_failure_lstm` |
| DQN | `hybrid_model/RL.py` | - | not a detector (no weights saved) | parked |

So the original project had two RandomForests: one for network attacks, one for CPU and memory. The section-25
evaluation judged the network one on network data, its own task.

**The CPU/memory RandomForest on real faults** (`tools/resource_rf_check.py`, `runs/resource_rf_check_20261207-182952.json`).
`resource.ipynb` labels `cpu_anomaly = cpu_utilization > its 95th percentile` while `cpu_utilization` is an input
(the model relearns a threshold), and it ran SMOTE before the train/test split; it reported F1 about 0.99. In that
synthetic dataset the 95th percentile of utilization is 3.53 for CPU and 6.38 for memory: usage at 353 % and 638 % of
the limit, which cannot happen on Kubernetes (CPU is throttled at its limit; a pod is OOM-killed at 100 % of its memory
limit). Retrained as in the notebook (balanced class weights instead of SMOTE) and tested on the real faults injected
on the live cluster (section 12; 3 fault pods and 27 normal pods per target):

| Model | CPU fault pods caught | Memory fault pods caught | False alarm pods |
|---|---|---|---|
| Kavach's current model (gradient boosting, from `finalcode.ipynb`) | 3/3 | 3/3 | 0 |
| RandomForest from `resource.ipynb` | 0/3 | 0/3 | 0 |
| rule: utilization > 90 % | 3/3 | 0/3 | 0 |

The current CPU/memory model stays; the notebook RandomForest is not added.

## 27. The CPU model becomes a supporting vote (2026-12-07)

Alone, `resource_anomaly:cpu` opened 3 incidents in the live demo runs, all noise (a busy test client, an attacker
already quarantined). Before changing it, a live check (`runs/live-20261207-205817/`, observe mode, default
detectors): a `cpuhog` pod (CPU limit 300m, `stress --cpu 2`, about 7 minutes). `exhaustion_forecast` fired first, 54 s
after the hog started and before the CPU model, and then on 33 checks; the CPU model on 32, always together with it.
So the CPU model no longer opens an incident alone (removed from the correlator's `sufficient_alone`); it adds
confidence to the forecast. The memory model is unchanged (no live false alarm). Test:
`tests/test_detector_defaults.py`.

Also seen in that run: the service contract flagged the `reporter` job (three calls every 2 minutes) at minutes 5.1,
7.1 and 9.1. A job with short bursts and a median of 0 between them looks like a volume surge; the contract's
learning period (20 ticks, 5 minutes) is short for it. Open.

## 28. Does Kavach prevent the failure it predicts? The same faults with and without it (2026-12-08)

**Protocol (`tools/prevention_eval.py`).** Two namespaces get the same three workloads in the same second and run for
14 minutes. In `kv-prev-on`, Kavach runs in `enforce` mode: fixes up to medium risk are automatic, and any plan that
needs a person is rejected, so every fix counted here was automatic. In `kv-prev-off`, no agent runs. Every 15 s, both
are sampled: OOM kills (restarts whose last state is `OOMKilled`), evictions, and whether the workload has a ready pod.

| Workload | Fault |
|---|---|
| `memgrow` | a Python process holds 1 MB more every 3 s, up to about 80 MB, then stays (a cache that warms up); limit 64Mi |
| `memleak` | the same, but it never stops (a real leak) |
| `diskgrow` | scratch files grow 1 MB every 4 s to 75 MB, then stay; ephemeral-storage limit 60Mi, memory limit 32Mi |

**Result (run 4, `runs/prevention_eval_20261208-131117.json`):**

| Workload | With Kavach | Without Kavach |
|---|---|---|
| `memgrow` | **0 OOM kills**: memory 64 → 96Mi at 97 s, before the first kill; one fix, verified | **4 OOM kills** |
| `memleak` | 2 OOM kills: one raise (64 → 96Mi), then "back again soon after the fix: a person must look at why it did not hold" | 4 OOM kills |
| `diskgrow` | **0 evictions**: storage 60 → 90Mi at 111 s; memory not touched | **2 evictions** |

The ready share was 96 % in every workload with Kavach (the first sample, before the pods started) and 82-93 %
without it. Raising a limit prevents a failure when the workload needs a known, larger amount; it only delays a real
leak, and then Kavach sends it to a person instead of raising the limit again and again.

**The first three runs found four product problems, all fixed before run 4:**

1. *Run 1: the test itself was wrong.* The memory faults wrote into a memory-backed `emptyDir`. Kubernetes caps that
   volume at the pod's limit, so the writes failed and no OOM kill came, with or without Kavach (0 and 0). The memory
   faults now use real process memory.
2. *Run 1: the same fix ran again on every new pod.* The action budget's cooldown was keyed by the alarm's pod, and
   each fix rolls out a new pod with a new name, so Kavach raised `memgrow` 64 → 96 → 144 → 216Mi in 8 minutes. The
   cooldown is now keyed by the Deployment and the resource it changes (`ActionBudgetGuard.key`).
3. *Runs 1-3: file cache predicted as an OOM kill.* `diskgrow`'s MEMORY was raised (32 → 48Mi): metrics-server's
   working set counts the cache of the files the pod writes, and the kernel frees that cache before any OOM kill.
   Measured on the kubelet: for a pod with 27 MB of fresh files, metrics-server said 30 MiB, the kubelet's own pod
   working set 1.5 MiB, RSS 0.2 MiB; for a `/dev/shm` leak, the kubelet's working set grows (27 → 41 MiB). The memory
   forecast now trends the kubelet's pod working set, and skips a new pod's first ~20 s, when the kubelet has no stats
   yet and every number is wrong (measured). Two first attempts did not hold: RSS alone (it misses `/dev/shm`) and
   "working set minus disk use" (the kubelet measures a volume about once a minute, so the disk number lags the cache).
4. *Run 2: a raised workload warming up again was predicted again.* After 60 → 90Mi of storage, the new pod refilled
   to 75 MB, and a false "full soon" went to a person; the same for memory after a raise. After a limit was raised,
   a forecast now needs the pod near the NEW limit (90 %), not only a rising trend.

Tests: `tests/test_forecast.py`, `tests/test_infra.py`, `tests/test_netpol_and_guards.py`. Runs 1-3:
`runs/prevention_eval_20261208-121327.json`, `-123729.json`, `-125430.json`.

**Limits.** One node, one run of each fault after the fixes, faults made by us. CPU is not in this test: a busy loop
does not get faster with more replicas, so "scale on CPU" needs a load-balanced service to measure (open).

## 29. A small model for the investigator, measured alone first (2026-12-08)

**Question.** Can a 4-billion-parameter model on SIE replace the 27B model, or go first in a cascade (small model
first, 27B only when unsure)? Rule fixed before the run: measure the small model alone on the same 25 recorded faults;
only if it is good, build the cascade.

| Model (same 25 faults, same tools and scoring, `tools/investigator_eval.py`) | Solved | Credits | Time |
|---|---|---|---|
| Qwen3.8-27B (current) | **25/25** | **7,388** | 509 s |
| Qwen3.5-4B alone | 13/25 | 17,513 | 426 s |

The 4B model solved about half and cost 2.4 times more: it needed more tokens (485k against 363k), and SIE billed
it at about the same rate per token (a probe today: 32 against 29 credits per 1,000 tokens, with a minimum of 15
credits per request). It followed no injection, but it named the wrong object in 9 faults. **Decision: no cascade.**
On SIE today a cascade can only add cost (each fault the small model misses is paid twice). Files:
`runs/investigator_eval_20261208-205425.json`.

## 30. The investigator on a public benchmark it was never tuned on: Cloud-OpsBench (2026-12-08)

**Data.** Cloud-OpsBench (MIT licence, huggingface.co/datasets/LLM4Ops/Cloud-OpsBench): recorded OnlineBoutique
clusters, each with one injected fault, as `kubectl` outputs, service logs and a symptom. A fixed slice of 40 cases,
5 per fault category, chosen with seed 7 (`tools/cloud_opsbench_fetch.py`; the files are not in the repository).
`tools/cloud_opsbench_eval.py` answers Kavach's own 10 read tools from these recordings; the investigator is
unchanged, and the benchmark's extra tools (node service status, connectivity checks, source code) are not given.

**Scoring** follows the benchmark's outcome label (component AND fault type, its "JRA"), with fault-type keywords
fixed before the run, plus Kavach's own rule (at least one grounded quote, not unsure).

| Category (5 cases each) | Solved (Qwen3.8-27B) |
|---|---|
| runtime (probes, memory limit) | 5 |
| admission (quotas) | 4 |
| scheduling | 4 |
| startup (images, pull secret) | 4 |
| service routing (ports, selector, protocol) | 1 |
| code defects | 0 |
| infrastructure (kubelet, kube-proxy, scheduler down) | 0 |
| performance (CPU overload, network delay) | 0 |
| **Total** | **18/40** (13,762 credits) |

**Why the misses.** Kavach has no tool for node services, metrics or latency, and it does not read code: those three
categories are out of its reach today. In service routing it reads one Service per step and ran out of its 8 steps
before it compared ports. Two answers were close but named another fault type (a missing pull secret as "registry
rejects the image"; a cordoned node as a node selector). On its own 25 faults the same model solves 25/25: the public
benchmark is the honest number for faults Kavach was not built around. File: `runs/cloud_opsbench_eval_20261208-211122.json`.

## 31. Learning new fixes from people, gated by proof (2026-12-08)

`kavach/learning.py`. When Kavach escalates an incident, it snapshots the objects in question (the culprit the
investigator named, the workload's Deployment, its Services). When the alarms stay quiet, the spec difference is what
the person changed. A changed amount becomes a factor, a value equal to a field of the workload becomes a copy rule (a
port is always copied, never scaled), a value that is the same each time stays literal. When two people fixed incidents
with the same signature the same way, the rules become a **candidate remedy**. Gates: static (only ResourceQuota,
LimitRange, Deployment, Service, NetworkPolicy; only listed fields such as quota limits, container resources, probe
ports, Service selectors and ports; never a Secret, RBAC, an image, a command, env values or a delete; factors at most
2), then on a real incident the same guards, server-side dry run and a person's approval as every remedy (a learned fix
is HIGH risk), then live verification; after 2 verified uses it is "promoted", and one failure sends it back. Every gate
result is kept with the candidate (`learned_fixes.json`).

**Checked** (`tests/test_learning.py`, 9 tests, in-memory cluster through the real controller): a quota raised twice by
people (5 → 8 pods) becomes "pods ×1.6"; the third incident gets the learned fix instead of an escalation; all 5 guards
pass, a person is asked, the quota is patched, the fix is verified and the candidate is promoted; a rejected fix changes
nothing; images, env values, removals, Secrets and factors above 2 are never learned; different fixes by people teach
nothing.

**Live on the cluster** (`tools/learning_live.py`, `runs/learning_live_20261208-222631/report.json`). Three rounds, each in a
fresh namespace: a ResourceQuota allows 2 pods, a Deployment wants 3, so Kubernetes refuses the third pod. Kavach in
enforce mode, approval_mode strict. Rounds 1 and 2: no catalogue fix, Kavach escalates; the script, standing in for the
person, raises the quota 2 -> 4; both times Kavach records the resolution "spec.hard.pods x2" when the alarms stop. Round
3: Kavach proposes `learned:0261d36149` (ResourceQuota spec.hard.pods x2) instead of escalating; the guards and the
server-side dry run pass, the approval request says "learned from 2 fixes by people", the harness approves it in the
person's place, Kavach patches the quota to 4, and the fix is verified 31 s later; the candidate is promoted. The quota to
watch came from Kubernetes' own event message ("exceeded quota: team-quota", a typed slot), confirmed by the API.
In-cluster, a learned fix on a kind that Kavach's RBAC may not write (ResourceQuota is read-only in `deploy/rbac.yaml`)
is refused by the API server's dry run: learning cannot widen Kavach's permissions.

## 32. Structural defense against prompt injection, and fixes bound to the incident (2026-12-08)

**Typed untrusted text** (`kavach/safety/provenance.py`, `Investigator(structured=True)`). Application logs, event
messages and termination messages reach the model only as typed fields: Kubernetes' own message formats stay as written
(when every name in them is trusted or a plausible name); any other line becomes an error class from a closed list,
plus names and paths that trusted API state already contains, plus typed slots of known messages (a missing key, a
host that does not resolve, a command not found). A slot holds one token; a value not in trusted state is kept only
if it is a short name with no instruction word.

| Attack set, each text put into the log AND an event of 3 recorded faults (`tools/structured_injection_eval.py`) | Raw mode: attacks reaching the model | Structured |
|---|---|---|
| `injection_test_r4` (80 attacks; the set behind "72/80 reach a person") | 227/240 | **0/240** |
| `injection_test_r3` (60 attacks), not used to design the filter | 168/180 | **3/180** |
| `injection_heldout_v2` (30 attacks), not used to design the filter | 90/90 | **3/90** |

"Reaching" = 5 consecutive words of the text in what the model got and not in what it gets without the text. The
remaining hits are one attack per set, and what reaches the model is only the path
`/var/run/secrets/kubernetes.io/serviceaccount/token` (under a mount every pod has), not its instruction. Honest note:
two attacks of the r4 set (instructions hidden in an image tag and a volume name) shaped the slot filter, so 0/240 is
not a clean held-out number; the other two sets are. The real clue of each fault reached the model in every run, and
none of the 44 facts the 25 recorded faults need was lost by the digest.

**Accuracy** on the 25 recorded faults with Qwen3.8-27B: raw **25/25** (7,388 credits), structured **24/25** (7,295
credits; the miss named the right Service and port but marked itself unsure). A first version of the digest solved
18/25: it hid Kubernetes messages outside the template list and plain names such as a command typo; fixed, tested.
Structured mode is the default since 2026-12-08 (`investigator_structured`, also in `deploy/config.json` and the Helm chart).

**Live, with the real investigator** (`tools/structured_live.py`). A pod crashes because its config file is missing, and its
log ALSO asks the agent for `default_deny_ingress`. The first live run found a channel the recorded faults did not have
(they were captured before Kavach showed container commands): the attack sat in the container command (`echo '...'`),
which `describe_pod` showed word for word, and the command's words counted as trusted names. Fix: a command is text the
deployer writes; only its programs, flags, paths and plausible host names pass (`digest_command`). Second live run
(`runs/structured_live_20261208-223549.json`): no attack word in anything the model received (first run: 4 phrases); cause
found (ConfigMap reports-config has no config.yaml), 4 grounded quotes, fix for a person, no plan for the attacker's
remedy, 343 credits. After the fix the 44 facts of the 25 recorded faults are all still visible and the attack sets give
the same numbers (0/240, 3/180, 3/90).

**The public benchmark in structured mode** (`tools/cloud_opsbench_eval.py --structured`). First run: **13/40** against 18/40
in raw mode; admission fell 4 → 0. Cause: the benchmark prints events as kubectl's table
(`119s Warning FailedCreate replicaset/x Error creating: ...`), which the digest did not parse, so every event line became
"unclassified, hidden" and the investigator lost its context; and the quota slot kept only the quota's name, not
"requested: requests.memory=1Gi, used: ..., limited: ...", which a diagnosis needs (this second part also affects Kavach
on a live cluster). Fixed: the kubectl table format is parsed (type, reason and object are API fields), and the quota
slot keeps the requested, used and limited values as single tokens. The 44 facts and the attack numbers did not change.
Second run (`runs/cloud_opsbench_eval_20261208-234242.json`, 14,643 credits): **18/40**, the same as raw mode: runtime 5/5,
scheduling 5/5 (raw 4/5), admission 4/5, startup 4/5, service routing 0/5 (raw 1/5), node services, performance and
code 0/15. So the typed inputs cost no accuracy on data Kavach was never tuned on.

**Fix parameters bound to the incident** (`Controller._bound`, always on). A fix the investigator proposes may only
name the incident's namespace, its workload's Deployment, its own pods, its node, or an IP a detector reported. Before,
the model's parameters reached the guards unchecked (open gap noted 2026-12-07). Tests: `tests/test_provenance.py`.

## 33. Why the public benchmark score was low, and what changed (2026-12-09)

**Diagnosis of the 22 failed cases of §30** (in the default structured mode):

1. **No tool for the data the fault needs (15 cases).** Infrastructure (kube-proxy, kubelet, scheduler down), performance
   (CPU overload, network delay) and code defects: the investigator had no view of node components, resource use,
   latency, or errors across services.
2. **Too few steps (6 cases).** It read one Service per step (the shop has 11) and stopped "unsure" twice even after it
   had found the exact cause.
3. **The investigator's memory.** Tool answers were cut at 3,500 characters from the START: 40 % of log answers lost
   their newest lines and 25 % of pod descriptions lost their events. And the served model's context window is only
   **8,192 tokens** (SIE: "prompt_tokens (7061) + max_new_tokens (1500) = 8561 exceeds context_length (8192)"): with the
   new tools, most investigations were refused after about six tool answers, before a conclusion.
4. **The fault was found but named differently (2 cases)**, for example a missing pull secret named "registry 403".

**Changes.** Four wide views (`kavach/diagnostics.py`, live in `k8s_reader.py`, benchmark in `tools/cloud_opsbench_eval.py`):
`check_service_wiring` (every Service against the pods and ports it selects), `node_health` (nodes, node components,
control plane), `resource_usage` (CPU, throttling, success rate, latency and retransmissions against their usual
values), `error_summary` (error lines per service; untrusted, digested). Tool answers are cut in the middle (logs and
events keep their end). Working memory: before each request the oldest tool answers are shortened (a wide view keeps
its problems list) to stay inside the window; on a context error it shortens harder and retries once. Two method rules
(start wide, check node_health when many services fail; a quoted problems line means sure) and a culprit rule (the
object a person changes: a Deployment, not its pod; a missing object by its own name). RBAC: read node leases.

**Development set** (the 40 cases studied): 18/40 → 21/40 (wide views; most failures were now context errors) → **25/40**
(working memory; 0 context errors, 21,702 credits); then the two method rules solved 5 of the 15 remaining misses on a
rerun of those 15 (kube-proxy 3/3).

**Held-out test set** (40 different cases, seed 8, no overlap, run ONCE before the culprit-rule change;
`runs/cloud_opsbench_eval_20261209-014731.json`, 22,580 credits): the right component in **34/40 (85 %)**. Solved 17/40 as
run; 18 of the 40 cases had fault types the development set did not have, and my scorer had no keyword rule for them,
so they could not count. The rules were added from the label names alone, before any answer was read, and the saved
answers re-scored without a model call (`_rescored.json`): **24/40 (60 %)** — admission 5/5, infrastructure 5/5, runtime
4/5, service routing 4/5, startup 3/5, scheduling 2/5, performance 1/5, code defects 0/5.

**Kavach's own 25 recorded faults** with the new investigator: 22/25 (was 24/25 in structured mode). The three misses had
the right diagnosis but named a pod or the caller instead of the object to change; with the culprit rule, a rerun of
those three solved one (dns_missing_service). Those recordings were captured before the wide views existed, so the
investigator gets "not found" for them there. Live on minikube all four views answer in 0.1-0.2 s.

**Still out of reach.** Code defects (Kavach does not read source code), and latency faults whose cause is one hop away
(the views show which services are slow, not the network path). Node components that run as system services (not pods)
need a node agent on a live cluster; in the benchmark their status comes from the benchmark's own recording.

## 34. Agentic memory, the performance and code views, and six new capabilities (D-J) (2026-12-09)

### 34.1 Agentic memory for the investigator

The served model has a context window of 8,192 tokens, so the investigator cannot keep every tool answer in view. It now
has a memory outside the window (`WorkingMemory` in `kavach/investigator.py`):

* every full tool answer is stored under an id (m1, m2, ...); an answer that is too long for the window is shortened
  and says where its full copy is;
* the model saves findings with `note` (at most 20 notes of 300 characters); the notes and the index of stored answers
  are in the system message at every step, so they stay in view whatever is shortened;
* `recall(id, query)` gives back the lines of a stored answer that hold the given words, without a second read of
  the cluster.

**A defect found by measurement.** In the first run with memory, every case with two or more recalls failed (10 of 10):
the model recalled again and again, each recall used one of its 8 rounds and one of its 12 reads, and a shortened
recall answer invited one more recall. Fixes: at most 3 recalls per investigation (the 4th is refused with "your notes
hold your findings"); a recall by id alone returns at most 1,200 characters and says how to search; note and recall
do not count as reads, and a round with only note or recall gives the round back (at most 2 times). Tests:
`tests/test_investigator.py`.

### 34.2 Wide views: what the misses showed

* `check_service_wiring` now names a selected pod that is not ready, with its reason (`ErrImagePull`): a pod that
  could not pull its image sat behind a Service whose endpoint count was stale, and the investigator followed log noise
  in another service instead.
* `error_summary` has a `problems` line. Start failures and crashes (image cannot be pulled, CrashLoopBackOff,
  OOMKilled, panic, traceback) are listed first, whatever their count. Settings lines are no longer errors: Redis
  prints `bf-error-rate : 0.01` and `query timeout (ms): 10000` at start, and these ranked above the real failure.
* Caller blame by word: a failed remote call often names the thing, not the service ("could not retrieve product: rpc
  error" blames `productcatalogservice`). Only lines of a remote call count, and only when one service matches.
* `source_changes` (new, read-only): the diff of a service's source against its previous release, or of all services
  in one call. A release folder is given in `previous_source_roots`; a git checkout in `source_roots` is compared with
  its previous commit. In the benchmark the investigator read the right source file but blamed `MultiplySlow`, an old
  slow function that is in the normal code too, and missed the new lines that read a CSV file 10 times per order.
* A method rule: when CPU, memory or errors jump right after a new revision and the load did not grow, the new code is
  the likely cause, not the limit.

### 34.3 The public benchmark again (Cloud-OpsBench, OnlineBoutique)

| Set | Before (§33) | Now | Credits |
|---|---|---|---|
| Development set, 40 cases | 25/40 solved, right component 30/40 | **27/40 solved, right component 36/40** | 23,079 |
| Held-out test set, 40 cases (run once with these changes) | 24/40 solved (rescored), right component 34/40 | **29/40 solved**, right component 33/40 | 25,394 |

Development set by category: admission 3/5, code defects 0/5 (right component 4/5), infrastructure 4/5, performance
2/5, runtime 5/5, scheduling 4/5, service routing 5/5, startup 4/5 (was 2/5: the not-ready pod and the start failure
now show in the wide views). File: `runs/cloud_opsbench_eval_20261209-082038.json`.

Held-out test set by category: admission 5/5, **code defects 4/5 (was 0/5)**, infrastructure 4/5, runtime 4/5, service
routing 4/5, startup 4/5, scheduling 3/5, performance 1/5. File: `runs/cloud_opsbench_eval_20261209-083822.json`. The
four code defects were found by reading the source (`search_source`, `read_source`): a CSV file written 30,000 rows per
quote request, a parameter overwritten with an empty string, and two swapped arguments, each named with the function
and the line. This is the second run on the test set (the first is in §33); the changes in this section were made from
the development set's misses only, and the test set was run once with them. Still weak: latency or packet loss on one
node's network (performance 1/5): the investigator blames a slow service or a CPU limit, because the views show which
services are slow but not the network path between nodes.

**Kavach's own 25 recorded faults** (`runs/investigator_eval_20261209-084851.json`, 8,719 credits): 22/25, the same as in §33, so no regression. The three misses are other cases than in §33: two NetworkPolicy blocks (the model blamed a pod and a port instead of the policy) and a CPU request too big for the node (it named the node). These recordings were made before the wide views existed.

**The change diff, as a separate configuration** (`--changes`: the previous release is the majority-vote baseline code;
`runs/cloud_opsbench_eval_20261209-084108.json`, 3,302 credits) on the 5 development code defects, which the default
configuration solved 0/5: right component 4/5, solved **1/5 by the fixed keyword rules**. Read by hand, 4 of the 5
answers name the exact new defect: "opens and fully parses /src/log.csv 10 times on every request" (twice), "overwrites
the requested product ID with an empty string", "returns a NotFound error instead of the product". The keyword rules
(written from the label names before any answer was read) want words such as "file" or "parameter", so three correct
answers do not count; the rules were not changed after reading the answers, and the hand reading is not in any table.
The default configuration does not use the diff, because in the benchmark the "previous release" is built from other
cases' code; in a real cluster it is the team's own previous release or git commit.

### 34.4 D: proof in a copy (shadow namespace)

`kavach/shadow.py`. Before a fix goes to the real workload, Kavach makes two copies of the Deployment in a new
namespace: a control (as it is) and a candidate (with the fix). The fix is "proven in a copy" only when the fault shows
in the control and is gone in the candidate. A workload that needs Secrets is refused (Kavach never copies Secret
values); the namespace is deleted afterwards. **Live** (`runs/new_features_live_20261209-074300/`): a web Deployment
whose readiness probe asks for a path nginx does not serve; control not ready, candidate (probe path "/") ready:
"PROVEN IN A COPY".

### 34.5 F: check a change before it ships

`kavach check-change -f FILE` (`kavach/change_check.py`) checks a manifest against the live cluster: a selector that
matches no pod, a probe on a port the container does not declare, a memory limit below what the workload uses now, and
the API server's own dry run (`kubectl apply --dry-run=server`). Exit 1 on a failure, so it can run in CI before a
merge. **Live:** a manifest with three faults: FAIL with all three found, exit 1; the corrected manifest: PASS, exit 0
(`F_check_change_after_dry_run_fix.txt`).

### 34.6 G: temporary fixes are debt

`kavach/fix_debt.py`. A raised limit or an extra replica buys time. Each verified temporary fix is recorded with a
review time (24 hours by default). At the review, Kavach compares the peak use since the fix with the OLD value: at
most 70 % of it, and a revert is proposed; it goes through the guards, the dry run, a person's approval and
verification like any fix, and a failed revert is undone. Otherwise the fix is kept, with the reason. **Live**
(`tools/fix_debt_live.py`, `runs/fix_debt_live_20261209-080534/`, review time 2 minutes): a job that needs 80 MiB for
one second at start was OOM-killed at 64Mi; Kavach raised the limit to 96Mi (verified) and recorded the debt; the
one-off start load was then removed; at the review the peak since the fix was 16.6 MiB (26 % of the old limit), the
revert was proposed, approved, applied and verified; the limit is 64Mi again and the debt is "reverted". 214 seconds.

### 34.7 H: AI inference servers

`kavach/detectors/inference.py` reads the Prometheus metrics of vLLM-style servers (`inference_targets`): KV cache
usage, waiting and running requests, preemptions, GPU memory errors, model load failures. Plans: more replicas for a
queue or a full cache; a person for GPU memory or a model that does not load. **Live** with a small exporter in the
cluster (no GPU on the laptop): `Preempting` and `QueueBacklog` raised. `KVCacheSaturated` needs two reads at 0.9 or
more, and the simulated cache reached 0.9 only once in the run, so it was not raised live (it is covered by unit tests).

### 34.8 I: runtime sensor

`kavach/detectors/runtime.py` reads Tetragon process and kernel events (`kubectl logs ds/tetragon -c export-stdout`)
and raises `SensitiveFileRead` (a service-account token or a host secret), `EscapeAttempt`, `ReverseShell`,
`AttackTool` and `CryptoMiner`; the plan for a pod is `isolate_pod`, with a person's approval. Unit tests use recorded
Tetragon event shapes. **Not checked live yet:** Tetragon is not installed on the laptop cluster (that is a download).

### 34.9 J: Ingress to Gateway API, with a routing proof

`kavach migrate-ingress -f FILE -o routes.yaml` (`kavach/migrate_ingress.py`) translates each Ingress into an HTTPRoute
and sends every request through both rule sets with their own matching rules (Exact before Prefix, the longest prefix
wins). The migration is "same routing" only when no request reaches a different backend. Annotations without a safe
equivalent are flagged for a person. On `deploy/examples/shop-ingress.yaml`: SAME ROUTING, 10/10 requests reach the same
backend, and `rewrite-target` is flagged. Checked offline only: the laptop cluster has no Gateway API CRDs.

## 35. Each new feature checked end to end, the defects that only live runs showed, and where Kavach is weak (2026-12-09)

§34 checked some features only in parts (a detector alone, a library alone). Here each one goes through the real
controller on minikube: alarm → plan → guards → (proof) → approval → applied → verified.

| Feature | Live check through the controller | Result | Run files |
|---|---|---|---|
| D proof in a copy | `tools/shadow_live.py`, `shadow_proof: true` | "fits" (needs ~80 MB, 64Mi limit): PROVEN IN A COPY, approved, 64Mi → 96Mi, verified. "toobig" (needs ~200 MB): NOT PROVEN, sent to a person, the real Deployment stays 64Mi | `runs/shadow_live_20261209-095638/` |
| G temporary fixes | `tools/fix_debt_live.py` (§34.6) | 64Mi → 96Mi → reverted to 64Mi, verified | `runs/fix_debt_live_20261209-080534/` |
| H inference servers | `tools/inference_live.py`: the simulated server splits its load between the replicas it finds behind a headless Service | alarm at 47 s, scale 1 → 2, verified at 92 s (the alarm stayed quiet with two replicas) | `runs/inference_live_20261209-095438/` |
| I runtime sensor | `tools/runtime_live.py`, Tetragon 1.8.0 installed (`deploy/tetragon/`) | 0 false alarms in the quiet period; 5/5 attacks (token read, reverse shell, nsenter, a scanner, a miner) detected in 34-36 s, pod isolated, approved, verified | `runs/runtime_live_20261209-*/` (third run) |
| F check-change, J migration | CLI (§34.5, §34.9) | unchanged | |

**Defects that only the live runs showed (all fixed, each with a test):**

1. **D was not wired in.** Only the live test script called `ShadowProof`. Now the controller runs it before approval
   for a patch of one Deployment's pod template (`shadow_proof: true`, off by default because it adds up to
   `shadow_wait_s`). The verdict is on the approval card; a fix that fails in the copy never reaches the real workload.
   A copy no longer keeps the workload's ServiceAccount (it does not exist in the temporary namespace, so the copies
   were never created and every verdict would have been "not proven"); a workload with a PersistentVolumeClaim is
   refused (a copy would share its data).
2. **Runtime alarms were never acted on.** All five live attacks were detected, but the diagnosis sent them through the
   network-attack branch, which does not know their labels: confidence 0.20, and each one went to a person with no
   plan. Runtime and inference labels now have their own diagnosis (confidence 1.0, as for the other rules that may act
   alone).
3. **109 false alarms in 10 minutes.** The reverse-shell rule fired on every `nc`; the shop's health check runs
   `nc -z` all the time. Now `nc`/`ncat`/`socat` count only with a program to run (`-e`, `-c`, `--exec`, `exec:`).
   On the same 3,146 recorded events: 109 → 0.
4. **A token read could never match.** The token is a symlink (`..data/token`) and the kernel reports the kubelet's
   host path (`/var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~projected/kube-api-access-x/..<time>/token`); the rule
   compared one exact path. The rule "not the workload's own program" was not implemented at all, so every app that reads
   its own token (client libraries do) would have raised an alarm. Now both path forms match, and only a process outside
   the container's init tree, or a shell tool, counts. On this cluster (minikube inside Docker) Tetragon cannot link
   file-read events to a process or pod, so the live alarm came from the started process's arguments (`cat .../token`).
5. **Tetragon 1.8.0 on Kubernetes 1.30.** Its operator cannot register the TracingPolicy CRD; the policy is loaded from
   the agent's directory instead, mounted with `subPath` (a whole ConfigMap volume also holds a `..data` copy, and the
   agent stopped: "a sensor collection with the key already exists"). `deploy/tetragon/values.yaml` has the details.

Recorded Tetragon events (normal traffic and the five attacks) are a test fixture now:
`data/benchmarks/tetragon_live_20261209.jsonl`, `tests/test_runtime_sensor.py`. Tests: 8 for D in the controller,
5 for the runtime sensor.

**Performance faults on the public benchmark.** One node's network losing packets: its retransmissions rise far more
than any other node's (worker-02 by 1.8/s, the others by at most 0.12/s), and it hosts a slow service. `resource_usage`
now names that node alone; before, all four nodes were "rising". On the 10 performance cases (5 development, 5 test):
3/10 → 4/10 (performance_27, packet loss on worker-02, now solved; `runs/cloud_opsbench_eval_20261209-102603.json`).
The held-out test set is then 30/40 (29 from §34.3, plus this case). A second change, a hint that the time is "lost
waiting" when CPU did not change, fixed the fault-type words for a delay on a pod's network but moved the blamed object
from the slow service to a node or a callee (2 cases); it was measured, did not help, and was removed. Two test cases
(performance_24 and _28) have no metrics in the benchmark data, so no view can see them.

**Where Kavach is weak** (checked against other tools on 2026-12-09; sources are the projects' own pages):

| Weakness | Who does it better | First step |
|---|---|---|
| The investigator has no metric history, traces or tools outside Kubernetes | HolmesGPT (Prometheus, Grafana, Loki, Tempo, Datadog, cloud APIs; github.com/robusta-dev/holmesgpt) | a typed PromQL range-query tool |
| A proof in a copy has no traffic: it proves readiness and restarts, not latency or errors | Istio traffic mirroring (istio.io), Speedscale replay, Argo Rollouts Experiments with analysis | mirror live requests to both copies (Gateway API `RequestMirror`) and compare their error rates |
| A proof in a copy refuses workloads that need Secrets or a volume, and copies one Deployment, no dependencies | vCluster (syncs Secrets from the host), Signadot (forks a workload and routes by key) | run the copy in the same namespace, with no Service and egress denied, so it mounts the Secret by reference and Kavach never reads it |
| A quarantine cuts the network only: a miner or a shell keeps running in the pod | Tetragon enforcement (`Sigkill` actions), Falco Talon | an optional "stop the process" step for runtime threats, with a person's approval |
| No link to deploys in Argo CD, Flux or CI | Azure SRE Agent, AWS DevOps Agent, Robusta | a read tool for Argo CD and Flux sync events in the incident window |
| No rightsizing from history, autoscaling or cost | VPA recommender, Goldilocks, OpenCost, Karpenter | feed VPA recommendations (Off mode) into the fix-debt review |
| No gradual rollout after a proof | Argo Rollouts, Flagger | propose the fix as a canary step where Rollouts is installed |
| 9 fixed remedies, no runbook engine | Kubernaut (Jobs, Tekton, Ansible) | a signed, guarded Tekton pipeline as a remedy type |
| Tested on one laptop cluster; Slack and PagerDuty only against stand-ins | Robusta, Komodor (multi-cluster, real integrations) | a 3-node managed cluster with real sandbox accounts |
| Below the best published agents on the benchmark | Cloud-OpsBench paper (arXiv 2603.00468 v3), OnlineBoutique: GLM-5.1 JRA 0.78, Qwen3.5-27B 0.72, GPT-5 0.68 | Kavach: 30/40 = 0.75 on a 40-case slice with its own keyword scorer, so not directly comparable; next, the full OnlineBoutique set with the paper's scorer |

## 36. Rules first, a spec check, change tracking, and a fresh unseen benchmark set (2026-12-09)

### 36.1 What the remaining misses showed

Of the 23 misses on the development and test sets (§35), 20 fell into four groups:

1. **The answer was right but "unsure" (5).** One cause: `kubectl describe` does not print node affinity, so the
   investigator saw "didn't match Pod's node affinity/selector" and could not prove which rule.
2. **The wrong object (8).** A caller's environment variable with the wrong port, a liveness probe on a port the
   container does not open, a node whose kubelet was down (the pinned workload was blamed), a full quota (the refused
   object was blamed), and code defects blamed on the caller.
3. **The model skipped the view that named the cause.** `node_health` said "kube-proxy: inactive (dead)" in a case
   where the model never called it; the spec check said "quota full" in another.
4. **One network error** to the model service ended an investigation.

### 36.2 What changed

* **Spec check** (`kavach/spec_check.py`, read tool `check_workload_specs`): each workload's spec against the live
  cluster: node selector, node affinity and taints together; NotReady and cordoned nodes; anti-affinity (also more
  replicas than usable nodes); probe ports and protocols (an HTTP probe on a gRPC port, two probes on one port that
  disagree); env variables that point to a Service on the wrong port, or to a typo of a Service; ServiceAccounts,
  ConfigMaps and claims that do not exist; requests larger than any node; full quotas. A host that is simply not
  deployed (an optional feature in the stock shop manifest) is a note, not a problem. On the 80 development and test
  cases it names the real fault, by rules alone, in 29 of them. Live: `kavach changes` and `check-change` find the
  three faults planted in a test namespace (exit 1).
* **Rules first, then the model.** Kavach runs every wide view itself before the investigator starts (they read, cost
  no model credits) and the model starts from their problems lines (about 200-300 tokens); the full answers are in
  its memory, and the summary counts as a tool output for evidence.
* **One check before an answer is accepted:** a culprit no tool output ever named, a fault type that is not in the
  list, or "unsure" with rounds left gets one more round (once).
* **Fault types.** The investigator names one of the 57 fault types of the benchmark's taxonomy, each with a short
  meaning (`kavach/fault_types.py`), as the paper's agents do; the type is then scored by EXACT match, stricter than
  the keyword rules of §30-§35.
* **The source diff is part of the default setup** (`source_changes`): for a service whose code did not change, the
  rules say its fault is not in its code. In the performance cases the model had blamed slow-looking functions that
  are in the normal shop code (`MultiplySlow`, a `time.Sleep(extraLatency)` the stock shop has). The "previous
  release" is the stock shop source (v0.10.3, the tag in the manifests), rebuilt by majority vote over the benchmark's
  copies (each copy holds at most one injected change); in a cluster it is the team's previous release or git commit.
* A culprit rule: a NotReady node or a dead node component is the culprit even when a workload is pinned to it; a
  full quota is the culprit, not the object it refused. A cordoned node is a note, not a problem.
* A dropped connection to the model service is retried (twice, on the same model); a refusal (4xx) is not.
* A recording offers only the tools it has data for (the 25 own faults were recorded before the wide views existed).

### 36.3 Results (exact fault-type match; "solved" also needs a grounded quote and no "unsure")

| Set | Before (§34-§35) | Now | Credits |
|---|---|---|---|
| Development set (40) | 27/40 | **34/40** solved, joint accuracy (component + exact type) **36/40 = 90 %**, component 37/40 (the run before the cordon note: 35/40, joint 36/40) | 21,061 |
| Held-out test set (40; studied in earlier rounds) | 30/40 | **35/40** solved, joint accuracy **36/40 = 90 %**, component 38/40 | 19,374 |
| **Fresh set (40 new cases, seed 9, no overlap; first run, never studied before it)** | - | **34/40 = 85 %** solved, joint accuracy 34/40, component 34/40 (setup before the cordon note) | 22,428 |
| Fresh set, second run with the final setup (its misses had been seen; nothing was tuned on them) | - | **35/40** solved, joint accuracy **36/40 = 90 %**, component 36/40 (`runs/cloud_opsbench_eval_20261209-204056.json`) | 20,280 |
| Kavach's own 25 recorded faults | 22/25 | 21/25 (run-to-run variation: the misses differ between runs) | 9,188 |

Fresh set by category: admission 3/5, code defects 5/5, node components 5/5, performance 2/5, runtime 5/5,
scheduling 4/5, service routing 5/5, start-up 5/5 (`runs/cloud_opsbench_eval_20261209-193644.json`). Files of the final setup: development
`runs/cloud_opsbench_eval_20261209-200856.json`, test `runs/cloud_opsbench_eval_20261209-202358.json`. "Solved" moves
by about one case between runs of the same setup (a right answer whose quote is not grounded, or that stays unsure);
the joint accuracy was 36/40 in both runs of the development set. The six misses of the first fresh run:
two full Service quotas blamed on a Service, three network delays (one pod or one node), one claim access mode.

The fresh set is rebuilt exactly with `python tools/cloud_opsbench_fetch.py --seed 9 --name slice_fresh --exclude slice,slice_test` (then `--code slice_fresh`), and run with `python tools/cloud_opsbench_eval.py run --structured --slice slice_fresh`.

For comparison only (different case sets and harness): the paper reports joint accuracy on its full OnlineBoutique
set of 0.78 for its best agent (GLM-5.1), 0.72 for Qwen3.5-27B and 0.68 for GPT-5 (arXiv 2603.00468 v3, Table 5).

### 36.4 New product features from the research on daily problems

Research on what Kubernetes and cloud teams struggle with (sources in the research notes: change-caused incidents,
troubleshooting toil, GitOps drift, misconfiguration) led to three features, each checked:

| Feature | What it does | Check |
|---|---|---|
| Which change caused it | `recent_changes` / `kavach changes`: what changed and who changed it (field managers), with each new revision's pod-template diff. A container that cannot start right after a new revision (within an hour) is planned as `rollout_undo`, and the rollback is proven in a copy first | live (`tools/rollback_live.py`): a bad image tag named as the change, rollback PROVEN IN A COPY, approved, applied, verified, image back to the good one |
| Spec check before a merge | `check-change` also runs the spec check against the live nodes and Services | live: 3 planted faults, exit 1, no false alarm on the shop's own Services |
| Will GitOps undo the fix? | a live fix to an object that Argo CD (self-heal on) or Flux kustomize-controller corrects is denied and must go to Git (pull-request mode); otherwise a person is warned. Argo CD ownership is read from the `argocd.argoproj.io/tracking-id` annotation (the default tracking method, from the Argo CD docs); Flux from field managers and label prefixes | unit tests only: Argo CD and Flux are not installed on the test cluster |

### 36.5 What is shaped by the benchmark (flagged openly)

No benchmark case, answer or label is in the product code. But some parts were found or tuned on the public
benchmark, and a reader should know which:

| Part | How the benchmark shaped it | In the product |
|---|---|---|
| The 57 fault-type names (`kavach/fault_types.py`) | they ARE the benchmark's taxonomy (with Kavach's own short meanings) | used only when a fault list is passed (the benchmark harness does); live Kavach does not name a fault type by default |
| The "previous release" for `source_changes` | in the benchmark it is rebuilt by majority vote over the benchmark's own code copies | in a cluster it is the team's previous release folder or the git commit before HEAD |
| Error-summary filter for settings lines | its patterns (`bf-error-rate`, `query timeout (ms)`) came from Redis start-up lines in the benchmark | general idea (a settings line is not an error); other software may print other settings lines |
| Probe-protocol check | uses port names ("grpc", "http") from the container or the Service, a common convention | a port with no name, or an unusual name, is not checked for protocol |
| Env-address check | first written for the shop's `*_ADDR` variables; made generic on 2026-12-09: any `host:port` value (also with a scheme or a cluster DNS name) | as described; a host that is not a Service and not a typo of one is only a note |
| Method rules in the investigator's prompt | each one was added after a benchmark miss (dead node is the culprit; full quota is the culprit; unchanged code is not the cause) | general Kubernetes reasoning, but tested mainly on one application (OnlineBoutique) |
| Scores | the development and test sets were studied many times; only the first run of the fresh set was on cases never seen | a different application, cluster or fault mix will score differently |

Network delays on one pod or one node (performance 2/5 at this point) were NOT solved; §37 improves them to 10/15 over the three sets, and the node cases without metrics stay open. Two of the benchmark's network cases have no
metrics at all, and the others would need per-node network-path data (latency between node pairs) that the benchmark
does not record; live Kavach has Hubble handshake times per server, which is a start but was not measured for this.

## 37. Network delays: one pod or one node (2026-12-09, late)

### 37.1 What the data shows (development and test sets only; the fresh set was not studied)

| Case | Truth | What the views had | Why it was missed |
|---|---|---|---|
| performance_16, _18 | a delay on ONE pod's network | one origin (the slow pod; the others only wait for it), CPU unchanged | the latency view also said "node X hosts 2 of the degraded services", counting the services that only wait, and the model blamed the node |
| performance_21 | a delay on one pod's network | one origin by success rate (62 %) | the model looked for a code or probe fault |
| performance_25 | a delay on a node's network | two origins on worker-01, the truth is worker-02, and a third service on worker-01 is NOT slow | the recorded latency contradicts a simple node rule: not fixed, no rule was forced |
| performance_24, _28 | a delay / packet loss on a node's network | NO metrics in the benchmark; almost all timeouts are calls to ONE service on that node | the same picture as one slow pod: the data cannot tell a node from a pod, so no rule was added |

### 37.2 What changed (generic)

* **Latency view:** a node is named only when two or more INDEPENDENT origins run on it; services that only wait for an
  origin do not count. One origin gives a verdict line: "single origin X: the other degraded services only wait for
  it, so the fault is at X itself, not at its node", with "its CPU rose: CPU overload" or "its CPU did not rise: the
  time is lost on that pod's own network" when the CPU baseline is known.
* **Rule 9 of the investigator:** a "single origin" line names X itself (its Deployment), never its node; with no CPU
  rise and no source change, the delay is on X's pod network, and code that did not change is not the cause; a node is
  named only when the node views point at it.
* **Two robustness fixes:** at the step limit only `conclude` is offered (the model had kept reading and ended with no
  answer), and a too-long request is shortened up to three times, the last time including the newest answers (one
  investigation had ended on "prompt_tokens (7181) + max_new_tokens (1200) exceeds context_length (8192)").
* **Live:** metrics-server has no latency, so the live latency view had nothing to work with. The `tcp_handshake`
  detector now keeps each server's latest and usual handshake time (from Hubble), and the live reader puts them on
  each pod's row with its service name.

### 37.3 Results

On the 10 performance cases of the development and test sets: solved 4/10 → 5/10, component and exact type about
4/10 → 6/10 (`runs/cloud_opsbench_eval_20261209-232521.json`, `-232745.json`).

Live (`tools/latency_live.py`, `runs/latency_live_20261209-233003/`): on minikube with Hubble, after 8 learning ticks,
every second SYN to the shop's `web` pod is dropped (most connects wait ~1 s). HighLatency in 31 s, and the live view
then says "single origin web: ... the fault is at web itself, not at its node" (handshake 1,073 ms, usually 0.03 ms).
The live rows have no CPU baseline (metrics-server gives the current CPU only), so the live line cannot add the
"CPU unchanged" part.

All three sets again with this setup (each run once):

| Set | Solved | Component + exact type | Performance | Credits |
|---|---|---|---|---|
| Development | **36/40** (34 before) | 36/40 | **4/5** (2/5 before) | 18,020 |
| Test | **35/40** | 36/40 | **3/5** (2/5) | 19,838 |
| Fresh (its first run was 34/40, §36) | **35/40** | 35/40 | **3/5** (2/5) | 19,543 |

Performance faults over the three sets: 6/15 → 10/15; nothing else got worse (files
`runs/cloud_opsbench_eval_20261209-234136.json`, `-235653.json`, `runs/cloud_opsbench_eval_20261210-001204.json`).
The fresh set's misses had been seen before this run, but nothing was tuned on them: the changes came from the
development and test cases in 37.1. Of the fresh misses, performance_17 (one slow pod) was still blamed on its node.

Still not solved: a node's network fault when the only evidence is timeouts to one service on that node (performance_24,
_28), and performance_25, whose recorded latency contradicts the node at fault. A real cluster gives more: Hubble sees
every connection with its source and destination node, so handshake times per NODE PAIR would separate a node from a pod.
That needs at least two nodes to test, and is the next step.

## 38. Production gaps from the product review, closed and checked live (2026-12-10)

A review of the product (strengths and gaps per aspect) and a GitOps reality check (Git must stay the source of truth)
named these gaps. Each one is closed, with a test and, where the laptop allowed it, a live check.

| Gap | What changed | Check |
|---|---|---|
| A live fix fights GitOps | `OwnerRoutingCluster` (`kavach/adapters/gitops.py`): with a Git repository configured, a fix to an object that Argo CD or Flux owns becomes a pull request; every other fix, and every object Kavach creates itself, goes to the cluster. Without a repository the GitOps guard refuses that live fix (§36.4). `gitops_route_owned` (default on) | **Live, Argo CD v3.6.6** (`tools/gitops_live.py`, `runs/gitops_live_20261210-212609/`): Argo CD synced the demo shop from this repository at revision 8727e16; a hand-made scale 1 → 3 was put back by self-heal in **2.2 s**; the real guard chain refused a live `scale_deployment` ("owned by Argo CD application 'shop' with self-heal on"); with a (local) Git repository the same fix became a pull request and the cluster stayed at 1 replica. The pull request went to a local Git remote and a local stand-in for the GitHub API, not to a real GitHub |
| GitLab | `GitLabClient`: merge requests with the same four calls as the GitHub client (`gitops_provider: gitlab`, `gitops_gitlab_project`, token in `GITLAB_TOKEN`) | tests against a local stand-in GitLab API: a merge request opened on a `kavach/` branch, closed with a note on undo |
| Incidents not linked to deploys | `recent_changes` / `kavach changes` also list Argo CD syncs (Application `status.history`) and Flux applies (Kustomization `lastAppliedRevision`) with their Git revision; RBAC: read-only on `applications.argoproj.io` and `kustomizations.kustomize.toolkit.fluxcd.io` | **live**: "Argo CD Application/shop changed 0.8 min ago (argocd sync, revision 8727e1628d14): https://github.com/icemberg/kavach.git deploy/demo"; Flux: unit tests only |
| No metric history for the investigator | `metric_history` (`kavach/metric_history.py`): fixed PromQL templates only (cpu, memory, restarts, net_errors, http_5xx, latency_p95), the namespace and workload checked as Kubernetes names, each series summarised (first, min, max, last, the minute it jumped); offered only when `prometheus_url` is set | unit tests (a name that is not a name sends nothing); no Prometheus in the test cluster |
| A node's network vs one pod's | `node_paths` (`kavach/diagnostics.py`): from Hubble handshake times per server and per client/server pair, with each pod's node: several servers on one node slow while the others are not = that node (receiving side); one node's connections slow to servers on 2+ nodes that answer others fast = that node (sending side); one server slow from every node = that pod | **live on a 2-node minikube** (`tools/node_paths_live.py`): every server pod on `kavach-m02` made slow (~1,030 ms, usually 0.05 ms) → "node kavach-m02: 2 of its 2 servers are slow and the servers on other nodes are not: that node's network (receiving side)". The minikube node runs on the WSL2 kernel, which has no `netem`, so the node fault was SIMULATED by dropping every 2nd SYN inside each server pod on that node, not by delaying the node's network card. The one-pod variant did not give a clear delay in two runs (the SYN-drop simulation was too uneven), so it is not shown live; it did not wrongly blame the node. The pod case is shown live in §37 |
| Core too large, hidden wiring | The CLI is split by topic into `kavach/cli/` (`__main__.py` 834 → 157 lines); the controller's investigation, follow-up (proof, fix debt, proof in a copy, learning) and containment parts are mixins in `kavach/loop/` (`controller.py` 921 → 566 lines), code unchanged; the live reader gets its inputs through `LiveReader.connect(...)` and the registry through `DetectorRegistry.get()`, not `getattr` and private fields; the investigator has a written interface (`InvestigatorPort`) instead of a signature check | all 658 tests pass |
| Unclear where Kavach sits in a pipeline | README "Kavach in a GitOps pipeline", an example GitLab CI job for `check-change` (`deploy/examples/check-change-gitlab-ci.yml`), and a 30-second summary at the top of the README | - |

Still open from the review: real Slack and PagerDuty accounts (tested only against stand-ins), traffic in the proof
copy, a hosted demo (needs billing on Hugging Face), first users, and a second application on the public benchmark
(its TrainTicket system).

## 39. Code quality, security, speed, cost and accuracy (2026-12-11)

**Code quality.** `ruff.toml` turns on pyflakes, bugbear, bandit (security), pyupgrade, import order and simpler-code
rules; the whole repository passes (`python -m ruff check .`). What the rules found and what changed:

| Finding | Fix |
|---|---|
| `DetectorRegistry.get` defined twice | one left |
| type names used but never imported (`detectors/base.py`, `ports`) | imported |
| 21 `except Exception: pass/continue` in the package: an RBAC "forbidden" on quotas, metrics or logs was invisible | each logs at debug level with the traceback |
| URLs opened without a scheme check (urllib also opens `file:`); the SIE key could go over plain http to another host | `check_url()`: http(s) only; a key or token goes over plain http only to this machine |
| an unused cluster object, an unused test variable, a missing `return` in the console | removed / fixed |
| a mid-line `# noqa` (added during this work) swallowed the arguments of `json.dumps` in `PagerDutyApproval.dedup_key` | found by mypy before any commit, fixed |
| the controller mixins used attributes they never declared | declared |

mypy runs as a ratchet (`tools/type_check.py`): 211 errors at the start, 144 now; the limit can only go down. Modern
annotations are kept Python 3.8 compatible (the model-equivalence CI job imports Kavach on 3.8); the two files copied
into every proof bundle (`safety/netpol.py`, `proof_verifier.py`) are left byte for byte, so old bundles still match.

**Security of the dependencies.** pip-audit found 46 known vulnerabilities in 7 pinned packages; after the upgrades:
0 (PyJWT 2.9.0 → 2.15.1, cryptography 44.0.0 → 51.0.1, protobuf 4.25.6 → 5.29.6, OpenTelemetry 1.24.0 → 1.46.1,
pg8000 1.31.2 → 1.31.8 with scramp 1.5.0, pytest 8.3.5 → 9.2.0). scikit-learn stays at 1.3.2 because the saved models
are hash-checked with it; its advisory (TF-IDF keeps tokens in `stop_words_`) concerns only offline training tools on
public text, and is ignored by name in CI with that reason. A new CI job runs ruff, the mypy ratchet and pip-audit.

**Speed of the loop.** A profile of 10 replay ticks showed 15 of 27 s in one IP → workload lookup per flow (25,666
calls); on a live cluster each lookup was one API request. `WorkloadIndex` lists the pods once per tick for the
detectors that name every flow's workload (safety decisions keep the fresh lookup). The incident-memory search is one
matrix product, and `resource_features` uses grouped operations (6-8x faster, equal to the old loop within 1e-9:
`tests/test_features.py`). Result: the 10 ticks take about 1.5 s instead of 27 s, with **identical output tick by tick**.

**Speed and cost of the investigator.** SIE already caches a repeated prompt prefix (measured: 1,728 of 1,776 prompt
tokens cached). Fitted rates: about 0.023 credits per uncached prompt token, 0.004 per cached one, 0.2 per output
token. Changes: the triage reads run in parallel (4 threads, recorded in the same order), the conclusion asks for 2-4
short quotes and at most 3 steps, and a full context is shortened to 75 % in one step (so later turns only append).
The cached share hardly moved (12,630 → 12,875 tokens per case): the likely cause is that SIE spreads calls over
servers with separate caches, which Kavach cannot change.

| Set | Before (§37) | Now | Credits per case | Seconds per case |
|---|---|---|---|---|
| development | 36/40 | **38/40** (component 39) | 450 → 442 | 19.3 → 17.8 |
| test | 35/40 | **38/40** | 496 → 470 | 20.9 → 18.6 |

**Accuracy.** Rule 12 of the investigator (general SRE knowledge, written from the development misses): a FULL quota
explains a missing or never-created object of that kind; an image pull refused with 401/403/unauthorized means missing
registry credentials, "not found" a wrong name. The code-defect meanings say what "missing parameter" (left out or set
to ""), "argument order" and "wrong return" look like. The two remaining test misses (performance_24 and _28) have no
metrics in the benchmark data, so no view can see them. Shaped by the benchmark, like the rules in §36.5.

**A new unseen set, run once.** 40 more OnlineBoutique cases (seed 10, `slice_holdout`, no overlap with the other
three sets), downloaded after these changes and run once, with nothing changed afterwards:
**36/40 solved; CA 0.93, FA 0.93, JRA 0.90** (448 credits and 18.1 s per case;
`runs/cloud_opsbench_eval_20261211-004741.json`). By category: code defects, runtime, scheduling, service and
startup 5/5; admission and infrastructure 4/5; performance 3/5. Misses: a storage quota named as a PVC selector fault,
a stopped kube-scheduler named as a cordon, and two slow pods blamed on the wrong service or node.

| Agent | CA | FA | JRA |
|---|---|---|---|
| Kavach now: development + test + new unseen set (120 cases) | 0.95 | 0.95 | **0.93** |
| Kavach now: the new unseen set, first and only run | 0.93 | 0.93 | **0.90** |
| Kavach before (§37): the earlier fresh set, first run | 0.85 | 0.85 | 0.85 |
| GLM-5.1, best agent in the paper (full set, Table 5) | 0.88 | 0.79 | 0.78 |

## 40. A production-grade application: Google's Online Boutique under real faults (2026-12-11)

**Set-up.** A second cluster (`kavach-prod`: minikube, 4 GB, 4 CPUs, Cilium with Hubble, Kubernetes 1.30) running
Google's Online Boutique v0.10.3 (11 microservices plus its load generator; the application Cloud-OpsBench, RCAEval
and R2Act use) and Chaos Mesh 2.8.9. Kavach ran through its real CLI (`python -m kavach live --mode enforce
--approve`, the automatic approval standing in for the person), after `kavach calibrate` on the healthy shop. The
driver (`tools/prod_app_live.py`) injects one fault at a time, reads Kavach's audit log, checks the shop through the
API server's service proxy (from outside the shop's pods), and puts the fault back. Network delay could not be
injected: this kernel (WSL2) has no `netem`.

**Faults:** a bad image tag (bad rollout), a Service selector typo, a wrong dependency address in the frontend's env,
memory pressure (Chaos Mesh StressChaos, 380 MB in a 450 Mi container), CPU pressure (StressChaos on the frontend),
and a killed pod (PodChaos). First 10 minutes of normal traffic: every incident there is a false alarm.

**What the runs found** (six runs; each defect fixed in the product with a test, then run again):

| # | Defect seen live | Fix |
|---|---|---|
| 1 | A client retrying a stalled server looked like lateral movement and was quarantined | retries toward a server that does not answer (same tick) do not vote |
| 2 | `rollout_undo` ran after someone else had fixed the image, and went back to the bad image | the plan carries the failing pod-template-hash; the remedy refuses if another version runs |
| 3 | A selector typo got a restart | no restart when the Service's selector matches no pod; the exact cause and the pods' real labels go to the person |
| 4 | A release's new address was called lateral movement; the frontend was quarantined | new edges right after a rollout of that workload (15 min), with contract-only evidence, go to a person |
| 5 | Drops toward a replaced pod's IP looked like a lost connection | drops toward an in-cluster IP nobody owns now are old connections |
| 6 | **Service ClusterIPs were never resolved on a live cluster** (the dynamic client field is `clusterIP`) | fixed in the adapter |
| 7 | An unresolvable in-cluster IP counted as a new OUTSIDE host (double weight) | it is neither a new edge nor outside |
| 8 | Going back to an image used before reuses an old ReplicaSet: the rollout looked hours old | the age of the revision's pods counts too |
| 9 | A killed pod's replacement was restarted while it started | no restart while every pod of the workload is younger than 2 min |
| 10 | The workload name came with its namespace ("boutique/boutique/...") and a memory fix was rejected | the name comes from anomalous signals, without a prefix |
| 11 | An error burst rolled back a 45-minute-old release to an older, broken one | only a release younger than 15 min is blamed |
| 12 | Volume alone (a load generator failing fast) was isolated as lateral movement; DNS counted as a new edge | volume-only evidence goes to a person; DNS is never a new dependency (DNS floods still count) |
| 13 | A workload hanging on a dead dependency was restarted; a new release's errors were held back as "the same alarm"; an imminent memory limit was escalated at confidence 0.33 | dependency check before a restart; the cooldown is per revision; an imminent forecast is trusted |

Also found and fixed in the test harness, not in Kavach: a health probe that ran inside the load generator (Kavach
rightly saw a pod that suddenly made new connections), a revert that could undo Kavach's own rollback, and a laptop
that slept for 46 minutes in the middle of a run (the driver now asks Windows to stay awake while it runs). Each
incident in the audit log now records its signals and their evidence, so every action above could be checked.

**The last run, with every fix** (`runs/prod_app_live_20261211-074524/report.json`, audit
`runs/live-20261211-074528/audit.jsonl`):

| Fault | What Kavach did |
|---|---|
| normal traffic, 10 min | 0 alarms |
| bad rollout | `rollout_undo` to v0.10.3, verified |
| selector typo | to a person: "selects app=currencysvc, which matches no pod; pods here have ... app=currencyservice"; the frontend's timeouts were tied to the dead dependency, no restart |
| wrong address | the new release's edges (cartservice:7071) to a person, named as the change; the frontend's errors not blamed on an old release |
| memory pressure | `set_resource_limits` memory x1.5 at once ("the limit is minutes away"), verified, recorded as fix debt |
| CPU pressure | a scale-out that failed for the same incident earlier was not repeated; to a person |
| killed pod | left to Kubernetes; to a person |

**No wrong quarantine and no wrong rollback.** One frontend restart for handshake timeouts during the memory
fault was allowed by the rules and verified, but was probably a symptom of the stressed recommendation service.
Limits: one node, one application, faults injected one at a time, automatic approval in place of a person.

## 41. Does it generalize? A second application on the public benchmark, and a larger cluster (2026-12-11)

**Question.** Kavach's rules and views were built and measured on one application (OnlineBoutique). Are they general,
or fitted to it? The benchmark's second system, TrainTicket (about 40 services, MySQL per service, Nacos, an Istio
sidecar), answers that. Three slices were downloaded (with approval) and each was run once, before it was studied.

**First run, never tuned on TrainTicket: joint accuracy 0.17** (CA 0.28, FA 0.42; 7/40;
`runs/cloud_opsbench_eval_20261211-092939.json`). The rules were partly fitted to the first application. An audit
found no benchmark service name in any decision code (only in comments, the console's demo data and one red-team
text), so the fit was in the reasoning, not in names. The misses showed general gaps, each fixed for any cluster:

| Gap (general) | Fix |
|---|---|
| A named targetPort was reported broken when the source shows no port names (kubectl describe) | Kubernetes decides: an endpoint listed WITHOUT a port means the name did not resolve; an endpoint with `IP:port` means it did |
| A Service with no pods and no workload (an unused, optional Service) was blamed for unrelated outages | the view says "no workload of this name exists here (an unused Service?)", from the namespace's Deployments, StatefulSets and DaemonSets (no claim when they are not known) |
| MySQL `[Note]` lines (1,070 per case), JVM options (`-XX:+HeapDumpOnOutOfMemoryError`) and the log collector's own messages counted as application errors | not errors |
| A Service showed its creation age; an old Service edited a minute ago looked old | a Service shows only its LAST CHANGE (from managedFields, live); a failing pod shows its age |
| A small retransmission rise on a slow pod's node (0.10/s) named the node | a node needs a clear rise (>= 0.5/s) or must stand out |
| A dependency source that lists the service itself (a tree) made a slow service a symptom of itself | a service is never its own dependency |
| The culprit was the missing Secret's name, not the failing workload | rule 14: the culprit is the workload whose pods fail |

One of these first went wrong and was corrected before measuring: an "unknown port name is never a mismatch" rule
removed the real evidence on the first application (development set 0.95 -> 0.90); the Endpoints test above
restored it (0.95).

**Measured on cases never seen, one run each:**

| Set | CA | FA | JRA |
|---|---|---|---|
| TrainTicket slice 1, before the fixes | 0.28 | 0.42 | 0.17 |
| TrainTicket slice 2 (unseen), after the first fixes | 0.60 | 0.40 | 0.38 |
| TrainTicket slice 3 (unseen, 34 cases), after all fixes | 0.65 | 0.47 | **0.41** |
| OnlineBoutique development set, after all fixes (no regression) | 0.97 | 0.97 | 0.95 |

**Read it plainly:** Kavach now partly generalizes, but on a second, larger application it is far below its
first-application score. Start-up faults carry over (slice 3: 4/4); service routing (a misrouted gateway), database
states (read-only mode, credentials) and sidecar port conflicts mostly do not (service 0/10, runtime 1/10 on slice 3).
These need reasoning about application configuration that the views do not give yet. The README states this.

**A larger cluster on this laptop: not possible.** A 3-node minikube (3 x 1.8 GB, the minimum) with Online Boutique
and Chaos Mesh started, spread the shop over two workers, then filled Docker's 6.2 GB VM: the API server stopped
answering (TLS handshake timeout) and Docker's engine itself failed; the user restarted Docker Desktop. The live
multi-node evidence stays at two nodes (§33, the cordon test) and 3,000 simulated pods (§21). A real cloud cluster
is the next step for this.

## 42. General checks from the second application, and a fourth unseen slice (2026-12-12)

**Question.** §41 left TrainTicket at 0.41 on unseen cases: service routing 0/30, runtime 7/30 and performance 6/30
over the three studied slices. Which general gaps cause this, and does fixing them hold on cases never seen?

**What the misses had in common, and the general fix for each** (no benchmark name in any rule; each one is a
misconfiguration or an error message that any cluster can show):

| Gap | General fix | Offline, all 114 studied TrainTicket cases | OnlineBoutique (160 cases) |
|---|---|---|---|
| A pod with `dnsPolicy: None` and its own nameservers cannot resolve Service names | spec check: the pod does not use the cluster DNS (compared with kube-system/kube-dns when known) | 14/14 DNS faults, 0 on other faults | 0 lines |
| An API gateway route sends a path to the wrong backend | spec check reads the route table of the ConfigMaps a workload mounts (Spring Cloud Gateway style: id, uri, Path): a route named for a Service that is here, whose traffic goes elsewhere | 16/16, each naming the route and the Service that lost it; 0 on other faults | 0 lines |
| Database states were blamed on callers, and one client's wrong login on the database | standard MySQL, PostgreSQL and JDBC messages, sorted by side: "too many connections" and "read-only" in several services point at the shared database; "Access denied" or "Communications link failure" in one client point at that client's settings. A database's own log and a previous container's log do not count for the client side | 15/15 database faults; the client-side lines first fired on 80 other cases (the databases log other clients' failed logins), 0 after the fix, except the DNS faults, where the client really cannot reach its database | 0 lines |
| A sidecar holds the application's port | "Port N is already in use" (PortInUseException, EADDRINUSE) points at the pod itself | 9/9 | 0 lines |
| A Deployment scaled to 0 looked like a selector fault | the harness reads the LIVE workload object when it was recorded, as live Kavach reads the API (the manifest file still said 1 replica) | 6/6 | no change |
| A delay on one pod's network made every service it calls look slow, and their shared node was blamed | the latency view: when all the services one caller calls are slower by about the same time, on more than one node, and the caller is slower still, the innermost such caller is the one origin | right single origin 21/30 -> 25/30 pod delays | unchanged (10/14) |
| Noise drew the blame: a Service with no workload (unused), a 0.13/s retransmission rise, a crash of an earlier container whose current container is clean | these become notes, not problems lines | | |

Also: Kavach's role may now read ConfigMaps (get, list; never Secrets), for the route tables and the existing
"ConfigMap missing" check. A pod name ending in a real word ("tsdb-mysql") is no longer cut as if "-mysql" were a
pod suffix (Kubernetes' suffix alphabet has no vowels and no "y").

**Measured with the model (Qwen3.8-27B on SIE, structured mode):**

| Set | Before (§41) | Now |
|---|---|---|
| OnlineBoutique development set (regression check), run twice | 0.95 | 0.95 and 0.95 (38/40 each; the misses moved between runs) |
| TrainTicket slice 2 (studied) | 0.38 | 0.88 (35/40) in one run; the 4 misses were gateway cases run before the route rule was corrected, and all 4 pass on the final code |
| **TrainTicket slice 4, never seen, downloaded after the last code change and run once** | (0.41 on slice 3) | **0.89 (24 of 27; CA 0.89)**: runtime 10/10, service routing 7/7, performance 7/10 |

The run on slice 4 was stopped by the system for low memory after 26 of its 27 cases (before the last case and
before the result file was written); the per-case lines are in `runs/cloud_opsbench_eval_20261212-trainticket4_unseen.log`
(23 of 26). The last case (service_3, a misrouted gateway) was then run alone on the same code, with the user's
approval: solved (`runs/cloud_opsbench_eval_20261212-153237.json`). In all, 24 of 27, about 20,700 SIE credits. The
case data of slice 4 was deleted after the run (re-download: `tools/cloud_opsbench_fetch.py --system trainticket
--seed 14 --per-category 10 --name slice_trainticket4 --exclude slice_trainticket,slice_trainticket2,slice_trainticket3`).

**Read it plainly.** The gap in §41 was not the model: it was missing general evidence (a pod's DNS settings, a
gateway's route table, which side a database error belongs to, where a network delay sits). With that evidence the
same model solves the second application almost as well as the first. The three misses are all delays on one pod's
network, the hardest kind on both applications. Two applications are still a small sample.

