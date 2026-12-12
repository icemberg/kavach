# Results, comparison and limitations

Every measured result, how Kavach compares with other agents and products, and what it cannot do yet. Back to the [README](../README.md).

## Measured results

Every number comes from a file in `runs/` and can be reproduced with the commands in [Quickstart](USAGE.md#quickstart).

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
| **Public benchmark** (Cloud-OpsBench, OnlineBoutique; the fault type must match EXACTLY, from the benchmark's 57-type taxonomy) | **a new set of 40 cases, never seen, run once: 36/40, joint accuracy 0.90**; development 38/40 and test 38/40 (the two test misses have no metrics in the benchmark data); the first fresh set's first run was 34/40 (0.85) with the earlier setup. Code defects, runtime, scheduling, routing and start-up 5/5 on the new set. Started at 18/40. Rules run first (spec check, wide views, source diff), then the model. The paper's best agent reaches 0.78 joint accuracy on its full set (not directly comparable) | `tools/cloud_opsbench_eval.py`, eval §30, §33-§39 |
| **A production-grade application** (Online Boutique, 11 services, faults by kubectl and Chaos Mesh, Kavach's real CLI) | last run: **0 false alarms** in 10 min of normal traffic; bad release rolled back and verified; memory raised before the OOM kill and verified; selector typo, wrong address, CPU pressure and a killed pod sent to a person with the cause; **no wrong quarantine or rollback** (13 defects found by the earlier runs, all fixed with tests) | `tools/prod_app_live.py`, `runs/prod_app_live_20261211-074524/`, eval §40 |
| Demo scenes, fixed **and verified** live | **5/5** (port scan 102/102 attack flows denied; OOM 64Mi → 96Mi; disk 60Mi → 90Mi) | `runs/demo_full_run.txt` |
| Self-test: faults on purpose, detection *and* decision checked | **11/11** | `runs/selftest_20261201-004855.json` |
| With and without SIE, frozen held-out cases | **24/38 → 33/38** | eval §9 |
| Prompt-injection screen, fresh independent test, run once | **72/80** attacks reach a person; Kavach's own texts 0/51 flagged | eval §8.5-8.6 |
| Node down (kubelet stopped) | detected in **76 s**, sent to a person | `tools/node_fault.py` |
| Network behaviour model `host_behaviour`, live cluster | **6/6** attacks in the first minute, **0** false alarms in 57 minutes | `runs/host_behaviour_live_report.json`, eval §24 |
| Real network captures (AssureMOSS, 597,989 flows, 3 captures) | `host_behaviour`: **12/12** attacker hosts, with 52 innocent hosts also flagged (0.5 % alarm budget). It ranks workloads well but is not proof, so network fixes always need a person | eval §4, §24 |

<p align="center">
  <img src="assets/detection-times.svg" alt="Seconds from fault to detection on the live cluster for pod, resource, disk, node and connection faults" width="100%">
</p>

## How it compares

**Public benchmark (Cloud-OpsBench, OnlineBoutique).** The same three measures as the benchmark's paper: CA = right
component, FA = right fault type (exact match, from the same 57-type list), JRA = both right.

| Agent | CA | FA | JRA |
|---|---|---|---|
| **Kavach, current setup, 120 cases (development, test, new unseen set)** | **0.95** | **0.95** | **0.93** |
| **Kavach, new unseen set, first and only run (40 cases)** | **0.93** | **0.93** | **0.90** |
| Kavach, earlier setup, first fresh set, first run (40 cases) | 0.85 | 0.85 | 0.85 |
| Kavach on the benchmark's SECOND application (TrainTicket), unseen, after general fixes (34 cases) | 0.65 | 0.47 | 0.41 |
| Kavach on TrainTicket, a fourth set never seen, after the general checks of eval §42 (26 cases run) | 0.88 | 0.88 | **0.88** |
| GLM-5.1 (best agent in the paper) | 0.88 | 0.79 | 0.78 |
| DeepSeek-V4-Flash | 0.86 | 0.74 | 0.73 |
| Qwen3.5-27B | 0.86 | 0.73 | 0.72 |
| GPT-5 | 0.86 | 0.69 | 0.68 |
| Gemini-2.5-Pro | 0.81 | 0.69 | 0.67 |
| Claude-Sonnet-4 | 0.82 | 0.67 | 0.66 |
| Qwen3-8B | 0.38 | 0.22 | 0.21 |

Kavach by set (current setup, 2026-12-11): development 0.97 / 0.97 / 0.95, test 0.95 / 0.95 / 0.95, new unseen set
0.93 / 0.93 / 0.90; about 440-470 SIE credits and 18 s per case (eval §39). The other numbers are the paper's Table 5 (arXiv 2603.00468, v3).

Read this fairly, not as a ranking:

1. Kavach ran 40-case slices; the paper ran its full OnlineBoutique set.
2. Kavach is a system: rule-based views (spec check, wide views, source diff) run before its model. The paper tests
   plain model agents with the benchmark's own tools.
3. The development and test sets were studied many times, and the first fresh set (0.85) has been studied since. The
   cleanest number is the new unseen set, downloaded after the last change and run once: 0.90.
4. Kavach's model is Qwen3.8-27B, which is not in the paper (Qwen3.5-27B, the nearest, scores 0.72 there).
5. Some parts of Kavach were shaped by this benchmark (eval §36.5).

**Other public benchmarks** measure other tasks, and Kavach was not run on them: ITBench (agents solve 13.8 % of SRE
scenarios), AIOpsLab (localization about 60 on its leaderboard), OpenRCA (best 11.34 %).

**Products.** HolmesGPT, k8sgpt, Robusta, Komodor, Azure SRE Agent and AWS DevOps Agent publish no score on these
benchmarks that we could find, so only their features can be compared (eval §35). Kavach is ahead where a fix must be
safe: a proof before a person approves, an undo when the fix does not hold, no channel for an attacker's text to its
model, learned fixes only through proof, and a rollback proven in a copy. Kavach now also has two things they led on:
metric history from Prometheus and links from an incident to the Argo CD or Flux deploy that came before it. They are
still ahead in reach: traces (HolmesGPT), cost and many clusters (Komodor, Robusta), and years of use by real teams.

**Kavach's own measures** (no competitor publishes these): live faults 17/17 detected with 0 false alarms in 160 normal
checks; prompt-injection texts reaching the model 227/240 → 0/240; the same memory fault 0 vs 4 OOM kills with and
without Kavach; runtime attacks 5/5 isolated and verified with 0 false alarms; its 25 recorded faults 21-22/25.

## Limitations

We state these openly, because an operator needs to know them before trusting the agent. Every number is in [`docs/DETECTION_EVAL.md`](DETECTION_EVAL.md).

| Limitation | What it means |
|---|---|
| One laptop cluster | All live tests ran on minikube (one node; the two-node tests passed, including a live cordon). Scale was measured with 3,000 KWOK fake pods, not real workloads. A large cluster will be noisier. |
| Some attacks are invisible to Kavach | HTTP floods inside one allowed connection, slowloris, ARP spoofing below the pod network. Container escape and other process-level attacks need the runtime sensor (Tetragon, `deploy/tetragon/`). Its quarantine cuts the pod's network only: a miner or a shell keeps running until a person stops it. On a node inside Docker (minikube) Tetragon cannot link file reads to a pod, so a token read is caught from the command (`cat .../token`), not from the read itself. |
| Network models on unseen captures | `host_behaviour` flags 12/12 attacker hosts in the AssureMOSS captures, but also 52 innocent hosts, so it ranks workloads and every network fix needs a person. |
| A bigger limit only delays a real memory leak | Kavach raises the limit once; if the pod comes back to the new limit, it sends the leak to a person instead of raising again (eval §28). The code must be fixed. |
| The injection screen is a speed bump | 72/80 fresh attacks reach a person, 8 pass; 30/80 hard benign texts (mostly pull requests that discuss attacks) also go to a person. Since 0.8.1 the investigator's model does not read that text at all (typed fields); the catalogue, guards and approval stay the defence for everything else. |
| The LLM investigator on a public benchmark | On 40 new public Cloud-OpsBench cases it had never seen, run once, it solves 36/40 (joint accuracy 0.90); on the development and test sets 38/40 each. A node's network fault is still hard when the only evidence is timeouts to one service on that node (performance 10/15 over three sets; eval §37). Code defects need the source (`source_roots`) and its previous release. On its own 25 recorded faults it solves 21-22/25; the misses differ from run to run. |
| Parts shaped by the public benchmark | The 57 fault-type names are the benchmark's own taxonomy (used only when a fault list is passed); the source diff's "previous release" is rebuilt from the benchmark's copies; some rules were added after benchmark misses and were tested mainly on one application. The full list is in eval §36.5. |
| A small model is not cheaper here | Qwen3.5-4B alone solved 13/25 at 17,513 credits, against 25/25 at 7,388 for the 27B model: SIE bills both about the same per token and the small model needs more. Kavach keeps the 27B model (eval §29). |
| A big legal transfer can look like a packet flood | The fix is HIGH risk and needs a person, so the cost is one look, not an outage. |
| Smooth latency growth was tested only in unit tests | This kernel has only the `fq_codel` queue discipline (no `netem`, `tbf` or `htb`), so packets cannot be slowed down smoothly; a rising failure share was tested live, and the node-pair latency test used dropped SYNs (each retry adds about 1 s) in place of a real delay. |
| Production features were tested against stand-ins | Argo CD was tested live (v3.6.6: self-heal, the guard, and the choice to send a fix to a pull request; the pull request itself went to a local stand-in for GitHub). Flux, GitHub and GitLab pull requests, Slack, PagerDuty and single sign-on were tested against local servers that follow the public APIs, and leader election against a fake Lease API, not against your accounts or a multi-replica production cluster ([`docs/PRODUCTION.md`](PRODUCTION.md)). |
