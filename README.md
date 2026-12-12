<p align="center">
  <img src="docs/assets/logo.svg" alt="Kavach logo: a shield with a helm wheel" width="110">
</p>

<h1 align="center">Kavach</h1>

<p align="center">
  <b>The Kubernetes on-call agent that proves a fix before it touches your cluster,<br>and takes the fix back if it does not hold.</b>
</p>

<p align="center">
  <a href="https://github.com/icemberg/kavach/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/icemberg/kavach/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="tests" src="https://img.shields.io/badge/tests-691%20passing-2ea44f">
  <a href="#-benchmark"><img alt="Cloud-OpsBench joint accuracy 0.90 on unseen cases" src="https://img.shields.io/badge/Cloud--OpsBench-0.90%20on%20unseen%20cases-3fb68b"></a>
  <a href="https://github.com/icemberg/kavach/pkgs/container/kavach"><img alt="image" src="https://img.shields.io/badge/ghcr.io-kavach%3A0.8.1-2496ed?logo=docker&logoColor=white"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776ab?logo=python&logoColor=white">
  <img alt="Kubernetes" src="https://img.shields.io/badge/Kubernetes-Cilium%20%2B%20Hubble-326ce5?logo=kubernetes&logoColor=white">
  <img alt="Superlinked SIE" src="https://img.shields.io/badge/AI-Superlinked%20SIE-7a5cc8">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="docs/video/kavach-walkthrough.mp4"><b>Walkthrough video</b></a> ·
  <a href="#-quick-start"><b>Quick start</b></a> ·
  <a href="#-impact-in-numbers"><b>Impact</b></a> ·
  <a href="#-benchmark"><b>Benchmark</b></a> ·
  <a href="#%EF%B8%8F-how-it-compares"><b>How it compares</b></a> ·
  <a href="#-documentation"><b>Docs</b></a>
</p>

<p align="center">
  <a href="docs/video/kavach-demo.mp4"><img src="docs/assets/kavach-demo.gif" alt="Kavach demo: a port scan isolated and proved, a broken Service selector found by the AI investigator, a memory leak fixed before the crash" width="88%"></a>
</p>

## ⏱️ Kavach in 30 seconds

**What it does.** Kavach watches a Kubernetes cluster. When something breaks, it finds the root cause, picks a fix
that can be undone, **proves the fix first**, asks a person, applies it, checks it on the live cluster, and undoes it if
it does not hold. Then it writes a plain-English receipt: what broke, why, what changed, and how to undo it.

**Why it is different.** Other AI tools for Kubernetes explain a problem, or they act and hope. Kavach proves its fix
before and after, and you can check the proof yourself. Its accuracy is measured on a public benchmark: **0.90** on cases it had never seen, against
**0.78** for the best agent in the benchmark's paper.

**What you get.** The same memory fault caused **0 OOM kills with Kavach and 4 without**. Kavach found **17/17** live
faults with **0** false alarms in 160 normal checks. In the default mode, **nothing changes without a person**.

| Workflow | Input | Action | Proof |
|---|---|---|---|
| the on-call job: find, fix and prove, often at 2 a.m. | Hubble flows, kernel packet counters, pod status, events, logs, endpoints, metrics, disks, nodes | 20 detectors (17 on by default) find and predict; an AI investigator finds the root cause; a reversible fix from a fixed catalogue passes the guards and a dry run; a person approves | checked on the live cluster, undone if it does not hold, a receipt for each incident; its own guards are attacked every 6 h |

## 📈 Impact in numbers

Every number comes from a run file in `runs/` and is reproducible ([results](docs/RESULTS.md)).

| What a team gets | Measured | How |
|---|---|---|
| **Outages prevented** | **0 OOM kills with Kavach, 4 without**; 0 evictions, 2 without | the same faults side by side for 14 min |
| **Faster detection** | **17/17** live faults, 16 of them in **2-36 s**; a memory leak predicted about **45 s before the crash** | live cluster, eval §14-§19 |
| **Less noise at night** | **0 false alarms** in 160 normal checks, and in 10 min on Online Boutique | live runs, eval §14, §40 |
| **Right cause, first time** | **0.90** on 40 unseen benchmark cases (best agent in the paper: 0.78) | Cloud-OpsBench, eval §39 |
| **Works beyond one application** | **0.89** (24 of 27) on unseen cases of the benchmark's second application, TrainTicket (0.17 before the general checks) | eval §41-§42 |
| **No harm** | **0** wrong rollbacks and **0** wrong quarantines on a production-grade app; nothing changes without a person | Online Boutique + Chaos Mesh, eval §40 |
| **Low cost** | about **$0.003** (300 SIE credits) per AI investigation; 9 SIE calls in under 5 credits | eval §22, `tools/sie_showcase.py` |

For scale: a 2025 New Relic study puts the median cost of a high-impact outage at **$33,333 per minute**, and says that
engineers spend **33 %** of their time on IT disruptions ([CIO Dive](https://www.ciodive.com/news/IT-outages-cost-new-relic/760575/)).

## ✨ What makes it different

We compared 16 tools before we claimed anything (k8sgpt, HolmesGPT, Robusta, Komodor, Kubernaut, Azure SRE Agent,
AWS DevOps Agent, PagerDuty, Cleric and others; [notes](docs/DETECTION_EVAL.md)). We did not find the first four in any
of them.

- 🔏 **Proof before the fix, and a proof you can check yourself.** The fix runs first in a copy of the workload, on the
  recorded attack traffic, or through the API server's dry run. Every network fix ships a proof bundle that any Python
  checks offline, with no Kavach and no cluster. Change one byte and the check fails.
- 📊 **Accuracy measured on a public benchmark, not only in a demo.** Right component and exact fault type in 0.90 of
  40 cases it had never seen (first and only run), and 0.93 of 120 cases ([Benchmark](#-benchmark)).
- 🧱 **An attacker's text cannot steer its AI.** Logs and events reach the model only as typed fields: attack texts that
  reached the model went from 227/240 to **0/240**.
- 🎯 **It attacks its own guards every 6 hours.** If a guard got weaker, Kavach takes away its own autonomy until the
  guards hold again.
- 🔄 **It never fights your GitOps.** When Argo CD or Flux owns an object, the fix becomes a pull request (GitHub) or a
  merge request (GitLab). Tested on a live Argo CD.
- 🧠 **It learns from people, but only through proof.** A fix that people repeat becomes a candidate that must pass the
  guards, a dry run, an approval and a live check.

## 📊 Benchmark

<p align="center">
  <img src="docs/assets/benchmark.svg" alt="Joint accuracy on Cloud-OpsBench: Kavach 0.93 on 120 cases and 0.90 on 40 unseen cases; GLM-5.1 0.78, DeepSeek-V4-Flash 0.73, Qwen3.5-27B 0.72, GPT-5 0.68, Gemini-2.5-Pro 0.67, Claude-Sonnet-4 0.66" width="88%">
</p>

[Cloud-OpsBench](https://arxiv.org/abs/2603.00468) gives an agent a broken microservice application and asks for the
faulty component and the exact fault type, from a list of 57. Kavach used one open model (Qwen3.8-27B on Superlinked
SIE) and about 18 s per case. Read it fairly: Kavach ran 40-case sets, the paper ran its full set; some rules of
Kavach were added after benchmark misses; the cleanest number is the first and only run on a new unseen set, **0.90**.
**On the benchmark's second application** (TrainTicket, about 40 services): 0.17 at first, then **0.89** (24 of 27) on
a fourth set of cases never seen, run once, after general checks for DNS settings, gateway routes, database errors and
delays on a caller's network; OnlineBoutique stayed at 0.95 ([eval §41-§42](docs/DETECTION_EVAL.md)).
Details: [results and comparison](docs/RESULTS.md#how-it-compares).

## 🧪 Tested on a production-grade application

Kavach was run through its real CLI against Google's [Online Boutique](https://github.com/GoogleCloudPlatform/microservices-demo)
(11 microservices and a load generator) on a Cilium cluster, with faults from kubectl and
[Chaos Mesh](https://chaos-mesh.org): a bad release, a Service selector typo, a wrong dependency address, memory and CPU
pressure, and a killed pod. The first runs found 13 real defects (among them: Service IPs were never resolved on a
live cluster, and a stale rollback could bring a bad image back); each was fixed with a test and run again. In the
last run: **0 false alarms in 10 minutes of normal traffic, no wrong quarantine and no wrong rollback**; the bad
release rolled back and verified, memory raised before the OOM kill and verified, the rest sent to a person with the
exact cause. Details: [eval §40](docs/DETECTION_EVAL.md), driver `tools/prod_app_live.py`.

## 👩‍💻 Why it matters to you

**For the developer who is on call**

| Today, by hand | With Kavach |
|---|---|
| The pager rings at 2 a.m. You open five dashboards and guess. | One incident with the root cause, the evidence and a fix that is already proved. Approve with one click, or reject. |
| "What changed?" You search the deploy history and the chat. | `kavach changes` names it: the Argo CD sync and its Git revision, the Flux apply, who edited the object, and the pod-template diff. |
| You restart the pod and hope. | When a restart cannot help (a selector typo, a missing Secret, a full quota, a node that is down), Kavach tells you the exact cause and the next check. |
| You fix the live cluster, and GitOps undoes your fix. | For objects that Argo CD or Flux own, Kavach opens a pull request or a merge request. |
| A bad manifest reaches production. | `kavach check-change` in CI compares the manifest with the live cluster before the merge (3/3 planted faults found). |
| A temporary bigger limit stays for ever. | Kavach records it as debt and takes it back, with approval, when the peak use stayed low. |
| You do not know if the fix really worked. | Kavach checks it on the cluster and undoes it if it does not hold. |

**For the team that runs the cluster**

- **Fewer outages.** Kavach forecasts memory, disk and failures, and fixes before the crash: 0 OOM kills and 0 evictions with Kavach, 4 and 2 without, on the same faults side by side.
- **Faster fixes.** A port scan was found in 8 s and isolated after one approval. The root cause comes with the alarm.
- **Safe by default.** A person approves every change. Kavach never deletes, never runs a shell command and never copies a Secret value.
- **Trust you can check.** The benchmark runs, the proof bundles and every evidence file are in this repository.
- **An audit trail.** A hash-chained audit log and one receipt per incident: who approved, what changed, the proof, the undo.

## 🛠️ How Kavach fixes common problems

| Problem | What Kavach does | Measured result |
|---|---|---|
| A compromised pod scans or floods other pods | isolates the pod with a NetworkPolicy, proved against the recorded attack and the last minutes of normal traffic | found in 8 s; 102/102 attack flows denied, 0/5 normal flows cut |
| A memory leak, or a workload that needs more memory | forecasts the OOM kill and raises the limit before the crash; a leak that comes back goes to a person | 0 OOM kills with Kavach, 4 without |
| A pod fills its scratch disk | raises the ephemeral-storage limit before the eviction | 0 evictions with Kavach, 2 without |
| A bad rollout | names the change, proves the rollback in a copy of the workload, then rolls back after approval | live: proved, applied, verified |
| A Service stops answering after an edit | the AI investigator finds the exact cause (a selector typo); no blind restart | live: exact cause sent to a person |
| A shell, a miner or a token read in a pod | the runtime sensor (Tetragon) catches it; Kavach isolates the pod | 5/5 isolated and verified, 0 false alarms |
| An AI inference server is overloaded | adds replicas | alarm in 47 s, 1 → 2 replicas, verified |
| Network calls are slow on one node | latency per node pair names the node and the side | live on 2 nodes, simulated fault |
| A missing Secret, a full quota, a node that is down | sends it to a person with the cause and the next check | 2-3 s to the person |

All 9 remedies, 20 detectors and their live results: [features](docs/FEATURES.md#detection-prediction-and-fixes).

## 🚀 Quick start

**Check one of Kavach's real fixes in 30 seconds, with any Python 3** (no Kavach, no cluster):

```console
$ python -I runs/demo-20261203-224901/proofs/fac6593c78ed/verify.py
  attack flows denied:  102/102
  benign flows cut:     0/5
  THE PROOF HOLDS
```

**Open the console in 2 minutes, with Docker** (stand-in scenes, no cluster):

```bash
docker run --rm -p 127.0.0.1:8766:8766 ghcr.io/icemberg/kavach:0.8.1 preview --host 0.0.0.0
# open http://127.0.0.1:8766  (accounts viewer / operator / approver / admin, password Kavach-preview-2026)
```

**Run it on a real cluster on your machine** (Docker with 8 GB, minikube, kubectl; about 15 min the first time):

```bash
./demo.sh          # Windows: .\demo.ps1 — creates minikube with Cilium, deploys a demo shop, starts the console
```

**Install it in your cluster** (starts in suggest mode: nothing changes until a person approves):

```bash
helm install kavach charts/kavach --namespace kavach --create-namespace
```

Python install, the CLI, the tests and the evaluations: [docs/USAGE.md](docs/USAGE.md).

## ⚙️ How it works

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

Kavach runs one loop every 15 s: **sense → detect and predict → find the root cause → plan → guard → approve → act →
verify → undo if needed**. Rules and small models run first. When they are not sure, an AI investigator on an open
model reads the cluster with read-only tools, and every quote in its answer must come from a tool output. The core uses
ports and adapters, so the same controller runs on a live cluster, inside a cluster, on recorded data and in the tests.
Details: [features and design](docs/FEATURES.md).

## 🔄 Kavach in a GitOps pipeline

Kavach adds to CI/CD; it does not build or scan images, and Git stays the source of truth.

| Stage | Usual tool | Kavach |
|---|---|---|
| Build, test, scan images | GitLab CI, GitHub Actions, Trivy | nothing: keep those jobs |
| Check the YAML before the merge | CI | `kavach check-change` against the live cluster; exit 1 fails the pipeline ([GitLab CI](deploy/examples/check-change-gitlab-ci.yml), [GitHub Actions](deploy/examples/check-change-workflow.yml)) |
| Sync Git to the cluster | Argo CD, Flux | nothing |
| Fix what breaks | Kavach | proves the fix; for objects that Argo CD or Flux own, opens a pull request or merge request |
| Know what changed | Argo CD, Git | `kavach changes`: who changed what, the diff, and the Git revision that was deployed |

## 🛡️ Safety

- **A person approves** every change in the default mode (`suggest`); `observe` and `enforce` are the other modes.
- **A fixed catalogue** of 9 reversible remedies, each with a snapshot and an undo. No delete, no shell.
- **Guards before every change:** protected namespaces, an action budget, the blast radius on real traffic, a content and injection screen, and the API server's dry run.
- **Verification after every change:** a fix that does not hold is undone, and a person is told.
- **Least-privilege RBAC:** no delete on workloads, no Secrets. Full table: [safety model](docs/FEATURES.md#safety-model).

## ⚖️ How it compares

| Capability | Kavach | The 16 tools we checked |
|---|---|---|
| AI investigation of the root cause | ✅ | ✅ most (HolmesGPT, k8sgpt, Azure SRE Agent, AWS DevOps Agent, …) |
| Acts on the cluster | ✅ after approval | ✅ some (Robusta, Kubernaut, Azure SRE Agent) |
| Verifies after the fix and undoes a failed fix | ✅ | partly (Kubernaut verifies) |
| Proves the fix **before** a person approves (copy, recorded traffic, dry run) | ✅ | not found |
| A proof of the fix that anyone can check offline | ✅ | not found |
| No channel for an attacker's text to the model that plans | ✅ 0/240 attacks reached it | not found (screens only) |
| Attacks its own guards on a schedule, and loses autonomy if one is weaker | ✅ | not found |
| Score on a public root-cause benchmark | ✅ 0.90 on unseen cases | none published |
| Metric history, traces, many data sources | partly (Prometheus history, no traces) | ✅ HolmesGPT leads |
| Many clusters, cost | — | ✅ Komodor and Robusta lead |

They also lead in years of use by real teams. Kavach leads where a fix must be safe. Full comparison, with sources: [docs/RESULTS.md](docs/RESULTS.md#how-it-compares).

## 🎬 Videos and deck

| | |
|---|---|
| [**Walkthrough video**](docs/video/kavach-walkthrough.mp4) (5 min 30 s, captions) | the whole product in order: the problem and its cost, how Kavach works, three live console demos, the proof check, Online Boutique under Chaos Mesh, GitOps, every SIE function called live, prompt-injection defence and the red team, the benchmark, and what it means for a team |
| [**Demo video**](docs/video/kavach-demo.mp4) (4 min) | what makes Kavach different, what it means for the developer on call, the live console (a port scan isolated and proved, a selector typo found, a memory leak fixed before the crash), safety, the benchmark and the results |
| [**Product video**](docs/video/kavach-product.mp4) (4 min 41 s) | Kavach in plain words, for people who do not run Kubernetes every day |
| [**End-to-end console run**](docs/video/kavach-console-e2e.mp4) (3 min 54 s) | ten live scenes on the real cluster: 20/20 checks, 5 fixes verified, 3 problems sent to a person |
| [**Deck**](docs/deck/kavach-deck.pptx) (PowerPoint, with speaker notes) | the problem, how it works, what is new, safety, results, the benchmark, next steps |

## ⚠️ Limitations

- Tested on laptop clusters (minikube, one or two nodes), including Online Boutique under Chaos Mesh faults; scale was measured with 3,000 simulated pods.
- Some attacks are invisible to it: HTTP floods inside one allowed connection, slowloris, ARP spoofing.
- Slow networks were simulated with dropped packets, because the test kernel has no `netem`.
- Slack, PagerDuty, single sign-on, Flux and the GitHub and GitLab APIs were tested against local stand-ins; Argo CD was tested live.
- **Two applications, not many.** The rules were built on OnlineBoutique (0.90 on unseen cases) and then improved on TrainTicket (0.17 at first, 0.89 on a fourth unseen set of 27 cases after general checks; eval §41-§42). Other applications may show other gaps; network delays on one pod are still the hardest (7/10 there).
- A 3-node cluster did not fit on this laptop (Docker's VM filled up); live multi-node tests stay at two nodes.

Full list: [docs/RESULTS.md](docs/RESULTS.md#limitations).

## 📚 Documentation

| Document | What is in it |
|---|---|
| [Using Kavach](docs/USAGE.md) | try it, quick start, CLI, GitOps, in-cluster, production at scale, the console and Kavach Guard |
| [Features and design](docs/FEATURES.md) | how it works, the agent loop, every detector and fix, what is new, SIE, the safety model |
| [Results](docs/RESULTS.md) | every measured result, how it compares, limitations |
| [Evaluation log](docs/DETECTION_EVAL.md) | how each number was measured, run by run |
| [Requirements](docs/REQUIREMENTS.md) | every requirement and its evidence |
| [Design](docs/DESIGN.md) · [Production](docs/PRODUCTION.md) · [SIE notes](docs/SIE_NOTES.md) · [Data](docs/DATA.md) · [Model audit](docs/model_audit/REPORT.md) | HLD and LLD, running at scale, how SIE is used, training data, the model audit |

## License

Apache License 2.0: see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Third-party fonts, the axe-core test library and
the public datasets in `data/external/` keep their own licences (listed in `NOTICE`).
