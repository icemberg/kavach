# Using Kavach

How to try Kavach, run it, put it in a GitOps pipeline and run it at scale. Back to the [README](../README.md).

## Try it

Pick the depth you want. None of these needs a Python install except the last.

| Time | You need | Run | What you get |
|---|---|---|---|
| 30 s | any Python 3 | `python -I runs/demo-20261203-224901/proofs/fac6593c78ed/verify.py` | a recorded network fix checked again, offline and without Kavach: 102/102 attack flows denied, 0/5 benign flows cut |
| 2 min | Docker | `docker run --rm -p 127.0.0.1:8766:8766 ghcr.io/icemberg/kavach:0.8.1 preview --host 0.0.0.0`, then open <http://127.0.0.1:8766> | the web console with stand-in scenes: run a scene, approve or reject the fix, read its receipt, try the Guard tools, and browse the recorded live runs. Accounts `viewer`, `operator`, `approver`, `admin`; password `Kavach-preview-2026` (preview only) |
| about 15 min the first time, then 1 min | Docker with 8 GB of memory, minikube, kubectl | `./demo.sh` (Windows PowerShell: `.\demo.ps1`) | Kavach on a real cluster on your machine: it creates minikube with Cilium and Hubble, deploys the demo shop, starts the console and prints its address with a one-time password. Run the ten scenes and approve each fix. `./demo.sh stop` / `./demo.sh delete` when done |
| 10 min | Python 3.12 | see [Quickstart](#quickstart) | everything: the CLI, the tests, the evaluations |

The image `ghcr.io/icemberg/kavach:0.8.1` (also `:latest`) is about 240 MB to download and 757 MB on disk. It is public, signed with Sigstore cosign, and has an SBOM. Version 0.8 adds the per-workload behaviour model for the network (`host_behaviour`), turns the legacy flow ANN, flow RandomForest and traffic GNN+LSTM off by default, and makes the CPU model a supporting vote. Version 0.8.1 fixes three problems that a live prevention test found (memory forecast and file cache, repeated fixes on new pods, warm-up after a raise; eval §28) and lets the preview run behind an HTTPS proxy (`--public-host`). It also adds fixes learned from people under proof, typed inputs for the investigator (no prompt-injection channel), and fix parameters bound to the incident (eval §31-§32). Check the signature with `cosign verify ghcr.io/icemberg/kavach:0.8.1 --certificate-identity-regexp 'https://github.com/icemberg/kavach/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`. To build it yourself instead: `docker build -t ghcr.io/icemberg/kavach:0.8.1 .` (a few minutes); `demo.sh` and `demo.ps1` do this on their own when they cannot download it. With `SIE_API_KEY` set in your shell, the live demo uses Superlinked SIE and the LLM investigator; without it, Kavach uses local stand-ins. To put the preview online, use the Hugging Face Space files in [`deploy/huggingface/`](../deploy/huggingface/).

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

## Kavach in a GitOps pipeline

Kavach adds to a CI/CD pipeline; it does not replace one. Git stays the source of truth.

| Stage | Usual tool | What Kavach does there |
|---|---|---|
| Build and test the code, scan images for vulnerabilities | GitLab CI, GitHub Actions, Trivy | nothing: keep those jobs |
| Check the YAML before the merge | CI | `kavach check-change` checks the change against the LIVE cluster (selectors, probe ports and protocols, env service addresses, affinity and taints, quotas, memory below current use, the API server's dry run); exit code 1 fails the pipeline. Examples: [GitLab CI](../deploy/examples/check-change-gitlab-ci.yml), [GitHub Actions](../deploy/examples/check-change-workflow.yml) |
| Sync Git to the cluster | Argo CD, Flux | nothing: they apply what is merged |
| Run, and fix what breaks | Kubernetes | Kavach detects, diagnoses and proves a fix. A fix to an object that Argo CD or Flux owns becomes a **pull request (GitHub) or merge request (GitLab)** when a Git repository is configured (`gitops_repo_path`, `gitops_github_repo` or `gitops_provider: gitlab` + `gitops_gitlab_project`); without one, Kavach refuses that live fix, because the next sync would undo it. `gitops_enabled: true` sends every fix to Git |
| Know what changed | Git history, Argo CD | `kavach changes` lists what changed in a namespace, who changed it (field managers, so a manual `kubectl edit` shows), each new revision's pod-template diff, and the Git revision that Argo CD or Flux deployed |

The pull-request path is tested against a local Git remote and stand-ins for the GitHub and GitLab APIs. Against a
live Argo CD (v3.6.6, self-heal on): a hand change was put back in 2.2 s, `kavach changes` showed the sync and its Git
revision, the live fix was refused, and with a repository set the same fix became a pull request while the cluster
stayed unchanged. Flux is tested with unit tests (eval §38).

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
(details, settings and how each one was tested: [`docs/PRODUCTION.md`](PRODUCTION.md)):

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

`python -m kavach ui` opens a web console with accounts and roles (viewer, operator, approver, admin). People run the demo scenes on the live cluster, watch each incident move along its rail, and **approve or reject each change** with the evidence, the safety checks and similar past incidents in front of them. The approval gate stays in the controller: closing the page can never approve a change. Tested with a 64-check browser test in Edge and Chrome, including an axe-core accessibility audit (0 WCAG 2.1 AA violations), and end to end on the live cluster: the same test signs in as an approver, runs the ten scenes with real SIE, and approves only the fixes each scene expects (20/20 checks, [video](video/kavach-console-e2e.mp4), eval §20, §23).

<p align="center">
  <img src="assets/console-approval.png" alt="Kavach console on the live cluster: the agent asks a person to approve isolate_pod on the batch pod, with the risk, diagnosis, four passed safety checks and three similar past incidents" width="100%">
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

## Demo video

[![Kavach demo: a port scan isolated and proved, a broken Service selector found by the LLM investigator, a memory leak fixed before the crash](assets/kavach-demo.gif)](video/kavach-demo.mp4)

**[Watch the product video (4 min 41 s)](video/kavach-product.mp4)**: Kavach in plain words, for people who do not run Kubernetes every day: the 2 a.m. problem and why most tools stop halfway, the four steps (watch, understand, fix safely, prove), why it is an agent (its own loop every 15 s, an AI investigator on SIE with read-only tools, memory, a person for anything risky), the real console isolating a hacked pod, the four things that are new (see *What is new* below), safety, results, the side-by-side test where the same faults crash an app 4 times without Kavach and 0 times with it, how an attacker's text never reaches its AI, and how it learns a fix from people only through proof. Narrated with [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M), an open text-to-speech model run locally (`tools/narrate_kokoro.py`, `tools/make_product_video.py`).

**[Watch the demo (3 min 58 s, with captions)](video/kavach-demo.mp4)**: the 30-second proof check, the problem, the four things that make Kavach different, what changes for the developer on call, how it works, then the real console and output from the live cluster (a port scan isolated and proved, the LLM investigator finding a broken Service, a memory leak and failing connections predicted, unsafe plans blocked, the red team), how it fits GitOps and CI, the public benchmark, and the results. Every number on screen is read from the evidence files in `runs/` or the benchmark's paper. Narrated with [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) (`tools/narrate_kokoro.py --script docs/video/narration.json`); an earlier cut used the author's own voice, and [this notebook](video/kavach_voice_colab.ipynb) makes the same scenes in any voice from a 30 s recording.

**[Watch the whole product run end to end (3 min 54 s)](video/kavach-console-e2e.mp4)**: the web console on the live cluster, recorded during the end-to-end test of the current build (Python 3.12, ONNX models). A person signs in, runs the ten scenes, and approves each fix the agent asks for; Kavach applies it and proves it on the cluster. The scenes cover the main kinds of trouble: an unsafe change (blocked), a port scan and a SYN flood (the pod isolated, the attack flows proved denied), a memory leak and a filling disk (limits raised before the crash), a bad rollout (undone), one broken dependency behind many alarms and a Service selector typo (the exact cause sent to a person), and a slow rise in failed connections (a warning before the outage). Every request, decision and result is shown in real time, and the waiting is shown 8× faster. Result: **20/20 checks**, 5 fixes verified, 3 problems correctly sent to a person, real SIE with 0 errors. Scenes 8-10 were recorded in a second session after the fixes below (the caption says so).

**[Product deck (PowerPoint, 24 slides, with speaker notes)](deck/kavach-deck.pptx)**: the problem and why most tools stop halfway, how Kavach works and why it is an agent, the investigator's real tool calls, a live example, the side-by-side prevention test, the six things that are new, the safety model, production at scale, how Superlinked SIE is used, the results, the small-model test and the public benchmark, how to try it, and the next steps. Every number is read from the run files when the deck is built (`python tools/make_deck.py`).
