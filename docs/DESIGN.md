# Kavach — Design (HLD + LLD)

> A Kubernetes agent that watches the cluster continuously, detects problems with
> **every** model from the legacy project, fixes them through a fixed catalogue of
> safe, reversible remedies, and **proves** each fix worked (or rolls it back).

Status of each legacy model, with measured numbers, is in
[`model_audit/REPORT.md`](model_audit/REPORT.md). This document is the target design.

---

## 1. Requirements

**Functional**
1. Ingest four signal streams: NetFlow, pod status, pod resource usage, Kubernetes events/logs.
2. Run every detector on its stream; each detector covers a different failure class.
3. Correlate detector signals about the same subject (pod / IP / workload) into one **Incident**.
4. Diagnose the incident (attack type, root cause, matching runbook) — SIE models.
5. Plan a remedy chosen **only** from the remedy catalogue.
6. Gate the plan: deterministic guard rules → blast-radius check → risk-tiered approval.
7. Execute with a snapshot so every change is undoable.
8. Verify (re-score detectors, replay attack, replay normal traffic); roll back on failure.
9. Append every step to an audit log.

**Non-functional**
- **Safety over autonomy**: no `delete`, no shell, protected namespaces, kill switch, action budget.
- **Pluggable**: adding a detector or remedy never edits the controller (Open/Closed).
- **Testable without a cluster**: every external system sits behind a port with an in-memory fake.
- **Degrades gracefully**: one detector failing to load never stops the others.

---

## 2. High-level design (HLD)

```
                         ┌──────────────────────── Kavach controller (one Deployment) ─────────────────────────┐
                         │                                                                                    │
 NetFlow (goflow2) ──┐   │  ┌───────────┐   ┌──────────────────────────┐   ┌────────────┐   ┌──────────────┐  │
 Pod status (k8s) ───┼──►│  │  Sources  │──►│  Detectors (all models)  │──►│ Correlator │──►│  Diagnoser   │  │
 Metrics (Prom.) ────┤   │  │ (ports)   │   │  - flow ANN              │   │ → Incident │   │ SIE extract/ │  │
 Events / logs ──────┘   │  └───────────┘   │  - flow RandomForest     │   └────────────┘   │ classify/    │  │
                         │                  │  - flow IsolationForest  │                    │ rerank       │  │
                         │                  │  - traffic GNN+LSTM      │                    └──────┬───────┘  │
                         │                  │  - attack-type rules     │                           ▼          │
                         │                  │  - pod-failure LSTM      │                    ┌──────────────┐  │
                         │                  │  - resource GBDT (cpu,mem)│                   │   Planner    │  │
                         │                  └──────────────────────────┘                    │ LLM picks    │  │
                         │                                                                  │ from catalog │  │
                         │                                                                  └──────┬───────┘  │
                         │   ┌──────────┐   ┌───────────┐   ┌─────────────┐   ┌──────────────┐     ▼          │
                         │   │ Verifier │◄──│ Executor  │◄──│  Approval   │◄──│ Guard chain  │◄────┘          │
                         │   │ re-score,│   │ snapshot →│   │ auto if LOW │   │ rules, SIE   │                │
                         │   │ replay   │   │ apply     │   │ human if    │   │ guard, blast │                │
                         │   └────┬─────┘   └─────▲─────┘   │ MEDIUM/HIGH │   │ radius       │                │
                         │        │ fail          │ undo    └─────────────┘   └──────────────┘                │
                         │        └───────────────┘                                                          │
                         │                       every stage ──► Audit log (append-only JSONL)               │
                         └────────────────────────────────────────────────────────────────────────────────────┘
```

**Deployment**: one controller Deployment (single replica now; leader election later),
least-privilege ServiceAccount, config in a ConfigMap (kill switch = `mode: suggest`).
Detectors run in-process; a model server is a later optimisation (YAGNI).

### Why each model is kept (each covers a different failure class)

| Detector | Stream | Catches | Granularity |
|---|---|---|---|
| Flow ANN | NetFlow | known malicious flow patterns (supervised) | per flow |
| Flow RandomForest | NetFlow | same, different inductive bias → ensemble vote | per flow |
| Flow IsolationForest | NetFlow | **novel** traffic never seen in training (unsupervised); also the *normal-traffic oracle* for blast-radius checks | per flow |
| Traffic GNN+LSTM | NetFlow as graph per minute | multi-host patterns over time (lateral movement, fan-out) that single flows hide | per 1-min window |
| Attack-type rules | NetFlow aggregates | names the attack (DDoS / port scan / ICMP flood) so the planner can choose a remedy | per incident |
| Pod-failure LSTM | pod status | pods heading to CrashLoopBackOff / Failed | per pod |
| Resource GBDT (cpu, mem) | pod metrics | CPU / memory spikes beyond the pod's own recent baseline | per pod sample |

The DQN in `hybrid_model/RL.py` is **not a detector** (its 2 actions are benign/malicious,
its output was never used, no weights were saved). It is parked as an optional
`RemedyRanker` that could learn which remedy works from verifier outcomes — not built now (YAGNI).

---

## 3. Low-level design (LLD)

### 3.1 Package layout

```
kavach/
  domain/        pure data + enums, no I/O            (models.py)
  ports/         abstract interfaces (DIP)            (cluster.py, sources.py, ai.py, approval.py, audit.py)
  detectors/     Detector interface, registry, one adapter per model
  correlation/   signals → incidents
  remedies/      Remedy commands (execute/undo/dry_run) + catalogue
  safety/        guard chain, blast radius, risk policy
  verification/  verifiers (re-score, replay)
  adapters/      real + fake implementations of ports (k8s, SIE, LLM, approval, audit)
  controller.py  the loop (facade over the pipeline)
  config.py      typed settings
```

### 3.2 Core types (`domain/models.py`)

```
Subject(kind: pod|ip|workload|namespace, name, namespace)
Signal(detector, domain, subject, score 0..1, is_anomaly, label?, evidence{}, at)
Incident(id, subject, signals[], severity, attack_type?, opened_at)
Diagnosis(incident_id, category, attack_type, runbook?, confidence, rationale)
RemedyPlan(remedy, params{}, risk: LOW|MEDIUM|HIGH, rationale)
GuardVerdict(allowed, reasons[], guard)
ExecutionRecord(plan, snapshot, applied_at, dry_run)
VerificationReport(passed, checks{name: bool}, details)
```

### 3.3 Detector contract (Strategy + Template Method)

```python
class Detector(ABC):
    name: str; domain: Domain; consumes: type   # FlowBatch | PodBatch | ResourceBatch
    def load(self) -> None                       # load artefact once
    def detect(self, batch) -> list[Signal]      # template: features() → infer() → to_signals()
```
`DetectorRegistry` holds detectors keyed by name; the controller asks it for
"all detectors that consume `FlowBatch`" — adding a model is one new class + one
manifest entry, no controller change (**O** of SOLID).
A detector that fails `load()` is marked unavailable and reported; others continue.

### 3.3b Agreement policy (why 7 models don't mean 7× the alerts)

The audit showed every per-flow network model drifts badly between captures,
and the IsolationForest alone flagged almost every host. So the correlator opens
an incident only when **≥ 2 distinct detectors agree** on the subject, unless one
of them is a high-precision detector allowed to act alone
(`attack_type_rules`, `pod_failure_lstm`, `resource_anomaly:*`).
On the first 10 replayed minutes of May-2022 this cut escalations from 161 to 10.
Eventual verification deliberately uses the *unfiltered* signals: one detector
still firing after a fix means "not fixed".

Cluster-wide signals (the traffic-graph model scores a whole minute, not a host)
add confidence but never count as a vote on a host. Counting them as votes
turned every host the RandomForest flagged during an attack into an incident
(32 innocent hosts in 90 min of May-2022); see `docs/DETECTION_EVAL.md`.

### 3.4 Model artefacts (Repository)

`models/manifest.json` lists each artefact: name, file, framework, feature list,
training data, metrics, sha256. Detectors load through `ModelRepository`, which
verifies the hash — the agent never runs a model file it cannot vouch for.

### 3.5 Remedies (Command pattern)

```python
class Remedy(ABC):
    name; risk: Risk
    def describe(self, params) -> list[ResourceChange]   # what it will touch (for guards + blast radius)
    def snapshot(self, cluster, params) -> Snapshot
    def execute(self, cluster, params, dry_run: bool) -> ExecutionRecord
    def undo(self, cluster, record) -> None
```
The eight legacy remedies become commands that talk to `ClusterPort`
(Kubernetes API objects — **no `kubectl` subprocess, no `shell=True`**).
Hard-coded `frontend`/`database` selectors are replaced by params derived from
observed traffic. `RemedyCatalog` is the *only* place the planner can choose from.

### 3.6 Safety (Chain of Responsibility)

Plans pass through an ordered chain; the first `deny` stops it:
1. `KillSwitchGuard` — mode `suggest` ⇒ nothing executes.
2. `CatalogGuard` — remedy must exist in catalogue; params validated.
3. `ProtectedNamespaceGuard` — never touch `kube-system`, `kube-public`, the agent's own namespace.
4. `ActionBudgetGuard` — max N actions/hour, cooldown per subject (no flapping).
5. `BlastRadiusGuard` — replays recent *benign* flows through the proposed NetworkPolicy; deny if any legitimate flow would be cut.
6. `ContentGuard` — SIE guard model on the plan text (stops prompt-injection from logs).

`RiskPolicy` then routes: LOW ⇒ auto-execute, MEDIUM/HIGH ⇒ `ApprovalPort`.

### 3.7 Verification + rollback

`Verifier` implementations are composed (Composite):
`DetectorRescoreVerifier` (subject's anomaly score drops), `AttackReplayVerifier`,
`LegitTrafficVerifier`. Any failure ⇒ `remedy.undo(snapshot)` and the incident is
escalated to a human.

### 3.8 Ports and adapters (Hexagonal)

| Port | Real adapter | Test adapter |
|---|---|---|
| `ClusterPort` | kubernetes Python client | `InMemoryCluster` |
| `FlowSource`, `PodSource`, `MetricsSource` | goflow2/Kafka, k8s API, Prometheus | lists / CSV replay |
| `SiePort` (extract, classify, rerank, guard) | Superlinked SIE SDK | rule-based stub |
| `LlmPort` (plan) | frontier LLM | deterministic attack-type → remedy table |
| `ApprovalPort` | Slack / CLI | auto-approve / auto-deny |
| `AuditLog` | JSONL file (later Kafka topic) | in-memory list |

---

## 4. Design principles — where each one shows up

| Principle | Concretely |
|---|---|
| **S**RP | Detector only scores; Correlator only groups; Guard only allows/denies; Remedy only changes one kind of resource. |
| **O**CP | New detector/remedy/guard = new class registered in a registry; controller untouched. |
| **L**SP | Every `Detector` returns `list[Signal]`; every `Remedy` supports `undo`; fakes are drop-in for real adapters. |
| **I**SP | Small ports (`FlowSource` ≠ `ClusterPort`); SIE split into the four calls actually used. |
| **D**IP | Controller depends on ports; adapters are injected in `bootstrap.py`. |
| DRY | One feature pipeline per stream shared by training and inference (legacy code duplicated it 3×). One `metrics()` helper. |
| KISS | In-process pipeline, JSONL audit, stdlib dataclasses; no Kafka/n8n until throughput needs it. |
| YAGNI | No multi-cluster, no model server, no DQN policy, no Istio mTLS remedy in v1. |

---

## 5. Gaps found in the legacy code that this design closes

| Legacy issue | Fix in Kavach |
|---|---|
| `get_deployment_for_ip()` always returns `my-app` | `ClusterPort.resolve_ip()` via pod/service IP lookup |
| `IsolatePods` hard-codes `frontend → database:5432` | params from observed flows; blast-radius guard |
| `subprocess.run(..., shell=True)` with f-strings | Kubernetes API objects only |
| RBAC grants `delete` cluster-wide | Role with `get/list/watch/create/patch` on the few kinds remedies use |
| No verification / rollback | Verifier + snapshot/undo |
| Rule classifier: `merge()` resets the index, so labels land on the wrong rows; ICMP rule compares string `'icmp'` to int `1` | rewritten vectorised, tested |
| Model paths hard-coded to `C:\Users\ASUS\...` | `ModelRepository` + manifest relative to project |
| RF / IsolationForest / resource model never saved | training scripts write artefacts + manifest |
