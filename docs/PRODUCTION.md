# Running Kavach in production

Kavach runs on a laptop cluster with no setup beyond `./demo.sh`. This page is for a real cluster: many namespaces,
several replicas, shared state, your own observability stack, changes through Git, approvals in Slack, and single
sign-on. **Every feature here is off until its setting is on**, so the laptop behaviour does not change.

Install with the Helm chart (`charts/kavach`); the settings below go into `config:` in the chart values (they become
`config.json`), and secrets are referenced with `existingSecret`, never written into values.

## Architecture at scale

```mermaid
flowchart LR
  subgraph cluster [Each cluster]
    direction TB
    relay[Hubble Relay<br/>gRPC flow stream] --> agent
    prom[Prometheus<br/>CPU, memory, RSS] --> agent
    loki[Loki<br/>logs] --> agent
    api[API server<br/>list + watch] --> agent
    agent[Kavach shard 0..N-1<br/>one leader per shard<br/>Lease + fence] -->|dry run| api
  end
  agent -->|audit, memory, ledger| pg[(Postgres<br/>shared by all clusters)]
  agent -->|pull request| git[(Git repo)] --> argo[Argo CD / Flux] --> api
  agent -->|request| slack[Slack approvers] -->|approve / reject| agent
  agent -->|page| pd[PagerDuty]
  agent -->|/metrics, OTLP traces| obs[Prometheus + Grafana<br/>Tempo / Jaeger]
```

## Features and settings

| Need | Setting(s) | What happens | Tested how |
|---|---|---|---|
| Thousands of pods without listing them every tick | `watch_cache: true` | one list + watch stream per namespace (bookmarks, re-list on 410, backoff); the loop wakes early when a pod or event changes; stale data raises instead of acting on it | unit tests drive the real `kubernetes.watch.Watch` over a fake API stream; **3,000 KWOK pods: 0.07 s per read instead of 22.8 s** (`tools/load_test.py`) |
| Several replicas, no double fixes | `leader_election: true` (Helm: `leaderElection.enabled`) | a coordination.k8s.io Lease; standbys do nothing; **fence**: leadership is checked again right before every change, and a replica that lost the Lease records `fenced` and makes no change | fake Lease API: one leader of two, failover with no overlap (1 ms monitor), a partitioned leader stops before takeover, hung API call |
| Many namespaces | `KAVACH_SHARDS` (Helm: `sharding.shards`) | rendezvous hashing of namespaces to shards (a StatefulSet); adding a shard moves about 1/(N+1) of them | unit tests |
| Shared, durable state | `state_store: "postgres"` + `KAVACH_POSTGRES_DSN` | audit log (append-only: a trigger refuses UPDATE/DELETE), incident memory, autonomy ledger (row lock, no lost updates); TLS `verify-full` | a real Postgres 16 in Docker: concurrency, TLS, reconnect, odd characters |
| Several clusters | `cluster_name` | every audit record carries the cluster; one Postgres and one Grafana for all; one Kavach per cluster (one Helm release each) | unit test of the stamp |
| Flows at scale | `sources_flows: "hubble-relay"`, `hubble_relay_address` | a gRPC stream from Hubble Relay instead of `kubectl exec` into each Cilium agent; reconnect without double counting | in-process gRPC server; the same 15 flows give the same records as the `hubble observe` path |
| Metrics from your Prometheus | `sources_resources: "prometheus"`, `prometheus_url` | CPU, working set, RSS (and kube-state-metrics limits when present) instead of metrics-server; PromQL injection refused | fake Prometheus with real JSON |
| Logs from Loki | `sources_logs: "loki"`, `loki_url`, `loki_tenant` | LogQL instead of reading pod logs; same error patterns; windows that never overlap | fake Loki |
| Change through Git | `gitops_enabled: true`, `gitops_repo_path`, `gitops_folder`, `gitops_github_repo` (+ `GITHUB_TOKEN`) | a fix becomes a pull request (Kustomize patch + objects) instead of a cluster write; reads and the API server dry run still use the live cluster; the receipt says **PROPOSED AS A PULL REQUEST**; undo closes or reverts the PR | a bare git repo + a fake GitHub API; `kubectl kustomize` on the branch |
| Approvals where people are | `approval_backend: "slack"`, `slack_channel`, `slack_approvers` (+ `SLACK_BOT_TOKEN`); `pagerduty: true` (+ `PAGERDUTY_ROUTING_KEY`) | the request goes to a Slack channel; an allowed person approves with ✅ or rejects with ❌; timeout = reject; PagerDuty pages the on-call person; a paging failure never approves | fake Slack and PagerDuty servers |
| Single sign-on for the console | `kavach ui --oidc-issuer ... --oidc-client-id ... --oidc-redirect-uri ... --oidc-role group=role` (secret in `KAVACH_OIDC_CLIENT_SECRET`) | OIDC code flow with PKCE, state bound to the browser, ID token checked (signature, iss, aud, exp, nonce); IdP groups map to viewer / operator / approver / admin; default = deny | a fake IdP with real RS256/ES256 keys; the browser test (64 checks, axe-core) |
| Proofs with a signature | `proof_signing_key` (or `KAVACH_PROOF_KEY`); `kavach proof keygen` | every network fix's proof bundle is signed with Ed25519; check with `kavach proof <dir> --pubkey key.pub.pem`, or without Kavach: `openssl pkeyutl -verify -pubin -inkey key.pub.pem -rawin -in manifest.json -sigfile manifest.sig` | unit tests + OpenSSL 3 |
| Watch Kavach itself | `KAVACH_METRICS_PORT` (Helm: `metrics.enabled`), `OTEL_EXPORTER_OTLP_ENDPOINT` | Prometheus `/metrics` (ticks, incidents, guard blocks, approvals, fixes by outcome, investigations, SIE calls, guard health, leader) and OpenTelemetry traces (tick → detect → handle → execute); Grafana dashboard `deploy/grafana/kavach-dashboard.json` | unit tests; every dashboard query names a real metric |
| Signed images and an SBOM | push a `v*` tag | `.github/workflows/release.yml`: build, push to GHCR (and Docker Hub when its secrets exist), sign with Sigstore cosign (keyless), attach an SPDX SBOM as a signed attestation, refuse an image with a key inside | the workflow runs on GitHub |

## Grafana

Import `deploy/grafana/kavach-dashboard.json` into your Grafana and pick your Prometheus. For a laptop cluster,
`deploy/prometheus/prometheus.yaml` is a small Prometheus that scrapes Kavach and the kubelet's cAdvisor.

## What is not proven yet

- Leader election, the watch cache and the data sources are tested against faithful fakes (the real
  `kubernetes.watch.Watch`, a real gRPC server, real Postgres), not on a multi-node production cluster with real
  network partitions.
- GitOps, Slack, PagerDuty and OIDC follow the public APIs and are tested against local stand-ins, not against your
  accounts. With GitOps, the follow-up check starts only after the merge; today Kavach records the proposal and
  keeps watching, and a person sees the alarm stop in the audit log.
- A pod paused inside a tick (GC, a stopped VM) can act once after its Lease expired, until it checks the fence
  again; the stores do not check a fencing token.
- `LatencyRising` needs a kernel with `netem` (or `tbf`) to be shown live; the WSL2 kernel of the test machine has
  neither (only `fq_codel`), so it is unit-tested.
