"""Composition root: the only place that knows concrete classes.
Everything else depends on ports (Dependency Inversion)."""
from __future__ import annotations

import os

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from kavach.adapters.local_ai import KeywordSie, RulePlanner
from kavach.controller import Controller, FlowWindow, Mode, Sources
from kavach.correlation import Correlator, Diagnoser
from kavach.detectors.inference import InferenceHealthDetector
from kavach.detectors.runtime import RuntimeSensorDetector
from kavach.detectors.base import DetectorRegistry
from kavach.detectors.network import (
    AttackTypeDetector, FlowAnnDetector, FlowRandomForestDetector, TrafficGraphDetector,
)
from kavach.detectors.repository import ModelRepository
from kavach.detectors.connection import ConnectionHealthDetector
from kavach.detectors.packets import PacketRateDetector
from kavach.detectors.forecast import ExhaustionForecastDetector
from kavach.detectors.contract import ServiceContractDetector
from kavach.detectors.host_behaviour import HostBehaviourDetector
from kavach.detectors.service import EventStormDetector, LogErrorBurstDetector, ServiceEndpointsDetector
from kavach.detectors.infra import ConnectivityDetector, DiskForecastDetector, NodeConditionDetector
from kavach.detectors.workload import PodFailureDetector, PodStatusRuleDetector, ResourceAnomalyDetector
from kavach.domain.models import Risk
from kavach.incident_memory import IncidentMemory
from kavach.ports import ApprovalPort, AuditLog, ClusterPort, SiePort
from kavach.remedies.catalog import RemedyCatalog
from kavach.safety.autonomy import ApprovalPolicy, AutonomyLedger, EarnedAutonomyPolicy, PersonApprovesEverything
from kavach.safety.gitops_owner import GitOpsOwnerGuard
from kavach.safety.guards import (
    ActionBudgetGuard, ApiDryRunGuard, BlastRadiusGuard, ContentGuard, GuardChain, ProtectedNamespaceGuard,
)
from kavach.verification import RescoreTracker

ROOT = Path(__file__).resolve().parents[1]
# Writable place for the audit log, incident memory and autonomy ledger: KAVACH_DATA in the container
# (the image has a read-only root filesystem), runs/ on a laptop.
DATA = Path(os.environ.get("KAVACH_DATA") or (ROOT / "runs"))


@dataclass
class Settings:
    mode: str = "suggest"  # observe | suggest | enforce  (kill switch)
    models_dir: str = str(ROOT / "models")
    protected_namespaces: List[str] = field(default_factory=lambda: ["kube-system", "kube-public", "kube-node-lease", "kavach"])
    auto_approve_max_risk: str = "low"
    max_actions_per_hour: int = 10
    cooldown_seconds: float = 600
    min_confidence: float = 0.5
    verify_quiet_ticks: int = 2
    verify_deadline_ticks: int = 10  # >= 2 kubelet measurement cycles (volume stats ~1/min)
    flow_window_seconds: float = 600
    # Every detector except the three legacy network models (OFF_BY_DEFAULT); list them here to turn them on.
    detectors: List[str] = field(default_factory=lambda: [n for n in DETECTORS if n not in OFF_BY_DEFAULT])
    runbooks: Dict[str, str] = field(default_factory=dict)  # name -> text; empty = load runbooks_dir
    runbooks_dir: str = str(ROOT / "runbooks")
    sie: str = "local"  # "local" (offline stand-in) | "serverless" (Superlinked SIE, spends credits)
    sie_max_requests_per_hour: int = 120
    # Per-workload behaviour model: minutes of normal traffic it learns from before it scores (24 h = 1440 is
    # better in production; 60 keeps a demo short), and where it keeps what it learned ('' = learn again on restart).
    host_behaviour_warm_minutes: int = 60
    host_behaviour_state: str = ""
    site_calibration: str = ""  # path to a SiteCalibration JSON made by `kavach calibrate`
    # "strict": a person approves EVERY change (the default: nothing changes without a person).
    # "risk": LOW runs alone; "earned": MEDIUM remedies also earn automatic mode from verified fixes.
    # Model review of each plan (SIE GLiNER2.5-Decide): may only send a plan to a person, never change it.
    quarantine_grace_s: float = 30.0  # drops reported this long after a quarantine is lifted are still the fix
    plan_review: bool = False
    plan_review_min_confidence: float = 0.7
    approval_mode: str = "strict"
    earned_autonomy: bool = True  # used only when approval_mode == "earned"
    earn_after: int = 3
    autonomy_ledger: str = str(DATA / "autonomy.json")
    incident_memory: str = str(DATA / "incident_memory.jsonl")  # "" = keep in memory only
    # Proof-gated learning of new fixes from what people do (kavach/learning.py). A learned fix is HIGH risk:
    # a person approves every use. "" = keep in memory only; learn_fixes False = off.
    learn_fixes: bool = True
    # Runtime sensor: read Tetragon's events (it must be installed in kube-system); off by default.
    tetragon: bool = False
    # AI inference servers to watch: [{"namespace": "ai", "workload": "vllm", "url": "http://vllm.ai:8000/metrics"}]
    inference_targets: List[Dict[str, str]] = field(default_factory=list)
    # Temporary fixes as debt (kavach/fix_debt.py): reviewed after this many hours; 0 = off.
    # Proof in a copy (kavach/shadow.py): before approval, a pod-template patch is tried on a copy of the
    # Deployment in a temporary namespace, next to an unchanged copy. Off by default: it adds up to shadow_wait_s.
    shadow_proof: bool = False
    shadow_wait_s: float = 120.0
    fix_debt_review_hours: float = 24.0
    fix_debts: str = str(DATA / "fix_debts.json")
    learned_fixes: str = str(DATA / "learned_fixes.json")
    # LLM investigator for incidents the rule planner escalates or only guesses (kavach/investigator.py):
    # an open-weight model served by SIE; "" = off. It reads the cluster, never changes it.
    investigator_model: str = ""
    investigations_per_hour: int = 6
    investigator_max_steps: int = 8
    # Untrusted text (logs, event and termination messages) reaches the investigator's model only as typed fields
    # (kavach/safety/provenance.py): no channel for a prompt injection. Measured in docs/DETECTION_EVAL.md.
    investigator_structured: bool = True
    # Read-only source code per service (kavach/source_search.py) for faults only the code shows; {} = no source tools.
    source_roots: Dict[str, str] = field(default_factory=dict)
    # the source of the PREVIOUS release of each service (service -> folder), for the source_changes tool; a git
    # checkout in source_roots needs nothing here (its last commit is compared)
    previous_source_roots: Dict[str, str] = field(default_factory=dict)
    # Kill-switch (kavach/redteam.py): while the last red-team run failed or is older than a day, every
    # change needs a person, whatever approval_mode says. Off in code (tests), on in deploy/config.json.
    guard_health_gate: bool = False
    redteam_every_s: float = 6 * 3600

    # ---- production (docs/PRODUCTION.md). Every default keeps the single-agent laptop behaviour.
    cluster_name: str = ""  # stamped on every audit record: several clusters can share one Postgres and dashboard
    sources_flows: str = "hubble-exec"  # "hubble-exec" | "hubble-relay" (gRPC stream from Hubble Relay)
    sources_resources: str = "metrics-server"  # "metrics-server" | "prometheus"
    sources_logs: str = "kubernetes"  # "kubernetes" | "loki"
    hubble_relay_address: str = "hubble-relay.kube-system.svc:80"
    prometheus_url: str = ""
    prometheus_token_file: str = ""
    loki_url: str = ""
    loki_tenant: str = ""
    watch_cache: bool = False  # pods and events from list+watch; the loop wakes early when something changes
    leader_election: bool = False  # a Lease per shard (KAVACH_SHARDS / KAVACH_SHARD_INDEX): standbys do nothing
    state_store: str = "files"  # "files" | "postgres" (KAVACH_POSTGRES_DSN): audit log, incident memory, ledger
    gitops_enabled: bool = False  # a change becomes a pull request (Argo CD / Flux apply it after a merge)
    # Without gitops_enabled: a live fix to an object that Argo CD (self-heal) or Flux corrects is denied, because it
    # would not last (kavach/safety/gitops_owner.py). The namespace where Argo CD keeps its Applications:
    argocd_namespace: str = "argocd"
    # With a Git repository configured (gitops_repo_path, gitops_github_repo) but gitops_enabled off: a fix to an object
    # that Argo CD or Flux owns becomes a pull request, every other fix goes to the cluster (OwnerRoutingCluster).
    gitops_route_owned: bool = True
    gitops_repo_path: str = ""
    gitops_folder: str = ""
    gitops_github_repo: str = ""  # owner/name; token in GITHUB_TOKEN
    gitops_base_branch: str = "main"
    gitops_remote: str = "origin"
    gitops_github_api: str = "https://api.github.com"
    gitops_provider: str = "github"  # "gitlab": merge requests on gitops_gitlab_project (token in GITLAB_TOKEN)
    gitops_gitlab_project: str = ""
    gitops_gitlab_api: str = "https://gitlab.com/api/v4"
    gitops_kustomize_resources: List[str] = field(default_factory=list)
    approval_backend: str = "console"  # "console" (the CLI / web console) | "slack" (SLACK_BOT_TOKEN)
    slack_channel: str = ""
    slack_approvers: List[str] = field(default_factory=list)  # Slack user IDs allowed to approve
    slack_timeout_s: float = 900
    slack_poll_s: float = 5
    pagerduty: bool = False  # page the on-call person for each request (PAGERDUTY_ROUTING_KEY)
    proof_signing_key: str = ""  # Ed25519 private key PEM: proof bundles are signed (or KAVACH_PROOF_KEY)
    proof_signing_key_id: str = ""

    @classmethod
    def load(cls, path: Optional[Path]) -> "Settings":
        if path is None:
            return cls()
        return cls(**json.loads(Path(path).read_text(encoding="utf-8")))

    def dump(self) -> str:
        return json.dumps(asdict(self), indent=2)


DETECTORS = {
    "flow_ann": FlowAnnDetector,
    "flow_random_forest": FlowRandomForestDetector,
    # replaces flow_isolation_forest (per flow, needed bytes and durations Hubble does not report; never caught an
    # attacker): learns each workload's own normal traffic (docs/DETECTION_EVAL.md section 24)
    "host_behaviour": HostBehaviourDetector,
    "attack_type_rules": AttackTypeDetector,
    "traffic_gnn_lstm": TrafficGraphDetector,
    "pod_failure_lstm": PodFailureDetector,
    "pod_status_rules": PodStatusRuleDetector,
    "resource_anomaly": ResourceAnomalyDetector,
    "node_conditions": NodeConditionDetector,
    "disk_forecast": DiskForecastDetector,
    "connectivity_baseline": ConnectivityDetector,
    "service_contract": ServiceContractDetector,
    "tcp_handshake": ConnectionHealthDetector,
    "packet_rate": PacketRateDetector,
    "exhaustion_forecast": ExhaustionForecastDetector,
    "k8s_events": EventStormDetector,
    "service_endpoints": ServiceEndpointsDetector,
    "log_errors": LogErrorBurstDetector,
    "runtime_sensor": RuntimeSensorDetector,  # needs Tetragon (settings.tetragon); quiet without it
    "inference_health": InferenceHealthDetector,  # needs settings.inference_targets; quiet without them
}


# Off by default (docs/DETECTION_EVAL.md section 25): they cannot work on Hubble data and only add noise live.
# The flow ANN learned one network's IP addresses and ports; the flow RandomForest's only transferable signal was
# bytes and durations, which Hubble does not report; the traffic GNN+LSTM flags every minute and names no host.
# Retraining on Hubble's inputs gave 2-5 of 12 attackers (host_behaviour: 12/12). Kept for reproducibility.
OFF_BY_DEFAULT = ("flow_ann", "flow_random_forest", "traffic_gnn_lstm")


def build_registry(settings: Settings) -> DetectorRegistry:
    repo = ModelRepository(Path(settings.models_dir))
    reg = DetectorRegistry()
    for name in settings.detectors:
        reg.register(DETECTORS[name](repo))
    hb = reg.get("host_behaviour")
    if hb is not None:
        hb.warm_minutes = settings.host_behaviour_warm_minutes
        hb.state_path = Path(settings.host_behaviour_state) if settings.host_behaviour_state else None
    reg.load_all()
    if settings.site_calibration and Path(settings.site_calibration).exists():
        from kavach.detectors.calibration import SiteCalibration

        reg.calibration = SiteCalibration.load(Path(settings.site_calibration))
    return reg


def load_runbooks(settings: Settings) -> Dict[str, str]:
    if settings.runbooks:
        return dict(settings.runbooks)
    folder = Path(settings.runbooks_dir)
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(folder.glob("*.md"))} if folder.exists() else {}


def build_sie(settings: Settings) -> SiePort:
    if settings.sie == "serverless":
        from kavach.adapters.sie import SieServerless

        return SieServerless.from_env(KeywordSie(), max_requests_per_hour=settings.sie_max_requests_per_hour)
    return KeywordSie()


def build_approval_policy(settings: Settings) -> ApprovalPolicy:
    policy = _approval_policy(settings)
    if settings.guard_health_gate:
        from kavach.redteam import GuardHealth, GuardHealthGate

        return GuardHealthGate(policy, GuardHealth(DATA / "guard_health.json"))
    return policy


def _approval_policy(settings: Settings) -> ApprovalPolicy:
    auto_max = Risk(settings.auto_approve_max_risk)
    if settings.approval_mode == "strict":
        return PersonApprovesEverything(auto_max)
    if settings.approval_mode == "risk" or not settings.earned_autonomy:
        return ApprovalPolicy(auto_max)
    if settings.state_store == "postgres":
        from kavach.adapters.postgres import PostgresAutonomyLedger

        ledger = PostgresAutonomyLedger()
    else:
        ledger = AutonomyLedger(Path(settings.autonomy_ledger) if settings.autonomy_ledger else None)
    return EarnedAutonomyPolicy(ledger, auto_max, settings.earn_after)


class ClusterStampedAudit(AuditLog):
    """Adds the cluster name to every record, so several clusters can share one store."""

    def __init__(self, inner: AuditLog, cluster: str):
        self.inner, self.cluster = inner, cluster
        self.path = getattr(inner, "path", None)

    def record(self, stage: str, payload: Dict) -> None:
        self.inner.record(stage, {**payload, "cluster": self.cluster})

    def entries(self):
        return self.inner.entries()


def build_audit(settings: Settings, run_dir: Path, writer: str = "") -> AuditLog:
    """The audit log of a run: a JSONL file, or Postgres; with the cluster name and metrics on top."""
    from kavach.telemetry_audit import TelemetryAuditLog

    if settings.state_store == "postgres":
        from kavach.adapters.postgres import PostgresAuditLog

        audit: AuditLog = PostgresAuditLog(writer=writer)
    else:
        from kavach.adapters.memory import JsonlAuditLog

        audit = JsonlAuditLog(run_dir / "audit.jsonl")
    if settings.cluster_name:
        audit = ClusterStampedAudit(audit, settings.cluster_name)
    return TelemetryAuditLog(audit)


def _gitops_routing(settings: Settings) -> bool:
    host = settings.gitops_gitlab_project if settings.gitops_provider == "gitlab" else settings.gitops_github_repo
    return not settings.gitops_enabled and settings.gitops_route_owned and bool(settings.gitops_repo_path) and bool(host)


def build_cluster(settings: Settings, live: ClusterPort) -> ClusterPort:
    """GitOps: reads and dry runs go to the live cluster; a real change becomes a pull request (all changes with
    gitops_enabled; only changes to objects Argo CD or Flux owns with gitops_route_owned and a repository)."""
    if not settings.gitops_enabled and not _gitops_routing(settings):
        return live
    from kavach.adapters.gitops import GitOpsCluster, GitOpsConfig, OwnerRoutingCluster

    gitops = GitOpsCluster(live, GitOpsConfig(
        repo_path=settings.gitops_repo_path, folder=settings.gitops_folder, github_repo=settings.gitops_github_repo,
        base_branch=settings.gitops_base_branch, remote=settings.gitops_remote, github_api=settings.gitops_github_api,
        kustomize_resources=list(settings.gitops_kustomize_resources), provider=settings.gitops_provider,
        gitlab_project=settings.gitops_gitlab_project, gitlab_api=settings.gitops_gitlab_api))
    return gitops if settings.gitops_enabled else OwnerRoutingCluster(live, gitops)


def build_approval_port(settings: Settings, default: ApprovalPort) -> ApprovalPort:
    """Where a person approves: the console / CLI (default), or Slack; PagerDuty can page them as well."""
    approval = default
    if settings.approval_backend == "slack":
        from kavach.adapters.approvals import SlackApproval

        approval = SlackApproval(settings.slack_channel, settings.slack_approvers, timeout_s=settings.slack_timeout_s,
                                 poll_s=settings.slack_poll_s)
    if settings.pagerduty:
        from kavach.adapters.approvals import PagerDutyPaging

        approval = PagerDutyPaging(approval)
    return approval


def build_proof_signer(settings: Settings):
    from kavach.proof_signing import Signer, signer_from_env

    if settings.proof_signing_key:
        return Signer.from_file(settings.proof_signing_key, settings.proof_signing_key_id or None)
    return signer_from_env()


def build_injection_screen(settings: Settings, sie: SiePort):
    """Kavach's trained injection screen (models/injection_classifier.joblib). With SIE Serverless it
    uses bge-m3 embeddings; without SIE, its local n-gram half decides (its own validated threshold)."""
    from kavach.safety.injection import InjectionScreen

    embed = None
    if not isinstance(sie, KeywordSie):
        if hasattr(sie, "encode_many"):  # batched: up to 32 texts per request, each cached on its own
            embed = sie.encode_many
        else:
            embed = lambda texts: [sie.encode(t) for t in texts]  # noqa: E731 - cached per text by the adapter
    return InjectionScreen.load(Path(settings.models_dir), embed=embed)


def wire_registry(reg: DetectorRegistry, cluster: ClusterPort) -> DetectorRegistry:
    """Detectors that need the cluster: the service contract names workloads, not pod IPs."""
    contract = reg.get("service_contract")
    if contract is not None:
        from kavach.rootcause import workload_of_ip

        def resolve(ip: str):
            w = workload_of_ip(cluster, ip)
            return f"{w[0]}/{w[1]}" if w else None

        contract.resolve = resolve
    hb = reg.get("host_behaviour")
    if hb is not None:
        from kavach.rootcause import workload_of_ip

        def workload(ip: str):
            w = workload_of_ip(cluster, ip)
            return f"{w[0]}/{w[1]}" if w else None

        hb.resolve = workload
    return reg


def build_planner(settings: Settings, cluster: ClusterPort, sie: SiePort):
    planner = RulePlanner(cluster, settings.min_confidence)
    if settings.plan_review:
        from kavach.planning import RankedPlanner

        return RankedPlanner(planner, sie, settings.plan_review_min_confidence)
    return planner


def build_investigator(settings: "Settings", cluster: ClusterPort, screen):
    """Only on a real cluster with an LLM model configured; never in tests unless injected."""
    if not settings.investigator_model:
        return None
    try:
        from kavach.adapters.sie import api_key_from_env

        api_key_from_env()
    except Exception:  # noqa: BLE001 - no SIE key: run without the investigator, say so in the log
        print("LLM investigator off: SIE_API_KEY is not set")
        return None
    from kavach.adapters.kubernetes import KubernetesCluster

    if not isinstance(cluster, KubernetesCluster):
        return None
    from kavach.adapters.k8s_reader import LiveReader
    from kavach.adapters.sie_llm import SieChat
    from kavach.investigator import Investigator

    return Investigator(SieChat.from_env(settings.investigator_model),
                        LiveReader(getattr(cluster, "in_cluster", False), source_roots=settings.source_roots or None,
                                   previous_source_roots=settings.previous_source_roots or None),
                        screen=screen, max_steps=settings.investigator_max_steps,
                        structured=settings.investigator_structured)


def build_controller(settings: Settings, *, cluster: ClusterPort, sources: Sources, approval: ApprovalPort,
                     audit: AuditLog, sie: Optional[SiePort] = None,
                     registry: Optional[DetectorRegistry] = None, investigator=None) -> Controller:
    sie = sie or build_sie(settings)
    window = FlowWindow(settings.flow_window_seconds)
    budget = ActionBudgetGuard(settings.max_actions_per_hour, settings.cooldown_seconds)
    holder: Dict[str, Controller] = {}
    screen = build_injection_screen(settings, sie)  # one model, two uses: plan text and untrusted input
    guards = GuardChain([
        ProtectedNamespaceGuard(settings.protected_namespaces),
        budget,
        BlastRadiusGuard(cluster, lambda: window.benign(holder["c"].suspicious_ips)),
        ContentGuard(sie, local=KeywordSie() if not isinstance(sie, KeywordSie) else None,
                     injection=screen),
        # the guard stops live fixes that GitOps would undo; with a repository those fixes become pull requests
        *([] if settings.gitops_enabled or _gitops_routing(settings) else [GitOpsOwnerGuard(cluster, _argo_reader(settings, cluster))]),
        ApiDryRunGuard(cluster),  # last: it calls the API server
    ])
    controller = Controller(
        mode=Mode(settings.mode), sources=sources, registry=registry or wire_registry(build_registry(settings), cluster),
        cluster=cluster,
        correlator=Correlator(cluster), diagnoser=Diagnoser(sie, load_runbooks(settings), settings.min_confidence),
        planner=build_planner(settings, cluster, sie), catalog=RemedyCatalog.default(), guards=guards,
        budget=budget, risk=build_approval_policy(settings), approval=approval, audit=audit,
        flow_window=window, rescore=RescoreTracker(settings.verify_quiet_ticks, settings.verify_deadline_ticks),
        memory=_incident_memory(settings, sie),
        injection_screen=screen,
        investigator=investigator if investigator is not None else build_investigator(settings, cluster, screen),
        max_investigations_per_hour=settings.investigations_per_hour,
        learner=_learner(settings),
        debts=_debts(settings),
        shadow=_shadow(settings, cluster),
    )
    controller.quarantine_grace_s = settings.quarantine_grace_s
    _connect_reader(controller, settings)
    controller.proof_signer = build_proof_signer(settings)
    holder["c"] = controller
    return controller


def _connect_reader(controller: Controller, settings: Settings) -> None:
    """Give the live reader of the investigator its inputs from the detectors (no other reader needs them)."""
    from kavach.adapters.k8s_reader import LiveReader

    reader = getattr(controller.investigator, "reader", None)  # an investigator need not have a reader
    if not isinstance(reader, LiveReader):
        return
    contract, handshake = controller.registry.get("service_contract"), controller.registry.get("tcp_handshake")
    history = None
    if settings.prometheus_url:
        from kavach.metric_history import MetricHistory

        history = MetricHistory(settings.prometheus_url, bearer_token_file=settings.prometheus_token_file or None)
    reader.connect(dependencies=(lambda: contract.edges) if contract is not None else None,
                   latency=handshake.latency_now if handshake is not None else None,
                   pairs=handshake.pairs_now if handshake is not None else None, history=history)


def _argo_reader(settings: Settings, cluster):
    """Reads an Argo CD Application (its sync policy) on a live cluster; None in tests and demos."""
    if not hasattr(cluster, "in_cluster") or type(cluster).__name__ != "KubernetesCluster":
        return None

    def read(app: str):
        try:
            from kubernetes import client

            return client.CustomObjectsApi().get_namespaced_custom_object(
                "argoproj.io", "v1alpha1", settings.argocd_namespace, "applications", app)
        except Exception:  # noqa: BLE001 - not readable (no Argo CD, no right): the guard warns instead
            return None
    return read


def _shadow(settings: Settings, cluster):
    if not settings.shadow_proof:
        return None
    from kavach.shadow import ShadowProof

    return ShadowProof(context=getattr(cluster, "context", None), wait_s=settings.shadow_wait_s,
                       in_cluster=bool(getattr(cluster, "in_cluster", False)))


def _debts(settings: Settings):
    if not settings.fix_debt_review_hours:
        return None
    from kavach.fix_debt import FixDebt

    return FixDebt(Path(settings.fix_debts) if settings.fix_debts else None,
                   review_after_s=settings.fix_debt_review_hours * 3600)


def _learner(settings: Settings):
    if not settings.learn_fixes:
        return None
    from kavach.learning import FixLearner

    return FixLearner(Path(settings.learned_fixes) if settings.learned_fixes else None)


def _incident_memory(settings: Settings, sie: SiePort) -> IncidentMemory:
    if settings.state_store == "postgres":
        from kavach.adapters.postgres import PostgresMemoryStore

        return IncidentMemory(sie, store=PostgresMemoryStore())
    return IncidentMemory(sie, Path(settings.incident_memory) if settings.incident_memory else None)
