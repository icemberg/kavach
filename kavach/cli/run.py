"""Run commands: the live loop, the offline replay, model checks and calibration."""
from __future__ import annotations

import argparse
import collections

import pandas as pd
import json
import re
import subprocess
import logging
import os
import sys
import socket
import time
from pathlib import Path

from kavach.bootstrap import DATA, ROOT, Settings, build_approval_policy, build_controller, build_registry


def cmd_models(args) -> int:
    from kavach.detectors.repository import ModelRepository

    settings = Settings.load(args.config)
    reg = build_registry(settings)
    repo = ModelRepository(Path(settings.models_dir))
    print(f"loaded: {reg.names}")
    for name, why in reg.unavailable.items():
        print(f"UNAVAILABLE {name}: {why}")
    for name in repo.names():
        spec = repo.spec(name)
        evals = {k: v for k, v in spec.metrics.items() if isinstance(v, dict) and "f1" in v}
        hold = next((evals[k] for k in ("may2022_holdout", "holdout_15pct", "last_20pct") if k in evals), {})
        print(f"  {name:28s} thr={spec.threshold:<8.4g} f1={hold.get('f1')} auc={hold.get('roc_auc')}  ({spec.framework})")
    return 0 if not reg.unavailable else 1


def cmd_replay(args) -> int:
    from kavach.adapters.memory import JsonlAuditLog, StaticApproval
    from kavach.adapters.replay import CsvFlowReplay, CsvPodReplay, CsvResourceReplay
    from kavach.controller import Sources

    data = ROOT / "legacy" / "prototype" / "datasets"
    settings = Settings.load(args.config)
    settings.mode = args.mode
    end_at = None
    if args.start_at:
        end_at = str(pd.Timestamp(args.start_at) + pd.Timedelta(seconds=args.ticks * args.seconds_per_tick))
    flows = CsvFlowReplay(data / args.flows, seconds_per_tick=args.seconds_per_tick, limit_rows=args.rows or None,
                          start_at=args.start_at, end_at=end_at)
    pods = CsvPodReplay(data / "k8s_raw_dataset.csv")
    cluster = _twin_from_flows(flows.frame)
    for ns, pod in pods.frame[["namespace", "pod_name"]].drop_duplicates().itertuples(index=False):
        cluster.add_deployment(pod, ns, replicas=1)  # pod dataset has no owners: one workload per pod
    run_dir = ROOT / "runs" / time.strftime("%Y%m%d-%H%M%S")
    audit = JsonlAuditLog(run_dir / "audit.jsonl")
    sources = Sources(flows=flows, pods=pods,
                      resources=CsvResourceReplay(data / "kubernetes_resource_allocation_dataset.csv"))
    controller = build_controller(settings, cluster=cluster, sources=sources,
                                  approval=StaticApproval(args.approve), audit=audit)
    print(f"mode={settings.mode} detectors={controller.registry.names} unavailable={list(controller.registry.unavailable)}")
    totals = collections.Counter()
    for i in range(args.ticks):
        r = controller.tick()
        totals.update({k: len(v) for k, v in r.__dict__.items() if isinstance(v, list)})
        totals["signals"] += r.signals
        print(f"tick {i:3d}: signals={r.signals:5d} incidents={len(r.incidents):3d} executed={len(r.executed)} "
              f"blocked={len(r.blocked)} escalated={len(r.escalated)} verified={len(r.verified)} rolled_back={len(r.rolled_back)}")
    entries = list(audit.entries())
    stages = collections.Counter(e["stage"] for e in entries)
    replayed = flows.frame[flows.frame["_ts"] < flows.frame["_ts"].iloc[0] + pd.Timedelta(seconds=args.ticks * args.seconds_per_tick)]
    summary = {"totals": dict(totals), "audit_stages": dict(stages),
               "network_precision_vs_labels": _network_precision(entries, replayed, cluster),
               "audit_log": str(run_dir / "audit.jsonl")}
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


def cmd_live(args) -> int:
    """Run the loop against the live cluster (current kubectl context must be --context)."""
    import subprocess

    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.adapters.k8s_sources import (
        KubernetesEventSource, KubernetesLogSource, KubernetesNodeSource, KubernetesPodSource, KubernetesResourceSource,
        KubernetesServiceSource, KubernetesStorageSource,
    )
    from kavach.adapters.kubernetes import KubernetesCluster
    from kavach.adapters.memory import ConsoleApproval, JsonlAuditLog, StaticApproval
    from kavach.controller import Sources

    inside = bool(getattr(args, "in_cluster", False))
    # Liveness (deploy/kavach.yaml): the loop writes this file at each step. It is on the persistent volume, so
    # the file of the LAST container is removed first: found 2026-12-03, a slow start (red team 2 min, then an
    # investigation) was killed while the old file only looked like a heartbeat of this process.
    heartbeat = DATA / "heartbeat"
    heartbeat.unlink(missing_ok=True)

    def beat() -> None:
        heartbeat.parent.mkdir(parents=True, exist_ok=True)
        heartbeat.write_text(str(time.time()))

    if not inside:  # on a laptop: never act on the wrong cluster
        ctx = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True).stdout.strip()
        if ctx != args.context:
            print(f"refusing: current kubectl context is '{ctx}', expected '{args.context}'")
            return 2
    settings = Settings.load(args.config)
    settings.mode = args.mode
    if args.sie:
        settings.sie = args.sie
    if args.calibration:
        settings.site_calibration = args.calibration
    ns = [n for n in args.namespaces.split(",") if n]
    ic = {"in_cluster": inside}
    from kavach import telemetry
    from kavach.bootstrap import build_approval_port, build_audit, build_cluster

    telemetry.configure_from_env(metrics_port=getattr(args, "metrics_port", None))
    telemetry.build_info(mode=settings.mode)
    shard = None
    env = os.environ
    leader_election = settings.leader_election or env.get("KAVACH_LEADER_ELECTION", "").lower() == "true"  # Helm
    if leader_election or env.get("KAVACH_SHARDS"):
        from kavach.sharding import Shard

        shard = Shard.from_env()
        ns = shard.filter(ns)  # this shard's namespaces only
    identity = os.environ.get("POD_NAME") or socket.gethostname()

    exec_flows = HubbleFlowSource(ns, context=None if inside else args.context,  # in a pod: the ServiceAccount
                                  max_window_s=4 * args.interval)
    flows = exec_flows
    if settings.sources_flows == "hubble-relay":
        from kavach.adapters.hubble_relay import HubbleRelayFlowSource

        flows = HubbleRelayFlowSource(ns, settings.hubble_relay_address,
                                      packet_counters=exec_flows._packet_counters)  # packet_rate keeps its data
    resources = KubernetesResourceSource(ns, **ic)
    if settings.sources_resources == "prometheus":
        from kavach.adapters.prometheus import PrometheusResourceSource

        resources = PrometheusResourceSource(ns, settings.prometheus_url, in_cluster=inside,
                                             bearer_token_file=settings.prometheus_token_file or None)
    logs = KubernetesLogSource(ns, **ic)
    if settings.sources_logs == "loki":
        from kavach.adapters.loki import LokiLogSource

        logs = LokiLogSource(ns, settings.loki_url, tenant=settings.loki_tenant or None, use_kube_api=True,
                             in_cluster=inside)
    pods, events, cache = KubernetesPodSource(ns, **ic), KubernetesEventSource(ns, **ic), None
    if settings.watch_cache:
        from kavach.adapters.watch_cache import CachedEventSource, CachedPodSource, WatchCache

        cache = WatchCache(ns, in_cluster=inside).start()
        cache.wait_synced(60)
        pods, events = CachedPodSource(cache), CachedEventSource(cache)
    sources = Sources(flows=flows, pods=pods, resources=resources, nodes=KubernetesNodeSource(**ic),
                      storage=KubernetesStorageSource(ns, **ic), events=events,
                      services=KubernetesServiceSource(ns, **ic), logs=logs)
    if settings.inference_targets:  # AI inference servers (kavach/detectors/inference.py)
        from kavach.detectors.inference import InferenceMetricsSource

        sources.inference = InferenceMetricsSource(settings.inference_targets)
    if settings.tetragon:  # runtime sensor: Tetragon's process and file events (kavach/detectors/runtime.py)
        from kavach.detectors.runtime import TetragonSource

        sources.runtime = TetragonSource(context=None if inside else args.context, since=f"{int(args.interval * 2)}s")
    run_dir = DATA / ("live-" + time.strftime("%Y%m%d-%H%M%S"))
    audit = build_audit(settings, run_dir, writer=identity)
    approval = StaticApproval(False) if args.deny_all else (StaticApproval(True) if args.approve else ConsoleApproval())
    approval = build_approval_port(settings, approval)
    controller = build_controller(settings, cluster=build_cluster(settings, KubernetesCluster(in_cluster=inside)),
                                  sources=sources, approval=approval, audit=audit)
    elector = None
    if leader_election:
        from kavach.leader import KubernetesLeaseApi, LeaderElector

        def took_over() -> None:  # a standby that becomes leader reads the shared memory again
            refresh = getattr(controller.memory, "refresh", None)
            if refresh:
                refresh()

        # The Lease name and timings come from the Helm chart when it sets them (its RBAC allows only that name).
        elector = LeaderElector(
            env.get("KAVACH_LEASE_NAME") or shard.lease_name, env.get("KAVACH_LEASE_NAMESPACE") or env.get("POD_NAMESPACE", "kavach"),
            identity, KubernetesLeaseApi(in_cluster=inside),
            lease_duration_s=float(env.get("KAVACH_LEASE_DURATION_S", 15)),
            renew_deadline_s=float(env.get("KAVACH_LEASE_RENEW_DEADLINE_S", 10)),
            retry_period_s=float(env.get("KAVACH_LEASE_RETRY_PERIOD_S", 2)),
            on_started_leading=took_over).start()
        controller.can_act = elector.is_leader  # the fence: checked again right before every change
    sie = controller.diagnoser.sie
    if hasattr(sie, "warm_up"):
        t0 = time.time()
        sie.warm_up()  # cold models load now, not during an incident (cached: costs once)
        print(f"SIE warm-up {time.time() - t0:.0f}s: {sie.stats}")
    beat()  # started: the startup probe passes
    print(f"mode={settings.mode} sie={type(sie).__name__} detectors={controller.registry.names} "
          f"unavailable={list(controller.registry.unavailable)} audit={run_dir / 'audit.jsonl'}"
          + (f" shard={shard.index}/{shard.count} namespaces={ns}" if shard else ""))
    i, last_redteam = 0, 0.0
    try:
        while args.ticks <= 0 or i < args.ticks:  # --ticks 0: run until stopped (in the cluster)
            started = time.time()
            if elector is not None:
                leading = elector.is_leader()
                telemetry.leader(leading)
                if not leading:  # a standby: alive, but it neither ticks nor runs the red team
                    beat()
                    time.sleep(max(0.5, min(args.interval, 5.0)))
                    continue
            if settings.guard_health_gate and started - last_redteam >= settings.redteam_every_s:
                last_redteam = started
                with telemetry.span("kavach.redteam"):
                    _scheduled_redteam(settings, audit)
                beat()  # the red team can take minutes: it is progress, not a hang
            r = controller.tick()
            beat()
            i += 1
            if settings.guard_health_gate:
                from kavach.redteam import GuardHealth

                healthy = GuardHealth(DATA / "guard_health.json").status()[0]
                telemetry.guard_health(healthy)
                telemetry.autonomy(settings.approval_mode != "strict" and healthy)
            drift = controller.health.drifting()
            print(f"tick {i:3d}: signals={r.signals:4d} incidents={len(r.incidents)} executed={len(r.executed)} "
                  f"blocked={len(r.blocked)} escalated={len(r.escalated)} verified={len(r.verified)} "
                  f"rolled_back={len(r.rolled_back)} dropped_total={sum(getattr(flows, 'dropped', {}).values())}"
                  + (f" DRIFTING={drift}" if drift else ""), flush=True)
            wait = max(0.0, args.interval - (time.time() - started))
            if cache is not None:  # wake early when a pod or an event changes (at least 2 s apart)
                from kavach.adapters.watch_cache import wait_for_change

                wait_for_change(cache.on_change, wait, min_wait_s=2.0)
            else:
                time.sleep(wait)
    finally:
        if elector is not None:
            elector.stop(release=True)
        if cache is not None:
            cache.stop()
        if hasattr(flows, "close"):
            flows.close()
    if hasattr(sie, "stats"):
        print("SIE usage:", sie.stats)
        audit.record("sie_usage", {"adapter": type(sie).__name__, **sie.stats.__dict__})
    return 0


def _scheduled_redteam(settings, audit) -> None:
    import json as _json

    from kavach.redteam import GuardHealth, production_redteam

    base_path = ROOT / "models" / "redteam_baseline.json"
    baselines = _json.loads(base_path.read_text(encoding="utf-8")) if base_path.exists() else {}
    try:
        report = production_redteam(sie_mode=settings.sie, baselines=baselines).run()
    except Exception as e:  # noqa: BLE001 - a failed red-team run leaves the gate closed (no fresh proof)
        audit.record("guard_health", {"error": str(e)[:200]})
        return
    GuardHealth(DATA / "guard_health.json").save(report, hard_examples=DATA / "redteam_hard_examples.jsonl")
    audit.record("guard_health", {"passed": report.passed, "seed": report.seed,
                                  "channels": {k: f"{v.caught}/{v.total}" for k, v in report.channels.items()}})
    print(f"red team (seed {report.seed}): {'passed' if report.passed else 'FAILED: autonomy revoked'}", flush=True)


def cmd_calibrate(args) -> int:
    """Record known-normal live traffic and write per-site thresholds.
    Run ONLY while the cluster is known to be healthy and not under attack."""
    from kavach.adapters.hubble import HubbleFlowSource
    from kavach.adapters.k8s_sources import KubernetesPodSource, KubernetesResourceSource
    from kavach.detectors.base import FlowBatch, PodBatch, ResourceBatch
    from kavach.detectors.calibration import SiteCalibration

    settings = Settings.load(args.config)
    settings.site_calibration = ""  # raw scores, not previously calibrated ones
    ns = args.namespaces.split(",")
    reg = build_registry(settings)
    flows, pods, res = HubbleFlowSource(ns, context=args.context), KubernetesPodSource(ns), KubernetesResourceSource(ns)
    signals = []
    for i in range(args.ticks):
        started = time.time()
        tick = reg.run(FlowBatch(flows.poll())) + reg.run(PodBatch(pods.poll())) + reg.run(ResourceBatch(res.poll()))
        signals += tick
        print(f"baseline tick {i:3d}: {len(tick)} scores", flush=True)
        time.sleep(max(0.0, args.interval - (time.time() - started)))
    cal = SiteCalibration.from_baseline(signals)
    out = Path(args.out)
    cal.save(out)
    for det, t in sorted(cal.thresholds.items()):
        flag = "SATURATED (will not vote on this cluster)" if t.saturated else ""
        print(f"  {det:28s} normal max={t.baseline_max:<7} -> threshold {t.threshold:<7} n={t.samples} "
              f"(max from {t.max_subject}) {flag}")
    print("CHECK: every 'max from' subject above must have been healthy during the recording.")
    print(f"wrote {out}. Use it with a config that sets \"site_calibration\": \"{out.as_posix()}\"")
    return 0


def _network_precision(entries, replayed, cluster):
    """Ground truth from the dataset labels: a network subject is 'really bad' if
    it sent or received labelled-malicious traffic during the replay. Compares
    each single detector (as if it could raise incidents alone) with the
    agreement policy that actually opened incidents."""
    from kavach.detectors.features import FLOW_COLUMNS as C

    bad = replayed[replayed["label"].astype(str).str.lower() == "malicious"]
    bad_ips = set(bad[C["src_ip"]].astype(str)) | set(bad[C["dst_ip"]].astype(str))
    pod_ip = {f"pod:{p.namespace}/{p.name}": p.ip for p in cluster.pods()}

    def ip_of(key):
        return key[len("ip:/"):] if key.startswith("ip:") else pod_ip.get(key)

    def score(keys):
        ips = {ip_of(k) for k in keys} - {None}
        tp = len(ips & bad_ips)
        return {"flagged_subjects": len(ips), "true_positives": tp,
                "precision": round(tp / len(ips), 3) if ips else None,
                "recall_of_bad_ips": round(tp / len(bad_ips), 3) if bad_ips else None}

    per_detector = collections.defaultdict(set)
    for e in entries:
        if e["stage"] == "signals":
            for det, keys in e["anomalous_by_detector"].items():
                per_detector[det].update(k for k in keys if k.startswith(("ip:", "pod:replay/")))
    incidents = {e["subject"] for e in entries if e["stage"] == "incident" and e["subject"].startswith(("ip:", "pod:replay/"))}
    out = {f"single:{d}": score(k) for d, k in sorted(per_detector.items())}
    out["agreement_policy (actual incidents)"] = score(incidents)
    out["malicious_ips_in_replay"] = len(bad_ips)
    return out


def _twin_from_flows(df, n_pods: int = 12):
    """An in-memory stand-in cluster: the busiest destination IPs in the
    recording become pods, so IP->pod resolution and policies behave as live."""
    from kavach.adapters.memory import InMemoryCluster
    from kavach.detectors.features import FLOW_COLUMNS

    c = InMemoryCluster()
    top = df[FLOW_COLUMNS["dst_ip"]].value_counts().head(n_pods).index
    for i, ip in enumerate(top):
        name = f"svc{i}"
        c.add_pod(f"{name}-0", "replay", str(ip), {"app": name}, workload=name)
        c.add_deployment(name, "replay", replicas=2, containers=[
            {"name": name, "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}}])
    return c
