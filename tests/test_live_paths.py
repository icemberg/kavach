"""Event-text extraction, runbook choice and unit conversion (no network, no credits)."""
from __future__ import annotations

from kavach.adapters.k8s_sources import cpu_cores, memory_mib
from kavach.adapters.local_ai import KeywordSie, RulePlanner
from kavach.bootstrap import Settings, load_runbooks
from kavach.correlation import Diagnoser
from kavach.domain.models import Domain, Incident, Signal, Subject, SubjectKind

POD = Subject(SubjectKind.POD, "cart-1", "shop")


class ScriptedSie(KeywordSie):
    def __init__(self, reason):
        self.reason, self.extract_calls = reason, []

    def decide(self, text, question, choices):
        self.extract_calls.append(text)
        want = {"OOMKilled": "out of memory", "Error": "application crashed"}.get(self.reason, self.reason)
        return {c: (0.9 if c == want else 0.01) for c in choices}

    def extract(self, text, fields):  # like the real API: only the requested fields
        return {f: {"exit code": "137"}.get(f) for f in fields}


def pod_incident(events):
    sig = Signal("pod_failure_lstm", Domain.POD_HEALTH, POD, 0.9, True, "PodFailureRisk",
                 {"restarts": 4, "status": "CrashLoopBackOff", "workload": "cart", "events": events})
    return Incident(POD, [sig])


def test_oomkilled_event_leads_to_raising_memory_not_restart_loop(cluster):
    sie = ScriptedSie("OOMKilled")
    inc = pod_incident(["container cart last terminated: reason OOMKilled, exit code 137"])
    d = Diagnoser(sie).diagnose(inc)
    assert d.facts["failure reason"] == "OOMKilled" and sie.extract_calls
    plan = RulePlanner(cluster).plan(inc, d, ["set_resource_limits", "rollout_restart"])
    assert [p.remedy for p in plan] == ["set_resource_limits"]
    assert plan[0].params["resource"] == "memory"


def test_other_crash_reasons_lead_to_one_restart(cluster):
    inc = pod_incident(["BackOff: Back-off restarting failed container cart"])
    d = Diagnoser(ScriptedSie("Error")).diagnose(inc)
    assert [p.remedy for p in RulePlanner(cluster).plan(inc, d, ["set_resource_limits", "rollout_restart"])] == ["rollout_restart"]


def test_no_event_text_means_no_extract_call():
    sie = ScriptedSie("OOMKilled")
    Diagnoser(sie).diagnose(pod_incident([]))
    assert sie.extract_calls == []


def test_runbooks_load_from_folder_and_rerank_picks_one():
    books = load_runbooks(Settings())
    assert {"port-scan", "memory-leak", "crashloop"} <= set(books)
    inc = Incident(Subject(SubjectKind.IP, "10.0.0.66"), [Signal("attack_type_rules", Domain.NETWORK,
                   Subject(SubjectKind.IP, "10.0.0.66"), 0.9, True, "PortScan", {"distinct_ports": 30})])
    assert Diagnoser(KeywordSie(), books).diagnose(inc).runbook == "port-scan"


def test_quantities_convert_to_training_units():
    assert cpu_cores("250m") == 0.25 and cpu_cores("1500000n") == 0.0015 and cpu_cores("2") == 2.0
    assert memory_mib("512Mi") == 512 and memory_mib("1Gi") == 1024 and memory_mib("2048Ki") == 2.0


def test_local_fallback_extracts_failure_reason_from_live_event_text():
    text = "container leaky terminated, failure reason OOMKilled, exit code 137"
    out = KeywordSie().extract(text, ["failure reason", "exit code"])
    assert out == {"failure reason": "OOMKilled", "exit code": "137"}


def test_extracted_failure_reason_steers_runbook_choice():
    books = load_runbooks(Settings())
    d = Diagnoser(ScriptedSie("OOMKilled"), books).diagnose(pod_incident(["failure reason OOMKilled"]))
    assert d.runbook == "memory-leak"


def test_pod_status_rule_fires_on_reported_crashloop_only():
    from kavach.detectors.base import PodBatch
    from kavach.detectors.workload import PodStatusRuleDetector
    from kavach.domain.models import PodSample

    def pod(name, status, restarts):
        return PodSample("shop", name, "n", status, restarts, 60, 1, 0.0, 0.0, 0.0, workload=name,
                         events=("failure reason OOMKilled",))

    sigs = PodStatusRuleDetector(None).detect(PodBatch([pod("leaky", "CrashLoopBackOff", 3), pod("ok", "Running", 9),
                                                        pod("young", "CrashLoopBackOff", 1)]))
    assert [(s.subject.name, s.label) for s in sigs] == [("leaky", "CrashLoopBackOff")]
    assert sigs[0].evidence["workload"] == "leaky" and sigs[0].evidence["events"]


def _cpu_incident(pod, workload):
    subj = Subject(SubjectKind.POD, pod, "shop")
    sigs = [Signal("resource_anomaly:cpu", Domain.RESOURCE, subj, 0.22, True, "cpu_anomaly", {"workload": workload}),
            Signal("resource_anomaly:memory", Domain.RESOURCE, subj, 0.1, False, "memory_anomaly", {"workload": workload}),
            Signal("pod_failure_lstm", Domain.POD_HEALTH, subj, 0.0, False, "PodFailureRisk", {"workload": workload})]
    return Incident(subj, sigs)


def test_cpu_confidence_ignores_quiet_models_of_other_kinds():
    assert _cpu_incident("frontend-1", "frontend").confidence == 0.5  # cpu+memory are peers; pod model is not


def test_cpu_spike_scales_servers_but_escalates_clients(cluster):
    planner = RulePlanner(cluster)
    server = _cpu_incident("frontend-1", "frontend")
    plan = planner.plan(server, Diagnoser(KeywordSie()).diagnose(server), ["scale_deployment"])
    assert [p.remedy for p in plan] == ["scale_deployment"]
    client = _cpu_incident("batch-1", "batch")  # no Service selects batch
    assert planner.plan(client, Diagnoser(KeywordSie()).diagnose(client), ["scale_deployment"]) == []
    assert "multiply the load" in planner.last_reason


def _pod(name, status, restarts=0, node="n", age=300):
    from kavach.domain.models import PodSample
    return PodSample("faults", name, node, status, restarts, age, 1, 0.0, 0.0, 0.0, workload=name)


def test_stuck_and_unschedulable_pods_are_detected():
    from kavach.detectors.base import PodBatch
    from kavach.detectors.workload import PodStatusRuleDetector

    sigs = PodStatusRuleDetector(None).detect(PodBatch([
        _pod("badimage", "ImagePullBackOff"), _pod("pending", "Pending", node=""),
        _pod("young-pending", "Pending", node="", age=10), _pod("creating", "Pending", node="n")]))
    assert sorted((s.subject.name, s.label) for s in sigs) == [("badimage", "ImagePullBackOff"), ("pending", "Unschedulable")]


def test_stuck_pods_escalate_instead_of_restart(cluster):
    subj = Subject(SubjectKind.POD, "badimage-1", "shop")
    inc = Incident(subj, [Signal("pod_status_rules", Domain.POD_HEALTH, subj, 0.5, True, "ImagePullBackOff",
                                 {"workload": "cart", "events": []})])
    planner = RulePlanner(cluster)
    assert planner.plan(inc, Diagnoser(KeywordSie()).diagnose(inc), ["rollout_restart", "set_resource_limits"]) == []
    assert "restart cannot help" in planner.last_reason


def test_reported_termination_reason_beats_a_model_guess():
    """Self-test regression: OOM text also contains 'Back-off restarting failed container'."""
    text = ["container oom terminated, failure reason OOMKilled, exit code 137",
            "BackOff: Back-off restarting failed container oom in pod oom-1_faults"]
    d = Diagnoser(ScriptedSie("Error")).diagnose(pod_incident(text))  # a model that would guess wrong
    assert d.facts["failure reason"] == "OOMKilled" and d.facts["failure reason source"] == "kubernetes"


def test_free_text_only_events_use_sie_decide():
    class Decider(KeywordSie):
        def decide(self, text, question, choices):
            return {c: (0.9 if c == "image cannot be pulled" else 0.01) for c in choices}

    d = Diagnoser(Decider()).diagnose(pod_incident(["Failed: Error: ImagePullBackOff"]))
    assert d.facts["failure reason"] == "ImagePullBackOff" and d.facts["failure reason source"] == "SIE decide"
