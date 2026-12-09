"""Which detectors run by default (docs/DETECTION_EVAL.md sections 24-25)."""
from kavach.bootstrap import DETECTORS, OFF_BY_DEFAULT, Settings, build_registry


def test_the_legacy_network_models_exist_but_are_off_by_default():
    assert len(DETECTORS) == 20 and set(OFF_BY_DEFAULT) <= set(DETECTORS)
    on = Settings().detectors
    assert len(on) == 17 and not set(OFF_BY_DEFAULT) & set(on)
    assert "host_behaviour" in on and "service_contract" in on


def test_a_legacy_model_can_still_be_turned_on_in_the_settings():
    reg = build_registry(Settings(detectors=["flow_random_forest", "attack_type_rules"]))
    assert reg.get("flow_random_forest") is not None and reg.get("flow_ann") is None


def test_the_cpu_model_is_a_supporting_vote_and_the_cpu_forecast_can_open_an_incident():
    from kavach.correlation import Correlator
    from kavach.domain.models import Domain, Signal, Subject, SubjectKind

    c = Correlator(cluster=None)
    pod = Subject(SubjectKind.POD, "cpuhog-1", "shop")
    cpu = Signal("resource_anomaly:cpu", Domain.RESOURCE, pod, 0.9, True, "CPUAnomaly")
    forecast = Signal("exhaustion_forecast", Domain.RESOURCE, pod, 0.9, True, "CPULimitSoon")
    assert not c._actionable([cpu])           # alone: never an incident (it was noise 3 times out of 3 live)
    assert c._actionable([forecast])          # the forecast caught a live CPU hog first
    assert c._actionable([cpu, forecast])     # together: an incident, with more confidence
