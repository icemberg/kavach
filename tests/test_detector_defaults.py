"""Which detectors run by default (docs/DETECTION_EVAL.md sections 24-25)."""
from kavach.bootstrap import DETECTORS, OFF_BY_DEFAULT, Settings, build_registry


def test_the_legacy_network_models_exist_but_are_off_by_default():
    assert len(DETECTORS) == 18 and set(OFF_BY_DEFAULT) <= set(DETECTORS)
    on = Settings().detectors
    assert len(on) == 15 and not set(OFF_BY_DEFAULT) & set(on)
    assert "host_behaviour" in on and "service_contract" in on


def test_a_legacy_model_can_still_be_turned_on_in_the_settings():
    reg = build_registry(Settings(detectors=["flow_random_forest", "attack_type_rules"]))
    assert reg.get("flow_random_forest") is not None and reg.get("flow_ann") is None
