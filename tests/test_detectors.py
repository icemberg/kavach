"""Detector logic that needs no trained weights, and legacy-parity of features."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pandas as pd
import pytest

from kavach.detectors import features as F
from kavach.detectors.network import AttackTypeDetector
from kavach.detectors.base import FlowBatch, PodBatch

from conftest import flow

LEGACY = Path(__file__).resolve().parents[1] / "legacy" / "Guidewire_Hackathon"


def labels(signals):
    return sorted((s.label, s.subject.name) for s in signals)


def test_port_scan_detected():
    flows = [flow("10.0.0.66", "10.0.0.30", p) for p in range(20, 30)]
    assert labels(AttackTypeDetector(None).detect(FlowBatch(flows))) == [("PortScan", "10.0.0.66")]


def test_icmp_flood_detected_despite_string_protocol():
    """Legacy compared protocol 'icmp' to int 1 so this never fired."""
    flows = [flow(f"198.51.100.{i}", "10.0.0.10", 0, proto="icmp", nbytes=1000) for i in range(40)]
    assert ("ICMPFlood", "10.0.0.10") in labels(AttackTypeDetector(None).detect(FlowBatch(flows)))


def test_ddos_needs_many_sources_not_two():
    busy_service = [flow(f"198.51.100.{i}", "10.0.0.10", 443, nbytes=9000) for i in range(15)]  # normal max in Feb-2022
    assert AttackTypeDetector(None).detect(FlowBatch(busy_service)) == []
    many = [flow(f"198.51.100.{i}", "10.0.0.10", 443, nbytes=2000) for i in range(40)]
    assert ("DDoS", "10.0.0.10") in labels(AttackTypeDetector(None).detect(FlowBatch(many)))


def test_wrong_batch_type_rejected():
    with pytest.raises(TypeError):
        AttackTypeDetector(None).detect(PodBatch([]))


def _legacy_preprocessor():
    spec = importlib.util.spec_from_file_location("legacy_dp", LEGACY / "src" / "data_preprocessing.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.DataPreprocessor(file_path=None)


@pytest.mark.skipif(not (LEGACY / "datasets" / "elastic_february2022_data.csv").exists(), reason="legacy data not present")
def test_flow_features_match_legacy_pipeline_on_real_rows():
    raw = pd.read_csv(LEGACY / "datasets" / "elastic_february2022_data.csv", nrows=5000)
    pre = _legacy_preprocessor()
    old = pre.drop_duplicates(raw.copy())
    old = pre.create_missing_flags(old)
    old = pre.convert_timestamp(old)
    old = pre.set_timestamp_index(old)
    old, _ = pre.aggregate_sessions(old)
    old = pre.convert_ips(old)
    old = pre.fill_missing(old)
    old["protocol_numeric"] = old["_source_network_transport"].map({"tcp": 0, "udp": 1}).fillna(-1).astype(int)

    new = F.flow_features(raw)
    key = ["_source_flow_id", "_source_@timestamp", "_source_source_port"]
    a = old.sort_values(key).reset_index(drop=True)[list(F.FLOW_FEATURES)].astype(float)
    b = new.sort_values(key).reset_index(drop=True)[list(F.FLOW_FEATURES)].astype(float)
    pd.testing.assert_frame_equal(a, b, check_exact=False, rtol=1e-9)


def test_server_replies_are_not_a_port_scan():
    """A MySQL server answering many clients: source 3306 -> many temporary ports."""
    replies = [flow("10.0.0.30", "10.0.0.20", 50000 + i, sport=3306) for i in range(50)]
    ssh = [flow("10.0.0.30", "10.0.0.21", 1100 + i, sport=22) for i in range(50)]
    assert AttackTypeDetector(None).detect(FlowBatch(replies + ssh)) == []


def test_port_scan_threshold_is_ten_ports():
    nine = [flow("10.0.0.66", "10.0.0.30", p) for p in range(20, 29)]
    assert AttackTypeDetector(None).detect(FlowBatch(nine)) == []


# ----------------------------------------------- live flow data has no byte counts (Hubble)
def _hubble_flow(src, dst, dport, proto="tcp", packets=1.0, sport=40000):
    import dataclasses

    return dataclasses.replace(flow(src, dst, dport, proto=proto, nbytes=0.0, sport=sport), packets=packets)


def test_icmp_flood_from_one_source_is_found_by_packets_and_names_the_attacker():
    """Hubble gives packets, not bytes: the byte rule could never fire on the live cluster."""
    flows = [_hubble_flow("10.0.0.66", "10.0.0.30", 0, proto="icmp", packets=900.0)]
    out = AttackTypeDetector(None).detect(FlowBatch(flows))
    assert labels(out) == [("ICMPFlood", "10.0.0.66")]
    assert out[0].evidence["role"] == "attacker" and out[0].evidence["target"] == "10.0.0.30"


def test_icmp_flood_from_many_sources_names_the_victim():
    flows = [_hubble_flow(f"10.0.1.{i}", "10.0.0.30", 0, proto="icmp", packets=40.0) for i in range(20)]
    out = AttackTypeDetector(None).detect(FlowBatch(flows))
    assert labels(out) == [("ICMPFlood", "10.0.0.30")] and out[0].evidence["role"] == "victim"


def test_normal_pings_are_not_a_flood():
    flows = [_hubble_flow("10.0.0.20", "10.0.0.30", 0, proto="icmp", packets=15.0)]  # a health ping each second
    assert AttackTypeDetector(None).detect(FlowBatch(flows)) == []


def test_ddos_rule_counts_packets_when_bytes_are_missing():
    many = [_hubble_flow(f"198.51.100.{i}", "10.0.0.10", 443, packets=80.0, sport=40000 + i) for i in range(40)]
    out = AttackTypeDetector(None).detect(FlowBatch(many))
    assert ("DDoS", "10.0.0.10") in labels(out)
    assert [s for s in out if s.label == "DDoS"][0].evidence["role"] == "victim"


def test_packet_limits_follow_the_length_of_the_batch():
    """A batch after a pause holds more normal traffic: 20 pings a second for 60 s is not a flood, 900 in 15 s is."""
    pings = [_hubble_flow("10.0.0.20", "10.0.0.30", 0, proto="icmp", packets=1200.0)]  # 20/s over 60 s
    assert AttackTypeDetector(None).detect(FlowBatch(pings, window_s=60.0)) == []
    assert labels(AttackTypeDetector(None).detect(FlowBatch(pings, window_s=15.0))) == [("ICMPFlood", "10.0.0.20")]
    flood = [_hubble_flow("10.0.0.66", "10.0.0.30", 0, proto="icmp", packets=4000.0)]  # 66/s over 60 s
    assert labels(AttackTypeDetector(None).detect(FlowBatch(flood, window_s=60.0))) == [("ICMPFlood", "10.0.0.66")]
    # A short batch never lowers the limits (no new false alarms from a quick poll).
    assert AttackTypeDetector(None).detect(FlowBatch([_hubble_flow("10.0.0.20", "10.0.0.30", 0, proto="icmp",
                                                                   packets=100.0)], window_s=2.0)) == []
