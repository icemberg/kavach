"""Wide views for the investigator (kavach/diagnostics.py): fixed rules find the problem in one call."""
from __future__ import annotations

from kavach import diagnostics as dg

PODS = [{"name": "checkout-7f9c-abcde", "labels": {"app": "checkout"}, "ready": True, "phase": "Running", "node": "w1",
         "containers": [{"name": "server", "ports": [{"containerPort": 5050, "protocol": "TCP"}]}]}]


def test_a_selector_that_matches_no_pod_is_named_with_the_labels_the_pods_have():
    out = dg.service_wiring([{"name": "checkout", "selector": {"application": "checkout"},
                              "ports": [{"port": 5050, "targetPort": 5050}], "ready_endpoints": 0}], PODS)
    assert "matches no pod" in out["problems"][0] and "app=checkout" in out["problems"][0]


def test_a_target_port_the_pods_do_not_declare_and_a_protocol_mismatch_are_found():
    out = dg.service_wiring([{"name": "checkout", "selector": {"app": "checkout"}, "ready_endpoints": 0,
                              "ports": [{"port": 5050, "targetPort": 8080}, {"port": 53, "targetPort": 5050, "protocol": "UDP"}]}],
                            PODS)
    text = " ".join(out["problems"])
    assert "targetPort 8080 is not a port the selected pods declare (they declare [5050])" in text
    assert "protocol UDP but the pods declare 5050/TCP" in text


def test_a_dead_node_service_and_a_stopped_control_plane_are_found():
    nodes = [{"name": "w1", "ready": "True", "conditions": {"Ready": "True"}},
             {"name": "w2", "ready": "Unknown", "ready_reason": "NodeStatusUnknown", "conditions": {"Ready": "Unknown"}}]
    out = dg.node_health(nodes, [{"name": "kube-scheduler-master", "node": "master", "phase": "Pending", "ready": False}],
                         [{"node": "w1", "service": "kube-proxy", "active": "inactive (dead)"}])
    text = " ".join(out["problems"])
    assert "node w1: kube-proxy on this node: inactive (dead)" in text and "Ready=Unknown (NodeStatusUnknown)" in text
    assert "control plane: no kube-scheduler pod is running" in text


def test_cpu_overload_failed_requests_and_retransmissions_are_found_against_the_usual():
    out = dg.resource_usage([{"pod": "redis", "cpu_m": 96, "cpu_base_m": 17, "throttled": 0.43, "throttled_base": 0.05},
                             {"pod": "shipping", "success_rate": 0.6, "success_base": 1.0},
                             {"pod": "worker-02", "tcp_retransmits": 0.22, "tcp_retransmits_base": 0.13},
                             {"pod": "quiet", "cpu_m": 10, "cpu_base_m": 9}])
    text = " ".join(out["problems"])
    assert "redis: CPU 96m, usually 17m" in text and "throttled 43%" in text
    assert "shipping: success rate 60%, usually 100%" in text and "worker-02: TCP retransmissions" in text
    assert "quiet" not in text


def test_error_summary_counts_errors_per_service_and_ignores_info_lines():
    out = dg.error_summary({"checkout-7f9c-abcde": "ERROR could not reach payment\nERROR could not reach payment\nok",
                            "web-1a2b3c4d5e-fghij": '{"severity":"info","message":"request failed? no, it is fine"}'})
    assert out["services_with_errors"][0]["service"] == "checkout" and out["services_with_errors"][0]["error_lines"] == 2
    assert out["services_without_errors"] == ["web"]
