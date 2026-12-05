"""The investigator's read tools show init containers (found by the 25-case benchmark, 2026-12-05)."""
from __future__ import annotations

from types import SimpleNamespace as N

from kavach.adapters.k8s_reader import LiveReader, _command, _init_containers


def _pod():
    init = N(name="wait-for-db", image="busybox:1.36", command=["sh", "-c"],
             args=["until nslookup orders-db; do echo waiting; sleep 2; done --password=hunter2"])
    status = N(name="wait-for-db", restart_count=0,
               state=N(running=N(started_at=None), waiting=None, terminated=None))
    return N(spec=N(init_containers=[init], containers=[]), status=N(init_container_statuses=[status]))


def test_init_containers_are_described_with_their_command_and_state():
    out = _init_containers(_pod())
    assert out == [{"name": "wait-for-db", "image": "busybox:1.36", "restarts": 0, "state": "running (has not finished)",
                    "command": "sh -c until nslookup orders-db; do echo waiting; sleep 2; done --password=***"}]


def test_values_that_look_like_secrets_are_masked_in_commands():
    c = N(command=["app"], args=["--db-password=s3cr3t", "TOKEN: abc", "--api_key=xyz", "--port=8080"])
    text = _command(c)
    assert "s3cr3t" not in text and "abc" not in text and "xyz" not in text and "--port=8080" in text


def test_logs_of_a_pod_that_waits_in_an_init_container_come_from_that_container():
    class Core:
        def read_namespaced_pod_log(self, pod, ns, container=None, **kw):
            if container is None:
                raise RuntimeError("container app is waiting to start: PodInitializing")
            return "waiting for orders-db\nwaiting for orders-db\n"

        def read_namespaced_pod(self, pod, ns):
            return _pod()

    reader = LiveReader.__new__(LiveReader)
    reader.core = Core()
    logs = reader.get_logs("kv-inv", "api-1")
    assert logs.startswith("[init container wait-for-db, running (has not finished)]") and "orders-db" in logs


def test_placement_shows_why_a_pod_cannot_be_scheduled():
    """Found by the 25-case benchmark: both models saw "didn't match Pod's node affinity/selector" but could not
    name the selector, because the read tools did not show it."""
    from kavach.adapters.k8s_reader import _placement

    term = N(match_expressions=[N(key="zone", operator="In", values=["eu-1"])])
    spec = N(node_selector={"disktype": "nvme"}, service_account_name="ci-runner", priority_class_name=None,
             tolerations=[N(key="gpu", operator="Exists", value=None, effect="NoSchedule"),
                          N(key="node.kubernetes.io/not-ready", operator="Exists", value=None, effect="NoExecute")],
             affinity=N(node_affinity=N(required_during_scheduling_ignored_during_execution=N(node_selector_terms=[term])),
                        pod_affinity=None, pod_anti_affinity=None))
    out = _placement(spec)
    assert out["node_selector"] == {"disktype": "nvme"} and out["service_account"] == "ci-runner"
    assert out["required_node_terms"] == [["zone In eu-1"]] and out["tolerations"] == ["gpu Exists NoSchedule"]


def test_app_containers_show_their_command_with_secrets_masked():
    """Found live (2026-12-06): without the command, the investigator said a busybox httpd "ran nothing"."""
    from kavach.adapters.k8s_reader import _container_spec

    c = N(name="httpd", image="busybox:1.36", command=["sh", "-c"], args=["httpd -f -p 8080 --token=abc"],
          resources=None, readiness_probe=None, liveness_probe=None, ports=[], env=[], env_from=[], volume_mounts=[],
          security_context=None)
    out = _container_spec(c)
    assert out["command"] == "sh -c httpd -f -p 8080 --token=***"
