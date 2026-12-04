# Lateral movement inside the cluster
Signs: a pod starts talking to services it never contacted before; the traffic graph model flags the minute; anomaly models flag new destinations.
Cause: an attacker uses one compromised pod to reach other workloads (east-west traffic).
Action: quarantine the pod (isolate_pod). Keep evidence: do not delete the pod.
Check: the pod can no longer open connections; detectors stop flagging it.
