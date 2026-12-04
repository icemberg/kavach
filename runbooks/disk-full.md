# Disk or ephemeral storage nearly full
Signs: a pod's ephemeral storage (emptyDir, logs, writable layer) is at 90 % or more of its limit, or is forecast to reach the limit soon; the kubelet will evict the pod when it passes the limit ("ephemeral local storage usage exceeds the total limit").
Cause: the workload needs more scratch space than its limit, or it writes without cleaning up.
Action: raise the ephemeral-storage limit by 1.5x (set_resource_limits, resource ephemeral-storage). If usage keeps growing after that, it is a leak: send it to a person.
Check: usage stays below 90 % of the new limit and is no longer growing.
