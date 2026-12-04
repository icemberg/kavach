# Memory leak or out-of-memory kill (OOMKilled)
Signs: memory usage above the pod's own recent baseline; container terminated with reason OOMKilled, exit code 137; restarts increase.
Cause: the workload needs more memory than its limit, or leaks memory.
Action: raise the memory limit by 1.5x, maximum 2x (set_resource_limits). If restarts continue, restart the rollout and open a ticket for the owners.
Check: no new OOMKilled events; restarts stop increasing.
