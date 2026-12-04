# CPU spike or saturation
Signs: CPU usage above the pod's own recent baseline; throttling; slow responses.
Cause: load increase or a hot loop.
Action: add replicas (scale_deployment), bounded by max_replicas.
Check: CPU per pod returns to baseline.
