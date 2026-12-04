# Pod crash loop
Signs: status CrashLoopBackOff, back-off restarting failed container, failing liveness probe, non-zero exit code.
Cause: bad configuration, failing dependency, or a bug after a rollout.
Action: restart the rollout once (rollout_restart). If it still crashes, escalate to a person; do not loop restarts.
Check: the pod reaches Ready and stays Ready.
