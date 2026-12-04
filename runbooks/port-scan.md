# Port scan from a pod
Signs: one source connects to many distinct ports on one target within a minute.
Cause: a compromised or misconfigured pod probing services (reconnaissance).
Action: quarantine the source pod with a deny-all NetworkPolicy (isolate_pod). If the source is outside the cluster, block its IP at the target (block_source_ip).
Check: repeat the scan from the source; every connection must fail. Normal traffic of other pods must still work.
