# ICMP flood
Signs: large ICMP byte volume to one destination.
Cause: ping flood from inside or outside the cluster.
Action: quarantine the source pod if it is in the cluster (isolate_pod), else block the source IP (block_source_ip).
Check: ICMP volume to the target drops.
