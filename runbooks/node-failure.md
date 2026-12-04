# Node not ready or under pressure
Signs: node condition Ready is False or Unknown for more than 30 seconds, or MemoryPressure, DiskPressure or PIDPressure is True.
Cause: the kubelet stopped, the node lost the network, or it ran out of memory, disk or process IDs.
Action: a person decides. Cordon the node, drain it to move pods elsewhere, then repair or replace it. On a single-node cluster there is nowhere to move pods.
Check: the node is Ready again and its pods are Running.
