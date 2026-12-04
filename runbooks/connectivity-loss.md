# Connectivity loss: a dependency is unreachable (dependency unreachable, connections dropped)
Signs: a client's connections to a port that worked a few minutes ago are now dropped.
Cause: the backend is down or has no ready pods, or a NetworkPolicy blocks real traffic (often a new or edited policy).
Action: a person checks the backend's endpoints and the NetworkPolicies on both sides; use `kavach whatif` on any recent policy change.
Check: the client's traffic is forwarded again.
