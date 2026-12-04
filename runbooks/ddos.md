# Denial of service against a service
Signs: many sources send a large volume of traffic to one destination port.
Cause: flood attack or a runaway client.
Action: scale the target deployment up (scale_deployment) and cap requests at the ingress (rate_limit_ingress).
Check: latency and error rate return to normal; the service keeps answering.
