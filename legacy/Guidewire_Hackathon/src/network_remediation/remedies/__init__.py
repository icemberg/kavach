"""
Initializes the remedies package, making all remedy classes importable.
This enables modular use of remediation actions for Kubernetes network issues.
"""
from .scale_deployment import ScaleDeployment
from .block_ip_policy import BlockIPPolicy
from .apply_rate_limit import ApplyRateLimit
from .enable_mtls import EnableMTLS
from .default_deny_policy import DefaultDenyPolicy
from .restrict_dns_traffic import RestrictDNSTraffic
from .isolate_pods import IsolatePods
from .set_resource_limits import SetResourceLimits