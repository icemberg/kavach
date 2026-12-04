"""
Implements rate limiting on an Ingress resource to control traffic.
Used for mitigating DDoS and ICMP Flood attacks.
"""
import subprocess
from .base import Remedy

class ApplyRateLimit(Remedy):
    """
    Applies a rate limit to a Kubernetes Ingress resource.
    Helps reduce the impact of excessive traffic from attacks.
    """
    def __init__(self, ingress_name, namespace, rps):
        """
        Initializes the ApplyRateLimit remedy.

        Args:
            ingress_name (str): Name of the Ingress resource.
            namespace (str): Namespace of the Ingress.
            rps (int): Requests per second to allow.
        """
        self.ingress_name = ingress_name  # Store Ingress name
        self.namespace = namespace  # Store namespace
        self.rps = rps  # Store rate limit value

    def execute(self):
        """
        Executes the action by annotating the Ingress with a rate limit.

        Raises:
            subprocess.CalledProcessError: If kubectl command fails.
            Exception: For other execution errors.
        """
        annotation = f"nginx.ingress.kubernetes.io/limit-rps={self.rps}"
        cmd = f"kubectl annotate ingress {self.ingress_name} -n {self.namespace} {annotation} --overwrite"
        try:
            # Apply the rate limit annotation using kubectl
            subprocess.run(
                cmd,
                shell=True,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            print(f"Applied rate limit of {self.rps} rps to {self.ingress_name} in {self.namespace}")
        except subprocess.CalledProcessError as e:
            print(f"Error applying rate limit: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error in ApplyRateLimit execution: {str(e)}")
            raise