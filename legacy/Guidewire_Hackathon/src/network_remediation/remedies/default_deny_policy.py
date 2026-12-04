"""
Implements a default-deny network policy to block all unspecified traffic.
Used to correct network policy misconfigurations.
"""
import subprocess
from .base import Remedy

class DefaultDenyPolicy(Remedy):
    """
    Applies a default-deny Kubernetes NetworkPolicy to block all traffic unless allowed.
    Mitigates risks from misconfigured network policies.
    """
    def __init__(self, namespace="default"):
        """
        Initializes the DefaultDenyPolicy remedy.

        Args:
            namespace (str): Namespace for the policy (default: 'default').
        """
        self.namespace = namespace  # Store namespace

    def execute(self):
        """
        Executes the action by applying a default-deny network policy.

        Raises:
            subprocess.CalledProcessError: If kubectl command fails.
            Exception: For other execution errors.
        """
        policy_yaml = f"""
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: {self.namespace}
spec:
  podSelector: {{}}
  policyTypes:
  - Ingress
  - Egress
"""
        try:
            # Write default-deny policy to a temporary YAML file
            with open("default_deny.yaml", "w") as f:
                f.write(policy_yaml)
            # Apply the policy using kubectl
            subprocess.run(
                "kubectl apply -f default_deny.yaml",
                shell=True,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            print(f"Applied default-deny policy in {self.namespace}")
        except subprocess.CalledProcessError as e:
            print(f"Error applying default-deny policy: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error in DefaultDenyPolicy execution: {str(e)}")
            raise