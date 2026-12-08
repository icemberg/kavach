"""
Implements a network policy to isolate pods, preventing unauthorized communication.
Used to mitigate pod-to-pod lateral movement.
"""
import subprocess
from .base import Remedy

class IsolatePods(Remedy):
    """
    Applies a Kubernetes NetworkPolicy to isolate pods from unauthorized traffic.
    Designed to prevent pod-to-pod lateral movement.
    """
    def __init__(self, app_label, namespace="default"):
        """
        Initializes the IsolatePods remedy.

        Args:
            app_label (str): Label of the application pods to isolate (e.g., 'my-app').
            namespace (str): Namespace for the policy (default: 'default').
        """
        self.app_label = app_label  # Store app label
        self.namespace = namespace  # Store namespace

    def execute(self):
        """
        Executes the action by applying a pod isolation network policy.

        Raises:
            subprocess.CalledProcessError: If kubectl command fails.
            Exception: For other execution errors.
        """
        policy_name = f"isolate-{self.app_label}-pods"
        policy_yaml = f"""
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {policy_name}
  namespace: {self.namespace}
spec:
  podSelector:
    matchLabels:
      app: {self.app_label}
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - protocol: TCP
      port: 8080
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: database
    ports:
    - protocol: TCP
      port: 5432
"""
        try:
            # Write isolation policy to a temporary YAML file
            with open(f"{policy_name}.yaml", "w") as f:
                f.write(policy_yaml)
            # Apply the policy using kubectl
            subprocess.run(
                f"kubectl apply -f {policy_name}.yaml",
                shell=True,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            print(f"Applied pod isolation policy for app {self.app_label} in {self.namespace}")
        except subprocess.CalledProcessError as e:
            print(f"Error applying pod isolation policy: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error in IsolatePods execution: {str(e)}")
            raise