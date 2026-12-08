"""
Implements a network policy to block traffic from a specific IP.
Used to mitigate port scanning by denying access from malicious sources.
"""
import subprocess
from .base import Remedy

class BlockIPPolicy(Remedy):
    """
    Applies a Kubernetes NetworkPolicy to block traffic from a specified source IP.
    Designed for mitigating port scanning attacks.
    """
    def __init__(self, src_ip, app_label, namespace="default"):
        """
        Initializes the BlockIPPolicy remedy.

        Args:
            src_ip (str): Source IP to block.
            app_label (str): Label of the application pods to protect (e.g., 'my-app').
            namespace (str): Namespace for the policy (default: 'default').
        """
        self.src_ip = src_ip  # Store source IP to block
        self.app_label = app_label  # Store app label for pod selection
        self.namespace = namespace  # Store namespace

    def execute(self):
        """
        Executes the action by creating and applying a network policy to block the IP.

        Raises:
            subprocess.CalledProcessError: If kubectl command fails.
            Exception: For other execution errors.
        """
        policy_name = f"block-{self.src_ip.replace('.', '-')}-policy"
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
  ingress:
  - from:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
        - {self.src_ip}/32
"""
        try:
            # Write network policy to a temporary YAML file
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
            print(f"Applied network policy to block {self.src_ip} for app {self.app_label}")
        except subprocess.CalledProcessError as e:
            print(f"Error applying network policy: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error in BlockIPPolicy execution: {str(e)}")
            raise