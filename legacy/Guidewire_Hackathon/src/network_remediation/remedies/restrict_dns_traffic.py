"""
Implements a network policy to restrict DNS traffic to trusted sources.
Used to mitigate DNS-based attacks like spoofing or amplification.
"""
import subprocess
from .base import Remedy

class RestrictDNSTraffic(Remedy):
    """
    Applies a Kubernetes NetworkPolicy to limit DNS traffic to trusted namespaces.
    Designed for DNS-based attack mitigation.
    """
    def __init__(self, namespace="kube-system"):
        """
        Initializes the RestrictDNSTraffic remedy.

        Args:
            namespace (str): Namespace where DNS pods reside (default: 'kube-system').
        """
        self.namespace = namespace  # Store namespace

    def execute(self):
        """
        Executes the action by applying a network policy for DNS traffic.

        Raises:
            subprocess.CalledProcessError: If kubectl command fails.
            Exception: For other execution errors.
        """
        policy_yaml = f"""
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: restrict-dns
  namespace: {self.namespace}
spec:
  podSelector:
    matchLabels:
      k8s-app: kube-dns
  policyTypes:
  - Ingress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {self.namespace}
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
"""
        try:
            # Write DNS restriction policy to a temporary YAML file
            with open("restrict_dns.yaml", "w") as f:
                f.write(policy_yaml)
            # Apply the policy using kubectl
            subprocess.run(
                "kubectl apply -f restrict_dns.yaml",
                shell=True,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            print(f"Applied DNS traffic restriction in {self.namespace}")
        except subprocess.CalledProcessError as e:
            print(f"Error applying DNS restriction policy: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error in RestrictDNSTraffic execution: {str(e)}")
            raise