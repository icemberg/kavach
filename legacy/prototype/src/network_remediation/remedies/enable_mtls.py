"""
Implements mutual TLS (mTLS) for a service using Istio.
Mitigates overlay network vulnerabilities by encrypting pod-to-pod communication.
"""
import subprocess
from .base import Remedy

class EnableMTLS(Remedy):
    """
    Enables mutual TLS for a Kubernetes service to secure communication.
    Designed for overlay network vulnerability mitigation.
    """
    def __init__(self, service_name, namespace="default"):
        """
        Initializes the EnableMTLS remedy.

        Args:
            service_name (str): Name of the service to secure.
            namespace (str): Namespace of the service (default: 'default').
        """
        self.service_name = service_name  # Store service name
        self.namespace = namespace  # Store namespace

    def execute(self):
        """
        Executes the action by applying an Istio DestinationRule for mTLS.

        Raises:
            subprocess.CalledProcessError: If kubectl command fails.
            Exception: For other execution errors.
        """
        mtls_yaml = f"""
apiVersion: networking.istio.io/v1alpha3
kind: DestinationRule
metadata:
  name: {self.service_name}-mtls
  namespace: {self.namespace}
spec:
  host: {self.service_name}.{self.namespace}.svc.cluster.local
  trafficPolicy:
    tls:
      mode: MUTUAL
"""
        try:
            # Write mTLS configuration to a temporary YAML file
            with open("mtls.yaml", "w") as f:
                f.write(mtls_yaml)
            # Apply the configuration using kubectl
            subprocess.run(
                "kubectl apply -f mtls.yaml",
                shell=True,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            print(f"Enabled mTLS for {self.service_name} in {self.namespace}")
        except subprocess.CalledProcessError as e:
            print(f"Error enabling mTLS: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error in EnableMTLS execution: {str(e)}")
            raise