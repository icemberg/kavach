"""
Implements scaling of Kubernetes deployments to mitigate issues like DDoS attacks.
Uses the Kubernetes Python client for direct API interaction.
"""
from kubernetes import client
from .base import Remedy

class ScaleDeployment(Remedy):
    """
    Scales a Kubernetes deployment to a specified number of replicas.
    Useful for distributing load during DDoS attacks or resource exhaustion.
    """
    def __init__(self, deployment_name, namespace, replicas):
        """
        Initializes the ScaleDeployment remedy.

        Args:
            deployment_name (str): Name of the deployment to scale.
            namespace (str): Namespace where the deployment resides.
            replicas (int): Number of replicas to scale to.
        """
        self.deployment_name = deployment_name  # Store deployment name
        self.namespace = namespace  # Store namespace
        self.replicas = replicas  # Store target replicas
        self.apps_v1 = client.AppsV1Api()  # Initialize Kubernetes AppsV1 API client

    def execute(self):
        """
        Executes the scaling action by updating the deployment's replica count.

        Raises:
            Exception: If the Kubernetes API call fails.
        """
        try:
            # Patch the deployment scale to adjust replicas
            self.apps_v1.patch_namespaced_deployment_scale(
                name=self.deployment_name,
                namespace=self.namespace,
                body={"spec": {"replicas": self.replicas}}
            )
            print(f"Scaled {self.deployment_name} in {self.namespace} to {self.replicas} replicas")
        except Exception as e:
            print(f"Error scaling deployment {self.deployment_name}: {str(e)}")
            raise