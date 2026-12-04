"""
Implements resource limits on Kubernetes pods to prevent overuse.
Used to mitigate resource exhaustion issues.
"""
from kubernetes import client
from .base import Remedy

class SetResourceLimits(Remedy):
    """
    Sets CPU and memory limits on a Kubernetes deployment's pods.
    Helps prevent resource exhaustion by capping usage.
    """
    def __init__(self, deployment_name, namespace, cpu_limit="500m", memory_limit="512Mi"):
        """
        Initializes the SetResourceLimits remedy.

        Args:
            deployment_name (str): Name of the deployment to limit.
            namespace (str): Namespace of the deployment.
            cpu_limit (str): CPU limit (e.g., '500m' for 0.5 cores).
            memory_limit (str): Memory limit (e.g., '512Mi').
        """
        self.deployment_name = deployment_name  # Store deployment name
        self.namespace = namespace  # Store namespace
        self.cpu_limit = cpu_limit  # Store CPU limit
        self.memory_limit = memory_limit  # Store memory limit
        self.apps_v1 = client.AppsV1Api()  # Initialize Kubernetes AppsV1 API client

    def execute(self):
        """
        Executes the action by updating the deployment's resource limits.

        Raises:
            Exception: If the Kubernetes API call fails.
        """
        try:
            # Fetch the current deployment
            deployment = self.apps_v1.read_namespaced_deployment(
                name=self.deployment_name,
                namespace=self.namespace
            )
            # Update container resource limits
            for container in deployment.spec.template.spec.containers:
                container.resources = {
                    "limits": {
                        "cpu": self.cpu_limit,
                        "memory": self.memory_limit
                    },
                    "requests": {
                        "cpu": "200m",
                        "memory": "256Mi"
                    }
                }
            # Patch the deployment with updated limits
            self.apps_v1.patch_namespaced_deployment(
                name=self.deployment_name,
                namespace=self.namespace,
                body=deployment
            )
            print(f"Set resource limits on {self.deployment_name} in {self.namespace}: CPU={self.cpu_limit}, Memory={self.memory_limit}")
        except Exception as e:
            print(f"Error setting resource limits on {self.deployment_name}: {str(e)}")
            raise