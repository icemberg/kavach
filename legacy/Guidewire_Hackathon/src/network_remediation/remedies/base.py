"""
Base class for remediation actions in Kubernetes network issue handling.
Provides a common interface for all remedies.
"""

class Remedy:
    """Abstract base class for all remediation actions."""
    def execute(self):
        """
        Executes the remediation action.
        Must be implemented by subclasses.
        
        Raises:
            NotImplementedError: If not overridden by a subclass.
        """
        raise NotImplementedError("Subclasses must implement the execute method")