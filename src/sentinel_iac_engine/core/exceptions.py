# Exceptions for Sentinel IaC Guardrail Engine

class SentinelError(Exception):
    """Base exception for Sentinel operations."""
    pass

class PolicyError(SentinelError):
    """Raised when policy/baseline syntax or structure rules fail."""
    pass

class CycleError(PolicyError):
    """Raised when circular baseline inheritance is detected."""
    pass

class SecretCycleError(PolicyError):
    """Raised when circular secret interpolations are detected."""
    pass

class DepthError(PolicyError):
    """Raised when secret interpolation depth limit is exceeded."""
    pass

class ResolutionError(PolicyError):
    """Raised when a baseline variable or resource path is unresolved."""
    pass

class InconsistentMROError(CycleError):
    """Raised when C3 baseline linearization order is inconsistent."""
    pass

class GraphError(SentinelError):
    """Raised when dependency graph compilation or security auditing fails."""
    pass
