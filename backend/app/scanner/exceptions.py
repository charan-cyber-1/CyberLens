"""Scanner-level exceptions.

All of these are caught by the orchestrator so that one failing module
never aborts the whole scan; they exist mainly to give module code a
clear, typed way to signal "this failed" with a human-readable reason.
"""


class ScannerError(Exception):
    """Base class for all scanner-related errors."""


class InvalidTargetError(ScannerError):
    """Raised when a target URL fails validation."""


class ModuleTimeoutError(ScannerError):
    """Raised when a scanner module exceeds its allotted time budget."""


class ModuleExecutionError(ScannerError):
    """Raised when a scanner module fails for a reason other than timeout."""
