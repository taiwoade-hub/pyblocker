"""PyBlocker exception hierarchy."""


class PyBlockerError(Exception):
    """Base class for all PyBlocker errors."""


class InvalidDomainError(PyBlockerError):
    """Raised when a domain fails normalization/validation."""


class RuleError(PyBlockerError):
    """Raised for invalid or conflicting rule definitions."""


class StorageError(PyBlockerError):
    """Raised on database failures."""


class UpstreamError(PyBlockerError):
    """Raised when no upstream resolver could answer a query."""


class AdminRequiredError(PyBlockerError):
    """Raised when an operation requires root/administrator privileges."""


class ServerError(PyBlockerError):
    """Raised when the DNS server cannot start or bind its listeners."""


class ConfigError(PyBlockerError):
    """Raised for invalid configuration."""
