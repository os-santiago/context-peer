"""Exception types shared by the CLI and the MCP server."""


class CpeerError(Exception):
    """Base class for errors reported to the user without a traceback."""


class ValidationError(CpeerError):
    """A message, key or document failed validation."""


class SecretDetectedError(CpeerError):
    """The secret guard refused content that looks like a credential."""


class TurnLimitError(CpeerError):
    """A thread already holds the maximum number of messages."""


class ConflictError(CpeerError):
    """A revision check or append-only write failed."""


class NotFoundError(CpeerError):
    """The requested key, message or thread does not exist."""


class ConfigError(CpeerError):
    """The configuration is missing or invalid."""


class StateError(CpeerError):
    """The local state database is locked, unreadable or corrupt."""
