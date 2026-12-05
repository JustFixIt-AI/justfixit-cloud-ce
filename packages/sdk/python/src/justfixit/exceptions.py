"""
justfixit.exceptions — Custom exception types for the justfixit SDK.
"""

from __future__ import annotations

from typing import Optional


class JustFixItError(Exception):
    """Base exception for all justfixit SDK errors."""

    pass


class AuthError(JustFixItError):
    """Raised when authentication fails (HTTP 401)."""

    def __init__(self, message: str = "Authentication failed. Check your API key."):
        super().__init__(message)


class ValidationError(JustFixItError):
    """Raised when request validation fails (HTTP 400)."""

    def __init__(
        self,
        message: str = "Request validation failed.",
        details: Optional[dict] = None,
    ):
        super().__init__(message)
        self.details = details or {}


class NetworkError(JustFixItError):
    """Raised when a network-level failure occurs."""

    def __init__(self, message: str = "Network request failed.", cause: Optional[Exception] = None):
        super().__init__(message)
        self.__cause__ = cause


class RateLimitError(JustFixItError):
    """Raised when the API rate limit is exceeded (HTTP 429)."""

    def __init__(self, retry_after_seconds: float = 1.0):
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"Rate limit exceeded. Retry after {retry_after_seconds}s."
        )


class TimeoutError(JustFixItError):
    """Raised when a request exceeds the configured timeout."""

    def __init__(self, timeout_seconds: float):
        self.timeout_seconds = timeout_seconds
        super().__init__(f"Request timed out after {timeout_seconds}s.")
