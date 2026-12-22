"""
justfixit — Python SDK for justfixit.AI Repair Intelligence API.

Usage:
    from justfixit import JustFixItClient

    async with JustFixItClient(api_key="jfx_...") as client:
        result = await client.diagnose(system_state)
"""

from .client import JustFixItClient
from .exceptions import (
    AuthError,
    JustFixItError,
    NetworkError,
    RateLimitError,
    TimeoutError,
    ValidationError,
)
from .models import (
    DiagnosisResult,
    DiskInfo,
    ErrorEntry,
    ExecutionResult,
    FixRecommendation,
    HardwareInfo,
    InstalledSoftware,
    JfxPackage,
    NetworkAdapter,
    NetworkInfo,
    OsInfo,
    OutcomeReport,
    PackageSummary,
    Problem,
    ProcessInfo,
    SearchResult,
    ServiceInfo,
    SystemState,
)

__all__ = [
    "JustFixItClient",
    # Exceptions
    "JustFixItError",
    "AuthError",
    "ValidationError",
    "NetworkError",
    "RateLimitError",
    "TimeoutError",
    # Models
    "SystemState",
    "OsInfo",
    "HardwareInfo",
    "InstalledSoftware",
    "ServiceInfo",
    "ProcessInfo",
    "ErrorEntry",
    "NetworkAdapter",
    "NetworkInfo",
    "DiskInfo",
    "DiagnosisResult",
    "Problem",
    "JfxPackage",
    "FixRecommendation",
    "ExecutionResult",
    "OutcomeReport",
    "SearchResult",
    "PackageSummary",
]

__version__ = "0.2.0rc0"
