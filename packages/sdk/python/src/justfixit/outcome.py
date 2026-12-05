"""
justfixit.outcome — Report the outcome of a fix execution.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from .models import OutcomeReport

if TYPE_CHECKING:
    from .client import JustFixItClient


async def report_outcome(
    client: JustFixItClient,
    fix_id: str,
    outcome: str,
    health_delta: float,
    *,
    execution_id: Optional[str] = None,
    problem_id: Optional[str] = None,
    execution_time_seconds: float = 0.0,
) -> OutcomeReport:
    """Report the outcome of a fix execution."""
    body = {
        "execution_id": execution_id or fix_id,
        "fix_id": fix_id,
        "problem_id": problem_id or fix_id,
        "outcome": outcome,
        "health_delta": health_delta,
        "execution_time_seconds": execution_time_seconds,
    }
    data = await client._request("POST", "/api/v1/outcome", body=body)
    return OutcomeReport.model_validate(data)
