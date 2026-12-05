"""
justfixit.diagnose — Diagnose system state and return detected problems.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .models import DiagnosisResult, SystemState

if TYPE_CHECKING:
    from .client import JustFixItClient


async def diagnose(client: JustFixItClient, system_state: SystemState) -> DiagnosisResult:
    """Diagnose system state and return detected problems."""
    data = await client._request(
        "POST",
        "/api/v1/diagnose",
        body={"system_state": system_state.model_dump(exclude_none=True)},
    )
    return DiagnosisResult.model_validate(data)
