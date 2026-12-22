"""
justfixit.fix — Get fix recommendations and execute fixes.

Security invariant:
    ``POST /api/v1/fix/execute`` is non-idempotent and is ALWAYS dispatched with
    ``max_retries=0`` and a non-reversible ``Idempotency-Key`` header
    (``SHA-256(confirmation_token)`` when supplied, else ``uuid4()``), matching
    MCP ``justfixit_execute_fix`` semantics.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import TYPE_CHECKING, Optional
from urllib.parse import quote

from .models import ExecutionResult, FixRecommendation

if TYPE_CHECKING:
    from .client import JustFixItClient


async def get_fix(
    client: JustFixItClient,
    problem_id: str,
    tier: Optional[str] = None,
    *,
    platform: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> FixRecommendation:
    """Get a fix recommendation for a diagnosed problem."""
    params: dict[str, str] = {}
    if tier is not None:
        params["tier"] = tier
    if platform is not None:
        params["platform"] = platform
    if agent_id is not None:
        params["agent_id"] = agent_id
    path = f"/api/v1/fix/{quote(problem_id, safe='')}"
    data = await client._request("GET", path, params=params or None)
    return FixRecommendation.model_validate(data)


async def execute_fix(
    client: JustFixItClient,
    package_id: str,
    version: str,
    user_confirmed: bool = False,
    *,
    agent_id: Optional[str] = None,
    confirmation_token: Optional[str] = None,
) -> ExecutionResult:
    """Request execution approval for a fix package (at-most-once, no auto-retries)."""
    body: dict[str, object] = {
        "package_id": package_id,
        "version": version,
        "user_confirmed": user_confirmed,
        # Matches server default when get_fix omits agent_id so confirmation tokens bind cleanly.
        "agent_id": agent_id or "unknown",
    }
    if confirmation_token is not None:
        body["confirmation_token"] = confirmation_token
    idempotency_key = (
        hashlib.sha256(confirmation_token.encode("utf-8")).hexdigest()
        if confirmation_token
        else str(uuid.uuid4())
    )
    data = await client._request(
        "POST",
        "/api/v1/fix/execute",
        body=body,
        max_retries=0,
        headers={"Idempotency-Key": idempotency_key},
    )
    return ExecutionResult.model_validate(data)
