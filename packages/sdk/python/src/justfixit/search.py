"""
justfixit.search — Search for fix packages.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from .models import SearchResult

if TYPE_CHECKING:
    from .client import JustFixItClient


async def search(
    client: JustFixItClient,
    query: str,
    *,
    platform: Optional[str] = None,
    tier: Optional[str] = None,
    category: Optional[str] = None,
    min_score: Optional[float] = None,
    limit: Optional[int] = None,
    offset: Optional[int] = None,
) -> SearchResult:
    """Search for fix packages."""
    params: dict[str, object] = {"q": query}
    if platform is not None:
        params["platform"] = platform
    if tier is not None:
        params["tier"] = tier
    if category is not None:
        params["category"] = category
    if min_score is not None:
        params["min_score"] = min_score
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    data = await client._request("GET", "/api/v1/search", params=params)
    return SearchResult.model_validate(data)
