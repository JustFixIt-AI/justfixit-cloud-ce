"""
justfixit.client — Main SDK client class.

Provides typed methods for all justfixit.AI REST API endpoints
with automatic retry, exponential backoff, timeout, and logging.

Supports both async and sync usage patterns.
"""

from __future__ import annotations

import asyncio
import logging
import random
from typing import Any, Optional

import httpx

from .exceptions import (
    AuthError,
    NetworkError,
    RateLimitError,
    TimeoutError,
    ValidationError,
)
from .models import (
    DiagnosisResult,
    ExecutionResult,
    FixRecommendation,
    OutcomeReport,
    SearchResult,
    SystemState,
)

logger = logging.getLogger("justfixit")

DEFAULT_BASE_URL = "https://api.justfixit.ai"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
INITIAL_RETRY_DELAY = 0.5


class JustFixItClient:
    """
    justfixit.AI SDK client.

    Usage (async):
        async with JustFixItClient(api_key="jfx_...") as client:
            result = await client.diagnose(system_state)

    Usage (sync):
        client = JustFixItClient(api_key="jfx_...")
        result = client.diagnose_sync(system_state)
    """

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        log_requests: bool = False,
    ) -> None:
        if not api_key:
            raise AuthError("API key is required.")

        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._max_retries = max_retries
        self._log_requests = log_requests
        self._async_client: Optional[httpx.AsyncClient] = None

    # ── Async context manager ────────────────────────────────────

    async def __aenter__(self) -> JustFixItClient:
        self._async_client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            headers=self._default_headers(),
        )
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._async_client:
            await self._async_client.aclose()
            self._async_client = None

    # ── Headers ──────────────────────────────────────────────────

    def _default_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
            "User-Agent": "justfixit-python/0.1.0",
        }

    # ── Core request with retry / backoff ────────────────────────

    async def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict] = None,
        params: Optional[dict] = None,
    ) -> Any:
        """Make an HTTP request with retry and exponential backoff."""
        client = self._async_client or httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            headers=self._default_headers(),
        )
        own_client = self._async_client is None

        last_error: Exception | None = None

        try:
            for attempt in range(self._max_retries + 1):
                if attempt > 0:
                    delay = INITIAL_RETRY_DELAY * (2 ** (attempt - 1)) + random.random() * 0.1
                    await asyncio.sleep(delay)

                try:
                    if self._log_requests:
                        logger.info(
                            "[justfixit-sdk] %s %s%s (attempt %d)",
                            method,
                            self._base_url,
                            path,
                            attempt + 1,
                        )

                    response = await client.request(
                        method, path, json=body, params=params
                    )

                    if self._log_requests:
                        logger.info(
                            "[justfixit-sdk] Response: %d %s",
                            response.status_code,
                            response.reason_phrase,
                        )

                    # Non-retryable errors
                    if response.status_code == 401:
                        raise AuthError()

                    if response.status_code == 400:
                        try:
                            error_body = response.json()
                        except Exception:
                            error_body = {}
                        msg = (
                            error_body.get("error")
                            or error_body.get("message")
                            or "Validation failed"
                        )
                        raise ValidationError(msg, error_body)

                    # Retryable errors
                    if response.status_code == 429:
                        retry_after = response.headers.get("Retry-After", "1")
                        try:
                            retry_secs = float(retry_after)
                        except (TypeError, ValueError):
                            retry_secs = 1.0
                        last_error = RateLimitError(retry_secs)
                        continue

                    if response.status_code >= 500:
                        last_error = NetworkError(
                            f"Server error {response.status_code}: {response.text}"
                        )
                        continue

                    if not (200 <= response.status_code < 300):
                        raise NetworkError(
                            f"Unexpected response {response.status_code}: {response.text}"
                        )

                    return response.json()

                except (AuthError, ValidationError):
                    raise

                except httpx.TimeoutException as exc:
                    last_error = TimeoutError(self._timeout)
                    continue

                except httpx.HTTPError as exc:
                    last_error = NetworkError(str(exc), cause=exc)
                    continue

            # All retries exhausted
            if last_error is not None:
                raise last_error
            raise NetworkError("Request failed after all retries.")
        finally:
            if own_client:
                await client.aclose()

    # ── Async API methods ────────────────────────────────────────

    async def diagnose(self, system_state: SystemState) -> DiagnosisResult:
        """Diagnose system state and return detected problems."""
        from .diagnose import diagnose

        return await diagnose(self, system_state)

    async def get_fix(
        self,
        problem_id: str,
        tier: Optional[str] = None,
        *,
        platform: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> FixRecommendation:
        """Get a fix recommendation for a diagnosed problem."""
        from .fix import get_fix

        return await get_fix(
            self, problem_id, tier=tier, platform=platform, agent_id=agent_id
        )

    async def execute_fix(
        self,
        package_id: str,
        version: str,
        user_confirmed: bool = False,
        *,
        agent_id: Optional[str] = None,
        confirmation_token: Optional[str] = None,
    ) -> ExecutionResult:
        """Request execution approval for a fix package."""
        from .fix import execute_fix

        return await execute_fix(
            self,
            package_id,
            version,
            user_confirmed,
            agent_id=agent_id,
            confirmation_token=confirmation_token,
        )

    async def search(
        self,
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
        from .search import search

        return await search(
            self,
            query,
            platform=platform,
            tier=tier,
            category=category,
            min_score=min_score,
            limit=limit,
            offset=offset,
        )

    async def report_outcome(
        self,
        fix_id: str,
        outcome: str,
        health_delta: float,
        *,
        execution_id: Optional[str] = None,
        problem_id: Optional[str] = None,
        execution_time_seconds: float = 0.0,
    ) -> OutcomeReport:
        """Report the outcome of a fix execution."""
        from .outcome import report_outcome

        return await report_outcome(
            self,
            fix_id,
            outcome,
            health_delta,
            execution_id=execution_id,
            problem_id=problem_id,
            execution_time_seconds=execution_time_seconds,
        )

    # ── Sync wrappers ────────────────────────────────────────────

    def _run_sync(self, coro: Any) -> Any:
        """Run an async coroutine synchronously."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            # Already inside an event loop — create a new one in a thread
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(asyncio.run, coro).result()
        else:
            return asyncio.run(coro)

    def diagnose_sync(self, system_state: SystemState) -> DiagnosisResult:
        """Synchronous wrapper for diagnose()."""
        return self._run_sync(self.diagnose(system_state))

    def get_fix_sync(
        self,
        problem_id: str,
        tier: Optional[str] = None,
        *,
        platform: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> FixRecommendation:
        """Synchronous wrapper for get_fix()."""
        return self._run_sync(
            self.get_fix(
                problem_id, tier=tier, platform=platform, agent_id=agent_id
            )
        )

    def execute_fix_sync(
        self,
        package_id: str,
        version: str,
        user_confirmed: bool = False,
        *,
        agent_id: Optional[str] = None,
        confirmation_token: Optional[str] = None,
    ) -> ExecutionResult:
        """Synchronous wrapper for execute_fix()."""
        return self._run_sync(
            self.execute_fix(
                package_id,
                version,
                user_confirmed,
                agent_id=agent_id,
                confirmation_token=confirmation_token,
            )
        )

    def search_sync(
        self,
        query: str,
        *,
        platform: Optional[str] = None,
        tier: Optional[str] = None,
        category: Optional[str] = None,
        min_score: Optional[float] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> SearchResult:
        """Synchronous wrapper for search()."""
        return self._run_sync(
            self.search(
                query,
                platform=platform,
                tier=tier,
                category=category,
                min_score=min_score,
                limit=limit,
                offset=offset,
            )
        )

    def report_outcome_sync(
        self,
        fix_id: str,
        outcome: str,
        health_delta: float,
        *,
        execution_id: Optional[str] = None,
        problem_id: Optional[str] = None,
        execution_time_seconds: float = 0.0,
    ) -> OutcomeReport:
        """Synchronous wrapper for report_outcome()."""
        return self._run_sync(
            self.report_outcome(
                fix_id,
                outcome,
                health_delta,
                execution_id=execution_id,
                problem_id=problem_id,
                execution_time_seconds=execution_time_seconds,
            )
        )
