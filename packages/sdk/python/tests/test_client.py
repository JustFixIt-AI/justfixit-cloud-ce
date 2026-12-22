"""Tests for the justfixit SDK client."""

import hashlib
import re

import httpx
import pytest
import respx

from justfixit import (
    JustFixItClient,
    AuthError,
    ValidationError,
    NetworkError,
    RateLimitError,
    TimeoutError,
    SystemState,
)
from justfixit.models import DiagnosisResult


SAMPLE_DIAGNOSIS = {
    "problems": [
        {
            "id": "prob-001",
            "category": "performance",
            "title": "Slow startup",
            "description": "Multiple startup programs detected",
            "confidence": 0.85,
            "severity": "medium",
            "related_errors": [],
        }
    ],
    "health_score": 72,
    "timestamp": "2024-01-01T00:00:00Z",
}

SAMPLE_FIX_RECOMMENDATION = {
    "recommended": {
        "jfx_version": "1.0",
        "package_id": "pkg-001",
        "version": "1.0.0",
        "metadata": {
            "name": "Startup Optimizer",
            "description": "Optimizes startup programs",
            "author": "justfixit",
            "platform": ["windows-11"],
            "category": "performance",
            "risk_level": "low",
            "estimated_time_minutes": 5,
            "requires_reboot": False,
            "tags": ["startup", "performance"],
        },
        "signatures": {"content_hash": "abc123"},
        "diagnostics": {"detection_rules": ["rule1"], "applies_when": "ALL"},
        "prerequisites": [],
        "execution": {"pre_flight": [], "steps": [], "post_flight": []},
        "rollback": {"steps": []},
        "verification": {"success_criteria": ["check1"], "timeout_minutes": 5},
    },
    "alternatives": [],
    "risk_score": 0.2,
    "confirmation_token": "tok-123",
}

SAMPLE_EXECUTION_RESULT = {
    "execution_id": "exec_12345678",
    "approved": True,
    "risk_score": 0.2,
}

SAMPLE_SEARCH_RESULT = {
    "results": [
        {
            "package_id": "pkg-001",
            "version": "1.0.0",
            "name": "Office Repair",
            "description": "Repairs Office installations",
            "tier": "vendor",
            "trust_level": "gold",
            "score": 92,
            "success_rate": 0.95,
            "execution_count": 1500,
            "platform": ["windows-11"],
            "category": "software-repair",
            "risk_level": "low",
        }
    ],
    "total": 1,
    "page": 1,
}

SAMPLE_OUTCOME_REPORT = {
    "acknowledged": True,
}

BASE_URL = "https://api.test.justfixit.ai"


# ─── Constructor ────────────────────────────────────────────────


class TestConstructor:
    def test_raises_auth_error_if_api_key_missing(self):
        with pytest.raises(AuthError):
            JustFixItClient(api_key="", base_url=BASE_URL)

    def test_fails_closed_when_base_url_and_env_unset(self, monkeypatch):
        monkeypatch.delenv("JUSTFIXIT_API_URL", raising=False)
        with pytest.raises(ValidationError):
            JustFixItClient(api_key="jfx_test_key")

    def test_uses_explicit_base_url_verbatim(self, monkeypatch):
        monkeypatch.delenv("JUSTFIXIT_API_URL", raising=False)
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url="http://127.0.0.1:8080///",
        )
        assert client._api_key == "jfx_test_key"
        assert client._base_url == "http://127.0.0.1:8080"

    def test_uses_env_var_when_base_url_omitted(self, monkeypatch):
        monkeypatch.setenv("JUSTFIXIT_API_URL", "https://ce.internal.example/api/")
        client = JustFixItClient(api_key="jfx_test_key")
        assert client._base_url == "https://ce.internal.example/api"

    def test_allows_hosted_default_only_when_explicitly_opted_in(self, monkeypatch):
        monkeypatch.delenv("JUSTFIXIT_API_URL", raising=False)
        client = JustFixItClient(
            api_key="jfx_test_key",
            allow_hosted_default=True,
        )
        assert client._base_url == "https://api.justfixit.ai"

    def test_rejects_invalid_base_url_scheme(self, monkeypatch):
        monkeypatch.delenv("JUSTFIXIT_API_URL", raising=False)
        with pytest.raises(ValidationError):
            JustFixItClient(api_key="jfx_test_key", base_url="file:///etc/passwd")

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://user:pass@api.example.com",
            "https://user@api.example.com",
            "https://api.example.com/v1?foo=bar",
            "https://api.example.com/v1?",
            "https://api.example.com/v1#frag",
            "https://api.example.com/v1#",
            "http://:8080",
            "http://169.254.169.254",
            "http://169.254.10.20:8080",
            "http://metadata.google.internal",
            "http://metadata.goog",
            "http://metadata",
            "http://[fe80::1]:8080",
            "http://[febf::1]:8080",
            "http://[::ffff:169.254.169.254]",
            "http://[::ffff:a9fe:a9fe]",
            "http://0.0.0.0:8080",
            "http://[::]:8080",
        ],
    )
    def test_rejects_unsafe_base_urls(self, monkeypatch, bad_url):
        monkeypatch.delenv("JUSTFIXIT_API_URL", raising=False)
        with pytest.raises(ValidationError):
            JustFixItClient(api_key="jfx_test_key", base_url=bad_url)


# ─── Diagnose ───────────────────────────────────────────────────


class TestDiagnose:
    @pytest.mark.asyncio
    @respx.mock
    async def test_diagnose_returns_diagnosis_result(self, sample_system_state):
        route = respx.post(f"{BASE_URL}/api/v1/diagnose").mock(
            return_value=httpx.Response(200, json=SAMPLE_DIAGNOSIS)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = await client.diagnose(sample_system_state)
        assert isinstance(result, DiagnosisResult)
        assert result.health_score == 72
        assert len(result.problems) == 1
        assert result.problems[0].id == "prob-001"
        import json

        body = json.loads(route.calls[0].request.content)
        assert "system_state" in body


# ─── GetFix ─────────────────────────────────────────────────────


class TestGetFix:
    @pytest.mark.asyncio
    @respx.mock
    async def test_get_fix_returns_recommendation(self):
        route = respx.get(f"{BASE_URL}/api/v1/fix/prob-001").mock(
            return_value=httpx.Response(200, json=SAMPLE_FIX_RECOMMENDATION)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = await client.get_fix(
            "prob-001", tier="vendor", platform="windows", agent_id="agent-1"
        )
        assert result.recommended.package_id == "pkg-001"
        assert result.confirmation_token == "tok-123"
        request = route.calls[0].request
        assert request.url.params["tier"] == "vendor"
        assert request.url.params["platform"] == "windows"
        assert request.url.params["agent_id"] == "agent-1"

    @pytest.mark.asyncio
    @respx.mock
    async def test_get_fix_omits_tier_when_not_provided(self):
        route = respx.get(f"{BASE_URL}/api/v1/fix/prob-001").mock(
            return_value=httpx.Response(200, json=SAMPLE_FIX_RECOMMENDATION)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        await client.get_fix("prob-001")
        assert "tier" not in route.calls[0].request.url.params


# ─── ExecuteFix ─────────────────────────────────────────────────


class TestExecuteFix:
    @pytest.mark.asyncio
    @respx.mock
    async def test_execute_fix_returns_result_with_sha256_idempotency_key(self):
        route = respx.post(f"{BASE_URL}/api/v1/fix/execute").mock(
            return_value=httpx.Response(200, json=SAMPLE_EXECUTION_RESULT)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = await client.execute_fix(
            "pkg-001",
            "1.0.0",
            user_confirmed=True,
            agent_id="agent-1",
            confirmation_token="tok-123",
        )
        assert result.execution_id == "exec_12345678"
        assert result.approved is True
        import json

        req = route.calls[0].request
        expected_key = hashlib.sha256(b"tok-123").hexdigest()
        assert req.headers["Idempotency-Key"] == expected_key
        assert "tok-123" not in req.headers["Idempotency-Key"]

        body = json.loads(req.content)
        assert body["package_id"] == "pkg-001"
        assert body["version"] == "1.0.0"
        assert body["user_confirmed"] is True
        assert body["agent_id"] == "agent-1"
        assert body["confirmation_token"] == "tok-123"

    @pytest.mark.asyncio
    @respx.mock
    async def test_execute_fix_uuid_idempotency_key_fallback(self):
        route = respx.post(f"{BASE_URL}/api/v1/fix/execute").mock(
            return_value=httpx.Response(200, json=SAMPLE_EXECUTION_RESULT)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=3,
        )
        await client.execute_fix("pkg-001", "1.0.0", user_confirmed=True)
        key = route.calls[0].request.headers["Idempotency-Key"]
        assert re.match(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            key,
            re.IGNORECASE,
        )

    @pytest.mark.asyncio
    @respx.mock
    async def test_execute_fix_never_retries_on_500_or_429_even_with_max_retries(self):
        route_500 = respx.post(f"{BASE_URL}/api/v1/fix/execute").mock(
            return_value=httpx.Response(500, text="Internal Server Error")
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=3,
        )
        with pytest.raises(NetworkError):
            await client.execute_fix(
                "pkg-001",
                "1.0.0",
                user_confirmed=True,
                confirmation_token="tok-no-retry-500",
            )
        assert route_500.call_count == 1

        # Reset the shared route call counter before re-mocking the same URL.
        respx.reset()
        route_429 = respx.post(f"{BASE_URL}/api/v1/fix/execute").mock(
            return_value=httpx.Response(429, headers={"Retry-After": "1"})
        )
        with pytest.raises(RateLimitError):
            await client.execute_fix(
                "pkg-001",
                "1.0.0",
                user_confirmed=True,
                confirmation_token="tok-no-retry-429",
            )
        assert route_429.call_count == 1


# ─── Search ─────────────────────────────────────────────────────


class TestSearch:
    @pytest.mark.asyncio
    @respx.mock
    async def test_search_returns_results(self):
        route = respx.get(f"{BASE_URL}/api/v1/search").mock(
            return_value=httpx.Response(200, json=SAMPLE_SEARCH_RESULT)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = await client.search(
            "office repair", platform="windows-11", min_score=80
        )
        assert result.total == 1
        assert result.results[0].name == "Office Repair"
        params = route.calls[0].request.url.params
        assert params["q"] == "office repair"
        assert params["platform"] == "windows-11"
        assert params["min_score"] == "80"

    @pytest.mark.asyncio
    @respx.mock
    async def test_search_minimal_params(self):
        route = respx.get(f"{BASE_URL}/api/v1/search").mock(
            return_value=httpx.Response(200, json={"results": [], "total": 0, "page": 1})
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        await client.search("test")
        assert dict(route.calls[0].request.url.params) == {"q": "test"}


# ─── ReportOutcome ──────────────────────────────────────────────


class TestReportOutcome:
    @pytest.mark.asyncio
    @respx.mock
    async def test_report_outcome_returns_report(self):
        route = respx.post(f"{BASE_URL}/api/v1/outcome").mock(
            return_value=httpx.Response(200, json=SAMPLE_OUTCOME_REPORT)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = await client.report_outcome(
            "fix-001",
            "success",
            23,
            execution_id="exec-001",
            problem_id="prob-001",
            execution_time_seconds=12,
        )
        assert result.acknowledged is True
        import json

        body = json.loads(route.calls[0].request.content)
        assert body["execution_id"] == "exec-001"
        assert body["fix_id"] == "fix-001"
        assert body["problem_id"] == "prob-001"
        assert body["outcome"] == "success"
        assert body["health_delta"] == 23
        assert body["execution_time_seconds"] == 12


# ─── Error Handling ─────────────────────────────────────────────


class TestErrorHandling:
    @pytest.mark.asyncio
    @respx.mock
    async def test_auth_error_on_401(self, sample_system_state):
        respx.post(f"{BASE_URL}/api/v1/diagnose").mock(
            return_value=httpx.Response(401)
        )
        client = JustFixItClient(
            api_key="jfx_bad_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        with pytest.raises(AuthError):
            await client.diagnose(sample_system_state)

    @pytest.mark.asyncio
    @respx.mock
    async def test_validation_error_on_400(self, sample_system_state):
        respx.post(f"{BASE_URL}/api/v1/diagnose").mock(
            return_value=httpx.Response(
                400, json={"message": "Invalid system state"}
            )
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        with pytest.raises(ValidationError):
            await client.diagnose(sample_system_state)

    @pytest.mark.asyncio
    @respx.mock
    async def test_rate_limit_error_on_429(self, sample_system_state):
        respx.post(f"{BASE_URL}/api/v1/diagnose").mock(
            return_value=httpx.Response(
                429, headers={"Retry-After": "1"}
            )
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        with pytest.raises(RateLimitError):
            await client.diagnose(sample_system_state)

    @pytest.mark.asyncio
    @respx.mock
    async def test_network_error_on_500(self, sample_system_state):
        respx.post(f"{BASE_URL}/api/v1/diagnose").mock(
            return_value=httpx.Response(500, text="Internal Server Error")
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        with pytest.raises(NetworkError):
            await client.diagnose(sample_system_state)


# ─── Retry Logic ────────────────────────────────────────────────


class TestRetryLogic:
    @pytest.mark.asyncio
    @respx.mock
    async def test_retry_on_500_then_succeed(self, sample_system_state):
        route = respx.post(f"{BASE_URL}/api/v1/diagnose")
        route.side_effect = [
            httpx.Response(500, text="error"),
            httpx.Response(200, json=SAMPLE_DIAGNOSIS),
        ]
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=2,
        )
        result = await client.diagnose(sample_system_state)
        assert result.health_score == 72
        assert route.call_count == 2

    @pytest.mark.asyncio
    @respx.mock
    async def test_retry_on_429_then_succeed(self, sample_system_state):
        route = respx.post(f"{BASE_URL}/api/v1/diagnose")
        route.side_effect = [
            httpx.Response(429, headers={"Retry-After": "1"}),
            httpx.Response(200, json=SAMPLE_DIAGNOSIS),
        ]
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=2,
        )
        result = await client.diagnose(sample_system_state)
        assert result.health_score == 72
        assert route.call_count == 2


# ─── Sync Wrappers ──────────────────────────────────────────────


class TestSyncWrappers:
    @respx.mock
    def test_diagnose_sync(self, sample_system_state):
        respx.post(f"{BASE_URL}/api/v1/diagnose").mock(
            return_value=httpx.Response(200, json=SAMPLE_DIAGNOSIS)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = client.diagnose_sync(sample_system_state)
        assert isinstance(result, DiagnosisResult)
        assert result.health_score == 72

    @respx.mock
    def test_search_sync(self):
        respx.get(f"{BASE_URL}/api/v1/search").mock(
            return_value=httpx.Response(200, json=SAMPLE_SEARCH_RESULT)
        )
        client = JustFixItClient(
            api_key="jfx_test_key",
            base_url=BASE_URL,
            max_retries=0,
        )
        result = client.search_sync("office repair")
        assert result.total == 1
