"""Deterministic parity tests verifying `packages/sdk/python/README.md`
matches the actual exported API of `justfixit` and that its documented
constructor and sync/async workflow execute cleanly against a deterministic
HTTP stub (`BUG-061` / `justfixit-cloud-ce#15`).
"""

from __future__ import annotations

import asyncio
import importlib
from pathlib import Path
import unittest
from unittest.mock import patch

import httpx

import justfixit
import justfixit.exceptions as jfx_exceptions
import justfixit.models as jfx_models
from justfixit import (
    DiskInfo,
    HardwareInfo,
    JustFixItClient,
    NetworkInfo,
    OsInfo,
    ServiceInfo,
    SystemState,
)

README_PATH = Path(__file__).resolve().parent.parent / "README.md"


def _make_stub_handler():
    calls: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(
            (request.method, str(request.url), request.headers.get("authorization"))
        )
        path = request.url.path
        if path == "/api/v1/search":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "package_id": "com.example.dns.flush",
                            "version": "1.0.0",
                            "name": "Flush DNS Resolver Cache",
                            "description": "Clears stale DNS entries",
                            "tier": "community",
                            "trust_level": "bronze",
                            "score": 80.0,
                            "success_rate": 1.0,
                            "execution_count": 1,
                            "platform": ["windows"],
                            "category": "network",
                            "risk_level": "low",
                        }
                    ],
                    "total": 1,
                    "page": 1,
                },
            )
        if path == "/api/v1/diagnose":
            return httpx.Response(
                200,
                json={
                    "problems": [
                        {
                            "id": "com.example.dns.flush",
                            "category": "network",
                            "title": "Flush DNS Resolver Cache",
                            "description": "DNS resolution failing",
                            "confidence": 0.85,
                            "severity": "medium",
                            "related_errors": ["dns resolution failing"],
                        }
                    ]
                },
            )
        if path == "/api/v1/fix/com.example.dns.flush":
            return httpx.Response(
                200,
                json={
                    "recommended": {
                        "jfx_version": "1.0",
                        "package_id": "com.example.dns.flush",
                        "version": "1.0.0",
                        "metadata": {
                            "name": "Flush DNS Resolver Cache",
                            "description": "Clears stale DNS entries",
                            "author": "justfixit-community",
                            "platform": ["windows"],
                            "category": "network",
                            "risk_level": "low",
                            "estimated_time_minutes": 1.0,
                            "requires_reboot": False,
                            "tags": ["dns"],
                        },
                        "signatures": {"content_hash": "sha384:placeholder"},
                        "diagnostics": {"detection_rules": [], "applies_when": "ANY"},
                        "prerequisites": [],
                        "execution": {"steps": []},
                        "rollback": {"steps": []},
                        "verification": {"success_criteria": []},
                    },
                    "alternatives": [],
                    "risk_score": 0.15,
                    "confirmation_token": "v2.stub.token",
                },
            )
        if path == "/api/v1/fix/execute":
            return httpx.Response(
                200,
                json={
                    "execution_id": "exec_stub01",
                    "approved": True,
                    "risk_score": 0.15,
                },
            )
        if path == "/api/v1/outcome":
            return httpx.Response(200, json={"acknowledged": True})
        return httpx.Response(404, json={"error": "Not found"})

    return calls, httpx.MockTransport(handler)


class TestPythonSdkReadmeApiParity(unittest.TestCase):
    def test_documented_exports_exist_and_phantom_apis_removed(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")

        for symbol in justfixit.__all__:
            self.assertTrue(
                hasattr(justfixit, symbol),
                f"justfixit must export {symbol}",
            )
            self.assertIn(
                symbol,
                readme,
                f"README should document exported symbol {symbol}",
            )

        for exc_name in (
            "JustFixItError",
            "AuthError",
            "ValidationError",
            "NetworkError",
            "RateLimitError",
            "TimeoutError",
        ):
            self.assertTrue(hasattr(jfx_exceptions, exc_name))

        for alias_name in (
            "ExecutionOutcome",
            "PackageTier",
            "ProblemCategory",
            "TrustLevel",
        ):
            self.assertTrue(hasattr(jfx_models, alias_name))
            self.assertIn(alias_name, readme)

        # Ensure nonexistent module is not importable or documented
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("justfixit.types")

        for forbidden in (
            "AsyncJustFixItClient",
            "AuthenticationError",
            "AuthorizationError",
            "NotFoundError",
            "ServerError",
            "justfixit.types",
            "source access is by invitation",
            "pip install justfixit",
        ):
            self.assertNotIn(
                forbidden,
                readme,
                f"README must not reference removed/nonexistent '{forbidden}'",
            )

    def test_documented_sync_and_async_workflow_executes_against_stub(self) -> None:
        calls, transport = _make_stub_handler()
        real_async_client = httpx.AsyncClient

        def patched_async_client(*args, **kwargs):
            kwargs["transport"] = transport
            return real_async_client(*args, **kwargs)

        state = SystemState(
            os=OsInfo(platform="windows", version="11", arch="x64"),
            hardware=HardwareInfo(cpu="x86_64", ram_gb=16.0),
            software=[],
            services=[ServiceInfo(name="Dnscache", status="running")],
            processes=[],
            errors=[],
            network=NetworkInfo(connected=True, adapters=[]),
            disk=[
                DiskInfo(
                    drive="C:",
                    total_gb=512.0,
                    free_gb=120.0,
                    filesystem="NTFS",
                )
            ],
            symptoms=["dns resolution failing"],
        )

        with patch("justfixit.client.httpx.AsyncClient", side_effect=patched_async_client):
            client = JustFixItClient(
                api_key="jfx_readme_stub_key_1234",
                base_url="http://127.0.0.1:8080",
                max_retries=0,
            )

            search_result = client.search_sync(
                "dns", platform="windows", limit=10, offset=0
            )
            self.assertEqual(search_result.total, 1)

            diagnosis = client.diagnose_sync(state)
            self.assertEqual(len(diagnosis.problems), 1)

            fix = client.get_fix_sync(diagnosis.problems[0].id, agent_id="agent-001")
            self.assertEqual(fix.confirmation_token, "v2.stub.token")

            execution = client.execute_fix_sync(
                fix.recommended.package_id,
                fix.recommended.version,
                user_confirmed=True,
                agent_id="agent-001",
                confirmation_token=fix.confirmation_token,
            )
            self.assertTrue(execution.approved)

            report = client.report_outcome_sync(
                fix.recommended.package_id,
                "success",
                15.0,
                execution_id=execution.execution_id,
                problem_id=diagnosis.problems[0].id,
                execution_time_seconds=3.0,
            )
            self.assertTrue(report.acknowledged)

            async def run_async_check() -> None:
                async with JustFixItClient(
                    api_key="jfx_readme_stub_key_1234",
                    base_url="http://127.0.0.1:8080",
                    max_retries=0,
                ) as async_client:
                    res = await async_client.search("dns", limit=5)
                    self.assertEqual(res.total, 1)

            asyncio.run(run_async_check())

        self.assertEqual(len(calls), 6)
        self.assertTrue(
            all(auth == "Bearer jfx_readme_stub_key_1234" for _, _, auth in calls)
        )


if __name__ == "__main__":
    unittest.main()
