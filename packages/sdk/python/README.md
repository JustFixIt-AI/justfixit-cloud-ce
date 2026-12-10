# `justfixit` (Python SDK)

Official Python SDK for the JustFixIt.AI Repair Intelligence API and self-hosted JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`).

> **Installation note:** `justfixit` is currently installed editable from source in this workspace (not yet published to PyPI). Requires **Python 3.9+**.

## Installing from Source

Upgrade `pip` first on older Python 3.9 toolchains so `pyproject.toml` editable installs succeed cleanly:

```bash
cd packages/sdk/python
python3 -m pip install --upgrade pip
pip install -e ".[dev]"
pytest
```

## Quick Start (Sync & Async)

`JustFixItClient` is the single client class for **both** async usage (`async with JustFixItClient(...) as client:` and `await client.<method>(...)`) and synchronous wrappers (`diagnose_sync`, `get_fix_sync`, `execute_fix_sync`, `search_sync`, `report_outcome_sync`).

`JustFixItClient` fails closed when no endpoint is configured: pass `base_url=...`, set `JUSTFIXIT_API_URL`, or explicitly opt in with `allow_hosted_default=True` (for `https://api.justfixit.ai`).

### Synchronous example

```python
import os
from justfixit import (
    DiskInfo,
    HardwareInfo,
    JustFixItClient,
    NetworkInfo,
    OsInfo,
    ServiceInfo,
    SystemState,
)

client = JustFixItClient(
    api_key=os.environ["CLOUD_CE_API_KEY"],
    base_url="http://127.0.0.1:8080",
)

# 1. Search the fix catalog
search_result = client.search_sync("dns", platform="windows", limit=10, offset=0)
for pkg in search_result.results:
    print(f"{pkg.package_id}@{pkg.version} — {pkg.name} ({pkg.tier}, risk: {pkg.risk_level})")

# 2. Diagnose system state
state = SystemState(
    os=OsInfo(platform="windows", version="11", arch="x64"),
    hardware=HardwareInfo(cpu="x86_64", ram_gb=16.0),
    software=[],
    services=[ServiceInfo(name="Dnscache", status="running")],
    processes=[],
    errors=[],
    network=NetworkInfo(connected=True, adapters=[]),
    disk=[DiskInfo(drive="C:", total_gb=512.0, free_gb=120.0, filesystem="NTFS")],
    symptoms=["dns resolution failing"],
)
diagnosis = client.diagnose_sync(state)
for problem in diagnosis.problems:
    print(f"{problem.id}: {problem.title} (confidence: {problem.confidence})")

# 3. Get fix recommendation and single-use confirmation token
fix = client.get_fix_sync(diagnosis.problems[0].id, agent_id="agent-001")
print(f"Recommended: {fix.recommended.package_id}@{fix.recommended.version} (risk_score={fix.risk_score})")

# 4. Request execution approval using the server-issued confirmation token
execution = client.execute_fix_sync(
    fix.recommended.package_id,
    fix.recommended.version,
    user_confirmed=True,
    agent_id="agent-001",
    confirmation_token=fix.confirmation_token,
)
print(f"Approved: {execution.approved}, execution_id={execution.execution_id}")

# 5. Report anonymized execution outcome
report = client.report_outcome_sync(
    fix.recommended.package_id,
    "success",
    15.0,
    execution_id=execution.execution_id,
    problem_id=diagnosis.problems[0].id,
    execution_time_seconds=3.0,
)
print(f"Outcome acknowledged: {report.acknowledged}")
```

### Asynchronous example

```python
import asyncio
import os
from justfixit import JustFixItClient


async def main() -> None:
    async with JustFixItClient(
        api_key=os.environ["CLOUD_CE_API_KEY"],
        base_url="http://127.0.0.1:8080",
    ) as client:
        search_result = await client.search("dns", limit=5)
        for pkg in search_result.results:
            print(pkg.package_id, pkg.version, pkg.name)


asyncio.run(main())
```

## Configuration (`JustFixItClient.__init__`)

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `api_key` | `str` | **Required** | Bearer API key sent as `Authorization: Bearer <api_key>`. Raises `AuthError` if empty. |
| `base_url` | `Optional[str]` | `None` (fails closed) | Explicit API origin (e.g. `http://127.0.0.1:8080`). Falls back to `JUSTFIXIT_API_URL` if omitted. Rejects non-HTTP(S) schemes, embedded credentials, query/fragment, and metadata/link-local/unspecified hosts. |
| `timeout` | `float` | `30.0` | Request timeout in seconds. |
| `max_retries` | `int` | `3` | Retry count with exponential backoff on HTTP 429, HTTP 5xx, timeouts, and `httpx.HTTPError`. |
| `log_requests` | `bool` | `False` | Log HTTP requests and response status codes via the `justfixit` logger. |
| `allow_hosted_default` | `bool` (keyword-only) | `False` | Explicit opt-in to target `https://api.justfixit.ai` when neither `base_url` nor `JUSTFIXIT_API_URL` is set. |

## API Reference (`JustFixItClient`)

| Async method | Sync wrapper | Endpoint | Return model |
| --- | --- | --- | --- |
| `await client.diagnose(system_state)` | `client.diagnose_sync(system_state)` | `POST /api/v1/diagnose` | `DiagnosisResult` |
| `await client.get_fix(problem_id, tier=None, *, platform=None, agent_id=None)` | `client.get_fix_sync(...)` | `GET /api/v1/fix/{problem_id}` | `FixRecommendation` |
| `await client.execute_fix(package_id, version, user_confirmed=False, *, agent_id=None, confirmation_token=None)` | `client.execute_fix_sync(...)` | `POST /api/v1/fix/execute` | `ExecutionResult` |
| `await client.search(query, *, platform=None, tier=None, category=None, min_score=None, limit=None, offset=None)` | `client.search_sync(...)` | `GET /api/v1/search` | `SearchResult` |
| `await client.report_outcome(fix_id, outcome, health_delta, *, execution_id=None, problem_id=None, execution_time_seconds=0.0)` | `client.report_outcome_sync(...)` | `POST /api/v1/outcome` | `OutcomeReport` |

## Error Handling

All SDK exceptions extend `JustFixItError` and are exported from both `justfixit` and `justfixit.exceptions`:

```python
import os
from justfixit import (
    AuthError,
    JustFixItClient,
    JustFixItError,
    NetworkError,
    RateLimitError,
    TimeoutError,
    ValidationError,
)

client = JustFixItClient(
    api_key=os.environ["CLOUD_CE_API_KEY"],
    base_url="http://127.0.0.1:8080",
)

try:
    client.search_sync("dns")
except AuthError:
    print("HTTP 401 or missing API key")
except ValidationError as exc:
    print(f"HTTP 400 or invalid config: {exc} (details={exc.details})")
except RateLimitError as exc:
    print(f"HTTP 429 — retry after {exc.retry_after_seconds}s")
except TimeoutError as exc:
    print(f"Timed out after {exc.timeout_seconds}s")
except NetworkError as exc:
    print(f"Network error or unexpected HTTP status: {exc}")
except JustFixItError as exc:
    print(f"SDK error: {exc}")
```

## Models & Type Aliases

Pydantic v2 models and literal type aliases live in `justfixit.models` (core models are also re-exported from `justfixit`):

```python
from justfixit import (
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
from justfixit.models import (
    ExecutionOutcome,
    PackageTier,
    ProblemCategory,
    TrustLevel,
)
```

## Logging

The SDK logs through Python's standard `logging` module under the `justfixit` logger when `log_requests=True`:

```python
import logging

logging.basicConfig(level=logging.INFO)
logging.getLogger("justfixit").setLevel(logging.INFO)
```

## Project Structure

```text
packages/sdk/python/
├── src/
│   └── justfixit/
│       ├── __init__.py       # Top-level exports (JustFixItClient, exceptions, models)
│       ├── client.py         # Async/sync JustFixItClient & httpx retry/timeout loop
│       ├── diagnose.py       # POST /api/v1/diagnose helper
│       ├── fix.py            # GET /api/v1/fix/{id} & POST /api/v1/fix/execute helpers
│       ├── search.py         # GET /api/v1/search helper
│       ├── outcome.py        # POST /api/v1/outcome helper
│       ├── models.py         # Pydantic v2 models & Literal type aliases
│       └── exceptions.py     # JustFixItError exception hierarchy
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   ├── test_client.py        # Client unit tests (pytest + respx)
│   └── test_readme_api.py    # README export & example parity tests
├── pyproject.toml
├── README.md
├── LICENSE
└── NOTICE
```

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 JustFixIt.AI LLC.
