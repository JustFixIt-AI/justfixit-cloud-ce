# justfixit-python

Official Python SDK for the justfixit.AI Repair Intelligence API.

## Installation

```bash
pip install justfixit
```

Requires Python 3.9 or later.

## Quick Start

```python
from justfixit import JustFixItClient

client = JustFixItClient(api_key="your-api-key")

# Diagnose system problems
problems = client.diagnose(system_state={
    "os": "windows-11",
    "os_version": "23H2",
    "error_codes": ["0x80070005"],
    "symptoms": ["Windows Update failing"],
    "event_log_entries": [
        {"source": "WindowsUpdateClient", "id": 20, "level": "error"}
    ]
})

for problem in problems:
    print(f"{problem.id}: {problem.title} (confidence: {problem.confidence})")

# Get fix for a problem
fix = client.get_fix(
    problem_id=problems[0].id,
    tier_preference="vendor_only"
)

print(f"Fix: {fix.package_name} (score: {fix.score}, risk: {fix.risk_level})")
print(f"Steps: {len(fix.steps)}")

# Execute a fix (for managed agents)
result = client.execute_fix(
    package_id=fix.package_id,
    version=fix.version,
    user_confirmed=True
)

print(f"Execution: {result.status}")  # "success", "failure", "rollback"

# Report outcome (for custom agent implementations)
client.report_outcome(
    fix_id=result.fix_id,
    outcome="success",
    health_delta={"score_before": 65, "score_after": 92}
)

# Search the repository
results = client.search("printer not working", platform="windows-11", min_score=70)

for pkg in results:
    print(f"{pkg.name} — score: {pkg.score}, tier: {pkg.trust_tier}")
```

## Async Usage

The SDK provides a fully async client for use in async applications:

```python
import asyncio
from justfixit import AsyncJustFixItClient

async def main():
    client = AsyncJustFixItClient(api_key="your-api-key")

    problems = await client.diagnose(system_state={
        "os": "windows-11",
        "error_codes": ["0x80070005"],
        "symptoms": ["Windows Update failing"]
    })

    # All methods are async
    fix = await client.get_fix(problem_id=problems[0].id)
    results = await client.search("printer not working")

    await client.close()  # Clean up HTTP connection pool

asyncio.run(main())
```

The async client can also be used as an async context manager:

```python
async with AsyncJustFixItClient(api_key="your-api-key") as client:
    problems = await client.diagnose(system_state={...})
```

## Configuration

```python
from justfixit import JustFixItClient

client = JustFixItClient(
    api_key="your-api-key",
    # Required unless JUSTFIXIT_API_URL is set or allow_hosted_default=True is passed
    base_url="http://127.0.0.1:8080",
    timeout=30.0,                              # Request timeout in seconds (default: 30)
    max_retries=3,                             # Max retries on transient failures (default: 3)
    log_requests=False,                        # Log HTTP requests (default: False)
)
```

## Error Handling

```python
from justfixit import JustFixItClient
from justfixit.exceptions import (
    AuthenticationError,
    AuthorizationError,
    NotFoundError,
    ValidationError,
    RateLimitError,
    ServerError,
    NetworkError,
    JustFixItError,     # Base class for all SDK errors
)

client = JustFixItClient(api_key="your-api-key")

try:
    problems = client.diagnose(system_state={"os": "windows-11"})
except AuthenticationError:
    print("Invalid API key")
except RateLimitError as e:
    print(f"Rate limited. Retry after {e.retry_after} seconds")
except ValidationError as e:
    print(f"Invalid request: {e.errors}")   # List of field-level errors
except NotFoundError:
    print("Resource not found")
except ServerError:
    print("Server error — try again later")
except NetworkError:
    print("Network error — check connection")
except JustFixItError as e:
    print(f"Unexpected SDK error: {e}")
```

## Type Safety

All request and response objects are fully typed using Pydantic models:

```python
from justfixit.models import (
    SystemState,
    Problem,
    FixPackage,
    ExecutionResult,
    SearchResult,
    HealthSnapshot,
)
from justfixit.types import (
    TierPreference,     # Literal["vendor_only", "community", "experimental"]
    Outcome,            # Literal["success", "failure", "partial", "rollback"]
    RiskLevel,          # Literal["low", "medium", "high", "critical"]
    TrustTier,          # Literal["quarantine", "bronze", "silver", "gold", "platinum"]
)
```

Pydantic models provide automatic validation, serialization, and IDE autocompletion.

## Logging

The SDK uses Python's standard `logging` module under the `justfixit` logger:

```python
import logging

# Enable debug logging to see HTTP requests and responses
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("justfixit")
logger.setLevel(logging.DEBUG)
```

Log levels:
- `DEBUG`: HTTP request/response details (headers, bodies), retry attempts
- `INFO`: Successful API calls with timing
- `WARNING`: Rate limit approaches, deprecated endpoint usage
- `ERROR`: Failed API calls, authentication errors

## Tech Stack

| Component | Library | Purpose |
|---|---|---|
| HTTP Client | [httpx](https://www.python-httpx.org/) | Async-first HTTP client with sync support |
| Type Validation | [pydantic](https://pydantic-docs.helpmanual.io/) v2 | Request/response model validation |
| Testing | [pytest](https://pytest.org/) + [pytest-asyncio](https://pytest-asyncio.readthedocs.io/) | Test framework |
| Mocking | [respx](https://lundberg.github.io/respx/) | HTTP request mocking for httpx |
| Packaging | [hatch](https://hatch.pypa.io/) | Modern Python project management |

## Project Structure

```
python/
├── src/
│   └── justfixit/
│       ├── __init__.py           # Package exports: JustFixItClient, AsyncJustFixItClient
│       ├── client.py             # Sync and async client implementations
│       ├── models.py             # Pydantic models for all API objects
│       ├── exceptions.py         # Custom exception hierarchy
│       ├── types.py              # Type aliases and literals
│       ├── _http.py              # HTTP transport layer (httpx wrapper)
│       └── _version.py           # Package version (single source of truth)
├── tests/
│   ├── conftest.py               # Shared fixtures (mock client, sample data)
│   ├── test_client.py            # Client method tests
│   ├── test_models.py            # Model validation tests
│   ├── test_exceptions.py        # Exception handling tests
│   ├── test_retry.py             # Retry and backoff tests
│   └── test_integration.py       # Integration tests (requires API key)
├── examples/
│   ├── basic_usage.py            # Simple diagnosis and fix workflow
│   ├── async_usage.py            # Async client example
│   ├── monitoring_integration.py # Integration with monitoring tools
│   └── custom_agent.py           # Building a custom repair agent
├── pyproject.toml                # Project metadata, dependencies, build config
├── README.md                     # This file
├── CHANGELOG.md                  # Version history
├── LICENSE                       # Apache License 2.0
└── NOTICE                        # Copyright and attribution notice
```

## Development

```bash
# The SDK is developed inside the justfixit monorepo (packages/sdk/python).
# Source access is by invitation until the open-core release.
cd packages/sdk/python

# Install development dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run tests with coverage
pytest --cov=justfixit --cov-report=html

# Type checking
mypy src/justfixit

# Linting
ruff check src/ tests/

# Format
ruff format src/ tests/

# Build package
hatch build

# Publish to PyPI
hatch publish
```

## Minimum Python Version Support

| Python Version | Status |
|---|---|
| 3.9 | Supported (minimum) |
| 3.10 | Supported |
| 3.11 | Supported |
| 3.12 | Supported |
| 3.13 | Supported |

Tested in CI against all supported versions.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 JustFixIt.AI LLC. The JustFixIt name and logo are not licensed; see the repository's TRADEMARKS.md.
