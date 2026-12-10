# JustFixIt.AI SDK Libraries

Official Python and TypeScript/JavaScript SDK libraries for the JustFixIt.AI Repair Intelligence API and self-hosted JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`).

> **Packaging note:** Both SDKs are currently built and installed from source in this workspace (not yet published to npm or PyPI).

## SDK Packages

| Package | Language | Source Install / Build | Directory |
| --- | --- | --- | --- |
| `justfixit` | Python 3.9+ | `cd packages/sdk/python && python3 -m pip install --upgrade pip && pip install -e ".[dev]"` | [`python/`](python/README.md) |
| `@justfixit/sdk` | TypeScript / JavaScript (Node 22–26) | `pnpm install --frozen-lockfile && pnpm --filter @justfixit/sdk build` | [`javascript/`](javascript/README.md) |

## Core API Methods

Both SDKs implement the same `/api/v1/*` contract and fail closed unless an explicit `base_url`/`baseUrl`, `JUSTFIXIT_API_URL`, or explicit `allowHostedDefault: true` / `allow_hosted_default=True` is provided:

| JS/TS Method | Python Async / Sync Method | REST Endpoint | Description |
| --- | --- | --- | --- |
| `diagnose(systemState)` | `diagnose(system_state)` / `diagnose_sync(...)` | `POST /api/v1/diagnose` | Analyze a `SystemState` snapshot and return `DiagnosisResult` |
| `getFix(problemId, options)` | `get_fix(problem_id, ...)` / `get_fix_sync(...)` | `GET /api/v1/fix/{problemId}` | Retrieve `FixRecommendation` and single-use `confirmation_token` |
| `executeFix(packageId, version, userConfirmed, options)` | `execute_fix(...)` / `execute_fix_sync(...)` | `POST /api/v1/fix/execute` | Request execution approval using the confirmation token |
| `search(query, options)` | `search(query, ...)` / `search_sync(...)` | `GET /api/v1/search?q=...` | Search the fix catalog with platform, tier, category, and score filters |
| `reportOutcome(fixId, outcome, healthDelta, options)` | `report_outcome(...)` / `report_outcome_sync(...)` | `POST /api/v1/outcome` | Report an anonymized fix execution outcome |

## Authentication

All API calls require an API key sent in the `Authorization` header:

```text
Authorization: Bearer <api_key>
```

## Error Handling

Both SDKs export the same typed error hierarchy extending `JustFixItError`:

| Error / Exception | Trigger |
| --- | --- |
| `AuthError` | Missing API key or HTTP `401` |
| `ValidationError` | Invalid config/base URL or HTTP `400` |
| `RateLimitError` | HTTP `429` after retries exhausted (`retryAfterMs` / `retry_after_seconds`) |
| `TimeoutError` | Request timeout exceeded (`timeoutMs` / `timeout_seconds`) |
| `NetworkError` | Transport failure or HTTP `5xx` (and unexpected non-2xx in Python) |
| `JustFixItError` | Base class (and other non-retryable HTTP `4xx` responses in JS/TS) |

## Repository Structure

```text
packages/sdk/
├── python/
│   ├── src/justfixit/
│   │   ├── __init__.py
│   │   ├── client.py
│   │   ├── diagnose.py
│   │   ├── fix.py
│   │   ├── search.py
│   │   ├── outcome.py
│   │   ├── models.py
│   │   └── exceptions.py
│   ├── tests/
│   ├── pyproject.toml
│   └── README.md
├── javascript/
│   ├── src/
│   │   ├── index.ts
│   │   ├── client.ts
│   │   ├── diagnose.ts
│   │   ├── fix.ts
│   │   ├── search.ts
│   │   ├── outcome.ts
│   │   ├── errors.ts
│   │   ├── types.ts
│   │   └── agents/
│   ├── tests/
│   ├── package.json
│   ├── tsconfig.json
│   └── README.md
└── README.md
```

## License

Both SDKs are licensed under the Apache License 2.0. Each ships its own [LICENSE](javascript/LICENSE) and [NOTICE](javascript/NOTICE) (and the same under `python/`). Copyright 2026 JustFixIt.AI LLC.
