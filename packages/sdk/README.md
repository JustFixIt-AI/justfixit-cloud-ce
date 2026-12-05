# justfixit.AI SDK Libraries

**Priority:** P7
**Layer:** Integration Libraries

## Overview

Official Python and TypeScript/JavaScript SDK libraries for the justfixit.AI Repair Intelligence API. These SDKs provide type-safe, ergonomic wrappers around the REST API, enabling any developer to integrate justfixit.AI repair intelligence into their own applications, agents, automation pipelines, or monitoring systems.

Both SDKs are published to their respective package registries (PyPI and npm) and maintained in lockstep with the API. When the API adds new endpoints or modifies schemas, both SDKs are updated simultaneously to ensure consistency.

## SDK Packages

| Package | Language | Registry | Install | Directory |
|---|---|---|---|---|
| `justfixit` | Python 3.9+ | [PyPI](https://pypi.org/project/justfixit/) | `pip install justfixit` | `python/` |
| `@justfixit/sdk` | TypeScript / JavaScript | [npm](https://www.npmjs.com/package/@justfixit/sdk) | `npm install @justfixit/sdk` | `javascript/` |

## Core API Methods

Both SDKs implement the same set of methods, mapped to the Repair Intelligence API REST endpoints:

| Method (JS/TS / Python) | REST Endpoint | Description |
|---|---|---|
| `diagnose(systemState)` / `diagnose(system_state)` | `POST /api/v1/diagnose` | Analyze a system state snapshot (`{ system_state }`) and return detected problems |
| `getFix(problemId, options)` / `get_fix(problem_id, ...)` | `GET /api/v1/fix/{problemId}` | Retrieve ranked fix recommendations and a single-use `confirmation_token` |
| `executeFix(packageId, version, userConfirmed, options)` / `execute_fix(...)` | `POST /api/v1/fix/execute` | Request server-side execution approval using the confirmation token |
| `search(query, options)` / `search(query, ...)` | `GET /api/v1/search?q=...` | Search the fix catalog with platform, tier, and score filters |
| `reportOutcome(fixId, outcome, healthDelta, options)` / `report_outcome(...)` | `POST /api/v1/outcome` | Report an anonymized fix execution outcome |

## Authentication

All API calls require an API key, passed in the `Authorization` header:

```
Authorization: Bearer <api_key>
```

API keys are provisioned through:
- The **Web Dashboard** (Settings > API Keys) for end users
- The **Vendor Portal** (API Access) for vendor integrations
- The **Admin API** for programmatic key management

Each API key is scoped to a specific account and has configurable permissions (read-only, read-write, admin).

## Rate Limits

| Tier | Requests/minute | Requests/day |
|---|---|---|
| Free | 10 | 100 |
| Pro | 60 | 5,000 |
| Enterprise | 600 | 100,000 |

Both SDKs implement automatic rate limit handling with exponential backoff and respect `Retry-After` headers.

## Error Handling

Both SDKs provide typed exception/error classes:

| Error | HTTP Status | Description |
|---|---|---|
| `AuthenticationError` | 401 | Invalid or expired API key |
| `AuthorizationError` | 403 | API key lacks required permissions |
| `NotFoundError` | 404 | Resource not found |
| `ValidationError` | 422 | Invalid request parameters |
| `RateLimitError` | 429 | Rate limit exceeded (includes retry-after) |
| `ServerError` | 500+ | Server-side error |
| `NetworkError` | — | Connection failure, timeout |

## Common Use Cases

### IT Automation Pipelines
Integrate justfixit.AI into existing IT automation (Ansible, Puppet, SCCM) to automatically diagnose and remediate issues detected by monitoring tools.

### Custom Agents
Build custom repair agents tailored to specific environments using the SDK as the intelligence layer.

### Monitoring Integration
Connect monitoring systems (Nagios, Datadog, PagerDuty) to justfixit.AI: when an alert fires, automatically diagnose and suggest or apply fixes.

### Helpdesk Tooling
Embed repair intelligence into helpdesk software so support agents can diagnose and fix issues without leaving their ticket system.

## Dependencies

| Dependency | Purpose |
|---|---|
| Repair Intelligence API | REST endpoints that both SDKs wrap |
| justfixit.AI account | Required for API key provisioning |
| JFX schema | Fix packages returned by the API conform to the JFX schema |

## Versioning

Both SDKs follow semantic versioning (semver). Major version bumps indicate breaking API changes. The SDK major version matches the API version:

- SDK v1.x.x wraps API v1
- SDK v2.x.x wraps API v2 (when released)

## Repository Structure

```
sdk/
├── python/                    # Python SDK package
│   ├── src/
│   │   └── justfixit/
│   │       ├── __init__.py
│   │       ├── client.py
│   │       ├── models.py
│   │       ├── exceptions.py
│   │       └── types.py
│   ├── tests/
│   ├── pyproject.toml
│   └── README.md
├── javascript/                # TypeScript/JavaScript SDK package
│   ├── src/
│   │   ├── index.ts
│   │   ├── client.ts
│   │   ├── models.ts
│   │   ├── errors.ts
│   │   └── types.ts
│   ├── tests/
│   ├── package.json
│   ├── tsconfig.json
│   └── README.md
├── INSTRUCTIONS.md            # Implementation instructions for both SDKs
└── README.md                  # This file
```

## License

Both SDKs are licensed under the Apache License 2.0. Each one ships its own [LICENSE](javascript/LICENSE) and [NOTICE](javascript/NOTICE) (and the same under `python/`). Copyright 2026 JustFixIt.AI LLC.
