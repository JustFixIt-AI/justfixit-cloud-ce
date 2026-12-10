# `@justfixit/sdk`

Official TypeScript/JavaScript SDK for the JustFixIt.AI Repair Intelligence API and self-hosted JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`).

> **Installation note:** `@justfixit/sdk` is currently built from source in this workspace (not yet published to npm). Requires **Node.js 22–26** and standalone **`pnpm`** (no `corepack enable` required).

## Building from Source

```bash
# From the repository root:
pnpm install --frozen-lockfile
pnpm --filter @justfixit/sdk build
pnpm --filter @justfixit/sdk test
```

## Quick Start

`JustFixItClient` fails closed when no endpoint is configured: pass `base_url` (or `baseUrl`), set `JUSTFIXIT_API_URL`, or explicitly opt in with `allowHostedDefault: true` (for `https://api.justfixit.ai`).

```typescript
import {
  JustFixItClient,
  type SystemState,
} from "@justfixit/sdk";

const client = new JustFixItClient({
  api_key: process.env.CLOUD_CE_API_KEY!,
  base_url: "http://127.0.0.1:8080",
});

// 1. Search the fix catalog
const searchResult = await client.search("dns", {
  platform: "windows",
  limit: 10,
  offset: 0,
});
for (const pkg of searchResult.results) {
  console.log(`${pkg.package_id}@${pkg.version} — ${pkg.name} (${pkg.tier}, risk: ${pkg.risk_level})`);
}

// 2. Diagnose system state
const systemState: SystemState = {
  os: { platform: "windows", version: "11", arch: "x64" },
  hardware: { cpu: "x86_64", ram_gb: 16 },
  software: [],
  services: [{ name: "Dnscache", status: "running" }],
  processes: [],
  errors: [],
  network: { connected: true, adapters: [] },
  disk: [{ drive: "C:", total_gb: 512, free_gb: 120, filesystem: "NTFS" }],
  symptoms: ["dns resolution failing"],
};

const diagnosis = await client.diagnose(systemState);
for (const problem of diagnosis.problems) {
  console.log(`${problem.id}: ${problem.title} (confidence: ${problem.confidence})`);
}

// 3. Get fix recommendation and single-use confirmation token
const fix = await client.getFix(diagnosis.problems[0].id, {
  agent_id: "agent-001",
});
console.log(`Recommended: ${fix.recommended.package_id}@${fix.recommended.version} (risk_score: ${fix.risk_score})`);

// 4. Request execution approval using the server-issued confirmation token
const execution = await client.executeFix(
  fix.recommended.package_id,
  fix.recommended.version,
  true,
  {
    agent_id: "agent-001",
    confirmation_token: fix.confirmation_token,
  },
);
console.log(`Approved: ${execution.approved}, execution_id: ${execution.execution_id}`);

// 5. Report anonymized execution outcome
const report = await client.reportOutcome(
  fix.recommended.package_id,
  "success",
  15,
  {
    execution_id: execution.execution_id,
    problem_id: diagnosis.problems[0].id,
    execution_time_seconds: 3,
  },
);
console.log(`Outcome acknowledged: ${report.acknowledged}`);
```

## Configuration (`ClientConfig`)

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `api_key` | `string` | **Required** | Bearer API key sent as `Authorization: Bearer <api_key>`. Throws `AuthError` if empty. |
| `base_url` / `baseUrl` | `string` | unset (fails closed) | Explicit API origin (e.g. `http://127.0.0.1:8080`). Falls back to `JUSTFIXIT_API_URL` if omitted. Rejects non-HTTP(S) schemes, embedded credentials, query/fragment, and metadata/link-local/unspecified hosts. |
| `allow_hosted_default` / `allowHostedDefault` | `boolean` | `false` | Explicit opt-in to target `HOSTED_DEFAULT_BASE_URL` (`https://api.justfixit.ai`) when neither `base_url` nor `JUSTFIXIT_API_URL` is set. |
| `timeout_ms` | `number` | `30000` | Per-attempt request timeout in milliseconds. |
| `max_retries` | `number` | `3` | Retry count with exponential backoff on HTTP 429, HTTP 5xx, timeouts, and network failures. |
| `log_requests` | `boolean` | `false` | Log outbound HTTP requests and response statuses to `console.log`. |

## API Reference (`JustFixItClient`)

- `client.diagnose(systemState: SystemState): Promise<DiagnosisResult>` — `POST /api/v1/diagnose`
- `client.getFix(problemId: string, options?: GetFixOptions): Promise<FixRecommendation>` — `GET /api/v1/fix/:problemId` (`options`: `tier`, `platform`, `agent_id`)
- `client.executeFix(packageId: string, version: string, userConfirmed: boolean, options?: ExecuteFixOptions): Promise<ExecutionResult>` — `POST /api/v1/fix/execute` (`options`: `agent_id`, `confirmation_token`)
- `client.search(query: string, options?: SearchOptions): Promise<SearchResult>` — `GET /api/v1/search` (`options`: `platform`, `tier`, `category`, `min_score`, `limit`, `offset`)
- `client.reportOutcome(fixId: string, outcome: ExecutionOutcome, healthDelta: number, options?: OutcomeReportOptions): Promise<OutcomeReport>` — `POST /api/v1/outcome` (`options`: `execution_id`, `problem_id`, `execution_time_seconds`)
- `client.getBaseUrl(): string` — returns the resolved base URL configured on the client.

## Error Handling

All SDK errors extend `JustFixItError`:

```typescript
import {
  JustFixItClient,
  JustFixItError,
  AuthError,
  ValidationError,
  NetworkError,
  RateLimitError,
  TimeoutError,
} from "@justfixit/sdk";

const client = new JustFixItClient({
  api_key: process.env.CLOUD_CE_API_KEY!,
  base_url: "http://127.0.0.1:8080",
});

try {
  await client.search("dns");
} catch (error) {
  if (error instanceof AuthError) {
    console.error("HTTP 401 or missing API key:", error.message);
  } else if (error instanceof ValidationError) {
    console.error("HTTP 400 or invalid config:", error.message, error.details);
  } else if (error instanceof RateLimitError) {
    console.error(`HTTP 429 — retry after ${error.retryAfterMs}ms`);
  } else if (error instanceof TimeoutError) {
    console.error(`Timed out after ${error.timeoutMs}ms`);
  } else if (error instanceof NetworkError) {
    console.error("Network or HTTP 5xx failure:", error.message);
  } else if (error instanceof JustFixItError) {
    console.error("Other non-retryable 4xx API error:", error.message);
  }
}
```

## TypeScript Types

Key exported types from `@justfixit/sdk`:

```typescript
import type {
  ClientConfig,
  SystemState,
  OsInfo,
  HardwareInfo,
  DiagnosisResult,
  Problem,
  ProblemCategory,
  JfxPackage,
  FixRecommendation,
  PackageTier,
  TrustLevel,
  ExecutionResult,
  ExecutionOutcome,
  OutcomeReport,
  SearchResult,
  PackageSummary,
  GetFixOptions,
  ExecuteFixOptions,
  SearchOptions,
  OutcomeReportOptions,
} from "@justfixit/sdk";
```

## Reference IoT / Device ExecutionAgent Plugins

`@justfixit/sdk` also exports the reference constrained-vocabulary device execution agents and security primitives from `src/agents/`:

- `BaseIoTExecutionAgent`, `IoTAgentError`
- `NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`, `MobileCompanionAgent`
- `createConsentTokenIssuer` (`HMAC-SHA384` single-use target/package-bound consent tokens)
- `FileSnapshotStore`, `InMemorySnapshotStore`
- `resolveAndPinLanHost`, `isStrictPrivateLanIp` (DNS/mDNS rebinding protection)

## Project Structure

```text
packages/sdk/javascript/
├── src/
│   ├── index.ts                # Public exports (client, errors, types, IoT agents)
│   ├── client.ts               # JustFixItClient implementation & retry/timeout loop
│   ├── diagnose.ts             # POST /api/v1/diagnose helper
│   ├── fix.ts                  # GET /api/v1/fix/:id & POST /api/v1/fix/execute helpers
│   ├── search.ts               # GET /api/v1/search helper
│   ├── outcome.ts              # POST /api/v1/outcome helper
│   ├── errors.ts               # JustFixItError hierarchy
│   ├── types.ts                # Request/response TypeScript interfaces
│   └── agents/                 # Reference IoT ExecutionAgent plugins & security primitives
├── tests/
│   ├── client.test.ts          # Client unit tests
│   ├── iot-agents.test.ts      # IoT agent security & execution tests
│   └── readme-api.test.ts      # README export & example parity tests
├── package.json
├── tsconfig.json
├── README.md
├── LICENSE
└── NOTICE
```

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 JustFixIt.AI LLC.
