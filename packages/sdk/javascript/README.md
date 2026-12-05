# @justfixit/sdk

Official TypeScript/JavaScript SDK for the justfixit.AI Repair Intelligence API.

## Installation

```bash
npm install @justfixit/sdk
# or
yarn add @justfixit/sdk
# or
pnpm add @justfixit/sdk
```

Requires Node.js 18+ or any modern browser with `fetch` support.

## Quick Start

```typescript
import { JustFixItClient } from '@justfixit/sdk';

const client = new JustFixItClient({ apiKey: 'your-api-key' });

// Diagnose system problems
const problems = await client.diagnose({
  os: 'windows-11',
  osVersion: '23H2',
  errorCodes: ['0x80070005'],
  symptoms: ['Windows Update failing'],
  eventLogEntries: [
    { source: 'WindowsUpdateClient', id: 20, level: 'error' }
  ]
});

for (const problem of problems) {
  console.log(`${problem.id}: ${problem.title} (confidence: ${problem.confidence})`);
}

// Get fix for a problem
const fix = await client.getFix({
  problemId: problems[0].id,
  tierPreference: 'vendor_only'
});

console.log(`Fix: ${fix.packageName} (score: ${fix.score}, risk: ${fix.riskLevel})`);
console.log(`Steps: ${fix.steps.length}`);

// Execute a fix (for managed agents)
const result = await client.executeFix({
  packageId: fix.packageId,
  version: fix.version,
  userConfirmed: true
});

console.log(`Execution: ${result.status}`); // "success", "failure", "rollback"

// Report outcome (for custom agent implementations)
await client.reportOutcome({
  fixId: result.fixId,
  outcome: 'success',
  healthDelta: { scoreBefore: 65, scoreAfter: 92 }
});

// Search the repository
const results = await client.search('printer not working', {
  platform: 'windows-11',
  minScore: 70
});

for (const pkg of results) {
  console.log(`${pkg.name} — score: ${pkg.score}, tier: ${pkg.trustTier}`);
}
```

## Browser Usage

The SDK works in browsers without any polyfills (uses native `fetch`):

```html
<script type="module">
  import { JustFixItClient } from 'https://esm.sh/@justfixit/sdk';

  const client = new JustFixItClient({ apiKey: 'your-api-key' });
  const problems = await client.diagnose({ os: 'windows-11', symptoms: ['slow boot'] });
  console.log(problems);
</script>
```

Note: Be cautious with API keys in client-side code. Use a backend proxy for production browser applications.

## Configuration

```typescript
import { JustFixItClient } from '@justfixit/sdk';

const client = new JustFixItClient({
  apiKey: 'your-api-key',

  // Optional configuration
  baseUrl: 'https://api.justfixit.ai/v1',  // Default API base URL
  timeout: 30_000,                           // Request timeout in ms (default: 30000)
  maxRetries: 3,                             // Max retries on transient failures (default: 3)
  retryBackoffFactor: 0.5,                   // Exponential backoff factor (default: 0.5)
  fetch: customFetch,                        // Custom fetch implementation (optional)
});
```

### Custom Fetch

You can provide a custom `fetch` implementation for advanced use cases (proxies, custom headers, logging):

```typescript
const client = new JustFixItClient({
  apiKey: 'your-api-key',
  fetch: (url, init) => {
    console.log(`[API] ${init?.method} ${url}`);
    return globalThis.fetch(url, init);
  }
});
```

## Error Handling

```typescript
import { JustFixItClient } from '@justfixit/sdk';
import {
  AuthenticationError,
  AuthorizationError,
  NotFoundError,
  ValidationError,
  RateLimitError,
  ServerError,
  NetworkError,
  JustFixItError,     // Base class for all SDK errors
} from '@justfixit/sdk';

const client = new JustFixItClient({ apiKey: 'your-api-key' });

try {
  const problems = await client.diagnose({ os: 'windows-11' });
} catch (error) {
  if (error instanceof AuthenticationError) {
    console.error('Invalid API key');
  } else if (error instanceof RateLimitError) {
    console.error(`Rate limited. Retry after ${error.retryAfter} seconds`);
  } else if (error instanceof ValidationError) {
    console.error('Invalid request:', error.errors); // Field-level errors
  } else if (error instanceof NotFoundError) {
    console.error('Resource not found');
  } else if (error instanceof ServerError) {
    console.error('Server error — try again later');
  } else if (error instanceof NetworkError) {
    console.error('Network error — check connection');
  } else if (error instanceof JustFixItError) {
    console.error(`Unexpected SDK error: ${error.message}`);
  }
}
```

## TypeScript Types

All request and response objects are fully typed:

```typescript
import type {
  SystemState,
  Problem,
  FixPackage,
  ExecutionResult,
  SearchResult,
  HealthSnapshot,
  TierPreference,     // 'vendor_only' | 'community' | 'experimental'
  Outcome,            // 'success' | 'failure' | 'partial' | 'rollback'
  RiskLevel,          // 'low' | 'medium' | 'high' | 'critical'
  TrustTier,          // 'quarantine' | 'bronze' | 'silver' | 'gold' | 'platinum'
} from '@justfixit/sdk';
```

### Runtime Validation with Zod

The SDK uses Zod for runtime validation of API responses, ensuring type safety beyond TypeScript's compile-time checks:

```typescript
import { schemas } from '@justfixit/sdk';

// Access Zod schemas directly for custom validation
const isValidSystemState = schemas.SystemState.safeParse(myData);
if (!isValidSystemState.success) {
  console.error('Validation errors:', isValidSystemState.error.issues);
}
```

## Cancellation

All methods accept an `AbortSignal` for cancellation:

```typescript
const controller = new AbortController();

// Cancel after 5 seconds
setTimeout(() => controller.abort(), 5000);

try {
  const problems = await client.diagnose(
    { os: 'windows-11', symptoms: ['slow'] },
    { signal: controller.signal }
  );
} catch (error) {
  if (error instanceof DOMException && error.name === 'AbortError') {
    console.log('Request was cancelled');
  }
}
```

## Pagination

Search results support cursor-based pagination:

```typescript
// Manual pagination
let cursor: string | undefined;

do {
  const page = await client.search('network issue', { cursor, limit: 20 });
  for (const result of page.items) {
    console.log(result.name);
  }
  cursor = page.nextCursor;
} while (cursor);

// Async iteration (convenience)
for await (const result of client.searchAll('network issue')) {
  console.log(result.name);
}
```

## Tech Stack

| Component | Library | Purpose |
|---|---|---|
| HTTP | Native `fetch` | Zero-dependency HTTP (Node 18+, browsers) |
| Runtime Validation | [zod](https://zod.dev/) | API response validation |
| Build | [tsup](https://tsup.egoist.dev/) | TypeScript bundling (ESM + CJS) |
| Testing | [vitest](https://vitest.dev/) | Test framework |
| Mocking | [msw](https://mswjs.io/) | HTTP request mocking |
| Linting | [eslint](https://eslint.org/) + [typescript-eslint](https://typescript-eslint.io/) | Code quality |
| Formatting | [prettier](https://prettier.io/) | Code formatting |

## Project Structure

```
javascript/
├── src/
│   ├── index.ts                  # Main exports: client, types, errors, schemas
│   ├── client.ts                 # JustFixItClient class implementation
│   ├── models.ts                 # Zod schemas and inferred TypeScript types
│   ├── errors.ts                 # Custom error class hierarchy
│   ├── types.ts                  # Shared type definitions and enums
│   ├── http.ts                   # HTTP transport layer (fetch wrapper)
│   └── version.ts                # Package version constant
├── tests/
│   ├── client.test.ts            # Client method tests
│   ├── models.test.ts            # Schema validation tests
│   ├── errors.test.ts            # Error handling tests
│   ├── retry.test.ts             # Retry and backoff tests
│   └── integration.test.ts       # Integration tests (requires API key)
├── examples/
│   ├── basic-usage.ts            # Simple diagnosis and fix workflow
│   ├── browser-usage.html        # Browser integration example
│   ├── monitoring-integration.ts # Integration with monitoring tools
│   └── custom-agent.ts           # Building a custom repair agent
├── package.json                  # Package metadata and dependencies
├── tsconfig.json                 # TypeScript configuration
├── tsup.config.ts                # Build configuration (ESM + CJS dual output)
├── vitest.config.ts              # Test configuration
├── README.md                     # This file
├── CHANGELOG.md                  # Version history
├── LICENSE                       # Apache License 2.0
└── NOTICE                        # Copyright and attribution notice
```

## Output Formats

The SDK is published as a dual ESM/CJS package:

```
dist/
├── index.mjs          # ES Modules (import/export)
├── index.cjs          # CommonJS (require/module.exports)
├── index.d.ts         # TypeScript declarations
└── index.d.cts        # TypeScript declarations (CJS)
```

Both Node.js (`require` and `import`) and bundlers (webpack, Vite, esbuild) are supported without configuration.

## Development

```bash
# The SDK is developed inside the justfixit monorepo (packages/sdk/javascript).
# Source access is by invitation until the open-core release.
cd packages/sdk/javascript

# Install dependencies
npm install

# Run tests
npm test

# Run tests with coverage
npm run test:coverage

# Type checking
npm run typecheck

# Linting
npm run lint

# Format
npm run format

# Build
npm run build

# Publish to npm
npm publish
```

## Browser Compatibility

| Browser | Minimum Version |
|---|---|
| Chrome | 80+ |
| Firefox | 74+ |
| Safari | 14+ |
| Edge | 80+ |

Requires native `fetch` and `AbortController` support (no polyfills needed for listed versions).

## Node.js Compatibility

| Node.js Version | Status |
|---|---|
| 18 | Supported (minimum, LTS) |
| 20 | Supported (LTS) |
| 22 | Supported |

Tested in CI against all supported versions.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 JustFixIt.AI LLC. The JustFixIt name and logo are not licensed; see the repository's TRADEMARKS.md.
