# Contributing to `justfixit-cloud-ce`

Thank you for contributing to JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`) and the JustFixIt SDKs (`@justfixit/sdk`, `justfixit`).

## Before You Open a Pull Request

1. Keep changes focused and well-tested.
2. Add deterministic offline unit tests for new behavior and bug fixes.
3. Never commit secrets, real API keys, private signing keys, or host-specific credentials.
4. For security vulnerabilities, please follow [Security reporting](README.md#security-reporting) instead of opening a public issue.

## Local Setup

```bash
git clone https://github.com/<you>/justfixit-cloud-ce.git
cd justfixit-cloud-ce
pnpm install
```

## Build and Test

```bash
pnpm --filter @justfixit/shared-types build
pnpm --filter @justfixit/signing build
pnpm --filter @justfixit/ai-providers build
pnpm --filter @justfixit/jfx-lang build
pnpm --filter @justfixit/sdk build
pnpm --filter @justfixit/cloud-ce build

pnpm --filter @justfixit/sdk exec vitest run --pool=forks
pnpm --filter @justfixit/cloud-ce exec vitest run --pool=forks
```

## Security-Sensitive Areas

Pay special care when modifying:
- `packages/cloud-ce/src/server.ts` (Bearer authentication, single-use confirmation token binding/expiry, symlink/realpath containment on static catalog routes, Ollama SSRF validation, body/memory limits, CSP headers)
- `packages/cloud-ce/src/catalog-tools.ts` (Ed25519 signing/verification, safe catalog path segments, symlink refusal)
- `packages/cloud-ce/infra/gcp-ce/` and `packages/cloud-ce/Dockerfile` (least-privilege Cloud Run and container configuration)
- `packages/sdk/` (API contract parity and safe error/retry handling)

## Licensing & DCO

Contributions are licensed under Apache-2.0. Please sign off commits with `git commit -s` (Developer Certificate of Origin).
