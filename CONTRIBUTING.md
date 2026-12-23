# Contributing to `justfixit-cloud-ce`

Thank you for contributing to JustFixIt Cloud Community Edition
(`@justfixit/cloud-ce`) and the JustFixIt SDKs (`@justfixit/sdk`, `justfixit`).
For full contribution rules, see
[docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md).

## Before You Open a Pull Request

1. Keep changes focused and well-tested.
2. Add deterministic offline unit tests for new behavior and bug fixes.
3. Never commit secrets, real API keys, private signing keys, or host-specific
   credentials.
4. For security vulnerabilities, do **not** open a public issue. Follow
   [SECURITY.md](SECURITY.md) to use GitHub Private Vulnerability Reporting or
   email `security@justfixit.ai`.

## Local Setup

Install **Node 22–26** and standalone **`pnpm@10`** (`npm install -g pnpm@10`;
Corepack was removed in Node 25+, and standalone `pnpm` honors `packageManager`
automatically):

```bash
git clone https://github.com/<you>/justfixit-cloud-ce.git
cd justfixit-cloud-ce
pnpm install --frozen-lockfile
```

## Build and Test

```bash
pnpm build
pnpm test
```

Standalone ESLint is not configured in this repository; `pnpm build` runs
strict TypeScript typechecking (`tsc`).

For the Python SDK (`packages/sdk/python`):

```bash
cd packages/sdk/python
python3 -m pip install --upgrade pip
python3 -m pip install -e ".[dev]"
pytest
```

## Security-Sensitive Areas

Pay special care when modifying:

- `packages/cloud-ce/src/server.ts` (Bearer authentication, HMAC-SHA384
  single-use confirmation token binding/expiry, catalog signature verification,
  symlink/realpath containment on static catalog routes, Ollama SSRF validation,
  body/memory limits, CSP headers)
- `packages/cloud-ce/src/catalog-tools.ts` (Ed25519 & Hybrid PQC v2 signing and
  verification, domain separation, safe catalog path segments, symlink refusal)
- `packages/cloud-ce/infra/gcp-ce/` and `packages/cloud-ce/Dockerfile`
  (least-privilege Cloud Run and container configuration)
- `packages/sdk/` (API contract parity, fail-closed base URL, IoT consent /
  snapshot / mDNS protections)

## Licensing & DCO

Contributions are licensed under [Apache License 2.0](LICENSE). Please sign off
every commit with `git commit -s`
([Developer Certificate of Origin 1.1](https://developercertificate.org/)).
Public pull-request CI enforces valid `Signed-off-by:` trailers. Do not
contribute brand artwork; see [TRADEMARKS.md](TRADEMARKS.md).

## Code of Conduct

This repository follows the Contributor Covenant Code of Conduct. Please read
and follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
