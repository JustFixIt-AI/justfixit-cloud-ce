# Release status (`justfixit-cloud-ce`)

This is the public release status for **`JustFixIt-AI/justfixit-cloud-ce`**
(`@justfixit/cloud-ce`, `@justfixit/sdk`, `justfixit` Python SDK, and bundled
workspace dependencies). Public Terms of Service, Privacy Policy, and Legal FAQ
are published at [legal.justfixit.ai](https://legal.justfixit.ai).

## Public Preview (live) & GA roadmap

- **Canonical public-first repository:** `JustFixIt-AI/justfixit-cloud-ce` is
  the canonical public-first Apache-2.0 repository for JustFixIt Cloud
  Community Edition and the JustFixIt SDKs, with fork-safe public CI, automated
  secret scanning, dependency review, attested `v*` releases, and CycloneDX
  SBOM / third-party notices. See [GOVERNANCE.md](../../GOVERNANCE.md) and
  [MAINTAINERS.md](../../MAINTAINERS.md).
- **Release tags:** `v0.3.0-preview` is the current preview tag. Check out that
  tag or build from `main`.
- **Security note — do not use `v0.1.0`.** The `v0.1.0` tags still exist and
  carry unsafe defaults that were fixed in `v0.2.0-preview` (and remain fixed in
  `v0.3.0-preview` and `main`):
  - `justfixit-jfx` `v0.1.0`: the JFX CLI executed packages by default and did
    not verify signatures.
  - `justfixit-mcp` `v0.1.0`: the Streamable HTTP transport had no inbound
    authentication, and `justfixit_execute_fix` accepted caller-asserted consent.
  - `justfixit-cloud-ce` `v0.1.0`: the server served a catalog without verifying
    its signature.
  In this repository `v0.2.0-preview` adds server-side catalog signature
  verification, a mandatory `CLOUD_CE_CONFIRMATION_SECRET`, HMAC-SHA384
  actor-bound tokens, a loopback default bind and fail-closed SDK base URLs.

## How changes are checked

- **Public CI (active):** fork-safe GitHub Actions workflows run with zero
  secrets on pull requests and `main` pushes, checking DCO sign-off,
  `pnpm install --frozen-lockfile`, `pnpm build`, and `pnpm test` across all
  TypeScript workspace packages, plus Python SDK `pytest`. See
  [justfixit-cloud-ce Actions](https://github.com/JustFixIt-AI/justfixit-cloud-ce/actions)
  for live run status and current test counts.
- **Not in public CI:** live cloud deployments (Cloud Run / Terraform) and
  paid LLM calls are not executed in public CI. The maintainers' worker farm
  and hardware labs are not part of the open-source release (see the
  [guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release)).

## What the build guide was verified on

For current test counts on any commit, inspect the live workflow logs in
[justfixit-cloud-ce Actions](https://github.com/JustFixIt-AI/justfixit-cloud-ce/actions).

Dated functional-readiness baseline observed on **2026-12-09** (macOS arm64,
Node 26.8, standalone pnpm 10.34.5; Linux x86_64 verified in CI):

| Package in `justfixit-cloud-ce` | Verification Scope | Platforms |
| --- | --- | --- |
| `@justfixit/cloud-ce` | Vitest suite (Bearer auth, HMAC-SHA384 confirmation tokens, loopback bind, BYO catalog domain separation & SHA-384, Docker/Compose config) | macOS arm64, Linux x86_64 CI |
| `@justfixit/sdk` (JS/TS) | Vitest suite (API client, retry logic, 4 reference IoT `ExecutionAgent` plugins with HMAC-SHA384 consent, `FileSnapshotStore`, and mDNS/DNS IP pinning) | macOS arm64, Linux x86_64 CI |
| `justfixit` (Python SDK) | `pytest` suite (`packages/sdk/python`) | macOS arm64, Linux x86_64 CI |
| Workspace deps (`@justfixit/jfx-lang`, `@justfixit/signing`, `@justfixit/ai-providers`, `@justfixit/shared-types`) | Full TypeScript build and offline Vitest suites via root `pnpm test` | macOS arm64, Linux x86_64 CI |

TypeScript package versions in this repository are `0.2.0-preview`; the Python
SDK reports `0.2.0rc0`, the PEP 440 spelling of the same version. The packages
are not yet published to npm or PyPI; install and run from source per
[SETUP.md](SETUP.md). See [GOVERNANCE.md](../../GOVERNANCE.md),
[MAINTAINERS.md](../../MAINTAINERS.md), and
[https://legal.justfixit.ai](https://legal.justfixit.ai) for project governance
and legal policies.
