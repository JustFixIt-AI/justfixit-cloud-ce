# JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`)

Apache-2.0 self-hostable management server, domain-separated `SHA-384` Ed25519 + Hybrid PQC v2 catalog builder/signer, Docker Compose homelab starter, and Bring-Your-Own-GCP (BYO-GCP) Cloud Run Free-Tier template for JustFixIt.AI.

## What It Includes

- **Self-Hosted `/api/v1/*` Server (`src/server.ts`):**
  - Loopback-only default bind host (`CLOUD_CE_HOST` / `HOST`, defaulting to `127.0.0.1`)
  - Fail-closed startup requiring `CLOUD_CE_CONFIRMATION_SECRET` (`>= 32` bytes; no silent ephemeral secret generation)
  - Catalog-first diagnosis (`POST /api/v1/diagnose`) with optional BYO Ollama (`OLLAMA_BASE_URL`) fallback
  - Fix search (`GET /api/v1/search`), package-derived risk scoring (`computePackageRiskScore`), recommendations with stateless `HMAC-SHA384` single-use actor-bound confirmation tokens (`GET /api/v1/fix/:problemId`), and execution approval (`POST /api/v1/fix/execute`)
  - Outcome recording (`POST /api/v1/outcome`, `GET /api/v1/outcomes/summary`)
  - Static signed catalog hosting (`GET /catalog.json`, `GET /catalog.json.sig`, `GET /catalog.json.sig.v2.json`, `GET /packages/:id/:version.jfx`) with ETag `304 Not Modified` and path-traversal protection
  - Read-only single-tenant status console (`GET /`)
- **BYO Signed Catalog Tooling (`src/catalog-tools.ts`):**
  - `generateSigningKeypair()`, `signArtifactBytes()`, `verifyArtifactBytes()`, `generateHybridSigningKeypairV2()`, `signArtifactHybridV2()`, `verifyArtifactHybridV2()`, and `buildSignedCatalog()` enforcing per-artifact-class domain separation (`justfixit-catalog-v2\n`, `justfixit-jfx-v2\n`, `justfixit-sigpack-v2\n`) and `SHA-384` digests.
- **Homelab Docker Compose (`docker-compose.yml`):** Defaults to catalog-only mode (`OLLAMA_BASE_URL` empty) with an optional Ollama sidecar (`--profile ollama`).
- **BYO-GCP Cloud Run Free-Tier (`infra/gcp-ce/`):** Terraform module + `deploy-gcp-ce.sh` targeting *your own* Google Cloud project (`min_instance_count = 0`).

## Legacy v1 BYO Catalog Migration Note

Catalogs signed with v1 (raw undomained Ed25519 bytes and `sha256:` package hashes) are rejected by v2 verifiers to prevent cross-domain signature replay. Re-run `buildSignedCatalog(...)` with your signing key(s) to regenerate `catalog.json` (`version: 2`, `sha384:` hashes) and `catalog.json.sig` (and optional `catalog.json.sig.v2.json` Hybrid PQC envelope).

## Quickstart (Local / Docker)

```bash
export CLOUD_CE_API_KEY="replace-with-a-strong-random-token"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
docker compose up -d

# Or include a local Ollama container:
OLLAMA_BASE_URL="http://ollama:11434" docker compose --profile ollama up -d
```

See [docs/public/SELF_HOSTING.md](../../docs/public/SELF_HOSTING.md) for the complete self-hosting guide.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
