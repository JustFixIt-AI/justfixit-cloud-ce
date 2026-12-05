# JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`)

Apache-2.0 self-hostable management server, Ed25519 catalog builder/signer, Docker Compose homelab starter, and Bring-Your-Own-GCP (BYO-GCP) Cloud Run Free-Tier template for JustFixIt.AI.

## What It Includes

- **Self-Hosted `/api/v1/*` Server (`src/server.ts`):**
  - Catalog-first diagnosis (`POST /api/v1/diagnose`) with optional BYO Ollama (`OLLAMA_BASE_URL`) fallback
  - Fix search (`GET /api/v1/search`), recommendations with single-use HMAC confirmation tokens (`GET /api/v1/fix/:problemId`), and execution approval (`POST /api/v1/fix/execute`)
  - Outcome recording (`POST /api/v1/outcome`, `GET /api/v1/outcomes/summary`)
  - Static signed catalog hosting (`GET /catalog.json`, `GET /packages/:id/:version.jfx`) with ETag `304 Not Modified` and path-traversal protection
  - Read-only single-tenant status console (`GET /`)
- **BYO Ed25519 Catalog Tooling (`src/catalog-tools.ts`):**
  - `generateSigningKeypair()`, `signArtifactBytes()`, `verifyArtifactBytes()`, and `buildSignedCatalog()` so you sign and trust your own `.jfx` packages with your own Ed25519 keypair.
- **Homelab Docker Compose (`docker-compose.yml`):** Run locally with optional Ollama sidecar (`--profile ollama`).
- **BYO-GCP Cloud Run Free-Tier (`infra/gcp-ce/`):** Terraform module + `deploy-gcp-ce.sh` targeting *your own* Google Cloud project (`min_instance_count = 0`).

## Quickstart (Local / Docker)

```bash
export CLOUD_CE_API_KEY="replace-with-a-strong-random-token"
docker compose up -d
# Or include a local Ollama container:
docker compose --profile ollama up -d
```

See [docs/public/SELF_HOSTING.md](../../docs/public/SELF_HOSTING.md) for the complete self-hosting guide.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
