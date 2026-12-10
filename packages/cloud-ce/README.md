# JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`)

Apache-2.0 self-hostable management server, domain-separated `SHA-384` Ed25519 + Hybrid PQC v2 catalog builder/signer/verifier CLI, Docker Compose homelab starter, and Bring-Your-Own-GCP (BYO-GCP) Cloud Run Free-Tier template for JustFixIt.AI.

> **Installation note:** `@justfixit/cloud-ce` is currently built and run from source in this workspace (not published on npm). Requires **Node.js 22–26** and standalone **`pnpm`** (no `corepack enable` required).

## What It Includes

- **Self-Hosted `/api/v1/*` Server (`src/server.ts`, `src/index.ts`):**
  - Loopback-only default bind host (`CLOUD_CE_HOST` / `HOST`, defaulting to `127.0.0.1`)
  - Fail-closed startup requiring `CLOUD_CE_CONFIRMATION_SECRET` (`>= 32` UTF-8 bytes and `>= 8` distinct characters; no silent ephemeral secret generation)
  - Minimum API key strength (`>= 16` characters and `>= 8` distinct characters) on `CLOUD_CE_API_KEY` and multi-actor `CLOUD_CE_API_KEYS_JSON`
  - **Fail-closed server-side catalog verification:** When `CLOUD_CE_CATALOG_DIR` contains a `catalog.json`, startup verifies `catalog.json.sig` under domain `justfixit-catalog-v2\n` (plus optional Hybrid PQC v2 `catalog.json.sig.v2.json`) and verifies every package file's `sha384` digest on disk — refusing startup on tampered catalogs, missing signatures, or mismatched `.jfx` hashes (unless `CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true` is explicitly set for local development with no trusted key configured)
  - Catalog-first diagnosis (`POST /api/v1/diagnose`) with optional BYO Ollama (`OLLAMA_BASE_URL`) fallback
  - Fix search (`GET /api/v1/search`), strict exact-ID fix lookup (`GET /api/v1/fix/:problemId` — returns `404` on unknown IDs), package-derived risk scoring (`computePackageRiskScore`), and `HMAC-SHA384`-authenticated single-use confirmation tokens bound to `(packageId, version, agentId, authenticatedActor, nonce, exp)` and backed by an in-memory server approval registry (pending tokens do not survive process restarts)
  - Execution approval (`POST /api/v1/fix/execute`) and outcome recording (`POST /api/v1/outcome`, `GET /api/v1/outcomes/summary`)
  - Static signed catalog hosting (`GET /catalog.json`, `GET /catalog.json.sig`, `GET /catalog.json.sig.v2.json`, `GET /packages/:id/:version.jfx`) with ETag `304 Not Modified`, post-startup integrity verification, and symlink/path-traversal protection
  - Read-only single-tenant status console (`GET /`)
- **BYO Signed Catalog Library & CLI (`src/catalog-tools.ts`, `src/catalog-cli.ts`):**
  - Library exports: `generateSigningKeypair()`, `signArtifactBytes()`, `verifyArtifactBytes()`, `generateHybridSigningKeypairV2()`, `signArtifactHybridV2()`, `verifyArtifactHybridV2()`, `buildSignedCatalog()`, and `verifyCatalogDirectory()` enforcing per-artifact-class domain separation (`justfixit-catalog-v2\n`, `justfixit-jfx-v2\n`, `justfixit-sigpack-v2\n`) and `SHA-384` digests.
  - CLI (`cloud-ce-catalog` / `node packages/cloud-ce/dist/catalog-cli.js`): `keygen`, `build`, and `verify` subcommands plus a ready-to-use sample fix directory at [examples/sample-fixes/com.example.dns.flush.jfx.json](examples/sample-fixes/com.example.dns.flush.jfx.json).
- **Homelab Docker Compose (`docker-compose.yml`):** Defaults to catalog-only mode (`OLLAMA_BASE_URL` empty) with an optional Ollama sidecar (`--profile ollama`) and ships `catalog/.gitkeep` so `./catalog:/data/catalog:ro` mounts cleanly out of the box.
- **BYO-GCP Cloud Run Free-Tier (`infra/gcp-ce/`):** [deploy-gcp-ce.sh](infra/gcp-ce/deploy-gcp-ce.sh) and Terraform starter [main.tf](infra/gcp-ce/main.tf) targeting *your own* Google Cloud project (`min_instance_count = 0`, `max_instances = 1`), mounting both `CLOUD_CE_API_KEY` and `CLOUD_CE_CONFIRMATION_SECRET` from GCP Secret Manager, setting `CLOUD_CE_HOST=0.0.0.0`, optionally wiring `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX`, and defaulting to IAM-authenticated Cloud Run (`--no-allow-unauthenticated` / `allow_unauthenticated = false`).

## Trust & Verification Model

1. **Server-side catalog verification (at load and serve time):** Cloud CE verifies `catalog.json.sig` (against `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX`) and every listed `.jfx` package's `sha384` hash on disk before serving any catalog or issuing confirmation tokens. Any missing signature, tampered catalog, or mismatched package file fails closed at startup.
2. **Independent local-agent verification (at execution time):** Server-side verification protects the distribution tier, while the local Rust agent (`justfixit-agent`) independently verifies cryptographic package signatures against its pinned trust anchor before executing any fix on the endpoint.

## Legacy v1 BYO Catalog Migration Note

Catalogs signed with v1 (raw undomained Ed25519 bytes and `sha256:` package hashes) are rejected by v2 verifiers to prevent cross-domain signature replay. Re-run `cloud-ce-catalog build` or `buildSignedCatalog(...)` with your signing key(s) to regenerate `catalog.json` (`version: 2`, `sha384:` hashes) and `catalog.json.sig` (and optional `catalog.json.sig.v2.json` Hybrid PQC envelope).

## Quickstart

### 1. Build from source and sign the sample catalog (Node 22–26 + pnpm)

```bash
# From the repository root:
pnpm install --frozen-lockfile
pnpm --filter @justfixit/shared-types --filter @justfixit/signing --filter @justfixit/ai-providers --filter @justfixit/jfx-lang --filter @justfixit/cloud-ce build

# Generate a BYO Ed25519 signing keypair (keep catalog-private.pem offline, mode 0600)
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir ./tmp-keys

# Build and sign a catalog from the shipped sample fix directory
node packages/cloud-ce/dist/catalog-cli.js build \
  --source packages/cloud-ce/examples/sample-fixes \
  --out packages/cloud-ce/catalog \
  --private-key ./tmp-keys/catalog-private.pem

# Verify the signed catalog and every package SHA-384 hash offline
node packages/cloud-ce/dist/catalog-cli.js verify \
  --catalog packages/cloud-ce/catalog \
  --public-key ./tmp-keys/catalog-public.hex

# Start the server locally (bound to 127.0.0.1:8080 by default)
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
export CLOUD_CE_CATALOG_DIR="packages/cloud-ce/catalog"
export CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat ./tmp-keys/catalog-public.hex)"
node packages/cloud-ce/dist/index.js
```

### 2. Programmatic catalog signing (from source)

```bash
node --input-type=module -e '
import { generateSigningKeypair, buildSignedCatalog, verifyCatalogDirectory } from "./packages/cloud-ce/dist/index.js";

const keypair = generateSigningKeypair();
const result = buildSignedCatalog(
  "./packages/cloud-ce/examples/sample-fixes",
  "./out/catalog",
  keypair.privateKeyPem,
);
const verified = verifyCatalogDirectory("./out/catalog", {
  catalogPublicKeyHex: keypair.publicKeyHex,
});
console.log(`Built & verified ${result.packageCount} package(s), sha384=${result.sha384}, verified=${verified.verifiedSignature}`);
'
```

### 3. Docker Compose (homelab)

```bash
cd packages/cloud-ce
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
# If ./catalog contains a signed catalog, also set its 64-hex Ed25519 public key:
# export CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat /path/to/catalog-public.hex)"
docker compose up -d

# Or include a local Ollama sidecar:
OLLAMA_BASE_URL="http://ollama:11434" docker compose --profile ollama up -d
```

## Configuration (Environment Variables)

| Variable | Required / Default | Meaning |
| --- | --- | --- |
| `CLOUD_CE_CONFIRMATION_SECRET` | **Required** (fails closed) | Secret (`>= 32` UTF-8 bytes, `>= 8` distinct characters) used to authenticate `HMAC-SHA384` single-use confirmation tokens (backed by an in-memory approval registry; pending tokens do not survive restarts). |
| `CLOUD_CE_API_KEY` | Required unless `CLOUD_CE_API_KEYS_JSON` or `CLOUD_CE_ALLOW_ANONYMOUS=true` | Primary Bearer API key (`>= 16` chars, `>= 8` distinct characters) for `/api/v1/*`. |
| `CLOUD_CE_API_KEYS_JSON` | Optional (unset) | JSON object mapping actor IDs to distinct Bearer API keys (e.g. `{"alice":"...","bob":"..."}`), each `>= 16` chars with `>= 8` distinct characters, so confirmation tokens bind to each actor. |
| `CLOUD_CE_ALLOW_ANONYMOUS` | `false` | Explicitly set `true` only for isolated local development without Bearer auth. |
| `PORT` | `8080` | HTTP listen port. |
| `CLOUD_CE_HOST` (or `HOST`) | `127.0.0.1` | Listen host. Defaults to loopback; set `0.0.0.0` in Docker and Cloud Run containers. |
| `CLOUD_CE_CATALOG_DIR` | unset (empty catalog; `/data/catalog` in Compose) | Directory containing `catalog.json`, `catalog.json.sig`, and `packages/<id>/<version>.jfx`. |
| `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX` | unset (required when `catalog.json` is present unless `CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true`) | 64-hex Ed25519 public key used to verify `catalog.json.sig` under domain `justfixit-catalog-v2\n` at startup. |
| `CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON` | unset | Optional JSON `HybridCatalogPublicKeyV2` bundle (`key_id`, `p384_spki_b64`, `ml_dsa_87_pub_b64`) to verify `catalog.json.sig.v2.json`. |
| `CLOUD_CE_ALLOW_UNSIGNED_CATALOG` | `false` | Local-development opt-in (`true`) to allow loading an unsigned `catalog.json` ONLY when no trusted public key is configured (package `sha384` hashes are still verified). |
| `OLLAMA_BASE_URL` | unset (Ollama disabled) | Optional BYO Ollama endpoint for fallback diagnosis (SSRF-checked; cloud metadata/link-local hosts blocked). |
| `OLLAMA_MODEL` | `qwen3-coder:30b` | Local Ollama model name used when `OLLAMA_BASE_URL` is configured. |

See [docs/public/SELF_HOSTING.md](../../docs/public/SELF_HOSTING.md) for the complete self-hosting guide.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
