<div align="center">

<a id="justfixit-cloud-community-edition-justfixit-cloud-ce"></a>
<h1>JustFixIt Cloud CE</h1>

<p><strong>Self-hostable Apache-2.0 management server, BYO Ed25519 catalog signer, and JS/Python SDKs.</strong></p>

<p>
  <a href="https://github.com/JustFixIt-AI/justfixit-cloud-ce/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JustFixIt-AI/justfixit-cloud-ce/ci.yml?branch=main&label=CI" alt="CI status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="Apache-2.0 license" /></a>
  <a href="https://github.com/JustFixIt-AI/justfixit-cloud-ce/releases/tag/v0.3.0-preview"><img src="https://img.shields.io/badge/Release-v0.3.0--preview-orange.svg" alt="Release v0.3.0-preview" /></a>
  <a href="#option-1-docker-compose-5-minute-homelab"><img src="https://img.shields.io/badge/Docker-Compose%20Ready-2496ED.svg?logo=docker&logoColor=white" alt="Docker Compose ready" /></a>
  <a href="#python-sdk-packagessdkpython"><img src="https://img.shields.io/badge/Python%20SDK-3.9%2B-3776AB.svg?logo=python&logoColor=white" alt="Python SDK 3.9+" /></a>
  <a href="#option-3-bring-your-own-google-cloud-cloud-run-free-tier-0-at-idle"><img src="https://img.shields.io/badge/Self--Hosted-BYO--GCP%20%7C%20Homelab-10B981.svg" alt="Self-Hosted" /></a>
  <a href="#trust--verification-model"><img src="https://img.shields.io/badge/Local--First-Zero--Shell%20%7C%20Ed25519-0EA5E9.svg" alt="Local-First" /></a>
</p>

<p>
  <a href="#quick-start-3-ways-to-run"><strong>Quick Start</strong></a> ·
  <a href="#option-1-docker-compose-5-minute-homelab"><strong>Docker Compose</strong></a> ·
  <a href="#build-sign-and-verify-your-own-jfx-catalog"><strong>Sign a Catalog</strong></a> ·
  <a href="#connect-the-agent-mcp-server-and-sdks"><strong>SDKs</strong></a> ·
  <a href="#how-to-contribute--submit-a-pr"><strong>Contribute</strong></a> ·
  <a href="#published-licenses--governance"><strong>Licenses</strong></a>
</p>

</div>

---

JustFixIt Cloud Community Edition (`justfixit-cloud-ce`) provides the
self-hostable, single-tenant `/api/v1/*` management server, Bring-Your-Own
(BYO) **Ed25519 + Hybrid PQC v2** catalog signer/verifier CLI, JavaScript/TypeScript
& Python SDKs, Docker Compose homelab starter, and Bring-Your-Own-GCP Cloud Run
Free-Tier template for [JustFixIt.AI](https://justfixit.ai).

> **Canonical public-first open-source repository.**
> `JustFixIt-AI/justfixit-cloud-ce` is the canonical public repository for
> JustFixIt Cloud Community Edition and the JustFixIt SDKs. Packages
> (`@justfixit/cloud-ce`, `@justfixit/sdk`, `justfixit`) are currently built and
> installed from source (not yet published to npm or PyPI). See
> [GOVERNANCE.md](GOVERNANCE.md), [MAINTAINERS.md](MAINTAINERS.md),
> [docs/public/RELEASE_STATUS.md](docs/public/RELEASE_STATUS.md), and
> [docs/public/SELF_HOSTING.md](docs/public/SELF_HOSTING.md).

## Contents

- [What JustFixIt is](#what-justfixit-is)
- [Quick start (3 ways to run)](#quick-start-3-ways-to-run)
  - [Option 1: Docker Compose (5-minute homelab)](#option-1-docker-compose-5-minute-homelab)
  - [Option 2: From source (Node 22–26 + standalone `pnpm`)](#option-2-from-source-node-2226--standalone-pnpm)
  - [Option 3: Bring-Your-Own Google Cloud (Cloud Run Free Tier, `$0` at idle)](#option-3-bring-your-own-google-cloud-cloud-run-free-tier-0-at-idle)
- [Build, sign, and verify your own JFX catalog](#build-sign-and-verify-your-own-jfx-catalog)
  - [Trust & verification model](#trust--verification-model)
  - [Using the `cloud-ce-catalog` CLI](#using-the-cloud-ce-catalog-cli)
  - [Programmatic API (from source)](#programmatic-api-from-source)
- [Connect the agent, MCP server, and SDKs](#connect-the-agent-mcp-server-and-sdks)
  - [Local agent (`justfixit-agent`)](#local-agent-justfixit-agent)
  - [MCP server (`justfixit-mcp`)](#mcp-server-justfixit-mcp)
  - [JavaScript / TypeScript SDK (`packages/sdk/javascript`)](#javascript--typescript-sdk-packagessdkjavascript)
  - [Python SDK (`packages/sdk/python`)](#python-sdk-packagessdkpython)
- [Configuration (environment variables)](#configuration-environment-variables)
- [Community Edition vs. JustFixIt Cloud](#community-edition-vs-justfixit-cloud)
- [OSS Operator & Volunteer Guides](#oss-operator--volunteer-guides)
- [Repository layout](#repository-layout)
- [Contributing, security, and license](#contributing-security-and-license)
  - [How to Contribute & Submit a PR](#how-to-contribute--submit-a-pr)
  - [Security reporting](#security-reporting)
  - [Published Licenses & Governance](#published-licenses--governance)
  - [License](#license)

## What JustFixIt is

JustFixIt diagnoses and repairs problems on **Windows 10/11 (primary), macOS,
and Linux** using cryptographically signed, zero-shell JFX fix packages. Four
public Apache-2.0 GitHub repositories plus an optional managed cloud service:

| Piece | Repository | What it does |
| --- | --- | --- |
| Local agent and desktop app | [`JustFixIt-AI/justfixit-agent`](https://github.com/JustFixIt-AI/justfixit-agent) | Rust engine that scans the machine, verifies Ed25519 / Hybrid PQC signatures, backs up, executes pure-Rust native actions, and rolls back on failure. |
| JFX toolkit | [`JustFixIt-AI/justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx) | TypeScript schema, parser, validator, `--dry-run` planner, and signing helpers for authoring JFX fix packages. |
| MCP server | [`JustFixIt-AI/justfixit-mcp`](https://github.com/JustFixIt-AI/justfixit-mcp) | Exposes JustFixIt diagnostics and consent-gated repair tools to Claude Desktop, Claude Code, Cursor, and custom MCP clients. |
| Self-hostable Cloud CE & SDKs (this repo) | [`JustFixIt-AI/justfixit-cloud-ce`](https://github.com/JustFixIt-AI/justfixit-cloud-ce) | Single-tenant Apache-2.0 `/api/v1/*` server (Docker & BYO-GCP Free Tier), BYO signed catalog CLI/tools, and JS/TS & Python SDKs. |
| Managed Repair API & Console | not open source | Optional commercial cloud (`api.justfixit.ai`, `console.justfixit.ai`, `justfixit.ai/downloads`). |

![JustFixIt.AI Open-Core Ecosystem Architecture](docs/public/images/justfixit-ecosystem-architecture.jpg)

```mermaid
flowchart TB
  classDef device fill:#0f2922,stroke:#10b981,stroke-width:1.5px,color:#ecfdf5
  classDef boundary fill:#0c2238,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
  classDef cloud fill:#2c1e0c,stroke:#f59e0b,stroke-width:1.5px,color:#fef3c7
  classDef llm fill:#221338,stroke:#a78bfa,stroke-width:1.5px,color:#f3e8ff

  Agent["User Device: justfixit-agent (SQLite · LanceDB · VSS/APFS)"]:::device
  Gate["Typed Egress Filter (Structured API Path) + Ed25519 Trust Anchor"]:::boundary
  CE["justfixit-cloud-ce (Docker / BYO-GCP Free Tier · /api/v1/*)"]:::cloud
  Catalog[("BYO Ed25519 Signed JFX Catalog")]:::cloud
  Ollama["Optional Local Ollama / BYOK LLM (Unsigned Candidates)"]:::llm

  Agent <-->|"HTTPS /api/v1/* (TransmittableSystemState)"| Gate
  Gate <-->|"Certified Signed JFX"| CE
  CE <--> Catalog
  CE -.->|"Catalog Miss"| Ollama
```

## Quick start (3 ways to run)

> **Security default:** Every deployment mode fails closed without
> `CLOUD_CE_CONFIRMATION_SECRET` (`>= 32` UTF-8 bytes) and `CLOUD_CE_API_KEY`
> (`>= 16` chars). Never commit private signing keys or API keys to git.

### Option 1: Docker Compose (5-minute homelab)

```bash
git clone https://github.com/JustFixIt-AI/justfixit-cloud-ce.git
cd justfixit-cloud-ce/packages/cloud-ce
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"

# Catalog-only default (no Ollama container started):
docker compose up -d
curl -s http://127.0.0.1:8080/health
```

To include a local Ollama sidecar for catalog-miss diagnosis:

```bash
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
OLLAMA_BASE_URL="http://ollama:11434" docker compose --profile ollama up -d
```

If you populate `packages/cloud-ce/catalog` with a signed catalog (see
[Build, sign, and verify your own JFX catalog](#build-sign-and-verify-your-own-jfx-catalog)),
also export `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX` before starting Compose.

### Option 2: From source (Node 22–26 + standalone `pnpm`)

Install standalone [`pnpm`](https://pnpm.io/installation) (it reads `packageManager`
automatically; Node 25+ no longer bundles Corepack, so `corepack enable` is not required).

```bash
git clone https://github.com/JustFixIt-AI/justfixit-cloud-ce.git
cd justfixit-cloud-ce
pnpm install --frozen-lockfile
pnpm build
pnpm --filter @justfixit/sdk test
pnpm --filter @justfixit/cloud-ce test
```

Build a signed catalog from the shipped sample fix and start the server locally
(binds `127.0.0.1:8080` by default; fails closed without `CLOUD_CE_CONFIRMATION_SECRET`,
`CLOUD_CE_API_KEY`, and `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX`):

```bash
# Keys go OUTSIDE the repository: a private signing key inside the working tree
# is one `git add -A` away from being committed.
KEYS="$HOME/.justfixit-dev/keys"
mkdir -p "$KEYS" && chmod 700 "$KEYS"
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$KEYS"
node packages/cloud-ce/dist/catalog-cli.js build \
  --source packages/cloud-ce/examples/sample-fixes \
  --out ./out/catalog \
  --private-key "$KEYS/catalog-private.pem"

export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
export CLOUD_CE_CATALOG_DIR="./out/catalog"
export CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat "$KEYS/catalog-public.hex")"
node packages/cloud-ce/dist/index.js
```

`./out/catalog` holds only public material (`catalog.json`, its signature, and the
package files). `keygen` prints a warning when its output directory is inside a git
repository.

### Option 3: Bring-Your-Own Google Cloud (Cloud Run Free Tier, `$0` at idle)

Deploy into **your own** GCP project with `min_instance_count = 0` (`$0` at
idle) and `max_instances = 1` (single instance preserves in-memory single-use
confirmation tokens):

```bash
# 1. Create BOTH required secrets in YOUR GCP Secret Manager first:
#    - cloud-ce-api-key             (>= 16 chars, high entropy)
#    - cloud-ce-confirmation-secret (>= 32 bytes, high entropy)
#
# 2. Build your signed catalog into packages/cloud-ce/catalog (the image bakes this directory).
#    Keep the private key in a durable, private directory outside the repository.
KEYS="$(mktemp -d)"
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$KEYS"
node packages/cloud-ce/dist/catalog-cli.js build \
  --source packages/cloud-ce/examples/sample-fixes \
  --out packages/cloud-ce/catalog \
  --private-key "$KEYS/catalog-private.pem"

# 3. Deploy (sets CLOUD_CE_HOST=0.0.0.0 and defaults to --no-allow-unauthenticated):
GCP_PROJECT="your-gcp-project-id" \
CLOUD_CE_API_KEY_SECRET="cloud-ce-api-key" \
CLOUD_CE_CONFIRMATION_SECRET_NAME="cloud-ce-confirmation-secret" \
CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat "$KEYS/catalog-public.hex")" \
./packages/cloud-ce/infra/gcp-ce/deploy-gcp-ce.sh
```

> **Catalog on Cloud Run:** the server loads its catalog only from the container image.
> `packages/cloud-ce/Dockerfile` copies `packages/cloud-ce/catalog/` to `/data/catalog` and sets
> `CLOUD_CE_CATALOG_DIR`. `deploy-gcp-ce.sh` stops before any build when `catalog.json` or
> `catalog.json.sig` is missing or `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX` is unset, so it cannot deploy
> a healthy service with nothing to serve. To change the catalog, rebuild it and deploy again.
> The server does not read from a storage bucket. Store the private key somewhere durable and
> private afterwards; `mktemp -d` directories do not survive a reboot.

> **Cloud Run access security note:** `deploy-gcp-ce.sh` and `main.tf` default to
> **authenticated Cloud Run IAM** (`--no-allow-unauthenticated` / `allow_unauthenticated = false`).
> To intentionally expose your Cloud Run URL without GCP IAM (for example, so remote agents
> authenticate using only Cloud CE's `Authorization: Bearer <CLOUD_CE_API_KEY>` header), pass
> `--allow-unauthenticated` (or `ALLOW_UNAUTHENTICATED=true` / `allow_unauthenticated = true`).
> All `/api/v1/*` endpoints still enforce `CLOUD_CE_API_KEY` Bearer auth.

A Terraform starter is included at
[`packages/cloud-ce/infra/gcp-ce/main.tf`](packages/cloud-ce/infra/gcp-ce/main.tf).
It requires `catalog_public_key_hex` and expects `container_image` to be built after step 2
above. The GCS bucket it creates is storage for your catalog files only; the server does not
read it.

## Build, sign, and verify your own JFX catalog

### Trust & verification model

- **Server-side verification:** When `CLOUD_CE_CATALOG_DIR` contains `catalog.json`, Cloud CE
  verifies `catalog.json.sig` (under mandatory domain prefix `justfixit-catalog-v2\n`, plus
  optional Hybrid PQC v2 `catalog.json.sig.v2.json`) and verifies every package file's `sha384`
  hash on disk at startup and on static serve — refusing to start or serve if any file is
  tampered or unsigned (unless `CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true` is explicitly set for
  local development with no trusted key configured).
- **Package validation:** Every package is run through the JFX validator (schema plus the typed
  operation vocabulary) when the catalog is built and again when the server loads it, in signed
  and unsigned mode alike. A package with an unknown operation or raw shell text fails
  `catalog-cli.js build` (the error names the file) and makes the server refuse to start.
- **Endpoint verification:** The local agent (`justfixit-agent`) independently verifies
  cryptographic package signatures against its pinned trust anchor before executing any fix.

### Using the `cloud-ce-catalog` CLI

```bash
# 1. Generate a BYO Ed25519 keypair (keep catalog-private.pem offline, mode 0600).
#    Write it OUTSIDE the repository so `git add -A` can never stage the private key.
KEYS="$HOME/.justfixit-dev/keys"
mkdir -p "$KEYS" && chmod 700 "$KEYS"
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$KEYS"

# 2. Build & sign a catalog from the shipped sample fixes (or your own .jfx.json dir).
#    --sequence defaults to 1 (increment on every release); --expires-in-days defaults to 30.
node packages/cloud-ce/dist/catalog-cli.js build \
  --source packages/cloud-ce/examples/sample-fixes \
  --out ./out/catalog \
  --private-key "$KEYS/catalog-private.pem" \
  --sequence 1 \
  --expires-in-days 30

# 3. Verify signature + every package SHA-384 digest offline.
node packages/cloud-ce/dist/catalog-cli.js verify \
  --catalog ./out/catalog \
  --public-key "$KEYS/catalog-public.hex"
```

### Programmatic API (from source)

```bash
node --input-type=module -e '
import { generateSigningKeypair, buildSignedCatalog, verifyCatalogDirectory } from "./packages/cloud-ce/dist/index.js";

const keypair = generateSigningKeypair();
// Save keypair.privateKeyPem offline (chmod 0600); never commit it.
// Set CLOUD_CE_CATALOG_PUBLIC_KEY_HEX to keypair.publicKeyHex on the server,
// and embed it in your self-built agent via JUSTFIXIT_BUILD_TRUSTED_KEY_FILE.

const result = buildSignedCatalog(
  "./packages/cloud-ce/examples/sample-fixes",
  "./out/catalog",
  keypair.privateKeyPem,
);
const verified = verifyCatalogDirectory("./out/catalog", {
  catalogPublicKeyHex: keypair.publicKeyHex,
});
console.log(`Built ${result.packageCount} package(s), sha384=${result.sha384}, verified=${verified.verifiedSignature}`);
'
```

## Connect the agent, MCP server, and SDKs

### Local agent (`justfixit-agent`)

**Release builds (production):** Configure paired `self_hosted_catalog_url` (`https://`, no
embedded credentials) and `self_hosted_public_key` (64-hex Ed25519) in the root/admin-owned,
non-user-writable system `catalog-policy.json`:

- **Linux:** `/etc/justfixit/catalog-policy.json`
- **macOS:** `/Library/Application Support/JustFixItPolicy/catalog-policy.json`
- **Windows:** `%ProgramData%\JustFixItPolicy\catalog-policy.json`

```json
{
  "self_hosted_catalog_url": "https://cloud-ce.example.com",
  "self_hosted_public_key": "<64-hex-ed25519-public-key>"
}
```

**Debug / test builds (local development):** You may pass the paired environment variables
directly (loopback `http://127.0.0.1` / `http://localhost` is allowed in debug/test builds):

```bash
JUSTFIXIT_SELF_HOSTED_CATALOG_URL="http://127.0.0.1:8080" \
JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY="$(cat "$HOME/.justfixit-dev/keys/catalog-public.hex")" \
JUSTFIXIT_API_URL="http://127.0.0.1:8080" \
JUSTFIXIT_API_KEY="$CLOUD_CE_API_KEY" \
./justfixit-agent --debug
```

> **Fail-closed guarantees:**
> - In release builds, unprivileged `JUSTFIXIT_SELF_HOSTED_*` environment variables cannot replace the compiled-in trust anchor; setting them without a matching administrator-owned `catalog-policy.json` pin fails closed loudly instead of silently falling back to the official JustFixIt catalog.
> - Both `self_hosted_catalog_url` and `self_hosted_public_key` must be set together and valid; official rotation and Hybrid PQC v2 keys are never inherited into the self-hosted verifier, and anti-rollback watermarks are namespaced per catalog URL.
> - Cloud CE serves `catalog.json` (with `sequence` and `expires_at`), `catalog.json.sig` (`justfixit-catalog-v2\n` + SHA-384), `/catalog.json.sig.v2` & `/catalog.json.sig.v2.json` (Hybrid PQC v2), `sha384:` package digests, `GET /api/v1/fix/:id`, and authenticated `POST /api/v1/outcomes` for the local agent's anonymized `OutcomeRecord` reports.
> - Each `.jfx` package in your catalog must also be signed with that same key before `justfixit-agent` will cache or execute it.

### MCP server (`justfixit-mcp`)

Point [`justfixit-mcp`](https://github.com/JustFixIt-AI/justfixit-mcp) at your
running Cloud CE instance so Claude Desktop, Claude Code, or Cursor can query
your catalog and diagnosis endpoints:

```json
{
  "mcpServers": {
    "justfixit": {
      "command": "node",
      "args": ["/absolute/path/to/justfixit-mcp/packages/mcp-server/dist/index.js"],
      "env": {
        "JUSTFIXIT_API_URL": "http://127.0.0.1:8080",
        "JUSTFIXIT_API_KEY": "jfx_replace_with_your_cloud_ce_api_key"
      }
    }
  }
}
```

### JavaScript / TypeScript SDK (`packages/sdk/javascript`)

Built from source via `pnpm --filter @justfixit/sdk build` (see
[packages/sdk/javascript/README.md](packages/sdk/javascript/README.md)):

```ts
import { JustFixItClient } from "./packages/sdk/javascript/dist/index.js";

const client = new JustFixItClient({
  api_key: process.env.CLOUD_CE_API_KEY!,
  base_url: "http://127.0.0.1:8080",
});

const results = await client.search("dns");
```

### Python SDK (`packages/sdk/python`)

Install editable from source (upgrade `pip` first on older Python 3.9 toolchains; see
[packages/sdk/python/README.md](packages/sdk/python/README.md)):

```bash
cd packages/sdk/python
python3 -m pip install --upgrade pip
pip install -e ".[dev]"
pytest
```

```python
import os
from justfixit import JustFixItClient

client = JustFixItClient(
    api_key=os.environ["CLOUD_CE_API_KEY"],
    base_url="http://127.0.0.1:8080",
)
results = client.search_sync("dns")
```

## Configuration (environment variables)

| Variable | Required / Default | Meaning |
| --- | --- | --- |
| `CLOUD_CE_CONFIRMATION_SECRET` | **Required** (fails closed) | Secret (`>= 32` UTF-8 bytes, `>= 8` distinct characters) authenticating `HMAC-SHA384` single-use `/api/v1/fix/execute` confirmation tokens (backed by an in-memory approval registry; pending tokens do not survive restarts). |
| `CLOUD_CE_API_KEY` | Required unless `CLOUD_CE_API_KEYS_JSON` or `CLOUD_CE_ALLOW_ANONYMOUS=true` | Bearer token (`>= 16` chars, `>= 8` distinct characters) required on all `/api/v1/*` endpoints (use a `jfx_`-prefixed key when connecting `justfixit-mcp`). |
| `CLOUD_CE_API_KEYS_JSON` | Optional (unset) | JSON object mapping actor IDs to distinct Bearer API keys (e.g. `{"alice":"...","bob":"..."}`), each `>= 16` chars and `>= 8` distinct characters, binding confirmation tokens per actor. |
| `CLOUD_CE_ALLOW_ANONYMOUS` | `false` | Explicitly set `true` only for isolated local development without Bearer auth. When it takes effect (no API key configured) the server prints a multi-line `WARNING: INSECURE DEVELOPMENT MODE` block on stderr at startup and `/health` reports `"anonymous_access": true`. |
| `PORT` | `8080` | HTTP listen port (honored locally, in Docker, and on Cloud Run). |
| `CLOUD_CE_HOST` (or `HOST`) | `127.0.0.1` | Listen host. Defaults to loopback `127.0.0.1`; set `0.0.0.0` in Docker and Cloud Run. |
| `CLOUD_CE_CATALOG_DIR` | unset (empty catalog; `/data/catalog` in `docker-compose.yml`) | Directory containing `catalog.json`, `catalog.json.sig`, and `packages/<id>/<version>.jfx`. If set, the directory must exist and be readable or the server refuses to start (an existing directory without `catalog.json` still starts empty when no trusted key is configured). |
| `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX` | unset (required when `catalog.json` is present unless `CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true`) | 64-hex Ed25519 public key used to verify `catalog.json.sig` under `justfixit-catalog-v2\n` at startup. |
| `CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON` | unset | Optional JSON `HybridCatalogPublicKeyV2` bundle to verify `catalog.json.sig.v2.json`. |
| `CLOUD_CE_ALLOW_UNSIGNED_CATALOG` | `false` | Local-dev opt-in (`true`) to allow loading an unsigned `catalog.json` ONLY when no trusted public key is configured (package `sha384` hashes are still checked). When it takes effect the server prints a multi-line `WARNING: INSECURE DEVELOPMENT MODE` block on stderr at startup and `/health` reports `"catalog_verified": false`. |
| `OLLAMA_BASE_URL` | unset (Ollama disabled) | Optional Ollama endpoint for fallback diagnosis (SSRF-checked; cloud metadata and link-local hosts blocked). |
| `OLLAMA_MODEL` | `qwen3-coder:30b` | Local Ollama model name used when `OLLAMA_BASE_URL` is configured. |

## Community Edition vs. JustFixIt Cloud

| Capability | Self-Hosted CE (`$0`, Apache-2.0) | JustFixIt Cloud (`justfixit.ai`) |
| --- | --- | --- |
| Local Rust Agent, JFX DSL, MCP Server, SDKs | Included | Included |
| BYO Ollama + Self-Hosted `/api/v1/*` & Signed Catalog | Included | Zero-ops hosted SaaS |
| Signed & Notarized Windows / macOS Installers | Build from source | Included |
| Continuously QA-Tested Certified Fix Catalog | Author & sign your own | Included |
| Fine-Tuned Local GGUF Models & Multi-LLM Consensus | BYO models/keys | Included |
| Multi-Tenant MSP Fleet Console & Compliance Audit | Single-tenant status UI | Included (MSP / Team) |

## Repository layout

```text
justfixit-cloud-ce/
├── README.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md
├── GOVERNANCE.md, MAINTAINERS.md, SECURITY.md
├── LICENSE, LICENSE-CC-BY-SA-4.0, NOTICE, TRADEMARKS.md
├── THIRD_PARTY_NOTICES.md, sbom.cdx.json
├── docs/public/                        shared public guides (SELF_HOSTING, INSTALL, DEVELOP_JFX, …)
└── packages/
    ├── cloud-ce/                       @justfixit/cloud-ce server, catalog CLI, sample fixes, Docker Compose, GCP CE starter
    ├── sdk/
    │   ├── javascript/                 @justfixit/sdk TypeScript/JavaScript REST client & IoT ExecutionAgent plugins
    │   └── python/                     justfixit Python REST client
    ├── signing/                        @justfixit/signing Ed25519 & Hybrid PQC v2 helpers
    ├── jfx-lang/                       JFX schema, parser, validator, signature contract
    ├── shared-types/                   shared TypeScript domain types
    └── ai-providers/                   optional multi-provider / Ollama model router
```

## OSS Operator & Volunteer Guides

Start at the **[OSS Ecosystem Guides Hub](docs/public/OSS_ECOSYSTEM_GUIDES.md)** — every role works with **zero official JustFixIt signing keys**:

| Guide | What It Covers | Status |
| --- | --- | --- |
| [Volunteer Signed Read-Only Mirror (`OSS-1`)](docs/public/VOLUNTEER_MIRROR.md) | Zero-trust CDN mirror (`@justfixit/mirror-node`, ~2.4 MB disk) | PR open (`cloud-ce#21`) |
| [BYO-LLM Fix Drafting (`OSS-2`)](docs/public/BYO_LLM_FIX_DRAFTING.md) | Draft unsigned JFX 1.0 fixes with Ollama / OpenAI / Anthropic / Gemini (`jfx draft`) | PR open (`jfx#39`) |
| [Small Business Private Repair Hub (`OSS-3`)](docs/public/SMALL_BUSINESS.md) | Fleet-only hub with canary rollouts, `0600` audit logs & MDM scripts | PR open (`cloud-ce#22`) |
| [Community Catalog Taps (`OSS-4`)](docs/public/COMMUNITY_TAPS.md) | Homebrew-style opt-in niche catalogs (`tap-init` / `tap-verify`); not active in the agent yet | Phase 1 PR open (`cloud-ce#23`) |
| [Independent Transparency Witness (`OSS-5`)](docs/public/TRANSPARENCY_WITNESS.md) | Hash-chained equivocation/rollback/parity watchdog (`@justfixit/witness-node`) | PR open (`cloud-ce#24`) |
| [Ephemeral Sandbox PR Test Runners (`OSS-6`)](docs/public/SANDBOX_PR_RUNNERS_ROADMAP.md) | Open RFC / help-wanted 4-phase roadmap ([`cloud-ce#26`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/issues/26)) | Help Wanted (RFC) |

## Contributing, security, and license

### How to Contribute & Submit a PR

Contributions are welcome under Apache License 2.0 (no CLA required).

1. **Fork & clone** `JustFixIt-AI/justfixit-cloud-ce`, then create a focused branch.
2. **Make your change** with deterministic offline unit tests (never commit API keys, private signing keys, or credentials).
3. **Run checks locally** before opening a pull request:
   ```bash
   pnpm install --frozen-lockfile
   pnpm build
   pnpm test
   # If you touched packages/sdk/python:
   # python3 -m pip install -e "packages/sdk/python[dev]" && pytest packages/sdk/python/tests
   ```
4. **Sign off every commit with DCO 1.1** (`git commit -s` adds the required `Signed-off-by:` trailer per the [Developer Certificate of Origin 1.1](https://developercertificate.org/)).
5. **Open a pull request** against `main`. Fork-safe public CI validates Node workspaces (Linux, macOS, Windows), Python SDK tests, Docker/Compose configs, secret scanning (`gitleaks`), markdown link/anchor integrity, and dependency review before maintainer review.

See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for full details.

### Security reporting

Never open a public issue for a vulnerability. Use GitHub Private Vulnerability Reporting (**Security** tab → **Report a vulnerability**) or email `security@justfixit.ai`. See [SECURITY.md](SECURITY.md).

## Community Catalog Taps (OSS-4)

Publish or opt into Homebrew-style third-party JFX 1.0 fix catalogs using your own Ed25519 key (zero official key sharing, namespace-scoped; not active yet: the agent validates tap settings but installs nothing from a tap) — see [`docs/public/COMMUNITY_TAPS.md`](docs/public/COMMUNITY_TAPS.md) for `cloud-ce-catalog tap-init` / `tap-verify` and the 3-phase roadmap.

## Small Business & Team Private Repair Hub (OSS-3)

Running JustFixIt.AI for a small business, school, homelab fleet, or MSP? See [`docs/public/SMALL_BUSINESS.md`](docs/public/SMALL_BUSINESS.md) for the 10-minute guide covering:
- Offline company Ed25519 signing keys & canary rollouts (`--ring canary`, `--rollout-pct`, `--revoke`)
- Per-technician API keys (`CLOUD_CE_API_KEYS_JSON`) & persistent `0600` JSONL audit logs (`CLOUD_CE_DATA_DIR`)
- Spreadsheet-safe CSV / JSON audit exports (`GET /api/v1/audit/outcomes?format=csv`)
- Turnkey Intune / GPO / Jamf / Ansible pinning scripts (`cloud-ce-catalog fleet-policy`)

## Ephemeral Sandbox PR Test Runners (OSS-6 Roadmap — Help Wanted)

Want to help verify community JFX 1.0 fix PRs across real OS images without handing signing keys or GitHub tokens to volunteer runners? See [`docs/public/SANDBOX_PR_RUNNERS_ROADMAP.md`](docs/public/SANDBOX_PR_RUNNERS_ROADMAP.md) for the 7 non-negotiable security invariants, v1 Ed25519-signed wire schemas (`RunnerIdentityV1`, `SandboxWorkUnitV1`, `SandboxAttestationV1`), and the 4-phase contributor pickup plan (Phase 1 local `jfx sandbox-test` harness is the best starting point).

## Run an Independent Transparency Witness (OSS-5)

Independently audit JustFixIt.AI signed catalog releases, detect split-view/equivocation, rollbacks, alias parity drift, mirror divergence, and catalog expiry using [`packages/witness-node/`](packages/witness-node/README.md) (`@justfixit/witness-node`, Apache-2.0, zero runtime dependencies):

```bash
cd packages/witness-node
docker compose up -d --build
# or run one-shot verification via Node.js 22+:
node dist/cli.js once \
  --primary https://updates.justfixit.ai \
  --manifest-alias https://justfixit.ai/downloads/manifest.json \
  --log ./witness-log.jsonl
```

## Run a Volunteer Mirror Node (OSS-1)

Want to help JustFixIt.AI without running a full Cloud CE server or holding any keys? [`packages/mirror-node/`](packages/mirror-node/README.md) ships a **zero-trust, zero-runtime-dependency** signed read-only catalog mirror (~2.4 MB for the live 320-package catalog):

```sh
cd packages/mirror-node

# Localhost-only mirror (binds 127.0.0.1:8090)
docker compose up -d --build

# Public HTTPS mirror with automatic Caddy TLS certificate
MIRROR_DOMAIN=mirror.your-domain.org docker compose --profile caddy up -d --build

# Independently verify any mirror URL (zero-trust health crawler)
node dist/cli.js check --url https://mirror.your-domain.org
```

Mirrors hold **zero private signing keys** — every catalog, revocation list, and `.jfx` package is verified against JustFixIt's pinned public key (`PRIMARY_SIGNING_KEY`) before promotion and again fail-closed by `justfixit-agent`. Users opt in via `JUSTFIXIT_CATALOG_MIRRORS=https://mirror.your-domain.org`.

### Published Licenses & Governance

| Document / Resource | Purpose |
| --- | --- |
| [LICENSE](LICENSE) | Apache License 2.0 for source code |
| [LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0) | CC-BY-SA-4.0 license for community JFX fix catalog packages ([policy](docs/public/CATALOG_LICENSE_POLICY.md)) |
| [NOTICE](NOTICE) | Required Apache-2.0 attribution notices |
| [TRADEMARKS.md](TRADEMARKS.md) | Brand and trademark usage rules |
| [GOVERNANCE.md](GOVERNANCE.md) | Project governance, decision-making, and release process |
| [MAINTAINERS.md](MAINTAINERS.md) | Active maintainers and review ownership |
| [SECURITY.md](SECURITY.md) | Coordinated vulnerability disclosure policy |
| [https://justfixit.ai/support](https://justfixit.ai/support) | Support channels and community help |
| [https://legal.justfixit.ai](https://legal.justfixit.ai) | Terms of Service, Privacy Policy, and Legal FAQ |

Third-party dependency notices and CycloneDX SBOM are published in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [sbom.cdx.json](sbom.cdx.json).

### License

Apache License 2.0 for source code — see [LICENSE](LICENSE), [NOTICE](NOTICE), and
[TRADEMARKS.md](TRADEMARKS.md). Community JFX fix catalog packages use
[CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0); see
[docs/public/CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md).

<div align="center"><sub>Copyright 2026 JustFixIt.AI LLC.</sub></div>
