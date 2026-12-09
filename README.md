# JustFixIt Cloud Community Edition (`justfixit-cloud-ce`)

Self-hostable Apache-2.0 Community Edition management server, BYO Ed25519
catalog signer, JavaScript/TypeScript & Python SDKs, Docker Compose homelab
starter, and Bring-Your-Own-GCP Cloud Run Free-Tier template for JustFixIt.AI.

> **Status: source preview.** This repository is a curated snapshot of the
> JustFixIt source, exported from source commit `9c919ec552a6`. Repository
> history is not published. See
> [docs/public/RELEASE_STATUS.md](docs/public/RELEASE_STATUS.md) and
> [docs/public/SELF_HOSTING.md](docs/public/SELF_HOSTING.md).

## Contents

- [What JustFixIt is](#what-justfixit-is)
- [Quick start (3 ways to run)](#quick-start-3-ways-to-run)
- [Build and sign your own JFX catalog](#build-and-sign-your-own-jfx-catalog)
- [Connect the agent, MCP server, and SDKs](#connect-the-agent-mcp-server-and-sdks)
- [Configuration (environment variables)](#configuration-environment-variables)
- [Community Edition vs. JustFixIt Cloud](#community-edition-vs-justfixit-cloud)
- [Repository layout](#repository-layout)
- [Contributing, security, and license](#contributing-security-and-license)

## What JustFixIt is

JustFixIt diagnoses and repairs problems on **Windows 10/11 (primary), macOS,
and Linux** using cryptographically signed, zero-shell JFX fix packages. Four
public Apache-2.0 GitHub repositories plus an optional managed cloud service:

| Piece | Repository | What it does |
| --- | --- | --- |
| Local agent and desktop app | [`JustFixIt-AI/justfixit-agent`](https://github.com/JustFixIt-AI/justfixit-agent) | Rust engine that scans the machine, verifies Ed25519 signatures, backs up, executes pure-Rust native actions, and rolls back on failure. |
| JFX toolkit | [`JustFixIt-AI/justfixit-jfx`](https://github.com/JustFixIt-AI/justfixit-jfx) | TypeScript schema, parser, validator, `--dry-run` planner, and signing helpers for authoring JFX fix packages. |
| MCP server | [`JustFixIt-AI/justfixit-mcp`](https://github.com/JustFixIt-AI/justfixit-mcp) | Exposes JustFixIt diagnostics and consent-gated repair tools to Claude Desktop, Claude Code, Cursor, and custom MCP clients. |
| Self-hostable Cloud CE & SDKs (this repo) | [`JustFixIt-AI/justfixit-cloud-ce`](https://github.com/JustFixIt-AI/justfixit-cloud-ce) | Single-tenant Apache-2.0 `/api/v1/*` server (Docker & BYO-GCP Free Tier), BYO Ed25519 catalog tools, and JS/TS & Python SDKs. |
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

### Option 1: Docker Compose + Local Ollama (5-minute homelab)

```bash
git clone https://github.com/JustFixIt-AI/justfixit-cloud-ce.git
cd justfixit-cloud-ce/packages/cloud-ce
export CLOUD_CE_API_KEY="$(openssl rand -hex 32)"
docker compose --profile ollama up -d
curl -s http://127.0.0.1:8080/health
```

Leave `--profile ollama` off if you already run Ollama on your host or want
signed-catalog-only lookup with zero AI inference.

### Option 2: From source (Node 24 + pnpm)

```bash
git clone https://github.com/JustFixIt-AI/justfixit-cloud-ce.git
cd justfixit-cloud-ce
corepack enable
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

Start the server locally (fails closed on `/api/v1/*` unless `CLOUD_CE_API_KEY`
is set):

```bash
CLOUD_CE_API_KEY="jfx_local_ce_key" \
CLOUD_CE_CATALOG_DIR="./out/catalog" \
node packages/cloud-ce/dist/index.js
```

### Option 3: Bring-Your-Own Google Cloud (Cloud Run Free Tier, `$0` at idle)

Deploy into **your own** GCP project with `min_instance_count = 0` (`$0` at
idle) and `max_instances = 1` (single instance preserves in-memory single-use
confirmation tokens):

```bash
# Store your CLOUD_CE_API_KEY in a secret inside YOUR GCP project first, then deploy:
cd packages/cloud-ce/infra/gcp-ce
GCP_PROJECT="your-gcp-project-id" \
CLOUD_CE_API_KEY_SECRET="justfixit-cloud-ce-api-key" \
./deploy-gcp-ce.sh
```

A Terraform starter is also included at `packages/cloud-ce/infra/gcp-ce/main.tf`.

## Build and sign your own JFX catalog

Generate your own Ed25519 signing keypair and build a signed static catalog from
your `.jfx` files (`catalog.json` + `packages/<id>/<version>.jfx`):

```ts
import { generateSigningKeypair, buildSignedCatalog } from "@justfixit/cloud-ce";

const keypair = generateSigningKeypair();
// Save keypair.privateKeyPem offline (chmod 0600); never commit it.
// Embed keypair.publicKeyHex into your self-built agent via JUSTFIXIT_BUILD_TRUSTED_KEY_FILE.

const result = buildSignedCatalog("./my-fixes", "./out/catalog", keypair.privateKeyPem);
console.log(`Built ${result.packageCount} packages, sha256=${result.sha256}`);
```

## Connect the agent, MCP server, and SDKs

### Local agent (`justfixit-agent`)

```bash
JUSTFIXIT_API_URL="http://127.0.0.1:8080" \
JUSTFIXIT_API_KEY="jfx_local_ce_key" \
JUSTFIXIT_CATALOG_URL="http://127.0.0.1:8080/catalog.json" \
JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX="<your-64-hex-public-key>" \
./justfixit-agent --debug
```

> **Note:** Loopback `http://127.0.0.1` catalog URLs are permitted in debug
> builds of `justfixit-agent`; release builds require HTTPS (e.g., behind TLS or
> Cloud Run).

### MCP server (`justfixit-mcp`)

Point [`justfixit-mcp`](https://github.com/JustFixIt-AI/justfixit-mcp) at your
running Cloud CE instance so Claude Desktop, Claude Code, or Cursor can query
your catalog and diagnosis endpoints:

```json
{
  "mcpServers": {
    "justfixit": {
      "command": "node",
      "args": ["/absolute/path/to/justfixit-mcp/packages/mcp-server/dist/server.js"],
      "env": {
        "JUSTFIXIT_API_URL": "http://localhost:8080",
        "JUSTFIXIT_API_KEY": "jfx_local_ce_key"
      }
    }
  }
}
```

### JavaScript / TypeScript SDK (`@justfixit/sdk`)

```ts
import { JustFixItClient } from "@justfixit/sdk";

const client = new JustFixItClient({
  api_key: process.env.CLOUD_CE_API_KEY!,
  base_url: "http://127.0.0.1:8080",
});

const results = await client.search("dns");
```

### Python SDK (`justfixit`)

```python
from justfixit import JustFixItClient

client = JustFixItClient(
    api_key="jfx_local_ce_key",
    base_url="http://127.0.0.1:8080",
)
results = client.search_sync("dns")
```

## Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port (honored locally, in Docker, and on Cloud Run). |
| `CLOUD_CE_API_KEY` | unset (fails closed) | Bearer token required on all `/api/v1/*` endpoints (use a `jfx_`-prefixed key when connecting `justfixit-mcp`). |
| `CLOUD_CE_ALLOW_ANONYMOUS` | `false` | Explicitly set `true` only for isolated local development without Bearer auth. |
| `CLOUD_CE_CONFIRMATION_SECRET` | random per-process | Optional HMAC secret (`>= 32` bytes) for single-use `/api/v1/fix/execute` confirmation tokens. |
| `CLOUD_CE_CATALOG_DIR` | unset (empty catalog; `/data/catalog` in `docker-compose.yml`) | Directory containing `catalog.json` and signed `packages/<id>/<version>.jfx` files (served at `GET /catalog.json`). |
| `OLLAMA_BASE_URL` | unset (Ollama disabled; `http://ollama:11434` in `docker-compose.yml`) | Optional Ollama endpoint for fallback diagnosis (SSRF-checked; cloud metadata IPs blocked). |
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
├── README.md, CONTRIBUTING.md
├── LICENSE, NOTICE, TRADEMARKS.md
├── THIRD_PARTY_NOTICES.md, sbom.cdx.json, EXPORT_MANIFEST.json
├── docs/public/                        shared public guides (SELF_HOSTING, INSTALL, DEVELOP_JFX, …)
└── packages/
    ├── cloud-ce/                       @justfixit/cloud-ce server, Ed25519 catalog tools, Docker Compose, GCP CE starter
    ├── sdk/
    │   ├── javascript/                 @justfixit/sdk TypeScript/JavaScript REST client
    │   └── python/                     justfixit Python REST client
    ├── jfx-lang/                       JFX schema, parser, validator, signature contract
    ├── shared-types/                   shared TypeScript domain types
    └── ai-providers/                   optional multi-provider / Ollama model router
```

## Contributing, security, and license

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/public/CONTRIBUTING.md](docs/public/CONTRIBUTING.md). All commits require a [DCO 1.1](https://developercertificate.org/) `Signed-off-by:` trailer (`git commit -s`); no CLA is required.
- **Security:** Never open a public issue for a vulnerability. Use GitHub Private Vulnerability Reporting (**Security** tab → **Report a vulnerability**) or email `security@justfixit.ai`. See [SECURITY.md](https://github.com/JustFixIt-AI/.github/blob/main/SECURITY.md).
- **License:** Apache License 2.0 — see [LICENSE](LICENSE), [NOTICE](NOTICE), and [TRADEMARKS.md](TRADEMARKS.md). Third-party dependency notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [sbom.cdx.json](sbom.cdx.json).

Copyright 2026 JustFixIt.AI LLC.
