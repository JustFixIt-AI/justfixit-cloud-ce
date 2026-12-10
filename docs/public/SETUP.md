# Build `justfixit-cloud-ce` from source

Anyone can clone, build, test, and self-host `justfixit-cloud-ce` and the
JustFixIt SDKs on their own machine. No maintainer credential, cloud account,
signing key, or worker-farm access is needed. See
[release status](RELEASE_STATUS.md#how-changes-are-checked) for how public CI
checks this repository.

> The maintainers' worker farm and hardware labs are private and are not part of
> the open-source release. See
> [the guide hub](README.md#worker-farm-and-labs-are-not-part-of-the-open-source-release).

What was verified on which platform is recorded in
[release status](RELEASE_STATUS.md#what-the-build-guide-was-verified-on).

## Components in this repository

| Package | Path | What you get |
| --- | --- | --- |
| `@justfixit/cloud-ce` | `packages/cloud-ce` | Self-hostable `/api/v1/*` server, BYO signed catalog tools, Docker Compose & GCP Cloud Run templates |
| `@justfixit/sdk` | `packages/sdk/javascript` | TypeScript/JavaScript API client + 4 reference IoT `ExecutionAgent` plugins |
| `justfixit` (Python) | `packages/sdk/python` | Python API client |
| Workspace deps | `packages/jfx-lang`, `packages/signing`, `packages/ai-providers`, `packages/shared-types` | Local JFX validation, Ed25519 / Hybrid PQC v2 signing, and AI provider router |

## Supported build machines

- **Node.js:** **Node 22–26** (`engines`: `node >= 22`).
- **Package manager:** Standalone **`pnpm` 10** (`packageManager`: `pnpm@10.34.5`).
  Corepack was removed in Node 25+; install standalone `pnpm` once with
  `npm install -g pnpm@10` (standalone `pnpm` honors `packageManager`
  automatically).
- **Python (optional, for Python SDK):** Python 3.9+ with current `pip`.
- **Docker (optional, for Compose deployment):** Docker Engine + Compose v2.

| Platform | Status |
| --- | --- |
| macOS arm64 | **Verified** |
| Linux x86_64 | **Verified** (CI) |
| Windows x86_64 | Unverified locally (standard Node/pnpm commands) |

## 1. Install prerequisites

Install Git and **Node 22–26** from [nodejs.org](https://nodejs.org) (or your
OS package manager), then install standalone `pnpm`:

```sh
npm install -g pnpm@10
node --version   # v22.x through v26.x
pnpm --version   # 10.34.5
```

## 2. Clone, build, and test

```sh
git clone https://github.com/JustFixIt-AI/justfixit-cloud-ce.git
cd justfixit-cloud-ce
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

`pnpm test` runs all TypeScript workspace test suites offline (`@justfixit/cloud-ce`,
`@justfixit/sdk`, `@justfixit/jfx-lang`, `@justfixit/signing`, and
`@justfixit/ai-providers`).

To test the Python SDK:

```sh
cd packages/sdk/python
python3 -m pip install --upgrade pip
python3 -m pip install -e ".[dev]"
pytest
```

## 3. Start Cloud CE locally

Cloud CE binds to loopback `127.0.0.1` by default (override with
`CLOUD_CE_HOST`) and requires both `CLOUD_CE_API_KEY` and a `>= 32`-byte
`CLOUD_CE_CONFIRMATION_SECRET`:

```sh
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
export PORT="8080"
node packages/cloud-ce/dist/index.js
```

Verify health:

```sh
curl -s http://127.0.0.1:8080/health
```

## 4. Build and sign your own `.jfx` catalog (cross-platform)

Using the built `@justfixit/cloud-ce` module directly from source (works on
macOS, Linux, and Windows without OpenSSL CLI Ed25519 issues):

```sh
CATALOG_OUT="$(mktemp -d)"
node --input-type=module -e '
import { generateSigningKeypair, buildSignedCatalog } from "./packages/cloud-ce/dist/index.js";
const outDir = process.argv[1];
const kp = generateSigningKeypair();
const result = buildSignedCatalog("./fixtures/packages", outDir, kp.privateKeyPem);
console.log(`Built ${result.packageCount} packages into ${outDir}, sha384=${result.sha384}`);
console.log("Public key (64 hex):", kp.publicKeyHex);
' "$CATALOG_OUT"
```

Store `kp.privateKeyPem` securely outside the repository (`chmod 0600`) and
never commit private keys. See [SELF_HOSTING.md](SELF_HOSTING.md) and
[release status](RELEASE_STATUS.md).

## Troubleshooting

- `env: corepack: No such file or directory`: Node 25+ removed Corepack. Run
  `npm install -g pnpm@10` instead.
- `CLOUD_CE_CONFIRMATION_SECRET ... at least 32 bytes`: set a random `>= 32`-byte
  secret before starting Cloud CE (`export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"`).
- `pip install -e ".[dev]"` fails on older pip: run `python3 -m pip install --upgrade pip` first.
- Do not hand-edit `pnpm-lock.yaml` to make setup pass; open an issue with the
  full command output.
