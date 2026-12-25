# `@justfixit/mirror-node` — Volunteer Signed Read-Only Mirror (OSS-1)

Run a **zero-trust, zero-dependency** JustFixIt.AI catalog mirror on any spare Linux box, homelab server, or VPS in under 2 minutes.

- **Zero signing keys required:** Mirrors never hold private keys and cannot alter or forge fixes. Every artifact is cryptographically verified by the mirror before promotion **and** again fail-closed by `justfixit-agent`.
- **Tiny footprint:** ~2.4 MB disk for the live 320-package signed JFX catalog (plus any historical immutable snapshots you retain); incremental sync skips already-verified immutable `.jfx` files.
- **Zero runtime dependencies:** Pure Node.js 22+ built-ins (`node:crypto`, `node:http`, `node:fs`).

See [`ADR-029`](https://github.com/JustFixIt-AI/justfixit-cloud-ce#run-a-volunteer-mirror-node-oss-1) for the full threat model and protocol design.

## Quickstart (Docker + Automatic HTTPS)

```sh
# Localhost-only test mirror (binds 127.0.0.1:8090)
docker compose up -d --build

# Check health & cryptographic signature verification
curl -s http://127.0.0.1:8090/health

# Public HTTPS mirror with automatic Caddy TLS certificate
MIRROR_DOMAIN=mirror.your-domain.org docker compose --profile caddy up -d --build
```

## Quickstart (Node.js 22+ CLI)

```sh
# Build once
npm exec tsc

# 1. One-shot verified sync into ./data
node dist/cli.js sync --upstream https://updates.justfixit.ai --data-dir ./data

# 2. Run hardened read-only server (re-syncs every 6 hours)
node dist/cli.js serve --data-dir ./data --host 127.0.0.1 --port 8090 --sync-interval-seconds 21600

# 3. Independently verify any live mirror (zero-trust health crawler)
node dist/cli.js check --url https://mirror.your-domain.org
```

## Using a Mirror in `justfixit-agent`

Operators and users can opt in to one or more verified read-only mirrors as a 5xx/outage fallback behind the authoritative CDN (`https://updates.justfixit.ai`):

```sh
export JUSTFIXIT_CATALOG_MIRRORS="https://mirror.your-domain.org"
```

## What Is Guaranteed

| Guarantee | How It Is Enforced |
| :--- | :--- |
| No tampered catalogs | Ed25519 signature check (`justfixit-catalog-v1\n` / `v2\n \|\| SHA384`) before promotion & on every client |
| No tampered `.jfx` packages | Constant-time `sha256:` / `sha384:` digest check + per-package signature verification in the agent |
| No unverified manifest | `manifest.json` is served only with a valid Ed25519 `manifest.json.sig` (`justfixit-manifest-v1\n`) and only when its catalog URL, directory, SHA-256, and optional catalog `sequence` match the verified catalog and its own optional `sequence` / `expires_at` are neither rolled back nor expired; otherwise `404`. Expiry is checked at each sync and by `check`, not on every request |
| No rollback / freeze attacks | Monotonic `sequence >= previousSequence` and `expires_at > now` enforced on every sync |
| No path traversal / symlink escapes | Rejects `..`, `%2e`, `%2f`, `%5c`; validates `realpathSync` stays inside `dataDir` |
| Strictly read-only HTTP | Only `GET`, `HEAD`, `OPTIONS` allowed (`405` for everything else) |
| Last-known-good preserved | Failed syncs leave the previously verified snapshot and `/health` intact |

## License

Apache License 2.0

## Operational notes

- `catalog/current` is a symlink to an immutable generation directory under `catalog/generations/`, swapped atomically on each verified sync (POSIX; use the provided Docker image on Windows).
- `/health` returns `503` when the active catalog has expired.
- `check` bounds every response (16 MiB) and fails on an empty catalog or a skipped sample-package check.
- `pointer.json` errors other than `404` abort the sync and keep the previous verified snapshot.
- If upstream publishes `manifest.json` without `manifest.json.sig`, the sync logs a warning, continues, and `/manifest.json` returns `404`. When there is no signed `pointer.json`, the unsigned manifest is used only to discover the catalog directory; the catalog itself must still pass every signature, sequence, and expiry check.
- A `manifest.json.sig` that does not verify, or a signed manifest that is expired, rolled back, or disagrees with the verified catalog, aborts the sync and keeps the previous verified snapshot.
- `mirror-status.json` records `manifest_sha256` for a verified manifest. A manifest stored by an older version has no such record and is not served, even before the first new sync.
- `mirror-status.json` keeps `manifest_sequence`, the watermark of the last signed manifest, even while upstream serves an unsigned one.
- `manifest.json.sig` is a detached hex signature over `justfixit-manifest-v1\n` plus the raw `manifest.json` bytes. A signature embedded in the manifest (`ed25519_sig`) is not read; such a manifest without a valid `manifest.json.sig` counts as unsigned.
- `check` looks for a manifest at `/manifest.json`, `/catalog/current/manifest.json`, and `/releases/<active dir>/manifest.json` (the last only when `mirror-status.json` names the directory). It fails if any of them is unsigned, badly signed, expired, or mismatched, or names a directory that does not hold the verified catalog; a `404` is fine.
