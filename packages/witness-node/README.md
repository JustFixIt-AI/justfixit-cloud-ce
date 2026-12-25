# `@justfixit/witness-node` — Independent Transparency Witness (OSS-5)

Run a **zero-trust, zero-dependency** watchdog that independently verifies JustFixIt.AI signed catalog releases, monitors parity across release aliases and volunteer mirrors, and maintains a tamper-evident hash-chained audit log (`witness-log.jsonl`).

- **Zero signing keys required:** Pure read-only observer using the pinned official Ed25519 catalog key (`14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc`).
- **Zero runtime dependencies:** Pure Node.js 22+ built-ins (`node:crypto`, `node:dns/promises`, `node:fs`, `node:net`).
- **Tamper-evident log:** Every check appends to a `0600` SHA-256 hash-chained `witness-log.jsonl` (refusing symlinks and failing closed if tampered).

Architecture & threat model: `ADR-033` (`@justfixit/witness-node`, OSS-5).

## Quickstart (Docker)

```sh
docker compose up -d --build
docker compose logs -f witness
```

## Quickstart (Node.js 22+ CLI)

```sh
# Build once
tsc

# 1. Run one check (primary CDN + manifest alias parity)
node dist/cli.js once \
  --primary https://updates.justfixit.ai \
  --manifest-alias https://justfixit.ai/downloads/manifest.json \
  --log ./witness-log.jsonl

# 2. Cross-check volunteer mirrors and send SSRF-guarded webhook alerts
node dist/cli.js once \
  --primary https://updates.justfixit.ai \
  --manifest-alias https://justfixit.ai/downloads/manifest.json \
  --mirror https://mirror.example.org \
  --webhook-url https://hooks.example.org/alerts \
  --log ./witness-log.jsonl

# 3. Verify the hash chain independently
node dist/cli.js verify-log --log ./witness-log.jsonl

# 4. Run continuously every hour (the interval must be at least 1 second)
node dist/cli.js watch --interval-seconds 3600 --log ./witness-log.jsonl
```

## Exit Codes

| Command | `0` | `2` | `1` |
| :--- | :--- | :--- | :--- |
| `once` | Clean (warnings allowed) | Critical alert detected | Operational error or tampered log |
| `verify-log` | Hash chain intact | Hash chain invalid/tampered | Missing or unreadable log file |

## What It Detects

| Alert Code | Severity | Meaning |
| :--- | :--- | :--- |
| `EQUIVOCATION_SAME_SEQUENCE` | critical | Same `sequence` seen with a different `catalog.json` SHA-256 |
| `ROLLBACK_DETECTED` | critical | `sequence` strictly less than previous max recorded in log |
| `INVALID_CATALOG_SIGNATURE` | critical | Missing or invalid Ed25519 signature on `catalog.json` |
| `INVALID_REVOCATIONS_SIGNATURE` | critical | `revocations.json` present without valid Ed25519 signature |
| `INVALID_POINTER_SIGNATURE` | critical | `pointer.json` missing `.sig`, invalid, expired, or rolled back |
| `MANIFEST_SHA256_MISMATCH` | critical | `manifest.json` catalog SHA-256 disagrees with fetched `catalog.json` |
| `MANIFEST_ALIAS_PARITY_DRIFT` | critical | Alias manifest disagrees with primary on catalog directory or SHA-256, or its SHA-256 is missing or malformed |
| `REVOCATIONS_WITHHELD` | critical | The primary serves its catalog but not `revocations.json` or its `.sig` (404, other HTTP status, network error or timeout) although the log holds an earlier verified list, from the primary or (for entries written by this version) a mirror (repeats until both are served again) |
| `REVOCATIONS_ROLLBACK` | critical | Validly signed `revocations.json` has a lower `sequence` than the highest verified one in the log or, for the primary, on a mirror in the same check; the log includes lists seen on mirrors (repeats until corrected; a mirror that lags on the catalog too only gets `MIRROR_STALE`) |
| `REVOCATIONS_EQUIVOCATION` | critical | Validly signed `revocations.json` differs from the first one recorded at the same `sequence` (repeats until corrected) |
| `INVALID_REVOCATIONS_SEQUENCE` | critical / warning | Validly signed `revocations.json` has no positive integer `sequence`: critical once a sequenced list is in the log, otherwise a warning |
| `POINTER_WITHHELD` | warning | `pointer.json` returns 404 although the last recorded check verified it (reported once) |
| `MIRROR_DIVERGENCE` | critical | Mirror serves a different `catalog.json` SHA-256 at the same `sequence` |
| `POINTER_MISMATCH` | critical | Signed `pointer.json` sequence or catalog directory disagrees with the manifest/catalog it points to |
| `INVALID_CATALOG_SEQUENCE` | critical | A signed primary or mirror catalog has a missing, non-positive or non-integer `sequence` (defeats rollback detection) |
| `LOG_INTEGRITY_FAILURE` | critical | The log could not be appended (changed since verification / locked) |
| `CATALOG_EXPIRED` | critical | `expires_at` is missing, invalid, or in the past |
| `ENDPOINT_UNREACHABLE` | critical / warning | Primary (critical) or mirror/pointer (warning) failed, or revocations failed with no verified list in the log yet (warning) |
| `CATALOG_EXPIRING_SOON` | warning | `expires_at` is within `--expiry-warn-days` (default `30`) |
| `MIRROR_STALE` | warning | Mirror serves an older valid `sequence` than primary |

Log entries written before `revocations_sequence` was added still verify, but they hold no sequence to compare with. After an upgrade, the rollback and equivocation checks on `revocations.json` start from the next verified list, so compare the `revocations_sequence` of the first new entry with the published list once.

## License

Apache License 2.0
