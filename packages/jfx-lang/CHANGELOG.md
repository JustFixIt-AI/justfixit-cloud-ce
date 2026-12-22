# Changelog

All notable changes to justfixit.AI JFX Language are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Added

- **Deterministic PowerShell / Bash to JFX 1.0 Converter (`convertScriptToJfx`, `convertScriptToJfxDraft`, `jfx convert`):** Added a pure TypeScript, zero-extra-dependency script converter (`src/converter-core.ts`, `src/converter.ts`, browser subpath `@justfixit/jfx-lang/converter-browser`) and `jfx convert <script.ps1|script.sh>` CLI subcommand (`--platform`, `--lang`, `--id`, `--name`, `--out`, `--strict`). Deterministically maps safe PowerShell and Bash remediation commands into valid JFX 1.0 operations, synthesizes reverse `rollback.steps` (plus pre-flight `BACKUP_FILE` for `DELETE_FILE`), `verification.success_criteria`, and RFC 8785 `signatures.content_hash`, verifies every output against `validatePackage()` and `dryRunPackage()`, and rejects symlinks, oversized (>256 KiB) scripts, pipes, subshells, control-flow blocks, arbitrary shell/process execution, wildcards, recursive deletes, and denied paths/hives fail-closed.

---

## [0.2.0-preview] - 2026-12-09

### Security

- **`justfix` CLI Fail-Closed Parity:** Flipped `packages/jfx-lang/src/justfix.ts` to dry-run by default (`--execute` required for real execution; conflicting `--dry-run --execute` rejected), removed `--auto-approve` and default-yes `[Y/n]` prompting (now requires explicit `"yes"` on a TTY and fails closed non-interactively), and removed the `fixtures/dev-trusted-pubkey.hex` trust fallback completely (uses `--trusted-key <hex|path>`, `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or bundled `config/trust/jfx-production-public-key.hex`).
- **Dry-Run `content_hash` Integrity Check:** `jfx` (`cli.ts`) and `justfix` now verify declared `signatures.content_hash` against `computeContentHash(pkg)` during dry-run preview and exit non-zero with a clear diagnostic if tampered.
- **Post-Gate `Mode: REAL` Banner & Validator Guard:** `cli.ts` now prints `Mode: REAL` only after schema, step, cryptographic signature, and human confirmation gates succeed. `validator.ts` and `parser.ts` now return structured validation errors when a step omits `op`, uses legacy `action`, or supplies a non-string operation instead of throwing `Cannot read properties of undefined (reading 'trim')`.

### Added

- **Cross-Platform Pure `node:crypto` Signing Subcommands:** Added `jfx keygen --out <dir>`, `jfx sign <pkg.json> --private-key <path> [--out <path>]`, and `jfx verify <pkg.json> --trusted-key <hex|path>` (supporting `.hex` and PEM keys) with zero `openssl` dependency across macOS, Linux, and Windows.

### Fixed

- **Invalid/malformed signature is a hard error (VAL-01)** — `validatePackage` now hard-rejects a package that claims a vendor/platform signature whose value is malformed: missing/empty `signer`/`signature`, non-string `certificate`, or a `signature` value that is not valid hex (a tampered/garbage signature that could never cryptographically verify). Previously such a package passed validation as a non-blocking warning (fail-open). A well-formed signature, and an unsigned package (only `content_hash`, no vendor/platform block — eligible for server-side signing at ingest, SIGN-03), both still pass. Full cryptographic verification against trusted public keys lives in `verifyPackage` / `verifyPackageHybridV2` and the Rust `load_verified` runtime.
- **Fixture catalog failure reporting (VAL-06)** — `fixture-catalog.ts` no longer silently drops malformed packages via `catch { continue }`. Loading failures (unreadable directory, unparseable JSON, malformed package shape) are now classified (`directory` / `read` / `parse` / `schema`), logged to `console.error` with the offending file + package id + reason, and recorded in a package-level failure report. New `loadFixtureCatalogWithReport()` returns `{ catalog, failures }`; `loadFixtureCatalog()` stays backward-compatible (returns `FixtureSummary[]`) while still logging failures. Valid packages are always cataloged — one bad package never aborts the catalog.

---

## [0.1.0] - 2026-03-19

### Added

- **JFX Parser** — Full operation vocabulary (30+ operations: DIAGNOSE, SCAN, REPAIR, RESTART, etc.). Nested JSON structure with platform-specific blocks (windows, macos, linux). Constraint-aware parsing prevents unexecutable operations on target platform.
- **JFX Validator** — JSON Schema validation with strict type checking. Enforces mandatory `rollback` block (complete restoration path) on all packages. Validates operation syntax, parameter types, and cross-operation consistency. CLI integration for package submission validation.
- **JFX Interpreter** — Executes parsed JFX packages in real or dry-run mode. Substitutes variables (OS, version, paths). Handles platform translation and safe sequencing. Dry-run mode shows human-readable execution plan with per-step risk scores.
- **Platform Translators** — Windows (PowerShell/CMD with UAC elevation), macOS (shell + admin context), Linux (bash with sudo). Emits native commands from JFX operations while respecting platform constraints.
- **Signature Verification** — Sigstore keyless signing integration. Verifies vendor and community package authenticity against transparent ledger (Rekor). Rejects unsigned or tampered packages before execution.
- **GBNF Grammar** — `packages/jfx-lang/grammar/jfx.gbnf` grammar for constrained LLM generation. Enables Claude to generate valid JFX packages with guaranteed schema compliance. Used by local-agent JFX generator module.
- **CLI Tool** — `justfix` command-line utility for package validation, dry-run preview, and real execution. Supports `--dry-run`, `--no-sudo`, `--verbose`, `--auto-approve` flags. Platform auto-detection from `process.platform`.
- **AI Diagnosis Integration** — Real Claude Sonnet API integration for problem diagnosis and fixture matching. Single API call diagnoses system problems and selects best matching JFX package from catalog.
- **Fixture Catalog** — Loads JFX fixture packages from disk. Implements platform filtering and package ID lookup. 20 test fixtures in reverse-domain layout (e.g., `com.justfixit.repair.printer`). Enables rapid problem-to-fix mapping.
- **Denied Paths Configuration** — Config-driven blocked path list (SSH keys, credentials, system files). Prevents sensitive data modification and system integrity violations. Applied at parse time (TypeScript) and execution time (Rust).
- **Comprehensive Test Suite** — 174 tests covering parser, validator, interpreter, translators, signature verification, grammar validation, fixture catalog, and CLI. Full platform matrix (Windows/macOS/Linux). Real Sigstore integration tests.

### Infrastructure

- TypeScript strict mode, ES modules, named exports
- Standalone `package.json` and `tsconfig.json`
- Apache 2.0 license
- Comprehensive README with API docs and operation table
- CONTRIBUTING.md with submission workflow
- Zero external `@justfixit` dependencies (fully portable)

---

*For full JFX language and signing documentation, see `packages/jfx-lang/README.md`.*
