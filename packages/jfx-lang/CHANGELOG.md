# Changelog

All notable changes to justfixit.AI JFX Language are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Fixed

- **Invalid/malformed signature is a hard error (VAL-01)** — `validatePackage` now hard-rejects a package that CLAIMS a vendor/platform signature whose value is malformed: missing/empty `signer`/`signature`/`certificate`, or a `signature` value that is not valid base64 (a tampered/garbage signature that could never cryptographically verify). Previously such a package passed validation as a non-blocking warning (fail-open). A well-formed signature, and an UNSIGNED package (only `content_hash`, no vendor/platform block — eligible for server-side signing at ingest, SIGN-03), both still pass. Full crypto verification against trusted certs remains in `verifyFullChain`/the Rust `load_verified`.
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

*Maintained per [CLAUDE.md](../../CLAUDE.md) Code Standards — JFX language specification in `docs/architecture/JFX_SPEC.md`.*
