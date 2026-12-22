# JFX --- Domain-Specific Fix Language

> **Runtime Role:** `@justfixit/jfx-lang` (`"private": false`, bin `jfx` -> `dist/cli.js`; not published to npm yet — build from source) provides TypeScript schema validation,
> operation parsing, canonical JCS utilities, cross-platform pure `node:crypto` Ed25519
> signing/verification subcommands (`jfx keygen`, `jfx sign`, `jfx verify`), deterministic
> PowerShell / Bash -> JFX 1.0 conversion (`jfx convert` / `convertScriptToJfx`), dry-run planning,
> and the embedded GBNF grammar used by backend services and CI/tooling. The local desktop agent
> executes packages via the Rust `justfixit-jfx` crate in
> `packages/local-agent/crates/justfixit-jfx/`; both implementations enforce the
> exact same **52-operation** constrained vocabulary.

## CLI Safety & Signing Workflow (`jfx` and `justfix`)

Both `jfx` (`src/cli.ts`) and `justfix` (`src/justfix.ts`) enforce the same fail-closed contract:

- **Dry-run is the default:** running `jfx <pkg.json>` (or `jfx --dry-run <pkg.json>`) validates schema/operations, verifies `signatures.content_hash` against the canonical body (exiting non-zero on tamper/mismatch), and prints the translated OS execution plan with zero host mutations.
- **Explicit `--execute` gate:** real execution requires `--execute` (cannot be combined with `--dry-run`), full schema + step validation, cryptographic signature verification against `--trusted-key <hex|path>`, `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or bundled `config/trust/jfx-production-public-key.hex` (zero fallback to `fixtures/dev-trusted-pubkey.hex`), and interactive TTY confirmation typing literal `"yes"` (non-interactive stdin fails closed; `--auto-approve` and default-yes `[Y/n]` are not supported). `Mode: REAL` is printed only after every gate passes.
- **Cross-platform signing (`node:crypto`, zero `openssl` dependency):**
  ```bash
  # Generate a local developer Ed25519 keypair (.pem + .hex) on macOS, Linux, or Windows.
  # Keys go OUTSIDE the repository: a relative --out would land in packages/jfx-lang/,
  # one `git add -A` away from committing a private key (keygen warns when that happens).
  KEYS="$HOME/.justfixit-dev/keys"
  mkdir -p "$KEYS" && chmod 700 "$KEYS"
  pnpm --filter @justfixit/jfx-lang cli keygen --out "$KEYS"
  # Sign a validated JFX package (recomputes canonical content_hash + signatures.platform)
  pnpm --filter @justfixit/jfx-lang cli sign my-fix.jfx.json --private-key "$KEYS/jfx-dev-private.pem" --out my-fix.signed.json
  # Verify against a .hex or SPKI .pem public key
  pnpm --filter @justfixit/jfx-lang cli verify my-fix.signed.json --trusted-key "$KEYS/jfx-dev-public.hex"
  ```
- **Deterministic PowerShell / Bash -> JFX 1.0 conversion (`jfx convert`):**
  ```bash
  # Convert a PowerShell (.ps1) or Bash (.sh) script to a validated JFX 1.0 package
  pnpm --filter @justfixit/jfx-lang cli convert ./repair.ps1 --platform windows --id org.example.repair --out ./repair.jfx.json --strict
  ```
  Rejects symlinks, inputs larger than 256 KiB, pipes, command substitutions (`$()` / backticks), control-flow blocks, arbitrary shell/process runners (`iex`, `curl | sh`, `Start-Process`), recursive/wildcard deletes (`rm -rf /`), and denied paths/hives fail-closed; synthesizes `rollback.steps`, `verification.success_criteria`, and RFC 8785 `signatures.content_hash`, and verifies output against `validatePackage()` + `dryRunPackage()`. Also available programmatically via `convertScriptToJfx()` (`@justfixit/jfx-lang`) and browser-safe `convertScriptToJfxDraft()` (`@justfixit/jfx-lang/converter-browser`).

Requires **Node.js 22–26** (Node 24 LTS recommended) and standalone **pnpm 10.34.5+** (Node 25+ no longer ships Corepack).

**Priority:** P1
**Layer:** Core language used across all layers of the justfixit.AI platform

---

## Why a Custom Language?

The AI must NEVER generate arbitrary PowerShell, Bash, or Python to run on user machines. JFX is constrained by design --- the interpreter simply does not have commands for "format drive" or "delete all files." The set of possible actions is finite and auditable.

| Alternative   | Why Rejected                                                        |
|---------------|---------------------------------------------------------------------|
| PowerShell    | Windows-only. Can do ANYTHING (format disks, exfiltrate data, etc.) |
| Bash          | Not cross-platform. Can do ANYTHING.                                |
| Python        | Requires runtime on target machine. Can do ANYTHING.                |
| Ansible       | Designed for server configuration, not desktop repair. Heavy agent.  |
| **JFX**       | **Constrained vocabulary, cross-platform, auditable, AI-readable.** |

JFX is the language the AI thinks in when it repairs your computer. Every operation it can express has been deliberately included, reviewed, and given an implicit rollback. Everything else is impossible to express --- not merely forbidden, but syntactically nonexistent.

---

## Design Principles

1. **Declarative, not imperative** --- describe WHAT should be true, not HOW to make it true. "Service X should be running" rather than "execute net start X."
2. **Cross-platform** --- the same JFX package runs on Windows, macOS, and Linux. Platform-specific translation happens inside the interpreter, not in the package.
3. **Constrained vocabulary** --- only safe system repair operations exist. There is no escape hatch, no `EXEC`, no `RUN_SHELL`.
4. **Auditable** --- human-readable. Every line of a JFX package can be explained in plain English. Non-technical users can review what will happen before it runs.
5. **Rollback-native** --- every mutating operation has an implicit undo. The interpreter records pre-state before each step and can reverse the entire execution chain.
6. **AI-friendly** --- structured JSON that is easy for LLMs to generate, validate, and reason about. No ambiguous syntax.
7. **Signed and verified** --- every package carries a cryptographic signature. The interpreter refuses to execute unsigned or tampered packages.

---

## Operations Vocabulary

The complete set of operations the JFX interpreter understands. Anything not listed here is impossible to express in JFX.

### Diagnostic Operations (read-only, always safe)

These operations read system state but never modify it. They carry zero risk and require no rollback.

| Operation                | Description                                      | Parameters                                      |
|--------------------------|--------------------------------------------------|-------------------------------------------------|
| `CHECK_SERVICE`          | Check if a named service exists and its status   | `service_name`                                  |
| `CHECK_PROCESS`          | Check if a named process is currently running    | `process_name`                                  |
| `CHECK_REGISTRY`         | Check if a registry key/value exists (Windows)   | `path`, `value_name` (optional)                 |
| `CHECK_FILE`             | Check if a file exists at a given path           | `path`                                          |
| `CHECK_DISK`             | Check disk health and free space                 | `drive` (optional, defaults to system drive)    |
| `CHECK_NETWORK`          | Check general network connectivity               | `target` (optional, defaults to gateway)        |
| `CHECK_DNS`              | Check DNS resolution for a hostname              | `hostname`                                      |
| `CHECK_PORT`             | Check if a local or remote port is open          | `host`, `port`                                  |
| `READ_REGISTRY`          | Read a registry value (Windows)                  | `path`, `value_name`                            |
| `READ_FILE_CONTENT`      | Read contents of a file (size-limited)           | `path`, `max_bytes` (optional, default 1MB)     |
| `LIST_INSTALLED_SOFTWARE`| List installed software packages                 | `filter` (optional, name substring)             |
| `GET_OS_VERSION`         | Return OS name, version, build number            | (none)                                          |
| `GET_SYSTEM_INFO`        | Return CPU, RAM, disk summary                    | (none)                                          |

### Service Operations

Manage system services (Windows Services, macOS launchd, Linux systemd).

| Operation           | Description                        | Implicit Rollback          | Risk   |
|---------------------|------------------------------------|----------------------------|--------|
| `RESTART_SERVICE`   | Restart a running service          | (service was already running) | Low  |
| `START_SERVICE`     | Start a stopped service            | `STOP_SERVICE`             | Low    |
| `STOP_SERVICE`      | Stop a running service             | `START_SERVICE`            | Medium |
| `ENABLE_SERVICE`    | Enable a service for auto-start    | `DISABLE_SERVICE`          | Low    |
| `DISABLE_SERVICE`   | Disable a service from auto-start  | `ENABLE_SERVICE`           | Medium |

Parameters: `service_name` (required), `timeout` (optional, seconds).

### Process Operations

| Operation            | Description                                | Implicit Rollback     | Risk   |
|----------------------|--------------------------------------------|-----------------------|--------|
| `KILL_PROCESS`       | Terminate a running process by name or PID | (cannot undo a kill)  | Medium |
| `WAIT_FOR_PROCESS`   | Wait until a process starts or stops       | (read-only, no undo)  | None   |

Parameters: `process_name` or `pid` (required), `timeout` (optional), `signal` (optional, default TERM).

### File Operations

| Operation            | Description                            | Implicit Rollback                    | Risk   |
|----------------------|----------------------------------------|--------------------------------------|--------|
| `DELETE_FILE`        | Delete a single file (NO wildcards)    | Restore from pre-step backup         | Medium |
| `COPY_FILE`          | Copy a file from source to destination | Delete the copy                      | Low    |
| `MOVE_FILE`          | Move a file from source to destination | Move it back                         | Medium |
| `CREATE_DIRECTORY`   | Create a directory                     | Remove the directory                 | Low    |
| `SET_PERMISSIONS`    | Set file/directory permissions         | Restore original permissions         | Medium |

**Critical constraint:** `DELETE_FILE` does NOT accept wildcards or glob patterns. It operates on exactly one fully-qualified file path. This is by design --- no `DELETE_FILE "C:\*.*"` is possible.

Parameters: `path` (required), `source`/`destination` (for copy/move), `permissions` (for SET_PERMISSIONS).

### Registry Operations (Windows only)

| Operation           | Description                      | Implicit Rollback            | Risk   |
|---------------------|----------------------------------|------------------------------|--------|
| `SET_REGISTRY`      | Set a registry key/value         | Restore previous value       | High   |
| `DELETE_REGISTRY`    | Delete a registry key/value      | Restore from pre-step backup | High   |

Parameters: `path` (required), `value_name` (required), `value_type` (for SET), `value_data` (for SET).

### Network Operations

| Operation                | Description                      | Implicit Rollback           | Risk   |
|--------------------------|----------------------------------|-----------------------------|--------|
| `FLUSH_DNS`              | Flush the DNS resolver cache     | (cannot undo, but harmless) | Low    |
| `RESET_NETWORK_ADAPTER`  | Reset a network adapter          | (adapter restarts)          | Medium |
| `SET_DNS_SERVER`         | Set DNS server for an adapter    | Restore previous DNS config | Medium |

Parameters: `adapter_name` (optional, defaults to primary), `dns_servers` (for SET_DNS_SERVER, list of IPs).

### Software Operations

| Operation            | Description                       | Implicit Rollback               | Risk   |
|----------------------|-----------------------------------|---------------------------------|--------|
| `INSTALL_PACKAGE`    | Install a software package        | `UNINSTALL_PACKAGE`             | Medium |
| `UNINSTALL_PACKAGE`  | Uninstall a software package      | (cannot auto-undo)              | High   |
| `UPDATE_PACKAGE`     | Update a package to latest version| Restore previous version        | Medium |
| `REPAIR_PACKAGE`     | Run the built-in repair for a package | (idempotent)               | Low    |

Parameters: `package_name` (required), `version` (optional), `source` (optional, e.g., winget, brew, apt).

### Cache and Temp Operations

| Operation                  | Description                        | Implicit Rollback     | Risk |
|----------------------------|------------------------------------|-----------------------|------|
| `CLEAR_BROWSER_CACHE`      | Clear cache for a specific browser | (cannot undo)         | Low  |
| `CLEAR_TEMP_FILES`         | Clear system temp directories      | (cannot undo)         | Low  |
| `CLEAR_THUMBNAIL_CACHE`      | Clear thumbnail/icon cache                                           | (cannot undo, rebuilds) | Low    |
| `RESET_WINDOWS_UPDATE_CACHE` | Clear Windows Update Download and catroot2 caches (Windows native)   | (cannot undo, rebuilds) | Medium |
| `CLEAR_PRINT_QUEUE`          | Delete pending `.SPL`/`.SHD` print spool files (Windows native)      | (cannot undo)           | Medium |

Parameters: `browser` (for CLEAR_BROWSER_CACHE, e.g., chrome, firefox, edge), `older_than_days` (optional).

### System Operations

| Operation          | Description                                | Implicit Rollback     | Risk   |
|--------------------|--------------------------------------------|-----------------------|--------|
| `REBOOT`           | Reboot the system                          | (cannot undo)         | High   |
| `RUN_SYSTEM_TOOL`  | Run a whitelisted system diagnostic tool   | (read-only tools)     | Medium |

**`RUN_SYSTEM_TOOL` whitelist** (the ONLY tools that can be invoked):

| Tool     | Platform | Description                              |
|----------|----------|------------------------------------------|
| `sfc`    | Windows  | System File Checker                      |
| `dism`   | Windows  | Deployment Image Servicing and Management|
| `chkdsk`           | Windows  | Check Disk (online `/scan` and safe flags)             |
| `chkntfs`          | Windows  | Boot-time NTFS volume check scheduling                 |
| `mpcmdrun`         | Windows  | Windows Defender repair (`-RestoreDefaults`/`-SignatureUpdate`/`-Scan`) |
| `officeclicktorun` | Windows  | Microsoft Office Click-to-Run repair (`scenario=Repair`) |
| `diskutil`| macOS   | Disk utility (verify only, not erase)    |
| `fsck`   | Linux    | File system consistency check            |
| `mdutil` | macOS    | Spotlight index management               |

The interpreter enforces this whitelist. Even if a JFX package specifies `RUN_SYSTEM_TOOL tool="format"`, the interpreter will reject it at validation time.

Parameters: `tool` (required, must be in whitelist), `arguments` (optional, also validated against a per-tool allowed-arguments list).

### Flow Control

| Operation                  | Description                                        |
|----------------------------|----------------------------------------------------|
| `IF` / `THEN` / `END_IF`  | Conditional execution based on diagnostic results  |
| `WAIT`                     | Pause execution for a specified duration            |
| `LOG`                      | Write a message to the execution log               |
| `VERIFY` / `ON_FAIL`      | Assert a condition; branch on failure              |

**`ON_FAIL` strategies:**

| Strategy       | Behavior                                              |
|----------------|-------------------------------------------------------|
| `CONTINUE`     | Log the failure and proceed to the next step          |
| `ABORT`        | Stop execution immediately (no rollback)              |
| `ROLLBACK`     | Stop execution and roll back all completed steps      |
| `LOG_WARNING`  | Log as a warning (non-fatal) and continue             |
| `RETRY`        | Retry the current step (with configurable max_retries)|

### Explicitly NOT Included (by design)

The following capabilities are deliberately absent from JFX. They cannot be expressed, generated, or executed:

- **Arbitrary command execution** --- no `RUN`, `EXEC`, `SHELL`, or equivalent
- **Raw script execution** --- no `EXECUTE_POWERSHELL`, `RUN_BASH`, `EVAL`
- **Unrestricted file deletion** --- no wildcards, no recursive delete, no pattern matching in `DELETE_FILE`
- **Kernel-level operations** --- no driver loading, no kernel parameter modification
- **Encryption/decryption operations** --- no file encryption, no key generation
- **Network traffic manipulation** --- no packet capture, no proxy configuration, no firewall rule creation
- **User account manipulation** --- no account creation, no password changes, no privilege escalation
- **Boot configuration changes** --- no bootloader modification, no secure boot changes

---

## JFX Package Structure

A JFX 1.0 package is a JSON document conforming strictly to `src/schema/jfx-package.schema.json`. Every step uses an `op` line from the 52-operation vocabulary (legacy `"action"` fields are rejected):

```json
{
  "jfx_version": "1.0",
  "package_id": "com.justfixit.fix.unique-identifier",
  "version": "1.0.0",

  "metadata": {
    "name": "Human-Readable Fix Name",
    "description": "What this fix does, in plain English.",
    "author": "author@justfixit.ai",
    "platform": ["windows", "macos", "linux"],
    "category": "network",
    "risk_level": "low",
    "estimated_time_minutes": 2,
    "requires_reboot": false,
    "tags": ["dns", "network"]
  },

  "signatures": {
    "content_hash": "sha256:<64-lowercase-hex-of-rfc8785-canonical-package-minus-signatures>",
    "signature_format": "ed25519",
    "platform": {
      "signer": "your-org-signer",
      "signature": "<128-lowercase-hex-ed25519-signature-over-content_hash-utf8>",
      "certificate": ""
    }
  },

  "diagnostics": {
    "detection_rules": [
      "CHECK_DNS example.com"
    ],
    "applies_when": "ANY"
  },

  "prerequisites": [
    "CHECK_NETWORK reachable 1.1.1.1"
  ],

  "execution": {
    "pre_flight": [
      {
        "step": 1,
        "op": "GET_OS_VERSION → $os_version",
        "on_fail": "CONTINUE",
        "timeout_seconds": 15
      }
    ],
    "steps": [
      {
        "step": 1,
        "op": "FLUSH_DNS",
        "on_fail": "ABORT",
        "timeout_seconds": 30
      }
    ],
    "post_flight": []
  },

  "rollback": {
    "steps": []
  },

  "verification": {
    "success_criteria": [
      "CHECK_DNS example.com"
    ],
    "timeout_minutes": 1
  }
}
```

### Field Reference

| Field | Required | Description |
| --- | --- | --- |
| `jfx_version` | Yes | JFX language version (currently `"1.0"`) |
| `package_id` | Yes | Reverse-domain unique identifier (`^[a-z0-9./-]+$`) |
| `version` | Yes | Semantic version (`X.Y.Z`) |
| `metadata.name` | Yes | Human-readable name |
| `metadata.description` | Yes | Plain-English description |
| `metadata.author` | Yes | Author name or email |
| `metadata.platform` | Yes | Non-empty array of `windows`, `macos`, `linux` |
| `metadata.category` | Yes | Category enum (`software-repair`, `system-update`, `network`, `disk`, `storage`, `performance`, `driver`, `security`, `printer`, `printing`, `browser`, `audio`, `display`, `apps`, `application`, `system`, `software`, `hardware`, `gaming`, `privacy`, `power`, `peripherals`, `update`, `updates`, `maintenance`, `other`) |
| `metadata.risk_level` | Yes | `low`, `medium`, `high`, or `critical` |
| `metadata.estimated_time_minutes` | Yes | Non-negative number of minutes |
| `metadata.requires_reboot` | Yes | Boolean: whether a reboot is required |
| `metadata.tags` | Yes | Array of searchable tags |
| `signatures.content_hash` | Yes | `sha256:<64-hex>` over the RFC 8785 (JCS) canonical JSON of the entire package minus `signatures` |
| `signatures.platform` / `vendor` | No (unsigned drafts) | Hex-encoded Ed25519 signature object `{ signer, signature, certificate? }` (128-hex signature over the UTF-8 bytes of `content_hash`) |
| `signatures.v2` / `content_hash_sha384` | No | Optional Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) signature envelope |
| `diagnostics` | Yes | `{ detection_rules: string[], applies_when: "ALL" \| "ANY" }` |
| `prerequisites` | Yes | Array of JFX diagnostic operation strings |
| `execution.pre_flight` / `post_flight` | No | Optional arrays of `Step` objects (`{ step, op, on_fail, timeout_seconds? }`) |
| `execution.steps` | Yes | Non-empty ordered array of `Step` objects using `op` |
| `rollback.steps` | Yes | Array of `Step` objects that undo the fix |
| `verification` | Yes | `{ success_criteria: string[], timeout_minutes?: number }` |
| `provenance` | No | Optional `{ generated_by: "human" \| "worker-farm", ... }` |

---

## Implementation Notes

**Production local runtime:** The desktop agent executes fixes via the pure-Rust `justfixit-jfx` crate (`packages/local-agent/crates/justfixit-jfx/` in the monorepo, published in `JustFixIt-AI/justfixit-agent`), enforcing the exact same 52-operation constrained vocabulary and signature contract (verified byte-for-byte against `fixtures/signing/golden-vector.json`).

---

## Package Structure

```text
packages/jfx-lang/
├── package.json                       # "@justfixit/jfx-lang", "private": false, bin "jfx" -> dist/cli.js
├── README.md                          # This file
├── CHANGELOG.md                       # Package changelog
├── grammar/
│   └── jfx.gbnf                       # Constrained-generation GBNF grammar
├── src/
│   ├── index.ts                       # Public library API
│   ├── schema/
│   │   └── jfx-package.schema.json    # Canonical JFX 1.0 JSON Schema
│   ├── validator.ts                   # Schema + semantic + signature-shape validation
│   ├── parser.ts                      # One-line JFX operation parser & safety checks
│   ├── operations/                    # 52-operation frozen registry by category
│   ├── config/
│   │   └── denied-paths.ts            # Denied/sensitive filesystem path rules
│   ├── platform/                      # windows.ts, macos.ts, linux.ts translators + validate.ts
│   ├── dry-run.ts                     # Cross-platform plan preview & risk scoring
│   ├── interpreter.ts                 # Reference JFX step runner & rollback engine
│   ├── executor.ts                    # Allowlisted execFile runner (no shell)
│   ├── signature-contract.ts          # RFC 8785 JCS content_hash + Ed25519 v1 + Hybrid v2
│   ├── signature.ts                   # Signature re-exports + verifyContentHash
│   ├── fixture-catalog.ts             # Loads fixtures/packages with structured failure reporting
│   ├── ai-diagnose.ts                 # Optional AI fixture matcher
│   ├── converter-core.ts              # Browser-safe PowerShell / Bash -> JFX 1.0 converter core
│   ├── converter.ts                   # Node converter API (validates + hashes + dry-runs)
│   ├── cli.ts                         # `jfx` CLI (dry-run default, --execute, keygen/sign/verify/convert)
│   └── justfix.ts                     # `justfix` natural-language CLI (fail-closed parity with cli.ts)
└── tests/                             # Deterministic Vitest suites (cli, justfix, validator, parser, golden vectors, etc.)
```
