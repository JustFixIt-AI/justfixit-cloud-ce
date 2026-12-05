# JFX --- Domain-Specific Fix Language

> **Runtime Role:** `@justfixit/jfx-lang` provides TypeScript schema validation,
> operation parsing, canonical JCS utilities, and the embedded GBNF grammar used
> by backend services and CI/tooling. The local desktop agent executes
> packages via the Rust `justfixit-jfx` crate in
> `packages/local-agent/crates/justfixit-jfx/`; both implementations enforce the
> exact same 52-operation constrained vocabulary.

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

A JFX package is a JSON document with a strictly defined schema. Every package follows this structure:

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
    "category": "category-slug",
    "risk_level": "low | medium | high",
    "estimated_time": "30s | 2m | 5m",
    "requires_reboot": false,
    "tags": ["tag1", "tag2"]
  },

  "signatures": {
    "vendor": "base64-encoded-ed25519-signature",
    "platform": "base64-encoded-platform-specific-signature",
    "content_hash": "sha256-hex-digest-of-execution-section"
  },

  "diagnostics": {
    "detection_rules": [
      {
        "type": "CHECK_SERVICE | CHECK_PROCESS | CHECK_FILE | ...",
        "params": { },
        "expected": "value or pattern",
        "description": "Human-readable explanation of what we are checking"
      }
    ],
    "applies_when": "any | all"
  },

  "prerequisites": [
    {
      "type": "CHECK_DISK | GET_OS_VERSION | CHECK_FILE | ...",
      "params": { },
      "expected": "value or pattern",
      "description": "Why this prerequisite is needed"
    }
  ],

  "execution": {
    "pre_flight": [
      {
        "action": "LOG | CHECK_* | ...",
        "params": { },
        "description": "Pre-flight check or log entry"
      }
    ],
    "steps": [
      {
        "step": 1,
        "action": "OPERATION_NAME",
        "params": { },
        "description": "Human-readable explanation of this step",
        "on_fail": "CONTINUE | ABORT | ROLLBACK | LOG_WARNING | RETRY",
        "retry": {
          "max_retries": 3,
          "delay_seconds": 5
        },
        "timeout": 60
      }
    ],
    "post_flight": [
      {
        "action": "LOG | CHECK_* | ...",
        "params": { },
        "description": "Post-flight verification or log entry"
      }
    ]
  },

  "rollback": {
    "steps": [
      {
        "step": 1,
        "action": "OPERATION_NAME",
        "params": { },
        "description": "How to undo step N of execution"
      }
    ]
  },

  "verification": {
    "success_criteria": [
      {
        "type": "CHECK_SERVICE | CHECK_PROCESS | CHECK_FILE | ...",
        "params": { },
        "expected": "value or pattern",
        "description": "How we know the fix worked"
      }
    ],
    "timeout": 120
  }
}
```

### Field Reference

| Field                        | Required | Description                                                              |
|------------------------------|----------|--------------------------------------------------------------------------|
| `jfx_version`               | Yes      | JFX language version (currently `"1.0"`)                                 |
| `package_id`                 | Yes      | Reverse-domain unique identifier                                         |
| `version`                    | Yes      | Semantic version of this package                                         |
| `metadata.name`             | Yes      | Human-readable name (max 100 chars)                                      |
| `metadata.description`      | Yes      | Plain-English description (max 500 chars)                                |
| `metadata.author`           | Yes      | Author email or identifier                                               |
| `metadata.platform`         | Yes      | Array of target platforms: `windows`, `macos`, `linux`                   |
| `metadata.category`         | Yes      | Category slug (e.g., `network`, `performance`, `software`, `security`)   |
| `metadata.risk_level`       | Yes      | `low`, `medium`, or `high`                                               |
| `metadata.estimated_time`   | Yes      | Estimated execution time (human-readable string)                         |
| `metadata.requires_reboot`  | Yes      | Boolean: does this fix require a system reboot?                          |
| `metadata.tags`             | No       | Array of searchable tags                                                 |
| `signatures.vendor`         | Yes      | Ed25519 signature from the package author                                |
| `signatures.platform`       | No       | Optional platform-specific co-signature                                  |
| `signatures.content_hash`   | Yes      | SHA-256 hash of the `execution` section (JSON-canonicalized)             |
| `diagnostics`               | No       | Detection rules for auto-matching this fix to a problem                  |
| `prerequisites`             | No       | Conditions that must be true before execution begins                     |
| `execution.pre_flight`      | No       | Read-only checks run before the main steps                               |
| `execution.steps`           | Yes      | Ordered list of operations to execute                                    |
| `execution.post_flight`     | No       | Read-only checks run after the main steps                                |
| `rollback.steps`            | No       | Explicit rollback steps (supplements implicit rollback)                  |
| `verification`              | Yes      | How to confirm the fix succeeded                                         |

---

## Example: Microsoft Office Repair

A complete JFX package that diagnoses and repairs a broken Microsoft Office installation.

```json
{
  "jfx_version": "1.0",
  "package_id": "com.justfixit.fix.ms-office-repair",
  "version": "1.2.0",

  "metadata": {
    "name": "Microsoft Office Repair",
    "description": "Detects and repairs common Microsoft Office issues including corrupted installations, broken Click-to-Run service, and damaged Office files. Attempts service restart and built-in repair before escalating to full reinstall.",
    "author": "fixes@justfixit.ai",
    "platform": ["windows"],
    "category": "software",
    "risk_level": "medium",
    "estimated_time": "5m",
    "requires_reboot": false,
    "tags": ["office", "microsoft", "word", "excel", "outlook", "click-to-run"]
  },

  "signatures": {
    "vendor": "c2lnbmF0dXJlLXBsYWNlaG9sZGVyLWJhc2U2NC1lZDI1NTE5...",
    "platform": "d2luZG93cy1jb3NpZ25hdHVyZS1wbGFjZWhvbGRlci4uLg==",
    "content_hash": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
  },

  "diagnostics": {
    "detection_rules": [
      {
        "type": "CHECK_SERVICE",
        "params": { "service_name": "ClickToRunSvc" },
        "expected": "running",
        "description": "Office Click-to-Run service should be running"
      },
      {
        "type": "CHECK_FILE",
        "params": { "path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" },
        "expected": "exists",
        "description": "Word executable should exist at the default installation path"
      },
      {
        "type": "CHECK_REGISTRY",
        "params": {
          "path": "HKLM\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration",
          "value_name": "VersionToReport"
        },
        "expected": "exists",
        "description": "Office version registry key should be present"
      }
    ],
    "applies_when": "any"
  },

  "prerequisites": [
    {
      "type": "GET_OS_VERSION",
      "params": {},
      "expected": "windows >= 10",
      "description": "Requires Windows 10 or later"
    },
    {
      "type": "LIST_INSTALLED_SOFTWARE",
      "params": { "filter": "Microsoft Office" },
      "expected": "found",
      "description": "Microsoft Office must be installed"
    },
    {
      "type": "CHECK_DISK",
      "params": { "drive": "C:" },
      "expected": "free_space >= 2GB",
      "description": "At least 2GB free disk space required for repair"
    }
  ],

  "execution": {
    "pre_flight": [
      {
        "action": "LOG",
        "params": { "message": "Starting Microsoft Office repair sequence" },
        "description": "Log the start of the repair"
      },
      {
        "action": "CHECK_SERVICE",
        "params": { "service_name": "ClickToRunSvc" },
        "description": "Record current state of Click-to-Run service"
      },
      {
        "action": "READ_REGISTRY",
        "params": {
          "path": "HKLM\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration",
          "value_name": "VersionToReport"
        },
        "description": "Record current Office version before repair"
      }
    ],
    "steps": [
      {
        "step": 1,
        "action": "KILL_PROCESS",
        "params": { "process_name": "WINWORD.EXE" },
        "description": "Close Microsoft Word if running",
        "on_fail": "CONTINUE",
        "timeout": 15
      },
      {
        "step": 2,
        "action": "KILL_PROCESS",
        "params": { "process_name": "EXCEL.EXE" },
        "description": "Close Microsoft Excel if running",
        "on_fail": "CONTINUE",
        "timeout": 15
      },
      {
        "step": 3,
        "action": "KILL_PROCESS",
        "params": { "process_name": "OUTLOOK.EXE" },
        "description": "Close Microsoft Outlook if running",
        "on_fail": "CONTINUE",
        "timeout": 15
      },
      {
        "step": 4,
        "action": "KILL_PROCESS",
        "params": { "process_name": "POWERPNT.EXE" },
        "description": "Close Microsoft PowerPoint if running",
        "on_fail": "CONTINUE",
        "timeout": 15
      },
      {
        "step": 5,
        "action": "WAIT",
        "params": { "seconds": 3 },
        "description": "Wait for Office processes to fully terminate"
      },
      {
        "step": 6,
        "action": "RESTART_SERVICE",
        "params": { "service_name": "ClickToRunSvc", "timeout": 30 },
        "description": "Restart the Office Click-to-Run service",
        "on_fail": "LOG_WARNING",
        "timeout": 45
      },
      {
        "step": 7,
        "action": "WAIT",
        "params": { "seconds": 5 },
        "description": "Wait for Click-to-Run service to stabilize"
      },
      {
        "step": 8,
        "action": "REPAIR_PACKAGE",
        "params": {
          "package_name": "Microsoft Office",
          "source": "click-to-run"
        },
        "description": "Run Office built-in Quick Repair via Click-to-Run",
        "on_fail": "CONTINUE",
        "timeout": 300
      },
      {
        "step": 9,
        "action": "CLEAR_TEMP_FILES",
        "params": {
          "path": "%LOCALAPPDATA%\\Microsoft\\Office\\16.0\\OfficeFileCache"
        },
        "description": "Clear the Office file cache to remove potentially corrupted cached data",
        "on_fail": "CONTINUE",
        "timeout": 30
      },
      {
        "step": 10,
        "action": "SET_REGISTRY",
        "params": {
          "path": "HKCU\\SOFTWARE\\Microsoft\\Office\\16.0\\Common\\Identity",
          "value_name": "EnableADAL",
          "value_type": "REG_DWORD",
          "value_data": 1
        },
        "description": "Ensure modern authentication is enabled (common fix for activation issues)",
        "on_fail": "LOG_WARNING",
        "timeout": 10
      },
      {
        "step": 11,
        "action": "WAIT",
        "params": { "seconds": 5 },
        "description": "Wait for repair operations to complete"
      }
    ],
    "post_flight": [
      {
        "action": "CHECK_SERVICE",
        "params": { "service_name": "ClickToRunSvc" },
        "description": "Verify Click-to-Run service is running after repair"
      },
      {
        "action": "CHECK_FILE",
        "params": { "path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" },
        "description": "Verify Word executable is present after repair"
      },
      {
        "action": "LOG",
        "params": { "message": "Microsoft Office repair sequence completed" },
        "description": "Log completion of the repair"
      }
    ]
  },

  "rollback": {
    "steps": [
      {
        "step": 1,
        "action": "SET_REGISTRY",
        "params": {
          "path": "HKCU\\SOFTWARE\\Microsoft\\Office\\16.0\\Common\\Identity",
          "value_name": "EnableADAL",
          "value_type": "REG_DWORD",
          "value_data": "${pre_step_10_value}"
        },
        "description": "Restore the EnableADAL registry value to its pre-repair state"
      },
      {
        "step": 2,
        "action": "RESTART_SERVICE",
        "params": { "service_name": "ClickToRunSvc" },
        "description": "Restart Click-to-Run service to restore stable state"
      },
      {
        "step": 3,
        "action": "LOG",
        "params": { "message": "Rollback of Microsoft Office repair completed" },
        "description": "Log that rollback has been performed"
      }
    ]
  },

  "verification": {
    "success_criteria": [
      {
        "type": "CHECK_SERVICE",
        "params": { "service_name": "ClickToRunSvc" },
        "expected": "running",
        "description": "Click-to-Run service must be running"
      },
      {
        "type": "CHECK_FILE",
        "params": { "path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" },
        "expected": "exists",
        "description": "Word executable must exist"
      },
      {
        "type": "CHECK_REGISTRY",
        "params": {
          "path": "HKLM\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration",
          "value_name": "VersionToReport"
        },
        "expected": "exists",
        "description": "Office version registry key must be present"
      }
    ],
    "timeout": 120
  }
}
```

---

## Implementation Notes

**JFX interpreter implementation: Pure Rust for the interpreter core.**

| Approach                 | Pros                                                   | Cons                                              |
|--------------------------|--------------------------------------------------------|---------------------------------------------------|
| **Pure Rust**            | Full control over execution, no escape hatches, best security posture, single binary | More code to write, slower iteration              |
| **Rhai (Rust-embedded)** | Rust-native scripting, sandboxed by default, easy to extend | Less mature ecosystem, another dependency          |
| **Lua (mlua crate)**     | Battle-tested embedding story, tiny runtime, fast      | Lua has `os.execute` etc. that must be disabled    |

**Recommendation:** Pure Rust for the interpreter core. The entire value proposition of JFX is that the interpreter cannot be tricked into executing arbitrary operations. An embedded scripting language introduces an attack surface (however small) that pure Rust avoids. The JFX operation set is finite and well-defined --- there is no need for a general-purpose scripting runtime.

---

## Project Structure

```
jfx/
├── README.md                  # This file
├── INSTRUCTIONS.md            # Implementation instructions
├── spec/
│   ├── language-spec.md       # Formal language specification (EBNF grammar)
│   ├── operations.md          # Complete operations reference with all parameters
│   └── package-schema.json    # JSON Schema for JFX packages (machine-readable)
├── interpreter/               # JFX interpreter (Rust)
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs            # CLI entry point (jfx run, jfx validate, jfx rollback)
│   │   ├── lib.rs             # Library root
│   │   ├── parser.rs          # JFX package JSON parser and deserialization
│   │   ├── validator.rs       # Schema validation, signature verification, vocabulary check
│   │   ├── executor.rs        # Cross-platform execution engine (step runner)
│   │   ├── rollback.rs        # Rollback state tracking and execution
│   │   ├── health.rs          # Health monitoring between steps
│   │   ├── types.rs           # Core types: Operation, Step, Package, etc.
│   │   ├── error.rs           # Error types and result aliases
│   │   └── platform/
│   │       ├── mod.rs         # Platform trait definition
│   │       ├── windows.rs     # Windows-specific operation implementations
│   │       ├── macos.rs       # macOS-specific operation implementations
│   │       └── linux.rs       # Linux-specific operation implementations
│   └── tests/
│       ├── parser_tests.rs    # Parser unit tests
│       ├── validator_tests.rs # Validation unit tests
│       ├── executor_tests.rs  # Execution unit tests (mocked platform)
│       ├── rollback_tests.rs  # Rollback unit tests
│       └── fixtures/          # Sample JFX packages for testing
│           ├── valid/
│           │   ├── ms-office-repair.json
│           │   ├── dns-flush.json
│           │   └── browser-cache-clear.json
│           └── invalid/
│               ├── missing-signature.json
│               ├── unknown-operation.json
│               └── wildcard-delete.json
├── validator/                 # Standalone validator (for CI/CD pipelines)
│   ├── Cargo.toml
│   ├── src/
│   │   └── main.rs            # CLI: jfx-validate <package.json>
│   └── tests/
└── examples/                  # Example JFX packages
    ├── dns-flush.json
    ├── browser-cache-clear.json
    ├── windows-update-fix.json
    └── ms-office-repair.json
```
