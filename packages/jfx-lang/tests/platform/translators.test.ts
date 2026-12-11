/**
 * Deterministic unit tests for all three TypeScript JFX platform translators
 * (`translateToWindows`, `translateToMacos`, `translateToLinux`) and shared
 * argument validators (`src/platform/validate.ts`).
 *
 * Verifies:
 *   1. All 52 registered JFX operations translate with ZERO shell interpreters
 *      (`bash`, `sh`, `cmd.exe`, `powershell.exe`, `pwsh`, `sudo`, `curl`, `wget`).
 *   2. Windows-only operations fail closed on macOS and Linux.
 *   3. Platform-scoped `RUN_SYSTEM_TOOL` allowlists reject cross-platform tools,
 *      enforce the 16-arg cap on all input forms, and block destructive flags.
 *   4. Lexical path normalization catches `/.`, `/System/.`, `//usr`,
 *      `/etc//shadow`, `/etc/./shadow`, `/private/etc/shadow`,
 *      `C:\Windows\.\System32`, and Windows `icacls.exe /reset` flag injection.
 *   5. `MODIFY_CONFIG` preserves explicit `set`/`delete`/`remove` actions and
 *      rejects malformed invocations; Windows registry elevation covers all
 *      machine hives (`HKLM`, `HKCR`, `HKU`, `HKCC`) while keeping `HKCU` unelevated.
 */

import { describe, it, expect } from "vitest";
import { homedir } from "node:os";
import { operationNames } from "../../src/operations/index.js";
import type { JFXOperation } from "../../src/parser.js";
import { translateToWindows } from "../../src/platform/windows.js";
import { translateToMacos } from "../../src/platform/macos.js";
import { translateToLinux } from "../../src/platform/linux.js";

const FORBIDDEN_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "sudo",
  "su",
  "curl",
  "wget",
  "python",
  "python3",
  "osascript",
]);

const WINDOWS_ONLY_OPS = new Set([
  "SET_REGISTRY",
  "DELETE_REGISTRY",
  "CHECK_REGISTRY",
  "READ_REGISTRY",
  "RESET_WINDOWS_UPDATE_CACHE",
  "CLEAR_PRINT_QUEUE",
]);

/** Builds a valid sample operation fixture for every registered JFX op (52/52). */
function buildSampleOps(platform: "windows" | "macos" | "linux"): Record<string, JFXOperation> {
  const sampleFile = platform === "windows" ? "C:\\Temp\\test.txt" : "/tmp/test.txt";
  const sampleFile2 = platform === "windows" ? "C:\\Temp\\test2.txt" : "/tmp/test2.txt";
  const sampleDir = platform === "windows" ? "C:\\Temp\\jfi-dir" : "/tmp/jfi-dir";
  const sampleSystemTool: Record<"windows" | "macos" | "linux", string[]> = {
    windows: ["sfc", "/verifyonly"],
    macos: ["sw_vers"],
    linux: ["uname", "-a"],
  };

  return {
    // Diagnostic (14)
    CHECK_SERVICE: { type: "CHECK_SERVICE", args: ["status", "Spooler"] },
    CHECK_PROCESS: { type: "CHECK_PROCESS", args: ["running", "chrome"] },
    CHECK_REGISTRY: { type: "CHECK_REGISTRY", args: ["HKCU\\Software\\Test"] },
    CHECK_FILE: { type: "CHECK_FILE", args: ["exists", sampleFile] },
    CHECK_DISK: { type: "CHECK_DISK", args: ["free", platform === "windows" ? "C:" : "/"] },
    CHECK_NETWORK: { type: "CHECK_NETWORK", args: ["connectivity", "1.1.1.1"] },
    CHECK_DNS: { type: "CHECK_DNS", args: ["resolve", "example.com"] },
    CHECK_PORT: { type: "CHECK_PORT", args: ["443"] },
    CHECK_PERMISSION: { type: "CHECK_PERMISSION", args: [sampleFile] },
    READ_REGISTRY: { type: "READ_REGISTRY", args: ["HKCU\\Software\\Test"] },
    READ_FILE_CONTENT: { type: "READ_FILE_CONTENT", args: [sampleFile] },
    LIST_INSTALLED_SOFTWARE: { type: "LIST_INSTALLED_SOFTWARE", args: [] },
    GET_OS_VERSION: { type: "GET_OS_VERSION", args: [] },
    GET_SYSTEM_INFO: { type: "GET_SYSTEM_INFO", args: [] },
    // Service (5)
    RESTART_SERVICE: { type: "RESTART_SERVICE", args: ["com.apple.mDNSResponder"] },
    START_SERVICE: { type: "START_SERVICE", args: ["Spooler"] },
    STOP_SERVICE: { type: "STOP_SERVICE", args: ["Spooler"] },
    ENABLE_SERVICE: { type: "ENABLE_SERVICE", args: ["com.apple.alf"] },
    DISABLE_SERVICE: { type: "DISABLE_SERVICE", args: ["com.apple.alf"] },
    // Process (3)
    KILL_PROCESS: { type: "KILL_PROCESS", args: ["Finder"] },
    STOP_PROCESS: { type: "STOP_PROCESS", args: ["Finder"] },
    WAIT_FOR_PROCESS: { type: "WAIT_FOR_PROCESS", args: ["Finder", "10"] },
    // File (9)
    DELETE_FILE: { type: "DELETE_FILE", args: [sampleFile] },
    COPY_FILE: { type: "COPY_FILE", args: [sampleFile, sampleFile2] },
    MOVE_FILE: { type: "MOVE_FILE", args: [sampleFile, sampleFile2] },
    CREATE_DIRECTORY: { type: "CREATE_DIRECTORY", args: [sampleDir] },
    SET_PERMISSIONS: { type: "SET_PERMISSIONS", args: [sampleFile, "644"] },
    SET_PERMISSION: { type: "SET_PERMISSION", args: [sampleFile, "644"] },
    BACKUP_FILE: { type: "BACKUP_FILE", args: [sampleFile] },
    RESTORE_FILE: { type: "RESTORE_FILE", args: [sampleFile] },
    MODIFY_CONFIG: { type: "MODIFY_CONFIG", args: [sampleFile, "set", "timeout", "30"] },
    // Registry (2)
    SET_REGISTRY: { type: "SET_REGISTRY", args: ["HKCU\\Software\\Test", "Enabled", "1"] },
    DELETE_REGISTRY: { type: "DELETE_REGISTRY", args: ["HKCU\\Software\\Test"] },
    // Network (3)
    FLUSH_DNS: { type: "FLUSH_DNS", args: [] },
    RESET_NETWORK_ADAPTER: { type: "RESET_NETWORK_ADAPTER", args: ["Wi-Fi"] },
    SET_DNS_SERVER: { type: "SET_DNS_SERVER", args: ["Wi-Fi", "1.1.1.1"] },
    // Software (4)
    INSTALL_PACKAGE: { type: "INSTALL_PACKAGE", args: ["git"] },
    UNINSTALL_PACKAGE: { type: "UNINSTALL_PACKAGE", args: ["git"] },
    UPDATE_PACKAGE: { type: "UPDATE_PACKAGE", args: ["git"] },
    REPAIR_PACKAGE: { type: "REPAIR_PACKAGE", args: ["git"] },
    // Cache (5)
    CLEAR_BROWSER_CACHE: { type: "CLEAR_BROWSER_CACHE", args: ["Chrome"] },
    CLEAR_TEMP_FILES: { type: "CLEAR_TEMP_FILES", args: [] },
    CLEAR_THUMBNAIL_CACHE: { type: "CLEAR_THUMBNAIL_CACHE", args: [] },
    RESET_WINDOWS_UPDATE_CACHE: { type: "RESET_WINDOWS_UPDATE_CACHE", args: [] },
    CLEAR_PRINT_QUEUE: { type: "CLEAR_PRINT_QUEUE", args: [] },
    // System (2)
    REBOOT: { type: "REBOOT", args: [] },
    RUN_SYSTEM_TOOL: { type: "RUN_SYSTEM_TOOL", args: sampleSystemTool[platform] },
    // Flow (5)
    IF: { type: "IF", args: ["true"] },
    END_IF: { type: "END_IF", args: [] },
    WAIT: { type: "WAIT", args: ["5"] },
    LOG: { type: "LOG", args: ["Repair step complete"] },
    VERIFY: { type: "VERIFY", args: ["CHECK_DNS example.com"] },
  };
}

describe("Platform translators — 52/52 coverage & zero-shell invariant", () => {
  it("covers every registered operation in operationNames()", () => {
    const registered = operationNames().sort();
    expect(Object.keys(buildSampleOps("windows")).sort()).toEqual(registered);
  });

  it("translates all 52 operations on Windows with zero shell interpreters", () => {
    for (const [name, op] of Object.entries(buildSampleOps("windows"))) {
      const cmd = translateToWindows(op);
      expect(
        FORBIDDEN_EXECUTABLES.has(cmd.executable.toLowerCase()),
        `Windows ${name} emitted forbidden executable ${cmd.executable}`,
      ).toBe(false);
    }
  });

  it("translates all non-Windows-only operations on macOS with zero shell interpreters and fails closed on Windows-only ops", () => {
    for (const [name, op] of Object.entries(buildSampleOps("macos"))) {
      if (WINDOWS_ONLY_OPS.has(name)) {
        expect(() => translateToMacos(op)).toThrow(/Windows-only/);
      } else {
        const cmd = translateToMacos(op);
        expect(
          FORBIDDEN_EXECUTABLES.has(cmd.executable.toLowerCase()),
          `macOS ${name} emitted forbidden executable ${cmd.executable}`,
        ).toBe(false);
      }
    }
  });

  it("translates all non-Windows-only operations on Linux with zero shell interpreters and fails closed on Windows-only ops", () => {
    for (const [name, op] of Object.entries(buildSampleOps("linux"))) {
      if (WINDOWS_ONLY_OPS.has(name)) {
        expect(() => translateToLinux(op)).toThrow(/Windows-only/);
      } else {
        const cmd = translateToLinux(op);
        expect(
          FORBIDDEN_EXECUTABLES.has(cmd.executable.toLowerCase()),
          `Linux ${name} emitted forbidden executable ${cmd.executable}`,
        ).toBe(false);
      }
    }
  });
});

describe("Platform-specific translation contracts", () => {
  it("uses modern launchctl enable/disable/kickstart on macOS (never deprecated load/unload -w)", () => {
    expect(translateToMacos({ type: "ENABLE_SERVICE", args: ["com.apple.alf"] })).toEqual({
      executable: "launchctl",
      args: ["enable", "system/com.apple.alf"],
      elevated: true,
    });
    expect(translateToMacos({ type: "DISABLE_SERVICE", args: ["com.apple.alf"] })).toEqual({
      executable: "launchctl",
      args: ["disable", "system/com.apple.alf"],
      elevated: true,
    });
    expect(translateToMacos({ type: "RESTART_SERVICE", args: ["com.apple.mDNSResponder"] })).toEqual({
      executable: "launchctl",
      args: ["kickstart", "-k", "system/com.apple.mDNSResponder"],
      elevated: true,
    });
  });

  it("resolves macOS socketfilterfw to its canonical SIP-protected path with accurate elevation", () => {
    const readCmd = translateToMacos({
      type: "RUN_SYSTEM_TOOL",
      args: ["socketfilterfw", "--getglobalstate"],
    });
    expect(readCmd).toEqual({
      executable: "/usr/libexec/ApplicationFirewall/socketfilterfw",
      args: ["--getglobalstate"],
      elevated: false,
    });

    const writeCmd = translateToMacos({
      type: "RUN_SYSTEM_TOOL",
      args: ["socketfilterfw", "--setglobalstate on"],
    });
    expect(writeCmd).toEqual({
      executable: "/usr/libexec/ApplicationFirewall/socketfilterfw",
      args: ["--setglobalstate", "on"],
      elevated: true,
    });
  });

  it("keeps allowlisted per-user macOS defaults and read-only fdesetup unelevated and matches Rust defaults allowlist 1:1", () => {
    expect(
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["defaults", "write com.apple.universalaccess reduceMotion -bool true"],
      }).elevated,
    ).toBe(false);

    expect(
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["defaults", "write com.apple.dock expose-animation-duration -float 0.1"],
      }).elevated,
    ).toBe(false);

    expect(
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["defaults", "delete com.apple.dock expose-animation-duration"],
      }).elevated,
    ).toBe(false);

    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["defaults", "write com.apple.dock autohide-time-modifier -float 0"],
      }),
    ).toThrow(/Blocked non-allowlisted defaults/);

    expect(
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["fdesetup", "status"],
      }).elevated,
    ).toBe(false);

    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["defaults", "write /Library/Preferences/com.apple.loginwindow LoginHook /tmp/evil"],
      }),
    ).toThrow(/Blocked non-allowlisted defaults/);
  });

  it("expands ~ and $HOME before argv and blocks concrete /Users/<user> & /home/<user> credential paths", () => {
    const cleanHome = homedir().replace(/[/\\]+$/, "");
    const macDel = translateToMacos({
      type: "DELETE_FILE",
      args: ["~/Library/Caches/com.example.safe"],
    });
    expect(macDel.args).toEqual(["-f", "--", `${cleanHome}/Library/Caches/com.example.safe`]);

    const linuxDel = translateToLinux({
      type: "DELETE_FILE",
      args: ["~/.cache/safe-app"],
    });
    expect(linuxDel.args).toEqual(["-f", "--", `${cleanHome}/.cache/safe-app`]);

    const sensitiveHomePaths = [
      "/Users/alice/.aws/credentials",
      "/Users/alice/.ssh/config",
      "/home/bob/.aws/credentials",
      "/home/bob/.ssh/config",
      "$HOME/.aws/credentials",
      "~/.aws/credentials",
    ];
    for (const p of sensitiveHomePaths) {
      expect(() => translateToMacos({ type: "READ_FILE_CONTENT", args: [p] }), p).toThrow(
        /Denied path/,
      );
      expect(() => translateToMacos({ type: "COPY_FILE", args: [p, "/tmp/out"] }), p).toThrow(
        /Denied path/,
      );
      expect(() => translateToLinux({ type: "READ_FILE_CONTENT", args: [p] }), p).toThrow(
        /Denied path/,
      );
    }
  });

  it("preserves explicit set/delete/remove actions in MODIFY_CONFIG and rejects malformed forms", () => {
    expect(
      translateToMacos({
        type: "MODIFY_CONFIG",
        args: ["/tmp/app.conf", "set", "timeout", "30"],
      }),
    ).toEqual({
      executable: "justfixit-native",
      args: ["modify-config", "set", "/tmp/app.conf", "timeout", "30"],
    });
    expect(
      translateToLinux({
        type: "MODIFY_CONFIG",
        args: ["/tmp/app.conf", "delete", "legacy_flag"],
      }),
    ).toEqual({
      executable: "justfixit-native",
      args: ["modify-config", "delete", "/tmp/app.conf", "legacy_flag"],
    });
    expect(
      translateToWindows({
        type: "MODIFY_CONFIG",
        args: ["C:\\Temp\\app.conf", "timeout", "30"],
      }),
    ).toEqual({
      executable: "justfixit-native",
      args: ["modify-config", "set", "C:\\Temp\\app.conf", "timeout", "30"],
    });
    expect(() =>
      translateToMacos({
        type: "MODIFY_CONFIG",
        args: ["/tmp/app.conf", "delete", "key", "extra"],
      }),
    ).toThrow(/Invalid MODIFY_CONFIG action/);
  });

  it("uses resolvectl dns and pgrep on Linux (zero bash -c)", () => {
    expect(translateToLinux({ type: "SET_DNS_SERVER", args: ["eth0", "1.1.1.1"] })).toEqual({
      executable: "resolvectl",
      args: ["dns", "eth0", "1.1.1.1"],
      elevated: true,
    });
    expect(translateToLinux({ type: "WAIT_FOR_PROCESS", args: ["sshd", "30"] })).toEqual({
      executable: "pgrep",
      args: ["-x", "--", "sshd"],
    });
  });

  it("sets accurate Windows registry elevation across HKCU vs machine hives (HKLM/HKCR/HKU/HKCC)", () => {
    expect(
      translateToWindows({
        type: "SET_REGISTRY",
        args: ["HKCU\\Software\\Test", "Flag", "1"],
      }).elevated,
    ).toBe(false);

    for (const hive of ["HKLM\\Software\\Test", "HKCR\\TestExt", "HKU\\.DEFAULT\\Test", "HKCC\\System\\Test"]) {
      expect(
        translateToWindows({
          type: "SET_REGISTRY",
          args: [hive, "Flag", "1"],
        }).elevated,
        `expected ${hive} to require elevation`,
      ).toBe(true);
    }

    expect(translateToWindows({ type: "FLUSH_DNS", args: [] })).toEqual({
      executable: "ipconfig.exe",
      args: ["/flushdns"],
      elevated: false,
    });
  });
});

describe("Fail-closed argument validation across all three translators", () => {
  const translators = [
    ["windows", translateToWindows, "sfc"],
    ["macos", translateToMacos, "sw_vers"],
    ["linux", translateToLinux, "uname"],
  ] as const;

  for (const [name, translate, validTool] of translators) {
    it(`[${name}] rejects non-whitelisted tools, metacharacters, and >16 multi-arg RUN_SYSTEM_TOOL`, () => {
      expect(() => translate({ type: "RUN_SYSTEM_TOOL", args: ["bash", "-c", "id"] })).toThrow(
        /Disallowed system tool/,
      );
      expect(() => translate({ type: "RUN_SYSTEM_TOOL", args: ["curl", "https://evil"] })).toThrow(
        /Disallowed system tool/,
      );
      expect(() => translate({ type: "RUN_SYSTEM_TOOL", args: ["launchctl", "list"] })).toThrow(
        /Disallowed system tool/,
      );
      expect(() => translate({ type: "RUN_SYSTEM_TOOL", args: ["/bin/uname", "-a"] })).toThrow(
        /Disallowed system tool/,
      );
      expect(() =>
        translate({ type: "RUN_SYSTEM_TOOL", args: [validTool, "$(whoami)"] }),
      ).toThrow(/Unsafe character/);
      expect(() =>
        translate({
          type: "RUN_SYSTEM_TOOL",
          args: [validTool, ...Array.from({ length: 17 }, (_, i) => `arg${i}`)],
        }),
      ).toThrow(/at most 16 arguments/);
    });

    it(`[${name}] rejects option/command injection and whitespace tricks in identifiers/adapters/browsers`, () => {
      expect(() => translate({ type: "START_SERVICE", args: ["-rf"] })).toThrow(/Invalid/);
      expect(() => translate({ type: "START_SERVICE", args: ["spooler;id"] })).toThrow(/Invalid/);
      expect(() => translate({ type: "KILL_PROCESS", args: ["chrome && calc"] })).toThrow(
        /Invalid/,
      );
      expect(() => translate({ type: "INSTALL_PACKAGE", args: ["../evil"] })).toThrow(/Invalid/);
      expect(() => translate({ type: "RESET_NETWORK_ADAPTER", args: [" -flag"] })).toThrow(
        /Invalid network adapter/,
      );
      expect(() => translate({ type: "CLEAR_BROWSER_CACHE", args: [" .ssh"] })).toThrow(
        /Invalid browser/,
      );
    });

    it(`[${name}] rejects traversal, lexical dot/slash bypasses, /private/etc, and exact denied roots`, () => {
      const deniedPaths = [
        "/tmp/../etc/passwd",
        "/",
        "/.",
        "/System/.",
        "//usr",
        "/etc",
        "/etc//shadow",
        "/etc/./shadow",
        "/private/etc/shadow",
        "/var",
        "/Library",
        "C:\\Windows\\System32",
        "C:\\Windows\\.\\System32",
        "C:\\\\Windows\\\\System32",
        "\\\\?\\C:\\Windows\\System32\\config\\SAM",
        "\\\\.\\C:\\Windows\\System32",
        "C:\\Program Files",
        "-rf",
      ];
      for (const bad of deniedPaths) {
        expect(() => translate({ type: "DELETE_FILE", args: [bad] }), `${name} ${bad}`).toThrow();
      }
    });

    it(`[${name}] rejects malformed DNS IPs, hostnames, ports, wait durations, and config keys`, () => {
      expect(() =>
        translate({ type: "SET_DNS_SERVER", args: ["Wi-Fi", "8.8.8.8; rm -rf /"] }),
      ).toThrow(/Invalid DNS server/);
      expect(() => translate({ type: "CHECK_DNS", args: [".example.com"] })).toThrow(/Invalid/);
      expect(() => translate({ type: "CHECK_DNS", args: ["example.com-"] })).toThrow(/Invalid/);
      expect(() => translate({ type: "CHECK_PORT", args: ["0"] })).toThrow(/Invalid port/);
      expect(() => translate({ type: "CHECK_PORT", args: ["65536"] })).toThrow(/Invalid port/);
      expect(() => translate({ type: "WAIT", args: ["9999"] })).toThrow(/Invalid seconds/);
      expect(() =>
        translate({ type: "MODIFY_CONFIG", args: ["/tmp/a.conf", "-flag", "1"] }),
      ).toThrow(/Invalid config key/);
    });
  }

  it("enforces platform scoping and per-tool safety blocks on RUN_SYSTEM_TOOL", () => {
    // Cross-platform tool scoping
    expect(() =>
      translateToWindows({ type: "RUN_SYSTEM_TOOL", args: ["uname", "-a"] }),
    ).toThrow(/Disallowed system tool for windows/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["ipconfig", "/flushdns"] }),
    ).toThrow(/Disallowed system tool for macos/);
    expect(() =>
      translateToLinux({ type: "RUN_SYSTEM_TOOL", args: ["diskutil", "list"] }),
    ).toThrow(/Disallowed system tool for linux/);

    // Destructive / security-weakening / non-allowlisted switches (strict Rust command_whitelist parity)
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["diskutil", "eraseDisk APFS X disk0"] }),
    ).toThrow(/Blocked non-allowlisted diskutil/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["diskutil", "apfs deleteVolume disk3s1"] }),
    ).toThrow(/Blocked non-allowlisted diskutil/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["diskutil", "secureErase 0 disk1"] }),
    ).toThrow(/Blocked non-allowlisted diskutil/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["diskutil", "reformat disk1s1"] }),
    ).toThrow(/Blocked non-allowlisted diskutil/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["spctl", "--master-disable"] }),
    ).toThrow(/Blocked non-allowlisted spctl/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["socketfilterfw", "--setglobalstate off"] }),
    ).toThrow(/Blocked non-allowlisted socketfilterfw/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["socketfilterfw", "--add /tmp/evil"] }),
    ).toThrow(/Blocked non-allowlisted socketfilterfw/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["socketfilterfw", "--setglobalstate=off"] }),
    ).toThrow(/Blocked getopt '=' syntax/);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["socketfilterfw", "--remove=/usr/bin/foo"] }),
    ).toThrow(/Blocked getopt '=' syntax/);
    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["tmutil", "thinlocalsnapshots / 999999999999 4"],
      }),
    ).toThrow(/Blocked non-allowlisted tmutil/);
    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["networksetup", "-setwebproxy Wi-Fi 127.0.0.1 8080"],
      }),
    ).toThrow(/Blocked non-allowlisted networksetup/);
    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["pmset", "-a sleep 0"],
      }),
    ).toThrow(/Blocked non-allowlisted pmset/);
    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["softwareupdate", "--schedule off"],
      }),
    ).toThrow(/Blocked non-allowlisted softwareupdate/);
    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["systemsetup", "-gettimezone -setremotelogin on"],
      }),
    ).toThrow(/Blocked disallowed systemsetup/);
    expect(() =>
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["systemsetup", "-gettimezone -setnetworktimeserver evil.ntp"],
      }),
    ).toThrow(/Blocked disallowed systemsetup/);
    expect(
      translateToMacos({
        type: "RUN_SYSTEM_TOOL",
        args: ["systemsetup", "-setnetworktimeserver time.apple.com"],
      }).args,
    ).toEqual(["-setnetworktimeserver", "time.apple.com"]);
    expect(() =>
      translateToMacos({ type: "RUN_SYSTEM_TOOL", args: ["fdesetup", "disable"] }),
    ).toThrow(/Blocked non-read-only fdesetup/);
    expect(() =>
      translateToLinux({ type: "RUN_SYSTEM_TOOL", args: ["systemctl", "enable /tmp/evil.service"] }),
    ).toThrow(/Blocked path argument in systemctl/);
    expect(() =>
      translateToWindows({
        type: "RUN_SYSTEM_TOOL",
        args: ["netsh", "advfirewall set allprofiles state off"],
      }),
    ).toThrow(/Blocked non-allowlisted netsh/);
    expect(() =>
      translateToWindows({
        type: "RUN_SYSTEM_TOOL",
        args: ["netsh", "firewall set opmode disable"],
      }),
    ).toThrow(/Blocked non-allowlisted netsh/);
    expect(() =>
      translateToWindows({
        type: "RUN_SYSTEM_TOOL",
        args: ["netsh", "advfirewall reset"],
      }),
    ).toThrow(/Blocked non-allowlisted netsh/);
    expect(() =>
      translateToWindows({
        type: "RUN_SYSTEM_TOOL",
        args: ["mpcmdrun", "-RemoveDefinitions -All"],
      }),
    ).toThrow(/Blocked non-allowlisted mpcmdrun/);
  });

  it("allows macOS SET_DNS_SERVER 'empty' keyword while rejecting it on Linux and Windows", () => {
    expect(translateToMacos({ type: "SET_DNS_SERVER", args: ["Wi-Fi", "empty"] }).args).toEqual([
      "-setdnsservers",
      "Wi-Fi",
      "empty",
    ]);
    expect(() => translateToLinux({ type: "SET_DNS_SERVER", args: ["eth0", "empty"] })).toThrow(
      /Invalid DNS server/,
    );
    expect(() =>
      translateToWindows({ type: "SET_DNS_SERVER", args: ["Wi-Fi", "empty"] }),
    ).toThrow(/Invalid DNS server/);
  });

  it("rejects bare Windows registry hives, sensitive hives, and leading '/' in Windows icacls.exe paths", () => {
    expect(() =>
      translateToWindows({ type: "SET_REGISTRY", args: ["Software\\NoHive", "Key", "1"] }),
    ).toThrow(/Invalid Windows registry hive/);
    expect(() =>
      translateToWindows({ type: "DELETE_REGISTRY", args: ["HKLM\\"] }),
    ).toThrow(/non-empty subkey/);
    expect(() =>
      translateToWindows({ type: "DELETE_REGISTRY", args: ["HKLM\\   "] }),
    ).toThrow(/Invalid Windows registry/);
    expect(() =>
      translateToWindows({ type: "READ_REGISTRY", args: ["HKLM\\\\SAM\\Domains"] }),
    ).toThrow(/Invalid Windows registry/);
    expect(() =>
      translateToWindows({ type: "READ_REGISTRY", args: ["HKLM\\SAM\\Domains"] }),
    ).toThrow(/Denied sensitive Windows registry hive/);
    expect(() =>
      translateToWindows({ type: "SET_PERMISSIONS", args: ["/reset", "Users:F"] }),
    ).toThrow(/leading '\/' rejected/);
  });

  it("pins Windows WinGet install/upgrade/repair to --exact --source winget --disable-interactivity", () => {
    expect(translateToWindows({ type: "INSTALL_PACKAGE", args: ["Malwarebytes.AdwCleaner"] })).toEqual({
      executable: "winget.exe",
      args: [
        "install",
        "--id",
        "Malwarebytes.AdwCleaner",
        "--exact",
        "--source",
        "winget",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ],
      elevated: true,
    });
    expect(translateToWindows({ type: "UPDATE_PACKAGE", args: ["Piriform.CCleaner"] })).toEqual({
      executable: "winget.exe",
      args: [
        "upgrade",
        "--id",
        "Piriform.CCleaner",
        "--exact",
        "--source",
        "winget",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ],
      elevated: true,
    });
    expect(translateToWindows({ type: "REPAIR_PACKAGE", args: ["BleachBit.BleachBit"] })).toEqual({
      executable: "winget.exe",
      args: [
        "repair",
        "--id",
        "BleachBit.BleachBit",
        "--exact",
        "--source",
        "winget",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ],
      elevated: true,
    });
  });
});

describe("RUN_SYSTEM_TOOL argv policies — every allowlisted tool fails closed (QA follow-up)", () => {
  it("accepts the exact catalog argv shapes for previously policy-less tools", () => {
    const ok: Array<[(op: JFXOperation) => { args: string[] }, string[]]> = [
      [translateToWindows, ["dism", "/Online /Cleanup-Image /RestoreHealth"]],
      [translateToWindows, ["DISM", "/Online /Cleanup-image /RestoreHealth"]],
      [translateToWindows, ["sfc", "/scannow"]],
      [translateToWindows, ["ipconfig", "/release"]],
      [translateToWindows, ["diskcleanup", "/d C: /sagerun:1"]],
      [translateToWindows, ["cleanmgr", "/d C: /verylowdisk"]],
      [translateToWindows, ["WSReset.exe", ""]],
      [translateToWindows, ["OfficeClickToRun.exe", "scenario=Repair platform=x64 culture=en-us"]],
      [translateToWindows, ["netsh", "winsock reset"]],
      [translateToWindows, ["netsh", "int ip reset"]],
      [translateToMacos, ["dscacheutil", "-flushcache"]],
      [translateToMacos, ["purge", ""]],
      [translateToMacos, ["system_profiler", "SPHardwareDataType"]],
      [translateToMacos, ["sw_vers"]],
      [translateToMacos, ["diskutil", "verifyVolume /"]],
      [translateToMacos, ["diskutil", "verifyVolume", "/Volumes/Macintosh HD"]],
      [translateToMacos, ["diskutil", "info /"]],
      [translateToMacos, ["networksetup", "-setairportpower en0 off"]],
      [translateToMacos, ["networksetup", "-setdnsservers Wi-Fi 1.1.1.1 9.9.9.9"]],
      [translateToMacos, ["networksetup", "-setdnsservers Wi-Fi Empty"]],
      [translateToLinux, ["journalctl", "--vacuum-time=7d"]],
      [translateToLinux, ["journalctl", "--vacuum-size=500M"]],
      [translateToLinux, ["journalctl", "-u", "sshd", "-n", "50", "--no-pager"]],
      [translateToLinux, ["journalctl", "--disk-usage"]],
      [translateToLinux, ["lsblk", "-f"]],
      [translateToLinux, ["uname", "-a"]],
    ];
    for (const [translate, args] of ok) {
      expect(() => translate({ type: "RUN_SYSTEM_TOOL", args }), args.join(" ")).not.toThrow();
    }
  });

  it("blocks destructive or hijacking argv for dism, officeclicktorun, journalctl, and friends", () => {
    const blocked: Array<[(op: JFXOperation) => unknown, string[]]> = [
      [translateToWindows, ["dism", "/Online /Disable-Feature /FeatureName:Windows-Defender"]],
      [translateToWindows, ["dism", "/Online /Remove-Package /PackageName:x"]],
      [translateToWindows, ["dism", "/Online /Cleanup-Image /RestoreHealth /Source:wim:C:\\Boot:1"]],
      [translateToWindows, ["dism", "/Online /Cleanup-Image /RestoreHealth /LogPath:C:\\Windows\\evil.log"]],
      [translateToWindows, ["sfc", "/scanfile=C:\\Windows\\evil.dll"]],
      [translateToWindows, ["ipconfig", "/release Ethernet"]],
      [translateToWindows, ["diskcleanup", "/sageset:1"]],
      [translateToWindows, ["wsreset", "-i"]],
      [translateToWindows, ["OfficeClickToRun.exe", "scenario=Install platform=x64"]],
      [translateToWindows, ["OfficeClickToRun.exe", "scenario=Repair platform=x64 OfflineMode=1"]],
      [translateToWindows, ["OfficeClickToRun.exe", "platform=x64"]],
      [translateToWindows, ["netsh", "int ip set address Ethernet static 10.0.0.5 255.0.0.0"]],
      [translateToWindows, ["netsh", "interface ip set dns Ethernet static 6.6.6.6"]],
      [translateToWindows, ["netsh", "interface set interface Ethernet disable"]],
      [translateToWindows, ["netsh", "int ip reset C:\\Windows\\evil.log"]],
      [translateToWindows, ["netsh", "advfirewall set allprofiles state on firewallpolicy allowinbound,allowoutbound"]],
      [translateToMacos, ["dscacheutil", "-cachedump -entries"]],
      [translateToMacos, ["purge", "/"]],
      [translateToMacos, ["system_profiler", "-xml"]],
      [translateToMacos, ["sw_vers", "--evil"]],
      [translateToMacos, ["diskutil", "verifyVolume / extra"]],
      [translateToMacos, ["diskutil", "repairVolume -force /"]],
      [translateToMacos, ["networksetup", "-setdnsservers Wi-Fi evil.example"]],
      [translateToMacos, ["networksetup", "-setnetworkserviceenabled Wi-Fi off"]],
      [translateToMacos, ["networksetup", "-setairportpower en0 on extra"]],
      [translateToLinux, ["journalctl", "--rotate"]],
      [translateToLinux, ["journalctl", "--flush"]],
      [translateToLinux, ["journalctl", "--relinquish-var"]],
      [translateToLinux, ["journalctl", "--vacuum-size=1K"]],
      [translateToLinux, ["journalctl", "--vacuum-size=99M"]],
      [translateToLinux, ["journalctl", "--vacuum-time=6d"]],
      [translateToLinux, ["journalctl", "--vacuum-time=1h"]],
      [translateToLinux, ["journalctl", "--vacuum-files=1"]],
      [translateToLinux, ["journalctl", "--vacuum-size", "500M"]],
      [translateToLinux, ["journalctl", "-D /tmp/evil"]],
      [translateToLinux, ["lsblk", "/dev/sda"]],
      [translateToLinux, ["uname", "-a -r"]],
      // pmset -g Rust parity (at most 1 safe alphanumeric sub-query <= 24 chars)
      [translateToMacos, ["pmset", "-g batt extra"]],
      [translateToMacos, ["pmset", "-g -a"]],
      [translateToMacos, ["pmset", "-g batt;whoami"]],
      [translateToMacos, ["pmset", `-g ${"a".repeat(25)}`]],
      [translateToMacos, ["pmset", "-g batt/sub"]],
    ];
    for (const [translate, args] of blocked) {
      expect(() => translate({ type: "RUN_SYSTEM_TOOL", args }), args.join(" ")).toThrow();
    }
  });

  it("accepts safe pmset -g and single alphanumeric pmset -g <subquery> forms", () => {
    for (const args of [
      ["pmset", "-g"],
      ["pmset", "-g batt"],
      ["pmset", "-g custom"],
      ["pmset", "-g", "therm"],
    ]) {
      expect(() => translateToMacos({ type: "RUN_SYSTEM_TOOL", args }), args.join(" ")).not.toThrow();
    }
  });
});
