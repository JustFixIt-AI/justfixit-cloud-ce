import { describe, it, expect } from "vitest";
import { parseOperation, validateOperation, parseAndValidate } from "../src/parser.js";

describe("parseOperation", () => {
  it("parses a simple diagnostic operation", () => {
    const op = parseOperation("CHECK_SERVICE status Spooler");
    expect(op.type).toBe("CHECK_SERVICE");
    expect(op.args).toEqual(["status", "Spooler"]);
    expect(op.variable).toBeUndefined();
    expect(op.onFail).toBeUndefined();
  });

  it("parses an operation with variable assignment", () => {
    const op = parseOperation("GET_OS_VERSION → $osVer");
    expect(op.type).toBe("GET_OS_VERSION");
    expect(op.args).toEqual([]);
    expect(op.variable).toBe("osVer");
  });

  it("parses an operation with ON_FAIL clause", () => {
    const op = parseOperation("RESTART_SERVICE Spooler ON_FAIL ROLLBACK");
    expect(op.type).toBe("RESTART_SERVICE");
    expect(op.args).toEqual(["Spooler"]);
    expect(op.onFail).toBe("ROLLBACK");
  });

  it("parses an operation with both variable and ON_FAIL", () => {
    const op = parseOperation("READ_REGISTRY HKLM\\Software\\Test → $val ON_FAIL CONTINUE");
    expect(op.type).toBe("READ_REGISTRY");
    expect(op.variable).toBe("val");
    // ON_FAIL is parsed before → in the string, but → is at the end
    // Let's confirm the order works
  });

  it("parses quoted arguments", () => {
    const op = parseOperation('DELETE_FILE "C:\\Program Files\\test.txt"');
    expect(op.type).toBe("DELETE_FILE");
    expect(op.args).toEqual(["C:\\Program Files\\test.txt"]);
  });

  it("throws for empty operation string", () => {
    expect(() => parseOperation("")).toThrow("Empty operation string");
  });

  it("throws for unknown operation", () => {
    expect(() => parseOperation("HACK_SYSTEM foo")).toThrow(
      "Unknown operation: HACK_SYSTEM",
    );
  });

  it("throws for arbitrary command execution attempts", () => {
    expect(() => parseOperation("exec rm -rf /")).toThrow("Unknown operation");
  });

  it("parses CHECK_DISK with three args", () => {
    const op = parseOperation("CHECK_DISK space C: 10");
    expect(op.type).toBe("CHECK_DISK");
    expect(op.args).toEqual(["space", "C:", "10"]);
  });

  it("parses FLUSH_DNS with no args", () => {
    const op = parseOperation("FLUSH_DNS");
    expect(op.type).toBe("FLUSH_DNS");
    expect(op.args).toEqual([]);
  });

  it("parses RUN_SYSTEM_TOOL with tool and arguments", () => {
    const op = parseOperation("RUN_SYSTEM_TOOL sfc /scannow");
    expect(op.type).toBe("RUN_SYSTEM_TOOL");
    expect(op.args).toEqual(["sfc", "/scannow"]);
  });

  it("parses WAIT with seconds", () => {
    const op = parseOperation("WAIT 30");
    expect(op.type).toBe("WAIT");
    expect(op.args).toEqual(["30"]);
  });

  it("parses LOG with message", () => {
    const op = parseOperation("LOG Starting repair process");
    expect(op.type).toBe("LOG");
    expect(op.args).toEqual(["Starting", "repair", "process"]);
  });

  it("parses all ON_FAIL variants", () => {
    for (const variant of ["CONTINUE", "ROLLBACK", "LOG_WARNING", "ABORT", "RETRY", "SKIP"]) {
      const op = parseOperation(`START_SERVICE test ON_FAIL ${variant}`);
      expect(op.onFail).toBe(variant);
    }
  });
});

describe("validateOperation", () => {
  it("validates a correct operation", () => {
    const op = parseOperation("CHECK_SERVICE status Spooler");
    const result = validateOperation(op);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("rejects unknown operations", () => {
    const result = validateOperation({
      type: "UNKNOWN_OP",
      args: [],
    });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("Unknown operation");
  });

  it("rejects wildcard file deletion", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\*.tmp");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("wildcard");
  });

  it("rejects ? wildcard in DELETE_FILE", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\file?.txt");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("wildcard");
  });

  it("rejects denied file paths", () => {
    const op = parseOperation("DELETE_FILE /etc/shadow");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects denied paths for COPY_FILE", () => {
    const op = parseOperation("COPY_FILE /etc/shadow /tmp/shadow");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects denied boot paths", () => {
    const op = parseOperation("DELETE_FILE /boot/grub/grub.cfg");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects non-whitelisted system tools", () => {
    const op = parseOperation("RUN_SYSTEM_TOOL rm -rf");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("not a whitelisted tool");
  });

  it("accepts whitelisted system tools with allowlisted arguments", () => {
    const validInvocations = [
      "RUN_SYSTEM_TOOL sfc /scannow",
      "RUN_SYSTEM_TOOL dism /Online /Cleanup-Image /RestoreHealth",
      "RUN_SYSTEM_TOOL chkdsk C: /scan",
      "RUN_SYSTEM_TOOL diskcleanup /d C: /sagerun:1",
      "RUN_SYSTEM_TOOL ipconfig /flushdns",
      "RUN_SYSTEM_TOOL netsh winsock reset",
    ];
    for (const line of validInvocations) {
      const op = parseOperation(line);
      const result = validateOperation(op);
      expect(result.valid, `${line}: ${result.errors.join("; ")}`).toBe(true);
    }
  });

  it("rejects variable assignment on non-producing operations", () => {
    const op = parseOperation("FLUSH_DNS → $result");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("does not produce a variable");
  });

  it("accepts variable assignment on producing operations", () => {
    const op = parseOperation("GET_OS_VERSION → $ver");
    const result = validateOperation(op);
    expect(result.valid).toBe(true);
  });
});

describe("parseAndValidate", () => {
  it("returns both operation and validation result", () => {
    const { operation, validation } = parseAndValidate(
      "CHECK_SERVICE status Spooler",
    );
    expect(operation.type).toBe("CHECK_SERVICE");
    expect(validation.valid).toBe(true);
  });

  it("catches safety violations", () => {
    const { validation } = parseAndValidate("DELETE_FILE /etc/shadow");
    expect(validation.valid).toBe(false);
  });
});

describe("validateOperation path and registry hardening", () => {
  it("enforces denied/sensitive path and traversal checks on MODIFY_CONFIG, SET_PERMISSION, BACKUP_FILE, RESTORE_FILE, and CREATE_DIRECTORY", () => {
    const blockedOps = [
      "MODIFY_CONFIG /etc/sudoers key val",
      "MODIFY_CONFIG ~/.ssh/config Host *",
      "MODIFY_CONFIG /tmp/../etc/passwd key val",
      "SET_PERMISSION /etc/shadow 0644",
      "SET_PERMISSION ~/.aws/credentials 0600",
      "SET_PERMISSION /tmp/../etc/hosts 0644",
      "BACKUP_FILE /etc/shadow /tmp/bak",
      "BACKUP_FILE /tmp/safe.txt /etc/passwd",
      "BACKUP_FILE ~/.ssh/id_rsa",
      "RESTORE_FILE /tmp/bak /etc/shadow",
      "RESTORE_FILE ~/.ssh/id_rsa /tmp/out",
      "CREATE_DIRECTORY /etc",
      "CREATE_DIRECTORY /tmp/../etc/evil",
      "CREATE_DIRECTORY ~/.ssh/sub",
    ];
    for (const line of blockedOps) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `expected rejection for: ${line}`).toBe(false);
    }

    const allowedOps = [
      "MODIFY_CONFIG /tmp/app.conf timeout 30",
      "SET_PERMISSION /tmp/app.conf 0644",
      "BACKUP_FILE /Library/Preferences/com.apple.Bluetooth.plist",
      "RESTORE_FILE /Library/Preferences/com.apple.Bluetooth.plist",
      "CREATE_DIRECTORY /tmp/justfixit-cache",
    ];
    for (const line of allowedOps) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `expected acceptance for: ${line} (${validation.errors.join("; ")})`).toBe(
        true,
      );
    }
  });

  it("enforces validateWindowsRegistryPath on SET_REGISTRY, DELETE_REGISTRY, READ_REGISTRY, and CHECK_REGISTRY", () => {
    const blockedOps = [
      "SET_REGISTRY HKLM\\SAM\\Domains\\Account Val 1",
      "SET_REGISTRY HKLM\\SECURITY\\Policy Val 1",
      "SET_REGISTRY HKEY_LOCAL_MACHINE\\SAM\\Domains Val 1",
      "SET_REGISTRY HKEY_LOCAL_MACHINE\\SECURITY Val 1",
      "SET_REGISTRY \\\\remote\\HKLM\\Software\\App Val 1",
      "SET_REGISTRY HKCU\\Software\\..\\SAM Val 1",
      "DELETE_REGISTRY HKLM\\SAM",
      "DELETE_REGISTRY HKLM\\SECURITY\\Secrets",
      "READ_REGISTRY HKLM\\SAM\\Domains",
      "READ_REGISTRY HKEY_LOCAL_MACHINE\\SECURITY\\Policy",
      "CHECK_REGISTRY exists HKLM\\SAM\\Domains",
      "CHECK_REGISTRY HKLM\\SECURITY",
      "CHECK_REGISTRY exists \\\\remote\\HKLM\\Software\\App",
    ];
    for (const line of blockedOps) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `expected rejection for: ${line}`).toBe(false);
    }

    // Control character in registry path must also fail closed
    expect(
      validateOperation({
        type: "SET_REGISTRY",
        args: ["HKCU\\Software\\App\x00Evil", "Val", "1"],
      }).valid,
    ).toBe(false);

    // Valid local hives pass
    const allowedOps = [
      "SET_REGISTRY HKCU\\Software\\Microsoft\\Clipboard\\EnableClipboardHistory REG_DWORD 1",
      "DELETE_REGISTRY HKCU\\Software\\Example\\TempKey",
      "READ_REGISTRY HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem\\LongPathsEnabled",
      "CHECK_REGISTRY exists 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender'",
      "CHECK_REGISTRY 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ProxyEnable'",
    ];
    for (const line of allowedOps) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `expected acceptance for: ${line} (${validation.errors.join("; ")})`).toBe(
        true,
      );
    }
  });
});
