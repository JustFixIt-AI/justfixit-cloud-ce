import { describe, it, expect } from "vitest";
import { systemOperations, WHITELISTED_SYSTEM_TOOLS } from "../../src/operations/system.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("System operations", () => {
  it("registers REBOOT and RUN_SYSTEM_TOOL", () => {
    expect(systemOperations["REBOOT"]).toBeDefined();
    expect(systemOperations["RUN_SYSTEM_TOOL"]).toBeDefined();
  });

  it("REBOOT has critical risk level", () => {
    expect(systemOperations["REBOOT"].riskLevel).toBe("critical");
  });

  it("parses REBOOT (no args)", () => {
    const op = parseOperation("REBOOT");
    expect(op.type).toBe("REBOOT");
    expect(op.args).toEqual([]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("accepts all whitelisted system tools with valid allowlisted arguments", () => {
    const validArgsByTool: Record<string, string> = {
      sfc: "/scannow",
      dism: "/Online /Cleanup-Image /RestoreHealth",
      chkdsk: "C: /scan",
      chkntfs: "/x C:",
      diskcleanup: "/d C: /sagerun:1",
      cleanmgr: "/d C: /verylowdisk",
      ipconfig: "/flushdns",
      netsh: "winsock reset",
      wsreset: "",
      mpcmdrun: "-SignatureUpdate",
      officeclicktorun: "scenario=Repair platform=x64 culture=en-us",
      dscacheutil: "-flushcache",
      tmutil: "status",
      diskutil: "list",
      sw_vers: "",
      system_profiler: "SPHardwareDataType",
      mdutil: "-s /",
      softwareupdate: "-l",
      networksetup: "-listallnetworkservices",
      spctl: "--status",
      purge: "",
      nvram: "-p",
      pmset: "-g",
      socketfilterfw: "--getglobalstate",
      systemsetup: "-gettimezone",
      sntp: "time.apple.com",
      fdesetup: "status",
      defaults: "read com.apple.finder",
      systemctl: "--failed",
      journalctl: "--disk-usage",
      lsblk: "-f",
      uname: "-a",
    };
    for (const tool of WHITELISTED_SYSTEM_TOOLS) {
      expect(validArgsByTool[tool], `missing valid sample args for ${tool}`).toBeDefined();
      const suffix = validArgsByTool[tool] ? ` ${validArgsByTool[tool]}` : "";
      const op = parseOperation(`RUN_SYSTEM_TOOL ${tool}${suffix}`);
      const result = validateOperation(op);
      expect(result.valid, `${tool}: ${result.errors.join("; ")}`).toBe(true);
    }
  });

  it("rejects non-whitelisted tools", () => {
    const dangerous = ["rm", "format", "dd", "curl", "wget", "powershell"];
    for (const tool of dangerous) {
      const op = parseOperation(`RUN_SYSTEM_TOOL ${tool}`);
      const result = validateOperation(op);
      expect(result.valid).toBe(false);
      expect(result.errors[0]).toContain("not a whitelisted tool");
    }
  });

  it("parses RUN_SYSTEM_TOOL sfc with arguments", () => {
    const op = parseOperation("RUN_SYSTEM_TOOL sfc /scannow");
    expect(op.type).toBe("RUN_SYSTEM_TOOL");
    expect(op.args).toEqual(["sfc", "/scannow"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses RUN_SYSTEM_TOOL dism with arguments", () => {
    const op = parseOperation("RUN_SYSTEM_TOOL dism /Online /Cleanup-Image /RestoreHealth");
    expect(op.type).toBe("RUN_SYSTEM_TOOL");
    expect(op.args[0]).toBe("dism");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("whitelisted tools list includes all platforms", () => {
    // Windows
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("sfc");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("dism");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("chkdsk");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("diskcleanup");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("cleanmgr");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("ipconfig");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("netsh");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("wsreset");
    // macOS
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("dscacheutil");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("tmutil");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("diskutil");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("networksetup");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("spctl");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("purge");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("nvram");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("pmset");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("socketfilterfw");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("systemsetup");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("sntp");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("fdesetup");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("defaults");
    // Linux
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("systemctl");
    expect(WHITELISTED_SYSTEM_TOOLS).toContain("journalctl");
  });
});
