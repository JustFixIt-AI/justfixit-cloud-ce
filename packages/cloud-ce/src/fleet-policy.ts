/**
 * Cross-OS MDM / Intune / GPO / Jamf / Ansible fleet policy bundle generator
 * for `@justfixit/cloud-ce` Small Business / Team Repair Hub (OSS-3 / ADR-031).
 */

import { lstatSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const ED25519_HEX_RE = /^[0-9a-f]{64}$/i;

export interface FleetPolicyInput {
  catalogUrl: string;
  publicKeyHex: string;
  orgName?: string;
}

export interface FleetPolicyBundle {
  catalogPolicyJson: string;
  windowsPowerShell: string;
  macosShell: string;
  linuxShell: string;
}

/**
 * Validate a self-hosted fleet catalog URL strictly:
 *   - Must use `https://`
 *   - Must not contain embedded credentials, query string, or fragment
 */
export function validateFleetCatalogUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid fleet catalog URL: ${trimmed}`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`Fleet catalog URL must use https:// (got ${parsed.protocol}): ${trimmed}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Fleet catalog URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Fleet catalog URL must not contain query strings or fragments.");
  }
  if (!parsed.hostname) {
    throw new Error(`Fleet catalog URL is missing a hostname: ${trimmed}`);
  }
  return trimTrailingSlashes(trimmed);
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1;
  return value.slice(0, end);
}

function assertNotSymlink(targetPath: string): void {
  try {
    if (lstatSync(targetPath).isSymbolicLink()) {
      throw new Error(`Refusing to write through symlink: ${targetPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}

export function buildFleetPolicyBundle(input: FleetPolicyInput): FleetPolicyBundle {
  const catalogUrl = validateFleetCatalogUrl(input.catalogUrl);
  const pubKeyHex = input.publicKeyHex.trim().toLowerCase();
  if (!ED25519_HEX_RE.test(pubKeyHex)) {
    throw new Error("publicKeyHex must be a 64-character hex Ed25519 public key.");
  }
  const orgLabel = (input.orgName?.trim() || "Organization").replace(/[\r\n`"']/g, "");

  const policyObj = {
    schema_version: 1,
    self_hosted_catalog_url: catalogUrl,
    self_hosted_public_key: pubKeyHex,
  };
  const catalogPolicyJson = `${JSON.stringify(policyObj, null, 2)}\n`;
  // Safe single-quoted literal escaping for shell/PowerShell
  const jsonForPosix = catalogPolicyJson.trimEnd();
  const jsonForPs = catalogPolicyJson.trimEnd().replaceAll("'", "''");

  const windowsPowerShell = [
    `# JustFixIt.AI Fleet Catalog Policy Installer — Windows (Intune / GPO)`,
    `# Organization: ${orgLabel}`,
    `# Run elevated (SYSTEM / Administrator).`,
    `$ErrorActionPreference = 'Stop'`,
    `$PolicyDir = Join-Path $env:ProgramData 'JustFixItPolicy'`,
    `$PolicyFile = Join-Path $PolicyDir 'catalog-policy.json'`,
    `New-Item -ItemType Directory -Path $PolicyDir -Force | Out-Null`,
    `$Json = @'`,
    jsonForPs,
    `'@`,
    `Set-Content -Path $PolicyFile -Value $Json -Encoding UTF8 -NoNewline`,
    `# Lock permissions: Administrators & SYSTEM Full Control, Users Read-Only`,
    `icacls $PolicyDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null`,
    `Write-Output "Installed $PolicyFile"`,
    ``,
  ].join("\n");

  const macosShell = [
    `#!/usr/bin/env bash`,
    `# JustFixIt.AI Fleet Catalog Policy Installer — macOS (Jamf / MDM)`,
    `# Organization: ${orgLabel}`,
    `set -euo pipefail`,
    `POLICY_DIR="/Library/Application Support/JustFixItPolicy"`,
    `POLICY_FILE="\${POLICY_DIR}/catalog-policy.json"`,
    `mkdir -p "$POLICY_DIR"`,
    `cat > "$POLICY_FILE" <<'JFI_POLICY_EOF'`,
    jsonForPosix,
    `JFI_POLICY_EOF`,
    `chown root:wheel "$POLICY_DIR" "$POLICY_FILE"`,
    `chmod 0755 "$POLICY_DIR"`,
    `chmod 0644 "$POLICY_FILE"`,
    `echo "Installed $POLICY_FILE"`,
    ``,
  ].join("\n");

  const linuxShell = [
    `#!/usr/bin/env bash`,
    `# JustFixIt.AI Fleet Catalog Policy Installer — Linux (Ansible / MDM)`,
    `# Organization: ${orgLabel}`,
    `set -euo pipefail`,
    `POLICY_DIR="/etc/justfixit"`,
    `POLICY_FILE="\${POLICY_DIR}/catalog-policy.json"`,
    `mkdir -p "$POLICY_DIR"`,
    `cat > "$POLICY_FILE" <<'JFI_POLICY_EOF'`,
    jsonForPosix,
    `JFI_POLICY_EOF`,
    `chown root:root "$POLICY_DIR" "$POLICY_FILE"`,
    `chmod 0755 "$POLICY_DIR"`,
    `chmod 0644 "$POLICY_FILE"`,
    `echo "Installed $POLICY_FILE"`,
    ``,
  ].join("\n");

  return {
    catalogPolicyJson,
    windowsPowerShell,
    macosShell,
    linuxShell,
  };
}

export function writeFleetPolicyBundle(
  outDir: string,
  bundle: FleetPolicyBundle,
): string[] {
  const target = resolve(outDir);
  assertNotSymlink(target);
  mkdirSync(target, { recursive: true });

  const files: Array<{ name: string; content: string; mode: number }> = [
    { name: "catalog-policy.json", content: bundle.catalogPolicyJson, mode: 0o644 },
    { name: "install-policy-windows.ps1", content: bundle.windowsPowerShell, mode: 0o644 },
    { name: "install-policy-macos.sh", content: bundle.macosShell, mode: 0o755 },
    { name: "install-policy-linux.sh", content: bundle.linuxShell, mode: 0o755 },
  ];

  const written: string[] = [];
  for (const f of files) {
    const p = join(target, f.name);
    assertNotSymlink(p);
    writeFileSync(p, f.content, { encoding: "utf8", mode: f.mode });
    written.push(p);
  }
  return written;
}
