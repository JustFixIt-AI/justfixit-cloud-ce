/**
 * Collection Manifest — TypeScript mirror of the Rust privacy manifest.
 *
 * Provides cloud-side validation that incoming diagnostic payloads
 * do not contain LOCAL_ONLY fields. This is a defense-in-depth measure:
 * the local agent's egress filter should strip PII, but the cloud API
 * can independently reject payloads that leak through.
 */

// ─── Field Classification ────────────────────────────────────────

export type DataClassification = "transmit" | "local_only" | "redact";

export interface FieldRule {
  section: string;
  field: string;
  classification: DataClassification;
  redact_strategy?: "strip_directory_path" | "keep_root_only";
}

// ─── Default Manifest ────────────────────────────────────────────

export const DEFAULT_COLLECTION_MANIFEST: FieldRule[] = [
  // Transmit — safe to send
  { section: "os", field: "name", classification: "transmit" },
  { section: "os", field: "version", classification: "transmit" },
  { section: "os", field: "arch", classification: "transmit" },
  { section: "cpu", field: "usage_percent", classification: "transmit" },
  { section: "cpu", field: "core_count", classification: "transmit" },
  { section: "cpu", field: "frequency_mhz", classification: "transmit" },
  { section: "memory", field: "total_bytes", classification: "transmit" },
  { section: "memory", field: "used_bytes", classification: "transmit" },
  { section: "memory", field: "available_bytes", classification: "transmit" },
  { section: "memory", field: "usage_percent", classification: "transmit" },
  { section: "disk", field: "name", classification: "transmit" },
  { section: "disk", field: "total_bytes", classification: "transmit" },
  { section: "disk", field: "available_bytes", classification: "transmit" },
  { section: "disk", field: "usage_percent", classification: "transmit" },
  { section: "disk", field: "fs_type", classification: "transmit" },
  { section: "network", field: "name", classification: "transmit" },
  { section: "network", field: "is_up", classification: "transmit" },
  { section: "process", field: "pid", classification: "transmit" },
  { section: "process", field: "cpu_usage", classification: "transmit" },
  { section: "process", field: "memory_bytes", classification: "transmit" },
  { section: "service", field: "name", classification: "transmit" },
  { section: "service", field: "status", classification: "transmit" },

  // Local Only — MUST NOT appear in cloud payloads
  { section: "os", field: "hostname", classification: "local_only" },
  { section: "network", field: "mac_address", classification: "local_only" },
  { section: "network", field: "ip_addresses", classification: "local_only" },
  { section: "disk", field: "mount_point", classification: "local_only" },

  // Redact — transformed before transmission
  {
    section: "process",
    field: "name",
    classification: "redact",
    redact_strategy: "strip_directory_path",
  },
  {
    section: "disk",
    field: "mount_point_display",
    classification: "redact",
    redact_strategy: "keep_root_only",
  },
];

// ─── Runtime config ──────────────────────────────────────────────

let activeManifest: FieldRule[] = [...DEFAULT_COLLECTION_MANIFEST];

/** Load a custom collection manifest. */
export function loadCollectionManifest(manifest: FieldRule[]): void {
  activeManifest = [...manifest];
}

/** Reset to default manifest. */
export function resetCollectionManifest(): void {
  activeManifest = [...DEFAULT_COLLECTION_MANIFEST];
}

/** Get the active manifest. */
export function getCollectionManifest(): readonly FieldRule[] {
  return activeManifest;
}

// ─── Validation helpers ──────────────────────────────────────────

/** Fields that must NEVER be present in a cloud-bound payload. */
export function getLocalOnlyFields(): FieldRule[] {
  return activeManifest.filter((r) => r.classification === "local_only");
}

/** Validate that a payload object does not contain LOCAL_ONLY fields. */
export function validatePayloadPrivacy(payload: Record<string, unknown>): {
  valid: boolean;
  violations: string[];
} {
  const violations: string[] = [];
  const localOnly = getLocalOnlyFields();

  for (const rule of localOnly) {
    const section = payload[rule.section];
    if (section && typeof section === "object" && section !== null) {
      if (rule.field in (section as Record<string, unknown>)) {
        violations.push(`${rule.section}.${rule.field} is LOCAL_ONLY and must not be transmitted`);
      }
    }

    // Also check arrays (e.g., network is an array of interfaces)
    if (Array.isArray(section)) {
      for (const item of section) {
        if (item && typeof item === "object" && rule.field in item) {
          violations.push(
            `${rule.section}[].${rule.field} is LOCAL_ONLY and must not be transmitted`,
          );
          break;
        }
      }
    }
  }

  return { valid: violations.length === 0, violations };
}
