/**
 * Canonical Role-Based Access Control (RBAC) Model (`FEAT-009`).
 *
 * Single source of truth shared between the Repair Intelligence API (enforcement)
 * and the web dashboard UI (role-aware navigation & route guards).
 *
 * Security invariants:
 * - Fail closed: unrecognized roles yield zero permissions.
 * - Privilege escalation guard: only `owner` may grant `owner` or modify/revoke
 *   an existing `owner` account (`canAssignRole`).
 * - Tenant-scoped roles (`msp_admin` -> `org_id`, `family_admin` -> `family_id`)
 *   require explicit verified scope claims.
 */

export const ALL_ROLES = [
  "owner",
  "admin",
  "operator",
  "reviewer",
  "vendor",
  "contributor",
  "msp_admin",
  "family_admin",
  "user",
] as const;

export type Role = (typeof ALL_ROLES)[number];

export const ALL_PERMISSIONS = [
  "diagnostics:run",
  "packages:read",
  "jfx:submit",
  "jfx:publish_direct",
  "jfx:review",
  "ops:read",
  "ops:write",
  "rbac:read",
  "rbac:manage_members",
  "rbac:manage_owners",
  "audit:read",
  "fleet:manage_org",
  "fleet:manage_family",
] as const;

export type Permission = (typeof ALL_PERMISSIONS)[number];

export interface RoleDefinition {
  role: Role;
  label: string;
  description: string;
  requiresOrgId: boolean;
  requiresFamilyId: boolean;
  permissions: readonly Permission[];
}

const ROLE_SET: ReadonlySet<string> = new Set<string>(ALL_ROLES);

export const ROLE_PERMISSIONS: Readonly<Record<Role, readonly Permission[]>> = {
  owner: [...ALL_PERMISSIONS],
  admin: [
    "diagnostics:run",
    "packages:read",
    "jfx:submit",
    "jfx:publish_direct",
    "jfx:review",
    "ops:read",
    "ops:write",
    "rbac:read",
    "rbac:manage_members",
    "audit:read",
    "fleet:manage_org",
    "fleet:manage_family",
  ],
  operator: [
    "diagnostics:run",
    "packages:read",
    "jfx:submit",
    "jfx:review",
    "ops:read",
    "ops:write",
    "rbac:read",
    "audit:read",
  ],
  reviewer: [
    "diagnostics:run",
    "packages:read",
    "jfx:submit",
    "jfx:review",
    "ops:read",
  ],
  vendor: [
    "diagnostics:run",
    "packages:read",
    "jfx:submit",
    "jfx:publish_direct",
  ],
  contributor: [
    "diagnostics:run",
    "packages:read",
    "jfx:submit",
  ],
  msp_admin: [
    "diagnostics:run",
    "packages:read",
    "fleet:manage_org",
  ],
  family_admin: [
    "diagnostics:run",
    "packages:read",
    "fleet:manage_family",
  ],
  user: [
    "diagnostics:run",
    "packages:read",
  ],
};

export const ROLE_DEFINITIONS: readonly RoleDefinition[] = [
  {
    role: "owner",
    label: "Owner",
    description: "Founder / root co-owner with full platform control including owner delegation.",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.owner,
  },
  {
    role: "admin",
    label: "Admin",
    description: "Platform co-manager: manages non-owner roles, cloud ops config, JFX reviews, and audit logs.",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.admin,
  },
  {
    role: "operator",
    label: "Operator",
    description: "Cloud & SRE co-manager: updates runtime flags/announcements, inspects telemetry & audit logs, reviews JFX.",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.operator,
  },
  {
    role: "reviewer",
    label: "JFX Reviewer",
    description: "Security & QA reviewer: inspects Gate-1 reports and approves or rejects submitted JFX packages.",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.reviewer,
  },
  {
    role: "vendor",
    label: "Verified Vendor",
    description: "Software vendor: submits and manages vendor-namespace JFX repair packages.",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.vendor,
  },
  {
    role: "contributor",
    label: "Contributor",
    description: "Community JFX author: submits JFX packages into the moderated review queue.",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.contributor,
  },
  {
    role: "msp_admin",
    label: "MSP / Team Admin",
    description: "Organization IT admin scoped strictly to an assigned org_id fleet.",
    requiresOrgId: true,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.msp_admin,
  },
  {
    role: "family_admin",
    label: "Family Admin",
    description: "Family plan admin scoped strictly to an assigned family_id device group.",
    requiresOrgId: false,
    requiresFamilyId: true,
    permissions: ROLE_PERMISSIONS.family_admin,
  },
  {
    role: "user",
    label: "User",
    description: "Standard authenticated desktop and web user (least-privilege default).",
    requiresOrgId: false,
    requiresFamilyId: false,
    permissions: ROLE_PERMISSIONS.user,
  },
];

/** Type guard: true iff `value` is a recognized canonical RBAC role. */
export function isValidRole(value: unknown): value is Role {
  return typeof value === "string" && ROLE_SET.has(value);
}

/** Return all permissions granted to `role` (empty array for unrecognized roles — fail closed). */
export function getPermissionsForRole(role: unknown): readonly Permission[] {
  if (!isValidRole(role)) {
    return [];
  }
  return ROLE_PERMISSIONS[role];
}

/** True iff `role` holds `permission` (fail closed for unknown roles). */
export function hasPermission(role: unknown, permission: Permission): boolean {
  if (!isValidRole(role)) {
    return false;
  }
  return ROLE_PERMISSIONS[role].includes(permission);
}

/** True iff `role` holds ALL listed `permissions`. */
export function hasAllPermissions(
  role: unknown,
  permissions: readonly Permission[],
): boolean {
  if (!isValidRole(role)) {
    return false;
  }
  const granted = ROLE_PERMISSIONS[role];
  return permissions.every((p) => granted.includes(p));
}

/** True iff `role` holds ANY of the listed `permissions`. */
export function hasAnyPermission(
  role: unknown,
  permissions: readonly Permission[],
): boolean {
  if (!isValidRole(role)) {
    return false;
  }
  const granted = ROLE_PERMISSIONS[role];
  return permissions.some((p) => granted.includes(p));
}

/** True when `role` requires a verified `org_id` tenant scope claim. */
export function requiresOrgScope(role: Role): boolean {
  return role === "msp_admin";
}

/** True when `role` requires a verified `family_id` tenant scope claim. */
export function requiresFamilyScope(role: Role): boolean {
  return role === "family_admin";
}

/**
 * Authorization check for assigning or changing a member's role.
 *
 * Prevents horizontal/vertical privilege escalation:
 * - Actor must hold `rbac:manage_members` (`admin` or `owner`).
 * - Assigning `owner` OR modifying/revoking an existing `owner` requires
 *   `rbac:manage_owners` (`owner` ONLY).
 */
export function canAssignRole(
  actorRole: unknown,
  targetCurrentRole: Role | null,
  targetNewRole: Role,
): boolean {
  if (!isValidRole(actorRole)) {
    return false;
  }
  if (!hasPermission(actorRole, "rbac:manage_members")) {
    return false;
  }
  const touchesOwner = targetCurrentRole === "owner" || targetNewRole === "owner";
  if (touchesOwner && !hasPermission(actorRole, "rbac:manage_owners")) {
    return false;
  }
  return true;
}

/** True when `role` can access at least one tab of the Admin/Co-Management Console. */
export function canAccessAdminConsole(role: unknown): boolean {
  return hasAnyPermission(role, ["ops:read", "jfx:review", "rbac:read", "audit:read"]);
}

export type MemberStatus = "active" | "invited" | "revoked";

export interface RbacMember {
  id: string;
  uid?: string;
  email: string;
  display_name?: string;
  role: Role;
  status: MemberStatus;
  org_id?: string;
  family_id?: string;
  auth_provider?: string;
  invited_by?: string;
  created_at: string;
  updated_at: string;
}

export type JfxSubmissionStatus =
  | "pending_review"
  | "changes_requested"
  | "approved"
  | "rejected";

export interface JfxSubmission {
  id: string;
  package_id: string;
  version: string;
  title: string;
  tier: "vendor" | "community" | "experimental";
  platforms: string[];
  content_hash: string;
  package_json: Record<string, unknown>;
  release_notes: string;
  status: JfxSubmissionStatus;
  submitted_by_uid: string;
  submitted_by_email: string;
  submitted_by_role: Role;
  submitted_at: string;
  reviewed_by_uid?: string;
  reviewed_by_email?: string;
  reviewed_at?: string;
  review_notes?: string;
  gate1_valid: boolean;
}

export type AuditActionType =
  | "member.invited"
  | "member.role_updated"
  | "member.revoked"
  | "api_key.registered"
  | "submission.created"
  | "submission.approved"
  | "submission.changes_requested"
  | "submission.rejected"
  | "ops.runtime_config_updated"
  | "ops.fix_reenabled"
  | "ops.bounty_payout_decision"
  | "ops.security_advisory_reviewed"
  | "contributor.wallet_bound"
  | "ops.solana_proposal_created"
  | "ops.solana_payout_confirmed"
  | "ops.tax_export_generated";

export interface RbacAuditEntry {
  id: string;
  timestamp: string;
  actor_uid: string;
  actor_email: string;
  actor_role: Role;
  action: AuditActionType;
  target_id: string;
  summary: string;
}

export interface OpsRuntimeConfig {
  feature_flags: Record<string, boolean>;
  min_version: string | null;
  announcement: {
    message: string;
    link: string | null;
    level: "info" | "warning" | "critical";
  } | null;
  scan_interval_secs: number;
  updated_at: string;
  updated_by?: string;
}
