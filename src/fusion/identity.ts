/**
 * Shared pieces of the identity tools (Identity, Identity Findings, Identity
 * Posture and Dark Web Intelligence GraphQL APIs v1): the masked password
 * filter, error translation and the row formatters.
 */

import { FusionGraphQLError } from "../client/fusion-client.js";
import type {
  FusionIdentity,
  FusionIdentityFinding,
  FusionIdentityBreach,
  FusionIdentityVip,
} from "./types.js";

/** Severity and risk labels the identity APIs use. Findings and identities name their buckets differently. */
export const FINDING_SEVERITY_LABELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export const FINDING_STATUSES = ["OPEN", "RESOLVED", "DISMISSED"] as const;
export const IDENTITY_RISK_SEVERITIES = ["UNKNOWN", "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export const IDENTITY_STATUSES = ["UNKNOWN", "ACTIVE", "DISABLED", "LOCKED", "DELETED"] as const;
export const IDENTITY_MAX_PAGE = 500;

const MASKED_PASSWORD_KEY = /^masked_?password$/i;

/**
 * Drops every masked password key at any depth. A credential leak finding's
 * result and history diff carry masked_password ("***f60", 05/12/2026); the
 * tools return no part of a leaked password.
 */
export function withoutMaskedPasswords(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutMaskedPasswords);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, inner] of Object.entries(value)) {
      if (MASKED_PASSWORD_KEY.test(key)) continue;
      out[key] = withoutMaskedPasswords(inner);
    }
    return out;
  }
  if (typeof value === "string" && /masked_?password/i.test(value)) {
    // A JSON document inside a string (a finding's result, a diff value)
    try {
      return withoutMaskedPasswords(JSON.parse(value));
    } catch {
      return value.replace(/("?masked_?password"?\s*[:=]\s*)("[^"]*"|[^\s,}]+)/gi, "$1\"[removed]\"");
    }
  }
  return value;
}

/** A finding's result is a JSON string; parse it so the caller gets structure, without the masked password. */
export function parseFindingResult(result: string | null | undefined): unknown {
  if (result === null || result === undefined || result === "") return null;
  try {
    return withoutMaskedPasswords(JSON.parse(result));
  } catch {
    return withoutMaskedPasswords(result);
  }
}

const NO_ITDR = /does not have any required services/i;

/** The tenant lacks Identity Detection and Response, which the VIP writes need. */
export function isMissingItdrService(error: unknown): boolean {
  return error instanceof FusionGraphQLError && error.errors.some((entry) => NO_ITDR.test(entry.message ?? ""));
}

/** Rethrows the service's missing-licence answer as something to act on. */
export function rethrowIdentityError(what: string) {
  return (error: unknown): never => {
    if (isMissingItdrService(error)) {
      throw new Error(
        `${what} needs the Identity Detection and Response (ITDR) service, which this tenant does not have. Nothing was changed. (${(error as Error).message})`
      );
    }
    throw error;
  };
}

/**
 * True for the error findingOverallRisk gives on a tenant with no identity
 * findings: a null calculatedAt the schema does not allow (05/12/2026).
 */
export function isNoRiskScoreYet(message: string): boolean {
  return /calculatedAt/.test(message) && /null/i.test(message);
}

export const NO_RISK_SCORE_NOTE =
  "No identity risk score on this tenant yet: Sophos computes it from identity findings, and the tenant has none (no ITDR identity provider, or no findings).";

export function formatIdentity(identity: FusionIdentity) {
  return {
    external_id: identity.externalId,
    provider_id: identity.provider?.id ?? null,
    provider_name: identity.provider?.name ?? null,
    provider_type: identity.provider?.type ?? null,
    display_name: identity.displayName,
    status: identity.status,
    emails: identity.emails ?? [],
    user_names: identity.userNames ?? [],
    title: identity.title ?? null,
    department: identity.department ?? null,
    employee_type: identity.employeeType ?? null,
    is_admin: identity.isAdmin,
    is_guest: identity.isGuest,
    has_mfa: identity.hasMfa,
    has_passwordless_mfa: identity.hasPasswordlessMfa,
    primary_mfa_method: identity.primaryMfaMethod || null,
    is_compromised: identity.isCompromised,
    is_vip: identity.isVip,
    is_cloud_only: identity.isCloudOnly,
    is_agent: identity.isAgent,
    risk_score_0_to_1: identity.riskScore ?? null,
    risk_score_severity: identity.riskScoreSeverity,
    icon: identity.icon,
    tags: identity.tags ?? [],
    created_at: identity.createdAt ?? null,
    last_active_at: identity.lastActiveAt ?? null,
    last_password_change_at: identity.lastPasswordChangeAt ?? null,
  };
}

export function formatFinding(finding: FusionIdentityFinding) {
  return {
    id: finding.id,
    status: finding.status,
    severity_label: finding.severityLabel,
    severity_0_to_1: finding.severity,
    confidence_0_to_1: finding.confidenceScore,
    title: finding.check?.title ?? null,
    check_id: finding.check?.id ?? null,
    category: finding.check?.category ?? null,
    provider_type: finding.check?.providerType ?? null,
    subject: finding.primaryReference
      ? {
          id: finding.primaryReference.id,
          type: finding.primaryReference.derivedType,
          name: finding.primaryReference.displayName ?? null,
        }
      : null,
    source: finding.source ? { type: finding.source.type, id: finding.source.id } : null,
    is_new: finding.isNew,
    first_seen: finding.firstSeen,
    last_seen: finding.lastSeen,
    last_modified: finding.lastModified,
    closed_at: finding.closedAt ?? null,
    status_comments: finding.statusComments ?? null,
    case_ids: finding.caseIDs ?? [],
    detection_ids: finding.detectionIDs ?? [],
  };
}

/** A breach row. The masked password is never selected, so it can't appear here. */
export function formatBreach(breach: FusionIdentityBreach) {
  return {
    thirdparty_id: breach.thirdpartyId,
    username: breach.username,
    domain: breach.domain,
    is_active: breach.isActive,
    plaintext_password_exposed: breach.plaintextPassword,
    password_hash_exposed: breach.hashPassword,
    date: breach.date ?? null,
    publish_date: breach.publishDate,
    inactive_at: breach.inactiveAt ?? null,
    identity: breach.identity
      ? { external_id: breach.identity.externalId, provider_id: breach.identity.provider?.id ?? null }
      : null,
    source: breach.source
      ? {
          id: breach.source.id,
          title: breach.source.title,
          feed: breach.source.source,
          description: breach.source.description,
          breach_date: breach.source.breachDate ?? null,
          leaked_date: breach.source.leakedDate ?? null,
        }
      : null,
  };
}

export function formatVip(vip: FusionIdentityVip | null | undefined) {
  if (!vip) return null;
  return {
    external_id: vip.identity?.externalId ?? null,
    provider_id: vip.identity?.provider?.id ?? null,
    emails: vip.emails ?? [],
    phone_numbers: vip.phoneNumbers ?? [],
    social_media: vip.socialMedia ?? [],
    zip_code: vip.zipCode ?? null,
  };
}

/** Midnight UTC at the start of the day after now: the exclusive end that includes today. */
export function endOfTodayUtc(now = new Date()): Date {
  const end = new Date(now);
  end.setUTCHours(0, 0, 0, 0);
  end.setUTCDate(end.getUTCDate() + 1);
  return end;
}
