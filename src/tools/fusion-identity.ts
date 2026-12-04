/**
 * Tools: sophos_fusion_list_identities, sophos_fusion_get_identity,
 *        sophos_fusion_list_identity_findings, sophos_fusion_get_identity_finding,
 *        sophos_fusion_get_identity_risk_trend, sophos_fusion_get_identity_risk_history,
 *        sophos_fusion_list_identity_breaches, sophos_fusion_get_identity_posture_status,
 *        sophos_fusion_list_identity_providers, sophos_fusion_set_identity_finding_status,
 *        sophos_fusion_set_identity_vip, sophos_fusion_remove_identity_vip
 *
 * The four identity security GraphQL APIs released 03/12/2026 (Identity,
 * Identity Findings, Identity Posture and Dark Web Intelligence, all v1) on
 * the Sophos Fusion GraphQL endpoint. A tenant without ITDR answers the reads
 * with empty lists; the VIP writes need the ITDR service. No tool returns any
 * part of a leaked password: breaches never select maskedPassword, and a
 * finding's result and history have their masked_password keys removed.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  FusionGraphQLError,
  FusionMutationUnconfirmedError,
  FusionNoResultError,
  type FusionClient,
} from "../client/fusion-client.js";
import type { TenantResolver } from "../client/tenant-resolver.js";
import {
  IDENTITIES,
  IDENTITY,
  IDENTITY_PROVIDERS,
  IDENTITY_PROVIDER_IDS,
  RISK_SCORE_HISTORY,
} from "../fusion/queries/identity.js";
import {
  IDENTITY_FINDING,
  IDENTITY_FINDING_STATUS,
  IDENTITY_FINDINGS,
  IDENTITY_RISK_TREND,
  SET_IDENTITY_FINDING_STATUS,
} from "../fusion/queries/identity-findings.js";
import { IDENTITY_LAST_RAN_REPORT_TIME, IDENTITY_POSTURES } from "../fusion/queries/identity-posture.js";
import {
  DELETE_IDENTITY_VIP,
  IDENTITY_BREACHES,
  IDENTITY_VIP,
  UPSERT_IDENTITY_VIP,
} from "../fusion/queries/identity-compromise.js";
import {
  endOfTodayUtc,
  FINDING_SEVERITY_LABELS,
  FINDING_STATUSES,
  formatBreach,
  formatFinding,
  formatIdentity,
  formatVip,
  IDENTITY_MAX_PAGE,
  IDENTITY_RISK_SEVERITIES,
  IDENTITY_STATUSES,
  isNoRiskScoreYet,
  NO_RISK_SCORE_NOTE,
  parseFindingResult,
  rethrowIdentityError,
  withoutMaskedPasswords,
} from "../fusion/identity.js";
import type {
  FusionIdentitiesResponse,
  FusionIdentityBreachesResponse,
  FusionIdentityFindingResponse,
  FusionIdentityFindingsResponse,
  FusionIdentityFindingStatus,
  FusionIdentityPostureReport,
  FusionIdentityProvider,
  FusionIdentityProvidersResponse,
  FusionIdentityResponse,
  FusionIdentityRiskTrendResponse,
  FusionIdentityVip,
  FusionRiskScoreHistoryResponse,
} from "../fusion/types.js";
import { jsonResult, withErrorHandling, withWarnings } from "./helpers.js";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;
const DESTRUCTIVE = { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true } as const;

const tenantIdField = z.string().guid().optional().describe("Tenant ID. Required for partner/org callers.");
const offsetField = z.number().int().min(0).optional().default(0).describe("Rows to skip (default 0)");
const limitField = z
  .number()
  .int()
  .min(1)
  .max(IDENTITY_MAX_PAGE)
  .optional()
  .default(50)
  .describe(`Rows to return (1 to ${IDENTITY_MAX_PAGE}, default 50)`);
const sortOrderField = z.enum(["ASC", "DESC"]).optional().default("DESC").describe("Sort order (default DESC)");
const isoTimeField = (what: string) =>
  z
    .string()
    .datetime({ offset: true, message: `${what} must be RFC 3339 with Z or an offset, e.g. 2026-11-01T00:00:00Z` })
    .optional();

/** A read after a write: if it fails, the write still happened, so the tool reports it rather than an error. */
async function readAfterWrite<T>(read: () => Promise<T>): Promise<{ ok: true; value: T } | { ok: false; error: string }> {
  try {
    return { ok: true, value: await read() };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

/** The next offset when the page did not reach the total, else null. */
function nextOffset(offset: number, returned: number, total: number | null | undefined): number | null {
  return typeof total === "number" && offset + returned < total ? offset + returned : null;
}

const NO_PROVIDERS_NOTE =
  "No identity providers on this tenant: it has no ITDR identity source (Microsoft Entra ID or on-premises Active Directory), so the identity tools return empty lists.";

export function registerFusionIdentityTools(
  server: McpServer,
  client: FusionClient,
  tenantResolver: TenantResolver
): void {
  // --- List Identities ---
  server.registerTool(
    "sophos_fusion_list_identities",
    {
      title: "List Fusion Identities",
      description: `List the identities Sophos ITDR tracks (Microsoft Entra ID and on-premises Active Directory users), with MFA, admin, guest, compromised and VIP flags and the identity risk score.

risk_score_0_to_1 is a 0 to 1 float; risk_score_severity buckets it (INFORMATIONAL under 0.2, LOW, MEDIUM, HIGH, CRITICAL at 0.8 and above, UNKNOWN when there is no score). One person can appear once per provider: an Entra user and the AD account it syncs from are two identities. A tenant without ITDR returns total 0.

Args:
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.
  - search (string, optional): Text in the display name, given name, surname, email or username.
  - provider_ids (string[], optional): Only these identity providers (sophos_fusion_list_identity_providers).
  - status (string[], optional): ACTIVE, DISABLED, LOCKED, DELETED, UNKNOWN.
  - is_admin, is_guest, has_mfa, has_passwordless_mfa, is_compromised, is_vip, is_cloud_only, stale (boolean, optional): Filters.
    For admins without MFA: is_admin true and has_mfa false.
  - risk_score_severity (string[], optional): INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN.
  - sort_by (string, optional): RISK_SCORE_SEVERITY (default), DISPLAY_NAME, STATUS, EMAILS, CREATED_AT, LAST_UPDATED, LAST_PASSWORD_CHANGE_AT, LAST_ACTIVE_AT.
  - sort_order (string, optional): DESC (default) or ASC.
  - offset (number, optional, default 0) and limit (number, optional, 1 to 500, default 50).

Returns:
  total, offset, returned, next_offset, and identities (external_id, provider_id, display_name, status, emails, MFA, admin, guest, compromised, VIP and agent flags, risk score and severity, last active and password change times). Pass external_id and provider_id to sophos_fusion_get_identity for the risk explanation.`,
      inputSchema: {
        tenant_id: tenantIdField,
        search: z.string().min(1).optional().describe("Text in the name, email or username"),
        provider_ids: z.array(z.string().guid()).min(1).optional().describe("Only these identity provider IDs"),
        status: z.array(z.enum(IDENTITY_STATUSES)).min(1).optional().describe("Identity statuses"),
        is_admin: z.boolean().optional().describe("Admins (true) or non-admins (false)"),
        is_guest: z.boolean().optional().describe("Guests (true) or members (false)"),
        has_mfa: z.boolean().optional().describe("With (true) or without (false) MFA"),
        has_passwordless_mfa: z.boolean().optional().describe("With or without passwordless MFA"),
        is_compromised: z.boolean().optional().describe("Identities with compromised credentials (true) or not"),
        is_vip: z.boolean().optional().describe("VIP identities (true) or not"),
        is_cloud_only: z.boolean().optional().describe("Cloud-only identities (true) or synced ones (false)"),
        stale: z.boolean().optional().describe("Stale identities (true) or not"),
        risk_score_severity: z.array(z.enum(IDENTITY_RISK_SEVERITIES)).min(1).optional().describe("Risk score severities"),
        sort_by: z
          .enum([
            "RISK_SCORE_SEVERITY",
            "DISPLAY_NAME",
            "STATUS",
            "EMAILS",
            "CREATED_AT",
            "LAST_UPDATED",
            "LAST_PASSWORD_CHANGE_AT",
            "LAST_ACTIVE_AT",
          ])
          .optional()
          .default("RISK_SCORE_SEVERITY")
          .describe("Sort field (default RISK_SCORE_SEVERITY)"),
        sort_order: sortOrderField,
        offset: offsetField,
        limit: limitField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async (args) => {
      const tenantId = tenantResolver.resolveTenantId(args.tenant_id);
      const input: Record<string, unknown> = {
        offset: { offset: args.offset, limit: args.limit },
        sortBy: args.sort_by,
        sortOrder: args.sort_order,
      };
      if (args.search) input.fuzzySearch = args.search;
      if (args.provider_ids) input.providers = args.provider_ids;
      if (args.status) input.status = args.status;
      if (args.risk_score_severity) input.riskScoreSeverity = args.risk_score_severity;
      const flags: Array<[keyof typeof args, string]> = [
        ["is_admin", "isAdmin"],
        ["is_guest", "isGuest"],
        ["has_mfa", "hasMfa"],
        ["has_passwordless_mfa", "hasPasswordlessMfa"],
        ["is_compromised", "isCompromised"],
        ["is_vip", "isVip"],
        ["is_cloud_only", "isCloudOnly"],
        ["stale", "stale"],
      ];
      for (const [arg, field] of flags) {
        if (args[arg] !== undefined) input[field] = args[arg];
      }
      const { data, warnings } = await client.query<FusionIdentitiesResponse>(tenantId, IDENTITIES, { input });
      const page = data.identities;
      const rows = page?.identities ?? [];
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            total: page?.total ?? null,
            offset: args.offset,
            returned: rows.length,
            next_offset: nextOffset(args.offset, rows.length, page?.total),
            identities: rows.map(formatIdentity),
          },
          warnings
        ),
        { offset: args.offset, limit: args.limit }
      );
    })
  );

  // --- Get Identity ---
  server.registerTool(
    "sophos_fusion_get_identity",
    {
      title: "Get Fusion Identity",
      description: `Get one identity Sophos ITDR tracks, with the explanation of its risk score and its VIP record.

risk_score_explanation lists the features that pushed the 0 to 1 risk score up (increases) or down (lowers), such as IS_ADMIN, HAS_MFA (no MFA raises it), FINDINGS_GUARDRAIL (open identity findings) and DEPARTMENT. Only this single read carries it. vip is the identity's VIP monitoring record (emails, phone numbers, social media, zip code), or null when it is not a VIP.

Args:
  - external_id (string): The identity's external ID, from sophos_fusion_list_identities.
  - provider_id (string, optional): Its identity provider. Strongly recommended: without it Sophos searches every provider and picks one match at random when the ID repeats.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  The identity's fields as sophos_fusion_list_identities returns them, plus phone numbers, MFA methods, location, on-premises AD names, a link to the identity in its provider portal, risk_score_explanation and vip.`,
      inputSchema: {
        external_id: z.string().min(1).max(255).describe("The identity's external ID"),
        provider_id: z.string().guid().optional().describe("The identity provider ID (strongly recommended)"),
        tenant_id: tenantIdField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async ({ external_id, provider_id, tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const variables: Record<string, unknown> = { id: external_id, externalId: external_id };
      if (provider_id) variables.provider = provider_id;
      const { data, warnings } = await client.query<FusionIdentityResponse>(tenantId, IDENTITY, variables);
      const identity = data.identity;
      if (!identity) {
        throw new Error(
          `Identity ${external_id}${provider_id ? ` on provider ${provider_id}` : ""} not found. Copy external_id and provider_id from sophos_fusion_list_identities.`
        );
      }
      const explanations = identity.riskScoreExplanations;
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            ...formatIdentity(identity),
            given_name: identity.givenName ?? null,
            surname: identity.surname ?? null,
            phone_numbers: identity.phoneNumbers ?? [],
            mfa_methods: identity.mfaMethods ?? [],
            manager_external_id: identity.manager ?? null,
            country: identity.country ?? null,
            region: identity.region ?? null,
            city: identity.city ?? null,
            usage_location: identity.usageLocation ?? null,
            office_location: identity.officeLocation ?? null,
            on_premises: {
              domain: identity.onPremiseDomainName ?? null,
              sam_account_name: identity.onPremiseSamAccountName ?? null,
              user_principal_name: identity.onPremiseUserPrincipalName ?? null,
            },
            external_link: identity.externalLink ?? null,
            primary_entity: identity.primaryEntity ?? null,
            ingested_at: identity.ingestedAt ?? null,
            last_updated: identity.lastUpdated ?? null,
            risk_score_explanation: explanations
              ? {
                  increases: explanations.increases ?? [],
                  lowers: explanations.lowers ?? [],
                  last_updated_at: explanations.lastUpdatedAt ?? null,
                }
              : null,
            vip: formatVip(data.vipInfo),
          },
          warnings
        )
      );
    })
  );

  // --- List Identity Findings ---
  server.registerTool(
    "sophos_fusion_list_identity_findings",
    {
      title: "List Fusion Identity Findings",
      description: `List the identity findings Sophos ITDR raises: posture checks and risk signals against users, groups, devices, apps and the tenant's Entra or AD configuration, such as a leaked password, an admin without MFA, or a Group Policy gap.

severity_0_to_1 is a 0 to 1 float; severity_label buckets it (INFO under 0.2, LOW, MEDIUM, HIGH, CRITICAL at 0.8 and above). Every status is listed unless you pass statuses: OPEN for the ones still to act on. The list leaves out each finding's result; sophos_fusion_get_identity_finding has it with the check's remediation steps and the status history.

Args:
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.
  - statuses (string[], optional): OPEN, RESOLVED, DISMISSED. Default all.
  - severity (string[], optional): INFO, LOW, MEDIUM, HIGH, CRITICAL.
  - identity_external_id (string, optional): Only findings about this user (an external ID from sophos_fusion_list_identities).
  - categories (string[], optional): Check categories, for example CREDENTIAL_LEAK.
  - check_ids (string[], optional): Only findings from these checks.
  - provider_types (string[], optional): ENTRA, ONPREM_AD, TAEGIS.
  - search (string, optional): Text in the finding's fields.
  - is_new (boolean, optional): New in the last 7 days.
  - sort_by (string, optional): SEVERITY (default), FIRST_SEEN, LAST_SEEN, LAST_MODIFIED, CLOSED_AT, CONFIDENCE, STATUS, FINDING_TITLE, CATEGORY, PRIMARY_REFERENCE_DISPLAY_NAME.
  - sort_order (string, optional): DESC (default) or ASC.
  - offset (number, optional, default 0) and limit (number, optional, 1 to 500, default 50).

Returns:
  total, offset, returned, next_offset, and findings (id, status, severity, title, category, subject, first and last seen, linked case and detection IDs).`,
      inputSchema: {
        tenant_id: tenantIdField,
        statuses: z.array(z.enum(FINDING_STATUSES)).min(1).optional().describe("Finding statuses (default all)"),
        severity: z.array(z.enum(FINDING_SEVERITY_LABELS)).min(1).optional().describe("Severity labels"),
        identity_external_id: z.string().min(1).max(255).optional().describe("Only findings about this user's external ID"),
        categories: z.array(z.string().min(1)).min(1).optional().describe("Check categories, e.g. CREDENTIAL_LEAK"),
        check_ids: z.array(z.string().guid()).min(1).optional().describe("Check IDs"),
        provider_types: z.array(z.enum(["ENTRA", "ONPREM_AD", "TAEGIS"])).min(1).optional().describe("Check provider types"),
        search: z.string().min(1).optional().describe("Text in the finding's fields"),
        is_new: z.boolean().optional().describe("New in the last 7 days (true) or not"),
        sort_by: z
          .enum([
            "SEVERITY",
            "FIRST_SEEN",
            "LAST_SEEN",
            "LAST_MODIFIED",
            "CLOSED_AT",
            "CONFIDENCE",
            "STATUS",
            "FINDING_TITLE",
            "CATEGORY",
            "PRIMARY_REFERENCE_DISPLAY_NAME",
          ])
          .optional()
          .default("SEVERITY")
          .describe("Sort field (default SEVERITY)"),
        sort_order: sortOrderField,
        offset: offsetField,
        limit: limitField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async (args) => {
      const tenantId = tenantResolver.resolveTenantId(args.tenant_id);
      const query: Record<string, unknown> = {};
      if (args.statuses) query.statuses = args.statuses;
      if (args.severity) query.severityLabel = args.severity;
      if (args.identity_external_id) query.references = [{ id: args.identity_external_id, derivedType: "USER" }];
      if (args.categories) query.categories = args.categories;
      if (args.check_ids) query.checks = args.check_ids;
      if (args.provider_types) query.providerTypes = args.provider_types;
      if (args.search) query.search = args.search;
      if (args.is_new !== undefined) query.isNew = args.is_new;
      const { data, warnings } = await client.query<FusionIdentityFindingsResponse>(tenantId, IDENTITY_FINDINGS, {
        query,
        sorting: { sortBy: args.sort_by, sortOrder: args.sort_order },
        paging: { offset: args.offset, limit: args.limit },
      });
      const page = data.findings;
      const rows = page?.findings ?? [];
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            total: page?.total ?? null,
            offset: args.offset,
            returned: rows.length,
            next_offset: nextOffset(args.offset, rows.length, page?.total),
            findings: rows.map(formatFinding),
          },
          warnings
        ),
        { offset: args.offset, limit: args.limit }
      );
    })
  );

  // --- Get Identity Finding ---
  server.registerTool(
    "sophos_fusion_get_identity_finding",
    {
      title: "Get Fusion Identity Finding",
      description: `Get one identity finding with its check (description, risk, remediation steps), its result and its status history.

result is the check's evidence as Sophos records it (for a leaked password: the breach sources, dates, and whether a plain text password or a hash leaked); masked password values are removed from it and from the history, so no part of a leaked password is returned. history lists each change, newest first, with the old and new status and who made it (null for the system).

Args:
  - finding_id (string): The finding ID, from sophos_fusion_list_identity_findings.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        finding_id: z.string().guid().describe("Finding ID"),
        tenant_id: tenantIdField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async ({ finding_id, tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const { data, warnings } = await client.query<FusionIdentityFindingResponse>(tenantId, IDENTITY_FINDING, {
        id: finding_id,
      });
      const finding = data.finding;
      if (!finding) {
        throw new Error(`Identity finding ${finding_id} not found. Copy the id from sophos_fusion_list_identity_findings.`);
      }
      const check = finding.check;
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            ...formatFinding(finding),
            other_references: (finding.otherReferences ?? []).map((ref) => ({
              id: ref.id,
              type: ref.derivedType,
              source_type: ref.type,
              name: ref.displayName ?? null,
            })),
            check_version: finding.checkVersion ?? null,
            check: check
              ? {
                  id: check.id,
                  title: check.title,
                  description: check.description ?? null,
                  details: check.details ?? null,
                  risk: check.risk ?? null,
                  remediation: check.remediation ?? null,
                  recommended_value: check.recommendedValue ?? null,
                  default_value: check.defaultValue ?? null,
                  references: check.references ?? [],
                  tags: check.tags ?? [],
                }
              : null,
            result: parseFindingResult(finding.result),
            history_total: data.findingHistory?.total ?? null,
            history: (data.findingHistory?.history ?? []).map((entry) => ({
              old_status: entry.oldStatus,
              new_status: entry.newStatus,
              changed_by: entry.updatedBy?.id ?? null,
              changed_at: entry.createdAt,
              diff: withoutMaskedPasswords(entry.diff),
            })),
          },
          warnings
        )
      );
    })
  );

  // --- Identity Risk Trend ---
  server.registerTool(
    "sophos_fusion_get_identity_risk_trend",
    {
      title: "Get Fusion Identity Risk Trend",
      description: `Get the tenant's overall identity risk score now and over time, from its identity findings.

risk_0_to_1 is a 0 to 1 float with a label (LOW, MEDIUM, HIGH, CRITICAL). current.percent_change is the change over the last 7 calculations. Sophos calculates the score about once a day. With no time range the trend covers the last 30 days, one entry a day; with window_unit WEEK or MONTH each entry averages that window. A tenant with no identity findings has no score: current is null and note says why. For one identity's score over time, use sophos_fusion_get_identity_risk_history.

Args:
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.
  - provider_id (string, optional): Only the findings from this identity provider.
  - window_unit (string, optional): DAY (default), WEEK, MONTH.
  - window_size (number, optional): Units per entry (default 1).
  - start_time and end_time (string, optional, together): RFC 3339 range, e.g. "2026-09-01T00:00:00Z".

Returns:
  current (risk_0_to_1, label, finding_count, percent_change, calculated_at) and trend (interval_start, interval_end, risk_0_to_1, label, finding_count), newest first.`,
      inputSchema: {
        tenant_id: tenantIdField,
        provider_id: z.string().guid().optional().describe("Only this identity provider's findings"),
        window_unit: z.enum(["DAY", "WEEK", "MONTH"]).optional().default("DAY").describe("Window unit (default DAY)"),
        window_size: z.number().int().min(1).max(365).optional().default(1).describe("Units per entry (default 1)"),
        start_time: isoTimeField("start_time").describe("Range start, RFC 3339 (with end_time)"),
        end_time: isoTimeField("end_time").describe("Range end, RFC 3339 (with start_time)"),
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async ({ tenant_id, provider_id, window_unit, window_size, start_time, end_time }) => {
      if ((start_time === undefined) !== (end_time === undefined)) {
        throw new Error("Pass start_time and end_time together, or neither for the last 30 days.");
      }
      if (start_time && end_time && Date.parse(start_time) >= Date.parse(end_time)) {
        throw new Error("start_time must be before end_time.");
      }
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const timeRange: Record<string, unknown> = { windowUnit: window_unit, windowSize: window_size };
      if (start_time && end_time) {
        timeRange.timeRange = { start: new Date(start_time).toISOString(), end: new Date(end_time).toISOString() };
      }
      const variables: Record<string, unknown> = { timeRange };
      if (provider_id) variables.source = { type: "IDENTITY_PROVIDER", id: provider_id };

      let data: FusionIdentityRiskTrendResponse;
      let warnings: string[];
      try {
        ({ data, warnings } = await client.query<FusionIdentityRiskTrendResponse>(tenantId, IDENTITY_RISK_TREND, variables));
      } catch (error) {
        if (error instanceof FusionGraphQLError && isNoRiskScoreYet(error.message)) {
          return jsonResult({ tenant_id: tenantId, current: null, trend: [], note: NO_RISK_SCORE_NOTE });
        }
        throw error;
      }
      const noScore = !data.findingOverallRisk && warnings.some(isNoRiskScoreYet);
      const current = data.findingOverallRisk;
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            current: current
              ? {
                  risk_0_to_1: current.risk,
                  label: current.label,
                  finding_count: current.findingCount,
                  percent_change: current.percentChange,
                  calculated_at: current.calculatedAt,
                }
              : null,
            trend: (data.findingOverallRiskOverTime?.entries ?? []).map((entry) => ({
              interval_start: entry.intervalStart,
              interval_end: entry.intervalEnd,
              risk_0_to_1: entry.risk,
              label: entry.label,
              finding_count: entry.findingCount,
            })),
            ...(noScore ? { note: NO_RISK_SCORE_NOTE } : {}),
          },
          noScore ? warnings.filter((w) => !isNoRiskScoreYet(w)) : warnings
        )
      );
    })
  );

  // --- Identity Risk History ---
  server.registerTool(
    "sophos_fusion_get_identity_risk_history",
    {
      title: "Get Fusion Identity Risk History",
      description: `Get one identity's (or service principal's) daily risk score for up to the last 30 days.

Scores are 0 to 1 floats. Each entry is one UTC day with the peak, minimum and average score and percent_change from the previous day's peak. Sophos refuses ranges over 30 days. For the tenant's overall risk, use sophos_fusion_get_identity_risk_trend.

Args:
  - provider_id (string): The identity provider, from sophos_fusion_list_identities.
  - external_id (string): The identity's external ID.
  - entity_type (string, optional): IDENTITY (default) or SERVICE_PRINCIPAL.
  - days (number, optional): Days back, today included (1 to 30, default 30).
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  total and entries (interval_start, interval_end, peak, min and average score, percent_change), newest first.`,
      inputSchema: {
        provider_id: z.string().guid().describe("Identity provider ID"),
        external_id: z.string().min(1).max(255).describe("The identity's external ID"),
        entity_type: z.enum(["IDENTITY", "SERVICE_PRINCIPAL"]).optional().default("IDENTITY").describe("Entity type"),
        days: z.number().int().min(1).max(30).optional().default(30).describe("Days back, today included (1 to 30)"),
        tenant_id: tenantIdField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async ({ provider_id, external_id, entity_type, days, tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      // Sophos takes whole UTC days only
      const end = endOfTodayUtc();
      const start = new Date(end);
      start.setUTCDate(start.getUTCDate() - days);
      const { data, warnings } = await client.query<FusionRiskScoreHistoryResponse>(tenantId, RISK_SCORE_HISTORY, {
        input: {
          providerId: provider_id,
          externalId: external_id,
          entityType: entity_type,
          startTime: start.toISOString(),
          endTime: end.toISOString(),
        },
      });
      const history = data.riskScoreHistory;
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            provider_id,
            external_id,
            entity_type,
            start_time: start.toISOString(),
            end_time: end.toISOString(),
            total: history?.total ?? null,
            entries: (history?.entries ?? []).map((entry) => ({
              interval_start: entry.intervalStart,
              interval_end: entry.intervalEnd,
              peak_score: entry.peakScore,
              min_score: entry.minScore,
              avg_score: entry.avgScore,
              percent_change: entry.percentChange ?? null,
            })),
          },
          warnings
        )
      );
    })
  );

  // --- List Identity Breaches ---
  server.registerTool(
    "sophos_fusion_list_identity_breaches",
    {
      title: "List Fusion Identity Breaches",
      description: `List credential breach records Sophos Dark Web Intelligence found for the tenant's monitored domains: which username leaked, in which breach, and whether a plain text password or a password hash was exposed.

No part of a leaked password is returned: the masked password field is never requested. One username can appear once per leak. A tenant without ITDR returns total 0.

Args:
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.
  - search (string, optional): Fuzzy match on username, domain and breach source.
  - identity_external_ids (string[], optional): Only breaches linked to these identities.
  - usernames (string[], optional) and domains (string[], optional): Exact matches.
  - breach_status (string[], optional): ACTIVE, INACTIVE.
  - password_types (string[], optional): PLAINTEXT, HASHED.
  - is_admin, is_vip, has_mfa, has_identity (boolean, optional): Filters on the linked identity.
  - published_after and published_before (string, optional): RFC 3339 bounds on the publish date.
  - sort_by (string, optional): PUBLISH_DATE (default), BREACH_DATE, LEAKED_DATE.
  - sort_order (string, optional): DESC (default) or ASC.
  - offset (number, optional, default 0) and limit (number, optional, 1 to 500, default 50).

Returns:
  total, offset, returned, next_offset, and breaches (username, domain, is_active, plaintext_password_exposed, password_hash_exposed, dates, linked identity, breach source).`,
      inputSchema: {
        tenant_id: tenantIdField,
        search: z.string().min(1).optional().describe("Fuzzy match on username, domain and breach source"),
        identity_external_ids: z.array(z.string().min(1)).min(1).optional().describe("Linked identity external IDs"),
        usernames: z.array(z.string().min(1)).min(1).optional().describe("Usernames"),
        domains: z.array(z.string().min(1)).min(1).optional().describe("Domains"),
        breach_status: z.array(z.enum(["ACTIVE", "INACTIVE"])).min(1).optional().describe("Breach statuses"),
        password_types: z.array(z.enum(["PLAINTEXT", "HASHED"])).min(1).optional().describe("Exposed password types"),
        is_admin: z.boolean().optional().describe("Linked identity is an admin"),
        is_vip: z.boolean().optional().describe("Linked identity is a VIP"),
        has_mfa: z.boolean().optional().describe("Linked identity has MFA"),
        has_identity: z.boolean().optional().describe("Breach is linked to an identity"),
        published_after: isoTimeField("published_after").describe("Publish date from, RFC 3339"),
        published_before: isoTimeField("published_before").describe("Publish date to, RFC 3339"),
        sort_by: z
          .enum(["PUBLISH_DATE", "BREACH_DATE", "LEAKED_DATE"])
          .optional()
          .default("PUBLISH_DATE")
          .describe("Sort field (default PUBLISH_DATE)"),
        sort_order: sortOrderField,
        offset: offsetField,
        limit: limitField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async (args) => {
      const tenantId = tenantResolver.resolveTenantId(args.tenant_id);
      const query: Record<string, unknown> = {};
      if (args.search) query.fuzzy = args.search;
      if (args.identity_external_ids) query.identityIDs = args.identity_external_ids;
      if (args.usernames) query.usernames = args.usernames;
      if (args.domains) query.domains = args.domains;
      if (args.breach_status) query.breachStatus = args.breach_status;
      if (args.password_types) query.passwordTypes = args.password_types;
      if (args.is_admin !== undefined) query.isAdmin = args.is_admin;
      if (args.is_vip !== undefined) query.isVip = args.is_vip;
      if (args.has_mfa !== undefined) query.hasMfa = args.has_mfa;
      if (args.has_identity !== undefined) query.hasIdentity = args.has_identity;
      if (args.published_after || args.published_before) {
        const range: Record<string, string> = {};
        if (args.published_after) range.start = new Date(args.published_after).toISOString();
        if (args.published_before) range.end = new Date(args.published_before).toISOString();
        query.publishDateRange = range;
      }
      const { data, warnings } = await client.query<FusionIdentityBreachesResponse>(tenantId, IDENTITY_BREACHES, {
        query,
        sorting: { sortBy: args.sort_by, sortOrder: args.sort_order },
        paging: { offset: args.offset, limit: args.limit },
      });
      const page = data.breaches;
      const rows = page?.breaches ?? [];
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            total: page?.total ?? null,
            offset: args.offset,
            returned: rows.length,
            next_offset: nextOffset(args.offset, rows.length, page?.total),
            breaches: rows.map(formatBreach),
          },
          warnings
        ),
        { offset: args.offset, limit: args.limit }
      );
    })
  );

  // --- Identity Posture Status ---
  server.registerTool(
    "sophos_fusion_get_identity_posture_status",
    {
      title: "Get Fusion Identity Posture Status",
      description: `Get the status and last run of each identity posture report (Entra tenant audit, Conditional Access gaps, AD posture checks, credential compromise, VIP alerts) per identity provider.

This is report status only (COMPLETE, RUNNING, FIRST_RUN, NEVER_RAN, with start and end times and any errors). The results of the reports are identity findings: use sophos_fusion_list_identity_findings. There is no API to start a report; each runs on its default interval.

Args:
  - provider_id (string, optional): One identity provider. Default every provider on the tenant.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  last_ran_report_time for the tenant, and providers (id, name, type, last_ran_report_time, reports: type, description, status, started_at, ended_at, errors, default_run_interval).`,
      inputSchema: {
        provider_id: z.string().guid().optional().describe("One identity provider (default all)"),
        tenant_id: tenantIdField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async ({ provider_id, tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const warnings: string[] = [];
      const list = await client.query<{ identityProviders: FusionIdentityProvider[] | null }>(tenantId, IDENTITY_PROVIDER_IDS);
      warnings.push(...list.warnings);
      let providers = list.data.identityProviders ?? [];
      if (provider_id) {
        providers = providers.filter((provider) => provider.id === provider_id);
        if (providers.length === 0) {
          throw new Error(`Identity provider ${provider_id} not found on this tenant. List them with sophos_fusion_list_identity_providers.`);
        }
      }
      // identityPostures documents provider as optional but answers "missing identity provider id" without one
      const results = [];
      for (const provider of providers) {
        const { data, warnings: w } = await client.query<{
          identityPostures: FusionIdentityPostureReport[] | null;
          lastRanReportTime: string | null;
        }>(tenantId, IDENTITY_POSTURES, { provider: provider.id });
        warnings.push(...w);
        results.push({
          provider_id: provider.id,
          name: provider.name,
          type: provider.type,
          status: provider.status,
          last_ran_report_time: data.lastRanReportTime ?? null,
          reports: (data.identityPostures ?? []).map((report) => ({
            type: report.definition?.type ?? null,
            description: report.definition?.description ?? null,
            status: report.status,
            started_at: report.metrics?.startTime ?? null,
            ended_at: report.metrics?.endTime ?? null,
            attempts: report.metrics?.attempts ?? null,
            errors: report.metrics?.errors ?? [],
            default_run_interval: report.definition?.defaultRunInterval ?? null,
          })),
        });
      }
      let tenantLastRan: string | null = null;
      if (!provider_id) {
        const last = await client.query<{ lastRanReportTime: string | null }>(tenantId, IDENTITY_LAST_RAN_REPORT_TIME);
        warnings.push(...last.warnings);
        tenantLastRan = last.data.lastRanReportTime ?? null;
      }
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            last_ran_report_time: provider_id ? (results[0]?.last_ran_report_time ?? null) : tenantLastRan,
            providers: results,
            ...(results.length === 0 ? { note: NO_PROVIDERS_NOTE } : {}),
          },
          warnings
        )
      );
    })
  );

  // --- List Identity Providers ---
  server.registerTool(
    "sophos_fusion_list_identity_providers",
    {
      title: "List Fusion Identity Providers",
      description: `List the identity providers Sophos ITDR ingests (Microsoft Entra ID tenants and on-premises Active Directory forests) with their health.

health is HEALTHY, UNHEALTHY, PENDING or PROVISIONING_FAILED. health_details explains it and differs by type: for Entra, the credential expiry and each ingest integration's status (an UNHEALTHY provider usually has one integration down); for AD, each domain's directory sync status and last sync. A tenant without ITDR returns no providers. Provider IDs are what the other identity tools take as provider_id.

Args:
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  providers (id, name, type, status, health, health_details, available_directory_sources, created_at, updated_at, disabled_at, credential_expires_at, metadata).`,
      inputSchema: {
        tenant_id: tenantIdField,
      },
      annotations: READ_ONLY,
    },
    withErrorHandling(async ({ tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const { data, warnings } = await client.query<FusionIdentityProvidersResponse>(tenantId, IDENTITY_PROVIDERS);
      const healthById = new Map((data.identityProviderHealthStatuses ?? []).map((h) => [h.provider, h]));
      const providers = (data.identityProviders ?? []).map((provider) => {
        const health = healthById.get(provider.id);
        healthById.delete(provider.id);
        return {
          id: provider.id,
          name: provider.name,
          type: provider.type,
          status: provider.status,
          health: health?.health ?? null,
          health_details: health?.metadata ?? null,
          available_directory_sources: health?.availableDirectorySources ?? null,
          created_at: provider.createdAt ?? null,
          updated_at: provider.updatedAt ?? null,
          disabled_at: provider.disabledAt ?? null,
          credential_expires_at: provider.expiration ?? null,
          metadata: provider.metadata ?? null,
        };
      });
      const unmatched = [...healthById.values()].map((h) => ({ provider_id: h.provider, health: h.health }));
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            providers,
            ...(unmatched.length > 0 ? { health_without_provider: unmatched } : {}),
            ...(providers.length === 0 ? { note: NO_PROVIDERS_NOTE } : {}),
          },
          warnings
        )
      );
    })
  );

  // --- Set Identity Finding Status ---
  server.registerTool(
    "sophos_fusion_set_identity_finding_status",
    {
      title: "Set Fusion Identity Finding Status",
      description: `Set an identity finding's status: resolve it, dismiss it, or open it again.

OPEN is not resolved, RESOLVED is fixed, DISMISSED is accepted or not relevant (give the reason; Sophos keeps it as status_comments). The change is recorded in the finding's history with this credential as the author, and stays there. The tool reads the finding first and sends nothing when it already has the status, since Sophos refuses that as an error. It reads the status back after the change. Needs the Integration update permission.

Args:
  - finding_id (string): The finding ID, from sophos_fusion_list_identity_findings.
  - status (string): OPEN, RESOLVED or DISMISSED.
  - reason (string, optional): Why. Recommended for DISMISSED.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status (changed, unchanged or unclear), previous and current (status, status_comments, last_modified, closed_at).`,
      inputSchema: {
        finding_id: z.string().guid().describe("Finding ID"),
        status: z.enum(FINDING_STATUSES).describe("New status"),
        reason: z.string().min(1).max(1000).optional().describe("Why (recommended for DISMISSED)"),
        tenant_id: tenantIdField,
      },
      annotations: DESTRUCTIVE,
    },
    withErrorHandling(async ({ finding_id, status, reason, tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const readStatus = async () =>
        (await client.query<{ finding: FusionIdentityFindingStatus | null }>(tenantId, IDENTITY_FINDING_STATUS, { id: finding_id }))
          .data.finding;
      const before = await readStatus();
      if (!before) {
        throw new Error(`Identity finding ${finding_id} not found. Copy the id from sophos_fusion_list_identity_findings.`);
      }
      const shape = (f: FusionIdentityFindingStatus | null) =>
        f
          ? {
              status: f.status,
              status_comments: f.statusComments ?? null,
              last_modified: f.lastModified ?? null,
              closed_at: f.closedAt ?? null,
            }
          : null;
      const about = { title: before.check?.title ?? null, subject: before.primaryReference?.displayName ?? null };
      if (before.status === status) {
        return jsonResult({
          tenant_id: tenantId,
          finding_id,
          ...about,
          status: "unchanged",
          previous: shape(before),
          current: shape(before),
          message: `Finding ${finding_id} is already ${status}; nothing was sent.`,
        });
      }
      const variables: Record<string, unknown> = { id: finding_id, status };
      if (reason) variables.reason = reason;
      let unclear: string | null = null;
      const warnings: string[] = [];
      try {
        const result = await client.query<{ setFindingStatus: FusionIdentityFindingStatus | null }>(
          tenantId,
          SET_IDENTITY_FINDING_STATUS,
          variables
        );
        warnings.push(...result.warnings);
        if (!result.data.setFindingStatus) unclear = "Sophos answered with no finding and no error.";
      } catch (error) {
        if (error instanceof FusionNoResultError || error instanceof FusionMutationUnconfirmedError) {
          unclear = error.message;
        } else {
          throw error;
        }
      }
      const read = await readAfterWrite(readStatus);
      const after = read.ok ? read.value : null;
      const inPlace = after?.status === status;
      return jsonResult(
        withWarnings(
          {
            tenant_id: tenantId,
            finding_id,
            ...about,
            status: inPlace ? "changed" : "unclear",
            took_effect: read.ok ? inPlace : null,
            previous: shape(before),
            current: shape(after),
            message: inPlace
              ? `Finding ${finding_id} is now ${status} (read back).`
              : read.ok
                ? `The status reads back ${after?.status ?? "missing"}, not ${status}.${unclear ? ` ${unclear}` : ""} Check with sophos_fusion_get_identity_finding before trying again.`
                : `The change was sent but reading it back failed (${read.error}).${unclear ? ` ${unclear}` : ""} Check with sophos_fusion_get_identity_finding before trying again.`,
          },
          warnings
        )
      );
    })
  );

  // --- Set Identity VIP ---
  server.registerTool(
    "sophos_fusion_set_identity_vip",
    {
      title: "Set Fusion Identity VIP",
      description: `Make an identity a VIP for Dark Web Intelligence, or replace an existing VIP's record. Sophos then also watches breach data for the VIP's personal emails, phone numbers and social media handles.

The record is replaced, not merged: every list you leave out is sent empty. The tool reads the current record first and returns it as previous, so it can be put back. It reads the record back after the change. Needs the Identity Detection and Response (ITDR) service and the Integration create permission.

Args:
  - provider_id (string): The identity's provider, from sophos_fusion_list_identities.
  - external_id (string): The identity's external ID.
  - emails (string[], optional): Up to 5 email addresses to monitor.
  - phone_numbers (string[], optional): Up to 5 numbers in E.164 form ("+61400000000").
  - social_media (string[], optional): Up to 5 handles.
  - zip_code (string, optional): Postal code.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status (set or unclear), previous (null when it was not a VIP) and current VIP records.`,
      inputSchema: {
        provider_id: z.string().guid().describe("The identity's provider ID"),
        external_id: z.string().min(1).max(255).describe("The identity's external ID"),
        emails: z.array(z.string().email().max(255)).max(5).optional().default([]).describe("Up to 5 emails to monitor"),
        phone_numbers: z
          .array(z.string().regex(/^\+[1-9]\d{1,14}$/, "Use E.164, for example +61400000000"))
          .max(5)
          .optional()
          .default([])
          .describe("Up to 5 phone numbers, E.164"),
        social_media: z.array(z.string().min(1).max(255)).max(5).optional().default([]).describe("Up to 5 social media handles"),
        zip_code: z.string().min(1).max(20).optional().describe("Postal code"),
        tenant_id: tenantIdField,
      },
      annotations: DESTRUCTIVE,
    },
    withErrorHandling(async ({ provider_id, external_id, emails, phone_numbers, social_media, zip_code, tenant_id }) => {
      for (const [name, list] of [
        ["emails", emails],
        ["phone_numbers", phone_numbers],
        ["social_media", social_media],
      ] as const) {
        if (new Set(list).size !== list.length) throw new Error(`${name} has duplicates; Sophos refuses them.`);
      }
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const readVip = async () =>
        (await client.query<{ vipInfo: FusionIdentityVip | null }>(tenantId, IDENTITY_VIP, { externalId: external_id })).data
          .vipInfo;
      const before = await readVip();
      const vip: Record<string, unknown> = {
        providerId: provider_id,
        externalId: external_id,
        emails,
        phoneNumbers: phone_numbers,
        socialMedia: social_media,
      };
      if (zip_code !== undefined) vip.zipCode = zip_code;
      let unclear: string | null = null;
      try {
        const { data } = await client.query<{ upsertVIP: boolean | null }>(tenantId, UPSERT_IDENTITY_VIP, { vip });
        if (data.upsertVIP !== true) unclear = `Sophos answered upsertVIP ${JSON.stringify(data.upsertVIP ?? null)}.`;
      } catch (error) {
        if (error instanceof FusionNoResultError || error instanceof FusionMutationUnconfirmedError) {
          unclear = error.message;
        } else {
          rethrowIdentityError("Setting a VIP")(error);
        }
      }
      const read = await readAfterWrite(readVip);
      const after = read.ok ? read.value : null;
      const same = (a: string[] | undefined, b: string[]) => JSON.stringify([...(a ?? [])].sort()) === JSON.stringify([...b].sort());
      const inPlace =
        !!after &&
        after.identity?.provider?.id === provider_id &&
        same(after.emails, emails) &&
        same(after.phoneNumbers, phone_numbers) &&
        same(after.socialMedia, social_media);
      return jsonResult({
        tenant_id: tenantId,
        external_id,
        status: inPlace ? "set" : "unclear",
        took_effect: read.ok ? inPlace : null,
        previous: formatVip(before),
        current: formatVip(after),
        message: inPlace
          ? `VIP record for ${external_id} set (read back).`
          : read.ok
            ? `The VIP record does not read back as sent.${unclear ? ` ${unclear}` : ""} Check with sophos_fusion_get_identity.`
            : `The change was sent but reading it back failed (${read.error}).${unclear ? ` ${unclear}` : ""} Check with sophos_fusion_get_identity.`,
      });
    })
  );

  // --- Remove Identity VIP ---
  server.registerTool(
    "sophos_fusion_remove_identity_vip",
    {
      title: "Remove Fusion Identity VIP",
      description: `Remove an identity's VIP status, which stops the extra Dark Web Intelligence monitoring of its personal emails, phone numbers and social media handles.

The tool reads the record first and returns it as previous, so sophos_fusion_set_identity_vip can put it back; when the identity is not a VIP it sends nothing. It reads back after the removal. Needs the Identity Detection and Response (ITDR) service and the Integration delete permission.

Args:
  - external_id (string): The identity's external ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status (removed, not_vip or unclear) and the previous VIP record.`,
      inputSchema: {
        external_id: z.string().min(1).max(255).describe("The identity's external ID"),
        tenant_id: tenantIdField,
      },
      annotations: DESTRUCTIVE,
    },
    withErrorHandling(async ({ external_id, tenant_id }) => {
      const tenantId = tenantResolver.resolveTenantId(tenant_id);
      const readVip = async () =>
        (await client.query<{ vipInfo: FusionIdentityVip | null }>(tenantId, IDENTITY_VIP, { externalId: external_id })).data
          .vipInfo;
      const before = await readVip();
      if (!before) {
        return jsonResult({
          tenant_id: tenantId,
          external_id,
          status: "not_vip",
          previous: null,
          message: `${external_id} is not a VIP; nothing was sent.`,
        });
      }
      let unclear: string | null = null;
      try {
        const { data } = await client.query<{ deleteVIP: boolean | null }>(tenantId, DELETE_IDENTITY_VIP, {
          externalId: external_id,
        });
        if (data.deleteVIP !== true) unclear = `Sophos answered deleteVIP ${JSON.stringify(data.deleteVIP ?? null)}.`;
      } catch (error) {
        if (error instanceof FusionNoResultError || error instanceof FusionMutationUnconfirmedError) {
          unclear = error.message;
        } else {
          rethrowIdentityError("Removing a VIP")(error);
        }
      }
      const read = await readAfterWrite(readVip);
      const removed = read.ok && read.value === null;
      return jsonResult({
        tenant_id: tenantId,
        external_id,
        status: removed ? "removed" : "unclear",
        took_effect: read.ok ? removed : null,
        previous: formatVip(before),
        message: removed
          ? `VIP status removed from ${external_id} (read back). previous holds the record if it needs to go back.`
          : read.ok
            ? `${external_id} still reads back as a VIP.${unclear ? ` ${unclear}` : ""}`
            : `The removal was sent but reading it back failed (${read.error}).${unclear ? ` ${unclear}` : ""} Check with sophos_fusion_get_identity.`,
      });
    })
  );
}
