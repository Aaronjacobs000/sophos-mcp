/**
 * Tools: sophos_list_endpoints, sophos_get_endpoint, sophos_scan_endpoint,
 *        sophos_isolate_endpoint, sophos_release_endpoint,
 *        sophos_delete_endpoint, sophos_bulk_delete_endpoints,
 *        sophos_restore_endpoint, sophos_bulk_restore_endpoints,
 *        sophos_set_endpoint_maintenance_mode,
 *        sophos_get_tamper_protection, sophos_toggle_tamper_protection,
 *        sophos_get_adaptive_attack_protection, sophos_toggle_adaptive_attack_protection,
 *        sophos_trigger_update_check, sophos_request_forensic_logs,
 *        sophos_get_forensic_log_status, sophos_request_memory_dump,
 *        sophos_get_memory_dump_status, sophos_bulk_isolate_endpoints,
 *        sophos_get_endpoint_isolation_status, sophos_bulk_scan_endpoints,
 *        sophos_bulk_reset_endpoint_health, sophos_bulk_update_tamper_protection
 * Interact with the Sophos Endpoint API /endpoint/v1/endpoints
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { errorStatus, type SophosClient } from "../client/sophos-client.js";
import type { TenantResolver } from "../client/tenant-resolver.js";
import type { SophosEndpointPage, SophosEndpoint, SophosMaintenanceMode } from "../types/sophos.js";
import { bulkActionResult, itemTotal, jsonResult, withErrorHandling } from "./helpers.js";
import { DEFAULT_PAGE_SIZE } from "../config/config.js";

/**
 * A lastSeenBefore or lastSeenAfter value as the Endpoint API accepts it
 * (measured 03/11/2026): a UTC date, a UTC date-time ending in Z (seconds and
 * up to three fraction digits optional), or an ISO 8601 duration from now in
 * days, hours, minutes and seconds of at most three digits each. Sophos
 * answers 400 to weeks, months, years, fractions, offsets and four digits.
 * It takes a duration without the minus sign as a time in the future, which
 * would make a stale count of every endpoint, so only negative ones pass.
 */
const LAST_SEEN =
  /^(?:\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?:T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,3})?)?Z)?|-P(?=\d|T\d)(?:\d{1,3}D)?(?:T(?=\d)(?:\d{1,3}H)?(?:\d{1,3}M)?(?:\d{1,3}S)?)?)$/;

const lastSeenSchema = z
  .string()
  .regex(
    LAST_SEEN,
    'Use a negative duration from now in days, hours, minutes or seconds, each at most 999 ("-P30D", "-PT12H", "-P1DT6H"), or a UTC date or date-time ending in Z ("2026-10-01", "2026-10-01T00:00:00Z"). Weeks, months and years are refused: "-P90D", not "-P3M".'
  );

/**
 * What deleting an endpoint does, measured on a test tenant (05/12/2026): the
 * record leaves the endpoint list, its group and its policy assignments, and
 * a restore brings it back about a second later with the same ID, group,
 * policy assignments and tamper protection password. Sophos documents no
 * retention period for deleted endpoints and no way to list them.
 */
const DELETE_NOTE = `Deleting removes the endpoint record from Sophos Central: it drops out of the
endpoint list, its endpoint group and its policy assignments. It is not
permanent: sophos_restore_endpoint (or sophos_bulk_restore_endpoints) brings
the record back with the same ID, group, policy assignments and tamper
protection password (tested 05/12/2026). There is no API that lists deleted
endpoints and Sophos documents no retention period for them, so keep the IDs
you delete if you may want them back.`;

/**
 * Waits before each read of a restored endpoint, in milliseconds. A restore
 * read back 1.3 s after Sophos accepted it (05/12/2026); the later reads are
 * there in case it lags.
 */
let restoreReadBackDelaysMs = [1000, 2000, 4000];

/** Tests shorten the waits. */
export function setRestoreReadBackDelays(ms: number[]): void {
  restoreReadBackDelaysMs = ms.length > 0 ? ms : [0];
}

/** Reads until every ID is back in the endpoint list or the waits run out, and returns the IDs found. */
async function readBackRestored(client: SophosClient, tenantId: string, ids: string[]): Promise<Set<string>> {
  const found = new Set<string>();
  for (const delay of restoreReadBackDelaysMs) {
    if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
    const pending = ids.filter((id) => !found.has(id));
    let page: SophosEndpointPage;
    try {
      page = await client.tenantRequest<SophosEndpointPage>(tenantId, "/endpoint/v1/endpoints", {
        params: { ids: pending.join(","), pageSize: String(pending.length), fields: "id" },
      });
    } catch {
      // The restore was accepted; a failed read leaves the rest reported as not yet back
      break;
    }
    for (const item of page.items ?? []) found.add(item.id);
    if (found.size === ids.length) break;
  }
  return found;
}

/** The 202 body the bulk endpoint actions (scan, reset health, tamper protection, restore) share. */
interface BulkActionResponse {
  items?: Array<{ id: string; status: string; requestedAt: string }>;
  errors?: Array<{ id: string; errorCode: string; endpointErrorCode?: string; errorMessage: string }>;
}

export function registerEndpointTools(
  server: McpServer,
  client: SophosClient,
  tenantResolver: TenantResolver
): void {
  // --- List Endpoints ---
  server.registerTool(
    "sophos_list_endpoints",
    {
      title: "List Sophos Endpoints",
      description: `List endpoints (computers and servers) from a Sophos Central tenant.

Supports filtering by health status, hostname, OS platform, type, tamper 
protection status, isolation status, maintenance mode, and when the endpoint
was last seen. Uses cursor-based pagination.

Stale devices: count them in one call with last_seen_before "-P30D" and
limit 1, and read total. Do not page through every endpoint to count them.

Args:
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.
  - health_status (string, optional): Filter by health: "good", "suspicious", "bad", "unknown".
  - hostname_contains (string, optional): Filter by hostname substring.
  - type (string, optional): Filter by type: "computer", "server".
  - tamper_protection (boolean, optional): Filter by tamper protection status.
  - isolation_status (string, optional): Filter by isolation: "isolated", "notIsolated".
  - maintenance_mode_supported (boolean, optional): Whether the endpoint supports maintenance mode.
  - maintenance_mode_desired_state (boolean, optional): Whether maintenance mode has been requested.
  - maintenance_mode_actual_state (boolean, optional): Whether maintenance mode is on, as last
    reported by the endpoint. It differs from the desired state until the endpoint applies a request.
  - last_seen_before (string, optional): Last seen before this time (exclusive).
    A negative ISO 8601 duration from now in days, hours, minutes or seconds,
    each at most 999 ("-P30D", "-PT12H", "-P1DT6H"), or a UTC date or
    date-time ending in Z ("2026-10-01", "2026-10-01T00:00:00Z"). No weeks,
    months or years: "-P90D", not "-P3M".
  - last_seen_after (string, optional): Last seen at or after this time
    (inclusive), same formats. "-P7D" is seen in the last 7 days.
  - limit (number, optional): Max results per page (1-100, default 50).
  - cursor (string, optional): Pagination cursor from previous response.
  - fields (string, optional): Comma-separated field list to return only specific fields.

Returns:
  Paginated list of endpoints with health, OS, IP, hostname, assigned person, protection
  details, and maintenance_mode (supported, desired_state, actual_state, expires_at).`,
      inputSchema: {
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
        health_status: z
          .string()
          .optional()
          .describe('Filter by health: "good", "suspicious", "bad", "unknown"'),
        hostname_contains: z
          .string()
          .optional()
          .describe("Filter by hostname substring"),
        type: z
          .string()
          .optional()
          .describe('Filter by type: "computer", "server"'),
        tamper_protection: z
          .boolean()
          .optional()
          .describe("Filter by tamper protection enabled/disabled"),
        isolation_status: z
          .string()
          .optional()
          .describe('Filter by isolation: "isolated", "notIsolated"'),
        maintenance_mode_supported: z
          .boolean()
          .optional()
          .describe("Filter by whether the endpoint supports maintenance mode"),
        maintenance_mode_desired_state: z
          .boolean()
          .optional()
          .describe("Filter by whether maintenance mode has been requested"),
        maintenance_mode_actual_state: z
          .boolean()
          .optional()
          .describe("Filter by whether maintenance mode is on, as last reported by the endpoint"),
        last_seen_before: lastSeenSchema
          .optional()
          .describe(
            'Last seen before this time (exclusive): "-P30D" (a negative ISO 8601 duration from now, days, hours, minutes or seconds up to 999 each) or a UTC date or date-time ending in Z. For a stale-device count use "-P30D" with limit 1 and read total.'
          ),
        last_seen_after: lastSeenSchema
          .optional()
          .describe(
            'Last seen at or after this time (inclusive), same formats as last_seen_before: "-P7D" is seen in the last 7 days.'
          ),
        limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .default(DEFAULT_PAGE_SIZE)
          .describe("Max results per page (default 50)"),
        cursor: z
          .string()
          .optional()
          .describe("Pagination cursor (pageFromKey) from previous response"),
        fields: z
          .string()
          .optional()
          .describe("Comma-separated field list for partial responses"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(
      async ({
        tenant_id,
        health_status,
        hostname_contains,
        type,
        tamper_protection,
        isolation_status,
        maintenance_mode_supported,
        maintenance_mode_desired_state,
        maintenance_mode_actual_state,
        last_seen_before,
        last_seen_after,
        limit,
        cursor,
        fields,
      }) => {
        const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);

        const params: Record<string, string> = {
          pageSize: String(limit),
          pageTotal: "true",
        };

        if (cursor) params.pageFromKey = cursor;
        if (health_status) params.healthStatus = health_status;
        if (hostname_contains) params.hostnameContains = hostname_contains;
        if (type) params.type = type;
        if (tamper_protection !== undefined)
          params.tamperProtectionEnabled = String(tamper_protection);
        if (isolation_status) params.isolationStatus = isolation_status;
        if (maintenance_mode_supported !== undefined)
          params.maintenanceModeSupported = String(maintenance_mode_supported);
        if (maintenance_mode_desired_state !== undefined)
          params.maintenanceModeDesiredState = String(maintenance_mode_desired_state);
        if (maintenance_mode_actual_state !== undefined)
          params.maintenanceModeActualState = String(maintenance_mode_actual_state);
        if (last_seen_before) params.lastSeenBefore = last_seen_before;
        if (last_seen_after) params.lastSeenAfter = last_seen_after;
        // maintenanceMode is only in the full view (measured 05/12/2026)
        if (fields) params.fields = fields;
        else params.view = "full";

        const data = await client.tenantRequest<SophosEndpointPage>(
          resolvedTenantId,
          "/endpoint/v1/endpoints",
          { params }
        );

        return jsonResult({
          count: data.items.length,
          total: itemTotal(data.pages),
          total_pages: data.pages.total,
          next_cursor: data.pages.nextKey ?? null,
          endpoints: data.items.map(formatEndpoint),
        }, { cursor, limit });
      }
    )
  );

  // --- Get Endpoint ---
  server.registerTool(
    "sophos_get_endpoint",
    {
      title: "Get Sophos Endpoint Detail",
      description: `Get full details of a specific endpoint by ID.

Returns complete information including health status, OS details, IP addresses,
assigned person, tamper protection status, assigned products, isolation state,
maintenance mode, and service details.

Args:
  - endpoint_id (string): The endpoint ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID to retrieve"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const endpoint = await client.tenantRequest<SophosEndpoint>(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}`,
        { params: { view: "full" } }
      );
      return jsonResult(formatEndpointDetailed(endpoint));
    })
  );

  // --- Scan Endpoint ---
  server.registerTool(
    "sophos_scan_endpoint",
    {
      title: "Start Sophos Endpoint Scan",
      description: `Trigger an antivirus scan on a specific endpoint.

This is a write action that initiates an on-demand scan on the target device.
The scan runs asynchronously; this tool returns immediately after submitting the request.

Args:
  - endpoint_id (string): The endpoint ID to scan.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID to scan"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/scans`,
        { method: "POST", body: {} }
      );
      return jsonResult({
        status: "scan_initiated",
        endpoint_id,
        message: `Scan initiated on endpoint ${endpoint_id}. The scan runs asynchronously on the device.`,
      });
    })
  );

  // --- Isolate Endpoint ---
  server.registerTool(
    "sophos_isolate_endpoint",
    {
      title: "Isolate Sophos Endpoint",
      description: `Network-isolate a specific endpoint, preventing all network communication 
except to Sophos Central.

WARNING: This is a disruptive action. The isolated endpoint will lose all 
network connectivity except its management connection to Sophos Central. 
Use this for containment of compromised devices.

Args:
  - endpoint_id (string): The endpoint ID to isolate.
  - comment (string, optional): Reason for isolation.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID to isolate"),
        comment: z
          .string()
          .optional()
          .describe("Reason for isolation"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, comment, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const body: Record<string, unknown> = { enabled: true };
      if (comment) body.comment = comment;

      await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/isolation`,
        { method: "PATCH", body }
      );
      return jsonResult({
        status: "isolated",
        endpoint_id,
        message: `Endpoint ${endpoint_id} has been network-isolated.`,
      });
    })
  );

  // --- Release Endpoint ---
  server.registerTool(
    "sophos_release_endpoint",
    {
      title: "Release Sophos Endpoint from Isolation",
      description: `Remove network isolation from an endpoint, restoring full connectivity.

Args:
  - endpoint_id (string): The endpoint ID to release.
  - comment (string, optional): Reason for releasing isolation.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID to release"),
        comment: z
          .string()
          .optional()
          .describe("Reason for releasing isolation"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, comment, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const body: Record<string, unknown> = { enabled: false };
      if (comment) body.comment = comment;

      await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/isolation`,
        { method: "PATCH", body }
      );
      return jsonResult({
        status: "released",
        endpoint_id,
        message: `Endpoint ${endpoint_id} has been released from isolation.`,
      });
    })
  );

  // --- Delete Endpoint ---
  server.registerTool(
    "sophos_delete_endpoint",
    {
      title: "Delete Sophos Endpoint",
      description: `Delete a specific endpoint from Sophos Central.

WARNING: ${DELETE_NOTE}

Sophos answers 404 for an ID it does not hold, an endpoint already deleted included.

Args:
  - endpoint_id (string): The endpoint ID to delete.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status "deleted" only when Sophos answers deleted: true, otherwise "not_deleted".`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID to delete"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      let data: { deleted?: boolean };
      try {
        data = await client.tenantRequest<{ deleted?: boolean }>(
          resolvedTenantId,
          `/endpoint/v1/endpoints/${endpoint_id}`,
          { method: "DELETE" }
        );
      } catch (error) {
        if (errorStatus(error) === 404) {
          throw new Error(
            `Endpoint ${endpoint_id} not found: the ID is wrong or the endpoint is already deleted. Nothing was deleted.`
          );
        }
        throw error;
      }
      if (data.deleted !== true) {
        return jsonResult({
          status: "not_deleted",
          endpoint_id,
          deleted: data.deleted ?? null,
          message: `Sophos did not confirm the delete (deleted: ${JSON.stringify(data.deleted ?? null)}). Check the endpoint with sophos_get_endpoint.`,
        });
      }
      return jsonResult({
        status: "deleted",
        endpoint_id,
        message: `Endpoint ${endpoint_id} has been deleted from Sophos Central. Restore it with sophos_restore_endpoint.`,
      });
    })
  );

  // --- Bulk Delete Endpoints ---
  server.registerTool(
    "sophos_bulk_delete_endpoints",
    {
      title: "Bulk Delete Sophos Endpoints",
      description: `Bulk delete multiple endpoints from Sophos Central.

WARNING: ${DELETE_NOTE}

Sophos queues the deletes and answers with the IDs it queued.

Args:
  - ids (string[]): Endpoint IDs to delete (1 to 1000). Duplicates are dropped.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  requested and queued counts, the queued IDs, and any requested IDs Sophos did not queue.`,
      inputSchema: {
        ids: z
          .array(z.string().guid())
          .min(1)
          .max(1000)
          .describe("Endpoint IDs to delete"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ ids, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      // The API refuses duplicate IDs
      const unique = [...new Set(ids)];
      const data = await client.tenantRequest<{ endpointIds?: string[] }>(
        resolvedTenantId,
        "/endpoint/v1/endpoints/delete",
        { method: "POST", body: { endpointIds: unique } }
      );
      const queued = data.endpointIds ?? [];
      const queuedSet = new Set(queued);
      return jsonResult({
        requested: unique.length,
        queued: queued.length,
        endpoint_ids: queued,
        not_queued: unique.filter((id) => !queuedSet.has(id)),
        note: "Restore deleted endpoints with sophos_bulk_restore_endpoints.",
      });
    })
  );

  // --- Restore Endpoint ---
  server.registerTool(
    "sophos_restore_endpoint",
    {
      title: "Restore Deleted Sophos Endpoint",
      description: `Restore an endpoint that was deleted from Sophos Central.

The endpoint comes back with the same ID, endpoint group, policy assignments
and tamper protection password it had before the delete (tested 05/12/2026,
back in the list about a second after the request). There is no API that lists
deleted endpoints and Sophos documents no retention period, so you need the ID
from before the delete. Sophos answers 404 for an ID it does not hold as a
deleted endpoint, an endpoint that was never deleted included.

The tool reads the endpoint list back for up to about 7 seconds and says
whether the endpoint is back.

Args:
  - endpoint_id (string): ID of the deleted endpoint.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status ("restored", or "requested" when the read-back has not seen it yet), requested_at.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("ID of the deleted endpoint"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      let data: { id?: string; status?: string; requestedAt?: string };
      try {
        data = await client.tenantRequest<{ id?: string; status?: string; requestedAt?: string }>(
          resolvedTenantId,
          `/endpoint/v1/endpoints/${endpoint_id}/restore`,
          { method: "POST" }
        );
      } catch (error) {
        if (errorStatus(error) === 404) {
          throw new Error(
            `No deleted endpoint ${endpoint_id} to restore: Sophos answers 404 for an endpoint that is not deleted (check sophos_get_endpoint) or an ID it does not hold.`
          );
        }
        throw error;
      }
      const back = await readBackRestored(client, resolvedTenantId, [endpoint_id]);
      const restored = back.has(endpoint_id);
      return jsonResult({
        status: restored ? "restored" : "requested",
        endpoint_id,
        requested_at: data.requestedAt ?? null,
        message: restored
          ? `Endpoint ${endpoint_id} is back in the endpoint list.`
          : `Sophos accepted the restore but the endpoint is not back in the list yet. Check again with sophos_get_endpoint.`,
      });
    })
  );

  // --- Bulk Restore Endpoints ---
  server.registerTool(
    "sophos_bulk_restore_endpoints",
    {
      title: "Bulk Restore Deleted Sophos Endpoints",
      description: `Restore up to 100 deleted endpoints in one request.

Each endpoint comes back with the same ID, endpoint group, policy assignments
and tamper protection password it had before the delete (tested 05/12/2026).
There is no API that lists deleted endpoints and Sophos documents no
retention period, so you need the IDs from before the delete.

Each endpoint is accepted or rejected on its own: accepted ones come back in
items with status "requested", rejected ones in errors with an errorCode
(notFound, notSupported, conflict, permissionDenied, internalError). Sophos
answers 404 for the whole request when none of the IDs is a deleted endpoint
(an endpoint that was never deleted counts as not found). The tool reads the
endpoint list back for up to about 7 seconds and reports which accepted IDs
are back.

Args:
  - ids (string[]): Deleted endpoint IDs (1 to 100). Duplicates are dropped.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  requested, accepted and rejected counts, items and errors as Sophos returned them, then restored and not_yet_restored.`,
      inputSchema: {
        ids: z
          .array(z.string().guid())
          .min(1)
          .max(100)
          .describe("Deleted endpoint IDs to restore (1 to 100)"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ ids, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const unique = [...new Set(ids)];
      let data: BulkActionResponse;
      try {
        data = await client.tenantRequest<BulkActionResponse>(
          resolvedTenantId,
          "/endpoint/v1/endpoints/restore",
          { method: "POST", body: { ids: unique } }
        );
      } catch (error) {
        if (errorStatus(error) === 404) {
          throw new Error(
            "None of the IDs is a deleted endpoint Sophos holds (404). An endpoint that was never deleted counts as not found."
          );
        }
        throw error;
      }
      const accepted = (data.items ?? []).map((item) => item.id);
      const back = accepted.length > 0 ? await readBackRestored(client, resolvedTenantId, accepted) : new Set<string>();
      return jsonResult({
        ...bulkActionResult(unique.length, data),
        restored: accepted.filter((id) => back.has(id)),
        not_yet_restored: accepted.filter((id) => !back.has(id)),
      });
    })
  );

  // --- Set Endpoint Maintenance Mode ---
  server.registerTool(
    "sophos_set_endpoint_maintenance_mode",
    {
      title: "Set Endpoint Maintenance Mode",
      description: `Turn maintenance mode on or off for one endpoint, optionally with an expiry.

WARNING: Sophos does not document what maintenance mode changes on the device,
so treat turning it on as a change to protection and turn it off when the work
is done. Set expires_at so it ends on its own. On an online Windows 11 endpoint
(05/12/2026) the device applied it in about 17 seconds and reported nothing
else changed: health, every service, tamper protection, Adaptive Attack
Protection and isolation stayed as they were, and no alert or event was
raised. What it changes inside the agent is not reported.

Sophos records the request (desired_state) at once; actual_state is what the
endpoint last reported and changes only when the endpoint applies the request,
so an offline endpoint keeps its old actual_state until it connects. Endpoints
that do not support maintenance mode come back with supported false; find the
ones that do with sophos_list_endpoints and maintenance_mode_supported true.
The tool reads the endpoint's maintenance mode back after the request.

Args:
  - endpoint_id (string): The endpoint ID.
  - enabled (boolean): true requests maintenance mode, false ends it.
  - expires_at (string, optional): When maintenance mode should end, RFC 3339 with
    Z or an offset ("2026-12-05T18:00:00Z"). Only with enabled true.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  The response (supported, desired_state, actual_state, expires_at) and the state read back.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        enabled: z.boolean().describe("true requests maintenance mode, false ends it"),
        expires_at: z
          .string()
          .datetime({ offset: true })
          .optional()
          .describe('When maintenance mode should end, RFC 3339 with Z or an offset. Only with enabled true.'),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, enabled, expires_at, tenant_id }) => {
      if (expires_at !== undefined && !enabled) {
        throw new Error("expires_at only applies when enabled is true.");
      }
      if (expires_at !== undefined && Date.parse(expires_at) <= Date.now()) {
        throw new Error(`expires_at ${expires_at} is not in the future.`);
      }
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const body: Record<string, unknown> = { maintenanceModeDesiredState: enabled };
      if (expires_at !== undefined) body.expiresAt = new Date(expires_at).toISOString();
      const data = await client.tenantRequest<SophosMaintenanceMode & { id?: string }>(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/maintenance-mode`,
        { method: "POST", body }
      );
      let read: SophosEndpoint | null = null;
      let readError: string | null = null;
      try {
        read = await client.tenantRequest<SophosEndpoint>(
          resolvedTenantId,
          `/endpoint/v1/endpoints/${endpoint_id}`,
          { params: { fields: "id,maintenanceMode,online" } }
        );
      } catch (error) {
        // Sophos accepted the request; a failed read must not turn that into an error
        readError = error instanceof Error ? error.message : String(error);
      }
      const response = formatMaintenanceMode(data);
      const readBack = formatMaintenanceMode(read?.maintenanceMode);
      const supported = data.supported !== false;
      return jsonResult({
        endpoint_id,
        requested: enabled,
        supported,
        response,
        read_back: readBack,
        online: read?.online ?? null,
        in_place: supported && readBack?.desired_state === enabled,
        message: !supported
          ? `Endpoint ${endpoint_id} does not support maintenance mode; nothing changed.`
          : readError
            ? `Sophos accepted the request but reading it back failed (${readError}). Check with sophos_get_endpoint.`
            : readBack?.desired_state === enabled
              ? `Maintenance mode ${enabled ? "requested" : "turned off"} for endpoint ${endpoint_id}. actual_state changes when the endpoint applies it${read?.online === false ? "; the endpoint is offline" : ""}.`
              : `Sophos accepted the request but desired_state reads back ${JSON.stringify(readBack?.desired_state ?? null)}. Check again with sophos_get_endpoint.`,
      });
    })
  );

  // --- Get Tamper Protection ---
  server.registerTool(
    "sophos_get_tamper_protection",
    {
      title: "Get Tamper Protection Status",
      description: `Get tamper protection status and password for a specific endpoint.

Returns whether tamper protection is enabled and the tamper protection password
needed to uninstall or reconfigure the agent locally.

Args:
  - endpoint_id (string): The endpoint ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/tamper-protection`
      );
      return jsonResult(data);
    })
  );

  // --- Toggle Tamper Protection ---
  server.registerTool(
    "sophos_toggle_tamper_protection",
    {
      title: "Toggle Tamper Protection",
      description: `Enable or disable tamper protection on a specific endpoint.

Tamper protection prevents users from uninstalling or reconfiguring the Sophos
agent without the tamper protection password. Disabling this reduces security.

Args:
  - endpoint_id (string): The endpoint ID.
  - enabled (boolean): Whether to enable or disable tamper protection.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        enabled: z
          .boolean()
          .describe("Whether to enable (true) or disable (false) tamper protection"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, enabled, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/tamper-protection`,
        { method: "POST", body: { enabled } }
      );
      return jsonResult(data);
    })
  );

  // --- Get Adaptive Attack Protection ---
  server.registerTool(
    "sophos_get_adaptive_attack_protection",
    {
      title: "Get Adaptive Attack Protection Status",
      description: `Get the Adaptive Attack Protection (AAP) status for a specific endpoint.

AAP automatically applies additional protections when an active attack is
detected on the endpoint.

Args:
  - endpoint_id (string): The endpoint ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/adaptive-attack-protection`
      );
      return jsonResult(data);
    })
  );

  // --- Toggle Adaptive Attack Protection ---
  server.registerTool(
    "sophos_toggle_adaptive_attack_protection",
    {
      title: "Toggle Adaptive Attack Protection",
      description: `Enable or disable Adaptive Attack Protection (AAP) on a specific endpoint.

AAP automatically applies additional protections when an active attack is
detected. Disabling this may reduce protection during active attacks.

Args:
  - endpoint_id (string): The endpoint ID.
  - enabled (boolean): Whether to enable or disable AAP.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        enabled: z
          .boolean()
          .describe("Whether to enable (true) or disable (false) AAP"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, enabled, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/adaptive-attack-protection`,
        { method: "POST", body: { enabled } }
      );
      return jsonResult(data);
    })
  );

  // --- Trigger Update Check ---
  server.registerTool(
    "sophos_trigger_update_check",
    {
      title: "Trigger Sophos Update Check",
      description: `Trigger a software update check on a specific endpoint.

This initiates an update check for the Sophos agent and related components.
The check runs asynchronously on the device.

Args:
  - endpoint_id (string): The endpoint ID to trigger an update check on.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z
          .string()
          .guid()
          .describe("Endpoint ID to trigger update check"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/update-checks`,
        { method: "POST", body: {} }
      );
      return jsonResult({
        status: "update_check_initiated",
        endpoint_id,
        message: `Update check initiated on endpoint ${endpoint_id}. The check runs asynchronously on the device.`,
      });
    })
  );

  // --- Request Forensic Logs ---
  server.registerTool(
    "sophos_request_forensic_logs",
    {
      title: "Request Forensic Log Upload",
      description: `Request forensic log collection and upload from a specific endpoint.

The request runs asynchronously; use sophos_get_forensic_log_status to track progress.

Args:
  - endpoint_id (string): The endpoint ID.
  - expires (string): How long the request stays valid, as an ISO 8601 duration of
    5 minutes to 7 days in days, hours, minutes and seconds only, for example "PT1H".
  - mode (string, optional): "standard" (default), "fast" (reduced set), "full",
    or "none" (only the extra paths).
  - paths (array, optional): Up to 50 extra file paths to include.
  - password (string, optional): Password for AES-256 ZIP encryption of the upload.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  Request ID and status for tracking the log upload.`,
      inputSchema: {
        endpoint_id: z
          .string()
          .guid()
          .describe("Endpoint ID to request forensic logs from"),
        expires: z
          .string()
          .regex(/^P(?!$)(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+S)?)?$/, 'An ISO 8601 duration in days, hours, minutes and seconds, for example "PT1H"')
          .describe('How long the request stays valid, for example "PT1H"'),
        mode: z
          .enum(["standard", "fast", "full", "none"])
          .optional()
          .default("standard")
          .describe("Collection mode"),
        paths: z.array(z.string()).max(50).optional().describe("Extra file paths to include"),
        password: z.string().optional().describe("Password to encrypt the upload"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, expires, mode, paths, password, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const body: Record<string, unknown> = { mode, expires };
      if (paths) body.paths = paths;
      if (password !== undefined) body.password = password;

      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/forensic-logs`,
        { method: "POST", body }
      );
      return jsonResult(data);
    })
  );

  // --- Get Forensic Log Status ---
  server.registerTool(
    "sophos_get_forensic_log_status",
    {
      title: "Get Forensic Log Request Status",
      description: `Get the status of a forensic log upload request.

Check whether a previously requested forensic log upload has completed,
is still in progress, or has failed.

Args:
  - endpoint_id (string): The endpoint ID.
  - request_id (string): The forensic log request ID returned by sophos_request_forensic_logs.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        request_id: z
          .string()
          .guid()
          .describe("Forensic log request ID"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, request_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/forensic-logs/${request_id}`
      );
      return jsonResult(data);
    })
  );

  // --- Request Memory Dump ---
  server.registerTool(
    "sophos_request_memory_dump",
    {
      title: "Request Memory Dump",
      description: `Request a memory dump of a process or the kernel from a specific endpoint.

The dump is uploaded to the customer's configured Amazon S3 bucket. Use
sophos_get_memory_dump_status to track progress.

Args:
  - endpoint_id (string): The endpoint ID.
  - mode (string): "process" or "kernel".
  - expires (string): How long the request stays valid, as an ISO 8601 duration of
    5 minutes to 7 days in days, hours, minutes and seconds only, for example "PT1H".
  - pid (number, optional): Process ID. For mode "process", give pid or image_name.
  - image_name (string, optional): Process image name, used when pid is not given.
  - password (string, optional): Password for AES-256 ZIP encryption of the upload.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  Request ID and status for tracking the memory dump.`,
      inputSchema: {
        endpoint_id: z
          .string()
          .guid()
          .describe("Endpoint ID to request memory dump from"),
        mode: z.enum(["process", "kernel"]).describe("Process or kernel memory dump"),
        expires: z
          .string()
          .regex(/^P(?!$)(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+S)?)?$/, 'An ISO 8601 duration in days, hours, minutes and seconds, for example "PT1H"')
          .describe('How long the request stays valid, for example "PT1H"'),
        pid: z.number().int().min(0).optional().describe("Process ID"),
        image_name: z.string().optional().describe("Process image name"),
        password: z.string().optional().describe("Password to encrypt the upload"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, mode, expires, pid, image_name, password, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      if (mode === "process" && pid === undefined && !image_name) {
        throw new Error('mode "process" needs pid or image_name. Nothing was sent.');
      }
      const body: Record<string, unknown> = { mode, expires };
      if (pid !== undefined) body.pid = pid;
      if (image_name) body.imageName = image_name;
      if (password !== undefined) body.password = password;

      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/memory-dumps`,
        { method: "POST", body }
      );
      return jsonResult(data);
    })
  );

  // --- Get Memory Dump Status ---
  server.registerTool(
    "sophos_get_memory_dump_status",
    {
      title: "Get Memory Dump Request Status",
      description: `Get the status of a memory dump request.

Check whether a previously requested memory dump has completed, is still
in progress, or has failed.

Args:
  - endpoint_id (string): The endpoint ID.
  - request_id (string): The memory dump request ID returned by sophos_request_memory_dump.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        request_id: z
          .string()
          .guid()
          .describe("Memory dump request ID"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, request_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/memory-dumps/${request_id}`
      );
      return jsonResult(data);
    })
  );

  // --- Bulk Isolate Endpoints ---
  server.registerTool(
    "sophos_bulk_isolate_endpoints",
    {
      title: "Bulk Isolate/Release Sophos Endpoints",
      description: `Bulk isolate or release multiple endpoints at once.

WARNING: When isolating, all targeted endpoints will lose network connectivity
except their management connection to Sophos Central.

Args:
  - enabled (boolean): true to isolate, false to release.
  - ids (string[]): Array of endpoint IDs to isolate/release.
  - comment (string, optional): Reason for isolation/release.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        enabled: z
          .boolean()
          .describe("true to isolate, false to release"),
        ids: z
          .array(z.string().guid())
          .min(1)
          .describe("Array of endpoint IDs to isolate/release"),
        comment: z
          .string()
          .optional()
          .describe("Reason for isolation/release"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ enabled, ids, comment, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const body: Record<string, unknown> = { enabled, ids };
      if (comment) body.comment = comment;

      const data = await client.tenantRequest(
        resolvedTenantId,
        "/endpoint/v1/endpoints/isolation",
        { method: "POST", body }
      );
      return jsonResult(data);
    })
  );

  // --- Get Endpoint Isolation Status ---
  server.registerTool(
    "sophos_get_endpoint_isolation_status",
    {
      title: "Get Endpoint Isolation Status",
      description: `Get the current isolation status of a specific endpoint.

Returns whether the endpoint is currently isolated, not isolated, or if
an isolation/release operation is in progress.

Args:
  - endpoint_id (string): The endpoint ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        endpoint_id: z.string().guid().describe("Endpoint ID"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ endpoint_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest(
        resolvedTenantId,
        `/endpoint/v1/endpoints/${endpoint_id}/isolation`
      );
      return jsonResult(data);
    })
  );

  // --- Bulk Scan Endpoints ---
  server.registerTool(
    "sophos_bulk_scan_endpoints",
    {
      title: "Bulk Scan Sophos Endpoints",
      description: `Ask up to 500 endpoints to run a scan in one request.

Each endpoint is accepted or rejected on its own. Accepted ones come back in
items with status "requested"; rejected ones come back in errors with an
errorCode (notFound, notSupported, conflict, permissionDenied, internalError)
and a message. The scans run asynchronously on the devices. Sophos answers 404
when none of the IDs is found.

Args:
  - ids (string[]): Endpoint IDs (1 to 500). Duplicates are dropped.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  requested, accepted and rejected counts, then items and errors as Sophos returned them.`,
      inputSchema: {
        ids: z
          .array(z.string().guid())
          .min(1)
          .max(500)
          .describe("Endpoint IDs to scan (1 to 500)"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ ids, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const unique = [...new Set(ids)];
      const data = await client.tenantRequest<BulkActionResponse>(
        resolvedTenantId,
        "/endpoint/v1/endpoints/scans",
        { method: "POST", body: { ids: unique } }
      );
      return jsonResult(bulkActionResult(unique.length, data));
    })
  );

  // --- Bulk Reset Endpoint Health ---
  server.registerTool(
    "sophos_bulk_reset_endpoint_health",
    {
      title: "Bulk Reset Sophos Endpoint Health",
      description: `Reset the health status to green and clear all alerts on up to 500 endpoints in one request.

WARNING: every alert on the targeted endpoints is cleared, and that cannot be
undone. Review or record the alerts first (sophos_list_alerts). Windows
computers, Windows servers and Linux only; other platforms come back in errors
as notSupported.

Each endpoint is accepted or rejected on its own. Accepted ones come back in
items with status "requested"; rejected ones in errors with an errorCode
(notFound, notSupported, conflict, permissionDenied, internalError). Sophos
answers 404 when none of the IDs is found. Accepted means requested: an
endpoint offline since 2023 was accepted and still read suspicious minutes
later (29/10/2026), so read health back with sophos_get_endpoint.

Args:
  - ids (string[]): Endpoint IDs (1 to 500). Duplicates are dropped.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  requested, accepted and rejected counts, then items and errors as Sophos returned them.`,
      inputSchema: {
        ids: z
          .array(z.string().guid())
          .min(1)
          .max(500)
          .describe("Endpoint IDs to reset (1 to 500)"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ ids, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const unique = [...new Set(ids)];
      const data = await client.tenantRequest<BulkActionResponse>(
        resolvedTenantId,
        "/endpoint/v1/endpoints/reset-health",
        { method: "POST", body: { ids: unique } }
      );
      return jsonResult(bulkActionResult(unique.length, data));
    })
  );

  // --- Bulk Update Tamper Protection ---
  server.registerTool(
    "sophos_bulk_update_tamper_protection",
    {
      title: "Bulk Update Tamper Protection",
      description: `Turn tamper protection on or off, or generate a new tamper protection password, for up to 200 endpoints in one request.

WARNING: turning tamper protection off lets anyone on those devices uninstall
or reconfigure the Sophos agent without a password. Turn it back on when the
work is done. Generating a new password replaces the current one on every
targeted endpoint.

Pass enabled, regenerate_password, or both. Each endpoint is accepted or
rejected on its own: accepted ones come back in items with status
"requested", rejected ones in errors with an errorCode (notFound,
notSupported, conflict, permissionDenied, internalError). Accepted means
requested, so read the result back with sophos_get_tamper_protection, which
also returns the new password. Sophos answers 404 when none of the IDs is
found.

Args:
  - ids (string[]): Endpoint IDs (1 to 200). Duplicates are dropped.
  - enabled (boolean, optional): true turns tamper protection on, false turns it off.
  - regenerate_password (boolean, optional): true generates a new tamper protection password.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  requested, accepted and rejected counts, then items and errors as Sophos returned them.`,
      inputSchema: {
        ids: z
          .array(z.string().guid())
          .min(1)
          .max(200)
          .describe("Endpoint IDs (1 to 200)"),
        enabled: z
          .boolean()
          .optional()
          .describe("true turns tamper protection on, false turns it off"),
        regenerate_password: z
          .boolean()
          .optional()
          .describe("true generates a new tamper protection password"),
        tenant_id: z
          .string()
          .guid()
          .optional()
          .describe("Tenant ID. Required for partner/org callers."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ ids, enabled, regenerate_password, tenant_id }) => {
      if (enabled === undefined && regenerate_password === undefined) {
        throw new Error("Pass enabled, regenerate_password, or both.");
      }
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const unique = [...new Set(ids)];
      const body: Record<string, unknown> = { ids: unique };
      if (enabled !== undefined) body.enabled = enabled;
      if (regenerate_password !== undefined) body.regeneratePassword = regenerate_password;
      const data = await client.tenantRequest<BulkActionResponse>(
        resolvedTenantId,
        "/endpoint/v1/endpoints/tamper-protection",
        { method: "POST", body }
      );
      return jsonResult(
        bulkActionResult(
          unique.length,
          data,
          "Accepted means requested. Check each endpoint with sophos_get_tamper_protection."
        )
      );
    })
  );
}

// sophos_list_endpoints' fields parameter can leave out any nested object, so
// every nested read is guarded and a missing value is null.
function formatEndpoint(ep: SophosEndpoint) {
  return {
    id: ep.id,
    hostname: ep.hostname,
    type: ep.type,
    health: ep.health?.overall ?? null,
    threat_status: ep.health?.threats?.status ?? null,
    os: ep.os ? `${ep.os.platform} ${ep.os.name} ${ep.os.majorVersion}.${ep.os.minorVersion}` : null,
    is_server: ep.os?.isServer ?? null,
    ipv4: ep.ipv4Addresses ?? [],
    person: ep.associatedPerson?.name ?? null,
    tamper_protection: ep.tamperProtectionEnabled,
    group: ep.group?.name ?? null,
    last_seen: ep.lastSeenAt ?? null,
    isolation: ep.isolation?.status ?? null,
    maintenance_mode: formatMaintenanceMode(ep.maintenanceMode),
  };
}

/** Desired state is what was requested; actual state is what the endpoint last reported. */
function formatMaintenanceMode(mm: SophosMaintenanceMode | undefined) {
  if (!mm) return null;
  return {
    supported: mm.supported,
    desired_state: mm.desiredState ?? null,
    actual_state: mm.actualState ?? null,
    expires_at: mm.expiresAt ?? null,
  };
}

function formatEndpointDetailed(ep: SophosEndpoint) {
  return {
    ...formatEndpoint(ep),
    tenant_id: ep.tenant?.id ?? null,
    group_id: ep.group?.id ?? null,
    ipv6: ep.ipv6Addresses ?? [],
    mac_addresses: ep.macAddresses ?? [],
    person_login: ep.associatedPerson?.viaLogin ?? null,
    person_id: ep.associatedPerson?.id ?? null,
    service_details: ep.health?.services?.serviceDetails ?? [],
    services_status: ep.health?.services?.status ?? null,
    assigned_products:
      ep.assignedProducts?.map((p) => ({
        code: p.code,
        version: p.version,
        status: p.status,
      })) ?? [],
    lockdown_status: ep.lockdown?.status ?? null,
    os_build: ep.os?.build ?? null,
  };
}
