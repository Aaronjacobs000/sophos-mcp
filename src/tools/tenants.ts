/**
 * Tool: sophos_list_tenants
 * Lists managed tenants for partner/organization callers.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { TenantInfo, TenantResolver } from "../client/tenant-resolver.js";
import { jsonResult, withErrorHandling } from "./helpers.js";

/** The names sophos_list_tenants can match name_filter against. "name" is the default. */
export const MATCH_ON = ["name", "show_as", "either"] as const;
export type MatchOn = (typeof MATCH_ON)[number];

/** The tenant's names name_filter is tried against. A tenant with no show_as has none to match. */
export function namesToMatch(t: Pick<TenantInfo, "name" | "showAs">, matchOn: MatchOn): string[] {
  const showAs = t.showAs ?? null;
  switch (matchOn) {
    case "name":
      return [t.name];
    case "show_as":
      return showAs === null ? [] : [showAs];
    case "either":
      return showAs === null ? [t.name] : [t.name, showAs];
  }
}

export function registerTenantTools(
  server: McpServer,
  tenantResolver: TenantResolver
): void {
  server.registerTool(
    "sophos_list_tenants",
    {
      title: "List Sophos Tenants",
      description: `List all tenants managed by this partner or organisation account.

Returns tenant IDs, names, data regions, and API hosts. Use the tenant ID from 
this response as the tenant_id parameter in other sophos_ tools.

Each tenant has two names: name, the company name it was created with, and
show_as, its "Name shown as" in Sophos Central (null when it has none). Use
show_as to match tenants to another system that lists them by that name.

Only available for partner and organisation-level credentials. Tenant-level 
credentials operate against a single implicit tenant.

Args:
  - name_filter (string, optional): Case-insensitive substring of the tenant name.
  - match_on (string, optional): The name name_filter matches: "name" (default),
    "show_as", or "either".
  - offset (number, optional): Skip the first N matching tenants (default 0).
  - limit (number, optional): Return at most N tenants (default: all).

Returns:
  Array of tenants with: id, name, show_as, data_region, data_geography, api_host.
  total is the count of matching tenants; offset and limit page through them.

Examples:
  - "Show me all my Sophos tenants"
  - "Which tenants are in the EU region?"
  - "Find the tenant shown as Acme": name_filter "acme", match_on "show_as"`,
      inputSchema: {
        name_filter: z
          .string()
          .optional()
          .describe(
            "Optional: filter tenants by name (case-insensitive substring match)"
          ),
        match_on: z
          .enum(MATCH_ON)
          .optional()
          .describe(
            'Which name name_filter matches: "name" (the company name, default), "show_as" (the Name shown as) or "either"'
          ),
        offset: z
          .number()
          .int()
          .min(0)
          .optional()
          .describe("Skip the first N matching tenants (default 0)"),
        limit: z
          .number()
          .int()
          .min(1)
          .optional()
          .describe("Return at most N tenants (default: all)"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    withErrorHandling(async ({ name_filter, match_on, offset, limit }) => {
      const tenants = await tenantResolver.loadTenants();

      let filtered = tenants;
      if (name_filter) {
        const lowerFilter = name_filter.toLowerCase();
        filtered = tenants.filter((t) =>
          namesToMatch(t, match_on ?? "name").some((n) => n.toLowerCase().includes(lowerFilter))
        );
      }

      const start = offset ?? 0;
      const page = filtered.slice(start, limit !== undefined ? start + limit : undefined);
      return jsonResult(
        {
          total: filtered.length,
          tenants: page.map((t) => ({
            id: t.id,
            name: t.name,
            show_as: t.showAs ?? null,
            data_region: t.dataRegion,
            data_geography: t.dataGeography,
            api_host: t.apiHost,
          })),
        },
        { offset: start, limit: limit ?? page.length }
      );
    })
  );
}
