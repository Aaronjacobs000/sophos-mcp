/**
 * Tools: sophos_get_admin, sophos_create_admin, sophos_delete_admin,
 *        sophos_list_admin_role_assignments, sophos_add_admin_role_assignment,
 *        sophos_delete_admin_role_assignment, sophos_get_admin_role_assignment,
 *        sophos_create_role, sophos_get_role, sophos_update_role, sophos_delete_role,
 *        sophos_list_permission_sets
 * Interact with the Sophos Common API for admin and role management.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { errorStatus, type SophosClient } from "../client/sophos-client.js";
import type { TenantResolver } from "../client/tenant-resolver.js";
import type { SophosPagedResponse } from "../types/sophos.js";
import { jsonResult, withErrorHandling } from "./helpers.js";
import { DEFAULT_PAGE_SIZE } from "../config/config.js";

// Permission set filters, from the Common API spec (GET /roles/permission-sets).
const permissionSetTypeSchema = z.enum(["base", "product", "setting"]);
const permissionSetProductSchema = z.enum([
  "endpoint", "server", "mobile", "encryption", "emailGateway", "webGateway",
  "phishThreat", "wireless", "firewall", "optix", "ztna",
]);
const permissionSetAccessSchema = z.enum(["admin", "helpdesk", "readOnly"]);

export function registerAdminManagementTools(
  server: McpServer,
  client: SophosClient,
  tenantResolver: TenantResolver
): void {
  // --- Get Admin ---
  server.registerTool(
    "sophos_get_admin",
    {
      title: "Get Sophos Admin Detail",
      description: `Get full details of a specific administrator account.

Args:
  - admin_id (string): The admin ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  Admin details including name, email, and role assignments.`,
      inputSchema: {
        admin_id: z.string().guid().describe("Admin ID"),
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
    withErrorHandling(async ({ admin_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest<Record<string, unknown>>(
        resolvedTenantId,
        `/common/v1/admins/${admin_id}`
      );
      return jsonResult(data);
    })
  );

  // --- Create Admin ---
  server.registerTool(
    "sophos_create_admin",
    {
      title: "Create Sophos Admin",
      description: `Make an existing directory user an administrator of a Sophos Central tenant.

The API creates a tenant admin from a directory user (sophos_list_users gives the
ID) with exactly one role (sophos_list_roles gives role IDs).

Args:
  - user_id (string): Directory user ID.
  - role_id (string): Role to assign.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  The created admin record.`,
      inputSchema: {
        user_id: z.string().guid().describe("Directory user ID"),
        role_id: z.string().guid().describe("Role to assign"),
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
    withErrorHandling(
      async ({ user_id, role_id, tenant_id }) => {
        const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);

        const body = { userId: user_id, roleAssignments: [{ roleId: role_id }] };

        const data = await client.tenantRequest<Record<string, unknown>>(
          resolvedTenantId,
          "/common/v1/admins",
          { method: "POST", body }
        );

        return jsonResult({ status: "created", admin: data });
      }
    )
  );

  // --- Delete Admin ---
  server.registerTool(
    "sophos_delete_admin",
    {
      title: "Delete Sophos Admin",
      description: `Delete an administrator account from a Sophos Central tenant.

WARNING: This permanently removes the admin. They will lose all access.

The directory user behind the admin stays. Sophos refuses to remove the last
Super Admin (409) and answers 404 for an admin it can't find. The tool reports
"deleted" only when Sophos answers deleted: true.

Args:
  - admin_id (string): Admin ID to delete.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status "deleted", or "not_deleted" with what Sophos answered.`,
      inputSchema: {
        admin_id: z.string().guid().describe("Admin ID to delete"),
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
    withErrorHandling(async ({ admin_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      let data: { deleted?: boolean };
      try {
        data = await client.tenantRequest<{ deleted?: boolean }>(
          resolvedTenantId,
          `/common/v1/admins/${admin_id}`,
          { method: "DELETE" }
        );
      } catch (error) {
        const status = errorStatus(error);
        if (status === 404) {
          throw new Error(`Admin ${admin_id} not found: the ID is wrong or the admin is already removed. Nothing was deleted.`);
        }
        if (status === 409) {
          throw new Error(
            `Sophos refused to remove admin ${admin_id} (409): it is the last Super Admin. Give another admin the SuperAdmin role first. (${error instanceof Error ? error.message : String(error)})`
          );
        }
        throw error;
      }
      if (data.deleted !== true) {
        return jsonResult({
          status: "not_deleted",
          admin_id,
          deleted: data.deleted ?? null,
          message: `Sophos did not confirm the delete (deleted: ${JSON.stringify(data.deleted ?? null)}). Check with sophos_get_admin.`,
        });
      }
      return jsonResult({
        status: "deleted",
        admin_id,
        message: `Admin ${admin_id} has been deleted.`,
      });
    })
  );

  // --- List Admin Role Assignments ---
  server.registerTool(
    "sophos_list_admin_role_assignments",
    {
      title: "List Admin Role Assignments",
      description: `List role assignments for a specific administrator.

Args:
  - admin_id (string): Admin ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  List of role assignments for the admin.`,
      inputSchema: {
        admin_id: z.string().guid().describe("Admin ID"),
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
    withErrorHandling(async ({ admin_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest<
        SophosPagedResponse<Record<string, unknown>>
      >(
        resolvedTenantId,
        `/common/v1/admins/${admin_id}/role-assignments`
      );

      const items = data.items ?? [];
      return jsonResult(
        {
          total: data.pages?.items ?? items.length,
          total_pages: data.pages?.total,
          role_assignments: items,
        },
        { narrow_with: [], note: "sophos_get_admin_role_assignment reads one assignment." }
      );
    })
  );

  // --- Add Admin Role Assignment ---
  server.registerTool(
    "sophos_add_admin_role_assignment",
    {
      title: "Add Role Assignment to Admin",
      description: `Assign a role to an administrator, replacing the role the admin holds now.

WARNING: this does not add a second role. A tenant admin holds one role, and
Sophos replaces the existing assignment (the Common API reference says any
existing assignment is overridden). Measured 05/12/2026 on a tenant admin with
predefined roles: ReadOnly, then HelpDesk, then Admin; after each call the
admin held only the new role, under a new assignment ID. Assigning the role
the admin already holds is refused with a 400. Check the current role with
sophos_list_admin_role_assignments first.

Args:
  - admin_id (string): Admin ID.
  - role_id (string): Role ID to assign.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  The new role assignment. The previous assignment no longer exists.`,
      inputSchema: {
        admin_id: z.string().guid().describe("Admin ID"),
        role_id: z.string().guid().describe("Role ID to assign"),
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
    withErrorHandling(async ({ admin_id, role_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest<Record<string, unknown>>(
        resolvedTenantId,
        `/common/v1/admins/${admin_id}/role-assignments`,
        { method: "POST", body: { roleId: role_id } }
      );
      return jsonResult({ status: "added", role_assignment: data });
    })
  );

  // --- Delete Admin Role Assignment ---
  server.registerTool(
    "sophos_delete_admin_role_assignment",
    {
      title: "Delete Admin Role Assignment",
      description: `Remove a role assignment from an administrator.

WARNING: removing an admin's last role deletes the admin as well (measured
05/12/2026): sophos_get_admin then answers 404. The directory user stays. The
tool reads the admin back and says whether it still exists.

Sophos answers 404 for an admin or assignment it can't find. The tool reports
"deleted" only when Sophos answers deleted: true.

Args:
  - admin_id (string): Admin ID.
  - assignment_id (string): Role assignment ID to remove.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  status "deleted" or "not_deleted", and admin_still_exists (false when that was the admin's last role, null when the read failed).`,
      inputSchema: {
        admin_id: z.string().guid().describe("Admin ID"),
        assignment_id: z.string().guid().describe("Role assignment ID to remove"),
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
    withErrorHandling(async ({ admin_id, assignment_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      let data: { deleted?: boolean };
      try {
        data = await client.tenantRequest<{ deleted?: boolean }>(
          resolvedTenantId,
          `/common/v1/admins/${admin_id}/role-assignments/${assignment_id}`,
          { method: "DELETE" }
        );
      } catch (error) {
        if (errorStatus(error) === 404) {
          throw new Error(
            `Admin ${admin_id} or role assignment ${assignment_id} not found. Nothing was removed. List the admin's assignments with sophos_list_admin_role_assignments.`
          );
        }
        throw error;
      }
      if (data.deleted !== true) {
        return jsonResult({
          status: "not_deleted",
          admin_id,
          assignment_id,
          deleted: data.deleted ?? null,
          message: `Sophos did not confirm the removal (deleted: ${JSON.stringify(data.deleted ?? null)}). Check with sophos_list_admin_role_assignments.`,
        });
      }
      // Removing the last role removes the admin too
      let adminStillExists: boolean | null = null;
      try {
        await client.tenantRequest(resolvedTenantId, `/common/v1/admins/${admin_id}`);
        adminStillExists = true;
      } catch (error) {
        if (errorStatus(error) === 404) adminStillExists = false;
      }
      return jsonResult({
        status: "deleted",
        admin_id,
        assignment_id,
        admin_still_exists: adminStillExists,
        message:
          adminStillExists === false
            ? `Role assignment ${assignment_id} removed. It was admin ${admin_id}'s last role, so the admin no longer exists; the directory user stays.`
            : `Role assignment ${assignment_id} removed from admin ${admin_id}.`,
      });
    })
  );

  // --- Get Admin Role Assignment ---
  server.registerTool(
    "sophos_get_admin_role_assignment",
    {
      title: "Get Admin Role Assignment Detail",
      description: `Get details of a specific role assignment for an administrator.

Args:
  - admin_id (string): Admin ID.
  - assignment_id (string): Role assignment ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  Role assignment details.`,
      inputSchema: {
        admin_id: z.string().guid().describe("Admin ID"),
        assignment_id: z.string().guid().describe("Role assignment ID"),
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
    withErrorHandling(async ({ admin_id, assignment_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest<Record<string, unknown>>(
        resolvedTenantId,
        `/common/v1/admins/${admin_id}/role-assignments/${assignment_id}`
      );
      return jsonResult(data);
    })
  );

  // --- Create Role ---
  server.registerTool(
    "sophos_create_role",
    {
      title: "Create Sophos Admin Role",
      description: `Create a new admin role in a Sophos Central tenant.

Args:
  - name (string): Role name.
  - principal_type (string): "user" (for admins) or "service" (for API credentials).
  - permission_sets (array): Permission set IDs (sophos_list_permission_sets). A
    user role needs at least one set of type base and one of type product.
  - description (string, optional): Role description.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  The created role.`,
      inputSchema: {
        name: z.string().describe("Role name"),
        principal_type: z.enum(["user", "service"]).describe("Who the role is for"),
        permission_sets: z
          .array(z.string())
          .min(1)
          .describe("Permission set IDs to include in the role"),
        description: z.string().optional().describe("Role description"),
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
    withErrorHandling(async ({ name, principal_type, permission_sets, description, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);

      const body: Record<string, unknown> = { name, principalType: principal_type, permissionSets: permission_sets };
      if (description) body.description = description;

      const data = await client.tenantRequest<Record<string, unknown>>(
        resolvedTenantId,
        "/common/v1/roles",
        { method: "POST", body }
      );

      return jsonResult({ status: "created", role: data });
    })
  );

  // --- Get Role ---
  server.registerTool(
    "sophos_get_role",
    {
      title: "Get Sophos Admin Role Detail",
      description: `Get full details of a specific admin role.

Args:
  - role_id (string): Role ID.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  Role details including name, description, and permission sets.`,
      inputSchema: {
        role_id: z.string().guid().describe("Role ID"),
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
    withErrorHandling(async ({ role_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const data = await client.tenantRequest<Record<string, unknown>>(
        resolvedTenantId,
        `/common/v1/roles/${role_id}`
      );
      return jsonResult(data);
    })
  );

  // --- Update Role ---
  server.registerTool(
    "sophos_update_role",
    {
      title: "Update Sophos Admin Role",
      description: `Update an existing admin role.

Args:
  - role_id (string): Role ID to update.
  - name (string, optional): New role name.
  - description (string, optional): New role description.
  - permission_sets (array, optional): The complete new list of permission set IDs
    (replaces the current list; measured 13/10/2026).
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        role_id: z.string().guid().describe("Role ID to update"),
        name: z.string().optional().describe("New role name"),
        description: z.string().optional().describe("New role description"),
        permission_sets: z
          .array(z.string())
          .optional()
          .describe("Updated permission set IDs"),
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
    withErrorHandling(
      async ({ role_id, name, description, permission_sets, tenant_id }) => {
        const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);

        const body: Record<string, unknown> = {};
        if (name !== undefined) body.name = name;
        if (description !== undefined) body.description = description;
        if (permission_sets !== undefined) body.permissionSets = permission_sets;

        if (Object.keys(body).length === 0) {
          return jsonResult({
            error:
              "No fields to update. Provide at least one of: name, description, permission_sets.",
          });
        }

        const data = await client.tenantRequest<Record<string, unknown>>(
          resolvedTenantId,
          `/common/v1/roles/${role_id}`,
          { method: "PATCH", body }
        );

        return jsonResult({ status: "updated", role: data });
      }
    )
  );

  // --- Delete Role ---
  server.registerTool(
    "sophos_delete_role",
    {
      title: "Delete Sophos Admin Role",
      description: `Delete an admin role from a Sophos Central tenant.

WARNING: This permanently removes the role. Admins assigned this role will lose
the associated permissions.

Args:
  - role_id (string): Role ID to delete.
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.`,
      inputSchema: {
        role_id: z.string().guid().describe("Role ID to delete"),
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
    withErrorHandling(async ({ role_id, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      await client.tenantRequest(
        resolvedTenantId,
        `/common/v1/roles/${role_id}`,
        { method: "DELETE" }
      );
      return jsonResult({
        status: "deleted",
        role_id,
        message: `Role ${role_id} has been deleted.`,
      });
    })
  );

  // --- List Permission Sets ---
  server.registerTool(
    "sophos_list_permission_sets",
    {
      title: "List Sophos Permission Sets",
      description: `List available permission sets that can be assigned to roles.

Permission sets define granular access levels. Use this to discover what
permissions are available when creating or updating roles.

Sophos returns the whole list in one response, with no paging, and it can run
past the response limit (181 sets, about 58,000 characters, on a test tenant
03/11/2026). Narrow it with type, product or access.

Args:
  - type (string, optional): "base", "product" or "setting".
  - product (string, optional): Sets for one product, such as "endpoint" or "firewall".
  - access (string, optional): "admin", "helpdesk" or "readOnly".
  - tenant_id (string, optional): Tenant ID. Required for partner/org callers.

Returns:
  List of available permission sets with their IDs and descriptions.`,
      inputSchema: {
        type: permissionSetTypeSchema.optional().describe("Permission set type"),
        product: permissionSetProductSchema.optional().describe("Only sets for this product"),
        access: permissionSetAccessSchema.optional().describe("Access level"),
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
    withErrorHandling(async ({ type, product, access, tenant_id }) => {
      const resolvedTenantId = tenantResolver.resolveTenantId(tenant_id);
      const params: Record<string, string> = {};
      if (type) params.type = type;
      if (product) params.product = product;
      if (access) params.access = access;
      const data = await client.tenantRequest<
        { items?: Record<string, unknown>[]; pages?: { current?: number; total?: number; items?: number } }
      >(resolvedTenantId, "/common/v1/roles/permission-sets", { params });

      const items = data.items ?? [];
      return jsonResult(
        {
          total: data.pages?.items ?? items.length,
          total_pages: data.pages?.total,
          permission_sets: items,
        },
        { narrow_with: ["type", "product", "access"] }
      );
    })
  );

}
