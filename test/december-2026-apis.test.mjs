/**
 * The tools built on the late November and December 2026 releases: Endpoint
 * API maintenance mode and restore (02/12/2026), the Common API user delete
 * conflict (24/11/2026), and the four identity security GraphQL APIs
 * (03/12/2026). Each case calls a tool through its real handler with fetch
 * stubbed and checks the exact request sent and what the tool reports,
 * including that no tool returns any part of a leaked password. No network.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { SophosClient } from "../dist/client/sophos-client.js";
import { FusionClient } from "../dist/client/fusion-client.js";
import { registerEndpointTools, setRestoreReadBackDelays } from "../dist/tools/endpoints.js";
import { registerDirectoryTools } from "../dist/tools/directory.js";
import { registerAdminManagementTools } from "../dist/tools/admin-management.js";
import { registerFusionIdentityTools } from "../dist/tools/fusion-identity.js";
import { IDENTITY_BREACHES, IDENTITY_VIP } from "../dist/fusion/queries/identity-compromise.js";
import { IDENTITY_FINDINGS } from "../dist/fusion/queries/identity-findings.js";
import { parseFindingResult, withoutMaskedPasswords } from "../dist/fusion/identity.js";

const TENANT = "00000000-0000-4000-8000-000000000001";
const HOST = "https://api-au01.central.sophos.com";
const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const EP = id(11);
const PROVIDER = "00000000-0000-4000-8000-0000000000f1";
const FINDING = "00000000-0000-4000-8000-0000000000f2";

setRestoreReadBackDelays([0]);

/** MCP client on one REST registrar. answer(method, path, query, body, n) returns a body or { status, body }. */
async function restHarness(registrar, answer = () => ({})) {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const u = new URL(String(url));
    const method = init?.method ?? "GET";
    const body = init?.body === undefined ? undefined : JSON.parse(init.body);
    const query = Object.fromEntries(u.searchParams);
    calls.push({ method, path: u.pathname, query, body });
    const reply = answer(method, u.pathname, query, body, calls.length - 1) ?? {};
    const shaped = reply && typeof reply === "object" && "status" in reply && "body" in reply;
    return new Response(JSON.stringify(shaped ? reply.body : reply), {
      status: shaped ? reply.status : 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  const tenantResolver = {
    resolveApiHost: async () => HOST,
    resolveTenantId: (tid) => tid ?? TENANT,
    getIdentity: () => ({ id: TENANT, idType: "tenant", apiHosts: { global: "https://api.central.sophos.com" } }),
    getIdHeader: () => ({ name: "X-Tenant-ID", value: TENANT }),
  };
  const client = new SophosClient({ getToken: async () => "fake-token" }, tenantResolver);
  const server = new McpServer({ name: "test", version: "0.0.0" });
  registrar(server, client, tenantResolver);
  return connect(server, calls, realFetch);
}

/** MCP client on the identity tools with a real FusionClient. answer(operation, variables, n) returns a GraphQL body. */
async function fusionHarness(answer = () => ({ data: {} })) {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const operation = /^(?:query|mutation) (\w+)/.exec(body.query)?.[1];
    calls.push({ operation, document: body.query, variables: body.variables });
    const reply = answer(operation, body.variables, calls.length - 1) ?? { data: {} };
    return new Response(JSON.stringify(reply), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  const client = new FusionClient({ getToken: async () => "test-token" }, { url: "https://fusion.test/graphql", backoffBaseMs: 1 });
  const server = new McpServer({ name: "test", version: "0.0.0" });
  registerFusionIdentityTools(server, client, { resolveTenantId: (tid) => tid ?? TENANT });
  return connect(server, calls, realFetch);
}

async function connect(server, calls, realFetch) {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const mcp = new Client({ name: "test-client", version: "0.0.0" });
  await mcp.connect(clientTransport);
  return {
    calls,
    async tools() {
      return (await mcp.listTools()).tools;
    },
    async call(name, args = {}) {
      const result = await mcp.callTool({ name, arguments: args });
      const text = result.content.map((c) => c.text ?? "").join("\n");
      return { isError: Boolean(result.isError), text, json: result.isError ? null : JSON.parse(text) };
    },
    async close() {
      await mcp.close();
      await server.close();
      globalThis.fetch = realFetch;
    },
  };
}

const sophosError = (status, error, message) => ({ status, body: { error, message, correlationId: "c1" } });

// --- Endpoint list and get: maintenance mode filters and fields ---

test("list endpoints sends the three maintenance mode filters, asks for the full view, and reports maintenance_mode and group", async () => {
  const h = await restHarness(registerEndpointTools, () => ({
    items: [
      {
        id: EP,
        hostname: "HOST",
        type: "computer",
        tamperProtectionEnabled: true,
        group: { id: id(91), name: "ZZ Test group" },
        maintenanceMode: { supported: true, desiredState: true, actualState: false, expiresAt: "2026-12-05T08:00:00Z" },
      },
      { id: id(12), hostname: "OLD", type: "computer", tamperProtectionEnabled: true, maintenanceMode: { supported: false } },
    ],
    pages: { items: 2, total: 1 },
  }));
  try {
    const res = await h.call("sophos_list_endpoints", {
      maintenance_mode_supported: true,
      maintenance_mode_desired_state: true,
      maintenance_mode_actual_state: false,
    });
    assert.equal(res.isError, false, res.text);
    assert.equal(h.calls[0].query.maintenanceModeSupported, "true");
    assert.equal(h.calls[0].query.maintenanceModeDesiredState, "true");
    assert.equal(h.calls[0].query.maintenanceModeActualState, "false");
    assert.equal(h.calls[0].query.view, "full", "maintenanceMode is only in the full view");
    assert.deepEqual(res.json.endpoints[0].maintenance_mode, {
      supported: true,
      desired_state: true,
      actual_state: false,
      expires_at: "2026-12-05T08:00:00Z",
    });
    assert.deepEqual(res.json.endpoints[1].maintenance_mode, { supported: false, desired_state: null, actual_state: null, expires_at: null });
    assert.equal(res.json.endpoints[0].group, "ZZ Test group", "the group name comes from the group object");

    await h.call("sophos_list_endpoints", { fields: "id,hostname" });
    assert.equal(h.calls[1].query.fields, "id,hostname");
    assert.equal("view" in h.calls[1].query, false, "fields replaces the view");
    assert.equal("maintenanceModeSupported" in h.calls[1].query, false);
  } finally {
    await h.close();
  }
});

test("get endpoint asks for the full view and returns maintenance_mode, group and group_id", async () => {
  const h = await restHarness(registerEndpointTools, () => ({
    id: EP,
    hostname: "HOST",
    type: "computer",
    tamperProtectionEnabled: true,
    group: { id: id(91), name: "ZZ Test group" },
    maintenanceMode: { supported: true, desiredState: false, actualState: false },
  }));
  try {
    const res = await h.call("sophos_get_endpoint", { endpoint_id: EP });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0], { method: "GET", path: `/endpoint/v1/endpoints/${EP}`, query: { view: "full" }, body: undefined });
    assert.equal(res.json.group, "ZZ Test group");
    assert.equal(res.json.group_id, id(91));
    assert.deepEqual(res.json.maintenance_mode, { supported: true, desired_state: false, actual_state: false, expires_at: null });
  } finally {
    await h.close();
  }
});

// --- Maintenance mode ---

test("set maintenance mode POSTs the desired state with the expiry in UTC, then reads the state back", async () => {
  const h = await restHarness(registerEndpointTools, (method) =>
    method === "POST"
      ? { id: EP, supported: true, desiredState: true, actualState: false, expiresAt: "2099-01-01T00:00:00Z" }
      : { id: EP, online: true, maintenanceMode: { supported: true, desiredState: true, actualState: false, expiresAt: "2099-01-01T00:00:00Z" } }
  );
  try {
    const res = await h.call("sophos_set_endpoint_maintenance_mode", {
      endpoint_id: EP,
      enabled: true,
      expires_at: "2099-01-01T10:00:00+10:00",
    });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0], {
      method: "POST",
      path: `/endpoint/v1/endpoints/${EP}/maintenance-mode`,
      query: {},
      body: { maintenanceModeDesiredState: true, expiresAt: "2099-01-01T00:00:00.000Z" },
    });
    assert.deepEqual(h.calls[1].query, { fields: "id,maintenanceMode,online" });
    assert.equal(res.json.in_place, true);
    assert.equal(res.json.read_back.desired_state, true);
    assert.equal(res.json.read_back.actual_state, false);
    assert.match(res.json.message, /actual_state changes when the endpoint applies it/);
  } finally {
    await h.close();
  }
});

test("set maintenance mode refuses an expiry without enabled true or in the past, before any request", async () => {
  const h = await restHarness(registerEndpointTools);
  try {
    const off = await h.call("sophos_set_endpoint_maintenance_mode", { endpoint_id: EP, enabled: false, expires_at: "2099-01-01T00:00:00Z" });
    assert.equal(off.isError, true);
    assert.match(off.text, /only applies when enabled is true/);
    const past = await h.call("sophos_set_endpoint_maintenance_mode", { endpoint_id: EP, enabled: true, expires_at: "2020-01-01T00:00:00Z" });
    assert.equal(past.isError, true);
    assert.match(past.text, /not in the future/);
    const naive = await h.call("sophos_set_endpoint_maintenance_mode", { endpoint_id: EP, enabled: true, expires_at: "2099-01-01T00:00:00" });
    assert.equal(naive.isError, true, "a time with no offset is refused");
    assert.equal(h.calls.length, 0);
  } finally {
    await h.close();
  }
});

test("set maintenance mode says so when the endpoint does not support it", async () => {
  const h = await restHarness(registerEndpointTools, (method) =>
    method === "POST" ? { id: EP, supported: false } : { id: EP, maintenanceMode: { supported: false } }
  );
  try {
    const res = await h.call("sophos_set_endpoint_maintenance_mode", { endpoint_id: EP, enabled: false });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0].body, { maintenanceModeDesiredState: false });
    assert.equal(res.json.supported, false);
    assert.equal(res.json.in_place, false);
    assert.match(res.json.message, /does not support maintenance mode; nothing changed/);
  } finally {
    await h.close();
  }
});

// --- Delete and restore ---

test("delete endpoint reports deleted only on deleted: true, and a 404 as not found", async () => {
  let reply = { deleted: true };
  const h = await restHarness(registerEndpointTools, () => reply);
  try {
    const ok = await h.call("sophos_delete_endpoint", { endpoint_id: EP });
    assert.equal(ok.json.status, "deleted");
    assert.match(ok.json.message, /sophos_restore_endpoint/);
    reply = { deleted: false };
    const no = await h.call("sophos_delete_endpoint", { endpoint_id: EP });
    assert.equal(no.json.status, "not_deleted");
    reply = sophosError(404, "resourceNotFound", "Resource not found");
    const missing = await h.call("sophos_delete_endpoint", { endpoint_id: EP });
    assert.equal(missing.isError, true);
    assert.match(missing.text, /not found: the ID is wrong or the endpoint is already deleted\. Nothing was deleted/);
  } finally {
    await h.close();
  }
});

test("the delete tools no longer say the record is permanently removed, and name the restore tools", async () => {
  const h = await restHarness(registerEndpointTools);
  try {
    const byName = new Map((await h.tools()).map((t) => [t.name, t]));
    for (const name of ["sophos_delete_endpoint", "sophos_bulk_delete_endpoints"]) {
      const text = byName.get(name).description;
      assert.doesNotMatch(text, /permanently/i, name);
      assert.match(text, /sophos_restore_endpoint/, name);
      assert.match(text, /same ID, group, policy assignments and tamper\s+protection password/, name);
    }
    assert.equal(byName.get("sophos_restore_endpoint").annotations.destructiveHint, false);
    assert.equal(byName.get("sophos_set_endpoint_maintenance_mode").annotations.destructiveHint, true);
  } finally {
    await h.close();
  }
});

test("bulk delete drops duplicate IDs and reports any Sophos did not queue", async () => {
  const [a, b] = [id(1), id(2)];
  const h = await restHarness(registerEndpointTools, () => ({ endpointIds: [a] }));
  try {
    const res = await h.call("sophos_bulk_delete_endpoints", { ids: [a, b, a] });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0].body, { endpointIds: [a, b] });
    assert.deepEqual(res.json, {
      requested: 2,
      queued: 1,
      endpoint_ids: [a],
      not_queued: [b],
      note: "Restore deleted endpoints with sophos_bulk_restore_endpoints.",
    });
  } finally {
    await h.close();
  }
});

test("restore endpoint POSTs to /restore with no body and reads the endpoint list back", async () => {
  const h = await restHarness(registerEndpointTools, (method) =>
    method === "POST"
      ? { status: 202, body: { id: EP, status: "requested", requestedAt: "2026-12-05T00:00:00Z" } }
      : { items: [{ id: EP }], pages: {} }
  );
  try {
    const res = await h.call("sophos_restore_endpoint", { endpoint_id: EP });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0], { method: "POST", path: `/endpoint/v1/endpoints/${EP}/restore`, query: {}, body: undefined });
    assert.deepEqual(h.calls[1].query, { ids: EP, pageSize: "1", fields: "id" });
    assert.equal(res.json.status, "restored");
    assert.equal(res.json.requested_at, "2026-12-05T00:00:00Z");
  } finally {
    await h.close();
  }
});

test("restore endpoint explains a 404 and reports requested when the read-back has not seen it", async () => {
  let post = sophosError(404, "resourceNotFound", "Resource not found");
  const h = await restHarness(registerEndpointTools, (method) => (method === "POST" ? post : { items: [], pages: {} }));
  try {
    const missing = await h.call("sophos_restore_endpoint", { endpoint_id: EP });
    assert.equal(missing.isError, true);
    assert.match(missing.text, /No deleted endpoint .* an endpoint that is not deleted/);
    post = { status: 202, body: { id: EP, status: "requested", requestedAt: "2026-12-05T00:00:00Z" } };
    const pending = await h.call("sophos_restore_endpoint", { endpoint_id: EP });
    assert.equal(pending.json.status, "requested");
  } finally {
    await h.close();
  }
});

test("bulk restore drops duplicates, passes items and errors through, and reads the accepted IDs back", async () => {
  const [a, b, c] = [id(1), id(2), id(3)];
  const h = await restHarness(registerEndpointTools, (method, path) =>
    method === "POST"
      ? {
          status: 202,
          body: {
            items: [
              { id: a, status: "requested", requestedAt: "2026-12-05T00:00:00Z" },
              { id: b, status: "requested", requestedAt: "2026-12-05T00:00:00Z" },
            ],
            errors: [{ id: c, errorCode: "notFound", errorMessage: "Can't find endpoint" }],
          },
        }
      : { items: [{ id: a }], pages: {} }
  );
  try {
    const res = await h.call("sophos_bulk_restore_endpoints", { ids: [a, b, c, a] });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0].body, { ids: [a, b, c] });
    assert.equal(h.calls[0].path, "/endpoint/v1/endpoints/restore");
    assert.deepEqual(h.calls[1].query, { ids: `${a},${b}`, pageSize: "2", fields: "id" });
    assert.equal(res.json.requested, 3);
    assert.equal(res.json.accepted, 2);
    assert.equal(res.json.rejected, 1);
    assert.deepEqual(res.json.restored, [a]);
    assert.deepEqual(res.json.not_yet_restored, [b]);
    assert.equal((await h.call("sophos_bulk_restore_endpoints", { ids: Array.from({ length: 101 }, (_, i) => id(100 + i)) })).isError, true);
  } finally {
    await h.close();
  }
});

// --- User delete ---

test("delete user reports deleted only on deleted: true, not_found on deleted: false, and explains the 409", async () => {
  const USER = id(21);
  let reply = { deleted: true };
  const h = await restHarness(registerDirectoryTools, () => reply);
  try {
    const ok = await h.call("sophos_delete_user", { user_id: USER });
    assert.deepEqual(h.calls[0], { method: "DELETE", path: `/common/v1/directory/users/${USER}`, query: {}, body: undefined });
    assert.equal(ok.json.status, "deleted");
    reply = { deleted: false };
    const missing = await h.call("sophos_delete_user", { user_id: USER });
    assert.equal(missing.isError, false);
    assert.equal(missing.json.status, "not_found");
    assert.doesNotMatch(missing.text, /has been deleted/);
    reply = sophosError(409, "Conflict", "Admin cannot be deleted");
    const conflict = await h.call("sophos_delete_user", { user_id: USER });
    assert.equal(conflict.isError, true);
    assert.match(conflict.text, /synced from Active Directory or is or was an admin/);
    assert.match(conflict.text, /Admin cannot be deleted/);
    const tool = (await h.tools()).find((t) => t.name === "sophos_delete_user");
    assert.match(tool.description, /delete it in AD/);
  } finally {
    await h.close();
  }
});

// --- Identity reads ---

const identity = (overrides = {}) => ({
  externalId: "00000000-0000-4000-8000-0000000000f3",
  provider: { id: PROVIDER, name: "Entra", type: "ENTRA" },
  displayName: "Test User",
  givenName: "Test",
  surname: "User",
  status: "ACTIVE",
  title: "IT Administrator",
  department: "IT",
  emails: ["test.user@example.com"],
  userNames: ["test.user"],
  employeeType: null,
  createdAt: "2026-02-24T19:28:38Z",
  lastActiveAt: "2026-10-07T18:15:52Z",
  lastPasswordChangeAt: "2026-04-23T18:22:36Z",
  isAdmin: true,
  isGuest: false,
  hasMfa: true,
  hasPasswordlessMfa: true,
  primaryMfaMethod: "Fido2",
  isCompromised: true,
  isVip: true,
  isCloudOnly: false,
  isAgent: false,
  riskScore: 0.27,
  riskScoreSeverity: "LOW",
  icon: "ADMIN",
  tags: ["VIP", "MFA_USER"],
  ...overrides,
});

test("list identities sends the filters in the IdentitiesQuery shape and pages by offset", async () => {
  const h = await fusionHarness(() => ({ data: { identities: { total: 82, identities: [identity()] } } }));
  try {
    const res = await h.call("sophos_fusion_list_identities", {
      search: "test",
      provider_ids: [PROVIDER],
      is_admin: true,
      has_mfa: false,
      risk_score_severity: ["HIGH", "CRITICAL"],
      offset: 10,
      limit: 1,
    });
    assert.equal(res.isError, false, res.text);
    assert.equal(h.calls[0].operation, "FusionIdentities");
    assert.deepEqual(h.calls[0].variables, {
      input: {
        offset: { offset: 10, limit: 1 },
        sortBy: "RISK_SCORE_SEVERITY",
        sortOrder: "DESC",
        fuzzySearch: "test",
        providers: [PROVIDER],
        riskScoreSeverity: ["HIGH", "CRITICAL"],
        isAdmin: true,
        hasMfa: false,
      },
    });
    assert.equal(res.json.total, 82);
    assert.equal(res.json.next_offset, 11);
    const row = res.json.identities[0];
    assert.equal(row.external_id, "00000000-0000-4000-8000-0000000000f3");
    assert.equal(row.provider_id, PROVIDER);
    assert.equal(row.risk_score_0_to_1, 0.27);
    assert.equal(row.is_compromised, true);
    assert.equal((await h.call("sophos_fusion_list_identities", { limit: 501 })).isError, true);
  } finally {
    await h.close();
  }
});

test("get identity returns the risk explanation and VIP record, and says when the identity is not found", async () => {
  let reply = {
    data: {
      identity: identity({
        riskScoreExplanations: { increases: [{ name: "IS_ADMIN", score: 0.11 }], lowers: [], lastUpdatedAt: "2026-12-03T23:56:31Z" },
      }),
      vipInfo: { identity: { externalId: "00000000-0000-4000-8000-0000000000f3", provider: { id: PROVIDER } }, emails: ["x@example.com"], phoneNumbers: [], socialMedia: [], zipCode: null },
    },
  };
  const h = await fusionHarness(() => reply);
  try {
    const res = await h.call("sophos_fusion_get_identity", { external_id: "00000000-0000-4000-8000-0000000000f3", provider_id: PROVIDER });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0].variables, {
      id: "00000000-0000-4000-8000-0000000000f3",
      externalId: "00000000-0000-4000-8000-0000000000f3",
      provider: PROVIDER,
    });
    assert.deepEqual(res.json.risk_score_explanation.increases, [{ name: "IS_ADMIN", score: 0.11 }]);
    assert.deepEqual(res.json.vip.emails, ["x@example.com"]);
    reply = { data: { identity: null, vipInfo: null } };
    const missing = await h.call("sophos_fusion_get_identity", { external_id: "nobody" });
    assert.equal(missing.isError, true);
    assert.match(missing.text, /not found/);
  } finally {
    await h.close();
  }
});

test("list identity findings maps the filters, never selects result, and pages by offset", async () => {
  assert.doesNotMatch(IDENTITY_FINDINGS, /\bresult\b/, "the list never selects a finding's result");
  const h = await fusionHarness(() => ({
    data: {
      findings: {
        total: 2,
        findings: [
          {
            id: FINDING,
            status: "OPEN",
            severity: 0.8,
            severityLabel: "CRITICAL",
            confidenceScore: 1,
            isNew: false,
            firstSeen: "2026-07-30T20:41:31Z",
            lastSeen: "2026-12-04T18:39:20Z",
            lastModified: "2026-07-30T20:41:40Z",
            closedAt: null,
            statusComments: null,
            primaryReference: { type: "identity", id: "ext-user-1", derivedType: "USER", displayName: "Test User" },
            source: { type: "IDENTITY_PROVIDER", id: PROVIDER },
            caseIDs: [],
            detectionIDs: ["alert://priv:identityfinding:1:2:3"],
            check: { id: "00000000-0000-4000-8000-0000000000f4", title: "Plain text password leak identified", category: "CREDENTIAL_LEAK", severityLabel: "HIGH", providerType: "TAEGIS" },
          },
        ],
      },
    },
  }));
  try {
    const res = await h.call("sophos_fusion_list_identity_findings", {
      statuses: ["OPEN"],
      severity: ["CRITICAL"],
      identity_external_id: "ext-user-1",
      limit: 1,
    });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0].variables, {
      query: { statuses: ["OPEN"], severityLabel: ["CRITICAL"], references: [{ id: "ext-user-1", derivedType: "USER" }] },
      sorting: { sortBy: "SEVERITY", sortOrder: "DESC" },
      paging: { offset: 0, limit: 1 },
    });
    assert.equal(res.json.next_offset, 1);
    assert.equal(res.json.findings[0].title, "Plain text password leak identified");
    assert.deepEqual(res.json.findings[0].subject, { id: "ext-user-1", type: "USER", name: "Test User" });
  } finally {
    await h.close();
  }
});

test("get identity finding removes masked passwords from the result and the history", async () => {
  const result = JSON.stringify({
    match: { plaintext_password: true, username: "test.user", masked_password: "***f60" },
    breaches: [{ title: "example.com" }],
  });
  const h = await fusionHarness(() => ({
    data: {
      finding: {
        id: FINDING,
        status: "OPEN",
        severity: 0.8,
        severityLabel: "CRITICAL",
        confidenceScore: 1,
        isNew: false,
        firstSeen: "2026-07-30T20:41:31Z",
        lastSeen: "2026-12-04T18:39:20Z",
        lastModified: "2026-07-30T20:41:40Z",
        primaryReference: { type: "identity", id: "ext-user-1", derivedType: "USER", displayName: "Test User" },
        otherReferences: [{ type: "identity.breach.starlight", id: "breach-1", derivedType: "IDENTITY_BREACH", displayName: null }],
        result,
        checkVersion: "v1.0.0",
        check: { id: "check-1", title: "Plain text password leak identified", remediation: "Reset passwords" },
      },
      findingHistory: {
        total: 1,
        history: [
          {
            id: 1,
            oldStatus: null,
            newStatus: "OPEN",
            diff: { result: { match: { maskedPassword: "***f60" } }, result_text: result },
            updatedBy: null,
            createdAt: "2026-07-30T20:41:31Z",
          },
        ],
      },
    },
  }));
  try {
    const res = await h.call("sophos_fusion_get_identity_finding", { finding_id: FINDING });
    assert.equal(res.isError, false, res.text);
    assert.doesNotMatch(res.text, /f60/, "no part of the masked password is returned");
    assert.doesNotMatch(res.text, /masked_?password/i);
    assert.equal(res.json.result.match.username, "test.user");
    assert.equal(res.json.result.match.plaintext_password, true);
    assert.equal(res.json.check.remediation, "Reset passwords");
    assert.equal(res.json.history[0].new_status, "OPEN");
  } finally {
    await h.close();
  }
});

test("the masked password filter works at any depth and on text that is not JSON", () => {
  assert.deepEqual(withoutMaskedPasswords({ a: [{ masked_password: "x", b: 1 }], maskedPassword: "y" }), { a: [{ b: 1 }] });
  assert.doesNotMatch(String(parseFindingResult('broken {"masked_password": "***f60", ')), /f60/);
  assert.equal(parseFindingResult(null), null);
});

test("breaches never request the masked password, and map the filters", async () => {
  assert.doesNotMatch(IDENTITY_BREACHES, /maskedPassword/);
  assert.doesNotMatch(IDENTITY_VIP, /maskedPassword/);
  const h = await fusionHarness(() => ({ data: { breaches: { total: 0, breaches: [] } } }));
  try {
    const res = await h.call("sophos_fusion_list_identity_breaches", {
      search: "test",
      breach_status: ["ACTIVE"],
      password_types: ["PLAINTEXT"],
      is_vip: true,
      published_after: "2026-07-01T00:00:00+10:00",
    });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[0].variables, {
      query: {
        fuzzy: "test",
        breachStatus: ["ACTIVE"],
        passwordTypes: ["PLAINTEXT"],
        isVip: true,
        publishDateRange: { start: "2026-06-30T14:00:00.000Z" },
      },
      sorting: { sortBy: "PUBLISH_DATE", sortOrder: "DESC" },
      paging: { offset: 0, limit: 50 },
    });
    assert.equal(res.json.total, 0);
    assert.equal(res.json.next_offset, null);
  } finally {
    await h.close();
  }
});

test("risk trend reports no score on a tenant without identity findings instead of failing", async () => {
  const calculatedAt = {
    message: "the requested element is null which the schema does not allow",
    path: ["findingOverallRisk", "calculatedAt"],
    extensions: { serviceName: "findings", code: "DOWNSTREAM_SERVICE_ERROR" },
  };
  let reply = { data: { findingOverallRisk: null, findingOverallRiskOverTime: { entries: [] } }, errors: [calculatedAt] };
  const h = await fusionHarness(() => reply);
  try {
    const partial = await h.call("sophos_fusion_get_identity_risk_trend", {});
    assert.equal(partial.isError, false, partial.text);
    assert.equal(partial.json.current, null);
    assert.match(partial.json.note, /No identity risk score/);
    assert.equal(partial.json.warnings, undefined, "the known error is explained, not repeated");
    assert.deepEqual(h.calls[0].variables, { timeRange: { windowUnit: "DAY", windowSize: 1 } });

    reply = { data: null, errors: [calculatedAt] };
    const none = await h.call("sophos_fusion_get_identity_risk_trend", { provider_id: PROVIDER, window_unit: "WEEK" });
    assert.equal(none.isError, false, none.text);
    assert.match(none.json.note, /No identity risk score/);
    assert.deepEqual(h.calls[1].variables.source, { type: "IDENTITY_PROVIDER", id: PROVIDER });

    const half = await h.call("sophos_fusion_get_identity_risk_trend", { start_time: "2026-11-01T00:00:00Z" });
    assert.equal(half.isError, true);
    assert.equal(h.calls.length, 2);
  } finally {
    await h.close();
  }
});

test("risk history sends whole UTC days, today included, and refuses more than 30", async () => {
  const h = await fusionHarness(() => ({ data: { riskScoreHistory: { total: 0, entries: [] } } }));
  try {
    const res = await h.call("sophos_fusion_get_identity_risk_history", { provider_id: PROVIDER, external_id: "x", days: 7 });
    assert.equal(res.isError, false, res.text);
    const input = h.calls[0].variables.input;
    assert.match(input.startTime, /T00:00:00\.000Z$/);
    assert.match(input.endTime, /T00:00:00\.000Z$/);
    assert.equal(Date.parse(input.endTime) - Date.parse(input.startTime), 7 * 86_400_000);
    assert.ok(Date.parse(input.endTime) > Date.now(), "the range includes today");
    assert.equal(input.entityType, "IDENTITY");
    assert.equal((await h.call("sophos_fusion_get_identity_risk_history", { provider_id: PROVIDER, external_id: "x", days: 31 })).isError, true);
  } finally {
    await h.close();
  }
});

test("posture status reads each provider, since the service refuses a call with none", async () => {
  const h = await fusionHarness((operation, variables) => {
    if (operation === "FusionIdentityProviderIds") return { data: { identityProviders: [{ id: PROVIDER, name: "Entra", type: "ENTRA", status: "ENABLED" }] } };
    if (operation === "FusionIdentityPostures") {
      return {
        data: {
          identityPostures: [
            {
              providerId: variables.provider,
              status: "COMPLETE",
              definition: { type: "IDENTITY_COMPROMISE", description: "Leaked credentials", supportedProviderTypes: ["ENTRA"], defaultRunInterval: "24h0m0s" },
              metrics: { startTime: "2026-12-04T21:00:00Z", endTime: "2026-12-04T21:01:00Z", attempts: null, errors: [] },
            },
          ],
          lastRanReportTime: "2026-12-04T21:01:00Z",
        },
      };
    }
    return { data: { lastRanReportTime: "2026-12-04T21:58:39Z" } };
  });
  try {
    const res = await h.call("sophos_fusion_get_identity_posture_status", {});
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls.map((c) => c.operation), ["FusionIdentityProviderIds", "FusionIdentityPostures", "FusionIdentityLastRanReportTime"]);
    assert.deepEqual(h.calls[1].variables, { provider: PROVIDER });
    assert.equal(res.json.last_ran_report_time, "2026-12-04T21:58:39Z");
    assert.equal(res.json.providers[0].reports[0].type, "IDENTITY_COMPROMISE");
    assert.equal(res.json.providers[0].reports[0].status, "COMPLETE");
    assert.equal(res.json.providers[0].name, "Entra");

    const before = h.calls.length;
    const unknown = await h.call("sophos_fusion_get_identity_posture_status", { provider_id: id(99) });
    assert.equal(unknown.isError, true);
    assert.match(unknown.text, /not found on this tenant/);
    assert.deepEqual(h.calls.slice(before).map((c) => c.operation), ["FusionIdentityProviderIds"]);
  } finally {
    await h.close();
  }
});

test("providers merge health by provider ID, and a tenant without ITDR gets a note", async () => {
  let reply = {
    data: {
      identityProviders: [{ id: PROVIDER, name: "Entra", type: "ENTRA", status: "ENABLED", expiration: "2027-02-24T23:22:13Z", metadata: null }],
      identityProviderHealthStatuses: [{ provider: PROVIDER, health: "UNHEALTHY", metadata: { childIntegrations: [] }, availableDirectorySources: null }],
    },
  };
  const h = await fusionHarness(() => reply);
  try {
    const res = await h.call("sophos_fusion_list_identity_providers", {});
    assert.equal(res.json.providers[0].health, "UNHEALTHY");
    assert.equal(res.json.providers[0].credential_expires_at, "2027-02-24T23:22:13Z");
    reply = { data: { identityProviders: [], identityProviderHealthStatuses: [] } };
    const none = await h.call("sophos_fusion_list_identity_providers", {});
    assert.deepEqual(none.json.providers, []);
    assert.match(none.json.note, /no ITDR identity source/);
  } finally {
    await h.close();
  }
});

// --- Identity writes ---

const findingStatus = (status, comments = null) => ({
  data: {
    finding: {
      id: FINDING,
      status,
      statusComments: comments,
      lastModified: "2026-12-05T00:00:00Z",
      closedAt: null,
      check: { title: "Plain text password leak identified" },
      primaryReference: { displayName: "Test User" },
    },
  },
});

test("set finding status sends nothing when the finding already has the status", async () => {
  const h = await fusionHarness(() => findingStatus("OPEN"));
  try {
    const res = await h.call("sophos_fusion_set_identity_finding_status", { finding_id: FINDING, status: "OPEN" });
    assert.equal(res.isError, false, res.text);
    assert.equal(res.json.status, "unchanged");
    assert.deepEqual(h.calls.map((c) => c.operation), ["FusionIdentityFindingStatus"]);
  } finally {
    await h.close();
  }
});

test("set finding status writes with the reason and reads the status back", async () => {
  const h = await fusionHarness((operation, _variables, n) => {
    if (operation === "FusionSetIdentityFindingStatus") return { data: { setFindingStatus: { id: FINDING, status: "DISMISSED", statusComments: "ZZ Test" } } };
    return n === 0 ? findingStatus("OPEN") : findingStatus("DISMISSED", "ZZ Test");
  });
  try {
    const res = await h.call("sophos_fusion_set_identity_finding_status", { finding_id: FINDING, status: "DISMISSED", reason: "ZZ Test" });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls.map((c) => c.operation), ["FusionIdentityFindingStatus", "FusionSetIdentityFindingStatus", "FusionIdentityFindingStatus"]);
    assert.deepEqual(h.calls[1].variables, { id: FINDING, status: "DISMISSED", reason: "ZZ Test" });
    assert.equal(res.json.status, "changed");
    assert.equal(res.json.previous.status, "OPEN");
    assert.equal(res.json.current.status, "DISMISSED");
    assert.equal(res.json.current.status_comments, "ZZ Test");
  } finally {
    await h.close();
  }
});

test("set finding status refuses an unknown finding before any write", async () => {
  const h = await fusionHarness(() => ({ data: { finding: null } }));
  try {
    const res = await h.call("sophos_fusion_set_identity_finding_status", { finding_id: FINDING, status: "RESOLVED" });
    assert.equal(res.isError, true);
    assert.match(res.text, /not found/);
    assert.deepEqual(h.calls.map((c) => c.operation), ["FusionIdentityFindingStatus"]);
  } finally {
    await h.close();
  }
});

const vip = (emails) => ({ identity: { externalId: "ext-1", provider: { id: PROVIDER } }, emails, phoneNumbers: [], socialMedia: [], zipCode: null });

test("set VIP sends the whole record, returns the previous one, and reads it back", async () => {
  const h = await fusionHarness((operation, _variables, n) => {
    if (operation === "FusionUpsertIdentityVip") return { data: { upsertVIP: true } };
    return { data: { vipInfo: n === 0 ? vip(["old@example.com"]) : vip(["new@example.com"]) } };
  });
  try {
    const res = await h.call("sophos_fusion_set_identity_vip", { provider_id: PROVIDER, external_id: "ext-1", emails: ["new@example.com"] });
    assert.equal(res.isError, false, res.text);
    assert.deepEqual(h.calls[1].variables, {
      vip: { providerId: PROVIDER, externalId: "ext-1", emails: ["new@example.com"], phoneNumbers: [], socialMedia: [] },
    });
    assert.equal(res.json.status, "set");
    assert.deepEqual(res.json.previous.emails, ["old@example.com"]);
    assert.deepEqual(res.json.current.emails, ["new@example.com"]);
    for (const bad of [
      { provider_id: PROVIDER, external_id: "ext-1", phone_numbers: ["0400000000"] },
      { provider_id: PROVIDER, external_id: "ext-1", emails: ["a@example.com", "a@example.com"] },
      { provider_id: PROVIDER, external_id: "ext-1", emails: ["1@x.io", "2@x.io", "3@x.io", "4@x.io", "5@x.io", "6@x.io"] },
    ]) {
      assert.equal((await h.call("sophos_fusion_set_identity_vip", bad)).isError, true, JSON.stringify(bad));
    }
    assert.equal(h.calls.length, 3, "refused inputs send nothing");
  } finally {
    await h.close();
  }
});

test("a VIP write on a tenant without ITDR says so and that nothing changed", async () => {
  const h = await fusionHarness((operation) =>
    operation === "FusionDeleteIdentityVip"
      ? {
          data: null,
          errors: [
            {
              message: 'caller tenant "1" does not have any required services (required services: [Identity Detection and Response])',
              path: ["deleteVIP"],
              extensions: { serviceName: "identity-compromise", code: "DOWNSTREAM_SERVICE_ERROR" },
            },
          ],
        }
      : { data: { vipInfo: vip(["a@example.com"]) } }
  );
  try {
    const res = await h.call("sophos_fusion_remove_identity_vip", { external_id: "ext-1" });
    assert.equal(res.isError, true);
    assert.match(res.text, /needs the Identity Detection and Response \(ITDR\) service.*Nothing was changed/);
  } finally {
    await h.close();
  }
});

test("remove VIP sends nothing for an identity that is not a VIP, and reads a removal back", async () => {
  let isVip = false;
  const h = await fusionHarness((operation) => {
    if (operation === "FusionDeleteIdentityVip") {
      isVip = false;
      return { data: { deleteVIP: true } };
    }
    return { data: { vipInfo: isVip ? vip(["a@example.com"]) : null } };
  });
  try {
    const not = await h.call("sophos_fusion_remove_identity_vip", { external_id: "ext-1" });
    assert.equal(not.json.status, "not_vip");
    assert.deepEqual(h.calls.map((c) => c.operation), ["FusionIdentityVip"]);
    isVip = true;
    const removed = await h.call("sophos_fusion_remove_identity_vip", { external_id: "ext-1" });
    assert.equal(removed.json.status, "removed");
    assert.deepEqual(removed.json.previous.emails, ["a@example.com"]);
    assert.deepEqual(h.calls.slice(1).map((c) => c.operation), ["FusionIdentityVip", "FusionDeleteIdentityVip", "FusionIdentityVip"]);
  } finally {
    await h.close();
  }
});

test("a failed read-back after an accepted write is reported, not turned into an error", async () => {
  const rest = await restHarness(registerEndpointTools, (method) =>
    method === "POST" ? { id: EP, supported: true, desiredState: true } : sophosError(404, "resourceNotFound", "gone")
  );
  try {
    const res = await rest.call("sophos_set_endpoint_maintenance_mode", { endpoint_id: EP, enabled: true });
    assert.equal(res.isError, false, res.text);
    assert.equal(res.json.in_place, false);
    assert.match(res.json.message, /Sophos accepted the request but reading it back failed/);
  } finally {
    await rest.close();
  }

  const fusion = await fusionHarness((operation, _variables, n) => {
    if (operation === "FusionSetIdentityFindingStatus") return { data: { setFindingStatus: { id: FINDING, status: "RESOLVED" } } };
    return n === 0 ? findingStatus("OPEN") : { data: null, errors: [{ message: "conn busy", path: ["finding"] }] };
  });
  try {
    const res = await fusion.call("sophos_fusion_set_identity_finding_status", { finding_id: FINDING, status: "RESOLVED" });
    assert.equal(res.isError, false, res.text);
    assert.equal(res.json.status, "unclear");
    assert.equal(res.json.took_effect, null);
    assert.match(res.json.message, /The change was sent but reading it back failed/);
  } finally {
    await fusion.close();
  }
});

// --- Admin delete and role removal (0.16.1) ---

test("delete admin reports deleted only on deleted: true, and explains 404 and the last Super Admin 409", async () => {
  const ADMIN = id(31);
  let reply = { deleted: true };
  const h = await restHarness(registerAdminManagementTools, () => reply);
  try {
    const ok = await h.call("sophos_delete_admin", { admin_id: ADMIN });
    assert.deepEqual(h.calls[0], { method: "DELETE", path: `/common/v1/admins/${ADMIN}`, query: {}, body: undefined });
    assert.equal(ok.json.status, "deleted");
    reply = { deleted: false };
    const no = await h.call("sophos_delete_admin", { admin_id: ADMIN });
    assert.equal(no.isError, false);
    assert.equal(no.json.status, "not_deleted");
    assert.doesNotMatch(no.text, /has been deleted/);
    reply = sophosError(404, "Not Found", "missing");
    const missing = await h.call("sophos_delete_admin", { admin_id: ADMIN });
    assert.equal(missing.isError, true);
    assert.match(missing.text, /not found.*Nothing was deleted/);
    reply = sophosError(409, "Conflict", "Can't remove last Super admin");
    const last = await h.call("sophos_delete_admin", { admin_id: ADMIN });
    assert.equal(last.isError, true);
    assert.match(last.text, /last Super Admin/);
  } finally {
    await h.close();
  }
});

test("removing a role checks the answer and says when it was the admin's last role", async () => {
  const ADMIN = id(31);
  const ASSIGNMENT = id(32);
  let del = { deleted: true };
  let admin = sophosError(404, "Not Found", "gone");
  const h = await restHarness(registerAdminManagementTools, (method) => (method === "DELETE" ? del : admin));
  try {
    const tool = (await h.tools()).find((t) => t.name === "sophos_delete_admin_role_assignment");
    assert.match(tool.description, /removing an admin's last role deletes the admin/);

    const last = await h.call("sophos_delete_admin_role_assignment", { admin_id: ADMIN, assignment_id: ASSIGNMENT });
    assert.equal(last.isError, false, last.text);
    assert.deepEqual(h.calls.map((c) => [c.method, c.path]), [
      ["DELETE", `/common/v1/admins/${ADMIN}/role-assignments/${ASSIGNMENT}`],
      ["GET", `/common/v1/admins/${ADMIN}`],
    ]);
    assert.equal(last.json.status, "deleted");
    assert.equal(last.json.admin_still_exists, false);
    assert.match(last.json.message, /last role, so the admin no longer exists/);

    admin = { id: ADMIN, roleAssignments: [{ id: id(33), roleId: id(34) }] };
    const more = await h.call("sophos_delete_admin_role_assignment", { admin_id: ADMIN, assignment_id: ASSIGNMENT });
    assert.equal(more.json.admin_still_exists, true);

    del = { deleted: false };
    const no = await h.call("sophos_delete_admin_role_assignment", { admin_id: ADMIN, assignment_id: ASSIGNMENT });
    assert.equal(no.json.status, "not_deleted");

    del = sophosError(404, "Not Found", "missing");
    const missing = await h.call("sophos_delete_admin_role_assignment", { admin_id: ADMIN, assignment_id: ASSIGNMENT });
    assert.equal(missing.isError, true);
    assert.match(missing.text, /not found\. Nothing was removed/);
  } finally {
    await h.close();
  }
});
