/**
 * Tool annotations. Some MCP clients use them to decide whether to ask before
 * running a tool, so a write must not look read-only, and a write that
 * changes, replaces or removes what exists, or weakens protection, must not
 * say destructiveHint false (the spec: false means only additive updates).
 *
 * Two signals: the verb in the tool's name, and the REST methods and Fusion
 * mutations its own registerTool block in src/tools sends. A change verb or a
 * PUT, PATCH or DELETE means destructive. Every other write annotated
 * destructiveHint false is named in ADDITIVE_TOOLS after review, so a new
 * write is destructive until someone has checked it only adds. A tool in
 * READ_ONLY_EXCLUDED starts or creates something, or might, so it must not say
 * readOnlyHint true. No network.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { READ_ONLY_EXCLUDED } from "../dist/read-only.js";

/** Name verbs that change what exists. A tool named with one is destructive. */
const CHANGE_VERBS = new Set([
  "acknowledge", "cancel", "change", "clawback", "delete", "disable", "enable", "import", "isolate", "lock",
  "merge", "move", "reattach", "release", "remove", "reorder", "reset", "revoke", "set", "split", "start",
  "strip", "toggle", "unenroll", "update", "wipe",
]);

const NEW = "creates a new object; nothing that exists changes";
const MEMBER = "adds beside what an existing object holds; nothing is replaced or removed";
const JOB = "starts a job on a device or sends it a request; no setting changes";
const QUERY = "starts a query run or a search, kept in the tenant; nothing that exists changes";
const DOWNLOAD = "starts a job that prepares a download; the message and its attachments stay as they are";
const BLOCK = "adds a block or a protection, so it can only tighten";
const ACCESS = "grants access to a user, admin, token or mailbox; additive, so not destructive by the spec";
const DISABLED_CLONE = "the copy starts disabled; nothing that exists changes";
const RESTORE =
  "brings a deleted endpoint back with its own group and policy assignments (measured 05/12/2026); nothing active is changed or removed";

/**
 * Reviewed: every write annotated destructiveHint false. Each only adds. An
 * addition that weakens protection (an exclusion, an allow entry, a trusted
 * CA, a release) is destructive and does not belong here, nor does a create
 * that moves existing members or takes precedence over existing policies.
 */
const ADDITIVE_TOOLS = {
  // accounts.ts, admin-management.ts, partner.ts, directory.ts
  sophos_create_access_token: ACCESS,
  sophos_create_admin: ACCESS,
  sophos_create_role: NEW,
  sophos_create_partner_admin: ACCESS,
  sophos_create_partner_role: NEW,
  sophos_add_partner_admin_role_assignment: ACCESS,
  sophos_create_tenant: NEW,
  sophos_create_user: NEW,
  sophos_create_user_group: NEW,
  sophos_add_users_to_group: MEMBER,
  // cases.ts, fusion-cases.ts
  sophos_create_case: NEW,
  sophos_fusion_create_case: NEW,
  sophos_fusion_add_case_comment: MEMBER,
  sophos_fusion_add_case_evidence: MEMBER,
  sophos_fusion_upload_case_file: MEMBER,
  sophos_fusion_create_case_link: NEW,
  // policies.ts, fusion-ai-defense-policies.ts, web-filtering.ts
  sophos_clone_policy: DISABLED_CLONE,
  sophos_fusion_ai_defense_clone_policy: DISABLED_CLONE,
  sophos_create_site_list: NEW,
  sophos_clone_site_list: NEW,
  sophos_create_web_filtering_profile: NEW,
  sophos_clone_web_filtering_profile: NEW,
  // dns-protection.ts, mobile.ts, user-activity.ts
  sophos_create_dns_location: NEW,
  sophos_create_mobile_device: NEW,
  sophos_create_mobile_device_group: NEW,
  sophos_create_mobile_app_group: NEW,
  sophos_create_attestation: NEW,
  // email.ts, email-smime.ts
  sophos_create_mailbox: NEW,
  sophos_bulk_create_mailboxes: NEW,
  sophos_add_mailbox_alias: MEMBER,
  sophos_add_mailbox_delegate: ACCESS,
  sophos_create_smime_config: NEW,
  sophos_create_smime_internal_ca: NEW,
  sophos_upload_smime_internal_ca: NEW,
  sophos_create_smime_internal_user_cert: MEMBER,
  sophos_upload_smime_internal_user_cert: MEMBER,
  sophos_upload_smime_external_user_cert: MEMBER,
  // endpoint-settings.ts, exclusions.ts
  sophos_add_blocked_address: BLOCK,
  sophos_add_blocked_item: BLOCK,
  sophos_add_exploit_mitigation_app: BLOCK,
  // endpoints.ts, mobile.ts, firewall.ts
  sophos_scan_endpoint: JOB,
  sophos_bulk_scan_endpoints: JOB,
  sophos_trigger_update_check: JOB,
  sophos_request_forensic_logs: JOB,
  sophos_request_memory_dump: JOB,
  sophos_locate_mobile_device: JOB,
  sophos_scan_mobile_device: JOB,
  sophos_sync_mobile_device: JOB,
  sophos_request_mobile_device_logs: JOB,
  sophos_send_mobile_device_message: JOB,
  sophos_check_firmware_upgrade: "asks which firmware versions are available; changes nothing",
  sophos_restore_endpoint: RESTORE,
  sophos_bulk_restore_endpoints: RESTORE,
  // The tools in READ_ONLY_EXCLUDED: detections.ts, xdr.ts, live-discover.ts, fusion-search.ts, fusion-inventory.ts
  sophos_run_detections_query: QUERY,
  sophos_run_detection_groups_query: QUERY,
  sophos_run_xdr_query: QUERY,
  sophos_run_live_discover_query: JOB,
  sophos_fusion_create_search: QUERY,
  sophos_fusion_get_or_create_search: QUERY,
  sophos_fusion_endpoint_inventory: QUERY,
  // firewall.ts, email.ts, business-automation.ts
  sophos_export_firewall_config: JOB,
  sophos_download_quarantine_attachment: DOWNLOAD,
  sophos_download_post_delivery_attachment: DOWNLOAD,
  sophos_get_ba_pricing: "returns prices from a POST; Sophos documents no change to anything that exists, but it is not clear that it stores nothing",
};

async function listAllTools() {
  const indexSrc = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
  const modules = [...indexSrc.matchAll(/from\s+"\.\/tools\/([a-z0-9-]+)\.js"/g)].map((m) => m[1]);
  const server = new McpServer({ name: "test", version: "0.0.0" });
  // Registration only reads the identity, as in tool-registration.test.mjs. A partner caller gets every tool.
  const stub = {
    getIdentity: () => ({ id: "00000000-0000-4000-8000-000000000000", idType: "partner", apiHosts: { global: "https://api.central.sophos.com" } }),
    getIdHeader: () => ({ name: "X-Partner-ID", value: "00000000-0000-4000-8000-000000000000" }),
  };
  for (const mod of modules) {
    const exports = await import(`../dist/tools/${mod}.js`);
    for (const [name, register] of Object.entries(exports)) {
      if (/^register\w+Tools$/.test(name) && typeof register === "function") register(server, stub, stub, stub);
    }
  }
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: "test-client", version: "0.0.0" });
  await client.connect(clientTransport);
  const tools = [];
  let cursor;
  do {
    const page = await client.listTools(cursor ? { cursor } : undefined);
    tools.push(...page.tools);
    cursor = page.nextCursor;
  } while (cursor);
  await client.close();
  await server.close();
  return tools;
}

/** The names of the exported Fusion GraphQL documents that are mutations. */
async function fusionMutations() {
  const names = [];
  const dir = new URL("../dist/fusion/queries/", import.meta.url);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".js"))) {
    const exports = await import(new URL(file, dir).href);
    for (const [name, value] of Object.entries(exports)) {
      if (typeof value === "string" && /^\s*mutation\b/.test(value)) names.push(name);
    }
  }
  return names;
}

/**
 * What each tool's own registerTool block sends: REST methods named inline and
 * Fusion mutation documents it refers to. A block runs to the next
 * registerTool call. Requests made in shared helpers are not seen, which is
 * why ADDITIVE_TOOLS is a reviewed list rather than inferred.
 */
async function sends() {
  const mutations = await fusionMutations();
  const byTool = new Map();
  const dir = new URL("../src/tools/", import.meta.url);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".ts"))) {
    const src = readFileSync(new URL(file, dir), "utf8");
    for (const block of src.split(/registerTool\(\s*(?=")/).slice(1)) {
      const name = block.match(/^"([a-z0-9_]+)"/)?.[1];
      if (!name) continue;
      byTool.set(name, {
        methods: new Set([...block.matchAll(/method:\s*"([A-Z]+)"/g)].map((m) => m[1])),
        mutations: mutations.filter((m) => new RegExp(`\\b${m}\\b`).test(block)),
      });
    }
  }
  return byTool;
}

const verb = (name) => name.replace(/^sophos_(fusion_)?(ai_defense_)?(bulk_)?/, "").split("_")[0];
const claimsNonDestructive = (a) => a.readOnlyHint === true || a.destructiveHint === false;

test("every tool carries readOnlyHint and destructiveHint", async () => {
  for (const tool of await listAllTools()) {
    assert.equal(typeof tool.annotations?.readOnlyHint, "boolean", `${tool.name} readOnlyHint`);
    assert.equal(typeof tool.annotations?.destructiveHint, "boolean", `${tool.name} destructiveHint`);
  }
});

test("a tool whose name changes something is neither read-only nor non-destructive", async () => {
  const wrong = (await listAllTools())
    .filter((t) => CHANGE_VERBS.has(verb(t.name)) && claimsNonDestructive(t.annotations))
    .map((t) => t.name);
  assert.deepEqual(wrong, []);
});

test("a tool that sends PUT, PATCH or DELETE is neither read-only nor non-destructive", async () => {
  const blocks = await sends();
  const tools = await listAllTools();
  for (const tool of tools) assert.ok(blocks.has(tool.name), `${tool.name} has a registerTool block in src/tools`);
  const wrong = tools
    .filter((t) => ["PUT", "PATCH", "DELETE"].some((m) => blocks.get(t.name).methods.has(m)))
    .filter((t) => claimsNonDestructive(t.annotations))
    .map((t) => t.name);
  assert.deepEqual(wrong, []);
});

test("a read-only tool that POSTs is a search, and none sends a Fusion mutation", async () => {
  const blocks = await sends();
  const wrong = (await listAllTools())
    .filter((t) => t.annotations.readOnlyHint === true)
    .filter((t) => {
      const { methods, mutations } = blocks.get(t.name);
      return mutations.length > 0 || (methods.has("POST") && verb(t.name) !== "search");
    })
    .map((t) => t.name);
  assert.deepEqual(wrong, []);
});

test("every tool in READ_ONLY_EXCLUDED is annotated as a write that only adds", async () => {
  const byName = new Map((await listAllTools()).map((t) => [t.name, t]));
  assert.equal(Object.keys(READ_ONLY_EXCLUDED).length, 11);
  for (const [name, reason] of Object.entries(READ_ONLY_EXCLUDED)) {
    assert.equal(byName.get(name)?.annotations.readOnlyHint, false, `${name} is not read-only: ${reason}`);
    assert.equal(byName.get(name).annotations.destructiveHint, false, `${name} is not destructive`);
    assert.equal(byName.get(name).annotations.idempotentHint, false, `${name} can start or create something on every call`);
  }
});

test("every write annotated destructiveHint false is reviewed in ADDITIVE_TOOLS", async () => {
  const additive = (await listAllTools())
    .filter((t) => t.annotations.readOnlyHint === false && t.annotations.destructiveHint === false)
    .map((t) => t.name)
    .sort();
  assert.deepEqual(additive, Object.keys(ADDITIVE_TOOLS).sort(), "a new non-destructive write needs a reviewed entry; a stale entry must go");
  for (const reason of Object.values(ADDITIVE_TOOLS)) assert.doesNotMatch(reason, /[\u2013\u2014]/);
});

test("writes that change or weaken a security control are destructive", async () => {
  const byName = new Map((await listAllTools()).map((t) => [t.name, t]));
  for (const name of [
    "sophos_update_tls_decryption_settings",
    "sophos_update_threat_feed_settings",
    "sophos_update_role",
    // Sophos replaces the admin's existing role rather than adding one (measured 05/12/2026)
    "sophos_add_admin_role_assignment",
    "sophos_update_exploit_mitigation_app",
    "sophos_update_local_site",
    "sophos_add_local_site",
    "sophos_add_ips_exclusion",
    "sophos_add_isolation_exclusion",
    "sophos_release_endpoint",
    "sophos_release_quarantine_message",
    "sophos_release_post_delivery_message",
    "sophos_upload_smime_external_ca",
  ]) {
    assert.equal(byName.get(name).annotations.readOnlyHint, false, `${name} is a write`);
    assert.equal(byName.get(name).annotations.destructiveHint, true, `${name} is marked destructive`);
  }
});
