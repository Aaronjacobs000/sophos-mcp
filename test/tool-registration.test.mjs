/**
 * Registers every tool module the way src/index.ts does, connects a client
 * over an in-memory transport and lists the tools. No credentials and no
 * network: registration never calls Sophos. Proves the server still exposes
 * the 310 Classic tools plus the 21 Fusion case tools, the Fusion detection
 * search, the 4 Fusion search tools, the Fusion endpoint inventory, the
 * 26 AI Defense tools and the 12 identity tools, and that the descriptions
 * carry the measured warnings.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

const FUSION_CASE_TOOLS = [
  "sophos_fusion_list_cases",
  "sophos_fusion_get_case",
  "sophos_fusion_get_case_evidence",
  "sophos_fusion_get_case_summary",
  "sophos_fusion_list_case_reference_data",
  "sophos_fusion_create_case",
  "sophos_fusion_update_case",
  "sophos_fusion_split_case",
  "sophos_fusion_merge_cases",
  "sophos_fusion_list_case_comments",
  "sophos_fusion_add_case_comment",
  "sophos_fusion_update_case_comment",
  "sophos_fusion_delete_case_comment",
  "sophos_fusion_add_case_evidence",
  "sophos_fusion_remove_case_evidence",
  "sophos_fusion_list_case_files",
  "sophos_fusion_upload_case_file",
  "sophos_fusion_delete_case_file",
  "sophos_fusion_create_case_link",
  "sophos_fusion_update_case_link",
  "sophos_fusion_delete_case_link",
];

const FUSION_DETECTION_TOOLS = ["sophos_fusion_search_detections"];

const FUSION_SEARCH_TOOLS = [
  "sophos_fusion_create_search",
  "sophos_fusion_get_or_create_search",
  "sophos_fusion_get_search",
  "sophos_fusion_get_search_results",
];

const FUSION_INVENTORY_TOOLS = ["sophos_fusion_endpoint_inventory"];

// AI Defense Policy and Activity GraphQL APIs v1, released 15/10/2026
const AI_DEFENSE_READ_TOOLS = [
  "sophos_fusion_ai_defense_list_policies",
  "sophos_fusion_ai_defense_get_policy",
  "sophos_fusion_ai_defense_get_app_sanctioning",
  "sophos_fusion_ai_defense_preview_rule_target",
  "sophos_fusion_ai_defense_preview_rule_targets",
  "sophos_fusion_ai_defense_preview_impact",
  "sophos_fusion_ai_defense_list_templates",
  "sophos_fusion_ai_defense_get_template",
  "sophos_fusion_ai_defense_list_mechanisms",
  "sophos_fusion_ai_defense_get_policy_activity",
  "sophos_fusion_ai_defense_list_activities",
  "sophos_fusion_ai_defense_get_activity",
  "sophos_fusion_ai_defense_list_app_inventory",
  "sophos_fusion_ai_defense_list_user_inventory",
  "sophos_fusion_ai_defense_list_user_apps",
  "sophos_fusion_ai_defense_inventory_summary",
  "sophos_fusion_ai_defense_get_settings",
];

const AI_DEFENSE_WRITE_TOOLS = [
  "sophos_fusion_ai_defense_create_policy",
  "sophos_fusion_ai_defense_update_policy",
  "sophos_fusion_ai_defense_delete_policy",
  "sophos_fusion_ai_defense_enable_policy",
  "sophos_fusion_ai_defense_disable_policy",
  "sophos_fusion_ai_defense_move_policy",
  "sophos_fusion_ai_defense_reorder_policies",
  "sophos_fusion_ai_defense_clone_policy",
  "sophos_fusion_ai_defense_update_settings",
];

// Endpoint API bulk actions and Email API S/MIME, released October 2026
const OCTOBER_2026_REST_TOOLS = [
  "sophos_bulk_scan_endpoints",
  "sophos_bulk_reset_endpoint_health",
  "sophos_bulk_update_tamper_protection",
  "sophos_get_smime_config",
  "sophos_create_smime_config",
  "sophos_update_smime_config",
  "sophos_reset_smime_config",
  "sophos_get_smime_internal_ca",
  "sophos_create_smime_internal_ca",
  "sophos_upload_smime_internal_ca",
  "sophos_download_smime_internal_ca",
  "sophos_list_smime_internal_users",
  "sophos_create_smime_internal_user_cert",
  "sophos_upload_smime_internal_user_cert",
  "sophos_download_smime_internal_user_cert",
  "sophos_delete_smime_internal_user_cert",
  "sophos_list_smime_external_users",
  "sophos_upload_smime_external_user_cert",
  "sophos_download_smime_external_user_cert",
  "sophos_delete_smime_external_user_cert",
  "sophos_list_smime_external_cas",
  "sophos_upload_smime_external_ca",
  "sophos_download_smime_external_ca",
  "sophos_delete_smime_external_ca",
];

// Identity, Identity Findings, Identity Posture and Dark Web Intelligence GraphQL APIs v1, released 03/12/2026
const IDENTITY_READ_TOOLS = [
  "sophos_fusion_list_identities",
  "sophos_fusion_get_identity",
  "sophos_fusion_list_identity_findings",
  "sophos_fusion_get_identity_finding",
  "sophos_fusion_get_identity_risk_trend",
  "sophos_fusion_get_identity_risk_history",
  "sophos_fusion_list_identity_breaches",
  "sophos_fusion_get_identity_posture_status",
  "sophos_fusion_list_identity_providers",
];

const IDENTITY_WRITE_TOOLS = [
  "sophos_fusion_set_identity_finding_status",
  "sophos_fusion_set_identity_vip",
  "sophos_fusion_remove_identity_vip",
];

// Endpoint API maintenance mode and restore, released 02/12/2026
const DECEMBER_2026_REST_TOOLS = [
  "sophos_set_endpoint_maintenance_mode",
  "sophos_restore_endpoint",
  "sophos_bulk_restore_endpoints",
];

const CLASSIC_DETECTION_TOOLS = [
  "sophos_run_detections_query",
  "sophos_get_detections_run",
  "sophos_get_detections_results",
  "sophos_run_detection_groups_query",
  "sophos_get_detection_groups_run",
  "sophos_get_detection_groups_results",
];

const CLASSIC_CASE_TOOLS = [
  "sophos_list_cases",
  "sophos_get_case",
  "sophos_create_case",
  "sophos_update_case",
  "sophos_delete_case",
  "sophos_list_case_detections",
  "sophos_get_case_detection",
  "sophos_list_case_impacted_entities",
  "sophos_get_case_mitre_summary",
];

async function listAllTools() {
  const indexSrc = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
  const modules = [...indexSrc.matchAll(/from\s+"\.\/tools\/([a-z0-9-]+)\.js"/g)].map((m) => m[1]);
  assert.ok(modules.length > 0, "tool modules found in src/index.ts");

  const server = new McpServer({ name: "test", version: "0.0.0" });
  // Registration stores these and only reads the identity (health.ts registers
  // its partner-only tools for partner callers). One stub fits every parameter.
  const stub = {
    getIdentity: () => ({
      id: "00000000-0000-4000-8000-000000000000",
      idType: "partner",
      apiHosts: { global: "https://api.central.sophos.com" },
    }),
    getIdHeader: () => ({ name: "X-Partner-ID", value: "00000000-0000-4000-8000-000000000000" }),
  };
  for (const mod of modules) {
    const exports = await import(`../dist/tools/${mod}.js`);
    const registrars = Object.entries(exports).filter(
      ([name, value]) => /^register\w+Tools$/.test(name) && typeof value === "function"
    );
    assert.ok(registrars.length > 0, `${mod} exports a register*Tools function`);
    for (const [, register] of registrars) register(server, stub, stub, stub);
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
  return { modules, tools };
}

test("tools/list exposes the 310 Classic tools plus the 67 Fusion tools", async () => {
  const { modules, tools } = await listAllTools();
  const names = new Set(tools.map((t) => t.name));

  assert.ok(modules.includes("fusion-cases"), "fusion-cases is imported by src/index.ts");
  assert.ok(modules.includes("fusion-detections"), "fusion-detections is imported by src/index.ts");
  assert.ok(modules.includes("fusion-search"), "fusion-search is imported by src/index.ts");
  assert.ok(modules.includes("fusion-inventory"), "fusion-inventory is imported by src/index.ts");
  assert.ok(modules.includes("email-smime"), "email-smime is imported by src/index.ts");
  assert.ok(modules.includes("fusion-ai-defense-policies"), "fusion-ai-defense-policies is imported by src/index.ts");
  assert.ok(modules.includes("fusion-ai-defense-activity"), "fusion-ai-defense-activity is imported by src/index.ts");
  assert.ok(modules.includes("fusion-identity"), "fusion-identity is imported by src/index.ts");
  assert.equal(tools.length, 377);
  assert.equal(names.size, 377, "tool names are unique");

  for (const name of CLASSIC_CASE_TOOLS) assert.ok(names.has(name), `${name} still registered`);
  for (const name of CLASSIC_DETECTION_TOOLS) assert.ok(names.has(name), `${name} still registered`);
  for (const name of FUSION_CASE_TOOLS) assert.ok(names.has(name), `${name} registered`);
  for (const name of FUSION_DETECTION_TOOLS) assert.ok(names.has(name), `${name} registered`);
  for (const name of FUSION_SEARCH_TOOLS) assert.ok(names.has(name), `${name} registered`);
  for (const name of FUSION_INVENTORY_TOOLS) assert.ok(names.has(name), `${name} registered`);
  for (const name of OCTOBER_2026_REST_TOOLS) assert.ok(names.has(name), `${name} registered`);
  for (const name of [...AI_DEFENSE_READ_TOOLS, ...AI_DEFENSE_WRITE_TOOLS]) assert.ok(names.has(name), `${name} registered`);
  for (const name of [...IDENTITY_READ_TOOLS, ...IDENTITY_WRITE_TOOLS, ...DECEMBER_2026_REST_TOOLS]) assert.ok(names.has(name), `${name} registered`);

  const manifest = JSON.parse(readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
  for (const tool of manifest.tools) {
    assert.ok(names.has(tool.name), `manifest tool ${tool.name} is registered`);
  }
});

test("every Fusion case tool has a schema, annotations and dash-free prose", async () => {
  const { tools } = await listAllTools();
  for (const tool of tools.filter((t) => t.name.startsWith("sophos_fusion_"))) {
    assert.equal(tool.inputSchema?.type, "object", `${tool.name} has an object input schema`);
    assert.ok(tool.inputSchema.properties, `${tool.name} declares properties`);
    assert.equal(typeof tool.annotations?.readOnlyHint, "boolean", `${tool.name} has readOnlyHint`);
    assert.ok(tool.description.length > 100, `${tool.name} has a description`);
    assert.doesNotMatch(tool.description, /[\u2013\u2014]/, `${tool.name} description has no en or em dash`);
  }
  const readOnly = tools.filter((t) => t.name.startsWith("sophos_fusion_") && t.annotations.readOnlyHint);
  assert.equal(readOnly.length, 36, "thirty-six Fusion tools are read-only");
});

test("the October 2026 tools: dash-free prose, destructive marks on the risky writes, read-only reads", async () => {
  const { tools } = await listAllTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  for (const name of [...OCTOBER_2026_REST_TOOLS, ...FUSION_SEARCH_TOOLS]) {
    const tool = byName.get(name);
    assert.doesNotMatch(tool.description, /[\u2013\u2014]/, `${name} description has no en or em dash`);
    assert.equal(typeof tool.annotations?.destructiveHint, "boolean", `${name} has destructiveHint`);
    const read = /^sophos_(get|list|download)_/.test(name) || /^sophos_fusion_get_search/.test(name);
    assert.equal(tool.annotations.readOnlyHint, read, `${name} readOnlyHint`);
  }
  for (const name of [
    "sophos_bulk_update_tamper_protection",
    "sophos_bulk_reset_endpoint_health",
    "sophos_update_smime_config",
    "sophos_reset_smime_config",
    "sophos_delete_smime_internal_user_cert",
    "sophos_delete_smime_external_user_cert",
    "sophos_delete_smime_external_ca",
  ]) {
    assert.equal(byName.get(name).annotations.destructiveHint, true, `${name} is marked destructive`);
  }
  assert.equal(byName.get("sophos_bulk_scan_endpoints").annotations.destructiveHint, false);
  assert.match(byName.get("sophos_bulk_update_tamper_protection").description, /WARNING: turning tamper protection off/);
  assert.match(byName.get("sophos_bulk_reset_endpoint_health").description, /cannot be\s+undone/);
  assert.match(byName.get("sophos_reset_smime_config").description, /WARNING: irreversible/);
  assert.ok(byName.get("sophos_reset_smime_config").inputSchema.required.includes("delete_token"));
  assert.match(byName.get("sophos_fusion_create_search").description, /from process earliest=-1h \| fields host_id, image_path/);
  assert.equal(byName.get("sophos_fusion_get_search_results").inputSchema.properties.limit.maximum, 1000);
});

test("the search tools state the 10,000 row cap and Sophos's search limits, and the create tool the fair use rules and the discovery events in inventoryinfo", async () => {
  const { tools } = await listAllTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  for (const name of ["sophos_fusion_create_search", "sophos_fusion_get_or_create_search", "sophos_fusion_get_search_results"]) {
    assert.match(byName.get(name).description, /10,000 row/, `${name} names the row cap`);
    assert.doesNotMatch(byName.get(name).description, /[–—]/, `${name} description has no en or em dash`);
  }
  assert.match(byName.get("sophos_fusion_create_search").description, /A total of 10,000 means rows may be missing/);
  assert.match(byName.get("sophos_fusion_get_search_results").description, /total stops at 10,000/);
  assert.match(
    byName.get("sophos_fusion_get_search_results").description,
    /5,000 searchResults requests per rolling hour and 7,000 per 12 hours/
  );
  assert.match(byName.get("sophos_fusion_get_search").description, /one status read per 500 ms/);
  assert.match(byName.get("sophos_fusion_get_or_create_search").description, /Sophos limits and fair use rules as sophos_fusion_create_search/);
  assert.match(
    byName.get("sophos_fusion_create_search").description,
    /Sophos documents 100,000 records per schema, but a search returns at most 10,000 rows/
  );
  assert.match(
    byName.get("sophos_fusion_create_search").description,
    /at most 31 days, runs at most 60 minutes and scans at most 5 TB per query run/
  );
  assert.match(
    byName.get("sophos_fusion_create_search").description,
    /100 concurrent query shares .*1,500 createSearch requests per rolling hour and 2,000 per 12 hours, and 5 TB scanned per rolling hour/
  );
  assert.match(byName.get("sophos_fusion_create_search").description, /Fair use: .*rebuild a dataset/s);
  assert.match(
    byName.get("sophos_fusion_create_search").description,
    /metadata\.event_code 'device_discovery', normalizer 'sophos-xdr-telemetry-normalizer'.*where normalizer != 'sophos-xdr-telemetry-normalizer'/
  );
});

test("the endpoint inventory tool states the staleness and no-CVE caveats and caps its reads", async () => {
  const { tools } = await listAllTools();
  const tool = tools.find((t) => t.name === "sophos_fusion_endpoint_inventory");
  assert.equal(tool.annotations.readOnlyHint, false, "it creates Data Lake searches");
  assert.equal(tool.annotations.destructiveHint, false);
  assert.deepEqual(tool.inputSchema.properties.schema.enum, ["softwareinfo", "patchstate", "inventoryinfo"]);
  assert.ok(tool.inputSchema.required.includes("schema"));
  assert.equal(tool.inputSchema.properties.max_rows.maximum, 10000);
  assert.equal(tool.inputSchema.properties.days.maximum, 30);
  assert.equal(tool.inputSchema.properties.stale_after_days.default, 3);
  assert.match(tool.description, /keeps writing them for about 30 days after a device goes offline/);
  assert.match(tool.description, /no CVE or missing patch field/);
  assert.match(tool.description, /lastSeenAt from the Endpoint API/);
  assert.match(tool.description, /CrowdStrike only softwareinfo/);
  assert.doesNotMatch(tool.description, /[\u2013\u2014]/);
});

test("a tool that writes a local file is not marked read-only", async () => {
  const { tools } = await listAllTools();
  const download = tools.find((t) => t.name === "sophos_download_firewall_backup");
  assert.equal(download.annotations.readOnlyHint, false, "it writes output_path");
  assert.equal(download.annotations.destructiveHint, true, "it replaces any file already at output_path");
});

test("Classic case and detection tools name the migration refusal and the Fusion tool to use", async () => {
  const { tools } = await listAllTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  for (const name of [...CLASSIC_CASE_TOOLS, ...CLASSIC_DETECTION_TOOLS]) {
    const tool = byName.get(name);
    assert.match(tool.description, /Refused for a tenant that has migrated to Sophos Fusion/, name);
    assert.match(tool.description, /use sophos_fusion_[a-z_]+/, `${name} names a Fusion tool`);
    assert.doesNotMatch(tool.description, /deprecated/i, `${name} carries no blanket deprecation label`);
    assert.doesNotMatch(tool.description, /[\u2013\u2014]/, `${name} description has no en or em dash`);
  }
});

test("the write tools carry the measured warnings and the guards in their schemas", async () => {
  const { tools } = await listAllTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  const expect = (name, pattern) => assert.match(byName.get(name).description, pattern, `${name}: ${pattern}`);

  // managed_by: required, no default, irreversible, unclaimed if omitted, pinned by type, PROVIDER refused
  const create = byName.get("sophos_fusion_create_case");
  assert.ok(create.inputSchema.required.includes("managed_by"), "create_case requires managed_by");
  assert.equal(create.inputSchema.properties.managed_by.default, undefined, "managed_by has no default");
  assert.deepEqual(create.inputSchema.properties.managed_by.enum, ["PROVIDER", "CUSTOMER"]);
  for (const key of ["queue", "rule_id", "template_id", "incident_advisor_id"]) {
    assert.equal(create.inputSchema.properties[key], undefined, `${key} is not a create_case argument`);
  }
  expect("sophos_fusion_create_case", /must be CUSTOMER/);
  expect("sophos_fusion_create_case", /PROVIDER is refused before any call is made: raise an MDR service request/);
  expect("sophos_fusion_create_case", /cannot be changed after creation/);
  expect("sophos_fusion_create_case", /unclaimed/);
  expect("sophos_fusion_create_case", /pins to PROVIDER \(health_check and threat_hunt where measured\) can't be created here/);
  expect("sophos_fusion_split_case", /PROVIDER is refused before any call is made/);

  // split and merge: destructive, irreversible, confirmation argument
  for (const [name, flag] of [["sophos_fusion_split_case", "confirm_split"], ["sophos_fusion_merge_cases", "confirm_merge"]]) {
    const tool = byName.get(name);
    assert.ok(tool.inputSchema.required.includes(flag), `${name} requires ${flag}`);
    assert.equal(tool.annotations.destructiveHint, true, `${name} is marked destructive`);
    expect(name, /irreversible/);
  }
  assert.ok(byName.get("sophos_fusion_split_case").inputSchema.required.includes("new_managed_by"));
  expect("sophos_fusion_merge_cases", /Asynchronous/);
  expect("sophos_fusion_merge_cases", /keep their own evidence rows/);

  // files: soft delete, and the per-transport upload limits
  expect("sophos_fusion_delete_case_file", /SOFT delete/);
  expect("sophos_fusion_upload_case_file", /capped at 10 MiB on stdio and HTTP, so content_base64 carries up to about 7\.5 MiB/);
  expect("sophos_fusion_upload_case_file", /file_path .* up to 50 MiB/);
  expect("sophos_fusion_upload_case_file", /over stdio the MCP SDK closes the connection and this server exits/);
  expect("sophos_fusion_list_case_files", /hidden unless include_deleted/);

  // tags: replace versus merge
  expect("sophos_fusion_update_case", /replaces the whole tag list/);
  expect("sophos_fusion_update_case", /merges yours in/);
  expect("sophos_fusion_update_case", /cannot return to it/);

  // mentions fire from prose and unresolved ones are reported
  expect("sophos_fusion_add_case_comment", /explanatory prose/);
  expect("sophos_fusion_add_case_comment", /mentions_unresolved/);

  // evidence: RNs, expansion, source ids, lag
  expect("sophos_fusion_add_case_evidence", /also attaches its linked asset and events/);
  expect("sophos_fusion_remove_case_evidence", /SOURCE IDs/);
  expect("sophos_fusion_remove_case_evidence", /silent no-op/);
  expect("sophos_fusion_add_case_evidence", /land category by category/);
  expect("sophos_fusion_update_case", /refused before any write/);
  expect("sophos_fusion_update_case", /verdict "" clears/);
  expect("sophos_fusion_search_detections", /0 to 1 float/);
});

test("the policy write tools explain assignment kinds, the endpoint group companion and the listing lag", async () => {
  const { tools } = await listAllTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  const expect = (name, pattern) => assert.match(byName.get(name).description, pattern, `${name}: ${pattern}`);
  for (const name of ["sophos_create_policy", "sophos_update_policy", "sophos_set_policy_assignments"]) {
    const tool = byName.get(name);
    for (const key of ["users", "user_groups", "endpoints", "endpoint_groups"]) {
      assert.equal(tool.inputSchema.properties[key]?.type, "array", `${name} takes ${key}`);
      assert.equal(tool.inputSchema.properties[key].items.format, "uuid", `${name} ${key} are plain IDs`);
    }
    expect(name, /kind\s+follows\s+which\s+keys/);
    expect(name, /endpoint_groups is always\s+sent with an endpoints key/);
    expect(name, /server-\*/);
    expect(name, /assignment_stored/);
    assert.doesNotMatch(tool.description, /[\u2013\u2014]/, `${name} description has no en or em dash`);
  }
  expect("sophos_update_policy", /REPLACE the policy's\s+whole\s+assignment/);
  expect("sophos_create_policy", /up to about 25\s+seconds/);
  expect("sophos_list_policies", /measured\s+1\.6 to 21\.8 s/);
  const clone = byName.get("sophos_clone_policy");
  for (const key of ["users", "user_groups", "endpoints", "endpoint_groups"]) {
    assert.equal(clone.inputSchema.properties[key]?.items?.format, "uuid", `clone takes ${key}`);
  }
  expect("sophos_clone_policy", /same path as\s+sophos_set_policy_assignments/);
  expect("sophos_create_policy", /defaults a policy created\s+through the API to\s+endpoint\.web-control\.web-profile\.enabled true/);
  expect("sophos_create_policy", /false \(legacy\s+settings\) otherwise/);
  expect("sophos_update_policy", /only sticks when\s+filter-by-web-profile\.enabled is true/);
  for (const name of ["sophos_create_policy", "sophos_set_policy_assignments"]) {
    expect(name, /server\s+endpoint or group on a computer policy/);
  }
  for (const name of [
    "sophos_clone_policy",
    "sophos_list_policies",
    "sophos_get_policy",
    "sophos_create_web_filtering_profile",
    "sophos_update_web_filtering_profile",
  ]) {
    assert.doesNotMatch(byName.get(name).description, /[\u2013\u2014]/, `${name} description has no en or em dash`);
  }
  const set = byName.get("sophos_set_policy_assignments");
  assert.deepEqual(set.inputSchema.properties.mode.enum, ["replace", "add", "remove"]);
  assert.ok(set.inputSchema.required.includes("mode"), "mode is required");
  assert.equal(set.annotations.destructiveHint, true, "replace and remove can drop assignments");
});

test("the AI Defense tools: names fit, reads are read-only, writes carry their guards and measured rules", async () => {
  const { tools } = await listAllTools();
  const byName = new Map(tools.map((t) => [t.name, t]));
  const expect = (name, pattern) => assert.match(byName.get(name).description, pattern, `${name}: ${pattern}`);
  const aiDefense = tools.filter((t) => t.name.startsWith("sophos_fusion_ai_defense_"));
  assert.equal(aiDefense.length, 26, "26 AI Defense tools");
  for (const tool of aiDefense) {
    assert.ok(tool.name.length <= 45, `${tool.name} is no longer than the longest existing tool name`);
    assert.match(tool.description, /Sophos AI Defense/, `${tool.name} names the product`);
    assert.doesNotMatch(tool.description, /Taegis/, `${tool.name} does not say Taegis`);
    assert.doesNotMatch(tool.title, /[–—]/, `${tool.name} title has no en or em dash`);
    assert.ok(tool.inputSchema.properties.tenant_id, `${tool.name} takes tenant_id`);
  }
  for (const name of AI_DEFENSE_READ_TOOLS) {
    assert.equal(byName.get(name).annotations.readOnlyHint, true, `${name} is read-only`);
    assert.equal(byName.get(name).annotations.destructiveHint, false, `${name} is not destructive`);
  }
  for (const name of AI_DEFENSE_WRITE_TOOLS) {
    assert.equal(byName.get(name).annotations.readOnlyHint, false, `${name} writes`);
  }
  for (const name of [
    "sophos_fusion_ai_defense_update_policy",
    "sophos_fusion_ai_defense_delete_policy",
    "sophos_fusion_ai_defense_disable_policy",
    "sophos_fusion_ai_defense_update_settings",
    "sophos_fusion_ai_defense_create_policy",
    "sophos_fusion_ai_defense_enable_policy",
    "sophos_fusion_ai_defense_move_policy",
    "sophos_fusion_ai_defense_reorder_policies",
  ]) {
    assert.equal(byName.get(name).annotations.destructiveHint, true, `${name} is marked destructive`);
  }
  assert.equal(byName.get("sophos_fusion_ai_defense_clone_policy").annotations.destructiveHint, false, "a clone starts disabled");

  const update = byName.get("sophos_fusion_ai_defense_update_policy");
  assert.ok(update.inputSchema.required.includes("version"), "update_policy requires version");
  assert.ok(update.inputSchema.required.includes("policy_id"));
  expect("sophos_fusion_ai_defense_update_policy", /rules replaces every rule/);
  expect("sophos_fusion_ai_defense_update_policy", /An empty map or null is ignored by the API, so tags can't be cleared/);
  for (const name of [
    "sophos_fusion_ai_defense_create_policy",
    "sophos_fusion_ai_defense_update_policy",
    "sophos_fusion_ai_defense_delete_policy",
    "sophos_fusion_ai_defense_enable_policy",
    "sophos_fusion_ai_defense_disable_policy",
    "sophos_fusion_ai_defense_move_policy",
    "sophos_fusion_ai_defense_reorder_policies",
    "sophos_fusion_ai_defense_clone_policy",
    "sophos_fusion_ai_defense_update_settings",
  ]) {
    expect(name, /no result .* the state is read back, and the result says status unclear/);
    expect(name, /a 5xx, a timeout or a dropped connection/);
  }
  expect("sophos_fusion_ai_defense_update_policy", /version conflict: policy has been modified/);
  expect("sophos_fusion_ai_defense_create_policy", /only the base policy may apply to everyone/);
  expect("sophos_fusion_ai_defense_create_policy", /At least one sensor must be enabled/);
  expect("sophos_fusion_ai_defense_create_policy", /Tag values must be strings/);
  expect("sophos_fusion_ai_defense_create_policy", /confirm_base_policy true/);
  expect("sophos_fusion_ai_defense_reorder_policies", /every reorderable policy/);
  expect("sophos_fusion_ai_defense_delete_policy", /Cannot be undone/);
  expect("sophos_fusion_ai_defense_disable_policy", /WARNING/);
  expect("sophos_fusion_ai_defense_preview_rule_target", /matches nothing \(matchedCount 0\) with no error/);
  expect("sophos_fusion_ai_defense_get_app_sanctioning", /scope agnostic/);
  expect("sophos_fusion_ai_defense_list_activities", /defaults to since 00:00 UTC today/);
  expect("sophos_fusion_ai_defense_list_activities", /additionalData is null on every row/);
  expect("sophos_fusion_ai_defense_list_app_inventory", /live API does not serve them/);
  expect("sophos_fusion_ai_defense_update_settings", /selections replaces the stored selections as a whole/);
  expect("sophos_fusion_ai_defense_update_settings", /confirm_base_policy true/);
  expect("sophos_fusion_ai_defense_update_settings", /no selections at all clears both/);
  assert.ok(
    byName.get("sophos_fusion_ai_defense_update_settings").inputSchema.required.includes("selections"),
    "update_settings requires selections, since omitting them clears them"
  );

  const create = byName.get("sophos_fusion_ai_defense_create_policy");
  assert.ok(create.inputSchema.required.includes("sensors"), "create_policy requires sensors");
  assert.deepEqual(create.inputSchema.properties.kind.enum, ["TENANT", "TENANT_BASE"]);
  for (const name of ["sophos_fusion_ai_defense_list_policies", "sophos_fusion_ai_defense_list_activities"]) {
    assert.equal(byName.get(name).inputSchema.properties.limit.maximum, 100, `${name} limit max 100`);
  }
  assert.equal(byName.get("sophos_fusion_ai_defense_list_activities").inputSchema.properties.last, undefined, "no backward paging");
  assert.equal(byName.get("sophos_fusion_ai_defense_get_policy").inputSchema.properties.policy_id.format, "uuid");
  const appSort = byName.get("sophos_fusion_ai_defense_list_app_inventory").inputSchema.properties.sort_by.enum;
  assert.ok(!appSort.includes("TRAINS_ON_USER_DATA"), "the sort the live API lacks is not offered");
});
