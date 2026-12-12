/**
 * sophos_list_tenants and the tenant's "Name shown as" (showAs), 0.16.3.
 *
 * The Partner and Organization tenant lists return showAs beside name. The
 * tool returns it as show_as, and match_on lets name_filter match it. With
 * match_on left out, a caller gets what 0.16.2 gave: the same tenants, in the
 * same order, with the same values, matched on name only. The one addition is
 * the show_as key. No network: fetch is stubbed.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { TenantResolver } from "../dist/client/tenant-resolver.js";
import { registerTenantTools, namesToMatch } from "../dist/tools/tenants.js";

const PARTNER = "00000000-0000-4000-8000-0000000000ff";
const uuid = (i) => `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
const record = (i, name, showAs) => ({
  id: uuid(i),
  ...(showAs === undefined ? {} : { showAs }),
  name,
  dataGeography: "AU",
  dataRegion: "au01",
  billingType: "term",
  apiHost: "https://api-au01.central.sophos.com",
  status: "active",
});

// Two pages, so the order across pages is checked too.
const PAGES = [
  [
    record(1, "Acme Holdings Pty Ltd", "Acme"),
    record(2, "Northwind Traders", "NW - Acme reseller"),
    record(3, "Contoso Ltd", undefined),
  ],
  [
    record(4, "Globex Corporation", ""),
    record(5, "Initech", "Initech"),
    record(6, "Acme Labs", "Labs (Acme)"),
  ],
];
const ALL = PAGES.flat();

/** What 0.16.2 returned for a tenant: these keys, these values. */
const before = (r) => ({
  id: r.id,
  name: r.name,
  data_region: r.dataRegion,
  data_geography: r.dataGeography,
  api_host: r.apiHost,
});

async function harness() {
  const realFetch = globalThis.fetch;
  const realError = console.error;
  console.error = () => {};
  globalThis.fetch = async (url) => {
    const u = new URL(String(url));
    if (u.pathname === "/whoami/v1") {
      return Response.json({ id: PARTNER, idType: "partner", apiHosts: { global: "https://api.central.sophos.com" } });
    }
    if (u.pathname === "/partner/v1/tenants") {
      const page = Number(u.searchParams.get("page"));
      return Response.json({ pages: { current: page, size: 3, total: PAGES.length, maxSize: 100 }, items: PAGES[page - 1] });
    }
    throw new Error(`unexpected request ${u}`);
  };
  const resolver = new TenantResolver({ getToken: async () => "fake-token" });
  await resolver.init();
  const server = new McpServer({ name: "test", version: "0.0.0" });
  registerTenantTools(server, resolver);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const mcp = new Client({ name: "test-client", version: "0.0.0" });
  await mcp.connect(clientTransport);
  return {
    async call(args) {
      const result = await mcp.callTool({ name: "sophos_list_tenants", arguments: args });
      assert.ok(!result.isError, result.content[0].text);
      return JSON.parse(result.content[0].text);
    },
    async list() {
      return (await mcp.listTools()).tools.find((t) => t.name === "sophos_list_tenants");
    },
    async close() {
      await mcp.close();
      await server.close();
      globalThis.fetch = realFetch;
      console.error = realError;
    },
  };
}

const withoutShowAs = (rows) => rows.map(({ show_as, ...rest }) => rest);

test("with match_on left out, the list is 0.16.2's plus a show_as key", async () => {
  const h = await harness();
  try {
    // [arguments, the tenants 0.16.2 returned, its total]
    const cases = [
      [{}, ALL, 6],
      [{ name_filter: "acme" }, ALL.filter((r) => r.name.toLowerCase().includes("acme")), 2],
      [{ name_filter: "ACME", offset: 1, limit: 1 }, [ALL[5]], 2],
      [{ name_filter: "reseller" }, [], 0],
      [{ offset: 2, limit: 3 }, ALL.slice(2, 5), 6],
      [{ name_filter: "" }, ALL, 6],
    ];
    for (const [args, expected, total] of cases) {
      const out = await h.call(args);
      assert.equal(out.total, total, JSON.stringify(args));
      assert.deepEqual(withoutShowAs(out.tenants), expected.map(before), JSON.stringify(args));
      for (const t of out.tenants) {
        assert.deepEqual(Object.keys(t), ["id", "name", "show_as", "data_region", "data_geography", "api_host"]);
      }
    }
    // "reseller" is only in a show_as, so the default does not match it
    assert.equal((await h.call({ name_filter: "reseller" })).total, 0);
    // Acme Holdings and Acme Labs by name; Northwind's show_as does not count
    assert.equal((await h.call({ name_filter: "acme" })).total, 2);
    assert.deepEqual(await h.call({ name_filter: "acme" }), await h.call({ name_filter: "acme", match_on: "name" }));
  } finally {
    await h.close();
  }
});

test("show_as is the tenant's showAs, null when Sophos sends none or an empty one", async () => {
  const h = await harness();
  try {
    const out = await h.call({});
    assert.deepEqual(
      out.tenants.map((t) => t.show_as),
      ["Acme", "NW - Acme reseller", null, null, "Initech", "Labs (Acme)"]
    );
  } finally {
    await h.close();
  }
});

test("match_on show_as matches the Name shown as only; either matches both, in list order", async () => {
  const h = await harness();
  try {
    const showAs = await h.call({ name_filter: "acme", match_on: "show_as" });
    assert.deepEqual(showAs.tenants.map((t) => t.id), [uuid(1), uuid(2), uuid(6)]);
    assert.equal(showAs.total, 3);

    const reseller = await h.call({ name_filter: "RESELLER", match_on: "show_as" });
    assert.deepEqual(reseller.tenants.map((t) => t.name), ["Northwind Traders"]);

    // Contoso and Globex have no show_as, so show_as matching never finds them
    assert.equal((await h.call({ name_filter: "contoso", match_on: "show_as" })).total, 0);
    assert.equal((await h.call({ name_filter: "contoso", match_on: "either" })).total, 1);

    const either = await h.call({ name_filter: "acme", match_on: "either" });
    assert.deepEqual(either.tenants.map((t) => t.id), [uuid(1), uuid(2), uuid(6)]);
    const eitherHoldings = await h.call({ name_filter: "holdings", match_on: "either" });
    assert.deepEqual(eitherHoldings.tenants.map((t) => t.id), [uuid(1)]);

    const paged = await h.call({ name_filter: "acme", match_on: "show_as", offset: 1, limit: 1 });
    assert.equal(paged.total, 3);
    assert.deepEqual(paged.tenants.map((t) => t.id), [uuid(2)]);

    // match_on without name_filter filters nothing
    assert.equal((await h.call({ match_on: "show_as" })).total, ALL.length);
  } finally {
    await h.close();
  }
});

test("match_on takes name, show_as or either, and the description names it", async () => {
  const h = await harness();
  try {
    const tool = await h.list();
    assert.deepEqual(tool.inputSchema.properties.match_on.enum, ["name", "show_as", "either"]);
    assert.ok(!(tool.inputSchema.required ?? []).includes("match_on"));
    assert.match(tool.description, /Name shown as/);
    assert.match(tool.description, /match_on/);
  } finally {
    await h.close();
  }
});

test("namesToMatch: the names each match_on tries", () => {
  assert.deepEqual(namesToMatch({ name: "A", showAs: "B" }, "name"), ["A"]);
  assert.deepEqual(namesToMatch({ name: "A", showAs: "B" }, "show_as"), ["B"]);
  assert.deepEqual(namesToMatch({ name: "A", showAs: "B" }, "either"), ["A", "B"]);
  assert.deepEqual(namesToMatch({ name: "A", showAs: null }, "show_as"), []);
  assert.deepEqual(namesToMatch({ name: "A", showAs: null }, "either"), ["A"]);
  assert.deepEqual(namesToMatch({ name: "A" }, "either"), ["A"], "a stub with no showAs at all");
});
