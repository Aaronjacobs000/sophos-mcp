#!/usr/bin/env node
/**
 * Check that a release tag matches every version the release publishes.
 *
 *   node scripts/check-release-version.mjs v0.16.4
 *
 * The tag comes from the first argument, or GITHUB_REF_NAME in Actions. It
 * must be vX.Y.Z, and X.Y.Z must equal the version in package.json,
 * package-lock.json, server.json (top level and its npm package entry) and
 * manifest.json. package.json mcpName must equal the server.json name, or
 * the MCP Registry refuses the publish. Exits 1 listing every mismatch.
 * .github/workflows/publish.yml runs it before anything is published.
 */

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (name) => JSON.parse(readFileSync(join(root, name), "utf8"));

const tag = process.argv[2] ?? process.env.GITHUB_REF_NAME;
if (!tag) {
  console.error("[check-release-version] Pass the tag, e.g. v0.16.4");
  process.exit(1);
}
const match = /^v(\d+\.\d+\.\d+)$/.exec(tag);
if (!match) {
  console.error(`[check-release-version] Tag "${tag}" is not vX.Y.Z`);
  process.exit(1);
}
const version = match[1];

const pkg = read("package.json");
const lock = read("package-lock.json");
const server = read("server.json");
const manifest = read("manifest.json");
const npmEntries = (server.packages ?? []).filter(
  (p) => p.registryType === "npm" && p.identifier === pkg.name,
);

const checks = [
  ["package.json version", pkg.version, version],
  ["package-lock.json version", lock.version, version],
  ['package-lock.json packages[""].version', lock.packages?.[""]?.version, version],
  ["server.json version", server.version, version],
  [`server.json npm entries for ${pkg.name}`, npmEntries.length, 1],
  [`server.json npm package ${pkg.name} version`, npmEntries[0]?.version, version],
  ["manifest.json version", manifest.version, version],
  ["package.json mcpName vs server.json name", pkg.mcpName, server.name],
];

const failures = checks.filter(([, actual, expected]) => actual !== expected);
for (const [label, actual, expected] of checks) {
  const ok = actual === expected ? "ok  " : "FAIL";
  console.log(`${ok} ${label}: ${JSON.stringify(actual)} (expected ${JSON.stringify(expected)})`);
}
if (failures.length > 0) {
  console.error(`[check-release-version] ${failures.length} mismatch(es) for tag ${tag}; nothing should be published`);
  process.exit(1);
}
console.log(`[check-release-version] ${tag} matches every published version`);
