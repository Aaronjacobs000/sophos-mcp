# Changelog

Notes for 0.13.1 and earlier are on the [GitHub releases page](https://github.com/Aaronjacobs000/sophos-mcp/releases).

## 0.16.6 (26/12/2026)

- The server instructions now say a question that needs a Data Lake search or detections query justifies starting one. The tools that start these have counted as writes since 0.16.5, and the instructions keep write tools for changes the user clearly asked for, so a model could hold back from a search it needed. The wording around it is a little shorter to stay within 150 words, and no tool has changed.

## 0.16.5 (25/12/2026)

- Eleven tools annotated `readOnlyHint: true` now say `false`, so a client that runs read-only tools without asking may ask before these. Ten of them start or create something. `sophos_run_detections_query`, `sophos_run_detection_groups_query`, `sophos_run_xdr_query`, `sophos_fusion_create_search`, `sophos_fusion_get_or_create_search` (when no search matches) and `sophos_fusion_endpoint_inventory` start query runs or searches in the tenant, and a Fusion search stays there for 30 days. `sophos_run_live_discover_query` runs a query on the tenant's devices, `sophos_export_firewall_config` starts an export job on the firewall, and `sophos_download_quarantine_attachment` and `sophos_download_post_delivery_attachment` start a download job. The eleventh, `sophos_get_ba_pricing`, is marked because it is a POST and it isn't clear that Sophos stores nothing. All 11 keep `destructiveHint: false`: they change and remove nothing that already exists.
- Five of the 11 also said `idempotentHint: true` and now say `false`: the two attachment downloads, `sophos_fusion_get_or_create_search` and `sophos_fusion_endpoint_inventory`, where a repeat call can start another job or search, and `sophos_get_ba_pricing`, for the reason above.
- No tool sends or returns anything different. Read-only mode already left these 11 out and keeps the same 186 tools; only the wording of its server instructions changes.
- `test/tool-annotations.test.mjs` fails when a tool that read-only mode leaves out for this reason is annotated read-only. Before, it let them through.

## 0.16.4 (13/12/2026)

- Releases now publish from GitHub Actions. Pushing a `vX.Y.Z` tag runs `.github/workflows/publish.yml`, which publishes to npm with trusted publishing (OIDC, no token, with provenance) and then to the MCP Registry with GitHub OIDC. Before publishing it checks that the tag matches every version field and is on main. Nothing about the tools has changed.

## 0.16.3 (13/12/2026)

- `sophos_list_tenants` returns each tenant's `show_as`, its "Name shown as" in Sophos Central (the Partner and Organization APIs' `showAs`), beside the company `name`. It is null when the tenant has none. The new optional `match_on` picks the name `name_filter` matches: `name` (the default), `show_as` or `either`. Left out, `name_filter` matches the company name as before, so a caller gets the same tenants, in the same order, with the same values, plus the new key. No other tool looks a tenant up by name (`tenant_id` is always an ID), so nothing else changes.
- The Search tools carry Sophos's search limits and fair use guide (10/12/2026). `sophos_fusion_create_search` gives the limits per search (31 days, 60 minutes, 5 TB scanned per query run) and per tenant (100 concurrent query shares, 1,500 `createSearch` requests an hour and 2,000 per 12 hours, 5 TB scanned an hour), and the fair use rules: no bulk copying, mirroring or continuous collection, including searches split by time, host or schema that rebuild a dataset, and no log archives or general log dashboards. `sophos_fusion_get_search` says one status read per 500 ms, and `sophos_fusion_get_search_results` gives the credential's 5,000 page requests an hour and 7,000 per 12 hours. Nothing the tools send has changed.
- The 10,000 row cap stays. The guide says 100,000 records per schema, but on 13/12/2026 a `filemod` search that matched 45,194 records still read a `total` of 10,000 and paged to exactly 10,000 rows, with nothing past that cursor, and a `forensicinfo` search (35,599 records) did the same. The descriptions give both numbers.
- The `.mcpb` manifest description says 377 tools across 26 namespaces. It still said 362 across 25.

## 0.16.2 (05/12/2026)

- `sophos_add_admin_role_assignment` is annotated `destructiveHint: true`. It was on the reviewed list of writes that only add, but Sophos replaces a tenant admin's existing role instead of adding a second one: the Common API reference says any existing assignment is overridden, and on 05/12/2026 a test admin given ReadOnly, then HelpDesk, then Admin held only the newest role after each call. The description says so, and that assigning the role the admin already holds is refused with a 400. Nothing the tool sends has changed.

## 0.16.1 (05/12/2026)

- `sophos_delete_admin` and `sophos_delete_admin_role_assignment` reported success whatever Sophos answered. They now report deleted only when Sophos answers `deleted: true`, and explain a 404 (admin or assignment not found) and, for the admin, the 409 Sophos gives for the last Super Admin.
- `sophos_delete_admin_role_assignment` says that removing an admin's last role deletes the admin as well (measured 05/12/2026; the directory user stays), reads the admin back, and reports `admin_still_exists`.
- `sophos_set_endpoint_maintenance_mode` describes what an online endpoint showed (05/12/2026): it applied the request in about 17 seconds, and nothing else Sophos reports changed (health, services, tamper protection, Adaptive Attack Protection, isolation), with no alert or event. It stays marked destructive, since what changes inside the agent is not reported.
- `scripts/fusion-smoke.mjs` runs the identity reads: providers, identities, one identity, risk history, findings, one finding (checking no masked password comes back), the risk trend, breaches and posture status. A tenant without ITDR passes with empty lists.

## 0.16.0 (05/12/2026)

- Twelve identity tools for the four identity security GraphQL APIs released 03/12/2026 (Identity, Identity Findings, Identity Posture and Dark Web Intelligence, all v1), on the same Fusion endpoint and credential. Nine reads: `sophos_fusion_list_identities` (MFA, admin, guest, compromised, VIP, risk score, with filters), `sophos_fusion_get_identity` (with the risk score explanation and VIP record), `sophos_fusion_list_identity_findings`, `sophos_fusion_get_identity_finding` (check, remediation, result and status history), `sophos_fusion_get_identity_risk_trend` (the tenant's score now and over time), `sophos_fusion_get_identity_risk_history` (one identity, up to 30 days), `sophos_fusion_list_identity_breaches`, `sophos_fusion_get_identity_posture_status` (report status per provider) and `sophos_fusion_list_identity_providers` (with health). Three writes, annotated destructive and left out of read-only mode: `sophos_fusion_set_identity_finding_status`, `sophos_fusion_set_identity_vip` and `sophos_fusion_remove_identity_vip`. Each reads the state first and after.
- No identity tool returns any part of a leaked password: the breaches list never requests the masked password field, and the masked password a credential leak finding carries in its result and history is removed.
- Built to the live API, not only the reference (05/12/2026): the reference's `IdentityProvider.license` field is not served; posture status needs a provider ID, so the tool reads each provider; risk history takes whole UTC days, 30 at most; a tenant with no identity findings gets "no score yet" from the trend tool instead of an error; setting a finding to the status it already has sends nothing, since Sophos refuses it; a VIP change on a tenant without ITDR says that it needs the ITDR service and nothing changed.
- New `sophos_set_endpoint_maintenance_mode` (Endpoint API, 02/12/2026): turns maintenance mode on, with an optional expiry, or off for one endpoint, and reads the state back. Sophos does not document what maintenance mode changes on the device, so it is annotated destructive. `sophos_list_endpoints` filters on maintenance mode support, requested state and reported state, and the list and get tools return `maintenance_mode` (they now ask for the full view, the only one that carries it).
- New `sophos_restore_endpoint` and `sophos_bulk_restore_endpoints` (Endpoint API, 02/12/2026): bring back deleted endpoints, one or up to 100, and read the list back to say which are back.
- `sophos_delete_endpoint` and `sophos_bulk_delete_endpoints` no longer say the record is permanently removed. Tested 05/12/2026: a deleted endpoint left the list, its group and its policy assignments, and a restore brought it back with the same ID, group, policy assignments and tamper protection password. Both name the restore tools. `sophos_delete_endpoint` reports deleted only when Sophos answers `deleted: true` and explains a 404; `sophos_bulk_delete_endpoints` drops duplicate IDs (the API refuses them) and lists any ID Sophos did not queue.
- `sophos_delete_user` reported "has been deleted" whatever Sophos answered. Sophos answers `deleted: false` for a user it can't find, which now reads as `not_found`. Its 409 for an Active Directory user or an admin now says what to do: delete AD users in AD, and remove an admin's role first. A user whose admin role was removed still got the 409 for at least 20 minutes in testing, so the message says a former admin may need deleting in the Sophos Central console.
- `sophos_list_endpoints` and `sophos_get_endpoint` returned `group: null` for every endpoint: they read `groupName` and `groupId`, which the API never sends. They now read the `group` object.
- `sophos_partner_gap_analysis` title and description no longer use an em dash.

## 0.15.1 (01/12/2026)

- Tool annotations: 45 writes that change, replace or remove what exists, or weaken protection, said `destructiveHint: false`, which the MCP spec keeps for tools that only add. They now say `true`, so a client that decides from annotations whether to ask first treats them as destructive. Among them: the TLS decryption and MDR threat feed settings, admin role updates (`permission_sets` replaces the list), exploit mitigation application updates, web control local sites (add and update), IPS and isolation exclusions, releasing an endpoint from isolation, releasing quarantined email and reattaching or stripping its attachments, trusting an S/MIME CA, every other `update_*` tool, tools that move existing endpoints or firewalls between groups (including creating a group with members), endpoint migrations, and creating, enabling, moving and reordering AI Defense policies. No tool sends anything different, and read-only mode keeps the same tools.
- `test/tool-annotations.test.mjs` fails when a tool named with a change verb, or one that sends PUT, PATCH or DELETE, is annotated read-only or non-destructive, and when a write left non-destructive is missing from its reviewed list.

## 0.15.0 (28/11/2026)

- The server sends `instructions` in its initialize result, for clients that support them (Claude Code reads them to decide when to search the tools). The short text says what the server covers, the credential it was started with (a partner or organization credential needs a `tenant_id`, with `sophos_list_tenants` to find one; a tenant credential does not), the tool prefixes (`sophos_fusion_`, `sophos_fusion_ai_defense_`, the other `sophos_` tools), and that reads come before writes, with writes for changes the user has asked for. In read-only mode the last part says so instead. `src/instructions.ts` holds the text; a test fails when a tool or prefix it names is not registered for that caller and mode, or when it passes 150 words.

## 0.14.0 (28/11/2026)

- New `sophos_bulk_change_endpoint_group` (Endpoint API bulk change group, 16/11/2026): moves endpoints into one group, or takes them out of their group with `group_id` null. It sends 500 IDs per request, in order, drops duplicates, and reports each endpoint's result as the bulk endpoint tools do (`requested`, `accepted`, `rejected`, `items`, `errors`). If a later batch fails, it stops and lists the IDs it could not confirm and the ones it did not send. Groups and endpoints synced from Active Directory are refused with a 409. A write, so read-only mode leaves it out.
- New `sophos_get_helm_values` (Endpoint API Helm chart values, 17/11/2026): downloads the tenant's `values.yaml` for installing Sophos Linux Sensor with Helm. It holds the tenant's Sophos Linux registry API key (`mcsToken`), so the description says it returns a secret. Needs a Sophos Linux Sensor entitlement. A read, so read-only mode keeps it (177 of 362 tools).
- `sophos_add_endpoints_to_group` reports what Sophos did. Before, it ignored the response and said every requested endpoint was added. It now returns `added` (id and hostname) from `addedEndpoints`, and `not_added` with a reason for each ID: `not_found` and `wrong_type` from `errors.endpointsNotFound` and `errors.endpointsOfWrongType`, or `not_in_response` for an ID in neither list (Sophos leaves out endpoints already in the group). `status` is `added`, `partially_added` or `none_added`, and `endpoints_added` is the real count.
- `sophos_add_endpoints_to_group` drops duplicate endpoint IDs before it sends them. The API requires unique IDs.

## 0.13.7 (26/11/2026)

- `F-#####` case short IDs (for example `F-08717`, first seen 26/11/2026) count as Fusion short IDs, like `CSE#####` and `E-#####`. They already resolved by short ID, but one that matched nothing came back with the Classic case ID hint; now it is a plain not-found.
- Fusion short IDs are matched by their real format: the region's first letter, a dash and five or more digits (`P-12345`, in any case), beside the older `CSE#####`. Sophos changed case IDs to this format in mid November 2026, and `E-#####` and `F-#####` were the first two letters seen. A one letter ID with fewer digits (`X-1234`) or a two letter one (`AP-23456789`) is still looked up first and gets the Classic hint when nothing matches. Tool descriptions and errors name `P-12345` as the example.
- The lockfile moves hono, `@hono/node-server` and node-forge past open advisories, so the `.mcpb` bundle ships the patched versions. `npm audit` on runtime dependencies is clean.

## 0.13.6 (22/11/2026)

- Read-only mode. `SOPHOS_READ_ONLY=true` registers only the 176 tools classified as reads and refuses any request that could write before it leaves the process: any method but GET and HEAD, except the token request, Fusion GraphQL queries, and four REST searches. Eleven tools annotated read-only are left out: ten create query runs, searches, or jobs, or run on devices, and one is a POST that might store something. `src/read-only.ts` lists both sets. Off by default, and with it off every request goes out as before.

## 0.13.5 (21/11/2026)

- The Fusion case tools accept the new `E-#####` short IDs (for example `E-01167`, first seen 18/11/2026) as well as `CSE#####`, in any case. Before, they were refused as Classic case IDs. Only digits, a dash and digits (`1-598868`) now count as a Classic ID; any other two part ID is looked up as a short ID first and gets the Classic hint only when nothing matches.

## 0.13.4 (21/11/2026)

- LICENSE names the copyright holder: `Copyright (c) 2026 Aaron Jacobs`.
- Listed in the official MCP Registry as `io.github.Aaronjacobs000/sophos-mcp`. `package.json` carries the matching `mcpName`, and `server.json` describes the npm package. No code changes.

## 0.13.3 (10/11/2026)

- `sophos_fusion_list_cases` with `open_only` no longer lists closed cases whose `closedAt` is null. Cases closed in early 2026 never got a `closedAt`, so they came back as open (13 on one tenant). `open_only` now also leaves out the Closed status of both status sets Fusion has used, plus any closed status in the tenant's cached reference data. No extra call is made.
- `scripts/fusion-smoke.mjs` expects the new `open_only` predicate.

## 0.13.2 (09/11/2026)

- AI Defense policy writes (create, update, delete, enable, disable, move, reorder, clone) that get a 5xx, time out or lose their connection are now read back, the same way as a write Sophos answers with no result. The result says `status: "unclear"` with `took_effect`. Before, they returned "may already have taken effect" with no read-back.
- `sophos_fusion_ai_defense_update_settings` reads the settings back when Sophos gives no result or the call fails that way. Before, an empty result was an error with no read-back. The settings must show the status and selections sent, and a base policy must exist when one was sent.
- The Fusion client throws `FusionMutationUnconfirmedError` for a mutation that gets a 5xx, a timeout or a dropped connection. The message is unchanged, so other tools report the same text.
- `scripts/fusion-smoke.mjs --write-ai-defense` updates the tags with a different key from the one the policy was created with, so the check can tell a replace from a merge.
