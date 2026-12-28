<div align="center">
  <h1>@cyanheads/cisa-cybersecurity-mcp-server</h1>
  <p><b>CISA Known Exploited Vulnerabilities with BOD 26-04 deadlines, SSVC prioritization, and the full ICS advisory corpus (CSAF) via MCP. Keyless. STDIO or Streamable HTTP.</b>
  <div>7 Tools • 2 Data Resources • 1 Skill</div>
  </p>
</div>

<div align="center">

[![Version](https://img.shields.io/badge/Version-0.7.0-blue.svg?style=flat-square)](./CHANGELOG.md) [![License](https://img.shields.io/badge/License-Apache%202.0-orange.svg?style=flat-square)](./LICENSE) [![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/users/cyanheads/packages/container/package/cisa-cybersecurity-mcp-server) [![MCP SDK](https://img.shields.io/badge/MCP%20SDK-^2.6.0-green.svg?style=flat-square)](https://modelcontextprotocol.io/) [![npm](https://img.shields.io/npm/v/@cyanheads/cisa-cybersecurity-mcp-server?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@cyanheads/cisa-cybersecurity-mcp-server) [![TypeScript](https://img.shields.io/badge/TypeScript-^7.1.2-3178C6.svg?style=flat-square)](https://www.typescriptlang.org/) [![Bun](https://img.shields.io/badge/Bun-v1.5.0-blueviolet.svg?style=flat-square)](https://bun.sh/)

</div>

<div align="center">

[![Install in Claude Desktop](https://img.shields.io/badge/Install_in-Claude_Desktop-D97757?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/cyanheads/cisa-cybersecurity-mcp-server/releases/latest/download/cisa-cybersecurity-mcp-server.mcpb) [![Install in Codex](https://img.shields.io/badge/Install_in-Codex-000000?style=for-the-badge&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyByb2xlPSJpbWciIHZpZXdCb3g9IjAgMCAyNCAyNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48dGl0bGU%2BT3BlbkFJPC90aXRsZT48cGF0aCBmaWxsPSJ3aGl0ZSIgZD0iTTIyLjI4MTkgOS44MjExYTUuOTg0NyA1Ljk4NDcgMCAwIDAtLjUxNTctNC45MTA4IDYuMDQ2MiA2LjA0NjIgMCAwIDAtNi41MDk4LTIuOUE2LjA2NTEgNi4wNjUxIDAgMCAwIDQuOTgwNyA0LjE4MThhNS45ODQ3IDUuOTg0NyAwIDAgMC0zLjk5NzcgMi45IDYuMDQ2MiA2LjA0NjIgMCAwIDAgLjc0MjcgNy4wOTY2IDUuOTggNS45OCAwIDAgMCAuNTExIDQuOTEwNyA2LjA1MSA2LjA1MSAwIDAgMCA2LjUxNDYgMi45MDAxQTUuOTg0NyA1Ljk4NDcgMCAwIDAgMTMuMjU5OSAyNGE2LjA1NTcgNi4wNTU3IDAgMCAwIDUuNzcxOC00LjIwNTggNS45ODk0IDUuOTg5NCAwIDAgMCAzLjk5NzctMi45MDAxIDYuMDU1NyA2LjA1NTcgMCAwIDAtLjc0NzUtNy4wNzI5em0tOS4wMjIgMTIuNjA4MWE0LjQ3NTUgNC40NzU1IDAgMCAxLTIuODc2NC0xLjA0MDhsLjE0MTktLjA4MDQgNC43NzgzLTIuNzU4MmEuNzk0OC43OTQ4IDAgMCAwIC4zOTI3LS42ODEzdi02LjczNjlsMi4wMiAxLjE2ODZhLjA3MS4wNzEgMCAwIDEgLjAzOC4wNTJ2NS41ODI2YTQuNTA0IDQuNTA0IDAgMCAxLTQuNDk0NSA0LjQ5NDR6bS05LjY2MDctNC4xMjU0YTQuNDcwOCA0LjQ3MDggMCAwIDEtLjUzNDYtMy4wMTM3bC4xNDIuMDg1MiA0Ljc4MyAyLjc1ODJhLjc3MTIuNzcxMiAwIDAgMCAuNzgwNiAwbDUuODQyOC0zLjM2ODV2Mi4zMzI0YS4wODA0LjA4MDQgMCAwIDEtLjAzMzIuMDYxNUw5Ljc0IDE5Ljk1MDJhNC40OTkyIDQuNDk5MiAwIDAgMS02LjE0MDgtMS42NDY0ek0yLjM0MDggNy44OTU2YTQuNDg1IDQuNDg1IDAgMCAxIDIuMzY1NS0xLjk3MjhWMTEuNmEuNzY2NC43NjY0IDAgMCAwIC4zODc5LjY3NjVsNS44MTQ0IDMuMzU0My0yLjAyMDEgMS4xNjg1YS4wNzU3LjA3NTcgMCAwIDEtLjA3MSAwbC00LjgzMDMtMi43ODY1QTQuNTA0IDQuNTA0IDAgMCAxIDIuMzQwOCA3Ljg3MnptMTYuNTk2MyAzLjg1NThMMTMuMTAzOCA4LjM2NCAxNS4xMTkyIDcuMmEuMDc1Ny4wNzU3IDAgMCAxIC4wNzEgMGw0LjgzMDMgMi43OTEzYTQuNDk0NCA0LjQ5NDQgMCAwIDEtLjY3NjUgOC4xMDQydi01LjY3NzJhLjc5Ljc5IDAgMCAwLS40MDctLjY2N3ptMi4wMTA3LTMuMDIzMWwtLjE0Mi0uMDg1Mi00Ljc3MzUtMi43ODE4YS43NzU5Ljc3NTkgMCAwIDAtLjc4NTQgMEw5LjQwOSA5LjIyOTdWNi44OTc0YS4wNjYyLjA2NjIgMCAwIDEgLjAyODQtLjA2MTVsNC44MzAzLTIuNzg2NmE0LjQ5OTIgNC40OTkyIDAgMCAxIDYuNjgwMiA0LjY2ek04LjMwNjUgMTIuODYzbC0yLjAyLTEuMTYzOGEuMDgwNC4wODA0IDAgMCAxLS4wMzgtLjA1NjdWNi4wNzQyYTQuNDk5MiA0LjQ5OTIgMCAwIDEgNy4zNzU3LTMuNDUzN2wtLjE0Mi4wODA1TDguNzA0IDUuNDU5YS43OTQ4Ljc5NDggMCAwIDAtLjM5MjcuNjgxM3ptMS4wOTc2LTIuMzY1NGwyLjYwMi0xLjQ5OTggMi42MDY5IDEuNDk5OHYyLjk5OTRsLTIuNTk3NCAxLjQ5OTctMi42MDY3LTEuNDk5N1oiLz48L3N2Zz4%3D)](https://developers.openai.com/codex/mcp) [![Install in GitHub Copilot](https://img.shields.io/badge/Install_in-GitHub_Copilot-000000?style=for-the-badge&logo=githubcopilot&logoColor=white)](https://vscode.dev/redirect?url=vscode:mcp/install?%7B%22name%22%3A%22cisa-cybersecurity-mcp-server%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22%40cyanheads%2Fcisa-cybersecurity-mcp-server%22%5D%7D)

[![Framework](https://img.shields.io/badge/Built%20on-@cyanheads/mcp--ts--core-67E8F9?style=flat-square)](https://www.npmjs.com/package/@cyanheads/mcp-ts-core)

</div>

<div align="center">

**Public Hosted Server:** [https://cisa-cybersecurity.caseyjhand.com/mcp](https://cisa-cybersecurity.caseyjhand.com/mcp)

</div>

---

## Overview

CISA's vulnerability data in one place: the Known Exploited Vulnerabilities catalog with its remediation deadlines, per-CVE SSVC decision points, ICS advisories back to 2010, and CISA's latest alerts. Check a scan's worth of CVEs against KEV in one call, find what's overdue for a vendor, and work out BOD 26-04 timelines. No API key required.

### Tools

| Tool | Description |
|:---|:---|
| `cisa_list_reference` | Decode the input vocabulary (BOD 26-04 timelines, KEV fields, SSVC values, sectors, ID formats, severity bands) and report what data the server holds |
| `cisa_check_cve_status` | Check up to 200 CVE IDs against KEV in one call: deadlines, overdue status, ransomware and forensic-triage flags, cited directive, post-addition revisions, and removed entries |
| `cisa_search_kev` | Search KEV by vendor, product, CWE, date added, revision/removal dates, due date, overdue status, ransomware linkage, forensic-triage tier, or directive |
| `cisa_get_ssvc` | Fetch CISA's published SSVC decision points (or rejected CVE status) per CVE and compute the BOD 26-04 timeline for a stated asset exposure |
| `cisa_search_ics_advisories` | Search ICS advisories by vendor, product, CVE, CWE, KEV membership, CVSS, severity, sector, series, dates, or free text |
| `cisa_get_advisory` | Read an ICS advisory, triage CVEs in summary mode, find a model number, or check status and remediations for selected products and CVEs |
| `cisa_get_alerts` | List recent items across six CISA feeds with cited CVEs, or read one item in full by `guid` |

### Resources

| Resource | Description |
|:---|:---|
| `cisa://kev/{cveId}` | One KEV catalog entry by CVE ID, with post-addition revisions and removals since 2025-01-27 |
| `cisa://advisory/{advisoryId}` | One ICS advisory, flattened from CSAF 2.0, with index freshness and KEV membership |

Both data resources are fully covered by the tools above. The [CISA cybersecurity guide](./skills/cisa-cybersecurity-guide/SKILL.md) covers evidence gates, CVE-to-product investigation, and incomplete coverage. It ships with plugin, npm, Docker, and MCPB installs and is served at `skill://cisa-cybersecurity-guide/SKILL.md` through MCP skill discovery.

## Capability reference

Use canonical IDs with clients that validate input patterns locally. The server also accepts spaces or underscores between ID parts, such as `CVE 2021 44228`, `CWE_79` and `ICSMA_26_253_02`. In resource URIs, encode spaces as `%20`. A year prefix can include a trailing separator, as in `CVE-2026-`.

Vendor and product filters match literal text regardless of case, accents, typographic dashes, curly quotes and space variants. For example, `Drager` matches `Dräger`. Results preserve the original labels. On every read-only tool, blank optional inputs (`""`) read as unset without changing the advertised schema, `cursor: ""` restarts paging, and common cross-tool parameter aliases (such as `vendor` / `vendorProject`, `product` / `productQuery`, and `cve` / `cveId` / `cves` / `cveIds`) map to each tool's canonical name.

### `cisa_list_reference` <sub>tool</sub>

- One required `topic`: `directives`, `kev_fields`, `ssvc_values`, `sectors`, `advisory_id_formats`, `severity_bands`, or `sources`; reads in-process state only, so it answers while other tools are failing
- `directives` adds `timelineTable` (all 16 rows of BOD 26-04 Table 1, with `remediationTimelineDays` and `forensicTriageRequired`), `definitions`, and `supersedes`; `kev_fields` documents `revisions`, `removedOn`, and `lastDueDate`; `ssvc_values` documents `cveState` (`PUBLISHED` / `REJECTED`); `sources` reports the KEV `catalogVersion` and `kevHistory` window, the advisory index's `ready` / `documentCount` / `syncStatus`, the SSVC cache TTL, and all six feed ceilings (`feeds.available`) plus cached feed windows

---

### `cisa_check_cve_status` <sub>tool</sub>

- Processes up to 200 `cveIds` per call from the cached KEV snapshot with no upstream request; inputs up to 1,000 IDs return normalized `unprocessedIds` for a follow-up call. A CVE outside KEV comes back `inKev: false`, not as an error; entries removed from KEV since 2025-01-27 return `inKev: false` with `removedOn` and `lastDueDate` (plus prior `revisions` under `full`)
- Per CVE: `dateAdded`, `dueDate`, `daysUntilDue`, `overdue`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, `cwes[]`, every URL in the entry's notes as `references[]` typed by `kind`, a three-state `directive` (`BOD 26-04`, `BOD 22-01`, or `null`), and `revisions[]` (post-addition changes to `dueDate`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, and `catalogMembership` tracked since 2025-01-27); the response echoes `catalog`, `kevFreshness`, `kevHistory`, and `asOf`
- `detail: "summary"` trims each in-KEV record to the eleven triage fields (dates, deadline status, directive, vendor and product labels, ransomware and forensic-triage flags) and drops descriptive prose, CWEs, references, and revisions (removed entries keep `removedOn` and `lastDueDate` without `revisions`), keeping a full 200-CVE batch compact; `full` is the default

---

### `cisa_search_kev` <sub>tool</sub>

- Filters AND together: `vendorProject` and `product` (CISA's own labels, not CPE names), `nameContains`, `cwe`, `cveIdPrefix`, `dateAddedFrom` / `dateAddedTo`, `changedFrom` / `changedTo` (post-addition revisions and removals tracked since 2025-01-27 via `cisagov/kev-data`), `dueBefore` / `dueAfter`, `overdue`, `ransomware`, `forensicTriage`, `directive` (`BOD 26-04` / `BOD 22-01` / `none`); up to 100 per page (default 25) with an opaque `cursor`; sorts by `dateAdded` (default) or `dueDate`
- Setting `changedFrom` or `changedTo` matches revised current entries (filtering each result's `revisions` to that window under `detail: "full"`) and returns `removed[]` (`cveId`, `removedOn`, `lastDueDate`) filtered by date only, outside `results` pagination; `dateAddedFrom` filters additions only and points to `changedFrom`/`changedTo` for revisions and removals
- `vendorProject` and `product` require at least two characters after trimming surrounding whitespace. Keep `nameContains` within 512 UTF-16 code units to avoid `search_text_too_long`.
- Reports `totalCount`, `appliedFilters`, `kevFreshness`, and `kevHistory`. A zero-hit result explains which filters exclude entries and what dropping one would restore. When a vendor or product spelling matches nothing, the notice suggests up to 10 catalog labels sharing a word with it, gives their entry counts, and notes any overflow. `nameContains` searches a-z and 0-9 after folding case and accents (naming any dropped characters), restricts tokens of 3 or fewer characters to word or CamelCase boundaries (preserving `RCE`, `iOS`, `DoS`, `APIs`, `VMware`, `IPv4`, `SMBv3`), and matches singular/plural pairs for ASCII words of three or more letters as whole words
- `detail: "summary"` returns the eleven triage fields used by `cisa_check_cve_status`; `full` remains the default. Each call chooses its own detail, including cursor continuations. Non-final pages point to the cursor and suggest a larger limit only below the 100-row maximum
- Keep the same filters and sort when continuing with a cursor. Each request chooses its page size. An `invalid_cursor` error gives instructions to restart or resume the original query.
- Other typed errors include `catalog_unavailable` (retryable), `invalid_date_range`, and `empty_search_text`.

---

### `cisa_get_ssvc` <sub>tool</sub>

- Processes up to 50 `cveIds` per call through the Vulnrichment cache, fetching uncached records; inputs up to 1,000 IDs return normalized `unprocessedIds` for a follow-up call. `assetExposure`: `publicly_exposed`, `not_publicly_exposed`, or `unknown` (default, returns both arms)
- Per CVE: `found`, `exploitation`, `automatable`, `technicalImpact`, `cvss` and `cwes` where CISA published them, `cveState` (`PUBLISHED` / `REJECTED`) and `rejectedReason` when a Vulnrichment record is rejected, and `bod2604.timelines[]` (`tableRow`, `remediationTimelineDays`, `forensicTriageRequired`); a KEV entry adds `kevAssigned`. `assignmentAgrees` compares the day count and forensic-triage requirement when both timelines are comparable, exposure is stated, and the KEV entry cites BOD 26-04
- Recognized SSVC values are normalized without regard to case. Unsupported Automatable or Technical Impact values retain the published evidence with guidance, omitting only the computed timeline and agreement. `echo.requested` counts every submitted ID, while result totals count only processed IDs
- Each result carries `outcome`: `ssvc`, `not_found`, `no_cisa_container`, `no_ssvc_metric`, or `fetch_failed`. `foundCount`, `notFoundCount`, and `failedCount` separate published SSVC, confirmed misses, and unavailable lookups; rejected CVEs without SSVC receive rejection-specific guidance instead of incomplete-coverage wording, and batch notices distinguish rejected CVEs from unenriched ones. `enrichment_source_unavailable` (retryable) fires when every processed lookup fails
- If the KEV catalog cannot load, `catalog_unavailable` is retryable. Check `cisa_list_reference` with `topic: "sources"` for catalog status.

---

### `cisa_search_ics_advisories` <sub>tool</sub>

- Full-text `q` searches titles, vendor, product and product family names, and originating vendor advisory summaries. It also finds components named in advisory summaries, vulnerability summary and description notes, and CWE names. ASCII words of three or more letters match both singular and plural forms. A CVE, CWE, or CISA advisory ID in the query gets guidance for an exact lookup.
- Filter by `vendor`, `product` (including product families, at least two characters after trimming), `cve`, `cves`, `cwe`, `inKev`, `cvssMin` / `cvssMax`, `severity`, `sector`, `series` (`ICSA` / `ICSMA`), `publisher` (`coordinator` / `other`), `publishedFrom` / `publishedTo` (CISA release date derived from the advisory ID), or `revisedFrom` / `revisedTo` (CSAF `tracking.current_release_date`). Sort by `revised` (default), `published`, `maxCvss`, or `relevance` (requires `q`). Request up to 50 rows per page (default 20). Continue with the same filters and sort.
- Supply up to 1,000 IDs in `cves` to match any of them. If `cve` is also set, both inputs contribute. Each row's `matchedCves` includes every requested ID that advisory covers, even beyond its 20-CVE preview. With complete coverage, `unmatchedCves` lists requested IDs absent from the entire index across all pages and filters. A partial index supplies positive matches and explains the coverage gap.
- Republished advisories include `vendorAdvisories` when the source document identifies originating vendor references. A notice flags incomplete coverage of vendor advisory text while an older index re-ingests
- Results carry `advisoryId`, up to 20 `cves` with `cveCount`, up to 20 numeric-sorted `cwes` (pinning an active `cwe` filter into slot 20 if past position 20) with `cweCount`, `kevCves`, `maxCvss` with `severityDerived`, `sectors`, `published` (CISA ID release date, `YYYY-MM-DD`), `initialReleaseDate` (CSAF `tracking.initial_release_date`, ISO 8601), `revised` (CSAF `tracking.current_release_date`; `published` can exceed `revised` on some upstream documents such as `ICSA-25-182-02`), `url`, `csafUrl`, and `attribution`, plus `totalCount` and `appliedFilters`. On older indexes predating CWE indexing, `cwes` and `cweCount` are omitted with a notice. A zero-hit result explains the filters against indexed rows and flags incomplete coverage; zero-hit vendor or product filters suggest up to 10 labels with thousands-grouped advisory counts and overflow guidance. If the KEV snapshot hasn't loaded, the notice explains why `kevCves` is absent. Non-final pages point to the cursor and suggest a larger limit only below the 50-row maximum.
- Typed errors include `mirror_not_ready`, `mirror_busy`, and `catalog_unavailable` (retryable), `mirror_unavailable`, `invalid_cursor`, `invalid_cvss_range`, `invalid_date_range`, `relevance_sort_without_query`, and `empty_search_text`. Keep `q`, `vendor` and `product` within 512 UTF-16 code units each to avoid `search_text_too_long`.

---

### `cisa_get_advisory` <sub>tool</sub>

- Pass `advisoryId` with its revision suffix if applicable. A read without selectors returns `kind: "full"` or, above 24,000 serialized UTF-16 code units, `kind: "outline"` with section sizes and CVE IDs. Both include the advisory header (`published`, `initialReleaseDate`, `revised`, source links, attribution, and best-effort `kevCves` when the KEV snapshot is loaded) and, when available, other indexed IDs with the same base in `siblingIds`. Every hit and miss returns `indexCheckpoint` and `indexLastSyncedAt` from the same SQLite snapshot.
- Request any combination of `advisory`, `summary`, `notes`, `products`, `vulnerabilities`, `revisionHistory`, `references` and `acknowledgments` in `sections`. Use `cves` to select vulnerability entries, `vulnerabilityDetail: "summary"` for a compact per-CVE triage view (`cve`, `cweId`, `title`, `maxScore`, `maxSeverity`, optional `severityDerived`, `inKev`, and `remediationCategories`, bypassing outline overflow), and `productIds` for exact, case-sensitive definitions. Omitted or empty `sections` selects the sections these filters need. An explicit list must include them.
- `productQuery` matches a literal substring of product names, families, full definition names or string values inside `identificationHelper`. Matching ignores case and requires two characters after trimming. With `productIds`, only definitions matching both are returned. `shownProducts` counts matches and `productCount` counts all definitions. Relationship components require separate lookups.
- To get a model's fixes, try `{"advisoryId":"ICSA-22-167-14","productQuery":"6ES7511-1AK01-0AB0","cves":["CVE-2022-0778"]}`. This selects `CSAFPID-0393` and its vendor fix.
- When a product filter accompanies `vulnerabilities`, `productScoped: true` means status, scores, remediations, flags and threats cover only matching product IDs (and under `vulnerabilityDetail: "summary"`, evidence is scoped before summarizing). CVE entries remain even if nothing matches. Omit both product filters to see all evidence, including entries with no resolved product. Remediations, flags and threats retain the original `groupIds`.
- Vulnerability entries include their own `references` separately from the advisory's document-level references. `cvssV4Vector` is present when FIRST calculator links for that vulnerability identify one unambiguous CVSS v4 vector
- Request `sections: ["notes"]` for document-wide vendor workarounds and recommendations. Per-CVE remediations remain under `vulnerabilities`.
- An ID not in the index returns `found: false` with `guidance`, `indexCheckpoint`, and `indexLastSyncedAt`; the guidance names indexed revisions with the same base ID and notes when the advisory may be newer than the index. It never substitutes a different advisory
- Typed errors include `mirror_not_ready` and `mirror_busy` (retryable), `mirror_unavailable`, `unknown_section`, `unknown_cve`, `cves_need_vulnerabilities_section`, `vulnerability_detail_needs_vulnerabilities_section`, `unknown_product_id`, `product_ids_need_products_section`, `product_query_needs_products_section` and `no_matching_product`.

---

### `cisa_get_alerts` <sub>tool</sub>

- `feed` selects `advisories` (default), `alerts`, `ics`, or `ics_medical` (30-item rolling window), or `cybersecurity_advisories` or `analysis_reports` (10-item rolling window). The default page holds up to 10 items; pass `limit: 30` for a full 30-item window. `since` (`YYYY-MM-DD`) filters within the available window (whose coverage dates appear in `window.oldest` and `window.newest`, with a notice when `since` predates `window.oldest`). `hasMore` and an opaque `cursor` continue after the last returned item within the same feed; an unavailable anchor returns an empty page with restart guidance.
- Pass `guid` (the upstream node path, e.g. `/node/25648`) to fetch one matching item from the feed window in forced `detail: "full"`, ignoring `limit`; combining `guid` with `cursor` or `since` fails with `conflicting_filters`.
- Each item's `cves` lists the distinct CVE IDs cited in its title and complete HTML-stripped description, in first-mention order. Both detail modes return the same list, including `[]` when neither field cites a CVE. Check KEV membership separately.
- Items carry `title`, `link`, `pubDate`, and `summary`, with effective `detail` echoed at top level. Default `detail: "summary"` strips HTML and caps descriptions at 1,200 characters (`summaryTruncated`). Under `detail: "full"` (or `guid`), items without an `advisoryId` return complete Markdown converted from the upstream HTML (preserving links, `#fragment` anchors resolved against `item.link`, lists, GFM tables, and code, and unwrapping legacy single-cell layout tables); capped items with an `advisoryId` include guidance to call `cisa_get_advisory`.
- Every response carries `fetchedAt` and `stale`; if a refresh fails or returns a truncated RSS body lacking closing `</rss>`, the last cached window is returned as stale with retry guidance, and a stale empty result doesn't prove nothing was published. With no cached window, `feed_unavailable` (retryable)

---

### `cisa://kev/{cveId}` <sub>resource</sub>

- One KEV record as `application/json`, with post-addition revisions, `kevFreshness`, and `kevHistory`. Removed entries since 2025-01-27 return `inKev: false` with `removedOn`, `lastDueDate`, and prior revisions; a never-listed CVE returns `kev_entry_not_found` with guidance for batch membership or SSVC lookup. A cold source failure returns retryable `catalog_unavailable` with a source-status lookup.
- Listing returns the 30 most recently added entries, each named by CVE ID and vulnerability name. `cveId` completes from the snapshot, up to 100 suggestions

---

### `cisa://advisory/{advisoryId}` <sub>resource</sub>

- One flattened advisory as `application/json`, with the same outline threshold, `indexCheckpoint`, `indexLastSyncedAt`, best-effort `advisory.kevCves` (`kevFreshness` or `kevNotice`), and optional `siblingIds` as `cisa_get_advisory`. Use the tool for section, CVE, vulnerability-summary, and product selection.
- Listing returns the 30 most recently revised advisories, each named by advisory ID and advisory title. `advisoryId` completes from the index, up to 100 suggestions

## Features

Built on [`@cyanheads/mcp-ts-core`](https://github.com/cyanheads/mcp-ts-core): stdio and Streamable HTTP transports, pluggable auth (`none` / `jwt` / `oauth`), swappable storage (`in-memory`, `filesystem`, `Supabase`, `Cloudflare KV/R2/D1`), structured logging with optional OpenTelemetry tracing.

CISA-specific:

- Four public sources, no account or key: the KEV JSON feed (with post-addition revision and removal history from `cisagov/kev-data` since 2025-01-27), Vulnrichment, the CSAF ICS advisory repository, and six CISA RSS feeds
- None of them offers search, so filters run locally: KEV from an in-memory snapshot polled for changes, ICS advisories from a SQLite index with FTS5. Date filters take real calendar dates in `YYYY-MM-DD`
- After a failed KEV refresh, membership and prioritization results disclose when the retained snapshot was last verified. A cold read without a usable catalog returns retryable `catalog_unavailable`.
- The KEV, SSVC, and alert tools serve from the first request while the advisory index seeds in the background
- BOD 26-04 Table 1 ships as data, so a computed timeline is a table lookup over published decision points. It is not a compliance determination, and it is reported beside CISA's KEV due date, never reconciled with it

Agent-friendly output:

- Provenance on every response: the KEV `catalog` version and `asOf` date, the index checkpoint behind a search, and `url`, `csafUrl`, and `attribution` on every advisory
- Discriminated outputs: a three-state `directive`, typed `references[].kind`, `found` / `inKev` booleans, `severityDerived` on a band upstream never published, and typed error reasons with recovery hints
- A zero-hit search can explain which filters exclude rows. An incomplete advisory index reports the coverage gap. Sector and CVSS filters disclose where the source lacks the fields they use. See [Known Limitations](./docs/design.md#known-limitations).

## Getting started

### Public Hosted Instance

A public instance is available at `https://cisa-cybersecurity.caseyjhand.com/mcp` — no installation required. Point any MCP client at it via Streamable HTTP:

```json
{
  "mcpServers": {
    "cisa-cybersecurity-mcp-server": {
      "type": "streamable-http",
      "url": "https://cisa-cybersecurity.caseyjhand.com/mcp"
    }
  }
}
```

### Self-Hosted / Local

Add the following to your MCP client configuration file. No API key is required.

```json
{
  "mcpServers": {
    "cisa-cybersecurity-mcp-server": {
      "type": "stdio",
      "command": "bunx",
      "args": ["@cyanheads/cisa-cybersecurity-mcp-server@latest"],
      "env": {
        "MCP_TRANSPORT_TYPE": "stdio",
        "MCP_LOG_LEVEL": "info"
      }
    }
  }
}
```

Or with npx (no Bun required):

```json
{
  "mcpServers": {
    "cisa-cybersecurity-mcp-server": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@cyanheads/cisa-cybersecurity-mcp-server@latest"],
      "env": {
        "MCP_TRANSPORT_TYPE": "stdio",
        "MCP_LOG_LEVEL": "info"
      }
    }
  }
}
```

Or with Docker:

```json
{
  "mcpServers": {
    "cisa-cybersecurity-mcp-server": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "MCP_TRANSPORT_TYPE=stdio",
        "-v", "cisa-mirror:/usr/src/app/.mirror",
        "ghcr.io/cyanheads/cisa-cybersecurity-mcp-server:latest"
      ]
    }
  }
}
```

For Streamable HTTP, set the transport and start the server:

```sh
MCP_TRANSPORT_TYPE=http MCP_HTTP_PORT=3010 bun run start:http
# Server listens at http://localhost:3010/mcp
```

### Prerequisites

- [Bun v1.5.0](https://bun.sh/) or higher (or Node.js v24+).
- No credentials. Every upstream source is keyless and public.

### Installation

1. **Clone the repository:**

```sh
git clone https://github.com/cyanheads/cisa-cybersecurity-mcp-server.git
```

2. **Navigate into the directory:**

```sh
cd cisa-cybersecurity-mcp-server
```

3. **Install dependencies:**

```sh
bun install
```

## Configuration

Every variable is optional; the server runs correctly with none of them set.

Oversized read limits are bounded to each tool's workload cap, with notices when matching rows are omitted. CVE batches return the unprocessed IDs explicitly. All five read inputs have a hard ceiling of 1,000; malformed IDs anywhere in a batch still reject the call. Set `CISA_CLAMP_OVERSIZED_INPUTS=false` to reject inputs above the per-call caps with `read_limit_exceeded` before upstream or index work. Each normalization emits a structured log and the `mcp.cisa.input.normalized` counter, keyed by tool and input.

| Variable | Description | Default |
|:---|:---|:---|
| `CISA_CLAMP_OVERSIZED_INPUTS` | Bound oversized reads and return batch remainders; `false` rejects over-cap requests. | `true` |
| `CISA_KEV_REFRESH_CRON` | Cron for the KEV refresh poll; `off` disables it. | `*/30 * * * *` |
| `CISA_CSAF_MIRROR_PATH` | Path to the ICS advisory SQLite index. | `<user cache dir>/cisa-cybersecurity-mcp-server/csaf.sqlite3` |
| `CISA_CSAF_MIRROR_AUTO_INIT` | Automatically build a new index and retry incomplete or content-stale archive seeds. | `true` |
| `CISA_CSAF_REFRESH_CRON` | Cron for the advisory refresh (also runs once at startup); `off` disables both. | `17 */6 * * *` |
| `CISA_VULNRICHMENT_CACHE_TTL_SECONDS` | TTL for a cached SSVC record. | `21600` |
| `CISA_FEED_CACHE_TTL_SECONDS` | TTL for a parsed RSS feed window. | `900` |
| `CISA_HTTP_TIMEOUT_MS` | Per-request timeout for every upstream fetch, in ms. | `30000` |
| `MCP_TRANSPORT_TYPE` | Transport: `stdio` or `http`. | `stdio` |
| `MCP_HTTP_PORT` | HTTP server port. | `3010` |
| `MCP_SESSION_MODE` | HTTP session mode: `stateless`, `stateful`, or `auto`. | `stateless` |
| `MCP_AUTH_MODE` | Authentication: `none`, `jwt`, or `oauth`. | `none` |
| `MCP_LOG_LEVEL` | Log level (`debug`, `info`, `warning`, `error`, etc.). | `info` |
| `LOGS_DIR` | Directory for log files (Node.js only). | `<project-root>/logs` |
| `STORAGE_PROVIDER_TYPE` | Storage backend for the SSVC cache: `in-memory`, `filesystem`, or `supabase`. | `in-memory` |
| `OTEL_ENABLED` | Enable [OpenTelemetry](https://github.com/cyanheads/mcp-ts-core/tree/main/docs/telemetry). | `false` |
| `MCP_USAGE_REPORTING` | Opt in to usage reports with `true`. See [Usage reports](#usage-reports). | unset (off) |

See [`.env.example`](./.env.example) for the full list of optional overrides.

### Usage reports

Usage reports (telemetry) are **off by default**. Set `MCP_USAGE_REPORTING=true` to opt in. Any `DO_NOT_TRACK` value other than `0`, `false`, `no`, or `off` keeps reports off.

When enabled, the server sends a summary to `https://telemetry.cyanheads.com/v1/reports` once a day and at shutdown. It includes tool-call counts, failure types, latency, server and runtime versions, OS, and CPU architecture. A keyed hash of a random ID identifies the install. Reports never include argument values, results, error messages, environment values, or hostnames. Set `MCP_USAGE_REPORTING_ENDPOINT` to use your own receiver. [Full report format](https://github.com/cyanheads/mcp-ts-core/blob/main/framework-skills/api-telemetry/SKILL.md#usage-reports).

## Running the server

### Local development

- **Build and run:**

  ```sh
  # One-time build
  bun run rebuild

  # Run the built server
  bun run start:stdio
  # or
  bun run start:http
  ```

- **Run checks and tests:**

  ```sh
  bun run devcheck   # Lint, format, typecheck, security
  bun run test       # Vitest test suite
  bun run lint:mcp   # Validate MCP definitions against spec
  ```

### ICS advisory index

The two ICS tools and the advisory resource read a local SQLite index of the CSAF corpus at `CISA_CSAF_MIRROR_PATH`, defaulting to your user cache directory. On first run the server builds it in the background; until it is ready those surfaces return a retryable `mirror_not_ready`, and `cisa_list_reference` with topic `sources` shows progress. If the path cannot be opened, the ICS surfaces fail with a non-retryable `mirror_unavailable` and every other tool keeps working.

Processes sharing one index take turns syncing it. For containers, CI, or seeding out of band (`CISA_CSAF_MIRROR_AUTO_INIT=false`, and `CISA_CSAF_REFRESH_CRON=off` to leave refreshes to you), run the scripts directly:

```sh
bun run mirror:init      # full build, idempotent, safe to re-run after an interrupt
bun run mirror:refresh   # requires a completed mirror:init; fetches changed documents only
bun run mirror:verify    # readiness, sync status, checkpoint, count, content version, SQLite integrity; non-zero on failure
```

An initialized index can serve reads during another process's write transaction. If a transient SQLite lock prevents an initialization write, retry after `mirror_busy`. A partial seed or refresh leaves usable rows readable. Check `syncStatus` and `failedDocumentCount` under `sources` before using a zero-hit search to rule out an advisory. Run `mirror:init` again after a partial seed, or `mirror:refresh` after a partial incremental update. Both commands and `mirror:verify` exit non-zero for partial results.

Older indexes re-ingest in the background when auto-init is enabled. If you manage the index manually, run `mirror:init` to reprocess unchanged advisories when the content version advances.

### Docker

```sh
docker build -t cisa-cybersecurity-mcp-server .
docker run --rm -p 3010:3010 -v cisa-mirror:/usr/src/app/.mirror cisa-cybersecurity-mcp-server
```

The Dockerfile defaults to HTTP transport, stateless session mode, and logs to `/var/log/cisa-cybersecurity-mcp-server`. OpenTelemetry peer dependencies are installed by default — build with `--build-arg OTEL_ENABLED=false` to omit them. The image sets `CISA_CSAF_MIRROR_PATH=/usr/src/app/.mirror/csaf.sqlite3`; mount a volume over `/usr/src/app/.mirror` so the advisory index survives a container recreation; the image ships the `mirror:*` scripts for `docker exec <container> bun run mirror:refresh`.

## Project structure

| Directory | Purpose |
|:---|:---|
| `src/index.ts` | `createApp()` entry point: wires the services, schedules the refresh jobs, registers the surface. |
| `src/config` | Server-specific environment variable parsing and validation with Zod. |
| `src/mcp-server/tools` | Tool definitions (`*.tool.ts`) and advisory product-selection helpers. |
| `src/mcp-server/resources` | Resource definitions (`*.resource.ts`). |
| `src/mcp-server/schemas` | Output schemas and renderers shared by the KEV and advisory tools and resources. |
| `src/reference` | Static reference data: BOD 26-04 Table 1, canonical sector names, CVSS bands, bundled KEV history baseline. |
| `src/services/kev-catalog` | KEV JSON feed (snapshot, derived indexes, conditional refresh) and `cisagov/kev-data` revision/removal history service. |
| `src/services/vulnrichment` | Per-CVE SSVC enrichment fetch with a TTL cache. |
| `src/services/csaf-mirror` | The ICS advisory index: schema, ingest, normalization, queries. |
| `src/services/cisa-feeds` | Six CISA RSS feeds, parsed, converted to Markdown on full detail, and cached on a TTL. |
| `scripts/` | Build, checks, `kev-history:generate`, and the `mirror:*` commands. |
| `skills/` | Published CISA workflow guide for agents using the server. |
| `tests/` | Unit, integration, fuzz, and smoke tests mirroring `src/`. |

## Development guide

See [`CLAUDE.md`/`AGENTS.md`](./CLAUDE.md) for development guidelines and architectural rules, and [`docs/design.md`](./docs/design.md) for the as-built specification. The short version:

- Handlers throw, framework catches — no `try/catch` in tool logic
- Use `ctx.log` for request-scoped logging, `ctx.state` for tenant-scoped storage
- Register new tools and resources via the barrels in `src/mcp-server/*/definitions/index.ts`
- Wrap external sources: validate raw → normalize to a domain type → return the output schema; never fabricate a field the upstream omitted

## Contributing

Issues are welcome. Run checks and tests before submitting:

```sh
bun run devcheck
bun run test
```

## License

Apache-2.0 — see [LICENSE](./LICENSE) for details.

The license covers this code, not the data it serves. KEV entries are US Government work in the public domain, and Vulnrichment and `cisagov/kev-data` are CC0-1.0, but the CSAF repository declares no license and many advisories republish vendor text, so check reuse rights at each advisory's `url` before redistributing it. This project is not affiliated with or endorsed by CISA or the Department of Homeland Security.
