<div align="center">
  <h1>@cyanheads/cisa-cybersecurity-mcp-server</h1>
  <p><b>CISA Known Exploited Vulnerabilities with BOD 26-04 deadlines, SSVC prioritization, and the full ICS advisory corpus (CSAF) via MCP. Keyless. STDIO or Streamable HTTP.</b>
  <div>7 Tools • 2 Data Resources • 1 Skill</div>
  </p>
</div>

<div align="center">

[![Version](https://img.shields.io/badge/Version-0.5.0-blue.svg?style=flat-square)](./CHANGELOG.md) [![License](https://img.shields.io/badge/License-Apache%202.0-orange.svg?style=flat-square)](./LICENSE) [![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/users/cyanheads/packages/container/package/cisa-cybersecurity-mcp-server) [![MCP SDK](https://img.shields.io/badge/MCP%20SDK-^2.4.0-green.svg?style=flat-square)](https://modelcontextprotocol.io/) [![npm](https://img.shields.io/npm/v/@cyanheads/cisa-cybersecurity-mcp-server?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@cyanheads/cisa-cybersecurity-mcp-server) [![TypeScript](https://img.shields.io/badge/TypeScript-^7.0.2-3178C6.svg?style=flat-square)](https://www.typescriptlang.org/) [![Bun](https://img.shields.io/badge/Bun-v1.4.4-blueviolet.svg?style=flat-square)](https://bun.sh/)

</div>

<div align="center">

[![Install in Claude Desktop](https://img.shields.io/badge/Install_in-Claude_Desktop-D97757?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/cyanheads/cisa-cybersecurity-mcp-server/releases/latest/download/cisa-cybersecurity-mcp-server.mcpb) [![Install in Cursor](https://cursor.com/deeplink/mcp-install-dark.svg)](https://cursor.com/en/install-mcp?name=cisa-cybersecurity-mcp-server&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIkBjeWFuaGVhZHMvY2lzYS1jeWJlcnNlY3VyaXR5LW1jcC1zZXJ2ZXIiXX0=) [![Install in VS Code](https://img.shields.io/badge/VS_Code-Install_Server-0098FF?style=for-the-badge&logo=visualstudiocode&logoColor=white)](https://vscode.dev/redirect?url=vscode:mcp/install?%7B%22name%22%3A%22cisa-cybersecurity-mcp-server%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22%40cyanheads%2Fcisa-cybersecurity-mcp-server%22%5D%7D)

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
| `cisa_check_cve_status` | Check up to 200 CVE IDs against KEV in one call: deadlines, overdue status, ransomware and forensic-triage flags, cited directive |
| `cisa_search_kev` | Search KEV by vendor, product, CWE, date added, due date, overdue status, ransomware linkage, forensic-triage tier, or directive |
| `cisa_get_ssvc` | Fetch CISA's published SSVC decision points per CVE and compute the BOD 26-04 timeline for a stated asset exposure |
| `cisa_search_ics_advisories` | Search ICS advisories by vendor, product, CVE, CWE, KEV membership, CVSS, severity, sector, series, dates, or free text |
| `cisa_get_advisory` | Read one ICS advisory: affected product versions, per-CVE CVSS and CWE, remediations, sectors, revision history |
| `cisa_get_alerts` | List CISA's latest items from its advisory, alert, or ICS advisory feed |

### Resources

| Resource | Description |
|:---|:---|
| `cisa://kev/{cveId}` | One KEV catalog entry by CVE ID |
| `cisa://advisory/{advisoryId}` | One ICS advisory, flattened from CSAF 2.0 |

Both data resources are fully covered by the tools above. The [CISA cybersecurity guide](./skills/cisa-cybersecurity-guide/SKILL.md) covers evidence gates, CVE-to-product investigation, and incomplete coverage. It ships with plugin, npm, Docker, and MCPB installs and is served at `skill://cisa-cybersecurity-guide/SKILL.md` through MCP skill discovery.

## Capability reference

### `cisa_list_reference` <sub>tool</sub>

- One required `topic`: `directives`, `kev_fields`, `ssvc_values`, `sectors`, `advisory_id_formats`, `severity_bands`, or `sources`; reads in-process state only, so it answers while other tools are failing
- `directives` adds `timelineTable` (all 16 rows of BOD 26-04 Table 1, with `remediationTimelineDays` and `forensicTriageRequired`), `definitions`, and `supersedes`; `sources` reports the KEV `catalogVersion`, the advisory index's `ready` / `documentCount` / `syncStatus`, the SSVC cache TTL, and the cached feed windows

---

### `cisa_check_cve_status` <sub>tool</sub>

- Processes up to 200 `cveIds` per call from the cached KEV snapshot with no upstream request; inputs up to 1,000 IDs return normalized `unprocessedIds` for a follow-up call. A CVE outside KEV comes back `inKev: false`, not as an error
- Per CVE: `dateAdded`, `dueDate`, `daysUntilDue`, `overdue`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, `cwes[]`, every URL in the entry's notes as `references[]` typed by `kind`, and a three-state `directive` (`BOD 26-04`, `BOD 22-01`, or `null`); the response echoes the `catalog` snapshot and the `asOf` date the deadlines were computed against
- `detail: "summary"` trims each in-KEV record to the triage fields (dates, deadline status, directive, vendor and product labels, ransomware and forensic-triage flags), which keeps a full 200-CVE batch compact; `full` is the default

---

### `cisa_search_kev` <sub>tool</sub>

- Filters AND together: `vendorProject` and `product` (CISA's own labels, not CPE names), `nameContains`, `cwe`, `cveIdPrefix`, `dateAddedFrom` / `dateAddedTo`, `dueBefore` / `dueAfter`, `overdue`, `ransomware`, `forensicTriage`, `directive` (`BOD 26-04` / `BOD 22-01` / `none`); up to 100 per page (default 25) with an opaque `cursor`; sorts by `dateAdded` (default) or `dueDate`
- `vendorProject` and `product` match case-insensitive substrings and require at least two characters after trimming surrounding whitespace
- Reports `totalCount` and `appliedFilters`; each continued page uses the current call's limit. A zero-hit result names the filter responsible and what dropping it restores. `nameContains` searches a-z and 0-9 after folding case and accents, and the notice names any other characters it dropped
- `detail: "summary"` returns the eleven triage fields used by `cisa_check_cve_status`; `full` remains the default. Each call chooses its own detail, including cursor continuations. Non-final pages point to the cursor and suggest a larger limit only below the 100-row maximum
- Typed errors: `catalog_unavailable` (retryable), `invalid_date_range`, `empty_search_text`

---

### `cisa_get_ssvc` <sub>tool</sub>

- Processes up to 50 `cveIds` per call through the Vulnrichment cache, fetching uncached records; inputs up to 1,000 IDs return normalized `unprocessedIds` for a follow-up call. `assetExposure`: `publicly_exposed`, `not_publicly_exposed`, or `unknown` (default, returns both arms)
- Per CVE: `found`, `exploitation`, `automatable`, `technicalImpact`, `cvss` and `cwes` where CISA published them, and `bod2604.timelines[]` (`tableRow`, `remediationTimelineDays`, `forensicTriageRequired`); a KEV entry adds `kevAssigned`. `assignmentAgrees` compares the day count and forensic-triage requirement when both timelines are comparable, exposure is stated, and the KEV entry cites BOD 26-04
- Recognized SSVC values are normalized without regard to case. Unsupported Automatable or Technical Impact values retain the published evidence with guidance, omitting only the computed timeline and agreement. `echo.requested` counts every submitted ID, while result totals count only processed IDs
- Each result carries `outcome`: `ssvc`, `not_found`, `no_cisa_container`, `no_ssvc_metric`, or `fetch_failed`. `foundCount`, `notFoundCount`, and `failedCount` separate published SSVC, confirmed misses, and unavailable lookups; `enrichment_source_unavailable` (retryable) fires when every processed lookup fails

---

### `cisa_search_ics_advisories` <sub>tool</sub>

- Full-text `q` over titles, vendor names, product names, and originating vendor advisory summaries, plus `vendor`, `product` (case-insensitive substrings, at least two characters after trimming), `cve`, `cwe`, `inKev`, `cvssMin` / `cvssMax`, `severity`, `sector`, `series` (`ICSA` / `ICSMA`), `publisher` (`coordinator` / `other`), `publishedFrom` / `publishedTo`, `revisedFrom` / `revisedTo`; sorts by `revised` (default), `published`, `maxCvss`, or `relevance` (needs `q`); up to 50 per page (default 20) with an opaque `cursor`
- Republished advisories include `vendorAdvisories` when the source document identifies originating vendor references. A notice flags incomplete coverage of vendor advisory text while an older index re-ingests
- Results carry `advisoryId`, up to 20 `cves` with `cveCount`, `kevCves`, `maxCvss` with `severityDerived`, `sectors`, `url`, `csafUrl`, and `attribution`, plus `totalCount` and `appliedFilters`; a zero-hit result explains the applied filters or reports incomplete index coverage. If the KEV snapshot isn't loaded, `kevCves` is left out and says so. Non-final pages point to the cursor and suggest a larger limit only below the 50-row maximum
- Typed errors: `mirror_not_ready`, `mirror_busy`, and `catalog_unavailable` (retryable), `mirror_unavailable`, `invalid_cvss_range`, `invalid_date_range`, `relevance_sort_without_query`, `empty_search_text`

---

### `cisa_get_advisory` <sub>tool</sub>

- `advisoryId` (optional revision suffix), optional `sections` (`advisory`, `summary`, `notes`, `products`, `vulnerabilities`, `revisionHistory`, `references`, `acknowledgments`), `cves` to pick vulnerability entries, and `productIds` to pick exact, case-sensitive product definitions; `cves` and `productIds` imply their sections
- Returns `kind: "full"`, or `kind: "outline"` (per-section size estimates plus the CVE IDs) when a read without `sections` exceeds 24,000 serialized UTF-16 code units; re-call with `sections`. Both arms retain advisory identity, source links, and attribution
- Vulnerability entries retain applicability `flags` and `threats`; remediations, flags, and threats resolve referenced product groups into `productIds` and keep `groupIds`. Undefined groups remain visible without invented product definitions
- Vulnerability entries include their own `references` separately from the advisory's document-level references. `cvssV4Vector` is present when FIRST calculator links for that vulnerability identify one unambiguous CVSS v4 vector
- Request `sections: ["notes"]` for document-wide vendor workarounds and recommendations. Per-CVE remediations remain under `vulnerabilities`.
- An ID not in the index returns `found: false` with `guidance`, `indexCheckpoint`, and `indexLastSyncedAt`; the guidance names indexed revisions with the same base ID and notes when the advisory may be newer than the index. It never substitutes a different advisory
- Typed errors: `mirror_not_ready` and `mirror_busy` (retryable), `mirror_unavailable`, `unknown_section`, `unknown_cve`, `cves_need_vulnerabilities_section`, `unknown_product_id`, `product_ids_need_products_section`

---

### `cisa_get_alerts` <sub>tool</sub>

- `feed` selects `advisories` (default), `alerts`, or `ics`. The page size defaults to 30. `since` (`YYYY-MM-DD`) filters within the available window, whose coverage dates are reported in `window.oldest` and `window.newest`. `hasMore` and an opaque `cursor` continue after the last returned item within the same feed. An unavailable anchor returns an empty page with restart guidance
- Items carry `title`, `link`, `pubDate`, and `summary` with HTML stripped. The default `detail: "summary"` caps descriptions at 1,200 characters and flags them with `summaryTruncated`. Use `detail: "full"` to read complete feed descriptions for items without an `advisoryId`. Capped items with an `advisoryId` include guidance to call `cisa_get_advisory` when full detail is requested
- Every response carries `fetchedAt` and `stale`; if a refresh fails, the last window is returned as stale with retry guidance, and a stale empty result doesn't prove nothing was published. With no cached window, `feed_unavailable` (retryable)

---

### `cisa://kev/{cveId}` <sub>resource</sub>

- One KEV record as `application/json`, with snapshot freshness. An absent CVE returns `kev_entry_not_found` with guidance for batch membership or SSVC lookup. A cold source failure returns retryable `catalog_unavailable` with a source-status lookup.
- Listing returns the 30 most recently added entries, each named by CVE ID and vulnerability name. `cveId` completes from the snapshot, up to 100 suggestions

---

### `cisa://advisory/{advisoryId}` <sub>resource</sub>

- One flattened advisory as `application/json`, with the same serialized-size threshold as `cisa_get_advisory`; the template takes no `sections`, `cves`, or `productIds`, so follow an outline up with the tool
- Listing returns the 30 most recently revised advisories, each named by advisory ID and advisory title. `advisoryId` completes from the index, up to 100 suggestions

## Features

Built on [`@cyanheads/mcp-ts-core`](https://github.com/cyanheads/mcp-ts-core): stdio and Streamable HTTP transports, pluggable auth (`none` / `jwt` / `oauth`), swappable storage (`in-memory`, `filesystem`, `Supabase`, `Cloudflare KV/R2/D1`), structured logging with optional OpenTelemetry tracing.

CISA-specific:

- Four public sources, no account or key: the KEV JSON feed, Vulnrichment, the CSAF ICS advisory repository, and CISA's RSS feeds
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

- [Bun v1.4.4](https://bun.sh/) or higher (or Node.js v24+).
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

See [`.env.example`](./.env.example) for the full list of optional overrides.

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
| `src/index.ts` | `createApp()` entry point: wires the four services, schedules the refresh jobs, registers the surface. |
| `src/config` | Server-specific environment variable parsing and validation with Zod. |
| `src/mcp-server/tools` | Tool definitions (`*.tool.ts`). |
| `src/mcp-server/resources` | Resource definitions (`*.resource.ts`). |
| `src/mcp-server/schemas` | Output schemas and renderers shared by the KEV and advisory tools and resources. |
| `src/reference` | Static reference data: BOD 26-04 Table 1, canonical sector names, CVSS bands. |
| `src/services/kev-catalog` | KEV JSON feed: snapshot, derived indexes, conditional refresh. |
| `src/services/vulnrichment` | Per-CVE SSVC enrichment fetch with a TTL cache. |
| `src/services/csaf-mirror` | The ICS advisory index: schema, ingest, normalization, queries. |
| `src/services/cisa-feeds` | The three RSS feeds, parsed and cached on a TTL. |
| `scripts/` | Build, checks, and the `mirror:*` commands. |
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

The license covers this code, not the data it serves. KEV entries are US Government work in the public domain and Vulnrichment is CC0-1.0, but the CSAF repository declares no license and many advisories republish vendor text, so check reuse rights at each advisory's `url` before redistributing it. This project is not affiliated with or endorsed by CISA or the Department of Homeland Security.
