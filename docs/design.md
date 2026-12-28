# cisa-cybersecurity-mcp-server — Design

Package `@cyanheads/cisa-cybersecurity-mcp-server` · registry `io.github.cyanheads/cisa-cybersecurity-mcp-server` · display and machine identity `cisa-cybersecurity-mcp-server` · tool prefix `cisa_`.

Upstream shapes in this document were verified against the live sources on 2026-09-19. Corpus counts and measured sizes are historical observations from those probes or the explicitly named later checkpoint, not current inventory. Tool contracts describe the current implementation.

---

## MCP Surface

### Tools

| Name | Description | Key Inputs | Annotations |
|:-----|:------------|:-----------|:------------|
| `cisa_list_reference` | Decode the vocabulary the rest of the surface takes as input: BOD 26-04 remediation timelines, KEV field meanings, SSVC decision-point values, critical-infrastructure sector names, advisory ID formats, CVSS severity bands, and live data provenance. | `topic` | `readOnlyHint`, `openWorldHint: false` |
| `cisa_check_cve_status` | Check up to 200 CVE IDs against the CISA Known Exploited Vulnerabilities catalog in one call, returning federal remediation deadlines, overdue status, ransomware and forensic-triage flags, the directive each entry cites, post-addition revisions, and removed entries. | `cveIds[]`, `detail` | `readOnlyHint` |
| `cisa_search_kev` | Search the KEV catalog by vendor, product, CWE, date added, revision/removal date, due date, overdue status, ransomware use, forensic-triage tier, or directive. | filters, `detail`, `sortBy`, `limit`, `cursor` | `readOnlyHint` |
| `cisa_get_ssvc` | Fetch the SSVC decision points CISA publishes per CVE — Exploitation, Automatable, Technical Impact — plus rejected CVE state where present, and compute the BOD 26-04 remediation timeline they imply for a stated asset exposure. | `cveIds[]`, `assetExposure` | `readOnlyHint` |
| `cisa_search_ics_advisories` | Search ICS advisories by vendor, product, CVE list, CWE, KEV membership, CVSS range, severity, sector, series, dates, or full text including vulnerability notes. | `q`, filters, `sortBy`, `limit`, `cursor` | `readOnlyHint` |
| `cisa_get_advisory` | Read one ICS advisory, triage CVEs in summary mode, select product definitions by ID or model, and scope vulnerability evidence to those definitions. | `advisoryId`, `sections[]`, `cves[]`, `productIds[]`, `productQuery`, `vulnerabilityDetail` | `readOnlyHint` |
| `cisa_get_alerts` | List recent CISA publications across six feeds with cited CVEs, or read one item in full Markdown by `guid`. | `feed`, `detail`, `guid`, `limit`, `cursor`, `since` | `readOnlyHint` |

### Resources

| URI Template | Name / Title | Description | Pagination |
|:-------------|:-------------|:------------|:-----------|
| `cisa://kev/{cveId}` | `kev-entry` / "KEV catalog entry" | One KEV record (current or removed since 2025-01-27), post-addition revisions, snapshot freshness, and history coverage. `list()` returns the 30 most recently added entries. | `list()` capped at 30, no cursor |
| `cisa://advisory/{advisoryId}` | `ics-advisory` / "ICS advisory (CSAF)" | One flattened ICS advisory, using the same full or outline response, index sync metadata, and best-effort KEV membership as an unfiltered `cisa_get_advisory` hit. `list()` returns the 30 most recently revised advisories. | `list()` capped at 30, no cursor |

Both dataset resources are fully covered by tools. `createApp({ skills: 'skills' })` additionally exposes `skills/cisa-cybersecurity-guide/SKILL.md` as a framework skill resource for vulnerability triage and advisory applicability workflows.

### Prompts

None. Every workflow this server serves is a direct lookup or a filtered search; a prompt template would add a surface nothing reaches for.

---

## Overview

CISA publishes four operational vulnerability datasets as free, keyless, machine-readable files. This server turns them into a queryable surface:

- **Known Exploited Vulnerabilities (KEV)** — the catalog of CVEs CISA has confirmed are exploited in the wild, each carrying a federal remediation deadline.
- **BOD 26-04 remediation timelines** — the binding operational directive that sets those deadlines from four decision points. It supersedes and revokes BOD 22-01 and BOD 19-02.
- **Vulnrichment SSVC** — the Exploitation / Automatable / Technical Impact values CISA publishes per CVE as a CVE Authorized Data Publisher.
- **ICS advisories in CSAF 2.0** — machine-readable advisories (3,937 at the 2026-09-24 index checkpoint) covering PLC, HMI, SCADA, building-automation, and medical-device products, spanning 2010 to today.

Audience: security engineers, AppSec reviewers, compliance officers, incident responders, enterprise patch managers, OT/ICS asset owners, and automated triage agents deciding what to fix first.

Scope boundary: official CISA open outputs only. No packet capture, no payloads, no proprietary or closed feeds, no interactive scanning, and no Automated Indicator Sharing (AIS needs a signed agreement, a Federal Bridge PKI certificate, and a TAXII client — it is neither keyless nor hostable).

---

## Requirements

- Keyless and free. No account, no API key, no registration on any source.
- No upstream search API exists for any source. Every filter, sort, and full-text query is executed locally against data this server holds.
- Boot must not depend on the ICS advisory corpus. KEV, SSVC, and alert tools serve from the first request; the CSAF mirror becomes available when it finishes seeding.
- Read-only end to end. Every tool is `readOnlyHint: true`; no tool mutates anything, locally or upstream.
- Self-imposed polling discipline. No source publishes a rate limit or a `Retry-After`, and `robots.txt` sets no crawl-delay. Poll on a timer with conditional GET where the origin honors it.
- Runs on Bun and on Node ≥ 24, over stdio and Streamable HTTP, in Docker, and as an `.mcpb` bundle. Not Cloudflare Workers — the SQLite mirror has no Workers backend.
- No DHS seal, CISA logo, or implied endorsement on any surface (README, marketplace entries, icons, tool output).

---

## User Goals

1. Is this CVE — or this list of 200 CVEs from a scan — in KEV? Added when, due when, ransomware-linked, forensic-triage tier?
2. What is overdue right now, or coming due in the next N days, for a given vendor or product?
3. What has been added to KEV since date D?
4. How should I prioritize this CVE under BOD 26-04 given my own asset exposure?
5. Which ICS advisories affect vendor V or product P, at CVSS ≥ 7, in the Water or Energy sector?
6. What does one advisory actually say — affected version ranges, CVEs, CVSS vectors, remediations, sectors?
7. What has CISA published this week?

Every tool traces to at least one of these: 1 → `cisa_check_cve_status`; 2, 3 → `cisa_search_kev`; 4 → `cisa_get_ssvc`; 5 → `cisa_search_ics_advisories`; 6 → `cisa_get_advisory`; 7 → `cisa_get_alerts`. `cisa_list_reference` serves all of them by decoding the vocabulary the others take as input.

---

## Upstream sources — verified shapes

### KEV JSON feed

`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

Measured on catalog `2026.09.18` (1,716 entries) unless a row names another version. Every count here drifts with each release; none of them belongs in a tool or field description.

| Property | Observed |
|:---|:---|
| Size | 1,735,385 bytes raw; 191,922 bytes with `Accept-Encoding: gzip` (`content-encoding: gzip`, `vary: Accept-Encoding`) |
| Envelope | `{ title, catalogVersion, dateReleased, count, vulnerabilities[] }` — `catalogVersion "2026.09.18"`, `count 1716` |
| Record fields | `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`, `forensicTriage`, `notes`, `cwes` — all 12 present on 100% of 1,716 records |
| Published schema | `…/known_exploited_vulnerabilities_schema.json`, 3,623 bytes, draft-07. Marks only 8 fields `required`; the other 4 are schema-optional but universal in practice. **It now documents `forensicTriage`.** No `additionalProperties: false` |
| `knownRansomwareCampaignUse` | `Known` 360 / `Unknown` 1,356 |
| `forensicTriage` | `Yes` 58 / `No` 1,658 |
| `cwes` | Empty array on 175 records; up to 4 entries; pattern `^CWE-([0-9])+$` |
| `notes` | Never empty. `;`-delimited. 100% carry an `https://nvd.nist.gov/vuln/detail/<CVE>` URL. Median 2 URLs, max 11. 116 records open with prose. Labeled segments observed: `BOD 26-04:` (99), `Forensics Triage Requirements:` (99), `CISA Mitigation Instructions:` (13), `Additional References:` (3). On catalog `2026.09.24` (1,723 entries), URLs also appear outside the lone-URL and `Label: URL` shapes — 52 entries join URLs with commas, and 160 entries gain or correct a reference under the full parse: comma runs (`url, url`, `url,url`, a trailing comma), URLs inside prose (`please see: <url>`, `(<url>)`, `<url> and <url>`, prose continuing after the URL), a `;` inside one URL (CVE-2023-4911's gitweb link), and trailing `",`, `"`, `.`, or an unbalanced `)`. The 15 ED 20-xx / 21-xx entries hold their NVD URL inside a prose segment |
| Directive citation | `BOD 26-04` in `requiredAction`/`notes` on 99 records, `BOD 22-01` on 340, **neither on 1,277**, both on 0 |
| `dueDate` − `dateAdded` | Under 26-04: 3 days ×76, 14 days ×23. Pre-26-04: 21 ×1,025, 14 ×254, 181 ×238, plus a tail |
| Coverage | 472 distinct `dateAdded` values, oldest 2021-11-03; 283 distinct `vendorProject`, 694 distinct `product` |
| Caching | `etag`, `last-modified`, `cache-control: max-age=~450–500` |
| **Conditional GET** | **`If-Modified-Since` → `304`, zero bytes. `If-None-Match` with the exact live ETag → `200` plus the full body.** The ETag is served but not honored |
| Wrong path | `404` with `content-type: text/html`, 46,886 bytes |

### KEV revision and removal history (cisagov/kev-data)

`https://github.com/cisagov/kev-data` (`develop` branch, `known_exploited_vulnerabilities.json`, CC0-1.0)

The live KEV JSON feed carries `dateAdded` but no per-record modified timestamp and drops removed entries silently. CISA's `cisagov/kev-data` repository publishes commit-level snapshots since `2025-01-27` (`KEV_HISTORY_START`, branch `develop`; there is no `main` branch):

| Property | Observed / Design |
|:---|:---|
| Bundled baseline | `src/reference/kev-history-data.ts` (`BUNDLED_KEV_HISTORY`), deterministically generated by `bun run kev-history:generate` (`scripts/generate-kev-history.ts`) walking first-parent commits touching `known_exploited_vulnerabilities.json` |
| Tracked fields | `dueDate`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, and `catalogMembership` (`listed` ↔ `removed`). Snapshots are diffed on raw non-empty trimmed strings (`parseRawKevHistorySnapshot` / `diffKevHistorySnapshots`), never `toKevRecord()` defaults, so column backfills (such as `forensicTriage` on `2026-09-01`) and trailing-whitespace edits never emit false revisions |
| Unparseable commits | Skipped cleanly; consecutive parseable snapshots are diffed across them |
| Incremental refresh | Non-blocking background poll of `https://api.github.com/repos/cisagov/kev-data/commits` (`sha=develop`, `path=known_exploited_vulnerabilities.json`, `since=<lastCommitDate>`, `per_page=100`, with `If-None-Match` when unchanged) plus up to `KEV_HISTORY_MAX_COMMITS_PER_PASS = 25` raw snapshot fetches from `https://raw.githubusercontent.com/cisagov/kev-data/<sha>/known_exploited_vulnerabilities.json` per pass |
| Disk cache | Atomically persisted beside `csafMirrorPath` as `kev-history-cache.json` (`schemaVersion: 1`, interned `requiredAction` baseline); read synchronously at startup and falls back silently to bundled history on read/parse failure |
| Rate-limit posture | On HTTP `403` or `429`, honors `Retry-After` or `X-RateLimit-Reset` (default 15-minute backoff), sets `kevHistory.stale: true`, and leaves KEV lookups unaffected |

### Vulnrichment (cisagov/vulnrichment)

`https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{YYYY}/{block}/{CVE-ID}.json`

| Property | Observed |
|:---|:---|
| Default branch | **`develop`. `main` returns 404** |
| Directory layout | `<year>/<block>/` where `<block>` is the CVE numeric part with its last three characters replaced by `xxx` — `CVE-2025-39964` → `2025/39xxx/`, `CVE-2026-8452` → `2026/8xxx/` |
| License | CC0-1.0 |
| Repo size | ~343 MB — too large to mirror |
| Record | Full CVE JSON 5.2 (`dataType`, `dataVersion`, `cveMetadata`, `containers`). 3–15 KB typical. `cveMetadata.state` distinguishes `PUBLISHED` from `REJECTED`; rejected records may carry plain-text reasons in `containers.cna.rejectedReasons[]` |
| CISA data location | `containers.adp[]` entry where `providerMetadata.shortName === "CISA-ADP"`. Other ADP containers coexist (a vendor SADP was present on one sample) |
| SSVC | `metrics[].other.type === "ssvc"` → `content.options[]`, an array of single-key objects: `{"Exploitation": …}`, `{"Automatable": …}`, `{"Technical Impact": …}`. **The third key contains a space.** Plus `content.version` (`2.0.3`), `content.timestamp`, `content.role` |
| KEV echo | `metrics[].other.type === "kev"` → `content.dateAdded`, `content.reference` |
| CVSS | `metrics[].cvssV3_1` / `cvssV4_0` from the CISA-ADP container, when present |
| CWE | `problemTypes[].descriptions[]` with `cweId` and `description` |
| Miss | `404` with body `404: Not Found`, 14 bytes, `text/plain` |
| Caching | `etag` honored — `If-None-Match` → `304`. `cache-control: max-age=300` |
| Coverage gaps | Not every KEV CVE has a record (`CVE-2026-87886` is in KEV and 404s here). Published SSVC can lag KEV: `CVE-2026-42018` carries `Exploitation: none` with a timestamp of 2026-08-13 while KEV added it 2026-09-11 |

### CSAF ICS advisories (cisagov/CSAF)

Branch `develop`. **No license file, and none declared in repo metadata.**

Measured at index checkpoint 2026-09-17 (3,926 documents) unless a row names another. Every count here drifts with each refresh; none of them belongs in a tool or field description (Decision 34).

| Property | Observed |
|:---|:---|
| Distributions | `csaf_files/OT/white/` (ICS: `icsa-`, `icsma-`), `csaf_files/IT/white/` (`va-`, 89 docs), `csaf_files/VA/white/` (`va-`, 3 docs) |
| OT corpus | 3,926 documents — 3,738 `icsa-` + 188 `icsma-` — spanning 2010–2026, 94.6 MB of raw JSON |
| Whole-repo archive | `https://codeload.github.com/cisagov/CSAF/tar.gz/refs/heads/develop` → 11,394,643 bytes, fetched in ~1.5 s |
| Manifests | `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/index.txt` (98,460 B, 3,926 lines, `YYYY/<lowercase-id>.json`) and `…/csaf_files/OT/white/changes.csv` (228,018 B, 3,926 rows, no header, newest-first) — both live under the OT distribution directory, not the repo root |
| Document filenames | `icsa-<id>.json` / `icsma-<id>.json` — always start with the series prefix, never a digit. Each ships two sidecars in the same directory, `<name>.json.asc` (signature) and `<name>.json.sha512` (hash); a suffix match on `.json` excludes both automatically, since neither ends in `.json` |
| `changes.csv` quoting | **Inconsistent across distributions:** OT and VA quote both fields and use microsecond timestamps (`"2026/icsa-26-260-07.json","2026-09-17T06:00:00.000000Z"`); IT is unquoted with second precision |
| Checkpoint fidelity | `changes.csv` timestamp equals `document.tracking.current_release_date` byte for byte, on both fresh and legacy-converted documents |
| Caching | `raw.githubusercontent.com` honors `If-None-Match` → `304`; `cache-control: max-age=300` |
| Advisory IDs | `tracking.id` is uppercase (`ICSA-10-316-01A`); the filename is lowercase. Suffix forms: none (3,805), a letter `A`–`F` (120: 88 A, 23 B, 6 C, one each of D–F), and **one numeric form, `ICSA-16-231-01-0`** |
| Document sizes | min 4,373 / median 13,717 / p90 37,135 / p99 204,315 / **max 1,379,416** (`icsa-26-209-04.json`). 783 exceed 24 KB; 102 exceed 100 KB |
| `document.publisher.category` | `coordinator` 2,863 (CISA-authored) / **`other` 1,063 (republished vendor advisories)** |
| `document.aggregate_severity` | Present on only 52 of 3,926 |
| CVSS | `cvss_v3` 13,381 occurrences (version `3.1` 9,083, `3.0` 4,298), `cvss_v2` 697. The sample carried no structured `cvss_v4` scores. CVSS v4 evidence can appear in notes or vulnerability references. `cvss_v3` always carries `baseSeverity`; `cvss_v2` never does. 431 vulnerability objects carry no `scores[]`; 392 documents are v2-only; 2 have no CVSS at all |
| `vulnerabilities[].cwe` | Always a single object `{id, name}` — never an array (14,461 occurrences) |
| Remediation categories | `mitigation` 31,289 / `vendor_fix` 18,403 / `none_available` 1,084 / `workaround` 674 / `no_fix_planned` 531 |
| `product_status` keys | `known_affected` 14,031 / `known_not_affected` 699 / `fixed` 559 / `recommended` 14 |
| Vulnerabilities per document | mean 3.7, **max 544**. Every document carries at least one CVE; 12,321 distinct CVEs across the corpus |
| `product_tree` | Nested `branches` with categories `vendor` 3,965 / `product_name` 26,036 / `product_version_range` 23,153 / `product_version` 3,709 / `product_family` 83 / `specification` 4 / `service_pack` 2 / `patch_level` 1. Depth ≤ 4. Products per document: median 2, p90 11, max 585. 15,929 distinct product names, 895 distinct vendor names — unnormalized (`GE` and `General Electric (GE)` both appear) |
| Sector | `document.notes[]` entry with `title === "Critical infrastructure sectors"`. Present on 3,197 of 3,926 (81%). **Near-zero coverage before 2017** (only rare revised advisories such as `ICSA-12-349-01` and `ICSA-15-335-03` carry one), partial 2017–2022, complete from 2023. Free-form prose, not an enum |
| Note title drift | Titles vary in case and spacing across generator versions — `CVE Description` / `CVE description`, `CVSS v4.0 Score` / `CVSS v4.0  Score` |
| Canonical web URL | From the `self` reference: `/news-events/ics-advisories/{id}` for ICSA, `/news-events/ics-medical-advisories/{id}` for ICSMA |

### RSS feeds

Six CISA publication feeds under `https://www.cisa.gov/cybersecurity-advisories/`:

| Feed ID | URL suffix | Upstream window |
|:---|:---|:---|
| `advisories` (default) | `all.xml` | 30 items |
| `alerts` | `alerts.xml` | 30 items |
| `ics` | `ics-advisories.xml` | 30 items |
| `cybersecurity_advisories` | `cybersecurity-advisories.xml` | 10 items |
| `analysis_reports` | `analysis-reports.xml` | 10 items |
| `ics_medical` | `ics-medical-advisories.xml` | 30 items |

The counts, sizes, and date spans below describe the September 2026 sample of the original three feeds. Check `window.oldest` and `window.newest` for current coverage.

| Property | Observed |
|:---|:---|
| Item count | Fixed rolling ceiling per feed: 30 items (`advisories`, `alerts`, `ics`, `ics_medical`) or 10 items (`cybersecurity_advisories`, `analysis_reports`) |
| Item fields | `title`, `link`, `description`, `pubDate`, `dc:creator`, `guid` |
| `guid` | A node path (`/node/25513`), not a URL and not a permalink |
| `title` | Carries trailing whitespace |
| `description` | HTML encoded once for XML transport (some legacy MAR items wrap their entire body in a 1×1 layout table). Up to 14,161 bytes per item on `ics-advisories.xml`, which is why that feed was 531,251 bytes in the sample |
| `pubDate` | RFC 822 with either a two-digit year and numeric offset (`Fri, 18 Sep 26 12:00:00 +0000`) or a four-digit year and named US time zone (`Mon, 19 Oct 2026 15:18:07 EDT`). `new Date()` resolves both to UTC ISO 8601 |
| Channel | No `lastBuildDate`. Responses must close with `</rss>` — mid-stream truncated bodies are rejected as `feed_unavailable` rather than parsed as partial/empty lists |
| **Caching** | **No `etag`, no `last-modified`.** `cache-control: private, no-cache, must-revalidate` — conditional GET is impossible |
| Window span | Rolling windows cover very different periods per feed (e.g., in the sample: `all.xml` ~8 days, `ics-advisories.xml` ~2.5 weeks, `alerts.xml` ~8 weeks) |
| Sizes | `all.xml` 427,927 B / `alerts.xml` 100,227 B / `ics-advisories.xml` 531,251 B |

### BOD 26-04 Table 1 — Remediation Timelines

Extracted from the directive's published table image at `/sites/default/files/2026-06/BOD_26-04_Table_1_Remediation_Timelines_0.png`. Days are calendar days. "& forensic triage" means remediate or mitigate within three days *and* carry out a forensic triage of the asset.

| # | Publicly Exposed? | In the KEV? | Automatable by Adversary? | Technical Impact | Agency timeline |
|--:|:---|:---|:---|:---|:---|
| 1 | Yes | Yes | Yes | Total control | 3 days & forensic triage |
| 2 | Yes | Yes | Yes | Partial control | 3 days |
| 3 | Yes | Yes | No | Total control | 3 days & forensic triage |
| 4 | Yes | Yes | No | Partial control | 14 days |
| 5 | Yes | No | Yes | Total control | 3 days |
| 6 | Yes | No | Yes | Partial control | 14 days |
| 7 | Yes | No | No | Total control | 14 days |
| 8 | Yes | No | No | Partial control | 60 days |
| 9 | No | Yes | Yes | Total control | 3 days & forensic triage |
| 10 | No | Yes | Yes | Partial control | 14 days |
| 11 | No | Yes | No | Total control | 14 days |
| 12 | No | Yes | No | Partial control | 14 days |
| 13 | No | No | Yes | Total control | 60 days |
| 14 | No | No | Yes | Partial control | 60 days |
| 15 | No | No | No | Total control | Fix on system upgrade |
| 16 | No | No | No | Partial control | Fix on system upgrade |

Supporting definitions from the directive text, carried into `cisa_list_reference` topic `directives`:

- **Publicly exposed** — any agency-owned or agency-managed IT resource accessible to unauthenticated or untrusted entities via public networks, regardless of physical or logical location.
- **Partial control** — the exploit gives limited control over, or information exposure about, the behavior of the vulnerable software; or a low stochastic opportunity for total control. A denial-of-service attack is a form of limited control.
- **Total control** — the exploit gives the adversary total control over the software's behavior, including reliably revealing log-in credentials.
- **Clock start** — the earlier of CISA adding the CVE to KEV, or the agency enumerating the vulnerability on an asset and updating the CDM dashboard.
- **Timelines are dynamic** — removing a system from the internet flips Publicly Exposed to No and shifts the timeline back; a KEV addition shortens it.
- **Fix on system upgrade** — remediate at the vulnerable asset's next scheduled major upgrade or rebuild.

BOD 26-04 supersedes and revokes BOD 22-01 (2021-11-03) and BOD 19-02 (2019-04-29).

**Table 1 does not reproduce the KEV-assigned `dueDate`.** Across a 24-CVE sample of 26-04-era KEV entries reconciled against their published SSVC, 14 agreed with Table 1 under a publicly-exposed assumption, 9 disagreed, and 1 had no Vulnrichment record. CISA's own assignment reflects values at the time of addition and judgment this server cannot observe. The design treats the computed timeline and the assigned `dueDate` as two separate facts.

---

## Tools — detail

### Shared read limits

Five read tools accept positive integer counts up to the advertised hard ceiling of 1,000. `src/mcp-server/read-limits.ts` applies the workload cap before upstream or index work: 200 CVEs for `cisa_check_cve_status`, 50 for `cisa_get_ssvc`, and page sizes of 100, 50, and 30 for `cisa_search_kev`, `cisa_search_ics_advisories`, and `cisa_get_alerts` respectively. `CISA_CLAMP_OVERSIZED_INPUTS=true` is the default. Oversized CVE batches return the normalized remainder as `unprocessedIds` in input order; counts cover processed IDs only. Searches disclose the effective limit and use continuation for remaining matches. Each clamped request writes an info log and increments `mcp.cisa.input.normalized`, labeled by tool and input name.

All three paged tools treat an empty cursor string as an omitted cursor. Whitespace alone is invalid. ID inputs trim surrounding whitespace, normalize case and accept runs of spaces or underscores in place of hyphens before applying the canonical patterns. `decodeResourceParams` decodes resource parameters once, so `%20` works in a resource URI. `productIds` retain exact case-sensitive matching.

With `CISA_CLAMP_OVERSIZED_INPUTS=false`, all five tools instead throw non-retryable `read_limit_exceeded` (`ValidationError`) above their workload cap; resend within the cap. Values above 1,000 fail schema validation in either mode.

All eleven input date filters share real-calendar validation with field-specific recovery guidance. Previously accepted impossible YYYY-MM-DD strings (month/day zero, month 13–99, day 32–99, April/June/September/November 31, and February dates beyond the year's leap-day boundary) are rejected before querying. Valid Gregorian dates, including 2000-02-29 and 2024-02-29, omitted filters, and range-order errors retain their behavior. Output date schemas keep their existing pattern.

### Blank optional inputs and parameter aliases

All seven tools declare `annotations.readOnlyHint: true` and run on `@cyanheads/mcp-ts-core@^0.13.29`, where framework `blankAsUnset` is enabled by default for read-only tools:

- **Blank optional inputs (`blank_as_absent`).** Sending `""` on any optional or defaulted input reads as unset without altering the advertised `tools/list` `inputSchema` (no `""` union branches or per-field schema wrappers). `cursor: ""` restarts paging; `guid: ""` / `since: ""` / `cursor: ""` do not trip `conflicting_filters` on `cisa_get_alerts`; `changedFrom: ""` / `changedTo: ""` do not trigger change-window mode on `cisa_search_kev`; `vulnerabilityDetail: ""` reads as omitted `"full"`. Required fields (`topic`, `cveIds`, `advisoryId`), whitespace-only strings, nonblank malformed values, and blank list members (`[""]`) remain rejected, and a mixed blank + malformed call reports only the malformed field.
- **Cross-tool `inputAliases`.** Five tools declare unambiguous aliases for sibling-tool spellings without adding alias keys to `tools/list` `inputSchema`:

| Tool | Declared `inputAliases` (`alias → canonical`) |
|:---|:---|
| `cisa_search_kev` | `vendor → vendorProject`, `productQuery → product`, `cweId → cwe` |
| `cisa_search_ics_advisories` | `vendorProject → vendor`, `productQuery → product`, `cveIds → cves`, `cveId → cve`, `cweId → cwe` |
| `cisa_check_cve_status` | `cves → cveIds`, `cve → cveIds`, `cveId → cveIds` |
| `cisa_get_ssvc` | `cves → cveIds`, `cve → cveIds`, `cveId → cveIds` |
| `cisa_get_advisory` | `cveIds → cves`, `cve → cves`, `cveId → cves`, `product → productQuery` |

- **Case-style aliases and single-string CVE composition.** Framework `caseStyleAliases` folds `-`/`_` and casing across canonical keys and declared aliases (`Vendor`, `vendor_project`, `cve_id`, `CVE_ID`, `product_query`). Framework `string_as_array` wraps a lone nonblank string (without commas or line breaks) for an array target, composing with `CveIdInputSchema` separator and case normalization (`cveId: " cve_2025 55182 "` → `cveIds: ["CVE-2025-55182"]`). Comma-joined strings remain rejected.
- **Alias collisions.** Supplying an alias alongside its canonical key (including alias + blank canonical or blank alias + canonical) or multiple aliases for one target is rejected with `invalid_arguments` and an alias-collision hint naming the conflicting keys.
- **Intentional non-goals.** Rejected as unknown keys: `cve`, `cves`, `cveId`, and `q` on `cisa_search_kev` (exact CVE lookup is `cisa_check_cve_status`; `nameContains` is not full-text `q`); `nameContains` on `cisa_search_ics_advisories` (free text is `q`); `publishedFrom` and `dateAddedFrom` on `cisa_get_alerts` (rolling-window filter is `since`); `product` does not alias `productIds` on `cisa_get_advisory` (so `product` + `productIds` intersect cleanly); and `detail` does not alias `vulnerabilityDetail` on `cisa_get_advisory` (which shapes only the `vulnerabilities` section).

### `cisa_list_reference`

Implement first. No service dependency beyond in-process state, no network call, and it is the routing target for every recovery string, zero-hit notice, and resolver miss on this surface.

**Description**

> Look up field definitions and enumerated values used by the CISA tools. Topics cover the BOD 26-04 remediation timeline table and what each tier means, KEV record field definitions, the SSVC decision points CISA publishes, critical-infrastructure sector names as the advisory corpus spells them, advisory ID formats, CVSS severity bands, and data freshness. Call this before setting an enumerated search filter or when another tool's recovery hint points here. For suggestions from the current KEV catalog's free-text vendor and product labels, use cisa_search_kev.

| Param | Type | Notes |
|:---|:---|:---|
| `topic` | `z.enum(['directives','kev_fields','ssvc_values','sectors','advisory_id_formats','severity_bands','sources'])` | Required. Selects which reference block is returned. |

**Output**

`topic`, `title`, `summary`, `entries[]` (`{ key, label, description, values? }`), plus a topic-specific arm rendered on presence:

- `directives` → `timelineTable[]` (the 16 Table 1 rows, each `{ row, publiclyExposed, inKev, automatable, technicalImpact, timelineLabel, remediationTimelineDays, forensicTriageRequired }`), `definitions[]`, `supersedes[]`.
- `kev_fields` → includes `revisions` (values: `dueDate`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, `catalogMembership`), `removedOn`, `lastDueDate`, and updated `dateAdded` noting `cisagov/kev-data` tracking since `2025-01-27`.
- `ssvc_values` → includes `cveState` (`PUBLISHED`, `REJECTED`) and `coverage` explaining rejected CVE records.
- `sources` → `kev` (`catalogVersion`, `dateReleased`, `count`, `kevFreshness`, `kevHistory` `{ start, through, stale }`, `lastCheckedAt`, `lastModified`, `refreshCron`), `csafMirror` (`ready`, live `documentCount`, ingested high-water `checkpoint`, `lastSuccessfulCheckpoint`, `failedDocumentCount`, `syncStatus`, `lastCompletedAt`, and optional `unavailableReason` — `not_writable`, `read_only`, `missing_directory`, `not_a_directory`, or `not_a_database`; never the path), `vulnrichment` (`mode: 'on_demand'`, `cacheTtlSeconds`), `feeds` (`windowItems: 30` largest ceiling, `available[]` listing all six `{ feed, windowItems }` pairs, and `cached[]` per-feed `oldest`/`newest`/`fetchedAt`). `syncStatus: busy` is retryable; `partial` keeps applied rows readable while successful-completion markers stay unchanged.

`sources` reads in-process state only — the KEV snapshot, the mirror's `status()`, and cached feed windows. It makes no network call, which is what keeps it callable while another tool is failing. That is why `openWorldHint` is `false` for the whole tool.

**Errors** — none declared. Every topic is answerable from local state; a cold `sources` reports `ready: false` and `catalogVersion: null` rather than failing.

---

### `cisa_check_cve_status`

**Description**

> Check CVE IDs against the CISA Known Exploited Vulnerabilities catalog — up to 200 per call, served from a cached catalog snapshot at no upstream cost. Returns, per CVE, whether it is in KEV and if so the date added, the federal remediation due date, days remaining or days overdue, which binding operational directive the entry cites, the required action text, whether it is linked to ransomware campaigns, whether it falls in the three-day forensic-triage tier, CISA's own vendor and product labels, associated CWEs, reference URLs parsed from the entry's notes, and post-addition revisions (dueDate, requiredAction, knownRansomwareCampaignUse, forensicTriage, catalogMembership) tracked since 2025-01-27. Entries removed from the catalog return inKev false with removedOn and lastDueDate (plus prior revisions under full); a never-listed CVE returns bare inKev false, not an error. For a large batch, detail "summary" keeps only the triage fields — the deadline and overdue status, directive, ransomware and forensic-triage flags, and vendor and product labels (plus removedOn and lastDueDate on removed entries) — and drops the descriptive text, CWEs, references, and revisions, so a full batch stays compact. The CWE IDs returned chain directly into the cwe filter of cisa_search_kev and cisa_search_ics_advisories, and the parsed NVD reference gives the canonical record for scoring detail. For the reverse direction — which ICS advisories cover a CVE — pass it as cve to cisa_search_ics_advisories, or set inKev there to list the advisories covering any KEV CVE.

| Param | Type | Maps to | Notes |
|:---|:---|:---|:---|
| `cveIds` | `z.array(CveIdInputSchema).min(1).max(1000)` | local index lookup | Aliases: `cves`, `cve`, `cveId`. Up to 200 processed per call; larger accepted batches return `unprocessedIds` unless clamping is disabled. The schema normalizes separators, whitespace and case before checking the published KEV pattern. |
| `detail` | `z.enum(['full','summary']).default('full')` | output projection | `full` is the complete record plus `revisions` and the default. `summary` keeps eleven fields per in-KEV record (Decision 24) and drops prose, CWEs, references, and `revisions`; removed entries keep `removedOn` and `lastDueDate` without `revisions`. Never-listed results, the counts, and the `catalog`/`asOf`/`kevFreshness`/`kevHistory` enrichment are the same under both. |

**Output**

```
results[]:
  cveId, inKev
  # present when removed from KEV since 2025-01-27 (inKev: false)
  removedOn?, lastDueDate?
  # present when inKev
  dateAdded, dueDate, daysUntilDue, overdue
  directive            'BOD 26-04' | 'BOD 22-01' | null
  requiredAction, vulnerabilityName, shortDescription        # full only
  vendorProject, product
  knownRansomwareCampaignUse   'Known' | 'Unknown'
  forensicTriage               'Yes' | 'No'
  cwes[]                                                     # full only
  references[]: { kind: 'nvd'|'cisa'|'bod_guidance'|'forensic_triage'|'vendor'|'other',
                  label?, url }                              # full only
  notesCommentary?     prose segments of notes, verbatim     # full only
  kevUrl                                                     # full only
  revisions?[]         # full only (current or removed): { catalogVersion, changedOn,
                       # field, from, to }, oldest first; omitted when empty
foundCount, notFoundCount
unprocessedIds?          # normalized IDs beyond the first 200; resend these
```

`directive` is three-state on purpose: most entries (1,277 of 1,716 at catalog `2026.09.18`) cite no directive at all in their `requiredAction` or `notes`, and `null` is the honest value for those. Never infer 22-01 from an entry's age.

`notes` parsing (Decision 25): split on `;`, except a `;` that follows a URL with no space and does not open another URL — that one belongs to the URL (`…glibc.git;a=commitdiff;h=…`). A segment matching `^<Label>:\s*<url>` with a single URL yields `{ label, url }` with `kind` from the label (`BOD 26-04` → `bod_guidance`, `Forensics Triage Requirements` → `forensic_triage`, `CISA Mitigation Instructions` → `cisa`). From every other segment each URL becomes an unlabeled reference classified by host (`nvd.nist.gov/vuln/detail/` → `nvd`, `*.cisa.gov` → `cisa`, else `vendor`): comma runs split at a comma that opens another URL, and trailing `,` `.` `"` and an unbalanced `)` are trimmed. References keep notes order. A segment holding anything besides URLs, commas, and whitespace is also kept whole, URLs included, in `notesCommentary`.

**Enrichment**

| Key | Kind | When |
|:---|:---|:---|
| `kevFreshness` | `echo` | Always — `{ lastAttemptedAt, lastVerifiedAt, stale }` |
| `kevHistory` | `echo` | Always — `{ start: '2025-01-27', through, stale }` |
| `catalog` | `echo` | Always — `{ catalogVersion, dateReleased, count, fetchedAt }` |
| `asOf` | `echo` | Always — the UTC date `daysUntilDue` and `overdue` were computed against |
| `summaryNote` | label `Detail` | Only under `detail: "summary"` — "summary — in-KEV results omit requiredAction, vulnerabilityName, shortDescription, cwes, references, notesCommentary, kevUrl, and revisions (removed entries keep removedOn and lastDueDate but omit revisions). Call again with detail "full" to restore them." |
| `notice` | `notice` | Composes oversized-batch follow-up guidance and, when `foundCount === 0`, reports absence from KEV for the processed IDs (noting how many were previously listed and removed when applicable), explains the limits of that evidence, and routes SSVC questions to `cisa_get_ssvc`. |

**Errors**

| reason | code | when | recovery |
|:---|:---|:---|:---|
| `catalog_unavailable` | `ServiceUnavailable` (`retryable: true`) | No KEV snapshot is held and the fetch from cisa.gov failed | `The KEV catalog snapshot is not loaded yet; retry in a few seconds, or call cisa_list_reference with topic sources to see the current catalog state.` |

---

### `cisa_search_kev`

**Description**

> Search the CISA Known Exploited Vulnerabilities catalog across every entry in the cached snapshot. Filter by vendor or product using CISA's own labels, by name substring, by CWE, by the date an entry was added, by post-addition revision or removal date, by due date, by overdue status, by ransomware linkage, by the three-day forensic-triage tier, or by which binding operational directive the entry cites. Results are paged and sortable by due date or date added. Use detail "summary" to list and triage entries. If a vendor or product filter matches no entry on its own, look for current label suggestions in the notice. Use dateAddedFrom/dateAddedTo for additions and changedFrom/changedTo for post-addition revisions (dueDate, requiredAction, knownRansomwareCampaignUse, forensicTriage, catalogMembership) and removals tracked since 2025-01-27.

| Param | Type | Notes |
|:---|:---|:---|
| `vendorProject` | `z.string().trim().min(2).optional()` | Alias: `vendor`. Folded literal substring match (Decision 36) on CISA's own vendor label. |
| `product` | `z.string().trim().min(2).optional()` | Alias: `productQuery`. Folded literal substring match (Decision 36) on CISA's own product label. |
| `nameContains` | `z.string().min(2).optional()` | Strict token match over `vulnerabilityName` + `shortDescription`: normalize both sides (lowercase; the fifteen Latin-1/Latin Extended-A letters NFKD cannot decompose spelled the CLDR Latin-ASCII way, `ß`→`ss`, `æ`→`ae`, `ø`→`o`, `þ`→`th`, `ł`→`l` and the rest (Decision 35); NFKD with combining marks stripped; every character outside `a-z0-9` becomes a separator), require every query token to appear. Tokens of `<= 3` characters match only at the start of a folded word or an internal CamelCase suffix (`camelCaseBoundaries` + `addShortPrefixes`, avoiding mid-word false positives while preserving `RCE`, `iOS`, `DoS`, `APIs`, `VMware`, `IPv4`, `SMBv3`, `OpenSSL`); tokens of `>= 4` characters match anywhere. Pure ASCII-letter words of `>= 3` letters also match their regular singular/plural form as a whole folded word via `wordNumberVariants` (3-letter words ending in `-s` and `UNPAIRED_NUMBER_WORDS` stay single-form). A value that leaves no token — punctuation, whitespace, only letters that fold to nothing in `a-z` — throws `empty_search_text` from the service after the length check (Decision 26). When some tokens survive, `queryTokens` also reports each word that lost a letter or digit to the fold, and the search runs on the survivors with a notice naming what was dropped and what was searched. No fuzzy fallback. |
| `cwe` | `CweIdInputSchema.optional()` | Alias: `cweId`. Exact match against any member of `cwes[]` after ID normalization. |
| `cveIdPrefix` | `CveIdPrefixInputSchema.optional()` | A year prefix also accepts a trailing separator. `CVE-2026-` and `cve_2026` both select `CVE-2026`. |
| `dateAddedFrom` / `dateAddedTo` | `CalendarDateInputSchema.optional()` (`z.iso.date()`) | Inclusive, real calendar dates in YYYY-MM-DD. |
| `changedFrom` / `changedTo` | `CalendarDateInputSchema.optional()` (`z.iso.date()`) | Inclusive, real calendar dates in YYYY-MM-DD. Tracked from `2025-01-27` via `cisagov/kev-data`; matches revised current entries (requiring at least one revision inside `[changedFrom, changedTo]`) and returns date-filtered `removed[]` entries alongside `results`. |
| `dueBefore` / `dueAfter` | `CalendarDateInputSchema.optional()` (`z.iso.date()`) | Inclusive, real calendar dates in YYYY-MM-DD. |
| `overdue` | `z.boolean().optional()` | `dueDate` strictly before the echoed `asOf` date. |
| `ransomware` | `z.boolean().optional()` | `true` selects `knownRansomwareCampaignUse === 'Known'`. |
| `forensicTriage` | `z.boolean().optional()` | `true` selects `forensicTriage === 'Yes'`, the BOD 26-04 three-day forensic-triage tier. |
| `directive` | `z.enum(['BOD 26-04','BOD 22-01','none']).optional()` | `none` selects entries citing neither. |
| `sortBy` | `z.enum(['dueDate','dateAdded']).default('dateAdded')` | |
| `order` | `z.enum(['asc','desc']).default('desc')` | |
| `limit` | `z.number().int().min(1).max(1000).default(25)` | Effective page size at most 100 under shared read limits. |
| `cursor` | `z.string().optional()` | Binds the offset to KEV search, its effective filters and sort order. The current request chooses the page size and projection. Legacy cursors retain their original offset behavior. |
| `detail` | `z.enum(['full','summary']).default('full')` | `full` preserves every record field (with `revisions` filtered to `[changedFrom, changedTo]` when set); `summary` reuses the eleven-field projection from `cisa_check_cve_status`. The current request selects detail independently of the cursor. |

All filters AND together. Every one is applied against the complete snapshot, never a page.

**Output** — `results[]` (the same record shape as `cisa_check_cve_status`), `removed?[]` (`{ cveId, removedOn, lastDueDate }`, present only when `changedFrom` or `changedTo` is set, filtered by date only excluding CVEs currently back in the catalog, outside `results` pagination), `cursor?`, `hasMore`.

**Enrichment**

| Key | Kind | When |
|:---|:---|:---|
| `kevFreshness` | `echo` | Always — `{ lastAttemptedAt, lastVerifiedAt, stale }` |
| `kevHistory` | `echo` | Always — `{ start: '2025-01-27', through, stale }` |
| `totalCount` | `total` | Always — matches before paging. `ctx.enrich.total()` writes `totalCount`, not `total` |
| `truncated`, `shown`, `cap` | `truncated` | When the `limit` cap was hit. `ctx.enrich.truncated()` writes these three fields, not a single nested `{ shown, cap }` object |
| `catalog` | `echo` | Always |
| `asOf` | `echo` | Always — a server-applied default that changes what `overdue` and `daysUntilDue` mean |
| `appliedFilters` | `echo` | Always — the filters as the server parsed them |
| `snapshotCaveat` | `notice` | When `dateAddedFrom` is set — "dateAddedFrom filters catalog additions only. To find entries revised (dueDate, requiredAction, knownRansomwareCampaignUse, forensicTriage, or catalogMembership) or removed after addition, filter by changedFrom and/or changedTo (tracked since 2025-01-27)." |
| `summaryNote` | label `Detail` | Only under `detail: "summary"`; names the omitted fields and explains how to request `full`, using the same text as `cisa_check_cve_status`. |
| `notice` | `notice` | Composed once, because `notice` is last-wins across enrich calls (`truncated()` included). Non-final pages name the cursor, suggest a larger limit only below 100, and disclose requested/applied limits when clamped. Dropped-word and zero-hit notices (including pre-`2025-01-27` `changedTo`, post-`through` `changedFrom`, and removed-in-window notes) remain intact. Final pages carry no capped-page instruction. |

Zero-hit notice fragments (Decision 26). On a zero-hit result only, `KevCatalogService.filterCounts` makes one extra pass over the snapshot recording, per applied filter, the entries it matches alone and the entries that fail it and nothing else — what dropping it restores. Fragments key on those counts, the loaded snapshot, `kevHistory`, and the echoed `asOf`; the counts they print come from the snapshot:

| Condition | Fragment |
|:---|:---|
| `changedTo < '2025-01-27'` | Discloses that KEV revision and removal history begins on `2025-01-27`, so earlier changes cannot be established. |
| `changedFrom > kevHistory.through` | Discloses the latest date currently tracked in `kevHistory.through`. |
| `vendorProject` or `product` matches nothing alone | Suggest up to `MAX_LABEL_SUGGESTIONS = 10` exact labels sharing a folded word with the input. Count entries matching the other filters, using the full catalog when that set is empty. Order labels by shared words, then entry count, then label. When more than 10 match, append `labelOverflowNotice` (singular/plural wording). If none share a word, suggest `nameContains`. |
| `cwe` matches nothing alone | "No KEV entry carries CWE-X. N of M entries carry an empty cwes array, so a CWE filter excludes them regardless of relevance." — N and M from the snapshot |
| Only `changedFrom`/`changedTo` miss while `removed.length > 0` | "No currently listed KEV entry has a revision matching …" followed by a note reporting the count of removed entries listed in `removed`. |
| Any other filter matches nothing alone | "cveIdPrefix=CVE-2099 matches no entry on its own — relax or drop it." |
| Exactly one filter matches nothing alone, beside other filters | "Dropping cveIdPrefix restores N entries." — or, when the other filters also match nothing together, "Dropping cveIdPrefix alone restores nothing: the other filters match no entry together either." Every entry fails that filter, so its drop-one count is exactly what the rest match together |
| `overdue: true` with `dueAfter` on or after `asOf` | "overdue and dueAfter are contradictory as given: overdue selects due dates before ASOF, and dueAfter=D excludes all of them — relax one." |
| `directive` with a `dateAdded` window outside the dateAdded range of the entries citing it | "Entries citing BOD 26-04 were added from FIRST through LAST; the dateAdded window falls outside that range." — FIRST and LAST from the snapshot |
| Every filter matches alone; at least one removal restores results | "Every filter matches entries on its own; dropping overdue restores N entries, dropping vendorProject restores M entries." |
| Every filter matches alone; no single removal restores a result | "Every filter matches entries on its own, but no single filter explains the miss — only relaxing two or more of them together restores a result." |
| No filter applied (an empty snapshot) | "The loaded KEV catalog snapshot holds no entries. Call cisa_list_reference with topic sources to check its state." |

**Errors**

| reason | code | when | recovery |
|:---|:---|:---|:---|
| `catalog_unavailable` | `ServiceUnavailable` (`retryable: true`) | No snapshot held and the fetch failed | `The KEV catalog snapshot is not loaded yet; retry in a few seconds, or call cisa_list_reference with topic sources to see the current catalog state.` |
| `invalid_cursor` | `InvalidParams` | Malformed cursor or a scoped cursor for another tool, filter set or sort | Omit the cursor to restart, or resume with the original query. |
| `invalid_date_range` | `ValidationError` | A `From` bound is later than its `To` bound | `Swap the range bounds so the From date is not later than the To date, then call this tool again.` |
| `search_text_too_long` | `ValidationError` (non-retryable) | `nameContains` exceeds 512 UTF-16 code units | Shorten the named field. |
| `empty_search_text` | `ValidationError` | `nameContains` has no usable token or a vendor or product filter is empty after folding | Use a searchable term or omit the filter. |

---

### `cisa_get_ssvc`

**Description**

> Fetch the SSVC decision points CISA publishes per CVE as a CVE Authorized Data Publisher — Exploitation, Automatable, and Technical Impact — along with the CVSS score and CWE CISA contributes where present, and compute the BOD 26-04 remediation timeline those values imply for the asset exposure you supply. The computed timeline applies CISA's published decision table to CISA's published decision points and your stated exposure; it is not a compliance determination and it is not CISA's own due-date assignment, which is reported separately when the CVE is in KEV and can differ. Not every CVE is enriched — a miss or rejected CVE returns found false with guidance (and cveState/rejectedReason when present) rather than an error. Call cisa_list_reference with topic ssvc_values for the decision-point vocabulary.

| Param | Type | Notes |
|:---|:---|:---|
| `cveIds` | `z.array(CveIdInputSchema).min(1).max(1000)` | Aliases: `cves`, `cve`, `cveId`. Up to 50 processed; larger accepted batches return normalized `unprocessedIds` unless clamping is disabled. Each uncached CVE needs a separate upstream fetch, with six workers awaited through `Promise.all`. |
| `assetExposure` | `z.enum(['publicly_exposed','not_publicly_exposed','unknown']).default('unknown')` | The one decision point only the caller can answer. `unknown` returns both arms so the agent can see the spread without guessing. |

`In the KEV` is read from this server's local KEV snapshot, never from the caller. `Automatable` and `Technical Impact` come from Vulnrichment. Those three plus `assetExposure` are the complete input set for the Table 1 lookup.

**Output**

```
results[]:
  cveId, found, outcome   # ssvc | not_found | no_cisa_container |
                          # no_ssvc_metric | fetch_failed
  cveState?               # verbatim cveMetadata.state (e.g. PUBLISHED | REJECTED)
  rejectedReason?         # containers.cna.rejectedReasons when REJECTED (English preferred,
                          # distinct paragraphs joined by \n\n)
  # present when found
  exploitation          'none' | 'poc' | 'active' | <other, passed through>
  automatable           'yes' | 'no' | <other, passed through>
  technicalImpact       'partial' | 'total' | <other, passed through>
  ssvcVersion, ssvcTimestamp, ssvcRole
  cvss?: { version, baseScore, baseSeverity, vectorString }
  cwes[]: { cweId, description }
  inKev
  bod2604?:             # only for supported Automatable and Technical Impact
    timelines[]: { assetExposure, tableRow, timelineLabel,
                   remediationTimelineDays,      # 3 | 14 | 60 | null
                   forensicTriageRequired }
    basis        # 'CISA BOD 26-04 Appendix A, Table 1'
    caveat       # fixed disclaimer string, see below
  kevAssigned?: { dateAdded, dueDate, daysFromAdd, forensicTriage, directive }
  assignmentAgrees?     # bool, comparable timelines, stated exposure, and explicit BOD 26-04 citation
  sourceUrl
  # present on misses, rejected CVEs without SSVC, failed lookups, or unsupported computation inputs
  guidance
foundCount, notFoundCount, failedCount
unprocessedIds?         # normalized IDs beyond the first 50; resend these
```

`remediationTimelineDays` is `null` for rows 15 and 16, whose timeline is "Fix on system upgrade" — a condition, not a day count. `timelineLabel` carries the directive's own wording verbatim.

`caveat`, fixed text: *"This timeline is CISA's published decision table applied to CISA's published decision points and the asset exposure supplied in the request. It is not a compliance determination, and it is not CISA's assigned KEV due date."*

`assignmentAgrees` compares the day count and forensic-triage requirement. Either mismatch gives `false`. Comparison requires stated exposure, a computed timeline, an assigned forensic-triage value of `Yes` or `No`, and an explicit BOD 26-04 citation in the KEV entry. If exposure is stated and a timeline and assignment exist but the entry lacks that citation, the result carries both and says agreement was not assessed.

Recognized SSVC values are normalized case-insensitively at parsing and when reading retained cache entries. Unsupported Automatable or Technical Impact values retain `found: true`, `outcome: 'ssvc'`, the published decision points, CVSS, CWEs, provenance, and KEV assignment, but omit `bod2604` and `assignmentAgrees` with guidance on both response surfaces. Unsupported Exploitation passes through verbatim and does not prevent computation because it does not select a Table 1 row.

`found` is true only for `outcome: 'ssvc'`. `notFoundCount` counts confirmed absence (`not_found`, `no_cisa_container`, `no_ssvc_metric`, including rejected CVEs without SSVC); `failedCount` counts `fetch_failed`, where SSVC availability is unknown. These three counts sum to `results.length`, excluding `unprocessedIds`. CVSS and CWE data may still be present under `no_ssvc_metric`.

Miss `guidance`, per outcome:

| Outcome / State | Guidance |
|:---|:---|
| 404 from Vulnrichment | "CISA has published no enrichment record for this CVE. Call cisa_check_cve_status to see whether it is in KEV, which carries its own remediation deadline independent of SSVC." |
| Record exists, `cveState === 'REJECTED'` without SSVC (with `rejectedReason`) | "This CVE record is REJECTED and carries no SSVC decision points. See rejectedReason for retraction details or any replacement CVE ID." |
| Record exists, `cveState === 'REJECTED'` without SSVC (no reason published) | "This CVE record is REJECTED and carries no SSVC decision points. No rejection reason was published in the CVE record." |
| Record exists, no CISA-ADP container (non-rejected) | "The CVE record exists but carries no CISA-authored enrichment container, so no SSVC decision points are available. Call cisa_check_cve_status for KEV status." |
| CISA-ADP container with no SSVC metric (non-rejected) | "CISA has enriched this CVE with CVSS or CWE data but has not published SSVC decision points for it. The CVSS and CWE values returned are what is available." |

**Enrichment**

| Key | Kind | When |
|:---|:---|:---|
| `kevFreshness` | `echo` | Always — `{ lastAttemptedAt, lastVerifiedAt, stale }` |
| `echo` | `echo` | Always — `{ assetExposure, requested }`; `requested` is the submitted batch size, including `unprocessedIds`. Result totals still cover processed IDs only. |
| `notice` | `notice` | Composes unprocessed-ID follow-up guidance, failed-lookup retry guidance, and lagging-timestamp warnings. When `foundCount === 0 && failedCount === 0` and at least one miss is non-rejected, reports that none of the processed CVEs carry published SSVC decision points — separating rejected vs unenriched counts when rejected CVEs are also present, and omitting the incomplete-coverage notice entirely when every miss is `REJECTED`. |

**Errors**

| reason | code | when | recovery |
|:---|:---|:---|:---|
| `catalog_unavailable` | `ServiceUnavailable` (`retryable: true`) | No KEV snapshot is available and the load failed | Retry or check `cisa_list_reference` with `topic: "sources"`. |
| `enrichment_source_unavailable` | `ServiceUnavailable` (`retryable: true`) | Every processed per-CVE fetch failed, including rejected HTTP responses | `The CISA enrichment source is unreachable; retry in a few minutes, or call cisa_check_cve_status which serves from a cached catalog and needs no network.` |

A partial failure is a result: successful lookups return normally and failed ones report `found: false`, `outcome: 'fetch_failed'`, and safe retry guidance without raw upstream error text. Failures are not cached. Caller cancellation propagates instead of becoming a failed lookup. A batch containing any failed lookup never receives the notice claiming that none carry published SSVC decision points.

---

### `cisa_search_ics_advisories`

**Description**

> Search the CISA industrial control system advisory corpus — every CSAF 2.0 advisory covering PLC, HMI, SCADA, building-automation, and medical-device products from 2010 onward. Filter by vendor, product, CVE, CWE, CVSS range, severity band, critical-infrastructure sector, advisory series, CISA release date, CSAF revision date, or whether an advisory covers a CVE in the CISA Known Exploited Vulnerabilities catalog. Full-text search covers advisory titles and summaries, vendor and product names, originating vendor advisory reference summaries, vulnerability summary and description notes, and CWE names. Sector filtering reaches only advisories that carry a sector note — coverage is near-zero before 2017 (only rare revised advisories such as ICSA-12-349-01 and ICSA-15-335-03 carry one), partial 2017 through 2022, and complete from 2023; the response reports how many documents a sector filter can never match. Returns advisory IDs for cisa_get_advisory, the CVEs and CWEs each advisory covers, which CVEs are in KEV, and the source URL and attribution every advisory response carries.

| Param | Type | Notes |
|:---|:---|:---|
| `q` | `z.string().min(2).optional()` | Searches titles, vendors, products, product families, originating vendor bulletin summaries, advisory summaries, vulnerability summary and description notes, and CWE names. Pure ASCII-letter words of `>= 3` letters expand via `wordNumberVariants` (`src/services/search-text.ts`) into canonically sorted FTS5 `OR` groups (e.g., `("pump" OR "pumps")`) so singular and plural queries share identical expressions, BM25 rankings, and cursor scopes; 3-letter words ending in `-s` and `UNPAIRED_NUMBER_WORDS` stay single-form. FTS5 combines quoted tokens/groups with AND and ignores punctuation-only tokens. A query with no usable token throws `empty_search_text` (Decision 20). CVE and CWE identifiers receive exact-filter guidance. CISA advisory IDs route to `cisa_get_advisory`. |
| `vendor` | `z.string().trim().min(2).optional()` | Alias: `vendorProject`. Literal substring of `vendorsFolded` (Decision 36). Vendor aliases such as `GE` and `General Electric` remain distinct. |
| `product` | `z.string().trim().min(2).optional()` | Alias: `productQuery`. Literal substring of `productsFolded`, including product families. |
| `cve` | `CveIdInputSchema.optional()` | Alias: `cveId`. Exact membership in the advisory's CVE set, via an indexed junction table. The schema normalizes ID separators, case and surrounding whitespace. |
| `cves` | Array of 1–1,000 CVE IDs, optional | Alias: `cveIds`. Match any supplied ID in the same junction. A scalar `cve` contributes the first ID in the union. Other filters still AND together. |
| `cwe` | `CweIdInputSchema.optional()` | Alias: `cweId`. Exact membership in `advisory_cwes`, the same schema as `cisa_search_kev`'s `cwe`; separators, case and surrounding whitespace normalize at the schema, and ingest stores the uppercase form. On an index an older ingest built (`ingestContentVersion < 1`), a `cwe` result is disclosed as possibly incomplete (Decision 19). |
| `inKev` | `z.boolean().optional()` | `true` keeps advisories covering at least one CVE in the KEV snapshot, `false` those covering none — evaluated in SQL over full `advisory_cves` membership, so paging and `totalCount` stay correct (Decision 22). |
| `cvssMin` / `cvssMax` | `z.number().min(0).max(10).optional()` | Against the advisory's computed `maxCvss`. |
| `severity` | `z.enum(['NONE','LOW','MEDIUM','HIGH','CRITICAL']).optional()` | Band of `maxCvss`. |
| `sector` | `z.enum([…16 canonical sectors…, 'Multiple']).optional()` | Matches the normalized sector set. |
| `series` | `z.enum(['ICSA','ICSMA']).optional()` | ICSA, or ICSMA medical-device advisories, a small minority (188 of 3,937 at the 2026-09-24 checkpoint). The description states no count (Decision 34). |
| `publisher` | `z.enum(['coordinator','other']).optional()` | `coordinator` = CISA-authored, `other` = republished vendor advisory, over a quarter of the corpus (1,069 of 3,937 at the 2026-09-24 checkpoint). |
| `publishedFrom` / `publishedTo` | `CalendarDateInputSchema.optional()` (`z.iso.date()`) | Against `published` (CISA's release date derived from the advisory ID via `advisoryIdDate()`, falling back to `initialReleaseDate` only when the ID day is out of range); real calendar dates in YYYY-MM-DD. Can be later than `revised` on some upstream documents (e.g., `ICSA-25-182-02`). |
| `revisedFrom` / `revisedTo` | same | Against `revised` (CSAF `tracking.current_release_date`). Can precede `published`. |
| `sortBy` | `z.enum(['relevance','published','revised','maxCvss']).default('revised')` | `relevance` requires `q` and uses FTS5 bm25. `published` orders by CISA release date (`published`). |
| `order` | `z.enum(['asc','desc']).default('desc')` | |
| `limit` | `z.number().int().min(1).max(1000).default(20)` | Effective page size at most 50 under shared read limits. |
| `cursor` | `z.string().optional()` | Binds the offset to the advisory query and sort. The current request sets the page size. Legacy cursors retain their original offset behavior. |

**Output**

```
results[]:
  advisoryId, title, series
  vendors[]                  # up to 10, plus vendorCount
  vendorAdvisories?[]         # { summary?, url }, originating references on republished advisories
  vendorCount, productCount
  cves[]                     # up to 20, plus cveCount
  cwes?[]                    # up to 20 distinct CWE IDs in ascending numeric order
                             # (active `cwe` filter pinned into slot 20 if past 20);
                             # omitted when index predates CWE indexing (< v1)
  cweCount?                  # distinct CWE IDs across the advisory; omitted < v1
  matchedCves?[]             # requested CVEs in this advisory, in request order
  cveCount
  kevCves?[]                 # every KEV-listed CVE, from full membership; [] when
                             # none, absent when KEV could not be evaluated
  maxCvss?: { score, severity, version, severityDerived }
  sectors[]                  # normalized canonical names
  sectorsRaw?                # the note text verbatim, when present
  published                  # CISA release date from advisory ID (YYYY-MM-DD, fallback initialReleaseDate)
  initialReleaseDate         # CSAF tracking.initial_release_date verbatim (ISO 8601)
  revised                    # CSAF tracking.current_release_date (ISO 8601)
  revision, publisherCategory
  url                        # cisa.gov web version
  csafUrl                    # raw CSAF JSON
  attribution                # see Licensing
unmatchedCves?               # requested IDs absent index-wide, only on complete coverage
cursor?, hasMore
```

`maxCvss` is computed as the maximum `baseScore` across every `vulnerabilities[].scores[].cvss_v3|cvss_v2` entry — `document.aggregate_severity` exists on only 52 of 3,926 documents (2026-09-17 checkpoint) and is never relied on. For a `cvss_v2`-only advisory the upstream carries no `baseSeverity`, so the band is derived from the CVSS v2 thresholds and flagged `severityDerived: true`. An advisory with no structured CVSS score has no `maxCvss` (3 at the 2026-09-24 checkpoint; `cvssCoverage` reports the live figure).

`published` carries CISA's release date derived from the advisory ID (`advisoryIdDate()`, `YYYY-MM-DD`, falling back to `initialReleaseDate` only if the ID day-of-year is out of range), while `initialReleaseDate` preserves CSAF `tracking.initial_release_date` verbatim (often the originating vendor date on republished advisories). `revised` carries `tracking.current_release_date`. On some upstream documents (such as `ICSA-25-182-02`) where CISA published under a later ID date than the embedded CSAF `current_release_date`, `published > revised` can occur.

Per-result `cwes` and `cweCount` come from a single batch query against `advisory_cwes` whenever the index is at `ingestContentVersion >= CWE_INGEST_CONTENT_VERSION` (`1`). CWEs are sorted ascending by numeric suffix (`compareCweIds`), capped at `CWE_PREVIEW = 20`, and when a `cwe` filter matched past slot 20 it replaces slot 20 while preserving ascending order. On a stale index predating CWE indexing (`< 1`), `cwes` and `cweCount` are omitted with an unconditional notice (whether or not `cwe` was passed).

For advisories with `publisherCategory: "other"`, `vendorAdvisories` returns document-level `self` references with HTTP(S) URLs outside CISA's site and CSAF repository. Duplicate summary and URL pairs collapse. Only the summaries enter FTS. A `q` search on an index with ingest content older than version 4 reports incomplete vendor advisory coverage and withholds zero-hit diagnostics that depend on `q`.

**KEV membership.** 117 KEV CVEs appear in 108 of the 3,926 advisories (catalog `2026.09.21`). `kevCves` comes from each result's complete `advisory_cves` rows — the same rows the 20-CVE preview is cut from, so it costs no extra query — which matters: 16 of the 108 carry a KEV CVE past their 20th CVE alphabetically (ICSA-25-226-07's four sit at positions 358–391 of 486). With `inKev` set the handler awaits the KEV snapshot and a load failure throws `catalog_unavailable`. Without it the handler reads only a snapshot already in memory: when none is held, results omit `kevCves` (never `[]`) and a notice says KEV membership was not evaluated — the search never fails, and never waits, on a KEV outage it did not ask about (Decision 22).

**Enrichment**

| Key | Kind | When |
|:---|:---|:---|
| `kevFreshness` | `echo` | When a KEV snapshot was read (`inKev` set, or snapshot already held in memory) |
| `totalCount` | `total` | Always — `ctx.enrich.total()` writes `totalCount`, not `total` |
| `truncated`, `shown`, `cap` | `truncated` | Cap hit — `ctx.enrich.truncated()` writes these three fields separately |
| `appliedFilters` | `echo` | Always. With `inKev` set it also carries `kevCatalogVersion`, the KEV snapshot the filter ran against |
| `mirror` | `echo` | Always — `{ documentCount, checkpoint, lastRefreshedAt }` |
| `sectorCoverage` | `notice` | Whenever `sector` is set — "729 of 3,937 advisories carry no sector note and cannot match a sector filter. Coverage is near-zero before 2017 (only rare revised advisories such as ICSA-12-349-01 and ICSA-15-335-03 carry one), partial 2017 through 2022, and complete from 2023; almost every pre-2017 advisory is excluded by this filter regardless of which sectors it affects." The figures come from the search transaction, thousands-grouped, and follow applied row mutations, including partial syncs (Decision 34); these are the 2026-09-24 checkpoint's |
| `cvssCoverage` | `notice` | Whenever `cvssMin`, `cvssMax`, or `severity` is set — "392 advisories score only in CVSS v2, where the upstream publishes no severity label and the band is derived. 3 advisories carry no CVSS score and cannot match a score filter." — read the same way |
| `notice` | `notice` | Composed once because `notice` is last-wins across enrich calls (`truncated()` included). Non-final pages name the cursor, suggest a larger limit only below 50, and disclose requested/applied limits when clamped. Zero-hit fragments, incomplete-`cwe` / omitted-`cwes` disclosures, incomplete-`q` disclosures, and unavailable KEV membership notices remain intact. Final pages carry no capped-page instruction. |

On a zero-hit result, `CsafMirrorService.search()` runs one aggregate query over `ics_advisories` using the same filter predicates as the search (Decision 33). It counts the advisories each filter matches alone and how many would return if that filter were dropped. The page, totals, filter counts, exact identifier membership, failed-document count and applicable sector or score coverage share one SQLite read transaction. The `mirror` enrichment reports sync status separately.

When any document failed to index, the notice limits its claims to indexed advisories, retains the filter recovery counts and directs callers to check `cisa_list_reference` topic `sources`. The following examples assume complete coverage unless stated otherwise.

| Condition | Fragment |
|:---|:---|
| `vendor` or `product` matches nothing alone | Suggest up to `MAX_LABEL_SUGGESTIONS = 10` original labels that share a folded word, with thousands-grouped distinct advisory counts under the other filters first (identifying any fallback to the whole index) and `labelOverflowNotice` singular/plural overflow wording when more than 10 match. |
| `sector` matches nothing alone | "sector=X matches no advisory on its own. Sector coverage is near-zero before 2017 (only rare revised advisories carry one), and an advisory with no sector note never matches a sector filter; sectorCoverage gives the count." |
| `series: 'ICSMA'` matches nothing alone | "ICSMA covers medical devices, and no advisory in the index is in that series. Drop the series filter to include ICSA." |
| `cve` matches nothing alone | "No ICS advisory covers that CVE; call cisa_check_cve_status to see whether it is in KEV instead." |
| `cwe` matches nothing alone, index current | "No ICS advisory lists that CWE on any of its vulnerabilities. CWE IDs match exactly — a parent class such as CWE-20 does not match its children. Call cisa_search_kev with the same cwe to check the KEV side." |
| `inKev: true` matches nothing alone | "No advisory in the index covers a CVE in the loaded KEV catalog snapshot; drop inKev to see advisories regardless of KEV status." |
| Any other filter matches nothing alone | "cvssMax=1 matches no advisory on its own — relax or drop it." — several: "q=X, product=Y each match no advisory on their own — relax or drop them." |
| Exactly one filter matches nothing alone, beside other filters | "Dropping cve restores 1,046 advisories." — or, when the other filters also match nothing together, "Dropping cve alone restores nothing: the other filters match no advisory together either." |
| Every filter matches alone; at least one removal restores results | "Every filter matches advisories on its own; dropping cwe restores 6 advisories, dropping publishedTo restores 282 advisories." |
| Every filter matches alone; no single removal restores a result | "Every filter matches advisories on its own, but no single filter explains the miss — only relaxing two or more of them together restores a result." |
| `cwe` matches nothing alone on a stale index | Withheld: `cwe` is never named, and neither count sentence is printed, because a partial `advisory_cwes` makes both unreliable. Other filters that match nothing are still named; the incomplete-`cwe` disclosure explains the rest. |
| Nothing else applies | "No advisory matches. Relax the narrowest filter, or call cisa_list_reference with topic sources to check the state of the index." |

Measured at the 2026-09-24 checkpoint (3,937 advisories), the count query adds to a zero-hit search, on better-sqlite3 3.53 under Node / `bun:sqlite` 3.54: `cve` alone (the fastest zero-hit, 0.06 ms of search) +0.6 / +0.6 ms; `{ cwe, publishedTo }` +1.8 / +4.7 ms; `{ vendor, cve }` +1.4 / +4.2 ms; all sixteen filters +17 / +23 ms. `vendor`/`product` text matching dominates; a non-zero search never runs it.

**Errors**

| reason | code | when | recovery |
|:---|:---|:---|:---|
| `mirror_not_ready` | `ServiceUnavailable` (`retryable: true`) | The advisory mirror has no settled, readable seed | `The ICS advisory index is still building; call cisa_list_reference with topic sources to check its progress, then retry this search.` |
| `mirror_busy` | `ServiceUnavailable` (`retryable: true`) | A SQLite busy/locked failure prevents opening the index | Retry this search shortly; `cisa_list_reference` topic `sources` reports the temporary busy state. |
| `mirror_unavailable` | `ConfigurationError` | The index store cannot be opened: not writable, read-only, a missing directory, a path through a file, or a file that is not a SQLite database | `The ICS advisory index cannot be opened at its configured location; the server operator must set CISA_CSAF_MIRROR_PATH to a writable path and restart. Retrying will not help, but cisa_check_cve_status, cisa_search_kev, cisa_get_ssvc, and cisa_get_alerts still work.` |
| `invalid_cvss_range` | `ValidationError` | `cvssMin` exceeds `cvssMax` | `Set cvssMin to a value no greater than cvssMax, then call this tool again.` |
| `invalid_date_range` | `ValidationError` | A `From` bound is later than its `To` bound | `Swap the range bounds so the From date is not later than the To date, then call this tool again.` |
| `relevance_sort_without_query` | `ValidationError` | `sortBy` is `relevance` but `q` was not supplied — there is no bm25 rank to sort by | `Add a q value to sort by relevance, or choose a different sortBy such as revised, published, or maxCvss.` |
| `invalid_cursor` | `InvalidParams` | Malformed cursor or a scoped cursor for another tool, filter set or sort | Omit the cursor to restart, or resume with the original query. |
| `search_text_too_long` | `ValidationError` (non-retryable) | `q`, `vendor` or `product` exceeds 512 UTF-16 code units | Shorten the named field. |
| `empty_search_text` | `ValidationError` | `q` has no usable token or a vendor or product filter is empty after folding | Use a searchable term or omit the filter. |
| `catalog_unavailable` | `ServiceUnavailable` (`retryable: true`, thrown by the KEV service) | `inKev` is set, no KEV snapshot is held, and the fetch from cisa.gov failed | `The KEV catalog snapshot is not loaded yet; retry in a few seconds, drop inKev to search without it, or call cisa_list_reference with topic sources to see the catalog state.` |

---

### `cisa_get_advisory`

**Description**

> Read one CISA industrial control system advisory with product definitions, relationship references, per-CVE CVSS scores, vectors and CWE, vendor remediations, flags, threats, document notes, sectors and revision history. Large advisories return a section outline with estimated byte sizes and CVE IDs. Re-call with sections, cves for named vulnerabilities, or vulnerabilityDetail "summary" for a compact per-CVE triage view (max score, severity, KEV status, remediation categories). Select definitions with a literal productQuery or exact case-sensitive productIds from product status, scores, remediations, flags or threats; when returning vulnerabilities, either selector narrows that evidence to matching products. Relationships do not expand components. Every response reports local index sync timestamps, and every hit includes source URLs, attribution, any indexed sibling IDs, and best-effort KEV membership when the KEV snapshot is loaded. Find advisory IDs with cisa_search_ics_advisories.

| Param | Type | Notes |
|:---|:---|:---|
| `advisoryId` | `AdvisoryIdInputSchema` | Accepts a single revision letter or a numeric suffix such as `ICSA-16-231-01-0`. The input schema normalizes separators after `normalizeAdvisoryId` trims, strips a trailing `.json` and uppercases the ID. The advertised pattern stays canonical (Decision 11). |
| `sections` | `z.array(z.enum(['advisory','summary','notes','products','vulnerabilities','revisionHistory','references','acknowledgments'])).optional()` | Without selectors, an omitted or empty list requests the whole document or its outline. With selectors (`cves`, `productIds`, `productQuery`, or `vulnerabilityDetail: "summary"`) it requests their target sections. |
| `cves` | `z.array(CveIdInputSchema).optional()` | Aliases: `cveIds`, `cve`, `cveId`. Narrows `vulnerabilities` to the entries carrying these CVEs, in document order (Decision 23). Alone it selects `vulnerabilities`; with `sections`, the list must include it or the handler throws `cves_need_vulnerabilities_section`. An ID the advisory does not cover throws `unknown_cve` naming it. Case and whitespace normalize as in `cisa_check_cve_status`; duplicates collapse; an empty array behaves as omitted, like an empty `sections`. |
| `productIds` | `z.array(z.string().trim().min(1)).optional()` | Exact, case-sensitive IDs. Validate every ID before intersecting with the query. Duplicate inputs collapse and an empty list has no effect. |
| `productQuery` | `z.string().trim().min(2).optional()` | Alias: `product`. Folded literal substring of a product name or family, a full definition name or a string value at any depth in parsed `identificationHelper`. Keys and JSON syntax do not participate. |
| `vulnerabilityDetail` | `z.enum(['full','summary']).default('full')` | `summary` projects each vulnerability into a compact triage object (`AdvisoryVulnerabilitySummarySchema`) and implies `vulnerabilities` (bypassing `outlineOnOverflow`). When explicit `sections` omits `"vulnerabilities"`, throws `vulnerability_detail_needs_vulnerabilities_section`. When combined with `productIds` or `productQuery`, `scopeEvidence` narrows vulnerability evidence before summarizing. |

Either product selector implies `products`. Adding `cves` or `vulnerabilityDetail: "summary"` also selects `vulnerabilities`. Explicit nonempty `sections` must include every implied section. Results follow document order and omit empty vendor and product groups. Selecting a relationship preserves its component references without expanding them.

**Output** — one flat `z.object` with presence-based arms.

```
found, kind?          'full' | 'outline'
indexCheckpoint       # newest CSAF current_release_date in the index, or null — on EVERY hit and miss
indexLastSyncedAt     # when a full sync last completed, or null — on EVERY hit and miss
siblingIds?      # other indexed IDs with the same base, on hits only
advisory?     { advisoryId, title, series, status, csafVersion,
                published, initialReleaseDate, revised, revision,
                publisherCategory, publisherName, url, csafUrl, attribution,
                kevCves?[] }  # ascending KEV CVEs in this advisory; absent when KEV unloaded
summary?      { riskEvaluation?, exploitability?, summaryText?,
                sectors[], sectorsRaw?, countriesDeployed?, headquarters? }
notes?        [ { category, title?, text } ]  # document-wide guidance, in source order
products?     { vendorCount, productCount,
                vendors[]: { name, products[]: { name, family?,
                             versions[]: { kind, value, productId, name?,
                               relationshipCategory?, productReference?,
                               relatesToProductReference?, identificationHelper? } } },
                selected?, truncated?, shownProducts } # whole-document totals;
                                              # truncated only on a copy an older,
                                              # capped build stored
productScoped?, productScopeNotice?   # product selection with vulnerabilities
vulnerabilities?
  # under vulnerabilityDetail "full" (default):
  [ { cve, cweId?, cweName?, title?, cvssV4Vector?,
      publishedScoreCount?,
      references?[]: { category, summary?, url },
      scores[]: { version, baseScore, baseSeverity,
                  severityDerived, vectorString, productIds[] },
      remediations[]: { category, details, url?, productIds[], groupIds?[],
                        restartRequired? },
      flags?[]: { label, productIds[], groupIds?[] },
      threats?[]: { category, details, productIds[], groupIds?[] },
      productStatus: { known_affected[], fixed[],
                       known_not_affected[], recommended[] },
      notes[]: { category, title?, text } } ]
  # under vulnerabilityDetail "summary" (AdvisoryVulnerabilitySummarySchema):
  [ { cve, cweId?, title?, maxScore?, maxSeverity?,
      severityDerived?,   # true only when derived; absent otherwise
      inKev?,             # absent when KEV snapshot is not loaded
      remediationCategories[] } ]
revisionHistory? [ { number, date, summary, legacyVersion? } ]
references?      [ { category, summary?, url } ]
acknowledgments? [ { organization?, names[], summary? } ]
sections?        # outline arm: [ { name, bytes, cves?[] } ] — cves on the
                 # vulnerabilities entry only. The element schema extends the
                 # framework's strip-mode OUTLINE_VARIANT element, which would
                 # otherwise drop cves from both surfaces
outlineNotice?   # outline arm. Named outlineNotice, not notice — a bare `notice`
                 # key would read as agent-facing enrichment rather than the
                 # outline arm's own payload
guidance?        # miss or product selection from a legacy capped copy
```

**Enrichment**

| Key | Kind | When |
|:---|:---|:---|
| `kevFreshness` | `echo` | On hits when the KEV snapshot is already held in memory (`getKevCatalog().currentView()`). |
| `notice` | `notice` | On hits when the KEV snapshot is not yet loaded, explaining that `advisory.kevCves` (and `inKev` on vulnerability summaries) is omitted. |

`format()` renders each arm on field presence with independent `if` blocks — never a branch on `kind` — so parity holds against the linter's all-fields-populated sample.

The outline threshold and its `sections[].bytes` estimates both measure `JSON.stringify(value).length`, in UTF-16 code units. Network payload sizes depend on UTF-8 encoding and MCP framing.

Escape upstream text and caller input when rendering Markdown. Preserve literal placeholders and metacharacters in visible text, and use links for web destinations. Stored values and structured output retain the original strings. `identificationHelper` is lossless JSON text of the upstream object, preserving keys and types within the supported output depth.

Product selection prunes empty groups, keeps whole-document `productCount`/`vendorCount`, and sets `shownProducts` to the returned definition count. `selected: true` discloses selection separately from legacy truncation; current indexes store every definition. When an older copy is capped, selection covers only the stored definitions. Hits disclose this in `guidance` and misses in error recovery. Request `sections: ["advisory"]` without selectors for the source link. Definitions in top-level `full_product_names` and `relationships[].full_product_name` join branch definitions once per ID, under an unspecified vendor when upstream supplies no vendor path. Relationship rows preserve exact full names, category, and both component references without inventing dangling definitions.

Remediations, flags, and threats retain `groupIds` verbatim, including unresolved references. With group references, `productIds` is the deduplicated union of direct IDs followed by members of matching `product_tree.product_groups` in document order. Direct-only arrays retain their original order and duplicates. No missing group or product definition is invented, and empty applicability does not mean universal applicability. Flags and threats are optional on stored rows awaiting re-ingest; current ingest writes arrays, including empty arrays. Ingest-content version 3 reprocesses unchanged advisories through the established background re-ingest so these fields and grouped applicability reach existing indexes.

Vulnerability references preserve their upstream order and URLs. `cvssV4Vector` uses the decoded fragment of HTTPS FIRST calculator references ending in the exact paths `/cvss/calculator/4.0`, `/cvss/calculator/4-0` or `/cvss/calculator/v4-0` when all recognized vectors agree. Score-based searches continue to use the published score fields.

Ingest content version 5 also stores document-level `notes` in source order, including untitled notes and repeated titles. The tool and resource expose this section separately from per-CVE notes and remediations. Older rows can omit it until archive re-ingest.

**Outline behavior.** `outlineOnOverflow(doc, { budget: 24_000 })` on the disclosure path; `selectSections(doc, input.sections, { alwaysKeep: ['advisory'] })` on the selection path. The `bytes` field estimates size using the length of the serialized JSON in UTF-16 code units. Both tool and resource outline arms also retain the complete `advisory` header, including identity, source URLs, and attribution. Historically, 783 of 3,926 advisories exceeded 24 KB and 102 exceeded 100 KB, with the largest at 1.38 MB (544 vulnerability entries, 585 products). The re-call is stateless: the handler re-reads the row and projects it. The tool and resource share `extractAdvisorySections` in `src/mcp-server/schemas/advisory.ts`, so both outline arms size and list sections identically.

**`cves` narrowing and `vulnerabilityDetail: "summary"`.** `vulnerabilities` is one section, and 182 advisories carry one over the 24 KB budget, 29 over 100 KB — the largest (`ICSA-26-209-04`, 352 CVEs) is 905,159 bytes. The outline's vulnerabilities entry therefore lists the section's CVE IDs, and `cvesNarrowingHint` adds guidance for `cves` when that section alone overflows the budget plus guidance for `vulnerabilityDetail: "summary"` whenever the advisory covers more than 20 CVEs (`SUMMARY_CVE_THRESHOLD = 20`). Under `vulnerabilityDetail: "summary"`, `summarizeAdvisoryVulnerabilities` emits one compact triage object per CVE (`maxScore`, `maxSeverity` preferring non-derived severity on ties, optional `severityDerived`, best-effort `inKev`, and document-ordered distinct `remediationCategories`) and bypasses `outlineOnOverflow`; when product selectors are also supplied, `scopeEvidence` runs before summarizing. The outline CVE listing costs modest space: measured on the built server, `ICSA-23-348-10` (544 CVEs) grows from 612 to 9,869 bytes of `structuredContent` and 617 to 9,369 bytes of `content[]`; `ICSA-26-209-04` from 606 to 6,738 and 611 to 6,430 — still well inside the budget. A re-call naming one of `ICSA-26-209-04`'s CVEs returns 3,628 bytes instead of 905,159.

**Best-effort KEV join and index freshness.** Both `cisa_get_advisory` and `cisa://advisory/{advisoryId}` read `getKevCatalog().currentView()` synchronously without blocking on or failing on a KEV outage, adding ascending `advisory.kevCves` (and summary `inKev` on the tool) when loaded. The tool reports `kevFreshness` or an unloaded-KEV `notice` via enrichment; the resource returns `kevFreshness` or `kevNotice` directly on its output. Every read runs `CsafMirrorService.getAdvisorySnapshot(advisoryId)` inside one SQLite read transaction to return `doc`, `siblingIds`, `indexCheckpoint`, and `indexLastSyncedAt` consistently without `COUNT(*)`.

The `products` arm stores every product definition, so retrieval selection never removes search membership. `productCount` and `vendorCount` describe the document. `shownProducts` counts returned definitions after both filters. `truncated` appears only on a copy stored by an older build that capped rows, until the ingest-content re-ingest (Decision 19) replaces it. `ICSA-22-167-14` has 585 definitions; the products section carries their exact full names and identification metadata as well as version labels.

**Product evidence.** When a product selector accompanies `vulnerabilities`, set `productScoped: true` and explain the exclusions and recovery in `productScopeNotice`. For each selected CVE, intersect every status list and each score, remediation, flag and threat's product IDs with the returned definitions. Keep rows with at least one match, retaining ID order, duplicates and original group references. Preserve CVE metadata and the entry itself even if all evidence falls away. `publishedScoreCount` counts scores before projection, so a caller can distinguish no published scores from none matching this selection. Omit the product selectors to inspect unscoped or unresolved evidence.

**Product-tree flattening.** Walk `product_tree.branches` recursively, carrying the branch-category path. `vendor` opens a vendor; `product_family` and `product_name` build the product label; `product_version` and `product_version_range` become version entries tagged with their `kind`; `specification`, `service_pack`, and `patch_level` (7 occurrences total) append to the version label. A leaf's `product.product_id` is the `CSAFPID-*` token the vulnerability entries reference, so it is kept — it is how a caller maps a CVE to the exact affected versions.

**Sector extraction.** Read `document.notes[]` for the entry whose title, lowercased with whitespace collapsed, is `critical infrastructure sectors`. Match the raw text against the 16 canonical sector names plus a small alias table, longest-name-first, consuming each match. This is the only correct approach: the note is free-form prose, two canonical names contain the word "and", and `Nuclear Reactors, Materials, and Waste` contains commas — so splitting on separators produces garbage tokens. The alias table covers generator drift, upstream typos, and the one-to-one short forms `Water`, `Transportation`, `Healthcare`, `Healthcare, Public Health`, and `Health, Public Health`. Validated against the whole corpus: of the 3,197 documents with a sector note, 2,403 resolve to at least one canonical name, 793 carry only the `Multiple` sentinel, and 1 — `Critical Facilities`, which has no one-to-one reading — resolves to nothing. `sectorsRaw` retains the verbatim text in every case.

**Errors**

| reason | code | when | recovery |
|:---|:---|:---|:---|
| `mirror_not_ready` | `ServiceUnavailable` (`retryable: true`) | The advisory mirror has no settled, readable seed | `The ICS advisory index is still building; call cisa_list_reference with topic sources to check its progress, then retry this lookup.` |
| `mirror_busy` | `ServiceUnavailable` (`retryable: true`) | A SQLite busy/locked failure prevents opening the index | Retry this lookup shortly; `cisa_list_reference` topic `sources` reports the temporary busy state. |
| `mirror_unavailable` | `ConfigurationError` | The index store cannot be opened: not writable, read-only, a missing directory, a path through a file, or a file that is not a SQLite database | `The ICS advisory index cannot be opened at its configured location; the server operator must set CISA_CSAF_MIRROR_PATH to a writable path and restart. Retrying will not help, but cisa_check_cve_status, cisa_search_kev, cisa_get_ssvc, and cisa_get_alerts still work.` |
| `unknown_section` | `ValidationError` | `sections` names a key this advisory does not carry | `Request a section listed in the error message, or omit sections to read the advisory.` |
| `cves_need_vulnerabilities_section` | `ValidationError` | Nonempty `cves` with explicit sections missing vulnerabilities | Include `vulnerabilities` or omit `sections` to select all implied sections. |
| `vulnerability_detail_needs_vulnerabilities_section` | `ValidationError` | `vulnerabilityDetail: "summary"` with explicit sections missing vulnerabilities | Include `vulnerabilities`, omit `sections`, or set `vulnerabilityDetail` to `"full"`. |
| `unknown_cve` | `ValidationError` | An ID falls outside the advisory's CVE list | Read the advisory without selectors or sections to see its CVE list. Use `cisa_search_ics_advisories` to find another advisory by CVE. |
| `product_ids_need_products_section` | `ValidationError` | Nonempty `productIds` with explicit sections missing products | Include `products` and any other required sections or omit `sections`. |
| `empty_search_text` | `ValidationError` | `productQuery` is empty after folding | Supply a visible label or omit `productQuery`. |
| `product_query_needs_products_section` | `ValidationError` | `productQuery` with explicit sections missing products | Include `products` and any other required sections or omit `sections`. |
| `unknown_product_id` | `ValidationError` | An exact ID has no stored definition in this advisory | Check the ID's case or read `products` without product or CVE filters. |
| `no_matching_product` | `ValidationError` | No stored definition matches the query and any supplied exact IDs | Broaden the query or inspect the unfiltered definitions. |

A tool miss returns `{ found: false, guidance, indexCheckpoint, indexLastSyncedAt }`. The `cisa://advisory/{advisoryId}` resource returns a typed NotFound error with the checkpoint and last sync in its data. Both messages point to `cisa_search_ics_advisories` and state the index checkpoint and last completed sync. When the date the ID encodes is later than that sync's UTC date and no later than today, both say the advisory may be newer than the index and include its cisa.gov URL (Decision 32). The tool also gives example IDs and points to `cisa_list_reference` with topic `advisory_id_formats`.

A successful tool or resource read includes `siblingIds` when the index holds other IDs with the same canonical base. Exclude the requested ID after normalization. The list and both miss messages use ID order, including the base and letter or numeric revisions. The lookup never substitutes a sibling or implies which revision supersedes another. An indexed prefix seek followed by canonical-ID validation avoids a corpus scan and unrelated prefix matches.

---

### `cisa_get_alerts`

**Description**

> List recent CISA publications from the combined advisories, alerts, ICS advisories, cybersecurity advisories, malware analysis reports, or ICS medical advisories feed, or read one item in full by guid. Both detail modes list the CVEs cited in each title and full feed description, even when the summary is capped. Citations do not establish applicability or KEV membership. Under detail "full" (or when guid is set), items without an advisoryId return Markdown converted from the upstream HTML. Each feed is a fixed rolling window (10 items for cybersecurity_advisories and analysis_reports; 30 for the others) with no upstream pagination, history, or date-range query. See window.oldest and window.newest for the dates the window covers. For ICS advisory history beyond the window, use cisa_search_ics_advisories.

| Param | Type | Notes |
|:---|:---|:---|
| `feed` | `z.enum(['advisories','alerts','ics','cybersecurity_advisories','analysis_reports','ics_medical']).default('advisories')` | 30-item feeds: `advisories` → `all.xml`, `alerts` → `alerts.xml`, `ics` → `ics-advisories.xml`, `ics_medical` → `ics-medical-advisories.xml`. 10-item feeds: `cybersecurity_advisories` → `cybersecurity-advisories.xml`, `analysis_reports` → `analysis-reports.xml`. |
| `detail` | `z.enum(['summary','full']).default('summary')` | `summary` returns plain stripped text capped at 1,200 characters; `full` returns complete Markdown converted from upstream HTML for items without an `advisoryId`. Ignored when `guid` is set (which forces `full`). |
| `guid` | `z.string().trim().min(1).optional()` | Fetches the single matching item from the feed window by its upstream node path (e.g. `/node/25648`) with forced `detail: "full"`. Ignores `limit`; rejects non-empty `cursor` or `since` with `conflicting_filters`. |
| `limit` | `z.number().int().min(1).max(1000).default(10)` | Effective page size at most 30 under shared read limits (or 10 on 10-item feeds). Ignored when `guid` is set. |
| `cursor` | `z.string().optional()` | Opaque feed-and-GUID continuation from the previous page. The current request's limit applies. Cannot combine with `guid`. |
| `since` | `CalendarDateInputSchema.optional()` (`z.iso.date()`) | Real calendar date in YYYY-MM-DD; filters *within* the fetched window. Cannot reach back beyond it or combine with `guid`. |

**Output**

```
detail                'summary' | 'full'   # effective detail (always 'full' under guid)
feed, feedUrl, feedTitle, fetchedAt, stale
hasMore, cursor?
items[]: { title, link, pubDate, cves[], summary, summaryTruncated,
           guid, advisoryId?, guidance? }
window: { itemCount, oldest, newest, upstreamWindowSize }  # 30 or 10 per feed
```

`cves` records standalone CVE IDs from the title followed by the complete stripped description. Normalize case, keep the first occurrence of each ID and return `[]` for no citations. Extracting once before truncation keeps both detail modes and cached or stale pages consistent without fetching linked documents.

`title` is trimmed. Under `detail: "summary"`, `summary` is the item `description` with HTML stripped and entities decoded, capped at 1,200 characters (`summaryTruncated`). For every non-advisory item (short or capped), the cache also stores `fullDescription` produced by `feedHtmlToMarkdown` (`src/services/cisa-feeds/normalize.ts`) — a linear-time, zero-dependency HTML-to-Markdown converter that decodes XML transport once, strips `<script>`/`<style>`/comments, escapes upstream text for CommonMark, preserves headings, nested lists, blockquotes, fenced and inline code, `http`/`https`/`mailto` links (resolving root-relative paths against `https://www.cisa.gov` and `#fragment` anchors against `item.link`), `http`/`https` images, and GFM tables (captions, `colspan`/`rowspan`, headerless key-value tables with empty header rows, and multiline cells via `<br>`), while unwrapping legacy CISA MAR 1×1 body-only layout tables containing nested tables. Under `detail: "full"` (or `guid`), non-advisory items return this Markdown in `summary` with `summaryTruncated: false`; linked advisories keep the plain cap and add `guidance` to call `cisa_get_advisory` when capped. `advisoryId` is parsed from an `/ics-advisories/` or `/ics-medical-advisories/` link and uppercased. `guid` carries the upstream node path.

Continuation resumes after the cursor's GUID in the available current or cached window, then applies `since` and the current page size. `hasMore` describes matching items remaining in that window, with a cursor only when another page exists. A missing anchor returns no items, `hasMore: false`, no cursor, and restart guidance identifying whether the window is cached or current. It never infers eviction or historical completeness from the missing anchor. `window.oldest` and `window.newest` describe the whole fetched window, while `itemCount` counts this page. Under `guid`, a miss returns `items: []`, `hasMore: false`, and a notice naming the window's coverage dates.

**Enrichment**

| Key | Kind | When |
|:---|:---|:---|
| `windowCaveat` | `notice` | Always — states the feed's fixed rolling ceiling (`10` or `30` items), continuation bounds, and routes ICS history to `cisa_search_ics_advisories`. |
| `effectiveQuery` | `echo` | When `since` is set — the applied value and excluded count among items after the resume point. `ctx.enrich.echo()` writes `effectiveQuery`, not `echo`. |
| `truncated`, `shown`, `cap` | `truncated` | When more matching items remain after this page; guidance points to the cursor. |
| `notice` | `notice` | Composes continuation guidance, unavailable-anchor restart guidance, `guid` miss guidance, refresh-failure guidance, and `since`-before-oldest coverage disclosure (when `since < window.oldest` and items still match). When `since` excludes every available item, distinguishes current from stale cached emptiness; neither a stale window nor an unavailable anchor establishes current publication absence. |

**Errors**

| reason | code | when | recovery |
|:---|:---|:---|:---|
| `conflicting_filters` | `ValidationError` | `guid` is combined with a non-empty `cursor` or `since` | Send `guid` without `cursor` or `since` to fetch one item, or omit `guid` to page or filter the window. |
| `invalid_cursor` | `InvalidParams` | Malformed cursor or a cursor for another feed | Omit cursor to restart, or use the previous response's cursor with the same feed. |
| `feed_unavailable` | `ServiceUnavailable` (`retryable: true`) | The feed fetch failed, was truncated (missing closing `</rss>`), or returned a non-XML body with no RSS channel | `The CISA feed is unreachable; retry in a few minutes, or use cisa_search_ics_advisories for ICS advisory history, which serves from a local index.` |

---

## Resources — detail

List entries use their record-specific `name`, which includes the identifier and vulnerability name or advisory title. The resource templates carry the generic titles.

| URI template | Params | Handler | Cache hint | Tool coverage |
|:---|:---|:---|:---|:---|
| `cisa://kev/{cveId}` | `cveId` (same format as the tools) | Returns one full membership record with post-addition `revisions`, `kevFreshness`, and `kevHistory`. Removed entries since `2025-01-27` return `inKev: false` with `removedOn`, `lastDueDate`, and prior `revisions`; a never-listed CVE returns `kev_entry_not_found`; a cold source failure returns retryable `catalog_unavailable` with recovery through `cisa_list_reference`. Listing returns the 30 most recently added entries. | `{ ttlMs: 0, cacheScope: 'private' }` — verification or history state can change on any refresh. | `cisa_check_cve_status` |
| `cisa://advisory/{advisoryId}` | `advisoryId` (same regex as `cisa_get_advisory`) | One flattened advisory with the same outline threshold, section sizes, CVE list, optional `siblingIds`, single-transaction `indexCheckpoint`/`indexLastSyncedAt`, and best-effort `advisory.kevCves` (`kevFreshness` when loaded, `kevNotice` when unloaded) as the unfiltered tool. Use the tool to select sections, CVEs, `vulnerabilityDetail: "summary"`, or products. `list()` returns the 30 most recently revised advisories. | `{ ttlMs: 0, cacheScope: 'private' }` — index sync metadata and KEV membership/freshness can change on any refresh. | `cisa_get_advisory` |

Both templates get argument completion over a bounded vocabulary: the advisory template completes from the mirror's advisory IDs, the KEV template from the snapshot's CVE IDs, each capped at 100 suggestions.

---

## Services

| Service | Wraps | Used by |
|:---|:---|:---|
| `kev-catalog` (`src/services/kev-catalog/kev-catalog-service.ts`) | The KEV JSON feed. Holds the parsed snapshot, the derived indexes, and the conditional-refresh loop. | `cisa_check_cve_status`, `cisa_search_kev`, `cisa_get_ssvc` (for `inKev`), `cisa_search_ics_advisories`, `cisa_get_advisory`, `cisa_list_reference` (topic `sources`), `kev-entry` and `ics-advisory` resources |
| `kev-history` (`src/services/kev-catalog/kev-history-service.ts`) | Bundled `cisagov/kev-data` revision/removal history (`src/reference/kev-history-data.ts`) plus non-blocking incremental GitHub API + raw-snapshot refresh cached atomically as `kev-history-cache.json`. | `cisa_check_cve_status`, `cisa_search_kev`, `cisa_list_reference` (topic `sources`), `kev-entry` resource |
| `vulnrichment` (`src/services/vulnrichment/`) | Per-CVE fetch from `raw.githubusercontent.com` with a `ssvc/v2/` TTL cache. | `cisa_get_ssvc` |
| `csaf-mirror` (`src/services/csaf-mirror/`) | `MirrorService` over the ICS advisory corpus — `schema.ts`, `ingest.ts`, `normalize.ts`, `search-identifiers.ts`, `sync-lease.ts`, `tar.ts`, `csaf-mirror-service.ts`. | `cisa_search_ics_advisories`, `cisa_get_advisory`, `cisa_list_reference` (topic `sources`), `ics-advisory` resource |
| `cisa-feeds` (`src/services/cisa-feeds/`) | Six CISA RSS feeds, parsed, truncated-body checked (`</rss>`), HTML-to-Markdown converted on full detail, and cached on a TTL. | `cisa_get_alerts`, `cisa_list_reference` (topic `sources`) |

All five are init/accessor: constructed in `createApp({ setup })`, reached at request time through `getKevCatalog()` / `getKevHistory()` / `getVulnrichment()` / `getCsafMirror()` / `getCisaFeeds()`. Shared search utilities live in `src/services/label-search.ts` (Unicode label folding, ranked zero-hit suggestions capped at 10, overflow notices) and `src/services/search-text.ts` (512-char ceiling and shared singular/plural `wordNumberVariants`).

### Resilience

| Concern | Decision |
|:---|:---|
| Retry boundary | The service method wraps the full pipeline — fetch, decompress, parse, normalize — via `withRetry` from `/utils`, not the network call alone. |
| Backoff | 1 s base for cisa.gov (a Drupal front end under load), 500 ms for `raw.githubusercontent.com`. Three attempts, exponential. |
| Parse-failure classification | Before parsing, check the `content-type` and the first non-whitespace byte. A `text/html` body or a leading `<` on a JSON or XML route throws `serviceUnavailable` with `{ reason: 'upstream_html_response' }` — **never `SerializationError`**. cisa.gov serves a 46 KB HTML error page on a wrong path and can serve the same body transiently under load; classifying that as a parse bug would make a recoverable outage look like a data-shape defect. |
| Pacing | KEV refresh every 30 min, CSAF refresh every 6 h, feeds on a 15-min TTL, Vulnrichment per request with a 6 h TTL and a concurrency cap of 6. No source publishes a rate limit, so the ceiling is self-imposed and documented here. |
| Caller-supplied URLs | None. Every URL is a module constant composed with a schema-validated identifier. There is no SSRF sink on this surface. |
| Upstream-supplied paths | A `changes.csv` row or archive entry becomes a fetch URL and a published `csafUrl` only when its path matches `isCsafSourcePath` (`^\d{4}/[A-Za-z0-9][A-Za-z0-9._-]*\.json$`); anything else is dropped. An advisory's own `self` reference is preferred over the composed cisa.gov URL only when it is `https` on a `cisa.gov` host. |
| Timeouts | `fetchUpstream` in `src/services/upstream-http.ts`, default 30 s, `CISA_HTTP_TIMEOUT_MS` overridable. Every fetch forwards `ctx.signal`. |
| Body ceilings | `readUpstreamText` counts decompressed bytes and throws `serviceUnavailable` `{ reason: 'upstream_body_too_large' }` past the ceiling: KEV 64 MiB, `changes.csv` 16 MiB, one CSAF document 16 MiB, Vulnrichment 16 MiB, an RSS feed 32 MiB. A tar entry whose header declares more than 64 MiB is refused before any buffering read; non-matching entries are discarded in 64 KiB chunks. |
| Caller text ceilings | `assertSearchTextLength` rejects KEV `nameContains` and ICS `q`, `vendor` and `product` over 512 UTF-16 code units with `search_text_too_long`. The check precedes tokenization or folding. |
| Upstream-shape tolerance | A KEV record is admitted only when its `cveID`, `dateAdded`, and `dueDate` match the advertised shapes, and its `cwes` are filtered to `^CWE-[0-9]+$`; a feed link yields an `advisoryId` only when the slug matches `ADVISORY_ID_PATTERN`. One malformed upstream record drops that record, never the whole page. |

### API efficiency

There is no upstream search, batch, or field-selection endpoint anywhere. Efficiency comes from the storage tiers, not from query shaping:

- KEV: one file serves every membership check, filter, and sort. A 200-CVE batch costs zero upstream requests.
- CSAF: one archive seeds the whole corpus; refresh reads one 228 KB manifest and fetches only the documents whose timestamp moved.
- Vulnrichment: one file per CVE is the only access path the source offers; the TTL cache is what keeps a repeated triage loop from re-fetching.
- Feeds: one fetch per feed per TTL window, shared across all callers.

---

## Storage tiers and refresh

### Tier 1 — KEV, in-memory, process-level

The catalog — 1,716 records and 1.74 MB at catalog `2026.09.18` — sits far below the mirror tier's floor, and the data is public and byte-identical for every tenant, so one process-level snapshot is shared — no `ctx.state`, no tenant scoping.

Held per refresh: the parsed records, the raw envelope metadata (`catalogVersion`, `dateReleased`, `count`), `fetchedAt`, the upstream `last-modified`, and derived indexes — `Map<cveId, record>`, plus sorted arrays by `dateAdded` and `dueDate`.

**Refresh** uses `If-Modified-Since` with the stored `last-modified`, sent with `Accept-Encoding: gzip`. A no-change poll is a 304 with zero bytes; a change costs 192 KB on the wire. **`If-None-Match` is not used**: the origin serves an ETag but ignores it on conditional requests and returns the full body (1.74 MB at catalog `2026.09.18`) every time. Scheduled via `schedulerService` in `setup()`, default `*/30 * * * *`. The catalog updates on business days, so 48 polls a day is ~2 changed fetches and 46 empty ones.

**Cold start.** Startup and early requests share the initial catalog load. If it fails, a mandatory KEV read returns retryable `catalog_unavailable`. On a later refresh failure the service retains the last valid snapshot and its conditional-fetch validator. Membership, prioritization and source status disclose the failed check and last successful verification. A validated replacement or a conditional 304 for the retained snapshot restores verified status.

**Revision and removal history (`kev-history`).** Paired with `kev-catalog`, `KevHistoryService` serves bundled `cisagov/kev-data` (`develop`, CC0-1.0) revisions and removals starting `2025-01-27` (`src/reference/kev-history-data.ts`, deterministically regenerated by `bun run kev-history:generate`) immediately with synchronous, non-blocking reads. At boot and on the `CISA_KEV_REFRESH_CRON` schedule (unless `off`), it polls GitHub commits since `lastCommitDate` (conditional via `If-None-Match` when unchanged), downloads and diffs up to 25 new raw snapshots per pass from `raw.githubusercontent.com`, and atomically caches the compact baseline and delta revisions beside `csafMirrorPath` as `kev-history-cache.json`. On HTTP 403/429 it honors `Retry-After` / `X-RateLimit-Reset` (default 15 min) and marks `kevHistory.stale: true` without disrupting KEV reads.

### Tier 2 — CSAF advisories, SQLite mirror

3,926 documents and 94.6 MB at the 2026-09-17 checkpoint land squarely in the `MirrorService` tier. One table, FTS5 over the searchable text, and junction tables for CVE, sector, and CWE membership.

```ts
{
  path: config.csafMirrorPath,
  table: 'ics_advisories',
  primaryKey: 'advisoryId',
  version: 6,              // must cover the highest migration's version
  columns: {
    advisoryId: 'TEXT', series: 'TEXT', title: 'TEXT',
    vendorsText: 'TEXT', productsText: 'TEXT',
    vendorsFolded: 'TEXT', productsFolded: 'TEXT', labelLists: 'TEXT',
    vendorAdvisoriesText: 'TEXT', vendorAdvisories: 'TEXT',
    narrativeText: 'TEXT',
    vendorCount: 'INTEGER', productCount: 'INTEGER',
    cveCount: 'INTEGER',
    maxCvss: 'REAL', maxCvssSeverity: 'TEXT', maxCvssVersion: 'TEXT',
    sectorsText: 'TEXT', sectorsRaw: 'TEXT',
    published: 'TEXT', initialReleaseDate: 'TEXT',
    revised: 'TEXT', revision: 'TEXT',
    publisherCategory: 'TEXT',
    sourcePath: 'TEXT', url: 'TEXT', csafUrl: 'TEXT',
    attribution: 'TEXT',     // the attribution string; a search-result column
                             // rather than a per-read parse of `document`
    document: 'TEXT',        // the normalized advisory, JSON
  },
  fts: ['title', 'vendorsText', 'productsText', 'vendorAdvisoriesText', 'narrativeText'],
  indexes: [
    { columns: ['series'] }, { columns: ['maxCvss'] },
    { columns: ['published'] }, { columns: ['revised'] },
    { columns: ['publisherCategory'] }, { columns: ['sourcePath'] },
  ],
}
```

Four auxiliary tables via `migrations` (`CREATE TABLE IF NOT EXISTS`, so a fresh database and an upgrade run identically). Migration 1: `advisory_cves(advisoryId, cve)` and `advisory_sectors(advisoryId, sector)`, each indexed on the second column, and `mirror_meta(key, value)`. Migration 2: `advisory_cwes(advisoryId, cweId)`, indexed on `cweId` — one row per distinct CWE across an advisory's vulnerability entries (9,075 rows, 465 distinct CWEs, every one of the 3,926 advisories carries at least one). The framework runner applies a migration only when `stored < migration.version <= spec.version`, so the spec's top-level `version` moved to 2 with it; an entry added without that bump never runs. Exact membership is what the junctions buy — scanning a delimited text column is both slow and wrong (`Water` is a substring of `Wastewater`). They are maintained from the ingester's mapping, reached through `mirror.raw()`. `mirror_meta` holds two values the framework's own sync state has no slot for: the `changes.csv` ETag between refresh runs, and `ingest_content_version`, the content version of the last completed `init` (Decision 19). An upgraded index gets an empty `advisory_cwes` from the migration; its rows arrive with the content-version re-ingest.

The same `mirror_meta` table also holds `sync_lease`, `failed_document_count`, and `last_successful_checkpoint`; these additional keys need no schema migration.

Migration 3 adds the vendor advisory projection and summary text to existing stores, then recreates the FTS table and synchronization triggers and rebuilds the FTS index. Ingest content version 4 supplies the new fields on unchanged rows via the archive re-ingest. An existing index stays readable while it re-ingests. CWE coverage needs ingest content version 1, so an index already at that version or higher can answer CWE searches during this upgrade.

Migration 4 builds `narrativeText` from the normalized documents already in the database. The backfill and FTS rebuild commit together. New and revised rows use the same projection. This preserves matches in the four existing columns and makes the narrative searchable without an archive download.

Migration 5 derives folded label columns and family-inclusive `productsText` from the same documents and rebuilds FTS. New and revised rows use the same projection. Family terms can change full-text hits and relevance order. No archive re-ingest is required.

Migration 6 (`publishedReleaseDate`, store spec `version: 6`) adds `initialReleaseDate` and backfills `published` (from `advisoryIdDate()`, falling back to `initialReleaseDate`) and `initialReleaseDate` (preserving the prior CSAF `tracking.initial_release_date`) in both table columns and `document.advisory` offline in one transaction. It neither rebuilds FTS nor bumps `INGEST_CONTENT_VERSION` (which remains `5`).

Each folded column has a covering index so a substring scan can collect row IDs without reading the stored advisory bodies. Suggestions read original vendor and product names from the JSON arrays in `labelLists`. Splitting search text would corrupt labels that contain the separator.

`document` holds the normalized advisory JSON rather than the raw CSAF: the flattening, sector extraction, and CVSS computation run once at ingest, not per read. It also means `cisa_get_advisory`'s section outline measures what it actually returns.

**Ingest (`mode: 'init'`).** One `GET` of the repository tar.gz (11.4 MB, ~1.5 s), streamed and decompressed in memory, entries under `csaf_files/OT/white/*/*.json` parsed and normalized, yielded in pages of 200 with `checkpoint` set to the maximum `current_release_date` seen so far. Filenames are `icsa-*.json` / `icsma-*.json` — never digit-led — so the entry filter is a `.json` suffix match, which also excludes the `.json.asc` and `.json.sha512` sidecars every document ships alongside without any extra exclusion rule. The archive is the seeding path because 3,926 individual `raw.githubusercontent.com` requests is the alternative. The service records the content version and successful checkpoint under the sync lease after the framework commits successful completion. Until then, the archive retry marker remains set. On a partial seed, the next eligible maintenance pass retries the archive, including when an explicit re-seed failed at the current version.

**Refresh (`mode: 'refresh'`).** Conditional `GET` of `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv` with `If-None-Match` — `raw.githubusercontent.com` honors it, so an unchanged poll is a 304 on a 228 KB file. When it changes, parse all 3,926 rows (accepting both the quoted-with-microseconds and unquoted-with-seconds forms the distributions use), diff against the stored `revised` values, fetch only the documents whose timestamp moved, and emit tombstones for paths present in the store but absent from the manifest. `changes.csv` is a full manifest rather than an append-only log, which makes deletions detectable — the reason it is the refresh source instead of the checkpoint alone. It runs once at boot and at `17 */6 * * *`, on every transport, and never against an index that has never completed a sync (Decision 29); every seed and refresh holds the cross-process sync lease (Decision 30).

**KEV join.** KEV is never mirrored into this index. `inKev` binds the in-memory snapshot's CVE set as one JSON array read through `json_each(?)` inside an `advisory_cves` subquery; per-result `kevCves` intersects the page's CVE rows with the same set in memory (Decision 22).

**Refresh completion.** Successful pages and tombstones stay applied when another changed document fails or cannot be normalized. The ingester records `failed_document_count` in `mirror_meta`, then throws an aggregate failure: the framework preserves `completedAt`, while `sources` reports `partial`. Neither the manifest ETag nor `last_successful_checkpoint` advances until every changed document succeeds. The next manifest diff compares each path with its stored revision, so unresolved documents retry even after an applied page advanced the existing high-water `checkpoint`. `mirror:refresh` rejects a never-completed index under the sync lease before network I/O and exits non-zero on a partial refresh; `mirror:verify` reports the failure count and exits non-zero too.

**Read gating.** `availability()` allows reads after a complete seed or after a partial seed finishes with usable rows. The failed-document count qualifies zero-hit searches on an incomplete index. With no readable baseline, advisory reads return retryable `mirror_not_ready`. Transient SQLite contention returns retryable `mirror_busy`, and a permanent open failure returns `mirror_unavailable`. Listing and completion can still serve the KEV entries.

**Shutdown and first seed.** The entry point owns boot maintenance without awaiting it during setup. Closing marks the service closed before awaiting pending preflight and active sync, aborts sync, releases only its own lease, and cancels queued retries before closing the handle. An automatic first seed skipped under contention (another process's lease, a busy store) rechecks on an unref'd timer, backing off from one second to a five-second cap until ready or closed. It reuses another process's completed index, or claims an expired/released lease and seeds. A seed that fails is logged and waits for the next scheduled pass, so an upstream outage never re-requests the archive every few seconds. Auto-init false disables this recovery; refresh cron `off` does not.

### Tier 3 — Vulnrichment, per-CVE fetch with TTL cache

The repository is ~343 MB and a triage session touches tens of CVEs, so mirroring it would cost three orders of magnitude more than it saves. Per-CVE `GET` against `raw.githubusercontent.com` (path composed from the CVE's year and numeric block), with the normalized SSVC result cached in `ctx.state` under `ssvc/v2/<CVE-ID>` at a 6 h TTL. Cache reads and writes are best-effort — a miss or a storage failure falls through to a fetch, so correctness never depends on the cache. The cached value is a deterministic public-identifier-to-record map, so the shared `default` tenant is benign.

A 404 is cached as a negative result at a shorter 1 h TTL: CISA enriches CVEs continuously, and a permanent negative cache would hide a record that appeared an hour later.

### Tier 4 — RSS feeds, timer cache

No conditional-GET mechanism exists, so each of the six feeds (30- or 10-item rolling windows) is fetched at most once per 15 min per process, checked for a closing `</rss>` tag, and held in memory. `cisa_get_alerts` serves from the cache and triggers a refresh when it is stale.

---

## Config

`src/config/server-config.ts`, its own Zod schema, lazy-parsed via `parseEnvConfig`. Every variable is optional; the server runs correctly with none of them set.

| Env Var | Required | Default | Description |
|:---|:---|:---|:---|
| `CISA_CLAMP_OVERSIZED_INPUTS` | No | `true` | `z.stringbool()`. Clamp the five supported read inputs to their workload caps and disclose remainders or continuation; false rejects over-cap requests with `read_limit_exceeded`. |
| `CISA_KEV_REFRESH_CRON` | No | `*/30 * * * *` | Cron for the KEV conditional-refresh poll, on every transport. `off` (any case) disables it; any other value `node-cron` rejects fails startup with a `ConfigurationError` naming the variable (Decision 31). |
| `CISA_CSAF_MIRROR_PATH` | No | `<cache>/cisa-cybersecurity-mcp-server/csaf.sqlite3` | Filesystem path to the ICS advisory index. `<cache>` is `~/Library/Caches` on macOS, `%LOCALAPPDATA%` on Windows, and an absolute `$XDG_CACHE_HOME` else `~/.cache` elsewhere — never the working directory (Decision 28). The Docker image sets `/usr/src/app/.mirror/csaf.sqlite3`. |
| `CISA_CSAF_MIRROR_AUTO_INIT` | No | `true` | Build a new index, retry an incomplete archive seed, or re-ingest after a content-version change (Decision 19). Set false for out-of-band seeding. |
| `CISA_CSAF_REFRESH_CRON` | No | `17 */6 * * *` | Cron for the incremental advisory refresh, on every transport; the same pass also runs once at boot (Decision 29). `off` disables both; an invalid value fails startup as above. |
| `CISA_VULNRICHMENT_CACHE_TTL_SECONDS` | No | `21600` | TTL for a cached SSVC record. Negative results use one sixth of this. |
| `CISA_FEED_CACHE_TTL_SECONDS` | No | `900` | TTL for a parsed RSS window. |
| `CISA_HTTP_TIMEOUT_MS` | No | `30000` | Per-request timeout for every upstream fetch. |

`z.stringbool()` for the boolean, never `z.coerce.boolean()` — `Boolean("false")` is `true`, so a coerced flag cannot be turned off from the environment.

**Packaging parity.** `lint:packaging` requires the same names in `server.json` `environmentVariables[]` and `manifest.json` `mcp_config.env` + `user_config`. All eight are optional strings, so each `user_config` entry carries `"default": ""` and each is wired as `"CISA_X": "${user_config.cisa_x}"`.

**Dependencies.** `better-sqlite3` is a runtime dependency (see Decision 2). The mirror lifecycle scripts and `tsconfig.mirror.json` ship in npm, the bundle, and Docker. Each `mirror:*` command selects that runtime config: aliases resolve current `src/` modules in a checkout and compiled `dist/` modules in an artifact. The compiler's separate source-only paths stay strict, so the runtime resolver cannot hide a missing source import during typechecking.

**Session posture.** `createApp({ sessionMode: 'stateless' })`. No handler returns `ctx.requestInput`, so nothing needs a durable session.

---

## Server Instructions

As shipped in `createApp({ instructions })`:

> This server serves four CISA datasets, all keyless and all read-only. Start at cisa_check_cve_status for CVE IDs you already have — it answers up to 200 per call from a cached catalog at no upstream cost — and at cisa_search_kev to discover entries by vendor, due date, or overdue status. cisa_get_ssvc adds the SSVC decision points CISA publishes per CVE and computes the BOD 26-04 remediation timeline they imply for an asset exposure you supply; that computation is CISA's published decision logic applied to CISA's published inputs, not a compliance determination. ICS advisories are served from a local index of the full CSAF corpus back to 2010 — search it with cisa_search_ics_advisories, which can also narrow to the advisories covering a KEV-listed CVE, and read one with cisa_get_advisory. While the advisory index seeds on first run, cisa_check_cve_status, cisa_search_kev, cisa_get_ssvc, and cisa_get_alerts remain available. Call cisa_list_reference with topic sources to check progress, diagnose a tool failure, or confirm coverage before ruling out an advisory. For what CISA published most recently, cisa_get_alerts reads fixed rolling windows across six feeds — 30 items for advisories, alerts, ics, and ics_medical, and 10 items for cybersecurity_advisories and analysis_reports — or fetches one item in full by guid, with no history beyond each window (use cisa_search_ics_advisories for ICS advisory history). cisa_list_reference decodes the vocabulary the rest of the surface takes as input and reports what data this server currently holds. KEV post-addition revisions (due date, required action, ransomware linkage, forensic triage, catalog membership) and removals are tracked since 2025-01-27 via cisagov/kev-data: cisa_check_cve_status and cisa://kev/{cveId} return revisions and removed entries, and cisa_search_kev filters them with changedFrom/changedTo.

---

## Test seams

| Seam | What it enables |
|:---|:---|
| `createFetchMock(routes)` from `/testing` | Every upstream boundary. Each service reaches the network only through `fetchWithTimeout`, so one fake covers all five. |
| `initKevCatalog({ now })` | An injected clock. `overdue`, `daysUntilDue`, and the echoed `asOf` are the only time-dependent outputs on the surface; without this they are untestable. |
| `initKevHistory({ bundledData, cachePath, now })` | Deterministic bundled baselines, isolated temp cache files, and injected backoff clocks for KEV revision/removal history tests. |
| `initCsafMirror({ mirrorPath })` | A per-test temporary file. `openSqliteHandle` creates the parent directory, so a `tmpdir()` path is enough; no shared fixture database. Two `new CsafMirrorService()` instances on one file stand in for two processes sharing an index — each owns its own handle, so only the lease row connects them. |
| `defaultCsafMirrorPath({ platform, env, homedir })` | The default index path for any platform from injected host facts, so no test resolves — or creates — anything in the real user cache. |
| Pure functions, no I/O | `parseKevNotes`, `classifyReference`, `parseRawKevHistorySnapshot`, `diffKevHistorySnapshots`, `resolveBod2604Timeline` (the Table 1 lookup), `extractSectors`, `flattenProductTree`, `computeMaxCvss`, `deriveCvssV2Severity`, `normalizeAdvisoryId`, `advisoryIdDate`, `parseChangesCsv`, `stripFeedHtml`, `feedHtmlToMarkdown`, `cveToVulnrichmentPath`, `wordNumberVariants`, `rankLabels`, `labelOverflowNotice`, `summarizeAdvisoryVulnerabilities`. Each is unit-testable against a fixture with no network and no database. |
| `runToolContract(definition, input)` | Production-shaped success and error envelopes per tool without transport, auth, or telemetry. |

Required sparse-payload cases, one per external shape:

- KEV record with `cwes: []` and a single-segment `notes` holding only the NVD URL (just over 100 of the 175 empty-`cwes` records at catalog `2026.09.18` look like this).
- KEV record citing no directive at all — `directive` must be `null`, not inferred.
- KEV `notes` shapes beyond `url` and `Label: url`: comma runs, URLs inside prose, a `;` inside a URL, trailing punctuation — each URL a reference, the prose kept.
- CSAF advisory with no sector note and `cvss_v2`-only scores (a pre-2017 converted advisory) — `sectors` empty, `severityDerived: true`.
- CSAF advisory with a vulnerability object carrying no `scores[]` (431 exist) and one carrying no CVSS anywhere (2 documents).
- CSAF advisory over the outline budget, asserting the outline arm and a subsequent `sections` selection.
- Vulnrichment record whose `containers.adp[]` holds a non-CISA provider but no `CISA-ADP` entry.
- Vulnrichment record with a `CISA-ADP` container carrying CVSS and CWE but no SSVC metric.
- A 404 from Vulnrichment for a CVE that *is* in KEV — `found: false` plus guidance, never a throw.
- An HTML body on the KEV JSON route — must classify as `ServiceUnavailable`, and the assertion should pin that it is not `SerializationError`.
- `changes.csv` in both the quoted-microsecond and unquoted-second forms.
- An RSS item with a two-digit-year `pubDate` and a trailing-whitespace title.

`fuzzTool` on all seven definitions, asserting no crashes, no prototype pollution, and no stack-trace leaks.

---

## Implementation Order

1. `src/config/server-config.ts` and `createApp()` wiring in `src/index.ts` (`sessionMode`, `setup`, `teardown`). Remove the scaffold echo definitions and their tests.
2. `kev-catalog` service — fetch, conditional refresh, snapshot, indexes, notes parser.
3. `cisa_list_reference` — static tables plus the `sources` topic over live in-process state. No service dependency beyond the accessors; it grounds field-testing for everything after it.
4. `cisa_check_cve_status`, then `cisa_search_kev`.
5. `vulnrichment` service, then `cisa_get_ssvc` — including the Table 1 resolver as a standalone pure function with its own test file.
6. `csaf-mirror` service — `schema.ts`, `normalize.ts` (the flattener, sector extractor, CVSS computation), `ingest.ts` (archive init and `changes.csv` refresh), the service wrapper.
7. `scripts/csaf-mirror-init.ts`, `csaf-mirror-refresh.ts`, `csaf-mirror-verify.ts`, and `scripts/_mirror-context.ts`; the Dockerfile runtime-stage stanzas and the `files[]` additions.
8. `cisa_search_ics_advisories`, then `cisa_get_advisory` (including the outline path).
9. `cisa-feeds` service, then `cisa_get_alerts`.
10. Resources `cisa://kev/{cveId}` and `cisa://advisory/{advisoryId}`, with completion.
11. Packaging: `server.json`, `manifest.json`, both plugin manifests, README, `clean-mcpb.ts` native-strip extension (Decision 2).

Each step is independently testable; steps 2–5 need no SQLite at all.

---

## Known Limitations

Inherent to the sources. None is solvable by this server, and each is stated in the tool description or output of the tool it affects.

1. **KEV revision and removal history begins on 2025-01-27.** The live KEV JSON feed carries `dateAdded` but no per-record modified timestamp and drops removed entries. This server supplements it from `cisagov/kev-data` (`develop`, CC0-1.0) starting `2025-01-27` across five tracked fields (`dueDate`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, `catalogMembership`); changes before `2025-01-27` and edits to other fields remain unobservable, and `kevHistory` discloses coverage bounds and staleness.
2. **Most KEV entries cite no directive.** 1,277 of 1,716 at catalog `2026.09.18` name neither BOD 22-01 nor BOD 26-04; `directive` is `null` for them rather than inferred from age.
3. **The KEV due date is not reproducible from published SSVC.** In a 24-CVE sample, 9 disagreed with Table 1 under a publicly-exposed assumption and 1 CVE had no enrichment record at all. The two facts are reported side by side and never reconciled.
4. **Vulnrichment coverage is incomplete and can lag.** Not every CVE — including some in KEV — has a record, and a published `Exploitation` value can predate the KEV addition that contradicts it. Rejected CVEs carry `cveState: "REJECTED"` and optional `rejectedReason` rather than SSVC decision points.
5. **Advisory sector coverage is near-zero before 2017.** 729 of 3,937 documents carry no sector note at the 2026-09-24 checkpoint (only rare revised pre-2017 advisories such as `ICSA-12-349-01` and `ICSA-15-335-03` carry one); a sector filter cannot reach documents lacking a note. The gap is disclosed, with the live count, on every filtered call.
6. **No structured CVSS v4 in the advisory corpus.** 392 advisories score only in CVSS v2 at the 2026-09-24 checkpoint, where the upstream publishes no severity label and the band must be derived.
7. **The RSS feeds have fixed rolling windows and no conditional GET.** Each of the six feeds serves a fixed ceiling (30 items for `advisories`, `alerts`, `ics`, `ics_medical`; 10 for `cybersecurity_advisories`, `analysis_reports`) with no upstream pagination, history, or date query. Continuation and `guid` lookups reach only the available current or cached window; an unavailable GUID anchor requires a restart. No ETag or Last-Modified exists, so refresh uses a timer-cached unconditional poll.
8. **Advisory vendor names are unnormalized.** 895 distinct vendor labels across 3,926 documents at the 2026-09-17 checkpoint, with the same company under several spellings, and a few double-encoded upstream (`GeutebrÃ¼ck`, `LeÃ£o`), so `Geutebrück` does not match them. Vendor filtering is substring matching, not an enum.
9. **The KEV feed ignores `If-None-Match`.** Only `If-Modified-Since` yields a 304; a client that trusts the served ETag re-downloads the whole feed (1.74 MB at catalog `2026.09.18`) on every poll.
10. **No Cloudflare Workers deployment.** The mirror needs embedded SQLite and a persistent filesystem; neither exists in an isolate. stdio, HTTP, Docker, and `.mcpb` are the supported surfaces.

---

## Decisions Log

**1. The CSAF mirror seeds itself in the background at startup; out-of-band scripts are the escape hatch; nothing is baked at container build.**
The corpus is one 11.4 MB archive fetched in ~1.5 s, not an API pagination run — so the usual "init out of band, never on startup" posture is calibrated for a cost this source does not have. Requiring a CLI step before a headline capability works is bad DX for `npx` and impossible for an `.mcpb` user, who has no shell into the bundle. `setup()` therefore starts a background `init` without awaiting it when `CISA_CSAF_MIRROR_AUTO_INIT` is true and the mirror has never completed — or was built by an older ingest-content version (Decision 19); KEV, SSVC, and alert tools serve from the first request regardless. `mirror:init` / `mirror:refresh` / `mirror:verify` ship for Docker `exec`, CI, and operators who want explicit control. Build-time baking is rejected on two counts: it adds ~60 MB to the image and ships a snapshot that is stale the day it is built. In Docker the index lives on a named volume at `CISA_CSAF_MIRROR_PATH`, which the image sets to `/usr/src/app/.mirror/csaf.sqlite3`, so a container recreation does not re-seed. Default path: the per-user cache directory (Decision 28).

**2. `better-sqlite3` is a regular dependency, and the `.mcpb` bundle carries it.**
The open question was whether shipping the SQLite driver locks the bundle to the packing platform. It does not. `better-sqlite3@13.0.3` ships all eight platform prebuilds inside the npm tarball — `darwin-{arm64,x64}`, `linux-{arm64,x64}`, `linuxmusl-{arm64,x64}`, `win32-{arm64,x64}`, 16.1 MB total — and `lib/binding.js` selects one at runtime from `process.platform`, `process.arch`, and a musl check. There is no install script, no `prebuild-install` download, and no node-gyp step, so a clean `npx` install on Node needs no build toolchain. Because the prebuilds are all present, the bundle stays cross-platform, and the `NATIVE_BINDING_ENTRY` regex in `clean-mcpb.ts` only targets `@duckdb/node-bindings-*`, so nothing strips it today. Size is the only real constraint: unpacked the package is 26.0 MB, of which `deps/` is 9.8 MB of SQLite C source used solely for a source build. Add a third entry class — `BUILD_ONLY_ENTRY = /^node_modules\/better-sqlite3\/(?:deps|src)\//` — to `clean-mcpb.ts` and the matching literal in `lint-packaging.ts`, which the files' own comments require to be edited together. A separate literal rather than widening `NATIVE_BINDING_ENTRY`: `prebuilds/` is a native binding that must *survive*, and overloading the regex that exists to remove platform-locked natives would invite exactly the deletion that breaks the bundle. Stripped, the zipped contribution is 8.2 MB against 10.7 MB unstripped — comfortably inside the 25 MB registry cap. Under Bun and in the `oven/bun` Docker image the driver is never loaded at all: `openSqliteHandle` uses the built-in `bun:sqlite`.
*Residual risk, deliberately carried:* Node 24+ ships `node:sqlite`, and on Node 26.5.0 it exposes SQLite 3.53.4 with FTS5 and `bm25()` working — a zero-byte driver already inside the Node binary this server pins. The framework's `openSqliteHandle` has no arm for it, so adopting it is a framework change, not a server one. Worth filing upstream; not a blocker, since the prebuild finding removes the portability problem it would have solved.

**3. KEV is an in-memory process-level index refreshed with `If-Modified-Since`, and an HTML body is a transient upstream failure.**
1,716 records and 1.74 MB at catalog `2026.09.18` sit below the mirror tier's floor, and the data is public and byte-identical per tenant, so one shared snapshot with no tenant scoping is correct. Refresh every 30 min conditionally: a no-change poll is a 304 with zero bytes, a change costs 192 KB gzipped. **`If-None-Match` is deliberately unused** — the origin serves an ETag but ignores it on conditional requests and returns the full body, verified against the live ETag in strong, weak, and wildcard forms. Cold start is single-flight and blocking: `setup()` starts the load without awaiting it, and an early request awaits the same promise rather than racing a second fetch; the observed fetch is ~80 ms. A failed refresh with a snapshot in hand logs and keeps serving the old snapshot, with the staleness visible through `cisa_list_reference` topic `sources`; a failed first load throws `catalog_unavailable`, retryable. An HTML body on the JSON route — 46 KB from a Drupal error page — is classified `ServiceUnavailable`, never `SerializationError`: it signals a routing or availability problem the caller can retry past, and labelling it a parse error would make a recoverable outage read as a data-shape defect.

KEV replacement is atomic only after validating the envelope, declared count, every membership-bearing record, and normalized CVE uniqueness. A rejected refresh preserves the prior Last-Modified and membership indexes; a cold rejection is `catalog_unavailable`. Sparse optional metadata stays usable. Discarding an unusable row would assert false negative membership, so the entire snapshot fails instead.

A KEV-consuming response carries `kevFreshness` for the snapshot it used. `lastAttemptedAt` records the start of the last settled check, `lastVerifiedAt` records the last successful verification, and `stale` reports a failed verification of retained data. Cancelled checks preserve the previous outcome. A search with an optional KEV join continues to work while the catalog is unavailable.

**4. Vulnrichment is fetched per CVE on demand with a TTL cache, not mirrored.**
The repository is ~343 MB against a corpus this server touches tens of records from per session — three orders of magnitude of cost for no gain. Path shape verified: `{YYYY}/{block}/{CVE-ID}.json` on branch **`develop`** (`main` 404s), where `block` is the CVE numeric part with its last three characters replaced by `xxx`. Normalized results cache under `ctx.state` at `ssvc/v2/<CVE-ID>` (prefix bumped when `cveState`/`rejectedReason` joined the cached shape so pre-change entries refetch once) for 6 h, best-effort in both directions so correctness never depends on the cache. A 404 caches as a negative for 1 h rather than indefinitely, because CISA enriches continuously. A miss or rejected CVE is `{ found: false, guidance }` — a result the agent reasons about, not a throw — with distinct guidance for a 404, a rejected CVE (`cveState: "REJECTED"` with optional English-preferred `rejectedReason`), a non-rejected record with no CISA-ADP container, and a CISA-ADP container carrying no SSVC metric.

**5. RSS feeds are polled unconditionally on a 15-minute timer, because no conditional-GET mechanism exists.**
Six CISA feeds (`advisories`, `alerts`, `ics`, `ics_medical` at 30 items; `cybersecurity_advisories`, `analysis_reports` at 10 items) serve no `etag` and no `last-modified`, and set `cache-control: private, no-cache, must-revalidate`, so there is nothing to make a request conditional on. A 15-min shared TTL limits refreshes across callers. Feed-and-GUID cursors resume within the available current or cached window (10 items by default, up to 30 explicitly), and `guid` fetches a single matching item in forced `detail: "full"` without `cursor` or `since`. A missing anchor produces restart guidance. `windowCaveat` states each feed's ceiling and routes ICS history to `cisa_search_ics_advisories`; `since` filters only within the available window and discloses when it predates `window.oldest`. Responses lacking a closing `</rss>` tag are rejected as `feed_unavailable` before `fast-xml-parser` can silently accept a truncated body.

Every feed result reports `detail`, the successful fetch timestamp (`fetchedAt`), and whether refresh failed (`stale`). Failed refreshes preserve cached items with safe retry guidance on both surfaces; stale filtered emptiness cannot confirm current absence. All fetch attempts, response reads, and retry backoff share a 45-second deadline, leaving time below the default 60-second MCP timeout to deliver fallback or the declared cold `feed_unavailable` error. Caller cancellation propagates rather than becoming fallback success; returned freshness wrappers never mutate a previous response.

**6. `cisa_get_ssvc` computes the BOD 26-04 timeline from three published decision points plus one caller input, and reports CISA's own assignment separately.**
Inputs: `Automatable` and `Technical Impact` from Vulnrichment, `In the KEV` from this server's local snapshot, and `Publicly Exposed` from the caller's `assetExposure` — the one decision point CISA cannot publish because it is a property of the caller's estate. Output is the Table 1 row number, `timelineLabel` in the directive's own wording, `remediationTimelineDays` (3, 14, 60, or `null` for "Fix on system upgrade"), and `forensicTriageRequired`. When the decision points support computation and `assetExposure` is `'unknown'`, the tool returns both arms. Each computed timeline carries a fixed caveat: this is CISA's published decision logic applied to CISA's published decision points and the exposure the caller stated — not a compliance determination, and not CISA's assigned KEV due date. An early 24-CVE comparison under a publicly exposed assumption found 9 mismatches and 1 missing enrichment record. The current tool reports both facts side by side and assesses agreement only for comparable assignments that cite BOD 26-04.

**7. KEV snapshot honesty pairs `dateAddedFrom` caveats with `cisagov/kev-data` revision and removal history.**
Because the live KEV JSON feed carries `dateAdded` with no per-record modified timestamp and drops removed entries, `dateAddedFrom` still answers additions only and triggers a `snapshotCaveat` notice pointing callers to `changedFrom`/`changedTo`. Post-addition revisions (`dueDate`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, `catalogMembership`) and removals are tracked since `2025-01-27` from `cisagov/kev-data` (`develop`, CC0-1.0) — bundled in `src/reference/kev-history-data.ts` and kept current incrementally in the background — and every KEV response discloses `kevHistory` (`{ start, through, stale }`) so callers know the exact tracked window and whether the latest history poll succeeded.

**8. No DataCanvas.**
The surface is discovery metadata and find-the-record-then-drill-in: advisory titles, vendor and product labels, CVE IDs, dates, severity bands. An agent filters and reads these; it does not run aggregate SQL over them. Row count does not change that — the gate is analytical shape, and this surface fails it. A `canvas_id` with no `dataframe_query` tool would be dead output, and adding the pair would be two tools serving a workflow nobody has.

**9. Every advisory response carries its source URL and attribution; nothing claims public domain for CSAF; no DHS or CISA branding anywhere.**
KEV is a US Government work in the public domain under 17 U.S.C. §105, and Vulnrichment and `cisagov/kev-data` are CC0-1.0 — all clean. The CSAF repository declares **no license** (confirmed against repository metadata), and 1,063 of its 3,926 ICS advisories have `publisher.category: "other"`, meaning CISA republished a vendor's advisory with the vendor's own text and revision history. That is not uniformly a US Government work. So `cisa_search_ics_advisories` and `cisa_get_advisory` both return `url` (the cisa.gov web version), `csafUrl` (the raw CSAF JSON), and an `attribution` string naming the publisher and, for a republication, the originating vendor from the revision history. The attribution is unconditional rather than conditional on `publisher.category`, because the caller should not have to branch on a field to know whether the text is safe to redistribute. Separately, CISA's terms forbid use of the DHS seal, the CISA logo, or any implied endorsement — this constrains the README, both plugin marketplace entries, the icon, and any hosted landing page.

**10. Composition surfaces are named in tool description text, not left for the caller to discover.**
Three chaining points are load-bearing and each is stated where the agent reads it. `cisa_check_cve_status` says its returned CWE IDs chain into the `cwe` filter of both search tools, that the reverse direction — which ICS advisories cover a CVE — is `cisa_search_ics_advisories` with `cve` or `inKev`, and that the parsed NVD reference gives the canonical scoring record. `cisa_search_kev` says vendor and product are CISA's free-text labels rather than CPE names, so a CPE-shaped query belongs elsewhere. `cisa_check_cve_status` accepts a 200-CVE batch precisely so a CVE alias list from a dependency audit can be checked in one call, and says the call costs nothing upstream. No other server is named — the description tells the caller what the value is and what shape it takes, which is what a caller who installed only this server can act on.

**11. The advisory ID pattern accepts `ICSMA` and both suffix forms.**
The pattern carried in the brief, `^ICS[AM]-\d{2}-\d{3}-\d{2}[a-z]?$`, rejects every one of the 188 `ICSMA-` advisories — `ICS[AM]` matches a single character, so it spells `ICSA` or `ICSM`, never `ICSMA` — and rejects `ICSA-16-231-01-0`, a real document with a numeric rather than alphabetic revision suffix. The design uses `^ICS(A|MA)-\d{2}-\d{3}-\d{2}(?:[A-Z]|-\d+)?$`, with no flag: every pattern on this surface is advertised in JSON Schema, which carries no flags, and a `/i` pattern once told strict clients that `ICSA-10-316-01A` — a stored, emitted ID — was invalid, so they rejected whole search pages. The pattern matches the canonical uppercase form every stored and emitted ID takes; input tolerance lives in normalization, which trims, strips a trailing `.json`, and uppercases before the check. Letter suffixes `A` through `F` are observed across 120 documents. Every regex in an advertised schema is flag-free, which the surface smoke test enforces.

**12. The mirror covers the OT distribution only.**
`csaf_files/` holds three distributions: OT (3,926 `icsa-`/`icsma-` documents, the ICS corpus this server is for), IT (89 `va-` documents), and VA (3 `va-` documents, overlapping IT's paths). Mirroring IT and VA would broaden the server past the ICS scope its name and tool surface promise, for 92 documents whose recent members are already reachable through `cisa_get_alerts`. Adding them later is a `series` enum extension plus a second ingest source, not a redesign. The two `va-` distributions also overlap on path, which would need a distribution-qualified primary key — another reason not to take it on for 92 documents.

**13. Sectors are extracted by longest-match against canonical names, with the raw text always retained.**
The sector note is free-form prose, not an enum. Splitting on commas or "and" is definitively wrong: `Healthcare and Public Health` and `Water and Wastewater Systems` contain "and", and `Nuclear Reactors, Materials, and Waste` contains commas — separator splitting produces tokens like `and Water` and `Facilities`. The design matches the 16 canonical sector names plus a small alias table, longest-first, consuming each hit. The table includes the one-to-one short forms `Water`, `Transportation`, `Healthcare`, `Healthcare, Public Health`, and `Health, Public Health`: longest-first consumption already stops a bare `Water` or `Transportation` from matching inside `Water and Wastewater Systems` or `Transportation Systems`, and adding them resolved 30 advisories that had previously lost a named sector — 8 that resolved to nothing, and 22 compound notes such as `Energy, Healthcare, and Transportation` that resolved only partially. `Critical Facilities` stays unaliased because it has no one-to-one reading. Validated across the corpus: of the 3,197 documents with a sector note, 2,403 resolve to at least one canonical name, 793 carry only the `Multiple` sentinel, and 1 (`Critical Facilities`) resolves to nothing. `sectorsRaw` carries the verbatim text in every case, so nothing the caller might need is lost to normalization.

**14. Maximum CVSS is computed from per-vulnerability scores, and a v2-only band is flagged as derived.**
`document.aggregate_severity` exists on only 52 of 3,926 documents, so it cannot back a severity filter. `maxCvss` is the maximum `baseScore` across every `vulnerabilities[].scores[].cvss_v3|cvss_v2`. `cvss_v3` always carries `baseSeverity`; `cvss_v2` never does across all 697 occurrences, so the band is derived from the CVSS v2 thresholds and marked `severityDerived: true` rather than presented as upstream's. The corpus sample carried no structured `cvss_v4` scores. CVSS v4 notes remain prose. An unambiguous FIRST calculator vector can be exposed separately from the scored metrics.

**15. `cisa_get_advisory` uses outline-on-overflow, not truncation.**
783 of 3,926 advisories exceed the 24 KB default budget, 102 exceed 100 KB, and the largest is 1.38 MB with 544 vulnerability entries and 585 products. Returning those whole burns the caller's context; truncating them either hides data or desyncs `content[]` from `structuredContent`. `outlineOnOverflow` returns a complete, honest section outline with per-section byte sizes and a re-call contract, and `selectSections` serves the selection. The re-call is stateless — the mirror lookup is deterministic, so the handler re-reads the row. The `products` arm is not capped: the outline treats `products` as one indivisible section, so a cap would drop rows no re-call can recover and take their product names out of the search index. A caller who asks for `sections: ["products"]` on a 585-product advisory has asked for all 585.

**16. A not-yet-seeded mirror is a typed retryable error, not an empty result.**
An empty search result would be a lie — it asserts that nothing matches when the index simply does not exist yet. `mirror_not_ready` carries `ServiceUnavailable`, `retryable: true`, and a recovery naming `cisa_list_reference` topic `sources`, which reports the sync status and document count. That routing target is deliberately ungated and network-free: it is callable precisely in the situation the agent is recovering from.

**17. No prompts.**
Every workflow this server serves is a direct lookup or a filtered search whose parameters the tool schema already describes. A prompt template would restate tool descriptions in a surface fewer clients expose.

**18. The `cisa://advisory/{advisoryId}` resource carries the same outline-on-overflow treatment as the tool, not a bare full read.**
An earlier draft of this design had the resource always return `cisa_get_advisory`'s full arm on the reasoning that a resource read is a single fixed shape. That contradicts Decision 15's own reasoning: nothing about reading an advisory through a resource template makes a 1.38 MB, 585-product document any cheaper to hand back whole, and a resource client has no `sections` parameter to opt out with the way a tool caller does. The resource now runs the identical `outlineOnOverflow(doc, { budget: 24_000 })` the tool's no-`sections` call uses, alongside `indexCheckpoint`, `indexLastSyncedAt`, best-effort `advisory.kevCves`, and `kevFreshness`/`kevNotice`, with `cacheHint: { ttlMs: 0, cacheScope: 'private' }`; a caller who lands on the outline arm follows up with `cisa_get_advisory` to name the sections, CVEs, or `vulnerabilityDetail: "summary"` it needs.

**19. The index records the ingest-content version it was built with, and an older index re-ingests itself in place on boot.**
`refresh` reprocesses only documents whose upstream revision date moved, so a change to what ingest derives from an unchanged document — a lifted product cap, a new sector alias, a new junction table — would otherwise never reach an existing local or hosted index. `INGEST_CONTENT_VERSION` in `ingest.ts` is written to `mirror_meta` after the runner commits a successful full `init`; an index with a lower or absent value is stale. At boot, on stdio and HTTP alike and gated by `CISA_CSAF_MIRROR_AUTO_INIT`, `autoInit()` runs a background `init` over a stale index. That needs no readiness gap: the framework runner keeps `completed_at` across an in-progress run, so `ready()` stays true and every existing row keeps serving until its upsert lands, and a failed or interrupted run leaves the version stale for the next boot to retry. Measured on the full corpus: the 11.4 MB archive and all 3,926 advisories re-ingest in about 2 s, changing the stored content of 40 documents (10 over the former product cap, 30 with newly resolved sectors) and filling `advisory_cwes`. Two side effects while it runs: the sync checkpoint resets when the run starts and climbs back to its prior value as pages land (the runner seeds a from-scratch `init` with no checkpoint), and a CWE search may miss matches because `advisory_cwes` is still filling, so `cisa_search_ics_advisories` reads the ingest-content version in the search transaction and discloses the result as possibly incomplete while the index is stale, withholding its confident zero-hit fragment. `mirror:verify` reports a stale version as a warning rather than a failure, because the index still serves. Rejected: re-deriving content inside a migration, which cannot re-read documents the index stores only in normalized form, and requiring an operator `mirror:init`, which an `.mcpb` user has no shell to run. Raise the constant whenever ingest would store different content for an unrevised document.

**20. A `q` with nothing to search is an error, and an unsearchable token is dropped.**
Dropping the `MATCH` clause for a whitespace or bare-quote `q` answered the whole corpus under a filter the caller believed applied, and a punctuation token inside an AND chain (`siemens --`) became an empty FTS5 phrase that matched nothing. `toFtsMatch` now keeps only tokens with a letter, digit, or private-use character — the categories the `unicode61` tokenizer indexes by default (its Unicode 6.1 tables differ only on characters assigned or recategorized since, none of which appear in the index's vocabulary) — and throws `empty_search_text` when none remain. The throw is service-side rather than a schema refine, because a schema rejection surfaces as `-32602` before the handler and loses the recovery hint.

**21. Every caller-supplied pattern matches literally.**
The resource's advisory-ID completion prefix escapes `\`, `%`, and `_` and runs under `LIKE … ESCAPE '\'`. Vendor and product filters use literal substring matching (Decision 36), so `Siem_ns` does not match Siemens and `OpenPLC_V3` still matches its literal underscore. The one remaining `LIKE` in the service (`maxCvssVersion LIKE '2%'`) is a constant. FTS5 input is neutralized by quoting (Decision 20), and `cisa_search_kev`'s substring filters are plain `includes()` with no pattern syntax.

**22. KEV membership joins the in-memory snapshot to `advisory_cves`; it is required only when the caller asks for it.**
`inKev` binds the snapshot's ~1.7k CVE IDs as a single JSON array through `json_each(?)`: measured on the full index, 1.1 ms for the count against 1.4 ms with 1,717 bound parameters and 1.9 ms with a temp table per call, and it has no bound-variable ceiling or connection-scoped state. `kevCves` reuses the full CVE rows the page's 20-CVE preview is already cut from, so it adds no query — 0.04 ms on the heaviest possible page (4,875 membership rows) and 682 bytes of `structuredContent` / 1,646 of `content[]` on a blank 50-result page. Availability is split: `inKev` awaits the snapshot and fails retryably (`catalog_unavailable`), while an unrelated search reads only a snapshot already in memory and, without one, omits `kevCves` with a notice. Awaiting the snapshot there would put a KEV outage — up to a retried 30 s timeout — in front of every advisory search. Rejected: mirroring KEV into the SQLite index, which would add a second refresh path for data the process already holds.

**23. `cves` is the sub-section selector for `vulnerabilities`, and the outline lists the IDs to choose from.**
The framework's `selectSections` stops at top-level keys by design and leaves sub-section selection to the server. `cves` narrows `vulnerabilities` to the named entries and is validated against the advisory's own CVE list, both errors thrown in the handler so their recovery hints reach the caller. Listing the CVE IDs in both outline arms is what makes the selector usable; it costs up to ~9.3 KB per surface on the 544-CVE advisory, still under the budget. The outline element extends the framework's strip-mode schema instead of reusing it — reused verbatim, the parse would silently drop `cves`. Product definitions can be numerous, so the outline omits their IDs. A caller can use `productIds` from vulnerability references or find a model with `productQuery`. Projecting both sections at read time keeps unrelated fixes out of a model lookup while preserving the complete advisory for unfiltered reads.

**24. `cisa_check_cve_status` offers a compact projection and an explicit remainder for oversized batches.**
`summary` keeps the eleven triage fields (`cveId`, `inKev`, dates, `daysUntilDue`, `overdue`, `directive`, vendor and product labels, the ransomware and forensic-triage flags) and reuses `KevRecordSchema`, whose omitted fields are optional. Historically measured on catalog `2026.09.24` over the 200 most recently added CVEs: `structuredContent` 308,063 → 52,734 bytes, `content[]` 298,391 → 60,958 bytes. `full` remains the default; `summaryNote` discloses the projection only under `summary`. The shared read-limit policy accepts up to 1,000 IDs but processes 200 per call, returning every remaining normalized ID as `unprocessedIds` with follow-up guidance. This bounds each response without silently discarding scan results. `CISA_CLAMP_OVERSIZED_INPUTS=false` restores rejection above the workload cap.

**25. Every URL in KEV `notes` becomes a reference; the prose around them stays whole.**
Upstream puts URLs in `notes` comma-joined, inside prose, in parentheses, and once with a `;` inside the URL — shapes the original `url` / `Label: url` split never read, which left 15 ED-era entries with no reference at all. The parser now extracts every URL, keeps notes order, trims sentence punctuation, and leaves prose segments verbatim with their URLs, because stripping the URLs would strand `()` and `please see:`. Labels attach only to the exact `Label: url` shape. Against catalog `2026.09.24`: references 2,947 → 3,252, entries with no `nvd` reference 15 → 0, entries with `notesCommentary` 166 → 122, and no existing reference lost. The parse stays linear in the length of `notes`, because `notes` is upstream text parsed on every catalog load: the `;` rejoin carries whether the last segment ends in a URL rather than rescanning the growing segment, and the punctuation trim is one backward pass against a paren balance counted once.

**26. The KEV zero-hit notice is computed from per-filter counts, and a `nameContains` with nothing to search is an error.**
Choosing fragments by which filters were present blamed filters that matched on their own, such as the vendor-label and CWE fragments on any call that set them. On a zero-hit result only, one pass over the snapshot counts each filter alone and what dropping it would restore; the notice names the filter that matches nothing — and, when it is the only one, what dropping it restores, which is nothing when the other filters also miss together — or else the filters whose removal restores results and how many. The directive and `overdue`/`dueAfter` fragments read the snapshot and the echoed `asOf` rather than a fixed 2026 threshold or the wall clock. A `nameContains` that folds to no token throws `empty_search_text` from the service, mirroring Decision 20: an empty result would claim nothing matched when nothing was searched. One that folds only part of the query away — `漏洞 siemens` — searches the surviving tokens and says so in a notice naming the dropped words and the tokens searched: the results are unchanged, since folded record text can never contain the dropped characters, but a silent drop let a widened query read as if every word had matched.

**27. Agent-facing text states no KEV count that changes with a catalog release.**
Static descriptions and `cisa_list_reference` topic `kev_fields` had carried figures like "58 entries" and "of 1,716" that went wrong with the next release. They now say "most" or "some" or nothing, and runtime text that needs a figure computes it from the loaded snapshot — the empty-`cwes` count in the zero-hit notice, for one. `kev_fields` drops its figures rather than reading the snapshot so the tool stays free of service dependencies (Decision 16); topic `sources` already reports the live `count`. Counts in this document are labeled with the catalog version they were measured on.

**28. The index defaults to the per-user cache directory, and a store that cannot be opened is a non-retryable `mirror_unavailable`.**
The index defaults to `csaf.sqlite3` under `cisa-cybersecurity-mcp-server` in `~/Library/Caches` (macOS), `%LOCALAPPDATA%` (Windows), or an absolute `$XDG_CACHE_HOME` else `~/.cache`. This avoids the unwritable working directories some desktop clients use; the cache is appropriate because one archive rebuilds the index (1.9 s in the original temp-HOME probe from `/`). `defaultCsafMirrorPath()` accepts the host for isolated tests. Docker explicitly keeps the index on its mirror volume. There is no fallback to an old working-directory index. The framework wraps open/initialization failures as path-free `DatabaseError`s and retains the errno/driver failure on the cause chain. `classifyStoreOpenFailure` maps permanent failures to `not_writable`, `read_only`, `missing_directory`, `not_a_directory`, or `not_a_database`; both tools and the resource report non-retryable `mirror_unavailable`. SQLite `BUSY`/`LOCKED` families, including extended variants, instead report retryable `mirror_busy`, allowing a later open to recover without restart. Unrelated failures stay unclassified. Listing/completion degrade to empty under either classified failure; `sources` reports permanent reasons or transient `busy`. Directory paths stay in server logs. Rejected: package-directory storage, which varies under npx and bundle updates, and temporary storage, which re-seeds after reboot.

**29. The advisory index refreshes once at boot and on schedule, on every transport, through one `maintain()` pass.**
Cron jobs were gated to HTTP on the theory that a stdio server is short-lived, but a desktop client keeps a stdio child up for its whole session, and under stdio nothing ever refreshed the index or the KEV snapshot after the first load: IDs from `cisa_get_alerts` missed in `cisa_get_advisory` indefinitely. Both jobs now register on every transport; the framework destroys them on every shutdown path, stdin EOF included (measured exit 20–60 ms after EOF). Boot and the scheduled job run the same `maintain({ autoInit, refresh })`: a never-synced or content-stale index seeds or re-ingests under auto-init and nothing otherwise — a refresh on an empty store would fetch all 3,937 documents one by one — and a synced, current index refreshes. The boot refresh covers the short launch that never reaches a tick. It runs in the background and costs one conditional request: measured over five interleaved stdio launches each, `initialize` answered at a median 324 ms with it and 313 ms with the cron `off` (ranges overlap), and the 304 refresh completed 48–63 ms after scheduling. The first refresh after a seed downloads the full manifest once (445 ms, nothing changed), because `init` does not record the manifest ETag. An index last synced 2026-09-19 applied 13 advisories in about 0.6 s at boot. Running the seed from the schedule too means a seed that failed or was skipped at boot is retried on the next tick instead of on the next start. `CISA_CSAF_MIRROR_AUTO_INIT` still gates only seed and re-ingest; the refresh cron's `off` disables both the schedule and the boot refresh. Rejected: refreshing only when the index is older than the interval — a cron is a schedule, not an interval, and `node-cron` exposes no previous fire time — for a saving of one 304.

**30. Two processes sharing one index coordinate preflight and sync; the framework fences writes.**
The per-user default puts every stdio session on one file. `sync-lease.ts` keeps a `mirror_meta` row `sync_lease` holding `{ owner, mode, expiresAt }`; claim, renewal, and release each read and write it inside `BEGIN IMMEDIATE`, so the check and write are atomic across processes. The owner is `<hostname>/<pid>/<random>` per service instance. The TTL is 120 s and the holder renews every 30 s on an unref'd timer; losing ownership aborts the sync, and a crashed holder's lease becomes available after expiry. A process finding a live lease or its own active sync skips and keeps serving reads. `close()` aborts active work and releases the lease before closing the store. The `mirror:init` and `mirror:refresh` scripts take the same lease and exit 0 when skipped. This outer lease covers readiness and content-version preflight and coordinates with older server and CLI versions. The framework's SQLite sync lease separately fences page and state commits, preventing a holder that lost ownership from committing. Retaining both preserves preflight coordination during upgrades without replacing the framework's write fencing. The server lease uses the existing `mirror_meta` table and needs no migration. Rejected: a lockfile beside the database, which goes stale on a crash and needs its own path handling.

**31. `off` disables a refresh cron; empty means the default; anything else `node-cron` rejects fails startup.**
The docs said an empty value disabled a schedule, but `parseEnvConfig` reads empty, whitespace-only, and unsubstituted `${…}` values as unset — deliberately, because the `.mcpb` host forwards `""` for every option left blank — so the default applied and the `trim() === ''` guard in the scheduler was unreachable. Meanwhile `off`, `none`, and a mistyped expression all "disabled" a job the same way: a warning and a server running without it. The cron schema now trims, reads `off` in any case as the disable value (matching the `on`/`off` vocabulary `z.stringbool()` accepts), and refines everything else against `node-cron`'s own `validate()` — the check `schedulerService.schedule` applies — so an invalid value fails startup with a `ConfigurationError` naming the variable. Keeping empty as the default matters more once schedules run on stdio (Decision 29): "empty disables" would switch refresh off for every `.mcpb` user who left the field blank.

**32. Every advisory read reports how current the index is, and a miss says the advisory may be newer only when the date its ID encodes is after the last sync.**
Both `cisa_get_advisory` and `cisa://advisory/{advisoryId}` now read `doc`, `siblingIds`, `indexCheckpoint`, and `indexLastSyncedAt` in a single SQLite transaction (`getAdvisorySnapshot`, without `COUNT(*)`) and return `indexCheckpoint` and `indexLastSyncedAt` on every hit (full, section-selected, or outline) as well as every miss (and in `advisory_not_found` error data on the resource). On a miss, the guidance states both timestamps, and the "may be newer than the index" note keys on the ID's own date — `20YY` plus day-of-year `DDD`, via `advisoryIdDate` — being strictly later than the UTC date of the last completed sync and not later than today; an out-of-range day gets no note. Not the checkpoint: it is the newest revision timestamp ingested, which trails the last sync (2026-09-17 against a 2026-09-19 sync on the probed index), so an ID dated between the two was published before a sync that did not find it. Not CSAF `tracking.initial_release_date` (`initialReleaseDate`) either: a republished vendor advisory carries the vendor's earlier date there (the ID date is later for 873 of 1,063 republications). A same-day ID gets no note, which errs toward not claiming something new. The note links the advisory's cisa.gov page.

**33. The ICS zero-hit notice is computed from per-filter counts, in one aggregate query that shares the search's clauses.**
Fragments chosen by which filters were present blamed filters that matched on their own: across 400 seeded filter combinations on the full index, 151 of 210 zero-hit notices blamed a filter that matched alone — 82 of them asserting the corpus lacked a CVE or CWE it carries — and 61 never named the filter that matched nothing. The notice now follows Decision 26. On a zero-hit result only, `filterCounts` scores every applied filter in one statement. Each predicate is evaluated once per row into a flag column of a `MATERIALIZED` CTE, and the sums read the flags. Without `MATERIALIZED`, SQLite flattens the flags into every aggregate and re-runs the text matches once per sum: 118 ms against 26 ms with all sixteen filters. Both `search()` and the count query build from `filterClauses`, so the counts cannot drift from the search they explain. The one difference is `q`: `search()` matches it through the FTS join that bm25 ranking needs, and the count query matches it through a rowid subquery over the same `MATCH` expression. Re-run over the same seeded 400 combinations, the count query agreed with 1,356 brute-force searches across 209 misses, with no mismatch. The sector, `ICSMA`, and `inKev` fragments now fire only on an index where that filter matches nothing, which the full corpus never produces. `sectorCoverage` carries the sector disclosure on every sector call, and the drop-one counts replace the other two hints. On a content-stale index a `cwe` that matches nothing is withheld, as are the count sentences that would lean on it. Rejected: skipping the query for a single-filter miss, which would save 0.6 ms at the cost of a second code path, and 2n `COUNT(*)` queries, which scan once per filter.

**34. Agent-facing text states no advisory-corpus count, and the coverage figures follow the index after every sync.**
Tool/field schemas are built before the index can seed, and static reference topics remain service-free (Decision 16), so they carry no corpus counts that drift after refresh. Topic `sources` reads the live row count. The search transaction supplies the zero-hit filter counts and coverage counts. Coverage notices use thousands-grouped figures. The coverage scan was measured at 3 ms, so it remains memoized. Its key combines SQLite `total_changes()` for this connection and `PRAGMA data_version` for commits by another connection: applied pages, including partial refreshes and external row changes, replace the memo without advancing successful-completion metadata or restarting the server. The CSAF counts in this document are labeled with the checkpoint they were measured on.

**35. `nameContains` spells the fifteen Latin letters NFKD cannot decompose the CLDR Latin-ASCII way, on both sides.**
NFKD leaves `ß æ ð ø þ đ ħ ı ĸ ł ŀ ŉ ŋ œ ŧ` (U+00C0–U+017F) outside a-z, so the `[^a-z0-9]` sweep turned each one into a separator. The fragments on either side then matched as substrings: `Straße` searched `stra e` and returned 88 entries through "administrator", and `Ærø` searched `r` and returned the whole catalog. `normalizeText` now replaces them after lowercasing and before NFKD, which would otherwise split `ŀ` and `ŉ`. The spellings are CLDR's `ß`→`ss`, `æ`→`ae`, `þ`→`th`, `œ`→`oe`, and so on, with one exception: `ŉ` becomes `n` rather than `'n`, because the apostrophe would split the word. Capitals, `ẞ` included, reach the table lowercased. Record text passes through the same function, so matching stays symmetric. `queryTokens` checks for dropped letters after the same fold, so `Straße` and `Øre` are no longer reported as dropped, while `漏洞` and a Latin letter outside the table such as `ƒ` still are. Plain ASCII and NFKD-decomposable queries return byte-identical results on catalog `2026.09.24`, and no KEV record at that version contains one of the fifteen letters. The table stops at Latin Extended-A: 791 of 1,453 Latin-script letters have no a-z fold, mostly IPA and later extensions, and the dropped-word notice covers those. Rejected: dropping one-character tokens. The widening came from multi-letter fragments, and a caller's `7` or `x` is a real token. ICS `q` needs no fold: FTS5 `unicode61` keeps these letters inside a token on both drivers.

**36. Match vendor and product labels with the same Unicode rules on both sides.**

KEV labels, ICS labels and advisory product selection use `foldLabel` for case, compatibility decomposition (NFKD), combining marks, dashes, curly quotes and space separators. A query that folds to blank fails with `empty_search_text` because an empty substring would match everything. Display and suggestions retain source spellings.

SQLite `instr` compares the folded vendor and product columns literally. Computing them on write keeps Unicode work off the per-row search path. A combining mark separates folded labels because folding removes every such mark from the query. A literal pipe can match within one label but cannot join two labels into a hit. Raw product names and families remain available to FTS5. The KEV `nameContains` and ICS `q` tokenizers are separate. Search cursors bind to folded filters and still accept the previous key for the same query.

Repairing the upstream mojibake, so that `Geutebrück` matches, is not attempted.

**37. Blank optional inputs and cross-tool `inputAliases` rely on framework defaults without altering `tools/list` schemas.**
All seven tools declare `readOnlyHint: true` on `@cyanheads/mcp-ts-core@^0.13.29`, so framework `blankAsUnset` treats `""` on any optional or defaulted input as unset while keeping required fields, whitespace-only strings, nonblank malformed values, and blank list members rejected. Five tools declare narrow, one-to-one `inputAliases` (`cisa_search_kev`, `cisa_search_ics_advisories`, `cisa_check_cve_status`, `cisa_get_ssvc`, `cisa_get_advisory`) that compose with `caseStyleAliases` and `string_as_array` single-string CVE wrapping without adding alias keys or `""` unions to `tools/list`. Alias collisions (including alias + blank canonical) and intentional non-goals (`cve`/`cves`/`cveId`/`q` on KEV search, `nameContains` on ICS search, `publishedFrom`/`dateAddedFrom` on alerts, `product` vs `productIds` and `detail` vs `vulnerabilityDetail` on `cisa_get_advisory`) stay rejected.

**38. KEV revisions and removals are served from a bundled `cisagov/kev-data` baseline plus non-blocking incremental GitHub polling.**
Recomputing full git history at startup is impractical in npm/MCPB/Docker installs, while a static-only file would age between releases. `scripts/generate-kev-history.ts` (`bun run kev-history:generate`) deterministically builds `src/reference/kev-history-data.ts` from `cisagov/kev-data` (`develop`, CC0-1.0, since `2025-01-27`) by diffing raw non-empty trimmed values across consecutive parseable snapshots (so column backfills never manufacture revisions). At runtime `KevHistoryService` serves synchronously from memory and polls GitHub commits + up to 25 raw snapshots per pass on `CISA_KEV_REFRESH_CRON`, persisting an atomic `kev-history-cache.json` beside `csafMirrorPath` and backing off on 403/429 without blocking or failing KEV queries.

**39. ICS `published` uses CISA's advisory-ID date, `initialReleaseDate` preserves CSAF `tracking.initial_release_date`, and ICS search surfaces per-advisory `cwes`.**
On republished vendor advisories, CSAF `tracking.initial_release_date` often reflects an earlier vendor publication date rather than when CISA released the advisory. Migration 6 (`advisoryStoreSpec` `version: 6`) backfills `published` (from `advisoryIdDate()`, falling back to `initialReleaseDate`) and `initialReleaseDate` offline from stored rows without rebuilding FTS or bumping `INGEST_CONTENT_VERSION` (remains `5`), while disclosing that `published > revised` can occur on some upstream documents (`ICSA-25-182-02`). `cisa_search_ics_advisories` also projects up to 20 numeric-sorted `cwes` (pinning an active `cwe` filter into slot 20 if beyond 20) plus `cweCount` whenever `ingestContentVersion >= 1` (`CWE_INGEST_CONTENT_VERSION`), omitting them with an unconditional notice on older pre-CWE indexes.

**40. Zero-hit label suggestions cap at 10, short KEV `nameContains` tokens match boundaries only, and singular/plural pairing is shared.**
Uncapped zero-hit label suggestions could return thousands of rows on broad vendor/product stems (`MAX_LABEL_SUGGESTIONS = 10` in `src/services/label-search.ts`, with singular/plural overflow wording and thousands-grouped ICS counts). On `cisa_search_kev`, `nameContains` tokens of `<= 3` characters match only at folded word starts or internal CamelCase suffixes (`camelCaseBoundaries` + `addShortPrefixes`) to eliminate mid-word false positives while keeping `RCE`, `iOS`, `DoS`, `APIs`, `VMware`, `IPv4`, `SMBv3`, and `OpenSSL` searchable. Both ICS `q` (canonical FTS5 `OR` groups) and KEV `nameContains` (whole-word paired match) share `wordNumberVariants` (`src/services/search-text.ts`) for regular English singular/plural pairing on `>= 3`-letter ASCII words, leaving 3-letter words ending in `-s` and `UNPAIRED_NUMBER_WORDS` single-form.

**41. `cisa_get_alerts` covers six feeds, supports single-item `guid` lookup, converts full non-advisory descriptions to Markdown, and rejects truncated RSS bodies.**
Adding `cybersecurity_advisories` (10 items), `analysis_reports` (10 items), and `ics_medical` (30 items) alongside the original three 30-item feeds covers CISA's full XML publication surface. `guid` fetches one item in forced `detail: "full"` without `cursor`/`since` (`conflicting_filters`). Full detail for non-advisory items uses a linear-time, zero-dependency HTML-to-Markdown converter (`feedHtmlToMarkdown`) preserving links (resolving `#fragment` anchors against `item.link`), lists, code, and GFM tables while unwrapping legacy MAR 1×1 layout tables. Checking for a closing `</rss>` tag prevents `fast-xml-parser` from silently turning truncated upstream responses into partial or empty lists.

**42. `cisa_get_ssvc` surfaces rejected CVE state and reasons, bumping the SSVC cache prefix to `ssvc/v2/`.**
A rejected CVE in Vulnrichment previously looked identical to an unenriched CVE. `normalizeVulnrichment` now extracts `cveState` (`cveMetadata.state`) and English-preferred `rejectedReason` (`containers.cna.rejectedReasons`, distinct paragraphs joined by `\n\n`), gives rejection-specific guidance, and separates rejected vs unenriched counts in batch notices (suppressing the incomplete-coverage notice when every miss is rejected). Bumping the `ctx.state` prefix to `ssvc/v2/` forces pre-change cached entries to refetch cleanly once.

**43. `cisa_get_advisory` adds `vulnerabilityDetail: "summary"` and best-effort `advisory.kevCves`.**
Multi-CVE advisories can hold hundreds of entries where callers only need severity, KEV status, and remediation categories before drilling into specific CVEs. `vulnerabilityDetail: "summary"` projects `AdvisoryVulnerabilitySummarySchema` (applying `productIds`/`productQuery` scoping first, bypassing `outlineOnOverflow`, and rejecting explicit `sections` omitting `vulnerabilities` with `vulnerability_detail_needs_vulnerabilities_section`), and the outline points to it whenever an advisory covers more than 20 CVEs. Both `cisa_get_advisory` and `cisa://advisory/{advisoryId}` attach best-effort `advisory.kevCves` from `getKevCatalog().currentView()` without ever blocking or failing on a KEV outage, carrying `kevFreshness` or an unloaded-KEV notice (`notice` enrichment on the tool, `kevNotice` output field on the resource).
