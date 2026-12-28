# Changelog

All notable changes to this project. Each entry links to its full per-version file in [changelog/](changelog/).

## [0.7.0](changelog/0.7.x/0.7.0.md) — 2026-12-28 · ⚠️ Breaking

Tracks KEV revisions and removals, adds compact advisory summaries and KEV/index freshness, expands RSS feeds with guid lookup and Markdown conversion, surfaces rejected CVE states in SSVC, and improves ICS dates, CWEs, and input ergonomics.

## [0.6.3](changelog/0.6.x/0.6.3.md) — 2026-12-20

ICS searches now find product families, and vendor and product filters match CISA labels across accents and punctuation variants.

## [0.6.2](changelog/0.6.x/0.6.2.md) — 2026-12-14

Find the fixes for a specific product in a CISA advisory.

## [0.6.1](changelog/0.6.x/0.6.1.md) — 2026-12-10

Expand ICS advisory search and bind search cursors to their queries.

## [0.6.0](changelog/0.6.x/0.6.0.md) — 2026-11-27 · ⚠️ Breaking

Preserve advisory notes and disclose incomplete CISA data.

## [0.5.0](changelog/0.5.x/0.5.0.md) — 2026-11-13 · ⚠️ Breaking

CISA advisory reads retain vulnerability references and ICS search finds republished advisories by their originating vendor IDs.

## [0.4.1](changelog/0.4.x/0.4.1.md) — 2026-11-11

KEV triage summaries, corrected SSVC timeline comparisons, and exact advisory revision guidance

## [0.4.0](changelog/0.4.x/0.4.0.md) — 2026-10-31

CISA investigation guide and scoped advisory applicability evidence

## [0.3.2](changelog/0.3.x/0.3.2.md) — 2026-10-14

cisa_get_advisory keeps relationship products and selects them with productIds; impossible calendar dates are rejected on all nine date filters; KEV, feed, and advisory-index refreshes no longer hide failures; mirror:refresh works from the published package.

## [0.3.1](changelog/0.3.x/0.3.1.md) — 2026-10-08

mcp-ts-core 0.13.14: error results carry their request ID; a numeric string for a number, a lone string for a list, and null for an optional field are repaired before validation; and an advisory index that cannot be opened no longer names its directory.

## [0.3.0](changelog/0.3.x/0.3.0.md) — 2026-09-25 · ⚠️ Breaking

The ICS advisory index moves to a per-user cache directory and refreshes at boot and on schedule on every transport, under a cross-process sync lease; ICS zero-hit notices are computed from per-filter counts, and an invalid refresh cron now fails startup.

## [0.2.0](changelog/0.2.x/0.2.0.md) — 2026-09-25 · ⚠️ Breaking

Adds a summary detail to cisa_check_cve_status, reads every KEV notes URL into references, and computes zero-hit notices from per-filter counts; a nameContains with nothing to search is now rejected, and advisoryId patterns are advertised in their canonical, flag-free form.

## [0.1.3](changelog/0.1.x/0.1.3.md) — 2026-09-22

Adds cwe and inKev search filters and cves-narrowed advisory reads; removes the 200-product cap, fixes silent search-filter widening, and resolves more sector aliases.

## [0.1.2](changelog/0.1.x/0.1.2.md) — 2026-09-20

The public hosted endpoint at https://cisa-cybersecurity.caseyjhand.com/mcp is now published in server.json remotes and documented in the README.

## [0.1.1](changelog/0.1.x/0.1.1.md) — 2026-09-19

First published release — seven cisa_ tools and two resources over the CISA KEV catalog, Vulnrichment SSVC decision points, the full CSAF ICS advisory corpus, and CISA's publication feeds. Keyless, read-only, stdio and Streamable HTTP.
