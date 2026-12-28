---
name: cisa-cybersecurity-guide
description: Use cisa_* tools to triage vulnerability lists and trace ICS advisory applicability from CVEs through product definitions, relationships, and scoped remediations. Use for CISA evidence, KEV deadlines, SSVC timelines, affected versions, and recent advisory monitoring when incomplete coverage could change the conclusion.
license: Apache-2.0
metadata:
  author: "cyanheads"
  version: "1.5"
---

## Scope

Use CISA evidence to prioritize an existing vulnerability inventory or investigate an ICS or medical-device advisory. Establish asset identity, installed version, and network exposure from the caller's inventory; these tools do not discover assets or scan them. CISA's published evidence does not establish that an arbitrary asset is affected, exploitable, or compliant.

## Identifiers

- Carry CVE IDs from the inventory into KEV and SSVC lookups, or from advisory results into per-CVE investigation. A CWE describes a weakness class; it is not a substitute for a CVE or an affected-product match.
- Take advisory IDs from cisa_search_ics_advisories or an ICS feed result. When `siblingIds` lists other documents, compare their revision histories before choosing which to cite. A shared base ID alone establishes no supersession order.
- Take product IDs from the selected advisory's vulnerability status, score, remediation, flag, or threat references. Preserve their spelling and case, and resolve them against that same advisory's product definitions. They are opaque identifiers, not version strings or identifiers shared across advisories.
- A relationship product definition references component product IDs. Retrieve those definitions separately; selecting the relationship does not expand them.

## Gates

1. Before reporting an absence, identify which dataset answered and whether its coverage supports the claim. Check cisa_list_reference for source state when freshness or index readiness matters. A KEV miss means absence from that snapshot, not absence of exploitation; inspect `removedOn` and `kevHistory` before treating an absence or change window as complete. An SSVC miss does not establish low risk; treat `fetch_failed` as unavailable evidence separately from confirmed absence, and distinguish `cveState` `REJECTED` (with `rejectedReason`) from unenriched CVEs. Every cisa_get_advisory response reports `indexCheckpoint` and `indexLastSyncedAt` so you can check index currency on hits and misses alike.
2. Before excluding a vendor or product, inspect the applied filters and coverage notices. Sector filters omit documents with no sector note; score filters omit documents with no score. Broaden restrictive discovery filters before claiming that no relevant advisory exists. If the index reports a partial sync, a zero-hit search covers only the rows it holds.
3. Before calling an asset affected or recommending a version-specific fix, read the selected vulnerability's product status, resolve the referenced product definitions, and compare their version expressions with the asset inventory. An advisory-level vendor match or maximum CVSS score does not establish applicability to every product or CVE in it. Read product-scoped flags and impact statements before explaining a not-affected status.
4. Keep unresolved product and group references unresolved. A missing definition or an empty applicability list does not establish that a remediation applies to every product, or that an asset is unaffected. Follow the advisory's source references when its normalized evidence cannot settle the match.
5. State asset exposure only from evidence about the caller's estate. When exposure is unknown and the decision points support computation, retain both BOD 26-04 timeline branches. Report the computed timeline separately from CISA's assigned KEV due date and preserve the assigned date when enrichment is missing or the timelines disagree. If the KEV entry cites no directive, treat the basis for its assignment as unknown.
6. Before calling a result set complete, follow its search continuation, process any returned `unprocessedIds`, and inspect selection or outline notices. Search previews and advisory outlines do not contain full vulnerability entries or product definitions. Preserve source links and attribution with the evidence used in the answer.

## Core chain

For scan triage, check the inventory's CVEs with cisa_check_cve_status, then use cisa_get_ssvc for the CVEs requiring a decision based on asset exposure. Keep inventory applicability, KEV membership, assigned due dates, and computed timelines as separate facts in the resulting priorities.

For ICS applicability, pass the inventory's CVE list to cisa_search_ics_advisories in `cves` (results also surface per-advisory `cwes` and KEV overlap). For each advisory, pass its `matchedCves` to cisa_get_advisory (whose hits also include `advisory.kevCves` when the KEV snapshot is loaded), then retrieve the product definitions named by the relevant status and remediation entries. Follow relationship components before comparing an installed version. Report the matching status and scoped remediation together, or state the unresolved evidence that prevents a match. Use `unmatchedCves` to identify IDs with no indexed advisory. A partial index can still supply positive matches, but leaves the remaining IDs unresolved.

## Workflows

**Discover without narrowing away the evidence.** Use ordinary component names in ICS text search. The server treats FTS operators as query text. A match in vulnerability notes identifies an advisory worth reading. Search alternate vendor spellings in separate calls and combine findings by advisory ID. Use `cve` or `cwe` for exact membership, and pass a CISA advisory ID to cisa_get_advisory. In KEV search, a vendor or product miss can suggest labels from CISA's catalog. Use cisa_list_reference for field definitions and sector vocabulary.

**Read large advisories in hops.** Use the outline's section names and complete CVE list to request the evidence needed for the current question. For multi-CVE advisories, start with `vulnerabilityDetail: "summary"` (optionally combined with `productQuery` or `productIds`, which scope evidence before summarizing) to scan max severity, KEV status, and remediation categories before requesting full entries with `cves`. Read selected vulnerability entries before requesting their referenced products; for relationship definitions, make the additional component lookup. Explicit selections return the selected content even when large, so request only the sections and identifiers needed for the question. Request the `notes` section for document-wide vendor guidance, then read the relevant CVE's remediations for product-specific actions.

**Start from a model number.** Pass the model to cisa_get_advisory in `productQuery`. Check the returned names, identifiers and version ranges against the inventory, then use the matching `productIds` with `cves` to isolate the relevant fixes. If a CVE has no matching evidence, repeat with just `advisoryId` and `cves` to check for unscoped guidance, unresolved groups and relationship IDs before drawing a conclusion.

**Find the originating vendor bulletin.** Search ICS advisories with the bulletin identifier in `q`, then use the returned vendor advisory link to trace the source. Check the index coverage notice before drawing conclusions from a miss.

**Distinguish additions, revisions, and recent publications.** Use KEV `dateAddedFrom`/`dateAddedTo` for newly listed CVEs and `changedFrom`/`changedTo` for post-addition revisions (`dueDate`, `requiredAction`, `knownRansomwareCampaignUse`, `forensicTriage`, `catalogMembership`) and removals tracked since 2025-01-27; removed entries return separately by date outside paged results, and `kevHistory` reports coverage bounds and staleness. For ICS advisories, `published` is CISA's release date from the advisory ID, `initialReleaseDate` is the CSAF document's initial release date, and `revised` is its current release date (`published` can exceed `revised` on some upstream documents); use revision history and revision-date searches for document updates. Use cisa_get_alerts across its six rolling feeds (30 items for `advisories`, `alerts`, `ics`, and `ics_medical`; 10 for `cybersecurity_advisories` and `analysis_reports`), following cursors within each window. If a continuation anchor is unavailable, report the gap and restart without a cursor; do not assume that every intervening publication was retrieved. Inspect freshness and coverage before describing a requested period as complete. The feeds cannot establish historical absence; use the ICS advisory index for older ICS documents.

**Read beyond a feed excerpt.** Use the item's `cves` to follow citations beyond the excerpt. Confirm applicability in the advisory itself. When an item lacks an advisory ID, fetch it in full Markdown by passing its `guid` to cisa_get_alerts (without `cursor` or `since`), or reissue the feed page with `detail: "full"`. When it has an advisory ID, use cisa_get_advisory.
