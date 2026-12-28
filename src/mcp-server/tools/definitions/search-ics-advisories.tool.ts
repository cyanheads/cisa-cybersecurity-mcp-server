/**
 * @fileoverview `cisa_search_ics_advisories` — filtered and full-text search over
 * the local index of the CSAF ICS advisory corpus.
 *
 * KEV membership joins the in-memory KEV snapshot to the index's CVE junction.
 * It is best-effort unless the caller asks about KEV: `inKev` waits on the
 * snapshot and fails retryably without it, but a search without `inKev` reads
 * only a snapshot already in memory — a KEV outage never fails, and never
 * stalls, an advisory search that did not ask about KEV. Such a result omits
 * `kevCves` and says so.
 * @module mcp-server/tools/definitions/search-ics-advisories.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import {
  applyReadLimit,
  READ_INPUT_HARD_CEILING,
  READ_INPUT_LIMITS,
} from '@/mcp-server/read-limits.js';
import { renderVendorAdvisories } from '@/mcp-server/schemas/advisory.js';
import { KevFreshnessSchema, renderKevFreshness } from '@/mcp-server/schemas/kev-freshness.js';
import {
  CalendarDateInputSchema,
  CveIdInputSchema,
  CweIdInputSchema,
} from '@/mcp-server/schemas/kev-record.js';
import { renderAppliedFilters, renderNotice } from '@/mcp-server/schemas/render-enrichment.js';
import { renderUrl } from '@/mcp-server/schemas/render-url.js';
import { searchCursor } from '@/mcp-server/search-cursor.js';
import { SEVERITY_BANDS } from '@/reference/cvss.js';
import { SECTOR_FILTER_VALUES } from '@/reference/sectors.js';
import {
  getCsafMirror,
  requestedAdvisoryCves,
} from '@/services/csaf-mirror/csaf-mirror-service.js';
import {
  CWE_INGEST_CONTENT_VERSION,
  VENDOR_ADVISORIES_INGEST_CONTENT_VERSION,
} from '@/services/csaf-mirror/ingest.js';
import {
  ADVISORY_ID_PATTERN,
  toFtsMatch,
  toSubstringGlob,
} from '@/services/csaf-mirror/normalize.js';
import {
  type AdvisoryFilterCount,
  type AdvisoryFilterKey,
  type AdvisorySearchFilters,
  VendorAdvisorySchema,
} from '@/services/csaf-mirror/types.js';
import { getKevCatalog } from '@/services/kev-catalog/kev-catalog-service.js';
import { labelNeedle, labelOverflowNotice } from '@/services/label-search.js';
import { assertSearchTextLength } from '@/services/search-text.js';

const MAX_PAGE_SIZE = READ_INPUT_LIMITS.cisa_search_ics_advisories.cap;

export const searchIcsAdvisoriesTool = tool('cisa_search_ics_advisories', {
  title: 'cisa_search_ics_advisories',
  description:
    'Search the CISA industrial control system advisory corpus — every CSAF 2.0 advisory covering PLC, HMI, SCADA, building-automation, and medical-device products from 2010 onward. Filter by vendor, product, CVE, CWE, CVSS range, severity band, critical-infrastructure sector, advisory series, CISA release date, CSAF revision date, or whether an advisory covers a CVE in the CISA Known Exploited Vulnerabilities catalog. Full-text search covers advisory titles and summaries, vendor and product names, originating vendor advisory reference summaries, vulnerability summary and description notes, and CWE names. Sector filtering reaches only advisories that carry a sector note — coverage is near-zero before 2017 (only rare revised advisories such as ICSA-12-349-01 and ICSA-15-335-03 carry one), partial 2017 through 2022, and complete from 2023; the response reports how many documents a sector filter can never match. Returns advisory IDs for cisa_get_advisory, the CVEs and CWEs each advisory covers, which CVEs are in KEV, and the source URL and attribution every advisory response carries.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },

  inputAliases: {
    vendorProject: 'vendor',
    productQuery: 'product',
    cveIds: 'cves',
    cveId: 'cve',
    cweId: 'cwe',
  },

  input: z.object({
    q: z
      .string()
      .min(2)
      .optional()
      .describe(
        'Full-text search over advisory titles and summaries, vendor and product names, originating vendor advisory reference summaries, vulnerability summary and description notes, and CWE names. ASCII letter words of three or more letters match both singular and plural forms. FTS5 operators are treated as text. Punctuation-only tokens are ignored, and the remaining tokens are AND-combined. Needs at least one word or number. For exact membership use cve, cves, or cwe. For an ICSA or ICSMA ID use cisa_get_advisory. The response gives exact lookup guidance when q mentions these identifiers.',
      ),
    vendor: z
      .string()
      .trim()
      .min(2)
      .optional()
      .describe(
        'Literal substring of a vendor label. Matching folds case, accents, Unicode compatibility forms, dashes, curly quotes and spaces. Requires two characters after trimming. The same company can appear under several spellings.',
      ),
    product: z
      .string()
      .trim()
      .min(2)
      .optional()
      .describe(
        'Literal substring of a product name, family or full definition name. Matching folds case, accents, Unicode compatibility forms, dashes, curly quotes and spaces. Requires two characters after trimming.',
      ),
    cve: CveIdInputSchema.optional().describe(
      'Exact CVE membership, e.g. CVE-2021-44228. Ignores case and surrounding whitespace. Spaces or underscores can replace hyphens. When cves is also supplied, this CVE comes first in the combined filter.',
    ),
    cves: z
      .array(CveIdInputSchema.describe('One CVE identifier.'))
      .min(1)
      .max(1000)
      .optional()
      .describe(
        'Match any of these CVEs or the scalar cve if supplied. Ignores case and surrounding whitespace. Spaces or underscores can replace hyphens. Duplicate IDs are removed. Other filters still AND together.',
      ),
    cwe: CweIdInputSchema.optional().describe(
      'Exact CWE identifier, e.g. CWE-787, matched against every vulnerability entry in the advisory. Ignores case and surrounding whitespace. Spaces or underscores can replace the hyphen. A parent class does not match its children.',
    ),
    inKev: z
      .boolean()
      .optional()
      .describe(
        'true selects advisories covering at least one CVE in the CISA Known Exploited Vulnerabilities catalog; false selects advisories covering none. Checked against every CVE an advisory covers, not only the twenty listed per result.',
      ),
    cvssMin: z
      .number()
      .min(0)
      .max(10)
      .optional()
      .describe("Minimum value of the advisory's maximum CVSS base score, inclusive."),
    cvssMax: z
      .number()
      .min(0)
      .max(10)
      .optional()
      .describe("Maximum value of the advisory's maximum CVSS base score, inclusive."),
    severity: z
      .enum(SEVERITY_BANDS)
      .optional()
      .describe("Severity band of the advisory's maximum CVSS score."),
    sector: z
      .enum(SECTOR_FILTER_VALUES as unknown as [string, ...string[]])
      .optional()
      .describe(
        'Critical-infrastructure sector, matched against the normalized sector set. Multiple is the sentinel the corpus uses for an advisory affecting many sectors.',
      ),
    series: z
      .enum(['ICSA', 'ICSMA'])
      .optional()
      .describe(
        'Advisory series: ICSA industrial control system advisories, or ICSMA medical-device advisories, a small minority of the corpus.',
      ),
    publisher: z
      .enum(['coordinator', 'other'])
      .optional()
      .describe(
        'coordinator selects CISA-authored advisories; other selects vendor advisories CISA republished, over a quarter of the corpus.',
      ),
    publishedFrom: CalendarDateInputSchema.optional().describe(
      'Earliest CISA release date (published, derived from the advisory ID with fallback to initialReleaseDate), inclusive, YYYY-MM-DD. Can be later than revised on some advisories (for example ICSA-25-182-02).',
    ),
    publishedTo: CalendarDateInputSchema.optional().describe(
      'Latest CISA release date (published, derived from the advisory ID with fallback to initialReleaseDate), inclusive, YYYY-MM-DD. Can be later than revised on some advisories (for example ICSA-25-182-02).',
    ),
    revisedFrom: CalendarDateInputSchema.optional().describe(
      'Earliest CSAF revision date (revised, tracking.current_release_date), inclusive, YYYY-MM-DD. Can precede published when an advisory was revised before CISA published it (for example ICSA-25-182-02).',
    ),
    revisedTo: CalendarDateInputSchema.optional().describe(
      'Latest CSAF revision date (revised, tracking.current_release_date), inclusive, YYYY-MM-DD. Can precede published when an advisory was revised before CISA published it (for example ICSA-25-182-02).',
    ),
    sortBy: z
      .enum(['relevance', 'published', 'revised', 'maxCvss'])
      .default('revised')
      .describe(
        'relevance requires q and ranks by FTS5 bm25, with lower weight for advisory summaries, vulnerability notes, and CWE names. published orders by CISA release date (derived from the advisory ID).',
      ),
    order: z
      .enum(['asc', 'desc'])
      .default('desc')
      .describe('Sort direction. Under relevance, desc means most relevant first.'),
    limit: z
      .number()
      .int()
      .min(1)
      .max(READ_INPUT_HARD_CEILING)
      .default(20)
      .describe(
        'Maximum advisories per page; requests above 50 use 50 when input clamping is enabled.',
      ),
    cursor: z
      .string()
      .optional()
      .describe(
        'Opaque continuation from a previous call with the same filters and sort. Omit for the first page.',
      ),
  }),

  output: z.object({
    results: z
      .array(
        z
          .object({
            advisoryId: z
              .string()
              .regex(ADVISORY_ID_PATTERN)
              .describe(
                'The advisory identifier, e.g. ICSA-26-260-07. Pass it to cisa_get_advisory.',
              ),
            title: z.string().describe('The advisory title.'),
            series: z.enum(['ICSA', 'ICSMA']).describe('Advisory series.'),
            vendors: z
              .array(z.string().describe('One vendor label.'))
              .describe('Up to ten vendor labels; vendorCount carries the full count.'),
            vendorCount: z.number().int().describe('Distinct vendors named in the product tree.'),
            vendorAdvisories: z
              .array(VendorAdvisorySchema)
              .optional()
              .describe(
                'Originating vendor advisory references on republished advisories, in source order.',
              ),
            productCount: z
              .number()
              .int()
              .describe('Flattened product entries in the product tree.'),
            cves: z
              .array(z.string().describe('One CVE identifier.'))
              .describe('Up to twenty CVEs; cveCount carries the full count.'),
            cveCount: z.number().int().describe('Distinct CVEs the advisory covers.'),
            cwes: z
              .array(z.string().describe('One CWE identifier.'))
              .optional()
              .describe(
                'Up to twenty distinct CWE IDs in ascending numeric order; cweCount carries the full count. When cwe is set and matches past position twenty, the matched CWE fills the twentieth slot while preserving ascending order. Absent when the index predates CWE indexing.',
              ),
            cweCount: z
              .number()
              .int()
              .optional()
              .describe(
                'Distinct CWE IDs across the advisory. Absent when the index predates CWE indexing.',
              ),
            matchedCves: z
              .array(z.string().describe('One requested CVE identifier.'))
              .optional()
              .describe(
                'Requested CVEs this advisory covers, in request order, from its full CVE list. Present when cve or cves was supplied.',
              ),
            kevCves: z
              .array(z.string().describe('One CVE identifier.'))
              .optional()
              .describe(
                'Every CVE this advisory covers that is in the KEV catalog, drawn from its full CVE list rather than the twenty in cves. Empty when none is; absent when KEV membership could not be evaluated.',
              ),
            maxCvss: z
              .object({
                score: z.number().describe('Highest CVSS base score in the advisory.'),
                severity: z.enum(SEVERITY_BANDS).describe('Severity band for that score.'),
                version: z.string().describe('CVSS version the highest score was published under.'),
                severityDerived: z
                  .boolean()
                  .describe(
                    'True when the band was derived from a CVSS v2 score rather than published upstream.',
                  ),
              })
              .optional()
              .describe(
                'Highest CVSS score across the advisory. Absent when the advisory carries no CVSS score.',
              ),
            sectors: z
              .array(z.string().describe('One canonical sector name.'))
              .describe('Normalized sector names. Empty when the advisory carries no sector note.'),
            sectorsRaw: z
              .string()
              .optional()
              .describe('The sector note verbatim, when the advisory carries one.'),
            published: z
              .string()
              .describe(
                "CISA's release date derived from the advisory ID (YYYY-MM-DD), falling back to initialReleaseDate only if the ID day is out of range. Can be later than revised (for example on republished vendor advisories such as ICSA-25-182-02 and some older CISA advisories).",
              ),
            initialReleaseDate: z
              .string()
              .describe(
                'CSAF tracking.initial_release_date verbatim, ISO 8601. On republished vendor advisories this is often the originating vendor date, and on some older CISA advisories it differs from published.',
              ),
            revised: z
              .string()
              .describe(
                'CSAF tracking.current_release_date, ISO 8601. Can precede published when an advisory was revised before CISA published it (for example ICSA-25-182-02).',
              ),
            revision: z.string().describe('Document revision number.'),
            publisherCategory: z
              .string()
              .describe('coordinator for CISA-authored, other for a republished vendor advisory.'),
            url: z.string().describe('Absolute URL of the cisa.gov web version of the advisory.'),
            csafUrl: z.string().describe('Absolute URL of the raw CSAF JSON document.'),
            attribution: z
              .string()
              .describe('Who authored the text and under what terms it may be redistributed.'),
          })
          .describe('One matching advisory.'),
      )
      .describe('Matching advisories for this page.'),
    unmatchedCves: z
      .array(z.string().describe('One requested CVE identifier.'))
      .optional()
      .describe(
        'Requested CVEs absent across the entire index, regardless of other filters or pagination. Present when cve or cves was supplied and index coverage is complete.',
      ),
    cursor: z
      .string()
      .optional()
      .describe('Opaque cursor for the next page. Absent when this is the last page.'),
    hasMore: z.boolean().describe('Whether more matches exist beyond this page.'),
  }),

  enrichment: {
    kevFreshness: KevFreshnessSchema.optional(),
    totalCount: z.number().int().describe('Total matches before paging.'),
    truncated: z.boolean().optional().describe('True when the page limit capped this result.'),
    shown: z.number().int().optional().describe('Advisories returned on this page.'),
    cap: z.number().int().optional().describe('The page limit that was applied.'),
    appliedFilters: z
      .record(z.string(), z.string().describe('The filter value as the server parsed it.'))
      .describe('The filters the server actually applied.'),
    mirror: z
      .object({
        documentCount: z.number().int().describe('Advisories held in the local index.'),
        checkpoint: z.string().describe('Newest current_release_date ingested, or "none".'),
        lastRefreshedAt: z.string().describe('When a full sync last completed, or "never".'),
      })
      .describe('Which index state answered this call.'),
    sectorCoverage: z
      .string()
      .optional()
      .describe('Disclosure of how many advisories a sector filter can never match.'),
    cvssCoverage: z
      .string()
      .optional()
      .describe('Disclosure of derived-band and no-score coverage under a score filter.'),
    notice: z
      .string()
      .optional()
      .describe(
        'Guidance for zero matches, partial index coverage, capped pages, unavailable KEV membership, or incomplete query or CWE coverage.',
      ),
  },

  enrichmentTrailer: {
    kevFreshness: { render: renderKevFreshness },
    appliedFilters: { render: renderAppliedFilters },
    notice: { render: renderNotice },
    mirror: {
      render: (mirror) =>
        `**Index:** ${mirror.documentCount} advisories, checkpoint ${escapeMarkdownInline(mirror.checkpoint)}, last refreshed ${escapeMarkdownInline(mirror.lastRefreshedAt)}`,
    },
    sectorCoverage: { label: 'Sector coverage' },
    cvssCoverage: { label: 'CVSS coverage' },
  },

  errors: [
    {
      reason: 'invalid_cursor',
      code: JsonRpcErrorCode.InvalidParams,
      when: 'The cursor is malformed or belongs to a different tool, filter set, or sort.',
      recovery:
        'Omit cursor to restart from the first page, or use the cursor with the same filters and sort.',
    },
    {
      reason: 'read_limit_exceeded',
      code: JsonRpcErrorCode.ValidationError,
      when: 'limit exceeds the per-call cap and input clamping is disabled.',
      retryable: false,
      thrownBy: 'service',
      recovery: 'Send limit at most 50, then follow the returned cursor for more advisories.',
    },
    {
      reason: 'mirror_busy',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'A transient SQLite lock prevents the advisory index from opening.',
      retryable: true,
      recovery:
        'Retry this search shortly; another process temporarily holds the advisory index lock. Call cisa_list_reference with topic sources to check its state.',
    },
    {
      reason: 'mirror_not_ready',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'The advisory index does not yet hold a readable baseline.',
      retryable: true,
      recovery:
        'The ICS advisory index is still building; call cisa_list_reference with topic sources to check its progress, then retry this search.',
    },
    {
      reason: 'mirror_unavailable',
      code: JsonRpcErrorCode.ConfigurationError,
      when: 'The advisory index store cannot be opened: its location is not writable, is read-only, runs through a missing directory or a file, or holds a file that is not a SQLite database.',
      recovery:
        'The ICS advisory index cannot be opened at its configured location; the server operator must set CISA_CSAF_MIRROR_PATH to a writable path and restart. Retrying will not help, but cisa_check_cve_status, cisa_search_kev, cisa_get_ssvc, and cisa_get_alerts still work.',
    },
    {
      reason: 'invalid_cvss_range',
      code: JsonRpcErrorCode.ValidationError,
      when: 'cvssMin exceeds cvssMax.',
      recovery: 'Set cvssMin to a value no greater than cvssMax, then call this tool again.',
    },
    {
      reason: 'invalid_date_range',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A From bound is later than its matching To bound.',
      recovery:
        'Swap the range bounds so the From date is not later than the To date, then call this tool again.',
    },
    {
      reason: 'relevance_sort_without_query',
      code: JsonRpcErrorCode.ValidationError,
      when: 'sortBy is relevance but no q was supplied, so there is no bm25 rank to sort by.',
      recovery:
        'Add a q value to sort by relevance, or choose a different sortBy such as revised, published, or maxCvss.',
    },
    {
      reason: 'search_text_too_long',
      code: JsonRpcErrorCode.ValidationError,
      when: 'q, vendor or product exceeds the search text limit.',
      retryable: false,
      thrownBy: 'service',
      recovery: 'Shorten the specified search field to the terms you want to match and try again.',
    },
    {
      reason: 'empty_search_text',
      code: JsonRpcErrorCode.ValidationError,
      when: 'q contains no word or number, or vendor or product is empty after folding.',
      recovery:
        'Use a word or number in q or visible characters in vendor or product. Omit the empty filter to search without it.',
      thrownBy: 'service',
    },
    {
      reason: 'catalog_unavailable',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'inKev is set, no KEV catalog snapshot is held, and the fetch from cisa.gov failed.',
      retryable: true,
      recovery:
        'The KEV catalog snapshot is not loaded yet; retry in a few seconds, drop inKev to search without it, or call cisa_list_reference with topic sources to see the catalog state.',
      thrownBy: 'service',
    },
  ],

  async handler(input, ctx) {
    const limit = applyReadLimit('cisa_search_ics_advisories', input.limit, ctx);
    if (
      input.cvssMin !== undefined &&
      input.cvssMax !== undefined &&
      input.cvssMin > input.cvssMax
    ) {
      throw ctx.fail(
        'invalid_cvss_range',
        `cvssMin ${input.cvssMin} exceeds cvssMax ${input.cvssMax}.`,
      );
    }
    if (input.publishedFrom && input.publishedTo && input.publishedFrom > input.publishedTo) {
      throw ctx.fail(
        'invalid_date_range',
        `publishedFrom ${input.publishedFrom} is later than publishedTo ${input.publishedTo}.`,
      );
    }
    if (input.revisedFrom && input.revisedTo && input.revisedFrom > input.revisedTo) {
      throw ctx.fail(
        'invalid_date_range',
        `revisedFrom ${input.revisedFrom} is later than revisedTo ${input.revisedTo}.`,
      );
    }
    if (input.sortBy === 'relevance' && !input.q) {
      throw ctx.fail(
        'relevance_sort_without_query',
        'sortBy relevance needs a q value to rank against.',
      );
    }

    const query: Omit<AdvisorySearchFilters, 'limit' | 'offset'> = {
      q: input.q,
      vendor: input.vendor,
      product: input.product,
      cve: input.cve,
      cves: input.cves,
      cwe: input.cwe,
      inKev: input.inKev,
      cvssMin: input.cvssMin,
      cvssMax: input.cvssMax,
      severity: input.severity,
      sector: input.sector as AdvisorySearchFilters['sector'],
      series: input.series,
      publisher: input.publisher,
      publishedFrom: input.publishedFrom,
      publishedTo: input.publishedTo,
      revisedFrom: input.revisedFrom,
      revisedTo: input.revisedTo,
      sortBy: input.sortBy,
      order: input.order,
    };
    const requested = requestedAdvisoryCves(query);
    if (query.vendor) assertSearchTextLength(query.vendor, 'vendor');
    if (query.product) assertSearchTextLength(query.product, 'product');
    const pagination = searchCursor(
      'cisa_search_ics_advisories',
      {
        ...query,
        cve: undefined,
        cves: requested.length ? [...requested].sort() : undefined,
        q: query.q === undefined ? undefined : toFtsMatch(query.q),
        // An array distinguishes literal text like "*acme*" from an old GLOB key.
        vendor: query.vendor === undefined ? undefined : [labelNeedle(query.vendor, 'vendor')],
        product: query.product === undefined ? undefined : [labelNeedle(query.product, 'product')],
      },
      {
        vendor: query.vendor === undefined ? undefined : toSubstringGlob(query.vendor),
        product: query.product === undefined ? undefined : toSubstringGlob(query.product),
      },
    );
    const offset = pagination.offset(input.cursor, () => {
      throw ctx.fail('invalid_cursor', 'The pagination cursor is invalid for this search.');
    });
    const filters: AdvisorySearchFilters = { ...query, limit, offset };

    const mirror = getCsafMirror();
    const availability = await mirror.availability();
    if (availability.status === 'busy') {
      throw ctx.fail('mirror_busy', 'The ICS advisory index is temporarily busy.');
    }
    if (availability.status === 'unavailable') {
      throw ctx.fail(
        'mirror_unavailable',
        `The ICS advisory index cannot be opened (${availability.reason.replaceAll('_', ' ')}).`,
      );
    }
    if (availability.status === 'not_ready') {
      throw ctx.fail(
        'mirror_not_ready',
        'The ICS advisory index does not yet hold a readable baseline.',
      );
    }

    const catalog = getKevCatalog();
    const kevView = input.inKev === undefined ? catalog.currentView() : await catalog.view(ctx);
    const kev = kevView?.snapshot;
    const kevCves = kev ? new Set(kev.byId.keys()) : undefined;

    const page = await mirror.search(filters, ctx, kevCves);
    const stored = page.ingestContentVersion ?? 0;
    const cweIndexStale = stored < CWE_INGEST_CONTENT_VERSION;
    const cweMayBeIncomplete = input.cwe !== undefined && cweIndexStale;
    const qMayBeIncomplete =
      input.q !== undefined && stored < VENDOR_ADVISORIES_INGEST_CONTENT_VERSION;
    const state = await mirror.state();
    const hasMore = offset + page.items.length < page.total;

    const applied: Record<string, string> = {};
    for (const [key, value] of Object.entries(filters)) {
      if (value === undefined || (key === 'cve' && input.cves)) continue;
      applied[key] = key === 'cves' ? requested.join(', ') : String(value);
    }
    if (input.inKev !== undefined && kev) applied.kevCatalogVersion = kev.catalogVersion;

    ctx.enrich({
      ...(kevView ? { kevFreshness: kevView.kevFreshness } : {}),
      appliedFilters: applied,
      mirror: {
        documentCount: state.documentCount ?? 0,
        checkpoint: state.checkpoint ?? 'none',
        lastRefreshedAt: state.lastCompletedAt ?? 'never',
      },
    });
    ctx.enrich.total(page.total);

    const coverage = page.coverage;
    if (input.sector && coverage) {
      ctx.enrich({
        sectorCoverage: `${formatCount(coverage.noSector)} of ${advisories(coverage.total)} ${coverage.noSector === 1 ? 'carries' : 'carry'} no sector note and cannot match a sector filter. Coverage is near-zero before 2017 (only rare revised advisories such as ICSA-12-349-01 and ICSA-15-335-03 carry one), partial 2017 through 2022, and complete from 2023; almost every pre-2017 advisory is excluded by this filter regardless of which sectors it affects.`,
      });
    }
    if (
      coverage &&
      (input.cvssMin !== undefined || input.cvssMax !== undefined || input.severity)
    ) {
      ctx.enrich({
        cvssCoverage: `${advisories(coverage.v2Only)} ${coverage.v2Only === 1 ? 'scores' : 'score'} only in CVSS v2, where the upstream publishes no severity label and the band is derived. ${advisories(coverage.noCvss)} ${coverage.noCvss === 1 ? 'carries' : 'carry'} no CVSS score and cannot match a score filter.`,
      });
    }

    /* `notice` is last-wins across enrich calls, `truncated()` included, so every
     * notice source is collected here and written once. */
    const notices: string[] = [];
    const partial = page.failedDocumentCount !== undefined;
    if (partial) {
      notices.push(
        `${page.total === 0 ? 'No indexed advisory matches. ' : ''}The advisory index has partial coverage: ${page.failedDocumentCount} ${page.failedDocumentCount === 1 ? 'document failed' : 'documents failed'} to index. A matching advisory may be missing. Check cisa_list_reference with topic sources and retry after the index recovers.`,
      );
      if (input.cve || input.cves)
        notices.push('Unmatched CVEs are unknown with partial index coverage.');
    }
    if (page.filterCounts) {
      const zeroHit = zeroHitNotice(
        filters,
        page.filterCounts,
        cweMayBeIncomplete,
        qMayBeIncomplete,
        partial,
      );
      if (zeroHit) notices.push(zeroHit);
    }
    if (page.identifierRoutes) {
      const routes = page.identifierRoutes.map((route) => {
        if (route.via === 'cisa_get_advisory') return `${route.id}: use ${route.via}`;
        const count =
          route.indexedCount === undefined
            ? 'coverage unknown'
            : advisories(route.indexedCount, true);
        return `${route.id}: use ${route.via} (${count})`;
      });
      notices.push(`Exact lookups for identifiers in q: ${routes.join('; ')}.`);
    }
    if (cweMayBeIncomplete) {
      notices.push(
        'This cwe result may be incomplete: the advisory index was built before CWE membership was recorded and has not been re-ingested since, so an advisory it has not re-ingested cannot match and per-result cwes and cweCount are omitted. The server re-ingests such an index in the background when it starts, and cisa_list_reference with topic sources shows sync status in_progress while that runs; repeat the search once it finishes, when this notice no longer appears.',
      );
    } else if (cweIndexStale) {
      notices.push(
        'Per-result cwes and cweCount are omitted: the advisory index was built before CWE membership was recorded and has not been re-ingested since. The server re-ingests such an index in the background when it starts, and cisa_list_reference with topic sources shows sync status in_progress while that runs; repeat the search once it finishes, when this notice no longer appears.',
      );
    }
    if (qMayBeIncomplete) {
      notices.push(
        'This q result may be incomplete until the advisory index has re-ingested originating vendor references. Check sync status with cisa_list_reference, topic sources, and repeat the search after re-ingest.',
      );
    }
    if (!kevCves && page.items.length > 0) {
      notices.push(
        'KEV membership was not evaluated: the KEV catalog snapshot has not loaded yet, so these results carry no kevCves. Retry in a few seconds, or pass the listed CVEs to cisa_check_cve_status.',
      );
    }
    const truncated = page.items.length >= limit && hasMore;
    if (truncated) {
      const shown = page.items.length;
      const guidance = [
        `Results capped at ${limit}; showing ${shown}. Follow the cursor for more advisories.`,
      ];
      if (limit < MAX_PAGE_SIZE)
        guidance.push(`To return more per page, raise limit up to ${MAX_PAGE_SIZE}.`);
      if (input.limit > limit) guidance.push(`Requested limit ${input.limit}; applied ${limit}.`);
      ctx.enrich.truncated({
        shown,
        cap: limit,
        guidance: [...guidance, ...notices].join(' '),
      });
    } else if (notices.length > 0) {
      ctx.enrich.notice(notices.join(' '));
    }

    ctx.log.info('Searched the ICS advisory index', {
      total: page.total,
      shown: page.items.length,
    });

    return {
      results: page.items,
      ...(page.unmatchedCves ? { unmatchedCves: page.unmatchedCves } : {}),
      ...(hasMore ? { cursor: pagination.next(offset + page.items.length, limit) } : {}),
      hasMore,
    };
  },

  format: (result) => {
    const lines: string[] = [
      `**${result.results.length} advisories on this page** (more available: ${result.hasMore ? 'yes' : 'no'}).`,
    ];
    if (result.cursor) lines.push(`**Next cursor:** \`${result.cursor}\``);
    if (result.unmatchedCves)
      lines.push(`**Unmatched CVEs:** ${result.unmatchedCves.join(', ') || 'none'}`);
    lines.push('');

    for (const advisory of result.results) {
      lines.push(`### ${advisory.advisoryId} — ${escapeMarkdownInline(advisory.title)}`);
      lines.push(
        `**Series:** ${advisory.series} · **Publisher category:** ${escapeMarkdownInline(advisory.publisherCategory)} · **Revision:** ${escapeMarkdownInline(advisory.revision)}`,
      );
      lines.push(
        `**Published:** ${escapeMarkdownInline(advisory.published)} · **Initial release date (CSAF):** ${escapeMarkdownInline(advisory.initialReleaseDate)} · **Revised:** ${escapeMarkdownInline(advisory.revised)}`,
      );
      lines.push(
        `**Vendors (${advisory.vendorCount}):** ${
          advisory.vendors.length > 0
            ? advisory.vendors.map(escapeMarkdownInline).join(', ')
            : 'none listed'
        } · **Products:** ${advisory.productCount}`,
      );
      lines.push(
        `**CVEs (${advisory.cveCount}):** ${advisory.cves.length > 0 ? advisory.cves.map(escapeMarkdownInline).join(', ') : 'none listed'}`,
      );
      if (advisory.cwes !== undefined || advisory.cweCount !== undefined) {
        const cwes = advisory.cwes ?? [];
        lines.push(
          `**CWEs (${advisory.cweCount ?? cwes.length}):** ${cwes.length > 0 ? cwes.map(escapeMarkdownInline).join(', ') : 'none listed'}`,
        );
      }
      if (advisory.matchedCves) lines.push(`**Matched CVEs:** ${advisory.matchedCves.join(', ')}`);
      if (advisory.kevCves) {
        lines.push(
          `**In KEV (${advisory.kevCves.length}):** ${
            advisory.kevCves.length > 0 ? advisory.kevCves.join(', ') : 'none of its CVEs'
          }`,
        );
      }
      if (advisory.maxCvss) {
        lines.push(
          `**Max CVSS:** ${advisory.maxCvss.score} ${advisory.maxCvss.severity} (v${escapeMarkdownInline(advisory.maxCvss.version)}${
            advisory.maxCvss.severityDerived ? ', band derived from the CVSS v2 scale' : ''
          })`,
        );
      }
      lines.push(
        `**Sectors:** ${advisory.sectors.length > 0 ? advisory.sectors.map(escapeMarkdownInline).join(', ') : 'no sector note'}`,
      );
      if (advisory.sectorsRaw)
        lines.push(`**Sector note (verbatim):** ${escapeMarkdownInline(advisory.sectorsRaw)}`);
      lines.push(`**Web:** ${renderUrl(advisory.url)} · **CSAF:** ${renderUrl(advisory.csafUrl)}`);
      lines.push(`**Attribution:** ${escapeMarkdownInline(advisory.attribution)}`);
      if (advisory.vendorAdvisories)
        lines.push(...renderVendorAdvisories(advisory.vendorAdvisories));
      lines.push('');
    }

    return [{ type: 'text', text: lines.join('\n') }];
  },
});

/** A count as prose, thousands-grouped. */
const formatCount = (count: number) => count.toLocaleString('en-US');

/** `1 advisory`, `1,046 advisories`. */
const advisories = (count: number, indexed = false) =>
  `${formatCount(count)} ${indexed ? 'indexed ' : ''}${count === 1 ? 'advisory' : 'advisories'}`;

/** A filter as the caller set it, e.g. `cvssMax=1`. */
const setAs = (filters: AdvisorySearchFilters, key: AdvisoryFilterKey) =>
  `${key}=${String(filters[key])}`;

/**
 * The fragment a filter carries when it matches no advisory on its own, for the
 * filters whose miss has a known cause or a better next call. Other filters are
 * named plainly.
 */
function unmatchedFragment(
  filters: AdvisorySearchFilters,
  key: AdvisoryFilterKey,
  partial: boolean,
): string | undefined {
  const scope = partial ? 'indexed ' : '';
  switch (key) {
    case 'vendor':
      return `${setAs(filters, key)} matches no ${scope}advisory on its own. Vendor names are the advisory's own labels and are not normalized — the same company appears under several spellings. Try a shorter substring, or search with q instead.`;
    case 'sector':
      return `${setAs(filters, key)} matches no ${scope}advisory on its own. Sector coverage is near-zero before 2017 (only rare revised advisories carry one), and an advisory with no sector note never matches a sector filter; sectorCoverage gives the count.`;
    case 'cve':
      return `No ${scope}ICS advisory covers that CVE; call cisa_check_cve_status to see whether it is in KEV instead.`;
    case 'cves':
      return `No ${scope}ICS advisory covers any requested CVE. Call cisa_check_cve_status to check the requested IDs against KEV.`;
    case 'cwe':
      return `No ${scope}ICS advisory lists that CWE on any of its vulnerabilities. CWE IDs match exactly — a parent class such as CWE-20 does not match its children. Call cisa_search_kev with the same cwe to check the KEV side.`;
    case 'series':
      return filters.series === 'ICSMA'
        ? 'ICSMA covers medical devices, and no advisory in the index is in that series. Drop the series filter to include ICSA.'
        : undefined;
    case 'inKev':
      return filters.inKev
        ? 'No advisory in the index covers a CVE in the loaded KEV catalog snapshot; drop inKev to see advisories regardless of KEV status.'
        : undefined;
    default:
      return;
  }
}

/**
 * Explain a zero-hit search from the per-filter counts. A filter that matches no
 * advisory on its own is named — through its own fragment where it has one —
 * and, when it is the only one, so is what dropping it restores, which is
 * nothing when the other filters also miss together. When every filter matches
 * on its own, the combination is the miss: each filter whose removal restores
 * results is named with that count. Every figure comes from the counts.
 *
 * During re-ingest, omit diagnostics for a missing CWE on an index without
 * CWE membership, or for q before vendor reference text has been indexed.
 * Independent misses can still be explained without those filters' counts.
 */
function zeroHitNotice(
  filters: AdvisorySearchFilters,
  allCounts: AdvisoryFilterCount[],
  cweMayBeIncomplete: boolean,
  qMayBeIncomplete: boolean,
  partial: boolean,
): string {
  const cweWithheld =
    cweMayBeIncomplete && allCounts.some((count) => count.filter === 'cwe' && count.alone === 0);
  const counts = allCounts.filter(
    (count) =>
      !(cweWithheld && count.filter === 'cwe') && !(qMayBeIncomplete && count.filter === 'q'),
  );
  const unmatched = counts.filter((count) => count.alone === 0);

  const fragments: string[] = [];
  const plain: string[] = [];
  const scope = partial ? 'indexed ' : '';
  for (const { filter } of unmatched) {
    const fragment = unmatchedFragment(filters, filter, partial);
    if (fragment) fragments.push(fragment);
    else plain.push(setAs(filters, filter));
  }
  if (plain.length > 0) {
    fragments.push(
      `${plain.join(', ')} ${plain.length === 1 ? 'matches' : 'each match'} no ${scope}advisory ${plain.length === 1 ? 'on its own — relax or drop it.' : 'on their own — relax or drop them.'}`,
    );
  }
  for (const { filter, suggestions, suggestionTotal, restoredByDropping } of unmatched) {
    if (!suggestions?.length) continue;
    const scope = allCounts.length > 1 && restoredByDropping > 0 ? 'Filtered' : 'Index-wide';
    const labels = suggestions
      .map(({ label, count }) => `${JSON.stringify(label)} (${formatCount(count)})`)
      .join(', ');
    fragments.push(
      `${scope} ${filter} suggestions (${partial ? 'indexed ' : ''}advisories per label): ${labels}.`,
    );
    if (filter === 'vendor' || filter === 'product') {
      const overflow = labelOverflowNotice(
        suggestions.length,
        suggestionTotal ?? suggestions.length,
        filter,
      );
      if (overflow) fragments.push(overflow);
    }
  }
  if (cweWithheld || qMayBeIncomplete) return fragments.join(' ');

  /* Every advisory fails a filter that matches nothing, so what dropping it
   * restores is exactly what the other filters match together — often nothing. */
  const [onlyUnmatched] = unmatched;
  if (onlyUnmatched && unmatched.length === 1 && counts.length > 1) {
    const restored = onlyUnmatched.restoredByDropping;
    fragments.push(
      restored > 0
        ? `Dropping ${onlyUnmatched.filter} restores ${advisories(restored, partial)}.`
        : `Dropping ${onlyUnmatched.filter} alone restores nothing: the other filters match no ${scope}advisory together either.`,
    );
  }
  if (unmatched.length === 0 && counts.length > 1) {
    const restorers = counts.filter((count) => count.restoredByDropping > 0);
    fragments.push(
      restorers.length > 0
        ? `Every filter matches ${scope}advisories on its own; ${restorers
            .map(
              (count) =>
                `dropping ${count.filter} restores ${advisories(count.restoredByDropping, partial)}`,
            )
            .join(', ')}.`
        : `Every filter matches ${scope}advisories on its own, but no single filter explains the miss — only relaxing two or more of them together restores a result.`,
    );
  }

  if (fragments.length === 0 && !partial) {
    fragments.push(
      'No advisory matches. Relax the narrowest filter, or call cisa_list_reference with topic sources to check the state of the index.',
    );
  }
  return fragments.join(' ');
}
