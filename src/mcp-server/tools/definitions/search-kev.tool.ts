/**
 * @fileoverview `cisa_search_kev` — filtered search over the cached KEV catalog
 * snapshot. Every filter is applied against the complete snapshot, never a page,
 * and the result is paged with an opaque cursor.
 * @module mcp-server/tools/definitions/search-kev.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import {
  applyReadLimit,
  READ_INPUT_HARD_CEILING,
  READ_INPUT_LIMITS,
} from '@/mcp-server/read-limits.js';
import { KevFreshnessSchema, renderKevFreshness } from '@/mcp-server/schemas/kev-freshness.js';
import { KevHistorySchema, renderKevHistory } from '@/mcp-server/schemas/kev-history.js';
import {
  CalendarDateInputSchema,
  CveIdPrefixInputSchema,
  CweIdInputSchema,
  KEV_SUMMARY_NOTE,
  KevRecordSchema,
  KevRemovedEntrySchema,
  renderKevRecord,
  renderKevRemovedEntry,
  toKevRecordOutput,
  toKevRecordSummary,
} from '@/mcp-server/schemas/kev-record.js';
import {
  renderAppliedFilters,
  renderKevCatalog,
  renderNotice,
} from '@/mcp-server/schemas/render-enrichment.js';
import { searchCursor } from '@/mcp-server/search-cursor.js';
import {
  getKevCatalog,
  type KevFilterCount,
  type KevFilterKey,
  type KevSearchFilters,
  queryTokens,
} from '@/services/kev-catalog/kev-catalog-service.js';
import { getKevHistory } from '@/services/kev-catalog/kev-history-service.js';
import {
  KEV_HISTORY_START,
  type KevHistoryMeta,
  type KevRecord,
  type KevRemovedEntry,
  type KevSnapshot,
} from '@/services/kev-catalog/types.js';
import { labelNeedle, labelOverflowNotice } from '@/services/label-search.js';

const MAX_PAGE_SIZE = READ_INPUT_LIMITS.cisa_search_kev.cap;

export const searchKevTool = tool('cisa_search_kev', {
  title: 'cisa_search_kev',
  description:
    'Search the CISA Known Exploited Vulnerabilities catalog across every entry in the cached snapshot. Filter by vendor or product using CISA\'s own labels, by name substring, by CWE, by the date an entry was added, by post-addition revision or removal date, by due date, by overdue status, by ransomware linkage, by the three-day forensic-triage tier, or by which binding operational directive the entry cites. Results are paged and sortable by due date or date added. Use detail "summary" to list and triage entries. If a vendor or product filter matches no entry on its own, look for current label suggestions in the notice. Use dateAddedFrom/dateAddedTo for additions and changedFrom/changedTo for post-addition revisions (dueDate, requiredAction, knownRansomwareCampaignUse, forensicTriage, catalogMembership) and removals tracked since 2025-01-27.',
  annotations: { readOnlyHint: true, idempotentHint: true },

  inputAliases: {
    vendor: 'vendorProject',
    productQuery: 'product',
    cweId: 'cwe',
  },

  input: z.object({
    detail: z
      .enum(['full', 'summary'])
      .default('full')
      .describe(
        'full returns every field. Use summary to list and triage entries by CVE ID, dates, deadline status, directive, vendor, product, and ransomware and forensic-triage flags. Each request chooses its own detail, including when following a cursor.',
      ),
    vendorProject: z
      .string()
      .trim()
      .min(2)
      .optional()
      .describe(
        "Literal substring of CISA's vendor label. Matching folds case, accents, Unicode compatibility forms, dashes, curly quotes and spaces. Requires two characters after trimming.",
      ),
    product: z
      .string()
      .trim()
      .min(2)
      .optional()
      .describe(
        "Literal substring of CISA's product label. Matching folds case, accents, Unicode compatibility forms, dashes, curly quotes and spaces. Requires two characters after trimming.",
      ),
    nameContains: z
      .string()
      .min(2)
      .optional()
      .describe(
        'Strict token match over the vulnerability name and short description: every token must appear. Tokens of 3 or fewer characters match only at the start of a word or an internal CamelCase suffix (for example RCE, iOS, or ssl in OpenSSL); tokens of 4 or more characters match anywhere in a word. ASCII letter words of three or more letters match both singular and plural forms (the paired form matches as a whole word). Matching folds case and accents, spells letters such as ß, æ, ø, þ, and ł as ss, ae, o, th, and l, and keeps only the letters a-z and the digits 0-9; a word carrying any other letter or digit, such as one in another script, loses those characters and the response names it, and a value left with none of them is rejected. No fuzzy fallback.',
      ),
    cwe: CweIdInputSchema.optional().describe(
      'Exact CWE identifier, e.g. CWE-362. Ignores case and surrounding whitespace. Spaces or underscores can replace the hyphen. Entries with no CWEs never match.',
    ),
    cveIdPrefix: CveIdPrefixInputSchema.optional().describe(
      'CVE year, e.g. CVE-2026. Ignores case, surrounding whitespace and a trailing separator. Spaces or underscores can replace the hyphen.',
    ),
    dateAddedFrom: CalendarDateInputSchema.optional().describe(
      'Earliest date added, inclusive, YYYY-MM-DD.',
    ),
    dateAddedTo: CalendarDateInputSchema.optional().describe(
      'Latest date added, inclusive, YYYY-MM-DD.',
    ),
    changedFrom: CalendarDateInputSchema.optional().describe(
      'Earliest post-addition revision or removal date, inclusive, YYYY-MM-DD. Tracked from 2025-01-27 via cisagov/kev-data; matches revised current entries and returns date-filtered removed entries alongside results.',
    ),
    changedTo: CalendarDateInputSchema.optional().describe(
      'Latest post-addition revision or removal date, inclusive, YYYY-MM-DD. Tracked from 2025-01-27 via cisagov/kev-data; matches revised current entries and returns date-filtered removed entries alongside results.',
    ),
    dueBefore: CalendarDateInputSchema.optional().describe(
      'Latest due date, inclusive, YYYY-MM-DD.',
    ),
    dueAfter: CalendarDateInputSchema.optional().describe(
      'Earliest due date, inclusive, YYYY-MM-DD.',
    ),
    overdue: z
      .boolean()
      .optional()
      .describe('True selects entries whose due date is strictly before the echoed asOf date.'),
    ransomware: z
      .boolean()
      .optional()
      .describe('True selects entries CISA has linked to ransomware campaigns.'),
    forensicTriage: z
      .boolean()
      .optional()
      .describe('True selects the BOD 26-04 three-day forensic-triage tier.'),
    directive: z
      .enum(['BOD 26-04', 'BOD 22-01', 'none'])
      .optional()
      .describe('Which directive the entry cites. "none" selects the entries citing neither.'),
    sortBy: z.enum(['dueDate', 'dateAdded']).default('dateAdded').describe('Field to sort by.'),
    order: z.enum(['asc', 'desc']).default('desc').describe('Sort direction.'),
    limit: z
      .number()
      .int()
      .min(1)
      .max(READ_INPUT_HARD_CEILING)
      .default(25)
      .describe(
        'Maximum entries per page; requests above 100 use 100 when input clamping is enabled.',
      ),
    cursor: z
      .string()
      .optional()
      .describe(
        'Opaque continuation from a previous call with the same filters and sort. Omit for the first page.',
      ),
  }),

  output: z.object({
    results: z.array(KevRecordSchema).describe('Matching KEV entries for this page.'),
    removed: z
      .array(KevRemovedEntrySchema)
      .optional()
      .describe(
        'CVEs removed from the KEV catalog within the changedFrom/changedTo window, filtered by date only and outside results pagination. Present only when changedFrom or changedTo is set.',
      ),
    cursor: z
      .string()
      .optional()
      .describe('Opaque cursor for the next page. Absent when this is the last page.'),
    hasMore: z.boolean().describe('Whether more matches exist beyond this page.'),
  }),

  enrichment: {
    kevFreshness: KevFreshnessSchema,
    kevHistory: KevHistorySchema,
    totalCount: z.number().int().describe('Total matches before paging.'),
    truncated: z.boolean().optional().describe('True when the page limit capped this result.'),
    shown: z.number().int().optional().describe('Entries returned on this page.'),
    cap: z.number().int().optional().describe('The page limit that was applied.'),
    catalog: z
      .object({
        catalogVersion: z.string().describe('Version string of the loaded catalog snapshot.'),
        dateReleased: z.string().describe('Release timestamp the snapshot carries.'),
        count: z.number().int().describe('Entries in the loaded snapshot.'),
        fetchedAt: z.string().describe('When this server fetched the snapshot, ISO 8601.'),
      })
      .describe('Which catalog snapshot answered this call.'),
    asOf: z
      .string()
      .describe('The UTC date overdue and daysUntilDue were computed against, YYYY-MM-DD.'),
    appliedFilters: z
      .record(z.string(), z.string().describe('The filter value as the server parsed it.'))
      .describe('The filters the server actually applied, as it parsed them.'),
    snapshotCaveat: z
      .string()
      .optional()
      .describe(
        'Clarifies that dateAddedFrom filters catalog additions only and points callers to changedFrom/changedTo for revisions and removals.',
      ),
    summaryNote: z
      .string()
      .optional()
      .describe(
        'Present only under detail "summary": which fields the results omit and how to restore them.',
      ),
    notice: z
      .string()
      .optional()
      .describe(
        'Guidance when nothing matched, when a page was capped, when changedTo precedes history coverage, or when nameContains dropped characters it cannot match.',
      ),
  },

  enrichmentTrailer: {
    kevFreshness: { render: renderKevFreshness },
    kevHistory: { render: renderKevHistory },
    catalog: { render: renderKevCatalog },
    appliedFilters: { render: renderAppliedFilters },
    notice: { render: renderNotice },
    asOf: { label: 'As of' },
    snapshotCaveat: { label: 'Snapshot caveat' },
    summaryNote: { label: 'Detail' },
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
      recovery: 'Send limit at most 100, then follow the returned cursor for more entries.',
    },
    {
      reason: 'catalog_unavailable',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'No KEV catalog snapshot is held and the fetch from cisa.gov failed.',
      retryable: true,
      recovery:
        'The KEV catalog snapshot is not loaded yet; retry in a few seconds, or call cisa_list_reference with topic sources to see the current catalog state.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_date_range',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A From bound is later than its matching To bound.',
      recovery:
        'Swap the range bounds so the From date is not later than the To date, then call this tool again.',
    },
    {
      reason: 'search_text_too_long',
      code: JsonRpcErrorCode.ValidationError,
      when: 'nameContains exceeds the search text limit.',
      retryable: false,
      thrownBy: 'service',
      recovery: 'Shorten nameContains to the terms you want to match and try again.',
    },
    {
      reason: 'empty_search_text',
      code: JsonRpcErrorCode.ValidationError,
      when: 'nameContains has no searchable letter a-z or digit 0-9, or vendorProject or product is empty after folding.',
      recovery:
        'Use a word with letters a-z or digits 0-9 in nameContains, or visible characters in vendorProject or product. Omit the empty filter to search without it.',
      thrownBy: 'service',
    },
  ],

  async handler(input, ctx) {
    const limit = applyReadLimit('cisa_search_kev', input.limit, ctx);
    if (input.dateAddedFrom && input.dateAddedTo && input.dateAddedFrom > input.dateAddedTo) {
      throw ctx.fail(
        'invalid_date_range',
        `dateAddedFrom ${input.dateAddedFrom} is later than dateAddedTo ${input.dateAddedTo}.`,
      );
    }
    if (input.dueAfter && input.dueBefore && input.dueAfter > input.dueBefore) {
      throw ctx.fail(
        'invalid_date_range',
        `dueAfter ${input.dueAfter} is later than dueBefore ${input.dueBefore}.`,
      );
    }
    if (input.changedFrom && input.changedTo && input.changedFrom > input.changedTo) {
      throw ctx.fail(
        'invalid_date_range',
        `changedFrom ${input.changedFrom} is later than changedTo ${input.changedTo}.`,
      );
    }

    const filters: KevSearchFilters = {
      vendorProject: input.vendorProject,
      product: input.product,
      nameContains: input.nameContains,
      cwe: input.cwe,
      cveIdPrefix: input.cveIdPrefix,
      dateAddedFrom: input.dateAddedFrom,
      dateAddedTo: input.dateAddedTo,
      changedFrom: input.changedFrom,
      changedTo: input.changedTo,
      dueBefore: input.dueBefore,
      dueAfter: input.dueAfter,
      overdue: input.overdue,
      ransomware: input.ransomware,
      forensicTriage: input.forensicTriage,
      directive: input.directive,
    };

    const nameQuery =
      filters.nameContains === undefined ? undefined : queryTokens(filters.nameContains);
    const pagination = searchCursor(
      'cisa_search_kev',
      {
        ...filters,
        vendorProject:
          filters.vendorProject === undefined
            ? undefined
            : labelNeedle(filters.vendorProject, 'vendorProject'),
        product:
          filters.product === undefined ? undefined : labelNeedle(filters.product, 'product'),
        nameContains: nameQuery && [...new Set(nameQuery.tokens)].sort(),
        sortBy: input.sortBy,
        order: input.order,
      },
      {
        vendorProject: filters.vendorProject?.toLowerCase(),
        product: filters.product?.toLowerCase(),
      },
    );
    const offset = pagination.offset(input.cursor, () => {
      throw ctx.fail('invalid_cursor', 'The pagination cursor is invalid for this search.');
    });
    const catalog = getKevCatalog();
    const { snapshot, kevFreshness } = await catalog.view(ctx);
    const asOf = catalog.asOf();
    const history = getKevHistory();
    const kevHistory = history.meta();
    const hasChangeWindow = input.changedFrom !== undefined || input.changedTo !== undefined;
    const removed = hasChangeWindow
      ? history.removedInRange(input.changedFrom, input.changedTo, snapshot.byId)
      : undefined;
    const matched = await catalog.search(filters, input.sortBy, input.order, ctx, snapshot);
    const items = matched.slice(offset, offset + limit);
    const hasMore = offset + limit < matched.length;

    ctx.log.info('Searched the KEV catalog', { matched: matched.length, shown: items.length });

    const applied: Record<string, string> = {};
    for (const [key, value] of Object.entries(filters)) {
      if (value !== undefined) applied[key] = String(value);
    }
    applied.sortBy = input.sortBy;
    applied.order = input.order;
    applied.limit = String(limit);

    ctx.enrich({
      kevFreshness,
      kevHistory,
      catalog: {
        catalogVersion: snapshot.catalogVersion,
        dateReleased: snapshot.dateReleased,
        count: snapshot.count,
        fetchedAt: snapshot.fetchedAt,
      },
      asOf,
      appliedFilters: applied,
    });
    ctx.enrich.total(matched.length);

    if (input.detail === 'summary') {
      ctx.enrich({ summaryNote: KEV_SUMMARY_NOTE });
    }

    if (input.dateAddedFrom) {
      ctx.enrich({
        snapshotCaveat:
          'dateAddedFrom filters catalog additions only. To find entries revised (dueDate, requiredAction, knownRansomwareCampaignUse, forensicTriage, or catalogMembership) or removed after addition, filter by changedFrom and/or changedTo (tracked since 2025-01-27).',
      });
    }

    /* `notice` is last-wins across enrich calls, `truncated()` included, so every
     * notice source is collected here and written once. */
    const notices: string[] = [];
    if (nameQuery) {
      const { tokens, dropped } = nameQuery;
      if (dropped.length > 0) {
        notices.push(
          `nameContains dropped the characters of ${dropped.map((word) => `"${word}"`).join(', ')} outside the letters a-z and the digits 0-9 — matching folds case and accents and keeps only those, so the dropped characters can never match. Searched for: ${tokens.join(' ')}.`,
        );
      }
    }
    if (matched.length === 0) {
      const counts = await catalog.filterCounts(filters, ctx, snapshot);
      notices.push(zeroHitNotice(filters, counts, snapshot, asOf, kevHistory, removed));
    }

    if (hasMore) {
      const shown = items.length;
      const guidance = [
        `Results capped at ${limit}; showing ${shown}. Follow the cursor for more entries.`,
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

    const fullDetail = input.detail === 'full';
    return {
      results: items.map((record) =>
        fullDetail
          ? toKevRecordOutput(
              record,
              asOf,
              history.revisionsInRange(record.cveId, input.changedFrom, input.changedTo),
            )
          : toKevRecordSummary(record, asOf),
      ),
      ...(removed !== undefined ? { removed } : {}),
      ...(hasMore ? { cursor: pagination.next(offset + limit, limit) } : {}),
      hasMore,
    };
  },

  format: (result) => {
    const lines: string[] = [
      `**${result.results.length} KEV entries on this page** (more available: ${result.hasMore ? 'yes' : 'no'}).`,
    ];
    if (result.cursor) lines.push(`**Next cursor:** \`${result.cursor}\``);
    lines.push('');
    for (const record of result.results) lines.push(...renderKevRecord(record), '');
    if (result.removed !== undefined) {
      if (result.removed.length === 0) {
        lines.push('**Removed in window:** none', '');
      } else {
        lines.push(`**Removed in window (${result.removed.length}):**`);
        for (const entry of result.removed) lines.push(renderKevRemovedEntry(entry));
        lines.push('');
      }
    }
    return [{ type: 'text', text: lines.join('\n') }];
  },
});

/** A count as prose, thousands-grouped. */
const formatCount = (count: number) => count.toLocaleString('en-US');

/** A filter as the caller set it, e.g. `cveIdPrefix=CVE-2099`. */
const setAs = (filters: KevSearchFilters, key: KevFilterKey) => `${key}=${String(filters[key])}`;

/**
 * The dateAdded range of the entries citing a directive, or `undefined` when no
 * entry cites it.
 */
function directiveWindow(
  records: KevRecord[],
  directive: NonNullable<KevSearchFilters['directive']>,
): { first: string; last: string } | undefined {
  const wanted = directive === 'none' ? null : directive;
  const added = records
    .filter((record) => record.directive === wanted)
    .map((record) => record.dateAdded)
    .sort();
  const [first] = added;
  const last = added.at(-1);
  return first && last ? { first, last } : undefined;
}

/**
 * Explain a zero-hit search from the per-filter counts. A filter that matches no
 * entry on its own is named — with label suggestions or empty-cwes guidance for
 * vendor/product and cwe — and, when it is the only one, so is what dropping it
 * restores, which is nothing when the other filters also miss together. When
 * every filter matches on its own, the combination is the miss: each filter
 * whose removal restores results is named with that count. The directive-window and overdue/dueAfter fragments read the loaded
 * snapshot and the echoed asOf date, never a fixed threshold or the wall clock.
 */
function zeroHitNotice(
  filters: KevSearchFilters,
  counts: KevFilterCount[],
  snapshot: KevSnapshot,
  asOf: string,
  kevHistory: KevHistoryMeta,
  removed?: readonly KevRemovedEntry[],
): string {
  const { records } = snapshot;
  const fragments: string[] = [];
  const beforeHistoryStart =
    filters.changedTo !== undefined && filters.changedTo < KEV_HISTORY_START;
  const removedCount = removed?.length ?? 0;

  if (beforeHistoryStart) {
    fragments.push(
      `KEV revision and removal history begins on ${KEV_HISTORY_START}; changedTo=${filters.changedTo} falls before tracked history coverage, so earlier changes cannot be established.`,
    );
  }
  if (filters.changedFrom !== undefined && filters.changedFrom > kevHistory.through) {
    fragments.push(
      `KEV revision and removal history is currently tracked through ${kevHistory.through}.`,
    );
  }

  const unmatchedCounts = counts.filter((count) => count.alone === 0);
  const unmatched = unmatchedCounts.map((count) => count.filter);

  for (const key of unmatched) {
    if (key !== 'vendorProject' && key !== 'product') continue;
    const value = filters[key];
    if (value === undefined) continue;
    const { scope, labels, total } = getKevCatalog().suggestLabels(
      key,
      value,
      filters,
      snapshot,
      asOf,
    );
    fragments.push(`${key}=${value} matches no entry on its own.`);
    fragments.push(
      labels.length
        ? `${scope === 'filtered' ? 'Filtered' : 'Catalog-wide'} ${key} suggestions (entries per label): ${labels.map(({ label, count }) => `"${label}" (${formatCount(count)})`).join(', ')}.`
        : `No ${key} label shares a whole token ${scope === 'filtered' ? 'among entries matching the other filters' : 'across the catalog'}. Drop ${key} and try nameContains.`,
    );
    const overflow = labelOverflowNotice(labels.length, total, key);
    if (overflow) fragments.push(overflow);
  }
  if (unmatched.includes('cwe')) {
    const emptyCwes = records.filter((record) => record.cwes.length === 0).length;
    fragments.push(
      `No KEV entry carries ${filters.cwe}. ${formatCount(emptyCwes)} of ${formatCount(records.length)} entries carry an empty cwes array, so a CWE filter excludes them regardless of relevance.`,
    );
  }
  const others = unmatched.filter(
    (key) =>
      key !== 'vendorProject' &&
      key !== 'product' &&
      key !== 'cwe' &&
      !(beforeHistoryStart && key === 'changedTo'),
  );
  if (others.length > 0) {
    const changeOnly =
      removedCount > 0 && others.every((key) => key === 'changedFrom' || key === 'changedTo');
    if (changeOnly) {
      fragments.push(
        `No currently listed KEV entry has a revision matching ${others.map((key) => setAs(filters, key)).join(', ')}.`,
      );
    } else {
      fragments.push(
        `${others.map((key) => setAs(filters, key)).join(', ')} ${others.length === 1 ? 'matches no entry on its own — relax or drop it.' : 'each match no entry on their own — relax or drop them.'}`,
      );
    }
  }
  /* Every entry fails a filter that matches nothing, so what dropping it restores
   * is exactly what the other filters match together — often nothing. */
  const [onlyUnmatched] = unmatchedCounts;
  if (onlyUnmatched && unmatchedCounts.length === 1 && counts.length > 1) {
    const restored = onlyUnmatched.restoredByDropping;
    fragments.push(
      restored > 0
        ? `Dropping ${onlyUnmatched.filter} restores ${formatCount(restored)} ${restored === 1 ? 'entry' : 'entries'}.`
        : `Dropping ${onlyUnmatched.filter} alone restores nothing: the other filters match no entry together either.`,
    );
  }

  if (filters.overdue === true && filters.dueAfter && filters.dueAfter >= asOf) {
    fragments.push(
      `overdue and dueAfter are contradictory as given: overdue selects due dates before ${asOf}, and dueAfter=${filters.dueAfter} excludes all of them — relax one.`,
    );
  }
  if (filters.directive && (filters.dateAddedFrom || filters.dateAddedTo)) {
    const window = directiveWindow(records, filters.directive);
    if (
      window &&
      ((filters.dateAddedTo && filters.dateAddedTo < window.first) ||
        (filters.dateAddedFrom && filters.dateAddedFrom > window.last))
    ) {
      fragments.push(
        `Entries citing ${filters.directive === 'none' ? 'no directive' : filters.directive} were added from ${window.first} through ${window.last}; the dateAdded window falls outside that range.`,
      );
    }
  }

  if (unmatched.length === 0 && counts.length > 1) {
    const restorers = counts.filter((count) => count.restoredByDropping > 0);
    fragments.push(
      restorers.length > 0
        ? `Every filter matches entries on its own; ${restorers
            .map(
              (count) =>
                `dropping ${count.filter} restores ${formatCount(count.restoredByDropping)} ${count.restoredByDropping === 1 ? 'entry' : 'entries'}`,
            )
            .join(', ')}.`
        : 'Every filter matches entries on its own, but no single filter explains the miss — only relaxing two or more of them together restores a result.',
    );
  }

  if (removedCount > 0) {
    fragments.push(
      `${formatCount(removedCount)} removed ${removedCount === 1 ? 'entry' : 'entries'} fell in the change window and ${removedCount === 1 ? 'is' : 'are'} listed in removed (filtered by date only, outside results pagination).`,
    );
  }

  if (fragments.length === 0) {
    fragments.push(
      'The loaded KEV catalog snapshot holds no entries. Call cisa_list_reference with topic sources to check its state.',
    );
  }
  return fragments.join(' ');
}
