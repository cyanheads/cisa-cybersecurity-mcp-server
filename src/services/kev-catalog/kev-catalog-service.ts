/**
 * @fileoverview KEV catalog service — the Tier 1 storage layer. The catalog is
 * public, tenant-invariant, and small (1,716 records and 1.74 MB at catalog
 * 2026.09.18) — well below the mirror tier's floor — so one process-level
 * snapshot is shared by every request: the parsed records, the feed envelope,
 * and the derived indexes (`Map<cveId>`, plus arrays sorted by `dateAdded` and
 * `dueDate`).
 *
 * Refresh is conditional on `If-Modified-Since` only. The origin serves an ETag
 * but ignores it on conditional requests and returns the full body, so
 * `If-None-Match` would defeat the point; `If-Modified-Since` answers a no-change
 * poll with a 304 and zero bytes.
 *
 * Cold start is single-flight: `setup()` kicks the first load off without
 * awaiting it and a request arriving before it lands awaits the same promise
 * rather than racing a second fetch. A failed refresh with a snapshot in hand
 * logs and keeps serving the old snapshot — a stale catalog beats no catalog, and
 * `cisa_list_reference` topic `sources` exposes `lastCheckedAt` so the staleness
 * is visible rather than silent.
 * @module services/kev-catalog/kev-catalog-service
 */

import type { Context } from '@cyanheads/mcp-ts-core';
import { serviceUnavailable, validationError } from '@cyanheads/mcp-ts-core/errors';
import { logger, withRetry } from '@cyanheads/mcp-ts-core/utils';
import { foldLabel, labelNeedle, rankLabels } from '@/services/label-search.js';
import { assertSearchTextLength, wordNumberVariants } from '@/services/search-text.js';
import { assertNotHtml, fetchUpstream, readUpstreamText } from '@/services/upstream-http.js';
import { getKevHistory } from './kev-history-service.js';
import { daysBetween, type RawKevRecord, toKevRecord } from './parse.js';
import type {
  KevCatalogState,
  KevCatalogView,
  KevDirective,
  KevFreshness,
  KevRecord,
  KevSnapshot,
} from './types.js';

/** The published KEV JSON feed. */
export const KEV_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/** Ceiling on the feed body. It was 1.74 MB at catalog 2026.09.18; this leaves room to grow. */
const FEED_MAX_BYTES = 64 * 1024 * 1024;

/** Filters accepted by {@link KevCatalogService.search}. All AND together. */
export interface KevSearchFilters {
  changedFrom?: string | undefined;
  changedTo?: string | undefined;
  cveIdPrefix?: string | undefined;
  cwe?: string | undefined;
  dateAddedFrom?: string | undefined;
  dateAddedTo?: string | undefined;
  directive?: 'BOD 26-04' | 'BOD 22-01' | 'none' | undefined;
  dueAfter?: string | undefined;
  dueBefore?: string | undefined;
  forensicTriage?: boolean | undefined;
  nameContains?: string | undefined;
  overdue?: boolean | undefined;
  product?: string | undefined;
  ransomware?: boolean | undefined;
  vendorProject?: string | undefined;
}

/** One filter {@link KevCatalogService.search} accepts, by the name the caller sets it under. */
export type KevFilterKey = keyof KevSearchFilters;

/** How one applied filter behaves against the whole snapshot. */
export interface KevFilterCount {
  /** Entries this filter matches on its own. */
  alone: number;
  filter: KevFilterKey;
  /** Entries that fail this filter and pass every other applied one — what dropping it restores. */
  restoredByDropping: number;
}

/** One applied filter as a record predicate. */
type FilterPredicate = readonly [KevFilterKey, (record: KevRecord) => boolean];

/** Options for {@link initKevCatalog}. */
export interface KevCatalogOptions {
  /** Injected clock — the seam that makes `overdue` / `daysUntilDue` testable. */
  now?: () => Date;
  /** Cron expression reported by `cisa_list_reference` topic `sources`. */
  refreshCron: string;
  /** Per-request upstream timeout in milliseconds. */
  timeoutMs: number;
}

/**
 * The lowercase letters of Latin-1 Supplement and Latin Extended-A that NFKD
 * does not decompose to a-z, spelled as CLDR's Latin-ASCII transform spells them
 * — except `ŉ`, which CLDR writes `'n` and which becomes `n` here, since the
 * apostrophe would split the word. Without this table each of them became a
 * separator and split its word into fragments that match as substrings:
 * `Straße` searched `stra e`.
 */
const LATIN_ASCII: Readonly<Record<string, string>> = {
  ß: 'ss',
  æ: 'ae',
  ð: 'd',
  ø: 'o',
  þ: 'th',
  đ: 'd',
  ħ: 'h',
  ı: 'i',
  ĸ: 'q',
  ł: 'l',
  ŀ: 'l',
  ŉ: 'n',
  ŋ: 'n',
  œ: 'oe',
  ŧ: 't',
};

const LATIN_ASCII_LETTER = new RegExp(`[${Object.keys(LATIN_ASCII).join('')}]`, 'g');

/**
 * Fold case, the {@link LATIN_ASCII} letters, and accents — everything the match
 * does before discarding what is left outside a-z and 0-9. The table runs before
 * NFKD, which would otherwise split `ŀ` and `ŉ` around a separator; capitals,
 * `ẞ` included, reach it lowercased.
 */
function foldText(value: string): string {
  return value
    .toLowerCase()
    .replace(LATIN_ASCII_LETTER, (letter) => LATIN_ASCII[letter] ?? letter)
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '');
}

/**
 * Normalize a string for token matching: {@link foldText}, then every character
 * outside a-z, 0-9, and whitespace becomes a separator. Query and record text
 * both pass through it, so matching stays symmetric.
 */
export function normalizeText(value: string): string {
  return foldText(value).replace(/[^a-z0-9\s]/g, ' ');
}

function normalizedTokens(value: string): string[] {
  return normalizeText(value).split(/\s+/).filter(Boolean);
}

/** A `nameContains` query as matching reads it. */
export interface NameQuery {
  /**
   * The caller's whitespace-separated words that carry a letter or digit the
   * normalization folds away — a word in another script, a Latin letter outside
   * the {@link LATIN_ASCII} table such as `ƒ`, digits outside 0-9. Record text is
   * folded the same way, so those characters can never match.
   */
  dropped: string[];
  /** The tokens every matching record must contain. */
  tokens: string[];
}

/** A letter or digit that survives {@link normalizeText}. */
const KEPT_CHARACTER = /[a-z0-9]/;

/** Any letter or digit, in any script. */
const LETTER_OR_DIGIT = /[\p{L}\p{N}]/u;

/**
 * Normalize a `nameContains` query into its match tokens, once per search rather
 * than once per record: the query is normalized with an NFKD pass and two regex
 * sweeps, and repeating that against every record in the catalog makes the cost
 * of one call the length of the query times the size of the catalog.
 *
 * The words that lost a letter or digit to the normalization are reported
 * beside the tokens, so a search that ran on less than the caller typed can say
 * so. Punctuation is not reported — it separates tokens rather than being one.
 *
 * The length ceiling is what keeps the token count bounded — every token is then
 * searched for in every record, so the two multiply. A query that normalizes to
 * no token at all — punctuation, whitespace, or only letters outside a-z, which
 * the normalization folds away — throws `empty_search_text` rather than matching
 * nothing: an empty result would read as "no entry matches" when nothing was
 * searched for.
 */
export function queryTokens(query: string): NameQuery {
  assertSearchTextLength(query, 'nameContains');
  const tokens = normalizedTokens(query);
  if (tokens.length === 0) {
    throw validationError(
      'nameContains holds no searchable token — matching folds case and accents, spells letters such as ß and ø as ss and o, and keeps only the letters a-z and the digits 0-9, and none remain.',
      {
        reason: 'empty_search_text',
        field: 'nameContains',
        recovery: {
          hint: 'Put at least one word or number in nameContains that uses the letters a-z, accented or not, or the digits 0-9, such as a product or vulnerability term, or omit nameContains to search by the other filters alone.',
        },
      },
    );
  }
  const dropped = query
    .trim()
    .split(/\s+/)
    .filter((word) =>
      [...foldText(word)].some((char) => LETTER_OR_DIGIT.test(char) && !KEPT_CHARACTER.test(char)),
    );
  return { tokens, dropped };
}

const UNICODE_LOWER = /\p{Ll}/u;
const UNICODE_UPPER = /\p{Lu}/u;
const COMBINING_MARK = /\p{M}/u;

/**
 * Find UTF-16 indices of internal CamelCase boundaries in `value` before folding:
 * lower-to-upper (`iOS`, `OpenSSL`, `StraßeApp`) and acronym-to-capitalized-word
 * (`HTTPServer`, `APIs`, `VMware`, `IPv4`, `SMBv3`). Combining marks stay attached
 * to their preceding base character. Strictly linear in `value.length`.
 */
function camelCaseBoundaries(value: string): { asciiOnly: boolean; boundaries: number[] } {
  const boundaries: number[] = [];
  let asciiOnly = true;
  let prevPrev: 'L' | 'U' | 'O' = 'O';
  let prev: 'L' | 'U' | 'O' = 'O';
  let prevStart = 0;

  for (let i = 0; i < value.length; ) {
    const cp = value.codePointAt(i) ?? 0;
    const step = cp > 0xffff ? 2 : 1;
    let kind: 'L' | 'U' | 'O' | 'M';
    if (cp < 128) {
      if (cp >= 97 && cp <= 122) kind = 'L';
      else if (cp >= 65 && cp <= 90) kind = 'U';
      else kind = 'O';
    } else {
      asciiOnly = false;
      const ch = value.slice(i, i + step);
      if (COMBINING_MARK.test(ch)) kind = 'M';
      else if (UNICODE_LOWER.test(ch)) kind = 'L';
      else if (UNICODE_UPPER.test(ch)) kind = 'U';
      else kind = 'O';
    }

    if (kind !== 'M') {
      if (prev === 'L' && kind === 'U') {
        boundaries.push(i);
      } else if (prevPrev === 'U' && prev === 'U' && kind === 'L') {
        boundaries.push(prevStart);
      }
      prevPrev = prev;
      prev = kind;
      prevStart = i;
    }
    i += step;
  }
  return { asciiOnly, boundaries };
}

const isAsciiAlnum = (code: number): boolean =>
  (code >= 97 && code <= 122) || (code >= 48 && code <= 57);

/** Record cumulative 1–3-char prefixes starting at `pos` within the folded word in `hay`. */
function addShortPrefixes(hay: string, pos: number, out: Set<string>): void {
  const end = Math.min(pos + 3, hay.length);
  for (let j = pos; j < end; j++) {
    if (!isAsciiAlnum(hay.charCodeAt(j))) break;
    out.add(hay.slice(pos, j + 1));
  }
}

interface IndexedHaystack {
  hay: string;
  shortPrefixes: Set<string>;
  words: Set<string>;
}

/**
 * Fold a haystack once while tracking whole folded words and, when short tokens
 * are queried, cumulative boundary prefixes (every word start plus every internal
 * CamelCase suffix, preserving full folded words across boundaries). Strictly
 * linear in `haystack.length`.
 */
function indexHaystack(haystack: string, needShortStarts: boolean): IndexedHaystack {
  let hay: string;
  let camelOffsets: number[] = [];

  if (!needShortStarts) {
    hay = normalizeText(haystack);
  } else {
    const { asciiOnly, boundaries } = camelCaseBoundaries(haystack);
    if (boundaries.length === 0) {
      hay = asciiOnly
        ? haystack.toLowerCase().replace(/[^a-z0-9\s]/g, ' ')
        : normalizeText(haystack);
    } else if (asciiOnly) {
      // Pure ASCII lowercase + non-alnum replacement is 1-to-1 in UTF-16 length.
      hay = haystack.toLowerCase().replace(/[^a-z0-9\s]/g, ' ');
      camelOffsets = boundaries;
    } else {
      const parts: string[] = [];
      let start = 0;
      let offset = 0;
      for (const boundary of boundaries) {
        const part = normalizeText(haystack.slice(start, boundary));
        parts.push(part);
        offset += part.length;
        camelOffsets.push(offset);
        start = boundary;
      }
      parts.push(normalizeText(haystack.slice(start)));
      hay = parts.join('');
    }
  }

  const words = new Set<string>();
  const shortPrefixes = new Set<string>();
  let wordStart = -1;
  for (let i = 0; i <= hay.length; i++) {
    const alnum = i < hay.length && isAsciiAlnum(hay.charCodeAt(i));
    if (alnum && wordStart === -1) {
      wordStart = i;
      if (needShortStarts) addShortPrefixes(hay, i, shortPrefixes);
    } else if (!alnum && wordStart !== -1) {
      words.add(hay.slice(wordStart, i));
      wordStart = -1;
    }
  }
  if (needShortStarts) {
    for (const pos of camelOffsets) addShortPrefixes(hay, pos, shortPrefixes);
  }
  return { hay, shortPrefixes, words };
}

interface TokenMatcher {
  other: string | undefined;
  short: boolean;
  token: string;
}

function compileTokenMatchers(tokens: readonly string[]): TokenMatcher[] {
  return tokens.map((token) => {
    const variants = wordNumberVariants(token);
    const other = variants.length > 1 ? variants.find((form) => form !== token) : undefined;
    return { token, short: token.length <= 3, other };
  });
}

function matchesCompiledTokens(haystack: string, matchers: readonly TokenMatcher[]): boolean {
  const needShortStarts = matchers.some((m) => m.short);
  const { hay, shortPrefixes, words } = indexHaystack(haystack, needShortStarts);
  return matchers.every(
    ({ token, short, other }) =>
      (short ? shortPrefixes.has(token) : hay.includes(token)) ||
      (other !== undefined && words.has(other)),
  );
}

/**
 * Strict token match — every query token must appear in the haystack. No fuzzy
 * fallback: an LLM caller does not need typo tolerance, and a wrong KEV record is
 * worse than a miss. Tokens of `<= 3` characters match only at the start of a
 * folded word or an internal CamelCase suffix; tokens of `>= 4` characters match
 * anywhere. A paired singular/plural form matches as a whole folded word only.
 */
export function matchesTokens(haystack: string, tokens: readonly string[]): boolean {
  return matchesCompiledTokens(haystack, compileTokenMatchers(tokens));
}

export class KevCatalogService {
  private inFlight:
    | { controller: AbortController; promise: Promise<KevCatalogView>; waiters: number }
    | undefined;
  private lastCheckedAt: string | undefined;
  private kevFreshness: KevFreshness = {
    lastAttemptedAt: null,
    lastVerifiedAt: null,
    stale: false,
  };
  private readonly now: () => Date;
  private readonly options: KevCatalogOptions;
  private current: KevSnapshot | undefined;

  constructor(options: KevCatalogOptions) {
    this.options = options;
    this.now = options.now ?? (() => new Date());
  }

  /** The UTC date `overdue` and `daysUntilDue` are computed against. */
  asOf(): string {
    return this.now().toISOString().slice(0, 10);
  }

  /**
   * The loaded snapshot, loading it on first call. Concurrent callers share one
   * in-flight fetch. Throws the retryable `catalog_unavailable` failure only when
   * no snapshot is held and the load fails.
   */
  async snapshot(ctx: Context): Promise<KevSnapshot> {
    return (await this.view(ctx)).snapshot;
  }

  /** Load on demand and capture the snapshot with its freshness for this request. */
  async view(ctx: Context): Promise<KevCatalogView> {
    ctx.signal?.throwIfAborted();
    const held = this.currentView();
    if (held) return held;
    try {
      const view = await this.loadOnce(ctx);
      ctx.signal?.throwIfAborted();
      return view;
    } catch (error) {
      ctx.signal?.throwIfAborted();
      if (error instanceof Error && error.name === 'AbortError') throw error;
      throw serviceUnavailable(
        'The KEV catalog snapshot is not loaded and the fetch from cisa.gov failed.',
        { reason: 'catalog_unavailable', retryable: true },
        { cause: error },
      );
    }
  }

  /** Capture the held snapshot with its freshness without making an upstream request. */
  currentView(): KevCatalogView | undefined {
    if (!this.current) return undefined;
    return { snapshot: this.current, kevFreshness: this.kevFreshness };
  }

  /** In-process state for `cisa_list_reference` topic `sources`. Never touches the network. */
  state(): KevCatalogState {
    return {
      catalogVersion: this.current?.catalogVersion ?? null,
      dateReleased: this.current?.dateReleased ?? null,
      count: this.current?.count ?? null,
      kevFreshness: this.kevFreshness,
      kevHistory: getKevHistory().meta(),
      lastCheckedAt: this.lastCheckedAt ?? null,
      lastModified: this.current?.lastModified ?? null,
      refreshCron: this.options.refreshCron,
    };
  }

  /** Look up records by CVE ID against the snapshot's index, preserving input order. */
  async lookup(cveIds: string[], ctx: Context): Promise<Array<KevRecord | undefined>> {
    const snapshot = await this.snapshot(ctx);
    return cveIds.map((id) => snapshot.byId.get(id));
  }

  /**
   * The loaded snapshot without triggering a load — for surfaces that must answer
   * without blocking on the network (resource listings and argument completion).
   */
  currentSnapshot(): KevSnapshot | undefined {
    return this.current;
  }

  /**
   * Filter the complete snapshot — never a page — and return the matching records
   * in the requested order. Date-derived filters (`overdue`) resolve against the
   * same `asOf` date the tool echoes.
   */
  async search(
    filters: KevSearchFilters,
    sortBy: 'dueDate' | 'dateAdded',
    order: 'asc' | 'desc',
    ctx: Context,
    held?: KevSnapshot,
  ): Promise<KevRecord[]> {
    const snapshot = held ?? (await this.snapshot(ctx));
    const source = sortBy === 'dueDate' ? snapshot.byDueDate : snapshot.byDateAdded;
    const predicates = this.predicates(filters, this.asOf());

    const matched = source.filter((record) => predicates.every(([, test]) => test(record)));
    return order === 'asc' ? matched : matched.slice().reverse();
  }

  /**
   * Score each applied filter against the whole snapshot in one pass: how many
   * entries it matches on its own, and how many fail it and nothing else — the
   * entries dropping it would restore. Backs the zero-hit notice, which asks for
   * it only after a search came back empty.
   *
   * When both `changedFrom` and `changedTo` are set, a record must carry at
   * least one single revision inside `[changedFrom, changedTo]` to pass both
   * bounds together, whereas dropping `changedFrom` keeps `changedTo` alone and
   * vice versa.
   */
  async filterCounts(
    filters: KevSearchFilters,
    ctx: Context,
    held?: KevSnapshot,
  ): Promise<KevFilterCount[]> {
    const snapshot = held ?? (await this.snapshot(ctx));
    const { changedFrom, changedTo } = filters;

    if (!changedFrom || !changedTo) {
      const scored = this.predicates(filters, this.asOf()).map(([filter, test]) => ({
        filter,
        test,
        alone: 0,
        restoredByDropping: 0,
      }));

      for (const record of snapshot.records) {
        let failures = 0;
        let failed: (typeof scored)[number] | undefined;
        for (const entry of scored) {
          if (entry.test(record)) {
            entry.alone += 1;
          } else {
            failures += 1;
            failed = entry;
          }
        }
        if (failures === 1 && failed) failed.restoredByDropping += 1;
      }

      return scored.map(({ filter, alone, restoredByDropping }) => ({
        filter,
        alone,
        restoredByDropping,
      }));
    }

    const otherFilters: KevSearchFilters = {
      ...filters,
      changedFrom: undefined,
      changedTo: undefined,
    };
    const otherScored = this.predicates(otherFilters, this.asOf()).map(([filter, test]) => ({
      filter,
      test,
      alone: 0,
      restoredByDropping: 0,
    }));
    const history = getKevHistory();
    let fromAlone = 0;
    let fromRestored = 0;
    let toAlone = 0;
    let toRestored = 0;

    for (const record of snapshot.records) {
      let otherFailures = 0;
      let failedOther: (typeof otherScored)[number] | undefined;
      for (const entry of otherScored) {
        if (entry.test(record)) {
          entry.alone += 1;
        } else {
          otherFailures += 1;
          failedOther = entry;
        }
      }

      const inBoth = history.hasRevisionInRange(record.cveId, changedFrom, changedTo);
      const inFrom = inBoth || history.hasRevisionInRange(record.cveId, changedFrom, undefined);
      const inTo = inBoth || history.hasRevisionInRange(record.cveId, undefined, changedTo);

      if (inFrom) fromAlone += 1;
      if (inTo) toAlone += 1;

      if (otherFailures === 0 && !inBoth) {
        if (inTo) fromRestored += 1;
        if (inFrom) toRestored += 1;
      } else if (otherFailures === 1 && inBoth && failedOther) {
        failedOther.restoredByDropping += 1;
      }
    }

    return [
      ...otherScored.map(({ filter, alone, restoredByDropping }) => ({
        filter,
        alone,
        restoredByDropping,
      })),
      { filter: 'changedFrom', alone: fromAlone, restoredByDropping: fromRestored },
      { filter: 'changedTo', alone: toAlone, restoredByDropping: toRestored },
    ];
  }

  /** Rank exact vendor or product labels for a zero-hit filter, using the other filters' intersection when it has entries. */
  suggestLabels(
    field: 'vendorProject' | 'product',
    value: string,
    filters: KevSearchFilters,
    snapshot: KevSnapshot,
    asOf: string,
  ): {
    scope: 'catalog' | 'filtered';
    labels: Array<{ label: string; count: number }>;
    total: number;
  } {
    const others = this.predicates(filters, asOf).filter(([key]) => key !== field);
    const filtered = others.length
      ? snapshot.records.filter((record) => others.every(([, test]) => test(record)))
      : [];
    const scope = filtered.length > 0 ? 'filtered' : 'catalog';

    const counts = new Map<string, number>();
    for (const record of scope === 'filtered' ? filtered : snapshot.records) {
      const label = record[field];
      counts.set(label, (counts.get(label) ?? 0) + 1);
    }
    const { labels, total } = rankLabels(value, counts, normalizedTokens);
    return { scope, labels, total };
  }

  /** The most recently added entries — backs the `cisa://kev/{cveId}` resource listing. */
  async recentlyAdded(limit: number, ctx: Context): Promise<KevRecord[]> {
    const snapshot = await this.snapshot(ctx);
    return snapshot.byDateAdded.slice(-limit).reverse();
  }

  /** Days from today (`asOf`) to the entry's due date; negative once overdue. */
  daysUntilDue(record: KevRecord, asOf: string): number {
    return daysBetween(asOf, record.dueDate);
  }

  /**
   * Conditionally refresh and verify the snapshot. Failure keeps a held snapshot
   * and marks it stale. Caller cancellation leaves the recorded outcome intact.
   */
  async refresh(ctx?: Context): Promise<void> {
    try {
      ctx?.signal?.throwIfAborted();
      await this.loadOnce(ctx);
      ctx?.signal?.throwIfAborted();
    } catch (error) {
      ctx?.signal?.throwIfAborted();
      if (error instanceof Error && error.name === 'AbortError') throw error;
      if (!this.current) throw error;
      logger.warning(
        `KEV catalog refresh failed; serving the snapshot from ${this.current.fetchedAt}: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  private async loadOnce(ctx?: Context): Promise<KevCatalogView> {
    const signal = ctx?.signal;
    signal?.throwIfAborted();
    if (!this.inFlight || this.inFlight.controller.signal.aborted) {
      const controller = new AbortController();
      const promise = this.load(controller.signal, ctx).finally(() => {
        if (this.inFlight?.controller === controller) this.inFlight = undefined;
      });
      this.inFlight = { controller, promise, waiters: 0 };
    }

    const load = this.inFlight;
    load.waiters += 1;
    const cancelled = Promise.withResolvers<never>();
    const onAbort = () => cancelled.reject(signal?.reason);
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      return await (signal ? Promise.race([load.promise, cancelled.promise]) : load.promise);
    } finally {
      signal?.removeEventListener('abort', onAbort);
      load.waiters -= 1;
      // A caller can leave immediately. Only release the shared fetch after its last waiter leaves.
      if (this.inFlight === load && load.waiters === 0) load.controller.abort();
    }
  }

  /** Start the first load without awaiting it. Called from `setup()`. */
  primeInBackground(): void {
    void this.refresh().catch(() => {
      /* refresh() already logged; a cold failure surfaces on the first request. */
    });
  }

  /**
   * One predicate per applied filter, in a fixed order. `search` requires all of
   * them; `filterCounts` scores them one at a time. An empty string or an absent
   * value is not an applied filter. Date-derived filters (`overdue`) resolve
   * against `asOf`.
   */
  private predicates(filters: KevSearchFilters, asOf: string): FilterPredicate[] {
    const {
      vendorProject,
      product,
      nameContains,
      cwe,
      cveIdPrefix,
      dateAddedFrom,
      dateAddedTo,
      changedFrom,
      changedTo,
      dueBefore,
      dueAfter,
      overdue,
      ransomware,
      forensicTriage,
      directive,
    } = filters;
    const predicates: FilterPredicate[] = [];

    if (vendorProject) {
      const needle = labelNeedle(vendorProject, 'vendorProject');
      predicates.push([
        'vendorProject',
        (record) => foldLabel(record.vendorProject).includes(needle),
      ]);
    }
    if (product) {
      const needle = labelNeedle(product, 'product');
      predicates.push(['product', (record) => foldLabel(record.product).includes(needle)]);
    }
    if (nameContains) {
      const matchers = compileTokenMatchers(queryTokens(nameContains).tokens);
      predicates.push([
        'nameContains',
        (record) =>
          matchesCompiledTokens(`${record.vulnerabilityName} ${record.shortDescription}`, matchers),
      ]);
    }
    if (cwe) predicates.push(['cwe', (record) => record.cwes.includes(cwe)]);
    if (cveIdPrefix) {
      predicates.push(['cveIdPrefix', (record) => record.cveId.startsWith(`${cveIdPrefix}-`)]);
    }
    if (dateAddedFrom)
      predicates.push(['dateAddedFrom', (record) => record.dateAdded >= dateAddedFrom]);
    if (dateAddedTo) predicates.push(['dateAddedTo', (record) => record.dateAdded <= dateAddedTo]);
    if (changedFrom || changedTo) {
      const history = getKevHistory();
      const key: KevFilterKey = changedFrom ? 'changedFrom' : 'changedTo';
      predicates.push([
        key,
        (record) => history.hasRevisionInRange(record.cveId, changedFrom, changedTo),
      ]);
    }
    if (dueBefore) predicates.push(['dueBefore', (record) => record.dueDate <= dueBefore]);
    if (dueAfter) predicates.push(['dueAfter', (record) => record.dueDate >= dueAfter]);
    if (overdue !== undefined) {
      predicates.push(['overdue', (record) => record.dueDate < asOf === overdue]);
    }
    if (ransomware !== undefined) {
      predicates.push([
        'ransomware',
        (record) => (record.knownRansomwareCampaignUse === 'Known') === ransomware,
      ]);
    }
    if (forensicTriage !== undefined) {
      predicates.push([
        'forensicTriage',
        (record) => (record.forensicTriage === 'Yes') === forensicTriage,
      ]);
    }
    if (directive) {
      const wanted: KevDirective = directive === 'none' ? null : directive;
      predicates.push(['directive', (record) => record.directive === wanted]);
    }
    return predicates;
  }

  /**
   * Fetch, decompress, parse, and index — the whole pipeline under one retry
   * boundary, because a body that arrives truncated or as an HTML error page is
   * exactly as transient as the connection failure that would precede it.
   */
  private async load(signal: AbortSignal, ctx?: Context): Promise<KevCatalogView> {
    const lastAttemptedAt = new Date().toISOString();
    const headers: Record<string, string> = {};
    if (this.current?.lastModified) headers['if-modified-since'] = this.current.lastModified;
    let checkedAt: string | undefined;

    try {
      const loaded = await withRetry(
        async () => {
          const response = await fetchUpstream(KEV_FEED_URL, {
            service: 'CISA KEV',
            timeoutMs: this.options.timeoutMs,
            acceptStatuses: [304],
            headers,
            signal,
          });
          checkedAt = new Date().toISOString();
          if (response.status === 304) return;

          const body = await readUpstreamText(response, {
            maxBytes: FEED_MAX_BYTES,
            service: 'CISA KEV',
            url: KEV_FEED_URL,
          });
          assertNotHtml(body, response.headers.get('content-type'), 'json', KEV_FEED_URL);
          return buildSnapshot(body, response.headers.get('last-modified'));
        },
        {
          operation: 'KevCatalogService.load',
          baseDelayMs: 1000,
          ...(ctx ? { context: ctx } : {}),
          signal,
        },
      );
      signal.throwIfAborted();

      const snapshot = loaded ?? this.current;
      if (!snapshot || (!loaded && !headers['if-modified-since'])) {
        throw serviceUnavailable('KEV feed answered 304 without a conditional snapshot check.', {
          reason: 'catalog_unavailable',
          retryable: true,
        });
      }
      this.current = snapshot;
      this.lastCheckedAt = checkedAt;
      this.kevFreshness = {
        lastAttemptedAt,
        lastVerifiedAt: loaded?.fetchedAt ?? new Date().toISOString(),
        stale: false,
      };
      if (loaded) {
        logger.info(
          `KEV catalog loaded: ${loaded.count} entries, catalogVersion ${loaded.catalogVersion}.`,
        );
      }
      return { snapshot, kevFreshness: this.kevFreshness };
    } catch (error) {
      signal.throwIfAborted();
      if (error instanceof Error && error.name === 'AbortError') throw error;
      this.lastCheckedAt = checkedAt ?? this.lastCheckedAt;
      this.kevFreshness = {
        lastAttemptedAt,
        lastVerifiedAt: this.kevFreshness.lastVerifiedAt,
        stale: this.current !== undefined,
      };
      throw error;
    }
  }
}

/** Parse the feed body into a snapshot with its derived indexes. */
function buildSnapshot(body: string, lastModified: string | null): KevSnapshot {
  const parsed = JSON.parse(body) as {
    catalogVersion?: unknown;
    count?: unknown;
    dateReleased?: unknown;
    vulnerabilities?: unknown;
  };

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    typeof parsed.catalogVersion !== 'string' ||
    !parsed.catalogVersion.trim() ||
    typeof parsed.dateReleased !== 'string' ||
    !Number.isFinite(Date.parse(parsed.dateReleased)) ||
    !Array.isArray(parsed.vulnerabilities) ||
    !Number.isSafeInteger(parsed.count) ||
    parsed.count !== parsed.vulnerabilities.length
  )
    throw serviceUnavailable('The KEV feed envelope is incomplete or inconsistent.');

  const rawRecords = parsed.vulnerabilities as RawKevRecord[];
  const records: KevRecord[] = [];
  const byId = new Map<string, KevRecord>();
  for (const raw of rawRecords) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw serviceUnavailable('The KEV feed contains an unusable membership record.');
    }
    const record = toKevRecord(raw);
    if (!record || byId.has(record.cveId)) {
      throw serviceUnavailable('The KEV feed contains an unusable or duplicate membership record.');
    }
    records.push(record);
    byId.set(record.cveId, record);
  }

  const byDateAdded = records
    .slice()
    .sort((a, b) => a.dateAdded.localeCompare(b.dateAdded) || a.cveId.localeCompare(b.cveId));
  const byDueDate = records
    .slice()
    .sort((a, b) => a.dueDate.localeCompare(b.dueDate) || a.cveId.localeCompare(b.cveId));

  return {
    catalogVersion: parsed.catalogVersion,
    dateReleased: parsed.dateReleased,
    count: records.length,
    fetchedAt: new Date().toISOString(),
    ...(lastModified ? { lastModified } : {}),
    records,
    byId,
    byDateAdded,
    byDueDate,
  };
}

// --- Init/accessor pattern ---

let _service: KevCatalogService | undefined;

/** Construct the KEV catalog service. Call once from `createApp`'s `setup()`. */
export function initKevCatalog(options: KevCatalogOptions): KevCatalogService {
  _service = new KevCatalogService(options);
  return _service;
}

/** Access the initialized KEV catalog service. */
export function getKevCatalog(): KevCatalogService {
  if (!_service) {
    throw new Error('KevCatalogService not initialized — call initKevCatalog() in setup().');
  }
  return _service;
}

/** Reset the singleton — test-only. */
export function resetKevCatalog(): void {
  _service = undefined;
}
