/**
 * @fileoverview CISA RSS feed service — the Tier 4 timer cache. The feeds serve
 * no `etag` and no `last-modified`, and set `cache-control: private, no-cache,
 * must-revalidate`, so there is nothing to make a request conditional on. Each
 * feed is therefore fetched at most once per TTL window per process and the
 * parsed window is held in memory.
 *
 * Each feed is a fixed-size rolling window (10 or 30 items depending on the
 * feed) with no history and no pagination. That ceiling is the upstream's, not
 * a server choice.
 * @module services/cisa-feeds/cisa-feeds-service
 */

import type { Context } from '@cyanheads/mcp-ts-core';
import { serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import { withRetry, xmlParser } from '@cyanheads/mcp-ts-core/utils';
import { CVE_ID_REGEX, identifierTokens } from '@/reference/vulnerability-identifiers.js';
import { assertNotHtml, fetchUpstream, readUpstreamText } from '@/services/upstream-http.js';
import {
  advisoryIdFromLink,
  feedHtmlToMarkdown,
  normalizePubDate,
  stripFeedHtml,
} from './normalize.js';
import {
  FEED_IDS,
  type FeedId,
  type FeedItem,
  type FeedMetadata,
  type FeedsState,
  type FeedWindow,
} from './types.js';

export { FEED_IDS, type FeedId, type FeedMetadata };

/** Upstream URL and rolling window ceiling for each published CISA RSS feed. */
export const FEED_METADATA: Record<FeedId, FeedMetadata> = {
  advisories: {
    url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
    windowItems: 30,
  },
  alerts: {
    url: 'https://www.cisa.gov/cybersecurity-advisories/alerts.xml',
    windowItems: 30,
  },
  ics: {
    url: 'https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml',
    windowItems: 30,
  },
  cybersecurity_advisories: {
    url: 'https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml',
    windowItems: 10,
  },
  analysis_reports: {
    url: 'https://www.cisa.gov/cybersecurity-advisories/analysis-reports.xml',
    windowItems: 10,
  },
  ics_medical: {
    url: 'https://www.cisa.gov/cybersecurity-advisories/ics-medical-advisories.xml',
    windowItems: 30,
  },
};

/** The six published feeds, by the identifier the tool exposes. */
export const FEED_URLS: Record<FeedId, string> = {
  advisories: FEED_METADATA.advisories.url,
  alerts: FEED_METADATA.alerts.url,
  ics: FEED_METADATA.ics.url,
  cybersecurity_advisories: FEED_METADATA.cybersecurity_advisories.url,
  analysis_reports: FEED_METADATA.analysis_reports.url,
  ics_medical: FEED_METADATA.ics_medical.url,
};

/** Largest upstream rolling window size across all feeds. */
export const UPSTREAM_WINDOW_SIZE = Math.max(
  ...FEED_IDS.map((id) => FEED_METADATA[id].windowItems),
);

/** Maximum characters in an item's summary. */
export const SUMMARY_CAP = 1200;

/** Ceiling on a feed body. */
const FEED_MAX_BYTES = 32 * 1024 * 1024;

/** Options for {@link initCisaFeeds}. */
export interface CisaFeedsOptions {
  /** TTL in seconds for a parsed feed window. */
  cacheTtlSeconds: number;
  /** Per-request upstream timeout in milliseconds. */
  timeoutMs: number;
}

interface CachedWindow {
  fetchedAtMs: number;
  window: FeedWindow;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function text(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return String(value);
  if (isRecord(value) && typeof value['#text'] === 'string') return value['#text'];
  return '';
}

/** Map one parsed `<item>` into the domain shape. */
function toFeedItem(raw: unknown): FeedItem | null {
  if (!isRecord(raw)) return null;
  const link = text(raw.link).trim();
  const title = text(raw.title).trim();
  if (title === '' && link === '') return null;

  const rawDescription = text(raw.description);
  const summary = stripFeedHtml(rawDescription);
  const cves = new Set<string>();
  for (const field of [title, summary]) {
    for (const id of identifierTokens(field)) {
      if (CVE_ID_REGEX.test(id)) cves.add(id);
    }
  }
  const truncated = summary.length > SUMMARY_CAP;
  const advisoryId = advisoryIdFromLink(link);

  return {
    title,
    link,
    cves: [...cves],
    pubDate: normalizePubDate(text(raw.pubDate)),
    summary: truncated ? `${summary.slice(0, SUMMARY_CAP - 1).trimEnd()}…` : summary,
    summaryTruncated: truncated,
    ...(!advisoryId
      ? { fullDescription: feedHtmlToMarkdown(rawDescription, { itemLink: link }) }
      : {}),
    /* Upstream `guid` is a node path (`/node/25513`), not a URL and not a permalink. */
    guid: text(raw.guid).trim(),
    ...(advisoryId ? { advisoryId } : {}),
  };
}

/** Reject mid-stream truncated RSS bodies before `fast-xml-parser` can silently accept them. */
function endsWithClosingRss(body: string): boolean {
  const trimmed = body.trimEnd();
  return trimmed.length >= 6 && trimmed.slice(-6).toLowerCase() === '</rss>';
}

export class CisaFeedsService {
  private readonly cache = new Map<FeedId, CachedWindow>();

  constructor(private readonly options: CisaFeedsOptions) {}

  /** In-process state for `cisa_list_reference` topic `sources`. Never fetches. */
  state(): FeedsState {
    return {
      windowItems: UPSTREAM_WINDOW_SIZE,
      cached: [...this.cache.entries()].map(([feed, entry]) => ({
        feed,
        oldest: entry.window.oldest,
        newest: entry.window.newest,
        fetchedAt: new Date(entry.fetchedAtMs).toISOString(),
      })),
    };
  }

  /** The parsed window for one feed, refetching when the cached copy is stale. */
  async window(feed: FeedId, ctx: Context): Promise<FeedWindow> {
    const cached = this.cache.get(feed);
    const ttlMs = this.options.cacheTtlSeconds * 1000;
    if (cached && Date.now() - cached.fetchedAtMs < ttlMs) return cached.window;

    try {
      const fresh = await this.fetchWindow(feed, ctx);
      this.cache.set(feed, { window: fresh, fetchedAtMs: Date.now() });
      return fresh;
    } catch (error) {
      ctx.signal?.throwIfAborted();
      if (cached) {
        ctx.log.warning('CISA feed refresh failed; serving the cached window', {
          feed,
          error: error instanceof Error ? error.message : String(error),
        });
        return { ...cached.window, stale: true };
      }
      throw serviceUnavailable(
        `The CISA ${feed} feed could not be fetched or parsed.`,
        { reason: 'feed_unavailable', retryable: true },
        { cause: error },
      );
    }
  }

  private fetchWindow(feed: FeedId, ctx: Context): Promise<FeedWindow> {
    const url = FEED_URLS[feed];
    return withRetry(
      async ({ signal, remainingMs }) => {
        const response = await fetchUpstream(url, {
          service: 'CISA advisories feed',
          timeoutMs: Math.max(1, Math.min(this.options.timeoutMs, remainingMs)),
          signal,
        });
        const body = await readUpstreamText(response, {
          maxBytes: FEED_MAX_BYTES,
          service: 'CISA advisories feed',
          url,
        });
        assertNotHtml(body, response.headers.get('content-type'), 'xml', url);
        if (!endsWithClosingRss(body)) {
          throw serviceUnavailable(
            `The CISA ${feed} feed body was truncated or is not a complete RSS document.`,
            {
              reason: 'feed_unavailable',
              retryable: true,
            },
          );
        }

        const parsed = await xmlParser.parse<unknown>(body, ctx);
        const rss = isRecord(parsed) && isRecord(parsed.rss) ? parsed.rss : undefined;
        const channel = rss && isRecord(rss.channel) ? rss.channel : undefined;
        if (!channel) {
          throw serviceUnavailable(`The CISA ${feed} feed body carried no RSS channel.`, {
            reason: 'feed_unavailable',
            retryable: true,
          });
        }

        const rawItems = Array.isArray(channel.item)
          ? channel.item
          : channel.item
            ? [channel.item]
            : [];
        const items = rawItems.map(toFeedItem).filter((item): item is FeedItem => item !== null);
        const dates = items
          .map((item) => item.pubDate)
          .filter(Boolean)
          .sort();

        return {
          fetchedAt: new Date().toISOString(),
          stale: false,
          feed,
          feedUrl: url,
          feedTitle: text(channel.title).trim(),
          items,
          oldest: dates[0] ?? null,
          newest: dates.at(-1) ?? null,
        };
      },
      {
        operation: 'CisaFeedsService.fetchWindow',
        baseDelayMs: 1000,
        deadlineMs: 45_000,
        context: ctx,
        signal: ctx.signal,
      },
    );
  }
}

// --- Init/accessor pattern ---

let _service: CisaFeedsService | undefined;

/** Construct the feeds service. Call once from `createApp`'s `setup()`. */
export function initCisaFeeds(options: CisaFeedsOptions): CisaFeedsService {
  _service = new CisaFeedsService(options);
  return _service;
}

/** Access the initialized feeds service. */
export function getCisaFeeds(): CisaFeedsService {
  if (!_service) {
    throw new Error('CisaFeedsService not initialized — call initCisaFeeds() in setup().');
  }
  return _service;
}

/** Reset the singleton — test-only. */
export function resetCisaFeeds(): void {
  _service = undefined;
}
