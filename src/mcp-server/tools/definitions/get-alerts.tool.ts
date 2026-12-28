/**
 * @fileoverview `cisa_get_alerts` — the current rolling window of one CISA
 * publication feed, with GUID continuation and single-item GUID lookup within
 * the available window.
 * @module mcp-server/tools/definitions/get-alerts.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import { decodeCursorJson } from '@/mcp-server/decode-cursor-json.js';
import { applyReadLimit, READ_INPUT_HARD_CEILING } from '@/mcp-server/read-limits.js';
import { CalendarDateInputSchema } from '@/mcp-server/schemas/kev-record.js';
import { renderNotice } from '@/mcp-server/schemas/render-enrichment.js';
import { renderUrl } from '@/mcp-server/schemas/render-url.js';
import { CVE_ID_REGEX } from '@/reference/vulnerability-identifiers.js';
import { FEED_IDS, FEED_METADATA, getCisaFeeds } from '@/services/cisa-feeds/cisa-feeds-service.js';
import type { FeedItem } from '@/services/cisa-feeds/types.js';
import { ADVISORY_ID_PATTERN } from '@/services/csaf-mirror/normalize.js';

const STALE_WINDOW_NOTICE =
  'The feed refresh failed; this cached window may omit newer publications. Retry in a few minutes, or use cisa_search_ics_advisories for ICS advisory history.';

function buildWindowCaveat(windowSize: number): string {
  return `This feed is a rolling window of the ${windowSize} most recent items. Cursors continue only within the available current or cached window; upstream has no pagination, history, or server-side date filter. Anything older than the oldest window item is unreachable from this feed. For ICS advisory history use cisa_search_ics_advisories.`;
}

const FeedCursorSchema = z.object({
  feed: z.enum(FEED_IDS),
  guid: z.string().min(1),
});

const ISO_DATE_PREFIX_RE = /^\d{4}-\d{2}-\d{2}/;

export const getAlertsTool = tool('cisa_get_alerts', {
  title: 'cisa_get_alerts',
  description:
    'List recent CISA publications from the combined advisories, alerts, ICS advisories, cybersecurity advisories, malware analysis reports, or ICS medical advisories feed, or read one item in full by guid. Both detail modes list the CVEs cited in each title and full feed description, even when the summary is capped. Citations do not establish applicability or KEV membership. Under detail "full" (or when guid is set), items without an advisoryId return Markdown converted from the upstream HTML. Each feed is a fixed rolling window (10 items for cybersecurity_advisories and analysis_reports; 30 for the others) with no upstream pagination, history, or date-range query. See window.oldest and window.newest for the dates the window covers. For ICS advisory history beyond the window, use cisa_search_ics_advisories.',
  annotations: { readOnlyHint: true, idempotentHint: true },

  input: z.object({
    feed: z
      .enum(FEED_IDS)
      .default('advisories')
      .describe(
        'Publication feed to read. Choose advisories for combined advisories (30 items), alerts for CISA alerts (30), ics for ICS advisories (30), cybersecurity_advisories for joint cybersecurity advisories (10), analysis_reports for malware analysis reports (10), or ics_medical for ICS medical advisories (30). See window.oldest and window.newest for coverage dates.',
      ),
    detail: z
      .enum(['summary', 'full'])
      .default('summary')
      .describe(
        'Use summary for plain stripped descriptions capped at 1,200 characters, or full for complete Markdown descriptions where no advisory ID is available. A capped item with an advisory ID can be read with cisa_get_advisory. Ignored when guid is set, which always returns full detail.',
      ),
    guid: z
      .string()
      .trim()
      .min(1)
      .optional()
      .describe(
        'Return one item from the fetched window by its upstream guid (e.g. /node/25648) with full detail. Ignores limit; cannot be combined with cursor or since.',
      ),
    limit: z
      .number()
      .int()
      .min(1)
      .max(READ_INPUT_HARD_CEILING)
      .default(10)
      .describe(
        'Return up to 10 items by default. Request up to 30 for a 30-item feed (or 10 for a 10-item feed) or follow the cursor. Values above 30 use 30 when input clamping is enabled. Ignored when guid is set.',
      ),
    cursor: z
      .string()
      .optional()
      .describe(
        'Opaque continuation cursor from this feed. Resumes after the last returned GUID within the available window; omit to restart. Cannot be combined with guid.',
      ),
    since: CalendarDateInputSchema.optional().describe(
      'Keep only items published on or after this date, YYYY-MM-DD. Filters within the fetched window; it cannot reach back beyond it. Cannot be combined with guid.',
    ),
  }),

  output: z.object({
    detail: z
      .enum(['summary', 'full'])
      .describe(
        'Effective description detail returned. Setting guid always produces full detail even when detail was omitted or summary.',
      ),
    hasMore: z
      .boolean()
      .describe('Whether more matching items remain after this page within the available window.'),
    cursor: z
      .string()
      .optional()
      .describe(
        'Continuation cursor for this feed; absent on the last page, under guid lookup, or when the anchor is unavailable.',
      ),
    stale: z
      .boolean()
      .describe('True when refresh failed and this response uses the last cached window.'),
    fetchedAt: z.string().describe('UTC timestamp when this window was successfully fetched.'),
    feed: z.enum(FEED_IDS).describe('The feed that was read.'),
    feedUrl: z.string().describe('The absolute feed URL this window came from.'),
    feedTitle: z.string().describe('The channel title the feed declares.'),
    items: z
      .array(
        z
          .object({
            title: z
              .string()
              .describe('Item title, trimmed — upstream carries trailing whitespace.'),
            link: z.string().describe('Absolute URL of the canonical page for the item.'),
            cves: z
              .array(z.string().regex(CVE_ID_REGEX).describe('One cited CVE ID.'))
              .describe(
                'Distinct CVE IDs cited in the title and full plain-text description, in first-appearance order in both detail modes. Citations alone establish neither applicability nor KEV membership.',
              ),
            pubDate: z
              .string()
              .describe(
                'Publication timestamp normalized to UTC ISO 8601 when parseable. Upstream publishes RFC 822 dates with two- or four-digit years and numeric or named US time zones.',
              ),
            summary: z
              .string()
              .describe(
                'Plain stripped description capped at 1,200 characters in summary mode or for items with an advisoryId; full Markdown converted from the upstream HTML in full detail for items without an advisoryId.',
              ),
            summaryTruncated: z.boolean().describe('True when the summary was capped.'),
            guid: z
              .string()
              .describe(
                'The upstream guid — a node path such as /node/25513, not a URL and not a permalink.',
              ),
            advisoryId: z
              .string()
              .regex(ADVISORY_ID_PATTERN)
              .optional()
              .describe('Present for ICS advisory items; chains straight into cisa_get_advisory.'),
            guidance: z
              .string()
              .optional()
              .describe(
                'Advisory lookup to use when the description remains capped in full detail.',
              ),
          })
          .describe('One feed item.'),
      )
      .describe(
        'Items from the fetched window, newest first as published; stale identifies cached fallback.',
      ),
    window: z
      .object({
        itemCount: z
          .number()
          .int()
          .describe('Items returned after guid, limit, and since were applied.'),
        oldest: z
          .string()
          .nullable()
          .describe('Publication date of the oldest item in the fetched window; null when empty.'),
        newest: z
          .string()
          .nullable()
          .describe('Publication date of the newest item in the fetched window; null when empty.'),
        upstreamWindowSize: z
          .number()
          .int()
          .describe('Items the upstream feed serves — a fixed ceiling, not a server choice.'),
      })
      .describe('What the fetched window covers.'),
  }),

  enrichment: {
    windowCaveat: z.string().describe('Limits of continuation within the upstream rolling window.'),
    effectiveQuery: z
      .string()
      .optional()
      .describe('The since filter as applied, and how many window items it excluded.'),
    truncated: z.boolean().optional().describe('True when the limit capped the returned items.'),
    shown: z.number().int().optional().describe('Items returned.'),
    cap: z.number().int().optional().describe('The limit that was applied.'),
    notice: z
      .string()
      .optional()
      .describe(
        'Safe retry guidance on refresh failure, guid miss guidance, since-before-oldest coverage notice, or guidance when since excluded every item.',
      ),
  },

  enrichmentTrailer: {
    notice: { render: renderNotice },
    windowCaveat: { label: 'Window' },
  },

  errors: [
    {
      reason: 'conflicting_filters',
      code: JsonRpcErrorCode.ValidationError,
      when: 'guid is combined with a non-empty cursor or since filter.',
      retryable: false,
      recovery:
        'Send guid without cursor or since to fetch one item, or omit guid to page or filter the window.',
    },
    {
      reason: 'read_limit_exceeded',
      code: JsonRpcErrorCode.ValidationError,
      when: 'limit exceeds the per-call cap and input clamping is disabled.',
      retryable: false,
      thrownBy: 'service',
      recovery:
        'Send limit at most 30; this feed cannot expose history beyond its available window.',
    },
    {
      reason: 'invalid_cursor',
      code: JsonRpcErrorCode.InvalidParams,
      when: 'The cursor is malformed or belongs to a different feed.',
      retryable: false,
      recovery:
        'Omit cursor to restart, or pass the cursor from the previous response with the same feed.',
    },
    {
      reason: 'feed_unavailable',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'The feed fetch failed, was truncated, or returned a body that carried no RSS channel.',
      retryable: true,
      recovery:
        'The CISA feed is unreachable; retry in a few minutes, or use cisa_search_ics_advisories for ICS advisory history, which serves from a local index.',
      thrownBy: 'service',
    },
  ],

  async handler(input, ctx) {
    if (input.guid !== undefined && (Boolean(input.cursor) || input.since !== undefined)) {
      throw ctx.fail(
        'conflicting_filters',
        'guid cannot be combined with cursor or since. Send guid alone to fetch one item, or omit guid to page or filter the window.',
      );
    }

    const effectiveDetail = input.guid !== undefined ? 'full' : input.detail;
    const windowSize = FEED_METADATA[input.feed].windowItems;

    const projectItem = ({ fullDescription, ...item }: FeedItem) => {
      item.cves = [...item.cves];
      if (effectiveDetail !== 'full') return item;
      if (fullDescription !== undefined)
        return { ...item, summary: fullDescription, summaryTruncated: false };
      if (item.advisoryId && item.summaryTruncated)
        return {
          ...item,
          guidance: `Call cisa_get_advisory with advisoryId ${item.advisoryId}.`,
        };
      return item;
    };

    if (input.guid !== undefined) {
      const window = await getCisaFeeds().window(input.feed, ctx);
      const matched = window.items.find((item) => item.guid === input.guid);
      const items = matched ? [projectItem(matched)] : [];

      ctx.log.info('Read a CISA feed item by guid', {
        feed: input.feed,
        guid: input.guid,
        found: items.length > 0,
      });

      ctx.enrich({ windowCaveat: buildWindowCaveat(windowSize) });

      const notices: string[] = [];
      if (window.stale) {
        notices.push(STALE_WINDOW_NOTICE);
      }
      if (items.length === 0) {
        const coverage =
          window.oldest && window.newest
            ? `covering ${window.oldest} to ${window.newest}`
            : 'currently empty';
        notices.push(
          `No item with guid ${input.guid} is in the ${window.stale ? 'cached' : 'current'} ${windowSize}-item ${input.feed} window (${coverage}).${
            window.stale
              ? ' Refresh failed, so this does not establish current publication absence; retry in a few minutes.'
              : ''
          } Omit guid to list the items currently in this window.`,
        );
      }
      if (notices.length > 0) ctx.enrich.notice(notices.join(' '));

      return {
        detail: effectiveDetail,
        hasMore: false,
        stale: window.stale,
        fetchedAt: window.fetchedAt,
        feed: window.feed,
        feedUrl: window.feedUrl,
        feedTitle: window.feedTitle,
        items,
        window: {
          itemCount: items.length,
          oldest: window.oldest,
          newest: window.newest,
          upstreamWindowSize: windowSize,
        },
      };
    }

    const limit = applyReadLimit('cisa_get_alerts', input.limit, ctx);
    let anchorGuid: string | undefined;
    if (input.cursor) {
      const decoded = FeedCursorSchema.safeParse(decodeCursorJson(input.cursor));
      if (!decoded.success || decoded.data.feed !== input.feed)
        throw ctx.fail('invalid_cursor', 'The continuation cursor is invalid for this feed.');
      anchorGuid = decoded.data.guid;
    }
    const window = await getCisaFeeds().window(input.feed, ctx);
    const anchorIndex =
      anchorGuid === undefined ? -1 : window.items.findIndex((item) => item.guid === anchorGuid);
    const anchorUnavailable = anchorGuid !== undefined && anchorIndex === -1;
    const remaining = anchorUnavailable ? [] : window.items.slice(anchorIndex + 1);
    const filtered = input.since
      ? remaining.filter((item) => item.pubDate.slice(0, 10) >= (input.since as string))
      : remaining;
    const items = filtered.slice(0, limit).map(projectItem);
    const hasMore = items.length < filtered.length;
    const last = items.at(-1);

    ctx.log.info('Read a CISA feed window', {
      feed: input.feed,
      fetched: window.items.length,
      returned: items.length,
    });

    ctx.enrich({ windowCaveat: buildWindowCaveat(windowSize) });

    if (input.since) {
      ctx.enrich.echo(
        `since=${input.since} (excluded ${remaining.length - filtered.length} of ${remaining.length} window items${anchorGuid === undefined ? '' : ' after the resume point'})`,
      );
    }
    const notices: string[] = [];
    if (hasMore) {
      notices.push(
        `Results capped at ${limit}; showing ${items.length}. Follow the cursor for more items within this window.`,
      );
      ctx.enrich.truncated({ shown: items.length, cap: limit, guidance: notices.join(' ') });
    }
    if (anchorUnavailable)
      notices.push(
        `The continuation anchor is unavailable in this ${window.stale ? 'cached' : 'current'} window.${window.oldest ? ` The window's oldest item is ${window.oldest}.` : ' The window is empty.'} Restart without a cursor to read the available window.`,
      );
    if (window.stale) notices.push(STALE_WINDOW_NOTICE);
    if (input.since && filtered.length === 0 && !anchorUnavailable) {
      notices.push(
        `No item in the ${window.stale ? 'cached' : 'current'} ${windowSize}-item window${anchorGuid === undefined ? '' : ' after the continuation anchor'} is on or after ${input.since}.${window.stale ? ' Refresh failed, so this does not establish current publication absence; retry in a few minutes.' : ''} The window's oldest item is ${
          window.oldest ?? 'unknown'
        }; anything earlier is not in this feed.`,
      );
    } else if (
      input.since &&
      !anchorUnavailable &&
      window.oldest !== null &&
      ISO_DATE_PREFIX_RE.test(window.oldest) &&
      input.since < window.oldest.slice(0, 10)
    ) {
      notices.push(
        `since=${input.since} precedes this ${window.stale ? 'cached' : 'current'} ${windowSize}-item window's oldest item (${window.oldest}); results start at ${window.oldest} because this feed holds no earlier history.`,
      );
    }
    if (notices.length > 0) ctx.enrich.notice(notices.join(' '));

    return {
      detail: effectiveDetail,
      hasMore,
      ...(hasMore && last
        ? {
            cursor: Buffer.from(JSON.stringify({ feed: input.feed, guid: last.guid })).toString(
              'base64url',
            ),
          }
        : {}),
      stale: window.stale,
      fetchedAt: window.fetchedAt,
      feed: window.feed,
      feedUrl: window.feedUrl,
      feedTitle: window.feedTitle,
      items,
      window: {
        itemCount: items.length,
        oldest: window.oldest,
        newest: window.newest,
        upstreamWindowSize: windowSize,
      },
    };
  },

  format: (result) => {
    const lines: string[] = [
      `# ${escapeMarkdownInline(result.feedTitle || result.feed)}`,
      `**Feed:** ${result.feed} · **Detail:** ${result.detail} · **Source:** ${renderUrl(result.feedUrl)}`,
      `**Fetched:** ${result.fetchedAt} · **Stale:** ${result.stale ? 'yes — refresh failed; newer publications may be missing. Retry in a few minutes.' : 'no'}`,
      `**More available:** ${result.hasMore ? 'yes' : 'no'}`,
      ...(result.cursor ? [`**Next cursor:** \`${result.cursor}\``] : []),
      `**Window:** ${result.window.itemCount} item(s) shown, covering ${escapeMarkdownInline(
        result.window.oldest ?? 'unknown',
      )} → ${escapeMarkdownInline(result.window.newest ?? 'unknown')} out of an upstream window of ${result.window.upstreamWindowSize}.`,
      '',
    ];
    for (const item of result.items) {
      lines.push(`### ${escapeMarkdownInline(item.title)}`);
      lines.push(
        `**Published:** ${escapeMarkdownInline(item.pubDate)} · **Link:** ${renderUrl(item.link)}`,
      );
      lines.push(`**guid (upstream node path):** ${escapeMarkdownInline(item.guid)}`);
      if (item.advisoryId) lines.push(`**Advisory ID:** ${item.advisoryId}`);
      lines.push(`**CVEs:** ${item.cves.join(', ') || 'none cited'}`);
      const isMarkdownSummary = result.detail === 'full' && !item.advisoryId;
      if (isMarkdownSummary) {
        if (item.summary !== '') {
          lines.push('');
          lines.push(item.summary);
          lines.push('');
        }
      } else {
        lines.push(escapeMarkdownInline(item.summary));
      }
      lines.push(`**Summary truncated:** ${item.summaryTruncated ? 'yes' : 'no'}`);
      if (item.guidance) lines.push(`**Guidance:** ${item.guidance}`);
      lines.push('');
    }
    return [{ type: 'text', text: lines.join('\n') }];
  },
});
