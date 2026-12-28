/**
 * @fileoverview Tests for `cisa_get_alerts` — feed_unavailable, the since
 * filter excluding the whole window, truncation, the advisoryId chain, and
 * the two-digit-year pubDate / trailing-whitespace title passthrough from the
 * feed normalizer.
 * @module tests/mcp-server/tools/definitions/get-alerts.tool.test
 */

import {
  createFetchMock,
  createMockContext,
  getEnrichment,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetServerConfig } from '@/config/server-config.js';
import { getAlertsTool } from '@/mcp-server/tools/definitions/get-alerts.tool.js';
import {
  FEED_URLS,
  getCisaFeeds,
  initCisaFeeds,
  resetCisaFeeds,
} from '@/services/cisa-feeds/cisa-feeds-service.js';
import {
  buildAdvisoriesFeed,
  buildAnalysisReportsFeed,
  buildCybersecurityAdvisoriesFeed,
  buildEmptyChannelFeed,
  buildIcsAdvisoriesFeedWithOversizedItem,
  buildIcsMedicalFeed,
  buildRollingFeed,
} from '../../../fixtures/rss-feeds.js';
import { strictClientValidator } from '../../../helpers/emitted-schema.js';
import { firstText } from '../../../helpers/format-text.js';
import { markdownHtml } from '../../../helpers/markdown-html.js';

function allText(content: Array<{ type: string; text?: string }> | undefined): string {
  return (content ?? [])
    .filter(
      (block): block is { type: 'text'; text: string } =>
        block.type === 'text' && typeof block.text === 'string',
    )
    .map((block) => block.text)
    .join('\n\n');
}

describe('cisa_get_alerts', () => {
  it('describes feed contents and points to the actual coverage dates', () => {
    expect(getAlertsTool.description).toContain('window.oldest and window.newest');
    expect(getAlertsTool.input.shape.feed.description).toContain('combined advisories');
    expect(getAlertsTool.input.shape.feed.description).not.toMatch(/days|weeks|months/);
  });

  it.each([1200, 1201])('renders literal fields for a %i-character summary', async (length) => {
    const summary = '*probe*'.padEnd(length, 'x');
    const escapedSummary = '\\*probe\\*'.padEnd(length + 2, 'x');
    const title = '*item* #';
    const link = 'https://example.org/?v=1*ref*2';
    const guid = '/node/*guid*';
    const body = `<rss><channel><title>*feed*</title><item><title>${title}</title><link>${link}</link><guid>${guid}</guid><description>${summary}</description></item></channel></rss>`;
    const http = createFetchMock([{ match: FEED_URLS.alerts, respond: new Response(body) }]);
    http.install();
    try {
      const result = await runToolContract(getAlertsTool, { feed: 'alerts', detail: 'full' });
      expect(result.structuredContent).toMatchObject({
        detail: 'full',
        feedTitle: '*feed*',
        items: [{ title, guid, link, summary: escapedSummary, summaryTruncated: false }],
      });
      const text = firstText(result.content);
      expect(text).toContain(escapedSummary);
      const html = markdownHtml(text);
      for (const literal of ['*feed*', title, guid, summary, `href="${link}">${link}</a>`]) {
        expect(html).toContain(literal);
      }
      expect(result.structuredContent).toHaveProperty('items.0.cves', []);
      expect(html).toContain('<strong>CVEs:</strong> none cited');

      // Summary mode keeps raw plain text in structuredContent and escapes only in content[].
      const summaryRes = await runToolContract(getAlertsTool, {
        feed: 'alerts',
        detail: 'summary',
      });
      const expectedPlain = length > 1200 ? `${summary.slice(0, 1199)}…` : summary;
      expect(summaryRes.structuredContent).toMatchObject({
        detail: 'summary',
        items: [{ summary: expectedPlain, summaryTruncated: length > 1200 }],
      });
      expect(markdownHtml(firstText(summaryRes.content))).toContain(expectedPlain);
    } finally {
      http.restore();
    }
  });

  it('switches detail across cursor pages and shares a stale cached window', async () => {
    initCisaFeeds({ cacheTtlSeconds: 900, timeoutMs: 5000 });
    const now = vi.spyOn(Date, 'now').mockReturnValue(0);
    const fullText = `${'x'.repeat(1200)} & omitted suffix`;
    const escapedSuffix = ' with \\*literal asterisks\\* and \\<b>plain text\\</b> CVE-2026-9999';
    const fullMarkdown = fullText + escapedSuffix;
    const feed = buildAdvisoriesFeed().replace(
      'An alert with no advisory link.',
      `${'x'.repeat(1200)} &amp;amp; omitted suffix with *literal asterisks* and &amp;lt;b&amp;gt;plain text&amp;lt;/b&amp;gt; CVE-2026-9999`,
    );
    let fail = false;
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: () => (fail ? new Response('', { status: 400 }) : new Response(feed)),
      },
    ]);
    http.install();
    try {
      const first = await runToolContract(getAlertsTool, { limit: 1 });
      expect(first.structuredContent).toMatchObject({
        detail: 'summary',
        truncated: true,
        items: [{ guid: '/node/25513', summary: 'Acme published a fix.', summaryTruncated: false }],
        window: { oldest: '2026-09-17T09:00:00.000Z', newest: '2026-09-18T12:00:00.000Z' },
      });
      const { cursor, fetchedAt } = first.structuredContent as {
        cursor: string;
        fetchedAt: string;
      };
      const full = await runToolContract(getAlertsTool, {
        cursor,
        since: '2026-09-17',
        detail: 'full',
      });
      expect(full.structuredContent).toMatchObject({
        detail: 'full',
        hasMore: false,
        fetchedAt,
        items: [{ guid: '/node/25500', summary: fullMarkdown, summaryTruncated: false }],
      });
      expect(firstText(full.content)).toContain(fullMarkdown);
      expect(firstText(full.content)).toContain('Summary truncated:** no');
      const fullHtml = markdownHtml(firstText(full.content));
      expect(fullHtml).toContain('*literal asterisks*');
      expect(fullHtml).toContain('&lt;b&gt;plain text&lt;/b&gt;');
      expect(fullHtml).not.toContain('<b>plain text</b>');
      const summary = await runToolContract(getAlertsTool, { cursor, detail: 'summary' });
      expect(summary).toEqual(await runToolContract(getAlertsTool, { cursor }));
      expect(summary.structuredContent).toMatchObject({
        detail: 'summary',
        items: [{ guid: '/node/25500', summary: `${'x'.repeat(1199)}…`, summaryTruncated: true }],
      });
      const firstFull = await runToolContract(getAlertsTool, { limit: 1, detail: 'full' });
      expect(firstFull.structuredContent).toMatchObject({
        detail: 'full',
        items: (first.structuredContent as { items: unknown[] }).items,
      });
      const lastCursor = Buffer.from(
        JSON.stringify({ feed: 'advisories', guid: '/node/25500' }),
      ).toString('base64url');
      const pastEnd = await runToolContract(getAlertsTool, { cursor: lastCursor, detail: 'full' });
      expect(pastEnd.structuredContent).toMatchObject({ items: [], hasMore: false });
      expect(firstText(pastEnd.content)).not.toContain(fullText);
      const empty = await runToolContract(getAlertsTool, {
        cursor,
        since: '2026-09-18',
        detail: 'full',
      });
      expect(empty.structuredContent).toMatchObject({ items: [], hasMore: false });
      expect(firstText(empty.content)).not.toContain(fullText);
      expect(http.calls).toHaveLength(1);

      fail = true;
      now.mockReturnValue(900_000);
      const stale = await runToolContract(getAlertsTool, { cursor, detail: 'full' });
      expect(stale.structuredContent).toMatchObject({
        detail: 'full',
        stale: true,
        fetchedAt,
        items: [{ guid: '/node/25500', summary: fullMarkdown, summaryTruncated: false }],
      });
      expect(firstText(stale.content)).toContain(fullMarkdown);
      for (const response of [summary, full, stale]) {
        expect(response.structuredContent).toHaveProperty('items.0.cves', ['CVE-2026-9999']);
        expect(firstText(response.content)).toContain('**CVEs:** CVE-2026-9999');
      }
      expect(http.calls).toHaveLength(2);
    } finally {
      http.restore();
    }
  });

  it('keeps linked descriptions capped and adds the advisory handoff only in full detail', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.ics,
        respond: new Response(
          buildIcsAdvisoriesFeedWithOversizedItem()
            .replace('Big ICS Advisory', 'Big ICS Advisory CVE-2026-3333')
            .replace('&lt;/p&gt;', ' cve-2026-1111&lt;/p&gt;'),
        ),
      },
    ]);
    http.install();
    try {
      const first = await getAlertsTool.handler(
        getAlertsTool.input.parse({ feed: 'ics' }),
        createMockContext({ errors: getAlertsTool.errors }),
      );
      expect(first.items[0]?.cves).toEqual(['CVE-2026-3333', 'CVE-2026-1111']);
      first.items[0]!.cves.pop();
      const summary = await runToolContract(getAlertsTool, { feed: 'ics' });
      const full = await runToolContract(getAlertsTool, { feed: 'ics', detail: 'full' });
      const guidance = 'Call cisa_get_advisory with advisoryId ICSA-26-260-08.';
      expect(full.structuredContent).toMatchObject({
        items: [{ summary: `${'x'.repeat(1199)}…`, summaryTruncated: true, guidance }],
      });
      expect(firstText(full.content)).toContain(guidance);
      expect(summary.structuredContent).not.toHaveProperty('items.0.guidance');
      expect(firstText(summary.content)).not.toContain(guidance);
      for (const response of [summary, full]) {
        expect(response.structuredContent).toHaveProperty('items.0.cves', [
          'CVE-2026-3333',
          'CVE-2026-1111',
        ]);
        expect(firstText(response.content)).toContain('**CVEs:** CVE-2026-3333, CVE-2026-1111');
      }
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('rejects unsupported detail values before fetching', async () => {
    const http = createFetchMock([]);
    http.install();
    try {
      const result = await runToolContract(getAlertsTool, { detail: 'raw' as never });
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_arguments' } },
      });
      expect(firstText(result.content)).toContain('detail');
      expect(http.calls).toHaveLength(0);
    } finally {
      http.restore();
    }
  });

  it('returns the established default shape for an oversized alert and a short item', async () => {
    const feed = buildAdvisoriesFeed().replace(
      'An alert with no advisory link.',
      `${'x'.repeat(1200)} &amp;amp; omitted suffix`,
    );
    const http = createFetchMock([{ match: FEED_URLS.advisories, respond: new Response(feed) }]);
    http.install();
    try {
      const result = await runToolContract(getAlertsTool, {});
      expect(result.structuredContent).toHaveProperty('items', [
        {
          title: 'Acme Widget Advisory',
          cves: [],
          link: 'https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-07',
          pubDate: '2026-09-18T12:00:00.000Z',
          summary: 'Acme published a fix.',
          summaryTruncated: false,
          guid: '/node/25513',
          advisoryId: 'ICSA-26-260-07',
        },
        {
          title: 'Widget Corp Alert',
          cves: [],
          link: 'https://www.cisa.gov/news-events/alerts/aa26-260a',
          pubDate: '2026-09-17T09:00:00.000Z',
          summary: `${'x'.repeat(1199)}…`,
          summaryTruncated: true,
          guid: '/node/25500',
        },
      ]);
      expect(firstText(result.content)).toContain(`${'x'.repeat(1199)}…`);
      expect(firstText(result.content)).not.toContain('omitted suffix');
    } finally {
      http.restore();
    }
  });

  const rollingGuids = Array.from({ length: 30 }, (_, index) => `/node/${30 - index}`);

  it.each(['summary', 'full'] as const)(
    'reads a stable window in three default %s pages',
    async (detail) => {
      const http = createFetchMock([
        { match: FEED_URLS.alerts, respond: () => new Response(buildRollingFeed()) },
      ]);
      http.install();
      try {
        const query = { feed: 'alerts', detail } as const;
        const all = await runToolContract(getAlertsTool, { ...query, limit: 30 });
        const expected = getAlertsTool.output.parse(all.structuredContent);
        expect(expected.items.map((item) => item.guid)).toEqual(rollingGuids);
        let cursor: string | undefined;
        for (const start of [0, 10, 20]) {
          const result = await runToolContract(getAlertsTool, { ...query, cursor });
          const page = getAlertsTool.output.parse(result.structuredContent);
          expect(page.items).toEqual(expected.items.slice(start, start + 10));
          expect(page.hasMore).toBe(start < 20);
          const text = firstText(result.content);
          expect(text).toContain('10 item(s) shown');
          if (start < 20) {
            expect(result.structuredContent).toMatchObject({ truncated: true, shown: 10, cap: 10 });
            expect(page.cursor).toBeTruthy();
            expect(text).toContain(`Next cursor:** \`${page.cursor}\``);
          } else {
            expect(page.cursor).toBeUndefined();
            expect(text).not.toContain('Next cursor');
          }
          cursor = page.cursor;
        }
        expect(http.calls).toHaveLength(1);
      } finally {
        http.restore();
      }
    },
  );

  it('walks every page of a warm window once and preserves a clamped 30-item read', async () => {
    const http = createFetchMock([
      { match: FEED_URLS.advisories, respond: () => new Response(buildRollingFeed()) },
    ]);
    http.install();
    try {
      const full = await runToolContract(getAlertsTool, { limit: 31 });
      expect(await runToolContract(getAlertsTool, { cursor: '', limit: 31 })).toEqual(full);
      expect(full.structuredContent).toMatchObject({ hasMore: false, window: { itemCount: 30 } });
      expect(full.structuredContent).not.toHaveProperty('notice');
      const { fetchedAt } = getAlertsTool.output.parse(full.structuredContent);
      const ids: string[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < 15; page++) {
        const result = await runToolContract(getAlertsTool, { limit: 2, cursor });
        const structured = getAlertsTool.output.parse(result.structuredContent);
        ids.push(...structured.items.map((item) => item.guid));
        expect(structured.hasMore).toBe(page < 14);
        expect(structured.fetchedAt).toBe(fetchedAt);
        if (structured.cursor) expect(JSON.stringify(result.content)).toContain(structured.cursor);
        cursor = structured.cursor;
      }
      expect(ids).toEqual(rollingGuids);
      expect(cursor).toBeUndefined();
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('resumes after a stable anchor when upstream prepends and applies since afterward', async () => {
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    let ids = [30, 29, 28, 27];
    const http = createFetchMock([
      { match: FEED_URLS.advisories, respond: () => new Response(buildRollingFeed(ids)) },
    ]);
    http.install();
    try {
      const first = await runToolContract(getAlertsTool, { limit: 2 });
      const { cursor } = first.structuredContent as { cursor: string };
      ids = [31, 30, 29, 28, 27];
      const next = await runToolContract(getAlertsTool, { cursor, limit: 2, since: '2026-09-28' });
      expect(next.structuredContent).toMatchObject({
        items: [{ guid: '/node/28' }],
        hasMore: false,
      });
      expect(JSON.stringify(next.content)).toContain('/node/28');
      expect(JSON.stringify(next.content)).not.toContain('Alert 29');
    } finally {
      http.restore();
    }
  });

  it.each([
    ['removed', [30, 28]],
    ['fabricated', [30, 29, 28]],
    ['empty', []],
  ] as const)('discloses an unavailable %s anchor without inferring why', async (kind, ids) => {
    const cursor = Buffer.from(
      JSON.stringify({
        feed: 'advisories',
        guid: kind === 'fabricated' ? '/node/999' : '/node/29',
      }),
    ).toString('base64url');
    const http = createFetchMock([
      { match: FEED_URLS.advisories, respond: () => new Response(buildRollingFeed([...ids])) },
    ]);
    http.install();
    try {
      const result = await runToolContract(getAlertsTool, { cursor });
      expect(result.structuredContent).toMatchObject({ items: [], hasMore: false });
      expect(result.structuredContent).not.toHaveProperty('cursor');
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ]) {
        expect(surface).toContain('anchor is unavailable');
        expect(surface).toContain('Restart without a cursor');
        expect(surface).not.toContain('evicted');
        expect(surface).not.toContain('rolled past');
      }
    } finally {
      http.restore();
    }
  });

  it.each([
    ' ',
    'not-json',
    `${Buffer.from(JSON.stringify({ feed: 'alerts', guid: '/node/1' })).toString('base64url')}!`,
    Buffer.from(JSON.stringify({ feed: 'ics', guid: '/node/1' })).toString('base64url'),
  ])('rejects invalid or mismatched cursors before fetching: %s', async (cursor) => {
    const fetch = vi.spyOn(globalThis, 'fetch');
    const result = await runToolContract(getAlertsTool, { feed: 'alerts', cursor });
    expect(result.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor', retryable: false } },
    });
    for (const surface of [
      JSON.stringify(result.structuredContent),
      JSON.stringify(result.content),
    ])
      expect(surface).toContain('same feed');
    expect(fetch).not.toHaveBeenCalled();
  });

  it('keeps stale freshness and anchor guidance together, then can continue in the cached window', async () => {
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    let fail = false;
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: () =>
          fail ? new Response('', { status: 400 }) : new Response(buildRollingFeed()),
      },
    ]);
    http.install();
    try {
      const first = await runToolContract(getAlertsTool, { limit: 2 });
      const initial = first.structuredContent as { cursor: string; fetchedAt: string };
      fail = true;
      const continued = await runToolContract(getAlertsTool, { limit: 2, cursor: initial.cursor });
      expect(continued.structuredContent).toMatchObject({
        stale: true,
        fetchedAt: initial.fetchedAt,
        items: [{ guid: '/node/28' }, { guid: '/node/27' }],
        hasMore: true,
      });
      const cursor = Buffer.from(
        JSON.stringify({ feed: 'advisories', guid: '/node/missing' }),
      ).toString('base64url');
      const unavailable = await runToolContract(getAlertsTool, { cursor });
      for (const surface of [
        JSON.stringify(unavailable.structuredContent),
        JSON.stringify(unavailable.content),
      ]) {
        expect(surface).toContain('anchor is unavailable in this cached window');
        expect(surface).toContain('Retry in a few minutes');
        expect(surface).toContain('may omit newer publications');
        expect(surface).toContain('2026-09-01');
      }
    } finally {
      http.restore();
    }
  });

  it('rejects an oversized limit in strict mode before fetching, with recovery on both surfaces', async () => {
    vi.stubEnv('CISA_CLAMP_OVERSIZED_INPUTS', 'false');
    resetServerConfig();
    const fetch = vi.spyOn(globalThis, 'fetch');
    try {
      const result = await runToolContract(getAlertsTool, { limit: 31 });
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'read_limit_exceeded', retryable: false } },
      });
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ])
        expect(surface).toContain('30');
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
      resetServerConfig();
    }
  });
  it('returns all items from a short window in normalized GUID order', async () => {
    const http = createFetchMock([
      { match: FEED_URLS.advisories, respond: () => new Response(buildAdvisoriesFeed()) },
    ]);
    http.install();
    try {
      const result = await getAlertsTool.handler(
        getAlertsTool.input.parse({}),
        createMockContext({ errors: getAlertsTool.errors }),
      );
      expect(result.items.map((item) => item.guid)).toEqual(['/node/25513', '/node/25500']);
      expect(result.window.itemCount).toBe(2);
    } finally {
      http.restore();
    }
  });

  it('continues after the GUID anchor on both surfaces', async () => {
    const http = createFetchMock([
      { match: FEED_URLS.advisories, respond: () => new Response(buildAdvisoriesFeed()) },
    ]);
    http.install();
    try {
      const first = await runToolContract(getAlertsTool, { limit: 1 });
      const page = first.structuredContent as { hasMore: boolean; cursor: string };
      expect(page.hasMore).toBe(true);
      expect(page.cursor).toEqual(expect.any(String));
      const next = await runToolContract(getAlertsTool, { limit: 1, cursor: page.cursor });
      expect(next.structuredContent).toMatchObject({
        hasMore: false,
        items: [{ guid: '/node/25500' }],
      });
      expect(JSON.stringify(next.content)).toContain('/node/25500');
      expect(JSON.stringify(next.content)).toContain('More available:');
    } finally {
      http.restore();
    }
  });
  beforeEach(() => {
    resetCisaFeeds();
    initCisaFeeds({ cacheTtlSeconds: 900, timeoutMs: 5000 });
  });

  afterEach(() => {
    resetCisaFeeds();
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('discloses stale empty results safely on both surfaces, preserves earlier responses and recovers', async () => {
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    let fail = false;
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: () =>
          fail
            ? new Response('private diagnostic body', { status: 400 })
            : new Response(buildAdvisoriesFeed()),
      },
    ]);
    http.install();
    try {
      const fresh = await runToolContract(getAlertsTool, {});
      const before = JSON.stringify(fresh);
      expect(fresh.structuredContent).toMatchObject({
        stale: false,
        fetchedAt: expect.any(String),
      });
      fail = true;
      const stale = await runToolContract(getAlertsTool, { since: '2099-01-01' });
      expect(stale.structuredContent).toMatchObject({
        stale: true,
        fetchedAt: (fresh.structuredContent as { fetchedAt: string }).fetchedAt,
        items: [],
      });
      for (const surface of [
        JSON.stringify(stale.structuredContent),
        JSON.stringify(stale.content),
      ]) {
        expect(surface).toContain('retry in a few minutes');
        expect(surface).toContain('does not establish current publication absence');
        expect(surface).not.toContain('private diagnostic body');
      }
      expect(JSON.stringify(fresh)).toBe(before);
      fail = false;
      const recovered = await runToolContract(getAlertsTool, { limit: 1 });
      expect(recovered.structuredContent).toMatchObject({
        stale: false,
        truncated: true,
        shown: 1,
        cap: 1,
      });
      expect(JSON.stringify(stale.structuredContent)).toContain('"stale":true');
    } finally {
      http.restore();
    }
  });

  it('returns cancellation instead of stale success when the caller aborts during refresh', async () => {
    vi.useFakeTimers();
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    const controller = new AbortController();
    let cancel = false;
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: () => {
          if (cancel) {
            controller.abort(new DOMException('This operation was aborted', 'AbortError'));
            throw controller.signal.reason;
          }
          return new Response(buildAdvisoriesFeed());
        },
      },
    ]);
    http.install();
    try {
      await runToolContract(getAlertsTool, {});
      cancel = true;
      const result = await runToolContract(
        getAlertsTool,
        {},
        { context: { signal: controller.signal } },
      );
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({ error: { code: -32011 } });
      expect(JSON.stringify(result.content)).toContain('This operation was aborted');
      expect(http.calls).toHaveLength(2);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(http.calls).toHaveLength(2);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      http.restore();
    }
  });

  it('shares a 45-second deadline across attempts and backoff before stale fallback', async () => {
    vi.useFakeTimers();
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 30_000 });
    let attempts = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
      attempts++;
      if (attempts === 1) return new Response(buildAdvisoriesFeed());
      if (attempts === 2)
        return new Response('', { status: 503, headers: { 'retry-after': '30' } });
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
      });
    });
    await runToolContract(getAlertsTool, {});
    const started = Date.now();
    const pending = runToolContract(getAlertsTool, {}).then((result) => ({
      result,
      settledAt: Date.now(),
    }));
    await vi.advanceTimersByTimeAsync(45_000);
    const { result, settledAt } = await pending;
    expect(settledAt - started).toBe(45_000);
    expect(result.structuredContent).toMatchObject({ stale: true });
    expect(attempts).toBe(3);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(attempts).toBe(3);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('returns items with normalized pubDate, trimmed title, and the advisoryId chain', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext({ errors: getAlertsTool.errors });
      const input = getAlertsTool.input.parse({ feed: 'advisories' });
      const result = await getAlertsTool.handler(input, ctx);
      expect(result.items).toHaveLength(2);
      expect(result.items[0]?.title).toBe('Acme Widget Advisory');
      expect(result.items[0]?.pubDate).toBe('2026-09-18T12:00:00.000Z');
      expect(result.items[0]?.advisoryId).toBe('ICSA-26-260-07');
      expect(result.items[1]?.advisoryId).toBeUndefined();

      const text = firstText(getAlertsTool.format?.(result));
      expect(text).toContain(result.items[0]?.title as string);
      expect(text).toContain(result.items[0]?.advisoryId as string);
      expect(text).toContain(result.window.oldest as string);
      expect(text).toContain(String(result.window.upstreamWindowSize));

      const enrichment = getEnrichment(ctx);
      expect(enrichment.windowCaveat).toContain('rolling window of the 30 most recent items');
    } finally {
      http.restore();
    }
  });

  it('an ICS item whose slug carries a revision suffix validates against the emitted, flag-free output schema', async () => {
    const feed = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA ICS Advisories</title>
<item>
  <title>Revised ICS Advisory</title>
  <link>https://www.cisa.gov/news-events/ics-advisories/icsa-24-100-01a</link>
  <description>Update A.</description>
  <pubDate>Fri, 18 Sep 26 12:00:00 +0000</pubDate>
  <guid>/node/25520</guid>
</item>
</channel></rss>`;
    const http = createFetchMock([
      {
        match: FEED_URLS.ics,
        respond: new Response(feed, { headers: { 'content-type': 'application/xml' } }),
      },
    ]);
    http.install();
    try {
      const result = await runToolContract(getAlertsTool, { feed: 'ics' });
      const structured = result.structuredContent as { items: Array<{ advisoryId?: string }> };
      expect(structured.items[0]?.advisoryId).toBe('ICSA-24-100-01A');
      const verdict = strictClientValidator(getAlertsTool).safeParse(structured);
      expect(verdict.error?.issues ?? []).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it('the since filter excludes items before the date and discloses the exclusion count', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext({ errors: getAlertsTool.errors });
      const input = getAlertsTool.input.parse({ feed: 'advisories', since: '2026-09-18' });
      const result = await getAlertsTool.handler(input, ctx);
      expect(result.items).toHaveLength(1);
      expect(result.items[0]?.title).toBe('Acme Widget Advisory');
      const enrichment = getEnrichment(ctx);
      expect(enrichment.effectiveQuery).toContain('since=2026-09-18');
      expect(enrichment.effectiveQuery).toContain('excluded 1 of 2');
    } finally {
      http.restore();
    }
  });

  it('emits the zero-match notice when since excludes every item', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext({ errors: getAlertsTool.errors });
      const input = getAlertsTool.input.parse({ feed: 'advisories', since: '2099-01-01' });
      const result = await getAlertsTool.handler(input, ctx);
      expect(result.items).toEqual([]);
      const enrichment = getEnrichment(ctx);
      expect(enrichment.notice).toContain('No item in the current 30-item window is on or after');
    } finally {
      http.restore();
    }
  });

  it('truncates to limit and discloses shown/cap', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext({ errors: getAlertsTool.errors });
      const input = getAlertsTool.input.parse({ feed: 'advisories', limit: 1 });
      const result = await getAlertsTool.handler(input, ctx);
      expect(result.items).toHaveLength(1);
      const enrichment = getEnrichment(ctx);
      expect(enrichment.truncated).toBe(true);
      expect(enrichment.shown).toBe(1);
      expect(enrichment.cap).toBe(1);
    } finally {
      http.restore();
    }
  });

  it('throws feed_unavailable when the feed fetch fails and no cache exists', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: () => {
          throw new TypeError('network failure');
        },
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext({ errors: getAlertsTool.errors });
      const input = getAlertsTool.input.parse({ feed: 'alerts' });
      await expect(getAlertsTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'feed_unavailable' },
      });
    } finally {
      http.restore();
    }
  }, 20000);

  it('defaults feed to advisories and limit to ten items', () => {
    const input = getAlertsTool.input.parse({});
    expect(input.feed).toBe('advisories');
    expect(input.limit).toBe(10);
  });

  it('keeps the cold feed_unavailable recovery contract on both surfaces', async () => {
    const http = createFetchMock([
      { match: FEED_URLS.alerts, respond: () => new Response('private failure', { status: 400 }) },
    ]);
    http.install();
    try {
      const result = await runToolContract(getAlertsTool, { feed: 'alerts' });
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'feed_unavailable', retryable: true } },
      });
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ]) {
        expect(surface).toContain('retry in a few minutes');
        expect(surface).not.toContain('private failure');
      }
    } finally {
      http.restore();
    }
  });

  it('accepts limit 31 and rejects above the hard ceiling', () => {
    expect(getAlertsTool.input.parse({ limit: 31 }).limit).toBe(31);
    expect(() => getAlertsTool.input.parse({ limit: 1001 })).toThrow();
  });

  it('reads the currently-cached window state via getCisaFeeds directly', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext({ errors: getAlertsTool.errors });
      await getAlertsTool.handler(getAlertsTool.input.parse({ feed: 'advisories' }), ctx);
      const state = getCisaFeeds().state();
      expect(state.cached.some((c) => c.feed === 'advisories')).toBe(true);
    } finally {
      http.restore();
    }
  });

  it('preserves link targets, headings, and nested lists as Markdown under detail full for short and long non-advisory items', async () => {
    const feed = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>Alerts</title>
<item>
  <title>Critical Java Vulnerability Requires Immediate Patching</title>
  <link>https://www.cisa.gov/news-events/alerts/2026/11/12/critical-java-vulnerability</link>
  <description>&lt;h2&gt;&lt;strong&gt;Purpose&lt;/strong&gt;&lt;/h2&gt;&lt;p&gt;Patch &lt;a href="https://www.cve.org/CVERecord?id=CVE-2026-114938"&gt;CVE-2026-114938&lt;/a&gt;.&lt;/p&gt;&lt;ul&gt;&lt;li&gt;Apply patches.&lt;ul&gt;&lt;li&gt;Restrict Base64 input.&lt;/li&gt;&lt;/ul&gt;&lt;/li&gt;&lt;li&gt;Review &lt;a href="https://www.oracle.com/security-alerts/cspunov2026.html"&gt;Oracle&apos;s security advisory&lt;/a&gt;.&lt;/li&gt;&lt;/ul&gt;&lt;p&gt;See &lt;a href="/advisories/test"&gt;CISA note&lt;/a&gt;.&lt;/p&gt;</description>
  <pubDate>Thu, 12 Nov 26 12:00:00 +0000</pubDate>
  <guid>/node/25817</guid>
</item>
</channel></rss>`;
    const http = createFetchMock([{ match: FEED_URLS.alerts, respond: new Response(feed) }]);
    http.install();
    try {
      const full = await runToolContract(getAlertsTool, { feed: 'alerts', detail: 'full' });
      const sc = full.structuredContent as {
        detail: string;
        items: Array<{ summary: string; summaryTruncated: boolean }>;
      };
      expect(sc.detail).toBe('full');
      expect(sc.items[0]?.summaryTruncated).toBe(false);
      expect(sc.items[0]?.summary).toContain(
        'https://www.oracle.com/security-alerts/cspunov2026.html',
      );
      expect(sc.items[0]?.summary).toContain('https://www.cisa.gov/advisories/test');
      expect(sc.items[0]?.summary).toContain('\n');
      const html = markdownHtml(firstText(full.content));
      expect(html).toContain('href="https://www.oracle.com/security-alerts/cspunov2026.html"');
      expect(html).toContain('href="https://www.cisa.gov/advisories/test"');
      expect(html).toContain('<h2>');
      expect(html).toContain('<ul>');
      expect(firstText(full.content)).toContain('**Detail:** full');

      // Summary mode remains plain stripped text without Markdown links or headings
      const summary = await runToolContract(getAlertsTool, { feed: 'alerts', detail: 'summary' });
      expect(summary.structuredContent).toMatchObject({
        detail: 'summary',
        items: [{ summaryTruncated: false }],
      });
      expect(
        (summary.structuredContent as { items: Array<{ summary: string }> }).items[0]?.summary,
      ).not.toContain('https://www.oracle.com');
      expect(firstText(summary.content)).toContain('**Detail:** summary');
    } finally {
      http.restore();
    }
  });

  it('reads cybersecurity_advisories, analysis_reports, and ics_medical with per-feed window sizes and cross-feed cursor isolation', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.cybersecurity_advisories,
        respond: () => new Response(buildCybersecurityAdvisoriesFeed()),
      },
      {
        match: FEED_URLS.analysis_reports,
        respond: () => new Response(buildAnalysisReportsFeed()),
      },
      {
        match: FEED_URLS.ics_medical,
        respond: () => new Response(buildIcsMedicalFeed()),
      },
    ]);
    http.install();
    try {
      const csa = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        limit: 2,
      });
      expect(csa.structuredContent).toMatchObject({
        detail: 'summary',
        feed: 'cybersecurity_advisories',
        hasMore: true,
        window: { itemCount: 2, upstreamWindowSize: 10 },
      });
      expect((csa.structuredContent as { windowCaveat: string }).windowCaveat).toContain(
        '10 most recent items',
      );
      expect(
        strictClientValidator(getAlertsTool).safeParse(csa.structuredContent).error,
      ).toBeUndefined();

      // Cross-feed cursor rejected before fetching
      const csaCursor = (csa.structuredContent as { cursor: string }).cursor;
      const mismatch = await runToolContract(getAlertsTool, {
        feed: 'analysis_reports',
        cursor: csaCursor,
      });
      expect(mismatch.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor', retryable: false } },
      });
      expect(http.calls).toHaveLength(1);

      const mar = await runToolContract(getAlertsTool, {
        feed: 'analysis_reports',
        detail: 'full',
        limit: 10,
      });
      expect(mar.structuredContent).toMatchObject({
        detail: 'full',
        feed: 'analysis_reports',
        hasMore: false,
        window: {
          itemCount: 10,
          oldest: '2023-08-31T00:56:44.000Z',
          upstreamWindowSize: 10,
        },
      });
      const marText = firstText(mar.content);
      const marHtml = markdownHtml(marText);
      expect(marHtml).toContain('<table>');
      expect(marHtml).toContain('rule CISA_251165_02 : BRICKSTORM<br>');
      expect(marHtml).toContain('cond = a | b');
      // Trailing table in summary must not swallow the Summary truncated line into a table row
      expect(marHtml).not.toContain('<td><strong>Summary truncated:</strong>');
      expect(marHtml).toContain('<p><strong>Summary truncated:</strong> no</p>');

      const med = await runToolContract(getAlertsTool, { feed: 'ics_medical' });
      expect(med.structuredContent).toMatchObject({
        detail: 'summary',
        feed: 'ics_medical',
        window: { itemCount: 2, upstreamWindowSize: 30 },
        items: [
          {
            guid: '/node/25970',
            advisoryId: 'ICSMA-26-350-01',
            pubDate: '2026-12-16T23:20:11.000Z',
            cves: ['CVE-2026-55001'],
            summaryTruncated: true,
          },
          {
            guid: '/node/24124',
            advisoryId: 'ICSMA-25-296-01',
            pubDate: '2025-10-23T14:31:20.000Z',
            summaryTruncated: false,
          },
        ],
      });
      expect((med.structuredContent as { windowCaveat: string }).windowCaveat).toContain(
        '30 most recent items',
      );
      expect(
        strictClientValidator(getAlertsTool).safeParse(med.structuredContent).error,
      ).toBeUndefined();
      expect(http.calls).toHaveLength(3);
    } finally {
      http.restore();
    }
  });

  it('fetches a single item by guid in full Markdown detail regardless of detail/limit, preserves advisory guidance, and accepts empty cursor', async () => {
    vi.stubEnv('CISA_CLAMP_OVERSIZED_INPUTS', 'false');
    resetServerConfig();
    const http = createFetchMock([
      {
        match: FEED_URLS.cybersecurity_advisories,
        respond: () => new Response(buildCybersecurityAdvisoriesFeed()),
      },
      {
        match: FEED_URLS.ics_medical,
        respond: () => new Response(buildIcsMedicalFeed()),
      },
    ]);
    http.install();
    try {
      // detail omitted + limit > 30 in strict mode + empty cursor ""
      const res = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        guid: '  /node/25648  ',
        limit: 500,
        cursor: '',
      });
      expect(res.structuredContent).toMatchObject({
        detail: 'full',
        hasMore: false,
        feed: 'cybersecurity_advisories',
        window: { itemCount: 1, upstreamWindowSize: 10 },
        items: [
          {
            guid: '/node/25648',
            title: '#StopRansomware: SafePay Ransomware',
            cves: ['CVE-2026-44001'],
            summaryTruncated: false,
          },
        ],
      });
      expect(res.structuredContent).not.toHaveProperty('cursor');
      expect(res.structuredContent).not.toHaveProperty('truncated');

      const scItem = (res.structuredContent as { items: Array<{ summary: string }> }).items[0];
      expect(scItem).toBeDefined();
      if (!scItem) throw new Error('expected matched item');
      expect(scItem.summary).toContain(
        'https://www.cisa.gov/sites/default/files/2026-10/aa26-293a.pdf',
      );
      expect(scItem.summary).toContain('<mailto:contact@cisa.dhs.gov>');
      expect(scItem.summary).toContain(
        'https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a#Mitigations',
      );
      expect(scItem.summary).toContain(
        'https://www.cisa.gov/sites/default/files/styles/large/public/2026-10/fig1.png',
      );
      expect(firstText(res.content)).toContain(scItem.summary);
      const html = markdownHtml(firstText(res.content));
      expect(html).toContain('href="mailto:contact@cisa.dhs.gov"');
      expect(html).toContain(
        '<img src="https://www.cisa.gov/sites/default/files/styles/large/public/2026-10/fig1.png"',
      );
      expect(html).toContain('<blockquote>');
      expect(html).toContain('<table>');

      // Explicit detail: "summary" is also overridden to full under guid
      const explicitSummary = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        guid: '/node/25648',
        detail: 'summary',
      });
      expect(explicitSummary.structuredContent).toMatchObject({
        detail: 'full',
        items: [{ guid: '/node/25648', summary: scItem.summary, summaryTruncated: false }],
      });

      // Capped ICSMA item under guid keeps summary capped and emits cisa_get_advisory guidance
      const medGuid = await runToolContract(getAlertsTool, {
        feed: 'ics_medical',
        guid: '/node/25970',
      });
      expect(medGuid.structuredContent).toMatchObject({
        detail: 'full',
        hasMore: false,
        items: [
          {
            guid: '/node/25970',
            advisoryId: 'ICSMA-26-350-01',
            summaryTruncated: true,
            guidance: 'Call cisa_get_advisory with advisoryId ICSMA-26-350-01.',
          },
        ],
      });
      expect(firstText(medGuid.content)).toContain(
        'Call cisa_get_advisory with advisoryId ICSMA-26-350-01.',
      );
      expect(http.calls).toHaveLength(2);
    } finally {
      http.restore();
      vi.unstubAllEnvs();
      resetServerConfig();
    }
  });

  it('rejects guid combined with non-empty cursor or since as non-retryable conflicting_filters before fetching', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const validCursor = Buffer.from(
      JSON.stringify({ feed: 'cybersecurity_advisories', guid: '/node/25648' }),
    ).toString('base64url');

    const conflictCases = [
      { feed: 'cybersecurity_advisories', guid: '/node/25648', cursor: validCursor },
      { feed: 'cybersecurity_advisories', guid: '/node/25648', cursor: ' ' },
      { feed: 'cybersecurity_advisories', guid: '/node/25648', since: '2026-04-01' },
      {
        feed: 'cybersecurity_advisories',
        guid: '/node/25648',
        cursor: validCursor,
        since: '2026-04-01',
      },
    ] as const;

    for (const args of conflictCases) {
      const result = await runToolContract(getAlertsTool, args);
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'conflicting_filters', retryable: false } },
      });
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ]) {
        expect(surface).toContain('guid');
      }
    }

    // Whitespace-only guid fails input schema validation before fetching; raw schema also rejects ""
    expect(getAlertsTool.input.safeParse({ feed: 'alerts', guid: '' }).success).toBe(false);
    const bad = await runToolContract(getAlertsTool, { feed: 'alerts', guid: '   ' });
    expect(bad.isError).toBe(true);
    expect(bad.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_arguments' } },
    });

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('discloses a missing guid with feed, escaped caller guid, and current vs stale window coverage', async () => {
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    let fail = false;
    const http = createFetchMock([
      {
        match: FEED_URLS.cybersecurity_advisories,
        respond: () =>
          fail
            ? new Response('', { status: 400 })
            : new Response(buildCybersecurityAdvisoriesFeed()),
      },
      {
        match: FEED_URLS.alerts,
        respond: () => new Response(buildEmptyChannelFeed()),
      },
    ]);
    http.install();
    try {
      const probeGuid = '/node/*probe* <b>x</b>';
      const freshMiss = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        guid: probeGuid,
      });
      expect(freshMiss.structuredContent).toMatchObject({
        detail: 'full',
        hasMore: false,
        stale: false,
        items: [],
        window: { itemCount: 0, upstreamWindowSize: 10 },
      });
      expect(freshMiss.structuredContent).not.toHaveProperty('cursor');
      const freshNotice = (freshMiss.structuredContent as { notice: string }).notice;
      expect(freshNotice).toContain(probeGuid);
      expect(freshNotice).toContain('cybersecurity_advisories');
      expect(freshNotice).toContain('current 10-item');
      expect(freshNotice).toContain('2026-10-19T19:18:07.000Z');
      const freshHtml = markdownHtml(allText(freshMiss.content));
      expect(freshHtml).toContain('*probe*');
      expect(freshHtml).toContain('&lt;b&gt;x&lt;/b&gt;');
      expect(freshHtml).not.toContain('<b>x</b>');

      fail = true;
      const staleMiss = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        guid: '/node/99999',
      });
      expect(staleMiss.structuredContent).toMatchObject({
        stale: true,
        items: [],
        hasMore: false,
      });
      const staleNotice = (staleMiss.structuredContent as { notice: string }).notice;
      expect(staleNotice).toContain('cached 10-item cybersecurity_advisories window');
      expect(staleNotice).toContain('does not establish current publication absence');

      const emptyMiss = await runToolContract(getAlertsTool, {
        feed: 'alerts',
        guid: '/node/1',
      });
      expect((emptyMiss.structuredContent as { notice: string }).notice).toContain(
        'currently empty',
      );
    } finally {
      http.restore();
    }
  });

  it('emits a coverage notice when since precedes window.oldest and omits it when since equals or follows window.oldest', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.cybersecurity_advisories,
        respond: () => new Response(buildCybersecurityAdvisoriesFeed()),
      },
    ]);
    http.install();
    try {
      // Oldest item in fixture is 2026-04-11T15:03:58.000Z
      const before = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        since: '2026-04-10',
      });
      expect(before.structuredContent).toMatchObject({
        window: { itemCount: 10, oldest: '2026-04-11T15:03:58.000Z', upstreamWindowSize: 10 },
      });
      for (const surface of [
        (before.structuredContent as { notice: string }).notice,
        allText(before.content),
      ]) {
        expect(surface).toContain('since=2026-04-10');
        expect(surface).toContain('results start at 2026-04-11T15:03:58.000Z');
      }

      // Boundary equality: since === window.oldest date does NOT trigger the precedes notice
      const equal = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        since: '2026-04-11',
      });
      expect(equal.structuredContent).toMatchObject({ window: { itemCount: 10 } });
      expect(equal.structuredContent).not.toHaveProperty('notice');

      // Inside window: since > window.oldest date does NOT trigger the precedes notice
      const after = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        since: '2026-10-01',
      });
      expect(after.structuredContent).toMatchObject({ window: { itemCount: 1 } });
      expect(after.structuredContent).not.toHaveProperty('notice');

      // Future since excluding all items uses the feed's 10-item window size
      const none = await runToolContract(getAlertsTool, {
        feed: 'cybersecurity_advisories',
        since: '2099-01-01',
      });
      expect((none.structuredContent as { notice: string }).notice).toContain(
        'No item in the current 10-item window is on or after 2099-01-01',
      );
    } finally {
      http.restore();
    }
  });
});
