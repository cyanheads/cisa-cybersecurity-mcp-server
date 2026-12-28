/**
 * @fileoverview Tests for the CISA RSS feed service — parsing, the timer
 * cache, HTML-body classification, feed_unavailable on a channel-less body,
 * and the fall-back-to-cache behavior on a failed refresh.
 * @module tests/services/cisa-feeds/cisa-feeds-service.test
 */

import { McpError } from '@cyanheads/mcp-ts-core/errors';
import { createFetchMock, createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FEED_IDS,
  FEED_METADATA,
  FEED_URLS,
  getCisaFeeds,
  initCisaFeeds,
  resetCisaFeeds,
  SUMMARY_CAP,
  UPSTREAM_WINDOW_SIZE,
} from '@/services/cisa-feeds/cisa-feeds-service.js';
import {
  buildAdvisoriesFeed,
  buildAnalysisReportsFeed,
  buildCybersecurityAdvisoriesFeed,
  buildEmptyChannelFeed,
  buildIcsAdvisoriesFeedWithOversizedItem,
  buildIcsMedicalFeed,
} from '../../fixtures/rss-feeds.js';

describe('CisaFeedsService', () => {
  beforeEach(() => {
    resetCisaFeeds();
    initCisaFeeds({ cacheTtlSeconds: 900, timeoutMs: 5000 });
  });

  afterEach(() => {
    resetCisaFeeds();
    vi.useRealTimers();
  });

  it('parses items, trims titles, and chains an advisory link into advisoryId', async () => {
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
      const ctx = createMockContext();
      const window = await getCisaFeeds().window('advisories', ctx);
      expect(window.items).toHaveLength(2);
      expect(window).toMatchObject({ stale: false, fetchedAt: expect.any(String) });
      expect(window.items[0]?.title).toBe('Acme Widget Advisory');
      expect(window.items[0]?.advisoryId).toBe('ICSA-26-260-07');
      expect(window.items[0]?.pubDate).toBe('2026-09-18T12:00:00.000Z');
      expect(window.items[0]?.guid).toBe('/node/25513');
      expect(window.items[1]?.advisoryId).toBeUndefined();
      expect(window.feedTitle).toBe('CISA Advisories');
    } finally {
      http.restore();
    }
  });

  it('normalizes numeric and attributed text while dropping empty or non-record items', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: new Response(
          '<rss><channel><title lang="en"> Alerts </title><item>noise</item><item></item><item><title>123</title><description lang="en">body</description></item><item><link>https://example.test/item</link></item></channel></rss>',
        ),
      },
    ]);
    http.install();
    try {
      const window = await getCisaFeeds().window('alerts', createMockContext());
      expect(window.feedTitle).toBe('Alerts');
      expect(window.items).toEqual([
        {
          title: '123',
          link: '',
          cves: [],
          summary: 'body',
          summaryTruncated: false,
          fullDescription: 'body',
          pubDate: '',
          guid: '',
        },
        {
          title: '',
          link: 'https://example.test/item',
          cves: [],
          summary: '',
          summaryTruncated: false,
          fullDescription: '',
          pubDate: '',
          guid: '',
        },
      ]);
      expect(window.oldest).toBeNull();
      expect(window.newest).toBeNull();
    } finally {
      http.restore();
    }
  });

  it('collects standalone CVEs in title then stripped description order', async () => {
    const feed = `<rss><channel><item>
      <title>cve-2026-9999, CVE-2026-7777</title>
      <description>&lt;a href="/CVE-2026-1234"&gt;CvE-2026-0001&lt;/a&gt;
        CVE-2026-9999 CVE-2026-0001 CVE-2026-123 CVE-202-1234 CVE-2026-12345678901234567890
        éCVE-2026-1111 CVE-2026-2222b vendor-CVE-2026-3333 CVE-2026-4444-rc CVE-2026-5555_
        (CVE-2026-1234567890123456789).</description>
    </item></channel></rss>`;
    const http = createFetchMock([{ match: FEED_URLS.alerts, respond: new Response(feed) }]);
    http.install();
    try {
      const window = await getCisaFeeds().window('alerts', createMockContext());
      expect(window.items[0]?.cves).toEqual([
        'CVE-2026-9999',
        'CVE-2026-7777',
        'CVE-2026-0001',
        'CVE-2026-1234567890123456789',
      ]);
    } finally {
      http.restore();
    }
  });

  it('caches the parsed window and does not refetch within the TTL', async () => {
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
      const ctx = createMockContext();
      await getCisaFeeds().window('advisories', ctx);
      await getCisaFeeds().window('advisories', ctx);
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('caps and discloses truncation of an oversized item description', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.ics,
        respond: new Response(buildIcsAdvisoriesFeedWithOversizedItem(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const window = await getCisaFeeds().window('ics', ctx);
      const item = window.items[0];
      expect(item?.summaryTruncated).toBe(true);
      expect(item?.summary.length).toBe(SUMMARY_CAP);
      expect(item?.summary.endsWith('…')).toBe(true);
      expect(item).not.toHaveProperty('fullDescription');
    } finally {
      http.restore();
    }
  });

  it('classifies an HTML error body as ServiceUnavailable, never SerializationError', async () => {
    const html = `<!doctype html><html><body>${'x'.repeat(500)}</body></html>`;
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: new Response(html, { headers: { 'content-type': 'text/html' } }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const error = await getCisaFeeds()
        .window('alerts', ctx)
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(McpError);
      expect((error as McpError).code).not.toBe('SerializationError');
    } finally {
      http.restore();
    }
  }, 20000);

  it('throws feed_unavailable when the body carries no RSS channel', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: new Response('<?xml version="1.0"?><foo></foo>', {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      await expect(getCisaFeeds().window('alerts', ctx)).rejects.toMatchObject({
        data: { reason: 'feed_unavailable' },
      });
    } finally {
      http.restore();
    }
  }, 20000);

  it('an empty channel (no items) yields an empty window with null oldest/newest', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: new Response(buildEmptyChannelFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const window = await getCisaFeeds().window('alerts', ctx);
      expect(window.items).toEqual([]);
      expect(window.oldest).toBeNull();
      expect(window.newest).toBeNull();
    } finally {
      http.restore();
    }
  });

  it('falls back to the cached window when a refresh fails after the TTL expires', async () => {
    const ctx = createMockContext();
    const httpFirst = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    httpFirst.install();
    try {
      await getCisaFeeds().window('advisories', ctx);
    } finally {
      httpFirst.restore();
    }

    /* Force the cache to look stale by re-initializing with a zero TTL, then
     * fail the next fetch — the service should fall back to serving the last
     * good window rather than throwing, once a cached window exists. */
    resetCisaFeeds();
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    const httpWarm = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    httpWarm.install();
    let earlier: Awaited<ReturnType<ReturnType<typeof getCisaFeeds>['window']>>;
    try {
      earlier = await getCisaFeeds().window('advisories', ctx);
    } finally {
      httpWarm.restore();
    }

    const httpFail = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: () => {
          throw new TypeError('network failure');
        },
      },
    ]);
    httpFail.install();
    try {
      const window = await getCisaFeeds().window('advisories', ctx);
      expect(window.items).toHaveLength(2);
      expect(window).toMatchObject({ stale: true, fetchedAt: earlier!.fetchedAt });
      expect(earlier!.stale).toBe(false);
    } finally {
      httpFail.restore();
    }
  }, 20000);

  it('throws feed_unavailable when no cache exists and every attempt fails', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.ics,
        respond: () => {
          throw new TypeError('network failure');
        },
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      await expect(getCisaFeeds().window('ics', ctx)).rejects.toMatchObject({
        data: { reason: 'feed_unavailable', retryable: true },
      });
    } finally {
      http.restore();
    }
  }, 20000);

  it('rejects a mid-feed truncated RSS body lacking </rss> with retryable feed_unavailable and does not cache it', async () => {
    vi.useFakeTimers();
    const truncated = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA Alerts</title>
<item><title>First Alert</title><link>https://www.cisa.gov/news-events/alerts/first</link><description>First.</description><pubDate>Wed, 23 Dec 26 12:00:00 +0000</pubDate><guid>/node/1001</guid></item>
<item><title>Second Alert</title><link>https://www.cisa.gov/news-events/alerts/second</link><description>Second.</description><pubDate>Tue, 22 Dec 26 12:00:00 +0000</pubDate><guid>/node/1002</guid></item>
<item><title>Cut Mid-Item`;
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: () =>
          new Response(truncated, { headers: { 'content-type': 'application/rss+xml' } }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const rejection = expect(getCisaFeeds().window('alerts', ctx)).rejects.toMatchObject({
        data: { reason: 'feed_unavailable', retryable: true },
      });
      await vi.advanceTimersByTimeAsync(45_000);
      await rejection;
      expect(getCisaFeeds().state().cached).toEqual([]);
      expect(http.calls.length).toBeGreaterThan(1);
    } finally {
      http.restore();
    }
  });

  it('accepts a complete </rss> closing tag with trailing whitespace', async () => {
    const http = createFetchMock([
      {
        match: FEED_URLS.alerts,
        respond: new Response(
          '<?xml version="1.0"?><rss version="2.0"><channel><title>Alerts</title><item><title>Ok</title><link>https://www.cisa.gov/news-events/alerts/ok</link><description>&lt;p&gt;Body&lt;/p&gt;</description><guid>/node/1</guid></item></channel></rss>   \n',
        ),
      },
    ]);
    http.install();
    try {
      const window = await getCisaFeeds().window('alerts', createMockContext());
      expect(window.items).toHaveLength(1);
      expect(window.items[0]?.fullDescription).toBe('Body');
    } finally {
      http.restore();
    }
  });

  it('serves the stale cached window instead of overwriting cache when a refresh returns truncated RSS', async () => {
    vi.useFakeTimers();
    initCisaFeeds({ cacheTtlSeconds: 0, timeoutMs: 5000 });
    let truncated = false;
    const partial = buildAdvisoriesFeed().slice(0, buildAdvisoriesFeed().lastIndexOf('</item>'));
    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: () => new Response(truncated ? partial : buildAdvisoriesFeed()),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const first = await getCisaFeeds().window('advisories', ctx);
      expect(first.stale).toBe(false);
      expect(first.items).toHaveLength(2);
      truncated = true;
      const pending = getCisaFeeds().window('advisories', ctx);
      await vi.advanceTimersByTimeAsync(45_000);
      const fallback = await pending;
      expect(fallback.stale).toBe(true);
      expect(fallback.items).toHaveLength(2);
      expect(fallback.fetchedAt).toBe(first.fetchedAt);
    } finally {
      http.restore();
    }
  });

  it('exposes metadata for all six feeds and caches cybersecurity_advisories, analysis_reports, and ics_medical independently', async () => {
    expect(FEED_IDS).toEqual([
      'advisories',
      'alerts',
      'ics',
      'cybersecurity_advisories',
      'analysis_reports',
      'ics_medical',
    ]);
    expect(UPSTREAM_WINDOW_SIZE).toBe(30);
    expect(FEED_METADATA.cybersecurity_advisories.windowItems).toBe(10);
    expect(FEED_METADATA.analysis_reports.windowItems).toBe(10);
    expect(FEED_METADATA.ics_medical.windowItems).toBe(30);
    for (const id of FEED_IDS) {
      expect(FEED_URLS[id]).toBe(FEED_METADATA[id].url);
    }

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
      const ctx = createMockContext();
      const csa = await getCisaFeeds().window('cybersecurity_advisories', ctx);
      const mar = await getCisaFeeds().window('analysis_reports', ctx);
      const med = await getCisaFeeds().window('ics_medical', ctx);

      expect(csa.items).toHaveLength(10);
      expect(csa.items[0]?.advisoryId).toBeUndefined();
      expect(csa.items[0]?.pubDate).toBe('2026-10-19T19:18:07.000Z');
      expect(csa.items[0]?.fullDescription).toContain(
        'https://www.cisa.gov/sites/default/files/2026-10/aa26-293a.pdf',
      );
      // Short non-advisory item also retains Markdown fullDescription
      expect(csa.items[1]?.summaryTruncated).toBe(false);
      expect(csa.items[1]?.fullDescription).toBe('Advisory 9 details.');

      expect(mar.items).toHaveLength(10);
      expect(mar.oldest).toBe('2023-08-31T00:56:44.000Z');
      expect(mar.items[0]?.advisoryId).toBeUndefined();
      expect(mar.items[0]?.fullDescription).toContain('rule CISA_251165_02');

      expect(med.items).toHaveLength(2);
      expect(med.items[0]?.advisoryId).toBe('ICSMA-26-350-01');
      expect(med.items[0]?.pubDate).toBe('2026-12-16T23:20:11.000Z');
      expect(med.items[0]).not.toHaveProperty('fullDescription');
      expect(med.items[1]?.advisoryId).toBe('ICSMA-25-296-01');
      expect(med.items[1]).not.toHaveProperty('fullDescription');

      const state = getCisaFeeds().state();
      expect(state.windowItems).toBe(30);
      expect(state.cached.map((c) => c.feed)).toEqual([
        'cybersecurity_advisories',
        'analysis_reports',
        'ics_medical',
      ]);
      expect(http.calls).toHaveLength(3);
    } finally {
      http.restore();
    }
  });
});
