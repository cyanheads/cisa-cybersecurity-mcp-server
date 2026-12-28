/**
 * @fileoverview Tests for the KEV catalog service — loading, the injected
 * clock, conditional refresh (304 leaving the snapshot intact), HTML-body
 * classification as ServiceUnavailable (never SerializationError), the
 * catalog_unavailable failure when no snapshot is held, and search filtering.
 * @module tests/services/kev-catalog/kev-catalog-service.test
 */

import { JsonRpcErrorCode, McpError } from '@cyanheads/mcp-ts-core/errors';
import {
  createFetchMock,
  createMockContext,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { kevEntryResource } from '@/mcp-server/resources/definitions/kev-entry.resource.js';
import { checkCveStatusTool } from '@/mcp-server/tools/definitions/check-cve-status.tool.js';
import { getSsvcTool } from '@/mcp-server/tools/definitions/get-ssvc.tool.js';
import { searchKevTool } from '@/mcp-server/tools/definitions/search-kev.tool.js';
import {
  getKevCatalog,
  initKevCatalog,
  KEV_FEED_URL,
  matchesTokens,
  normalizeText,
  queryTokens,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import { initKevHistory, resetKevHistory } from '@/services/kev-catalog/kev-history-service.js';
import type { KevSnapshot } from '@/services/kev-catalog/types.js';
import { cveToVulnrichmentUrl } from '@/services/vulnrichment/paths.js';
import {
  initVulnrichment,
  resetVulnrichment,
} from '@/services/vulnrichment/vulnrichment-service.js';
import { buildKevFeedBody } from '../../fixtures/kev-feed.js';
import { bestMsBySize } from '../../helpers/linear-time.js';

const FIXED_NOW = () => new Date('2026-09-10T00:00:00Z');

describe('KevCatalogService', () => {
  beforeEach(() => {
    resetKevCatalog();
    initKevCatalog({ refreshCron: '*/30 * * * *', timeoutMs: 5000, now: FIXED_NOW });
  });

  afterEach(() => {
    resetKevCatalog();
    resetKevHistory();
    resetVulnrichment();
    vi.useRealTimers();
  });

  it('asOf() reads the injected clock, not the real one', () => {
    expect(getKevCatalog().asOf()).toBe('2026-09-10');
  });

  it('matches folded labels while preserving typography and checking empty needles', async () => {
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(
          buildKevFeedBody([
            {
              cveID: 'CVE-2026-99999',
              dateAdded: '2026-09-01',
              dueDate: '2026-09-04',
              vendorProject: 'Dassault Systèmes',
              product: '“Commerce” and Magento – Built-in',
            },
          ]),
        ),
      },
    ]);
    http.install();
    try {
      const search = (filters: { vendorProject?: string; product?: string }) =>
        getKevCatalog().search(filters, 'dateAdded', 'asc', createMockContext());
      expect(
        await search({
          vendorProject: 'Dassault Systemes',
          product: '"Commerce" and Magento - Built-in',
        }),
      ).toMatchObject([
        { vendorProject: 'Dassault Systèmes', product: '“Commerce” and Magento – Built-in' },
      ]);
      for (const field of ['vendorProject', 'product'])
        await expect(search({ [field]: '\u0301\u0302' })).rejects.toMatchObject({
          data: { reason: 'empty_search_text', field },
        });
    } finally {
      http.restore();
    }
  });

  it('preserves sparse optional metadata without losing membership', async () => {
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(
          buildKevFeedBody([
            { cveID: ' cve-2026-99999 ', dateAdded: '2026-09-01', dueDate: '2026-09-04' },
          ]),
        ),
      },
    ]);
    http.install();
    try {
      const snapshot = await getKevCatalog().snapshot(createMockContext());
      expect(snapshot.byId.get('CVE-2026-99999')).toMatchObject({
        cwes: [],
        references: [],
        vendorProject: '',
      });
      expect(snapshot.records).toHaveLength(6);
    } finally {
      http.restore();
    }
  });

  it.each([
    ['missing envelope', '{}'],
    [
      'non-array membership',
      JSON.stringify({
        catalogVersion: 'v',
        dateReleased: '2026-09-01',
        count: 0,
        vulnerabilities: {},
      }),
    ],
    [
      'invalid record',
      buildKevFeedBody([{ cveID: 'CVE-2026-99999', dateAdded: '2026-09-01', dueDate: '' }]),
    ],
    ['null record', buildKevFeedBody([null])],
    [
      'duplicate normalized CVE',
      buildKevFeedBody([
        { cveID: ' cve-2026-00001 ', dateAdded: '2026-09-01', dueDate: '2026-09-04' },
      ]),
    ],
    ['count mismatch', buildKevFeedBody().replace('"count":5', '"count":6')],
  ])(
    'rejects a %s snapshot as unavailable',
    async (_name, body) => {
      vi.useFakeTimers();
      const http = createFetchMock([{ match: KEV_FEED_URL, respond: () => new Response(body) }]);
      http.install();
      try {
        const pending = getKevCatalog()
          .snapshot(createMockContext())
          .catch((error: unknown) => error);
        await vi.runAllTimersAsync();
        await expect(pending).resolves.toMatchObject({
          data: { reason: 'catalog_unavailable', retryable: true },
        });
        expect(http.calls.length).toBeGreaterThan(1);
        expect(vi.getTimerCount()).toBe(0);
        expect(getKevCatalog().currentSnapshot()).toBeUndefined();
      } finally {
        http.restore();
      }
    },
    20000,
  );

  it('loads the snapshot on first call and indexes every record', async () => {
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(buildKevFeedBody(), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'last-modified': 'Fri, 18 Sep 2026 00:00:00 GMT',
          },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const snapshot = await getKevCatalog().snapshot(ctx);
      expect(snapshot.count).toBe(5);
      expect(snapshot.catalogVersion).toBe('2026.09.18');
      expect(snapshot.byId.get('CVE-2026-00001')).toBeDefined();
      expect(http.calls).toHaveLength(1);

      /* A second call reuses the cached snapshot — no second fetch. */
      await getKevCatalog().snapshot(ctx);
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('concurrent callers share one in-flight load rather than racing a second fetch', async () => {
    let fetchCount = 0;
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: () => {
          fetchCount += 1;
          return new Response(buildKevFeedBody(), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        },
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const catalog = getKevCatalog();
      const [a, b] = await Promise.all([catalog.snapshot(ctx), catalog.snapshot(ctx)]);
      expect(a).toBe(b);
      expect(fetchCount).toBe(1);
    } finally {
      http.restore();
    }
  });

  it('cancels a cold waiter without cancelling the shared fetch for a peer', async () => {
    const started = Promise.withResolvers<AbortSignal>();
    const feed = Promise.withResolvers<Response>();
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: (request) => {
          started.resolve(request.signal);
          return feed.promise;
        },
      },
    ]);
    http.install();
    try {
      const catalog = getKevCatalog();
      const controller = new AbortController();
      const first = catalog.snapshot(createMockContext({ signal: controller.signal }));
      const rejection = expect(first).rejects.toMatchObject({ name: 'AbortError' });
      const fetchSignal = await started.promise;
      const second = catalog.snapshot(createMockContext());
      try {
        controller.abort();
        expect(fetchSignal.aborted).toBe(false);
        await rejection;
      } finally {
        feed.resolve(new Response(buildKevFeedBody()));
        await expect(second).resolves.toMatchObject({ count: 5 });
      }
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('aborts the underlying fetch when its last waiter cancels and lets the next reader start again', async () => {
    const started = Promise.withResolvers<AbortSignal>();
    const abandoned = Promise.withResolvers<Response>();
    let attempts = 0;
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: (request) => {
          if (++attempts > 1) return new Response(buildKevFeedBody());
          started.resolve(request.signal);
          return abandoned.promise;
        },
      },
    ]);
    http.install();
    try {
      const catalog = getKevCatalog();
      const before = catalog.state();
      const controller = new AbortController();
      const pending = catalog.snapshot(createMockContext({ signal: controller.signal }));
      const rejection = expect(pending).rejects.toMatchObject({ name: 'AbortError' });
      const fetchSignal = await started.promise;
      controller.abort();
      await rejection;
      expect(fetchSignal.aborted).toBe(true);
      expect(catalog.state()).toEqual(before);
      await expect(catalog.snapshot(createMockContext())).resolves.toMatchObject({ count: 5 });
      expect(http.calls).toHaveLength(2);
    } finally {
      abandoned.resolve(new Response(null, { status: 403 }));
      http.restore();
    }
  });

  it('retains membership and Last-Modified after an invalid refresh, then recovers', async () => {
    vi.useFakeTimers();
    let body = buildKevFeedBody();
    let lastModified = 'Fri, 18 Sep 2026 00:00:00 GMT';
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: () => new Response(body, { headers: { 'last-modified': lastModified } }),
      },
      {
        match: cveToVulnrichmentUrl('CVE-2026-00001') as string,
        respond: () => new Response('', { status: 404 }),
      },
    ]);
    http.install();
    try {
      const catalog = getKevCatalog();
      const ctx = createMockContext();
      const original = await catalog.snapshot(ctx);
      body = '{}';
      lastModified = 'Sat, 19 Sep 2026 00:00:00 GMT';
      const refresh = catalog.refresh(ctx);
      await vi.runAllTimersAsync();
      await refresh;
      expect(vi.getTimerCount()).toBe(0);
      expect(catalog.currentSnapshot()).toBe(original);
      expect(await catalog.search({}, 'dateAdded', 'asc', ctx)).toHaveLength(5);
      expect(catalog.state().lastModified).toBe(original.lastModified);
      expect(catalog.state()).toMatchObject({
        kevFreshness: {
          stale: true,
          lastAttemptedAt: expect.any(String),
          lastVerifiedAt: original.fetchedAt,
        },
      });
      initVulnrichment({ cacheTtlSeconds: 100, timeoutMs: 5000 });
      const check = await runToolContract(checkCveStatusTool, { cveIds: ['CVE-2026-00001'] });
      const search = await runToolContract(searchKevTool, { vendorProject: 'acme' });
      const ssvc = await runToolContract(getSsvcTool, { cveIds: ['CVE-2026-00001'] });
      for (const result of [check, search, ssvc]) {
        expect(result.isError).not.toBe(true);
        expect(JSON.stringify(result.structuredContent)).toContain('"inKev":true');
        expect(JSON.stringify(result.content)).toContain('In KEV:** yes');
        expect(result.structuredContent).toMatchObject({
          kevFreshness: { stale: true, lastVerifiedAt: original.fetchedAt },
        });
        expect(JSON.stringify(result.content)).toContain('KEV freshness');
        expect(JSON.stringify(result.content)).toContain(original.fetchedAt);
      }
      const resource = await kevEntryResource.handler(
        { cveId: 'CVE-2026-00001' },
        createMockContext({ errors: kevEntryResource.errors }),
      );
      expect(resource.inKev).toBe(true);
      expect(resource).toMatchObject({ kevFreshness: { stale: true } });
      body = buildKevFeedBody([
        { cveID: 'CVE-2026-99999', dateAdded: '2026-09-01', dueDate: '2026-09-04' },
      ]);
      await catalog.refresh(ctx);
      expect(http.calls.at(-1)?.request.headers.get('if-modified-since')).toBe(
        original.lastModified,
      );
      expect(catalog.currentSnapshot()?.byId.has('CVE-2026-99999')).toBe(true);
      expect(catalog.state().lastModified).toBe(lastModified);
      expect(catalog.state()).toMatchObject({ kevFreshness: { stale: false } });
    } finally {
      http.restore();
    }
  }, 20000);

  it('reports cold snapshot rejection and recovery guidance on both tool surfaces', async () => {
    vi.useFakeTimers();
    const http = createFetchMock([{ match: KEV_FEED_URL, respond: () => new Response('{}') }]);
    http.install();
    try {
      const pending = runToolContract(checkCveStatusTool, { cveIds: ['CVE-2026-00001'] });
      await vi.runAllTimersAsync();
      const result = await pending;
      expect(vi.getTimerCount()).toBe(0);
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'catalog_unavailable', retryable: true } },
      });
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ]) {
        expect(surface).toContain('retry in a few seconds');
        expect(surface).toContain('catalog_unavailable');
      }
    } finally {
      http.restore();
    }
  }, 20000);

  it('a conditional 304 verifies and recovers the held snapshot without replacing it', async () => {
    vi.useFakeTimers({ now: new Date('2026-09-10T00:00:00Z') });
    const ctx = createMockContext();
    const catalog = getKevCatalog();

    const httpFirst = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(buildKevFeedBody(), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'last-modified': 'Fri, 18 Sep 2026 00:00:00 GMT',
          },
        }),
      },
    ]);
    httpFirst.install();
    let snapshotBefore: KevSnapshot | undefined;
    try {
      snapshotBefore = await catalog.snapshot(ctx);
    } finally {
      httpFirst.restore();
    }

    let status = 403;
    const httpSecond = createFetchMock([
      { match: KEV_FEED_URL, respond: () => new Response(null, { status }) },
    ]);
    httpSecond.install();
    try {
      vi.setSystemTime(new Date('2026-09-10T00:30:00Z'));
      await catalog.refresh(ctx);
      const stale = catalog.state();
      expect(stale.kevFreshness).toEqual({
        lastAttemptedAt: '2026-09-10T00:30:00.000Z',
        lastVerifiedAt: '2026-09-10T00:00:00.000Z',
        stale: true,
      });
      const captured = await catalog.view(ctx);
      expect(captured.snapshot).toBe(snapshotBefore);
      expect(captured.kevFreshness).toBe(stale.kevFreshness);

      const cancelled = new AbortController();
      cancelled.abort();
      await expect(
        catalog.refresh(createMockContext({ signal: cancelled.signal })),
      ).rejects.toMatchObject({ name: 'AbortError' });
      expect(catalog.state()).toEqual(stale);
      expect(httpSecond.calls).toHaveLength(1);

      status = 304;
      vi.setSystemTime(new Date('2026-09-10T01:00:00Z'));
      await catalog.refresh(ctx);
      expect(httpSecond.calls.at(-1)?.request.headers.get('if-modified-since')).toBe(
        snapshotBefore?.lastModified,
      );
      expect(captured.kevFreshness.stale).toBe(true);
    } finally {
      httpSecond.restore();
    }

    const state = catalog.state();
    expect(state.count).toBe(5);
    expect(state.catalogVersion).toBe('2026.09.18');
    expect(state.lastCheckedAt).not.toBeNull();
    expect(state.kevFreshness).toEqual({
      lastAttemptedAt: '2026-09-10T01:00:00.000Z',
      lastVerifiedAt: '2026-09-10T01:00:00.000Z',
      stale: false,
    });
    /* Same snapshot object — the 304 branch never rebuilt it. */
    expect(catalog.currentSnapshot()).toBe(snapshotBefore);
  });

  it('classifies an HTML error body as ServiceUnavailable, never SerializationError', async () => {
    const html = `<!doctype html><html><body>${'x'.repeat(500)}</body></html>`;
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(html, { status: 200, headers: { 'content-type': 'text/html' } }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const error = await getKevCatalog()
        .snapshot(ctx)
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(McpError);
      const mcpError = error as McpError;
      expect(mcpError.code).not.toBe('SerializationError');
      expect(mcpError.data).toMatchObject({ reason: 'catalog_unavailable' });
    } finally {
      http.restore();
    }
  }, 20000);

  it('throws the retryable catalog_unavailable failure when no snapshot is held and the fetch fails', async () => {
    const http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: () => {
          throw new TypeError('network failure');
        },
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      await expect(getKevCatalog().snapshot(ctx)).rejects.toMatchObject({
        data: { reason: 'catalog_unavailable', retryable: true },
      });
    } finally {
      http.restore();
    }
  }, 20000);

  it('a failed refresh with a snapshot already held logs a warning and keeps serving the old snapshot', async () => {
    const ctx = createMockContext();
    const catalog = getKevCatalog();

    const httpFirst = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(buildKevFeedBody(), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    httpFirst.install();
    let before: KevSnapshot | undefined;
    try {
      before = await catalog.snapshot(ctx);
    } finally {
      httpFirst.restore();
    }

    const httpFail = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: () => {
          throw new TypeError('network failure');
        },
      },
    ]);
    httpFail.install();
    try {
      await expect(catalog.refresh(ctx)).resolves.toBeUndefined();
    } finally {
      httpFail.restore();
    }

    expect(catalog.currentSnapshot()).toBe(before);
  }, 20000);

  describe('search', () => {
    async function loadedCatalog() {
      const http = createFetchMock([
        {
          match: KEV_FEED_URL,
          respond: new Response(buildKevFeedBody(), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        },
      ]);
      http.install();
      try {
        const ctx = createMockContext();
        await getKevCatalog().snapshot(ctx);
        return ctx;
      } finally {
        http.restore();
      }
    }

    it('AND-combines vendorProject and product substring filters', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search(
        { vendorProject: 'acme', product: 'widget' },
        'dateAdded',
        'desc',
        ctx,
      );
      expect(results.map((r) => r.cveId)).toEqual(['CVE-2026-00001']);
    });

    it('filters by exact CWE membership', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search({ cwe: 'CWE-89' }, 'dateAdded', 'desc', ctx);
      expect(results.map((r) => r.cveId)).toEqual(['CVE-2021-00003']);
    });

    it('filters by cveIdPrefix (year scope)', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search(
        { cveIdPrefix: 'CVE-2026' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(results.map((r) => r.cveId)).toEqual([
        'CVE-2026-00005',
        'CVE-2026-00001',
        'CVE-2026-00002',
      ]);
    });

    it('filters by ransomware linkage', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search({ ransomware: true }, 'dateAdded', 'asc', ctx);
      expect(results.map((r) => r.cveId).sort()).toEqual(['CVE-2026-00001', 'CVE-2026-00005']);
    });

    it('filters by the forensic-triage tier', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search(
        { forensicTriage: true },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(results.map((r) => r.cveId)).toEqual(['CVE-2026-00001']);
    });

    it('filters by directive "none" — entries citing neither BOD', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search({ directive: 'none' }, 'dateAdded', 'asc', ctx);
      expect(results.map((r) => r.cveId)).toEqual(['CVE-2019-00004']);
    });

    it('filters by directive BOD 22-01', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search(
        { directive: 'BOD 22-01' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(results.map((r) => r.cveId)).toEqual(['CVE-2021-00003']);
    });

    it('overdue filter resolves against asOf, not the real clock', async () => {
      const ctx = await loadedCatalog();
      /* asOf is 2026-09-10 (injected clock): CVE-2026-00005 (due 2026-01-04) and
       * the pre-2026 entries are overdue; CVE-2026-00002 (due 2026-09-19) is not. */
      const results = await getKevCatalog().search({ overdue: true }, 'dateAdded', 'asc', ctx);
      const ids = results.map((r) => r.cveId);
      expect(ids).toContain('CVE-2026-00005');
      expect(ids).not.toContain('CVE-2026-00002');
    });

    it('date-added range filters are inclusive on both bounds', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search(
        { dateAddedFrom: '2026-09-01', dateAddedTo: '2026-09-01' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(results.map((r) => r.cveId)).toEqual(['CVE-2026-00001']);
    });

    it('nameContains requires every token to match (strict, no fuzzy fallback)', async () => {
      const ctx = await loadedCatalog();
      const hit = await getKevCatalog().search(
        { nameContains: 'widget pro' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(hit.map((r) => r.cveId)).toEqual(['CVE-2026-00001']);

      const miss = await getKevCatalog().search(
        { nameContains: 'widget nonexistent' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(miss).toEqual([]);
    });

    it('sorts by dueDate ascending and descending', async () => {
      const ctx = await loadedCatalog();
      const asc = await getKevCatalog().search({}, 'dueDate', 'asc', ctx);
      const desc = await getKevCatalog().search({}, 'dueDate', 'desc', ctx);
      expect(asc.map((r) => r.cveId)).toEqual([...desc.map((r) => r.cveId)].reverse());
      const first = asc[0]?.dueDate;
      const last = asc.at(-1)?.dueDate;
      expect(first !== undefined && last !== undefined && first <= last).toBe(true);
    });

    it('returns an empty array when nothing matches', async () => {
      const ctx = await loadedCatalog();
      const results = await getKevCatalog().search(
        { vendorProject: 'nonexistent-vendor' },
        'dateAdded',
        'desc',
        ctx,
      );
      expect(results).toEqual([]);
    });

    it.each([
      ['punctuation', '--'],
      ['whitespace', '  '],
      ['CJK', '漏洞'],
    ])('throws empty_search_text when nameContains is %s', async (_label, nameContains) => {
      const ctx = await loadedCatalog();
      await expect(
        getKevCatalog().search({ nameContains }, 'dateAdded', 'desc', ctx),
      ).rejects.toMatchObject({
        code: JsonRpcErrorCode.ValidationError,
        data: {
          reason: 'empty_search_text',
          field: 'nameContains',
          recovery: { hint: expect.any(String) },
        },
      });
    });

    it('a word in another script beside a surviving token searches the survivor alone', async () => {
      const ctx = await loadedCatalog();
      const mixed = await getKevCatalog().search(
        { nameContains: '漏洞 widget ΠΡΟ' },
        'dateAdded',
        'asc',
        ctx,
      );
      const plain = await getKevCatalog().search(
        { nameContains: 'widget' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(mixed.map((r) => r.cveId)).toEqual(plain.map((r) => r.cveId));
      expect(mixed.map((r) => r.cveId)).toEqual(['CVE-2026-00001']);
    });

    it('restricts <= 3-char nameContains tokens to word or cumulative CamelCase suffix starts while keeping >= 4-char mid-word matches', async () => {
      const custom = [
        {
          cveID: 'CVE-2026-10001',
          vulnerabilityName: 'Acme RCE Vulnerability',
          shortDescription: 'Remote code execution (RCE) in AMI MegaRAC and Apple iOS.',
          dateAdded: '2026-09-01',
          dueDate: '2026-09-10',
        },
        {
          cveID: 'CVE-2026-10002',
          vulnerabilityName: 'Open-source Commerce Resource Manager',
          shortDescription: 'Dynamic Gaming Streaming engine on FortiOS, iPadOS, and Paessler.',
          dateAdded: '2026-09-02',
          dueDate: '2026-09-11',
        },
        {
          cveID: 'CVE-2026-10003',
          vulnerabilityName: 'OpenSSL DoS and CryptoAPI Flaw',
          shortDescription:
            'HTTPServer APIs on VMware IPv4 SMBv3 macOS StraßeApp with deserialization.',
          dateAdded: '2026-09-03',
          dueDate: '2026-09-12',
        },
        {
          cveID: 'CVE-2026-10004',
          vulnerabilityName: 'WordPress WordPad Escaping Issue',
          shortDescription: 'Rapid SSLVPN IOS passwordPattern allows bypass in WebVPN.',
          dateAdded: '2026-09-04',
          dueDate: '2026-09-13',
        },
      ];
      const http = createFetchMock([
        {
          match: KEV_FEED_URL,
          respond: new Response(buildKevFeedBody(custom), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        },
      ]);
      http.install();
      try {
        const ctx = createMockContext();
        const searchIds = async (nameContains: string) =>
          (await getKevCatalog().search({ nameContains }, 'dateAdded', 'asc', ctx))
            .map((r) => r.cveId)
            .filter((id) => id.startsWith('CVE-2026-100'));

        expect(await searchIds('RCE')).toEqual(['CVE-2026-10001']);
        expect(await searchIds('AMI')).toEqual(['CVE-2026-10001']);
        expect(await searchIds('iOS')).toEqual(['CVE-2026-10001', 'CVE-2026-10004']);
        expect(await searchIds('dos')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('ssl')).toEqual(['CVE-2026-10003', 'CVE-2026-10004']);
        expect(await searchIds('api')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('rdp')).toEqual([]);
        expect(await searchIds('vpn')).toEqual(['CVE-2026-10004']);
        expect(await searchIds('os')).toEqual([
          'CVE-2026-10001',
          'CVE-2026-10002',
          'CVE-2026-10003',
        ]);
        expect(await searchIds('htt')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('ser')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('vm')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('ip')).toEqual(['CVE-2026-10002', 'CVE-2026-10003']);
        expect(await searchIds('smb')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('mac')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('str')).toEqual(['CVE-2026-10002', 'CVE-2026-10003']);
        expect(await searchIds('app')).toEqual(['CVE-2026-10001', 'CVE-2026-10003']);
        expect(await searchIds('deserial')).toEqual(['CVE-2026-10003']);
        expect(await searchIds('press')).toEqual(['CVE-2026-10004']);
      } finally {
        http.restore();
      }
    });

    it('matches singular/plural paired forms as whole folded words only in nameContains', async () => {
      const custom = [
        {
          cveID: 'CVE-2026-20001',
          vulnerabilityName: 'Buffer Overflow in Database Release',
          shortDescription: 'An authentication bypass via API script in app over HTTP.',
          dateAdded: '2026-09-01',
          dueDate: '2026-09-10',
        },
        {
          cveID: 'CVE-2026-20002',
          vulnerabilityName: 'Rapid Escaping in JavaScript WhatsApp',
          shortDescription: 'HTTPS CryptoAPI Windows BIOS RTOS entry.',
          dateAdded: '2026-09-02',
          dueDate: '2026-09-11',
        },
      ];
      const http = createFetchMock([
        {
          match: KEV_FEED_URL,
          respond: new Response(buildKevFeedBody(custom), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        },
      ]);
      http.install();
      try {
        const ctx = createMockContext();
        const searchIds = async (nameContains: string) =>
          (await getKevCatalog().search({ nameContains }, 'dateAdded', 'asc', ctx))
            .map((r) => r.cveId)
            .filter((id) => id.startsWith('CVE-2026-200'));

        expect(await searchIds('buffer overflows')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('databases')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('releases')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('bypasses')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('apis')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('scripts')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('apps')).toEqual(['CVE-2026-20001']);
        expect(await searchIds('https')).toEqual(['CVE-2026-20002']);
        expect(await searchIds('windows')).toEqual(['CVE-2026-20002']);
        expect(await searchIds('bios')).toEqual(['CVE-2026-20002']);
        expect(await searchIds('rtos')).toEqual(['CVE-2026-20002']);
      } finally {
        http.restore();
      }
    });
  });

  describe('queryTokens', () => {
    it.each([
      ['a word in another script', '漏洞 siemens', ['siemens'], ['漏洞']],
      ['two dropped words', 'ΑΘΗΝΑ acme 漏洞', ['acme'], ['ΑΘΗΝΑ', '漏洞']],
      ['a script run fused to a Latin word', '漏洞siemens', ['siemens'], ['漏洞siemens']],
      ['a letter NFKD cannot fold, spelled the Latin-ASCII way', 'Straße', ['strasse'], []],
      ['two of them in one word', 'Ærø', ['aero'], []],
      ['one leading a word', 'Øre', ['ore'], []],
      [
        'every lowercase letter in the table',
        'ß æ ð ø þ đ ħ ı ĸ ł ŀ ŉ ŋ œ ŧ',
        ['ss', 'ae', 'd', 'o', 'th', 'd', 'h', 'i', 'q', 'l', 'l', 'n', 'n', 'oe', 't'],
        [],
      ],
      ['their capitals, and the capital sharp s', 'ÆÐØÞĐĦŁĿŊŒŦẞ', ['aedothdhllnoetss'], []],
      ['a letter outside the table, still dropped', 'ƒoo widget', ['oo', 'widget'], ['ƒoo']],
      ['digits outside 0-9', 'acme ١٢٣', ['acme'], ['١٢٣']],
      ['accents, which fold', 'Café crème', ['cafe', 'creme'], []],
      ['punctuation, which is not a letter or digit', 'log4j—exploit --', ['log4j', 'exploit'], []],
      ['Latin only', 'Widget Pro', ['widget', 'pro'], []],
    ])('%s: %j searches %j and reports %j dropped', (_label, query, tokens, dropped) => {
      expect(queryTokens(query)).toEqual({ tokens, dropped });
    });

    it('folds in linear time on its worst case, every character from the table', () => {
      /* queryTokens caps a query at 512 characters; record text reaches the same fold uncapped. */
      const times = bestMsBySize(normalizeText, (length) => 'ßŀŉæ'.repeat(length / 4));
      /* 16x the input: linear growth is ~16x, quadratic ~256x. */
      expect(times[80_000] / times[5_000]).toBeLessThan(64);
      expect(times[80_000]).toBeLessThan(200);
    }, 0);

    it('still throws empty_search_text when every word is dropped', () => {
      expect(() => queryTokens('漏洞 ΑΘΗΝΑ')).toThrow(
        expect.objectContaining({ data: expect.objectContaining({ reason: 'empty_search_text' }) }),
      );
    });
  });

  describe('matchesTokens', () => {
    it.each([
      ['iOS', ['ios'], true],
      ['iOS', ['os'], true],
      ['DoS', ['dos'], true],
      ['DoS', ['os'], false],
      ['OpenSSL', ['openssl'], true],
      ['OpenSSL', ['ssl'], true],
      ['HTTPServer', ['htt'], true],
      ['HTTPServer', ['ser'], true],
      ['APIs', ['api'], true],
      ['VMware', ['vm'], true],
      ['IPv4', ['ip'], true],
      ['SMBv3', ['smb'], true],
      ['macOS', ['mac'], true],
      ['macOS', ['os'], true],
      ['StraßeApp', ['str'], true],
      ['StraßeApp', ['app'], true],
      ['StraßeApp', ['strasse'], true],
      ['StraßeApp', ['ass'], false],
      ['STRAẞEApp', ['str'], true],
      ['STRAẞEApp', ['app'], true],
      ['Cafe\u0301App', ['caf'], true],
      ['Cafe\u0301App', ['app'], true],
      ['FortiOS', ['ios'], false],
      ['FortiOS', ['os'], true],
      ['iPadOS', ['dos'], false],
      ['iPadOS', ['os'], true],
      ['SSLVPN', ['ssl'], true],
      ['SSLVPN', ['vpn'], false],
      ['WebVPN', ['vpn'], true],
      ['IOS', ['ios'], true],
      ['IOS', ['os'], false],
      ['Paessler', ['ssl'], false],
      ['Resource Commerce', ['rce'], false],
      ['Dynamic Gaming', ['ami'], false],
      ['WordPress WordPad', ['rdp'], false],
      ['WordPress', ['press'], true],
      ['deserialization flaw', ['deserial'], true],
      ['use-after-free', ['use', 'after', 'free'], true],
      ['AS2 gateway', ['http', '2'], false],
      ['HTTP/2 protocol', ['http', '2'], true],
      ['CryptoAPI Authentication Bypass', ['api', 'bypasses'], true],
      ['Rapid escaping', ['apis'], false],
      ['CryptoAPI server', ['apis'], false],
      ['JavaScript engine', ['scripts'], false],
      ['WhatsApp client', ['apps'], false],
      ['Buffer Overflow', ['buffer', 'overflows'], true],
      ['Multiple pumps', ['pump'], true],
      ['HTTP server', ['https'], false],
      ['Window manager', ['windows'], false],
      ['Bio sensor', ['bios'], false],
      ['RTO timer', ['rtos'], false],
      ['New release', ['news'], false],
    ])('%j with %j → %s', (haystack, tokens, expected) => {
      expect(matchesTokens(haystack, tokens)).toBe(expected);
    });

    it('scans in linear thread CPU time across 64x growth on worst-case shapes', () => {
      const sizes = [5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 320_000] as const;
      const threadCpuMs = (fn: () => void, runs: number): number => {
        const before = process.threadCpuUsage();
        for (let i = 0; i < runs; i++) fn();
        const after = process.threadCpuUsage();
        return (after.user - before.user + (after.system - before.system)) / 1000 / runs;
      };
      const assertLinear = (build: (length: number) => string, maxCpuMs = 500) => {
        const baseSize = sizes[0];
        const baseInput = build(baseSize);
        matchesTokens(baseInput, ['xyz']);

        let baseRuns = 16;
        while (
          threadCpuMs(() => matchesTokens(baseInput, ['xyz']), baseRuns) * baseRuns < 2 &&
          baseRuns < 1024
        ) {
          baseRuns *= 2;
        }

        let bestFullRatio = Number.POSITIVE_INFINITY;
        let bestMaxMs = Number.POSITIVE_INFINITY;
        for (const size of sizes.slice(1)) {
          const input = build(size);
          matchesTokens(input, ['xyz']);
          const runs = Math.max(1, Math.round(baseRuns / (size / baseSize)));
          let bestPairedRatio = Number.POSITIVE_INFINITY;
          let bestSizeMs = Number.POSITIVE_INFINITY;

          for (let round = 0; round < 5; round++) {
            const baseMs = Math.max(
              threadCpuMs(() => matchesTokens(baseInput, ['xyz']), baseRuns),
              0.005,
            );
            const sizeMs = threadCpuMs(() => matchesTokens(input, ['xyz']), runs);
            bestSizeMs = Math.min(bestSizeMs, sizeMs);
            bestPairedRatio = Math.min(bestPairedRatio, sizeMs / baseMs);
          }

          expect(bestSizeMs).toBeLessThan(maxCpuMs);
          if (size === sizes.at(-1)) {
            bestFullRatio = bestPairedRatio;
            bestMaxMs = bestSizeMs;
          }
        }
        expect(bestFullRatio).toBeLessThan(256);
        expect(bestMaxMs).toBeLessThan(maxCpuMs);
      };

      assertLinear((n) => 'aA'.repeat(n / 2));
      assertLinear((n) => 'AAa'.repeat(Math.floor(n / 3)));
      assertLinear((n) => 'ßA'.repeat(n / 2), 1000);
      assertLinear((n) => '<a'.repeat(n / 2));
      assertLinear((n) => `${'<'.repeat(n / 2)}${'a'.repeat(n / 2)}`);
      assertLinear((n) => 'abAb'.repeat(n / 4));
      assertLinear((n) => `${'§1 x'.repeat(n / 4)}\ny`);
      assertLinear((n) => '  \r\n'.repeat(n / 4));
    }, 0);
  });

  describe('filterCounts', () => {
    async function loadedCatalog() {
      const http = createFetchMock([
        {
          match: KEV_FEED_URL,
          respond: new Response(buildKevFeedBody(), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        },
      ]);
      http.install();
      try {
        const ctx = createMockContext();
        await getKevCatalog().snapshot(ctx);
        return ctx;
      } finally {
        http.restore();
      }
    }

    it('counts each applied filter alone and what dropping it restores, in filter order', async () => {
      const ctx = await loadedCatalog();
      const counts = await getKevCatalog().filterCounts(
        { vendorProject: 'Acme', product: 'Gadget', forensicTriage: true },
        ctx,
      );
      expect(counts).toEqual([
        { filter: 'vendorProject', alone: 2, restoredByDropping: 0 },
        { filter: 'product', alone: 1, restoredByDropping: 1 },
        { filter: 'forensicTriage', alone: 1, restoredByDropping: 1 },
      ]);
    });

    it('reports no restorer when every pair of filters is disjoint', async () => {
      const ctx = await loadedCatalog();
      const counts = await getKevCatalog().filterCounts(
        { vendorProject: 'OldVendor', cveIdPrefix: 'CVE-2026', directive: 'none' },
        ctx,
      );
      expect(counts).toEqual([
        { filter: 'vendorProject', alone: 1, restoredByDropping: 0 },
        { filter: 'cveIdPrefix', alone: 3, restoredByDropping: 0 },
        { filter: 'directive', alone: 1, restoredByDropping: 0 },
      ]);
    });

    it('resolves overdue against asOf and counts a filter that matches nothing as zero', async () => {
      const ctx = await loadedCatalog();
      /* asOf 2026-09-10: only CVE-2026-00002 (due 2026-09-19) is not overdue, and it
       * passes every filter but cveIdPrefix — so dropping cveIdPrefix restores it. */
      const counts = await getKevCatalog().filterCounts(
        { overdue: false, cveIdPrefix: 'CVE-2099', ransomware: false, forensicTriage: false },
        ctx,
      );
      expect(counts).toEqual([
        { filter: 'cveIdPrefix', alone: 0, restoredByDropping: 1 },
        { filter: 'overdue', alone: 1, restoredByDropping: 0 },
        { filter: 'ransomware', alone: 3, restoredByDropping: 0 },
        { filter: 'forensicTriage', alone: 4, restoredByDropping: 0 },
      ]);
    });

    it('returns no counts when no filter is applied', async () => {
      const ctx = await loadedCatalog();
      expect(await getKevCatalog().filterCounts({ vendorProject: '' }, ctx)).toEqual([]);
    });

    it('enforces same-revision matching on changedFrom + changedTo in search and scores both bounds accurately in filterCounts', async () => {
      initKevHistory({
        timeoutMs: 5000,
        bundledData: {
          start: '2025-01-27',
          through: '2026-12-23',
          baselineSha: '1'.repeat(40),
          baselineCommitDate: '2026-12-23T00:00:00Z',
          lastCommitSha: '1'.repeat(40),
          lastCommitDate: '2026-12-23T00:00:00Z',
          removed: [],
          revisions: {
            /* Revised in May and November — must NOT match an October window! */
            'CVE-2026-00001': [
              {
                catalogVersion: '2026.05.01',
                changedOn: '2026-05-01',
                field: 'dueDate',
                from: '2026-05-20',
                to: '2026-05-15',
              },
              {
                catalogVersion: '2026.11.01',
                changedOn: '2026-11-01',
                field: 'knownRansomwareCampaignUse',
                from: 'Unknown',
                to: 'Known',
              },
            ],
            /* Revised in October — matches the October window! */
            'CVE-2026-00002': [
              {
                catalogVersion: '2026.10.15',
                changedOn: '2026-10-15',
                field: 'dueDate',
                from: '2026-10-30',
                to: '2026-10-25',
              },
            ],
          },
        },
      });
      const ctx = await loadedCatalog();

      const octMatches = await getKevCatalog().search(
        { changedFrom: '2026-10-01', changedTo: '2026-10-31' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(octMatches.map((r) => r.cveId)).toEqual(['CVE-2026-00002']);

      /* Empty window between May and October: CVE-2026-00001 passes changedFrom (Nov) and changedTo (May) individually, but neither in June. */
      const juneMatches = await getKevCatalog().search(
        { changedFrom: '2026-06-01', changedTo: '2026-06-30' },
        'dateAdded',
        'asc',
        ctx,
      );
      expect(juneMatches).toEqual([]);

      const counts = await getKevCatalog().filterCounts(
        { vendorProject: 'Acme', changedFrom: '2026-06-01', changedTo: '2026-06-30' },
        ctx,
      );
      expect(counts).toEqual([
        { filter: 'vendorProject', alone: 2, restoredByDropping: 0 },
        { filter: 'changedFrom', alone: 2, restoredByDropping: 1 },
        { filter: 'changedTo', alone: 1, restoredByDropping: 2 },
      ]);
    });
  });
});
