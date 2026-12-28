/**
 * @fileoverview Tests for `cisa_search_kev` — filters, pagination, sort,
 * invalid_date_range, and every zero-hit notice fragment.
 * @module tests/mcp-server/tools/definitions/search-kev.tool.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import {
  createFetchMock,
  createMockContext,
  getEnrichment,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetServerConfig } from '@/config/server-config.js';
import { searchKevTool } from '@/mcp-server/tools/definitions/search-kev.tool.js';
import {
  getKevCatalog,
  initKevCatalog,
  KEV_FEED_URL,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import { initKevHistory, resetKevHistory } from '@/services/kev-catalog/kev-history-service.js';
import { buildKevFeedBody, KEV_RECORDS } from '../../../fixtures/kev-feed.js';
import { DRIFTING_CATALOG_COUNT } from '../../../helpers/catalog-counts.js';
import { contentText, firstText } from '../../../helpers/format-text.js';
import { markdownHtml } from '../../../helpers/markdown-html.js';

async function loadCatalog(extraRecords: unknown[] = []) {
  const http = createFetchMock([
    {
      match: KEV_FEED_URL,
      respond: new Response(buildKevFeedBody(extraRecords), {
        headers: { 'content-type': 'application/json' },
      }),
    },
  ]);
  http.install();
  try {
    await getKevCatalog().snapshot(createMockContext());
  } finally {
    http.restore();
  }
}

describe('cisa_search_kev', () => {
  it('continues folded labels and old non-ASCII lowercased scopes', async () => {
    await loadCatalog();
    const first = await runToolContract(searchKevTool, { vendorProject: 'Ácme', limit: 1 });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const legacy =
      'eyJvZmZzZXQiOjEsImxpbWl0IjoxLCJzY29wZSI6IjJkNDEzOTQyZmYyNDM2N2UyNjAxYmQ4MWVmZGIwOWJhODYyMWNhMjNkN2RmMzZkNjk4NDhiYjdjZWU0OWQ3N2QifQ';
    for (const input of [
      { cursor: legacy, vendorProject: 'Ácme' },
      { cursor, vendorProject: 'Acme' },
    ]) {
      const second = await runToolContract(searchKevTool, input);
      expect(second.structuredContent).toMatchObject({
        results: [{ cveId: 'CVE-2026-00001', vendorProject: 'Acme Corp' }],
        hasMore: false,
      });
      expect(contentText(second)).toContain('Acme Corp');
    }
  });
  it.each(['vendorProject', 'product'])(
    'rejects mark-only %s with field-specific recovery',
    async (field) => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, { [field]: '\u0301\u0302' });
      expect(result.structuredContent).toMatchObject({
        error: {
          data: {
            reason: 'empty_search_text',
            field,
            recovery: { hint: expect.stringContaining(field) },
          },
        },
      });
      expect(contentText(result)).toContain('visible characters');
    },
  );
  it('returns full records and matching text by default', async () => {
    await loadCatalog();
    const result = await runToolContract(searchKevTool, { limit: 1 });
    expect(result.structuredContent).toMatchObject({
      results: [
        {
          cveId: 'CVE-2026-00002',
          shortDescription: 'Acme Gadget contains a privilege escalation vulnerability.',
          requiredAction: 'Apply mitigations per BOD 26-04.',
          references: [{ kind: 'nvd', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-00002' }],
          kevUrl:
            'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-00002',
        },
      ],
      totalCount: 5,
      hasMore: true,
    });
    const text = contentText(result);
    expect(text).toContain('Acme Gadget contains a privilege escalation vulnerability.');
    expect(text).toContain('Apply mitigations per BOD 26-04.');
    expect(text).toContain('https://nvd.nist.gov/vuln/detail/CVE-2026-00002');
    expect(text).toContain(
      'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-00002',
    );
    expect(result.structuredContent).not.toHaveProperty('summaryNote');
    const explicit = await runToolContract(searchKevTool, { limit: 1, detail: 'full' });
    expect(explicit.structuredContent).toEqual(result.structuredContent);
    expect(contentText(explicit)).toBe(contentText(result));
  });

  it('projects a legacy cursor page with the current request detail and limit', async () => {
    await loadCatalog();
    const cursor = Buffer.from(JSON.stringify({ offset: 1, limit: 1 })).toString('base64');
    const summary = await runToolContract(searchKevTool, { cursor, detail: 'summary', limit: 2 });
    const full = await runToolContract(searchKevTool, { cursor, limit: 2 });
    const page = summary.structuredContent as {
      cursor: string;
      results: Array<Record<string, unknown>>;
      summaryNote: string;
    };
    expect(page).toMatchObject({ totalCount: 5, hasMore: true, shown: 2, cap: 2 });
    expect(JSON.parse(Buffer.from(page.cursor, 'base64').toString())).toMatchObject({
      offset: 3,
      limit: 2,
      scope: expect.any(String),
    });
    expect(page.results).toHaveLength(2);
    for (const record of page.results) {
      expect(Object.keys(record).sort()).toEqual([
        'cveId',
        'dateAdded',
        'daysUntilDue',
        'directive',
        'dueDate',
        'forensicTriage',
        'inKev',
        'knownRansomwareCampaignUse',
        'overdue',
        'product',
        'vendorProject',
      ]);
      expect(contentText(summary)).toContain(`### ${record.cveId}`);
      expect(contentText(summary)).toContain(String(record.dueDate));
    }
    expect(full.structuredContent).toMatchObject({
      results: page.results.map((record) => ({ ...record, shortDescription: expect.any(String) })),
      cursor: page.cursor,
      totalCount: 5,
      hasMore: true,
    });
    const summaryText = contentText(summary);
    expect(page.summaryNote).toContain('detail "full"');
    expect(summaryText).toContain(page.summaryNote);
    expect(summaryText).not.toContain('**Required action:**');
    expect(summaryText).not.toContain('**References:**');
    const last = await runToolContract(searchKevTool, { cursor: page.cursor });
    expect(last.structuredContent).toMatchObject({
      results: [
        expect.objectContaining({ requiredAction: expect.any(String) }),
        expect.any(Object),
      ],
      hasMore: false,
    });
    expect(last.structuredContent).not.toHaveProperty('summaryNote');
    expect(last.structuredContent).not.toHaveProperty('notice');
  });

  it('discloses summary on an empty page and rejects an unknown detail', async () => {
    await loadCatalog();
    const empty = await runToolContract(searchKevTool, {
      detail: 'summary',
      cveIdPrefix: 'CVE-2099',
    });
    expect(empty.structuredContent).toMatchObject({ results: [], hasMore: false, totalCount: 0 });
    const { summaryNote } = empty.structuredContent as { summaryNote: string };
    expect(summaryNote).toContain('detail "full"');
    expect(contentText(empty)).toContain(summaryNote);
    const invalid = await runToolContract(searchKevTool, { detail: 'brief' } as unknown as z.input<
      typeof searchKevTool.input
    >);
    expect(invalid.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });
    expect(contentText(invalid)).toContain('detail');
  });

  it('uses effective limits for oversized and resized cursor pages without gaps', async () => {
    await loadCatalog(
      Array.from({ length: 130 }, (_, index) => ({
        ...KEV_RECORDS[0],
        cveID: `CVE-2026-${10000 + index}`,
      })),
    );
    const first = await runToolContract(searchKevTool, { limit: 150 });
    const initial = first.structuredContent as {
      results: Array<{ cveId: string }>;
      cursor: string;
      totalCount: number;
    };
    expect(initial.results).toHaveLength(100);
    expect(initial.totalCount).toBe(135);
    for (const [args, notice] of [
      [
        {},
        'Results capped at 25; showing 25. Follow the cursor for more entries. To return more per page, raise limit up to 100.',
      ],
      [{ limit: 100 }, 'Results capped at 100; showing 100. Follow the cursor for more entries.'],
      [
        { limit: 150 },
        'Results capped at 100; showing 100. Follow the cursor for more entries. Requested limit 150; applied 100.',
      ],
    ] as const) {
      const result = await runToolContract(searchKevTool, args);
      expect(result.structuredContent).toMatchObject({ notice });
      expect(contentText(result)).toContain(notice);
    }
    expect(first.structuredContent).toMatchObject({
      cap: 100,
      shown: 100,
      appliedFilters: { limit: '100' },
    });
    for (const surface of [
      JSON.stringify(first.structuredContent),
      JSON.stringify(first.content),
    ]) {
      expect(surface).toContain('Requested limit 150; applied 100');
      expect(surface).toContain(initial.cursor);
    }
    const larger = await runToolContract(searchKevTool, {
      limit: 5,
      cursor: Buffer.from(JSON.stringify({ offset: 100, limit: 1 })).toString('base64'),
    });
    expect((larger.structuredContent as { results: unknown[] }).results).toHaveLength(5);
    expect(larger.structuredContent).toMatchObject({ cap: 5, shown: 5 });
    const defaultPage = await runToolContract(searchKevTool, { cursor: initial.cursor });
    expect((defaultPage.structuredContent as { results: unknown[] }).results).toHaveLength(25);
    const ids = [...initial.results.map((row) => row.cveId)];
    let cursor: string | undefined = initial.cursor;
    while (cursor) {
      const result = await runToolContract(searchKevTool, { limit: 7, cursor });
      const page = result.structuredContent as {
        results: Array<{ cveId: string }>;
        cursor?: string;
        totalCount: number;
      };
      expect(page.totalCount).toBe(135);
      ids.push(...page.results.map((row) => row.cveId));
      cursor = page.cursor;
    }
    expect(ids).toHaveLength(135);
    expect(new Set(ids).size).toBe(135);
    const past = await runToolContract(searchKevTool, {
      cursor: Buffer.from(JSON.stringify({ offset: 999, limit: 2 })).toString('base64'),
    });
    expect(past.structuredContent).toMatchObject({ results: [], hasMore: false });
    expect(past.structuredContent).not.toHaveProperty('truncated');
    const invalid = await runToolContract(searchKevTool, { cursor: 'invalid' });
    expect(invalid.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(JSON.stringify(invalid.content)).toContain('cursor');
  });

  it('rejects an oversized limit in strict mode before consulting the catalog', async () => {
    vi.stubEnv('CISA_CLAMP_OVERSIZED_INPUTS', 'false');
    resetServerConfig();
    const snapshot = vi.spyOn(getKevCatalog(), 'snapshot');
    try {
      const result = await runToolContract(searchKevTool, { limit: 101 });
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'read_limit_exceeded', retryable: false } },
      });
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ])
        expect(surface).toContain('100');
      expect(snapshot).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
      vi.restoreAllMocks();
      resetServerConfig();
    }
  });
  it('accepts generated and padded integer cursors for the same page', async () => {
    await loadCatalog();
    const first = await runToolContract(searchKevTool, { limit: 1 });
    expect(await runToolContract(searchKevTool, { cursor: '', limit: 1 })).toEqual(first);
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const generated = await runToolContract(searchKevTool, { cursor, limit: 1 });
    const padded = await runToolContract(searchKevTool, {
      cursor: Buffer.from('{"offset":1,"limit":1}').toString('base64'),
      limit: 1,
    });
    expect(generated.structuredContent).toMatchObject({
      results: [{ cveId: 'CVE-2026-00001' }],
      hasMore: true,
    });
    expect(contentText(generated)).toContain('CVE-2026-00001');
    expect(padded.structuredContent).toEqual(generated.structuredContent);
    expect(contentText(padded)).toBe(contentText(generated));
  });

  it('rejects changed cursor filters and sort on both result surfaces', async () => {
    await loadCatalog();
    const first = await runToolContract(searchKevTool, { ransomware: false, limit: 1 });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const recovery =
      'Omit cursor to restart from the first page, or use the cursor with the same filters and sort.';
    for (const query of [
      {},
      { ransomware: true },
      { ransomware: false, sortBy: 'dueDate' },
      { ransomware: false, order: 'asc' },
    ] as const) {
      const result = await runToolContract(searchKevTool, { ...query, cursor });
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: {
          code: JsonRpcErrorCode.InvalidParams,
          data: { reason: 'invalid_cursor', recovery: { hint: recovery } },
        },
      });
      expect(contentText(result)).toContain(recovery);
      expect(JSON.stringify(result)).not.toContain(cursor);
    }
  });

  it('continues equivalent normalized KEV filters with the current output detail', async () => {
    await loadCatalog();
    const first = await runToolContract(searchKevTool, {
      cwe: 'cwe-20',
      cveIdPrefix: ' cve-2026 ',
      nameContains: 'remote vulnerability',
      detail: 'summary',
      limit: 1,
    });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const second = await runToolContract(searchKevTool, {
      cwe: ' CWE-20 ',
      cveIdPrefix: 'CVE-2026',
      nameContains: ' Vulnerability, Rémote remote ',
      sortBy: 'dateAdded',
      order: 'desc',
      cursor,
    });
    expect(second.structuredContent).toMatchObject({
      results: [{ cveId: 'CVE-2026-00005', requiredAction: 'Apply mitigations per BOD 26-04.' }],
      hasMore: false,
      totalCount: 2,
    });
    expect(contentText(second)).toContain('Apply mitigations per BOD 26-04.');
  });

  it.each([
    { offset: 1.5, limit: 1 },
    { offset: 1, limit: 1.5 },
    { offset: Number.MAX_SAFE_INTEGER + 1, limit: 1 },
    { offset: 1, limit: Number.MAX_SAFE_INTEGER + 1 },
    { offset: 1, limit: 1, scope: null },
  ])('rejects a malformed cursor state %j', async (state) => {
    await loadCatalog();
    const cursor = Buffer.from(JSON.stringify(state)).toString('base64');
    const result = await runToolContract(searchKevTool, { cursor, limit: 1 });
    const recovery =
      'Omit cursor to restart from the first page, or use the cursor with the same filters and sort.';
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.InvalidParams,
        data: {
          reason: 'invalid_cursor',
          recovery: { hint: recovery },
        },
      },
    });
    expect(contentText(result)).toContain(recovery);
    expect(result.structuredContent).not.toHaveProperty('error.data.cursor');
    expect(contentText(result)).not.toContain(cursor);
  });

  it('uses the current limit rather than the cursor page size', async () => {
    await loadCatalog();
    const cursor = Buffer.from(JSON.stringify({ offset: 1, limit: 2 })).toString('base64');
    const result = await runToolContract(searchKevTool, { cursor, limit: 1 });
    expect(result.structuredContent).toMatchObject({
      results: [expect.any(Object)],
      shown: 1,
      cap: 1,
    });
    expect((result.structuredContent as { results: unknown[] }).results).toHaveLength(1);
    expect(JSON.stringify(result.content)).toContain('1 KEV entries on this page');
  });

  it('accepts oversized limits up to the hard ceiling', async () => {
    await loadCatalog();
    const result = await runToolContract(searchKevTool, { limit: 101 });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({ appliedFilters: { limit: '100' } });
    expect(searchKevTool.input.safeParse({ limit: 1001 }).success).toBe(false);
  });
  beforeEach(() => {
    resetKevCatalog();
    initKevCatalog({
      refreshCron: '*/30 * * * *',
      timeoutMs: 5000,
      now: () => new Date('2026-09-10T00:00:00Z'),
    });
  });

  afterEach(() => {
    resetKevCatalog();
    resetKevHistory();
  });

  it('AND-combines filters and paginates with cursor + hasMore', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({
      vendorProject: 'acme',
      limit: 1,
      sortBy: 'dateAdded',
      order: 'asc',
    });
    const page1 = await searchKevTool.handler(input, ctx);
    expect(page1.results).toHaveLength(1);
    expect(page1.hasMore).toBe(true);
    expect(page1.cursor).toBeDefined();

    const enrichment1 = getEnrichment(ctx);
    expect(enrichment1.totalCount).toBe(2);
    expect(enrichment1.truncated).toBe(true);
    expect(enrichment1.shown).toBe(1);
    expect(enrichment1.cap).toBe(1);

    const ctx2 = createMockContext({ errors: searchKevTool.errors });
    const page2Input = searchKevTool.input.parse({
      vendorProject: 'acme',
      limit: 1,
      sortBy: 'dateAdded',
      order: 'asc',
      cursor: page1.cursor,
    });
    const page2 = await searchKevTool.handler(page2Input, ctx2);
    expect(page2.results).toHaveLength(1);
    expect(page2.hasMore).toBe(false);
    expect(page2.cursor).toBeUndefined();
  });

  it('content[] and structuredContent carry the same fields', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({ vendorProject: 'acme', limit: 25 });
    const result = await searchKevTool.handler(input, ctx);
    const text = firstText(searchKevTool.format?.(result));
    for (const record of result.results) {
      expect(text).toContain(record.cveId);
      expect(text).toContain(record.vulnerabilityName as string);
    }
  });

  it('echoes appliedFilters, catalog, and asOf on every call', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({ cwe: 'CWE-20' });
    await searchKevTool.handler(input, ctx);
    const enrichment = getEnrichment(ctx);
    expect(enrichment.appliedFilters).toMatchObject({
      cwe: 'CWE-20',
      sortBy: 'dateAdded',
      order: 'desc',
    });
    expect(enrichment.catalog).toMatchObject({ catalogVersion: '2026.09.18' });
    expect(enrichment.asOf).toBe('2026-09-10');
  });

  it('emits snapshotCaveat pointing dateAddedFrom callers to changedFrom/changedTo', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({ dateAddedFrom: '2026-01-01' });
    await searchKevTool.handler(input, ctx);
    const enrichment = getEnrichment(ctx);
    expect(enrichment.snapshotCaveat).toContain('changedFrom');
    expect(enrichment.snapshotCaveat).toContain('changedTo');
    expect(enrichment.snapshotCaveat).not.toContain('no per-record modified timestamp');
  });

  it('does not emit snapshotCaveat when dateAddedFrom is unset', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({});
    await searchKevTool.handler(input, ctx);
    expect(getEnrichment(ctx).snapshotCaveat).toBeUndefined();
  });

  it('throws invalid_date_range when dateAddedFrom is later than dateAddedTo', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({
      dateAddedFrom: '2026-09-10',
      dateAddedTo: '2026-09-01',
    });
    await expect(searchKevTool.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'invalid_date_range' },
    });
  });

  it('throws invalid_date_range when dueAfter is later than dueBefore', async () => {
    await loadCatalog();
    const ctx = createMockContext({ errors: searchKevTool.errors });
    const input = searchKevTool.input.parse({ dueAfter: '2026-09-10', dueBefore: '2026-09-01' });
    await expect(searchKevTool.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'invalid_date_range' },
    });
  });

  it('throws catalog_unavailable when no snapshot is held and the fetch fails', async () => {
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
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({});
      await expect(searchKevTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'catalog_unavailable' },
      });
    } finally {
      http.restore();
    }
  }, 20000);

  describe('zero-hit notice fragments', () => {
    it.each(['vendorProject', 'product', 'nameContains'] as const)(
      'echoes %s literally in both filters and notices',
      async (key) => {
        await loadCatalog([{ ...KEV_RECORDS[0], cveID: 'CVE-2026-55555', [key]: 'Maple *label*' }]);
        const value = 'Maple *probe*';
        const result = await runToolContract(searchKevTool, { [key]: value });
        expect(result.structuredContent).toMatchObject({
          results: [],
          appliedFilters: { [key]: value },
          notice: expect.stringContaining(`${key}=${value}`),
        });
        const html = markdownHtml(contentText(result));
        expect(html.split(`${key}=${value}`)).toHaveLength(3);
        if (key !== 'nameContains') {
          expect(result.structuredContent).toHaveProperty(
            'notice',
            expect.stringContaining('Maple *label*'),
          );
          expect(html).toContain('Maple *label*');
        }
      },
    );

    it('ranks exact vendor labels by distinct shared tokens, scope count, then label', async () => {
      await loadCatalog(
        ['Acme Maple Maple', 'Acmecorp', 'Blue Acme', 'Ácme-Maple', 'Zebra Maple'].map(
          (vendorProject, index) => ({
            ...KEV_RECORDS[0],
            cveID: `CVE-2026-0010${index}`,
            vendorProject,
          }),
        ),
      );
      const result = await runToolContract(searchKevTool, { vendorProject: 'Ácme Maple extra' });
      const expected =
        'Catalog-wide vendorProject suggestions (entries per label): "Acme Maple Maple" (1), "Ácme-Maple" (1), "Acme Corp" (2), "Blue Acme" (1), "Zebra Maple" (1).';
      expect(result.structuredContent).toMatchObject({
        totalCount: 0,
        results: [],
        hasMore: false,
        notice: expect.stringContaining(expected),
      });
      expect(contentText(result)).toContain(expected);
    });

    it('counts products against the intersection of all remaining filters', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        vendorProject: 'acme',
        product: 'Gadget Widget Server',
        cwe: 'CWE-20',
      });
      const expected = 'Filtered product suggestions (entries per label): "Widget Pro" (1).';
      expect(result.structuredContent).toMatchObject({
        totalCount: 0,
        notice: expect.stringContaining(expected),
      });
      expect(contentText(result)).toContain(expected);
      expect(contentText(result)).toContain('Dropping product restores 1 entry.');
    });

    it('falls back to catalog-wide suggestions independently for both unknown labels', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        vendorProject: 'acme enterprise',
        product: 'gadget deluxe',
      });
      for (const expected of [
        'Catalog-wide vendorProject suggestions (entries per label): "Acme Corp" (2).',
        'Catalog-wide product suggestions (entries per label): "Gadget" (1).',
      ]) {
        expect(result.structuredContent).toHaveProperty(
          'notice',
          expect.stringContaining(expected),
        );
        expect(contentText(result)).toContain(expected);
      }
    });

    it.each(['--', '漏洞', 'nonexistent-vendor'])(
      'offers nameContains when %j shares no whole token with a published label',
      async (vendorProject) => {
        await loadCatalog();
        const result = await runToolContract(searchKevTool, { vendorProject });
        const expected =
          'No vendorProject label shares a whole token across the catalog. Drop vendorProject and try nameContains.';
        expect(result.isError).toBeFalsy();
        expect(result.structuredContent).toMatchObject({
          totalCount: 0,
          notice: expect.stringContaining(expected),
        });
        expect(contentText(result)).toContain(expected);
      },
    );

    it('keeps suggestions scoped when the remaining filters match but their labels share no token', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        vendorProject: 'OldVendor',
        product: 'gadget deluxe',
      });
      const expected =
        'No product label shares a whole token among entries matching the other filters. Drop product and try nameContains.';
      expect(result.structuredContent).toHaveProperty('notice', expect.stringContaining(expected));
      expect(contentText(result)).toContain(expected);
    });

    const makeLabelRecords = (count: number) =>
      Array.from({ length: count }, (_, i) => ({
        ...KEV_RECORDS[0],
        cveID: `CVE-2026-${String(20000 + i)}`,
        vendorProject: `Vendor Alpha ${String(i + 1).padStart(2, '0')}`,
        product: `Windows Server Edition ${String(i + 1).padStart(2, '0')}`,
      }));

    it('keeps label suggestions uncapped with no overflow sentence when total is 10', async () => {
      await loadCatalog(makeLabelRecords(10));
      const ten = await runToolContract(searchKevTool, { product: 'Windows Missing' });
      const tenNotice = (ten.structuredContent as { notice: string }).notice;
      expect(tenNotice).toContain('Windows Server Edition 10');
      expect(tenNotice).not.toContain('more label');
      expect(contentText(ten)).toContain(tenNotice);
    });

    it('caps label suggestions at 10 with singular overflow when total is 11', async () => {
      await loadCatalog(makeLabelRecords(11));
      const eleven = await runToolContract(searchKevTool, { product: 'Windows Missing' });
      const elevenNotice = (eleven.structuredContent as { notice: string }).notice;
      expect(elevenNotice).toContain(
        '1 more label shares a word; search a shorter part of the name (a model or family word) to match it.',
      );
      expect(elevenNotice).not.toContain('Windows Server Edition 11');
      expect(contentText(eleven)).toContain(elevenNotice);
      expect(markdownHtml(contentText(eleven))).toContain('1 more label shares a word');
    });

    it('caps vendorProject and product independently at 10 with plural overflow when both miss', async () => {
      await loadCatalog(makeLabelRecords(13));
      const both = await runToolContract(searchKevTool, {
        vendorProject: 'Vendor Missing',
        product: 'Windows Missing',
      });
      const bothNotice = (both.structuredContent as { notice: string }).notice;
      expect(bothNotice).toContain(
        '3 more labels share a word; search a shorter part of the name to match them.',
      );
      expect(bothNotice).toContain(
        '3 more labels share a word; search a shorter part of the name (a model or family word) to match them.',
      );
      expect(bothNotice).not.toContain('Vendor Alpha 11');
      expect(bothNotice).not.toContain('Windows Server Edition 11');
      expect(contentText(both)).toContain(bothNotice);
      expect(markdownHtml(contentText(both))).toContain('3 more labels share a word');
    });

    it('applies <= 3-char word/CamelCase boundary and singular/plural matching in nameContains', async () => {
      await loadCatalog([
        {
          ...KEV_RECORDS[0],
          cveID: 'CVE-2026-30001',
          vulnerabilityName: 'Apple iOS Buffer Overflow (RCE)',
          shortDescription: 'Remote code execution via API bypass in database release.',
        },
        {
          ...KEV_RECORDS[0],
          cveID: 'CVE-2026-30002',
          vulnerabilityName: 'Resource Commerce FortiOS iPadOS',
          shortDescription: 'Rapid escaping in JavaScript WhatsApp and WordPress.',
        },
      ]);
      const idsOf = async (nameContains: string) =>
        (
          (await runToolContract(searchKevTool, { nameContains })).structuredContent as {
            results: Array<{ cveId: string }>;
          }
        ).results
          .map((r) => r.cveId)
          .filter((id) => id.startsWith('CVE-2026-300'));

      expect(await idsOf('RCE')).toEqual(['CVE-2026-30001']);
      expect(await idsOf('iOS')).toEqual(['CVE-2026-30001']);
      expect(await idsOf('dos')).toEqual([]);
      expect(await idsOf('rdp')).toEqual([]);
      expect(await idsOf('buffer overflows')).toEqual(['CVE-2026-30001']);
      expect(await idsOf('databases')).toEqual(['CVE-2026-30001']);
      expect(await idsOf('bypasses')).toEqual(['CVE-2026-30001']);
      expect(await idsOf('apis')).toEqual(['CVE-2026-30001']);
      expect(await idsOf('scripts')).toEqual([]);
      expect(await idsOf('apps')).toEqual([]);

      /* nameContains description documents both the <=3-char boundary rule and singular/plural matching. */
      const nameDesc = searchKevTool.input.shape.nameContains.description;
      expect(nameDesc).toContain('3 or fewer characters');
      expect(nameDesc).toContain('CamelCase');
      expect(nameDesc).toContain('singular and plural');
    });

    it('cwe matching nothing: explains the empty-cwes exclusion with figures from the loaded snapshot', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ cwe: 'CWE-9999' });
      await searchKevTool.handler(input, ctx);
      /* The fixture catalog holds five entries, one of them with an empty cwes array. */
      expect(getEnrichment(ctx).notice).toContain(
        'No KEV entry carries CWE-9999. 1 of 5 entries carry an empty cwes array',
      );
    });

    it('cwe matching on its own is not blamed when another filter narrows to zero', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ cwe: 'CWE-20', cveIdPrefix: 'CVE-2099' });
      await searchKevTool.handler(input, ctx);
      const notice = getEnrichment(ctx).notice as string;
      expect(notice).toContain('cveIdPrefix=CVE-2099 matches no entry on its own');
      expect(notice).not.toContain('No KEV entry carries');
    });

    it('vendorProject matching on its own is not blamed; the filters whose removal restores results are named with counts', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      /* Acme alone: 2. Gadget alone: 1. Forensic triage alone: 1. Together: 0. */
      const input = searchKevTool.input.parse({
        vendorProject: 'Acme',
        product: 'Gadget',
        forensicTriage: true,
      });
      await searchKevTool.handler(input, ctx);
      const notice = getEnrichment(ctx).notice as string;
      expect(notice).not.toContain('free-text labels');
      expect(notice).toContain('dropping product restores 1 entry');
      expect(notice).toContain('dropping forensicTriage restores 1 entry');
      expect(notice).not.toContain('dropping vendorProject');
    });

    it('overdue narrowing a vendor to zero is named as the filter to drop', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ vendorProject: 'OldVendor', overdue: false });
      await searchKevTool.handler(input, ctx);
      const notice = getEnrichment(ctx).notice as string;
      expect(notice).toContain('dropping overdue restores 1 entry');
      expect(notice).not.toContain('free-text labels');
    });

    it('says no single filter explains the miss when no one removal restores a result', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      /* Each matches alone; every pair is still disjoint. */
      const input = searchKevTool.input.parse({
        vendorProject: 'OldVendor',
        cveIdPrefix: 'CVE-2026',
        directive: 'none',
      });
      await searchKevTool.handler(input, ctx);
      expect(getEnrichment(ctx).notice).toContain('no single filter explains the miss');
    });

    it('directive BOD 26-04 with an earlier window: names the earliest BOD 26-04 addition in the snapshot', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({
        directive: 'BOD 26-04',
        dateAddedTo: '2020-01-01',
      });
      await searchKevTool.handler(input, ctx);
      expect(getEnrichment(ctx).notice).toContain(
        'Entries citing BOD 26-04 were added from 2026-01-01 through 2026-09-05',
      );
    });

    it('directive window fragment follows the snapshot, not a fixed 2026 threshold', async () => {
      await loadCatalog([
        {
          cveID: 'CVE-2025-00006',
          vendorProject: 'Early Adopter',
          product: 'Preview',
          vulnerabilityName: 'Preview Build Flaw',
          dateAdded: '2025-12-15',
          shortDescription: 'Preview contains a flaw.',
          requiredAction: 'Apply mitigations per BOD 26-04.',
          dueDate: '2025-12-18',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'No',
          notes: 'https://nvd.nist.gov/vuln/detail/CVE-2025-00006',
          cwes: ['CWE-20'],
        },
      ]);
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({
        directive: 'BOD 26-04',
        dateAddedTo: '2025-12-01',
      });
      await searchKevTool.handler(input, ctx);
      const notice = getEnrichment(ctx).notice as string;
      expect(notice).toContain('added from 2025-12-15');
      expect(notice).not.toContain('begin in 2026');
    });

    it('overdue true with a dueAfter on or after asOf: flags the contradiction against the echoed asOf', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      /* asOf is 2026-09-10 (injected clock); the wall clock is later. CVE-2026-00002 is due 2026-09-19. */
      const input = searchKevTool.input.parse({ overdue: true, dueAfter: '2026-09-15' });
      await searchKevTool.handler(input, ctx);
      const enrichment = getEnrichment(ctx);
      expect(enrichment.asOf).toBe('2026-09-10');
      expect(enrichment.notice).toContain('contradictory');
      expect(enrichment.notice).toContain('2026-09-10');
    });

    it('overdue true with a far-future dueAfter: names dueAfter and flags the contradiction', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ overdue: true, dueAfter: '2099-01-01' });
      await searchKevTool.handler(input, ctx);
      const notice = getEnrichment(ctx).notice as string;
      expect(notice).toContain('contradictory');
      expect(notice).toContain('dueAfter=2099-01-01 matches no entry on its own');
    });

    it('a single filter that matches nothing is named', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ cveIdPrefix: 'CVE-2099' });
      await searchKevTool.handler(input, ctx);
      expect(getEnrichment(ctx).notice).toContain(
        'cveIdPrefix=CVE-2099 matches no entry on its own',
      );
    });

    it('beside other filters, says how many entries dropping the filter that matches nothing restores', async () => {
      await loadCatalog();
      /* cwe CWE-20 alone matches CVE-2026-00001 and CVE-2026-00005. */
      const result = await runToolContract(searchKevTool, {
        cwe: 'CWE-20',
        cveIdPrefix: 'CVE-2099',
      });
      const notice = (result.structuredContent as { notice: string }).notice;
      expect(notice).toContain(
        'cveIdPrefix=CVE-2099 matches no entry on its own — relax or drop it. Dropping cveIdPrefix restores 2 entries.',
      );
      expect(contentText(result)).toContain(notice);
    });

    it('says dropping the filter that matches nothing restores nothing when the other filters also miss together', async () => {
      await loadCatalog();
      /* OldVendor alone: 1, Gadget alone: 1, together: 0 — dropping cveIdPrefix restores nothing. */
      const result = await runToolContract(searchKevTool, {
        cveIdPrefix: 'CVE-2099',
        vendorProject: 'OldVendor',
        product: 'Gadget',
      });
      const notice = (result.structuredContent as { notice: string }).notice;
      expect(notice).toContain(
        'Dropping cveIdPrefix alone restores nothing: the other filters match no entry together either.',
      );
      expect(contentText(result)).toContain(notice);
    });

    it('names both unmatched label filters and gives guidance for each', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ vendorProject: 'zzzz', product: 'qqqq' });
      await searchKevTool.handler(input, ctx);
      const notice = getEnrichment(ctx).notice as string;
      expect(notice).toContain('vendorProject=zzzz matches no entry on its own.');
      expect(notice).toContain('Drop vendorProject and try nameContains.');
      expect(notice).toContain('product=qqqq matches no entry on its own.');
      expect(notice).toContain('Drop product and try nameContains.');
      expect(notice).not.toContain('Dropping');
    });

    it('computes the per-filter counts only on a zero-hit result', async () => {
      await loadCatalog();
      const spy = vi.spyOn(getKevCatalog(), 'filterCounts');
      await searchKevTool.handler(
        searchKevTool.input.parse({ vendorProject: 'acme' }),
        createMockContext({ errors: searchKevTool.errors }),
      );
      expect(spy).not.toHaveBeenCalled();
      await searchKevTool.handler(
        searchKevTool.input.parse({ vendorProject: 'acme', cveIdPrefix: 'CVE-2019' }),
        createMockContext({ errors: searchKevTool.errors }),
      );
      expect(spy).toHaveBeenCalledTimes(1);
    });

    it('reaches both surfaces through the assembled result', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        cwe: 'CWE-20',
        cveIdPrefix: 'CVE-2099',
      });
      const structured = result.structuredContent as { totalCount: number; notice: string };
      expect(structured.totalCount).toBe(0);
      expect(structured.notice).toContain('cveIdPrefix=CVE-2099 matches no entry on its own');
      expect(contentText(result)).toContain(structured.notice);
    });
  });

  describe('non-empty results', () => {
    it('carry no zero-hit notice and guide callers to the next page', async () => {
      await loadCatalog();
      const whole = await runToolContract(searchKevTool, { vendorProject: 'acme' });
      expect((whole.structuredContent as { notice?: string }).notice).toBeUndefined();

      const paged = await runToolContract(searchKevTool, { vendorProject: 'acme', limit: 1 });
      expect((paged.structuredContent as { notice?: string }).notice).toMatchInlineSnapshot(
        `"Results capped at 1; showing 1. Follow the cursor for more entries. To return more per page, raise limit up to 100."`,
      );
    });
  });

  describe('vendor and product substring filters', () => {
    it.each([
      ['vendorProject', ' \taCmE Corp\n', 'aCmE Corp', ['CVE-2026-00002', 'CVE-2026-00001']],
      ['product', '\tWidget Pro \n', 'Widget Pro', ['CVE-2026-00001']],
    ] as const)(
      'trims %s before matching and echoes it on both surfaces',
      async (key, value, canonical, ids) => {
        await loadCatalog();
        const result = await runToolContract(searchKevTool, { [key]: value });
        const data = result.structuredContent as {
          appliedFilters: Record<string, string>;
          results: Array<{ cveId: string }>;
        };
        expect(data.results.map((record) => record.cveId)).toEqual(ids);
        expect(data.appliedFilters[key]).toBe(canonical);
        expect(contentText(result)).toContain(`${key}=${canonical}`);
      },
    );

    it.each([
      ['vendorProject', ' \t '],
      ['vendorProject', ' A '],
      ['product', '\n  '],
      ['product', ' G\t'],
    ] as const)(
      'rejects %s %j below the trimmed minimum before reading the catalog',
      async (key, value) => {
        await loadCatalog();
        const snapshot = vi.spyOn(getKevCatalog(), 'snapshot');
        try {
          const result = await runToolContract(searchKevTool, { [key]: value });
          expect(result.structuredContent).toMatchObject({
            error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
          });
          expect(contentText(result)).toContain(key);
          expect(snapshot).not.toHaveBeenCalled();
        } finally {
          snapshot.mockRestore();
        }
      },
    );

    it.each([
      ['vendorProject', 'aCmE Corp', ['CVE-2026-00002', 'CVE-2026-00001']],
      ['product', 'wIdGeT Pro', ['CVE-2026-00001']],
      ['product', 'Widget  Pro', []],
      ['product', '%_', []],
    ] as const)('preserves literal case-insensitive %s %j matching', async (key, value, ids) => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, { [key]: value });
      const data = result.structuredContent as { results: Array<{ cveId: string }> };
      expect(data.results.map((record) => record.cveId)).toEqual(ids);
    });
  });

  describe('cwe and cveIdPrefix case and whitespace', () => {
    type Structured = { appliedFilters: Record<string, string>; results: Array<{ cveId: string }> };
    const run = (args: Record<string, string>) =>
      runToolContract(searchKevTool, args as z.input<typeof searchKevTool.input>);

    it.each([
      ['cwe', 'CWE-79', ['CVE-2019-00004']],
      ['cwe', 'CWE-20', ['CVE-2026-00001', 'CVE-2026-00005']],
      ['cveIdPrefix', 'CVE-2026', ['CVE-2026-00002', 'CVE-2026-00001', 'CVE-2026-00005']],
    ])('%s %s in canonical form matches its entries', async (key, value, expected) => {
      await loadCatalog();
      const result = await run({ [key]: value });
      const structured = result.structuredContent as Structured;
      expect(structured.results.map((record) => record.cveId)).toEqual(expected);
      expect(structured.appliedFilters[key]).toBe(value);
    });

    it.each([
      ['cwe', ' cwe-79 ', 'CWE-79'],
      ['cwe', 'cwe_79', 'CWE-79'],
      ['cveIdPrefix', 'CVE-2026-', 'CVE-2026'],
      ['cwe', 'cwe-20\n', 'CWE-20'],
      ['cveIdPrefix', 'cve-2026\t', 'CVE-2026'],
      ['cveIdPrefix', ' Cve-2019 ', 'CVE-2019'],
    ])(
      '%s %j returns what %s returns and echoes the canonical form on both surfaces',
      async (key, variant, canonical) => {
        await loadCatalog();
        const expected = (await run({ [key]: canonical })).structuredContent as Structured;
        const result = await run({ [key]: variant });
        expect(result.isError).toBeFalsy();
        const structured = result.structuredContent as Structured;
        expect(structured.results.length).toBeGreaterThan(0);
        expect(structured.results).toEqual(expected.results);
        expect(structured.appliedFilters[key]).toBe(canonical);
        expect(contentText(result)).toContain(`${key}=${canonical}`);
      },
    );

    it.each([
      ['cwe', 'cwe__'],
      ['cwe', '79'],
      ['cwe', '   '],
      ['cveIdPrefix', 'CVE-26'],
      ['cveIdPrefix', 'cve-2026-1'],
      ['cveIdPrefix', ' '],
    ])('%s %j still fails the pattern as InvalidParams', async (key, value) => {
      await loadCatalog();
      const result = await run({ [key]: value });
      expect(result.isError).toBe(true);
      const structured = result.structuredContent as { error: { code: number } };
      expect(structured.error.code).toBe(JsonRpcErrorCode.InvalidParams);
      expect(contentText(result)).toContain(key);
    });
  });

  describe('nameContains with a word it cannot match', () => {
    type Structured = {
      cap?: number;
      hasMore: boolean;
      notice?: string;
      results: Array<{ cveId: string }>;
      shown?: number;
      totalCount: number;
      truncated?: boolean;
    };
    const run = (args: z.input<typeof searchKevTool.input>) => runToolContract(searchKevTool, args);
    const DROPPED = (words: string, searched: string) =>
      `nameContains dropped the characters of ${words} outside the letters a-z and the digits 0-9 — matching folds case and accents and keeps only those, so the dropped characters can never match. Searched for: ${searched}.`;

    it('names a Latin letter outside the fold table (ƒ) without calling it outside the Latin alphabet', async () => {
      await loadCatalog();
      const structured = (await run({ nameContains: 'ƒoo widget' }))
        .structuredContent as Structured;
      expect(structured.notice).toContain(DROPPED('"ƒoo"', 'oo widget'));
      expect(structured.notice).not.toContain('Latin');
    });

    describe('letters NFKD cannot fold, spelled the Latin-ASCII way on both sides', () => {
      const STRASSE_RECORD = {
        cveID: 'CVE-2026-00020',
        vendorProject: 'Hafen',
        product: 'Leitstand',
        vulnerabilityName: 'Hafen Straße Leitstand Command Injection',
        dateAdded: '2026-09-05',
        shortDescription: 'The Straße gateway of the Leitstand passes input to a shell.',
        requiredAction: 'Apply updates per vendor instructions.',
        dueDate: '2026-09-19',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
        notes: 'https://nvd.nist.gov/vuln/detail/CVE-2026-00020',
        cwes: ['CWE-78'],
      };
      const ADMINISTRATOR_RECORD = {
        ...STRASSE_RECORD,
        cveID: 'CVE-2026-00021',
        vulnerabilityName: 'Hafen Leitstand Administrator Bypass',
        shortDescription: 'An administrator interface is exposed before login.',
        notes: 'https://nvd.nist.gov/vuln/detail/CVE-2026-00021',
      };

      it.each(['Straße', 'strasse', 'STRASSE', 'STRAẞE'])(
        '%j matches the record that spells Straße, and only that one, with no notice',
        async (nameContains) => {
          await loadCatalog([STRASSE_RECORD, ADMINISTRATOR_RECORD]);
          const result = await run({ nameContains });
          const structured = result.structuredContent as Structured;
          expect(structured.results.map((record) => record.cveId)).toEqual(['CVE-2026-00020']);
          expect(structured.notice).toBeUndefined();
          expect(contentText(result)).toContain('CVE-2026-00020');
        },
      );

      it.each([
        ['Ærø', 'aero'],
        ['Øre', 'ore'],
      ])('%j searches what %j searches, and names no dropped word', async (nameContains, ascii) => {
        await loadCatalog([STRASSE_RECORD, ADMINISTRATOR_RECORD]);
        const expected = (await run({ nameContains: ascii })).structuredContent as Structured;
        const structured = (await run({ nameContains })).structuredContent as Structured;
        expect(structured.results).toEqual(expected.results);
        expect(structured.totalCount).toBe(expected.totalCount);
        expect(structured.notice ?? '').not.toContain('dropped the characters');
      });

      it('Ærø no longer matches every entry through a lone r', async () => {
        await loadCatalog([STRASSE_RECORD, ADMINISTRATOR_RECORD]);
        const structured = (await run({ nameContains: 'Ærø' })).structuredContent as Structured;
        expect(structured.totalCount).toBe(0);
        expect(structured.notice).toBe(
          'nameContains=Ærø matches no entry on its own — relax or drop it.',
        );
      });

      it('a word in another script beside a folded word is still named as dropped', async () => {
        await loadCatalog([STRASSE_RECORD]);
        const structured = (await run({ nameContains: '漏洞 Straße' }))
          .structuredContent as Structured;
        expect(structured.results.map((record) => record.cveId)).toEqual(['CVE-2026-00020']);
        expect(structured.notice).toBe(DROPPED('"漏洞"', 'strasse'));
      });
    });

    it('searches the surviving token, returns what that token alone returns, and names what was dropped and searched on both surfaces', async () => {
      await loadCatalog();
      const plain = (await run({ nameContains: 'widget' })).structuredContent as Structured;
      const result = await run({ nameContains: '漏洞 widget' });
      const structured = result.structuredContent as Structured;
      expect(structured.results).toEqual(plain.results);
      expect(structured.results.map((record) => record.cveId)).toEqual(['CVE-2026-00001']);
      expect(structured.totalCount).toBe(1);
      expect(structured.notice).toBe(DROPPED('"漏洞"', 'widget'));
      expect(contentText(result)).toContain(DROPPED('"漏洞"', 'widget'));
    });

    it('names every dropped word, including one only partly outside the Latin alphabet', async () => {
      await loadCatalog();
      const structured = (await run({ nameContains: 'ΑΘΗΝΑ acme ١٢٣' }))
        .structuredContent as Structured;
      expect(structured.totalCount).toBe(2);
      expect(structured.notice).toBe(DROPPED('"ΑΘΗΝΑ", "١٢٣"', 'acme'));
    });

    it.each([
      ['Latin only', 'widget pro'],
      ['accented Latin, which folds', 'Wídget Pró'],
      ['punctuation, which is not a letter or digit', 'widget -- pro!'],
    ])('%s raises no notice', async (_label, nameContains) => {
      await loadCatalog();
      const structured = (await run({ nameContains })).structuredContent as Structured;
      expect(structured.results.map((record) => record.cveId)).toEqual(['CVE-2026-00001']);
      expect(structured.notice).toBeUndefined();
    });

    it('on a zero-hit search, keeps the zero-hit explanation beside the dropped-word notice', async () => {
      await loadCatalog();
      const result = await run({ nameContains: '漏洞 nonexistentword' });
      const structured = result.structuredContent as Structured;
      expect(structured.totalCount).toBe(0);
      expect(structured.notice).toContain(DROPPED('"漏洞"', 'nonexistentword'));
      expect(structured.notice).toContain(
        'nameContains=漏洞 nonexistentword matches no entry on its own',
      );
      expect(contentText(result)).toContain(structured.notice as string);
    });

    it('on a capped page, keeps the truncation disclosure beside the dropped-word notice', async () => {
      await loadCatalog();
      /* "remote" names two fixture entries; the cap is one. */
      const result = await run({ nameContains: 'remote 漏洞', limit: 1 });
      const structured = result.structuredContent as Structured;
      expect(structured).toMatchObject({ truncated: true, shown: 1, cap: 1, totalCount: 2 });
      expect(structured.notice).toBe(
        `Results capped at 1; showing 1. Follow the cursor for more entries. To return more per page, raise limit up to 100. ${DROPPED('"漏洞"', 'remote')}`,
      );
      expect(contentText(result)).toContain(structured.notice as string);
    });

    it('on the last page past the cap, still names what was dropped', async () => {
      await loadCatalog();
      const first = (await run({ nameContains: 'remote 漏洞', limit: 1 }))
        .structuredContent as Structured & { cursor?: string };
      const last = (await run({ nameContains: 'remote 漏洞', limit: 1, cursor: first.cursor }))
        .structuredContent as Structured;
      expect(last.hasMore).toBe(false);
      expect(last.truncated).toBeUndefined();
      expect(last.results).toHaveLength(1);
      expect(last.notice).toBe(DROPPED('"漏洞"', 'remote'));
    });
  });

  describe('nameContains with no searchable token', () => {
    it.each([
      ['punctuation', '--'],
      ['whitespace', '  '],
      ['dashes', '——'],
      ['symbols', '$$'],
      ['CJK', '漏洞'],
    ])(
      '%s fails as empty_search_text with its recovery hint on both surfaces',
      async (_label, nameContains) => {
        await loadCatalog();
        const result = await runToolContract(searchKevTool, { nameContains });
        expect(result.isError).toBe(true);
        const text = contentText(result);
        expect(text).toContain('nameContains holds no searchable token');
        expect(text).toContain(
          'Put at least one word or number in nameContains that uses the letters a-z, accented or not, or the digits 0-9',
        );
        expect(text).not.toContain('Latin');
        const structured = result.structuredContent as {
          error: { code: number; data: { reason: string } };
        };
        expect(structured.error.code).toBe(JsonRpcErrorCode.ValidationError);
        expect(structured.error.data.reason).toBe('empty_search_text');
      },
    );

    it('keeps the 512-unit boundary and gives non-retryable recovery for longer searches', async () => {
      await loadCatalog();
      const nameContains = 'a'.repeat(512);
      const accepted = await runToolContract(searchKevTool, { nameContains });
      expect(accepted.structuredContent).toMatchObject({ results: [], totalCount: 0 });
      const rejected = await runToolContract(searchKevTool, { nameContains: `${nameContains}b` });
      expect(rejected.structuredContent).toMatchObject({
        error: {
          code: JsonRpcErrorCode.ValidationError,
          data: {
            reason: 'search_text_too_long',
            retryable: false,
            field: 'nameContains',
            recovery: { hint: expect.stringContaining('Shorten nameContains') },
          },
        },
      });
      expect(contentText(rejected)).toContain('Shorten nameContains to at most 512');
    });

    it('checks the length ceiling first', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ nameContains: '-'.repeat(600) });
      await expect(searchKevTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'search_text_too_long' },
      });
    });

    it.each([
      ['a number', '44228', 'CVE-2021-44228'],
      ['an accented word', 'Café', 'CVE-2024-00008'],
      ['a word followed by punctuation', 'siemens --', 'CVE-2024-00007'],
    ])('%s still searches', async (_label, nameContains, expected) => {
      await loadCatalog([
        {
          cveID: 'CVE-2021-44228',
          vendorProject: 'Apache',
          product: 'Log4j2',
          vulnerabilityName: 'Apache Log4j2 Remote Code Execution',
          dateAdded: '2021-12-10',
          shortDescription: 'Log4j2 JNDI features (CVE-2021-44228) allow remote code execution.',
          requiredAction: 'Apply updates per vendor instructions.',
          dueDate: '2021-12-24',
          knownRansomwareCampaignUse: 'Known',
          forensicTriage: 'No',
          notes: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',
          cwes: ['CWE-20'],
        },
        {
          cveID: 'CVE-2024-00007',
          vendorProject: 'Siemens',
          product: 'SIMATIC',
          vulnerabilityName: 'Siemens SIMATIC Improper Authentication',
          dateAdded: '2024-03-01',
          shortDescription: 'SIMATIC contains an improper authentication vulnerability.',
          requiredAction: 'Apply updates per vendor instructions.',
          dueDate: '2024-03-22',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'No',
          notes: 'https://nvd.nist.gov/vuln/detail/CVE-2024-00007',
          cwes: ['CWE-287'],
        },
        {
          cveID: 'CVE-2024-00008',
          vendorProject: 'Cafe Systems',
          product: 'Menu Board',
          vulnerabilityName: 'Cafe Menu Board Path Traversal',
          dateAdded: '2024-04-01',
          shortDescription: 'Cafe Menu Board contains a path traversal vulnerability.',
          requiredAction: 'Apply updates per vendor instructions.',
          dueDate: '2024-04-22',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'No',
          notes: 'https://nvd.nist.gov/vuln/detail/CVE-2024-00008',
          cwes: ['CWE-22'],
        },
      ]);
      const result = await runToolContract(searchKevTool, { nameContains });
      expect(result.isError).toBeFalsy();
      const structured = result.structuredContent as { results: Array<{ cveId: string }> };
      expect(structured.results.map((record) => record.cveId)).toEqual([expected]);
    });
  });

  it('states no KEV catalog count that drifts with each release', () => {
    const definition = JSON.stringify({
      description: searchKevTool.description,
      input: z.toJSONSchema(searchKevTool.input),
    });
    expect(definition).toContain('forensic-triage tier');
    expect(definition).not.toMatch(DRIFTING_CATALOG_COUNT);
  });

  describe('upstream records that do not fit the advertised shape', () => {
    it('preserves usable membership when optional CWE metadata is off shape', async () => {
      await loadCatalog([
        {
          cveID: 'CVE-2026-00009',
          vendorProject: 'Acme Corp',
          product: 'Malformed',
          vulnerabilityName: 'Malformed upstream record',
          dateAdded: '2026-09-02',
          shortDescription: 'Carries a CWE value outside the published pattern.',
          requiredAction: 'Apply updates per vendor instructions.',
          dueDate: '2026-09-23',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'No',
          notes: 'https://nvd.nist.gov/vuln/detail/CVE-2026-00009',
          cwes: ['CWE-20', 'Improper Input Validation'],
        },
      ]);

      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ vendorProject: 'acme' });
      const result = await searchKevTool.handler(input, ctx);

      expect(() => searchKevTool.output.parse(result)).not.toThrow();
      expect(result.results.find((entry) => entry.cveId === 'CVE-2026-00009')?.cwes).toEqual([
        'CWE-20',
      ]);
    });

    it('rejects a nameContains value past the search-text ceiling', async () => {
      await loadCatalog();
      const ctx = createMockContext({ errors: searchKevTool.errors });
      const input = searchKevTool.input.parse({ nameContains: 'widget '.repeat(200) });
      await expect(searchKevTool.handler(input, ctx)).rejects.toThrow(/characters/);
    });
  });

  describe('changedFrom / changedTo history window and removals', () => {
    const REVISED_RECORDS = [
      {
        ...KEV_RECORDS[0],
        cveID: 'CVE-2025-55182',
        vendorProject: 'Meta',
        product: 'React',
        dateAdded: '2025-12-05',
        dueDate: '2025-12-12',
      },
      {
        ...KEV_RECORDS[0],
        cveID: 'CVE-2025-61882',
        vendorProject: 'Oracle',
        product: 'E-Business Suite',
        dateAdded: '2025-10-06',
        dueDate: '2025-10-27',
      },
      {
        ...KEV_RECORDS[0],
        cveID: 'CVE-2025-54253',
        vendorProject: 'Adobe',
        product: 'Experience Manager',
        dateAdded: '2025-10-15',
        dueDate: '2025-11-05',
      },
    ];

    it('rejects changedFrom > changedTo with invalid_date_range', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        changedFrom: '2025-10-31',
        changedTo: '2025-10-01',
      });
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_date_range' } },
      });
    });

    it('filters current entries with in-range revisions under full, omits under summary, and returns date-filtered removed outside results pagination', async () => {
      await loadCatalog(REVISED_RECORDS);
      const http = createFetchMock([]);
      http.install();
      try {
        const full = await runToolContract(searchKevTool, {
          changedFrom: '2025-10-01',
          changedTo: '2025-10-31',
          limit: 1,
          sortBy: 'dateAdded',
          order: 'asc',
        });
        expect(http.calls).toHaveLength(0);
        const structured = full.structuredContent as {
          appliedFilters: Record<string, string>;
          cursor?: string;
          hasMore: boolean;
          kevHistory: { start: string; through: string; stale: boolean };
          removed: Array<{ cveId: string; removedOn: string; lastDueDate: string }>;
          results: Array<{ cveId: string; revisions?: Array<{ changedOn: string }> }>;
          totalCount: number;
        };
        expect(structured.appliedFilters).toMatchObject({
          changedFrom: '2025-10-01',
          changedTo: '2025-10-31',
        });
        expect(structured.kevHistory).toMatchObject({ start: '2025-01-27', stale: false });
        expect(structured.totalCount).toBe(2);
        expect(structured.results).toHaveLength(1);
        expect(structured.hasMore).toBe(true);
        expect(structured.cursor).toBeDefined();
        /* Every attached revision falls within [2025-10-01, 2025-10-31]. */
        expect(structured.results[0]?.revisions?.length).toBeGreaterThan(0);
        for (const rev of structured.results[0]?.revisions ?? []) {
          expect(rev.changedOn >= '2025-10-01' && rev.changedOn <= '2025-10-31').toBe(true);
        }
        expect(structured.removed).toEqual([
          { cveId: 'CVE-2025-6264', removedOn: '2025-10-22', lastDueDate: '2025-11-04' },
        ]);
        const text = contentText(full);
        expect(text).toContain('**Removed in window (1):**');
        expect(text).toContain('CVE-2025-6264 — removed 2025-10-22 (last due date: 2025-11-04)');
        expect(text).toContain('**KEV history:** 2025-01-27 through');

        /* Cursor rejects changed changedFrom/changedTo and continues with matching bounds under detail: "summary". */
        const badCursor = await runToolContract(searchKevTool, {
          changedFrom: '2025-10-02',
          changedTo: '2025-10-31',
          limit: 1,
          sortBy: 'dateAdded',
          order: 'asc',
          cursor: structured.cursor,
        });
        expect(badCursor.structuredContent).toMatchObject({
          error: { data: { reason: 'invalid_cursor' } },
        });

        const page2Summary = await runToolContract(searchKevTool, {
          changedFrom: '2025-10-01',
          changedTo: '2025-10-31',
          limit: 1,
          sortBy: 'dateAdded',
          order: 'asc',
          detail: 'summary',
          cursor: structured.cursor,
        });
        const summaryData = page2Summary.structuredContent as {
          hasMore: boolean;
          removed: Array<{ cveId: string }>;
          results: Array<{ cveId: string; revisions?: unknown }>;
          summaryNote: string;
        };
        expect(summaryData.hasMore).toBe(false);
        expect(summaryData.results).toHaveLength(1);
        expect(summaryData.results[0]?.revisions).toBeUndefined();
        expect(summaryData.removed).toEqual([
          { cveId: 'CVE-2025-6264', removedOn: '2025-10-22', lastDueDate: '2025-11-04' },
        ]);
        expect(summaryData.summaryNote).toContain('revisions');
      } finally {
        http.restore();
      }
    });

    it('omits removed when neither changedFrom nor changedTo is set, and returns empty removed when none fell in window', async () => {
      await loadCatalog(REVISED_RECORDS);
      const plain = await runToolContract(searchKevTool, { vendorProject: 'Meta' });
      expect(plain.structuredContent).not.toHaveProperty('removed');
      expect(plain.structuredContent).toMatchObject({ kevHistory: { start: '2025-01-27' } });

      const noRemovals = await runToolContract(searchKevTool, {
        changedFrom: '2025-12-01',
        changedTo: '2025-12-10',
      });
      expect(noRemovals.structuredContent).toMatchObject({
        results: [{ cveId: 'CVE-2025-55182' }],
        removed: [],
      });
      expect(contentText(noRemovals)).toContain('**Removed in window:** none');
    });

    it('renders a truthful notice when results is empty and removed is non-empty', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        changedFrom: '2025-10-22',
        changedTo: '2025-10-22',
      });
      expect(result.structuredContent).toMatchObject({
        results: [],
        totalCount: 0,
        removed: [{ cveId: 'CVE-2025-6264', removedOn: '2025-10-22', lastDueDate: '2025-11-04' }],
        notice: expect.stringContaining('1 removed entry fell in the change window'),
      });
      expect(contentText(result)).toContain('1 removed entry fell in the change window');
      expect(contentText(result)).toContain('CVE-2025-6264');
    });

    it('renders a truthful notice when changedTo precedes 2025-01-27 history coverage', async () => {
      await loadCatalog();
      const result = await runToolContract(searchKevTool, { changedTo: '2024-12-31' });
      expect(result.structuredContent).toMatchObject({
        results: [],
        totalCount: 0,
        removed: [],
        notice: expect.stringContaining('history begins on 2025-01-27'),
      });
      expect(contentText(result)).toContain('2025-01-27');
      expect(contentText(result)).toContain('2024-12-31');
    });

    it('attaches only in-range revisions when an entry has revisions both inside and outside the window', async () => {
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
            'CVE-2026-00001': [
              {
                catalogVersion: '2026.05.01',
                changedOn: '2026-05-01',
                field: 'dueDate',
                from: '2026-05-20',
                to: '2026-05-15',
              },
              {
                catalogVersion: '2026.10.15',
                changedOn: '2026-10-15',
                field: 'requiredAction',
                from: 'Old *text*',
                to: 'New _text_',
              },
            ],
          },
        },
      });
      await loadCatalog();
      const result = await runToolContract(searchKevTool, {
        changedFrom: '2026-10-01',
        changedTo: '2026-10-31',
      });
      expect(result.structuredContent).toMatchObject({
        results: [
          {
            cveId: 'CVE-2026-00001',
            revisions: [
              {
                catalogVersion: '2026.10.15',
                changedOn: '2026-10-15',
                field: 'requiredAction',
                from: 'Old *text*',
                to: 'New _text_',
              },
            ],
          },
        ],
      });
      const html = markdownHtml(contentText(result));
      expect(html).toContain('Old *text*');
      expect(html).toContain('New _text_');
    });
  });
});
