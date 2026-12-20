/**
 * @fileoverview Caller spellings across identifier inputs and advertised patterns.
 * @module tests/mcp-server/identifier-inputs.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { createFetchMock, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { describe, expect, it, vi } from 'vitest';
import { checkCveStatusTool } from '@/mcp-server/tools/definitions/check-cve-status.tool.js';
import { getAdvisoryTool } from '@/mcp-server/tools/definitions/get-advisory.tool.js';
import { getSsvcTool } from '@/mcp-server/tools/definitions/get-ssvc.tool.js';
import { searchIcsAdvisoriesTool } from '@/mcp-server/tools/definitions/search-ics-advisories.tool.js';
import { searchKevTool } from '@/mcp-server/tools/definitions/search-kev.tool.js';
import {
  initKevCatalog,
  KEV_FEED_URL,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import { buildKevFeedBody } from '../fixtures/kev-feed.js';
import { contentText } from '../helpers/format-text.js';

const start = vi.hoisted(() => vi.fn());
vi.mock(import('@cyanheads/mcp-ts-core'), async (original) => ({
  ...(await original()),
  createApp: start,
}));

describe('identifier inputs', () => {
  it('enables decoding before resource parameter validation on the registered server', async () => {
    await import('@/index.js');
    expect(start).toHaveBeenCalledWith(expect.objectContaining({ decodeResourceParams: true }));
  });

  it('uses canonical IDs across the batch cap and page boundary', async () => {
    const http = createFetchMock([
      { match: KEV_FEED_URL, respond: new Response(buildKevFeedBody()) },
    ]);
    initKevCatalog({ refreshCron: 'off', timeoutMs: 5000 });
    http.install();
    try {
      const batch = await runToolContract(checkCveStatusTool, {
        cveIds: [...Array(200).fill('CVE_2026_00001'), 'cve 2019 00004'],
        detail: 'summary',
      });
      expect(batch.structuredContent).toMatchObject({
        foundCount: 200,
        unprocessedIds: ['CVE-2019-00004'],
      });
      expect(contentText(batch)).toContain('**Unprocessed IDs:** CVE-2019-00004');

      const first = await runToolContract(searchKevTool, {
        cwe: 'CWE-20',
        cveIdPrefix: 'CVE-2026',
        limit: 1,
      });
      const cursor = z.object({ cursor: z.string() }).parse(first.structuredContent).cursor;
      const next = await runToolContract(searchKevTool, {
        cursor,
        cwe: 'cwe_20',
        cveIdPrefix: 'CVE 2026-',
      });
      expect(next.structuredContent).toMatchObject({
        hasMore: false,
        results: [{ cveId: 'CVE-2026-00005' }],
      });
      expect(contentText(next)).toContain('CVE-2026-00005');
      const changed = await runToolContract(searchKevTool, {
        cursor,
        cwe: 'CWE 79',
        cveIdPrefix: 'CVE_2026',
      });
      expect(changed.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor' } },
      });
      expect(contentText(changed)).toContain('Omit cursor');
    } finally {
      http.restore();
      resetKevCatalog();
    }
  });

  it('reports examples for malformed CVE and advisory inputs', () => {
    expect(() => getSsvcTool.input.parse({ cveIds: ['CVE_2026_'] })).toThrow('CVE-2021-44228');
    expect(() => getAdvisoryTool.input.parse({ advisoryId: 'ICSMA_19__253_02_x' })).toThrow(
      'ICSMA-19-253-02',
    );
  });

  it('advertises only canonical patterns even where parsing is more permissive', () => {
    const cve = { pattern: '^CVE-[0-9]{4}-[0-9]{4,19}$' };
    const cwe = { pattern: '^CWE-[0-9]+$' };
    const patterns = (input: z.ZodObject) => z.toJSONSchema(input, { io: 'input' }).properties;
    for (const tool of [checkCveStatusTool, getSsvcTool]) {
      expect(patterns(tool.input)).toMatchObject({ cveIds: { items: cve } });
    }
    expect(patterns(searchKevTool.input)).toMatchObject({
      cwe,
      cveIdPrefix: { pattern: '^CVE-[0-9]{4}$' },
    });
    expect(patterns(searchIcsAdvisoriesTool.input)).toMatchObject({
      cwe,
      cve,
      cves: { items: cve },
    });
    expect(patterns(getAdvisoryTool.input)).toMatchObject({
      advisoryId: { pattern: '^ICS(A|MA)-\\d{2}-\\d{3}-\\d{2}(?:[A-Z]|-\\d+)?$' },
      cves: { items: cve },
    });
  });

  it('preserves order, duplicates and leading zeros across both batch tools', () => {
    const cveIds = [' cve  _2021_44228 ', 'CVE_2026 0001', 'CVE-2021-44228'];
    for (const tool of [checkCveStatusTool, getSsvcTool]) {
      expect(tool.input.parse({ cveIds }).cveIds).toEqual([
        'CVE-2021-44228',
        'CVE-2026-0001',
        'CVE-2021-44228',
      ]);
    }
  });

  it.each([
    ['icsa_10_316_01a.JSON', 'ICSA-10-316-01A'],
    [' ICSA 16__231 01_0 ', 'ICSA-16-231-01-0'],
    ['icsma 19 253 02', 'ICSMA-19-253-02'],
  ])('maps %s and CVEs while retaining exact product IDs', (advisoryId, canonical) => {
    const input = { advisoryId, cves: ['cve_2021 44228'], productIds: ['p_A 01'] };
    expect(getAdvisoryTool.input.parse(input)).toMatchObject({
      advisoryId: canonical,
      cves: ['CVE-2021-44228'],
      productIds: ['p_A 01'],
    });
  });

  it('normalizes both scalar and list filters before ICS search combines them', () => {
    expect(
      searchIcsAdvisoriesTool.input.parse({ cve: 'CVE 2021 44228', cves: ['cve_2021_44228'] }),
    ).toMatchObject({ cve: 'CVE-2021-44228', cves: ['CVE-2021-44228'] });
  });

  it.each(['CVE 2026', 'cve_2026_', 'CVE__2026-', 'CVE-2026-'])(
    'accepts a complete year prefix %j',
    (cveIdPrefix) => {
      expect(searchKevTool.input.parse({ cveIdPrefix }).cveIdPrefix).toBe('CVE-2026');
    },
  );

  it.each([
    [{ cwe: 'CWE 79x' }, 'CWE-79'],
    [{ cwe: 'CWE\t79' }, 'CWE-79'],
    [{ cveIdPrefix: 'CVE-2026--' }, 'CVE-2026'],
    [{ cveIdPrefix: 'CVE--2026' }, 'CVE-2026'],
  ])('returns an actionable validation error for %j', async (args, example) => {
    const result = await runToolContract(searchKevTool, args);
    expect(result.structuredContent).toMatchObject({
      error: {
        message: expect.stringContaining(example),
        data: { reason: 'invalid_arguments', recovery: { hint: expect.stringContaining(example) } },
      },
    });
    expect(contentText(result)).toContain(example);
    expect(contentText(result)).not.toContain('must match pattern');
  });
});
