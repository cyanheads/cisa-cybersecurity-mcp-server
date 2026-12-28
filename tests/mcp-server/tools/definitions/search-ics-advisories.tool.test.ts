/**
 * @fileoverview Tests for `cisa_search_ics_advisories` — mirror_not_ready,
 * invalid_cvss_range, invalid_date_range, relevance_sort_without_query,
 * empty_search_text, catalog_unavailable, the zero-hit notice and the per-filter
 * counts that gate it, the sector/CVSS coverage notices, the corpus-count drift
 * matcher, the cwe filter and its stale-index disclosure,
 * and KEV membership (inKev, kevCves, the not-evaluated notice), against a
 * mirror seeded through the real ingest path and a KEV catalog loaded from the
 * fixture feed.
 * @module tests/mcp-server/tools/definitions/search-ics-advisories.tool.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import {
  createFetchMock,
  createMockContext,
  getEnrichment,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { encodeCursor } from '@cyanheads/mcp-ts-core/utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetServerConfig } from '@/config/server-config.js';
import { searchIcsAdvisoriesTool } from '@/mcp-server/tools/definitions/search-ics-advisories.tool.js';
import { searchKevTool } from '@/mcp-server/tools/definitions/search-kev.tool.js';
import {
  getCsafMirror,
  initCsafMirror,
  resetCsafMirror,
} from '@/services/csaf-mirror/csaf-mirror-service.js';
import { CSAF_ARCHIVE_URL } from '@/services/csaf-mirror/ingest.js';
import {
  getKevCatalog,
  initKevCatalog,
  KEV_FEED_URL,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import {
  buildOversizedAdvisory,
  FULL_ADVISORY,
  REPUBLISHED_ADVISORY,
  SPARSE_ADVISORY,
  sparseAdvisoryAs,
} from '../../../fixtures/csaf-documents.js';
import { buildKevFeedBody, KEV_RECORDS } from '../../../fixtures/kev-feed.js';
import { buildTarGzResponse } from '../../../fixtures/tar.js';
import { DRIFTING_CATALOG_COUNT } from '../../../helpers/catalog-counts.js';
import { emittedOutputSchema, strictClientValidator } from '../../../helpers/emitted-schema.js';
import { contentText, firstText } from '../../../helpers/format-text.js';
import { markdownHtml } from '../../../helpers/markdown-html.js';

const BASE_ENTRIES = [
  {
    name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
    data: JSON.stringify(FULL_ADVISORY),
  },
  {
    name: 'CSAF-develop/csaf_files/OT/white/2014/icsa-14-035-01.json',
    data: JSON.stringify(SPARSE_ADVISORY),
  },
  {
    name: 'CSAF-develop/csaf_files/OT/white/2025/icsa-25-100-02.json',
    data: JSON.stringify(REPUBLISHED_ADVISORY),
  },
];

/* The oversized advisory covers CVE-2026-10000 … CVE-2026-10039; 10035 sorts past
 * the twenty-CVE preview every search result lists. */
const BIG_ENTRY = {
  name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-001-01.json',
  data: JSON.stringify(buildOversizedAdvisory('ICSA-26-001-01')),
};

async function seedMirror(entries = BASE_ENTRIES) {
  const http = createFetchMock([
    { match: CSAF_ARCHIVE_URL, respond: () => buildTarGzResponse(entries) },
  ]);
  http.install();
  try {
    await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
  } finally {
    http.restore();
  }
}

/** A KEV fixture entry for a CVE the advisory fixtures cover. */
const kevEntry = (cveID: string) => ({ ...KEV_RECORDS[0], cveID });

/** Load the KEV snapshot from the fixture feed plus entries for advisory CVEs. */
async function loadKev(cveIds: string[] = ['CVE-2026-12345', 'CVE-2026-10035']) {
  const http = createFetchMock([
    {
      match: KEV_FEED_URL,
      respond: new Response(buildKevFeedBody(cveIds.map(kevEntry)), {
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

type Structured = {
  appliedFilters: Record<string, string>;
  notice?: string;
  results: Array<{ advisoryId: string; cves: string[]; kevCves?: string[] }>;
  totalCount: number;
};

describe('cisa_search_ics_advisories', () => {
  let dir: string;

  it('filters and sorts published by CISA release date while exposing CSAF initialReleaseDate on both surfaces', async () => {
    const makeDoc = (
      id: string,
      initialReleaseDate: string,
      currentReleaseDate: string,
      category: 'coordinator' | 'other' = 'other',
    ) => ({
      ...REPUBLISHED_ADVISORY,
      document: {
        ...REPUBLISHED_ADVISORY.document,
        title: `Advisory ${id}`,
        publisher: { name: category === 'other' ? 'Vendor Co' : 'CISA', category },
        tracking: {
          ...REPUBLISHED_ADVISORY.document.tracking,
          id,
          initial_release_date: initialReleaseDate,
          current_release_date: currentReleaseDate,
        },
      },
    });
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-316-02.json',
        data: JSON.stringify(
          makeDoc('ICSA-26-316-02', '2026-10-30T00:00:00.000000Z', '2026-11-12T07:00:00.000000Z'),
        ),
      },
      {
        name: 'CSAF-develop/csaf_files/OT/white/2025/icsa-25-182-02.json',
        data: JSON.stringify(
          makeDoc('ICSA-25-182-02', '2023-11-28T07:00:00.000000Z', '2023-12-05T07:00:00.000000Z'),
        ),
      },
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-300-01.json',
        data: JSON.stringify(
          makeDoc(
            'ICSA-26-300-01',
            '2026-10-27T00:00:00.000000Z',
            '2026-10-27T00:00:00.000000Z',
            'coordinator',
          ),
        ),
      },
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-366-01.json',
        data: JSON.stringify(
          makeDoc(
            'ICSA-26-366-01',
            '2026-12-31T00:00:00.000000Z',
            '2026-12-31T00:00:00.000000Z',
            'coordinator',
          ),
        ),
      },
    ]);

    const nov = await runToolContract(searchIcsAdvisoriesTool, {
      publishedFrom: '2026-11-01',
      publishedTo: '2026-11-30',
    });
    expect(nov.isError).toBeFalsy();
    expect(nov.structuredContent).toMatchObject({
      totalCount: 1,
      results: [
        {
          advisoryId: 'ICSA-26-316-02',
          published: '2026-11-12',
          initialReleaseDate: '2026-10-30T00:00:00.000000Z',
          revised: '2026-11-12T07:00:00.000000Z',
        },
      ],
    });
    expect(contentText(nov)).toContain('**Published:** 2026-11-12');
    expect(contentText(nov)).toContain(
      '**Initial release date (CSAF):** 2026-10-30T00:00:00.000000Z',
    );

    const ordered = await runToolContract(searchIcsAdvisoriesTool, {
      sortBy: 'published',
      order: 'asc',
    });
    expect(
      (
        ordered.structuredContent as { results: Array<{ advisoryId: string; published: string }> }
      ).results.map(({ advisoryId, published }) => [advisoryId, published]),
    ).toEqual([
      ['ICSA-25-182-02', '2025-07-01'],
      ['ICSA-26-300-01', '2026-10-27'],
      ['ICSA-26-316-02', '2026-11-12'],
      ['ICSA-26-366-01', '2026-12-31T00:00:00.000000Z'],
    ]);
  });

  it('returns cwes and cweCount on both surfaces, caps at 20, pins matched cwe past 20, and handles 0-CWE rows', async () => {
    const manyCwes = Array.from({ length: 25 }, (_, i) => ({
      cve: `CVE-2026-${20000 + i}`,
      cwe: { id: `CWE-${(25 - i) * 10}`, name: `Weakness ${25 - i}` },
    }));
    const manyDoc = {
      ...FULL_ADVISORY,
      document: {
        ...FULL_ADVISORY.document,
        title: 'Many CWEs Advisory',
        tracking: { ...FULL_ADVISORY.document.tracking, id: 'ICSA-26-320-01' },
      },
      vulnerabilities: manyCwes,
    };
    await seedMirror([
      ...BASE_ENTRIES,
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-320-01.json',
        data: JSON.stringify(manyDoc),
      },
    ]);

    const all = await runToolContract(searchIcsAdvisoriesTool, { limit: 10 });
    expect(all.isError).toBeFalsy();
    const byId = new Map(
      (
        all.structuredContent as {
          results: Array<{ advisoryId: string; cwes?: string[]; cweCount?: number }>;
        }
      ).results.map((r) => [r.advisoryId, r]),
    );
    expect(byId.get('ICSA-26-260-07')).toMatchObject({ cwes: ['CWE-20'], cweCount: 1 });
    expect(byId.get('ICSA-14-035-01')).toMatchObject({ cwes: [], cweCount: 0 });
    const expectedFirst20 = Array.from({ length: 20 }, (_, i) => `CWE-${(i + 1) * 10}`);
    expect(byId.get('ICSA-26-320-01')).toMatchObject({
      cwes: expectedFirst20,
      cweCount: 25,
    });
    const allText = contentText(all);
    expect(allText).toContain('**CWEs (1):** CWE-20');
    expect(allText).toContain('**CWEs (0):** none listed');
    expect(allText).toContain(`**CWEs (25):** ${expectedFirst20.join(', ')}`);

    // Filter by a CWE past position 20 — must be pinned in slot 20 in ascending order.
    const pinned = await runToolContract(searchIcsAdvisoriesTool, { cwe: 'CWE-240' });
    expect(pinned.isError).toBeFalsy();
    const expectedPinned = [...expectedFirst20.slice(0, 19), 'CWE-240'];
    expect(pinned.structuredContent).toMatchObject({
      results: [{ advisoryId: 'ICSA-26-320-01', cwes: expectedPinned, cweCount: 25 }],
    });
    expect(contentText(pinned)).toContain(`**CWEs (25):** ${expectedPinned.join(', ')}`);
  });

  it('returns exact identifier routes for mixed text independent of other filters', async () => {
    await seedMirror();
    const result = await runToolContract(searchIcsAdvisoriesTool, {
      q: '(cve-2026-12345), CVE-2026-12345 CWE-787 ICSA-16-231-01-0 icsma-26-260-07a XCVE-2026-12346 CWE-787x PREFIX_ICSA-16-231-01 SSA-457936',
      vendor: 'Missing Vendor',
    });
    const notice = (result.structuredContent as Structured).notice ?? '';
    expect(notice).toContain('CVE-2026-12345: use cve (1 indexed advisory)');
    expect(notice).toMatch(/CWE-787: use cwe \(\d+ indexed advisor/);
    expect(notice).toContain('ICSA-16-231-01-0: use cisa_get_advisory');
    expect(notice).toContain('ICSMA-26-260-07A: use cisa_get_advisory');
    expect(notice.match(/CVE-2026-12345: use/g)).toHaveLength(1);
    expect(notice).not.toMatch(/2026-12346: use|SSA-457936: use|ICSA-16-231-01: use/);
    expect(contentText(result)).toContain(notice);
  });

  it('uses full CVE membership and reports index-wide misses independently of the page', async () => {
    await seedMirror([...BASE_ENTRIES, BIG_ENTRY]);
    const query = {
      cve: ' cve-2026-10035 ',
      cves: ['CVE-2026-10001', 'CVE-2026-12345', 'CVE-2026-10035', 'CVE-2099-99999'],
      limit: 1,
    };
    const first = await runToolContract(searchIcsAdvisoriesTool, query);
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    expect(first.structuredContent).toMatchObject({
      totalCount: 2,
      results: [{ advisoryId: 'ICSA-26-260-07', matchedCves: ['CVE-2026-12345'] }],
      unmatchedCves: ['CVE-2099-99999'],
    });
    expect(contentText(first)).toContain('**Matched CVEs:** CVE-2026-12345');
    expect(contentText(first)).toContain('**Unmatched CVEs:** CVE-2099-99999');
    const second = await runToolContract(searchIcsAdvisoriesTool, { ...query, cursor });
    expect(second.structuredContent).toMatchObject({
      results: [
        {
          advisoryId: 'ICSA-26-001-01',
          matchedCves: ['CVE-2026-10035', 'CVE-2026-10001'],
        },
      ],
      unmatchedCves: ['CVE-2099-99999'],
    });
    const row = (second.structuredContent as Structured).results[0];
    expect(row?.cves).not.toContain('CVE-2026-10035');
    expect(contentText(second)).toContain('**Matched CVEs:** CVE-2026-10035, CVE-2026-10001');
    const excluded = await runToolContract(searchIcsAdvisoriesTool, {
      ...query,
      vendor: 'missing',
    });
    expect(excluded.structuredContent).toMatchObject({
      results: [],
      unmatchedCves: ['CVE-2099-99999'],
    });
    const pastEnd = await runToolContract(searchIcsAdvisoriesTool, {
      ...query,
      cursor: encodeCursor({ offset: 10, limit: 1 }),
    });
    expect(pastEnd.structuredContent).toMatchObject({
      results: [],
      hasMore: false,
      unmatchedCves: ['CVE-2099-99999'],
    });
    expect(contentText(pastEnd)).toContain('**Unmatched CVEs:** CVE-2099-99999');
    const sameSet = await runToolContract(searchIcsAdvisoriesTool, {
      ...query,
      cve: 'CVE-2026-10001',
      cves: ['CVE-2099-99999', 'CVE-2026-12345', 'CVE-2026-10035'],
      cursor,
    });
    expect(sameSet.structuredContent).toMatchObject({
      results: [{ matchedCves: ['CVE-2026-10001', 'CVE-2026-10035'] }],
    });
    const changedSet = await runToolContract(searchIcsAdvisoriesTool, {
      ...query,
      cves: ['CVE-2026-12345'],
      cursor,
    });
    expect(changedSet.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(contentText(changedSet)).toContain('same filters and sort');
  });

  it('keeps positive CVE matches at the input cap even with partial index coverage', async () => {
    await seedMirror([...BASE_ENTRIES, BIG_ENTRY]);
    const handle = await getCsafMirror().mirrorInstance.raw();
    handle
      .prepare(
        "INSERT OR REPLACE INTO mirror_meta (key, value) VALUES ('failed_document_count', '1')",
      )
      .run();
    const cves = Array.from({ length: 1000 }, (_, index) => `CVE-2099-${10000 + index}`);
    const result = await runToolContract(searchIcsAdvisoriesTool, {
      cve: 'CVE-2026-10035',
      cves,
      limit: 1,
    });
    expect(result.structuredContent).toMatchObject({
      totalCount: 1,
      results: [{ matchedCves: ['CVE-2026-10035'] }],
      notice: expect.stringContaining('Unmatched CVEs are unknown with partial index coverage'),
    });
    expect(result.structuredContent).not.toHaveProperty('unmatchedCves');
    expect(contentText(result)).toContain('**Matched CVEs:** CVE-2026-10035');
    expect(contentText(result)).toContain('Unmatched CVEs are unknown with partial index coverage');
    expect(contentText(result)).not.toContain('**Unmatched CVEs:**');
    expect(searchIcsAdvisoriesTool.input.safeParse({ cves: 'CVE-2026-10035' }).success).toBe(false);
    for (const invalid of [[], ['invalid'], [...cves, 'CVE-2099-00000']]) {
      const response = await runToolContract(searchIcsAdvisoriesTool, { cves: invalid });
      expect(response.isError).toBe(true);
      expect(response.structuredContent).toHaveProperty('error');
      expect(contentText(response)).toContain('cves');
    }
  });

  it('reports positive exact counts on a text hit and distinguishes unverified misses', async () => {
    const document = sparseAdvisoryAs('ICSA-26-001-01', '2026-01-01T00:00:00Z');
    await seedMirror([
      ...BASE_ENTRIES,
      {
        ...BIG_ENTRY,
        data: JSON.stringify({
          ...document,
          document: {
            ...document.document,
            title: 'CVE-2026-12345 CVE-2099-99999 CWE-99999',
          },
        }),
      },
    ]);
    const handle = await getCsafMirror().mirrorInstance.raw();
    const query = { q: 'CVE-2026-12345 CVE-2099-99999 CWE-99999' };
    const complete = await runToolContract(searchIcsAdvisoriesTool, query);
    expect(complete.structuredContent).toMatchObject({ totalCount: 1 });
    expect(contentText(complete)).toContain('CVE-2099-99999: use cve (0 indexed advisories)');
    expect(contentText(complete)).toContain('CWE-99999: use cwe (0 indexed advisories)');
    handle
      .prepare(
        "INSERT OR REPLACE INTO mirror_meta (key, value) VALUES ('ingest_content_version', '0')",
      )
      .run();
    const old = await runToolContract(searchIcsAdvisoriesTool, query);
    expect(contentText(old)).toContain('CVE-2099-99999: use cve (0 indexed advisories)');
    expect(contentText(old)).toContain('CWE-99999: use cwe (coverage unknown)');
    handle
      .prepare(
        "INSERT OR REPLACE INTO mirror_meta (key, value) VALUES ('failed_document_count', '1')",
      )
      .run();
    const partial = await runToolContract(searchIcsAdvisoriesTool, query);
    const notice = (partial.structuredContent as Structured).notice ?? '';
    expect(notice).toContain('CVE-2026-12345: use cve (1 indexed advisory)');
    expect(notice).toContain('CVE-2099-99999: use cve (coverage unknown)');
    expect(notice).toContain('CWE-99999: use cwe (coverage unknown)');
    expect(contentText(partial)).toContain(notice);
  });

  it('accepts generated and padded integer cursors for the same page', async () => {
    await seedMirror();
    const first = await runToolContract(searchIcsAdvisoriesTool, { limit: 1 });
    expect(await runToolContract(searchIcsAdvisoriesTool, { cursor: '', limit: 1 })).toEqual(first);
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const generated = await runToolContract(searchIcsAdvisoriesTool, { cursor, limit: 1 });
    const padded = await runToolContract(searchIcsAdvisoriesTool, {
      cursor: Buffer.from('{"offset":1,"limit":1}').toString('base64'),
      limit: 1,
    });
    expect(generated.structuredContent).toMatchObject({
      results: [{ advisoryId: 'ICSA-25-100-02' }],
      hasMore: true,
    });
    expect(contentText(generated)).toContain('ICSA-25-100-02');
    expect(padded.structuredContent).toEqual(generated.structuredContent);
    expect(contentText(padded)).toBe(contentText(generated));
  });

  it('rejects changed cursor filters and sort on both result surfaces', async () => {
    await seedMirror();
    const first = await runToolContract(searchIcsAdvisoriesTool, { limit: 1 });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const recovery =
      'Omit cursor to restart from the first page, or use the cursor with the same filters and sort.';
    for (const query of [
      { vendor: 'siemens' },
      { sortBy: 'published' },
      { order: 'asc' },
    ] as const) {
      const result = await runToolContract(searchIcsAdvisoriesTool, { ...query, cursor });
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

  it('continues folded labels and old non-ASCII GLOB scopes, preserving raw vendor text', async () => {
    const another = structuredClone(FULL_ADVISORY);
    another.document.tracking.id = 'ICSA-26-260-08';
    await seedMirror([
      ...BASE_ENTRIES,
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-08.json',
        data: JSON.stringify(another),
      },
    ]);
    const first = await runToolContract(searchIcsAdvisoriesTool, { vendor: 'Ácme', limit: 1 });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const legacy =
      'eyJvZmZzZXQiOjEsImxpbWl0IjoxLCJzY29wZSI6IjU2MTliN2FhYWQ5MjNkNTVkMWNhMzFkZmJiZDExZTE1OTg3NmZiMjRlZjM2MmQwMDZkZGRlYzI1NzgxMGY5YjMifQ';
    for (const input of [
      { cursor: legacy, vendor: 'Ácme' },
      { cursor, vendor: 'Acme' },
    ]) {
      const second = await runToolContract(searchIcsAdvisoriesTool, input);
      expect(second.structuredContent).toMatchObject({
        results: [{ advisoryId: 'ICSA-26-260-08', vendors: ['Acme Industries'] }],
        hasMore: false,
      });
      expect(contentText(second)).toContain('Acme Industries');
    }
  });

  it('continues equivalent label and FTS filters with explicit default sort', async () => {
    const secondAdvisory = structuredClone(FULL_ADVISORY);
    secondAdvisory.document.tracking.id = 'ICSA-26-260-08';
    await seedMirror([
      ...BASE_ENTRIES,
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-08.json',
        data: JSON.stringify(secondAdvisory),
      },
    ]);
    const first = await runToolContract(searchIcsAdvisoriesTool, {
      vendor: ' Acme ',
      q: 'acme',
      limit: 1,
    });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const second = await runToolContract(searchIcsAdvisoriesTool, {
      vendor: 'aCME',
      q: ' "acme"  -- ',
      sortBy: 'revised',
      order: 'desc',
      cursor,
    });
    expect(second.structuredContent).toMatchObject({
      results: [{ advisoryId: 'ICSA-26-260-08' }],
      hasMore: false,
      totalCount: 2,
    });
    expect(contentText(second)).toContain('ICSA-26-260-08');
  });

  it('rejects a cursor issued by KEV before opening the ICS index', async () => {
    await loadKev();
    const first = await runToolContract(searchKevTool, { limit: 1 });
    const { cursor } = z.object({ cursor: z.string() }).parse(first.structuredContent);
    const availability = vi.spyOn(getCsafMirror(), 'availability');
    const second = await runToolContract(searchIcsAdvisoriesTool, { cursor });
    expect(availability).not.toHaveBeenCalled();
    expect(second.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(contentText(second)).toContain('same filters and sort');
  });

  it.each([
    { offset: 1.5, limit: 1 },
    { offset: 1, limit: 1.5 },
    { offset: Number.MAX_SAFE_INTEGER + 1, limit: 1 },
    { offset: 1, limit: Number.MAX_SAFE_INTEGER + 1 },
    { offset: 1, limit: 1, scope: null },
  ])('rejects a malformed cursor state %j', async (state) => {
    await seedMirror();
    const cursor = Buffer.from(JSON.stringify(state)).toString('base64');
    const result = await runToolContract(searchIcsAdvisoriesTool, { cursor, limit: 1 });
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
  it.each([
    ['vendor', 'aCmE iNdUsTrIeS'],
    ['product', 'wIdGeT cOnTrOlLeR'],
  ] as const)('trims %s before applying and echoing the filter', async (field, term) => {
    await seedMirror();
    const canonical = (await runToolContract(searchIcsAdvisoriesTool, { [field]: term }))
      .structuredContent as Structured;
    const padded = (await runToolContract(searchIcsAdvisoriesTool, { [field]: ` ${term}\t` }))
      .structuredContent as Structured;
    expect(canonical.totalCount).toBeGreaterThan(0);
    expect(padded.results).toEqual(canonical.results);
    expect(padded.appliedFilters[field]).toBe(term);
  });

  it.each([
    ['vendor', 'acme%'],
    ['product', 'widget_control'],
  ] as const)('matches wildcard characters literally in %s', async (field, term) => {
    await seedMirror();
    const result = await runToolContract(searchIcsAdvisoriesTool, { [field]: term });
    expect((result.structuredContent as Structured).results).toEqual([]);
  });

  it('finds a republished advisory by its originating ID and returns its two vendor links', async () => {
    const vendorAdvisories = [
      {
        summary: 'SSA-457936 - CSAF Version',
        url: 'https://cert-portal.siemens.com/productcert/csaf/ssa-457936.json',
      },
      {
        summary: 'SSA-457936 - HTML Version',
        url: 'https://cert-portal.siemens.com/productcert/html/ssa-457936.html',
      },
    ];
    const raw = {
      ...REPUBLISHED_ADVISORY,
      document: {
        ...REPUBLISHED_ADVISORY.document,
        references: [
          ...[...vendorAdvisories, vendorAdvisories[0]!].map((ref) => ({
            category: 'self',
            ...ref,
          })),
          {
            category: 'self',
            url: 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-295-11.json',
          },
          {
            category: 'self',
            url: 'https://www.cisa.gov/news-events/ics-advisories/icsa-26-295-11',
          },
        ],
      },
    };
    const archive = [{ ...BASE_ENTRIES[2]!, data: JSON.stringify(raw) }];
    await seedMirror(archive);
    const result = await runToolContract(searchIcsAdvisoriesTool, { q: 'SSA-457936' });
    expect(result.structuredContent).toMatchObject({
      results: [{ advisoryId: 'ICSA-25-100-02', vendorAdvisories }],
    });
    for (const { summary, url } of vendorAdvisories) {
      expect(markdownHtml(contentText(result))).toContain(
        `${summary}: <a href="${url}">${url}</a>`,
      );
    }

    const handle = await getCsafMirror().mirrorInstance.raw();
    handle.exec(`
UPDATE ics_advisories SET vendorAdvisories = NULL, vendorAdvisoriesText = NULL;
UPDATE mirror_meta SET value = '3' WHERE key = 'ingest_content_version';
`);
    const stale = await runToolContract(searchIcsAdvisoriesTool, { q: 'SSA-457936' });
    expect(stale.structuredContent).toMatchObject({
      results: [],
      notice: expect.stringContaining('This q result may be incomplete'),
    });
    const http = createFetchMock([
      { match: CSAF_ARCHIVE_URL, respond: () => buildTarGzResponse(archive) },
    ]);
    http.install();
    try {
      await getCsafMirror().autoInit();
    } finally {
      http.restore();
    }
    const reingested = await runToolContract(searchIcsAdvisoriesTool, { q: 'SSA-457936' });
    expect(reingested.structuredContent).toMatchObject({
      results: [{ advisoryId: 'ICSA-25-100-02', vendorAdvisories }],
    });
    expect(contentText(reingested)).not.toContain('This q result may be incomplete');
  });

  it.each(['vendor', 'product'] as const)('validates the trimmed %s length', (field) => {
    expect(searchIcsAdvisoriesTool.input.safeParse({ [field]: ' \t' }).success).toBe(false);
    expect(searchIcsAdvisoriesTool.input.safeParse({ [field]: ' x ' }).success).toBe(false);
  });

  it('qualifies vendor reference misses while existing full-text hits remain readable', async () => {
    await seedMirror();
    const handle = await getCsafMirror().mirrorInstance.raw();
    handle.exec("UPDATE mirror_meta SET value = '3' WHERE key = 'ingest_content_version'");
    const missing = await runToolContract(searchIcsAdvisoriesTool, { q: 'SSA-457936' });
    const structured = missing.structuredContent as Structured;
    expect(structured.totalCount).toBe(0);
    expect(structured.notice).toContain('This q result may be incomplete');
    expect(structured.notice).not.toContain('matches no advisory');
    expect(contentText(missing)).toContain(structured.notice!);
    const existing = await runToolContract(searchIcsAdvisoriesTool, { q: 'Widget' });
    expect((existing.structuredContent as Structured).results).toHaveLength(1);
  });

  it('searches narrative fields with lower relevance weight than the title', async () => {
    const raw = {
      ...FULL_ADVISORY,
      document: {
        ...FULL_ADVISORY.document,
        notes: [{ category: 'summary', text: 'DocSummaryMarker' }],
      },
      vulnerabilities: [
        ...FULL_ADVISORY.vulnerabilities,
        {
          cve: 'CVE-2026-56789',
          title: 'VulnTitleMarker',
          cwe: { id: 'CWE-20', name: 'CweNameMarker' },
          notes: [
            { category: 'summary', text: 'VulnSummaryMarker' },
            { category: 'description', text: 'VulnDescriptionMarker' },
            { category: 'details', text: 'VulnDetailsMarker' },
          ],
        },
      ],
    };
    // Equal unweighted scores would favor the lower advisory ID.
    const titleHit = sparseAdvisoryAs('ICSA-26-001-02', '2026-09-01T00:00:00Z');
    const narrativeHit = sparseAdvisoryAs('ICSA-26-001-01', '2026-09-02T00:00:00Z');
    await seedMirror([
      { ...BASE_ENTRIES[0]!, data: JSON.stringify(raw) },
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-001-02.json',
        data: JSON.stringify({
          ...titleHit,
          document: {
            ...titleHit.document,
            title: 'RankingMarker',
            notes: [{ category: 'summary', text: 'Filler' }],
          },
        }),
      },
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-001-01.json',
        data: JSON.stringify({
          ...narrativeHit,
          document: {
            ...narrativeHit.document,
            title: 'Filler',
            notes: [{ category: 'summary', text: 'RankingMarker' }],
          },
        }),
      },
    ]);

    for (const q of [
      'DocSummaryMarker',
      'CweNameMarker',
      'VulnDescriptionMarker',
      'VulnSummaryMarker',
    ]) {
      const result = await runToolContract(searchIcsAdvisoriesTool, { q });
      expect(result.structuredContent).toMatchObject({
        totalCount: 1,
        results: [{ advisoryId: 'ICSA-26-260-07' }],
      });
      expect(contentText(result)).toContain('ICSA-26-260-07');
    }
    for (const q of ['VulnTitleMarker', 'VulnDetailsMarker']) {
      const result = await runToolContract(searchIcsAdvisoriesTool, { q });
      expect(result.structuredContent).toMatchObject({ totalCount: 0, results: [] });
      expect(contentText(result)).toContain(q);
    }
    const q = 'RankingMarker';
    const ranked = await runToolContract(searchIcsAdvisoriesTool, {
      q,
      sortBy: 'relevance',
      limit: 1,
    });
    expect(ranked.structuredContent).toMatchObject({
      totalCount: 2,
      results: [{ advisoryId: 'ICSA-26-001-02' }],
      hasMore: true,
    });
    expect(contentText(ranked)).toContain('ICSA-26-001-02');
    const { cursor } = z.object({ cursor: z.string() }).parse(ranked.structuredContent);
    const next = await runToolContract(searchIcsAdvisoriesTool, {
      q,
      sortBy: 'relevance',
      limit: 1,
      cursor,
    });
    expect(next.structuredContent).toMatchObject({
      totalCount: 2,
      results: [{ advisoryId: 'ICSA-26-001-01' }],
      hasMore: false,
    });
    expect(contentText(next)).toContain('ICSA-26-001-01');
    const pastEnd = await runToolContract(searchIcsAdvisoriesTool, {
      q,
      sortBy: 'relevance',
      cursor: encodeCursor({ offset: 3, limit: 1 }),
      limit: 1,
    });
    expect(pastEnd.structuredContent).toMatchObject({ totalCount: 2, results: [], hasMore: false });
    expect(contentText(pastEnd)).toContain('RankingMarker');
  });

  it('applies the 50-item cap through the real index and preserves continuation', async () => {
    const entries = Array.from({ length: 55 }, (_, index) => {
      const id = `ICSA-26-001-${String(index + 1).padStart(2, '0')}`;
      return {
        name: `CSAF-develop/csaf_files/OT/white/2026/${id.toLowerCase()}.json`,
        data: JSON.stringify({
          ...sparseAdvisoryAs(id, '2026-09-01T00:00:00Z'),
          vulnerabilities: [
            { cve: 'CVE-2026-12345', notes: [{ category: 'summary', text: 'CapMarker' }] },
          ],
        }),
      };
    });
    await seedMirror(entries);
    await loadKev();
    const result = await runToolContract(searchIcsAdvisoriesTool, { q: 'CapMarker', limit: 51 });
    const structured = result.structuredContent as { results: unknown[]; cursor: string };
    expect(structured.results).toHaveLength(50);
    for (const [args, notice] of [
      [
        {},
        'Results capped at 20; showing 20. Follow the cursor for more advisories. To return more per page, raise limit up to 50.',
      ],
      [{ limit: 50 }, 'Results capped at 50; showing 50. Follow the cursor for more advisories.'],
      [
        { limit: 51 },
        'Results capped at 50; showing 50. Follow the cursor for more advisories. Requested limit 51; applied 50.',
      ],
    ] as const) {
      const result = await runToolContract(searchIcsAdvisoriesTool, { ...args, q: 'CapMarker' });
      expect(result.structuredContent).toMatchObject({ notice });
      expect(contentText(result)).toContain(notice);
    }
    expect(result.structuredContent).toMatchObject({
      shown: 50,
      cap: 50,
      appliedFilters: { limit: '50' },
      hasMore: true,
    });
    for (const surface of [
      JSON.stringify(result.structuredContent),
      JSON.stringify(result.content),
    ])
      expect(surface).toContain('Requested limit 51; applied 50');
    const last = await runToolContract(searchIcsAdvisoriesTool, {
      q: 'CapMarker',
      limit: 51,
      cursor: structured.cursor,
    });
    expect(last.structuredContent).toMatchObject({ hasMore: false });
    expect((last.structuredContent as { results: unknown[] }).results).toHaveLength(5);
    expect(last.structuredContent).not.toHaveProperty('truncated');
    expect(last.structuredContent).not.toHaveProperty('notice');
    expect(contentText(last)).not.toContain('Follow the cursor');
  });

  it('rejects strict oversized input before inspecting the mirror', async () => {
    vi.stubEnv('CISA_CLAMP_OVERSIZED_INPUTS', 'false');
    resetServerConfig();
    const availability = vi.spyOn(getCsafMirror(), 'availability');
    try {
      const result = await runToolContract(searchIcsAdvisoriesTool, { limit: 51 });
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'read_limit_exceeded', retryable: false } },
      });
      for (const surface of [
        JSON.stringify(result.structuredContent),
        JSON.stringify(result.content),
      ])
        expect(surface).toContain('50');
      expect(availability).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
      resetServerConfig();
    }
  });

  beforeEach(() => {
    resetCsafMirror();
    resetKevCatalog();
    dir = mkdtempSync(join(tmpdir(), 'search-ics-'));
    initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
    initKevCatalog({ refreshCron: '*/30 * * * *', timeoutMs: 5000 });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetCsafMirror();
    resetKevCatalog();
    rmSync(dir, { recursive: true, force: true });
  });

  it('throws mirror_not_ready before the first sync completes', async () => {
    const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
    const input = searchIcsAdvisoriesTool.input.parse({});
    await expect(searchIcsAdvisoriesTool.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'mirror_not_ready' },
    });
  });

  describe('once seeded', () => {
    beforeEach(async () => {
      await seedMirror();
    }, 30000);

    it('echoes filters and zero-hit notices literally', async () => {
      const result = await runToolContract(searchIcsAdvisoriesTool, { vendor: '*probe*' });
      expect(result.structuredContent).toMatchObject({
        results: [],
        appliedFilters: { vendor: '*probe*' },
        notice: expect.stringContaining('vendor=*probe*'),
      });
      expect(markdownHtml(contentText(result)).split('vendor=*probe*')).toHaveLength(3);
    });

    it('renders literal advisory labels, sector notes, dates, CWEs, and link destinations', async () => {
      const result = await runToolContract(searchIcsAdvisoriesTool, { limit: 1 });
      const output = searchIcsAdvisoriesTool.output.parse(result.structuredContent);
      const row = output.results[0]!;
      Object.assign(row, {
        title: '*title* #',
        vendors: ['*vendor*'],
        cwes: ['CWE-20', 'CWE-*weird* <tag>'],
        cweCount: 2,
        initialReleaseDate: '2026-10-30T00:00:00Z *initial* <raw>',
        sectors: ['*sector*'],
        sectorsRaw: '*note*',
        url: 'https://example.org/*web*',
        csafUrl: 'https://example.org/*csaf*',
      });
      // Non-standard upstream CWE values still validate against the output schema.
      expect(searchIcsAdvisoriesTool.output.parse(output).results[0]?.cwes).toEqual(row.cwes);
      const html = markdownHtml(firstText(searchIcsAdvisoriesTool.format?.(output)));
      for (const value of [row.title, ...row.vendors, ...row.sectors, row.sectorsRaw])
        expect(html).toContain(value);
      expect(html).toContain('CWE-20, CWE-*weird* &lt;tag&gt;');
      expect(html).toContain('2026-10-30T00:00:00Z *initial* &lt;raw&gt;');
      expect(html).not.toContain('<em>weird</em>');
      for (const url of [row.url, row.csafUrl]) expect(html).toContain(`href="${url}">${url}</a>`);
    });

    it('full-text search finds the matching advisory and content[]/structuredContent match', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({
        q: 'Remote Code Execution',
        sortBy: 'relevance',
      });
      const result = await searchIcsAdvisoriesTool.handler(input, ctx);
      expect(result.results).toHaveLength(1);
      const text = firstText(searchIcsAdvisoriesTool.format?.(result));
      const advisory = result.results[0];
      expect(text).toContain(advisory?.advisoryId as string);
      expect(text).toContain(advisory?.title as string);
      expect(text).toContain(advisory?.attribution as string);
      expect(text).toContain(advisory?.url as string);
      expect(text).toContain(advisory?.csafUrl as string);
    });

    it('caps results at limit and discloses truncated/shown/cap', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({ limit: 1, sortBy: 'revised' });
      const result = await searchIcsAdvisoriesTool.handler(input, ctx);
      expect(result.results).toHaveLength(1);
      expect(result.hasMore).toBe(true);
      const enrichment = getEnrichment(ctx);
      expect(enrichment.totalCount).toBe(3);
      expect(enrichment.truncated).toBe(true);
      expect(enrichment.shown).toBe(1);
      expect(enrichment.cap).toBe(1);
    });

    it('emits sectorCoverage when a sector filter is applied', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({ sector: 'Energy' });
      await searchIcsAdvisoriesTool.handler(input, ctx);
      /* The fixture index holds one advisory with no sector note of three. */
      const coverage = getEnrichment(ctx).sectorCoverage as string;
      expect(coverage).toMatch(/^1 of 3 advisories carries no sector note/);
      expect(coverage).toContain('near-zero before 2017');
      expect(coverage).toContain('ICSA-12-349-01');
      expect(coverage).toContain('ICSA-15-335-03');
      expect(coverage).not.toContain('every advisory published before 2017 is excluded');
    });

    it('emits cvssCoverage when a score filter is applied', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({ severity: 'CRITICAL' });
      await searchIcsAdvisoriesTool.handler(input, ctx);
      expect(getEnrichment(ctx).cvssCoverage).toMatch(/^1 advisory scores only in CVSS v2/);
    });

    it('prints the coverage counts it reads from the index thousands-grouped, on both surfaces', async () => {
      const service = getCsafMirror();
      const search = service.search.bind(service);
      vi.spyOn(service, 'search').mockImplementationOnce(async (...args) => ({
        ...(await search(...args)),
        coverage: { total: 3937, noSector: 729, v2Only: 1392, noCvss: 3 },
      }));
      const result = await runToolContract(searchIcsAdvisoriesTool, {
        sector: 'Energy',
        cvssMin: 1,
      });
      const structured = result.structuredContent as Structured & {
        cvssCoverage: string;
        sectorCoverage: string;
      };
      expect(structured.sectorCoverage).toMatch(/^729 of 3,937 advisories carry no sector note/);
      expect(structured.cvssCoverage).toMatch(/^1,392 advisories score only in CVSS v2/);
      expect(structured.cvssCoverage).toContain('3 advisories carry no CVSS score');
      expect(contentText(result)).toContain(structured.sectorCoverage);
      expect(contentText(result)).toContain(structured.cvssCoverage);
    });

    it('agrees the coverage sentences with a count of one, on both surfaces', async () => {
      const service = getCsafMirror();
      const search = service.search.bind(service);
      vi.spyOn(service, 'search').mockImplementationOnce(async (...args) => ({
        ...(await search(...args)),
        coverage: { total: 1, noSector: 1, v2Only: 1, noCvss: 1 },
      }));
      const result = await runToolContract(searchIcsAdvisoriesTool, {
        sector: 'Energy',
        cvssMin: 1,
      });
      const structured = result.structuredContent as Structured & {
        cvssCoverage: string;
        sectorCoverage: string;
      };
      expect(structured.sectorCoverage).toMatch(/^1 of 1 advisory carries no sector note/);
      expect(structured.cvssCoverage).toMatch(/^1 advisory scores only in CVSS v2/);
      expect(structured.cvssCoverage).toContain('1 advisory carries no CVSS score');
      expect(contentText(result)).toContain(structured.sectorCoverage);
      expect(contentText(result)).toContain(structured.cvssCoverage);
    });

    it('states no advisory-corpus count that drifts with each index refresh', () => {
      const definition = JSON.stringify({
        description: searchIcsAdvisoriesTool.description,
        input: z.toJSONSchema(searchIcsAdvisoriesTool.input),
        output: z.toJSONSchema(searchIcsAdvisoriesTool.output),
      });
      expect(definition).toContain('Sector filtering reaches only advisories');
      expect(definition).not.toMatch(DRIFTING_CATALOG_COUNT);
    });

    it.each([
      '3,926 CSAF 2.0 documents',
      'covers 12,321 distinct CVEs',
      'ICSA (3,738 documents)',
      'medical devices (188)',
      'Absent on the two advisories with no CVSS',
      '729 advisories carry no sector note',
    ])('the drift matcher catches %j', (text) => {
      expect(text).toMatch(DRIFTING_CATALOG_COUNT);
    });

    it.each(['(CVE-2021-44228)', 'up to 50 per page', 'ICSA-16-231-01-0', 'BOD 26-04'])(
      'the drift matcher passes %j',
      (text) => {
        expect(text).not.toMatch(DRIFTING_CATALOG_COUNT);
      },
    );

    it('a capped page keeps KEV coverage guidance on both surfaces', async () => {
      const result = await runToolContract(searchIcsAdvisoriesTool, { limit: 1 });
      expect((result.structuredContent as Structured).notice).toBe(
        'Results capped at 1; showing 1. Follow the cursor for more advisories. To return more per page, raise limit up to 50. KEV membership was not evaluated: the KEV catalog snapshot has not loaded yet, so these results carry no kevCves. Retry in a few seconds, or pass the listed CVEs to cisa_check_cve_status.',
      );
      expect(contentText(result)).toContain((result.structuredContent as Structured).notice);
    });

    it('throws invalid_cvss_range when cvssMin exceeds cvssMax', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({ cvssMin: 9, cvssMax: 1 });
      await expect(searchIcsAdvisoriesTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'invalid_cvss_range' },
      });
    });

    it('throws invalid_date_range for publishedFrom after publishedTo', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({
        publishedFrom: '2026-09-10',
        publishedTo: '2026-01-01',
      });
      await expect(searchIcsAdvisoriesTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'invalid_date_range' },
      });
    });

    it('throws invalid_date_range for revisedFrom after revisedTo', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({
        revisedFrom: '2026-09-10',
        revisedTo: '2026-01-01',
      });
      await expect(searchIcsAdvisoriesTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'invalid_date_range' },
      });
    });

    it('throws relevance_sort_without_query when sortBy is relevance and q is absent', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const input = searchIcsAdvisoriesTool.input.parse({ sortBy: 'relevance' });
      await expect(searchIcsAdvisoriesTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'relevance_sort_without_query' },
      });
    });

    it('a cursor walked past the end of the matches returns an empty page with hasMore: false', async () => {
      const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const page1 = await searchIcsAdvisoriesTool.handler(
        searchIcsAdvisoriesTool.input.parse({ limit: 2, sortBy: 'revised' }),
        ctx,
      );
      expect(page1.hasMore).toBe(true);
      expect(page1.cursor).toBeDefined();

      const ctx2 = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
      const page2 = await searchIcsAdvisoriesTool.handler(
        searchIcsAdvisoriesTool.input.parse({ limit: 2, sortBy: 'revised', cursor: page1.cursor }),
        ctx2,
      );
      expect(page2.results).toHaveLength(1); /* 3 total, 2 shown on page 1, 1 remains */
      expect(page2.hasMore).toBe(false);
      expect(page2.cursor).toBeUndefined();
    });

    it('through the contract, both surfaces carry the same result fields and the filter echo', async () => {
      const result = await runToolContract(searchIcsAdvisoriesTool, {
        vendor: 'acme',
        limit: 1,
      });
      expect(result.isError).toBeFalsy();
      const structured = result.structuredContent as {
        appliedFilters: Record<string, string>;
        results: Array<Record<string, unknown>>;
        totalCount: number;
      };
      expect(structured.totalCount).toBe(1);
      expect(structured.appliedFilters).toEqual({
        vendor: 'acme',
        sortBy: 'revised',
        order: 'desc',
        limit: '1',
        offset: '0',
      });
      const advisory = structured.results[0] ?? {};
      expect(Object.keys(advisory).sort()).toEqual(
        [
          'advisoryId',
          'attribution',
          'csafUrl',
          'cveCount',
          'cves',
          'cweCount',
          'cwes',
          'initialReleaseDate',
          'maxCvss',
          'productCount',
          'published',
          'publisherCategory',
          'revised',
          'revision',
          'sectors',
          'sectorsRaw',
          'series',
          'title',
          'url',
          'vendorCount',
          'vendors',
        ].sort(),
      );
      const text = contentText(result);
      expect(text).toContain('### ICSA-26-260-07 — Acme Widgets PLC Remote Code Execution');
      expect(text).toContain('**Published:** 2026-09-17');
      expect(text).toContain('**Initial release date (CSAF):** 2026-09-17T12:00:00.000000Z');
      expect(text).toContain('**CVEs (1):** CVE-2026-12345');
      expect(text).toContain('**CWEs (1):** CWE-20');
      expect(text).toContain('**Applied filters:** vendor=acme');
    });

    it('accepts a limit above the workload cap but rejects above the hard ceiling', () => {
      expect(searchIcsAdvisoriesTool.input.parse({ limit: 51 }).limit).toBe(51);
      expect(() => searchIcsAdvisoriesTool.input.parse({ limit: 1001 })).toThrow();
    });

    it('rejects a malformed cve filter', () => {
      expect(() => searchIcsAdvisoriesTool.input.parse({ cve: 'not-a-cve' })).toThrow();
    });

    it('rejects a severity value outside the declared band enum', () => {
      expect(() => searchIcsAdvisoriesTool.input.parse({ severity: 'ULTRA' })).toThrow();
    });

    describe('cve and cwe case and whitespace', () => {
      const run = (args: Record<string, string>) =>
        runToolContract(
          searchIcsAdvisoriesTool,
          args as z.input<typeof searchIcsAdvisoriesTool.input>,
        );

      it.each([
        ['cve', 'CVE-2026-12345', ['ICSA-26-260-07']],
        ['cve', 'CVE-2014-0002', ['ICSA-14-035-01']],
        ['cwe', 'CWE-20', ['ICSA-26-260-07']],
      ])('%s %s in canonical form matches its advisories', async (key, value, expected) => {
        const structured = (await run({ [key]: value })).structuredContent as Structured;
        expect(structured.results.map((item) => item.advisoryId)).toEqual(expected);
        expect(structured.appliedFilters[key]).toBe(value);
      });

      it.each([
        ['cve', ' cve-2026-12345 ', 'CVE-2026-12345'],
        ['cve', 'cve_2026_12345', 'CVE-2026-12345'],
        ['cwe', 'cwe_20', 'CWE-20'],
        ['cve', 'Cve-2014-0002\t', 'CVE-2014-0002'],
        ['cwe', 'cwe-20\n', 'CWE-20'],
        ['cwe', ' Cwe-20 ', 'CWE-20'],
      ])(
        '%s %j returns what %s returns and echoes the canonical form on both surfaces',
        async (key, variant, canonical) => {
          const expected = (await run({ [key]: canonical })).structuredContent as Structured;
          const result = await run({ [key]: variant });
          expect(result.isError).toBeFalsy();
          const structured = result.structuredContent as Structured;
          expect(structured.totalCount).toBeGreaterThan(0);
          expect(structured.results).toEqual(expected.results);
          expect(structured.appliedFilters[key]).toBe(canonical);
          expect(contentText(result)).toContain(`${key}=${canonical}`);
        },
      );

      it('preserves an empty result for an absent CWE written with an underscore', async () => {
        const result = await run({ cwe: 'cwe_79' });
        expect(result.structuredContent).toMatchObject({
          appliedFilters: { cwe: 'CWE-79' },
          results: [],
          totalCount: 0,
        });
        expect(contentText(result)).toContain('cwe=CWE-79');
      });

      it.each([
        ['cve', 'CVE-26'],
        ['cve', 'cve_2026_123'],
        ['cve', '  '],
        ['cwe', 'cwe__'],
        ['cwe', 'CWE-'],
        ['cwe', '\t'],
      ])('%s %j still fails the pattern as InvalidParams', async (key, value) => {
        const result = await run({ [key]: value });
        expect(result.isError).toBe(true);
        const structured = result.structuredContent as { error: { code: number } };
        expect(structured.error.code).toBe(JsonRpcErrorCode.InvalidParams);
        expect(contentText(result)).toContain(key);
      });
    });

    describe('zero-hit notice: a filter that matches nothing on its own', () => {
      it.each(['vendor', 'product'])(
        'rejects mark-only %s with field-specific recovery',
        async (field) => {
          const result = await runToolContract(searchIcsAdvisoriesTool, {
            [field]: '\u0301\u0302',
          });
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
      it('suggests whole-token vendor and product matches with advisory counts on both surfaces', async () => {
        for (const [input, expected] of [
          [
            { vendor: 'Ácme Unknown', product: 'X200' },
            'Filtered vendor suggestions (advisories per label): "Acme Industries" (1)',
          ],
          [
            { product: 'Widget Unknown' },
            'Index-wide product suggestions (advisories per label): "Widget Controller X200" (1)',
          ],
        ] as const) {
          const result = await runToolContract(searchIcsAdvisoriesTool, input);
          expect(result.structuredContent).toMatchObject({
            notice: expect.stringContaining(expected),
          });
          expect(contentText(result)).toContain(expected);
        }
      });

      it('caps suggestion lists at 10 with singular/plural overflow and thousands-grouped counts on both surfaces', async () => {
        const makeProducts = (prefix: string, count: number) =>
          Array.from({ length: count }, (_, i) => ({
            category: 'product_name',
            name: `${prefix} Unit ${String(i + 1).padStart(2, '0')}`,
            product: {
              name: `${prefix} Unit ${String(i + 1).padStart(2, '0')}`,
              product_id: `${prefix}-${i + 1}`,
            },
          }));
        const makeAdvisory = (
          id: string,
          vendors: string[],
          productPrefix: string,
          productCount: number,
        ) => ({
          ...structuredClone(FULL_ADVISORY),
          document: {
            ...structuredClone(FULL_ADVISORY.document),
            tracking: {
              ...structuredClone(FULL_ADVISORY.document.tracking),
              id,
            },
          },
          product_tree: {
            branches: vendors.map((vendorName, vi) => ({
              category: 'vendor',
              name: vendorName,
              branches:
                vi === 0 ? makeProducts(productPrefix, productCount) : makeProducts(`Side${vi}`, 1),
            })),
          },
        });

        /* Exact 10 candidates: no overflow sentence. */
        await seedMirror([
          {
            name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-10.json',
            data: JSON.stringify(makeAdvisory('ICSA-26-260-10', ['Alpha Corp'], 'AlphaProd', 10)),
          },
          {
            name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-11.json',
            data: JSON.stringify(makeAdvisory('ICSA-26-260-11', ['Beta Corp'], 'BetaProd', 11)),
          },
          {
            name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-12.json',
            data: JSON.stringify(
              makeAdvisory(
                'ICSA-26-260-12',
                Array.from(
                  { length: 12 },
                  (_, i) => `GammaCorp Division ${String(i + 1).padStart(2, '0')}`,
                ),
                'GammaProd',
                13,
              ),
            ),
          },
        ]);
        const tenResult = await runToolContract(searchIcsAdvisoriesTool, {
          product: 'AlphaProd Missing',
        });
        const tenNotice = (tenResult.structuredContent as Structured).notice as string;
        expect(tenNotice).toContain('AlphaProd Unit 10');
        expect(tenNotice).not.toContain('more label');
        expect(contentText(tenResult)).toContain(tenNotice);

        /* 11 candidates: 10 listed + singular overflow. */
        const elevenResult = await runToolContract(searchIcsAdvisoriesTool, {
          product: 'BetaProd Missing',
        });
        const elevenNotice = (elevenResult.structuredContent as Structured).notice as string;
        expect(elevenNotice).toContain(
          '1 more label shares a word; search a shorter part of the name (a model or family word) to match it.',
        );
        expect(elevenNotice).not.toContain('BetaProd Unit 11');
        expect(contentText(elevenResult)).toContain(elevenNotice);
        expect(markdownHtml(contentText(elevenResult))).toContain('1 more label shares a word');

        /* Both vendor (>10) and product (>10) missing in one call: each caps independently at 10. */
        const bothResult = await runToolContract(searchIcsAdvisoriesTool, {
          vendor: 'GammaCorp Missing',
          product: 'GammaProd Missing',
        });
        const bothNotice = (bothResult.structuredContent as Structured).notice as string;
        expect(bothNotice).toContain(
          '2 more labels share a word; search a shorter part of the name to match them.',
        );
        expect(bothNotice).toContain(
          '3 more labels share a word; search a shorter part of the name (a model or family word) to match them.',
        );
        expect(bothNotice).not.toContain('GammaCorp Division 11');
        expect(bothNotice).not.toContain('GammaProd Unit 11');
        expect(contentText(bothResult)).toContain(bothNotice);

        /* Thousands-grouped suggestion counts and plural overflow (> 1,000). */
        const service = getCsafMirror();
        const search = service.search.bind(service);
        vi.spyOn(service, 'search').mockImplementationOnce(async (...args) => ({
          ...(await search(...args)),
          filterCounts: [
            {
              filter: 'product',
              alone: 0,
              restoredByDropping: 0,
              suggestions: Array.from({ length: 10 }, (_, i) => ({
                label: i === 0 ? 'Siemens SIMATIC S7' : `SIMATIC Model ${i}`,
                count: i === 0 ? 1074 : 10,
              })),
              suggestionTotal: 3100,
            },
          ],
        }));
        const largeResult = await runToolContract(searchIcsAdvisoriesTool, {
          product: 'SIMATIC S7-9999 CPU Controller',
        });
        const largeNotice = (largeResult.structuredContent as Structured).notice as string;
        expect(largeNotice).toContain('"Siemens SIMATIC S7" (1,074)');
        expect(largeNotice).toContain(
          '3,090 more labels share a word; search a shorter part of the name (a model or family word) to match them.',
        );
        expect(contentText(largeResult)).toContain(largeNotice);
        expect(markdownHtml(contentText(largeResult))).toContain('3,090 more labels share a word');

        /* q description documents singular/plural matching. */
        expect(searchIcsAdvisoriesTool.input.shape.q.description).toContain('singular and plural');
      });

      it('matches singular and plural forms identically in q with shared relevance order and cursor scope', async () => {
        const makeWithTitle = (id: string, title: string, summary: string) => {
          const doc = structuredClone(FULL_ADVISORY);
          doc.document.tracking.id = id;
          doc.document.title = title;
          doc.document.notes = [{ category: 'summary', title: 'Summary', text: summary }];
          return doc;
        };
        await seedMirror([
          {
            name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-21.json',
            data: JSON.stringify(
              makeWithTitle(
                'ICSA-26-260-21',
                'Infusion Pump Buffer Overflow',
                'Database authentication bypass in HTTP firmware.',
              ),
            ),
          },
          {
            name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-22.json',
            data: JSON.stringify(
              makeWithTitle(
                'ICSA-26-260-22',
                'Infusion Pumps Protective Relays',
                'Buffer overflows in HTTPS BIOS RTOS Windows controller.',
              ),
            ),
          },
        ]);

        const singular = (
          await runToolContract(searchIcsAdvisoriesTool, {
            q: 'infusion pump',
            sortBy: 'relevance',
            limit: 1,
          })
        ).structuredContent as Structured & { cursor?: string };
        const plural = (
          await runToolContract(searchIcsAdvisoriesTool, {
            q: 'infusion pumps',
            sortBy: 'relevance',
            limit: 1,
          })
        ).structuredContent as Structured & { cursor?: string };

        expect(singular.totalCount).toBe(2);
        expect(plural.totalCount).toBe(2);
        expect(singular.results.map((r) => r.advisoryId)).toEqual(
          plural.results.map((r) => r.advisoryId),
        );
        /* Cursor issued by singular query continues cleanly under plural query. */
        const page2 = await runToolContract(searchIcsAdvisoriesTool, {
          q: 'infusion pumps',
          sortBy: 'relevance',
          limit: 1,
          cursor: singular.cursor,
        });
        expect(page2.isError).toBeFalsy();
        expect((page2.structuredContent as Structured).results).toHaveLength(1);

        /* Databases/bypasses/relays/overflows match symmetrically; unpaired http/https do not cross-match. */
        for (const [a, b, minExpected] of [
          ['buffer overflow', 'buffer overflows', 2],
          ['database', 'databases', 1],
          ['bypass', 'bypasses', 1],
          ['protective relay', 'protective relays', 1],
        ] as const) {
          const resA = (await runToolContract(searchIcsAdvisoriesTool, { q: a }))
            .structuredContent as Structured;
          const resB = (await runToolContract(searchIcsAdvisoriesTool, { q: b }))
            .structuredContent as Structured;
          expect(resA.totalCount).toBeGreaterThanOrEqual(minExpected);
          expect(resA.totalCount).toBe(resB.totalCount);
          expect(resA.results.map((r) => r.advisoryId)).toEqual(
            resB.results.map((r) => r.advisoryId),
          );
        }
        for (const [q, expected] of [
          ['http', 1],
          ['https', 1],
          ['window', 0],
          ['bio', 0],
          ['rto', 0],
        ] as const) {
          const res = (await runToolContract(searchIcsAdvisoriesTool, { q }))
            .structuredContent as Structured;
          expect(res.totalCount).toBe(expected);
        }

        /* Worst-case 511-char query (128 3-letter words → 128 OR groups) executes cleanly in FTS5. */
        const worstCaseQ = `${'aaa '.repeat(127)}aaa`;
        expect(worstCaseQ).toHaveLength(511);
        const worstRes = await runToolContract(searchIcsAdvisoriesTool, { q: worstCaseQ });
        expect(worstRes.isError).toBeFalsy();
        expect((worstRes.structuredContent as Structured).totalCount).toBe(0);
      });
      it('vendor: notes vendor names are unnormalized', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ vendor: 'NoSuchVendorXYZ' });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        expect(getEnrichment(ctx).notice).toContain('not normalized');
      });

      it('sector: notes the 2017 coverage boundary', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ sector: 'Dams' });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        expect(getEnrichment(ctx).notice).toContain('Sector coverage is near-zero before 2017');
      });

      it('series ICSMA: notes what the series covers', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ series: 'ICSMA' });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        expect(getEnrichment(ctx).notice).toContain('ICSMA covers medical devices');
      });

      it('cve: routes to cisa_check_cve_status', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ cve: 'CVE-2099-00001' });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        expect(getEnrichment(ctx).notice).toContain('cisa_check_cve_status');
      });

      it('q, which has no fragment of its own: named with what to do', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, {
          q: 'nonexistentquerytoken',
        });
        const notice = (result.structuredContent as Structured).notice;
        expect(notice).toBe(
          'q=nonexistentquerytoken matches no advisory on its own — relax or drop it.',
        );
        expect(contentText(result)).toContain(notice as string);
      });

      it('cwe: explains exact CWE matching and routes to cisa_search_kev', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ cwe: 'CWE-99999' });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        const notice = getEnrichment(ctx).notice as string;
        expect(notice).toContain('No ICS advisory lists that CWE');
        expect(notice).toContain('cisa_search_kev');
        expect(notice).not.toContain('may be incomplete');
      });

      it('inKev true: says no advisory covers a KEV CVE', async () => {
        await loadKev([]);
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ inKev: true });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        expect(getEnrichment(ctx).notice).toContain('drop inKev');
      });
    });

    describe('zero-hit notice: per-filter counts decide which filter is named', () => {
      const run = (args: z.input<typeof searchIcsAdvisoriesTool.input>) =>
        runToolContract(searchIcsAdvisoriesTool, args);
      const noticeOf = async (args: z.input<typeof searchIcsAdvisoriesTool.input>) => {
        const result = await run(args);
        const structured = result.structuredContent as Structured;
        expect(structured.totalCount).toBe(0);
        /* The same notice reaches content[]. */
        expect(contentText(result)).toContain(structured.notice as string);
        return structured.notice as string;
      };

      it('every filter matches alone: names what dropping each restores, and no CWE fragment', async () => {
        /* cwe alone matches ICSA-26-260-07, publishedTo alone ICSA-14-035-01. */
        const notice = await noticeOf({ cwe: 'CWE-20', publishedTo: '2015-01-01' });
        expect(notice).toBe(
          'Every filter matches advisories on its own; dropping cwe restores 1 advisory, dropping publishedTo restores 1 advisory.',
        );
      });

      it('the one filter matching nothing is named with what dropping it restores, and the vendor that matches is not blamed', async () => {
        const notice = await noticeOf({ vendor: 'acme', cve: 'CVE-2099-00001' });
        expect(notice).toBe(
          'No ICS advisory covers that CVE; call cisa_check_cve_status to see whether it is in KEV instead. Dropping cve restores 1 advisory.',
        );
      });

      it('a filter with no fragment of its own that matches nothing is named', async () => {
        const notice = await noticeOf({ vendor: 'acme', cvssMax: 1 });
        expect(notice).toBe(
          'cvssMax=1 matches no advisory on its own — relax or drop it. Dropping cvssMax restores 1 advisory.',
        );
      });

      it('a sector that matches alone draws no sector fragment', async () => {
        const notice = await noticeOf({ sector: 'Energy', publishedTo: '2015-01-01' });
        expect(notice).not.toContain('Sector coverage');
        expect(notice).toBe(
          'Every filter matches advisories on its own; dropping sector restores 1 advisory, dropping publishedTo restores 1 advisory.',
        );
      });

      it('inKev true that matches alone draws no inKev fragment', async () => {
        await loadKev(['CVE-2026-12345']);
        const notice = await noticeOf({ inKev: true, publishedTo: '2015-01-01' });
        expect(notice).not.toContain('drop inKev');
        expect(notice).toBe(
          'Every filter matches advisories on its own; dropping inKev restores 1 advisory, dropping publishedTo restores 1 advisory.',
        );
      });

      it('two filters matching nothing are both named, with no drop-one sentence', async () => {
        const notice = await noticeOf({ cve: 'CVE-2099-00001', product: 'nosuchproduct' });
        expect(notice).toBe(
          'No ICS advisory covers that CVE; call cisa_check_cve_status to see whether it is in KEV instead. product=nosuchproduct matches no advisory on its own — relax or drop it.',
        );
      });

      it('says when dropping the one filter matching nothing restores nothing', async () => {
        const notice = await noticeOf({
          cve: 'CVE-2099-00001',
          vendor: 'acme',
          publisher: 'other',
        });
        expect(notice).toContain(
          'Dropping cve alone restores nothing: the other filters match no advisory together either.',
        );
        expect(notice).not.toContain('not normalized');
      });

      it('says when no single filter explains the miss', async () => {
        const notice = await noticeOf({
          vendor: 'acme',
          publisher: 'other',
          publishedTo: '2015-01-01',
        });
        expect(notice).toBe(
          'Every filter matches advisories on its own, but no single filter explains the miss — only relaxing two or more of them together restores a result.',
        );
      });

      it('prints the counts it reads thousands-grouped', async () => {
        const service = getCsafMirror();
        const search = service.search.bind(service);
        vi.spyOn(service, 'search').mockImplementationOnce(async (...args) => ({
          ...(await search(...args)),
          filterCounts: [
            { filter: 'vendor', alone: 1046, restoredByDropping: 0 },
            { filter: 'cve', alone: 0, restoredByDropping: 1046 },
          ],
        }));
        const notice = await noticeOf({ vendor: 'acme', cve: 'CVE-2099-00001' });
        expect(notice).toContain('Dropping cve restores 1,046 advisories.');
      });

      it('a cursor past the end of a non-zero result is not a zero-hit: no count pass, no notice', async () => {
        const search = vi.spyOn(getCsafMirror(), 'search');
        const cursor = encodeCursor({ offset: 5, limit: 2 });
        const past = await run({ publisher: 'coordinator', limit: 2, cursor });
        const structured = past.structuredContent as Structured;
        expect(structured.results).toEqual([]);
        expect(structured.totalCount).toBe(2);
        expect(structured.notice).toBeUndefined();
        expect(await search.mock.results[0]?.value).not.toHaveProperty('filterCounts');
      });

      it.each(['q', 'vendor', 'product'])(
        '%s past the 512-character ceiling fails as search_text_too_long with its recovery on both surfaces',
        async (field) => {
          const accepted = await run({ [field]: 'Ã'.repeat(512) });
          expect(accepted.structuredContent).toMatchObject({ results: [], totalCount: 0 });
          const result = await run({ [field]: 'Ã'.repeat(513) });
          expect(result.isError).toBe(true);
          expect(result.structuredContent).toMatchObject({
            error: {
              code: JsonRpcErrorCode.ValidationError,
              data: {
                reason: 'search_text_too_long',
                retryable: false,
                field,
                recovery: { hint: expect.stringContaining(`Shorten ${field}`) },
              },
            },
          });
          expect(contentText(result)).toContain(`Shorten ${field} to at most 512 characters`);
        },
      );

      it('runs the count pass only on a zero-hit result', async () => {
        const search = vi.spyOn(getCsafMirror(), 'search');
        await run({ vendor: 'acme' });
        await run({ limit: 1 });
        expect(await search.mock.results[0]?.value).not.toHaveProperty('filterCounts');
        expect(await search.mock.results[1]?.value).not.toHaveProperty('filterCounts');
        await run({ vendor: 'acme', publisher: 'other' });
        expect(await search.mock.results[2]?.value).toHaveProperty('filterCounts');
      });
    });

    describe('zero-hit notice on a series the fixture index holds', () => {
      beforeEach(async () => {
        await seedMirror([
          ...BASE_ENTRIES,
          {
            name: 'CSAF-develop/csaf_files/OT/white/2019/icsma-19-001-01.json',
            data: JSON.stringify(
              sparseAdvisoryAs('ICSMA-19-001-01', '2019-01-01T00:00:00.000000Z'),
            ),
          },
        ]);
      }, 30000);

      it('series ICSMA that matches alone draws no ICSMA fragment', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, {
          series: 'ICSMA',
          vendor: 'acme',
        });
        const structured = result.structuredContent as Structured;
        expect(structured.totalCount).toBe(0);
        expect(structured.notice).toBe(
          'Every filter matches advisories on its own; dropping vendor restores 1 advisory, dropping series restores 1 advisory.',
        );
      });
    });

    describe('q with no searchable token', () => {
      it.each([
        ['whitespace', '   '],
        ['bare quotes', '""'],
        ['punctuation', '-- !!'],
      ])(
        '%s fails as empty_search_text with its recovery hint on both surfaces',
        async (_label, q) => {
          const result = await runToolContract(searchIcsAdvisoriesTool, { q, limit: 1 });
          expect(result.isError).toBe(true);
          const text = contentText(result);
          expect(text).toContain('q contains no searchable word');
          expect(text).toContain('Put at least one word or number in q');
          expect(JSON.stringify(result.structuredContent)).toContain('empty_search_text');
        },
      );

      it('also fails under sortBy relevance instead of ranking the whole corpus', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ q: '""', sortBy: 'relevance' });
        await expect(searchIcsAdvisoriesTool.handler(input, ctx)).rejects.toMatchObject({
          data: { reason: 'empty_search_text' },
        });
      });
    });

    describe('cwe filter', () => {
      it('matches exact CWE membership and echoes cwe in appliedFilters on both surfaces', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, { cwe: 'CWE-20' });
        const structured = result.structuredContent as Structured;
        expect(structured.results.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);
        expect(structured.appliedFilters.cwe).toBe('CWE-20');
        expect(structured.notice ?? '').not.toContain('may be incomplete');
        expect(contentText(result)).toContain('cwe=CWE-20');
      });

      it('AND-combines with the other filters', async () => {
        const hit = await runToolContract(searchIcsAdvisoriesTool, {
          cwe: 'CWE-20',
          severity: 'CRITICAL',
        });
        expect((hit.structuredContent as Structured).totalCount).toBe(1);
        const miss = await runToolContract(searchIcsAdvisoriesTool, {
          cwe: 'CWE-20',
          publisher: 'other',
        });
        expect((miss.structuredContent as Structured).totalCount).toBe(0);
      });

      it('rejects a malformed cwe at the schema', () => {
        expect(() => searchIcsAdvisoriesTool.input.parse({ cwe: '787' })).toThrow();
      });

      describe('on an index an older ingest built', () => {
        beforeEach(async () => {
          const handle = await getCsafMirror().mirrorInstance.raw();
          handle.exec("DELETE FROM mirror_meta WHERE key = 'ingest_content_version'");
        });

        it('a zero-hit cwe search is disclosed as possibly incomplete, not answered confidently', async () => {
          const handle = await getCsafMirror().mirrorInstance.raw();
          handle.exec('DELETE FROM advisory_cwes');
          const result = await runToolContract(searchIcsAdvisoriesTool, { cwe: 'CWE-20' });
          const structured = result.structuredContent as Structured;
          expect(structured.totalCount).toBe(0);
          expect(structured.notice).toContain('may be incomplete');
          expect(structured.notice).not.toContain('No ICS advisory lists that CWE');
          expect(structured.notice).not.toContain('No advisory matches');
          expect(contentText(result)).toContain('may be incomplete');
        });

        it('a zero-hit cwe beside another filter is never named as matching nothing, and no count sentence leans on it', async () => {
          const handle = await getCsafMirror().mirrorInstance.raw();
          handle.exec('DELETE FROM advisory_cwes');
          const result = await runToolContract(searchIcsAdvisoriesTool, {
            cwe: 'CWE-20',
            vendor: 'acme',
          });
          const structured = result.structuredContent as Structured;
          expect(structured.totalCount).toBe(0);
          expect(structured.notice).toMatch(/^This cwe result may be incomplete/);
          for (const claim of ['cwe=', 'No ICS advisory lists', 'Dropping', 'Every filter']) {
            expect(structured.notice).not.toContain(claim);
          }
          expect(contentText(result)).toContain(structured.notice as string);
        });

        it('another filter matching nothing is still named beside the withheld cwe', async () => {
          const handle = await getCsafMirror().mirrorInstance.raw();
          handle.exec('DELETE FROM advisory_cwes');
          const notice = (
            (await runToolContract(searchIcsAdvisoriesTool, { cwe: 'CWE-20', cvssMax: 1 }))
              .structuredContent as Structured
          ).notice as string;
          expect(notice).toMatch(/^cvssMax=1 matches no advisory on its own — relax or drop it\. /);
          expect(notice).toContain('may be incomplete');
          expect(notice).not.toContain('Dropping');
        });

        it('a cwe search with hits omits cwes/cweCount and carries the same disclosure', async () => {
          const result = await runToolContract(searchIcsAdvisoriesTool, { cwe: 'CWE-20' });
          const structured = result.structuredContent as Structured;
          expect(structured.totalCount).toBe(1);
          expect(structured.results[0]).not.toHaveProperty('cwes');
          expect(structured.results[0]).not.toHaveProperty('cweCount');
          expect(structured.notice).toContain('may be incomplete');
          expect(contentText(result)).not.toContain('**CWEs');
        });

        it('a search without cwe omits cwes/cweCount and discloses why on both surfaces', async () => {
          const result = await runToolContract(searchIcsAdvisoriesTool, { vendor: 'acme' });
          const structured = result.structuredContent as Structured;
          expect(structured.totalCount).toBe(1);
          expect(structured.results[0]).not.toHaveProperty('cwes');
          expect(structured.results[0]).not.toHaveProperty('cweCount');
          expect(structured.notice).toContain('Per-result cwes and cweCount are omitted');
          expect(contentText(result)).not.toContain('**CWEs');
          expect(contentText(result)).toContain('Per-result cwes and cweCount are omitted');
        });

        it('a zero-hit search without cwe keeps unrelated filter diagnostics beside the CWE omission notice', async () => {
          const result = await runToolContract(searchIcsAdvisoriesTool, {
            vendor: 'NoSuchVendorXYZ',
          });
          const structured = result.structuredContent as Structured;
          expect(structured.totalCount).toBe(0);
          expect(structured.notice).toContain('not normalized');
          expect(structured.notice).toContain('Per-result cwes and cweCount are omitted');
          expect(contentText(result)).toContain(structured.notice as string);
        });

        it('a capped page without cwe keeps both the cap guidance and the CWE omission notice', async () => {
          const result = await runToolContract(searchIcsAdvisoriesTool, { limit: 1 });
          const structured = result.structuredContent as Structured;
          expect(structured.results[0]).not.toHaveProperty('cwes');
          expect(structured.notice).toContain('Results capped at 1; showing 1.');
          expect(structured.notice).toContain('Per-result cwes and cweCount are omitted');
        });

        it('an index at version 3 (>= CWE_INGEST_CONTENT_VERSION) still returns cwes and cweCount without CWE omission notice', async () => {
          const handle = await getCsafMirror().mirrorInstance.raw();
          handle.exec(
            "INSERT OR REPLACE INTO mirror_meta (key, value) VALUES ('ingest_content_version', '3')",
          );
          const result = await runToolContract(searchIcsAdvisoriesTool, { vendor: 'acme' });
          const structured = result.structuredContent as Structured;
          expect(structured.results[0]).toMatchObject({ cwes: ['CWE-20'], cweCount: 1 });
          expect(structured.notice ?? '').not.toContain('cwes and cweCount are omitted');
          expect(contentText(result)).toContain('**CWEs (1):** CWE-20');
        });
      });
    });
  });

  describe('advisory IDs carrying a revision suffix', () => {
    beforeEach(async () => {
      await seedMirror([
        ...BASE_ENTRIES,
        {
          name: 'CSAF-develop/csaf_files/OT/white/2010/icsa-10-316-01a.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSA-10-316-01A', '2010-11-12T00:00:00.000000Z')),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2010/icsa-10-301-01.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSA-10-301-01', '2010-10-28T00:00:00.000000Z')),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2016/icsa-16-231-01-0.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSA-16-231-01-0', '2016-08-18T00:00:00.000000Z')),
        },
      ]);
    }, 30000);

    it('a page holding an uppercase-suffix ID validates against the emitted, flag-free output schema', async () => {
      const result = await runToolContract(searchIcsAdvisoriesTool, {
        publishedTo: '2016-12-31',
        sortBy: 'published',
        order: 'asc',
        limit: 5,
      });
      const structured = result.structuredContent as Structured;
      expect(structured.results.map((item) => item.advisoryId)).toEqual([
        'ICSA-10-301-01',
        'ICSA-10-316-01A',
        'ICSA-14-035-01',
        'ICSA-16-231-01-0',
      ]);
      const verdict = strictClientValidator(searchIcsAdvisoriesTool).safeParse(structured);
      expect(verdict.error?.issues ?? []).toEqual([]);
    });

    it('advertises the advisoryId pattern in its canonical uppercase form', () => {
      const emitted = JSON.stringify(emittedOutputSchema(searchIcsAdvisoriesTool));
      expect(emitted).toContain(
        '"pattern":"^ICS(A|MA)-\\\\d{2}-\\\\d{3}-\\\\d{2}(?:[A-Z]|-\\\\d+)?$"',
      );
    });
  });

  describe('KEV membership', () => {
    beforeEach(async () => {
      await seedMirror([...BASE_ENTRIES, BIG_ENTRY]);
    }, 30000);

    describe('with the KEV snapshot loaded', () => {
      beforeEach(async () => {
        await loadKev();
      });

      it('inKev: true returns only KEV-covering advisories, with kevCves and the catalog version on both surfaces', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, { inKev: true });
        expect(result.isError).toBeFalsy();
        const structured = result.structuredContent as Structured;
        expect(structured.totalCount).toBe(2);
        expect(structured.results.map((item) => [item.advisoryId, item.kevCves])).toEqual([
          ['ICSA-26-260-07', ['CVE-2026-12345']],
          ['ICSA-26-001-01', ['CVE-2026-10035']],
        ]);
        expect(structured.appliedFilters).toMatchObject({
          inKev: 'true',
          kevCatalogVersion: '2026.09.18',
        });
        const text = contentText(result);
        expect(text).toContain('**In KEV (1):** CVE-2026-12345');
        expect(text).toContain('**In KEV (1):** CVE-2026-10035');
        expect(text).toContain('kevCatalogVersion=2026.09.18');
      });

      it('kevCves reports a KEV CVE that sorts past the twenty-CVE preview', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, { vendor: 'BigVendor' });
        const [big] = (result.structuredContent as Structured).results;
        expect(big?.cves).toHaveLength(20);
        expect(big?.cves).not.toContain('CVE-2026-10035');
        expect(big?.kevCves).toEqual(['CVE-2026-10035']);
        expect(contentText(result)).toContain('**In KEV (1):** CVE-2026-10035');
      });

      it('inKev: false returns the advisories covering no KEV CVE, each with an empty kevCves', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, { inKev: false });
        const structured = result.structuredContent as Structured;
        expect(structured.results.map((item) => [item.advisoryId, item.kevCves])).toEqual([
          ['ICSA-25-100-02', []],
          ['ICSA-14-035-01', []],
        ]);
        expect(contentText(result)).toContain('**In KEV (0):** none of its CVEs');
      });

      it('a search without inKev still carries kevCves, no KEV notice, and no catalog version echo', async () => {
        const result = await runToolContract(searchIcsAdvisoriesTool, {});
        const structured = result.structuredContent as Structured;
        expect(structured.totalCount).toBe(4);
        for (const item of structured.results) expect(item.kevCves).toBeDefined();
        expect(structured.notice).toBeUndefined();
        expect(structured.appliedFilters).not.toHaveProperty('kevCatalogVersion');
      });

      it('inKev pages through the cursor with a stable total', async () => {
        const first = await runToolContract(searchIcsAdvisoriesTool, { inKev: true, limit: 1 });
        const page1 = first.structuredContent as Structured & { cursor?: string };
        expect(page1.totalCount).toBe(2);
        expect(page1.cursor).toBeDefined();
        const second = await runToolContract(searchIcsAdvisoriesTool, {
          inKev: true,
          limit: 1,
          cursor: page1.cursor,
        });
        const page2 = second.structuredContent as Structured & { hasMore: boolean };
        expect(page2.totalCount).toBe(2);
        expect(page2.hasMore).toBe(false);
        expect([...page1.results, ...page2.results].map((item) => item.advisoryId)).toEqual([
          'ICSA-26-260-07',
          'ICSA-26-001-01',
        ]);
      });

      it('discloses a partial zero-hit result when a writer repairs the index before formatting', async () => {
        const service = getCsafMirror();
        const handle = await service.mirrorInstance.raw();
        const update = handle.prepare(
          "INSERT OR REPLACE INTO mirror_meta (key, value) VALUES ('failed_document_count', ?)",
        );
        update.run('2');
        const search = service.search.bind(service);
        const query = vi.spyOn(service, 'search').mockImplementationOnce(async (...args) => {
          const page = await search(...args);
          update.run('0');
          return page;
        });
        try {
          const result = await runToolContract(searchIcsAdvisoriesTool, {
            vendor: 'Acme',
            cve: 'CVE-2099-99999',
          });
          expect(result.structuredContent).toMatchObject({
            totalCount: 0,
            notice: expect.stringContaining('2 documents failed'),
          });
          expect(contentText(result)).toContain('partial coverage');
          const notice = (result.structuredContent as Structured).notice;
          expect(notice).toContain('No indexed ICS advisory covers that CVE');
          expect(notice).toContain('Dropping cve restores 1 indexed advisory');
          expect(contentText(result)).toContain('Dropping cve restores 1 indexed advisory');
          expect((await service.state()).failedDocumentCount).toBe(0);
        } finally {
          query.mockRestore();
        }
      });

      it('qualifies zero hits in a partial index alongside stale KEV freshness', async () => {
        const mirror = getCsafMirror().mirrorInstance;
        (await mirror.raw())
          .prepare(
            "INSERT OR REPLACE INTO mirror_meta (key, value) VALUES ('failed_document_count', '1')",
          )
          .run();
        const http = createFetchMock([
          { match: KEV_FEED_URL, respond: new Response(null, { status: 403 }) },
        ]);
        http.install();
        try {
          await getKevCatalog().refresh();
        } finally {
          http.restore();
        }

        const result = await runToolContract(searchIcsAdvisoriesTool, {
          cve: 'CVE-2099-99999',
          inKev: true,
        });
        expect(result.structuredContent).toMatchObject({
          totalCount: 0,
          results: [],
          notice: expect.stringContaining('partial coverage'),
          kevFreshness: { stale: true },
        });
        expect(contentText(result)).toContain('partial coverage');
        expect(contentText(result)).toContain('KEV freshness');
        expect(contentText(result)).not.toContain('No ICS advisory covers that CVE');

        const capped = await runToolContract(searchIcsAdvisoriesTool, { inKev: true, limit: 1 });
        expect(capped.structuredContent).toMatchObject({
          totalCount: 2,
          cursor: expect.any(String),
          kevFreshness: { stale: true },
        });
        expect(contentText(capped)).toContain('Follow the cursor');
        expect(contentText(capped)).toContain('KEV freshness');
        const pastEnd = await runToolContract(searchIcsAdvisoriesTool, {
          inKev: true,
          cursor: encodeCursor({ offset: 10, limit: 1 }),
          limit: 1,
        });
        expect(pastEnd.structuredContent).toMatchObject({
          totalCount: 2,
          results: [],
          hasMore: false,
          kevFreshness: { stale: true },
        });
        expect(contentText(pastEnd)).not.toContain('partial coverage');

        const optional = await runToolContract(searchIcsAdvisoriesTool, { vendor: 'BigVendor' });
        expect(optional.structuredContent).toMatchObject({
          results: [{ kevCves: ['CVE-2026-10035'] }],
          kevFreshness: { stale: true },
        });
        expect(contentText(optional)).toContain('KEV freshness');
        expect(http.calls).toHaveLength(1);
      });
    });

    describe('with no KEV snapshot held', () => {
      it('a search without inKev succeeds, omits kevCves, says so, and makes no KEV request', async () => {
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
          const result = await runToolContract(searchIcsAdvisoriesTool, { vendor: 'acme' });
          expect(result.isError).toBeFalsy();
          const structured = result.structuredContent as Structured;
          expect(structured.results).toHaveLength(1);
          expect(structured.results[0]).not.toHaveProperty('kevCves');
          expect(structured.notice).toContain('KEV membership was not evaluated');
          const text = contentText(result);
          expect(text).not.toContain('**In KEV');
          expect(text).toContain('KEV membership was not evaluated');
          expect(http.calls).toHaveLength(0);
        } finally {
          http.restore();
        }
      });

      it('a capped page keeps both the cap notice and the KEV notice', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ limit: 1 });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        const enrichment = getEnrichment(ctx);
        expect(enrichment.truncated).toBe(true);
        expect(enrichment.notice).toContain('Results capped at 1; showing 1.');
        expect(enrichment.notice).toContain('KEV membership was not evaluated');
      });

      it('a zero-hit search reports only the zero-hit notice', async () => {
        const ctx = createMockContext({ errors: searchIcsAdvisoriesTool.errors });
        const input = searchIcsAdvisoriesTool.input.parse({ vendor: 'NoSuchVendorXYZ' });
        await searchIcsAdvisoriesTool.handler(input, ctx);
        const notice = getEnrichment(ctx).notice as string;
        expect(notice).toContain('not normalized');
        expect(notice).not.toContain('KEV membership');
      });

      it('inKev with the KEV fetch failing throws the retryable catalog_unavailable', async () => {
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
          const result = await runToolContract(searchIcsAdvisoriesTool, { inKev: true });
          expect(result.isError).toBe(true);
          const text = contentText(result);
          expect(text).toContain('drop inKev to search without it');
          expect(JSON.stringify(result.structuredContent)).toContain('catalog_unavailable');
        } finally {
          http.restore();
        }
      }, 20000);
    });
  });
});
