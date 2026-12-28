/**
 * @fileoverview Tests for the `cisa://advisory/{advisoryId}` resource — the
 * mirror_not_ready ServiceUnavailable throw, notFound for a missing ID, the
 * outline-arm rename to `outlineNotice`, the outline's vulnerabilities CVE
 * listing through the output schema, `list()`, and `complete()`.
 * @module tests/mcp-server/resources/definitions/ics-advisory.resource.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { JsonRpcErrorCode, McpError } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext as baseContext, createFetchMock } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { icsAdvisoryResource } from '@/mcp-server/resources/definitions/ics-advisory.resource.js';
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
  DOCUMENT_NOTES,
  FULL_ADVISORY,
  GROUPED_ADVISORY,
  sparseAdvisoryAs,
} from '../../../fixtures/csaf-documents.js';
import { buildKevFeedBody, KEV_RECORDS } from '../../../fixtures/kev-feed.js';
import { buildTarGzResponse } from '../../../fixtures/tar.js';

/* `resource()`'s ResourceDefinition types `params` and `output` as optional (the
 * generic interface fields), even though this definition always supplies both;
 * and `list()`'s declared signature takes a `ListExtra` the implementation
 * ignores. All are compile-time-only frictions, not runtime behavior. */
const advisoryParams = icsAdvisoryResource.params as NonNullable<typeof icsAdvisoryResource.params>;
const listExtra = {} as Parameters<NonNullable<typeof icsAdvisoryResource.list>>[0];
const advisoryOutput = icsAdvisoryResource.output as NonNullable<typeof icsAdvisoryResource.output>;
const createMockContext = () => baseContext({ errors: icsAdvisoryResource.errors });

async function seedMirror(entries: Array<{ name: string; data: string }>) {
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

const kevEntry = (cveID: string) => ({ ...KEV_RECORDS[0], cveID });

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

describe('cisa://advisory/{advisoryId} resource', () => {
  let dir: string;

  beforeEach(() => {
    resetCsafMirror();
    resetKevCatalog();
    dir = mkdtempSync(join(tmpdir(), 'ics-advisory-resource-'));
    initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
    initKevCatalog({ refreshCron: 'off', timeoutMs: 5000 });
  });

  afterEach(async () => {
    await getCsafMirror().close();
    resetCsafMirror();
    resetKevCatalog();
    rmSync(dir, { recursive: true, force: true });
  });

  it('throws a retryable ServiceUnavailable before the first sync completes', async () => {
    const ctx = createMockContext();
    const params = advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' });
    const error = await Promise.resolve(icsAdvisoryResource.handler(params, ctx)).catch(
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(McpError);
    expect((error as McpError).data).toMatchObject({ reason: 'mirror_not_ready', retryable: true });
  });

  it('returns siblings on full and outline hits without changing section measurements', async () => {
    const base = 'ICSA-26-003-01';
    const revision = `${base}A`;
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-003-01.json',
        data: JSON.stringify(buildOversizedAdvisory(base)),
      },
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-003-01a.json',
        data: JSON.stringify(sparseAdvisoryAs(revision, '2026-01-03T00:00:00.000000Z')),
      },
    ]);
    const read = async (advisoryId: string) =>
      advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId }),
          createMockContext(),
        ),
      );
    expect(await read('icsa-26-003-01a.json')).toMatchObject({
      kind: 'full',
      advisory: { advisoryId: revision },
      siblingIds: [base],
    });
    const outline = await read(base);
    expect(outline).toMatchObject({
      kind: 'outline',
      advisory: { advisoryId: base },
      siblingIds: [revision],
    });
    const doc = await getCsafMirror().getAdvisory(base);
    const section = outline.sections?.find(({ name }) => name === 'vulnerabilities');
    expect(section?.bytes).toBe(JSON.stringify(doc?.vulnerabilities).length);
    expect(section?.cves).toHaveLength(40);
  });

  it('keeps the same scoped vulnerability fields through the resource output schema', async () => {
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(GROUPED_ADVISORY),
      },
    ]);
    const output = advisoryOutput.parse(
      await icsAdvisoryResource.handler(
        advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
        createMockContext(),
      ),
    );
    expect(output.vulnerabilities?.[0]?.remediations[0]?.productIds).toEqual(['D', 'A', 'B', 'C']);
    expect(output.vulnerabilities?.[0]?.flags?.[0]?.groupIds).toEqual([
      'second',
      'missing',
      'first',
    ]);
    expect(output.vulnerabilities?.[0]?.threats?.[0]?.details).toBe(
      'No <component> or *execution*.',
    );
  });

  it('keeps vulnerability references and the vector in the full resource', async () => {
    const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N';
    const references = [
      { category: 'external', url: `https://www.first.org/cvss/calculator/v4-0#${vector}` },
    ];
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify({
          ...FULL_ADVISORY,
          document: { ...FULL_ADVISORY.document, notes: DOCUMENT_NOTES },
          vulnerabilities: [{ ...FULL_ADVISORY.vulnerabilities[0], references }],
        }),
      },
    ]);
    const output = advisoryOutput.parse(
      await icsAdvisoryResource.handler(
        advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
        createMockContext(),
      ),
    );
    expect(output.vulnerabilities).toMatchObject([{ references, cvssV4Vector: vector }]);
    expect(output.notes).toEqual(DOCUMENT_NOTES);
  });

  it('list() returns an empty array before the mirror is ready', async () => {
    const listing = (await icsAdvisoryResource.list?.(listExtra)) as { resources: unknown[] };
    expect(listing.resources).toEqual([]);
  });

  it('complete() returns an empty array before the mirror is ready', async () => {
    const matches = await icsAdvisoryResource.complete?.advisoryId?.('ICSA-26');
    expect(matches).toEqual([]);
  });

  describe('once seeded', () => {
    beforeEach(async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
    }, 30000);

    it('returns the full normalized advisory', async () => {
      const ctx = createMockContext();
      const params = advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' });
      const result = await icsAdvisoryResource.handler(params, ctx);
      expect(result.advisory?.advisoryId).toBe('ICSA-26-260-07');
      expect(result.advisory?.published).toBe('2026-09-17');
      expect(result.advisory?.initialReleaseDate).toBe('2026-09-17T12:00:00.000000Z');
      expect(result).not.toHaveProperty('siblingIds');
      expect(result.vulnerabilities?.[0]?.cve).toBe('CVE-2026-12345');
    });

    it('returns CISA published date and CSAF initialReleaseDate through the resource output schema when they diverge', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-316-02.json',
          data: JSON.stringify({
            ...FULL_ADVISORY,
            document: {
              ...FULL_ADVISORY.document,
              publisher: { name: 'Vendor Co', category: 'other' },
              tracking: {
                ...FULL_ADVISORY.document.tracking,
                id: 'ICSA-26-316-02',
                initial_release_date: '2026-10-30T00:00:00.000000Z',
                current_release_date: '2026-11-12T07:00:00.000000Z',
              },
            },
          }),
        },
      ]);
      const parsed = advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId: 'ICSA-26-316-02' }),
          createMockContext(),
        ),
      );
      expect(parsed.advisory).toMatchObject({
        advisoryId: 'ICSA-26-316-02',
        published: '2026-11-12',
        initialReleaseDate: '2026-10-30T00:00:00.000000Z',
        revised: '2026-11-12T07:00:00.000000Z',
      });
    });

    it('throws notFound for an advisoryId not in the index', async () => {
      const ctx = createMockContext();
      const params = advisoryParams.parse({ advisoryId: 'ICSA-99-999-99' });
      const error = await Promise.resolve(icsAdvisoryResource.handler(params, ctx)).catch(
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(McpError);
      expect((error as McpError).message).toContain('cisa_search_ics_advisories');
    });

    it('keeps the exact revision miss and names the indexed base in its error', async () => {
      const params = advisoryParams.parse({ advisoryId: 'ICSA-26-260-07B' });
      await expect(icsAdvisoryResource.handler(params, createMockContext())).rejects.toMatchObject({
        code: JsonRpcErrorCode.NotFound,
        data: { reason: 'advisory_not_found', advisoryId: 'ICSA-26-260-07B' },
        message: expect.stringContaining('Indexed IDs with the same base: ICSA-26-260-07.'),
      });
    });

    it('a not-found names the checkpoint and last sync, with the may-be-newer note only for an ID dated after that sync', async () => {
      (await getCsafMirror().mirrorInstance.raw())
        .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
        .run('2026-09-17T06:00:00.000000Z', '2026-09-19T22:30:29.000Z');
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(new Date('2026-09-25T12:00:00Z'));
      try {
        const read = async (advisoryId: string) =>
          (await Promise.resolve(
            icsAdvisoryResource.handler(advisoryParams.parse({ advisoryId }), createMockContext()),
          ).catch((e: unknown) => e)) as McpError;

        const newer = await read('ICSA-26-265-09');
        expect(newer.code).toBe(JsonRpcErrorCode.NotFound);
        expect(newer.message).toContain('2026-09-17T06:00:00.000000Z');
        expect(newer.message).toContain('2026-09-19T22:30:29.000Z');
        expect(newer.message).toContain('may be newer than the index');
        expect(newer.data).toMatchObject({
          advisoryId: 'ICSA-26-265-09',
          indexCheckpoint: '2026-09-17T06:00:00.000000Z',
          indexLastSyncedAt: '2026-09-19T22:30:29.000Z',
        });

        const older = await read('ICSA-26-260-99');
        expect(older.code).toBe(JsonRpcErrorCode.NotFound);
        expect(older.message).toContain('2026-09-19T22:30:29.000Z');
        expect(older.message).not.toContain('may be newer');
      } finally {
        vi.useRealTimers();
      }
    });

    it('list() returns the most recently revised advisories', async () => {
      const listing = (await icsAdvisoryResource.list?.(listExtra)) as {
        resources: Array<{ uri: string; name: string }>;
      };
      expect(listing.resources).toEqual([
        {
          uri: 'cisa://advisory/ICSA-26-260-07',
          name: 'ICSA-26-260-07 — Acme Widgets PLC Remote Code Execution',
          mimeType: 'application/json',
        },
      ]);
      expect(icsAdvisoryResource.title).toBe('ICS advisory (CSAF)');
    });

    it('complete() matches advisory IDs by prefix', async () => {
      const matches = await icsAdvisoryResource.complete?.advisoryId?.('ICSA-26');
      expect(matches).toEqual(['ICSA-26-260-07']);
    });
  });

  describe('a revision-suffixed advisory', () => {
    beforeEach(async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2010/icsa-10-316-01a.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSA-10-316-01A', '2010-11-12T00:00:00.000000Z')),
        },
      ]);
    }, 30000);

    it.each([
      'ICSA-10-316-01A',
      'icsa-10-316-01a',
      'ICSA-10-316-01a',
      'icsa-10-316-01A.json',
      'icsa_10_316_01a.json',
      'ICSA 10 316 01A',
      ' ICSA-10-316-01A.JSON\t',
    ])('%j resolves to ICSA-10-316-01A through the params schema', async (advisoryId) => {
      const params = advisoryParams.parse({ advisoryId });
      const result = await icsAdvisoryResource.handler(params, createMockContext());
      expect(advisoryOutput.parse(result)).toMatchObject({
        advisory: { advisoryId: 'ICSA-10-316-01A' },
      });
    });

    it('rejects a malformed advisoryId at the params schema', () => {
      expect(advisoryParams.safeParse({ advisoryId: 'ICSA-10-316-01AB' }).success).toBe(false);
      expect(advisoryParams.safeParse({ advisoryId: 'ICSA-10-316-01A.json.json' }).success).toBe(
        false,
      );
    });
  });

  describe('an oversized advisory', () => {
    beforeEach(async () => {
      const raw = buildOversizedAdvisory('ICSA-26-003-01');
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-003-01.json',
          data: JSON.stringify(raw),
        },
      ]);
    }, 30000);

    it('returns the outline arm, renaming the outline notice to outlineNotice', async () => {
      const ctx = createMockContext();
      const params = advisoryParams.parse({ advisoryId: 'ICSA-26-003-01' });
      const result = await icsAdvisoryResource.handler(params, ctx);
      expect(result.kind).toBe('outline');
      expect(result.advisory?.advisoryId).toBe('ICSA-26-003-01');
      expect(result.advisory?.attribution).toContain('Authored by CISA');
      expect(result.sections).toBeDefined();
      expect(result.sections?.length).toBeGreaterThan(0);
      expect(result.outlineNotice).toBeDefined();
      expect((result as Record<string, unknown>).notice).toBeUndefined();
      expect(result.vulnerabilities).toBeUndefined();
      expect(result.outlineNotice).toContain('cisa_get_advisory');
      expect(result.outlineNotice).toContain('sections');
      expect(result.notes).toBeUndefined();
      expect(result.sections?.some(({ name }) => name === 'notes')).toBe(true);
    });

    it('through the declared output schema, each outline section keeps its name and byte size', async () => {
      const ctx = createMockContext();
      const params = advisoryParams.parse({ advisoryId: 'ICSA-26-003-01' });
      const parsed = advisoryOutput.parse(await icsAdvisoryResource.handler(params, ctx)) as {
        sections: Array<Record<string, unknown>>;
      };
      const doc = await getCsafMirror().getAdvisory('ICSA-26-003-01');
      const vulnerabilities = parsed.sections.find((section) => section.name === 'vulnerabilities');
      expect(vulnerabilities?.bytes).toBe(JSON.stringify(doc?.vulnerabilities).length);
      for (const section of parsed.sections) {
        expect(typeof section.name).toBe('string');
        expect(typeof section.bytes).toBe('number');
      }
    });

    it('lists the vulnerabilities section’s CVE IDs through the output schema and points at cves', async () => {
      const ctx = createMockContext();
      const params = advisoryParams.parse({ advisoryId: 'ICSA-26-003-01' });
      const parsed = advisoryOutput.parse(await icsAdvisoryResource.handler(params, ctx)) as {
        outlineNotice: string;
        sections: Array<{ name: string; cves?: string[] }>;
      };
      const vulnerabilities = parsed.sections.find((section) => section.name === 'vulnerabilities');
      expect(vulnerabilities?.cves).toEqual(
        Array.from({ length: 40 }, (_, index) => `CVE-2026-${10000 + index}`),
      );
      expect(parsed.sections.filter((section) => section.cves)).toHaveLength(1);
      expect(parsed.outlineNotice).toContain('pass cves with IDs from its listed CVEs');
      expect(parsed.outlineNotice).toContain('vulnerabilityDetail: "summary"');
    });
  });

  describe('index freshness, cacheHint, and best-effort KEV join (#101 / #102)', () => {
    it('sets cacheHint to { ttlMs: 0, cacheScope: "private" }', () => {
      expect(icsAdvisoryResource.cacheHint).toEqual({ ttlMs: 0, cacheScope: 'private' });
    });

    it('returns indexCheckpoint, indexLastSyncedAt, kevCves, and kevFreshness on full and outline hits when KEV is loaded', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-003-01.json',
          data: JSON.stringify(buildOversizedAdvisory('ICSA-26-003-01')),
        },
      ]);
      const checkpoint = '2026-09-18T06:00:00.000000Z';
      const syncedAt = '2026-09-19T22:30:29.000Z';
      (await getCsafMirror().mirrorInstance.raw())
        .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
        .run(checkpoint, syncedAt);
      await loadKev(['CVE-2026-10035', 'CVE-2026-10002', 'CVE-2026-12345']);

      const full = advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
          createMockContext(),
        ),
      );
      expect(full).toMatchObject({
        kind: 'full',
        indexCheckpoint: checkpoint,
        indexLastSyncedAt: syncedAt,
        advisory: { kevCves: ['CVE-2026-12345'] },
        kevFreshness: { stale: false },
      });
      expect(full).not.toHaveProperty('kevNotice');

      const outline = advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId: 'ICSA-26-003-01' }),
          createMockContext(),
        ),
      );
      expect(outline).toMatchObject({
        kind: 'outline',
        indexCheckpoint: checkpoint,
        indexLastSyncedAt: syncedAt,
        advisory: { kevCves: ['CVE-2026-10002', 'CVE-2026-10035'] },
        kevFreshness: { stale: false },
      });
      expect(outline).not.toHaveProperty('kevNotice');
    });

    it('omits kevCves and kevFreshness with kevNotice when KEV is unloaded, and never consults KEV on a miss', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no network'));
      try {
        const hit = advisoryOutput.parse(
          await icsAdvisoryResource.handler(
            advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
            createMockContext(),
          ),
        );
        expect(fetchSpy).not.toHaveBeenCalled();
        expect(hit.advisory).not.toHaveProperty('kevCves');
        expect(hit).not.toHaveProperty('kevFreshness');
        expect(hit.kevNotice).toContain('KEV membership was not evaluated');

        const currentViewSpy = vi.spyOn(getKevCatalog(), 'currentView');
        await expect(
          icsAdvisoryResource.handler(
            advisoryParams.parse({ advisoryId: 'ICSA-99-999-99' }),
            createMockContext(),
          ),
        ).rejects.toMatchObject({ code: JsonRpcErrorCode.NotFound });
        expect(currentViewSpy).not.toHaveBeenCalled();
      } finally {
        fetchSpy.mockRestore();
      }
    });

    it('reports indexLastSyncedAt null on a readable partial first seed', async () => {
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: () =>
            buildTarGzResponse([
              {
                name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
                data: JSON.stringify(FULL_ADVISORY),
              },
              {
                name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-999-01.json',
                data: '{broken',
              },
            ]),
        },
      ]);
      http.install();
      try {
        await expect(getCsafMirror().autoInit()).rejects.toThrow(/partial/);
      } finally {
        http.restore();
      }
      const hit = advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
          createMockContext(),
        ),
      );
      expect(hit).toMatchObject({
        kind: 'full',
        indexCheckpoint: '2026-09-18T06:00:00.000000Z',
        indexLastSyncedAt: null,
      });
    });

    it('returns empty kevCves [] when KEV is loaded with no matching CVEs, reports stale KEV, and keeps full vulnerability schema on the resource', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
      await loadKev(['CVE-2099-00001']);
      const fresh = advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
          createMockContext(),
        ),
      );
      expect(fresh.advisory?.kevCves).toEqual([]);
      expect(fresh.kevFreshness?.stale).toBe(false);
      expect(fresh).not.toHaveProperty('kevNotice');

      const failedRefresh = createFetchMock([
        { match: KEV_FEED_URL, respond: new Response(null, { status: 403 }) },
      ]);
      failedRefresh.install();
      try {
        await getKevCatalog().refresh(createMockContext());
      } finally {
        failedRefresh.restore();
      }
      const stale = advisoryOutput.parse(
        await icsAdvisoryResource.handler(
          advisoryParams.parse({ advisoryId: 'ICSA-26-260-07' }),
          createMockContext(),
        ),
      );
      expect(stale.kevFreshness?.stale).toBe(true);

      /* Resource output enforces AdvisoryVulnerabilitySchema (never accepts summary-shaped entries). */
      const summaryShape = advisoryOutput.safeParse({
        ...fresh,
        vulnerabilities: [{ cve: 'CVE-2026-12345', remediationCategories: ['vendor_fix'] }],
      });
      expect(summaryShape.success).toBe(false);
    });
  });
});
