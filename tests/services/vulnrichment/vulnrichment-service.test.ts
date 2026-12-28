/**
 * @fileoverview Tests for the Vulnrichment service — per-CVE fetch with a TTL
 * cache, the ssvc/no_ssvc_metric/no_cisa_container/not_found/fetch_failed
 * outcome discrimination, and the pure `normalizeVulnrichment` mapper.
 * @module tests/services/vulnrichment/vulnrichment-service.test
 */

import { createFetchMock, createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { cveToVulnrichmentUrl } from '@/services/vulnrichment/paths.js';
import {
  getVulnrichment,
  initVulnrichment,
  normalizeVulnrichment,
  resetVulnrichment,
} from '@/services/vulnrichment/vulnrichment-service.js';
import {
  buildSsvcRecord,
  NO_CISA_CONTAINER_RECORD,
  NO_SSVC_METRIC_RECORD,
  REJECTED_CVE_2024_3514_RECORD,
  REJECTED_CVE_2024_7999_RECORD,
  REJECTED_CVE_2026_7891_RECORD,
} from '../../fixtures/vulnrichment-records.js';

describe('normalizeVulnrichment', () => {
  const normalize = (raw: unknown) =>
    normalizeVulnrichment('CVE-2026-12345', 'https://example.test/record.json', raw);
  const container = (fields: Record<string, unknown>) => ({
    containers: { adp: [{ providerMetadata: { shortName: 'CISA-ADP' }, ...fields }] },
  });

  it.each([
    [
      { exploitation: 'PoC', automatable: 'No', technicalImpact: 'Partial' },
      { exploitation: 'poc', automatable: 'no', technicalImpact: 'partial' },
    ],
    [
      { exploitation: 'Active', automatable: 'Yes', technicalImpact: 'Total' },
      { exploitation: 'active', automatable: 'yes', technicalImpact: 'total' },
    ],
    [
      { exploitation: ' Unknown ', automatable: 'Future', technicalImpact: 'Contextual' },
      { exploitation: ' Unknown ', automatable: 'Future', technicalImpact: 'Contextual' },
    ],
  ])('normalizes recognized vocabulary only for %j', (options, expected) => {
    expect(normalize(buildSsvcRecord(options))).toMatchObject({ outcome: 'ssvc', ...expected });
  });

  it.each([
    null,
    {},
    { containers: null },
    { containers: {} },
    { containers: { adp: [null, {}, { providerMetadata: null }] } },
  ])('preserves absent CISA enrichment as an explicit outcome for %j', (raw) => {
    expect(normalize(raw)).toMatchObject({ outcome: 'no_cisa_container', cwes: [] });
  });

  it('ignores malformed metrics and CWE entries while preserving usable sparse data', () => {
    const record = normalize(
      container({
        metrics: [
          null,
          {},
          { other: {} },
          { other: { type: 'ssvc', content: null } },
          { cvssV4_0: { baseScore: '9.0' } },
          { cvssV3_0: { baseScore: 7.5 } },
        ],
        problemTypes: [
          null,
          {},
          { descriptions: [null, {}, { cweId: ' ' }, { cweId: ' CWE-79 ', description: '' }] },
        ],
      }),
    );
    expect(record.outcome).toBe('no_ssvc_metric');
    expect(record.cvss).toEqual({
      version: 'cvssV3_0',
      baseScore: 7.5,
      baseSeverity: '',
      vectorString: '',
    });
    expect(record.cwes).toEqual([{ cweId: 'CWE-79', description: '' }]);
  });

  it.each([
    {},
    { metrics: {}, problemTypes: {} },
    { metrics: [{ other: { type: 'ssvc', content: {} } }] },
    {
      metrics: [
        {
          other: {
            type: 'ssvc',
            content: { options: [null, { Automatable: 1 }, { 'Technical Impact': 'total' }] },
          },
        },
      ],
    },
  ])('does not invent SSVC points from incomplete enrichment %j', (fields) => {
    const record = normalize(container(fields));
    expect(record).toMatchObject({ outcome: 'no_ssvc_metric', cwes: [] });
    expect(record.cvss).toBeUndefined();
    expect(record.automatable).toBeUndefined();
  });

  it('returns complete sparse SSVC points without inventing optional metadata or CVSS', () => {
    const record = normalize(
      container({
        metrics: [
          {
            other: {
              type: 'ssvc',
              content: {
                options: [{ Automatable: 'no' }, { 'Technical Impact': 'partial' }],
              },
            },
          },
        ],
      }),
    );
    expect(record).toEqual({
      cveId: 'CVE-2026-12345',
      sourceUrl: 'https://example.test/record.json',
      outcome: 'ssvc',
      automatable: 'no',
      technicalImpact: 'partial',
      cwes: [],
    });
  });

  it('prefers a usable v4 score over v3 while skipping an unusable earlier v4 score', () => {
    const record = normalize(
      container({
        metrics: [
          { cvssV4_0: {} },
          { cvssV3_1: { baseScore: 9.8 } },
          {
            cvssV4_0: {
              version: '4.0',
              baseScore: 0,
              baseSeverity: 'NONE',
              vectorString: 'CVSS:4.0/AV:N',
            },
          },
        ],
      }),
    );
    expect(record.cvss).toEqual({
      version: '4.0',
      baseScore: 0,
      baseSeverity: 'NONE',
      vectorString: 'CVSS:4.0/AV:N',
    });
  });

  it('reads exploitation, automatable, technicalImpact — Technical Impact carries a space upstream', () => {
    const record = normalizeVulnrichment(
      'CVE-2026-12345',
      'https://example.test/CVE-2026-12345.json',
      buildSsvcRecord(),
    );
    expect(record.outcome).toBe('ssvc');
    expect(record.exploitation).toBe('active');
    expect(record.automatable).toBe('yes');
    expect(record.technicalImpact).toBe('total');
    expect(record.cvss).toMatchObject({ baseScore: 9.8, version: '3.1' });
    expect(record.cwes).toEqual([
      { cweId: 'CWE-20', description: 'CWE-20 Improper Input Validation' },
    ]);
  });

  it('returns no_ssvc_metric when the CISA-ADP container carries CVSS/CWE but no SSVC metric', () => {
    const record = normalizeVulnrichment(
      'CVE-2026-22222',
      'https://example.test/CVE-2026-22222.json',
      NO_SSVC_METRIC_RECORD,
    );
    expect(record.outcome).toBe('no_ssvc_metric');
    expect(record.cvss).toMatchObject({ baseScore: 5.3 });
    expect(record.guidance).toContain('has not published SSVC decision points');
  });

  it('returns no_cisa_container when adp[] holds only a non-CISA provider', () => {
    const record = normalizeVulnrichment(
      'CVE-2026-33333',
      'https://example.test/CVE-2026-33333.json',
      NO_CISA_CONTAINER_RECORD,
    );
    expect(record.outcome).toBe('no_cisa_container');
    expect(record.cwes).toEqual([]);
    expect(record.cvss).toBeUndefined();
    expect(record.guidance).toContain('no CISA-authored enrichment container');
    expect(record).not.toHaveProperty('cveState');
    expect(record).not.toHaveProperty('rejectedReason');
  });

  it('extracts cveState, verbatim rejectedReason, and rejection guidance from live rejected records', () => {
    const retracted = normalizeVulnrichment(
      'CVE-2026-7891',
      'https://example.test/CVE-2026-7891.json',
      REJECTED_CVE_2026_7891_RECORD,
    );
    expect(retracted).toMatchObject({
      cveId: 'CVE-2026-7891',
      outcome: 'no_cisa_container',
      cveState: 'REJECTED',
      rejectedReason:
        'This CVE has been retracted. Re-investigation confirmed the reported behavior is expected platform configuration and does not expose the protected attribute.',
      cwes: [],
    });
    expect(retracted.guidance).toContain('REJECTED');
    expect(retracted.guidance).not.toContain('no CISA-authored enrichment container');
    expect(retracted.guidance).not.toContain('cisa_check_cve_status');

    const duplicate = normalizeVulnrichment(
      'CVE-2024-3514',
      'https://example.test/CVE-2024-3514.json',
      REJECTED_CVE_2024_3514_RECORD,
    );
    expect(duplicate).toMatchObject({
      outcome: 'no_cisa_container',
      cveState: 'REJECTED',
      rejectedReason: '**DUPLICATE** Please use CVE-2024-1846 instead.',
    });

    const withMedia = normalizeVulnrichment(
      'CVE-2024-7999',
      'https://example.test/CVE-2024-7999.json',
      REJECTED_CVE_2024_7999_RECORD,
    );
    expect(withMedia.cveState).toBe('REJECTED');
    expect(withMedia.rejectedReason).toBe(
      '** REJECT ** DO NOT USE THIS CVE ID NUMBER. The Rejected CVE Record is a duplicate of CVE-2024-53981. Notes: All CVE users should reference CVE-2024-53981 instead of this CVE Record. All references and descriptions in this candidate have been removed to prevent accidental usage.',
    );
    expect(withMedia.rejectedReason).not.toContain('<br>');
  });

  it('preserves cveState PUBLISHED across ssvc, no_ssvc_metric, and no_cisa_container without rejectedReason', () => {
    const ssvc = normalize(buildSsvcRecord({ cveState: 'PUBLISHED' }));
    expect(ssvc.outcome).toBe('ssvc');
    expect(ssvc.cveState).toBe('PUBLISHED');
    expect(ssvc).not.toHaveProperty('rejectedReason');

    const noMetric = normalize({
      ...NO_SSVC_METRIC_RECORD,
      cveMetadata: { cveId: 'CVE-2026-22222', state: 'PUBLISHED' },
      containers: {
        ...NO_SSVC_METRIC_RECORD.containers,
        cna: { rejectedReasons: [{ lang: 'en', value: 'Should be ignored when PUBLISHED' }] },
      },
    });
    expect(noMetric.outcome).toBe('no_ssvc_metric');
    expect(noMetric.cveState).toBe('PUBLISHED');
    expect(noMetric).not.toHaveProperty('rejectedReason');
    expect(noMetric.guidance).toContain('has not published SSVC decision points');

    const noCisa = normalize({
      ...NO_CISA_CONTAINER_RECORD,
      cveMetadata: { cveId: 'CVE-2026-33333', state: 'PUBLISHED' },
    });
    expect(noCisa.outcome).toBe('no_cisa_container');
    expect(noCisa.cveState).toBe('PUBLISHED');
    expect(noCisa).not.toHaveProperty('rejectedReason');
    expect(noCisa.guidance).toContain('no CISA-authored enrichment container');
  });

  it('prefers English rejectedReasons, joins distinct values, falls back cleanly, and ignores supportingMedia', () => {
    const englishPreferred = normalize({
      cveMetadata: { cveId: 'CVE-2026-12345', state: 'REJECTED' },
      containers: {
        cna: {
          rejectedReasons: [
            { lang: 'de', value: 'Duplikat von CVE-2026-00001.' },
            { lang: 'en-US', value: '  Duplicate of CVE-2026-00001.  ' },
            { lang: 'EN_GB', value: 'Duplicate of CVE-2026-00001.' },
            { lang: 'eng', value: 'Not matched as en BCP-47 tag.' },
            {
              lang: 'en',
              value: 'Withdrawn by CNA.',
              supportingMedia: [{ type: 'text/html', value: '<p>Ignored HTML</p>' }],
            },
          ],
        },
      },
    });
    expect(englishPreferred.rejectedReason).toBe(
      'Duplicate of CVE-2026-00001.\n\nWithdrawn by CNA.',
    );

    const fallbackNonEnglish = normalize({
      cveMetadata: { cveId: 'CVE-2026-12345', state: 'REJECTED' },
      containers: {
        cna: {
          rejectedReasons: [
            null,
            {},
            { lang: 'en', value: '   ' },
            {
              lang: 'en-US',
              supportingMedia: [{ type: 'text/html', value: '<p>Media only</p>' }],
            },
            { lang: 'fr', value: 'Doublon.' },
            { lang: 'de', value: 'Duplikat.' },
            { value: '  Doublon. ' },
          ],
        },
      },
    });
    expect(fallbackNonEnglish.rejectedReason).toBe('Doublon.\n\nDuplikat.');

    const noUsableReasons = normalize({
      cveMetadata: { cveId: 'CVE-2026-12345', state: 'REJECTED' },
      containers: {
        cna: {
          rejectedReasons: [
            null,
            { lang: 'en', value: ' ' },
            { lang: 'en', supportingMedia: [{ type: 'text/html', value: '<p>Ignored</p>' }] },
          ],
        },
      },
    });
    expect(noUsableReasons.cveState).toBe('REJECTED');
    expect(noUsableReasons).not.toHaveProperty('rejectedReason');
    expect(noUsableReasons.guidance).toContain('REJECTED');
    expect(noUsableReasons.guidance).not.toContain('no CISA-authored enrichment container');
  });

  it('preserves cveState and rejectedReason even if a REJECTED record carries a CISA-ADP container', () => {
    const rejectedNoMetric = normalize({
      ...NO_SSVC_METRIC_RECORD,
      cveMetadata: { cveId: 'CVE-2026-22222', state: 'REJECTED' },
      containers: {
        ...NO_SSVC_METRIC_RECORD.containers,
        cna: { rejectedReasons: [{ lang: 'en', value: 'Retracted after CVSS scoring.' }] },
      },
    });
    expect(rejectedNoMetric).toMatchObject({
      outcome: 'no_ssvc_metric',
      cveState: 'REJECTED',
      rejectedReason: 'Retracted after CVSS scoring.',
      cvss: { baseScore: 5.3 },
    });
    expect(rejectedNoMetric.guidance).toContain('REJECTED');

    const base = buildSsvcRecord({ cveState: 'REJECTED' }) as {
      containers: Record<string, unknown>;
    };
    const rejectedWithSsvc = normalize({
      ...base,
      containers: {
        ...base.containers,
        cna: { rejectedReasons: [{ lang: 'en', value: 'Retracted after SSVC scoring.' }] },
      },
    });
    expect(rejectedWithSsvc).toMatchObject({
      outcome: 'ssvc',
      cveState: 'REJECTED',
      rejectedReason: 'Retracted after SSVC scoring.',
    });
    expect(rejectedWithSsvc).not.toHaveProperty('guidance');
  });

  it('handles oversized rejectedReasons lang tags in linear/constant thread CPU time', () => {
    const cpuUs = (fn: () => void, runs: number) => {
      const start = process.threadCpuUsage();
      for (let i = 0; i < runs; i++) fn();
      const diff = process.threadCpuUsage(start);
      return (diff.user + diff.system) / runs;
    };
    const build = (n: number) => ({
      cveMetadata: { cveId: 'CVE-2026-12345', state: 'REJECTED' },
      containers: {
        cna: {
          rejectedReasons: [
            { lang: `en-${'a'.repeat(n)}`, value: 'First' },
            { lang: `en${'x'.repeat(n)}`, value: 'Second' },
            { lang: `${' '.repeat(n)}en-US`, value: 'Third' },
          ],
        },
      },
    });

    const sizes = [5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 320_000] as const;
    const baseInput = build(sizes[0]);
    normalize(baseInput);

    let bestBaseUs = Number.POSITIVE_INFINITY;
    let bestMaxUs = Number.POSITIVE_INFINITY;
    for (const size of sizes) {
      const input = build(size);
      normalize(input);
      let bestForSize = Number.POSITIVE_INFINITY;
      for (let round = 0; round < 5; round++) {
        const runsBase = 50;
        const runsSize = Math.max(5, Math.floor(50 / (size / sizes[0])));
        const b = cpuUs(() => normalize(baseInput), runsBase);
        const s = cpuUs(() => normalize(input), runsSize);
        bestBaseUs = Math.min(bestBaseUs, b);
        bestForSize = Math.min(bestForSize, s);
      }
      expect(bestForSize).toBeLessThan(100_000);
      if (size === sizes[sizes.length - 1]) bestMaxUs = bestForSize;
    }

    const ratio = bestMaxUs / Math.max(bestBaseUs, 10);
    expect(ratio).toBeLessThan(256);
    expect(bestMaxUs).toBeLessThan(100_000);
  }, 0);
});

describe('VulnrichmentService', () => {
  beforeEach(() => {
    resetVulnrichment();
    initVulnrichment({ cacheTtlSeconds: 21_600, timeoutMs: 5000 });
  });

  afterEach(() => {
    resetVulnrichment();
  });

  it('fetches an SSVC record and caches it under ssvc/v2/<CVE-ID>', async () => {
    const cveId = 'CVE-2026-12345';
    const url = cveToVulnrichmentUrl(cveId) as string;
    const http = createFetchMock([
      {
        match: url,
        respond: Response.json(buildSsvcRecord({ cveState: 'PUBLISHED' }), {
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const [record] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(record?.outcome).toBe('ssvc');
      expect(record?.cveState).toBe('PUBLISHED');
      expect(http.calls).toHaveLength(1);

      const cached = await ctx.state.get(`ssvc/v2/${cveId}`);
      expect(cached).toMatchObject({ outcome: 'ssvc', cveState: 'PUBLISHED' });
      expect(await ctx.state.get(`ssvc/${cveId}`)).toBeNull();

      /* A second lookup reads the cache — no second fetch. */
      await getVulnrichment().fetchMany([cveId], ctx);
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('bypasses legacy ssvc/<CVE-ID> entries without cveState and refetches into ssvc/v2/<CVE-ID>', async () => {
    const cveId = 'CVE-2026-7891';
    const url = cveToVulnrichmentUrl(cveId) as string;
    const http = createFetchMock([
      {
        match: url,
        respond: Response.json(REJECTED_CVE_2026_7891_RECORD, {
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      /* Pre-change cache entry stored under legacy ssvc/<CVE-ID> without cveState/rejectedReason. */
      await ctx.state.set(`ssvc/${cveId}`, {
        cveId,
        outcome: 'no_cisa_container',
        guidance:
          'The CVE record exists but carries no CISA-authored enrichment container, so no SSVC decision points are available. Call cisa_check_cve_status for KEV status.',
        cwes: [],
        sourceUrl: url,
      });

      const [first] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(http.calls).toHaveLength(1);
      expect(first).toMatchObject({
        cveId,
        outcome: 'no_cisa_container',
        cveState: 'REJECTED',
        rejectedReason: expect.stringContaining('This CVE has been retracted.'),
      });
      expect(await ctx.state.get(`ssvc/v2/${cveId}`)).toMatchObject({
        cveState: 'REJECTED',
      });

      /* Subsequent lookup serves from ssvc/v2/<CVE-ID> without refetching. */
      const [second] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(http.calls).toHaveLength(1);
      expect(second?.cveState).toBe('REJECTED');
    } finally {
      http.restore();
    }
  });

  it('caches sparse records without cveState under ssvc/v2/<CVE-ID> without infinite refetching', async () => {
    const cveId = 'CVE-2026-33333';
    const url = cveToVulnrichmentUrl(cveId) as string;
    const http = createFetchMock([
      {
        match: url,
        respond: Response.json(NO_CISA_CONTAINER_RECORD, {
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const [first] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(first?.outcome).toBe('no_cisa_container');
      expect(first).not.toHaveProperty('cveState');
      expect(http.calls).toHaveLength(1);

      const [second] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(second?.outcome).toBe('no_cisa_container');
      expect(second).not.toHaveProperty('cveState');
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('returns not_found with guidance for a 404, and does not throw', async () => {
    const cveId = 'CVE-2026-99999';
    const url = cveToVulnrichmentUrl(cveId) as string;
    const http = createFetchMock([
      { match: url, respond: new Response('404: Not Found', { status: 404 }) },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const [record] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(record?.outcome).toBe('not_found');
      expect(record?.guidance).toContain('cisa_check_cve_status');
      expect(record).not.toHaveProperty('cveState');
      expect(record).not.toHaveProperty('rejectedReason');
    } finally {
      http.restore();
    }
  });

  it('normalizes decision values from cached ssvc/v2 records while preserving cveState', async () => {
    const cveId = 'CVE-2024-27834';
    const ctx = createMockContext();
    const http = createFetchMock([]);
    http.install();
    try {
      await ctx.state.set(`ssvc/v2/${cveId}`, {
        cveId,
        cveState: 'PUBLISHED',
        outcome: 'ssvc',
        exploitation: 'None',
        automatable: 'Yes',
        technicalImpact: 'Total',
        cwes: [],
        sourceUrl: cveToVulnrichmentUrl(cveId),
      });
      const [record] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(record).toMatchObject({
        outcome: 'ssvc',
        cveState: 'PUBLISHED',
        exploitation: 'none',
        automatable: 'yes',
        technicalImpact: 'total',
      });
      expect(http.calls).toHaveLength(0);
    } finally {
      http.restore();
    }
  });

  it('resolves a batch preserving input order, one result per CVE', async () => {
    const cveIds = ['CVE-2026-00001', 'CVE-2026-00002', 'CVE-2026-00003'];
    const http = createFetchMock(
      cveIds.map((cveId) => ({
        match: cveToVulnrichmentUrl(cveId) as string,
        respond: new Response('404: Not Found', { status: 404 }),
      })),
    );
    http.install();
    try {
      const ctx = createMockContext();
      const records = await getVulnrichment().fetchMany(cveIds, ctx);
      expect(records.map((r) => r.cveId)).toEqual(cveIds);
    } finally {
      http.restore();
    }
  });

  it('returns fetch_failed (not a throw) when the transport fails, after retries are exhausted', async () => {
    const cveId = 'CVE-2026-55555';
    const url = cveToVulnrichmentUrl(cveId) as string;
    const http = createFetchMock([
      {
        match: url,
        respond: () => {
          throw new TypeError('network failure');
        },
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      const [record] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(record?.outcome).toBe('fetch_failed');
      expect(record?.guidance).toContain('could not be reached');
      expect(record?.guidance).not.toContain('network failure');
      expect(record).not.toHaveProperty('cveState');
      expect(record).not.toHaveProperty('rejectedReason');
      expect(await ctx.state.get(`ssvc/v2/${cveId}`)).toBeNull();
    } finally {
      http.restore();
    }
  }, 15000);

  it('propagates caller cancellation during a fetch without starting queued lookups', async () => {
    const controller = new AbortController();
    const reason = new Error('caller cancelled');
    const ids = Array.from({ length: 8 }, (_, i) => `CVE-2026-${40000 + i}`);
    const http = createFetchMock(
      ids.map((id) => ({
        match: cveToVulnrichmentUrl(id) as string,
        respond: () => {
          controller.abort(reason);
          throw reason;
        },
      })),
    );
    http.install();
    try {
      const ctx = createMockContext({ signal: controller.signal });
      await expect(getVulnrichment().fetchMany(ids, ctx)).rejects.toBe(reason);
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('a storage read/write failure falls through to a fetch rather than breaking the lookup', async () => {
    const cveId = 'CVE-2026-77777';
    const url = cveToVulnrichmentUrl(cveId) as string;
    const http = createFetchMock([
      {
        match: url,
        respond: Response.json(buildSsvcRecord(), {
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      /* Simulate a broken cache: state.get always rejects. */
      ctx.state.get = () => Promise.reject(new Error('storage unavailable'));
      const [record] = await getVulnrichment().fetchMany([cveId], ctx);
      expect(record?.outcome).toBe('ssvc');
    } finally {
      http.restore();
    }
  });
});
