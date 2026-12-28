/**
 * @fileoverview Tests for `cisa_list_reference` — every topic, plus the
 * `sources` topic reading live in-process state (cold and warm) with no
 * network call.
 * @module tests/mcp-server/tools/definitions/list-reference.tool.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateDefinitions } from '@cyanheads/mcp-ts-core/linter';
import {
  createFetchMock,
  createMockContext,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { listReferenceTool } from '@/mcp-server/tools/definitions/list-reference.tool.js';
import { BUNDLED_KEV_HISTORY } from '@/reference/kev-history-data.js';
import { REFERENCE_TOPICS } from '@/reference/tables.js';
import {
  FEED_URLS,
  getCisaFeeds,
  initCisaFeeds,
  resetCisaFeeds,
} from '@/services/cisa-feeds/cisa-feeds-service.js';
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
  initKevHistory,
  kevHistoryCommitsUrl,
  resetKevHistory,
} from '@/services/kev-catalog/kev-history-service.js';
import { KEV_HISTORY_START, KEV_REVISION_FIELDS } from '@/services/kev-catalog/types.js';
import {
  getVulnrichment,
  initVulnrichment,
  resetVulnrichment,
} from '@/services/vulnrichment/vulnrichment-service.js';
import { FULL_ADVISORY } from '../../../fixtures/csaf-documents.js';
import { buildKevFeedBody } from '../../../fixtures/kev-feed.js';
import {
  buildAdvisoriesFeed,
  buildAnalysisReportsFeed,
  buildCybersecurityAdvisoriesFeed,
  buildIcsAdvisoriesFeedWithOversizedItem,
  buildIcsMedicalFeed,
  buildRollingFeed,
} from '../../../fixtures/rss-feeds.js';
import { buildTarGzResponse } from '../../../fixtures/tar.js';
import { DRIFTING_CATALOG_COUNT } from '../../../helpers/catalog-counts.js';
import { firstText } from '../../../helpers/format-text.js';

describe('cisa_list_reference', () => {
  let dir: string;

  beforeEach(() => {
    resetKevCatalog();
    resetKevHistory();
    resetCsafMirror();
    resetVulnrichment();
    resetCisaFeeds();
    dir = mkdtempSync(join(tmpdir(), 'list-reference-'));
    initKevCatalog({ refreshCron: '*/30 * * * *', timeoutMs: 5000 });
    initKevHistory({ timeoutMs: 5000 });
    initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
    initVulnrichment({ cacheTtlSeconds: 21_600, timeoutMs: 5000 });
    initCisaFeeds({ cacheTtlSeconds: 900, timeoutMs: 5000 });
  });

  afterEach(() => {
    resetKevCatalog();
    resetKevHistory();
    resetCsafMirror();
    resetVulnrichment();
    resetCisaFeeds();
    rmSync(dir, { recursive: true, force: true });
  });

  it('every non-sources topic returns entries and renders as markdown', async () => {
    const ctx = createMockContext();
    for (const topic of REFERENCE_TOPICS) {
      if (topic === 'sources') continue;
      const input = listReferenceTool.input.parse({ topic });
      const result = await listReferenceTool.handler(input, ctx);
      expect(result.topic).toBe(topic);
      expect(result.entries.length).toBeGreaterThan(0);
      const blocks = listReferenceTool.format?.(result) ?? [];
      const text = (blocks[0] as { text: string }).text;
      expect(text).toContain(result.title);
      for (const entry of result.entries) {
        expect(text).toContain(entry.label);
      }
    }
  });

  it('topic kev_fields states no KEV catalog count that drifts with each release', async () => {
    const ctx = createMockContext();
    const result = await listReferenceTool.handler(
      listReferenceTool.input.parse({ topic: 'kev_fields' }),
      ctx,
    );
    const text = firstText(listReferenceTool.format?.(result));
    expect(text).toContain('forensic-triage tier');
    expect(text).not.toMatch(DRIFTING_CATALOG_COUNT);
    expect(JSON.stringify(result)).not.toMatch(DRIFTING_CATALOG_COUNT);
  });

  it('describes KEV fields and sends callers to search for current label suggestions', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'kev_fields' });
    const guidance = 'Search with cisa_search_kev for suggestions from the current snapshot.';
    expect(result.structuredContent).toHaveProperty('summary', expect.stringContaining(guidance));
    expect(firstText(result.content)).toContain(guidance);
  });

  it('offers sources for initial index progress and diagnosing another tool failure', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'sources' });
    for (const guidance of ['first seed', 'when another tool fails']) {
      expect(result.structuredContent).toHaveProperty('summary', expect.stringContaining(guidance));
      expect(firstText(result.content)).toContain(guidance);
    }
  });

  it('describes assigned due dates without fixed historical gaps on both surfaces', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'kev_fields' });
    expect(result.structuredContent).toHaveProperty(
      'entries',
      expect.arrayContaining([
        expect.objectContaining({
          key: 'dueDate',
          description: expect.stringContaining('Historical gaps from dateAdded vary.'),
        }),
      ]),
    );
    const text = firstText(result.content);
    expect(text).toContain('Historical gaps from dateAdded vary.');
    expect(text).not.toContain('181 days');
  });

  it.each([
    ['sectors', 'near-zero before 2017'],
    ['advisory_id_formats', 'Revision suffix'],
    ['severity_bands', 'How maxCvss is computed'],
  ])(
    'topic %s states no advisory-corpus count that drifts with each index refresh',
    async (topic, anchor) => {
      const result = await listReferenceTool.handler(
        listReferenceTool.input.parse({ topic }),
        createMockContext(),
      );
      const text = firstText(listReferenceTool.format?.(result));
      expect(text).toContain(anchor);
      expect(text).not.toMatch(DRIFTING_CATALOG_COUNT);
      expect(JSON.stringify(result)).not.toMatch(DRIFTING_CATALOG_COUNT);
    },
  );

  it('topic directives returns the full 16-row Table 1, definitions, and supersedes', async () => {
    const ctx = createMockContext();
    const input = listReferenceTool.input.parse({ topic: 'directives' });
    const result = await listReferenceTool.handler(input, ctx);
    expect(result.timelineTable).toHaveLength(16);
    expect(result.definitions?.length).toBeGreaterThan(0);
    expect(result.supersedes).toEqual([
      expect.objectContaining({ directive: 'BOD 22-01' }),
      expect.objectContaining({ directive: 'BOD 19-02' }),
    ]);

    const text = firstText(listReferenceTool.format?.(result));
    expect(text).toContain('BOD 26-04 Appendix A, Table 1');
    expect(text).toContain('Fix on system upgrade');
    expect(text).toContain('Supersedes');
  });

  it('topic sources reports a cold state: KEV not loaded, mirror not ready, no cached feeds', async () => {
    const ctx = createMockContext();
    const input = listReferenceTool.input.parse({ topic: 'sources' });
    const result = await listReferenceTool.handler(input, ctx);
    expect(result.sources?.kev.catalogVersion).toBeNull();
    expect(result.sources?.kev.count).toBeNull();
    expect(result.sources?.csafMirror.ready).toBe(false);
    expect(result.sources?.csafMirror.documentCount).toBeNull();
    expect(result.sources?.vulnrichment.mode).toBe('on_demand');
    expect(result.sources?.feeds.cached).toEqual([]);

    const text = firstText(listReferenceTool.format?.(result));
    expect(text).toContain('not loaded');
    expect(text).toContain('ready: no');
    expect(text).toContain('No feed window is cached yet.');
  });

  it('topic sources reports a warm state once every tier has loaded', async () => {
    const httpKev = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(buildKevFeedBody(), {
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    httpKev.install();
    try {
      await getKevCatalog().snapshot(createMockContext());
    } finally {
      httpKev.restore();
    }

    const httpMirror = createFetchMock([
      {
        match: CSAF_ARCHIVE_URL,
        respond: () =>
          buildTarGzResponse([
            {
              name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
              data: JSON.stringify(FULL_ADVISORY),
            },
          ]),
      },
    ]);
    httpMirror.install();
    try {
      await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
    } finally {
      httpMirror.restore();
    }

    const ctx = createMockContext();
    const input = listReferenceTool.input.parse({ topic: 'sources' });
    const result = await listReferenceTool.handler(input, ctx);
    expect(result.sources?.kev.catalogVersion).toBe('2026.09.18');
    expect(result.sources?.kev.count).toBe(5);
    expect(result.sources?.kev.kevFreshness).toEqual({
      lastAttemptedAt: expect.any(String),
      lastVerifiedAt: expect.any(String),
      stale: false,
    });
    expect(result.sources?.csafMirror.ready).toBe(true);
    expect(result.sources?.csafMirror.documentCount).toBe(1);

    /* getVulnrichment / getCisaFeeds are read via their in-process state() only —
     * this asserts the tool actually calls them without throwing. */
    expect(getVulnrichment().state().mode).toBe('on_demand');
    expect(getCisaFeeds().state().windowItems).toBe(30);

    /* The ready-index arm keeps exactly these fields and this rendered line. */
    const mirror = result.sources?.csafMirror;
    expect(Object.keys(mirror ?? {}).sort()).toEqual(
      [
        'checkpoint',
        'documentCount',
        'failedDocumentCount',
        'lastCompletedAt',
        'lastSuccessfulCheckpoint',
        'ready',
        'syncStatus',
      ].sort(),
    );
    expect(mirror?.syncStatus).toBe('complete');
    const text = firstText(listReferenceTool.format?.(result));
    expect(text).toContain(
      `- **ICS advisory index** — ready: yes, 1 documents, sync status complete, checkpoint ${mirror?.checkpoint}, last completed ${mirror?.lastCompletedAt}.`,
    );
    expect(text).toContain('refresh cron `*/30 * * * *`.');
    expect(text).toContain('**KEV freshness:** last attempted');
    expect(text).toContain(result.sources?.kev.kevFreshness.lastVerifiedAt as string);
    expect(text).toContain(
      `Last successful checkpoint: ${mirror?.lastSuccessfulCheckpoint}; failed documents: 0.`,
    );
    const service = getCsafMirror();
    (await service.mirrorInstance.raw())
      .prepare(
        "INSERT INTO mirror_meta (key, value) VALUES ('failed_document_count', '1') ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
      .run();
    await service.mirrorInstance.store.writeState({
      status: 'error',
      error: 'one document failed',
      checkpoint: '2026-10-01T00:00:00Z',
    });
    const partial = await runToolContract(listReferenceTool, { topic: 'sources' });
    expect(partial.isError).not.toBe(true);
    expect(partial.structuredContent).toMatchObject({
      sources: {
        csafMirror: {
          ready: true,
          syncStatus: 'partial',
          failedDocumentCount: 1,
          documentCount: 1,
          lastCompletedAt: mirror?.lastCompletedAt,
          lastSuccessfulCheckpoint: mirror?.lastSuccessfulCheckpoint,
          checkpoint: '2026-10-01T00:00:00Z',
        },
      },
    });
    const partialText = firstText(partial.content);
    expect(partialText).toContain('sync status partial');
    expect(partialText).toContain(
      `Last successful checkpoint: ${mirror?.lastSuccessfulCheckpoint}; failed documents: 1.`,
    );
  }, 20000);

  it('topic sources lists all six CISA feeds with per-feed windowItems and accepts all six in cached windows on both surfaces', async () => {
    const cold = await runToolContract(listReferenceTool, { topic: 'sources' });
    expect(cold.isError).not.toBe(true);
    expect(cold.structuredContent).toMatchObject({
      entries: expect.arrayContaining([
        expect.objectContaining({
          key: 'feeds',
          description: expect.stringContaining('cybersecurity_advisories'),
        }),
      ]),
      sources: {
        feeds: {
          windowItems: 30,
          available: [
            { feed: 'advisories', windowItems: 30 },
            { feed: 'alerts', windowItems: 30 },
            { feed: 'ics', windowItems: 30 },
            { feed: 'cybersecurity_advisories', windowItems: 10 },
            { feed: 'analysis_reports', windowItems: 10 },
            { feed: 'ics_medical', windowItems: 30 },
          ],
          cached: [],
        },
      },
    });
    const coldText = firstText(cold.content);
    expect(coldText).not.toContain('exactly 30 items');
    expect(coldText).toContain('`advisories`: 30 items');
    expect(coldText).toContain('`alerts`: 30 items');
    expect(coldText).toContain('`ics`: 30 items');
    expect(coldText).toContain('`cybersecurity_advisories`: 10 items');
    expect(coldText).toContain('`analysis_reports`: 10 items');
    expect(coldText).toContain('`ics_medical`: 30 items');

    const http = createFetchMock([
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
      {
        match: FEED_URLS.alerts,
        respond: new Response(buildRollingFeed([2, 1]), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
      {
        match: FEED_URLS.ics,
        respond: new Response(buildIcsAdvisoriesFeedWithOversizedItem(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
      {
        match: FEED_URLS.cybersecurity_advisories,
        respond: new Response(buildCybersecurityAdvisoriesFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
      {
        match: FEED_URLS.analysis_reports,
        respond: new Response(buildAnalysisReportsFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
      {
        match: FEED_URLS.ics_medical,
        respond: new Response(buildIcsMedicalFeed(), {
          headers: { 'content-type': 'application/xml' },
        }),
      },
    ]);
    http.install();
    try {
      const ctx = createMockContext();
      for (const feed of [
        'advisories',
        'alerts',
        'ics',
        'cybersecurity_advisories',
        'analysis_reports',
        'ics_medical',
      ] as const) {
        await getCisaFeeds().window(feed, ctx);
      }
    } finally {
      http.restore();
    }

    const warm = await runToolContract(listReferenceTool, { topic: 'sources' });
    expect(warm.isError).not.toBe(true);
    expect(warm.structuredContent).toMatchObject({
      sources: {
        feeds: {
          windowItems: 30,
          cached: [
            'advisories',
            'alerts',
            'ics',
            'cybersecurity_advisories',
            'analysis_reports',
            'ics_medical',
          ].map((feed) =>
            expect.objectContaining({
              feed,
              oldest: expect.any(String),
              newest: expect.any(String),
              fetchedAt: expect.any(String),
            }),
          ),
        },
      },
    });
    const warmText = firstText(warm.content);
    for (const feed of [
      'advisories',
      'alerts',
      'ics',
      'cybersecurity_advisories',
      'analysis_reports',
      'ics_medical',
    ]) {
      expect(warmText).toContain(`Cached \`${feed}\`:`);
    }
  });

  it('topic sources exposes kevHistory on both surfaces, including stale refresh state', async () => {
    const fresh = await runToolContract(listReferenceTool, { topic: 'sources' });
    expect(fresh.isError).not.toBe(true);
    expect(fresh.structuredContent).toMatchObject({
      entries: expect.arrayContaining([
        expect.objectContaining({
          key: 'kev',
          description: expect.stringContaining('kevHistory'),
        }),
      ]),
      sources: {
        kev: {
          kevHistory: {
            start: KEV_HISTORY_START,
            through: BUNDLED_KEV_HISTORY.through,
            stale: false,
          },
        },
      },
    });
    const freshText = firstText(fresh.content);
    expect(freshText).toContain(
      `**KEV history:** ${KEV_HISTORY_START} through ${BUNDLED_KEV_HISTORY.through}, stale: no.`,
    );

    const history = initKevHistory({ timeoutMs: 5000 });
    const http = createFetchMock([
      {
        match: kevHistoryCommitsUrl(BUNDLED_KEV_HISTORY.lastCommitDate),
        respond: () =>
          new Response('rate limited', { status: 429, headers: { 'retry-after': '60' } }),
      },
    ]);
    http.install();
    try {
      await history.refresh();
    } finally {
      http.restore();
    }

    const stale = await runToolContract(listReferenceTool, { topic: 'sources' });
    expect(stale.isError).not.toBe(true);
    expect(stale.structuredContent).toMatchObject({
      sources: {
        kev: {
          kevHistory: {
            start: KEV_HISTORY_START,
            through: BUNDLED_KEV_HISTORY.through,
            stale: true,
          },
        },
      },
    });
    const staleText = firstText(stale.content);
    expect(staleText).toContain(
      `**KEV history:** ${KEV_HISTORY_START} through ${BUNDLED_KEV_HISTORY.through}, stale: yes.`,
    );
    expect(staleText).toContain('The latest history refresh did not complete');
  });

  it('topic kev_fields documents revisions, removedOn, and lastDueDate without the old additions-only claim', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'kev_fields' });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      entries: expect.arrayContaining([
        expect.objectContaining({
          key: 'dateAdded',
          description: expect.stringContaining('cisagov/kev-data'),
        }),
        expect.objectContaining({
          key: 'revisions',
          values: [...KEV_REVISION_FIELDS],
          description: expect.stringContaining(KEV_HISTORY_START),
        }),
        expect.objectContaining({
          key: 'removedOn',
          description: expect.stringContaining('CC0-1.0'),
        }),
        expect.objectContaining({
          key: 'lastDueDate',
          description: expect.stringContaining('removedOn'),
        }),
      ]),
    });
    const text = firstText(result.content);
    expect(text).not.toContain('indistinguishable from an unchanged one');
    expect(text).toContain('`revisions`');
    expect(text).toContain('`removedOn`');
    expect(text).toContain('`lastDueDate`');
    expect(text).toContain('cisagov/kev-data');
    expect(text).toContain('CC0-1.0');
    expect(text).toContain(KEV_HISTORY_START);
    for (const field of KEV_REVISION_FIELDS) {
      expect(text).toContain(field);
    }
  });

  it('topic ssvc_values documents cveState and distinguishes published unenriched CVEs from REJECTED CVEs', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'ssvc_values' });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      entries: expect.arrayContaining([
        expect.objectContaining({
          key: 'cveState',
          label: 'CVE metadata state',
          values: ['PUBLISHED', 'REJECTED'],
          description: expect.stringContaining('rejectedReason'),
        }),
        expect.objectContaining({
          key: 'coverage',
          description: expect.stringContaining('REJECTED'),
        }),
      ]),
    });
    const text = firstText(result.content);
    expect(text).toContain('CVE metadata state (`cveState`)');
    expect(text).toContain('PUBLISHED, REJECTED');
    expect(text).toContain('cveMetadata.state');
    expect(text).toContain('rejectedReason');
    expect(text).not.toMatch(DRIFTING_CATALOG_COUNT);
  });

  it('topic sectors reflects near-zero pre-2017 coverage with revised exceptions on both surfaces', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'sectors' });
    expect(result.isError).not.toBe(true);
    const expectedCoverage =
      'Near-zero coverage before 2017 (only rare revised advisories such as ICSA-12-349-01 and ICSA-15-335-03 carry a sector note), partial 2017 through 2022, complete from 2023. A sector filter excludes almost every pre-2017 advisory regardless of which sectors it affects.';
    expect(result.structuredContent).toMatchObject({
      entries: expect.arrayContaining([
        expect.objectContaining({
          key: 'coverage',
          description: expectedCoverage,
        }),
      ]),
    });
    const text = firstText(result.content);
    expect(text).toContain(expectedCoverage);
    expect(text).not.toContain('Zero coverage before 2017');
    expect(text).not.toContain('Coverage begins in 2017');
    expect(text).not.toMatch(DRIFTING_CATALOG_COUNT);
  });

  it('topic advisory_id_formats distinguishes published (YY-DDD) from CSAF initialReleaseDate on both surfaces', async () => {
    const result = await runToolContract(listReferenceTool, { topic: 'advisory_id_formats' });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toHaveProperty(
      'summary',
      expect.stringContaining('initialReleaseDate'),
    );
    const text = firstText(result.content);
    expect(text).toContain('initialReleaseDate');
    expect(text).not.toMatch(DRIFTING_CATALOG_COUNT);
  });

  it('passes MCP definition lint with zero errors and zero warnings in default and strict portability modes', () => {
    const standard = validateDefinitions({ tools: [listReferenceTool] });
    expect(standard.errors).toEqual([]);
    expect(standard.warnings).toEqual([]);
    expect(standard.passed).toBe(true);

    const strict = validateDefinitions({ tools: [listReferenceTool], portability: 'strict' });
    expect(strict.errors).toEqual([]);
    expect(strict.warnings).toEqual([]);
    expect(strict.passed).toBe(true);
  });
});
