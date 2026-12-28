/**
 * @fileoverview Integration test for the CSAF mirror — seeds a real SQLite
 * index through the actual ingest path (a hand-built gzip tar archive fake
 * standing in for the GitHub codeload response), then exercises search — every
 * filter kind, literal and case-folded vendor/product matching, the search-text
 * ceiling, empty-`q` handling, the cwe filter, and KEV membership (`inKev`
 * paging, full-membership `kevCves`) — the per-filter counts against a
 * brute-force oracle, coverage counts across a sync, the raw-handle junction
 * tables, incremental refresh (changed / unchanged / tombstoned), the ingest-content
 * version, and the mirror_not_ready gate. Every mirror instance points at
 * a fresh temp-directory SQLite file, never the repo's `.mirror/csaf.sqlite3`.
 * @module tests/integration/csaf-mirror.test
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sqliteMirrorStore } from '@cyanheads/mcp-ts-core/mirror';
import { createFetchMock, createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  CsafMirrorService,
  getCsafMirror,
  initCsafMirror,
  resetCsafMirror,
} from '@/services/csaf-mirror/csaf-mirror-service.js';
import {
  CSAF_ARCHIVE_URL,
  CSAF_CHANGES_URL,
  INGEST_CONTENT_VERSION,
} from '@/services/csaf-mirror/ingest.js';
import { CSAF_OT_BASE, toSubstringGlob } from '@/services/csaf-mirror/normalize.js';
import { advisoryStoreSpec } from '@/services/csaf-mirror/schema.js';
import type { AdvisorySearchFilters } from '@/services/csaf-mirror/types.js';
import { labelNeedle } from '@/services/label-search.js';
import { MAX_SEARCH_TEXT_LENGTH } from '@/services/search-text.js';
import {
  buildOversizedAdvisory,
  FULL_ADVISORY,
  REPUBLISHED_ADVISORY,
  SPARSE_ADVISORY,
  sparseAdvisoryAs,
} from '../fixtures/csaf-documents.js';
import { buildTarGzResponse } from '../fixtures/tar.js';
import { bestMsBySize } from '../helpers/linear-time.js';

const FULL_PATH = '2026/icsa-26-260-07.json';
const SPARSE_PATH = '2014/icsa-14-035-01.json';
const REPUBLISHED_PATH = '2025/icsa-25-100-02.json';

function seedArchiveResponse(): Response {
  return buildTarGzResponse([
    { name: `CSAF-develop/csaf_files/OT/white/${FULL_PATH}`, data: JSON.stringify(FULL_ADVISORY) },
    {
      name: `CSAF-develop/csaf_files/OT/white/${SPARSE_PATH}`,
      data: JSON.stringify(SPARSE_ADVISORY),
    },
    {
      name: `CSAF-develop/csaf_files/OT/white/${REPUBLISHED_PATH}`,
      data: JSON.stringify(REPUBLISHED_ADVISORY),
    },
    /* Sidecars that must NOT be ingested. */
    { name: `CSAF-develop/csaf_files/OT/white/${FULL_PATH}.asc`, data: 'SIGNATURE' },
    { name: `CSAF-develop/csaf_files/OT/white/${FULL_PATH}.sha512`, data: 'HASH' },
    /* The manifest itself lives alongside the documents; the ingester's include
     * predicate excludes only the OT index.json, so exercise that exclusion too. */
    { name: 'CSAF-develop/csaf_files/OT/white/index.json', data: '{}' },
  ]);
}

function incompleteArchive(includeUsable: boolean, usableDocument = FULL_ADVISORY): Response {
  const archivePrefix = 'CSAF-develop/csaf_files/OT/white/';
  return buildTarGzResponse([
    ...(includeUsable
      ? [{ name: `${archivePrefix}${FULL_PATH}`, data: JSON.stringify(usableDocument) }]
      : []),
    { name: `${archivePrefix}${SPARSE_PATH}`, data: '{broken' },
    { name: `${archivePrefix}${REPUBLISHED_PATH}`, data: '{}' },
    { name: `${archivePrefix}2026/subdir/ignored.json`, data: '{broken' },
    { name: `${archivePrefix}${FULL_PATH}.sha512`, data: '{broken' },
    { name: `${archivePrefix}index.json`, data: '{broken' },
    { name: 'CSAF-develop/csaf_files/IT/white/2026/ignored.json', data: '{broken' },
  ]);
}

describe('CsafMirrorService — real ingest path', () => {
  let dir: string;

  beforeEach(() => {
    resetCsafMirror();
    dir = mkdtempSync(join(tmpdir(), 'csaf-mirror-'));
    initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
  });

  afterEach(async () => {
    await getCsafMirror().close();
    resetCsafMirror();
    rmSync(dir, { recursive: true, force: true });
  });

  it.each([
    { version: 1, state: 'indexed' },
    { version: 2, state: 'indexed' },
    { version: 3, state: 'indexed' },
    { version: 3, state: 'pending' },
    { version: 4, state: 'indexed' },
    { version: 5, state: 'indexed' },
  ])(
    'upgrades v$version ($state), backfills narrative and release dates, and keeps triggers in sync',
    async ({ version, state }) => {
      const path = join(dir, 'upgrade.sqlite3');
      const current = advisoryStoreSpec(path);
      const {
        vendorAdvisories: _projection,
        vendorAdvisoriesText: _text,
        narrativeText: _narrative,
        vendorsFolded: _vendorFold,
        productsFolded: _productFold,
        labelLists: _labelLists,
        initialReleaseDate: _initialReleaseDate,
        ...columns
      } = current.columns;
      const old = sqliteMirrorStore({
        ...current,
        columns:
          version === 5
            ? {
                ...columns,
                vendorAdvisories: 'TEXT',
                vendorAdvisoriesText: 'TEXT',
                narrativeText: 'TEXT',
                vendorsFolded: 'TEXT',
                productsFolded: 'TEXT',
                labelLists: 'TEXT',
              }
            : version === 4
              ? {
                  ...columns,
                  vendorAdvisories: 'TEXT',
                  vendorAdvisoriesText: 'TEXT',
                  narrativeText: 'TEXT',
                }
              : version === 3
                ? { ...columns, vendorAdvisories: 'TEXT', vendorAdvisoriesText: 'TEXT' }
                : columns,
        fts: [
          'title',
          'vendorsText',
          'productsText',
          ...(version >= 3 ? ['vendorAdvisoriesText'] : []),
          ...(version >= 4 ? ['narrativeText'] : []),
        ],
        migrations: (current.migrations ?? []).filter((migration) => migration.version <= version),
        version,
      });
      const oldHandle = await old.raw();
      oldHandle
        .prepare(`
INSERT INTO ics_advisories(advisoryId, title, vendorsText, productsText, document)
VALUES ('ICSA-26-260-07', 'OldTitle', 'OldVendor', 'OldProduct', ?);
`)
        .run(
          JSON.stringify({
            summary: { summaryText: 'OldDocumentSummary' },
            products: {
              vendors: [
                {
                  name: 'OldVendor',
                  products: [
                    { name: 'OldProduct', family: 'Álpha Series', versions: [{ name: 'EME‑60' }] },
                  ],
                },
              ],
            },
            vulnerabilities: [
              { notes: [{ category: 'details', text: 'HiddenDetails' }] },
              {
                cweName: 'OldCweName',
                notes: [
                  { category: 'summary', text: 'OldVulnerabilitySummary' },
                  { category: 'description', text: 'OldVulnerabilityDescription' },
                ],
              },
            ],
          }),
        );
      if (version >= 4)
        oldHandle.exec(
          "UPDATE ics_advisories SET narrativeText = 'OldDocumentSummary OldCweName OldVulnerabilitySummary OldVulnerabilityDescription'",
        );
      if (version >= 5)
        oldHandle.exec(
          `UPDATE ics_advisories SET vendorsFolded = 'oldvendor', productsFolded = 'oldproduct\u034feme-60\u034falpha series', productsText = 'OldProduct | EME‑60 | Álpha Series', labelLists = '{"vendor":["OldVendor"],"product":["OldProduct","EME‑60","Álpha Series"]}'`,
        );
      if (version >= 3)
        oldHandle.exec("UPDATE ics_advisories SET vendorAdvisoriesText = 'OldVendorRef'");
      // Core creates an empty FTS table and drops the old sync triggers before migrations.
      if (state === 'pending') oldHandle.exec('DROP TABLE ics_advisories_fts');
      await old.close();

      const upgraded = sqliteMirrorStore(current);
      try {
        const handle = await upgraded.raw();
        const dates = handle
          .prepare<{ published: string; initialReleaseDate: string; document: string }>(
            "SELECT published, initialReleaseDate, document FROM ics_advisories WHERE advisoryId = 'ICSA-26-260-07'",
          )
          .get();
        expect(dates?.published).toBe('2026-09-17');
        expect(dates?.initialReleaseDate).toBe('');
        expect(JSON.parse(dates!.document)).not.toHaveProperty('advisory');
        const search = (term: string) =>
          handle
            .prepare<{ advisoryId: string }>(`
SELECT a.advisoryId FROM ics_advisories AS a
JOIN ics_advisories_fts ON ics_advisories_fts.rowid = a.rowid
WHERE ics_advisories_fts MATCH ?
`)
            .all(term)
            .map(({ advisoryId }) => advisoryId);
        for (const term of ['OldTitle', 'OldVendor', 'OldProduct']) {
          expect(search(term)).toEqual(['ICSA-26-260-07']);
        }
        for (const term of [
          'OldDocumentSummary',
          'OldCweName',
          'OldVulnerabilitySummary',
          'OldVulnerabilityDescription',
        ]) {
          expect(search(term), term).toEqual(['ICSA-26-260-07']);
        }
        expect(search('HiddenDetails')).toEqual([]);
        expect(search('OldVendorRef')).toEqual(version >= 3 ? ['ICSA-26-260-07'] : []);
        expect(search('Alpha')).toEqual(['ICSA-26-260-07']);
        expect(
          handle
            .prepare(
              "SELECT advisoryId FROM ics_advisories WHERE instr(productsFolded, 'alpha series') AND instr(productsFolded,'eme-60') AND instr(vendorsFolded,'oldvendor') AND NOT instr(productsFolded, 'eme-60 | alpha series')",
            )
            .all(),
        ).toEqual([{ advisoryId: 'ICSA-26-260-07' }]);
        expect(search('VendorRef')).toEqual([]);
        expect(search('NewNarrative')).toEqual([]);
        handle.exec(`
INSERT INTO ics_advisories(advisoryId, vendorAdvisoriesText, narrativeText)
VALUES ('ICSA-26-260-08', 'VendorRef', 'NewNarrative');
`);
        expect(search('VendorRef')).toEqual(['ICSA-26-260-08']);
        expect(search('NewNarrative')).toEqual(['ICSA-26-260-08']);
        handle.exec(`
UPDATE ics_advisories SET vendorAdvisoriesText = 'RevisedRef', narrativeText = 'RevisedNarrative'
WHERE advisoryId = 'ICSA-26-260-08';
`);
        expect(search('VendorRef')).toEqual([]);
        expect(search('RevisedRef')).toEqual(['ICSA-26-260-08']);
        expect(search('NewNarrative')).toEqual([]);
        expect(search('RevisedNarrative')).toEqual(['ICSA-26-260-08']);
        handle.exec("DELETE FROM ics_advisories WHERE advisoryId = 'ICSA-26-260-08'");
        expect(search('RevisedRef')).toEqual([]);
        expect(search('RevisedNarrative')).toEqual([]);
        expect(search('OldTitle')).toEqual(['ICSA-26-260-07']);
        expect((await upgraded.integrityCheck()).ok).toBe(true);
      } finally {
        await upgraded.close();
      }
    },
  );

  it('upgrades v5 to v6 offline, backfilling initialReleaseDate, published, and document JSON without rebuilding FTS or changing INGEST_CONTENT_VERSION', async () => {
    const path = join(dir, 'upgrade-v5-v6.sqlite3');
    const current = advisoryStoreSpec(path);
    const { initialReleaseDate: _initialReleaseDate, ...v5Columns } = current.columns;
    const v5 = sqliteMirrorStore({
      ...current,
      columns: v5Columns,
      migrations: (current.migrations ?? []).filter((migration) => migration.version <= 5),
      version: 5,
    });
    const v5Handle = await v5.raw();
    const insert = v5Handle.prepare(`
      INSERT INTO ics_advisories(advisoryId, title, published, revised, document)
      VALUES (?, ?, ?, ?, ?)
    `);
    insert.run(
      'ICSA-26-316-02',
      'Republished Diverging',
      '2026-10-30T00:00:00.000000Z',
      '2026-11-12T07:00:00.000000Z',
      JSON.stringify({
        advisory: {
          advisoryId: 'ICSA-26-316-02',
          published: '2026-10-30T00:00:00.000000Z',
          revised: '2026-11-12T07:00:00.000000Z',
        },
      }),
    );
    insert.run(
      'ICSA-25-182-02',
      'Published After Revised',
      '2023-11-28T07:00:00.000000Z',
      '2023-12-05T07:00:00.000000Z',
      JSON.stringify({
        advisory: {
          advisoryId: 'ICSA-25-182-02',
          published: '2023-11-28T07:00:00.000000Z',
          revised: '2023-12-05T07:00:00.000000Z',
        },
      }),
    );
    insert.run(
      'ICSA-26-366-01',
      'Out Of Range Fallback',
      '2026-12-31T00:00:00.000000Z',
      '2026-12-31T00:00:00.000000Z',
      JSON.stringify({
        advisory: {
          advisoryId: 'ICSA-26-366-01',
          published: '2026-12-31T00:00:00.000000Z',
          revised: '2026-12-31T00:00:00.000000Z',
        },
      }),
    );
    insert.run(
      'ICSA-26-260-07',
      'Synthetic No Advisory Key',
      null,
      null,
      JSON.stringify({ summary: { summaryText: 'Synthetic' } }),
    );
    insert.run('ICSA-26-300-01', 'Null Document Row', '2026-10-15T00:00:00.000000Z', null, null);
    v5Handle.exec(
      `INSERT INTO ics_advisories_fts(ics_advisories_fts) VALUES ('rebuild');
       INSERT OR REPLACE INTO mirror_meta(key, value) VALUES ('ingest_content_version', '${INGEST_CONTENT_VERSION}');`,
    );
    await v5.close();

    const upgraded = sqliteMirrorStore(current);
    try {
      const handle = await upgraded.raw();
      const version = handle
        .prepare<{ version: number }>('SELECT MAX(version) AS version FROM schema_version')
        .get();
      expect(version?.version).toBe(6);
      const contentVersion = handle
        .prepare<{ value: string }>(
          "SELECT value FROM mirror_meta WHERE key = 'ingest_content_version'",
        )
        .get();
      expect(contentVersion?.value).toBe(String(INGEST_CONTENT_VERSION));
      const rows = handle
        .prepare<{
          advisoryId: string;
          published: string;
          initialReleaseDate: string;
          revised: string | null;
          document: string | null;
        }>(
          'SELECT advisoryId, published, initialReleaseDate, revised, document FROM ics_advisories ORDER BY advisoryId',
        )
        .all();
      const byId = new Map(rows.map((r) => [r.advisoryId, r]));

      expect(byId.get('ICSA-26-316-02')).toMatchObject({
        published: '2026-11-12',
        initialReleaseDate: '2026-10-30T00:00:00.000000Z',
        revised: '2026-11-12T07:00:00.000000Z',
      });
      expect(JSON.parse(byId.get('ICSA-26-316-02')!.document!)).toMatchObject({
        advisory: {
          published: '2026-11-12',
          initialReleaseDate: '2026-10-30T00:00:00.000000Z',
        },
      });

      expect(byId.get('ICSA-25-182-02')).toMatchObject({
        published: '2025-07-01',
        initialReleaseDate: '2023-11-28T07:00:00.000000Z',
        revised: '2023-12-05T07:00:00.000000Z',
      });
      expect(JSON.parse(byId.get('ICSA-25-182-02')!.document!)).toMatchObject({
        advisory: {
          published: '2025-07-01',
          initialReleaseDate: '2023-11-28T07:00:00.000000Z',
        },
      });

      expect(byId.get('ICSA-26-366-01')).toMatchObject({
        published: '2026-12-31T00:00:00.000000Z',
        initialReleaseDate: '2026-12-31T00:00:00.000000Z',
      });
      expect(JSON.parse(byId.get('ICSA-26-366-01')!.document!)).toMatchObject({
        advisory: {
          published: '2026-12-31T00:00:00.000000Z',
          initialReleaseDate: '2026-12-31T00:00:00.000000Z',
        },
      });

      expect(byId.get('ICSA-26-260-07')).toMatchObject({
        published: '2026-09-17',
        initialReleaseDate: '',
      });
      expect(JSON.parse(byId.get('ICSA-26-260-07')!.document!)).toEqual({
        summary: { summaryText: 'Synthetic' },
      });

      expect(byId.get('ICSA-26-300-01')).toMatchObject({
        published: '2026-10-27',
        initialReleaseDate: '2026-10-15T00:00:00.000000Z',
        document: null,
      });

      expect((await upgraded.integrityCheck()).ok).toBe(true);
      expect(() =>
        handle.exec(
          "INSERT INTO ics_advisories_fts(ics_advisories_fts, rank) VALUES ('integrity-check', 1)",
        ),
      ).not.toThrow();
      const ftsHits = handle
        .prepare<{ advisoryId: string }>(
          "SELECT a.advisoryId FROM ics_advisories a JOIN ics_advisories_fts ON ics_advisories_fts.rowid = a.rowid WHERE ics_advisories_fts MATCH 'Diverging'",
        )
        .all();
      expect(ftsHits).toEqual([{ advisoryId: 'ICSA-26-316-02' }]);
    } finally {
      await upgraded.close();
    }
  });

  it('seeds 3 advisories from the archive, excluding sidecars and the OT index.json', async () => {
    const http = createFetchMock([
      { match: CSAF_ARCHIVE_URL, respond: () => seedArchiveResponse() },
    ]);
    http.install();
    try {
      const mirror = getCsafMirror();
      await mirror.sync('init', AbortSignal.timeout(30_000));
      expect(await mirror.ready()).toBe(true);
      const state = await mirror.state();
      expect(state.documentCount).toBe(3);
      expect(state.syncStatus).toBe('complete');
      expect(state.failedDocumentCount).toBe(0);
      expect(state.lastCompletedAt).toBeTypeOf('string');
      expect(state.lastSuccessfulCheckpoint).toBe(state.checkpoint);
    } finally {
      http.restore();
    }
  }, 30000);

  it.each([true, false])(
    'persists an incomplete first archive with usable rows=%s',
    async (usable) => {
      const mirror = getCsafMirror();
      const lease = mirror.mirrorInstance.store.syncLease;
      if (!lease) throw new Error('Expected the SQLite sync lease');
      const commit = lease.commit.bind(lease);
      const readinessAfterPage: boolean[] = [];
      const observePages = vi.spyOn(lease, 'commit').mockImplementation(async (...args) => {
        const result = await commit(...args);
        if (args[2]?.length) {
          expect(await mirror.mirrorInstance.store.count()).toBe(1);
          readinessAfterPage.push(await mirror.ready());
        }
        return result;
      });
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: async () => {
            expect(await mirror.state()).toMatchObject({ ready: false, syncStatus: 'in_progress' });
            return incompleteArchive(usable);
          },
        },
      ]);
      http.install();
      try {
        await expect(mirror.autoInit()).rejects.toThrow(/partial.*2 document.*mirror:init/);
        expect(readinessAfterPage).toEqual(usable ? [false] : []);
        expect(await mirror.contentState()).toMatchObject({ stored: null, stale: true });
      } finally {
        observePages.mockRestore();
        http.restore();
      }

      await mirror.close();
      resetCsafMirror();
      const reopened = initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
      expect(await reopened.ready()).toBe(usable);
      expect(await reopened.availability()).toEqual({ status: usable ? 'ready' : 'not_ready' });
      expect(await reopened.state()).toMatchObject({
        ready: usable,
        documentCount: usable ? 1 : null,
        checkpoint: usable ? expect.any(String) : null,
        syncStatus: 'partial',
        failedDocumentCount: 2,
        lastCompletedAt: null,
        lastSuccessfulCheckpoint: null,
      });
      if (usable) {
        const page = await reopened.search(
          { sortBy: 'revised', order: 'desc', limit: 1, offset: 0 },
          createMockContext(),
        );
        expect(page.total).toBe(1);
        expect(page.items.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);
        expect(await reopened.getAdvisory('ICSA-26-260-07')).toBeDefined();
        expect(await reopened.getAdvisorySnapshot('ICSA-26-260-07')).toMatchObject({
          doc: { advisory: { advisoryId: 'ICSA-26-260-07' } },
          siblingIds: [],
          indexCheckpoint: '2026-09-18T06:00:00.000000Z',
          indexLastSyncedAt: null,
        });
      }
      const retry = createFetchMock([{ match: CSAF_ARCHIVE_URL, respond: seedArchiveResponse }]);
      const retryLease = reopened.mirrorInstance.store.syncLease;
      if (!retryLease) throw new Error('Expected the SQLite sync lease');
      const retryCommit = retryLease.commit.bind(retryLease);
      const readinessBeforeCompletion: boolean[] = [];
      let interruptCompletion = true;
      const observeCompletion = vi
        .spyOn(retryLease, 'commit')
        .mockImplementation(async (...args) => {
          if (args[1].status === 'complete') {
            readinessBeforeCompletion.push(await reopened.ready());
            if (interruptCompletion) {
              interruptCompletion = false;
              throw new Error('Simulated interruption at archive completion');
            }
          }
          return retryCommit(...args);
        });
      retry.install();
      try {
        await expect(reopened.sync('refresh', AbortSignal.timeout(5000))).rejects.toThrow(
          /mirror:init/,
        );
        expect(await reopened.maintain({ autoInit: false, refresh: true })).toBeUndefined();
        expect(retry.calls).toHaveLength(0);
        await expect(reopened.maintain({ autoInit: true, refresh: true })).rejects.toThrow(
          'Simulated interruption',
        );
        expect(await reopened.contentState()).toMatchObject({ stored: null, stale: true });
        expect(await reopened.state()).toMatchObject({
          ready: usable,
          lastSuccessfulCheckpoint: null,
          lastCompletedAt: null,
          failedDocumentCount: 2,
        });
        expect(await reopened.maintain({ autoInit: true, refresh: true })).toMatchObject({
          mode: 'init',
          ran: true,
        });
        expect(retry.calls.map(({ request }) => request.url)).toEqual([
          CSAF_ARCHIVE_URL,
          CSAF_ARCHIVE_URL,
        ]);
        expect(readinessBeforeCompletion).toEqual([usable, usable]);
        expect(await reopened.state()).toMatchObject({
          ready: true,
          documentCount: 3,
          syncStatus: 'complete',
          failedDocumentCount: 0,
          lastCompletedAt: expect.any(String),
          lastSuccessfulCheckpoint: expect.any(String),
        });
      } finally {
        observeCompletion.mockRestore();
        retry.restore();
      }
    },
  );

  it('requires an archive retry after an explicit partial re-init of a current index', async () => {
    const mirror = getCsafMirror();
    let partial = false;
    const revised = {
      ...FULL_ADVISORY,
      document: {
        ...FULL_ADVISORY.document,
        tracking: {
          ...FULL_ADVISORY.document.tracking,
          current_release_date: '2026-10-01T00:00:00Z',
        },
      },
    };
    const http = createFetchMock([
      {
        match: CSAF_ARCHIVE_URL,
        respond: () => (partial ? incompleteArchive(true, revised) : seedArchiveResponse()),
      },
    ]);
    http.install();
    try {
      await mirror.autoInit();
      const before = await mirror.state();
      partial = true;
      await expect(mirror.sync('init', AbortSignal.timeout(5000))).rejects.toThrow(
        /partial.*2 document/,
      );
      expect(await mirror.state()).toMatchObject({
        ready: true,
        checkpoint: '2026-10-01T00:00:00Z',
        documentCount: 3,
        syncStatus: 'partial',
        failedDocumentCount: 2,
        lastCompletedAt: before.lastCompletedAt,
        lastSuccessfulCheckpoint: before.lastSuccessfulCheckpoint,
      });
      expect(await mirror.getAdvisory('ICSA-14-035-01')).toBeDefined();
      expect(await mirror.contentState()).toMatchObject({
        stored: INGEST_CONTENT_VERSION,
        stale: false,
      });
      await mirror.close();
      resetCsafMirror();
      const reopened = initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
      await expect(reopened.sync('refresh', AbortSignal.timeout(5000))).rejects.toThrow(
        /mirror:init/,
      );
      expect(http.calls.map(({ request }) => request.url)).toEqual([
        CSAF_ARCHIVE_URL,
        CSAF_ARCHIVE_URL,
      ]);
      partial = false;
      expect(await reopened.maintain({ autoInit: true, refresh: true })).toMatchObject({
        mode: 'init',
        ran: true,
      });
      expect((await reopened.state()).syncStatus).toBe('complete');
    } finally {
      http.restore();
    }
  });

  it('keeps both applied pages when an archive ends with a malformed document', async () => {
    const prefix = 'CSAF-develop/csaf_files/OT/white/2026/';
    const advisories = Array.from({ length: 201 }, (_, index) => {
      const id = `ICSA-26-260-07-${String(index).padStart(3, '0')}`;
      return {
        name: `${prefix}${id.toLowerCase()}.json`,
        data: JSON.stringify(sparseAdvisoryAs(id, '2026-09-18T00:00:00Z')),
      };
    });
    const http = createFetchMock([
      {
        match: CSAF_ARCHIVE_URL,
        respond: () =>
          buildTarGzResponse([
            ...advisories,
            { name: `${prefix}icsa-26-999-01.json`, data: '{broken' },
          ]),
      },
    ]);
    http.install();
    try {
      const mirror = getCsafMirror();
      await expect(mirror.autoInit()).rejects.toThrow(/partial.*1 document/);
      expect(await mirror.state()).toMatchObject({ ready: true, documentCount: 201 });
      const filters = { sortBy: 'revised', order: 'asc', limit: 200, offset: 0 } as const;
      const first = await mirror.search(filters, createMockContext());
      const second = await mirror.search({ ...filters, offset: 200 }, createMockContext());
      const past = await mirror.search({ ...filters, offset: 201 }, createMockContext());
      expect(first.items).toHaveLength(200);
      expect(second).toMatchObject({ total: 201, items: [{ advisoryId: 'ICSA-26-260-07-200' }] });
      expect(past).toEqual({ total: 201, ingestContentVersion: null, items: [] });
    } finally {
      http.restore();
    }
  });

  it('operator commands distinguish a readable partial archive from a complete seed', async () => {
    const fixture = join(dir, 'archive.tar.gz');
    const preload = join(dir, 'fixture.ts');
    writeFileSync(
      preload,
      `
      globalThis.fetch = async (input) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url !== ${JSON.stringify(CSAF_ARCHIVE_URL)}) throw new Error('Unexpected fetch: ' + url);
        return new Response(await Bun.file(process.env.TEST_CSAF_FIXTURE).bytes());
      };
    `,
    );
    function command(name: 'init' | 'refresh' | 'verify') {
      const result = spawnSync(
        'bun',
        [
          '--preload',
          preload,
          '--tsconfig-override',
          'tsconfig.mirror.json',
          `scripts/csaf-mirror-${name}.ts`,
        ],
        {
          env: {
            ...process.env,
            CISA_CSAF_MIRROR_PATH: join(dir, 'csaf.sqlite3'),
            LOGS_DIR: join(dir, 'logs'),
            NODE_ENV: 'production',
            TEST_CSAF_FIXTURE: fixture,
          },
          encoding: 'utf8',
          timeout: 10_000,
        },
      );
      expect(result.error).toBeUndefined();
      return { status: result.status, output: result.stdout + result.stderr };
    }

    writeFileSync(fixture, new Uint8Array(await incompleteArchive(true).arrayBuffer()));
    const partial = command('init');
    expect(partial.status, partial.output).toBe(1);
    expect(partial.output).toContain('init is partial: 2 document(s) failed');
    const verifyPartial = command('verify');
    expect(verifyPartial.status, verifyPartial.output).toBe(1);
    expect(verifyPartial.output).toContain('ready=true, status=partial, total=1');
    expect(verifyPartial.output).toContain('failedDocumentCount=2');
    expect(verifyPartial.output).toContain('Run mirror:init to retry it');
    const blocked = command('refresh');
    expect(blocked.status, blocked.output).toBe(1);
    expect(blocked.output).toContain('Run mirror:init first');

    writeFileSync(fixture, new Uint8Array(await seedArchiveResponse().arrayBuffer()));
    const init = command('init');
    expect(init.status, init.output).toBe(0);
    const verifyComplete = command('verify');
    expect(verifyComplete.status, verifyComplete.output).toBe(0);
    expect(verifyComplete.output).toContain('ready=true, status=complete, total=3');
    expect(verifyComplete.output).toContain('failedDocumentCount=0');
  });

  it('seeks all canonical siblings in ID order without mixing series or base prefixes', async () => {
    const numericRevisions = Array.from({ length: 105 }, (_, index) => `ICSA-16-231-01-${index}`);
    const siblingIds = ['ICSA-16-231-01', ...numericRevisions, 'ICSA-16-231-01A'].sort();
    const archiveIds = [
      ...siblingIds.toReversed(),
      'ICSA-16-231-010',
      'ICSA-16-231-01AA',
      'ICSA-16-231-01-2A',
      'ICSA-16-231-02A',
      'ICSMA-16-231-01A',
      'ICSA-13-259-01B',
      'ICSA-13-259-01A',
    ];
    const http = createFetchMock([
      {
        match: CSAF_ARCHIVE_URL,
        respond: () =>
          buildTarGzResponse(
            archiveIds.map((id) => ({
              name: `CSAF-develop/csaf_files/OT/white/20${id.split('-')[1]}/${id.toLowerCase()}.json`,
              data: JSON.stringify(sparseAdvisoryAs(id, '2016-08-18T00:00:00Z')),
            })),
          ),
      },
    ]);
    http.install();
    try {
      const mirror = getCsafMirror();
      await mirror.sync('init', AbortSignal.timeout(30_000));
      expect(await mirror.getAdvisory('ICSA-16-231-010')).toBeDefined();
      expect(await mirror.getAdvisory('ICSA-16-231-01B')).toBeUndefined();
      expect(await mirror.getAdvisorySiblingIds('ICSA-16-231-01B')).toEqual(siblingIds);
      expect(await mirror.getAdvisorySiblingIds('ICSA-16-231-01-105')).toEqual(siblingIds);
      expect(await mirror.getAdvisorySiblingIds('ICSA-13-259-01')).toEqual([
        'ICSA-13-259-01A',
        'ICSA-13-259-01B',
      ]);
      expect(await mirror.getAdvisorySiblingIds('ICSMA-16-231-01')).toEqual(['ICSMA-16-231-01A']);
      expect(await mirror.getAdvisorySiblingIds('ICSA-16-231-99')).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it('stores and searches standalone and relationship definitions through actual ingest', async () => {
    const raw = {
      ...FULL_ADVISORY,
      product_tree: {
        full_product_names: [
          {
            product_id: 'standalone',
            name: 'Standalone Controller',
            product_identification_helper: {
              cpe: 'cpe:/a:example:<literal>',
              hashes: [{ filename: 'a', file_hashes: [{ algorithm: 'sha256', value: 'abc' }] }],
            },
          },
        ],
        relationships: [
          {
            category: 'installed_on',
            product_reference: 'standalone',
            relates_to_product_reference: 'dangling',
            full_product_name: { product_id: 'relationship', name: 'Controller on Host' },
          },
        ],
      },
    };
    const http = createFetchMock([
      {
        match: CSAF_ARCHIVE_URL,
        respond: () =>
          buildTarGzResponse([
            { name: `CSAF-develop/csaf_files/OT/white/${FULL_PATH}`, data: JSON.stringify(raw) },
          ]),
      },
    ]);
    http.install();
    try {
      await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
    } finally {
      http.restore();
    }
    const doc = await getCsafMirror().getAdvisory('ICSA-26-260-07');
    const rows = doc?.products.vendors.flatMap((v) => v.products.flatMap((p) => p.versions));
    expect(rows?.map((r) => r.productId)).toEqual(['standalone', 'relationship']);
    expect(JSON.parse(rows![0]!.identificationHelper!)).toEqual(
      raw.product_tree.full_product_names[0]!.product_identification_helper,
    );
    for (const product of ['Standalone Controller', 'Controller on Host']) {
      const filters = {
        product,
        sortBy: 'revised' as const,
        order: 'desc' as const,
        limit: 1,
        offset: 0,
      };
      expect(
        (await getCsafMirror().search(filters, createMockContext())).items.map(
          (item) => item.advisoryId,
        ),
      ).toEqual(['ICSA-26-260-07']);
      expect(
        (await getCsafMirror().search({ ...filters, offset: 1 }, createMockContext())).items,
      ).toEqual([]);
    }
  });

  describe('after a completed init', () => {
    beforeEach(async () => {
      const http = createFetchMock([
        { match: CSAF_ARCHIVE_URL, respond: () => seedArchiveResponse() },
      ]);
      http.install();
      try {
        await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
      } finally {
        http.restore();
      }
    }, 30000);

    it('full-text search matches the advisory title via FTS5', async () => {
      const ctx = createMockContext();
      const page = await getCsafMirror().search(
        {
          q: 'Remote Code Execution',
          sortBy: 'relevance',
          order: 'desc',
          limit: 20,
          offset: 0,
        },
        ctx,
      );
      expect(page.total).toBe(1);
      expect(page.items[0]?.advisoryId).toBe('ICSA-26-260-07');
    });

    it('cve filter matches exact membership via the junction table', async () => {
      const ctx = createMockContext();
      const page = await getCsafMirror().search(
        { cve: 'CVE-2026-12345', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        ctx,
      );
      expect(page.items.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);
    });

    it('sector filter matches exact membership, one advisory per queried sector', async () => {
      const ctx = createMockContext();
      const energy = await getCsafMirror().search(
        { sector: 'Energy', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        ctx,
      );
      expect(energy.items.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);

      const manufacturing = await getCsafMirror().search(
        {
          sector: 'Critical Manufacturing',
          sortBy: 'revised',
          order: 'desc',
          limit: 20,
          offset: 0,
        },
        ctx,
      );
      expect(manufacturing.items.map((item) => item.advisoryId)).toEqual(['ICSA-25-100-02']);
    });

    it('severity and CVSS range filters read the computed maxCvss column', async () => {
      const ctx = createMockContext();
      const critical = await getCsafMirror().search(
        { severity: 'CRITICAL', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        ctx,
      );
      expect(critical.items.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);

      const highBand = await getCsafMirror().search(
        { cvssMin: 7.0, cvssMax: 8.0, sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        ctx,
      );
      /* SPARSE_ADVISORY's max is a derived-band v2 score of 7.8. */
      expect(highBand.items.map((item) => item.advisoryId)).toEqual(['ICSA-14-035-01']);
      expect(highBand.items[0]?.maxCvss?.severityDerived).toBe(true);
    });

    it('publisher filter separates coordinator from republished advisories', async () => {
      const ctx = createMockContext();
      const other = await getCsafMirror().search(
        { publisher: 'other', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        ctx,
      );
      expect(other.items.map((item) => item.advisoryId)).toEqual(['ICSA-25-100-02']);
    });

    it('getAdvisory returns the full normalized document by ID', async () => {
      const doc = await getCsafMirror().getAdvisory('ICSA-26-260-07');
      expect(doc?.advisory.title).toBe('Acme Widgets PLC Remote Code Execution');
      expect(doc?.vulnerabilities[0]?.cve).toBe('CVE-2026-12345');
    });

    it('getAdvisory returns undefined for an ID not in the index', async () => {
      expect(await getCsafMirror().getAdvisory('ICSA-99-999-99')).toBeUndefined();
    });

    it('getAdvisorySnapshot reads document, siblings, and sync metadata in one transaction without COUNT(*)', async () => {
      const mirror = getCsafMirror();
      const handle = await mirror.mirrorInstance.raw();
      const checkpoint = '2026-09-18T06:00:00.000000Z';
      const syncedAt = '2026-09-19T22:30:29.000Z';
      handle
        .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
        .run(checkpoint, syncedAt);

      const preparedSql: string[] = [];
      const prepare = handle.prepare.bind(handle);
      const prepareSpy = vi.spyOn(handle, 'prepare').mockImplementation((sql) => {
        preparedSql.push(sql);
        return prepare(sql);
      });
      try {
        const hit = await mirror.getAdvisorySnapshot('ICSA-26-260-07');
        expect(hit).toMatchObject({
          doc: { advisory: { advisoryId: 'ICSA-26-260-07' } },
          siblingIds: [],
          indexCheckpoint: checkpoint,
          indexLastSyncedAt: syncedAt,
        });
        const miss = await mirror.getAdvisorySnapshot('ICSA-26-260-07B');
        expect(miss).toEqual({
          doc: undefined,
          siblingIds: ['ICSA-26-260-07'],
          indexCheckpoint: checkpoint,
          indexLastSyncedAt: syncedAt,
        });
      } finally {
        prepareSpy.mockRestore();
      }
      expect(preparedSql.some((sql) => /count\s*\(/i.test(sql))).toBe(false);
    });

    it('getAdvisorySnapshot isolates a concurrent writer across document, siblings, and sync state', async () => {
      const mirror = getCsafMirror();
      const reader = await mirror.mirrorInstance.raw();
      const store = sqliteMirrorStore(advisoryStoreSpec(join(dir, 'csaf.sqlite3')));
      const writer = await store.raw();
      writer
        .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
        .run('2026-09-18T06:00:00.000000Z', '2026-09-19T00:00:00.000Z');

      const prepare = reader.prepare.bind(reader);
      const hook = vi.spyOn(reader, 'prepare').mockImplementation((sql) => {
        if (sql.includes('FROM mirror_sync_state')) {
          writer.transaction(() => {
            writer
              .prepare(
                "INSERT INTO ics_advisories (advisoryId, document) VALUES ('ICSA-26-260-07A', ?)",
              )
              .run(
                JSON.stringify({
                  advisory: { advisoryId: 'ICSA-26-260-07A' },
                }),
              );
            writer
              .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
              .run('2026-10-01T00:00:00.000000Z', '2026-10-01T01:00:00.000Z');
          });
          hook.mockRestore();
        }
        return prepare(sql);
      });

      try {
        const before = await mirror.getAdvisorySnapshot('ICSA-26-260-07');
        expect(before).toMatchObject({
          doc: { advisory: { advisoryId: 'ICSA-26-260-07' } },
          siblingIds: [],
          indexCheckpoint: '2026-09-18T06:00:00.000000Z',
          indexLastSyncedAt: '2026-09-19T00:00:00.000Z',
        });

        const after = await mirror.getAdvisorySnapshot('ICSA-26-260-07');
        expect(after).toMatchObject({
          doc: { advisory: { advisoryId: 'ICSA-26-260-07' } },
          siblingIds: ['ICSA-26-260-07A'],
          indexCheckpoint: '2026-10-01T00:00:00.000000Z',
          indexLastSyncedAt: '2026-10-01T01:00:00.000Z',
        });
      } finally {
        hook.mockRestore();
        await store.close();
      }
    });

    it('recentlyRevised returns advisories newest-first, capped at the limit', async () => {
      const recent = await getCsafMirror().recentlyRevised(2);
      expect(recent).toHaveLength(2);
      expect(recent[0]?.advisoryId).toBe('ICSA-26-260-07');
    });

    it('completeAdvisoryIds matches by prefix', async () => {
      const matches = await getCsafMirror().completeAdvisoryIds('ICSA-26', 10);
      expect(matches).toEqual(['ICSA-26-260-07']);
    });

    it('vendor, product, and q keep matching the result sets they match today', async () => {
      const ids = async (filters: Record<string, unknown>) =>
        (
          await getCsafMirror().search(
            { ...filters, sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
            createMockContext(),
          )
        ).items.map((item) => item.advisoryId);

      expect(await ids({ vendor: 'acme' })).toEqual(['ICSA-26-260-07']);
      expect(await ids({ vendor: 'CORP' })).toEqual(['ICSA-14-035-01']);
      expect(await ids({ vendor: 'e' })).toEqual(['ICSA-26-260-07', 'ICSA-14-035-01']);
      expect(await ids({ product: 'x200' })).toEqual(['ICSA-26-260-07']);
      expect(await ids({ product: 'HMI-9000' })).toEqual(['ICSA-14-035-01']);
      expect(await ids({ q: 'Widget Controller' })).toEqual(['ICSA-26-260-07']);
      expect(await ids({ q: 'hmi-9000' })).toEqual(['ICSA-14-035-01']);
    });

    it.each([
      [{ q: 'Widget' }, ['ICSA-26-260-07']],
      [{ q: 'hmi', sortBy: 'relevance' }, ['ICSA-14-035-01']],
      [{ vendor: 'CORP' }, ['ICSA-14-035-01']],
      [{ product: 'x200' }, ['ICSA-26-260-07']],
      [{ cve: 'CVE-2025-5555' }, ['ICSA-25-100-02']],
      [{ cwe: 'CWE-20' }, ['ICSA-26-260-07']],
      [{ sector: 'Energy' }, ['ICSA-26-260-07']],
      [{ cvssMin: 8 }, ['ICSA-26-260-07']],
      [{ cvssMax: 8 }, ['ICSA-14-035-01']],
      [{ severity: 'HIGH' }, ['ICSA-14-035-01']],
      [{ series: 'ICSA' }, ['ICSA-26-260-07', 'ICSA-25-100-02', 'ICSA-14-035-01']],
      [{ series: 'ICSMA' }, []],
      [{ publisher: 'coordinator' }, ['ICSA-26-260-07', 'ICSA-14-035-01']],
      [{ publishedFrom: '2025-01-01' }, ['ICSA-26-260-07', 'ICSA-25-100-02']],
      [{ publishedTo: '2025-12-31' }, ['ICSA-25-100-02', 'ICSA-14-035-01']],
      [{ revisedFrom: '2026-09-18' }, ['ICSA-26-260-07']],
      [{ revisedTo: '2014-12-31' }, ['ICSA-14-035-01']],
      [{ vendor: 'e', publisher: 'coordinator', publishedTo: '2020-01-01' }, ['ICSA-14-035-01']],
      [{ q: 'Widget', cvssMin: 9, sector: 'Energy', cwe: 'CWE-20' }, ['ICSA-26-260-07']],
    ] as const)('filters %j keep matching %j', async (filters, expected) => {
      const page = await getCsafMirror().search(
        { sortBy: 'revised', order: 'desc', limit: 20, offset: 0, ...filters },
        createMockContext(),
      );
      expect(page.items.map((item) => item.advisoryId)).toEqual(expected);
      expect(page.total).toBe(expected.length);
    });

    it('a search result lists at most the first twenty CVEs, alphabetically', async () => {
      const page = await getCsafMirror().search(
        { cve: 'CVE-2026-12345', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        createMockContext(),
      );
      expect(page.items[0]?.cves).toEqual(['CVE-2026-12345']);
      expect(page.items[0]?.cveCount).toBe(1);
      expect(page.items[0]?.matchedCves).toEqual(['CVE-2026-12345']);
      expect(Object.keys(page.items[0] ?? {}).sort()).toEqual(
        [
          'advisoryId',
          'attribution',
          'csafUrl',
          'cveCount',
          'cves',
          'cweCount',
          'cwes',
          'initialReleaseDate',
          'matchedCves',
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
    });

    it('coverageCounts reports noSector, v2Only, and noCvss against the whole corpus', async () => {
      const coverage = await getCsafMirror().coverageCounts();
      expect(coverage.total).toBe(3);
      expect(coverage.noSector).toBe(1); /* SPARSE_ADVISORY carries no sector note. */
      expect(coverage.v2Only).toBe(1); /* SPARSE_ADVISORY's max score is CVSS v2. */
      expect(coverage.noCvss).toBe(1); /* REPUBLISHED_ADVISORY carries no CVSS at all. */
    });

    it('keeps a concurrent index repair out of the active search snapshot', async () => {
      const mirror = getCsafMirror();
      const reader = await mirror.mirrorInstance.raw();
      const store = sqliteMirrorStore(advisoryStoreSpec(join(dir, 'csaf.sqlite3')));
      const writer = await store.raw();
      const setFailures = writer.prepare(
        "UPDATE mirror_meta SET value = ? WHERE key = 'failed_document_count'",
      );
      setFailures.run('2');
      expect((await mirror.coverageCounts()).noSector).toBe(1);
      const prepare = reader.prepare.bind(reader);
      const hook = vi.spyOn(reader, 'prepare').mockImplementation((sql) => {
        if (sql.includes('ORDER BY a.revised DESC')) {
          writer.transaction(() => {
            setFailures.run('0');
            writer
              .prepare("UPDATE ics_advisories SET sectorsRaw = 'Energy' WHERE sectorsRaw IS NULL")
              .run();
            writer
              .prepare(
                "INSERT INTO advisory_cves (advisoryId, cve) VALUES ('ICSA-26-260-07', 'CVE-2099-00001')",
              )
              .run();
          });
          hook.mockRestore();
        }
        return prepare(sql);
      });
      const filters = {
        cve: 'CVE-2099-00001',
        sector: 'Energy',
        sortBy: 'revised',
        order: 'desc',
        limit: 1,
        offset: 0,
      } as const;
      try {
        const before = await mirror.search(filters, createMockContext());
        expect(before).toMatchObject({
          failedDocumentCount: 2,
          total: 0,
          coverage: { noSector: 1 },
          filterCounts: expect.arrayContaining([
            { filter: 'cve', alone: 0, restoredByDropping: 1 },
          ]),
        });
        expect(before).not.toHaveProperty('unmatchedCves');
        const repaired = await mirror.search(filters, createMockContext());
        expect(repaired).toMatchObject({
          total: 1,
          coverage: { noSector: 0 },
          items: [{ matchedCves: ['CVE-2099-00001'] }],
          unmatchedCves: [],
        });
        expect(repaired).not.toHaveProperty('failedDocumentCount');
        expect(repaired).not.toHaveProperty('filterCounts');
      } finally {
        hook.mockRestore();
        await store.close();
      }
    });

    describe('filterCounts', () => {
      const KEV = new Set(['CVE-2026-12345']);
      const total = async (filters: Record<string, unknown>) =>
        (
          await getCsafMirror().search(
            { ...filters, sortBy: 'revised', order: 'desc', limit: 1, offset: 0 },
            createMockContext(),
            KEV,
          )
        ).total;

      /* Every filter kind — FTS, substring, junction, KEV set, nullable score, date — in combinations that miss. */
      const combinations: Array<Partial<AdvisorySearchFilters>> = [
        { cwe: 'CWE-20', publishedTo: '2015-01-01' },
        { vendor: 'acme', cve: 'CVE-2099-00001' },
        { q: 'Widget', publisher: 'other' },
        { product: 'HMI', cvssMin: 9, sector: 'Energy' },
        { inKev: true, cvssMax: 8 },
        { inKev: false, severity: 'CRITICAL' },
        { cvssMin: 0, publisher: 'other' },
        { vendor: 'acme', publisher: 'other', publishedTo: '2015-01-01' },
        { series: 'ICSMA', revisedFrom: '2026-01-01', revisedTo: '2026-12-31' },
        { cve: 'CVE-2099-00001', vendor: 'acme', publisher: 'other' },
      ];
      it.each(combinations)('%j: each count equals the search it stands for', async (filters) => {
        expect(await total(filters)).toBe(0);
        const counts = await getCsafMirror().filterCounts(
          { ...filters, sortBy: 'revised', order: 'desc', limit: 1, offset: 0 },
          KEV,
        );
        expect(counts.map((count) => count.filter).sort()).toEqual(Object.keys(filters).sort());
        for (const { filter, alone, restoredByDropping } of counts) {
          const value = filters[filter as keyof typeof filters];
          const others = Object.fromEntries(
            Object.entries(filters).filter(([key]) => key !== filter),
          );
          expect({ filter, alone }).toEqual({ filter, alone: await total({ [filter]: value }) });
          expect({ filter, restoredByDropping }).toEqual({
            filter,
            restoredByDropping: await total(others),
          });
        }
      });

      it('reads the counts from the index: body case 1 and 2 shapes on the fixture', async () => {
        const counts = (filters: Record<string, unknown>) =>
          getCsafMirror().filterCounts(
            { ...filters, sortBy: 'revised', order: 'desc', limit: 1, offset: 0 },
            KEV,
          );
        expect(await counts({ cwe: 'CWE-20', publishedTo: '2015-01-01' })).toEqual([
          { filter: 'cwe', alone: 1, restoredByDropping: 1 },
          { filter: 'publishedTo', alone: 1, restoredByDropping: 1 },
        ]);
        expect(await counts({ vendor: 'acme', cve: 'CVE-2099-00001' })).toEqual([
          { filter: 'vendor', alone: 1, restoredByDropping: 0 },
          { filter: 'cve', alone: 0, restoredByDropping: 1 },
        ]);
        /* A NULL score is a miss for cvssMin 0, as in the search. */
        expect(await counts({ cvssMin: 0 })).toEqual([
          { filter: 'cvssMin', alone: 2, restoredByDropping: 1 },
        ]);
      });

      it('is empty with no filter applied', async () => {
        expect(
          await getCsafMirror().filterCounts({
            sortBy: 'revised',
            order: 'desc',
            limit: 1,
            offset: 0,
          }),
        ).toEqual([]);
      });
    });

    describe('refresh', () => {
      it('an all-failed refresh preserves its checkpoint and successful markers and counts every unusable document', async () => {
        const mirror = getCsafMirror();
        const before = await mirror.state();
        const handle = await mirror.mirrorInstance.raw();
        handle.exec("DELETE FROM mirror_meta WHERE key = 'last_successful_checkpoint'");
        const manifest = [
          `"${FULL_PATH}","2026-10-01T00:00:00Z"`,
          `"${SPARSE_PATH}","2014-02-04T00:00:00.000000Z"`,
          `"${REPUBLISHED_PATH}","2025-04-10T00:00:00.000000Z"`,
        ].join('\n');
        const http = createFetchMock([
          {
            match: CSAF_CHANGES_URL,
            respond: new Response(manifest, { headers: { etag: '"failed"' } }),
          },
          {
            match: (request) => new URL(request.url).origin === new URL(CSAF_OT_BASE).origin,
            respond: Response.json({}),
          },
        ]);
        http.install();
        try {
          await expect(mirror.sync('refresh', AbortSignal.timeout(5000))).rejects.toThrow(
            /document/,
          );
          expect(await mirror.state()).toMatchObject({
            syncStatus: 'partial',
            ready: true,
            documentCount: 3,
            checkpoint: before.checkpoint,
            lastCompletedAt: before.lastCompletedAt,
            lastSuccessfulCheckpoint: before.checkpoint,
            failedDocumentCount: http.calls.length - 1,
          });
          expect(
            handle.prepare("SELECT value FROM mirror_meta WHERE key = 'changes_csv_etag'").all(),
          ).toEqual([]);
        } finally {
          http.restore();
        }
      });

      it('keeps earlier applied pages when a later document cannot be normalized', async () => {
        const mirror = getCsafMirror();
        const before = await mirror.state();
        const paths = Array.from(
          { length: 61 },
          (_, i) => `2026/icsa-26-260-${String(i).padStart(2, '0')}.json`,
        );
        const revised = '2026-10-01T00:00:00.000000Z';
        const http = createFetchMock([
          {
            match: CSAF_CHANGES_URL,
            respond: new Response(paths.map((path) => `"${path}","${revised}"`).join('\n'), {
              headers: { etag: '"pages"' },
            }),
          },
          {
            match: (request) => new URL(request.url).origin === new URL(CSAF_OT_BASE).origin,
            respond: (request) => {
              const path = new URL(request.url).pathname.split('/').at(-1) ?? '';
              const id = path.replace('.json', '').toUpperCase();
              return Response.json(
                path.endsWith('-60.json')
                  ? {}
                  : {
                      ...FULL_ADVISORY,
                      document: {
                        ...FULL_ADVISORY.document,
                        tracking: {
                          ...FULL_ADVISORY.document.tracking,
                          id,
                          current_release_date: revised,
                        },
                      },
                    },
              );
            },
          },
        ]);
        http.install();
        try {
          await expect(mirror.sync('refresh', AbortSignal.timeout(5000))).rejects.toThrow(
            /1 document/,
          );
          expect(await mirror.state()).toMatchObject({
            syncStatus: 'partial',
            failedDocumentCount: 1,
            documentCount: 60,
            checkpoint: revised,
            lastSuccessfulCheckpoint: before.checkpoint,
            lastCompletedAt: before.lastCompletedAt,
          });
          expect(await mirror.getAdvisory('ICSA-26-260-00')).toBeDefined();
          expect(await mirror.getAdvisory('ICSA-26-260-59')).toBeDefined();
          expect(await mirror.getAdvisory('ICSA-26-260-60')).toBeUndefined();
        } finally {
          http.restore();
        }
      });

      it('keeps seeded rows ready after a failed manifest without advancing successful completion', async () => {
        const mirror = getCsafMirror();
        const before = await mirror.state();
        const http = createFetchMock([
          { match: CSAF_CHANGES_URL, respond: new Response('not a manifest') },
        ]);
        http.install();
        try {
          await expect(mirror.sync('refresh', AbortSignal.timeout(5000))).rejects.toThrow(
            /zero rows/,
          );
        } finally {
          http.restore();
        }
        expect(await mirror.state()).toMatchObject({
          ready: true,
          documentCount: 3,
          checkpoint: before.checkpoint,
          lastCompletedAt: before.lastCompletedAt,
          syncStatus: 'error',
        });
      });

      it.each(['unusable', 'invalid-json', 'upstream'] as const)(
        'retains partial rows and retries an unchanged manifest after a %s document failure',
        async (failure) => {
          const mirror = getCsafMirror();
          const before = await mirror.state();
          const coverage = await mirror.coverageCounts();
          const observer = new CsafMirrorService({
            mirrorPath: join(dir, 'csaf.sqlite3'),
            timeoutMs: 5000,
          });
          expect(await observer.coverageCounts()).toEqual(coverage);
          const revised = '2026-09-25T00:00:00.000000Z';
          const updated = {
            ...FULL_ADVISORY,
            document: {
              ...FULL_ADVISORY.document,
              tracking: { ...FULL_ADVISORY.document.tracking, current_release_date: revised },
            },
          };
          const manifest = [
            `"${FULL_PATH}","${revised}"`,
            `"${SPARSE_PATH}","2026-09-24T00:00:00.000000Z"`,
          ].join('\n');
          let recovered = false;
          const http = createFetchMock([
            {
              match: CSAF_CHANGES_URL,
              respond: (request) =>
                request.headers.get('if-none-match') === '"partial"'
                  ? new Response(null, { status: 304 })
                  : new Response(manifest, { headers: { etag: '"partial"' } }),
            },
            { match: `${CSAF_OT_BASE}/${FULL_PATH}`, respond: () => Response.json(updated) },
            {
              match: `${CSAF_OT_BASE}/${SPARSE_PATH}`,
              respond: () =>
                recovered
                  ? Response.json({
                      ...SPARSE_ADVISORY,
                      document: {
                        ...SPARSE_ADVISORY.document,
                        tracking: {
                          ...SPARSE_ADVISORY.document.tracking,
                          current_release_date: '2026-09-24T00:00:00.000000Z',
                        },
                      },
                    })
                  : failure === 'upstream'
                    ? new Response('unavailable', { status: 503 })
                    : failure === 'invalid-json'
                      ? new Response('{')
                      : Response.json({}),
            },
          ]);
          http.install();
          try {
            await expect(mirror.sync('refresh', AbortSignal.timeout(30_000))).rejects.toThrow(
              /1.*document/,
            );
            expect(await mirror.state()).toMatchObject({
              ready: true,
              syncStatus: 'partial',
              failedDocumentCount: 1,
              documentCount: 2,
              checkpoint: revised,
              lastCompletedAt: before.lastCompletedAt,
              lastSuccessfulCheckpoint: before.checkpoint,
            });
            expect(await mirror.coverageCounts()).toEqual({ ...coverage, total: 2, noCvss: 0 });
            expect(await observer.coverageCounts()).toEqual({ ...coverage, total: 2, noCvss: 0 });
            expect((await mirror.getAdvisory('ICSA-26-260-07'))?.advisory.revised).toBe(revised);
            expect((await mirror.getAdvisory('ICSA-14-035-01'))?.advisory.revised).toBe(
              SPARSE_ADVISORY.document.tracking.current_release_date,
            );
            const recoveredStart = http.calls.length;
            recovered = true;
            await mirror.sync('refresh', AbortSignal.timeout(30_000));
            expect(http.calls.slice(recoveredStart).map((call) => call.request.url)).toEqual([
              CSAF_CHANGES_URL,
              `${CSAF_OT_BASE}/${SPARSE_PATH}`,
            ]);
            expect(await mirror.state()).toMatchObject({
              ready: true,
              syncStatus: 'complete',
              failedDocumentCount: 0,
              documentCount: 2,
              lastSuccessfulCheckpoint: revised,
            });
            await mirror.sync('refresh', AbortSignal.timeout(30_000));
            expect(http.calls.at(-1)?.request.headers.get('if-none-match')).toBe('"partial"');
          } finally {
            http.restore();
            await observer.close();
          }
        },
        30000,
      );

      it('coverageCounts reports the corpus a completed sync left behind, without a restart', async () => {
        expect(await getCsafMirror().coverageCounts()).toEqual({
          total: 3,
          noSector: 1,
          v2Only: 1,
          noCvss: 1,
        });
        /* The manifest drops REPUBLISHED_ADVISORY, the one advisory with no CVSS. */
        const manifest = [
          `"${FULL_PATH}","2026-09-18T06:00:00.000000Z"`,
          `"${SPARSE_PATH}","2014-02-04T00:00:00.000000Z"`,
        ].join('\n');
        const http = createFetchMock([
          {
            match: CSAF_CHANGES_URL,
            respond: new Response(manifest, { status: 200, headers: { etag: '"v4"' } }),
          },
        ]);
        http.install();
        try {
          await getCsafMirror().sync('refresh', AbortSignal.timeout(30_000));
        } finally {
          http.restore();
        }
        expect(await getCsafMirror().coverageCounts()).toEqual({
          total: 2,
          noSector: 1,
          v2Only: 1,
          noCvss: 0,
        });
      }, 30000);

      it('fetches only the changed document, leaves the unchanged one alone, and tombstones the dropped one', async () => {
        const updatedFull = {
          ...FULL_ADVISORY,
          document: {
            ...FULL_ADVISORY.document,
            tracking: {
              ...FULL_ADVISORY.document.tracking,
              current_release_date: '2026-09-19T00:00:00.000000Z',
              version: '1.2',
            },
          },
          vulnerabilities: [
            {
              ...FULL_ADVISORY.vulnerabilities[0],
              cwe: { id: 'CWE-20', name: 'RevisedCweMarker' },
            },
          ],
        };
        const mirror = getCsafMirror();
        const findText = async (q: string) =>
          (
            await mirror.search(
              { q, sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
              createMockContext(),
            )
          ).items.map(({ advisoryId }) => advisoryId);
        expect(await findText('Improper Input Validation')).toEqual(['ICSA-26-260-07']);
        expect(await findText('RevisedCweMarker')).toEqual([]);

        const manifest = [
          `"${FULL_PATH}","2026-09-19T00:00:00.000000Z"`,
          `"${SPARSE_PATH}","2014-02-04T00:00:00.000000Z"`,
          /* REPUBLISHED_PATH intentionally omitted — manifest no longer lists it. */
        ].join('\n');

        const http = createFetchMock([
          {
            match: CSAF_CHANGES_URL,
            respond: new Response(manifest, {
              status: 200,
              headers: { etag: '"v2"', 'content-type': 'text/csv' },
            }),
          },
          {
            match: `${CSAF_OT_BASE}/${FULL_PATH}`,
            respond: Response.json(updatedFull, {
              headers: { 'content-type': 'application/json' },
            }),
          },
        ]);
        http.install();
        try {
          await getCsafMirror().mirrorInstance.runSync({
            mode: 'refresh',
            signal: AbortSignal.timeout(30_000),
          });
        } finally {
          http.restore();
        }

        const updated = await getCsafMirror().getAdvisory('ICSA-26-260-07');
        expect(updated?.advisory.revision).toBe('1.2');
        expect(await findText('Improper Input Validation')).toEqual([]);
        expect(await findText('RevisedCweMarker')).toEqual(['ICSA-26-260-07']);

        const dropped = await getCsafMirror().getAdvisory('ICSA-25-100-02');
        expect(dropped).toBeUndefined();

        const state = await getCsafMirror().state();
        expect(state.documentCount).toBe(2);

        const ctx = createMockContext();
        const manufacturing = await getCsafMirror().search(
          {
            sector: 'Critical Manufacturing',
            sortBy: 'revised',
            order: 'desc',
            limit: 20,
            offset: 0,
          },
          ctx,
        );
        expect(manufacturing.items).toEqual([]);
      }, 30000);

      it('a 304 on the manifest leaves the index untouched', async () => {
        const http = createFetchMock([
          { match: CSAF_CHANGES_URL, respond: new Response(null, { status: 304 }) },
        ]);
        http.install();
        try {
          await getCsafMirror().mirrorInstance.runSync({
            mode: 'refresh',
            signal: AbortSignal.timeout(30_000),
          });
        } finally {
          http.restore();
        }
        const state = await getCsafMirror().state();
        expect(state.documentCount).toBe(3);
      });

      it('refuses to tombstone the whole index when the manifest parses to zero rows', async () => {
        const http = createFetchMock([
          {
            match: CSAF_CHANGES_URL,
            respond: new Response('', { status: 200, headers: { etag: '"empty"' } }),
          },
        ]);
        http.install();
        try {
          await expect(
            getCsafMirror().mirrorInstance.runSync({
              mode: 'refresh',
              signal: AbortSignal.timeout(30_000),
            }),
          ).rejects.toThrow(/refusing to tombstone/);
        } finally {
          http.restore();
        }
        const state = await getCsafMirror().state();
        expect(state.documentCount).toBe(3);
      });
    });
  });

  describe('advisory_cwes junction and the cwe filter', () => {
    /* REPUBLISHED_ADVISORY carries no CWE; this variant carries two, one repeated. */
    const republishedWithCwes = {
      ...REPUBLISHED_ADVISORY,
      vulnerabilities: [
        {
          ...REPUBLISHED_ADVISORY.vulnerabilities[0],
          cwe: { id: 'CWE-787', name: 'Out-of-bounds Write' },
        },
        {
          ...REPUBLISHED_ADVISORY.vulnerabilities[0],
          cve: 'CVE-2025-5556',
          cwe: { id: 'CWE-20', name: 'Improper Input Validation' },
        },
        {
          ...REPUBLISHED_ADVISORY.vulnerabilities[0],
          cve: 'CVE-2025-5557',
          cwe: { id: 'CWE-787', name: 'Out-of-bounds Write' },
        },
      ],
    };

    const cweRows = async (): Promise<Array<{ advisoryId: string; cweId: string }>> => {
      const handle = await getCsafMirror().mirrorInstance.raw();
      return handle
        .prepare<{ advisoryId: string; cweId: string }>(
          'SELECT advisoryId, cweId FROM advisory_cwes ORDER BY advisoryId, cweId',
        )
        .all();
    };

    const searchCwe = (cwe: string, extra: Record<string, unknown> = {}) =>
      getCsafMirror().search(
        { cwe, ...extra, sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        createMockContext(),
      );

    beforeEach(async () => {
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: () =>
            buildTarGzResponse([
              {
                name: `CSAF-develop/csaf_files/OT/white/${FULL_PATH}`,
                data: JSON.stringify(FULL_ADVISORY),
              },
              {
                name: `CSAF-develop/csaf_files/OT/white/${SPARSE_PATH}`,
                data: JSON.stringify(SPARSE_ADVISORY),
              },
              {
                name: `CSAF-develop/csaf_files/OT/white/${REPUBLISHED_PATH}`,
                data: JSON.stringify(republishedWithCwes),
              },
            ]),
        },
      ]);
      http.install();
      try {
        await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
      } finally {
        http.restore();
      }
    }, 30000);

    it('writes one distinct row per advisory and CWE at ingest', async () => {
      expect(await cweRows()).toEqual([
        { advisoryId: 'ICSA-25-100-02', cweId: 'CWE-20' },
        { advisoryId: 'ICSA-25-100-02', cweId: 'CWE-787' },
        { advisoryId: 'ICSA-26-260-07', cweId: 'CWE-20' },
      ]);
    });

    it('matches exact CWE membership in canonical form and AND-combines with other filters', async () => {
      /* Case and whitespace are normalized by the tool's input schema, upstream of here. */
      expect((await searchCwe('CWE-20')).items.map((item) => item.advisoryId)).toEqual([
        'ICSA-26-260-07',
        'ICSA-25-100-02',
      ]);
      expect((await searchCwe('CWE-787')).items.map((item) => item.advisoryId)).toEqual([
        'ICSA-25-100-02',
      ]);
      const anded = await searchCwe('CWE-20', { publisher: 'coordinator' });
      expect(anded.items.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);
      expect((await searchCwe('CWE-787', { publisher: 'coordinator' })).total).toBe(0);
    });

    it('returns an empty page for a CWE no advisory carries, and for an offset past the end', async () => {
      expect(await searchCwe('CWE-99999')).toMatchObject({
        total: 0,
        items: [],
        filterCounts: [{ filter: 'cwe', alone: 0, restoredByDropping: 3 }],
      });
      const past = await getCsafMirror().search(
        { cwe: 'CWE-20', sortBy: 'revised', order: 'desc', limit: 20, offset: 5 },
        createMockContext(),
      );
      expect(past).toMatchObject({ total: 2, items: [] });
      expect(past).not.toHaveProperty('filterCounts');
    });

    it('a refresh replaces a changed advisory’s CWE rows and a tombstone removes them', async () => {
      const retagged = {
        ...FULL_ADVISORY,
        document: {
          ...FULL_ADVISORY.document,
          tracking: {
            ...FULL_ADVISORY.document.tracking,
            current_release_date: '2026-09-19T00:00:00.000000Z',
          },
        },
        vulnerabilities: [
          {
            ...FULL_ADVISORY.vulnerabilities[0],
            cwe: { id: 'CWE-125', name: 'Out-of-bounds Read' },
          },
        ],
      };
      const manifest = [
        `"${FULL_PATH}","2026-09-19T00:00:00.000000Z"`,
        `"${SPARSE_PATH}","2014-02-04T00:00:00.000000Z"`,
      ].join('\n');
      const http = createFetchMock([
        {
          match: CSAF_CHANGES_URL,
          respond: new Response(manifest, { status: 200, headers: { etag: '"v3"' } }),
        },
        {
          match: `${CSAF_OT_BASE}/${FULL_PATH}`,
          respond: Response.json(retagged, { headers: { 'content-type': 'application/json' } }),
        },
      ]);
      http.install();
      try {
        await getCsafMirror().mirrorInstance.runSync({
          mode: 'refresh',
          signal: AbortSignal.timeout(30_000),
        });
      } finally {
        http.restore();
      }
      expect(await cweRows()).toEqual([{ advisoryId: 'ICSA-26-260-07', cweId: 'CWE-125' }]);
      expect((await searchCwe('CWE-20')).total).toBe(0);
    }, 30000);

    it('projects numerically sorted cwes and cweCount in one batch query, caps at 20, pins matched cwe past 20, and omits on stale index', async () => {
      const handle = await getCsafMirror().mirrorInstance.raw();
      // Add synthetic CWEs to exercise numeric sort, leading-zero tie-break, non-numeric suffix, and >20 cap.
      const insertCwe = handle.prepare(
        'INSERT OR IGNORE INTO advisory_cwes (advisoryId, cweId) VALUES (?, ?)',
      );
      for (const cwe of ['CWE-187', 'CWE-125', 'CWE-020', 'CWE-BETA', 'CWE-ALPHA']) {
        insertCwe.run('ICSA-25-100-02', cwe);
      }
      // Give ICSA-26-260-07 25 distinct numeric CWEs (CWE-10..CWE-250).
      handle.exec("DELETE FROM advisory_cwes WHERE advisoryId = 'ICSA-26-260-07'");
      for (let i = 25; i >= 1; i -= 1) {
        insertCwe.run('ICSA-26-260-07', `CWE-${i * 10}`);
      }

      // Spy on handle.prepare to prove ONE batch json_each query against advisory_cwes per page.
      const prepareSpy = vi.spyOn(handle, 'prepare');
      const all = await getCsafMirror().search(
        { sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        createMockContext(),
      );
      const cweQueries = prepareSpy.mock.calls.filter(([sql]) => sql.includes('advisory_cwes'));
      expect(cweQueries).toHaveLength(1);
      expect(cweQueries[0]?.[0]).toContain('json_each');
      prepareSpy.mockRestore();

      const byId = new Map(all.items.map((item) => [item.advisoryId, item]));
      // SPARSE_ADVISORY has 0 CWEs on a current index → [] and 0.
      expect(byId.get('ICSA-14-035-01')).toMatchObject({ cwes: [], cweCount: 0 });
      // Numeric ascending, leading-zero tie-break via localeCompare, non-numeric last via localeCompare.
      const expectedMixed = ['CWE-020', 'CWE-20'].sort((a, b) => a.localeCompare(b));
      expect(byId.get('ICSA-25-100-02')).toMatchObject({
        cwes: [...expectedMixed, 'CWE-125', 'CWE-187', 'CWE-787', 'CWE-ALPHA', 'CWE-BETA'],
        cweCount: 7,
      });
      // >20 CWEs capped to first 20 with full count.
      const first20 = Array.from({ length: 20 }, (_, i) => `CWE-${(i + 1) * 10}`);
      expect(byId.get('ICSA-26-260-07')).toMatchObject({ cwes: first20, cweCount: 25 });

      // cwe filter at index < 20 (CWE-50) and index 19 (CWE-200) keeps first 20.
      for (const target of ['CWE-50', 'CWE-200']) {
        const hit = await searchCwe(target);
        expect(hit.items[0]).toMatchObject({ cwes: first20, cweCount: 25 });
      }
      // cwe filter at index 20 (CWE-210) and index 24 (CWE-250) pins into slot 20 in ascending order.
      for (const target of ['CWE-210', 'CWE-250']) {
        const hit = await searchCwe(target);
        expect(hit.items[0]).toMatchObject({
          cwes: [...first20.slice(0, 19), target],
          cweCount: 25,
        });
      }

      // Version 1 and 3 (>= CWE_INGEST_CONTENT_VERSION) still include cwes and cweCount.
      for (const ver of ['1', '3']) {
        handle
          .prepare("UPDATE mirror_meta SET value = ? WHERE key = 'ingest_content_version'")
          .run(ver);
        const page = await getCsafMirror().search(
          { sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
          createMockContext(),
        );
        expect(page.ingestContentVersion).toBe(Number(ver));
        expect(page.items.find((i) => i.advisoryId === 'ICSA-26-260-07')).toMatchObject({
          cweCount: 25,
          cwes: first20,
        });
      }

      // Below CWE_INGEST_CONTENT_VERSION (0 or null) omits cwes and cweCount without querying advisory_cwes.
      for (const sql of [
        "UPDATE mirror_meta SET value = '0' WHERE key = 'ingest_content_version'",
        "DELETE FROM mirror_meta WHERE key = 'ingest_content_version'",
      ]) {
        handle.exec(sql);
        const staleSpy = vi.spyOn(handle, 'prepare');
        const page = await getCsafMirror().search(
          { sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
          createMockContext(),
        );
        expect(staleSpy.mock.calls.filter(([s]) => s.includes('advisory_cwes'))).toHaveLength(0);
        staleSpy.mockRestore();
        expect(page.ingestContentVersion).toBe(sql.includes("'0'") ? 0 : null);
        for (const item of page.items) {
          expect(item).not.toHaveProperty('cwes');
          expect(item).not.toHaveProperty('cweCount');
        }
      }
    });
  });

  describe('text filters match what the caller typed', () => {
    /** FULL_ADVISORY under a different ID, path, and vendor label. */
    const withVendor = (advisoryId: string, vendor: string) => ({
      ...FULL_ADVISORY,
      document: {
        ...FULL_ADVISORY.document,
        tracking: { ...FULL_ADVISORY.document.tracking, id: advisoryId },
      },
      product_tree: {
        branches: [{ ...FULL_ADVISORY.product_tree.branches[0], name: vendor }],
      },
    });

    const ids = async (filters: Record<string, unknown>) =>
      (
        await getCsafMirror().search(
          { ...filters, sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
          createMockContext(),
        )
      ).items
        .map((item) => item.advisoryId)
        .sort();

    beforeEach(async () => {
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: () =>
            buildTarGzResponse(
              [
                ['ICSA-25-345-10', 'OpenPLC_V3'],
                ['ICSA-25-345-11', 'OpenPLCxV3'],
                ['ICSA-25-345-12', 'Siemens'],
                ['ICSA-25-345-13', 'Sensus 100% Metering'],
              ].map(([id, vendor]) => ({
                name: `CSAF-develop/csaf_files/OT/white/2025/${(id as string).toLowerCase()}.json`,
                data: JSON.stringify(withVendor(id as string, vendor as string)),
              })),
            ),
        },
      ]);
      http.install();
      try {
        await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
      } finally {
        http.restore();
      }
    }, 30000);

    it('an underscore in vendor matches only a literal underscore', async () => {
      expect(await ids({ vendor: 'OpenPLC_V3' })).toEqual(['ICSA-25-345-10']);
      expect(await ids({ vendor: 'Siem_ns' })).toEqual([]);
      expect(await ids({ vendor: 'openplc' })).toEqual(['ICSA-25-345-10', 'ICSA-25-345-11']);
    });

    it('a percent sign in vendor matches only a literal percent sign', async () => {
      expect(await ids({ vendor: 'S%s' })).toEqual([]);
      expect(await ids({ vendor: '100% m' })).toEqual(['ICSA-25-345-13']);
    });

    it('a backslash in vendor or product is a literal character, not an escape', async () => {
      expect(await ids({ vendor: 'OpenPLC\\_V3' })).toEqual([]);
      expect(await ids({ product: 'Controller\\%' })).toEqual([]);
    });

    it('an underscore or percent sign in product matches literally', async () => {
      expect(await ids({ product: 'Widget_Controller' })).toEqual([]);
      expect(await ids({ product: 'W%X200' })).toEqual([]);
      expect(await ids({ product: 'widget controller' })).toHaveLength(4);
    });

    it('a q with no searchable token throws empty_search_text instead of returning everything', async () => {
      for (const q of ['   ', '""', '-- !!']) {
        await expect(ids({ q })).rejects.toMatchObject({
          data: { reason: 'empty_search_text' },
        });
      }
    });

    it('an unsearchable token inside q is dropped rather than zeroing the match', async () => {
      expect(await ids({ q: 'OpenPLC_V3 --' })).toEqual(['ICSA-25-345-10']);
    });

    it('completeAdvisoryIds treats an underscore in the prefix literally', async () => {
      expect(await getCsafMirror().completeAdvisoryIds('ICSA_25', 10)).toEqual([]);
      expect(await getCsafMirror().completeAdvisoryIds('icsa-25-345-1', 10)).toHaveLength(4);
    });
  });

  describe('vendor and product fold case alike on both sides', () => {
    /** FULL_ADVISORY under a different ID, vendor label, and product name. */
    const withLabels = (advisoryId: string, vendor: string, product: string) => {
      const [vendorBranch] = FULL_ADVISORY.product_tree.branches;
      const [productBranch] = vendorBranch?.branches ?? [];
      return {
        ...FULL_ADVISORY,
        document: {
          ...FULL_ADVISORY.document,
          tracking: { ...FULL_ADVISORY.document.tracking, id: advisoryId },
        },
        product_tree: {
          branches: [
            {
              ...vendorBranch,
              name: vendor,
              branches: [
                {
                  category: 'product_family',
                  name: 'NÉXUS Series',
                  branches: [{ ...productBranch, name: product }],
                },
              ],
            },
            ...SPARSE_ADVISORY.product_tree.branches,
          ],
        },
      };
    };

    const ids = async (filters: Record<string, unknown>) =>
      (
        await getCsafMirror().search(
          { ...filters, sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
          createMockContext(),
        )
      ).items
        .map((item) => item.advisoryId)
        .sort();

    beforeEach(async () => {
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: () =>
            buildTarGzResponse(
              [
                /* Labels as upstream serves them: a non-ASCII capital in the stored text. */
                ['ICSA-17-045-02', 'GeutebrÃ¼ck', 'G-Cam EFD-2250'],
                ['ICSA-17-045-03', 'Weidmüller', 'ÜberPanel 5'],
                ['ICSA-17-045-04', 'Acme_Corp', 'Widget 100%'],
                ['ICSA-17-045-05', 'Dräger', 'Black Box’s 控制器‑60 R2 | Straße'],
              ].map(([id, vendor, product]) => ({
                name: `CSAF-develop/csaf_files/OT/white/2017/${(id as string).toLowerCase()}.json`,
                data: JSON.stringify(withLabels(id as string, vendor as string, product as string)),
              })),
            ),
        },
      ]);
      http.install();
      try {
        await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
      } finally {
        http.restore();
      }
    }, 30000);

    it('retains the exact non-Latin model text and vendor in the same advisory', async () => {
      expect(await ids({ vendor: 'DRÄGER', product: '控制器‑60 R2' })).toEqual(['ICSA-17-045-05']);
    });

    it('keeps embedded delimiters inside a suggested label and matches capital sharp S', async () => {
      expect(await ids({ product: 'STRAẞE', vendor: 'Dra\u0308ger' })).toEqual(['ICSA-17-045-05']);
      const page = await getCsafMirror().search(
        { product: 'Straße absent', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        createMockContext(),
      );
      expect(page.filterCounts?.[0]?.suggestions).toMatchObject([
        { label: 'Black Box’s 控制器‑60 R2 | Straße', count: 1 },
      ]);
    });

    it('matches a pipe inside one label but never joins adjacent labels into a hit', async () => {
      expect(await ids({ product: 'R2 | Straße' })).toEqual(['ICSA-17-045-05']);
      expect(await ids({ vendor: 'Legacy', product: 'HMI-9000' })).toHaveLength(4);
      expect(await ids({ product: '9000 | Nexus' })).toEqual([]);
      expect(await ids({ vendor: 'Drager | Legacy' })).toEqual([]);
    });

    it('matches folded labels without turning punctuation into wildcards', async () => {
      expect(await ids({ vendor: 'Drager', product: "Black Box's 控制器-60 R2" })).toEqual([
        'ICSA-17-045-05',
      ]);
      expect(await ids({ product: '控制器*60' })).toEqual([]);
      for (const field of ['vendor', 'product']) {
        await expect(ids({ [field]: '\u0301\u0302' })).rejects.toMatchObject({
          data: { reason: 'empty_search_text', field },
        });
      }
    });

    it('indexes family text in raw FTS and folded product search', async () => {
      const all = ['ICSA-17-045-02', 'ICSA-17-045-03', 'ICSA-17-045-04', 'ICSA-17-045-05'];
      expect(await ids({ product: 'Nexus Series' })).toEqual(all);
      expect(await ids({ q: 'Nexus' })).toEqual(all);
    });

    it('ranks original labels, counting a family once per advisory and respecting other filters', async () => {
      const suggest = async (vendor?: string) =>
        (
          await getCsafMirror().search(
            {
              vendor,
              product: 'Nexus Missing',
              sortBy: 'revised',
              order: 'desc',
              limit: 1,
              offset: 0,
            },
            createMockContext(),
          )
        ).filterCounts?.find((c) => c.filter === 'product');
      expect(await suggest()).toMatchObject({ suggestions: [{ label: 'NÉXUS Series', count: 4 }] });
      expect(await suggest('Drager')).toMatchObject({
        suggestions: [{ label: 'NÉXUS Series', count: 1 }],
        restoredByDropping: 1,
      });
      expect(await suggest('absent')).toMatchObject({
        suggestions: [{ label: 'NÉXUS Series', count: 4 }],
        restoredByDropping: 0,
      });
    });

    it.each(['GeutebrÃ¼ck', 'geutebrÃ¼ck', 'GEUTEBRÃ¼CK', 'geutebrã¼ck', 'Geutebr'])(
      'vendor %j matches the label with a stored non-ASCII capital',
      async (vendor) => {
        expect(await ids({ vendor })).toEqual(['ICSA-17-045-02']);
      },
    );

    it.each(['ÜberPanel', 'überpanel', 'ÜBERPANEL', 'berPanel 5'])(
      'product %j matches the name with a stored non-ASCII capital',
      async (product) => {
        expect(await ids({ product })).toEqual(['ICSA-17-045-03']);
      },
    );

    it.each(['Weidmüller', 'WEIDMÜLLER', 'weidmüller'])(
      'vendor %j still matches a stored non-ASCII lowercase letter',
      async (vendor) => {
        expect(await ids({ vendor })).toEqual(['ICSA-17-045-03']);
      },
    );

    it.each([
      ['vendor', 'a'],
      ['vendor', 'Ã'],
      ['product', 'a'],
    ])(
      '%s past the search-text ceiling fails as search_text_too_long (%s)',
      async (field, letter) => {
        for (const length of [MAX_SEARCH_TEXT_LENGTH + 1, 50_001]) {
          await expect(ids({ [field]: letter.repeat(length) })).rejects.toMatchObject({
            data: { reason: 'search_text_too_long', field },
          });
        }
        expect(await ids({ [field]: letter.repeat(MAX_SEARCH_TEXT_LENGTH) })).toEqual([]);
      },
    );

    it('scales linearly when folding vendor text and generating the legacy cursor key', async () => {
      const handle = await getCsafMirror().mirrorInstance.raw();
      const statement = handle.prepare<{ n: number }>(
        'SELECT COUNT(*) AS n FROM ics_advisories WHERE instr(vendorsFolded, ?) > 0',
      );
      const times = bestMsBySize(
        (needle) => {
          toSubstringGlob(needle);
          statement.get(labelNeedle(needle, 'vendor'));
        },
        (length) => 'Ã'.repeat(length),
      );
      expect(times[80_000] / times[5_000]).toBeLessThan(64);
      expect(times[80_000]).toBeLessThan(200);
    }, 0);

    it('%, _, and \\ stay literal and the GLOB syntax characters are literal too', async () => {
      expect(await ids({ vendor: 'acme_corp' })).toEqual(['ICSA-17-045-04']);
      expect(await ids({ vendor: 'Acme%Corp' })).toEqual([]);
      expect(await ids({ vendor: 'Acme?Corp' })).toEqual([]);
      expect(await ids({ vendor: 'Acme*' })).toEqual([]);
      expect(await ids({ vendor: '[A]cme' })).toEqual([]);
      expect(await ids({ product: 'widget 100%' })).toEqual(['ICSA-17-045-04']);
      expect(await ids({ product: 'Widget 1_0' })).toEqual([]);
      expect(await ids({ product: 'Widget\\ 100' })).toEqual([]);
    });
  });

  describe('KEV membership: the inKev filter and per-result kevCves', () => {
    const BIG_PATH = '2026/icsa-26-001-01.json';
    /* The oversized fixture covers CVE-2026-10000 … CVE-2026-10039; 10035 sorts
     * 36th, past the twenty-CVE preview. CVE-2099-00001 is in no advisory. */
    const KEV = new Set(['CVE-2026-10035', 'CVE-2026-12345', 'CVE-2099-00001']);

    /** `kev: null` searches with no KEV set at all. */
    const page = (
      filters: Record<string, unknown>,
      kev: ReadonlySet<string> | null = KEV,
      window: { limit?: number; offset?: number } = {},
    ) =>
      getCsafMirror().search(
        {
          ...filters,
          sortBy: 'revised',
          order: 'desc',
          limit: window.limit ?? 20,
          offset: window.offset ?? 0,
        },
        createMockContext(),
        kev ?? undefined,
      );

    beforeEach(async () => {
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: () =>
            buildTarGzResponse([
              {
                name: `CSAF-develop/csaf_files/OT/white/${FULL_PATH}`,
                data: JSON.stringify(FULL_ADVISORY),
              },
              {
                name: `CSAF-develop/csaf_files/OT/white/${SPARSE_PATH}`,
                data: JSON.stringify(SPARSE_ADVISORY),
              },
              {
                name: `CSAF-develop/csaf_files/OT/white/${REPUBLISHED_PATH}`,
                data: JSON.stringify(REPUBLISHED_ADVISORY),
              },
              {
                name: `CSAF-develop/csaf_files/OT/white/${BIG_PATH}`,
                data: JSON.stringify(buildOversizedAdvisory('ICSA-26-001-01')),
              },
            ]),
        },
      ]);
      http.install();
      try {
        await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
      } finally {
        http.restore();
      }
    }, 30000);

    it('inKev: true keeps advisories covering any KEV CVE, false keeps the rest', async () => {
      const inKev = await page({ inKev: true });
      expect(inKev.total).toBe(2);
      expect(inKev.items.map((item) => item.advisoryId)).toEqual([
        'ICSA-26-260-07',
        'ICSA-26-001-01',
      ]);
      const notInKev = await page({ inKev: false });
      expect(notInKev.total).toBe(2);
      expect(notInKev.items.map((item) => item.advisoryId)).toEqual([
        'ICSA-25-100-02',
        'ICSA-14-035-01',
      ]);
    });

    it('inKev is evaluated before paging: the total holds on every page and the pages partition it', async () => {
      const seen: string[] = [];
      for (const offset of [0, 1]) {
        const one = await page({ inKev: true }, KEV, { limit: 1, offset });
        expect(one.total).toBe(2);
        expect(one.items).toHaveLength(1);
        seen.push(one.items[0]?.advisoryId as string);
      }
      expect(seen).toEqual(['ICSA-26-260-07', 'ICSA-26-001-01']);
      expect(await page({ inKev: true }, KEV, { limit: 1, offset: 2 })).toEqual({
        total: 2,
        ingestContentVersion: INGEST_CONTENT_VERSION,
        items: [],
      });
    });

    it('inKev AND-combines with the other filters', async () => {
      expect((await page({ inKev: true, cve: 'CVE-2026-12345' })).total).toBe(1);
      expect((await page({ inKev: false, cve: 'CVE-2026-12345' })).total).toBe(0);
      expect((await page({ inKev: true, publisher: 'other' })).total).toBe(0);
      expect((await page({ inKev: true, vendor: 'BigVendor' })).total).toBe(1);
    });

    it('kevCves reads full membership: a KEV CVE past the twenty-CVE preview is still reported', async () => {
      const [big] = (await page({ cve: 'CVE-2026-10035' })).items;
      expect(big?.cveCount).toBe(40);
      expect(big?.cves).toHaveLength(20);
      expect(big?.cves).not.toContain('CVE-2026-10035');
      expect(big?.cves.at(-1)).toBe('CVE-2026-10019');
      expect(big?.kevCves).toEqual(['CVE-2026-10035']);
    });

    it('kevCves is [] for an advisory covering no KEV CVE, and absent when no KEV set is given', async () => {
      const withKev = await page({});
      const byId = new Map(withKev.items.map((item) => [item.advisoryId, item.kevCves]));
      expect(Object.fromEntries(byId)).toEqual({
        'ICSA-26-260-07': ['CVE-2026-12345'],
        'ICSA-26-001-01': ['CVE-2026-10035'],
        'ICSA-25-100-02': [],
        'ICSA-14-035-01': [],
      });
      const withoutKev = await page({}, null);
      expect(withoutKev.total).toBe(4);
      for (const item of withoutKev.items) expect(item).not.toHaveProperty('kevCves');
    });

    it('an empty KEV set matches nothing under inKev: true and everything under inKev: false', async () => {
      const none = new Set<string>();
      expect((await page({ inKev: true }, none)).total).toBe(0);
      expect((await page({ inKev: false }, none)).total).toBe(4);
    });

    it('inKev without a KEV set is a programmer error, not an empty page', async () => {
      await expect(page({ inKev: true }, null)).rejects.toThrow(/KEV CVE set/);
    });
  });

  describe('store migration', () => {
    it('adds advisory_cwes to an index built at store version 1', async () => {
      const path = join(dir, 'upgrade.sqlite3');
      resetCsafMirror();
      initCsafMirror({ mirrorPath: path, timeoutMs: 5000 });
      /* Reproduce a version-1 database: the same declarative shape and auxiliary
       * tables, minus advisory_cwes, stamped at version 1. */
      const legacy = await getCsafMirror().mirrorInstance.raw();
      legacy.exec('DROP TABLE IF EXISTS advisory_cwes; DELETE FROM schema_version;');
      legacy.prepare('INSERT INTO schema_version(version, applied_at) VALUES (1, ?)').run('x');
      await getCsafMirror().mirrorInstance.close();

      resetCsafMirror();
      initCsafMirror({ mirrorPath: path, timeoutMs: 5000 });
      const handle = await getCsafMirror().mirrorInstance.raw();
      const objects = handle
        .prepare<{ name: string }>(
          "SELECT name FROM sqlite_master WHERE name IN ('advisory_cwes', 'advisory_cwes_cwe_idx') ORDER BY name",
        )
        .all();
      expect(objects.map((object) => object.name)).toEqual([
        'advisory_cwes',
        'advisory_cwes_cwe_idx',
      ]);
      const version = handle
        .prepare<{ version: number }>('SELECT MAX(version) AS version FROM schema_version')
        .get();
      expect(version?.version).toBe(6);
    });
  });

  describe('ingest-content version', () => {
    const archiveRoute = (respond?: () => Promise<Response> | Response) => ({
      match: CSAF_ARCHIVE_URL,
      respond: respond ?? (() => seedArchiveResponse()),
    });

    /** Seed, then rewind the index to what an older build would have left behind. */
    async function seedAsOlderBuild(): Promise<void> {
      const http = createFetchMock([archiveRoute()]);
      http.install();
      try {
        await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
      } finally {
        http.restore();
      }
      const handle = await getCsafMirror().mirrorInstance.raw();
      handle.exec(
        "DELETE FROM mirror_meta WHERE key = 'ingest_content_version'; DELETE FROM advisory_cwes;",
      );
    }

    it('a completed init records the current content version', async () => {
      const http = createFetchMock([archiveRoute()]);
      http.install();
      try {
        await getCsafMirror().autoInit();
      } finally {
        http.restore();
      }
      expect(await getCsafMirror().contentState()).toEqual({
        current: INGEST_CONTENT_VERSION,
        stored: INGEST_CONTENT_VERSION,
        stale: false,
      });
    }, 30000);

    it('an index with no recorded version is stale, and autoInit re-ingests it in place without a readiness gap', async () => {
      await seedAsOlderBuild();
      expect(await getCsafMirror().contentState()).toEqual({
        current: INGEST_CONTENT_VERSION,
        stored: null,
        stale: true,
      });

      const during: Array<{ ready: boolean; total: number; stale: boolean; status: string }> = [];
      const http = createFetchMock([
        archiveRoute(async () => {
          /* The runner has already marked the run in progress by the time it fetches. */
          const mirror = getCsafMirror();
          const page = await mirror.search(
            { sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
            createMockContext(),
          );
          during.push({
            ready: await mirror.ready(),
            total: page.total,
            stale: (await mirror.contentState()).stale,
            status: (await mirror.state()).syncStatus,
          });
          return seedArchiveResponse();
        }),
      ]);
      http.install();
      try {
        await getCsafMirror().autoInit();
      } finally {
        http.restore();
      }

      expect(during).toEqual([{ ready: true, total: 3, stale: true, status: 'in_progress' }]);
      expect(await getCsafMirror().contentState()).toMatchObject({
        stored: INGEST_CONTENT_VERSION,
        stale: false,
      });
      const cwe = await getCsafMirror().search(
        { cwe: 'CWE-20', sortBy: 'revised', order: 'desc', limit: 20, offset: 0 },
        createMockContext(),
      );
      expect(cwe.items.map((item) => item.advisoryId)).toEqual(['ICSA-26-260-07']);
      expect((await getCsafMirror().state()).documentCount).toBe(3);
    }, 30000);

    it('a failed re-ingest keeps serving the existing rows and leaves the version stale for the next boot', async () => {
      await seedAsOlderBuild();
      const failing = createFetchMock([
        archiveRoute(() => new Response('unavailable', { status: 404 })),
      ]);
      failing.install();
      try {
        await expect(getCsafMirror().autoInit()).rejects.toThrow();
      } finally {
        failing.restore();
      }
      expect(await getCsafMirror().ready()).toBe(true);
      expect((await getCsafMirror().state()).documentCount).toBe(3);
      expect((await getCsafMirror().contentState()).stale).toBe(true);

      const retry = createFetchMock([archiveRoute()]);
      retry.install();
      try {
        await getCsafMirror().autoInit();
      } finally {
        retry.restore();
      }
      expect((await getCsafMirror().contentState()).stale).toBe(false);
    }, 60000);

    it('an archive that yields no OT documents, or is cut off mid-stream, leaves the version stale', async () => {
      await seedAsOlderBuild();
      const full = new Uint8Array(await seedArchiveResponse().arrayBuffer());
      const bodies: Array<() => Response> = [
        () =>
          buildTarGzResponse([
            { name: 'CSAF-develop/csaf_files/IT/white/2026/x.json', data: '{}' },
          ]),
        () => new Response(full.subarray(0, full.length - 64)),
      ];
      for (const body of bodies) {
        const http = createFetchMock([archiveRoute(body)]);
        http.install();
        try {
          await expect(getCsafMirror().autoInit()).rejects.toThrow();
        } finally {
          http.restore();
        }
        expect((await getCsafMirror().contentState()).stale).toBe(true);
        expect(await getCsafMirror().ready()).toBe(true);
      }
    }, 60000);

    it('an incremental refresh on a stale index does not record the version', async () => {
      await seedAsOlderBuild();
      const http = createFetchMock([
        { match: CSAF_CHANGES_URL, respond: new Response(null, { status: 304 }) },
      ]);
      http.install();
      try {
        await getCsafMirror().mirrorInstance.runSync({
          mode: 'refresh',
          signal: AbortSignal.timeout(30_000),
        });
      } finally {
        http.restore();
      }
      expect((await getCsafMirror().contentState()).stale).toBe(true);
    }, 30000);

    it('autoInit on a current index makes no upstream request', async () => {
      const seed = createFetchMock([archiveRoute()]);
      seed.install();
      try {
        await getCsafMirror().autoInit();
      } finally {
        seed.restore();
      }
      const idle = createFetchMock([archiveRoute()]);
      idle.install();
      try {
        await getCsafMirror().autoInit();
      } finally {
        idle.restore();
      }
      expect(idle.calls).toHaveLength(0);
    }, 30000);
  });

  it('a never-seeded mirror reports ready: false and getAdvisory serves nothing', async () => {
    const mirror = getCsafMirror();
    expect(await mirror.ready()).toBe(false);
    const state = await mirror.state();
    expect(state.ready).toBe(false);
    expect(state.documentCount).toBeNull();
  });
});
