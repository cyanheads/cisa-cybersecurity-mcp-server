/**
 * @fileoverview Tests for KEV revision and removal history — bundled corpus
 * invariants, raw snapshot parsing and backfill-safe diffing, compact baseline
 * round-trips, incremental GitHub polling, 25-commit capping, unparseable
 * snapshot skipping, rate-limit backoff, atomic caching, and silent fallback.
 * @module tests/services/kev-catalog/kev-history-service.test
 */

import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createFetchMock } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BUNDLED_KEV_HISTORY } from '@/reference/kev-history-data.js';
import {
  closeKevHistory,
  getKevHistory,
  initKevHistory,
  KEV_HISTORY_MAX_COMMITS_PER_PASS,
  KevHistoryService,
  kevHistoryCommitsUrl,
  kevHistoryRawUrl,
  resetKevHistory,
} from '@/services/kev-catalog/kev-history-service.js';
import {
  compactHistoryBaseline,
  diffKevHistorySnapshots,
  expandHistoryBaseline,
  parseRawKevHistorySnapshot,
} from '@/services/kev-catalog/parse.js';
import type { BundledKevHistoryData } from '@/services/kev-catalog/types.js';

const sha = (hexDigit: string) => hexDigit.repeat(40);

function makeSnapshotJson(
  catalogVersion: string,
  vulnerabilities: Array<Record<string, unknown>>,
): string {
  return JSON.stringify({
    catalogVersion,
    dateReleased: `${catalogVersion.replaceAll('.', '-')}T18:00:00Z`,
    count: vulnerabilities.length,
    vulnerabilities,
  });
}

function makeCommit(commitSha: string, date: string) {
  return {
    sha: commitSha,
    commit: { committer: { date }, author: { date } },
  };
}

function miniBundle(overrides: Partial<BundledKevHistoryData> = {}): BundledKevHistoryData {
  return {
    start: '2025-01-27',
    through: '2026-12-23',
    baselineSha: sha('1'),
    baselineCommitDate: '2026-12-23T19:50:11Z',
    lastCommitSha: sha('1'),
    lastCommitDate: '2026-12-23T19:50:11Z',
    removed: [{ cveId: 'CVE-2025-6264', removedOn: '2025-10-22', lastDueDate: '2025-11-04' }],
    revisions: {
      'CVE-2025-6264': [
        {
          catalogVersion: '2025.10.14',
          changedOn: '2025-10-14',
          field: 'knownRansomwareCampaignUse',
          from: 'Unknown',
          to: 'Known',
        },
        {
          catalogVersion: '2025.10.22',
          changedOn: '2025-10-22',
          field: 'catalogMembership',
          from: 'listed',
          to: 'removed',
        },
      ],
    },
    ...overrides,
  };
}

describe('parseRawKevHistorySnapshot & diffKevHistorySnapshots', () => {
  it('ignores column backfills (absent or empty -> present) and trailing-whitespace-only edits', () => {
    const snap1 = parseRawKevHistorySnapshot(
      makeSnapshotJson('2026.08.31', [
        {
          cveID: 'CVE-2025-0001',
          dueDate: '2026-09-10',
          requiredAction: 'Apply updates per vendor instructions.  ',
          knownRansomwareCampaignUse: 'Unknown',
        },
        {
          cveID: 'CVE-2025-0002',
          dueDate: '2026-09-10',
          requiredAction: 'Apply updates.',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: '   ',
        },
      ]),
    );
    const snap2 = parseRawKevHistorySnapshot(
      makeSnapshotJson('2026.09.01', [
        {
          cveID: 'CVE-2025-0001',
          dueDate: '2026-09-10',
          requiredAction: 'Apply updates per vendor instructions.',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'Yes',
        },
        {
          cveID: 'CVE-2025-0002',
          dueDate: '2026-09-10',
          requiredAction: 'Apply updates.',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'No',
        },
      ]),
    );
    expect(snap1).not.toBeNull();
    expect(snap2).not.toBeNull();

    const backfillDiff = diffKevHistorySnapshots(
      snap1!.entries,
      snap2!.entries,
      new Map(),
      '2026.09.01',
      '2026-09-01',
    );
    expect(backfillDiff).toEqual({ readded: [], removed: [], revisions: [] });

    /* A subsequent genuine post-backfill forensicTriage change emits a revision. */
    const snap3 = parseRawKevHistorySnapshot(
      makeSnapshotJson('2026.10.08', [
        {
          cveID: 'CVE-2025-0001',
          dueDate: '2026-09-10',
          requiredAction: 'Apply updates per vendor instructions.',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'No',
        },
        {
          cveID: 'CVE-2025-0002',
          dueDate: '2026-09-10',
          requiredAction: 'Apply updates.',
          knownRansomwareCampaignUse: 'Unknown',
          forensicTriage: 'Yes',
        },
      ]),
    );
    const postDiff = diffKevHistorySnapshots(
      snap2!.entries,
      snap3!.entries,
      new Map(),
      '2026.10.08',
      '2026-10-08',
    );
    expect(postDiff.revisions).toEqual([
      {
        cveId: 'CVE-2025-0001',
        revision: {
          catalogVersion: '2026.10.08',
          changedOn: '2026-10-08',
          field: 'forensicTriage',
          from: 'Yes',
          to: 'No',
        },
      },
      {
        cveId: 'CVE-2025-0002',
        revision: {
          catalogVersion: '2026.10.08',
          changedOn: '2026-10-08',
          field: 'forensicTriage',
          from: 'No',
          to: 'Yes',
        },
      },
    ]);
  });

  it.each([
    ['truncated JSON', '{"catalogVersion":"2025.02.25","vulnerabilities":[{"cveID":"CVE-2025-'],
    ['missing catalogVersion', JSON.stringify({ vulnerabilities: [] })],
    [
      'count mismatch',
      JSON.stringify({ catalogVersion: '2026.01.01', count: 2, vulnerabilities: [] }),
    ],
    [
      'duplicate normalized CVE',
      makeSnapshotJson('2026.01.01', [
        { cveID: 'CVE-2026-0001', dueDate: '2026-01-20' },
        { cveID: ' cve-2026-0001 ', dueDate: '2026-01-20' },
      ]),
    ],
    [
      'invalid CVE ID',
      makeSnapshotJson('2026.01.01', [{ cveID: 'bad-id', dueDate: '2026-01-20' }]),
    ],
    [
      'invalid dueDate',
      makeSnapshotJson('2026.01.01', [{ cveID: 'CVE-2026-0001', dueDate: 'soon' }]),
    ],
  ])('returns null for %s', (_label, raw) => {
    expect(parseRawKevHistorySnapshot(raw)).toBeNull();
  });

  it('round-trips a compact baseline with interned requiredAction losslessly', () => {
    const parsed = parseRawKevHistorySnapshot(
      makeSnapshotJson('2026.12.23', [
        {
          cveID: 'CVE-2026-0001',
          dueDate: '2026-12-30',
          requiredAction: 'Apply updates.',
          knownRansomwareCampaignUse: 'Known',
          forensicTriage: 'Yes',
        },
        {
          cveID: 'CVE-2026-0002',
          dueDate: '2026-12-31',
          requiredAction: 'Apply updates.',
          knownRansomwareCampaignUse: 'Unknown',
        },
      ]),
    );
    expect(parsed).not.toBeNull();
    const compact = compactHistoryBaseline(parsed!.entries);
    expect(compact.actions).toEqual(['Apply updates.']);
    const expanded = expandHistoryBaseline(compact);
    expect(expanded).toEqual(parsed!.entries);
    expect(expanded.get('CVE-2026-0002')?.forensicTriage).toBeUndefined();
  });
});

describe('bundled KEV history dataset', () => {
  beforeEach(() => {
    resetKevHistory();
  });

  afterEach(() => {
    resetKevHistory();
  });

  it('initializes lazily via getKevHistory() with exact verified cisagov/kev-data counts', () => {
    const history = getKevHistory();
    expect(history.meta()).toEqual({
      start: '2025-01-27',
      through: BUNDLED_KEV_HISTORY.through,
      stale: false,
    });

    const byField = new Map<string, number>();
    for (const list of Object.values(BUNDLED_KEV_HISTORY.revisions)) {
      for (const rev of list) {
        byField.set(rev.field, (byField.get(rev.field) ?? 0) + 1);
      }
    }
    expect(byField.get('knownRansomwareCampaignUse')).toBe(119);
    expect(byField.get('dueDate')).toBe(23);
    expect(byField.get('requiredAction')).toBe(10);
    expect(byField.get('forensicTriage')).toBe(5);
    expect(byField.get('catalogMembership')).toBe(7);

    /* Zero revisions on the 2026-09-01 forensicTriage backfill and whitespace-only edits. */
    const backfillRevs = Object.values(BUNDLED_KEV_HISTORY.revisions)
      .flat()
      .filter((r) => r.field === 'forensicTriage' && r.changedOn === '2026-09-01');
    expect(backfillRevs).toEqual([]);
    expect(
      history.revisionsFor('CVE-2014-6278').filter((r) => r.field === 'requiredAction'),
    ).toEqual([]);
    expect(
      history.revisionsFor('CVE-2022-38028').filter((r) => r.field === 'requiredAction'),
    ).toEqual([]);

    /* Specific acceptance-criteria CVEs. */
    expect(history.revisionsFor('CVE-2025-55182')).toEqual([
      expect.objectContaining({
        changedOn: '2025-12-09',
        field: 'dueDate',
        from: '2025-12-26',
        to: '2025-12-12',
      }),
      expect.objectContaining({
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      }),
    ]);
    expect(history.removedEntry('CVE-2025-6264')).toEqual({
      cveId: 'CVE-2025-6264',
      removedOn: '2025-10-22',
      lastDueDate: '2025-11-04',
    });
    expect(history.revisionsFor('CVE-2025-6264')).toEqual([
      expect.objectContaining({
        changedOn: '2025-10-14',
        field: 'knownRansomwareCampaignUse',
        from: 'Unknown',
        to: 'Known',
      }),
      expect.objectContaining({
        changedOn: '2025-10-22',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      }),
    ]);
    expect(history.removedEntry('CVE-2026-1281')).toBeUndefined();
    expect(history.revisionsFor('CVE-2026-1281')).toEqual([
      expect.objectContaining({
        changedOn: '2026-01-29',
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      }),
      expect.objectContaining({
        changedOn: '2026-01-29',
        field: 'catalogMembership',
        from: 'removed',
        to: 'listed',
      }),
    ]);
    expect(history.removedCveIds()).toEqual([
      'CVE-2025-4664',
      'CVE-2025-6264',
      'CVE-2026-69836',
      'CVE-2026-80325',
      'CVE-2026-80326',
    ]);
  });
});

describe('KevHistoryService runtime refresh & cache', () => {
  let dir: string;
  let cachePath: string;

  beforeEach(() => {
    resetKevHistory();
    dir = mkdtempSync(join(tmpdir(), 'kev-history-test-'));
    cachePath = join(dir, 'kev-history-cache.json');
  });

  afterEach(async () => {
    await closeKevHistory();
    resetKevHistory();
    rmSync(dir, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it('sends If-None-Match after capturing ETag and treats 304 as verified with 0 raw fetches', async () => {
    let poll = 0;
    const bundle = miniBundle();
    const service = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });
    const http = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: () => {
          poll += 1;
          if (poll === 1) {
            return new Response(
              JSON.stringify([makeCommit(bundle.lastCommitSha, bundle.lastCommitDate)]),
              { status: 200, headers: { 'content-type': 'application/json', etag: 'W/"abc"' } },
            );
          }
          return new Response(null, { status: 304 });
        },
      },
    ]);
    http.install();
    try {
      await service.refresh();
      expect(service.meta().stale).toBe(false);
      expect(service.state().lastVerifiedAt).not.toBeNull();
      expect(http.calls).toHaveLength(1);
      expect(http.calls[0]?.request.headers.get('if-none-match')).toBeNull();
      expect(http.calls[0]?.request.headers.get('user-agent')).toBe(
        'cisa-cybersecurity-mcp-server',
      );

      await service.refresh();
      expect(http.calls).toHaveLength(2);
      expect(http.calls[1]?.request.headers.get('if-none-match')).toBe('W/"abc"');
      expect(service.meta().stale).toBe(false);
    } finally {
      http.restore();
    }
  });

  it('bootstraps baseline once, diffs new commits oldest-first, writes atomic cache, and restores on restart', async () => {
    const bundle = miniBundle();
    const sha2 = sha('2');
    const sha3 = sha('3');

    const baseJson = makeSnapshotJson('2026.12.23', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-30',
        requiredAction: 'Old action.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
      {
        cveID: 'CVE-2026-0002',
        dueDate: '2027-01-05',
        requiredAction: 'Keep action.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);
    /* Commit 2: changes CVE-2026-0001 dueDate, removes CVE-2026-0002, re-adds CVE-2025-6264 */
    const snap2Json = makeSnapshotJson('2026.12.24', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-27',
        requiredAction: 'Old action.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
      {
        cveID: 'CVE-2025-6264',
        dueDate: '2027-01-10',
        requiredAction: 'Re-added action.',
        knownRansomwareCampaignUse: 'Known',
        forensicTriage: 'No',
      },
    ]);
    /* Commit 3: updates CVE-2026-0001 ransomware and requiredAction */
    const snap3Json = makeSnapshotJson('2026.12.25', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-27',
        requiredAction: 'New action.',
        knownRansomwareCampaignUse: 'Known',
        forensicTriage: 'Yes',
      },
      {
        cveID: 'CVE-2025-6264',
        dueDate: '2027-01-10',
        requiredAction: 'Re-added action.',
        knownRansomwareCampaignUse: 'Known',
        forensicTriage: 'No',
      },
    ]);

    const http = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: new Response(
          JSON.stringify([
            makeCommit(sha3, '2026-12-25T12:00:00Z'),
            makeCommit(sha2, '2026-12-24T12:00:00Z'),
            makeCommit(bundle.lastCommitSha, bundle.lastCommitDate),
            makeCommit(sha('0'), '2026-12-20T12:00:00Z'),
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      },
      { match: kevHistoryRawUrl(bundle.baselineSha), respond: new Response(baseJson) },
      { match: kevHistoryRawUrl(sha2), respond: new Response(snap2Json) },
      { match: kevHistoryRawUrl(sha3), respond: new Response(snap3Json) },
    ]);
    http.install();
    try {
      const service = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });
      await service.refresh();
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2026-12-25', stale: false });
      expect(service.revisionsFor('CVE-2026-0001')).toEqual([
        {
          catalogVersion: '2026.12.24',
          changedOn: '2026-12-24',
          field: 'dueDate',
          from: '2026-12-30',
          to: '2026-12-27',
        },
        {
          catalogVersion: '2026.12.25',
          changedOn: '2026-12-25',
          field: 'requiredAction',
          from: 'Old action.',
          to: 'New action.',
        },
        {
          catalogVersion: '2026.12.25',
          changedOn: '2026-12-25',
          field: 'knownRansomwareCampaignUse',
          from: 'Unknown',
          to: 'Known',
        },
        {
          catalogVersion: '2026.12.25',
          changedOn: '2026-12-25',
          field: 'forensicTriage',
          from: 'No',
          to: 'Yes',
        },
      ]);
      expect(service.removedEntry('CVE-2026-0002')).toEqual({
        cveId: 'CVE-2026-0002',
        removedOn: '2026-12-24',
        lastDueDate: '2027-01-05',
      });
      /* Re-added CVE-2025-6264 is no longer removed and carries removed -> listed. */
      expect(service.removedEntry('CVE-2025-6264')).toBeUndefined();
      expect(service.revisionsFor('CVE-2025-6264').at(-1)).toEqual({
        catalogVersion: '2026.12.24',
        changedOn: '2026-12-24',
        field: 'catalogMembership',
        from: 'removed',
        to: 'listed',
      });
      /* Atomic write leaves no .tmp file behind. */
      expect(existsSync(cachePath)).toBe(true);
      expect(readdirSync(dir)).toEqual(['kev-history-cache.json']);
      /* Stopped at lastCommitSha (4 calls total: commits + baseline + sha2 + sha3). */
      expect(http.calls).toHaveLength(4);
    } finally {
      http.restore();
    }

    /* Restart from disk cache: restores state immediately and next poll does NOT re-bootstrap baseline! */
    const sha4 = sha('4');
    const snap4Json = makeSnapshotJson('2026.12.26', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-26',
        requiredAction: 'New action.',
        knownRansomwareCampaignUse: 'Known',
        forensicTriage: 'Yes',
      },
      {
        cveID: 'CVE-2025-6264',
        dueDate: '2027-01-10',
        requiredAction: 'Re-added action.',
        knownRansomwareCampaignUse: 'Known',
        forensicTriage: 'No',
      },
    ]);
    const restarted = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });
    expect(restarted.meta()).toEqual({ start: '2025-01-27', through: '2026-12-25', stale: false });
    expect(restarted.removedEntry('CVE-2026-0002')?.removedOn).toBe('2026-12-24');
    expect(restarted.removedEntry('CVE-2025-6264')).toBeUndefined();

    const http2 = createFetchMock([
      {
        match: kevHistoryCommitsUrl('2026-12-25T12:00:00Z'),
        respond: new Response(
          JSON.stringify([
            makeCommit(sha4, '2026-12-26T12:00:00Z'),
            makeCommit(sha3, '2026-12-25T12:00:00Z'),
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      },
      { match: kevHistoryRawUrl(sha4), respond: new Response(snap4Json) },
    ]);
    http2.install();
    try {
      await restarted.refresh();
      expect(http2.calls.map((c) => c.request.url)).toEqual([
        kevHistoryCommitsUrl('2026-12-25T12:00:00Z'),
        kevHistoryRawUrl(sha4),
      ]);
      expect(restarted.meta().through).toBe('2026-12-26');
      expect(restarted.revisionsFor('CVE-2026-0001').at(-1)).toEqual({
        catalogVersion: '2026.12.26',
        changedOn: '2026-12-26',
        field: 'dueDate',
        from: '2026-12-27',
        to: '2026-12-26',
      });
    } finally {
      http2.restore();
    }
  });

  it('tracks lastCommitSha separately from baselineSha so an unparseable tip commit is never re-fetched and is diffed across', async () => {
    const bundle = miniBundle();
    const brokenSha = sha('b');
    const fixedSha = sha('c');

    const baseJson = makeSnapshotJson('2026.12.23', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-30',
        requiredAction: 'Apply updates.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);
    const fixedJson = makeSnapshotJson('2026.12.25', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-28',
        requiredAction: 'Apply updates.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);

    const service = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });

    /* Pass 1: tip commit is truncated JSON. */
    const http1 = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: new Response(
          JSON.stringify([
            makeCommit(brokenSha, '2026-12-24T12:00:00Z'),
            makeCommit(bundle.lastCommitSha, bundle.lastCommitDate),
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      },
      { match: kevHistoryRawUrl(bundle.baselineSha), respond: new Response(baseJson) },
      {
        match: kevHistoryRawUrl(brokenSha),
        respond: new Response(
          '{"catalogVersion":"2026.12.24","vulnerabilities":[{"cveID":"truncated',
        ),
      },
    ]);
    http1.install();
    try {
      await service.refresh();
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2026-12-23', stale: false });
      expect(service.state().lastCommitSha).toBe(brokenSha);
    } finally {
      http1.restore();
    }

    /* Pass 2: same broken tip still at head -> must NOT re-fetch brokenSha! */
    const http2 = createFetchMock([
      {
        match: kevHistoryCommitsUrl('2026-12-24T12:00:00Z'),
        respond: new Response(JSON.stringify([makeCommit(brokenSha, '2026-12-24T12:00:00Z')]), {
          headers: { 'content-type': 'application/json' },
        }),
      },
    ]);
    http2.install();
    try {
      await service.refresh();
      expect(http2.calls).toHaveLength(1);
    } finally {
      http2.restore();
    }

    /* Pass 3: next parseable commit lands -> diffs cleanly across brokenSha against baselineSha! */
    const http3 = createFetchMock([
      {
        match: kevHistoryCommitsUrl('2026-12-24T12:00:00Z'),
        respond: new Response(
          JSON.stringify([
            makeCommit(fixedSha, '2026-12-25T12:00:00Z'),
            makeCommit(brokenSha, '2026-12-24T12:00:00Z'),
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      },
      { match: kevHistoryRawUrl(fixedSha), respond: new Response(fixedJson) },
    ]);
    http3.install();
    try {
      await service.refresh();
      expect(http3.calls).toHaveLength(2);
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2026-12-25', stale: false });
      expect(service.revisionsFor('CVE-2026-0001')).toEqual([
        {
          catalogVersion: '2026.12.25',
          changedOn: '2026-12-25',
          field: 'dueDate',
          from: '2026-12-30',
          to: '2026-12-28',
        },
      ]);
    } finally {
      http3.restore();
    }
  });

  it('caps snapshot downloads at 25 commits per pass and catches up on the next pass', async () => {
    const bundle = miniBundle();
    const commits = Array.from({ length: 30 }, (_, index) => {
      const n = index + 1;
      const commitSha = n.toString(16).padStart(40, 'a');
      const day = String(n).padStart(2, '0');
      return {
        sha: commitSha,
        date: `2027-01-${day}T12:00:00Z`,
        catalogVersion: `2027.01.${day}`,
        dueDate: `2027-02-${day}`,
      };
    });

    const validBaseJson = makeSnapshotJson('2026.12.23', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2027-01-01',
        requiredAction: 'Act.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);

    const snapshotRoutes = commits.map((c) => ({
      match: kevHistoryRawUrl(c.sha),
      respond: () =>
        new Response(
          makeSnapshotJson(c.catalogVersion, [
            {
              cveID: 'CVE-2026-0001',
              dueDate: c.dueDate,
              requiredAction: 'Act.',
              knownRansomwareCampaignUse: 'Unknown',
              forensicTriage: 'No',
            },
          ]),
        ),
    }));

    const commitsNewestFirst = [
      ...[...commits].reverse().map((c) => makeCommit(c.sha, c.date)),
      makeCommit(bundle.lastCommitSha, bundle.lastCommitDate),
    ];

    const service = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });

    /* Pass 1: processes oldest 25 of 30, marks stale: true so caller knows catch-up is pending. */
    const http1 = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: new Response(JSON.stringify(commitsNewestFirst), {
          headers: { 'content-type': 'application/json', etag: 'W/"tip"' },
        }),
      },
      { match: kevHistoryRawUrl(bundle.baselineSha), respond: new Response(validBaseJson) },
      ...snapshotRoutes,
    ]);
    http1.install();
    try {
      await service.refresh();
      expect(http1.calls).toHaveLength(1 + 1 + KEV_HISTORY_MAX_COMMITS_PER_PASS);
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2027-01-25', stale: true });
      expect(service.revisionsFor('CVE-2026-0001')).toHaveLength(25);
    } finally {
      http1.restore();
    }

    /* Pass 2: finishes remaining 5 commits without sending stale tip ETag or re-bootstrapping. */
    const commit25 = commits[24]!;
    const remaining = [
      ...[...commits.slice(25)].reverse().map((c) => makeCommit(c.sha, c.date)),
      makeCommit(commit25.sha, commit25.date),
    ];
    const http2 = createFetchMock([
      {
        match: kevHistoryCommitsUrl(commit25.date),
        respond: new Response(JSON.stringify(remaining), {
          headers: { 'content-type': 'application/json' },
        }),
      },
      ...snapshotRoutes,
    ]);
    http2.install();
    try {
      await service.refresh();
      expect(http2.calls[0]?.request.headers.get('if-none-match')).toBeNull();
      expect(http2.calls).toHaveLength(1 + 5);
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2027-01-30', stale: false });
      expect(service.revisionsFor('CVE-2026-0001')).toHaveLength(30);
    } finally {
      http2.restore();
    }
  });

  it('respects 403 x-ratelimit-reset and 429 Retry-After backoff without hammering GitHub', async () => {
    let nowMs = Date.parse('2026-12-28T12:00:00Z');
    const bundle = miniBundle();
    const service = new KevHistoryService({
      bundledData: bundle,
      cachePath,
      timeoutMs: 5000,
      now: () => new Date(nowMs),
    });

    const resetEpochSec = Math.floor((nowMs + 600_000) / 1000);
    let responseFactory: () => Response = () =>
      new Response('rate limited', {
        status: 403,
        headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(resetEpochSec) },
      });

    const http = createFetchMock([
      { match: kevHistoryCommitsUrl(bundle.lastCommitDate), respond: () => responseFactory() },
    ]);
    http.install();
    try {
      await service.refresh();
      expect(http.calls).toHaveLength(1);
      expect(service.meta().stale).toBe(true);

      /* Still inside backoff window -> zero upstream requests. */
      nowMs += 300_000;
      await service.refresh();
      expect(http.calls).toHaveLength(1);
      expect(service.meta().stale).toBe(true);

      /* After reset -> polls again; simulate 429 with Retry-After seconds. */
      nowMs += 301_000;
      responseFactory = () =>
        new Response('slow down', { status: 429, headers: { 'retry-after': '120' } });
      await service.refresh();
      expect(http.calls).toHaveLength(2);
      expect(service.meta().stale).toBe(true);

      nowMs += 60_000;
      await service.refresh();
      expect(http.calls).toHaveLength(2);

      /* After Retry-After -> recovers cleanly on 304. */
      nowMs += 61_000;
      responseFactory = () => new Response(null, { status: 304 });
      await service.refresh();
      expect(http.calls).toHaveLength(3);
      expect(service.meta().stale).toBe(false);
    } finally {
      http.restore();
    }
  });

  it('degrades silently on network errors, corrupt cache files, and unwritable cache paths', async () => {
    const bundle = miniBundle();
    writeFileSync(cachePath, '{corrupt json', 'utf8');
    const fromCorrupt = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });
    expect(fromCorrupt.removedEntry('CVE-2025-6264')?.removedOn).toBe('2025-10-22');

    /* Network error never throws and marks stale: true while preserving bundled answers. */
    const httpFail = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: () => {
          throw new TypeError('network down');
        },
      },
    ]);
    httpFail.install();
    try {
      await expect(fromCorrupt.refresh()).resolves.toBeUndefined();
      expect(fromCorrupt.meta().stale).toBe(true);
      expect(fromCorrupt.removedEntry('CVE-2025-6264')?.removedOn).toBe('2025-10-22');
    } finally {
      httpFail.restore();
    }

    /* Unwritable cache path (file used as parent dir) updates in-memory state silently without throwing. */
    const blockingFile = join(dir, 'not-a-dir');
    writeFileSync(blockingFile, 'x', 'utf8');
    const badCachePath = join(blockingFile, 'kev-history-cache.json');
    const sha2 = sha('2');
    const httpWriteFail = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: new Response(
          JSON.stringify([
            makeCommit(sha2, '2026-12-24T12:00:00Z'),
            makeCommit(bundle.lastCommitSha, bundle.lastCommitDate),
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      },
      {
        match: kevHistoryRawUrl(bundle.baselineSha),
        respond: new Response(
          makeSnapshotJson('2026.12.23', [
            { cveID: 'CVE-2026-0001', dueDate: '2026-12-30', requiredAction: 'A' },
          ]),
        ),
      },
      {
        match: kevHistoryRawUrl(sha2),
        respond: new Response(
          makeSnapshotJson('2026.12.24', [
            { cveID: 'CVE-2026-0001', dueDate: '2026-12-28', requiredAction: 'A' },
          ]),
        ),
      },
    ]);
    httpWriteFail.install();
    try {
      const service = new KevHistoryService({
        bundledData: bundle,
        cachePath: badCachePath,
        timeoutMs: 5000,
      });
      await expect(service.refresh()).resolves.toBeUndefined();
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2026-12-24', stale: false });
      expect(service.revisionsFor('CVE-2026-0001')).toHaveLength(1);
    } finally {
      httpWriteFail.restore();
    }
  });

  it('ignores an older cache built against a different bundleBaselineSha', () => {
    const oldBundle = miniBundle({ baselineSha: sha('1') });
    const newerBundle = miniBundle({
      baselineSha: sha('9'),
      lastCommitSha: sha('9'),
      through: '2027-03-01',
      baselineCommitDate: '2027-03-01T12:00:00Z',
      lastCommitDate: '2027-03-01T12:00:00Z',
    });
    writeFileSync(
      cachePath,
      JSON.stringify({
        schemaVersion: 1,
        bundleBaselineSha: oldBundle.baselineSha,
        baselineSha: sha('2'),
        baselineCommitDate: '2026-12-24T12:00:00Z',
        lastCommitSha: sha('2'),
        lastCommitDate: '2026-12-24T12:00:00Z',
        through: '2026-12-24',
        removed: [],
        deltaRevisions: {},
        baseline: { actions: [], entries: {} },
      }),
      'utf8',
    );
    const service = new KevHistoryService({
      bundledData: newerBundle,
      cachePath,
      timeoutMs: 5000,
    });
    expect(service.meta().through).toBe('2027-03-01');
    expect(service.removedEntry('CVE-2025-6264')?.removedOn).toBe('2025-10-22');
  });

  it('aborts an in-flight refresh cleanly on close() without marking stale', async () => {
    const started = Promise.withResolvers<AbortSignal>();
    const bundle = miniBundle();
    const service = initKevHistory({ bundledData: bundle, cachePath, timeoutMs: 5000 });
    const http = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: (request) => {
          started.resolve(request.signal);
          return new Promise<Response>((_resolve, reject) => {
            request.signal.addEventListener(
              'abort',
              () => {
                const err = new Error('The operation was aborted.');
                err.name = 'AbortError';
                reject(err);
              },
              { once: true },
            );
          });
        },
      },
    ]);
    http.install();
    try {
      const refreshing = service.refresh();
      const fetchSignal = await started.promise;
      await closeKevHistory();
      expect(fetchSignal.aborted).toBe(true);
      await expect(refreshing).resolves.toBeUndefined();
      expect(service.meta().stale).toBe(false);
    } finally {
      http.restore();
    }
  });

  it('isolates concurrent caller aborts so one cancelled caller does not fail another awaiting refresh()', async () => {
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<Response>();
    const bundle = miniBundle();
    const newSha = sha('e');
    const baseJson = makeSnapshotJson('2026.12.23', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-30',
        requiredAction: 'Apply updates.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);
    const nextJson = makeSnapshotJson('2026.12.25', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2027-01-10',
        requiredAction: 'Apply updates.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);

    const service = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });
    const http = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate),
        respond: () => {
          started.resolve();
          return release.promise;
        },
      },
      { match: kevHistoryRawUrl(bundle.baselineSha), respond: new Response(baseJson) },
      { match: kevHistoryRawUrl(newSha), respond: new Response(nextJson) },
    ]);
    http.install();
    try {
      const ctrlA = new AbortController();
      const ctrlB = new AbortController();
      const pA = service.refresh(ctrlA.signal);
      const pB = service.refresh(ctrlB.signal);
      await started.promise;

      ctrlA.abort(new DOMException('Caller A cancelled', 'AbortError'));
      await expect(pA).rejects.toMatchObject({ name: 'AbortError' });

      release.resolve(
        new Response(
          JSON.stringify([
            makeCommit(newSha, '2026-12-25T12:00:00Z'),
            makeCommit(bundle.lastCommitSha, bundle.lastCommitDate),
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      );
      await expect(pB).resolves.toBeUndefined();
      expect(service.meta()).toEqual({ start: '2025-01-27', through: '2026-12-25', stale: false });
      expect(service.revisionsFor('CVE-2026-0001')).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('paginates commit listings past 100 commits to reach lastCommitSha and marks stale when the page cap is exceeded without reaching it', async () => {
    const bundle = miniBundle();
    const totalNew = 105;
    const commits = Array.from({ length: totalNew }, (_, index) => {
      const n = index + 1;
      const commitSha = n.toString(16).padStart(40, '0');
      const baseMs = Date.parse('2026-12-24T00:00:00Z') + index * 3600_000;
      const date = new Date(baseMs).toISOString().replace('.000Z', 'Z');
      return { sha: commitSha, date, day: date.slice(0, 10), version: `2027.01.${n}` };
    });

    const allNewestFirst = [
      ...[...commits].reverse().map((c) => makeCommit(c.sha, c.date)),
      makeCommit(bundle.lastCommitSha, bundle.lastCommitDate),
    ];
    const page1 = allNewestFirst.slice(0, 100);
    const page2 = allNewestFirst.slice(100);

    const baseJson = makeSnapshotJson('2026.12.23', [
      {
        cveID: 'CVE-2026-0001',
        dueDate: '2026-12-30',
        requiredAction: 'Act.',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
      },
    ]);

    const service = new KevHistoryService({ bundledData: bundle, cachePath, timeoutMs: 5000 });
    const http = createFetchMock([
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate, 1),
        respond: new Response(JSON.stringify(page1), {
          headers: { 'content-type': 'application/json' },
        }),
      },
      {
        match: kevHistoryCommitsUrl(bundle.lastCommitDate, 2),
        respond: new Response(JSON.stringify(page2), {
          headers: { 'content-type': 'application/json' },
        }),
      },
      { match: kevHistoryRawUrl(bundle.baselineSha), respond: new Response(baseJson) },
      ...commits.slice(0, KEV_HISTORY_MAX_COMMITS_PER_PASS).map((c) => ({
        match: kevHistoryRawUrl(c.sha),
        respond: new Response(
          makeSnapshotJson(c.version, [
            {
              cveID: 'CVE-2026-0001',
              dueDate: '2027-02-01',
              requiredAction: 'Act.',
              knownRansomwareCampaignUse: 'Unknown',
              forensicTriage: 'No',
            },
          ]),
        ),
      })),
    ]);
    http.install();
    try {
      await service.refresh();
      expect(service.meta().stale).toBe(true);
      expect(service.revisionsFor('CVE-2026-0001')).toEqual([
        {
          catalogVersion: '2027.01.1',
          changedOn: commits[0]?.day,
          field: 'dueDate',
          from: '2026-12-30',
          to: '2027-02-01',
        },
      ]);
      expect(service.state().lastCommitSha).toBe(
        commits[KEV_HISTORY_MAX_COMMITS_PER_PASS - 1]?.sha,
      );
    } finally {
      http.restore();
    }

    /* Unreached anchor past 10 full pages marks stale without advancing or skipping commits. */
    const cappedService = new KevHistoryService({ bundledData: bundle, timeoutMs: 5000 });
    const fullPage = Array.from({ length: 100 }, (_, i) =>
      makeCommit((i + 1).toString(16).padStart(40, 'f'), '2027-06-01T00:00:00Z'),
    );
    const httpCapped = createFetchMock([
      {
        match: (request) =>
          request.url.startsWith('https://api.github.com/repos/cisagov/kev-data/commits'),
        respond: () =>
          new Response(JSON.stringify(fullPage), {
            headers: { 'content-type': 'application/json' },
          }),
      },
    ]);
    httpCapped.install();
    try {
      await cappedService.refresh();
      expect(httpCapped.calls).toHaveLength(10);
      expect(cappedService.meta()).toEqual({
        start: '2025-01-27',
        through: '2026-12-23',
        stale: true,
      });
      expect(cappedService.state().lastCommitSha).toBe(bundle.lastCommitSha);
    } finally {
      httpCapped.restore();
    }
  });
});
